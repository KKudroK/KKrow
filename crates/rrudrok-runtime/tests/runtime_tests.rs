use rrudrok_core::elf_core::{load_pod_manifest_detailed, ElfCore};
use rrudrok_runtime::analyze_target;
use rrudrok_runtime::heap_glibc::recover_heap;
use rrudrok_runtime::identify::{format_family_for_release, identify_runtime, lookup_rust_profile};
use serde_json::json;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(name: &str) -> Self {
        static N: AtomicU64 = AtomicU64::new(1);
        let dir = std::env::temp_dir().join(format!(
            "rrudrok_runtime_test_{name}_{}_{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self { path: dir }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct SegSpec<'a> {
    vaddr: u64,
    flags: u32,
    path: &'a str,
    data: Vec<u8>,
}

#[test]
fn rust_pointer_graph_keeps_interior_offsets_without_claiming_ownership() {
    use rrudrok_core::elf_image::ElfAnalysisContext;
    use rrudrok_runtime::heap_glibc::{HeapAllocation, HeapReport};
    let td = TempDir::new("pointer_graph");
    let mut words = vec![0u8; 64];
    words[0..8].copy_from_slice(&0x100020u64.to_le_bytes());
    words[8..16].copy_from_slice(&0x200000u64.to_le_bytes());
    words[16..24].copy_from_slice(&0x999999u64.to_le_bytes());
    let bytes = build_synthetic_elf_core(&[SegSpec {
        vaddr: 0x100000,
        flags: 6,
        path: "[heap]",
        data: words,
    }]);
    let path = td.path.join("graph.core");
    fs::write(&path, bytes).unwrap();
    let core = ElfCore::open(&path).unwrap();
    let heap = HeapReport {
        allocations: vec![HeapAllocation {
            address: 0x100000,
            size: 64,
            chunk: 0xffff0,
            arena: "test".into(),
            state: "live".into(),
        }],
        free: vec![],
        unknown: vec![],
        arenas: vec![],
        issues: vec![],
        status: "complete".into(),
        foreign_heap: false,
        main_allocator: "glibc".into(),
    };
    let mut ctx = ElfAnalysisContext::build(&core);
    ctx.functions
        .push((0x200000, 0x200010, "test_fn".into(), "/test".into()));
    let graph = rrudrok_runtime::rust_scope::reference_graph(&core, &heap, &ctx);
    assert_eq!(graph["edges"].as_array().unwrap().len(), 2);
    assert_eq!(graph["edges"][0]["interior_offset"], 32);
    assert_eq!(graph["ownership_proven"], false);
    assert_eq!(graph["function_roots"][0], 0x200000u64);
    let selected = rrudrok_runtime::rust_scope::selected_functions(&ctx, &[0x200004, 0x999999], 5);
    assert_eq!(selected, std::collections::HashSet::from([0x200000]));
}

#[test]
fn strict_elf_layout_is_required_only_for_rust_analysis() {
    let dir = TempDir::new("strict_elf_layout");
    for (name, data) in [
        ("native", vec![0; 4096]),
        (
            "rust",
            b"/rustc/051478957371ee0084a7c0913941d2a8c4757bb9/library/std/src/panicking.rs\0"
                .to_vec(),
        ),
    ] {
        let mut bytes = build_synthetic_elf_core(&[
            SegSpec {
                vaddr: 0x400000,
                flags: 5,
                path: "/app/sample_bin",
                data,
            },
            SegSpec {
                vaddr: 0x500000,
                flags: 6,
                path: "[heap]",
                data: vec![0; 64],
            },
        ]);
        bytes.truncate(bytes.len() - 8);
        let target = make_target(&dir, &format!("{name}.core"), &bytes);
        let core = ElfCore::open(&target.core_path).unwrap();
        assert_eq!(identify_runtime(&core).kind, name);
        assert!(core.validate_x86_64_layout().is_err());
        let result = analyze_target(&target);
        if name == "rust" {
            assert_eq!(result.status, "unavailable");
            assert!(result.runtime_issues[0]
                .message
                .contains("truncated ELF segment"));
        } else {
            assert_eq!(result.runtime, "native");
            assert_ne!(result.status, "unavailable");
            assert!(result
                .records
                .iter()
                .all(|record| record.kind != "input_validation"));
        }
    }
}

#[test]
fn explicit_code_selection_includes_shared_library_function_without_stack_seed() {
    use rrudrok_core::elf_image::ElfAnalysisContext;
    let td = TempDir::new("shared_selected");
    let bytes = build_synthetic_elf_core(&[
        SegSpec {
            vaddr: 0x400000,
            flags: 5,
            path: "/app/main",
            data: vec![0xc3; 16],
        },
        SegSpec {
            vaddr: 0x500000,
            flags: 5,
            path: "/lib/test.so",
            data: vec![0xc3; 16],
        },
    ]);
    let path = td.path.join("selected.core");
    fs::write(&path, bytes).unwrap();
    let core = ElfCore::open(&path).unwrap();
    let mut ctx = ElfAnalysisContext::build(&core);
    ctx.functions = vec![
        (0x400000, 0x400001, "sub_400000".into(), "/app/main".into()),
        (
            0x500000,
            0x500001,
            "sub_500000".into(),
            "/lib/test.so".into(),
        ),
    ];
    let selected = std::collections::HashSet::from([0x500000]);
    let report = rrudrok_runtime::code_recon::reconstruct_code_scoped(
        &core,
        &ctx,
        true,
        &[],
        Some(&selected),
    );
    assert_eq!(report.functions.len(), 1);
    assert_eq!(report.functions[0].start, 0x500000);
}

#[test]
fn input_audit_preserves_pid_namespace_uncertainty_and_thread_mismatch() {
    let td = TempDir::new("input_audit");
    let bytes = build_synthetic_elf_core(&[
        SegSpec {
            vaddr: 0x400000,
            flags: 5,
            path: "/app/sample_bin",
            data: b"/rustc/051478957371ee0084a7c0913941d2a8c4757bb9/library/std/src/panicking.rs\0"
                .to_vec(),
        },
        SegSpec {
            vaddr: 0x100000,
            flags: 6,
            path: "[heap]",
            data: vec![0; 64],
        },
    ]);
    let target = make_target(&td, "input.core", &bytes);
    let mut manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(&target.manifest_path).unwrap()).unwrap();
    manifest["processes"][0]["details"]["threads"] = json!([1234, 1235]);
    fs::write(
        &target.manifest_path,
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();
    let mut core = ElfCore::open(&target.core_path).unwrap();
    core.prpsinfo = Some(rrudrok_core::elf_core::PrPsInfo {
        pid: 1,
        ..Default::default()
    });
    core.prstatus = vec![rrudrok_core::elf_core::PrStatus {
        pid: 1,
        rsp: 0x100010,
        ..Default::default()
    }];
    let result = rrudrok_runtime::analyze_elf_core_with_target(
        &target,
        &core,
        &rrudrok_core::progress::Reporter::default(),
    );
    let audit = &result
        .records
        .iter()
        .find(|r| r.kind == "input_validation")
        .unwrap()
        .payload;
    assert_eq!(
        audit["pid_status"],
        "different_pid_namespace_or_input_mismatch"
    );
    assert_eq!(
        audit["thread_list_match"],
        "different_pid_namespace_or_thread_mismatch"
    );
    assert_eq!(audit["stack_pointers_outside_mappings"], 0);
}

/// Build a minimal valid ELF64 ET_CORE image with PT_NOTE (NT_FILE) and PT_LOAD segments.
fn build_synthetic_elf_core(segments: &[SegSpec<'_>]) -> Vec<u8> {
    const EHDR_SIZE: usize = 64;
    const PHDR_SIZE: usize = 56;
    const PT_LOAD: u32 = 1;
    const PT_NOTE: u32 = 4;
    const NT_FILE: u32 = 0x46494c45;

    // Build NT_FILE descriptor: [count: u64, page_size: u64, (start, end, page_off)*count, paths...]
    let mapped: Vec<&SegSpec<'_>> = segments.iter().filter(|s| !s.path.is_empty()).collect();
    let mut desc = Vec::new();
    desc.extend_from_slice(&(mapped.len() as u64).to_le_bytes());
    desc.extend_from_slice(&4096u64.to_le_bytes());
    for s in &mapped {
        desc.extend_from_slice(&s.vaddr.to_le_bytes());
        desc.extend_from_slice(&(s.vaddr + s.data.len() as u64).to_le_bytes());
        desc.extend_from_slice(&0u64.to_le_bytes());
    }
    for s in &mapped {
        desc.extend_from_slice(s.path.as_bytes());
        desc.push(0);
    }

    // Build ELF64 note: [namesz: u32, descsz: u32, type: u32, name ("CORE\0" padded to 8), desc (padded to 4)]
    let name = b"CORE\0";
    let mut note_bytes = Vec::new();
    note_bytes.extend_from_slice(&(name.len() as u32).to_le_bytes());
    note_bytes.extend_from_slice(&(desc.len() as u32).to_le_bytes());
    note_bytes.extend_from_slice(&NT_FILE.to_le_bytes());
    note_bytes.extend_from_slice(name);
    while note_bytes.len() % 4 != 0 {
        note_bytes.push(0);
    }
    note_bytes.extend_from_slice(&desc);
    while note_bytes.len() % 4 != 0 {
        note_bytes.push(0);
    }

    let phnum = 1 + segments.len();
    let headers_end = EHDR_SIZE + phnum * PHDR_SIZE;
    let note_offset = (headers_end + 15) & !15;
    let mut cur_offset = (note_offset + note_bytes.len() + 15) & !15;
    let mut seg_offsets = Vec::with_capacity(segments.len());
    for s in segments {
        seg_offsets.push(cur_offset);
        cur_offset = (cur_offset + s.data.len() + 15) & !15;
    }

    let mut buf = vec![0u8; cur_offset];
    // Ehdr
    buf[0..4].copy_from_slice(b"\x7fELF");
    buf[4] = 2; // ELFCLASS64
    buf[5] = 1; // ELFDATA2LSB
    buf[6] = 1; // EV_CURRENT
    buf[16..18].copy_from_slice(&4u16.to_le_bytes()); // ET_CORE
    buf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    buf[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
    buf[32..40].copy_from_slice(&(EHDR_SIZE as u64).to_le_bytes()); // e_phoff
    buf[52..54].copy_from_slice(&(EHDR_SIZE as u16).to_le_bytes()); // e_ehsize
    buf[54..56].copy_from_slice(&(PHDR_SIZE as u16).to_le_bytes()); // e_phentsize
    buf[56..58].copy_from_slice(&(phnum as u16).to_le_bytes()); // e_phnum

    let write_phdr = |out: &mut [u8],
                      idx: usize,
                      p_type: u32,
                      p_flags: u32,
                      p_offset: u64,
                      p_vaddr: u64,
                      p_filesz: u64,
                      p_memsz: u64| {
        let base = EHDR_SIZE + idx * PHDR_SIZE;
        out[base..base + 4].copy_from_slice(&p_type.to_le_bytes());
        out[base + 4..base + 8].copy_from_slice(&p_flags.to_le_bytes());
        out[base + 8..base + 16].copy_from_slice(&p_offset.to_le_bytes());
        out[base + 16..base + 24].copy_from_slice(&p_vaddr.to_le_bytes());
        out[base + 24..base + 32].copy_from_slice(&p_vaddr.to_le_bytes());
        out[base + 32..base + 40].copy_from_slice(&p_filesz.to_le_bytes());
        out[base + 40..base + 48].copy_from_slice(&p_memsz.to_le_bytes());
        out[base + 48..base + 56].copy_from_slice(&0x1000u64.to_le_bytes());
    };

    write_phdr(
        &mut buf,
        0,
        PT_NOTE,
        4,
        note_offset as u64,
        0,
        note_bytes.len() as u64,
        0,
    );
    buf[note_offset..note_offset + note_bytes.len()].copy_from_slice(&note_bytes);

    for (i, s) in segments.iter().enumerate() {
        let off = seg_offsets[i];
        let sz = s.data.len() as u64;
        write_phdr(
            &mut buf,
            1 + i,
            PT_LOAD,
            s.flags,
            off as u64,
            s.vaddr,
            sz,
            sz,
        );
        buf[off..off + s.data.len()].copy_from_slice(&s.data);
    }

    buf
}

fn make_target(
    dir: &TempDir,
    core_name: &str,
    core_bytes: &[u8],
) -> rrudrok_core::elf_core::PodTarget {
    let core_path = dir.path.join(core_name);
    fs::write(&core_path, core_bytes).unwrap();
    let manifest_path = dir.path.join("manifest.json");
    let manifest = json!({
        "schema_version": 2,
        "node": "test-node",
        "boot_id": "boot-1",
        "pod_uid": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
        "pod_name": "test-pod",
        "pod_namespace": "default",
        "processes": [{
            "identity": {
                "pid": 1234,
                "starttime": 555,
                "comm": "sample_bin",
                "exe_path": "/app/sample_bin",
                "cgroup": "/kubepods/podaaaaaaaa_bbbb_cccc_dddd_eeeeeeeeeeee/cid1",
                "pod_name": "test-pod",
                "pod_namespace": "default",
                "pod_uid": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
                "container_id": "cid1",
                "container_name": "app"
            },
            "file": core_name,
            "details": { "status": "complete" }
        }]
    });
    fs::write(
        &manifest_path,
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();
    let loaded =
        load_pod_manifest_detailed(&manifest_path, std::slice::from_ref(&dir.path), false).unwrap();
    loaded.targets.into_iter().next().unwrap()
}

#[test]
fn rust_profiles_lookup_and_format_family() {
    let entry = lookup_rust_profile(Some("1.88.0"), None);
    assert!(entry.is_some(), "expected embedded 1.88.0 Rust profile");
    let (key, prof) = entry.unwrap();
    assert_eq!(key, "rust-1.88.0-x86_64-unknown-linux-gnu");
    assert_eq!(prof.release, "1.88.0");
    assert!(!format_family_for_release("1.88.0").is_empty());
    assert!(!format_family_for_release("1.90.0").is_empty());
}

#[test]
fn glibc_heap_walk_crosses_only_adjacent_captured_heap_mappings() {
    let td = TempDir::new("split_heap");
    let base = 0x0100_0000;
    for (case, second_start, second_path, first_filesz, complete) in [
        ("adjacent", base + 0x100, "[heap]", 0x100u64, true),
        ("gap", base + 0x110, "[heap]", 0x100, false),
        ("other_mapping", base + 0x100, "[anon]", 0x100, false),
        ("missing_bytes", base + 0x100, "[heap]", 0x80, false),
    ] {
        let mut first = vec![0u8; 0x100];
        first[8..16].copy_from_slice(&0x41u64.to_le_bytes());
        // This chunk starts in the first mapping and ends in the second.
        first[0x48..0x50].copy_from_slice(&0x101u64.to_le_bytes());
        let mut second = vec![0u8; 0x100];
        second[0x48..0x50].copy_from_slice(&0xc1u64.to_le_bytes());
        let mut image = build_synthetic_elf_core(&[
            SegSpec {
                vaddr: base,
                flags: 6,
                path: "[heap]",
                data: first,
            },
            SegSpec {
                vaddr: second_start,
                flags: 6,
                path: second_path,
                data: second,
            },
        ]);
        // The first PT_LOAD follows the PT_NOTE. Keep p_memsz and the mapped range intact.
        let first_load_filesz = 64 + 56 + 32;
        image[first_load_filesz..first_load_filesz + 8]
            .copy_from_slice(&first_filesz.to_le_bytes());
        let path = td.path.join(case);
        fs::write(&path, image).unwrap();
        let report = recover_heap(&ElfCore::open(&path).unwrap());
        let arena = report
            .arenas
            .iter()
            .find(|arena| arena.arena == "main")
            .unwrap();
        if complete {
            assert_eq!(arena.walked_end, Some(base + 0x200), "{case}");
            assert_eq!(arena.top, Some(base + 0x140), "{case}");
        } else {
            assert_eq!(arena.walked_end, Some(base + 0x40), "{case}");
            assert_eq!(arena.top, None, "{case}");
            assert_eq!(report.status, "partial", "{case}");
        }
    }
}

#[test]
fn glibc_tcache_safe_linking_decoding_recovers_freed_chunks() {
    let td = TempDir::new("glibc_safe_link");
    let mut main_code = vec![0xc3u8; 0x1000];
    main_code[1] = 0x90;

    let heap_base: u64 = 0x0100_0000;
    let mut heap = vec![0u8; 0x1000];
    // Chunk 0: tcache_perthread_struct, total size 0x290 (usable 0x288 => a.size + 8 == 0x290 == TCACHE_CHUNK)
    heap[8..16].copy_from_slice(&0x291u64.to_le_bytes());
    // counts[0] = 2 at user offset chunk0 + 16 = 0x10
    heap[0x10..0x12].copy_from_slice(&2u16.to_le_bytes());
    // entries[0] at 0x10 + 64 * 2 = 0x90 -> points to chunk1 user (heap_base + 0x290 + 16)
    let chunk1_user = heap_base + 0x290 + 16;
    heap[0x90..0x98].copy_from_slice(&chunk1_user.to_le_bytes());

    // Chunk 1 at 0x290: size 0x40 (PREV_INUSE)
    heap[0x298..0x2a0].copy_from_slice(&0x41u64.to_le_bytes());
    // Chunk 1 user payload at 0x2a0: safe-linked pointer to chunk2_user = next ^ (pos >> 12)
    let chunk2_user = heap_base + 0x2d0 + 16;
    let encoded_next = chunk2_user ^ (chunk1_user >> 12);
    heap[0x2a0..0x2a8].copy_from_slice(&encoded_next.to_le_bytes());

    // Chunk 2 at 0x2d0: size 0x40 (PREV_INUSE), next = 0
    heap[0x2d8..0x2e0].copy_from_slice(&0x41u64.to_le_bytes());

    // Chunk 3 (top) at 0x310: remainder to end of 0x1000 region (0xcf0 | PREV_INUSE)
    heap[0x318..0x320].copy_from_slice(&0xcf1u64.to_le_bytes());

    let core_bytes = build_synthetic_elf_core(&[
        SegSpec {
            vaddr: 0x400_000,
            flags: 5,
            path: "/app/sample_bin",
            data: main_code,
        },
        SegSpec {
            vaddr: heap_base,
            flags: 6,
            path: "[heap]",
            data: heap,
        },
    ]);
    let core_path = td.path.join("tcache.core");
    fs::write(&core_path, &core_bytes).unwrap();
    let core = ElfCore::open(&core_path).unwrap();
    let report = recover_heap(&core);

    let free_tcache_chunks: Vec<u64> = report
        .free
        .iter()
        .filter(|a| a.state == "free_tcache")
        .map(|a| a.chunk)
        .collect();
    assert!(
        free_tcache_chunks.contains(&(heap_base + 0x290)),
        "expected chunk1 at {:#x} in free_tcache, got {:?}",
        heap_base + 0x290,
        report.free
    );
    assert!(
        free_tcache_chunks.contains(&(heap_base + 0x2d0)),
        "expected safe-linked chunk2 at {:#x} in free_tcache, got {:?}",
        heap_base + 0x2d0,
        report.free
    );
}

#[test]
fn partial_runtime_status_is_reported_after_tls_scan() {
    use rrudrok_core::progress::Reporter;
    use std::sync::{Arc, Mutex};

    let td = TempDir::new("runtime_progress");
    let bytes = build_synthetic_elf_core(&[SegSpec {
        vaddr: 0x400000,
        flags: 5,
        path: "/app/main",
        data: vec![0xc3; 16],
    }]);
    let target = make_target(&td, "progress.core", &bytes);
    let events = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&events);
    let reporter = Reporter::new(move |event| recorded.lock().unwrap().push(event));

    let result = rrudrok_runtime::analyze_target_with_progress(&target, &reporter);

    assert_eq!(result.runtime, "native");
    assert_eq!(result.status, "partial");
    let events = events.lock().unwrap();
    let target_end: Vec<_> = events.iter().rev().take(2).collect();
    assert_eq!(target_end[0].stage, "native analysis");
    assert_eq!(target_end[0].status, result.status);
    assert_eq!(
        target_end[1].stage,
        "TLS key schedule / cipher state carving"
    );
    assert_eq!(target_end[1].status, "complete");
}

#[test]
fn go_122_unsupported_gate_blocks_private_decoding() {
    let td = TempDir::new("go122");
    let mut main_data = vec![0u8; 0x1000];
    // Place "\xff Go buildinf:" at 16-byte aligned offset 0x100 inside main executable
    main_data[0x100..0x10e].copy_from_slice(b"\xff Go buildinf:");
    main_data[0x10e] = 8; // ptrSize = 8
    main_data[0x10f] = 2; // flags = 2 (inline varint version)
    let ver = b"go1.22.2";
    main_data[0x120] = ver.len() as u8; // varint length
    main_data[0x121..0x121 + ver.len()].copy_from_slice(ver);

    let core_bytes = build_synthetic_elf_core(&[SegSpec {
        vaddr: 0x400_000,
        flags: 5,
        path: "/app/go_legacy",
        data: main_data,
    }]);
    let target = make_target(&td, "go122.core", &core_bytes);
    let core = ElfCore::open(&target.core_path).unwrap();
    let ident = identify_runtime(&core);
    assert_eq!(ident.kind, "go");
    assert_eq!(ident.version.as_deref(), Some("go1.22.2"));
    assert_eq!(ident.routing_status, "unsupported");

    let res = analyze_target(&target);
    assert_eq!(res.runtime, "go");
    assert_eq!(res.status, "unsupported");
    assert!(res.goroutines.is_empty());
    assert!(
        res.capabilities.iter().all(|c| c.status == "unsupported"),
        "expected all capabilities unsupported, got {:?}",
        res.capabilities
            .iter()
            .map(|c| (&c.feature, &c.status))
            .collect::<Vec<_>>()
    );
}

#[test]
fn rust_version_reads_captured_mapping_pieces_and_leaves_conflicts_unassigned() {
    let td = TempDir::new("rust_version_evidence");
    let first = 0x400000;
    let second = first + 0x3000;
    let evidence =
        b"/rustc/051478957371ee0084a7c0913941d2a8c4757bb9/library/std/src/panicking.rs\0";
    let other = b"/rustc/3f5fd8dd41153bc5fdca9427e9e05be2c767ba23/library/core/src/option.rs\0";
    let path = td.path.join("partial-rust.core");
    let mut first_page = vec![0u8; 4096];
    let split = 35;
    first_page[4096 - split..].copy_from_slice(&evidence[..split]);

    for (later_bytes, expected) in [(vec![0u8; 4096], Some("1.80.0")), (other.to_vec(), None)] {
        let bytes = build_synthetic_elf_core(&[
            SegSpec {
                vaddr: first,
                flags: 4,
                path: "/app/test",
                data: first_page.clone(),
            },
            SegSpec {
                vaddr: first + 4096,
                flags: 4,
                path: "/app/test",
                data: evidence[split..].to_vec(),
            },
            SegSpec {
                vaddr: second,
                flags: 4,
                path: "/app/test",
                data: later_bytes,
            },
        ]);
        fs::write(&path, bytes).unwrap();
        let mut core = ElfCore::open(&path).unwrap();
        let mut mapping = core.mappings[0].clone();
        mapping.end = core.mappings.last().unwrap().end;
        core.mappings = vec![mapping];
        assert!(core
            .read_virt(first, (second - first + 1) as usize)
            .is_none());

        let identity = identify_runtime(&core);
        assert_eq!(identity.kind, "rust");
        assert_eq!(identity.rustc_release.as_deref(), expected);
        if expected.is_none() {
            assert!(identity.profile_key.is_none());
            assert!(identity
                .basis
                .iter()
                .any(|reason| reason.contains("conflicting")));
        }
    }
}

#[test]
fn rust_runtime_identifies_and_recovers_heap_string_objects() {
    let td = TempDir::new("rust_obj");
    let mut main_data = vec![0u8; 0x1000];
    let markers = b"/rustc/17067e9ac6d7ecb70e50f92c1944e545188d2359/library/std/src/ panicked at called `Option::unwrap()` on a `None` value";
    main_data[0x80..0x80 + markers.len()].copy_from_slice(markers);

    let heap_base: u64 = 0x0100_0000;
    let mut heap = vec![0u8; 0x1000];
    // Chunk 0 (0x40 bytes): string payload
    heap[8..16].copy_from_slice(&0x41u64.to_le_bytes());
    let msg = b"rust-synthetic-secret-value-42";
    heap[16..16 + msg.len()].copy_from_slice(msg);
    let str_ptr = heap_base + 16;

    // Chunk 1 (0x40 bytes): String / Vec<u8> struct matching default/1.88 layout (cap, ptr, len)
    heap[0x48..0x50].copy_from_slice(&0x41u64.to_le_bytes());
    heap[0x50..0x58].copy_from_slice(&0x38u64.to_le_bytes()); // cap = 56
    heap[0x58..0x60].copy_from_slice(&str_ptr.to_le_bytes()); // ptr = str_ptr
    heap[0x60..0x68].copy_from_slice(&(msg.len() as u64).to_le_bytes()); // len = 30

    // Top chunk covering remaining 0x1000 - 0x80 = 0xf80
    heap[0x88..0x90].copy_from_slice(&0xf81u64.to_le_bytes());

    let core_bytes = build_synthetic_elf_core(&[
        SegSpec {
            vaddr: 0x400_000,
            flags: 5,
            path: "/app/rust_probe",
            data: main_data,
        },
        SegSpec {
            vaddr: heap_base,
            flags: 6,
            path: "[heap]",
            data: heap,
        },
    ]);
    let target = make_target(&td, "rust.core", &core_bytes);
    let core = ElfCore::open(&target.core_path).unwrap();
    let ident = identify_runtime(&core);
    assert_eq!(ident.kind, "rust");
    assert_eq!(ident.language_hint, "rust");

    let res = analyze_target(&target);
    assert_eq!(res.runtime, "rust");
    assert!(
        res.runtime_objects
            .iter()
            .any(|o| o.type_name == "String or Vec<u8> (printable bytes)"),
        "expected an ambiguous String/Vec runtime candidate, got {:?}",
        res.runtime_objects
            .iter()
            .map(|o| (&o.type_name, &o.object_kind))
            .collect::<Vec<_>>()
    );
    assert!(
        res.records.iter().any(|r| r
            .payload
            .to_string()
            .contains("rust-synthetic-secret-value-42")),
        "expected String record payload containing 'rust-synthetic-secret-value-42'"
    );
    let string_record = res
        .records
        .iter()
        .find(|r| r.payload.get("kind").and_then(|v| v.as_str()) == Some("string"))
        .unwrap();
    assert_eq!(string_record.payload["semantic_type_proven"], false);
    assert_eq!(
        string_record.payload["type_candidates"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
}

#[test]
fn go_126_recovers_struct_swissmap_and_hchan_objects() {
    fn write_u16(buf: &mut [u8], off: usize, v: u16) {
        buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
    }
    fn write_u32(buf: &mut [u8], off: usize, v: u32) {
        buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn write_i32(buf: &mut [u8], off: usize, v: i32) {
        buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn write_u64(buf: &mut [u8], off: usize, v: u64) {
        buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }
    fn write_abi_name(buf: &mut [u8], off: usize, exported: bool, s: &str) {
        buf[off] = u8::from(exported);
        buf[off + 1] = s.len() as u8;
        buf[off + 2..off + 2 + s.len()].copy_from_slice(s.as_bytes());
    }
    #[allow(clippy::too_many_arguments)]
    fn write_abi_type_hdr(
        buf: &mut [u8],
        off: usize,
        size: u64,
        ptr_bytes: u64,
        tflag: u8,
        align: u8,
        kind: u8,
        str_off: u32,
    ) {
        write_u64(buf, off, size);
        write_u64(buf, off + 8, ptr_bytes);
        buf[off + 20] = tflag;
        buf[off + 21] = align;
        buf[off + 22] = align;
        buf[off + 23] = kind;
        write_u32(buf, off + 40, str_off);
    }

    // Part 1: Standalone synthetic Go 1.26.10 ELF Core (always runs, CI-safe).
    let td = TempDir::new("go126_synth");
    let text_base: u64 = 0x40_0000;
    let mut text_seg = vec![0u8; 0x1000];
    text_seg[0x100..0x10e].copy_from_slice(b"\xff Go buildinf:");
    text_seg[0x10e] = 8; // ptrSize = 8
    text_seg[0x10f] = 2; // flags = 2 (inline varint version)
    let go_ver = b"go1.26.10";
    text_seg[0x120] = go_ver.len() as u8;
    text_seg[0x121..0x121 + go_ver.len()].copy_from_slice(go_ver);
    // Function body stub (`main.main`): ret
    text_seg[0x200] = 0xc3;

    let types_base: u64 = 0x48_0000;
    let mut rodata_seg = vec![0u8; 0x2000];
    // AbiNames inside `.types`
    let str_order_off = 0x080usize;
    let str_string_off = 0x0a0usize;
    let str_map_off = 0x0c0usize;
    let str_chan_off = 0x0f0usize;
    let str_f_id_off = 0x110usize;
    let str_f_tags_off = 0x120usize;
    let str_f_queue_off = 0x130usize;
    write_abi_name(&mut rodata_seg, str_order_off, true, "main.Order");
    write_abi_name(&mut rodata_seg, str_string_off, true, "string");
    write_abi_name(&mut rodata_seg, str_map_off, false, "map[string]string");
    write_abi_name(&mut rodata_seg, str_chan_off, false, "chan string");
    write_abi_name(&mut rodata_seg, str_f_id_off, true, "ID");
    write_abi_name(&mut rodata_seg, str_f_tags_off, true, "Tags");
    write_abi_name(&mut rodata_seg, str_f_queue_off, true, "Queue");

    let ty_string_off = 0x200usize;
    let ty_string_va = types_base + ty_string_off as u64;
    write_abi_type_hdr(
        &mut rodata_seg,
        ty_string_off,
        16,
        8,
        0x07,
        8,
        24, // KIND_STRING
        str_string_off as u32,
    );

    let ty_map_off = 0x280usize;
    let ty_map_va = types_base + ty_map_off as u64;
    write_abi_type_hdr(
        &mut rodata_seg,
        ty_map_off,
        8,
        8,
        0x20, // TFLAG_DIRECT_IFACE
        8,
        21, // KIND_MAP
        str_map_off as u32,
    );
    write_u64(&mut rodata_seg, ty_map_off + 48, ty_string_va); // Key
    write_u64(&mut rodata_seg, ty_map_off + 56, ty_string_va); // Elem
    write_u64(&mut rodata_seg, ty_map_off + 64, ty_string_va); // Group (unused for decode)
    write_u64(&mut rodata_seg, ty_map_off + 80, 264); // GroupSize: 8 + 8 * 32
    write_u64(&mut rodata_seg, ty_map_off + 88, 32); // SlotSize (go1.26)
    write_u64(&mut rodata_seg, ty_map_off + 96, 16); // ElemOff (go1.26)
    write_u32(&mut rodata_seg, ty_map_off + 104, 1); // Flags (NeedKeyUpdate, direct k/v)

    let ty_chan_off = 0x320usize;
    let ty_chan_va = types_base + ty_chan_off as u64;
    write_abi_type_hdr(
        &mut rodata_seg,
        ty_chan_off,
        8,
        8,
        0x20, // TFLAG_DIRECT_IFACE
        8,
        18, // KIND_CHAN
        str_chan_off as u32,
    );
    write_u64(&mut rodata_seg, ty_chan_off + 48, ty_string_va);

    let fields_off = 0x400usize;
    let fields_va = types_base + fields_off as u64;
    // Field 0: ID string (+0)
    write_u64(
        &mut rodata_seg,
        fields_off,
        types_base + str_f_id_off as u64,
    );
    write_u64(&mut rodata_seg, fields_off + 8, ty_string_va);
    write_u64(&mut rodata_seg, fields_off + 16, 0);
    // Field 1: Tags map[string]string (+16)
    write_u64(
        &mut rodata_seg,
        fields_off + 24,
        types_base + str_f_tags_off as u64,
    );
    write_u64(&mut rodata_seg, fields_off + 32, ty_map_va);
    write_u64(&mut rodata_seg, fields_off + 40, 16);
    // Field 2: Queue chan string (+24)
    write_u64(
        &mut rodata_seg,
        fields_off + 48,
        types_base + str_f_queue_off as u64,
    );
    write_u64(&mut rodata_seg, fields_off + 56, ty_chan_va);
    write_u64(&mut rodata_seg, fields_off + 64, 24);

    let ty_order_off = 0x3a0usize;
    let ty_order_va = types_base + ty_order_off as u64;
    write_abi_type_hdr(
        &mut rodata_seg,
        ty_order_off,
        712,
        32,
        0x07,
        8,
        25, // KIND_STRUCT
        str_order_off as u32,
    );
    write_u64(&mut rodata_seg, ty_order_off + 56, fields_va);
    write_u64(&mut rodata_seg, ty_order_off + 64, 3);

    // typelinks array at +0xf00
    let typelinks_off = 0xf00usize;
    let typelinks_va = types_base + typelinks_off as u64;
    for (idx, &t_off) in [ty_order_off, ty_map_off, ty_chan_off, ty_string_off]
        .iter()
        .enumerate()
    {
        write_i32(&mut rodata_seg, typelinks_off + idx * 4, t_off as i32);
    }

    // Minimal go1.26 pcHeader at +0x1000
    let pch_off = 0x1000usize;
    let pch_va = types_base + pch_off as u64;
    rodata_seg[pch_off..pch_off + 8]
        .copy_from_slice(&[0xf1, 0xff, 0xff, 0xff, 0x00, 0x00, 0x01, 0x08]);
    write_u64(&mut rodata_seg, pch_off + 8, 1); // nfunc = 1
    write_u64(&mut rodata_seg, pch_off + 32, 0x100); // funcnameOffset
    write_u64(&mut rodata_seg, pch_off + 56, 0x140); // pctabOffset
    write_u64(&mut rodata_seg, pch_off + 64, 0x180); // pclnOffset
    rodata_seg[pch_off + 0x100..pch_off + 0x10a].copy_from_slice(b"main.main\0");
    // ftab[0] = (0, 0x20), ftab[1] = (0x10, 0)
    write_u32(&mut rodata_seg, pch_off + 0x180, 0);
    write_u32(&mut rodata_seg, pch_off + 0x184, 0x20);
    write_u32(&mut rodata_seg, pch_off + 0x188, 0x10);
    write_u32(&mut rodata_seg, pch_off + 0x18c, 0);
    // _func at pcln_base + 0x20: nameOff = 0 at +4

    // Segment 2 (.data + .bss): moduledata + allspans + mspan
    let data_base: u64 = 0x54_0000;
    let mut data_seg = vec![0u8; 0x2000];
    let mod_va = data_base;
    write_u64(&mut data_seg, 0, pch_va);
    write_u64(&mut data_seg, 176, text_base + 0x200);
    write_u64(&mut data_seg, 184, text_base + 0x210);
    write_u64(&mut data_seg, 208, data_base);
    write_u64(&mut data_seg, 216, data_base + 0x400);
    write_u64(&mut data_seg, 224, data_base + 0x400);
    write_u64(&mut data_seg, 232, data_base + 0x2000);
    write_u64(&mut data_seg, 296, types_base);
    write_u64(&mut data_seg, 304, types_base + 0x1000);
    write_u64(&mut data_seg, 312, types_base);
    write_u64(&mut data_seg, 320, pch_va);
    write_u64(&mut data_seg, 360, typelinks_va);
    write_u64(&mut data_seg, 368, 4);

    // mheap.allspans slice header in .bss at +0x500 -> [0x54_0600] -> mspan at 0x54_0700
    let aslr_heap_va: u64 = 0x0290_0000_0000;
    write_u64(&mut data_seg, 0x500, data_base + 0x600);
    write_u64(&mut data_seg, 0x508, 1);
    write_u64(&mut data_seg, 0x510, 1);
    write_u64(&mut data_seg, 0x600, data_base + 0x700);
    let mspan_off = 0x700usize;
    write_u64(&mut data_seg, mspan_off + 24, aslr_heap_va); // startAddr
    write_u64(&mut data_seg, mspan_off + 32, 1); // npages = 1 (8192 B)
    write_u16(&mut data_seg, mspan_off + 48, 1); // freeindex = 1
    write_u16(&mut data_seg, mspan_off + 50, 10); // nelems = 10
    data_seg[mspan_off + 98] = 30 << 1; // spanclass = cls 30, !noscan
    data_seg[mspan_off + 99] = 1; // state = mSpanInUse
    data_seg[mspan_off + 101] = 0; // isUserArenaChunk = 0
    write_u64(&mut data_seg, mspan_off + 104, 768); // elemsize = 768 (> 512)
    write_u64(&mut data_seg, mspan_off + 112, aslr_heap_va + 7680); // limit

    // Segment 3: ASLR Go heap mapping at 0x0290_0000_0000 (malloc_header + Order + SwissMap + hchan)
    let mut go_heap = vec![0u8; 0x2000];
    let order_id_va = aslr_heap_va + 0x1000;
    let map_key_va = aslr_heap_va + 0x1020;
    let map_val_va = aslr_heap_va + 0x1040;
    let chan_msg_va = aslr_heap_va + 0x1060;
    go_heap[0x1000..0x1008].copy_from_slice(b"ORD-9001");
    go_heap[0x1020..0x1025].copy_from_slice(b"route");
    go_heap[0x1040..0x1048].copy_from_slice(b"exfil-gw");
    go_heap[0x1060..0x106a].copy_from_slice(b"queued-msg");

    let map_va = aslr_heap_va + 0x1100;
    let group_va = aslr_heap_va + 0x1200;
    let hchan_va = aslr_heap_va + 0x1300;
    let chbuf_va = aslr_heap_va + 0x1400;

    // Slot 0: 8-byte malloc_header (ty_order_va), payload starts at +8
    write_u64(&mut go_heap, 0, ty_order_va);
    // ID string @ payload+0 = go_heap+8
    write_u64(&mut go_heap, 8, order_id_va);
    write_u64(&mut go_heap, 16, 8);
    // Tags *Map @ payload+16 = go_heap+24
    write_u64(&mut go_heap, 24, map_va);
    // Queue *hchan @ payload+24 = go_heap+32
    write_u64(&mut go_heap, 32, hchan_va);

    // Small SwissMap header at +0x1100
    write_u64(&mut go_heap, 0x1100, 1); // used = 1
    write_u64(&mut go_heap, 0x1110, group_va); // dirPtr = single group
    write_u64(&mut go_heap, 0x1118, 0); // dirLen = 0 (small map)

    // SwissMap group at +0x1200: ctrl[0] = 0x11 (h2 match), ctrl[1..8] = 0x80 (empty)
    go_heap[0x1200] = 0x11;
    go_heap[0x1201..0x1208].fill(0x80);
    // slot 0 key string at +0x1208, value string at +0x1208+16 = +0x1218
    write_u64(&mut go_heap, 0x1208, map_key_va);
    write_u64(&mut go_heap, 0x1210, 5);
    write_u64(&mut go_heap, 0x1218, map_val_va);
    write_u64(&mut go_heap, 0x1220, 8);

    // hchan at +0x1300
    write_u64(&mut go_heap, 0x1300, 1); // qcount = 1
    write_u64(&mut go_heap, 0x1308, 4); // dataqsiz = 4
    write_u64(&mut go_heap, 0x1310, chbuf_va); // buf
    write_u16(&mut go_heap, 0x1318, 16); // elemsize
    write_u32(&mut go_heap, 0x131c, 0); // closed = 0
    write_u64(&mut go_heap, 0x1328, ty_string_va); // elemtype
    write_u64(&mut go_heap, 0x1330, 1); // sendx = 1
    write_u64(&mut go_heap, 0x1338, 0); // recvx = 0
                                        // channel buffer slot 0 at +0x1400: string("queued-msg")
    write_u64(&mut go_heap, 0x1400, chan_msg_va);
    write_u64(&mut go_heap, 0x1408, 10);

    let core_bytes = build_synthetic_elf_core(&[
        SegSpec {
            vaddr: text_base,
            flags: 5,
            path: "/app/go_app",
            data: text_seg,
        },
        SegSpec {
            vaddr: types_base,
            flags: 4,
            path: "/app/go_app",
            data: rodata_seg,
        },
        SegSpec {
            vaddr: data_base,
            flags: 6,
            path: "/app/go_app",
            data: data_seg,
        },
        SegSpec {
            vaddr: aslr_heap_va,
            flags: 6,
            path: "",
            data: go_heap,
        },
    ]);
    let target = make_target(&td, "go126_synth.core", &core_bytes);
    let core = ElfCore::open(&target.core_path).unwrap();
    let ident = identify_runtime(&core);
    assert_eq!(ident.kind, "go");
    assert_eq!(ident.version.as_deref(), Some("go1.26.10"));
    assert_eq!(ident.routing_status, "selected");

    let res = analyze_target(&target);
    assert_ne!(res.status, "unsupported");
    assert!(
        res.runtime_objects
            .iter()
            .any(|o| o.object_kind == "go_value" && o.type_name == "main.Order"),
        "expected main.Order go_value in runtime_objects, got {:?}",
        res.runtime_objects
            .iter()
            .map(|o| (&o.object_kind, &o.type_name))
            .collect::<Vec<_>>()
    );
    assert!(
        res.runtime_objects
            .iter()
            .any(|o| o.object_kind == "go_value" && o.type_name == "map[string]string"),
        "expected promoted SwissMap go_value"
    );
    assert!(
        res.runtime_objects
            .iter()
            .any(|o| o.object_kind == "go_value" && o.type_name.contains("chan string")),
        "expected hchan go_value"
    );
    let rec_dump = serde_json::to_string(&res.records).unwrap();
    assert!(
        rec_dump.contains("ORD-9001"),
        "expected ORD-9001 in records"
    );
    assert!(
        rec_dump.contains("exfil-gw"),
        "expected exfil-gw in SwissMap records"
    );
    assert!(
        rec_dump.contains("queued-msg"),
        "expected queued-msg in hchan records"
    );
    let _ = mod_va;

    // Part 2: Compiler-emitted Go 1.26.10 ELF (`go_order_12610`) if present on D:
    let real_bin = PathBuf::from(
        r"D:\BoB\Project\KKudroK\experiments\advanced_slides_full_20261114\assets\go_order_12610",
    );
    if real_bin.exists() {
        let elf = fs::read(&real_bin).unwrap();
        let phoff = u64::from_le_bytes(elf[32..40].try_into().unwrap()) as usize;
        let phentsize = u16::from_le_bytes(elf[54..56].try_into().unwrap()) as usize;
        let phnum = u16::from_le_bytes(elf[56..58].try_into().unwrap()) as usize;
        let mut specs = Vec::new();
        for idx in 0..phnum {
            let p = phoff + idx * phentsize;
            let p_type = u32::from_le_bytes(elf[p..p + 4].try_into().unwrap());
            if p_type != 1 {
                continue;
            }
            let p_flags = u32::from_le_bytes(elf[p + 4..p + 8].try_into().unwrap());
            let p_offset = u64::from_le_bytes(elf[p + 8..p + 16].try_into().unwrap()) as usize;
            let p_vaddr = u64::from_le_bytes(elf[p + 16..p + 24].try_into().unwrap());
            let p_filesz = u64::from_le_bytes(elf[p + 32..p + 40].try_into().unwrap()) as usize;
            let p_memsz = u64::from_le_bytes(elf[p + 40..p + 48].try_into().unwrap()) as usize;
            let mut seg_data = vec![0u8; p_memsz];
            let copy_len = p_filesz
                .min(elf.len().saturating_sub(p_offset))
                .min(p_memsz);
            seg_data[..copy_len].copy_from_slice(&elf[p_offset..p_offset + copy_len]);
            specs.push(SegSpec {
                vaddr: p_vaddr,
                flags: p_flags,
                path: "/app/go_order_12610",
                data: seg_data,
            });
        }

        // Inject one real `main.Order` (`0x49fd00`) + `map[string]*main.Order` (`0x495aa0`) into an ASLR mspan.
        let rw_seg = specs.iter_mut().find(|s| (s.flags & 2) != 0).unwrap();
        let rw_base = rw_seg.vaddr;
        let inject_off = rw_seg.data.len().saturating_sub(0x2000) & !7;
        let span_va = rw_base + inject_off as u64 + 0x100;
        let heap_va: u64 = 0x0290_0000_0000;
        // Slice header in .bss -> 1-element array -> mspan
        write_u64(
            &mut rw_seg.data,
            inject_off,
            rw_base + inject_off as u64 + 0x20,
        );
        write_u64(&mut rw_seg.data, inject_off + 8, 1);
        write_u64(&mut rw_seg.data, inject_off + 16, 1);
        write_u64(&mut rw_seg.data, inject_off + 0x20, span_va);
        let mo = inject_off + 0x100;
        write_u64(&mut rw_seg.data, mo + 24, heap_va); // startAddr
        write_u64(&mut rw_seg.data, mo + 32, 1); // npages = 1
        write_u16(&mut rw_seg.data, mo + 48, 1); // freeindex = 1
        write_u16(&mut rw_seg.data, mo + 50, 10); // nelems = 10
        rw_seg.data[mo + 98] = 30 << 1; // spanclass
        rw_seg.data[mo + 99] = 1; // state = mSpanInUse
        rw_seg.data[mo + 101] = 0; // user_arena = 0
        write_u64(&mut rw_seg.data, mo + 104, 768); // elemsize = 768
        write_u64(&mut rw_seg.data, mo + 112, heap_va + 7680);

        let mut heap = vec![0u8; 0x2000];
        let real_ty_order: u64 = 0x49_fd00;
        let real_ty_str_ptr_order_elem: u64 = 0x49_3620;
        write_u64(&mut heap, 0, real_ty_order); // malloc_header
        heap[0x1000..0x1009].copy_from_slice(b"REAL-ORD1");
        heap[0x1010..0x1019].copy_from_slice(b"alice-bob");
        heap[0x1020..0x1024].copy_from_slice(b"OPEN");
        // Order fields at payload = heap_va + 8
        write_u64(&mut heap, 8, heap_va + 0x1000); // ID.ptr
        write_u64(&mut heap, 16, 9); // ID.len
        write_u64(&mut heap, 24, heap_va + 0x1010); // Customer.ptr
        write_u64(&mut heap, 32, 9); // Customer.len
        write_u64(&mut heap, 40, heap_va + 0x1020); // Status.ptr
        write_u64(&mut heap, 48, 4); // Status.len
        write_u64(&mut heap, 56, 777); // Total = 777
        write_u64(&mut heap, 64, heap_va + 0x1100); // ByID *Map
        write_u64(&mut heap, 72, heap_va + 0x1300); // Pending *hchan
                                                    // SwissMap at +0x1100 (gsz=200, slotSz=24, elemOff=16): key=string, val=*main.Order
        write_u64(&mut heap, 0x1100, 1);
        write_u64(&mut heap, 0x1110, heap_va + 0x1200);
        write_u64(&mut heap, 0x1118, 0);
        heap[0x1200] = 0x22;
        heap[0x1201..0x1208].fill(0x80);
        write_u64(&mut heap, 0x1208, heap_va + 0x1000);
        write_u64(&mut heap, 0x1210, 9);
        write_u64(&mut heap, 0x1218, heap_va + 8); // *main.Order -> Order payload
                                                   // hchan at +0x1300: elemtype = *main.Order (0x493620), qcount=1, dataqsiz=2
        write_u64(&mut heap, 0x1300, 1);
        write_u64(&mut heap, 0x1308, 2);
        write_u64(&mut heap, 0x1310, heap_va + 0x1400);
        write_u16(&mut heap, 0x1318, 8);
        write_u64(&mut heap, 0x1328, real_ty_str_ptr_order_elem);
        write_u64(&mut heap, 0x1330, 1);
        write_u64(&mut heap, 0x1400, heap_va + 8);

        specs.push(SegSpec {
            vaddr: heap_va,
            flags: 6,
            path: "",
            data: heap,
        });

        let td2 = TempDir::new("go126_real");
        let core2_bytes = build_synthetic_elf_core(&specs);
        let target2 = make_target(&td2, "go_order_12610.core", &core2_bytes);
        let res2 = analyze_target(&target2);
        assert_eq!(res2.runtime, "go");
        assert_ne!(res2.status, "unsupported");
        assert!(
            res2.runtime_objects
                .iter()
                .any(|o| o.object_kind == "go_value" && o.type_name == "main.Order"),
            "expected main.Order from real go_order_12610 ELF descriptors, got {:?}",
            res2.runtime_objects
                .iter()
                .map(|o| (&o.object_kind, &o.type_name))
                .collect::<Vec<_>>()
        );
        let rec2 = serde_json::to_string(&res2.records).unwrap();
        assert!(
            rec2.contains("REAL-ORD1"),
            "expected REAL-ORD1 decoded from real descriptors"
        );
        assert!(
            rec2.contains("alice-bob"),
            "expected alice-bob decoded from real descriptors"
        );
    }
}

#[test]
fn pseudocode_lifter_materializes_deep_straight_line_arithmetic_without_oom() {
    // 100 chained iterations of cross-register arithmetic + scaled lea in one basic block
    // without intermediate branches previously grew Expr::text as O(2^n) until OOM.
    let mut code = Vec::with_capacity(100 * 10 + 1);
    for _ in 0..100 {
        code.extend_from_slice(&[0x48, 0x01, 0xc8]); // add rax, rcx
        code.extend_from_slice(&[0x48, 0x31, 0xc1]); // xor rcx, rax
        code.extend_from_slice(&[0x48, 0x8d, 0x04, 0x48]); // lea rax, [rax + rcx*2]
    }
    code.push(0xc3); // ret

    let core_bytes = build_synthetic_elf_core(&[SegSpec {
        vaddr: 0x400_000,
        flags: 5,
        path: "/app/sample_bin",
        data: code.clone(),
    }]);
    let td = TempDir::new("deep_expr_bound");
    let core_path = td.path.join("deep.core");
    fs::write(&core_path, &core_bytes).unwrap();
    let core = ElfCore::open(&core_path).unwrap();

    let mut ctx = rrudrok_core::elf_image::ElfAnalysisContext::build(&core);
    ctx.functions.push((
        0x400_000,
        0x400_000 + code.len() as u64,
        "unrolled_hash_block".to_string(),
        "/app/sample_bin".to_string(),
    ));

    let report = rrudrok_runtime::code_recon::reconstruct_code(&core, &ctx, false, &[]);
    assert_eq!(report.functions.len(), 1);
    assert!(report.functions[0].rust_view.is_none());
    let rust_report = rrudrok_runtime::code_recon::reconstruct_code(&core, &ctx, true, &[]);
    let rust_view = rust_report.functions[0].rust_view.as_ref().unwrap();
    assert!(
        rust_report.functions[0].pseudocode.is_none(),
        "Rust must not emit a C body"
    );
    assert!(rust_view.complete);
    assert_eq!(rust_view.total_instructions, 301);
    assert!(rust_view.text.contains("pub unsafe fn reconstructed_"));
    assert!(
        rust_view.text.len() < 200_000,
        "Rust output must remain linear in instructions"
    );
    let pseudo = report.functions[0]
        .pseudocode
        .as_ref()
        .expect("expected structured pseudocode");
    assert_eq!(pseudo.mode, "structured");
    assert!(
        pseudo.text.contains("rax = "),
        "expected materialized rax assignment in bounded pseudocode"
    );
    assert!(
        pseudo.text.len() < 65_536,
        "expected bounded pseudocode output, got {} bytes",
        pseudo.text.len()
    );
}

#[test]
fn rust_source_selection_keeps_external_native_frames_in_the_existing_path() {
    let td = TempDir::new("rust_native_scope");
    let code = vec![0xb8, 7, 0, 0, 0, 0xc3];
    let bytes = build_synthetic_elf_core(&[
        SegSpec {
            vaddr: 0x400000,
            flags: 5,
            path: "/app/rust_main",
            data: code.clone(),
        },
        SegSpec {
            vaddr: 0x500000,
            flags: 5,
            path: "/lib/libc.so.6",
            data: code.clone(),
        },
    ]);
    let target = make_target(&td, "mixed.core", &bytes);
    let core = ElfCore::open(&target.core_path).unwrap();
    let mut ctx = rrudrok_core::elf_image::ElfAnalysisContext::build(&core);
    ctx.functions = vec![
        (
            0x400000,
            0x400006,
            "sub_400000".into(),
            "/app/rust_main".into(),
        ),
        (
            0x500000,
            0x500006,
            "libc_frame".into(),
            "/lib/libc.so.6".into(),
        ),
    ];
    let native = rrudrok_runtime::code_recon::reconstruct_code(&core, &ctx, false, &[0x500000]);
    let rust = rrudrok_runtime::code_recon::reconstruct_code(&core, &ctx, true, &[0x500000]);
    assert_eq!(rust.functions.len(), 2);
    assert!(rust.functions[0].rust_view.is_some());
    assert!(rust.functions[0].pseudocode.is_none());
    assert!(rust.functions[1].rust_view.is_none());
    assert_eq!(
        serde_json::to_value(&native.functions[1].pseudocode).unwrap(),
        serde_json::to_value(&rust.functions[1].pseudocode).unwrap()
    );

    // A shared Rust function can have an already demangled frame display name.
    ctx.symbols_by_addr.insert(
        0x500000,
        rrudrok_core::elf_image::SymbolInfo {
            addr: 0x500000,
            size: 6,
            raw_name: "_ZN4demo3run17h0123456789abcdefE".into(),
            name: "demo::run".into(),
            image_path: "/lib/librust_plugin.so".into(),
            is_plt: false,
            is_func: true,
        },
    );
    let shared = rrudrok_runtime::code_recon::reconstruct_code(&core, &ctx, true, &[0x500000]);
    assert!(shared.functions[1].rust_view.is_some());
    assert!(shared.functions[1].pseudocode.is_none());
    ctx.symbols_by_addr.get_mut(&0x500000).unwrap().is_plt = true;
    let plt = rrudrok_runtime::code_recon::reconstruct_code(&core, &ctx, true, &[0x500000]);
    assert!(plt.functions[1].rust_view.is_none());
    assert!(plt.functions[1].pseudocode.is_some());
}

#[test]
fn inspect_elf_bytes_and_reconstruct_elf_image_handle_valid_vs_spoofed() {
    use rrudrok_core::elf_core::{inspect_elf_bytes, ElfByteClassification};
    use rrudrok_runtime::reconstruct_elf_image_bytes;

    // 1. Plain non-ELF and spoofed ELF magic payloads
    assert_eq!(
        inspect_elf_bytes(b"hello world"),
        ElfByteClassification::NonElf
    );
    match inspect_elf_bytes(b"\x7fELF\n#!/bin/sh\necho payload_only_test\n") {
        ElfByteClassification::ElfMagicPayloadOnly { printable_runs, .. } => {
            assert!(
                printable_runs
                    .iter()
                    .any(|r| r.contains("payload_only_test")),
                "expected printable run extraction from spoofed ELF bytes"
            );
        }
        other => panic!("expected ElfMagicPayloadOnly, got {other:?}"),
    }

    // 2. Minimal valid ELF64 ET_EXEC x86-64 image with PT_LOAD + .symtab + .strtab
    let mut img = vec![0u8; 512];
    let text_off = 0x80usize;
    let text_vaddr = 0x400_080u64;
    // x86-64: push rbp; mov rbp, rsp; mov eax, 42; pop rbp; ret
    let code = [
        0x55u8, 0x48, 0x89, 0xe5, 0xb8, 0x2a, 0x00, 0x00, 0x00, 0x5d, 0xc3,
    ];
    img[text_off..text_off + code.len()].copy_from_slice(&code);

    let strtab_off = 0xa0usize;
    let strtab = b"\0drift_entry\0";
    img[strtab_off..strtab_off + strtab.len()].copy_from_slice(strtab);

    let symtab_off = 0xc0usize;
    // Elf64_Sym[0] (24B null) + Elf64_Sym[1] (`drift_entry`, STT_FUNC=2, st_shndx=1)
    let sym1 = symtab_off + 24;
    img[sym1..sym1 + 4].copy_from_slice(&1u32.to_le_bytes()); // st_name
    img[sym1 + 4] = (1 << 4) | 2; // STB_GLOBAL | STT_FUNC
    img[sym1 + 6..sym1 + 8].copy_from_slice(&1u16.to_le_bytes()); // st_shndx
    img[sym1 + 8..sym1 + 16].copy_from_slice(&text_vaddr.to_le_bytes()); // st_value
    img[sym1 + 16..sym1 + 24].copy_from_slice(&(code.len() as u64).to_le_bytes()); // st_size

    // 3 Section headers at offset 0x100: [0] SHT_NULL, [1] SHT_STRTAB, [2] SHT_SYMTAB
    let shoff = 0x100usize;
    // [1] SHT_STRTAB (sh_type=3)
    let sh1 = shoff + 64;
    img[sh1 + 4..sh1 + 8].copy_from_slice(&3u32.to_le_bytes());
    img[sh1 + 24..sh1 + 32].copy_from_slice(&(strtab_off as u64).to_le_bytes());
    img[sh1 + 32..sh1 + 40].copy_from_slice(&(strtab.len() as u64).to_le_bytes());
    // [2] SHT_SYMTAB (sh_type=2, sh_link=1, sh_entsize=24)
    let sh2 = shoff + 128;
    img[sh2 + 4..sh2 + 8].copy_from_slice(&2u32.to_le_bytes());
    img[sh2 + 24..sh2 + 32].copy_from_slice(&(symtab_off as u64).to_le_bytes());
    img[sh2 + 32..sh2 + 40].copy_from_slice(&(48u64).to_le_bytes());
    img[sh2 + 40..sh2 + 44].copy_from_slice(&1u32.to_le_bytes());
    img[sh2 + 56..sh2 + 64].copy_from_slice(&24u64.to_le_bytes());

    // Program header at 64 (56 bytes): PT_LOAD covering [0..0x200] -> vaddr 0x400_000
    let phoff = 64usize;
    img[phoff..phoff + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    img[phoff + 4..phoff + 8].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
    img[phoff + 8..phoff + 16].copy_from_slice(&0u64.to_le_bytes()); // p_offset
    img[phoff + 16..phoff + 24].copy_from_slice(&0x400_000u64.to_le_bytes()); // p_vaddr
    let img_len = img.len() as u64;
    img[phoff + 32..phoff + 40].copy_from_slice(&img_len.to_le_bytes()); // p_filesz
    img[phoff + 40..phoff + 48].copy_from_slice(&img_len.to_le_bytes()); // p_memsz

    // ELF64 header
    img[0..4].copy_from_slice(b"\x7fELF");
    img[4] = 2; // ELFCLASS64
    img[5] = 1; // ELFDATA2LSB
    img[6] = 1; // EV_CURRENT
    img[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    img[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    img[20..24].copy_from_slice(&1u32.to_le_bytes());
    img[24..32].copy_from_slice(&text_vaddr.to_le_bytes()); // e_entry
    img[32..40].copy_from_slice(&(phoff as u64).to_le_bytes()); // e_phoff
    img[40..48].copy_from_slice(&(shoff as u64).to_le_bytes()); // e_shoff
    img[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    img[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    img[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
    img[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
    img[60..62].copy_from_slice(&3u16.to_le_bytes()); // e_shnum

    match inspect_elf_bytes(&img) {
        ElfByteClassification::ValidElf64X86_64 {
            e_type,
            e_entry,
            phnum,
            shnum,
        } => {
            assert_eq!(e_type, 2);
            assert_eq!(e_entry, text_vaddr);
            assert_eq!(phnum, 1);
            assert_eq!(shnum, 3);
        }
        other => panic!("expected ValidElf64X86_64, got {other:?}"),
    }

    let recon =
        reconstruct_elf_image_bytes("lime:primary", "kernel_drift:test1", "/tmp/drift_bin", &img)
            .unwrap()
            .expect("expected ELF reconstruction output");
    assert_eq!(recon.engine, "kernel_elf");
    assert!(
        !recon.code_units.is_empty(),
        "expected at least 1 code unit from .symtab fallback"
    );
    assert!(
        recon
            .code_units
            .iter()
            .any(|u| u.name.contains("drift_entry")),
        "expected `drift_entry` unit from .symtab fallback, got {:?}",
        recon.code_units.iter().map(|u| &u.name).collect::<Vec<_>>()
    );
}

#[test]
fn core_scan_decodes_k8s_jwt_and_filters_http_printf_templates() {
    use rrudrok_runtime::core_scan::{scan_elf_core_generic, try_decode_jwt};

    // URL-safe base64 header {"alg":"RS256"} -> eyJhbGciOiJSUzI1NiJ9
    // Claims: {"iss":"kubernetes/serviceaccount","kubernetes.io":{"namespace":"prod","pod":{"name":"web-1","uid":"uid-abc"},"serviceaccount":{"name":"api-sa"}},"exp":1900000000}
    // {"alg":"RS256"} = e y J h b G c i O i J S U z I 1 N i J 9
    // Let's encode cleanly using standard base64url alphabet manually:
    fn b64url(raw: &[u8]) -> String {
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut s = String::new();
        for chunk in raw.chunks(3) {
            let b0 = chunk[0] as u32;
            let b1 = *chunk.get(1).unwrap_or(&0) as u32;
            let b2 = *chunk.get(2).unwrap_or(&0) as u32;
            let n = (b0 << 16) | (b1 << 8) | b2;
            s.push(T[((n >> 18) & 63) as usize] as char);
            s.push(T[((n >> 12) & 63) as usize] as char);
            if chunk.len() > 1 {
                s.push(T[((n >> 6) & 63) as usize] as char);
            }
            if chunk.len() > 2 {
                s.push(T[(n & 63) as usize] as char);
            }
        }
        s
    }

    let hdr = b64url(br#"{"alg":"RS256"}"#);
    let pay = b64url(
        br#"{"iss":"kubernetes/serviceaccount","kubernetes.io":{"namespace":"prod","pod":{"name":"web-1","uid":"uid-abc"},"serviceaccount":{"name":"api-sa"}},"exp":1900000000}"#,
    );
    let jwt = format!("{hdr}.{pay}.sigbytes123456");

    let decoded = try_decode_jwt(&jwt, "unit_test", Some(0x5000), "[anon]")
        .expect("expected JWT claims decode");
    assert_eq!(decoded.k8s_namespace.as_deref(), Some("prod"));
    assert_eq!(decoded.k8s_pod_name.as_deref(), Some("web-1"));
    assert_eq!(decoded.k8s_pod_uid.as_deref(), Some("uid-abc"));
    assert_eq!(decoded.k8s_serviceaccount.as_deref(), Some("api-sa"));
    assert_eq!(decoded.exp, Some(1900000000));

    let mut rw_data = Vec::new();
    rw_data.extend_from_slice(b"POST /collect HTTP/1.1\r\nHost: 10.244.2.9:8080\r\nX-Request-ID: EXPLOIT-REQ-001\r\n\r\n{\"ok\":true}\0");
    rw_data.extend_from_slice(b"POST %s HTTP/1.1\r\nHost: %s\r\n\0");
    rw_data.extend_from_slice(
        format!("Bearer {jwt}\0API_TOKEN=supersecret123\0API_TOKEN=%s\0").as_bytes(),
    );

    rw_data.extend_from_slice(b"GET /health HTTP/1.1\r\n\0GET / HTTP/1.0\r\n\0");
    rw_data.extend_from_slice(b"{\"x\":1}\0{\n\"sample\":\"district\"\n}\0");
    rw_data.extend_from_slice(b"FORGET /embedded HTTP/1.1\r\n\0GET /%s HTTP/1.1\r\n\0");
    rw_data.extend_from_slice(
        b"HTTP/1.1 200 OK\r\nServer: BaseHTTP/0.6\r\nContent-Length: 2\r\n\r\n%s\0",
    );
    let core_bytes = build_synthetic_elf_core(&[SegSpec {
        vaddr: 0x600_000,
        flags: 6, // PF_R | PF_W
        path: "[heap]",
        data: rw_data,
    }]);
    let td = TempDir::new("core_scan_http_jwt");
    let core_path = td.path.join("scan.core");
    fs::write(&core_path, &core_bytes).unwrap();
    let core = ElfCore::open(&core_path).unwrap();

    let scan = scan_elf_core_generic(&core);
    assert!(!scan
        .session_hits
        .iter()
        .any(|h| matches!(h.path_or_uri.as_deref(), Some("/embedded" | "/%s"))));
    assert!(scan
        .session_hits
        .iter()
        .any(|h| h.direction == "response" && h.preview_utf8.ends_with("%s")));
    for path in ["/health", "/"] {
        assert!(scan
            .session_hits
            .iter()
            .any(|h| h.path_or_uri.as_deref() == Some(path) && h.direction == "request_line"));
    }
    for key in ["x", "sample"] {
        assert!(scan.session_hits.iter().any(|h| h.protocol == "json"
            && serde_json::from_str::<serde_json::Value>(&h.preview_utf8)
                .ok()
                .is_some_and(|v| v.get(key).is_some())));
    }
    assert!(
        scan.jwts
            .iter()
            .any(|j| j.k8s_serviceaccount.as_deref() == Some("api-sa")),
        "expected K8s SA JWT in generic scan"
    );
    assert!(
        scan.session_hits.iter().any(|h| {
            h.method_or_status.as_deref() == Some("POST")
                && h.path_or_uri.as_deref() == Some("/collect")
                && h.correlation_ids.contains(&"EXPLOIT-REQ-001".to_string())
        }),
        "expected real HTTP POST /collect hit with EXPLOIT-REQ-001"
    );
    assert!(
        !scan
            .session_hits
            .iter()
            .any(|h| h.preview_utf8.contains("POST %s")),
        "printf HTTP template must be filtered out"
    );
    assert!(
        !scan.secret_kvs.iter().any(|kv| kv.value == "%s"),
        "printf format secret template must be filtered out"
    );
}
#[test]
fn correlation_candidates_accept_arbitrary_request_ids_without_fixture_names() {
    use rrudrok_runtime::core_scan::extract_correlation_ids;
    let ids = extract_correlation_ids(
        "X-Request-ID: checkout-781239\n{\"trace_id\":\"a92bc7\"}\nvalue=PAYMENT_VALUE_48291",
    );
    assert_eq!(
        ids,
        vec!["checkout-781239", "a92bc7", "PAYMENT_VALUE_48291"]
    );
    assert!(extract_correlation_ids("runtime.stack-grow linux-vdso std::vector").is_empty());
    assert!(extract_correlation_ids("BILLING_SERVICE_PORT_18443_TCP_ADDR=10.0.0.1").is_empty());
}

#[test]
fn environment_jwt_evidence_points_to_value_and_preserves_assignment_address() {
    let token="eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJzeXN0ZW06c2VydmljZWFjY291bnQ6dGVhbTpyZWFkZXIifQ.c2lnbmF0dXJl";
    let mut stack = vec![0u8; 32];
    stack.extend_from_slice(format!("SA_TOKEN={token}\0").as_bytes());
    let bytes = build_synthetic_elf_core(&[SegSpec {
        vaddr: 0x700000,
        flags: 6,
        path: "[stack]",
        data: stack,
    }]);
    let td = TempDir::new("env_jwt_address");
    let path = td.path.join("env.core");
    fs::write(&path, bytes).unwrap();
    let core = ElfCore::open(&path).unwrap();
    let scan = rrudrok_runtime::core_scan::scan_elf_core_generic(&core);
    let env = scan.env_vars.iter().find(|e| e.name == "SA_TOKEN").unwrap();
    assert_eq!(env.va, 0x700020);
    let hit = scan
        .jwts
        .iter()
        .find(|j| j.source_kind == "process_environ")
        .unwrap();
    assert_eq!(hit.va, Some(0x700029));
    assert_eq!(
        core.read_virt(hit.va.unwrap(), token.len()).unwrap(),
        token.as_bytes()
    );
}

#[test]
fn go_bss_global_small_span_key_and_file_recovery() {
    fn write_u16(buf: &mut [u8], off: usize, v: u16) {
        buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
    }
    fn write_u32(buf: &mut [u8], off: usize, v: u32) {
        buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn write_i32(buf: &mut [u8], off: usize, v: i32) {
        buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn write_u64(buf: &mut [u8], off: usize, v: u64) {
        buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }
    fn write_abi_name(buf: &mut [u8], off: usize, exported: bool, s: &str) {
        buf[off] = u8::from(exported);
        buf[off + 1] = s.len() as u8;
        buf[off + 2..off + 2 + s.len()].copy_from_slice(s.as_bytes());
    }
    #[allow(clippy::too_many_arguments)]
    fn write_abi_type_hdr(
        buf: &mut [u8],
        off: usize,
        size: u64,
        ptr_bytes: u64,
        tflag: u8,
        align: u8,
        kind: u8,
        str_off: u32,
    ) {
        write_u64(buf, off, size);
        write_u64(buf, off + 8, ptr_bytes);
        buf[off + 20] = tflag;
        buf[off + 21] = align;
        buf[off + 22] = align;
        buf[off + 23] = kind;
        write_u32(buf, off + 40, str_off);
    }

    let td = TempDir::new("go126_bss_small_span");
    let text_base: u64 = 0x40_0000;
    let types_base: u64 = 0x48_0000;
    let data_base: u64 = 0x54_0000;
    let aslr_heap_va: u64 = 0x02a0_0000_0000;

    let mut text_seg = vec![0u8; 0x1000];
    text_seg[0x100..0x10e].copy_from_slice(b"\xff Go buildinf:");
    text_seg[0x10e] = 8; // ptrSize = 8
    text_seg[0x10f] = 2; // flags = 2 (inline varint)
    text_seg[0x120] = 9; // len("go1.26.10")
    text_seg[0x121..0x12a].copy_from_slice(b"go1.26.10");
    text_seg[0x12a] = 0;

    let mut rodata_seg = vec![0u8; 0x2000];
    let mut name_cursor = 0x0100usize;
    let mut alloc_name = |exported: bool, s: &str| -> (usize, u64) {
        let off = name_cursor;
        write_abi_name(&mut rodata_seg, off, exported, s);
        name_cursor += 2 + s.len() + 2;
        name_cursor = (name_cursor + 7) & !7;
        (off, types_base + off as u64)
    };

    let (sn_u8_off, _) = alloc_name(true, "uint8");
    let (sn_int_off, _) = alloc_name(true, "int");
    let (sn_str_off, _) = alloc_name(true, "string");
    let (sn_arr32_off, _) = alloc_name(false, "[32]uint8");
    let (sn_arr12_off, _) = alloc_name(false, "[12]uint8");
    let (sn_pollfd_off, _) = alloc_name(true, "poll.FD");
    let (sn_osfile_in_off, _) = alloc_name(true, "os.file");
    let (sn_ptr_osfile_in_off, _) = alloc_name(false, "*os.file");
    let (sn_osfile_off, _) = alloc_name(true, "os.File");
    let (sn_ptr_osfile_off, _) = alloc_name(false, "*os.File");
    let (sn_state_off, _) = alloc_name(true, "main.EncryptionState");

    let (_, fn_sysfd_va) = alloc_name(true, "Sysfd");
    let (_, fn_pfd_va) = alloc_name(false, "pfd");
    let (_, fn_name_va) = alloc_name(false, "name");
    let (_, fn_file_va) = alloc_name(false, "file");
    let (_, fn_key_va) = alloc_name(true, "Key");
    let (_, fn_holdfile_va) = alloc_name(true, "HoldFile");
    let (_, fn_nonce_va) = alloc_name(true, "Nonce");

    let ty_u8_off = 0x0500usize;
    let ty_int_off = 0x0540usize;
    let ty_str_off = 0x0580usize;
    let ty_arr32_off = 0x05c0usize;
    let ty_arr12_off = 0x0620usize;
    let ty_pollfd_off = 0x0680usize;
    let ty_osfile_in_off = 0x0700usize;
    let ty_ptr_osfile_in_off = 0x0780usize;
    let ty_osfile_off = 0x07c0usize;
    let ty_ptr_osfile_off = 0x0840usize;
    let ty_state_off = 0x0880usize;

    write_abi_type_hdr(
        &mut rodata_seg,
        ty_u8_off,
        1,
        0,
        0x04,
        1,
        8,
        sn_u8_off as u32,
    );
    write_abi_type_hdr(
        &mut rodata_seg,
        ty_int_off,
        8,
        0,
        0x04,
        8,
        2,
        sn_int_off as u32,
    );
    write_abi_type_hdr(
        &mut rodata_seg,
        ty_str_off,
        16,
        8,
        0x04,
        8,
        24,
        sn_str_off as u32,
    );

    // [32]uint8 and [12]uint8 (ArrayType: elem @ +48, len @ +64)
    write_abi_type_hdr(
        &mut rodata_seg,
        ty_arr32_off,
        32,
        0,
        0x04,
        1,
        17,
        sn_arr32_off as u32,
    );
    write_u64(
        &mut rodata_seg,
        ty_arr32_off + 48,
        types_base + ty_u8_off as u64,
    );
    write_u64(&mut rodata_seg, ty_arr32_off + 64, 32);

    write_abi_type_hdr(
        &mut rodata_seg,
        ty_arr12_off,
        12,
        0,
        0x04,
        1,
        17,
        sn_arr12_off as u32,
    );
    write_u64(
        &mut rodata_seg,
        ty_arr12_off + 48,
        types_base + ty_u8_off as u64,
    );
    write_u64(&mut rodata_seg, ty_arr12_off + 64, 12);

    // StructFields array table starting at +0x0a00 (24 bytes per field)
    let f_pollfd_off = 0x0a00usize;
    write_u64(&mut rodata_seg, f_pollfd_off, fn_sysfd_va);
    write_u64(
        &mut rodata_seg,
        f_pollfd_off + 8,
        types_base + ty_int_off as u64,
    );
    write_u64(&mut rodata_seg, f_pollfd_off + 16, 0);

    write_abi_type_hdr(
        &mut rodata_seg,
        ty_pollfd_off,
        24,
        0,
        0x04,
        8,
        25,
        sn_pollfd_off as u32,
    );
    write_u64(
        &mut rodata_seg,
        ty_pollfd_off + 56,
        types_base + f_pollfd_off as u64,
    );
    write_u64(&mut rodata_seg, ty_pollfd_off + 64, 1);

    let f_osfile_in_off = 0x0a40usize;
    write_u64(&mut rodata_seg, f_osfile_in_off, fn_pfd_va);
    write_u64(
        &mut rodata_seg,
        f_osfile_in_off + 8,
        types_base + ty_pollfd_off as u64,
    );
    write_u64(&mut rodata_seg, f_osfile_in_off + 16, 0);
    write_u64(&mut rodata_seg, f_osfile_in_off + 24, fn_name_va);
    write_u64(
        &mut rodata_seg,
        f_osfile_in_off + 32,
        types_base + ty_str_off as u64,
    );
    write_u64(&mut rodata_seg, f_osfile_in_off + 40, 24);

    write_abi_type_hdr(
        &mut rodata_seg,
        ty_osfile_in_off,
        48,
        32,
        0x04,
        8,
        25,
        sn_osfile_in_off as u32,
    );
    write_u64(
        &mut rodata_seg,
        ty_osfile_in_off + 56,
        types_base + f_osfile_in_off as u64,
    );
    write_u64(&mut rodata_seg, ty_osfile_in_off + 64, 2);

    write_abi_type_hdr(
        &mut rodata_seg,
        ty_ptr_osfile_in_off,
        8,
        8,
        0x04,
        8,
        22,
        sn_ptr_osfile_in_off as u32,
    );
    write_u64(
        &mut rodata_seg,
        ty_ptr_osfile_in_off + 48,
        types_base + ty_osfile_in_off as u64,
    );

    let f_osfile_off = 0x0a90usize;
    write_u64(&mut rodata_seg, f_osfile_off, fn_file_va);
    write_u64(
        &mut rodata_seg,
        f_osfile_off + 8,
        types_base + ty_ptr_osfile_in_off as u64,
    );
    write_u64(&mut rodata_seg, f_osfile_off + 16, 0);

    write_abi_type_hdr(
        &mut rodata_seg,
        ty_osfile_off,
        8,
        8,
        0x04,
        8,
        25,
        sn_osfile_off as u32,
    );
    write_u64(
        &mut rodata_seg,
        ty_osfile_off + 56,
        types_base + f_osfile_off as u64,
    );
    write_u64(&mut rodata_seg, ty_osfile_off + 64, 1);

    write_abi_type_hdr(
        &mut rodata_seg,
        ty_ptr_osfile_off,
        8,
        8,
        0x04,
        8,
        22,
        sn_ptr_osfile_off as u32,
    );
    write_u64(
        &mut rodata_seg,
        ty_ptr_osfile_off + 48,
        types_base + ty_osfile_off as u64,
    );

    let f_state_off = 0x0ac0usize;
    write_u64(&mut rodata_seg, f_state_off, fn_key_va);
    write_u64(
        &mut rodata_seg,
        f_state_off + 8,
        types_base + ty_arr32_off as u64,
    );
    write_u64(&mut rodata_seg, f_state_off + 16, 0);
    write_u64(&mut rodata_seg, f_state_off + 24, fn_holdfile_va);
    write_u64(
        &mut rodata_seg,
        f_state_off + 32,
        types_base + ty_ptr_osfile_off as u64,
    );
    write_u64(&mut rodata_seg, f_state_off + 40, 32);
    write_u64(&mut rodata_seg, f_state_off + 48, fn_nonce_va);
    write_u64(
        &mut rodata_seg,
        f_state_off + 56,
        types_base + ty_arr12_off as u64,
    );
    write_u64(&mut rodata_seg, f_state_off + 64, 40);

    let ty_state_va = types_base + ty_state_off as u64;
    write_abi_type_hdr(
        &mut rodata_seg,
        ty_state_off,
        88,
        40,
        0x04,
        8,
        25,
        sn_state_off as u32,
    );
    write_u64(
        &mut rodata_seg,
        ty_state_off + 56,
        types_base + f_state_off as u64,
    );
    write_u64(&mut rodata_seg, ty_state_off + 64, 3);

    // typelinks array at +0x0f00
    let typelinks = [
        ty_u8_off,
        ty_int_off,
        ty_str_off,
        ty_arr32_off,
        ty_arr12_off,
        ty_pollfd_off,
        ty_osfile_in_off,
        ty_ptr_osfile_in_off,
        ty_osfile_off,
        ty_ptr_osfile_off,
        ty_state_off,
    ];
    let typelinks_off = 0x0f00usize;
    for (idx, &t_off) in typelinks.iter().enumerate() {
        write_i32(&mut rodata_seg, typelinks_off + idx * 4, t_off as i32);
    }

    // Minimal go1.26 pcHeader at +0x1000 with main.initAndHold (0x40_0200) + runtime.newobject (0x40_0300)
    let pch_off = 0x1000usize;
    let pch_va = types_base + pch_off as u64;
    rodata_seg[pch_off..pch_off + 8]
        .copy_from_slice(&[0xf1, 0xff, 0xff, 0xff, 0x00, 0x00, 0x01, 0x08]);
    write_u64(&mut rodata_seg, pch_off + 8, 2); // nfunc = 2
    write_u64(&mut rodata_seg, pch_off + 32, 0x100); // funcnameOffset
    write_u64(&mut rodata_seg, pch_off + 56, 0x140); // pctabOffset
    write_u64(&mut rodata_seg, pch_off + 64, 0x180); // pclnOffset
    rodata_seg[pch_off + 0x100..pch_off + 0x111].copy_from_slice(b"main.initAndHold\0");
    rodata_seg[pch_off + 0x111..pch_off + 0x123].copy_from_slice(b"runtime.newobject\0");
    // ftab[0] = (0x00, 0x30), ftab[1] = (0x100, 0x60), ftab[2] = (0x120, 0)
    write_u32(&mut rodata_seg, pch_off + 0x180, 0);
    write_u32(&mut rodata_seg, pch_off + 0x184, 0x30);
    write_u32(&mut rodata_seg, pch_off + 0x188, 0x100);
    write_u32(&mut rodata_seg, pch_off + 0x18c, 0x60);
    write_u32(&mut rodata_seg, pch_off + 0x190, 0x120);
    write_u32(&mut rodata_seg, pch_off + 0x194, 0);
    // _func[0] at pcln_base + 0x30: nameOff = 0 at +4
    write_i32(&mut rodata_seg, pch_off + 0x180 + 0x30 + 4, 0);
    // _func[1] at pcln_base + 0x60: nameOff = 0x11 at +4
    write_i32(&mut rodata_seg, pch_off + 0x180 + 0x60 + 4, 0x11);

    // Emit Go code in main.initAndHold (0x40_0200):
    //   lea rax, [rip + disp(ty_state_va)]
    //   call runtime.newobject (0x40_0300)
    //   mov [rip + disp(bss_held_va)], rax
    //   ret
    let bss_held_off = 0x0420usize;
    let bss_held_va = data_base + bss_held_off as u64;
    let lea_next_pc = text_base + 0x200 + 7;
    let disp_ty = (ty_state_va as i64 - lea_next_pc as i64) as i32;
    text_seg[0x200..0x203].copy_from_slice(&[0x48, 0x8d, 0x05]);
    write_i32(&mut text_seg, 0x203, disp_ty);
    let call_next_pc = text_base + 0x207 + 5;
    let disp_call = ((text_base + 0x300) as i64 - call_next_pc as i64) as i32;
    text_seg[0x207] = 0xe8;
    write_i32(&mut text_seg, 0x208, disp_call);
    let mov_next_pc = text_base + 0x20c + 7;
    let disp_bss = (bss_held_va as i64 - mov_next_pc as i64) as i32;
    text_seg[0x20c..0x20f].copy_from_slice(&[0x48, 0x89, 0x05]);
    write_i32(&mut text_seg, 0x20f, disp_bss);
    text_seg[0x213] = 0xc3;
    text_seg[0x300] = 0xc3; // runtime.newobject stub

    // .data + .bss: moduledata + .bss heldState pointer + mheap.allspans + <=512B mspan
    let mut data_seg = vec![0u8; 0x2000];
    write_u64(&mut data_seg, 0, pch_va);
    write_u64(&mut data_seg, 176, text_base + 0x200);
    write_u64(&mut data_seg, 184, text_base + 0x320);
    write_u64(&mut data_seg, 208, data_base);
    write_u64(&mut data_seg, 216, data_base + 0x400);
    write_u64(&mut data_seg, 224, data_base + 0x400);
    write_u64(&mut data_seg, 232, data_base + 0x2000);
    write_u64(&mut data_seg, 296, types_base);
    write_u64(&mut data_seg, 304, types_base + 0x1000);
    write_u64(&mut data_seg, 312, types_base);
    write_u64(&mut data_seg, 320, pch_va);
    write_u64(&mut data_seg, 360, types_base + typelinks_off as u64);
    write_u64(&mut data_seg, 368, typelinks.len() as u64);

    // .bss global pointer -> Slot 0 (88B EncryptionState in 96B small span, NO mallocHeader!)
    write_u64(&mut data_seg, bss_held_off, aslr_heap_va);

    // mheap.allspans slice header in .bss at +0x500 -> [mspan @ 0x54_0700]
    write_u64(&mut data_seg, 0x500, data_base + 0x600);
    write_u64(&mut data_seg, 0x508, 1);
    write_u64(&mut data_seg, 0x510, 1);
    write_u64(&mut data_seg, 0x600, data_base + 0x700);
    let mo = 0x700usize;
    write_u64(&mut data_seg, mo + 24, aslr_heap_va); // startAddr
    write_u64(&mut data_seg, mo + 32, 1); // npages = 1
    write_u16(&mut data_seg, mo + 48, 3); // freeindex = 3
    write_u16(&mut data_seg, mo + 50, 10); // nelems = 10
    data_seg[mo + 98] = 7 << 1; // spanclass = size class 7 (96B), !noscan
    data_seg[mo + 99] = 1; // state = mSpanInUse
    data_seg[mo + 101] = 0; // isUserArenaChunk = 0
    write_u64(&mut data_seg, mo + 104, 96); // elemsize = 96 <= 512 (no mallocHeader!)
    write_u64(&mut data_seg, mo + 112, aslr_heap_va + 960);

    // Small-span Go heap slots (NO 8B header words!)
    let mut go_heap = vec![0u8; 0x2000];
    // Slot 0 (+0, 96B): main.EncryptionState
    go_heap[0..32].fill(0xaa); // Key [32]byte
    write_u64(&mut go_heap, 32, aslr_heap_va + 96); // HoldFile *os.File -> Slot 1
    go_heap[40..52].fill(0x11); // Nonce [12]byte
                                // Slot 1 (+96, 96B): os.File { file: Slot 2 }
    write_u64(&mut go_heap, 96, aslr_heap_va + 192);
    // Slot 2 (+192, 96B): os.file { pfd: { Sysfd: 7 }, name: "/tmp/secret.enc" }
    write_u64(&mut go_heap, 192, 7);
    let fname_bytes = b"/tmp/secret.enc";
    go_heap[0x1000..0x1000 + fname_bytes.len()].copy_from_slice(fname_bytes);
    write_u64(&mut go_heap, 192 + 24, aslr_heap_va + 0x1000);
    write_u64(&mut go_heap, 192 + 32, fname_bytes.len() as u64);

    let core_bytes = build_synthetic_elf_core(&[
        SegSpec {
            vaddr: text_base,
            flags: 5,
            path: "/app/go_bss",
            data: text_seg,
        },
        SegSpec {
            vaddr: types_base,
            flags: 4,
            path: "/app/go_bss",
            data: rodata_seg,
        },
        SegSpec {
            vaddr: data_base,
            flags: 6,
            path: "/app/go_bss",
            data: data_seg,
        },
        SegSpec {
            vaddr: aslr_heap_va,
            flags: 6,
            path: "",
            data: go_heap,
        },
    ]);
    let target = make_target(&td, "go126_bss.core", &core_bytes);
    let res = analyze_target(&target);

    let expected_key_hex = format!("0x{}", "aa".repeat(32));
    let enc_obj = res
        .runtime_objects
        .iter()
        .find(|o| o.object_kind == "go_value" && o.type_name == "main.EncryptionState")
        .expect("expected main.EncryptionState recovered from .bss global + 96B small span");
    let rec_dump = serde_json::to_string(&res.records).unwrap();
    assert!(
        rec_dump.contains(&expected_key_hex),
        "expected [32]byte key rendered as 0x<hex>, got: {rec_dump}"
    );
    assert!(
        res.runtime_objects
            .iter()
            .any(|o| o.object_kind == "go_value" && o.type_name == "os.File"),
        "expected child os.File promoted from main.EncryptionState.HoldFile"
    );
    assert!(
        rec_dump.contains("/tmp/secret.enc") && rec_dump.contains("\"Sysfd\":7"),
        "expected Sysfd=7 and /tmp/secret.enc decoded in child os.File"
    );
    assert!(
        res.runtime_roots
            .iter()
            .any(|r| r.slot_address == bss_held_va
                && r.target_object_id.as_deref() == Some(enc_obj.object_id.as_str())),
        "expected RuntimeRootRecord linking .bss global pointer to main.EncryptionState, got {:?}",
        res.runtime_roots
    );
    assert!(
        res.runtime_links
            .iter()
            .any(|l| l.source_id == enc_obj.object_id
                && l.member_name.as_deref() == Some("/HoldFile")),
        "expected RuntimeLinkRecord from main.EncryptionState via /HoldFile, got {:?}",
        res.runtime_links
    );
}

#[test]
fn code_recon_dialects_go_abi_and_rust_str_slices() {
    fn write_u32(buf: &mut [u8], off: usize, v: u32) {
        buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn write_i32(buf: &mut [u8], off: usize, v: i32) {
        buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn write_u64(buf: &mut [u8], off: usize, v: u64) {
        buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }

    // 1. Go dialect: morestack prologue elision + runtime.newobject rewrite + structured `if`
    let td = TempDir::new("code_recon_dialects");
    let text_base: u64 = 0x40_0000;
    let types_base: u64 = 0x48_0000;
    let data_base: u64 = 0x54_0000;

    let mut text_seg = vec![0u8; 0x1000];
    text_seg[0x100..0x10e].copy_from_slice(b"\xff Go buildinf:");
    text_seg[0x10e] = 8;
    text_seg[0x10f] = 2;
    text_seg[0x120] = 9;
    text_seg[0x121..0x12a].copy_from_slice(b"go1.26.10");

    let mut rodata_seg = vec![0u8; 0x2000];
    rodata_seg[0x200] = 1;
    rodata_seg[0x201] = 10;
    rodata_seg[0x202..0x20c].copy_from_slice(b"main.State");
    write_u64(&mut rodata_seg, 0x300, 32); // size
    rodata_seg[0x314] = 0x04;
    rodata_seg[0x317] = 25; // KIND_STRUCT
    write_u32(&mut rodata_seg, 0x328, 0x200);
    let ty_state_va = types_base + 0x300;
    write_i32(&mut rodata_seg, 0xf00, 0x300);

    let pch_off = 0x1000usize;
    let pch_va = types_base + pch_off as u64;
    rodata_seg[pch_off..pch_off + 8]
        .copy_from_slice(&[0xf1, 0xff, 0xff, 0xff, 0x00, 0x00, 0x01, 0x08]);
    write_u64(&mut rodata_seg, pch_off + 8, 3); // nfunc = 3
    write_u64(&mut rodata_seg, pch_off + 32, 0x100);
    write_u64(&mut rodata_seg, pch_off + 56, 0x160);
    write_u64(&mut rodata_seg, pch_off + 64, 0x200);
    rodata_seg[pch_off + 0x100..pch_off + 0x112].copy_from_slice(b"main.processState\0");
    rodata_seg[pch_off + 0x112..pch_off + 0x124].copy_from_slice(b"runtime.newobject\0");
    rodata_seg[pch_off + 0x124..pch_off + 0x13d].copy_from_slice(b"runtime.morestack_noctxt\0");
    // ftab for 0x40_0200, 0x40_0300, 0x40_0320, end 0x40_0340
    write_u32(&mut rodata_seg, pch_off + 0x200, 0);
    write_u32(&mut rodata_seg, pch_off + 0x204, 0x40);
    write_u32(&mut rodata_seg, pch_off + 0x208, 0x100);
    write_u32(&mut rodata_seg, pch_off + 0x20c, 0x70);
    write_u32(&mut rodata_seg, pch_off + 0x210, 0x120);
    write_u32(&mut rodata_seg, pch_off + 0x214, 0xa0);
    write_u32(&mut rodata_seg, pch_off + 0x218, 0x140);
    write_u32(&mut rodata_seg, pch_off + 0x21c, 0);
    write_i32(&mut rodata_seg, pch_off + 0x200 + 0x40 + 4, 0);
    write_i32(&mut rodata_seg, pch_off + 0x200 + 0x70 + 4, 0x12);
    write_i32(&mut rodata_seg, pch_off + 0x200 + 0xa0 + 4, 0x24);

    // Function main.processState @ 0x40_0200:
    // +0x00: cmp rsp, [r14+0x10] (49 3b 66 10)
    // +0x04: jbe +0x17 -> +0x21 (0f 86 17 00 00 00) [morestack_stub]
    // +0x0a: test rax, rax (48 85 c0)
    // +0x0d: je +0x0d -> +0x1c (74 0d)
    // +0x0f: lea rax, [rip + disp(ty_state)] (48 8d 05 ...)
    // +0x16: call 0x40_0300 (e8 ...)
    // +0x1b: ret (c3)
    // +0x1c: xor eax, eax; ret (31 c0 c3)
    // +0x21: jmp 0x40_0320 (e9 ...)
    let fn_off = 0x200usize;
    text_seg[fn_off..fn_off + 15].copy_from_slice(&[
        0x49, 0x3b, 0x66, 0x10, 0x0f, 0x86, 0x17, 0x00, 0x00, 0x00, 0x48, 0x85, 0xc0, 0x74, 0x0d,
    ]);
    let lea_next = text_base + 0x216;
    text_seg[fn_off + 0x0f..fn_off + 0x12].copy_from_slice(&[0x48, 0x8d, 0x05]);
    write_i32(
        &mut text_seg,
        fn_off + 0x12,
        (ty_state_va as i64 - lea_next as i64) as i32,
    );
    let call_next = text_base + 0x21b;
    text_seg[fn_off + 0x16] = 0xe8;
    write_i32(
        &mut text_seg,
        fn_off + 0x17,
        ((text_base + 0x300) as i64 - call_next as i64) as i32,
    );
    text_seg[fn_off + 0x1b..fn_off + 0x1f].copy_from_slice(&[0xc3, 0x31, 0xc0, 0xc3]);
    let jmp_next = text_base + 0x226;
    text_seg[fn_off + 0x21] = 0xe9;
    write_i32(
        &mut text_seg,
        fn_off + 0x22,
        ((text_base + 0x320) as i64 - jmp_next as i64) as i32,
    );
    text_seg[fn_off + 0x26..0x300].fill(0xcc);
    text_seg[0x300] = 0xc3;
    text_seg[0x301..0x320].fill(0xcc);
    text_seg[0x320] = 0xc3;
    text_seg[0x321..0x340].fill(0xcc);

    let mut data_seg = vec![0u8; 0x1000];
    write_u64(&mut data_seg, 0, pch_va);
    write_u64(&mut data_seg, 176, text_base + 0x200);
    write_u64(&mut data_seg, 184, text_base + 0x340);
    write_u64(&mut data_seg, 208, data_base);
    write_u64(&mut data_seg, 216, data_base + 0x400);
    write_u64(&mut data_seg, 224, data_base + 0x400);
    write_u64(&mut data_seg, 232, data_base + 0x1000);
    write_u64(&mut data_seg, 296, types_base);
    write_u64(&mut data_seg, 304, types_base + 0x1000);
    write_u64(&mut data_seg, 312, types_base);
    write_u64(&mut data_seg, 320, pch_va);
    write_u64(&mut data_seg, 360, types_base + 0xf00);
    write_u64(&mut data_seg, 368, 1);

    let go_core = build_synthetic_elf_core(&[
        SegSpec {
            vaddr: text_base,
            flags: 5,
            path: "/app/go_recon",
            data: text_seg,
        },
        SegSpec {
            vaddr: types_base,
            flags: 4,
            path: "/app/go_recon",
            data: rodata_seg,
        },
        SegSpec {
            vaddr: data_base,
            flags: 6,
            path: "/app/go_recon",
            data: data_seg,
        },
    ]);
    let target = make_target(&td, "go_recon.core", &go_core);
    let res = analyze_target(&target);
    let unit = res
        .code_units
        .iter()
        .find(|u| u.name == "main.processState")
        .unwrap_or_else(|| {
            panic!(
                "expected main.processState CodeUnitRecord, got {:?}",
                res.code_units
                    .iter()
                    .map(|u| (&u.name, &u.kind))
                    .collect::<Vec<_>>()
            )
        });
    let fn_rec = res
        .records
        .iter()
        .find(|r| r.record_id == unit.record_id)
        .expect("expected record matching unit.record_id for main.processState");
    assert_eq!(
        fn_rec.payload["function"]["dialect"].as_str(),
        Some("go"),
        "expected dialect='go' in function payload: {}",
        fn_rec.payload
    );
    let pseudo_rep = res
        .code_reps
        .iter()
        .find(|cr| cr.unit_id == unit.unit_id && cr.kind == "pseudocode")
        .expect("expected pseudocode representation for main.processState");
    let pseudo_rec = res
        .records
        .iter()
        .find(|r| r.record_id == pseudo_rep.record_id)
        .expect("expected pseudocode record for main.processState");
    let ptext = pseudo_rec.payload["text"].as_str().unwrap_or("");
    assert!(
        ptext.contains("func main.processState") && !ptext.contains("morestack"),
        "expected Go func header without morestack stub, got:\n{ptext}"
    );
    assert!(
        ptext.contains("&main.State{}") || ptext.contains("new(main.State)"),
        "expected Go typed allocation rewrite, got:\n{ptext}"
    );
    assert!(
        !ptext.lines().any(|l| l.trim_start().starts_with("if (")),
        "expected Go unparenthesized `if` condition, got:\n{ptext}"
    );

    // 2. Rust dialect: `(ptr, len)` &str literal slice collapsing
    let rust_text_base: u64 = 0x40_0000;
    let rust_ro_base: u64 = 0x48_0000;
    let mut rust_text = vec![0xccu8; 0x400];
    let mut rust_ro = vec![0u8; 0x400];
    let rmarkers = b"/rustc/17067e9ac6d7ecb70e50f92c1944e545188d2359/library/std/src/ panicked at ";
    rust_ro[0x20..0x20 + rmarkers.len()].copy_from_slice(rmarkers);
    let hello_va = rust_ro_base + 0x100;
    rust_ro[0x100..0x10b].copy_from_slice(b"hello_slice");
    // Caller @ 0x40_0100: push rbp; mov rbp, rsp; lea rdi, [rip+hello]; mov esi, 11; call 0x40_0200; pop rbp; ret
    rust_text[0x100..0x104].copy_from_slice(&[0x55, 0x48, 0x89, 0xe5]);
    rust_text[0x104..0x107].copy_from_slice(&[0x48, 0x8d, 0x3d]);
    let r_lea_next = rust_text_base + 0x10b;
    write_i32(
        &mut rust_text,
        0x107,
        (hello_va as i64 - r_lea_next as i64) as i32,
    );
    rust_text[0x10b..0x110].copy_from_slice(&[0xbe, 0x0b, 0x00, 0x00, 0x00]);
    rust_text[0x110] = 0xe8;
    let r_call_next = rust_text_base + 0x115;
    write_i32(
        &mut rust_text,
        0x111,
        ((rust_text_base + 0x200) as i64 - r_call_next as i64) as i32,
    );
    rust_text[0x115..0x117].copy_from_slice(&[0x5d, 0xc3]);
    rust_text[0x200..0x206].copy_from_slice(&[0x55, 0x48, 0x89, 0xe5, 0x5d, 0xc3]);
    let rust_core = build_synthetic_elf_core(&[
        SegSpec {
            vaddr: rust_text_base,
            flags: 5,
            path: "/app/rust_recon",
            data: rust_text,
        },
        SegSpec {
            vaddr: rust_ro_base,
            flags: 4,
            path: "/app/rust_recon",
            data: rust_ro,
        },
    ]);
    let r_target = make_target(&td, "rust_recon.core", &rust_core);
    let r_res = analyze_target(&r_target);
    let r_fn_rec_ids: std::collections::HashSet<&str> = r_res
        .code_units
        .iter()
        .map(|u| u.record_id.as_str())
        .collect();
    let r_rust_like_ids: std::collections::HashSet<&str> = r_res
        .code_reps
        .iter()
        .filter(|cr| cr.kind == "rust_like")
        .map(|cr| cr.record_id.as_str())
        .collect();
    let r_cf_ids: std::collections::HashSet<&str> = r_res
        .code_reps
        .iter()
        .filter(|cr| cr.kind == "control_flow")
        .map(|cr| cr.record_id.as_str())
        .collect();
    assert!(
        !r_res.code_units.is_empty(),
        "expected Rust functions reconstructed via prologue discovery"
    );
    assert!(
        !r_rust_like_ids.is_empty(),
        "expected rust_like representation for main Rust binary"
    );
    assert!(
        !r_res.code_reps.iter().any(|cr| cr.kind == "pseudocode"),
        "expected no C pseudocode representation on pure Rust functions"
    );
    assert!(
        r_res.records.iter().any(|r| {
            r_fn_rec_ids.contains(r.record_id.as_str())
                && r.payload["function"]["dialect"].as_str() == Some("rust")
        }),
        "expected dialect='rust' in reconstructed function metadata"
    );
    assert!(
        r_res.records.iter().any(|r| {
            r_cf_ids.contains(r.record_id.as_str())
                && serde_json::to_string(&r.payload["calls"])
                    .unwrap_or_default()
                    .contains("\\\"hello_slice\\\"")
        }) && r_res.records.iter().any(|r| {
            r_rust_like_ids.contains(r.record_id.as_str())
                && serde_json::to_string(&r.payload["literals"])
                    .unwrap_or_default()
                    .contains("hello_slice")
        }),
        "expected collapsed \"hello_slice\" literal in Rust call args & rust_like literals, got: {:?}",
        r_res
            .records
            .iter()
            .filter(|r| r_rust_like_ids.contains(r.record_id.as_str())
                || r_cf_ids.contains(r.record_id.as_str()))
            .map(|r| &r.payload)
            .collect::<Vec<_>>()
    );
}

#[test]
fn reconstruct_elf_image_uses_runtime_dialect_and_dwarf_debug_line() {
    let shstrtab = b"\0.shstrtab\0.text\0.debug_line\0".to_vec();
    let base_va: u64 = 0x40_0000;
    let text_off: usize = 0x1000;
    let entry_va: u64 = base_va + text_off as u64;

    // Minimal DWARF v4 .debug_line unit mapping entry_va -> /app/src/worker.rs:42
    let mut line_prog = Vec::new();
    line_prog.extend_from_slice(&[0x00, 0x09, 0x02]); // DW_LNE_set_address (8 bytes)
    line_prog.extend_from_slice(&entry_va.to_le_bytes());
    line_prog.extend_from_slice(&[0x03, 41]); // DW_LNS_advance_line (+41 -> line 42)
    line_prog.push(0x01); // DW_LNS_copy
    line_prog.extend_from_slice(&[0x00, 0x01, 0x01]); // DW_LNE_end_sequence

    let mut line_hdr = vec![
        1,            // minimum_instruction_length
        1,            // maximum_operations_per_instruction
        1,            // default_is_stmt
        (-5i8) as u8, // line_base
        14,           // line_range
        13,           // opcode_base
    ];
    line_hdr.extend_from_slice(&[0, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0, 1]);
    line_hdr.extend_from_slice(b"/app/src\0\0");
    line_hdr.extend_from_slice(b"worker.rs\0\x01\x00\x00\x00");

    let mut debug_line = Vec::new();
    let unit_len = 2 + 4 + line_hdr.len() + line_prog.len();
    debug_line.extend_from_slice(&(unit_len as u32).to_le_bytes());
    debug_line.extend_from_slice(&4u16.to_le_bytes()); // version 4
    debug_line.extend_from_slice(&(line_hdr.len() as u32).to_le_bytes());
    debug_line.extend_from_slice(&line_hdr);
    debug_line.extend_from_slice(&line_prog);

    let text_len = 0x200usize;
    let shstr_off = text_off + text_len;
    let dbg_off = shstr_off + shstrtab.len();
    let shoff = (dbg_off + debug_line.len() + 7) & !7;

    let mut elf = vec![0u8; shoff + 4 * 64];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2; // 64-bit
    elf[5] = 1; // little-endian
    elf[6] = 1; // EV_CURRENT
    elf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    elf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    elf[20..24].copy_from_slice(&1u32.to_le_bytes());
    elf[24..32].copy_from_slice(&entry_va.to_le_bytes());
    elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    elf[40..48].copy_from_slice(&(shoff as u64).to_le_bytes());
    elf[52..54].copy_from_slice(&64u16.to_le_bytes());
    elf[54..56].copy_from_slice(&56u16.to_le_bytes());
    elf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
    elf[58..60].copy_from_slice(&64u16.to_le_bytes());
    elf[60..62].copy_from_slice(&4u16.to_le_bytes()); // e_shnum
    elf[62..64].copy_from_slice(&1u16.to_le_bytes()); // e_shstrndx = .shstrtab

    // PT_LOAD covering ELF header + Rust marker string + .text
    let put_u64 =
        |buf: &mut [u8], off: usize, v: u64| buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
    let ph = 64usize;
    elf[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    elf[ph + 4..ph + 8].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
    put_u64(&mut elf, ph + 8, 0);
    put_u64(&mut elf, ph + 16, base_va);
    put_u64(&mut elf, ph + 24, base_va);
    put_u64(&mut elf, ph + 32, (text_off + text_len) as u64);
    put_u64(&mut elf, ph + 40, (text_off + text_len) as u64);
    put_u64(&mut elf, ph + 48, 0x1000);

    let rmarkers = b"/rustc/17067e9ac6d7ecb70e50f92c1944e545188d2359/library/std/src/ panicked at ";
    elf[0x200..0x200 + rmarkers.len()].copy_from_slice(rmarkers);
    // Function body at entry_va: push rbp; mov rbp, rsp; mov eax, 42; pop rbp; ret
    let body = [
        0x55u8, 0x48, 0x89, 0xe5, 0xb8, 0x2a, 0x00, 0x00, 0x00, 0x5d, 0xc3,
    ];
    elf[text_off..text_off + body.len()].copy_from_slice(&body);
    elf[shstr_off..shstr_off + shstrtab.len()].copy_from_slice(&shstrtab);
    elf[dbg_off..dbg_off + debug_line.len()].copy_from_slice(&debug_line);

    let mut write_shdr =
        |idx: usize, name_off: u32, sh_type: u32, flags: u64, addr: u64, off: usize, sz: usize| {
            let s = shoff + idx * 64;
            elf[s..s + 4].copy_from_slice(&name_off.to_le_bytes());
            elf[s + 4..s + 8].copy_from_slice(&sh_type.to_le_bytes());
            put_u64(&mut elf, s + 8, flags);
            put_u64(&mut elf, s + 16, addr);
            put_u64(&mut elf, s + 24, off as u64);
            put_u64(&mut elf, s + 32, sz as u64);
        };
    write_shdr(1, 1, 3, 0, 0, shstr_off, shstrtab.len()); // .shstrtab
    write_shdr(2, 11, 1, 6, entry_va, text_off, text_len); // .text
    write_shdr(3, 17, 1, 0, 0, dbg_off, debug_line.len()); // .debug_line

    let res = rrudrok_runtime::reconstruct_elf_image_bytes(
        "lime:primary",
        "drift:1",
        "/app/worker",
        &elf,
    )
    .expect("reconstruct succeeds")
    .expect("ELF64 reconstructed");
    assert!(
        !res.code_units.is_empty(),
        "expected reconstructed code units"
    );
    let has_dwarf_rust = res.records.iter().any(|r| {
        r.payload.get("function").is_some()
            && r.payload["function"]["dialect"].as_str() == Some("rust")
            && r.payload["function"]["source_file"].as_str() == Some("/app/src/worker.rs")
            && r.payload["function"]["source_line"].as_u64() == Some(42)
    });
    assert!(
        has_dwarf_rust,
        "expected dialect=rust and /app/src/worker.rs:42 in reconstructed ELF, got: {:?}",
        res.records
            .iter()
            .filter(|r| r.payload.get("function").is_some())
            .map(|r| &r.payload)
            .collect::<Vec<_>>()
    );
}
