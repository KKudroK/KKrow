use kkrow_core::elf_core::{
    extract_pod_uid_from_cgroup, load_pod_manifest_detailed, validate_elf_core_file, ElfCore,
};
use kkrow_core::elf_image::safe_text;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

#[test]
fn isf_preserves_unsigned_64_bit_enum_constants() {
    let dir = TempDir::new("wide_enum");
    let path = dir.path.join("kernel.json");
    fs::write(&path, r#"{"enums":{"flags":{"size":8,"constants":{"high":18446744069414584320,"negative":-1,"small":4}}}}"#).unwrap();
    let isf = kkrow_core::isf::Isf::load(&path).unwrap();
    assert_eq!(
        isf.enums["flags"].constants["high"],
        18446744069414584320_i128
    );
    assert_eq!(isf.enum_value("flags", "negative"), Some(-1));
    assert_eq!(isf.enum_value("flags", "small"), Some(4));
    assert_eq!(isf.enum_value("flags", "high"), None);
}

struct TempDir {
    path: PathBuf,
}

#[test]
fn explicit_core_validation_checks_type_and_all_declared_ranges() {
    let dir = TempDir::new("validate_core");
    let path = dir.path.join("daemon.core");
    assert!(validate_elf_core_file(&path).is_err());
    assert!(validate_elf_core_file(&dir.path).is_err());
    let mut core = vec![0u8; 121];
    core[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    core[16] = 4; // ET_CORE
    core[18] = 62;
    core[20] = 1;
    core[32] = 64;
    core[52] = 64;
    core[54] = 56;
    core[56] = 1;
    core[64] = 1; // One PT_LOAD with one byte at file offset 120
    core[72] = 120;
    core[96] = 1;
    core[104] = 1;
    let validate = |bytes: &[u8]| {
        fs::write(&path, bytes).unwrap();
        validate_elf_core_file(&path)
    };
    validate(&core).unwrap();
    for len in [0, 4, 63, 64, 119, 120] {
        assert!(validate(&core[..len]).is_err(), "length {len}");
    }
    for (offset, byte) in [(0, 0), (4, 1), (5, 2), (16, 2), (16, 3), (32, 1), (54, 1)] {
        let mut invalid = core.clone();
        invalid[offset] = byte;
        assert!(validate(&invalid).is_err(), "offset {offset}, byte {byte}");
    }
    // Extended program-header count is stored in the first section header.
    core.resize(192, 0);
    core[40] = 128;
    core[56..58].copy_from_slice(&0xffffu16.to_le_bytes());
    core[58] = 64;
    core[60] = 1;
    core[128 + 44] = 1;
    validate(&core).unwrap();
    assert!(validate(&core[..191]).is_err());
    core[60] = 2;
    assert!(validate(&core).is_err());
    core.resize(256, 0);
    core[192 + 4] = 3; // SHT_STRTAB with missing bytes after the headers
    core[192 + 24..192 + 32].copy_from_slice(&256u64.to_le_bytes());
    core[192 + 32] = 16;
    assert!(validate(&core).is_err());
    core[192 + 4] = 8; // SHT_NOBITS occupies no file space
    validate(&core).unwrap();
}

#[test]
fn isf_resolves_btf_and_dwarf_anonymous_members_without_decoding_unused_fields() {
    for (name, marked) in [
        ("unnamed_member_1", false),
        ("unnamed_field_1", false),
        ("anonymous_union", true),
    ] {
        let dir = TempDir::new("anonymous_isf");
        let path = dir.path.join("isf.json");
        let value = json!({"user_types": {
            "page":{"size":64,"fields":{name:{"offset":8,"anonymous":marked,"type":{"kind":"union","name":"nested"}}}},
            "nested":{"size":40,"fields":{"unnamed_member_0":{"offset":0,"anonymous":true,"type":{"kind":"struct","name":"body"}}}},
            "body":{"size":40,"fields":{"mapping":{"offset":16,"type":{"kind":"pointer"}},"unused_bad_bitfield":{"offset":100,"type":{"kind":"bitfield"}}}}
        }});
        fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
        let isf = kkrow_core::isf::Isf::load(&path).unwrap();
        assert_eq!(isf.field_offset("page", "mapping"), Some(24));
    }
}

impl TempDir {
    fn new(name: &str) -> Self {
        static N: AtomicU64 = AtomicU64::new(1);
        let dir = std::env::temp_dir().join(format!(
            "kkrow_core_test_{name}_{}_{}",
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

#[test]
fn safe_text_escapes_control_chars_without_masking_secrets() {
    let raw = "TOKEN=sk-live-secret123\x1b[31m\x07\n\tEND";
    let cleaned = safe_text(raw);
    assert!(cleaned.contains("TOKEN=sk-live-secret123"));
    assert!(!cleaned.contains('\x1b'));
    assert!(!cleaned.contains('\x07'));
}

#[test]
fn schema2_missing_complete_core_does_not_discard_a_core_in_the_search_path() {
    let dir = TempDir::new("schema2_missing");
    let core_dir = dir.path.join("cores");
    fs::create_dir(&core_dir).unwrap();
    let manifest = dir.path.join("manifest.json");
    let mut core = [0u8; 64];
    core[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    core[16] = 4;
    core[18] = 62;
    core[20] = 1;
    core[52] = 64;
    let present = core_dir.join("present.core");
    fs::write(&present, core).unwrap();
    let mut input = json!({"schema": 2, "tool": "PodDump", "processes": [
        {"identity": {"pid": 100, "starttime": 10}, "status": "complete", "file": "absent.core"},
        {"identity": {"pid": 200, "starttime": 20}, "status": "complete", "file": "nested/present.core",
         "details": {"core_sha256": hex::encode(Sha256::digest(core))}}
    ]});
    let load = |input: &serde_json::Value| {
        fs::write(&manifest, input.to_string()).unwrap();
        load_pod_manifest_detailed(&manifest, std::slice::from_ref(&core_dir), true)
    };
    let loaded = load(&input).unwrap();
    assert_eq!(loaded.targets.len(), 1);
    assert_eq!(loaded.targets[0].target_id, "200:20");
    assert_eq!(loaded.targets[0].core_path, present);
    assert!(
        load(&json!({"schema": 2, "tool": "PodDump", "processes": [input["processes"][0]]}))
            .unwrap()
            .targets
            .is_empty()
    );

    input["processes"][1]["details"]["core_sha256"] = json!("00".repeat(32));
    assert!(format!("{:#}", load(&input).unwrap_err()).contains("SHA256 mismatch"));
    input["processes"][1]["details"] = json!({});
    fs::write(&present, b"\x7fELF").unwrap();
    let loaded = load(&input).unwrap();
    assert_eq!(loaded.targets[0].core_path, present);
    assert_eq!(loaded.missing_cores.len(), 1);
    fs::create_dir(dir.path.join("absent.core")).unwrap();
    assert!(format!("{:#}", load(&input).unwrap_err()).contains("not a regular file"));
    input["processes"][0]
        .as_object_mut()
        .unwrap()
        .remove("file");
    assert!(format!("{:#}", load(&input).unwrap_err()).contains("Missing core file field"));
}

#[test]
fn missing_complete_core_requires_a_valid_declared_process_identity() {
    let dir = TempDir::new("invalid_core_identity");
    let manifest = dir.path.join("manifest.json");
    for identity in [
        json!({"pid": 7}),
        json!({"pid": 7, "starttime": "20"}),
        json!({"pid": -9, "starttime": 20}),
        json!({"pid": 7, "starttime": 0}),
    ] {
        let input = json!({"schema": 2, "tool": "PodDump", "processes": [
            {"identity": identity, "status": "complete", "file": "absent.core"}
        ]});
        fs::write(&manifest, input.to_string()).unwrap();
        let error = load_pod_manifest_detailed(&manifest, &[], false).unwrap_err();
        assert!(format!("{error:#}").contains("Invalid process identity for missing PodDump core"));
    }
}

#[test]
fn schema2_manifest_with_censuses_and_processes_loads_targets() {
    let td = TempDir::new("schema2");
    let core_dir = td.path.join("cores");
    fs::create_dir_all(&core_dir).unwrap();
    let core_file = core_dir.join("proc_4242.core");
    fs::write(&core_file, b"\x7fELFdummy").unwrap();

    // Emulate PodDump Schema 2 where `censuses` has metadata only and `processes` holds core targets
    let manifest_path = td.path.join("manifest.json");
    let manifest = json!({
        "schema_version": 2,
        "node": "kkudrok-worker-1",
        "boot_id": "boot-uuid-1",
        "pod_uid": "1f580c8f-a702-45d0-8573-5a1734d7dea1",
        "pod_name": "frontend-pod",
        "pod_namespace": "default",
        "censuses": [
            {
                "census_id": "c1",
                "host_pid": 4242,
                "comm": "demo"
            }
        ],
        "processes": [
            {
                "identity": {
                    "pid": 4242,
                    "starttime": 98765,
                    "exe_path": "/app/demo",
                    "cgroup": "/kubepods/burstable/pod1f580c8f_a702_45d0_8573_5a1734d7dea1/abcd1234",
                    "pod_name": "frontend-pod",
                    "pod_namespace": "default",
                    "pod_uid": "1f580c8f-a702-45d0-8573-5a1734d7dea1",
                    "container_id": "abcd1234",
                    "container_name": "app"
                },
                "file": "proc_4242.core",
                "details": {
                    "status": "complete"
                }
            }
        ]
    });
    fs::write(
        &manifest_path,
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();

    let loaded = load_pod_manifest_detailed(&manifest_path, &[core_dir], false).unwrap();
    assert_eq!(loaded.node.as_deref(), Some("kkudrok-worker-1"));
    assert_eq!(loaded.boot_id.as_deref(), Some("boot-uuid-1"));
    assert_eq!(loaded.targets.len(), 1);
    assert_eq!(loaded.targets[0].host_pid, 4242);
    assert_eq!(loaded.targets[0].starttime_ticks, 98765);
    assert_eq!(loaded.targets[0].pod_name.as_deref(), Some("frontend-pod"));
    assert_eq!(
        loaded.targets[0].core_path.canonicalize().unwrap(),
        core_file.canonicalize().unwrap()
    );
}

#[test]
fn manifest_mappings_overlay_preserves_far_aslr_heap_and_stack() {
    let td = TempDir::new("aslr_heap");
    let core_path = td.path.join("proc_777.core");

    // Minimal valid ELF64 ET_CORE with two anonymous RW PT_LOAD segments:
    // - [heap] at 0x34be9000 (~840 MiB, far beyond the old 64 MiB heuristic)
    // - [stack] at 0x7ffc10000000
    let ehdr_sz = 64usize;
    let phdr_sz = 56usize;
    let phnum = 2usize;
    let data_off = 0x1000u64;
    let mut bytes = vec![0u8; 0x3000];
    bytes[0..4].copy_from_slice(b"\x7fELF");
    bytes[4] = 2;
    bytes[5] = 1;
    bytes[6] = 1;
    bytes[16..18].copy_from_slice(&4u16.to_le_bytes()); // ET_CORE
    bytes[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    bytes[32..40].copy_from_slice(&(ehdr_sz as u64).to_le_bytes());
    bytes[54..56].copy_from_slice(&(phdr_sz as u16).to_le_bytes());
    bytes[56..58].copy_from_slice(&(phnum as u16).to_le_bytes());

    let write_phdr = |buf: &mut [u8], idx: usize, off: u64, va: u64, sz: u64| {
        let p = ehdr_sz + idx * phdr_sz;
        buf[p..p + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        buf[p + 4..p + 8].copy_from_slice(&6u32.to_le_bytes()); // PF_R | PF_W
        buf[p + 8..p + 16].copy_from_slice(&off.to_le_bytes());
        buf[p + 16..p + 24].copy_from_slice(&va.to_le_bytes());
        buf[p + 32..p + 40].copy_from_slice(&sz.to_le_bytes());
        buf[p + 40..p + 48].copy_from_slice(&sz.to_le_bytes());
    };
    write_phdr(&mut bytes, 0, data_off, 0x34be_9000, 0x1000);
    write_phdr(&mut bytes, 1, data_off + 0x1000, 0x7ffc_1000_0000, 0x1000);
    fs::write(&core_path, &bytes).unwrap();

    let manifest_path = td.path.join("manifest.json");
    let manifest = json!({
        "schema_version": 2,
        "processes": [{
            "identity": { "pid": 777, "starttime": 42 },
            "file": "proc_777.core",
            "status": "complete",
            "details": {
                "ranges": [
                    { "start": 0x34be_9000u64, "end": 0x34be_a000u64, "flags": 6, "path": "[heap]", "selected": true },
                    { "start": 0x7ffc_1000_0000u64, "end": 0x7ffc_1000_1000u64, "flags": 6, "path": "[stack]", "selected": true }
                ]
            }
        }]
    });
    fs::write(&manifest_path, serde_json::to_vec(&manifest).unwrap()).unwrap();

    let loaded =
        load_pod_manifest_detailed(&manifest_path, std::slice::from_ref(&td.path), false).unwrap();
    assert_eq!(loaded.targets[0].manifest_mappings.len(), 2);

    let core = ElfCore::open_with_mappings(
        &loaded.targets[0].core_path,
        &loaded.targets[0].manifest_mappings,
    )
    .unwrap();
    assert!(core.has_heap_mapping());
    assert!(core
        .mappings
        .iter()
        .any(|m| m.path == "[heap]" && m.start == 0x34be_9000));
    assert!(core
        .mappings
        .iter()
        .any(|m| m.path == "[stack]" && m.start == 0x7ffc_1000_0000));
}

#[test]
fn cgroup_pod_uid_rejects_slice_dirs_locks_and_json() {
    assert_eq!(
        extract_pod_uid_from_cgroup(
            "/kubepods.slice/kubepods-besteffort.slice/kubepods-besteffort-pod1f580c8f_a702_45d0_8573_5a1734d7dea1.slice"
        )
        .as_deref(),
        Some("1f580c8f-a702-45d0-8573-5a1734d7dea1")
    );
    assert_eq!(
        extract_pod_uid_from_cgroup("pod308164fc76504fa0bfa331138626f906.slice").as_deref(),
        Some("308164fc-7650-4fa0-bfa3-31138626f906")
    );
    assert!(extract_pod_uid_from_cgroup(
        "kubepods-pod1f580c8f_a702_45d0_8573_5a1734d7dea1.slice.d"
    )
    .is_none());
    assert!(extract_pod_uid_from_cgroup("pod-1f580c8f-a702-45d0-8573-5a1734d7dea1.lock").is_none());
    assert!(extract_pod_uid_from_cgroup(
        "poddump-12d8d5ee-fed3-433b-8e26-9f27d4699c7b.execution.json"
    )
    .is_none());
    assert!(extract_pod_uid_from_cgroup("bad\u{FFFD}slab/xyz\u{FFFD}abcde").is_none());
}
