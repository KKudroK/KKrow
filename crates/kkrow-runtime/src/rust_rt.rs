//! Rust runtime state recovery: std objects (String/Vec/dyn vtables), Tokio tasks, and artifacts.

use crate::code_recon::{
    discover_eh_less_functions, enrich_rust_signatures, reconstruct_code_batch, RuntimeDialect,
};
use crate::heap_glibc::{extract_printable_runs, recover_rust_heap, HeapAllocation, HeapReport};
use crate::identify::{
    format_family_for_release, lookup_rust_profile_for_libc, RuntimeIdentity, RustProfileData,
};
use crate::native_rt::unwind_thread_full;
use crate::{
    make_code_records, make_identity_observation, CapabilityRecord, EvidenceRecordItem,
    RuntimeLinkRecord, RuntimeObjectRecord, RuntimeRootRecord, TargetAnalysisResult,
    TargetObservationRecord,
};
use kkrow_core::elf_core::{ElfCore, PodTarget};
use kkrow_core::elf_image::ElfAnalysisContext;
use regex::bytes::Regex as BytesRegex;
use std::collections::{BTreeMap, HashMap, HashSet};

fn input_validation_record(target: &PodTarget, core: &ElfCore) -> EvidenceRecordItem {
    let observed_pid = core.prpsinfo.as_ref().map(|p| p.pid as i64);
    let thread_ids: Vec<_> = core.prstatus.iter().map(|p| p.pid).collect();
    let pid_status = match observed_pid {
        Some(pid) if target.host_pid > 0 && pid == target.host_pid => "matched",
        Some(_) if target.host_pid > 0 => "different_pid_namespace_or_input_mismatch",
        _ => "not_verifiable",
    };
    let invalid_stacks = core
        .prstatus
        .iter()
        .filter(|p| core.find_mapping(p.rsp).is_none())
        .count();
    let coverage = core.coverage_summary();
    let manifest_json = std::fs::read(&target.manifest_path)
        .ok()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok());
    let process = manifest_json
        .as_ref()
        .and_then(|v| v.get("processes"))
        .and_then(|v| v.as_array())
        .and_then(|ps| {
            ps.iter().find(|p| {
                p.pointer("/identity/pid")
                    .or_else(|| p.get("pid"))
                    .and_then(|v| v.as_i64())
                    == Some(target.host_pid)
            })
        });
    let expected_threads: Option<Vec<i64>> = process
        .and_then(|p| p.pointer("/details/threads").or_else(|| p.get("threads")))
        .and_then(|v| v.as_array())
        .map(|ts| {
            ts.iter()
                .filter_map(|t| {
                    t.as_i64().or_else(|| {
                        t.get("tid")
                            .or_else(|| t.get("pid"))
                            .and_then(|v| v.as_i64())
                    })
                })
                .collect()
        });
    let thread_match = match expected_threads.as_ref() {
        Some(expected) if !expected.is_empty() => {
            let mut a = expected.clone();
            a.sort_unstable();
            a.dedup();
            let mut b: Vec<_> = thread_ids.iter().map(|x| *x as i64).collect();
            b.sort_unstable();
            b.dedup();
            if a == b {
                "matched"
            } else {
                "different_pid_namespace_or_thread_mismatch"
            }
        }
        _ => "not_verifiable_without_manifest_thread_ids",
    };
    let uncovered_mappings: Vec<_> = target
        .manifest_mappings
        .iter()
        .filter(|m| {
            !core
                .segments
                .iter()
                .any(|s| s.p_vaddr <= m.start && s.p_vaddr.saturating_add(s.p_filesz) >= m.end)
        })
        .map(|m| serde_json::json!({"start":m.start,"end":m.end}))
        .collect();
    EvidenceRecordItem {
        record_id: format!("runtime:core:{}:input_validation", target.target_id),
        target_id: target.target_id.clone(),
        input_id: format!("core:{}", target.target_id),
        kind: "input_validation".into(),
        detail_file: None,
        json_pointer: None,
        payload: serde_json::json!({"manifest_host_pid":target.host_pid,"core_pid":observed_pid,
            "pid_status":pid_status,"thread_ids":thread_ids,"expected_thread_ids":expected_threads,"thread_list_match":thread_match,
            "stack_pointers_outside_mappings":invalid_stacks,"declared_memory_bytes":coverage.0,
            "captured_file_bytes":coverage.1,"partial_segments":coverage.2,
            "manifest_mapping_ranges":target.manifest_mappings.len(),"manifest_ranges_not_fully_captured":uncovered_mappings,"exhaustive":false}),
    }
}

const TASK_STATE_BITS: &[(u64, &str)] = &[
    (1, "RUNNING"),
    (2, "COMPLETE"),
    (4, "NOTIFIED"),
    (8, "JOIN_INTEREST"),
    (16, "JOIN_WAKER"),
    (32, "CANCELLED"),
];

pub fn analyze_rust(
    target: &PodTarget,
    core: &ElfCore,
    identity: &RuntimeIdentity,
) -> TargetAnalysisResult {
    analyze_rust_with_progress(
        target,
        core,
        identity,
        &kkrow_core::progress::Reporter::default(),
    )
}

pub fn analyze_rust_with_progress(
    target: &PodTarget,
    core: &ElfCore,
    identity: &RuntimeIdentity,
    progress: &kkrow_core::progress::Reporter,
) -> TargetAnalysisResult {
    let stage = progress.start("rust", "ELF images / symbols / function boundaries");
    if let Err(error) = core.validate_x86_64_layout() {
        stage.finish("unavailable");
        return crate::make_unavailable_target(target, &error.to_string());
    }
    let mut ctx = ElfAnalysisContext::build(core);
    discover_eh_less_functions(core, &mut ctx);
    stage.finish("complete");
    let prefix = format!("runtime:core:{}", target.target_id);
    let core_input_id = format!("core:{}", target.target_id);
    let mut issues: Vec<String> = Vec::new();

    let profile_entry = lookup_rust_profile_for_libc(
        identity.rustc_release.as_deref(),
        identity.rustc_commit.as_deref(),
        &identity.libc_family,
    );
    let profile: Option<&'static RustProfileData> = profile_entry.map(|(_, p)| p);
    // Take names from the image before adding guesses from signature matching.
    let named_main = crate::rust_scope::named_main_functions(&ctx, core.main_image_path());
    if let Some(p) = profile {
        enrich_rust_signatures(&mut ctx, core, &p.signatures);
    } else {
        issues.push(
            "no exact Rust target and release profile found; using common object offsets without version-specific function signatures"
                .to_string(),
        );
    }

    let stage = progress.start("rust", "thread stacks / saved CPU state");
    // 1. Thread stack unwinding (CFI + stack_scan + Rust demangling).
    let mut threads_json: Vec<serde_json::Value> = core
        .prstatus
        .iter()
        .map(|pr| unwind_thread_full(core, &ctx, pr))
        .collect();

    let mut frame_seed_pcs = Vec::new();
    for pr in &core.prstatus {
        frame_seed_pcs.push(pr.rip);
    }
    for tj in &threads_json {
        if let Some(frames) = tj.get("frames").and_then(|v| v.as_array()) {
            for f in frames {
                if let Some(pc_hex) = f.get("pc").and_then(|v| v.as_str()) {
                    if let Ok(pc) = u64::from_str_radix(pc_hex.trim_start_matches("0x"), 16) {
                        frame_seed_pcs.push(pc);
                    }
                }
            }
        }
    }

    stage.finish("complete");
    let fn_starts: HashSet<u64> = ctx.functions.iter().map(|f| f.0).collect();
    let vtables = find_dyn_vtables(core, &ctx, &fn_starts);
    let mut native_ctx = crate::code_recon::NativeCodeContext::default();
    for vt in &vtables {
        let mut methods_by_offset = HashMap::new();
        if let Some(ref dn) = vt.drop_name {
            methods_by_offset.insert(0, dn.clone());
        }
        for (idx, mname) in vt.method_names.iter().enumerate() {
            methods_by_offset.insert(0x18 + (idx as u64) * 8, mname.clone());
        }
        native_ctx.vtables_by_addr.insert(
            vt.address,
            crate::code_recon::VtableMethodMap {
                owner_type: dyn_trait_label(vt),
                methods_by_offset,
            },
        );
    }
    let rw_refs = crate::code_recon::discover_main_rw_global_refs(core, &ctx);
    crate::code_idioms::populate_native_live_globals(core, &ctx, &rw_refs, &mut native_ctx);
    let stage = progress.start("rust", "heap / typed objects");
    // 3. glibc heap census (plus note foreign allocator if present).
    let mut heap = recover_rust_heap(core);
    if identity.libc_family == "musl" {
        heap.allocations.clear();
        heap.free.clear();
        heap.unknown.clear();
        heap.status = "unsupported".into();
        heap.issues.push(
            "musl allocation metadata decoder unavailable; glibc layout must not be applied".into(),
        );
    }
    for m in &identity.markers {
        if let Some(alloc_name) = m.strip_prefix("alloc_") {
            heap.main_allocator = alloc_name.to_string();
            issues.push(format!(
                "heap: global allocator marker {alloc_name}; glibc blocks walked where present"
            ));
        }
    }
    issues.extend(heap.issues.iter().map(|s| format!("heap: {s}")));

    // 4. Rust std typed objects & dyn vtables.
    let std_objects = infer_rust_objects(core, &ctx, &heap, profile, &vtables);

    stage.finish("complete");
    let stage = progress.start("rust", "Tokio tasks");
    // 5. Tokio tasks recovery.
    let tasks = recover_tokio_tasks(core, &ctx, &heap, &fn_starts);

    stage.finish("complete");
    let stage = progress.start("rust", "reference graph / selected function analysis");
    let graph = crate::rust_scope::reference_graph(core, &heap, &ctx);
    let mut seeds = frame_seed_pcs.clone();
    for obj in &std_objects {
        if let Some(vt_addr) = obj
            .extra
            .get("vtable")
            .and_then(|v| v.as_str())
            .and_then(|v| u64::from_str_radix(v.trim_start_matches("0x"), 16).ok())
        {
            if let Some(vt) = vtables.iter().find(|v| v.address == vt_addr) {
                seeds.extend(vt.methods.iter().copied());
                if vt.drop != 0 {
                    seeds.push(vt.drop);
                }
            }
        }
    }
    seeds.extend(tasks.iter().map(|t| t.poll_addr));
    if let Some(roots) = graph["function_roots"].as_array() {
        seeds.extend(roots.iter().filter_map(|v| v.as_u64()));
    }
    let full = std::env::var("KKROW_RUST_CODE_MODE")
        .or_else(|_| std::env::var("RRUDROK_RUST_CODE_MODE"))
        .as_deref()
        == Ok("full");
    let focus_pcs =
        std::env::var("KKROW_RUST_FOCUS_PCS").or_else(|_| std::env::var("RRUDROK_RUST_FOCUS_PCS"));
    let focus_pcs_explicit = focus_pcs.is_ok();
    if let Ok(addresses) = focus_pcs {
        for address in addresses.split(',') {
            if let Ok(pc) = u64::from_str_radix(address.trim().trim_start_matches("0x"), 16) {
                seeds.insert(0, pc);
            }
        }
    }
    let mut selected = crate::rust_scope::selected_functions(&ctx, &seeds, 256);
    if !full && selected.is_empty() && !focus_pcs_explicit {
        let main_base = core
            .main_image_path()
            .map(|p| p.strip_suffix(" (deleted)").unwrap_or(p))
            .unwrap_or("");
        for (start, end, _, img_path) in &ctx.functions {
            if *end <= *start {
                continue;
            }
            let clean = img_path.strip_suffix(" (deleted)").unwrap_or(img_path);
            if main_base.is_empty() || clean == main_base {
                selected.insert(*start);
                if selected.len() >= 256 {
                    break;
                }
            }
        }
        if selected.is_empty() {
            for (start, end, _, _) in &ctx.functions {
                if *end > *start {
                    selected.insert(*start);
                    if selected.len() >= 256 {
                        break;
                    }
                }
            }
        }
    }
    let mut code = if full {
        reconstruct_code_batch(
            core,
            &ctx,
            RuntimeDialect::Rust,
            None,
            Some(&native_ctx),
            &frame_seed_pcs,
            None,
        )
    } else {
        reconstruct_code_batch(
            core,
            &ctx,
            RuntimeDialect::Rust,
            None,
            Some(&native_ctx),
            &seeds,
            Some(&selected),
        )
    };
    if !full {
        // One direct-call hop, with a fixed total bound. No recursive expansion.
        let targets: Vec<_> = code
            .functions
            .iter()
            .flat_map(|function| &function.calls)
            .filter_map(|c| c.target.as_deref())
            .filter_map(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
            .collect();
        let extra: HashSet<_> = crate::rust_scope::selected_functions(&ctx, &targets, 512)
            .difference(&selected)
            .copied()
            .collect();
        let mut extra: Vec<_> = extra.into_iter().collect();
        extra.sort_unstable();
        extra.truncate(512usize.saturating_sub(selected.len()));
        let mut extra: HashSet<_> = extra.into_iter().collect();
        // A saved stack may contain only library waits. Keep public functions from
        // the application visible without displacing any observed or direct calls.
        if !focus_pcs_explicit {
            let additional: Vec<_> = named_main
                .iter()
                .copied()
                .filter(|addr| !selected.contains(addr) && !extra.contains(addr))
                .take(128)
                .collect();
            extra.extend(additional);
        }
        if !extra.is_empty() {
            let expanded = reconstruct_code_batch(
                core,
                &ctx,
                RuntimeDialect::Rust,
                None,
                Some(&native_ctx),
                &targets,
                Some(&extra),
            );
            selected.extend(extra);
            code.functions.extend(expanded.functions);
            code.issues.extend(expanded.issues);
        }
    }
    crate::call_inputs::resolve(&mut code);
    if !full {
        crate::rust_view::call_effects::augment(core, &ctx, &mut code, &frame_seed_pcs);
    }
    issues.extend(code.issues.clone());
    let decoded: HashSet<_> = code.functions.iter().map(|f| f.start).collect();
    let deferred = ctx
        .functions
        .iter()
        .filter(|f| !decoded.contains(&f.0))
        .count();
    if !full && deferred > 0 {
        issues.push(format!(
            "focused code analysis: {deferred} function ranges deferred; full inventory retained"
        ));
    }
    stage.finish("complete");
    let stage = progress.start("rust", "values / evidence records");
    // 6. Rust artifacts (envp, URLs, endpoints, typed strings, live/freed heap strings).
    let artifacts = extract_rust_artifacts(core, &heap, &std_objects);

    let mut records: Vec<EvidenceRecordItem> = Vec::new();
    let mut observations: Vec<TargetObservationRecord> = Vec::new();
    let mut code_units = Vec::new();
    let mut code_reps = Vec::new();
    let mut blobs = Vec::new();
    let mut runtime_objects: Vec<RuntimeObjectRecord> = Vec::new();

    const MAX_RUST_INVENTORY_FUNCTIONS: usize = 5_000;
    const MAX_RUST_DEFERRED_UNITS: usize = 1_000;
    let total_funcs = ctx.functions.len();
    let inventory_truncated = total_funcs > MAX_RUST_INVENTORY_FUNCTIONS;
    let inventory_funcs: Vec<serde_json::Value> = if inventory_truncated {
        ctx.functions
            .iter()
            .filter(|f| decoded.contains(&f.0))
            .chain(ctx.functions.iter().filter(|f| !decoded.contains(&f.0)))
            .take(MAX_RUST_INVENTORY_FUNCTIONS)
            .map(|f| serde_json::json!({"start":f.0,"end":f.1,"name":f.2,"image":f.3}))
            .collect()
    } else {
        ctx.functions
            .iter()
            .map(|f| serde_json::json!({"start":f.0,"end":f.1,"name":f.2,"image":f.3}))
            .collect()
    };

    for (kind, payload) in [
        ("rust_reference_graph", graph),
        (
            "rust_function_inventory",
            serde_json::json!({
                "mode":if full {"full"} else {"focused"},"detailed_functions":code.functions.len(),
                "total_functions":total_funcs,"truncated_inventory":inventory_truncated,
                "deferred_ranges":deferred,"detailed_starts":code.functions.iter().map(|f|f.start).collect::<Vec<_>>(),"selection_limit":if full {crate::code_recon::MAX_DECODED_FUNCTIONS} else if focus_pcs_explicit {512} else {640},"direct_call_hops":1,"execution_history":false,"exhaustive":false,
                "functions":inventory_funcs
            }),
        ),
    ] {
        records.push(EvidenceRecordItem {
            record_id: format!("{prefix}:{kind}"),
            target_id: target.target_id.clone(),
            input_id: core_input_id.clone(),
            kind: kind.to_string(),
            detail_file: None,
            json_pointer: None,
            payload,
        });
    }

    let mut seen_issues = HashSet::new();
    let unique_issues: Vec<String> = issues
        .into_iter()
        .filter(|i| seen_issues.insert(i.clone()))
        .collect();
    let state_status = if unique_issues.is_empty() {
        "complete"
    } else {
        "partial"
    };

    let format_family = identity
        .rustc_release
        .as_deref()
        .map(format_family_for_release)
        .unwrap_or("unknown");

    let ident_payload = serde_json::json!({
        "runtime": "rust",
        "identification": identity,
        "rust_version": identity.version,
        "backend": "elf_resident_cfi_rust",
        "status": state_status,
        "capture_status": target.capture_status,
        "routing": {
            "status": identity.routing_status,
            "version": identity.version,
            "profile": identity.profile_key,
            "format_family": format_family,
        },
        "profile": identity.profile_key,
        "toolchains": identity.toolchains,
        "crates": identity.crates.iter().take(200).collect::<Vec<_>>(),
        "libc": identity.libc_family,
        "issues": unique_issues,
        "execution_history": false,
    });
    make_identity_observation(
        target,
        &prefix,
        &core_input_id,
        ident_payload,
        "available",
        &mut records,
        &mut observations,
    );

    make_code_records(
        target,
        &prefix,
        &core_input_id,
        "rust_function",
        "rust_runtime_analyzer",
        "0.1.0",
        &code,
        &mut records,
        &mut code_units,
        &mut code_reps,
        &mut blobs,
    );
    if !full {
        for (start, end, name, path) in ctx
            .functions
            .iter()
            .filter(|f| !decoded.contains(&f.0))
            .take(MAX_RUST_DEFERRED_UNITS)
        {
            let id = format!("{prefix}:function:{start:x}");
            records.push(EvidenceRecordItem{record_id:id.clone(),target_id:target.target_id.clone(),
                input_id:core_input_id.clone(),kind:"rust_function_deferred".into(),detail_file:None,json_pointer:None,
                payload:serde_json::json!({"start":start,"end":end,"name":name,"status":"deferred","reason":"outside_focused_selection"})});
            code_units.push(crate::CodeUnitRecord {
                unit_id: id.clone(),
                target_id: target.target_id.clone(),
                input_id: core_input_id.clone(),
                module_id: path.clone(),
                name: name.clone(),
                kind: "function".into(),
                record_id: id,
                start_addr: *start,
                end_addr: *end,
            });
        }
    }

    let decoded_starts: HashSet<String> = code
        .functions
        .iter()
        .map(|f| format!("{:#x}", f.start))
        .collect();
    for (idx, tj) in threads_json.iter_mut().enumerate() {
        if let Some(frames) = tj.get_mut("frames").and_then(|v| v.as_array_mut()) {
            for f in frames.iter_mut() {
                let fa = f
                    .get("function_address")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                if let Some(addr_hex) = fa {
                    if decoded_starts.contains(&addr_hex) {
                        let raw_hex = addr_hex.trim_start_matches("0x");
                        if let Some(obj) = f.as_object_mut() {
                            obj.insert(
                                "code_unit".to_string(),
                                serde_json::json!(format!("{prefix}:function:{raw_hex}")),
                            );
                        }
                    }
                }
            }
        }
        let rec_id = format!("{prefix}:frames:{idx}");
        records.push(EvidenceRecordItem {
            record_id: rec_id.clone(),
            target_id: target.target_id.clone(),
            input_id: core_input_id.clone(),
            kind: "frames".to_string(),
            detail_file: Some("runtime-state.json".to_string()),
            json_pointer: Some(format!("/threads/{idx}")),
            payload: tj.clone(),
        });
        observations.push(TargetObservationRecord {
            target_id: target.target_id.clone(),
            section: "frames".to_string(),
            record_id: rec_id,
            status: "available".to_string(),
        });
    }

    let heap_rec_id = format!("{prefix}:heap");
    records.push(EvidenceRecordItem {
        record_id: heap_rec_id.clone(),
        target_id: target.target_id.clone(),
        input_id: core_input_id.clone(),
        kind: "memory".to_string(),
        detail_file: Some("runtime-state.json".to_string()),
        json_pointer: Some("/heap".to_string()),
        payload: serde_json::json!({ "heap": heap.summary_json() }),
    });
    observations.push(TargetObservationRecord {
        target_id: target.target_id.clone(),
        section: "memory".to_string(),
        record_id: heap_rec_id,
        status: "available".to_string(),
    });

    // Emit typed std objects + heap blocks holding printable text.
    let mut type_counts: BTreeMap<String, (&str, &str, usize)> = BTreeMap::new();
    let mut typed_targets = HashSet::new();
    for (idx, item) in std_objects.iter().enumerate() {
        typed_targets.insert(item.target);
        let obj_id = format!("{prefix}:object:std:{idx}:{:x}", item.location);
        let mut payload = serde_json::json!({
            "id": format!("std_{idx}"),
            "location": format!("{:#x}", item.location),
            "target": format!("{:#x}", item.target),
            "type": item.type_name,
            "kind": item.kind,
            "holder": item.holder,
            "value": item.value,
            "len": item.len,
            "cap": item.cap,
            "rule": "profile_layout_and_vtable",
        });
        if let (Some(dst), Some(extra)) = (payload.as_object_mut(), item.extra.as_object()) {
            for (k, v) in extra {
                dst.insert(k.clone(), v.clone());
            }
        }
        records.push(EvidenceRecordItem {
            record_id: obj_id.clone(),
            target_id: target.target_id.clone(),
            input_id: core_input_id.clone(),
            kind: "runtime_object".to_string(),
            detail_file: Some("runtime-state.json".to_string()),
            json_pointer: Some(format!("/objects/{idx}")),
            payload,
        });
        runtime_objects.push(RuntimeObjectRecord {
            object_id: obj_id,
            target_id: target.target_id.clone(),
            input_id: core_input_id.clone(),
            address: Some(item.location),
            type_name: item.type_name.clone(),
            object_kind: format!("rust_{}", item.kind),
            status: "candidate".to_string(),
        });
        let entry = type_counts
            .entry(item.type_name.clone())
            .or_insert(("rust", "typed_std", 0));
        entry.2 += 1;
    }

    // Also expose live heap blocks containing meaningful strings (covers Arc<Mutex<String>> or interior buffers)
    for (h_idx, alloc) in heap.allocations.iter().take(3000).enumerate() {
        let len = alloc.size.min(4096);
        let Some(bytes) = core.read_virt(alloc.address, len) else {
            continue;
        };
        let runs = extract_printable_runs(&bytes, 6, 8);
        if runs.is_empty() {
            continue;
        }
        let preview: String = runs[0].text.chars().take(48).collect();
        let obj_id = format!("{prefix}:object:heap:{:x}", alloc.address);
        let payload = serde_json::json!({
            "address": format!("{:#x}", alloc.address),
            "size": alloc.size,
            "arena": alloc.arena,
            "text": runs,
            "kind": "heap_block",
        });
        records.push(EvidenceRecordItem {
            record_id: obj_id.clone(),
            target_id: target.target_id.clone(),
            input_id: core_input_id.clone(),
            kind: "runtime_object".to_string(),
            detail_file: Some("runtime-state.json".to_string()),
            json_pointer: Some(format!("/heap_blocks/{h_idx}")),
            payload,
        });
        runtime_objects.push(RuntimeObjectRecord {
            object_id: obj_id,
            target_id: target.target_id.clone(),
            input_id: core_input_id.clone(),
            address: Some(alloc.address),
            type_name: format!("heap block {} bytes \"{preview}\"", alloc.size),
            object_kind: "heap_block".to_string(),
            status: "observed".to_string(),
        });
    }

    // Tokio tasks -> runtime_objects + target_observations(section="tasks")
    for (idx, task) in tasks.iter().enumerate() {
        let obj_id = format!("{prefix}:task:{:x}", task.address);
        let payload = serde_json::json!({
            "address": format!("{:#x}", task.address),
            "task_id": task.task_id,
            "state": task.state,
            "flags": task.flags,
            "references": task.references,
            "allocation_size":task.allocation_size,
            "vtable": format!("{:#x}", task.vtable),
            "poll": {
                "address": format!("{:#x}", task.poll_addr),
                "name": task.poll_name,
            },
            "future_bytes": task.future_bytes,
            "strings": task.strings,
            "kind": "tokio_task",
            "status": "heuristic",
            "execution_history": false,
        });
        records.push(EvidenceRecordItem {
            record_id: obj_id.clone(),
            target_id: target.target_id.clone(),
            input_id: core_input_id.clone(),
            kind: "runtime_object".to_string(),
            detail_file: Some("runtime-state.json".to_string()),
            json_pointer: Some(format!("/tasks/{idx}")),
            payload,
        });
        runtime_objects.push(RuntimeObjectRecord {
            object_id: obj_id.clone(),
            target_id: target.target_id.clone(),
            input_id: core_input_id.clone(),
            address: Some(task.address),
            type_name: "tokio::runtime::task".to_string(),
            object_kind: "rust_tokio_task".to_string(),
            status: "candidate".to_string(),
        });
        observations.push(TargetObservationRecord {
            target_id: target.target_id.clone(),
            section: "tasks".to_string(),
            record_id: obj_id,
            status: "available".to_string(),
        });
    }

    // Types summary (std types + dyn vtables)
    let mut type_idx = 0usize;
    for (tname, (lang, kind, count)) in &type_counts {
        let rec_id = format!("{prefix}:type:{type_idx}");
        type_idx += 1;
        records.push(EvidenceRecordItem {
            record_id: rec_id.clone(),
            target_id: target.target_id.clone(),
            input_id: core_input_id.clone(),
            kind: "types".to_string(),
            detail_file: None,
            json_pointer: None,
            payload: serde_json::json!({
                "type_name": tname,
                "language": lang,
                "kind": kind,
                "instances": count,
                "basis": "std layout from the embedded profile",
            }),
        });
        observations.push(TargetObservationRecord {
            target_id: target.target_id.clone(),
            section: "types".to_string(),
            record_id: rec_id,
            status: "available".to_string(),
        });
    }
    for vt in vtables.iter().take(400) {
        let rec_id = format!("{prefix}:type:{type_idx}");
        type_idx += 1;
        let tname = vt
            .drop_name
            .as_deref()
            .map(|d| format!("dyn vtable ({d})"))
            .unwrap_or_else(|| format!("dyn vtable {:#x}", vt.address));
        records.push(EvidenceRecordItem {
            record_id: rec_id.clone(),
            target_id: target.target_id.clone(),
            input_id: core_input_id.clone(),
            kind: "types".to_string(),
            detail_file: None,
            json_pointer: None,
            payload: serde_json::json!({
                "type_name": tname,
                "language": "rust",
                "kind": "dyn_vtable",
                "vtable": format!("{:#x}", vt.address),
                "drop": format!("{:#x}", vt.drop),
                "drop_name": vt.drop_name,
                "size": vt.size,
                "align": vt.align,
                "methods": vt.methods.iter().map(|m| format!("{m:#x}")).collect::<Vec<_>>(),
                "method_names": vt.method_names,
                "basis": "drop/size/align header followed by code pointers",
            }),
        });
        observations.push(TargetObservationRecord {
            target_id: target.target_id.clone(),
            section: "types".to_string(),
            record_id: rec_id,
            status: "available".to_string(),
        });
    }

    // Known Native/Rust library structures (glibc FILE*, sqlite3, Curl_easy, std::process::Child, h2)
    for (idx, item) in
        crate::lib_extract::extract_native_and_rust_libraries(core, &ctx, &heap, true)
            .into_iter()
            .enumerate()
    {
        let rec_id = format!("{prefix}:lib:{idx}:{}", item.kind);
        records.push(EvidenceRecordItem {
            record_id: rec_id.clone(),
            target_id: target.target_id.clone(),
            input_id: core_input_id.clone(),
            kind: item.kind.clone(),
            detail_file: None,
            json_pointer: None,
            payload: item.payload,
        });
        runtime_objects.push(RuntimeObjectRecord {
            object_id: rec_id,
            target_id: target.target_id.clone(),
            input_id: core_input_id.clone(),
            address: Some(item.address),
            type_name: item.type_name,
            object_kind: item.kind,
            status: "observed".to_string(),
        });
    }

    // Artifacts
    for (idx, art) in artifacts.iter().enumerate() {
        let rec_id = format!("{prefix}:artifacts:{idx}");
        records.push(EvidenceRecordItem {
            record_id: rec_id.clone(),
            target_id: target.target_id.clone(),
            input_id: core_input_id.clone(),
            kind: "memory".to_string(),
            detail_file: Some("artifacts.json".to_string()),
            json_pointer: Some(format!("/artifacts/{idx}")),
            payload: serde_json::json!({ "artifact": art }),
        });
        observations.push(TargetObservationRecord {
            target_id: target.target_id.clone(),
            section: "memory".to_string(),
            record_id: rec_id,
            status: "available".to_string(),
        });
    }

    // Recover named Rust globals + stdlib FD handle types (File/TcpStream/TcpListener/Child)
    let mut runtime_roots: Vec<RuntimeRootRecord> = Vec::new();
    let mut runtime_links: Vec<RuntimeLinkRecord> = Vec::new();
    let main_clean = core
        .main_image_path()
        .map(|p| p.strip_suffix(" (deleted)").unwrap_or(p))
        .unwrap_or("");
    let mut sorted_obj_syms: Vec<_> = ctx
        .object_symbols
        .iter()
        .filter(|s| {
            !s.is_tls && s.addr != 0 && !s.name.starts_with("__") && !s.name.starts_with(".L")
        })
        .collect();
    sorted_obj_syms.sort_by_key(|s| {
        let clean = s
            .image_path
            .strip_suffix(" (deleted)")
            .unwrap_or(&s.image_path);
        let is_main = !main_clean.is_empty() && clean == main_clean;
        (!is_main, s.addr)
    });
    for (g_idx, sym) in sorted_obj_syms.into_iter().take(400).enumerate() {
        let sz = (sym.size as usize).clamp(4, 256);
        let Some(gbytes) = core.read_virt(sym.addr, sz) else {
            continue;
        };
        let dwarf_ty = ctx
            .dwarf_index
            .as_ref()
            .and_then(|di| di.globals.iter().find(|dg| dg.name == sym.name))
            .and_then(|dg| (!dg.type_name.is_empty()).then(|| dg.type_name.clone()));
        let handle_fd = dwarf_ty
            .as_deref()
            .filter(|tn| {
                tn.contains("fs::File")
                    || tn.contains("net::tcp::TcpStream")
                    || tn.contains("net::tcp::TcpListener")
                    || tn.contains("process::Child")
            })
            .and_then(|_| {
                (0..=gbytes.len().saturating_sub(4).min(24))
                    .step_by(4)
                    .map(|off| i32::from_le_bytes(gbytes[off..off + 4].try_into().unwrap()))
                    .find(|&fd| (0..4096).contains(&fd))
            });
        let ptr_target = (gbytes.len() >= 8)
            .then(|| u64::from_le_bytes(gbytes[0..8].try_into().unwrap()))
            .filter(|&w| w >= 0x1_0000 && core.find_mapping(w).is_some_and(|m| m.is_readable()));
        let obj_id = format!("{prefix}:object:global:{g_idx}:{:x}", sym.addr);
        let root_id = format!("{prefix}:root:global:{g_idx}");
        let type_name = dwarf_ty.clone().unwrap_or_else(|| sym.name.clone());
        let (kind_lbl, payload) = if let Some(fd) = handle_fd {
            (
                "rust_std_handle",
                serde_json::json!({
                    "name": sym.name,
                    "location": format!("{:#x}", sym.addr),
                    "type": type_name,
                    "holder": format!("global:{}", sym.name),
                    "Sysfd": fd,
                    "basis": "elf_symtab_object+dwarf_type",
                }),
            )
        } else {
            (
                "rust_global",
                serde_json::json!({
                    "name": sym.name,
                    "location": format!("{:#x}", sym.addr),
                    "type": type_name,
                    "size": sym.size,
                    "holder": format!("global:{}", sym.name),
                    "value": format!("0x{}", hex::encode(&gbytes[..gbytes.len().min(64)])),
                    "basis": "elf_symtab_object",
                }),
            )
        };
        records.push(EvidenceRecordItem {
            record_id: obj_id.clone(),
            target_id: target.target_id.clone(),
            input_id: core_input_id.to_string(),
            kind: "runtime_object".to_string(),
            detail_file: Some("runtime-state.json".to_string()),
            json_pointer: Some(format!("/globals/{g_idx}")),
            payload,
        });
        runtime_objects.push(RuntimeObjectRecord {
            object_id: obj_id.clone(),
            target_id: target.target_id.clone(),
            input_id: core_input_id.to_string(),
            address: Some(sym.addr),
            type_name,
            object_kind: kind_lbl.to_string(),
            status: "observed".to_string(),
        });
        runtime_roots.push(RuntimeRootRecord {
            root_id: root_id.clone(),
            target_id: target.target_id.clone(),
            input_id: core_input_id.to_string(),
            kind: "global_var".to_string(),
            root_name: Some(sym.name.clone()),
            goroutine_address: None,
            frame_index: None,
            slot_address: sym.addr,
            value_address: ptr_target,
            func_name: None,
            raw_pc: None,
            argp: None,
            frame_identity: None,
            status: "confirmed".to_string(),
            target_object_id: Some(obj_id.clone()),
            basis: "elf_symtab_stt_object".to_string(),
        });
        if let Some(pt) = ptr_target {
            runtime_links.push(RuntimeLinkRecord {
                link_id: format!("{prefix}:link:global:{g_idx}"),
                target_id: target.target_id.clone(),
                input_id: core_input_id.to_string(),
                source_id: root_id,
                dst_id: obj_id,
                relationship: "points_to".to_string(),
                member_name: Some(sym.name.clone()),
                element_index: None,
                status: "observed".to_string(),
                record_id: Some(format!("{pt:#x}")),
                basis: "elf_symtab_pointer".to_string(),
            });
        }
    }

    // Unnamed RIP-relative RW globals inside the main Rust binary (.data/.bss)
    for (rw_idx, (va, span_len)) in crate::code_recon::discover_main_rw_global_refs(core, &ctx)
        .into_iter()
        .enumerate()
    {
        let Some(gbytes) = core.read_virt(va, span_len) else {
            continue;
        };
        let ptr_target = (gbytes.len() >= 8)
            .then(|| u64::from_le_bytes(gbytes[0..8].try_into().unwrap()))
            .filter(|&w| w >= 0x1_0000 && core.find_mapping(w).is_some_and(|m| m.is_readable()));
        let read_utf8_cand = |ptr: u64, len: u64| -> Option<String> {
            if ptr < 0x1_0000 || !(1..=4096).contains(&len) {
                return None;
            }
            let b = core.read_virt(ptr, len as usize)?;
            let s = std::str::from_utf8(&b).ok()?;
            (!s.bytes().any(|c| c == 0)).then(|| s.to_string())
        };
        let string_val = if gbytes.len() >= 24 {
            let w0 = u64::from_le_bytes(gbytes[0..8].try_into().unwrap());
            let w1 = u64::from_le_bytes(gbytes[8..16].try_into().unwrap());
            let w2 = u64::from_le_bytes(gbytes[16..24].try_into().unwrap());
            read_utf8_cand(w0, w2)
                .filter(|_| w1 >= w2)
                .or_else(|| read_utf8_cand(w1, w2).filter(|_| w0 >= w2))
                .or_else(|| read_utf8_cand(w0, w1))
        } else if gbytes.len() >= 16 {
            let w0 = u64::from_le_bytes(gbytes[0..8].try_into().unwrap());
            let w1 = u64::from_le_bytes(gbytes[8..16].try_into().unwrap());
            read_utf8_cand(w0, w1)
        } else {
            None
        };
        let name = format!("rw_global@{va:#x}");
        let raw_hex = format!("0x{}", hex::encode(&gbytes[..gbytes.len().min(64)]));
        let mut payload = serde_json::json!({
            "name": name,
            "location": format!("{va:#x}"),
            "type": "main_rw_global",
            "type_name": "main_rw_global",
            "size": span_len,
            "holder": format!("global:{name}"),
            "value": raw_hex,
            "basis": "main_rip_rel_rw_global",
        });
        if let Some(sv) = string_val {
            payload["string_value"] = serde_json::json!(sv);
        }
        let obj_id = format!("{prefix}:object:rw_global:{rw_idx}:{va:x}");
        let root_id = format!("{prefix}:root:rw_global:{rw_idx}");
        records.push(EvidenceRecordItem {
            record_id: obj_id.clone(),
            target_id: target.target_id.clone(),
            input_id: core_input_id.to_string(),
            kind: "runtime_object".to_string(),
            detail_file: Some("runtime-state.json".to_string()),
            json_pointer: Some(format!("/rw_globals/{rw_idx}")),
            payload,
        });
        runtime_objects.push(RuntimeObjectRecord {
            object_id: obj_id.clone(),
            target_id: target.target_id.clone(),
            input_id: core_input_id.to_string(),
            address: Some(va),
            type_name: "main_rw_global".to_string(),
            object_kind: "rust_global".to_string(),
            status: "observed".to_string(),
        });
        runtime_roots.push(RuntimeRootRecord {
            root_id: root_id.clone(),
            target_id: target.target_id.clone(),
            input_id: core_input_id.to_string(),
            kind: "global_var".to_string(),
            root_name: Some(name.clone()),
            goroutine_address: None,
            frame_index: None,
            slot_address: va,
            value_address: ptr_target,
            func_name: None,
            raw_pc: None,
            argp: None,
            frame_identity: None,
            status: "confirmed".to_string(),
            target_object_id: Some(obj_id.clone()),
            basis: "main_rip_rel_rw_global".to_string(),
        });
        if let Some(pt) = ptr_target {
            runtime_links.push(RuntimeLinkRecord {
                link_id: format!("{prefix}:link:rw_global:{rw_idx}"),
                target_id: target.target_id.clone(),
                input_id: core_input_id.to_string(),
                source_id: root_id,
                dst_id: obj_id,
                relationship: "points_to".to_string(),
                member_name: Some(name),
                element_index: None,
                status: "observed".to_string(),
                record_id: Some(format!("{pt:#x}")),
                basis: "main_rip_rel_rw_global_pointer".to_string(),
            });
        }
    }

    let decoded_count = code
        .functions
        .iter()
        .filter(|f| !f.instructions.is_empty())
        .count();
    let frame_count: usize = threads_json
        .iter()
        .filter_map(|t| t.get("frames").and_then(|v| v.as_array()).map(|a| a.len()))
        .sum();
    let total_objects = std_objects.len() + tasks.len() + runtime_roots.len();
    let total_types = type_counts.len() + vtables.len();

    let mut capabilities = vec![
        CapabilityRecord {
            feature: "code".to_string(),
            status: crate::availability(&code.status, decoded_count, &code.issues).to_string(),
            target_id: target.target_id.clone(),
        },
        CapabilityRecord {
            feature: "objects".to_string(),
            status: crate::availability(state_status, total_objects, &unique_issues).to_string(),
            target_id: target.target_id.clone(),
        },
        CapabilityRecord {
            feature: "goroutines".to_string(),
            status: "unsupported".to_string(),
            target_id: target.target_id.clone(),
        },
        CapabilityRecord {
            feature: "frames".to_string(),
            status: crate::availability(state_status, frame_count, &unique_issues).to_string(),
            target_id: target.target_id.clone(),
        },
        CapabilityRecord {
            feature: "types".to_string(),
            status: crate::availability(state_status, total_types, &unique_issues).to_string(),
            target_id: target.target_id.clone(),
        },
        CapabilityRecord {
            feature: "tasks".to_string(),
            status: if tasks.is_empty() {
                "no_match".to_string()
            } else {
                "available".to_string()
            },
            target_id: target.target_id.clone(),
        },
    ];
    let _ = &mut capabilities;

    records.push(input_validation_record(target, core));
    stage.finish(state_status);
    TargetAnalysisResult {
        target_id: target.target_id.clone(),
        engine: "runtime".to_string(),
        runtime: "rust".to_string(),
        version: identity.version.clone(),
        status: state_status.to_string(),
        records,
        observations,
        code_units,
        code_reps,
        blobs,
        runtime_objects,
        goroutines: Vec::new(),
        capabilities,
        runtime_issues: crate::build_warnings(
            &target.target_id,
            "rust_analysis_incomplete",
            &unique_issues,
        ),
        core_scan: None,
        runtime_roots,
        runtime_links,
    }
}

struct DynVtable {
    address: u64,
    drop: u64,
    drop_name: Option<String>,
    size: u64,
    align: u64,
    methods: Vec<u64>,
    method_names: Vec<String>,
}

fn find_dyn_vtables(
    core: &ElfCore,
    ctx: &ElfAnalysisContext,
    fn_starts: &HashSet<u64>,
) -> Vec<DynVtable> {
    if fn_starts.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let main_path = core.main_image_path().unwrap_or("");
    let main_clean = main_path.strip_suffix(" (deleted)").unwrap_or(main_path);

    let mut candidate_maps: Vec<_> = core
        .mappings
        .iter()
        .filter(|m| {
            m.is_readable()
                && !m.is_executable()
                && !m.path.starts_with('[')
                && m.path != "[heap]"
                && m.path != "[stack]"
                && !m.path.is_empty()
        })
        .collect();
    candidate_maps.sort_by_key(|m| {
        let clean = m.path.strip_suffix(" (deleted)").unwrap_or(&m.path);
        let is_main = !main_clean.is_empty() && clean == main_clean;
        (u8::from(!is_main), m.start)
    });

    for m in candidate_maps {
        let span = (m.end - m.start).min(8 << 20) as usize;
        let Some(bytes) = core.read_virt(m.start, span) else {
            continue;
        };
        let nwords = bytes.len() / 8;
        if nwords < 4 {
            continue;
        }
        let word_at = |idx: usize| -> u64 {
            u64::from_le_bytes(bytes[idx * 8..idx * 8 + 8].try_into().unwrap())
        };
        for i in 0..nwords - 3 {
            let drop = word_at(i);
            let size = word_at(i + 1);
            let align = word_at(i + 2);
            let first = word_at(i + 3);
            if !matches!(align, 1 | 2 | 4 | 8 | 16 | 32 | 64)
                || size % align != 0
                || size > (1 << 24)
            {
                continue;
            }
            if !fn_starts.contains(&first) || (drop != 0 && !fn_starts.contains(&drop)) {
                continue;
            }
            let mut methods = Vec::new();
            let mut method_names = Vec::new();
            let mut j = i + 3;
            while j < nwords && fn_starts.contains(&word_at(j)) && methods.len() < 32 {
                let maddr = word_at(j);
                methods.push(maddr);
                let mname = ctx
                    .resolve_address(maddr)
                    .map(|(n, _, _)| n)
                    .unwrap_or_else(|| format!("sub_{maddr:x}"));
                method_names.push(mname);
                j += 1;
            }
            let drop_name = if drop == 0 {
                None
            } else {
                ctx.resolve_address(drop).map(|(n, _, _)| n)
            };
            out.push(DynVtable {
                address: m.start + (i as u64) * 8,
                drop,
                drop_name,
                size,
                align,
                methods,
                method_names,
            });
            if out.len() >= 16384 {
                return out;
            }
        }
    }
    out
}

struct StdObject {
    location: u64,
    target: u64,
    type_name: String,
    kind: String,
    holder: String,
    value: serde_json::Value,
    len: u64,
    cap: u64,
    extra: serde_json::Value,
}

fn find_alloc_containing<'a>(
    sorted_allocs: &[&'a HeapAllocation],
    addr: u64,
) -> Option<&'a HeapAllocation> {
    let idx = sorted_allocs.partition_point(|a| a.address <= addr);
    if idx == 0 {
        return None;
    }
    let candidate = sorted_allocs[idx - 1];
    if addr >= candidate.address && addr < candidate.address.saturating_add(candidate.size as u64) {
        Some(candidate)
    } else {
        None
    }
}

fn decode_utf8_prefix_printable(bytes: &[u8], truncated: bool) -> Option<String> {
    let valid = match std::str::from_utf8(bytes) {
        Ok(s) => s,
        Err(e) if truncated && e.valid_up_to() > 0 => {
            std::str::from_utf8(&bytes[..e.valid_up_to()]).ok()?
        }
        Err(_) => return None,
    };
    if valid.is_empty()
        || !valid
            .chars()
            .all(|c| !c.is_control() || matches!(c, '\t' | '\n' | '\r'))
    {
        return None;
    }
    Some(valid.to_string())
}

fn dyn_trait_label(vt: &DynVtable) -> String {
    if let Some(ref dn) = vt.drop_name {
        if let Some(inner) = dn
            .split("drop_in_place<")
            .nth(1)
            .and_then(|s| s.strip_suffix('>'))
        {
            return inner.to_string();
        }
        return dn.clone();
    }
    format!("vtable_{:#x}", vt.address)
}

fn preview_dyn_target(core: &ElfCore, addr: u64, size: u64) -> serde_json::Value {
    let read_sz = (size as usize).clamp(8, 256);
    let Some(bytes) = core.read_virt(addr, read_sz) else {
        return serde_json::json!(null);
    };
    let runs = extract_printable_runs(&bytes, 4, 4);
    if !runs.is_empty() {
        return serde_json::json!(runs.into_iter().map(|r| r.text).collect::<Vec<_>>());
    }
    let words: Vec<String> = bytes
        .chunks_exact(8)
        .take(8)
        .map(|c| format!("{:#x}", u64::from_le_bytes(c.try_into().unwrap())))
        .collect();
    serde_json::json!({ "words": words })
}

fn infer_rust_objects(
    core: &ElfCore,
    _ctx: &ElfAnalysisContext,
    heap: &HeapReport,
    profile: Option<&RustProfileData>,
    vtables: &[DynVtable],
) -> Vec<StdObject> {
    const ELEMENT_SIZES: &[u64] = &[1, 2, 4, 8, 12, 16, 24, 32, 40, 48, 56, 64, 72, 80, 96, 128];
    const MAX_PER_CATEGORY: usize = 2500;
    let mut out = Vec::new();

    let off = |key: &str, default_bytes: usize| -> usize {
        profile
            .and_then(|p| p.layouts.get(key).copied())
            .unwrap_or(default_bytes)
    };
    let cap_i = off("vec.cap", 0) / 8;
    let ptr_i = off("vec.ptr", 8) / 8;
    let len_i = off("vec.len", 16) / 8;
    let vec_width = cap_i.max(ptr_i).max(len_i) + 1;

    let ctrl_i = off("rawtable.ctrl", 0) / 8;
    let mask_i = off("rawtable.bucket_mask", 8) / 8;
    let growth_i = off("rawtable.growth_left", 16) / 8;
    let items_i = off("rawtable.items", 24) / 8;
    let rawtable_width = ctrl_i.max(mask_i).max(growth_i).max(items_i) + 1;

    let arc_strong_off = off("arc.strong", 0) as u64;
    let arc_weak_off = off("arc.weak", 8) as u64;
    let arc_data_off = off("arc.data", 16) as u64;
    let string_vec_off = off("string.vec", 0) as u64;
    let mutex_data_off = off("mutex.data", 8) as u64;

    let mut sorted_allocs: Vec<&HeapAllocation> = heap.allocations.iter().collect();
    sorted_allocs.sort_by_key(|a| a.address);
    let alloc_by_ptr: HashMap<u64, &HeapAllocation> =
        sorted_allocs.iter().map(|&a| (a.address, a)).collect();

    let vtable_by_addr: HashMap<u64, &DynVtable> =
        vtables.iter().map(|vt| (vt.address, vt)).collect();

    // Collect scan regions ordered cleanly: stack -> static -> alloc -> anon.
    let mut stack_regions: Vec<(u64, String, Vec<u8>)> = Vec::new();
    let mut static_regions: Vec<(u64, String, Vec<u8>)> = Vec::new();
    let mut alloc_regions: Vec<(u64, String, Vec<u8>)> = Vec::new();
    let mut anon_regions: Vec<(u64, String, Vec<u8>)> = Vec::new();

    for pr in &core.prstatus {
        if let Some(m) = core.find_mapping(pr.rsp) {
            if m.is_readable() {
                let lo = pr.rsp.saturating_sub(128).max(m.start) & !7;
                let span = (m.end.saturating_sub(lo)).min(4 << 20) as usize;
                if span >= 16 {
                    if let Some(data) = core.read_virt(lo, span) {
                        stack_regions.push((lo, format!("stack:{}", pr.pid), data));
                    }
                }
            }
        }
    }
    let stack_ranges: Vec<(u64, u64)> = core
        .prstatus
        .iter()
        .filter_map(|pr| core.find_mapping(pr.rsp).map(|m| (m.start, m.end)))
        .collect();

    for m in &core.mappings {
        if !m.is_writable() || !m.is_readable() || m.path == "[heap]" || m.path == "[stack]" {
            continue;
        }
        if stack_ranges
            .iter()
            .any(|&(s, e)| m.start == s && m.end == e)
        {
            continue;
        }
        let span = (m.end - m.start).min(4 << 20) as usize;
        if let Some(data) = core.read_virt(m.start, span) {
            if m.path.is_empty() {
                anon_regions.push((m.start, format!("anon:{:#x}", m.start), data));
            } else {
                static_regions.push((m.start, format!("region:{}", m.path), data));
            }
        }
    }
    for &alloc in &sorted_allocs {
        if let Some(data) = core.read_virt(alloc.address, alloc.size.min(64 << 10)) {
            alloc_regions.push((alloc.address, format!("alloc:{:#x}", alloc.address), data));
        }
    }

    let mut seen_kind_loc: HashSet<(&'static str, u64)> = HashSet::new();
    let mut counts: HashMap<&'static str, usize> = HashMap::new();
    let mut pending_strings: Vec<(usize, u64, String)> = Vec::new();

    for (base_va, holder, data) in stack_regions
        .into_iter()
        .chain(static_regions)
        .chain(alloc_regions)
        .chain(anon_regions)
    {
        let skip = ((base_va as usize).wrapping_neg()) % 8;
        if skip + 16 > data.len() {
            continue;
        }
        let usable = (data.len() - skip) / 8 * 8;
        let words: Vec<u64> = data[skip..skip + usable]
            .chunks_exact(8)
            .map(|c| u64::from_le_bytes(c.try_into().unwrap()))
            .collect();
        let n = words.len();

        // Pass A: String / typed Vec<T> headers (glibc heap blocks or writable-VMA fallback when heap allocs empty)
        let allow_fallback_vma = sorted_allocs.is_empty();
        if n >= vec_width {
            for base in 0..=n - vec_width {
                let ptr = words[base + ptr_i];
                let cap = words[base + cap_i];
                let len = words[base + len_i];
                if cap == 0 || len > cap || ptr < 0x1_0000 {
                    continue;
                }
                let (elem_size, alloc_cap_opt) = if let Some(&block) = alloc_by_ptr.get(&ptr) {
                    let matched_elem = ELEMENT_SIZES.iter().copied().find(|&elem| {
                        cap.checked_mul(elem)
                            .map(|bytes_cap| {
                                bytes_cap <= block.size as u64
                                    && (block.size as u64).saturating_sub(24) < bytes_cap
                            })
                            .unwrap_or(false)
                    });
                    let Some(esz) = matched_elem else {
                        continue;
                    };
                    (esz, Some(block.size as u64))
                } else if allow_fallback_vma
                    && cap <= (1 << 20)
                    && len > 0
                    && core
                        .find_mapping(ptr)
                        .is_some_and(|m| m.is_readable() && m.is_writable() && !m.is_executable())
                {
                    (1u64, None)
                } else {
                    continue;
                };
                let location = base_va + (skip as u64) + (base as u64) * 8;

                if elem_size == 1 {
                    let read_len = (len as usize).min(4096);
                    let truncated = (len as usize) > read_len;
                    if let Some(payload) = core.read_virt(ptr, read_len) {
                        if let Some(text) = decode_utf8_prefix_printable(&payload, truncated) {
                            if (!allow_fallback_vma || text.len() >= 4)
                                && seen_kind_loc.insert(("string", location))
                                && *counts.get("string").unwrap_or(&0) < MAX_PER_CATEGORY
                            {
                                *counts.entry("string").or_insert(0) += 1;
                                let idx = out.len();
                                pending_strings.push((idx, location, holder.clone()));
                                out.push(StdObject {
                                    location,
                                    target: ptr,
                                    type_name: "String or Vec<u8> (printable bytes)".to_string(),
                                    kind: "string".to_string(),
                                    holder: holder.clone(),
                                    value: serde_json::json!(text),
                                    len,
                                    cap,
                                    extra: serde_json::json!({ "element_size": 1,"type_candidates":["alloc::string::String","alloc::vec::Vec<u8>"],"semantic_type_proven":false }),
                                });
                            }
                            continue;
                        }
                        if (((!allow_fallback_vma || cap <= 65_536) && alloc_cap_opt.is_some())
                            || (allow_fallback_vma && !payload.is_empty() && cap <= 65_536))
                            && seen_kind_loc.insert(("vec", location))
                            && *counts.get("vec").unwrap_or(&0) < MAX_PER_CATEGORY
                        {
                            *counts.entry("vec").or_insert(0) += 1;
                            out.push(StdObject {
                                location,
                                target: ptr,
                                type_name: "alloc::vec::Vec<u8>".to_string(),
                                kind: "vec".to_string(),
                                holder: holder.clone(),
                                value: serde_json::json!(format!("0x{}", hex::encode(&payload))),
                                len,
                                cap,
                                extra: serde_json::json!({ "element_size": 1 }),
                            });
                        }
                    }
                } else if seen_kind_loc.insert(("vec", location))
                    && *counts.get("vec").unwrap_or(&0) < MAX_PER_CATEGORY
                {
                    let total_read = ((len * elem_size) as usize).min(2048);
                    let preview = core
                        .read_virt(ptr, total_read)
                        .map(|b| {
                            let runs = extract_printable_runs(&b, 4, 8);
                            if runs.is_empty() {
                                serde_json::json!(format!(
                                    "{} elements ({} B each)",
                                    len, elem_size
                                ))
                            } else {
                                serde_json::json!(runs
                                    .into_iter()
                                    .map(|r| r.text)
                                    .collect::<Vec<_>>())
                            }
                        })
                        .unwrap_or_else(|| serde_json::json!(null));
                    *counts.entry("vec").or_insert(0) += 1;
                    out.push(StdObject {
                        location,
                        target: ptr,
                        type_name: format!("alloc::vec::Vec<[{elem_size} bytes]>"),
                        kind: "vec".to_string(),
                        holder: holder.clone(),
                        value: preview,
                        len,
                        cap,
                        extra: serde_json::json!({ "element_size": elem_size }),
                    });
                }
            }
        }

        // Pass B: hashbrown::raw::RawTable (std::collections::HashMap)
        if n >= rawtable_width && !sorted_allocs.is_empty() {
            for base in 0..=n - rawtable_width {
                let ctrl = words[base + ctrl_i];
                let mask = words[base + mask_i];
                let growth = words[base + growth_i];
                let items = words[base + items_i];
                if ctrl == 0 || mask < 3 {
                    continue;
                }
                let Some(buckets) = mask.checked_add(1) else {
                    continue;
                };
                if !buckets.is_power_of_two()
                    || buckets > (1 << 24)
                    || items > buckets
                    || growth > buckets
                {
                    continue;
                }
                let Some(block) = find_alloc_containing(&sorted_allocs, ctrl) else {
                    continue;
                };
                if block.address >= ctrl
                    || ctrl.saturating_add(buckets).saturating_add(16)
                        > block.address.saturating_add(block.size as u64)
                {
                    continue;
                }
                let data_bytes = (ctrl - block.address) as usize;
                let buckets_usize = buckets as usize;
                let element = data_bytes / buckets_usize;
                if element == 0 || data_bytes - element * buckets_usize >= 16 {
                    continue;
                }
                let Some(ctrl_bytes) = core.read_virt(ctrl, buckets_usize) else {
                    continue;
                };
                let occupied: Vec<usize> = ctrl_bytes
                    .iter()
                    .enumerate()
                    .filter_map(|(bi, &b)| (b < 0x80).then_some(bi))
                    .collect();
                if occupied.len() != items as usize {
                    continue;
                }
                let location = base_va + (skip as u64) + (base as u64) * 8;
                if !seen_kind_loc.insert(("hashmap", location))
                    || *counts.get("hashmap").unwrap_or(&0) >= MAX_PER_CATEGORY
                {
                    continue;
                }
                let mut entries = Vec::new();
                for &bi in occupied.iter().take(64) {
                    let entry_va = ctrl.saturating_sub(((bi + 1) * element) as u64);
                    let entry_read = element.min(512);
                    if let Some(ebytes) = core.read_virt(entry_va, entry_read) {
                        let mut strings: Vec<String> = extract_printable_runs(&ebytes, 3, 8)
                            .into_iter()
                            .map(|r| r.text)
                            .collect();
                        // Also resolve embedded String headers inside this HashMap slot.
                        if ebytes.len() >= vec_width * 8 {
                            let ewords: Vec<u64> = ebytes
                                .chunks_exact(8)
                                .map(|c| u64::from_le_bytes(c.try_into().unwrap()))
                                .collect();
                            for woff in 0..=ewords.len() - vec_width {
                                let eptr = ewords[woff + ptr_i];
                                let ecap = ewords[woff + cap_i];
                                let elen = ewords[woff + len_i];
                                if ecap > 0 && elen <= ecap {
                                    if let Some(&eblk) = alloc_by_ptr.get(&eptr) {
                                        if ecap <= eblk.size as u64 {
                                            if let Some(sbytes) =
                                                core.read_virt(eptr, (elen as usize).min(1024))
                                            {
                                                if let Some(s) = decode_utf8_prefix_printable(
                                                    &sbytes,
                                                    elen as usize > 1024,
                                                ) {
                                                    strings.push(s);
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        entries.push(serde_json::json!({
                            "slot": bi,
                            "address": format!("{entry_va:#x}"),
                            "strings": strings,
                            "raw_hex":hex::encode(&ebytes),"semantic_key_value_types_proven":false,
                            "raw_words_le":ebytes.chunks_exact(8).map(|w|u64::from_le_bytes(w.try_into().unwrap())).collect::<Vec<_>>(),
                        }));
                    }
                }
                *counts.entry("hashmap").or_insert(0) += 1;
                out.push(StdObject {
                    location,
                    target: block.address,
                    type_name: "hashbrown::raw::RawTable".to_string(),
                    kind: "hashmap".to_string(),
                    holder: holder.clone(),
                    value: serde_json::json!(entries),
                    len: items,
                    cap: buckets,
                    extra: serde_json::json!({
                        "ctrl": format!("{ctrl:#x}"),
                        "bucket_mask": mask,
                        "growth_left": growth,
                        "element_size": element,
                    }),
                });
            }
        }

        // Pass C: dyn trait fat pointers (Arc<dyn _>, Box<dyn _>, &dyn _)
        if !vtable_by_addr.is_empty() && n >= 2 {
            for i in 0..n - 1 {
                let data_ptr = words[i];
                let vt_ptr = words[i + 1];
                if data_ptr == 0 {
                    continue;
                }
                let Some(&vt) = vtable_by_addr.get(&vt_ptr) else {
                    continue;
                };
                let location = base_va + (skip as u64) + (i as u64) * 8;
                let trait_lbl = dyn_trait_label(vt);
                let block_opt = find_alloc_containing(&sorted_allocs, data_ptr);

                if let Some(block) = block_opt {
                    if data_ptr != block.address {
                        continue;
                    }
                    let align_req = arc_data_off.max(vt.align.max(1));
                    let mut emitted_arc = false;
                    if let (Some(strong), Some(weak)) = (
                        core.read_u64(data_ptr.saturating_add(arc_strong_off)),
                        core.read_u64(data_ptr.saturating_add(arc_weak_off)),
                    ) {
                        if (1..(1u64 << 32)).contains(&strong)
                            && (1..(1u64 << 32)).contains(&weak)
                            && align_req.saturating_add(vt.size) <= block.size as u64
                            && data_ptr % vt.align.max(1) == 0
                        {
                            let val_addr = data_ptr.saturating_add(align_req);
                            if seen_kind_loc.insert(("arc_dyn", location))
                                && *counts.get("arc_dyn").unwrap_or(&0) < MAX_PER_CATEGORY
                            {
                                *counts.entry("arc_dyn").or_insert(0) += 1;
                                out.push(StdObject {
                                    location,
                                    target: val_addr,
                                    type_name: format!("alloc::sync::Arc<dyn {trait_lbl}>"),
                                    kind: "arc_dyn".to_string(),
                                    holder: holder.clone(),
                                    value: preview_dyn_target(core, val_addr, vt.size),
                                    len: vt.size,
                                    cap: block.size as u64,
                                    extra: serde_json::json!({
                                        "vtable": format!("{:#x}", vt.address),
                                        "arc_inner": format!("{data_ptr:#x}"),
                                        "value_address": format!("{val_addr:#x}"),
                                        "strong": strong,
                                        "weak": weak,
                                        "align": vt.align,
                                        "methods": vt.method_names,
                                    }),
                                });
                            }
                            emitted_arc = true;
                        }
                    }
                    if !emitted_arc
                        && (block.size as u64) >= vt.size
                        && seen_kind_loc.insert(("box_dyn", location))
                        && *counts.get("box_dyn").unwrap_or(&0) < MAX_PER_CATEGORY
                    {
                        *counts.entry("box_dyn").or_insert(0) += 1;
                        out.push(StdObject {
                            location,
                            target: data_ptr,
                            type_name: format!("alloc::boxed::Box<dyn {trait_lbl}>"),
                            kind: "box_dyn".to_string(),
                            holder: holder.clone(),
                            value: preview_dyn_target(core, data_ptr, vt.size),
                            len: vt.size,
                            cap: block.size as u64,
                            extra: serde_json::json!({
                                "vtable": format!("{:#x}", vt.address),
                                "align": vt.align,
                                "methods": vt.method_names,
                            }),
                        });
                    }
                } else if core.find_mapping(data_ptr).is_some()
                    && seen_kind_loc.insert(("ref_dyn", location))
                    && *counts.get("ref_dyn").unwrap_or(&0) < MAX_PER_CATEGORY
                {
                    *counts.entry("ref_dyn").or_insert(0) += 1;
                    out.push(StdObject {
                        location,
                        target: data_ptr,
                        type_name: format!("&dyn {trait_lbl}"),
                        kind: "ref_dyn".to_string(),
                        holder: holder.clone(),
                        value: preview_dyn_target(core, data_ptr, vt.size),
                        len: vt.size,
                        cap: vt.size,
                        extra: serde_json::json!({
                            "vtable": format!("{:#x}", vt.address),
                            "align": vt.align,
                            "methods": vt.method_names,
                        }),
                    });
                }
            }
        }
    }

    // Pass D: Reference wrappers around discovered String objects (`Mutex<String>`, `Arc<Mutex<String>>`)
    for (str_idx, str_loc, holder) in pending_strings {
        if let Some(mutex_addr) = str_loc.checked_sub(string_vec_off + mutex_data_off) {
            if let Some(block) = find_alloc_containing(&sorted_allocs, mutex_addr) {
                if mutex_addr == block.address.saturating_add(arc_data_off) {
                    if let (Some(strong), Some(weak)) = (
                        core.read_u64(block.address.saturating_add(arc_strong_off)),
                        core.read_u64(block.address.saturating_add(arc_weak_off)),
                    ) {
                        if (1..(1u64 << 32)).contains(&strong)
                            && (1..(1u64 << 32)).contains(&weak)
                            && seen_kind_loc.insert(("arc_mutex_string", block.address))
                        {
                            let inner = &out[str_idx];
                            out.push(StdObject {
                                location: block.address,
                                target: inner.target,
                                type_name: "Arc<Mutex<String or Vec<u8>>>".to_string(),
                                kind: "arc_mutex_string".to_string(),
                                holder,
                                value: inner.value.clone(),
                                len: inner.len,
                                cap: inner.cap,
                                extra: serde_json::json!({
                                    "strong": strong,
                                    "weak": weak,
                                    "mutex_addr": format!("{mutex_addr:#x}"),
                                }),
                            });
                            continue;
                        }
                    }
                } else if mutex_addr == block.address
                    && seen_kind_loc.insert(("mutex_string", mutex_addr))
                {
                    let inner = &out[str_idx];
                    out.push(StdObject {
                        location: mutex_addr,
                        target: inner.target,
                        type_name: "Mutex<String or Vec<u8>>".to_string(),
                        kind: "mutex_string".to_string(),
                        holder,
                        value: inner.value.clone(),
                        len: inner.len,
                        cap: inner.cap,
                        extra: serde_json::json!({}),
                    });
                }
            }
        }
    }

    out
}

struct TaskVtable {
    address: u64,
    poll_fn: u64,
    trailer_offset: usize,
    scheduler_offset: usize,
    id_offset: usize,
}

struct RecoveredTask {
    address: u64,
    allocation_size: usize,
    task_id: Option<u64>,
    state: u64,
    flags: Vec<String>,
    references: u64,
    vtable: u64,
    poll_addr: u64,
    poll_name: Option<String>,
    future_bytes: usize,
    strings: Vec<String>,
}

fn recover_tokio_tasks(
    core: &ElfCore,
    ctx: &ElfAnalysisContext,
    heap: &HeapReport,
    fn_starts: &HashSet<u64>,
) -> Vec<RecoveredTask> {
    if fn_starts.is_empty() {
        return Vec::new();
    }
    let mut vtables: HashMap<u64, TaskVtable> = HashMap::new();
    let main_path = core.main_image_path().unwrap_or("");
    let main_clean = main_path.strip_suffix(" (deleted)").unwrap_or(main_path);

    for m in &core.mappings {
        if m.is_executable() || !m.is_readable() || m.path.starts_with('[') {
            continue;
        }
        let clean = m.path.strip_suffix(" (deleted)").unwrap_or(&m.path);
        if !main_clean.is_empty() && clean != main_clean {
            continue;
        }
        let span = (m.end - m.start).min(8 << 20) as usize;
        let Some(bytes) = core.read_virt(m.start, span) else {
            continue;
        };
        let skip = (m.start as usize).wrapping_neg() % 8;
        if skip + 80 > bytes.len() {
            continue;
        }
        let usable = (bytes.len() - skip) / 8 * 8;
        let words: Vec<u64> = bytes[skip..skip + usable]
            .chunks_exact(8)
            .map(|c| u64::from_le_bytes(c.try_into().unwrap()))
            .collect();
        // Scan 7 function pointers followed by (trailer_offset, scheduler_offset, id_offset) OR newer Tokio layouts (trailer, scheduler, id)
        for i in 0..words.len().saturating_sub(10) {
            if !fn_starts.contains(&words[i]) || !fn_starts.contains(&words[i + 6]) {
                continue;
            }
            let fns = &words[i..i + 7];
            if !fns.iter().all(|f| fn_starts.contains(f)) {
                continue;
            }
            let unique: HashSet<u64> = fns.iter().copied().collect();
            if unique.len() < 4 {
                continue;
            }
            let trailer = words[i + 7] as usize;
            let scheduler = words[i + 8] as usize;
            let id = words[i + 9] as usize;
            if scheduler >= 24
                && scheduler < id
                && id < trailer
                && trailer < (1 << 16)
                && scheduler % 8 == 0
                && id % 8 == 0
                && trailer % 8 == 0
            {
                let vt_va = m.start + (skip as u64) + (i as u64) * 8;
                vtables.insert(
                    vt_va,
                    TaskVtable {
                        address: vt_va,
                        poll_fn: fns[0],
                        trailer_offset: trailer,
                        scheduler_offset: scheduler,
                        id_offset: id,
                    },
                );
            }
        }
    }

    let mut tasks = Vec::new();
    if vtables.is_empty() {
        return tasks;
    }

    for alloc in &heap.allocations {
        // Tokio Header::vtable sits at offset 16 (or offset 8 in some feature flags)
        let (vt_va, state_off) = if let Some(v) = core
            .read_u64(alloc.address + 16)
            .filter(|v| vtables.contains_key(v))
        {
            (v, 0u64)
        } else if let Some(v) = core
            .read_u64(alloc.address + 8)
            .filter(|v| vtables.contains_key(v))
        {
            (v, 0u64)
        } else {
            continue;
        };
        let Some(table) = vtables.get(&vt_va) else {
            continue;
        };
        let state = core.read_u64(alloc.address + state_off).unwrap_or(0);
        let references = state / 64;
        if references == 0 || references >= (1 << 20) || alloc.size < table.trailer_offset {
            continue;
        }
        let task_id = core.read_u64(alloc.address + table.id_offset as u64);
        let flags: Vec<String> = TASK_STATE_BITS
            .iter()
            .filter(|&&(bit, _)| (state & bit) != 0)
            .map(|&(_, name)| name.to_string())
            .collect();
        let poll_name = ctx.resolve_address(table.poll_fn).map(|(n, _, _)| n);
        let strings: Vec<String> = core
            .read_virt(alloc.address, alloc.size.min(4096))
            .map(|b| {
                extract_printable_runs(&b, 6, 16)
                    .into_iter()
                    .map(|r| r.text)
                    .collect()
            })
            .unwrap_or_default();
        let _ = (table.address, table.scheduler_offset);
        tasks.push(RecoveredTask {
            address: alloc.address,
            allocation_size: alloc.size,
            task_id,
            state,
            flags,
            references,
            vtable: vt_va,
            poll_addr: table.poll_fn,
            poll_name,
            future_bytes: table.trailer_offset.saturating_sub(table.id_offset + 8),
            strings,
        });
    }
    tasks
}

fn extract_rust_artifacts(
    core: &ElfCore,
    heap: &HeapReport,
    std_objects: &[StdObject],
) -> Vec<serde_json::Value> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();

    // 1. Initial stack environment variables (unmasked).
    let env_re = BytesRegex::new(r"([A-Za-z_][A-Za-z0-9_]{0,127})=([^\x00]{1,4096})\x00").unwrap();
    if let Some(stack) = core.mappings.iter().find(|m| m.path == "[stack]") {
        let tail_start = stack.start.max(stack.end.saturating_sub(256 << 10));
        if let Some(bytes) = core.read_virt(tail_start, (stack.end - tail_start) as usize) {
            for caps in env_re.captures_iter(&bytes) {
                let name = String::from_utf8_lossy(&caps[1]).to_string();
                let value = String::from_utf8_lossy(&caps[2]).to_string();
                if seen.insert(("environment", format!("{name}={value}"))) {
                    out.push(serde_json::json!({
                        "kind": "environment",
                        "value": { "name": name, "value": value },
                        "source": "bytes",
                    }));
                }
            }
        }
    }

    let url_re = regex::Regex::new(
        r"(?:https?|wss?|ftp|grpc|redis|postgres(?:ql)?|mysql|mongodb|amqp|s3)://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{3,1024}",
    )
    .unwrap();
    let endpoint_re = regex::Regex::new(r"(?:\d{1,3}\.){3}\d{1,3}:\d{1,5}").unwrap();

    // 2. Typed std String values -> direct URL/endpoint/text
    for obj in std_objects {
        if let Some(s) = obj.value.as_str() {
            for m in url_re.find_iter(s) {
                let u = m
                    .as_str()
                    .trim_end_matches(&['.', ',', ';', ')', '"', '\''][..]);
                if seen.insert(("url", u.to_string())) {
                    out.push(serde_json::json!({
                        "kind": "url",
                        "value": u,
                        "source": "typed_candidate",
                    }));
                }
            }
            for m in endpoint_re.find_iter(s) {
                if seen.insert(("endpoint", m.as_str().to_string())) {
                    out.push(serde_json::json!({
                        "kind": "endpoint",
                        "value": m.as_str(),
                        "source": "typed_candidate",
                    }));
                }
            }
            if seen.insert(("typed_string", s.to_string())) {
                out.push(serde_json::json!({
                    "kind": "heap_text",
                    "value": { "text": s, "object_type": obj.type_name },
                    "source": "typed_candidate",
                }));
            }
        }
    }

    // 3. Scan live + freed heap blocks + main non-exec segments (.rodata/.data/.bss) + writable mappings
    let mut scan_chunks: Vec<(&str, Vec<u8>)> = Vec::new();
    for alloc in heap.allocations.iter().take(4000) {
        if let Some(b) = core.read_virt(alloc.address, alloc.size.min(8192)) {
            scan_chunks.push(("bytes", b));
        }
    }
    for free_alloc in heap.free.iter().take(2000) {
        if free_alloc.state == "top" || free_alloc.size <= 16 {
            continue;
        }
        if let Some(b) = core.read_virt(
            free_alloc.address + 16,
            free_alloc.size.saturating_sub(16).min(8192),
        ) {
            scan_chunks.push(("freed", b));
        }
    }
    let main_path = core.main_image_path().unwrap_or("");
    let main_clean = main_path.strip_suffix(" (deleted)").unwrap_or(main_path);
    for m in &core.mappings {
        if m.path == "[heap]" || m.is_executable() || !m.is_readable() {
            continue;
        }
        let clean = m.path.strip_suffix(" (deleted)").unwrap_or(&m.path);
        let is_main_img = !main_clean.is_empty() && clean == main_clean;
        if !m.is_writable() && !is_main_img {
            continue;
        }
        let limit = if is_main_img { 8 << 20 } else { 4 << 20 };
        let span = (m.end - m.start).min(limit) as usize;
        if let Some(b) = core.read_virt(m.start, span) {
            scan_chunks.push(("bytes", b));
        }
    }

    let text_re = BytesRegex::new(r"[ -~]{6,2048}").unwrap();
    for (src, bytes) in scan_chunks {
        if out.len() >= 3000 {
            break;
        }
        for mat in text_re.find_iter(&bytes) {
            if out.len() >= 3000 {
                break;
            }
            let raw = mat.as_bytes();
            let maybe_url = crate::identify::memmem(raw, b"://").is_some();
            let maybe_kv = src != "bytes" && crate::identify::is_generic_kv_or_auth_string(raw);
            let maybe_ep = raw.contains(&b':') && raw.contains(&b'.');
            if !maybe_url && !maybe_kv && !maybe_ep {
                continue;
            }
            let run_text = String::from_utf8_lossy(raw);
            if maybe_url {
                for m in url_re.find_iter(&run_text) {
                    let u = m
                        .as_str()
                        .trim_end_matches(&['.', ',', ';', ')', '"', '\''][..]);
                    if seen.insert(("url", u.to_string())) {
                        out.push(serde_json::json!({
                            "kind": "url",
                            "value": u,
                            "source": src,
                        }));
                    }
                }
            }
            if maybe_ep {
                for m in endpoint_re.find_iter(&run_text) {
                    if seen.insert(("endpoint", m.as_str().to_string())) {
                        out.push(serde_json::json!({
                            "kind": "endpoint",
                            "value": m.as_str(),
                            "source": src,
                        }));
                    }
                }
            }
            if maybe_kv && seen.insert(("heap_text", run_text.to_string())) {
                out.push(serde_json::json!({
                    "kind": "heap_text",
                    "value": { "text": run_text.as_ref() },
                    "source": src,
                }));
            }
        }
    }
    out
}
