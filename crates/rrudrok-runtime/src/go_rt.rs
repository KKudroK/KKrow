//! Go runtime analysis: unsupported-version guard + supported go1.26/go1.27 moduledata,
//! gopclntab function table, runtime.allgs goroutine unwinding, and stack/heap observation.

use crate::code_recon::{reconstruct_code_with_dialect, CodeReport, GoCodeContext, RuntimeDialect};
use crate::heap_glibc::extract_printable_runs;
use crate::identify::RuntimeIdentity;
use crate::{
    make_code_records, make_identity_observation, CapabilityRecord, EvidenceRecordItem,
    GoroutineRowRecord, RuntimeLinkRecord, RuntimeObjectRecord, RuntimeRootRecord,
    TargetAnalysisResult, TargetObservationRecord,
};
use rrudrok_core::elf_core::{ElfCore, MappingInfo, PodTarget};
use rrudrok_core::elf_image::ElfAnalysisContext;
use std::collections::{BTreeMap, HashMap, HashSet};

const G_STACK_LO_OFF: u64 = 0;
const G_STACK_HI_OFF: u64 = 8;
const G_M_OFF: u64 = 48;
const G_SCHED_SP_OFF: u64 = 56;
const G_SCHED_PC_OFF: u64 = 64;
const G_SCHED_G_OFF: u64 = 72;
const G_SYSCALLSP_OFF: u64 = 104;
const G_SYSCALLPC_OFF: u64 = 112;
const G_STKTOPSP_OFF: u64 = 128;
const G_ATOMICSTATUS_OFF: u64 = 144;
const G_GOID_OFF: u64 = 152;
const G_WAITREASON_OFF: u64 = 176;

const M_CURG_OFF: u64 = 184;
const M_G0_OFF: u64 = 0;
const _G_SCAN_BIT: u32 = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GoObjectMatch<'a> {
    Unique(&'a str),
    Candidate(&'a str),
    Unresolved,
}

impl GoObjectMatch<'_> {
    fn object_id(self) -> Option<String> {
        match self {
            Self::Unique(id) | Self::Candidate(id) => Some(id.to_owned()),
            Self::Unresolved => None,
        }
    }

    fn status(self, original: &str) -> &str {
        match self {
            Self::Unique(_) => original,
            Self::Candidate(_) => "candidate",
            Self::Unresolved => "unresolved",
        }
    }
}

// Go values of different types can share an address, including embedded fields at offset zero.
fn match_go_object<'a>(objects: &'a [(String, String)], expected_type: &str) -> GoObjectMatch<'a> {
    let mut matches = objects.iter().filter(|(ty, _)| ty == expected_type);
    match (matches.next(), matches.next()) {
        (Some((_, id)), None) if objects.len() == 1 => GoObjectMatch::Unique(id),
        (Some((_, id)), None) => GoObjectMatch::Candidate(id),
        _ => GoObjectMatch::Unresolved,
    }
}

pub fn analyze_go(
    target: &PodTarget,
    core: &ElfCore,
    identity: &RuntimeIdentity,
) -> TargetAnalysisResult {
    analyze_go_with_progress(
        target,
        core,
        identity,
        &rrudrok_core::progress::Reporter::default(),
    )
}

pub fn analyze_go_with_progress(
    target: &PodTarget,
    core: &ElfCore,
    identity: &RuntimeIdentity,
    progress: &rrudrok_core::progress::Reporter,
) -> TargetAnalysisResult {
    let prefix = format!("runtime:core:{}", target.target_id);
    let core_input_id = if target.capture_status == "resident_daemon_lime" {
        "lime:primary".to_string()
    } else {
        format!("core:{}", target.target_id)
    };

    // Gate unsupported Go versions (e.g., go1.22.2) honestly before touching runtime-private layouts.
    if identity.routing_status != "selected" {
        return build_unsupported_go(target, identity, &prefix, &core_input_id);
    }

    let is_go127 = identity
        .version
        .as_deref()
        .map(|v| v.starts_with("go1.27"))
        .unwrap_or(false);

    let stage = progress.start("go", "ELF images / symbols / function boundaries");
    let mut ctx = ElfAnalysisContext::build(core);
    stage.finish("complete");
    let mut issues = Vec::new();
    let mut records = Vec::new();
    let mut observations = Vec::new();
    let mut code_units = Vec::new();
    let mut code_reps = Vec::new();
    let mut blobs = Vec::new();
    let mut goroutines_rows = Vec::new();

    let stage = progress.start("go", "moduledata / function table");
    // 1. Find pcHeader & moduledata to recover Go function names and code bounds.
    let mod_meta = recover_go_moduledata(core, is_go127);
    if let Some(ref meta) = mod_meta {
        let exe_path = target.executable.clone().unwrap_or_default();
        for gf in &meta.functions {
            ctx.register_runtime_function(gf.entry, gf.end, gf.name.clone(), exe_path.clone());
        }
        ctx.functions.sort_by_key(|f| f.0);
    } else {
        issues.push("Go pcHeader/moduledata metadata unavailable".to_string());
    }

    // 1b. Build ABI type catalog once and verify runtime.g / runtime.m / runtime.mspan private ABI
    // before traversing goroutine structs or heap spans.
    let type_catalog = mod_meta
        .as_ref()
        .and_then(|meta| crate::go_objects::build_type_catalog_pub(core, meta.mod_va, is_go127));
    let abi_mismatch = type_catalog
        .as_ref()
        .and_then(crate::go_objects::verify_runtime_private_abi);
    if let Some(ref reason) = abi_mismatch {
        issues.push(reason.clone());
    }
    let m_procid_off = type_catalog.as_ref().and_then(|cat| {
        cat.types
            .values()
            .find(|t| t.name == "runtime.m")
            .and_then(|t| {
                t.fields
                    .iter()
                    .find(|f| f.name == "procid")
                    .map(|f| f.offset)
            })
    });

    stage.finish("complete");
    let stage = progress.start("go", "goroutines / stack frames");
    // 3. Recover runtime.allgs + thread anchors + g stacks (gated on runtime ABI check).
    let goroutines = match (mod_meta.as_ref(), abi_mismatch.as_ref()) {
        (Some(meta), None) => recover_goroutines(core, meta, m_procid_off),
        _ => Vec::new(),
    };

    stage.finish("complete");
    let stage = progress.start("go", "heap objects / types / values");
    // Go runtime type catalog & recursive object recovery runs before code lifting so
    // live globals, method signatures, and struct field types enrich reconstructed Go code.
    let go_recovery = if abi_mismatch.is_none() {
        if let Some(ref cat) = type_catalog {
            let stack_infos: Vec<GoGoroutineStackInfo> = goroutines
                .iter()
                .map(|g| {
                    let active_sp = g
                        .frames
                        .iter()
                        .map(|f| f.sp)
                        .filter(|&sp| sp >= g.stack_lo && sp < g.stack_hi)
                        .min()
                        .unwrap_or(g.stack_hi);
                    GoGoroutineStackInfo {
                        goid: g.goid,
                        g_addr: g.address,
                        atomicstatus: g.atomicstatus,
                        state_name: g.state_name.clone(),
                        waitreason: g.waitreason_name.clone(),
                        stack_lo: g.stack_lo,
                        stack_hi: g.stack_hi,
                        active_sp,
                        tid: g.tid,
                        thread_gprs: g.thread_gprs.clone(),
                        frames: g
                            .frames
                            .iter()
                            .enumerate()
                            .map(|(idx, f)| GoGoroutineFrameSummary {
                                index: idx,
                                pc: f.pc,
                                sp: f.sp,
                                fp: f.fp,
                                func_name: f.func_name.clone(),
                                stackmap_verified: f.stackmap_verified,
                                gc_live_ptrs: f.gc_live_ptrs.clone(),
                                gc_closure_ptrs: f.gc_closure_ptrs.clone(),
                            })
                            .collect(),
                    }
                })
                .collect();
            crate::go_objects::recover_go_objects_with_catalog(core, cat, &stack_infos, &ctx)
        } else {
            crate::go_objects::GoObjectRecovery::default()
        }
    } else {
        crate::go_objects::GoObjectRecovery::default()
    };

    stage.finish("complete");
    let stage = progress.start("go", "functions / disassembly / pseudocode");
    // 2. Reconstruct machine code for Go functions with live globals and method signatures.
    let go_code_ctx = if abi_mismatch.is_none() {
        Some(crate::go_objects::build_go_code_context_with_recovery(
            type_catalog.as_ref(),
            &ctx,
            Some(core),
            is_go127,
            mod_meta.as_ref().map(|m| m.text_base),
            Some(&go_recovery),
        ))
    } else {
        None
    };
    let code = reconstruct_go_code(
        core,
        &ctx,
        mod_meta.as_ref(),
        &goroutines,
        identity.go_module_path.as_deref(),
        go_code_ctx,
    );
    issues.extend(code.issues.clone());

    stage.finish("complete");
    let state_status = if abi_mismatch.is_some() {
        "unsupported"
    } else if mod_meta.is_some() && !goroutines.is_empty() && issues.is_empty() {
        "complete"
    } else if !goroutines.is_empty() || !code.functions.is_empty() {
        "partial"
    } else {
        "unavailable"
    };

    let ident_payload = serde_json::json!({
        "runtime": "go",
        "identification": identity,
        "go_version": identity.version,
        "go_module_path": identity.go_module_path,
        "go_main_module": identity.go_main_module,
        "go_dependencies": identity.go_dependencies,
        "status": state_status,
        "capture_status": target.capture_status,
        "routing": {
            "status": if abi_mismatch.is_some() { "unsupported" } else { identity.routing_status.as_str() },
            "version": identity.version,
            "abi_mismatch_reason": abi_mismatch,
        },
        "profile": identity.profile_key,
        "issues": issues,
        "execution_history": false,
        "code_scope": "main package and functions observed on recovered goroutine stacks",
        "function_catalog_count": mod_meta.as_ref().map(|m|m.functions.len()),
        "decoded_function_count": code.functions.len(),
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
        "go_function",
        "go_runtime_analyzer",
        "0.1.0",
        &code,
        &mut records,
        &mut code_units,
        &mut code_reps,
        &mut blobs,
    );
    if let Some(meta) = &mod_meta {
        let total_funcs = meta.functions.len();
        let active_pcs: HashSet<u64> = goroutines
            .iter()
            .flat_map(|g| g.frames.iter().map(|f| f.pc))
            .collect();
        let truncated = total_funcs > 20_000;
        let catalog_funcs: Vec<serde_json::Value> = if truncated {
            meta.functions
                .iter()
                .filter(|f| {
                    f.name.starts_with("main.")
                        || active_pcs.iter().any(|&pc| pc >= f.entry && pc < f.end)
                })
                .take(5_000)
                .map(|f| serde_json::json!({"name":f.name,"start":format!("{:#x}",f.entry),"end":format!("{:#x}",f.end)}))
                .collect()
        } else {
            meta.functions
                .iter()
                .map(|f| serde_json::json!({"name":f.name,"start":format!("{:#x}",f.entry),"end":format!("{:#x}",f.end)}))
                .collect()
        };
        records.push(EvidenceRecordItem {
            record_id:format!("{prefix}:function_catalog"),target_id:target.target_id.clone(),input_id:core_input_id.clone(),
            kind:"go_function_catalog".into(),detail_file:None,json_pointer:None,
            payload:serde_json::json!({
                "scope":"all recovered pclntab function boundaries; machine-code detail is scoped to main and observed stack functions",
                "total_functions": total_funcs,
                "truncated_catalog": truncated,
                "functions": catalog_funcs,
            })
        });
    }

    // Emit goroutines + per-goroutine frames observations
    for (idx, g) in goroutines.iter().enumerate() {
        let filename = format!("goroutines-{:08}.json", idx / 100);
        let ptr = format!("/records/{}", idx % 100);
        goroutines_rows.push(GoroutineRowRecord {
            target_id: target.target_id.clone(),
            goid: g.goid.to_string(),
            g_address: Some(format!("{:#x}", g.address)),
            tid: g.tid.map(i64::from),
            atomicstatus: Some(g.atomicstatus as i64),
            status_label: Some(g.state_name.clone()),
            waitreason: g.waitreason_name.clone(),
            top_func_name: g.frames.first().and_then(|f| f.func_name.clone()),
            top_pc: g.frames.first().map(|f| format!("{:#x}", f.pc)),
            stack_lo: Some(format!("{:#x}", g.stack_lo)),
            stack_hi: Some(format!("{:#x}", g.stack_hi)),
            frame_count: g.frames.len() as i64,
            detail_file: Some(filename.clone()),
            json_pointer: Some(ptr.clone()),
        });

        let rec_id = format!("{prefix}:frames:{idx}");
        let frame_vals: Vec<serde_json::Value> = g
            .frames
            .iter()
            .enumerate()
            .map(|(fi, fr)| {
                serde_json::json!({
                    "index": fi,
                    "pc": format!("{:#x}", fr.pc),
                    "sp": format!("{:#x}", fr.sp),
                    "fp": format!("{:#x}", fr.fp),
                    "function": fr.func_name,
                    "source_file": fr.source_file,
                    "source_line": fr.source_line,
                    "method": "gopclntab_pcsp",
                    "frame_status": "valid",
                })
            })
            .collect();
        records.push(EvidenceRecordItem {
            record_id: rec_id.clone(),
            target_id: target.target_id.clone(),
            input_id: core_input_id.clone(),
            kind: "frames".to_string(),
            detail_file: Some("runtime-state.json".to_string()),
            json_pointer: Some(format!("/goroutines/{idx}")),
            payload: serde_json::json!({
                "goid": g.goid,
                "g_address": format!("{:#x}", g.address),
                "status": g.state_name,
                "waitreason": g.waitreason_name,
                "tid": g.tid,
                "frames": frame_vals,
                "execution_history": false,
            }),
        });
        observations.push(TargetObservationRecord {
            target_id: target.target_id.clone(),
            section: "frames".to_string(),
            record_id: rec_id,
            status: "available".to_string(),
        });
    }

    // Go runtime type catalog & recursive object recovery already computed prior to lifting.
    let mut runtime_objects: Vec<RuntimeObjectRecord> = Vec::new();
    for (t_idx, gty) in go_recovery.types.iter().enumerate() {
        let rec_id = format!("{prefix}:type:{t_idx}");
        records.push(EvidenceRecordItem {
            record_id: rec_id.clone(),
            target_id: target.target_id.clone(),
            input_id: core_input_id.clone(),
            kind: "types".to_string(),
            detail_file: None,
            json_pointer: None,
            payload: serde_json::json!({
                "type_name": gty.name,
                "language": "go",
                "kind": gty.kind,
                "size": gty.size,
                "type_address": format!("{:#x}", gty.type_addr),
                "fields": gty.fields,
                "basis": "runtime.moduledata abi.Type descriptor",
            }),
        });
        observations.push(TargetObservationRecord {
            target_id: target.target_id.clone(),
            section: "types".to_string(),
            record_id: rec_id,
            status: "available".to_string(),
        });
    }

    for (o_idx, obj) in go_recovery.objects.iter().enumerate() {
        let obj_id = format!("{prefix}:object:go:{o_idx}:{:x}", obj.address);
        let mut payload = serde_json::json!({
            "id": format!("go_{o_idx}"),
            "address": format!("{:#x}", obj.address),
            "holder": obj.holder,
            "kind": obj.kind,
            "go_kind": obj.kind,
            "type": obj.type_name,
            "type_name": obj.type_name,
            "value": obj.value,
            "basis": "abi.Type catalog + eface/iface/hchan root decode",
        });
        let has_hex_key_field = obj
            .fields
            .as_ref()
            .and_then(|f| f.as_object())
            .is_some_and(|m| {
                m.iter().any(|(k, v)| {
                    (k.eq_ignore_ascii_case("key")
                        || k.to_ascii_lowercase().contains("aes")
                        || k.to_ascii_lowercase().contains("secret"))
                        && v.as_str().is_some_and(|s| {
                            s.strip_prefix("0x").is_some_and(|h| {
                                matches!(h.len(), 32 | 48 | 64)
                                    && h.bytes().all(|b| b.is_ascii_hexdigit())
                            })
                        })
                })
            });
        let obj_category = if obj.type_name.contains("aes.")
            || obj.type_name.contains("cipher.")
            || obj.type_name.ends_with("tls.halfConn")
            || obj.type_name.contains("hmac.")
            || obj.type_name.contains("Encrypt")
            || obj.type_name.contains("Cipher")
            || has_hex_key_field
        {
            Some("crypto")
        } else if obj.type_name.ends_with("tls.Conn") || obj.type_name.ends_with("tls.Config") {
            Some("tls")
        } else if obj.type_name.ends_with("net.TCPConn")
            || obj.type_name.ends_with("net.UnixConn")
            || obj.type_name.ends_with("net.UDPConn")
            || obj.type_name.ends_with("net.netFD")
            || obj.type_name.ends_with("http.persistConn")
            || obj.type_name.ends_with("http.conn")
            || obj.type_name.ends_with("http.Request")
        {
            Some("net")
        } else if obj.type_name.ends_with("ExecSyncRequest")
            || obj.type_name.ends_with("ExecSyncResponse")
            || obj.type_name.ends_with("RunPodSandboxRequest")
            || obj.type_name.ends_with("CreateContainerRequest")
        {
            Some("cri")
        } else if obj.type_name.ends_with("exec.Cmd") || obj.type_name == "os/exec.Cmd" {
            Some("exec")
        } else if obj.type_name.ends_with("rest.Config")
            || obj.type_name.ends_with("cache.threadSafeMap")
            || obj.type_name.ends_with("oauth2.Token")
            || obj.type_name.ends_with("aws.Credentials")
        {
            Some("k8s")
        } else if obj.type_name.ends_with("sql.DB")
            || obj.type_name.ends_with("pgconn.PgConn")
            || obj.type_name.ends_with("mysql.mysqlConn")
            || obj.type_name.ends_with("redis.Options")
            || obj.type_name.ends_with("clientv3.Config")
        {
            Some("db")
        } else if obj.type_name.ends_with("ssh.connection")
            || obj.type_name.ends_with("ssh.handshakeTransport")
            || obj.type_name.ends_with("ssh.mux")
        {
            Some("ssh")
        } else if obj.type_name.ends_with("bufio.Reader") || obj.type_name.ends_with("bufio.Writer")
        {
            Some("io")
        } else if obj.type_name.ends_with("ServeMux")
            || obj.type_name.to_ascii_lowercase().contains("config")
            || obj.type_name.to_ascii_lowercase().contains("route")
        {
            Some("config")
        } else {
            None
        };
        if let Some(m) = payload.as_object_mut() {
            if let Some(cat) = obj_category {
                m.insert("category".to_string(), serde_json::json!(cat));
            }
            if let Some(ref fields) = obj.fields {
                m.insert("fields".to_string(), fields.clone());
            }
            if let Some(ref entries) = obj.entries {
                m.insert("entries".to_string(), entries.clone());
            }
            if let Some(ref cs) = obj.channel_state {
                m.insert("channel_state".to_string(), cs.clone());
            }
            if let Some(ref summary) = obj.semantic_summary {
                m.insert("semantic_summary".to_string(), serde_json::json!(summary));
            }
            if let Some(cnt) = obj.elem_count {
                m.insert("elem_count".to_string(), serde_json::json!(cnt));
            }
        }
        records.push(EvidenceRecordItem {
            record_id: obj_id.clone(),
            target_id: target.target_id.clone(),
            input_id: core_input_id.clone(),
            kind: "go_object".to_string(),
            detail_file: Some("runtime-state.json".to_string()),
            json_pointer: Some(format!("/go_objects/{o_idx}")),
            payload,
        });
        runtime_objects.push(RuntimeObjectRecord {
            object_id: obj_id.clone(),
            target_id: target.target_id.clone(),
            input_id: core_input_id.clone(),
            address: Some(obj.address),
            type_name: obj.type_name.clone(),
            object_kind: "go_value".to_string(),
            status: "observed".to_string(),
        });
    }

    let mut objects_by_addr: HashMap<u64, Vec<(String, String)>> = HashMap::new();
    for obj in &runtime_objects {
        if let Some(addr) = obj.address {
            objects_by_addr
                .entry(addr)
                .or_default()
                .push((obj.type_name.clone(), obj.object_id.clone()));
        }
    }
    for obj in &mut runtime_objects {
        if obj
            .address
            .is_some_and(|addr| objects_by_addr[&addr].len() > 1)
        {
            obj.status = "candidate".to_string();
        }
    }
    let resolve = |addr: u64, ty: &str| {
        match_go_object(
            objects_by_addr
                .get(&addr)
                .map(Vec::as_slice)
                .unwrap_or_default(),
            ty,
        )
    };
    let mut runtime_roots: Vec<RuntimeRootRecord> = Vec::with_capacity(go_recovery.roots.len());
    for (r_idx, r) in go_recovery.roots.iter().enumerate() {
        let root_id = format!("{prefix}:root:go:{r_idx}");
        let matched = r
            .value_address
            .map(|va| resolve(va, &r.value_type))
            .unwrap_or(GoObjectMatch::Unresolved);
        let target_object_id = matched.object_id();
        let status = matched.status(&r.status);
        records.push(EvidenceRecordItem {
            record_id: root_id.clone(),
            target_id: target.target_id.clone(),
            input_id: core_input_id.clone(),
            kind: "runtime_root".to_string(),
            detail_file: Some("runtime-state.json".to_string()),
            json_pointer: Some(format!("/runtime_roots/{r_idx}")),
            payload: serde_json::json!({
                "root_id": root_id,
                "kind": r.kind,
                "root_name": r.root_name,
                "goroutine_address": r.goroutine_address,
                "frame_index": r.frame_index,
                "slot_address": format!("{:#x}", r.slot_address),
                "value_address": r.value_address.map(|a| format!("{a:#x}")),
                "func_name": r.func_name,
                "raw_pc": r.raw_pc.map(|p| format!("{p:#x}")),
                "target_object_id": target_object_id,
                "status": status,
                "basis": r.basis,
            }),
        });
        runtime_roots.push(RuntimeRootRecord {
            root_id,
            target_id: target.target_id.clone(),
            input_id: core_input_id.clone(),
            kind: r.kind.clone(),
            root_name: r.root_name.clone(),
            goroutine_address: r.goroutine_address.clone(),
            frame_index: r.frame_index,
            slot_address: r.slot_address,
            value_address: r.value_address,
            func_name: r.func_name.clone(),
            raw_pc: r.raw_pc,
            argp: r.argp,
            frame_identity: r.frame_identity.clone(),
            status: status.to_string(),
            target_object_id,
            basis: r.basis.clone(),
        });
    }
    let mut runtime_links: Vec<RuntimeLinkRecord> = Vec::with_capacity(go_recovery.links.len());
    for (l_idx, lk) in go_recovery.links.iter().enumerate() {
        let source = lk
            .source_object_addr
            .zip(lk.source_type.as_deref())
            .map(|(addr, ty)| resolve(addr, ty));
        let destination = lk
            .dst_object_addr
            .map(|addr| resolve(addr, &lk.dst_type))
            .unwrap_or(GoObjectMatch::Unresolved);
        let source_object_id = source.and_then(GoObjectMatch::object_id);
        let src_id = source_object_id
            .clone()
            .unwrap_or_else(|| lk.source_id.clone());
        let dst_id = destination.object_id().unwrap_or_else(|| lk.dst_id.clone());
        let status = match (source, destination) {
            (Some(GoObjectMatch::Unresolved), _) | (_, GoObjectMatch::Unresolved) => "unresolved",
            (Some(GoObjectMatch::Candidate(_)), _) | (_, GoObjectMatch::Candidate(_)) => {
                "candidate"
            }
            _ => &lk.status,
        };
        runtime_links.push(RuntimeLinkRecord {
            link_id: format!("{prefix}:link:go:{l_idx}"),
            target_id: target.target_id.clone(),
            input_id: core_input_id.clone(),
            source_id: src_id,
            dst_id,
            relationship: lk.relationship.clone(),
            member_name: lk.member_name.clone(),
            element_index: lk.element_index,
            status: status.to_string(),
            record_id: source_object_id,
            basis: lk.basis.clone(),
        });
    }

    for (idx, request) in go_recovery.http_requests.iter().enumerate() {
        records.push(EvidenceRecordItem {
            record_id: format!("{prefix}:http_request:{idx}"),
            target_id: target.target_id.clone(),
            input_id: core_input_id.clone(),
            kind: "go_http_request".to_string(),
            detail_file: None,
            json_pointer: None,
            payload: request.clone(),
        });
    }

    for (idx, client) in go_recovery.http_clients.iter().enumerate() {
        records.push(EvidenceRecordItem {
            record_id: format!("{prefix}:http_client:{idx}"),
            target_id: target.target_id.clone(),
            input_id: core_input_id.clone(),
            kind: "go_http_client".to_string(),
            detail_file: None,
            json_pointer: None,
            payload: client.clone(),
        });
    }

    for (idx, request) in go_recovery.api_requests.iter().enumerate() {
        let mut payload = request.clone();
        for evidence in ["/evidence", "/response/evidence"] {
            if let Some(items) = payload.pointer_mut(evidence).and_then(|v| v.as_array_mut()) {
                for item in items {
                    item["input_id"] = serde_json::json!(core_input_id);
                }
            }
        }
        records.push(EvidenceRecordItem {
            record_id: format!("{prefix}:api_request:{idx}"),
            target_id: target.target_id.clone(),
            input_id: core_input_id.clone(),
            kind: "go_api_request".to_string(),
            detail_file: None,
            json_pointer: None,
            payload,
        });
    }

    for (idx, token) in go_recovery.api_tokens.iter().enumerate() {
        let mut payload = token.clone();
        if let Some(items) = payload.get_mut("evidence").and_then(|v| v.as_array_mut()) {
            for item in items {
                item["input_id"] = serde_json::json!(core_input_id);
            }
        }
        records.push(EvidenceRecordItem {
            record_id: format!("{prefix}:api_token:{idx}"),
            target_id: target.target_id.clone(),
            input_id: core_input_id.clone(),
            kind: "go_api_token".to_string(),
            detail_file: None,
            json_pointer: None,
            payload,
        });
    }

    for (idx, tls) in go_recovery.tls_sessions.iter().enumerate() {
        records.push(EvidenceRecordItem {
            record_id: format!("{prefix}:tls_session:{idx}"),
            target_id: target.target_id.clone(),
            input_id: core_input_id.clone(),
            kind: "go_tls_session".to_string(),
            detail_file: None,
            json_pointer: None,
            payload: tls.clone(),
        });
    }

    for (idx, cri) in go_recovery.cri_objects.iter().enumerate() {
        records.push(EvidenceRecordItem {
            record_id: format!("{prefix}:cri_object:{idx}"),
            target_id: target.target_id.clone(),
            input_id: core_input_id.clone(),
            kind: "go_cri_object".to_string(),
            detail_file: None,
            json_pointer: None,
            payload: cri.clone(),
        });
    }

    for (idx, (lib_kind, lib_payload)) in go_recovery.lib_items.iter().enumerate() {
        let rec_id = format!("{prefix}:lib:{idx}:{lib_kind}");
        records.push(EvidenceRecordItem {
            record_id: rec_id.clone(),
            target_id: target.target_id.clone(),
            input_id: core_input_id.clone(),
            kind: lib_kind.clone(),
            detail_file: None,
            json_pointer: None,
            payload: lib_payload.clone(),
        });
        let addr_opt = lib_payload
            .get("address")
            .or_else(|| lib_payload.get("stream_address"))
            .and_then(|v| v.as_str())
            .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok());
        if lib_payload.get("category").is_some()
            && !addr_opt.is_some_and(|a| objects_by_addr.contains_key(&a))
        {
            let tname = lib_payload
                .get("type_name")
                .or_else(|| lib_payload.get("driver"))
                .and_then(|v| v.as_str())
                .unwrap_or(lib_kind)
                .to_string();
            runtime_objects.push(RuntimeObjectRecord {
                object_id: rec_id,
                target_id: target.target_id.clone(),
                input_id: core_input_id.clone(),
                address: addr_opt,
                type_name: tname,
                object_kind: lib_kind.clone(),
                status: "observed".to_string(),
            });
        }
    }

    // Extract stack argv + string/URL artifacts from RW segments + Go decoded objects
    let mut artifacts = extract_go_artifacts(core);
    if let Some(pvec) = crate::native_rt::extract_initial_stack_argv(core) {
        records.push(EvidenceRecordItem {
            record_id: format!("{prefix}:process_vector"),
            target_id: target.target_id.clone(),
            input_id: core_input_id.clone(),
            kind: "native_process_vector".to_string(),
            detail_file: Some("artifacts.json".to_string()),
            json_pointer: Some("/process_vector".to_string()),
            payload: pvec.clone(),
        });
        artifacts.push(serde_json::json!({
            "kind": "process_argv",
            "value": pvec,
            "source": "elf_core:[stack]",
            "status": "observed",
        }));
    }
    let mut seen_art_vals: HashSet<String> = artifacts
        .iter()
        .filter_map(|a| {
            a.get("value")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
        })
        .collect();
    let url_re_go =
        regex::Regex::new(r"(?i)\b(?:https?|wss?|ftp|grpc)://[^\s\x00<>'\x22]+").unwrap();
    for obj in &go_recovery.objects {
        let s = obj.value.to_string();
        for um in url_re_go.find_iter(&s) {
            let u = um
                .as_str()
                .trim_end_matches(&['\\', '"', '\'', ',', ']', '}'][..])
                .to_string();
            if !u.is_empty() && seen_art_vals.insert(u.clone()) {
                artifacts.push(serde_json::json!({
                    "kind": "url_candidate",
                    "value": u,
                    "source": format!("go_object:{}", obj.type_name),
                    "status": "observed",
                }));
            }
        }
    }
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

    let decoded = code
        .functions
        .iter()
        .filter(|f| !f.instructions.is_empty())
        .count();
    let frame_count: usize = goroutines.iter().map(|g| g.frames.len()).sum();
    let capabilities = vec![
        CapabilityRecord {
            feature: "code".to_string(),
            status: crate::availability(&code.status, decoded, &code.issues).to_string(),
            target_id: target.target_id.clone(),
        },
        CapabilityRecord {
            feature: "objects".to_string(),
            status: crate::availability(state_status, go_recovery.objects.len(), &issues)
                .to_string(),
            target_id: target.target_id.clone(),
        },
        CapabilityRecord {
            feature: "goroutines".to_string(),
            status: crate::availability(state_status, goroutines.len(), &issues).to_string(),
            target_id: target.target_id.clone(),
        },
        CapabilityRecord {
            feature: "frames".to_string(),
            status: crate::availability(state_status, frame_count, &issues).to_string(),
            target_id: target.target_id.clone(),
        },
        CapabilityRecord {
            feature: "types".to_string(),
            status: crate::availability(state_status, go_recovery.types.len(), &issues).to_string(),
            target_id: target.target_id.clone(),
        },
    ];

    let final_status = if !issues.is_empty() && state_status == "complete" {
        "partial"
    } else {
        state_status
    };
    if let Some(identity_record) = records.iter_mut().find(|r| r.kind == "identity") {
        identity_record.payload["status"] = serde_json::json!(final_status);
        identity_record.payload["issues"] = serde_json::json!(issues);
        identity_record.payload["truncated_object_values"] =
            serde_json::json!(go_recovery.truncated_values);
    }
    TargetAnalysisResult {
        target_id: target.target_id.clone(),
        engine: "runtime".to_string(),
        runtime: "go".to_string(),
        version: identity.version.clone(),
        status: final_status.to_string(),
        records,
        observations,
        code_units,
        code_reps,
        blobs,
        runtime_objects,
        goroutines: goroutines_rows,
        capabilities,
        runtime_issues: crate::build_warnings(&target.target_id, "go_analysis_incomplete", &issues),
        core_scan: None,
        runtime_roots,
        runtime_links,
    }
}

fn build_unsupported_go(
    target: &PodTarget,
    identity: &RuntimeIdentity,
    prefix: &str,
    core_input_id: &str,
) -> TargetAnalysisResult {
    let mut records = Vec::new();
    let mut observations = Vec::new();
    let ver = identity.version.as_deref().unwrap_or("unknown");
    let msg = format!("Go version '{ver}' has no validated runtime layout profile in this release");
    let payload = serde_json::json!({
        "runtime": "go",
        "version": identity.version,
        "status": "unsupported",
        "routing": { "status": "unsupported", "reasons": identity.basis },
        "identification": identity,
        "capture_status": target.capture_status,
        "issues": [msg],
    });
    make_identity_observation(
        target,
        prefix,
        core_input_id,
        payload,
        "unsupported",
        &mut records,
        &mut observations,
    );
    let caps = crate::FEATURES
        .iter()
        .map(|f| CapabilityRecord {
            feature: (*f).to_string(),
            status: "unsupported".to_string(),
            target_id: target.target_id.clone(),
        })
        .collect();
    TargetAnalysisResult {
        target_id: target.target_id.clone(),
        engine: "runtime".to_string(),
        runtime: "go".to_string(),
        version: identity.version.clone(),
        status: "unsupported".to_string(),
        records,
        observations,
        code_units: Vec::new(),
        code_reps: Vec::new(),
        blobs: Vec::new(),
        runtime_objects: Vec::new(),
        goroutines: Vec::new(),
        capabilities: caps,
        runtime_issues: vec![crate::RuntimeIssueRecord {
            code: "unsupported_runtime".to_string(),
            severity: "warning".to_string(),
            target_id: target.target_id.clone(),
            runtime: "go".to_string(),
            message: msg,
        }],
        core_scan: None,
        ..Default::default()
    }
}

#[derive(Debug, Clone)]
pub struct GoGoroutineFrameSummary {
    pub index: usize,
    pub pc: u64,
    pub sp: u64,
    pub fp: u64,
    pub func_name: Option<String>,
    pub stackmap_verified: bool,
    pub gc_live_ptrs: Vec<(u64, u64)>,
    pub gc_closure_ptrs: Vec<(u64, u64)>,
}

#[derive(Debug, Clone)]
pub struct GoGoroutineStackInfo {
    pub goid: u64,
    pub g_addr: u64,
    pub atomicstatus: u32,
    pub state_name: String,
    pub waitreason: Option<String>,
    pub stack_lo: u64,
    pub stack_hi: u64,
    pub active_sp: u64,
    pub tid: Option<u32>,
    pub thread_gprs: Vec<(&'static str, u64)>,
    pub frames: Vec<GoGoroutineFrameSummary>,
}

struct GoFuncEntry {
    entry: u64,
    end: u64,
    name: String,
    args_size: i32,
    pcsp_off: u32,
    pcfile_off: u32,
    pcln_off: u32,
    pcdata_stackmap_off: u32,
    cu_offset: u32,
    #[allow(dead_code)]
    start_line: i32,
    flag: u8,
    funcdata_args_va: Option<u64>,
    funcdata_locals_va: Option<u64>,
    source_file: Option<String>,
    source_line: Option<u32>,
}

struct GoModuleMeta {
    mod_va: u64,
    #[allow(dead_code)]
    funcnames_base: u64,
    cutab_base: u64,
    filetab_base: u64,
    pctab_base: u64,
    text_base: u64,
    etext: u64,
    _gofunc: u64,
    data_start: u64,
    data_end: u64,
    bss_start: u64,
    bss_end: u64,
    functions: Vec<GoFuncEntry>,
}

fn recover_go_moduledata(core: &ElfCore, is_go127: bool) -> Option<GoModuleMeta> {
    let main_path = core.main_image_path().unwrap_or("");
    let main_clean = main_path.strip_suffix(" (deleted)").unwrap_or(main_path);
    let magic = [0xf1u8, 0xff, 0xff, 0xff, 0x00, 0x00, 0x01, 0x08];
    let mut header_va = None;

    for allow_exec in [false, true] {
        for m in &core.mappings {
            if !m.is_readable() || m.path.starts_with('[') {
                continue;
            }
            if !allow_exec && m.is_executable() {
                continue;
            }
            let clean = m.path.strip_suffix(" (deleted)").unwrap_or(&m.path);
            if !main_clean.is_empty() && clean != main_clean {
                continue;
            }
            let scan_end = m.end.min(m.start.saturating_add(384 << 20));
            for (piece_va, bytes) in core.pieces(m.start, scan_end) {
                let mut search_from = 0usize;
                while let Some(pos) = bytes[search_from..].windows(8).position(|w| w == magic) {
                    let rel = search_from + pos;
                    let candidate = piece_va + rel as u64;
                    let nfunc = core.read_u64(candidate + 8).unwrap_or(0) as i64;
                    if nfunc > 0 && nfunc < 500_000 {
                        header_va = Some(candidate);
                        break;
                    }
                    search_from = rel + 4;
                }
                if header_va.is_some() {
                    break;
                }
            }
            if header_va.is_some() {
                break;
            }
        }
        if header_va.is_some() {
            break;
        }
    }
    let header_va = header_va?;
    let nfunc = core.read_u64(header_va + 8)? as usize;
    let funcname_off = core.read_u64(header_va + 32)?;
    let cu_off = core.read_u64(header_va + 40).unwrap_or(0);
    let filetab_off = core.read_u64(header_va + 48).unwrap_or(0);
    let pctab_off = core.read_u64(header_va + 56)?;
    let pcln_off = core.read_u64(header_va + 64)?;

    // Locate moduledata struct in main RW segment whose first word == header_va
    let needle = header_va.to_le_bytes();
    let mut mod_va = None;
    for m in &core.mappings {
        if !m.is_writable() || !m.is_readable() {
            continue;
        }
        let scan_end = m.end.min(m.start.saturating_add(128 << 20));
        for (piece_va, bytes) in core.pieces(m.start, scan_end) {
            let mut off = 0usize;
            while off + 8 <= bytes.len() {
                if bytes[off..off + 8] == needle {
                    let cand = piece_va + off as u64;
                    let t = core.read_u64(cand + 176).unwrap_or(0);
                    let et = core.read_u64(cand + 184).unwrap_or(0);
                    let ty = core.read_u64(cand + 296).unwrap_or(0);
                    if t != 0 && et > t && ty != 0 {
                        mod_va = Some(cand);
                        break;
                    }
                }
                off += 8;
            }
            if mod_va.is_some() {
                break;
            }
        }
        if mod_va.is_some() {
            break;
        }
    }
    let mod_va = mod_va?;
    let text = core.read_u64(mod_va + 176)?;
    let etext = core.read_u64(mod_va + 184)?;
    let gofunc = core
        .read_u64(mod_va + if is_go127 { 344 } else { 320 })
        .unwrap_or(0);
    let data_start = core.read_u64(mod_va + 208).unwrap_or(0);
    let data_end = core.read_u64(mod_va + 216).unwrap_or(0);
    let bss_start = core.read_u64(mod_va + 224).unwrap_or(0);
    let bss_end = core.read_u64(mod_va + 232).unwrap_or(0);

    let pcln_base = header_va + pcln_off;
    let funcname_base = header_va + funcname_off;
    let cutab_base = if cu_off != 0 { header_va + cu_off } else { 0 };
    let filetab_base = if filetab_off != 0 {
        header_va + filetab_off
    } else {
        0
    };
    let pctab_base = header_va + pctab_off;

    let cap_n = nfunc.min(400_000);
    let ftab_contig = core.read_virt(pcln_base, (cap_n + 1) * 8);
    let read_ftab_pair = |idx: usize| -> Option<(u64, u64)> {
        if let Some(ref raw) = ftab_contig {
            let off = idx * 8;
            let entry_off = u32::from_le_bytes(raw[off..off + 4].try_into().ok()?) as u64;
            let func_off = u32::from_le_bytes(raw[off + 4..off + 8].try_into().ok()?) as u64;
            Some((entry_off, func_off))
        } else {
            let va = pcln_base + (idx as u64) * 8;
            let entry_off = core.read_u32(va)? as u64;
            let func_off = core.read_u32(va + 4)? as u64;
            Some((entry_off, func_off))
        }
    };

    let mut functions = Vec::with_capacity(cap_n);
    for i in 0..cap_n {
        let Some((entry_off, func_off)) = read_ftab_pair(i) else {
            continue;
        };
        let next_entry_off = read_ftab_pair(i + 1)
            .map(|(e, _)| e)
            .unwrap_or_else(|| etext.saturating_sub(text));
        let fn_va = pcln_base + func_off;
        let Some(fhdr) = core.read_virt(fn_va, 44) else {
            continue;
        };
        let name_off = u32::from_le_bytes(fhdr[4..8].try_into().unwrap()) as u64;
        let args_size = i32::from_le_bytes(fhdr[8..12].try_into().unwrap());
        let pcsp_off = u32::from_le_bytes(fhdr[16..20].try_into().unwrap());
        let pcfile_off = u32::from_le_bytes(fhdr[20..24].try_into().unwrap());
        let pcln_fn_off = u32::from_le_bytes(fhdr[24..28].try_into().unwrap());
        let npcdata = u32::from_le_bytes(fhdr[28..32].try_into().unwrap());
        let cu_offset = u32::from_le_bytes(fhdr[32..36].try_into().unwrap());
        let start_line = i32::from_le_bytes(fhdr[36..40].try_into().unwrap());
        let flag = fhdr[41];
        let nfuncdata = fhdr[43];

        let pcdata_stackmap_off = if npcdata > 1 && npcdata <= 32 {
            core.read_u32(fn_va + 44 + 4).unwrap_or(0)
        } else {
            0
        };
        let funcdata_base_va = fn_va + 44 + (npcdata as u64) * 4;
        let funcdata_args_va = if gofunc != 0 && nfuncdata > 0 && npcdata <= 32 {
            core.read_u32(funcdata_base_va)
                .filter(|&off| off != u32::MAX)
                .map(|off| gofunc.saturating_add(off as u64))
        } else {
            None
        };
        let funcdata_locals_va = if gofunc != 0 && nfuncdata > 1 && npcdata <= 32 {
            core.read_u32(funcdata_base_va + 4)
                .filter(|&off| off != u32::MAX)
                .map(|off| gofunc.saturating_add(off as u64))
        } else {
            None
        };

        let name = core
            .read_cstring(funcname_base + name_off, 256)
            .unwrap_or_else(|| format!("go_sub_{:x}", text + entry_off));
        let entry = text + entry_off;
        let end = (text + next_entry_off).min(etext);
        if end > entry {
            let source_file = resolve_pcfile_name(
                core,
                cutab_base,
                filetab_base,
                pctab_base,
                pcfile_off,
                cu_offset,
                0,
            );
            let source_line = if start_line > 0 {
                Some(start_line as u32)
            } else {
                decode_pcdata_val(core, pctab_base, pcln_fn_off, 0)
                    .filter(|&v| v > 0)
                    .map(|v| v as u32)
            };
            functions.push(GoFuncEntry {
                entry,
                end,
                name,
                args_size,
                pcsp_off,
                pcfile_off,
                pcln_off: pcln_fn_off,
                pcdata_stackmap_off,
                cu_offset,
                start_line,
                flag,
                funcdata_args_va,
                funcdata_locals_va,
                source_file,
                source_line,
            });
        }
    }

    Some(GoModuleMeta {
        mod_va,
        funcnames_base: funcname_base,
        cutab_base,
        filetab_base,
        pctab_base,
        text_base: text,
        etext,
        _gofunc: gofunc,
        data_start,
        data_end,
        bss_start,
        bss_end,
        functions,
    })
}

fn resolve_pcfile_name(
    core: &ElfCore,
    cutab_base: u64,
    filetab_base: u64,
    pctab_base: u64,
    pcfile_off: u32,
    cu_offset: u32,
    target_delta: u64,
) -> Option<String> {
    if cutab_base == 0 || filetab_base == 0 || pcfile_off == 0 {
        return None;
    }
    let fileno = decode_pcdata_val(core, pctab_base, pcfile_off, target_delta)?;
    if fileno < 0 {
        return None;
    }
    let cu_idx = (cu_offset as u64).checked_add(fileno as u64)?;
    let file_off = core.read_u32(cutab_base.saturating_add(cu_idx * 4))?;
    if file_off == u32::MAX {
        return None;
    }
    core.read_cstring(filetab_base.saturating_add(file_off as u64), 256)
}

fn resolve_go_pc_loc(
    core: &ElfCore,
    meta: &GoModuleMeta,
    f: &GoFuncEntry,
    pc: u64,
) -> (Option<String>, Option<u32>) {
    let delta = pc.saturating_sub(f.entry);
    let file = resolve_pcfile_name(
        core,
        meta.cutab_base,
        meta.filetab_base,
        meta.pctab_base,
        f.pcfile_off,
        f.cu_offset,
        delta,
    )
    .or_else(|| f.source_file.clone());
    let line = if f.pcln_off != 0 {
        decode_pcdata_val(core, meta.pctab_base, f.pcln_off, delta)
            .filter(|&l| l > 0)
            .map(|l| l as u32)
            .or(f.source_line)
    } else {
        f.source_line
    };
    (file, line)
}

fn reconstruct_go_code(
    core: &ElfCore,
    ctx: &ElfAnalysisContext,
    mod_meta: Option<&GoModuleMeta>,
    goroutines: &[GoGoroutine],
    module_path: Option<&str>,
    mut go_ctx: Option<GoCodeContext>,
) -> CodeReport {
    const MAX_GO_RECON_FUNCS: usize = 1_500;
    let mut selected = HashSet::new();
    let active_pcs: Vec<u64> = goroutines
        .iter()
        .flat_map(|g| g.frames.iter().map(|f| f.pc))
        .collect();
    if let Some(m) = mod_meta {
        if let Some(ref mut gc) = go_ctx {
            for f in &m.functions {
                if let (Some(sf), Some(sl)) = (f.source_file.as_ref(), f.source_line) {
                    gc.func_source_locs.insert(f.entry, (sf.clone(), sl));
                }
            }
        }
        // Tier 1: user `main.*` functions and functions observed on active goroutine stacks
        for f in &m.functions {
            if selected.len() >= MAX_GO_RECON_FUNCS {
                break;
            }
            if f.name.starts_with("main.")
                || active_pcs.iter().any(|&pc| pc >= f.entry && pc < f.end)
            {
                selected.insert(f.entry);
            }
        }
        // Tier 2: user module packages matching Go buildinfo module_path (e.g. pkg/..., internal/...)
        if let Some(mp) = module_path.filter(|s| !s.is_empty()) {
            let pkg_prefix = format!("{mp}/");
            for f in &m.functions {
                if selected.len() >= MAX_GO_RECON_FUNCS {
                    break;
                }
                if f.name.starts_with(mp)
                    && (f.name.starts_with(&pkg_prefix) || f.name.contains('.'))
                {
                    selected.insert(f.entry);
                }
            }
        }
    }
    let seeds: Vec<u64> = selected.iter().copied().collect();
    let mut rep = reconstruct_code_with_dialect(
        core,
        ctx,
        RuntimeDialect::Go,
        go_ctx.as_ref(),
        &seeds,
        Some(&selected),
    );
    if let Some(m) = mod_meta {
        for rf in &mut rep.functions {
            if let Some(gf) = m.functions.iter().find(|f| f.entry == rf.start) {
                if rf.source_file.is_none() {
                    rf.source_file = gf.source_file.clone();
                }
                if rf.source_line.is_none() {
                    rf.source_line = gf.source_line;
                }
            }
        }
    }
    rep
}

struct GoFrame {
    pc: u64,
    sp: u64,
    fp: u64,
    func_name: Option<String>,
    source_file: Option<String>,
    source_line: Option<u32>,
    stackmap_verified: bool,
    gc_live_ptrs: Vec<(u64, u64)>,
    gc_closure_ptrs: Vec<(u64, u64)>,
}

struct GoGoroutine {
    address: u64,
    goid: u64,
    atomicstatus: u32,
    state_name: String,
    waitreason_name: Option<String>,
    stack_lo: u64,
    stack_hi: u64,
    tid: Option<u32>,
    thread_gprs: Vec<(&'static str, u64)>,
    frames: Vec<GoFrame>,
}

fn go_state_name(raw: u32) -> &'static str {
    match raw & !_G_SCAN_BIT {
        0 => "_Gidle",
        1 => "_Grunnable",
        2 => "_Grunning",
        3 => "_Gsyscall",
        4 => "_Gwaiting",
        6 => "_Gdead",
        8 => "_Gcopystack",
        9 => "_Gpreempted",
        10 => "_Gleaked",
        11 => "_Gdeadextra",
        _ => "_Gunknown",
    }
}

fn decode_pcdata_val(core: &ElfCore, pctab_base: u64, off: u32, target_delta: u64) -> Option<i32> {
    if off == 0 {
        return None;
    }
    let va = pctab_base.saturating_add(off as u64);
    let owned_buf;
    let raw: &[u8] = if let Some(b) = core.read_virt(va, 16_384) {
        owned_buf = b;
        &owned_buf
    } else if let Some(b) = core.read_virt(va, 4096) {
        owned_buf = b;
        &owned_buf
    } else {
        let pieces = core.pieces(va, va.saturating_add(16_384));
        if let Some((pva, sl)) = pieces.into_iter().next() {
            if pva == va {
                sl
            } else {
                return None;
            }
        } else {
            return None;
        }
    };
    let mut idx = 0usize;
    let mut val: i32 = -1;
    let mut pc_off: u64 = 0;

    let read_zig_varint = |buf: &[u8], cur: &mut usize| -> Option<i32> {
        let mut v: u32 = 0;
        for shift in (0..35).step_by(7) {
            let b = *buf.get(*cur)?;
            *cur += 1;
            v |= ((b & 0x7f) as u32) << shift;
            if b < 0x80 {
                let sv = ((v >> 1) as i32) ^ -((v & 1) as i32);
                return Some(sv);
            }
        }
        None
    };

    let read_uvarint = |buf: &[u8], cur: &mut usize| -> Option<u64> {
        let mut v: u64 = 0;
        for shift in (0..64).step_by(7) {
            let b = *buf.get(*cur)?;
            *cur += 1;
            v |= ((b & 0x7f) as u64) << shift;
            if b < 0x80 {
                return Some(v);
            }
        }
        None
    };

    while idx < raw.len() {
        let delta_val = read_zig_varint(raw, &mut idx)?;
        if delta_val == 0 && val != -1 {
            break;
        }
        val += delta_val;
        let delta_pc = read_uvarint(raw, &mut idx)?;
        pc_off += delta_pc;
        if target_delta < pc_off {
            return Some(val);
        }
    }
    None
}

fn collect_thread_gprs(pr: &rrudrok_core::elf_core::PrStatus) -> Vec<(&'static str, u64)> {
    vec![
        ("RAX", pr.rax),
        ("RBX", pr.rbx),
        ("RCX", pr.rcx),
        ("RDX", pr.rdx),
        ("RSI", pr.rsi),
        ("RDI", pr.rdi),
        ("RBP", pr.rbp),
        ("RSP", pr.rsp),
        ("R8", pr.r8),
        ("R9", pr.r9),
        ("R10", pr.r10),
        ("R11", pr.r11),
        ("R12", pr.r12),
        ("R13", pr.r13),
        ("R14", pr.r14),
        ("R15", pr.r15),
    ]
}

fn match_prstatus_for_g(
    core: &ElfCore,
    gp: u64,
    m_procid_off: Option<u64>,
) -> Option<&rrudrok_core::elf_core::PrStatus> {
    if let Some(pr) = core.prstatus.iter().find(|pr| {
        pr.r14 == gp || pr.fs_base.checked_sub(8).and_then(|a| core.read_u64(a)) == Some(gp)
    }) {
        return Some(pr);
    }
    let off = m_procid_off?;
    let m_ptr = core
        .read_u64(gp + G_M_OFF)
        .filter(|&v| v != 0 && v % 8 == 0)?;
    let procid = core.read_u64(m_ptr + off)?;
    if procid == 0 {
        return None;
    }
    let curg = core.read_u64(m_ptr + M_CURG_OFF).unwrap_or(0);
    let g0 = core.read_u64(m_ptr + M_G0_OFF).unwrap_or(0);
    if curg != gp && g0 != gp {
        return None;
    }
    core.prstatus.iter().find(|pr| pr.pid as u64 == procid)
}

fn recover_goroutines(
    core: &ElfCore,
    meta: &GoModuleMeta,
    m_procid_off: Option<u64>,
) -> Vec<GoGoroutine> {
    let mut g_ptrs: Vec<u64> = Vec::new();
    let mut seen = HashSet::new();

    // 1. Collect G anchors from thread R14 and FS-8 TLS slots + m.curg.
    for pr in &core.prstatus {
        for cand in [
            pr.r14,
            pr.fs_base
                .checked_sub(8)
                .and_then(|a| core.read_u64(a))
                .unwrap_or(0),
        ] {
            if cand != 0 && cand % 8 == 0 && seen.insert(cand) {
                g_ptrs.push(cand);
            }
            if let Some(m_ptr) = core
                .read_u64(cand + G_M_OFF)
                .filter(|&v| v != 0 && v % 8 == 0)
            {
                for curg in [
                    core.read_u64(m_ptr + M_CURG_OFF).unwrap_or(0),
                    core.read_u64(m_ptr + M_G0_OFF).unwrap_or(0),
                ] {
                    if curg != 0 && curg % 8 == 0 && seen.insert(curg) {
                        g_ptrs.push(curg);
                    }
                }
            }
        }
    }

    // 2. Scan data & bss slices for the `runtime.allgs` slice header (`[]*runtime.g`: data, n, cap).
    // Select the highest-cardinality validated slice rather than stopping on the first candidate match.
    let mut best_allgs: Option<(u64, u64)> = None;
    for &(start, end) in &[
        (meta.data_start, meta.data_end),
        (meta.bss_start, meta.bss_end),
    ] {
        if start == 0 || end <= start || (end - start) > (32 << 20) {
            continue;
        }
        for (_piece_va, bytes) in core.pieces(start, end) {
            if bytes.len() < 24 {
                continue;
            }
            let words: Vec<u64> = bytes
                .chunks_exact(8)
                .map(|c| u64::from_le_bytes(c.try_into().unwrap()))
                .collect();
            for i in 0..words.len().saturating_sub(2) {
                let data = words[i];
                let len = words[i + 1];
                let cap = words[i + 2];
                if data == 0 || data % 8 != 0 || len == 0 || len > cap || len > 100_000 {
                    continue;
                }
                if best_allgs.is_some_and(|(_, best_len)| len <= best_len) {
                    continue;
                }
                let Some(m) = core.find_mapping(data) else {
                    continue;
                };
                if !m.is_writable() {
                    continue;
                }
                let Some(g0) = core.read_u64(data) else {
                    continue;
                };
                if validate_g_struct(core, g0).is_none() {
                    continue;
                }
                if len > 1 {
                    let Some(glast) = core.read_u64(data + (len - 1) * 8) else {
                        continue;
                    };
                    if validate_g_struct(core, glast).is_none() {
                        continue;
                    }
                }
                if len > 2 {
                    let mid = len / 2;
                    let Some(gmid) = core.read_u64(data + mid * 8) else {
                        continue;
                    };
                    if validate_g_struct(core, gmid).is_none() {
                        continue;
                    }
                }
                best_allgs = Some((data, len));
            }
        }
    }
    if let Some((data, len)) = best_allgs {
        for idx in 0..len.min(65_536) {
            if let Some(gp) = core.read_u64(data + idx * 8) {
                if gp != 0 && gp % 8 == 0 && seen.insert(gp) {
                    g_ptrs.push(gp);
                }
            }
        }
    }

    let collect_stackmap_ptrs = |stkmap_va: u64,
                                 map_idx: i32,
                                 base_va: u64,
                                 max_slots: usize,
                                 out: &mut Vec<(u64, u64)>|
     -> bool {
        if map_idx < 0 || max_slots == 0 {
            return false;
        }
        let Some(n) = core.read_u32(stkmap_va).map(|v| v as i32) else {
            return false;
        };
        let Some(nbit) = core.read_u32(stkmap_va + 4).map(|v| v as i32) else {
            return false;
        };
        if n <= 0 || map_idx >= n || !(0..=4096).contains(&nbit) {
            return false;
        }
        if nbit == 0 {
            return true;
        }
        let bits = (nbit as usize).min(max_slots);
        let row_bytes = (nbit as usize).div_ceil(8);
        let bitmap_va = stkmap_va
            .saturating_add(8)
            .saturating_add((map_idx as u64) * (row_bytes as u64));
        let Some(bitmap) = core.read_virt(bitmap_va, bits.div_ceil(8)) else {
            return false;
        };
        for b in 0..bits {
            if (bitmap[b / 8] & (1u8 << (b % 8))) != 0 {
                let slot_va = base_va.saturating_add((b as u64) * 8);
                if let Some(val) = core.read_u64(slot_va) {
                    if val >= 0x1_0000 && val % 8 == 0 {
                        out.push((slot_va, val));
                    }
                }
            }
        }
        true
    };

    let mut out = Vec::new();
    for gp in g_ptrs {
        if let Some(mut g) = validate_g_struct(core, gp) {
            let matched_pr = match_prstatus_for_g(core, gp, m_procid_off);
            g.tid = matched_pr.and_then(|p| u32::try_from(p.pid).ok());
            g.thread_gprs = matched_pr.map(collect_thread_gprs).unwrap_or_default();

            let mut frames = Vec::new();
            let state = g.atomicstatus & !_G_SCAN_BIT;
            let (mut pc, mut sp) = if state == 2 {
                matched_pr.map(|pr| (pr.rip, pr.rsp)).unwrap_or((0, 0))
            } else {
                let sc_sp = core.read_u64(gp + G_SYSCALLSP_OFF).unwrap_or(0);
                if sc_sp != 0 {
                    (core.read_u64(gp + G_SYSCALLPC_OFF).unwrap_or(0), sc_sp)
                } else {
                    let sg = core.read_u64(gp + G_SCHED_G_OFF).unwrap_or(0);
                    if sg == 0 || sg == gp {
                        (
                            core.read_u64(gp + G_SCHED_PC_OFF).unwrap_or(0),
                            core.read_u64(gp + G_SCHED_SP_OFF).unwrap_or(0),
                        )
                    } else {
                        (0, 0)
                    }
                }
            };
            let _ = core.read_u64(gp + G_STKTOPSP_OFF);

            for depth in 0..128 {
                if pc == 0 || sp < g.stack_lo || sp >= g.stack_hi {
                    break;
                }
                let lookup_pc = if depth == 0 { pc } else { pc.saturating_sub(1) };
                let idx = meta.functions.partition_point(|f| f.entry <= lookup_pc);
                if idx == 0 {
                    break;
                }
                let f = &meta.functions[idx - 1];
                if lookup_pc >= f.end {
                    break;
                }
                let delta =
                    decode_pcdata_val(core, meta.pctab_base, f.pcsp_off, lookup_pc - f.entry);
                let fp = delta
                    .filter(|&d| d >= 0)
                    .map(|d| sp + d as u64 + 8)
                    .filter(|&cand| cand > sp && cand <= g.stack_hi)
                    .unwrap_or(0);

                let mut gc_live_ptrs: Vec<(u64, u64)> = Vec::new();
                let mut gc_closure_ptrs: Vec<(u64, u64)> = Vec::new();
                let mut stackmap_verified = false;
                if fp != 0 {
                    let sm_pc = if pc == f.entry {
                        0
                    } else {
                        pc.saturating_sub(1).max(f.entry) - f.entry
                    };
                    let stackid = if pc == f.entry {
                        0
                    } else {
                        match decode_pcdata_val(core, meta.pctab_base, f.pcdata_stackmap_off, sm_pc)
                        {
                            Some(v) if v >= 0 => v,
                            _ => 0,
                        }
                    };
                    let mut varp = fp.saturating_sub(8);
                    if varp > sp {
                        varp = varp.saturating_sub(8);
                    }
                    if let Some(locals_va) = f.funcdata_locals_va {
                        if varp > sp {
                            if let Some(nbit) = core.read_u32(locals_va + 4).map(|v| v as i32) {
                                if nbit > 0 && nbit <= 4096 {
                                    let locals_bytes = (nbit as u64) * 8;
                                    if locals_bytes <= varp - sp {
                                        let locals_base = varp - locals_bytes;
                                        if collect_stackmap_ptrs(
                                            locals_va,
                                            stackid,
                                            locals_base,
                                            nbit as usize,
                                            &mut gc_live_ptrs,
                                        ) {
                                            stackmap_verified = true;
                                        }
                                    }
                                } else if nbit == 0 {
                                    stackmap_verified = true;
                                }
                            }
                        }
                    }
                    if f.args_size > 0 {
                        if let Some(args_va) = f.funcdata_args_va {
                            let max_args_slots = ((f.args_size as usize).div_ceil(8)).min(64);
                            if collect_stackmap_ptrs(
                                args_va,
                                stackid,
                                fp,
                                max_args_slots,
                                &mut gc_live_ptrs,
                            ) {
                                stackmap_verified = true;
                            }
                        }
                    }
                    // 1-hop funcval closure inspection (e.g., open-coded defer closures on stack/heap)
                    let mut seen_closures = HashSet::new();
                    for &(_, ptr_val) in &gc_live_ptrs {
                        if !seen_closures.insert(ptr_val) {
                            continue;
                        }
                        let writable_or_stack = (ptr_val >= sp && ptr_val < g.stack_hi)
                            || core
                                .find_mapping(ptr_val)
                                .is_some_and(|m| m.is_readable() && m.is_writable());
                        if !writable_or_stack {
                            continue;
                        }
                        if let Some(fn_word) = core.read_u64(ptr_val) {
                            if fn_word >= meta.text_base && fn_word < meta.etext {
                                for k in 1..=8u64 {
                                    let cslot = ptr_val + k * 8;
                                    if let Some(cval) = core.read_u64(cslot) {
                                        if cval >= 0x1_0000 && cval % 8 == 0 {
                                            gc_closure_ptrs.push((cslot, cval));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                let (source_file, source_line) = resolve_go_pc_loc(core, meta, f, lookup_pc);
                frames.push(GoFrame {
                    pc,
                    sp,
                    fp,
                    func_name: Some(f.name.clone()),
                    source_file,
                    source_line,
                    stackmap_verified,
                    gc_live_ptrs,
                    gc_closure_ptrs,
                });
                if (f.flag & 1) != 0 || fp == 0 {
                    break; // TopFrame or missing pcsp
                }
                let Some(ret_pc) = core.read_u64(fp - 8) else {
                    break;
                };
                pc = ret_pc;
                sp = fp;
            }
            g.frames = frames;
            out.push(g);
        }
    }
    out.sort_by_key(|g| g.goid);
    out
}

fn go_wait_reason_name(raw: u8) -> Option<String> {
    if raw == 0 {
        return None;
    }
    let s = match raw {
        1 => "GC assist marking",
        2 => "IO wait",
        3 => "dumping heap",
        4 => "garbage collection",
        5 => "garbage collection scan",
        6 => "panicwait",
        7 => "GC assist wait",
        8 => "GC sweep wait",
        9 => "GC scavenge wait",
        10 => "finalizer wait",
        11 => "force gc (idle)",
        12 => "GOMAXPROCS updater (idle)",
        13 => "semacquire",
        14 => "sleep",
        15 => "chan receive (nil chan)",
        16 => "chan send (nil chan)",
        17 => "select (no cases)",
        18 => "select",
        19 => "chan receive",
        20 => "chan send",
        21 => "sync.Cond.Wait",
        22 => "sync.Mutex.Lock",
        23 => "sync.RWMutex.RLock",
        24 => "sync.RWMutex.Lock",
        25 => "sync.WaitGroup.Wait",
        26 => "trace reader (blocked)",
        27 => "wait for GC cycle",
        28 => "GC worker (idle)",
        29 => "GC worker (active)",
        30 => "preempted",
        31 => "debug call",
        32 => "GC mark termination",
        33 => "stopping the world",
        34 => "flushing proc caches",
        35 => "trace goroutine status",
        36 => "trace proc status",
        37 => "page trace flush",
        38 => "coroutine",
        39 => "GC weak to strong wait",
        40 => "synctest.Run",
        41 => "synctest.Wait",
        42 => "chan receive (durable)",
        43 => "chan send (durable)",
        44 => "select (durable)",
        45 => "sync.WaitGroup.Wait (durable)",
        46 => "cleanup wait",
        other => return Some(format!("waitReason#{other}")),
    };
    Some(s.to_string())
}

fn validate_g_struct(core: &ElfCore, gp: u64) -> Option<GoGoroutine> {
    let stack_lo = core.read_u64(gp + G_STACK_LO_OFF)?;
    let stack_hi = core.read_u64(gp + G_STACK_HI_OFF)?;
    let atomicstatus = core.read_u32(gp + G_ATOMICSTATUS_OFF)?;
    let goid = core.read_u64(gp + G_GOID_OFF)?;
    let waitreason = core
        .read_virt(gp + G_WAITREASON_OFF, 1)
        .map(|b| b[0])
        .unwrap_or(0);
    let state = atomicstatus & !_G_SCAN_BIT;
    if goid == 0 || !matches!(state, 0 | 1 | 2 | 3 | 4 | 6 | 8 | 9 | 10 | 11) {
        return None;
    }
    if !(stack_lo == 0 && stack_hi == 0)
        && !(stack_lo < stack_hi && stack_lo % 8 == 0 && stack_hi % 8 == 0)
    {
        return None;
    }
    Some(GoGoroutine {
        address: gp,
        goid,
        atomicstatus,
        state_name: go_state_name(atomicstatus).to_string(),
        waitreason_name: go_wait_reason_name(waitreason),
        stack_lo,
        stack_hi,
        tid: None,
        thread_gprs: Vec::new(),
        frames: Vec::new(),
    })
}

fn extract_go_artifacts(core: &ElfCore) -> Vec<serde_json::Value> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let url_re = regex::Regex::new(r"(?i)\b(?:https?|wss?|ftp|grpc)://[^\s\x00<>'\x22]+").unwrap();
    let rw_regions: Vec<&MappingInfo> = core
        .mappings
        .iter()
        .filter(|m| m.is_writable() && m.is_readable() && (m.end - m.start) <= (8 << 20))
        .collect();
    for m in rw_regions.iter().take(64) {
        if out.len() >= 1000 {
            break;
        }
        let Some(bytes) = core.read_virt(m.start, (m.end - m.start) as usize) else {
            continue;
        };
        for run in extract_printable_runs(&bytes, 8, 16) {
            if let Some(um) = url_re.find(&run.text) {
                let u = um.as_str().to_string();
                if seen.insert(u.clone()) {
                    out.push(serde_json::json!({
                        "kind": "url_candidate",
                        "value": u,
                        "status": "candidate",
                    }));
                }
            }
        }
    }
    let _ = BTreeMap::<String, String>::new();
    out
}

#[cfg(test)]
mod go_link_tests {
    use super::{match_go_object, GoObjectMatch};

    #[test]
    fn typed_endpoints_do_not_inherit_the_last_object_at_an_address() {
        let mut candidates = vec![
            ("os.rawConn".into(), "raw".into()),
            ("net.TCPConn".into(), "tcp".into()),
        ];
        for _ in 0..2 {
            assert_eq!(
                match_go_object(&candidates, "os.rawConn"),
                GoObjectMatch::Candidate("raw")
            );
            assert_eq!(
                match_go_object(&candidates, "net.TCPConn"),
                GoObjectMatch::Candidate("tcp")
            );
            assert_eq!(
                match_go_object(&candidates, "os.File"),
                GoObjectMatch::Unresolved
            );
            candidates.reverse();
        }
        assert_eq!(
            match_go_object(&candidates[..1], "os.rawConn"),
            GoObjectMatch::Unique("raw")
        );
        candidates.push(("os.rawConn".into(), "second-raw".into()));
        assert_eq!(
            match_go_object(&candidates, "os.rawConn"),
            GoObjectMatch::Unresolved
        );
        assert_eq!(match_go_object(&[], "os.File"), GoObjectMatch::Unresolved);
    }
}
