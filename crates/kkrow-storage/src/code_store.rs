//! Direct Schema v13 writer for runtime code units, normalized call edges (`code_edges`),
//! precomputed function CFG flows (in `content_blobs`), goroutines, and typed runtime object graphs.

use crate::blob_store::{addr_to_blob, parse_hex_addr, BlobWriter};
use anyhow::Result;
use kkrow_runtime::{CodeRepRecord, EvidenceRecordItem, TargetAnalysisResult};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};

#[cfg(test)]
mod goroutine_tests;

/// Precomputed CFG/call flow + disassembly + pseudocode stored in `content_blobs`
/// and referenced by `code_units.detail_sha256`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StoredFunctionFlow {
    pub status: String,
    pub issues: Vec<String>,
    pub gaps: Vec<Value>,
    pub cfg_closed: Option<bool>,
    #[serde(default)]
    pub instruction_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disassembly_text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pseudocode_text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pseudocode_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pseudocode_line_map: Vec<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rust_like_text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rust_like_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rust_like_line_map: Vec<Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub literals: Vec<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_code_sha256: Option<String>,
    pub blocks: Vec<FunctionFlowBlock>,
    pub edges: Vec<FunctionFlowEdge>,
    pub calls: Vec<FunctionFlowCall>,
    pub evidence: Vec<FunctionFlowEvidence>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FunctionFlowBlock {
    pub start: String,
    pub end: String,
    pub instructions: usize,
    pub terminator: String,
    pub terminator_pc: Option<String>,
    pub condition: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FunctionFlowEdge {
    pub source: String,
    pub target: Option<String>,
    pub kind: String,
    pub status: String,
    #[serde(default)]
    pub in_cycle: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FunctionFlowCall {
    pub pc: String,
    pub block: Option<String>,
    pub target: Option<String>,
    pub target_name: Option<String>,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub target_status: String,
    pub target_basis: Option<String>,
    #[serde(default)]
    pub arg_status: String,
    #[serde(default)]
    pub arguments: Vec<FunctionFlowArgument>,
    #[serde(default, alias = "args", skip_serializing_if = "Vec::is_empty")]
    pub legacy_arg_candidates: Vec<String>,
    pub signature_basis: Option<String>,
    pub target_slot: Option<String>,
    #[serde(default)]
    pub reachability: String,
    #[serde(default)]
    pub tail: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FunctionFlowArgument {
    pub name: String,
    pub location: String,
    pub status: String,
    pub value: Option<String>,
    pub captured_text: Option<String>,
    pub origin_pcs: Vec<String>,
    #[serde(default)]
    pub source: Option<FunctionFlowArgumentSource>,
    #[serde(default)]
    pub value_class: Option<String>,
    #[serde(default)]
    pub length: Option<u64>,
    #[serde(default)]
    pub capacity: Option<u64>,
    #[serde(default)]
    pub width_bits: Option<u8>,
    #[serde(default)]
    pub whole_return: bool,
    #[serde(default)]
    pub input_use: Option<FunctionFlowInputUse>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FunctionFlowArgumentSource {
    pub kind: String,
    pub name: Option<String>,
    pub ordinal: Option<usize>,
    pub pc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub argv_index: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub startup_proof_pcs: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FunctionFlowInputUse {
    pub slot: usize,
    pub pc: String,
    pub callee: String,
    pub role: String,
    #[serde(default)]
    pub value_class: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FunctionFlowEvidence {
    pub kind: String,
    pub status: String,
    pub record_id: Option<String>,
}

/// Return true for runtime standard-library boilerplate types hidden by default in object views.
pub fn is_runtime_boilerplate_object(object_kind: &str, type_name: Option<&str>) -> bool {
    let Some(raw) = type_name else {
        return false;
    };
    let mut clean = raw.trim();
    loop {
        if let Some(rest) = clean.strip_prefix('*') {
            clean = rest.trim_start();
        } else if let Some(rest) = clean.strip_prefix("[]") {
            clean = rest.trim_start();
        } else {
            break;
        }
    }
    if clean.is_empty() {
        return false;
    }
    match object_kind {
        "go_value" => {
            if clean.starts_with("internal/poll.")
                || clean.starts_with("internal/nettrace.")
                || clean.starts_with("os.File")
                || clean.starts_with("net.")
                || clean.starts_with("net/")
                || clean.starts_with("crypto/")
                || clean.starts_with("runtime.v1.")
                || clean.starts_with("main.")
            {
                return false;
            }
            clean.starts_with("runtime.")
                || clean.starts_with("runtime/")
                || clean.starts_with("internal/")
                || clean.starts_with("reflect.")
                || clean.starts_with("sync.")
                || clean.starts_with("unicode")
                || clean.starts_with("syscall.")
                || clean.starts_with("strconv.")
                || clean.starts_with("math.")
                || clean.starts_with("math/")
                || clean.starts_with("sort.")
                || clean.starts_with("fmt.")
                || clean.starts_with("errors.")
                || clean.starts_with("io.")
                || matches!(
                    clean,
                    "time.Location"
                        | "time.zone"
                        | "time.zoneTrans"
                        | "http.htmlSig"
                        | "http.exactSig"
                        | "http.maskedSig"
                        | "http.http2httpError"
                        | "hpke.hkdfKDF"
                        | "ecdh.nistCurve"
                )
        }
        "cpp_object_candidate" | "cpp_vtable_instance" => {
            clean.starts_with("std::")
                || clean.starts_with("__cxxabiv1::")
                || clean.starts_with("__gnu_cxx::")
                || clean.starts_with("gnu_cxx::")
        }
        "rust_arc_dyn" | "rust_box_dyn" | "rust_ref_dyn" => {
            clean.contains("core::fmt::") || clean.contains("std::io::error::")
        }
        "native_global" | "rust_global" => {
            clean.starts_with("_nl_")
                || clean.starts_with("_thread_db_")
                || clean.starts_with("_rtld_")
                || clean.starts_with("_dl_")
                || clean.starts_with("_sys_")
                || clean.starts_with("_itoa_")
                || clean.starts_with("_libc_")
                || matches!(
                    clean,
                    "_IO_file_jumps"
                        | "_IO_wfile_jumps"
                        | "_IO_list_all"
                        | "_res"
                        | "_res_hconf"
                        | "_obstack"
                        | "_null_auth"
                        | "_r_debug"
                        | "_LIB_VERSION"
                )
        }
        _ => false,
    }
}

pub(crate) fn classify_runtime_object_category(
    object_kind: &str,
    type_name: Option<&str>,
    payload: Option<&Value>,
) -> &'static str {
    if let Some(raw_cat) = payload
        .and_then(|v| v.get("category"))
        .and_then(Value::as_str)
    {
        match raw_cat.to_ascii_lowercase().as_str() {
            "tls" => return "tls",
            "crypto" => return "crypto",
            "cri" => return "cri",
            "exec" => return "exec",
            "k8s" => return "k8s",
            "db" => return "db",
            "ssh" => return "ssh",
            "io" => return "io",
            "config" => return "config",
            "net" | "http" => return "net",
            _ => {}
        }
    }
    match object_kind {
        "go_cri_object" => return "cri",
        "go_exec_cmd" | "rust_process_child" => return "exec",
        "go_k8s_config" | "go_cloud_credential" => return "k8s",
        "go_db_client" | "native_sqlite_db" | "native_pg_conn" => return "db",
        "go_ssh_session" => return "ssh",
        "go_bufio_buffer" | "glibc_stdio_stream" | "native_stdio_file" => return "io",
        "go_websocket_conn" | "native_curl_easy" | "go_http2_stream" | "go_grpc_stream" => {
            return "net";
        }
        "carved_crypto_material" => return "crypto",
        _ => {}
    }
    let tl = type_name.unwrap_or_default().to_ascii_lowercase();
    if tl.contains("crypto/tls") || tl.contains("*tls.") || tl.starts_with("tls.") {
        "tls"
    } else if tl.contains("crypto/")
        || tl.contains("cipher.")
        || tl.contains("aes.")
        || tl.contains("gcm.")
        || tl.contains("aead")
        || tl.contains("chacha20")
        || tl.contains("poly1305")
        || tl.contains("hmac")
        || tl.contains("sha256")
        || tl.contains("sha512")
        || tl.contains("rsa.")
        || tl.contains("ecdsa.")
        || tl.contains("ed25519.")
    {
        "crypto"
    } else if tl.contains("runtime.v1.")
        || tl.contains("cri/")
        || tl.contains("k8s.io/cri")
        || tl.contains("containerd")
        || tl.contains("grpc.")
    {
        "cri"
    } else if object_kind == "go_http_client"
        || object_kind == "go_http_request"
        || tl.contains("net/http")
        || tl.contains("net.")
        || tl.contains("http.")
        || tl.contains("url.")
    {
        "net"
    } else if tl.contains("config")
        || tl.contains("route")
        || tl.contains("router")
        || tl.contains("auth")
        || tl.contains("policy")
    {
        "config"
    } else if tl.contains("os.file") || tl.contains("poll.fd") || tl.contains("bufio.") {
        "io"
    } else {
        "general"
    }
}

fn summarize_object_payload(payload: &Value) -> Option<String> {
    if let Some(s) = payload.get("semantic_summary").and_then(Value::as_str) {
        if !s.is_empty() {
            return Some(s.chars().take(240).collect());
        }
    }
    if let Some(s) = payload.get("value").and_then(Value::as_str) {
        if !s.is_empty() {
            return Some(s.chars().take(240).collect());
        }
    }
    if let Some(url) = payload.get("url").and_then(Value::as_str) {
        return Some(url.chars().take(240).collect());
    }
    if let Some(cmd) = payload.get("path").and_then(Value::as_str) {
        return Some(cmd.chars().take(240).collect());
    }
    None
}

fn parse_rows<T: serde::de::DeserializeOwned>(
    value: &Value,
    kind: &str,
    issues: &mut Vec<String>,
) -> Vec<T> {
    let Some(rows) = value.as_array() else {
        issues.push(format!("{kind}_records_unavailable"));
        return Vec::new();
    };
    rows.iter()
        .filter_map(|row| match T::deserialize(row) {
            Ok(row) => Some(row),
            Err(_) => {
                issues.push(format!("invalid_{kind}_record"));
                None
            }
        })
        .collect()
}

fn build_stored_flow(
    unit_record_id: &str,
    function_payload: Option<&Value>,
    reps: &[&CodeRepRecord],
    records: &HashMap<&str, &EvidenceRecordItem>,
) -> StoredFunctionFlow {
    let mut flow = StoredFunctionFlow::default();
    if function_payload.is_some() {
        flow.evidence.push(FunctionFlowEvidence {
            kind: "function".into(),
            status: "recorded".into(),
            record_id: Some(unit_record_id.to_string()),
        });
    }
    let mut selected: HashMap<&str, &Value> = HashMap::new();
    let mut conflicts: HashSet<&str> = HashSet::new();
    for rep in reps {
        let k = rep.kind.as_str();
        let payload = records
            .get(rep.record_id.as_str())
            .map(|r| &r.payload)
            .filter(|v| v.is_object());
        let status = if let Some(p) = payload {
            if let Some(prev) = selected.insert(k, p) {
                if prev != p {
                    conflicts.insert(k);
                }
            }
            rep.status.clone()
        } else {
            flow.issues.push(format!("{k}_record_unavailable"));
            "unavailable".into()
        };
        flow.evidence.push(FunctionFlowEvidence {
            kind: rep.kind.clone(),
            status,
            record_id: Some(rep.record_id.clone()),
        });
    }
    for k in conflicts {
        selected.remove(k);
        flow.issues.push(format!("conflicting_{k}_records"));
    }
    flow.evidence
        .sort_by(|a, b| (&a.kind, &a.record_id).cmp(&(&b.kind, &b.record_id)));

    if let Some(cfg) = selected.get("control_flow").copied() {
        if let Some(blocks) = cfg.get("blocks") {
            flow.blocks = parse_rows(blocks, "block", &mut flow.issues);
        }
        if let Some(edges) = cfg.get("edges") {
            flow.edges = parse_rows(edges, "edge", &mut flow.issues);
        }
        if let Some(calls) = cfg.get("calls") {
            flow.calls = parse_rows(calls, "call", &mut flow.issues);
        }
        if let Some(gaps) = cfg.get("gaps").and_then(Value::as_array) {
            flow.gaps = gaps.clone();
        }
        if let Some(closed) = cfg.get("cfg_closed").and_then(Value::as_bool) {
            flow.cfg_closed = Some(closed);
        }
    }
    if flow.calls.is_empty() {
        if let Some(calls) = function_payload.and_then(|v| v.get("calls")) {
            flow.calls = parse_rows(calls, "call", &mut flow.issues);
        }
    }
    if let Some(disasm) = selected.get("disassembly").copied() {
        if let Some(txt) = disasm.get("text").and_then(Value::as_str) {
            if !txt.is_empty() {
                flow.disassembly_text = Some(txt.to_string());
            }
        }
        if let Some(arr) = disasm.get("instructions").and_then(Value::as_array) {
            flow.instruction_count = arr.len();
        }
        link_disasm(&mut flow, disasm);
    }
    if let Some(pseudo) = selected.get("pseudocode").copied() {
        if let Some(txt) = pseudo.get("text").and_then(Value::as_str) {
            if !txt.is_empty() {
                flow.pseudocode_text = Some(txt.to_string());
            }
        }
        flow.pseudocode_mode = pseudo
            .get("mode")
            .and_then(Value::as_str)
            .map(str::to_string);
        if let Some(lm) = pseudo.get("line_map").and_then(Value::as_array) {
            flow.pseudocode_line_map = lm.clone();
        }
        if flow.literals.is_empty() {
            if let Some(lits) = pseudo.get("literals").and_then(Value::as_array) {
                flow.literals = lits.clone();
            }
        }
    }
    if let Some(rl) = selected.get("rust_like").copied() {
        if let Some(txt) = rl.get("text").and_then(Value::as_str) {
            if !txt.is_empty() {
                flow.rust_like_text = Some(txt.to_string());
            }
        }
        flow.rust_like_mode = rl.get("mode").and_then(Value::as_str).map(str::to_string);
        if let Some(lm) = rl.get("line_map").and_then(Value::as_array) {
            flow.rust_like_line_map = lm.clone();
        }
        if flow.literals.is_empty() {
            if let Some(lits) = rl.get("literals").and_then(Value::as_array) {
                flow.literals = lits.clone();
            }
        }
    }
    if !flow.blocks.is_empty() {
        mark_cycles(&flow.blocks, &mut flow.edges);
    }
    flow.status = if !flow.blocks.is_empty() && flow.issues.is_empty() && flow.gaps.is_empty() {
        "complete".into()
    } else if !flow.blocks.is_empty()
        || !flow.calls.is_empty()
        || flow.disassembly_text.is_some()
        || flow.pseudocode_text.is_some()
        || flow.rust_like_text.is_some()
    {
        "partial".into()
    } else {
        "catalog_only".into()
    };
    flow
}

fn link_disasm(flow: &mut StoredFunctionFlow, disasm: &Value) {
    let mut insn_ends = HashMap::new();
    let mut insn_mnem = HashMap::new();
    for insn in disasm
        .get("instructions")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let (Some(pc), Some(size), Some(mn)) = (
            insn.get("pc").and_then(Value::as_str),
            insn.get("size").and_then(Value::as_u64),
            insn.get("mnemonic").and_then(Value::as_str),
        ) {
            if let Some(ip) = parse_hex_addr(pc) {
                if let Some(end) = ip.checked_add(size) {
                    insn_ends.insert(end, (pc.to_string(), ip, mn.to_string()));
                    insn_mnem.insert(ip, mn.to_string());
                }
            }
        }
    }
    flow.blocks.retain(|b| {
        parse_hex_addr(&b.start)
            .zip(parse_hex_addr(&b.end))
            .is_some_and(|(s, e)| s < e)
    });
    flow.blocks.sort_by_key(|b| parse_hex_addr(&b.start));
    let mut ranges = Vec::with_capacity(flow.blocks.len());
    for (idx, b) in flow.blocks.iter_mut().enumerate() {
        let s = parse_hex_addr(&b.start).unwrap();
        let e = parse_hex_addr(&b.end).unwrap();
        ranges.push((s, e, idx));
        if let Some((pc, ip, mn)) = insn_ends.get(&e) {
            if *ip >= s {
                b.terminator_pc = Some(pc.clone());
                if b.terminator == "conditional_jump" {
                    b.condition = Some(mn.clone());
                }
            }
        }
    }
    for call in &mut flow.calls {
        if let Some(ip) = parse_hex_addr(&call.pc) {
            let idx = ranges.partition_point(|(s, _, _)| *s <= ip);
            if let Some((_, end, bidx)) = idx.checked_sub(1).and_then(|i| ranges.get(i)) {
                if ip < *end {
                    call.block = Some(flow.blocks[*bidx].start.clone());
                }
            }
            let mn = insn_mnem.get(&ip).map(String::as_str);
            if call.kind.is_empty() {
                call.kind = match (call.tail, call.target.is_some(), mn) {
                    (_, _, Some("syscall")) => "syscall",
                    (true, true, _) => "tail_direct",
                    (true, false, _) => "indirect_branch",
                    (false, true, _) => "direct",
                    (false, false, Some("call")) => "indirect",
                    _ => "unknown",
                }
                .into();
            }
        }
        if call.target_status.is_empty() {
            call.target_status = match (call.target.is_some(), call.target_name.is_some()) {
                (true, true) => "resolved_name",
                (true, false) => "resolved_address",
                (false, true) => "unverified_name",
                (false, false) => "unresolved",
            }
            .into();
        }
        if call.arg_status.is_empty() {
            call.arg_status = "unavailable".into();
        }
        if call.reachability.is_empty() {
            call.reachability = "unknown".into();
        }
    }
    flow.calls.sort_by_key(|c| parse_hex_addr(&c.pc));
}

fn mark_cycles(blocks: &[FunctionFlowBlock], edges: &mut [FunctionFlowEdge]) {
    let mut adj: HashMap<&str, Vec<&str>> = HashMap::new();
    for e in edges.iter() {
        if let Some(t) = e.target.as_deref() {
            adj.entry(e.source.as_str()).or_default().push(t);
        }
    }
    let mut back_edges: HashSet<(String, String)> = HashSet::new();
    let mut state: HashMap<&str, u8> = HashMap::new();
    fn dfs<'a>(
        u: &'a str,
        adj: &HashMap<&'a str, Vec<&'a str>>,
        state: &mut HashMap<&'a str, u8>,
        back: &mut HashSet<(String, String)>,
    ) {
        state.insert(u, 1);
        if let Some(nexts) = adj.get(u) {
            for &v in nexts {
                match state.get(v).copied().unwrap_or(0) {
                    0 => dfs(v, adj, state, back),
                    1 => {
                        back.insert((u.to_string(), v.to_string()));
                    }
                    _ => {}
                }
            }
        }
        state.insert(u, 2);
    }
    for b in blocks {
        if state.get(b.start.as_str()).copied().unwrap_or(0) == 0 {
            dfs(b.start.as_str(), &adj, &mut state, &mut back_edges);
        }
    }
    for e in edges.iter_mut() {
        if let Some(t) = e.target.as_deref() {
            if back_edges.contains(&(e.source.clone(), t.to_string())) {
                e.in_cycle = true;
            }
        }
    }
}

/// Persist `code_units` + `code_edges` + compressed CFG detail blobs for one `TargetAnalysisResult`.
/// Shared by both main runtime analysis and reconstructed memfd/drift ELFs.
pub(crate) fn store_code_units_v13(
    db: &Connection,
    blobs: &mut BlobWriter,
    node_id: &str,
    default_input_id: &str,
    rt: &TargetAnalysisResult,
) -> Result<usize> {
    if rt.code_units.is_empty() {
        return Ok(0);
    }
    let records_by_id: HashMap<&str, &EvidenceRecordItem> = rt
        .records
        .iter()
        .map(|r| (r.record_id.as_str(), r))
        .collect();
    let blobs_by_id: HashMap<&str, &[u8]> = rt
        .blobs
        .iter()
        .map(|b| (b.blob_id.as_str(), b.data.as_slice()))
        .collect();
    let mut reps_by_unit: HashMap<&str, Vec<&CodeRepRecord>> = HashMap::new();
    for rep in &rt.code_reps {
        if matches!(
            rep.kind.as_str(),
            "control_flow" | "disassembly" | "pseudocode" | "rust_like" | "machine_code"
        ) {
            reps_by_unit
                .entry(rep.unit_id.as_str())
                .or_default()
                .push(rep);
        }
    }

    // Build lookup maps for resolving callee_unit_id during analyze (zero read-time resolution!).
    let mut unit_by_start: HashMap<u64, &str> = HashMap::new();
    let mut unit_by_name: HashMap<&str, &str> = HashMap::new();
    for cu in &rt.code_units {
        if cu.start_addr != 0 {
            unit_by_start
                .entry(cu.start_addr)
                .or_insert(cu.unit_id.as_str());
        }
        if !cu.name.is_empty() {
            unit_by_name
                .entry(cu.name.as_str())
                .or_insert(cu.unit_id.as_str());
        }
    }

    let mut ins_cu = db.prepare_cached(
        "INSERT OR REPLACE INTO code_units(
            node_id, target_id, unit_id, input_id, module_path, name, kind, dialect,
            start_addr_be, end_addr_be, source_file, source_line, status, cfg_closed, detail_sha256
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
    )?;
    let mut ins_edge = db.prepare_cached(
        "INSERT OR REPLACE INTO code_edges(
            node_id, target_id, caller_unit_id, call_index, pc_be,
            callee_unit_id, callee_name, callee_addr_be, edge_kind, target_status, tail
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
    )?;

    let mut decoded_count = 0usize;
    for cu in &rt.code_units {
        let rec = records_by_id.get(cu.record_id.as_str()).copied();
        let fn_meta = rec.and_then(|r| r.payload.get("function"));
        let source_file = fn_meta
            .and_then(|f| f.get("source_file"))
            .and_then(Value::as_str);
        let source_line = fn_meta
            .and_then(|f| f.get("source_line"))
            .and_then(Value::as_i64);
        let dialect = fn_meta
            .and_then(|f| f.get("dialect"))
            .and_then(Value::as_str)
            .or_else(|| (!rt.runtime.is_empty()).then_some(rt.runtime.as_str()));
        let input_id = if cu.input_id.is_empty() {
            default_input_id
        } else {
            cu.input_id.as_str()
        };

        let reps = reps_by_unit.get(cu.unit_id.as_str()).map(Vec::as_slice);
        let flow_opt = reps
            .filter(|r| !r.is_empty() && cu.kind == "function")
            .map(|r| {
                let mut flow =
                    build_stored_flow(&cu.record_id, rec.map(|x| &x.payload), r, &records_by_id);
                // Attach machine-code bytes into `content_blobs` if captured for this unit
                let mut mc_bytes = Vec::new();
                for rep in r.iter().filter(|rep| rep.kind == "machine_code") {
                    if let Some(rec_mc) = records_by_id.get(rep.record_id.as_str()) {
                        if let Some(ids) = rec_mc.payload.get("blob_ids").and_then(Value::as_array)
                        {
                            for id in ids.iter().filter_map(Value::as_str) {
                                if let Some(raw) = blobs_by_id.get(id) {
                                    mc_bytes.extend_from_slice(raw);
                                }
                            }
                        }
                    }
                }
                if !mc_bytes.is_empty() {
                    if let Ok(sha) = blobs.put_bytes(db, &mc_bytes) {
                        flow.machine_code_sha256 = Some(hex::encode(sha));
                    }
                }
                flow
            });

        let (status, cfg_closed, detail_sha) = if let Some(ref flow) = flow_opt {
            decoded_count += 1;
            let sha = blobs.put_json(db, flow)?;
            (
                flow.status.as_str(),
                flow.cfg_closed.map(i64::from),
                Some(sha),
            )
        } else {
            let st = rec
                .and_then(|r| r.payload.get("status"))
                .and_then(Value::as_str)
                .unwrap_or("catalog_only");
            (st, None, None)
        };

        let end_addr = cu.end_addr.max(cu.start_addr);
        ins_cu.execute(params![
            node_id,
            cu.target_id,
            cu.unit_id,
            input_id,
            (!cu.module_id.is_empty()).then_some(cu.module_id.as_str()),
            cu.name,
            cu.kind,
            dialect,
            &addr_to_blob(cu.start_addr)[..],
            &addr_to_blob(end_addr)[..],
            source_file,
            source_line,
            status,
            cfg_closed,
            detail_sha.as_ref().map(|h| &h[..]),
        ])?;

        if let Some(ref flow) = flow_opt {
            for (cidx, call) in flow.calls.iter().enumerate() {
                let pc = parse_hex_addr(&call.pc).unwrap_or(cu.start_addr);
                let callee_addr = call.target.as_deref().and_then(parse_hex_addr);
                let callee_unit = callee_addr
                    .and_then(|a| unit_by_start.get(&a).copied())
                    .or_else(|| {
                        call.target_name
                            .as_deref()
                            .and_then(|n| unit_by_name.get(n).copied())
                    });
                let callee_blob = callee_addr.map(addr_to_blob);
                ins_edge.execute(params![
                    node_id,
                    cu.target_id,
                    cu.unit_id,
                    cidx as i64,
                    &addr_to_blob(pc)[..],
                    callee_unit,
                    call.target_name.as_deref(),
                    callee_blob.as_ref().map(|b| &b[..]),
                    if call.kind.is_empty() {
                        "direct"
                    } else {
                        call.kind.as_str()
                    },
                    if call.target_status.is_empty() {
                        "unresolved"
                    } else {
                        call.target_status.as_str()
                    },
                    i64::from(call.tail),
                ])?;
            }
        }
    }

    Ok(decoded_count)
}

// One target can have multiple runtime.g addresses for the same goid (notably zero).
// Keep known addresses even when their stacks are missing, so an unaddressed
// legacy record can only fill in a stack when its owner is unambiguous.
#[derive(Default)]
struct GoroutineStacks<'a> {
    by_address: HashMap<u64, Option<&'a [Value]>>,
    unaddressed: Option<&'a [Value]>,
    addressed_row: bool,
    unaddressed_row: bool,
}

impl<'a> GoroutineStacks<'a> {
    fn get(&self, address: Option<u64>) -> Option<&'a [Value]> {
        if self.by_address.len() > 1 || (self.addressed_row && self.unaddressed_row) {
            return self.by_address.get(&address?).copied().flatten();
        }
        let addressed = self.by_address.values().next().copied().flatten();
        // Prefer exact evidence. An empty stack must not hide recovered frames.
        addressed
            .filter(|s| !s.is_empty())
            .or(self.unaddressed)
            .or(addressed)
    }
}

fn index_goroutine_stacks(rt: &TargetAnalysisResult) -> HashMap<(&str, i64), GoroutineStacks<'_>> {
    let mut groups = HashMap::new();
    for g in &rt.goroutines {
        if let Ok(id) = g.goid.parse::<i64>() {
            let group: &mut GoroutineStacks = groups.entry((g.target_id.as_str(), id)).or_default();
            if let Some(addr) = g.g_address.as_deref().and_then(parse_hex_addr) {
                group.addressed_row = true;
                group.by_address.entry(addr).or_default();
            } else {
                group.unaddressed_row = true;
            }
        }
    }
    for rec in &rt.records {
        if !matches!(rec.kind.as_str(), "frames" | "go_goroutine" | "goroutine") {
            continue;
        }
        // Go emits an unsigned number, older producers also used strings. SQLite
        // INTEGER is signed. Never wrap an out-of-range ID onto another row.
        let id = &rec.payload["goid"];
        let Some(id) = id.as_i64().or_else(|| id.as_str()?.parse().ok()) else {
            continue;
        };
        let Some(group) = groups.get_mut(&(rec.target_id.as_str(), id)) else {
            continue;
        };
        let Some(frames) = rec.payload["frames"].as_array() else {
            continue;
        };
        let slot = match &rec.payload["g_address"] {
            Value::Null => &mut group.unaddressed,
            address => {
                let Some(addr) = address.as_str().and_then(parse_hex_addr) else {
                    continue;
                };
                group.by_address.entry(addr).or_default()
            }
        };
        if slot.is_none_or(|old| old.len() < frames.len()) {
            *slot = Some(frames);
        }
    }
    groups
}

/// Persist all runtime entities for a `TargetAnalysisResult` directly into Schema v13:
/// `code_units`, `code_edges`, `goroutines`, `runtime_objects`, `runtime_roots`, `runtime_links`.
pub(crate) fn store_runtime_target_v13(
    db: &Connection,
    blobs: &mut BlobWriter,
    node_id: &str,
    default_input_id: &str,
    rt: &TargetAnalysisResult,
) -> Result<()> {
    store_code_units_v13(db, blobs, node_id, default_input_id, rt)?;

    let records_by_id: HashMap<&str, &EvidenceRecordItem> = rt
        .records
        .iter()
        .map(|r| (r.record_id.as_str(), r))
        .collect();

    // 1. `goroutines`
    if !rt.goroutines.is_empty() {
        let stacks = index_goroutine_stacks(rt);
        let mut ins_g = db.prepare_cached(
            "INSERT INTO goroutines(
                node_id, target_id, goid, g_addr_be, tid, atomicstatus, status_label,
                waitreason, top_func_name, top_pc_be, stack_lo_be, stack_hi_be,
                frame_count, frames_json
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
             ON CONFLICT DO UPDATE SET
                tid = COALESCE(excluded.tid, goroutines.tid),
                atomicstatus = COALESCE(excluded.atomicstatus, goroutines.atomicstatus),
                status_label = COALESCE(excluded.status_label, goroutines.status_label),
                waitreason = COALESCE(excluded.waitreason, goroutines.waitreason),
                top_func_name = CASE WHEN excluded.frames_json = goroutines.frames_json
                    THEN COALESCE(excluded.top_func_name, goroutines.top_func_name) ELSE excluded.top_func_name END,
                top_pc_be = CASE WHEN excluded.frames_json = goroutines.frames_json
                    THEN COALESCE(excluded.top_pc_be, goroutines.top_pc_be) ELSE excluded.top_pc_be END,
                stack_lo_be = COALESCE(excluded.stack_lo_be, goroutines.stack_lo_be),
                stack_hi_be = COALESCE(excluded.stack_hi_be, goroutines.stack_hi_be),
                frame_count = CASE
                    WHEN json_array_length(excluded.frames_json) > 0 THEN excluded.frame_count
                    ELSE MAX(excluded.frame_count, goroutines.frame_count)
                END,
                frames_json = excluded.frames_json
             WHERE json_array_length(excluded.frames_json) >= json_array_length(goroutines.frames_json)",
        )?;
        for g in &rt.goroutines {
            let Ok(goid_i64) = g.goid.parse::<i64>() else {
                continue;
            };
            let g_addr = g.g_address.as_deref().and_then(parse_hex_addr);
            let g_blob = g_addr.map(addr_to_blob);
            let frames = stacks[&(g.target_id.as_str(), goid_i64)].get(g_addr);
            let first = frames.and_then(|f| f.first());
            // A later observation of the same g can report a shorter stack.
            // Use the selected stack's top frame so those rows remain coherent.
            let top_func = first
                .and_then(|f| f.get("function").or_else(|| f.get("func")))
                .map_or(g.top_func_name.as_deref(), Value::as_str);
            let pc_blob = first
                .and_then(|f| f.get("pc"))
                .map_or(g.top_pc.as_deref(), Value::as_str)
                .and_then(parse_hex_addr)
                .map(addr_to_blob);
            let lo_blob = g
                .stack_lo
                .as_deref()
                .and_then(parse_hex_addr)
                .map(addr_to_blob);
            let hi_blob = g
                .stack_hi
                .as_deref()
                .and_then(parse_hex_addr)
                .map(addr_to_blob);
            let frame_count = frames.map_or(g.frame_count, |f| f.len() as i64);
            let frames_json = serde_json::to_string(frames.unwrap_or_default())?;
            ins_g.execute(params![
                node_id,
                g.target_id,
                goid_i64,
                g_blob.as_ref().map(|b| &b[..]),
                g.tid,
                g.atomicstatus,
                g.status_label.as_deref(),
                g.waitreason.as_deref(),
                top_func,
                pc_blob.as_ref().map(|b| &b[..]),
                lo_blob.as_ref().map(|b| &b[..]),
                hi_blob.as_ref().map(|b| &b[..]),
                frame_count,
                frames_json,
            ])?;
        }
    }

    // 2. `runtime_objects` (inline `fields_json`, precomputed `category` & `is_boilerplate`)
    let mut stored_obj_ids: HashSet<String> = HashSet::new();
    if !rt.runtime_objects.is_empty() || !rt.records.is_empty() {
        let mut ins_obj = db.prepare_cached(
            "INSERT OR REPLACE INTO runtime_objects(
                node_id, target_id, object_id, input_id, addr_be, type_name,
                object_kind, category, is_boilerplate, status, summary_text, fields_json
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        )?;
        for obj in &rt.runtime_objects {
            stored_obj_ids.insert(obj.object_id.clone());
            stored_obj_ids.insert(format!("objrec:{}", obj.object_id));
            let payload = records_by_id
                .get(obj.object_id.as_str())
                .or_else(|| {
                    let alt = format!("objrec:{}", obj.object_id);
                    records_by_id.get(alt.as_str())
                })
                .map(|r| &r.payload);
            let category =
                classify_runtime_object_category(&obj.object_kind, Some(&obj.type_name), payload);
            let boilerplate = is_runtime_boilerplate_object(&obj.object_kind, Some(&obj.type_name));
            let summary = payload.and_then(summarize_object_payload);
            let fields_str = payload.map(|p| {
                let s = p.to_string();
                if s.len() <= 32 * 1024 {
                    s
                } else {
                    json!({
                        "truncated": true,
                        "original_bytes": s.len(),
                        "preview": s.chars().take(1024).collect::<String>(),
                    })
                    .to_string()
                }
            });
            let ablob = obj.address.map(addr_to_blob);
            let iid = if obj.input_id.is_empty() {
                default_input_id
            } else {
                obj.input_id.as_str()
            };
            ins_obj.execute(params![
                node_id,
                obj.target_id,
                obj.object_id,
                iid,
                ablob.as_ref().map(|b| &b[..]),
                obj.type_name,
                obj.object_kind,
                category,
                i64::from(boilerplate),
                obj.status,
                summary.as_deref(),
                fields_str.as_deref(),
            ])?;
        }

        // Persist standalone runtime evidence records (e.g., CRI ExecSyncRequest, TLS material,
        // host_daemon_provenance, recovered HTTP artifacts) not already tied to a runtime_object.
        for rec in &rt.records {
            if stored_obj_ids.contains(&rec.record_id) {
                continue;
            }
            if matches!(
                rec.kind.as_str(),
                "go_goroutine"
                    | "goroutine"
                    | "goroutine_frames"
                    | "goroutine_stack"
                    | "code_representation"
                    | "control_flow"
                    | "disassembly"
                    | "pseudocode"
                    | "rust_like"
                    | "machine_code"
                    | "runtime_object"
                    | "rust_function_deferred"
                    | "rust_function_inventory"
                    | "go_function_catalog"
            ) {
                continue;
            }
            let type_name = rec
                .payload
                .get("cri_method_kind")
                .or_else(|| rec.payload.get("type_name"))
                .or_else(|| rec.payload.get("type"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or(rec.kind.as_str());
            let addr_u64 = rec
                .payload
                .get("address")
                .or_else(|| rec.payload.get("addr"))
                .and_then(Value::as_str)
                .and_then(parse_hex_addr);
            let ablob = addr_u64.map(addr_to_blob);
            let category =
                classify_runtime_object_category(&rec.kind, Some(type_name), Some(&rec.payload));
            let summary = summarize_object_payload(&rec.payload);
            let raw_s = rec.payload.to_string();
            let fields_str = if raw_s.len() <= 32 * 1024 {
                raw_s
            } else {
                json!({
                    "truncated": true,
                    "original_bytes": raw_s.len(),
                    "preview": raw_s.chars().take(1024).collect::<String>(),
                })
                .to_string()
            };
            ins_obj.execute(params![
                node_id,
                rt.target_id.as_str(),
                rec.record_id,
                default_input_id,
                ablob.as_ref().map(|b| &b[..]),
                type_name,
                rec.kind,
                category,
                0i64,
                "observed",
                summary.as_deref(),
                fields_str,
            ])?;
        }
    }

    // 3. `runtime_roots`
    if !rt.runtime_roots.is_empty() {
        let mut ins_root = db.prepare_cached(
            "INSERT OR REPLACE INTO runtime_roots(
                node_id, target_id, root_id, input_id, kind, root_name,
                goroutine_addr_be, frame_index, slot_addr_be, value_addr_be,
                func_name, raw_pc_be, status, target_object_id, basis
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
        )?;
        for r in &rt.runtime_roots {
            let g_blob = r
                .goroutine_address
                .as_deref()
                .and_then(parse_hex_addr)
                .map(addr_to_blob);
            let val_blob = r.value_address.map(addr_to_blob);
            let pc_blob = r.raw_pc.map(addr_to_blob);
            let iid = if r.input_id.is_empty() {
                default_input_id
            } else {
                r.input_id.as_str()
            };
            ins_root.execute(params![
                node_id,
                r.target_id,
                r.root_id,
                iid,
                r.kind,
                r.root_name.as_deref(),
                g_blob.as_ref().map(|b| &b[..]),
                r.frame_index,
                &addr_to_blob(r.slot_address)[..],
                val_blob.as_ref().map(|b| &b[..]),
                r.func_name.as_deref(),
                pc_blob.as_ref().map(|b| &b[..]),
                r.status,
                r.target_object_id.as_deref(),
                r.basis,
            ])?;
        }
    }

    // 4. `runtime_links`
    if !rt.runtime_links.is_empty() {
        let mut ins_link = db.prepare_cached(
            "INSERT OR REPLACE INTO runtime_links(
                node_id, target_id, link_id, source_id, dst_id, relationship,
                member_name, element_index, status, basis
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        )?;
        for l in &rt.runtime_links {
            ins_link.execute(params![
                node_id,
                l.target_id,
                l.link_id,
                l.source_id,
                l.dst_id,
                l.relationship,
                l.member_name.as_deref(),
                l.element_index,
                l.status,
                l.basis,
            ])?;
        }
    }

    Ok(())
}
