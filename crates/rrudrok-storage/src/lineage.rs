//! In-memory Kubernetes Secret & ServiceAccount JWT lineage tracking across processes, pods, and nodes.

use anyhow::Result;
use rrudrok_core::capture::DumpCase;
use rrudrok_kernel::dcache::DcacheFileRecord;
use rrudrok_kernel::page_cache::recover_file_bytes;
use rrudrok_kernel::processes::ProcessRecord;
use rrudrok_kernel::slab::VfsResidualRecord;
use rrudrok_kernel::KernelAnalysisReport;
use rrudrok_runtime::core_scan::{is_secret_key_name, sha256_prefix_8, try_decode_jwt, CoreJwtHit};
use rrudrok_runtime::TargetAnalysisResult;
use rusqlite::{params, Connection};
use serde_json::json;
use std::collections::{BTreeMap, HashMap, HashSet};

use crate::credentials::{ApiLocation, CredentialRegistry};
use crate::net::{normalize_pod_uid, parse_pod_path};
use rrudrok_core::{api_usage::fingerprint, control_socket::CaptureScope};

#[derive(Clone, Debug)]
struct SecretCandidate {
    secret_kind: String,
    key_or_label: String,
    sha256_prefix: String,
    raw_value: String,
    jwt_issuer: Option<String>,
    jwt_namespace: Option<String>,
    jwt_service_account: Option<String>,
    jwt_pod_name: Option<String>,
    jwt_pod_uid: Option<String>,
    jwt_exp: Option<i64>,
    origin_pod_uid: Option<String>,
    origin_pod_name: Option<String>,
    origin_source: Option<String>,
}

#[derive(Clone, Debug)]
struct SightingDraft {
    node_name: String,
    pod_uid: Option<String>,
    pod_name: Option<String>,
    pod_namespace: Option<String>,
    host_pid: Option<i64>,
    comm: Option<String>,
    location_kind: String,
    address_or_path: Option<String>,
    context_preview: Option<String>,
}

fn scan_jwts_in_text(text: &str, source_kind: &str, path: &str) -> Vec<CoreJwtHit> {
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0usize;
    let mut seen = HashSet::new();
    while i + 30 < bytes.len() {
        if &bytes[i..i + 4] == b"eyJ0" || &bytes[i..i + 4] == b"eyJh" || &bytes[i..i + 3] == b"eyJ"
        {
            let mut end = i;
            while end < bytes.len() {
                let b = bytes[end];
                if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+' | b'/' | b'=')
                {
                    end += 1;
                } else {
                    break;
                }
            }
            if end - i >= 32 {
                if let Ok(tok) = std::str::from_utf8(&bytes[i..end]) {
                    if tok.matches('.').count() == 2 {
                        if let Some(hit) = try_decode_jwt(tok, source_kind, None, path) {
                            if seen.insert(hit.raw_token.clone()) {
                                out.push(hit);
                            }
                        }
                    }
                }
            }
            i = end.max(i + 1);
        } else {
            i += 1;
        }
    }
    out
}

fn normalize_secret_val(s: &str) -> String {
    s.trim_matches(['\0', '\r', '\n', ' ', '\t']).to_string()
}

fn secret_kind_rank(kind: &str) -> u8 {
    match kind {
        "k8s_sa_jwt" => 6,
        "jwt" => 5,
        "tls_private_key" | "k8s_client_cert" | "symmetric_key" => 4,
        "bearer_token" | "k8s_bearer_token" | "cloud_credential" | "db_credential" => 3,
        "env_secret" => 2,
        "runtime_credential" => 1,
        _ => 0,
    }
}

fn merge_secret_candidate(existing: &mut SecretCandidate, mut incoming: SecretCandidate) {
    let in_rank = secret_kind_rank(&incoming.secret_kind);
    let ex_rank = secret_kind_rank(&existing.secret_kind);
    if in_rank > ex_rank {
        existing.secret_kind = incoming.secret_kind;
        existing.key_or_label = incoming.key_or_label;
        if let Some(src) = incoming.origin_source.take() {
            existing.origin_source = Some(src);
        }
    } else if in_rank == ex_rank {
        if existing.key_or_label == "jwt_token" && incoming.key_or_label != "jwt_token" {
            existing.key_or_label = incoming.key_or_label;
        } else if incoming
            .origin_source
            .as_deref()
            .is_some_and(|s| s.contains("environ"))
            && !existing
                .origin_source
                .as_deref()
                .is_some_and(|s| s.contains("environ"))
        {
            existing.key_or_label = incoming.key_or_label;
            existing.origin_source = incoming.origin_source.take();
        }
    }
    if existing.origin_pod_uid.is_none() && incoming.origin_pod_uid.is_some() {
        existing.origin_pod_uid = incoming.origin_pod_uid;
        existing.origin_pod_name = incoming.origin_pod_name;
        if existing.origin_source.is_none() {
            existing.origin_source = incoming.origin_source;
        }
    }
    if existing.jwt_namespace.is_none()
        && (incoming.jwt_namespace.is_some() || incoming.jwt_issuer.is_some())
    {
        existing.jwt_issuer = incoming.jwt_issuer;
        existing.jwt_namespace = incoming.jwt_namespace;
        existing.jwt_service_account = incoming.jwt_service_account;
        existing.jwt_pod_name = incoming.jwt_pod_name;
        existing.jwt_pod_uid = incoming.jwt_pod_uid;
        existing.jwt_exp = incoming.jwt_exp;
    }
}

fn is_clean_kv_key_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-')
}

fn scan_secret_kvs_in_text(text: &str) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.len() > 4096 {
            continue;
        }
        let bytes = trimmed.as_bytes();
        for (idx, &b) in bytes.iter().enumerate() {
            if b != b'=' && b != b':' {
                continue;
            }
            if b == b':' && bytes.get(idx + 1..idx + 3) == Some(b"//") {
                continue;
            }
            let mut k_end = idx;
            while k_end > 0 && bytes[k_end - 1].is_ascii_whitespace() {
                k_end -= 1;
            }
            let mut quoted_key = false;
            if k_end > 0 && matches!(bytes[k_end - 1], b'"' | b'\'') {
                quoted_key = true;
                k_end -= 1;
            }
            let mut k_start = k_end;
            while k_start > 0 && is_clean_kv_key_byte(bytes[k_start - 1]) {
                k_start -= 1;
            }
            if k_end <= k_start || k_end - k_start > 64 || !bytes[k_start].is_ascii_alphabetic() {
                continue;
            }
            if k_start > 0 {
                let prev = bytes[k_start - 1];
                if quoted_key {
                    if !matches!(prev, b'"' | b'\'') {
                        continue;
                    }
                } else if !(prev.is_ascii_whitespace()
                    || matches!(
                        prev,
                        b';' | b',' | b'{' | b'[' | b'(' | b'|' | b'&' | b'"' | b'\'' | b'?'
                    ))
                {
                    continue;
                }
            } else if quoted_key {
                continue;
            }
            let Ok(key) = std::str::from_utf8(&bytes[k_start..k_end]) else {
                continue;
            };
            let interesting = is_secret_key_name(key);
            if !interesting {
                continue;
            }

            let mut v_start = idx + 1;
            while v_start < bytes.len() && bytes[v_start].is_ascii_whitespace() {
                v_start += 1;
            }
            if v_start < bytes.len() && matches!(bytes[v_start], b'"' | b'\'') {
                v_start += 1;
            }
            let mut v_end = v_start;
            while v_end < bytes.len()
                && !matches!(
                    bytes[v_end],
                    b'"' | b'\''
                        | b';'
                        | b'&'
                        | b','
                        | b'}'
                        | b']'
                        | b' '
                        | b'\t'
                        | b'\r'
                        | b'\n'
                        | b'\0'
                )
            {
                v_end += 1;
            }
            if v_end <= v_start {
                continue;
            }
            let Ok(raw_v) = std::str::from_utf8(&bytes[v_start..v_end]) else {
                continue;
            };
            let val = normalize_secret_val(raw_v);
            if val.len() < 6
                || val.contains('%')
                || val.contains("()")
                || val.starts_with("func(")
                || val.starts_with("struct{")
                || val.starts_with("interface{")
                || val.starts_with("map[")
                || val.starts_with("[]")
                || matches!(val.as_str(), "true" | "false" | "null" | "None")
                || !val.bytes().all(|vb| (0x21..=0x7e).contains(&vb))
            {
                continue;
            }
            if seen.insert((key.to_string(), val.clone())) {
                out.push((key.to_string(), val, trimmed.chars().take(180).collect()));
            }
        }
    }
    out
}

fn is_credential_file_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    if lower.starts_with("/usr/")
        || lower.starts_with("/lib/")
        || lower.starts_with("/proc/")
        || lower.starts_with("/sys/")
    {
        return false;
    }
    lower.ends_with("/token")
        || lower.ends_with("/.env")
        || lower.contains("/.env.")
        || lower.contains("serviceaccount")
        || lower.contains("credential")
        || lower.contains("secret")
        || lower.contains("kubeconfig")
        || lower.ends_with("/.kube/config")
        || lower.ends_with("/.docker/config.json")
        || lower.ends_with("/.pgpass")
        || lower.ends_with("/.netrc")
        || lower.ends_with("/id_rsa")
        || lower.ends_with("/id_ed25519")
        || lower.ends_with(".pem")
        || lower.ends_with(".key")
}

fn extract_secret_needle(raw: &str, kind: &str) -> Option<String> {
    let min = if kind.contains("jwt") { 40 } else { 8 };
    (raw.len() >= min).then(|| raw.to_string())
}

fn contains_secret(text: &str, raw: &str, kind: &str) -> bool {
    if !kind.contains("jwt") {
        return text.contains(raw);
    }
    let jwt_byte =
        |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+' | b'/' | b'=');
    text.match_indices(raw).any(|(i, _)| {
        (i == 0 || !jwt_byte(text.as_bytes()[i - 1]))
            && (i + raw.len() == text.len() || !jwt_byte(text.as_bytes()[i + raw.len()]))
    })
}

fn payload_contains_secret(val: &serde_json::Value, raw: &str, kind: &str) -> bool {
    match val {
        serde_json::Value::String(s) => contains_secret(s, raw, kind),
        serde_json::Value::Array(arr) => arr.iter().any(|v| payload_contains_secret(v, raw, kind)),
        serde_json::Value::Object(map) => {
            map.values().any(|v| payload_contains_secret(v, raw, kind))
        }
        _ => false,
    }
}

fn clean_preview(s: &str, max_len: usize) -> String {
    let mut out = String::with_capacity(s.len().min(max_len));
    for ch in s.chars() {
        if out.chars().count() >= max_len {
            break;
        }
        if ch == '\n' || ch == '\r' || ch == '\t' {
            out.push(' ');
        } else if ch.is_control() {
            out.push('.');
        } else {
            out.push(ch);
        }
    }
    out
}

fn compute_jwt_holder_mismatch(
    cand: &SecretCandidate,
    sightings: &[SightingDraft],
) -> (bool, Vec<String>) {
    if cand.secret_kind != "k8s_sa_jwt" {
        return (false, Vec::new());
    }
    let Some(ref claim_uid) = cand.jwt_pod_uid else {
        return (false, Vec::new());
    };
    let mut mismatched: Vec<String> = sightings
        .iter()
        .filter_map(|s| normalize_pod_uid(s.pod_uid.as_deref()))
        .filter(|holder_uid| holder_uid != claim_uid)
        .collect();
    mismatched.sort();
    mismatched.dedup();
    (!mismatched.is_empty(), mismatched)
}

pub(crate) fn populate_secret_lineage_v13(
    db: &Connection,
    node_id: &str,
    kernel_report: &KernelAnalysisReport,
    runtime_results: &[TargetAnalysisResult],
    registry: &mut CredentialRegistry,
    scope: &CaptureScope,
    capture_time: Option<i64>,
) -> Result<()> {
    populate_secret_lineage_with_inputs(
        db,
        node_id,
        &kernel_report.processes,
        &kernel_report.dcache_files,
        &kernel_report.slab.vfs_residuals,
        Some(&kernel_report.kernel.case),
        runtime_results,
        registry,
        scope,
        capture_time,
    )
}

fn decode_exact_hex_key_str(raw: &str) -> Option<(String, Vec<u8>)> {
    let trimmed = raw.trim();
    let hex_body = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if !matches!(hex_body.len(), 32 | 48 | 64) || !hex_body.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let bytes = hex::decode(hex_body).ok()?;
    if bytes.iter().all(|&byte| byte == 0) {
        return None;
    }
    Some((format!("0x{}", hex_body.to_ascii_lowercase()), bytes))
}

fn is_non_key_material_field_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "iv"
        || lower.starts_with("iv_")
        || lower.ends_with("_iv")
        || lower.contains("nonce")
        || lower.contains("salt")
        || lower.contains("associated_data")
        || lower == "aad"
        || lower.contains("auth_tag")
}

fn is_symmetric_key_field_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let tokens = [
        "key", "aes", "cipher", "gcm", "chacha", "secret", "seed", "dek", "kek",
    ];
    tokens.iter().any(|t| lower.contains(t))
        && !lower.contains("public")
        && !lower.contains("pubkey")
        && !lower.contains("keyid")
        && !lower.contains("key_id")
}

fn is_aes_schedule_field_name(name: &str, type_hint: &str) -> bool {
    let ln = name.to_ascii_lowercase();
    let lt = type_hint.to_ascii_lowercase();
    (ln == "enc" || ln == "dec" || ln == "ek" || ln == "dk" || ln.contains("schedule"))
        && (lt.contains("aes") || lt.contains("cipher") || lt.contains("block"))
}

fn try_extract_aes_schedule_words(v: &serde_json::Value) -> Option<Vec<u32>> {
    match v {
        serde_json::Value::String(s) => {
            let trimmed = s.trim();
            let body = trimmed
                .strip_prefix("0x")
                .or_else(|| trimmed.strip_prefix("0X"))
                .unwrap_or(trimmed);
            if !matches!(body.len(), 352 | 416 | 480)
                || !body.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return None;
            }
            let bytes = hex::decode(body).ok()?;
            Some(
                bytes
                    .chunks_exact(4)
                    .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
                    .collect(),
            )
        }
        serde_json::Value::Array(arr) if matches!(arr.len(), 44 | 52 | 60) => {
            let mut words = Vec::with_capacity(arr.len());
            for item in arr {
                let n = item.as_u64()?;
                words.push(u32::try_from(n).ok()?);
            }
            Some(words)
        }
        serde_json::Value::Array(arr) if matches!(arr.len(), 176 | 208 | 240) => {
            let mut bytes = Vec::with_capacity(arr.len());
            for item in arr {
                let b = item.as_u64()?;
                bytes.push(u8::try_from(b).ok()?);
            }
            Some(
                bytes
                    .chunks_exact(4)
                    .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
                    .collect(),
            )
        }
        _ => None,
    }
}

fn collect_symmetric_hex_keys(
    val: &serde_json::Value,
    type_hint: &str,
    label_hint: &str,
    key_context: bool,
    out: &mut Vec<(String, String)>,
) {
    match val {
        serde_json::Value::String(s) => {
            if key_context {
                if let Some((canonical, _)) = decode_exact_hex_key_str(s) {
                    out.push((label_hint.to_string(), canonical));
                }
            }
        }
        serde_json::Value::Array(arr) => {
            if key_context && matches!(arr.len(), 16 | 24 | 32) {
                let bytes: Option<Vec<u8>> = arr
                    .iter()
                    .map(|v| v.as_u64().and_then(|n| u8::try_from(n).ok()))
                    .collect();
                if let Some(b) = bytes.filter(|b| b.iter().any(|&byte| byte != 0)) {
                    out.push((label_hint.to_string(), format!("0x{}", hex::encode(b))));
                    return;
                }
            }
            for (idx, item) in arr.iter().enumerate() {
                if idx >= 128 {
                    break;
                }
                let child_label = format!("{label_hint}[{idx}]");
                collect_symmetric_hex_keys(item, type_hint, &child_label, key_context, out);
            }
        }
        serde_json::Value::Object(map) => {
            let nested_type = map
                .get("type_name")
                .or_else(|| map.get("type"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or(type_hint);
            if let Some(serde_json::Value::Array(scheds)) = map.get("aes_schedules") {
                for (si, entry) in scheds.iter().enumerate() {
                    if let Some(khex) = entry.get("key_hex").and_then(serde_json::Value::as_str) {
                        if let Some((canonical, _)) = decode_exact_hex_key_str(khex) {
                            out.push((format!("{label_hint}.aes_schedule[{si}]"), canonical));
                        }
                    }
                }
            }
            if let Some(serde_json::Value::Array(cands)) = map.get("chacha_candidates") {
                for (ci, entry) in cands.iter().enumerate() {
                    if let Some(khex) = entry.get("key_hex").and_then(serde_json::Value::as_str) {
                        if let Some((canonical, _)) = decode_exact_hex_key_str(khex) {
                            out.push((format!("{label_hint}.chacha[{ci}]"), canonical));
                        }
                    } else if let Some(serde_json::Value::Array(bytes)) = entry.get("key") {
                        if bytes.len() == 32 {
                            let raw: Option<Vec<u8>> = bytes
                                .iter()
                                .map(|v| v.as_u64().and_then(|n| u8::try_from(n).ok()))
                                .collect();
                            if let Some(b) = raw.filter(|b| b.iter().any(|&byte| byte != 0)) {
                                out.push((
                                    format!("{label_hint}.chacha[{ci}]"),
                                    format!("0x{}", hex::encode(b)),
                                ));
                            }
                        }
                    }
                }
            }
            for (k, v) in map {
                let child_label = if label_hint.is_empty() {
                    k.clone()
                } else {
                    format!("{label_hint}.{k}")
                };
                if is_aes_schedule_field_name(k, nested_type) {
                    if let Some(words) = try_extract_aes_schedule_words(v) {
                        let nk = match words.len() {
                            44 => 4,
                            52 => 6,
                            60 => 8,
                            _ => 0,
                        };
                        if nk > 0 {
                            let mk =
                                if k.eq_ignore_ascii_case("dec") || k.eq_ignore_ascii_case("dk") {
                                    rrudrok_core::tls_crypto::invert_aes_dec_schedule_to_master_key(
                                        &words, nk,
                                    )
                                } else {
                                    rrudrok_core::tls_crypto::invert_aes_round_words_to_master_key(
                                        &words, 0, nk,
                                    )
                                };
                            if let Some(bytes) = mk {
                                if bytes.iter().any(|&b| b != 0) {
                                    out.push((
                                        format!("{child_label}.inverted_master_key"),
                                        format!("0x{}", hex::encode(bytes)),
                                    ));
                                }
                            }
                        }
                    }
                }
                let next_ctx = !is_non_key_material_field_name(k)
                    && (key_context
                        || is_symmetric_key_field_name(k)
                        || is_symmetric_key_field_name(nested_type));
                collect_symmetric_hex_keys(v, nested_type, &child_label, next_ctx, out);
            }
        }
        _ => {}
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn populate_secret_lineage_with_inputs(
    db: &Connection,
    node_id: &str,
    kernel_processes: &[ProcessRecord],
    dcache_files: &[DcacheFileRecord],
    vfs_residuals: &[VfsResidualRecord],
    kernel_case: Option<&DumpCase>,
    runtime_results: &[TargetAnalysisResult],
    registry: &mut CredentialRegistry,
    scope: &CaptureScope,
    capture_time: Option<i64>,
) -> Result<()> {
    let node_name = node_id;
    // Load pods & processes on this node
    let mut pod_by_uid: HashMap<String, (Option<String>, Option<String>)> = HashMap::new();
    let mut uid_by_ns_name: HashMap<(String, String), String> = HashMap::new();
    {
        let mut s =
            db.prepare("SELECT pod_uid, pod_name, pod_namespace FROM pods WHERE node_id = ?1")?;
        let mut rows = s.query([node_id])?;
        while let Some(r) = rows.next()? {
            if let Some(uid) = normalize_pod_uid(Some(&r.get::<_, String>(0)?)) {
                let pname: Option<String> = r.get(1)?;
                let pns: Option<String> = r.get(2)?;
                if let (Some(ns), Some(n)) = (pns.as_ref(), pname.as_ref()) {
                    uid_by_ns_name.insert((ns.clone(), n.clone()), uid.clone());
                }
                pod_by_uid.insert(uid, (pname, pns));
            }
        }
    }

    #[derive(Clone)]
    struct ProcRow {
        host_pid: i64,
        comm: String,
        pod_uid: Option<String>,
        pod_name: Option<String>,
        pod_namespace: Option<String>,
        environ: Vec<String>,
    }
    let mut env_by_pid: HashMap<i64, Vec<String>> = HashMap::new();
    for kp in kernel_processes {
        env_by_pid.insert(kp.host_pid, kp.environ.clone());
    }

    let mut procs = Vec::new();
    let mut proc_by_target: HashMap<String, ProcRow> = HashMap::new();
    {
        let mut s = db.prepare(
            "SELECT host_pid, target_id, comm, pod_uid, pod_name, pod_namespace
             FROM processes WHERE node_id = ?1 ORDER BY host_pid",
        )?;
        let mut rows = s.query([node_id])?;
        while let Some(r) = rows.next()? {
            let pid: i64 = r.get(0)?;
            let tid: Option<String> = r.get(1)?;
            let pr = ProcRow {
                host_pid: pid,
                comm: r.get(2)?,
                pod_uid: normalize_pod_uid(r.get::<_, Option<String>>(3)?.as_deref()),
                pod_name: r.get(4)?,
                pod_namespace: r.get(5)?,
                environ: env_by_pid.get(&pid).cloned().unwrap_or_default(),
            };
            if let Some(t) = tid {
                proc_by_target.insert(t, pr.clone());
            }
            procs.push(pr);
        }
    }

    for pr in &procs {
        for kv in &pr.environ {
            let Some((key, raw)) = kv.split_once('=') else {
                continue;
            };
            registry.token(
                raw.trim(),
                ApiLocation {
                    scope: scope.clone(),
                    capture_time,
                    host_pid: pr.host_pid,
                    process_key: format!("{}", pr.host_pid),
                    pod_uid: pr.pod_uid.clone(),
                    pod_name: pr.pod_name.clone(),
                    namespace: pr.pod_namespace.clone(),
                    comm: pr.comm.clone(),
                    source: "process_environ".into(),
                    address_or_path: Some(key.into()),
                    ..Default::default()
                },
            );
        }
    }
    // Deduplicate secrets by normalized raw_value across all capture layers
    let mut by_key: BTreeMap<String, SecretCandidate> = BTreeMap::new();
    let mut upsert_secret = |mut cand: SecretCandidate| {
        cand.raw_value = normalize_secret_val(&cand.raw_value);
        if cand.raw_value.is_empty() {
            return;
        }
        cand.sha256_prefix = sha256_prefix_8(&cand.raw_value);
        let key = cand.raw_value.clone();
        match by_key.get_mut(&key) {
            Some(ex) => merge_secret_candidate(ex, cand),
            None => {
                by_key.insert(key, cand);
            }
        }
    };

    let register_jwt = |jwt: &CoreJwtHit,
                        origin_uid_hint: Option<String>,
                        origin_name_hint: Option<String>,
                        upsert: &mut dyn FnMut(SecretCandidate)| {
        let claim_uid = normalize_pod_uid(jwt.k8s_pod_uid.as_deref()).or_else(|| {
            match (jwt.k8s_namespace.as_ref(), jwt.k8s_pod_name.as_ref()) {
                (Some(ns), Some(n)) => uid_by_ns_name.get(&(ns.clone(), n.clone())).cloned(),
                _ => None,
            }
        });
        let kind = if jwt.k8s_namespace.is_some()
            || jwt.k8s_serviceaccount.is_some()
            || jwt.k8s_pod_name.is_some()
        {
            "k8s_sa_jwt"
        } else {
            "jwt"
        };
        let label = match (
            &jwt.k8s_namespace,
            &jwt.k8s_serviceaccount,
            &jwt.k8s_pod_name,
        ) {
            (Some(ns), Some(sa), Some(pn)) => format!("sa:{ns}/{sa} (pod:{pn})"),
            (Some(ns), Some(sa), None) => format!("sa:{ns}/{sa}"),
            _ => "jwt_token".to_string(),
        };
        let eff_uid = claim_uid.clone().or(origin_uid_hint);
        let eff_name = eff_uid
            .as_deref()
            .and_then(|u| pod_by_uid.get(u).and_then(|(n, _)| n.clone()))
            .or_else(|| jwt.k8s_pod_name.clone())
            .or(origin_name_hint);
        upsert(SecretCandidate {
            secret_kind: kind.to_string(),
            key_or_label: label,
            sha256_prefix: jwt.sha256_prefix.clone(),
            raw_value: jwt.raw_token.clone(),
            jwt_issuer: jwt.iss.clone(),
            jwt_namespace: jwt.k8s_namespace.clone(),
            jwt_service_account: jwt.k8s_serviceaccount.clone(),
            jwt_pod_name: jwt.k8s_pod_name.clone(),
            jwt_pod_uid: claim_uid.or_else(|| normalize_pod_uid(jwt.k8s_pod_uid.as_deref())),
            jwt_exp: jwt.exp,
            origin_pod_uid: eff_uid,
            origin_pod_name: eff_name,
            origin_source: Some(jwt.source_kind.clone()),
        });
    };

    // Recover dcache credential files (<= 256 KiB) to catch tokens / .env files
    let mut recovered_dcache_texts: Vec<(String, Option<String>, String)> = Vec::new();
    if let Some(case) = kernel_case {
        for dc in dcache_files {
            if !is_credential_file_path(&dc.path) || dc.size_bytes <= 0 || dc.size_bytes > 262_144 {
                continue;
            }
            let Ok(bytes) = recover_file_bytes(case, dc.size_bytes as u64, &dc.extents) else {
                continue;
            };
            let text = String::from_utf8_lossy(&bytes)
                .trim_matches('\0')
                .to_string();
            if text.is_empty() {
                continue;
            }
            let parsed = parse_pod_path(&dc.path);
            let puid = parsed.as_ref().and_then(|p| p.pod_uid.clone());
            let pname = puid
                .as_deref()
                .and_then(|u| pod_by_uid.get(u).and_then(|(n, _)| n.clone()))
                .or_else(|| parsed.and_then(|p| p.pod_name));
            for jwt in scan_jwts_in_text(&text, "dcache_projected_file", &dc.path) {
                register_jwt(&jwt, puid.clone(), pname.clone(), &mut upsert_secret);
            }
            for (k, v, _) in scan_secret_kvs_in_text(&text) {
                upsert_secret(SecretCandidate {
                    secret_kind: "env_secret".to_string(),
                    key_or_label: k,
                    sha256_prefix: sha256_prefix_8(&v),
                    raw_value: v,
                    jwt_issuer: None,
                    jwt_namespace: None,
                    jwt_service_account: None,
                    jwt_pod_name: None,
                    jwt_pod_uid: None,
                    jwt_exp: None,
                    origin_pod_uid: puid.clone(),
                    origin_pod_name: pname.clone(),
                    origin_source: Some("dcache_file".to_string()),
                });
            }
            recovered_dcache_texts.push((dc.path.clone(), puid, text));
        }
    }

    // 2. VFS residual credential files
    let mut vfs_texts: Vec<(String, Option<String>, String)> = Vec::new();
    for vf in vfs_residuals {
        let path = vf.path.as_str();
        if path.is_empty() {
            continue;
        }
        let Some(ref prev) = vf.preview_text else {
            continue;
        };
        if !is_credential_file_path(path) && !prev.contains("eyJ") {
            continue;
        }
        let parsed = parse_pod_path(path);
        let puid = parsed.as_ref().and_then(|p| p.pod_uid.clone());
        let pname = puid
            .as_deref()
            .and_then(|u| pod_by_uid.get(u).and_then(|(n, _)| n.clone()))
            .or_else(|| parsed.and_then(|p| p.pod_name));
        for jwt in scan_jwts_in_text(prev, "vfs_projected_file", path) {
            register_jwt(&jwt, puid.clone(), pname.clone(), &mut upsert_secret);
        }
        for (k, v, _) in scan_secret_kvs_in_text(prev) {
            upsert_secret(SecretCandidate {
                secret_kind: "runtime_credential".to_string(),
                key_or_label: k,
                sha256_prefix: sha256_prefix_8(&v),
                raw_value: v,
                jwt_issuer: None,
                jwt_namespace: None,
                jwt_service_account: None,
                jwt_pod_name: None,
                jwt_pod_uid: None,
                jwt_exp: None,
                origin_pod_uid: puid.clone(),
                origin_pod_name: pname.clone(),
                origin_source: Some("vfs_residual".to_string()),
            });
        }
        vfs_texts.push((path.to_string(), puid, prev.clone()));
    }

    // 3. Process environ from kernel task_struct
    for pr in &procs {
        for kv in &pr.environ {
            let Some((k, v)) = kv.split_once('=') else {
                continue;
            };
            let v_trim = normalize_secret_val(v);
            if v_trim.starts_with("eyJ") && v_trim.matches('.').count() == 2 {
                if let Some(jwt) = try_decode_jwt(&v_trim, "process_environ", None, k) {
                    register_jwt(
                        &jwt,
                        pr.pod_uid.clone(),
                        pr.pod_name.clone(),
                        &mut upsert_secret,
                    );
                }
            } else if is_secret_key_name(k)
                && v_trim.len() >= 6
                && !v_trim.contains('%')
                && v_trim.bytes().all(|b| (0x21..=0x7e).contains(&b))
            {
                upsert_secret(SecretCandidate {
                    secret_kind: "env_secret".to_string(),
                    key_or_label: k.to_string(),
                    sha256_prefix: sha256_prefix_8(&v_trim),
                    raw_value: v_trim,
                    jwt_issuer: None,
                    jwt_namespace: None,
                    jwt_service_account: None,
                    jwt_pod_name: None,
                    jwt_pod_uid: None,
                    jwt_exp: None,
                    origin_pod_uid: pr.pod_uid.clone(),
                    origin_pod_name: pr.pod_name.clone(),
                    origin_source: Some(format!("process_environ:pid={}", pr.host_pid)),
                });
            }
        }
    }

    // 4. PodDump Core generic scan (env, JWT, secret KVs) + decoded runtime objects
    for rt in runtime_results {
        let pmeta = proc_by_target.get(&rt.target_id);
        let puid = pmeta.and_then(|p| p.pod_uid.clone());
        let pname = pmeta.and_then(|p| p.pod_name.clone());
        if let Some(ref scan) = rt.core_scan {
            for jwt in &scan.jwts {
                register_jwt(jwt, puid.clone(), pname.clone(), &mut upsert_secret);
            }
            for ev in &scan.env_vars {
                let ev_val = normalize_secret_val(&ev.value);
                if ev_val.starts_with("eyJ") && ev_val.matches('.').count() == 2 {
                    if let Some(jwt) = try_decode_jwt(&ev_val, "core_environ", None, &ev.name) {
                        register_jwt(&jwt, puid.clone(), pname.clone(), &mut upsert_secret);
                    }
                } else if is_secret_key_name(&ev.name) && ev_val.len() >= 6 && !ev_val.contains('%')
                {
                    upsert_secret(SecretCandidate {
                        secret_kind: "env_secret".to_string(),
                        key_or_label: ev.name.clone(),
                        sha256_prefix: sha256_prefix_8(&ev_val),
                        raw_value: ev_val,
                        jwt_issuer: None,
                        jwt_namespace: None,
                        jwt_service_account: None,
                        jwt_pod_name: None,
                        jwt_pod_uid: None,
                        jwt_exp: None,
                        origin_pod_uid: puid.clone(),
                        origin_pod_name: pname.clone(),
                        origin_source: Some(format!("core_environ:{}", rt.target_id)),
                    });
                }
            }
            for kv in &scan.secret_kvs {
                upsert_secret(SecretCandidate {
                    secret_kind: "runtime_credential".to_string(),
                    key_or_label: kv.key.clone(),
                    sha256_prefix: kv.sha256_prefix.clone(),
                    raw_value: kv.value.clone(),
                    jwt_issuer: None,
                    jwt_namespace: None,
                    jwt_service_account: None,
                    jwt_pod_name: None,
                    jwt_pod_uid: None,
                    jwt_exp: None,
                    origin_pod_uid: puid.clone(),
                    origin_pod_name: pname.clone(),
                    origin_source: Some(kv.source_kind.clone()),
                });
            }
        }
        // Check structured runtime objects (e.g. C++ TokenHandler, Go values, Rust maps)
        let rec_by_id: HashMap<&str, &rrudrok_runtime::EvidenceRecordItem> = rt
            .records
            .iter()
            .map(|r| (r.record_id.as_str(), r))
            .collect();
        for obj in &rt.runtime_objects {
            if let Some(rec) = rec_by_id.get(obj.object_id.as_str()) {
                let s = rec.payload.to_string();
                if s.contains("eyJ") {
                    let tname = if obj.type_name.is_empty() {
                        "-"
                    } else {
                        obj.type_name.as_str()
                    };
                    for jwt in scan_jwts_in_text(&s, "runtime_object", tname) {
                        register_jwt(&jwt, puid.clone(), pname.clone(), &mut upsert_secret);
                    }
                }
            }
        }
        // Also scan Go objects, HTTP/2/gRPC streams, HPACK dynamic tables, K8s/cloud configs, and DB credentials
        for rec in &rt.records {
            if !matches!(
                rec.kind.as_str(),
                "go_object"
                    | "go_http_request"
                    | "go_http_client"
                    | "go_k8s_config"
                    | "go_cloud_credential"
                    | "go_db_client"
                    | "native_pg_conn"
                    | "go_http2_hpack_table"
                    | "go_http2_stream"
                    | "go_grpc_stream"
            ) {
                continue;
            }
            if rec.kind == "go_k8s_config" {
                if let Some(bt) = rec
                    .payload
                    .get("bearer_token")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                {
                    if let Some(jwt) =
                        try_decode_jwt(bt, "go_k8s_config", None, "rest.Config.BearerToken")
                    {
                        register_jwt(&jwt, puid.clone(), pname.clone(), &mut upsert_secret);
                    } else {
                        upsert_secret(SecretCandidate {
                            secret_kind: "k8s_bearer_token".to_string(),
                            key_or_label: "rest.Config.BearerToken".to_string(),
                            sha256_prefix: sha256_prefix_8(bt),
                            raw_value: bt.to_string(),
                            jwt_issuer: None,
                            jwt_namespace: None,
                            jwt_service_account: None,
                            jwt_pod_name: None,
                            jwt_pod_uid: None,
                            jwt_exp: None,
                            origin_pod_uid: puid.clone(),
                            origin_pod_name: pname.clone(),
                            origin_source: Some(format!("go_k8s_config:{}", rec.record_id)),
                        });
                    }
                }
                for (fld, lbl) in [
                    ("key_data", "rest.Config.KeyData"),
                    ("cert_data", "rest.Config.CertData"),
                ] {
                    if let Some(pem) = rec
                        .payload
                        .get(fld)
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                    {
                        upsert_secret(SecretCandidate {
                            secret_kind: "k8s_client_cert".to_string(),
                            key_or_label: lbl.to_string(),
                            sha256_prefix: sha256_prefix_8(pem),
                            raw_value: pem.to_string(),
                            jwt_issuer: None,
                            jwt_namespace: None,
                            jwt_service_account: None,
                            jwt_pod_name: None,
                            jwt_pod_uid: None,
                            jwt_exp: None,
                            origin_pod_uid: puid.clone(),
                            origin_pod_name: pname.clone(),
                            origin_source: Some(format!("go_k8s_config:{}", rec.record_id)),
                        });
                    }
                }
            } else if rec.kind == "go_cloud_credential" {
                for (fld, lbl) in [
                    ("access_token", "oauth2.AccessToken"),
                    ("refresh_token", "oauth2.RefreshToken"),
                    ("secret_access_key", "aws.SecretAccessKey"),
                    ("session_token", "aws.SessionToken"),
                ] {
                    if let Some(val) = rec
                        .payload
                        .get(fld)
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                    {
                        upsert_secret(SecretCandidate {
                            secret_kind: "cloud_credential".to_string(),
                            key_or_label: lbl.to_string(),
                            sha256_prefix: sha256_prefix_8(val),
                            raw_value: val.to_string(),
                            jwt_issuer: None,
                            jwt_namespace: None,
                            jwt_service_account: None,
                            jwt_pod_name: None,
                            jwt_pod_uid: None,
                            jwt_exp: None,
                            origin_pod_uid: puid.clone(),
                            origin_pod_name: pname.clone(),
                            origin_source: Some(format!("go_cloud_credential:{}", rec.record_id)),
                        });
                    }
                }
            } else if matches!(rec.kind.as_str(), "go_db_client" | "native_pg_conn") {
                if let Some(pw) = rec
                    .payload
                    .get("password")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                {
                    let drv = rec
                        .payload
                        .get("driver")
                        .and_then(|v| v.as_str())
                        .unwrap_or("db");
                    upsert_secret(SecretCandidate {
                        secret_kind: "db_credential".to_string(),
                        key_or_label: format!("{drv}.password"),
                        sha256_prefix: sha256_prefix_8(pw),
                        raw_value: pw.to_string(),
                        jwt_issuer: None,
                        jwt_namespace: None,
                        jwt_service_account: None,
                        jwt_pod_name: None,
                        jwt_pod_uid: None,
                        jwt_exp: None,
                        origin_pod_uid: puid.clone(),
                        origin_pod_name: pname.clone(),
                        origin_source: Some(format!("{}:{}", rec.kind, rec.record_id)),
                    });
                }
            }
            let s = rec.payload.to_string();
            if s.contains("eyJ") {
                for jwt in scan_jwts_in_text(&s, &rec.kind, &rec.record_id) {
                    register_jwt(&jwt, puid.clone(), pname.clone(), &mut upsert_secret);
                }
            }
            for (k, v, _) in scan_secret_kvs_in_text(&s) {
                upsert_secret(SecretCandidate {
                    secret_kind: "runtime_credential".to_string(),
                    key_or_label: k,
                    sha256_prefix: sha256_prefix_8(&v),
                    raw_value: v,
                    jwt_issuer: None,
                    jwt_namespace: None,
                    jwt_service_account: None,
                    jwt_pod_name: None,
                    jwt_pod_uid: None,
                    jwt_exp: None,
                    origin_pod_uid: puid.clone(),
                    origin_pod_name: pname.clone(),
                    origin_source: Some(format!("{}:{}", rec.kind, rec.record_id)),
                });
            }
        }
    }

    // Also scan session_buffers, tty_buffers, carved_artifacts, and kernel_socket_states for leaked secrets/JWTs
    struct BufferRow {
        pod_uid: Option<String>,
        pod_name: Option<String>,
        pod_ns: Option<String>,
        host_pid: Option<i64>,
        comm: Option<String>,
        location_kind: String,
        address_or_path: Option<String>,
        text: String,
    }
    let mut text_buffers: Vec<BufferRow> = Vec::new();
    {
        let mut s = db.prepare(
            "SELECT pod_uid, pod_name, pod_namespace, host_pid, comm, source_kind,
                    COALESCE(remote_endpoint, path_or_uri), preview_text
             FROM sessions WHERE node_id = ?1 AND preview_text IS NOT NULL",
        )?;
        let mut rows = s.query([node_id])?;
        while let Some(r) = rows.next()? {
            let txt: String = r.get(7)?;
            text_buffers.push(BufferRow {
                pod_uid: normalize_pod_uid(r.get::<_, Option<String>>(0)?.as_deref()),
                pod_name: r.get(1)?,
                pod_ns: r.get(2)?,
                host_pid: r.get(3)?,
                comm: r.get(4)?,
                location_kind: r.get(5)?,
                address_or_path: r.get(6)?,
                text: txt,
            });
        }
    }
    {
        let mut s = db.prepare(
            "SELECT p.pod_uid, d.parsed_json, d.preview_text
             FROM data_buffers d
             LEFT JOIN processes p ON p.node_id = d.node_id AND p.process_key = d.process_key
             WHERE d.node_id = ?1 AND d.buffer_kind = 'tty_buf' AND d.preview_text IS NOT NULL",
        )?;
        let mut rows = s.query([node_id])?;
        while let Some(r) = rows.next()? {
            let txt: String = r.get(2)?;
            if !txt.trim().is_empty() {
                let puid = normalize_pod_uid(r.get::<_, Option<String>>(0)?.as_deref());
                let (pname, pns) = puid
                    .as_deref()
                    .and_then(|u| pod_by_uid.get(u))
                    .cloned()
                    .unwrap_or((None, None));
                let tty_name = r
                    .get::<_, Option<String>>(1)?
                    .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
                    .and_then(|v| {
                        v.get("tty_name")
                            .and_then(|x| x.as_str())
                            .map(str::to_string)
                    });
                text_buffers.push(BufferRow {
                    pod_uid: puid,
                    pod_name: pname,
                    pod_ns: pns,
                    host_pid: None,
                    comm: None,
                    location_kind: "tty_buffer".to_string(),
                    address_or_path: tty_name,
                    text: txt,
                });
            }
        }
    }
    {
        let mut s = db.prepare(
            "SELECT c.pod_uid, p.pod_name, p.pod_namespace, p.host_pid, c.artifact_kind, c.preview_text
             FROM carved_artifacts c
             LEFT JOIN processes p ON p.node_id = c.node_id AND p.process_key = c.process_key
             WHERE c.node_id = ?1 AND c.preview_text IS NOT NULL",
        )?;
        let mut rows = s.query([node_id])?;
        while let Some(r) = rows.next()? {
            let txt: String = r.get(5)?;
            let puid = normalize_pod_uid(r.get::<_, Option<String>>(0)?.as_deref());
            let (pname, pns) = match (
                r.get::<_, Option<String>>(1)?,
                r.get::<_, Option<String>>(2)?,
            ) {
                (Some(n), ns) => (Some(n), ns),
                _ => puid
                    .as_deref()
                    .and_then(|u| pod_by_uid.get(u))
                    .cloned()
                    .unwrap_or((None, None)),
            };
            let kind: String = r.get(4)?;
            text_buffers.push(BufferRow {
                pod_uid: puid,
                pod_name: pname,
                pod_ns: pns,
                host_pid: r.get(3)?,
                comm: None,
                location_kind: format!("carved:{kind}"),
                address_or_path: Some(kind),
                text: txt,
            });
        }
    }
    for tb in &text_buffers {
        for jwt in scan_jwts_in_text(
            &tb.text,
            &tb.location_kind,
            tb.address_or_path.as_deref().unwrap_or("-"),
        ) {
            register_jwt(
                &jwt,
                tb.pod_uid.clone(),
                tb.pod_name.clone(),
                &mut upsert_secret,
            );
        }
        for (k, v, _) in scan_secret_kvs_in_text(&tb.text) {
            upsert_secret(SecretCandidate {
                secret_kind: "runtime_credential".to_string(),
                key_or_label: k,
                sha256_prefix: sha256_prefix_8(&v),
                raw_value: v,
                jwt_issuer: None,
                jwt_namespace: None,
                jwt_service_account: None,
                jwt_pod_name: None,
                jwt_pod_uid: None,
                jwt_exp: None,
                origin_pod_uid: tb.pod_uid.clone(),
                origin_pod_name: tb.pod_name.clone(),
                origin_source: Some(tb.location_kind.clone()),
            });
        }
    }

    // Extract symmetric cryptographic keys from runtime objects, global/stack roots, and TLS material
    for rt in runtime_results {
        let pmeta = proc_by_target.get(&rt.target_id);
        let puid = pmeta.and_then(|p| p.pod_uid.clone());
        let pname = pmeta.and_then(|p| p.pod_name.clone());
        let mut root_by_obj: HashMap<&str, String> = HashMap::new();
        for root in &rt.runtime_roots {
            if let Some(ref oid) = root.target_object_id {
                let rname = root
                    .root_name
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .unwrap_or(root.kind.as_str());
                root_by_obj
                    .entry(oid.as_str())
                    .or_insert_with(|| format!("{}:{rname}", root.kind));
            }
        }
        let rec_by_id: HashMap<&str, &rrudrok_runtime::EvidenceRecordItem> = rt
            .records
            .iter()
            .map(|r| (r.record_id.as_str(), r))
            .collect();
        let mut seen_sym: HashSet<(String, String)> = HashSet::new();
        for obj in &rt.runtime_objects {
            if let Some(rec) = rec_by_id.get(obj.object_id.as_str()) {
                let base_label = root_by_obj
                    .get(obj.object_id.as_str())
                    .map(|r| format!("{} ({r})", obj.type_name))
                    .unwrap_or_else(|| obj.type_name.clone());
                let mut found = Vec::new();
                collect_symmetric_hex_keys(
                    &rec.payload,
                    &obj.type_name,
                    &base_label,
                    is_symmetric_key_field_name(&obj.type_name),
                    &mut found,
                );
                let src = if root_by_obj.contains_key(obj.object_id.as_str()) {
                    "runtime_root_object"
                } else {
                    "runtime_object"
                };
                for (label, raw_hex) in found {
                    if !seen_sym.insert((label.clone(), raw_hex.clone())) {
                        continue;
                    }
                    upsert_secret(SecretCandidate {
                        secret_kind: "symmetric_key".to_string(),
                        key_or_label: label,
                        sha256_prefix: sha256_prefix_8(&raw_hex),
                        raw_value: raw_hex,
                        jwt_issuer: None,
                        jwt_namespace: None,
                        jwt_service_account: None,
                        jwt_pod_name: None,
                        jwt_pod_uid: None,
                        jwt_exp: None,
                        origin_pod_uid: puid.clone(),
                        origin_pod_name: pname.clone(),
                        origin_source: Some(src.to_string()),
                    });
                }
            }
        }
        for rec in &rt.records {
            if rec.kind != "runtime_tls_material"
                && rec.kind != "go_object"
                && rec.kind != "go_cipher_context"
                && !rec.kind.starts_with("rust_")
                && !rec.kind.starts_with("native_")
            {
                continue;
            }
            let mut found = Vec::new();
            collect_symmetric_hex_keys(&rec.payload, &rec.kind, &rec.kind, false, &mut found);
            for (label, raw_hex) in found {
                if !seen_sym.insert((label.clone(), raw_hex.clone())) {
                    continue;
                }
                upsert_secret(SecretCandidate {
                    secret_kind: "symmetric_key".to_string(),
                    key_or_label: label,
                    sha256_prefix: sha256_prefix_8(&raw_hex),
                    raw_value: raw_hex,
                    jwt_issuer: None,
                    jwt_namespace: None,
                    jwt_service_account: None,
                    jwt_pod_name: None,
                    jwt_pod_uid: None,
                    jwt_exp: None,
                    origin_pod_uid: puid.clone(),
                    origin_pod_name: pname.clone(),
                    origin_source: Some(rec.kind.clone()),
                });
            }
        }
    }

    // Persist secrets and secret_sightings directly into Schema v13
    let mut stmt_lin = db.prepare(
        "INSERT OR IGNORE INTO secrets(
            secret_id, secret_kind, key_or_label, sha256_prefix, raw_value,
            jwt_namespace, jwt_service_account, jwt_pod_name, jwt_pod_uid, jwt_issuer,
            jwt_exp, jwt_nbf, origin_node_id, origin_pod_uid, origin_pod_name,
            sighting_count, cross_pod_spread, cross_node_spread, holder_mismatch,
            findings_json, basis_json
         ) VALUES (
            ?1, ?2, ?3, ?4, ?5,
            ?6, ?7, ?8, ?9, ?10,
            ?11, NULL, ?12, ?13, ?14,
            ?15, ?16, 0, ?17,
            ?18, ?19
         )",
    )?;
    let mut stmt_sight = db.prepare(
        "INSERT INTO secret_sightings(
            secret_id, node_id, pod_uid, pod_name, pod_namespace, process_key, host_pid, comm,
            location_kind, address_or_path, is_origin_pod, claim_time_state, context_preview, findings_json
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, NULL, ?12, '[]')",
    )?;

    // Pre-serialize eligible runtime records once across all secret candidates so
    // sighting search scales linearly instead of re-serializing JSON per secret.
    struct IndexedRuntimeRec<'a> {
        pmeta: Option<&'a ProcRow>,
        rec: &'a rrudrok_runtime::EvidenceRecordItem,
        json_str: String,
    }
    let indexed_runtime_recs: Vec<IndexedRuntimeRec<'_>> = if by_key.is_empty() {
        Vec::new()
    } else {
        let mut v = Vec::new();
        for rt in runtime_results {
            let pmeta = proc_by_target.get(&rt.target_id);
            for rec in &rt.records {
                if !matches!(
                    rec.kind.as_str(),
                    "runtime_object"
                        | "go_object"
                        | "go_http_request"
                        | "go_http_client"
                        | "go_k8s_config"
                        | "go_cloud_credential"
                        | "go_db_client"
                        | "go_http2_hpack_table"
                        | "go_http2_stream"
                        | "go_grpc_stream"
                        | "go_ssh_session"
                        | "go_cipher_context"
                        | "native_pg_conn"
                        | "runtime_tls_material"
                ) && !rec.kind.starts_with("rust_")
                    && !rec.kind.starts_with("native_")
                    && !rec.kind.starts_with("cpp_")
                {
                    continue;
                }
                v.push(IndexedRuntimeRec {
                    pmeta,
                    rec,
                    json_str: rec.payload.to_string(),
                });
            }
        }
        v
    };

    for (_, mut cand) in by_key {
        let canonical_id = format!("api:token:{}", fingerprint(&cand.raw_value));
        let sa_candidate = registry.tokens.contains_key(&canonical_id)
            || cand.secret_kind == "k8s_sa_jwt"
            || rrudrok_core::api_usage::decode_token(&cand.raw_value)
                .is_some_and(|c| c.service_account.is_some() && c.namespace.is_some());
        let Some(needle) = extract_secret_needle(&cand.raw_value, &cand.secret_kind) else {
            continue;
        };
        let secret_id = format!(
            "sec:{}:{}",
            cand.secret_kind,
            &fingerprint(&cand.raw_value)[..16]
        );
        let mut sightings: Vec<SightingDraft> = Vec::new();
        type SightingKey = (Option<String>, Option<i64>, String, Option<String>);
        let mut seen_s: HashSet<SightingKey> = HashSet::new();

        let mut push_sighting = |draft: SightingDraft| {
            let k = (
                draft.pod_uid.clone(),
                draft.host_pid,
                draft.location_kind.clone(),
                draft.address_or_path.clone(),
            );
            if seen_s.insert(k) {
                sightings.push(draft);
            }
        };

        for pr in &procs {
            for kv in &pr.environ {
                if kv
                    .split_once('=')
                    .is_some_and(|(_, value)| contains_secret(value, &needle, &cand.secret_kind))
                {
                    let key_part = kv.split('=').next().unwrap_or("-");
                    push_sighting(SightingDraft {
                        node_name: node_name.to_string(),
                        pod_uid: pr.pod_uid.clone(),
                        pod_name: pr.pod_name.clone(),
                        pod_namespace: pr.pod_namespace.clone(),
                        host_pid: Some(pr.host_pid),
                        comm: Some(pr.comm.clone()),
                        location_kind: "process_environ".to_string(),
                        address_or_path: Some(key_part.to_string()),
                        context_preview: Some(clean_preview(kv, 160)),
                    });
                }
            }
        }
        for rt in runtime_results {
            let pmeta = proc_by_target.get(&rt.target_id);
            if let Some(ref scan) = rt.core_scan {
                for ev in &scan.env_vars {
                    if contains_secret(&ev.value, &needle, &cand.secret_kind) {
                        push_sighting(SightingDraft {
                            node_name: node_name.to_string(),
                            pod_uid: pmeta.and_then(|p| p.pod_uid.clone()),
                            pod_name: pmeta.and_then(|p| p.pod_name.clone()),
                            pod_namespace: pmeta.and_then(|p| p.pod_namespace.clone()),
                            host_pid: pmeta.map(|p| p.host_pid),
                            comm: pmeta.map(|p| p.comm.clone()),
                            location_kind: "core_environ".to_string(),
                            address_or_path: Some(ev.name.clone()),
                            context_preview: Some(clean_preview(
                                &format!("{}={}", ev.name, ev.value),
                                160,
                            )),
                        });
                    }
                }
                for jwt in &scan.jwts {
                    if contains_secret(&jwt.raw_token, &needle, &cand.secret_kind) {
                        push_sighting(SightingDraft {
                            node_name: node_name.to_string(),
                            pod_uid: pmeta.and_then(|p| p.pod_uid.clone()),
                            pod_name: pmeta.and_then(|p| p.pod_name.clone()),
                            pod_namespace: pmeta.and_then(|p| p.pod_namespace.clone()),
                            host_pid: pmeta.map(|p| p.host_pid),
                            comm: pmeta.map(|p| p.comm.clone()),
                            location_kind: "core_rw_jwt".to_string(),
                            address_or_path: jwt
                                .va
                                .map(|a| format!("{a:#x}"))
                                .or_else(|| Some(jwt.mapping_path.clone())),
                            context_preview: Some(format!(
                                "sa={}/{} pod={}",
                                jwt.k8s_namespace.as_deref().unwrap_or("-"),
                                jwt.k8s_serviceaccount.as_deref().unwrap_or("-"),
                                jwt.k8s_pod_name.as_deref().unwrap_or("-")
                            )),
                        });
                    }
                }
                for kv in &scan.secret_kvs {
                    if contains_secret(&kv.value, &needle, &cand.secret_kind) {
                        push_sighting(SightingDraft {
                            node_name: node_name.to_string(),
                            pod_uid: pmeta.and_then(|p| p.pod_uid.clone()),
                            pod_name: pmeta.and_then(|p| p.pod_name.clone()),
                            pod_namespace: pmeta.and_then(|p| p.pod_namespace.clone()),
                            host_pid: pmeta.map(|p| p.host_pid),
                            comm: pmeta.map(|p| p.comm.clone()),
                            location_kind: "core_rw_kv".to_string(),
                            address_or_path: kv
                                .va
                                .map(|a| format!("{a:#x}"))
                                .or_else(|| Some(kv.mapping_path.clone())),
                            context_preview: Some(clean_preview(&kv.raw_line, 160)),
                        });
                    }
                }
            }
        }
        let needle_lower = (cand.secret_kind == "symmetric_key").then(|| {
            let lower = needle.to_ascii_lowercase();
            let no_prefix = lower.strip_prefix("0x").unwrap_or(&lower).to_string();
            (lower, no_prefix)
        });
        for item in &indexed_runtime_recs {
            let rec = item.rec;
            let pmeta = item.pmeta;
            let s = item.json_str.as_str();
            let sym_match = needle_lower.as_ref().is_some_and(|(nl, nnp)| {
                let s_lower = s.to_ascii_lowercase();
                s_lower.contains(nl.as_str()) || s_lower.contains(nnp.as_str())
            });
            if !sym_match
                && !contains_secret(s, &needle, &cand.secret_kind)
                && !payload_contains_secret(&rec.payload, &needle, &cand.secret_kind)
            {
                continue;
            }
            let in_headers = rec.kind == "go_http_request"
                || rec
                    .payload
                    .get("headers")
                    .map(|h| {
                        payload_contains_secret(h, &needle, &cand.secret_kind)
                            || contains_secret(&h.to_string(), &needle, &cand.secret_kind)
                    })
                    .unwrap_or(false);
            let loc_kind = if in_headers {
                "go_http_header"
            } else if rec.kind == "runtime_tls_material" {
                "runtime_tls_material"
            } else if rec.kind == "runtime_object" {
                "runtime_object"
            } else {
                "go_runtime_object"
            };
            let addr = rec
                .payload
                .get("connection_address")
                .or_else(|| rec.payload.get("request_address"))
                .or_else(|| rec.payload.get("address"))
                .and_then(|v| v.as_str())
                .filter(|v| !v.is_empty())
                .map(str::to_string)
                .or_else(|| Some(rec.record_id.clone()));
            push_sighting(SightingDraft {
                node_name: node_name.to_string(),
                pod_uid: pmeta.and_then(|p| p.pod_uid.clone()),
                pod_name: pmeta.and_then(|p| p.pod_name.clone()),
                pod_namespace: pmeta.and_then(|p| p.pod_namespace.clone()),
                host_pid: pmeta.map(|p| p.host_pid),
                comm: pmeta.map(|p| p.comm.clone()),
                location_kind: loc_kind.to_string(),
                address_or_path: addr,
                context_preview: Some(clean_preview(s, 160)),
            });
        }
        for (path, puid, text) in &recovered_dcache_texts {
            if contains_secret(text, &needle, &cand.secret_kind) {
                let (pname, pns) = puid
                    .as_deref()
                    .and_then(|u| pod_by_uid.get(u))
                    .cloned()
                    .unwrap_or((None, None));
                push_sighting(SightingDraft {
                    node_name: node_name.to_string(),
                    pod_uid: puid.clone(),
                    pod_name: pname,
                    pod_namespace: pns,
                    host_pid: None,
                    comm: None,
                    location_kind: "dcache_file".to_string(),
                    address_or_path: Some(path.clone()),
                    context_preview: Some(clean_preview(text, 160)),
                });
            }
        }
        for (path, puid, prev) in &vfs_texts {
            if contains_secret(prev, &needle, &cand.secret_kind) {
                let (pname, pns) = puid
                    .as_deref()
                    .and_then(|u| pod_by_uid.get(u))
                    .cloned()
                    .unwrap_or((None, None));
                push_sighting(SightingDraft {
                    node_name: node_name.to_string(),
                    pod_uid: puid.clone(),
                    pod_name: pname,
                    pod_namespace: pns,
                    host_pid: None,
                    comm: None,
                    location_kind: "vfs_residual".to_string(),
                    address_or_path: Some(path.clone()),
                    context_preview: Some(clean_preview(prev, 160)),
                });
            }
        }
        for tb in &text_buffers {
            if contains_secret(&tb.text, &needle, &cand.secret_kind) {
                push_sighting(SightingDraft {
                    node_name: node_name.to_string(),
                    pod_uid: tb.pod_uid.clone(),
                    pod_name: tb.pod_name.clone(),
                    pod_namespace: tb.pod_ns.clone(),
                    host_pid: tb.host_pid,
                    comm: tb.comm.clone(),
                    location_kind: tb.location_kind.clone(),
                    address_or_path: tb.address_or_path.clone(),
                    context_preview: Some(clean_preview(&tb.text, 160)),
                });
            }
        }

        if sa_candidate {
            let id = format!("api:token:{}", fingerprint(&cand.raw_value));
            if registry.tokens.contains_key(&id) {
                for st in sightings {
                    let process_key = st
                        .host_pid
                        .and_then(|pid| {
                            db.query_row(
                                "SELECT process_key FROM processes WHERE node_id = ?1 AND host_pid = ?2 LIMIT 1",
                                params![node_id, pid],
                                |r| r.get::<_, String>(0),
                            )
                            .ok()
                        })
                        .unwrap_or_default();
                    registry.candidate(
                        &cand.raw_value,
                        ApiLocation {
                            scope: scope.clone(),
                            capture_time,
                            host_pid: st.host_pid.unwrap_or(0),
                            process_key,
                            pod_uid: st.pod_uid,
                            pod_name: st.pod_name,
                            namespace: st.pod_namespace,
                            comm: st.comm.unwrap_or_default(),
                            source: st.location_kind,
                            address_or_path: st.address_or_path,
                            ..Default::default()
                        },
                    );
                }
                continue;
            }
            // Unbounded bytes retain candidate claims, never a complete-token mismatch.
            cand.secret_kind = "k8s_sa_jwt_candidate".into();
        }
        if sightings.is_empty() {
            continue;
        }
        // Resolve origin_node when origin_pod_uid is on this node
        let origin_node = if cand
            .origin_pod_uid
            .as_deref()
            .map(|u| pod_by_uid.contains_key(u))
            .unwrap_or(false)
        {
            Some(node_name.to_string())
        } else {
            sightings.first().map(|s| s.node_name.clone())
        };
        if cand.origin_pod_uid.is_none() {
            cand.origin_pod_uid = sightings.iter().find_map(|s| s.pod_uid.clone());
            cand.origin_pod_name = sightings.iter().find_map(|s| s.pod_name.clone());
        }

        let distinct_pods: HashSet<&str> = sightings
            .iter()
            .filter_map(|s| s.pod_uid.as_deref())
            .collect();
        let outside_origin = cand
            .origin_pod_uid
            .as_deref()
            .map(|orig| {
                sightings
                    .iter()
                    .any(|s| s.pod_uid.as_deref().map(|u| u != orig).unwrap_or(false))
            })
            .unwrap_or(false);
        let (holder_mismatch, mismatched_holder_pods) =
            compute_jwt_holder_mismatch(&cand, &sightings);
        let cross_pod_spread =
            if !sa_candidate && (distinct_pods.len() > 1 || outside_origin || holder_mismatch) {
                1i64
            } else {
                0i64
            };

        let findings_json = if holder_mismatch {
            r#"["bound_pod_uid_mismatch"]"#
        } else {
            "[]"
        };
        stmt_lin.execute(params![
            secret_id,
            cand.secret_kind,
            cand.key_or_label,
            cand.sha256_prefix,
            cand.raw_value,
            cand.jwt_namespace,
            cand.jwt_service_account,
            cand.jwt_pod_name,
            cand.jwt_pod_uid,
            cand.jwt_issuer,
            cand.jwt_exp,
            origin_node,
            cand.origin_pod_uid,
            cand.origin_pod_name,
            sightings.len() as i64,
            cross_pod_spread,
            i64::from(holder_mismatch),
            findings_json,
            json!({
                "identity_state": if sa_candidate {"unbounded_candidate"} else {"credential"},
                "origin_source": cand.origin_source,
                "distinct_pods": distinct_pods.len(),
                "distinct_nodes": 1,
                "holder_mismatch": holder_mismatch,
                "mismatched_holder_pods": mismatched_holder_pods,
                "anomaly_code": if holder_mismatch {
                    Some("TOKEN_POD_UID_MISMATCH")
                } else {
                    None
                },
            })
            .to_string(),
        ])?;

        for st in sightings {
            let is_origin = match (&cand.origin_pod_uid, &st.pod_uid) {
                (Some(o), Some(s)) if o == s => 1i64,
                _ => 0i64,
            };
            let pkey: Option<String> = st.host_pid.and_then(|pid| {
                db.query_row(
                    "SELECT process_key FROM processes WHERE node_id = ?1 AND host_pid = ?2 LIMIT 1",
                    params![node_id, pid],
                    |r| r.get(0),
                )
                .ok()
            });
            stmt_sight.execute(params![
                secret_id,
                node_id,
                st.pod_uid,
                st.pod_name,
                st.pod_namespace,
                pkey,
                st.host_pid,
                st.comm,
                st.location_kind,
                st.address_or_path,
                is_origin,
                st.context_preview,
            ])?;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        collect_symmetric_hex_keys, populate_secret_lineage_with_inputs, scan_secret_kvs_in_text,
    };
    use crate::blob_store::SCHEMA_V13;
    use rrudrok_runtime::{EvidenceRecordItem, TargetAnalysisResult};
    use rusqlite::Connection;
    use serde_json::json;

    fn seed_node(db: &Connection) {
        db.execute_batch(SCHEMA_V13).unwrap();
        db.execute_batch(
            "INSERT INTO analysis_runs(run_id, schema_version, tool_version, mode, started_at, finished_at, overall_status, view_state)
             VALUES ('r1', 13, '0.1', 'single', 't0', 't1', 'complete', 'complete');
             INSERT INTO capture_nodes(node_id, run_id, node_name, boot_id, capture_id, kernel_release, capture_policy, policy_status, overall_status, isf_path)
             VALUES ('n1', 'r1', 'n1', 'b1', 'cap1', '6.8', 'full', 'RECOVERED_FULL', 'complete', 'isf.json');",
        )
        .unwrap();
    }

    fn b64url(data: &[u8]) -> String {
        const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        for chunk in data.chunks(3) {
            let b0 = chunk[0] as u32;
            let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
            let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
            let n = (b0 << 16) | (b1 << 8) | b2;
            out.push(TBL[((n >> 18) & 63) as usize] as char);
            out.push(TBL[((n >> 12) & 63) as usize] as char);
            if chunk.len() > 1 {
                out.push(TBL[((n >> 6) & 63) as usize] as char);
            }
            if chunk.len() > 2 {
                out.push(TBL[(n & 63) as usize] as char);
            }
        }
        out
    }

    fn make_sa_jwt(ns: &str, sa: &str, pod_name: &str, pod_uid: &str) -> String {
        let hdr = b64url(br#"{"alg":"RS256","kid":"k1"}"#);
        let payload = serde_json::to_vec(&json!({
            "iss": "https://kubernetes.default.svc.cluster.local",
            "sub": format!("system:serviceaccount:{ns}:{sa}"),
            "exp": 1900000000i64,
            "kubernetes.io": {
                "namespace": ns,
                "serviceaccount": { "name": sa, "uid": "sa-uid-1" },
                "pod": { "name": pod_name, "uid": pod_uid }
            }
        }))
        .unwrap();
        let sig = b64url(b"test-signature-bytes");
        format!("{hdr}.{}.{sig}", b64url(&payload))
    }

    #[test]
    fn symmetric_key_candidates_reject_zero_ticket_keys_and_iv_material() {
        let material = json!({
            "SessionTicketKey": vec![0u8; 32],
            "legacy_key": "00000000000000000000000000000000",
            "aes_schedules": [{
                "key_hex": "00112233445566778899aabbccddeeff",
                "iv_candidates_hex": ["11223344556677889900aabbccddeeff"]
            }],
            "chacha_candidates": [{"key": vec![0u8; 32]}],
            "real_key": "00112233445566778899aabbccddeeff"
        });
        let mut out = Vec::new();
        collect_symmetric_hex_keys(&material, "tls_material", "tls", false, &mut out);
        assert!(out
            .iter()
            .any(|(_, h)| h == "0x00112233445566778899aabbccddeeff"));
        assert!(!out
            .iter()
            .any(|(_, h)| h == "0x11223344556677889900aabbccddeeff"));
        assert!(!out
            .iter()
            .any(|(_, h)| h.trim_start_matches("0x").chars().all(|c| c == '0')));
    }

    #[test]
    fn bounded_legacy_sa_env_uses_one_canonical_identity() {
        let raw = format!(
            "{}.{}.c2lnbmF0dXJl",
            b64url(br#"{"alg":"RS256"}"#),
            b64url(br#"{"sub":"system:serviceaccount:prod:reader","kubernetes.io/serviceaccount/namespace":"prod","kubernetes.io/serviceaccount/service-account.name":"reader"}"#)
        );
        let db = Connection::open_in_memory().unwrap();
        seed_node(&db);
        db.execute(
            "INSERT INTO processes(node_id, process_key, lifecycle, host_pid, comm, match_status)
             VALUES ('n1', '10:1', 'live', 10, 'app', 'matched')",
            [],
        )
        .unwrap();
        let process = rrudrok_kernel::processes::ProcessRecord {
            host_pid: 10,
            environ: vec![format!("SA_TOKEN={raw}")],
            ..Default::default()
        };
        let mut registry = crate::credentials::CredentialRegistry::default();
        let scope = rrudrok_core::control_socket::CaptureScope {
            node_name: "n1".into(),
            ..Default::default()
        };
        populate_secret_lineage_with_inputs(
            &db,
            "n1",
            &[process],
            &[],
            &[],
            None,
            &[],
            &mut registry,
            &scope,
            None,
        )
        .unwrap();
        registry.refresh();
        crate::credentials::project_tokens_v13(&db, "n1", &registry).unwrap();
        crate::credentials::finalize_secrets_v13(&db).unwrap();
        let count: i64 = db
            .query_row(
                "SELECT count(*) FROM secrets WHERE raw_value=?1",
                [&raw],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(count, 1);
        let id: String = db
            .query_row(
                "SELECT secret_id FROM secrets WHERE raw_value=?1",
                [&raw],
                |r| r.get(0),
            )
            .unwrap();
        assert!(id.starts_with("api:token:"));
    }

    #[test]
    fn kv_scanner_rejects_json_fragment_keys_and_extracts_clean_secrets() {
        let sample = r#"{"request_id":"EXPLOIT-REQ-20261113-0099","operation":"exfiltrate-k8s-secret","payload":"target=k8s-auth;privilege=escalated;token=ATTACKER_INJECTED_TOKEN_9999"}"#;
        let hits = scan_secret_kvs_in_text(sample);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].0, "token");
        assert_eq!(hits[0].1, "ATTACKER_INJECTED_TOKEN_9999");

        let go_type_sig = r#"{"sharedSecret":"func(*ecdh.PrivateKey, *ecdh.PublicKey)"}"#;
        assert!(scan_secret_kvs_in_text(go_type_sig).is_empty());
    }

    #[test]
    fn detects_sa_jwt_holder_mismatch_in_go_http_client_and_leaves_self_token_clean() {
        let db = Connection::open_in_memory().unwrap();
        seed_node(&db);
        let victim_uid = "11111111-1111-1111-1111-111111111111";
        let holder_uid = "22222222-2222-2222-2222-222222222222";
        db.execute(
            "INSERT INTO pods(node_id, pod_uid, pod_name, pod_namespace, state, confidence)
             VALUES ('n1', ?1, 'victim-auth', 'default', 'active', 'HIGH'),
                    ('n1', ?2, 'report-api', 'default', 'active', 'HIGH')",
            [victim_uid, holder_uid],
        )
        .unwrap();
        db.execute(
            "INSERT INTO processes(node_id, process_key, lifecycle, target_id, host_pid, comm, pod_uid, pod_name, pod_namespace, match_status)
             VALUES ('n1', '200:5000', 'live', '200:5000', 200, 'report-api', ?1, 'report-api', 'default', 'matched')",
            [holder_uid],
        )
        .unwrap();

        let stolen_jwt = make_sa_jwt("default", "victim-sa", "victim-auth", victim_uid);
        let self_jwt = make_sa_jwt("default", "report-sa", "report-api", holder_uid);

        let rt = TargetAnalysisResult {
            target_id: "200:5000".into(),
            engine: "runtime".into(),
            runtime: "go".into(),
            version: Some("go1.26.8".into()),
            status: "complete".into(),
            records: vec![
                EvidenceRecordItem {
                    record_id: "rec:http:1".into(),
                    target_id: "200:5000".into(),
                    input_id: "core:200".into(),
                    kind: "go_http_client".into(),
                    detail_file: None,
                    json_pointer: None,
                    payload: json!({
                        "record_kind": "http_client_request",
                        "connection_address": "0xc000100000",
                        "method": "POST",
                        "url": "https://1.1.1.1/collect",
                        "headers": {
                            "Authorization": format!("Bearer {stolen_jwt}")
                        }
                    }),
                },
                EvidenceRecordItem {
                    record_id: "rec:obj:2".into(),
                    target_id: "200:5000".into(),
                    input_id: "core:200".into(),
                    kind: "go_object".into(),
                    detail_file: None,
                    json_pointer: None,
                    payload: json!({
                        "address": "0xc000200000",
                        "type_name": "main.SelfTokenHolder",
                        "value": self_jwt.clone()
                    }),
                },
            ],
            ..Default::default()
        };

        let mut registry = crate::credentials::CredentialRegistry::default();
        let scope = rrudrok_core::control_socket::CaptureScope {
            node_name: "n1".into(),
            ..Default::default()
        };
        for raw in [&stolen_jwt, &self_jwt] {
            registry.token(
                raw,
                crate::credentials::ApiLocation {
                    scope: scope.clone(),
                    host_pid: 200,
                    process_key: "200:5000".into(),
                    pod_uid: Some(holder_uid.into()),
                    pod_name: Some("report-api".into()),
                    namespace: Some("default".into()),
                    source: "go_typed_string".into(),
                    ..Default::default()
                },
            );
        }
        populate_secret_lineage_with_inputs(
            &db,
            "n1",
            &[],
            &[],
            &[],
            None,
            &[rt],
            &mut registry,
            &scope,
            None,
        )
        .unwrap();
        registry.refresh();
        crate::credentials::project_tokens_v13(&db, "n1", &registry).unwrap();
        crate::credentials::finalize_secrets_v13(&db).unwrap();

        let rows: Vec<(Option<String>, i64, String)> = db
            .prepare(
                "SELECT s.jwt_pod_name, s.holder_mismatch,
                        (SELECT group_concat(location_kind, ',') FROM secret_sightings ss WHERE ss.secret_id = s.secret_id)
                 FROM secrets s WHERE s.secret_kind='k8s_sa_jwt' ORDER BY s.jwt_pod_name",
            )
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .collect::<std::result::Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(rows.len(), 2);

        let self_row = rows
            .iter()
            .find(|r| r.0.as_deref() == Some("report-api"))
            .unwrap();
        assert_eq!(self_row.1, 0);
        assert!(self_row.2.contains("go_runtime_object"));

        let stolen_row = rows
            .iter()
            .find(|r| r.0.as_deref() == Some("victim-auth"))
            .unwrap();
        assert_eq!(stolen_row.1, 1);
        assert!(stolen_row.2.contains("go_http_header"));
    }
}
