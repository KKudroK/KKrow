//! Direct Schema v13 runtime resource bindings, plaintext/decrypted wire & buffer session recovery,
//! and intra-node + cluster-wide verified symmetric AEAD decryption.

use anyhow::Result;
use kkrow_core::elf_core::{ElfCore, PodTarget};
use kkrow_core::tls_crypto::{
    carve_tls_ciphertext_records, chacha20_poly1305_open, decode_base64_flex,
    decrypt_tls_records_any_seq, decrypt_tls_stream, invert_aes_dec_schedule_to_master_key,
    invert_aes_round_words_to_master_key, tls_version_label,
    try_decrypt_aead_blob_with_prepared_key, try_decrypt_aes_gcm_with_carved_key,
    try_decrypt_chacha_with_candidate, try_decrypt_openssl_salted_blob, try_decrypt_symmetric_blob,
    AesGcmPreparedKey, CarvedChaChaCandidate, DecryptedTlsRecord, SymmetricCipherKind,
    TlsHalfConnState, VerifiedSymmetricPlaintext,
};
use kkrow_kernel::cri_wire::decode_http2_plain_streams;
use kkrow_kernel::network::{KernelSocketRecord, NetworkScanResult};
use kkrow_kernel::slab::ResidualTlsSkbRecord;
use kkrow_kernel::KernelAnalysisReport;
use kkrow_runtime::core_scan::extract_correlation_ids;
use kkrow_runtime::tls_carve::RuntimeTlsMaterial;
use kkrow_runtime::TargetAnalysisResult;
use rayon::prelude::*;
use rusqlite::{params, Connection};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use crate::blob_store::{
    addr_to_blob, blob_to_hex, hex_str_to_blob, parse_hex_addr, read_blob_bytes, BlobWriter,
};
use crate::net::{
    is_loopback_or_unspecified, is_pseudo_fs_path, normalize_ip, normalize_pod_uid,
    normalize_tcp_state,
};

#[derive(Clone, Debug)]
struct ProcInfo {
    process_key: String,
    target_id: Option<String>,
    host_pid: i64,
    comm: String,
    pod_uid: Option<String>,
    pod_name: Option<String>,
    pod_namespace: Option<String>,
}

#[derive(Clone, Debug)]
struct FdInfo {
    fd: i64,
    kind: String,
    path: String,
    sk_addr: Option<u64>,
    pipe_addr: Option<u64>,
}

#[derive(Clone, Debug)]
struct SockInfo {
    sock_addr: u64,
    sock_hex: String,
    protocol: String,
    state: String,
    src_ip: Option<String>,
    src_port: Option<i64>,
    dst_ip: Option<String>,
    dst_port: Option<i64>,
    unix_path: Option<String>,
    #[allow(dead_code)]
    peer_sk_addr: Option<u64>,
    owner_pids: Vec<i64>,
    netns_inum: Option<i64>,
}

#[derive(Clone, Debug)]
struct PodInfo {
    pod_uid: String,
    pod_name: Option<String>,
    pod_namespace: Option<String>,
    pod_ip: Option<String>,
    netns_inum: Option<i64>,
}

fn split_host_port(host_hdr: &str) -> (Option<String>, Option<i64>) {
    let s = host_hdr.trim();
    if s.is_empty() {
        return (None, None);
    }
    if let Some(rest) = s.strip_prefix('[') {
        if let Some((ip, tail)) = rest.split_once(']') {
            let port = tail.strip_prefix(':').and_then(|p| p.parse::<i64>().ok());
            return (normalize_ip(Some(ip)), port);
        }
    }
    if let Some((h, p)) = s.rsplit_once(':') {
        if !h.contains(':') {
            if let Ok(port) = p.parse::<i64>() {
                return (normalize_ip(Some(h)), Some(port));
            }
        }
    }
    (normalize_ip(Some(s)), None)
}

fn format_ep(ip: Option<&str>, port: Option<i64>) -> Option<String> {
    let ip = ip?;
    match port {
        Some(p) if p > 0 => {
            if ip.contains(':') && !ip.starts_with('[') {
                Some(format!("[{ip}]:{p}"))
            } else {
                Some(format!("{ip}:{p}"))
            }
        }
        _ => Some(ip.to_string()),
    }
}

fn endpoint_matches(endpoint: Option<&str>, ip: Option<&str>, port: Option<i64>) -> bool {
    let Some(endpoint) = endpoint else {
        return false;
    };
    let (observed_ip, observed_port) = split_host_port(endpoint);
    observed_ip.is_some()
        && observed_port.is_some()
        && observed_ip == normalize_ip(ip)
        && observed_port == port
}

fn clean_preview(s: &str, max_len: usize) -> String {
    let mut out = String::with_capacity(s.len().min(max_len));
    for ch in s.chars() {
        if out.chars().count() >= max_len {
            break;
        }
        if ch == '\r' || ch == '\n' || ch == '\t' {
            out.push(' ');
        } else if ch.is_control() {
            out.push('.');
        } else {
            out.push(ch);
        }
    }
    out
}

fn is_interesting_workload_artifact_path(path: &str) -> bool {
    if is_pseudo_fs_path(path) {
        return false;
    }
    let lower = path.to_ascii_lowercase();
    let is_enc_artifact = [".enc", ".locked", ".crypt", ".encrypted", ".ransom"]
        .iter()
        .any(|ext| lower.ends_with(ext));
    if lower.starts_with("/var/log/") && is_enc_artifact {
        return true;
    }
    !(lower.starts_with("/usr/")
        || lower.starts_with("/lib/")
        || lower.starts_with("/lib64/")
        || lower.starts_with("/bin/")
        || lower.starts_with("/sbin/")
        || lower.starts_with("/etc/")
        || lower.starts_with("/run/")
        || lower.starts_with("/var/lib/kubelet/")
        || lower.starts_with("/var/lib/containerd/")
        || lower.starts_with("/var/log/")
        || lower.contains("/..20")
        || lower.contains(".so"))
}

fn parse_status_code(s: Option<&str>) -> Option<i64> {
    let code = s?.trim().parse::<i64>().ok()?;
    (100..=599).contains(&code).then_some(code)
}

#[allow(clippy::type_complexity)]
fn classify_text_session(
    text: &str,
) -> (
    &'static str,
    &'static str,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<i64>,
) {
    let trimmed = text.trim_start();
    let first_line = trimmed.lines().next().unwrap_or("").trim_end_matches('\r');
    for verb in [
        "GET ", "POST ", "PUT ", "DELETE ", "PATCH ", "HEAD ", "OPTIONS ",
    ] {
        if first_line.starts_with(verb) && first_line.contains(" HTTP/1.") {
            let mut toks = first_line.split_whitespace();
            let method = toks.next().map(str::to_string);
            let uri = toks.next().map(str::to_string);
            let host = trimmed.lines().find_map(|l| {
                let (k, v) = l.trim_end_matches('\r').split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("host")
                    .then(|| v.trim().to_string())
            });
            return ("http", "request", method, uri, host, None);
        }
    }
    if first_line.starts_with("HTTP/1.") {
        let code_str = first_line.split_whitespace().nth(1);
        let code = parse_status_code(code_str);
        return ("http", "response", None, None, None, code);
    }
    if trimmed.starts_with('{') {
        return ("json_wire", "unknown", None, None, None, None);
    }
    ("wire_payload", "unknown", None, None, None, None)
}

fn format_decrypted_tls_payload(
    plaintext: &[u8],
    alpn: Option<&str>,
) -> (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<i64>,
    String,
) {
    let lossy = String::from_utf8_lossy(plaintext);
    let (_proto, _dir, method, uri, host, status_code) = classify_text_session(&lossy);
    if method.is_some() || status_code.is_some() {
        return (method, uri, host, status_code, clean_preview(&lossy, 800));
    }

    if alpn == Some("h2") || plaintext.starts_with(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n") {
        let streams = decode_http2_plain_streams(plaintext);
        if !streams.is_empty() {
            let first = &streams[0];
            let m = first.method.clone();
            let sc = parse_status_code(first.status.as_deref());
            let p = first.path.clone();
            let h = first.authority.clone();
            let mut parts = Vec::new();
            for st in streams.iter().take(4) {
                let head = st
                    .method
                    .as_deref()
                    .or(st.status.as_deref())
                    .unwrap_or("H2");
                let path = st.path.as_deref().unwrap_or("-");
                let body = if st.data.is_empty() {
                    String::new()
                } else {
                    format!(" body={}", String::from_utf8_lossy(&st.data))
                };
                parts.push(format!("stream={} {} {}{}", st.stream_id, head, path, body));
            }
            return (m, p, h, sc, clean_preview(&parts.join(" | "), 800));
        }
    }

    let printable = plaintext
        .iter()
        .filter(|&&b| (0x20..=0x7e).contains(&b) || matches!(b, b'\r' | b'\n' | b'\t'))
        .count();
    if !plaintext.is_empty() && printable * 4 >= plaintext.len() * 3 {
        return (None, None, None, None, clean_preview(&lossy, 800));
    }
    (
        None,
        None,
        None,
        None,
        format!(
            "binary({}B): {}",
            plaintext.len(),
            hex::encode(&plaintext[..plaintext.len().min(96)])
        ),
    )
}

fn format_go_net_addr_value(v: &Value) -> Option<String> {
    if let Some(s) = v.as_str() {
        return (!s.trim().is_empty()).then(|| s.to_string());
    }
    let obj = v.as_object()?;
    if let Some(inner) = obj.get("value").or_else(|| obj.get("fields")) {
        if let Some(formatted) = format_go_net_addr_value(inner) {
            return Some(formatted);
        }
    }
    if let Some(name) = obj.get("Name").and_then(Value::as_str) {
        if !name.is_empty() {
            return Some(name.to_string());
        }
    }
    let ip_val = obj.get("IP")?;
    let port = obj.get("Port").and_then(Value::as_i64);
    let ip_bytes: Option<Vec<u8>> = if let Some(hex_s) = ip_val.as_str() {
        hex_s.strip_prefix("0x").and_then(|h| hex::decode(h).ok())
    } else if let Some(arr) = ip_val.as_array() {
        arr.iter()
            .map(|x| x.as_u64().and_then(|n| u8::try_from(n).ok()))
            .collect()
    } else {
        None
    };
    let bytes = ip_bytes?;
    let ip_str = if bytes.len() == 4 {
        std::net::Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]).to_string()
    } else if bytes.len() == 16 {
        let raw: [u8; 16] = bytes.try_into().ok()?;
        let v6 = std::net::Ipv6Addr::from(raw);
        if let Some(v4) = v6.to_ipv4_mapped() {
            v4.to_string()
        } else {
            format!("[{v6}]")
        }
    } else {
        return None;
    };
    Some(match port {
        Some(p) if p > 0 => format!("{ip_str}:{p}"),
        _ => ip_str,
    })
}

/// Recursively extract `(fd, path, laddr, raddr)` from a Go/Rust/Native runtime object,
/// unwrapping `KIND_INTERFACE` (`{"dynamic_type","value"}`), `fields`, `conn`, `file`, `fd`, and `pfd`.
pub(crate) fn extract_runtime_handle_fields(
    root: &Value,
) -> (Option<i64>, Option<String>, Option<String>, Option<String>) {
    fn walk(
        v: &Value,
        depth: usize,
        fd_num: &mut Option<i64>,
        fpath: &mut Option<String>,
        laddr: &mut Option<String>,
        raddr: &mut Option<String>,
    ) {
        if depth > 10 {
            return;
        }
        let Some(obj) = v.as_object() else {
            return;
        };
        if fd_num.is_none() {
            for k in ["Sysfd", "fd", "raw_fd", "fileno"] {
                if let Some(n) = obj.get(k).and_then(Value::as_i64) {
                    if (0..65536).contains(&n) {
                        *fd_num = Some(n);
                        break;
                    }
                }
            }
        }
        if fpath.is_none() {
            for k in ["name", "Name", "path"] {
                if let Some(s) = obj.get(k).and_then(Value::as_str) {
                    if !s.is_empty() {
                        *fpath = Some(s.to_string());
                        break;
                    }
                }
            }
        }
        if laddr.is_none() {
            if let Some(lv) = obj.get("laddr") {
                *laddr = format_go_net_addr_value(lv);
            }
        }
        if raddr.is_none() {
            if let Some(rv) = obj.get("raddr") {
                *raddr = format_go_net_addr_value(rv);
            }
        }
        for key in [
            "fields", "value", "file", "File", "conn", "Conn", "fd", "pfd", "netFD",
        ] {
            if let Some(child) = obj.get(key) {
                if child.is_object() {
                    walk(child, depth + 1, fd_num, fpath, laddr, raddr);
                }
            }
        }
    }
    let mut fd_num = None;
    let mut fpath = None;
    let mut laddr = None;
    let mut raddr = None;
    walk(root, 0, &mut fd_num, &mut fpath, &mut laddr, &mut raddr);
    (fd_num, fpath, laddr, raddr)
}

struct DecryptedEmitSpec<'a> {
    direction: &'a str,
    source_kind: &'a str,
    temporal_state: &'a str,
    plaintext: Vec<u8>,
    tag_verified: bool,
    aead_algorithm: Option<String>,
    tls_version_label: Option<String>,
    seqs: Vec<u64>,
    skipped_non_app: usize,
    skb_addrs: Vec<String>,
    queue_sock: Option<String>,
}

fn aggregate_decrypted_app_records(
    records: Vec<DecryptedTlsRecord>,
    direction: &'static str,
    source_kind: &'static str,
    temporal_state: &'static str,
    skb_addrs: Vec<String>,
    queue_sock: Option<String>,
    emits: &mut Vec<DecryptedEmitSpec<'_>>,
) {
    let mut app_bytes = Vec::new();
    let mut seqs = Vec::new();
    let mut skipped = 0usize;
    let mut alg = None;
    let mut ver_lbl = None;
    for r in records {
        if r.inner_type == 23 {
            if alg.is_none() {
                alg = Some(r.aead_algorithm.clone());
            }
            if ver_lbl.is_none() {
                ver_lbl = Some(tls_version_label(r.tls_version).to_string());
            }
            seqs.push(r.matched_seq);
            app_bytes.extend_from_slice(&r.plaintext);
        } else {
            skipped += 1;
        }
    }
    if !app_bytes.is_empty() {
        emits.push(DecryptedEmitSpec {
            direction,
            source_kind,
            temporal_state,
            plaintext: app_bytes,
            tag_verified: true,
            aead_algorithm: alg,
            tls_version_label: ver_lbl,
            seqs,
            skipped_non_app: skipped,
            skb_addrs,
            queue_sock,
        });
    }
}

fn decrypt_with_any_seq_fallback(
    state: &TlsHalfConnState,
    bytes: &[u8],
    seq_lo: u64,
    seq_hi: u64,
) -> Vec<DecryptedTlsRecord> {
    let mut recs = decrypt_tls_stream(state, bytes, seq_lo, seq_hi);
    if recs.is_empty() || seq_lo < state.seq {
        let extra = decrypt_tls_records_any_seq(state, bytes, seq_lo, seq_hi);
        for er in extra {
            let overlaps = recs.iter().any(|r| {
                er.record_offset < r.record_offset + r.record_wire_len
                    && r.record_offset < er.record_offset + er.record_wire_len
            });
            if !overlaps {
                recs.push(er);
            }
        }
        recs.sort_by_key(|r| r.record_offset);
    }
    recs
}

fn decrypt_stream_with_material(
    aes_keys: &[(Vec<u8>, Vec<Vec<u8>>)],
    chacha_cands: &[CarvedChaChaCandidate],
    stream_bytes: &[u8],
) -> Vec<DecryptedTlsRecord> {
    let mut out = Vec::new();
    if aes_keys.is_empty() && chacha_cands.is_empty() {
        return out;
    }
    let slice = &stream_bytes[..stream_bytes.len().min(256 * 1024)];
    let framed = carve_tls_ciphertext_records(slice, 64);
    let mut covered_until = 0usize;
    for (off, wire_len) in framed {
        if off < covered_until {
            continue;
        }
        let rec = &slice[off..off + wire_len];
        let mut matched = None;
        for (key, nbs) in aes_keys {
            if let Some(mut dec) = try_decrypt_aes_gcm_with_carved_key(key, nbs, rec, 512) {
                dec.record_offset = off;
                matched = Some(dec);
                break;
            }
        }
        if matched.is_none() {
            for cand in chacha_cands {
                if let Some(mut dec) = try_decrypt_chacha_with_candidate(cand, rec, 64) {
                    dec.record_offset = off;
                    matched = Some(dec);
                    break;
                }
            }
        }
        if let Some(dec) = matched {
            covered_until = off + wire_len;
            out.push(dec);
        }
    }
    out
}

fn gather_peer_socks_for<'a>(
    sk: &SockInfo,
    socks: &'a [SockInfo],
    peer_sk_by_addr: &HashMap<u64, Vec<u64>>,
) -> Vec<&'a SockInfo> {
    socks
        .iter()
        .filter(|r| {
            r.sock_addr != sk.sock_addr
                && ((r.protocol.eq_ignore_ascii_case("tcp")
                    && r.src_ip == sk.dst_ip
                    && r.src_port == sk.dst_port
                    && r.dst_ip == sk.src_ip
                    && r.dst_port == sk.src_port)
                    || peer_sk_by_addr
                        .get(&sk.sock_addr)
                        .is_some_and(|pv| pv.contains(&r.sock_addr)))
        })
        .collect()
}

fn match_residual_skbs_for_sock<'a>(
    net: &'a NetworkScanResult,
    sk: &SockInfo,
) -> Vec<(&'a ResidualTlsSkbRecord, bool)> {
    let mut matched = Vec::new();
    for r in &net.residual_tls_skbs {
        let r_sip = normalize_ip(r.src_ip.as_deref());
        let r_dip = normalize_ip(r.dst_ip.as_deref());
        let is_out = r_sip == sk.src_ip
            && r.src_port == sk.src_port
            && r_dip == sk.dst_ip
            && r.dst_port == sk.dst_port;
        let is_in = r_sip == sk.dst_ip
            && r.src_port == sk.dst_port
            && r_dip == sk.src_ip
            && r.dst_port == sk.src_port;
        if is_out {
            matched.push((r, true));
        } else if is_in {
            matched.push((r, false));
        }
    }
    matched
}

fn find_peer_pod_for_sock<'a>(
    sk: Option<&SockInfo>,
    remote_ep: Option<&str>,
    socks: &[SockInfo],
    proc_by_pid: &HashMap<i64, ProcInfo>,
    pod_by_uid: &'a HashMap<String, PodInfo>,
    ip_to_pod: &'a HashMap<String, PodInfo>,
) -> Option<&'a PodInfo> {
    sk.and_then(|s| {
        socks
            .iter()
            .filter(|r| {
                r.protocol.eq_ignore_ascii_case("tcp")
                    && r.src_ip == s.dst_ip
                    && r.src_port == s.dst_port
                    && r.dst_ip == s.src_ip
                    && r.dst_port == s.src_port
            })
            .flat_map(|r| r.owner_pids.iter())
            .find_map(|pid| proc_by_pid.get(pid).and_then(|p| p.pod_uid.as_ref()))
            .and_then(|uid| pod_by_uid.get(uid))
    })
    .or_else(|| {
        remote_ep
            .and_then(|ep| split_host_port(ep).0)
            .and_then(|ip| ip_to_pod.get(&ip))
    })
}

#[allow(clippy::type_complexity)]
fn load_node_context(
    db: &Connection,
    node_id: &str,
) -> Result<(
    HashMap<String, PodInfo>,
    HashMap<String, PodInfo>,
    HashMap<i64, PodInfo>,
    HashMap<i64, ProcInfo>,
    HashMap<String, ProcInfo>,
    HashMap<String, ProcInfo>,
    HashSet<String>,
    HashMap<String, Vec<FdInfo>>,
    HashMap<(String, u64), i64>,
    HashMap<(String, i64), FdInfo>,
    Vec<SockInfo>,
    HashMap<i64, Vec<usize>>,
    HashMap<u64, usize>,
)> {
    let mut pod_by_uid: HashMap<String, PodInfo> = HashMap::new();
    let mut ip_to_pod: HashMap<String, PodInfo> = HashMap::new();
    let mut netns_to_pod: HashMap<i64, PodInfo> = HashMap::new();
    let mut ip_counts: HashMap<String, usize> = HashMap::new();
    let mut netns_counts: HashMap<i64, usize> = HashMap::new();
    {
        let mut s = db.prepare(
            "SELECT pod_uid, pod_name, pod_namespace, pod_ip, netns_inum
             FROM pods WHERE node_id = ?1",
        )?;
        let mut rows = s.query([node_id])?;
        while let Some(r) = rows.next()? {
            let Some(uid) = normalize_pod_uid(Some(&r.get::<_, String>(0)?)) else {
                continue;
            };
            let info = PodInfo {
                pod_uid: uid.clone(),
                pod_name: r.get(1)?,
                pod_namespace: r.get(2)?,
                pod_ip: normalize_ip(r.get::<_, Option<String>>(3)?.as_deref()),
                netns_inum: r.get(4)?,
            };
            if let Some(ref ip) = info.pod_ip {
                if !is_loopback_or_unspecified(Some(ip)) {
                    *ip_counts.entry(ip.clone()).or_default() += 1;
                }
            }
            if let Some(ni) = info.netns_inum {
                *netns_counts.entry(ni).or_default() += 1;
            }
            pod_by_uid.insert(uid, info);
        }
        for info in pod_by_uid.values() {
            if let Some(ref ip) = info.pod_ip {
                if !is_loopback_or_unspecified(Some(ip)) && ip_counts.get(ip) == Some(&1) {
                    ip_to_pod.insert(ip.clone(), info.clone());
                }
            }
            if let Some(ni) = info.netns_inum {
                if netns_counts.get(&ni) == Some(&1) {
                    netns_to_pod.insert(ni, info.clone());
                }
            }
        }
    }

    let mut proc_by_pid: HashMap<i64, ProcInfo> = HashMap::new();
    let mut proc_by_pkey: HashMap<String, ProcInfo> = HashMap::new();
    let mut proc_by_target: HashMap<String, ProcInfo> = HashMap::new();
    let mut verified_target_ids: HashSet<String> = HashSet::new();
    {
        let mut s = db.prepare(
            "SELECT process_key, target_id, host_pid, comm, pod_uid, pod_name, pod_namespace, starttime_ticks
             FROM processes WHERE node_id = ?1",
        )?;
        let mut rows = s.query([node_id])?;
        while let Some(r) = rows.next()? {
            let pk: String = r.get(0)?;
            let tid: Option<String> = r.get(1)?;
            let pid: i64 = r.get(2)?;
            let info = ProcInfo {
                process_key: pk.clone(),
                target_id: tid.clone(),
                host_pid: pid,
                comm: r.get(3)?,
                pod_uid: normalize_pod_uid(r.get::<_, Option<String>>(4)?.as_deref()),
                pod_name: r.get(5)?,
                pod_namespace: r.get(6)?,
            };
            proc_by_pid.entry(pid).or_insert_with(|| info.clone());
            proc_by_pkey.insert(pk, info.clone());
            if let Some(t) = tid {
                let kernel_start: Option<i64> = r.get(7)?;
                let core_start = t.rsplit(':').next().and_then(|s| s.parse::<i64>().ok());
                if kernel_start
                    .zip(core_start)
                    .is_some_and(|(k, c)| k > 0 && c > 0 && (k - c).abs() <= 2)
                {
                    verified_target_ids.insert(t.clone());
                }
                proc_by_target.insert(t, info);
            }
        }
    }

    let mut fds_by_pkey: HashMap<String, Vec<FdInfo>> = HashMap::new();
    let mut fd_by_pkey_sock: HashMap<(String, u64), i64> = HashMap::new();
    let mut fd_by_pkey_fd: HashMap<(String, i64), FdInfo> = HashMap::new();
    {
        let mut s = db.prepare(
            "SELECT process_key, fd, kind, path, sk_addr_be, pipe_inode_addr_be
             FROM open_files WHERE node_id = ?1",
        )?;
        let mut rows = s.query([node_id])?;
        while let Some(r) = rows.next()? {
            let pk: String = r.get(0)?;
            let fd_num: i64 = r.get(1)?;
            let sk_blob: Option<Vec<u8>> = r.get(4)?;
            let pipe_blob: Option<Vec<u8>> = r.get(5)?;
            let sk_addr = sk_blob.as_deref().and_then(crate::blob_store::blob_to_addr);
            let pipe_addr = pipe_blob
                .as_deref()
                .and_then(crate::blob_store::blob_to_addr);
            if let Some(sa) = sk_addr {
                fd_by_pkey_sock.insert((pk.clone(), sa), fd_num);
            }
            let info = FdInfo {
                fd: fd_num,
                kind: r.get(2)?,
                path: r.get(3)?,
                sk_addr,
                pipe_addr,
            };
            fd_by_pkey_fd.insert((pk.clone(), fd_num), info.clone());
            fds_by_pkey.entry(pk).or_default().push(info);
        }
    }

    let mut owners_by_sock: HashMap<u64, Vec<i64>> = HashMap::new();
    {
        let mut s =
            db.prepare("SELECT sock_addr_be, host_pid FROM socket_owners WHERE node_id = ?1")?;
        let mut rows = s.query([node_id])?;
        while let Some(r) = rows.next()? {
            let sb: Vec<u8> = r.get(0)?;
            let pid: i64 = r.get(1)?;
            if let Some(sa) = crate::blob_store::blob_to_addr(&sb) {
                let v = owners_by_sock.entry(sa).or_default();
                if !v.contains(&pid) {
                    v.push(pid);
                }
            }
        }
    }

    let mut socks: Vec<SockInfo> = Vec::new();
    let mut socks_by_pid: HashMap<i64, Vec<usize>> = HashMap::new();
    let mut sock_by_addr: HashMap<u64, usize> = HashMap::new();
    {
        let mut s = db.prepare(
            "SELECT sock_addr_be, protocol, state, src_ip, src_port, dst_ip, dst_port,
                    unix_path, peer_sk_addr_be, netns_inum
             FROM sockets WHERE node_id = ?1",
        )?;
        let mut rows = s.query([node_id])?;
        while let Some(r) = rows.next()? {
            let sb: Vec<u8> = r.get(0)?;
            let Some(sa) = crate::blob_store::blob_to_addr(&sb) else {
                continue;
            };
            let peer_blob: Option<Vec<u8>> = r.get(8)?;
            let peer_sk_addr = peer_blob
                .as_deref()
                .and_then(crate::blob_store::blob_to_addr);
            let owner_pids = owners_by_sock.remove(&sa).unwrap_or_default();
            let idx = socks.len();
            sock_by_addr.insert(sa, idx);
            for &pid in &owner_pids {
                socks_by_pid.entry(pid).or_default().push(idx);
            }
            socks.push(SockInfo {
                sock_addr: sa,
                sock_hex: format!("{sa:#x}"),
                protocol: r.get(1)?,
                state: normalize_tcp_state(Some(&r.get::<_, String>(2)?)).unwrap_or_default(),
                src_ip: normalize_ip(r.get::<_, Option<String>>(3)?.as_deref()),
                src_port: r.get(4)?,
                dst_ip: normalize_ip(r.get::<_, Option<String>>(5)?.as_deref()),
                dst_port: r.get(6)?,
                unix_path: r.get(7)?,
                peer_sk_addr,
                owner_pids,
                netns_inum: r.get(9)?,
            });
        }
    }

    Ok((
        pod_by_uid,
        ip_to_pod,
        netns_to_pod,
        proc_by_pid,
        proc_by_pkey,
        proc_by_target,
        verified_target_ids,
        fds_by_pkey,
        fd_by_pkey_sock,
        fd_by_pkey_fd,
        socks,
        socks_by_pid,
        sock_by_addr,
    ))
}

/// Populate v13 `resource_bindings`, `sessions`, and `data_buffers(buffer_kind='stdio_buf')`
/// directly from runtime results, kernel network queues, kTLS, CRI wire messages, and syscall buffers.
pub(crate) fn populate_sessions_and_bindings_v13(
    db: &Connection,
    blobs: &mut BlobWriter,
    node_id: &str,
    runtime_results: &[TargetAnalysisResult],
    kernel_network: Option<&NetworkScanResult>,
) -> Result<()> {
    let (
        pod_by_uid,
        ip_to_pod,
        netns_to_pod,
        proc_by_pid,
        proc_by_pkey,
        proc_by_target,
        verified_target_ids,
        fds_by_pkey,
        fd_by_pkey_sock,
        fd_by_pkey_fd,
        socks,
        socks_by_pid,
        sock_by_addr,
    ) = load_node_context(db, node_id)?;

    let mut stmt_bind = db.prepare_cached(
        "INSERT INTO resource_bindings(
            node_id, target_id, process_key, runtime_family, object_id, handle_type,
            binding_kind, fd, resource_kind, resource_key, sock_addr_be, file_path,
            local_endpoint, remote_endpoint, basis
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
    )?;
    let mut stmt_sess = db.prepare_cached(
        "INSERT OR REPLACE INTO sessions(
            session_id, node_id, process_key, target_id, pod_uid, pod_name, pod_namespace,
            host_pid, comm, source_kind, protocol, direction, temporal_state, fd, sock_addr_be,
            local_endpoint, remote_endpoint, method, host_header, path_or_uri, status_code,
            tls_sni, tls_cipher, decrypted, byte_length, content_sha256, preview_text, detail_json
         ) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15,
            ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28
         )",
    )?;
    let mut stmt_stdio = db.prepare_cached(
        "INSERT INTO data_buffers(
            node_id, buffer_kind, direction, temporal_state, process_key, tid, fd,
            sock_addr_be, peer_sk_addr_be, pipe_inode_addr_be, skb_addr_be, buffer_va_be,
            phys_addr_be, source_file_offset, tcp_seq, consumed_bytes, byte_length,
            content_sha256, preview_text, parsed_json
         ) VALUES (
            ?1, 'stdio_buf', ?2, ?3, ?4, NULL, ?5,
            ?6, NULL, ?7, NULL, ?8,
            NULL, NULL, NULL, 0, ?9,
            ?10, ?11, ?12
         )",
    )?;

    let mut sess_seq: usize = db
        .query_row(
            "SELECT count(*) FROM sessions WHERE node_id = ?1",
            [node_id],
            |r| r.get::<_, i64>(0),
        )
        .unwrap_or(0) as usize;
    let mut bound_keys: HashSet<(String, i64)> = HashSet::new();

    // Aggregate raw kernel socket queue bytes by (sock_addr, direction) for AEAD TLS decryption.
    let mut skb_streams: HashMap<(u64, String), (Vec<u8>, Vec<String>)> = HashMap::new();
    let mut raw_socket_bytes_by_addr: HashMap<u64, Vec<u8>> = HashMap::new();
    let mut peer_sk_by_addr: HashMap<u64, Vec<u64>> = HashMap::new();
    let mut sock_preview_by_addr: HashMap<u64, String> = HashMap::new();
    if let Some(net) = kernel_network {
        for sp in &net.socket_payloads {
            let Some(sa) = parse_hex_addr(&sp.sock_address) else {
                continue;
            };
            if !sp.raw_bytes.is_empty() {
                let raw_entry = raw_socket_bytes_by_addr.entry(sa).or_default();
                if raw_entry.len() < 65536 {
                    let take = (65536usize).saturating_sub(raw_entry.len());
                    raw_entry.extend_from_slice(&sp.raw_bytes[..sp.raw_bytes.len().min(take)]);
                }
                let entry = skb_streams.entry((sa, sp.direction.clone())).or_default();
                if entry.0.len() < 256 * 1024 {
                    let avail = (256usize * 1024).saturating_sub(entry.0.len());
                    entry
                        .0
                        .extend_from_slice(&sp.raw_bytes[..sp.raw_bytes.len().min(avail)]);
                    entry.1.push(sp.skb_address.clone());
                }
            }
            if let Some(txt) = sp.http_start_line.as_deref().or(sp.text_preview.as_deref()) {
                if !txt.trim().is_empty() {
                    let e = sock_preview_by_addr.entry(sa).or_default();
                    if e.len() < 2048 {
                        if !e.is_empty() {
                            e.push_str(" | ");
                        }
                        e.push_str(txt);
                    }
                }
            }
        }
        for sr in &net.sockets {
            if let (Some(sa), Some(pa)) = (
                parse_hex_addr(&sr.sock_address),
                sr.peer_sk_address.as_deref().and_then(parse_hex_addr),
            ) {
                peer_sk_by_addr.entry(sa).or_default().push(pa);
            }
        }
    }
    let mut decrypted_queue_keys: HashSet<(u64, String, u64)> = HashSet::new();
    let mut emitted_tls_hashes: HashSet<(String, String)> = HashSet::new();
    let mut emitted_target_plaintexts: HashSet<(String, String)> = HashSet::new();

    for rt in runtime_results {
        let tid = &rt.target_id;
        let pmeta = proc_by_target.get(tid);

        let payload_by_id: HashMap<&str, &Value> = rt
            .records
            .iter()
            .map(|r| (r.record_id.as_str(), &r.payload))
            .collect();

        // 1. Runtime handle objects -> `resource_bindings`
        for obj in &rt.runtime_objects {
            let tname = obj.type_name.as_str();
            let val = payload_by_id
                .get(obj.object_id.as_str())
                .copied()
                .or_else(|| {
                    let s = format!("objrec:{}", obj.object_id);
                    payload_by_id.get(s.as_str()).copied()
                });
            let (fd_num, fpath, laddr, raddr) = val
                .map(extract_runtime_handle_fields)
                .unwrap_or((None, None, None, None));

            let kind_ok = matches!(
                obj.object_kind.as_str(),
                "go_value"
                    | "rust_tokio_task"
                    | "rust_std_handle"
                    | "rust_process_child"
                    | "cpp_vtable_instance"
                    | "rust_global"
                    | "native_global"
                    | "native_stdio_file"
                    | "glibc_stdio_stream"
                    | "native_pg_conn"
                    | "native_curl_easy"
                    | "native_ssl_ctx"
                    | "native_lib_handle"
                    | "rust_vec"
                    | "rust_string"
                    | "rust_arc_dyn"
                    | "rust_box_dyn"
            );
            let name_ok = tname.contains("poll.FD")
                || tname.contains("os.File")
                || tname.contains("os.file")
                || tname.contains("TCPConn")
                || tname.contains("UnixConn")
                || tname.contains("UDPConn")
                || tname.contains("tls.Conn")
                || tname.contains("http.Request")
                || tname.contains("Listener")
                || tname.contains("File")
                || tname.contains("TcpStream")
                || tname.contains("UnixStream")
                || tname.contains("Socket")
                || tname.contains("FILE");
            if !(kind_ok && (name_ok || fd_num.is_some() || laddr.is_some() || raddr.is_some())) {
                continue;
            }

            if let (Some(pm), Some(fnum)) = (pmeta, fd_num) {
                if let Some(fdinfo) = fd_by_pkey_fd.get(&(pm.process_key.clone(), fnum)) {
                    let sock_blob = fdinfo.sk_addr.map(addr_to_blob);
                    let rkind = if fdinfo.sk_addr.is_some() {
                        "socket"
                    } else if fdinfo.pipe_addr.is_some() {
                        "pipe"
                    } else {
                        fdinfo.kind.as_str()
                    };
                    let rkey = fdinfo
                        .sk_addr
                        .map(|a| format!("sock:{a:#x}"))
                        .or_else(|| fdinfo.pipe_addr.map(|a| format!("pipe:{a:#x}")))
                        .unwrap_or_else(|| fdinfo.path.clone());
                    stmt_bind.execute(params![
                        node_id,
                        tid,
                        pm.process_key,
                        rt.runtime,
                        obj.object_id,
                        tname,
                        "handle_fd_match",
                        fnum,
                        rkind,
                        rkey,
                        sock_blob.as_ref().map(|b| &b[..]),
                        fpath.as_deref().or(Some(fdinfo.path.as_str())),
                        laddr,
                        raddr,
                        format!(
                            "Matched runtime handle {tname} fd={fnum} to kernel FD {}",
                            fdinfo.path
                        ),
                    ])?;
                    bound_keys.insert((pm.process_key.clone(), fnum));
                }
            }
        }

        // 2. Typed Go HTTP/1 server requests
        for rec in rt.records.iter().filter(|r| r.kind == "go_http_request") {
            let v = &rec.payload;
            let fd = v.get("fd").and_then(Value::as_i64);
            let fi = pmeta
                .zip(fd)
                .and_then(|(p, f)| fd_by_pkey_fd.get(&(p.process_key.clone(), f)));
            let sk = fi
                .and_then(|f| f.sk_addr)
                .and_then(|a| sock_by_addr.get(&a))
                .map(|&i| &socks[i]);
            let matched = sk.filter(|s| {
                verified_target_ids.contains(tid)
                    && v["request_state"] == "current"
                    && s.protocol.eq_ignore_ascii_case("tcp")
                    && s.state != "LISTEN"
                    && s.state != "CLOSE"
                    && pmeta.is_some_and(|p| s.owner_pids.contains(&p.host_pid))
                    && endpoint_matches(
                        v["local_endpoint"].as_str(),
                        s.src_ip.as_deref(),
                        s.src_port,
                    )
                    && endpoint_matches(
                        v["remote_endpoint"].as_str(),
                        s.dst_ip.as_deref(),
                        s.dst_port,
                    )
                    && endpoint_matches(
                        v["request_remote"].as_str(),
                        s.dst_ip.as_deref(),
                        s.dst_port,
                    )
            });
            let mut peer_uids = BTreeSet::new();
            if let Some(s) = matched {
                for reverse in socks.iter().filter(|r| {
                    r.protocol.eq_ignore_ascii_case("tcp")
                        && r.src_ip == s.dst_ip
                        && r.src_port == s.dst_port
                        && r.dst_ip == s.src_ip
                        && r.dst_port == s.src_port
                }) {
                    for pid in &reverse.owner_pids {
                        if let Some(uid) = proc_by_pid.get(pid).and_then(|p| p.pod_uid.as_ref()) {
                            peer_uids.insert(uid.clone());
                        }
                    }
                }
            }
            let peer = if peer_uids.len() == 1 {
                peer_uids.first().and_then(|uid| pod_by_uid.get(uid))
            } else {
                None
            };
            let temporal_state = if v["request_state"] == "current" {
                "in_progress"
            } else {
                "retained"
            };
            let mut detail = v.clone();
            detail["socket_status"] = json!(if matched.is_some() {
                "linked"
            } else if v["request_state"] != "current" {
                "not_current"
            } else {
                "unresolved"
            });
            detail["peer_pod_uid"] = json!(peer.map(|p| p.pod_uid.as_str()));
            detail["peer_pod_name"] = json!(peer.and_then(|p| p.pod_name.as_deref()));

            let local_ep = matched.and_then(|s| format_ep(s.src_ip.as_deref(), s.src_port));
            let remote_ep = matched.and_then(|s| format_ep(s.dst_ip.as_deref(), s.dst_port));
            let sock_blob = matched.map(|s| addr_to_blob(s.sock_addr));
            let req_method = v["method"].as_str().unwrap_or("-");
            let req_uri = v["uri"].as_str().unwrap_or("-");
            let req_proto = v["protocol"].as_str().unwrap_or("HTTP/1.1");
            let req_host = v["host"].as_str().filter(|h| !h.is_empty());
            let req_body = v
                .get("body")
                .and_then(Value::as_str)
                .filter(|b| !b.is_empty());
            let mut hdr_lines: Vec<String> = Vec::new();
            if let Some(obj) = v.get("headers").and_then(Value::as_object) {
                for (hk, hv) in obj {
                    let hv_str = hv
                        .as_str()
                        .map(str::to_string)
                        .unwrap_or_else(|| hv.to_string());
                    hdr_lines.push(format!("{hk}: {hv_str}"));
                }
            }
            let mut raw_lines = vec![format!("{req_method} {req_uri} {req_proto}")];
            if let Some(h) = req_host {
                raw_lines.push(format!("Host: {h}"));
            }
            for hl in &hdr_lines {
                raw_lines.push(hl.clone());
            }
            let mut full_raw = raw_lines.join("\r\n");
            if let Some(body) = req_body {
                full_raw.push_str("\r\n\r\n");
                full_raw.push_str(body);
            }
            let req_sha = (!full_raw.is_empty())
                .then(|| blobs.put_bytes(db, full_raw.as_bytes()))
                .transpose()?;
            let req_byte_len = if req_sha.is_some() {
                full_raw.len() as i64
            } else {
                0i64
            };
            let mut prev_parts = vec![format!("{req_method} {req_uri}")];
            if let Some(h) = req_host {
                prev_parts.push(format!("host={h}"));
            }
            if !hdr_lines.is_empty() {
                prev_parts.push(hdr_lines.join(" | "));
            }
            if let Some(body) = req_body {
                prev_parts.push(format!("body={body}"));
            }
            let preview = prev_parts.join(" ");

            sess_seq += 1;
            stmt_sess.execute(params![
                format!("sess:{node_id}:{sess_seq}:go_http"),
                node_id,
                pmeta.map(|p| p.process_key.as_str()),
                tid,
                pmeta.and_then(|p| p.pod_uid.as_deref()),
                pmeta.and_then(|p| p.pod_name.as_deref()),
                pmeta.and_then(|p| p.pod_namespace.as_deref()),
                pmeta.map(|p| p.host_pid),
                pmeta.map(|p| p.comm.as_str()),
                "go_http_request",
                "http",
                "inbound",
                temporal_state,
                matched.and(fd),
                sock_blob.as_ref().map(|b| &b[..]),
                local_ep,
                remote_ep,
                v["method"].as_str(),
                v["host"].as_str(),
                v["uri"].as_str(),
                Option::<i64>::None,
                Option::<String>::None,
                Option::<String>::None,
                0i64,
                req_byte_len,
                req_sha.as_ref().map(|b| &b[..]),
                clean_preview(&preview, 800),
                detail.to_string(),
            ])?;
            if let (Some(p), Some(s), Some(f)) = (pmeta, matched, fd) {
                let sb = addr_to_blob(s.sock_addr);
                stmt_bind.execute(params![
                    node_id,
                    tid,
                    p.process_key,
                    rt.runtime,
                    rec.record_id,
                    "net/http.Request",
                    "go_http_request_socket",
                    f,
                    "socket",
                    format!("sock:{}", s.sock_hex),
                    &sb[..],
                    Option::<String>::None,
                    local_ep,
                    remote_ep,
                    format!(
                        "Current typed HTTP response/request agrees with kernel socket {}",
                        s.sock_hex
                    ),
                ])?;
                bound_keys.insert((p.process_key.clone(), f));
            }
        }

        // 3. Go HTTP/TLS clients
        for rec in rt.records.iter().filter(|r| r.kind == "go_http_client") {
            let v = &rec.payload;
            let fd = v.get("fd").and_then(Value::as_i64);
            let fi = pmeta
                .zip(fd)
                .and_then(|(p, f)| fd_by_pkey_fd.get(&(p.process_key.clone(), f)));
            let sk = fi
                .and_then(|f| f.sk_addr)
                .and_then(|a| sock_by_addr.get(&a))
                .map(|&i| &socks[i]);
            let v_local = v.get("local_endpoint").and_then(Value::as_str);
            let v_remote = v.get("remote_endpoint").and_then(Value::as_str);
            let matched = sk.filter(|s| {
                pmeta.is_some_and(|p| s.owner_pids.contains(&p.host_pid))
                    && v_local.is_none_or(|ep| {
                        endpoint_matches(Some(ep), s.src_ip.as_deref(), s.src_port)
                    })
                    && v_remote.is_none_or(|ep| {
                        endpoint_matches(Some(ep), s.dst_ip.as_deref(), s.dst_port)
                    })
            });
            let local_ep = v_local
                .map(str::to_string)
                .or_else(|| matched.and_then(|s| format_ep(s.src_ip.as_deref(), s.src_port)));
            let remote_ep = v_remote
                .map(str::to_string)
                .or_else(|| matched.and_then(|s| format_ep(s.dst_ip.as_deref(), s.dst_port)));
            let peer_pod = find_peer_pod_for_sock(
                matched,
                remote_ep.as_deref(),
                &socks,
                &proc_by_pid,
                &pod_by_uid,
                &ip_to_pod,
            );
            let tls_val = v.get("tls").filter(|t| !t.is_null());
            let sni = tls_val
                .and_then(|t| t.get("server_name"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty());
            let cipher = tls_val
                .and_then(|t| t.get("cipher_suite_name"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty());
            let url_s = v.get("url").and_then(Value::as_str);
            let host_s = v.get("host").and_then(Value::as_str).or(sni);
            let method_s = v.get("method").and_then(Value::as_str);
            let is_tls = tls_val.is_some()
                || url_s.is_some_and(|u| u.starts_with("https://"))
                || sni.is_some();
            let proto = if is_tls { "https" } else { "http" };
            let mut hdr_parts = Vec::new();
            if let Some(obj) = v.get("headers").and_then(Value::as_object) {
                for (hk, hv) in obj {
                    let hv_str = hv
                        .as_str()
                        .map(str::to_string)
                        .unwrap_or_else(|| hv.to_string());
                    hdr_parts.push(format!("{hk}: {hv_str}"));
                }
            }
            let body_s = v
                .get("body")
                .and_then(Value::as_str)
                .filter(|b| !b.is_empty());
            let has_request_content =
                method_s.is_some() || url_s.is_some() || !hdr_parts.is_empty() || body_s.is_some();
            let mut preview_parts: Vec<String> = Vec::new();
            if let Some(m) = method_s {
                preview_parts.push(m.to_string());
            } else if has_request_content {
                preview_parts.push(
                    v["record_kind"]
                        .as_str()
                        .unwrap_or("http_client")
                        .to_string(),
                );
            }
            if let Some(target) = url_s {
                preview_parts.push(target.to_string());
            } else if has_request_content {
                if let Some(ep) = remote_ep.as_deref() {
                    preview_parts.push(ep.to_string());
                }
            }
            if let Some(h) = host_s {
                preview_parts.push(format!("host={h}"));
            }
            if let Some(s) = sni {
                preview_parts.push(format!("sni={s}"));
            }
            if let Some(c) = cipher {
                preview_parts.push(format!("cipher={c}"));
            }
            if !hdr_parts.is_empty() {
                preview_parts.push(hdr_parts.join(" | "));
            }
            if let Some(body) = body_s {
                preview_parts.push(format!("body={body}"));
            }
            let preview_raw = preview_parts.join(" ");
            let blob_raw = if has_request_content {
                let mut lines = Vec::new();
                let req_head = match (method_s, url_s.or(remote_ep.as_deref())) {
                    (Some(m), Some(u)) => format!("{m} {u}"),
                    (Some(m), None) => m.to_string(),
                    (None, Some(u)) => u.to_string(),
                    (None, None) => String::new(),
                };
                if !req_head.is_empty() {
                    lines.push(req_head);
                }
                if let Some(h) = host_s {
                    lines.push(format!("Host: {h}"));
                }
                if let Some(s) = sni {
                    lines.push(format!("TLS-SNI: {s}"));
                }
                if let Some(c) = cipher {
                    lines.push(format!("TLS-Cipher: {c}"));
                }
                for hp in &hdr_parts {
                    lines.push(hp.clone());
                }
                let mut text = lines.join("\r\n");
                if let Some(body) = body_s {
                    if !text.is_empty() {
                        text.push_str("\r\n\r\n");
                    }
                    text.push_str(body);
                }
                text
            } else {
                String::new()
            };
            let corr = if preview_raw.is_empty() {
                Vec::new()
            } else {
                extract_correlation_ids(&preview_raw)
            };
            let mut detail = v.clone();
            detail["correlation_ids"] = json!(corr);
            detail["peer_pod_uid"] = json!(peer_pod.map(|p| p.pod_uid.as_str()));
            detail["peer_pod_name"] = json!(peer_pod.and_then(|p| p.pod_name.as_deref()));
            let sock_blob = matched.map(|s| addr_to_blob(s.sock_addr));
            // Only materialize recovered HTTP request bytes into `content_blobs`; an idle keep-alive
            // `http.persistConn` with no attached request/headers/body has no payload bytes to store.
            let content_sha = (has_request_content && !blob_raw.is_empty())
                .then(|| blobs.put_bytes(db, blob_raw.as_bytes()))
                .transpose()?;
            let stored_byte_len = if content_sha.is_some() {
                blob_raw.len() as i64
            } else {
                0i64
            };
            let stored_preview =
                (!preview_raw.is_empty()).then(|| clean_preview(&preview_raw, 800));

            sess_seq += 1;
            stmt_sess.execute(params![
                format!("sess:{node_id}:{sess_seq}:go_http_client"),
                node_id,
                pmeta.map(|p| p.process_key.as_str()),
                tid,
                pmeta.and_then(|p| p.pod_uid.as_deref()),
                pmeta.and_then(|p| p.pod_name.as_deref()),
                pmeta.and_then(|p| p.pod_namespace.as_deref()),
                pmeta.map(|p| p.host_pid),
                pmeta.map(|p| p.comm.as_str()),
                "go_http_client",
                proto,
                "outbound",
                if matched.is_some() {
                    "retained"
                } else {
                    "residual"
                },
                fd,
                sock_blob.as_ref().map(|b| &b[..]),
                local_ep,
                remote_ep,
                method_s,
                host_s,
                url_s,
                Option::<i64>::None,
                sni,
                cipher,
                0i64,
                stored_byte_len,
                content_sha.as_ref().map(|b| &b[..]),
                stored_preview,
                detail.to_string(),
            ])?;
            if let (Some(p), Some(s), Some(f)) = (pmeta, matched, fd) {
                let sb = addr_to_blob(s.sock_addr);
                stmt_bind.execute(params![
                    node_id,
                    tid,
                    p.process_key,
                    rt.runtime,
                    rec.record_id,
                    "net/http.Client",
                    "go_http_client_socket",
                    f,
                    "socket",
                    format!("sock:{}", s.sock_hex),
                    &sb[..],
                    Option::<String>::None,
                    local_ep,
                    remote_ep,
                    format!(
                        "Outbound Go HTTP/TLS client handle on fd={f} -> {}",
                        s.sock_hex
                    ),
                ])?;
                bound_keys.insert((p.process_key.clone(), f));
            }
        }

        // 4. Library structures (HTTP/2, gRPC, HPACK, bufio/stdio, DB, SSH, WebSocket, curl, exec pipes)
        for rec in &rt.records {
            let v = &rec.payload;
            let k = rec.kind.as_str();
            let fd_primary = v.get("fd").and_then(Value::as_i64);
            let fi_primary = pmeta
                .zip(fd_primary)
                .and_then(|(p, f)| fd_by_pkey_fd.get(&(p.process_key.clone(), f)));
            let sk_primary = fi_primary
                .and_then(|f| f.sk_addr)
                .and_then(|a| sock_by_addr.get(&a))
                .map(|&i| &socks[i]);
            let v_local = v.get("local_endpoint").and_then(Value::as_str);
            let v_remote = v.get("remote_endpoint").and_then(Value::as_str);
            let matched_sock = sk_primary.filter(|s| {
                pmeta.is_some_and(|p| s.owner_pids.contains(&p.host_pid))
                    && v_local.is_none_or(|ep| {
                        endpoint_matches(Some(ep), s.src_ip.as_deref(), s.src_port)
                    })
                    && v_remote.is_none_or(|ep| {
                        endpoint_matches(Some(ep), s.dst_ip.as_deref(), s.dst_port)
                    })
            });
            let local_ep = v_local
                .map(str::to_string)
                .or_else(|| matched_sock.and_then(|s| format_ep(s.src_ip.as_deref(), s.src_port)));
            let remote_ep = v_remote
                .map(str::to_string)
                .or_else(|| matched_sock.and_then(|s| format_ep(s.dst_ip.as_deref(), s.dst_port)));
            let peer_pod = find_peer_pod_for_sock(
                matched_sock,
                remote_ep.as_deref(),
                &socks,
                &proc_by_pid,
                &pod_by_uid,
                &ip_to_pod,
            );
            let sock_blob = matched_sock.map(|s| addr_to_blob(s.sock_addr));
            let mut pending_binds: Vec<(Option<i64>, &str, String)> = Vec::new();

            match k {
                "go_http2_stream" | "go_grpc_stream" | "rust_h2_stream" => {
                    let proto = if k == "go_grpc_stream" {
                        "grpc"
                    } else {
                        "http2"
                    };
                    let raw_bytes: Vec<u8> = v
                        .get("unread_hex")
                        .and_then(Value::as_str)
                        .and_then(|h| hex::decode(h).ok())
                        .unwrap_or_default();
                    let preview_raw = v
                        .get("unread_preview")
                        .or_else(|| v.get("header_preview"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let payload_bytes = if !raw_bytes.is_empty() {
                        raw_bytes
                    } else {
                        preview_raw.as_bytes().to_vec()
                    };
                    let csha = (!payload_bytes.is_empty())
                        .then(|| blobs.put_bytes(db, &payload_bytes))
                        .transpose()?;
                    let mut detail = v.clone();
                    detail["peer_pod_uid"] = json!(peer_pod.map(|p| p.pod_uid.as_str()));
                    detail["peer_pod_name"] = json!(peer_pod.and_then(|p| p.pod_name.as_deref()));

                    sess_seq += 1;
                    stmt_sess.execute(params![
                        format!("sess:{node_id}:{sess_seq}:{k}"),
                        node_id,
                        pmeta.map(|p| p.process_key.as_str()),
                        tid,
                        pmeta.and_then(|p| p.pod_uid.as_deref()),
                        pmeta.and_then(|p| p.pod_name.as_deref()),
                        pmeta.and_then(|p| p.pod_namespace.as_deref()),
                        pmeta.map(|p| p.host_pid),
                        pmeta.map(|p| p.comm.as_str()),
                        k,
                        proto,
                        "stream",
                        if matched_sock.is_some() {
                            "in_progress"
                        } else {
                            "retained"
                        },
                        fd_primary,
                        sock_blob.as_ref().map(|b| &b[..]),
                        local_ep.as_deref(),
                        remote_ep.as_deref(),
                        v.get("method").and_then(Value::as_str),
                        v.get("host").and_then(Value::as_str),
                        v.get("path")
                            .or_else(|| v.get("method"))
                            .and_then(Value::as_str),
                        Option::<i64>::None,
                        Option::<String>::None,
                        Option::<String>::None,
                        0i64,
                        payload_bytes.len() as i64,
                        csha.as_ref().map(|h| &h[..]),
                        (!preview_raw.is_empty()).then(|| clean_preview(preview_raw, 800)),
                        detail.to_string(),
                    ])?;
                    if let Some(sk) = matched_sock {
                        pending_binds.push((
                            fd_primary,
                            if k == "go_grpc_stream" {
                                "go_grpc_stream_socket"
                            } else {
                                "go_http2_stream_socket"
                            },
                            format!(
                                "{proto} stream linked via fd={fd_primary:?} -> {}",
                                sk.sock_hex
                            ),
                        ));
                    }
                }
                "go_http2_hpack_table" => {
                    let hdr_lines: Vec<String> = v
                        .get("headers")
                        .and_then(Value::as_array)
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|h| {
                                    Some(format!(
                                        "{}: {}",
                                        h.get("name")?.as_str()?,
                                        h.get("value").and_then(Value::as_str).unwrap_or("")
                                    ))
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    let preview_raw = hdr_lines.join("\n");
                    let csha = (!preview_raw.is_empty())
                        .then(|| blobs.put_bytes(db, preview_raw.as_bytes()))
                        .transpose()?;
                    sess_seq += 1;
                    stmt_sess.execute(params![
                        format!("sess:{node_id}:{sess_seq}:hpack_residual"),
                        node_id,
                        pmeta.map(|p| p.process_key.as_str()),
                        tid,
                        pmeta.and_then(|p| p.pod_uid.as_deref()),
                        pmeta.and_then(|p| p.pod_name.as_deref()),
                        pmeta.and_then(|p| p.pod_namespace.as_deref()),
                        pmeta.map(|p| p.host_pid),
                        pmeta.map(|p| p.comm.as_str()),
                        "go_http2_hpack_table",
                        "http2",
                        "residual",
                        "residual",
                        fd_primary,
                        sock_blob.as_ref().map(|b| &b[..]),
                        local_ep.as_deref(),
                        remote_ep.as_deref(),
                        Some("HPACK_DYNAMIC_TABLE"),
                        Option::<String>::None,
                        Option::<String>::None,
                        Option::<i64>::None,
                        Option::<String>::None,
                        Option::<String>::None,
                        0i64,
                        preview_raw.len() as i64,
                        csha.as_ref().map(|h| &h[..]),
                        (!preview_raw.is_empty()).then(|| clean_preview(&preview_raw, 800)),
                        v.to_string(),
                    ])?;
                }
                "go_bufio_buffer" | "glibc_stdio_stream" => {
                    let proto = if k == "glibc_stdio_stream" {
                        "stdio_buffer"
                    } else {
                        "bufio"
                    };
                    let buf_va_blob = hex_str_to_blob(v.get("address").and_then(Value::as_str));
                    let sk_b = sk_primary.map(|s| addr_to_blob(s.sock_addr));
                    let pipe_b = fi_primary.and_then(|f| f.pipe_addr).map(addr_to_blob);
                    if let Some((sess_dir, buf_dir, active_txt, active_hex, active_len)) = v
                        .get("unflushed_write_text")
                        .or_else(|| v.get("unflushed_text"))
                        .and_then(Value::as_str)
                        .map(|t| {
                            (
                                "write_buffer",
                                "write",
                                t,
                                v.get("unflushed_write_hex")
                                    .or_else(|| v.get("unflushed_hex"))
                                    .and_then(Value::as_str),
                                v.get("unflushed_write_bytes")
                                    .or_else(|| v.get("unflushed_bytes"))
                                    .and_then(Value::as_i64)
                                    .unwrap_or(t.len() as i64),
                            )
                        })
                        .or_else(|| {
                            v.get("unread_text").and_then(Value::as_str).map(|t| {
                                (
                                    "read_buffer",
                                    "read",
                                    t,
                                    v.get("unread_hex").and_then(Value::as_str),
                                    v.get("unread_bytes")
                                        .and_then(Value::as_i64)
                                        .unwrap_or(t.len() as i64),
                                )
                            })
                        })
                    {
                        let raw_b = active_hex
                            .and_then(|h| hex::decode(h).ok())
                            .unwrap_or_else(|| active_txt.as_bytes().to_vec());
                        let csha = (!raw_b.is_empty())
                            .then(|| blobs.put_bytes(db, &raw_b))
                            .transpose()?;
                        let prev = clean_preview(active_txt, 800);
                        stmt_stdio.execute(params![
                            node_id,
                            buf_dir,
                            "retained",
                            pmeta.map(|p| p.process_key.as_str()),
                            fd_primary,
                            sk_b.as_ref().map(|b| &b[..]),
                            pipe_b.as_ref().map(|b| &b[..]),
                            buf_va_blob.as_ref().map(|b| &b[..]),
                            active_len.max(raw_b.len() as i64),
                            csha.as_ref().map(|h| &h[..]),
                            &prev,
                            v.to_string(),
                        ])?;
                        sess_seq += 1;
                        stmt_sess.execute(params![
                            format!("sess:{node_id}:{sess_seq}:{k}_active"),
                            node_id,
                            pmeta.map(|p| p.process_key.as_str()),
                            tid,
                            pmeta.and_then(|p| p.pod_uid.as_deref()),
                            pmeta.and_then(|p| p.pod_name.as_deref()),
                            pmeta.and_then(|p| p.pod_namespace.as_deref()),
                            pmeta.map(|p| p.host_pid),
                            pmeta.map(|p| p.comm.as_str()),
                            k,
                            proto,
                            sess_dir,
                            "retained",
                            fd_primary,
                            sk_b.as_ref().map(|b| &b[..]),
                            local_ep.as_deref(),
                            remote_ep.as_deref(),
                            v.get("role").and_then(Value::as_str).or(Some("FILE*")),
                            Option::<String>::None,
                            fi_primary.map(|f| f.path.as_str()),
                            Option::<i64>::None,
                            Option::<String>::None,
                            Option::<String>::None,
                            0i64,
                            active_len.max(raw_b.len() as i64),
                            csha.as_ref().map(|h| &h[..]),
                            prev,
                            v.to_string(),
                        ])?;
                    }
                    if let Some(res_txt) = v.get("consumed_residual_text").and_then(Value::as_str) {
                        let res_sk = if k == "glibc_stdio_stream" {
                            "glibc_stdio_residual"
                        } else {
                            "bufio_consumed_residual"
                        };
                        let raw_b = v
                            .get("consumed_residual_hex")
                            .and_then(Value::as_str)
                            .and_then(|h| hex::decode(h).ok())
                            .unwrap_or_else(|| res_txt.as_bytes().to_vec());
                        let csha = (!raw_b.is_empty())
                            .then(|| blobs.put_bytes(db, &raw_b))
                            .transpose()?;
                        let res_len = v
                            .get("consumed_residual_bytes")
                            .and_then(Value::as_i64)
                            .unwrap_or(raw_b.len() as i64);
                        let prev = clean_preview(res_txt, 800);
                        let mut rbasis = v.clone();
                        rbasis["active"] = json!(false);
                        rbasis["residual_kind"] = json!("consumed_buffer_residual");
                        stmt_stdio.execute(params![
                            node_id,
                            "residual",
                            "residual",
                            pmeta.map(|p| p.process_key.as_str()),
                            fd_primary,
                            sk_b.as_ref().map(|b| &b[..]),
                            pipe_b.as_ref().map(|b| &b[..]),
                            buf_va_blob.as_ref().map(|b| &b[..]),
                            res_len.max(raw_b.len() as i64),
                            csha.as_ref().map(|h| &h[..]),
                            &prev,
                            rbasis.to_string(),
                        ])?;
                        sess_seq += 1;
                        stmt_sess.execute(params![
                            format!("sess:{node_id}:{sess_seq}:{res_sk}"),
                            node_id,
                            pmeta.map(|p| p.process_key.as_str()),
                            tid,
                            pmeta.and_then(|p| p.pod_uid.as_deref()),
                            pmeta.and_then(|p| p.pod_name.as_deref()),
                            pmeta.and_then(|p| p.pod_namespace.as_deref()),
                            pmeta.map(|p| p.host_pid),
                            pmeta.map(|p| p.comm.as_str()),
                            res_sk,
                            proto,
                            "residual",
                            "residual",
                            fd_primary,
                            sk_b.as_ref().map(|b| &b[..]),
                            local_ep.as_deref(),
                            remote_ep.as_deref(),
                            Some("CONSUMED_RESIDUAL"),
                            Option::<String>::None,
                            fi_primary.map(|f| f.path.as_str()),
                            Option::<i64>::None,
                            Option::<String>::None,
                            Option::<String>::None,
                            0i64,
                            res_len.max(raw_b.len() as i64),
                            csha.as_ref().map(|h| &h[..]),
                            prev,
                            rbasis.to_string(),
                        ])?;
                    }
                    pending_binds.push((
                        fd_primary,
                        "stdio_fd",
                        format!("Buffered I/O ({k}) bound to kernel fd={fd_primary:?}"),
                    ));
                }
                "go_db_client" | "native_sqlite_db" | "native_pg_conn" => {
                    let drv = v.get("driver").and_then(Value::as_str).unwrap_or("db");
                    let preview_raw = v
                        .get("active_sql")
                        .and_then(Value::as_array)
                        .map(|a| {
                            a.iter()
                                .filter_map(Value::as_str)
                                .collect::<Vec<_>>()
                                .join(" ; ")
                        })
                        .filter(|s| !s.is_empty())
                        .or_else(|| v.get("dsn").and_then(Value::as_str).map(str::to_string))
                        .or_else(|| {
                            v.get("database")
                                .or_else(|| v.get("addr"))
                                .and_then(Value::as_str)
                                .map(str::to_string)
                        })
                        .unwrap_or_else(|| drv.to_string());
                    let csha = blobs.put_bytes(db, preview_raw.as_bytes())?;
                    sess_seq += 1;
                    stmt_sess.execute(params![
                        format!("sess:{node_id}:{sess_seq}:{k}"),
                        node_id,
                        pmeta.map(|p| p.process_key.as_str()),
                        tid,
                        pmeta.and_then(|p| p.pod_uid.as_deref()),
                        pmeta.and_then(|p| p.pod_name.as_deref()),
                        pmeta.and_then(|p| p.pod_namespace.as_deref()),
                        pmeta.map(|p| p.host_pid),
                        pmeta.map(|p| p.comm.as_str()),
                        k,
                        drv,
                        "outbound",
                        if matched_sock.is_some() {
                            "retained"
                        } else {
                            "residual"
                        },
                        fd_primary,
                        sock_blob.as_ref().map(|b| &b[..]),
                        local_ep.as_deref(),
                        remote_ep
                            .as_deref()
                            .or_else(|| v.get("addr").and_then(Value::as_str)),
                        v.get("user").and_then(Value::as_str).or(Some(drv)),
                        v.get("host")
                            .or_else(|| v.get("addr"))
                            .and_then(Value::as_str),
                        v.get("database")
                            .and_then(Value::as_str)
                            .or_else(|| fi_primary.map(|f| f.path.as_str())),
                        Option::<i64>::None,
                        Option::<String>::None,
                        Option::<String>::None,
                        0i64,
                        preview_raw.len() as i64,
                        &csha[..],
                        clean_preview(&preview_raw, 800),
                        v.to_string(),
                    ])?;
                    pending_binds.push((
                        fd_primary,
                        "db_client_resource",
                        format!("Database handle ({drv}) linked on fd={fd_primary:?}"),
                    ));
                }
                "go_ssh_session" => {
                    let preview_raw = format!(
                        "user={} sid={} {} -> {} ciphers={}",
                        v.get("user").and_then(Value::as_str).unwrap_or("-"),
                        v.get("session_id").and_then(Value::as_str).unwrap_or("-"),
                        v.get("client_version")
                            .and_then(Value::as_str)
                            .unwrap_or("-"),
                        v.get("server_version")
                            .and_then(Value::as_str)
                            .unwrap_or("-"),
                        v.get("ciphers")
                            .and_then(Value::as_array)
                            .map(|a| a.len())
                            .unwrap_or(0)
                    );
                    let csha = blobs.put_bytes(db, preview_raw.as_bytes())?;
                    sess_seq += 1;
                    stmt_sess.execute(params![
                        format!("sess:{node_id}:{sess_seq}:go_ssh_session"),
                        node_id,
                        pmeta.map(|p| p.process_key.as_str()),
                        tid,
                        pmeta.and_then(|p| p.pod_uid.as_deref()),
                        pmeta.and_then(|p| p.pod_name.as_deref()),
                        pmeta.and_then(|p| p.pod_namespace.as_deref()),
                        pmeta.map(|p| p.host_pid),
                        pmeta.map(|p| p.comm.as_str()),
                        k,
                        "ssh",
                        "session",
                        if matched_sock.is_some() {
                            "retained"
                        } else {
                            "residual"
                        },
                        fd_primary,
                        sock_blob.as_ref().map(|b| &b[..]),
                        local_ep.as_deref(),
                        remote_ep.as_deref(),
                        v.get("user").and_then(Value::as_str),
                        v.get("server_version").and_then(Value::as_str),
                        v.get("session_id").and_then(Value::as_str),
                        Option::<i64>::None,
                        Option::<String>::None,
                        Option::<String>::None,
                        0i64,
                        preview_raw.len() as i64,
                        &csha[..],
                        clean_preview(&preview_raw, 800),
                        v.to_string(),
                    ])?;
                    pending_binds.push((
                        fd_primary,
                        "go_ssh_socket",
                        format!("SSH session linked to fd={fd_primary:?}"),
                    ));
                }
                "go_websocket_conn" | "native_curl_easy" => {
                    let proto = if k == "go_websocket_conn" {
                        "websocket"
                    } else {
                        "http"
                    };
                    let url_str = v
                        .get("urls")
                        .and_then(Value::as_array)
                        .and_then(|a| a.first())
                        .and_then(Value::as_str)
                        .or_else(|| v.get("subprotocol").and_then(Value::as_str));
                    let preview_raw = v
                        .get("write_buf_text")
                        .and_then(Value::as_str)
                        .or(url_str)
                        .unwrap_or("");
                    let raw_b = v
                        .get("write_buf_hex")
                        .and_then(Value::as_str)
                        .and_then(|h| hex::decode(h).ok())
                        .unwrap_or_else(|| preview_raw.as_bytes().to_vec());
                    let csha = (!raw_b.is_empty())
                        .then(|| blobs.put_bytes(db, &raw_b))
                        .transpose()?;
                    sess_seq += 1;
                    stmt_sess.execute(params![
                        format!("sess:{node_id}:{sess_seq}:{k}"),
                        node_id,
                        pmeta.map(|p| p.process_key.as_str()),
                        tid,
                        pmeta.and_then(|p| p.pod_uid.as_deref()),
                        pmeta.and_then(|p| p.pod_name.as_deref()),
                        pmeta.and_then(|p| p.pod_namespace.as_deref()),
                        pmeta.map(|p| p.host_pid),
                        pmeta.map(|p| p.comm.as_str()),
                        k,
                        proto,
                        "outbound",
                        if matched_sock.is_some() {
                            "retained"
                        } else {
                            "residual"
                        },
                        fd_primary,
                        sock_blob.as_ref().map(|b| &b[..]),
                        local_ep.as_deref(),
                        remote_ep.as_deref(),
                        Some(proto),
                        Option::<String>::None,
                        url_str,
                        Option::<i64>::None,
                        Option::<String>::None,
                        Option::<String>::None,
                        0i64,
                        raw_b.len() as i64,
                        csha.as_ref().map(|h| &h[..]),
                        (!preview_raw.is_empty()).then(|| clean_preview(preview_raw, 800)),
                        v.to_string(),
                    ])?;
                    pending_binds.push((
                        fd_primary,
                        "websocket_or_curl_socket",
                        format!("{k} handle linked via fd={fd_primary:?}"),
                    ));
                }
                "go_exec_cmd" | "rust_process_child" => {
                    if let Some(pipes) = v.get("pipes").and_then(Value::as_array) {
                        for pf in pipes {
                            pending_binds.push((
                                pf.get("fd").and_then(Value::as_i64),
                                "exec_pipe_fd",
                                format!("Subprocess pipe FD ({k})"),
                            ));
                        }
                    } else if fd_primary.is_some() {
                        pending_binds.push((
                            fd_primary,
                            "exec_pipe_fd",
                            format!("Subprocess stdio pipe FD ({k})"),
                        ));
                    }
                }
                _ => {}
            }

            for (f_val, bkind, summary) in pending_binds {
                let (Some(p), Some(f)) = (pmeta, f_val) else {
                    continue;
                };
                let Some(fi) = fd_by_pkey_fd.get(&(p.process_key.clone(), f)) else {
                    continue;
                };
                let sb = fi.sk_addr.map(addr_to_blob);
                let rkind = if fi.sk_addr.is_some() {
                    "socket"
                } else if fi.pipe_addr.is_some() {
                    "pipe"
                } else {
                    fi.kind.as_str()
                };
                let rkey = fi
                    .sk_addr
                    .map(|a| format!("sock:{a:#x}"))
                    .or_else(|| fi.pipe_addr.map(|a| format!("pipe:{a:#x}")))
                    .unwrap_or_else(|| fi.path.clone());
                stmt_bind.execute(params![
                    node_id,
                    tid,
                    p.process_key,
                    rt.runtime,
                    rec.record_id,
                    k,
                    bkind,
                    f,
                    rkind,
                    rkey,
                    sb.as_ref().map(|b| &b[..]),
                    fi.path,
                    local_ep.as_deref(),
                    remote_ep.as_deref(),
                    summary,
                ])?;
                bound_keys.insert((p.process_key.clone(), f));
            }
        }

        let parsed_tls_material: Option<RuntimeTlsMaterial> = rt
            .records
            .iter()
            .find(|r| r.kind == "runtime_tls_material")
            .and_then(|r| serde_json::from_value(r.payload.clone()).ok());
        let decoded_residual_core_recs: Vec<Vec<u8>> = parsed_tls_material
            .as_ref()
            .map(|m| {
                m.residual_records_hex
                    .iter()
                    .filter_map(|h| hex::decode(h).ok())
                    .collect()
            })
            .unwrap_or_default();

        // 5. Go crypto/tls AEAD decryption across rawInput, consumed/unread, kernel skbs, freed SLAB skbs, core records
        for rec in rt.records.iter().filter(|r| r.kind == "go_tls_session") {
            let v = &rec.payload;
            let tls_conn_addr = v
                .get("tls_conn_address")
                .and_then(Value::as_str)
                .map(str::to_string);
            let fd = v.get("fd").and_then(Value::as_i64);
            let v_local = v.get("local_endpoint").and_then(Value::as_str);
            let v_remote = v.get("remote_endpoint").and_then(Value::as_str);
            let fi = pmeta
                .zip(fd)
                .and_then(|(p, f)| fd_by_pkey_fd.get(&(p.process_key.clone(), f)));
            let sk = fi
                .and_then(|f| f.sk_addr)
                .and_then(|a| sock_by_addr.get(&a))
                .map(|&i| &socks[i]);
            let matched = sk
                .filter(|s| {
                    pmeta.is_some_and(|p| s.owner_pids.contains(&p.host_pid))
                        && v_local.is_none_or(|ep| {
                            endpoint_matches(Some(ep), s.src_ip.as_deref(), s.src_port)
                        })
                        && v_remote.is_none_or(|ep| {
                            endpoint_matches(Some(ep), s.dst_ip.as_deref(), s.dst_port)
                        })
                })
                .or_else(|| {
                    let hpid = pmeta.map(|p| p.host_pid)?;
                    let idxs = socks_by_pid.get(&hpid)?;
                    let (le, re) = (v_local?, v_remote?);
                    let mut cands = idxs.iter().map(|&i| &socks[i]).filter(|s| {
                        s.state != "LISTEN"
                            && endpoint_matches(Some(le), s.src_ip.as_deref(), s.src_port)
                            && endpoint_matches(Some(re), s.dst_ip.as_deref(), s.dst_port)
                    });
                    let first = cands.next()?;
                    cands.next().is_none().then_some(first)
                });
            let local_ep = v_local
                .map(str::to_string)
                .or_else(|| matched.and_then(|s| format_ep(s.src_ip.as_deref(), s.src_port)));
            let remote_ep = v_remote
                .map(str::to_string)
                .or_else(|| matched.and_then(|s| format_ep(s.dst_ip.as_deref(), s.dst_port)));
            let peer_pod = find_peer_pod_for_sock(
                matched,
                remote_ep.as_deref(),
                &socks,
                &proc_by_pid,
                &pod_by_uid,
                &ip_to_pod,
            );
            let sni = v.get("server_name").and_then(Value::as_str);
            let alpn = v.get("alpn").and_then(Value::as_str);
            let tls_ver_label = v
                .get("tls_version_label")
                .and_then(Value::as_str)
                .map(str::to_string);
            let cipher_name = v
                .get("cipher_suite_name")
                .and_then(Value::as_str)
                .map(str::to_string);
            let in_state: Option<TlsHalfConnState> = v
                .get("in_cipher")
                .and_then(|c| serde_json::from_value(c.clone()).ok());
            let out_state: Option<TlsHalfConnState> = v
                .get("out_cipher")
                .and_then(|c| serde_json::from_value(c.clone()).ok());

            let mut emits: Vec<DecryptedEmitSpec<'_>> = Vec::new();
            let mut raw_dec_bytes: Vec<u8> = Vec::new();
            let mut raw_dec_seqs: Vec<u64> = Vec::new();
            let mut raw_dec_alg: Option<String> = None;
            let mut raw_dec_ver: Option<String> = None;
            let mut raw_dec_skip = 0usize;
            if let (Some(ist), Some(raw_hex)) = (
                in_state.as_ref(),
                v.get("raw_input_hex").and_then(Value::as_str),
            ) {
                if let Ok(raw_bytes) = hex::decode(raw_hex) {
                    let recs = decrypt_with_any_seq_fallback(
                        ist,
                        &raw_bytes,
                        0,
                        ist.seq.saturating_add(16),
                    );
                    for r in &recs {
                        if r.inner_type == 23 && !r.plaintext.is_empty() {
                            raw_dec_bytes.extend_from_slice(&r.plaintext);
                            raw_dec_seqs.push(r.matched_seq);
                            if raw_dec_alg.is_none() {
                                raw_dec_alg = Some(r.aead_algorithm.clone());
                            }
                            if raw_dec_ver.is_none() {
                                raw_dec_ver = Some(tls_version_label(r.tls_version).to_string());
                            }
                        } else if r.inner_type != 23 {
                            raw_dec_skip += 1;
                        }
                    }
                    aggregate_decrypted_app_records(
                        recs,
                        "inbound",
                        "go_tls_decrypted_raw_input",
                        "retained",
                        Vec::new(),
                        None,
                        &mut emits,
                    );
                }
            }

            let consumed_bytes = v
                .get("consumed_input_hex")
                .and_then(Value::as_str)
                .and_then(|h| hex::decode(h).ok())
                .unwrap_or_default();
            let unread_bytes = v
                .get("unread_input_hex")
                .and_then(Value::as_str)
                .and_then(|h| hex::decode(h).ok())
                .unwrap_or_default();
            if !consumed_bytes.is_empty() {
                let mut combined = consumed_bytes.clone();
                if !unread_bytes.is_empty() {
                    combined.extend_from_slice(&unread_bytes);
                }
                if !raw_dec_bytes.is_empty() {
                    let cl_need =
                        String::from_utf8_lossy(&consumed_bytes)
                            .lines()
                            .find_map(|line| {
                                let (k, v) = line.split_once(':')?;
                                k.trim()
                                    .eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())
                                    .flatten()
                            });
                    let have_body = combined
                        .windows(4)
                        .position(|w| w == b"\r\n\r\n")
                        .map(|p| combined.len().saturating_sub(p + 4))
                        .unwrap_or(0);
                    if cl_need.is_none_or(|need| have_body < need)
                        && !combined
                            .windows(raw_dec_bytes.len().min(24))
                            .any(|w| w == &raw_dec_bytes[..raw_dec_bytes.len().min(24)])
                    {
                        combined.extend_from_slice(&raw_dec_bytes);
                    }
                }
                if !combined.is_empty() {
                    emits.push(DecryptedEmitSpec {
                        direction: "inbound",
                        source_kind: if unread_bytes.is_empty() && raw_dec_bytes.is_empty() {
                            "go_tls_consumed_input"
                        } else {
                            "go_tls_http_reassembled"
                        },
                        temporal_state: if unread_bytes.is_empty() && raw_dec_bytes.is_empty() {
                            "residual"
                        } else {
                            "retained"
                        },
                        plaintext: combined,
                        tag_verified: !raw_dec_seqs.is_empty(),
                        aead_algorithm: raw_dec_alg.or_else(|| cipher_name.clone()),
                        tls_version_label: raw_dec_ver.or_else(|| tls_ver_label.clone()),
                        seqs: raw_dec_seqs,
                        skipped_non_app: raw_dec_skip,
                        skb_addrs: Vec::new(),
                        queue_sock: None,
                    });
                }
            } else if !unread_bytes.is_empty() {
                emits.push(DecryptedEmitSpec {
                    direction: "inbound",
                    source_kind: "go_tls_unread_input",
                    temporal_state: "retained",
                    plaintext: unread_bytes,
                    tag_verified: false,
                    aead_algorithm: cipher_name.clone(),
                    tls_version_label: tls_ver_label.clone(),
                    seqs: Vec::new(),
                    skipped_non_app: 0,
                    skb_addrs: Vec::new(),
                    queue_sock: None,
                });
            }

            if let (Some(ist), Some(sk)) = (in_state.as_ref(), matched) {
                for q_dir in ["receive", "ofo_receive", "backlog_receive"] {
                    if let Some((rx_bytes, skb_addrs)) =
                        skb_streams.get(&(sk.sock_addr, q_dir.to_string()))
                    {
                        let recs = decrypt_with_any_seq_fallback(
                            ist,
                            rx_bytes,
                            0,
                            ist.seq.saturating_add(24),
                        );
                        let filt: Vec<DecryptedTlsRecord> = recs
                            .into_iter()
                            .filter(|r| {
                                r.inner_type != 23
                                    || decrypted_queue_keys.insert((
                                        sk.sock_addr,
                                        q_dir.to_string(),
                                        r.matched_seq,
                                    ))
                            })
                            .collect();
                        aggregate_decrypted_app_records(
                            filt,
                            "inbound",
                            "go_tls_decrypted_skb",
                            "in_progress",
                            skb_addrs.clone(),
                            Some(sk.sock_hex.clone()),
                            &mut emits,
                        );
                    }
                }
                if let Some(net) = kernel_network {
                    for (rskb, is_out) in match_residual_skbs_for_sock(net, sk) {
                        if is_out {
                            continue;
                        }
                        let recs = decrypt_with_any_seq_fallback(
                            ist,
                            &rskb.raw_bytes,
                            0,
                            ist.seq.saturating_add(8),
                        );
                        aggregate_decrypted_app_records(
                            recs,
                            "inbound",
                            "go_tls_decrypted_freed_skb",
                            "residual",
                            vec![rskb.skb_address.clone()],
                            Some(sk.sock_hex.clone()),
                            &mut emits,
                        );
                    }
                }
            }

            if let Some(ist) = in_state.as_ref() {
                for rec_bytes in &decoded_residual_core_recs {
                    let recs =
                        decrypt_with_any_seq_fallback(ist, rec_bytes, 0, ist.seq.saturating_add(8));
                    aggregate_decrypted_app_records(
                        recs,
                        "inbound",
                        "go_tls_decrypted_core_buf",
                        "residual",
                        Vec::new(),
                        matched.map(|s| s.sock_hex.clone()),
                        &mut emits,
                    );
                }
            }

            if let (Some(ost), Some(sk)) = (out_state.as_ref(), matched) {
                let mut probe = ost.clone();
                probe.seq = ost.seq.saturating_sub(1);
                let mut q_targets: Vec<(u64, String, &str, &'static str)> = vec![
                    (
                        sk.sock_addr,
                        sk.sock_hex.clone(),
                        "write",
                        "go_tls_decrypted_skb",
                    ),
                    (
                        sk.sock_addr,
                        sk.sock_hex.clone(),
                        "retransmit",
                        "go_tls_decrypted_rtx_skb",
                    ),
                ];
                for r in gather_peer_socks_for(sk, &socks, &peer_sk_by_addr) {
                    q_targets.push((
                        r.sock_addr,
                        r.sock_hex.clone(),
                        "receive",
                        "go_tls_decrypted_peer_skb",
                    ));
                    q_targets.push((
                        r.sock_addr,
                        r.sock_hex.clone(),
                        "ofo_receive",
                        "go_tls_decrypted_peer_skb",
                    ));
                }
                for (q_sock, q_hex, q_dir, src_kind) in q_targets {
                    if let Some((tx_bytes, skb_addrs)) =
                        skb_streams.get(&(q_sock, q_dir.to_string()))
                    {
                        let recs = decrypt_with_any_seq_fallback(
                            &probe,
                            tx_bytes,
                            0,
                            ost.seq.saturating_add(8),
                        );
                        let filt: Vec<DecryptedTlsRecord> = recs
                            .into_iter()
                            .filter(|r| {
                                r.inner_type != 23
                                    || decrypted_queue_keys.insert((
                                        q_sock,
                                        q_dir.to_string(),
                                        r.matched_seq,
                                    ))
                            })
                            .collect();
                        aggregate_decrypted_app_records(
                            filt,
                            "outbound",
                            src_kind,
                            "in_progress",
                            skb_addrs.clone(),
                            Some(q_hex),
                            &mut emits,
                        );
                    }
                }
                if let Some(net) = kernel_network {
                    for (rskb, is_out) in match_residual_skbs_for_sock(net, sk) {
                        if !is_out {
                            continue;
                        }
                        let recs = decrypt_with_any_seq_fallback(
                            &probe,
                            &rskb.raw_bytes,
                            0,
                            ost.seq.saturating_add(8),
                        );
                        aggregate_decrypted_app_records(
                            recs,
                            "outbound",
                            "go_tls_decrypted_freed_skb",
                            "residual",
                            vec![rskb.skb_address.clone()],
                            Some(sk.sock_hex.clone()),
                            &mut emits,
                        );
                    }
                }
            }

            for spec in emits {
                let pt_sha = hex::encode(Sha256::digest(&spec.plaintext));
                if spec.source_kind == "go_tls_decrypted_core_buf"
                    && emitted_target_plaintexts.contains(&(tid.clone(), pt_sha.clone()))
                {
                    continue;
                }
                let scope_key = spec
                    .queue_sock
                    .clone()
                    .or_else(|| matched.map(|s| s.sock_hex.clone()))
                    .unwrap_or_else(|| format!("target:{tid}"));
                if spec.tag_verified && !emitted_tls_hashes.insert((scope_key, pt_sha.clone())) {
                    continue;
                }
                if spec.tag_verified {
                    emitted_target_plaintexts.insert((tid.clone(), pt_sha));
                }

                let (method_s, uri_s, host_h, status_code, preview_utf8) =
                    format_decrypted_tls_payload(&spec.plaintext, alpn);
                let host_eff = host_h.as_deref().or(sni);
                let corr = extract_correlation_ids(&preview_utf8);
                let eff_ver_label = spec
                    .tls_version_label
                    .as_deref()
                    .or(tls_ver_label.as_deref());
                let detail = json!({
                    "tag_verified": spec.tag_verified,
                    "aead_algorithm": spec.aead_algorithm,
                    "tls_version_label": eff_ver_label,
                    "cipher_suite_name": cipher_name,
                    "server_name": sni,
                    "alpn": alpn,
                    "tls_conn_address": tls_conn_addr,
                    "matched_seqs": spec.seqs,
                    "skipped_non_appdata_records": spec.skipped_non_app,
                    "skb_addresses": spec.skb_addrs,
                    "queue_sock_address": spec.queue_sock,
                    "correlation_ids": corr,
                    "peer_pod_uid": peer_pod.map(|p| p.pod_uid.as_str()),
                    "peer_pod_name": peer_pod.and_then(|p| p.pod_name.as_deref()),
                    "runtime": rt.runtime,
                });
                let csha = blobs.put_bytes(db, &spec.plaintext)?;
                let sock_blob = matched.map(|s| addr_to_blob(s.sock_addr));
                let eff_cipher = cipher_name.as_deref().or(spec.aead_algorithm.as_deref());

                sess_seq += 1;
                stmt_sess.execute(params![
                    format!("sess:{node_id}:{sess_seq}:{}", spec.source_kind),
                    node_id,
                    pmeta.map(|p| p.process_key.as_str()),
                    tid,
                    pmeta.and_then(|p| p.pod_uid.as_deref()),
                    pmeta.and_then(|p| p.pod_name.as_deref()),
                    pmeta.and_then(|p| p.pod_namespace.as_deref()),
                    pmeta.map(|p| p.host_pid),
                    pmeta.map(|p| p.comm.as_str()),
                    spec.source_kind,
                    "tls",
                    spec.direction,
                    spec.temporal_state,
                    fd,
                    sock_blob.as_ref().map(|b| &b[..]),
                    local_ep,
                    remote_ep,
                    method_s,
                    host_eff,
                    uri_s,
                    status_code,
                    sni,
                    eff_cipher,
                    if spec.tag_verified { 1i64 } else { 0i64 },
                    spec.plaintext.len() as i64,
                    &csha[..],
                    preview_utf8,
                    detail.to_string(),
                ])?;

                if let (Some(p), Some(s), Some(f)) = (pmeta, matched, fd) {
                    if !bound_keys.contains(&(p.process_key.clone(), f)) {
                        let sb = addr_to_blob(s.sock_addr);
                        stmt_bind.execute(params![
                            node_id,
                            tid,
                            p.process_key,
                            rt.runtime,
                            rec.record_id,
                            "crypto/tls.Conn",
                            "go_tls_decrypted_socket",
                            f,
                            "socket",
                            format!("sock:{}", s.sock_hex),
                            &sb[..],
                            Option::<String>::None,
                            local_ep,
                            remote_ep,
                            format!(
                                "Decrypted TLS {} payload on fd={f} -> {} ({})",
                                spec.direction, s.sock_hex, spec.source_kind
                            ),
                        ])?;
                        bound_keys.insert((p.process_key.clone(), f));
                    }
                }
            }
        }

        // 6. Multi-runtime key-schedule / ChaCha20 decryption (OpenSSL 3, rustls, Go fallback)
        if let Some(ref mat) = parsed_tls_material {
            let aes_decoded: Vec<(Vec<u8>, Vec<Vec<u8>>)> = mat
                .aes_schedules
                .iter()
                .filter_map(|entry| {
                    let key = hex::decode(&entry.key_hex).ok()?;
                    let nbs: Vec<Vec<u8>> = entry
                        .neighborhoods_hex
                        .iter()
                        .filter_map(|h| hex::decode(h).ok())
                        .collect();
                    (!nbs.is_empty()).then_some((key, nbs))
                })
                .collect();

            if !aes_decoded.is_empty() || !mat.chacha_candidates.is_empty() {
                if let Some(hpid) = pmeta.map(|p| p.host_pid) {
                    if let Some(sock_idxs) = socks_by_pid.get(&hpid) {
                        for &sidx in sock_idxs {
                            let sk = &socks[sidx];
                            if sk.state == "LISTEN" || !sk.protocol.eq_ignore_ascii_case("tcp") {
                                continue;
                            }
                            let fd = pmeta.and_then(|p| {
                                fd_by_pkey_sock
                                    .get(&(p.process_key.clone(), sk.sock_addr))
                                    .copied()
                            });
                            let local_ep = format_ep(sk.src_ip.as_deref(), sk.src_port);
                            let remote_ep = format_ep(sk.dst_ip.as_deref(), sk.dst_port);
                            let peer_pod = find_peer_pod_for_sock(
                                Some(sk),
                                remote_ep.as_deref(),
                                &socks,
                                &proc_by_pid,
                                &pod_by_uid,
                                &ip_to_pod,
                            );

                            let mut emits: Vec<DecryptedEmitSpec<'_>> = Vec::new();
                            let q_checks: [(&str, &str, &str); 5] = [
                                ("receive", "inbound", "runtime_tls_decrypted_skb"),
                                ("ofo_receive", "inbound", "runtime_tls_decrypted_skb"),
                                ("backlog_receive", "inbound", "runtime_tls_decrypted_skb"),
                                ("write", "outbound", "runtime_tls_decrypted_skb"),
                                ("retransmit", "outbound", "runtime_tls_decrypted_rtx_skb"),
                            ];
                            for &(q_dir, flow_dir, src_kind) in &q_checks {
                                if let Some((q_bytes, skb_addrs)) =
                                    skb_streams.get(&(sk.sock_addr, q_dir.to_string()))
                                {
                                    let recs = decrypt_stream_with_material(
                                        &aes_decoded,
                                        &mat.chacha_candidates,
                                        q_bytes,
                                    );
                                    aggregate_decrypted_app_records(
                                        recs,
                                        flow_dir,
                                        src_kind,
                                        "in_progress",
                                        skb_addrs.clone(),
                                        Some(sk.sock_hex.clone()),
                                        &mut emits,
                                    );
                                }
                            }
                            for r in gather_peer_socks_for(sk, &socks, &peer_sk_by_addr) {
                                for q_dir in ["receive", "ofo_receive"] {
                                    if let Some((q_bytes, skb_addrs)) =
                                        skb_streams.get(&(r.sock_addr, q_dir.to_string()))
                                    {
                                        let recs = decrypt_stream_with_material(
                                            &aes_decoded,
                                            &mat.chacha_candidates,
                                            q_bytes,
                                        );
                                        aggregate_decrypted_app_records(
                                            recs,
                                            "outbound",
                                            "runtime_tls_decrypted_peer_skb",
                                            "in_progress",
                                            skb_addrs.clone(),
                                            Some(r.sock_hex.clone()),
                                            &mut emits,
                                        );
                                    }
                                }
                            }
                            if let Some(net) = kernel_network {
                                for (rskb, is_out) in match_residual_skbs_for_sock(net, sk) {
                                    let recs = decrypt_stream_with_material(
                                        &aes_decoded,
                                        &mat.chacha_candidates,
                                        &rskb.raw_bytes,
                                    );
                                    aggregate_decrypted_app_records(
                                        recs,
                                        if is_out { "outbound" } else { "inbound" },
                                        "runtime_tls_decrypted_freed_skb",
                                        "residual",
                                        vec![rskb.skb_address.clone()],
                                        Some(sk.sock_hex.clone()),
                                        &mut emits,
                                    );
                                }
                            }

                            for spec in emits {
                                let pt_sha = hex::encode(Sha256::digest(&spec.plaintext));
                                let scope_key = spec
                                    .queue_sock
                                    .clone()
                                    .unwrap_or_else(|| sk.sock_hex.clone());
                                if !emitted_tls_hashes.insert((scope_key, pt_sha.clone())) {
                                    continue;
                                }
                                emitted_target_plaintexts.insert((tid.clone(), pt_sha));

                                let (method_s, uri_s, host_h, status_code, preview_utf8) =
                                    format_decrypted_tls_payload(&spec.plaintext, None);
                                let corr = extract_correlation_ids(&preview_utf8);
                                let detail = json!({
                                    "tag_verified": true,
                                    "aead_algorithm": spec.aead_algorithm,
                                    "tls_version_label": spec.tls_version_label,
                                    "matched_seqs": spec.seqs,
                                    "skipped_non_appdata_records": spec.skipped_non_app,
                                    "skb_addresses": spec.skb_addrs,
                                    "queue_sock_address": spec.queue_sock,
                                    "correlation_ids": corr,
                                    "peer_pod_uid": peer_pod.map(|p| p.pod_uid.as_str()),
                                    "peer_pod_name": peer_pod.and_then(|p| p.pod_name.as_deref()),
                                    "runtime": rt.runtime,
                                });
                                let csha = blobs.put_bytes(db, &spec.plaintext)?;
                                let sb = addr_to_blob(sk.sock_addr);

                                sess_seq += 1;
                                stmt_sess.execute(params![
                                    format!("sess:{node_id}:{sess_seq}:{}", spec.source_kind),
                                    node_id,
                                    pmeta.map(|p| p.process_key.as_str()),
                                    tid,
                                    pmeta.and_then(|p| p.pod_uid.as_deref()),
                                    pmeta.and_then(|p| p.pod_name.as_deref()),
                                    pmeta.and_then(|p| p.pod_namespace.as_deref()),
                                    pmeta.map(|p| p.host_pid),
                                    pmeta.map(|p| p.comm.as_str()),
                                    spec.source_kind,
                                    "tls",
                                    spec.direction,
                                    spec.temporal_state,
                                    fd,
                                    &sb[..],
                                    local_ep,
                                    remote_ep,
                                    method_s,
                                    host_h,
                                    uri_s,
                                    status_code,
                                    Option::<String>::None,
                                    spec.aead_algorithm,
                                    1i64,
                                    spec.plaintext.len() as i64,
                                    &csha[..],
                                    preview_utf8,
                                    detail.to_string(),
                                ])?;

                                if let (Some(p), Some(f)) = (pmeta, fd) {
                                    if !bound_keys.contains(&(p.process_key.clone(), f)) {
                                        stmt_bind.execute(params![
                                            node_id,
                                            tid,
                                            p.process_key,
                                            rt.runtime,
                                            format!("tls:keyschedule:{}", sk.sock_hex),
                                            "tls_key_schedule",
                                            "runtime_tls_decrypted_socket",
                                            f,
                                            "socket",
                                            format!("sock:{}", sk.sock_hex),
                                            &sb[..],
                                            Option::<String>::None,
                                            local_ep,
                                            remote_ep,
                                            format!(
                                                "Decrypted {} TLS {} payload on fd={f} -> {} ({})",
                                                rt.runtime,
                                                spec.direction,
                                                sk.sock_hex,
                                                spec.source_kind
                                            ),
                                        ])?;
                                        bound_keys.insert((p.process_key.clone(), f));
                                    }
                                }
                            }
                        }
                    }
                }

                // Residual userspace TLS records not already emitted on an owned socket
                for rec_bytes in &decoded_residual_core_recs {
                    let mut core_emits: Vec<DecryptedEmitSpec<'_>> = Vec::new();
                    let recs = decrypt_stream_with_material(
                        &aes_decoded,
                        &mat.chacha_candidates,
                        rec_bytes,
                    );
                    aggregate_decrypted_app_records(
                        recs,
                        "buffer",
                        "runtime_tls_decrypted_core_buf",
                        "residual",
                        Vec::new(),
                        None,
                        &mut core_emits,
                    );
                    for spec in core_emits {
                        let pt_sha = hex::encode(Sha256::digest(&spec.plaintext));
                        if emitted_target_plaintexts.contains(&(tid.clone(), pt_sha.clone())) {
                            continue;
                        }
                        if !emitted_tls_hashes.insert((format!("target:{tid}"), pt_sha.clone())) {
                            continue;
                        }
                        emitted_target_plaintexts.insert((tid.clone(), pt_sha));
                        let (method_s, uri_s, host_h, status_code, preview_utf8) =
                            format_decrypted_tls_payload(&spec.plaintext, None);
                        let corr = extract_correlation_ids(&preview_utf8);
                        let detail = json!({
                            "tag_verified": true,
                            "aead_algorithm": spec.aead_algorithm,
                            "tls_version_label": spec.tls_version_label,
                            "matched_seqs": spec.seqs,
                            "skipped_non_appdata_records": spec.skipped_non_app,
                            "correlation_ids": corr,
                            "runtime": rt.runtime,
                        });
                        let csha = blobs.put_bytes(db, &spec.plaintext)?;
                        sess_seq += 1;
                        stmt_sess.execute(params![
                            format!("sess:{node_id}:{sess_seq}:{}", spec.source_kind),
                            node_id,
                            pmeta.map(|p| p.process_key.as_str()),
                            tid,
                            pmeta.and_then(|p| p.pod_uid.as_deref()),
                            pmeta.and_then(|p| p.pod_name.as_deref()),
                            pmeta.and_then(|p| p.pod_namespace.as_deref()),
                            pmeta.map(|p| p.host_pid),
                            pmeta.map(|p| p.comm.as_str()),
                            spec.source_kind,
                            "tls",
                            spec.direction,
                            spec.temporal_state,
                            Option::<i64>::None,
                            Option::<&[u8]>::None,
                            Option::<String>::None,
                            Option::<String>::None,
                            method_s,
                            host_h,
                            uri_s,
                            status_code,
                            Option::<String>::None,
                            spec.aead_algorithm,
                            1i64,
                            spec.plaintext.len() as i64,
                            &csha[..],
                            preview_utf8,
                            detail.to_string(),
                        ])?;
                    }
                }
            }
        }

        // 7. Go CRI heap objects
        for rec in rt.records.iter().filter(|r| r.kind == "go_cri_object") {
            let v = &rec.payload;
            let cmd_joined = v
                .get("cmd")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(" ")
                })
                .unwrap_or_default();
            let method_s = v
                .get("cri_method_kind")
                .and_then(Value::as_str)
                .or_else(|| v.get("type_name").and_then(Value::as_str));
            let uri_s = v
                .get("container_id")
                .and_then(Value::as_str)
                .or_else(|| v.get("pod_name").and_then(Value::as_str));
            let exit_s = v
                .get("exit_code")
                .and_then(Value::as_i64)
                .map(|c| c.to_string())
                .unwrap_or_else(|| "unobserved".to_string());
            let preview_raw =
                format!(
                "method={} holder={} pod={}/{} container={} cmd=[{}] exit={} stdout={} stderr={}",
                method_s.unwrap_or("-"),
                v.get("holder").and_then(Value::as_str).unwrap_or("-"),
                v.get("pod_namespace").and_then(Value::as_str).unwrap_or("-"),
                v.get("pod_name").and_then(Value::as_str).unwrap_or("-"),
                v.get("container_id").and_then(Value::as_str).unwrap_or("-"),
                cmd_joined,
                exit_s,
                v.get("stdout_preview").and_then(Value::as_str).unwrap_or(""),
                v.get("stderr_preview").and_then(Value::as_str).unwrap_or(""),
            );
            let is_active =
                v.get("record_role").and_then(Value::as_str) == Some("active_server_execsync");
            let fd_val = if is_active {
                v.get("server_fd").and_then(Value::as_i64)
            } else {
                None
            };
            let csha = blobs.put_bytes(db, preview_raw.as_bytes())?;
            sess_seq += 1;
            stmt_sess.execute(params![
                format!("sess:{node_id}:{sess_seq}:go_cri_object"),
                node_id,
                pmeta.map(|p| p.process_key.as_str()),
                tid,
                pmeta.and_then(|p| p.pod_uid.as_deref()),
                pmeta.and_then(|p| p.pod_name.as_deref()),
                pmeta.and_then(|p| p.pod_namespace.as_deref()),
                pmeta.map(|p| p.host_pid),
                pmeta.map(|p| p.comm.as_str()),
                "go_cri_object",
                "cri_grpc",
                "heap_object",
                if is_active { "in_progress" } else { "retained" },
                fd_val,
                Option::<&[u8]>::None,
                v.get("local_endpoint").and_then(Value::as_str),
                v.get("remote_endpoint").and_then(Value::as_str),
                method_s,
                Option::<String>::None,
                uri_s,
                Option::<i64>::None,
                Option::<String>::None,
                Option::<String>::None,
                0i64,
                preview_raw.len() as i64,
                &csha[..],
                clean_preview(&preview_raw, 800),
                v.to_string(),
            ])?;
        }

        // 8. core_scan RW buffer session hits & active workload FDs
        if let Some(ref scan) = rt.core_scan {
            let pid = pmeta.map(|p| p.host_pid);
            let pkey = pmeta.map(|p| p.process_key.as_str());
            let pod_uid = pmeta.and_then(|p| p.pod_uid.clone());
            let pod_name = pmeta.and_then(|p| p.pod_name.clone());
            let pod_ns = pmeta.and_then(|p| p.pod_namespace.clone());
            let pod_ip = pod_uid
                .as_deref()
                .and_then(|u| pod_by_uid.get(u))
                .and_then(|p| p.pod_ip.clone());

            for hit in &scan.session_hits {
                let matched_sock = pid
                    .and_then(|hpid| socks_by_pid.get(&hpid))
                    .and_then(|idxs| {
                        let mut matches = idxs.iter().map(|&i| &socks[i]).filter(|sk| {
                            sk.state != "LISTEN"
                                && hit.preview_utf8.len() >= 16
                                && sock_preview_by_addr
                                    .get(&sk.sock_addr)
                                    .is_some_and(|payload| payload.contains(&hit.preview_utf8))
                        });
                        let first = matches.next()?;
                        matches.next().is_none().then_some(first)
                    });

                let matched_fd = matched_sock.and_then(|sk| {
                    pkey.and_then(|pk| {
                        fd_by_pkey_sock
                            .get(&(pk.to_string(), sk.sock_addr))
                            .copied()
                    })
                });
                let sock_blob = matched_sock.map(|sk| addr_to_blob(sk.sock_addr));
                let local_ep = matched_sock
                    .and_then(|sk| format_ep(sk.src_ip.as_deref(), sk.src_port))
                    .or_else(|| pod_ip.clone());
                let remote_ep =
                    matched_sock.and_then(|sk| format_ep(sk.dst_ip.as_deref(), sk.dst_port));
                let peer_pod = matched_sock
                    .and_then(|sk| sk.dst_ip.as_deref())
                    .and_then(|ip| ip_to_pod.get(ip));
                let raw_bytes = hex::decode(&hit.preview_hex)
                    .unwrap_or_else(|_| hit.preview_utf8.as_bytes().to_vec());
                let csha = (!raw_bytes.is_empty())
                    .then(|| blobs.put_bytes(db, &raw_bytes))
                    .transpose()?;
                let status_code = parse_status_code(hit.method_or_status.as_deref());
                let method = if status_code.is_some() {
                    None
                } else {
                    hit.method_or_status.as_deref()
                };

                if let (Some(pk), Some(fnum), Some(sk)) = (pkey, matched_fd, matched_sock) {
                    let sb = addr_to_blob(sk.sock_addr);
                    stmt_bind.execute(params![
                        node_id,
                        tid,
                        pk,
                        rt.runtime,
                        format!("core_rw:{:#x}", hit.va),
                        format!("session_{}", hit.protocol),
                        "session_socket_match",
                        fnum,
                        "socket",
                        format!("sock:{}", sk.sock_hex),
                        &sb[..],
                        hit.mapping_path,
                        local_ep,
                        remote_ep,
                        format!(
                            "Linked {} {} to socket {:?} (fd={fnum})",
                            hit.protocol, hit.summary, remote_ep
                        ),
                    ])?;
                    bound_keys.insert((pk.to_string(), fnum));
                }

                sess_seq += 1;
                stmt_sess.execute(params![
                    format!("sess:{node_id}:{sess_seq}:core"),
                    node_id,
                    pkey,
                    tid,
                    pod_uid,
                    pod_name,
                    pod_ns,
                    pid,
                    pmeta.map(|p| p.comm.as_str()),
                    "core_rw_buffer",
                    hit.protocol,
                    hit.direction,
                    if matched_sock.is_some() { "retained" } else { "residual" },
                    matched_fd,
                    sock_blob.as_ref().map(|b| &b[..]),
                    local_ep,
                    remote_ep,
                    method,
                    hit.host_header,
                    hit.path_or_uri,
                    status_code,
                    Option::<String>::None,
                    Option::<String>::None,
                    0i64,
                    hit.byte_length as i64,
                    csha.as_ref().map(|h| &h[..]),
                    clean_preview(&hit.preview_utf8, 800),
                    json!({
                        "summary": hit.summary,
                        "mapping": hit.mapping_path,
                        "va": (hit.va != 0).then(|| format!("{:#x}", hit.va)),
                        "correlation_ids": hit.correlation_ids,
                        "peer_pod_uid": peer_pod.map(|p| p.pod_uid.as_str()),
                        "peer_pod_name": peer_pod.and_then(|p| p.pod_name.as_deref()),
                        "socket_attribution": if matched_sock.is_some() { "unique_queue_payload_match" } else { "unresolved" },
                    })
                    .to_string(),
                ])?;
            }

            // Bind active non-pseudo workload FDs for runtime targets
            if let Some(pm) = pmeta {
                if let Some(fd_list) = fds_by_pkey.get(&pm.process_key) {
                    for fdi in fd_list {
                        if bound_keys.contains(&(pm.process_key.clone(), fdi.fd)) {
                            continue;
                        }
                        let is_pipe = fdi.pipe_addr.is_some()
                            || fdi.path.starts_with("pipe:")
                            || fdi.kind.eq_ignore_ascii_case("pipe");
                        if fdi.sk_addr.is_none()
                            && !is_pipe
                            && !is_interesting_workload_artifact_path(&fdi.path)
                        {
                            continue;
                        }
                        let sb = fdi.sk_addr.map(addr_to_blob);
                        let (bkind, rkind, rkey) = if let Some(sa) = fdi.sk_addr {
                            ("process_socket_fd", "socket", format!("sock:{sa:#x}"))
                        } else if let Some(pa) = fdi.pipe_addr {
                            ("process_pipe_fd", "pipe", format!("pipe:{pa:#x}"))
                        } else {
                            ("process_data_fd", fdi.kind.as_str(), fdi.path.clone())
                        };
                        stmt_bind.execute(params![
                            node_id,
                            tid,
                            pm.process_key,
                            rt.runtime,
                            format!("fd:{}:{}", pm.process_key, fdi.fd),
                            "kernel_fd",
                            bkind,
                            fdi.fd,
                            rkind,
                            rkey,
                            sb.as_ref().map(|b| &b[..]),
                            fdi.path,
                            Option::<String>::None,
                            Option::<String>::None,
                            format!(
                                "Active runtime process {} holds FD {} -> {}",
                                pm.comm, fdi.fd, fdi.path
                            ),
                        ])?;
                        bound_keys.insert((pm.process_key.clone(), fdi.fd));
                    }
                }
            }
        }
    }

    // 9. Kernel TLS (kTLS) decryption
    if let Some(net) = kernel_network {
        for ktls in &net.ktls_sessions {
            let Some(sa) = parse_hex_addr(&ktls.sock_address) else {
                continue;
            };
            let Some(&sidx) = sock_by_addr.get(&sa) else {
                continue;
            };
            let sk = &socks[sidx];
            let pmeta = sk.owner_pids.iter().find_map(|pid| proc_by_pid.get(pid));
            let pod = pmeta
                .and_then(|p| p.pod_uid.as_deref())
                .and_then(|u| pod_by_uid.get(u))
                .or_else(|| sk.netns_inum.and_then(|ni| netns_to_pod.get(&ni)))
                .or_else(|| sk.src_ip.as_deref().and_then(|ip| ip_to_pod.get(ip)));
            let fd = pmeta.and_then(|pm| {
                fd_by_pkey_sock
                    .get(&(pm.process_key.clone(), sk.sock_addr))
                    .copied()
            });
            let local_ep = format_ep(sk.src_ip.as_deref(), sk.src_port);
            let remote_ep = format_ep(sk.dst_ip.as_deref(), sk.dst_port);
            let peer_pod = find_peer_pod_for_sock(
                Some(sk),
                remote_ep.as_deref(),
                &socks,
                &proc_by_pid,
                &pod_by_uid,
                &ip_to_pod,
            );
            let ktls_ver_label = tls_version_label(ktls.tls_version).to_string();
            let mut emits: Vec<DecryptedEmitSpec<'_>> = Vec::new();

            if let Some(ref rx_st) = ktls.rx_state {
                for q_dir in ["receive", "ofo_receive", "backlog_receive"] {
                    if let Some((q_bytes, skb_addrs)) =
                        skb_streams.get(&(sk.sock_addr, q_dir.to_string()))
                    {
                        let recs = decrypt_with_any_seq_fallback(
                            rx_st,
                            q_bytes,
                            0,
                            rx_st.seq.saturating_add(24),
                        );
                        aggregate_decrypted_app_records(
                            recs,
                            "inbound",
                            "ktls_decrypted_skb",
                            "in_progress",
                            skb_addrs.clone(),
                            Some(sk.sock_hex.clone()),
                            &mut emits,
                        );
                    }
                }
                for (rskb, is_out) in match_residual_skbs_for_sock(net, sk) {
                    if is_out {
                        continue;
                    }
                    let recs = decrypt_with_any_seq_fallback(
                        rx_st,
                        &rskb.raw_bytes,
                        0,
                        rx_st.seq.saturating_add(8),
                    );
                    aggregate_decrypted_app_records(
                        recs,
                        "inbound",
                        "ktls_decrypted_freed_skb",
                        "residual",
                        vec![rskb.skb_address.clone()],
                        Some(sk.sock_hex.clone()),
                        &mut emits,
                    );
                }
            }

            if let Some(ref tx_st) = ktls.tx_state {
                let mut probe = tx_st.clone();
                probe.seq = tx_st.seq.saturating_sub(1);
                for (q_dir, src_kind) in [
                    ("write", "ktls_decrypted_skb"),
                    ("retransmit", "ktls_decrypted_rtx_skb"),
                ] {
                    if let Some((q_bytes, skb_addrs)) =
                        skb_streams.get(&(sk.sock_addr, q_dir.to_string()))
                    {
                        let recs = decrypt_with_any_seq_fallback(
                            &probe,
                            q_bytes,
                            0,
                            tx_st.seq.saturating_add(8),
                        );
                        aggregate_decrypted_app_records(
                            recs,
                            "outbound",
                            src_kind,
                            "in_progress",
                            skb_addrs.clone(),
                            Some(sk.sock_hex.clone()),
                            &mut emits,
                        );
                    }
                }
                for r in gather_peer_socks_for(sk, &socks, &peer_sk_by_addr) {
                    if let Some((q_bytes, skb_addrs)) =
                        skb_streams.get(&(r.sock_addr, "receive".to_string()))
                    {
                        let recs = decrypt_with_any_seq_fallback(
                            &probe,
                            q_bytes,
                            0,
                            tx_st.seq.saturating_add(8),
                        );
                        aggregate_decrypted_app_records(
                            recs,
                            "outbound",
                            "ktls_decrypted_peer_skb",
                            "in_progress",
                            skb_addrs.clone(),
                            Some(r.sock_hex.clone()),
                            &mut emits,
                        );
                    }
                }
                for (rskb, is_out) in match_residual_skbs_for_sock(net, sk) {
                    if !is_out {
                        continue;
                    }
                    let recs = decrypt_with_any_seq_fallback(
                        &probe,
                        &rskb.raw_bytes,
                        0,
                        tx_st.seq.saturating_add(8),
                    );
                    aggregate_decrypted_app_records(
                        recs,
                        "outbound",
                        "ktls_decrypted_freed_skb",
                        "residual",
                        vec![rskb.skb_address.clone()],
                        Some(sk.sock_hex.clone()),
                        &mut emits,
                    );
                }
            }

            for spec in emits {
                let pt_sha = hex::encode(Sha256::digest(&spec.plaintext));
                let scope_key = spec
                    .queue_sock
                    .clone()
                    .unwrap_or_else(|| sk.sock_hex.clone());
                if !emitted_tls_hashes.insert((scope_key, pt_sha.clone())) {
                    continue;
                }
                if let Some(t) = pmeta.and_then(|p| p.target_id.as_ref()) {
                    emitted_target_plaintexts.insert((t.clone(), pt_sha));
                }
                let (method_s, uri_s, host_h, status_code, preview_utf8) =
                    format_decrypted_tls_payload(&spec.plaintext, None);
                let corr = extract_correlation_ids(&preview_utf8);
                let detail = json!({
                    "tag_verified": true,
                    "aead_algorithm": spec.aead_algorithm,
                    "tls_version_label": spec.tls_version_label.as_deref().unwrap_or(&ktls_ver_label),
                    "matched_seqs": spec.seqs,
                    "skipped_non_appdata_records": spec.skipped_non_app,
                    "skb_addresses": spec.skb_addrs,
                    "queue_sock_address": spec.queue_sock,
                    "correlation_ids": corr,
                    "peer_pod_uid": peer_pod.map(|p| p.pod_uid.as_str()),
                    "peer_pod_name": peer_pod.and_then(|p| p.pod_name.as_deref()),
                    "runtime": "kernel_ktls",
                });
                let csha = blobs.put_bytes(db, &spec.plaintext)?;
                let sb = addr_to_blob(sk.sock_addr);
                sess_seq += 1;
                stmt_sess.execute(params![
                    format!("sess:{node_id}:{sess_seq}:{}", spec.source_kind),
                    node_id,
                    pmeta.map(|p| p.process_key.as_str()),
                    pmeta.and_then(|p| p.target_id.as_deref()),
                    pod.map(|p| p.pod_uid.as_str())
                        .or_else(|| pmeta.and_then(|p| p.pod_uid.as_deref())),
                    pod.and_then(|p| p.pod_name.as_deref())
                        .or_else(|| pmeta.and_then(|p| p.pod_name.as_deref())),
                    pod.and_then(|p| p.pod_namespace.as_deref())
                        .or_else(|| pmeta.and_then(|p| p.pod_namespace.as_deref())),
                    pmeta.map(|p| p.host_pid),
                    pmeta.map(|p| p.comm.as_str()),
                    spec.source_kind,
                    "tls",
                    spec.direction,
                    spec.temporal_state,
                    fd,
                    &sb[..],
                    local_ep,
                    remote_ep,
                    method_s,
                    host_h,
                    uri_s,
                    status_code,
                    Option::<String>::None,
                    spec.aead_algorithm,
                    1i64,
                    spec.plaintext.len() as i64,
                    &csha[..],
                    preview_utf8,
                    detail.to_string(),
                ])?;
            }
        }
    }

    // 10. Kernel CRI gRPC/HTTP2 wire messages -> `sessions`
    if let Some(net) = kernel_network {
        let sock_rec_by_addr: HashMap<u64, &KernelSocketRecord> = net
            .sockets
            .iter()
            .filter_map(|r| parse_hex_addr(&r.sock_address).map(|a| (a, r)))
            .collect();
        for sp in &net.socket_payloads {
            if sp.cri_messages.is_empty() {
                continue;
            }
            let sa_opt = parse_hex_addr(&sp.sock_address);
            let sock_rec = sa_opt.and_then(|a| sock_rec_by_addr.get(&a).copied());
            let sk = sa_opt
                .and_then(|a| sock_by_addr.get(&a))
                .map(|&i| &socks[i]);
            let owner_pid = sk
                .and_then(|s| s.owner_pids.first().copied())
                .or_else(|| sock_rec.and_then(|r| r.owner_pids.first().copied()));
            let pmeta = owner_pid.and_then(|pid| proc_by_pid.get(&pid));
            let fd_num = pmeta
                .zip(sa_opt)
                .and_then(|(pm, sa)| fd_by_pkey_sock.get(&(pm.process_key.clone(), sa)).copied());
            let unix_path = sock_rec
                .and_then(|r| r.unix_path.as_deref())
                .or_else(|| sk.and_then(|s| s.unix_path.as_deref()));
            let pod = pmeta
                .and_then(|p| p.pod_uid.as_deref())
                .and_then(|u| pod_by_uid.get(u));
            let sb = sa_opt.map(addr_to_blob);
            for (idx, msg) in sp.cri_messages.iter().enumerate() {
                let target_pod_uid = normalize_pod_uid(msg.pod_uid.as_deref());
                let exit_text = if msg.exit_code_wire_present {
                    format!("exit_code={}", msg.exit_code.unwrap_or(0))
                } else {
                    "exit_code=absent_on_wire".to_string()
                };
                let preview = format!(
                    "dir={} method={} path={} container={} pod={}/{} cmd=[{}] {} stdout={} stderr={}",
                    msg.direction_hint,
                    msg.method.as_deref().unwrap_or("-"),
                    msg.http2_path.as_deref().unwrap_or("-"),
                    msg.container_id.as_deref().unwrap_or("-"),
                    msg.pod_namespace.as_deref().unwrap_or("-"),
                    msg.pod_name.as_deref().unwrap_or("-"),
                    msg.cmd.join(" "),
                    exit_text,
                    msg.stdout_preview.as_deref().unwrap_or(""),
                    msg.stderr_preview.as_deref().unwrap_or(""),
                );
                let detail = json!({
                    "cri_wire": msg,
                    "sock_address": sp.sock_address,
                    "unix_path": unix_path,
                    "peer_sk_address": sock_rec.and_then(|r| r.peer_sk_address.as_deref()),
                    "skb_address": sp.skb_address,
                    "skb_direction": sp.direction,
                    "target_pod_uid": target_pod_uid,
                    "target_pod_name": msg.pod_name,
                    "msg_index": idx,
                });
                let csha = if !sp.raw_bytes.is_empty() {
                    Some(blobs.put_bytes(db, &sp.raw_bytes)?)
                } else {
                    Some(blobs.put_bytes(db, preview.as_bytes())?)
                };
                sess_seq += 1;
                stmt_sess.execute(params![
                    format!("sess:{node_id}:{sess_seq}:kernel_cri_skb"),
                    node_id,
                    pmeta.map(|p| p.process_key.as_str()),
                    pmeta.and_then(|p| p.target_id.as_deref()),
                    pod.map(|p| p.pod_uid.as_str())
                        .or_else(|| pmeta.and_then(|p| p.pod_uid.as_deref())),
                    pod.and_then(|p| p.pod_name.as_deref())
                        .or_else(|| pmeta.and_then(|p| p.pod_name.as_deref())),
                    pod.and_then(|p| p.pod_namespace.as_deref())
                        .or_else(|| pmeta.and_then(|p| p.pod_namespace.as_deref())),
                    owner_pid,
                    pmeta.map(|p| p.comm.as_str()),
                    "kernel_cri_skb",
                    "cri_grpc",
                    msg.direction_hint,
                    "in_progress",
                    fd_num,
                    sb.as_ref().map(|b| &b[..]),
                    unix_path,
                    Option::<String>::None,
                    msg.method.as_deref().or(msg.grpc_status.as_deref()),
                    Option::<String>::None,
                    msg.http2_path.as_deref(),
                    Option::<i64>::None,
                    Option::<String>::None,
                    Option::<String>::None,
                    0i64,
                    sp.bytes_len,
                    csha.as_ref().map(|h| &h[..]),
                    clean_preview(&preview, 800),
                    detail.to_string(),
                ])?;
            }
        }
    }

    // 11. Plaintext kernel socket queue payloads -> `sessions`
    for sk in &socks {
        let Some(prev) = sock_preview_by_addr.get(&sk.sock_addr) else {
            continue;
        };
        if prev.trim().is_empty() {
            continue;
        }
        let pmeta = sk.owner_pids.iter().find_map(|pid| proc_by_pid.get(pid));
        let pod = pmeta
            .and_then(|p| p.pod_uid.as_deref())
            .and_then(|u| pod_by_uid.get(u))
            .or_else(|| sk.netns_inum.and_then(|ni| netns_to_pod.get(&ni)))
            .or_else(|| sk.src_ip.as_deref().and_then(|ip| ip_to_pod.get(ip)));
        let peer_pod = sk.dst_ip.as_deref().and_then(|ip| ip_to_pod.get(ip));
        let fd_num = pmeta.and_then(|pm| {
            fd_by_pkey_sock
                .get(&(pm.process_key.clone(), sk.sock_addr))
                .copied()
        });
        let (proto, dir, method, uri, host, status_code) = classify_text_session(prev);
        let corr = extract_correlation_ids(prev);
        let raw_b = raw_socket_bytes_by_addr
            .get(&sk.sock_addr)
            .filter(|b| !b.is_empty())
            .cloned()
            .unwrap_or_else(|| prev.as_bytes().to_vec());
        let csha = blobs.put_bytes(db, &raw_b)?;
        let sb = addr_to_blob(sk.sock_addr);

        sess_seq += 1;
        stmt_sess.execute(params![
            format!("sess:{node_id}:{sess_seq}:kqueue"),
            node_id,
            pmeta.map(|p| p.process_key.as_str()),
            pmeta.and_then(|p| p.target_id.as_deref()),
            pod.map(|p| p.pod_uid.as_str())
                .or_else(|| pmeta.and_then(|p| p.pod_uid.as_deref())),
            pod.and_then(|p| p.pod_name.as_deref())
                .or_else(|| pmeta.and_then(|p| p.pod_name.as_deref())),
            pod.and_then(|p| p.pod_namespace.as_deref())
                .or_else(|| pmeta.and_then(|p| p.pod_namespace.as_deref())),
            pmeta.map(|p| p.host_pid),
            pmeta.map(|p| p.comm.as_str()),
            "kernel_socket_queue",
            proto,
            dir,
            "in_progress",
            fd_num,
            &sb[..],
            format_ep(sk.src_ip.as_deref(), sk.src_port).or_else(|| sk.unix_path.clone()),
            format_ep(sk.dst_ip.as_deref(), sk.dst_port),
            method,
            host,
            uri,
            status_code,
            Option::<String>::None,
            Option::<String>::None,
            0i64,
            raw_b.len() as i64,
            &csha[..],
            clean_preview(prev, 800),
            json!({
                "tcp_state": sk.state,
                "correlation_ids": corr,
                "peer_pod_uid": peer_pod.map(|p| p.pod_uid.as_str()),
                "peer_pod_name": peer_pod.and_then(|p| p.pod_name.as_deref()),
            })
            .to_string(),
        ])?;
    }

    // 12. Kernel syscall buffers -> `sessions` (for HTTP/JSON/text protocol buffers in flight)
    {
        let mut s = db.prepare(
            "SELECT process_key, tid, fd, direction, byte_length, content_sha256, preview_text
             FROM data_buffers
             WHERE node_id = ?1 AND buffer_kind = 'syscall_buf' AND preview_text IS NOT NULL",
        )?;
        #[allow(clippy::type_complexity)]
        let rows: Vec<(
            Option<String>,
            Option<i64>,
            Option<i64>,
            String,
            i64,
            Option<Vec<u8>>,
            String,
        )> = s
            .query_map([node_id], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                ))
            })?
            .collect::<rusqlite::Result<_>>()?;
        for (pk_opt, tid_num, fd_num, bdir, blen, csha, prev) in rows {
            if prev.trim().is_empty() {
                continue;
            }
            let pk = pk_opt.as_deref();
            let pmeta = pk.and_then(|k| proc_by_pkey.get(k));
            let sk_addr = pk
                .zip(fd_num)
                .and_then(|(k, f)| fd_by_pkey_fd.get(&(k.to_string(), f)))
                .and_then(|fi| fi.sk_addr);
            let sock = sk_addr
                .and_then(|sa| sock_by_addr.get(&sa))
                .map(|&i| &socks[i]);
            let peer_pod = sock
                .and_then(|sk| sk.dst_ip.as_deref())
                .and_then(|ip| ip_to_pod.get(ip));
            let (proto, dir_cls, method, uri, host, status_code) = classify_text_session(&prev);
            let dir = if dir_cls != "unknown" {
                dir_cls
            } else {
                bdir.as_str()
            };
            let corr = extract_correlation_ids(&prev);
            let sb = sk_addr.map(addr_to_blob);
            sess_seq += 1;
            stmt_sess.execute(params![
                format!("sess:{node_id}:{sess_seq}:ksys"),
                node_id,
                pk,
                pmeta.and_then(|p| p.target_id.as_deref()),
                pmeta.and_then(|p| p.pod_uid.as_deref()),
                pmeta.and_then(|p| p.pod_name.as_deref()),
                pmeta.and_then(|p| p.pod_namespace.as_deref()),
                pmeta.map(|p| p.host_pid),
                pmeta.map(|p| p.comm.as_str()),
                "kernel_syscall_buffer",
                proto,
                dir,
                "in_progress",
                fd_num,
                sb.as_ref().map(|b| &b[..]),
                sock.and_then(|sk| format_ep(sk.src_ip.as_deref(), sk.src_port)),
                sock.and_then(|sk| format_ep(sk.dst_ip.as_deref(), sk.dst_port)),
                method,
                host,
                uri,
                status_code,
                Option::<String>::None,
                Option::<String>::None,
                0i64,
                blen,
                csha.as_deref(),
                clean_preview(&prev, 800),
                json!({
                    "tid": tid_num,
                    "direction": bdir,
                    "correlation_ids": corr,
                    "peer_pod_uid": peer_pod.map(|p| p.pod_uid.as_str()),
                    "peer_pod_name": peer_pod.and_then(|p| p.pod_name.as_deref()),
                })
                .to_string(),
            ])?;
        }
    }

    Ok(())
}

// =============================================================================
// Symmetric AEAD Decryption (Single-node & Cluster-wide)
// =============================================================================

fn decode_exact_hex_sym_key(raw: &str, key_ctx: bool) -> Option<Vec<u8>> {
    let trimmed = raw.trim();
    let hex_body = if let Some(rest) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        rest
    } else if key_ctx {
        trimmed
    } else {
        return None;
    };
    if !matches!(hex_body.len(), 32 | 48 | 64) || !hex_body.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let bytes = hex::decode(hex_body).ok()?;
    if bytes.iter().all(|&b| b == 0) || bytes.windows(2).all(|w| w[0] == w[1]) {
        return None;
    }
    Some(bytes)
}

fn is_sym_key_field(name: &str) -> bool {
    let l = name.to_ascii_lowercase();
    [
        "key", "aes", "cipher", "gcm", "chacha", "secret", "seed", "dek", "kek",
    ]
    .iter()
    .any(|t| l.contains(t))
        && !l.contains("public")
        && !l.contains("pubkey")
        && !l.contains("keyid")
        && !l.contains("key_id")
}

fn is_aes_sched_field(name: &str, type_hint: &str) -> bool {
    let ln = name.to_ascii_lowercase();
    let lt = type_hint.to_ascii_lowercase();
    (ln == "enc" || ln == "dec" || ln == "ek" || ln == "dk" || ln.contains("schedule"))
        && (lt.contains("aes") || lt.contains("cipher") || lt.contains("block"))
}

fn extract_aes_sched_words_u32(v: &Value) -> Option<Vec<u32>> {
    match v {
        Value::String(s) => {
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
        Value::Array(arr) if matches!(arr.len(), 44 | 52 | 60) => arr
            .iter()
            .map(|x| x.as_u64().and_then(|n| u32::try_from(n).ok()))
            .collect(),
        Value::Array(arr) if matches!(arr.len(), 176 | 208 | 240) => {
            let bytes: Vec<u8> = arr
                .iter()
                .map(|x| x.as_u64().and_then(|n| u8::try_from(n).ok()))
                .collect::<Option<Vec<u8>>>()?;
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

fn extract_sym_keys_and_frames_from_json(
    val: &Value,
    type_hint: &str,
    label_hint: &str,
    key_ctx: bool,
    keys_out: &mut Vec<(Vec<u8>, String)>,
    frames_out: &mut Vec<(Vec<u8>, String)>,
) {
    match val {
        Value::String(s) => {
            if let Some(k) = decode_exact_hex_sym_key(s, key_ctx) {
                keys_out.push((k, label_hint.to_string()));
            }
            if let Some(hex_body) = s
                .trim()
                .strip_prefix("0x")
                .or_else(|| s.trim().strip_prefix("0X"))
            {
                if hex_body.len() >= 56
                    && hex_body.len() <= 8 * 1024 * 1024
                    && hex_body.len() % 2 == 0
                    && hex_body.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    if let Ok(raw) = hex::decode(hex_body) {
                        if raw.len() >= 28 {
                            frames_out.push((raw, label_hint.to_string()));
                        }
                    }
                }
            }
        }
        Value::Array(arr) => {
            if key_ctx && matches!(arr.len(), 16 | 24 | 32) {
                if let Some(bytes) = arr
                    .iter()
                    .map(|x| x.as_u64().and_then(|n| u8::try_from(n).ok()))
                    .collect::<Option<Vec<u8>>>()
                {
                    if !bytes.iter().all(|&b| b == 0) {
                        keys_out.push((bytes, label_hint.to_string()));
                        return;
                    }
                }
            }
            if arr.len() >= 28 && arr.len() <= 262_144 && arr.first().is_some_and(Value::is_u64) {
                if let Some(bytes) = arr
                    .iter()
                    .map(|x| x.as_u64().and_then(|n| u8::try_from(n).ok()))
                    .collect::<Option<Vec<u8>>>()
                {
                    frames_out.push((bytes, label_hint.to_string()));
                    return;
                }
            }
            for (idx, item) in arr.iter().enumerate() {
                if idx >= 128 {
                    break;
                }
                extract_sym_keys_and_frames_from_json(
                    item,
                    type_hint,
                    &format!("{label_hint}[{idx}]"),
                    key_ctx,
                    keys_out,
                    frames_out,
                );
            }
        }
        Value::Object(map) => {
            let nested_type = map
                .get("type_name")
                .or_else(|| map.get("type"))
                .and_then(Value::as_str)
                .unwrap_or(type_hint);
            if let Some(Value::Array(scheds)) = map.get("aes_schedules") {
                for (si, entry) in scheds.iter().enumerate() {
                    if let Some(khex) = entry.get("key_hex").and_then(Value::as_str) {
                        if let Some(k) = decode_exact_hex_sym_key(khex, true) {
                            keys_out.push((k, format!("{label_hint}.aes_schedule[{si}]")));
                        }
                    }
                }
            }
            if let Some(Value::Array(cands)) = map.get("chacha_candidates") {
                for (ci, entry) in cands.iter().enumerate() {
                    if let Some(khex) = entry.get("key_hex").and_then(Value::as_str) {
                        if let Some(k) = decode_exact_hex_sym_key(khex, true) {
                            keys_out.push((k, format!("{label_hint}.chacha[{ci}]")));
                        }
                    } else if let Some(Value::Array(bytes)) = entry.get("key") {
                        if bytes.len() == 32 {
                            if let Some(raw) = bytes
                                .iter()
                                .map(|x| x.as_u64().and_then(|n| u8::try_from(n).ok()))
                                .collect::<Option<Vec<u8>>>()
                            {
                                keys_out.push((raw, format!("{label_hint}.chacha[{ci}]")));
                            }
                        }
                    }
                }
            }
            for (k, v) in map {
                if k == "aes_schedules" || k == "chacha_candidates" || k == "residual_records_hex" {
                    continue;
                }
                let child_label = if label_hint.is_empty() {
                    k.clone()
                } else {
                    format!("{label_hint}.{k}")
                };
                if is_aes_sched_field(k, nested_type) {
                    if let Some(words) = extract_aes_sched_words_u32(v) {
                        let nk = match words.len() {
                            44 => 4,
                            52 => 6,
                            60 => 8,
                            _ => 0,
                        };
                        if nk > 0 {
                            let mk =
                                if k.eq_ignore_ascii_case("dec") || k.eq_ignore_ascii_case("dk") {
                                    invert_aes_dec_schedule_to_master_key(&words, nk)
                                } else {
                                    invert_aes_round_words_to_master_key(&words, 0, nk)
                                };
                            if let Some(bytes) = mk {
                                if !bytes.iter().all(|&b| b == 0) {
                                    keys_out.push((
                                        bytes,
                                        format!("{child_label}.inverted_master_key"),
                                    ));
                                }
                            }
                        }
                    }
                    continue;
                }
                let next_ctx = key_ctx || is_sym_key_field(k) || is_sym_key_field(nested_type);
                extract_sym_keys_and_frames_from_json(
                    v,
                    nested_type,
                    &child_label,
                    next_ctx,
                    keys_out,
                    frames_out,
                );
            }
        }
        _ => {}
    }
}

fn try_aead_decrypt_blob_any_cipher_prepared(
    key: &[u8],
    prepared_gcm: Option<&AesGcmPreparedKey>,
    raw: &[u8],
) -> Vec<VerifiedSymmetricPlaintext> {
    if raw.len() < 28 {
        return Vec::new();
    }
    let ciphers: &[SymmetricCipherKind] = match key.len() {
        16 => &[SymmetricCipherKind::Aes128Gcm],
        24 => &[SymmetricCipherKind::Aes192Gcm],
        32 => &[
            SymmetricCipherKind::Aes256Gcm,
            SymmetricCipherKind::ChaCha20Poly1305,
            SymmetricCipherKind::XChaCha20Poly1305,
            SymmetricCipherKind::XSalsa20Poly1305,
            SymmetricCipherKind::Fernet,
        ],
        _ => return Vec::new(),
    };
    let mut hits = Vec::new();
    for &cipher in ciphers {
        if let Some(res) = try_decrypt_aead_blob_with_prepared_key(key, prepared_gcm, cipher, raw) {
            if res.tag_verified {
                hits.push(res);
                return hits;
            }
        }
    }
    for big_endian in [true, false] {
        let mut off = 0usize;
        let mut seq_hits = Vec::new();
        while off + 4 + 28 <= raw.len() {
            let flen = if big_endian {
                u32::from_be_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]]) as usize
            } else {
                u32::from_le_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]]) as usize
            };
            if flen < 28 || off + 4 + flen > raw.len() {
                break;
            }
            let slice = &raw[off + 4..off + 4 + flen];
            let mut matched = false;
            for &cipher in ciphers {
                if let Some(mut res) =
                    try_decrypt_aead_blob_with_prepared_key(key, prepared_gcm, cipher, slice)
                {
                    if res.tag_verified {
                        res.layout = if big_endian {
                            format!("u32be_stream:{}", res.layout)
                        } else {
                            format!("u32le_stream:{}", res.layout)
                        };
                        seq_hits.push(res);
                        matched = true;
                        break;
                    }
                }
            }
            if !matched {
                break;
            }
            off += 4 + flen;
        }
        if !seq_hits.is_empty() {
            return seq_hits;
        }
    }
    hits
}

#[derive(Clone)]
struct AeadKeyCandidate {
    key: Vec<u8>,
    prepared_gcm: Option<std::sync::Arc<AesGcmPreparedKey>>,
    label: String,
    pod_uid: Option<String>,
    host_pid: Option<i64>,
    paired_ivs_16: Vec<[u8; 16]>,
    paired_nonces_12: Vec<(u32, [u8; 12])>,
}

fn order_aead_keys_for_scope<'a>(
    keys: &'a [AeadKeyCandidate],
    pod_uid: Option<&str>,
    host_pid: Option<i64>,
    peer_pods: &HashMap<String, HashSet<String>>,
) -> Vec<&'a AeadKeyCandidate> {
    let mut ranked: Vec<(u8, &'a AeadKeyCandidate)> = keys
        .iter()
        .map(|k| {
            let tier = if host_pid.is_some() && k.host_pid == host_pid {
                0
            } else if pod_uid.is_some() && k.pod_uid.as_deref() == pod_uid {
                1
            } else if pod_uid.is_some_and(|u| {
                peer_pods
                    .get(u)
                    .zip(k.pod_uid.as_deref())
                    .is_some_and(|(set, ku)| set.contains(ku))
            }) {
                2
            } else {
                3
            };
            (tier, k)
        })
        .collect();
    ranked.sort_by_key(|(tier, _)| *tier);
    ranked.into_iter().map(|(_, k)| k).collect()
}

/// Intra-node verified symmetric AEAD decryption for `drift_files` (page cache + PodDump core
/// verified buffer carving) and socket/syscall/runtime frames (`sessions`), storing all plaintext
/// bytes directly into `content_blobs`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn populate_symmetric_aead_decryption_v13(
    db: &Connection,
    blobs: &mut BlobWriter,
    node_id: &str,
    kernel_report: &KernelAnalysisReport,
    pod_targets: &[PodTarget],
    runtime_results: &[TargetAnalysisResult],
    skip_aead_core_scan: bool,
) -> Result<()> {
    let (
        pod_by_uid,
        ip_to_pod_info,
        _netns_to_pod,
        proc_by_pid,
        proc_by_pkey,
        proc_by_target,
        _verified_tids,
        _fds_by_pkey,
        fd_by_pkey_sock,
        _fd_by_pkey_fd,
        _socks,
        _socks_by_pid,
        _sock_by_addr,
    ) = load_node_context(db, node_id)?;

    let ip_to_pod: HashMap<String, String> = ip_to_pod_info
        .into_iter()
        .map(|(ip, info)| (ip, info.pod_uid))
        .collect();

    let mut peer_pods: HashMap<String, HashSet<String>> = HashMap::new();
    for sr in &kernel_report.network.sockets {
        let src_u = normalize_ip(sr.src_ip.as_deref()).and_then(|ip| ip_to_pod.get(&ip));
        let dst_u = normalize_ip(sr.dst_ip.as_deref()).and_then(|ip| ip_to_pod.get(&ip));
        if let (Some(su), Some(du)) = (src_u, dst_u) {
            if su != du {
                peer_pods.entry(su.clone()).or_default().insert(du.clone());
                peer_pods.entry(du.clone()).or_default().insert(su.clone());
            }
        }
    }

    let mut keys: Vec<AeadKeyCandidate> = Vec::new();
    let mut key_idx_by_bytes: HashMap<Vec<u8>, usize> = HashMap::new();
    let mut push_key_with_ctx = |raw_key: Vec<u8>,
                                 label: String,
                                 pod_uid: Option<String>,
                                 host_pid: Option<i64>,
                                 ivs_16: &[[u8; 16]],
                                 nonces_12: &[(u32, [u8; 12])]| {
        if !matches!(raw_key.len(), 16 | 24 | 32) {
            return;
        }
        let idx = if let Some(&existing) = key_idx_by_bytes.get(&raw_key) {
            existing
        } else {
            let new_idx = keys.len();
            let prepared_gcm = AesGcmPreparedKey::new(&raw_key).map(std::sync::Arc::new);
            key_idx_by_bytes.insert(raw_key.clone(), new_idx);
            keys.push(AeadKeyCandidate {
                key: raw_key,
                prepared_gcm,
                label,
                pod_uid,
                host_pid,
                paired_ivs_16: Vec::new(),
                paired_nonces_12: Vec::new(),
            });
            new_idx
        };
        let entry = &mut keys[idx];
        for iv in ivs_16 {
            if entry.paired_ivs_16.len() < 16 && !entry.paired_ivs_16.contains(iv) {
                entry.paired_ivs_16.push(*iv);
            }
        }
        for n in nonces_12 {
            if entry.paired_nonces_12.len() < 16 && !entry.paired_nonces_12.contains(n) {
                entry.paired_nonces_12.push(*n);
            }
        }
    };

    #[derive(Clone)]
    struct RuntimeFrameCand {
        raw: Vec<u8>,
        label: String,
        target_id: String,
        pod_uid: Option<String>,
        host_pid: Option<i64>,
        process_key: Option<String>,
        comm: Option<String>,
        pod_name: Option<String>,
        pod_ns: Option<String>,
        fd: Option<i64>,
        local_ep: Option<String>,
        remote_ep: Option<String>,
    }
    let mut runtime_frames: Vec<RuntimeFrameCand> = Vec::new();
    let mut seen_runtime_frame_keys: HashSet<(Option<String>, Option<i64>, [u8; 32])> =
        HashSet::new();

    for rt in runtime_results {
        let pmeta = proc_by_target.get(&rt.target_id);
        let puid = pmeta.and_then(|p| p.pod_uid.clone());
        let hpid = pmeta.map(|p| p.host_pid);
        let pkey = pmeta.map(|p| p.process_key.clone());
        let comm = pmeta.map(|p| p.comm.clone());
        let pname = pmeta.and_then(|p| p.pod_name.clone());
        let pns = pmeta.and_then(|p| p.pod_namespace.clone());

        let mut rt_conn_hint: Option<(Option<i64>, Option<String>, Option<String>)> = None;
        for rec in &rt.records {
            let (fd, _, laddr, raddr) = extract_runtime_handle_fields(&rec.payload);
            if fd.is_some() && (laddr.is_some() || raddr.is_some()) {
                rt_conn_hint = Some((fd, laddr, raddr));
                break;
            }
        }

        let mut root_by_obj: HashMap<&str, String> = HashMap::new();
        for root in &rt.runtime_roots {
            if let Some(ref oid) = root.target_object_id {
                let rname = root.root_name.as_deref().unwrap_or(root.kind.as_str());
                root_by_obj
                    .entry(oid.as_str())
                    .or_insert_with(|| format!("{}:{rname}", root.kind));
            }
        }
        let rec_by_id: HashMap<&str, &kkrow_runtime::EvidenceRecordItem> = rt
            .records
            .iter()
            .map(|r| (r.record_id.as_str(), r))
            .collect();
        let mut visited_rec_ids: HashSet<&str> = HashSet::new();

        for obj in &rt.runtime_objects {
            if let Some(rec) = rec_by_id.get(obj.object_id.as_str()) {
                visited_rec_ids.insert(rec.record_id.as_str());
                let base = root_by_obj
                    .get(obj.object_id.as_str())
                    .map(|r| format!("{} ({r})", obj.type_name))
                    .unwrap_or_else(|| obj.type_name.clone());
                let mut found_k = Vec::new();
                let mut found_f = Vec::new();
                extract_sym_keys_and_frames_from_json(
                    &rec.payload,
                    &obj.type_name,
                    &base,
                    is_sym_key_field(&obj.type_name),
                    &mut found_k,
                    &mut found_f,
                );
                for (k, lbl) in found_k {
                    push_key_with_ctx(k, lbl, puid.clone(), hpid, &[], &[]);
                }
                for (fr, lbl) in found_f {
                    let digest: [u8; 32] = Sha256::digest(&fr).into();
                    if seen_runtime_frame_keys.insert((puid.clone(), hpid, digest)) {
                        runtime_frames.push(RuntimeFrameCand {
                            raw: fr,
                            label: lbl,
                            target_id: rt.target_id.clone(),
                            pod_uid: puid.clone(),
                            host_pid: hpid,
                            process_key: pkey.clone(),
                            comm: comm.clone(),
                            pod_name: pname.clone(),
                            pod_ns: pns.clone(),
                            fd: rt_conn_hint.as_ref().and_then(|c| c.0),
                            local_ep: rt_conn_hint.as_ref().and_then(|c| c.1.clone()),
                            remote_ep: rt_conn_hint.as_ref().and_then(|c| c.2.clone()),
                        });
                    }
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
            if rec.kind == "runtime_tls_material" {
                if let Some(scheds) = rec.payload.get("aes_schedules").and_then(Value::as_array) {
                    for (si, entry) in scheds.iter().enumerate() {
                        if let Some(khex) = entry.get("key_hex").and_then(Value::as_str) {
                            if let Some(k) = decode_exact_hex_sym_key(khex, true) {
                                let ivs: Vec<[u8; 16]> = entry
                                    .get("iv_candidates_hex")
                                    .and_then(Value::as_array)
                                    .map(|arr| {
                                        arr.iter()
                                            .filter_map(|x| x.as_str())
                                            .filter_map(|h| hex::decode(h).ok())
                                            .filter_map(|b| <[u8; 16]>::try_from(b).ok())
                                            .collect()
                                    })
                                    .unwrap_or_default();
                                push_key_with_ctx(
                                    k,
                                    format!("{}.aes_schedule[{si}]", rec.kind),
                                    puid.clone(),
                                    hpid,
                                    &ivs,
                                    &[],
                                );
                            }
                        }
                    }
                }
                if let Some(cands) = rec
                    .payload
                    .get("chacha_candidates")
                    .and_then(Value::as_array)
                {
                    for (ci, entry) in cands.iter().enumerate() {
                        let k_opt = entry
                            .get("key_hex")
                            .and_then(Value::as_str)
                            .and_then(|h| decode_exact_hex_sym_key(h, true))
                            .or_else(|| {
                                entry.get("key").and_then(Value::as_array).and_then(|arr| {
                                    (arr.len() == 32)
                                        .then(|| {
                                            arr.iter()
                                                .map(|x| {
                                                    x.as_u64().and_then(|n| u8::try_from(n).ok())
                                                })
                                                .collect::<Option<Vec<u8>>>()
                                        })
                                        .flatten()
                                })
                            });
                        let n_opt = entry
                            .get("nonce_sample")
                            .and_then(Value::as_array)
                            .and_then(|arr| {
                                (arr.len() == 12)
                                    .then(|| {
                                        arr.iter()
                                            .map(|x| x.as_u64().and_then(|n| u8::try_from(n).ok()))
                                            .collect::<Option<Vec<u8>>>()
                                    })
                                    .flatten()
                            })
                            .and_then(|b| <[u8; 12]>::try_from(b).ok());
                        if let Some(k) = k_opt {
                            let ns = n_opt.map(|n| vec![(0u32, n)]).unwrap_or_default();
                            push_key_with_ctx(
                                k,
                                format!("{}.chacha[{ci}]", rec.kind),
                                puid.clone(),
                                hpid,
                                &[],
                                &ns,
                            );
                        }
                    }
                }
            } else if rec.kind == "go_cipher_context" {
                let ivs: Vec<[u8; 16]> = rec
                    .payload
                    .get("iv_hex")
                    .and_then(Value::as_str)
                    .and_then(|h| hex::decode(h).ok())
                    .and_then(|b| <[u8; 16]>::try_from(b).ok())
                    .into_iter()
                    .collect();
                if let Some(karr) = rec.payload.get("keys_hex").and_then(Value::as_array) {
                    for (ki, kv) in karr.iter().enumerate() {
                        if let Some(kh) = kv.as_str() {
                            if let Some(kb) = decode_exact_hex_sym_key(kh, true) {
                                push_key_with_ctx(
                                    kb,
                                    format!("go_cipher_context.key[{ki}]"),
                                    puid.clone(),
                                    hpid,
                                    &ivs,
                                    &[],
                                );
                            }
                        }
                    }
                }
            }
            if visited_rec_ids.contains(rec.record_id.as_str()) {
                continue;
            }
            let mut found_k = Vec::new();
            let mut found_f = Vec::new();
            extract_sym_keys_and_frames_from_json(
                &rec.payload,
                &rec.kind,
                &rec.kind,
                false,
                &mut found_k,
                &mut found_f,
            );
            for (k, lbl) in found_k {
                push_key_with_ctx(k, lbl, puid.clone(), hpid, &[], &[]);
            }
            for (fr, lbl) in found_f {
                let digest: [u8; 32] = Sha256::digest(&fr).into();
                if seen_runtime_frame_keys.insert((puid.clone(), hpid, digest)) {
                    runtime_frames.push(RuntimeFrameCand {
                        raw: fr,
                        label: lbl,
                        target_id: rt.target_id.clone(),
                        pod_uid: puid.clone(),
                        host_pid: hpid,
                        process_key: pkey.clone(),
                        comm: comm.clone(),
                        pod_name: pname.clone(),
                        pod_ns: pns.clone(),
                        fd: rt_conn_hint.as_ref().and_then(|c| c.0),
                        local_ep: rt_conn_hint.as_ref().and_then(|c| c.1.clone()),
                        remote_ep: rt_conn_hint.as_ref().and_then(|c| c.2.clone()),
                    });
                }
            }
        }
    }

    // Pull symmetric keys & passphrases from v13 `secrets`
    let mut passphrases: Vec<String> = Vec::new();
    let mut seen_passphrases: HashSet<String> = HashSet::new();
    {
        let mut s =
            db.prepare("SELECT secret_kind, key_or_label, raw_value, origin_pod_uid FROM secrets")?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let skind: String = r.get(0)?;
            let lbl: String = r.get(1)?;
            let raw: String = r.get(2)?;
            let puid = normalize_pod_uid(r.get::<_, Option<String>>(3)?.as_deref());
            if skind == "symmetric_key" || raw.starts_with("0x") {
                if let Some(bytes) = decode_exact_hex_sym_key(&raw, true) {
                    push_key_with_ctx(bytes, lbl, puid, None, &[], &[]);
                    continue;
                }
            }
            let trimmed = raw.trim();
            if trimmed.len() == 44 {
                if let Some(bytes) = decode_base64_flex(trimmed) {
                    if bytes.len() == 32 {
                        push_key_with_ctx(
                            bytes,
                            format!("{lbl} (fernet)"),
                            puid.clone(),
                            None,
                            &[],
                            &[],
                        );
                    }
                }
            }
            if !trimmed.is_empty()
                && trimmed.len() <= 128
                && !trimmed.starts_with("eyJ")
                && matches!(
                    skind.as_str(),
                    "env_secret"
                        | "runtime_credential"
                        | "bearer_token"
                        | "db_credential"
                        | "cloud_credential"
                )
                && passphrases.len() < 32
                && seen_passphrases.insert(trimmed.to_string())
            {
                passphrases.push(trimmed.to_string());
            }
        }
    }

    if keys.is_empty() && passphrases.is_empty() {
        return Ok(());
    }

    // 1. Trial-decrypt `drift_files` (page cache first, then Pod Core verified buffer carving)
    let prefer_dc = |cur: &&kkrow_kernel::dcache::DcacheFileRecord,
                     cand: &&kkrow_kernel::dcache::DcacheFileRecord| {
        (
            !cand.extents.is_empty(),
            cand.cached_bytes,
            cand.extents.len(),
        ) > (!cur.extents.is_empty(), cur.cached_bytes, cur.extents.len())
    };
    let dcache_by_fid: HashMap<&str, &kkrow_kernel::dcache::DcacheFileRecord> = kernel_report
        .dcache_files
        .iter()
        .map(|d| (d.file_id.as_str(), d))
        .collect();
    let mut dcache_by_path: HashMap<&str, &kkrow_kernel::dcache::DcacheFileRecord> = HashMap::new();
    let mut dcache_extents_by_ino_size: HashMap<
        (&str, i64),
        &kkrow_kernel::dcache::DcacheFileRecord,
    > = HashMap::new();
    for d in &kernel_report.dcache_files {
        dcache_by_path
            .entry(d.path.as_str())
            .and_modify(|cur| {
                if prefer_dc(cur, &d) {
                    *cur = d;
                }
            })
            .or_insert(d);
        if !d.extents.is_empty() && !d.inode_number.is_empty() && d.size_bytes > 0 {
            dcache_extents_by_ino_size
                .entry((d.inode_number.as_str(), d.size_bytes))
                .and_modify(|cur| {
                    if prefer_dc(cur, &d) {
                        *cur = d;
                    }
                })
                .or_insert(d);
        }
    }

    type DriftRow = (
        String,
        Option<String>,
        Option<i64>,
        String,
        Option<String>,
        i64,
        String,
        Option<Vec<u8>>,
        String,
    );
    let drift_rows: Vec<DriftRow> = {
        let mut s = db.prepare(
            "SELECT drift_id, pod_uid, host_pid, path, file_id, size_bytes, backing_source, content_sha256, basis_json
             FROM drift_files
             WHERE node_id = ?1 AND decrypted_sha256 IS NULL
             ORDER BY CASE
                 WHEN backing_source LIKE '%open_fd%' THEN 0
                 WHEN backing_source LIKE '%dcache%' THEN 1
                 ELSE 2
             END, size_bytes ASC, drift_id ASC",
        )?;
        let rows = s.query_map([node_id], |r| {
            Ok((
                r.get(0)?,
                normalize_pod_uid(r.get::<_, Option<String>>(1)?.as_deref()),
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
                r.get(7)?,
                r.get(8)?,
            ))
        })?;
        rows.collect::<rusqlite::Result<_>>()?
    };

    let mut stmt_upd_drift = db.prepare_cached(
        "UPDATE drift_files
         SET decrypted_sha256 = ?2, decrypt_basis = ?3, preview_text = COALESCE(?4, preview_text),
             basis_json = ?5
         WHERE drift_id = ?1",
    )?;
    let mut stmt_upd_drift_full = db.prepare_cached(
        "UPDATE drift_files
         SET recovered_bytes = ?2, sha256 = ?3, content_sha256 = ?4, backing_source = ?5,
             decrypted_sha256 = ?6, decrypt_basis = ?7, preview_text = ?8, basis_json = ?9
         WHERE drift_id = ?1",
    )?;

    type CachedCoreChunks = (std::sync::Arc<ElfCore>, Vec<(u64, Vec<u8>)>);
    let mut core_cache: HashMap<usize, Option<CachedCoreChunks>> = HashMap::new();
    #[derive(Clone)]
    struct CoreCipherOwnedHit {
        ct_sha: String,
        raw_ct: Vec<u8>,
        hits: Vec<VerifiedSymmetricPlaintext>,
        key_bytes: Vec<u8>,
        key_label: String,
        key_pod_uid: Option<String>,
        src_target_id: String,
        src_vaddr: u64,
    }
    const MAX_PASS2_SINGLE_EVAL_BYTES: u64 = 128 * 1024 * 1024;
    const MAX_PASS2_TOTAL_EVAL_BYTES: u64 = 512 * 1024 * 1024;
    #[derive(Clone)]
    enum Pass2MemoEntry {
        Hit(Option<CoreCipherOwnedHit>),
        BudgetExceeded(#[allow(dead_code)] u64),
    }
    let mut pass2_memo: HashMap<(Option<i64>, Option<String>, usize), Pass2MemoEntry> =
        HashMap::new();
    let mut pass2_eval_bytes_used: u64 = 0;

    let extract_nonzero_writable_chunks = |core: &ElfCore| -> Vec<(u64, Vec<u8>)> {
        let mut chunks = Vec::new();
        for seg in &core.segments {
            if (seg.p_flags & 2) == 0 || seg.p_filesz < 16 || seg.p_filesz > 128 * 1024 * 1024 {
                continue;
            }
            let seg_cow: std::borrow::Cow<'_, [u8]> =
                if let Some(s) = core.slice_virt(seg.p_vaddr, seg.p_filesz as usize) {
                    std::borrow::Cow::Borrowed(s)
                } else if let Some(v) = core.read_virt(seg.p_vaddr, seg.p_filesz as usize) {
                    std::borrow::Cow::Owned(v)
                } else {
                    continue;
                };
            let seg_bytes = seg_cow.as_ref();
            let mut pg = 0usize;
            let mut run_start: Option<usize> = None;
            while pg < seg_bytes.len() {
                let page_end = (pg + 4096).min(seg_bytes.len());
                let has_nz = seg_bytes[pg..page_end].iter().any(|&b| b != 0);
                if has_nz {
                    if run_start.is_none() {
                        run_start = Some(pg);
                    }
                } else if let Some(st) = run_start.take() {
                    chunks.push((
                        seg.p_vaddr.saturating_add(st as u64),
                        seg_bytes[st..pg].to_vec(),
                    ));
                }
                pg = page_end;
            }
            if let Some(st) = run_start.take() {
                chunks.push((
                    seg.p_vaddr.saturating_add(st as u64),
                    seg_bytes[st..].to_vec(),
                ));
            }
        }
        chunks
    };

    for (
        drift_id,
        puid,
        hpid,
        path,
        fid,
        drift_size_bytes,
        prev_backing,
        content_sha_opt,
        prev_basis_json,
    ) in drift_rows
    {
        let mut basis_obj: Value =
            serde_json::from_str(&prev_basis_json).unwrap_or_else(|_| json!({}));
        // Skip executable ELF drift files
        if basis_obj
            .get("is_executable")
            .and_then(Value::as_bool)
            .unwrap_or(false)
            || basis_obj
                .get("elf_classification")
                .and_then(Value::as_str)
                .is_some()
        {
            continue;
        }

        // First try stored content_blobs bytes if already recovered
        let mut buf: Vec<u8> = Vec::new();
        let mut contiguous_end = 0usize;
        if let Some(ref csha) = content_sha_opt {
            if let Ok(Some(bytes)) = read_blob_bytes(db, csha) {
                if bytes.len() >= 16 && bytes.len() <= 4 * 1024 * 1024 {
                    contiguous_end = bytes.len();
                    buf = bytes;
                }
            }
        }

        let dc_raw = fid
            .as_deref()
            .and_then(|f| dcache_by_fid.get(f).copied())
            .or_else(|| dcache_by_path.get(path.as_str()).copied());
        let dc = dc_raw.map(|d| {
            if !d.extents.is_empty() {
                d
            } else if !d.inode_number.is_empty() && d.size_bytes > 0 {
                dcache_extents_by_ino_size
                    .get(&(d.inode_number.as_str(), d.size_bytes))
                    .copied()
                    .unwrap_or(d)
            } else {
                d
            }
        });
        if contiguous_end < 16 {
            if let Some(dc) = dc {
                if !dc.extents.is_empty() && dc.size_bytes >= 16 && dc.size_bytes <= 4 * 1024 * 1024
                {
                    let expected = dc.size_bytes as usize;
                    buf = vec![0u8; expected];
                    let mut filled_ranges: Vec<(usize, usize)> = Vec::new();
                    for ext in &dc.extents {
                        if ext.file_offset as usize >= expected || ext.length == 0 {
                            continue;
                        }
                        let rlen = (ext.length as usize).min(expected - ext.file_offset as usize);
                        if let Ok(chunk) =
                            kernel_report.kernel.case.read_physical(ext.phys_addr, rlen)
                        {
                            let start = ext.file_offset as usize;
                            let end = start.saturating_add(chunk.len()).min(expected);
                            let clen = end.saturating_sub(start);
                            if clen > 0 {
                                buf[start..end].copy_from_slice(&chunk[..clen]);
                                filled_ranges.push((start, end));
                            }
                        }
                    }
                    filled_ranges.sort_by_key(|r| r.0);
                    for (s, e) in filled_ranges {
                        if s <= contiguous_end {
                            contiguous_end = contiguous_end.max(e);
                        }
                    }
                }
            }
        }

        let ordered = order_aead_keys_for_scope(&keys, puid.as_deref(), hpid, &peer_pods);
        if contiguous_end < 16 {
            let expected_size = dc
                .map(|d| d.size_bytes)
                .or((drift_size_bytes > 0).then_some(drift_size_bytes))
                .and_then(|s| usize::try_from(s).ok())
                .filter(|&s| (28..=4 * 1024 * 1024).contains(&s));
            let Some(exp_sz) = expected_size else {
                continue;
            };
            if pod_targets.is_empty() {
                continue;
            }
            let scoped_keys: Vec<&AeadKeyCandidate> = ordered
                .iter()
                .copied()
                .filter(|kc| {
                    (hpid.is_some() && kc.host_pid == hpid)
                        || (puid.is_some() && kc.pod_uid == puid)
                })
                .take(16)
                .collect();
            if scoped_keys.is_empty() {
                continue;
            }
            let mut target_indices: Vec<(u8, usize)> = Vec::new();
            for (idx, t) in pod_targets.iter().enumerate() {
                if hpid.is_some() && t.host_pid == hpid.unwrap() {
                    target_indices.push((0, idx));
                } else if puid.is_some() && normalize_pod_uid(t.pod_uid.as_deref()) == puid {
                    target_indices.push((1, idx));
                }
            }
            target_indices.sort_by_key(|&(tier, idx)| (tier, idx));
            if target_indices.is_empty() {
                continue;
            }
            let is_chacha_key = |kc: &AeadKeyCandidate| {
                kc.key.len() == 32 && kc.label.to_ascii_lowercase().contains("chacha")
            };
            let fast_slice_decrypt =
                |slice: &[u8],
                 allow_hdr: bool|
                 -> Option<(Vec<VerifiedSymmetricPlaintext>, usize)> {
                    if slice.len() != exp_sz {
                        return None;
                    }
                    let tail0 = u64::from_le_bytes(slice[exp_sz - 16..exp_sz - 8].try_into().ok()?);
                    let tail1 = u64::from_le_bytes(slice[exp_sz - 8..].try_into().ok()?);
                    if tail0 == 0 && tail1 == 0 {
                        return None;
                    }
                    let head0 = u64::from_le_bytes(slice[..8].try_into().ok()?);
                    let head1 = u64::from_le_bytes(slice[8..16].try_into().ok()?);
                    if head0 == 0 && head1 == 0 {
                        return None;
                    }
                    let u32_be =
                        u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]) as usize;
                    let u32_le =
                        u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]) as usize;
                    let len_prefix_match = u32_be + 4 == exp_sz || u32_le + 4 == exp_sz;
                    for (ki, &kc) in scoped_keys.iter().enumerate() {
                        let gcm_hit = kc
                            .prepared_gcm
                            .as_deref()
                            .is_some_and(|g| g.verify_tag_nonce12(slice));
                        if gcm_hit || (allow_hdr && len_prefix_match) {
                            let hits = try_aead_decrypt_blob_any_cipher_prepared(
                                &kc.key,
                                kc.prepared_gcm.as_deref(),
                                slice,
                            );
                            if !hits.is_empty()
                                && (allow_hdr || hits.iter().all(|h| !h.layout.starts_with("hdr")))
                            {
                                return Some((hits, ki));
                            }
                        } else if len_prefix_match {
                            let hits = try_aead_decrypt_blob_any_cipher_prepared(
                                &kc.key,
                                kc.prepared_gcm.as_deref(),
                                slice,
                            );
                            if !hits.is_empty() && hits.iter().all(|h| !h.layout.starts_with("hdr"))
                            {
                                return Some((hits, ki));
                            }
                        } else if is_chacha_key(kc) {
                            let k32: &[u8; 32] = kc.key.as_slice().try_into().unwrap();
                            let n12: [u8; 12] = slice[..12].try_into().unwrap();
                            if let Some(pt) = chacha20_poly1305_open(k32, &n12, &[], &slice[12..]) {
                                return Some((
                                    vec![VerifiedSymmetricPlaintext {
                                        cipher: "ChaCha20-Poly1305".to_string(),
                                        layout: "nonce12_ct_tag16".to_string(),
                                        nonce: n12,
                                        plaintext: pt,
                                        tag_verified: true,
                                    }],
                                    ki,
                                ));
                            }
                        }
                    }
                    None
                };

            let mut verified_by_sha: HashMap<String, CoreCipherOwnedHit> = HashMap::new();
            for &(_, idx) in &target_indices {
                core_cache.entry(idx).or_insert_with(|| {
                    let t = &pod_targets[idx];
                    ElfCore::open(&t.core_path).ok().map(|core| {
                        let chunks = extract_nonzero_writable_chunks(&core);
                        (std::sync::Arc::new(core), chunks)
                    })
                });
            }

            // Pass 1: slice/string header `(ptr, len == exp_sz)`
            for &(_, idx) in &target_indices {
                let t = &pod_targets[idx];
                let Some((core, chunks)) = core_cache.get(&idx).and_then(|o| o.as_ref()) else {
                    continue;
                };
                let mut ptr_checks = 0usize;
                for (_base_vaddr, seg_bytes) in chunks {
                    let mut off = 0usize;
                    while off + 16 <= seg_bytes.len() && ptr_checks < 4096 {
                        let ptr = u64::from_le_bytes(seg_bytes[off..off + 8].try_into().unwrap());
                        let slen =
                            u64::from_le_bytes(seg_bytes[off + 8..off + 16].try_into().unwrap());
                        if slen == exp_sz as u64 && ptr >= 0x10000 {
                            ptr_checks += 1;
                            if let Some(cand) = core.read_virt(ptr, exp_sz) {
                                if let Some((hits, ki)) = fast_slice_decrypt(&cand, true) {
                                    let kc = scoped_keys[ki];
                                    let sha = hex::encode(Sha256::digest(&cand));
                                    verified_by_sha.entry(sha.clone()).or_insert_with(|| {
                                        CoreCipherOwnedHit {
                                            ct_sha: sha,
                                            raw_ct: cand,
                                            hits,
                                            key_bytes: kc.key.clone(),
                                            key_label: kc.label.clone(),
                                            key_pod_uid: kc.pod_uid.clone(),
                                            src_target_id: t.target_id.clone(),
                                            src_vaddr: ptr,
                                        }
                                    });
                                    if verified_by_sha.len() > 1 {
                                        break;
                                    }
                                }
                            }
                        }
                        off += 8;
                    }
                    if verified_by_sha.len() > 1 {
                        break;
                    }
                }
                if verified_by_sha.len() > 1 {
                    break;
                }
            }

            let skip_residual_cache = prev_backing == "vfs_residual"
                && (path.contains("/gocache/")
                    || path.contains("/go-build")
                    || path.contains("/__pycache__/")
                    || path.ends_with(".pyc")
                    || path.starts_with("/usr/lib/")
                    || path.starts_with("/usr/local/lib/")
                    || path.starts_with("/lib/")
                    || path.contains("/secrets/kubernetes.io/serviceaccount/"));
            let chosen_hit: Option<CoreCipherOwnedHit> = if verified_by_sha.len() == 1 {
                verified_by_sha.into_values().next()
            } else if verified_by_sha.is_empty()
                && exp_sz <= 65_536
                && !skip_aead_core_scan
                && !skip_residual_cache
            {
                let memo_key = (hpid, puid.clone(), exp_sz);
                match pass2_memo.get(&memo_key) {
                    Some(Pass2MemoEntry::Hit(cached)) => cached.clone(),
                    Some(Pass2MemoEntry::BudgetExceeded(_)) => None,
                    None => {
                        let stride = if exp_sz <= 4096 { 8usize } else { 64usize };
                        let total_chunk_bytes: u64 = target_indices
                            .iter()
                            .filter_map(|&(_, idx)| core_cache.get(&idx).and_then(|o| o.as_ref()))
                            .flat_map(|(_, chunks)| chunks.iter().map(|(_, b)| b.len() as u64))
                            .sum();
                        let windows = total_chunk_bytes / (stride as u64);
                        let est_eval_bytes = windows
                            .saturating_mul(exp_sz as u64)
                            .saturating_mul(scoped_keys.len() as u64);
                        if est_eval_bytes > MAX_PASS2_SINGLE_EVAL_BYTES
                            || pass2_eval_bytes_used.saturating_add(est_eval_bytes)
                                > MAX_PASS2_TOTAL_EVAL_BYTES
                        {
                            pass2_memo
                                .insert(memo_key, Pass2MemoEntry::BudgetExceeded(est_eval_bytes));
                            None
                        } else {
                            pass2_eval_bytes_used =
                                pass2_eval_bytes_used.saturating_add(est_eval_bytes);
                            let prepared_list: Vec<Option<&AesGcmPreparedKey>> = scoped_keys
                                .iter()
                                .map(|kc| kc.prepared_gcm.as_deref())
                                .collect();
                            let chacha_flags: Vec<bool> =
                                scoped_keys.iter().map(|kc| is_chacha_key(kc)).collect();
                            let has_tier0 = target_indices.iter().any(|&(tier, _)| tier == 0);
                            let mut scan_map: HashMap<String, CoreCipherOwnedHit> = HashMap::new();
                            for &(tier, idx) in &target_indices {
                                if has_tier0 && tier > 0 && !scan_map.is_empty() {
                                    break;
                                }
                                let t = &pod_targets[idx];
                                let Some((_core, chunks)) =
                                    core_cache.get(&idx).and_then(|o| o.as_ref())
                                else {
                                    continue;
                                };
                                let chunk_hits: Vec<Vec<CoreCipherOwnedHit>> = chunks
                                    .par_iter()
                                    .map(|(base_vaddr, seg_bytes)| {
                                        let mut local = Vec::new();
                                        let mut local_shas: HashSet<String> = HashSet::new();
                                        let mut off = 0usize;
                                        while off + exp_sz <= seg_bytes.len() {
                                            let window = &seg_bytes[off..off + exp_sz];
                                            let tail0 = u64::from_le_bytes(
                                                window[exp_sz - 16..exp_sz - 8]
                                                    .try_into()
                                                    .unwrap(),
                                            );
                                            let tail1 = u64::from_le_bytes(
                                                window[exp_sz - 8..].try_into().unwrap(),
                                            );
                                            if tail0 != 0 || tail1 != 0 {
                                                let head0 = u64::from_le_bytes(
                                                    window[..8].try_into().unwrap(),
                                                );
                                                let head1 = u64::from_le_bytes(
                                                    window[8..16].try_into().unwrap(),
                                                );
                                                if head0 != 0 || head1 != 0 {
                                                    let u32_be = u32::from_be_bytes([
                                                        window[0], window[1], window[2], window[3],
                                                    ])
                                                        as usize;
                                                    let u32_le = u32::from_le_bytes([
                                                        window[0], window[1], window[2], window[3],
                                                    ])
                                                        as usize;
                                                    let len_prefix = u32_be + 4 == exp_sz
                                                        || u32_le + 4 == exp_sz;
                                                    let mut matched = None;
                                                    for (ki, &kc) in scoped_keys.iter().enumerate()
                                                    {
                                                        let gcm_hit = prepared_list[ki]
                                                            .is_some_and(|g| {
                                                                g.verify_tag_nonce12(window)
                                                            });
                                                        if gcm_hit || len_prefix {
                                                            let hits =
                                                                try_aead_decrypt_blob_any_cipher_prepared(
                                                                    &kc.key,
                                                                    prepared_list[ki],
                                                                    window,
                                                                );
                                                            if !hits.is_empty()
                                                                && hits.iter().all(|h| {
                                                                    !h.layout.starts_with("hdr")
                                                                })
                                                            {
                                                                matched = Some((hits, ki));
                                                                break;
                                                            }
                                                        } else if chacha_flags[ki] {
                                                            let k32: &[u8; 32] =
                                                                kc.key.as_slice().try_into().unwrap();
                                                            let n12: [u8; 12] =
                                                                window[..12].try_into().unwrap();
                                                            if let Some(pt) =
                                                                chacha20_poly1305_open(
                                                                    k32,
                                                                    &n12,
                                                                    &[],
                                                                    &window[12..],
                                                                )
                                                            {
                                                                matched = Some((
                                                                    vec![VerifiedSymmetricPlaintext {
                                                                        cipher: "ChaCha20-Poly1305".to_string(),
                                                                        layout: "nonce12_ct_tag16".to_string(),
                                                                        nonce: n12,
                                                                        plaintext: pt,
                                                                        tag_verified: true,
                                                                    }],
                                                                    ki,
                                                                ));
                                                                break;
                                                            }
                                                        }
                                                    }
                                                    if let Some((hits, ki)) = matched {
                                                        let sha = hex::encode(Sha256::digest(window));
                                                        if local_shas.insert(sha.clone()) {
                                                            let kc = scoped_keys[ki];
                                                            local.push(CoreCipherOwnedHit {
                                                                ct_sha: sha,
                                                                raw_ct: window.to_vec(),
                                                                hits,
                                                                key_bytes: kc.key.clone(),
                                                                key_label: kc.label.clone(),
                                                                key_pod_uid: kc.pod_uid.clone(),
                                                                src_target_id: t.target_id.clone(),
                                                                src_vaddr: base_vaddr
                                                                    .saturating_add(off as u64),
                                                            });
                                                            if local_shas.len() > 1 {
                                                                break;
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                            off += stride;
                                        }
                                        local
                                    })
                                    .collect();
                                for vec in chunk_hits {
                                    for hit in vec {
                                        scan_map.entry(hit.ct_sha.clone()).or_insert(hit);
                                    }
                                    if scan_map.len() > 1 {
                                        break;
                                    }
                                }
                                if scan_map.len() > 1 {
                                    break;
                                }
                            }
                            let res = if scan_map.len() == 1 {
                                scan_map.into_values().next()
                            } else {
                                None
                            };
                            pass2_memo.insert(memo_key, Pass2MemoEntry::Hit(res.clone()));
                            res
                        }
                    }
                }
            } else {
                None
            };

            if let Some(CoreCipherOwnedHit {
                ct_sha,
                raw_ct,
                hits,
                key_bytes,
                key_label,
                key_pod_uid,
                src_target_id,
                src_vaddr,
            }) = chosen_hit
            {
                let mut joined_plain = Vec::new();
                for h in &hits {
                    joined_plain.extend_from_slice(&h.plaintext);
                }
                let ct_blob_sha = blobs.put_bytes(db, &raw_ct)?;
                let pt_blob_sha = blobs.put_bytes(db, &joined_plain)?;
                let new_backing = if prev_backing.contains("pod_core_verified_buffer") {
                    prev_backing
                } else {
                    format!("{prev_backing}+pod_core_verified_buffer")
                };
                let prev_utf8 = clean_preview(&String::from_utf8_lossy(&joined_plain), 1200);
                let dec_meta = json!({
                    "status": "tag_verified",
                    "tag_verified": true,
                    "cipher": hits[0].cipher,
                    "layout": hits[0].layout,
                    "nonce_hex": hex::encode(hits[0].nonce),
                    "record_count": hits.len(),
                    "key_label": key_label,
                    "key_sha256_prefix": &hex::encode(Sha256::digest(&key_bytes))[..12],
                    "key_owner_pod_uid": key_pod_uid,
                    "cross_pod_key": key_pod_uid.is_some() && puid.is_some() && key_pod_uid != puid,
                    "ciphertext_source": "pod_core_verified_buffer",
                    "core_target_id": src_target_id,
                    "core_vaddr": format!("{src_vaddr:#x}"),
                    "ciphertext_sha256": ct_sha,
                    "encrypted_bytes": exp_sz,
                    "plaintext_bytes": joined_plain.len(),
                });
                if let Some(m) = basis_obj.as_object_mut() {
                    m.insert("backing_source".to_string(), json!(new_backing));
                    m.insert("decryption".to_string(), dec_meta);
                }
                let decrypt_basis = format!(
                    "tag_verified:{}:{}:{}",
                    hits[0].cipher, hits[0].layout, key_label
                );
                stmt_upd_drift_full.execute(params![
                    drift_id,
                    exp_sz as i64,
                    ct_sha,
                    &ct_blob_sha[..],
                    new_backing,
                    &pt_blob_sha[..],
                    decrypt_basis,
                    prev_utf8,
                    basis_obj.to_string(),
                ])?;
            }
            continue;
        }

        let candidate_slice = &buf[..contiguous_end];
        let mut decrypted_hit = false;
        for kc in &ordered {
            let hits = try_aead_decrypt_blob_any_cipher_prepared(
                &kc.key,
                kc.prepared_gcm.as_deref(),
                candidate_slice,
            );
            if !hits.is_empty() {
                let mut joined_plain = Vec::new();
                for h in &hits {
                    joined_plain.extend_from_slice(&h.plaintext);
                }
                let pt_sha = blobs.put_bytes(db, &joined_plain)?;
                let prev_utf8 = clean_preview(&String::from_utf8_lossy(&joined_plain), 1200);
                let dec_meta = json!({
                    "status": "tag_verified",
                    "tag_verified": true,
                    "cipher": hits[0].cipher,
                    "layout": hits[0].layout,
                    "nonce_hex": hex::encode(hits[0].nonce),
                    "record_count": hits.len(),
                    "key_label": kc.label,
                    "key_sha256_prefix": &hex::encode(Sha256::digest(&kc.key))[..12],
                    "key_owner_pod_uid": kc.pod_uid,
                    "cross_pod_key": kc.pod_uid.is_some() && puid.is_some() && kc.pod_uid != puid,
                    "encrypted_bytes": contiguous_end,
                    "plaintext_bytes": joined_plain.len(),
                });
                if let Some(m) = basis_obj.as_object_mut() {
                    m.insert("decryption".to_string(), dec_meta);
                }
                let decrypt_basis = format!(
                    "tag_verified:{}:{}:{}",
                    hits[0].cipher, hits[0].layout, kc.label
                );
                stmt_upd_drift.execute(params![
                    drift_id,
                    &pt_sha[..],
                    decrypt_basis,
                    prev_utf8,
                    basis_obj.to_string(),
                ])?;
                decrypted_hit = true;
                break;
            }
        }
        if !decrypted_hit {
            for kc in &ordered {
                if let Some(fpt) = try_decrypt_symmetric_blob(
                    &kc.key,
                    &kc.paired_ivs_16,
                    &kc.paired_nonces_12,
                    candidate_slice,
                ) {
                    let pt_sha = blobs.put_bytes(db, &fpt.plaintext)?;
                    let prev_utf8 = clean_preview(&String::from_utf8_lossy(&fpt.plaintext), 1200);
                    let dec_meta = json!({
                        "status": "format_verified",
                        "tag_verified": false,
                        "verification": fpt.verification,
                        "cipher": fpt.cipher,
                        "layout": fpt.layout,
                        "nonce_hex": fpt.iv_or_nonce_hex,
                        "key_label": kc.label,
                        "key_sha256_prefix": &hex::encode(Sha256::digest(&kc.key))[..12],
                        "key_owner_pod_uid": kc.pod_uid,
                        "cross_pod_key": kc.pod_uid.is_some() && puid.is_some() && kc.pod_uid != puid,
                        "encrypted_bytes": contiguous_end,
                        "plaintext_bytes": fpt.plaintext.len(),
                    });
                    if let Some(m) = basis_obj.as_object_mut() {
                        m.insert("decryption".to_string(), dec_meta);
                    }
                    let decrypt_basis =
                        format!("format_verified:{}:{}:{}", fpt.cipher, fpt.layout, kc.label);
                    stmt_upd_drift.execute(params![
                        drift_id,
                        &pt_sha[..],
                        decrypt_basis,
                        prev_utf8,
                        basis_obj.to_string(),
                    ])?;
                    decrypted_hit = true;
                    break;
                }
            }
        }
        if !decrypted_hit && candidate_slice.starts_with(b"Salted__") {
            if let Some((fpt, derived_key)) =
                try_decrypt_openssl_salted_blob(&passphrases, candidate_slice)
            {
                let pt_sha = blobs.put_bytes(db, &fpt.plaintext)?;
                let prev_utf8 = clean_preview(&String::from_utf8_lossy(&fpt.plaintext), 1200);
                let dec_meta = json!({
                    "status": "format_verified",
                    "tag_verified": false,
                    "verification": fpt.verification,
                    "cipher": fpt.cipher,
                    "layout": fpt.layout,
                    "nonce_hex": fpt.iv_or_nonce_hex,
                    "key_label": "openssl_salted_passphrase",
                    "key_sha256_prefix": &hex::encode(Sha256::digest(&derived_key))[..12],
                    "key_owner_pod_uid": puid,
                    "cross_pod_key": false,
                    "encrypted_bytes": contiguous_end,
                    "plaintext_bytes": fpt.plaintext.len(),
                });
                if let Some(m) = basis_obj.as_object_mut() {
                    m.insert("decryption".to_string(), dec_meta);
                }
                let decrypt_basis = format!(
                    "format_verified:{}:{}:openssl_salted",
                    fpt.cipher, fpt.layout
                );
                stmt_upd_drift.execute(params![
                    drift_id,
                    &pt_sha[..],
                    decrypt_basis,
                    prev_utf8,
                    basis_obj.to_string(),
                ])?;
            }
        }
    }

    // 2. Trial-decrypt socket queues, syscall/pipe buffers, and runtime frames into `sessions`
    let mut sess_seq: usize = db
        .query_row(
            "SELECT count(*) FROM sessions WHERE node_id = ?1",
            [node_id],
            |r| r.get::<_, i64>(0),
        )
        .unwrap_or(0) as usize;
    let mut stmt_sess = db.prepare_cached(
        "INSERT OR REPLACE INTO sessions(
            session_id, node_id, process_key, target_id, pod_uid, pod_name, pod_namespace,
            host_pid, comm, source_kind, protocol, direction, temporal_state, fd, sock_addr_be,
            local_endpoint, remote_endpoint, method, host_header, path_or_uri, status_code,
            tls_sni, tls_cipher, decrypted, byte_length, content_sha256, preview_text, detail_json
         ) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15,
            ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28
         )",
    )?;
    let mut seen_aead: HashSet<(Option<String>, String, String)> = HashSet::new();
    let sock_by_addr: HashMap<&str, &KernelSocketRecord> = kernel_report
        .network
        .sockets
        .iter()
        .map(|s| (s.sock_address.as_str(), s))
        .collect();

    #[allow(clippy::too_many_arguments)]
    let mut emit_aead_session = |blobs: &mut BlobWriter,
                                 puid: Option<&str>,
                                 pname: Option<&str>,
                                 pns: Option<&str>,
                                 pkey: Option<&str>,
                                 tid: Option<&str>,
                                 hpid: Option<i64>,
                                 comm: Option<&str>,
                                 direction: &str,
                                 source_kind: &str,
                                 temporal_state: &str,
                                 fd: Option<i64>,
                                 sock_addr: Option<&str>,
                                 local_ep: Option<&str>,
                                 remote_ep: Option<&str>,
                                 kc: &AeadKeyCandidate,
                                 hits: &[VerifiedSymmetricPlaintext],
                                 frame_label: Option<&str>|
     -> Result<()> {
        let mut combined = Vec::new();
        for h in hits {
            combined.extend_from_slice(&h.plaintext);
        }
        let psha = hex::encode(Sha256::digest(&combined));
        if !seen_aead.insert((tid.map(str::to_string), source_kind.to_string(), psha)) {
            return Ok(());
        }
        let (method_s, uri_s, host_h, status_code, prev_utf8) =
            format_decrypted_tls_payload(&combined, None);
        let corr = extract_correlation_ids(&prev_utf8);
        let resolved_pod = puid.and_then(|u| pod_by_uid.get(u));
        let peer_pod = remote_ep
            .and_then(|ep| split_host_port(ep).0)
            .and_then(|ip| ip_to_pod.get(&ip))
            .and_then(|u| pod_by_uid.get(u));
        let eff_pname = pname.or_else(|| resolved_pod.and_then(|p| p.pod_name.as_deref()));
        let eff_pns = pns.or_else(|| resolved_pod.and_then(|p| p.pod_namespace.as_deref()));
        let csha = blobs.put_bytes(db, &combined)?;
        let sb = hex_str_to_blob(sock_addr);
        let detail = json!({
            "tag_verified": true,
            "cipher": hits[0].cipher,
            "layout": hits[0].layout,
            "nonce_hex": hex::encode(hits[0].nonce),
            "record_count": hits.len(),
            "key_label": kc.label,
            "key_sha256_prefix": &hex::encode(Sha256::digest(&kc.key))[..12],
            "key_owner_pod_uid": kc.pod_uid,
            "cross_pod_key": kc.pod_uid.is_some() && puid.is_some() && kc.pod_uid.as_deref() != puid,
            "frame_source": frame_label,
            "correlation_ids": corr,
            "peer_pod_uid": peer_pod.map(|p| p.pod_uid.as_str()),
            "peer_pod_name": peer_pod.and_then(|p| p.pod_name.as_deref()),
        });
        sess_seq += 1;
        stmt_sess.execute(params![
            format!("sess:{node_id}:{sess_seq}:{source_kind}"),
            node_id,
            pkey,
            tid,
            puid,
            eff_pname,
            eff_pns,
            hpid,
            comm,
            source_kind,
            "aead",
            direction,
            temporal_state,
            fd,
            sb.as_ref().map(|b| &b[..]),
            local_ep,
            remote_ep,
            method_s,
            host_h,
            uri_s,
            status_code,
            Option::<String>::None,
            hits[0].cipher,
            1i64,
            combined.len() as i64,
            &csha[..],
            prev_utf8,
            detail.to_string(),
        ])?;
        Ok(())
    };

    // 2a. Socket payloads (parallel AEAD verification, sequential SQLite emission)
    let mut sock_concat: BTreeMap<(String, String), Vec<u8>> = BTreeMap::new();
    for sp in &kernel_report.network.socket_payloads {
        if sp.raw_bytes.is_empty() {
            continue;
        }
        let e = sock_concat
            .entry((sp.sock_address.clone(), sp.direction.clone()))
            .or_default();
        if e.len() < 256 * 1024 {
            let take = (256usize * 1024).saturating_sub(e.len());
            e.extend_from_slice(&sp.raw_bytes[..sp.raw_bytes.len().min(take)]);
        }
    }
    let sock_entries: Vec<((String, String), Vec<u8>)> = sock_concat.into_iter().collect();
    let sock_matches: Vec<(usize, &AeadKeyCandidate, Vec<VerifiedSymmetricPlaintext>)> =
        sock_entries
            .par_iter()
            .enumerate()
            .filter_map(|(idx, ((sa, _dir), bytes))| {
                if bytes.len() < 28 {
                    return None;
                }
                let sk = sock_by_addr.get(sa.as_str()).copied();
                let owner_pid = sk.and_then(|s| s.owner_pids.first().copied());
                let pmeta = owner_pid.and_then(|pid| proc_by_pid.get(&pid));
                let puid = pmeta.and_then(|p| p.pod_uid.as_deref());
                let ordered = order_aead_keys_for_scope(&keys, puid, owner_pid, &peer_pods);
                for kc in ordered {
                    let hits = try_aead_decrypt_blob_any_cipher_prepared(
                        &kc.key,
                        kc.prepared_gcm.as_deref(),
                        bytes,
                    );
                    if !hits.is_empty() {
                        return Some((idx, kc, hits));
                    }
                }
                None
            })
            .collect();
    for (idx, kc, hits) in sock_matches {
        let ((sa, dir), _) = &sock_entries[idx];
        let sk = sock_by_addr.get(sa.as_str()).copied();
        let owner_pid = sk.and_then(|s| s.owner_pids.first().copied());
        let pmeta = owner_pid.and_then(|pid| proc_by_pid.get(&pid));
        let puid = pmeta.and_then(|p| p.pod_uid.as_deref());
        let fd = pmeta
            .zip(parse_hex_addr(sa))
            .and_then(|(p, addr)| fd_by_pkey_sock.get(&(p.process_key.clone(), addr)).copied());
        let local_ep =
            sk.and_then(|s| format_ep(normalize_ip(s.src_ip.as_deref()).as_deref(), s.src_port));
        let remote_ep =
            sk.and_then(|s| format_ep(normalize_ip(s.dst_ip.as_deref()).as_deref(), s.dst_port));
        let flow_dir = match dir.as_str() {
            "write" | "retransmit" | "send" | "peer_receive" => "outbound",
            _ => "inbound",
        };
        emit_aead_session(
            blobs,
            puid,
            pmeta.and_then(|p| p.pod_name.as_deref()),
            pmeta.and_then(|p| p.pod_namespace.as_deref()),
            pmeta.map(|p| p.process_key.as_str()),
            pmeta.and_then(|p| p.target_id.as_deref()),
            owner_pid,
            pmeta.map(|p| p.comm.as_str()),
            flow_dir,
            "aead_socket_queue",
            "in_progress",
            fd,
            Some(sa.as_str()),
            local_ep.as_deref(),
            remote_ep.as_deref(),
            kc,
            &hits,
            Some("socket_queue"),
        )?;
    }

    // 2b. Syscall / Pipe buffers (parallel AEAD verification, sequential SQLite emission)
    let sys_matches: Vec<(usize, &AeadKeyCandidate, Vec<VerifiedSymmetricPlaintext>)> =
        kernel_report
            .syscall_buffers
            .par_iter()
            .enumerate()
            .filter_map(|(idx, sb)| {
                let raw = if !sb.raw_bytes.is_empty() {
                    sb.raw_bytes.clone()
                } else {
                    let rhex = sb.raw_hex.as_ref()?;
                    hex::decode(rhex.trim()).unwrap_or_default()
                };
                if raw.len() < 28 {
                    return None;
                }
                let pmeta = proc_by_pkey
                    .get(&sb.process_key)
                    .or_else(|| proc_by_pid.get(&sb.tid));
                let puid = pmeta.and_then(|p| p.pod_uid.as_deref());
                let hpid = pmeta.map(|p| p.host_pid);
                let ordered = order_aead_keys_for_scope(&keys, puid, hpid, &peer_pods);
                for kc in ordered {
                    let hits = try_aead_decrypt_blob_any_cipher_prepared(
                        &kc.key,
                        kc.prepared_gcm.as_deref(),
                        &raw,
                    );
                    if !hits.is_empty() {
                        return Some((idx, kc, hits));
                    }
                }
                None
            })
            .collect();
    for (idx, kc, hits) in sys_matches {
        let sb = &kernel_report.syscall_buffers[idx];
        let pmeta = proc_by_pkey
            .get(&sb.process_key)
            .or_else(|| proc_by_pid.get(&sb.tid));
        let puid = pmeta.and_then(|p| p.pod_uid.as_deref());
        let hpid = pmeta.map(|p| p.host_pid);
        emit_aead_session(
            blobs,
            puid,
            pmeta.and_then(|p| p.pod_name.as_deref()),
            pmeta.and_then(|p| p.pod_namespace.as_deref()),
            Some(sb.process_key.as_str()),
            pmeta.and_then(|p| p.target_id.as_deref()),
            hpid,
            pmeta.map(|p| p.comm.as_str()),
            sb.direction.as_str(),
            "aead_pipe_buffer",
            "in_progress",
            sb.fd,
            None,
            None,
            None,
            kc,
            &hits,
            Some("pipe_or_syscall_buffer"),
        )?;
    }

    // 2c. Runtime frames (deduplicated + parallel AEAD verification, sequential SQLite emission)
    let rt_matches: Vec<(usize, &AeadKeyCandidate, Vec<VerifiedSymmetricPlaintext>)> =
        runtime_frames
            .par_iter()
            .enumerate()
            .filter_map(|(idx, fr)| {
                if fr.raw.len() < 28 {
                    return None;
                }
                let ordered = order_aead_keys_for_scope(
                    &keys,
                    fr.pod_uid.as_deref(),
                    fr.host_pid,
                    &peer_pods,
                );
                for kc in ordered {
                    let hits = try_aead_decrypt_blob_any_cipher_prepared(
                        &kc.key,
                        kc.prepared_gcm.as_deref(),
                        &fr.raw,
                    );
                    if !hits.is_empty() {
                        return Some((idx, kc, hits));
                    }
                }
                None
            })
            .collect();
    for (idx, kc, hits) in rt_matches {
        let fr = &runtime_frames[idx];
        emit_aead_session(
            blobs,
            fr.pod_uid.as_deref(),
            fr.pod_name.as_deref(),
            fr.pod_ns.as_deref(),
            fr.process_key.as_deref(),
            Some(fr.target_id.as_str()),
            fr.host_pid,
            fr.comm.as_deref(),
            "buffer",
            "aead_runtime_frame",
            "retained",
            fr.fd,
            None,
            fr.local_ep.as_deref(),
            fr.remote_ep.as_deref(),
            kc,
            &hits,
            Some(fr.label.as_str()),
        )?;
    }

    Ok(())
}

/// Cluster-wide cross-node AEAD decryption over ONE unified v13 `analysis.db`.
/// Pulls all symmetric keys across all nodes (`secrets` + `runtime_objects`) and trial-decrypts
/// undecrypted `drift_files`, `sessions`, and runtime frames on peer nodes.
pub(crate) fn populate_cluster_aead_decryption_v13(
    db: &Connection,
    blobs: &mut BlobWriter,
) -> Result<()> {
    let node_count: i64 = db
        .query_row("SELECT count(*) FROM capture_nodes", [], |r| r.get(0))
        .unwrap_or(0);
    if node_count < 2 {
        return Ok(());
    }

    // Build peer pod adjacency from `peer_relations`
    let mut workload_adj: HashMap<String, HashSet<String>> = HashMap::new();
    {
        let mut s = db.prepare(
            "SELECT src_pod_uid, dst_pod_uid FROM peer_relations
             WHERE src_pod_uid IS NOT NULL AND dst_pod_uid IS NOT NULL",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            if let (Some(su), Some(du)) = (
                normalize_pod_uid(r.get::<_, Option<String>>(0)?.as_deref()),
                normalize_pod_uid(r.get::<_, Option<String>>(1)?.as_deref()),
            ) {
                if su != du {
                    workload_adj
                        .entry(su.clone())
                        .or_default()
                        .insert(du.clone());
                    workload_adj.entry(du).or_default().insert(su);
                }
            }
        }
    }

    let mut keys: Vec<AeadKeyCandidate> = Vec::new();
    let mut seen_keys: HashSet<Vec<u8>> = HashSet::new();
    {
        let mut s = db.prepare(
            "SELECT key_or_label, raw_value, origin_pod_uid FROM secrets
             WHERE secret_kind = 'symmetric_key' OR raw_value LIKE '0x%'",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let lbl: String = r.get(0)?;
            let raw: String = r.get(1)?;
            let puid = normalize_pod_uid(r.get::<_, Option<String>>(2)?.as_deref());
            if let Some(bytes) = decode_exact_hex_sym_key(&raw, true) {
                if seen_keys.insert(bytes.clone()) {
                    let prepared_gcm = AesGcmPreparedKey::new(&bytes).map(std::sync::Arc::new);
                    keys.push(AeadKeyCandidate {
                        key: bytes,
                        prepared_gcm,
                        label: lbl,
                        pod_uid: puid,
                        host_pid: None,
                        paired_ivs_16: Vec::new(),
                        paired_nonces_12: Vec::new(),
                    });
                }
            }
        }
    }

    #[derive(Clone)]
    struct ClusterFrameCand {
        node_id: String,
        pod_uid: Option<String>,
        pod_name: Option<String>,
        pod_ns: Option<String>,
        process_key: Option<String>,
        target_id: Option<String>,
        host_pid: Option<i64>,
        comm: Option<String>,
        source_kind: &'static str,
        fd: Option<i64>,
        sock_blob: Option<Vec<u8>>,
        local_ep: Option<String>,
        remote_ep: Option<String>,
        label: Option<String>,
        raw: Vec<u8>,
    }
    type ClusterFrameDedupKey = (String, Option<String>, Option<i64>, [u8; 32]);
    type ClusterExtractedKey = (Vec<u8>, String, Option<String>, Option<i64>);
    let mut frame_cands: Vec<ClusterFrameCand> = Vec::new();
    let mut seen_cluster_frames: HashSet<ClusterFrameDedupKey> = HashSet::new();

    // Scan runtime_objects.fields_json across all nodes in parallel for additional keys & ciphertext frames
    {
        #[allow(clippy::type_complexity)]
        let raw_rows: Vec<(
            String,
            String,
            String,
            String,
            Option<String>,
            Option<i64>,
            Option<String>,
            Option<String>,
            Option<String>,
            Option<String>,
        )> = {
            let mut s = db.prepare(
                "SELECT ro.node_id, ro.target_id, ro.type_name, ro.fields_json,
                        p.process_key, p.host_pid, p.comm, p.pod_uid, p.pod_name, p.pod_namespace
                 FROM runtime_objects ro
                 LEFT JOIN processes p ON p.node_id = ro.node_id AND p.target_id = ro.target_id
                 WHERE ro.fields_json IS NOT NULL AND ro.is_boilerplate = 0",
            )?;
            let mapped = s.query_map([], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    normalize_pod_uid(r.get::<_, Option<String>>(7)?.as_deref()),
                    r.get(8)?,
                    r.get(9)?,
                ))
            })?;
            mapped.collect::<rusqlite::Result<_>>()?
        };

        let extracted: Vec<(Vec<ClusterExtractedKey>, Vec<ClusterFrameCand>)> = raw_rows
            .into_par_iter()
            .filter_map(
                |(nid, tid, tname, fjson, pkey, hpid, comm, puid, pname, pns)| {
                    let val = serde_json::from_str::<Value>(&fjson).ok()?;
                    let mut fk = Vec::new();
                    let mut ff = Vec::new();
                    extract_sym_keys_and_frames_from_json(
                        &val,
                        &tname,
                        &tname,
                        is_sym_key_field(&tname),
                        &mut fk,
                        &mut ff,
                    );
                    if fk.is_empty() && ff.is_empty() {
                        return None;
                    }
                    let ks = fk
                        .into_iter()
                        .map(|(k, lbl)| (k, lbl, puid.clone(), hpid))
                        .collect();
                    let fs = ff
                        .into_iter()
                        .map(|(raw, lbl)| ClusterFrameCand {
                            node_id: nid.clone(),
                            pod_uid: puid.clone(),
                            pod_name: pname.clone(),
                            pod_ns: pns.clone(),
                            process_key: pkey.clone(),
                            target_id: Some(tid.clone()),
                            host_pid: hpid,
                            comm: comm.clone(),
                            source_kind: "aead_cross_node_frame",
                            fd: None,
                            sock_blob: None,
                            local_ep: None,
                            remote_ep: None,
                            label: Some(lbl),
                            raw,
                        })
                        .collect();
                    Some((ks, fs))
                },
            )
            .collect();

        for (ks, fs) in extracted {
            for (k, lbl, puid, hpid) in ks {
                if seen_keys.insert(k.clone()) {
                    let prepared_gcm = AesGcmPreparedKey::new(&k).map(std::sync::Arc::new);
                    keys.push(AeadKeyCandidate {
                        key: k,
                        prepared_gcm,
                        label: lbl,
                        pod_uid: puid,
                        host_pid: hpid,
                        paired_ivs_16: Vec::new(),
                        paired_nonces_12: Vec::new(),
                    });
                }
            }
            for fc in fs {
                let digest: [u8; 32] = Sha256::digest(&fc.raw).into();
                if seen_cluster_frames.insert((
                    fc.node_id.clone(),
                    fc.pod_uid.clone(),
                    fc.host_pid,
                    digest,
                )) {
                    frame_cands.push(fc);
                }
            }
        }
    }

    if keys.is_empty() {
        return Ok(());
    }

    // Undecrypted drift_files across nodes with cross-node keys (parallel verification)
    {
        let mut s = db.prepare(
            "SELECT drift_id, pod_uid, content_sha256, basis_json
             FROM drift_files
             WHERE decrypted_sha256 IS NULL AND content_sha256 IS NOT NULL AND recovered_bytes >= 28",
        )?;
        #[allow(clippy::type_complexity)]
        let rows: Vec<(String, Option<String>, Vec<u8>, String)> = s
            .query_map([], |r| {
                Ok((
                    r.get(0)?,
                    normalize_pod_uid(r.get::<_, Option<String>>(1)?.as_deref()),
                    r.get(2)?,
                    r.get(3)?,
                ))
            })?
            .collect::<rusqlite::Result<_>>()?;
        let drift_inputs: Vec<(String, Option<String>, String, Vec<u8>)> = rows
            .into_iter()
            .filter_map(|(drift_id, puid, csha, bjson)| {
                let raw = read_blob_bytes(db, &csha).ok()??;
                if raw.len() < 28 || raw.len() > 4 * 1024 * 1024 {
                    return None;
                }
                Some((drift_id, puid, bjson, raw))
            })
            .collect();
        let drift_hits: Vec<(usize, &AeadKeyCandidate, Vec<VerifiedSymmetricPlaintext>)> =
            drift_inputs
                .par_iter()
                .enumerate()
                .filter_map(|(idx, (_drift_id, puid, _bjson, raw))| {
                    let ordered =
                        order_aead_keys_for_scope(&keys, puid.as_deref(), None, &workload_adj);
                    for kc in ordered {
                        let hits = try_aead_decrypt_blob_any_cipher_prepared(
                            &kc.key,
                            kc.prepared_gcm.as_deref(),
                            raw,
                        );
                        if !hits.is_empty() {
                            return Some((idx, kc, hits));
                        }
                    }
                    None
                })
                .collect();
        let mut upd = db.prepare_cached(
            "UPDATE drift_files
             SET decrypted_sha256 = ?2, decrypt_basis = ?3, preview_text = COALESCE(?4, preview_text),
                 basis_json = ?5
             WHERE drift_id = ?1",
        )?;
        for (idx, kc, hits) in drift_hits {
            let (drift_id, _puid, bjson, _raw) = &drift_inputs[idx];
            let mut joined = Vec::new();
            for h in &hits {
                joined.extend_from_slice(&h.plaintext);
            }
            let pt_sha = blobs.put_bytes(db, &joined)?;
            let prev = clean_preview(&String::from_utf8_lossy(&joined), 1200);
            let mut bobj: Value = serde_json::from_str(bjson).unwrap_or_else(|_| json!({}));
            if let Some(m) = bobj.as_object_mut() {
                m.insert(
                    "decryption".to_string(),
                    json!({
                        "status": "tag_verified",
                        "tag_verified": true,
                        "cipher": hits[0].cipher,
                        "layout": hits[0].layout,
                        "nonce_hex": hex::encode(hits[0].nonce),
                        "key_label": kc.label,
                        "key_owner_pod_uid": kc.pod_uid,
                        "cross_node_peer_key": true,
                        "plaintext_bytes": joined.len(),
                    }),
                );
            }
            upd.execute(params![
                drift_id,
                &pt_sha[..],
                format!("tag_verified_cross_node:{}:{}", hits[0].cipher, kc.label),
                prev,
                bobj.to_string(),
            ])?;
        }
    }

    // Also include undecrypted non-aead/non-tls sessions with stored blobs >= 28B
    {
        let mut s = db.prepare(
            "SELECT node_id, pod_uid, pod_name, pod_namespace, process_key, target_id, host_pid,
                    comm, fd, sock_addr_be, local_endpoint, remote_endpoint, content_sha256
             FROM sessions
             WHERE decrypted = 0 AND content_sha256 IS NOT NULL AND byte_length >= 28
               AND protocol NOT IN ('aead', 'tls')",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let csha: Vec<u8> = r.get(12)?;
            if let Ok(Some(raw)) = read_blob_bytes(db, &csha) {
                if raw.len() >= 28 {
                    let nid: String = r.get(0)?;
                    let puid = normalize_pod_uid(r.get::<_, Option<String>>(1)?.as_deref());
                    let hpid: Option<i64> = r.get(6)?;
                    let digest: [u8; 32] = Sha256::digest(&raw).into();
                    if seen_cluster_frames.insert((nid.clone(), puid.clone(), hpid, digest)) {
                        frame_cands.push(ClusterFrameCand {
                            node_id: nid,
                            pod_uid: puid,
                            pod_name: r.get(2)?,
                            pod_ns: r.get(3)?,
                            process_key: r.get(4)?,
                            target_id: r.get(5)?,
                            host_pid: hpid,
                            comm: r.get(7)?,
                            source_kind: "aead_cross_node_socket",
                            fd: r.get(8)?,
                            sock_blob: r.get(9)?,
                            local_ep: r.get(10)?,
                            remote_ep: r.get(11)?,
                            label: Some("session_blob".to_string()),
                            raw,
                        });
                    }
                }
            }
        }
    }

    let mut existing_aead_sha: HashSet<(Option<String>, Vec<u8>)> = HashSet::new();
    {
        let mut s = db.prepare(
            "SELECT pod_uid, content_sha256 FROM sessions WHERE decrypted = 1 AND content_sha256 IS NOT NULL",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            existing_aead_sha.insert((
                normalize_pod_uid(r.get::<_, Option<String>>(0)?.as_deref()),
                r.get(1)?,
            ));
        }
    }
    let mut sess_seq: usize = db
        .query_row("SELECT count(*) FROM sessions", [], |r| r.get::<_, i64>(0))
        .unwrap_or(0) as usize;
    let mut stmt_sess = db.prepare_cached(
        "INSERT OR REPLACE INTO sessions(
            session_id, node_id, process_key, target_id, pod_uid, pod_name, pod_namespace,
            host_pid, comm, source_kind, protocol, direction, temporal_state, fd, sock_addr_be,
            local_endpoint, remote_endpoint, method, host_header, path_or_uri, status_code,
            tls_sni, tls_cipher, decrypted, byte_length, content_sha256, preview_text, detail_json
         ) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15,
            ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28
         )",
    )?;

    let cluster_frame_hits: Vec<(usize, &AeadKeyCandidate, Vec<VerifiedSymmetricPlaintext>)> =
        frame_cands
            .par_iter()
            .enumerate()
            .filter_map(|(idx, fc)| {
                let ordered = order_aead_keys_for_scope(
                    &keys,
                    fc.pod_uid.as_deref(),
                    fc.host_pid,
                    &workload_adj,
                );
                for kc in ordered {
                    let hits = try_aead_decrypt_blob_any_cipher_prepared(
                        &kc.key,
                        kc.prepared_gcm.as_deref(),
                        &fc.raw,
                    );
                    if !hits.is_empty() {
                        return Some((idx, kc, hits));
                    }
                }
                None
            })
            .collect();

    for (idx, kc, hits) in cluster_frame_hits {
        let fc = &frame_cands[idx];
        let mut combined = Vec::new();
        for h in &hits {
            combined.extend_from_slice(&h.plaintext);
        }
        let pt_sha = blobs.put_bytes(db, &combined)?;
        if !existing_aead_sha.insert((fc.pod_uid.clone(), pt_sha.to_vec())) {
            continue;
        }
        let (method_s, uri_s, host_h, status_code, prev_utf8) =
            format_decrypted_tls_payload(&combined, None);
        let corr = extract_correlation_ids(&prev_utf8);
        let cross_node = kc.pod_uid.is_some() && fc.pod_uid.is_some() && kc.pod_uid != fc.pod_uid;
        let detail = json!({
            "tag_verified": true,
            "cipher": hits[0].cipher,
            "layout": hits[0].layout,
            "nonce_hex": hex::encode(hits[0].nonce),
            "record_count": hits.len(),
            "key_label": kc.label,
            "key_sha256_prefix": &hex::encode(Sha256::digest(&kc.key))[..12],
            "key_owner_pod_uid": kc.pod_uid,
            "cross_node_peer_key": cross_node,
            "frame_source": fc.label,
            "sock_address": fc.sock_blob.as_deref().and_then(blob_to_hex),
            "correlation_ids": corr,
        });
        sess_seq += 1;
        stmt_sess.execute(params![
            format!("sess:cluster:{sess_seq}:{}", fc.source_kind),
            fc.node_id,
            fc.process_key,
            fc.target_id,
            fc.pod_uid,
            fc.pod_name,
            fc.pod_ns,
            fc.host_pid,
            fc.comm,
            fc.source_kind,
            "aead",
            if cross_node { "cross_node" } else { "buffer" },
            "retained",
            fc.fd,
            fc.sock_blob.as_deref(),
            fc.local_ep,
            fc.remote_ep,
            method_s,
            host_h,
            uri_s,
            status_code,
            Option::<String>::None,
            hits[0].cipher,
            1i64,
            combined.len() as i64,
            &pt_sha[..],
            prev_utf8,
            detail.to_string(),
        ])?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retained_go_request_cannot_bind_to_the_next_requests_socket() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(crate::blob_store::SCHEMA_V13).unwrap();
        db.execute_batch(
            "INSERT INTO analysis_runs(run_id,schema_version,tool_version,mode,started_at,finished_at,overall_status,view_state)
             VALUES ('r',13,'test','single','t','t','complete','building');
             INSERT INTO capture_nodes(node_id,run_id,node_name,boot_id,capture_id,kernel_release,capture_policy,policy_status,overall_status,isf_path)
             VALUES ('n','r','n','b','c','6','full','ok','complete','k');
             INSERT INTO processes(node_id,process_key,lifecycle,target_id,host_pid,comm,starttime_ticks)
             VALUES ('n','p','live','100:123',100,'http',123);
             INSERT INTO sockets(node_id,sock_addr_be,family,protocol,state,src_ip,src_port,dst_ip,dst_port)
             VALUES ('n',X'FFFF000000000001','AF_INET','TCP','ESTABLISHED','10.0.0.1',8080,'10.0.0.2',45000);
             INSERT INTO open_files(node_id,process_key,fd,kind,path,sk_addr_be)
             VALUES ('n','p',5,'socket','socket:[1]',X'FFFF000000000001');
             INSERT INTO socket_owners(node_id,sock_addr_be,process_key,fd,host_pid)
             VALUES ('n',X'FFFF000000000001','p',5,100);"
        ).unwrap();
        let mut rt = TargetAnalysisResult {
            target_id: "100:123".into(),
            runtime: "go".into(),
            ..Default::default()
        };
        for (uri, current, fd) in [
            ("/fast", false, None),
            ("/hold", true, Some(5)),
            ("/partial", true, None),
        ] {
            rt.records.push(kkrow_runtime::EvidenceRecordItem {
                record_id:uri.into(),target_id:rt.target_id.clone(),input_id:"core".into(),kind:"go_http_request".into(),
                detail_file:None,json_pointer:None,payload:json!({
                    "uri":uri, "method":"GET","protocol":"HTTP/1.1","request_state":if current {"current"} else {"not_current"},
                    "fd":fd,"observed_fd":5,"handler_done":!current,"goid":current.then_some(7),
                    "local_endpoint":"10.0.0.1:8080","remote_endpoint":"10.0.0.2:45000","request_remote":"10.0.0.2:45000",
                })
            });
        }
        populate_sessions_and_bindings_v13(&db, &mut BlobWriter::new(), "n", &[rt], None).unwrap();
        for (uri, time, status, fd, goid) in [
            ("/fast", "retained", "not_current", None, None),
            ("/hold", "in_progress", "linked", Some(5), Some(7)),
            ("/partial", "in_progress", "unresolved", None, Some(7)),
        ] {
            let row = db
                .query_row(
                    "SELECT temporal_state,json_extract(detail_json,'$.socket_status'),fd,
                    json_extract(detail_json,'$.goid'),json_extract(detail_json,'$.observed_fd')
                    FROM sessions WHERE source_kind='go_http_request' AND path_or_uri=?1",
                    [uri],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, Option<i64>>(2)?,
                            r.get::<_, Option<i64>>(3)?,
                            r.get::<_, i64>(4)?,
                        ))
                    },
                )
                .unwrap();
            assert_eq!(row, (time.into(), status.into(), fd, goid, 5));
        }
        let bound:Vec<String> = db.prepare("SELECT object_id FROM resource_bindings WHERE binding_kind='go_http_request_socket'")
            .unwrap().query_map([], |r| r.get(0)).unwrap().collect::<rusqlite::Result<_>>().unwrap();
        assert_eq!(bound, ["/hold"]);
    }

    #[test]
    fn extract_runtime_handle_fields_unwraps_interface_and_net_addr() {
        let val = json!({
            "fields": {
                "conn": {
                    "dynamic_type": "*net.TCPConn",
                    "value": {
                        "fields": {
                            "fd": {
                                "fields": {
                                    "pfd": { "fields": { "Sysfd": 7 } },
                                    "laddr": { "dynamic_type": "*net.TCPAddr", "value": { "IP": [10, 244, 0, 5], "Port": 45123 } },
                                    "raddr": { "dynamic_type": "*net.TCPAddr", "value": { "IP": [10, 244, 0, 9], "Port": 8443 } }
                                }
                            }
                        }
                    }
                }
            }
        });
        let (fd, path, laddr, raddr) = extract_runtime_handle_fields(&val);
        assert_eq!(fd, Some(7));
        assert_eq!(path, None);
        assert_eq!(laddr.as_deref(), Some("10.244.0.5:45123"));
        assert_eq!(raddr.as_deref(), Some("10.244.0.9:8443"));
    }
}
