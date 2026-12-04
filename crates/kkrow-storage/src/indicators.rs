//! Local indicator materialization (`indicators` table in Schema v13).
//! Collects locally observed IP, domain, URL, and SHA-256 values during `analyze`.

use anyhow::Result;
use rusqlite::{params, Connection};
use serde::Serialize;
use std::net::{IpAddr, SocketAddr};

fn host_indicator(value: &str) -> Option<(&'static str, String)> {
    let value = value.trim();
    if let Ok(ip) = value.parse::<IpAddr>() {
        return Some(("ip", ip.to_string()));
    }
    if let Ok(socket) = value.parse::<SocketAddr>() {
        return Some(("ip", socket.ip().to_string()));
    }
    if let Some(ip) = value
        .strip_prefix('[')
        .and_then(|v| v.strip_suffix(']'))
        .and_then(|v| v.parse::<std::net::Ipv6Addr>().ok())
    {
        return Some(("ip", ip.to_string()));
    }
    let host = match value.rsplit_once(':') {
        Some((host, port)) if port.parse::<u16>().is_ok() => host,
        _ => value,
    }
    .trim_end_matches('.');
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(("ip", ip.to_string()));
    }
    let label_ok = |label: &str| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    (host.len() <= 253
        && host.contains('.')
        && host.split('.').all(label_ok)
        && host.bytes().any(|b| b.is_ascii_alphabetic()))
    .then(|| ("domain", host.to_ascii_lowercase()))
}

/// Materialize all locally observed indicators into v13 `indicators`.
pub(crate) fn materialize_v13(db: &Connection) -> Result<usize> {
    let mut inserted = 0usize;

    // 1. SHA-256 hashes from recovered drift files.
    let n = db.execute(
        "INSERT INTO indicators(
            indicator_kind, indicator_value, node_id, pod_uid, process_key, host_pid,
            source_table, source_key, file_path, recovered_bytes, size_bytes, hash_coverage
         )
         SELECT 'sha256', lower(sha256), node_id, pod_uid, process_key, host_pid,
                'drift_files', drift_id, path, recovered_bytes, size_bytes,
                CASE WHEN size_bytes > 0 AND recovered_bytes >= size_bytes THEN 'complete' ELSE 'partial' END
         FROM drift_files
         WHERE sha256 IS NOT NULL AND length(sha256) = 64
           AND lower(sha256) NOT GLOB '*[^0-9a-f]*' AND recovered_bytes > 0",
        [],
    )?;
    inserted += n;

    // 2. Remote IPs from kernel sockets (joined to primary owner when available).
    let mut ins_ip = db.prepare_cached(
        "INSERT INTO indicators(
            indicator_kind, indicator_value, node_id, pod_uid, process_key, host_pid,
            source_table, source_key
         ) VALUES ('ip', ?1, ?2, ?3, ?4, ?5, 'sockets', ?6)",
    )?;
    let mut sock_rows = Vec::new();
    {
        let mut stmt = db.prepare(
            "SELECT s.node_id, hex(s.sock_addr_be), s.dst_ip,
                    (SELECT so.pod_uid FROM socket_owners so WHERE so.node_id = s.node_id AND so.sock_addr_be = s.sock_addr_be LIMIT 1),
                    (SELECT so.process_key FROM socket_owners so WHERE so.node_id = s.node_id AND so.sock_addr_be = s.sock_addr_be LIMIT 1),
                    (SELECT so.host_pid FROM socket_owners so WHERE so.node_id = s.node_id AND so.sock_addr_be = s.sock_addr_be LIMIT 1)
             FROM sockets s
             WHERE s.dst_ip IS NOT NULL",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            sock_rows.push((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Option<String>>(3)?,
                r.get::<_, Option<String>>(4)?,
                r.get::<_, Option<i64>>(5)?,
            ));
        }
    }
    for (nid, sk_hex, dst_ip, pod_uid, pkey, pid) in sock_rows {
        if let Ok(ip) = dst_ip.parse::<IpAddr>() {
            if !ip.is_unspecified() && !ip.is_loopback() {
                ins_ip.execute(params![
                    ip.to_string(),
                    nid,
                    pod_uid,
                    pkey,
                    pid,
                    format!("0x{}", sk_hex.to_ascii_lowercase()),
                ])?;
                inserted += 1;
            }
        }
    }

    // 2b. Remote IPs from kernel conntrack (`nf_conn`), capturing short-lived outbound connections
    //     (e.g., payload downloads whose sockets closed before capture).
    let mut unique_pod_by_ip: std::collections::HashMap<(String, String), String> =
        std::collections::HashMap::new();
    {
        let mut counts: std::collections::HashMap<(String, String), usize> =
            std::collections::HashMap::new();
        let mut raw_pods: Vec<(String, String, String)> = Vec::new();
        let mut stmt = db.prepare(
            "SELECT node_id, pod_uid, pod_ip FROM pods WHERE pod_ip IS NOT NULL AND pod_ip != ''",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            let nid: String = r.get(0)?;
            let uid: String = r.get(1)?;
            let ip: String = r.get(2)?;
            if let Ok(parsed) = ip.parse::<IpAddr>() {
                let norm = parsed.to_canonical().to_string();
                *counts.entry((nid.clone(), norm.clone())).or_default() += 1;
                raw_pods.push((nid, norm, uid));
            }
        }
        for (nid, ip, uid) in raw_pods {
            if counts.get(&(nid.clone(), ip.clone())) == Some(&1) {
                unique_pod_by_ip.insert((nid, ip), uid);
            }
        }
    }
    let mut ins_ct = db.prepare_cached(
        "INSERT INTO indicators(
            indicator_kind, indicator_value, node_id, pod_uid, process_key, host_pid,
            source_table, source_key
         ) VALUES ('ip', ?1, ?2, ?3, NULL, NULL, 'conntrack', ?4)",
    )?;
    let mut ct_rows = Vec::new();
    {
        let mut stmt = db.prepare(
            "SELECT node_id, hex(ct_addr_be), orig_src_ip, orig_dst_ip, reply_src_ip
             FROM conntrack
             WHERE orig_dst_ip IS NOT NULL OR reply_src_ip IS NOT NULL",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            ct_rows.push((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Option<String>>(2)?,
                r.get::<_, Option<String>>(3)?,
                r.get::<_, Option<String>>(4)?,
            ));
        }
    }
    for (nid, ct_hex, orig_src, orig_dst, reply_src) in ct_rows {
        let pod_uid = orig_src
            .as_deref()
            .and_then(|s| s.parse::<IpAddr>().ok())
            .and_then(|ip| unique_pod_by_ip.get(&(nid.clone(), ip.to_canonical().to_string())))
            .cloned();
        let mut seen_ct_ips: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        for cand in [orig_dst.as_deref(), reply_src.as_deref()]
            .into_iter()
            .flatten()
        {
            if let Ok(ip) = cand.parse::<IpAddr>() {
                let canonical = ip.to_canonical();
                if !canonical.is_unspecified() && !canonical.is_loopback() {
                    let ip_str = canonical.to_string();
                    if seen_ct_ips.insert(ip_str.clone()) {
                        ins_ct.execute(params![
                            ip_str,
                            nid,
                            pod_uid,
                            format!("0x{}", ct_hex.to_ascii_lowercase()),
                        ])?;
                        inserted += 1;
                    }
                }
            }
        }
    }

    // 3. Domains, IPs, and URLs from sessions (host_header, tls_sni, path_or_uri).
    let mut ins_sess = db.prepare_cached(
        "INSERT INTO indicators(
            indicator_kind, indicator_value, node_id, pod_uid, process_key, host_pid,
            source_table, source_key
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'sessions', ?7)",
    )?;
    let mut sess_rows = Vec::new();
    {
        let mut stmt = db.prepare(
            "SELECT session_id, node_id, pod_uid, process_key, host_pid, host_header, tls_sni, path_or_uri
             FROM sessions
             WHERE host_header IS NOT NULL OR tls_sni IS NOT NULL OR path_or_uri IS NOT NULL",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            sess_rows.push((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Option<String>>(2)?,
                r.get::<_, Option<String>>(3)?,
                r.get::<_, Option<i64>>(4)?,
                r.get::<_, Option<String>>(5)?,
                r.get::<_, Option<String>>(6)?,
                r.get::<_, Option<String>>(7)?,
            ));
        }
    }
    for (sid, nid, pod_uid, pkey, pid, host_hdr, sni, path_uri) in sess_rows {
        for cand in [host_hdr.as_deref(), sni.as_deref()].into_iter().flatten() {
            if let Some((kind, val)) = host_indicator(cand) {
                ins_sess.execute(params![kind, val, nid, pod_uid, pkey, pid, sid])?;
                inserted += 1;
            }
        }
        if let Some(url) = path_uri {
            if let Some(tail) = url
                .strip_prefix("https://")
                .or_else(|| url.strip_prefix("http://"))
            {
                let authority = tail.split(['/', '?', '#']).next().unwrap_or("");
                if host_indicator(authority).is_some()
                    && !url.chars().any(|c| c.is_control() || c.is_whitespace())
                {
                    ins_sess.execute(params!["url", url, nid, pod_uid, pkey, pid, sid])?;
                    inserted += 1;
                }
            }
        }
    }

    Ok(inserted)
}

/// One locally observed indicator and the exact table/row that supplied it.
#[derive(Debug, Clone, Serialize)]
pub struct IndicatorCandidate {
    pub indicator_id: i64,
    pub indicator_kind: String,
    pub indicator_value: String,
    pub node_id: String,
    pub node_name: Option<String>,
    pub pod_uid: Option<String>,
    pub process_key: Option<String>,
    pub host_pid: Option<i64>,
    pub source_table: String,
    pub source_key: String,
    pub file_path: Option<String>,
    pub recovered_bytes: Option<i64>,
    pub size_bytes: Option<i64>,
    pub hash_coverage: Option<String>,
}
