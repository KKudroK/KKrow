//! Direct Schema v13 writer for Unix control-socket traces (`ControlTrace`).
//! Stores raw wire chunks into `data_buffers` + `content_blobs` and decoded RPC/HTTP2 calls
//! directly into `sessions` (no separate polymorphic `control_socket_*` tables).

use crate::blob_store::{addr_to_blob, BlobWriter};
use anyhow::Result;
use rrudrok_core::control_socket::ControlTrace;
use rusqlite::{params, Connection};
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap};

fn preview_bytes(raw: &[u8], max_chars: usize) -> String {
    let s = String::from_utf8_lossy(raw);
    let cleaned: String = s
        .chars()
        .map(|c| {
            if c.is_control() && !matches!(c, '\n' | '\r' | '\t') {
                '.'
            } else {
                c
            }
        })
        .take(max_chars)
        .collect();
    cleaned.trim().to_string()
}

/// Persist `ControlTrace` directly into v13 `sockets`, `socket_owners`, `data_buffers`,
/// `sessions`, and `content_blobs`.
pub(crate) fn persist_control_trace_v13(
    db: &Connection,
    blobs: &mut BlobWriter,
    node_id: &str,
    trace: &ControlTrace,
) -> Result<usize> {
    if trace.connections.is_empty() && trace.evidence.is_empty() && trace.calls.is_empty() {
        return Ok(0);
    }

    // Lookup existing pods and processes by container_id for enrichment.
    let mut pod_by_uid: HashMap<String, (Option<String>, Option<String>)> = HashMap::new();
    {
        let mut stmt =
            db.prepare("SELECT pod_uid, pod_name, pod_namespace FROM pods WHERE node_id = ?1")?;
        let mut rows = stmt.query([node_id])?;
        while let Some(r) = rows.next()? {
            pod_by_uid.insert(r.get(0)?, (r.get(1)?, r.get(2)?));
        }
    }
    let mut pod_by_cid: HashMap<String, Vec<String>> = HashMap::new();
    {
        let mut stmt = db.prepare(
            "SELECT DISTINCT container_id, pod_uid FROM processes
             WHERE node_id = ?1 AND container_id IS NOT NULL AND pod_uid IS NOT NULL",
        )?;
        let mut rows = stmt.query([node_id])?;
        while let Some(r) = rows.next()? {
            let cid: String = r.get(0)?;
            let uid: String = r.get(1)?;
            pod_by_cid.entry(cid).or_default().push(uid);
        }
    }
    let mut proc_exists: BTreeSet<String> = BTreeSet::new();
    {
        let mut stmt = db.prepare("SELECT process_key FROM processes WHERE node_id = ?1")?;
        let mut rows = stmt.query([node_id])?;
        while let Some(r) = rows.next()? {
            proc_exists.insert(r.get(0)?);
        }
    }

    // Ensure every socket referenced by a ControlConnection exists in `sockets` & `socket_owners`.
    let mut ins_sock = db.prepare_cached(
        "INSERT OR IGNORE INTO sockets(
            node_id, sock_addr_be, netns_inum, family, protocol, state,
            unix_path, peer_sk_addr_be, is_timewait, has_ktls
         ) VALUES (?1, ?2, ?3, 'AF_UNIX', 'unix', 'CONNECTED', ?4, ?5, 0, 0)",
    )?;
    let mut ins_owner = db.prepare_cached(
        "INSERT OR IGNORE INTO socket_owners(
            node_id, sock_addr_be, process_key, fd, host_pid, pod_uid
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    )?;

    let mut conn_by_id = HashMap::new();
    for c in &trace.connections {
        conn_by_id.insert(c.id.as_str(), c);
        let fallback_path = c.candidate_paths.first().map(String::as_str);
        for ep in &c.endpoints {
            if ep.socket == 0 {
                continue;
            }
            let path = ep
                .name
                .pathname()
                .map(|b| String::from_utf8_lossy(b).into_owned())
                .or_else(|| fallback_path.map(str::to_string));
            let peer_blob = ep.peer.filter(|&p| p != 0).map(addr_to_blob);
            ins_sock.execute(params![
                node_id,
                &addr_to_blob(ep.socket)[..],
                ep.netns.and_then(|v| i64::try_from(v).ok()),
                path.as_deref(),
                peer_blob.as_ref().map(|b| &b[..]),
            ])?;
        }
        for h in &c.holders {
            if h.socket == 0 || !proc_exists.contains(&h.process_key) {
                continue;
            }
            if h.fds.is_empty() {
                ins_owner.execute(params![
                    node_id,
                    &addr_to_blob(h.socket)[..],
                    h.process_key,
                    -1i64,
                    h.host_pid,
                    h.pod_uid.as_deref(),
                ])?;
            } else {
                for &fd in &h.fds {
                    ins_owner.execute(params![
                        node_id,
                        &addr_to_blob(h.socket)[..],
                        h.process_key,
                        fd,
                        h.host_pid,
                        h.pod_uid.as_deref(),
                    ])?;
                }
            }
        }
    }

    // Persist wire chunks into `data_buffers` + `content_blobs`.
    let mut ins_buf = db.prepare_cached(
        "INSERT INTO data_buffers(
            node_id, buffer_kind, direction, temporal_state, process_key, fd,
            sock_addr_be, peer_sk_addr_be, skb_addr_be, consumed_bytes, byte_length,
            content_sha256, preview_text, parsed_json
         ) VALUES (?1, 'control_socket', ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
    )?;

    let mut written = 0usize;
    for e in &trace.evidence {
        let mut combined = Vec::new();
        for sp in &e.spans {
            if !sp.bytes.is_empty() {
                combined.extend_from_slice(&sp.bytes);
            }
        }
        if combined.is_empty() && e.original_length == 0 {
            continue;
        }
        let sha = (!combined.is_empty())
            .then(|| blobs.put_bytes(db, &combined))
            .transpose()?;
        let conn_ref = conn_by_id.get(e.connection_id.as_str()).copied();
        let holder = conn_ref.and_then(|c| {
            c.holders
                .iter()
                .find(|h| h.socket == e.socket)
                .or_else(|| c.holders.first())
        });
        let peer_sk = conn_ref
            .and_then(|c| c.endpoints.iter().find(|ep| ep.socket == e.socket))
            .and_then(|ep| ep.peer)
            .filter(|&p| p != 0)
            .map(addr_to_blob);
        let direction = match e.queue.as_str() {
            "receive" | "sk_receive_queue" => "receive",
            "peer_receive" => "peer_receive",
            "write" | "send" | "sk_write_queue" => "send",
            _ => "unknown",
        };
        let consumed = e.consumed_offset.unwrap_or(0);
        let temporal_state = if consumed > 0 && consumed >= combined.len() {
            "residual"
        } else {
            "in_progress"
        };
        let preview = (!combined.is_empty()).then(|| preview_bytes(&combined, 256));
        ins_buf.execute(params![
            node_id,
            direction,
            temporal_state,
            holder.map(|h| h.process_key.as_str()),
            holder.and_then(|h| h.fds.first().copied()),
            (e.socket != 0)
                .then(|| addr_to_blob(e.socket))
                .as_ref()
                .map(|b| &b[..]),
            peer_sk.as_ref().map(|b| &b[..]),
            (e.skb != 0)
                .then(|| addr_to_blob(e.skb))
                .as_ref()
                .map(|b| &b[..]),
            consumed as i64,
            combined.len().max(e.original_length) as i64,
            sha.as_ref().map(|h| &h[..]),
            preview.as_deref(),
            json!({
                "connection_id": e.connection_id,
                "evidence_id": e.id,
                "queue": e.queue,
                "ordinal": e.ordinal,
                "status": e.status,
                "reasons": e.reasons,
            })
            .to_string(),
        ])?;
        written += 1;
    }

    // Persist decoded RPC/HTTP2 control-socket calls directly into `sessions`.
    let mut ins_sess = db.prepare_cached(
        "INSERT OR REPLACE INTO sessions(
            session_id, node_id, process_key, target_id, pod_uid, pod_name, pod_namespace,
            host_pid, comm, source_kind, protocol, direction, temporal_state,
            fd, sock_addr_be, local_endpoint, remote_endpoint, method, host_header,
            path_or_uri, status_code, decrypted, byte_length, content_sha256,
            preview_text, detail_json
         ) VALUES (
            ?1, ?2, ?3, NULL, ?4, ?5, ?6,
            ?7, ?8, 'control_socket_call', ?9, ?10, ?11,
            ?12, ?13, ?14, ?15, ?16, NULL,
            ?17, ?18, 0, ?19, ?20,
            ?21, ?22
         )",
    )?;

    for call in &trace.calls {
        let conn_ref = conn_by_id.get(call.connection_id.as_str()).copied();
        let client_holder = conn_ref.and_then(|c| {
            c.holders
                .iter()
                .find(|h| Some(h.socket) != c.server_socket)
                .or_else(|| c.holders.first())
        });
        let server_path = conn_ref.and_then(|c| c.candidate_paths.first()).cloned();

        // Resolve target pod from container_id when unambiguous.
        let mut target_pod = call.target_pod.clone();
        if target_pod.is_none() {
            if let Some(cid) = call
                .target_container_id
                .as_deref()
                .filter(|s| s.len() >= 12)
            {
                if let Some(uids) = pod_by_cid.get(cid) {
                    if uids.len() == 1 {
                        target_pod = Some(uids[0].clone());
                    }
                }
            }
        }
        let cross_pod = match (
            client_holder.and_then(|h| h.pod_uid.as_deref()),
            target_pod.as_deref(),
        ) {
            (Some(src), Some(dst)) => Some(src != dst),
            _ => call.cross_pod_target,
        };

        let pod_uid = client_holder.and_then(|h| h.pod_uid.as_deref());
        let (pod_name, pod_ns) = pod_uid
            .and_then(|u| pod_by_uid.get(u))
            .cloned()
            .unwrap_or_else(|| {
                (
                    client_holder.and_then(|h| h.pod_name.clone()),
                    client_holder.and_then(|h| h.namespace.clone()),
                )
            });

        let method = call.method.as_deref();
        let protocol = if method.is_some_and(|m| m.starts_with('/')) {
            "grpc_unix"
        } else {
            "unix_control"
        };
        let direction = if call.request.is_some() {
            "request"
        } else if call.response.is_some() {
            "response"
        } else {
            "unknown"
        };
        let temporal_state =
            if call.status == "partial" && call.reasons.iter().any(|r| r.contains("missing")) {
                "residual"
            } else {
                "in_progress"
            };

        let detail = json!({
            "connection_id": call.connection_id,
            "stream_id": call.stream_id,
            "method": call.method,
            "request": call.request,
            "response": call.response,
            "grpc_status": call.grpc_status,
            "exit_code": call.exit_code,
            "target_container_id": call.target_container_id,
            "target_pod": target_pod,
            "cross_pod_target": cross_pod,
            "status": call.status,
            "reasons": call.reasons,
            "byte_coverage": call.byte_coverage,
        });
        let detail_str = detail.to_string();
        let payload_sha = blobs.put_bytes(db, detail_str.as_bytes())?;
        let preview = {
            let mut parts = Vec::new();
            if let Some(m) = method {
                parts.push(m.to_string());
            }
            if let Some(req) = &call.request {
                if let Some(cmd) = req.get("cmd").and_then(Value::as_array) {
                    let cs: Vec<&str> = cmd.iter().filter_map(Value::as_str).collect();
                    if !cs.is_empty() {
                        parts.push(format!("cmd={}", cs.join(" ")));
                    }
                }
            }
            if let Some(ec) = call.exit_code {
                parts.push(format!("exit={ec}"));
            }
            if parts.is_empty() {
                format!("stream={}", call.stream_id)
            } else {
                parts.join(" ")
            }
        };

        let sk_va = client_holder
            .map(|h| h.socket)
            .or_else(|| conn_ref.and_then(|c| c.server_socket))
            .filter(|&a| a != 0);
        let sk_blob = sk_va.map(addr_to_blob);
        let sess_id = format!("{node_id}:ctrl:{}", call.id);

        ins_sess.execute(params![
            sess_id,
            node_id,
            client_holder.map(|h| h.process_key.as_str()),
            pod_uid,
            pod_name.as_deref(),
            pod_ns.as_deref(),
            client_holder.map(|h| h.host_pid),
            client_holder.map(|h| h.comm.as_str()),
            protocol,
            direction,
            temporal_state,
            client_holder.and_then(|h| h.fds.first().copied()),
            sk_blob.as_ref().map(|b| &b[..]),
            server_path.as_deref().map(|p| format!("unix:{p}")),
            server_path.as_deref().map(|p| format!("unix:{p}")),
            method,
            method,
            call.grpc_status.map(i64::from),
            detail_str.len() as i64,
            &payload_sha[..],
            preview,
            detail_str,
        ])?;
        written += 1;
    }

    Ok(written)
}
