//! Universal cross-table search (`find`) and unified entity inspector (`entity`)
//! connecting any address, ID, or keyword to its full row, linked activities,
//! content_blobs SHA-256 references, reconstructed code units, and resource bindings.

use super::{
    opt_addr_hex, opt_sha_hex, parse_json_or_empty_arr, parse_opt_json, push_in_clause,
    queries_core::row_to_process_view,
    queries_k8s::{
        row_to_activity_view, row_to_drift_view, row_to_peer_relation_view, row_to_secret_view,
        row_to_session_view,
    },
    req_addr_hex, ActivityView, AnalysisReader, CodeAnomalyView, CodeUnitView, EntityDetailView,
    FindHitView, Page, QueryFilter, RelatedBlobRef, ResourceBindingView, DEFAULT_READER_LIMIT,
};
use crate::blob_store::parse_hex_addr;
use anyhow::{bail, Result};
use rusqlite::{params, params_from_iter, types::Value as SqlVal, OptionalExtension};
use serde_json::{json, Value};
use std::collections::HashSet;

impl AnalysisReader {
    /// Universal search across all major Schema v13 tables.
    pub fn find(&self, filter: &QueryFilter, query: &str) -> Result<Page<FindHitView>> {
        let q = query.trim();
        if q.is_empty() {
            bail!("Search query must not be empty");
        }
        let node_ids = self.scope_nodes(filter)?;
        let pod_uids = self.scope_pods(filter, node_ids.as_deref())?;
        let mut hits: Vec<FindHitView> = Vec::new();
        let per_table_cap = 25i64;
        let maybe_addr = parse_hex_addr(q).map(|v| v.to_be_bytes().to_vec());

        // Helper for optional node + pod scope
        let add_node_pod =
            |sql: &mut String, params: &mut Vec<SqlVal>, node_col: &str, pod_col: Option<&str>| {
                if let Some(ref nodes) = node_ids {
                    push_in_clause(sql, params, &format!(" AND {node_col}"), nodes);
                }
                if let Some(pcol) = pod_col {
                    if let Some(ref pods) = pod_uids {
                        push_in_clause(sql, params, &format!(" AND {pcol}"), pods);
                    }
                }
            };

        // 1. processes
        {
            let mut sql = String::from(
                "SELECT node_id, process_key, host_pid, comm, exe_path, argv_json
                 FROM processes WHERE (
                   lower(process_key) LIKE '%' || lower(?) || '%'
                   OR lower(comm) LIKE '%' || lower(?) || '%'
                   OR lower(COALESCE(exe_path, '')) LIKE '%' || lower(?) || '%'
                   OR lower(argv_json) LIKE '%' || lower(?) || '%'
                   OR lower(environ_json) LIKE '%' || lower(?) || '%'
                   OR CAST(host_pid AS TEXT) = ?
                 )",
            );
            let mut p: Vec<SqlVal> = (0..6).map(|_| SqlVal::from(q.to_string())).collect();
            add_node_pod(&mut sql, &mut p, "node_id", Some("pod_uid"));
            sql.push_str(&format!(" LIMIT {per_table_cap}"));
            let mut stmt = self.conn.prepare(&sql)?;
            let mut rows = stmt.query(params_from_iter(p))?;
            while let Some(r) = rows.next()? {
                let nid: String = r.get(0)?;
                let pk: String = r.get(1)?;
                let pid: i64 = r.get(2)?;
                let comm: String = r.get(3)?;
                let exe: Option<String> = r.get(4)?;
                hits.push(FindHitView {
                    entity_kind: "process".to_string(),
                    source_table: "processes".to_string(),
                    node_id: nid,
                    entity_id: pk.clone(),
                    label: format!("{comm} (pid={pid})"),
                    match_field: "process".to_string(),
                    preview: exe,
                    content_sha256: None,
                    suggested_command: format!("rrudrok show entity process {pk}"),
                });
            }
        }

        // 2. pods
        {
            let mut sql = String::from(
                "SELECT node_id, pod_uid, pod_name, pod_namespace, pod_ip
                 FROM pods WHERE (
                   lower(pod_uid) LIKE '%' || lower(?) || '%'
                   OR lower(COALESCE(pod_name, '')) LIKE '%' || lower(?) || '%'
                   OR lower(COALESCE(pod_namespace, '')) LIKE '%' || lower(?) || '%'
                   OR COALESCE(pod_ip, '') LIKE '%' || ? || '%'
                 )",
            );
            let mut p: Vec<SqlVal> = (0..4).map(|_| SqlVal::from(q.to_string())).collect();
            add_node_pod(&mut sql, &mut p, "node_id", Some("pod_uid"));
            sql.push_str(&format!(" LIMIT {per_table_cap}"));
            let mut stmt = self.conn.prepare(&sql)?;
            let mut rows = stmt.query(params_from_iter(p))?;
            while let Some(r) = rows.next()? {
                let nid: String = r.get(0)?;
                let uid: String = r.get(1)?;
                let name: Option<String> = r.get(2)?;
                let ns: Option<String> = r.get(3)?;
                let ip: Option<String> = r.get(4)?;
                hits.push(FindHitView {
                    entity_kind: "pod".to_string(),
                    source_table: "pods".to_string(),
                    node_id: nid,
                    entity_id: uid.clone(),
                    label: format!(
                        "{}/{}",
                        ns.as_deref().unwrap_or("?"),
                        name.as_deref().unwrap_or(&uid)
                    ),
                    match_field: "pod".to_string(),
                    preview: ip,
                    content_sha256: None,
                    suggested_command: format!("rrudrok show pod {uid}"),
                });
            }
        }

        // 3. activities
        {
            let mut sql = String::from(
                "SELECT node_id, activity_id, subject_label, verb, object_label, data_preview, content_sha256
                 FROM activities WHERE (
                   lower(subject_label) LIKE '%' || lower(?) || '%'
                   OR lower(object_label) LIKE '%' || lower(?) || '%'
                   OR lower(verb) LIKE '%' || lower(?) || '%'
                   OR lower(COALESCE(data_preview, '')) LIKE '%' || lower(?) || '%'
                   OR lower(basis) LIKE '%' || lower(?) || '%'
                 )",
            );
            let mut p: Vec<SqlVal> = (0..5).map(|_| SqlVal::from(q.to_string())).collect();
            add_node_pod(&mut sql, &mut p, "node_id", Some("subject_pod_uid"));
            sql.push_str(&format!(" LIMIT {per_table_cap}"));
            let mut stmt = self.conn.prepare(&sql)?;
            let mut rows = stmt.query(params_from_iter(p))?;
            while let Some(r) = rows.next()? {
                let nid: String = r.get(0)?;
                let aid: i64 = r.get(1)?;
                let sl: String = r.get(2)?;
                let verb: String = r.get(3)?;
                let ol: String = r.get(4)?;
                let prev: Option<String> = r.get(5)?;
                let sha = opt_sha_hex(r.get(6)?);
                hits.push(FindHitView {
                    entity_kind: "activity".to_string(),
                    source_table: "activities".to_string(),
                    node_id: nid,
                    entity_id: aid.to_string(),
                    label: format!("{sl} --[{verb}]--> {ol}"),
                    match_field: "activity".to_string(),
                    preview: prev,
                    content_sha256: sha,
                    suggested_command: format!("rrudrok show entity activity {aid}"),
                });
            }
        }

        // 4. code_units (by name, module, source_file, unit_id, OR hex addr!)
        {
            let mut sql = String::from(
                "SELECT node_id, target_id, unit_id, name, module_path, start_addr_be
                 FROM code_units WHERE (
                   lower(name) LIKE '%' || lower(?) || '%'
                   OR lower(COALESCE(module_path, '')) LIKE '%' || lower(?) || '%'
                   OR lower(COALESCE(source_file, '')) LIKE '%' || lower(?) || '%'
                   OR lower(unit_id) LIKE '%' || lower(?) || '%'",
            );
            let mut p: Vec<SqlVal> = (0..4).map(|_| SqlVal::from(q.to_string())).collect();
            if let Some(ref ab) = maybe_addr {
                sql.push_str(" OR (start_addr_be <= ? AND end_addr_be >= ?)");
                p.push(SqlVal::from(ab.clone()));
                p.push(SqlVal::from(ab.clone()));
            }
            sql.push(')');
            add_node_pod(&mut sql, &mut p, "node_id", None);
            sql.push_str(&format!(" LIMIT {per_table_cap}"));
            let mut stmt = self.conn.prepare(&sql)?;
            let mut rows = stmt.query(params_from_iter(p))?;
            while let Some(r) = rows.next()? {
                let nid: String = r.get(0)?;
                let uid: String = r.get(2)?;
                let name: String = r.get(3)?;
                let modp: Option<String> = r.get(4)?;
                let saddr = req_addr_hex(r.get(5)?);
                hits.push(FindHitView {
                    entity_kind: "code_unit".to_string(),
                    source_table: "code_units".to_string(),
                    node_id: nid,
                    entity_id: uid.clone(),
                    label: format!("{name} ({saddr})"),
                    match_field: "code_unit".to_string(),
                    preview: modp,
                    content_sha256: None,
                    suggested_command: format!("rrudrok show code --unit {uid} --detail"),
                });
            }
        }

        // 5. files & open_files & drift_files
        {
            let mut sql = String::from(
                "SELECT node_id, file_id, path, fs_type, sha256
                 FROM files WHERE (
                   lower(path) LIKE '%' || lower(?) || '%'
                   OR lower(COALESCE(sha256, '')) LIKE '%' || lower(?) || '%'
                   OR lower(file_id) = lower(?)
                 )",
            );
            let mut p: Vec<SqlVal> = (0..3).map(|_| SqlVal::from(q.to_string())).collect();
            add_node_pod(&mut sql, &mut p, "node_id", None);
            sql.push_str(&format!(" LIMIT {per_table_cap}"));
            let mut stmt = self.conn.prepare(&sql)?;
            let mut rows = stmt.query(params_from_iter(p))?;
            while let Some(r) = rows.next()? {
                let nid: String = r.get(0)?;
                let fid: String = r.get(1)?;
                let path: String = r.get(2)?;
                let fs: String = r.get(3)?;
                let sha: Option<String> = r.get(4)?;
                hits.push(FindHitView {
                    entity_kind: "file".to_string(),
                    source_table: "files".to_string(),
                    node_id: nid,
                    entity_id: fid.clone(),
                    label: format!("{path} ({fs})"),
                    match_field: "file".to_string(),
                    preview: sha,
                    content_sha256: None,
                    suggested_command: format!("rrudrok show entity file {fid}"),
                });
            }
        }

        {
            let mut sql = String::from(
                "SELECT node_id, drift_id, path, drift_kind, preview_text, content_sha256
                 FROM drift_files WHERE (
                   lower(path) LIKE '%' || lower(?) || '%'
                   OR lower(drift_kind) LIKE '%' || lower(?) || '%'
                   OR lower(COALESCE(preview_text, '')) LIKE '%' || lower(?) || '%'
                   OR lower(COALESCE(sha256, '')) LIKE '%' || lower(?) || '%'
                 )",
            );
            let mut p: Vec<SqlVal> = (0..4).map(|_| SqlVal::from(q.to_string())).collect();
            add_node_pod(&mut sql, &mut p, "node_id", Some("pod_uid"));
            sql.push_str(&format!(" LIMIT {per_table_cap}"));
            let mut stmt = self.conn.prepare(&sql)?;
            let mut rows = stmt.query(params_from_iter(p))?;
            while let Some(r) = rows.next()? {
                let nid: String = r.get(0)?;
                let did: String = r.get(1)?;
                let path: String = r.get(2)?;
                let dk: String = r.get(3)?;
                let prev: Option<String> = r.get(4)?;
                let sha = opt_sha_hex(r.get(5)?);
                hits.push(FindHitView {
                    entity_kind: "drift".to_string(),
                    source_table: "drift_files".to_string(),
                    node_id: nid,
                    entity_id: did.clone(),
                    label: format!("{path} [{dk}]"),
                    match_field: "drift_file".to_string(),
                    preview: prev,
                    content_sha256: sha,
                    suggested_command: format!("rrudrok show entity drift {did}"),
                });
            }
        }

        // 6. sockets
        {
            let mut sql = String::from(
                "SELECT node_id, sock_addr_be, protocol, state, src_ip, src_port, dst_ip, dst_port, unix_path
                 FROM sockets WHERE (
                   COALESCE(src_ip, '') LIKE '%' || ? || '%'
                   OR COALESCE(dst_ip, '') LIKE '%' || ? || '%'
                   OR lower(COALESCE(unix_path, '')) LIKE '%' || lower(?) || '%'
                   OR CAST(COALESCE(src_port, -1) AS TEXT) = ?
                   OR CAST(COALESCE(dst_port, -1) AS TEXT) = ?",
            );
            let mut p: Vec<SqlVal> = (0..5).map(|_| SqlVal::from(q.to_string())).collect();
            if let Some(ref ab) = maybe_addr {
                sql.push_str(" OR sock_addr_be = ?");
                p.push(SqlVal::from(ab.clone()));
            }
            sql.push(')');
            add_node_pod(&mut sql, &mut p, "node_id", None);
            sql.push_str(&format!(" LIMIT {per_table_cap}"));
            let mut stmt = self.conn.prepare(&sql)?;
            let mut rows = stmt.query(params_from_iter(p))?;
            while let Some(r) = rows.next()? {
                let nid: String = r.get(0)?;
                let saddr = req_addr_hex(r.get(1)?);
                let proto: String = r.get(2)?;
                let st: String = r.get(3)?;
                let sip: Option<String> = r.get(4)?;
                let sp: Option<i64> = r.get(5)?;
                let dip: Option<String> = r.get(6)?;
                let dp: Option<i64> = r.get(7)?;
                let up: Option<String> = r.get(8)?;
                let label = if let Some(u) = up {
                    format!("unix:{u} ({st})")
                } else {
                    format!(
                        "{proto} {}:{} -> {}:{} ({st})",
                        sip.as_deref().unwrap_or("*"),
                        sp.unwrap_or(0),
                        dip.as_deref().unwrap_or("*"),
                        dp.unwrap_or(0)
                    )
                };
                hits.push(FindHitView {
                    entity_kind: "socket".to_string(),
                    source_table: "sockets".to_string(),
                    node_id: nid,
                    entity_id: saddr.clone(),
                    label,
                    match_field: "socket".to_string(),
                    preview: None,
                    content_sha256: None,
                    suggested_command: format!("rrudrok show entity socket {saddr}"),
                });
            }
        }

        // 7. sessions
        {
            let mut sql = String::from(
                "SELECT node_id, session_id, protocol, direction, path_or_uri, remote_endpoint, preview_text, content_sha256
                 FROM sessions WHERE (
                   lower(COALESCE(preview_text, '')) LIKE '%' || lower(?) || '%'
                   OR lower(COALESCE(path_or_uri, '')) LIKE '%' || lower(?) || '%'
                   OR lower(COALESCE(host_header, '')) LIKE '%' || lower(?) || '%'
                   OR lower(COALESCE(remote_endpoint, '')) LIKE '%' || lower(?) || '%'
                   OR lower(COALESCE(tls_sni, '')) LIKE '%' || lower(?) || '%'
                   OR lower(session_id) = lower(?)
                 )",
            );
            let mut p: Vec<SqlVal> = (0..6).map(|_| SqlVal::from(q.to_string())).collect();
            add_node_pod(&mut sql, &mut p, "node_id", Some("pod_uid"));
            sql.push_str(&format!(" LIMIT {per_table_cap}"));
            let mut stmt = self.conn.prepare(&sql)?;
            let mut rows = stmt.query(params_from_iter(p))?;
            while let Some(r) = rows.next()? {
                let nid: String = r.get(0)?;
                let sid: String = r.get(1)?;
                let proto: String = r.get(2)?;
                let dir: String = r.get(3)?;
                let uri: Option<String> = r.get(4)?;
                let rem: Option<String> = r.get(5)?;
                let prev: Option<String> = r.get(6)?;
                let sha = opt_sha_hex(r.get(7)?);
                hits.push(FindHitView {
                    entity_kind: "session".to_string(),
                    source_table: "sessions".to_string(),
                    node_id: nid,
                    entity_id: sid.clone(),
                    label: format!(
                        "{proto}/{dir} {}",
                        uri.or(rem).unwrap_or_else(|| sid.clone())
                    ),
                    match_field: "session".to_string(),
                    preview: prev,
                    content_sha256: sha,
                    suggested_command: format!("rrudrok show entity session {sid}"),
                });
            }
        }

        // 8. data_buffers
        {
            let mut sql = String::from(
                "SELECT node_id, buffer_id, buffer_kind, direction, preview_text, content_sha256
                 FROM data_buffers WHERE (
                   lower(COALESCE(preview_text, '')) LIKE '%' || lower(?) || '%'
                   OR lower(COALESCE(parsed_json, '')) LIKE '%' || lower(?) || '%'
                 )",
            );
            let mut p: Vec<SqlVal> = (0..2).map(|_| SqlVal::from(q.to_string())).collect();
            add_node_pod(&mut sql, &mut p, "node_id", None);
            sql.push_str(&format!(" LIMIT {per_table_cap}"));
            let mut stmt = self.conn.prepare(&sql)?;
            let mut rows = stmt.query(params_from_iter(p))?;
            while let Some(r) = rows.next()? {
                let nid: String = r.get(0)?;
                let bid: i64 = r.get(1)?;
                let bk: String = r.get(2)?;
                let dir: String = r.get(3)?;
                let prev: Option<String> = r.get(4)?;
                let sha = opt_sha_hex(r.get(5)?);
                hits.push(FindHitView {
                    entity_kind: "buffer".to_string(),
                    source_table: "data_buffers".to_string(),
                    node_id: nid,
                    entity_id: bid.to_string(),
                    label: format!("{bk}/{dir} (buffer #{bid})"),
                    match_field: "data_buffer".to_string(),
                    preview: prev,
                    content_sha256: sha,
                    suggested_command: format!("rrudrok show entity buffer {bid}"),
                });
            }
        }

        // 9. secrets
        {
            let mut sql = String::from(
                "SELECT COALESCE(origin_node_id, ''), secret_id, secret_kind, key_or_label, jwt_service_account
                 FROM secrets WHERE (
                   lower(key_or_label) LIKE '%' || lower(?) || '%'
                   OR lower(raw_value) LIKE '%' || lower(?) || '%'
                   OR lower(COALESCE(jwt_service_account, '')) LIKE '%' || lower(?) || '%'
                   OR lower(COALESCE(jwt_namespace, '')) LIKE '%' || lower(?) || '%'
                   OR lower(secret_id) = lower(?)
                 )",
            );
            let mut p: Vec<SqlVal> = (0..5).map(|_| SqlVal::from(q.to_string())).collect();
            if let Some(ref pods) = pod_uids {
                push_in_clause(&mut sql, &mut p, " AND origin_pod_uid", pods);
            }
            sql.push_str(&format!(" LIMIT {per_table_cap}"));
            let mut stmt = self.conn.prepare(&sql)?;
            let mut rows = stmt.query(params_from_iter(p))?;
            while let Some(r) = rows.next()? {
                let nid: String = r.get(0)?;
                let sid: String = r.get(1)?;
                let kind: String = r.get(2)?;
                let key: String = r.get(3)?;
                let sa: Option<String> = r.get(4)?;
                hits.push(FindHitView {
                    entity_kind: "secret".to_string(),
                    source_table: "secrets".to_string(),
                    node_id: nid,
                    entity_id: sid.clone(),
                    label: format!("{kind}: {key}"),
                    match_field: "secret".to_string(),
                    preview: sa,
                    content_sha256: None,
                    suggested_command: format!("rrudrok show entity secret {sid}"),
                });
            }
        }

        // 10. goroutines & runtime_objects
        {
            let mut sql = String::from(
                "SELECT node_id, target_id, goid, top_func_name, status_label
                 FROM goroutines WHERE (
                   lower(COALESCE(top_func_name, '')) LIKE '%' || lower(?) || '%'
                   OR lower(frames_json) LIKE '%' || lower(?) || '%'
                   OR lower(COALESCE(waitreason, '')) LIKE '%' || lower(?) || '%'
                 )",
            );
            let mut p: Vec<SqlVal> = (0..3).map(|_| SqlVal::from(q.to_string())).collect();
            add_node_pod(&mut sql, &mut p, "node_id", None);
            sql.push_str(&format!(" LIMIT {per_table_cap}"));
            let mut stmt = self.conn.prepare(&sql)?;
            let mut rows = stmt.query(params_from_iter(p))?;
            while let Some(r) = rows.next()? {
                let nid: String = r.get(0)?;
                let tid: String = r.get(1)?;
                let goid: i64 = r.get(2)?;
                let tf: Option<String> = r.get(3)?;
                let st: Option<String> = r.get(4)?;
                let eid = format!("{tid}:{goid}");
                hits.push(FindHitView {
                    entity_kind: "goroutine".to_string(),
                    source_table: "goroutines".to_string(),
                    node_id: nid,
                    entity_id: eid.clone(),
                    label: format!("goid={goid} {}", tf.as_deref().unwrap_or("?")),
                    match_field: "goroutine".to_string(),
                    preview: st,
                    content_sha256: None,
                    suggested_command: format!("rrudrok show entity goroutine {eid}"),
                });
            }
        }

        {
            let mut sql = String::from(
                "SELECT node_id, target_id, object_id, type_name, summary_text
                 FROM runtime_objects WHERE (
                   lower(type_name) LIKE '%' || lower(?) || '%'
                   OR lower(COALESCE(summary_text, '')) LIKE '%' || lower(?) || '%'
                   OR lower(COALESCE(fields_json, '')) LIKE '%' || lower(?) || '%'
                   OR lower(object_id) = lower(?)
                 )",
            );
            let mut p: Vec<SqlVal> = (0..4).map(|_| SqlVal::from(q.to_string())).collect();
            add_node_pod(&mut sql, &mut p, "node_id", None);
            sql.push_str(&format!(" LIMIT {per_table_cap}"));
            let mut stmt = self.conn.prepare(&sql)?;
            let mut rows = stmt.query(params_from_iter(p))?;
            while let Some(r) = rows.next()? {
                let nid: String = r.get(0)?;
                let oid: String = r.get(2)?;
                let tn: String = r.get(3)?;
                let summ: Option<String> = r.get(4)?;
                hits.push(FindHitView {
                    entity_kind: "object".to_string(),
                    source_table: "runtime_objects".to_string(),
                    node_id: nid,
                    entity_id: oid.clone(),
                    label: tn,
                    match_field: "runtime_object".to_string(),
                    preview: summ,
                    content_sha256: None,
                    suggested_command: format!("rrudrok show entity object {oid}"),
                });
            }
        }

        // 11. indicators, kernel_log, carved_artifacts, host_accesses
        {
            let mut sql = String::from(
                "SELECT node_id, indicator_id, indicator_kind, indicator_value, file_path
                 FROM indicators WHERE lower(indicator_value) LIKE '%' || lower(?) || '%'",
            );
            let mut p: Vec<SqlVal> = vec![SqlVal::from(q.to_string())];
            add_node_pod(&mut sql, &mut p, "node_id", Some("pod_uid"));
            sql.push_str(&format!(" LIMIT {per_table_cap}"));
            let mut stmt = self.conn.prepare(&sql)?;
            let mut rows = stmt.query(params_from_iter(p))?;
            while let Some(r) = rows.next()? {
                let nid: String = r.get(0)?;
                let iid: i64 = r.get(1)?;
                let kind: String = r.get(2)?;
                let val: String = r.get(3)?;
                let fp: Option<String> = r.get(4)?;
                hits.push(FindHitView {
                    entity_kind: "indicator".to_string(),
                    source_table: "indicators".to_string(),
                    node_id: nid,
                    entity_id: iid.to_string(),
                    label: format!("{kind}: {val}"),
                    match_field: "indicator".to_string(),
                    preview: fp,
                    content_sha256: None,
                    suggested_command: format!("rrudrok show entity indicator {iid}"),
                });
            }
        }

        {
            let mut sql = String::from(
                "SELECT node_id, seq, message FROM kernel_log
                 WHERE lower(message) LIKE '%' || lower(?) || '%'",
            );
            let mut p: Vec<SqlVal> = vec![SqlVal::from(q.to_string())];
            add_node_pod(&mut sql, &mut p, "node_id", None);
            sql.push_str(&format!(" LIMIT {per_table_cap}"));
            let mut stmt = self.conn.prepare(&sql)?;
            let mut rows = stmt.query(params_from_iter(p))?;
            while let Some(r) = rows.next()? {
                let nid: String = r.get(0)?;
                let seq: i64 = r.get(1)?;
                let msg: String = r.get(2)?;
                hits.push(FindHitView {
                    entity_kind: "kernel_log".to_string(),
                    source_table: "kernel_log".to_string(),
                    node_id: nid,
                    entity_id: seq.to_string(),
                    label: format!("dmesg seq={seq}"),
                    match_field: "message".to_string(),
                    preview: Some(msg),
                    content_sha256: None,
                    suggested_command: format!("rrudrok show log --since-seq {seq}"),
                });
            }
        }

        {
            let mut sql = String::from(
                "SELECT node_id, carve_id, artifact_kind, preview_text, content_sha256
                 FROM carved_artifacts WHERE (
                   lower(artifact_kind) LIKE '%' || lower(?) || '%'
                   OR lower(COALESCE(preview_text, '')) LIKE '%' || lower(?) || '%'
                   OR lower(COALESCE(detail_json, '')) LIKE '%' || lower(?) || '%'
                 )",
            );
            let mut p: Vec<SqlVal> = (0..3).map(|_| SqlVal::from(q.to_string())).collect();
            add_node_pod(&mut sql, &mut p, "node_id", Some("pod_uid"));
            sql.push_str(&format!(" LIMIT {per_table_cap}"));
            let mut stmt = self.conn.prepare(&sql)?;
            let mut rows = stmt.query(params_from_iter(p))?;
            while let Some(r) = rows.next()? {
                let nid: String = r.get(0)?;
                let cid: i64 = r.get(1)?;
                let ak: String = r.get(2)?;
                let prev: Option<String> = r.get(3)?;
                let sha = opt_sha_hex(r.get(4)?);
                hits.push(FindHitView {
                    entity_kind: "carved".to_string(),
                    source_table: "carved_artifacts".to_string(),
                    node_id: nid,
                    entity_id: cid.to_string(),
                    label: format!("carved:{ak} (#{cid})"),
                    match_field: "carved_artifact".to_string(),
                    preview: prev,
                    content_sha256: sha,
                    suggested_command: format!("rrudrok show entity carved {cid}"),
                });
            }
        }

        let total = hits.len() as i64;
        let eff_limit = filter.effective_limit(DEFAULT_READER_LIMIT);
        let offset = filter.offset;
        let page_items: Vec<FindHitView> = if eff_limit == 0 {
            hits.into_iter().skip(offset).collect()
        } else {
            hits.into_iter().skip(offset).take(eff_limit).collect()
        };
        Ok(Page::new(page_items, total, offset, eff_limit))
    }

    /// Unified entity inspector jumping from any entity to its full row, linked activities,
    /// referenced content_blobs SHA-256s, related code units, and resource bindings.
    pub fn entity(&self, node: Option<&str>, kind: &str, id: &str) -> Result<EntityDetailView> {
        let norm_kind = kind.trim().to_ascii_lowercase();
        let clean_id = id.trim();
        let mut blobs: Vec<RelatedBlobRef> = Vec::new();
        let mut seen_blobs: HashSet<String> = HashSet::new();
        let mut push_blob = |role: &str, sha_opt: Option<&str>| {
            if let Some(sha) = sha_opt {
                if !sha.is_empty() && seen_blobs.insert(format!("{role}:{sha}")) {
                    let meta = self.blob_meta_by_hex(sha).ok().flatten();
                    blobs.push(RelatedBlobRef {
                        role: role.to_string(),
                        sha256: sha.to_string(),
                        raw_length: meta.as_ref().map(|m| m.1),
                        encoding: meta.as_ref().map(|m| m.2.clone()),
                        suggested_command: format!("rrudrok show bytes --sha256 {sha}"),
                    });
                }
            }
        };

        let node_id_out: Option<String>;
        let entity_val: Value;
        let mut activities: Vec<ActivityView> = Vec::new();
        let mut related_code: Vec<CodeUnitView> = Vec::new();
        let mut related_bindings: Vec<ResourceBindingView> = Vec::new();

        let base_filter = QueryFilter {
            node: node.map(str::to_string),
            limit: Some(50),
            ..Default::default()
        };

        match norm_kind.as_str() {
            "process" | "proc" => {
                let mut sql = String::from(
                    "SELECT p.node_id, p.process_key, p.lifecycle, p.target_id,
                            p.host_pid, p.host_tgid, p.ns_pid, p.ppid, p.parent_process_key, p.parent_comm,
                            p.tracer_pid, p.comm, p.exe_path, p.exe_inode_addr_be, p.exe_unlinked, p.spoofed_comm,
                            p.starttime_ticks, p.start_boottime_ns, p.task_addr_be, p.mm_addr_be, p.mm_pgd_phys_be,
                            p.cred_addr_be, p.real_cred_addr_be, p.cred_differs,
                            p.uid, p.euid, p.suid, p.gid, p.egid,
                            p.cap_effective, p.cap_permitted, p.cap_bounding, p.loginuid, p.sessionid,
                            p.task_state, p.exit_state, p.exit_code, p.exit_status, p.term_signal,
                            p.task_flags, p.utime_ns, p.stime_ns, p.sum_exec_runtime_ns,
                            p.cgroup_path, p.pod_uid, p.pod_name, p.pod_namespace, p.container_id, p.container_name,
                            p.uts_nodename, p.netns_inum, p.mntns_inum, p.userns_inum, p.pidns_inum,
                            p.ipcns_inum, p.utsns_inum, p.cgroupns_inum,
                            p.runtime_family, p.runtime_version, p.match_status,
                            p.attribution_skew_state, p.attribution_skew_ns, p.is_shim_exec_child,
                            p.delta_ticks_after_sandbox, p.argv_json, p.environ_json, p.host_mounts_json
                     FROM processes p
                     WHERE (p.process_key = ? OR CAST(p.host_pid AS TEXT) = ?)",
                );
                let mut p: Vec<SqlVal> = vec![
                    SqlVal::from(clean_id.to_string()),
                    SqlVal::from(clean_id.to_string()),
                ];
                if let Some(n) = node {
                    let nids = self.resolve_node_ids(n)?;
                    push_in_clause(&mut sql, &mut p, " AND p.node_id", &nids);
                }
                sql.push_str(" LIMIT 1");
                let proc_row = self
                    .conn
                    .query_row(&sql, params_from_iter(p), row_to_process_view)
                    .optional()?;
                let Some(proc_view) = proc_row else {
                    bail!("Process '{clean_id}' not found");
                };
                node_id_out = Some(proc_view.node_id.clone());
                activities =
                    self.activities_for_entity_id(&proc_view.node_id, &proc_view.process_key)?;
                if let Some(ref tid) = proc_view.target_id {
                    related_code = self
                        .code_units(
                            &QueryFilter {
                                node: Some(proc_view.node_id.clone()),
                                target_id: Some(tid.clone()),
                                limit: Some(25),
                                ..Default::default()
                            },
                            None,
                            None,
                            None,
                            None,
                            None,
                            None,
                        )?
                        .items;
                    related_bindings = self
                        .resource_bindings(
                            &QueryFilter {
                                node: Some(proc_view.node_id.clone()),
                                target_id: Some(tid.clone()),
                                limit: Some(50),
                                ..Default::default()
                            },
                            None,
                            None,
                            None,
                        )?
                        .items;
                }
                entity_val = serde_json::to_value(&proc_view)?;
            }
            "pod" => {
                let dossier = self.pod_dossier(node, clean_id)?;
                node_id_out = Some(dossier.pod.node_id.clone());
                activities = dossier.activities.clone();
                for d in &dossier.drift_files {
                    push_blob("drift_content", d.content_sha256.as_deref());
                    push_blob("drift_decrypted", d.decrypted_sha256.as_deref());
                }
                for s in &dossier.sessions {
                    push_blob("session_payload", s.content_sha256.as_deref());
                }
                related_code = self
                    .code_units(
                        &QueryFilter {
                            node: Some(dossier.pod.node_id.clone()),
                            pod: Some(dossier.pod.pod_uid.clone()),
                            limit: Some(25),
                            ..Default::default()
                        },
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                    )?
                    .items;
                entity_val = serde_json::to_value(&dossier)?;
            }
            "file" => {
                let files = self
                    .files(&base_filter, Some(clean_id), None, None, false, false, true)?
                    .items;
                let Some(f) = files.into_iter().next() else {
                    bail!("File '{clean_id}' not found");
                };
                node_id_out = Some(f.node_id.clone());
                for ext in &f.extents {
                    push_blob("file_extent", ext.content_sha256.as_deref());
                }
                activities = self.activities_for_entity_id(&f.node_id, &f.path)?;
                entity_val = serde_json::to_value(&f)?;
            }
            "socket" => {
                let ab = parse_hex_addr(clean_id)
                    .map(|v| v.to_be_bytes().to_vec())
                    .ok_or_else(|| {
                        anyhow::anyhow!("Socket ID must be a hex sock_addr, got '{clean_id}'")
                    })?;
                let mut sql = String::from("SELECT node_id FROM sockets WHERE sock_addr_be = ?");
                let mut p: Vec<SqlVal> = vec![SqlVal::from(ab.clone())];
                if let Some(n) = node {
                    let nids = self.resolve_node_ids(n)?;
                    push_in_clause(&mut sql, &mut p, " AND node_id", &nids);
                }
                sql.push_str(" LIMIT 1");
                let nid: Option<String> = self
                    .conn
                    .query_row(&sql, params_from_iter(p), |r| r.get(0))
                    .optional()?;
                let Some(nid) = nid else {
                    bail!("Socket '{clean_id}' not found");
                };
                let all_socks = self
                    .sockets(
                        &QueryFilter {
                            node: Some(nid.clone()),
                            limit: Some(0),
                            ..Default::default()
                        },
                        None,
                        None,
                        None,
                        None,
                        false,
                        false,
                        true,
                    )?
                    .items;
                let target_hex = format!("{:#x}", parse_hex_addr(clean_id).unwrap());
                let Some(sock) = all_socks.into_iter().find(|s| s.sock_addr == target_hex) else {
                    bail!("Socket '{clean_id}' not found");
                };
                node_id_out = Some(nid.clone());
                for flt in &sock.filters {
                    push_blob("socket_filter", flt.content_sha256.as_deref());
                }
                activities = self.activities_for_entity_id(&nid, &target_hex)?;
                entity_val = serde_json::to_value(&sock)?;
            }
            "pipe" => {
                let target_hex = parse_hex_addr(clean_id)
                    .map(|v| format!("{v:#x}"))
                    .ok_or_else(|| {
                        anyhow::anyhow!("Pipe ID must be a hex pipe_inode_addr, got '{clean_id}'")
                    })?;
                let pipes = self
                    .pipes(
                        &QueryFilter {
                            node: node.map(str::to_string),
                            limit: Some(0),
                            ..Default::default()
                        },
                        false,
                    )?
                    .items;
                let Some(pipe) = pipes.into_iter().find(|p| p.pipe_inode_addr == target_hex) else {
                    bail!("Pipe '{clean_id}' not found");
                };
                node_id_out = Some(pipe.node_id.clone());
                push_blob("pipe_unread", pipe.unread_sha256.as_deref());
                push_blob("pipe_residual", pipe.residual_sha256.as_deref());
                activities = self.activities_for_entity_id(&pipe.node_id, &target_hex)?;
                entity_val = serde_json::to_value(&pipe)?;
            }
            "buffer" | "data_buffer" => {
                let bid: i64 = clean_id.parse().map_err(|_| {
                    anyhow::anyhow!("Buffer ID must be an integer, got '{clean_id}'")
                })?;
                let mut stmt = self.conn.prepare(
                    "SELECT b.buffer_id, b.node_id, b.buffer_kind, b.direction, b.temporal_state,
                            b.process_key, p.host_pid, p.comm, p.pod_uid, p.pod_name,
                            b.tid, b.fd, b.sock_addr_be, b.peer_sk_addr_be, b.pipe_inode_addr_be,
                            b.skb_addr_be, b.buffer_va_be, b.phys_addr_be, b.source_file_offset,
                            b.tcp_seq, b.consumed_bytes, b.byte_length, b.content_sha256,
                            b.preview_text, b.parsed_json
                     FROM data_buffers b
                     LEFT JOIN processes p ON p.node_id = b.node_id AND p.process_key = b.process_key
                     WHERE b.buffer_id = ?1",
                )?;
                let buf = stmt
                    .query_row([bid], |r| {
                        Ok(super::DataBufferView {
                            buffer_id: r.get(0)?,
                            node_id: r.get(1)?,
                            buffer_kind: r.get(2)?,
                            direction: r.get(3)?,
                            temporal_state: r.get(4)?,
                            process_key: r.get(5)?,
                            host_pid: r.get(6)?,
                            comm: r.get(7)?,
                            pod_uid: r.get(8)?,
                            pod_name: r.get(9)?,
                            tid: r.get(10)?,
                            fd: r.get(11)?,
                            sock_addr: opt_addr_hex(r.get(12)?),
                            peer_sk_addr: opt_addr_hex(r.get(13)?),
                            pipe_inode_addr: opt_addr_hex(r.get(14)?),
                            skb_addr: opt_addr_hex(r.get(15)?),
                            buffer_va: opt_addr_hex(r.get(16)?),
                            phys_addr: opt_addr_hex(r.get(17)?),
                            source_file_offset: r.get(18)?,
                            tcp_seq: r.get(19)?,
                            consumed_bytes: r.get(20)?,
                            byte_length: r.get(21)?,
                            content_sha256: opt_sha_hex(r.get(22)?),
                            preview_text: r.get(23)?,
                            parsed_json: parse_opt_json(r.get(24)?),
                        })
                    })
                    .optional()?;
                let Some(buf) = buf else {
                    bail!("Data buffer #{bid} not found");
                };
                node_id_out = Some(buf.node_id.clone());
                push_blob("buffer_payload", buf.content_sha256.as_deref());
                activities = self.activities_for_buffer(bid)?;
                entity_val = serde_json::to_value(&buf)?;
            }
            "session" => {
                let sess = self
                    .conn
                    .query_row(
                        "SELECT session_id, node_id, process_key, target_id, pod_uid, pod_name, pod_namespace,
                                host_pid, comm, source_kind, protocol, direction, temporal_state, fd,
                                sock_addr_be, local_endpoint, remote_endpoint, method, host_header,
                                path_or_uri, status_code, tls_sni, tls_cipher, decrypted, byte_length,
                                content_sha256, preview_text, detail_json
                         FROM sessions WHERE session_id = ?1",
                        [clean_id],
                        row_to_session_view,
                    )
                    .optional()?;
                let Some(sess) = sess else {
                    bail!("Session '{clean_id}' not found");
                };
                node_id_out = Some(sess.node_id.clone());
                push_blob("session_payload", sess.content_sha256.as_deref());
                activities = self.activities_for_session(&sess.session_id)?;
                entity_val = serde_json::to_value(&sess)?;
            }
            "secret" => {
                let sec = self
                    .conn
                    .query_row(
                        "SELECT secret_id, secret_kind, key_or_label, sha256_prefix, raw_value,
                                jwt_namespace, jwt_service_account, jwt_pod_name, jwt_pod_uid,
                                jwt_issuer, jwt_exp, jwt_nbf,
                                origin_node_id, origin_pod_uid, origin_pod_name,
                                sighting_count, cross_pod_spread, cross_node_spread, holder_mismatch,
                                findings_json, basis_json
                         FROM secrets WHERE secret_id = ?1",
                        [clean_id],
                        row_to_secret_view,
                    )
                    .optional()?;
                let Some(mut sec) = sec else {
                    bail!("Secret '{clean_id}' not found");
                };
                sec.sightings = self.sightings_for_secret(&sec.secret_id)?;
                node_id_out = sec.origin_node_id.clone();
                entity_val = serde_json::to_value(&sec)?;
            }
            "drift" | "drift_file" => {
                let d = self
                    .conn
                    .query_row(
                        "SELECT drift_id, node_id, pod_uid, pod_name, pod_namespace, process_key, host_pid,
                                drift_kind, backing_source, file_id, path, fs_type, size_bytes, recovered_bytes,
                                unlinked, sha256, content_sha256, decrypted_sha256, decrypt_basis,
                                preview_text, basis_json
                         FROM drift_files WHERE drift_id = ?1",
                        [clean_id],
                        row_to_drift_view,
                    )
                    .optional()?;
                let Some(d) = d else {
                    bail!("Drift file '{clean_id}' not found");
                };
                node_id_out = Some(d.node_id.clone());
                push_blob("drift_content", d.content_sha256.as_deref());
                push_blob("drift_decrypted", d.decrypted_sha256.as_deref());
                activities = self.activities_for_entity_id(&d.node_id, &d.path)?;
                entity_val = serde_json::to_value(&d)?;
            }
            "code_unit" | "code" | "function" => {
                let detail = self.code_unit_detail(&base_filter, clean_id)?;
                node_id_out = Some(detail.unit.node_id.clone());
                push_blob("code_flow_json", detail.unit.detail_sha256.as_deref());
                if let Some(ref fl) = detail.flow {
                    push_blob("machine_code", fl.machine_code_sha256.as_deref());
                }
                related_code.push(detail.unit.clone());
                entity_val = serde_json::to_value(&detail)?;
            }
            "goroutine" => {
                // Accept `<target_id>:<goid>` or bare `<goid>`.
                let (tid_opt, goid): (Option<&str>, i64) = if let Some((t, g)) =
                    clean_id.rsplit_once(':')
                {
                    (
                        Some(t),
                        g.parse()
                            .map_err(|_| anyhow::anyhow!("Invalid goroutine id '{clean_id}'"))?,
                    )
                } else {
                    (
                        None,
                        clean_id
                            .parse()
                            .map_err(|_| anyhow::anyhow!("Invalid goroutine id '{clean_id}'"))?,
                    )
                };
                let mut g_filter = base_filter.clone();
                g_filter.target_id = tid_opt.map(str::to_string);
                g_filter.limit = Some(0);
                let gs = self.goroutines(&g_filter, None, None, None)?.items;
                let Some(g) = gs.into_iter().find(|x| x.goid == goid) else {
                    bail!("Goroutine '{clean_id}' not found");
                };
                node_id_out = Some(g.node_id.clone());
                if let Some(ref tf) = g.top_func_name {
                    related_code = self
                        .code_units(
                            &QueryFilter {
                                node: Some(g.node_id.clone()),
                                target_id: Some(g.target_id.clone()),
                                limit: Some(10),
                                ..Default::default()
                            },
                            None,
                            Some(tf),
                            None,
                            None,
                            None,
                            None,
                        )?
                        .items;
                }
                entity_val = serde_json::to_value(&g)?;
            }
            "object" | "runtime_object" => {
                let mut sql = String::from(
                    "SELECT o.node_id, o.target_id,
                            (SELECT p.host_pid FROM processes p WHERE p.node_id = o.node_id AND p.target_id = o.target_id LIMIT 1),
                            (SELECT p.comm FROM processes p WHERE p.node_id = o.node_id AND p.target_id = o.target_id LIMIT 1),
                            (SELECT p.pod_uid FROM processes p WHERE p.node_id = o.node_id AND p.target_id = o.target_id LIMIT 1),
                            (SELECT p.pod_name FROM processes p WHERE p.node_id = o.node_id AND p.target_id = o.target_id LIMIT 1),
                            o.object_id, o.input_id, o.addr_be, o.type_name, o.object_kind, o.category,
                            o.is_boilerplate, o.status, o.summary_text, o.fields_json
                     FROM runtime_objects o WHERE o.object_id = ?",
                );
                let mut p: Vec<SqlVal> = vec![SqlVal::from(clean_id.to_string())];
                if let Some(n) = node {
                    let nids = self.resolve_node_ids(n)?;
                    push_in_clause(&mut sql, &mut p, " AND o.node_id", &nids);
                }
                sql.push_str(" LIMIT 1");
                let obj = self
                    .conn
                    .query_row(&sql, params_from_iter(p), |r| {
                        Ok(super::RuntimeObjectView {
                            node_id: r.get(0)?,
                            target_id: r.get(1)?,
                            host_pid: r.get(2)?,
                            comm: r.get(3)?,
                            pod_uid: r.get(4)?,
                            pod_name: r.get(5)?,
                            object_id: r.get(6)?,
                            input_id: r.get(7)?,
                            addr: opt_addr_hex(r.get(8)?),
                            type_name: r.get(9)?,
                            object_kind: r.get(10)?,
                            category: r.get(11)?,
                            is_boilerplate: r.get::<_, i64>(12)? != 0,
                            status: r.get(13)?,
                            summary_text: r.get(14)?,
                            fields_json: parse_opt_json(r.get(15)?),
                        })
                    })
                    .optional()?;
                let Some(obj) = obj else {
                    bail!("Runtime object '{clean_id}' not found");
                };
                node_id_out = Some(obj.node_id.clone());
                related_bindings = self
                    .resource_bindings(
                        &QueryFilter {
                            node: Some(obj.node_id.clone()),
                            target_id: Some(obj.target_id.clone()),
                            limit: Some(50),
                            ..Default::default()
                        },
                        None,
                        None,
                        Some(&obj.object_id),
                    )?
                    .items;
                let outgoing_links = self
                    .runtime_links(
                        &QueryFilter {
                            node: Some(obj.node_id.clone()),
                            target_id: Some(obj.target_id.clone()),
                            limit: Some(50),
                            ..Default::default()
                        },
                        Some(&obj.object_id),
                        None,
                        None,
                        None,
                    )?
                    .items;
                let incoming_links = self
                    .runtime_links(
                        &QueryFilter {
                            node: Some(obj.node_id.clone()),
                            target_id: Some(obj.target_id.clone()),
                            limit: Some(50),
                            ..Default::default()
                        },
                        None,
                        Some(&obj.object_id),
                        None,
                        None,
                    )?
                    .items;
                let roots = self
                    .runtime_roots(
                        &QueryFilter {
                            node: Some(obj.node_id.clone()),
                            target_id: Some(obj.target_id.clone()),
                            limit: Some(25),
                            ..Default::default()
                        },
                        None,
                        Some(&obj.object_id),
                        None,
                    )?
                    .items;
                entity_val = json!({
                    "object": obj,
                    "roots": roots,
                    "outgoing_links": outgoing_links,
                    "incoming_links": incoming_links,
                });
            }
            "activity" => {
                let aid: i64 = clean_id.parse().map_err(|_| {
                    anyhow::anyhow!("Activity ID must be an integer, got '{clean_id}'")
                })?;
                let act = self
                    .conn
                    .query_row(
                        "SELECT activity_id, node_id, dst_node_id, subject_kind, subject_id, subject_label,
                                subject_pod_uid, verb, object_kind, object_id, object_label, object_pod_uid,
                                temporal_state, certainty, basis, order_ns, time_basis, data_buffer_id,
                                session_id, content_sha256, data_bytes, data_preview, detail_json
                         FROM activities WHERE activity_id = ?1",
                        [aid],
                        row_to_activity_view,
                    )
                    .optional()?;
                let Some(mut act) = act else {
                    bail!("Activity #{aid} not found");
                };
                act.evidence = self.evidence_for_activity(aid)?;
                node_id_out = Some(act.node_id.clone());
                push_blob("activity_data", act.content_sha256.as_deref());
                // Link reconstructed code of the subject process if available.
                if act.subject_kind == "process" {
                    let target_id: Option<String> = self
                        .conn
                        .query_row(
                            "SELECT target_id FROM processes WHERE node_id = ?1 AND process_key = ?2",
                            params![&act.node_id, &act.subject_id],
                            |r| r.get(0),
                        )
                        .optional()?
                        .flatten();
                    if let Some(tid) = target_id {
                        related_code = self
                            .code_units(
                                &QueryFilter {
                                    node: Some(act.node_id.clone()),
                                    target_id: Some(tid),
                                    limit: Some(15),
                                    ..Default::default()
                                },
                                None,
                                None,
                                None,
                                None,
                                None,
                                None,
                            )?
                            .items;
                    }
                }
                entity_val = serde_json::to_value(&act)?;
                activities.push(act);
            }
            "structure" | "kernel_structure" => {
                let Some((tn, addr)) = clean_id.split_once('@') else {
                    bail!("Structure entity ID must have the form '<type_name>@<hex_addr>'");
                };
                let detail = self.kernel_structure_detail(node, tn, addr, None)?;
                node_id_out = Some(detail.structure.node_id.clone());
                push_blob("raw_struct", detail.structure.content_sha256.as_deref());
                push_blob("decoded_struct", detail.structure.decoded_sha256.as_deref());
                entity_val = serde_json::to_value(&detail)?;
            }
            "indicator" => {
                let iid: i64 = clean_id.parse().map_err(|_| {
                    anyhow::anyhow!("Indicator ID must be an integer, got '{clean_id}'")
                })?;
                let ind = self
                    .conn
                    .query_row(
                        "SELECT indicator_id, indicator_kind, indicator_value, node_id, pod_uid,
                                process_key, host_pid, source_table, source_key, file_path,
                                recovered_bytes, size_bytes, hash_coverage
                         FROM indicators WHERE indicator_id = ?1",
                        [iid],
                        |r| {
                            Ok(super::IndicatorView {
                                indicator_id: r.get(0)?,
                                indicator_kind: r.get(1)?,
                                indicator_value: r.get(2)?,
                                node_id: r.get(3)?,
                                pod_uid: r.get(4)?,
                                process_key: r.get(5)?,
                                host_pid: r.get(6)?,
                                source_table: r.get(7)?,
                                source_key: r.get(8)?,
                                file_path: r.get(9)?,
                                recovered_bytes: r.get(10)?,
                                size_bytes: r.get(11)?,
                                hash_coverage: r.get(12)?,
                                lookup_target: None,
                                reputation: None,
                            })
                        },
                    )
                    .optional()?;
                let Some(ind) = ind else {
                    bail!("Indicator #{iid} not found");
                };
                node_id_out = Some(ind.node_id.clone());
                activities = self.activities_for_entity_id(&ind.node_id, &ind.indicator_value)?;
                entity_val = serde_json::to_value(&ind)?;
            }
            "anomaly" | "code_anomaly" => {
                let aid: i64 = clean_id.parse().map_err(|_| {
                    anyhow::anyhow!("Anomaly ID must be an integer, got '{clean_id}'")
                })?;
                let anom = self
                    .conn
                    .query_row(
                        "SELECT a.anomaly_id, a.node_id, a.process_key, p.host_pid, p.comm, p.pod_uid, p.pod_name,
                                a.vma_start_va_be, a.page_va_be, a.phys_addr_be, a.anomaly_kind,
                                a.backing_path, a.byte_length, a.diff_bytes, a.content_sha256, a.detail_json
                         FROM code_anomalies a
                         LEFT JOIN processes p ON p.node_id = a.node_id AND p.process_key = a.process_key
                         WHERE a.anomaly_id = ?1",
                        [aid],
                        |r| {
                            Ok(CodeAnomalyView {
                                anomaly_id: r.get(0)?,
                                node_id: r.get(1)?,
                                process_key: r.get(2)?,
                                host_pid: r.get(3)?,
                                comm: r.get(4)?,
                                pod_uid: r.get(5)?,
                                pod_name: r.get(6)?,
                                vma_start_va: req_addr_hex(r.get(7)?),
                                page_va: req_addr_hex(r.get(8)?),
                                phys_addr: opt_addr_hex(r.get(9)?),
                                anomaly_kind: r.get(10)?,
                                backing_path: r.get(11)?,
                                byte_length: r.get(12)?,
                                diff_bytes: r.get(13)?,
                                content_sha256: opt_sha_hex(r.get(14)?),
                                detail_json: parse_opt_json(r.get(15)?),
                            })
                        },
                    )
                    .optional()?;
                let Some(anom) = anom else {
                    bail!("Code anomaly #{aid} not found");
                };
                node_id_out = Some(anom.node_id.clone());
                push_blob("anomaly_page", anom.content_sha256.as_deref());
                activities = self.activities_for_entity_id(&anom.node_id, &anom.process_key)?;
                entity_val = serde_json::to_value(&anom)?;
            }
            "carved" | "carved_artifact" => {
                let cid: i64 = clean_id.parse().map_err(|_| {
                    anyhow::anyhow!("Carved ID must be an integer, got '{clean_id}'")
                })?;
                let c = self
                    .conn
                    .query_row(
                        "SELECT carve_id, node_id, artifact_kind, phys_addr_be, source_file_offset,
                                byte_length, pod_uid, process_key, content_sha256, preview_text, detail_json
                         FROM carved_artifacts WHERE carve_id = ?1",
                        [cid],
                        |r| {
                            Ok(super::CarvedArtifactView {
                                carve_id: r.get(0)?,
                                node_id: r.get(1)?,
                                artifact_kind: r.get(2)?,
                                phys_addr: opt_addr_hex(r.get(3)?),
                                source_file_offset: r.get(4)?,
                                byte_length: r.get(5)?,
                                pod_uid: r.get(6)?,
                                process_key: r.get(7)?,
                                content_sha256: opt_sha_hex(r.get(8)?),
                                preview_text: r.get(9)?,
                                detail_json: parse_opt_json(r.get(10)?),
                            })
                        },
                    )
                    .optional()?;
                let Some(c) = c else {
                    bail!("Carved artifact #{cid} not found");
                };
                node_id_out = Some(c.node_id.clone());
                push_blob("carved_artifact", c.content_sha256.as_deref());
                entity_val = serde_json::to_value(&c)?;
            }
            "host_access" => {
                let ha = self
                    .conn
                    .query_row(
                        "SELECT access_id, node_id, process_key, host_pid, host_tid, pod_uid, pod_name,
                                pod_namespace, container_id, access_kind, severity, status, resource_path,
                                host_path, devname, mount_flags_json, superblock_flags_json, basis, detail_json
                         FROM host_accesses WHERE access_id = ?1",
                        [clean_id],
                        |r| {
                            Ok(super::HostAccessView {
                                access_id: r.get(0)?,
                                node_id: r.get(1)?,
                                process_key: r.get(2)?,
                                host_pid: r.get(3)?,
                                host_tid: r.get(4)?,
                                pod_uid: r.get(5)?,
                                pod_name: r.get(6)?,
                                pod_namespace: r.get(7)?,
                                container_id: r.get(8)?,
                                access_kind: r.get(9)?,
                                severity: r.get(10)?,
                                status: r.get(11)?,
                                resource_path: r.get(12)?,
                                host_path: r.get(13)?,
                                devname: r.get(14)?,
                                mount_flags: parse_opt_json(r.get(15)?),
                                superblock_flags: parse_opt_json(r.get(16)?),
                                basis: r.get(17)?,
                                detail_json: parse_opt_json(r.get(18)?),
                            })
                        },
                    )
                    .optional()?;
                let Some(ha) = ha else {
                    bail!("Host access '{clean_id}' not found");
                };
                node_id_out = Some(ha.node_id.clone());
                if let Some(ref pk) = ha.process_key {
                    activities = self.activities_for_entity_id(&ha.node_id, pk)?;
                }
                entity_val = serde_json::to_value(&ha)?;
            }
            "peer_relation" | "peer" => {
                let rel = self
                    .conn
                    .query_row(
                        "SELECT relation_id, relation_kind, tier, flow_category,
                                src_node_id, src_pod_uid, src_pod_name, src_process_key, src_pid, src_endpoint,
                                dst_node_id, dst_pod_uid, dst_pod_name, dst_process_key, dst_pid, dst_endpoint,
                                service_vip, protocol, state, observed_at, observed_clock_domain, confidence, basis_json
                         FROM peer_relations WHERE relation_id = ?1",
                        [clean_id],
                        row_to_peer_relation_view,
                    )
                    .optional()?;
                let Some(rel) = rel else {
                    bail!("Peer relation '{clean_id}' not found");
                };
                node_id_out = Some(rel.src_node_id.clone());
                entity_val = serde_json::to_value(&rel)?;
            }
            other => {
                bail!(
                    "Unsupported entity kind '{other}' (expected process, pod, file, socket, pipe, buffer, session, secret, drift, code_unit, goroutine, object, activity, structure, indicator, anomaly, carved, host_access, peer_relation)"
                );
            }
        }

        // Also collect blobs attached to any linked activities.
        for a in &activities {
            push_blob("activity_data", a.content_sha256.as_deref());
        }

        // Silence unused import warning for helper used conditionally
        let _ = parse_json_or_empty_arr;

        Ok(EntityDetailView {
            entity_kind: norm_kind,
            entity_id: clean_id.to_string(),
            node_id: node_id_out,
            entity: entity_val,
            activities,
            blobs,
            related_code,
            related_bindings,
        })
    }

    fn activities_for_entity_id(&self, node_id: &str, key: &str) -> Result<Vec<ActivityView>> {
        let mut stmt = self.conn.prepare(
            "SELECT DISTINCT a.activity_id, a.node_id, a.dst_node_id, a.subject_kind, a.subject_id, a.subject_label,
                    a.subject_pod_uid, a.verb, a.object_kind, a.object_id, a.object_label, a.object_pod_uid,
                    a.temporal_state, a.certainty, a.basis, a.order_ns, a.time_basis, a.data_buffer_id,
                    a.session_id, a.content_sha256, a.data_bytes, a.data_preview, a.detail_json
             FROM activities a
             WHERE (a.node_id = ?1 OR a.dst_node_id = ?1)
               AND (
                 a.subject_id = ?2
                 OR a.object_id = ?2
                 OR lower(a.object_label) LIKE '%' || lower(?2) || '%'
                 OR EXISTS (
                     SELECT 1 FROM activity_evidence e
                     WHERE e.activity_id = a.activity_id AND e.source_key LIKE '%' || ?2 || '%'
                 )
               )
             ORDER BY a.activity_id
             LIMIT 100",
        )?;
        let mut items = stmt
            .query_map(params![node_id, key], row_to_activity_view)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for item in &mut items {
            item.evidence = self.evidence_for_activity(item.activity_id)?;
        }
        Ok(items)
    }

    fn activities_for_buffer(&self, buffer_id: i64) -> Result<Vec<ActivityView>> {
        let mut stmt = self.conn.prepare(
            "SELECT activity_id, node_id, dst_node_id, subject_kind, subject_id, subject_label,
                    subject_pod_uid, verb, object_kind, object_id, object_label, object_pod_uid,
                    temporal_state, certainty, basis, order_ns, time_basis, data_buffer_id,
                    session_id, content_sha256, data_bytes, data_preview, detail_json
             FROM activities WHERE data_buffer_id = ?1
             ORDER BY activity_id LIMIT 50",
        )?;
        let mut items = stmt
            .query_map([buffer_id], row_to_activity_view)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for item in &mut items {
            item.evidence = self.evidence_for_activity(item.activity_id)?;
        }
        Ok(items)
    }

    fn activities_for_session(&self, session_id: &str) -> Result<Vec<ActivityView>> {
        let mut stmt = self.conn.prepare(
            "SELECT activity_id, node_id, dst_node_id, subject_kind, subject_id, subject_label,
                    subject_pod_uid, verb, object_kind, object_id, object_label, object_pod_uid,
                    temporal_state, certainty, basis, order_ns, time_basis, data_buffer_id,
                    session_id, content_sha256, data_bytes, data_preview, detail_json
             FROM activities WHERE session_id = ?1
             ORDER BY activity_id LIMIT 50",
        )?;
        let mut items = stmt
            .query_map([session_id], row_to_activity_view)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for item in &mut items {
            item.evidence = self.evidence_for_activity(item.activity_id)?;
        }
        Ok(items)
    }
}
