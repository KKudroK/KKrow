//! Read-only Schema v13 queries for Group 7:
//! - Reconstructed code units (`code_units`), normalized call edges (`code_edges`),
//!   full `StoredFunctionFlow` (disassembly, pseudocode, rust-like, literals, CFG, calls/args),
//!   and recursive SQL CTE call-graph traversal (`call_flow`)
//! - Goroutines, typed runtime objects, runtime roots, runtime links, and resource bindings

use super::{
    append_limit_offset, opt_addr_hex, opt_sha_hex, parse_addr_filter, parse_json_or_empty_arr,
    parse_opt_json, push_in_clause, req_addr_hex, AnalysisReader, BindingFilter, CallFlowNodeView,
    CallFlowView, CodeEdgeView, CodeUnitDetailView, CodeUnitView, GoroutineView, Page, QueryFilter,
    ResourceBindingView, RuntimeLinkView, RuntimeObjectView, RuntimeRootView, DEFAULT_READER_LIMIT,
};
use crate::blob_store::{parse_hex_addr, read_blob_bytes};
use crate::code_store::StoredFunctionFlow;
use anyhow::{bail, Result};
use rusqlite::{params, params_from_iter, types::Value as SqlVal};

impl AnalysisReader {
    /// Resolve optional `(node_id, target_id)` filter sets when `--pod` or `--pid` is specified
    /// on target-scoped runtime tables (`code_units`, `goroutines`, `runtime_objects`, `runtime_roots`, `runtime_links`).
    fn append_target_scope(
        &self,
        where_sql: &mut String,
        params: &mut Vec<SqlVal>,
        alias: &str,
        node_ids: Option<&[String]>,
        pod_uids: Option<&[String]>,
        filter: &QueryFilter,
    ) {
        if let Some(nodes) = node_ids {
            push_in_clause(where_sql, params, &format!(" AND {alias}.node_id"), nodes);
        }
        if let Some(tid) = filter.target_id.as_deref() {
            where_sql.push_str(&format!(" AND {alias}.target_id = ?"));
            params.push(SqlVal::from(tid.to_string()));
        }
        if let Some(pods) = pod_uids {
            if pods.is_empty() {
                where_sql.push_str(" AND 1 = 0");
            } else {
                where_sql.push_str(&format!(
                    " AND EXISTS (SELECT 1 FROM processes p WHERE p.node_id = {alias}.node_id AND p.target_id = {alias}.target_id"
                ));
                push_in_clause(where_sql, params, " AND p.pod_uid", pods);
                where_sql.push(')');
            }
        }
        if let Some(pid) = filter.pid {
            where_sql.push_str(&format!(
                " AND EXISTS (SELECT 1 FROM processes p WHERE p.node_id = {alias}.node_id AND p.target_id = {alias}.target_id AND p.host_pid = ?)"
            ));
            params.push(SqlVal::from(pid));
        }
    }

    // =========================================================================
    // Code Reconstruction: code_units, code_edges, StoredFunctionFlow, call_flow
    // =========================================================================

    #[allow(clippy::too_many_arguments)]
    pub fn code_units(
        &self,
        filter: &QueryFilter,
        module: Option<&str>,
        name: Option<&str>,
        kind: Option<&str>,
        dialect: Option<&str>,
        status: Option<&str>,
        addr_hex: Option<&str>,
    ) -> Result<Page<CodeUnitView>> {
        let node_ids = self.scope_nodes(filter)?;
        let pod_uids = self.scope_pods(filter, node_ids.as_deref())?;
        let mut where_sql = String::from("FROM code_units u WHERE 1=1");
        let mut params: Vec<SqlVal> = Vec::new();
        self.append_target_scope(
            &mut where_sql,
            &mut params,
            "u",
            node_ids.as_deref(),
            pod_uids.as_deref(),
            filter,
        );
        if let Some(m) = module {
            where_sql
                .push_str(" AND lower(COALESCE(u.module_path, '')) LIKE '%' || lower(?) || '%'");
            params.push(SqlVal::from(m.to_string()));
        }
        if let Some(n) = name {
            where_sql.push_str(" AND lower(u.name) LIKE '%' || lower(?) || '%'");
            params.push(SqlVal::from(n.to_string()));
        }
        if let Some(k) = kind {
            where_sql.push_str(" AND lower(u.kind) = lower(?)");
            params.push(SqlVal::from(k.to_string()));
        }
        if let Some(d) = dialect {
            where_sql.push_str(" AND lower(COALESCE(u.dialect, '')) = lower(?)");
            params.push(SqlVal::from(d.to_string()));
        }
        if let Some(s) = status {
            where_sql.push_str(" AND lower(u.status) = lower(?)");
            params.push(SqlVal::from(s.to_string()));
        }
        if let Some(a) = addr_hex {
            let blob = parse_addr_filter(a)?;
            where_sql.push_str(" AND u.start_addr_be <= ? AND u.end_addr_be >= ?");
            params.push(SqlVal::from(blob.to_vec()));
            params.push(SqlVal::from(blob.to_vec()));
        }
        let total = self.count_rows(&where_sql, &params)?;
        let mut sql = format!(
            "SELECT u.node_id, u.target_id, u.unit_id, u.input_id,
                    (SELECT p.host_pid FROM processes p WHERE p.node_id = u.node_id AND p.target_id = u.target_id LIMIT 1),
                    (SELECT p.comm FROM processes p WHERE p.node_id = u.node_id AND p.target_id = u.target_id LIMIT 1),
                    (SELECT p.pod_uid FROM processes p WHERE p.node_id = u.node_id AND p.target_id = u.target_id LIMIT 1),
                    (SELECT p.pod_name FROM processes p WHERE p.node_id = u.node_id AND p.target_id = u.target_id LIMIT 1),
                    u.module_path, u.name, u.kind, u.dialect, u.start_addr_be, u.end_addr_be,
                    u.source_file, u.source_line, u.status, u.cfg_closed, u.detail_sha256,
                    (SELECT count(*) FROM code_edges e WHERE e.node_id = u.node_id AND e.target_id = u.target_id AND e.caller_unit_id = u.unit_id),
                    (SELECT count(*) FROM code_edges e WHERE e.node_id = u.node_id AND e.target_id = u.target_id AND e.callee_unit_id = u.unit_id)
             {where_sql}
             ORDER BY u.node_id, u.target_id, u.start_addr_be, u.unit_id"
        );
        let (offset, eff_limit) =
            append_limit_offset(&mut sql, &mut params, filter, DEFAULT_READER_LIMIT);
        let mut stmt = self.conn.prepare(&sql)?;
        let items = stmt
            .query_map(params_from_iter(params), row_to_code_unit_view)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Page::new(items, total, offset, eff_limit))
    }

    /// Direct query over `code_edges` (independent of any activity linkage).
    pub fn code_edges(
        &self,
        filter: &QueryFilter,
        caller: Option<&str>,
        callee: Option<&str>,
        edge_kind: Option<&str>,
    ) -> Result<Page<CodeEdgeView>> {
        let node_ids = self.scope_nodes(filter)?;
        let pod_uids = self.scope_pods(filter, node_ids.as_deref())?;
        let mut where_sql = String::from(
            "FROM code_edges e
             LEFT JOIN code_units cu ON cu.node_id = e.node_id AND cu.target_id = e.target_id AND cu.unit_id = e.caller_unit_id
             WHERE 1=1",
        );
        let mut params: Vec<SqlVal> = Vec::new();
        self.append_target_scope(
            &mut where_sql,
            &mut params,
            "e",
            node_ids.as_deref(),
            pod_uids.as_deref(),
            filter,
        );
        if let Some(c) = caller {
            where_sql.push_str(
                " AND (e.caller_unit_id = ? OR lower(COALESCE(cu.name, '')) LIKE '%' || lower(?) || '%')",
            );
            params.push(SqlVal::from(c.to_string()));
            params.push(SqlVal::from(c.to_string()));
        }
        if let Some(c) = callee {
            where_sql.push_str(
                " AND (COALESCE(e.callee_unit_id, '') = ? OR lower(COALESCE(e.callee_name, '')) LIKE '%' || lower(?) || '%')",
            );
            params.push(SqlVal::from(c.to_string()));
            params.push(SqlVal::from(c.to_string()));
        }
        if let Some(ek) = edge_kind {
            where_sql.push_str(" AND lower(e.edge_kind) = lower(?)");
            params.push(SqlVal::from(ek.to_string()));
        }
        let total = self.count_rows(&where_sql, &params)?;
        let mut sql = format!(
            "SELECT e.node_id, e.target_id, e.caller_unit_id, cu.name, e.call_index,
                    e.pc_be, e.callee_unit_id, e.callee_name, e.callee_addr_be,
                    e.edge_kind, e.target_status, e.tail
             {where_sql}
             ORDER BY e.node_id, e.target_id, e.caller_unit_id, e.call_index"
        );
        let (offset, eff_limit) =
            append_limit_offset(&mut sql, &mut params, filter, DEFAULT_READER_LIMIT);
        let mut stmt = self.conn.prepare(&sql)?;
        let items = stmt
            .query_map(params_from_iter(params), row_to_code_edge_view)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Page::new(items, total, offset, eff_limit))
    }

    /// Resolve a single `code_units` row by `unit_id`, exact name, hex address, or unique name match.
    pub(crate) fn resolve_code_unit(
        &self,
        filter: &QueryFilter,
        selector: &str,
    ) -> Result<CodeUnitView> {
        let clean = selector.trim();
        let node_ids = self.scope_nodes(filter)?;
        let pod_uids = self.scope_pods(filter, node_ids.as_deref())?;
        let mut where_sql = String::from("FROM code_units u WHERE 1=1");
        let mut params: Vec<SqlVal> = Vec::new();
        self.append_target_scope(
            &mut where_sql,
            &mut params,
            "u",
            node_ids.as_deref(),
            pod_uids.as_deref(),
            filter,
        );

        let maybe_addr = parse_hex_addr(clean).map(|v| v.to_be_bytes().to_vec());
        if let Some(ref ab) = maybe_addr {
            where_sql.push_str(
                " AND (u.unit_id = ? OR u.start_addr_be = ? OR (u.start_addr_be <= ? AND u.end_addr_be >= ?) OR lower(u.name) = lower(?))",
            );
            params.push(SqlVal::from(clean.to_string()));
            params.push(SqlVal::from(ab.clone()));
            params.push(SqlVal::from(ab.clone()));
            params.push(SqlVal::from(ab.clone()));
            params.push(SqlVal::from(clean.to_string()));
        } else {
            where_sql.push_str(
                " AND (u.unit_id = ? OR lower(u.name) = lower(?) OR lower(u.name) LIKE '%' || lower(?) || '%')",
            );
            params.push(SqlVal::from(clean.to_string()));
            params.push(SqlVal::from(clean.to_string()));
            params.push(SqlVal::from(clean.to_string()));
        }

        let sql = format!(
            "SELECT u.node_id, u.target_id, u.unit_id, u.input_id,
                    (SELECT p.host_pid FROM processes p WHERE p.node_id = u.node_id AND p.target_id = u.target_id LIMIT 1),
                    (SELECT p.comm FROM processes p WHERE p.node_id = u.node_id AND p.target_id = u.target_id LIMIT 1),
                    (SELECT p.pod_uid FROM processes p WHERE p.node_id = u.node_id AND p.target_id = u.target_id LIMIT 1),
                    (SELECT p.pod_name FROM processes p WHERE p.node_id = u.node_id AND p.target_id = u.target_id LIMIT 1),
                    u.module_path, u.name, u.kind, u.dialect, u.start_addr_be, u.end_addr_be,
                    u.source_file, u.source_line, u.status, u.cfg_closed, u.detail_sha256,
                    (SELECT count(*) FROM code_edges e WHERE e.node_id = u.node_id AND e.target_id = u.target_id AND e.caller_unit_id = u.unit_id),
                    (SELECT count(*) FROM code_edges e WHERE e.node_id = u.node_id AND e.target_id = u.target_id AND e.callee_unit_id = u.unit_id)
             {where_sql}
             ORDER BY
               CASE WHEN u.unit_id = ? THEN 0
                    WHEN lower(u.name) = lower(?) THEN 1
                    ELSE 2 END,
               u.node_id, u.target_id, u.start_addr_be
             LIMIT 1"
        );
        params.push(SqlVal::from(clean.to_string()));
        params.push(SqlVal::from(clean.to_string()));

        let mut stmt = self.conn.prepare(&sql)?;
        let mut rows = stmt.query_map(params_from_iter(params), row_to_code_unit_view)?;
        match rows.next() {
            Some(Ok(unit)) => Ok(unit),
            Some(Err(e)) => Err(e.into()),
            None => bail!("Code unit '{clean}' not found in code_units"),
        }
    }

    pub(crate) fn load_stored_flow(
        &self,
        detail_sha_hex: Option<&str>,
    ) -> Result<Option<StoredFunctionFlow>> {
        let Some(hex_str) = detail_sha_hex else {
            return Ok(None);
        };
        let Ok(digest) = hex::decode(hex_str) else {
            return Ok(None);
        };
        let Some(bytes) = read_blob_bytes(&self.conn, &digest)? else {
            return Ok(None);
        };
        let flow: StoredFunctionFlow = serde_json::from_slice(&bytes)?;
        Ok(Some(flow))
    }

    /// Inspect one reconstructed code unit including full disassembly, pseudocode, rust-like view,
    /// literals, CFG blocks/edges, calls/arguments, and incoming/outgoing `code_edges`.
    pub fn code_unit_detail(
        &self,
        filter: &QueryFilter,
        selector: &str,
    ) -> Result<CodeUnitDetailView> {
        let unit = self.resolve_code_unit(filter, selector)?;
        let flow = self.load_stored_flow(unit.detail_sha256.as_deref())?;

        let mut out_stmt = self.conn.prepare(
            "SELECT e.node_id, e.target_id, e.caller_unit_id, cu.name, e.call_index,
                    e.pc_be, e.callee_unit_id, e.callee_name, e.callee_addr_be,
                    e.edge_kind, e.target_status, e.tail
             FROM code_edges e
             LEFT JOIN code_units cu ON cu.node_id = e.node_id AND cu.target_id = e.target_id AND cu.unit_id = e.caller_unit_id
             WHERE e.node_id = ?1 AND e.target_id = ?2 AND e.caller_unit_id = ?3
             ORDER BY e.call_index",
        )?;
        let outgoing_edges = out_stmt
            .query_map(
                params![&unit.node_id, &unit.target_id, &unit.unit_id],
                row_to_code_edge_view,
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;

        let mut in_stmt = self.conn.prepare(
            "SELECT e.node_id, e.target_id, e.caller_unit_id, cu.name, e.call_index,
                    e.pc_be, e.callee_unit_id, e.callee_name, e.callee_addr_be,
                    e.edge_kind, e.target_status, e.tail
             FROM code_edges e
             LEFT JOIN code_units cu ON cu.node_id = e.node_id AND cu.target_id = e.target_id AND cu.unit_id = e.caller_unit_id
             WHERE e.node_id = ?1 AND e.target_id = ?2 AND e.callee_unit_id = ?3
             ORDER BY e.caller_unit_id, e.call_index",
        )?;
        let incoming_edges = in_stmt
            .query_map(
                params![&unit.node_id, &unit.target_id, &unit.unit_id],
                row_to_code_edge_view,
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;

        Ok(CodeUnitDetailView {
            unit,
            flow,
            outgoing_edges,
            incoming_edges,
        })
    }

    /// Recursive SQL CTE traversal of `code_edges` (`callees`, `callers`, or `both`, depth 1..=6).
    pub fn call_flow(
        &self,
        filter: &QueryFilter,
        selector: &str,
        direction: &str,
        max_depth: usize,
        include_flow: bool,
    ) -> Result<CallFlowView> {
        let depth = max_depth.clamp(1, 6);
        let dir = match direction.to_ascii_lowercase().as_str() {
            "callees" | "down" | "out" => "callees",
            "callers" | "up" | "in" => "callers",
            "both" => "both",
            other => {
                bail!("Unsupported flow direction '{other}' (expected callees, callers, or both)")
            }
        };
        let root = self.resolve_code_unit(filter, selector)?;
        let flow = if include_flow {
            self.load_stored_flow(root.detail_sha256.as_deref())?
        } else {
            None
        };

        let mut graph_edges = Vec::new();
        if dir == "callees" || dir == "both" {
            let mut stmt = self.conn.prepare(
                "WITH RECURSIVE walk(depth, caller_id, callee_id, callee_name, callee_addr_be, pc_be, edge_kind, target_status, tail, path) AS (
                    SELECT 1, e.caller_unit_id, e.callee_unit_id, e.callee_name, e.callee_addr_be,
                           e.pc_be, e.edge_kind, e.target_status, e.tail,
                           '|' || e.caller_unit_id || '|' || COALESCE(e.callee_unit_id, '') || '|'
                    FROM code_edges e
                    WHERE e.node_id = ?1 AND e.target_id = ?2 AND e.caller_unit_id = ?3
                    UNION ALL
                    SELECT w.depth + 1, e.caller_unit_id, e.callee_unit_id, e.callee_name, e.callee_addr_be,
                           e.pc_be, e.edge_kind, e.target_status, e.tail,
                           w.path || COALESCE(e.callee_unit_id, '') || '|'
                    FROM walk w
                    JOIN code_edges e
                      ON e.node_id = ?1 AND e.target_id = ?2 AND e.caller_unit_id = w.callee_id
                    WHERE w.depth < ?4
                      AND w.callee_id IS NOT NULL
                      AND (e.callee_unit_id IS NULL OR instr(w.path, '|' || e.callee_unit_id || '|') = 0)
                )
                SELECT w.depth, w.caller_id, cu.name, w.callee_id, w.callee_name, w.callee_addr_be,
                       w.pc_be, w.edge_kind, w.target_status, w.tail
                FROM walk w
                LEFT JOIN code_units cu
                  ON cu.node_id = ?1 AND cu.target_id = ?2 AND cu.unit_id = w.caller_id
                ORDER BY w.depth, w.caller_id, w.pc_be
                LIMIT 500",
            )?;
            let mut rows = stmt.query(params![
                &root.node_id,
                &root.target_id,
                &root.unit_id,
                depth as i64
            ])?;
            while let Some(r) = rows.next()? {
                graph_edges.push(CallFlowNodeView {
                    depth: r.get(0)?,
                    direction: "callee".to_string(),
                    node_id: root.node_id.clone(),
                    target_id: root.target_id.clone(),
                    caller_unit_id: r.get(1)?,
                    caller_name: r.get(2)?,
                    callee_unit_id: r.get(3)?,
                    callee_name: r.get(4)?,
                    callee_addr: opt_addr_hex(r.get(5)?),
                    pc: req_addr_hex(r.get(6)?),
                    edge_kind: r.get(7)?,
                    target_status: r.get(8)?,
                    tail: r.get::<_, i64>(9)? != 0,
                });
            }
        }

        if dir == "callers" || dir == "both" {
            let mut stmt = self.conn.prepare(
                "WITH RECURSIVE walk(depth, caller_id, callee_id, callee_name, callee_addr_be, pc_be, edge_kind, target_status, tail, path) AS (
                    SELECT 1, e.caller_unit_id, e.callee_unit_id, e.callee_name, e.callee_addr_be,
                           e.pc_be, e.edge_kind, e.target_status, e.tail,
                           '|' || COALESCE(e.callee_unit_id, '') || '|' || e.caller_unit_id || '|'
                    FROM code_edges e
                    WHERE e.node_id = ?1 AND e.target_id = ?2 AND e.callee_unit_id = ?3
                    UNION ALL
                    SELECT w.depth + 1, e.caller_unit_id, e.callee_unit_id, e.callee_name, e.callee_addr_be,
                           e.pc_be, e.edge_kind, e.target_status, e.tail,
                           w.path || e.caller_unit_id || '|'
                    FROM walk w
                    JOIN code_edges e
                      ON e.node_id = ?1 AND e.target_id = ?2 AND e.callee_unit_id = w.caller_id
                    WHERE w.depth < ?4
                      AND instr(w.path, '|' || e.caller_unit_id || '|') = 0
                )
                SELECT w.depth, w.caller_id, cu.name, w.callee_id, w.callee_name, w.callee_addr_be,
                       w.pc_be, w.edge_kind, w.target_status, w.tail
                FROM walk w
                LEFT JOIN code_units cu
                  ON cu.node_id = ?1 AND cu.target_id = ?2 AND cu.unit_id = w.caller_id
                ORDER BY w.depth, w.caller_id, w.pc_be
                LIMIT 500",
            )?;
            let mut rows = stmt.query(params![
                &root.node_id,
                &root.target_id,
                &root.unit_id,
                depth as i64
            ])?;
            while let Some(r) = rows.next()? {
                graph_edges.push(CallFlowNodeView {
                    depth: r.get(0)?,
                    direction: "caller".to_string(),
                    node_id: root.node_id.clone(),
                    target_id: root.target_id.clone(),
                    caller_unit_id: r.get(1)?,
                    caller_name: r.get(2)?,
                    callee_unit_id: r.get(3)?,
                    callee_name: r.get(4)?,
                    callee_addr: opt_addr_hex(r.get(5)?),
                    pc: req_addr_hex(r.get(6)?),
                    edge_kind: r.get(7)?,
                    target_status: r.get(8)?,
                    tail: r.get::<_, i64>(9)? != 0,
                });
            }
        }

        Ok(CallFlowView {
            root,
            direction: dir.to_string(),
            max_depth: depth,
            flow,
            graph_edges,
        })
    }

    // =========================================================================
    // Goroutines, Runtime Objects, Roots, Links, Resource Bindings
    // =========================================================================

    pub fn goroutines(
        &self,
        filter: &QueryFilter,
        status: Option<&str>,
        waitreason: Option<&str>,
        func: Option<&str>,
    ) -> Result<Page<GoroutineView>> {
        let node_ids = self.scope_nodes(filter)?;
        let pod_uids = self.scope_pods(filter, node_ids.as_deref())?;
        let mut where_sql = String::from("FROM goroutines g WHERE 1=1");
        let mut params: Vec<SqlVal> = Vec::new();
        self.append_target_scope(
            &mut where_sql,
            &mut params,
            "g",
            node_ids.as_deref(),
            pod_uids.as_deref(),
            filter,
        );
        if let Some(st) = status {
            where_sql
                .push_str(" AND lower(COALESCE(g.status_label, '')) LIKE '%' || lower(?) || '%'");
            params.push(SqlVal::from(st.to_string()));
        }
        if let Some(wr) = waitreason {
            where_sql
                .push_str(" AND lower(COALESCE(g.waitreason, '')) LIKE '%' || lower(?) || '%'");
            params.push(SqlVal::from(wr.to_string()));
        }
        if let Some(fnm) = func {
            where_sql.push_str(
                " AND (lower(COALESCE(g.top_func_name, '')) LIKE '%' || lower(?) || '%'
                       OR lower(g.frames_json) LIKE '%' || lower(?) || '%')",
            );
            params.push(SqlVal::from(fnm.to_string()));
            params.push(SqlVal::from(fnm.to_string()));
        }
        let total = self.count_rows(&where_sql, &params)?;
        let mut sql = format!(
            "SELECT g.node_id, g.target_id,
                    (SELECT p.host_pid FROM processes p WHERE p.node_id = g.node_id AND p.target_id = g.target_id LIMIT 1),
                    (SELECT p.comm FROM processes p WHERE p.node_id = g.node_id AND p.target_id = g.target_id LIMIT 1),
                    (SELECT p.pod_uid FROM processes p WHERE p.node_id = g.node_id AND p.target_id = g.target_id LIMIT 1),
                    (SELECT p.pod_name FROM processes p WHERE p.node_id = g.node_id AND p.target_id = g.target_id LIMIT 1),
                    g.goid, g.g_addr_be, g.tid, g.atomicstatus, g.status_label, g.waitreason,
                    g.top_func_name, g.top_pc_be, g.stack_lo_be, g.stack_hi_be, g.frame_count, g.frames_json
             {where_sql}
             ORDER BY g.node_id, g.target_id, g.goid, g.g_addr_be"
        );
        let (offset, eff_limit) =
            append_limit_offset(&mut sql, &mut params, filter, DEFAULT_READER_LIMIT);
        let mut stmt = self.conn.prepare(&sql)?;
        let items = stmt
            .query_map(params_from_iter(params), |r| {
                let frames_raw: String = r.get(17)?;
                Ok(GoroutineView {
                    node_id: r.get(0)?,
                    target_id: r.get(1)?,
                    host_pid: r.get(2)?,
                    comm: r.get(3)?,
                    pod_uid: r.get(4)?,
                    pod_name: r.get(5)?,
                    goid: r.get(6)?,
                    g_addr: opt_addr_hex(r.get(7)?),
                    tid: r.get(8)?,
                    atomicstatus: r.get(9)?,
                    status_label: r.get(10)?,
                    waitreason: r.get(11)?,
                    top_func_name: r.get(12)?,
                    top_pc: opt_addr_hex(r.get(13)?),
                    stack_lo: opt_addr_hex(r.get(14)?),
                    stack_hi: opt_addr_hex(r.get(15)?),
                    frame_count: r.get(16)?,
                    frames: parse_json_or_empty_arr(&frames_raw),
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Page::new(items, total, offset, eff_limit))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn runtime_objects(
        &self,
        filter: &QueryFilter,
        type_name: Option<&str>,
        kind: Option<&str>,
        category: Option<&str>,
        include_boilerplate: bool,
        search: Option<&str>,
        include_fields: bool,
    ) -> Result<Page<RuntimeObjectView>> {
        let node_ids = self.scope_nodes(filter)?;
        let pod_uids = self.scope_pods(filter, node_ids.as_deref())?;
        let mut where_sql = String::from("FROM runtime_objects o WHERE 1=1");
        let mut params: Vec<SqlVal> = Vec::new();
        self.append_target_scope(
            &mut where_sql,
            &mut params,
            "o",
            node_ids.as_deref(),
            pod_uids.as_deref(),
            filter,
        );
        if !include_boilerplate {
            where_sql.push_str(" AND o.is_boilerplate = 0");
        }
        if let Some(tn) = type_name {
            where_sql.push_str(" AND lower(o.type_name) LIKE '%' || lower(?) || '%'");
            params.push(SqlVal::from(tn.to_string()));
        }
        if let Some(k) = kind {
            where_sql.push_str(" AND lower(o.object_kind) = lower(?)");
            params.push(SqlVal::from(k.to_string()));
        }
        if let Some(cat) = category {
            where_sql.push_str(" AND lower(o.category) = lower(?)");
            params.push(SqlVal::from(cat.to_string()));
        }
        if let Some(q) = search {
            where_sql.push_str(
                " AND (lower(o.type_name) LIKE '%' || lower(?) || '%'
                       OR lower(COALESCE(o.summary_text, '')) LIKE '%' || lower(?) || '%'
                       OR lower(COALESCE(o.fields_json, '')) LIKE '%' || lower(?) || '%')",
            );
            for _ in 0..3 {
                params.push(SqlVal::from(q.to_string()));
            }
        }
        let total = self.count_rows(&where_sql, &params)?;
        let mut sql = format!(
            "SELECT o.node_id, o.target_id,
                    (SELECT p.host_pid FROM processes p WHERE p.node_id = o.node_id AND p.target_id = o.target_id LIMIT 1),
                    (SELECT p.comm FROM processes p WHERE p.node_id = o.node_id AND p.target_id = o.target_id LIMIT 1),
                    (SELECT p.pod_uid FROM processes p WHERE p.node_id = o.node_id AND p.target_id = o.target_id LIMIT 1),
                    (SELECT p.pod_name FROM processes p WHERE p.node_id = o.node_id AND p.target_id = o.target_id LIMIT 1),
                    o.object_id, o.input_id, o.addr_be, o.type_name, o.object_kind, o.category,
                    o.is_boilerplate, o.status, o.summary_text, o.fields_json
             {where_sql}
             ORDER BY o.node_id, o.target_id, o.category, o.type_name, o.object_id"
        );
        let (offset, eff_limit) =
            append_limit_offset(&mut sql, &mut params, filter, DEFAULT_READER_LIMIT);
        let mut stmt = self.conn.prepare(&sql)?;
        let items = stmt
            .query_map(params_from_iter(params), |r| {
                let raw_fields: Option<String> = r.get(15)?;
                Ok(RuntimeObjectView {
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
                    fields_json: if include_fields {
                        parse_opt_json(raw_fields)
                    } else {
                        None
                    },
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Page::new(items, total, offset, eff_limit))
    }

    pub fn runtime_roots(
        &self,
        filter: &QueryFilter,
        kind: Option<&str>,
        object_id: Option<&str>,
        func: Option<&str>,
    ) -> Result<Page<RuntimeRootView>> {
        let node_ids = self.scope_nodes(filter)?;
        let pod_uids = self.scope_pods(filter, node_ids.as_deref())?;
        let mut where_sql = String::from("FROM runtime_roots r WHERE 1=1");
        let mut params: Vec<SqlVal> = Vec::new();
        self.append_target_scope(
            &mut where_sql,
            &mut params,
            "r",
            node_ids.as_deref(),
            pod_uids.as_deref(),
            filter,
        );
        if let Some(k) = kind {
            where_sql.push_str(" AND lower(r.kind) = lower(?)");
            params.push(SqlVal::from(k.to_string()));
        }
        if let Some(oid) = object_id {
            where_sql.push_str(" AND r.target_object_id = ?");
            params.push(SqlVal::from(oid.to_string()));
        }
        if let Some(fnm) = func {
            where_sql.push_str(" AND lower(COALESCE(r.func_name, '')) LIKE '%' || lower(?) || '%'");
            params.push(SqlVal::from(fnm.to_string()));
        }
        let total = self.count_rows(&where_sql, &params)?;
        let mut sql = format!(
            "SELECT r.node_id, r.target_id, r.root_id, r.input_id, r.kind, r.root_name,
                    r.goroutine_addr_be, r.frame_index, r.slot_addr_be, r.value_addr_be,
                    r.func_name, r.raw_pc_be, r.status, r.target_object_id, r.basis
             {where_sql}
             ORDER BY r.node_id, r.target_id, r.root_id"
        );
        let (offset, eff_limit) =
            append_limit_offset(&mut sql, &mut params, filter, DEFAULT_READER_LIMIT);
        let mut stmt = self.conn.prepare(&sql)?;
        let items = stmt
            .query_map(params_from_iter(params), |r| {
                Ok(RuntimeRootView {
                    node_id: r.get(0)?,
                    target_id: r.get(1)?,
                    root_id: r.get(2)?,
                    input_id: r.get(3)?,
                    kind: r.get(4)?,
                    root_name: r.get(5)?,
                    goroutine_addr: opt_addr_hex(r.get(6)?),
                    frame_index: r.get(7)?,
                    slot_addr: req_addr_hex(r.get(8)?),
                    value_addr: opt_addr_hex(r.get(9)?),
                    func_name: r.get(10)?,
                    raw_pc: opt_addr_hex(r.get(11)?),
                    status: r.get(12)?,
                    target_object_id: r.get(13)?,
                    basis: r.get(14)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Page::new(items, total, offset, eff_limit))
    }

    pub fn runtime_links(
        &self,
        filter: &QueryFilter,
        source_id: Option<&str>,
        dst_id: Option<&str>,
        relationship: Option<&str>,
        member: Option<&str>,
    ) -> Result<Page<RuntimeLinkView>> {
        let node_ids = self.scope_nodes(filter)?;
        let pod_uids = self.scope_pods(filter, node_ids.as_deref())?;
        let mut where_sql = String::from("FROM runtime_links l WHERE 1=1");
        let mut params: Vec<SqlVal> = Vec::new();
        self.append_target_scope(
            &mut where_sql,
            &mut params,
            "l",
            node_ids.as_deref(),
            pod_uids.as_deref(),
            filter,
        );
        if let Some(s) = source_id {
            where_sql.push_str(" AND l.source_id = ?");
            params.push(SqlVal::from(s.to_string()));
        }
        if let Some(d) = dst_id {
            where_sql.push_str(" AND l.dst_id = ?");
            params.push(SqlVal::from(d.to_string()));
        }
        if let Some(rel) = relationship {
            where_sql.push_str(" AND lower(l.relationship) = lower(?)");
            params.push(SqlVal::from(rel.to_string()));
        }
        if let Some(m) = member {
            where_sql
                .push_str(" AND lower(COALESCE(l.member_name, '')) LIKE '%' || lower(?) || '%'");
            params.push(SqlVal::from(m.to_string()));
        }
        let total = self.count_rows(&where_sql, &params)?;
        let mut sql = format!(
            "SELECT l.node_id, l.target_id, l.link_id, l.source_id, l.dst_id,
                    l.relationship, l.member_name, l.element_index, l.status, l.basis
             {where_sql}
             ORDER BY l.node_id, l.target_id, l.link_id"
        );
        let (offset, eff_limit) =
            append_limit_offset(&mut sql, &mut params, filter, DEFAULT_READER_LIMIT);
        let mut stmt = self.conn.prepare(&sql)?;
        let items = stmt
            .query_map(params_from_iter(params), |r| {
                Ok(RuntimeLinkView {
                    node_id: r.get(0)?,
                    target_id: r.get(1)?,
                    link_id: r.get(2)?,
                    source_id: r.get(3)?,
                    dst_id: r.get(4)?,
                    relationship: r.get(5)?,
                    member_name: r.get(6)?,
                    element_index: r.get(7)?,
                    status: r.get(8)?,
                    basis: r.get(9)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Page::new(items, total, offset, eff_limit))
    }

    pub fn resource_bindings(
        &self,
        filter: &QueryFilter,
        runtime_family: Option<&str>,
        resource_kind: Option<&str>,
        object_id: Option<&str>,
    ) -> Result<Page<ResourceBindingView>> {
        self.resource_bindings_with_object_filter(
            filter,
            runtime_family,
            resource_kind,
            object_id,
            false,
        )
    }

    pub fn resource_bindings_with_object_filter(
        &self,
        filter: &QueryFilter,
        runtime_family: Option<&str>,
        resource_kind: Option<&str>,
        object_id: Option<&str>,
        object_backed_only: bool,
    ) -> Result<Page<ResourceBindingView>> {
        self.bindings(
            filter,
            BindingFilter {
                runtime_family,
                resource_kind,
                object_id,
                object_backed_only,
                comm: None,
            },
        )
    }

    pub fn bindings(
        &self,
        filter: &QueryFilter,
        BindingFilter {
            runtime_family,
            resource_kind,
            object_id,
            object_backed_only,
            comm,
        }: BindingFilter<'_>,
    ) -> Result<Page<ResourceBindingView>> {
        let node_ids = self.scope_nodes(filter)?;
        let pod_uids = self.scope_pods(filter, node_ids.as_deref())?;
        // Some bindings have only a core target. Resolve it only when the process is unique on this node.
        let process_key = if comm.is_some() {
            "COALESCE(b.process_key, (SELECT MIN(c.process_key) FROM processes c
              WHERE c.node_id=b.node_id AND c.target_id=b.target_id HAVING COUNT(*)=1))"
        } else {
            "b.process_key"
        };
        let mut where_sql = format!(
            "FROM resource_bindings b
             LEFT JOIN processes p ON p.node_id = b.node_id AND p.process_key = {process_key}
             LEFT JOIN runtime_objects o ON o.node_id = b.node_id AND o.target_id = b.target_id
                                        AND o.object_id = b.object_id
             WHERE 1=1",
        );
        if object_backed_only {
            where_sql.push_str(" AND o.object_id IS NOT NULL");
        }
        let mut params: Vec<SqlVal> = Vec::new();
        if let Some(ref nodes) = node_ids {
            push_in_clause(&mut where_sql, &mut params, " AND b.node_id", nodes);
        }
        if let Some(ref pods) = pod_uids {
            push_in_clause(&mut where_sql, &mut params, " AND p.pod_uid", pods);
        }
        if let Some(pid) = filter.pid {
            where_sql.push_str(" AND p.host_pid = ?");
            params.push(SqlVal::from(pid));
        }
        if let Some(tid) = filter.target_id.as_deref() {
            where_sql.push_str(" AND b.target_id = ?");
            params.push(SqlVal::from(tid.to_string()));
        }
        if let Some(rt) = runtime_family {
            where_sql.push_str(" AND lower(b.runtime_family) = lower(?)");
            params.push(SqlVal::from(rt.to_string()));
        }
        if let Some(rk) = resource_kind {
            where_sql.push_str(" AND lower(b.resource_kind) = lower(?)");
            params.push(SqlVal::from(rk.to_string()));
        }
        if let Some(oid) = object_id {
            where_sql.push_str(" AND b.object_id = ?");
            params.push(SqlVal::from(oid.to_string()));
        }
        if let Some(name) = comm {
            where_sql.push_str(" AND (lower(p.comm) LIKE ? OR kkrow_basename(p.exe_path) LIKE ?
                OR kkrow_basename(CASE WHEN json_valid(p.argv_json) THEN json_extract(p.argv_json,'$[0]') END) LIKE ?)");
            let pattern = format!("%{}%", name.to_ascii_lowercase());
            params.extend([
                pattern.clone().into(),
                pattern.clone().into(),
                pattern.into(),
            ]);
        }
        let total = self.count_rows(&where_sql, &params)?;
        let mut sql = format!(
            "SELECT b.binding_id, b.node_id, b.target_id, b.process_key, p.host_pid, p.pod_uid, p.pod_name,
                    b.runtime_family, b.object_id, b.handle_type, b.binding_kind, b.fd,
                    b.resource_kind, b.resource_key, b.sock_addr_be, b.file_path,
                    b.local_endpoint, b.remote_endpoint, b.basis, o.object_id IS NOT NULL
             {where_sql}
             ORDER BY b.binding_id"
        );
        let (offset, eff_limit) =
            append_limit_offset(&mut sql, &mut params, filter, DEFAULT_READER_LIMIT);
        let mut stmt = self.conn.prepare(&sql)?;
        let items = stmt
            .query_map(params_from_iter(params), |r| {
                Ok(ResourceBindingView {
                    binding_id: r.get(0)?,
                    node_id: r.get(1)?,
                    target_id: r.get(2)?,
                    process_key: r.get(3)?,
                    host_pid: r.get(4)?,
                    pod_uid: r.get(5)?,
                    pod_name: r.get(6)?,
                    runtime_family: r.get(7)?,
                    object_id: r.get(8)?,
                    handle_type: r.get(9)?,
                    binding_kind: r.get(10)?,
                    fd: r.get(11)?,
                    resource_kind: r.get(12)?,
                    resource_key: r.get(13)?,
                    sock_addr: opt_addr_hex(r.get(14)?),
                    file_path: r.get(15)?,
                    local_endpoint: r.get(16)?,
                    remote_endpoint: r.get(17)?,
                    basis: r.get(18)?,
                    object_backed: r.get(19)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Page::new(items, total, offset, eff_limit))
    }
}

pub(crate) fn row_to_code_unit_view(r: &rusqlite::Row<'_>) -> rusqlite::Result<CodeUnitView> {
    Ok(CodeUnitView {
        node_id: r.get(0)?,
        target_id: r.get(1)?,
        unit_id: r.get(2)?,
        input_id: r.get(3)?,
        host_pid: r.get(4)?,
        comm: r.get(5)?,
        pod_uid: r.get(6)?,
        pod_name: r.get(7)?,
        module_path: r.get(8)?,
        name: r.get(9)?,
        kind: r.get(10)?,
        dialect: r.get(11)?,
        start_addr: req_addr_hex(r.get(12)?),
        end_addr: req_addr_hex(r.get(13)?),
        source_file: r.get(14)?,
        source_line: r.get(15)?,
        status: r.get(16)?,
        cfg_closed: r.get::<_, Option<i64>>(17)?.map(|v| v != 0),
        detail_sha256: opt_sha_hex(r.get(18)?),
        outgoing_edge_count: r.get(19)?,
        incoming_edge_count: r.get(20)?,
    })
}

pub(crate) fn row_to_code_edge_view(r: &rusqlite::Row<'_>) -> rusqlite::Result<CodeEdgeView> {
    Ok(CodeEdgeView {
        node_id: r.get(0)?,
        target_id: r.get(1)?,
        caller_unit_id: r.get(2)?,
        caller_name: r.get(3)?,
        call_index: r.get(4)?,
        pc: req_addr_hex(r.get(5)?),
        callee_unit_id: r.get(6)?,
        callee_name: r.get(7)?,
        callee_addr: opt_addr_hex(r.get(8)?),
        edge_kind: r.get(9)?,
        target_status: r.get(10)?,
        tail: r.get::<_, i64>(11)? != 0,
    })
}
