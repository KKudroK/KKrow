//! Read-only Schema v13 queries for Groups 1–4:
//! - Metadata (`analysis_runs`, `capture_nodes`, `inputs`, `coverage`, `diagnostics`)
//! - Raw Memory & ELF Core Inventory (`content_blobs`, `memory_regions`, `memory_gaps`,
//!   `memory_extents`, `elf_notes`, `elf_threads`, `elf_file_mappings`)
//! - Kernel ISF Inventory (`kernel_type_layouts`, `kernel_structures`, `kernel_field_reads`)
//! - Processes, Candidates, Threads, VMAs, Code Anomalies & Namespaces

use super::{
    append_limit_offset, format_bytes_payload, opt_addr_hex, opt_sha_hex, parse_addr_filter,
    parse_json_or_empty_arr, parse_json_or_empty_obj, parse_opt_json, parse_string_vec,
    push_in_clause, req_addr_hex, AnalysisReader, BytesReadView, CaptureNodeView, CodeAnomalyView,
    ContentBlobMetaView, CoverageView, DiagnosticCounts, DiagnosticView, ElfFileMappingView,
    ElfNoteView, ElfThreadView, InputView, KernelFieldReadView, KernelStructureDetailView,
    KernelStructureView, KernelTypeLayoutView, MemoryExtentView, MemoryGapView, MemoryRegionView,
    NamespaceView, Page, ProcessCandidateView, ProcessView, QueryFilter, RunSummaryView,
    TableCountSummary, ThreadView, VmaView, DEFAULT_READER_LIMIT,
};
use crate::blob_store::{
    addr_to_blob, blob_to_addr, parse_hex_addr, read_blob_by_hex, read_blob_bytes,
};
use anyhow::{bail, ensure, Context, Result};
use rusqlite::{params, params_from_iter, types::Value as SqlVal, OptionalExtension};
use serde_json::Value;

impl AnalysisReader {
    // =========================================================================
    // Group 1: Metadata
    // =========================================================================

    pub fn summary(&self) -> Result<RunSummaryView> {
        #[allow(clippy::type_complexity)]
        let (
            run_id,
            schema_version,
            tool_version,
            mode,
            started_at,
            finished_at,
            overall_status,
            view_state,
            total_nodes,
            total_pods,
            total_processes,
            total_activities,
            summary_raw,
        ): (
            String,
            i64,
            String,
            String,
            String,
            String,
            String,
            String,
            i64,
            i64,
            i64,
            i64,
            String,
        ) = self.conn.query_row(
            "SELECT run_id, schema_version, tool_version, mode, started_at, finished_at,
                    overall_status, view_state, total_nodes, total_pods, total_processes,
                    total_activities, summary_json
             FROM analysis_runs ORDER BY started_at DESC LIMIT 1",
            [],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                    r.get(8)?,
                    r.get(9)?,
                    r.get(10)?,
                    r.get(11)?,
                    r.get(12)?,
                ))
            },
        )?;

        let tbl_count = |name: &str| -> Result<i64> {
            let sql = format!("SELECT count(*) FROM {name}");
            Ok(self.conn.query_row(&sql, [], |r| r.get(0))?)
        };

        let (pod_observations, unique_pods) = crate::pod_inventory::pod_counts(&self.conn)?;
        let counts = TableCountSummary {
            inputs: tbl_count("inputs")?,
            content_blobs: tbl_count("content_blobs")?,
            memory_regions: tbl_count("memory_regions")?,
            memory_gaps: tbl_count("memory_gaps")?,
            memory_extents: tbl_count("memory_extents")?,
            elf_notes: tbl_count("elf_notes")?,
            elf_threads: tbl_count("elf_threads")?,
            elf_file_mappings: tbl_count("elf_file_mappings")?,
            kernel_type_layouts: tbl_count("kernel_type_layouts")?,
            kernel_structures: tbl_count("kernel_structures")?,
            kernel_field_reads: tbl_count("kernel_field_reads")?,
            processes: tbl_count("processes")?,
            process_candidates: tbl_count("process_candidates")?,
            threads: tbl_count("threads")?,
            vmas: tbl_count("vmas")?,
            code_anomalies: tbl_count("code_anomalies")?,
            namespaces: tbl_count("namespaces")?,
            open_files: tbl_count("open_files")?,
            files: tbl_count("files")?,
            file_extents: tbl_count("file_extents")?,
            pipes: tbl_count("pipes")?,
            sockets: tbl_count("sockets")?,
            socket_owners: tbl_count("socket_owners")?,
            socket_filters: tbl_count("socket_filters")?,
            data_buffers: tbl_count("data_buffers")?,
            conntrack: tbl_count("conntrack")?,
            neighbors: tbl_count("neighbors")?,
            host_accesses: tbl_count("host_accesses")?,
            kernel_log: tbl_count("kernel_log")?,
            carved_artifacts: tbl_count("carved_artifacts")?,
            code_units: tbl_count("code_units")?,
            code_edges: tbl_count("code_edges")?,
            goroutines: tbl_count("goroutines")?,
            runtime_objects: tbl_count("runtime_objects")?,
            runtime_roots: tbl_count("runtime_roots")?,
            runtime_links: tbl_count("runtime_links")?,
            resource_bindings: tbl_count("resource_bindings")?,
            pods: pod_observations,
            secrets: tbl_count("secrets")?,
            secret_sightings: tbl_count("secret_sightings")?,
            sessions: tbl_count("sessions")?,
            peer_relations: tbl_count("peer_relations")?,
            drift_files: tbl_count("drift_files")?,
            replica_differences: tbl_count("replica_differences")?,
            indicators: tbl_count("indicators")?,
            activities: tbl_count("activities")?,
            activity_evidence: tbl_count("activity_evidence")?,
            coverage: tbl_count("coverage")?,
            diagnostics: tbl_count("diagnostics")?,
        };

        let mut diagnostic_counts = DiagnosticCounts::default();
        let mut dstmt = self
            .conn
            .prepare("SELECT severity, count(*) FROM diagnostics GROUP BY severity")?;
        let mut drows = dstmt.query([])?;
        while let Some(r) = drows.next()? {
            let sev: String = r.get(0)?;
            let cnt: i64 = r.get(1)?;
            match sev.as_str() {
                "info" => diagnostic_counts.info = cnt,
                "warning" => diagnostic_counts.warning = cnt,
                "error" => diagnostic_counts.error = cnt,
                _ => {}
            }
        }

        let nodes = self
            .nodes(&QueryFilter {
                limit: Some(0),
                ..Default::default()
            })?
            .items;

        Ok(RunSummaryView {
            run_id,
            schema_version,
            tool_version,
            mode,
            started_at,
            finished_at,
            overall_status,
            view_state,
            total_nodes,
            total_pods,
            unique_pods: Some(unique_pods),
            pod_observations: Some(pod_observations),
            total_processes,
            total_activities,
            counts,
            nodes,
            diagnostic_counts,
            summary_json: parse_json_or_empty_obj(&summary_raw),
        })
    }

    pub fn nodes(&self, filter: &QueryFilter) -> Result<Page<CaptureNodeView>> {
        let node_ids = self.scope_nodes(filter)?;
        let mut where_sql = String::from("FROM capture_nodes n WHERE 1=1");
        let mut params: Vec<SqlVal> = Vec::new();
        if let Some(ref nodes) = node_ids {
            push_in_clause(&mut where_sql, &mut params, " AND n.node_id", nodes);
        }
        let total = self.count_rows(&where_sql, &params)?;

        let mut sql = format!(
            "SELECT n.node_id, n.run_id, n.node_name, n.boot_id, n.capture_id, n.kernel_release,
                    n.capture_policy, n.policy_status, n.policy_note,
                    n.ram_bytes_total, n.selected_bytes, n.excluded_bytes,
                    n.kaslr_slide_be, n.root_pgt_phys_be,
                    n.capture_started_at, n.capture_ended_at,
                    n.capture_started_ns, n.capture_ended_ns,
                    n.isolation_status, n.overall_status, n.isf_path,
                    (SELECT count(*) FROM pods p WHERE p.node_id = n.node_id),
                    (SELECT count(*) FROM processes pr WHERE pr.node_id = n.node_id),
                    (SELECT count(*) FROM inputs i WHERE i.node_id = n.node_id),
                    (SELECT count(*) FROM activities a WHERE a.node_id = n.node_id)
             {where_sql}
             ORDER BY n.node_name, n.node_id"
        );
        let (offset, eff_limit) =
            append_limit_offset(&mut sql, &mut params, filter, DEFAULT_READER_LIMIT);
        let mut stmt = self.conn.prepare(&sql)?;
        let items = stmt
            .query_map(params_from_iter(params), |r| {
                Ok(CaptureNodeView {
                    node_id: r.get(0)?,
                    run_id: r.get(1)?,
                    node_name: r.get(2)?,
                    boot_id: r.get(3)?,
                    capture_id: r.get(4)?,
                    kernel_release: r.get(5)?,
                    capture_policy: r.get(6)?,
                    policy_status: r.get(7)?,
                    policy_note: r.get(8)?,
                    ram_bytes_total: r.get(9)?,
                    selected_bytes: r.get(10)?,
                    excluded_bytes: r.get(11)?,
                    kaslr_slide: opt_addr_hex(r.get(12)?),
                    root_pgt_phys: opt_addr_hex(r.get(13)?),
                    capture_started_at: r.get(14)?,
                    capture_ended_at: r.get(15)?,
                    capture_started_ns: r.get(16)?,
                    capture_ended_ns: r.get(17)?,
                    isolation_status: r.get(18)?,
                    overall_status: r.get(19)?,
                    isf_path: r.get(20)?,
                    pod_count: r.get(21)?,
                    process_count: r.get(22)?,
                    input_count: r.get(23)?,
                    activity_count: r.get(24)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Page::new(items, total, offset, eff_limit))
    }

    pub fn inputs(
        &self,
        filter: &QueryFilter,
        kind: Option<&str>,
        status: Option<&str>,
    ) -> Result<Page<InputView>> {
        let node_ids = self.scope_nodes(filter)?;
        let mut where_sql = String::from("FROM inputs WHERE 1=1");
        let mut params: Vec<SqlVal> = Vec::new();
        if let Some(ref nodes) = node_ids {
            push_in_clause(&mut where_sql, &mut params, " AND node_id", nodes);
        }
        if let Some(tid) = filter.target_id.as_deref() {
            where_sql.push_str(" AND target_id = ?");
            params.push(SqlVal::from(tid.to_string()));
        }
        if let Some(k) = kind {
            where_sql.push_str(" AND lower(input_kind) = lower(?)");
            params.push(SqlVal::from(k.to_string()));
        }
        if let Some(s) = status {
            where_sql.push_str(" AND lower(capture_status) = lower(?)");
            params.push(SqlVal::from(s.to_string()));
        }
        let total = self.count_rows(&where_sql, &params)?;
        let mut sql = format!(
            "SELECT node_id, input_id, run_id, input_kind, file_path, sha256, size_bytes,
                    captured_started_at, captured_ended_at, capture_started_ns, capture_ended_ns,
                    clock_domain, capture_status, address_space, target_id,
                    inventory_status, inventory_detail
             {where_sql}
             ORDER BY node_id, input_kind, input_id"
        );
        let (offset, eff_limit) =
            append_limit_offset(&mut sql, &mut params, filter, DEFAULT_READER_LIMIT);
        let mut stmt = self.conn.prepare(&sql)?;
        let items = stmt
            .query_map(params_from_iter(params), |r| {
                Ok(InputView {
                    node_id: r.get(0)?,
                    input_id: r.get(1)?,
                    run_id: r.get(2)?,
                    input_kind: r.get(3)?,
                    file_path: r.get(4)?,
                    sha256: r.get(5)?,
                    size_bytes: r.get(6)?,
                    captured_started_at: r.get(7)?,
                    captured_ended_at: r.get(8)?,
                    capture_started_ns: r.get(9)?,
                    capture_ended_ns: r.get(10)?,
                    clock_domain: r.get(11)?,
                    capture_status: r.get(12)?,
                    address_space: r.get(13)?,
                    target_id: r.get(14)?,
                    inventory_status: r.get(15)?,
                    inventory_detail: r.get(16)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Page::new(items, total, offset, eff_limit))
    }

    pub fn coverage(
        &self,
        filter: &QueryFilter,
        subsystem: Option<&str>,
        capped_only: bool,
    ) -> Result<Page<CoverageView>> {
        let node_ids = self.scope_nodes(filter)?;
        let mut where_sql = String::from("FROM coverage WHERE 1=1");
        let mut params: Vec<SqlVal> = Vec::new();
        if let Some(ref nodes) = node_ids {
            push_in_clause(&mut where_sql, &mut params, " AND node_id", nodes);
        }
        if let Some(sub) = subsystem {
            where_sql.push_str(" AND lower(subsystem) LIKE '%' || lower(?) || '%'");
            params.push(SqlVal::from(sub.to_string()));
        }
        if capped_only {
            where_sql.push_str(" AND capped = 1");
        }
        let total = self.count_rows(&where_sql, &params)?;
        let mut sql = format!(
            "SELECT coverage_id, node_id, subsystem, scope_kind, item_count, capped,
                    limit_value, omitted_count, status, note
             {where_sql}
             ORDER BY node_id, subsystem, coverage_id"
        );
        let (offset, eff_limit) =
            append_limit_offset(&mut sql, &mut params, filter, DEFAULT_READER_LIMIT);
        let mut stmt = self.conn.prepare(&sql)?;
        let items = stmt
            .query_map(params_from_iter(params), |r| {
                Ok(CoverageView {
                    coverage_id: r.get(0)?,
                    node_id: r.get(1)?,
                    subsystem: r.get(2)?,
                    scope_kind: r.get(3)?,
                    item_count: r.get(4)?,
                    capped: r.get::<_, i64>(5)? != 0,
                    limit_value: r.get(6)?,
                    omitted_count: r.get(7)?,
                    status: r.get(8)?,
                    note: r.get(9)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Page::new(items, total, offset, eff_limit))
    }

    pub fn diagnostics(
        &self,
        filter: &QueryFilter,
        severity: Option<&str>,
        stage: Option<&str>,
        code: Option<&str>,
    ) -> Result<Page<DiagnosticView>> {
        let node_ids = self.scope_nodes(filter)?;
        let mut where_sql = String::from("FROM diagnostics WHERE 1=1");
        let mut params: Vec<SqlVal> = Vec::new();
        if let Some(ref nodes) = node_ids {
            push_in_clause(&mut where_sql, &mut params, " AND node_id", nodes);
        }
        if let Some(tid) = filter.target_id.as_deref() {
            where_sql.push_str(" AND target_id = ?");
            params.push(SqlVal::from(tid.to_string()));
        }
        if let Some(sev) = severity {
            where_sql.push_str(" AND lower(severity) = lower(?)");
            params.push(SqlVal::from(sev.to_string()));
        }
        if let Some(st) = stage {
            where_sql.push_str(" AND lower(stage) LIKE '%' || lower(?) || '%'");
            params.push(SqlVal::from(st.to_string()));
        }
        if let Some(c) = code {
            where_sql.push_str(" AND lower(code) LIKE '%' || lower(?) || '%'");
            params.push(SqlVal::from(c.to_string()));
        }
        let total = self.count_rows(&where_sql, &params)?;
        let mut sql = format!(
            "SELECT diagnostic_id, node_id, stage, severity, code, target_id, message, detail_json
             {where_sql}
             ORDER BY diagnostic_id"
        );
        let (offset, eff_limit) =
            append_limit_offset(&mut sql, &mut params, filter, DEFAULT_READER_LIMIT);
        let mut stmt = self.conn.prepare(&sql)?;
        let items = stmt
            .query_map(params_from_iter(params), |r| {
                Ok(DiagnosticView {
                    diagnostic_id: r.get(0)?,
                    node_id: r.get(1)?,
                    stage: r.get(2)?,
                    severity: r.get(3)?,
                    code: r.get(4)?,
                    target_id: r.get(5)?,
                    message: r.get(6)?,
                    detail_json: parse_opt_json(r.get(7)?),
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Page::new(items, total, offset, eff_limit))
    }

    // =========================================================================
    // Group 2: Raw Memory & ELF Core Inventory + Standalone Bytes Reader
    // =========================================================================

    pub fn list_blobs(&self, filter: &QueryFilter) -> Result<Page<ContentBlobMetaView>> {
        let total: i64 = self
            .conn
            .query_row("SELECT count(*) FROM content_blobs", [], |r| r.get(0))?;
        let mut sql = String::from(
            "SELECT sha256, encoding, raw_length, length(data) FROM content_blobs ORDER BY raw_length DESC, sha256",
        );
        let mut params: Vec<SqlVal> = Vec::new();
        let (offset, eff_limit) =
            append_limit_offset(&mut sql, &mut params, filter, DEFAULT_READER_LIMIT);
        let mut stmt = self.conn.prepare(&sql)?;
        let items = stmt
            .query_map(params_from_iter(params), |r| {
                let sha: Vec<u8> = r.get(0)?;
                Ok(ContentBlobMetaView {
                    sha256: hex::encode(sha),
                    encoding: r.get(1)?,
                    raw_length: r.get(2)?,
                    stored_length: r.get(3)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Page::new(items, total, offset, eff_limit))
    }

    pub fn read_bytes_by_sha256(
        &self,
        sha_hex: &str,
        byte_offset: usize,
        length: usize,
        format: &str,
        include_raw: bool,
    ) -> Result<BytesReadView> {
        let Some((digest, raw)) = read_blob_by_hex(&self.conn, sha_hex)? else {
            bail!("Blob '{sha_hex}' not found in content_blobs");
        };
        let encoding: String = self
            .conn
            .query_row(
                "SELECT encoding FROM content_blobs WHERE sha256 = ?1",
                [&digest[..]],
                |r| r.get(0),
            )
            .unwrap_or_else(|_| "raw".to_string());
        let total_length = raw.len();
        let start = byte_offset.min(total_length);
        let max_len = if length == 0 {
            total_length.saturating_sub(start)
        } else {
            length.min(total_length.saturating_sub(start))
        };
        let slice = &raw[start..start + max_len];
        let formatted = format_bytes_payload(slice, format)?;
        Ok(BytesReadView {
            source_kind: "content_blob".to_string(),
            sha256: Some(hex::encode(digest)),
            node_id: None,
            input_id: None,
            start_addr: None,
            offset: start,
            requested_length: length,
            returned_length: slice.len(),
            total_length,
            encoding,
            format: format.to_string(),
            data: formatted,
            raw_bytes: if include_raw {
                Some(slice.to_vec())
            } else {
                None
            },
        })
    }

    /// Reassemble bytes at `[addr, addr + length)` for an `input_id` directly from
    /// `memory_regions` + `memory_extents` + `content_blobs` (zero dump dependency).
    pub fn read_bytes_at_addr(
        &self,
        node: Option<&str>,
        input_id: &str,
        addr_hex: &str,
        length: usize,
        format: &str,
        include_raw: bool,
    ) -> Result<BytesReadView> {
        let req_addr = parse_hex_addr(addr_hex)
            .with_context(|| format!("Invalid hex address '{addr_hex}'"))?;
        ensure!(
            length > 0 && length <= 16 * 1024 * 1024,
            "Length must be in 1..=16777216"
        );
        let req_end = req_addr.saturating_add(length as u64);

        let node_ids = match node {
            Some(n) => Some(self.resolve_node_ids(n)?),
            None => None,
        };

        // Find matching region(s) covering req_addr.
        let mut sql = String::from(
            "SELECT node_id, region_index, start_addr_be, byte_length
             FROM memory_regions
             WHERE input_id = ?",
        );
        let mut params: Vec<SqlVal> = vec![SqlVal::from(input_id.to_string())];
        if let Some(ref nodes) = node_ids {
            push_in_clause(&mut sql, &mut params, " AND node_id", nodes);
        }
        sql.push_str(" ORDER BY start_addr_be");
        let mut stmt = self.conn.prepare(&sql)?;
        let regions: Vec<(String, i64, u64, u64)> = stmt
            .query_map(params_from_iter(params), |r| {
                let nid: String = r.get(0)?;
                let ridx: i64 = r.get(1)?;
                let sblob: Vec<u8> = r.get(2)?;
                let blen: i64 = r.get(3)?;
                Ok((
                    nid,
                    ridx,
                    blob_to_addr(&sblob).unwrap_or(0),
                    u64::try_from(blen).unwrap_or(0),
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;

        let covering: Vec<_> = regions
            .into_iter()
            .filter(|(_, _, s, len)| {
                let e = s.saturating_add(*len);
                req_addr < e && req_end > *s
            })
            .collect();
        if covering.is_empty() {
            bail!(
                "Address {addr_hex} (len={length}) is not covered by any stored memory_region in input '{input_id}'"
            );
        }
        let chosen_node = covering[0].0.clone();
        let mut out = vec![0u8; length];
        let mut any_populated = false;

        for (nid, ridx, reg_start, _reg_len) in covering {
            if nid != chosen_node {
                continue;
            }
            let mut estmt = self.conn.prepare(
                "SELECT extent_offset, byte_length, status, content_sha256
                 FROM memory_extents
                 WHERE node_id = ?1 AND input_id = ?2 AND region_index = ?3
                 ORDER BY extent_offset",
            )?;
            let mut rows = estmt.query(params![&nid, input_id, ridx])?;
            while let Some(r) = rows.next()? {
                let ext_off = u64::try_from(r.get::<_, i64>(0)?).unwrap_or(0);
                let ext_len = u64::try_from(r.get::<_, i64>(1)?).unwrap_or(0);
                let status: String = r.get(2)?;
                let sha: Option<Vec<u8>> = r.get(3)?;
                let ext_start = reg_start.saturating_add(ext_off);
                let ext_end = ext_start.saturating_add(ext_len);
                let ov_start = req_addr.max(ext_start);
                let ov_end = req_end.min(ext_end);
                if ov_start >= ov_end {
                    continue;
                }
                let dst_off = (ov_start - req_addr) as usize;
                let src_off = (ov_start - ext_start) as usize;
                let copy_len = (ov_end - ov_start) as usize;
                match status.as_str() {
                    "zero" => {
                        any_populated = true;
                        // out is already zero-initialized
                    }
                    "stored" => {
                        if let Some(digest) = sha {
                            if let Some(blob) = read_blob_bytes(&self.conn, &digest)? {
                                let avail = blob.len().saturating_sub(src_off).min(copy_len);
                                out[dst_off..dst_off + avail]
                                    .copy_from_slice(&blob[src_off..src_off + avail]);
                                any_populated = true;
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        if !any_populated {
            bail!(
                "No stored or zero memory_extents cover {addr_hex}..{:#x} in input '{input_id}'",
                req_end
            );
        }

        let formatted = format_bytes_payload(&out, format)?;
        Ok(BytesReadView {
            source_kind: "memory_extent".to_string(),
            sha256: None,
            node_id: Some(chosen_node),
            input_id: Some(input_id.to_string()),
            start_addr: Some(format!("{req_addr:#x}")),
            offset: 0,
            requested_length: length,
            returned_length: out.len(),
            total_length: out.len(),
            encoding: "assembled".to_string(),
            format: format.to_string(),
            data: formatted,
            raw_bytes: if include_raw { Some(out) } else { None },
        })
    }

    pub fn memory_regions(
        &self,
        filter: &QueryFilter,
        input_id: Option<&str>,
        status: Option<&str>,
        path: Option<&str>,
    ) -> Result<Page<MemoryRegionView>> {
        let node_ids = self.scope_nodes(filter)?;
        let mut where_sql = String::from("FROM memory_regions r WHERE 1=1");
        let mut params: Vec<SqlVal> = Vec::new();
        if let Some(ref nodes) = node_ids {
            push_in_clause(&mut where_sql, &mut params, " AND r.node_id", nodes);
        }
        if let Some(tid) = filter.target_id.as_deref() {
            where_sql.push_str(
                " AND EXISTS (SELECT 1 FROM inputs i WHERE i.node_id = r.node_id AND i.input_id = r.input_id AND i.target_id = ?)",
            );
            params.push(SqlVal::from(tid.to_string()));
        }
        if let Some(inp) = input_id {
            where_sql.push_str(" AND r.input_id = ?");
            params.push(SqlVal::from(inp.to_string()));
        }
        if let Some(st) = status {
            where_sql.push_str(" AND lower(r.status) = lower(?)");
            params.push(SqlVal::from(st.to_string()));
        }
        if let Some(p) = path {
            where_sql.push_str(" AND lower(COALESCE(r.path, '')) LIKE '%' || lower(?) || '%'");
            params.push(SqlVal::from(p.to_string()));
        }
        let total = self.count_rows(&where_sql, &params)?;
        let mut sql = format!(
            "SELECT r.node_id, r.input_id, r.region_index, r.start_addr_be, r.byte_length,
                    r.file_offset, r.file_length, r.flags, r.status, r.kind, r.path
             {where_sql}
             ORDER BY r.node_id, r.input_id, r.region_index"
        );
        let (offset, eff_limit) =
            append_limit_offset(&mut sql, &mut params, filter, DEFAULT_READER_LIMIT);
        let mut stmt = self.conn.prepare(&sql)?;
        let items = stmt
            .query_map(params_from_iter(params), |r| {
                Ok(MemoryRegionView {
                    node_id: r.get(0)?,
                    input_id: r.get(1)?,
                    region_index: r.get(2)?,
                    start_addr: req_addr_hex(r.get(3)?),
                    byte_length: r.get(4)?,
                    file_offset: r.get(5)?,
                    file_length: r.get(6)?,
                    flags: r.get(7)?,
                    status: r.get(8)?,
                    kind: r.get(9)?,
                    path: r.get(10)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Page::new(items, total, offset, eff_limit))
    }

    pub fn memory_gaps(
        &self,
        filter: &QueryFilter,
        input_id: Option<&str>,
        status: Option<&str>,
    ) -> Result<Page<MemoryGapView>> {
        let node_ids = self.scope_nodes(filter)?;
        let mut where_sql = String::from("FROM memory_gaps g WHERE 1=1");
        let mut params: Vec<SqlVal> = Vec::new();
        if let Some(ref nodes) = node_ids {
            push_in_clause(&mut where_sql, &mut params, " AND g.node_id", nodes);
        }
        if let Some(tid) = filter.target_id.as_deref() {
            where_sql.push_str(
                " AND EXISTS (SELECT 1 FROM inputs i WHERE i.node_id = g.node_id AND i.input_id = g.input_id AND i.target_id = ?)",
            );
            params.push(SqlVal::from(tid.to_string()));
        }
        if let Some(inp) = input_id {
            where_sql.push_str(" AND g.input_id = ?");
            params.push(SqlVal::from(inp.to_string()));
        }
        if let Some(st) = status {
            where_sql.push_str(" AND lower(g.status) = lower(?)");
            params.push(SqlVal::from(st.to_string()));
        }
        let total = self.count_rows(&where_sql, &params)?;
        let mut sql = format!(
            "SELECT g.node_id, g.input_id, g.gap_index, g.manifest_input_id, g.start_addr_be,
                    g.byte_length, g.status, g.reason, g.errno
             {where_sql}
             ORDER BY g.node_id, g.input_id, g.gap_index"
        );
        let (offset, eff_limit) =
            append_limit_offset(&mut sql, &mut params, filter, DEFAULT_READER_LIMIT);
        let mut stmt = self.conn.prepare(&sql)?;
        let items = stmt
            .query_map(params_from_iter(params), |r| {
                Ok(MemoryGapView {
                    node_id: r.get(0)?,
                    input_id: r.get(1)?,
                    gap_index: r.get(2)?,
                    manifest_input_id: r.get(3)?,
                    start_addr: req_addr_hex(r.get(4)?),
                    byte_length: r.get(5)?,
                    status: r.get(6)?,
                    reason: r.get(7)?,
                    errno: r.get(8)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Page::new(items, total, offset, eff_limit))
    }

    pub fn memory_extents(
        &self,
        filter: &QueryFilter,
        input_id: Option<&str>,
        status: Option<&str>,
    ) -> Result<Page<MemoryExtentView>> {
        let node_ids = self.scope_nodes(filter)?;
        let mut where_sql = String::from("FROM memory_extents e WHERE 1=1");
        let mut params: Vec<SqlVal> = Vec::new();
        if let Some(ref nodes) = node_ids {
            push_in_clause(&mut where_sql, &mut params, " AND e.node_id", nodes);
        }
        if let Some(tid) = filter.target_id.as_deref() {
            where_sql.push_str(
                " AND EXISTS (SELECT 1 FROM inputs i WHERE i.node_id = e.node_id AND i.input_id = e.input_id AND i.target_id = ?)",
            );
            params.push(SqlVal::from(tid.to_string()));
        }
        if let Some(inp) = input_id {
            where_sql.push_str(" AND e.input_id = ?");
            params.push(SqlVal::from(inp.to_string()));
        }
        if let Some(st) = status {
            where_sql.push_str(" AND lower(e.status) = lower(?)");
            params.push(SqlVal::from(st.to_string()));
        }
        let total = self.count_rows(&where_sql, &params)?;
        let mut sql = format!(
            "SELECT e.node_id, e.input_id, e.region_index, e.extent_offset, e.byte_length,
                    e.status, e.source_file_offset, e.content_sha256
             {where_sql}
             ORDER BY e.node_id, e.input_id, e.region_index, e.extent_offset"
        );
        let (offset, eff_limit) =
            append_limit_offset(&mut sql, &mut params, filter, DEFAULT_READER_LIMIT);
        let mut stmt = self.conn.prepare(&sql)?;
        let items = stmt
            .query_map(params_from_iter(params), |r| {
                Ok(MemoryExtentView {
                    node_id: r.get(0)?,
                    input_id: r.get(1)?,
                    region_index: r.get(2)?,
                    extent_offset: r.get(3)?,
                    byte_length: r.get(4)?,
                    status: r.get(5)?,
                    source_file_offset: r.get(6)?,
                    content_sha256: opt_sha_hex(r.get(7)?),
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Page::new(items, total, offset, eff_limit))
    }

    pub fn elf_notes(
        &self,
        filter: &QueryFilter,
        input_id: Option<&str>,
    ) -> Result<Page<ElfNoteView>> {
        let node_ids = self.scope_nodes(filter)?;
        let mut where_sql = String::from("FROM elf_notes n WHERE 1=1");
        let mut params: Vec<SqlVal> = Vec::new();
        if let Some(ref nodes) = node_ids {
            push_in_clause(&mut where_sql, &mut params, " AND n.node_id", nodes);
        }
        if let Some(tid) = filter.target_id.as_deref() {
            where_sql.push_str(
                " AND EXISTS (SELECT 1 FROM inputs i WHERE i.node_id = n.node_id AND i.input_id = n.input_id AND i.target_id = ?)",
            );
            params.push(SqlVal::from(tid.to_string()));
        }
        if let Some(inp) = input_id {
            where_sql.push_str(" AND n.input_id = ?");
            params.push(SqlVal::from(inp.to_string()));
        }
        let total = self.count_rows(&where_sql, &params)?;
        let mut sql = format!(
            "SELECT n.node_id, n.input_id, n.note_index, n.note_name, n.note_type, n.kind,
                    n.file_offset, n.descriptor_length, n.decode_state, n.content_sha256, n.decoded_json
             {where_sql}
             ORDER BY n.node_id, n.input_id, n.note_index"
        );
        let (offset, eff_limit) =
            append_limit_offset(&mut sql, &mut params, filter, DEFAULT_READER_LIMIT);
        let mut stmt = self.conn.prepare(&sql)?;
        let items = stmt
            .query_map(params_from_iter(params), |r| {
                Ok(ElfNoteView {
                    node_id: r.get(0)?,
                    input_id: r.get(1)?,
                    note_index: r.get(2)?,
                    note_name: r.get(3)?,
                    note_type: r.get(4)?,
                    kind: r.get(5)?,
                    file_offset: r.get(6)?,
                    descriptor_length: r.get(7)?,
                    decode_state: r.get(8)?,
                    content_sha256: opt_sha_hex(r.get(9)?),
                    decoded_json: parse_opt_json(r.get(10)?),
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Page::new(items, total, offset, eff_limit))
    }

    pub fn elf_threads(
        &self,
        filter: &QueryFilter,
        input_id: Option<&str>,
    ) -> Result<Page<ElfThreadView>> {
        let node_ids = self.scope_nodes(filter)?;
        let mut where_sql = String::from("FROM elf_threads t WHERE 1=1");
        let mut params: Vec<SqlVal> = Vec::new();
        if let Some(ref nodes) = node_ids {
            push_in_clause(&mut where_sql, &mut params, " AND t.node_id", nodes);
        }
        if let Some(tid) = filter.target_id.as_deref() {
            where_sql.push_str(
                " AND EXISTS (SELECT 1 FROM inputs i WHERE i.node_id = t.node_id AND i.input_id = t.input_id AND i.target_id = ?)",
            );
            params.push(SqlVal::from(tid.to_string()));
        }
        if let Some(inp) = input_id {
            where_sql.push_str(" AND t.input_id = ?");
            params.push(SqlVal::from(inp.to_string()));
        }
        let total = self.count_rows(&where_sql, &params)?;
        let mut sql = format!(
            "SELECT t.node_id, t.input_id, t.thread_index, t.tid, t.pid, t.ppid, t.pgrp, t.sid,
                    t.current_signal, t.si_signo, t.si_code, t.si_errno, t.sigpend, t.sighold,
                    t.utime_us, t.stime_us, t.fault_addr_be, t.sig_sender_pid, t.sig_sender_uid,
                    t.rip_be, t.rsp_be, t.rbp_be, t.rax_be, t.orig_rax, t.regs_json
             {where_sql}
             ORDER BY t.node_id, t.input_id, t.thread_index"
        );
        let (offset, eff_limit) =
            append_limit_offset(&mut sql, &mut params, filter, DEFAULT_READER_LIMIT);
        let mut stmt = self.conn.prepare(&sql)?;
        let items = stmt
            .query_map(params_from_iter(params), |r| {
                Ok(ElfThreadView {
                    node_id: r.get(0)?,
                    input_id: r.get(1)?,
                    thread_index: r.get(2)?,
                    tid: r.get(3)?,
                    pid: r.get(4)?,
                    ppid: r.get(5)?,
                    pgrp: r.get(6)?,
                    sid: r.get(7)?,
                    current_signal: r.get(8)?,
                    si_signo: r.get(9)?,
                    si_code: r.get(10)?,
                    si_errno: r.get(11)?,
                    sigpend: r.get(12)?,
                    sighold: r.get(13)?,
                    utime_us: r.get(14)?,
                    stime_us: r.get(15)?,
                    fault_addr: opt_addr_hex(r.get(16)?),
                    sig_sender_pid: r.get(17)?,
                    sig_sender_uid: r.get(18)?,
                    rip: opt_addr_hex(r.get(19)?),
                    rsp: opt_addr_hex(r.get(20)?),
                    rbp: opt_addr_hex(r.get(21)?),
                    rax: opt_addr_hex(r.get(22)?),
                    orig_rax: r.get(23)?,
                    regs_json: parse_opt_json(r.get(24)?),
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Page::new(items, total, offset, eff_limit))
    }

    pub fn elf_file_mappings(
        &self,
        filter: &QueryFilter,
        input_id: Option<&str>,
        path: Option<&str>,
    ) -> Result<Page<ElfFileMappingView>> {
        let node_ids = self.scope_nodes(filter)?;
        let mut where_sql = String::from("FROM elf_file_mappings m WHERE 1=1");
        let mut params: Vec<SqlVal> = Vec::new();
        if let Some(ref nodes) = node_ids {
            push_in_clause(&mut where_sql, &mut params, " AND m.node_id", nodes);
        }
        if let Some(tid) = filter.target_id.as_deref() {
            where_sql.push_str(
                " AND EXISTS (SELECT 1 FROM inputs i WHERE i.node_id = m.node_id AND i.input_id = m.input_id AND i.target_id = ?)",
            );
            params.push(SqlVal::from(tid.to_string()));
        }
        if let Some(inp) = input_id {
            where_sql.push_str(" AND m.input_id = ?");
            params.push(SqlVal::from(inp.to_string()));
        }
        if let Some(p) = path {
            where_sql.push_str(" AND lower(m.path) LIKE '%' || lower(?) || '%'");
            params.push(SqlVal::from(p.to_string()));
        }
        let total = self.count_rows(&where_sql, &params)?;
        let mut sql = format!(
            "SELECT m.node_id, m.input_id, m.mapping_index, m.start_va_be, m.end_va_be,
                    m.page_offset, m.perms, m.dev, m.inode, m.path, m.source
             {where_sql}
             ORDER BY m.node_id, m.input_id, m.mapping_index"
        );
        let (offset, eff_limit) =
            append_limit_offset(&mut sql, &mut params, filter, DEFAULT_READER_LIMIT);
        let mut stmt = self.conn.prepare(&sql)?;
        let items = stmt
            .query_map(params_from_iter(params), |r| {
                Ok(ElfFileMappingView {
                    node_id: r.get(0)?,
                    input_id: r.get(1)?,
                    mapping_index: r.get(2)?,
                    start_va: req_addr_hex(r.get(3)?),
                    end_va: req_addr_hex(r.get(4)?),
                    page_offset: r.get(5)?,
                    perms: r.get(6)?,
                    dev: r.get(7)?,
                    inode: r.get(8)?,
                    path: r.get(9)?,
                    source: r.get(10)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Page::new(items, total, offset, eff_limit))
    }

    // =========================================================================
    // Group 3: Kernel ISF Type Layouts, Structures & Field Reads
    // =========================================================================

    pub fn kernel_type_layouts(
        &self,
        filter: &QueryFilter,
        type_name: Option<&str>,
    ) -> Result<Page<KernelTypeLayoutView>> {
        let node_ids = self.scope_nodes(filter)?;
        let mut where_sql = String::from("FROM kernel_type_layouts WHERE 1=1");
        let mut params: Vec<SqlVal> = Vec::new();
        if let Some(ref nodes) = node_ids {
            push_in_clause(&mut where_sql, &mut params, " AND node_id", nodes);
        }
        if let Some(tn) = type_name {
            where_sql.push_str(" AND lower(type_name) LIKE '%' || lower(?) || '%'");
            params.push(SqlVal::from(tn.to_string()));
        }
        let total = self.count_rows(&where_sql, &params)?;
        let mut sql = format!(
            "SELECT node_id, type_name, size_bytes, fields_json {where_sql} ORDER BY node_id, type_name"
        );
        let (offset, eff_limit) =
            append_limit_offset(&mut sql, &mut params, filter, DEFAULT_READER_LIMIT);
        let mut stmt = self.conn.prepare(&sql)?;
        let items = stmt
            .query_map(params_from_iter(params), |r| {
                let raw: String = r.get(3)?;
                Ok(KernelTypeLayoutView {
                    node_id: r.get(0)?,
                    type_name: r.get(1)?,
                    size_bytes: r.get(2)?,
                    fields_json: parse_json_or_empty_arr(&raw),
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Page::new(items, total, offset, eff_limit))
    }

    pub fn kernel_structures(
        &self,
        filter: &QueryFilter,
        type_name: Option<&str>,
        addr_hex: Option<&str>,
        owner_kind: Option<&str>,
        owner_key: Option<&str>,
    ) -> Result<Page<KernelStructureView>> {
        let node_ids = self.scope_nodes(filter)?;
        let mut where_sql = String::from("FROM kernel_structures WHERE 1=1");
        let mut params: Vec<SqlVal> = Vec::new();
        if let Some(ref nodes) = node_ids {
            push_in_clause(&mut where_sql, &mut params, " AND node_id", nodes);
        }
        if let Some(tn) = type_name {
            where_sql.push_str(" AND lower(type_name) = lower(?)");
            params.push(SqlVal::from(tn.to_string()));
        }
        if let Some(a) = addr_hex {
            let blob = parse_addr_filter(a)?;
            where_sql.push_str(" AND addr_be = ?");
            params.push(SqlVal::from(blob.to_vec()));
        }
        if let Some(ok) = owner_kind {
            where_sql.push_str(" AND lower(COALESCE(owner_kind, '')) = lower(?)");
            params.push(SqlVal::from(ok.to_string()));
        }
        if let Some(okey) = owner_key {
            where_sql.push_str(" AND COALESCE(owner_key, '') LIKE '%' || ? || '%'");
            params.push(SqlVal::from(okey.to_string()));
        }
        let total = self.count_rows(&where_sql, &params)?;
        let mut sql = format!(
            "SELECT node_id, type_name, addr_be, size_bytes, status, available_bytes,
                    fragment_count, owner_kind, owner_key, spans_json, content_sha256, decoded_sha256
             {where_sql}
             ORDER BY node_id, type_name, addr_be"
        );
        let (offset, eff_limit) =
            append_limit_offset(&mut sql, &mut params, filter, DEFAULT_READER_LIMIT);
        let mut stmt = self.conn.prepare(&sql)?;
        let items = stmt
            .query_map(params_from_iter(params), |r| {
                let spans: String = r.get(9)?;
                Ok(KernelStructureView {
                    node_id: r.get(0)?,
                    type_name: r.get(1)?,
                    addr: req_addr_hex(r.get(2)?),
                    size_bytes: r.get(3)?,
                    status: r.get(4)?,
                    available_bytes: r.get(5)?,
                    fragment_count: r.get(6)?,
                    owner_kind: r.get(7)?,
                    owner_key: r.get(8)?,
                    spans_json: parse_json_or_empty_arr(&spans),
                    content_sha256: opt_sha_hex(r.get(10)?),
                    decoded_sha256: opt_sha_hex(r.get(11)?),
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Page::new(items, total, offset, eff_limit))
    }

    pub fn kernel_field_reads(
        &self,
        filter: &QueryFilter,
        type_name: Option<&str>,
        addr_hex: Option<&str>,
        field_name: Option<&str>,
    ) -> Result<Page<KernelFieldReadView>> {
        let node_ids = self.scope_nodes(filter)?;
        let mut where_sql = String::from("FROM kernel_field_reads WHERE 1=1");
        let mut params: Vec<SqlVal> = Vec::new();
        if let Some(ref nodes) = node_ids {
            push_in_clause(&mut where_sql, &mut params, " AND node_id", nodes);
        }
        if let Some(tn) = type_name {
            where_sql.push_str(" AND lower(type_name) = lower(?)");
            params.push(SqlVal::from(tn.to_string()));
        }
        if let Some(a) = addr_hex {
            let blob = parse_addr_filter(a)?;
            where_sql.push_str(" AND addr_be = ?");
            params.push(SqlVal::from(blob.to_vec()));
        }
        if let Some(fnm) = field_name {
            where_sql.push_str(" AND lower(field_name) LIKE '%' || lower(?) || '%'");
            params.push(SqlVal::from(fnm.to_string()));
        }
        let total = self.count_rows(&where_sql, &params)?;
        let mut sql = format!(
            "SELECT node_id, type_name, addr_be, field_ordinal, field_name, field_type,
                    byte_offset, bit_offset, bit_length, status, decoded_value, raw_hex, pointer_target_be
             {where_sql}
             ORDER BY node_id, type_name, addr_be, field_ordinal"
        );
        let (offset, eff_limit) =
            append_limit_offset(&mut sql, &mut params, filter, DEFAULT_READER_LIMIT);
        let mut stmt = self.conn.prepare(&sql)?;
        let items = stmt
            .query_map(params_from_iter(params), |r| {
                Ok(KernelFieldReadView {
                    node_id: r.get(0)?,
                    type_name: r.get(1)?,
                    addr: req_addr_hex(r.get(2)?),
                    field_ordinal: r.get(3)?,
                    field_name: r.get(4)?,
                    field_type: r.get(5)?,
                    byte_offset: r.get(6)?,
                    bit_offset: r.get(7)?,
                    bit_length: r.get(8)?,
                    status: r.get(9)?,
                    decoded_value: r.get(10)?,
                    raw_hex: r.get(11)?,
                    pointer_target: opt_addr_hex(r.get(12)?),
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Page::new(items, total, offset, eff_limit))
    }

    /// Read one stored kernel structure together with its pre-decoded JSON members
    /// (from `decoded_sha256` -> `content_blobs`) and indexed `kernel_field_reads`.
    pub fn kernel_structure_detail(
        &self,
        node: Option<&str>,
        type_name: &str,
        addr_hex: &str,
        field_filter: Option<&str>,
    ) -> Result<KernelStructureDetailView> {
        let addr_blob = parse_addr_filter(addr_hex)?;
        let filter = QueryFilter {
            node: node.map(str::to_string),
            limit: Some(2),
            ..Default::default()
        };
        let page = self.kernel_structures(&filter, Some(type_name), Some(addr_hex), None, None)?;
        let Some(structure) = page.items.into_iter().next() else {
            bail!("Kernel structure {type_name}@{addr_hex} not found");
        };

        let layout = self
            .conn
            .query_row(
                "SELECT node_id, type_name, size_bytes, fields_json
                 FROM kernel_type_layouts WHERE node_id = ?1 AND type_name = ?2",
                params![&structure.node_id, &structure.type_name],
                |r| {
                    let raw: String = r.get(3)?;
                    Ok(KernelTypeLayoutView {
                        node_id: r.get(0)?,
                        type_name: r.get(1)?,
                        size_bytes: r.get(2)?,
                        fields_json: parse_json_or_empty_arr(&raw),
                    })
                },
            )
            .optional()?;

        let mut decoded_members: Option<Value> = None;
        if let Some(ref dsha) = structure.decoded_sha256 {
            if let Ok(digest) = hex::decode(dsha) {
                if let Some(bytes) = read_blob_bytes(&self.conn, &digest)? {
                    if let Ok(mut parsed) = serde_json::from_slice::<Value>(&bytes) {
                        if let Some(ff) = field_filter {
                            let low = ff.to_ascii_lowercase();
                            if let Some(arr) = parsed.as_array() {
                                let filtered: Vec<Value> = arr
                                    .iter()
                                    .filter(|v| {
                                        v.get("name")
                                            .and_then(Value::as_str)
                                            .map(|n| n.to_ascii_lowercase().contains(&low))
                                            .unwrap_or(false)
                                    })
                                    .cloned()
                                    .collect();
                                parsed = Value::Array(filtered);
                            }
                        }
                        decoded_members = Some(parsed);
                    }
                }
            }
        }

        let mut fsql = String::from(
            "SELECT node_id, type_name, addr_be, field_ordinal, field_name, field_type,
                    byte_offset, bit_offset, bit_length, status, decoded_value, raw_hex, pointer_target_be
             FROM kernel_field_reads
             WHERE node_id = ? AND type_name = ? AND addr_be = ?",
        );
        let mut fparams: Vec<SqlVal> = vec![
            SqlVal::from(structure.node_id.clone()),
            SqlVal::from(structure.type_name.clone()),
            SqlVal::from(addr_blob.to_vec()),
        ];
        if let Some(ff) = field_filter {
            fsql.push_str(" AND lower(field_name) LIKE '%' || lower(?) || '%'");
            fparams.push(SqlVal::from(ff.to_string()));
        }
        fsql.push_str(" ORDER BY field_ordinal");
        let mut fstmt = self.conn.prepare(&fsql)?;
        let field_reads = fstmt
            .query_map(params_from_iter(fparams), |r| {
                Ok(KernelFieldReadView {
                    node_id: r.get(0)?,
                    type_name: r.get(1)?,
                    addr: req_addr_hex(r.get(2)?),
                    field_ordinal: r.get(3)?,
                    field_name: r.get(4)?,
                    field_type: r.get(5)?,
                    byte_offset: r.get(6)?,
                    bit_offset: r.get(7)?,
                    bit_length: r.get(8)?,
                    status: r.get(9)?,
                    decoded_value: r.get(10)?,
                    raw_hex: r.get(11)?,
                    pointer_target: opt_addr_hex(r.get(12)?),
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;

        Ok(KernelStructureDetailView {
            structure,
            layout,
            decoded_members,
            field_reads,
        })
    }

    // =========================================================================
    // Group 4: Processes, Candidates, Threads, VMAs, Code Anomalies, Namespaces
    // =========================================================================

    pub(super) fn process_select(&self) -> String {
        let columns = if self.has_process_exec_layer {
            "p.exec_layer, p.exec_backing_path"
        } else {
            "NULL, NULL"
        };
        format!("SELECT p.node_id, p.process_key, p.lifecycle, p.target_id,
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
                    p.delta_ticks_after_sandbox, p.argv_json, p.environ_json, p.host_mounts_json, {columns}")
    }

    #[allow(clippy::too_many_arguments)]
    pub fn processes(
        &self,
        filter: &QueryFilter,
        lifecycle: Option<&str>,
        ppid: Option<i64>,
        comm: Option<&str>,
        runtime: Option<&str>,
        exec_layer: Option<&str>,
        unlinked_only: bool,
        cred_differs: bool,
    ) -> Result<Page<ProcessView>> {
        let node_ids = self.scope_nodes(filter)?;
        let pod_uids = self.scope_pods(filter, node_ids.as_deref())?;
        let mut where_sql =
            String::from("FROM processes p LEFT JOIN pods pod USING (node_id,pod_uid) WHERE 1=1");
        let mut params: Vec<SqlVal> = Vec::new();
        if let Some(ref nodes) = node_ids {
            push_in_clause(&mut where_sql, &mut params, " AND p.node_id", nodes);
        }
        if let Some(ref pods) = pod_uids {
            push_in_clause(&mut where_sql, &mut params, " AND p.pod_uid", pods);
        }
        if let Some(pid) = filter.pid {
            where_sql.push_str(" AND p.host_pid = ?");
            params.push(SqlVal::from(pid));
        }
        if let Some(tid) = filter.target_id.as_deref() {
            where_sql.push_str(" AND p.target_id = ?");
            params.push(SqlVal::from(tid.to_string()));
        }
        if let Some(lc) = lifecycle {
            where_sql.push_str(" AND lower(p.lifecycle) = lower(?)");
            params.push(SqlVal::from(lc.to_string()));
        }
        if let Some(pp) = ppid {
            where_sql.push_str(" AND p.ppid = ?");
            params.push(SqlVal::from(pp));
        }
        if let Some(c) = comm {
            where_sql.push_str(" AND lower(p.comm) LIKE '%' || lower(?) || '%'");
            params.push(SqlVal::from(c.to_string()));
        }
        if let Some(rt) = runtime {
            where_sql
                .push_str(" AND lower(COALESCE(p.runtime_family, '')) LIKE '%' || lower(?) || '%'");
            params.push(SqlVal::from(rt.to_string()));
        }
        if let Some(layer) = exec_layer {
            if self.has_process_exec_layer {
                where_sql.push_str(" AND lower(p.exec_layer) = lower(?)");
                params.push(SqlVal::from(layer.to_string()));
            } else {
                where_sql.push_str(" AND 1 = 0");
            }
        }
        if unlinked_only {
            where_sql.push_str(" AND p.exe_unlinked = 1");
        }
        if cred_differs {
            where_sql.push_str(" AND p.cred_differs = 1");
        }
        let rank = super::pod_scope::priority("pod");
        super::pod_scope::apply(
            filter,
            &mut where_sql,
            &mut params,
            &rank,
            "COALESCE(pod.pod_namespace,p.pod_namespace)",
        );
        let total = self.count_rows(&where_sql, &params)?;
        let mut sql = format!(
            "{}
             {where_sql}
             ORDER BY {rank}, p.node_id, p.lifecycle, p.host_pid, p.process_key",
            self.process_select()
        );
        let (offset, eff_limit) =
            append_limit_offset(&mut sql, &mut params, filter, DEFAULT_READER_LIMIT);
        let mut stmt = self.conn.prepare(&sql)?;
        let items = stmt
            .query_map(params_from_iter(params), row_to_process_view)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Page::new(items, total, offset, eff_limit))
    }

    pub fn process_candidates(&self, filter: &QueryFilter) -> Result<Page<ProcessCandidateView>> {
        let node_ids = self.scope_nodes(filter)?;
        let mut where_sql = String::from("FROM process_candidates c LEFT JOIN processes p ON p.node_id=c.node_id AND p.process_key=c.kernel_process_key LEFT JOIN pods pod ON pod.node_id=p.node_id AND pod.pod_uid=p.pod_uid WHERE 1=1");
        let mut params: Vec<SqlVal> = Vec::new();
        if let Some(ref nodes) = node_ids {
            push_in_clause(&mut where_sql, &mut params, " AND c.node_id", nodes);
        }
        if let Some(tid) = filter.target_id.as_deref() {
            where_sql.push_str(" AND c.target_id = ?");
            params.push(SqlVal::from(tid.to_string()));
        }
        if let Some(pid) = filter.pid {
            where_sql.push_str(" AND c.host_pid = ?");
            params.push(SqlVal::from(pid));
        }
        let rank = super::pod_scope::priority("pod");
        super::pod_scope::apply(
            filter,
            &mut where_sql,
            &mut params,
            &rank,
            "COALESCE(pod.pod_namespace,p.pod_namespace)",
        );
        let total = self.count_rows(&where_sql, &params)?;
        let mut sql = format!(
            "SELECT c.node_id, c.target_id, candidate_key, c.host_pid, core_starttime_ticks,
                    kernel_process_key, kernel_starttime_ticks, c.task_addr_be, candidate_status, basis
             {where_sql}
             ORDER BY {rank}, c.node_id, c.target_id, c.host_pid, candidate_key"
        );
        let (offset, eff_limit) =
            append_limit_offset(&mut sql, &mut params, filter, DEFAULT_READER_LIMIT);
        let mut stmt = self.conn.prepare(&sql)?;
        let items = stmt
            .query_map(params_from_iter(params), |r| {
                Ok(ProcessCandidateView {
                    node_id: r.get(0)?,
                    target_id: r.get(1)?,
                    candidate_key: r.get(2)?,
                    host_pid: r.get(3)?,
                    core_starttime_ticks: r.get(4)?,
                    kernel_process_key: r.get(5)?,
                    kernel_starttime_ticks: r.get(6)?,
                    task_addr: opt_addr_hex(r.get(7)?),
                    candidate_status: r.get(8)?,
                    basis: r.get(9)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Page::new(items, total, offset, eff_limit))
    }

    pub fn threads(
        &self,
        filter: &QueryFilter,
        process_key: Option<&str>,
        syscall: Option<&str>,
        on_cpu_only: bool,
    ) -> Result<Page<ThreadView>> {
        let node_ids = self.scope_nodes(filter)?;
        let pod_uids = self.scope_pods(filter, node_ids.as_deref())?;
        let mut where_sql = String::from(
            "FROM threads t
             LEFT JOIN processes p ON p.node_id = t.node_id AND p.process_key = t.process_key
             WHERE 1=1",
        );
        let mut params: Vec<SqlVal> = Vec::new();
        if let Some(ref nodes) = node_ids {
            push_in_clause(&mut where_sql, &mut params, " AND t.node_id", nodes);
        }
        if let Some(ref pods) = pod_uids {
            push_in_clause(&mut where_sql, &mut params, " AND p.pod_uid", pods);
        }
        if let Some(pid) = filter.pid {
            where_sql.push_str(" AND (p.host_pid = ? OR t.tid = ?)");
            params.push(SqlVal::from(pid));
            params.push(SqlVal::from(pid));
        }
        if let Some(pk) = process_key {
            where_sql.push_str(" AND t.process_key = ?");
            params.push(SqlVal::from(pk.to_string()));
        }
        if let Some(sc) = syscall {
            where_sql
                .push_str(" AND lower(COALESCE(t.syscall_name, '')) LIKE '%' || lower(?) || '%'");
            params.push(SqlVal::from(sc.to_string()));
        }
        if on_cpu_only {
            where_sql.push_str(" AND t.on_cpu = 1");
        }
        let total = self.count_rows(&where_sql, &params)?;
        let mut sql = format!(
            "SELECT t.node_id, t.process_key, p.host_pid, p.pod_uid, p.pod_name,
                    t.tid, t.task_addr_be, t.comm, t.state, t.on_cpu,
                    t.syscall_nr, t.syscall_name, t.syscall_ret,
                    t.arg0, t.arg1, t.arg2, t.arg3, t.arg4, t.arg5,
                    t.rip_be, t.rsp_be, t.rbp_be,
                    t.path_arg, t.argv_args_json, t.sockaddr_arg, t.frames_json
             {where_sql}
             ORDER BY t.node_id, t.on_cpu DESC, t.process_key, t.tid"
        );
        let (offset, eff_limit) =
            append_limit_offset(&mut sql, &mut params, filter, DEFAULT_READER_LIMIT);
        let mut stmt = self.conn.prepare(&sql)?;
        let items = stmt
            .query_map(params_from_iter(params), |r| {
                let frames_raw: String = r.get(25)?;
                Ok(ThreadView {
                    node_id: r.get(0)?,
                    process_key: r.get(1)?,
                    host_pid: r.get(2)?,
                    pod_uid: r.get(3)?,
                    pod_name: r.get(4)?,
                    tid: r.get(5)?,
                    task_addr: opt_addr_hex(r.get(6)?),
                    comm: r.get(7)?,
                    state: r.get(8)?,
                    on_cpu: r.get::<_, i64>(9)? != 0,
                    syscall_nr: r.get(10)?,
                    syscall_name: r.get(11)?,
                    syscall_ret: r.get(12)?,
                    arg0: r.get(13)?,
                    arg1: r.get(14)?,
                    arg2: r.get(15)?,
                    arg3: r.get(16)?,
                    arg4: r.get(17)?,
                    arg5: r.get(18)?,
                    rip: opt_addr_hex(r.get(19)?),
                    rsp: opt_addr_hex(r.get(20)?),
                    rbp: opt_addr_hex(r.get(21)?),
                    path_arg: r.get(22)?,
                    argv_args: parse_opt_json(r.get(23)?),
                    sockaddr_arg: r.get(24)?,
                    frames: parse_json_or_empty_arr(&frames_raw),
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Page::new(items, total, offset, eff_limit))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn vmas(
        &self,
        filter: &QueryFilter,
        process_key: Option<&str>,
        exec_only: bool,
        writable_only: bool,
        anon_only: bool,
        unlinked_only: bool,
        path: Option<&str>,
    ) -> Result<Page<VmaView>> {
        let node_ids = self.scope_nodes(filter)?;
        let pod_uids = self.scope_pods(filter, node_ids.as_deref())?;
        let mut where_sql = String::from(
            "FROM vmas v
             LEFT JOIN processes p ON p.node_id = v.node_id AND p.process_key = v.process_key
             WHERE 1=1",
        );
        let mut params: Vec<SqlVal> = Vec::new();
        if let Some(ref nodes) = node_ids {
            push_in_clause(&mut where_sql, &mut params, " AND v.node_id", nodes);
        }
        if let Some(ref pods) = pod_uids {
            push_in_clause(&mut where_sql, &mut params, " AND p.pod_uid", pods);
        }
        if let Some(pid) = filter.pid {
            where_sql.push_str(" AND p.host_pid = ?");
            params.push(SqlVal::from(pid));
        }
        if let Some(pk) = process_key {
            where_sql.push_str(" AND v.process_key = ?");
            params.push(SqlVal::from(pk.to_string()));
        }
        if exec_only {
            where_sql.push_str(" AND v.is_exec = 1");
        }
        if writable_only {
            where_sql.push_str(" AND v.is_writable = 1");
        }
        if anon_only {
            where_sql.push_str(" AND v.is_anonymous = 1");
        }
        if unlinked_only {
            where_sql.push_str(" AND v.unlinked = 1");
        }
        if let Some(sub) = path {
            where_sql.push_str(" AND lower(COALESCE(v.path, '')) LIKE '%' || lower(?) || '%'");
            params.push(SqlVal::from(sub.to_string()));
        }
        let total = self.count_rows(&where_sql, &params)?;
        let mut sql = format!(
            "SELECT v.node_id, v.process_key, p.host_pid, p.comm, p.pod_uid, p.pod_name,
                    v.start_va_be, v.end_va_be, v.perms, v.flags, v.file_offset, v.path,
                    v.inode_addr_be, v.inode_number, v.unlinked, v.is_anonymous, v.is_exec, v.is_writable
             {where_sql}
             ORDER BY v.node_id, v.process_key, v.start_va_be"
        );
        let (offset, eff_limit) =
            append_limit_offset(&mut sql, &mut params, filter, DEFAULT_READER_LIMIT);
        let mut stmt = self.conn.prepare(&sql)?;
        let items = stmt
            .query_map(params_from_iter(params), |r| {
                Ok(VmaView {
                    node_id: r.get(0)?,
                    process_key: r.get(1)?,
                    host_pid: r.get(2)?,
                    comm: r.get(3)?,
                    pod_uid: r.get(4)?,
                    pod_name: r.get(5)?,
                    start_va: req_addr_hex(r.get(6)?),
                    end_va: req_addr_hex(r.get(7)?),
                    perms: r.get(8)?,
                    flags: r.get(9)?,
                    file_offset: r.get(10)?,
                    path: r.get(11)?,
                    inode_addr: opt_addr_hex(r.get(12)?),
                    inode_number: r.get(13)?,
                    unlinked: r.get::<_, i64>(14)? != 0,
                    is_anonymous: r.get::<_, i64>(15)? != 0,
                    is_exec: r.get::<_, i64>(16)? != 0,
                    is_writable: r.get::<_, i64>(17)? != 0,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Page::new(items, total, offset, eff_limit))
    }

    pub fn code_anomalies(
        &self,
        filter: &QueryFilter,
        process_key: Option<&str>,
        kind: Option<&str>,
    ) -> Result<Page<CodeAnomalyView>> {
        let node_ids = self.scope_nodes(filter)?;
        let pod_uids = self.scope_pods(filter, node_ids.as_deref())?;
        let mut where_sql = String::from(
            "FROM code_anomalies a
             LEFT JOIN processes p ON p.node_id = a.node_id AND p.process_key = a.process_key
             WHERE 1=1",
        );
        let mut params: Vec<SqlVal> = Vec::new();
        if let Some(ref nodes) = node_ids {
            push_in_clause(&mut where_sql, &mut params, " AND a.node_id", nodes);
        }
        if let Some(ref pods) = pod_uids {
            push_in_clause(&mut where_sql, &mut params, " AND p.pod_uid", pods);
        }
        if let Some(pid) = filter.pid {
            where_sql.push_str(" AND p.host_pid = ?");
            params.push(SqlVal::from(pid));
        }
        if let Some(pk) = process_key {
            where_sql.push_str(" AND a.process_key = ?");
            params.push(SqlVal::from(pk.to_string()));
        }
        if let Some(k) = kind {
            where_sql.push_str(" AND lower(a.anomaly_kind) LIKE '%' || lower(?) || '%'");
            params.push(SqlVal::from(k.to_string()));
        }
        let total = self.count_rows(&where_sql, &params)?;
        let mut sql = format!(
            "SELECT a.anomaly_id, a.node_id, a.process_key, p.host_pid, p.comm, p.pod_uid, p.pod_name,
                    a.vma_start_va_be, a.page_va_be, a.phys_addr_be, a.anomaly_kind,
                    a.backing_path, a.byte_length, a.diff_bytes, a.content_sha256, a.detail_json
             {where_sql}
             ORDER BY a.anomaly_id"
        );
        let (offset, eff_limit) =
            append_limit_offset(&mut sql, &mut params, filter, DEFAULT_READER_LIMIT);
        let mut stmt = self.conn.prepare(&sql)?;
        let items = stmt
            .query_map(params_from_iter(params), |r| {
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
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Page::new(items, total, offset, eff_limit))
    }

    pub fn namespaces(
        &self,
        filter: &QueryFilter,
        kind: Option<&str>,
        host_only: bool,
        inum: Option<i64>,
    ) -> Result<Page<NamespaceView>> {
        let node_ids = self.scope_nodes(filter)?;
        let mut where_sql = String::from("FROM namespaces WHERE 1=1");
        let mut params: Vec<SqlVal> = Vec::new();
        if let Some(ref nodes) = node_ids {
            push_in_clause(&mut where_sql, &mut params, " AND node_id", nodes);
        }
        if let Some(k) = kind {
            where_sql.push_str(" AND lower(ns_kind) = lower(?)");
            params.push(SqlVal::from(k.to_string()));
        }
        if host_only {
            where_sql.push_str(" AND is_host_init = 1");
        }
        if let Some(inm) = inum {
            where_sql.push_str(" AND ns_inum = ?");
            params.push(SqlVal::from(inm));
        }
        let total = self.count_rows(&where_sql, &params)?;
        let mut sql = format!(
            "SELECT node_id, ns_kind, ns_inum, ns_addr_be, is_host_init,
                    process_count, owner_userns_inum, detail_json
             {where_sql}
             ORDER BY node_id, ns_kind, is_host_init DESC, ns_inum"
        );
        let (offset, eff_limit) =
            append_limit_offset(&mut sql, &mut params, filter, DEFAULT_READER_LIMIT);
        let mut stmt = self.conn.prepare(&sql)?;
        let items = stmt
            .query_map(params_from_iter(params), |r| {
                Ok(NamespaceView {
                    node_id: r.get(0)?,
                    ns_kind: r.get(1)?,
                    ns_inum: r.get(2)?,
                    ns_addr: opt_addr_hex(r.get(3)?),
                    is_host_init: r.get::<_, i64>(4)? != 0,
                    process_count: r.get(5)?,
                    owner_userns_inum: r.get(6)?,
                    detail_json: parse_opt_json(r.get(7)?),
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Page::new(items, total, offset, eff_limit))
    }
}

pub(crate) fn row_to_process_view(r: &rusqlite::Row<'_>) -> rusqlite::Result<ProcessView> {
    let argv_raw: String = r.get(64)?;
    let env_raw: String = r.get(65)?;
    let mounts_raw: String = r.get(66)?;
    Ok(ProcessView {
        node_id: r.get(0)?,
        process_key: r.get(1)?,
        lifecycle: r.get(2)?,
        target_id: r.get(3)?,
        host_pid: r.get(4)?,
        host_tgid: r.get(5)?,
        ns_pid: r.get(6)?,
        ppid: r.get(7)?,
        parent_process_key: r.get(8)?,
        parent_comm: r.get(9)?,
        tracer_pid: r.get(10)?,
        comm: r.get(11)?,
        exe_path: r.get(12)?,
        exe_inode_addr: opt_addr_hex(r.get(13)?),
        exec_layer: r.get(67)?,
        exec_backing_path: r.get(68)?,
        exe_unlinked: r.get::<_, i64>(14)? != 0,
        spoofed_comm: r.get::<_, i64>(15)? != 0,
        starttime_ticks: r.get(16)?,
        start_boottime_ns: r.get(17)?,
        task_addr: opt_addr_hex(r.get(18)?),
        mm_addr: opt_addr_hex(r.get(19)?),
        mm_pgd_phys: opt_addr_hex(r.get(20)?),
        cred_addr: opt_addr_hex(r.get(21)?),
        real_cred_addr: opt_addr_hex(r.get(22)?),
        cred_differs: r.get::<_, i64>(23)? != 0,
        uid: r.get(24)?,
        euid: r.get(25)?,
        suid: r.get(26)?,
        gid: r.get(27)?,
        egid: r.get(28)?,
        cap_effective: r.get(29)?,
        cap_permitted: r.get(30)?,
        cap_bounding: r.get(31)?,
        loginuid: r.get(32)?,
        sessionid: r.get(33)?,
        task_state: r.get(34)?,
        exit_state: r.get(35)?,
        exit_code: r.get(36)?,
        exit_status: r.get(37)?,
        term_signal: r.get(38)?,
        task_flags: r.get(39)?,
        utime_ns: r.get(40)?,
        stime_ns: r.get(41)?,
        sum_exec_runtime_ns: r.get(42)?,
        cgroup_path: r.get(43)?,
        pod_uid: r.get(44)?,
        pod_name: r.get(45)?,
        pod_namespace: r.get(46)?,
        container_id: r.get(47)?,
        container_name: r.get(48)?,
        uts_nodename: r.get(49)?,
        netns_inum: r.get(50)?,
        mntns_inum: r.get(51)?,
        userns_inum: r.get(52)?,
        pidns_inum: r.get(53)?,
        ipcns_inum: r.get(54)?,
        utsns_inum: r.get(55)?,
        cgroupns_inum: r.get(56)?,
        runtime_family: r.get(57)?,
        runtime_version: r.get(58)?,
        match_status: r.get(59)?,
        attribution_skew_state: r.get(60)?,
        attribution_skew_ns: r.get(61)?,
        is_shim_exec_child: r.get::<_, i64>(62)? != 0,
        delta_ticks_after_sandbox: r.get(63)?,
        argv: parse_string_vec(&argv_raw),
        environ: parse_string_vec(&env_raw),
        host_mounts: parse_json_or_empty_arr(&mounts_raw),
    })
}

/// Helper kept in scope for callers needing 8-byte BE addr conversions.
#[allow(dead_code)]
pub(crate) fn addr_bytes(addr: u64) -> Vec<u8> {
    addr_to_blob(addr).to_vec()
}
