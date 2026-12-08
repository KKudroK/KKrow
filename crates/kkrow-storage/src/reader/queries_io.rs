//! Read-only Schema v13 queries for Groups 5 & 6:
//! - Open files, page-cache files & file extents, pipes
//! - Sockets, socket owners, socket BPF filters, data buffers, conntrack, neighbors, host accesses
//! - Kernel logs (`dmesg`/`printk`) and carved artifacts

use super::{
    append_limit_offset, append_value_match, opt_addr_hex, opt_sha_hex, parse_json_or_empty_arr,
    parse_opt_json, push_in_clause, req_addr_hex, AnalysisReader, CarvedArtifactView,
    ConntrackDestinationBucket, ConntrackDestinationCounts, ConntrackFilter, ConntrackView,
    DataBufferView, FileExtentView, FileView, HostAccessView, KernelLogView, NeighborView,
    OpenFileView, Page, PipeView, QueryFilter, SocketFilterView, SocketOwnerView, SocketView,
    DEFAULT_READER_LIMIT,
};
use crate::blob_store::parse_hex_addr;
use anyhow::Result;
use rusqlite::{params, params_from_iter, types::Value as SqlVal};
use std::collections::HashMap;

const MAX_CONNTRACK_DESTINATION_BUCKETS: usize = 100;

impl AnalysisReader {
    // =========================================================================
    // Group 5: Files, IPC, Network & Host Access
    // =========================================================================

    pub fn open_files(
        &self,
        filter: &QueryFilter,
        process_key: Option<&str>,
        kind: Option<&str>,
        path: Option<&str>,
        unlinked_only: bool,
    ) -> Result<Page<OpenFileView>> {
        let node_ids = self.scope_nodes(filter)?;
        let pod_uids = self.scope_pods(filter, node_ids.as_deref())?;
        let mut where_sql = String::from(
            "FROM open_files f
             LEFT JOIN processes p ON p.node_id = f.node_id AND p.process_key = f.process_key
             WHERE 1=1",
        );
        let mut params: Vec<SqlVal> = Vec::new();
        if let Some(ref nodes) = node_ids {
            push_in_clause(&mut where_sql, &mut params, " AND f.node_id", nodes);
        }
        if let Some(ref pods) = pod_uids {
            push_in_clause(&mut where_sql, &mut params, " AND p.pod_uid", pods);
        }
        if let Some(pid) = filter.pid {
            where_sql.push_str(" AND p.host_pid = ?");
            params.push(SqlVal::from(pid));
        }
        if let Some(pk) = process_key {
            where_sql.push_str(" AND f.process_key = ?");
            params.push(SqlVal::from(pk.to_string()));
        }
        if let Some(k) = kind {
            where_sql.push_str(" AND lower(f.kind) = lower(?)");
            params.push(SqlVal::from(k.to_string()));
        }
        if let Some(sub) = path {
            where_sql.push_str(" AND lower(f.path) LIKE '%' || lower(?) || '%'");
            params.push(SqlVal::from(sub.to_string()));
        }
        if unlinked_only {
            where_sql.push_str(" AND f.unlinked = 1");
        }
        let total = self.count_rows(&where_sql, &params)?;
        let mut sql = format!(
            "SELECT f.node_id, f.process_key, p.host_pid, p.comm, p.pod_uid, p.pod_name,
                    f.fd, f.file_addr_be, f.kind, f.path, f.inode_addr_be, f.inode_number,
                    f.sk_addr_be, f.pipe_inode_addr_be, f.f_pos, f.f_flags, f.f_mode,
                    f.f_cred_uid, f.close_on_exec, f.filesystem_magic, f.unlinked,
                    f.superblock_addr_be, f.mapping_addr_be
             {where_sql}
             ORDER BY f.node_id, f.process_key, f.fd"
        );
        let (offset, eff_limit) =
            append_limit_offset(&mut sql, &mut params, filter, DEFAULT_READER_LIMIT);
        let mut stmt = self.conn.prepare(&sql)?;
        let items = stmt
            .query_map(params_from_iter(params), |r| {
                Ok(OpenFileView {
                    node_id: r.get(0)?,
                    process_key: r.get(1)?,
                    host_pid: r.get(2)?,
                    comm: r.get(3)?,
                    pod_uid: r.get(4)?,
                    pod_name: r.get(5)?,
                    fd: r.get(6)?,
                    file_addr: opt_addr_hex(r.get(7)?),
                    kind: r.get(8)?,
                    path: r.get(9)?,
                    inode_addr: opt_addr_hex(r.get(10)?),
                    inode_number: r.get(11)?,
                    sk_addr: opt_addr_hex(r.get(12)?),
                    pipe_inode_addr: opt_addr_hex(r.get(13)?),
                    f_pos: r.get(14)?,
                    f_flags: r.get(15)?,
                    f_mode: r.get(16)?,
                    f_cred_uid: r.get(17)?,
                    close_on_exec: r.get::<_, Option<i64>>(18)?.map(|v| v != 0),
                    filesystem_magic: r.get(19)?,
                    unlinked: r.get::<_, Option<i64>>(20)?.map(|v| v != 0),
                    superblock_addr: opt_addr_hex(r.get(21)?),
                    mapping_addr: opt_addr_hex(r.get(22)?),
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Page::new(items, total, offset, eff_limit))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn files(
        &self,
        filter: &QueryFilter,
        file_id: Option<&str>,
        path: Option<&str>,
        fs_type: Option<&str>,
        unlinked_only: bool,
        cached_only: bool,
        include_extents: bool,
    ) -> Result<Page<FileView>> {
        let node_ids = self.scope_nodes(filter)?;
        let mut params = Vec::new();
        let scope = super::pod_scope::file_scope(filter, &mut params);
        let mut where_sql = format!("FROM files {scope} WHERE 1=1");
        super::pod_scope::file_conditions(filter, &mut where_sql);
        if let Some(ref nodes) = node_ids {
            push_in_clause(&mut where_sql, &mut params, " AND node_id", nodes);
        }
        if let Some(fid) = file_id {
            where_sql.push_str(" AND file_id = ?");
            params.push(SqlVal::from(fid.to_string()));
        }
        if let Some(sub) = path {
            where_sql.push_str(" AND lower(path) LIKE '%' || lower(?) || '%'");
            params.push(SqlVal::from(sub.to_string()));
        }
        if let Some(ft) = fs_type {
            where_sql.push_str(" AND lower(fs_type) = lower(?)");
            params.push(SqlVal::from(ft.to_string()));
        }
        if unlinked_only {
            where_sql.push_str(" AND unlinked = 1");
        }
        if cached_only {
            where_sql.push_str(" AND cached_bytes > 0");
        }
        let total = self.count_rows(&where_sql, &params)?;
        let mut sql = format!(
            "SELECT node_id, file_id, path, fs_type, inode_addr_be, inode_number,
                    size_bytes, cached_pages, cached_bytes, unlinked, status, sha256, issues_json
             {where_sql}
             ORDER BY COALESCE(scope.priority, 2), node_id, cached_bytes DESC, path, file_id"
        );
        let (offset, eff_limit) =
            append_limit_offset(&mut sql, &mut params, filter, DEFAULT_READER_LIMIT);
        let mut stmt = self.conn.prepare(&sql)?;
        let mut items = stmt
            .query_map(params_from_iter(params), |r| {
                let issues_raw: String = r.get(12)?;
                Ok(FileView {
                    node_id: r.get(0)?,
                    file_id: r.get(1)?,
                    path: r.get(2)?,
                    fs_type: r.get(3)?,
                    inode_addr: opt_addr_hex(r.get(4)?),
                    inode_number: r.get(5)?,
                    size_bytes: r.get(6)?,
                    cached_pages: r.get(7)?,
                    cached_bytes: r.get(8)?,
                    unlinked: r.get::<_, i64>(9)? != 0,
                    status: r.get(10)?,
                    sha256: r.get(11)?,
                    issues: parse_json_or_empty_arr(&issues_raw),
                    extents: Vec::new(),
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;

        if include_extents {
            for item in &mut items {
                item.extents = self.file_extents_for(&item.node_id, &item.file_id)?;
            }
        }
        Ok(Page::new(items, total, offset, eff_limit))
    }

    pub(crate) fn file_extents_for(
        &self,
        node_id: &str,
        file_id: &str,
    ) -> Result<Vec<FileExtentView>> {
        let mut stmt = self.conn.prepare(
            "SELECT node_id, file_id, file_offset, phys_addr_be, source_file_offset,
                    byte_length, content_sha256, read_error
             FROM file_extents
             WHERE node_id = ?1 AND file_id = ?2
             ORDER BY file_offset",
        )?;
        let rows = stmt
            .query_map(params![node_id, file_id], |r| {
                Ok(FileExtentView {
                    node_id: r.get(0)?,
                    file_id: r.get(1)?,
                    file_offset: r.get(2)?,
                    phys_addr: req_addr_hex(r.get(3)?),
                    source_file_offset: r.get(4)?,
                    byte_length: r.get(5)?,
                    content_sha256: opt_sha_hex(r.get(6)?),
                    read_error: r.get(7)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn file_extents(
        &self,
        filter: &QueryFilter,
        file_id: Option<&str>,
    ) -> Result<Page<FileExtentView>> {
        let node_ids = self.scope_nodes(filter)?;
        let mut params = Vec::new();
        let scope = super::pod_scope::file_scope(filter, &mut params);
        let mut where_sql = format!("FROM file_extents {scope} WHERE 1=1");
        super::pod_scope::file_conditions(filter, &mut where_sql);
        if let Some(ref nodes) = node_ids {
            push_in_clause(&mut where_sql, &mut params, " AND node_id", nodes);
        }
        if let Some(fid) = file_id {
            where_sql.push_str(" AND file_id = ?");
            params.push(SqlVal::from(fid.to_string()));
        }
        let total = self.count_rows(&where_sql, &params)?;
        let mut sql = format!(
            "SELECT node_id, file_id, file_offset, phys_addr_be, source_file_offset,
                    byte_length, content_sha256, read_error
             {where_sql}
             ORDER BY COALESCE(scope.priority, 2), node_id, file_id, file_offset"
        );
        let (offset, eff_limit) =
            append_limit_offset(&mut sql, &mut params, filter, DEFAULT_READER_LIMIT);
        let mut stmt = self.conn.prepare(&sql)?;
        let items = stmt
            .query_map(params_from_iter(params), |r| {
                Ok(FileExtentView {
                    node_id: r.get(0)?,
                    file_id: r.get(1)?,
                    file_offset: r.get(2)?,
                    phys_addr: req_addr_hex(r.get(3)?),
                    source_file_offset: r.get(4)?,
                    byte_length: r.get(5)?,
                    content_sha256: opt_sha_hex(r.get(6)?),
                    read_error: r.get(7)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Page::new(items, total, offset, eff_limit))
    }

    pub fn pipes(&self, filter: &QueryFilter, non_empty_only: bool) -> Result<Page<PipeView>> {
        let node_ids = self.scope_nodes(filter)?;
        let mut where_sql = String::from("FROM pipes WHERE 1=1");
        let mut params: Vec<SqlVal> = Vec::new();
        if let Some(ref nodes) = node_ids {
            push_in_clause(&mut where_sql, &mut params, " AND node_id", nodes);
        }
        if non_empty_only {
            where_sql.push_str(" AND (unread_bytes > 0 OR residual_bytes > 0)");
        }
        let total = self.count_rows(&where_sql, &params)?;
        let mut sql = format!(
            "SELECT node_id, pipe_inode_addr_be, inode_number, ring_size, head, tail,
                    readers, writers, files, unread_bytes, unread_sha256,
                    residual_bytes, residual_sha256, preview_text
             {where_sql}
             ORDER BY node_id, unread_bytes DESC, residual_bytes DESC, pipe_inode_addr_be"
        );
        let (offset, eff_limit) =
            append_limit_offset(&mut sql, &mut params, filter, DEFAULT_READER_LIMIT);
        let mut stmt = self.conn.prepare(&sql)?;
        let items = stmt
            .query_map(params_from_iter(params), |r| {
                Ok(PipeView {
                    node_id: r.get(0)?,
                    pipe_inode_addr: req_addr_hex(r.get(1)?),
                    inode_number: r.get(2)?,
                    ring_size: r.get(3)?,
                    head: r.get(4)?,
                    tail: r.get(5)?,
                    readers: r.get(6)?,
                    writers: r.get(7)?,
                    files: r.get(8)?,
                    unread_bytes: r.get(9)?,
                    unread_sha256: opt_sha_hex(r.get(10)?),
                    residual_bytes: r.get(11)?,
                    residual_sha256: opt_sha_hex(r.get(12)?),
                    preview_text: r.get(13)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Page::new(items, total, offset, eff_limit))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn sockets(
        &self,
        filter: &QueryFilter,
        protocol: Option<&str>,
        state: Option<&str>,
        ip: Option<&str>,
        port: Option<i64>,
        timewait_only: bool,
        ktls_only: bool,
        include_filters: bool,
    ) -> Result<Page<SocketView>> {
        let node_ids = self.scope_nodes(filter)?;
        let pod_uids = self.scope_pods(filter, node_ids.as_deref())?;
        let mut where_sql = format!(
            "FROM sockets s LEFT JOIN ({}) a USING (node_id, sock_addr_be) WHERE 1=1",
            crate::timewait::ATTRIBUTED_SOCKETS
        );
        let mut params: Vec<SqlVal> = Vec::new();
        if let Some(ref nodes) = node_ids {
            push_in_clause(&mut where_sql, &mut params, " AND s.node_id", nodes);
        }
        if let Some(ref pods) = pod_uids {
            if pods.is_empty() {
                where_sql.push_str(" AND 1 = 0");
            } else {
                where_sql.push_str(
                    " AND (EXISTS (SELECT 1 FROM socket_owners o WHERE o.node_id = s.node_id AND o.sock_addr_be = s.sock_addr_be",
                );
                push_in_clause(&mut where_sql, &mut params, " AND o.pod_uid", pods);
                where_sql.push(')');
                push_in_clause(&mut where_sql, &mut params, " OR a.pod_uid", pods);
                where_sql.push(')');
            }
        }
        if let Some(pid) = filter.pid {
            where_sql.push_str(
                " AND EXISTS (SELECT 1 FROM socket_owners o WHERE o.node_id = s.node_id AND o.sock_addr_be = s.sock_addr_be AND o.host_pid = ?)",
            );
            params.push(SqlVal::from(pid));
        }
        if let Some(proto) = protocol {
            where_sql.push_str(" AND lower(s.protocol) LIKE '%' || lower(?) || '%'");
            params.push(SqlVal::from(proto.to_string()));
        }
        if let Some(st) = state {
            where_sql.push_str(" AND lower(s.state) LIKE '%' || lower(?) || '%'");
            params.push(SqlVal::from(st.to_string()));
        }
        if let Some(ip_sub) = ip {
            where_sql.push_str(
                " AND (COALESCE(s.src_ip, '') LIKE '%' || ? || '%' OR COALESCE(s.dst_ip, '') LIKE '%' || ? || '%')",
            );
            params.push(SqlVal::from(ip_sub.to_string()));
            params.push(SqlVal::from(ip_sub.to_string()));
        }
        if let Some(pt) = port {
            where_sql.push_str(" AND (s.src_port = ? OR s.dst_port = ?)");
            params.push(SqlVal::from(pt));
            params.push(SqlVal::from(pt));
        }
        if timewait_only {
            where_sql.push_str(" AND s.is_timewait = 1");
        }
        if ktls_only {
            where_sql.push_str(" AND s.has_ktls = 1");
        }
        let total = self.count_rows(&where_sql, &params)?;
        let mut sql = format!(
            "SELECT s.node_id, s.sock_addr_be, s.file_addr_be, s.inode_number, s.netns_inum,
                    s.family, s.protocol, s.state, s.src_ip, s.src_port, s.dst_ip, s.dst_port,
                    s.unix_path, s.peer_sk_addr_be, s.snd_nxt, s.rcv_nxt, s.snd_una, s.copied_seq,
                    s.bytes_sent, s.bytes_received, s.segs_in, s.segs_out, s.lsndtime, s.rcv_tstamp,
                    s.sk_err, s.sk_err_soft, s.sk_shutdown, s.is_timewait, s.has_ktls,
                    a.pod_uid, a.basis
             {where_sql}
             ORDER BY s.node_id, s.protocol, s.state, s.sock_addr_be"
        );
        let (offset, eff_limit) =
            append_limit_offset(&mut sql, &mut params, filter, DEFAULT_READER_LIMIT);
        let mut stmt = self.conn.prepare(&sql)?;
        let mut items = stmt
            .query_map(params_from_iter(params), |r| {
                Ok(SocketView {
                    node_id: r.get(0)?,
                    sock_addr: req_addr_hex(r.get(1)?),
                    file_addr: opt_addr_hex(r.get(2)?),
                    inode_number: r.get(3)?,
                    netns_inum: r.get(4)?,
                    family: r.get(5)?,
                    protocol: r.get(6)?,
                    state: r.get(7)?,
                    src_ip: r.get(8)?,
                    src_port: r.get(9)?,
                    dst_ip: r.get(10)?,
                    dst_port: r.get(11)?,
                    unix_path: r.get(12)?,
                    peer_sk_addr: opt_addr_hex(r.get(13)?),
                    snd_nxt: r.get(14)?,
                    rcv_nxt: r.get(15)?,
                    snd_una: r.get(16)?,
                    copied_seq: r.get(17)?,
                    bytes_sent: r.get(18)?,
                    bytes_received: r.get(19)?,
                    segs_in: r.get(20)?,
                    segs_out: r.get(21)?,
                    lsndtime: r.get(22)?,
                    rcv_tstamp: r.get(23)?,
                    sk_err: r.get(24)?,
                    sk_err_soft: r.get(25)?,
                    sk_shutdown: r.get(26)?,
                    is_timewait: r.get::<_, i64>(27)? != 0,
                    has_ktls: r.get::<_, i64>(28)? != 0,
                    attributed_pod_uid: r.get(29)?,
                    attribution_basis: r.get(30)?,
                    owners: Vec::new(),
                    filters: Vec::new(),
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;

        if !items.is_empty() {
            // Attach owners (and optionally filters) cleanly per socket.
            let mut owner_stmt = self.conn.prepare(
                "SELECT o.node_id, o.sock_addr_be, o.process_key, o.fd, o.host_pid, o.pod_uid,
                        p.comm, p.pod_name
                 FROM socket_owners o
                 LEFT JOIN processes p ON p.node_id = o.node_id AND p.process_key = o.process_key
                 WHERE o.node_id = ?1 AND o.sock_addr_be = ?2
                 ORDER BY o.host_pid, o.fd",
            )?;
            let mut filter_stmt = self.conn.prepare(
                "SELECT node_id, sock_addr_be, filter_index, prog_addr_be, filter_kind,
                        insn_count, summary, content_sha256
                 FROM socket_filters
                 WHERE node_id = ?1 AND sock_addr_be = ?2
                 ORDER BY filter_index",
            )?;
            for item in &mut items {
                if let Some(addr) = parse_hex_addr(&item.sock_addr) {
                    let blob = addr.to_be_bytes();
                    item.owners = owner_stmt
                        .query_map(params![&item.node_id, &blob[..]], |r| {
                            Ok(SocketOwnerView {
                                node_id: r.get(0)?,
                                sock_addr: req_addr_hex(r.get(1)?),
                                process_key: r.get(2)?,
                                fd: r.get(3)?,
                                host_pid: r.get(4)?,
                                pod_uid: r.get(5)?,
                                comm: r.get(6)?,
                                pod_name: r.get(7)?,
                            })
                        })?
                        .collect::<rusqlite::Result<Vec<_>>>()?;
                    if include_filters {
                        item.filters = filter_stmt
                            .query_map(params![&item.node_id, &blob[..]], |r| {
                                Ok(SocketFilterView {
                                    node_id: r.get(0)?,
                                    sock_addr: req_addr_hex(r.get(1)?),
                                    filter_index: r.get(2)?,
                                    prog_addr: opt_addr_hex(r.get(3)?),
                                    filter_kind: r.get(4)?,
                                    insn_count: r.get(5)?,
                                    summary: r.get(6)?,
                                    content_sha256: opt_sha_hex(r.get(7)?),
                                })
                            })?
                            .collect::<rusqlite::Result<Vec<_>>>()?;
                    }
                }
            }
        }

        Ok(Page::new(items, total, offset, eff_limit))
    }

    pub fn socket_filters(&self, filter: &QueryFilter) -> Result<Page<SocketFilterView>> {
        let node_ids = self.scope_nodes(filter)?;
        let pod_uids = self.scope_pods(filter, node_ids.as_deref())?;
        let mut where_sql = String::from("FROM socket_filters f WHERE 1=1");
        let mut params: Vec<SqlVal> = Vec::new();
        if let Some(ref nodes) = node_ids {
            push_in_clause(&mut where_sql, &mut params, " AND f.node_id", nodes);
        }
        if let Some(ref pods) = pod_uids {
            if pods.is_empty() {
                where_sql.push_str(" AND 1 = 0");
            } else {
                where_sql.push_str(
                    " AND EXISTS (SELECT 1 FROM socket_owners o WHERE o.node_id = f.node_id AND o.sock_addr_be = f.sock_addr_be",
                );
                push_in_clause(&mut where_sql, &mut params, " AND o.pod_uid", pods);
                where_sql.push(')');
            }
        }
        if let Some(pid) = filter.pid {
            where_sql.push_str(
                " AND EXISTS (SELECT 1 FROM socket_owners o WHERE o.node_id = f.node_id AND o.sock_addr_be = f.sock_addr_be AND o.host_pid = ?)",
            );
            params.push(SqlVal::from(pid));
        }
        let total = self.count_rows(&where_sql, &params)?;
        let mut sql = format!(
            "SELECT f.node_id, f.sock_addr_be, f.filter_index, f.prog_addr_be,
                    f.filter_kind, f.insn_count, f.summary, f.content_sha256
             {where_sql}
             ORDER BY f.node_id, f.sock_addr_be, f.filter_index"
        );
        let (offset, eff_limit) =
            append_limit_offset(&mut sql, &mut params, filter, DEFAULT_READER_LIMIT);
        let mut stmt = self.conn.prepare(&sql)?;
        let items = stmt
            .query_map(params_from_iter(params), |r| {
                Ok(SocketFilterView {
                    node_id: r.get(0)?,
                    sock_addr: req_addr_hex(r.get(1)?),
                    filter_index: r.get(2)?,
                    prog_addr: opt_addr_hex(r.get(3)?),
                    filter_kind: r.get(4)?,
                    insn_count: r.get(5)?,
                    summary: r.get(6)?,
                    content_sha256: opt_sha_hex(r.get(7)?),
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Page::new(items, total, offset, eff_limit))
    }

    pub fn data_buffers(
        &self,
        filter: &QueryFilter,
        kind: Option<&str>,
        direction: Option<&str>,
        temporal_state: Option<&str>,
        search: Option<&str>,
    ) -> Result<Page<DataBufferView>> {
        let node_ids = self.scope_nodes(filter)?;
        let pod_uids = self.scope_pods(filter, node_ids.as_deref())?;
        let mut where_sql = String::from(
            "FROM data_buffers b
             LEFT JOIN processes p ON p.node_id = b.node_id AND p.process_key = b.process_key
             WHERE 1=1",
        );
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
        if let Some(k) = kind {
            where_sql.push_str(" AND lower(b.buffer_kind) = lower(?)");
            params.push(SqlVal::from(k.to_string()));
        }
        if let Some(d) = direction {
            where_sql.push_str(" AND lower(b.direction) = lower(?)");
            params.push(SqlVal::from(d.to_string()));
        }
        if let Some(st) = temporal_state {
            where_sql.push_str(" AND lower(b.temporal_state) = lower(?)");
            params.push(SqlVal::from(st.to_string()));
        }
        if let Some(q) = search {
            where_sql.push_str(
                " AND (lower(COALESCE(b.preview_text, '')) LIKE '%' || lower(?) || '%'
                       OR lower(COALESCE(b.parsed_json, '')) LIKE '%' || lower(?) || '%')",
            );
            params.push(SqlVal::from(q.to_string()));
            params.push(SqlVal::from(q.to_string()));
        }
        let total = self.count_rows(&where_sql, &params)?;
        let mut sql = format!(
            "SELECT b.buffer_id, b.node_id, b.buffer_kind, b.direction, b.temporal_state,
                    b.process_key, p.host_pid, p.comm, p.pod_uid, p.pod_name,
                    b.tid, b.fd, b.sock_addr_be, b.peer_sk_addr_be, b.pipe_inode_addr_be,
                    b.skb_addr_be, b.buffer_va_be, b.phys_addr_be, b.source_file_offset,
                    b.tcp_seq, b.consumed_bytes, b.byte_length, b.content_sha256,
                    b.preview_text, b.parsed_json
             {where_sql}
             ORDER BY b.buffer_id"
        );
        let (offset, eff_limit) =
            append_limit_offset(&mut sql, &mut params, filter, DEFAULT_READER_LIMIT);
        let mut stmt = self.conn.prepare(&sql)?;
        let items = stmt
            .query_map(params_from_iter(params), |r| {
                Ok(DataBufferView {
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
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Page::new(items, total, offset, eff_limit))
    }

    pub fn conntrack(
        &self,
        filter: &QueryFilter,
        protocol: Option<&str>,
        ip: Option<&str>,
        port: Option<i64>,
        translated_only: bool,
    ) -> Result<Page<ConntrackView>> {
        self.conntrack_with_destination_scope(filter, protocol, ip, port, translated_only, None)
    }

    pub fn conntrack_with_destination_scope(
        &self,
        filter: &QueryFilter,
        protocol: Option<&str>,
        ip: Option<&str>,
        port: Option<i64>,
        translated_only: bool,
        destination_scope: Option<&str>,
    ) -> Result<Page<ConntrackView>> {
        self.filtered_conntrack(
            filter,
            ConntrackFilter {
                protocol,
                ip,
                port,
                translated_only,
                destination_scope,
                destination: None,
            },
            false,
        )
        .map(|(page, _)| page)
    }

    pub fn filtered_conntrack(
        &self,
        filter: &QueryFilter,
        ConntrackFilter {
            protocol,
            ip,
            port,
            translated_only,
            destination_scope,
            destination,
        }: ConntrackFilter<'_>,
        include_destination_counts: bool,
    ) -> Result<(Page<ConntrackView>, Option<ConntrackDestinationCounts>)> {
        let node_ids = self.scope_nodes(filter)?;
        let mut where_sql = String::from("FROM conntrack WHERE 1=1");
        let mut params: Vec<SqlVal> = Vec::new();
        if let Some(ref nodes) = node_ids {
            push_in_clause(&mut where_sql, &mut params, " AND node_id", nodes);
        }
        if let Some(proto) = protocol {
            where_sql.push_str(" AND lower(protocol) = lower(?)");
            params.push(SqlVal::from(proto.to_string()));
        }
        if let Some(ip_sub) = ip {
            where_sql.push_str(
                " AND (orig_src_ip LIKE '%' || ? || '%' OR orig_dst_ip LIKE '%' || ? || '%'
                       OR reply_src_ip LIKE '%' || ? || '%' OR reply_dst_ip LIKE '%' || ? || '%')",
            );
            for _ in 0..4 {
                params.push(SqlVal::from(ip_sub.to_string()));
            }
        }
        if let Some(pt) = port {
            where_sql.push_str(
                " AND (orig_src_port = ? OR orig_dst_port = ? OR reply_src_port = ? OR reply_dst_port = ?)",
            );
            for _ in 0..4 {
                params.push(SqlVal::from(pt));
            }
        }
        if translated_only {
            where_sql.push_str(" AND translated = 1");
        }
        if let Some(scope) = destination_scope {
            where_sql.push_str(
                " AND kkrow_ip_scope('ip', COALESCE(orig_dst_ip, '')) = ? COLLATE NOCASE",
            );
            params.push(SqlVal::from(scope.to_owned()));
        }
        if let Some((value, mode)) = destination {
            append_value_match(&mut where_sql, "orig_dst_ip", mode);
            params.push(SqlVal::from(value.to_owned()));
        }
        let total = self.count_rows(&where_sql, &params)?;
        let destination_counts = if include_destination_counts {
            let sql = format!(
                "SELECT orig_dst_ip, COUNT(*) AS matched_count, COUNT(*) OVER ()
                 {where_sql}
                 GROUP BY orig_dst_ip
                 ORDER BY matched_count DESC, orig_dst_ip
                 LIMIT {MAX_CONNTRACK_DESTINATION_BUCKETS}"
            );
            let mut stmt = self.conn.prepare(&sql)?;
            let mut rows = stmt.query(params_from_iter(params.iter()))?;
            let mut unique_total = 0;
            let mut buckets = Vec::new();
            while let Some(row) = rows.next()? {
                unique_total = row.get(2)?;
                buckets.push(ConntrackDestinationBucket {
                    destination_ip: row.get(0)?,
                    count: row.get(1)?,
                });
            }
            Some(ConntrackDestinationCounts {
                unique_total,
                complete: buckets.len() == unique_total,
                buckets,
            })
        } else {
            None
        };
        let mut sql = format!(
            "SELECT node_id, ct_addr_be, netns_inum, zone_id, protocol,
                    orig_src_ip, orig_src_port, orig_dst_ip, orig_dst_port,
                    reply_src_ip, reply_src_port, reply_dst_ip, reply_dst_port,
                    status_bits, translated
             {where_sql}
             ORDER BY node_id, translated DESC, protocol, orig_src_ip, orig_dst_ip, ct_addr_be"
        );
        let (offset, eff_limit) =
            append_limit_offset(&mut sql, &mut params, filter, DEFAULT_READER_LIMIT);
        let mut stmt = self.conn.prepare(&sql)?;
        let items = stmt
            .query_map(params_from_iter(params), |r| {
                Ok(ConntrackView {
                    node_id: r.get(0)?,
                    ct_addr: req_addr_hex(r.get(1)?),
                    netns_inum: r.get(2)?,
                    zone_id: r.get(3)?,
                    protocol: r.get(4)?,
                    orig_src_ip: r.get(5)?,
                    orig_src_port: r.get(6)?,
                    orig_dst_ip: r.get(7)?,
                    orig_dst_port: r.get(8)?,
                    reply_src_ip: r.get(9)?,
                    reply_src_port: r.get(10)?,
                    reply_dst_ip: r.get(11)?,
                    reply_dst_port: r.get(12)?,
                    status_bits: r.get(13)?,
                    translated: r.get::<_, i64>(14)? != 0,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok((
            Page::new(items, total, offset, eff_limit),
            destination_counts,
        ))
    }

    pub fn neighbors(
        &self,
        filter: &QueryFilter,
        ip: Option<&str>,
        mac: Option<&str>,
        dev: Option<&str>,
        state: Option<&str>,
    ) -> Result<Page<NeighborView>> {
        let node_ids = self.scope_nodes(filter)?;
        let mut where_sql = String::from("FROM neighbors WHERE 1=1");
        let mut params: Vec<SqlVal> = Vec::new();
        if let Some(ref nodes) = node_ids {
            push_in_clause(&mut where_sql, &mut params, " AND node_id", nodes);
        }
        if let Some(v) = ip {
            where_sql.push_str(" AND ip_addr LIKE '%' || ? || '%'");
            params.push(SqlVal::from(v.to_string()));
        }
        if let Some(v) = mac {
            where_sql.push_str(" AND lower(COALESCE(mac_addr, '')) LIKE '%' || lower(?) || '%'");
            params.push(SqlVal::from(v.to_string()));
        }
        if let Some(v) = dev {
            where_sql.push_str(" AND lower(COALESCE(dev_name, '')) LIKE '%' || lower(?) || '%'");
            params.push(SqlVal::from(v.to_string()));
        }
        if let Some(v) = state {
            where_sql.push_str(" AND lower(COALESCE(state, '')) LIKE '%' || lower(?) || '%'");
            params.push(SqlVal::from(v.to_string()));
        }
        let total = self.count_rows(&where_sql, &params)?;
        let mut sql = format!(
            "SELECT node_id, neigh_addr_be, netns_inum, family, ip_addr, mac_addr, dev_name, state
             {where_sql}
             ORDER BY node_id, ip_addr"
        );
        let (offset, eff_limit) =
            append_limit_offset(&mut sql, &mut params, filter, DEFAULT_READER_LIMIT);
        let mut stmt = self.conn.prepare(&sql)?;
        let items = stmt
            .query_map(params_from_iter(params), |r| {
                Ok(NeighborView {
                    node_id: r.get(0)?,
                    neigh_addr: req_addr_hex(r.get(1)?),
                    netns_inum: r.get(2)?,
                    family: r.get(3)?,
                    ip_addr: r.get(4)?,
                    mac_addr: r.get(5)?,
                    dev_name: r.get(6)?,
                    state: r.get(7)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Page::new(items, total, offset, eff_limit))
    }

    pub fn host_accesses(
        &self,
        filter: &QueryFilter,
        kind: Option<&str>,
        severity: Option<&str>,
    ) -> Result<Page<HostAccessView>> {
        let node_ids = self.scope_nodes(filter)?;
        let pod_uids = self.scope_pods(filter, node_ids.as_deref())?;
        let mut where_sql = String::from("FROM host_accesses WHERE 1=1");
        let mut params: Vec<SqlVal> = Vec::new();
        if let Some(ref nodes) = node_ids {
            push_in_clause(&mut where_sql, &mut params, " AND node_id", nodes);
        }
        if let Some(ref pods) = pod_uids {
            push_in_clause(&mut where_sql, &mut params, " AND pod_uid", pods);
        }
        if let Some(pid) = filter.pid {
            where_sql.push_str(" AND host_pid = ?");
            params.push(SqlVal::from(pid));
        }
        if let Some(k) = kind {
            where_sql.push_str(" AND lower(access_kind) LIKE '%' || lower(?) || '%'");
            params.push(SqlVal::from(k.to_string()));
        }
        if let Some(sev) = severity {
            where_sql.push_str(" AND lower(severity) = lower(?)");
            params.push(SqlVal::from(sev.to_string()));
        }
        let total = self.count_rows(&where_sql, &params)?;
        let mut sql = format!(
            "SELECT access_id, node_id, process_key, host_pid, host_tid, pod_uid, pod_name,
                    pod_namespace, container_id, access_kind, severity, status, resource_path,
                    host_path, devname, mount_flags_json, superblock_flags_json, basis, detail_json
             {where_sql}
             ORDER BY node_id, severity, access_kind, access_id"
        );
        let (offset, eff_limit) =
            append_limit_offset(&mut sql, &mut params, filter, DEFAULT_READER_LIMIT);
        let mut stmt = self.conn.prepare(&sql)?;
        let items = stmt
            .query_map(params_from_iter(params), |r| {
                Ok(HostAccessView {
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
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Page::new(items, total, offset, eff_limit))
    }

    // =========================================================================
    // Group 6: Kernel Remnants (`kernel_log`, `carved_artifacts`)
    // =========================================================================

    pub fn kernel_log(
        &self,
        filter: &QueryFilter,
        level: Option<i64>,
        since_seq: Option<i64>,
        search: Option<&str>,
    ) -> Result<Page<KernelLogView>> {
        let node_ids = self.scope_nodes(filter)?;
        let mut where_sql = String::from("FROM kernel_log WHERE 1=1");
        let mut params: Vec<SqlVal> = Vec::new();
        if let Some(ref nodes) = node_ids {
            push_in_clause(&mut where_sql, &mut params, " AND node_id", nodes);
        }
        if let Some(lvl) = level {
            where_sql.push_str(" AND level = ?");
            params.push(SqlVal::from(lvl));
        }
        if let Some(seq) = since_seq {
            where_sql.push_str(" AND seq >= ?");
            params.push(SqlVal::from(seq));
        }
        if let Some(q) = search {
            where_sql.push_str(" AND lower(message) LIKE '%' || lower(?) || '%'");
            params.push(SqlVal::from(q.to_string()));
        }
        let total = self.count_rows(&where_sql, &params)?;
        let mut sql = format!(
            "SELECT node_id, seq, timestamp_ns, level, facility, message
             {where_sql}
             ORDER BY node_id, seq"
        );
        let (offset, eff_limit) =
            append_limit_offset(&mut sql, &mut params, filter, DEFAULT_READER_LIMIT);
        let mut stmt = self.conn.prepare(&sql)?;
        let items = stmt
            .query_map(params_from_iter(params), |r| {
                Ok(KernelLogView {
                    node_id: r.get(0)?,
                    seq: r.get(1)?,
                    timestamp_ns: r.get(2)?,
                    level: r.get(3)?,
                    facility: r.get(4)?,
                    message: r.get(5)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Page::new(items, total, offset, eff_limit))
    }

    pub fn carved_artifacts(
        &self,
        filter: &QueryFilter,
        kind: Option<&str>,
        search: Option<&str>,
    ) -> Result<Page<CarvedArtifactView>> {
        let node_ids = self.scope_nodes(filter)?;
        let pod_uids = self.scope_pods(filter, node_ids.as_deref())?;
        let mut where_sql = String::from("FROM carved_artifacts WHERE 1=1");
        let mut params: Vec<SqlVal> = Vec::new();
        if let Some(ref nodes) = node_ids {
            push_in_clause(&mut where_sql, &mut params, " AND node_id", nodes);
        }
        if let Some(ref pods) = pod_uids {
            push_in_clause(&mut where_sql, &mut params, " AND pod_uid", pods);
        }
        if let Some(k) = kind {
            where_sql.push_str(" AND lower(artifact_kind) LIKE '%' || lower(?) || '%'");
            params.push(SqlVal::from(k.to_string()));
        }
        if let Some(q) = search {
            where_sql.push_str(
                " AND (lower(COALESCE(preview_text, '')) LIKE '%' || lower(?) || '%'
                       OR lower(COALESCE(detail_json, '')) LIKE '%' || lower(?) || '%')",
            );
            params.push(SqlVal::from(q.to_string()));
            params.push(SqlVal::from(q.to_string()));
        }
        let total = self.count_rows(&where_sql, &params)?;
        let mut sql = format!(
            "SELECT carve_id, node_id, artifact_kind, phys_addr_be, source_file_offset,
                    byte_length, pod_uid, process_key, content_sha256, preview_text, detail_json
             {where_sql}
             ORDER BY carve_id"
        );
        let (offset, eff_limit) =
            append_limit_offset(&mut sql, &mut params, filter, DEFAULT_READER_LIMIT);
        let mut stmt = self.conn.prepare(&sql)?;
        let items = stmt
            .query_map(params_from_iter(params), |r| {
                Ok(CarvedArtifactView {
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
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Page::new(items, total, offset, eff_limit))
    }

    #[allow(dead_code)]
    pub(crate) fn socket_owner_map(
        &self,
    ) -> Result<HashMap<(String, String), Vec<SocketOwnerView>>> {
        let mut stmt = self.conn.prepare(
            "SELECT o.node_id, o.sock_addr_be, o.process_key, o.fd, o.host_pid, o.pod_uid,
                    p.comm, p.pod_name
             FROM socket_owners o
             LEFT JOIN processes p ON p.node_id = o.node_id AND p.process_key = o.process_key",
        )?;
        let mut map: HashMap<(String, String), Vec<SocketOwnerView>> = HashMap::new();
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            let nid: String = r.get(0)?;
            let addr = req_addr_hex(r.get(1)?);
            map.entry((nid.clone(), addr.clone()))
                .or_default()
                .push(SocketOwnerView {
                    node_id: nid,
                    sock_addr: addr,
                    process_key: r.get(2)?,
                    fd: r.get(3)?,
                    host_pid: r.get(4)?,
                    pod_uid: r.get(5)?,
                    comm: r.get(6)?,
                    pod_name: r.get(7)?,
                });
        }
        Ok(map)
    }
}
