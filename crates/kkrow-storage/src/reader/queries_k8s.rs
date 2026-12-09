//! Read-only Schema v13 queries for Groups 8 & 9:
//! - Pods & single-pod dossier
//! - Secrets & secret sightings (raw unmasked values)
//! - Sessions, 4-tier peer relations, drift files, replica differences
//! - Indicators, KAIROS 9-verb provenance activities + activity evidence, and chronological timeline

use super::{
    append_limit_offset, append_value_match, opt_addr_hex, opt_sha_hex, parse_json_or_empty_arr,
    parse_json_or_empty_obj, parse_opt_json, push_in_clause, ActivityEvidenceView, ActivityView,
    AnalysisReader, DriftFileView, IndicatorFilter, IndicatorLookupTarget, IndicatorValueMatch,
    IndicatorView, Page, PeerRelationView, PodCounts, PodDossierView, PodNamespaceView, PodView,
    QueryFilter, ReplicaDifferenceView, SecretSightingView, SecretView, SessionView,
    TimelineEntryView, DEFAULT_READER_LIMIT,
};
use crate::ioc::{normalize_candidate, reputation_table_exists, IocReputation};
use anyhow::{bail, Result};
use rusqlite::{
    params, params_from_iter,
    types::{Type, Value as SqlVal},
    OptionalExtension,
};

fn select_dossier_pod(mut observations: Vec<PodView>, selector: &str) -> Result<PodView> {
    let selector = selector.trim();
    let normalized_uid = crate::net::normalize_pod_uid(Some(selector));
    let matches_uid = |pod: &PodView| {
        pod.pod_uid
            .eq_ignore_ascii_case(normalized_uid.as_deref().unwrap_or(selector))
    };
    let (namespace, name) = selector
        .split_once('/')
        .map_or((None, selector), |(ns, n)| (Some(ns), n));
    let matches_name = |pod: &PodView| {
        pod.pod_name
            .as_deref()
            .is_some_and(|value| value.eq_ignore_ascii_case(name))
            && namespace.is_none_or(|ns| {
                pod.pod_namespace
                    .as_deref()
                    .is_some_and(|value| value.eq_ignore_ascii_case(ns))
            })
    };
    if observations.iter().any(matches_uid) {
        observations.retain(matches_uid);
    } else {
        let named_uids = observations
            .iter()
            .filter(|pod| matches_name(pod))
            .map(|pod| pod.pod_uid.clone())
            .collect::<std::collections::BTreeSet<_>>();
        if !named_uids.is_empty() {
            observations.retain(|pod| named_uids.contains(&pod.pod_uid));
        }
    }
    let mut rows = observations.into_iter();
    let Some(first) = rows.next() else {
        bail!("Pod '{selector}' not found");
    };
    if rows.len() == 0 {
        return Ok(first);
    }
    if rows
        .as_slice()
        .iter()
        .any(|pod| pod.pod_uid != first.pod_uid)
    {
        bail!("Multiple Pod UIDs match '{selector}'; select a Pod UID from `show pods`");
    }
    let mut backed = std::iter::once(first).chain(rows).filter(|pod| {
        pod.live_proc_count > 0 || pod.target_count > 0 || pod.pause_pid.is_some_and(|pid| pid > 0)
    });
    match (backed.next(), backed.next()) {
        (Some(pod), None) => Ok(pod),
        _ => bail!("Pod '{selector}' was observed on multiple nodes; use --node <NODE> to select an observation"),
    }
}

impl AnalysisReader {
    // =========================================================================
    // Group 8: Pods, Secrets, Sessions, Peer Relations, Drift, Diff
    // =========================================================================

    pub fn pods(
        &self,
        filter: &QueryFilter,
        namespace: Option<&str>,
        state: Option<&str>,
    ) -> Result<Page<PodView>> {
        let (where_sql, params) = self.pods_scope(filter, namespace, state)?;
        let total = self.count_rows(&where_sql, &params)?;
        self.pods_page(filter, &where_sql, params, total)
    }

    pub fn pods_with_counts(
        &self,
        filter: &QueryFilter,
        namespace: Option<&str>,
        state: Option<&str>,
    ) -> Result<(Page<PodView>, PodCounts)> {
        let (where_sql, params) = self.pods_scope(filter, namespace, state)?;
        let counts = self.conn.query_row(
            &format!(
                "SELECT COALESCE(SUM(observations), 0), COUNT(uid),
                        COALESCE(SUM(CASE WHEN uid IS NOT NULL THEN active ELSE 0 END), 0),
                        COALESCE(SUM(CASE WHEN uid IS NOT NULL THEN target ELSE 0 END), 0)
                 FROM (
                     SELECT CASE WHEN TRIM(pod_uid) <> '' THEN pod_uid END AS uid,
                            COUNT(*) AS observations,
                            MAX(state = 'active' OR live_proc_count > 0) AS active,
                            MAX(state = 'target' OR target_count > 0) AS target
                     {where_sql}
                     GROUP BY uid
                 )"
            ),
            params_from_iter(&params),
            |row| {
                Ok(PodCounts {
                    observations: row.get(0)?,
                    unique_uids: row.get(1)?,
                    active_uids: row.get(2)?,
                    target_uids: row.get(3)?,
                })
            },
        )?;
        let page = self.pods_page(filter, &where_sql, params, counts.observations)?;
        Ok((page, counts))
    }

    pub fn pod_namespaces(
        &self,
        filter: &QueryFilter,
        namespace: Option<&str>,
        state: Option<&str>,
    ) -> Result<Page<PodNamespaceView>> {
        let (mut where_sql, mut params) = self.pods_scope(filter, namespace, state)?;
        where_sql.push_str(" AND TRIM(pod_namespace) <> ''");
        let total = self.conn.query_row(
            &format!("SELECT COUNT(DISTINCT pod_namespace) {where_sql}"),
            params_from_iter(&params),
            |row| row.get(0),
        )?;
        let mut sql = format!(
            "SELECT pod_namespace, COUNT(*) AS observations {where_sql}
             GROUP BY pod_namespace ORDER BY observations DESC, pod_namespace"
        );
        let (offset, limit) =
            append_limit_offset(&mut sql, &mut params, filter, DEFAULT_READER_LIMIT);
        let mut stmt = self.conn.prepare(&sql)?;
        let items = stmt
            .query_map(params_from_iter(params), |row| {
                Ok(PodNamespaceView {
                    namespace: row.get(0)?,
                    observations: row.get(1)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Page::new(items, total, offset, limit))
    }

    fn pods_scope(
        &self,
        filter: &QueryFilter,
        namespace: Option<&str>,
        state: Option<&str>,
    ) -> Result<(String, Vec<SqlVal>)> {
        let node_ids = self.scope_nodes(filter)?;
        let pod_uids = self.scope_pods(filter, node_ids.as_deref())?;
        let mut where_sql = String::from("FROM pods WHERE 1=1");
        let mut params: Vec<SqlVal> = Vec::new();
        if let Some(ref nodes) = node_ids {
            push_in_clause(&mut where_sql, &mut params, " AND node_id", nodes);
        }
        if let Some(ref pods) = pod_uids {
            push_in_clause(&mut where_sql, &mut params, " AND pod_uid", pods);
        }
        if let Some(ns) = namespace {
            where_sql.push_str(" AND lower(COALESCE(pod_namespace, '')) = lower(?)");
            params.push(SqlVal::from(ns.to_string()));
        }
        if let Some(st) = state {
            where_sql.push_str(" AND lower(state) LIKE '%' || lower(?) || '%'");
            params.push(SqlVal::from(st.to_string()));
        }
        Ok((where_sql, params))
    }

    fn pods_page(
        &self,
        filter: &QueryFilter,
        where_sql: &str,
        mut params: Vec<SqlVal>,
        total: i64,
    ) -> Result<Page<PodView>> {
        let mut sql = format!(
            "SELECT node_id, pod_uid, pod_name, pod_namespace, pod_ip, state,
                    netns_inum, mntns_inum, pause_pid, confidence,
                    live_proc_count, dead_proc_count, target_count, open_socket_count,
                    secret_count, drift_count, activity_count,
                    containers_json, sources_json, basis_json
             {where_sql}
             ORDER BY node_id, COALESCE(pod_namespace, ''), COALESCE(pod_name, pod_uid)"
        );
        let (offset, eff_limit) =
            append_limit_offset(&mut sql, &mut params, filter, DEFAULT_READER_LIMIT);
        let mut stmt = self.conn.prepare(&sql)?;
        let items = stmt
            .query_map(params_from_iter(params), row_to_pod_view)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Page::new(items, total, offset, eff_limit))
    }

    pub fn pod_dossier(&self, node: Option<&str>, selector: &str) -> Result<PodDossierView> {
        let scope = QueryFilter {
            node: node.map(str::to_string),
            pod: Some(selector.to_string()),
            limit: Some(0),
            ..Default::default()
        };
        let pods = self.pods(&scope, None, None)?.items;
        let pod = select_dossier_pod(pods, selector)?;
        let pod_scope = QueryFilter {
            node: Some(pod.node_id.clone()),
            pod: Some(pod.pod_uid.clone()),
            limit: Some(0),
            ..Default::default()
        };
        let processes = self
            .processes(&pod_scope, None, None, None, None, None, false, false)?
            .items;
        let sockets = self
            .sockets(&pod_scope, None, None, None, None, false, false, true)?
            .items;
        let sessions = self
            .sessions(&pod_scope, None, None, None, None, false, None)?
            .items;
        let secrets = self.secret_sightings(&pod_scope, None)?.items;
        let drift_files = self
            .drift_files(&pod_scope, None, false, false, None)?
            .items;
        let host_accesses = self.host_accesses(&pod_scope, None, None)?.items;
        let peer_relations = self
            .peer_relations(&pod_scope, None, None, None, false)?
            .items;
        let activities = self
            .activities(
                &pod_scope, None, None, None, None, None, None, None, false, true,
            )?
            .items;
        let replica_differences = self
            .replica_differences(&pod_scope, None, None, None)?
            .items;

        Ok(PodDossierView {
            pod,
            processes,
            sockets,
            sessions,
            secrets,
            drift_files,
            host_accesses,
            peer_relations,
            activities,
            replica_differences,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn secrets(
        &self,
        filter: &QueryFilter,
        kind: Option<&str>,
        mismatch_only: bool,
        cross_pod: bool,
        cross_node: bool,
        include_sightings: bool,
    ) -> Result<Page<SecretView>> {
        let node_ids = self.scope_nodes(filter)?;
        let pod_uids = self.scope_pods(filter, node_ids.as_deref())?;
        let mut where_sql = String::from("FROM secrets s WHERE 1=1");
        let mut params: Vec<SqlVal> = Vec::new();
        if let Some(ref nodes) = node_ids {
            if nodes.is_empty() {
                where_sql.push_str(" AND 1 = 0");
            } else {
                where_sql.push_str(" AND (s.origin_node_id IN (");
                for (i, n) in nodes.iter().enumerate() {
                    if i > 0 {
                        where_sql.push_str(", ");
                    }
                    where_sql.push('?');
                    params.push(SqlVal::from(n.clone()));
                }
                where_sql.push_str(") OR EXISTS (SELECT 1 FROM secret_sightings ss WHERE ss.secret_id = s.secret_id");
                push_in_clause(&mut where_sql, &mut params, " AND ss.node_id", nodes);
                where_sql.push_str("))");
            }
        }
        if let Some(ref pods) = pod_uids {
            if pods.is_empty() {
                where_sql.push_str(" AND 1 = 0");
            } else {
                where_sql.push_str(" AND (s.origin_pod_uid IN (");
                for (i, p) in pods.iter().enumerate() {
                    if i > 0 {
                        where_sql.push_str(", ");
                    }
                    where_sql.push('?');
                    params.push(SqlVal::from(p.clone()));
                }
                where_sql.push_str(") OR EXISTS (SELECT 1 FROM secret_sightings ss WHERE ss.secret_id = s.secret_id");
                push_in_clause(&mut where_sql, &mut params, " AND ss.pod_uid", pods);
                where_sql.push_str("))");
            }
        }
        if let Some(k) = kind {
            where_sql.push_str(" AND lower(s.secret_kind) LIKE '%' || lower(?) || '%'");
            params.push(SqlVal::from(k.to_string()));
        }
        if mismatch_only {
            where_sql.push_str(" AND s.holder_mismatch = 1");
        }
        if cross_pod {
            where_sql.push_str(" AND s.cross_pod_spread = 1");
        }
        if cross_node {
            where_sql.push_str(" AND s.cross_node_spread = 1");
        }
        let total = self.count_rows(&where_sql, &params)?;
        let mut sql = format!(
            "SELECT s.secret_id, s.secret_kind, s.key_or_label, s.sha256_prefix, s.raw_value,
                    s.jwt_namespace, s.jwt_service_account, s.jwt_pod_name, s.jwt_pod_uid,
                    s.jwt_issuer, s.jwt_exp, s.jwt_nbf,
                    s.origin_node_id, s.origin_pod_uid, s.origin_pod_name,
                    s.sighting_count, s.cross_pod_spread, s.cross_node_spread, s.holder_mismatch,
                    s.findings_json, s.basis_json
             {where_sql}
             ORDER BY s.holder_mismatch DESC, s.cross_node_spread DESC, s.cross_pod_spread DESC, s.sighting_count DESC, s.secret_id"
        );
        let (offset, eff_limit) =
            append_limit_offset(&mut sql, &mut params, filter, DEFAULT_READER_LIMIT);
        let mut stmt = self.conn.prepare(&sql)?;
        let mut items = stmt
            .query_map(params_from_iter(params), row_to_secret_view)?
            .collect::<rusqlite::Result<Vec<_>>>()?;

        if include_sightings {
            for item in &mut items {
                item.sightings = self.sightings_for_secret(&item.secret_id)?;
            }
        }
        Ok(Page::new(items, total, offset, eff_limit))
    }

    pub(crate) fn sightings_for_secret(&self, secret_id: &str) -> Result<Vec<SecretSightingView>> {
        let mut stmt = self.conn.prepare(
            "SELECT ss.sighting_id, ss.secret_id, s.secret_kind, s.key_or_label, ss.node_id,
                    ss.pod_uid, ss.pod_name, ss.pod_namespace, ss.process_key, ss.host_pid,
                    ss.comm, ss.location_kind, ss.address_or_path, ss.is_origin_pod,
                    ss.claim_time_state, ss.context_preview, ss.findings_json
             FROM secret_sightings ss
             LEFT JOIN secrets s ON s.secret_id = ss.secret_id
             WHERE ss.secret_id = ?1
             ORDER BY ss.sighting_id",
        )?;
        let rows = stmt
            .query_map([secret_id], row_to_sighting_view)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn secret_sightings(
        &self,
        filter: &QueryFilter,
        secret_id: Option<&str>,
    ) -> Result<Page<SecretSightingView>> {
        let node_ids = self.scope_nodes(filter)?;
        let pod_uids = self.scope_pods(filter, node_ids.as_deref())?;
        let mut where_sql = String::from(
            "FROM secret_sightings ss
             LEFT JOIN secrets s ON s.secret_id = ss.secret_id
             WHERE 1=1",
        );
        let mut params: Vec<SqlVal> = Vec::new();
        if let Some(ref nodes) = node_ids {
            push_in_clause(&mut where_sql, &mut params, " AND ss.node_id", nodes);
        }
        if let Some(ref pods) = pod_uids {
            push_in_clause(&mut where_sql, &mut params, " AND ss.pod_uid", pods);
        }
        if let Some(sid) = secret_id {
            where_sql.push_str(" AND ss.secret_id = ?");
            params.push(SqlVal::from(sid.to_string()));
        }
        let total = self.count_rows(&where_sql, &params)?;
        let mut sql = format!(
            "SELECT ss.sighting_id, ss.secret_id, s.secret_kind, s.key_or_label, ss.node_id,
                    ss.pod_uid, ss.pod_name, ss.pod_namespace, ss.process_key, ss.host_pid,
                    ss.comm, ss.location_kind, ss.address_or_path, ss.is_origin_pod,
                    ss.claim_time_state, ss.context_preview, ss.findings_json
             {where_sql}
             ORDER BY ss.sighting_id"
        );
        let (offset, eff_limit) =
            append_limit_offset(&mut sql, &mut params, filter, DEFAULT_READER_LIMIT);
        let mut stmt = self.conn.prepare(&sql)?;
        let items = stmt
            .query_map(params_from_iter(params), row_to_sighting_view)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Page::new(items, total, offset, eff_limit))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn sessions(
        &self,
        filter: &QueryFilter,
        protocol: Option<&str>,
        source_kind: Option<&str>,
        direction: Option<&str>,
        temporal_state: Option<&str>,
        decrypted_only: bool,
        search: Option<&str>,
    ) -> Result<Page<SessionView>> {
        let node_ids = self.scope_nodes(filter)?;
        let pod_uids = self.scope_pods(filter, node_ids.as_deref())?;
        let mut where_sql = String::from("FROM sessions WHERE 1=1");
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
        if let Some(tid) = filter.target_id.as_deref() {
            where_sql.push_str(" AND target_id = ?");
            params.push(SqlVal::from(tid.to_string()));
        }
        if let Some(proto) = protocol {
            where_sql.push_str(" AND lower(protocol) LIKE '%' || lower(?) || '%'");
            params.push(SqlVal::from(proto.to_string()));
        }
        if let Some(sk) = source_kind {
            where_sql.push_str(" AND lower(source_kind) LIKE '%' || lower(?) || '%'");
            params.push(SqlVal::from(sk.to_string()));
        }
        if let Some(dir) = direction {
            where_sql.push_str(" AND lower(direction) = lower(?)");
            params.push(SqlVal::from(dir.to_string()));
        }
        if let Some(ts) = temporal_state {
            where_sql.push_str(" AND lower(temporal_state) = lower(?)");
            params.push(SqlVal::from(ts.to_string()));
        }
        if decrypted_only {
            where_sql.push_str(" AND decrypted = 1");
        }
        if let Some(q) = search {
            where_sql.push_str(
                " AND (lower(COALESCE(preview_text, '')) LIKE '%' || lower(?) || '%'
                       OR lower(COALESCE(path_or_uri, '')) LIKE '%' || lower(?) || '%'
                       OR lower(COALESCE(host_header, '')) LIKE '%' || lower(?) || '%'
                       OR lower(COALESCE(remote_endpoint, '')) LIKE '%' || lower(?) || '%'
                       OR lower(COALESCE(tls_sni, '')) LIKE '%' || lower(?) || '%')",
            );
            for _ in 0..5 {
                params.push(SqlVal::from(q.to_string()));
            }
        }
        let total = self.count_rows(&where_sql, &params)?;
        let mut sql = format!(
            "SELECT session_id, node_id, process_key, target_id, pod_uid, pod_name, pod_namespace,
                    host_pid, comm, source_kind, protocol, direction, temporal_state, fd,
                    sock_addr_be, local_endpoint, remote_endpoint, method, host_header,
                    path_or_uri, status_code, tls_sni, tls_cipher, decrypted, byte_length,
                    content_sha256, preview_text, detail_json
             {where_sql}
             ORDER BY node_id, decrypted DESC, protocol, session_id"
        );
        let (offset, eff_limit) =
            append_limit_offset(&mut sql, &mut params, filter, DEFAULT_READER_LIMIT);
        let mut stmt = self.conn.prepare(&sql)?;
        let items = stmt
            .query_map(params_from_iter(params), row_to_session_view)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Page::new(items, total, offset, eff_limit))
    }

    pub fn peer_relations(
        &self,
        filter: &QueryFilter,
        peer: Option<&str>,
        tier: Option<&str>,
        kind: Option<&str>,
        cross_node_only: bool,
    ) -> Result<Page<PeerRelationView>> {
        let node_ids = self.scope_nodes(filter)?;
        let pod_uids = self.scope_pods(filter, node_ids.as_deref())?;
        let mut where_sql = String::from("FROM peer_relations WHERE 1=1");
        let mut params: Vec<SqlVal> = Vec::new();
        if let Some(ref nodes) = node_ids {
            if nodes.is_empty() {
                where_sql.push_str(" AND 1 = 0");
            } else {
                where_sql.push_str(" AND (src_node_id IN (");
                for (i, n) in nodes.iter().enumerate() {
                    if i > 0 {
                        where_sql.push_str(", ");
                    }
                    where_sql.push('?');
                    params.push(SqlVal::from(n.clone()));
                }
                where_sql.push_str(") OR dst_node_id IN (");
                for (i, n) in nodes.iter().enumerate() {
                    if i > 0 {
                        where_sql.push_str(", ");
                    }
                    where_sql.push('?');
                    params.push(SqlVal::from(n.clone()));
                }
                where_sql.push_str("))");
            }
        }
        if let Some(ref pods) = pod_uids {
            if pods.is_empty() {
                where_sql.push_str(" AND 1 = 0");
            } else {
                where_sql.push_str(" AND (src_pod_uid IN (");
                for (i, p) in pods.iter().enumerate() {
                    if i > 0 {
                        where_sql.push_str(", ");
                    }
                    where_sql.push('?');
                    params.push(SqlVal::from(p.clone()));
                }
                where_sql.push_str(") OR dst_pod_uid IN (");
                for (i, p) in pods.iter().enumerate() {
                    if i > 0 {
                        where_sql.push_str(", ");
                    }
                    where_sql.push('?');
                    params.push(SqlVal::from(p.clone()));
                }
                where_sql.push_str("))");
            }
        }
        if let Some(pr) = peer {
            where_sql.push_str(
                " AND (lower(COALESCE(src_pod_name, '')) LIKE '%' || lower(?) || '%'
                       OR lower(COALESCE(dst_pod_name, '')) LIKE '%' || lower(?) || '%'
                       OR src_endpoint LIKE '%' || ? || '%'
                       OR dst_endpoint LIKE '%' || ? || '%'
                       OR COALESCE(service_vip, '') LIKE '%' || ? || '%')",
            );
            for _ in 0..5 {
                params.push(SqlVal::from(pr.to_string()));
            }
        }
        if let Some(t) = tier {
            where_sql.push_str(" AND lower(tier) = lower(?)");
            params.push(SqlVal::from(t.to_string()));
        }
        if let Some(k) = kind {
            where_sql.push_str(" AND lower(relation_kind) LIKE '%' || lower(?) || '%'");
            params.push(SqlVal::from(k.to_string()));
        }
        if cross_node_only {
            where_sql.push_str(" AND src_node_id != dst_node_id");
        }
        let total = self.count_rows(&where_sql, &params)?;
        let mut sql = format!(
            "SELECT relation_id, relation_kind, tier, flow_category,
                    src_node_id, src_pod_uid, src_pod_name, src_process_key, src_pid, src_endpoint,
                    dst_node_id, dst_pod_uid, dst_pod_name, dst_process_key, dst_pid, dst_endpoint,
                    service_vip, protocol, state, observed_at, observed_clock_domain, confidence, basis_json
             {where_sql}
             ORDER BY tier, src_node_id, dst_node_id, relation_id"
        );
        let (offset, eff_limit) =
            append_limit_offset(&mut sql, &mut params, filter, DEFAULT_READER_LIMIT);
        let mut stmt = self.conn.prepare(&sql)?;
        let items = stmt
            .query_map(params_from_iter(params), row_to_peer_relation_view)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Page::new(items, total, offset, eff_limit))
    }

    pub fn drift_files(
        &self,
        filter: &QueryFilter,
        kind: Option<&str>,
        unlinked_only: bool,
        decrypted_only: bool,
        path: Option<&str>,
    ) -> Result<Page<DriftFileView>> {
        let node_ids = self.scope_nodes(filter)?;
        let pod_uids = self.scope_pods(filter, node_ids.as_deref())?;
        let mut where_sql = String::from("FROM drift_files WHERE 1=1");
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
            where_sql.push_str(" AND lower(drift_kind) LIKE '%' || lower(?) || '%'");
            params.push(SqlVal::from(k.to_string()));
        }
        if unlinked_only {
            where_sql.push_str(" AND unlinked = 1");
        }
        if decrypted_only {
            where_sql.push_str(" AND decrypted_sha256 IS NOT NULL");
        }
        if let Some(p) = path {
            where_sql.push_str(" AND lower(path) LIKE '%' || lower(?) || '%'");
            params.push(SqlVal::from(p.to_string()));
        }
        let total = self.count_rows(&where_sql, &params)?;
        let mut sql = format!(
            "SELECT drift_id, node_id, pod_uid, pod_name, pod_namespace, process_key, host_pid,
                    drift_kind, backing_source, file_id, path, fs_type, size_bytes, recovered_bytes,
                    unlinked, sha256, content_sha256, decrypted_sha256, decrypt_basis,
                    preview_text, basis_json
             {where_sql}
             ORDER BY node_id, unlinked DESC, drift_kind, path, drift_id"
        );
        let (offset, eff_limit) =
            append_limit_offset(&mut sql, &mut params, filter, DEFAULT_READER_LIMIT);
        let mut stmt = self.conn.prepare(&sql)?;
        let items = stmt
            .query_map(params_from_iter(params), row_to_drift_view)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Page::new(items, total, offset, eff_limit))
    }

    pub fn replica_differences(
        &self,
        filter: &QueryFilter,
        stem: Option<&str>,
        category: Option<&str>,
        severity: Option<&str>,
    ) -> Result<Page<ReplicaDifferenceView>> {
        let node_ids = self.scope_nodes(filter)?;
        let pod_uids = self.scope_pods(filter, node_ids.as_deref())?;
        let mut where_sql = String::from("FROM replica_differences WHERE 1=1");
        let mut params: Vec<SqlVal> = Vec::new();
        if let Some(ref nodes) = node_ids {
            if nodes.is_empty() {
                where_sql.push_str(" AND 1 = 0");
            } else {
                where_sql.push_str(" AND (baseline_node_id IN (");
                for (i, n) in nodes.iter().enumerate() {
                    if i > 0 {
                        where_sql.push_str(", ");
                    }
                    where_sql.push('?');
                    params.push(SqlVal::from(n.clone()));
                }
                where_sql.push_str(") OR candidate_node_id IN (");
                for (i, n) in nodes.iter().enumerate() {
                    if i > 0 {
                        where_sql.push_str(", ");
                    }
                    where_sql.push('?');
                    params.push(SqlVal::from(n.clone()));
                }
                where_sql.push_str("))");
            }
        }
        if let Some(ref pods) = pod_uids {
            if pods.is_empty() {
                where_sql.push_str(" AND 1 = 0");
            } else {
                where_sql.push_str(" AND (baseline_pod_uid IN (");
                for (i, p) in pods.iter().enumerate() {
                    if i > 0 {
                        where_sql.push_str(", ");
                    }
                    where_sql.push('?');
                    params.push(SqlVal::from(p.clone()));
                }
                where_sql.push_str(") OR candidate_pod_uid IN (");
                for (i, p) in pods.iter().enumerate() {
                    if i > 0 {
                        where_sql.push_str(", ");
                    }
                    where_sql.push('?');
                    params.push(SqlVal::from(p.clone()));
                }
                where_sql.push_str("))");
            }
        }
        if let Some(s) = stem {
            where_sql.push_str(" AND lower(workload_stem) LIKE '%' || lower(?) || '%'");
            params.push(SqlVal::from(s.to_string()));
        }
        if let Some(c) = category {
            where_sql.push_str(" AND lower(diff_category) = lower(?)");
            params.push(SqlVal::from(c.to_string()));
        }
        if let Some(sev) = severity {
            where_sql.push_str(" AND lower(severity) = lower(?)");
            params.push(SqlVal::from(sev.to_string()));
        }
        let total = self.count_rows(&where_sql, &params)?;
        let mut sql = format!(
            "SELECT diff_id, workload_stem, baseline_node_id, baseline_pod_uid, baseline_pod_name,
                    candidate_node_id, candidate_pod_uid, candidate_pod_name,
                    diff_category, severity, summary, detail_json
             {where_sql}
             ORDER BY workload_stem, diff_category, diff_id"
        );
        let (offset, eff_limit) =
            append_limit_offset(&mut sql, &mut params, filter, DEFAULT_READER_LIMIT);
        let mut stmt = self.conn.prepare(&sql)?;
        let items = stmt
            .query_map(params_from_iter(params), |r| {
                let raw: String = r.get(11)?;
                Ok(ReplicaDifferenceView {
                    diff_id: r.get(0)?,
                    workload_stem: r.get(1)?,
                    baseline_node_id: r.get(2)?,
                    baseline_pod_uid: r.get(3)?,
                    baseline_pod_name: r.get(4)?,
                    candidate_node_id: r.get(5)?,
                    candidate_pod_uid: r.get(6)?,
                    candidate_pod_name: r.get(7)?,
                    diff_category: r.get(8)?,
                    severity: r.get(9)?,
                    summary: r.get(10)?,
                    detail_json: parse_json_or_empty_obj(&raw),
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Page::new(items, total, offset, eff_limit))
    }

    // =========================================================================
    // Group 9: Indicators, KAIROS 9-Verb Activities, Activity Evidence & Timeline
    // =========================================================================

    pub fn indicators(
        &self,
        filter: &QueryFilter,
        kind: Option<&str>,
        value: Option<&str>,
    ) -> Result<Page<IndicatorView>> {
        self.filtered_indicators(
            filter,
            IndicatorFilter {
                kind,
                value,
                ..Default::default()
            },
        )
    }

    pub fn filtered_indicators(
        &self,
        filter: &QueryFilter,
        indicators: IndicatorFilter<'_>,
    ) -> Result<Page<IndicatorView>> {
        self.indicators_with_value_match(filter, indicators, None)
    }

    pub fn indicators_with_value_match(
        &self,
        filter: &QueryFilter,
        IndicatorFilter {
            kind,
            value,
            with_reputation,
            scope,
            distinct,
        }: IndicatorFilter<'_>,
        value_match: Option<IndicatorValueMatch>,
    ) -> Result<Page<IndicatorView>> {
        if value_match.is_some() && value.is_none() {
            bail!("Indicator value matching requires a value");
        }
        let node_ids = self.scope_nodes(filter)?;
        let pod_uids = self.scope_pods(filter, node_ids.as_deref())?;
        let has_reputation = reputation_table_exists(&self.conn)?;
        if with_reputation && !has_reputation {
            return Ok(Page::new(
                Vec::new(),
                0,
                filter.offset,
                filter.effective_limit(DEFAULT_READER_LIMIT),
            ));
        }
        let include_url_hosts = kind.is_some_and(|kind| {
            kind.eq_ignore_ascii_case("ip") || kind.eq_ignore_ascii_case("domain")
        });

        let mut where_sql = String::from("WHERE 1=1");
        let mut params: Vec<SqlVal> = Vec::new();
        if let Some(nodes) = node_ids.as_deref() {
            push_in_clause(&mut where_sql, &mut params, " AND i.node_id", nodes);
        }
        if let Some(pods) = pod_uids.as_deref() {
            push_in_clause(&mut where_sql, &mut params, " AND i.pod_uid", pods);
        }
        if let Some(pid) = filter.pid {
            where_sql.push_str(" AND i.host_pid = ?");
            params.push(SqlVal::from(pid));
        }
        if let Some(k) = kind {
            if include_url_hosts {
                where_sql.push_str(&format!(
                    " AND (lower(i.indicator_kind) = lower(?) OR
                        CASE WHEN i.indicator_kind = 'url' THEN {LOOKUP_KIND} = lower(?) END)"
                ));
                params.push(SqlVal::from(k.to_owned()));
            } else {
                where_sql.push_str(" AND lower(i.indicator_kind) = lower(?)");
            }
            params.push(SqlVal::from(k.to_string()));
        }
        if let Some(v) = value {
            if let Some(mode) = value_match {
                append_value_match(&mut where_sql, "i.indicator_value", mode);
            } else {
                // The existing filter accepts SQL LIKE wildcard characters.
                where_sql.push_str(" AND lower(i.indicator_value) LIKE '%' || lower(?) || '%'");
            }
            params.push(SqlVal::from(v.to_string()));
        }
        if let Some(scope) = scope {
            where_sql.push_str(
                " AND kkrow_ip_scope(i.indicator_kind, i.indicator_value) = ? COLLATE NOCASE",
            );
            params.push(scope.to_owned().into());
        }
        if with_reputation {
            where_sql.push_str(" AND r.normalized_value IS NOT NULL");
        }
        let matched = format!("{} {where_sql}", indicator_select(has_reputation));
        let group_keys = "indicator_kind, indicator_value";
        let count_from = if with_reputation {
            format!("FROM ({matched})")
        } else {
            format!("FROM indicators AS i {where_sql}")
        };
        let total = if distinct {
            self.count_rows(
                &format!("FROM (SELECT 1 {count_from} GROUP BY {group_keys})"),
                &params,
            )?
        } else {
            self.count_rows(&count_from, &params)?
        };
        let mut sql = if distinct {
            format!("WITH matched AS ({matched}), groups AS (
                SELECT MIN(indicator_id) AS first_id, COUNT(*) AS occurrences,
                    json_group_array(DISTINCT source_table ORDER BY source_table) AS sources,
                    json_group_array(DISTINCT node_id ORDER BY node_id) AS nodes,
                    json_group_array(DISTINCT pod_uid ORDER BY pod_uid) FILTER (WHERE pod_uid IS NOT NULL) AS pods
                FROM matched GROUP BY {group_keys}
            ) SELECT m.*, g.occurrences, g.sources, g.nodes, g.pods
              FROM groups g JOIN matched m ON m.indicator_id = g.first_id")
        } else {
            format!("SELECT * FROM ({matched})")
        };
        sql.push_str(" ORDER BY ");
        if with_reputation {
            sql.push_str(
                "COALESCE(json_extract(last_analysis_stats, '$.malicious'), 0) DESC,
                          COALESCE(json_extract(last_analysis_stats, '$.suspicious'), 0) DESC, ",
            );
        } else {
            sql.push_str("CASE WHEN ip_scope = 'public' THEN 0 ELSE 1 END, ");
        }
        sql.push_str("indicator_kind, indicator_value, indicator_id");
        let (offset, eff_limit) =
            append_limit_offset(&mut sql, &mut params, filter, DEFAULT_READER_LIMIT);
        let mut stmt = self.conn.prepare(&sql)?;
        let items = stmt
            .query_map(params_from_iter(params), |r| {
                let mut item = row_to_indicator_view(r)?;
                if distinct {
                    let strings = |col| -> rusqlite::Result<Vec<String>> {
                        serde_json::from_str(&r.get::<_, String>(col)?).map_err(|e| {
                            rusqlite::Error::FromSqlConversionFailure(col, Type::Text, Box::new(e))
                        })
                    };
                    item.occurrence_count = Some(r.get(17)?);
                    item.source_tables = Some(strings(18)?);
                    item.nodes = Some(strings(19)?);
                    item.pods = Some(strings(20)?);
                }
                Ok(item)
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Page::new(items, total, offset, eff_limit))
    }

    pub(super) fn indicator_by_id(&self, id: i64) -> Result<Option<IndicatorView>> {
        let select = indicator_select(reputation_table_exists(&self.conn)?);
        Ok(self
            .conn
            .query_row(
                &format!("{select} WHERE i.indicator_id = ?1"),
                [id],
                row_to_indicator_view,
            )
            .optional()?)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn activities(
        &self,
        filter: &QueryFilter,
        verb: Option<&str>,
        subject: Option<&str>,
        object: Option<&str>,
        subject_kind: Option<&str>,
        object_kind: Option<&str>,
        temporal_state: Option<&str>,
        certainty: Option<&str>,
        with_data_only: bool,
        include_evidence: bool,
    ) -> Result<Page<ActivityView>> {
        let page = self.ranked_activities(
            filter,
            ActivitySelection {
                verb,
                subject,
                object,
                subject_kind,
                object_kind,
                temporal_state,
                certainty,
                with_data_only,
                include_evidence,
            },
        )?;
        Ok(Page::new(
            page.items
                .into_iter()
                .map(|(_, activity)| activity)
                .collect(),
            page.total,
            page.offset,
            page.limit,
        ))
    }

    fn ranked_activities(
        &self,
        filter: &QueryFilter,
        ActivitySelection {
            verb,
            subject,
            object,
            subject_kind,
            object_kind,
            temporal_state,
            certainty,
            with_data_only,
            include_evidence,
        }: ActivitySelection<'_>,
    ) -> Result<Page<(u8, ActivityView)>> {
        let node_ids = self.scope_nodes(filter)?;
        let pod_uids = self.scope_pods(filter, node_ids.as_deref())?;
        let rank = format!(
            "MIN({}, {})",
            super::pod_scope::priority("src"),
            super::pod_scope::priority("dst")
        );
        let mut where_sql = String::from("FROM activities a
            LEFT JOIN pods src ON src.node_id=a.node_id AND src.pod_uid=a.subject_pod_uid
            LEFT JOIN pods dst ON dst.node_id=COALESCE(a.dst_node_id,a.node_id) AND dst.pod_uid=a.object_pod_uid
            WHERE 1=1");
        let mut params: Vec<SqlVal> = Vec::new();
        if let Some(ref nodes) = node_ids {
            if nodes.is_empty() {
                where_sql.push_str(" AND 1 = 0");
            } else {
                where_sql.push_str(" AND (a.node_id IN (");
                for (i, n) in nodes.iter().enumerate() {
                    if i > 0 {
                        where_sql.push_str(", ");
                    }
                    where_sql.push('?');
                    params.push(SqlVal::from(n.clone()));
                }
                where_sql.push_str(") OR dst_node_id IN (");
                for (i, n) in nodes.iter().enumerate() {
                    if i > 0 {
                        where_sql.push_str(", ");
                    }
                    where_sql.push('?');
                    params.push(SqlVal::from(n.clone()));
                }
                where_sql.push_str("))");
            }
        }
        if let Some(ref pods) = pod_uids {
            if pods.is_empty() {
                where_sql.push_str(" AND 1 = 0");
            } else {
                where_sql.push_str(" AND (subject_pod_uid IN (");
                for (i, p) in pods.iter().enumerate() {
                    if i > 0 {
                        where_sql.push_str(", ");
                    }
                    where_sql.push('?');
                    params.push(SqlVal::from(p.clone()));
                }
                where_sql.push_str(") OR object_pod_uid IN (");
                for (i, p) in pods.iter().enumerate() {
                    if i > 0 {
                        where_sql.push_str(", ");
                    }
                    where_sql.push('?');
                    params.push(SqlVal::from(p.clone()));
                }
                where_sql.push_str("))");
            }
        }
        if let Some(v) = verb {
            where_sql.push_str(" AND lower(verb) = lower(?)");
            params.push(SqlVal::from(v.to_string()));
        }
        if let Some(s) = subject {
            where_sql.push_str(
                " AND (lower(subject_id) LIKE '%' || lower(?) || '%' OR lower(subject_label) LIKE '%' || lower(?) || '%')",
            );
            params.push(SqlVal::from(s.to_string()));
            params.push(SqlVal::from(s.to_string()));
        }
        if let Some(o) = object {
            where_sql.push_str(
                " AND (lower(object_id) LIKE '%' || lower(?) || '%' OR lower(object_label) LIKE '%' || lower(?) || '%')",
            );
            params.push(SqlVal::from(o.to_string()));
            params.push(SqlVal::from(o.to_string()));
        }
        if let Some(sk) = subject_kind {
            where_sql.push_str(" AND lower(subject_kind) = lower(?)");
            params.push(SqlVal::from(sk.to_string()));
        }
        if let Some(ok) = object_kind {
            where_sql.push_str(" AND lower(object_kind) = lower(?)");
            params.push(SqlVal::from(ok.to_string()));
        }
        if let Some(ts) = temporal_state {
            where_sql.push_str(" AND lower(temporal_state) = lower(?)");
            params.push(SqlVal::from(ts.to_string()));
        }
        if let Some(cert) = certainty {
            where_sql.push_str(" AND lower(certainty) = lower(?)");
            params.push(SqlVal::from(cert.to_string()));
        }
        if with_data_only {
            where_sql.push_str(
                " AND (content_sha256 IS NOT NULL OR data_buffer_id IS NOT NULL OR session_id IS NOT NULL OR data_preview IS NOT NULL)",
            );
        }
        super::pod_scope::apply(
            filter,
            &mut where_sql,
            &mut params,
            &rank,
            "src.pod_namespace, dst.pod_namespace",
        );
        let total = self.count_rows(&where_sql, &params)?;
        let mut sql = format!(
            "SELECT activity_id, a.node_id, dst_node_id, subject_kind, subject_id, subject_label,
                    subject_pod_uid, verb, object_kind, object_id, object_label, object_pod_uid,
                    temporal_state, certainty, basis, order_ns, time_basis, data_buffer_id,
                    session_id, content_sha256, data_bytes, data_preview, detail_json, {rank} AS priority
             {where_sql}
             ORDER BY priority,
               CASE temporal_state WHEN 'in_progress' THEN 0 WHEN 'retained' THEN 1 ELSE 2 END,
               COALESCE(order_ns, 0) DESC,
               activity_id"
        );
        let (offset, eff_limit) =
            append_limit_offset(&mut sql, &mut params, filter, DEFAULT_READER_LIMIT);
        let mut stmt = self.conn.prepare(&sql)?;
        let mut items = stmt
            .query_map(params_from_iter(params), |r| {
                Ok((r.get(23)?, row_to_activity_view(r)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;

        if include_evidence {
            for (_, item) in &mut items {
                item.evidence = self.evidence_for_activity(item.activity_id)?;
            }
        }
        Ok(Page::new(items, total, offset, eff_limit))
    }

    pub(crate) fn evidence_for_activity(
        &self,
        activity_id: i64,
    ) -> Result<Vec<ActivityEvidenceView>> {
        let mut stmt = self.conn.prepare(
            "SELECT activity_id, ordinal, source_table, source_key, node_id, input_id,
                    address_be, file_offset, byte_length
             FROM activity_evidence
             WHERE activity_id = ?1
             ORDER BY ordinal",
        )?;
        let rows = stmt
            .query_map(params![activity_id], |r| {
                Ok(ActivityEvidenceView {
                    activity_id: r.get(0)?,
                    ordinal: r.get(1)?,
                    source_table: r.get(2)?,
                    source_key: r.get(3)?,
                    node_id: r.get(4)?,
                    input_id: r.get(5)?,
                    address: opt_addr_hex(r.get(6)?),
                    file_offset: r.get(7)?,
                    byte_length: r.get(8)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn activity_evidence(
        &self,
        filter: &QueryFilter,
        activity_id: Option<i64>,
        source_table: Option<&str>,
    ) -> Result<Page<ActivityEvidenceView>> {
        let node_ids = self.scope_nodes(filter)?;
        let mut where_sql = String::from("FROM activity_evidence WHERE 1=1");
        let mut params: Vec<SqlVal> = Vec::new();
        if let Some(ref nodes) = node_ids {
            push_in_clause(&mut where_sql, &mut params, " AND node_id", nodes);
        }
        if let Some(aid) = activity_id {
            where_sql.push_str(" AND activity_id = ?");
            params.push(SqlVal::from(aid));
        }
        if let Some(st) = source_table {
            where_sql.push_str(" AND lower(source_table) = lower(?)");
            params.push(SqlVal::from(st.to_string()));
        }
        let total = self.count_rows(&where_sql, &params)?;
        let mut sql = format!(
            "SELECT activity_id, ordinal, source_table, source_key, node_id, input_id,
                    address_be, file_offset, byte_length
             {where_sql}
             ORDER BY activity_id, ordinal"
        );
        let (offset, eff_limit) =
            append_limit_offset(&mut sql, &mut params, filter, DEFAULT_READER_LIMIT);
        let mut stmt = self.conn.prepare(&sql)?;
        let items = stmt
            .query_map(params_from_iter(params), |r| {
                Ok(ActivityEvidenceView {
                    activity_id: r.get(0)?,
                    ordinal: r.get(1)?,
                    source_table: r.get(2)?,
                    source_key: r.get(3)?,
                    node_id: r.get(4)?,
                    input_id: r.get(5)?,
                    address: opt_addr_hex(r.get(6)?),
                    file_offset: r.get(7)?,
                    byte_length: r.get(8)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Page::new(items, total, offset, eff_limit))
    }

    /// Chronological timeline over `activities`, `capture_nodes` capture windows, and optionally `kernel_log`.
    pub fn timeline(
        &self,
        filter: &QueryFilter,
        temporal_state: Option<&str>,
        include_log: bool,
    ) -> Result<Page<TimelineEntryView>> {
        let mut entries: Vec<(u8, TimelineEntryView)> = Vec::new();

        // Capture node window markers.
        let pod_nodes = if filter.pod.is_some() {
            let scope = QueryFilter {
                node: filter.node.clone(),
                pod: filter.pod.clone(),
                limit: Some(0),
                ..Default::default()
            };
            Some(
                self.pods(&scope, None, None)?
                    .items
                    .into_iter()
                    .map(|p| p.node_id)
                    .collect::<std::collections::HashSet<_>>(),
            )
        } else {
            None
        };
        let nodes = self
            .nodes(&QueryFilter {
                node: filter.node.clone(),
                limit: Some(0),
                ..Default::default()
            })?
            .items;
        for n in nodes {
            if pod_nodes
                .as_ref()
                .is_some_and(|ids| !ids.contains(&n.node_id))
            {
                continue;
            }
            if !filter.target_only
                && temporal_state.is_none_or(|state| state.eq_ignore_ascii_case("in_progress"))
            {
                entries.push((
                    2,
                    TimelineEntryView {
                        entry_kind: "capture_window".to_string(),
                        node_id: n.node_id.clone(),
                        temporal_state: "in_progress".to_string(),
                        order_ns: n.capture_started_ns,
                        time_basis: Some("capture_started_ns".to_string()),
                        timestamp_utc: n.capture_started_at.clone(),
                        summary: format!(
                            "Capture node {} ({}) window: {} .. {}",
                            n.node_name,
                            n.kernel_release,
                            n.capture_started_at.as_deref().unwrap_or("?"),
                            n.capture_ended_at.as_deref().unwrap_or("?")
                        ),
                        entity_kind: "node".to_string(),
                        entity_id: n.node_id,
                        verb: None,
                        subject_label: None,
                        object_label: None,
                        content_sha256: None,
                        data_preview: None,
                    },
                ));
            }
        }

        // Activities.
        let acts = self
            .ranked_activities(
                &QueryFilter {
                    limit: Some(0),
                    offset: 0,
                    ..filter.clone()
                },
                ActivitySelection {
                    temporal_state,
                    ..Default::default()
                },
            )?
            .items;
        for (priority, a) in acts {
            let summary = format!("{} --[{}]--> {}", a.subject_label, a.verb, a.object_label);
            entries.push((
                priority,
                TimelineEntryView {
                    entry_kind: "activity".to_string(),
                    node_id: a.node_id,
                    temporal_state: a.temporal_state,
                    order_ns: a.order_ns,
                    time_basis: a.time_basis,
                    timestamp_utc: None,
                    summary,
                    entity_kind: "activity".to_string(),
                    entity_id: a.activity_id.to_string(),
                    verb: Some(a.verb),
                    subject_label: Some(a.subject_label),
                    object_label: Some(a.object_label),
                    content_sha256: a.content_sha256,
                    data_preview: a.data_preview,
                },
            ));
        }

        if include_log
            && filter.pod.is_none()
            && !filter.target_only
            && temporal_state.is_none_or(|state| state.eq_ignore_ascii_case("retained"))
        {
            let logs = self
                .kernel_log(
                    &QueryFilter {
                        node: filter.node.clone(),
                        limit: Some(200),
                        ..Default::default()
                    },
                    None,
                    None,
                    None,
                )?
                .items;
            for l in logs {
                entries.push((
                    2,
                    TimelineEntryView {
                        entry_kind: "kernel_log".to_string(),
                        node_id: l.node_id,
                        temporal_state: "retained".to_string(),
                        order_ns: l.timestamp_ns,
                        time_basis: Some("printk_ns".to_string()),
                        timestamp_utc: None,
                        summary: l.message,
                        entity_kind: "kernel_log".to_string(),
                        entity_id: l.seq.to_string(),
                        verb: None,
                        subject_label: None,
                        object_label: None,
                        content_sha256: None,
                        data_preview: None,
                    },
                ));
            }
        }

        // Chronological ordering: Residual -> Retained -> In progress, then ascending order_ns.
        let lane_rank = |s: &str| match s {
            "residual" => 0,
            "retained" => 1,
            "in_progress" => 2,
            _ => 3,
        };
        entries.sort_by(|(ar, a), (br, b)| {
            ar.cmp(br)
                .then_with(|| lane_rank(&a.temporal_state).cmp(&lane_rank(&b.temporal_state)))
                .then_with(|| {
                    a.order_ns
                        .unwrap_or(i64::MAX)
                        .cmp(&b.order_ns.unwrap_or(i64::MAX))
                })
                .then_with(|| a.entity_id.cmp(&b.entity_id))
        });

        let total = entries.len() as i64;
        let eff_limit = filter.effective_limit(DEFAULT_READER_LIMIT);
        let offset = filter.offset;
        let entries = entries.into_iter().skip(offset).map(|(_, entry)| entry);
        let page_items = if eff_limit == 0 {
            entries.collect()
        } else {
            entries.take(eff_limit).collect()
        };
        Ok(Page::new(page_items, total, offset, eff_limit))
    }
}

#[derive(Default)]
struct ActivitySelection<'a> {
    verb: Option<&'a str>,
    subject: Option<&'a str>,
    object: Option<&'a str>,
    subject_kind: Option<&'a str>,
    object_kind: Option<&'a str>,
    temporal_state: Option<&'a str>,
    certainty: Option<&'a str>,
    with_data_only: bool,
    include_evidence: bool,
}

const LOOKUP_KIND: &str = "kkrow_ioc_part(i.indicator_kind, i.indicator_value, 0)";

fn indicator_select(has_reputation: bool) -> String {
    let (columns, join) = if has_reputation {
        (
            "r.last_analysis_stats, r.last_analysis_date, r.fetched_at",
            format!(
                "LEFT JOIN main.ioc_reputation AS r ON r.indicator_kind = {LOOKUP_KIND}
                  AND r.normalized_value = kkrow_ioc_part(i.indicator_kind, i.indicator_value, 1)"
            ),
        )
    } else {
        ("NULL, NULL, NULL", String::new())
    };
    format!(
        "SELECT i.indicator_id, i.indicator_kind, i.indicator_value, i.node_id, i.pod_uid,
                    i.process_key, i.host_pid, i.source_table, i.source_key, i.file_path,
                    i.recovered_bytes, i.size_bytes, i.hash_coverage, {columns},
                    kkrow_ip_scope(i.indicator_kind, i.indicator_value) AS ip_scope
             FROM indicators AS i {join}"
    )
}

fn row_to_indicator_view(r: &rusqlite::Row<'_>) -> rusqlite::Result<IndicatorView> {
    let indicator_kind: String = r.get(1)?;
    let indicator_value: String = r.get(2)?;
    let lookup_target = normalize_candidate(&indicator_kind, &indicator_value).map(|key| {
        let (kind, value) = key.parts();
        IndicatorLookupTarget {
            kind: kind.to_owned(),
            value: value.into_owned(),
        }
    });
    let reputation = if let Some(stats) = r.get::<_, Option<String>>(13)? {
        let last_analysis_stats = serde_json::from_str(&stats).map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(13, Type::Text, Box::new(error))
        })?;
        Some(IocReputation {
            last_analysis_stats,
            last_analysis_date: r.get(14)?,
            fetched_at: r.get(15)?,
        })
    } else {
        None
    };
    Ok(IndicatorView {
        indicator_id: r.get(0)?,
        indicator_kind,
        indicator_value,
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
        ip_scope: r.get(16)?,
        occurrence_count: None,
        source_tables: None,
        nodes: None,
        pods: None,
        lookup_target,
        reputation,
    })
}

pub(crate) fn row_to_pod_view(r: &rusqlite::Row<'_>) -> rusqlite::Result<PodView> {
    let c_raw: String = r.get(17)?;
    let s_raw: String = r.get(18)?;
    let b_raw: String = r.get(19)?;
    Ok(PodView {
        node_id: r.get(0)?,
        pod_uid: r.get(1)?,
        pod_name: r.get(2)?,
        pod_namespace: r.get(3)?,
        pod_ip: r.get(4)?,
        state: r.get(5)?,
        netns_inum: r.get(6)?,
        mntns_inum: r.get(7)?,
        pause_pid: r.get(8)?,
        confidence: r.get(9)?,
        live_proc_count: r.get(10)?,
        dead_proc_count: r.get(11)?,
        target_count: r.get(12)?,
        open_socket_count: r.get(13)?,
        secret_count: r.get(14)?,
        drift_count: r.get(15)?,
        activity_count: r.get(16)?,
        containers: parse_json_or_empty_arr(&c_raw),
        sources: parse_json_or_empty_arr(&s_raw),
        basis: parse_json_or_empty_obj(&b_raw),
    })
}

pub(crate) fn row_to_secret_view(r: &rusqlite::Row<'_>) -> rusqlite::Result<SecretView> {
    let f_raw: String = r.get(19)?;
    let b_raw: String = r.get(20)?;
    Ok(SecretView {
        secret_id: r.get(0)?,
        secret_kind: r.get(1)?,
        key_or_label: r.get(2)?,
        sha256_prefix: r.get(3)?,
        raw_value: r.get(4)?,
        jwt_namespace: r.get(5)?,
        jwt_service_account: r.get(6)?,
        jwt_pod_name: r.get(7)?,
        jwt_pod_uid: r.get(8)?,
        jwt_issuer: r.get(9)?,
        jwt_exp: r.get(10)?,
        jwt_nbf: r.get(11)?,
        origin_node_id: r.get(12)?,
        origin_pod_uid: r.get(13)?,
        origin_pod_name: r.get(14)?,
        sighting_count: r.get(15)?,
        cross_pod_spread: r.get::<_, i64>(16)? != 0,
        cross_node_spread: r.get::<_, i64>(17)? != 0,
        holder_mismatch: r.get::<_, i64>(18)? != 0,
        findings: parse_json_or_empty_arr(&f_raw),
        basis: parse_json_or_empty_obj(&b_raw),
        sightings: Vec::new(),
    })
}

pub(crate) fn row_to_sighting_view(r: &rusqlite::Row<'_>) -> rusqlite::Result<SecretSightingView> {
    let f_raw: String = r.get(16)?;
    Ok(SecretSightingView {
        sighting_id: r.get(0)?,
        secret_id: r.get(1)?,
        secret_kind: r.get(2)?,
        key_or_label: r.get(3)?,
        node_id: r.get(4)?,
        pod_uid: r.get(5)?,
        pod_name: r.get(6)?,
        pod_namespace: r.get(7)?,
        process_key: r.get(8)?,
        host_pid: r.get(9)?,
        comm: r.get(10)?,
        location_kind: r.get(11)?,
        address_or_path: r.get(12)?,
        is_origin_pod: r.get::<_, i64>(13)? != 0,
        claim_time_state: r.get(14)?,
        context_preview: r.get(15)?,
        findings: parse_json_or_empty_arr(&f_raw),
    })
}

pub(crate) fn row_to_session_view(r: &rusqlite::Row<'_>) -> rusqlite::Result<SessionView> {
    Ok(SessionView {
        session_id: r.get(0)?,
        node_id: r.get(1)?,
        process_key: r.get(2)?,
        target_id: r.get(3)?,
        pod_uid: r.get(4)?,
        pod_name: r.get(5)?,
        pod_namespace: r.get(6)?,
        host_pid: r.get(7)?,
        comm: r.get(8)?,
        source_kind: r.get(9)?,
        protocol: r.get(10)?,
        direction: r.get(11)?,
        temporal_state: r.get(12)?,
        fd: r.get(13)?,
        sock_addr: opt_addr_hex(r.get(14)?),
        local_endpoint: r.get(15)?,
        remote_endpoint: r.get(16)?,
        method: r.get(17)?,
        host_header: r.get(18)?,
        path_or_uri: r.get(19)?,
        status_code: r.get(20)?,
        tls_sni: r.get(21)?,
        tls_cipher: r.get(22)?,
        decrypted: r.get::<_, i64>(23)? != 0,
        byte_length: r.get(24)?,
        content_sha256: opt_sha_hex(r.get(25)?),
        preview_text: r.get(26)?,
        detail_json: parse_opt_json(r.get(27)?),
    })
}

pub(crate) fn row_to_peer_relation_view(
    r: &rusqlite::Row<'_>,
) -> rusqlite::Result<PeerRelationView> {
    let b_raw: String = r.get(22)?;
    Ok(PeerRelationView {
        relation_id: r.get(0)?,
        relation_kind: r.get(1)?,
        tier: r.get(2)?,
        flow_category: r.get(3)?,
        src_node_id: r.get(4)?,
        src_pod_uid: r.get(5)?,
        src_pod_name: r.get(6)?,
        src_process_key: r.get(7)?,
        src_pid: r.get(8)?,
        src_endpoint: r.get(9)?,
        dst_node_id: r.get(10)?,
        dst_pod_uid: r.get(11)?,
        dst_pod_name: r.get(12)?,
        dst_process_key: r.get(13)?,
        dst_pid: r.get(14)?,
        dst_endpoint: r.get(15)?,
        service_vip: r.get(16)?,
        protocol: r.get(17)?,
        state: r.get(18)?,
        observed_at: r.get(19)?,
        observed_clock_domain: r.get(20)?,
        confidence: r.get(21)?,
        basis: parse_json_or_empty_obj(&b_raw),
    })
}

pub(crate) fn row_to_drift_view(r: &rusqlite::Row<'_>) -> rusqlite::Result<DriftFileView> {
    let b_raw: String = r.get(20)?;
    Ok(DriftFileView {
        drift_id: r.get(0)?,
        node_id: r.get(1)?,
        pod_uid: r.get(2)?,
        pod_name: r.get(3)?,
        pod_namespace: r.get(4)?,
        process_key: r.get(5)?,
        host_pid: r.get(6)?,
        drift_kind: r.get(7)?,
        backing_source: r.get(8)?,
        file_id: r.get(9)?,
        path: r.get(10)?,
        fs_type: r.get(11)?,
        size_bytes: r.get(12)?,
        recovered_bytes: r.get(13)?,
        unlinked: r.get::<_, i64>(14)? != 0,
        sha256: r.get(15)?,
        content_sha256: opt_sha_hex(r.get(16)?),
        decrypted_sha256: opt_sha_hex(r.get(17)?),
        decrypt_basis: r.get(18)?,
        preview_text: r.get(19)?,
        basis: parse_json_or_empty_obj(&b_raw),
    })
}

pub(crate) fn row_to_activity_view(r: &rusqlite::Row<'_>) -> rusqlite::Result<ActivityView> {
    let d_raw: String = r.get(22)?;
    Ok(ActivityView {
        activity_id: r.get(0)?,
        node_id: r.get(1)?,
        dst_node_id: r.get(2)?,
        subject_kind: r.get(3)?,
        subject_id: r.get(4)?,
        subject_label: r.get(5)?,
        subject_pod_uid: r.get(6)?,
        verb: r.get(7)?,
        object_kind: r.get(8)?,
        object_id: r.get(9)?,
        object_label: r.get(10)?,
        object_pod_uid: r.get(11)?,
        temporal_state: r.get(12)?,
        certainty: r.get(13)?,
        basis: r.get(14)?,
        order_ns: r.get(15)?,
        time_basis: r.get(16)?,
        data_buffer_id: r.get(17)?,
        session_id: r.get(18)?,
        content_sha256: opt_sha_hex(r.get(19)?),
        data_bytes: r.get(20)?,
        data_preview: r.get(21)?,
        detail_json: parse_json_or_empty_obj(&d_raw),
        evidence: Vec::new(),
    })
}
