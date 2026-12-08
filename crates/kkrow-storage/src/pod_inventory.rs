//! Direct Schema v13 Pod reconstruction (`pods`), process backfill, intra-node `peer_relations`,
//! and precomputed per-Pod summary counts.

use anyhow::Result;
use kkrow_core::elf_core::{extract_pod_uid_from_cgroup, PodManifestLoaded};
use kkrow_kernel::network::SocketQueuePayloadRecord;
use kkrow_kernel::slab::{PodPathHint, SlabNamespaceRecord};
use rusqlite::{params, Connection};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;

use crate::net::{
    format_capture_timestamp, is_loopback_or_unspecified, normalize_container_id, normalize_ip,
    normalize_pod_uid, parse_pod_path,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blob_store::SCHEMA_V13;

    fn inventory_db() -> Connection {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(SCHEMA_V13).unwrap();
        db.execute_batch(
            "INSERT INTO analysis_runs(run_id, schema_version, tool_version, mode, started_at, finished_at, overall_status, view_state)
             VALUES ('run', 13, '1.0', 'single', 't0', 't1', 'complete', 'building');
             INSERT INTO capture_nodes(node_id, run_id, node_name, boot_id, capture_id, kernel_release, capture_policy, policy_status, overall_status, isf_path)
             VALUES ('node', 'run', 'node', 'boot', 'capture', '6.8', 'full', 'ok', 'complete', 'k.isf');",
        )
        .unwrap();
        db
    }

    #[test]
    fn shared_pod_name_and_reused_pid_leave_the_old_namespaces_unset() {
        let db = inventory_db();
        db.execute_batch(
            "INSERT INTO processes(node_id, process_key, lifecycle, host_pid, comm, pod_uid, pod_name, pod_namespace, netns_inum, mntns_inum)
             VALUES ('node', 'p-old', 'core_only', 70, 'server', 'uid-old', 'replace-probe', 'lab', NULL, NULL),
                    ('node', 'p-new', 'live', 70, 'server', 'uid-new', 'replace-probe', 'lab', 20, 30);",
        )
        .unwrap();
        let slab = SlabNamespaceRecord {
            nsproxy_address: "0xffff800000000010".into(),
            nodename: Some("replace-probe".into()),
            netns_inum: Some(21),
            mntns_inum: Some(31),
            status: "ORPHAN_NETNS".into(),
        };
        populate_pods_and_backfill_v13(&db, "node", "node", &[], &[], &[slab], &[]).unwrap();
        let mut stmt = db
            .prepare("SELECT pod_uid, netns_inum, mntns_inum FROM pods ORDER BY pod_uid")
            .unwrap();
        let rows: Vec<(String, Option<i64>, Option<i64>)> = stmt
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(
            rows,
            [
                ("orphan-netns-21".into(), Some(21), Some(31)),
                ("uid-new".into(), Some(20), Some(30)),
                ("uid-old".into(), None, None)
            ]
        );
    }

    #[test]
    fn matching_a_network_namespace_does_not_identify_a_mount_namespace() {
        let db = inventory_db();
        db.execute_batch(
            "INSERT INTO processes(node_id, process_key, lifecycle, host_pid, comm, pod_uid, pod_name, pod_namespace, netns_inum)
             VALUES ('node', 'p-live', 'live', 70, 'server', 'uid-live', 'worker', 'lab', 20);",
        )
        .unwrap();
        let slab = SlabNamespaceRecord {
            nsproxy_address: "0xffff800000000018".into(),
            nodename: Some("worker".into()),
            netns_inum: Some(20),
            mntns_inum: Some(33),
            status: "live".into(),
        };
        populate_pods_and_backfill_v13(&db, "node", "node", &[], &[], &[slab], &[]).unwrap();
        let ns: (Option<i64>, Option<i64>) = db
            .query_row(
                "SELECT netns_inum, mntns_inum FROM pods WHERE pod_uid='uid-live'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(ns, (Some(20), None));
    }

    #[test]
    fn host_and_shared_namespaces_do_not_provide_pod_ips_or_timewait_owners() {
        let db = inventory_db();
        db.execute_batch(
            "INSERT INTO namespaces(node_id, ns_kind, ns_inum, is_host_init)
             VALUES ('node', 'net', 10, 1);
             INSERT INTO processes(node_id, process_key, lifecycle, host_pid, comm, pod_uid, pod_name, netns_inum)
             VALUES ('node', 'host-pod', 'live', 2, 'host-pod', 'uid-host', 'host-pod', 10),
                    ('node', 'shared-a', 'live', 3, 'shared-a', 'uid-a', 'shared-a', 20),
                    ('node', 'shared-b', 'live', 4, 'shared-b', 'uid-b', 'shared-b', 20),
                    ('node', 'normal', 'live', 5, 'normal', 'uid-normal', 'normal', 30);
             INSERT INTO sockets(node_id, sock_addr_be, netns_inum, src_ip, family, protocol, state, is_timewait)
             VALUES ('node', X'0000000000000001', 10, '10.0.1.10', 'AF_INET', 'TCP', 'ESTABLISHED', 0),
                    ('node', X'0000000000000002', 20, '10.0.2.20', 'AF_INET', 'TCP', 'ESTABLISHED', 0),
                    ('node', X'0000000000000003', 30, '10.0.3.30', 'AF_INET', 'TCP', 'TIME_WAIT', 1),
                    ('node', X'0000000000000004', 10, '10.0.1.10', 'AF_INET', 'TCP', 'TIME_WAIT', 1),
                    ('node', X'0000000000000005', 20, '10.0.2.20', 'AF_INET', 'TCP', 'TIME_WAIT', 1),
                    ('node', X'0000000000000006', 40, '10.0.4.40', 'AF_INET', 'TCP', 'TIME_WAIT', 1);
             INSERT INTO socket_owners(node_id, sock_addr_be, process_key, fd, host_pid, pod_uid)
             VALUES ('node', X'0000000000000001', 'host-pod', 10, 2, 'uid-host'),
                    ('node', X'0000000000000002', 'shared-a', 10, 3, 'uid-a');",
        )
        .unwrap();
        let slab = SlabNamespaceRecord {
            nsproxy_address: "0xffff800000000020".into(),
            nodename: Some("residual".into()),
            netns_inum: Some(40),
            mntns_inum: None,
            status: "ORPHAN_NETNS".into(),
        };
        populate_pods_and_backfill_v13(&db, "node", "node", &[], &[], &[slab], &[]).unwrap();

        crate::timewait::register_pod_ip(&db).unwrap();
        let mut attributed = db.prepare(crate::timewait::ATTRIBUTED_SOCKETS).unwrap();
        let owners: Vec<(String, String)> = attributed
            .query_map([], |row| Ok((row.get(2)?, row.get(3)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(owners, [("uid-normal".into(), "timewait_netns".into())]);
        let mut rows = db.prepare("SELECT pod_uid, netns_inum, pod_ip FROM pods WHERE pod_uid NOT LIKE 'orphan-%' ORDER BY pod_uid").unwrap();
        let ips: Vec<(String, i64, Option<String>)> = rows
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(
            ips,
            [
                ("uid-a".into(), 20, None),
                ("uid-b".into(), 20, None),
                ("uid-host".into(), 10, None),
                ("uid-normal".into(), 30, Some("10.0.3.30".into()))
            ]
        );
    }

    #[test]
    fn socket_fd_does_not_fill_in_an_unobserved_namespace() {
        let db = inventory_db();
        db.execute_batch(
            "INSERT INTO processes(node_id, process_key, lifecycle, host_pid, comm, pod_uid, pod_name, netns_inum)
             VALUES ('node', 'unknown-socket-ns', 'live', 30, 'server', 'uid-a', 'worker-a', 30),
                    ('node', 'unknown-task-ns', 'live', 40, 'server', 'uid-b', 'worker-b', NULL);
             INSERT INTO sockets(node_id, sock_addr_be, netns_inum, src_ip, family, protocol, state, is_timewait)
             VALUES ('node', X'0000000000000001', NULL, '10.0.4.20', 'AF_INET', 'TCP', 'ESTABLISHED', 0),
                    ('node', X'0000000000000002', 40, '10.0.4.40', 'AF_INET', 'TCP', 'ESTABLISHED', 0),
                    ('node', X'0000000000000003', NULL, '10.0.4.20', 'AF_INET', 'TCP', 'TIME_WAIT', 1);
             INSERT INTO socket_owners(node_id, sock_addr_be, process_key, fd, host_pid, pod_uid)
             VALUES ('node', X'0000000000000001', 'unknown-socket-ns', 10, 30, 'uid-a'),
                    ('node', X'0000000000000002', 'unknown-task-ns', 10, 40, 'uid-b');",
        )
        .unwrap();
        populate_pods_and_backfill_v13(&db, "node", "node", &[], &[], &[], &[]).unwrap();

        let mut rows = db
            .prepare("SELECT netns_inum, pod_ip FROM pods ORDER BY pod_uid")
            .unwrap();
        let ips: Vec<(Option<i64>, Option<String>)> = rows
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(ips, [(Some(30), None), (None, None)]);
        let fd_count: i64 = db
            .query_row("SELECT count(*) FROM socket_owners", [], |row| row.get(0))
            .unwrap();
        assert_eq!(fd_count, 2);
        crate::timewait::register_pod_ip(&db).unwrap();
        let mut attributed = db.prepare(crate::timewait::ATTRIBUTED_SOCKETS).unwrap();
        assert!(attributed.query([]).unwrap().next().unwrap().is_none());
    }

    #[test]
    fn timewait_local_ip_fallback_requires_compatible_namespaces() {
        let db = inventory_db();
        db.execute_batch(
            "INSERT INTO pods(node_id, pod_uid, pod_name, netns_inum, pod_ip, state, confidence)
             VALUES ('node', 'uid-a', 'worker-a', 30, '10.1.2.3', 'active', 'HIGH');
             INSERT INTO sockets(node_id, sock_addr_be, netns_inum, src_ip, family, protocol, state, is_timewait)
             VALUES ('node', X'0000000000000001', 90, '10.1.2.3', 'AF_INET', 'TCP', 'TIME_WAIT', 1),
                    ('node', X'0000000000000002', NULL, '10.1.2.3', 'AF_INET', 'TCP', 'TIME_WAIT', 1),
                    ('node', X'0000000000000003', 30, '10.1.2.3', 'AF_INET', 'TCP', 'TIME_WAIT', 1);",
        )
        .unwrap();
        crate::timewait::register_pod_ip(&db).unwrap();
        let sql = format!(
            "SELECT hex(sock_addr_be), basis FROM ({}) ORDER BY sock_addr_be",
            crate::timewait::ATTRIBUTED_SOCKETS
        );
        let mut attributed = db.prepare(&sql).unwrap();
        let evidence: Vec<(String, String)> = attributed
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(
            evidence,
            [
                ("0000000000000002".into(), "timewait_local_ip".into()),
                ("0000000000000003".into(), "timewait_netns".into())
            ]
        );
    }
}

/// Number of node observations and number of distinct Pod identities in this case.
pub(crate) fn pod_counts(conn: &Connection) -> Result<(i64, i64)> {
    Ok(conn.query_row(
        "SELECT (SELECT COUNT(*) FROM pods), COUNT(*) FROM (
             SELECT pod_uid FROM pods WHERE trim(pod_uid) <> ''
             UNION SELECT pod_uid FROM processes WHERE trim(pod_uid) <> ''
         )",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?)
}

#[derive(Default, Clone)]
struct PodAccum {
    pod_uid: String,
    pod_name: Option<String>,
    pod_namespace: Option<String>,
    has_target: bool,
    has_live: bool,
    has_dead: bool,
    pause_pid: Option<i64>,
    netns_inum: Option<i64>,
    mntns_inum: Option<i64>,
    pod_ip: Option<String>,
    live_proc_count: i64,
    non_pause_live_count: i64,
    dead_proc_count: i64,
    target_count: i64,
    containers: HashSet<String>,
    oom_killed: bool,
    dead_signals: Vec<i64>,
    dead_exit_statuses: Vec<i64>,
    has_residual_artifact: bool,
    sources: HashSet<String>,
}

fn fill_opt(dst: &mut Option<String>, cand: Option<String>) {
    if dst.is_none() {
        if let Some(c) = cand {
            let trimmed = c.trim();
            if !trimmed.is_empty() && trimmed != "-" {
                *dst = Some(trimmed.to_string());
            }
        }
    }
}

fn get_or_init_pod<'a>(
    pods: &'a mut HashMap<String, PodAccum>,
    uid_raw: &str,
) -> Option<(String, &'a mut PodAccum)> {
    let uid = normalize_pod_uid(Some(uid_raw))?;
    let entry = pods.entry(uid.clone()).or_insert_with(|| PodAccum {
        pod_uid: uid.clone(),
        ..Default::default()
    });
    Some((uid, entry))
}

fn scan_pod_path(pods: &mut HashMap<String, PodAccum>, path_str: &str, src: &str, mark_live: bool) {
    if let Some(parsed) = parse_pod_path(path_str) {
        if let Some(uid_raw) = parsed.pod_uid {
            if let Some((_, entry)) = get_or_init_pod(pods, &uid_raw) {
                fill_opt(&mut entry.pod_namespace, parsed.pod_namespace);
                fill_opt(&mut entry.pod_name, parsed.pod_name);
                if let Some(c) = parsed.container_name {
                    entry.containers.insert(c);
                }
                entry.sources.insert(src.to_string());
                if mark_live {
                    entry.has_live = true;
                }
            }
        }
    }
}

fn note_netns_owner(owners: &mut HashMap<i64, Option<String>>, netns: i64, uid: &str) {
    owners
        .entry(netns)
        .and_modify(|owner| {
            if owner.as_deref() != Some(uid) {
                *owner = None;
            }
        })
        .or_insert_with(|| Some(uid.to_string()));
}

/// Reconstruct `pods` for a single `node_id` from v13 `processes`, manifests, slab hints/namespaces,
/// CRI socket payloads, `open_files`, `files`, `sockets`, `kernel_log`, and `carved_artifacts`,
/// then backfill missing `pod_name`/`pod_namespace` onto `processes`.
pub(crate) fn populate_pods_and_backfill_v13(
    db: &Connection,
    node_id: &str,
    node_name: &str,
    manifests: &[PodManifestLoaded],
    slab_hints: &[PodPathHint],
    slab_namespaces: &[SlabNamespaceRecord],
    socket_payloads: &[SocketQueuePayloadRecord],
) -> Result<()> {
    let mut pods: HashMap<String, PodAccum> = HashMap::new();
    let mut cid_to_uid: HashMap<String, String> = HashMap::new();
    let mut netns_to_uid: HashMap<i64, Option<String>> = HashMap::new();
    let mut pid_to_uid: HashMap<i64, String> = HashMap::new();
    let mut target_ids_seen: HashSet<String> = HashSet::new();

    {
        let mut stmt = db.prepare(
            "SELECT ns_inum FROM namespaces WHERE node_id = ?1 AND ns_kind = 'net' AND is_host_init = 1
             UNION SELECT netns_inum FROM processes
             WHERE node_id = ?1 AND host_pid = 1 AND lifecycle = 'live' AND netns_inum IS NOT NULL",
        )?;
        let mut rows = stmt.query([node_id])?;
        while let Some(row) = rows.next()? {
            netns_to_uid.insert(row.get(0)?, None);
        }
    }

    // 1. All unified `processes` rows for this node (live, exited_slab, core_only, census_only).
    struct ProcRow {
        lifecycle: String,
        host_pid: i64,
        target_id: Option<String>,
        pod_uid: Option<String>,
        pod_name: Option<String>,
        pod_namespace: Option<String>,
        container_id: Option<String>,
        cgroup_path: Option<String>,
        comm: String,
        exe_path: Option<String>,
        netns_inum: Option<i64>,
        mntns_inum: Option<i64>,
        term_signal: Option<i64>,
        exit_status: Option<i64>,
    }
    let proc_rows: Vec<ProcRow> = {
        let mut stmt = db.prepare(
            "SELECT lifecycle, host_pid, target_id, pod_uid, pod_name, pod_namespace,
                    container_id, cgroup_path, comm, exe_path, netns_inum, mntns_inum,
                    term_signal, exit_status
             FROM processes WHERE node_id = ?1",
        )?;
        let rows = stmt
            .query_map([node_id], |r| {
                Ok(ProcRow {
                    lifecycle: r.get(0)?,
                    host_pid: r.get(1)?,
                    target_id: r.get(2)?,
                    pod_uid: r.get(3)?,
                    pod_name: r.get(4)?,
                    pod_namespace: r.get(5)?,
                    container_id: r.get(6)?,
                    cgroup_path: r.get(7)?,
                    comm: r.get(8)?,
                    exe_path: r.get(9)?,
                    netns_inum: r.get(10)?,
                    mntns_inum: r.get(11)?,
                    term_signal: r.get(12)?,
                    exit_status: r.get(13)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        rows
    };

    for pr in &proc_rows {
        let cid_norm = normalize_container_id(pr.container_id.as_deref());
        let uid_opt = pr
            .pod_uid
            .as_deref()
            .and_then(|u| normalize_pod_uid(Some(u)))
            .or_else(|| {
                pr.cgroup_path
                    .as_deref()
                    .and_then(extract_pod_uid_from_cgroup)
            })
            .or_else(|| cid_norm.as_deref().and_then(|c| cid_to_uid.get(c).cloned()));
        let Some(uid_raw) = uid_opt else {
            continue;
        };
        let Some((uid, entry)) = get_or_init_pod(&mut pods, &uid_raw) else {
            continue;
        };
        fill_opt(&mut entry.pod_name, pr.pod_name.clone());
        fill_opt(&mut entry.pod_namespace, pr.pod_namespace.clone());
        if let Some(tid) = &pr.target_id {
            entry.has_target = true;
            entry.sources.insert("poddump".into());
            if target_ids_seen.insert(tid.clone()) {
                entry.target_count += 1;
            }
        }
        pid_to_uid.entry(pr.host_pid).or_insert_with(|| uid.clone());
        let is_pause = pr.comm == "pause"
            || pr
                .exe_path
                .as_deref()
                .is_some_and(|p| p == "/pause" || p.ends_with("/pause"));
        match pr.lifecycle.as_str() {
            "live" => {
                entry.has_live = true;
                entry.live_proc_count += 1;
                if let Some(netns) = pr.netns_inum.filter(|&netns| netns > 0) {
                    entry.netns_inum.get_or_insert(netns);
                    note_netns_owner(&mut netns_to_uid, netns, &uid);
                }
                if let Some(mntns) = pr.mntns_inum.filter(|&mntns| mntns > 0) {
                    entry.mntns_inum.get_or_insert(mntns);
                }
                if !is_pause {
                    entry.non_pause_live_count += 1;
                }
                if is_pause && entry.pause_pid.is_none() {
                    entry.pause_pid = Some(pr.host_pid);
                }
                entry.sources.insert("kernel_task".into());
            }
            "exited_slab" | "census_only" => {
                entry.has_dead = true;
                entry.dead_proc_count += 1;
                if let Some(sig) = pr.term_signal.filter(|&s| s > 0) {
                    if !entry.dead_signals.contains(&sig) {
                        entry.dead_signals.push(sig);
                    }
                }
                if let Some(es) = pr.exit_status {
                    if !entry.dead_exit_statuses.contains(&es) {
                        entry.dead_exit_statuses.push(es);
                    }
                }
                entry.sources.insert(
                    if pr.lifecycle == "exited_slab" {
                        "slab_dead_task"
                    } else {
                        "poddump_census"
                    }
                    .into(),
                );
            }
            _ => {}
        }
        if let Some(c) = cid_norm {
            cid_to_uid.entry(c.clone()).or_insert_with(|| uid.clone());
            entry.containers.insert(c);
        }
    }

    // 2. PodDump manifests
    for m in manifests {
        if let Some(uid_raw) = m.pod_uid.as_deref() {
            if let Some((_, entry)) = get_or_init_pod(&mut pods, uid_raw) {
                fill_opt(&mut entry.pod_name, m.pod_name.clone());
                fill_opt(&mut entry.pod_namespace, m.pod_namespace.clone());
                entry.has_target = true;
                entry.sources.insert("poddump_manifest".into());
            }
        }
    }

    // 3. Slab path hints & CRI socket payload hints
    for h in slab_hints {
        scan_pod_path(&mut pods, &h.path, "slab_path_hint", false);
        if !h.pod_uid.is_empty() {
            if let Some((_, entry)) = get_or_init_pod(&mut pods, &h.pod_uid) {
                fill_opt(&mut entry.pod_namespace, h.pod_namespace.clone());
                fill_opt(&mut entry.pod_name, h.pod_name.clone());
                entry.sources.insert("slab_pod_hint".into());
            }
        }
    }
    for sp in socket_payloads {
        if let Some(uid_raw) = sp.cri_pod_uid.as_deref() {
            if let Some((uid, entry)) = get_or_init_pod(&mut pods, uid_raw) {
                fill_opt(&mut entry.pod_name, sp.cri_pod_name.clone());
                fill_opt(&mut entry.pod_namespace, sp.cri_pod_namespace.clone());
                if let Some(cid) = normalize_container_id(sp.cri_container_id.as_deref()) {
                    cid_to_uid.entry(cid.clone()).or_insert_with(|| uid);
                    entry.containers.insert(cid);
                }
                entry.sources.insert("cri_socket_payload".into());
            }
        }
    }

    // 4. Open files & dcache files containing `/pods/` or `kubepods`
    {
        let mut stmt =
            db.prepare("SELECT path FROM open_files WHERE node_id = ?1 AND path LIKE '%/pods/%'")?;
        let mut rows = stmt.query([node_id])?;
        while let Some(r) = rows.next()? {
            let p: String = r.get(0)?;
            scan_pod_path(&mut pods, &p, "open_fd_path", true);
        }
    }
    {
        let mut stmt = db.prepare(
            "SELECT path FROM files WHERE node_id = ?1 AND (path LIKE '%/pods/%' OR path LIKE '%kubepods%')",
        )?;
        let mut rows = stmt.query([node_id])?;
        while let Some(r) = rows.next()? {
            let p: String = r.get(0)?;
            scan_pod_path(&mut pods, &p, "dcache_path", false);
        }
    }

    // 5. Prefer live owned socket addresses inside the independently verified Pod netns.
    {
        let mut stmt = db.prepare(
            "SELECT DISTINCT s.netns_inum, s.src_ip, COALESCE(p.pod_uid, so.pod_uid)
             FROM sockets s
             JOIN socket_owners so ON so.node_id = s.node_id AND so.sock_addr_be = s.sock_addr_be
             JOIN processes p ON p.node_id = so.node_id AND p.process_key = so.process_key
             WHERE s.node_id = ?1 AND p.lifecycle = 'live' AND p.host_pid = so.host_pid AND s.netns_inum > 0
               AND (p.netns_inum IS NULL OR s.netns_inum = p.netns_inum)
               AND (p.pod_uid IS NULL OR so.pod_uid IS NULL OR p.pod_uid = so.pod_uid)",
        )?;
        let mut rows = stmt.query([node_id])?;
        while let Some(row) = rows.next()? {
            let netns: i64 = row.get(0)?;
            let sip: Option<String> = row.get(1)?;
            let puid: Option<String> = row.get(2)?;
            let Some(uid) = normalize_pod_uid(puid.as_deref()) else {
                continue;
            };
            if netns_to_uid.get(&netns).and_then(Option::as_deref) != Some(uid.as_str()) {
                continue;
            }
            if let Some(pod) = pods.get_mut(&uid) {
                if pod.pod_ip.is_none() && !is_loopback_or_unspecified(sip.as_deref()) {
                    pod.pod_ip = normalize_ip(sip.as_deref());
                }
            }
        }
    }

    // 6. A live namespace with a proven owner can provide a UTS name hint.
    // An orphan nsproxy and a reused hostname do not identify a task or a Pod.
    let node_lc = node_name.trim().to_ascii_lowercase();
    for p in pods.values_mut() {
        if p.pod_name
            .as_deref()
            .is_some_and(|pn| pn.trim().to_ascii_lowercase() == node_lc)
        {
            p.pod_name = None;
        }
    }
    for ns in slab_namespaces {
        let nn_opt = ns
            .nodename
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.to_ascii_lowercase() != node_lc);
        if let Some(Some(uid)) = ns.netns_inum.and_then(|netns| netns_to_uid.get(&netns)) {
            if ns.status == "live" {
                if let Some(pod) = pods.get_mut(uid) {
                    fill_opt(&mut pod.pod_name, nn_opt.map(str::to_string));
                    pod.sources.insert("slab_namespace".into());
                }
            }
            continue;
        }
        if ns.status == "ORPHAN_NETNS" {
            let syn_uid = match (ns.netns_inum, nn_opt) {
                (Some(ni), _) => format!("orphan-netns-{ni}"),
                (None, Some(nn)) => format!("orphan-uts-{nn}"),
                (None, None) => continue,
            };
            let entry = pods.entry(syn_uid.clone()).or_insert_with(|| PodAccum {
                pod_uid: syn_uid,
                ..Default::default()
            });
            fill_opt(&mut entry.pod_name, nn_opt.map(str::to_string));
            if entry.netns_inum.is_none() {
                entry.netns_inum = ns.netns_inum;
            }
            if entry.mntns_inum.is_none() {
                entry.mntns_inum = ns.mntns_inum;
            }
            entry.sources.insert("slab_namespace_orphan".into());
        }
    }

    // If no owned socket provided an address, use a socket from the unique Pod netns.
    if !netns_to_uid.is_empty() {
        let mut stmt = db.prepare(
            "SELECT DISTINCT netns_inum, src_ip FROM sockets
             WHERE node_id = ?1 AND netns_inum IS NOT NULL AND src_ip IS NOT NULL",
        )?;
        let mut rows = stmt.query([node_id])?;
        while let Some(r) = rows.next()? {
            let netns: Option<i64> = r.get(0)?;
            let sip: Option<String> = r.get(1)?;
            let (Some(ni), false) = (netns, is_loopback_or_unspecified(sip.as_deref())) else {
                continue;
            };
            if let Some(Some(uid)) = netns_to_uid.get(&ni) {
                if let Some(entry) = pods.get_mut(uid) {
                    if entry.pod_ip.is_none() {
                        entry.pod_ip = normalize_ip(sip.as_deref());
                    }
                }
            }
        }
    }

    // 7. Scan OOM kill messages in `kernel_log` and `carved_artifacts`
    {
        let mut stmt = db.prepare("SELECT message FROM kernel_log WHERE node_id = ?1")?;
        let mut rows = stmt.query([node_id])?;
        while let Some(r) = rows.next()? {
            let msg: String = r.get(0)?;
            let lower = msg.to_ascii_lowercase();
            if lower.contains("killed process") || lower.contains("oom-kill") {
                if let Some(uid_start) = msg.find("pod") {
                    let token: String = msg[uid_start + 3..]
                        .chars()
                        .take_while(|c| c.is_ascii_hexdigit() || *c == '-' || *c == '_')
                        .collect();
                    if token.len() >= 32 {
                        if let Some(uid) = normalize_pod_uid(Some(&token)) {
                            if let Some(entry) = pods.get_mut(&uid) {
                                entry.oom_killed = true;
                                entry.sources.insert("kernel_log_oom".into());
                            }
                        }
                    }
                }
                if let Some(kp_idx) = lower.find("killed process ") {
                    let pid_str: String = lower[kp_idx + "killed process ".len()..]
                        .chars()
                        .take_while(|c| c.is_ascii_digit())
                        .collect();
                    if let Ok(kpid) = pid_str.parse::<i64>() {
                        if let Some(uid) = pid_to_uid.get(&kpid).cloned() {
                            if let Some(entry) = pods.get_mut(&uid) {
                                entry.oom_killed = true;
                                entry.sources.insert("kernel_log_oom".into());
                            }
                        }
                    }
                }
            }
        }
    }
    {
        let mut stmt = db.prepare(
            "SELECT artifact_kind, pod_uid, detail_json FROM carved_artifacts WHERE node_id = ?1",
        )?;
        let mut rows = stmt.query([node_id])?;
        while let Some(r) = rows.next()? {
            let kind: String = r.get(0)?;
            let puid: Option<String> = r.get(1)?;
            let djson: Option<String> = r.get(2)?;
            let parsed: Option<Value> = djson.as_deref().and_then(|s| serde_json::from_str(s).ok());
            let c_name = parsed
                .as_ref()
                .and_then(|v| v.get("pod_name").and_then(Value::as_str))
                .map(str::to_string);
            let c_ns = parsed
                .as_ref()
                .and_then(|v| v.get("pod_namespace").and_then(Value::as_str))
                .map(str::to_string);
            let c_cid = parsed
                .as_ref()
                .and_then(|v| v.get("container_id").and_then(Value::as_str))
                .and_then(|c| normalize_container_id(Some(c)));
            let c_pid = parsed
                .as_ref()
                .and_then(|v| v.get("host_pid").and_then(Value::as_i64));
            let resolved_uid = puid
                .as_deref()
                .and_then(|u| normalize_pod_uid(Some(u)))
                .or_else(|| c_cid.as_deref().and_then(|c| cid_to_uid.get(c).cloned()))
                .or_else(|| c_pid.and_then(|pid| pid_to_uid.get(&pid).cloned()));
            if let Some(uid_raw) = resolved_uid {
                if let Some((uid, entry)) = get_or_init_pod(&mut pods, &uid_raw) {
                    fill_opt(&mut entry.pod_name, c_name);
                    fill_opt(&mut entry.pod_namespace, c_ns);
                    if let Some(c) = c_cid {
                        cid_to_uid.entry(c.clone()).or_insert_with(|| uid.clone());
                        entry.containers.insert(c);
                    }
                    entry.sources.insert(format!("carved:{kind}"));
                    if kind == "oom_dmesg"
                        || djson.as_deref().is_some_and(|d| d.contains("OOMKilled"))
                    {
                        entry.oom_killed = true;
                        entry.has_residual_artifact = true;
                    }
                }
            }
        }
    }

    // 8. Backfill pod_name / pod_namespace onto `processes` for this node.
    {
        let mut upd_name = db.prepare_cached(
            "UPDATE processes
             SET pod_name = COALESCE(NULLIF(pod_name, ''), ?1),
                 pod_namespace = COALESCE(NULLIF(pod_namespace, ''), ?2)
             WHERE node_id = ?3 AND pod_uid = ?4",
        )?;
        let mut upd_ns = db.prepare_cached(
            "UPDATE processes
             SET pod_namespace = COALESCE(NULLIF(pod_namespace, ''), ?1)
             WHERE node_id = ?2 AND pod_uid = ?3",
        )?;
        for (uid, p) in &pods {
            if let Some(ref name) = p.pod_name {
                upd_name.execute(params![name, p.pod_namespace, node_id, uid])?;
            } else if let Some(ref ns) = p.pod_namespace {
                upd_ns.execute(params![ns, node_id, uid])?;
            }
        }
    }

    // 9. Insert reconstructed `pods` rows.
    let mut ins_pod = db.prepare_cached(
        "INSERT OR REPLACE INTO pods(
            node_id, pod_uid, pod_name, pod_namespace, pod_ip, state,
            netns_inum, mntns_inum, pause_pid, confidence,
            live_proc_count, dead_proc_count, target_count,
            open_socket_count, secret_count, drift_count, activity_count,
            containers_json, sources_json, basis_json
         ) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6,
            ?7, ?8, ?9, ?10,
            ?11, ?12, ?13,
            0, 0, 0, 0,
            ?14, ?15, ?16
         )",
    )?;
    for p in pods.values() {
        let state = if p.target_count > 0 || p.has_target {
            "target"
        } else if p.live_proc_count > 0 || p.has_live {
            "active"
        } else {
            "dead"
        };
        let sandbox_status = if p.pause_pid.is_some()
            && p.non_pause_live_count == 0
            && (p.dead_proc_count > 0 || p.oom_killed)
        {
            "SANDBOX_EMPTY_OR_RESTARTING"
        } else if p.live_proc_count > 0 || p.has_live {
            "SANDBOX_ALIVE"
        } else if p.has_dead
            || p.dead_proc_count > 0
            || p.sources.contains("slab_namespace_orphan")
            || p.has_residual_artifact
            || p.netns_inum.is_some()
        {
            "SANDBOX_DEAD_RESIDUAL"
        } else {
            "POLICY_BOUNDARY_ONLY"
        };
        let death_cause = if p.oom_killed {
            Some("oom_kill".to_string())
        } else if let Some(&sig) = p.dead_signals.iter().find(|&&s| s > 0) {
            Some(format!("fatal_signal_{sig}"))
        } else if let Some(&es) = p.dead_exit_statuses.first() {
            Some(if es == 0 {
                "clean_exit_0".to_string()
            } else {
                format!("nonzero_exit_{es}")
            })
        } else if p.has_dead || p.dead_proc_count > 0 {
            Some("slab_task_residual".to_string())
        } else {
            None
        };
        let confidence =
            if p.pod_name.is_some() && (p.pod_ip.is_some() || p.has_target || p.target_count > 0) {
                "HIGH"
            } else if p.pod_name.is_some() || p.has_live || p.has_dead || p.has_target {
                "MEDIUM"
            } else {
                "LOW"
            };
        let mut cids: Vec<String> = p.containers.iter().cloned().collect();
        cids.sort();
        let mut srcs: Vec<String> = p.sources.iter().cloned().collect();
        srcs.sort();
        let basis = json!({
            "sandbox_status": sandbox_status,
            "death_cause": death_cause,
            "sources": srcs,
            "containers": cids,
        });
        ins_pod.execute(params![
            node_id,
            p.pod_uid,
            p.pod_name,
            p.pod_namespace,
            p.pod_ip,
            state,
            p.netns_inum,
            p.mntns_inum,
            p.pause_pid,
            confidence,
            p.live_proc_count,
            p.dead_proc_count,
            p.target_count,
            serde_json::to_string(&cids)?,
            serde_json::to_string(&srcs)?,
            basis.to_string(),
        ])?;
    }

    Ok(())
}

pub(crate) fn backfill_snapshot_pod_ips_v13(
    db: &Connection,
    node_id: &str,
    pod_ips: &BTreeMap<String, IpAddr>,
) -> Result<()> {
    if pod_ips.is_empty() {
        return Ok(());
    }
    let mut upd = db.prepare_cached(
        "UPDATE pods
         SET pod_ip = ?1, basis_json = json_set(basis_json, '$.pod_ip_source', 'snapshot_metadata')
         WHERE node_id = ?2 AND pod_uid = ?3 AND pod_ip IS NULL",
    )?;
    for (uid, ip) in pod_ips {
        upd.execute(params![ip.to_string(), node_id, uid])?;
    }
    Ok(())
}

/// Derive intra-node Pod-to-Pod `peer_relations` directly in v13 `peer_relations`.
pub(crate) fn derive_intra_node_relations_v13(
    db: &Connection,
    node_id: &str,
    observed_raw: Option<&str>,
) -> Result<()> {
    let mut host_netns: HashSet<i64> = HashSet::new();
    {
        let mut stmt = db.prepare(
            "SELECT ns_inum FROM namespaces WHERE node_id = ?1 AND ns_kind = 'net' AND is_host_init = 1",
        )?;
        let mut rows = stmt.query([node_id])?;
        while let Some(r) = rows.next()? {
            host_netns.insert(r.get(0)?);
        }
    }

    let mut ip_counts: HashMap<String, usize> = HashMap::new();
    let mut raw_pods: Vec<(String, Option<String>, String, Option<i64>)> = Vec::new();
    {
        let mut stmt = db.prepare(
            "SELECT pod_uid, pod_name, pod_ip, netns_inum FROM pods
             WHERE node_id = ?1 AND pod_ip IS NOT NULL",
        )?;
        let mut rows = stmt.query([node_id])?;
        while let Some(r) = rows.next()? {
            let uid: String = r.get(0)?;
            let name: Option<String> = r.get(1)?;
            let ip: String = r.get(2)?;
            let netns: Option<i64> = r.get(3)?;
            if let Some(norm) = normalize_ip(Some(&ip)) {
                *ip_counts.entry(norm.clone()).or_insert(0) += 1;
                raw_pods.push((uid, name, norm, netns));
            }
        }
    }

    let mut ip_to_pod: HashMap<String, (String, Option<String>)> = HashMap::new();
    for (uid, name, norm, netns) in raw_pods {
        let is_host = netns.is_some_and(|ni| host_netns.contains(&ni));
        if ip_counts.get(&norm).copied().unwrap_or(0) == 1 && !is_host {
            ip_to_pod.insert(norm, (uid, name));
        }
    }
    if ip_to_pod.is_empty() {
        return Ok(());
    }

    let (domain, disp) = format_capture_timestamp(observed_raw);
    let obs_at = (!disp.is_empty()).then_some(disp);

    // Preload primary socket owner `(process_key, host_pid)` by `sock_addr_be`.
    let mut owner_by_sock: HashMap<Vec<u8>, (String, i64)> = HashMap::new();
    {
        let mut stmt = db.prepare(
            "SELECT sock_addr_be, process_key, host_pid FROM socket_owners WHERE node_id = ?1 ORDER BY fd",
        )?;
        let mut rows = stmt.query([node_id])?;
        while let Some(r) = rows.next()? {
            let sk: Vec<u8> = r.get(0)?;
            owner_by_sock.entry(sk).or_insert((r.get(1)?, r.get(2)?));
        }
    }

    struct SockRow {
        sk_blob: Vec<u8>,
        protocol: String,
        state: String,
        src_ip: String,
        src_port: Option<i64>,
        dst_ip: String,
        dst_port: i64,
    }
    let socks: Vec<SockRow> = {
        let mut stmt = db.prepare(
            "SELECT sock_addr_be, protocol, state, src_ip, src_port, dst_ip, dst_port
             FROM sockets
             WHERE node_id = ?1 AND src_ip IS NOT NULL AND dst_ip IS NOT NULL AND dst_port IS NOT NULL AND dst_port > 0",
        )?;
        let rows = stmt
            .query_map([node_id], |r| {
                Ok(SockRow {
                    sk_blob: r.get(0)?,
                    protocol: r.get(1)?,
                    state: r.get(2)?,
                    src_ip: r.get(3)?,
                    src_port: r.get(4)?,
                    dst_ip: r.get(5)?,
                    dst_port: r.get(6)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        rows
    };

    // Index matching server-side sockets by `(src_ip, src_port, dst_ip, dst_port)` to resolve dst_process_key/dst_pid!
    let mut sock_by_4tuple: HashMap<(String, i64, String, i64), (String, i64)> = HashMap::new();
    for s in &socks {
        if let (Some(sn), Some(dn), Some(sp)) = (
            normalize_ip(Some(&s.src_ip)),
            normalize_ip(Some(&s.dst_ip)),
            s.src_port,
        ) {
            if let Some(own) = owner_by_sock.get(&s.sk_blob) {
                sock_by_4tuple
                    .entry((sn, sp, dn, s.dst_port))
                    .or_insert_with(|| own.clone());
            }
        }
    }

    let mut ins = db.prepare_cached(
        "INSERT OR IGNORE INTO peer_relations(
            relation_id, relation_kind, tier, flow_category,
            src_node_id, src_pod_uid, src_pod_name, src_process_key, src_pid, src_endpoint,
            dst_node_id, dst_pod_uid, dst_pod_name, dst_process_key, dst_pid, dst_endpoint,
            service_vip, protocol, state, observed_at, observed_clock_domain, confidence, basis_json
         ) VALUES (
            ?1, ?2, ?3, 'workload',
            ?4, ?5, ?6, ?7, ?8, ?9,
            ?10, ?11, ?12, ?13, ?14, ?15,
            NULL, ?16, ?17, ?18, ?19, 'HIGH', ?20
         )",
    )?;

    let mut seen_pairs: HashSet<(String, String)> = HashSet::new();
    let mut seq = 0usize;
    for s in &socks {
        let (Some(sn), Some(dn)) = (normalize_ip(Some(&s.src_ip)), normalize_ip(Some(&s.dst_ip)))
        else {
            continue;
        };
        let (Some((s_uid, s_name)), Some((d_uid, d_name))) =
            (ip_to_pod.get(&sn), ip_to_pod.get(&dn))
        else {
            continue;
        };
        if s_uid == d_uid {
            continue;
        }
        let src_ep = match s.src_port {
            Some(p) if p > 0 => format!("{sn}:{p}"),
            _ => sn.clone(),
        };
        let dst_ep = format!("{dn}:{}", s.dst_port);
        if !seen_pairs.insert((src_ep.clone(), dst_ep.clone())) {
            continue;
        }
        let src_own = owner_by_sock.get(&s.sk_blob);
        let dst_own = s
            .src_port
            .and_then(|sp| sock_by_4tuple.get(&(dn.clone(), s.dst_port, sn.clone(), sp)));
        seq += 1;
        let rid = format!("intra:{node_id}:{seq}");
        ins.execute(params![
            rid,
            "direct_tcp_5tuple",
            "tier2",
            node_id,
            s_uid,
            s_name,
            src_own.map(|o| o.0.as_str()),
            src_own.map(|o| o.1),
            src_ep,
            node_id,
            d_uid,
            d_name,
            dst_own.map(|o| o.0.as_str()),
            dst_own.map(|o| o.1),
            dst_ep,
            s.protocol,
            s.state,
            obs_at,
            domain,
            json!({"source": "sockets", "protocol": s.protocol, "state": s.state}).to_string(),
        ])?;
    }

    Ok(())
}

/// Precompute final per-Pod summary counts (`open_socket_count`, `secret_count`, `drift_count`,
/// `activity_count`) once at the end of `analyze` so `show pods`/`show pod` is pure O(1) read.
pub(crate) fn refresh_pod_summaries_v13(db: &Connection) -> Result<()> {
    db.execute_batch(
        "UPDATE pods SET
            live_proc_count = (
                SELECT count(*) FROM processes p
                WHERE p.node_id = pods.node_id AND p.pod_uid = pods.pod_uid AND p.lifecycle = 'live'
            ),
            dead_proc_count = (
                SELECT count(*) FROM processes p
                WHERE p.node_id = pods.node_id AND p.pod_uid = pods.pod_uid AND p.lifecycle IN ('exited_slab', 'census_only')
            ),
            target_count = (
                SELECT count(DISTINCT p.target_id) FROM processes p
                WHERE p.node_id = pods.node_id AND p.pod_uid = pods.pod_uid AND p.target_id IS NOT NULL
            ),
            open_socket_count = (
                SELECT count(DISTINCT so.sock_addr_be) FROM socket_owners so
                WHERE so.node_id = pods.node_id AND so.pod_uid = pods.pod_uid
            ),
            secret_count = (
                SELECT count(DISTINCT ss.secret_id) FROM secret_sightings ss
                WHERE ss.node_id = pods.node_id AND ss.pod_uid = pods.pod_uid
            ),
            drift_count = (
                SELECT count(*) FROM drift_files df
                WHERE df.node_id = pods.node_id AND df.pod_uid = pods.pod_uid
            ),
            activity_count = (
                SELECT count(*) FROM activities a
                WHERE (a.node_id = pods.node_id AND a.subject_pod_uid = pods.pod_uid)
                   OR (COALESCE(a.dst_node_id, a.node_id) = pods.node_id AND a.object_pod_uid = pods.pod_uid)
            );",
    )?;
    Ok(())
}
