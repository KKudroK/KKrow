//! Direct Schema v13 writer for kernel namespaces (`namespaces`) and pre-classified
//! host resource accesses (`host_accesses`). All classification finishes during `analyze`.

use crate::blob_store::addr_to_blob;
use anyhow::Result;
use rrudrok_core::control_socket::ControlTrace;
use rrudrok_core::isolation::{IsolationSnapshot, TaskIsolationRecord};
use rrudrok_kernel::processes::ProcessRecord;
use rusqlite::{params, Connection};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet, HashMap};

fn map_ns_kind(raw: &str) -> Option<&'static str> {
    match raw {
        "network" | "net" => Some("net"),
        "mount" | "mnt" => Some("mnt"),
        "pid" => Some("pid"),
        "ipc" => Some("ipc"),
        "uts" => Some("uts"),
        "user" => Some("user"),
        "cgroup" => Some("cgroup"),
        _ => None,
    }
}

fn decode_mount_flags(flags: u64) -> Vec<&'static str> {
    let mut out = Vec::new();
    if (flags & 0x01) != 0 {
        out.push("MNT_READONLY");
    }
    if (flags & 0x02) != 0 {
        out.push("MNT_NOSUID");
    }
    if (flags & 0x04) != 0 {
        out.push("MNT_NODEV");
    }
    if (flags & 0x08) != 0 {
        out.push("MNT_NOEXEC");
    }
    if (flags & 0x10) != 0 {
        out.push("MNT_NOATIME");
    }
    if (flags & 0x20) != 0 {
        out.push("MNT_NODIRATIME");
    }
    if (flags & 0x40) != 0 {
        out.push("MNT_RELATIME");
    }
    if (flags & 0x1000) != 0 {
        out.push("MNT_SHARED");
    }
    if (flags & 0x80000) != 0 {
        out.push("MNT_SLAVE");
    }
    out
}

fn decode_sb_flags(flags: u64) -> Vec<&'static str> {
    let mut out = Vec::new();
    if (flags & 0x01) != 0 {
        out.push("SB_RDONLY");
    }
    if (flags & 0x02) != 0 {
        out.push("SB_NOSUID");
    }
    if (flags & 0x04) != 0 {
        out.push("SB_NODEV");
    }
    if (flags & 0x08) != 0 {
        out.push("SB_NOEXEC");
    }
    out
}

fn classify_access_severity(
    resource_kind: &str,
    mnt_flags: Option<u64>,
    sb_flags: Option<u64>,
) -> &'static str {
    let ro =
        mnt_flags.is_some_and(|f| (f & 0x01) != 0) || sb_flags.is_some_and(|f| (f & 0x01) != 0);
    match resource_kind {
        "runtime_socket" | "control_socket" | "host_namespace" | "block_device" | "char_device" => {
            "high"
        }
        "host_mount" | "host_filesystem" if !ro => "high",
        "host_mount" | "host_filesystem" => "medium",
        _ if !ro => "medium",
        _ => "low",
    }
}

/// Persist `namespaces` and pre-classified `host_accesses` directly into Schema v13.
pub(crate) fn persist_isolation_v13(
    db: &Connection,
    node_id: &str,
    snapshot: &IsolationSnapshot,
    trace: &ControlTrace,
    processes: &[ProcessRecord],
) -> Result<usize> {
    // 1. Collect all namespaces across host reference, isolation tasks, and live processes.
    struct NsAgg {
        addr: Option<u64>,
        is_host_init: bool,
        proc_count: i64,
        owner_userns: Option<i64>,
    }
    let mut ns_map: BTreeMap<(&'static str, i64), NsAgg> = BTreeMap::new();

    // Host reference from IsolationSnapshot
    for (raw_kind, obs) in &snapshot.host.namespaces {
        let Some(kind) = map_ns_kind(raw_kind) else {
            continue;
        };
        if let Some(id) = &obs.value {
            if let Some(inum) = id.inum.and_then(|v| i64::try_from(v).ok()) {
                let e = ns_map.entry((kind, inum)).or_insert(NsAgg {
                    addr: (id.address != 0).then_some(id.address),
                    is_host_init: true,
                    proc_count: 0,
                    owner_userns: id.owner_userns.and_then(|v| i64::try_from(v).ok()),
                });
                e.is_host_init = true;
                if e.addr.is_none() && id.address != 0 {
                    e.addr = Some(id.address);
                }
            }
        }
    }

    // Fallback host init identification from PID 1 process if IsolationSnapshot lacked host ref.
    let pid1 = processes.iter().find(|p| p.host_pid == 1);
    for p in processes {
        let is_pid1 = pid1.is_some_and(|h| h.process_key == p.process_key);
        let pairs: [(&'static str, Option<i64>); 7] = [
            ("net", p.netns_inum),
            ("mnt", p.mntns_inum),
            ("user", p.userns_inum),
            ("pid", p.pidns_inum),
            ("ipc", p.ipcns_inum),
            ("uts", p.utsns_inum),
            ("cgroup", p.cgroupns_inum),
        ];
        for (kind, inum_opt) in pairs {
            if let Some(inum) = inum_opt.filter(|&v| v > 0) {
                let e = ns_map.entry((kind, inum)).or_insert(NsAgg {
                    addr: None,
                    is_host_init: false,
                    proc_count: 0,
                    owner_userns: None,
                });
                e.proc_count += 1;
                if is_pid1 {
                    e.is_host_init = true;
                }
            }
        }
    }

    // Also include namespaces observed on IsolationSnapshot tasks.
    for task in &snapshot.tasks {
        for (raw_kind, obs) in &task.namespaces {
            let Some(kind) = map_ns_kind(raw_kind) else {
                continue;
            };
            if let Some(id) = &obs.value {
                if let Some(inum) = id.inum.and_then(|v| i64::try_from(v).ok()) {
                    let e = ns_map.entry((kind, inum)).or_insert(NsAgg {
                        addr: (id.address != 0).then_some(id.address),
                        is_host_init: false,
                        proc_count: 0,
                        owner_userns: id.owner_userns.and_then(|v| i64::try_from(v).ok()),
                    });
                    if e.addr.is_none() && id.address != 0 {
                        e.addr = Some(id.address);
                    }
                    if e.owner_userns.is_none() {
                        e.owner_userns = id.owner_userns.and_then(|v| i64::try_from(v).ok());
                    }
                }
            }
        }
    }

    let mut ins_ns = db.prepare_cached(
        "INSERT OR REPLACE INTO namespaces(
            node_id, ns_kind, ns_inum, ns_addr_be, is_host_init,
            process_count, owner_userns_inum, detail_json
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
    )?;
    for ((kind, inum), agg) in &ns_map {
        let ablob = agg.addr.map(addr_to_blob);
        ins_ns.execute(params![
            node_id,
            *kind,
            *inum,
            ablob.as_ref().map(|b| &b[..]),
            i64::from(agg.is_host_init),
            agg.proc_count,
            agg.owner_userns,
            Option::<&str>::None,
        ])?;
    }

    // 2. Lookup pod names already stored in v13 `pods` for enrichment.
    let mut pod_meta: HashMap<String, (Option<String>, Option<String>)> = HashMap::new();
    {
        let mut stmt =
            db.prepare("SELECT pod_uid, pod_name, pod_namespace FROM pods WHERE node_id = ?1")?;
        let mut rows = stmt.query([node_id])?;
        while let Some(r) = rows.next()? {
            pod_meta.insert(r.get(0)?, (r.get(1)?, r.get(2)?));
        }
    }

    let task_by_id: HashMap<&str, &TaskIsolationRecord> =
        snapshot.tasks.iter().map(|t| (t.id.as_str(), t)).collect();

    let mut ins_acc = db.prepare_cached(
        "INSERT OR REPLACE INTO host_accesses(
            access_id, node_id, process_key, host_pid, host_tid,
            pod_uid, pod_name, pod_namespace, container_id,
            access_kind, severity, status, resource_path, host_path, devname,
            mount_flags_json, superblock_flags_json, basis, detail_json
         ) VALUES (
            ?1, ?2, ?3, ?4, ?5,
            ?6, ?7, ?8, ?9,
            ?10, ?11, ?12, ?13, ?14, ?15,
            ?16, ?17, ?18, ?19
         )",
    )?;

    let mut written = 0usize;
    let mut seen_keys: BTreeSet<(String, String, String)> = BTreeSet::new();

    for access in &snapshot.accesses {
        let task = task_by_id.get(access.task_id.as_str()).copied();
        let pkey = task.map(|t| t.process_key.clone());
        let host_pid = task.map(|t| t.host_tgid);
        let host_tid = task.map(|t| t.host_tid);
        let pod_uid = task.and_then(|t| t.pod_uid.clone());
        let (pod_name, pod_ns) = pod_uid
            .as_deref()
            .and_then(|u| pod_meta.get(u))
            .cloned()
            .unwrap_or_else(|| {
                (
                    task.and_then(|t| t.pod_name.clone()),
                    task.and_then(|t| t.namespace.clone()),
                )
            });
        let container_id = task.and_then(|t| t.container_id.clone());

        // Match control socket connections/calls strictly by (process_key, host_pid, sk, fd).
        let mut conn_ids = Vec::new();
        let mut call_ids = Vec::new();
        if let (Some(t), Some(fd), Some(sk)) = (task, access.fd, access.sk) {
            for c in &trace.connections {
                if c.scope == access.scope
                    && c.holders.iter().any(|h| {
                        h.process_key == t.process_key
                            && h.host_pid == t.host_tgid
                            && h.socket == sk
                            && h.fds.contains(&fd)
                    })
                {
                    conn_ids.push(c.id.clone());
                    call_ids.extend(
                        trace
                            .calls
                            .iter()
                            .filter(|call| call.connection_id == c.id)
                            .map(|call| call.id.clone()),
                    );
                }
            }
        }
        conn_ids.sort();
        conn_ids.dedup();
        call_ids.sort();
        call_ids.dedup();

        let mnt_flags_decoded = access.mount_flags.value.map(decode_mount_flags);
        let sb_flags_decoded = access.superblock_flags.value.map(decode_sb_flags);
        let severity = classify_access_severity(
            &access.resource_kind,
            access.mount_flags.value,
            access.superblock_flags.value,
        );
        let resource_path = access.container_path.value.clone();
        let host_path = access.host_paths.first().cloned();
        let status = if access.reasons.is_empty() {
            "observed"
        } else {
            "partial"
        };
        let detail = json!({
            "fd": access.fd,
            "file": access.file.map(|a| format!("{a:#x}")),
            "sk": access.sk.map(|a| format!("{a:#x}")),
            "inode": access.inode.map(|a| format!("{a:#x}")),
            "host_paths": access.host_paths,
            "filesystem": access.filesystem.value,
            "namespace_kind": access.namespace_kind.value,
            "namespace_target": access.namespace_target.value,
            "facts": access.facts,
            "reasons": access.reasons,
            "control_connection_ids": conn_ids,
            "control_call_ids": call_ids,
        });

        let access_id = format!("{node_id}:{}", access.id);
        ins_acc.execute(params![
            access_id,
            node_id,
            pkey.as_deref(),
            host_pid,
            host_tid,
            pod_uid.as_deref(),
            pod_name.as_deref(),
            pod_ns.as_deref(),
            container_id.as_deref(),
            access.resource_kind,
            severity,
            status,
            resource_path.as_deref(),
            host_path.as_deref(),
            access.filesystem.value.as_deref(),
            mnt_flags_decoded
                .as_ref()
                .map(|v| serde_json::to_string(v).unwrap_or_default()),
            sb_flags_decoded
                .as_ref()
                .map(|v| serde_json::to_string(v).unwrap_or_default()),
            "kernel_isolation_snapshot",
            detail.to_string(),
        ])?;
        if let Some(pk) = &pkey {
            seen_keys.insert((
                pk.clone(),
                resource_path.unwrap_or_default(),
                host_path.unwrap_or_default(),
            ));
        }
        written += 1;
    }

    // 3. Also materialize process-level host mounts not already emitted by IsolationSnapshot.
    for p in processes {
        if p.host_mounts.is_empty() {
            continue;
        }
        let (pod_name, pod_ns) = p
            .pod_uid
            .as_deref()
            .and_then(|u| pod_meta.get(u))
            .cloned()
            .unwrap_or((None, None));
        for (idx, hm) in p.host_mounts.iter().enumerate() {
            let dedup_key = (
                p.process_key.clone(),
                hm.mountpoint.clone(),
                hm.source_path.clone(),
            );
            if !seen_keys.insert(dedup_key) {
                continue;
            }
            let aid = format!("{node_id}:mnt:{}:{idx}", p.process_key);
            let sev = classify_access_severity(&hm.exposure_kind, None, None);
            ins_acc.execute(params![
                aid,
                node_id,
                p.process_key,
                p.host_pid,
                p.host_pid,
                p.pod_uid.as_deref(),
                pod_name.as_deref(),
                pod_ns.as_deref(),
                p.container_id.as_deref(),
                hm.exposure_kind,
                sev,
                "observed",
                hm.mountpoint,
                hm.source_path,
                hm.devname.as_deref(),
                Option::<&str>::None,
                Option::<&str>::None,
                "mount_namespace_host_bind",
                json!({
                    "mountpoint": hm.mountpoint,
                    "source_path": hm.source_path,
                    "devname": hm.devname,
                    "exposure_kind": hm.exposure_kind,
                })
                .to_string(),
            ])?;
            written += 1;
        }
    }

    Ok(written)
}
