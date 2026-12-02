//! Strict, capture-scoped recovery of current isolation state.
pub mod credentials;
pub mod host_access;
pub mod mounts;
pub mod namespaces;
pub mod reader;

use crate::processes::ProcessRecord;
use reader::{observe, BoundedReader, IsolationMemory, ReadFailure, ReadResult};
use rrudrok_core::control_socket::CaptureScope;
use rrudrok_core::isolation::*;
use rrudrok_core::linux::LinuxKernel;
use std::collections::HashSet;

pub fn scan_isolation(
    kernel: &LinuxKernel,
    scope: &CaptureScope,
    processes: &[ProcessRecord],
    targets: &HashSet<i64>,
    options: &IsolationOptions,
) -> IsolationSnapshot {
    scan_isolation_memory(kernel, scope, processes, targets, options)
}
pub fn read_path<M: IsolationMemory + ?Sized>(
    r: &mut BoundedReader<'_, M>,
    fs: u64,
    field: &str,
) -> Observed<PathIdentity> {
    mounts::read_path(r, fs, "fs_struct", field)
}
fn parse_address(s: &str) -> Option<u64> {
    u64::from_str_radix(s.strip_prefix("0x").unwrap_or(s), 16)
        .ok()
        .filter(|a| *a != 0)
}

/// Fixture entry point uses exactly the production readers and traversal logic.
pub fn scan_isolation_memory<M: IsolationMemory + ?Sized>(
    memory: &M,
    scope: &CaptureScope,
    processes: &[ProcessRecord],
    targets: &HashSet<i64>,
    options: &IsolationOptions,
) -> IsolationSnapshot {
    let mut r = BoundedReader::new(memory, options.max_read_bytes / 4)
        .with_byte_budget(options.max_read_bytes);
    let mut requested_host_pids: Vec<_> = targets.iter().copied().collect();
    requested_host_pids.sort_unstable();
    let mut out = IsolationSnapshot {
        requested_host_pids,
        scope: scope.clone(),
        host: HostReference {
            scope: scope.clone(),
            ..HostReference::default()
        },
        feature_status: "partial".into(),
        access_status: "not_analyzed".into(),
        ..IsolationSnapshot::default()
    };
    for (kind, symbol) in [
        ("pid", "init_pid_ns"),
        ("user", "init_user_ns"),
        ("network", "init_net"),
        ("ipc", "init_ipc_ns"),
        ("uts", "init_uts_ns"),
    ] {
        let value = if let Some(a) = memory.symbol(symbol) {
            out.host.provenance.push(format!("symbol:{symbol}"));
            namespaces::namespace_identity(&mut r, kind, a)
        } else {
            Observed::unsupported(format!("missing symbol {symbol}"))
        };
        out.host.namespaces.insert(kind.into(), value);
    }
    let mount = if let Some(proxy) = memory.symbol("init_nsproxy") {
        let p = observe(&mut r, "nsproxy", "mnt_ns", |r| {
            r.ptr(proxy, "nsproxy", "mnt_ns")
        });
        namespaces::resolve_pointer(&mut r, "mount", p)
    } else {
        Observed::unsupported("missing symbol init_nsproxy")
    };
    out.host.namespaces.insert("mount".into(), mount);
    // Host PID 1 is validated in the global PID namespace; a container-local
    // PID 1 and a name such as systemd are never host baseline evidence.
    for process in processes.iter().filter(|p| p.host_pid == 1) {
        if let Some(task) = parse_address(&process.task_address) {
            let valid = observe(&mut r, "task_struct", "thread_pid.global_pid1", |r| {
                if r.field_u32(task, "task_struct", "pid")? != 1 {
                    return Err(ReadFailure::Inconsistent(
                        "host PID1 candidate task.pid differs".into(),
                    ));
                }
                let pid = r.ptr(task, "task_struct", "thread_pid")?;
                if r.field_u32(pid, "pid", "level")? != 0 {
                    return Err(ReadFailure::Inconsistent(
                        "host PID1 candidate active pid level is not zero".into(),
                    ));
                }
                let a = r.address(pid, "pid", "numbers")?;
                if r.field_u32(a, "upid", "nr")? != 1 {
                    return Err(ReadFailure::Inconsistent(
                        "host PID1 candidate global pid is not one".into(),
                    ));
                }
                let active = r.ptr(a, "upid", "ns")?;
                if memory.symbol("init_pid_ns") != Some(active) {
                    return Err(ReadFailure::Inconsistent(
                        "host PID1 candidate is not in validated init_pid_ns".into(),
                    ));
                }
                Ok(task)
            });
            if valid.value.is_some() {
                out.host.source_task = valid;
                out.host.provenance.push("validated_global_pid1".into());
                let all = namespaces::task_namespaces(&mut r, task);
                for (kind, value) in all {
                    if kind == "pid_for_children" {
                        continue;
                    }
                    let conflict = out
                        .host
                        .namespaces
                        .get(&kind)
                        .and_then(|x| x.value.as_ref())
                        .zip(value.value.as_ref())
                        .is_some_and(|(a, b)| a != b);
                    if conflict {
                        out.host
                            .reasons
                            .push(format!("initial_and_pid1_{kind}_namespace_conflict"));
                        out.host.namespaces.insert(format!("pid1_{kind}"), value);
                    } else if out
                        .host
                        .namespaces
                        .get(&kind)
                        .is_none_or(|x| x.state != "observed")
                    {
                        out.host.namespaces.insert(kind, value);
                    }
                }
                let fs = observe(&mut r, "task_struct", "fs", |r| {
                    r.ptr(task, "task_struct", "fs")
                });
                out.host.root = read_path(&mut r, fs.value.unwrap_or(0), "root");
            } else {
                out.host.reasons.extend(valid.reasons)
            }
        }
    }
    if out.host.source_task.value.is_none() {
        out.host.source_task = Observed::unavailable("no validated global PID1 task");
        out.host.root = Observed::unavailable("host root requires validated global PID1");
    }
    let mut seen = HashSet::new();
    let mut selected = 0u64;
    let mut skipped_selected = 0u64;
    let mut threads_complete = true;
    for process in processes
        .iter()
        .filter(|p| targets.is_empty() || targets.contains(&p.host_pid))
    {
        selected += 1;
        let Some(leader) = parse_address(&process.task_address) else {
            out.diagnostics
                .push(format!("invalid task address for {}", process.process_key));
            threads_complete = false;
            skipped_selected += 1;
            continue;
        };
        let (tasks, complete) = enumerate_threads(&mut r, leader, options.max_threads_per_process);
        threads_complete &= complete;
        for task in tasks {
            if !seen.insert(task) {
                continue;
            }
            if out.tasks.len() >= options.max_tasks {
                out.diagnostics.push("max_tasks budget exceeded".into());
                threads_complete = false;
                break;
            }
            let tid = observe(&mut r, "task_struct", "pid", |r| {
                r.field_u32(task, "task_struct", "pid")
            });
            let tgid = observe(&mut r, "task_struct", "tgid", |r| {
                r.field_u32(task, "task_struct", "tgid")
            });
            let starttime = observe(&mut r, "task_struct", "start_time", |r| {
                r.field_u64(task, "task_struct", "start_time")
            });
            // Do not turn an unread TID into a fabricated globally valid task.
            let host_tid = tid.value.map(i64::from).unwrap_or(-1);
            let fs = observe(&mut r, "task_struct", "fs", |r| {
                r.ptr(task, "task_struct", "fs")
            });
            let files = observe(&mut r, "task_struct", "files", |r| {
                r.ptr(task, "task_struct", "files")
            });
            let mut record = TaskIsolationRecord {
                id: task_id(scope, task, host_tid, starttime.value),
                scope: scope.clone(),
                task_address: task,
                host_tid,
                host_tgid: tgid.value.map(i64::from).unwrap_or(-1),
                starttime,
                process_key: process.process_key.clone(),
                comm: process.comm.clone(),
                pod_uid: process.pod_uid.clone(),
                container_id: process.container_id.clone(),
                namespaces: namespaces::task_namespaces(&mut r, task),
                credentials: credentials::credentials(&mut r, task, options),
                root: read_path(&mut r, fs.value.unwrap_or(0), "root"),
                cwd: read_path(&mut r, fs.value.unwrap_or(0), "pwd"),
                fs,
                files,
                ..TaskIsolationRecord::default()
            };
            if tid.value.is_none() {
                record.reasons.push("host_tid_unavailable".into())
            }
            if !complete {
                record.reasons.push("thread_walk_partial".into())
            }
            record.comparisons = compare_namespaces(&out.host, &record);
            out.tasks.push(record);
        }
    }
    let (mounts, accesses, diagnostics) =
        mounts::scan_mounts_and_access(&mut r, scope, &out.host, &out.tasks, options);
    out.mounts = mounts;
    out.accesses = accesses;
    out.diagnostics.extend(diagnostics);
    out.access_status = if out.diagnostics.is_empty() {
        "available"
    } else {
        "partial"
    }
    .into();
    out.stats
        .insert("discovered_processes".into(), processes.len() as u64);
    out.stats.insert("selected_processes".into(), selected);
    out.stats.insert(
        "excluded_processes".into(),
        processes.len() as u64 - selected,
    );
    out.stats
        .insert("skipped_selected_processes".into(), skipped_selected);
    out.stats.insert(
        "requested_pids_not_discovered".into(),
        targets
            .iter()
            .filter(|pid| !processes.iter().any(|p| p.host_pid == **pid))
            .count() as u64,
    );
    out.stats
        .insert("observed_tasks".into(), out.tasks.len() as u64);
    out.stats
        .insert("thread_walk_complete".into(), u64::from(threads_complete));
    out.stats.insert("reads".into(), r.reads as u64);
    out.stats.insert("read_bytes".into(), r.bytes_read as u64);
    if !threads_complete {
        out.diagnostics
            .push("thread traversal incomplete; task coverage is partial".into())
    }
    if r.reads >= r.max_reads || r.bytes_read >= r.max_bytes {
        out.diagnostics
            .push("total memory read budget exhausted".into())
    }
    if out.tasks.is_empty() {
        out.diagnostics
            .push("no selected task state recovered".into())
    }
    if !out.diagnostics.is_empty()
        || !out.host.reasons.is_empty()
        || out.host.root.state != "observed"
        || out
            .host
            .namespaces
            .get("mount")
            .is_none_or(|n| n.state != "observed")
        || out.tasks.iter().any(|t| {
            t.fs.state != "observed" || t.files.state != "observed" || t.root.state != "observed"
        })
    {
        out.access_status = "partial".into();
    }
    out.feature_status = if !out.tasks.is_empty()
        && out.diagnostics.is_empty()
        && out.host.reasons.is_empty()
        && ["pid", "mount", "network", "user", "ipc", "uts"]
            .iter()
            .all(|kind| {
                out.host
                    .namespaces
                    .get(*kind)
                    .is_some_and(|n| n.state == "observed")
            })
        && out.tasks.iter().all(task_complete)
    {
        "available"
    } else {
        "partial"
    }
    .into();
    // Count primitive attempts; field observations retain their byte ranges.
    out.stats
        .insert("evidence_read_ranges".into(), r.evidence.len() as u64);
    out
}
fn task_complete(t: &TaskIsolationRecord) -> bool {
    let c = &t.credentials;
    let caps = &c.capabilities;
    let observed = |state: &str, has_value: bool| state == "observed" && has_value;
    macro_rules! all_observed {($($value:expr),+) => {
        true $(&& observed(&$value.state, $value.value.is_some()))+
    }}
    t.host_tid > 0
        && t.host_tgid > 0
        && [
            "pid",
            "pid_for_children",
            "mount",
            "network",
            "user",
            "ipc",
            "uts",
        ]
        .iter()
        .all(|kind| {
            t.namespaces
                .get(*kind)
                .is_some_and(|n| observed(&n.state, n.value.is_some()))
        })
        && all_observed!(
            t.starttime,
            t.fs,
            t.files,
            t.root,
            t.cwd,
            c.cred,
            c.real_cred,
            c.user_namespace,
            c.parent_user_namespace,
            c.uid,
            c.euid,
            c.suid,
            c.fsuid,
            c.gid,
            c.egid,
            c.sgid,
            c.fsgid,
            c.uid_map,
            c.gid_map,
            caps.user_namespace,
            caps.effective,
            caps.permitted,
            caps.inheritable,
            caps.bounding,
            caps.ambient,
            c.seccomp_mode,
            c.no_new_privs
        )
}

pub fn enumerate_threads<M: IsolationMemory + ?Sized>(
    r: &mut BoundedReader<'_, M>,
    leader: u64,
    limit: usize,
) -> (Vec<u64>, bool) {
    if limit == 0 {
        return (vec![], false);
    }
    let mut tasks = vec![leader];
    let walked = (|| -> ReadResult<bool> {
        let signal = r.ptr(leader, "task_struct", "signal")?;
        let head = r.address(signal, "signal_struct", "thread_head")?;
        let offset = r.offset("task_struct", "thread_node")?;
        let mut next = r.ptr(head, "list_head", "next")?;
        let mut seen = HashSet::new();
        while next != head {
            if !seen.insert(next) {
                return Err(ReadFailure::Inconsistent("thread list cycle".into()));
            }
            let task = next
                .checked_sub(offset)
                .ok_or_else(|| ReadFailure::Inconsistent("thread node underflow".into()))?;
            if r.ptr(task, "task_struct", "signal")? != signal {
                return Err(ReadFailure::Inconsistent(
                    "thread node belongs to a different signal group".into(),
                ));
            }
            if !tasks.contains(&task) {
                if tasks.len() >= limit {
                    return Err(ReadFailure::BudgetExceeded);
                }
                tasks.push(task)
            }
            next = r.ptr(next, "list_head", "next")?;
        }
        Ok(true)
    })();
    (tasks, walked.unwrap_or(false))
}

#[cfg(test)]
mod review_tests {
    use super::*;
    fn complete_task() -> TaskIsolationRecord {
        let mut t = TaskIsolationRecord {
            host_tid: 1,
            host_tgid: 1,
            starttime: Observed::observed(1),
            fs: Observed::observed(1),
            files: Observed::observed(1),
            root: Observed::observed(PathIdentity { mnt: 1, dentry: 1 }),
            cwd: Observed::observed(PathIdentity { mnt: 1, dentry: 1 }),
            ..Default::default()
        };
        for kind in [
            "pid",
            "pid_for_children",
            "mount",
            "network",
            "ipc",
            "uts",
            "user",
        ] {
            t.namespaces.insert(
                kind.into(),
                Observed::observed(NamespaceIdentity {
                    address: 1,
                    ..Default::default()
                }),
            );
        }
        let c = &mut t.credentials;
        c.cred = Observed::observed(1);
        c.real_cred = Observed::observed(1);
        c.user_namespace = Observed::observed(1);
        c.parent_user_namespace = Observed::observed(0);
        c.uid_map = Observed::observed(vec![]);
        c.gid_map = Observed::observed(vec![]);
        c.uid = Observed::observed(0);
        c.euid = Observed::observed(0);
        c.suid = Observed::observed(0);
        c.fsuid = Observed::observed(0);
        c.gid = Observed::observed(0);
        c.egid = Observed::observed(0);
        c.sgid = Observed::observed(0);
        c.fsgid = Observed::observed(0);
        c.capabilities.user_namespace = Observed::observed(1);
        c.capabilities.effective = Observed::observed(0);
        c.capabilities.permitted = Observed::observed(0);
        c.capabilities.inheritable = Observed::observed(0);
        c.capabilities.bounding = Observed::observed(0);
        c.capabilities.ambient = Observed::observed(0);
        c.seccomp_mode = Observed::observed(0);
        c.no_new_privs = Observed::observed(false);
        t
    }
    #[test]
    fn unread_relevant_task_field_prevents_complete_state() {
        assert!(task_complete(&complete_task()));
        macro_rules! missing {($($field:ident).+) => {{
            let mut t = complete_task(); t.$($field).+ = Observed::unavailable("missing page");
            assert!(!task_complete(&t), "{} must affect completeness", stringify!($($field).+));
        }}}
        missing!(credentials.euid);
        missing!(credentials.gid);
        missing!(credentials.egid);
        missing!(credentials.suid);
        missing!(credentials.fsuid);
        missing!(credentials.sgid);
        missing!(credentials.fsgid);
        missing!(credentials.uid_map);
        missing!(credentials.gid_map);
        missing!(credentials.cred);
        missing!(credentials.real_cred);
        missing!(credentials.user_namespace);
        missing!(credentials.parent_user_namespace);
        missing!(credentials.capabilities.user_namespace);
        missing!(credentials.capabilities.effective);
        missing!(credentials.capabilities.permitted);
        missing!(credentials.capabilities.inheritable);
        missing!(credentials.capabilities.bounding);
        missing!(credentials.capabilities.ambient);
        missing!(starttime);
        missing!(fs);
        missing!(files);
        missing!(root);
        missing!(cwd);
        let mut t = complete_task();
        t.namespaces.remove("user");
        assert!(!task_complete(&t));
    }
}
