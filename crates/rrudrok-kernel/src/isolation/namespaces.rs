use super::reader::{observe, BoundedReader, IsolationMemory, ReadFailure, ReadResult};
use rrudrok_core::isolation::{NamespaceIdentity, Observed};
use std::collections::BTreeMap;

pub fn active_pid_namespace<M: IsolationMemory + ?Sized>(
    r: &mut BoundedReader<'_, M>,
    task: u64,
) -> ReadResult<u64> {
    let pid = r.ptr(task, "task_struct", "thread_pid")?;
    let level = r.field_u32(pid, "pid", "level")?;
    if level > 32 {
        return Err(ReadFailure::Inconsistent(
            "pid.level exceeds Linux namespace nesting bound".into(),
        ));
    }
    let stride = r
        .memory
        .type_size("upid")
        .ok_or_else(|| ReadFailure::Unsupported("missing upid size".into()))?;
    let numbers = r.address(pid, "pid", "numbers")?;
    let upid = numbers
        .checked_add(
            stride
                .checked_mul(u64::from(level))
                .ok_or_else(|| ReadFailure::Inconsistent("upid overflow".into()))?,
        )
        .ok_or_else(|| ReadFailure::Inconsistent("upid overflow".into()))?;
    r.ptr(upid, "upid", "ns")
}
pub fn namespace_identity<M: IsolationMemory + ?Sized>(
    r: &mut BoundedReader<'_, M>,
    kind: &str,
    address: u64,
) -> Observed<NamespaceIdentity> {
    let ty = match kind {
        "pid" | "pid_for_children" => "pid_namespace",
        "user" => "user_namespace",
        "mount" => "mnt_namespace",
        "network" => "net",
        "ipc" => "ipc_namespace",
        "uts" => "uts_namespace",
        _ => return Observed::unsupported("unknown namespace kind"),
    };
    observe(r, ty, "ns.inum", |r| {
        let ns = r.address(address, ty, "ns")?;
        let inum = r.field_u32(ns, "ns_common", "inum")?;
        if inum == 0 {
            return Err(ReadFailure::Inconsistent("zero namespace inode".into()));
        }
        Ok(NamespaceIdentity {
            address,
            inum: Some(u64::from(inum)),
            owner_userns: None,
        })
    })
}
pub fn task_namespaces<M: IsolationMemory + ?Sized>(
    r: &mut BoundedReader<'_, M>,
    task: u64,
) -> BTreeMap<String, Observed<NamespaceIdentity>> {
    let mut result = BTreeMap::new();
    let pid = observe(r, "task_struct", "thread_pid.numbers[level].ns", |r| {
        active_pid_namespace(r, task)
    });
    result.insert("pid".into(), resolve_pointer(r, "pid", pid));
    let proxy = observe(r, "task_struct", "nsproxy", |r| {
        r.ptr(task, "task_struct", "nsproxy")
    });
    for (kind, field) in [
        ("mount", "mnt_ns"),
        ("network", "net_ns"),
        ("ipc", "ipc_ns"),
        ("uts", "uts_ns"),
        ("pid_for_children", "pid_ns_for_children"),
    ] {
        let ptr = if let Some(p) = proxy.value {
            observe(r, "nsproxy", field, |r| r.ptr(p, "nsproxy", field))
        } else {
            Observed {
                value: None,
                state: proxy.state.clone(),
                reasons: proxy.reasons.clone(),
                evidence: proxy.evidence.clone(),
            }
        };
        result.insert(kind.into(), resolve_pointer(r, kind, ptr));
    }
    let user = observe(r, "task_struct", "cred.user_ns", |r| {
        let cred = r.ptr(task, "task_struct", "cred")?;
        r.ptr(cred, "cred", "user_ns")
    });
    result.insert("user".into(), resolve_pointer(r, "user", user));
    result
}
pub fn resolve_pointer<M: IsolationMemory + ?Sized>(
    r: &mut BoundedReader<'_, M>,
    kind: &str,
    p: Observed<u64>,
) -> Observed<NamespaceIdentity> {
    if let Some(address) = p.value {
        let mut value = namespace_identity(r, kind, address);
        value.evidence.splice(0..0, p.evidence);
        value
    } else {
        Observed {
            value: None,
            state: p.state,
            reasons: p.reasons,
            evidence: p.evidence,
        }
    }
}
