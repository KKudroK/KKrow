//! Bounded mount graph and structural path recovery. No inode or string joins.
use super::reader::{observe, BoundedReader, IsolationMemory, ReadFailure};
use rrudrok_core::{
    control_socket::CaptureScope,
    isolation::{
        scoped_id, HostReference, IsolationOptions, MountRecord, Observed, PathIdentity,
        TaskIsolationRecord,
    },
};
use std::collections::{BTreeMap, BTreeSet};
pub fn observation<T>(r: Result<T, ReadFailure>) -> Observed<T> {
    match r {
        Ok(v) => Observed::observed(v),
        Err(ReadFailure::Unsupported(e)) => Observed::unsupported(e),
        Err(ReadFailure::Unavailable(e)) => Observed::unavailable(e),
        Err(ReadFailure::Inconsistent(e)) => Observed {
            state: "inconsistent".into(),
            reasons: vec![e],
            ..Default::default()
        },
        Err(ReadFailure::BudgetExceeded) => Observed {
            state: "budget_exceeded".into(),
            reasons: vec!["read_or_walk_budget_exceeded".into()],
            ..Default::default()
        },
    }
}
pub fn read_path<M: IsolationMemory + ?Sized>(
    r: &mut BoundedReader<'_, M>,
    base: u64,
    ty: &str,
    field: &str,
) -> Observed<PathIdentity> {
    observe(r, ty, field, |r| {
        let a = r.address(base, ty, field)?;
        Ok(PathIdentity {
            mnt: r.ptr(a, "path", "mnt")?,
            dentry: r.ptr(a, "path", "dentry")?,
        })
    })
}
pub fn resolve_path<M: IsolationMemory + ?Sized>(
    r: &mut BoundedReader<'_, M>,
    path: &PathIdentity,
    root: &PathIdentity,
    limit: usize,
) -> Observed<String> {
    observe(r, "path", "mount_dentry_ancestry", |r| {
        let mut cur = path.clone();
        let mut names = Vec::new();
        let mut seen = BTreeSet::new();
        let mo = r.offset("mount", "mnt")?;
        for _ in 0..limit {
            if cur == *root {
                names.reverse();
                return Ok(format!("/{}", names.join("/")));
            }
            if !seen.insert((cur.mnt, cur.dentry)) {
                return Err(ReadFailure::Inconsistent("path_cycle".into()));
            }
            let mr = r.ptr(cur.mnt, "vfsmount", "mnt_root")?;
            if cur.dentry == mr {
                let m = cur
                    .mnt
                    .checked_sub(mo)
                    .ok_or_else(|| ReadFailure::Inconsistent("mount_underflow".into()))?;
                let parent = r.ptr(m, "mount", "mnt_parent")?;
                if parent == m {
                    return Err(ReadFailure::Unavailable(
                        "not_reachable_from_current_root".into(),
                    ));
                }
                cur = PathIdentity {
                    mnt: parent
                        .checked_add(mo)
                        .ok_or_else(|| ReadFailure::Inconsistent("mount_overflow".into()))?,
                    dentry: r.ptr(m, "mount", "mnt_mountpoint")?,
                };
                continue;
            }
            let q = r.address(cur.dentry, "dentry", "d_name")?;
            let n = r.field_u32(q, "qstr", "len")? as usize;
            if n > 4096 {
                return Err(ReadFailure::Inconsistent("dentry_name_too_long".into()));
            }
            let p = r.ptr(q, "qstr", "name")?;
            let bytes = r.bytes(p, n)?;
            let name = bytes
                .iter()
                .map(|b| {
                    if b.is_ascii_graphic() && *b != b'\\' {
                        (*b as char).to_string()
                    } else {
                        format!("\\x{b:02x}")
                    }
                })
                .collect::<String>();
            names.push(name);
            let parent = r.ptr(cur.dentry, "dentry", "d_parent")?;
            if parent == cur.dentry {
                return Err(ReadFailure::Unavailable(
                    "not_reachable_from_current_root".into(),
                ));
            }
            cur.dentry = parent;
        }
        Err(ReadFailure::BudgetExceeded)
    })
}
pub fn collect_mounts<M: IsolationMemory + ?Sized>(
    r: &mut BoundedReader<'_, M>,
    scope: &CaptureScope,
    namespace: u64,
    root: Option<&PathIdentity>,
    opts: &IsolationOptions,
) -> (Vec<MountRecord>, Vec<String>) {
    let mut out = Vec::new();
    let mut diagnostics = Vec::new();
    let first = match r.ptr(namespace, "mnt_namespace", "root") {
        Ok(v) => v,
        Err(e) => return (out, vec![format!("mount_root:{e:?}")]),
    };
    let mo = match r.offset("mount", "mnt") {
        Ok(v) => v,
        Err(e) => return (out, vec![format!("mount_layout:{e:?}")]),
    };
    let mut todo = vec![first];
    let mut seen = BTreeSet::new();
    while let Some(m) = todo.pop() {
        if !seen.insert(m) {
            diagnostics.push("mount_cycle_or_duplicate".into());
            continue;
        }
        if out.len() >= opts.max_mounts_per_namespace.min(opts.max_mounts) {
            diagnostics.push("mount_budget_exceeded".into());
            break;
        }
        let Some(v) = m.checked_add(mo) else {
            diagnostics.push("mount_overflow".into());
            continue;
        };
        let d = observe(r, "vfsmount", "mnt_root", |r| {
            r.ptr(v, "vfsmount", "mnt_root")
        });
        let sb = observe(r, "vfsmount", "mnt_sb", |r| r.ptr(v, "vfsmount", "mnt_sb"));
        let mut rec = MountRecord {
            id: scoped_id("isolation:mount", scope, &(namespace, m)),
            scope: scope.clone(),
            namespace_address: namespace,
            mount_address: m,
            vfsmount: v,
            root_dentry: d.clone(),
            superblock: sb.clone(),
            parent: observe(r, "mount", "mnt_parent", |r| {
                r.ptr(m, "mount", "mnt_parent")
            }),
            mountpoint: observe(r, "mount", "mnt_mountpoint", |r| {
                r.ptr(m, "mount", "mnt_mountpoint")
            }),
            flags: observe(r, "vfsmount", "mnt_flags", |r| {
                r.field_u32(v, "vfsmount", "mnt_flags").map(u64::from)
            }),
            superblock_flags: sb
                .value
                .map(|s| {
                    observe(r, "super_block", "s_flags", |r| {
                        r.field_u64(s, "super_block", "s_flags")
                    })
                })
                .unwrap_or_default(),
            ..Default::default()
        };
        for f in [
            "mnt_group_id",
            "mnt_master",
            "mnt_share",
            "mnt_slave_list",
            "mnt_slave",
        ] {
            let value = observe(r, "mount", f, |r| {
                if f == "mnt_group_id" {
                    r.field_u32(m, "mount", f).map(u64::from)
                } else {
                    r.field_u64(m, "mount", f)
                }
            });
            rec.propagation.insert(f.into(), value);
        }
        out.push(rec);
        let children = (|| {
            let head = r.address(m, "mount", "mnt_mounts")?;
            let childoff = r.offset("mount", "mnt_child")?;
            let mut link = r.u64(head)?;
            let mut links = BTreeSet::new();
            while link != head {
                if links.len() >= opts.max_mounts_per_namespace || !links.insert(link) {
                    return Err(ReadFailure::BudgetExceeded);
                }
                let child = link
                    .checked_sub(childoff)
                    .ok_or_else(|| ReadFailure::Inconsistent("mount_child_underflow".into()))?;
                todo.push(child);
                link = r.u64(link)?;
            }
            Ok(())
        })();
        if let Err(e) = children {
            diagnostics.push(format!("mount_children:{e:?}"));
        }
    }
    if !diagnostics.is_empty() {
        for mount in &mut out {
            mount
                .reasons
                .push("namespace_mount_graph_incomplete".into());
        }
    }
    if let Some(root) = root {
        let graph = out.clone();
        for mount in &mut out {
            if let Some(dentry) = mount.root_dentry.value {
                mount.container_path = resolve_current_path(
                    r,
                    &PathIdentity {
                        mnt: mount.vfsmount,
                        dentry,
                    },
                    root,
                    &graph,
                    opts.max_path_depth,
                );
            }
        }
    }
    (out, diagnostics)
}
/// Upward ancestry alone also describes hidden lower objects. Require the
/// corresponding mount route to be visible, rejecting unresolved sibling stacks.
fn visible_in_graph<M: IsolationMemory + ?Sized>(
    r: &mut BoundedReader<'_, M>,
    path: &PathIdentity,
    root: &PathIdentity,
    children: &BTreeMap<(u64, u64), Vec<u64>>,
    limit: usize,
) -> Result<(), ReadFailure> {
    let mo = r.offset("mount", "mnt")?;
    let mut cur = path.clone();
    let mut entered_mount = None;
    let mut seen = BTreeSet::new();
    for _ in 0..limit {
        if !seen.insert((cur.mnt, cur.dentry)) {
            return Err(ReadFailure::Inconsistent("path_cycle".into()));
        }
        let mount = cur
            .mnt
            .checked_sub(mo)
            .ok_or_else(|| ReadFailure::Inconsistent("mount_underflow".into()))?;
        let covering = children
            .get(&(mount, cur.dentry))
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        if covering.len() > 1 {
            return Err(ReadFailure::Inconsistent("ambiguous_mount_stack".into()));
        }
        match entered_mount {
            Some(child) if covering != [child] => {
                return Err(ReadFailure::Unavailable(
                    "mount_attachment_not_in_namespace_graph".into(),
                ))
            }
            None if !covering.is_empty() => {
                return Err(ReadFailure::Unavailable("hidden_by_current_mount".into()))
            }
            _ => {}
        }
        if cur == *root {
            return Ok(());
        }
        if r.ptr(cur.mnt, "vfsmount", "mnt_root")? == cur.dentry {
            let parent = r.ptr(mount, "mount", "mnt_parent")?;
            if parent == mount {
                return Err(ReadFailure::Unavailable(
                    "not_reachable_from_current_root".into(),
                ));
            }
            cur = PathIdentity {
                mnt: parent
                    .checked_add(mo)
                    .ok_or_else(|| ReadFailure::Inconsistent("mount_overflow".into()))?,
                dentry: r.ptr(mount, "mount", "mnt_mountpoint")?,
            };
            entered_mount = Some(mount);
        } else {
            let parent = r.ptr(cur.dentry, "dentry", "d_parent")?;
            if parent == cur.dentry {
                return Err(ReadFailure::Unavailable(
                    "not_reachable_from_current_root".into(),
                ));
            }
            cur.dentry = parent;
            entered_mount = None;
        }
    }
    Err(ReadFailure::BudgetExceeded)
}
type MountChildren = BTreeMap<(u64, u64), Vec<u64>>;
fn mount_children<M: IsolationMemory + ?Sized>(
    r: &mut BoundedReader<'_, M>,
    mounts: &[MountRecord],
) -> Result<MountChildren, ReadFailure> {
    if mounts.is_empty()
        || mounts.iter().any(|m| {
            m.reasons
                .iter()
                .any(|reason| reason == "namespace_mount_graph_incomplete")
        })
    {
        return Err(ReadFailure::Unavailable(
            "namespace_mount_graph_incomplete".into(),
        ));
    }
    let mo = r.offset("mount", "mnt")?;
    let mut children: MountChildren = BTreeMap::new();
    for m in mounts {
        let mount = m
            .vfsmount
            .checked_sub(mo)
            .ok_or_else(|| ReadFailure::Inconsistent("mount_underflow".into()))?;
        let parent = r.ptr(mount, "mount", "mnt_parent")?;
        if parent != mount {
            let point = r.ptr(mount, "mount", "mnt_mountpoint")?;
            children.entry((parent, point)).or_default().push(mount);
        }
    }
    Ok(children)
}
/// Only a path visible through this complete namespace graph is a current path.
/// An open FD can retain the object even when this observation is unavailable.
pub fn resolve_current_path<M: IsolationMemory + ?Sized>(
    r: &mut BoundedReader<'_, M>,
    path: &PathIdentity,
    root: &PathIdentity,
    mounts: &[MountRecord],
    limit: usize,
) -> Observed<String> {
    let mut result = resolve_path(r, path, root, limit);
    if result.value.is_none() {
        return result;
    }
    let visibility = observe(r, "path", "current_mount_visibility", |r| {
        let children = mount_children(r, mounts)?;
        if !mounts.iter().any(|m| m.vfsmount == path.mnt)
            || !mounts.iter().any(|m| m.vfsmount == root.mnt)
        {
            return Err(ReadFailure::Unavailable(
                "path_mount_not_in_namespace_graph".into(),
            ));
        }
        visible_in_graph(r, path, root, &children, limit)
    });
    result.evidence.extend(visibility.evidence);
    if visibility.value.is_none() {
        result.value = None;
        result.state = visibility.state;
        result.reasons.extend(visibility.reasons);
    }
    result
}
/// A current host alias requires the same dentry and a visible mount route.
pub fn host_aliases<M: IsolationMemory + ?Sized>(
    r: &mut BoundedReader<'_, M>,
    dentry: u64,
    host_root: &PathIdentity,
    host_mounts: &[MountRecord],
    limit: usize,
) -> Vec<String> {
    let Ok(children) = mount_children(r, host_mounts) else {
        return vec![];
    };
    let mut paths = BTreeSet::new();
    for m in host_mounts {
        let p = PathIdentity {
            mnt: m.vfsmount,
            dentry,
        };
        if visible_in_graph(r, &p, host_root, &children, limit).is_ok() {
            if let Some(s) = resolve_path(r, &p, host_root, limit).value {
                paths.insert(s);
            }
        }
    }
    paths.into_iter().collect()
}
pub fn scan_mounts_and_access<M: IsolationMemory + ?Sized>(
    r: &mut BoundedReader<'_, M>,
    scope: &CaptureScope,
    host: &HostReference,
    tasks: &[TaskIsolationRecord],
    opts: &IsolationOptions,
) -> (
    Vec<MountRecord>,
    Vec<rrudrok_core::isolation::HostAccessRecord>,
    Vec<String>,
) {
    let mut all = Vec::new();
    let mut diag = Vec::new();
    let mut by_ns = BTreeMap::new();
    let host_ns = host
        .namespaces
        .get("pid1_mount")
        .or_else(|| host.namespaces.get("mount"))
        .filter(|_| host.scope == *scope)
        .and_then(|n| n.value.as_ref())
        .map(|n| n.address);
    if let Some(ns) = host_ns {
        let (ms, ds) = collect_mounts(r, scope, ns, host.root.value.as_ref(), opts);
        let graph_complete = ds.is_empty();
        diag.extend(ds);
        by_ns.insert(ns, ms.clone());
        all.extend(ms);
        if !graph_complete {
            diag.push("host_mount_graph_incomplete; current host aliases unavailable".into());
        }
    }
    let hosts = if diag.is_empty() { all.clone() } else { vec![] };
    for m in &mut all {
        if let (Some(d), Some(root)) = (m.root_dentry.value, host.root.value.as_ref()) {
            m.host_paths = host_aliases(r, d, root, &hosts, opts.max_path_depth);
            if m.host_paths.is_empty() {
                m.reasons
                    .push("current_host_alias_unresolved_or_not_visible".into());
            }
        }
    }
    for t in tasks {
        if t.scope != *scope {
            continue;
        }
        if let Some(ns) = t
            .namespaces
            .get("mount")
            .and_then(|n| n.value.as_ref())
            .map(|n| n.address)
        {
            if by_ns.contains_key(&ns) {
                continue;
            }
            if all.len() >= opts.max_mounts {
                diag.push("global_mount_budget_exceeded".into());
                break;
            }
            let mut limited = opts.clone();
            limited.max_mounts_per_namespace = limited
                .max_mounts_per_namespace
                .min(opts.max_mounts - all.len());
            let (mut ms, ds) = collect_mounts(r, scope, ns, t.root.value.as_ref(), &limited);
            diag.extend(ds);
            for m in &mut ms {
                if let (Some(d), Some(root)) = (m.root_dentry.value, host.root.value.as_ref()) {
                    m.host_paths = host_aliases(r, d, root, &hosts, opts.max_path_depth);
                    if m.host_paths.is_empty() {
                        m.reasons
                            .push("current_host_alias_unresolved_or_not_visible".into());
                    }
                }
            }
            by_ns.insert(ns, ms.clone());
            all.extend(ms);
        }
    }
    let (accesses, access_diagnostics) =
        super::host_access::collect_accesses_detailed(r, scope, host, tasks, &all, &hosts, opts);
    diag.extend(access_diagnostics);
    if host.root.value.is_none() {
        diag.push("host_root_unavailable; host mappings incomplete".into());
    }
    if tasks
        .iter()
        .any(|t| t.files.value.is_none() || t.root.value.is_none())
    {
        diag.push("task_files_or_root_unavailable".into());
    }
    if all.iter().any(|m| {
        m.root_dentry.value.is_none() || m.flags.value.is_none() || m.superblock.value.is_none()
    }) {
        diag.push("mount_fields_partial".into());
    }
    if accesses.iter().any(|a| {
        a.fd.is_some()
            && (a.fd_flags.value.is_none()
                || a.path.value.is_none()
                || a.reasons
                    .iter()
                    .any(|s| s.starts_with("fd_slot:") || s.starts_with("fd_table")))
    }) {
        diag.push("fd_fields_or_table_partial".into());
    }
    (all, accesses, diag)
}
