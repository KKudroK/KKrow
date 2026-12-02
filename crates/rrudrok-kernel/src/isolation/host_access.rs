//! Held descriptors are references, never evidence of completed IO or an opener.
use super::{
    mounts::{host_aliases, read_path, resolve_current_path},
    reader::{observe, BoundedReader, IsolationMemory},
};
use rrudrok_core::{control_socket::CaptureScope, isolation::*};
use std::collections::{BTreeMap, BTreeSet, HashMap};
type FdTable = (Vec<(i64, u64)>, Vec<String>);
type PathCacheKey = (Option<u64>, u64, u64, u64, u64);
pub fn fd_access(flags: u64) -> &'static str {
    if flags & 0x200000 != 0 {
        "path_only"
    } else {
        match flags & 3 {
            0 => "read",
            1 => "write",
            2 => "read_write",
            _ => "unknown",
        }
    }
}
fn filesystem<M: IsolationMemory + ?Sized>(
    r: &mut BoundedReader<'_, M>,
    inode: u64,
) -> Observed<String> {
    observe(r, "inode", "i_sb.filesystem", |r| {
        let sb = r.ptr(inode, "inode", "i_sb")?;
        let ty = r.ptr(sb, "super_block", "s_type")?;
        let p = r.ptr(ty, "file_system_type", "name")?;
        let mut b = Vec::new();
        for i in 0..64 {
            let c = r.bytes(p + i, 1)?[0];
            if c == 0 {
                return Ok(String::from_utf8_lossy(&b).into_owned());
            }
            b.push(c);
        }
        Err(super::reader::ReadFailure::BudgetExceeded)
    })
}
pub fn collect_accesses_detailed<M: IsolationMemory + ?Sized>(
    r: &mut BoundedReader<'_, M>,
    scope: &CaptureScope,
    host: &HostReference,
    tasks: &[TaskIsolationRecord],
    mounts: &[MountRecord],
    hosts: &[MountRecord],
    opts: &IsolationOptions,
) -> (Vec<HostAccessRecord>, Vec<String>) {
    let mut out = Vec::new();
    let mut tables: BTreeMap<u64, FdTable> = BTreeMap::new();
    let mut diagnostics = Vec::new();
    let mut unique_files = BTreeSet::new();
    let mut container_path_cache: HashMap<PathCacheKey, Observed<String>> = HashMap::new();
    let mo = r.offset("mount", "mnt").ok();
    for t in tasks {
        if t.scope != *scope {
            continue;
        }
        let ns = t
            .namespaces
            .get("mount")
            .and_then(|v| v.value.as_ref())
            .map(|v| v.address);
        let namespace_mounts: Vec<_> = mounts
            .iter()
            .filter(|m| Some(m.namespace_address) == ns && m.scope == *scope)
            .cloned()
            .collect();
        for m in mounts
            .iter()
            .filter(|m| Some(m.namespace_address) == ns && !m.host_paths.is_empty())
        {
            let fs = m.superblock.value.and_then(|sb| {
                let x = (|| {
                    let ty = r.ptr(sb, "super_block", "s_type")?;
                    let p = r.ptr(ty, "file_system_type", "name")?;
                    r.bytes(p, 7)
                })();
                x.ok()
            });
            if fs.as_deref().is_some_and(|b| b.starts_with(b"overlay")) {
                continue;
            }
            let container_path = match (m.root_dentry.value, t.root.value.as_ref()) {
                (Some(dentry), Some(root)) => {
                    let key = (ns, m.vfsmount, dentry, root.mnt, root.dentry);
                    container_path_cache
                        .entry(key)
                        .or_insert_with(|| {
                            resolve_current_path(
                                r,
                                &PathIdentity {
                                    mnt: m.vfsmount,
                                    dentry,
                                },
                                root,
                                &namespace_mounts,
                                opts.max_path_depth,
                            )
                        })
                        .clone()
                }
                _ => Observed::unavailable("task_root_or_mount_root_missing"),
            };
            if container_path.value.is_none() {
                diagnostics.push(format!(
                    "mounted_mapping_outside_or_unresolved_task_root:{}:{}",
                    t.id, m.mount_address
                ));
                continue;
            }
            out.push(HostAccessRecord {
                id: scoped_id("host-access", scope, &(&t.id, m.mount_address, "mount")),
                scope: scope.clone(),
                task_id: t.id.clone(),
                resource_kind: "mapped_mount".into(),
                container_path,
                host_paths: m.host_paths.clone(),
                mount_address: Some(m.mount_address),
                mount_flags: m.flags.clone(),
                superblock_flags: m.superblock_flags.clone(),
                facts: vec!["host_path_mapped".into()],
                reasons: vec![
                    "mount_mapping_is_not_kubernetes_hostpath_declaration".into(),
                    "completed_io_not_observed".into(),
                ],
                ..Default::default()
            });
        }
        let Some(files) = t.files.value else {
            continue;
        };
        let (entries, table_reasons) = tables
            .entry(files)
            .or_insert_with(|| {
                let mut entries = Vec::new();
                let mut reasons = Vec::new();
                let read = (|| {
                    let fdt = r.ptr(files, "files_struct", "fdt")?;
                    let max = r.field_u32(fdt, "fdtable", "max_fds")? as usize;
                    let a = r.ptr(fdt, "fdtable", "fd")?;
                    if max > opts.max_fds_per_table {
                        reasons.push("fd_table_budget_exceeded".into());
                    }
                    for fd in 0..max.min(opts.max_fds_per_table) {
                        let Some(slot) = a.checked_add(fd as u64 * 8) else {
                            break;
                        };
                        match r.u64(slot) {
                            Ok(0) => {}
                            Ok(file) => {
                                if !unique_files.contains(&file)
                                    && unique_files.len() >= opts.max_files
                                {
                                    reasons.push("global_file_budget_exceeded".into());
                                    break;
                                }
                                unique_files.insert(file);
                                entries.push((fd as i64, file));
                            }
                            Err(e) => {
                                reasons.push(format!("fd_slot:{fd}:{e:?}"));
                                break;
                            }
                        }
                    }
                    Ok::<(), super::reader::ReadFailure>(())
                })();
                if let Err(e) = read {
                    reasons.push(format!("fd_table:{e:?}"));
                }
                (entries, reasons)
            })
            .clone();
        diagnostics.extend(table_reasons.iter().cloned());
        for (fd, file) in entries {
            let path = read_path(r, file, "file", "f_path");
            let flags = observe(r, "file", "f_flags", |r| {
                r.field_u32(file, "file", "f_flags").map(u64::from)
            });
            let mode = observe(r, "file", "f_mode", |r| {
                r.field_u32(file, "file", "f_mode").map(u64::from)
            });
            let inode = r.ptr(file, "file", "f_inode").ok();
            let m = path
                .value
                .as_ref()
                .and_then(|p| mounts.iter().find(|m| m.vfsmount == p.mnt));
            let mut rec = HostAccessRecord {
                id: scoped_id("host-access", scope, &(&t.id, fd, file)),
                scope: scope.clone(),
                task_id: t.id.clone(),
                fd: Some(fd),
                file: Some(file),
                inode,
                fd_flags: flags.clone(),
                fd_mode: mode,
                path: path.clone(),
                mount_address: path
                    .value
                    .as_ref()
                    .and_then(|p| mo.and_then(|o| p.mnt.checked_sub(o))),
                facts: vec!["fd_held".into()],
                reasons: vec!["opener_unknown".into(), "completed_io_not_observed".into()],
                resource_kind: "held_file".into(),
                ..Default::default()
            };
            rec.reasons.extend(table_reasons.clone());
            if let Some(v) = flags.value {
                rec.facts.push(format!("fd_access_mode:{}", fd_access(v)));
            }
            if let Some(m) = m {
                rec.mount_flags = m.flags.clone();
                rec.superblock_flags = m.superblock_flags.clone();
            }
            if let (Some(p), Some(root)) = (path.value.as_ref(), t.root.value.as_ref()) {
                let key = (ns, p.mnt, p.dentry, root.mnt, root.dentry);
                rec.container_path = container_path_cache
                    .entry(key)
                    .or_insert_with(|| {
                        resolve_current_path(r, p, root, &namespace_mounts, opts.max_path_depth)
                    })
                    .clone();
                if rec
                    .container_path
                    .reasons
                    .iter()
                    .any(|reason| reason == "not_reachable_from_current_root")
                {
                    rec.facts.push("fd_reference_outside_current_root".into());
                }
                if rec.container_path.value.is_none() {
                    rec.reasons.extend(rec.container_path.reasons.clone());
                    rec.reasons
                        .push("path_unresolved_or_not_reachable_from_current_root".into());
                }
            }
            if let (Some(p), Some(root)) = (
                path.value.as_ref(),
                host.root.value.as_ref().filter(|_| host.scope == *scope),
            ) {
                rec.host_paths = host_aliases(r, p.dentry, root, hosts, opts.max_path_depth);
                if !rec.host_paths.is_empty() {
                    rec.facts.push(
                        if rec.container_path.value.is_some() {
                            "host_path_mapped"
                        } else {
                            "host_object_alias_observed"
                        }
                        .into(),
                    );
                }
            }
            if let Some(i) = inode {
                rec.filesystem = filesystem(r, i);
                if rec.filesystem.value.as_deref() == Some("overlay") {
                    rec.resource_kind = "container_filesystem_reference".into();
                    rec.facts.retain(|f| f != "host_path_mapped");
                    rec.facts.push("filesystem_origin_observed".into());
                    rec.reasons.push(
                        "overlay_alias_is_filesystem_origin_not_sensitive_host_mapping".into(),
                    );
                }
                rec.inode_mode = observe(r, "inode", "i_mode", |r| {
                    let a = r.address(i, "inode", "i_mode")?;
                    let b = r.bytes(a, 2)?;
                    Ok(u16::from_le_bytes([b[0], b[1]]) as u32)
                });
                if let Some(mode) = rec.inode_mode.value {
                    match mode & 0xf000 {
                        0x2000 | 0x6000 => {
                            rec.resource_kind = "device_node".into();
                            let dev = observe(r, "inode", "i_rdev", |r| {
                                r.field_u32(i, "inode", "i_rdev")
                            });
                            rec.device_major = Observed {
                                value: dev.value.map(|d| d >> 20),
                                state: dev.state.clone(),
                                reasons: dev.reasons.clone(),
                                evidence: dev.evidence.clone(),
                            };
                            rec.device_minor = Observed {
                                value: dev.value.map(|d| d & 0xfffff),
                                state: dev.state,
                                reasons: dev.reasons,
                                evidence: dev.evidence,
                            };
                            rec.reasons
                                .push("device_policy_authorization_unknown".into());
                        }
                        0xc000 => {
                            rec.resource_kind = "socket".into();
                            let socket =
                                observe(r, "file", "private_data.socket_attachment", |r| {
                                    let socket = r.ptr(file, "file", "private_data")?;
                                    if r.ptr(socket, "socket", "file")? != file {
                                        return Err(super::reader::ReadFailure::Inconsistent(
                                            "socket_file_backlink_mismatch".into(),
                                        ));
                                    }
                                    r.ptr(socket, "socket", "sk")
                                });
                            rec.sk = socket.value;
                            rec.reasons.extend(
                                socket
                                    .reasons
                                    .iter()
                                    .map(|reason| format!("socket_attachment:{reason}")),
                            );
                            rec.socket_attachment = socket;
                        }
                        _ => {}
                    }
                }
                if rec.filesystem.value.as_deref() == Some("nsfs") {
                    rec.resource_kind = "namespace_handle".into();
                    let (kind, target) = namespace_attachment(r, i);
                    rec.namespace_kind = kind;
                    rec.namespace_target = target;
                    rec.reasons.push("setns_not_observed".into());
                }
            }
            if rec.host_paths.is_empty() {
                rec.reasons.push("host_mapping_not_established".into());
            }
            out.push(rec);
        }
    }
    (out, diagnostics)
}
/// Called only after an inode's filesystem is verified as nsfs. i_private is
/// ns_common; ops.type and the matching embedded ns field identify the object.
pub fn namespace_attachment<M: IsolationMemory + ?Sized>(
    r: &mut BoundedReader<'_, M>,
    inode: u64,
) -> (Observed<String>, Observed<NamespaceIdentity>) {
    let result = observe(r, "inode", "i_private.namespace_attachment", |r| {
        let common = r.ptr(inode, "inode", "i_private")?;
        let ops = r.ptr(common, "ns_common", "ops")?;
        let ty = r.field_u32(ops, "proc_ns_operations", "type")?;
        let (kind, structure) = match ty {
            0x20000 => ("mount", "mnt_namespace"),
            0x20000000 => ("pid", "pid_namespace"),
            0x40000000 => ("network", "net"),
            0x10000000 => ("user", "user_namespace"),
            0x8000000 => ("ipc", "ipc_namespace"),
            0x4000000 => ("uts", "uts_namespace"),
            _ => {
                return Err(super::reader::ReadFailure::Unsupported(format!(
                    "namespace_type:{ty:#x}"
                )))
            }
        };
        let offset = r.offset(structure, "ns")?;
        let address = common.checked_sub(offset).ok_or_else(|| {
            super::reader::ReadFailure::Inconsistent("ns_common_underflow".into())
        })?;
        let inum = r.field_u32(common, "ns_common", "inum")?;
        Ok((
            kind.to_string(),
            NamespaceIdentity {
                address,
                inum: Some(inum as u64),
                owner_userns: None,
            },
        ))
    });
    let kind = Observed {
        value: result.value.as_ref().map(|(kind, _)| kind.clone()),
        state: result.state.clone(),
        reasons: result.reasons.clone(),
        evidence: result.evidence.clone(),
    };
    let target = Observed {
        value: result.value.map(|(_, target)| target),
        state: result.state,
        reasons: result.reasons,
        evidence: result.evidence,
    };
    (kind, target)
}

pub fn collect_accesses<M: IsolationMemory + ?Sized>(
    r: &mut BoundedReader<'_, M>,
    scope: &CaptureScope,
    host: &HostReference,
    tasks: &[TaskIsolationRecord],
    mounts: &[MountRecord],
    hosts: &[MountRecord],
    opts: &IsolationOptions,
) -> Vec<HostAccessRecord> {
    collect_accesses_detailed(r, scope, host, tasks, mounts, hosts, opts).0
}
