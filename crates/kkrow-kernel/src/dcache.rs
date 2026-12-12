use crate::page_cache::{recover_file_bytes, FileExtent, XArrayHelper};
use crate::processes::{is_kvaddr, resolve_dentry_path};
use crate::slab::VfsResidualRecord;
use anyhow::{Context, Result};
use kkrow_core::linux::LinuxKernel;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashSet};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DcacheFileRecord {
    pub file_id: String,
    pub path: String,
    pub fs_type: String,
    pub inode_address: String,
    pub inode_number: String,
    pub size_bytes: i64,
    pub cached_pages: i64,
    pub cached_bytes: i64,
    pub unlinked: i64,
    pub status: String,
    pub extents: Vec<FileExtent>,
    pub issues: Vec<String>,
}

#[derive(Default)]
pub struct DcacheScanResult {
    pub files: Vec<DcacheFileRecord>,
    pub residuals: Vec<VfsResidualRecord>,
    pub overlay_upper_dirs: BTreeSet<String>,
    pub dcache_scanned: bool,
}

// Split at the first snapshot ID. A nested snapshot-shaped path inside a
// container file is still part of that first snapshot.
fn overlay_layer_layout(path: &str) -> Option<(&str, &str)> {
    if path.starts_with("/var/lib/containerd/")
        || path.starts_with("/var/lib/rancher/k3s/agent/containerd/")
    {
        Some((path.split_once("/snapshots/")?.1, "fs"))
    } else {
        Some((
            path.strip_prefix("/var/lib/docker/overlay2/")
                .or_else(|| path.strip_prefix("/var/lib/containers/storage/overlay/"))?,
            "diff",
        ))
    }
}

fn split_overlay_root(path: &str) -> Option<(&str, &str)> {
    let (layer, root_dir) = overlay_layer_layout(path)?;
    let (id, contents) = layer.split_once('/')?;
    let relative = contents.strip_prefix(root_dir)?;
    if matches!(id, "" | "." | "..") || !(relative.is_empty() || relative.starts_with('/')) {
        return None;
    }
    Some((&path[..path.len() - relative.len()], relative))
}

/// Whether this host directory is exactly a supported runtime's snapshot root.
pub fn is_overlay_snapshot_dir(dir: &str) -> bool {
    matches!(split_overlay_root(dir.trim_end_matches('/')), Some((_, "")))
}

/// Split a host file path into its snapshot root and slash-prefixed path inside the container.
pub fn extract_overlay_snapshot_path(path: &str) -> Option<(&str, &str)> {
    split_overlay_root(path).filter(|(_, relative)| !relative.is_empty())
}

/// Map an OverlayFS `work` directory path observed in kernel VFS inodes to its
/// sibling writable upperdir root path.
///
/// Active writable container snapshots maintain a `work` directory pinned in
/// `super_block.s_inodes` while mounted, whereas committed read-only image
/// layers (`lowerdir`) do not have a `work` directory:
/// - containerd (`kubeadm`, `k3s`): `.../snapshots/<id>/work[/work]` -> `.../snapshots/<id>/fs`
/// - Docker `overlay2`: `.../overlay2/<id>/work[/work]` -> `.../overlay2/<id>/diff`
/// - CRI-O / Podman: `.../overlay/<id>/work[/work]` -> `.../overlay/<id>/diff`
pub fn overlay_upper_dir_from_work_path(work_path: &str) -> Option<String> {
    let trimmed = work_path.trim_end_matches('/');
    ["/work/work", "/work"].into_iter().find_map(|suffix| {
        let parent = trimmed.strip_suffix(suffix)?;
        let (id, root_dir) = overlay_layer_layout(parent)?;
        (!matches!(id, "" | "." | "..") && !id.contains('/'))
            .then(|| format!("{parent}/{root_dir}"))
    })
}

// A sparse capture can interrupt the superblock inode list while a live FD still
// points directly to a retained regular tmpfs file. Use the same page-cache walker.
pub(crate) fn add_open_tmpfs(
    kernel: &LinuxKernel,
    fds: &[crate::processes::KernelFdRecord],
    files: &mut Vec<DcacheFileRecord>,
) -> Result<()> {
    let helper = XArrayHelper::new(kernel)?;
    let offset = |name| {
        kernel
            .isf
            .field_offset("inode", name)
            .with_context(|| format!("Missing inode.{name}"))
    };
    let (mode, size, mapping) = (offset("i_mode")?, offset("i_size")?, offset("i_mapping")?);
    let mut seen: HashSet<String> = files.iter().map(|f| f.inode_address.clone()).collect();
    for fd in fds {
        if fd.kind != "file"
            || fd.filesystem_magic != Some(0x01021994)
            || (!fd.path.starts_with('/') && !fd.path.starts_with("memfd:"))
            || fd.path == "/"
        {
            continue;
        }
        let (Some(address), Some(number), Some(map)) =
            (&fd.inode_address, &fd.inode_number, &fd.mapping_address)
        else {
            continue;
        };
        if !seen.insert(address.clone()) {
            continue;
        }
        let parse = |s: &str| {
            u64::from_str_radix(s.trim_start_matches("0x"), 16)
                .ok()
                .filter(|n| is_kvaddr(*n))
        };
        let (Some(inode), Some(map)) = (parse(address), parse(map)) else {
            continue;
        };
        if kernel
            .layer
            .read_u16(inode + mode)
            .ok()
            .map(|m| m & 0o170000)
            != Some(0o100000)
            || kernel.layer.read_u64(inode + mapping).ok() != Some(map)
        {
            continue;
        }
        let Some(len) = kernel
            .layer
            .read_u64(inode + size)
            .ok()
            .and_then(|n| i64::try_from(n).ok())
            .filter(|n| *n > 0)
        else {
            continue;
        };
        let walk = helper.walk_mapping(kernel, map, len);
        if walk.extents.is_empty() {
            continue;
        }
        files.push(DcacheFileRecord {
            file_id: (files.len() + 1).to_string(),
            path: fd.path.clone(),
            fs_type: "tmpfs".into(),
            inode_address: address.clone(),
            inode_number: number.clone(),
            size_bytes: len,
            cached_pages: walk.cached_pages,
            cached_bytes: walk.cached_bytes,
            unlinked: fd.unlinked.unwrap_or(0),
            status: if walk.issues.is_empty() {
                "cached"
            } else {
                "partial_cache"
            }
            .into(),
            extents: walk.extents,
            issues: walk.issues,
        });
    }
    Ok(())
}

pub fn scan_dcache_files(kernel: &LinuxKernel) -> Result<DcacheScanResult> {
    let sb_head_va = match kernel.symbol_va("super_blocks") {
        Some(va) => va,
        None => return Ok(DcacheScanResult::default()),
    };

    let field = |ty, name| kernel.isf.field_offset(ty, name);
    let (Some(s_list_off), Some(s_inodes_off), Some(i_sb_list_off), Some(i_dentry_off)) = (
        field("super_block", "s_list"),
        field("super_block", "s_inodes"),
        field("inode", "i_sb_list"),
        field("inode", "i_dentry"),
    ) else {
        return Ok(DcacheScanResult::default());
    };
    let s_type_off = kernel.isf.field_offset("super_block", "s_type");
    let fst_name_off = kernel.isf.field_offset("file_system_type", "name");

    let i_ino_off = kernel.isf.field_offset("inode", "i_ino").unwrap_or(0);
    let i_mode_off = kernel.isf.field_offset("inode", "i_mode");
    let i_nlink_off = kernel.isf.field_offset("inode", "i_nlink");
    let i_size_off = kernel.isf.field_offset("inode", "i_size").unwrap_or(0);
    let i_mapping_off = kernel.isf.field_offset("inode", "i_mapping").unwrap_or(0);
    let d_alias_off = kernel
        .isf
        .nested_offset("dentry", "d_u.d_alias")
        .or_else(|| kernel.isf.field_offset("dentry", "d_alias"));
    let d_name_name_off = kernel.isf.nested_offset("dentry", "d_name.name");
    let d_lockref_count_off = kernel.isf.nested_offset("dentry", "d_lockref.count");
    let d_children_off = kernel.isf.field_offset("dentry", "d_children");
    let d_subdirs_off = kernel.isf.field_offset("dentry", "d_subdirs");
    // Retain recoverable regular files even if this layout cannot identify
    // upper directories. In that case absence of a work directory proves nothing.
    let work_layout = [
        i_mode_off,
        d_alias_off,
        d_name_name_off,
        kernel.isf.field_offset("dentry", "d_parent"),
        s_type_off,
        fst_name_off,
    ]
    .iter()
    .all(Option::is_some);
    let nrpages_off = kernel
        .isf
        .field_offset("address_space", "nrpages")
        .unwrap_or(0);

    let xa_helper = XArrayHelper::new(kernel);

    let mut files = Vec::new();
    let mut residuals = Vec::new();
    let mut overlay_upper_dirs = BTreeSet::new();
    let mut seen_sb = HashSet::new();
    let mut seen_inodes = HashSet::new();

    let mut cur_sb_list = match kernel.layer.read_u64(sb_head_va) {
        Ok(v) if is_kvaddr(v) => v,
        _ => return Ok(DcacheScanResult::default()),
    };

    // A readable empty list is also an observation. A missing list head
    // (including all unreadable s_inodes heads) supplies no negative evidence.
    let mut dcache_scanned = cur_sb_list == sb_head_va;
    for _ in 0..512 {
        if cur_sb_list == sb_head_va || !is_kvaddr(cur_sb_list) {
            break;
        }
        let sb_va = cur_sb_list.wrapping_sub(s_list_off);
        if !seen_sb.insert(sb_va) {
            break;
        }

        let fs_type = s_type_off
            .and_then(|o| kernel.layer.read_u64(sb_va + o).ok())
            .filter(|&v| is_kvaddr(v))
            .and_then(|st| kernel.layer.read_u64(st + fst_name_off?).ok())
            .filter(|&np| is_kvaddr(np))
            .and_then(|np| kernel.layer.read_cstring(np, 64).ok())
            .unwrap_or_default();

        let inodes_head = sb_va + s_inodes_off;
        if let Ok(mut cur_ino_list) = kernel.layer.read_u64(inodes_head) {
            dcache_scanned |= is_kvaddr(cur_ino_list);
            for _ in 0..262_144 {
                if cur_ino_list == inodes_head || !is_kvaddr(cur_ino_list) {
                    break;
                }
                let inode_va = cur_ino_list.wrapping_sub(i_sb_list_off);
                if !seen_inodes.insert(inode_va) {
                    break;
                }

                let i_mode = i_mode_off
                    .and_then(|o| kernel.layer.read_u16(inode_va + o).ok())
                    .unwrap_or(0);
                let file_type = i_mode & 0o170000;
                if file_type == 0o040000
                    && work_layout
                    && !fs_type.is_empty()
                    && fs_type != "overlay"
                {
                    let dentry_first = kernel.layer.read_u64(inode_va + i_dentry_off).unwrap_or(0);
                    if is_kvaddr(dentry_first) {
                        let dentry_va = dentry_first.wrapping_sub(d_alias_off.unwrap_or(0));
                        let is_work_leaf = d_name_name_off
                            .and_then(|o| kernel.layer.read_u64(dentry_va + o).ok())
                            .filter(|&np| is_kvaddr(np))
                            .and_then(|np| kernel.layer.read_cstring(np, 8).ok())
                            .is_some_and(|leaf| leaf == "work");
                        if is_work_leaf {
                            let dir_path =
                                crate::processes::underlying_dentry_path(kernel, dentry_va);
                            if let Some(upper_dir) = overlay_upper_dir_from_work_path(&dir_path) {
                                let nlink = i_nlink_off
                                    .and_then(|o| kernel.layer.read_u32(inode_va + o).ok());
                                let unlinked_dir = nlink == Some(0);
                                // Containerd creates an empty `snapshots/<id>/work` (nlink=2,
                                // unpinned, no `work/work` child) even for committed read-only
                                // image layers. The Linux kernel's overlayfs driver only creates
                                // `<workdir>/work` (raising `<workdir>` nlink to >= 3 and pinning
                                // the work dentries) when mounting a writable upperdir.
                                let is_inner_work =
                                    dir_path.trim_end_matches('/').ends_with("/work/work");
                                let has_subdir_nlink = nlink.is_some_and(|n| n >= 3);
                                let is_dentry_pinned = d_lockref_count_off
                                    .and_then(|o| kernel.layer.read_i32(dentry_va + o).ok())
                                    .is_some_and(|c| c > 0);
                                let has_children = d_children_off
                                    .and_then(|o| kernel.layer.read_u64(dentry_va + o).ok())
                                    .is_some_and(is_kvaddr)
                                    || d_subdirs_off.is_some_and(|o| {
                                        kernel
                                            .layer
                                            .read_u64(dentry_va + o)
                                            .ok()
                                            .is_some_and(|v| is_kvaddr(v) && v != dentry_va + o)
                                    });
                                if !unlinked_dir
                                    && (is_inner_work
                                        || has_subdir_nlink
                                        || is_dentry_pinned
                                        || has_children)
                                {
                                    overlay_upper_dirs.insert(upper_dir);
                                }
                            }
                        }
                    }
                    cur_ino_list = match kernel.layer.read_u64(cur_ino_list) {
                        Ok(v) if is_kvaddr(v) => v,
                        _ => break,
                    };
                    continue;
                }
                let is_reg = file_type == 0o100000;
                if !is_reg {
                    cur_ino_list = match kernel.layer.read_u64(cur_ino_list) {
                        Ok(v) if is_kvaddr(v) => v,
                        _ => break,
                    };
                    continue;
                }

                let i_ino = kernel.layer.read_u64(inode_va + i_ino_off).unwrap_or(0);
                let i_nlink = i_nlink_off
                    .and_then(|o| kernel.layer.read_u32(inode_va + o).ok())
                    .unwrap_or(1);
                let unlinked = if i_nlink == 0 { 1 } else { 0 };
                let i_size = kernel.layer.read_u64(inode_va + i_size_off).unwrap_or(0) as i64;
                let mapping_va = kernel.layer.read_u64(inode_va + i_mapping_off).unwrap_or(0);
                let nrpages = if is_kvaddr(mapping_va) {
                    kernel.layer.read_u64(mapping_va + nrpages_off).unwrap_or(0) as i64
                } else {
                    0
                };

                let dentry_first = kernel.layer.read_u64(inode_va + i_dentry_off).unwrap_or(0);
                let mut path = if is_kvaddr(dentry_first) {
                    let dentry_va = dentry_first.wrapping_sub(d_alias_off.unwrap_or(0));
                    resolve_dentry_path(kernel, dentry_va, None)
                } else {
                    String::new()
                };
                if path.is_empty() && unlinked == 1 && nrpages > 0 {
                    path = format!("[unlinked_inode_{i_ino}]");
                }

                let mut cached_pages = 0i64;
                let mut cached_bytes = 0i64;
                let mut extents = Vec::new();
                let mut issues = Vec::new();
                if is_kvaddr(mapping_va) && nrpages > 0 && files.len() < 262_144 {
                    match &xa_helper {
                        Ok(helper) => {
                            let walk = helper.walk_mapping(kernel, mapping_va, i_size);
                            cached_pages = walk.cached_pages;
                            cached_bytes = walk.cached_bytes;
                            extents = walk.extents;
                            issues = walk.issues;
                        }
                        Err(e) => issues.push(format!("unsupported_page_layout: {e}")),
                    }
                }

                let interesting_residual = unlinked == 1
                    || path.contains("memfd:")
                    || path.contains("/var/log/pods/")
                    || path.contains("/dev/shm/")
                    || path.contains("/io.containerd.runtime.v2.task/")
                    || path.contains("/overlayfs/")
                    || ((fs_type == "tmpfs" || fs_type == "ramfs")
                        && (nrpages > 0 || cached_pages > 0)
                        && !path.is_empty());

                if !path.is_empty() && path != "/" {
                    let file_id = (files.len() + 1).to_string();
                    let status = if !issues.is_empty() {
                        if extents.is_empty() {
                            "cache_unavailable"
                        } else {
                            "partial_cache"
                        }
                        .to_string()
                    } else if !extents.is_empty() {
                        "cached".to_string()
                    } else if nrpages > 0 {
                        "cached_metadata_only".to_string()
                    } else {
                        "metadata_only".to_string()
                    };

                    if interesting_residual && residuals.len() < 1024 {
                        let preview = if !extents.is_empty() && cached_bytes > 0 {
                            recover_file_bytes(
                                &kernel.case,
                                (i_size.max(0) as u64).min(2048),
                                &extents,
                            )
                            .ok()
                            .map(|b| {
                                let printable: String = b
                                    .iter()
                                    .take(200)
                                    .filter(|&&c| c.is_ascii_graphic() || c == b' ' || c == b'\n')
                                    .map(|&c| c as char)
                                    .collect();
                                printable.trim().to_string()
                            })
                            .filter(|s| !s.is_empty())
                        } else {
                            None
                        };
                        residuals.push(VfsResidualRecord {
                            inode_address: format!("{inode_va:#x}"),
                            fs_kind: if fs_type.is_empty() {
                                "superblock_inode".to_string()
                            } else {
                                fs_type.clone()
                            },
                            path: path.clone(),
                            vfs_state: if unlinked == 1 {
                                "unlinked".to_string()
                            } else {
                                "cached".to_string()
                            },
                            unlinked,
                            size_bytes: Some(i_size.max(0)),
                            cached_bytes: Some(cached_bytes),
                            preview_text: preview,
                        });
                    }

                    files.push(DcacheFileRecord {
                        file_id,
                        path,
                        fs_type: fs_type.clone(),
                        inode_address: format!("{inode_va:#x}"),
                        inode_number: i_ino.to_string(),
                        size_bytes: i_size.max(0),
                        cached_pages,
                        cached_bytes,
                        unlinked,
                        status,
                        extents,
                        issues,
                    });
                }

                cur_ino_list = match kernel.layer.read_u64(cur_ino_list) {
                    Ok(v) if is_kvaddr(v) => v,
                    _ => break,
                };
            }
        }

        cur_sb_list = match kernel.layer.read_u64(cur_sb_list) {
            Ok(v) if is_kvaddr(v) => v,
            _ => break,
        };
    }

    Ok(DcacheScanResult {
        dcache_scanned: dcache_scanned && work_layout,
        files,
        residuals,
        overlay_upper_dirs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_only_the_outer_runtime_snapshot_root() {
        for root in [
            "/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/97/fs",
            "/var/lib/rancher/k3s/agent/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/2/fs",
            "/var/lib/docker/overlay2/abcdef/diff",
            "/var/lib/containers/storage/overlay/abcdef/diff",
        ] {
            assert!(is_overlay_snapshot_dir(root));
            assert!(is_overlay_snapshot_dir(&format!("{root}/")));
            assert_eq!(extract_overlay_snapshot_path(root), None);
            for relative in ["/usr/local/bin/tool", "/snapshots/4/fs/bin/tool", "/dir/a "] {
                let path = format!("{root}{relative}");
                assert_eq!(extract_overlay_snapshot_path(&path), Some((root, relative)));
                assert!(!is_overlay_snapshot_dir(&path));
            }
        }
    }

    #[test]
    fn rejects_unrelated_roots_and_malformed_snapshot_ids() {
        for dir in [
            "/elsewhere/snapshots/1/fs",
            "/var/lib/containerd/snapshots//fs",
            "/var/lib/containerd/snapshots/id/nested/fs",
            "/var/lib/containerd/snapshots/id/fs_extra",
            "/var/lib/containerd/snapshots/id/work",
            "/var/lib/docker/overlay2/id/nested/diff",
            "/var/lib/docker/overlay2//diff",
            "/var/lib/docker/overlay2/id/merged",
            "/var/lib/containers/storage/overlay/../diff",
            "/var/lib/containers/storage/overlay/id/diffx",
        ] {
            assert!(!is_overlay_snapshot_dir(dir), "{dir}");
            assert_eq!(
                extract_overlay_snapshot_path(&format!("{dir}/bin/app")),
                None,
                "{dir}"
            );
        }
        assert!(overlay_upper_dir_from_work_path("/home/overlay/123/work").is_none());
        assert!(overlay_upper_dir_from_work_path(
            "/var/lib/containerd/snapshots/1/fs/snapshots/2/work"
        )
        .is_none());
    }

    #[test]
    fn maps_overlayfs_work_dirs_to_writable_upper_roots() {
        assert_eq!(
            overlay_upper_dir_from_work_path(
                "/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/134/work"
            )
            .as_deref(),
            Some("/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/134/fs")
        );
        assert_eq!(
            overlay_upper_dir_from_work_path(
                "/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/134/work/work"
            )
            .as_deref(),
            Some("/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/134/fs")
        );
        assert_eq!(
            overlay_upper_dir_from_work_path(
                "/var/lib/rancher/k3s/agent/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/42/work/"
            )
            .as_deref(),
            Some(
                "/var/lib/rancher/k3s/agent/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/42/fs"
            )
        );
        assert_eq!(
            overlay_upper_dir_from_work_path("/var/lib/docker/overlay2/abcdef1234/work").as_deref(),
            Some("/var/lib/docker/overlay2/abcdef1234/diff")
        );
        assert_eq!(
            overlay_upper_dir_from_work_path(
                "/var/lib/containers/storage/overlay/99887766/work/work"
            )
            .as_deref(),
            Some("/var/lib/containers/storage/overlay/99887766/diff")
        );
    }

    #[test]
    fn rejects_nested_or_non_overlay_work_dirs() {
        assert_eq!(
            overlay_upper_dir_from_work_path(
                "/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/18/fs/app/work"
            ),
            None
        );
        assert_eq!(
            overlay_upper_dir_from_work_path("/var/lib/docker/overlay2/abc/diff/work"),
            None
        );
        assert_eq!(overlay_upper_dir_from_work_path("/tmp/work"), None);
        assert_eq!(
            overlay_upper_dir_from_work_path(
                "/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/18/fs"
            ),
            None
        );
    }
}
