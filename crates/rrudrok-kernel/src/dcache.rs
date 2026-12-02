use crate::page_cache::{recover_file_bytes, FileExtent, XArrayHelper};
use crate::processes::{is_kvaddr, resolve_dentry_path};
use crate::slab::VfsResidualRecord;
use anyhow::{Context, Result};
use rrudrok_core::linux::LinuxKernel;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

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

pub struct DcacheScanResult {
    pub files: Vec<DcacheFileRecord>,
    pub residuals: Vec<VfsResidualRecord>,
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
        None => {
            return Ok(DcacheScanResult {
                files: Vec::new(),
                residuals: Vec::new(),
            })
        }
    };

    let s_list_off = kernel
        .isf
        .field_offset("super_block", "s_list")
        .context("Missing ISF offset super_block.s_list")?;
    let s_inodes_off = kernel
        .isf
        .field_offset("super_block", "s_inodes")
        .context("Missing ISF offset super_block.s_inodes")?;
    let s_type_off = kernel.isf.field_offset("super_block", "s_type");
    let fst_name_off = kernel
        .isf
        .field_offset("file_system_type", "name")
        .unwrap_or(0);

    let i_sb_list_off = kernel
        .isf
        .field_offset("inode", "i_sb_list")
        .context("Missing ISF offset inode.i_sb_list")?;
    let i_ino_off = kernel.isf.field_offset("inode", "i_ino").unwrap_or(0);
    let i_mode_off = kernel.isf.field_offset("inode", "i_mode");
    let i_nlink_off = kernel.isf.field_offset("inode", "i_nlink");
    let i_size_off = kernel.isf.field_offset("inode", "i_size").unwrap_or(0);
    let i_mapping_off = kernel.isf.field_offset("inode", "i_mapping").unwrap_or(0);
    let i_dentry_off = kernel
        .isf
        .field_offset("inode", "i_dentry")
        .context("Missing ISF offset inode.i_dentry")?;
    let d_alias_off = kernel
        .isf
        .nested_offset("dentry", "d_u.d_alias")
        .or_else(|| kernel.isf.field_offset("dentry", "d_alias"))
        .unwrap_or(0);
    let nrpages_off = kernel
        .isf
        .field_offset("address_space", "nrpages")
        .unwrap_or(0);

    let xa_helper = XArrayHelper::new(kernel);

    let mut files = Vec::new();
    let mut residuals = Vec::new();
    let mut seen_sb = HashSet::new();
    let mut seen_inodes = HashSet::new();

    let mut cur_sb_list = match kernel.layer.read_u64(sb_head_va) {
        Ok(v) if is_kvaddr(v) => v,
        _ => return Ok(DcacheScanResult { files, residuals }),
    };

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
            .and_then(|st| kernel.layer.read_u64(st + fst_name_off).ok())
            .filter(|&np| is_kvaddr(np))
            .and_then(|np| kernel.layer.read_cstring(np, 64).ok())
            .unwrap_or_default();

        let inodes_head = sb_va + s_inodes_off;
        if let Ok(mut cur_ino_list) = kernel.layer.read_u64(inodes_head) {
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
                let is_reg = (i_mode & 0o170000) == 0o100000;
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
                    let dentry_va = dentry_first.wrapping_sub(d_alias_off);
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

    Ok(DcacheScanResult { files, residuals })
}
