use crate::processes::{is_kvaddr, resolve_dentry_path};
use kkrow_core::linux::LinuxKernel;
use kkrow_core::paging::PageTable;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::ops::ControlFlow;
use std::sync::Arc;

const VM_READ: u64 = 0x1;
const VM_WRITE: u64 = 0x2;
const VM_EXEC: u64 = 0x4;
const VM_SHARED: u64 = 0x8;
const PAGE_MAPPING_ANON: u64 = 0x1;
const MAX_VMAS_PER_MM: usize = 4096;
pub(crate) const TMPFS_MAGIC: u64 = 0x0102_1994;
pub(crate) const OVERLAYFS_MAGIC: u64 = 0x794c_7630;

pub(crate) fn is_virtual_overlay(fs_type: Option<&str>, magic: Option<u64>) -> bool {
    fs_type == Some("overlay") || magic == Some(OVERLAYFS_MAGIC)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct KernelVmaEntry {
    pub process_key: String,
    pub host_pid: i64,
    pub vma_address: String,
    pub vm_start: u64,
    pub vm_end: u64,
    pub vm_flags: u64,
    pub perms: String,
    pub vm_pgoff: u64,
    pub file_path: String,
    #[serde(default)]
    pub backing_path: Option<String>,
    #[serde(default)]
    pub backing_fs_type: Option<String>,
    pub file_path_basis: Option<String>,
    pub file_path_error: Option<String>,
    pub inode_address: Option<String>,
    pub s_magic: Option<u64>,
    pub is_anonymous_exec: bool,
    pub is_unlinked_exec: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExecBackingInfo {
    pub backing_path: Option<String>,
    pub backing_fs_type: Option<String>,
    pub s_magic: Option<u64>,
    pub unlinked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KernelCodeAnomalyRecord {
    pub process_key: String,
    pub host_pid: i64,
    pub comm: String,
    pub anomaly_kind: String,
    pub vm_start: u64,
    pub vm_end: u64,
    pub perms: String,
    pub path: String,
    pub page_va: Option<u64>,
    pub page_sha256: Option<String>,
    pub preview_hex: Option<String>,
    pub note: String,
}

pub fn format_vma_perms(vm_flags: u64) -> String {
    let mut s = String::with_capacity(4);
    s.push(if vm_flags & VM_READ != 0 { 'r' } else { '-' });
    s.push(if vm_flags & VM_WRITE != 0 { 'w' } else { '-' });
    s.push(if vm_flags & VM_EXEC != 0 { 'x' } else { '-' });
    s.push(if vm_flags & VM_SHARED != 0 { 's' } else { 'p' });
    s
}

pub fn vma_containing(vmas: &[KernelVmaEntry], addr: u64) -> Option<&KernelVmaEntry> {
    if vmas.is_empty() {
        return None;
    }
    let idx = vmas.partition_point(|v| v.vm_start <= addr);
    if idx > 0 {
        let cand = &vmas[idx - 1];
        if addr >= cand.vm_start && addr < cand.vm_end {
            return Some(cand);
        }
    }
    None
}

pub fn walk_mm_vmas(
    kernel: &LinuxKernel,
    process_key: &str,
    host_pid: i64,
    mm_va: u64,
) -> Vec<KernelVmaEntry> {
    let mut out = Vec::new();
    let pgoff = kernel
        .isf
        .field_offset("vm_area_struct", "vm_pgoff")
        .unwrap_or(80);
    visit_vmas(kernel, mm_va, false, |vma_va, mut vma| {
        vma.process_key = process_key.to_string();
        vma.host_pid = host_pid;
        vma.vma_address = format!("{vma_va:#x}");
        vma.perms = format_vma_perms(vma.vm_flags);
        vma.vm_pgoff = kernel.layer.read_u64(vma_va + pgoff).unwrap_or(0);
        out.push(vma);
        ControlFlow::Continue(())
    });
    out.sort_by_key(|v| v.vm_start);
    out
}

fn field_pointer(kernel: &LinuxKernel, base: u64, offset: Option<u64>) -> Option<u64> {
    kernel
        .layer
        .read_u64(base.checked_add(offset?)?)
        .ok()
        .filter(|&v| is_kvaddr(v))
}

fn inode_unlinked(kernel: &LinuxKernel, inode: u64) -> Option<bool> {
    let offset = kernel.isf.field_offset("inode", "i_nlink")?;
    Some(kernel.layer.read_u32(inode.checked_add(offset)?).ok()? == 0)
}

fn read_file_backing(
    kernel: &LinuxKernel,
    file: u64,
    visible_path: Option<&str>,
) -> (Option<u64>, ExecBackingInfo) {
    let field = |ty, name| kernel.isf.field_offset(ty, name);
    let inode = field_pointer(kernel, file, field("file", "f_inode"));
    let sb = inode.and_then(|i| field_pointer(kernel, i, field("inode", "i_sb")));
    let s_magic = sb.and_then(|s| {
        kernel
            .layer
            .read_u64(s.checked_add(field("super_block", "s_magic")?)?)
            .ok()
    });
    let fs_type = sb
        .and_then(|s| field_pointer(kernel, s, field("super_block", "s_type")))
        .and_then(|t| field_pointer(kernel, t, field("file_system_type", "name")))
        .and_then(|name| kernel.layer.read_cstring(name, 64).ok())
        .filter(|name| !name.is_empty());
    let unlinked = inode.and_then(|i| inode_unlinked(kernel, i)) == Some(true);
    let tmpfs = fs_type.as_deref() == Some("tmpfs") || s_magic == Some(TMPFS_MAGIC);
    let raw_path = field("file", "f_path").and_then(|off| file.checked_add(off));
    let dentry = raw_path.and_then(|p| field_pointer(kernel, p, field("path", "dentry")));
    let mnt = raw_path.and_then(|p| field_pointer(kernel, p, field("path", "mnt")));

    // The overlay private mount may be rooted at <snapshot>/fs. Only the
    // underlying dentry ancestry includes the snapshot's host directory.
    let usable = |path: &str| path != "/" && (path.starts_with('/') || path.starts_with("memfd:"));
    let mounted_path = if tmpfs {
        visible_path
            .filter(|p| usable(p) && p.starts_with('/'))
            .map(str::to_owned)
            .or_else(|| {
                Some(resolve_dentry_path(kernel, dentry?, Some(mnt?))).filter(|p| usable(p))
            })
    } else {
        None
    };
    let backing_path = mounted_path.or_else(|| {
        dentry
            .map(|d| crate::processes::underlying_dentry_path(kernel, d))
            .filter(|p| usable(p))
    });
    (
        inode,
        ExecBackingInfo {
            backing_path,
            backing_fs_type: if tmpfs { Some("tmpfs".into()) } else { fs_type },
            s_magic,
            unlinked,
        },
    )
}

fn visit_vmas(
    kernel: &LinuxKernel,
    mm_va: u64,
    exec_only: bool,
    mut visit: impl FnMut(u64, KernelVmaEntry) -> ControlFlow<()>,
) {
    if !is_kvaddr(mm_va) {
        return;
    }
    let vma_field = |name| kernel.isf.field_offset("vm_area_struct", name);
    let vm_flags_off = vma_field("vm_flags").unwrap_or(32);
    let vm_file_off = vma_field("vm_file").unwrap_or(88);
    let vm_start_off = vma_field("vm_start").unwrap_or(0);
    let vm_end_off = vma_field("vm_end").unwrap_or(8);
    let vm_mm_off = vma_field("vm_mm");
    let vm_ops_off = vma_field("vm_ops");
    let vm_priv_off = vma_field("vm_private_data");
    let sp_name_off = kernel.isf.field_offset("vm_special_mapping", "name");
    let special_mapping_vmops = kernel.symbol_va("special_mapping_vmops");
    let vdso_mapping_va = kernel.symbol_va("vdso_mapping");
    let vvar_mapping_va = kernel.symbol_va("vvar_mapping");
    let mm_vdso = kernel
        .isf
        .nested_offset("mm_struct", "context.vdso")
        .and_then(|o| kernel.layer.read_u64(mm_va + o).ok())
        .filter(|&a| a != 0);
    let path_dentry_off = kernel.isf.field_offset("path", "dentry");
    let path_mnt_off = kernel.isf.field_offset("path", "mnt");

    let mut read_vma = |vma_va| {
        let vm_flags = kernel.layer.read_u64(vma_va + vm_flags_off).unwrap_or(0);
        let is_exec = vm_flags & VM_EXEC != 0;
        if exec_only && !is_exec {
            return ControlFlow::Continue(());
        }
        let vm_file = field_pointer(kernel, vma_va, Some(vm_file_off));
        if exec_only && vm_file.is_none() {
            return ControlFlow::Continue(());
        }
        if vm_mm_off.is_some_and(|o| kernel.layer.read_u64(vma_va + o).ok() != Some(mm_va)) {
            return ControlFlow::Continue(());
        }
        let (Ok(vm_start), Ok(vm_end)) = (
            kernel.layer.read_u64(vma_va + vm_start_off),
            kernel.layer.read_u64(vma_va + vm_end_off),
        ) else {
            return ControlFlow::Continue(());
        };
        if vm_end <= vm_start {
            return ControlFlow::Continue(());
        }
        let mut vma = KernelVmaEntry {
            vm_start,
            vm_end,
            vm_flags,
            is_anonymous_exec: is_exec && vm_file.is_none(),
            ..Default::default()
        };
        if let Some(file) = vm_file {
            match crate::file_path::mapped_path_address(kernel, file) {
                Ok((path_va, basis)) => {
                    vma.file_path_basis = Some(basis.to_string());
                    if let Some(dentry) = field_pointer(kernel, path_va, path_dentry_off) {
                        let mnt = field_pointer(kernel, path_va, path_mnt_off);
                        vma.file_path = resolve_dentry_path(kernel, dentry, mnt);
                    } else {
                        vma.file_path_error = Some("path_dentry_unavailable".into());
                    }
                }
                Err(e) => vma.file_path_error = Some(e.to_string()),
            }
            let (inode, backing) = read_file_backing(kernel, file, Some(&vma.file_path));
            vma.inode_address = inode.map(|i| format!("{i:#x}"));
            vma.backing_path = backing.backing_path;
            vma.backing_fs_type = backing.backing_fs_type;
            vma.s_magic = backing.s_magic;
            vma.is_unlinked_exec = is_exec
                && (backing.unlinked
                    || vma.file_path.contains("memfd:")
                    || vma.file_path.contains("(deleted)")
                    || vma.file_path.starts_with("/[deleted]"));
        } else {
            let mut special: Option<(String, &'static str)> = None;
            let vm_ops = field_pointer(kernel, vma_va, vm_ops_off);
            let vm_priv = field_pointer(kernel, vma_va, vm_priv_off);
            let matches_spec_ops = vm_ops.is_some()
                && special_mapping_vmops.is_some()
                && vm_ops == special_mapping_vmops;
            let matches_known_priv = vm_priv.is_some()
                && ((vdso_mapping_va.is_some() && vm_priv == vdso_mapping_va)
                    || (vvar_mapping_va.is_some() && vm_priv == vvar_mapping_va));
            if matches_spec_ops || matches_known_priv {
                let name = vm_priv
                    .and_then(|p| field_pointer(kernel, p, sp_name_off))
                    .and_then(|np| kernel.layer.read_cstring(np, 32).ok())
                    .filter(|s| !s.is_empty())
                    .or_else(|| {
                        if vdso_mapping_va.is_some() && vm_priv == vdso_mapping_va {
                            Some("[vdso]".to_string())
                        } else if vvar_mapping_va.is_some() && vm_priv == vvar_mapping_va {
                            Some("[vvar]".to_string())
                        } else {
                            None
                        }
                    });
                if let Some(n) = name {
                    special = Some((n, "vm_special_mapping"));
                }
            }
            if special.is_none() && mm_vdso == Some(vm_start) {
                special = Some(("[vdso]".to_string(), "mm_context.vdso"));
            }
            if let Some((name, basis)) = special {
                if matches!(
                    name.as_str(),
                    "[vdso]" | "[vvar]" | "[vvar_vclock]" | "[vdso_data]" | "[vsyscall]"
                ) {
                    vma.file_path = name;
                    vma.file_path_basis = Some(basis.to_string());
                    vma.is_anonymous_exec = false;
                }
            }
        }
        visit(vma_va, vma)
    };
    if let Some(mm_mt_off) = kernel.isf.field_offset("mm_struct", "mm_mt") {
        let ma_root_off = kernel
            .isf
            .field_offset("maple_tree", "ma_root")
            .unwrap_or(8);
        if let Ok(root) = kernel.layer.read_u64(mm_va + mm_mt_off + ma_root_off) {
            walk_maple_tree(kernel, root, read_vma);
        }
    } else if let (Some(mut cur), Some(next_off)) = (
        field_pointer(kernel, mm_va, kernel.isf.field_offset("mm_struct", "mmap")),
        vma_field("vm_next"),
    ) {
        let mut seen = HashSet::new();
        while seen.len() < MAX_VMAS_PER_MM && seen.insert(cur) {
            if read_vma(cur).is_break() {
                break;
            }
            let Some(next) = field_pointer(kernel, cur, Some(next_off)) else {
                break;
            };
            cur = next;
        }
    }
}

fn normalize_exec_path(path: &str) -> &str {
    path.strip_suffix(" (deleted)").unwrap_or(path)
}

fn exec_match_rank(vma: &KernelVmaEntry, exe: Option<&str>) -> Option<u8> {
    if vma.vm_flags & VM_EXEC == 0 {
        return None;
    }
    let visible = normalize_exec_path(&vma.file_path);
    let raw = vma
        .backing_path
        .as_deref()
        .map(normalize_exec_path)
        .unwrap_or_default();
    if visible == "[vdso]" || (visible.is_empty() && raw.is_empty()) {
        return None;
    }
    let exe = exe
        .map(normalize_exec_path)
        .filter(|p| !p.is_empty() && *p != "/");
    if exe == Some(visible) {
        return Some(0);
    }
    if exe.is_some_and(|p| p.starts_with('/') && raw.ends_with(p)) {
        return Some(1);
    }
    let names = [visible, raw].map(|p| p.rsplit('/').next().unwrap_or_default());
    if names.iter().all(|name| name.is_empty())
        || names
            .iter()
            .any(|name| name.ends_with(".so") || name.contains(".so.") || *name == "[vdso]")
    {
        return None;
    }
    Some(
        if exe
            .and_then(|p| p.rsplit('/').next())
            .is_some_and(|name| !name.is_empty() && names.contains(&name))
        {
            2
        } else {
            3
        },
    )
}

/// Read only executable file mappings when the full VMA inventory was not requested.
pub fn resolve_process_exec_backing(
    kernel: &LinuxKernel,
    mm_va: u64,
    exe_path: Option<&str>,
    exe_file_va: Option<u64>,
    prewalked_vmas: &[KernelVmaEntry],
) -> ExecBackingInfo {
    let mut best_key = None;
    let mut best = ExecBackingInfo::default();
    let mut consider = |vma: &KernelVmaEntry| {
        let Some(rank) = exec_match_rank(vma, exe_path) else {
            return ControlFlow::Continue(());
        };
        let has_path = vma.backing_path.as_deref().is_some_and(|p| !p.is_empty());
        let concrete = has_path
            && !is_virtual_overlay(vma.backing_fs_type.as_deref(), vma.s_magic)
            && (vma.backing_fs_type.is_some() || vma.s_magic.is_some());
        let key = (!has_path, rank, rank == 0 && !concrete, vma.vm_start);
        if best_key.is_none_or(|current| key < current) {
            best_key = Some(key);
            best = ExecBackingInfo {
                backing_path: vma.backing_path.clone(),
                backing_fs_type: vma.backing_fs_type.clone(),
                s_magic: vma.s_magic,
                // The anomaly flag also reports path labels. Only zero links
                // on the mapped inode prove deletion of the backing file.
                unlinked: vma.is_unlinked_exec
                    && vma
                        .inode_address
                        .as_deref()
                        .and_then(|a| u64::from_str_radix(a.strip_prefix("0x")?, 16).ok())
                        .and_then(|i| inode_unlinked(kernel, i))
                        == Some(true),
            };
        }
        if rank == 0 && concrete {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    };
    if prewalked_vmas.is_empty() {
        visit_vmas(kernel, mm_va, true, |_, vma| consider(&vma));
    } else {
        for vma in prewalked_vmas {
            if consider(vma).is_break() {
                break;
            }
        }
    }
    let no_path = best.backing_path.as_deref().is_none_or(str::is_empty);
    if no_path || is_virtual_overlay(best.backing_fs_type.as_deref(), best.s_magic) {
        if let Some(file) = exe_file_va.filter(|&f| is_kvaddr(f)) {
            let (_, mut direct) = read_file_backing(kernel, file, exe_path);
            let direct_usable = direct.backing_path.is_some()
                && !is_virtual_overlay(direct.backing_fs_type.as_deref(), direct.s_magic);
            if direct_usable
                || (no_path
                    && (direct.backing_path.is_some()
                        || direct.backing_fs_type.is_some()
                        || direct.s_magic.is_some()))
            {
                direct.unlinked |= best.unlinked;
                return direct;
            }
            best.unlinked |= direct.unlinked;
        }
    }
    best
}

fn walk_maple_tree(kernel: &LinuxKernel, root: u64, mut visit: impl FnMut(u64) -> ControlFlow<()>) {
    let mr64_pivot_off = kernel
        .isf
        .field_offset("maple_range_64", "pivot")
        .unwrap_or(8);
    let mr64_slot_off = kernel
        .isf
        .field_offset("maple_range_64", "slot")
        .unwrap_or(128);
    let ma64_pivot_off = kernel
        .isf
        .field_offset("maple_arange_64", "pivot")
        .unwrap_or(8);
    let ma64_slot_off = kernel
        .isf
        .field_offset("maple_arange_64", "slot")
        .unwrap_or(80);
    let ma64_meta_off = kernel
        .isf
        .field_offset("maple_arange_64", "meta")
        .unwrap_or(240);
    let mr64_meta_end_off = mr64_slot_off + 15 * 8;
    let dense_slot_off = kernel.isf.field_offset("maple_node", "slot").unwrap_or(8);

    // Only ma_root distinguishes a Maple node from a direct entry via bit 1 (`root & 3 == 2`).
    let mut pending: Vec<(u64, usize, bool, u64)> = vec![(root, 0, (root & 3) == 2, u64::MAX)];
    let mut visited_nodes = HashSet::new();
    let mut visited_vmas = HashSet::new();

    while let Some((entry, depth, is_node, maximum)) = pending.pop() {
        if entry == 0 || depth > 64 || entry < 4096 {
            continue;
        }
        if !is_node {
            if (entry & 3) == 0
                && is_kvaddr(entry)
                && visited_vmas.insert(entry)
                && (visit(entry).is_break() || visited_vmas.len() >= MAX_VMAS_PER_MM)
            {
                break;
            }
            continue;
        }
        if (entry & 1) != 0 {
            continue;
        }
        let node_addr = entry & !0xffu64;
        let kind = (entry >> 3) & 0x0f;
        if !is_kvaddr(node_addr)
            || !visited_nodes.insert(node_addr)
            || visited_nodes.len() > MAX_VMAS_PER_MM * 4
        {
            continue;
        }
        let Ok(node_bytes) = kernel.layer.read(node_addr, 256) else {
            continue;
        };
        let parent_raw = u64::from_le_bytes(node_bytes[0..8].try_into().unwrap());
        if (parent_raw & !0xffu64) == node_addr {
            // Destroyed self-referential node
            continue;
        }

        let mut children: Vec<(u64, usize, bool, u64)> = Vec::new();
        match kind {
            0 => {
                // maple_dense: direct slots
                let slot_count = (256usize.saturating_sub(dense_slot_off as usize)) / 8;
                for i in 0..slot_count {
                    let off = dense_slot_off as usize + i * 8;
                    let val = u64::from_le_bytes(node_bytes[off..off + 8].try_into().unwrap());
                    if val >= 4096 && (val & 3) == 0 {
                        children.push((val, depth + 1, false, maximum));
                    }
                }
            }
            1..=3 => {
                let (piv_off, slot_off, num_pivots, num_slots, meta_off) = if kind == 3 {
                    (
                        ma64_pivot_off,
                        ma64_slot_off,
                        9usize,
                        10usize,
                        ma64_meta_off,
                    )
                } else {
                    (
                        mr64_pivot_off,
                        mr64_slot_off,
                        15usize,
                        16usize,
                        mr64_meta_end_off,
                    )
                };
                if slot_off as usize + num_slots * 8 > 256 || meta_off as usize >= 256 {
                    continue;
                }
                let mut pivots = Vec::with_capacity(num_pivots);
                for i in 0..num_pivots {
                    let off = piv_off as usize + i * 8;
                    pivots.push(u64::from_le_bytes(
                        node_bytes[off..off + 8].try_into().unwrap(),
                    ));
                }
                let last = if kind == 3 || *pivots.last().unwrap_or(&0) == 0 {
                    node_bytes[meta_off as usize] as usize
                } else if *pivots.last().unwrap_or(&0) == maximum {
                    num_pivots - 1
                } else {
                    num_pivots
                };
                if last >= num_slots {
                    continue;
                }
                let child_is_node = kind == 2 || kind == 3;
                let req_align = if child_is_node { 1u64 } else { 3u64 };
                let mut prev: Option<u64> = None;
                let mut valid_pivots = true;
                let mut slot_upper = Vec::with_capacity(last + 1);
                for (upper, chunk) in pivots[..last]
                    .iter()
                    .copied()
                    .chain(std::iter::once(maximum))
                    .zip(node_bytes[slot_off as usize..].chunks_exact(8))
                {
                    if upper > maximum || prev.is_some_and(|p| p >= upper) {
                        valid_pivots = false;
                        break;
                    }
                    let val = u64::from_le_bytes(chunk.try_into().unwrap());
                    slot_upper.push((val, upper));
                    prev = Some(upper);
                }
                if !valid_pivots {
                    continue;
                }
                for (val, upper) in slot_upper {
                    if val >= 4096 && (val & req_align) == 0 {
                        children.push((val, depth + 1, child_is_node, upper));
                    }
                }
            }
            _ => continue,
        }

        for item in children.into_iter().rev() {
            pending.push(item);
        }
    }
}

pub fn inspect_exec_vmas(
    kernel: &LinuxKernel,
    process_key: &str,
    host_pid: i64,
    comm: &str,
    mm_pgd_phys: Option<u64>,
    vmas: &[KernelVmaEntry],
) -> Vec<KernelCodeAnomalyRecord> {
    let mut anomalies = Vec::new();
    let pt = mm_pgd_phys.map(|pgd| PageTable::new(Arc::clone(&kernel.case), pgd));
    let page_size = kernel.isf.type_size("page").unwrap_or(64).max(64);
    let page_mapping_off = kernel.isf.field_offset("page", "mapping");
    let compound_head_off = kernel
        .isf
        .field_offset("page", "compound_head")
        .unwrap_or(8);

    for vma in vmas {
        let is_exec = (vma.vm_flags & VM_EXEC) != 0;
        if !is_exec {
            continue;
        }
        if vma.is_unlinked_exec {
            let (page_va, page_sha256, preview_hex) = sample_first_resident_page(pt.as_ref(), vma);
            anomalies.push(KernelCodeAnomalyRecord {
                process_key: process_key.to_string(),
                host_pid,
                comm: comm.to_string(),
                anomaly_kind: "UNLINKED_EXEC_ACTIVE".to_string(),
                vm_start: vma.vm_start,
                vm_end: vma.vm_end,
                perms: vma.perms.clone(),
                path: vma.file_path.clone(),
                page_va,
                page_sha256,
                preview_hex,
                note: "Executable mapping backed by memfd or unlinked inode".to_string(),
            });
            continue;
        }
        if vma.is_anonymous_exec {
            let (page_va, page_sha256, preview_hex) = sample_first_resident_page(pt.as_ref(), vma);
            // Ignore [vdso] / [vsyscall]
            if vma.vm_start < 0x7fff_ffff_0000 && page_va.is_some() {
                anomalies.push(KernelCodeAnomalyRecord {
                    process_key: process_key.to_string(),
                    host_pid,
                    comm: comm.to_string(),
                    anomaly_kind: "ANON_EXEC_PAGE".to_string(),
                    vm_start: vma.vm_start,
                    vm_end: vma.vm_end,
                    perms: vma.perms.clone(),
                    path: "[anon_exec]".to_string(),
                    page_va,
                    page_sha256,
                    preview_hex,
                    note: "Anonymous executable VMA without vm_file (JIT or injected code)"
                        .to_string(),
                });
            }
            continue;
        }

        // Check private file-backed executable VMAs for COW anonymous code pages
        if (vma.vm_flags & VM_SHARED) == 0 && !vma.file_path.is_empty() {
            if let (Some(ref table), Some(map_off)) = (&pt, page_mapping_off) {
                let mut va = vma.vm_start;
                let max_va = vma.vm_end.min(vma.vm_start.saturating_add(4096 * 4096));
                while va < max_va {
                    if let Ok(phys) = table.translate(va) {
                        let pfn = phys >> 12;
                        let page_va = kernel.vmemmap_base + pfn * page_size;
                        let head_va = kernel
                            .layer
                            .read_u64(page_va + compound_head_off)
                            .ok()
                            .filter(|&h| (h & 1) != 0 && is_kvaddr(h - 1))
                            .map(|h| h - 1)
                            .unwrap_or(page_va);
                        if let Ok(mapping) = kernel.layer.read_u64(head_va + map_off) {
                            if (mapping & PAGE_MAPPING_ANON) != 0 {
                                if let Ok(bytes) = table.read(va, 4096) {
                                    let sha = hex::encode(Sha256::digest(&bytes));
                                    let phex = hex::encode(&bytes[..bytes.len().min(32)]);
                                    anomalies.push(KernelCodeAnomalyRecord {
                                        process_key: process_key.to_string(),
                                        host_pid,
                                        comm: comm.to_string(),
                                        anomaly_kind: "COW_MODIFIED_CODE".to_string(),
                                        vm_start: vma.vm_start,
                                        vm_end: vma.vm_end,
                                        perms: vma.perms.clone(),
                                        path: vma.file_path.clone(),
                                        page_va: Some(va),
                                        page_sha256: Some(sha),
                                        preview_hex: Some(phex),
                                        note: "Private executable file mapping has PageAnon (COW modified text)"
                                            .to_string(),
                                    });
                                    break;
                                }
                            }
                        }
                    }
                    va = va.saturating_add(4096);
                }
            }
        }
    }

    anomalies
}

fn sample_first_resident_page(
    pt: Option<&PageTable>,
    vma: &KernelVmaEntry,
) -> (Option<u64>, Option<String>, Option<String>) {
    let Some(table) = pt else {
        return (None, None, None);
    };
    let mut va = vma.vm_start;
    let limit = vma.vm_end.min(vma.vm_start.saturating_add(512 * 4096));
    while va < limit {
        if let Ok(bytes) = table.read(va, 4096) {
            let sha = hex::encode(Sha256::digest(&bytes));
            let phex = hex::encode(&bytes[..bytes.len().min(32)]);
            return (Some(va), Some(sha), Some(phex));
        }
        va = va.saturating_add(4096);
    }
    (None, None, None)
}

#[cfg(test)]
mod exec_match_tests {
    use super::*;

    #[test]
    fn ranks_only_executable_file_mappings_and_normalizes_deleted_labels() {
        let exe = Some("/usr/local/bin/tool (deleted)");
        for (flags, visible, raw, rank) in [
            (VM_EXEC, "/usr/local/bin/tool", None, Some(0)),
            (VM_EXEC, "/usr/local/bin/tool (deleted)", None, Some(0)),
            (
                VM_EXEC,
                "",
                Some("/snap/fs/usr/local/bin/tool (deleted)"),
                Some(1),
            ),
            (VM_EXEC, "/other/tool", None, Some(2)),
            (VM_EXEC, "/alias", Some("/real/tool"), Some(2)),
            (VM_EXEC, "/other/program", None, Some(3)),
            (VM_EXEC, "/lib/libc.so", None, None),
            (VM_EXEC, "/lib/libc.so.6 (deleted)", None, None),
            (VM_EXEC, "[vdso]", None, None),
            (VM_EXEC, "", None, None),
            (VM_READ, "/usr/local/bin/tool", None, None),
        ] {
            let vma = KernelVmaEntry {
                vm_flags: flags,
                file_path: visible.into(),
                backing_path: raw.map(str::to_owned),
                ..Default::default()
            };
            assert_eq!(exec_match_rank(&vma, exe), rank, "{visible} {raw:?}");
        }
    }
}
