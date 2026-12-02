use crate::processes::{is_kvaddr, resolve_dentry_path};
use rrudrok_core::linux::LinuxKernel;
use rrudrok_core::paging::PageTable;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::sync::Arc;

const VM_READ: u64 = 0x1;
const VM_WRITE: u64 = 0x2;
const VM_EXEC: u64 = 0x4;
const VM_SHARED: u64 = 0x8;
const PAGE_MAPPING_ANON: u64 = 0x1;
const MAX_VMAS_PER_MM: usize = 4096;

#[derive(Debug, Clone, Serialize, Deserialize)]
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
    pub file_path_basis: Option<String>,
    pub file_path_error: Option<String>,
    pub inode_address: Option<String>,
    pub s_magic: Option<u64>,
    pub is_anonymous_exec: bool,
    pub is_unlinked_exec: bool,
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
    if !is_kvaddr(mm_va) {
        return Vec::new();
    }

    let mut vma_addrs: Vec<u64> = Vec::new();
    if let Some(mm_mt_off) = kernel.isf.field_offset("mm_struct", "mm_mt") {
        let ma_root_off = kernel
            .isf
            .field_offset("maple_tree", "ma_root")
            .unwrap_or(8);
        if let Ok(root) = kernel.layer.read_u64(mm_va + mm_mt_off + ma_root_off) {
            if root != 0 {
                walk_maple_tree(kernel, root, &mut vma_addrs);
            }
        }
    } else if let Some(mmap_off) = kernel.isf.field_offset("mm_struct", "mmap") {
        let vm_next_off = kernel.isf.field_offset("vm_area_struct", "vm_next");
        if let (Ok(mut cur), Some(next_off)) =
            (kernel.layer.read_u64(mm_va + mmap_off), vm_next_off)
        {
            let mut seen = HashSet::new();
            while is_kvaddr(cur) && seen.insert(cur) && vma_addrs.len() < MAX_VMAS_PER_MM {
                vma_addrs.push(cur);
                cur = kernel.layer.read_u64(cur + next_off).unwrap_or(0);
            }
        }
    }

    if vma_addrs.is_empty() {
        return Vec::new();
    }

    let vm_start_off = kernel
        .isf
        .field_offset("vm_area_struct", "vm_start")
        .unwrap_or(0);
    let vm_end_off = kernel
        .isf
        .field_offset("vm_area_struct", "vm_end")
        .unwrap_or(8);
    let vm_mm_off = kernel.isf.field_offset("vm_area_struct", "vm_mm");
    let vm_flags_off = kernel
        .isf
        .field_offset("vm_area_struct", "vm_flags")
        .unwrap_or(32);
    let vm_pgoff_off = kernel
        .isf
        .field_offset("vm_area_struct", "vm_pgoff")
        .unwrap_or(80);
    let vm_file_off = kernel
        .isf
        .field_offset("vm_area_struct", "vm_file")
        .unwrap_or(88);

    let path_dentry_off = kernel.isf.field_offset("path", "dentry");
    let path_mnt_off = kernel.isf.field_offset("path", "mnt");
    let f_inode_off = kernel.isf.field_offset("file", "f_inode");
    let i_nlink_off = kernel.isf.field_offset("inode", "i_nlink");
    let i_sb_off = kernel.isf.field_offset("inode", "i_sb");
    let s_magic_off = kernel.isf.field_offset("super_block", "s_magic");

    let mut out = Vec::with_capacity(vma_addrs.len());
    for vma_va in vma_addrs {
        if let Some(m_off) = vm_mm_off {
            if kernel.layer.read_u64(vma_va + m_off).ok() != Some(mm_va) {
                continue;
            }
        }
        let Ok(vm_start) = kernel.layer.read_u64(vma_va + vm_start_off) else {
            continue;
        };
        let Ok(vm_end) = kernel.layer.read_u64(vma_va + vm_end_off) else {
            continue;
        };
        if vm_end <= vm_start {
            continue;
        }
        let vm_flags = kernel.layer.read_u64(vma_va + vm_flags_off).unwrap_or(0);
        let vm_pgoff = kernel.layer.read_u64(vma_va + vm_pgoff_off).unwrap_or(0);
        let vm_file = kernel.layer.read_u64(vma_va + vm_file_off).unwrap_or(0);
        let perms = format_vma_perms(vm_flags);

        let mut file_path = String::new();
        let mut file_path_basis = None;
        let mut file_path_error = None;
        let mut inode_address = None;
        let mut s_magic = None;
        let mut unlinked = false;

        if is_kvaddr(vm_file) {
            match crate::file_path::mapped_path_address(kernel, vm_file) {
                Ok((path_va, basis)) => {
                    file_path_basis = Some(basis.to_string());
                    let dentry_va = path_dentry_off
                        .and_then(|o| kernel.layer.read_u64(path_va + o).ok())
                        .filter(|&v| is_kvaddr(v));
                    let mnt_va = path_mnt_off
                        .and_then(|o| kernel.layer.read_u64(path_va + o).ok())
                        .filter(|&v| is_kvaddr(v));
                    if let Some(dv) = dentry_va {
                        file_path = resolve_dentry_path(kernel, dv, mnt_va);
                    } else {
                        file_path_error = Some("path_dentry_unavailable".into());
                    }
                }
                Err(e) => file_path_error = Some(e.to_string()),
            }
            if let Some(ino_va) = f_inode_off
                .and_then(|o| kernel.layer.read_u64(vm_file + o).ok())
                .filter(|&v| is_kvaddr(v))
            {
                inode_address = Some(format!("{ino_va:#x}"));
                if let Some(nl) = i_nlink_off.and_then(|o| kernel.layer.read_u32(ino_va + o).ok()) {
                    if nl == 0 {
                        unlinked = true;
                    }
                }
                if let Some(sb_va) = i_sb_off
                    .and_then(|o| kernel.layer.read_u64(ino_va + o).ok())
                    .filter(|&v| is_kvaddr(v))
                {
                    s_magic = s_magic_off.and_then(|o| kernel.layer.read_u64(sb_va + o).ok());
                }
            }
        }

        let is_exec = (vm_flags & VM_EXEC) != 0;
        let is_anonymous_exec = is_exec && !is_kvaddr(vm_file);
        let is_unlinked_exec = is_exec
            && (unlinked
                || file_path.contains("memfd:")
                || file_path.contains("(deleted)")
                || file_path.starts_with("/[deleted]"));

        out.push(KernelVmaEntry {
            process_key: process_key.to_string(),
            host_pid,
            vma_address: format!("{vma_va:#x}"),
            vm_start,
            vm_end,
            vm_flags,
            perms,
            vm_pgoff,
            file_path,
            file_path_basis,
            file_path_error,
            inode_address,
            s_magic,
            is_anonymous_exec,
            is_unlinked_exec,
        });
    }

    out.sort_by_key(|v| v.vm_start);
    out
}

fn walk_maple_tree(kernel: &LinuxKernel, root: u64, out: &mut Vec<u64>) {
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
            if (entry & 3) == 0 && is_kvaddr(entry) && visited_vmas.insert(entry) {
                out.push(entry);
                if visited_vmas.len() >= MAX_VMAS_PER_MM {
                    break;
                }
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
