use crate::page_layout::PageLayout;
use crate::processes::is_kvaddr;
use anyhow::{bail, ensure, Context, Result};
use rrudrok_core::capture::DumpCase;
use rrudrok_core::linux::LinuxKernel;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

const PAGE_SIZE: u64 = 4096;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileExtent {
    pub file_offset: u64,
    pub phys_addr: u64,
    pub length: u64,
}

#[derive(Debug, Clone, Default)]
pub struct PageCacheWalk {
    pub cached_pages: i64,
    pub cached_bytes: i64,
    pub extents: Vec<FileExtent>,
    pub issues: Vec<String>,
}

pub struct XArrayHelper {
    vmemmap_base: u64,
    page_size: u64,
    xa_head_off: u64,
    xa_node_shift_off: u64,
    xa_node_offset_off: u64,
    xa_node_count_off: u64,
    xa_node_slots_off: u64,
    layout: PageLayout,
    address_mask: u64,
}

impl XArrayHelper {
    pub fn new(kernel: &LinuxKernel) -> Result<Self> {
        let layout = PageLayout::new(&kernel.isf)?;
        let page_size = layout.page_size;
        let xa_head_off = kernel
            .isf
            .nested_offset("address_space", "i_pages.xa_head")
            .context("Missing address_space.i_pages.xa_head")?;
        let offset = |name| {
            kernel
                .isf
                .field_offset("xa_node", name)
                .with_context(|| format!("Missing xa_node.{name}"))
        };
        let xa_node_shift_off = offset("shift")?;
        let xa_node_offset_off = offset("offset")?;
        let xa_node_count_off = offset("count")?;
        let xa_node_slots_off = offset("slots")?;
        let slots = kernel
            .isf
            .field("xa_node", "slots")
            .context("Missing XArray slots")?;
        ensure!(
            slots.type_info.get("count").and_then(|v| v.as_u64()) == Some(64)
                && kernel.isf.field_type_size(slots) == Some(512),
            "Unsupported XArray slot layout"
        );

        Ok(Self {
            vmemmap_base: kernel.vmemmap_base,
            page_size,
            xa_head_off,
            xa_node_shift_off,
            xa_node_offset_off,
            xa_node_count_off,
            xa_node_slots_off,
            layout,
            address_mask: (1u64 << 57) - 1,
        })
    }

    pub fn walk_mapping(
        &self,
        kernel: &LinuxKernel,
        mapping_va: u64,
        file_size: i64,
    ) -> PageCacheWalk {
        let mut out = PageCacheWalk::default();
        let xa_head = match kernel.layer.read_u64(mapping_va + self.xa_head_off) {
            Ok(v) => v,
            Err(e) => {
                out.issues.push(format!("xarray_metadata_unavailable: {e}"));
                return out;
            }
        };
        if xa_head == 0 {
            return out;
        }

        let mut stack: Vec<(u64, u64, usize)> = vec![(xa_head, 0, 0)];
        let mut seen_nodes: HashSet<u64> = HashSet::new();
        let mut seen_folios: HashSet<u64> = HashSet::new();
        let mut raw_pages: Vec<(u64, u64, u64)> = Vec::new(); // (file_offset, phys, len)
        let mut examined_pages = 0u64;

        while let Some((value, base_index, depth)) = stack.pop() {
            if depth > 12 || seen_nodes.len() > 8192 || seen_folios.len() > 65536 {
                out.issues.push("xarray_traversal_bound".to_string());
                break;
            }
            if value == 0 || (value & 1) != 0 {
                // empty or swap/exceptional value
                continue;
            }
            if (value & 3) == 2 {
                if value <= 4096 {
                    // sibling or internal entry
                    continue;
                }
                let node_va = value - 2;
                if !is_kvaddr(node_va) || !seen_nodes.insert(node_va) {
                    continue;
                }
                let shift = kernel
                    .layer
                    .read_u8(node_va + self.xa_node_shift_off)
                    .unwrap_or(255);
                let _offset = kernel
                    .layer
                    .read_u8(node_va + self.xa_node_offset_off)
                    .unwrap_or(0);
                let _count = kernel
                    .layer
                    .read_u8(node_va + self.xa_node_count_off)
                    .unwrap_or(0);
                if shift > 60 || shift % 6 != 0 {
                    out.issues.push("invalid_xarray_shift".into());
                    continue;
                }
                let Ok(slots_raw) = kernel.layer.read(node_va + self.xa_node_slots_off, 64 * 8)
                else {
                    out.issues.push("xarray_slots_unavailable".into());
                    continue;
                };
                for (slot_idx, chunk) in slots_raw.chunks_exact(8).enumerate().rev() {
                    let item = u64::from_le_bytes(chunk.try_into().unwrap());
                    if item == 0 || (item & 1) != 0 {
                        continue;
                    }
                    if (item & 3) == 2 && item <= 4096 {
                        // sibling entry points at earlier slot in same node
                        continue;
                    }
                    let Some(child_index) = (slot_idx as u64)
                        .checked_mul(1u64 << shift)
                        .and_then(|v| base_index.checked_add(v))
                    else {
                        out.issues.push("xarray_index_overflow".into());
                        continue;
                    };
                    stack.push((item, child_index, depth + 1));
                }
                continue;
            }

            // Regular folio/page pointer
            if !is_kvaddr(value) || !seen_folios.insert(value) {
                continue;
            }
            let Some(phys) = self.page_physical(value) else {
                continue;
            };
            let nr_pages =
                match self
                    .layout
                    .validated_pages(value, mapping_va, base_index, &|a, n| {
                        kernel.layer.read(a, n)
                    }) {
                    Ok(n) => n,
                    Err(e) => {
                        out.issues
                            .push(format!("page_metadata_rejected at {value:#x}: {e}"));
                        continue;
                    }
                };
            if base_index % nr_pages != 0 || phys % (nr_pages * PAGE_SIZE) != 0 {
                out.issues.push("page_extent_alignment_mismatch".into());
                continue;
            }
            let Some(file_off) = base_index.checked_mul(PAGE_SIZE) else {
                out.issues.push("file_offset_overflow".into());
                continue;
            };
            for p_idx in 0..nr_pages {
                if examined_pages >= 1_048_576 {
                    out.issues.push("page_scan_limit".into());
                    break;
                }
                examined_pages += 1;
                let page_phys = phys + p_idx * PAGE_SIZE;
                let Some(offset) = file_off.checked_add(p_idx * PAGE_SIZE) else {
                    break;
                };
                if file_size < 0 || offset >= file_size as u64 {
                    break;
                }
                let length = PAGE_SIZE.min(file_size as u64 - offset);
                if kernel
                    .case
                    .slice_physical(page_phys, length as usize)
                    .is_some()
                {
                    raw_pages.push((offset, page_phys, length));
                    out.cached_pages += 1;
                } else {
                    out.issues
                        .push(format!("payload_not_captured at file offset {offset:#x}"));
                }
            }
            if examined_pages >= 1_048_576 {
                break;
            }
        }

        if raw_pages.is_empty() {
            return out;
        }
        raw_pages.sort_by_key(|p| p.0);

        // Coalesce contiguous file offsets & physical extents, capped reasonably at file_size when nonzero
        let size_cap = if file_size > 0 {
            Some(file_size as u64)
        } else {
            None
        };
        for (foff, phys, len) in raw_pages {
            if let Some(cap) = size_cap {
                if foff >= cap {
                    continue;
                }
            }
            if let Some(last) = out.extents.last_mut() {
                if last.file_offset + last.length == foff && last.phys_addr + last.length == phys {
                    last.length += len;
                    continue;
                }
            }
            out.extents.push(FileExtent {
                file_offset: foff,
                phys_addr: phys,
                length: len,
            });
        }
        out.cached_bytes = out.extents.iter().map(|e| e.length as i64).sum();
        out
    }

    fn page_physical(&self, folio_va: u64) -> Option<u64> {
        let masked_ptr = folio_va & self.address_mask;
        let masked_base = self.vmemmap_base & self.address_mask;
        let delta = masked_ptr.checked_sub(masked_base)?;
        if delta % self.page_size != 0 {
            return None;
        }
        Some((delta / self.page_size) * PAGE_SIZE)
    }
}

pub fn recover_file_bytes(
    case: &DumpCase,
    size_bytes: u64,
    extents: &[FileExtent],
) -> Result<Vec<u8>> {
    if extents.is_empty() {
        bail!("No page-cache physical extents recorded for this file");
    }
    let max_end = extents
        .iter()
        .map(|e| e.file_offset.saturating_add(e.length))
        .max()
        .unwrap_or(0);
    let target_len = if size_bytes > 0 { size_bytes } else { max_end };
    ensure!(
        target_len <= 128 * 1024 * 1024,
        "File exceeds in-memory recovery limit"
    );
    let mut ordered: Vec<_> = extents.iter().collect();
    ordered.sort_by_key(|e| e.file_offset);
    let mut buf = Vec::new();
    for ext in ordered {
        if ext.file_offset >= target_len {
            continue;
        }
        let take = ext.length.min(target_len - ext.file_offset) as usize;
        ensure!(
            ext.file_offset == buf.len() as u64,
            "Missing or overlapping file bytes; export captured extents instead"
        );
        let bytes = case.read_physical(ext.phys_addr, take)?;
        ensure!(bytes.len() == take, "Short file payload read");
        buf.extend_from_slice(&bytes);
    }
    ensure!(
        buf.len() as u64 == target_len,
        "Missing file bytes; export captured extents instead"
    );
    Ok(buf)
}
