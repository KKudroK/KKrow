use crate::processes::is_kvaddr;
use anyhow::Result;
use rrudrok_core::linux::LinuxKernel;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrintkEventRecord {
    pub seq: String,
    pub ts_nsec: String,
    pub level: i64,
    pub facility: i64,
    pub caller: String,
    pub message: String,
}

const DESC_FLAGS_SHIFT: u32 = 62;
const DESC_ID_MASK: u64 = (1u64 << DESC_FLAGS_SHIFT) - 1;

pub fn scan_printk(kernel: &LinuxKernel) -> Result<Vec<PrintkEventRecord>> {
    let prb_ptr_va = match kernel.symbol_va("prb") {
        Some(va) => va,
        None => return Ok(Vec::new()),
    };
    let prb_va = kernel.layer.read_u64(prb_ptr_va)?;
    if !is_kvaddr(prb_va) {
        return Ok(Vec::new());
    }

    let desc_ring_off = kernel
        .isf
        .field_offset("printk_ringbuffer", "desc_ring")
        .unwrap_or(0);
    let text_ring_off = kernel
        .isf
        .field_offset("printk_ringbuffer", "text_data_ring")
        .unwrap_or(0);

    let dr_va = prb_va + desc_ring_off;
    let tr_va = prb_va + text_ring_off;

    let count_bits = kernel.layer.read_u32(
        dr_va
            + kernel
                .isf
                .field_offset("prb_desc_ring", "count_bits")
                .unwrap_or(0),
    )?;
    let descs_va = kernel.layer.read_u64(
        dr_va
            + kernel
                .isf
                .field_offset("prb_desc_ring", "descs")
                .unwrap_or(8),
    )?;
    let infos_va = kernel.layer.read_u64(
        dr_va
            + kernel
                .isf
                .field_offset("prb_desc_ring", "infos")
                .unwrap_or(16),
    )?;
    let head_id = kernel.layer.read_u64(
        dr_va
            + kernel
                .isf
                .nested_offset("prb_desc_ring", "head_id.counter")
                .unwrap_or(24),
    )?;
    let tail_id = kernel.layer.read_u64(
        dr_va
            + kernel
                .isf
                .nested_offset("prb_desc_ring", "tail_id.counter")
                .unwrap_or(32),
    )?;

    let text_size_bits = kernel.layer.read_u32(
        tr_va
            + kernel
                .isf
                .field_offset("prb_data_ring", "size_bits")
                .unwrap_or(0),
    )?;
    let text_data_va = kernel.layer.read_u64(
        tr_va
            + kernel
                .isf
                .field_offset("prb_data_ring", "data")
                .unwrap_or(8),
    )?;

    if count_bits == 0 || count_bits > 24 || text_size_bits == 0 || text_size_bits > 28 {
        return Ok(Vec::new());
    }

    let desc_count = 1u64 << count_bits;
    let desc_mask = desc_count - 1;
    let text_size = 1u64 << text_size_bits;
    let text_mask = text_size - 1;

    let desc_size = kernel.isf.type_size("prb_desc").unwrap_or(24);
    let info_size = kernel.isf.type_size("printk_info").unwrap_or(88);

    let sv_off = kernel
        .isf
        .nested_offset("prb_desc", "state_var.counter")
        .unwrap_or(0);
    let begin_off = kernel
        .isf
        .nested_offset("prb_desc", "text_blk_lpos.begin")
        .unwrap_or(8);
    let next_off = kernel
        .isf
        .nested_offset("prb_desc", "text_blk_lpos.next")
        .unwrap_or(16);

    let seq_off = kernel.isf.field_offset("printk_info", "seq").unwrap_or(0);
    let ts_off = kernel
        .isf
        .field_offset("printk_info", "ts_nsec")
        .unwrap_or(8);
    let text_len_off = kernel
        .isf
        .field_offset("printk_info", "text_len")
        .unwrap_or(16);
    let facility_off = kernel
        .isf
        .field_offset("printk_info", "facility")
        .unwrap_or(18);
    let level_off = kernel
        .isf
        .field_offset("printk_info", "level")
        .unwrap_or(19);
    let caller_off = kernel
        .isf
        .field_offset("printk_info", "caller_id")
        .unwrap_or(20);

    // Bulk read descs, infos, and text_data_ring in 3 contiguous virtual reads
    let descs_buf = kernel
        .layer
        .read(descs_va, (desc_count * desc_size) as usize)?;
    let infos_buf = kernel
        .layer
        .read(infos_va, (desc_count * info_size) as usize)?;
    let text_buf = kernel.layer.read(text_data_va, text_size as usize)?;

    let mut events = Vec::new();
    let max_walk = desc_count.min(head_id.wrapping_sub(tail_id).wrapping_add(1));
    for step in 0..max_walk {
        let id = tail_id.wrapping_add(step) & DESC_ID_MASK;
        let idx = (id & desc_mask) as usize;
        let d_off = idx * (desc_size as usize);
        let i_off = idx * (info_size as usize);
        if d_off + (desc_size as usize) > descs_buf.len()
            || i_off + (info_size as usize) > infos_buf.len()
        {
            continue;
        }

        let sv = u64::from_le_bytes(
            descs_buf[d_off + sv_off as usize..d_off + sv_off as usize + 8]
                .try_into()
                .unwrap(),
        );
        let state = (sv >> DESC_FLAGS_SHIFT) & 3;
        // 1 = committed, 2 = finalized
        if (state != 1 && state != 2) || (sv & DESC_ID_MASK) != id {
            continue;
        }

        let begin = u64::from_le_bytes(
            descs_buf[d_off + begin_off as usize..d_off + begin_off as usize + 8]
                .try_into()
                .unwrap(),
        );
        let next = u64::from_le_bytes(
            descs_buf[d_off + next_off as usize..d_off + next_off as usize + 8]
                .try_into()
                .unwrap(),
        );

        let seq = u64::from_le_bytes(
            infos_buf[i_off + seq_off as usize..i_off + seq_off as usize + 8]
                .try_into()
                .unwrap(),
        );
        let ts_nsec = u64::from_le_bytes(
            infos_buf[i_off + ts_off as usize..i_off + ts_off as usize + 8]
                .try_into()
                .unwrap(),
        );
        let text_len = u16::from_le_bytes(
            infos_buf[i_off + text_len_off as usize..i_off + text_len_off as usize + 2]
                .try_into()
                .unwrap(),
        ) as usize;
        let facility = infos_buf[i_off + facility_off as usize] as i64;
        let level_byte = infos_buf[i_off + level_off as usize];
        let level = (level_byte & 0x07) as i64;
        let caller_id = u32::from_le_bytes(
            infos_buf[i_off + caller_off as usize..i_off + caller_off as usize + 4]
                .try_into()
                .unwrap(),
        );

        let caller = if caller_id & 0x8000_0000 != 0 {
            format!("CPU{}", caller_id & 0x7FFF_FFFF)
        } else {
            format!("T{caller_id}")
        };

        let message = if text_len > 0 && next > begin && (next - begin) <= text_size {
            // Data block starts with 8-byte id, then text; Linux prb wraps blocks to offset 0 when they would straddle ring end.
            let blk_off = (begin & text_mask) as usize;
            let text_start = if blk_off + 8 + text_len <= text_buf.len() {
                blk_off + 8
            } else if 8 + text_len <= text_buf.len() {
                8
            } else {
                blk_off + 8
            };
            let avail = (text_buf.len().saturating_sub(text_start)).min(text_len);
            String::from_utf8_lossy(&text_buf[text_start..text_start + avail]).into_owned()
        } else {
            String::new()
        };

        events.push(PrintkEventRecord {
            seq: seq.to_string(),
            ts_nsec: ts_nsec.to_string(),
            level,
            facility,
            caller,
            message,
        });
    }

    Ok(events)
}
