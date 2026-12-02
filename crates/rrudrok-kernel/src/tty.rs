use crate::processes::{is_kvaddr, KernelFdRecord, ProcessRecord};
use crate::slab::SlabDeadTaskRecord;
use rrudrok_core::capture::RangeStatus;
use rrudrok_core::linux::LinuxKernel;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KernelTtyBufferRecord {
    pub tty_address: String,
    pub link_address: Option<String>,
    pub name: String,
    pub driver_kind: String,
    pub direction: String,
    pub index: i64,
    pub rows: Option<i64>,
    pub cols: Option<i64>,
    pub reachability: String,
    pub host_pid: Option<i64>,
    pub comm: Option<String>,
    pub pod_uid: Option<String>,
    pub container_id: Option<String>,
    pub source_kind: String, // n_tty_read | n_tty_echo | flip_active | flip_free
    pub byte_len: i64,
    pub preview_text: String,
    pub data_sha256: String,
    pub reciprocal_link_valid: bool,
}

#[derive(Default)]
struct TtyAttribution {
    reasons: Vec<String>,
    host_pid: Option<i64>,
    comm: Option<String>,
    pod_uid: Option<String>,
    container_id: Option<String>,
    signal_pgrp_hint: Option<u64>,
}

pub fn scan_tty_buffers(
    kernel: &LinuxKernel,
    processes: &[ProcessRecord],
    fds: &[KernelFdRecord],
    dead_tasks: &[SlabDeadTaskRecord],
) -> Vec<KernelTtyBufferRecord> {
    let mut out = Vec::new();
    let Some(tty_name_off) = kernel.isf.field_offset("tty_struct", "name") else {
        return out;
    };

    let proc_by_key: HashMap<&str, &ProcessRecord> = processes
        .iter()
        .map(|p| (p.process_key.as_str(), p))
        .collect();
    let proc_by_pid: HashMap<i64, &ProcessRecord> =
        processes.iter().map(|p| (p.host_pid, p)).collect();

    let mut tty_map: BTreeMap<u64, TtyAttribution> = BTreeMap::new();
    let mut queue: VecDeque<u64> = VecDeque::new();

    let add_tty = |map: &mut BTreeMap<u64, TtyAttribution>,
                   q: &mut VecDeque<u64>,
                   va: u64,
                   reason: &str,
                   pid: Option<i64>,
                   comm: Option<&str>,
                   pod_uid: Option<&str>,
                   container_id: Option<&str>| {
        if !is_kvaddr(va) {
            return;
        }
        let first = !map.contains_key(&va);
        let attr = map.entry(va).or_default();
        if !attr.reasons.iter().any(|r| r == reason) {
            attr.reasons.push(reason.to_string());
        }
        if attr.host_pid.is_none() {
            attr.host_pid = pid;
        }
        if attr.comm.is_none() {
            attr.comm = comm.map(str::to_string);
        }
        if attr.pod_uid.is_none() {
            attr.pod_uid = pod_uid.map(str::to_string);
        }
        if attr.container_id.is_none() {
            attr.container_id = container_id.map(str::to_string);
        }
        if first {
            q.push_back(va);
        }
    };

    // 1. Live process open FDs (`tty_fops`, `ptmx_fops`, `console_fops`, `hung_up_tty_fops`)
    let mut tty_fops = HashSet::new();
    for sym in ["tty_fops", "ptmx_fops", "console_fops", "hung_up_tty_fops"] {
        if let Some(va) = kernel.symbol_va(sym) {
            tty_fops.insert(va);
        }
    }
    let f_op_off = kernel.isf.field_offset("file", "f_op");
    let f_priv_off = kernel.isf.field_offset("file", "private_data");
    let tfp_tty_off = kernel.isf.field_offset("tty_file_private", "tty");
    let tfp_file_off = kernel.isf.field_offset("tty_file_private", "file");

    if let (Some(fop_o), Some(priv_o), Some(tt_o), Some(tf_o)) =
        (f_op_off, f_priv_off, tfp_tty_off, tfp_file_off)
    {
        for fd in fds {
            let Ok(file_va) = u64::from_str_radix(fd.file_address.trim_start_matches("0x"), 16)
            else {
                continue;
            };
            let Ok(fop) = kernel.layer.read_u64(file_va + fop_o) else {
                continue;
            };
            let is_tty_fop = tty_fops.contains(&fop)
                || fd.path.starts_with("/dev/pts/")
                || fd.path == "/dev/ptmx"
                || fd.path.starts_with("/dev/tty");
            if !is_tty_fop {
                continue;
            }
            let Ok(priv_va) = kernel.layer.read_u64(file_va + priv_o) else {
                continue;
            };
            if !is_kvaddr(priv_va) {
                continue;
            }
            if kernel.layer.read_u64(priv_va + tf_o).ok() != Some(file_va) {
                continue;
            }
            if let Ok(tty_va) = kernel.layer.read_u64(priv_va + tt_o) {
                let proc_rec = proc_by_key.get(fd.process_key.as_str()).copied();
                add_tty(
                    &mut tty_map,
                    &mut queue,
                    tty_va,
                    "live_fd",
                    Some(fd.host_pid),
                    proc_rec.map(|p| p.comm.as_str()),
                    proc_rec.and_then(|p| p.pod_uid.as_deref()),
                    proc_rec.and_then(|p| p.container_id.as_deref()),
                );
            }
        }
    }

    // 2. signal_struct.tty on live processes
    let sig_off = kernel.isf.field_offset("task_struct", "signal");
    let sig_tty_off = kernel.isf.field_offset("signal_struct", "tty");
    if let (Some(so), Some(to)) = (sig_off, sig_tty_off) {
        for p in processes {
            if let Ok(task_va) = u64::from_str_radix(p.task_address.trim_start_matches("0x"), 16) {
                if let Ok(sig_va) = kernel.layer.read_u64(task_va + so) {
                    if is_kvaddr(sig_va) {
                        if let Ok(tty_va) = kernel.layer.read_u64(sig_va + to) {
                            add_tty(
                                &mut tty_map,
                                &mut queue,
                                tty_va,
                                "signal_struct_tty",
                                Some(p.host_pid),
                                Some(p.comm.as_str()),
                                p.pod_uid.as_deref(),
                                p.container_id.as_deref(),
                            );
                        }
                    }
                }
            }
        }
        // Dead tasks from SLAB
        for dt in dead_tasks {
            if let Ok(task_va) = u64::from_str_radix(dt.task_address.trim_start_matches("0x"), 16) {
                if let Ok(sig_va) = kernel.layer.read_u64(task_va + so) {
                    if is_kvaddr(sig_va) {
                        if let Ok(tty_va) = kernel.layer.read_u64(sig_va + to) {
                            add_tty(
                                &mut tty_map,
                                &mut queue,
                                tty_va,
                                "dead_task_signal",
                                dt.host_pid,
                                dt.comm.as_deref(),
                                dt.pod_uid.as_deref(),
                                dt.container_id.as_deref(),
                            );
                        }
                    }
                }
            }
        }
    }

    // 3. Fast SLAB byte carving for residual unreferenced pts/<N> / ptm* tty_structs
    let drv_off = kernel.isf.field_offset("tty_struct", "driver");
    let ops_off = kernel.isf.field_offset("tty_struct", "ops");
    let drv_ops_off = kernel.isf.field_offset("tty_driver", "ops");
    let drv_type_off = kernel.isf.field_offset("tty_driver", "type");
    let link_off = kernel.isf.field_offset("tty_struct", "link");
    let ctrl_pgrp_off = kernel.isf.nested_offset("tty_struct", "ctrl.pgrp");

    let (pty_type, master_sub, slave_sub, console_type) = tty_driver_constants(kernel);

    if let (Some(doff), Some(ooff), Some(do_off), Some(dt_off)) =
        (drv_off, ops_off, drv_ops_off, drv_type_off)
    {
        let mut scanned_bytes = 0u64;
        let max_scan_bytes = 64u64 * 1024 * 1024 * 1024;
        for r in &kernel.case.ranges {
            if r.status != RangeStatus::Selected || scanned_bytes >= max_scan_bytes {
                continue;
            }
            let rlen = r.end - r.start;
            let take = (rlen.min(max_scan_bytes - scanned_bytes)) as usize;
            scanned_bytes += take as u64;
            let Some(bytes) = kernel.case.slice_physical(r.start, take) else {
                continue;
            };
            let mut idx = 0usize;
            while idx + 8 <= bytes.len() {
                let b = bytes[idx];
                if b == b'p' {
                    let is_pts = bytes[idx..].starts_with(b"pts/");
                    let is_ptm = !is_pts && bytes[idx..].starts_with(b"ptm");
                    if is_pts || is_ptm {
                        if let Some(nul) = bytes[idx..bytes.len().min(idx + 20)]
                            .iter()
                            .position(|&c| c == 0)
                        {
                            if nul >= 4 {
                                let pa = r.start + idx as u64;
                                let tty_va = kernel
                                    .direct_base
                                    .wrapping_add(pa)
                                    .wrapping_sub(tty_name_off);
                                if is_kvaddr(tty_va)
                                    && !tty_map.contains_key(&tty_va)
                                    && validate_tty_candidate(
                                        kernel, tty_va, doff, ooff, do_off, dt_off, link_off,
                                    )
                                {
                                    add_tty(
                                        &mut tty_map,
                                        &mut queue,
                                        tty_va,
                                        "slab_carved",
                                        None,
                                        None,
                                        None,
                                        None,
                                    );
                                }
                            }
                        }
                    }
                }
                idx += 1;
            }
        }
    }

    // Decode discovered tty_structs and follow reciprocal links
    let mut decoded = HashSet::new();
    let idx_off = kernel.isf.field_offset("tty_struct", "index").unwrap_or(4);
    let rows_off = kernel.isf.nested_offset("tty_struct", "winsize.ws_row");
    let cols_off = kernel.isf.nested_offset("tty_struct", "winsize.ws_col");
    let ldisc_off = kernel.isf.field_offset("tty_struct", "ldisc");
    let disc_data_off = kernel.isf.field_offset("tty_struct", "disc_data");
    let port_off = kernel.isf.field_offset("tty_struct", "port");
    let ldisc_ops_off = kernel.isf.field_offset("tty_ldisc", "ops");
    let ldisc_tty_off = kernel.isf.field_offset("tty_ldisc", "tty");
    let ldisc_num_off = kernel.isf.field_offset("tty_ldisc_ops", "num");
    let drv_sub_off = kernel.isf.field_offset("tty_driver", "subtype");

    while let Some(tty_va) = queue.pop_front() {
        if !decoded.insert(tty_va) || decoded.len() > 2048 {
            continue;
        }
        let Ok(name) = kernel.layer.read_cstring(tty_va + tty_name_off, 32) else {
            continue;
        };
        if name.is_empty() {
            continue;
        }
        let Some(doff) = drv_off else {
            continue;
        };
        let Ok(drv_va) = kernel.layer.read_u64(tty_va + doff) else {
            continue;
        };
        if !is_kvaddr(drv_va) {
            continue;
        }
        if let (Some(ooff), Some(do_off)) = (ops_off, drv_ops_off) {
            let tty_ops = kernel.layer.read_u64(tty_va + ooff).unwrap_or(0);
            let drv_ops = kernel.layer.read_u64(drv_va + do_off).unwrap_or(1);
            if tty_ops != drv_ops {
                continue;
            }
        }
        let drv_type = drv_type_off
            .and_then(|o| kernel.layer.read_i32(drv_va + o).ok())
            .unwrap_or(-1) as i64;
        let drv_sub = drv_sub_off
            .and_then(|o| kernel.layer.read_i32(drv_va + o).ok())
            .unwrap_or(-1) as i64;

        let driver_kind = if drv_type == pty_type {
            "pty"
        } else if drv_type == console_type {
            "console"
        } else {
            "other"
        }
        .to_string();
        let direction = if drv_type == pty_type && drv_sub == master_sub {
            "output_to_client"
        } else if drv_type == pty_type && drv_sub == slave_sub {
            "input_to_program"
        } else {
            "local_terminal_input"
        }
        .to_string();
        let index = kernel.layer.read_i32(tty_va + idx_off).unwrap_or(0) as i64;
        let rows = rows_off
            .and_then(|o| kernel.layer.read_u16(tty_va + o).ok())
            .map(|v| v as i64);
        let cols = cols_off
            .and_then(|o| kernel.layer.read_u16(tty_va + o).ok())
            .map(|v| v as i64);

        let link_va = link_off
            .and_then(|o| kernel.layer.read_u64(tty_va + o).ok())
            .filter(|&v| is_kvaddr(v));
        let reciprocal_valid = if let (Some(lva), Some(lo)) = (link_va, link_off) {
            kernel.layer.read_u64(lva + lo).ok() == Some(tty_va)
        } else {
            link_va.is_none()
        };

        // Inherit peer attribution from linked PTY partner if available
        if let Some(lva) = link_va {
            if reciprocal_valid {
                let my_attr = tty_map.get(&tty_va);
                let host_pid = my_attr.and_then(|a| a.host_pid);
                let comm = my_attr.and_then(|a| a.comm.clone());
                let pod_uid = my_attr.and_then(|a| a.pod_uid.clone());
                let container_id = my_attr.and_then(|a| a.container_id.clone());
                add_tty(
                    &mut tty_map,
                    &mut queue,
                    lva,
                    "reciprocal_pty_link",
                    host_pid,
                    comm.as_deref(),
                    pod_uid.as_deref(),
                    container_id.as_deref(),
                );
            }
        }

        // Also check ctrl.pgrp -> task matching if still unattributed
        if tty_map.get(&tty_va).and_then(|a| a.host_pid).is_none() {
            if let Some(pg_off) = ctrl_pgrp_off {
                if let Ok(pgrp_va) = kernel.layer.read_u64(tty_va + pg_off) {
                    if is_kvaddr(pgrp_va) {
                        if let Some(pid_num) = resolve_struct_pid_nr(kernel, pgrp_va) {
                            if let Some(p) = proc_by_pid.get(&pid_num) {
                                if let Some(attr) = tty_map.get_mut(&tty_va) {
                                    attr.host_pid = Some(p.host_pid);
                                    attr.comm = Some(p.comm.clone());
                                    attr.pod_uid = p.pod_uid.clone();
                                    attr.container_id = p.container_id.clone();
                                }
                            } else if let Some(attr) = tty_map.get_mut(&tty_va) {
                                attr.host_pid = Some(pid_num);
                                attr.signal_pgrp_hint = Some(pgrp_va);
                            }
                        }
                    }
                }
            }
        }

        let attr = tty_map.get(&tty_va);
        let reachability = attr
            .map(|a| a.reasons.join(","))
            .unwrap_or_else(|| "unknown".to_string());
        let host_pid = attr.and_then(|a| a.host_pid);
        let comm = attr.and_then(|a| a.comm.clone());
        let pod_uid = attr.and_then(|a| a.pod_uid.clone());
        let container_id = attr.and_then(|a| a.container_id.clone());

        // 1) Decode n_tty_data read_buf / echo_buf
        if let (Some(ld_o), Some(dd_o), Some(lo_o), Some(lt_o), Some(ln_o)) = (
            ldisc_off,
            disc_data_off,
            ldisc_ops_off,
            ldisc_tty_off,
            ldisc_num_off,
        ) {
            if let (Ok(ld_va), Ok(data_va)) = (
                kernel.layer.read_u64(tty_va + ld_o),
                kernel.layer.read_u64(tty_va + dd_o),
            ) {
                if is_kvaddr(ld_va) && is_kvaddr(data_va) {
                    let back_tty = kernel.layer.read_u64(ld_va + lt_o).unwrap_or(0);
                    let ldisc_num = kernel
                        .layer
                        .read_u64(ld_va + lo_o)
                        .ok()
                        .filter(|&v| is_kvaddr(v))
                        .and_then(|ov| kernel.layer.read_i32(ov + ln_o).ok())
                        .unwrap_or(-1);
                    if back_tty == tty_va && ldisc_num == 0 {
                        for (src_kind, buf_field, head_field, tail_field) in [
                            ("n_tty_read", "read_buf", "read_head", "read_tail"),
                            ("n_tty_echo", "echo_buf", "echo_head", "echo_tail"),
                        ] {
                            if let Some(ordered) =
                                read_n_tty_ring(kernel, data_va, buf_field, head_field, tail_field)
                            {
                                if !ordered.is_empty() {
                                    let preview =
                                        String::from_utf8_lossy(&ordered[..ordered.len().min(512)])
                                            .into_owned();
                                    let digest = hex::encode(Sha256::digest(&ordered));
                                    out.push(KernelTtyBufferRecord {
                                        tty_address: format!("{tty_va:#x}"),
                                        link_address: link_va.map(|v| format!("{v:#x}")),
                                        name: name.clone(),
                                        driver_kind: driver_kind.clone(),
                                        direction: direction.clone(),
                                        index,
                                        rows,
                                        cols,
                                        reachability: reachability.clone(),
                                        host_pid,
                                        comm: comm.clone(),
                                        pod_uid: pod_uid.clone(),
                                        container_id: container_id.clone(),
                                        source_kind: src_kind.to_string(),
                                        byte_len: ordered.len() as i64,
                                        preview_text: preview,
                                        data_sha256: digest,
                                        reciprocal_link_valid: reciprocal_valid,
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }

        // 2) Decode tty_port.buf flip buffers (active + free residual)
        if let Some(po) = port_off {
            if let Ok(port_va) = kernel.layer.read_u64(tty_va + po) {
                if is_kvaddr(port_va) {
                    let flip_items = read_tty_port_flips(kernel, port_va);
                    for (src_kind, payload) in flip_items {
                        if payload.is_empty() {
                            continue;
                        }
                        let preview = String::from_utf8_lossy(&payload[..payload.len().min(512)])
                            .into_owned();
                        let digest = hex::encode(Sha256::digest(&payload));
                        out.push(KernelTtyBufferRecord {
                            tty_address: format!("{tty_va:#x}"),
                            link_address: link_va.map(|v| format!("{v:#x}")),
                            name: name.clone(),
                            driver_kind: driver_kind.clone(),
                            direction: direction.clone(),
                            index,
                            rows,
                            cols,
                            reachability: reachability.clone(),
                            host_pid,
                            comm: comm.clone(),
                            pod_uid: pod_uid.clone(),
                            container_id: container_id.clone(),
                            source_kind: src_kind.to_string(),
                            byte_len: payload.len() as i64,
                            preview_text: preview,
                            data_sha256: digest,
                            reciprocal_link_valid: reciprocal_valid,
                        });
                    }
                }
            }
        }
    }

    // Propagate peer attribution bidirectionally across valid reciprocal PTY links (ptm <-> pts)
    for rec in &mut out {
        if rec.reciprocal_link_valid && rec.pod_uid.is_none() {
            if let Some(link_va) = rec
                .link_address
                .as_deref()
                .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
            {
                if let Some(peer) = tty_map.get(&link_va) {
                    if peer.pod_uid.is_some() {
                        rec.pod_uid = peer.pod_uid.clone();
                        rec.container_id = peer.container_id.clone();
                    }
                    if rec.host_pid.is_none() {
                        rec.host_pid = peer.host_pid;
                        rec.comm = peer.comm.clone();
                    }
                }
            }
        }
    }

    out
}

fn validate_tty_candidate(
    kernel: &LinuxKernel,
    tty_va: u64,
    drv_off: u64,
    ops_off: u64,
    drv_ops_off: u64,
    drv_type_off: u64,
    link_off: Option<u64>,
) -> bool {
    let Ok(drv_va) = kernel.layer.read_u64(tty_va + drv_off) else {
        return false;
    };
    let Ok(ops_va) = kernel.layer.read_u64(tty_va + ops_off) else {
        return false;
    };
    if !is_kvaddr(drv_va) || !is_kvaddr(ops_va) {
        return false;
    }
    if kernel.layer.read_u64(drv_va + drv_ops_off).ok() != Some(ops_va) {
        return false;
    }
    let dtype = kernel.layer.read_i32(drv_va + drv_type_off).unwrap_or(-1);
    if !(1..=6).contains(&dtype) {
        return false;
    }
    if let Some(lo) = link_off {
        let link = kernel.layer.read_u64(tty_va + lo).unwrap_or(0);
        if link != 0 && (!is_kvaddr(link) || kernel.layer.read_u64(link + lo).ok() != Some(tty_va))
        {
            return false;
        }
    }
    true
}

fn tty_driver_constants(kernel: &LinuxKernel) -> (i64, i64, i64, i64) {
    let mut pty_type = 4;
    let mut console_type = 2;
    let mut master_sub = 1;
    let mut slave_sub = 2;
    if let Some(tf) = kernel.isf.field("tty_driver", "type") {
        if tf.type_info.get("kind").and_then(|v| v.as_str()) == Some("enum") {
            if let Some(ename) = tf.type_info.get("name").and_then(|v| v.as_str()) {
                pty_type = kernel
                    .isf
                    .enum_value(ename, "TTY_DRIVER_TYPE_PTY")
                    .unwrap_or(4);
                console_type = kernel
                    .isf
                    .enum_value(ename, "TTY_DRIVER_TYPE_CONSOLE")
                    .unwrap_or(2);
            }
        }
    }
    if let Some(sf) = kernel.isf.field("tty_driver", "subtype") {
        if sf.type_info.get("kind").and_then(|v| v.as_str()) == Some("enum") {
            if let Some(ename) = sf.type_info.get("name").and_then(|v| v.as_str()) {
                master_sub = kernel.isf.enum_value(ename, "PTY_TYPE_MASTER").unwrap_or(1);
                slave_sub = kernel.isf.enum_value(ename, "PTY_TYPE_SLAVE").unwrap_or(2);
            }
        }
    }
    (pty_type, master_sub, slave_sub, console_type)
}

fn resolve_struct_pid_nr(kernel: &LinuxKernel, pid_va: u64) -> Option<i64> {
    let numbers_off = kernel.isf.field_offset("pid", "numbers")?;
    let nr_off = kernel.isf.field_offset("upid", "nr").unwrap_or(0);
    let nr = kernel.layer.read_i32(pid_va + numbers_off + nr_off).ok()? as i64;
    (nr > 0 && nr <= 4_194_304).then_some(nr)
}

fn read_n_tty_ring(
    kernel: &LinuxKernel,
    data_va: u64,
    buf_field: &str,
    head_field: &str,
    tail_field: &str,
) -> Option<Vec<u8>> {
    let head_off = kernel.isf.field_offset("n_tty_data", head_field)?;
    let tail_off = kernel.isf.field_offset("n_tty_data", tail_field)?;
    let buf_f = kernel.isf.field("n_tty_data", buf_field)?;
    let capacity = buf_f
        .type_info
        .get("count")
        .and_then(|v| v.as_u64())
        .unwrap_or(4096) as usize;
    if capacity == 0 || !capacity.is_power_of_two() || capacity > 65536 {
        return None;
    }
    let head = kernel.layer.read_u64(data_va + head_off).ok()?;
    let tail = kernel.layer.read_u64(data_va + tail_off).ok()?;
    let distance = head.wrapping_sub(tail);
    if distance > capacity as u64 {
        return None;
    }
    let retained = if tail > head {
        capacity
    } else {
        (head as usize).min(capacity)
    };
    if retained == 0 {
        return Some(Vec::new());
    }
    let raw = kernel.layer.read(data_va + buf_f.offset, capacity).ok()?;
    let first = head.wrapping_sub(retained as u64);
    let mut ordered = Vec::with_capacity(retained);
    for i in 0..retained {
        let b = raw[((first.wrapping_add(i as u64)) as usize) & (capacity - 1)];
        if b != 0 {
            ordered.push(b);
        }
    }
    Some(ordered)
}

fn read_tty_port_flips(kernel: &LinuxKernel, port_va: u64) -> Vec<(&'static str, Vec<u8>)> {
    let mut out = Vec::new();
    let Some(buf_off) = kernel.isf.field_offset("tty_port", "buf") else {
        return out;
    };
    let bh = port_va + buf_off;
    let Some(head_off) = kernel.isf.field_offset("tty_bufhead", "head") else {
        return out;
    };
    let free_off = kernel.isf.nested_offset("tty_bufhead", "free.first");

    let size_off = kernel.isf.field_offset("tty_buffer", "size");
    let used_off = kernel.isf.field_offset("tty_buffer", "used");
    let flags_off = kernel.isf.field_offset("tty_buffer", "flags");
    let data_off = kernel.isf.field_offset("tty_buffer", "data");
    let next_off = kernel.isf.field_offset("tty_buffer", "next");
    let free_next_off = kernel.isf.nested_offset("tty_buffer", "free.next");
    let flags_size = kernel
        .isf
        .field("tty_buffer", "flags")
        .and_then(|f| kernel.isf.field_type_size(f))
        .unwrap_or(1);

    let (Some(so), Some(uo), Some(fo), Some(doff), Some(no)) =
        (size_off, used_off, flags_off, data_off, next_off)
    else {
        return out;
    };

    for (mode, start_opt) in [
        ("flip_active", kernel.layer.read_u64(bh + head_off).ok()),
        (
            "flip_free",
            free_off.and_then(|f| kernel.layer.read_u64(bh + f).ok()),
        ),
    ] {
        let mut ptr = start_opt.unwrap_or(0);
        let mut seen = HashSet::new();
        let mut combined = Vec::new();
        while is_kvaddr(ptr) && seen.insert(ptr) && seen.len() <= 256 {
            let Ok(sz) = kernel.layer.read_u32(ptr + so) else {
                break;
            };
            let Ok(used) = kernel.layer.read_u32(ptr + uo) else {
                break;
            };
            let flags = if flags_size == 1 {
                kernel.layer.read_u8(ptr + fo).unwrap_or(0) as u32
            } else {
                kernel.layer.read_u32(ptr + fo).unwrap_or(1)
            };
            if flags_size != 1 && (flags & !1) != 0 {
                break;
            }
            let is_normal = (flags & 1) != 0;
            let cap = if is_normal { sz } else { sz.saturating_mul(2) };
            if sz <= 1048576 && used > 0 && used <= cap {
                if let Ok(bytes) = kernel.layer.read(ptr + doff, (used as usize).min(65536)) {
                    combined.extend_from_slice(&bytes);
                    if combined.len() >= 65536 {
                        break;
                    }
                }
            }
            ptr = if mode == "flip_active" {
                kernel.layer.read_u64(ptr + no).unwrap_or(0)
            } else {
                free_next_off
                    .and_then(|fno| kernel.layer.read_u64(ptr + fno).ok())
                    .unwrap_or(0)
            };
        }
        if !combined.is_empty() {
            out.push((mode, combined));
        }
    }

    out
}
