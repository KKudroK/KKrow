//! Direct Schema v13 physical LiME memory inventory & ISF kernel structure/field writer.
//! Pre-decodes all ISF struct fields during `analyze` so `show structure` performs zero
//! read-time bit decoding or ISF parsing, and extracts attached classic/extended socket BPF filters.

use crate::blob_store::{
    addr_to_blob, pack_with_hash_if_new, parse_hex_addr, split_zero_pages, BlobWriter, PackedBlob,
};
use anyhow::{ensure, Context, Result};
use kkrow_core::{
    capture::{DumpCase, RangeStatus},
    isf::{Isf, IsfField},
    linux::LinuxKernel,
};
use kkrow_kernel::KernelAnalysisReport;
use kkrow_kernel::{
    network::interfaces::{host_interfaces, namespace_interface_ip, task_net_namespace},
    processes::is_kvaddr,
};
use rayon::prelude::*;
use rusqlite::{params, Connection};
use serde_json::{json, Value};
use sha2::Digest;
use std::collections::{BTreeMap, BTreeSet, HashMap};

const CHUNK: u64 = 256 * 1024;
const LIME_INPUT_ID: &str = "lime:primary";
const MAX_KERNEL_STRUCTURES: usize = 8_192;

pub(crate) fn backfill_pod_interface_ips_v13(
    db: &Connection,
    node_id: &str,
    report: &KernelAnalysisReport,
) -> Result<()> {
    let mut namespace_pods = BTreeMap::<u32, BTreeSet<String>>::new();
    let mut pod_namespaces = BTreeMap::<String, BTreeSet<u32>>::new();
    let mut namespace_addresses = BTreeMap::<u32, BTreeSet<u64>>::new();
    for process in &report.processes {
        let Some(uid) = crate::net::normalize_pod_uid(process.pod_uid.as_deref()) else {
            continue;
        };
        let Some(inum) = process
            .netns_inum
            .and_then(|n| u32::try_from(n).ok())
            .filter(|&n| n > 0)
        else {
            continue;
        };
        namespace_pods.entry(inum).or_default().insert(uid.clone());
        pod_namespaces.entry(uid).or_default().insert(inum);
        if let Some((address, observed_inum)) = parse_hex_addr(&process.task_address)
            .filter(|&task| is_kvaddr(task))
            .and_then(|task| task_net_namespace(&report.kernel, task))
        {
            if observed_inum == inum {
                namespace_addresses.entry(inum).or_default().insert(address);
            }
        }
    }

    let mut assignments = BTreeMap::<_, Vec<_>>::new();
    for (inum, pods) in namespace_pods {
        let Some(uid) = pods
            .first()
            .filter(|uid| pods.len() == 1 && pod_namespaces[*uid].len() == 1)
        else {
            continue;
        };
        let Some(address) = namespace_addresses
            .get(&inum)
            .filter(|set| set.len() == 1)
            .and_then(BTreeSet::first)
        else {
            continue;
        };
        if let Some(ip) = namespace_interface_ip(&report.kernel, *address) {
            assignments.entry(ip).or_default().push((uid.clone(), inum));
        }
    }
    let mut update = db.prepare_cached(
        "UPDATE pods SET pod_ip = ?1, basis_json = json_set(basis_json, '$.pod_ip_source', 'netns_interface')
         WHERE node_id = ?2 AND pod_uid = ?3 AND netns_inum = ?4 AND pod_ip IS NULL
           AND NOT EXISTS (SELECT 1 FROM pods other WHERE other.node_id = ?2 AND other.pod_uid <> ?3 AND other.pod_ip = ?1)",
    )?;
    for (ip, pods) in assignments {
        if let [(uid, inum)] = pods.as_slice() {
            update.execute(params![ip.to_string(), node_id, uid, inum])?;
        }
    }
    Ok(())
}

pub(crate) fn readable_prefix(case: &DumpCase, address: u64, length: usize) -> Option<&[u8]> {
    if let Some(bytes) = case.slice_physical(address, length) {
        return Some(bytes);
    }
    let mut lo = 0;
    let mut hi = length;
    while lo + 1 < hi {
        let mid = lo + (hi - lo) / 2;
        if case.slice_physical(address, mid).is_some() {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    (lo > 0).then(|| case.slice_physical(address, lo)).flatten()
}

/// Stream LiME physical memory ranges directly into v13 `memory_regions`, `memory_extents`,
/// and `content_blobs` with 4 KiB page-level zero coalescing and parallel Rayon batch hashing/packing.
pub(crate) fn save_physical_v13(
    db: &Connection,
    blobs: &mut BlobWriter,
    node_id: &str,
    case: &DumpCase,
) -> Result<()> {
    const PACK_BATCH: usize = 128;

    enum ExtentPlan<'a> {
        Direct {
            region_idx: i64,
            offset: i64,
            len: i64,
            status: &'static str,
            source_offset: Option<i64>,
        },
        Stored {
            region_idx: i64,
            offset: i64,
            len: i64,
            source_offset: i64,
            slice: &'a [u8],
        },
    }

    let mut ins_region = db.prepare_cached(
        "INSERT INTO memory_regions(
            node_id, input_id, region_index, start_addr_be, byte_length,
            file_offset, file_length, flags, status, kind, path
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL, ?8, ?9, NULL)",
    )?;
    let mut ins_extent = db.prepare_cached(
        "INSERT INTO memory_extents(
            node_id, input_id, region_index, extent_offset, byte_length,
            status, source_file_offset, content_sha256
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
    )?;

    let flush_plans = |plans: &mut Vec<ExtentPlan<'_>>,
                       blobs: &mut BlobWriter,
                       ins_extent: &mut rusqlite::CachedStatement<'_>|
     -> Result<()> {
        if plans.is_empty() {
            return Ok(());
        }
        let seen = blobs.seen();
        let stored_slices: Vec<&[u8]> = plans
            .iter()
            .filter_map(|p| match p {
                ExtentPlan::Stored { slice, .. } => Some(*slice),
                ExtentPlan::Direct { .. } => None,
            })
            .collect();
        let packed: Vec<PackedBlob> = stored_slices
            .par_iter()
            .map(|s| pack_with_hash_if_new(s, seen))
            .collect();
        let mut packed_iter = packed.into_iter();
        for plan in plans.drain(..) {
            match plan {
                ExtentPlan::Direct {
                    region_idx,
                    offset,
                    len,
                    status,
                    source_offset,
                } => {
                    ins_extent.execute(params![
                        node_id,
                        LIME_INPUT_ID,
                        region_idx,
                        offset,
                        len,
                        status,
                        source_offset,
                        Option::<&[u8]>::None,
                    ])?;
                }
                ExtentPlan::Stored {
                    region_idx,
                    offset,
                    len,
                    source_offset,
                    slice,
                } => {
                    let (hash, packed_opt) =
                        packed_iter.next().expect("packed count matches stored");
                    let sha = if let Some((enc, data)) = packed_opt {
                        blobs.put_prepacked(db, hash, enc, slice.len(), &data)?
                    } else {
                        hash
                    };
                    ins_extent.execute(params![
                        node_id,
                        LIME_INPUT_ID,
                        region_idx,
                        offset,
                        len,
                        "stored",
                        source_offset,
                        &sha[..],
                    ])?;
                }
            }
        }
        Ok(())
    };

    let mut plans: Vec<ExtentPlan<'_>> = Vec::with_capacity(PACK_BATCH * 2);
    let mut stored_in_batch = 0usize;
    let mut partial = false;

    for (idx, r) in case.ranges.iter().enumerate() {
        let len = r
            .end
            .checked_sub(r.start)
            .context("Invalid physical range")?;
        ensure!(len > 0, "Empty LiME range at {:#x}", r.start);
        let selected = r.status == RangeStatus::Selected;
        ins_region.execute(params![
            node_id,
            LIME_INPUT_ID,
            idx as i64,
            &addr_to_blob(r.start)[..],
            len as i64,
            r.payload_offset.map(|v| v as i64),
            selected.then_some(len as i64),
            r.status.as_str(),
            format!("lime_{}", r.status.as_str()),
        ])?;
        if !selected {
            let ext_status = match r.status {
                RangeStatus::OutsideRecordedRam => "unavailable",
                RangeStatus::PolicyExcluded => "policy_excluded",
                _ => "excluded",
            };
            plans.push(ExtentPlan::Direct {
                region_idx: idx as i64,
                offset: 0,
                len: len as i64,
                status: ext_status,
                source_offset: None,
            });
            continue;
        }
        let mut pos = 0u64;
        while pos < len {
            let addr = r.start + pos;
            let mut n = (len - pos).min(CHUNK) as usize;
            let source_offset = r.payload_offset.and_then(|o| o.checked_add(pos));
            let bytes = readable_prefix(case, addr, n);
            match (bytes, source_offset) {
                (Some(b), Some(so)) => {
                    n = b.len();
                    for (rel_off, run_len, is_zero) in split_zero_pages(b) {
                        let abs_off = pos + rel_off as u64;
                        let abs_so = so + rel_off as u64;
                        if is_zero {
                            if let Some(ExtentPlan::Direct {
                                region_idx,
                                offset,
                                len: prev_len,
                                status,
                                source_offset: Some(prev_so),
                            }) = plans.last_mut()
                            {
                                if *region_idx == idx as i64
                                    && *status == "zero"
                                    && (*offset + *prev_len) == abs_off as i64
                                    && (*prev_so + *prev_len) == abs_so as i64
                                {
                                    *prev_len += run_len as i64;
                                    continue;
                                }
                            }
                            plans.push(ExtentPlan::Direct {
                                region_idx: idx as i64,
                                offset: abs_off as i64,
                                len: run_len as i64,
                                status: "zero",
                                source_offset: Some(abs_so as i64),
                            });
                        } else {
                            plans.push(ExtentPlan::Stored {
                                region_idx: idx as i64,
                                offset: abs_off as i64,
                                len: run_len as i64,
                                source_offset: abs_so as i64,
                                slice: &b[rel_off..rel_off + run_len],
                            });
                            stored_in_batch += 1;
                            if stored_in_batch >= PACK_BATCH {
                                flush_plans(&mut plans, blobs, &mut ins_extent)?;
                                stored_in_batch = 0;
                            }
                        }
                    }
                }
                _ => {
                    partial = true;
                    n = n.min(4096 - (addr % 4096) as usize);
                    plans.push(ExtentPlan::Direct {
                        region_idx: idx as i64,
                        offset: pos as i64,
                        len: n as i64,
                        status: "read_error",
                        source_offset: source_offset.map(|v| v as i64),
                    });
                }
            }
            pos += n as u64;
        }
    }
    flush_plans(&mut plans, blobs, &mut ins_extent)?;

    let (status, detail) = if case.ranges.is_empty() {
        (
            "unavailable",
            "The capture contains no recorded physical ranges",
        )
    } else if partial {
        (
            "partial",
            "Some declared LiME bytes or original source offsets could not be recovered",
        )
    } else {
        (
            "complete",
            "Inventory of declared LiME ranges; addresses outside the recorded ranges have no evidence.",
        )
    };
    db.execute(
        "UPDATE inputs SET inventory_status = ?1, inventory_detail = ?2
         WHERE node_id = ?3 AND input_id = ?4",
        params![status, detail, node_id, LIME_INPUT_ID],
    )?;
    Ok(())
}

// Named ISF pointer links traversed from root objects.
const LINKS: &[(&str, &str, &str)] = &[
    ("task_struct", "cred", "cred"),
    ("task_struct", "real_cred", "cred"),
    ("task_struct", "mm", "mm_struct"),
    ("task_struct", "files", "files_struct"),
    ("task_struct", "nsproxy", "nsproxy"),
    ("files_struct", "fdt", "fdtable"),
    ("sock", "sk_filter", "sk_filter"),
    ("sk_filter", "prog", "bpf_prog"),
    ("bpf_prog", "aux", "bpf_prog_aux"),
    ("bpf_prog", "orig_prog", "sock_fprog_kern"),
];

const PRIVATE_FILES: &[(&str, &str)] = &[
    ("pipefifo_fops", "pipe_inode_info"),
    ("eventfd_fops", "eventfd_ctx"),
    ("eventpoll_fops", "eventpoll"),
];

fn private_file_type(
    kernel: &LinuxKernel,
    operations: u64,
) -> Option<(&'static str, &'static str)> {
    let mut matches = PRIVATE_FILES.iter().copied().filter(|(sym, _)| {
        kernel.isf.symbol_addr(sym).is_some_and(|v| v != 0)
            && kernel.symbol_va(sym) == Some(operations)
    });
    let found = matches.next()?;
    matches.next().is_none().then_some(found)
}

#[derive(Clone, Debug)]
struct StructSpan {
    offset: u64,
    physical: u64,
    file_offset: u64,
    length: u64,
}

type StructBytesRead = (Vec<u8>, Vec<u8>, Vec<StructSpan>, u64);

fn read_struct_bytes(kernel: &LinuxKernel, address: u64, size: u64) -> Result<StructBytesRead> {
    let sz = size as usize;
    let mut bytes = vec![0u8; sz];
    let mut present_bits = vec![0u8; sz.div_ceil(8)];
    let mut spans = Vec::new();
    let mut pos = 0u64;
    let mut available = 0u64;

    while pos < size {
        let Some(va) = address.checked_add(pos) else {
            break;
        };
        let mut n = (4096 - va % 4096).min(size - pos);
        let physical = kernel.layer.translate(va).ok().and_then(|pa| {
            let range = kernel.case.find_range(pa)?;
            if range.status != RangeStatus::Selected {
                return None;
            }
            let off = range.payload_offset?.checked_add(pa - range.start)?;
            n = n.min(range.end - pa);
            Some((pa, off))
        });
        if let Some((pa, file_offset)) = physical {
            if let Some(slice) = readable_prefix(&kernel.case, pa, n as usize) {
                let take = slice.len() as u64;
                bytes[pos as usize..(pos + take) as usize].copy_from_slice(slice);
                for bidx in pos as usize..(pos + take) as usize {
                    present_bits[bidx >> 3] |= 1u8 << (bidx & 7);
                }
                spans.push(StructSpan {
                    offset: pos,
                    physical: pa,
                    file_offset,
                    length: take,
                });
                available += take;
                n = take;
            }
        }
        pos += n;
    }
    Ok((bytes, present_bits, spans, available))
}

fn width_bits(isf: &Isf, field: &IsfField, placement: u64) -> Option<(u64, u64)> {
    let ty = &field.type_info;
    let start = placement.checked_mul(8)?;
    if ty["kind"] == "bitfield" {
        return Some((
            start.checked_add(ty["bit_position"].as_u64()?)?,
            ty["bit_length"].as_u64()?,
        ));
    }
    let bytes = if ty["kind"] == "array" {
        ty["count"]
            .as_u64()?
            .checked_mul(isf.value_type_size(&ty["subtype"])?)?
    } else {
        isf.value_type_size(ty)?
    };
    Some((start, bytes.checked_mul(8)?))
}

fn format_isf_type(ty: &Value) -> String {
    match ty["kind"].as_str().unwrap_or("") {
        "pointer" => {
            let sub = format_isf_type(&ty["subtype"]);
            format!("{sub} *")
        }
        "array" => {
            let sub = format_isf_type(&ty["subtype"]);
            let cnt = ty["count"].as_u64().unwrap_or(0);
            format!("{sub}[{cnt}]")
        }
        "bitfield" => format!(
            "bitfield<{}:{}>",
            ty["bit_position"].as_u64().unwrap_or(0),
            ty["bit_length"].as_u64().unwrap_or(0)
        ),
        "struct" | "union" | "enum" => {
            let k = ty["kind"].as_str().unwrap_or("struct");
            let n = ty["name"].as_str().unwrap_or("anon");
            format!("{k} {n}")
        }
        "base" => ty["name"].as_str().unwrap_or("base").to_string(),
        other => {
            if let Some(n) = ty["name"].as_str() {
                n.to_string()
            } else {
                other.to_string()
            }
        }
    }
}

struct DecodedMember {
    name: String,
    field_type: String,
    byte_offset: u64,
    bit_offset: u64,
    bit_length: u64,
    status: &'static str,
    decoded_value: Option<String>,
    raw_hex: Option<String>,
    pointer_target: Option<u64>,
    pointer_target_type: Option<String>,
    is_struct_pointer: bool,
}

fn decode_field_from_buf(
    isf: &Isf,
    member_name: &str,
    field: &IsfField,
    placement: u64,
    object_size: u64,
    bytes: &[u8],
    present_bits: &[u8],
) -> DecodedMember {
    let ftype = format_isf_type(&field.type_info);
    let kind = field.type_info["kind"].as_str().unwrap_or("unknown");
    let pointer_target_type = (kind == "pointer")
        .then(|| field.type_info["subtype"]["name"].as_str())
        .flatten()
        .map(str::to_string);
    let is_struct_pointer =
        kind == "pointer" && field.type_info["subtype"]["kind"].as_str() == Some("struct");

    let Some((bit_off, bit_len)) = width_bits(isf, field, placement) else {
        return DecodedMember {
            name: member_name.to_string(),
            field_type: ftype,
            byte_offset: placement,
            bit_offset: placement * 8,
            bit_length: 0,
            status: "unavailable",
            decoded_value: None,
            raw_hex: None,
            pointer_target: None,
            pointer_target_type,
            is_struct_pointer,
        };
    };
    let end_bit = bit_off.saturating_add(bit_len);
    if bit_len == 0 || end_bit > object_size.saturating_mul(8) {
        return DecodedMember {
            name: member_name.to_string(),
            field_type: ftype,
            byte_offset: bit_off / 8,
            bit_offset: bit_off,
            bit_length: bit_len,
            status: "unavailable",
            decoded_value: None,
            raw_hex: None,
            pointer_target: None,
            pointer_target_type,
            is_struct_pointer,
        };
    }
    let start_byte = (bit_off / 8) as usize;
    let end_byte = end_bit.div_ceil(8) as usize;
    let ok = end_byte <= bytes.len()
        && (start_byte..end_byte).all(|b| {
            present_bits
                .get(b >> 3)
                .is_some_and(|mask| (mask & (1u8 << (b & 7))) != 0)
        });
    if !ok {
        return DecodedMember {
            name: member_name.to_string(),
            field_type: ftype,
            byte_offset: start_byte as u64,
            bit_offset: bit_off,
            bit_length: bit_len,
            status: "read_error",
            decoded_value: None,
            raw_hex: None,
            pointer_target: None,
            pointer_target_type,
            is_struct_pointer,
        };
    }

    let raw = &bytes[start_byte..end_byte];
    let raw_hex = (raw.len() <= 32).then(|| hex::encode(raw));
    let mut decoded_value = None;
    let mut pointer_target = None;

    if (1..=64).contains(&bit_len) && raw.len() <= 16 {
        let word = raw
            .iter()
            .enumerate()
            .fold(0u128, |acc, (i, &b)| acc | (u128::from(b) << (8 * i)));
        let mask = if bit_len == 64 {
            u128::from(u64::MAX)
        } else {
            (1u128 << bit_len) - 1
        };
        let uval = ((word >> (bit_off % 8)) & mask) as u64;
        if kind == "pointer" {
            pointer_target = Some(uval);
            decoded_value = Some(format!("{uval:#x}"));
        } else {
            let base = field.type_info["name"]
                .as_str()
                .and_then(|s| isf.base_types.get(s));
            decoded_value = match (kind, base) {
                ("base", Some(b)) if b.kind == "int" && b.signed => {
                    let sval = if bit_len == 64 {
                        uval as i64
                    } else {
                        ((uval << (64 - bit_len)) as i64) >> (64 - bit_len)
                    };
                    Some(format!("{sval} ({uval:#x})"))
                }
                ("base", Some(b)) if matches!(b.kind.as_str(), "int" | "char" | "bool") => {
                    Some(format!("{uval} ({uval:#x})"))
                }
                ("enum" | "bitfield", _) => Some(format!("{uval} ({uval:#x})")),
                _ => raw_hex.as_ref().map(|h| format!("0x{h}")),
            };
        }
    } else if kind == "array"
        && field.type_info["subtype"]["kind"].as_str() == Some("base")
        && field.type_info["subtype"]["name"].as_str() == Some("char")
        && raw.len() <= 64
    {
        let nul = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
        if let Ok(s) = std::str::from_utf8(&raw[..nul]) {
            if !s.is_empty() && !s.chars().any(|c| c.is_control()) {
                decoded_value = Some(s.to_string());
            }
        }
    }

    DecodedMember {
        name: member_name.to_string(),
        field_type: ftype,
        byte_offset: start_byte as u64,
        bit_offset: bit_off,
        bit_length: bit_len,
        status: "available",
        decoded_value,
        raw_hex,
        pointer_target,
        pointer_target_type,
        is_struct_pointer,
    }
}

/// Persist ISF kernel structures, pre-decoded full member JSON blobs, indexed forensic link
/// `kernel_field_reads`, and attached `socket_filters` (with BPF bytecode in `content_blobs`).
pub(crate) fn save_kernel_structures_v13(
    db: &Connection,
    blobs: &mut BlobWriter,
    node_id: &str,
    report: &KernelAnalysisReport,
) -> Result<()> {
    let kernel = &report.kernel;
    let mut pending: BTreeSet<(&'static str, u64)> = BTreeSet::new();
    let mut owners: HashMap<(&'static str, u64), (&'static str, String)> = HashMap::new();
    let mut sock_by_filter: HashMap<u64, u64> = HashMap::new();
    let mut sock_by_prog: HashMap<u64, u64> = HashMap::new();
    let mut sock_by_fprog: HashMap<u64, (u64, u64)> = HashMap::new();

    let mut add = |ty: &'static str, raw: &str, okind: &'static str, okey: String| {
        if let Some(a) = parse_hex_addr(raw) {
            if is_kvaddr(a) {
                pending.insert((ty, a));
                owners.entry((ty, a)).or_insert((okind, okey));
            }
        }
    };

    for p in &report.processes {
        add(
            "task_struct",
            &p.task_address,
            "process",
            p.process_key.clone(),
        );
    }
    for s in &report.network.sockets {
        add("sock", &s.sock_address, "socket", s.sock_address.clone());
    }
    for f in &report.fds {
        add(
            "file",
            &f.file_address,
            "open_file",
            format!("{}:{}", f.process_key, f.fd),
        );
        if let Some(a) = &f.pipe_inode_addr {
            add("pipe_inode_info", a, "pipe", a.clone());
        }
    }
    for t in &report.tty_buffers {
        add("tty_struct", &t.tty_address, "tty", t.tty_address.clone());
    }
    for n in &report.network.arp_neighbors {
        add(
            "neighbour",
            &n.neighbour_address,
            "neighbor",
            n.neighbour_address.clone(),
        );
    }
    for c in &report.network.conntrack {
        add("nf_conn", &c.ct_address, "conntrack", c.ct_address.clone());
    }
    // Save interface identities even when their address lists are empty. They
    // take priority over bulk FD/socket objects in the shared inventory budget.
    let mut interface_objects = Vec::new();
    let (interfaces, traversal_omissions) = host_interfaces(kernel);
    for interface in interfaces {
        add(
            "net_device",
            &format!("{:#x}", interface.kernel_address),
            "host_interface",
            serde_json::to_string(&(interface.netns_inum, &interface.name))?,
        );
        interface_objects.push(("net_device", interface.kernel_address));
        for (ip, address) in interface.addresses {
            let kind = if ip.is_ipv4() {
                "in_ifaddr"
            } else {
                "inet6_ifaddr"
            };
            add(
                kind,
                &format!("{address:#x}"),
                "host_interface_address",
                serde_json::to_string(&(interface.netns_inum, &interface.name, ip))?,
            );
            interface_objects.push((kind, address));
        }
    }
    let mut interface_objects = interface_objects.into_iter();

    let mut seen_layouts: BTreeSet<&'static str> = BTreeSet::new();
    let mut seen_structs: BTreeSet<(&'static str, u64)> = BTreeSet::new();
    let mut ins_layout = db.prepare_cached(
        "INSERT OR IGNORE INTO kernel_type_layouts(node_id, type_name, size_bytes, fields_json)
         VALUES (?1, ?2, ?3, ?4)",
    )?;
    let mut ins_struct = db.prepare_cached(
        "INSERT OR REPLACE INTO kernel_structures(
            node_id, type_name, addr_be, size_bytes, status, available_bytes,
            fragment_count, owner_kind, owner_key, spans_json, content_sha256, decoded_sha256
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
    )?;
    let mut ins_field = db.prepare_cached(
        "INSERT OR REPLACE INTO kernel_field_reads(
            node_id, type_name, addr_be, field_ordinal, field_name, field_type,
            byte_offset, bit_offset, bit_length, status, decoded_value, raw_hex, pointer_target_be
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
    )?;
    let mut ins_filter = db.prepare_cached(
        "INSERT OR REPLACE INTO socket_filters(
            node_id, sock_addr_be, filter_index, prog_addr_be, filter_kind,
            insn_count, summary, content_sha256
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
    )?;

    let mut filter_count_by_sock: HashMap<u64, i64> = HashMap::new();
    let mut saved_count = 0usize;
    let mut omitted_count = traversal_omissions;

    while let Some((name, address)) = interface_objects.next().or_else(|| pending.pop_first()) {
        if !seen_structs.insert((name, address)) {
            continue;
        }
        if saved_count >= MAX_KERNEL_STRUCTURES {
            omitted_count += 1;
            continue;
        }
        let Some(ty) = kernel.isf.user_types.get(name) else {
            continue;
        };
        if ty.size == 0 || ty.size > 16 * 1024 * 1024 || address.checked_add(ty.size).is_none() {
            continue;
        }

        // Persist ISF layout once per (node_id, type_name).
        if seen_layouts.insert(name) {
            let mut layout_fields: Vec<(u64, String, Value)> = ty
                .fields
                .iter()
                .map(|(m, f)| {
                    (
                        f.offset,
                        m.clone(),
                        json!({
                            "member": m,
                            "offset": f.offset,
                            "type": format_isf_type(&f.type_info),
                            "type_info": f.type_info,
                        }),
                    )
                })
                .collect();
            layout_fields.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
            let fjson: Vec<Value> = layout_fields.into_iter().map(|(_, _, v)| v).collect();
            ins_layout.execute(params![
                node_id,
                name,
                ty.size as i64,
                serde_json::to_string(&fjson)?,
            ])?;
        }

        let (bytes, present_bits, spans, available) = read_struct_bytes(kernel, address, ty.size)?;
        let status = if available == ty.size {
            "complete"
        } else if available > 0 {
            "partial"
        } else {
            "unavailable"
        };

        // Pre-decode ALL struct members once during analyze so `show structure` is strictly read-only.
        let mut sorted_members: Vec<(&str, &IsfField)> =
            ty.fields.iter().map(|(k, v)| (k.as_str(), v)).collect();
        sorted_members.sort_by(|a, b| a.1.offset.cmp(&b.1.offset).then_with(|| a.0.cmp(b.0)));

        let mut decoded_all = Vec::with_capacity(sorted_members.len());
        let mut key_reads: Vec<DecodedMember> = Vec::new();
        let mut private_type: Option<(&'static str, &'static str)> = None;
        let mut orig_prog_len: Option<u64> = None;
        let mut orig_prog_filter_va: Option<u64> = None;
        let mut bpf_prog_len: Option<u64> = None;
        let mut bpf_prog_type: Option<u64> = None;
        let mut bpf_has_orig_prog = false;

        let link_set: BTreeSet<&str> = LINKS
            .iter()
            .filter(|&&(src, _, _)| src == name)
            .map(|&(_, f, _)| f)
            .collect();

        for (mname, field) in &sorted_members {
            let dm = decode_field_from_buf(
                &kernel.isf,
                mname,
                field,
                field.offset,
                ty.size,
                &bytes,
                &present_bits,
            );

            // Follow named ISF pointer links & socket filter chains.
            if let Some(target) = dm.pointer_target.filter(|&a| is_kvaddr(a)) {
                if name == "file" && *mname == "f_op" {
                    private_type = private_file_type(kernel, target);
                }
                if name == "file" && *mname == "private_data" {
                    if let Some((_, dst_ty)) = private_type {
                        if !seen_structs.contains(&(dst_ty, target)) {
                            pending.insert((dst_ty, target));
                        }
                    }
                }
                if let Some(&(_, _, dst_ty)) = LINKS.iter().find(|&&(src, f, dst)| {
                    src == name && f == *mname && dm.pointer_target_type.as_deref() == Some(dst)
                }) {
                    if dm.is_struct_pointer {
                        if name == "sock" && *mname == "sk_filter" {
                            sock_by_filter.insert(target, address);
                        } else if name == "sk_filter" && *mname == "prog" {
                            if let Some(&sock_va) = sock_by_filter.get(&address) {
                                sock_by_prog.insert(target, sock_va);
                            }
                        } else if name == "bpf_prog" && *mname == "orig_prog" {
                            bpf_has_orig_prog = true;
                            if let Some(&sock_va) = sock_by_prog.get(&address) {
                                sock_by_fprog.insert(target, (sock_va, address));
                            }
                        }
                        if !seen_structs.contains(&(dst_ty, target)) {
                            pending.insert((dst_ty, target));
                        }
                    }
                }
            }

            if name == "sock_fprog_kern" && dm.status == "available" {
                if *mname == "len" {
                    orig_prog_len = dm
                        .decoded_value
                        .as_deref()
                        .and_then(|s| s.split_whitespace().next())
                        .and_then(|s| s.parse::<u64>().ok());
                } else if *mname == "filter" {
                    orig_prog_filter_va = dm.pointer_target.filter(|&a| is_kvaddr(a));
                }
            }
            if name == "bpf_prog" && dm.status == "available" {
                if *mname == "len" {
                    bpf_prog_len = dm
                        .decoded_value
                        .as_deref()
                        .and_then(|s| s.split_whitespace().next())
                        .and_then(|s| s.parse::<u64>().ok());
                } else if *mname == "type" {
                    bpf_prog_type = dm
                        .decoded_value
                        .as_deref()
                        .and_then(|s| s.split_whitespace().next())
                        .and_then(|s| s.parse::<u64>().ok());
                }
            }

            decoded_all.push(json!({
                "member": dm.name,
                "type": dm.field_type,
                "byte_offset": dm.byte_offset,
                "bit_offset": dm.bit_offset,
                "bit_width": dm.bit_length,
                "status": dm.status,
                "value": dm.decoded_value,
                "raw_hex": dm.raw_hex,
                "pointer_target": dm.pointer_target.map(|a| format!("{a:#x}")),
            }));

            let store_in_field_reads = link_set.contains(*mname)
                || matches!(name, "cred" | "sk_filter" | "bpf_prog" | "sock_fprog_kern")
                || (*mname == "private_data" && name == "file");
            if store_in_field_reads {
                key_reads.push(dm);
            }
        }

        // Also decode nested kuid_t / kgid_t scalars on `cred`.
        if name == "cred" {
            for nested in [
                "uid.val", "gid.val", "suid.val", "sgid.val", "euid.val", "egid.val",
            ] {
                if let Some((off, nf)) = kernel.isf.nested_field(name, nested) {
                    let dm = decode_field_from_buf(
                        &kernel.isf,
                        nested,
                        nf,
                        off,
                        ty.size,
                        &bytes,
                        &present_bits,
                    );
                    key_reads.push(dm);
                }
            }
        }

        let spans_json: Vec<Value> = spans
            .iter()
            .map(|s| {
                json!({
                    "instance_offset": s.offset,
                    "phys_addr": format!("{:#x}", s.physical),
                    "lime_offset": s.file_offset,
                    "length": s.length,
                })
            })
            .collect();

        let content_sha = if available > 0 {
            Some(blobs.put_bytes(db, &bytes)?)
        } else {
            None
        };
        let decoded_sha = blobs.put_json(db, &decoded_all)?;
        let (okind, okey) = owners
            .get(&(name, address))
            .map(|(k, v)| (Some(*k), Some(v.as_str())))
            .unwrap_or((None, None));
        let addr_blob = addr_to_blob(address);

        ins_struct.execute(params![
            node_id,
            name,
            &addr_blob[..],
            ty.size as i64,
            status,
            available as i64,
            spans.len() as i64,
            okind,
            okey,
            serde_json::to_string(&spans_json)?,
            content_sha.as_ref().map(|h| &h[..]),
            &decoded_sha[..],
        ])?;

        for (ord, dm) in key_reads.into_iter().enumerate() {
            let pblob = dm.pointer_target.map(addr_to_blob);
            ins_field.execute(params![
                node_id,
                name,
                &addr_blob[..],
                ord as i64,
                dm.name,
                dm.field_type,
                dm.byte_offset as i64,
                dm.bit_offset as i64,
                dm.bit_length as i64,
                dm.status,
                dm.decoded_value,
                dm.raw_hex,
                pblob.as_ref().map(|b| &b[..]),
            ])?;
        }

        // Emit `socket_filters` when a socket's classic BPF `sock_fprog_kern` or eBPF `bpf_prog` is decoded.
        if name == "sock_fprog_kern" {
            if let Some(&(sock_va, prog_va)) = sock_by_fprog.get(&address) {
                let insn_len = orig_prog_len.unwrap_or(0).min(4096);
                let byte_len = insn_len.saturating_mul(8);
                let mut raw_bytecode = Vec::new();
                if let Some(fva) = orig_prog_filter_va.filter(|_| byte_len > 0) {
                    let (b, _, _, got) = read_struct_bytes(kernel, fva, byte_len)?;
                    if got == byte_len {
                        raw_bytecode = b;
                    }
                }
                let summary = if !raw_bytecode.is_empty() {
                    Some(decode_cbpf_summary(&raw_bytecode))
                } else {
                    Some(format!("cBPF ({insn_len} insns)"))
                };
                let bsha = (!raw_bytecode.is_empty())
                    .then(|| blobs.put_bytes(db, &raw_bytecode))
                    .transpose()?;
                let fidx = filter_count_by_sock.entry(sock_va).or_insert(0);
                let idx = *fidx;
                *fidx += 1;
                ins_filter.execute(params![
                    node_id,
                    &addr_to_blob(sock_va)[..],
                    idx,
                    &addr_to_blob(prog_va)[..],
                    "cbpf",
                    insn_len as i64,
                    summary,
                    bsha.as_ref().map(|h| &h[..]),
                ])?;
            }
        } else if name == "bpf_prog" && !bpf_has_orig_prog {
            if let Some(&sock_va) = sock_by_prog.get(&address) {
                let insn_len = bpf_prog_len.unwrap_or(0);
                let fidx = filter_count_by_sock.entry(sock_va).or_insert(0);
                let idx = *fidx;
                *fidx += 1;
                let summary = format!(
                    "eBPF prog type={} len={} insns",
                    bpf_prog_type
                        .map(|t| t.to_string())
                        .unwrap_or_else(|| "?".into()),
                    insn_len
                );
                ins_filter.execute(params![
                    node_id,
                    &addr_to_blob(sock_va)[..],
                    idx,
                    &addr_to_blob(address)[..],
                    "ebpf",
                    insn_len as i64,
                    summary,
                    Option::<&[u8]>::None,
                ])?;
            }
        }

        saved_count += 1;
    }

    db.execute(
        "INSERT INTO coverage(node_id, subsystem, scope_kind, item_count, capped, limit_value, omitted_count, status, note)
         VALUES (?1, 'kernel_structures', 'isf_structs', ?2, ?3, ?4, ?5, ?6, ?7)",
        params![node_id, saved_count as i64, omitted_count > 0, MAX_KERNEL_STRUCTURES as i64,
                omitted_count as i64, if omitted_count > 0 { "capped" } else { "complete_for_policy" },
                if traversal_omissions > 0 { "Counts are kernel structures. Omitted count includes at least one entry per truncated interface or address list." } else { "Counts are kernel structures" }],
    )?;

    // Store page-cache file extents directly into `file_extents` + `content_blobs`.
    save_file_extents_v13(db, blobs, node_id, report)?;
    Ok(())
}

fn save_file_extents_v13(
    db: &Connection,
    blobs: &mut BlobWriter,
    node_id: &str,
    report: &KernelAnalysisReport,
) -> Result<()> {
    const FILE_PACK_BATCH: usize = 128;

    let case = &report.kernel.case;
    let mut ins_file = db.prepare_cached(
        "INSERT OR REPLACE INTO files(
            node_id, file_id, path, fs_type, inode_addr_be, inode_number,
            size_bytes, cached_pages, cached_bytes, unlinked, status, sha256, issues_json
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
    )?;
    let mut ins_ext = db.prepare_cached(
        "INSERT OR REPLACE INTO file_extents(
            node_id, file_id, file_offset, phys_addr_be, source_file_offset,
            byte_length, content_sha256, read_error
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
    )?;

    struct PendingExt<'a> {
        file_id: &'a str,
        foff: i64,
        pblob: [u8; 8],
        soff: Option<i64>,
        blen: i64,
        slice: Option<&'a [u8]>,
        rerr: Option<&'static str>,
    }

    let flush_extents = |pending: &mut Vec<PendingExt<'_>>,
                         blobs: &mut BlobWriter,
                         ins_ext: &mut rusqlite::CachedStatement<'_>|
     -> Result<()> {
        if pending.is_empty() {
            return Ok(());
        }
        let seen = blobs.seen();
        let slices: Vec<&[u8]> = pending.iter().filter_map(|p| p.slice).collect();
        let packed: Vec<PackedBlob> = slices
            .par_iter()
            .map(|s| pack_with_hash_if_new(s, seen))
            .collect();
        let mut packed_iter = packed.into_iter();
        for ext in pending.drain(..) {
            let csha = if let Some(slice) = ext.slice {
                let (hash, packed_opt) = packed_iter.next().expect("packed count matches slices");
                let sha = if let Some((enc, data)) = packed_opt {
                    blobs.put_prepacked(db, hash, enc, slice.len(), &data)?
                } else {
                    hash
                };
                Some(sha)
            } else {
                None
            };
            ins_ext.execute(params![
                node_id,
                ext.file_id,
                ext.foff,
                &ext.pblob[..],
                ext.soff,
                ext.blen,
                csha.as_ref().map(|h| &h[..]),
                ext.rerr,
            ])?;
        }
        Ok(())
    };

    let mut pending_exts: Vec<PendingExt<'_>> = Vec::with_capacity(FILE_PACK_BATCH * 2);
    let mut slices_in_batch = 0usize;

    for f in &report.dcache_files {
        let ino_blob = parse_hex_addr(&f.inode_address).map(addr_to_blob);
        let ino_num = f.inode_number.parse::<i64>().ok();
        let issues_json = serde_json::to_string(&f.issues)?;

        // Compute whole-file SHA-256 when contiguous complete extents cover [0..size_bytes].
        let mut full_hasher = (f.size_bytes > 0
            && f.size_bytes <= 64 * 1024 * 1024
            && f.cached_bytes >= f.size_bytes)
            .then(sha2::Sha256::new);
        let mut hashed_up_to = 0u64;
        let mut sorted_exts = f.extents.clone();
        sorted_exts.sort_by_key(|e| e.file_offset);

        let mut file_exts = Vec::new();
        for ext in &sorted_exts {
            let mut rel = 0u64;
            while rel < ext.length {
                let phys = ext.phys_addr.saturating_add(rel);
                let want = (ext.length - rel).min(CHUNK) as usize;
                let source_off = case
                    .find_range(phys)
                    .filter(|r| r.status == RangeStatus::Selected)
                    .and_then(|r| r.payload_offset?.checked_add(phys - r.start));
                if let Some(slice) = case.slice_physical(phys, want) {
                    if let Some(ref mut h) = full_hasher {
                        let foff = ext.file_offset.saturating_add(rel);
                        if foff == hashed_up_to {
                            use sha2::Digest;
                            let remain =
                                (f.size_bytes as u64).saturating_sub(hashed_up_to) as usize;
                            let take = slice.len().min(remain);
                            h.update(&slice[..take]);
                            hashed_up_to += take as u64;
                        }
                    }
                    file_exts.push(PendingExt {
                        file_id: f.file_id.as_str(),
                        foff: ext.file_offset.saturating_add(rel) as i64,
                        pblob: addr_to_blob(phys),
                        soff: source_off.map(|v| v as i64),
                        blen: slice.len() as i64,
                        slice: Some(slice),
                        rerr: None,
                    });
                    rel += slice.len() as u64;
                } else {
                    file_exts.push(PendingExt {
                        file_id: f.file_id.as_str(),
                        foff: ext.file_offset.saturating_add(rel) as i64,
                        pblob: addr_to_blob(phys),
                        soff: source_off.map(|v| v as i64),
                        blen: want as i64,
                        slice: None,
                        rerr: Some("physical_bytes_unavailable"),
                    });
                    rel += want as u64;
                }
            }
        }

        let file_sha = full_hasher.and_then(|h| {
            use sha2::Digest;
            (hashed_up_to == f.size_bytes as u64).then(|| hex::encode(h.finalize()))
        });

        ins_file.execute(params![
            node_id,
            f.file_id,
            f.path,
            f.fs_type,
            ino_blob.as_ref().map(|b| &b[..]),
            ino_num,
            f.size_bytes,
            f.cached_pages,
            f.cached_bytes,
            if f.unlinked != 0 { 1i64 } else { 0i64 },
            f.status,
            file_sha,
            issues_json,
        ])?;

        for ext in file_exts {
            let has_slice = ext.slice.is_some();
            pending_exts.push(ext);
            if has_slice {
                slices_in_batch += 1;
                if slices_in_batch >= FILE_PACK_BATCH {
                    flush_extents(&mut pending_exts, blobs, &mut ins_ext)?;
                    slices_in_batch = 0;
                }
            }
        }
    }
    flush_extents(&mut pending_exts, blobs, &mut ins_ext)?;
    Ok(())
}

/// Deterministic factual summary of Linux classic BPF (`sock_filter[N]`) instructions.
pub(crate) fn decode_cbpf_summary(raw: &[u8]) -> String {
    let mut ops = Vec::new();
    for (idx, chunk) in raw.chunks_exact(8).enumerate() {
        if idx >= 16 {
            ops.push(format!("... (+{} more insns)", raw.len() / 8 - 16));
            break;
        }
        let code = u16::from_le_bytes([chunk[0], chunk[1]]);
        let jt = chunk[2];
        let jf = chunk[3];
        let k = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
        let class = code & 0x07;
        let text = match class {
            0x00 | 0x01 => {
                let reg = if class == 0x00 { "ld" } else { "ldx" };
                let sz = match code & 0x18 {
                    0x00 => "",
                    0x08 => "h",
                    0x10 => "b",
                    _ => "?",
                };
                match code & 0xe0 {
                    0x20 => format!("{reg}{sz} [{k}]"),
                    0x40 => format!("{reg}{sz} [x+{k}]"),
                    0x00 => format!("{reg}{sz} #{k:#x}"),
                    0x60 => format!("{reg}{sz} M[{k}]"),
                    0x80 => format!("{reg}{sz} len"),
                    0xa0 => format!("{reg}{sz} 4*([{k}]&0xf)"),
                    _ => format!("{reg}{sz} op={code:#x} k={k:#x}"),
                }
            }
            0x02 => format!("st M[{k}]"),
            0x03 => format!("stx M[{k}]"),
            0x04 => {
                let op = match code & 0xf0 {
                    0x00 => "add",
                    0x10 => "sub",
                    0x20 => "mul",
                    0x30 => "div",
                    0x40 => "or",
                    0x50 => "and",
                    0x60 => "lsh",
                    0x70 => "rsh",
                    0x80 => "neg",
                    0x90 => "mod",
                    0xa0 => "xor",
                    _ => "alu",
                };
                if (code & 0x08) != 0 {
                    format!("{op} x")
                } else {
                    format!("{op} #{k:#x}")
                }
            }
            0x05 => {
                let op = match code & 0xf0 {
                    0x00 => "ja",
                    0x10 => "jeq",
                    0x20 => "jgt",
                    0x30 => "jge",
                    0x40 => "jset",
                    _ => "jmp",
                };
                if op == "ja" {
                    format!("ja +{k}")
                } else if (code & 0x08) != 0 {
                    format!("{op} x jt={jt} jf={jf}")
                } else {
                    format!("{op} #{k:#x} jt={jt} jf={jf}")
                }
            }
            0x06 => {
                if (code & 0x18) == 0x10 {
                    "ret a".to_string()
                } else {
                    format!("ret #{k:#x}")
                }
            }
            0x07 => {
                if (code & 0x80) != 0 {
                    "txa".to_string()
                } else {
                    "tax".to_string()
                }
            }
            _ => format!("op={code:#x} k={k:#x}"),
        };
        ops.push(text);
    }
    let mut header = BTreeMap::new();
    header.insert("insns", raw.len() / 8);
    format!("cBPF ({} insns): {}", header["insns"], ops.join("; "))
}
