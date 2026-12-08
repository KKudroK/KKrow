//! Direct Schema v13 ELF64 Core memory & note inventory writer.
//! Streams PT_LOAD extents into `memory_regions`/`memory_extents`/`content_blobs`,
//! manifest gaps into `memory_gaps`, and PT_NOTE records into `elf_notes`/`elf_threads`/`elf_file_mappings`.

use crate::blob_store::{
    addr_to_blob, pack_with_hash_if_new, split_zero_pages, BlobWriter, PackedBlob,
};
use anyhow::{ensure, Context, Result};
use kkrow_core::elf_core::{
    normalize_file_byte_ranges, FileByteRange, ManifestMemoryGap, MappingInfo, PodTarget,
};
use rayon::prelude::*;
use rusqlite::{params, Connection};
use serde_json::{json, Value};
use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::Path;

pub(crate) const CHUNK: usize = 256 * 1024;

#[derive(Clone, Copy)]
pub(crate) struct ProgramHeader {
    pub(crate) index: u64,
    pub(crate) kind: u32,
    pub(crate) flags: u32,
    pub(crate) offset: u64,
    pub(crate) vaddr: u64,
    pub(crate) filesz: u64,
    pub(crate) memsz: u64,
}

pub(crate) struct ProgramHeaders {
    pub(crate) entries: Vec<ProgramHeader>,
    pub(crate) declared: u64,
    pub(crate) truncated: bool,
    pub(crate) machine: u16,
}

#[inline]
fn u16_at(b: &[u8], i: usize) -> u16 {
    u16::from_le_bytes(b[i..i + 2].try_into().unwrap())
}

#[inline]
fn u32_at(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(b[i..i + 4].try_into().unwrap())
}

#[inline]
fn i32_at(b: &[u8], i: usize) -> i32 {
    i32::from_le_bytes(b[i..i + 4].try_into().unwrap())
}

#[inline]
fn u64_at(b: &[u8], i: usize) -> u64 {
    u64::from_le_bytes(b[i..i + 8].try_into().unwrap())
}

#[inline]
fn i64_at(b: &[u8], i: usize) -> i64 {
    i64::from_le_bytes(b[i..i + 8].try_into().unwrap())
}

pub(crate) fn word(data: &[u8], at: usize, len: usize) -> u64 {
    let mut bytes = [0u8; 8];
    bytes[..len].copy_from_slice(&data[at..at + len]);
    u64::from_le_bytes(bytes)
}

pub(crate) fn program_headers(file: &mut File, len: u64) -> Result<ProgramHeaders> {
    let mut reader = BufReader::new(file);
    let mut eh = [0u8; 64];
    reader
        .read_exact(&mut eh)
        .context("Incomplete ELF header")?;
    ensure!(
        &eh[..6] == b"\x7fELF\x02\x01" && u16_at(&eh, 16) == 4,
        "Expected an ELF64 little-endian Core"
    );
    let start = u64_at(&eh, 32);
    let stride = u64::from(u16_at(&eh, 54));
    let count = u16_at(&eh, 56);
    let declared = if count == 0xffff {
        let section = u64_at(&eh, 40);
        ensure!(
            section > 0 && u16_at(&eh, 58) >= 64,
            "Missing ELF extended program header count"
        );
        reader.seek(SeekFrom::Start(section))?;
        let mut sh = [0u8; 64];
        reader
            .read_exact(&mut sh)
            .context("Incomplete ELF extended count")?;
        u64::from(u32_at(&sh, 44))
    } else {
        u64::from(count)
    };
    ensure!(
        declared == 0 || (stride >= 56 && start >= 64),
        "Invalid ELF program header table"
    );
    let available = if declared == 0 || len.saturating_sub(start) < 56 {
        0
    } else {
        (1 + (len - start - 56) / stride).min(declared)
    };
    let mut entries = Vec::new();
    if available > 0 {
        reader.seek(SeekFrom::Start(start))?;
    }
    for index in 0..available {
        let mut ph = [0u8; 56];
        reader.read_exact(&mut ph)?;
        let kind = u32_at(&ph, 0);
        if matches!(kind, 1 | 4) {
            entries.push(ProgramHeader {
                index,
                kind,
                flags: u32_at(&ph, 4),
                offset: u64_at(&ph, 8),
                vaddr: u64_at(&ph, 16),
                filesz: u64_at(&ph, 32),
                memsz: u64_at(&ph, 40),
            });
        }
        if stride != 56 && index + 1 < available {
            reader.seek_relative((stride - 56) as i64)?;
        }
    }
    Ok(ProgramHeaders {
        entries,
        declared,
        truncated: available < declared,
        machine: u16_at(&eh, 18),
    })
}

pub(crate) fn uncovered_ranges(
    start: u64,
    end: u64,
    covered: &[FileByteRange],
) -> Vec<FileByteRange> {
    let mut cur = start;
    let mut gaps = Vec::new();
    let first = covered.partition_point(|r| r.end <= start);
    for r in covered[first..].iter().take_while(|r| r.start < end) {
        if cur < r.start {
            gaps.push(FileByteRange {
                start: cur,
                end: r.start,
            });
        }
        cur = cur.max(r.end);
    }
    if cur < end {
        gaps.push(FileByteRange { start: cur, end });
    }
    gaps
}

fn note_kind(owner: &[u8], ty: u64, machine: u16) -> &'static str {
    match (owner.strip_suffix(&[0]).unwrap_or(owner), ty, machine) {
        (b"CORE", 1, 62) => "NT_PRSTATUS",
        (b"CORE", 2, 62) => "NT_FPREGSET",
        (b"CORE", 3, 62) => "NT_PRPSINFO",
        (b"CORE", 6, _) => "NT_AUXV",
        (b"CORE", 0x4649_4c45, _) => "NT_FILE",
        (b"CORE", 0x5349_4749, _) => "NT_SIGINFO",
        (b"LINUX", 0x202, 62) => "NT_X86_XSTATE",
        _ => "unknown",
    }
}

fn flags_to_perms(flags: u32) -> String {
    format!(
        "{}{}{}",
        if (flags & 4) != 0 { 'r' } else { '-' },
        if (flags & 2) != 0 { 'w' } else { '-' },
        if (flags & 1) != 0 { 'x' } else { '-' },
    )
}

fn set_input_inventory_status(
    db: &Connection,
    node_id: &str,
    input_id: &str,
    status: &str,
    detail: &str,
) -> Result<()> {
    db.execute(
        "UPDATE inputs SET inventory_status = ?1, inventory_detail = ?2
         WHERE node_id = ?3 AND input_id = ?4",
        params![status, detail, node_id, input_id],
    )?;
    Ok(())
}

/// Stream one ELF64 Core file directly into v13 `memory_regions`, `memory_gaps`,
/// `memory_extents`, `elf_notes`, `elf_threads`, `elf_file_mappings`, and `content_blobs`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn store_core_v13(
    db: &Connection,
    blobs: &mut BlobWriter,
    node_id: &str,
    input_id: &str,
    core_path: &Path,
    target: Option<&PodTarget>,
    manifest_gaps: Option<(&str, &[ManifestMemoryGap])>,
) -> Result<()> {
    let mappings: &[MappingInfo] = target
        .map(|t| t.manifest_mappings.as_slice())
        .unwrap_or_default();

    let gaps: &[ManifestMemoryGap] = if let Some((manifest_id, gaps)) = manifest_gaps {
        let mut ins_gap = db.prepare_cached(
            "INSERT INTO memory_gaps(
                node_id, input_id, gap_index, manifest_input_id, start_addr_be,
                byte_length, status, reason, errno
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        )?;
        for (idx, gap) in gaps.iter().enumerate() {
            let len = gap.end.saturating_sub(gap.start);
            ins_gap.execute(params![
                node_id,
                input_id,
                idx as i64,
                manifest_id,
                &addr_to_blob(gap.start)[..],
                len as i64,
                gap.status,
                gap.reason,
                gap.errno,
            ])?;
        }
        gaps
    } else {
        &[]
    };

    let opened = (|| -> Result<_> {
        let mut file = File::open(core_path)?;
        let len = file.metadata()?.len();
        let headers = program_headers(&mut file, len)?;
        Ok((file, len, headers))
    })();

    let (mut file, file_len, headers) = match opened {
        Ok(v) => v,
        Err(err) => {
            set_input_inventory_status(db, node_id, input_id, "unavailable", &format!("{err:#}"))?;
            return Ok(());
        }
    };

    let mut issue: Option<String> = headers
        .truncated
        .then(|| "Truncated program header table".to_string());

    // Stream PT_LOAD segments into memory_regions + memory_extents + content_blobs.
    let mut ins_region = db.prepare_cached(
        "INSERT INTO memory_regions(
            node_id, input_id, region_index, start_addr_be, byte_length,
            file_offset, file_length, flags, status, kind, path
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
    )?;
    let mut ins_extent = db.prepare_cached(
        "INSERT INTO memory_extents(
            node_id, input_id, region_index, extent_offset, byte_length,
            status, source_file_offset, content_sha256
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
    )?;

    const PACK_BATCH: usize = 64;

    enum CoreExtentPlan {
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
            bytes: Vec<u8>,
        },
    }

    let flush_plans = |plans: &mut Vec<CoreExtentPlan>,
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
                CoreExtentPlan::Stored { bytes, .. } => Some(bytes.as_slice()),
                CoreExtentPlan::Direct { .. } => None,
            })
            .collect();
        let packed: Vec<PackedBlob> = stored_slices
            .par_iter()
            .map(|s| pack_with_hash_if_new(s, seen))
            .collect();
        let mut packed_iter = packed.into_iter();
        for plan in plans.drain(..) {
            match plan {
                CoreExtentPlan::Direct {
                    region_idx,
                    offset,
                    len,
                    status,
                    source_offset,
                } => {
                    ins_extent.execute(params![
                        node_id,
                        input_id,
                        region_idx,
                        offset,
                        len,
                        status,
                        source_offset,
                        Option::<&[u8]>::None,
                    ])?;
                }
                CoreExtentPlan::Stored {
                    region_idx,
                    offset,
                    len,
                    source_offset,
                    bytes,
                } => {
                    let (hash, packed_opt) =
                        packed_iter.next().expect("packed count matches stored");
                    let sha = if let Some((enc, data)) = packed_opt {
                        blobs.put_prepacked(db, hash, enc, bytes.len(), &data)?
                    } else {
                        hash
                    };
                    ins_extent.execute(params![
                        node_id,
                        input_id,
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

    let mut covered = Vec::new();
    let mut buffer = vec![0u8; CHUNK];
    let mut max_region_idx = headers.declared;
    let mut plans: Vec<CoreExtentPlan> = Vec::with_capacity(PACK_BATCH * 2);
    let mut stored_in_batch = 0usize;

    for h in headers.entries.iter().filter(|h| h.kind == 1) {
        let valid = h.filesz <= h.memsz
            && h.memsz <= i64::MAX as u64
            && h.offset <= i64::MAX as u64
            && h.offset
                .checked_add(h.filesz)
                .is_some_and(|v| v <= i64::MAX as u64)
            && (h.memsz == 0 || h.vaddr.checked_add(h.memsz - 1).is_some());
        if !valid {
            let msg = format!("Invalid PT_LOAD geometry at program header {}", h.index);
            db.execute(
                "INSERT INTO diagnostics(node_id, stage, severity, code, target_id, message)
                 VALUES (?1, 'memory_inventory', 'warning', 'invalid_load', ?2, ?3)",
                params![node_id, target.map(|t| t.target_id.as_str()), msg],
            )?;
            issue.get_or_insert(msg);
            continue;
        }
        max_region_idx = max_region_idx.max(h.index + 1);
        let mapped_path = mappings
            .iter()
            .find(|m| m.start <= h.vaddr && h.vaddr < m.end && !m.path.is_empty())
            .map(|m| m.path.as_str());
        ins_region.execute(params![
            node_id,
            input_id,
            h.index as i64,
            &addr_to_blob(h.vaddr)[..],
            h.memsz as i64,
            h.offset as i64,
            h.filesz as i64,
            h.flags as i64,
            if h.filesz == h.memsz {
                "complete"
            } else {
                "partial"
            },
            "elf_pt_load",
            mapped_path,
        ])?;
        if !mappings.is_empty() || !gaps.is_empty() {
            covered.push(FileByteRange {
                start: h.vaddr,
                end: h.vaddr.saturating_add(h.memsz),
            });
        }

        let file_bytes = h.filesz.min(file_len.saturating_sub(h.offset));
        let mut cursor = 0u64;
        let mut seek_needed = true;
        while cursor < file_bytes {
            let n = (file_bytes - cursor).min(CHUNK as u64) as usize;
            let bytes = &mut buffer[..n];
            let offset = h.offset + cursor;
            let read_res = (|| {
                if seek_needed {
                    file.seek(SeekFrom::Start(offset))?;
                }
                file.read(bytes)
            })();
            match read_res {
                Ok(0) => {
                    let rem = file_bytes - cursor;
                    issue.get_or_insert_with(|| "Core ended before the declared file size".into());
                    plans.push(CoreExtentPlan::Direct {
                        region_idx: h.index as i64,
                        offset: cursor as i64,
                        len: rem as i64,
                        status: "truncated",
                        source_offset: Some(offset as i64),
                    });
                    cursor += rem;
                    seek_needed = false;
                }
                Ok(got) => {
                    let slice = &bytes[..got];
                    for (rel_off, run_len, is_zero) in split_zero_pages(slice) {
                        let abs_cursor = cursor + rel_off as u64;
                        let abs_offset = offset + rel_off as u64;
                        if is_zero {
                            plans.push(CoreExtentPlan::Direct {
                                region_idx: h.index as i64,
                                offset: abs_cursor as i64,
                                len: run_len as i64,
                                status: "zero",
                                source_offset: Some(abs_offset as i64),
                            });
                        } else {
                            plans.push(CoreExtentPlan::Stored {
                                region_idx: h.index as i64,
                                offset: abs_cursor as i64,
                                len: run_len as i64,
                                source_offset: abs_offset as i64,
                                bytes: slice[rel_off..rel_off + run_len].to_vec(),
                            });
                            stored_in_batch += 1;
                            if stored_in_batch >= PACK_BATCH {
                                flush_plans(&mut plans, blobs, &mut ins_extent)?;
                                stored_in_batch = 0;
                            }
                        }
                    }
                    cursor += got as u64;
                    seek_needed = false;
                }
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(err) => {
                    issue.get_or_insert_with(|| {
                        format!("Core read error at file offset {offset}: {err}")
                    });
                    let step = (file_bytes - cursor).min(4096 - offset % 4096);
                    plans.push(CoreExtentPlan::Direct {
                        region_idx: h.index as i64,
                        offset: cursor as i64,
                        len: step as i64,
                        status: "read_error",
                        source_offset: Some(offset as i64),
                    });
                    cursor += step;
                    seek_needed = true;
                }
            }
        }
        if file_bytes < h.filesz {
            plans.push(CoreExtentPlan::Direct {
                region_idx: h.index as i64,
                offset: file_bytes as i64,
                len: (h.filesz - file_bytes) as i64,
                status: "truncated",
                source_offset: Some((h.offset + file_bytes) as i64),
            });
            issue
                .get_or_insert_with(|| "PT_LOAD data extends past the end of the Core file".into());
        }
        if h.filesz < h.memsz {
            plans.push(CoreExtentPlan::Direct {
                region_idx: h.index as i64,
                offset: h.filesz as i64,
                len: (h.memsz - h.filesz) as i64,
                status: "not_captured",
                source_offset: None,
            });
            issue.get_or_insert_with(|| "PT_LOAD memory has no corresponding file bytes".into());
        }
    }
    flush_plans(&mut plans, blobs, &mut ins_extent)?;

    // Synthesize uncovered manifest gap extents outside PT_LOAD segments.
    let load_ranges = normalize_file_byte_ranges(&covered);
    let mut gap_region_idx = max_region_idx;
    let mut annotated = Vec::new();
    for gap in gaps {
        for range in uncovered_ranges(gap.start, gap.end, &load_ranges) {
            let len = range.end - range.start;
            ins_region.execute(params![
                node_id,
                input_id,
                gap_region_idx as i64,
                &addr_to_blob(range.start)[..],
                len as i64,
                Option::<i64>::None,
                Option::<i64>::None,
                gap.flags.map(i64::from),
                gap.status,
                "manifest_gap",
                Option::<&str>::None,
            ])?;
            ins_extent.execute(params![
                node_id,
                input_id,
                gap_region_idx as i64,
                0i64,
                len as i64,
                normalize_extent_status(&gap.status),
                Option::<i64>::None,
                Option::<&[u8]>::None,
            ])?;
            gap_region_idx += 1;
            annotated.push(range);
        }
        if gap.status == "read_error" {
            issue.get_or_insert_with(|| "PodDump recorded a memory read failure".to_string());
        }
    }
    let mut known = load_ranges;
    known.extend(annotated);
    let known = normalize_file_byte_ranges(&known);
    let explicit_end = gap_region_idx;
    for m in mappings {
        for range in uncovered_ranges(m.start, m.end, &known) {
            let len = range.end - range.start;
            ins_region.execute(params![
                node_id,
                input_id,
                gap_region_idx as i64,
                &addr_to_blob(range.start)[..],
                len as i64,
                Option::<i64>::None,
                Option::<i64>::None,
                i64::from(m.flags),
                "not_captured",
                "manifest_gap",
                (!m.path.is_empty()).then_some(m.path.as_str()),
            ])?;
            ins_extent.execute(params![
                node_id,
                input_id,
                gap_region_idx as i64,
                0i64,
                len as i64,
                "not_captured",
                Option::<i64>::None,
                Option::<&[u8]>::None,
            ])?;
            gap_region_idx += 1;
        }
    }
    if gap_region_idx > explicit_end {
        issue.get_or_insert_with(|| {
            "Selected manifest mappings include ranges without a PT_LOAD".into()
        });
    }

    // Store PT_NOTE descriptors into elf_notes, elf_threads, elf_file_mappings.
    if let Some(note_issue) = store_notes_v13(
        db,
        blobs,
        node_id,
        input_id,
        &mut file,
        file_len,
        headers.machine,
        &headers.entries,
        mappings,
    )? {
        issue.get_or_insert(note_issue);
    }

    if let Some(msg) = issue {
        set_input_inventory_status(db, node_id, input_id, "partial", &msg)?;
    } else {
        set_input_inventory_status(
            db,
            node_id,
            input_id,
            "complete",
            "ELF64 Core segments and notes inventoried",
        )?;
    }
    Ok(())
}

fn normalize_extent_status(raw: &str) -> &'static str {
    match raw {
        "stored" => "stored",
        "zero" => "zero",
        "excluded" => "excluded",
        "policy_excluded" => "policy_excluded",
        "not_captured" => "not_captured",
        "truncated" => "truncated",
        "read_error" => "read_error",
        _ => "unavailable",
    }
}

#[allow(clippy::too_many_arguments)]
fn store_notes_v13(
    db: &Connection,
    blobs: &mut BlobWriter,
    node_id: &str,
    input_id: &str,
    file: &mut File,
    file_len: u64,
    machine: u16,
    entries: &[ProgramHeader],
    manifest_mappings: &[MappingInfo],
) -> Result<Option<String>> {
    let mut note_index = 0i64;
    let mut thread_index = 0i64;
    let mut mapping_index = 0i64;
    let mut last_thread_index: Option<i64> = None;
    let mut issue: Option<String> = None;

    let mut ins_note = db.prepare_cached(
        "INSERT INTO elf_notes(
            node_id, input_id, note_index, note_name, note_type, kind,
            file_offset, descriptor_length, decode_state, content_sha256, decoded_json
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
    )?;
    let mut ins_thread = db.prepare_cached(
        "INSERT INTO elf_threads(
            node_id, input_id, thread_index, tid, pid, ppid, pgrp, sid,
            current_signal, si_signo, si_code, si_errno, sigpend, sighold,
            utime_us, stime_us, fault_addr_be, sig_sender_pid, sig_sender_uid,
            rip_be, rsp_be, rbp_be, rax_be, orig_rax, regs_json
         ) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8,
            ?9, ?10, ?11, ?12, ?13, ?14,
            ?15, ?16, ?17, ?18, ?19,
            ?20, ?21, ?22, ?23, ?24, ?25
         )",
    )?;
    let mut upd_thread_sig = db.prepare_cached(
        "UPDATE elf_threads
         SET si_signo = COALESCE(?1, si_signo),
             si_code = COALESCE(?2, si_code),
             si_errno = COALESCE(?3, si_errno),
             fault_addr_be = COALESCE(?4, fault_addr_be),
             sig_sender_pid = COALESCE(?5, sig_sender_pid),
             sig_sender_uid = COALESCE(?6, sig_sender_uid)
         WHERE node_id = ?7 AND input_id = ?8 AND thread_index = ?9",
    )?;
    let mut ins_map = db.prepare_cached(
        "INSERT INTO elf_file_mappings(
            node_id, input_id, mapping_index, start_va_be, end_va_be,
            page_offset, perms, dev, inode, path, source
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
    )?;

    for header in entries.iter().filter(|h| h.kind == 4) {
        if header
            .offset
            .checked_add(header.filesz)
            .is_none_or(|end| end > i64::MAX as u64)
        {
            issue.get_or_insert_with(|| {
                format!(
                    "Invalid PT_NOTE geometry at program header {}",
                    header.index
                )
            });
            continue;
        }
        let have = header
            .filesz
            .min(file_len.saturating_sub(header.offset))
            .min(64 * 1024 * 1024);
        if have < header.filesz {
            issue.get_or_insert_with(|| "truncated_note_segment".into());
        }
        let mut data = vec![0u8; have as usize];
        if have > 0 {
            file.seek(SeekFrom::Start(header.offset))?;
            file.read_exact(&mut data)?;
        }
        let mut cursor = 0usize;
        while cursor < data.len() {
            let tail = &data[cursor..];
            if tail.len() < 12 {
                issue.get_or_insert_with(|| "incomplete_note_header".into());
                break;
            }
            let name_size = word(tail, 0, 4) as usize;
            let desc_size = word(tail, 4, 4) as usize;
            let ty = word(tail, 8, 4);
            let desc_start = 12 + name_size.next_multiple_of(4);
            let next = desc_start.saturating_add(desc_size.next_multiple_of(4));
            if next > tail.len() || desc_start > tail.len() {
                issue.get_or_insert_with(|| "incomplete_note_record".into());
                break;
            }
            let owner = &tail[12..12 + name_size];
            let owner_label =
                String::from_utf8_lossy(owner.strip_suffix(&[0]).unwrap_or(owner)).into_owned();
            let kind = note_kind(owner, ty, machine);
            let desc = &tail[desc_start..desc_start + desc_size];
            let desc_sha = if desc.is_empty() {
                None
            } else {
                Some(blobs.put_bytes(db, desc)?)
            };

            let (decode_state, decoded_val) = decode_note_to_v13(
                kind,
                desc,
                node_id,
                input_id,
                &mut thread_index,
                &mut last_thread_index,
                &mut mapping_index,
                &mut ins_thread,
                &mut upd_thread_sig,
                &mut ins_map,
            )?;

            ins_note.execute(params![
                node_id,
                input_id,
                note_index,
                owner_label,
                ty as i64,
                kind,
                (header.offset + (cursor + desc_start) as u64) as i64,
                desc_size as i64,
                decode_state,
                desc_sha.as_ref().map(|h| &h[..]),
                decoded_val.map(|v| v.to_string()),
            ])?;
            note_index += 1;
            cursor += next;
        }
    }

    // Preserve PodDump manifest mappings (which carry perms, dev, inode).
    for m in manifest_mappings {
        if m.end <= m.start {
            continue;
        }
        ins_map.execute(params![
            node_id,
            input_id,
            mapping_index,
            &addr_to_blob(m.start)[..],
            &addr_to_blob(m.end)[..],
            m.file_offset as i64,
            flags_to_perms(m.flags),
            m.dev.as_deref(),
            m.inode.map(|v| v as i64),
            m.path.as_str(),
            "manifest",
        ])?;
        mapping_index += 1;
    }

    Ok(issue)
}

#[allow(clippy::too_many_arguments)]
fn decode_note_to_v13(
    kind: &str,
    data: &[u8],
    node_id: &str,
    input_id: &str,
    thread_index: &mut i64,
    last_thread_index: &mut Option<i64>,
    mapping_index: &mut i64,
    ins_thread: &mut rusqlite::CachedStatement<'_>,
    upd_thread_sig: &mut rusqlite::CachedStatement<'_>,
    ins_map: &mut rusqlite::CachedStatement<'_>,
) -> Result<(&'static str, Option<Value>)> {
    match kind {
        "NT_PRSTATUS" if data.len() >= 336 => {
            let si_signo = i64::from(i32_at(data, 0));
            let si_code = i64::from(i32_at(data, 4));
            let si_errno = i64::from(i32_at(data, 8));
            let cursig = i64::from(u16_at(data, 12));
            let sigpend = u64_at(data, 16) as i64;
            let sighold = u64_at(data, 24) as i64;
            let tid = i64::from(i32_at(data, 32));
            let ppid = i64::from(i32_at(data, 36));
            let pgrp = i64::from(i32_at(data, 40));
            let sid = i64::from(i32_at(data, 44));
            let utime_us = i64_at(data, 48)
                .saturating_mul(1_000_000)
                .saturating_add(i64_at(data, 56));
            let stime_us = i64_at(data, 64)
                .saturating_mul(1_000_000)
                .saturating_add(i64_at(data, 72));

            let reg_names = [
                "r15", "r14", "r13", "r12", "rbp", "rbx", "r11", "r10", "r9", "r8", "rax", "rcx",
                "rdx", "rsi", "rdi", "orig_rax", "rip", "cs", "eflags", "rsp", "ss", "fs_base",
                "gs_base", "ds", "es", "fs", "gs",
            ];
            let mut regs = serde_json::Map::new();
            for (i, name) in reg_names.iter().enumerate() {
                let val = u64_at(data, 112 + i * 8);
                regs.insert((*name).to_string(), json!(format!("{val:#x}")));
            }
            let rbp = u64_at(data, 112 + 4 * 8);
            let rax = u64_at(data, 112 + 10 * 8);
            let orig_rax = i64_at(data, 112 + 15 * 8);
            let rip = u64_at(data, 112 + 16 * 8);
            let rsp = u64_at(data, 112 + 19 * 8);

            let idx = *thread_index;
            *thread_index += 1;
            *last_thread_index = Some(idx);

            ins_thread.execute(params![
                node_id,
                input_id,
                idx,
                tid,
                tid,
                ppid,
                pgrp,
                sid,
                cursig,
                si_signo,
                si_code,
                si_errno,
                sigpend,
                sighold,
                utime_us,
                stime_us,
                Option::<&[u8]>::None,
                Option::<i64>::None,
                Option::<i64>::None,
                &addr_to_blob(rip)[..],
                &addr_to_blob(rsp)[..],
                &addr_to_blob(rbp)[..],
                &addr_to_blob(rax)[..],
                orig_rax,
                Value::Object(regs.clone()).to_string(),
            ])?;

            Ok((
                "decoded",
                Some(json!({
                    "tid": tid,
                    "ppid": ppid,
                    "pgrp": pgrp,
                    "sid": sid,
                    "current_signal": cursig,
                    "si_signo": si_signo,
                    "si_code": si_code,
                    "si_errno": si_errno,
                    "utime_us": utime_us,
                    "stime_us": stime_us,
                    "rip": format!("{rip:#x}"),
                    "rsp": format!("{rsp:#x}"),
                    "regs": regs,
                })),
            ))
        }
        "NT_SIGINFO" if data.len() >= 32 => {
            let si_signo = i64::from(i32_at(data, 0));
            let si_errno = i64::from(i32_at(data, 4));
            let si_code = i64::from(i32_at(data, 8));
            let is_fault = matches!(si_signo, 4 | 5 | 7 | 8 | 11);
            let fault_addr = is_fault.then(|| u64_at(data, 16)).filter(|&v| v != 0);
            let (sender_pid, sender_uid) = if !is_fault {
                let p = i64::from(i32_at(data, 16));
                let u = i64::from(u32_at(data, 20));
                ((p > 0).then_some(p), (p > 0).then_some(u))
            } else {
                (None, None)
            };
            if let Some(tidx) = *last_thread_index {
                let fblob = fault_addr.map(addr_to_blob);
                upd_thread_sig.execute(params![
                    si_signo,
                    si_code,
                    si_errno,
                    fblob.as_ref().map(|b| &b[..]),
                    sender_pid,
                    sender_uid,
                    node_id,
                    input_id,
                    tidx,
                ])?;
            }
            Ok((
                "decoded",
                Some(json!({
                    "si_signo": si_signo,
                    "si_errno": si_errno,
                    "si_code": si_code,
                    "si_addr": fault_addr.map(|a| format!("{a:#x}")),
                    "si_pid": sender_pid,
                    "si_uid": sender_uid,
                })),
            ))
        }
        "NT_PRPSINFO" if data.len() >= 136 => {
            let comm =
                String::from_utf8_lossy(data[40..56].split(|b| *b == 0).next().unwrap_or_default())
                    .into_owned();
            let args = String::from_utf8_lossy(
                data[56..136].split(|b| *b == 0).next().unwrap_or_default(),
            )
            .into_owned();
            Ok((
                "decoded",
                Some(json!({
                    "state": data[0],
                    "zombie": data[2],
                    "flags": u64_at(data, 8),
                    "uid": u32_at(data, 16),
                    "gid": u32_at(data, 20),
                    "pid": i32_at(data, 24),
                    "parent_pid": i32_at(data, 28),
                    "process_group": i32_at(data, 32),
                    "session": i32_at(data, 36),
                    "comm": comm,
                    "arguments": args,
                })),
            ))
        }
        "NT_AUXV" => {
            let mut entries = Vec::new();
            let mut terminated = false;
            for at in (0..data.len() / 16).map(|i| i * 16) {
                let k = u64_at(data, at);
                let v = u64_at(data, at + 8);
                entries.push(json!({"type": k, "value": format!("{v:#x}")}));
                if k == 0 {
                    terminated = true;
                    break;
                }
            }
            Ok((
                if terminated { "decoded" } else { "partial" },
                Some(json!({ "entries": entries })),
            ))
        }
        "NT_FILE" if data.len() >= 16 => {
            let count = u64_at(data, 0);
            let page_size = u64_at(data, 8);
            if count > ((data.len() - 16) / 24) as u64 {
                return Ok((
                    "partial",
                    Some(json!({"mapping_count": count, "page_size": page_size})),
                ));
            }
            let mut path_at = 16 + count as usize * 24;
            let mut parsed = 0usize;
            for i in 0..count as usize {
                let at = 16 + i * 24;
                let Some(len) = data[path_at..].iter().position(|b| *b == 0) else {
                    return Ok((
                        "partial",
                        Some(json!({"mapping_count": count, "parsed": parsed})),
                    ));
                };
                let start = u64_at(data, at);
                let end = u64_at(data, at + 8);
                let pgoff = u64_at(data, at + 16);
                if end <= start {
                    return Ok((
                        "partial",
                        Some(json!({"mapping_count": count, "parsed": parsed})),
                    ));
                }
                let path_str = String::from_utf8_lossy(&data[path_at..path_at + len]).into_owned();
                let midx = *mapping_index;
                *mapping_index += 1;
                ins_map.execute(params![
                    node_id,
                    input_id,
                    midx,
                    &addr_to_blob(start)[..],
                    &addr_to_blob(end)[..],
                    (pgoff.saturating_mul(page_size.max(1))) as i64,
                    Option::<&str>::None,
                    Option::<&str>::None,
                    Option::<i64>::None,
                    path_str,
                    "nt_file",
                ])?;
                path_at += len + 1;
                parsed += 1;
            }
            Ok((
                "decoded",
                Some(json!({"mapping_count": count, "page_size": page_size, "parsed": parsed})),
            ))
        }
        "NT_FPREGSET" | "NT_X86_XSTATE" if data.len() >= 512 => {
            let mut obj = json!({
                "x87_control": u16_at(data, 0),
                "x87_status": u16_at(data, 2),
                "mxcsr": u32_at(data, 24),
            });
            if kind == "NT_X86_XSTATE" {
                if data.len() < 576 {
                    return Ok(("partial", Some(obj)));
                }
                obj["xstate_bv"] = json!(format!("{:#x}", u64_at(data, 512)));
                obj["xcomp_bv"] = json!(format!("{:#x}", u64_at(data, 520)));
            }
            Ok(("decoded", Some(obj)))
        }
        "unknown" => Ok(("raw", None)),
        _ => Ok(("partial", None)),
    }
}
