use crate::capture::RangeStatus;
use crate::paging::{PageMapResult, PageTable};
use anyhow::{bail, Context, Result};
use memmap2::{Mmap, MmapMut, MmapOptions};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::File;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PtLoadSegment {
    pub p_offset: u64,
    pub p_vaddr: u64,
    pub p_filesz: u64,
    pub p_memsz: u64,
    pub p_flags: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MappedFileEntry {
    pub start: u64,
    pub end: u64,
    pub file_offset: u64,
    pub path: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PrStatus {
    pub pid: i32,
    pub sig: i32,
    #[serde(default)]
    pub si_signo: i32,
    #[serde(default)]
    pub si_code: i32,
    #[serde(default)]
    pub si_errno: i32,
    #[serde(default)]
    pub sigpend: u64,
    #[serde(default)]
    pub sighold: u64,
    #[serde(default)]
    pub ppid: i32,
    #[serde(default)]
    pub pgrp: i32,
    #[serde(default)]
    pub sid: i32,
    #[serde(default)]
    pub utime_us: u64,
    #[serde(default)]
    pub stime_us: u64,
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub rbp: u64,
    pub rbx: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub rax: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub orig_rax: u64,
    pub rip: u64,
    pub cs: u64,
    pub eflags: u64,
    pub rsp: u64,
    pub ss: u64,
    pub fs_base: u64,
    pub gs_base: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SigInfo {
    pub si_signo: i32,
    pub si_errno: i32,
    pub si_code: i32,
    pub si_pid: Option<i32>,
    pub si_uid: Option<u32>,
    pub si_addr: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PrPsInfo {
    pub pid: i32,
    pub ppid: i32,
    pub fname: String,
    pub psargs: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MappingInfo {
    pub start: u64,
    pub end: u64,
    pub file_offset: u64,
    pub flags: u32,
    pub path: String,
    #[serde(default)]
    pub dev: Option<String>,
    #[serde(default)]
    pub inode: Option<u64>,
}

impl MappingInfo {
    pub fn is_readable(&self) -> bool {
        self.flags & 4 != 0
    }

    pub fn is_writable(&self) -> bool {
        self.flags & 2 != 0
    }

    pub fn is_executable(&self) -> bool {
        self.flags & 1 != 0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "classification", rename_all = "snake_case")]
pub enum ElfByteClassification {
    ValidElf64X86_64 {
        e_type: u16,
        e_entry: u64,
        phnum: u16,
        shnum: u16,
    },
    ElfMagicPayloadOnly {
        reason: String,
        printable_runs: Vec<String>,
    },
    NonElf,
}

fn extract_printable_runs_simple(data: &[u8], min_len: usize, limit: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut start = None;
    for (i, &b) in data.iter().enumerate() {
        let printable = (0x20..=0x7e).contains(&b);
        match (start, printable) {
            (None, true) => start = Some(i),
            (Some(s), false) => {
                if i - s >= min_len {
                    let s_str = String::from_utf8_lossy(&data[s..i]).trim().to_string();
                    if !s_str.is_empty() && !out.contains(&s_str) {
                        out.push(s_str);
                        if out.len() >= limit {
                            return out;
                        }
                    }
                }
                start = None;
            }
            _ => {}
        }
    }
    if let Some(s) = start {
        if data.len() - s >= min_len && out.len() < limit {
            let s_str = String::from_utf8_lossy(&data[s..]).trim().to_string();
            if !s_str.is_empty() && !out.contains(&s_str) {
                out.push(s_str);
            }
        }
    }
    out
}

/// Strictly validate raw bytes as ELF64 x86-64 vs header-spoofed `\x7fELF` payload vs non-ELF.
pub fn inspect_elf_bytes(data: &[u8]) -> ElfByteClassification {
    if data.len() < 4 || &data[0..4] != b"\x7fELF" {
        return ElfByteClassification::NonElf;
    }
    let runs = extract_printable_runs_simple(data, 6, 16);
    if data.len() < 64 {
        return ElfByteClassification::ElfMagicPayloadOnly {
            reason: format!("truncated ELF header ({} < 64 bytes)", data.len()),
            printable_runs: runs,
        };
    }
    if data[4] != 2 || data[5] != 1 {
        return ElfByteClassification::ElfMagicPayloadOnly {
            reason: format!(
                "non-ELF64 little-endian header (class={}, data={})",
                data[4], data[5]
            ),
            printable_runs: runs,
        };
    }
    let e_type = u16::from_le_bytes(data[16..18].try_into().unwrap());
    let e_machine = u16::from_le_bytes(data[18..20].try_into().unwrap());
    let e_entry = u64::from_le_bytes(data[24..32].try_into().unwrap());
    let e_phoff = u64::from_le_bytes(data[32..40].try_into().unwrap());
    let e_shoff = u64::from_le_bytes(data[40..48].try_into().unwrap());
    let e_phentsize = u16::from_le_bytes(data[54..56].try_into().unwrap());
    let e_phnum_raw = u16::from_le_bytes(data[56..58].try_into().unwrap());
    let e_shentsize = u16::from_le_bytes(data[58..60].try_into().unwrap());
    let e_shnum = u16::from_le_bytes(data[60..62].try_into().unwrap());

    if !matches!(e_type, 2..=4) || e_machine != 62 {
        return ElfByteClassification::ElfMagicPayloadOnly {
            reason: format!(
                "invalid ELF64 x86-64 type/machine (e_type={e_type}, e_machine={e_machine})"
            ),
            printable_runs: runs,
        };
    }
    let effective_phnum: usize = if e_phnum_raw == 0xffff
        && e_shoff > 0
        && e_shentsize >= 64
        && e_shoff.saturating_add(64) <= data.len() as u64
    {
        let sh0 = e_shoff as usize;
        u32::from_le_bytes(data[sh0 + 44..sh0 + 48].try_into().unwrap()) as usize
    } else {
        e_phnum_raw as usize
    };
    if e_phentsize < 56 || !(1..=65536).contains(&effective_phnum) {
        return ElfByteClassification::ElfMagicPayloadOnly {
            reason: format!(
                "invalid program header geometry (phentsize={e_phentsize}, phnum={effective_phnum})"
            ),
            printable_runs: runs,
        };
    }
    let Some(ph_end) =
        e_phoff.checked_add((effective_phnum as u64).saturating_mul(e_phentsize as u64))
    else {
        return ElfByteClassification::ElfMagicPayloadOnly {
            reason: "program header table offset overflow".to_string(),
            printable_runs: runs,
        };
    };
    if ph_end > data.len() as u64 {
        return ElfByteClassification::ElfMagicPayloadOnly {
            reason: format!(
                "program header table past buffer end ({ph_end} > {})",
                data.len()
            ),
            printable_runs: runs,
        };
    }
    let mut has_load = false;
    for i in 0..effective_phnum {
        let off = e_phoff as usize + i * e_phentsize as usize;
        let p_type = u32::from_le_bytes(data[off..off + 4].try_into().unwrap());
        let p_offset = u64::from_le_bytes(data[off + 8..off + 16].try_into().unwrap());
        let p_filesz = u64::from_le_bytes(data[off + 32..off + 40].try_into().unwrap());
        if p_type == 1 && p_filesz > 0 && p_offset < data.len() as u64 {
            has_load = true;
            break;
        }
    }
    if !has_load {
        return ElfByteClassification::ElfMagicPayloadOnly {
            reason: "no readable PT_LOAD segment inside recovered bytes".to_string(),
            printable_runs: runs,
        };
    }
    ElfByteClassification::ValidElf64X86_64 {
        e_type,
        e_entry,
        phnum: e_phnum_raw,
        shnum: e_shnum,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileByteRange {
    pub start: u64,
    pub end: u64,
}

#[derive(Debug, Clone, Default)]
pub struct ExtractedVmaFileBytes {
    pub total_mapped_bytes: u64,
    pub covered_ranges: Vec<FileByteRange>,
    pub cow_writable_excluded_ranges: Vec<FileByteRange>,
    pub missing_core_ranges: Vec<FileByteRange>,
    pub chunks: Vec<(u64, Vec<u8>)>,
}

/// Sort and merge overlapping or contiguous file byte ranges `[start, end)`.
pub fn normalize_file_byte_ranges(ranges: &[FileByteRange]) -> Vec<FileByteRange> {
    let mut sorted: Vec<FileByteRange> =
        ranges.iter().copied().filter(|r| r.end > r.start).collect();
    sorted.sort_by_key(|r| (r.start, r.end));
    let mut merged: Vec<FileByteRange> = Vec::with_capacity(sorted.len());
    for r in sorted {
        if let Some(last) = merged.last_mut() {
            if r.start <= last.end {
                last.end = last.end.max(r.end);
                continue;
            }
        }
        merged.push(r);
    }
    merged
}

/// Subtract sorted/arbitrary `remove` byte intervals from `base`, returning normalized remaining ranges.
pub fn subtract_file_byte_ranges(
    base: &[FileByteRange],
    remove: &[FileByteRange],
) -> Vec<FileByteRange> {
    let base_norm = normalize_file_byte_ranges(base);
    let remove_norm = normalize_file_byte_ranges(remove);
    let mut out = Vec::new();
    for b in base_norm {
        let mut cur = b.start;
        for r in &remove_norm {
            if r.end <= cur {
                continue;
            }
            if r.start >= b.end {
                break;
            }
            if r.start > cur {
                out.push(FileByteRange {
                    start: cur,
                    end: r.start.min(b.end),
                });
            }
            cur = cur.max(r.end);
            if cur >= b.end {
                break;
            }
        }
        if cur < b.end {
            out.push(FileByteRange {
                start: cur,
                end: b.end,
            });
        }
    }
    out
}

pub struct ElfCore {
    pub path: PathBuf,
    pub map: Mmap,
    pub segments: Vec<PtLoadSegment>,
    pub prstatus: Vec<PrStatus>,
    pub siginfo: Vec<SigInfo>,
    pub prpsinfo: Option<PrPsInfo>,
    pub mapped_files: Vec<MappedFileEntry>,
    pub mappings: Vec<MappingInfo>,
    pub auxv: Vec<(u64, u64)>,
    pub covered_file_ranges: Vec<FileByteRange>,
}

fn map_elf64(path: &Path) -> Result<Mmap> {
    let file =
        File::open(path).with_context(|| format!("Failed to open ELF core: {}", path.display()))?;
    let map = unsafe { MmapOptions::new().map(&file) }
        .with_context(|| format!("Failed to mmap ELF core: {}", path.display()))?;
    if map.len() < 64 || &map[0..4] != b"\x7fELF" {
        bail!("Not a valid ELF64 file: {}", path.display());
    }
    if map[4] != 2 || map[5] != 1 {
        bail!("Expected ELF64 little-endian: {}", path.display());
    }
    Ok(map)
}

fn program_header_count(data: &[u8]) -> Result<usize> {
    let count = read_u16_le(data, 56)?;
    if count != 0xffff {
        return Ok(usize::from(count));
    }
    let section = usize::try_from(read_u64_le(data, 40)?)?;
    anyhow::ensure!(
        section >= 64 && read_u16_le(data, 58)? >= 64 && section <= data.len() - 64,
        "Missing ELF extended program header count"
    );
    Ok(read_u32_le(data, section + 44)? as usize)
}

fn file_range_present(offset: u64, size: u64, file_len: u64) -> bool {
    size == 0 || offset.checked_add(size).is_some_and(|end| end <= file_len)
}

/// Check the ELF type and the declared file ranges without decoding process memory or notes.
pub fn validate_elf_core_file(path: &Path) -> Result<()> {
    anyhow::ensure!(
        path.is_file(),
        "Expected a regular ELF file: {}",
        path.display()
    );
    let data = map_elf64(path)?;
    anyhow::ensure!(read_u16_le(&data, 16)? == 4, "Expected ELF ET_CORE");
    let count = program_header_count(&data)?;
    if count > 0 {
        ElfCore::validate_segments(&data, count)?;
    }
    // Some cores (including gcore output) end with a section header table.
    let section = read_u64_le(&data, 40)?;
    let mut sections = u64::from(read_u16_le(&data, 60)?);
    if section != 0 || sections != 0 {
        let stride = u64::from(read_u16_le(&data, 58)?);
        let len = data.len() as u64;
        anyhow::ensure!(
            stride >= 64 && section >= 64 && section <= len - 64,
            "Invalid or truncated ELF section header table"
        );
        if sections == 0 {
            sections = read_u64_le(&data, section as usize + 32)?;
        }
        anyhow::ensure!(
            sections > 0 && sections <= (len - section) / stride,
            "Truncated ELF section header table"
        );
        for i in 0..sections {
            let header = (section + i * stride) as usize;
            let kind = read_u32_le(&data, header + 4)?;
            // SHT_NULL and SHT_NOBITS have no file payload.
            if !matches!(kind, 0 | 8) {
                let offset = read_u64_le(&data, header + 24)?;
                let size = read_u64_le(&data, header + 32)?;
                anyhow::ensure!(
                    file_range_present(offset, size, len),
                    "Truncated ELF section {i}"
                );
            }
        }
    }
    Ok(())
}

impl ElfCore {
    pub fn open(path: &Path) -> Result<Self> {
        Self::open_with_mappings(path, &[])
    }

    pub fn open_with_mappings(path: &Path, manifest_mappings: &[MappingInfo]) -> Result<Self> {
        let map = map_elf64(path)?;
        let e_phoff = usize::try_from(read_u64_le(&map, 32)?)?;
        let e_phentsize = read_u16_le(&map, 54)? as usize;
        let e_phnum = program_header_count(&map)?;
        anyhow::ensure!(
            e_phnum == 0 || (e_phentsize >= 56 && e_phoff >= 64),
            "Invalid ELF program header table"
        );

        let mut segments = Vec::new();
        let mut prstatus = Vec::new();
        let mut siginfo = Vec::new();
        let mut prpsinfo = None;
        let mut mapped_files = Vec::new();
        let mut auxv = Vec::new();

        for i in 0..e_phnum {
            let Some(off) = i
                .checked_mul(e_phentsize)
                .and_then(|relative| e_phoff.checked_add(relative))
            else {
                break;
            };
            if off > map.len() - 56 {
                break;
            }
            let p_type = read_u32_le(&map, off)?;
            let p_flags = read_u32_le(&map, off + 4)?;
            let p_offset = read_u64_le(&map, off + 8)?;
            let p_vaddr = read_u64_le(&map, off + 16)?;
            let p_filesz = read_u64_le(&map, off + 32)?;
            let p_memsz = read_u64_le(&map, off + 40)?;
            if p_type == 1 && p_filesz > 0 {
                // PT_LOAD
                if p_offset.checked_add(p_filesz).is_none()
                    || p_vaddr.checked_add(p_memsz.max(p_filesz)).is_none()
                {
                    continue;
                }
                segments.push(PtLoadSegment {
                    p_offset,
                    p_vaddr,
                    p_filesz,
                    p_memsz,
                    p_flags,
                });
            } else if p_type == 4 && p_filesz > 0 {
                // PT_NOTE
                if let Some(note_end) = p_offset
                    .checked_add(p_filesz)
                    .filter(|&end| end <= map.len() as u64)
                {
                    Self::parse_notes(
                        &map[p_offset as usize..note_end as usize],
                        &mut prstatus,
                        &mut siginfo,
                        &mut prpsinfo,
                        &mut mapped_files,
                        &mut auxv,
                    );
                }
            }
        }

        segments.sort_by_key(|s| s.p_vaddr);
        let mappings = Self::build_mappings(
            &segments,
            &mapped_files,
            &prstatus,
            &auxv,
            manifest_mappings,
        );

        let covered_file_ranges = if map.is_empty() {
            Vec::new()
        } else {
            vec![FileByteRange {
                start: 0,
                end: map.len() as u64,
            }]
        };
        Ok(Self {
            path: path.to_path_buf(),
            map,
            segments,
            prstatus,
            siginfo,
            prpsinfo,
            mapped_files,
            mappings,
            auxv,
            covered_file_ranges,
        })
    }

    /// Validate the complete ELF layout before interpreting a runtime that requires it.
    pub fn validate_x86_64_layout(&self) -> Result<()> {
        let data = &self.map;
        if read_u16_le(data, 16)? != 4 || read_u16_le(data, 18)? != 62 {
            bail!("Expected x86-64 ET_CORE: {}", self.path.display());
        }
        Self::validate_segments(data, program_header_count(data)?)
    }

    fn validate_segments(data: &[u8], count: usize) -> Result<()> {
        let table = read_u64_le(data, 32)?;
        let entry_size = u64::from(read_u16_le(data, 54)?);
        let count = count as u64;
        let file_size = data.len() as u64;
        if table < 64
            || entry_size < 56
            || count == 0
            || table
                .checked_add(entry_size * count)
                .filter(|&end| end <= file_size)
                .is_none()
        {
            bail!("Invalid or truncated ELF program header table");
        }
        for i in 0..count {
            let off = (table + i * entry_size) as usize;
            let kind = read_u32_le(data, off)?;
            let file_offset = read_u64_le(data, off + 8)?;
            let address = read_u64_le(data, off + 16)?;
            let file_bytes = read_u64_le(data, off + 32)?;
            let memory_bytes = read_u64_le(data, off + 40)?;
            if !file_range_present(file_offset, file_bytes, file_size)
                || address.checked_add(memory_bytes).is_none()
                || (kind == 1 && file_bytes > memory_bytes)
            {
                bail!("Invalid or truncated ELF segment {i}");
            }
        }
        Ok(())
    }

    /// Build a synthetic in-memory `ElfCore` view from recovered ELF64 executable/shared-object
    /// image bytes (e.g., from kernel page cache `memfd:` or unlinked open files).
    pub fn from_elf_image_bytes(virtual_path: PathBuf, data: &[u8]) -> Result<Self> {
        let full = FileByteRange {
            start: 0,
            end: data.len() as u64,
        };
        Self::from_elf_image_bytes_with_coverage(virtual_path, data, &[full])
    }

    /// Build a synthetic in-memory `ElfCore` view whose segments and direct file reads are
    /// restricted to `covered_ranges`, preventing zero-filled missing gaps from being treated as code.
    pub fn from_elf_image_bytes_with_coverage(
        virtual_path: PathBuf,
        data: &[u8],
        covered_ranges: &[FileByteRange],
    ) -> Result<Self> {
        let (e_type, e_entry, phnum) = match inspect_elf_bytes(data) {
            ElfByteClassification::ValidElf64X86_64 {
                e_type,
                e_entry,
                phnum,
                ..
            } => (e_type, e_entry, phnum),
            ElfByteClassification::ElfMagicPayloadOnly { reason, .. } => {
                bail!(
                    "ELF header payload only ({reason}): {}",
                    virtual_path.display()
                )
            }
            ElfByteClassification::NonElf => {
                bail!("Not an ELF64 image: {}", virtual_path.display())
            }
        };
        if e_type == 4 {
            bail!(
                "Expected ET_EXEC or ET_DYN ELF image, got ET_CORE: {}",
                virtual_path.display()
            );
        }

        let e_phoff = read_u64_le(data, 32)? as usize;
        let e_shoff = read_u64_le(data, 40)? as usize;
        let e_phentsize = read_u16_le(data, 54)? as usize;
        let e_shentsize = read_u16_le(data, 58)? as usize;
        let eff_phnum = if phnum == 0xffff
            && e_shoff > 0
            && e_shentsize >= 64
            && e_shoff.saturating_add(64) <= data.len()
        {
            read_u32_le(data, e_shoff + 44)? as usize
        } else {
            phnum as usize
        };

        let mut raw_loads = Vec::new();
        let mut min_vaddr = u64::MAX;
        for i in 0..eff_phnum {
            let off = e_phoff + i * e_phentsize;
            let p_type = read_u32_le(data, off)?;
            let p_flags = read_u32_le(data, off + 4)?;
            let p_offset = read_u64_le(data, off + 8)?;
            let p_vaddr = read_u64_le(data, off + 16)?;
            let p_filesz = read_u64_le(data, off + 32)?;
            let p_memsz = read_u64_le(data, off + 40)?;
            if p_type == 1 && p_filesz > 0 && p_offset < data.len() as u64 {
                let avail_filesz = p_filesz.min((data.len() as u64).saturating_sub(p_offset));
                min_vaddr = min_vaddr.min(p_vaddr);
                raw_loads.push((
                    p_offset,
                    p_vaddr,
                    avail_filesz,
                    p_memsz.max(avail_filesz),
                    p_flags,
                ));
            }
        }
        if raw_loads.is_empty() || min_vaddr == u64::MAX {
            bail!("ELF image contains no usable PT_LOAD segments");
        }

        let pie_bias = if e_type == 3 && min_vaddr < 0x10_0000 {
            0x40_0000u64
        } else {
            0u64
        };
        let path_str = virtual_path.to_string_lossy().replace('\\', "/");
        let path_norm = if path_str.starts_with('/') {
            path_str
        } else {
            format!("/{path_str}")
        };

        let mut segments = Vec::with_capacity(raw_loads.len());
        let mut mapped_files = Vec::with_capacity(raw_loads.len());
        let mut phdr_vaddr = None;
        for (p_offset, p_vaddr, p_filesz, p_memsz, p_flags) in raw_loads {
            let va = p_vaddr.wrapping_add(pie_bias);
            if (e_phoff as u64) >= p_offset && (e_phoff as u64) < p_offset + p_filesz {
                phdr_vaddr = Some(va + (e_phoff as u64 - p_offset));
            }
            segments.push(PtLoadSegment {
                p_offset,
                p_vaddr: va,
                p_filesz,
                p_memsz,
                p_flags,
            });
            mapped_files.push(MappedFileEntry {
                start: va,
                end: va.saturating_add(p_memsz),
                file_offset: p_offset,
                path: path_norm.clone(),
            });
        }
        segments.sort_by_key(|s| s.p_vaddr);
        mapped_files.sort_by_key(|m| m.start);

        let mut auxv = Vec::new();
        if let Some(phva) = phdr_vaddr {
            auxv.push((3, phva));
            auxv.push((4, e_phentsize as u64));
            auxv.push((5, phnum as u64));
        }
        if e_entry != 0 {
            let entry_va = if e_type == 3 && e_entry < 0x10_0000 {
                e_entry.wrapping_add(pie_bias)
            } else {
                e_entry
            };
            auxv.push((9, entry_va));
        }

        let mut anon = MmapMut::map_anon(data.len().max(1))
            .context("Failed to allocate anonymous buffer for recovered ELF image")?;
        if !data.is_empty() {
            anon[..data.len()].copy_from_slice(data);
        }
        let map = anon
            .make_read_only()
            .context("Failed to seal recovered ELF memory buffer")?;
        let prstatus = Vec::new();
        let mappings = Self::build_mappings(&segments, &mapped_files, &prstatus, &auxv, &[]);

        let covered_file_ranges = normalize_file_byte_ranges(covered_ranges);
        let full_image_covered = covered_file_ranges.len() == 1
            && covered_file_ranges[0].start == 0
            && covered_file_ranges[0].end >= data.len() as u64;
        let segments = if full_image_covered {
            segments
        } else {
            let mut covered_segments = Vec::new();
            for seg in segments {
                let seg_end = seg.p_offset.saturating_add(seg.p_filesz);
                for cov in &covered_file_ranges {
                    let ov_start = seg.p_offset.max(cov.start);
                    let ov_end = seg_end.min(cov.end);
                    if ov_end > ov_start {
                        let delta = ov_start - seg.p_offset;
                        let sub_len = ov_end - ov_start;
                        let mut sub = seg.clone();
                        sub.p_offset = ov_start;
                        sub.p_vaddr = seg.p_vaddr.saturating_add(delta);
                        sub.p_filesz = sub_len;
                        sub.p_memsz = sub_len;
                        covered_segments.push(sub);
                    }
                }
            }
            covered_segments.sort_by_key(|s| s.p_vaddr);
            covered_segments
        };
        Ok(Self {
            path: virtual_path,
            map,
            segments,
            prstatus,
            siginfo: Vec::new(),
            prpsinfo: None,
            mapped_files,
            mappings,
            auxv,
            covered_file_ranges,
        })
    }

    fn build_mappings(
        segments: &[PtLoadSegment],
        mapped_files: &[MappedFileEntry],
        prstatus: &[PrStatus],
        auxv: &[(u64, u64)],
        manifest_mappings: &[MappingInfo],
    ) -> Vec<MappingInfo> {
        let main_path = mapped_files.first().map(|m| m.path.as_str()).unwrap_or("");
        let mut main_end = 0u64;
        for m in mapped_files {
            if !main_path.is_empty() && m.path == main_path && m.end > main_end {
                main_end = m.end;
            }
        }
        let at_entry = auxv
            .iter()
            .find(|&&(k, _)| k == 9)
            .map(|&(_, v)| v)
            .unwrap_or(0);
        let heap_base_hint = main_end.max(at_entry);
        let at_execfn = auxv
            .iter()
            .find(|&&(k, _)| k == 31)
            .map(|&(_, v)| v)
            .unwrap_or(0);
        let has_explicit_heap = mapped_files.iter().any(|m| m.path == "[heap]")
            || manifest_mappings.iter().any(|m| m.path == "[heap]");
        let has_explicit_stack = mapped_files.iter().any(|m| m.path == "[stack]")
            || manifest_mappings.iter().any(|m| m.path == "[stack]");
        let first_high_lib = mapped_files
            .iter()
            .map(|m| m.start)
            .filter(|&s| s >= 0x4000_0000_0000)
            .min()
            .unwrap_or(0x7000_0000_0000);

        let mut out = Vec::with_capacity(segments.len());
        let mut assigned_heap = has_explicit_heap;

        for seg in segments {
            let s_start = seg.p_vaddr;
            let s_end = seg.p_vaddr.saturating_add(seg.p_memsz.max(seg.p_filesz));
            if s_end <= s_start {
                continue;
            }
            let overlapping: Vec<&MappedFileEntry> = mapped_files
                .iter()
                .filter(|m| m.start < s_end && m.end > s_start)
                .collect();

            if !overlapping.is_empty() {
                for m in overlapping {
                    let ov_start = s_start.max(m.start);
                    let ov_end = s_end.min(m.end);
                    if ov_end > ov_start {
                        let mf_meta = manifest_mappings
                            .iter()
                            .find(|mm| mm.start <= ov_start && mm.end >= ov_end);
                        out.push(MappingInfo {
                            start: ov_start,
                            end: ov_end,
                            file_offset: m.file_offset + (ov_start - m.start),
                            flags: seg.p_flags,
                            path: m.path.clone(),
                            dev: mf_meta.and_then(|mm| mm.dev.clone()),
                            inode: mf_meta.and_then(|mm| mm.inode),
                        });
                    }
                }
            } else {
                let mf_overlaps: Vec<&MappingInfo> = manifest_mappings
                    .iter()
                    .filter(|mm| mm.start < s_end && mm.end > s_start)
                    .collect();
                if !mf_overlaps.is_empty() {
                    for mm in mf_overlaps {
                        let ov_start = s_start.max(mm.start);
                        let ov_end = s_end.min(mm.end);
                        if ov_end > ov_start {
                            let path = if mm.path.is_empty() {
                                "[anon]".to_string()
                            } else {
                                mm.path.clone()
                            };
                            if path == "[heap]" {
                                assigned_heap = true;
                            }
                            out.push(MappingInfo {
                                start: ov_start,
                                end: ov_end,
                                file_offset: mm.file_offset.saturating_add(ov_start - mm.start),
                                flags: mm.flags,
                                path,
                                dev: mm.dev.clone(),
                                inode: mm.inode,
                            });
                        }
                    }
                    continue;
                }

                let is_rw_noexec = (seg.p_flags & 6) == 6 && (seg.p_flags & 1) == 0;
                let has_stack_anchor = (!has_explicit_stack && is_rw_noexec)
                    && ((at_execfn >= s_start && at_execfn < s_end)
                        || prstatus
                            .iter()
                            .any(|pr| pr.rsp >= s_start && pr.rsp < s_end));
                let is_heap = !assigned_heap
                    && !has_stack_anchor
                    && is_rw_noexec
                    && heap_base_hint > 0
                    && s_start >= heap_base_hint
                    && s_start < heap_base_hint.saturating_add(0x1_0000_0000)
                    && s_start < first_high_lib
                    && (s_end - s_start) >= 0x1000;
                let path = if has_stack_anchor {
                    "[stack]".to_string()
                } else if is_heap {
                    assigned_heap = true;
                    "[heap]".to_string()
                } else {
                    "[anon]".to_string()
                };
                out.push(MappingInfo {
                    start: s_start,
                    end: s_end,
                    file_offset: seg.p_offset,
                    flags: seg.p_flags,
                    path,
                    dev: None,
                    inode: None,
                });
            }
        }
        out.sort_by_key(|m| m.start);
        out
    }

    fn parse_notes(
        data: &[u8],
        prstatus: &mut Vec<PrStatus>,
        siginfo: &mut Vec<SigInfo>,
        prpsinfo: &mut Option<PrPsInfo>,
        mapped_files: &mut Vec<MappedFileEntry>,
        auxv: &mut Vec<(u64, u64)>,
    ) {
        let mut pos = 0usize;
        while data.len() - pos >= 12 {
            let namesz = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap()) as usize;
            let descsz = u32::from_le_bytes(data[pos + 4..pos + 8].try_into().unwrap()) as usize;
            let ntype = u32::from_le_bytes(data[pos + 8..pos + 12].try_into().unwrap());
            pos += 12;
            let Some(name_aligned) = namesz.checked_add(3).map(|v| v & !3) else {
                break;
            };
            let Some(desc_aligned) = descsz.checked_add(3).map(|v| v & !3) else {
                break;
            };
            let Some(desc_start) = pos.checked_add(name_aligned) else {
                break;
            };
            let Some(next) = desc_start
                .checked_add(desc_aligned)
                .filter(|end| *end <= data.len())
            else {
                break;
            };
            let name = &data[pos..pos + namesz];
            let name = name.strip_suffix(&[0]).unwrap_or(name);
            let desc = &data[desc_start..desc_start + descsz];
            pos = next;

            if name == b"CORE" || name == b"LINUX" {
                match ntype {
                    1 if desc.len() >= 336 => {
                        // NT_PRSTATUS (x86_64): elf_prstatus layout
                        let si_signo = i32::from_le_bytes(desc[0..4].try_into().unwrap());
                        let si_code = i32::from_le_bytes(desc[4..8].try_into().unwrap());
                        let si_errno = i32::from_le_bytes(desc[8..12].try_into().unwrap());
                        let sig = i32::from_le_bytes(desc[12..16].try_into().unwrap());
                        let sigpend = u64::from_le_bytes(desc[16..24].try_into().unwrap());
                        let sighold = u64::from_le_bytes(desc[24..32].try_into().unwrap());
                        let pid = i32::from_le_bytes(desc[32..36].try_into().unwrap());
                        let ppid = i32::from_le_bytes(desc[36..40].try_into().unwrap());
                        let pgrp = i32::from_le_bytes(desc[40..44].try_into().unwrap());
                        let sid = i32::from_le_bytes(desc[44..48].try_into().unwrap());
                        let ut_sec = u64::from_le_bytes(desc[48..56].try_into().unwrap());
                        let ut_usec = u64::from_le_bytes(desc[56..64].try_into().unwrap());
                        let st_sec = u64::from_le_bytes(desc[64..72].try_into().unwrap());
                        let st_usec = u64::from_le_bytes(desc[72..80].try_into().unwrap());
                        let utime_us = ut_sec.saturating_mul(1_000_000).saturating_add(ut_usec);
                        let stime_us = st_sec.saturating_mul(1_000_000).saturating_add(st_usec);
                        let regs_off = 112;
                        let r = |idx: usize| -> u64 {
                            let o = regs_off + idx * 8;
                            u64::from_le_bytes(desc[o..o + 8].try_into().unwrap())
                        };
                        prstatus.push(PrStatus {
                            pid,
                            sig,
                            si_signo,
                            si_code,
                            si_errno,
                            sigpend,
                            sighold,
                            ppid,
                            pgrp,
                            sid,
                            utime_us,
                            stime_us,
                            r15: r(0),
                            r14: r(1),
                            r13: r(2),
                            r12: r(3),
                            rbp: r(4),
                            rbx: r(5),
                            r11: r(6),
                            r10: r(7),
                            r9: r(8),
                            r8: r(9),
                            rax: r(10),
                            rcx: r(11),
                            rdx: r(12),
                            rsi: r(13),
                            rdi: r(14),
                            orig_rax: r(15),
                            rip: r(16),
                            cs: r(17),
                            eflags: r(18),
                            rsp: r(19),
                            ss: r(20),
                            fs_base: r(21),
                            gs_base: r(22),
                        });
                    }
                    0x53494749 if desc.len() >= 24 => {
                        // NT_SIGINFO ("SIGI", x86_64 siginfo_t)
                        let si_signo = i32::from_le_bytes(desc[0..4].try_into().unwrap());
                        let si_errno = i32::from_le_bytes(desc[4..8].try_into().unwrap());
                        let si_code = i32::from_le_bytes(desc[8..12].try_into().unwrap());
                        // Fault signals store si_addr at +16; kill/rt/chld signals store si_pid (+16) and si_uid (+20).
                        let (si_pid, si_uid, si_addr) = if matches!(si_signo, 4 | 5 | 7 | 8 | 11) {
                            let addr = u64::from_le_bytes(desc[16..24].try_into().unwrap());
                            (None, None, (addr != 0).then_some(addr))
                        } else {
                            let pid = i32::from_le_bytes(desc[16..20].try_into().unwrap());
                            let uid = u32::from_le_bytes(desc[20..24].try_into().unwrap());
                            ((pid > 0).then_some(pid), Some(uid), None)
                        };
                        siginfo.push(SigInfo {
                            si_signo,
                            si_errno,
                            si_code,
                            si_pid,
                            si_uid,
                            si_addr,
                        });
                    }
                    3 if desc.len() >= 136 => {
                        // NT_PRPSINFO (x86_64)
                        let pid = i32::from_le_bytes(desc[24..28].try_into().unwrap());
                        let ppid = i32::from_le_bytes(desc[28..32].try_into().unwrap());
                        let fname_raw = &desc[40..56];
                        let psargs_raw = &desc[56..136];
                        let fname = String::from_utf8_lossy(
                            fname_raw.split(|&b| b == 0).next().unwrap_or(&[]),
                        )
                        .into_owned();
                        let psargs = String::from_utf8_lossy(
                            psargs_raw.split(|&b| b == 0).next().unwrap_or(&[]),
                        )
                        .into_owned();
                        *prpsinfo = Some(PrPsInfo {
                            pid,
                            ppid,
                            fname,
                            psargs,
                        });
                    }
                    6 => {
                        // NT_AUXV
                        for chunk in desc.chunks_exact(16) {
                            let a = u64::from_le_bytes(chunk[0..8].try_into().unwrap());
                            let b = u64::from_le_bytes(chunk[8..16].try_into().unwrap());
                            if a == 0 {
                                break;
                            }
                            auxv.push((a, b));
                        }
                    }
                    0x46494c45 if desc.len() >= 16 => {
                        // NT_FILE ("FILE")
                        let count = u64::from_le_bytes(desc[0..8].try_into().unwrap());
                        let page_size = u64::from_le_bytes(desc[8..16].try_into().unwrap());
                        if count > ((desc.len() - 16) / 24) as u64 || page_size == 0 {
                            continue;
                        }
                        let table_end = 16 + count as usize * 24;
                        let mut names = &desc[table_end..];
                        for row in desc[16..table_end].chunks_exact(24) {
                            let Some(nul) = names.iter().position(|&b| b == 0) else {
                                break;
                            };
                            let path = &names[..nul];
                            names = &names[nul + 1..];
                            let start = u64::from_le_bytes(row[..8].try_into().unwrap());
                            let end = u64::from_le_bytes(row[8..16].try_into().unwrap());
                            let pages = u64::from_le_bytes(row[16..].try_into().unwrap());
                            if let Some(file_offset) =
                                pages.checked_mul(page_size).filter(|_| start < end)
                            {
                                mapped_files.push(MappedFileEntry {
                                    start,
                                    end,
                                    file_offset,
                                    path: String::from_utf8_lossy(path).into_owned(),
                                });
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    #[inline]
    pub fn slice_virt(&self, va: u64, size: usize) -> Option<&[u8]> {
        let end = va.checked_add(size as u64)?;
        let idx = self.segments.partition_point(|s| s.p_vaddr <= va);
        if idx > 0 {
            let seg = &self.segments[idx - 1];
            let seg_end = seg.p_vaddr + seg.p_filesz;
            if va >= seg.p_vaddr && end <= seg_end {
                let off = (seg.p_offset + (va - seg.p_vaddr)) as usize;
                return self.map.get(off..off + size);
            }
        }
        None
    }

    pub fn read_virt(&self, va: u64, size: usize) -> Option<Vec<u8>> {
        if size == 0 {
            return Some(Vec::new());
        }
        if let Some(s) = self.slice_virt(va, size) {
            return Some(s.to_vec());
        }
        // Multi-segment contiguous read
        let end = va.checked_add(size as u64)?;
        let mut cur = va;
        let mut out = Vec::with_capacity(size);
        while cur < end {
            let idx = self.segments.partition_point(|s| s.p_vaddr <= cur);
            if idx == 0 {
                return None;
            }
            let seg = &self.segments[idx - 1];
            let seg_end = seg.p_vaddr + seg.p_filesz;
            if cur < seg.p_vaddr || cur >= seg_end {
                return None;
            }
            let stop = end.min(seg_end);
            let len = (stop - cur) as usize;
            let off = (seg.p_offset + (cur - seg.p_vaddr)) as usize;
            let slice = self.map.get(off..off + len)?;
            out.extend_from_slice(slice);
            cur = stop;
        }
        Some(out)
    }

    pub fn pieces(&self, start: u64, end: u64) -> Vec<(u64, &[u8])> {
        self.pieces_with_offsets(start, end)
            .map(|(va, _, bytes)| (va, bytes))
            .collect()
    }

    /// Captured virtual ranges with their actual offsets in the backing file.
    pub fn pieces_with_offsets(
        &self,
        start: u64,
        end: u64,
    ) -> impl Iterator<Item = (u64, u64, &[u8])> {
        let idx = self
            .segments
            .partition_point(|s| s.p_vaddr + s.p_filesz <= start);
        self.segments[idx..]
            .iter()
            .take_while(move |s| s.p_vaddr < end)
            .filter_map(move |seg| {
                let seg_end = seg.p_vaddr + seg.p_filesz;
                let lo = start.max(seg.p_vaddr);
                let hi = end.min(seg_end);
                if lo >= hi {
                    return None;
                }
                let off = seg.p_offset.checked_add(lo - seg.p_vaddr)?;
                let last = off.checked_add(hi - lo)?;
                Some((
                    lo,
                    off,
                    self.map
                        .get(usize::try_from(off).ok()?..usize::try_from(last).ok()?)?,
                ))
            })
    }

    pub fn auxv_value(&self, tag: u64) -> Option<u64> {
        self.auxv.iter().find(|&&(k, _)| k == tag).map(|&(_, v)| v)
    }

    /// Address from the process's captured NT_AUXV, excluding synthesized ELF inputs.
    pub fn captured_process_entry(&self) -> Option<u64> {
        if self.map.get(..6)? != b"\x7fELF\x02\x01"
            || read_u16_le(&self.map, 16).ok()? != 4
            || read_u16_le(&self.map, 18).ok()? != 62
        {
            return None;
        }
        let mut entries = self.auxv.iter().filter(|&&(tag, _)| tag == 9);
        let &(_, entry) = entries.next()?;
        (entry != 0 && entries.next().is_none()).then_some(entry)
    }

    pub fn segment_at(&self, va: u64) -> Option<&PtLoadSegment> {
        let idx = self.segments.partition_point(|s| s.p_vaddr <= va);
        if idx > 0 {
            let seg = &self.segments[idx - 1];
            if va >= seg.p_vaddr && va < seg.p_vaddr + seg.p_memsz {
                return Some(seg);
            }
        }
        None
    }

    pub fn find_mapping(&self, va: u64) -> Option<&MappingInfo> {
        let idx = self.mappings.partition_point(|m| m.start <= va);
        if idx > 0 {
            let m = &self.mappings[idx - 1];
            if va >= m.start && va < m.end {
                return Some(m);
            }
        }
        None
    }

    pub fn has_heap_mapping(&self) -> bool {
        if self.mappings.iter().any(|m| m.path == "[heap]")
            || self.mapped_files.iter().any(|m| m.path == "[heap]")
        {
            return true;
        }
        // Fallback: check anonymous RW VMA directly above the main executable image
        let main_path = self.main_image_path().unwrap_or("");
        let mut main_end = 0u64;
        for m in &self.mapped_files {
            if m.path == main_path && m.end > main_end {
                main_end = m.end;
            }
        }
        let Some(at_entry) = self.auxv_value(9) else {
            return false;
        };
        let base_hint = main_end.max(at_entry);
        let mapped_set = |start: u64, end: u64| {
            self.mapped_files
                .iter()
                .any(|m| m.start < end && m.end > start)
        };
        for seg in &self.segments {
            if seg.p_flags & 2 != 0
                && seg.p_flags & 1 == 0
                && seg.p_vaddr >= base_hint
                && seg.p_vaddr < base_hint.saturating_add(0x1_0000_0000)
                && seg.p_memsz >= 0x21000
                && !mapped_set(seg.p_vaddr, seg.p_vaddr + seg.p_memsz)
            {
                return true;
            }
        }
        false
    }

    pub fn coverage_summary(&self) -> (u64, u64, usize) {
        let mut total_memsz = 0u64;
        let mut captured_filesz = 0u64;
        let mut excluded_segments = 0usize;
        for s in &self.segments {
            total_memsz += s.p_memsz;
            captured_filesz += s.p_filesz.min(s.p_memsz);
            if s.p_memsz > 0 && s.p_filesz < s.p_memsz {
                excluded_segments += 1;
            }
        }
        (total_memsz, captured_filesz, excluded_segments)
    }

    /// Return true if `[offset, offset + len)` in the underlying core/image file is covered
    /// by reconstructed/mapped bytes rather than a zero-filled sparse gap.
    pub fn is_file_range_covered(&self, offset: u64, len: u64) -> bool {
        if len == 0 {
            return offset <= self.map.len() as u64;
        }
        let Some(end) = offset.checked_add(len) else {
            return false;
        };
        if end > self.map.len() as u64 {
            return false;
        }
        self.covered_file_ranges
            .iter()
            .any(|r| r.start <= offset && end <= r.end)
    }

    /// Extract non-writable (`!PF_W && PF_R`) file-backed VMA bytes whose mapping path matches
    /// `target_path`. Writable COW VMAs (`rw-p`) are excluded and reported separately.
    pub fn extract_file_backed_vma_bytes(
        &self,
        target_path: &str,
        expected_file_size: Option<u64>,
    ) -> ExtractedVmaFileBytes {
        let norm_target = target_path
            .strip_suffix(" (deleted)")
            .unwrap_or(target_path);
        let matches_path = |mpath: &str| {
            let norm_m = mpath.strip_suffix(" (deleted)").unwrap_or(mpath);
            norm_m == norm_target
                || (!norm_target.starts_with('/') && norm_m.strip_prefix('/') == Some(norm_target))
        };

        let mut all_mapped_raw = Vec::new();
        let mut covered_raw = Vec::new();
        let mut cow_writable_raw = Vec::new();
        let mut missing_raw = Vec::new();
        let mut chunks = Vec::new();

        for m in &self.mappings {
            if !matches_path(&m.path) {
                continue;
            }
            let vma_len = m.end.saturating_sub(m.start);
            if vma_len == 0 {
                continue;
            }
            let usable_len = match expected_file_size {
                Some(sz) if sz > 0 => {
                    if m.file_offset >= sz {
                        continue;
                    }
                    vma_len.min(sz - m.file_offset)
                }
                _ => vma_len,
            };
            if usable_len == 0 {
                continue;
            }
            let full_range = FileByteRange {
                start: m.file_offset,
                end: m.file_offset.saturating_add(usable_len),
            };
            all_mapped_raw.push(full_range);

            let is_writable = (m.flags & 2) != 0;
            let is_readable = (m.flags & 4) != 0;
            if is_writable {
                cow_writable_raw.push(full_range);
                continue;
            }
            if !is_readable {
                missing_raw.push(full_range);
                continue;
            }

            let vma_end = m.start.saturating_add(usable_len);
            let mut local_covered = Vec::new();
            for seg in &self.segments {
                let seg_file_end = seg.p_vaddr.saturating_add(seg.p_filesz);
                let ov_start = m.start.max(seg.p_vaddr);
                let ov_end = vma_end.min(seg_file_end);
                if ov_end <= ov_start {
                    continue;
                }
                let core_off = (seg.p_offset + (ov_start - seg.p_vaddr)) as usize;
                let byte_len = (ov_end - ov_start) as usize;
                if let Some(core_end) = core_off.checked_add(byte_len) {
                    if core_end <= self.map.len() {
                        let file_off = m.file_offset + (ov_start - m.start);
                        chunks.push((file_off, self.map[core_off..core_end].to_vec()));
                        let r = FileByteRange {
                            start: file_off,
                            end: file_off + byte_len as u64,
                        };
                        local_covered.push(r);
                        covered_raw.push(r);
                    }
                }
            }
            let local_norm = normalize_file_byte_ranges(&local_covered);
            missing_raw.extend(subtract_file_byte_ranges(&[full_range], &local_norm));
        }

        chunks.sort_by_key(|(off, _)| *off);
        let all_mapped = normalize_file_byte_ranges(&all_mapped_raw);
        let covered_ranges = normalize_file_byte_ranges(&covered_raw);
        let cow_writable_excluded_ranges = subtract_file_byte_ranges(
            &normalize_file_byte_ranges(&cow_writable_raw),
            &covered_ranges,
        );
        let mut occupied = covered_ranges.clone();
        occupied.extend(cow_writable_excluded_ranges.iter().copied());
        let occupied = normalize_file_byte_ranges(&occupied);
        let missing_core_ranges = subtract_file_byte_ranges(
            &normalize_file_byte_ranges(&[missing_raw, all_mapped.clone()].concat()),
            &occupied,
        );
        let total_mapped_bytes = all_mapped.iter().map(|r| r.end - r.start).sum();

        ExtractedVmaFileBytes {
            total_mapped_bytes,
            covered_ranges,
            cow_writable_excluded_ranges,
            missing_core_ranges,
            chunks,
        }
    }

    #[inline]
    pub fn read_u64(&self, va: u64) -> Option<u64> {
        let s = self.slice_virt(va, 8)?;
        Some(u64::from_le_bytes(s.try_into().unwrap()))
    }

    #[inline]
    pub fn read_u32(&self, va: u64) -> Option<u32> {
        let s = self.slice_virt(va, 4)?;
        Some(u32::from_le_bytes(s.try_into().unwrap()))
    }

    pub fn read_cstring(&self, va: u64, max_len: usize) -> Option<String> {
        let idx = self.segments.partition_point(|s| s.p_vaddr <= va);
        if idx == 0 {
            return None;
        }
        let seg = &self.segments[idx - 1];
        let seg_end = seg.p_vaddr + seg.p_filesz;
        if va < seg.p_vaddr || va >= seg_end {
            return None;
        }
        let off = (seg.p_offset + (va - seg.p_vaddr)) as usize;
        let avail = ((seg_end - va) as usize).min(max_len);
        let slice = self.map.get(off..off + avail)?;
        let nul = slice.iter().position(|&b| b == 0).unwrap_or(avail);
        Some(String::from_utf8_lossy(&slice[..nul]).into_owned())
    }

    pub fn main_image_path(&self) -> Option<&str> {
        self.mapped_files.first().map(|m| m.path.as_str())
    }

    pub fn summarize_vma_availability(&self) -> VmaAvailabilitySummary {
        let mut summary = VmaAvailabilitySummary::default();
        let push_range = |list: &mut Vec<VmaAvailabilityRange>,
                          cap: usize,
                          start_va: u64,
                          end_va: u64,
                          status: &str,
                          perms: &str,
                          path: &str| {
            if start_va >= end_va {
                return;
            }
            if let Some(last) = list.last_mut() {
                if last.end_va == start_va
                    && last.status == status
                    && last.perms == perms
                    && last.path == path
                {
                    last.end_va = end_va;
                    return;
                }
            }
            if list.len() < cap {
                list.push(VmaAvailabilityRange {
                    start_va,
                    end_va,
                    status: status.to_string(),
                    perms: perms.to_string(),
                    path: path.to_string(),
                });
            }
        };

        let mut segs: Vec<(u64, u64)> = self
            .segments
            .iter()
            .filter(|s| s.p_filesz > 0)
            .map(|s| (s.p_vaddr, s.p_vaddr.saturating_add(s.p_filesz)))
            .collect();
        segs.sort_by_key(|s| s.0);

        if !self.mappings.is_empty() {
            for m in &self.mappings {
                if m.end <= m.start {
                    continue;
                }
                let perms = format_perm_bits(m.flags);
                let len = m.end - m.start;
                summary.total_vma_bytes = summary.total_vma_bytes.saturating_add(len);
                let mut cur = m.start;
                let mut idx = segs.partition_point(|s| s.1 <= cur);
                while cur < m.end {
                    while idx < segs.len() && segs[idx].1 <= cur {
                        idx += 1;
                    }
                    if idx >= segs.len() || segs[idx].0 >= m.end {
                        let gap = m.end - cur;
                        summary.unavailable_bytes = summary.unavailable_bytes.saturating_add(gap);
                        *summary
                            .unavailable_reason_counts
                            .entry("excluded_or_missing_in_core".to_string())
                            .or_insert(0) += gap;
                        push_range(
                            &mut summary.sample_unavailable_ranges,
                            64,
                            cur,
                            m.end,
                            "excluded_or_missing_in_core",
                            &perms,
                            &m.path,
                        );
                        break;
                    }
                    if segs[idx].0 > cur {
                        let gap_end = segs[idx].0.min(m.end);
                        let gap = gap_end - cur;
                        summary.unavailable_bytes = summary.unavailable_bytes.saturating_add(gap);
                        *summary
                            .unavailable_reason_counts
                            .entry("excluded_or_missing_in_core".to_string())
                            .or_insert(0) += gap;
                        push_range(
                            &mut summary.sample_unavailable_ranges,
                            64,
                            cur,
                            gap_end,
                            "excluded_or_missing_in_core",
                            &perms,
                            &m.path,
                        );
                        cur = gap_end;
                        continue;
                    }
                    let ov_end = segs[idx].1.min(m.end);
                    let av = ov_end - cur;
                    summary.available_bytes = summary.available_bytes.saturating_add(av);
                    if (m.flags & 1) != 0 {
                        summary.executable_available_bytes =
                            summary.executable_available_bytes.saturating_add(av);
                    }
                    if m.path == "[stack]" || m.path.starts_with("[stack:") {
                        summary.stack_rw_available_bytes =
                            summary.stack_rw_available_bytes.saturating_add(av);
                    } else if (m.flags & 2) != 0 && (m.flags & 1) == 0 {
                        summary.heap_rw_available_bytes =
                            summary.heap_rw_available_bytes.saturating_add(av);
                    }
                    push_range(
                        &mut summary.available_ranges,
                        128,
                        cur,
                        ov_end,
                        "available",
                        &perms,
                        &m.path,
                    );
                    cur = ov_end;
                }
            }
        } else {
            for s in &self.segments {
                let perms = format_perm_bits(s.p_flags);
                let filesz = s.p_filesz.min(s.p_memsz);
                let memsz = s.p_memsz.max(filesz);
                summary.total_vma_bytes = summary.total_vma_bytes.saturating_add(memsz);
                summary.available_bytes = summary.available_bytes.saturating_add(filesz);
                if (s.p_flags & 1) != 0 {
                    summary.executable_available_bytes =
                        summary.executable_available_bytes.saturating_add(filesz);
                } else if (s.p_flags & 2) != 0 {
                    summary.heap_rw_available_bytes =
                        summary.heap_rw_available_bytes.saturating_add(filesz);
                }
                push_range(
                    &mut summary.available_ranges,
                    128,
                    s.p_vaddr,
                    s.p_vaddr.saturating_add(filesz),
                    "available",
                    &perms,
                    "",
                );
                if memsz > filesz {
                    let gap = memsz - filesz;
                    summary.unavailable_bytes = summary.unavailable_bytes.saturating_add(gap);
                    *summary
                        .unavailable_reason_counts
                        .entry("excluded_or_missing_in_core".to_string())
                        .or_insert(0) += gap;
                    push_range(
                        &mut summary.sample_unavailable_ranges,
                        64,
                        s.p_vaddr.saturating_add(filesz),
                        s.p_vaddr.saturating_add(memsz),
                        "excluded_or_missing_in_core",
                        &perms,
                        "",
                    );
                }
            }
        }
        summary
    }

    #[allow(clippy::too_many_arguments)]
    pub fn from_resident_process_memory(
        virtual_path: PathBuf,
        pt: &PageTable,
        pid: i32,
        ppid: i32,
        comm: &str,
        psargs: &str,
        vmas: &[ResidentVmaSpec],
        threads: &[ResidentThreadSpec],
        auxv: &[(u64, u64)],
    ) -> Result<(Self, VmaAvailabilitySummary)> {
        let mut sorted_vmas = vmas.to_vec();
        sorted_vmas.sort_by_key(|v| (v.start, v.end));

        let mut summary = VmaAvailabilitySummary::default();
        struct AvailRun {
            vaddr: u64,
            flags: u32,
            bytes: Vec<u8>,
        }
        let mut runs: Vec<AvailRun> = Vec::new();
        let mut cur_run: Option<AvailRun> = None;

        let push_range = |list: &mut Vec<VmaAvailabilityRange>,
                          cap: usize,
                          start_va: u64,
                          end_va: u64,
                          status: &str,
                          perms: &str,
                          path: &str| {
            if start_va >= end_va {
                return;
            }
            if let Some(last) = list.last_mut() {
                if last.end_va == start_va
                    && last.status == status
                    && last.perms == perms
                    && last.path == path
                {
                    last.end_va = end_va;
                    return;
                }
            }
            if list.len() < cap {
                list.push(VmaAvailabilityRange {
                    start_va,
                    end_va,
                    status: status.to_string(),
                    perms: perms.to_string(),
                    path: path.to_string(),
                });
            }
        };

        let flush_run = |cur_run: &mut Option<AvailRun>, runs: &mut Vec<AvailRun>| {
            if let Some(r) = cur_run.take() {
                if !r.bytes.is_empty() {
                    runs.push(r);
                }
            }
        };

        let max_resident_cap: usize = 512 * 1024 * 1024;
        let mut total_collected: usize = 0;

        let mut mappings = Vec::with_capacity(sorted_vmas.len());
        let mut mapped_files = Vec::new();

        for vma in &sorted_vmas {
            if vma.end <= vma.start {
                continue;
            }
            mappings.push(MappingInfo {
                start: vma.start,
                end: vma.end,
                file_offset: vma.file_offset,
                flags: vma.flags,
                path: vma.path.clone(),
                dev: None,
                inode: None,
            });
            if !vma.path.is_empty() && !vma.path.starts_with('[') {
                mapped_files.push(MappedFileEntry {
                    start: vma.start,
                    end: vma.end,
                    file_offset: vma.file_offset,
                    path: vma.path.clone(),
                });
            }
            let perms = format_perm_bits(vma.flags);
            let mut va = vma.start;
            summary.total_vma_bytes = summary.total_vma_bytes.saturating_add(vma.end - vma.start);

            while va < vma.end {
                let page_off = va & 4095;
                let step = (4096 - page_off).min(vma.end - va);
                match pt.translate_page(va) {
                    Ok(PageMapResult::Mapped { phys, page_size }) => {
                        let byte_phys = phys | page_off;
                        let ps_step = (page_size - (va & (page_size - 1))).min(vma.end - va);
                        // Sub-step by physical ranges inside the mapped page so partial LiME coverage is respected accurately
                        let sub_step =
                            ps_step.min(max_resident_cap.saturating_sub(total_collected) as u64);
                        if sub_step == 0 {
                            flush_run(&mut cur_run, &mut runs);
                            let rem = vma.end - va;
                            summary.unavailable_bytes =
                                summary.unavailable_bytes.saturating_add(rem);
                            *summary
                                .unavailable_reason_counts
                                .entry("resident_buffer_cap_reached".to_string())
                                .or_insert(0) += rem;
                            push_range(
                                &mut summary.sample_unavailable_ranges,
                                64,
                                va,
                                vma.end,
                                "resident_buffer_cap_reached",
                                &perms,
                                &vma.path,
                            );
                            va = vma.end;
                            continue;
                        }
                        if let Some(range) = pt.case.find_range(byte_phys) {
                            if range.status == RangeStatus::Selected {
                                let avail_in_range = (range.end - byte_phys).min(sub_step) as usize;
                                if avail_in_range > 0 {
                                    if let Some(bytes) =
                                        pt.case.slice_physical(byte_phys, avail_in_range)
                                    {
                                        let len_u64 = avail_in_range as u64;
                                        let can_append = cur_run.as_ref().is_some_and(|r| {
                                            r.vaddr + r.bytes.len() as u64 == va
                                                && r.flags == vma.flags
                                        });
                                        if !can_append {
                                            flush_run(&mut cur_run, &mut runs);
                                            cur_run = Some(AvailRun {
                                                vaddr: va,
                                                flags: vma.flags,
                                                bytes: Vec::with_capacity(
                                                    avail_in_range.min(65536),
                                                ),
                                            });
                                        }
                                        cur_run.as_mut().unwrap().bytes.extend_from_slice(bytes);
                                        total_collected += avail_in_range;
                                        summary.available_bytes =
                                            summary.available_bytes.saturating_add(len_u64);
                                        if (vma.flags & 1) != 0 {
                                            summary.executable_available_bytes = summary
                                                .executable_available_bytes
                                                .saturating_add(len_u64);
                                        } else if vma.path == "[stack]"
                                            || vma.path.starts_with("[stack:")
                                        {
                                            summary.stack_rw_available_bytes = summary
                                                .stack_rw_available_bytes
                                                .saturating_add(len_u64);
                                        } else if (vma.flags & 2) != 0 {
                                            summary.heap_rw_available_bytes = summary
                                                .heap_rw_available_bytes
                                                .saturating_add(len_u64);
                                        }
                                        push_range(
                                            &mut summary.available_ranges,
                                            128,
                                            va,
                                            va + len_u64,
                                            "available",
                                            &perms,
                                            &vma.path,
                                        );
                                        va += len_u64;
                                        continue;
                                    }
                                }
                            }
                            flush_run(&mut cur_run, &mut runs);
                            let status = range.status;
                            let adv = (range.end - byte_phys).min(sub_step).max(1);
                            summary.unavailable_bytes =
                                summary.unavailable_bytes.saturating_add(adv);
                            match status {
                                RangeStatus::PolicyExcluded => {
                                    summary.policy_excluded_bytes =
                                        summary.policy_excluded_bytes.saturating_add(adv);
                                }
                                RangeStatus::UnsafePfn => {
                                    summary.unsafe_pfn_bytes =
                                        summary.unsafe_pfn_bytes.saturating_add(adv);
                                }
                                RangeStatus::Unmapped => {
                                    summary.unmapped_bytes =
                                        summary.unmapped_bytes.saturating_add(adv);
                                }
                                RangeStatus::Unprocessed => {
                                    summary.unprocessed_bytes =
                                        summary.unprocessed_bytes.saturating_add(adv);
                                }
                                _ => {
                                    summary.outside_recorded_ram_bytes =
                                        summary.outside_recorded_ram_bytes.saturating_add(adv);
                                }
                            }
                            *summary
                                .unavailable_reason_counts
                                .entry(status.as_str().to_string())
                                .or_insert(0) += adv;
                            push_range(
                                &mut summary.sample_unavailable_ranges,
                                64,
                                va,
                                va + adv,
                                status.as_str(),
                                &perms,
                                &vma.path,
                            );
                            va += adv;
                        } else {
                            flush_run(&mut cur_run, &mut runs);
                            summary.unavailable_bytes =
                                summary.unavailable_bytes.saturating_add(sub_step);
                            summary.outside_recorded_ram_bytes =
                                summary.outside_recorded_ram_bytes.saturating_add(sub_step);
                            *summary
                                .unavailable_reason_counts
                                .entry("outside_recorded_ram".to_string())
                                .or_insert(0) += sub_step;
                            push_range(
                                &mut summary.sample_unavailable_ranges,
                                64,
                                va,
                                va + sub_step,
                                "outside_recorded_ram",
                                &perms,
                                &vma.path,
                            );
                            va += sub_step;
                        }
                    }
                    Ok(PageMapResult::Unmapped { step_size }) => {
                        flush_run(&mut cur_run, &mut runs);
                        let adv = (step_size - (va & (step_size - 1)))
                            .min(vma.end - va)
                            .max(4096.min(vma.end - va));
                        summary.unavailable_bytes = summary.unavailable_bytes.saturating_add(adv);
                        summary.unmapped_bytes = summary.unmapped_bytes.saturating_add(adv);
                        *summary
                            .unavailable_reason_counts
                            .entry("unmapped".to_string())
                            .or_insert(0) += adv;
                        push_range(
                            &mut summary.sample_unavailable_ranges,
                            64,
                            va,
                            va + adv,
                            "unmapped",
                            &perms,
                            &vma.path,
                        );
                        va += adv;
                    }
                    Err(_) => {
                        flush_run(&mut cur_run, &mut runs);
                        summary.unavailable_bytes = summary.unavailable_bytes.saturating_add(step);
                        summary.unmapped_bytes = summary.unmapped_bytes.saturating_add(step);
                        *summary
                            .unavailable_reason_counts
                            .entry("unmapped".to_string())
                            .or_insert(0) += step;
                        push_range(
                            &mut summary.sample_unavailable_ranges,
                            64,
                            va,
                            va + step,
                            "unmapped",
                            &perms,
                            &vma.path,
                        );
                        va += step;
                    }
                }
            }
            flush_run(&mut cur_run, &mut runs);
        }
        flush_run(&mut cur_run, &mut runs);

        let total_size: usize = runs.iter().map(|r| r.bytes.len()).sum();
        let mut mmap_mut = MmapMut::map_anon(total_size.max(1))?;
        let mut segments = Vec::with_capacity(runs.len());
        let mut offset = 0u64;
        for r in &runs {
            let len = r.bytes.len();
            if len > 0 {
                let end_off = offset as usize + len;
                mmap_mut[offset as usize..end_off].copy_from_slice(&r.bytes);
                segments.push(PtLoadSegment {
                    p_offset: offset,
                    p_vaddr: r.vaddr,
                    p_filesz: len as u64,
                    p_memsz: len as u64,
                    p_flags: r.flags,
                });
                offset = end_off as u64;
            }
        }
        segments.sort_by_key(|s| s.p_vaddr);
        mappings.sort_by_key(|m| m.start);
        let map = mmap_mut.make_read_only()?;
        let prstatus: Vec<PrStatus> = threads.iter().map(|t| t.prstatus.clone()).collect();
        let prpsinfo = Some(PrPsInfo {
            pid,
            ppid,
            fname: comm.to_string(),
            psargs: psargs.to_string(),
        });
        let covered_file_ranges = if total_size == 0 {
            Vec::new()
        } else {
            vec![FileByteRange {
                start: 0,
                end: total_size as u64,
            }]
        };
        let core = Self {
            path: virtual_path,
            map,
            segments,
            prstatus,
            siginfo: Vec::new(),
            prpsinfo,
            mapped_files,
            mappings,
            auxv: auxv.to_vec(),
            covered_file_ranges,
        };
        Ok((core, summary))
    }
}

#[derive(Debug, Clone)]
pub struct ResidentVmaSpec {
    pub start: u64,
    pub end: u64,
    pub flags: u32,
    pub file_offset: u64,
    pub path: String,
}

#[derive(Debug, Clone, Default)]
pub struct ResidentThreadSpec {
    pub tid: i32,
    pub prstatus: PrStatus,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VmaAvailabilityRange {
    pub start_va: u64,
    pub end_va: u64,
    pub status: String,
    pub perms: String,
    pub path: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VmaAvailabilitySummary {
    pub total_vma_bytes: u64,
    pub available_bytes: u64,
    pub unavailable_bytes: u64,
    pub policy_excluded_bytes: u64,
    pub unmapped_bytes: u64,
    pub unsafe_pfn_bytes: u64,
    pub unprocessed_bytes: u64,
    pub outside_recorded_ram_bytes: u64,
    pub executable_available_bytes: u64,
    pub heap_rw_available_bytes: u64,
    pub stack_rw_available_bytes: u64,
    pub unavailable_reason_counts: BTreeMap<String, u64>,
    pub available_ranges: Vec<VmaAvailabilityRange>,
    pub sample_unavailable_ranges: Vec<VmaAvailabilityRange>,
}

fn format_perm_bits(flags: u32) -> String {
    let mut s = String::with_capacity(4);
    s.push(if flags & 4 != 0 { 'r' } else { '-' });
    s.push(if flags & 2 != 0 { 'w' } else { '-' });
    s.push(if flags & 1 != 0 { 'x' } else { '-' });
    s.push('p');
    s
}

#[derive(Debug, Clone, Deserialize)]
pub struct PodManifestProcess {
    pub pid: i64,
    #[serde(default)]
    pub starttime: i64,
    #[serde(default)]
    pub cgroup: Option<String>,
    #[serde(default)]
    pub container_id: Option<String>,
    #[serde(default)]
    pub core: Option<String>,
    #[serde(default)]
    pub core_file: Option<String>,
    #[serde(default)]
    pub pod_uid: Option<String>,
    #[serde(default)]
    pub pod_name: Option<String>,
    #[serde(default)]
    pub pod_namespace: Option<String>,
    #[serde(default)]
    pub container_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PodTarget {
    pub target_id: String,
    pub host_pid: i64,
    pub starttime_ticks: i64,
    pub pod_uid: Option<String>,
    pub pod_name: Option<String>,
    pub pod_namespace: Option<String>,
    pub container_id: Option<String>,
    pub container_name: Option<String>,
    pub cgroup: Option<String>,
    pub executable: Option<String>,
    pub args: Vec<String>,
    pub capture_status: String,
    pub core_sha256: Option<String>,
    pub begin_ns: Option<i64>,
    pub end_ns: Option<i64>,
    pub core_path: PathBuf,
    pub manifest_path: PathBuf,
    pub manifest_mappings: Vec<MappingInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestMemoryGap {
    pub start: u64,
    pub end: u64,
    pub status: String,
    pub reason: Option<String>,
    pub errno: Option<i64>,
    pub flags: Option<u32>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CensusProcess {
    pub process_key: String,
    pub host_pid: i64,
    pub ppid: Option<i64>,
    pub starttime_ticks: i64,
    pub comm: Option<String>,
    pub executable: Option<String>,
    pub args: Vec<String>,
    pub cgroup: Option<String>,
    pub pod_uid: Option<String>,
    pub pod_name: Option<String>,
    pub pod_namespace: Option<String>,
    pub container_id: Option<String>,
    pub container_name: Option<String>,
    pub census_index: usize,
    pub observed_ns: Option<i64>,
    pub state: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PodManifestLoaded {
    pub manifest_path: PathBuf,
    pub manifest_sha256: String,
    pub schema: Option<u64>,
    pub node: Option<String>,
    pub boot_id: Option<String>,
    pub pod_uid: Option<String>,
    pub pod_name: Option<String>,
    pub pod_namespace: Option<String>,
    pub begin_ns: Option<i64>,
    pub end_ns: Option<i64>,
    pub status: Option<String>,
    pub targets: Vec<PodTarget>,
    #[serde(default)]
    pub missing_cores: Vec<MissingPodCore>,
    #[serde(default)]
    pub census_processes: Vec<CensusProcess>,
    pub warnings: Vec<String>,
    #[serde(default)]
    pub memory_gaps: BTreeMap<String, Vec<ManifestMemoryGap>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MissingPodCore {
    pub manifest_path: PathBuf,
    pub target_id: String,
    pub file_name: String,
}

/// A separately captured container process. It need not belong to a Kubernetes Pod.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContainerCoreProcess {
    pub host_pid: i64,
    #[serde(default)]
    pub starttime_ticks: i64,
    pub core: PathBuf,
    #[serde(default)]
    pub sha256: Option<String>,
    #[serde(default)]
    pub cgroup: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContainerCoreManifest {
    pub version: u32,
    pub node: String,
    pub boot_id: String,
    pub runtime: String,
    pub container_id: String,
    pub processes: Vec<ContainerCoreProcess>,
}

/// Load an explicit external-container Core bundle without assigning it a Pod UID.
/// A missing start time is allowed for a historical Core, but it cannot be
/// matched to a live kernel task by PID alone.
pub fn load_container_core_manifest(
    manifest_path: &Path,
    verify_hashes: bool,
) -> Result<(ContainerCoreManifest, Vec<PodTarget>)> {
    let abs = manifest_path.canonicalize().with_context(|| {
        format!(
            "Failed to locate container Core manifest {}",
            manifest_path.display()
        )
    })?;
    let manifest: ContainerCoreManifest = serde_json::from_slice(&std::fs::read(&abs)?)?;
    anyhow::ensure!(
        manifest.version == 1,
        "Unsupported container Core manifest version"
    );
    anyhow::ensure!(
        !manifest.node.trim().is_empty() && !manifest.boot_id.trim().is_empty(),
        "Container Core manifest requires node and boot_id"
    );
    anyhow::ensure!(
        !manifest.runtime.trim().is_empty() && !manifest.container_id.trim().is_empty(),
        "Container Core manifest requires runtime and container_id"
    );
    anyhow::ensure!(
        !manifest.processes.is_empty(),
        "Container Core manifest has no processes"
    );
    let cid = manifest.container_id.trim().to_ascii_lowercase();
    let runtime = manifest.runtime.trim().to_ascii_lowercase();
    anyhow::ensure!(
        cid.len() >= 12
            && cid.len() <= 128
            && cid
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
        "Container Core container_id must be a full runtime identifier"
    );
    anyhow::ensure!(
        runtime
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
        "Container Core runtime has invalid characters"
    );
    let base = abs
        .parent()
        .context("Invalid container Core manifest path")?;
    let mut seen = std::collections::HashSet::new();
    let mut targets = Vec::with_capacity(manifest.processes.len());
    for process in &manifest.processes {
        anyhow::ensure!(
            process.host_pid > 0,
            "Container Core host_pid must be positive"
        );
        anyhow::ensure!(
            process.starttime_ticks >= 0,
            "Container Core starttime_ticks must not be negative"
        );
        anyhow::ensure!(
            seen.insert((process.host_pid, process.starttime_ticks)),
            "Duplicate container Core process identity"
        );
        let core_path = if process.core.is_absolute() {
            process.core.clone()
        } else {
            base.join(&process.core)
        };
        let core_path = core_path
            .canonicalize()
            .with_context(|| format!("Missing container Core {}", core_path.display()))?;
        anyhow::ensure!(
            core_path.is_file(),
            "Container Core is not a file: {}",
            core_path.display()
        );
        let core = ElfCore::open(&core_path)?;
        anyhow::ensure!(
            core.map[16..18] == [4, 0],
            "Not an ELF Core file: {}",
            core_path.display()
        );
        if verify_hashes {
            let expected = process
                .sha256
                .as_deref()
                .context("Container Core sha256 is required with --verify-hashes")?;
            let actual = crate::capture::sha256_file(&core_path)?;
            anyhow::ensure!(
                actual.eq_ignore_ascii_case(expected),
                "Container Core SHA256 mismatch for {}: expected {expected}, got {actual}",
                core_path.display()
            );
        }
        let target_id = format!(
            "container:{runtime}:{cid}:{}:{}",
            process.host_pid, process.starttime_ticks
        );
        targets.push(PodTarget {
            target_id,
            host_pid: process.host_pid,
            starttime_ticks: process.starttime_ticks,
            pod_uid: None,
            pod_name: None,
            pod_namespace: None,
            container_id: Some(cid.clone()),
            container_name: None,
            cgroup: process.cgroup.clone(),
            executable: None,
            args: Vec::new(),
            capture_status: "captured".to_string(),
            core_sha256: process.sha256.clone(),
            begin_ns: None,
            end_ns: None,
            core_path,
            manifest_path: abs.clone(),
            manifest_mappings: Vec::new(),
        });
    }
    Ok((manifest, targets))
}

pub fn load_pod_manifest(manifest_path: &Path) -> Result<Vec<PodTarget>> {
    load_pod_manifest_with_verify(manifest_path, false)
}

pub fn load_pod_manifest_with_verify(
    manifest_path: &Path,
    verify_hashes: bool,
) -> Result<Vec<PodTarget>> {
    Ok(load_pod_manifest_detailed(manifest_path, &[], verify_hashes)?.targets)
}

fn find_pod_core(
    search_dirs: &[PathBuf],
    file: &str,
    require_regular: bool,
) -> Result<Option<PathBuf>> {
    let file = Path::new(file);
    let mut inspection_error = None;
    for base in search_dirs {
        let direct = base.join(file);
        let basename = file
            .file_name()
            .map(|name| base.join(name))
            .filter(|p| p != &direct);
        for path in std::iter::once(direct).chain(basename) {
            match std::fs::metadata(&path) {
                Ok(metadata) if metadata.is_file() => return Ok(Some(path)),
                Ok(_) if require_regular => {
                    inspection_error.get_or_insert_with(|| {
                        anyhow::anyhow!(
                            "PodDump core path is not a regular file: {}",
                            path.display()
                        )
                    });
                }
                Err(err) if require_regular && err.kind() != std::io::ErrorKind::NotFound => {
                    inspection_error.get_or_insert_with(|| {
                        anyhow::Error::new(err)
                            .context(format!("Cannot inspect PodDump core {}", path.display()))
                    });
                }
                _ => {}
            }
        }
    }
    inspection_error.map_or(Ok(None), Err)
}

pub fn load_pod_manifest_detailed(
    manifest_path: &Path,
    core_dirs: &[PathBuf],
    verify_hashes: bool,
) -> Result<PodManifestLoaded> {
    let abs = manifest_path
        .canonicalize()
        .with_context(|| format!("Failed to locate pod manifest {}", manifest_path.display()))?;
    let dir = abs.parent().context("Invalid pod manifest path")?;
    let manifest_sha256 = crate::capture::sha256_file(&abs)?;
    let raw = std::fs::read(&abs)?;
    let v: serde_json::Value = serde_json::from_slice(&raw)?;

    let schema = v.get("schema").and_then(|x| x.as_u64());
    let is_schema2 = v.get("tool").and_then(|x| x.as_str()) == Some("PodDump") && schema == Some(2);
    let top_node = v.get("node").and_then(|x| x.as_str()).map(String::from);
    let top_boot_id = v.get("boot_id").and_then(|x| x.as_str()).map(String::from);
    let top_pod_uid = v
        .get("pod_uid")
        .and_then(|x| x.as_str())
        .map(String::from)
        .or_else(|| {
            v.get("cgroup_root")
                .and_then(|x| x.as_str())
                .and_then(extract_pod_uid_from_cgroup)
        });
    let top_pod_name = v.get("pod_name").and_then(|x| x.as_str()).map(String::from);
    let top_pod_namespace = v
        .get("pod_namespace")
        .and_then(|x| x.as_str())
        .map(String::from);
    let top_begin_ns = v.get("begin_ns").and_then(|x| x.as_i64());
    let top_end_ns = v.get("end_ns").and_then(|x| x.as_i64());
    let top_status = v.get("status").and_then(|x| x.as_str()).map(String::from);

    let mut search_dirs: Vec<PathBuf> = Vec::with_capacity(1 + core_dirs.len());
    search_dirs.push(dir.to_path_buf());
    for d in core_dirs {
        if !search_dirs.iter().any(|existing| existing == d) {
            search_dirs.push(d.clone());
        }
    }

    let mut targets = Vec::new();
    let mut missing_cores = Vec::new();
    let mut warnings = Vec::new();
    let mut memory_gaps = BTreeMap::new();
    let mut seen_identities: std::collections::HashMap<(i64, i64), Option<String>> =
        std::collections::HashMap::new();

    let mut collect_list = |procs: &[serde_json::Value]| -> Result<()> {
        for p in procs {
            let ident = p.get("identity");
            let details = p.get("details");

            let pid = match ident
                .and_then(|i| i.get("pid"))
                .or_else(|| p.get("pid"))
                .and_then(|x| x.as_i64())
            {
                Some(pid) => pid,
                None => continue,
            };
            let starttime = ident
                .and_then(|i| i.get("starttime").or_else(|| i.get("starttime_ticks")))
                .or_else(|| p.get("starttime").or_else(|| p.get("starttime_ticks")))
                .and_then(|x| x.as_i64())
                .unwrap_or(0);
            let target_id = format!("{pid}:{starttime}");

            let core_name_opt = p
                .get("file")
                .or_else(|| p.get("partial_file"))
                .or_else(|| p.get("core"))
                .or_else(|| p.get("core_file"))
                .and_then(|x| x.as_str())
                .map(String::from);

            if let Some(prev_file) = seen_identities.get(&(pid, starttime)) {
                if is_schema2 && *prev_file != core_name_opt {
                    bail!(
                        "Duplicate process identity {target_id} in pod manifest {}",
                        abs.display()
                    );
                }
                continue;
            }
            seen_identities.insert((pid, starttime), core_name_opt.clone());

            let capture_status = p
                .get("status")
                .or_else(|| p.get("capture_status"))
                .and_then(|x| x.as_str())
                .unwrap_or(if is_schema2 { "unknown" } else { "captured" })
                .to_string();

            if is_schema2 && capture_status != "complete" && capture_status != "partial" {
                warnings.push(format!(
                    "Target {target_id} has non-captured PodDump status '{capture_status}'; skipped"
                ));
                continue;
            }

            let complete = is_schema2 && capture_status == "complete";
            let core_name = match core_name_opt {
                Some(name)
                    if !name.is_empty()
                        && (!complete
                            || (!name.trim().is_empty()
                                && Path::new(&name).file_name().is_some())) =>
                {
                    name
                }
                _ if !is_schema2 => format!("{pid}_{starttime}.core"),
                _ => {
                    if capture_status == "complete" {
                        bail!("Missing core file field for complete target {target_id}");
                    }
                    warnings.push(format!(
                        "Missing core file field for target {target_id}; skipped"
                    ));
                    continue;
                }
            };

            let Some(core_path) = find_pod_core(&search_dirs, &core_name, complete)? else {
                if complete {
                    anyhow::ensure!(pid > 0 && starttime > 0,
                        "Invalid process identity for missing PodDump core '{}' in {}: expected positive PID and start time", core_name, abs.display());
                    missing_cores.push(MissingPodCore {
                        manifest_path: abs.clone(),
                        target_id,
                        file_name: core_name,
                    });
                } else {
                    warnings.push(format!(
                        "Core file '{}' not found for target {target_id}; skipped",
                        core_name
                    ));
                }
                continue;
            };

            let core_sha256 = details
                .and_then(|d| d.get("core_sha256"))
                .or_else(|| p.get("core_sha256"))
                .or_else(|| p.get("sha256"))
                .and_then(|x| x.as_str())
                .map(String::from);

            if verify_hashes {
                if let Some(expected_sha) = core_sha256.as_deref() {
                    let actual = crate::capture::sha256_file(&core_path)?;
                    if !actual.eq_ignore_ascii_case(expected_sha) {
                        bail!(
                            "Pod core SHA256 mismatch for {}: expected {expected_sha}, got {actual}",
                            core_path.display()
                        );
                    }
                }
            }

            let cgroup = ident
                .and_then(|i| i.get("cgroup"))
                .or_else(|| p.get("cgroup"))
                .and_then(|x| x.as_str())
                .map(String::from);
            let container_id = ident
                .and_then(|i| i.get("container_id"))
                .or_else(|| p.get("container_id"))
                .and_then(|x| x.as_str())
                .map(String::from);
            let pod_uid = p
                .get("pod_uid")
                .and_then(|x| x.as_str())
                .map(String::from)
                .or_else(|| top_pod_uid.clone())
                .or_else(|| cgroup.as_deref().and_then(extract_pod_uid_from_cgroup));
            let executable = details
                .and_then(|d| d.get("executable"))
                .or_else(|| p.get("executable"))
                .or_else(|| p.get("exe"))
                .and_then(|x| x.as_str())
                .map(String::from);
            let args = details
                .and_then(|d| d.get("args"))
                .or_else(|| p.get("args"))
                .and_then(|x| x.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|s| s.as_str().map(String::from))
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            let begin_ns = p.get("begin_ns").and_then(|x| x.as_i64()).or(top_begin_ns);
            let end_ns = p.get("end_ns").and_then(|x| x.as_i64()).or(top_end_ns);
            let mapping_rows = details
                .and_then(|d| d.get("mappings").or_else(|| d.get("ranges")))
                .or_else(|| p.get("mappings").or_else(|| p.get("ranges")))
                .and_then(|x| x.as_array());
            let manifest_mappings = mapping_rows
                .map(|arr| parse_manifest_mappings(arr))
                .unwrap_or_default();
            let errors = details
                .and_then(|d| {
                    d.get("read_errors")
                        .or_else(|| d.pointer("/coverage/read_errors"))
                })
                .or_else(|| p.get("read_errors"))
                .and_then(|x| x.as_array());
            let mut gaps = Vec::new();
            let exclusions = mapping_rows
                .into_iter()
                .flatten()
                .filter(|r| r.get("selected").and_then(|v| v.as_bool()) == Some(false))
                .map(|r| ("policy_excluded", r));
            for (status, row) in
                exclusions.chain(errors.into_iter().flatten().map(|r| ("read_error", r)))
            {
                let range = row
                    .get("start")
                    .and_then(|v| v.as_u64())
                    .zip(row.get("end").and_then(|v| v.as_u64()));
                if let Some((start, end)) = range.filter(|(start, end)| start < end) {
                    gaps.push(ManifestMemoryGap {
                        start,
                        end,
                        status: status.into(),
                        reason: row
                            .get("kind")
                            .or_else(|| row.get("reason"))
                            .and_then(|v| v.as_str())
                            .map(str::to_owned),
                        errno: row.get("errno").and_then(|v| v.as_i64()),
                        flags: row
                            .get("flags")
                            .and_then(|v| v.as_u64())
                            .and_then(|v| v.try_into().ok()),
                    });
                } else {
                    warnings.push(format!(
                        "Invalid {status} address range for target {target_id}"
                    ));
                }
            }
            if !gaps.is_empty() {
                memory_gaps.insert(target_id.clone(), gaps);
            }

            targets.push(PodTarget {
                target_id,
                host_pid: pid,
                starttime_ticks: starttime,
                pod_uid,
                pod_name: p
                    .get("pod_name")
                    .and_then(|x| x.as_str())
                    .map(String::from)
                    .or_else(|| top_pod_name.clone()),
                pod_namespace: p
                    .get("pod_namespace")
                    .and_then(|x| x.as_str())
                    .map(String::from)
                    .or_else(|| top_pod_namespace.clone()),
                container_id,
                container_name: p
                    .get("container_name")
                    .and_then(|x| x.as_str())
                    .map(String::from),
                cgroup,
                executable,
                args,
                capture_status,
                core_sha256,
                begin_ns,
                end_ns,
                core_path,
                manifest_path: abs.clone(),
                manifest_mappings,
            });
        }
        Ok(())
    };

    // Always prefer top-level `processes` for captured Core targets, AND always parse
    // `censuses` to preserve short-lived or exited processes seen during capture.
    if let Some(procs) = v.get("processes").and_then(|p| p.as_array()) {
        collect_list(procs)?;
    } else if let Some(censuses) = v.get("censuses").and_then(|c| c.as_array()) {
        for census in censuses.iter().rev() {
            if let Some(procs) = census.get("processes").and_then(|p| p.as_array()) {
                collect_list(procs)?;
            }
        }
    }

    let mut census_processes = Vec::new();
    let mut seen_census: std::collections::HashSet<(i64, i64)> = std::collections::HashSet::new();
    if let Some(censuses) = v.get("censuses").and_then(|c| c.as_array()) {
        for (census_index, census) in censuses.iter().enumerate() {
            let observed_ns = census
                .get("ts_ns")
                .or_else(|| census.get("observed_ns"))
                .or_else(|| census.get("begin_ns"))
                .and_then(|x| x.as_i64());
            let Some(procs) = census.get("processes").and_then(|p| p.as_array()) else {
                continue;
            };
            for p in procs {
                let ident = p.get("identity");
                let Some(pid) = ident
                    .and_then(|i| i.get("pid"))
                    .or_else(|| p.get("pid"))
                    .and_then(|x| x.as_i64())
                else {
                    continue;
                };
                let starttime = ident
                    .and_then(|i| i.get("starttime").or_else(|| i.get("starttime_ticks")))
                    .or_else(|| p.get("starttime").or_else(|| p.get("starttime_ticks")))
                    .and_then(|x| x.as_i64())
                    .unwrap_or(0);
                if !seen_census.insert((pid, starttime)) {
                    continue;
                }
                let cgroup = p
                    .get("cgroup")
                    .or_else(|| ident.and_then(|i| i.get("cgroup")))
                    .and_then(|x| x.as_str())
                    .map(String::from);
                let pod_uid = p
                    .get("pod_uid")
                    .and_then(|x| x.as_str())
                    .map(String::from)
                    .or_else(|| cgroup.as_deref().and_then(extract_pod_uid_from_cgroup))
                    .or_else(|| top_pod_uid.clone());
                let container_id = p
                    .get("container_id")
                    .and_then(|x| x.as_str())
                    .map(String::from)
                    .or_else(|| cgroup.as_deref().and_then(extract_container_id_from_cgroup));
                let args = p
                    .get("cmdline")
                    .or_else(|| p.get("args"))
                    .and_then(|x| x.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|s| s.as_str().map(String::from))
                            .collect()
                    })
                    .unwrap_or_default();
                census_processes.push(CensusProcess {
                    process_key: format!("{pid}:{starttime}"),
                    host_pid: pid,
                    ppid: p
                        .get("ppid")
                        .or_else(|| ident.and_then(|i| i.get("ppid")))
                        .and_then(|x| x.as_i64()),
                    starttime_ticks: starttime,
                    comm: p
                        .get("comm")
                        .or_else(|| ident.and_then(|i| i.get("comm")))
                        .and_then(|x| x.as_str())
                        .map(String::from),
                    executable: p
                        .get("exe")
                        .or_else(|| p.get("executable"))
                        .and_then(|x| x.as_str())
                        .map(String::from),
                    args,
                    cgroup,
                    pod_uid,
                    pod_name: p
                        .get("pod_name")
                        .and_then(|x| x.as_str())
                        .map(String::from)
                        .or_else(|| top_pod_name.clone()),
                    pod_namespace: p
                        .get("pod_namespace")
                        .and_then(|x| x.as_str())
                        .map(String::from)
                        .or_else(|| top_pod_namespace.clone()),
                    container_id,
                    container_name: p
                        .get("container_name")
                        .and_then(|x| x.as_str())
                        .map(String::from),
                    census_index,
                    observed_ns,
                    state: p
                        .get("state")
                        .or_else(|| p.get("status"))
                        .and_then(|x| x.as_str())
                        .map(String::from),
                });
            }
        }
    }

    targets.sort_by_key(|t| (t.host_pid, t.starttime_ticks));

    Ok(PodManifestLoaded {
        manifest_path: abs,
        manifest_sha256,
        schema,
        node: top_node,
        boot_id: top_boot_id,
        pod_uid: top_pod_uid,
        pod_name: top_pod_name,
        pod_namespace: top_pod_namespace,
        begin_ns: top_begin_ns,
        end_ns: top_end_ns,
        status: top_status,
        targets,
        missing_cores,
        census_processes,
        warnings,
        memory_gaps,
    })
}

fn parse_manifest_mappings(arr: &[serde_json::Value]) -> Vec<MappingInfo> {
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        if item.get("selected").and_then(|x| x.as_bool()) == Some(false) {
            continue;
        }
        let Some(start) = item.get("start").and_then(|x| x.as_u64()) else {
            continue;
        };
        let Some(end) = item.get("end").and_then(|x| x.as_u64()) else {
            continue;
        };
        if end <= start {
            continue;
        }
        let flags = if let Some(n) = item.get("flags").and_then(|x| x.as_u64()) {
            n as u32
        } else if let Some(s) = item.get("flags").and_then(|x| x.as_str()) {
            let mut f = 0u32;
            if s.contains('r') {
                f |= 4;
            }
            if s.contains('w') {
                f |= 2;
            }
            if s.contains('x') {
                f |= 1;
            }
            f
        } else {
            0
        };
        let file_offset = item
            .get("file_offset")
            .or_else(|| item.get("offset"))
            .and_then(|x| x.as_u64())
            .unwrap_or(0);
        let path = item
            .get("path")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let dev = item.get("dev").and_then(|x| x.as_str()).map(String::from);
        let inode = item.get("inode").and_then(|x| x.as_u64());
        out.push(MappingInfo {
            start,
            end,
            file_offset,
            flags,
            path,
            dev,
            inode,
        });
    }
    out
}

/// Validate and normalize a strict Kubernetes Pod UID (36-char hyphenated/underscored UUID or 32-char hex).
pub fn parse_strict_pod_uuid(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let b = trimmed.as_bytes();
    if b.len() == 36 {
        for (i, &ch) in b.iter().enumerate() {
            if matches!(i, 8 | 13 | 18 | 23) {
                if ch != b'-' && ch != b'_' {
                    return None;
                }
            } else if !ch.is_ascii_hexdigit() {
                return None;
            }
        }
        return Some(trimmed.replace('_', "-").to_ascii_lowercase());
    }
    if b.len() == 32 && b.iter().all(|ch| ch.is_ascii_hexdigit()) {
        let lower = trimmed.to_ascii_lowercase();
        return Some(format!(
            "{}-{}-{}-{}-{}",
            &lower[0..8],
            &lower[8..12],
            &lower[12..16],
            &lower[16..20],
            &lower[20..32]
        ));
    }
    None
}

pub fn extract_pod_uid_from_cgroup(cg: &str) -> Option<String> {
    for part in cg.split('/') {
        let lower = part.to_ascii_lowercase();
        let core = lower.strip_suffix(".slice").unwrap_or(&lower);
        if let Some(rest) = core.strip_prefix("pod") {
            if let Some(uid) = parse_strict_pod_uuid(rest) {
                return Some(uid);
            }
        }
        for delim in ["-pod", "_pod", ":pod"] {
            if let Some(idx) = core.rfind(delim) {
                if let Some(uid) = parse_strict_pod_uuid(&core[idx + delim.len()..]) {
                    return Some(uid);
                }
            }
        }
    }
    None
}

pub fn extract_container_id_from_cgroup(cg: &str) -> Option<String> {
    for part in cg.split('/') {
        for prefix in ["cri-containerd-", "docker-", "crio-"] {
            if let Some(rest) = part.strip_prefix(prefix) {
                let cid = rest.trim_end_matches(".scope");
                if cid.len() >= 12 && cid.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Some(cid.to_string());
                }
            }
        }
        if let Some(rest) = part.strip_prefix("libpod-") {
            if !rest.starts_with("conmon-") {
                let cid = rest
                    .strip_prefix("payload-")
                    .unwrap_or(rest)
                    .trim_end_matches(".scope");
                if cid.len() >= 12 && cid.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Some(cid.to_string());
                }
            }
        }
    }
    None
}

#[inline]
fn read_u16_le(b: &[u8], off: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(
        b.get(off..off + 2).context("EOF")?.try_into().unwrap(),
    ))
}

#[inline]
fn read_u32_le(b: &[u8], off: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(
        b.get(off..off + 4).context("EOF")?.try_into().unwrap(),
    ))
}

#[inline]
fn read_u64_le(b: &[u8], off: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(
        b.get(off..off + 8).context("EOF")?.try_into().unwrap(),
    ))
}

#[cfg(test)]
mod note_layout_tests {
    use super::*;

    fn files(desc: &[u8]) -> Vec<MappedFileEntry> {
        let mut note = Vec::new();
        note.extend_from_slice(&5u32.to_le_bytes());
        note.extend_from_slice(&(desc.len() as u32).to_le_bytes());
        note.extend_from_slice(&0x46494c45u32.to_le_bytes());
        note.extend_from_slice(b"CORE\0\0\0\0");
        note.extend_from_slice(desc);
        note.resize(note.len().next_multiple_of(4), 0);
        let mut mappings = Vec::new();
        ElfCore::parse_notes(
            &note,
            &mut Vec::new(),
            &mut Vec::new(),
            &mut None,
            &mut mappings,
            &mut Vec::new(),
        );
        mappings
    }

    #[test]
    fn decodes_full_prstatus_and_siginfo_notes() {
        let mut notes = Vec::new();
        // NT_PRSTATUS (type=1, 336 bytes)
        let mut pr = vec![0u8; 336];
        pr[0..4].copy_from_slice(&11i32.to_le_bytes()); // si_signo = SIGSEGV
        pr[4..8].copy_from_slice(&1i32.to_le_bytes()); // si_code = SEGV_MAPERR
        pr[8..12].copy_from_slice(&0i32.to_le_bytes()); // si_errno
        pr[12..16].copy_from_slice(&11i32.to_le_bytes()); // pr_cursig
        pr[16..24].copy_from_slice(&0x104u64.to_le_bytes()); // pr_sigpend
        pr[24..32].copy_from_slice(&0x200u64.to_le_bytes()); // pr_sighold
        pr[32..36].copy_from_slice(&4201i32.to_le_bytes()); // pr_pid
        pr[36..40].copy_from_slice(&4200i32.to_le_bytes()); // pr_ppid
        pr[40..44].copy_from_slice(&4200i32.to_le_bytes()); // pr_pgrp
        pr[44..48].copy_from_slice(&4100i32.to_le_bytes()); // pr_sid
        pr[48..56].copy_from_slice(&2u64.to_le_bytes()); // utime tv_sec
        pr[56..64].copy_from_slice(&500u64.to_le_bytes()); // utime tv_usec
        pr[64..72].copy_from_slice(&1u64.to_le_bytes()); // stime tv_sec
        pr[72..80].copy_from_slice(&250u64.to_le_bytes()); // stime tv_usec
        pr[112 + 16 * 8..112 + 17 * 8].copy_from_slice(&0x401234u64.to_le_bytes()); // rip
        notes.extend_from_slice(&5u32.to_le_bytes());
        notes.extend_from_slice(&(pr.len() as u32).to_le_bytes());
        notes.extend_from_slice(&1u32.to_le_bytes());
        notes.extend_from_slice(b"CORE\0\0\0\0");
        notes.extend_from_slice(&pr);

        // NT_SIGINFO (type=0x53494749, 128 bytes) for SIGSEGV
        let mut si = vec![0u8; 128];
        si[0..4].copy_from_slice(&11i32.to_le_bytes());
        si[4..8].copy_from_slice(&0i32.to_le_bytes());
        si[8..12].copy_from_slice(&1i32.to_le_bytes());
        si[16..24].copy_from_slice(&0xdeadbeefu64.to_le_bytes());
        notes.extend_from_slice(&5u32.to_le_bytes());
        notes.extend_from_slice(&(si.len() as u32).to_le_bytes());
        notes.extend_from_slice(&0x53494749u32.to_le_bytes());
        notes.extend_from_slice(b"CORE\0\0\0\0");
        notes.extend_from_slice(&si);

        let mut prstatus = Vec::new();
        let mut siginfo = Vec::new();
        ElfCore::parse_notes(
            &notes,
            &mut prstatus,
            &mut siginfo,
            &mut None,
            &mut Vec::new(),
            &mut Vec::new(),
        );
        assert_eq!(prstatus.len(), 1);
        assert_eq!(prstatus[0].pid, 4201);
        assert_eq!(prstatus[0].ppid, 4200);
        assert_eq!(prstatus[0].pgrp, 4200);
        assert_eq!(prstatus[0].sid, 4100);
        assert_eq!(prstatus[0].sigpend, 0x104);
        assert_eq!(prstatus[0].sighold, 0x200);
        assert_eq!(prstatus[0].utime_us, 2_000_500);
        assert_eq!(prstatus[0].stime_us, 1_000_250);
        assert_eq!(prstatus[0].rip, 0x401234);
        assert_eq!(siginfo.len(), 1);
        assert_eq!(siginfo[0].si_signo, 11);
        assert_eq!(siginfo[0].si_addr, Some(0xdeadbeef));
    }

    #[test]
    fn manifest_keeps_censuses_alongside_processes_and_mapping_dev_inode() {
        let dir = tempfile::tempdir().unwrap();
        let core_path = dir.path().join("100_10.core");
        std::fs::write(&core_path, b"\x7fELF").unwrap();
        let manifest_path = dir.path().join("manifest.json");
        let manifest = serde_json::json!({
            "schema": 2,
            "tool": "PodDump",
            "node": "worker-a",
            "pod_uid": "11111111-2222-3333-4444-555555555555",
            "pod_name": "app-0",
            "pod_namespace": "prod",
            "processes": [{
                "identity": {"pid": 100, "starttime": 10},
                "status": "complete",
                "file": "100_10.core",
                "details": {
                    "mappings": [{
                        "start": 4096,
                        "end": 8192,
                        "flags": "r-xp",
                        "file_offset": 0,
                        "path": "/usr/bin/app",
                        "dev": "08:01",
                        "inode": 98765
                    }]
                }
            }],
            "censuses": [{
                "ts_ns": 1700000000000i64,
                "processes": [
                    {"pid": 100, "ppid": 1, "starttime": 10, "comm": "app", "exe": "/usr/bin/app"},
                    {"pid": 101, "ppid": 100, "starttime": 15, "comm": "helper", "exe": "/bin/sh", "cmdline": ["/bin/sh", "-c", "id"]}
                ]
            }]
        });
        std::fs::write(&manifest_path, serde_json::to_vec(&manifest).unwrap()).unwrap();
        let loaded = load_pod_manifest_detailed(&manifest_path, &[], false).unwrap();
        assert_eq!(loaded.targets.len(), 1);
        assert_eq!(
            loaded.targets[0].manifest_mappings[0].dev.as_deref(),
            Some("08:01")
        );
        assert_eq!(loaded.targets[0].manifest_mappings[0].inode, Some(98765));
        assert_eq!(loaded.census_processes.len(), 2);
        let child = loaded
            .census_processes
            .iter()
            .find(|c| c.host_pid == 101)
            .unwrap();
        assert_eq!(child.ppid, Some(100));
        assert_eq!(child.args, vec!["/bin/sh", "-c", "id"]);
    }

    #[test]
    fn partial_file_note_keeps_only_complete_mapping_entries() {
        let mut desc = Vec::new();
        for word in [3u64, 4096, 1, 2, u64::MAX, 3, 4, 7, 5, 6, 8] {
            desc.extend_from_slice(&word.to_le_bytes());
        }
        desc.extend_from_slice(b"overflow\0ok\0unfinished");
        let mappings = files(&desc);
        assert_eq!(mappings.len(), 1);
        assert_eq!(mappings[0].path, "ok");
        assert_eq!(mappings[0].file_offset, 7 * 4096);
        desc[..8].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(files(&desc).is_empty());
    }
}
