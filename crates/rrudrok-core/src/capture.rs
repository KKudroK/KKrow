use anyhow::{bail, Context, Result};
use memmap2::{Mmap, MmapOptions};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RangeStatus {
    Selected,
    PolicyExcluded,
    UnsafePfn,
    Unmapped,
    Unprocessed,
    OutsideRecordedRam,
}

impl RangeStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Selected => "selected",
            Self::PolicyExcluded => "policy_excluded",
            Self::UnsafePfn => "unsafe_pfn",
            Self::Unmapped => "unmapped",
            Self::Unprocessed => "unprocessed",
            Self::OutsideRecordedRam => "outside_recorded_ram",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "selected" => Some(Self::Selected),
            "policy_excluded" => Some(Self::PolicyExcluded),
            "unsafe_pfn" => Some(Self::UnsafePfn),
            "unmapped" => Some(Self::Unmapped),
            "unprocessed" => Some(Self::Unprocessed),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct PhysRange {
    pub start: u64,
    pub end: u64,
    pub status: RangeStatus,
    /// Byte offset of payload inside memory.lime (header_offset + 32)
    pub payload_offset: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct PhysSpan {
    pub physical_address: u64,
    pub bytes: u64,
    pub status: RangeStatus,
    pub file_offset: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct RangeLine {
    physical_start: u64,
    bytes: u64,
    status: String,
    file_offset: Option<u64>,
}

pub struct DumpCase {
    pub directory: PathBuf,
    pub image_path: PathBuf,
    pub ledger_path: PathBuf,
    pub manifest: Value,
    pub capture_record: Option<Value>,
    pub manifest_sha256: String,
    pub image_size: u64,
    pub ranges: Vec<PhysRange>,
    pub map: Mmap,
    /// Compact offsets of the retained physical ranges in a detached observation store.
    pub observed_offsets: Option<Vec<u64>>,
    pub ram_ranges: Vec<(u64, u64)>,
    pub selected_bytes: u64,
    pub policy_excluded_bytes: u64,
}

const LIME_MAGIC_V1: u32 = 0x4c69_4d45;
const AVML_MAGIC_PREFIX: &[u8; 4] = b"AVML";

impl DumpCase {
    pub fn is_raw_lime(path: &Path) -> Result<bool> {
        if !path.is_file() {
            return Ok(false);
        }
        let mut f = File::open(path)?;
        let file_len = f.metadata()?.len();
        if file_len < 32 {
            return Ok(false);
        }
        let mut hdr = [0u8; 32];
        f.read_exact(&mut hdr)?;
        if &hdr[0..4] == AVML_MAGIC_PREFIX {
            return Ok(true);
        }
        let magic = u32::from_le_bytes(hdr[0..4].try_into().unwrap());
        let version = u32::from_le_bytes(hdr[4..8].try_into().unwrap());
        if magic != LIME_MAGIC_V1 || (version != 1 && version != 2) {
            return Ok(false);
        }
        if version == 2 {
            return Ok(true);
        }
        let s_addr = u64::from_le_bytes(hdr[8..16].try_into().unwrap());
        let e_addr = u64::from_le_bytes(hdr[16..24].try_into().unwrap());
        if e_addr < s_addr {
            return Ok(false);
        }
        let Some(len) = (e_addr - s_addr).checked_add(1) else {
            return Ok(false);
        };
        Ok(32u64.checked_add(len).is_some_and(|tot| tot <= file_len))
    }

    pub fn open_raw_lime_file(path: &Path) -> Result<Self> {
        let canon = path
            .canonicalize()
            .with_context(|| format!("Cannot resolve raw LiME path: {}", path.display()))?;
        let img_file = File::open(&canon)
            .with_context(|| format!("Failed to open raw LiME image: {}", canon.display()))?;
        let image_size = img_file.metadata()?.len();
        if image_size < 32 {
            bail!("Empty or truncated LiME image: {}", canon.display());
        }
        let map =
            unsafe { MmapOptions::new().map(&img_file) }.context("Failed to mmap LiME image")?;
        if map.get(0..4) == Some(AVML_MAGIC_PREFIX) {
            bail!(
                "Compressed AVML image is not directly supported; decompress to raw LiME first: {}",
                canon.display()
            );
        }

        let mut ranges = Vec::with_capacity(64);
        let mut off = 0usize;
        while off < map.len() {
            if off + 32 > map.len() {
                bail!("Truncated LiME header at offset {off:#x}");
            }
            let hdr = &map[off..off + 32];
            let magic = u32::from_le_bytes(hdr[0..4].try_into().unwrap());
            let version = u32::from_le_bytes(hdr[4..8].try_into().unwrap());
            if magic != LIME_MAGIC_V1 {
                bail!("Invalid LiME magic {magic:#x} at offset {off:#x}");
            }
            if version == 2 {
                bail!(
                    "Compressed LiME/AVML v2 blocks are not directly supported; decompress to raw LiME v1 first: {}",
                    canon.display()
                );
            }
            if version != 1 {
                bail!("Unsupported LiME header version {version} at offset {off:#x}");
            }
            let s_addr = u64::from_le_bytes(hdr[8..16].try_into().unwrap());
            let e_addr = u64::from_le_bytes(hdr[16..24].try_into().unwrap());
            if e_addr < s_addr {
                bail!("Invalid LiME range {s_addr:#x}..={e_addr:#x} at offset {off:#x}");
            }
            let len = (e_addr - s_addr)
                .checked_add(1)
                .context("LiME range length overflow")?;
            let end = s_addr.checked_add(len).context("LiME range end overflow")?;
            let payload_off = (off as u64) + 32;
            let payload_end = payload_off
                .checked_add(len)
                .context("LiME payload offset overflow")?;
            if payload_end > map.len() as u64 {
                bail!(
                    "Truncated LiME payload at {off:#x}: need {len} bytes, file ends at {:#x}",
                    map.len()
                );
            }
            ranges.push(PhysRange {
                start: s_addr,
                end,
                status: RangeStatus::Selected,
                payload_offset: Some(payload_off),
            });
            off = payload_end as usize;
        }
        if ranges.is_empty() {
            bail!("LiME file contains no ranges: {}", canon.display());
        }
        ranges.sort_by_key(|r| r.start);
        for w in ranges.windows(2) {
            if w[0].end > w[1].start {
                bail!(
                    "Overlapping LiME physical ranges {:#x}..{:#x} and {:#x}..{:#x}",
                    w[0].start,
                    w[0].end,
                    w[1].start,
                    w[1].end
                );
            }
        }

        let mut ram_ranges: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());
        for r in &ranges {
            if let Some(last) = ram_ranges.last_mut() {
                if last.1 == r.start {
                    last.1 = r.end;
                    continue;
                }
            }
            ram_ranges.push((r.start, r.end));
        }
        let selected_bytes: u64 = ranges.iter().map(|r| r.end - r.start).sum();
        let node_label = canon
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .or_else(|| canon.file_stem().and_then(|s| s.to_str()))
            .unwrap_or("raw_lime");
        let artifact_name = canon
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("memory.lime");
        let manifest = serde_json::json!({
            "schema": 2,
            "tool": "raw_lime",
            "raw_lime_only": true,
            "scope": "raw_lime",
            "status": "raw_lime",
            "artifact": artifact_name,
            "ram_ranges": ram_ranges,
            "source": {
                "node": node_label,
                "boot_id": ""
            }
        });
        let manifest_bytes = serde_json::to_vec(&manifest)?;
        let manifest_sha256 = hex::encode(Sha256::digest(&manifest_bytes));
        let dir = canon
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| PathBuf::from("."));

        Ok(Self {
            directory: dir,
            image_path: canon.clone(),
            ledger_path: canon,
            manifest,
            capture_record: None,
            manifest_sha256,
            image_size,
            ranges,
            map,
            observed_offsets: None,
            ram_ranges,
            selected_bytes,
            policy_excluded_bytes: 0,
        })
    }

    pub fn open(directory: &Path, verify_hashes: bool) -> Result<Self> {
        let canon = directory
            .canonicalize()
            .with_context(|| format!("Cannot resolve kernel dump dir: {}", directory.display()))?;
        if canon.is_file() {
            let parent = canon.parent().context("Invalid dump path")?;
            let manifest_path = parent.join("manifest.json");
            let ledger_path = parent.join("ranges.jsonl");
            let use_parent_pkg = if manifest_path.is_file() && ledger_path.is_file() {
                std::fs::read(&manifest_path)
                    .ok()
                    .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
                    .and_then(|v| {
                        v.get("artifact")
                            .and_then(|a| a.as_str())
                            .map(|art| canon.file_name().and_then(|n| n.to_str()) == Some(art))
                    })
                    .unwrap_or(false)
            } else {
                false
            };
            if !use_parent_pkg && Self::is_raw_lime(&canon)? {
                return Self::open_raw_lime_file(&canon);
            }
        }
        let dir = if canon.is_file() {
            canon.parent().context("Invalid dump path")?.to_path_buf()
        } else {
            canon
        };
        let manifest_path = dir.join("manifest.json");
        let raw_manifest = std::fs::read(&manifest_path)
            .with_context(|| format!("Failed to read {}", manifest_path.display()))?;
        if raw_manifest.len() > 16 * 1024 * 1024 {
            bail!("Manifest too large");
        }
        let manifest_sha256 = hex::encode(Sha256::digest(&raw_manifest));
        let manifest: Value = serde_json::from_slice(&raw_manifest)?;

        if manifest.get("schema").and_then(|v| v.as_u64()) != Some(2) {
            bail!("KernelDump schema 2 required");
        }
        if manifest.get("tool").and_then(|v| v.as_str()) != Some("kerneldump") {
            bail!("Not a KernelDump manifest");
        }
        let artifact = manifest
            .get("artifact")
            .and_then(|v| v.as_str())
            .context("Missing artifact in manifest")?;
        let image_path = dir.join(artifact);
        let ledger_path = dir.join("ranges.jsonl");

        let img_file = File::open(&image_path)
            .with_context(|| format!("Failed to open {}", image_path.display()))?;
        let image_size = img_file.metadata()?.len();
        if image_size == 0 {
            bail!("Empty LiME image");
        }

        if verify_hashes {
            let expected_lime = manifest
                .get("lime_sha256")
                .and_then(|v| v.as_str())
                .context("Missing lime_sha256")?;
            if sha256_file(&image_path)? != expected_lime {
                bail!("LiME SHA256 mismatch");
            }
            let expected_ranges = manifest
                .get("ranges_sha256")
                .and_then(|v| v.as_str())
                .context("Missing ranges_sha256")?;
            if sha256_file(&ledger_path)? != expected_ranges {
                bail!("Ledger SHA256 mismatch");
            }
        }

        let ram_arr = manifest
            .get("ram_ranges")
            .and_then(|v| v.as_array())
            .context("Missing ram_ranges")?;
        let mut ram_ranges = Vec::with_capacity(ram_arr.len());
        for pair in ram_arr {
            let arr = pair.as_array().context("Invalid ram_range")?;
            if arr.len() != 2 {
                bail!("Invalid ram_range length");
            }
            let a = arr[0].as_u64().context("Invalid ram start")?;
            let b = arr[1].as_u64().context("Invalid ram end")?;
            ram_ranges.push((a, b));
        }

        let ledger_file = File::open(&ledger_path)
            .with_context(|| format!("Failed to open {}", ledger_path.display()))?;
        let reader = BufReader::with_capacity(256 * 1024, ledger_file);
        let mut ranges = Vec::with_capacity(65536);
        let mut prev_end = 0u64;
        for line in reader.lines() {
            let line = line?;
            if line.trim().is_empty() {
                continue;
            }
            let entry: RangeLine = serde_json::from_str(&line)?;
            let status = RangeStatus::parse(&entry.status)
                .with_context(|| format!("Unknown range status: {}", entry.status))?;
            let start = entry.physical_start;
            let end = start.checked_add(entry.bytes).context("Range overflow")?;
            if start < prev_end || start >= end {
                bail!("Invalid range ordering: {start:#x}..{end:#x}");
            }
            let payload_offset = if status == RangeStatus::Selected {
                let hdr_off = entry
                    .file_offset
                    .context("Missing file_offset on selected range")?;
                let pay = hdr_off.checked_add(32).context("Payload offset overflow")?;
                if pay + entry.bytes > image_size {
                    bail!("Selected payload exceeds image size");
                }
                Some(pay)
            } else {
                None
            };
            ranges.push(PhysRange {
                start,
                end,
                status,
                payload_offset,
            });
            prev_end = end;
        }

        let map =
            unsafe { MmapOptions::new().map(&img_file) }.context("Failed to mmap LiME image")?;
        let selected_bytes: u64 = ranges
            .iter()
            .filter(|r| r.status == RangeStatus::Selected)
            .map(|r| r.end - r.start)
            .sum();
        let policy_excluded_bytes: u64 = ranges
            .iter()
            .filter(|r| r.status == RangeStatus::PolicyExcluded)
            .map(|r| r.end - r.start)
            .sum();
        let capture_record = {
            let cr_path = dir.join("capture_record.json");
            if cr_path.is_file() {
                std::fs::read(&cr_path)
                    .ok()
                    .and_then(|raw| serde_json::from_slice::<Value>(&raw).ok())
            } else {
                None
            }
        };

        Ok(Self {
            directory: dir,
            image_path,
            ledger_path,
            manifest,
            capture_record,
            manifest_sha256,
            image_size,
            ranges,
            map,
            observed_offsets: None,
            ram_ranges,
            selected_bytes,
            policy_excluded_bytes,
        })
    }

    pub fn started_at(&self) -> Option<&str> {
        self.capture_record
            .as_ref()
            .and_then(|v| v.get("started_at"))
            .and_then(|v| v.as_str())
            .or_else(|| self.manifest.get("started_at").and_then(|v| v.as_str()))
    }

    pub fn finished_at(&self) -> Option<&str> {
        self.capture_record
            .as_ref()
            .and_then(|v| v.get("finished_at"))
            .and_then(|v| v.as_str())
            .or_else(|| self.manifest.get("finished_at").and_then(|v| v.as_str()))
    }

    #[inline]
    pub fn is_raw_lime_only(&self) -> bool {
        self.manifest.get("raw_lime_only").and_then(|v| v.as_bool()) == Some(true)
    }

    pub fn scan_kernel_banner_ascii(&self) -> Option<String> {
        if let Some(b) = self.kernel_banner() {
            return Some(b.to_string());
        }
        let needle = b"Linux version ";
        let max_scan = 256usize * 1024 * 1024;
        let mut scanned = 0usize;
        for r in &self.ranges {
            if r.status != RangeStatus::Selected || scanned >= max_scan {
                continue;
            }
            let avail = ((r.end - r.start) as usize).min(max_scan - scanned);
            let Some(slice) = self.slice_physical(r.start, avail) else {
                continue;
            };
            scanned += avail;
            for (pos, w) in slice.windows(needle.len()).enumerate() {
                if w == needle {
                    let tail = &slice[pos..slice.len().min(pos + 256)];
                    let nul = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
                    if nul > needle.len() && nul < 256 {
                        let cand = &tail[..nul];
                        if cand.iter().all(|&b| matches!(b, b'\n' | 0x20..=0x7e)) {
                            return Some(String::from_utf8_lossy(cand).into_owned());
                        }
                    }
                }
            }
        }
        None
    }

    #[inline]
    pub fn is_policy_excluded(&self, phys: u64) -> bool {
        self.find_range(phys)
            .map(|r| r.status == RangeStatus::PolicyExcluded)
            .unwrap_or(false)
    }

    pub fn source_node_name(&self) -> &str {
        self.manifest
            .get("source")
            .and_then(|s| s.get("node"))
            .and_then(|v| v.as_str())
            .unwrap_or("node")
    }

    pub fn source_boot_id(&self) -> &str {
        self.manifest
            .get("source")
            .and_then(|s| s.get("boot_id"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
    }

    pub fn kernel_banner(&self) -> Option<&str> {
        self.manifest
            .get("source")
            .and_then(|s| s.get("kernel_banner"))
            .and_then(|v| v.as_str())
    }

    pub fn capture_policy(&self) -> &str {
        self.manifest
            .get("scope")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown")
    }

    pub fn page_offset_base(&self) -> Option<u64> {
        self.manifest
            .get("source")
            .and_then(|s| s.get("page_offset_base"))
            .and_then(|v| v.as_u64())
    }

    pub fn source_symbols(&self) -> HashMap<String, u64> {
        let mut out = HashMap::new();
        if let Some(obj) = self
            .manifest
            .get("source")
            .and_then(|s| s.get("symbols"))
            .and_then(|v| v.as_object())
        {
            for (k, v) in obj {
                if let Some(addr) = v.as_u64() {
                    out.insert(k.clone(), addr);
                }
            }
        }
        out
    }

    #[inline]
    pub fn find_range(&self, addr: u64) -> Option<&PhysRange> {
        let idx = self.ranges.partition_point(|r| r.start <= addr);
        if idx > 0 {
            let r = &self.ranges[idx - 1];
            if addr < r.end {
                return Some(r);
            }
        }
        None
    }

    fn map_offset(&self, range: &PhysRange) -> Option<u64> {
        match &self.observed_offsets {
            None => range.payload_offset,
            Some(offsets) => offsets
                .get(self.ranges.partition_point(|r| r.start < range.start))
                .copied(),
        }
    }

    /// Fast single-range slice without allocation when physical range is contiguous & selected.
    #[inline]
    pub fn slice_physical(&self, addr: u64, size: usize) -> Option<&[u8]> {
        let end = addr.checked_add(size as u64)?;
        let r = self.find_range(addr)?;
        if r.status == RangeStatus::Selected && end <= r.end {
            let base = self.map_offset(r)?;
            let off = (base + (addr - r.start)) as usize;
            return self.map.get(off..off + size);
        }
        None
    }

    pub fn read_physical(&self, mut addr: u64, size: usize) -> Result<Vec<u8>> {
        if let Some(s) = self.slice_physical(addr, size) {
            return Ok(s.to_vec());
        }
        let end = addr
            .checked_add(size as u64)
            .context("Physical read overflow")?;
        let mut out = Vec::with_capacity(size);
        let mut idx = self.ranges.partition_point(|r| r.start <= addr);
        if idx > 0 && addr < self.ranges[idx - 1].end {
            idx -= 1;
        }
        while addr < end {
            let r = self.ranges.get(idx);
            if let Some(r) = r.filter(|r| r.start <= addr && addr < r.end) {
                if r.status != RangeStatus::Selected {
                    bail!(
                        "Physical data unavailable at {addr:#x} ({})",
                        r.status.as_str()
                    );
                }
                let stop = end.min(r.end);
                let base = self.map_offset(r).context("Missing payload offset")?;
                let off = (base + (addr - r.start)) as usize;
                let len = (stop - addr) as usize;
                let slice = self.map.get(off..off + len).context("Truncated LiME")?;
                out.extend_from_slice(slice);
                addr = stop;
                idx += 1;
            } else {
                bail!("Physical data unavailable at {addr:#x} (outside_recorded_ram)");
            }
        }
        Ok(out)
    }

    pub fn read_u64_phys(&self, addr: u64) -> Result<u64> {
        if let Some(s) = self.slice_physical(addr, 8) {
            return Ok(u64::from_le_bytes(s.try_into().unwrap()));
        }
        let bytes = self.read_physical(addr, 8)?;
        Ok(u64::from_le_bytes(bytes.try_into().unwrap()))
    }

    /// Fast scan of aligned 8-byte slots in a physical range, returning offsets/values matching predicate.
    pub fn scan_u64_slots<F>(&self, start: u64, size: usize, mut f: F)
    where
        F: FnMut(u64, u64),
    {
        if let Some(slice) = self.slice_physical(start, size) {
            let chunks = slice.chunks_exact(8);
            for (i, chunk) in chunks.enumerate() {
                let val = u64::from_le_bytes(chunk.try_into().unwrap());
                f(start + (i as u64) * 8, val);
            }
        }
    }
}

pub fn sha256_file(path: &Path) -> Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}
