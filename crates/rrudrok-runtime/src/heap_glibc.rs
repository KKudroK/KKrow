//! glibc malloc heap census (x86-64, safe-linking aware).
//!
//! Walks the main `[heap]` and thread arenas (`heap_info` / `malloc_state`),
//! locates tcache & fastbin free lists, and partitions chunks into `live`,
//! `free_bin`, `free_tcache`, `free_fastbin`, `top`, and `unknown`.

use rrudrok_core::elf_core::{ElfCore, MappingInfo};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

const PREV_INUSE: u64 = 1;
const IS_MMAPPED: u64 = 2;
const HEAP_MAX: u64 = 64 << 20;
const TCACHE_CHUNK: usize = 0x290;
const MALLOC_STATE_TOP: u64 = 96;
const MALLOC_STATE_SIZE: usize = 2200;
const TCACHE_BINS: usize = 64;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TextSlice {
    pub offset: usize,
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeapAllocation {
    pub address: u64,
    pub size: usize,
    pub chunk: u64,
    pub arena: String,
    pub state: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArenaInfo {
    pub arena: String,
    pub heap: u64,
    pub size: u64,
    pub first_chunk: u64,
    pub top: Option<u64>,
    pub walked_end: Option<u64>,
    pub malloc_state: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct HeapReport {
    pub allocations: Vec<HeapAllocation>,
    pub free: Vec<HeapAllocation>,
    pub unknown: Vec<HeapAllocation>,
    pub arenas: Vec<ArenaInfo>,
    pub issues: Vec<String>,
    pub status: String,
    pub foreign_heap: bool,
    pub main_allocator: String,
}

impl HeapReport {
    pub fn find(&self, address: u64) -> Option<&HeapAllocation> {
        let idx = self.allocations.partition_point(|a| a.address <= address);
        if idx > 0 {
            let item = &self.allocations[idx - 1];
            if address >= item.address && address < item.address + item.size as u64 {
                return Some(item);
            }
        }
        None
    }

    pub fn summary_json(&self) -> serde_json::Value {
        let total_live_bytes: usize = self.allocations.iter().map(|a| a.size).sum();
        let total_free_bytes: usize = self.free.iter().map(|a| a.size).sum();
        serde_json::json!({
            "status": self.status,
            "main_allocator": self.main_allocator,
            "foreign_heap": self.foreign_heap,
            "arenas": self.arenas,
            "live_count": self.allocations.len(),
            "live_bytes": total_live_bytes,
            "free_count": self.free.len(),
            "free_bytes": total_free_bytes,
            "unknown_blocks": self.unknown.len(),
            "issues": self.issues,
        })
    }
}

pub fn extract_printable_runs(bytes: &[u8], min_len: usize, limit: usize) -> Vec<TextSlice> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() && out.len() < limit {
        let b0 = bytes[i];
        if (b0 < 0x20 && !matches!(b0, b'\t' | b'\n' | b'\r')) || b0 == 0x7f || b0 >= 0xf8 {
            i += 1;
            continue;
        }
        let start = i;
        let mut char_count = 0usize;
        while i < bytes.len() {
            let b = bytes[i];
            if b < 0x80 {
                if (0x20..=0x7e).contains(&b) || matches!(b, b'\t' | b'\n' | b'\r') {
                    i += 1;
                    char_count += 1;
                    continue;
                }
                break;
            }
            let window = &bytes[i..bytes.len().min(i + 4)];
            let ch = match std::str::from_utf8(window) {
                Ok(ws) => ws.chars().next(),
                Err(e) if e.valid_up_to() > 0 => std::str::from_utf8(&window[..e.valid_up_to()])
                    .ok()
                    .and_then(|ws| ws.chars().next()),
                _ => None,
            };
            let Some(ch) = ch else {
                break;
            };
            if (!ch.is_control() && ch != '\u{fffd}') || matches!(ch, '\t' | '\n' | '\r') {
                i += ch.len_utf8();
                char_count += 1;
            } else {
                break;
            }
        }
        if char_count >= min_len {
            out.push(TextSlice {
                offset: start,
                text: String::from_utf8_lossy(&bytes[start..i]).into_owned(),
            });
        }
        if i == start {
            i += 1;
        }
    }
    out
}

fn detect_foreign_allocator(core: &ElfCore) -> Option<&'static str> {
    for m in &core.mappings {
        let lower = m.path.to_lowercase();
        for name in ["jemalloc", "mimalloc", "tcmalloc", "musl"] {
            if lower.contains(name) {
                return Some(name);
            }
        }
    }
    None
}

fn walk_chunks(core: &ElfCore, start: u64, end: u64) -> (Vec<(u64, u64, u64)>, bool) {
    // A valid-looking size may skip over pages missing between two captured headers.
    let mut captured_end = start;
    for (va, file_offset, bytes) in core.pieces_with_offsets(start, end) {
        if va != captured_end || !core.is_file_range_covered(file_offset, bytes.len() as u64) {
            break;
        }
        captured_end += bytes.len() as u64;
    }
    let mut chunks = Vec::new();
    let mut cursor = start;
    while captured_end - cursor >= 16 && chunks.len() < 1_000_000 {
        let Some(size_word) = core.read_u64(cursor + 8) else {
            return (chunks, false);
        };
        let csize = size_word & !7;
        if csize < 32 || csize % 16 != 0 || csize > captured_end - cursor {
            return (chunks, false);
        }
        chunks.push((cursor, csize, size_word & 7));
        cursor += csize;
        if cursor == end {
            return (chunks, true);
        }
    }
    (chunks, cursor == end)
}

fn classify_chunks(
    chunks: &[(u64, u64, u64)],
    arena: &str,
    region_end: u64,
    reached_end: bool,
) -> Vec<HeapAllocation> {
    let mut out = Vec::with_capacity(chunks.len());
    for (i, &(chunk, csize, _flags)) in chunks.iter().enumerate() {
        if i + 1 == chunks.len() {
            let state = if reached_end && chunk + csize == region_end {
                "top"
            } else {
                "unknown"
            };
            out.push(HeapAllocation {
                address: chunk + 16,
                size: (csize.saturating_sub(16)) as usize,
                chunk,
                arena: arena.to_string(),
                state: state.to_string(),
            });
        } else {
            let nxt_flags = chunks[i + 1].2;
            let is_live = (nxt_flags & PREV_INUSE) != 0;
            let state = if is_live { "live" } else { "free_bin" };
            let usable = if is_live {
                csize.saturating_sub(8)
            } else {
                csize.saturating_sub(16)
            };
            out.push(HeapAllocation {
                address: chunk + 16,
                size: usable as usize,
                chunk,
                arena: arena.to_string(),
                state: state.to_string(),
            });
        }
    }
    out
}

fn decode_tcache_ptr(
    position: u64,
    stored: u64,
    chunk_set: &HashSet<u64>,
    safe_linking: Option<bool>,
) -> (u64, Option<bool>) {
    let revealed = stored ^ (position >> 12);
    match safe_linking {
        Some(true) => (revealed, Some(true)),
        Some(false) => (stored, Some(false)),
        None => {
            if revealed >= 16
                && chunk_set.contains(&(revealed - 16))
                && (stored < 16 || !chunk_set.contains(&(stored - 16)))
            {
                (revealed, Some(true))
            } else if stored >= 16
                && chunk_set.contains(&(stored - 16))
                && (revealed < 16 || !chunk_set.contains(&(revealed - 16)))
            {
                (stored, Some(false))
            } else if revealed >= 16 && chunk_set.contains(&(revealed - 16)) {
                (revealed, Some(true))
            } else {
                (stored, None)
            }
        }
    }
}

fn decode_fastbin_ptr(
    position: u64,
    stored: u64,
    chunk_set: &HashSet<u64>,
    safe_linking: Option<bool>,
) -> (u64, Option<bool>) {
    let revealed = stored ^ (position >> 12);
    match safe_linking {
        Some(true) => (revealed, Some(true)),
        Some(false) => (stored, Some(false)),
        None => {
            if chunk_set.contains(&revealed) && !chunk_set.contains(&stored) {
                (revealed, Some(true))
            } else if chunk_set.contains(&stored) && !chunk_set.contains(&revealed) {
                (stored, Some(false))
            } else if chunk_set.contains(&revealed) {
                (revealed, Some(true))
            } else {
                (stored, None)
            }
        }
    }
}

fn tcache_frees(
    core: &ElfCore,
    tcache_chunk: u64,
    chunk_set: &HashSet<u64>,
) -> Option<HashSet<u64>> {
    let base = tcache_chunk + 16;
    let raw = core.read_virt(base, TCACHE_BINS * 2 + TCACHE_BINS * 8)?;
    let mut counts = [0u16; TCACHE_BINS];
    for (i, c) in counts.iter_mut().enumerate() {
        *c = u16::from_le_bytes([raw[i * 2], raw[i * 2 + 1]]);
    }
    if counts.iter().any(|&c| c > 1024) {
        return None;
    }
    if counts.iter().all(|&c| c == 0) {
        return Some(HashSet::new());
    }
    let mut found = HashSet::new();
    let mut safe_linking = None;
    for (i, &count) in counts.iter().enumerate() {
        let entry_off = TCACHE_BINS * 2 + i * 8;
        let mut cursor = u64::from_le_bytes(raw[entry_off..entry_off + 8].try_into().ok()?);
        let mut steps = 0u16;
        while cursor != 0 && steps < count {
            if cursor < 16 {
                return None;
            }
            let chunk = cursor - 16;
            if !chunk_set.contains(&chunk) {
                return None;
            }
            found.insert(chunk);
            let Some(stored) = core.read_u64(cursor) else {
                break;
            };
            if stored == 0 {
                cursor = 0;
            } else {
                let (next, det) = decode_tcache_ptr(cursor, stored, chunk_set, safe_linking);
                cursor = next;
                safe_linking = det;
            }
            steps += 1;
        }
    }
    Some(found)
}

fn plausible_arena(core: &ElfCore, base: u64) -> bool {
    let Some(raw) = core.read_virt(base, MALLOC_STATE_SIZE) else {
        return false;
    };
    let mut consistent = 0usize;
    for i in 0..127 {
        let header = base + 112 + (i as u64) * 16 - 16;
        let off = 112 + i * 16;
        let fd = u64::from_le_bytes(raw[off..off + 8].try_into().unwrap());
        let bk = u64::from_le_bytes(raw[off + 8..off + 16].try_into().unwrap());
        if (fd == header && bk == header)
            || (fd != 0
                && bk != 0
                && core.read_u64(fd + 24) == Some(header)
                && core.read_u64(bk + 16) == Some(header))
        {
            consistent += 1;
        }
    }
    let nxt = u64::from_le_bytes(raw[2160..2168].try_into().unwrap());
    consistent >= 120 && nxt != 0
}

fn find_main_arena(core: &ElfCore, top_chunk: u64, rw_images: &[&MappingInfo]) -> Option<u64> {
    let needle = top_chunk.to_le_bytes();
    for m in rw_images {
        let span = (m.end - m.start).min(4 << 20);
        let Some(data) = core.read_virt(m.start, span as usize) else {
            continue;
        };
        let mut at = 0usize;
        while at + 8 <= data.len() {
            if let Some(pos) = data[at..].windows(8).position(|w| w == needle) {
                let abs = at + pos;
                let va = m.start + abs as u64;
                if va % 8 == 0 && va >= MALLOC_STATE_TOP {
                    let base = va - MALLOC_STATE_TOP;
                    if plausible_arena(core, base) {
                        return Some(base);
                    }
                }
                at = abs + 8;
            } else {
                break;
            }
        }
    }
    None
}

fn fastbin_frees(core: &ElfCore, arena_base: u64, chunk_set: &HashSet<u64>) -> HashSet<u64> {
    let mut found = HashSet::new();
    let mut safe_linking = None;
    for i in 0..10 {
        let Some(mut cursor) = core.read_u64(arena_base + 16 + i * 8) else {
            continue;
        };
        let mut steps = 0usize;
        while cursor != 0 && steps < 100_000 && chunk_set.contains(&cursor) {
            found.insert(cursor);
            let Some(stored) = core.read_u64(cursor + 16) else {
                break;
            };
            if stored == 0 {
                cursor = 0;
            } else {
                let (next, det) = decode_fastbin_ptr(cursor + 16, stored, chunk_set, safe_linking);
                cursor = next;
                safe_linking = det;
            }
            steps += 1;
        }
    }
    found
}

pub fn recover_heap(core: &ElfCore) -> HeapReport {
    recover_heap_with_policy(core, false)
}

pub(crate) fn recover_rust_heap(core: &ElfCore) -> HeapReport {
    recover_heap_with_policy(core, true)
}

fn recover_heap_with_policy(core: &ElfCore, rust_policy: bool) -> HeapReport {
    let mut report = HeapReport {
        allocations: Vec::new(),
        free: Vec::new(),
        unknown: Vec::new(),
        arenas: Vec::new(),
        issues: Vec::new(),
        status: "not_run".to_string(),
        foreign_heap: false,
        main_allocator: "glibc".to_string(),
    };

    if let Some(foreign) = detect_foreign_allocator(core) {
        report.foreign_heap = true;
        report.main_allocator = foreign.to_string();
        report.issues.push(format!(
            "foreign allocator detected ({foreign}); glibc heap census skipped"
        ));
        if rust_policy {
            report.status = "unsupported".to_string();
            return report;
        }
    }

    let has_writable = core
        .segments
        .iter()
        .any(|s| (s.p_flags & 2) != 0 && s.p_filesz > 0);
    let rw_anon: Vec<&MappingInfo> = core
        .mappings
        .iter()
        .filter(|m| (m.path.is_empty() || m.path == "[anon]") && m.is_writable() && m.is_readable())
        .collect();
    let mut regions: Vec<(String, u64, u64)> = Vec::new();
    let mut heap_maps = core.mappings.iter().skip_while(|m| m.path != "[heap]");
    let named_main = heap_maps.next().map(|first| {
        let mut end = first.end;
        for mapping in heap_maps {
            if mapping.path != "[heap]" || mapping.start != end {
                break;
            }
            end = mapping.end;
        }
        (first.start, end)
    });
    // ELF cores often omit the [heap] label. Only infer a main heap when the
    // anonymous mapping contains a complete, coherent glibc chunk chain.
    let inferred_main = if rust_policy && named_main.is_none() {
        rw_anon
            .iter()
            .find(|m| {
                let (chunks, complete) = walk_chunks(core, m.start, m.end);
                complete && chunks.len() >= 3
            })
            .map(|m| (m.start, m.end))
    } else {
        None
    };
    if let Some((start, end)) = named_main.or(inferred_main) {
        let start = (start + 15) & !15;
        regions.push(("main".to_string(), start, end));
    } else if !has_writable {
        report
            .issues
            .push("no [heap] mapping (brk heap unused or not captured)".to_string());
    } else {
        report.main_allocator = "brk_unused".to_string();
    }

    // Thread arena heaps live in anonymous RW segments aligned to HEAP_MAX (64 MiB).
    for m in &rw_anon {
        let mut sub = m.start.div_ceil(HEAP_MAX) * HEAP_MAX;
        while sub + 64 <= m.end {
            let Some(ar_ptr) = core.read_u64(sub) else {
                sub = sub.saturating_add(HEAP_MAX);
                continue;
            };
            let Some(size) = core.read_u64(sub + 16) else {
                sub = sub.saturating_add(HEAP_MAX);
                continue;
            };
            if size == 0 || size > HEAP_MAX || sub + size > m.end {
                sub = sub.saturating_add(HEAP_MAX);
                continue;
            }
            for header in [48u64, 32u64] {
                let mut first = sub + header;
                if ar_ptr == first {
                    first += MALLOC_STATE_SIZE as u64;
                }
                first = ((first + 16 + 15) & !15) - 16;
                let (chunks, ok) = walk_chunks(core, first, sub + size);
                if ok && !chunks.is_empty() {
                    let label = format!("arena@{ar_ptr:#x}");
                    let top = chunks.last().map(|c| c.0);
                    let walked_end = chunks.last().map(|c| c.0 + c.1);
                    regions.push((label.clone(), first, sub + size));
                    report.arenas.push(ArenaInfo {
                        arena: label,
                        heap: sub,
                        size,
                        first_chunk: first,
                        top,
                        walked_end,
                        malloc_state: Some(ar_ptr),
                    });
                    break;
                }
            }
            sub = sub.saturating_add(HEAP_MAX);
        }
    }

    let mut every: Vec<HeapAllocation> = Vec::new();
    for (arena, start, end) in &regions {
        let (chunks, ok) = walk_chunks(core, *start, *end);
        if arena == "main" && !ok && chunks.is_empty() {
            if !has_writable {
                report.issues.push(
                    "main heap headers unavailable or not recognized as glibc; raw scan only"
                        .to_string(),
                );
            } else {
                report.main_allocator = "unused_or_non_glibc".to_string();
            }
            continue;
        }
        if !ok {
            report
                .issues
                .push(format!("{arena}: chunk walk stopped early at {start:#x}+"));
        }
        if arena == "main" && !chunks.is_empty() {
            let top = if ok { chunks.last().map(|c| c.0) } else { None };
            let walked_end = chunks.last().map(|c| c.0 + c.1);
            report.arenas.insert(
                0,
                ArenaInfo {
                    arena: "main".to_string(),
                    heap: *start,
                    size: end.saturating_sub(*start),
                    first_chunk: *start,
                    top,
                    walked_end,
                    malloc_state: None,
                },
            );
        }
        every.extend(classify_chunks(&chunks, arena, *end, ok));
    }

    let chunk_set: HashSet<u64> = every.iter().map(|a| a.chunk).collect();
    let mut free_state: BTreeMap<u64, &str> = BTreeMap::new();
    for a in &every {
        if a.state == "live" && a.size + 8 == TCACHE_CHUNK {
            if let Some(tcache) = tcache_frees(core, a.chunk, &chunk_set) {
                for c in tcache {
                    free_state.insert(c, "free_tcache");
                }
            }
        }
    }

    let main_top = report
        .arenas
        .iter()
        .find(|x| x.arena == "main")
        .and_then(|x| x.top);
    let mut arena_bases: Vec<u64> = report
        .arenas
        .iter()
        .filter(|x| x.arena != "main")
        .filter_map(|x| x.malloc_state)
        .collect();
    if let Some(top) = main_top {
        let rw_images: Vec<&MappingInfo> = core
            .mappings
            .iter()
            .filter(|m| m.is_writable() && !m.path.is_empty() && !m.path.starts_with('['))
            .collect();
        if let Some(base) = find_main_arena(core, top, &rw_images) {
            arena_bases.push(base);
            if let Some(first_arena) = report.arenas.first_mut() {
                first_arena.malloc_state = Some(base);
            }
        } else {
            report
                .issues
                .push("main arena not located; fastbin frees may be counted live".to_string());
        }
    }
    let unique_bases: HashSet<u64> = arena_bases.into_iter().collect();
    for base in unique_bases {
        for c in fastbin_frees(core, base, &chunk_set) {
            free_state.entry(c).or_insert("free_fastbin");
        }
    }

    for mut a in every {
        if let Some(&fst) = free_state.get(&a.chunk) {
            a.state = fst.to_string();
        }
        match a.state.as_str() {
            "live" => report.allocations.push(a),
            "unknown" => report.unknown.push(a),
            _ => report.free.push(a),
        }
    }

    // Also include standalone IS_MMAPPED anonymous chunks.
    for m in &rw_anon {
        let (Some(prev), Some(size)) = (core.read_u64(m.start), core.read_u64(m.start + 8)) else {
            continue;
        };
        let csize = size & !7;
        if (size & IS_MMAPPED) != 0
            && prev == 0
            && csize > 16
            && csize <= (m.end - m.start)
            && csize % 4096 == 0
        {
            report.allocations.push(HeapAllocation {
                address: m.start + 16,
                size: (csize - 16) as usize,
                chunk: m.start,
                arena: "mmap".to_string(),
                state: "live".to_string(),
            });
        }
    }

    report.allocations.sort_by_key(|a| a.address);
    report.status = if report.foreign_heap && report.allocations.is_empty() {
        "unsupported".to_string()
    } else if report.issues.is_empty() {
        "complete".to_string()
    } else {
        "partial".to_string()
    };
    report
}

#[cfg(test)]
mod tests {
    use super::extract_printable_runs;
    use std::time::{Duration, Instant};

    #[test]
    fn extract_printable_runs_is_linear_on_large_zeroed_buffers() {
        const BUF_LEN: usize = 8 * 1024 * 1024;
        let url = b"https://example.invalid/test";
        let offset = BUF_LEN - 64;
        let mut buf = vec![0u8; BUF_LEN];
        buf[offset..offset + url.len()].copy_from_slice(url);
        buf[0x1200] = 0xff; // non-UTF8 byte before valid UTF-8 run
        let started = Instant::now();
        let runs = extract_printable_runs(&buf, 8, 16);
        let elapsed = started.elapsed();
        assert_eq!(runs.len(), 1);
        assert_eq!(runs[0].offset, offset);
        assert_eq!(runs[0].text, "https://example.invalid/test");
        assert!(
            elapsed < Duration::from_millis(500),
            "expected linear O(N) scan < 500ms, took {elapsed:?}"
        );
    }
}
