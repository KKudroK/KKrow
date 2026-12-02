//! Known Native (glibc/SQLite/libcurl/libpq) and Rust (`std::process`/`h2`) library
//! structure extractors using exact runtime headers, magic invariants, and pointer graphs.

use crate::heap_glibc::HeapReport;
use rrudrok_core::elf_core::ElfCore;
use rrudrok_core::elf_image::ElfAnalysisContext;
use serde_json::{json, Value};
use std::collections::HashSet;

#[derive(Debug, Clone)]
pub struct ExtractedLibItem {
    pub kind: String,
    pub address: u64,
    pub category: &'static str,
    pub type_name: String,
    pub payload: Value,
}

pub fn extract_native_and_rust_libraries(
    core: &ElfCore,
    ctx: &ElfAnalysisContext,
    heap: &HeapReport,
    is_rust: bool,
) -> Vec<ExtractedLibItem> {
    let mut out = Vec::new();
    let mut seen: HashSet<(String, u64)> = HashSet::new();
    let mut push = |item: ExtractedLibItem| {
        if seen.insert((item.kind.clone(), item.address)) {
            out.push(item);
        }
    };

    recover_glibc_stdio(core, ctx, heap, &mut push);
    recover_sqlite3(core, heap, &mut push);
    recover_libcurl(core, heap, &mut push);
    recover_libpq(core, ctx, heap, &mut push);
    if is_rust {
        recover_rust_libs(core, ctx, heap, &mut push);
    }

    out
}

fn read_c_string_limited(core: &ElfCore, va: u64, limit: usize) -> Option<String> {
    if va < 0x1_0000 || !core.find_mapping(va).is_some_and(|m| m.is_readable()) {
        return None;
    }
    let bytes = core.read_virt(va, limit.min(1024))?;
    let nul = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    if nul == 0 {
        return None;
    }
    let s = std::str::from_utf8(&bytes[..nul]).ok()?;
    if s.chars()
        .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
    {
        return None;
    }
    Some(s.to_string())
}

fn preview_range(
    core: &ElfCore,
    start: u64,
    end: u64,
    max_len: usize,
) -> Option<(usize, Option<String>, String)> {
    if end <= start || end - start > (16 << 20) {
        return None;
    }
    let total = (end - start) as usize;
    let take = total.min(max_len);
    let bytes = core.read_virt(start, take)?;
    let utf8 = std::str::from_utf8(&bytes)
        .ok()
        .filter(|s| {
            !s.is_empty()
                && s.chars()
                    .all(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'))
        })
        .map(str::to_string);
    Some((total, utf8, hex::encode(&bytes[..bytes.len().min(128)])))
}

fn parse_io_file_at(core: &ElfCore, va: u64) -> Option<(ExtractedLibItem, u64)> {
    if va == 0 || va % 8 != 0 {
        return None;
    }
    let bytes = core.read_virt(va, 0x88)?;
    let flags = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
    if (flags & 0xffff_0000) != 0xfbad_0000 {
        return None;
    }
    let u64_at =
        |off: usize| -> u64 { u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap()) };
    let read_ptr = u64_at(0x08);
    let read_end = u64_at(0x10);
    let read_base = u64_at(0x18);
    let write_base = u64_at(0x20);
    let write_ptr = u64_at(0x28);
    let write_end = u64_at(0x30);
    let buf_base = u64_at(0x38);
    let buf_end = u64_at(0x40);
    let chain = u64_at(0x68);
    let fileno = i32::from_le_bytes(bytes[0x70..0x74].try_into().unwrap());

    if !(0..65_536).contains(&fileno) {
        return None;
    }
    if read_base != 0
        && !(read_base <= read_ptr && read_ptr <= read_end && read_end - read_base <= (16 << 20))
    {
        return None;
    }
    if write_base != 0
        && !(write_base <= write_ptr
            && write_ptr <= write_end
            && write_end - write_base <= (16 << 20))
    {
        return None;
    }
    if buf_base != 0 && !(buf_base < buf_end && buf_end - buf_base <= (16 << 20)) {
        return None;
    }

    let unflushed = (write_base != 0 && write_ptr > write_base)
        .then(|| preview_range(core, write_base, write_ptr, 2048))
        .flatten();
    let unread = (read_ptr != 0 && read_end > read_ptr)
        .then(|| preview_range(core, read_ptr, read_end, 2048))
        .flatten();
    let consumed = (read_base != 0 && read_ptr > read_base)
        .then(|| preview_range(core, read_base, read_ptr, 2048))
        .flatten();

    if unflushed.is_none() && unread.is_none() && consumed.is_none() && buf_base == 0 {
        return None;
    }

    let item = ExtractedLibItem {
        kind: "glibc_stdio_stream".to_string(),
        address: va,
        category: "io",
        type_name: "glibc::_IO_FILE".to_string(),
        payload: json!({
            "address": format!("{va:#x}"),
            "category": "io",
            "flags": format!("{flags:#x}"),
            "fd": fileno,
            "buf_base": (buf_base != 0).then(|| format!("{buf_base:#x}")),
            "buf_len": buf_end.saturating_sub(buf_base),
            "active": unflushed.is_some() || unread.is_some(),
            "unflushed_write_bytes": unflushed.as_ref().map(|x| x.0),
            "unflushed_write_text": unflushed.as_ref().and_then(|x| x.1.clone()),
            "unflushed_write_hex": unflushed.as_ref().map(|x| x.2.clone()),
            "unread_bytes": unread.as_ref().map(|x| x.0),
            "unread_text": unread.as_ref().and_then(|x| x.1.clone()),
            "unread_hex": unread.as_ref().map(|x| x.2.clone()),
            "consumed_residual_bytes": consumed.as_ref().map(|x| x.0),
            "consumed_residual_text": consumed.as_ref().and_then(|x| x.1.clone()),
            "consumed_residual_hex": consumed.as_ref().map(|x| x.2.clone()),
            "residual_kind": consumed.is_some().then_some("consumed_buffer_residual"),
            "basis": "glibc_IO_FILE_pointers",
        }),
    };
    Some((item, chain))
}

fn recover_glibc_stdio<F>(core: &ElfCore, ctx: &ElfAnalysisContext, heap: &HeapReport, push: &mut F)
where
    F: FnMut(ExtractedLibItem),
{
    // 1. Walk `_IO_list_all` chain when exported in ELF symbols
    for sym in &ctx.object_symbols {
        if sym.name == "_IO_list_all" {
            if let Some(mut cur) = core.read_u64(sym.addr) {
                let mut visited = HashSet::new();
                for _ in 0..256 {
                    if cur == 0 || !visited.insert(cur) {
                        break;
                    }
                    if let Some((item, next)) = parse_io_file_at(core, cur) {
                        push(item);
                        cur = next;
                    } else {
                        break;
                    }
                }
            }
        }
    }

    // 2. Fallback heap scan for dynamically fopen()/fdopen() FILE* objects
    for alloc in heap.allocations.iter().take(4000) {
        if alloc.size < 0xd8 {
            continue;
        }
        if let Some((item, _)) = parse_io_file_at(core, alloc.address) {
            push(item);
        }
    }
}

fn recover_sqlite3<F>(core: &ElfCore, heap: &HeapReport, push: &mut F)
where
    F: FnMut(ExtractedLibItem),
{
    const SQLITE_MAGIC_OPEN: u32 = 0xa029_a697;
    const SQLITE_MAGIC_BUSY: u32 = 0xa029_a696;
    const SQL_PREFIXES: &[&str] = &[
        "SELECT ", "INSERT ", "UPDATE ", "DELETE ", "PRAGMA ", "CREATE ", "WITH ", "BEGIN",
        "REPLACE ",
    ];

    for alloc in heap.allocations.iter().take(4000) {
        if alloc.size < 256 {
            continue;
        }
        let Some(bytes) = core.read_virt(alloc.address, 256) else {
            continue;
        };
        let has_magic = (0..=bytes.len().saturating_sub(4)).step_by(4).any(|off| {
            let m = u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap());
            m == SQLITE_MAGIC_OPEN || m == SQLITE_MAGIC_BUSY
        });
        if !has_magic {
            continue;
        }
        let p_vfs = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
        let p_vdbe = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
        let a_db = u64::from_le_bytes(bytes[16..24].try_into().unwrap());
        let n_db = i32::from_le_bytes(bytes[24..28].try_into().unwrap());
        if p_vfs < 0x1_0000 || a_db < 0x1_0000 || !(1..=16).contains(&n_db) {
            continue;
        }
        let Some(z_db0) = core.read_u64(a_db) else {
            continue;
        };
        if read_c_string_limited(core, z_db0, 32).as_deref() != Some("main") {
            continue;
        }
        let mut schemas = Vec::new();
        for idx in 0..(n_db as u64).min(8) {
            // sizeof(struct Db) == 32 on x86-64 (`zDbSName` at +0)
            if let Some(zp) = core.read_u64(a_db + idx * 32) {
                if let Some(sn) = read_c_string_limited(core, zp, 64) {
                    schemas.push(sn);
                }
            }
        }
        let mut statements = Vec::new();
        let mut cur_vdbe = p_vdbe;
        let mut visited_v = HashSet::new();
        for _ in 0..32 {
            if cur_vdbe == 0 || !visited_v.insert(cur_vdbe) {
                break;
            }
            if core.read_u64(cur_vdbe) != Some(alloc.address) {
                break;
            }
            let Some(vbytes) = core.read_virt(cur_vdbe, 256) else {
                break;
            };
            let mut next_vdbe = 0u64;
            for off in (8..vbytes.len().saturating_sub(8)).step_by(8) {
                let w = u64::from_le_bytes(vbytes[off..off + 8].try_into().unwrap());
                if w < 0x1_0000 || w % 8 != 0 {
                    continue;
                }
                if next_vdbe == 0 && core.read_u64(w) == Some(alloc.address) && w != cur_vdbe {
                    next_vdbe = w;
                    continue;
                }
                if let Some(sql) = read_c_string_limited(core, w, 512) {
                    let up = sql.to_ascii_uppercase();
                    if SQL_PREFIXES.iter().any(|p| up.starts_with(p)) && !statements.contains(&sql)
                    {
                        statements.push(sql);
                    }
                }
            }
            cur_vdbe = next_vdbe;
        }

        push(ExtractedLibItem {
            kind: "native_sqlite_db".to_string(),
            address: alloc.address,
            category: "db",
            type_name: "sqlite3".to_string(),
            payload: json!({
                "address": format!("{:#x}", alloc.address),
                "category": "db",
                "driver": "sqlite3",
                "schemas": schemas,
                "active_sql": statements,
                "basis": "sqlite3_magic_aDb_main_Vdbe",
            }),
        });
    }
}

fn recover_libcurl<F>(core: &ElfCore, heap: &HeapReport, push: &mut F)
where
    F: FnMut(ExtractedLibItem),
{
    const CURLEASY_MAGIC: u32 = 0xc0de_dbad;
    for alloc in heap.allocations.iter().take(4000) {
        if alloc.size < 256 {
            continue;
        }
        let Some(bytes) = core.read_virt(alloc.address, alloc.size.min(1024)) else {
            continue;
        };
        let has_magic = (0..=bytes.len().min(64).saturating_sub(4))
            .step_by(4)
            .any(|off| {
                u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap()) == CURLEASY_MAGIC
            });
        if !has_magic {
            continue;
        }
        let mut urls = Vec::new();
        for off in (8..bytes.len().saturating_sub(8)).step_by(8) {
            let w = u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap());
            if let Some(s) = read_c_string_limited(core, w, 512) {
                if (s.starts_with("http://")
                    || s.starts_with("https://")
                    || s.starts_with("ws://")
                    || s.starts_with("wss://"))
                    && !urls.contains(&s)
                {
                    urls.push(s);
                }
            }
        }
        if !urls.is_empty() {
            push(ExtractedLibItem {
                kind: "native_curl_easy".to_string(),
                address: alloc.address,
                category: "net",
                type_name: "Curl_easy".to_string(),
                payload: json!({
                    "address": format!("{:#x}", alloc.address),
                    "category": "net",
                    "urls": urls,
                    "basis": "Curl_easy_CURLEASY_MAGIC",
                }),
            });
        }
    }
}

fn recover_libpq<F>(core: &ElfCore, ctx: &ElfAnalysisContext, heap: &HeapReport, push: &mut F)
where
    F: FnMut(ExtractedLibItem),
{
    let has_libpq = ctx.images.iter().any(|im| im.path.contains("libpq"))
        || ctx
            .symbols_by_addr
            .values()
            .any(|s| s.raw_name.starts_with("PQconnect"));
    if !has_libpq {
        return;
    }
    for alloc in heap.allocations.iter().take(4000) {
        if alloc.size < 256 {
            continue;
        }
        let Some(bytes) = core.read_virt(alloc.address, 256) else {
            continue;
        };
        let mut strs = Vec::new();
        let mut sock_fd = None;
        for off in (0..bytes.len().saturating_sub(8)).step_by(8) {
            let w = u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap());
            if let Some(s) = read_c_string_limited(core, w, 128) {
                if s.starts_with("host=")
                    || s.starts_with("dbname=")
                    || s.starts_with("user=")
                    || s.starts_with("port=")
                    || s.starts_with("sslmode=")
                    || s.starts_with("postgres://")
                    || s.starts_with("postgresql://")
                {
                    strs.push(s);
                }
            } else if sock_fd.is_none() && (3..1024).contains(&w) {
                sock_fd = Some(w);
            }
        }
        if !strs.is_empty() && sock_fd.is_some() {
            push(ExtractedLibItem {
                kind: "native_pg_conn".to_string(),
                address: alloc.address,
                category: "db",
                type_name: "PGconn".to_string(),
                payload: json!({
                    "address": format!("{:#x}", alloc.address),
                    "category": "db",
                    "driver": "libpq",
                    "fd": sock_fd,
                    "params": strs,
                    "basis": "libpq_PGconn_params",
                }),
            });
        }
    }
}

fn recover_rust_libs<F>(core: &ElfCore, ctx: &ElfAnalysisContext, heap: &HeapReport, push: &mut F)
where
    F: FnMut(ExtractedLibItem),
{
    let has_std_process = ctx
        .symbols_by_addr
        .values()
        .any(|s| s.name.contains("std::process::Command"));
    let has_h2 = ctx
        .symbols_by_addr
        .values()
        .any(|s| s.name.contains("h2::") || s.name.contains("hpack::Decoder"));

    if has_std_process {
        for alloc in heap.allocations.iter().take(2000) {
            if !(16..=64).contains(&alloc.size) {
                continue;
            }
            let Some(bytes) = core.read_virt(alloc.address, alloc.size.min(64)) else {
                continue;
            };
            if bytes.len() >= 20 {
                let is_valid_opt_fd = |v: i32| v == -1 || (0..=1024).contains(&v);
                let pid = i32::from_le_bytes(bytes[0..4].try_into().unwrap());
                let w1 = i32::from_le_bytes(bytes[4..8].try_into().unwrap());
                let fd1 = i32::from_le_bytes(bytes[8..12].try_into().unwrap());
                let fd2 = i32::from_le_bytes(bytes[12..16].try_into().unwrap());
                let fd3 = i32::from_le_bytes(bytes[16..20].try_into().unwrap());
                let pipe_fds = [fd1, fd2, fd3];
                let ascii_cnt = bytes[0..16]
                    .iter()
                    .filter(|&&b| (0x20..=0x7e).contains(&b))
                    .count();
                if (100..4_194_304).contains(&pid)
                    && ascii_cnt < 12
                    && (w1 == 0 || w1 == -1 || (0..=255).contains(&w1))
                    && pipe_fds.iter().all(|&f| is_valid_opt_fd(f))
                    && pipe_fds.iter().any(|&f| (3..1024).contains(&f))
                {
                    let first_pipe = pipe_fds
                        .iter()
                        .copied()
                        .find(|&f| (3..1024).contains(&f))
                        .unwrap_or(fd1);
                    push(ExtractedLibItem {
                        kind: "rust_process_child".to_string(),
                        address: alloc.address,
                        category: "exec",
                        type_name: "std::process::Child".to_string(),
                        payload: json!({
                            "address": format!("{:#x}", alloc.address),
                            "category": "exec",
                            "child_pid": pid,
                            "fd": first_pipe,
                            "pipe_fds": pipe_fds,
                            "basis": "rust_std_process_Child_candidate",
                        }),
                    });
                }
            }
        }
    }

    if has_h2 {
        for alloc in heap.allocations.iter().take(3000) {
            if alloc.size < 64 {
                continue;
            }
            let Some(bytes) = core.read_virt(alloc.address, alloc.size.min(1024)) else {
                continue;
            };
            if let Ok(text) = std::str::from_utf8(&bytes) {
                if text.contains(":method") && text.contains(":path") {
                    push(ExtractedLibItem {
                        kind: "rust_h2_stream".to_string(),
                        address: alloc.address,
                        category: "net",
                        type_name: "h2::proto::streams".to_string(),
                        payload: json!({
                            "address": format!("{:#x}", alloc.address),
                            "category": "net",
                            "protocol": "http2",
                            "active": true,
                            "request_state": "active_stream",
                            "header_preview": text.trim_matches('\0').chars().take(256).collect::<String>(),
                            "basis": "rust_h2_header_buffer",
                        }),
                    });
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::heap_glibc::HeapAllocation;

    #[test]
    fn extracts_glibc_stdio_buffers_and_sqlite3_vdbe() {
        let mut mem = vec![0u8; 0x10000];
        let write_word = |buf: &mut [u8], va: u64, val: u64| {
            let off = (va - 0x20000) as usize;
            buf[off..off + 8].copy_from_slice(&val.to_le_bytes());
        };
        let write_u32 = |buf: &mut [u8], va: u64, val: u32| {
            let off = (va - 0x20000) as usize;
            buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
        };

        // 1. glibc _IO_FILE at 0x21000
        let fp = 0x21000u64;
        let rbuf = 0x24000u64;
        let wbuf = 0x24200u64;
        mem[(rbuf - 0x20000) as usize..(rbuf - 0x20000) as usize + 16]
            .copy_from_slice(b"READDONE_UNREAD!");
        mem[(wbuf - 0x20000) as usize..(wbuf - 0x20000) as usize + 13]
            .copy_from_slice(b"PENDING_FLUSH");
        write_u32(&mut mem, fp, 0xfbad_2488);
        write_word(&mut mem, fp + 0x08, rbuf + 8); // _IO_read_ptr
        write_word(&mut mem, fp + 0x10, rbuf + 16); // _IO_read_end
        write_word(&mut mem, fp + 0x18, rbuf); // _IO_read_base
        write_word(&mut mem, fp + 0x20, wbuf); // _IO_write_base
        write_word(&mut mem, fp + 0x28, wbuf + 13); // _IO_write_ptr
        write_word(&mut mem, fp + 0x30, wbuf + 64); // _IO_write_end
        write_word(&mut mem, fp + 0x38, rbuf);
        write_word(&mut mem, fp + 0x40, rbuf + 64);
        write_u32(&mut mem, fp + 0x70, 5); // _fileno = 5

        // 2. sqlite3 struct at 0x22000 + aDb at 0x22400 + Vdbe at 0x22800
        let db = 0x22000u64;
        let adb = 0x22400u64;
        let vdbe = 0x22800u64;
        write_word(&mut mem, db, 0x23000); // pVfs
        write_word(&mut mem, db + 8, vdbe); // pVdbe
        write_word(&mut mem, db + 16, adb); // aDb
        write_u32(&mut mem, db + 24, 1); // nDb
        write_u32(&mut mem, db + 0x60, 0xa029_a697); // SQLITE_MAGIC_OPEN
        mem[(0x25000 - 0x20000) as usize..(0x25000 - 0x20000) as usize + 5]
            .copy_from_slice(b"main\0");
        write_word(&mut mem, adb, 0x25000);
        write_word(&mut mem, vdbe, db); // Vdbe.db == db
        mem[(0x25100 - 0x20000) as usize..(0x25100 - 0x20000) as usize + 27]
            .copy_from_slice(b"SELECT key FROM secrets;\0\0\0");
        write_word(&mut mem, vdbe + 0x20, 0x25100);

        // 3. Curl_easy at 0x22c00
        let curl = 0x22c00u64;
        write_u32(&mut mem, curl, 0xc0de_dbad);
        mem[(0x25200 - 0x20000) as usize..(0x25200 - 0x20000) as usize + 23]
            .copy_from_slice(b"https://api.v7/upload\0\0");
        write_word(&mut mem, curl + 0x40, 0x25200);

        let mut elf = vec![0u8; 0x1000];
        elf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        elf[16..18].copy_from_slice(&4u16.to_le_bytes());
        elf[18..20].copy_from_slice(&62u16.to_le_bytes());
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[32..40].copy_from_slice(&64u64.to_le_bytes());
        elf[52..54].copy_from_slice(&64u16.to_le_bytes());
        elf[54..56].copy_from_slice(&56u16.to_le_bytes());
        elf[56..58].copy_from_slice(&1u16.to_le_bytes());
        elf[64..68].copy_from_slice(&1u32.to_le_bytes());
        elf[68..72].copy_from_slice(&6u32.to_le_bytes());
        for (off, val) in [
            (72, 0x1000u64),
            (80, 0x20000),
            (96, mem.len() as u64),
            (104, mem.len() as u64),
            (112, 0x1000),
        ] {
            elf[off..off + 8].copy_from_slice(&val.to_le_bytes());
        }
        elf.extend(mem);
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), &elf).unwrap();
        let core = ElfCore::open(file.path()).unwrap();
        let ctx = ElfAnalysisContext::build(&core);
        let heap = HeapReport {
            allocations: vec![
                HeapAllocation {
                    address: fp,
                    size: 0x100,
                    chunk: fp - 16,
                    arena: "main".into(),
                    state: "live".into(),
                },
                HeapAllocation {
                    address: db,
                    size: 0x200,
                    chunk: db - 16,
                    arena: "main".into(),
                    state: "live".into(),
                },
                HeapAllocation {
                    address: curl,
                    size: 0x200,
                    chunk: curl - 16,
                    arena: "main".into(),
                    state: "live".into(),
                },
            ],
            free: Vec::new(),
            unknown: Vec::new(),
            arenas: Vec::new(),
            issues: Vec::new(),
            status: "complete".into(),
            foreign_heap: false,
            main_allocator: "glibc".into(),
        };
        let items = extract_native_and_rust_libraries(&core, &ctx, &heap, false);
        let stdio = items
            .iter()
            .find(|i| i.kind == "glibc_stdio_stream")
            .expect("missing FILE*");
        assert_eq!(stdio.payload["fd"], json!(5));
        assert_eq!(
            stdio.payload["unflushed_write_text"],
            json!("PENDING_FLUSH")
        );
        assert_eq!(stdio.payload["unread_text"], json!("_UNREAD!"));
        assert_eq!(stdio.payload["consumed_residual_text"], json!("READDONE"));

        let sqlite = items
            .iter()
            .find(|i| i.kind == "native_sqlite_db")
            .expect("missing sqlite3");
        assert_eq!(sqlite.payload["schemas"], json!(["main"]));
        assert_eq!(
            sqlite.payload["active_sql"],
            json!(["SELECT key FROM secrets;"])
        );

        let curl_item = items
            .iter()
            .find(|i| i.kind == "native_curl_easy")
            .expect("missing Curl_easy");
        assert_eq!(curl_item.payload["urls"], json!(["https://api.v7/upload"]));
    }
}
