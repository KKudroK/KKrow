//! Minimal, bounds-checked DWARF v2–v5 reader for ELF64 images resident in dumps.
//! Extracts `.debug_line` source locations (`file:line`) and `.debug_info` / `.debug_abbrev`
//! global variables, subprograms, parameters, and stack locals without panicking on truncated data.

use crate::elf_core::ElfCore;
use std::collections::HashMap;

const MAX_CUS: usize = 2_048;
const MAX_DIES: usize = 400_000;
const MAX_LINE_ROWS: usize = 400_000;
const MAX_SKIP_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceLoc {
    pub file: String,
    pub line: u32,
    pub column: u32,
}

#[derive(Debug, Clone)]
pub struct DwarfGlobalVar {
    pub name: String,
    pub linkage_name: Option<String>,
    pub type_name: String,
    pub byte_size: Option<u64>,
    pub addr: u64,
    pub decl_file: Option<String>,
    pub decl_line: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct DwarfVarInfo {
    pub name: String,
    pub type_name: String,
    pub byte_size: Option<u64>,
    pub fbreg_offset: Option<i64>,
    pub reg: Option<u16>,
    pub is_param: bool,
}

#[derive(Debug, Clone)]
pub struct DwarfSubprogram {
    pub name: String,
    pub linkage_name: Option<String>,
    pub low_pc: u64,
    pub high_pc: u64,
    pub decl_file: Option<String>,
    pub decl_line: Option<u32>,
    pub ret_type: Option<String>,
    pub vars: Vec<DwarfVarInfo>,
}

#[derive(Debug, Clone, Default)]
pub struct DwarfIndex {
    pub line_rows: Vec<(u64, SourceLoc)>,
    pub globals: Vec<DwarfGlobalVar>,
    pub subprograms: Vec<DwarfSubprogram>,
}

impl DwarfIndex {
    pub fn lookup_source_loc(&self, va: u64) -> Option<&SourceLoc> {
        if self.line_rows.is_empty() {
            return None;
        }
        let idx = self.line_rows.partition_point(|(addr, _)| *addr <= va);
        if idx == 0 {
            return None;
        }
        let (addr, loc) = &self.line_rows[idx - 1];
        // Avoid attributing unrelated far-away code across gaps > 64 KiB
        if va.saturating_sub(*addr) <= 0x10000 {
            Some(loc)
        } else {
            None
        }
    }

    pub fn lookup_global(&self, va: u64) -> Option<&DwarfGlobalVar> {
        self.globals.iter().find(|g| {
            g.addr == va
                || g.byte_size
                    .is_some_and(|sz| sz > 0 && va >= g.addr && va < g.addr.saturating_add(sz))
        })
    }

    pub fn lookup_subprogram(&self, entry_va: u64) -> Option<&DwarfSubprogram> {
        let idx = self.subprograms.partition_point(|s| s.low_pc <= entry_va);
        if idx > 0 {
            let sp = &self.subprograms[idx - 1];
            if entry_va >= sp.low_pc && (sp.high_pc <= sp.low_pc || entry_va < sp.high_pc) {
                return Some(sp);
            }
        }
        None
    }
}

#[derive(Debug, Clone, Copy)]
struct SectionSlice {
    offset: usize,
    size: usize,
}

pub fn parse_elf_dwarf_from_core_map(core: &ElfCore, load_bias: i64) -> Option<DwarfIndex> {
    let data = &core.map[..];
    if data.len() < 64 || !core.is_file_range_covered(0, 64) || &data[0..4] != b"\x7fELF" {
        return None;
    }
    if data[4] != 2 || data[5] != 1 {
        return None;
    }
    let e_type = u16::from_le_bytes(data[16..18].try_into().ok()?);
    if e_type == 4 {
        // ET_CORE does not carry ELF section debug info directly
        return None;
    }
    let e_shoff = u64::from_le_bytes(data[40..48].try_into().ok()?) as usize;
    let e_shentsize = u16::from_le_bytes(data[58..60].try_into().ok()?) as usize;
    let mut e_shnum = u16::from_le_bytes(data[60..62].try_into().ok()?) as usize;
    let mut e_shstrndx = u16::from_le_bytes(data[62..64].try_into().ok()?) as usize;
    if e_shoff == 0 || e_shentsize < 64 || e_shoff.saturating_add(e_shentsize) > data.len() {
        return None;
    }
    if e_shnum == 0 && e_shoff + 64 <= data.len() && core.is_file_range_covered(e_shoff as u64, 64)
    {
        e_shnum = u64::from_le_bytes(data[e_shoff + 40..e_shoff + 48].try_into().ok()?) as usize;
    }
    if e_shstrndx == 0xffff
        && e_shoff + 64 <= data.len()
        && core.is_file_range_covered(e_shoff as u64, 64)
    {
        e_shstrndx = u32::from_le_bytes(data[e_shoff + 44..e_shoff + 48].try_into().ok()?) as usize;
    }
    if e_shnum == 0 || e_shnum > 4_096 {
        return None;
    }
    let sh_end = e_shoff.checked_add(e_shnum.saturating_mul(e_shentsize))?;
    if sh_end > data.len() || !core.is_file_range_covered(e_shoff as u64, (sh_end - e_shoff) as u64)
    {
        return None;
    }
    if e_shstrndx >= e_shnum {
        return None;
    }
    let shstr_hdr = e_shoff + e_shstrndx * e_shentsize;
    let shstr_off =
        u64::from_le_bytes(data[shstr_hdr + 24..shstr_hdr + 32].try_into().ok()?) as usize;
    let shstr_sz =
        u64::from_le_bytes(data[shstr_hdr + 32..shstr_hdr + 40].try_into().ok()?) as usize;
    if shstr_off.saturating_add(shstr_sz) > data.len()
        || !core.is_file_range_covered(shstr_off as u64, shstr_sz as u64)
    {
        return None;
    }
    let shstr = &data[shstr_off..shstr_off + shstr_sz];

    let mut sections: HashMap<&str, SectionSlice> = HashMap::new();
    for i in 0..e_shnum {
        let off = e_shoff + i * e_shentsize;
        let sh_name = u32::from_le_bytes(data[off..off + 4].try_into().ok()?) as usize;
        let sh_type = u32::from_le_bytes(data[off + 4..off + 8].try_into().ok()?);
        if sh_type == 8 || sh_name >= shstr.len() {
            continue;
        }
        let nul = shstr[sh_name..]
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(shstr.len() - sh_name);
        let name = std::str::from_utf8(&shstr[sh_name..sh_name + nul]).unwrap_or("");
        let s_off = u64::from_le_bytes(data[off + 24..off + 32].try_into().ok()?) as usize;
        let s_sz = u64::from_le_bytes(data[off + 32..off + 40].try_into().ok()?) as usize;
        if s_sz > 0
            && s_sz <= MAX_SKIP_BYTES
            && s_off.saturating_add(s_sz) <= data.len()
            && core.is_file_range_covered(s_off as u64, s_sz as u64)
        {
            match name {
                ".debug_line" | ".debug_info" | ".debug_abbrev" | ".debug_str"
                | ".debug_line_str" => {
                    sections.insert(
                        match name {
                            ".debug_line" => ".debug_line",
                            ".debug_info" => ".debug_info",
                            ".debug_abbrev" => ".debug_abbrev",
                            ".debug_str" => ".debug_str",
                            _ => ".debug_line_str",
                        },
                        SectionSlice {
                            offset: s_off,
                            size: s_sz,
                        },
                    );
                }
                _ => {}
            }
        }
    }

    let get_sec = |name: &str| -> Option<&[u8]> {
        let s = sections.get(name)?;
        data.get(s.offset..s.offset + s.size)
    };

    let debug_line = get_sec(".debug_line");
    let debug_info = get_sec(".debug_info");
    let debug_abbrev = get_sec(".debug_abbrev");
    let debug_str = get_sec(".debug_str").unwrap_or(&[]);
    let debug_line_str = get_sec(".debug_line_str").unwrap_or(&[]);

    if debug_line.is_none() && debug_info.is_none() {
        return None;
    }

    let mut line_rows = Vec::new();
    if let Some(dl) = debug_line {
        parse_debug_line(dl, debug_str, debug_line_str, load_bias, &mut line_rows);
    }
    line_rows.sort_by_key(|(addr, _)| *addr);
    line_rows.dedup_by(|a, b| a.0 == b.0 && a.1 == b.1);

    let mut globals = Vec::new();
    let mut subprograms = Vec::new();
    if let (Some(di), Some(da)) = (debug_info, debug_abbrev) {
        parse_debug_info(
            di,
            da,
            debug_str,
            debug_line_str,
            load_bias,
            &mut globals,
            &mut subprograms,
        );
    }
    subprograms.sort_by_key(|s| s.low_pc);

    if line_rows.is_empty() && globals.is_empty() && subprograms.is_empty() {
        return None;
    }

    Some(DwarfIndex {
        line_rows,
        globals,
        subprograms,
    })
}

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn is_empty(&self) -> bool {
        self.pos >= self.buf.len()
    }

    fn u8(&mut self) -> Option<u8> {
        let b = *self.buf.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }

    fn i8(&mut self) -> Option<i8> {
        self.u8().map(|b| b as i8)
    }

    fn u16(&mut self) -> Option<u16> {
        let s = self.buf.get(self.pos..self.pos + 2)?;
        self.pos += 2;
        Some(u16::from_le_bytes(s.try_into().ok()?))
    }

    fn u32(&mut self) -> Option<u32> {
        let s = self.buf.get(self.pos..self.pos + 4)?;
        self.pos += 4;
        Some(u32::from_le_bytes(s.try_into().ok()?))
    }

    fn u64(&mut self) -> Option<u64> {
        let s = self.buf.get(self.pos..self.pos + 8)?;
        self.pos += 8;
        Some(u64::from_le_bytes(s.try_into().ok()?))
    }

    fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let s = self.buf.get(self.pos..self.pos.checked_add(n)?)?;
        self.pos += n;
        Some(s)
    }

    fn cstr(&mut self) -> Option<&'a str> {
        let rest = self.buf.get(self.pos..)?;
        let nul = rest.iter().position(|&b| b == 0)?;
        let s = std::str::from_utf8(&rest[..nul]).ok()?;
        self.pos += nul + 1;
        Some(s)
    }

    fn uleb(&mut self) -> Option<u64> {
        let mut res = 0u64;
        let mut shift = 0u32;
        for _ in 0..10 {
            let b = self.u8()?;
            if shift < 64 {
                res |= ((b & 0x7f) as u64) << shift;
            }
            shift += 7;
            if b < 0x80 {
                return Some(res);
            }
        }
        None
    }

    fn sleb(&mut self) -> Option<i64> {
        let mut res = 0i64;
        let mut shift = 0u32;
        for _ in 0..10 {
            let b = self.u8()?;
            if shift < 64 {
                res |= ((b & 0x7f) as i64) << shift;
            }
            shift += 7;
            if b < 0x80 {
                if shift < 64 && (b & 0x40) != 0 {
                    res |= !0i64 << shift;
                }
                return Some(res);
            }
        }
        None
    }

    fn unit_len(&mut self) -> Option<(u64, bool)> {
        let first = self.u32()?;
        if first == 0xffff_ffff {
            Some((self.u64()?, true))
        } else if first >= 0xffff_fff0 {
            None
        } else {
            Some((first as u64, false))
        }
    }

    fn offset(&mut self, is_dwarf64: bool) -> Option<u64> {
        if is_dwarf64 {
            self.u64()
        } else {
            self.u32().map(|v| v as u64)
        }
    }

    fn addr(&mut self, addr_size: u8) -> Option<u64> {
        match addr_size {
            4 => self.u32().map(|v| v as u64),
            8 => self.u64(),
            _ => None,
        }
    }
}

fn read_str_at(buf: &[u8], off: u64) -> Option<String> {
    let off = usize::try_from(off).ok()?;
    let rest = buf.get(off..)?;
    let nul = rest
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(rest.len().min(512));
    Some(String::from_utf8_lossy(&rest[..nul]).into_owned())
}

fn relocate_va(raw: u64, load_bias: i64) -> u64 {
    if raw == 0 {
        0
    } else {
        (raw as i64).wrapping_add(load_bias) as u64
    }
}

// ---- .debug_line parser (DWARF v2-v5) ----

fn parse_debug_line(
    buf: &[u8],
    debug_str: &[u8],
    debug_line_str: &[u8],
    load_bias: i64,
    out: &mut Vec<(u64, SourceLoc)>,
) {
    let mut cur = Cursor::new(buf);
    let mut cu_count = 0usize;
    while !cur.is_empty() && cu_count < MAX_CUS && out.len() < MAX_LINE_ROWS {
        cu_count += 1;
        let Some((unit_len, is_64)) = cur.unit_len() else {
            break;
        };
        let unit_len_usize = match usize::try_from(unit_len) {
            Ok(n) if n > 0 => n,
            _ => break,
        };
        let Some(unit_bytes) = cur.bytes(unit_len_usize) else {
            break;
        };
        parse_line_unit(unit_bytes, is_64, debug_str, debug_line_str, load_bias, out);
    }
}

fn parse_line_unit(
    unit: &[u8],
    is_64: bool,
    debug_str: &[u8],
    debug_line_str: &[u8],
    load_bias: i64,
    out: &mut Vec<(u64, SourceLoc)>,
) {
    let mut c = Cursor::new(unit);
    let Some(version) = c.u16() else {
        return;
    };
    if !(2..=5).contains(&version) {
        return;
    }
    let mut addr_size = 8u8;
    if version >= 5 {
        let Some(asz) = c.u8() else {
            return;
        };
        let _seg_sz = c.u8();
        addr_size = asz;
    }
    let Some(header_len) = c.offset(is_64) else {
        return;
    };
    let prog_start = c.pos.saturating_add(header_len as usize);
    if prog_start > unit.len() {
        return;
    }
    let Some(min_insn_len) = c.u8() else {
        return;
    };
    let max_ops_per_insn = if version >= 4 {
        c.u8().unwrap_or(1).max(1)
    } else {
        1
    };
    let Some(default_is_stmt) = c.u8() else {
        return;
    };
    let Some(line_base) = c.i8() else {
        return;
    };
    let Some(line_range) = c.u8() else {
        return;
    };
    let Some(opcode_base) = c.u8() else {
        return;
    };
    if opcode_base == 0 {
        return;
    }
    let mut std_opcode_lens = Vec::with_capacity((opcode_base - 1) as usize);
    for _ in 1..opcode_base {
        let Some(l) = c.u8() else {
            return;
        };
        std_opcode_lens.push(l);
    }

    let mut dirs: Vec<String> = Vec::new();
    let mut files: Vec<(String, usize)> = Vec::new();

    if version <= 4 {
        dirs.push(String::new());
        while let Some(d) = c.cstr() {
            if d.is_empty() {
                break;
            }
            dirs.push(d.to_string());
        }
        // 1-based indexing in DWARF <= 4
        files.push((String::new(), 0));
        while let Some(fname) = c.cstr() {
            if fname.is_empty() {
                break;
            }
            let dir_idx = c.uleb().unwrap_or(0) as usize;
            let _mtime = c.uleb();
            let _fsize = c.uleb();
            files.push((fname.to_string(), dir_idx));
        }
    } else {
        // DWARF v5 header directory & file tables
        let read_v5_form =
            |cur: &mut Cursor, form: u64| -> Option<(Option<String>, Option<usize>)> {
                match form {
                    0x08 => cur.cstr().map(|s| (Some(s.to_string()), None)), // DW_FORM_string
                    0x0e => {
                        let off = cur.offset(is_64)?;
                        Some((read_str_at(debug_str, off), None))
                    }
                    0x1f => {
                        // DW_FORM_line_strp
                        let off = cur.offset(is_64)?;
                        Some((read_str_at(debug_line_str, off), None))
                    }
                    0x0b => Some((None, cur.u8().map(|v| v as usize))),
                    0x05 => Some((None, cur.u16().map(|v| v as usize))),
                    0x06 => Some((None, cur.u32().map(|v| v as usize))),
                    0x0f => Some((None, cur.uleb().map(|v| v as usize))),
                    0x13 | 0x07 | 0x0c => {
                        let sz = match form {
                            0x07 => 8,
                            0x0c => 1,
                            _ => 4,
                        };
                        let _ = cur.bytes(sz);
                        Some((None, None))
                    }
                    0x1e => {
                        // DW_FORM_data16 (MD5)
                        let _ = cur.bytes(16);
                        Some((None, None))
                    }
                    _ => None,
                }
            };

        let dir_fmt_count = c.u8().unwrap_or(0) as usize;
        let mut dir_fmts = Vec::with_capacity(dir_fmt_count);
        for _ in 0..dir_fmt_count {
            let ct = c.uleb().unwrap_or(0);
            let form = c.uleb().unwrap_or(0);
            dir_fmts.push((ct, form));
        }
        let dir_count = c.uleb().unwrap_or(0).min(8_192) as usize;
        for _ in 0..dir_count {
            let mut dname = String::new();
            for &(ct, form) in &dir_fmts {
                let Some((s_opt, _)) = read_v5_form(&mut c, form) else {
                    return;
                };
                if ct == 1 {
                    if let Some(s) = s_opt {
                        dname = s;
                    }
                }
            }
            dirs.push(dname);
        }

        let file_fmt_count = c.u8().unwrap_or(0) as usize;
        let mut file_fmts = Vec::with_capacity(file_fmt_count);
        for _ in 0..file_fmt_count {
            let ct = c.uleb().unwrap_or(0);
            let form = c.uleb().unwrap_or(0);
            file_fmts.push((ct, form));
        }
        let file_count = c.uleb().unwrap_or(0).min(32_768) as usize;
        for _ in 0..file_count {
            let mut fname = String::new();
            let mut didx = 0usize;
            for &(ct, form) in &file_fmts {
                let Some((s_opt, n_opt)) = read_v5_form(&mut c, form) else {
                    return;
                };
                if ct == 1 {
                    if let Some(s) = s_opt {
                        fname = s;
                    }
                } else if ct == 2 {
                    if let Some(n) = n_opt {
                        didx = n;
                    }
                }
            }
            files.push((fname, didx));
        }
    }

    fn resolve_file(files: &[(String, usize)], dirs: &[String], fidx: usize) -> String {
        let Some((fname, didx)) = files.get(fidx) else {
            return String::new();
        };
        if fname.is_empty() {
            return String::new();
        }
        if fname.starts_with('/') {
            return fname.clone();
        }
        if let Some(dir) = dirs.get(*didx) {
            if !dir.is_empty() {
                return format!("{}/{}", dir.trim_end_matches('/'), fname);
            }
        }
        fname.clone()
    }

    c.pos = prog_start;
    let mut address = 0u64;
    let mut op_index = 0u64;
    let mut file_idx = 1usize;
    let mut line = 1i64;
    let mut column = 0u32;
    let mut is_stmt = default_is_stmt != 0;
    let mut steps = 0usize;

    while !c.is_empty() && out.len() < MAX_LINE_ROWS && steps < 1_000_000 {
        steps += 1;
        let Some(op) = c.u8() else {
            break;
        };
        if op == 0 {
            let Some(ext_len) = c.uleb() else {
                break;
            };
            let Ok(ext_usize) = usize::try_from(ext_len) else {
                break;
            };
            let Some(ext_bytes) = c.bytes(ext_usize) else {
                break;
            };
            if ext_bytes.is_empty() {
                continue;
            }
            let mut ec = Cursor::new(ext_bytes);
            let Some(sub_op) = ec.u8() else {
                continue;
            };
            match sub_op {
                1 => {
                    // DW_LNE_end_sequence
                    address = 0;
                    op_index = 0;
                    file_idx = 1;
                    line = 1;
                    column = 0;
                    is_stmt = default_is_stmt != 0;
                }
                2 => {
                    // DW_LNE_set_address
                    if let Some(a) = ec.addr(addr_size) {
                        address = a;
                        op_index = 0;
                    }
                }
                3 => {
                    // DW_LNE_define_file
                    if let Some(fname) = ec.cstr() {
                        let didx = ec.uleb().unwrap_or(0) as usize;
                        files.push((fname.to_string(), didx));
                    }
                }
                _ => {}
            }
        } else if op < opcode_base {
            match op {
                1 => {
                    // DW_LNS_copy
                    let va = relocate_va(address, load_bias);
                    let f = resolve_file(&files, &dirs, file_idx);
                    if va != 0 && !f.is_empty() && line > 0 {
                        out.push((
                            va,
                            SourceLoc {
                                file: f,
                                line: line as u32,
                                column,
                            },
                        ));
                    }
                }
                2 => {
                    // DW_LNS_advance_pc
                    let adv = c.uleb().unwrap_or(0);
                    let new_op = op_index + adv;
                    address = address
                        .saturating_add((new_op / max_ops_per_insn as u64) * min_insn_len as u64);
                    op_index = new_op % max_ops_per_insn as u64;
                }
                3 => {
                    // DW_LNS_advance_line
                    line = line.saturating_add(c.sleb().unwrap_or(0));
                }
                4 => {
                    // DW_LNS_set_file
                    file_idx = c.uleb().unwrap_or(1) as usize;
                }
                5 => {
                    // DW_LNS_set_column
                    column = c.uleb().unwrap_or(0) as u32;
                }
                6 => is_stmt = !is_stmt,
                7 => {}
                8 => {
                    // DW_LNS_const_add_pc
                    let adj = (255u64 - opcode_base as u64) / line_range.max(1) as u64;
                    let new_op = op_index + adj;
                    address = address
                        .saturating_add((new_op / max_ops_per_insn as u64) * min_insn_len as u64);
                    op_index = new_op % max_ops_per_insn as u64;
                }
                9 => {
                    // DW_LNS_fixed_advance_pc
                    address = address.saturating_add(c.u16().unwrap_or(0) as u64);
                    op_index = 0;
                }
                10 | 11 => {}
                12 => {
                    let _ = c.uleb();
                }
                _ => {
                    let nargs = std_opcode_lens.get((op - 1) as usize).copied().unwrap_or(0);
                    for _ in 0..nargs {
                        let _ = c.uleb();
                    }
                }
            }
        } else {
            let adj = op - opcode_base;
            let lr = line_range.max(1);
            let op_adv = (adj / lr) as u64;
            let new_op = op_index + op_adv;
            address =
                address.saturating_add((new_op / max_ops_per_insn as u64) * min_insn_len as u64);
            op_index = new_op % max_ops_per_insn as u64;
            line = line.saturating_add(line_base as i64 + (adj % lr) as i64);
            let va = relocate_va(address, load_bias);
            let f = resolve_file(&files, &dirs, file_idx);
            if va != 0 && !f.is_empty() && line > 0 {
                out.push((
                    va,
                    SourceLoc {
                        file: f,
                        line: line as u32,
                        column,
                    },
                ));
            }
        }
    }
}

// ---- .debug_abbrev + .debug_info parser (globals, types, subprograms, params/locals) ----

#[derive(Debug, Clone)]
struct AbbrevAttr {
    name: u64,
    form: u64,
    implicit_const: Option<i64>,
}

#[derive(Debug, Clone)]
struct AbbrevDecl {
    tag: u64,
    has_children: bool,
    attrs: Vec<AbbrevAttr>,
}

fn parse_abbrev_table(buf: &[u8], offset: usize) -> HashMap<u64, AbbrevDecl> {
    let mut map = HashMap::new();
    let Some(slice) = buf.get(offset..) else {
        return map;
    };
    let mut c = Cursor::new(slice);
    for _ in 0..32_768 {
        let Some(code) = c.uleb() else {
            break;
        };
        if code == 0 {
            break;
        }
        let Some(tag) = c.uleb() else {
            break;
        };
        let Some(children) = c.u8() else {
            break;
        };
        let mut attrs = Vec::new();
        for _ in 0..128 {
            let Some(aname) = c.uleb() else {
                break;
            };
            let Some(aform) = c.uleb() else {
                break;
            };
            if aname == 0 && aform == 0 {
                break;
            }
            let implicit_const = if aform == 0x21 { c.sleb() } else { None };
            attrs.push(AbbrevAttr {
                name: aname,
                form: aform,
                implicit_const,
            });
        }
        map.insert(
            code,
            AbbrevDecl {
                tag,
                has_children: children != 0,
                attrs,
            },
        );
    }
    map
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
enum AttrVal {
    UInt(u64),
    SInt(i64),
    Str(String),
    Ref(usize),
    Block(Vec<u8>),
    Flag(bool),
    Skip,
}

#[allow(clippy::too_many_arguments)]
fn read_attr_value(
    c: &mut Cursor,
    form: u64,
    implicit_const: Option<i64>,
    addr_size: u8,
    is_64: bool,
    cu_abs_base: usize,
    debug_str: &[u8],
    debug_line_str: &[u8],
) -> Option<AttrVal> {
    let mut cur_form = form;
    for _ in 0..4 {
        match cur_form {
            0x01 => {
                // DW_FORM_addr
                return c.addr(addr_size).map(AttrVal::UInt);
            }
            0x03 => {
                // DW_FORM_block2
                let n = c.u16()? as usize;
                return c.bytes(n).map(|b| AttrVal::Block(b.to_vec()));
            }
            0x04 => {
                // DW_FORM_block4
                let n = c.u32()? as usize;
                if n > 1024 * 1024 {
                    return None;
                }
                return c.bytes(n).map(|b| AttrVal::Block(b.to_vec()));
            }
            0x05 => return c.u16().map(|v| AttrVal::UInt(v as u64)),
            0x06 => return c.u32().map(|v| AttrVal::UInt(v as u64)),
            0x07 => return c.u64().map(AttrVal::UInt),
            0x08 => return c.cstr().map(|s| AttrVal::Str(s.to_string())),
            0x09 => {
                // DW_FORM_block
                let n = c.uleb()? as usize;
                if n > 1024 * 1024 {
                    return None;
                }
                return c.bytes(n).map(|b| AttrVal::Block(b.to_vec()));
            }
            0x0a => {
                // DW_FORM_block1
                let n = c.u8()? as usize;
                return c.bytes(n).map(|b| AttrVal::Block(b.to_vec()));
            }
            0x0b => return c.u8().map(|v| AttrVal::UInt(v as u64)),
            0x0c => return c.u8().map(|v| AttrVal::Flag(v != 0)),
            0x0d => return c.sleb().map(AttrVal::SInt),
            0x0e => {
                let off = c.offset(is_64)?;
                return Some(
                    read_str_at(debug_str, off)
                        .map(AttrVal::Str)
                        .unwrap_or(AttrVal::Skip),
                );
            }
            0x0f => return c.uleb().map(AttrVal::UInt),
            0x10 => {
                // DW_FORM_ref_addr
                let off = c.offset(is_64)? as usize;
                return Some(AttrVal::Ref(off));
            }
            0x11 => return c.u8().map(|v| AttrVal::Ref(cu_abs_base + v as usize)),
            0x12 => return c.u16().map(|v| AttrVal::Ref(cu_abs_base + v as usize)),
            0x13 => return c.u32().map(|v| AttrVal::Ref(cu_abs_base + v as usize)),
            0x14 => return c.u64().map(|v| AttrVal::Ref(cu_abs_base + v as usize)),
            0x15 => return c.uleb().map(|v| AttrVal::Ref(cu_abs_base + v as usize)),
            0x16 => {
                // DW_FORM_indirect
                cur_form = c.uleb()?;
                continue;
            }
            0x17 => {
                let _ = c.offset(is_64)?;
                return Some(AttrVal::Skip);
            }
            0x18 => {
                // DW_FORM_exprloc
                let n = c.uleb()? as usize;
                if n > 65536 {
                    return None;
                }
                return c.bytes(n).map(|b| AttrVal::Block(b.to_vec()));
            }
            0x19 => return Some(AttrVal::Flag(true)), // DW_FORM_flag_present
            0x1a | 0x22 | 0x23 | 0x24 | 0x25 | 0x26 => {
                // DWARF v5 indexed/strx/addrx forms
                let _ = c.uleb()?;
                return Some(AttrVal::Skip);
            }
            0x1b..=0x1d => {
                let sz = match cur_form {
                    0x1b => 1,
                    0x1c => 2,
                    _ => 3,
                };
                let _ = c.bytes(sz)?;
                return Some(AttrVal::Skip);
            }
            0x1e => {
                let _ = c.bytes(16)?;
                return Some(AttrVal::Skip);
            }
            0x1f => {
                let off = c.offset(is_64)?;
                return Some(
                    read_str_at(debug_line_str, off)
                        .map(AttrVal::Str)
                        .unwrap_or(AttrVal::Skip),
                );
            }
            0x20 => {
                // DW_FORM_ref_sig8
                let _ = c.bytes(8)?;
                return Some(AttrVal::Skip);
            }
            0x21 => return Some(AttrVal::SInt(implicit_const.unwrap_or(0))),
            _ => return None,
        }
    }
    None
}

#[derive(Debug, Clone)]
struct RawTypeDie {
    tag: u64,
    name: Option<String>,
    byte_size: Option<u64>,
    target_ref: Option<usize>,
}

fn format_dwarf_type(
    ref_off: usize,
    types: &HashMap<usize, RawTypeDie>,
    depth: usize,
) -> (String, Option<u64>) {
    if depth > 6 {
        return ("...".to_string(), None);
    }
    let Some(td) = types.get(&ref_off) else {
        return ("unknown".to_string(), None);
    };
    match td.tag {
        0x0f => {
            // DW_TAG_pointer_type
            if let Some(tr) = td.target_ref {
                let (inner, _) = format_dwarf_type(tr, types, depth + 1);
                (format!("*{inner}"), td.byte_size.or(Some(8)))
            } else {
                ("*void".to_string(), td.byte_size.or(Some(8)))
            }
        }
        0x26 => {
            // DW_TAG_const_type
            if let Some(tr) = td.target_ref {
                let (inner, sz) = format_dwarf_type(tr, types, depth + 1);
                (format!("const {inner}"), td.byte_size.or(sz))
            } else {
                ("const void".to_string(), td.byte_size)
            }
        }
        0x16 => {
            // DW_TAG_typedef
            if let Some(ref n) = td.name {
                let sz = td.byte_size.or_else(|| {
                    td.target_ref
                        .and_then(|tr| format_dwarf_type(tr, types, depth + 1).1)
                });
                (n.clone(), sz)
            } else if let Some(tr) = td.target_ref {
                format_dwarf_type(tr, types, depth + 1)
            } else {
                ("typedef".to_string(), td.byte_size)
            }
        }
        0x01 => {
            // DW_TAG_array_type
            if let Some(tr) = td.target_ref {
                let (inner, _) = format_dwarf_type(tr, types, depth + 1);
                (format!("{inner}[]"), td.byte_size)
            } else {
                ("array".to_string(), td.byte_size)
            }
        }
        0x13 => (
            td.name
                .clone()
                .map(|n| format!("struct {n}"))
                .unwrap_or_else(|| "struct".to_string()),
            td.byte_size,
        ),
        _ => (
            td.name.clone().unwrap_or_else(|| "type".to_string()),
            td.byte_size,
        ),
    }
}

fn eval_simple_dw_op_addr(expr: &[u8], addr_size: u8) -> Option<u64> {
    if expr.first().copied() == Some(0x03) {
        // DW_OP_addr
        let need = addr_size as usize;
        if expr.len() > need {
            return match need {
                4 => Some(u32::from_le_bytes(expr[1..5].try_into().ok()?) as u64),
                8 => Some(u64::from_le_bytes(expr[1..9].try_into().ok()?)),
                _ => None,
            };
        }
    }
    None
}

fn eval_simple_dw_loc(expr: &[u8]) -> (Option<i64>, Option<u16>) {
    let Some((&op, operand)) = expr.split_first() else {
        return (None, None);
    };
    if op == 0x91 {
        // DW_OP_fbreg sleb128
        let mut c = Cursor::new(operand);
        if let Some(off) = c.sleb().filter(|_| c.pos == operand.len()) {
            return (Some(off), None);
        }
    } else if (0x50..=0x6f).contains(&op) && operand.is_empty() {
        // DW_OP_reg0..reg31
        return (None, Some((op - 0x50) as u16));
    } else if op == 0x90 {
        // DW_OP_regx uleb128
        let mut c = Cursor::new(operand);
        if let Some(r) = c.uleb().filter(|_| c.pos == operand.len()) {
            return (None, u16::try_from(r).ok());
        }
    }
    (None, None)
}

#[cfg(test)]
mod location_tests {
    use super::eval_simple_dw_loc;

    #[test]
    fn simple_location_requires_the_whole_expression() {
        assert_eq!(eval_simple_dw_loc(&[0x55]), (None, Some(5)));
        assert_eq!(eval_simple_dw_loc(&[0x90, 0x7f]), (None, Some(127)));
        assert_eq!(eval_simple_dw_loc(&[0x91, 0x78]), (Some(-8), None));
        // Two one-byte pieces, held in different registers.
        assert_eq!(
            eval_simple_dw_loc(&[0x55, 0x93, 1, 0x54, 0x93, 1]),
            (None, None)
        );
        assert_eq!(eval_simple_dw_loc(&[0x90, 5, 0x93, 1]), (None, None));
        // A computed address followed by DW_OP_deref.
        assert_eq!(eval_simple_dw_loc(&[0x91, 0x78, 0x06]), (None, None));
        assert_eq!(eval_simple_dw_loc(&[0x90, 0x80, 0x80, 4]), (None, None));
    }
}

#[derive(Debug, Clone)]
struct PendingSub {
    name: String,
    linkage_name: Option<String>,
    low_pc: u64,
    high_pc: u64,
    decl_line: Option<u32>,
    ret_type_ref: Option<usize>,
    vars: Vec<PendingVar>,
}

#[derive(Debug, Clone)]
struct PendingVar {
    name: String,
    type_ref: Option<usize>,
    fbreg_offset: Option<i64>,
    reg: Option<u16>,
    is_param: bool,
}

#[derive(Debug, Clone)]
struct PendingGlobal {
    name: String,
    linkage_name: Option<String>,
    type_ref: Option<usize>,
    addr: u64,
    decl_line: Option<u32>,
}

fn parse_debug_info(
    debug_info: &[u8],
    debug_abbrev: &[u8],
    debug_str: &[u8],
    debug_line_str: &[u8],
    load_bias: i64,
    globals_out: &mut Vec<DwarfGlobalVar>,
    subprograms_out: &mut Vec<DwarfSubprogram>,
) {
    let mut cur = Cursor::new(debug_info);
    let mut cu_count = 0usize;
    let mut die_total = 0usize;
    let mut types_map: HashMap<usize, RawTypeDie> = HashMap::new();
    let mut pending_globals: Vec<PendingGlobal> = Vec::new();
    let mut pending_subs: Vec<PendingSub> = Vec::new();

    while !cur.is_empty() && cu_count < MAX_CUS && die_total < MAX_DIES {
        cu_count += 1;
        let cu_start = cur.pos;
        let Some((unit_len, is_64)) = cur.unit_len() else {
            break;
        };
        let Ok(ulen) = usize::try_from(unit_len) else {
            break;
        };
        if ulen == 0 || cur.pos.saturating_add(ulen) > debug_info.len() {
            break;
        }
        let cu_end = cur.pos + ulen;
        let Some(version) = cur.u16() else {
            break;
        };
        let (abbrev_off, addr_size) = if version >= 5 {
            let Some(_unit_type) = cur.u8() else {
                break;
            };
            let Some(asz) = cur.u8() else {
                break;
            };
            let Some(ao) = cur.offset(is_64) else {
                break;
            };
            (ao as usize, asz)
        } else {
            let Some(ao) = cur.offset(is_64) else {
                break;
            };
            let Some(asz) = cur.u8() else {
                break;
            };
            (ao as usize, asz)
        };
        let abbrevs = parse_abbrev_table(debug_abbrev, abbrev_off);
        let mut depth = 0isize;
        let mut active_sub_depth: Option<isize> = None;
        let mut current_sub: Option<PendingSub> = None;

        while cur.pos < cu_end && die_total < MAX_DIES {
            die_total += 1;
            let die_abs_off = cur.pos;
            let Some(code) = cur.uleb() else {
                break;
            };
            if code == 0 {
                if active_sub_depth == Some(depth) {
                    if let Some(sub) = current_sub.take() {
                        pending_subs.push(sub);
                    }
                    active_sub_depth = None;
                }
                depth = (depth - 1).max(0);
                continue;
            }
            let Some(decl) = abbrevs.get(&code) else {
                break;
            };

            let mut name: Option<String> = None;
            let mut linkage_name: Option<String> = None;
            let mut low_pc: Option<u64> = None;
            let mut high_pc_val: Option<(u64, bool)> = None;
            let mut type_ref: Option<usize> = None;
            let mut byte_size: Option<u64> = None;
            let mut decl_line: Option<u32> = None;
            let mut location: Option<Vec<u8>> = None;
            let mut is_decl = false;

            for attr in &decl.attrs {
                let Some(val) = read_attr_value(
                    &mut cur,
                    attr.form,
                    attr.implicit_const,
                    addr_size,
                    is_64,
                    cu_start,
                    debug_str,
                    debug_line_str,
                ) else {
                    cur.pos = cu_end;
                    break;
                };
                match attr.name {
                    0x03 => {
                        if let AttrVal::Str(s) = val {
                            name = Some(s);
                        }
                    }
                    0x6e => {
                        if let AttrVal::Str(s) = val {
                            linkage_name = Some(s);
                        }
                    }
                    0x11 => {
                        if let AttrVal::UInt(v) = val {
                            low_pc = Some(v);
                        }
                    }
                    0x12 => {
                        if let AttrVal::UInt(v) = val {
                            high_pc_val = Some((v, attr.form != 0x01));
                        }
                    }
                    0x49 => {
                        if let AttrVal::Ref(r) = val {
                            type_ref = Some(r);
                        }
                    }
                    0x0b => {
                        if let AttrVal::UInt(v) = val {
                            byte_size = Some(v);
                        }
                    }
                    0x3b => {
                        if let AttrVal::UInt(v) = val {
                            decl_line = Some(v as u32);
                        }
                    }
                    0x02 => {
                        if let AttrVal::Block(b) = val {
                            location = Some(b);
                        }
                    }
                    0x3c => {
                        if let AttrVal::Flag(f) = val {
                            is_decl = f;
                        }
                    }
                    _ => {}
                }
            }

            if cur.pos > cu_end {
                break;
            }

            match decl.tag {
                0x24 | 0x13 | 0x17 | 0x0f | 0x16 | 0x26 | 0x01 => {
                    // base_type, structure_type, union_type, pointer_type, typedef, const_type, array_type
                    types_map.insert(
                        die_abs_off,
                        RawTypeDie {
                            tag: decl.tag,
                            name,
                            byte_size,
                            target_ref: type_ref,
                        },
                    );
                }
                0x2e => {
                    // DW_TAG_subprogram
                    if let Some(sub) = current_sub.take() {
                        pending_subs.push(sub);
                    }
                    if !is_decl {
                        if let Some(lpc) = low_pc {
                            let low_va = relocate_va(lpc, load_bias);
                            let high_va = match high_pc_val {
                                Some((v, true)) => low_va.saturating_add(v),
                                Some((v, false)) => relocate_va(v, load_bias),
                                None => low_va,
                            };
                            let nm = name
                                .or_else(|| linkage_name.clone())
                                .unwrap_or_else(|| format!("sub_{low_va:x}"));
                            current_sub = Some(PendingSub {
                                name: nm,
                                linkage_name,
                                low_pc: low_va,
                                high_pc: high_va,
                                decl_line,
                                ret_type_ref: type_ref,
                                vars: Vec::new(),
                            });
                            active_sub_depth = Some(depth + 1);
                        }
                    }
                }
                0x05 | 0x34 => {
                    // DW_TAG_formal_parameter | DW_TAG_variable
                    let is_param = decl.tag == 0x05;
                    if let Some(ref mut sub) = current_sub {
                        if active_sub_depth
                            .is_some_and(|sd| depth >= sd && (!is_param || depth == sd))
                        {
                            // Keep unnamed direct formals in order. Nested
                            // inlined formals describe a different function.
                            if let Some(vname) = name.or_else(|| is_param.then(String::new)) {
                                let (fbreg_offset, reg) = location
                                    .as_deref()
                                    .map(eval_simple_dw_loc)
                                    .unwrap_or((None, None));
                                if sub.vars.len() < 64 {
                                    sub.vars.push(PendingVar {
                                        name: vname,
                                        type_ref,
                                        fbreg_offset,
                                        reg,
                                        is_param,
                                    });
                                }
                            }
                        }
                    } else if decl.tag == 0x34 && !is_decl {
                        // Top-level global variable
                        if let (Some(gname), Some(loc)) = (name, location.as_deref()) {
                            if let Some(raw_addr) = eval_simple_dw_op_addr(loc, addr_size) {
                                let va = relocate_va(raw_addr, load_bias);
                                if va != 0 {
                                    pending_globals.push(PendingGlobal {
                                        name: gname,
                                        linkage_name,
                                        type_ref,
                                        addr: va,
                                        decl_line,
                                    });
                                }
                            }
                        }
                    }
                }
                _ => {}
            }

            if decl.has_children {
                depth += 1;
            }
        }

        if let Some(sub) = current_sub.take() {
            pending_subs.push(sub);
        }
        cur.pos = cu_end;
    }

    for g in pending_globals {
        let (type_name, byte_size) = g
            .type_ref
            .map(|r| format_dwarf_type(r, &types_map, 0))
            .unwrap_or_else(|| ("unknown".to_string(), None));
        globals_out.push(DwarfGlobalVar {
            name: g.name,
            linkage_name: g.linkage_name,
            type_name,
            byte_size,
            addr: g.addr,
            decl_file: None,
            decl_line: g.decl_line,
        });
    }

    for s in pending_subs {
        let ret_type = s
            .ret_type_ref
            .map(|r| format_dwarf_type(r, &types_map, 0).0);
        let vars = s
            .vars
            .into_iter()
            .map(|v| {
                let (type_name, byte_size) = v
                    .type_ref
                    .map(|r| format_dwarf_type(r, &types_map, 0))
                    .unwrap_or_else(|| ("unknown".to_string(), None));
                DwarfVarInfo {
                    name: v.name,
                    type_name,
                    byte_size,
                    fbreg_offset: v.fbreg_offset,
                    reg: v.reg,
                    is_param: v.is_param,
                }
            })
            .collect();
        subprograms_out.push(DwarfSubprogram {
            name: s.name,
            linkage_name: s.linkage_name,
            low_pc: s.low_pc,
            high_pc: s.high_pc,
            decl_file: None,
            decl_line: s.decl_line,
            ret_type,
            vars,
        });
    }
}
