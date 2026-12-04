use crate::dwarf::{parse_elf_dwarf_from_core_map, DwarfIndex, DwarfSubprogram};
use crate::elf_core::ElfCore;
use cpp_demangle::DemangleOptions;
use rustc_demangle::try_demangle;
use std::collections::{BTreeMap, HashMap};

pub const DWARF_RA: u16 = 16;
pub const DWARF_RSP: u16 = 7;
pub const DWARF_RBP: u16 = 6;

pub fn safe_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        let code = ch as u32;
        if ch == '\n'
            || ch == '\r'
            || ch == '\t'
            || (code >= 0x20 && code != 0x7f && !(0x80..=0x9f).contains(&code))
        {
            out.push(ch);
        } else {
            out.push_str(&format!("\\u{:04x}", code));
        }
    }
    out
}

pub fn demangle_symbol(raw: &str) -> String {
    if raw.is_empty() {
        return String::new();
    }
    if let Ok(d) = try_demangle(raw) {
        return format!("{:#}", d);
    }
    if raw.starts_with("_Z") {
        let opts = DemangleOptions::default();
        if let Ok(sym) = cpp_demangle::Symbol::new(raw) {
            if let Ok(dem) = sym.demangle(&opts) {
                return dem;
            }
        }
    }
    raw.to_string()
}

#[derive(Debug, Clone)]
pub struct LoadedImage {
    pub path: String,
    pub base_vaddr: u64,
    pub load_bias: i64,
    pub text_start: u64,
    pub text_end: u64,
    pub load_ranges: Vec<(u64, u64, u32)>,
    pub eh_frame_hdr: Option<u64>,
    pub dynamic_va: Option<u64>,
    pub eh_table: Option<EhFrameTable>,
}

#[derive(Debug, Clone)]
pub struct SymbolInfo {
    pub addr: u64,
    pub size: u64,
    pub raw_name: String,
    pub name: String,
    pub image_path: String,
    pub is_plt: bool,
    pub is_func: bool,
}

#[derive(Debug, Clone)]
pub struct ElfDataSymbol {
    pub addr: u64,
    pub size: u64,
    pub raw_name: String,
    pub name: String,
    pub image_path: String,
    pub is_tls: bool,
    pub is_readonly: bool,
}

#[derive(Debug, Clone)]
pub struct ElfAnalysisContext {
    pub images: Vec<LoadedImage>,
    /// Start address -> SymbolInfo
    pub symbols_by_addr: BTreeMap<u64, SymbolInfo>,
    /// Exact GOT slot VA -> symbol name
    pub got_slots: HashMap<u64, String>,
    /// Function ranges sorted by start: (start, end, name, image_path)
    pub functions: Vec<(u64, u64, String, String)>,
    /// Data/global/TLS symbols sorted by addr (STT_OBJECT, STT_TLS, DWARF globals)
    pub object_symbols: Vec<ElfDataSymbol>,
    /// Optional DWARF index (for unstripped/recovered ELF images carrying .debug_* sections)
    pub dwarf_index: Option<DwarfIndex>,
}

impl ElfAnalysisContext {
    pub fn build(core: &ElfCore) -> Self {
        let mut images = discover_resident_images(core);
        let mut symbols_by_addr: BTreeMap<u64, SymbolInfo> = BTreeMap::new();
        let mut got_slots: HashMap<u64, String> = HashMap::new();
        let mut fn_set: HashMap<(u64, u64), (String, String)> = HashMap::new();
        let mut object_symbols: Vec<ElfDataSymbol> = Vec::new();
        let mut dwarf_index: Option<DwarfIndex> = None;

        for img in &mut images {
            // 1. Parse .eh_frame_hdr if present
            if let Some(hdr) = img.eh_frame_hdr {
                if let Some(table) = EhFrameTable::parse(core, hdr) {
                    for (start, end) in table.function_ranges(core) {
                        if start < end {
                            fn_set
                                .entry((start, end))
                                .or_insert_with(|| (format!("sub_{start:x}"), img.path.clone()));
                        }
                    }
                    img.eh_table = Some(table);
                }
            }
            // 2. Parse PT_DYNAMIC: symtab, strtab, GOT/PLT relocs
            if img.dynamic_va.is_some() {
                parse_dynamic_symbols(
                    core,
                    img,
                    &mut symbols_by_addr,
                    &mut got_slots,
                    &mut fn_set,
                    &mut object_symbols,
                );
            }
            // 3. Scan PLT stubs inside executable ranges targeting known GOT slots
            scan_plt_stubs(core, img, &got_slots, &mut symbols_by_addr);
            // 4. Read section `.symtab`/`.strtab` and DWARF if present in an ELF image buffer
            parse_section_symtab(
                core,
                img,
                &mut symbols_by_addr,
                &mut fn_set,
                &mut object_symbols,
            );
            if dwarf_index.is_none() {
                if let Some(dw) = parse_elf_dwarf_from_core_map(core, img.load_bias) {
                    for g in &dw.globals {
                        let clean = demangle_symbol(&g.name);
                        let name = if clean.is_empty() {
                            g.name.clone()
                        } else {
                            clean
                        };
                        let is_ro = img
                            .load_ranges
                            .iter()
                            .any(|&(s, e, fl)| g.addr >= s && g.addr < e && (fl & 2) == 0);
                        object_symbols.push(ElfDataSymbol {
                            addr: g.addr,
                            size: g.byte_size.unwrap_or(0),
                            raw_name: g.linkage_name.clone().unwrap_or_else(|| g.name.clone()),
                            name,
                            image_path: img.path.clone(),
                            is_tls: false,
                            is_readonly: is_ro,
                        });
                    }
                    for sp in &dw.subprograms {
                        if sp.low_pc != 0 && sp.high_pc > sp.low_pc {
                            let clean = demangle_symbol(&sp.name);
                            fn_set
                                .entry((sp.low_pc, sp.high_pc))
                                .or_insert_with(|| (clean.clone(), img.path.clone()));
                            symbols_by_addr
                                .entry(sp.low_pc)
                                .or_insert_with(|| SymbolInfo {
                                    addr: sp.low_pc,
                                    size: sp.high_pc - sp.low_pc,
                                    raw_name: sp
                                        .linkage_name
                                        .clone()
                                        .unwrap_or_else(|| sp.name.clone()),
                                    name: clean,
                                    image_path: img.path.clone(),
                                    is_plt: false,
                                    is_func: true,
                                });
                        }
                    }
                    dwarf_index = Some(dw);
                }
            }
        }

        // Fill symbol names into fn_set ranges
        for (&(start, end), (name, _)) in fn_set.iter_mut() {
            if name.starts_with("sub_") {
                if let Some(sym) = symbols_by_addr.get(&start) {
                    if sym.is_func {
                        *name = sym.name.clone();
                    }
                } else if let Some((_, sym)) = symbols_by_addr.range(..=start).next_back() {
                    if sym.is_func
                        && sym.size > 0
                        && start >= sym.addr
                        && start < sym.addr + sym.size
                    {
                        *name = sym.name.clone();
                    }
                }
            }
            let _ = end;
        }
        // Also ensure function symbols with nonzero size not covered by FDEs appear in functions
        for sym in symbols_by_addr.values() {
            if sym.is_func && sym.size >= 4 && !sym.is_plt && !sym.name.is_empty() {
                let exists = fn_set.keys().any(|&(s, e)| s <= sym.addr && sym.addr < e);
                if !exists {
                    fn_set.insert(
                        (sym.addr, sym.addr + sym.size),
                        (sym.name.clone(), sym.image_path.clone()),
                    );
                }
            }
        }

        let mut functions: Vec<(u64, u64, String, String)> = fn_set
            .into_iter()
            .map(|((s, e), (n, p))| (s, e, n, p))
            .collect();
        functions.sort_by_key(|f| f.0);

        object_symbols.sort_by_key(|o| (o.is_tls, o.addr, std::cmp::Reverse(o.size)));
        object_symbols.dedup_by(|a, b| {
            a.is_tls == b.is_tls && a.addr == b.addr && (a.name == b.name || b.size >= a.size)
        });

        Self {
            images,
            symbols_by_addr,
            got_slots,
            functions,
            object_symbols,
            dwarf_index,
        }
    }

    pub fn register_runtime_function(
        &mut self,
        start: u64,
        end: u64,
        name: String,
        image_path: String,
    ) {
        if start == 0 || name.is_empty() {
            return;
        }
        let size = end.saturating_sub(start);
        self.symbols_by_addr
            .entry(start)
            .or_insert_with(|| SymbolInfo {
                addr: start,
                size,
                raw_name: name.clone(),
                name: name.clone(),
                image_path: image_path.clone(),
                is_plt: false,
                is_func: true,
            });
        if end > start {
            let idx = self.functions.partition_point(|f| f.0 < start);
            let dup = self
                .functions
                .get(idx)
                .is_some_and(|f| f.0 == start && f.1 == end);
            if !dup {
                self.functions.insert(idx, (start, end, name, image_path));
            }
        }
    }

    pub fn resolve_data_symbol(&self, addr: u64) -> Option<(&ElfDataSymbol, u64)> {
        if self.object_symbols.is_empty() || addr == 0 {
            return None;
        }
        // Only match non-TLS VA symbols here
        let non_tls_end = self.object_symbols.partition_point(|o| !o.is_tls);
        let non_tls = &self.object_symbols[..non_tls_end];
        let idx = non_tls.partition_point(|o| o.addr <= addr);
        // Check exact match or enclosing symbol backwards
        for i in (0..idx).rev().take(8) {
            let sym = &non_tls[i];
            if sym.addr == addr {
                return Some((sym, 0));
            }
            if sym.size > 0 && addr >= sym.addr && addr < sym.addr.saturating_add(sym.size) {
                return Some((sym, addr - sym.addr));
            }
            if addr.saturating_sub(sym.addr) > 0x10_0000 {
                break;
            }
        }
        None
    }

    pub fn resolve_source_loc(&self, addr: u64) -> Option<(&str, u32)> {
        self.dwarf_index
            .as_ref()
            .and_then(|d| d.lookup_source_loc(addr))
            .map(|l| (l.file.as_str(), l.line))
    }

    pub fn resolve_subprogram(&self, entry_va: u64) -> Option<&DwarfSubprogram> {
        self.dwarf_index
            .as_ref()
            .and_then(|d| d.lookup_subprogram(entry_va))
    }

    pub fn resolve_address(&self, addr: u64) -> Option<(String, Option<u64>, &str)> {
        if let Some(sym) = self.symbols_by_addr.get(&addr) {
            return Some((sym.name.clone(), Some(sym.addr), sym.image_path.as_str()));
        }
        if let Some((_, sym)) = self.symbols_by_addr.range(..=addr).next_back() {
            let max_span = if sym.size > 0 { sym.size } else { 0x4000 };
            if addr >= sym.addr && addr < sym.addr + max_span && addr - sym.addr <= 0x20000 {
                return Some((sym.name.clone(), Some(sym.addr), sym.image_path.as_str()));
            }
        }
        // Fallback to FDE range
        let idx = self.functions.partition_point(|f| f.0 <= addr);
        if idx > 0 {
            let f = &self.functions[idx - 1];
            if addr >= f.0 && addr < f.1 {
                return Some((f.2.clone(), Some(f.0), f.3.as_str()));
            }
        }
        None
    }

    pub fn resolve_call_target(&self, addr: u64) -> Option<String> {
        if let Some(sym) = self.symbols_by_addr.get(&addr) {
            return Some(sym.name.clone());
        }
        if let Some(name) = self.got_slots.get(&addr) {
            return Some(name.clone());
        }
        self.resolve_address(addr).and_then(|(name, start, _)| {
            if start == Some(addr) {
                Some(name)
            } else {
                None
            }
        })
    }

    pub fn find_eh_table(&self, pc: u64) -> Option<&EhFrameTable> {
        for img in &self.images {
            if img
                .load_ranges
                .iter()
                .any(|&(s, e, fl)| fl & 1 != 0 && pc >= s && pc < e)
            {
                if let Some(ref tbl) = img.eh_table {
                    return Some(tbl);
                }
            }
        }
        None
    }

    pub fn image_for(&self, addr: u64) -> Option<&LoadedImage> {
        self.images.iter().find(|img| {
            img.load_ranges
                .iter()
                .any(|&(s, e, _)| addr >= s && addr < e)
        })
    }

    pub fn unwind_thread(
        &self,
        core: &ElfCore,
        pr: &crate::elf_core::PrStatus,
        max_frames: usize,
    ) -> Vec<UnwoundFrame> {
        let mut regs = [0u64; 17];
        regs[0] = pr.rax;
        regs[1] = pr.rdx;
        regs[2] = pr.rcx;
        regs[3] = pr.rbx;
        regs[4] = pr.rsi;
        regs[5] = pr.rdi;
        regs[6] = pr.rbp;
        regs[7] = pr.rsp;
        regs[8] = pr.r8;
        regs[9] = pr.r9;
        regs[10] = pr.r10;
        regs[11] = pr.r11;
        regs[12] = pr.r12;
        regs[13] = pr.r13;
        regs[14] = pr.r14;
        regs[15] = pr.r15;
        regs[16] = pr.rip;

        let mut valid_mask = (1u32 << 17) - 1;
        let mut out = Vec::new();
        let mut pc = pr.rip;
        let mut prev_was_signal = false;

        for idx in 0..max_frames {
            if pc < 0x1000 {
                break;
            }
            let lookup_pc = if idx == 0 || prev_was_signal {
                pc
            } else {
                pc.saturating_sub(1)
            };
            let (fn_name, fn_addr, img_path) = self
                .resolve_address(lookup_pc)
                .map(|(n, s, p)| (Some(n), s, Some(p.to_string())))
                .unwrap_or_else(|| {
                    (
                        None,
                        None,
                        self.image_for(lookup_pc).map(|i| i.path.clone()),
                    )
                });

            let mut method = if idx == 0 { "entry_pc" } else { "dwarf_cfi" };
            let table = self.find_eh_table(lookup_pc);
            let mut is_sig = false;
            let step_res = table.and_then(|t| {
                let fde = t.lookup(core, lookup_pc)?;
                is_sig = fde.cie.is_signal_frame;
                step_cfi(core, &fde, &regs, valid_mask, lookup_pc).ok()
            });
            prev_was_signal = is_sig;

            out.push(UnwoundFrame {
                index: idx,
                pc,
                sp: regs[DWARF_RSP as usize],
                function: fn_name,
                function_address: fn_addr,
                image: img_path,
                method: method.to_string(),
            });

            if let Some((next_regs_opt, cfa)) = step_res {
                let _ = cfa;
                match next_regs_opt {
                    None => break, // outermost frame
                    Some((next_regs, next_mask)) => {
                        let next_pc = next_regs[DWARF_RA as usize];
                        if next_pc < 0x1000
                            || (next_pc == pc
                                && next_regs[DWARF_RSP as usize] == regs[DWARF_RSP as usize])
                        {
                            break;
                        }
                        regs = next_regs;
                        valid_mask = next_mask;
                        pc = next_pc;
                    }
                }
            } else {
                // Fallback 1: caller saved on top of stack or frame-pointer walk if DWARF CFI unavailable
                method = "fp_fallback";
                let _ = method;
                let rbp = regs[DWARF_RBP as usize];
                if rbp >= regs[DWARF_RSP as usize] && rbp % 8 == 0 && rbp > 0x10000 {
                    if let (Some(prev_rbp), Some(ret_rip)) =
                        (core.read_u64(rbp), core.read_u64(rbp + 8))
                    {
                        if prev_rbp > rbp && (0x1000..(1u64 << 47)).contains(&ret_rip) {
                            regs[DWARF_RBP as usize] = prev_rbp;
                            regs[DWARF_RSP as usize] = rbp + 16;
                            regs[DWARF_RA as usize] = ret_rip;
                            pc = ret_rip;
                            continue;
                        }
                    }
                }
                break;
            }
        }
        out
    }
}

#[derive(Debug, Clone)]
pub struct UnwoundFrame {
    pub index: usize,
    pub pc: u64,
    pub sp: u64,
    pub function: Option<String>,
    pub function_address: Option<u64>,
    pub image: Option<String>,
    pub method: String,
}

fn discover_resident_images(core: &ElfCore) -> Vec<LoadedImage> {
    let mut base_candidates: BTreeMap<u64, String> = BTreeMap::new();
    for m in &core.mapped_files {
        if m.file_offset == 0 && !m.path.starts_with('[') && m.path.starts_with('/') {
            base_candidates
                .entry(m.start)
                .or_insert_with(|| m.path.clone());
        }
    }
    if let (Some(phdr), Some(phent), Some(phnum)) =
        (core.auxv_value(3), core.auxv_value(4), core.auxv_value(5))
    {
        if phdr >= 0x10000 && phent >= 56 && phnum > 0 {
            let main_base = phdr & !0xfff;
            let main_name = core.main_image_path().unwrap_or("[main]").to_string();
            base_candidates.entry(main_base).or_insert(main_name);
        }
    }
    if base_candidates.is_empty() {
        for seg in &core.segments {
            if let Some(hdr) = core.slice_virt(seg.p_vaddr, 4) {
                if hdr == b"\x7fELF" {
                    let name = core
                        .mapped_files
                        .iter()
                        .find(|m| seg.p_vaddr >= m.start && seg.p_vaddr < m.end)
                        .map(|m| m.path.clone())
                        .unwrap_or_else(|| "[main]".to_string());
                    base_candidates.entry(seg.p_vaddr).or_insert(name);
                }
            }
        }
    }

    let mut out = Vec::new();
    for (base, path) in base_candidates {
        let Some(ehdr) = core.slice_virt(base, 64) else {
            continue;
        };
        if &ehdr[0..4] != b"\x7fELF" || ehdr[4] != 2 || ehdr[5] != 1 {
            continue;
        }
        let e_phoff = u64::from_le_bytes(ehdr[32..40].try_into().unwrap());
        let e_phentsize = u16::from_le_bytes(ehdr[54..56].try_into().unwrap()) as u64;
        let e_phnum = u16::from_le_bytes(ehdr[56..58].try_into().unwrap()) as u64;
        if e_phentsize < 56 || e_phnum == 0 || e_phnum > 65535 {
            continue;
        }
        let Some(ph_bytes) = core.read_virt(base + e_phoff, (e_phnum * e_phentsize) as usize)
        else {
            continue;
        };

        let mut min_vaddr = u64::MAX;
        let mut raw_loads = Vec::new();
        let mut eh_hdr_rel = None;
        let mut dyn_rel = None;

        for i in 0..e_phnum as usize {
            let off = i * e_phentsize as usize;
            let p_type = u32::from_le_bytes(ph_bytes[off..off + 4].try_into().unwrap());
            let p_flags = u32::from_le_bytes(ph_bytes[off + 4..off + 8].try_into().unwrap());
            let p_vaddr = u64::from_le_bytes(ph_bytes[off + 16..off + 24].try_into().unwrap());
            let p_memsz = u64::from_le_bytes(ph_bytes[off + 40..off + 48].try_into().unwrap());
            match p_type {
                1 => {
                    // PT_LOAD
                    if p_vaddr < min_vaddr {
                        min_vaddr = p_vaddr;
                    }
                    raw_loads.push((p_vaddr, p_memsz, p_flags));
                }
                2 => dyn_rel = Some(p_vaddr),             // PT_DYNAMIC
                0x6474e550 => eh_hdr_rel = Some(p_vaddr), // PT_GNU_EH_FRAME
                _ => {}
            }
        }
        if min_vaddr == u64::MAX {
            continue;
        }
        let load_bias = base as i64 - (min_vaddr & !0xfff) as i64;
        let relocate = |v: u64| -> u64 { (v as i64).wrapping_add(load_bias) as u64 };
        let mut load_ranges = Vec::new();
        let mut text_start = u64::MAX;
        let mut text_end = 0u64;
        for (va, memsz, fl) in raw_loads {
            let s = relocate(va);
            let e = s.saturating_add(memsz);
            if fl & 1 != 0 {
                text_start = text_start.min(s);
                text_end = text_end.max(e);
            }
            load_ranges.push((s, e, fl));
        }
        if text_start == u64::MAX {
            text_start = base;
            text_end = base;
        }
        out.push(LoadedImage {
            path,
            base_vaddr: base,
            load_bias,
            text_start,
            text_end,
            load_ranges,
            eh_frame_hdr: eh_hdr_rel.map(relocate),
            dynamic_va: dyn_rel.map(relocate),
            eh_table: None,
        });
    }
    out
}

fn parse_dynamic_symbols(
    core: &ElfCore,
    img: &LoadedImage,
    symbols: &mut BTreeMap<u64, SymbolInfo>,
    got_slots: &mut HashMap<u64, String>,
    fn_set: &mut HashMap<(u64, u64), (String, String)>,
    object_symbols: &mut Vec<ElfDataSymbol>,
) {
    let Some(dyn_va) = img.dynamic_va else {
        return;
    };
    let mut strtab = 0u64;
    let mut strsz = 0u64;
    let mut symtab = 0u64;
    let mut syment = 24u64;
    let mut dt_hash = 0u64;
    let mut dt_gnu_hash = 0u64;
    let mut jmprel = 0u64;
    let mut pltrelsz = 0u64;
    let mut rela = 0u64;
    let mut relasz = 0u64;

    for i in 0..512u64 {
        let entry_va = dyn_va + i * 16;
        let Some(tag) = core.read_u64(entry_va) else {
            break;
        };
        let val = core.read_u64(entry_va + 8).unwrap_or(0);
        if tag == 0 {
            break;
        }
        match tag {
            2 => pltrelsz = val,                  // DT_PLTRELSZ
            4 => dt_hash = fix_dyn_ptr(val, img), // DT_HASH
            5 => strtab = fix_dyn_ptr(val, img),  // DT_STRTAB
            6 => symtab = fix_dyn_ptr(val, img),  // DT_SYMTAB
            7 => rela = fix_dyn_ptr(val, img),    // DT_RELA
            8 => relasz = val,                    // DT_RELASZ
            10 => strsz = val,                    // DT_STRSZ
            11 => {
                if val > 0 {
                    syment = val;
                }
            } // DT_SYMENT
            23 => jmprel = fix_dyn_ptr(val, img), // DT_JMPREL
            0x6ffffef5 => dt_gnu_hash = fix_dyn_ptr(val, img), // DT_GNU_HASH
            _ => {}
        }
    }

    if symtab == 0 || strtab == 0 || syment < 24 {
        return;
    }

    let nsyms = if dt_hash != 0 {
        core.read_u32(dt_hash + 4).unwrap_or(0) as usize
    } else if dt_gnu_hash != 0 {
        gnu_hash_nsyms(core, dt_gnu_hash).unwrap_or(4096)
    } else if strtab > symtab && strtab - symtab < 16 * 1024 * 1024 {
        ((strtab - symtab) / syment) as usize
    } else {
        4096
    }
    .min(256_000);

    let mut dynsym_names: Vec<String> = Vec::with_capacity(nsyms);
    let max_str = if strsz > 0 {
        strsz.min(16 * 1024 * 1024)
    } else {
        16 * 1024 * 1024
    };

    for idx in 0..nsyms {
        let off = symtab + (idx as u64) * syment;
        let Some(raw) = core.slice_virt(off, 24) else {
            break;
        };
        let st_name = u32::from_le_bytes(raw[0..4].try_into().unwrap()) as u64;
        let st_info = raw[4];
        let st_shndx = u16::from_le_bytes(raw[6..8].try_into().unwrap());
        let st_value = u64::from_le_bytes(raw[8..16].try_into().unwrap());
        let st_size = u64::from_le_bytes(raw[16..24].try_into().unwrap());

        let raw_name = if st_name < max_str {
            core.read_cstring(strtab + st_name, 512).unwrap_or_default()
        } else {
            String::new()
        };
        let clean_name = demangle_symbol(&raw_name);
        dynsym_names.push(if clean_name.is_empty() {
            raw_name.clone()
        } else {
            clean_name.clone()
        });

        let st_type = st_info & 0xf;
        let is_func = st_type == 2 || st_type == 10;
        let is_obj = st_type == 1 || st_type == 6;
        if st_shndx != 0 && (st_value != 0 || st_type == 6) && (is_func || is_obj || st_size > 0) {
            if st_type == 6 {
                if !clean_name.is_empty() {
                    object_symbols.push(ElfDataSymbol {
                        addr: st_value,
                        size: st_size,
                        raw_name,
                        name: clean_name,
                        image_path: img.path.clone(),
                        is_tls: true,
                        is_readonly: false,
                    });
                }
                continue;
            }
            let addr = (st_value as i64).wrapping_add(img.load_bias) as u64;
            symbols.entry(addr).or_insert_with(|| SymbolInfo {
                addr,
                size: st_size,
                raw_name: raw_name.clone(),
                name: clean_name.clone(),
                image_path: img.path.clone(),
                is_plt: false,
                is_func,
            });
            if is_func && st_size >= 4 && !clean_name.is_empty() {
                fn_set
                    .entry((addr, addr + st_size))
                    .or_insert_with(|| (clean_name, img.path.clone()));
            } else if is_obj && !clean_name.is_empty() {
                let is_ro = img
                    .load_ranges
                    .iter()
                    .any(|&(s, e, fl)| addr >= s && addr < e && (fl & 2) == 0);
                object_symbols.push(ElfDataSymbol {
                    addr,
                    size: st_size,
                    raw_name,
                    name: clean_name,
                    image_path: img.path.clone(),
                    is_tls: false,
                    is_readonly: is_ro,
                });
            }
        }
    }

    // Parse JMPREL & RELA for GOT bindings (R_X86_64_JUMP_SLOT=7, GLOB_DAT=6)
    let mut parse_rela = |table: u64, bytes: u64| {
        if table == 0 || bytes == 0 {
            return;
        }
        let count = (bytes / 24).min(65536);
        for i in 0..count {
            let Some(raw) = core.slice_virt(table + i * 24, 24) else {
                break;
            };
            let r_offset = u64::from_le_bytes(raw[0..8].try_into().unwrap());
            let r_info = u64::from_le_bytes(raw[8..16].try_into().unwrap());
            let r_type = (r_info & 0xffff_ffff) as u32;
            let sym_idx = (r_info >> 32) as usize;
            if (r_type == 6 || r_type == 7) && sym_idx < dynsym_names.len() {
                let name = &dynsym_names[sym_idx];
                if !name.is_empty() {
                    let got_va = (r_offset as i64).wrapping_add(img.load_bias) as u64;
                    got_slots.entry(got_va).or_insert_with(|| name.clone());
                }
            }
        }
    };
    parse_rela(jmprel, pltrelsz);
    parse_rela(rela, relasz);
}

fn fix_dyn_ptr(val: u64, img: &LoadedImage) -> u64 {
    if val == 0 {
        return 0;
    }
    if img.load_ranges.iter().any(|&(s, e, _)| val >= s && val < e) {
        val
    } else {
        (val as i64).wrapping_add(img.load_bias) as u64
    }
}

fn parse_section_symtab(
    core: &ElfCore,
    img: &LoadedImage,
    symbols: &mut BTreeMap<u64, SymbolInfo>,
    fn_set: &mut HashMap<(u64, u64), (String, String)>,
    object_symbols: &mut Vec<ElfDataSymbol>,
) {
    if core.map.len() < 64 || !core.is_file_range_covered(0, 64) || &core.map[0..4] != b"\x7fELF" {
        return;
    }
    let e_type = u16::from_le_bytes(core.map[16..18].try_into().unwrap());
    if e_type == 4 {
        return;
    }
    let e_shoff = u64::from_le_bytes(core.map[40..48].try_into().unwrap()) as usize;
    let e_shentsize = u16::from_le_bytes(core.map[58..60].try_into().unwrap()) as usize;
    let mut e_shnum = u16::from_le_bytes(core.map[60..62].try_into().unwrap()) as usize;
    if e_shoff == 0 || e_shentsize < 64 || e_shoff.saturating_add(64) > core.map.len() {
        return;
    }
    if e_shnum == 0 && core.is_file_range_covered(e_shoff as u64, 64) {
        e_shnum =
            u64::from_le_bytes(core.map[e_shoff + 40..e_shoff + 48].try_into().unwrap()) as usize;
    }
    if e_shnum == 0 || e_shnum > 4096 {
        return;
    }
    let Some(sh_end) = e_shoff.checked_add(e_shnum.saturating_mul(e_shentsize)) else {
        return;
    };
    if sh_end > core.map.len()
        || !core.is_file_range_covered(e_shoff as u64, (sh_end - e_shoff) as u64)
    {
        return;
    }
    for i in 0..e_shnum {
        let off = e_shoff + i * e_shentsize;
        let sh_type = u32::from_le_bytes(core.map[off + 4..off + 8].try_into().unwrap());
        if sh_type != 2 {
            // SHT_SYMTAB
            continue;
        }
        let sym_off = u64::from_le_bytes(core.map[off + 24..off + 32].try_into().unwrap()) as usize;
        let sym_sz = u64::from_le_bytes(core.map[off + 32..off + 40].try_into().unwrap()) as usize;
        let sh_link = u32::from_le_bytes(core.map[off + 40..off + 44].try_into().unwrap()) as usize;
        let sym_entsz =
            u64::from_le_bytes(core.map[off + 56..off + 64].try_into().unwrap()) as usize;
        if sym_entsz < 24
            || sym_off.saturating_add(sym_sz) > core.map.len()
            || !core.is_file_range_covered(sym_off as u64, sym_sz as u64)
            || sh_link >= e_shnum
        {
            continue;
        }
        let str_sh = e_shoff + sh_link * e_shentsize;
        let str_off =
            u64::from_le_bytes(core.map[str_sh + 24..str_sh + 32].try_into().unwrap()) as usize;
        let str_sz =
            u64::from_le_bytes(core.map[str_sh + 32..str_sh + 40].try_into().unwrap()) as usize;
        if str_off.saturating_add(str_sz) > core.map.len()
            || !core.is_file_range_covered(str_off as u64, str_sz as u64)
        {
            continue;
        }
        let strtab = &core.map[str_off..str_off + str_sz];
        let count = (sym_sz / sym_entsz).min(500_000);
        for s_idx in 0..count {
            let so = sym_off + s_idx * sym_entsz;
            let st_name = u32::from_le_bytes(core.map[so..so + 4].try_into().unwrap()) as usize;
            let st_info = core.map[so + 4];
            let st_shndx = u16::from_le_bytes(core.map[so + 6..so + 8].try_into().unwrap());
            let st_value = u64::from_le_bytes(core.map[so + 8..so + 16].try_into().unwrap());
            let st_size = u64::from_le_bytes(core.map[so + 16..so + 24].try_into().unwrap());
            let st_type = st_info & 0xf;
            let is_func = st_type == 2 || st_type == 10;
            let is_obj = st_type == 1 || st_type == 6;
            if st_shndx == 0
                || (st_value == 0 && st_type != 6)
                || (!is_func && !is_obj)
                || st_name >= strtab.len()
            {
                continue;
            }
            let nul = strtab[st_name..]
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(strtab.len() - st_name);
            let raw_name = String::from_utf8_lossy(&strtab[st_name..st_name + nul]).into_owned();
            if raw_name.is_empty() {
                continue;
            }
            let clean_name = demangle_symbol(&raw_name);
            if st_type == 6 {
                object_symbols.push(ElfDataSymbol {
                    addr: st_value,
                    size: st_size,
                    raw_name,
                    name: clean_name,
                    image_path: img.path.clone(),
                    is_tls: true,
                    is_readonly: false,
                });
                continue;
            }
            let addr = fix_dyn_ptr(st_value, img);
            symbols.entry(addr).or_insert_with(|| SymbolInfo {
                addr,
                size: st_size,
                raw_name: raw_name.clone(),
                name: clean_name.clone(),
                image_path: img.path.clone(),
                is_plt: false,
                is_func,
            });
            if is_func && st_size >= 4 && !clean_name.is_empty() {
                fn_set
                    .entry((addr, addr + st_size))
                    .or_insert_with(|| (clean_name, img.path.clone()));
            } else if is_obj && !clean_name.is_empty() {
                let is_ro = img
                    .load_ranges
                    .iter()
                    .any(|&(s, e, fl)| addr >= s && addr < e && (fl & 2) == 0);
                object_symbols.push(ElfDataSymbol {
                    addr,
                    size: st_size,
                    raw_name,
                    name: clean_name,
                    image_path: img.path.clone(),
                    is_tls: false,
                    is_readonly: is_ro,
                });
            }
        }
    }
}

fn gnu_hash_nsyms(core: &ElfCore, gnu_hash: u64) -> Option<usize> {
    let raw = core.slice_virt(gnu_hash, 16)?;
    let nbuckets = u32::from_le_bytes(raw[0..4].try_into().unwrap()) as u64;
    let symoffset = u32::from_le_bytes(raw[4..8].try_into().unwrap()) as u64;
    let bloom_size = u32::from_le_bytes(raw[8..12].try_into().unwrap()) as u64;
    if nbuckets > 1_000_000 || bloom_size > 1_000_000 {
        return None;
    }
    let buckets_va = gnu_hash + 16 + bloom_size * 8;
    let chains_va = buckets_va + nbuckets * 4;
    let mut max_sym = symoffset;
    for b in 0..nbuckets.min(65536) {
        let bucket_sym = core.read_u32(buckets_va + b * 4)? as u64;
        if bucket_sym >= max_sym {
            max_sym = bucket_sym;
        }
    }
    if max_sym < symoffset {
        return Some(symoffset as usize);
    }
    let mut idx = max_sym;
    for _ in 0..65536 {
        let word = core.read_u32(chains_va + (idx - symoffset) * 4)?;
        idx += 1;
        if word & 1 != 0 {
            break;
        }
    }
    Some(idx as usize)
}

fn scan_plt_stubs(
    core: &ElfCore,
    img: &LoadedImage,
    got_slots: &HashMap<u64, String>,
    symbols: &mut BTreeMap<u64, SymbolInfo>,
) {
    if got_slots.is_empty() {
        return;
    }
    for &(start, end, flags) in &img.load_ranges {
        if flags & 1 == 0 {
            continue;
        }
        // Only scan the executable image up to 16 MB for indirect `ff 25 rel32` PLT stubs
        let scan_end = end.min(start + 16 * 1024 * 1024);
        for (chunk_va, slice) in core.pieces(start, scan_end) {
            if slice.len() < 12 {
                continue;
            }
            for i in 0..slice.len().saturating_sub(6) {
                // Pattern 1: ff 25 rel32 (jmp [rip + rel32])
                if slice[i] == 0xff && slice[i + 1] == 0x25 {
                    let rel = i32::from_le_bytes(slice[i + 2..i + 6].try_into().unwrap()) as i64;
                    let target_got = ((chunk_va + i as u64 + 6) as i64).wrapping_add(rel) as u64;
                    if let Some(name) = got_slots.get(&target_got) {
                        // Determine stub entry (may start 4 bytes earlier at endbr64 / f3 0f 1e fa, or at ff 25)
                        let stub_va = if i >= 4 && &slice[i - 4..i] == b"\xf3\x0f\x1e\xfa" {
                            chunk_va + (i - 4) as u64
                        } else if i >= 5
                            && slice[i - 5] == 0xf3
                            && slice[i - 4] == 0x0f
                            && slice[i - 1] == 0xf2
                        {
                            chunk_va + (i - 5) as u64
                        } else {
                            chunk_va + i as u64
                        };
                        symbols.entry(stub_va).or_insert_with(|| SymbolInfo {
                            addr: stub_va,
                            size: 16,
                            raw_name: format!("{name}@plt"),
                            name: name.clone(),
                            image_path: img.path.clone(),
                            is_plt: true,
                            is_func: true,
                        });
                    }
                }
            }
        }
    }
}

// ---- DWARF .eh_frame_hdr / .eh_frame CFI Unwinder ----

#[derive(Debug, Clone)]
struct CieInfo {
    code_align: u64,
    data_align: i64,
    ra_reg: u16,
    fde_enc: u8,
    has_z: bool,
    is_signal_frame: bool,
    instr_start: u64,
    instr_end: u64,
}

#[derive(Debug, Clone)]
pub struct FdeInfo {
    pub start: u64,
    pub end: u64,
    cie: CieInfo,
    instr_start: u64,
    instr_end: u64,
}

#[derive(Debug, Clone)]
pub struct EhFrameTable {
    pub hdr_va: u64,
    pub starts: Vec<u64>,
    pub fdes: Vec<u64>,
}

impl EhFrameTable {
    pub fn parse(core: &ElfCore, hdr: u64) -> Option<Self> {
        let header = core.read_virt(hdr, 4)?;
        if header[0] != 1 {
            return None;
        }
        let ptr_enc = header[1];
        let count_enc = header[2];
        let table_enc = header[3];
        let (_, mut cursor) = decode_encoded(core, hdr + 4, ptr_enc, hdr).ok()?;
        let (count_opt, next_cursor) = decode_encoded(core, cursor, count_enc, hdr).ok()?;
        cursor = next_cursor;
        let count = count_opt? as usize;
        if table_enc != 0x3b || count == 0 || count >= (1 << 22) {
            return None;
        }
        let raw = core.read_virt(cursor, count * 8)?;
        let mut starts = Vec::with_capacity(count);
        let mut fdes = Vec::with_capacity(count);
        for chunk in raw.chunks_exact(8) {
            let rel_s = i32::from_le_bytes(chunk[0..4].try_into().unwrap()) as i64;
            let rel_f = i32::from_le_bytes(chunk[4..8].try_into().unwrap()) as i64;
            starts.push((hdr as i64).wrapping_add(rel_s) as u64);
            fdes.push((hdr as i64).wrapping_add(rel_f) as u64);
        }
        Some(Self {
            hdr_va: hdr,
            starts,
            fdes,
        })
    }

    pub fn function_ranges(&self, core: &ElfCore) -> Vec<(u64, u64)> {
        let mut out = Vec::with_capacity(self.fdes.len());
        let mut cie_cache: HashMap<u64, CieInfo> = HashMap::new();
        for &fde_va in &self.fdes {
            if let Ok(fde) = parse_fde_cached(core, fde_va, &mut cie_cache) {
                if fde.start < fde.end {
                    out.push((fde.start, fde.end));
                }
            }
        }
        out
    }

    pub fn lookup(&self, core: &ElfCore, pc: u64) -> Option<FdeInfo> {
        let idx = self.starts.partition_point(|&s| s <= pc);
        if idx == 0 {
            return None;
        }
        let mut cie_cache = HashMap::new();
        let fde = parse_fde_cached(core, self.fdes[idx - 1], &mut cie_cache).ok()?;
        if pc >= fde.start && pc < fde.end {
            Some(fde)
        } else {
            None
        }
    }
}

fn parse_cie(core: &ElfCore, address: u64) -> Result<CieInfo, ()> {
    let len = core.read_u32(address).ok_or(())? as u64;
    if len == 0 || len == 0xffff_ffff {
        return Err(());
    }
    let end = address + 4 + len;
    let mut cursor = address + 8;
    let ver = core.read_virt(cursor, 1).ok_or(())?[0];
    let aug = core.read_cstring(cursor + 1, 16).ok_or(())?;
    cursor += 2 + aug.len() as u64;
    let (code_align, next) = read_uleb(core, cursor)?;
    cursor = next;
    let (data_align, next) = read_sleb(core, cursor)?;
    cursor = next;
    let ra_reg = if ver == 1 {
        let b = core.read_virt(cursor, 1).ok_or(())?[0] as u16;
        cursor += 1;
        b
    } else {
        let (r, next) = read_uleb(core, cursor)?;
        cursor = next;
        r as u16
    };
    let has_z = aug.starts_with('z');
    let is_signal_frame = aug.contains('S');
    let mut fde_enc = 0u8;
    if has_z {
        let (sz, next) = read_uleb(core, cursor)?;
        cursor = next;
        let mut body = cursor;
        let after = cursor + sz;
        for ch in aug.bytes().skip(1) {
            match ch {
                b'R' => {
                    fde_enc = core.read_virt(body, 1).ok_or(())?[0];
                    body += 1;
                }
                b'P' => {
                    let enc = core.read_virt(body, 1).ok_or(())?[0];
                    let (_, nb) = decode_encoded(core, body + 1, enc, 0)?;
                    body = nb;
                }
                b'L' => {
                    body += 1;
                }
                _ => {}
            }
        }
        cursor = after;
    }
    Ok(CieInfo {
        code_align,
        data_align,
        ra_reg,
        fde_enc,
        has_z,
        is_signal_frame,
        instr_start: cursor,
        instr_end: end,
    })
}

fn parse_fde_cached(
    core: &ElfCore,
    address: u64,
    cache: &mut HashMap<u64, CieInfo>,
) -> Result<FdeInfo, ()> {
    let length = core.read_u32(address).ok_or(())? as u64;
    if length == 0 || length == 0xffff_ffff {
        return Err(());
    }
    let pointer = core.read_u32(address + 4).ok_or(())? as u64;
    let cie_addr = (address + 4).checked_sub(pointer).ok_or(())?;
    let cie = if let Some(c) = cache.get(&cie_addr) {
        c.clone()
    } else {
        let c = parse_cie(core, cie_addr)?;
        cache.insert(cie_addr, c.clone());
        c
    };
    let (start_opt, mut cursor) = decode_encoded(core, address + 8, cie.fde_enc, 0)?;
    let start = start_opt.ok_or(())?;
    let (size_opt, next_cursor) = decode_encoded(core, cursor, cie.fde_enc & 0x0f, 0)?;
    cursor = next_cursor;
    let size = size_opt.ok_or(())?;
    if cie.has_z {
        let (skip, next) = read_uleb(core, cursor)?;
        cursor = next + skip;
    }
    Ok(FdeInfo {
        start,
        end: start.saturating_add(size),
        cie,
        instr_start: cursor,
        instr_end: address + 4 + length,
    })
}

fn read_uleb(core: &ElfCore, addr: u64) -> Result<(u64, u64), ()> {
    let mut res = 0u64;
    let mut shift = 0u32;
    for i in 0..10u64 {
        let b = core.read_virt(addr + i, 1).ok_or(())?[0];
        res |= ((b & 0x7f) as u64) << shift;
        shift += 7;
        if b < 0x80 {
            return Ok((res, addr + i + 1));
        }
    }
    Err(())
}

fn read_sleb(core: &ElfCore, addr: u64) -> Result<(i64, u64), ()> {
    let (uval, end) = read_uleb(core, addr)?;
    let bits = 7 * (end - addr) as u32;
    let mut val = uval as i64;
    if bits < 64 && (uval & (1u64 << (bits - 1))) != 0 {
        val -= 1i64 << bits;
    }
    Ok((val, end))
}

fn decode_encoded(
    core: &ElfCore,
    addr: u64,
    encoding: u8,
    datarel: u64,
) -> Result<(Option<u64>, u64), ()> {
    if encoding == 0xff {
        return Ok((None, addr));
    }
    let form = encoding & 0x0f;
    let app = encoding & 0x70;
    let (raw_val, size): (i64, u64) = match form {
        0x00 | 0x04 => (core.read_u64(addr).ok_or(())? as i64, 8),
        0x01 => {
            let (v, next) = read_uleb(core, addr)?;
            (v as i64, next - addr)
        }
        0x03 => (core.read_u32(addr).ok_or(())? as i64, 4),
        0x09 => {
            let (v, next) = read_sleb(core, addr)?;
            (v, next - addr)
        }
        0x0b => ((core.read_u32(addr).ok_or(())? as i32) as i64, 4),
        0x0c => (core.read_u64(addr).ok_or(())? as i64, 8),
        _ => return Err(()),
    };
    let val = match app {
        0x00 => raw_val as u64,
        0x10 => (addr as i64).wrapping_add(raw_val) as u64,
        0x30 => (datarel as i64).wrapping_add(raw_val) as u64,
        _ => return Err(()),
    };
    Ok((Some(val), addr + size))
}

#[derive(Debug, Clone, Copy)]
enum CfiRule {
    Offset(i64),
    ValOffset(i64),
    Register(u16),
    Undefined,
    Same,
    Expression(u64, u64),
    ValExpression(u64, u64),
}

#[derive(Debug, Clone)]
struct CfiState {
    cfa_is_expr: bool,
    cfa_expr_start: u64,
    cfa_expr_end: u64,
    cfa_reg: u16,
    cfa_off: i64,
    rules: HashMap<u16, CfiRule>,
}

#[allow(clippy::too_many_arguments)]
fn run_cfi_program(
    core: &ElfCore,
    start: u64,
    end: u64,
    mut location: u64,
    limit: u64,
    is_fde: bool,
    cie: &CieInfo,
    state: &mut CfiState,
    initial: &HashMap<u16, CfiRule>,
    stack: &mut Vec<CfiState>,
) -> Result<(), ()> {
    let mut cursor = start;
    while cursor < end {
        let op = core.read_virt(cursor, 1).ok_or(())?[0];
        cursor += 1;
        let high = op & 0xc0;
        let low = (op & 0x3f) as u16;
        if high == 0x40 {
            location = location.saturating_add((low as u64) * cie.code_align);
            if is_fde && location > limit {
                return Ok(());
            }
        } else if high == 0x80 {
            let (off, next) = read_uleb(core, cursor)?;
            cursor = next;
            state
                .rules
                .insert(low, CfiRule::Offset((off as i64) * cie.data_align));
        } else if high == 0xc0 {
            if let Some(init_rule) = initial.get(&low) {
                state.rules.insert(low, *init_rule);
            } else {
                state.rules.remove(&low);
            }
        } else {
            match op {
                0x00 => {}
                0x02 => {
                    let v = core.read_virt(cursor, 1).ok_or(())?[0] as u64;
                    cursor += 1;
                    location = location.saturating_add(v * cie.code_align);
                    if is_fde && location > limit {
                        return Ok(());
                    }
                }
                0x03 => {
                    let raw = core.read_virt(cursor, 2).ok_or(())?;
                    cursor += 2;
                    let v = u16::from_le_bytes(raw.try_into().unwrap()) as u64;
                    location = location.saturating_add(v * cie.code_align);
                    if is_fde && location > limit {
                        return Ok(());
                    }
                }
                0x04 => {
                    let v = core.read_u32(cursor).ok_or(())? as u64;
                    cursor += 4;
                    location = location.saturating_add(v * cie.code_align);
                    if is_fde && location > limit {
                        return Ok(());
                    }
                }
                0x05 => {
                    let (reg, n1) = read_uleb(core, cursor)?;
                    let (val, n2) = read_uleb(core, n1)?;
                    cursor = n2;
                    state
                        .rules
                        .insert(reg as u16, CfiRule::Offset((val as i64) * cie.data_align));
                }
                0x11 => {
                    let (reg, n1) = read_uleb(core, cursor)?;
                    let (val, n2) = read_sleb(core, n1)?;
                    cursor = n2;
                    state
                        .rules
                        .insert(reg as u16, CfiRule::Offset(val * cie.data_align));
                }
                0x06 => {
                    let (reg, next) = read_uleb(core, cursor)?;
                    cursor = next;
                    state.rules.remove(&(reg as u16));
                }
                0x07 | 0x08 => {
                    let (reg, next) = read_uleb(core, cursor)?;
                    cursor = next;
                    state.rules.insert(
                        reg as u16,
                        if op == 0x07 {
                            CfiRule::Undefined
                        } else {
                            CfiRule::Same
                        },
                    );
                }
                0x09 => {
                    let (reg, n1) = read_uleb(core, cursor)?;
                    let (other, n2) = read_uleb(core, n1)?;
                    cursor = n2;
                    state
                        .rules
                        .insert(reg as u16, CfiRule::Register(other as u16));
                }
                0x0a => stack.push(state.clone()),
                0x0b => *state = stack.pop().ok_or(())?,
                0x0c | 0x12 => {
                    let (reg, n1) = read_uleb(core, cursor)?;
                    let (val, n2) = if op == 0x0c {
                        let (u, n) = read_uleb(core, n1)?;
                        (u as i64, n)
                    } else {
                        let (s, n) = read_sleb(core, n1)?;
                        (s * cie.data_align, n)
                    };
                    cursor = n2;
                    state.cfa_is_expr = false;
                    state.cfa_reg = reg as u16;
                    state.cfa_off = val;
                }
                0x0d => {
                    let (reg, next) = read_uleb(core, cursor)?;
                    cursor = next;
                    state.cfa_is_expr = false;
                    state.cfa_reg = reg as u16;
                }
                0x0e | 0x13 => {
                    let (val, next) = if op == 0x0e {
                        let (u, n) = read_uleb(core, cursor)?;
                        (u as i64, n)
                    } else {
                        let (s, n) = read_sleb(core, cursor)?;
                        (s * cie.data_align, n)
                    };
                    cursor = next;
                    state.cfa_is_expr = false;
                    state.cfa_off = val;
                }
                0x0f | 0x10 | 0x16 => {
                    let mut reg_id = 0u16;
                    if op != 0x0f {
                        let (r, next) = read_uleb(core, cursor)?;
                        reg_id = r as u16;
                        cursor = next;
                    }
                    let (sz, next) = read_uleb(core, cursor)?;
                    let expr_start = next;
                    let expr_end = next.saturating_add(sz);
                    cursor = expr_end;
                    if op == 0x0f {
                        state.cfa_is_expr = true;
                        state.cfa_expr_start = expr_start;
                        state.cfa_expr_end = expr_end;
                    } else if op == 0x16 {
                        state
                            .rules
                            .insert(reg_id, CfiRule::ValExpression(expr_start, expr_end));
                    } else {
                        state
                            .rules
                            .insert(reg_id, CfiRule::Expression(expr_start, expr_end));
                    }
                }
                0x14 | 0x15 => {
                    let (reg, n1) = read_uleb(core, cursor)?;
                    let (val, n2) = if op == 0x14 {
                        let (u, n) = read_uleb(core, n1)?;
                        (u as i64 * cie.data_align, n)
                    } else {
                        let (s, n) = read_sleb(core, n1)?;
                        (s * cie.data_align, n)
                    };
                    cursor = n2;
                    state.rules.insert(reg as u16, CfiRule::ValOffset(val));
                }
                0x2e => {
                    let (_, next) = read_uleb(core, cursor)?;
                    cursor = next;
                }
                0x2f => {
                    let (reg, n1) = read_uleb(core, cursor)?;
                    let (val, n2) = read_uleb(core, n1)?;
                    cursor = n2;
                    state
                        .rules
                        .insert(reg as u16, CfiRule::Offset(-(val as i64) * cie.data_align));
                }
                _ => return Err(()),
            }
        }
    }
    Ok(())
}

type CfiRegsSnapshot = ([u64; 17], u32);
type CfiStepResult = (Option<CfiRegsSnapshot>, u64);

fn eval_dwarf_expr(
    core: &ElfCore,
    start: u64,
    end: u64,
    regs: &[u64; 17],
    valid_mask: u32,
    initial_stack: Option<u64>,
) -> Option<u64> {
    if end <= start || end - start > 1024 {
        return None;
    }
    let bytes = core.read_virt(start, (end - start) as usize)?;
    let mut stack: Vec<u64> = Vec::with_capacity(8);
    if let Some(init) = initial_stack {
        stack.push(init);
    }
    let mut i = 0usize;
    let read_uleb_slice = |b: &[u8], p: &mut usize| -> Option<u64> {
        let mut res = 0u64;
        let mut shift = 0u32;
        for _ in 0..10 {
            let byte = *b.get(*p)?;
            *p += 1;
            if shift < 64 {
                res |= ((byte & 0x7f) as u64) << shift;
            }
            shift += 7;
            if byte < 0x80 {
                return Some(res);
            }
        }
        None
    };
    let read_sleb_slice = |b: &[u8], p: &mut usize| -> Option<i64> {
        let mut res = 0i64;
        let mut shift = 0u32;
        for _ in 0..10 {
            let byte = *b.get(*p)?;
            *p += 1;
            if shift < 64 {
                res |= ((byte & 0x7f) as i64) << shift;
            }
            shift += 7;
            if byte < 0x80 {
                if shift < 64 && (byte & 0x40) != 0 {
                    res |= !0i64 << shift;
                }
                return Some(res);
            }
        }
        None
    };

    while i < bytes.len() {
        let op = bytes[i];
        i += 1;
        match op {
            0x06 => {
                // DW_OP_deref
                let addr = stack.pop()?;
                stack.push(core.read_u64(addr)?);
            }
            0x08 => {
                let v = *bytes.get(i)? as u64;
                i += 1;
                stack.push(v);
            }
            0x09 => {
                let v = *bytes.get(i)? as i8 as i64 as u64;
                i += 1;
                stack.push(v);
            }
            0x0a => {
                let s = bytes.get(i..i + 2)?;
                i += 2;
                stack.push(u16::from_le_bytes(s.try_into().ok()?) as u64);
            }
            0x0b => {
                let s = bytes.get(i..i + 2)?;
                i += 2;
                stack.push(i16::from_le_bytes(s.try_into().ok()?) as i64 as u64);
            }
            0x0c => {
                let s = bytes.get(i..i + 4)?;
                i += 4;
                stack.push(u32::from_le_bytes(s.try_into().ok()?) as u64);
            }
            0x0d => {
                let s = bytes.get(i..i + 4)?;
                i += 4;
                stack.push(i32::from_le_bytes(s.try_into().ok()?) as i64 as u64);
            }
            0x10 => {
                stack.push(read_uleb_slice(&bytes, &mut i)?);
            }
            0x11 => {
                stack.push(read_sleb_slice(&bytes, &mut i)? as u64);
            }
            0x12 => {
                let a = stack.pop()?;
                stack.push(a);
                stack.push(a);
            }
            0x13 => {
                let _ = stack.pop()?;
            }
            0x1a => {
                let a = stack.pop()?;
                let b = stack.pop()?;
                stack.push(b & a);
            }
            0x1c => {
                let a = stack.pop()?;
                let b = stack.pop()?;
                stack.push(b.wrapping_sub(a));
            }
            0x1e => {
                let a = stack.pop()?;
                let b = stack.pop()?;
                stack.push(b.wrapping_mul(a));
            }
            0x21 => {
                let a = stack.pop()?;
                let b = stack.pop()?;
                stack.push(b | a);
            }
            0x22 => {
                let a = stack.pop()?;
                let b = stack.pop()?;
                stack.push(b.wrapping_add(a));
            }
            0x23 => {
                let off = read_uleb_slice(&bytes, &mut i)?;
                let a = stack.pop()?;
                stack.push(a.wrapping_add(off));
            }
            0x24 => {
                let sh = (stack.pop()? & 63) as u32;
                let v = stack.pop()?;
                stack.push(v.wrapping_shl(sh));
            }
            0x27 => {
                let a = stack.pop()?;
                let b = stack.pop()?;
                stack.push(b ^ a);
            }
            0x30..=0x4f => {
                stack.push((op - 0x30) as u64);
            }
            0x70..=0x8f => {
                let r = (op - 0x70) as usize;
                let off = read_sleb_slice(&bytes, &mut i)?;
                if r >= 17 || (valid_mask & (1 << r)) == 0 {
                    return None;
                }
                stack.push((regs[r] as i64).wrapping_add(off) as u64);
            }
            0x92 => {
                let r = read_uleb_slice(&bytes, &mut i)? as usize;
                let off = read_sleb_slice(&bytes, &mut i)?;
                if r >= 17 || (valid_mask & (1 << r)) == 0 {
                    return None;
                }
                stack.push((regs[r] as i64).wrapping_add(off) as u64);
            }
            0x96 => {}
            _ => return None,
        }
    }
    stack.pop()
}

fn step_cfi(
    core: &ElfCore,
    fde: &FdeInfo,
    regs: &[u64; 17],
    valid_mask: u32,
    pc: u64,
) -> Result<CfiStepResult, ()> {
    let mut state = CfiState {
        cfa_is_expr: false,
        cfa_expr_start: 0,
        cfa_expr_end: 0,
        cfa_reg: DWARF_RSP,
        cfa_off: 8,
        rules: HashMap::new(),
    };
    let mut stack = Vec::new();
    let empty_init = HashMap::new();
    run_cfi_program(
        core,
        fde.cie.instr_start,
        fde.cie.instr_end,
        fde.start,
        pc,
        false,
        &fde.cie,
        &mut state,
        &empty_init,
        &mut stack,
    )?;
    let initial = state.rules.clone();
    run_cfi_program(
        core,
        fde.instr_start,
        fde.instr_end,
        fde.start,
        pc,
        true,
        &fde.cie,
        &mut state,
        &initial,
        &mut stack,
    )?;
    let cfa = if state.cfa_is_expr {
        eval_dwarf_expr(
            core,
            state.cfa_expr_start,
            state.cfa_expr_end,
            regs,
            valid_mask,
            None,
        )
        .ok_or(())?
    } else {
        if state.cfa_reg as usize >= 17 || (valid_mask & (1 << state.cfa_reg)) == 0 {
            return Err(());
        }
        let base = regs[state.cfa_reg as usize];
        (base as i64).wrapping_add(state.cfa_off) as u64
    };
    let mut caller = [0u64; 17];
    let mut caller_mask = 0u32;
    for r in [3u16, 6, 12, 13, 14, 15] {
        if (valid_mask & (1 << r)) != 0 {
            caller[r as usize] = regs[r as usize];
            caller_mask |= 1 << r;
        }
    }
    let ra_idx = fde.cie.ra_reg;
    for (&reg, &rule) in &state.rules {
        let slot = if reg == ra_idx { DWARF_RA } else { reg };
        if slot as usize >= 17 {
            continue;
        }
        match rule {
            CfiRule::Offset(off) => {
                if let Some(saved) = core.read_u64((cfa as i64).wrapping_add(off) as u64) {
                    caller[slot as usize] = saved;
                    caller_mask |= 1 << slot;
                } else if slot == DWARF_RA {
                    return Err(());
                } else {
                    caller_mask &= !(1 << slot);
                }
            }
            CfiRule::ValOffset(off) => {
                caller[slot as usize] = (cfa as i64).wrapping_add(off) as u64;
                caller_mask |= 1 << slot;
            }
            CfiRule::Register(other) => {
                if (other as usize) < 17 && (valid_mask & (1 << other)) != 0 {
                    caller[slot as usize] = regs[other as usize];
                    caller_mask |= 1 << slot;
                }
            }
            CfiRule::Expression(es, ee) => {
                if let Some(addr) = eval_dwarf_expr(core, es, ee, regs, valid_mask, Some(cfa)) {
                    if let Some(saved) = core.read_u64(addr) {
                        caller[slot as usize] = saved;
                        caller_mask |= 1 << slot;
                    } else {
                        caller_mask &= !(1 << slot);
                    }
                } else {
                    caller_mask &= !(1 << slot);
                }
            }
            CfiRule::ValExpression(es, ee) => {
                if let Some(val) = eval_dwarf_expr(core, es, ee, regs, valid_mask, Some(cfa)) {
                    caller[slot as usize] = val;
                    caller_mask |= 1 << slot;
                } else {
                    caller_mask &= !(1 << slot);
                }
            }
            CfiRule::Undefined => {
                caller_mask &= !(1 << slot);
            }
            CfiRule::Same => {
                if (valid_mask & (1 << slot)) != 0 {
                    caller[slot as usize] = regs[slot as usize];
                    caller_mask |= 1 << slot;
                }
            }
        }
    }
    if (caller_mask & (1 << DWARF_RA)) == 0
        || matches!(state.rules.get(&ra_idx), Some(CfiRule::Undefined))
    {
        return Ok((None, cfa));
    }
    caller[DWARF_RSP as usize] = cfa;
    caller_mask |= 1 << DWARF_RSP;
    Ok((Some((caller, caller_mask)), cfa))
}
