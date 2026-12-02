//! x86-64 machine-code disassembly, CFG construction, SysV/Rust lifting, and pseudocode rendering.

use iced_x86::{
    Decoder, DecoderOptions, FlowControl, Formatter, Instruction, InstructionInfoFactory,
    IntelFormatter, Mnemonic, OpAccess, OpKind, Register,
};
use rayon::prelude::*;
use rrudrok_core::elf_core::ElfCore;
use rrudrok_core::elf_image::{demangle_symbol, ElfAnalysisContext, SymbolInfo};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

pub use crate::call_evidence::{CallArgument, CallArgumentSource, CallEvidence};
pub use crate::call_inputs::InputUse;

pub const MAX_PSEUDOCODE_INSTRUCTIONS: usize = 4000;
pub const MAX_INLINE_EXPR_LEN: usize = 256;
pub const MAX_FUNCTION_SPAN: usize = 256 << 10;
pub const MAX_DECODED_FUNCTIONS: usize = 8000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecodedInsn {
    pub pc: String,
    pub raw: String,
    pub size: usize,
    pub mnemonic: String,
    pub op_str: String,
    pub target: Option<String>,
    pub target_name: Option<String>,
    pub file_offset: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CfgBlock {
    pub start: String,
    pub end: String,
    pub instructions: usize,
    pub terminator: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CfgEdge {
    pub source: String,
    pub target: Option<String>,
    pub kind: String,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CallSite {
    pub pc: String,
    pub caller: String,
    pub target: Option<String>,
    pub target_name: Option<String>,
    pub args: Vec<String>,
    pub tail: bool,
    #[serde(flatten)]
    pub evidence: CallEvidence,
    #[serde(skip)]
    pub(crate) input_candidates: Vec<CallArgument>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiteralRef {
    pub pc: String,
    pub address: String,
    pub kind: String,
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PseudocodeOutput {
    pub text: String,
    pub line_map: Vec<serde_json::Value>,
    pub mode: String,
    pub complete: bool,
    pub issues: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RuntimeDialect {
    NativeC,
    NativeCpp,
    Rust,
    Go,
}

impl RuntimeDialect {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NativeC => "c",
            Self::NativeCpp => "c++",
            Self::Rust => "rust",
            Self::Go => "go",
        }
    }
}

use crate::code_idioms::{
    analyze_function_abi, annotate_c_arg, format_c_member_deref, lookup_c_prototype,
    replace_identifier, DialectTag, InferredAbi,
};
pub use crate::code_idioms::{GoFuncSig, NativeCodeContext, VtableMethodMap};

#[derive(Debug, Clone, Default)]
pub struct GoCodeContext {
    pub types_by_addr: HashMap<u64, (String, String)>,
    pub globals_by_addr: HashMap<u64, String>,
    pub struct_fields: HashMap<String, Vec<(u64, String, String)>>,
    pub func_source_locs: HashMap<u64, (String, u32)>,
    pub func_signatures: HashMap<u64, GoFuncSig>,
    pub live_globals: HashMap<u64, String>,
}

#[derive(Debug, Clone)]
pub struct ReconstructedFunction {
    pub start: u64,
    pub end: u64,
    pub name: Option<String>,
    pub display_name: String,
    pub name_source: String,
    pub module: Option<String>,
    pub module_path: Option<String>,
    pub source_file: Option<String>,
    pub source_line: Option<u32>,
    pub dialect: Option<String>,
    pub boundary: String,
    pub reasons: Vec<String>,
    pub instructions: Vec<DecodedInsn>,
    pub disassembly_text: String,
    pub blocks: Vec<CfgBlock>,
    pub edges: Vec<CfgEdge>,
    pub calls: Vec<CallSite>,
    pub pseudocode: Option<PseudocodeOutput>,
    pub rust_view: Option<crate::rust_view::RustView>,
    pub literals: Vec<LiteralRef>,
    pub gaps: Vec<serde_json::Value>,
    pub complete: bool,
    pub cfg_closed: bool,
    pub issues: Vec<String>,
    pub fragments: Vec<(u64, Option<u64>, Vec<u8>)>,
}

#[derive(Debug, Clone)]
pub struct CodeReport {
    pub status: String,
    pub functions: Vec<ReconstructedFunction>,
    pub all_calls: Vec<CallSite>,
    pub issues: Vec<String>,
}

/// Pure-Rust SHA-1 implementation for relocation-masked std function fingerprinting.
fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = data.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, &val) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&val.to_be_bytes());
    }
    out
}

pub fn masked_function_signature(code: &[u8]) -> Option<String> {
    if code.len() < 24 {
        return None;
    }
    let mut data = code.to_vec();
    let n = data.len();
    let mut i = 0usize;
    while i < n {
        let b = data[i];
        if (b == 0xE8 || b == 0xE9) && i + 5 <= n {
            data[i + 1..i + 5].fill(0);
            i += 5;
            continue;
        }
        if b == 0x0F && i + 6 <= n && (0x80..=0x8F).contains(&data[i + 1]) {
            data[i + 2..i + 6].fill(0);
            i += 6;
            continue;
        }
        if i + 6 <= n
            && (data[i + 1] & 0xC7) == 0x05
            && matches!(
                b,
                0x8D | 0x8B
                    | 0x89
                    | 0x3B
                    | 0x39
                    | 0x03
                    | 0x2B
                    | 0x33
                    | 0x23
                    | 0x0B
                    | 0x85
                    | 0x87
                    | 0xFF
                    | 0x80
                    | 0x81
                    | 0x83
                    | 0xC7
                    | 0xC6
                    | 0x10
                    | 0x11
                    | 0x28
                    | 0x29
                    | 0x6F
                    | 0x7F
            )
        {
            data[i + 2..i + 6].fill(0);
            i += 6;
            continue;
        }
        i += 1;
    }
    let mut input = Vec::with_capacity(4 + data.len());
    input.extend_from_slice(&(code.len() as u32).to_le_bytes());
    input.extend_from_slice(&data);
    let digest = sha1_digest(&input);
    Some(hex::encode(&digest[..10]))
}

pub fn enrich_rust_signatures(
    ctx: &mut ElfAnalysisContext,
    core: &ElfCore,
    signatures: &HashMap<String, String>,
) {
    if signatures.is_empty() {
        return;
    }
    let mut newly_named: Vec<(u64, u64, String, String)> = Vec::new();
    for (start, end, name, path) in &mut ctx.functions {
        if !name.starts_with("sub_") || *end <= *start || (*end - *start) > (1 << 20) {
            continue;
        }
        if let Some(code) = core.read_virt(*start, (*end - *start) as usize) {
            if let Some(sig) = masked_function_signature(&code) {
                if let Some(resolved) = signatures.get(&sig) {
                    *name = resolved.clone();
                    newly_named.push((*start, *end, resolved.clone(), path.clone()));
                }
            }
        }
    }
    for (start, end, name, path) in newly_named {
        ctx.symbols_by_addr
            .entry(start)
            .and_modify(|sym| {
                sym.name = name.clone();
                if sym.size == 0 {
                    sym.size = end.saturating_sub(start);
                }
            })
            .or_insert_with(|| SymbolInfo {
                addr: start,
                size: end.saturating_sub(start),
                raw_name: name.clone(),
                name,
                image_path: path,
                is_plt: false,
                is_func: true,
            });
    }
}

// A Rust process may contain libc/loader frames. Do not switch those modules'
// output merely because the main executable was identified as Rust.
fn rust_output_for_function(
    rust_target: bool,
    main_image: &str,
    image: &str,
    name: &str,
    ctx: &ElfAnalysisContext,
    start: u64,
) -> bool {
    if !rust_target || ctx.symbols_by_addr.get(&start).is_some_and(|s| s.is_plt) {
        return false;
    }
    if !main_image.is_empty() && clean_image_path(image) == main_image {
        return true;
    }
    // Frame lookup returns a display name; use the original symbol for language detection.
    let name = ctx
        .symbols_by_addr
        .get(&start)
        .map(|symbol| symbol.raw_name.as_str())
        .unwrap_or(name);
    let rust_symbol = name.starts_with("_R")
        || (name.starts_with("_ZN") && name.contains("17h") && name.ends_with('E'));
    rust_symbol && rustc_demangle::try_demangle(name).is_ok()
}

pub fn reconstruct_code(
    core: &ElfCore,
    ctx: &ElfAnalysisContext,
    rust_abi: bool,
    extra_seed_pcs: &[u64],
) -> CodeReport {
    let dialect = if rust_abi {
        RuntimeDialect::Rust
    } else {
        RuntimeDialect::NativeC
    };
    reconstruct_code_with_dialect(core, ctx, dialect, None, extra_seed_pcs, None)
}

pub fn reconstruct_code_scoped(
    core: &ElfCore,
    ctx: &ElfAnalysisContext,
    rust_abi: bool,
    extra_seed_pcs: &[u64],
    selected_starts: Option<&HashSet<u64>>,
) -> CodeReport {
    let dialect = if rust_abi {
        RuntimeDialect::Rust
    } else {
        RuntimeDialect::NativeC
    };
    reconstruct_code_with_dialect(core, ctx, dialect, None, extra_seed_pcs, selected_starts)
}

pub fn reconstruct_code_with_dialect(
    core: &ElfCore,
    ctx: &ElfAnalysisContext,
    dialect: RuntimeDialect,
    go_ctx: Option<&GoCodeContext>,
    extra_seed_pcs: &[u64],
    selected_starts: Option<&HashSet<u64>>,
) -> CodeReport {
    reconstruct_code_with_full_context(
        core,
        ctx,
        dialect,
        go_ctx,
        None,
        extra_seed_pcs,
        selected_starts,
    )
}

pub fn reconstruct_code_with_full_context(
    core: &ElfCore,
    ctx: &ElfAnalysisContext,
    dialect: RuntimeDialect,
    go_ctx: Option<&GoCodeContext>,
    native_ctx: Option<&NativeCodeContext>,
    extra_seed_pcs: &[u64],
    selected_starts: Option<&HashSet<u64>>,
) -> CodeReport {
    let mut report = reconstruct_code_batch(
        core,
        ctx,
        dialect,
        go_ctx,
        native_ctx,
        extra_seed_pcs,
        selected_starts,
    );
    crate::call_inputs::resolve(&mut report);
    report
}

// Rust can recover another batch after seeing the direct targets of the first.
pub(crate) fn reconstruct_code_batch(
    core: &ElfCore,
    ctx: &ElfAnalysisContext,
    dialect: RuntimeDialect,
    go_ctx: Option<&GoCodeContext>,
    native_ctx: Option<&NativeCodeContext>,
    extra_seed_pcs: &[u64],
    selected_starts: Option<&HashSet<u64>>,
) -> CodeReport {
    let main_path = core.main_image_path().unwrap_or("");
    let main_base = main_path.strip_suffix(" (deleted)").unwrap_or(main_path);
    let rust_abi = dialect == RuntimeDialect::Rust;

    let mut worklist: Vec<(u64, u64, String, String, String, String)> = Vec::new();
    let mut seen_starts: HashSet<u64> = HashSet::new();

    // 1. Prioritize functions from the main executable image.
    for &(start, end, ref raw_name, ref img_path) in &ctx.functions {
        if end <= start || seen_starts.contains(&start) {
            continue;
        }
        let img_clean = img_path.strip_suffix(" (deleted)").unwrap_or(img_path);
        let is_main = !main_base.is_empty() && img_clean == main_base;
        if is_main {
            seen_starts.insert(start);
            let name_source = if raw_name.starts_with("sub_") {
                "eh_frame"
            } else if dialect == RuntimeDialect::Rust
                && ctx
                    .symbols_by_addr
                    .get(&start)
                    .map(|s| !s.is_plt)
                    .unwrap_or(false)
            {
                "signature_or_dynsym"
            } else {
                "dynsym"
            };
            worklist.push((
                start,
                end,
                raw_name.clone(),
                img_path.clone(),
                "eh_frame_or_sym".to_string(),
                name_source.to_string(),
            ));
        }
    }

    // 2. Include shared library / frame-hit functions up to total budget.
    for &pc in extra_seed_pcs {
        if let Some((name, Some(start), img)) = ctx.resolve_address(pc) {
            if seen_starts.contains(&start) {
                continue;
            }
            if let Some((_, f_end, _, _)) = ctx.functions.iter().find(|f| f.0 == start) {
                if *f_end > start {
                    seen_starts.insert(start);
                    worklist.push((
                        start,
                        *f_end,
                        name,
                        img.to_string(),
                        "frame_target".to_string(),
                        "dynsym".to_string(),
                    ));
                }
            }
        }
    }

    // Only walk all functions across modules if the main executable image yielded zero
    // functions (avoids reconstructing thousands of unrelated libc/libstdc++ routines).
    if worklist.is_empty() {
        for &(start, end, ref raw_name, ref img_path) in &ctx.functions {
            if worklist.len() >= MAX_DECODED_FUNCTIONS {
                break;
            }
            if end <= start || seen_starts.contains(&start) {
                continue;
            }
            seen_starts.insert(start);
            let name_source = if raw_name.starts_with("sub_") {
                "eh_frame"
            } else {
                "dynsym"
            };
            worklist.push((
                start,
                end,
                raw_name.clone(),
                img_path.clone(),
                "eh_frame_or_sym".to_string(),
                name_source.to_string(),
            ));
        }
    }

    // 3. Fallback call-following discovery for main images lacking FDEs (e.g., static musl).
    if worklist.len() < 4 {
        let mut fallback_ctx = ElfAnalysisContext {
            images: ctx.images.clone(),
            symbols_by_addr: ctx.symbols_by_addr.clone(),
            got_slots: ctx.got_slots.clone(),
            functions: ctx.functions.clone(),
            object_symbols: ctx.object_symbols.clone(),
            dwarf_index: ctx.dwarf_index.clone(),
        };
        discover_eh_less_functions(core, &mut fallback_ctx);
        for &(fs, fe, ref raw_name, ref img_path) in &fallback_ctx.functions {
            if worklist.len() >= MAX_DECODED_FUNCTIONS || seen_starts.contains(&fs) {
                continue;
            }
            if ctx.functions.iter().any(|&(s, e, _, _)| s <= fs && fs < e) {
                continue;
            }
            seen_starts.insert(fs);
            worklist.push((
                fs,
                fe,
                raw_name.clone(),
                img_path.clone(),
                "call_discovery".to_string(),
                if raw_name.starts_with("sub_") {
                    "none".to_string()
                } else {
                    "dynsym".to_string()
                },
            ));
        }
    }

    if let Some(selected) = selected_starts {
        if rust_abi {
            // Rust's explicit scope can include otherwise undiscovered shared-library ranges.
            let mut present: HashSet<_> = worklist.iter().map(|f| f.0).collect();
            for (start, end, name, path) in &ctx.functions {
                if selected.contains(start) && end > start && present.insert(*start) {
                    worklist.push((
                        *start,
                        *end,
                        name.clone(),
                        path.clone(),
                        "selected_range".into(),
                        if name.starts_with("sub_") {
                            "eh_frame"
                        } else {
                            "dynsym"
                        }
                        .into(),
                    ));
                }
            }
        }
        worklist.retain(|f| selected.contains(&f.0));
    }
    worklist.truncate(MAX_DECODED_FUNCTIONS);

    let process_main = (dialect != RuntimeDialect::Go)
        .then(|| crate::call_evidence::prove_process_main(core, ctx))
        .flatten();
    let mut functions: Vec<ReconstructedFunction> = worklist
        .par_iter()
        .map(|(start, end, raw_name, img_path, boundary, name_source)| {
            reconstruct_one(
                core,
                ctx,
                *start,
                *end,
                raw_name,
                img_path,
                main_base,
                boundary,
                name_source,
                dialect,
                go_ctx,
                native_ctx,
                rust_output_for_function(rust_abi, main_base, img_path, raw_name, ctx, *start),
                process_main.as_ref(),
            )
        })
        .collect();

    functions.sort_by_key(|f| f.start);

    let mut issues = Vec::new();
    if functions.is_empty() {
        issues.push("no functions reconstructed from executable images".to_string());
    }
    let status = if functions.is_empty() {
        "partial".to_string()
    } else if issues.is_empty() && functions.iter().all(|f| f.complete) {
        "complete".to_string()
    } else {
        "partial".to_string()
    };

    CodeReport {
        status,
        functions,
        all_calls: Vec::new(),
        issues,
    }
}

fn clean_image_path(p: &str) -> &str {
    p.strip_suffix(" (deleted)").unwrap_or(p)
}

/// Discover functions in executable segments that lack `.eh_frame` FDEs (e.g., static musl
/// `busybox` / `pause` or stripped binaries) using ELF entrypoints, `.rodata` code pointers,
/// direct `CALL` targets, and post-terminator prologue scanning.
pub fn discover_eh_less_functions(core: &ElfCore, ctx: &mut ElfAnalysisContext) {
    let main_path = core.main_image_path().unwrap_or("");
    let main_clean = clean_image_path(main_path);
    let at_entry = core.auxv_value(9);

    let mut exec_segs: Vec<(u64, u64, String)> = core
        .mappings
        .iter()
        .filter(|m| m.is_executable() && m.is_readable() && !m.path.starts_with('['))
        .map(|m| (m.start, m.end, m.path.clone()))
        .collect();
    // Prioritize the main executable segment first.
    exec_segs.sort_by_key(|s| {
        let is_main = (!main_clean.is_empty() && clean_image_path(&s.2) == main_clean)
            || at_entry.map(|e| e >= s.0 && e < s.1).unwrap_or(false);
        if is_main {
            (0u8, s.0)
        } else {
            (1u8, s.0)
        }
    });

    let mut added = false;
    for (seg_start, seg_end, seg_path) in exec_segs {
        let existing_in_seg = ctx
            .functions
            .iter()
            .filter(|&&(fs, _, _, _)| {
                fs >= seg_start
                    && fs < seg_end
                    && !ctx.symbols_by_addr.get(&fs).is_some_and(|s| s.is_plt)
            })
            .count();
        // Binaries/libs with `.eh_frame` FDEs or dense symbol tables already have >= 32 real entries.
        if existing_in_seg >= 32 {
            continue;
        }
        let seg_clean = clean_image_path(&seg_path);
        let span = (seg_end.saturating_sub(seg_start)).min(4 << 20);
        if span < 16 {
            continue;
        }

        let mut targets: BTreeSet<u64> = BTreeSet::new();

        // 1. Seed AT_ENTRY, ELF e_entry, thread RIPs, and existing dynamic/local symbols.
        if let Some(entry) = at_entry {
            if entry >= seg_start && entry < seg_end {
                targets.insert(entry);
            }
        }
        for pr in &core.prstatus {
            if pr.rip >= seg_start && pr.rip < seg_end {
                targets.insert(pr.rip);
            }
        }
        for (&sym_addr, sym) in &ctx.symbols_by_addr {
            if sym_addr >= seg_start && sym_addr < seg_end && !sym.is_plt {
                targets.insert(sym_addr);
            }
        }
        for &(fs, _, _, _) in &ctx.functions {
            if fs >= seg_start && fs < seg_end {
                targets.insert(fs);
            }
        }

        // Check lowest mapping for this image to extract e_entry if ELF header is resident.
        let mut elf_hdr_skip = 0u64;
        if let Some(base_map) = core
            .mappings
            .iter()
            .filter(|m| {
                m.is_readable() && !seg_clean.is_empty() && clean_image_path(&m.path) == seg_clean
            })
            .min_by_key(|m| m.start)
        {
            if let Some(hdr) = core.read_virt(base_map.start, 64) {
                if hdr.starts_with(b"\x7fELF") && hdr.len() >= 64 {
                    let e_type = u16::from_le_bytes([hdr[16], hdr[17]]);
                    let e_entry_raw = u64::from_le_bytes(hdr[24..32].try_into().unwrap());
                    let entry = if e_type == 3 {
                        base_map.start.wrapping_add(e_entry_raw)
                    } else {
                        e_entry_raw
                    };
                    if entry >= seg_start && entry < seg_end {
                        targets.insert(entry);
                    }
                    if base_map.start == seg_start {
                        let e_phoff = u64::from_le_bytes(hdr[32..40].try_into().unwrap());
                        let e_phentsize = u16::from_le_bytes([hdr[54], hdr[55]]) as u64;
                        let e_phnum = u16::from_le_bytes([hdr[56], hdr[57]]) as u64;
                        elf_hdr_skip = e_phoff.saturating_add(e_phentsize * e_phnum).min(4096);
                    }
                }
            }
        }

        // 2. Scan readable data mappings of the same binary for function pointer tables (e.g. busybox applets).
        if !seg_clean.is_empty() {
            for dm in &core.mappings {
                if dm.is_executable()
                    || !dm.is_readable()
                    || clean_image_path(&dm.path) != seg_clean
                {
                    continue;
                }
                let dspan = (dm.end.saturating_sub(dm.start)).min(2 << 20) as usize;
                let Some(dbytes) = core.read_virt(dm.start, dspan) else {
                    continue;
                };
                for chunk in dbytes.chunks_exact(8) {
                    let ptr = u64::from_le_bytes(chunk.try_into().unwrap());
                    if ptr < seg_start.saturating_add(elf_hdr_skip) || ptr >= seg_start + span {
                        continue;
                    }
                    if let Some(probe) = core.read_virt(ptr, 16) {
                        if looks_like_x64_prologue(&probe, ptr) {
                            targets.insert(ptr);
                        }
                    }
                }
            }
        }

        // 3. Linear disassembly scan in page-tolerant chunks for CALL targets and post-terminator prologues.
        let scan_end = seg_start + span;
        let mut cursor = seg_start.saturating_add(elf_hdr_skip);
        let chunk_sz: u64 = 256 << 10;
        while cursor < scan_end {
            let cur_len = ((scan_end - cursor).min(chunk_sz)) as usize;
            if let Some(bytes) = core.read_virt(cursor, cur_len) {
                scan_chunk_for_functions(&bytes, cursor, seg_start, scan_end, &mut targets);
                cursor += cur_len as u64;
            } else {
                // Step by 4 KiB page if a chunk contains uncaptured/zero-fill holes.
                let page_end = (cursor + chunk_sz).min(scan_end);
                while cursor < page_end {
                    let plen = ((page_end - cursor).min(4096)) as usize;
                    if let Some(pbytes) = core.read_virt(cursor, plen) {
                        scan_chunk_for_functions(
                            &pbytes,
                            cursor,
                            seg_start,
                            scan_end,
                            &mut targets,
                        );
                    }
                    cursor += plen as u64;
                }
            }
        }

        if elf_hdr_skip == 0 && targets.is_empty() {
            targets.insert(seg_start);
        }

        let sorted: Vec<u64> = targets.into_iter().collect();
        for idx in 0..sorted.len() {
            let fs = sorted[idx];
            // Never split or duplicate an already known function interval.
            if ctx
                .functions
                .iter()
                .any(|&(es, ee, _, _)| es <= fs && fs < ee)
            {
                continue;
            }
            let next_bound = sorted
                .get(idx + 1)
                .copied()
                .unwrap_or(scan_end)
                .min(scan_end);
            let mut fe = next_bound.min(fs.saturating_add(MAX_FUNCTION_SPAN as u64));
            if fe <= fs {
                continue;
            }
            if let Some(body) = core.read_virt(fs, (fe - fs) as usize) {
                let mut trimmed = body.len();
                while trimmed > 16
                    && matches!(body[trimmed - 1], 0x90 | 0xcc)
                    && matches!(body[trimmed - 2], 0x90 | 0xcc | 0xc3 | 0xeb | 0xe9)
                {
                    trimmed -= 1;
                }
                fe = fs + trimmed as u64;
            }
            let name = ctx
                .symbols_by_addr
                .get(&fs)
                .map(|s| s.name.clone())
                .unwrap_or_else(|| format!("sub_{fs:x}"));
            ctx.functions.push((fs, fe, name, seg_path.clone()));
            added = true;
        }
    }

    if added {
        ctx.functions.sort_by_key(|f| f.0);
    }
}

/// Discover unnamed RIP-relative references from the main executable's `.text` into its own
/// writable data/bss ranges (excluding GOT slots, `.dynamic`, known ELF object symbols, zero slots,
/// and 8-byte self-pointers such as `__dso_handle`).
pub fn discover_main_rw_global_refs(core: &ElfCore, ctx: &ElfAnalysisContext) -> Vec<(u64, usize)> {
    let main_path = core.main_image_path().unwrap_or("");
    let main_clean = clean_image_path(main_path);
    let main_img = ctx
        .images
        .iter()
        .find(|img| !main_clean.is_empty() && clean_image_path(&img.path) == main_clean)
        .or_else(|| ctx.images.iter().find(|img| !img.path.contains(".so")));
    let Some(main_img) = main_img else {
        return Vec::new();
    };

    let mut rw_ranges: Vec<(u64, u64)> = main_img
        .load_ranges
        .iter()
        .filter(|&&(_, _, fl)| (fl & 2) != 0 && (fl & 1) == 0)
        .map(|&(s, e, _)| (s, e))
        .collect();
    rw_ranges.sort_by_key(|&(s, _)| s);
    if rw_ranges.is_empty() {
        return Vec::new();
    }

    let dyn_range = main_img.dynamic_va.map(|d| {
        let mut end = d.saturating_add(16);
        for i in 0..512u64 {
            let entry = d.saturating_add(i * 16);
            end = entry.saturating_add(16);
            if core.read_u64(entry).unwrap_or(0) == 0 {
                break;
            }
        }
        (d, end)
    });

    let mut vas: BTreeSet<u64> = BTreeSet::new();
    let mut scan_chunk = |chunk_va: u64, bytes: &[u8]| {
        let mut decoder = Decoder::with_ip(64, bytes, chunk_va, DecoderOptions::NONE);
        let mut insn = Instruction::default();
        while decoder.can_decode() {
            decoder.decode_out(&mut insn);
            if !insn.is_invalid() && insn.is_ip_rel_memory_operand() {
                let va = insn.ip_rel_memory_address();
                if rw_ranges.iter().any(|&(s, e)| va >= s && va < e)
                    && !ctx.got_slots.contains_key(&va)
                    && !dyn_range.is_some_and(|(ds, de)| va >= ds && va < de)
                    && !ctx.object_symbols.iter().any(|sym| {
                        !sym.is_tls
                            && va >= sym.addr
                            && va < sym.addr.saturating_add(sym.size.max(8))
                    })
                {
                    vas.insert(va);
                }
            }
        }
    };

    let mut remaining = 16usize * 1024 * 1024;
    let chunk_sz: u64 = 256 << 10;
    for &(xs, xe, fl) in &main_img.load_ranges {
        if (fl & 1) == 0 || xe <= xs || remaining == 0 {
            continue;
        }
        let scan_end = xs.saturating_add(xe.saturating_sub(xs).min(remaining as u64));
        remaining = remaining.saturating_sub(scan_end.saturating_sub(xs) as usize);
        let mut cursor = xs;
        while cursor < scan_end {
            let cur_len = scan_end.saturating_sub(cursor).min(chunk_sz) as usize;
            if let Some(bytes) = core.read_virt(cursor, cur_len) {
                scan_chunk(cursor, &bytes);
                cursor += cur_len as u64;
            } else {
                let page_end = (cursor + chunk_sz).min(scan_end);
                while cursor < page_end {
                    let plen = page_end.saturating_sub(cursor).min(4096) as usize;
                    if let Some(pbytes) = core.read_virt(cursor, plen) {
                        scan_chunk(cursor, &pbytes);
                    }
                    cursor += plen as u64;
                }
            }
        }
    }

    let sorted: Vec<u64> = vas.into_iter().collect();
    let mut cands: Vec<(bool, u64, usize)> = Vec::new();
    for (idx, &va) in sorted.iter().enumerate() {
        let Some(&(rs, re)) = rw_ranges.iter().find(|&&(s, e)| va >= s && va < e) else {
            continue;
        };
        let next_va = sorted
            .get(idx + 1)
            .copied()
            .filter(|&n| n < re)
            .unwrap_or(re);
        let max_avail = re.saturating_sub(va).min(256) as usize;
        if max_avail < 8 {
            continue;
        }
        let span_len = (next_va.saturating_sub(va) as usize)
            .clamp(8, 256)
            .min(max_avail);
        let Some(bytes) = core.read_virt(va, span_len) else {
            continue;
        };
        if bytes.iter().all(|&b| b == 0) {
            continue;
        }
        if bytes.len() >= 8 && u64::from_le_bytes(bytes[0..8].try_into().unwrap()) == va {
            continue;
        }
        let in_dyn_rw = dyn_range.is_some_and(|(ds, _)| ds >= rs && ds < re);
        cands.push((in_dyn_rw, va, bytes.len()));
    }
    // Prioritize writable .data/.bss segments before GNU_RELRO segments that host .dynamic.
    cands.sort_by_key(|&(in_dyn, va, _)| (in_dyn, va));
    cands
        .into_iter()
        .take(256)
        .map(|(_, va, len)| (va, len))
        .collect()
}

fn looks_like_x64_prologue(probe: &[u8], ip: u64) -> bool {
    if probe.len() < 4
        || probe.starts_with(&[0x00, 0x00])
        || probe.starts_with(&[0xcc, 0xcc])
        || probe.starts_with(&[0x90, 0x90])
    {
        return false;
    }
    // `endbr64`, `push rbp; mov rbp, rsp`, Go `cmp rsp, [r14+0x10]`, `sub rsp, imm`, or callee-saved `push`.
    if probe.starts_with(&[0xf3, 0x0f, 0x1e, 0xfa])
        || probe.starts_with(&[0x55, 0x48, 0x89, 0xe5])
        || probe.starts_with(&[0x49, 0x3b, 0x66, 0x10])
    {
        return true;
    }
    let mut decoder = Decoder::with_ip(64, probe, ip, DecoderOptions::NONE);
    let mut insn = Instruction::default();
    if !decoder.can_decode() {
        return false;
    }
    decoder.decode_out(&mut insn);
    if insn.is_invalid() {
        return false;
    }
    matches!(insn.mnemonic(), Mnemonic::Endbr64)
        || (insn.mnemonic() == Mnemonic::Push
            && matches!(
                insn.op0_register(),
                iced_x86::Register::RBP
                    | iced_x86::Register::RBX
                    | iced_x86::Register::R12
                    | iced_x86::Register::R13
                    | iced_x86::Register::R14
                    | iced_x86::Register::R15
            ))
        || (insn.mnemonic() == Mnemonic::Sub && insn.op0_register() == iced_x86::Register::RSP)
}

fn scan_chunk_for_functions(
    bytes: &[u8],
    chunk_va: u64,
    seg_start: u64,
    scan_end: u64,
    targets: &mut BTreeSet<u64>,
) {
    let mut decoder = Decoder::with_ip(64, bytes, chunk_va, DecoderOptions::NONE);
    let mut insn = Instruction::default();
    let mut after_term = false;
    let mut insn_count = 0usize;
    while decoder.can_decode() && insn_count < 1_000_000 {
        insn_count += 1;
        decoder.decode_out(&mut insn);
        if insn.is_invalid() {
            after_term = false;
            continue;
        }
        let off = (insn.ip() - chunk_va) as usize;
        if insn.len() == 2 && bytes.get(off..off + 2) == Some(&[0x00, 0x00]) {
            after_term = true;
            continue;
        }
        if insn.flow_control() == FlowControl::Call && insn.op0_kind() == OpKind::NearBranch64 {
            let t = insn.near_branch_target();
            if t >= seg_start && t < scan_end {
                targets.insert(t);
            }
        }
        if after_term {
            let slice = &bytes[off..bytes.len().min(off + 16)];
            if matches!(
                insn.mnemonic(),
                Mnemonic::Endbr64 | Mnemonic::Int3 | Mnemonic::Nop
            ) {
                if insn.mnemonic() == Mnemonic::Endbr64 {
                    targets.insert(insn.ip());
                    after_term = false;
                }
                // keep `after_term = true` across int3/nop padding
            } else if looks_like_x64_prologue(slice, insn.ip()) {
                targets.insert(insn.ip());
                after_term = false;
            } else {
                after_term = false;
            }
        }
        if matches!(
            insn.flow_control(),
            FlowControl::Return
                | FlowControl::UnconditionalBranch
                | FlowControl::IndirectBranch
                | FlowControl::Interrupt
                | FlowControl::Exception
        ) {
            after_term = true;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn reconstruct_one(
    core: &ElfCore,
    ctx: &ElfAnalysisContext,
    start: u64,
    end: u64,
    raw_name: &str,
    img_path: &str,
    main_base: &str,
    boundary: &str,
    name_source: &str,
    dialect: RuntimeDialect,
    go_ctx: Option<&GoCodeContext>,
    native_ctx: Option<&NativeCodeContext>,
    rust_source: bool,
    process_main: Option<&crate::call_evidence::ProcessMainProof>,
) -> ReconstructedFunction {
    let span = ((end - start) as usize).min(MAX_FUNCTION_SPAN);
    let examined_end = start + span as u64;
    let pieces: Vec<_> = core.pieces_with_offsets(start, examined_end).collect();
    let mut issues = Vec::new();
    let mut gaps = Vec::new();
    let mut covered_end = start;
    let mut prefix_end = examined_end;
    for &(va, _, bytes) in &pieces {
        if va > covered_end {
            gaps.push(serde_json::json!({"start":format!("{covered_end:#x}"),"size":va-covered_end,"reason":"unmapped_or_uncaptured"}));
            prefix_end = prefix_end.min(covered_end);
        } else if va < covered_end {
            prefix_end = prefix_end.min(va);
            issues.push(format!("overlapping code mappings at {va:#x}"));
        }
        covered_end = covered_end.max(va + bytes.len() as u64);
    }
    if covered_end < examined_end {
        gaps.push(serde_json::json!({"start":format!("{covered_end:#x}"),"size":examined_end-covered_end,"reason":"unmapped_or_uncaptured"}));
        prefix_end = prefix_end.min(covered_end);
    }
    if !gaps.is_empty() {
        issues.push("incomplete code bytes; decoding stops at the first gap".to_string());
    }
    // x86 instruction boundaries after a hole may be unknown. Preserve those bytes
    // for inspection without continuing the decoder at a guessed alignment.
    let prefix_len = (prefix_end - start) as usize;
    let raw_bytes = match pieces.first() {
        Some(&(va, _, bytes)) if va == start && bytes.len() >= prefix_len => {
            std::borrow::Cow::Borrowed(&bytes[..prefix_len])
        }
        _ => {
            let mut prefix = Vec::with_capacity(prefix_len);
            for &(va, _, bytes) in pieces.iter().take_while(|p| p.0 < prefix_end) {
                prefix.extend_from_slice(&bytes[..bytes.len().min((prefix_end - va) as usize)]);
            }
            std::borrow::Cow::Owned(prefix)
        }
    };

    let module_name = img_path
        .strip_suffix(" (deleted)")
        .unwrap_or(img_path)
        .rsplit('/')
        .next()
        .map(|s| s.to_string());

    let display_name = if raw_name.starts_with("sub_") {
        raw_name.to_string()
    } else {
        let base = raw_name.split('@').next().unwrap_or(raw_name);
        demangle_symbol(base)
    };
    let name_opt = if raw_name.starts_with("sub_") {
        None
    } else {
        Some(raw_name.to_string())
    };

    let mut formatter = IntelFormatter::new();
    formatter.options_mut().set_hex_prefix("0x");
    formatter.options_mut().set_hex_suffix("");

    let mut decoded = Vec::new();
    let mut raw_insns = Vec::new();
    let mut disasm_lines = Vec::new();
    let mut decoder = Decoder::with_ip(64, &raw_bytes, start, DecoderOptions::NONE);
    let mut insn = Instruction::default();

    while decoder.can_decode() {
        decoder.decode_out(&mut insn);
        if insn.is_invalid() {
            break;
        }
        let insn_off = (insn.ip() - start) as usize;
        let insn_raw = &raw_bytes[insn_off..insn_off + insn.len()];
        let mut op_text = String::new();
        formatter.format(&insn, &mut op_text);
        let mut parts = op_text.splitn(2, ' ');
        let mnemonic = parts.next().unwrap_or("").to_string();
        let op_str = parts.next().unwrap_or("").to_string();

        let (target_hex, target_name) = resolve_insn_target(ctx, &insn, start, end);
        let hex_raw = hex::encode(insn_raw);
        let comment = target_name
            .as_deref()
            .map(|n| format!("    ; {n}"))
            .unwrap_or_default();
        disasm_lines.push(format!(
            "{:#x}:  {:<22} {} {}{}",
            insn.ip(),
            hex_raw,
            mnemonic,
            op_str,
            comment
        ));

        let insn_file_off = instruction_file_offset(&pieces, insn.ip(), insn.next_ip());
        decoded.push(DecodedInsn {
            pc: format!("{:#x}", insn.ip()),
            raw: hex_raw,
            size: insn.len(),
            mnemonic,
            op_str,
            target: target_hex,
            target_name,
            file_offset: insn_file_off,
        });
        raw_insns.push(insn);
        if raw_insns.len() > MAX_PSEUDOCODE_INSTRUCTIONS + 256 {
            break;
        }
    }

    let dwarf_loc = ctx.resolve_source_loc(start);
    let go_loc = go_ctx.and_then(|g| {
        g.func_source_locs
            .get(&start)
            .map(|(f, l)| (f.as_str(), *l))
    });
    let (source_file, source_line) = match go_loc.or(dwarf_loc) {
        Some((f, l)) => (Some(f.to_string()), Some(l)),
        None => (None, None),
    };

    let (blocks, edges, cfg_closed) = build_cfg(&raw_insns, start, end);
    let external_native = dialect == RuntimeDialect::Rust
        && !rust_source
        && !main_base.is_empty()
        && !img_path.is_empty()
        && clean_image_path(img_path) != main_base;
    let fn_dialect = if external_native {
        RuntimeDialect::NativeC
    } else {
        dialect
    };
    let (mut pseudocode, legacy_calls, literals) = if raw_insns.is_empty() {
        (None, Vec::new(), Vec::new())
    } else if rust_source {
        if raw_insns.len() > MAX_PSEUDOCODE_INSTRUCTIONS {
            (
                None,
                extract_basic_calls(&raw_insns, ctx, start),
                Vec::new(),
            )
        } else {
            // Retain call/literal evidence without producing a C-style source body.
            lift_and_render(
                core,
                ctx,
                start,
                end,
                &display_name,
                &raw_insns,
                &blocks,
                fn_dialect,
                go_ctx,
                native_ctx,
                source_file.as_deref().zip(source_line),
                false,
            )
        }
    } else if raw_insns.len() > MAX_PSEUDOCODE_INSTRUCTIONS {
        let lines: Vec<String> = std::iter::once(
            "// machine listing only: function is larger than the pseudocode budget".to_string(),
        )
        .chain(disasm_lines.iter().cloned())
        .collect();
        let line_map: Vec<serde_json::Value> = (1..=lines.len())
            .map(|idx| serde_json::json!({ "line": idx }))
            .collect();
        (
            Some(PseudocodeOutput {
                text: lines.join("\n"),
                line_map,
                mode: "machine_listing".to_string(),
                complete: false,
                issues: vec!["function is larger than the pseudocode budget".to_string()],
            }),
            extract_basic_calls(&raw_insns, ctx, start),
            Vec::new(),
        )
    } else {
        lift_and_render(
            core,
            ctx,
            start,
            end,
            &display_name,
            &raw_insns,
            &blocks,
            fn_dialect,
            go_ctx,
            native_ctx,
            source_file.as_deref().zip(source_line),
            true,
        )
    };

    let decoded_end = raw_insns.last().map_or(start, Instruction::next_ip);
    if decoded_end < start.saturating_add(raw_bytes.len() as u64) {
        issues.push("instruction decoding ended before the end of the captured bytes".to_string());
    }
    if span as u64 != end.saturating_sub(start) {
        issues.push("function exceeds the maximum byte span".to_string());
    }
    if let Some(pseudo) = &mut pseudocode {
        if !issues.is_empty() || decoded_end < end || !cfg_closed {
            pseudo.complete = false;
            pseudo
                .issues
                .push("incomplete function bytes or control flow".to_string());
        }
    }
    let calls = crate::call_evidence::extract_calls(
        core,
        ctx,
        &raw_insns,
        &blocks,
        fn_dialect,
        go_ctx,
        end,
        legacy_calls,
        process_main,
    );
    let complete = !decoded.is_empty() && gaps.is_empty() && issues.is_empty();
    let fragments = pieces
        .into_iter()
        .map(|(va, off, bytes)| (va, Some(off), bytes.to_vec()))
        .collect();

    let rust_view = rust_source.then(|| {
        crate::rust_view::render(
            start,
            end,
            &raw_insns,
            complete && raw_insns.last().is_some_and(|i| i.next_ip() == end),
        )
    });
    ReconstructedFunction {
        start,
        end,
        name: name_opt,
        display_name,
        name_source: name_source.to_string(),
        module: module_name,
        module_path: (!img_path.is_empty()).then(|| img_path.to_string()),
        source_file,
        source_line,
        dialect: Some(fn_dialect.as_str().to_string()),
        boundary: boundary.to_string(),
        reasons: Vec::new(),
        instructions: decoded,
        disassembly_text: disasm_lines.join("\n"),
        blocks,
        edges,
        calls,
        pseudocode,
        rust_view,
        literals,
        gaps,
        complete,
        cfg_closed,
        issues,
        fragments,
    }
}

// A single offset identifies an entire instruction only if its file bytes
// are contiguous even when its virtual bytes straddle two ELF segments.
fn instruction_file_offset(pieces: &[(u64, u64, &[u8])], pc: u64, end: u64) -> Option<u64> {
    let index = pieces.partition_point(|p| p.0 <= pc).checked_sub(1)?;
    let (start, offset, _) = pieces[index];
    let first = offset.checked_add(pc - start)?;
    let mut at = pc;
    for &(va, off, bytes) in &pieces[index..] {
        let delta = at.checked_sub(va)?;
        if delta >= bytes.len() as u64 || off.checked_add(delta)? != first.checked_add(at - pc)? {
            return None;
        }
        at = va + bytes.len() as u64;
        if at >= end {
            return Some(first);
        }
    }
    None
}

fn resolve_insn_target(
    ctx: &ElfAnalysisContext,
    insn: &Instruction,
    fn_start: u64,
    fn_end: u64,
) -> (Option<String>, Option<String>) {
    match insn.flow_control() {
        FlowControl::Call
        | FlowControl::IndirectCall
        | FlowControl::UnconditionalBranch
        | FlowControl::ConditionalBranch => {
            if matches!(
                insn.op0_kind(),
                OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
            ) {
                let target = insn.near_branch_target();
                let name = if target >= fn_start && target < fn_end {
                    None
                } else {
                    ctx.resolve_call_target(target)
                        .map(|n| clean_symbol_display(&n))
                };
                (Some(format!("{target:#x}")), name)
            } else if insn.op0_kind() == OpKind::Memory && insn.memory_base() == Register::RIP {
                let got = insn.memory_displacement64();
                let name = ctx
                    .resolve_call_target(got)
                    .map(|n| clean_symbol_display(&n));
                (Some(format!("{got:#x}")), name)
            } else {
                (None, None)
            }
        }
        _ => (None, None),
    }
}

pub(crate) fn clean_symbol_display(raw: &str) -> String {
    let no_plt = raw.strip_suffix("@plt").unwrap_or(raw);
    let no_ver = no_plt.split('@').next().unwrap_or(no_plt);
    demangle_symbol(no_ver)
}

fn build_cfg(
    insns: &[Instruction],
    fn_start: u64,
    fn_end: u64,
) -> (Vec<CfgBlock>, Vec<CfgEdge>, bool) {
    if insns.is_empty() {
        return (Vec::new(), Vec::new(), true);
    }
    let mut leaders = BTreeSet::new();
    leaders.insert(insns[0].ip());
    let valid_ips: HashSet<u64> = insns.iter().map(|i| i.ip()).collect();

    for (idx, insn) in insns.iter().enumerate() {
        match insn.flow_control() {
            FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch => {
                if matches!(
                    insn.op0_kind(),
                    OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
                ) {
                    let t = insn.near_branch_target();
                    if valid_ips.contains(&t) {
                        leaders.insert(t);
                    }
                }
                if idx + 1 < insns.len() {
                    leaders.insert(insns[idx + 1].ip());
                }
            }
            FlowControl::Return | FlowControl::IndirectBranch | FlowControl::Exception
                if idx + 1 < insns.len() =>
            {
                leaders.insert(insns[idx + 1].ip());
            }
            _ => {}
        }
    }

    let leader_vec: Vec<u64> = leaders.iter().copied().collect();
    let mut blocks = Vec::new();
    let mut edges = Vec::new();
    let mut cfg_closed = true;

    for (bi, &bstart) in leader_vec.iter().enumerate() {
        let next_b = leader_vec.get(bi + 1).copied().unwrap_or(u64::MAX);
        let slice_insns: Vec<&Instruction> = insns
            .iter()
            .filter(|i| i.ip() >= bstart && i.ip() < next_b)
            .collect();
        if slice_insns.is_empty() {
            continue;
        }
        let last = slice_insns[slice_insns.len() - 1];
        let bend = last.next_ip();
        let src_hex = format!("{bstart:#x}");

        let terminator = match last.flow_control() {
            FlowControl::Return => "return",
            FlowControl::ConditionalBranch => {
                if matches!(
                    last.op0_kind(),
                    OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
                ) {
                    let t = last.near_branch_target();
                    edges.push(CfgEdge {
                        source: src_hex.clone(),
                        target: Some(format!("{t:#x}")),
                        kind: "branch_true".to_string(),
                        status: if valid_ips.contains(&t) {
                            "resolved"
                        } else {
                            "external"
                        }
                        .to_string(),
                    });
                }
                if let Some(nxt) = leader_vec.get(bi + 1) {
                    edges.push(CfgEdge {
                        source: src_hex.clone(),
                        target: Some(format!("{nxt:#x}")),
                        kind: "branch_false".to_string(),
                        status: "resolved".to_string(),
                    });
                }
                "conditional_jump"
            }
            FlowControl::UnconditionalBranch => {
                if matches!(
                    last.op0_kind(),
                    OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
                ) {
                    let t = last.near_branch_target();
                    let is_tail = t < fn_start || t >= fn_end;
                    edges.push(CfgEdge {
                        source: src_hex.clone(),
                        target: Some(format!("{t:#x}")),
                        kind: if is_tail { "tail_call" } else { "jump" }.to_string(),
                        status: if is_tail || valid_ips.contains(&t) {
                            "resolved"
                        } else {
                            "unresolved"
                        }
                        .to_string(),
                    });
                    if is_tail {
                        "tail_call"
                    } else {
                        "jump"
                    }
                } else {
                    edges.push(CfgEdge {
                        source: src_hex.clone(),
                        target: None,
                        kind: "indirect_jump".to_string(),
                        status: "unresolved".to_string(),
                    });
                    cfg_closed = false;
                    "indirect_jump"
                }
            }
            FlowControl::IndirectBranch => {
                edges.push(CfgEdge {
                    source: src_hex.clone(),
                    target: None,
                    kind: "indirect_jump".to_string(),
                    status: "unresolved".to_string(),
                });
                cfg_closed = false;
                "indirect_jump"
            }
            FlowControl::Exception => "trap",
            _ => {
                if let Some(nxt) = leader_vec.get(bi + 1) {
                    edges.push(CfgEdge {
                        source: src_hex.clone(),
                        target: Some(format!("{nxt:#x}")),
                        kind: "fallthrough".to_string(),
                        status: "resolved".to_string(),
                    });
                }
                "fallthrough"
            }
        };

        blocks.push(CfgBlock {
            start: src_hex,
            end: format!("{bend:#x}"),
            instructions: slice_insns.len(),
            terminator: terminator.to_string(),
        });
    }
    (blocks, edges, cfg_closed)
}

fn extract_basic_calls(
    insns: &[Instruction],
    ctx: &ElfAnalysisContext,
    fn_start: u64,
) -> Vec<CallSite> {
    let mut calls = Vec::new();
    let caller = format!("{fn_start:#x}");
    for insn in insns {
        if matches!(
            insn.flow_control(),
            FlowControl::Call | FlowControl::IndirectCall
        ) {
            let (t_hex, t_name) = resolve_insn_target(ctx, insn, fn_start, u64::MAX);
            calls.push(CallSite {
                pc: format!("{:#x}", insn.ip()),
                caller: caller.clone(),
                target: t_hex,
                target_name: t_name,
                args: Vec::new(),
                tail: false,
                evidence: Default::default(),
                input_candidates: Vec::new(),
            });
        }
    }
    calls
}

// ---- SysV x86-64 / Rust Expression Lifter ----

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum CanonReg {
    Rax,
    Rcx,
    Rdx,
    Rbx,
    Rsi,
    Rdi,
    Rbp,
    Rsp,
    R8,
    R9,
    R10,
    R11,
    R12,
    R13,
    R14,
    R15,
}

impl CanonReg {
    fn from_iced(r: Register) -> Option<(Self, u8, bool)> {
        use CanonReg as C;
        use Register::*;
        Some(match r {
            RAX => (C::Rax, 64, false),
            EAX => (C::Rax, 32, false),
            AX => (C::Rax, 16, false),
            AL => (C::Rax, 8, false),
            AH => (C::Rax, 8, true),
            RCX => (C::Rcx, 64, false),
            ECX => (C::Rcx, 32, false),
            CX => (C::Rcx, 16, false),
            CL => (C::Rcx, 8, false),
            RDX => (C::Rdx, 64, false),
            EDX => (C::Rdx, 32, false),
            DX => (C::Rdx, 16, false),
            DL => (C::Rdx, 8, false),
            RBX => (C::Rbx, 64, false),
            EBX => (C::Rbx, 32, false),
            BX => (C::Rbx, 16, false),
            BL => (C::Rbx, 8, false),
            RSI => (C::Rsi, 64, false),
            ESI => (C::Rsi, 32, false),
            SI => (C::Rsi, 16, false),
            SIL => (C::Rsi, 8, false),
            RDI => (C::Rdi, 64, false),
            EDI => (C::Rdi, 32, false),
            DI => (C::Rdi, 16, false),
            DIL => (C::Rdi, 8, false),
            RBP => (C::Rbp, 64, false),
            EBP => (C::Rbp, 32, false),
            BP => (C::Rbp, 16, false),
            BPL => (C::Rbp, 8, false),
            RSP => (C::Rsp, 64, false),
            ESP => (C::Rsp, 32, false),
            SP => (C::Rsp, 16, false),
            SPL => (C::Rsp, 8, false),
            R8 => (C::R8, 64, false),
            R8D => (C::R8, 32, false),
            R8W => (C::R8, 16, false),
            R8L => (C::R8, 8, false),
            R9 => (C::R9, 64, false),
            R9D => (C::R9, 32, false),
            R9W => (C::R9, 16, false),
            R9L => (C::R9, 8, false),
            R10 => (C::R10, 64, false),
            R10D => (C::R10, 32, false),
            R10W => (C::R10, 16, false),
            R10L => (C::R10, 8, false),
            R11 => (C::R11, 64, false),
            R11D => (C::R11, 32, false),
            R11W => (C::R11, 16, false),
            R11L => (C::R11, 8, false),
            R12 => (C::R12, 64, false),
            R12D => (C::R12, 32, false),
            R12W => (C::R12, 16, false),
            R12L => (C::R12, 8, false),
            R13 => (C::R13, 64, false),
            R13D => (C::R13, 32, false),
            R13W => (C::R13, 16, false),
            R13L => (C::R13, 8, false),
            R14 => (C::R14, 64, false),
            R14D => (C::R14, 32, false),
            R14W => (C::R14, 16, false),
            R14L => (C::R14, 8, false),
            R15 => (C::R15, 64, false),
            R15D => (C::R15, 32, false),
            R15W => (C::R15, 16, false),
            R15L => (C::R15, 8, false),
            _ => return Option::None,
        })
    }

    fn name(&self) -> &'static str {
        match self {
            CanonReg::Rax => "rax",
            CanonReg::Rcx => "rcx",
            CanonReg::Rdx => "rdx",
            CanonReg::Rbx => "rbx",
            CanonReg::Rsi => "rsi",
            CanonReg::Rdi => "rdi",
            CanonReg::Rbp => "rbp",
            CanonReg::Rsp => "rsp",
            CanonReg::R8 => "r8",
            CanonReg::R9 => "r9",
            CanonReg::R10 => "r10",
            CanonReg::R11 => "r11",
            CanonReg::R12 => "r12",
            CanonReg::R13 => "r13",
            CanonReg::R14 => "r14",
            CanonReg::R15 => "r15",
        }
    }
}

pub(crate) fn syscall_name(nr: i64) -> &'static str {
    match nr {
        0 => "read",
        1 => "write",
        2 => "open",
        3 => "close",
        9 => "mmap",
        10 => "mprotect",
        11 => "munmap",
        16 => "ioctl",
        35 => "nanosleep",
        39 => "getpid",
        41 => "socket",
        42 => "connect",
        43 => "accept",
        44 => "sendto",
        45 => "recvfrom",
        46 => "sendmsg",
        47 => "recvmsg",
        49 => "bind",
        50 => "listen",
        56 => "clone",
        59 => "execve",
        60 => "exit",
        62 => "kill",
        202 => "futex",
        231 => "exit_group",
        232 => "epoll_wait",
        257 => "openat",
        281 => "epoll_pwait",
        288 => "accept4",
        319 => "memfd_create",
        _ => "syscall",
    }
}

fn read_rodata_literal(core: &ElfCore, addr: u64) -> Option<(bool, String)> {
    let m = core.find_mapping(addr)?;
    if m.is_executable() || m.is_writable() {
        return None;
    }
    let slice = core.read_virt(addr, (m.end.saturating_sub(addr)).min(512) as usize)?;
    if let Some(nul) = slice.iter().position(|&b| b == 0) {
        let prefix = &slice[..nul];
        if !prefix.is_empty() {
            if let Ok(s) = std::str::from_utf8(prefix) {
                if !s
                    .chars()
                    .any(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
                {
                    return Some((true, s.to_string()));
                }
            }
        }
    }
    // Fallback for unterminated Go/Rust concatenated UTF-8 literals.
    let valid_end = match std::str::from_utf8(&slice) {
        Ok(s) => s.len(),
        Err(e) => e.valid_up_to(),
    };
    if valid_end >= 4 {
        if let Ok(valid_str) = std::str::from_utf8(&slice[..valid_end]) {
            let mut take = 0usize;
            let mut chars = 0usize;
            for ch in valid_str.chars() {
                if (!ch.is_control() || matches!(ch, '\n' | '\t')) && take + ch.len_utf8() <= 256 {
                    take += ch.len_utf8();
                    chars += 1;
                } else {
                    break;
                }
            }
            if chars >= 4 {
                return Some((false, valid_str[..take].to_string()));
            }
        }
    }
    None
}

#[derive(Debug, Clone)]
struct Expr {
    text: String,
    value: Option<i64>,
    literal: Option<String>,
    go_type: Option<String>,
    cpp_type: Option<String>,
    vtable_of: Option<String>,
    map_slot: Option<(String, String)>,
    live_note: Option<String>,
    prec: u8,
}

impl Expr {
    fn imm(v: i64) -> Self {
        let text = if (-9..=9).contains(&v) {
            v.to_string()
        } else if v >= 0 {
            format!("{v:#x}")
        } else {
            format!("-{:#x}", v.wrapping_neg())
        };
        Self {
            text,
            value: Some(v),
            literal: None,
            go_type: None,
            cpp_type: None,
            vtable_of: None,
            map_slot: None,
            live_note: None,
            prec: 0,
        }
    }

    fn atom(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            value: None,
            literal: None,
            go_type: None,
            cpp_type: None,
            vtable_of: None,
            map_slot: None,
            live_note: None,
            prec: 0,
        }
    }

    fn op(text: impl Into<String>, value: Option<i64>, prec: u8) -> Self {
        Self {
            text: text.into(),
            value,
            literal: None,
            go_type: None,
            cpp_type: None,
            vtable_of: None,
            map_slot: None,
            live_note: None,
            prec,
        }
    }

    fn paren(&self, level: u8) -> String {
        if self.prec > level {
            format!("({})", self.text)
        } else {
            self.text.clone()
        }
    }
}

struct LiftState<'a> {
    core: &'a ElfCore,
    ctx: &'a ElfAnalysisContext,
    fn_start: u64,
    fn_end: u64,
    dialect: RuntimeDialect,
    go_ctx: Option<&'a GoCodeContext>,
    native_ctx: Option<&'a NativeCodeContext>,
    emit_text: bool,
    env: BTreeMap<CanonReg, Expr>,
    reg_go_types: BTreeMap<CanonReg, String>,
    reg_cpp_types: BTreeMap<CanonReg, String>,
    reg_vtable_of: BTreeMap<CanonReg, String>,
    reg_error_role: BTreeSet<CanonReg>,
    assigned: BTreeSet<CanonReg>,
    declared_vars: BTreeSet<String>,
    flags: Option<(String, Expr, Expr)>,
    literals: Vec<LiteralRef>,
    calls: Vec<CallSite>,
    slot_names: BTreeMap<i64, String>,
    emitted_notes: HashSet<String>,
    rsp_delta: i64,
    rbp_delta: Option<i64>,
    var_seq: usize,
    pending_alloc: Option<(CanonReg, String, usize)>,
}

impl<'a> LiftState<'a> {
    fn semi(&self) -> &'static str {
        if self.dialect == RuntimeDialect::Go {
            ""
        } else {
            ";"
        }
    }

    fn reg_from_name(name: &str) -> Option<CanonReg> {
        match name {
            "rax" => Some(CanonReg::Rax),
            "rcx" => Some(CanonReg::Rcx),
            "rdx" => Some(CanonReg::Rdx),
            "rbx" => Some(CanonReg::Rbx),
            "rsi" => Some(CanonReg::Rsi),
            "rdi" => Some(CanonReg::Rdi),
            "rbp" => Some(CanonReg::Rbp),
            "rsp" => Some(CanonReg::Rsp),
            "r8" => Some(CanonReg::R8),
            "r9" => Some(CanonReg::R9),
            "r10" => Some(CanonReg::R10),
            "r11" => Some(CanonReg::R11),
            "r12" => Some(CanonReg::R12),
            "r13" => Some(CanonReg::R13),
            "r14" => Some(CanonReg::R14),
            "r15" => Some(CanonReg::R15),
            _ => None,
        }
    }

    fn next_var(&mut self, prefix: &str) -> String {
        self.var_seq += 1;
        format!("{prefix}{}", self.var_seq)
    }

    fn bind_prefix(&mut self, lhs: &str) -> (&'static str, &'static str) {
        if self.dialect == RuntimeDialect::Rust && self.declared_vars.insert(lhs.to_string()) {
            ("let mut ", "=")
        } else if self.dialect == RuntimeDialect::Go
            && (lhs.starts_with("local_")
                || lhs.starts_with("v")
                || lhs.starts_with("prev_")
                || lhs.starts_with("err"))
            && self.declared_vars.insert(lhs.to_string())
        {
            ("", ":=")
        } else {
            ("", "=")
        }
    }

    fn live_comment(&mut self, note: Option<&str>) -> String {
        let Some(n) = note else {
            return String::new();
        };
        if self.emitted_notes.insert(n.to_string()) {
            format!(" // [memory] {n}")
        } else {
            String::new()
        }
    }

    fn snapshot_flag_dependencies(
        &mut self,
        target_reg_name: &str,
        extra_expr_text: Option<&mut String>,
        pc: u64,
        body_lines: &mut Vec<(String, Vec<u64>)>,
    ) {
        let uses_flag = self.flags.as_ref().is_some_and(|(_, a, b)| {
            replace_identifier(&a.text, target_reg_name, "") != a.text
                || replace_identifier(&b.text, target_reg_name, "") != b.text
        });
        if !uses_flag {
            return;
        }
        let mut snap = format!("prev_{target_reg_name}");
        if self.declared_vars.contains(&snap) {
            snap = format!("{snap}_{pc:x}");
        }
        if self.declared_vars.insert(snap.clone()) {
            let s = self.semi();
            let line = match self.dialect {
                RuntimeDialect::Go => format!("{snap} := {target_reg_name}"),
                RuntimeDialect::Rust => format!("let {snap} = {target_reg_name}{s}"),
                _ => format!("uintptr_t {snap} = {target_reg_name}{s}"),
            };
            body_lines.push((line, vec![pc]));
        }
        if let Some((_, ref mut a, ref mut b)) = self.flags {
            a.text = replace_identifier(&a.text, target_reg_name, &snap);
            b.text = replace_identifier(&b.text, target_reg_name, &snap);
        }
        if let Some(et) = extra_expr_text {
            *et = replace_identifier(et, target_reg_name, &snap);
        }
    }

    fn slot_name(&mut self, rsp_off: i64) -> String {
        if let Some(name) = self.slot_names.get(&rsp_off) {
            return name.clone();
        }
        let name = if rsp_off >= 0 {
            format!("arg_{rsp_off:x}")
        } else {
            format!("local_{:x}", -rsp_off)
        };
        self.slot_names.insert(rsp_off, name.clone());
        name
    }

    fn read_reg(&self, reg: CanonReg) -> Expr {
        let mut e = self
            .env
            .get(&reg)
            .cloned()
            .unwrap_or_else(|| Expr::atom(reg.name()));
        if e.go_type.is_none() {
            e.go_type = self.reg_go_types.get(&reg).cloned();
        }
        if e.cpp_type.is_none() {
            e.cpp_type = self.reg_cpp_types.get(&reg).cloned();
        }
        if e.vtable_of.is_none() {
            e.vtable_of = self.reg_vtable_of.get(&reg).cloned();
        }
        e
    }

    fn forget_reg(&mut self, reg: &CanonReg) {
        self.env.remove(reg);
        self.reg_go_types.remove(reg);
        self.reg_cpp_types.remove(reg);
        self.reg_vtable_of.remove(reg);
        self.reg_error_role.remove(reg);
        self.assigned.remove(reg);
    }

    fn set_reg(
        &mut self,
        reg: CanonReg,
        mut val: Expr,
        pc: u64,
        body_lines: &mut Vec<(String, Vec<u64>)>,
    ) {
        let rname = reg.name();
        // Materialize any deferred register expression that still reads `rname` before we clobber it.
        let readers: Vec<CanonReg> = self
            .assigned
            .iter()
            .filter(|&other| {
                *other != reg
                    && self
                        .env
                        .get(other)
                        .is_some_and(|e| replace_identifier(&e.text, rname, "") != e.text)
            })
            .cloned()
            .collect();
        if !readers.is_empty() {
            let s = self.semi();
            for other in readers {
                if let Some(mut oval) = self.env.get(&other).cloned() {
                    if oval.text != other.name() && oval.literal.is_none() {
                        let note = self.live_comment(oval.live_note.take().as_deref());
                        self.snapshot_flag_dependencies(
                            other.name(),
                            Some(&mut oval.text),
                            pc,
                            body_lines,
                        );
                        body_lines.push((
                            format!("{} = {}{s}{note}", other.name(), oval.text),
                            vec![pc],
                        ));
                        self.env.insert(
                            other.clone(),
                            Expr {
                                text: other.name().to_string(),
                                value: oval.value,
                                literal: None,
                                go_type: oval.go_type,
                                cpp_type: oval.cpp_type,
                                vtable_of: oval.vtable_of,
                                map_slot: oval.map_slot,
                                live_note: None,
                                prec: 0,
                            },
                        );
                    }
                    self.assigned.remove(&other);
                }
            }
        }
        self.snapshot_flag_dependencies(rname, Some(&mut val.text), pc, body_lines);

        self.assigned.insert(reg.clone());
        self.reg_error_role.remove(&reg);
        if let Some(ref gt) = val.go_type {
            self.reg_go_types.insert(reg.clone(), gt.clone());
        } else {
            self.reg_go_types.remove(&reg);
        }
        if let Some(ref ct) = val.cpp_type {
            self.reg_cpp_types.insert(reg.clone(), ct.clone());
        } else {
            self.reg_cpp_types.remove(&reg);
        }
        if let Some(ref vt) = val.vtable_of {
            self.reg_vtable_of.insert(reg.clone(), vt.clone());
        } else {
            self.reg_vtable_of.remove(&reg);
        }
        if val.literal.is_none() && val.text.len() > MAX_INLINE_EXPR_LEN {
            let reg_nm = reg.name();
            if self.emit_text {
                let s = self.semi();
                let note = self.live_comment(val.live_note.take().as_deref());
                self.snapshot_flag_dependencies(reg_nm, Some(&mut val.text), pc, body_lines);
                body_lines.push((format!("{reg_nm} = {}{s}{note}", val.text), vec![pc]));
            }
            self.env.insert(
                reg.clone(),
                Expr {
                    text: reg_nm.to_string(),
                    value: val.value,
                    literal: None,
                    go_type: val.go_type,
                    cpp_type: val.cpp_type,
                    vtable_of: val.vtable_of,
                    map_slot: val.map_slot,
                    live_note: None,
                    prec: 0,
                },
            );
        } else {
            self.env.insert(reg, val);
        }
    }

    fn flush_assigned(&mut self, pc: u64, body_lines: &mut Vec<(String, Vec<u64>)>) {
        let dirty: Vec<CanonReg> = self.assigned.iter().cloned().collect();
        let s = self.semi();
        for reg in dirty {
            if let Some(mut val) = self.env.get(&reg).cloned() {
                if val.text != reg.name() && val.literal.is_none() {
                    let note = self.live_comment(val.live_note.take().as_deref());
                    self.snapshot_flag_dependencies(
                        reg.name(),
                        Some(&mut val.text),
                        pc,
                        body_lines,
                    );
                    body_lines.push((format!("{} = {}{s}{note}", reg.name(), val.text), vec![pc]));
                    self.env.insert(
                        reg.clone(),
                        Expr {
                            text: reg.name().to_string(),
                            value: val.value,
                            literal: None,
                            go_type: val.go_type,
                            cpp_type: val.cpp_type,
                            vtable_of: val.vtable_of,
                            map_slot: val.map_slot,
                            live_note: None,
                            prec: 0,
                        },
                    );
                }
            }
        }
        self.assigned.clear();
    }

    fn clear_caller_saved(&mut self) {
        let volatile: &[CanonReg] = if self.dialect == RuntimeDialect::Go {
            &[
                CanonReg::Rax,
                CanonReg::Rbx,
                CanonReg::Rcx,
                CanonReg::Rdx,
                CanonReg::Rsi,
                CanonReg::Rdi,
                CanonReg::R8,
                CanonReg::R9,
                CanonReg::R10,
                CanonReg::R11,
                CanonReg::R12,
                CanonReg::R13,
                CanonReg::R15,
            ]
        } else {
            &[
                CanonReg::Rax,
                CanonReg::Rcx,
                CanonReg::Rdx,
                CanonReg::Rsi,
                CanonReg::Rdi,
                CanonReg::R8,
                CanonReg::R9,
                CanonReg::R10,
                CanonReg::R11,
            ]
        };
        for r in volatile {
            self.forget_reg(r);
        }
        self.flags = None;
    }

    fn eval_mem_addr(&mut self, insn: &Instruction, pc: u64) -> (Option<String>, Expr) {
        let base = insn.memory_base();
        let index = insn.memory_index();
        let scale = insn.memory_index_scale();
        let disp = insn.memory_displacement64() as i64;

        if base == Register::RIP {
            let va = insn.memory_displacement64();
            let live_note = self
                .go_ctx
                .and_then(|g| g.live_globals.get(&va))
                .or_else(|| self.native_ctx.and_then(|n| n.live_globals.get(&va)))
                .cloned();
            let ptr_cpp = self
                .native_ctx
                .and_then(|n| n.ptr_types_by_global.get(&va))
                .cloned();
            if let Some(gctx) = self.go_ctx {
                if let Some((tname, _kind)) = gctx.types_by_addr.get(&va) {
                    let mut e = Expr::atom(format!("&type:{tname}"));
                    e.value = Some(va as i64);
                    e.go_type = Some(tname.clone());
                    e.live_note = live_note;
                    return (Some(format!("type:{tname}")), e);
                }
                if let Some(gname) = gctx.globals_by_addr.get(&va) {
                    let mut e = Expr::atom(format!("&{gname}"));
                    e.value = Some(va as i64);
                    e.live_note = live_note;
                    return (Some(gname.clone()), e);
                }
            }
            if let Some((dsym, doff)) = self.ctx.resolve_data_symbol(va) {
                let name = if doff == 0 {
                    dsym.name.clone()
                } else {
                    format!("{}+{doff:#x}", dsym.name)
                };
                let mut e = Expr::atom(format!("&{name}"));
                e.value = Some(va as i64);
                e.cpp_type = ptr_cpp;
                e.live_note = live_note;
                return (Some(name), e);
            }
            if let Some(sym) = self.ctx.resolve_call_target(va) {
                let clean = clean_symbol_display(&sym);
                let mut e = Expr::atom(format!("&{clean}"));
                e.value = Some(va as i64);
                e.cpp_type = ptr_cpp;
                e.live_note = live_note;
                return (Some(clean), e);
            }
            if let Some((is_c, text)) = read_rodata_literal(self.core, va) {
                let exact = is_c
                    && matches!(
                        self.dialect,
                        RuntimeDialect::NativeC | RuntimeDialect::NativeCpp
                    );
                let kind = if exact { "string" } else { "text_candidate" };
                self.literals.push(LiteralRef {
                    pc: format!("{pc:#x}"),
                    address: format!("{va:#x}"),
                    kind: kind.to_string(),
                    text: text.clone(),
                });
                let quoted = if exact {
                    serde_json::to_string(&text).unwrap_or_else(|_| format!("{va:#x}"))
                } else {
                    format!("{va:#x}")
                };
                let mut e = Expr::atom(quoted);
                e.value = Some(va as i64);
                if !exact {
                    e.literal = Some(text);
                }
                return (None, e);
            }
            let gname = format!("g_{va:x}");
            let mut e = Expr::atom(format!("&{gname}"));
            e.value = Some(va as i64);
            e.cpp_type = ptr_cpp;
            e.live_note = live_note;
            return (Some(gname), e);
        }

        if let Some((CanonReg::Rsp, _, _)) = CanonReg::from_iced(base) {
            if index == Register::None {
                let off = self.rsp_delta + disp;
                let sname = self.slot_name(off);
                return (Some(sname.clone()), Expr::atom(format!("&{sname}")));
            }
        }
        if let (Some((CanonReg::Rbp, _, _)), Some(fp_d)) =
            (CanonReg::from_iced(base), self.rbp_delta)
        {
            if index == Register::None {
                let off = fp_d + disp;
                let sname = self.slot_name(off);
                return (Some(sname.clone()), Expr::atom(format!("&{sname}")));
            }
        }

        // Go struct field name lookup when base register holds a known allocated Go struct type
        if let (RuntimeDialect::Go, Some(gctx), Register::None) = (self.dialect, self.go_ctx, index)
        {
            if disp >= 0 {
                if let Some((breg, _, _)) = CanonReg::from_iced(base) {
                    if let Some(tname) = self.reg_go_types.get(&breg).cloned() {
                        if let Some(fields) = gctx.struct_fields.get(&tname) {
                            if let Some((_, fname, ftype)) =
                                fields.iter().find(|&&(off, _, _)| off == disp as u64)
                            {
                                let base_e = self.read_reg(breg);
                                let field_expr_text = format!("{}.{fname}", base_e.text);
                                let mut fe = Expr::atom(format!("&{field_expr_text}"));
                                fe.go_type = Some(ftype.trim_start_matches('*').to_string());
                                return (Some(field_expr_text), fe);
                            }
                        }
                    }
                }
            }
        }

        // C++ / Rust vtable dereference tracking (`*(obj + 0)` -> vptr; `*(vptr + off)` -> method name)
        if matches!(
            self.dialect,
            RuntimeDialect::NativeCpp | RuntimeDialect::Rust
        ) && index == Register::None
        {
            if let Some((breg, _, _)) = CanonReg::from_iced(base) {
                let base_e = self.read_reg(breg.clone());
                if disp == 0 {
                    if let Some(owner) = base_e
                        .cpp_type
                        .or_else(|| self.reg_cpp_types.get(&breg).cloned())
                    {
                        let mut ve = Expr::atom(format!("{}.vptr", base_e.text));
                        ve.vtable_of = Some(owner.clone());
                        return (Some(format!("{}.vptr", base_e.text)), ve);
                    }
                }
                if disp >= 0 {
                    if let (Some(owner), Some(nctx)) = (
                        base_e
                            .vtable_of
                            .or_else(|| self.reg_vtable_of.get(&breg).cloned()),
                        self.native_ctx,
                    ) {
                        if let Some(mname) = nctx
                            .vtables_by_addr
                            .values()
                            .filter(|v| v.owner_type == owner)
                            .find_map(|v| v.methods_by_offset.get(&(disp as u64)))
                        {
                            let clean_m = clean_symbol_display(mname);
                            let e = Expr::atom(format!("&{clean_m}"));
                            return (Some(clean_m), e);
                        }
                    }
                }
            }
        }

        let mut expr = if let Some((breg, _, _)) = CanonReg::from_iced(base) {
            Some(self.read_reg(breg))
        } else {
            None
        };
        if let Some((ireg, _, _)) = CanonReg::from_iced(index) {
            let mut idx_e = self.read_reg(ireg);
            if scale > 1 {
                idx_e = Expr {
                    text: format!("{} * {scale}", idx_e.paren(2)),
                    value: None,
                    literal: None,
                    go_type: None,
                    cpp_type: None,
                    vtable_of: None,
                    map_slot: None,
                    live_note: None,
                    prec: 2,
                };
            }
            expr = Some(match expr {
                Some(b) => Expr {
                    text: format!("{} + {}", b.paren(3), idx_e.paren(3)),
                    value: None,
                    literal: None,
                    go_type: None,
                    cpp_type: None,
                    vtable_of: None,
                    map_slot: None,
                    live_note: None,
                    prec: 3,
                },
                None => idx_e,
            });
        }
        match expr {
            Some(b) if disp != 0 => {
                let op = if disp > 0 { '+' } else { '-' };
                let d_abs = disp.unsigned_abs();
                let d_txt = if d_abs <= 9 {
                    d_abs.to_string()
                } else {
                    format!("{d_abs:#x}")
                };
                (
                    None,
                    Expr {
                        text: format!("{} {op} {d_txt}", b.paren(3)),
                        value: b.value.map(|v| v.wrapping_add(disp)),
                        literal: None,
                        go_type: None,
                        cpp_type: None,
                        vtable_of: None,
                        map_slot: None,
                        live_note: b.live_note,
                        prec: 3,
                    },
                )
            }
            Some(b) => (None, b),
            None => (None, Expr::imm(disp)),
        }
    }

    fn eval_op(&mut self, insn: &Instruction, op_idx: u32, pc: u64) -> Expr {
        match insn.op_kind(op_idx) {
            OpKind::Register => {
                let r = insn.op_register(op_idx);
                if let Some((creg, _bits, _)) = CanonReg::from_iced(r) {
                    self.read_reg(creg)
                } else {
                    Expr::atom(format!("{r:?}").to_lowercase())
                }
            }
            OpKind::Immediate8 => Expr::imm(insn.immediate8() as i64),
            OpKind::Immediate8_2nd => Expr::imm(insn.immediate8_2nd() as i64),
            OpKind::Immediate16 => Expr::imm(insn.immediate16() as i64),
            OpKind::Immediate32 => Expr::imm(insn.immediate32() as i32 as i64),
            OpKind::Immediate64 => Expr::imm(insn.immediate64() as i64),
            OpKind::Immediate8to16 => Expr::imm(insn.immediate8to16() as i64),
            OpKind::Immediate8to32 => Expr::imm(insn.immediate8to32() as i64),
            OpKind::Immediate8to64 => Expr::imm(insn.immediate8to64()),
            OpKind::Immediate32to64 => Expr::imm(insn.immediate32to64()),
            OpKind::Memory => {
                let (named, addr_e) = self.eval_mem_addr(insn, pc);
                if let Some(slot) = named {
                    Expr {
                        text: slot,
                        value: addr_e.value,
                        literal: addr_e.literal,
                        go_type: addr_e.go_type,
                        cpp_type: addr_e.cpp_type,
                        vtable_of: addr_e.vtable_of,
                        map_slot: addr_e.map_slot,
                        live_note: addr_e.live_note,
                        prec: 0,
                    }
                } else if matches!(
                    self.dialect,
                    RuntimeDialect::NativeC | RuntimeDialect::NativeCpp
                ) {
                    let formatted = format_c_member_deref(&addr_e.text)
                        .unwrap_or_else(|| format!("*({})", addr_e.text));
                    Expr {
                        text: formatted,
                        value: None,
                        literal: None,
                        go_type: None,
                        cpp_type: addr_e.cpp_type,
                        vtable_of: addr_e.vtable_of,
                        map_slot: None,
                        live_note: addr_e.live_note,
                        prec: 1,
                    }
                } else {
                    Expr {
                        text: format!("*({})", addr_e.text),
                        value: None,
                        literal: None,
                        go_type: None,
                        cpp_type: addr_e.cpp_type,
                        vtable_of: addr_e.vtable_of,
                        map_slot: None,
                        live_note: addr_e.live_note,
                        prec: 1,
                    }
                }
            }
            _ => Expr::atom("0"),
        }
    }

    fn format_args(&self, reg_order: &[CanonReg]) -> Vec<(String, Option<String>)> {
        let mut count = 0usize;
        for (idx, r) in reg_order.iter().enumerate() {
            if self.assigned.contains(r) || self.env.contains_key(r) {
                count = idx + 1;
            }
        }
        let exprs: Vec<Expr> = reg_order[..count]
            .iter()
            .map(|r| self.read_reg(r.clone()))
            .collect();
        let mut out = Vec::with_capacity(exprs.len());
        let mut i = 0usize;
        while i < exprs.len() {
            let e = &exprs[i];
            if let Some(lit) = e
                .literal
                .as_ref()
                // Rust's older call preview presents an adjacent pointer/length
                // candidate. The qualified call arguments never use this heuristic.
                .filter(|_| {
                    self.dialect == RuntimeDialect::Rust || e.go_type.as_deref() == Some("string")
                })
            {
                if let Some(len) = exprs.get(i + 1).and_then(|n| n.value) {
                    if let Some(sub) = usize::try_from(len)
                        .ok()
                        .filter(|&len| len > 0)
                        .and_then(|len| lit.get(..len))
                    {
                        let q = serde_json::to_string(sub).unwrap_or_else(|_| e.text.clone());
                        out.push((q, None));
                        i += 2;
                        continue;
                    }
                }
            }
            out.push((e.text.clone(), e.go_type.clone()));
            i += 1;
        }
        out
    }

    fn emit_call(
        &mut self,
        insn: &Instruction,
        next_insns: &[&Instruction],
        lines: &mut Vec<(String, Vec<u64>)>,
        tail: bool,
    ) {
        let pc = insn.ip();
        let (target_hex, target_name) =
            resolve_insn_target(self.ctx, insn, self.fn_start, self.fn_end);
        let mut resolved_indirect: Option<String> = None;
        let callee = if let Some(ref name) = target_name {
            name.clone()
        } else if let Some(ref t) = target_hex {
            let trimmed = t.trim_start_matches("0x");
            format!("fn_{trimmed}")
        } else {
            let e = self.eval_op(insn, 0, pc);
            if e.text.contains("::") {
                resolved_indirect = Some(e.text.clone());
                e.text.clone()
            } else {
                format!("(*{})", e.text)
            }
        };

        let reg_order: &[CanonReg] = if self.dialect == RuntimeDialect::Go {
            &[
                CanonReg::Rax,
                CanonReg::Rbx,
                CanonReg::Rcx,
                CanonReg::Rdi,
                CanonReg::Rsi,
                CanonReg::R8,
                CanonReg::R9,
                CanonReg::R10,
                CanonReg::R11,
            ]
        } else {
            &[
                CanonReg::Rdi,
                CanonReg::Rsi,
                CanonReg::Rdx,
                CanonReg::Rcx,
                CanonReg::R8,
                CanonReg::R9,
            ]
        };
        let rich_args = self.format_args(reg_order);
        let arg_texts: Vec<String> = rich_args.iter().map(|(t, _)| t.clone()).collect();
        let arg_go_types: Vec<Option<String>> =
            rich_args.iter().map(|(_, gt)| gt.clone()).collect();

        let s = self.semi();
        let mut new_rax_type: Option<String> = None;
        let mut new_rax_cpp_type: Option<String> = None;
        let mut new_rax_var: Option<String> = None;
        let mut new_rbx_var: Option<(String, bool)> = None;
        let mut new_map_slot: Option<(String, String)> = None;

        // Detect Go multi-return `(v, err)` when upcoming instructions inspect `rbx`
        let next_reads_rbx = self.dialect == RuntimeDialect::Go
            && !tail
            && next_insns.iter().take(4).any(|ni| {
                matches!(ni.mnemonic(), Mnemonic::Test | Mnemonic::Cmp)
                    && ni.op_count() >= 1
                    && ni.op0_kind() == OpKind::Register
                    && matches!(ni.op0_register(), Register::RBX | Register::EBX)
            });

        // Detect Rust `?` try-propagation or `Result` check after call (`cmp eax, 1` or `test eax, eax`)
        let next_rust_result_ret = self.dialect == RuntimeDialect::Rust
            && !tail
            && next_insns.len() >= 2
            && matches!(next_insns[0].mnemonic(), Mnemonic::Test | Mnemonic::Cmp)
            && next_insns[0].op_count() >= 1
            && next_insns[0].op0_kind() == OpKind::Register
            && matches!(next_insns[0].op0_register(), Register::RAX | Register::EAX);

        let stmt = if self.dialect == RuntimeDialect::Go {
            match callee.as_str() {
                "runtime.deferreturn" if tail || next_insns.len() <= 2 => String::new(),
                "runtime.newobject" => {
                    let t = arg_go_types
                        .first()
                        .and_then(|o| o.clone())
                        .or_else(|| {
                            arg_texts.first().map(|a| {
                                a.trim_start_matches("type:")
                                    .trim_start_matches("&type:")
                                    .to_string()
                            })
                        })
                        .unwrap_or_else(|| "any".to_string());
                    new_rax_type = Some(t.clone());
                    let lhs = self.next_var("obj");
                    self.declared_vars.insert(lhs.clone());
                    new_rax_var = Some(lhs.clone());
                    if tail {
                        format!("return &{t}{{}}")
                    } else {
                        format!("{lhs} := &{t}{{}}")
                    }
                }
                "runtime.makeslice" => {
                    let t = arg_go_types
                        .first()
                        .and_then(|o| o.clone())
                        .unwrap_or_else(|| "byte".to_string());
                    let rest = if arg_texts.len() > 1 {
                        arg_texts[1..].join(", ")
                    } else {
                        "0".to_string()
                    };
                    if tail {
                        format!("return make([]{t}, {rest})")
                    } else {
                        format!("rax = make([]{t}, {rest})")
                    }
                }
                c if c.starts_with("runtime.makemap") => {
                    let t = arg_go_types
                        .first()
                        .and_then(|o| o.clone())
                        .unwrap_or_else(|| "map[any]any".to_string());
                    if tail {
                        format!("return make({t})")
                    } else {
                        format!("rax = make({t})")
                    }
                }
                "runtime.makechan" => {
                    let t = arg_go_types
                        .first()
                        .and_then(|o| o.clone())
                        .unwrap_or_else(|| "chan any".to_string());
                    let sz = arg_texts.get(1).cloned().unwrap_or_else(|| "0".to_string());
                    if tail {
                        format!("return make({t}, {sz})")
                    } else {
                        format!("rax = make({t}, {sz})")
                    }
                }
                "runtime.newproc" => {
                    let fn_arg = arg_texts
                        .first()
                        .cloned()
                        .unwrap_or_else(|| "func()".to_string());
                    format!("go {fn_arg}()")
                }
                c if c.starts_with("runtime.deferproc") => {
                    let fn_arg = arg_texts
                        .first()
                        .cloned()
                        .unwrap_or_else(|| "func()".to_string());
                    format!("defer {fn_arg}()")
                }
                "runtime.chansend1" => {
                    let ch = arg_texts
                        .first()
                        .cloned()
                        .unwrap_or_else(|| "ch".to_string());
                    let v = arg_texts
                        .get(1)
                        .cloned()
                        .unwrap_or_else(|| "val".to_string());
                    format!("{ch} <- {v}")
                }
                c if c.starts_with("runtime.chanrecv") => {
                    let ch = arg_texts
                        .first()
                        .cloned()
                        .unwrap_or_else(|| "ch".to_string());
                    if next_reads_rbx {
                        let v = self.next_var("v");
                        self.declared_vars.insert(v.clone());
                        new_rax_var = Some(v.clone());
                        new_rbx_var = Some(("ok".to_string(), false));
                        format!("{v}, ok := <-{ch}")
                    } else if tail {
                        format!("return <-{ch}")
                    } else {
                        format!("rax = <-{ch}")
                    }
                }
                c if c.starts_with("runtime.mapaccess1") => {
                    let m = arg_texts
                        .get(1)
                        .or(arg_texts.first())
                        .cloned()
                        .unwrap_or_else(|| "m".into());
                    let k = arg_texts.get(2).cloned().unwrap_or_else(|| "key".into());
                    format!("rax = {m}[{k}]")
                }
                c if c.starts_with("runtime.mapaccess2") => {
                    let m = arg_texts
                        .get(1)
                        .or(arg_texts.first())
                        .cloned()
                        .unwrap_or_else(|| "m".into());
                    let k = arg_texts.get(2).cloned().unwrap_or_else(|| "key".into());
                    let v = self.next_var("v");
                    self.declared_vars.insert(v.clone());
                    new_rax_var = Some(v.clone());
                    new_rbx_var = Some(("ok".to_string(), false));
                    format!("{v}, ok := {m}[{k}]")
                }
                c if c.starts_with("runtime.mapassign") => {
                    let m = arg_texts
                        .get(1)
                        .or(arg_texts.first())
                        .cloned()
                        .unwrap_or_else(|| "m".into());
                    let k = arg_texts.get(2).cloned().unwrap_or_else(|| "key".into());
                    new_map_slot = Some((m.clone(), k.clone()));
                    format!("// map slot &{m}[{k}]")
                }
                c if c.starts_with("runtime.mapdelete") => {
                    let m = arg_texts
                        .get(1)
                        .or(arg_texts.first())
                        .cloned()
                        .unwrap_or_else(|| "m".into());
                    let k = arg_texts.get(2).cloned().unwrap_or_else(|| "key".into());
                    format!("delete({m}, {k})")
                }
                "runtime.growslice" => {
                    let slice = arg_texts.first().cloned().unwrap_or_else(|| "slice".into());
                    let extra = arg_texts.get(1).cloned().unwrap_or_else(|| "...".into());
                    if tail {
                        format!("return append({slice}, {extra})")
                    } else {
                        format!("rax = append({slice}, {extra})")
                    }
                }
                "runtime.typedslicecopy" | "runtime.slicecopy" => {
                    let dst = arg_texts.first().cloned().unwrap_or_else(|| "dst".into());
                    let src = arg_texts.get(1).cloned().unwrap_or_else(|| "src".into());
                    format!("rax = copy({dst}, {src})")
                }
                c if c.starts_with("runtime.concatstring") => {
                    let parts: Vec<&str> = arg_texts
                        .iter()
                        .skip(usize::from(
                            arg_texts
                                .first()
                                .is_some_and(|a| a == "0" || a.starts_with("local_")),
                        ))
                        .map(String::as_str)
                        .collect();
                    let rhs = if parts.is_empty() {
                        format!("{callee}({})", arg_texts.join(", "))
                    } else {
                        parts.join(" + ")
                    };
                    format!("rax = {rhs}")
                }
                c if c.starts_with("runtime.slicebytetostring") => {
                    let b_arg = arg_texts
                        .get(1)
                        .or(arg_texts.first())
                        .cloned()
                        .unwrap_or_else(|| "b".into());
                    format!("rax = string({b_arg})")
                }
                "runtime.stringtoslicebyte" => {
                    let s_arg = arg_texts
                        .get(1)
                        .or(arg_texts.first())
                        .cloned()
                        .unwrap_or_else(|| "s".into());
                    format!("rax = []byte({s_arg})")
                }
                "runtime.memequal" => {
                    let a = arg_texts.first().cloned().unwrap_or_else(|| "a".into());
                    let b = arg_texts.get(1).cloned().unwrap_or_else(|| "b".into());
                    format!("rax = ({a} == {b})")
                }
                c if c.starts_with("runtime.assertI2I") || c.starts_with("runtime.assertE2I") => {
                    let t = arg_go_types
                        .first()
                        .and_then(|o| o.clone())
                        .unwrap_or_else(|| "T".into());
                    let x = arg_texts.get(1).cloned().unwrap_or_else(|| "x".into());
                    if next_reads_rbx || c.ends_with("2") {
                        let v = self.next_var("v");
                        self.declared_vars.insert(v.clone());
                        new_rax_var = Some(v.clone());
                        new_rbx_var = Some(("ok".to_string(), false));
                        format!("{v}, ok := {x}.({t})")
                    } else {
                        format!("rax = {x}.({t})")
                    }
                }
                c if c.starts_with("runtime.convT") => {
                    let x = arg_texts.first().cloned().unwrap_or_else(|| "x".into());
                    format!("rax = any({x})")
                }
                "runtime.selectgo" => format!(
                    "select {{ /* runtime.selectgo({}) */ }}",
                    arg_texts.join(", ")
                ),
                "runtime.gopanic" => format!("panic({})", arg_texts.join(", ")),
                _ => {
                    let call_str = format!("{callee}({})", arg_texts.join(", "));
                    if next_reads_rbx {
                        let v = self.next_var("v");
                        self.declared_vars.insert(v.clone());
                        self.declared_vars.insert("err".to_string());
                        new_rax_var = Some(v.clone());
                        new_rbx_var = Some(("err".to_string(), true));
                        format!("{v}, err := {call_str}")
                    } else if tail {
                        format!("return {call_str}")
                    } else {
                        format!("rax = {call_str}")
                    }
                }
            }
        } else if self.dialect == RuntimeDialect::Rust {
            if callee.contains("panicking::panic") || callee.contains("begin_panic") {
                format!("panic!({});", arg_texts.join(", "))
            } else if callee.contains("unwrap_failed") {
                format!(
                    "panic!(\"called Option/Result::unwrap() on Err/None: {}\");",
                    arg_texts.join(", ")
                )
            } else if callee.contains("drop_in_place") {
                let targ = arg_texts.first().cloned().unwrap_or_else(|| "val".into());
                format!("drop({targ}); // {callee}")
            } else {
                let call_str = format!("{callee}({})", arg_texts.join(", "));
                if tail {
                    format!("return {call_str};")
                } else if next_rust_result_ret {
                    let v = self.next_var("res");
                    self.declared_vars.insert(v.clone());
                    new_rax_var = Some(v.clone());
                    format!("let {v} = {call_str};")
                } else {
                    format!("rax = {call_str};")
                }
            }
        } else if self.dialect == RuntimeDialect::NativeCpp {
            if callee.starts_with("operator new") {
                let v = self.next_var("obj");
                self.pending_alloc = Some((CanonReg::Rax, v.clone(), lines.len()));
                new_rax_var = Some(v.clone());
                format!("auto* {v} = operator new({});", arg_texts.join(", "))
            } else if callee.starts_with("operator delete") {
                let p = arg_texts.first().cloned().unwrap_or_else(|| "ptr".into());
                format!("delete {p};")
            } else if callee == "__cxa_throw" {
                let e = arg_texts.first().cloned().unwrap_or_else(|| "err".into());
                let ti = arg_texts.get(1).cloned().unwrap_or_default();
                format!("throw /* {ti} */ {e};")
            } else if let Some(ref virt) = resolved_indirect {
                let obj_arg = arg_texts.first().cloned().unwrap_or_else(|| "this".into());
                let rest = if arg_texts.len() > 1 {
                    arg_texts[1..].join(", ")
                } else {
                    String::new()
                };
                let base_virt = virt.find('(').map(|idx| &virt[..idx]).unwrap_or(virt);
                let short_method = base_virt.rsplit("::").next().unwrap_or(base_virt);
                if tail {
                    format!("return {obj_arg}->{short_method}({rest});")
                } else {
                    format!("rax = {obj_arg}->{short_method}({rest});")
                }
            } else if callee.contains("::") {
                let base_callee = callee
                    .find('(')
                    .map(|idx| &callee[..idx])
                    .unwrap_or(&callee);
                if let Some((Some(cls), _)) = crate::code_idioms::parse_cpp_params(&callee) {
                    new_rax_cpp_type = Some(cls.clone());
                    let method_nm = base_callee.rsplit("::").next().unwrap_or("");
                    if method_nm == cls {
                        if let Some((_reg, alloc_var, alloc_idx)) = self.pending_alloc.take() {
                            if arg_texts.first() == Some(&alloc_var) && alloc_idx < lines.len() {
                                let rest = if arg_texts.len() > 1 {
                                    arg_texts[1..].join(", ")
                                } else {
                                    String::new()
                                };
                                lines[alloc_idx].0 =
                                    format!("{cls}* {alloc_var} = new {cls}({rest});");
                                new_rax_var = Some(alloc_var);
                            }
                        }
                    }
                }
                if new_rax_var.is_some() {
                    String::new()
                } else {
                    let call_str = format!("{base_callee}({})", arg_texts.join(", "));
                    if tail {
                        format!("return {call_str};")
                    } else {
                        format!("rax = {call_str};")
                    }
                }
            } else {
                let call_str = format!("{callee}({})", arg_texts.join(", "));
                if tail {
                    format!("return {call_str};")
                } else {
                    format!("rax = {call_str};")
                }
            }
        } else if let Some(cproto) = lookup_c_prototype(&callee) {
            let mut fmt_args = arg_texts.clone();
            if !cproto.arg_names.is_empty() && !cproto.arg_names.ends_with(&["..."]) {
                fmt_args.truncate(cproto.arg_names.len());
            }
            for (idx, a) in fmt_args.iter_mut().enumerate() {
                if let Some((fi, fkind)) = cproto.flag_arg {
                    if idx == fi {
                        if let Some(ann) = annotate_c_arg(fkind, a) {
                            *a = ann;
                        }
                    }
                }
                if idx == 0 && a == "0" && (callee == "mmap" || callee == "fflush") {
                    *a = "NULL".to_string();
                }
            }
            let call_str = format!("{callee}({})", fmt_args.join(", "));
            if tail {
                format!("return {call_str};")
            } else if cproto.ret_type == "void" || cproto.ret_name.is_empty() {
                format!("{call_str};")
            } else {
                let v = self.next_var(cproto.ret_name);
                new_rax_var = Some(v.clone());
                format!("{} {v} = {call_str};", cproto.ret_type)
            }
        } else {
            let call_str = format!("{callee}({})", arg_texts.join(", "));
            if tail {
                format!("return {call_str}{s}")
            } else {
                format!("rax = {call_str}{s}")
            }
        };

        self.calls.push(CallSite {
            pc: format!("{pc:#x}"),
            caller: format!("{:#x}", self.fn_start),
            target: target_hex,
            target_name: target_name.or(resolved_indirect),
            args: arg_texts,
            tail,
            evidence: Default::default(),
            input_candidates: Vec::new(),
        });
        if self.emit_text && !stmt.is_empty() {
            lines.push((stmt, vec![pc]));
        }
        self.clear_caller_saved();
        if let Some(v) = new_rax_var {
            self.env.insert(CanonReg::Rax, Expr::atom(v));
        }
        if let Some((bvar, is_err)) = new_rbx_var {
            self.env.insert(CanonReg::Rbx, Expr::atom(bvar));
            if is_err {
                self.reg_error_role.insert(CanonReg::Rbx);
            }
        }
        if let Some((m, k)) = new_map_slot {
            self.env.insert(
                CanonReg::Rax,
                Expr {
                    text: format!("&{m}[{k}]"),
                    value: None,
                    literal: None,
                    go_type: None,
                    cpp_type: None,
                    vtable_of: None,
                    map_slot: Some((m, k)),
                    live_note: None,
                    prec: 0,
                },
            );
        }
        if let Some(gt) = new_rax_type {
            self.reg_go_types.insert(CanonReg::Rax, gt);
        }
        if let Some(ct) = new_rax_cpp_type {
            self.reg_cpp_types.insert(CanonReg::Rax, ct);
        }
    }
}

#[derive(Debug, Clone)]
enum BlockTerm {
    Return(String),
    CondBranch {
        cond: String,
        inv_cond: String,
        true_target: u64,
        false_target: Option<u64>,
    },
    UncondJump(u64),
    TailCall,
    IndirectJump(String),
    Fallthrough(Option<u64>),
    Trap,
}

#[derive(Debug, Clone)]
struct LiftedBlock {
    start: u64,
    stmts: Vec<(String, Vec<u64>)>,
    term: BlockTerm,
    elided: bool,
}

#[derive(Clone, Default)]
struct SavedBlockEnv {
    env: BTreeMap<CanonReg, Expr>,
    reg_go_types: BTreeMap<CanonReg, String>,
    reg_cpp_types: BTreeMap<CanonReg, String>,
    reg_vtable_of: BTreeMap<CanonReg, String>,
    reg_error_role: BTreeSet<CanonReg>,
}

fn format_go_condition(cond: String) -> String {
    match cond.as_str() {
        "err != 0" => "err != nil".to_string(),
        "err == 0" => "err == nil".to_string(),
        "ok != 0" => "ok".to_string(),
        "ok == 0" => "!ok".to_string(),
        _ => cond
            .replace("err != 0", "err != nil")
            .replace("err == 0", "err == nil"),
    }
}

#[allow(clippy::too_many_arguments)]
fn lift_and_render(
    core: &ElfCore,
    ctx: &ElfAnalysisContext,
    fn_start: u64,
    fn_end: u64,
    display_name: &str,
    insns: &[Instruction],
    blocks: &[CfgBlock],
    dialect: RuntimeDialect,
    go_ctx: Option<&GoCodeContext>,
    native_ctx: Option<&NativeCodeContext>,
    source_loc: Option<(&str, u32)>,
    emit_text: bool,
) -> (Option<PseudocodeOutput>, Vec<CallSite>, Vec<LiteralRef>) {
    let mut b_starts: Vec<u64> = blocks
        .iter()
        .filter_map(|b| u64::from_str_radix(b.start.trim_start_matches("0x"), 16).ok())
        .collect();
    if b_starts.is_empty() && !insns.is_empty() {
        b_starts.push(insns[0].ip());
    }
    let block_idx_by_start: HashMap<u64, usize> =
        b_starts.iter().enumerate().map(|(i, &s)| (s, i)).collect();

    // Partition raw instructions into block slices
    let mut block_insns: Vec<Vec<&Instruction>> = vec![Vec::new(); b_starts.len()];
    for insn in insns {
        let pos = b_starts.partition_point(|&s| s <= insn.ip());
        if pos > 0 {
            block_insns[pos - 1].push(insn);
        }
    }

    // BFS propagation of initial RSP delta per block across CFG edges
    let mut block_rsp_entry: Vec<Option<i64>> = vec![None; b_starts.len()];
    let mut block_preds: Vec<Vec<usize>> = vec![Vec::new(); b_starts.len()];
    if !b_starts.is_empty() {
        let mut q = std::collections::VecDeque::new();
        block_rsp_entry[0] = Some(0);
        q.push_back(0usize);
        while let Some(bi) = q.pop_front() {
            let mut cur_rsp = block_rsp_entry[bi].unwrap_or(0);
            for insn in &block_insns[bi] {
                match insn.mnemonic() {
                    Mnemonic::Push => cur_rsp -= 8,
                    Mnemonic::Pop => cur_rsp += 8,
                    Mnemonic::Sub
                        if insn.op0_kind() == OpKind::Register
                            && insn.op0_register() == Register::RSP =>
                    {
                        if matches!(
                            insn.op1_kind(),
                            OpKind::Immediate8
                                | OpKind::Immediate16
                                | OpKind::Immediate32
                                | OpKind::Immediate8to16
                                | OpKind::Immediate8to32
                                | OpKind::Immediate8to64
                                | OpKind::Immediate32to64
                        ) {
                            let v = match insn.op1_kind() {
                                OpKind::Immediate8to64 => insn.immediate8to64(),
                                OpKind::Immediate32to64 => insn.immediate32to64(),
                                OpKind::Immediate32 => insn.immediate32() as i32 as i64,
                                _ => insn.immediate8() as i64,
                            };
                            cur_rsp -= v;
                        }
                    }
                    Mnemonic::Add
                        if insn.op0_kind() == OpKind::Register
                            && insn.op0_register() == Register::RSP =>
                    {
                        if matches!(
                            insn.op1_kind(),
                            OpKind::Immediate8
                                | OpKind::Immediate16
                                | OpKind::Immediate32
                                | OpKind::Immediate8to16
                                | OpKind::Immediate8to32
                                | OpKind::Immediate8to64
                                | OpKind::Immediate32to64
                        ) {
                            let v = match insn.op1_kind() {
                                OpKind::Immediate8to64 => insn.immediate8to64(),
                                OpKind::Immediate32to64 => insn.immediate32to64(),
                                OpKind::Immediate32 => insn.immediate32() as i32 as i64,
                                _ => insn.immediate8() as i64,
                            };
                            cur_rsp += v;
                        }
                    }
                    _ => {}
                }
            }
            let last = block_insns[bi].last().copied();
            let mut succs = Vec::new();
            if let Some(last) = last {
                match last.flow_control() {
                    FlowControl::ConditionalBranch => {
                        if let Some(&ti) = block_idx_by_start.get(&last.near_branch_target()) {
                            succs.push(ti);
                        }
                        if bi + 1 < b_starts.len() {
                            succs.push(bi + 1);
                        }
                    }
                    FlowControl::UnconditionalBranch => {
                        let t = last.near_branch_target();
                        if t >= fn_start && t < fn_end {
                            if let Some(&ti) = block_idx_by_start.get(&t) {
                                succs.push(ti);
                            }
                        }
                    }
                    FlowControl::Return | FlowControl::IndirectBranch | FlowControl::Exception => {}
                    _ => {
                        if bi + 1 < b_starts.len() {
                            succs.push(bi + 1);
                        }
                    }
                }
            }
            for s in succs {
                if !block_preds[s].contains(&bi) {
                    block_preds[s].push(bi);
                }
                if block_rsp_entry[s].is_none() {
                    block_rsp_entry[s] = Some(cur_rsp);
                    q.push_back(s);
                }
            }
        }
    }

    // Detect Go prologue stack check (`cmp rsp, [r14+0x10]; jbe morestack_block`)
    let mut elided_morestack_block: Option<usize> = None;
    let mut skip_block0_stackcheck = false;
    if dialect == RuntimeDialect::Go && !block_insns.is_empty() {
        let b0 = &block_insns[0];
        if b0.len() >= 2 {
            let last = b0[b0.len() - 1];
            let prev = b0[b0.len() - 2];
            let is_stack_cmp = prev.mnemonic() == Mnemonic::Cmp
                && prev.op0_kind() == OpKind::Register
                && prev.op0_register() == Register::RSP
                && prev.op1_kind() == OpKind::Memory
                && prev.memory_base() == Register::R14
                && prev.memory_displacement64() == 0x10;
            if is_stack_cmp
                && matches!(last.mnemonic(), Mnemonic::Jbe | Mnemonic::Jb)
                && matches!(
                    last.op0_kind(),
                    OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
                )
            {
                let t = last.near_branch_target();
                if let Some(&m_idx) = block_idx_by_start.get(&t) {
                    let calls_morestack = block_insns[m_idx].iter().any(|ins| {
                        matches!(
                            ins.flow_control(),
                            FlowControl::Call | FlowControl::UnconditionalBranch
                        ) && resolve_insn_target(ctx, ins, fn_start, fn_end)
                            .1
                            .is_some_and(|n| n.contains("morestack"))
                    });
                    if calls_morestack {
                        skip_block0_stackcheck = true;
                        elided_morestack_block = Some(m_idx);
                    }
                }
            }
        }
    }

    let mut state = LiftState {
        core,
        ctx,
        fn_start,
        fn_end,
        dialect,
        go_ctx,
        native_ctx,
        emit_text,
        env: BTreeMap::new(),
        reg_go_types: BTreeMap::new(),
        reg_cpp_types: BTreeMap::new(),
        reg_vtable_of: BTreeMap::new(),
        reg_error_role: BTreeSet::new(),
        assigned: BTreeSet::new(),
        declared_vars: BTreeSet::new(),
        flags: None,
        literals: Vec::new(),
        calls: Vec::new(),
        slot_names: BTreeMap::new(),
        emitted_notes: HashSet::new(),
        rsp_delta: 0,
        rbp_delta: None,
        var_seq: 0,
        pending_alloc: None,
    };
    let mut instruction_info = InstructionInfoFactory::new();
    let mut unsupported = BTreeSet::new();

    let tag = match dialect {
        RuntimeDialect::Go => DialectTag::Go,
        RuntimeDialect::Rust => DialectTag::Rust,
        RuntimeDialect::NativeCpp => DialectTag::NativeCpp,
        RuntimeDialect::NativeC => DialectTag::NativeC,
    };
    let go_sig = go_ctx.and_then(|g| g.func_signatures.get(&fn_start));
    let abi = analyze_function_abi(insns, ctx, fn_start, display_name, tag, go_sig);
    for (rname, bname) in &abi.initial_bindings {
        if let Some(reg) = LiftState::reg_from_name(rname) {
            let mut expr = Expr::atom(bname.clone());
            if let Some(gt) = abi
                .initial_go_types
                .get(rname)
                .or_else(|| abi.initial_go_types.get(bname))
            {
                expr.go_type = Some(gt.clone());
                state.reg_go_types.insert(reg.clone(), gt.clone());
            }
            if let Some(ct) = abi
                .initial_cpp_types
                .get(rname)
                .or_else(|| abi.initial_cpp_types.get(bname))
            {
                expr.cpp_type = Some(ct.clone());
                state.reg_cpp_types.insert(reg.clone(), ct.clone());
            }
            state.env.insert(reg, expr);
        }
    }
    if dialect == RuntimeDialect::Rust
        && abi.rust_sret_reg.as_deref() == Some("rdi")
        && !state.env.contains_key(&CanonReg::Rdi)
    {
        state.env.insert(CanonReg::Rdi, Expr::atom("sret"));
    }

    let snapshot_env = |st: &LiftState<'_>| SavedBlockEnv {
        env: st.env.clone(),
        reg_go_types: st.reg_go_types.clone(),
        reg_cpp_types: st.reg_cpp_types.clone(),
        reg_vtable_of: st.reg_vtable_of.clone(),
        reg_error_role: st.reg_error_role.clone(),
    };
    let mut outgoing_envs: Vec<Option<SavedBlockEnv>> = vec![None; b_starts.len()];
    let mut lifted_blocks: Vec<LiftedBlock> = Vec::with_capacity(b_starts.len());

    for (bi, &b_start) in b_starts.iter().enumerate() {
        if elided_morestack_block == Some(bi) {
            lifted_blocks.push(LiftedBlock {
                start: b_start,
                stmts: Vec::new(),
                term: BlockTerm::Trap,
                elided: true,
            });
            continue;
        }
        if bi > 0 {
            if block_preds[bi].len() == 1 {
                let pi = block_preds[bi][0];
                if let Some(saved) = outgoing_envs[pi].clone() {
                    state.env = saved.env;
                    state.reg_go_types = saved.reg_go_types;
                    state.reg_cpp_types = saved.reg_cpp_types;
                    state.reg_vtable_of = saved.reg_vtable_of;
                    state.reg_error_role = saved.reg_error_role;
                } else {
                    state.env.clear();
                    state.reg_go_types.clear();
                    state.reg_cpp_types.clear();
                    state.reg_vtable_of.clear();
                    state.reg_error_role.clear();
                }
            } else {
                state.env.clear();
                state.reg_go_types.clear();
                state.reg_cpp_types.clear();
                state.reg_vtable_of.clear();
                state.reg_error_role.clear();
            }
            state.assigned.clear();
            state.flags = None;
            state.pending_alloc = None;
        }
        if let Some(d) = block_rsp_entry[bi] {
            state.rsp_delta = d;
        }

        let bin = &block_insns[bi];
        let limit = if bi == 0 && skip_block0_stackcheck && bin.len() >= 2 {
            bin.len() - 2
        } else {
            bin.len()
        };
        let mut stmts: Vec<(String, Vec<u64>)> = Vec::new();
        let mut term: Option<BlockTerm> = None;

        for (ii, insn) in bin[..limit].iter().enumerate() {
            let pc = insn.ip();
            let remaining = &bin[ii + 1..limit];
            match insn.flow_control() {
                FlowControl::Call | FlowControl::IndirectCall => {
                    let (_, tname) = resolve_insn_target(ctx, insn, fn_start, fn_end);
                    if dialect == RuntimeDialect::Go
                        && tname
                            .as_deref()
                            .is_some_and(|n| n.starts_with("runtime.gcWriteBarrier"))
                    {
                        continue;
                    }
                    state.emit_call(insn, remaining, &mut stmts, false);
                    continue;
                }
                FlowControl::Return => {
                    let s = state.semi();
                    let rv = state.read_reg(CanonReg::Rax);
                    if dialect == RuntimeDialect::Go
                        && (abi.go_multi_return || state.reg_error_role.contains(&CanonReg::Rbx))
                        && (state.env.contains_key(&CanonReg::Rbx)
                            || state.assigned.contains(&CanonReg::Rbx))
                    {
                        let rb = state.read_reg(CanonReg::Rbx);
                        let rb_txt = if rb.text == "0" {
                            "nil"
                        } else {
                            rb.text.as_str()
                        };
                        let ra_txt = if rv.text == "0" && rb_txt != "nil" {
                            "nil"
                        } else {
                            rv.text.as_str()
                        };
                        term = Some(BlockTerm::Return(format!("return {ra_txt}, {rb_txt}{s}")));
                    } else if dialect == RuntimeDialect::Rust
                        && abi.rust_sret_reg.is_some()
                        && rv.text == "sret"
                    {
                        term = Some(BlockTerm::Return("return sret;".to_string()));
                    } else {
                        term = Some(BlockTerm::Return(format!("return {}{s}", rv.text)));
                    }
                    break;
                }
                FlowControl::UnconditionalBranch | FlowControl::IndirectBranch => {
                    if matches!(
                        insn.op0_kind(),
                        OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
                    ) {
                        let t = insn.near_branch_target();
                        if t < fn_start || t >= fn_end {
                            state.emit_call(insn, &[], &mut stmts, true);
                            term = Some(BlockTerm::TailCall);
                        } else {
                            let ti = block_idx_by_start.get(&t).copied();
                            if ti.is_none_or(|idx| block_preds[idx].len() > 1) {
                                state.flush_assigned(pc, &mut stmts);
                            }
                            term = Some(BlockTerm::UncondJump(t));
                        }
                    } else {
                        let e = state.eval_op(insn, 0, pc);
                        state.flush_assigned(pc, &mut stmts);
                        term = Some(BlockTerm::IndirectJump(e.text));
                    }
                    break;
                }
                FlowControl::ConditionalBranch => {
                    state.flush_assigned(pc, &mut stmts);
                    let mut cond = format_condition(insn.mnemonic(), &state.flags);
                    let mut inv_cond = format_condition(invert_jcc(insn.mnemonic()), &state.flags);
                    if dialect == RuntimeDialect::Go {
                        cond = format_go_condition(cond);
                        inv_cond = format_go_condition(inv_cond);
                    }
                    let t = insn.near_branch_target();
                    let false_target = b_starts.get(bi + 1).copied();
                    if matches!(
                        insn.op0_kind(),
                        OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
                    ) {
                        term = Some(BlockTerm::CondBranch {
                            cond,
                            inv_cond,
                            true_target: t,
                            false_target,
                        });
                    }
                    break;
                }
                FlowControl::Exception => {
                    let s = state.semi();
                    term = Some(BlockTerm::Return(format!(
                        "trap() // {:?}{s}",
                        insn.mnemonic()
                    )));
                    break;
                }
                _ => {}
            }

            if insn.mnemonic() == Mnemonic::Syscall {
                let nr = state.read_reg(CanonReg::Rax).value.unwrap_or(-1);
                let sname = syscall_name(nr);
                let sys_args = [
                    CanonReg::Rdi,
                    CanonReg::Rsi,
                    CanonReg::Rdx,
                    CanonReg::R10,
                    CanonReg::R8,
                    CanonReg::R9,
                ];
                let args: Vec<String> = state
                    .format_args(&sys_args)
                    .into_iter()
                    .map(|(a, _)| a)
                    .collect();
                let s = state.semi();
                stmts.push((
                    format!("rax = syscall_{sname}({}){s}", args.join(", ")),
                    vec![pc],
                ));
                state.clear_caller_saved();
                continue;
            }

            let s = state.semi();
            match insn.mnemonic() {
                Mnemonic::Nop | Mnemonic::Endbr64 | Mnemonic::Endbr32 => {}
                Mnemonic::Push => {
                    state.rsp_delta -= 8;
                }
                Mnemonic::Pop => {
                    state.rsp_delta += 8;
                    if let Some((reg, _, _)) = CanonReg::from_iced(insn.op0_register()) {
                        state.forget_reg(&reg);
                    }
                }
                Mnemonic::Sub
                    if insn.op0_kind() == OpKind::Register
                        && insn.op0_register() == Register::RSP =>
                {
                    let v = state.eval_op(insn, 1, pc).value.unwrap_or(0);
                    state.rsp_delta -= v;
                }
                Mnemonic::Add
                    if insn.op0_kind() == OpKind::Register
                        && insn.op0_register() == Register::RSP =>
                {
                    let v = state.eval_op(insn, 1, pc).value.unwrap_or(0);
                    state.rsp_delta += v;
                }
                Mnemonic::Mov | Mnemonic::Movzx | Mnemonic::Movsx | Mnemonic::Movsxd => {
                    if insn.op0_kind() == OpKind::Register && insn.op1_kind() == OpKind::Register {
                        let dst = insn.op0_register();
                        let src = insn.op1_register();
                        if dst == Register::RBP && src == Register::RSP {
                            state.rbp_delta = Some(state.rsp_delta);
                            continue;
                        }
                        if let Some((dreg, _, _)) = CanonReg::from_iced(dst) {
                            let sval = state.eval_op(insn, 1, pc);
                            state.set_reg(dreg, sval, pc, &mut stmts);
                        }
                    } else if insn.op0_kind() == OpKind::Register {
                        if let Some((dreg, _, _)) = CanonReg::from_iced(insn.op0_register()) {
                            let sval = state.eval_op(insn, 1, pc);
                            state.set_reg(dreg, sval, pc, &mut stmts);
                        }
                    } else if insn.op0_kind() == OpKind::Memory {
                        let (slot, addr_e) = state.eval_mem_addr(insn, pc);
                        let rhs = state.eval_op(insn, 1, pc);
                        let note = state.live_comment(addr_e.live_note.as_deref());
                        if let Some((m, k)) = addr_e.map_slot {
                            stmts.push((format!("{m}[{k}] = {}{s}{note}", rhs.text), vec![pc]));
                        } else if let Some(sl) = slot {
                            let (pfx, assign_op) = state.bind_prefix(&sl);
                            stmts.push((
                                format!("{pfx}{sl} {assign_op} {}{s}{note}", rhs.text),
                                vec![pc],
                            ));
                        } else if matches!(
                            dialect,
                            RuntimeDialect::NativeC | RuntimeDialect::NativeCpp
                        ) {
                            let lhs = format_c_member_deref(&addr_e.text)
                                .unwrap_or_else(|| format!("*({})", addr_e.text));
                            stmts.push((format!("{lhs} = {}{s}{note}", rhs.text), vec![pc]));
                        } else {
                            stmts.push((
                                format!("*({}) = {}{s}{note}", addr_e.text, rhs.text),
                                vec![pc],
                            ));
                        }
                    }
                }
                Mnemonic::Movups | Mnemonic::Movaps | Mnemonic::Movdqu => {
                    if insn.op0_kind() == OpKind::Memory {
                        let (slot, addr_e) = state.eval_mem_addr(insn, pc);
                        let rhs = state.eval_op(insn, 1, pc);
                        let note = state.live_comment(addr_e.live_note.as_deref());
                        if let Some(sl) = slot {
                            stmts.push((format!("{sl} = {}{s}{note}", rhs.text), vec![pc]));
                        } else {
                            stmts.push((
                                format!("*({}) = {}{s}{note}", addr_e.text, rhs.text),
                                vec![pc],
                            ));
                        }
                    }
                }
                Mnemonic::Lea => {
                    if insn.op0_kind() == OpKind::Register {
                        if let Some((dreg, _, _)) = CanonReg::from_iced(insn.op0_register()) {
                            if dreg != CanonReg::Rsp {
                                let (_, addr_e) = state.eval_mem_addr(insn, pc);
                                state.set_reg(dreg, addr_e, pc, &mut stmts);
                            }
                        }
                    }
                }
                Mnemonic::Xor => {
                    if insn.op0_kind() == OpKind::Register
                        && insn.op1_kind() == OpKind::Register
                        && insn.op0_register() == insn.op1_register()
                    {
                        if let Some((dreg, _, _)) = CanonReg::from_iced(insn.op0_register()) {
                            state.set_reg(dreg.clone(), Expr::imm(0), pc, &mut stmts);
                            state.flags = Some(("test".to_string(), Expr::imm(0), Expr::imm(0)));
                        }
                    } else if insn.op0_kind() == OpKind::Register {
                        if let Some((dreg, _, _)) = CanonReg::from_iced(insn.op0_register()) {
                            let a = state.read_reg(dreg.clone());
                            let b = state.eval_op(insn, 1, pc);
                            let res = Expr::op(
                                format!("{} ^ {}", a.paren(6), b.paren(6)),
                                a.value.zip(b.value).map(|(x, y)| x ^ y),
                                6,
                            );
                            state.flags = Some(("test".to_string(), res.clone(), res.clone()));
                            state.set_reg(dreg, res, pc, &mut stmts);
                        }
                    }
                }
                Mnemonic::Xorps | Mnemonic::Pxor => {
                    if insn.op0_kind() == OpKind::Register
                        && insn.op1_kind() == OpKind::Register
                        && insn.op0_register() == insn.op1_register()
                    {
                        let rname = format!("{:?}", insn.op0_register()).to_lowercase();
                        stmts.push((format!("{rname} = 0{s}"), vec![pc]));
                    }
                }
                Mnemonic::Add
                | Mnemonic::Sub
                | Mnemonic::And
                | Mnemonic::Or
                | Mnemonic::Imul
                | Mnemonic::Shl
                | Mnemonic::Sal
                | Mnemonic::Shr
                | Mnemonic::Sar => {
                    if insn.op0_kind() == OpKind::Register && insn.op_count() >= 2 {
                        if let Some((dreg, _, _)) = CanonReg::from_iced(insn.op0_register()) {
                            let op_sym = match insn.mnemonic() {
                                Mnemonic::Add => "+",
                                Mnemonic::Sub => "-",
                                Mnemonic::And => "&",
                                Mnemonic::Or => "|",
                                Mnemonic::Shl | Mnemonic::Sal => "<<",
                                Mnemonic::Shr | Mnemonic::Sar => ">>",
                                _ => "*",
                            };
                            let a = if insn.op_count() == 3 {
                                state.eval_op(insn, 1, pc)
                            } else {
                                state.read_reg(dreg.clone())
                            };
                            let b = state.eval_op(insn, insn.op_count() - 1, pc);
                            let combined_val = match insn.mnemonic() {
                                Mnemonic::Add => {
                                    a.value.zip(b.value).map(|(x, y)| x.wrapping_add(y))
                                }
                                Mnemonic::Sub => {
                                    a.value.zip(b.value).map(|(x, y)| x.wrapping_sub(y))
                                }
                                Mnemonic::And => a.value.zip(b.value).map(|(x, y)| x & y),
                                Mnemonic::Or => a.value.zip(b.value).map(|(x, y)| x | y),
                                _ => None,
                            };
                            let res = Expr::op(
                                format!("{} {op_sym} {}", a.paren(3), b.paren(3)),
                                combined_val,
                                3,
                            );
                            if insn.mnemonic() == Mnemonic::Imul {
                                state.flags = None;
                            } else {
                                state.flags = Some(("test".to_string(), res.clone(), res.clone()));
                            }
                            state.set_reg(dreg, res, pc, &mut stmts);
                        }
                    }
                }
                Mnemonic::Inc | Mnemonic::Dec => {
                    let op_sym = if insn.mnemonic() == Mnemonic::Inc {
                        "+"
                    } else {
                        "-"
                    };
                    if insn.op0_kind() == OpKind::Register {
                        if let Some((dreg, _, _)) = CanonReg::from_iced(insn.op0_register()) {
                            let a = state.read_reg(dreg.clone());
                            let res = Expr::op(
                                format!("{} {op_sym} 1", a.paren(3)),
                                a.value.map(|v| {
                                    if op_sym == "+" {
                                        v.wrapping_add(1)
                                    } else {
                                        v.wrapping_sub(1)
                                    }
                                }),
                                3,
                            );
                            state.flags = Some(("test".to_string(), res.clone(), res.clone()));
                            state.set_reg(dreg, res, pc, &mut stmts);
                        }
                    } else if insn.op0_kind() == OpKind::Memory {
                        let (sl, addr_e) = state.eval_mem_addr(insn, pc);
                        let loc = sl.unwrap_or_else(|| format!("*({})", addr_e.text));
                        stmts.push((format!("{loc} = {loc} {op_sym} 1{s}"), vec![pc]));
                        state.flags =
                            Some(("test".to_string(), Expr::atom(loc.clone()), Expr::atom(loc)));
                    }
                }
                Mnemonic::Neg | Mnemonic::Not => {
                    let prefix_op = if insn.mnemonic() == Mnemonic::Neg {
                        "-"
                    } else if dialect == RuntimeDialect::Go {
                        "^"
                    } else {
                        "~"
                    };
                    if insn.op0_kind() == OpKind::Register {
                        if let Some((dreg, _, _)) = CanonReg::from_iced(insn.op0_register()) {
                            let a = state.read_reg(dreg.clone());
                            let res = Expr::op(
                                format!("{prefix_op}{}", a.paren(1)),
                                a.value.map(|v| {
                                    if insn.mnemonic() == Mnemonic::Neg {
                                        v.wrapping_neg()
                                    } else {
                                        !v
                                    }
                                }),
                                1,
                            );
                            state.flags = (insn.mnemonic() == Mnemonic::Neg)
                                .then(|| ("test".to_string(), res.clone(), res.clone()));
                            state.set_reg(dreg, res, pc, &mut stmts);
                        }
                    }
                }
                Mnemonic::Cdqe => {
                    let a = state.read_reg(CanonReg::Rax);
                    state.set_reg(
                        CanonReg::Rax,
                        Expr::atom(format!("int64(int32({}))", a.text)),
                        pc,
                        &mut stmts,
                    );
                }
                Mnemonic::Xchg => {
                    if insn.op0_kind() == OpKind::Register && insn.op1_kind() == OpKind::Register {
                        if let (Some((r0, _, _)), Some((r1, _, _))) = (
                            CanonReg::from_iced(insn.op0_register()),
                            CanonReg::from_iced(insn.op1_register()),
                        ) {
                            let v0 = state.read_reg(r0.clone());
                            let v1 = state.read_reg(r1.clone());
                            state.set_reg(r0, v1, pc, &mut stmts);
                            state.set_reg(r1, v0, pc, &mut stmts);
                        }
                    }
                }
                Mnemonic::Cmp => {
                    let a = state.eval_op(insn, 0, pc);
                    let b = state.eval_op(insn, 1, pc);
                    state.flags = Some(("cmp".to_string(), a, b));
                }
                Mnemonic::Test => {
                    let a = state.eval_op(insn, 0, pc);
                    let b = state.eval_op(insn, 1, pc);
                    state.flags = Some(("test".to_string(), a, b));
                }
                m if is_setcc(m) => {
                    if insn.op0_kind() == OpKind::Register {
                        if let Some((dreg, _, _)) = CanonReg::from_iced(insn.op0_register()) {
                            let cond = format_setcc(m, &state.flags);
                            state.set_reg(dreg, Expr::atom(format!("({cond})")), pc, &mut stmts);
                        }
                    }
                }
                m if is_cmovcc(m) && insn.op0_kind() == OpKind::Register => {
                    if let Some((dreg, _, _)) = CanonReg::from_iced(insn.op0_register()) {
                        let cond = format_setcc(m, &state.flags);
                        let dst_v = state.read_reg(dreg.clone());
                        let src_v = state.eval_op(insn, 1, pc);
                        stmts.push((
                            format!(
                                "if {cond} {{ {} = {}{s} }} else {{ {} = {}{s} }}",
                                dreg.name(),
                                src_v.text,
                                dreg.name(),
                                dst_v.text
                            ),
                            vec![pc],
                        ));
                        state.set_reg(dreg.clone(), Expr::atom(dreg.name()), pc, &mut stmts);
                    }
                }
                _ => {
                    let mnemonic = insn.mnemonic();
                    if mnemonic == Mnemonic::Int3 {
                        continue;
                    }
                    unsupported.insert(format!("{mnemonic:?}"));
                    state.flush_assigned(pc, &mut stmts);
                    let info = instruction_info.info(insn);
                    for used in info.used_registers() {
                        if matches!(
                            used.access(),
                            OpAccess::Write
                                | OpAccess::CondWrite
                                | OpAccess::ReadWrite
                                | OpAccess::ReadCondWrite
                        ) {
                            if let Some((reg, _, _)) = CanonReg::from_iced(used.register()) {
                                state.forget_reg(&reg);
                            }
                        }
                    }
                    if insn.rflags_modified() != 0 {
                        state.flags = None;
                    }
                    stmts.push((
                        format!("// instruction effect unresolved ({mnemonic:?})"),
                        vec![pc],
                    ));
                }
            }
        }

        // Flush block-end conditional jump if Go prologue stack-check was stripped cleanly
        let final_term = match term {
            Some(t) => t,
            None => {
                let next_b = b_starts.get(bi + 1).copied();
                if let Some(ni) = next_b.and_then(|s| block_idx_by_start.get(&s).copied()) {
                    if block_preds[ni].len() == 1 {
                        outgoing_envs[bi] = Some(snapshot_env(&state));
                    } else if let Some(last) = bin.last() {
                        state.flush_assigned(last.ip(), &mut stmts);
                    }
                }
                BlockTerm::Fallthrough(next_b)
            }
        };
        if let BlockTerm::UncondJump(t_va) = final_term {
            if let Some(&ti) = block_idx_by_start.get(&t_va) {
                if block_preds[ti].len() == 1 {
                    outgoing_envs[bi] = Some(snapshot_env(&state));
                }
            }
        }
        if bi == 0 && skip_block0_stackcheck && !matches!(final_term, BlockTerm::Fallthrough(_)) {
            outgoing_envs[0] = Some(snapshot_env(&state));
        }

        lifted_blocks.push(LiftedBlock {
            start: b_start,
            stmts,
            term: final_term,
            elided: false,
        });
    }

    if !emit_text {
        return (None, state.calls, state.literals);
    }
    let (mut body_lines, referenced_labels) =
        render_structured_blocks(&lifted_blocks, &block_idx_by_start, dialect);
    body_lines.retain(|(stmt, _)| {
        if let Some(hex_lbl) = stmt.strip_prefix("loc_").and_then(|s| s.strip_suffix(':')) {
            if let Ok(va) = u64::from_str_radix(hex_lbl, 16) {
                return referenced_labels.contains(&va);
            }
        }
        true
    });
    let mut lines = Vec::new();
    let mut line_map = Vec::new();
    let push_line = |lines: &mut Vec<String>,
                     line_map: &mut Vec<serde_json::Value>,
                     text: String,
                     pcs: Vec<u64>| {
        lines.push(text);
        let hex_pcs: Vec<String> = pcs.into_iter().map(|p| format!("{p:#x}")).collect();
        line_map.push(serde_json::json!({ "line": lines.len(), "pcs": hex_pcs }));
    };

    if let Some((sf, sl)) = source_loc {
        push_line(
            &mut lines,
            &mut line_map,
            format!("// source: {sf}:{sl}"),
            vec![fn_start],
        );
    }

    let sig_header = format_function_signature_with_abi(ctx, fn_start, display_name, dialect, &abi);
    push_line(&mut lines, &mut line_map, sig_header, vec![fn_start]);

    if !state.slot_names.is_empty() {
        let slots: Vec<String> = state.slot_names.values().cloned().collect();
        push_line(
            &mut lines,
            &mut line_map,
            format!("    // locals: {}", slots.join(", ")),
            Vec::new(),
        );
    }

    for (stmt, pcs) in body_lines {
        push_line(&mut lines, &mut line_map, stmt, pcs);
    }
    push_line(&mut lines, &mut line_map, "}".to_string(), Vec::new());

    let pseudo = PseudocodeOutput {
        text: lines.join("\n"),
        line_map,
        mode: "structured".to_string(),
        complete: unsupported.is_empty(),
        issues: unsupported
            .into_iter()
            .map(|m| format!("instruction effect unresolved: {m}"))
            .collect(),
    };
    (Some(pseudo), state.calls, state.literals)
}

fn format_function_signature_with_abi(
    ctx: &ElfAnalysisContext,
    fn_start: u64,
    display_name: &str,
    dialect: RuntimeDialect,
    abi: &InferredAbi,
) -> String {
    if abi.params.is_empty() && abi.return_type.is_none() {
        return format_function_signature(ctx, fn_start, display_name, dialect);
    }
    let has_parens = display_name.contains('(') && display_name.ends_with(')');
    let params_str = abi.params.join(", ");
    let ret_suffix = abi.return_type.as_deref().unwrap_or("");
    match dialect {
        RuntimeDialect::Go => {
            if let Some((is_ptr, rtype)) =
                crate::code_idioms::parse_go_receiver_from_name(display_name)
            {
                let short_method = display_name.rsplit('.').next().unwrap_or(display_name);
                let recv_ty = if is_ptr { format!("*{rtype}") } else { rtype };
                if ret_suffix.is_empty() {
                    return format!("func (recv {recv_ty}) {short_method}({params_str}) {{");
                }
                return format!(
                    "func (recv {recv_ty}) {short_method}({params_str}) {ret_suffix} {{"
                );
            }
            let base = if has_parens {
                display_name.to_string()
            } else {
                format!("{display_name}({params_str})")
            };
            if ret_suffix.is_empty() {
                format!("func {base} {{")
            } else {
                format!("func {base} {ret_suffix} {{")
            }
        }
        RuntimeDialect::Rust => {
            let base = if has_parens {
                display_name.to_string()
            } else {
                format!("{display_name}({params_str})")
            };
            if ret_suffix.is_empty() {
                format!("fn {base} {{")
            } else {
                format!("fn {base} -> {ret_suffix} {{")
            }
        }
        RuntimeDialect::NativeCpp | RuntimeDialect::NativeC => {
            if has_parens {
                format!("{display_name} {{")
            } else if ret_suffix.is_empty() {
                format!("{display_name}({params_str}) {{")
            } else {
                format!("{ret_suffix} {display_name}({params_str}) {{")
            }
        }
    }
}

fn format_function_signature(
    ctx: &ElfAnalysisContext,
    fn_start: u64,
    display_name: &str,
    dialect: RuntimeDialect,
) -> String {
    let subp = ctx.resolve_subprogram(fn_start);
    let params_str = subp
        .map(|sp| {
            sp.vars
                .iter()
                .filter(|v| v.is_param)
                .map(|p| {
                    let ty = (!p.type_name.is_empty()).then_some(p.type_name.as_str());
                    match (ty, dialect) {
                        (Some(ty), RuntimeDialect::Go) => format!("{} {ty}", p.name),
                        (Some(ty), RuntimeDialect::Rust) => format!("{}: {ty}", p.name),
                        (Some(ty), _) => format!("{ty} {}", p.name),
                        (None, _) => p.name.clone(),
                    }
                })
                .collect::<Vec<_>>()
                .join(", ")
        })
        .unwrap_or_default();

    let has_parens = display_name.contains('(') && display_name.ends_with(')');
    match dialect {
        RuntimeDialect::Go => {
            if has_parens {
                format!("func {display_name} {{")
            } else {
                format!("func {display_name}({params_str}) {{")
            }
        }
        RuntimeDialect::Rust => {
            if has_parens {
                format!("fn {display_name} {{")
            } else {
                format!("fn {display_name}({params_str}) {{")
            }
        }
        RuntimeDialect::NativeCpp | RuntimeDialect::NativeC => {
            if has_parens {
                format!("{display_name} {{")
            } else {
                let ret = subp
                    .and_then(|sp| sp.ret_type.as_deref())
                    .map(|r| format!("{r} "))
                    .unwrap_or_default();
                format!("{ret}{display_name}({params_str}) {{")
            }
        }
    }
}

fn render_structured_blocks(
    blocks: &[LiftedBlock],
    idx_by_start: &HashMap<u64, usize>,
    dialect: RuntimeDialect,
) -> (Vec<(String, Vec<u64>)>, HashSet<u64>) {
    let mut lines: Vec<(String, Vec<u64>)> = Vec::new();
    let mut referenced_labels: HashSet<u64> = HashSet::new();
    let mut consumed = vec![false; blocks.len()];

    let fmt_if_open = |cond: &str, d: RuntimeDialect| -> String {
        if d == RuntimeDialect::Go {
            format!("if {cond} {{")
        } else {
            format!("if ({cond}) {{")
        }
    };
    let fmt_while_open = |cond: &str, d: RuntimeDialect| -> String {
        if d == RuntimeDialect::Go {
            format!("for {cond} {{")
        } else {
            format!("while ({cond}) {{")
        }
    };
    let emit_indent =
        |lines: &mut Vec<(String, Vec<u64>)>, indent: usize, s: String, pcs: Vec<u64>| {
            let pad = "    ".repeat(indent);
            lines.push((format!("{pad}{s}"), pcs));
        };
    let emit_single_block =
        |bi: usize, indent: usize, lines: &mut Vec<(String, Vec<u64>)>, refs: &mut HashSet<u64>| {
            let b = &blocks[bi];
            for (st, pcs) in &b.stmts {
                emit_indent(lines, indent, st.clone(), pcs.clone());
            }
            let last_pc = b
                .stmts
                .last()
                .and_then(|(_, pcs)| pcs.last().copied())
                .unwrap_or(b.start);
            match &b.term {
                BlockTerm::Return(r) => emit_indent(lines, indent, r.clone(), vec![last_pc]),
                BlockTerm::IndirectJump(e) => {
                    let sc = if dialect == RuntimeDialect::Go {
                        ""
                    } else {
                        ";"
                    };
                    emit_indent(lines, indent, format!("goto *{e}{sc}"), vec![last_pc]);
                }
                BlockTerm::CondBranch {
                    cond, true_target, ..
                } => {
                    refs.insert(*true_target);
                    let sc = if dialect == RuntimeDialect::Go {
                        ""
                    } else {
                        ";"
                    };
                    if dialect == RuntimeDialect::Go {
                        emit_indent(
                            lines,
                            indent,
                            format!("if {cond} {{ goto loc_{true_target:x} }}"),
                            vec![last_pc],
                        );
                    } else {
                        emit_indent(
                            lines,
                            indent,
                            format!("if ({cond}) goto loc_{true_target:x}{sc}"),
                            vec![last_pc],
                        );
                    }
                }
                BlockTerm::UncondJump(t) => {
                    let next_start = blocks.get(bi + 1).map(|nb| nb.start);
                    if next_start != Some(*t) {
                        refs.insert(*t);
                        let sc = if dialect == RuntimeDialect::Go {
                            ""
                        } else {
                            ";"
                        };
                        emit_indent(lines, indent, format!("goto loc_{t:x}{sc}"), vec![last_pc]);
                    }
                }
                BlockTerm::TailCall | BlockTerm::Fallthrough(_) | BlockTerm::Trap => {}
            }
        };

    let mut pred_counts = vec![0usize; blocks.len()];
    for b in blocks.iter() {
        if b.elided {
            continue;
        }
        match b.term {
            BlockTerm::CondBranch {
                true_target,
                false_target,
                ..
            } => {
                if let Some(&ti) = idx_by_start.get(&true_target) {
                    pred_counts[ti] += 1;
                }
                if let Some(ft) = false_target {
                    if let Some(&fi) = idx_by_start.get(&ft) {
                        pred_counts[fi] += 1;
                    }
                }
            }
            BlockTerm::UncondJump(t) => {
                if let Some(&ti) = idx_by_start.get(&t) {
                    pred_counts[ti] += 1;
                }
            }
            BlockTerm::Fallthrough(Some(t)) => {
                if let Some(&ti) = idx_by_start.get(&t) {
                    pred_counts[ti] += 1;
                }
            }
            _ => {}
        }
    }
    bi_suppress(&pred_counts);

    let mut i = 0usize;
    while i < blocks.len() {
        if consumed[i] || blocks[i].elided {
            i += 1;
            continue;
        }
        lines.push((format!("loc_{:x}:", blocks[i].start), vec![blocks[i].start]));

        // Pattern 1: Top-tested natural loop: block `i` branches forward on false to exit `f_idx`,
        // and block `f_idx - 1` unconditionally jumps back to `blocks[i].start`.
        if let BlockTerm::CondBranch {
            ref cond,
            ref inv_cond,
            true_target,
            false_target: Some(f_va),
        } = blocks[i].term
        {
            // Variant A: true_target falls into i+1, exit is f_va
            if true_target == blocks.get(i + 1).map(|b| b.start).unwrap_or(0) {
                if let Some(&exit_idx) = idx_by_start.get(&f_va) {
                    if exit_idx > i + 1
                        && exit_idx <= blocks.len()
                        && blocks[exit_idx - 1].term_uncond_to() == Some(blocks[i].start)
                        && (i + 1..exit_idx).all(|k| !consumed[k] && !blocks[k].elided)
                    {
                        for (st, pcs) in &blocks[i].stmts {
                            emit_indent(&mut lines, 1, st.clone(), pcs.clone());
                        }
                        emit_indent(
                            &mut lines,
                            1,
                            fmt_while_open(cond, dialect),
                            vec![blocks[i].start],
                        );
                        for k in i + 1..exit_idx {
                            consumed[k] = true;
                            if k < exit_idx - 1 {
                                emit_single_block(k, 2, &mut lines, &mut referenced_labels);
                            } else {
                                for (st, pcs) in &blocks[k].stmts {
                                    emit_indent(&mut lines, 2, st.clone(), pcs.clone());
                                }
                            }
                        }
                        emit_indent(&mut lines, 1, "}".to_string(), Vec::new());
                        consumed[i] = true;
                        i = exit_idx;
                        continue;
                    }
                }
            }

            // Variant B: false_target falls through to `i+1`, true_target jumps out past `exit_idx`
            if f_va == blocks.get(i + 1).map(|b| b.start).unwrap_or(0) {
                if let Some(&t_idx) = idx_by_start.get(&true_target) {
                    if t_idx > i + 1
                        && blocks[t_idx - 1].term_uncond_to() == Some(blocks[i].start)
                        && (i + 1..t_idx).all(|k| !consumed[k] && !blocks[k].elided)
                    {
                        for (st, pcs) in &blocks[i].stmts {
                            emit_indent(&mut lines, 1, st.clone(), pcs.clone());
                        }
                        emit_indent(
                            &mut lines,
                            1,
                            fmt_while_open(inv_cond, dialect),
                            vec![blocks[i].start],
                        );
                        for k in i + 1..t_idx {
                            consumed[k] = true;
                            if k < t_idx - 1 {
                                emit_single_block(k, 2, &mut lines, &mut referenced_labels);
                            } else {
                                for (st, pcs) in &blocks[k].stmts {
                                    emit_indent(&mut lines, 2, st.clone(), pcs.clone());
                                }
                            }
                        }
                        emit_indent(&mut lines, 1, "}".to_string(), Vec::new());
                        consumed[i] = true;
                        i = t_idx;
                        continue;
                    }
                }
            }
        }

        // Pattern 2/3/4: Early-exit guard, two-arm if/else diamond, or single-arm forward if
        if let BlockTerm::CondBranch {
            ref cond,
            ref inv_cond,
            true_target,
            false_target: Some(f_va),
        } = blocks[i].term
        {
            if f_va == blocks.get(i + 1).map(|b| b.start).unwrap_or(0) {
                if let Some(&t_idx) = idx_by_start.get(&true_target) {
                    // Pattern 2: Early exit `if (cond) { return ... }`
                    if t_idx > i + 1
                        && !consumed[t_idx]
                        && !blocks[t_idx].elided
                        && pred_counts[t_idx] == 1
                        && blocks[t_idx].stmts.len() <= 6
                        && matches!(
                            blocks[t_idx].term,
                            BlockTerm::Return(_) | BlockTerm::TailCall | BlockTerm::Trap
                        )
                    {
                        for (st, pcs) in &blocks[i].stmts {
                            emit_indent(&mut lines, 1, st.clone(), pcs.clone());
                        }
                        emit_indent(
                            &mut lines,
                            1,
                            fmt_if_open(cond, dialect),
                            vec![blocks[i].start],
                        );
                        emit_single_block(t_idx, 2, &mut lines, &mut referenced_labels);
                        emit_indent(&mut lines, 1, "}".to_string(), Vec::new());
                        consumed[i] = true;
                        consumed[t_idx] = true;
                        i += 1;
                        continue;
                    }

                    // Pattern 4: Diamond if (!cond) { i+1..t_idx } else { t_idx..merge_idx }
                    if t_idx > i + 1
                        && t_idx <= i + 6
                        && (i + 1..t_idx).all(|k| !consumed[k] && !blocks[k].elided)
                    {
                        if let Some(merge_va) = blocks[t_idx - 1].term_uncond_to() {
                            if let Some(&merge_idx) = idx_by_start.get(&merge_va) {
                                if merge_idx > t_idx
                                    && merge_idx <= t_idx + 6
                                    && pred_counts[t_idx] == 1
                                    && (t_idx..merge_idx).all(|k| !consumed[k] && !blocks[k].elided)
                                {
                                    for (st, pcs) in &blocks[i].stmts {
                                        emit_indent(&mut lines, 1, st.clone(), pcs.clone());
                                    }
                                    emit_indent(
                                        &mut lines,
                                        1,
                                        fmt_if_open(inv_cond, dialect),
                                        vec![blocks[i].start],
                                    );
                                    for k in i + 1..t_idx {
                                        consumed[k] = true;
                                        if k < t_idx - 1 {
                                            emit_single_block(
                                                k,
                                                2,
                                                &mut lines,
                                                &mut referenced_labels,
                                            );
                                        } else {
                                            for (st, pcs) in &blocks[k].stmts {
                                                emit_indent(&mut lines, 2, st.clone(), pcs.clone());
                                            }
                                        }
                                    }
                                    emit_indent(&mut lines, 1, "} else {".to_string(), Vec::new());
                                    for (k, slot) in
                                        consumed.iter_mut().enumerate().take(merge_idx).skip(t_idx)
                                    {
                                        *slot = true;
                                        emit_single_block(k, 2, &mut lines, &mut referenced_labels);
                                    }
                                    emit_indent(&mut lines, 1, "}".to_string(), Vec::new());
                                    consumed[i] = true;
                                    i = merge_idx;
                                    continue;
                                }
                            }
                        }

                        // Pattern 3: Forward single-arm `if (!cond) { i+1..t_idx }`
                        let clean_single_arm = (i + 1..t_idx).all(|k| match blocks[k].term {
                            BlockTerm::Fallthrough(Some(nt)) => {
                                nt >= blocks[i + 1].start && nt <= true_target
                            }
                            BlockTerm::UncondJump(t) => {
                                t >= blocks[i + 1].start && t <= true_target
                            }
                            BlockTerm::Return(_) | BlockTerm::TailCall | BlockTerm::Trap => true,
                            _ => false,
                        });
                        if clean_single_arm {
                            for (st, pcs) in &blocks[i].stmts {
                                emit_indent(&mut lines, 1, st.clone(), pcs.clone());
                            }
                            emit_indent(
                                &mut lines,
                                1,
                                fmt_if_open(inv_cond, dialect),
                                vec![blocks[i].start],
                            );
                            for k in i + 1..t_idx {
                                consumed[k] = true;
                                if k == t_idx - 1 && blocks[k].term_uncond_to() == Some(true_target)
                                {
                                    for (st, pcs) in &blocks[k].stmts {
                                        emit_indent(&mut lines, 2, st.clone(), pcs.clone());
                                    }
                                } else {
                                    emit_single_block(k, 2, &mut lines, &mut referenced_labels);
                                }
                            }
                            emit_indent(&mut lines, 1, "}".to_string(), Vec::new());
                            consumed[i] = true;
                            i = t_idx;
                            continue;
                        }
                    }
                }
            }
        }

        consumed[i] = true;
        emit_single_block(i, 1, &mut lines, &mut referenced_labels);
        i += 1;
    }

    (lines, referenced_labels)
}

fn bi_suppress(_v: &[usize]) {}

impl LiftedBlock {
    fn term_uncond_to(&self) -> Option<u64> {
        match self.term {
            BlockTerm::UncondJump(t) => Some(t),
            _ => None,
        }
    }
}

fn is_setcc(m: Mnemonic) -> bool {
    matches!(
        m,
        Mnemonic::Sete
            | Mnemonic::Setne
            | Mnemonic::Setl
            | Mnemonic::Setg
            | Mnemonic::Setle
            | Mnemonic::Setge
            | Mnemonic::Setb
            | Mnemonic::Seta
            | Mnemonic::Setbe
            | Mnemonic::Setae
            | Mnemonic::Sets
            | Mnemonic::Setns
    )
}

fn is_cmovcc(m: Mnemonic) -> bool {
    matches!(
        m,
        Mnemonic::Cmove
            | Mnemonic::Cmovne
            | Mnemonic::Cmovl
            | Mnemonic::Cmovg
            | Mnemonic::Cmovle
            | Mnemonic::Cmovge
            | Mnemonic::Cmovb
            | Mnemonic::Cmova
            | Mnemonic::Cmovbe
            | Mnemonic::Cmovae
            | Mnemonic::Cmovs
            | Mnemonic::Cmovns
    )
}

fn invert_jcc(m: Mnemonic) -> Mnemonic {
    match m {
        Mnemonic::Je => Mnemonic::Jne,
        Mnemonic::Jne => Mnemonic::Je,
        Mnemonic::Jl => Mnemonic::Jge,
        Mnemonic::Jge => Mnemonic::Jl,
        Mnemonic::Jle => Mnemonic::Jg,
        Mnemonic::Jg => Mnemonic::Jle,
        Mnemonic::Jb => Mnemonic::Jae,
        Mnemonic::Jae => Mnemonic::Jb,
        Mnemonic::Jbe => Mnemonic::Ja,
        Mnemonic::Ja => Mnemonic::Jbe,
        Mnemonic::Js => Mnemonic::Jns,
        Mnemonic::Jns => Mnemonic::Js,
        Mnemonic::Jo => Mnemonic::Jno,
        Mnemonic::Jno => Mnemonic::Jo,
        Mnemonic::Jp => Mnemonic::Jnp,
        Mnemonic::Jnp => Mnemonic::Jp,
        other => other,
    }
}

fn format_setcc(m: Mnemonic, flags: &Option<(String, Expr, Expr)>) -> String {
    let j = match m {
        Mnemonic::Sete | Mnemonic::Cmove => Mnemonic::Je,
        Mnemonic::Setne | Mnemonic::Cmovne => Mnemonic::Jne,
        Mnemonic::Setl | Mnemonic::Cmovl => Mnemonic::Jl,
        Mnemonic::Setg | Mnemonic::Cmovg => Mnemonic::Jg,
        Mnemonic::Setle | Mnemonic::Cmovle => Mnemonic::Jle,
        Mnemonic::Setge | Mnemonic::Cmovge => Mnemonic::Jge,
        Mnemonic::Setb | Mnemonic::Cmovb => Mnemonic::Jb,
        Mnemonic::Seta | Mnemonic::Cmova => Mnemonic::Ja,
        Mnemonic::Setbe | Mnemonic::Cmovbe => Mnemonic::Jbe,
        Mnemonic::Setae | Mnemonic::Cmovae => Mnemonic::Jae,
        Mnemonic::Sets | Mnemonic::Cmovs => Mnemonic::Js,
        Mnemonic::Setns | Mnemonic::Cmovns => Mnemonic::Jns,
        _ => Mnemonic::Je,
    };
    format_condition(j, flags)
}

fn format_condition(m: Mnemonic, flags: &Option<(String, Expr, Expr)>) -> String {
    if matches!(m, Mnemonic::Js | Mnemonic::Jns) {
        let sign_cmp = if m == Mnemonic::Js { "< 0" } else { ">= 0" };
        if let Some((kind, a, b)) = flags {
            if kind == "cmp" {
                return format!("({} - {}) {sign_cmp}", a.text, b.text);
            } else if kind == "test" {
                if a.text == b.text {
                    return format!("{} {sign_cmp}", a.text);
                }
                return format!("({} & {}) {sign_cmp}", a.text, b.text);
            }
        }
        return format!("flag_sign {sign_cmp}");
    }
    let op = match m {
        Mnemonic::Je => "==",
        Mnemonic::Jne => "!=",
        Mnemonic::Jl | Mnemonic::Jb => "<",
        Mnemonic::Jle | Mnemonic::Jbe => "<=",
        Mnemonic::Jg | Mnemonic::Ja => ">",
        Mnemonic::Jge | Mnemonic::Jae => ">=",
        Mnemonic::Jo => "overflow",
        Mnemonic::Jno => "!overflow",
        Mnemonic::Jp => "parity",
        Mnemonic::Jnp => "!parity",
        _ => "cond",
    };
    if let Some((kind, a, b)) = flags {
        if kind == "cmp" {
            return format!("{} {op} {}", a.text, b.text);
        } else if kind == "test" {
            if a.text == b.text {
                return format!("{} {op} 0", a.text);
            }
            return format!("({} & {}) {op} 0", a.text, b.text);
        }
    }
    format!("flag_{op}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call_fixture(
        code: &[u8],
        symbols: &[(u64, &str)],
        dialect: RuntimeDialect,
    ) -> ReconstructedFunction {
        call_fixture_with_metadata(code, symbols, dialect, None, None)
    }

    fn call_fixture_with_metadata(
        code: &[u8],
        symbols: &[(u64, &str)],
        dialect: RuntimeDialect,
        dwarf_index: Option<rrudrok_core::dwarf::DwarfIndex>,
        go_context: Option<&GoCodeContext>,
    ) -> ReconstructedFunction {
        let (_fixture, core) = write_test_elf_core(&[
            (0x1000, 5, code),
            (0x2000, 5, &[0xc3; 32]),
            (0x3000, 4, b"tcpdemo.example:443neighbor"),
        ]);
        let symbols_by_addr = symbols
            .iter()
            .map(|&(addr, name)| {
                (
                    addr,
                    SymbolInfo {
                        addr,
                        size: 1,
                        raw_name: name.to_string(),
                        name: name.to_string(),
                        image_path: "fixture".to_string(),
                        is_plt: true,
                        is_func: true,
                    },
                )
            })
            .collect();
        let ctx = ElfAnalysisContext {
            images: Vec::new(),
            symbols_by_addr,
            got_slots: HashMap::new(),
            functions: Vec::new(),
            object_symbols: Vec::new(),
            dwarf_index,
        };
        reconstruct_one(
            &core,
            &ctx,
            0x1000,
            0x1000 + code.len() as u64,
            "fixture",
            "fixture",
            "fixture",
            "test",
            "test",
            dialect,
            go_context,
            None,
            false,
            None,
        )
    }

    fn relative_call(code: &mut Vec<u8>, target: u64) {
        let next_pc = 0x1000 + code.len() as u64 + 5;
        code.push(0xe8);
        code.extend_from_slice(&((target as i64 - next_pc as i64) as i32).to_le_bytes());
    }

    fn process_argv_fixture(
        argument: &[u8],
        import: &str,
        bound_symbol: &str,
        duplicate_entry: bool,
    ) -> ReconstructedFunction {
        use rrudrok_core::elf_image::LoadedImage;
        let mut executable = [0u8; 64];
        executable[..6].copy_from_slice(b"\x7fELF\x02\x01");
        executable[16..18].copy_from_slice(&2u16.to_le_bytes());
        executable[18..20].copy_from_slice(&62u16.to_le_bytes());
        executable[24..32].copy_from_slice(&0x1100u64.to_le_bytes());
        let mut start = vec![0xbf, 0, 0x12, 0, 0, 0xff, 0x15]; // mov edi,0x1200; call [rip+disp]
        start.extend_from_slice(&(0x3000i32 - 0x110b).to_le_bytes());
        let mut main = argument.to_vec();
        let next = 0x1200 + main.len() as i32 + 5;
        main.push(0xe8);
        main.extend_from_slice(&(0x1900i32 - next).to_le_bytes());
        main.push(0xc3);
        let (_fixture, mut core) = write_test_elf_core(&[
            (0x1000, 4, &executable),
            (0x1100, 5, &start),
            (0x1200, 5, &main),
            (0x1900, 5, &[0xc3]),
            (0x3000, 4, &0x5000u64.to_le_bytes()),
            (0x5000, 5, &[0xc3]),
        ]);
        core.auxv.push((9, 0x1100));
        if duplicate_entry {
            core.auxv.push((9, 0x1100));
        }
        let libc = "/lib/x86_64-linux-gnu/libc.so.6";
        let app = "/app/fixture";
        let ctx = ElfAnalysisContext {
            images: vec![
                LoadedImage {
                    path: app.to_string(),
                    base_vaddr: 0x1000,
                    load_bias: 0,
                    text_start: 0x1100,
                    text_end: 0x2000,
                    load_ranges: vec![
                        (0x1000, 0x1100, 4),
                        (0x1100, 0x2000, 5),
                        (0x3000, 0x3008, 4),
                    ],
                    eh_frame_hdr: None,
                    dynamic_va: None,
                    eh_table: None,
                },
                LoadedImage {
                    path: libc.to_string(),
                    base_vaddr: 0x5000,
                    load_bias: 0,
                    text_start: 0x5000,
                    text_end: 0x5001,
                    load_ranges: vec![(0x5000, 0x5001, 5)],
                    eh_frame_hdr: None,
                    dynamic_va: None,
                    eh_table: None,
                },
            ],
            symbols_by_addr: BTreeMap::from([
                (
                    0x1900,
                    SymbolInfo {
                        addr: 0x1900,
                        size: 1,
                        raw_name: "open".into(),
                        name: "open".into(),
                        image_path: app.into(),
                        is_plt: true,
                        is_func: true,
                    },
                ),
                (
                    0x5000,
                    SymbolInfo {
                        addr: 0x5000,
                        size: 1,
                        raw_name: bound_symbol.into(),
                        name: bound_symbol.into(),
                        image_path: libc.into(),
                        is_plt: false,
                        is_func: true,
                    },
                ),
            ]),
            got_slots: HashMap::from([(0x3000, import.to_string())]),
            functions: Vec::new(),
            object_symbols: Vec::new(),
            dwarf_index: None,
        };
        let proof = crate::call_evidence::prove_process_main(&core, &ctx);
        reconstruct_one(
            &core,
            &ctx,
            0x1200,
            0x1200 + main.len() as u64,
            "renamed_main",
            app,
            app,
            "test",
            "test",
            RuntimeDialect::NativeC,
            None,
            None,
            false,
            proof.as_ref(),
        )
    }

    #[test]
    fn lifted_calls_verify_process_argv_from_capture_binding_and_exact_pointer_load() {
        let function = process_argv_fixture(
            &[0x48, 0x89, 0xf3, 0x48, 0x8b, 0x7b, 8], // mov rbx,rsi; mov rdi,[rbx+8]
            "__libc_start_main",
            "__libc_start_main",
            false,
        );
        let argument = &function.calls[0].evidence.arguments[0];
        let source = argument.source.as_ref().expect("argv source");
        assert_eq!(source.kind, "process_argv_element");
        assert_eq!(source.argv_index, Some(1));
        assert_eq!(argument.value.as_deref(), Some("argv[1]"));
        assert_eq!(argument.captured_text, None);
        assert_eq!(source.pc.as_deref(), Some("0x1203"));
        assert_eq!(source.startup_proof_pcs, ["0x1100", "0x1105"]);
        assert_eq!(argument.origin_pcs, ["0x1200", "0x1203"]);
    }

    #[test]
    fn lifted_calls_do_not_prove_argv_from_names_offsets_or_partial_loads() {
        let direct = &[0x48, 0x89, 0xf3, 0x48, 0x8b, 0x7b, 8];
        for (code, import, bound, duplicate) in [
            (direct.as_slice(), "fake_start", "__libc_start_main", false),
            (
                direct.as_slice(),
                "__libc_start_main",
                "unrelated_libc_symbol",
                false,
            ),
            (
                direct.as_slice(),
                "__libc_start_main",
                "__libc_start_main",
                true,
            ),
            (
                &[0x48, 0x8b, 0x7e, 7],
                "__libc_start_main",
                "__libc_start_main",
                false,
            ),
            (
                &[0x8b, 0x7e, 8],
                "__libc_start_main",
                "__libc_start_main",
                false,
            ),
            (
                &[0x64, 0x48, 0x8b, 0x7e, 8],
                "__libc_start_main",
                "__libc_start_main",
                false,
            ),
            (
                &[0x48, 0x8b, 0x3c, 0xc6],
                "__libc_start_main",
                "__libc_start_main",
                false,
            ),
        ] {
            let function = process_argv_fixture(code, import, bound, duplicate);
            let argument = &function.calls[0].evidence.arguments[0];
            assert!(!argument
                .source
                .as_ref()
                .is_some_and(|source| source.kind == "process_argv_element"));
        }
    }

    #[test]
    fn lifted_calls_follow_returns_and_omit_unused_variadic_registers() {
        let mut code = vec![0x49, 0x89, 0xf4, 0x49, 0x89, 0xd5, 0xbe, 0, 0, 8, 0];
        relative_call(&mut code, 0x2000);
        code.extend_from_slice(&[0x85, 0xc0, 0x78, 0]);
        let displacement_index = code.len() - 1;
        code.extend_from_slice(&[0x89, 0xc3, 0x89, 0xc7, 0x4c, 0x89, 0xe6, 0x4c, 0x89, 0xea]);
        relative_call(&mut code, 0x2008);
        code.extend_from_slice(&[0x89, 0xdf]);
        relative_call(&mut code, 0x2010);
        code.push(0xc3);
        code[displacement_index] = (code.len() - displacement_index - 1) as u8;
        code.push(0xc3);
        for dialect in [
            RuntimeDialect::NativeC,
            RuntimeDialect::NativeCpp,
            RuntimeDialect::Rust,
        ] {
            let function = call_fixture(
                &code,
                &[(0x2000, "open"), (0x2008, "read"), (0x2010, "close")],
                dialect,
            );
            let calls = &function.calls;
            assert_eq!(calls.len(), 3);
            let args = &calls[0].evidence.arguments;
            assert_eq!(
                args.iter().map(|a| a.name.as_str()).collect::<Vec<_>>(),
                ["pathname", "flags"]
            );
            assert_eq!(args[1].value.as_deref(), Some("0x80000"));
            assert_eq!(args[1].origin_pcs, ["0x1006"]);
            let entry = args[0].source.as_ref().expect("entry source");
            assert_eq!(entry.kind, "abi_integer_slot");
            assert_eq!(entry.ordinal, Some(1));
            assert_eq!(entry.name, None);
            assert_eq!(args[0].value_class.as_deref(), Some("string"));
            let read = &calls[1].evidence.arguments;
            assert_eq!(calls[1].evidence.arguments[0].status, "prior_call_return");
            let source = read[0].source.as_ref().expect("call source");
            assert_eq!(source.kind, "call_return");
            assert_eq!(source.name.as_deref(), Some("open"));
            assert_eq!(source.pc.as_deref(), Some(calls[0].pc.as_str()));
            assert_eq!(read[0].width_bits, Some(32));
            assert!(read[0].whole_return);
            assert_eq!(read[1].source.as_ref().and_then(|s| s.ordinal), Some(2));
            assert_eq!(read[2].source.as_ref().and_then(|s| s.ordinal), Some(3));
            assert_eq!(
                calls[2].evidence.arguments[0].value,
                calls[1].evidence.arguments[0].value
            );
            assert!(function.edges.iter().any(|e| e.kind == "branch_true"));
        }
    }

    #[test]
    fn lifted_calls_keep_only_values_agreed_on_at_branch_joins() {
        for (immediate, expected) in [(1, Some("0x1")), (2, None)] {
            let mut code = vec![
                0x85, 0xc0, // test eax,eax
                0x74, 0x07, // je other path
                0xbf, 1, 0, 0, 0, // mov edi,1
                0xeb, 0x05, // jmp join
                0xbf, immediate, 0, 0, 0, // other path
            ];
            relative_call(&mut code, 0x2000);
            code.push(0xc3);
            let function = call_fixture(&code, &[(0x2000, "close")], RuntimeDialect::NativeC);
            let arg = &function.calls[0].evidence.arguments[0];
            assert_eq!(arg.value.as_deref(), expected);
            if immediate == 1 {
                assert_eq!(arg.origin_pcs, ["0x1004", "0x100b"]);
            }
        }
    }

    #[test]
    fn lifted_calls_report_indirect_edges_and_leave_unknown_signatures_unresolved() {
        let mut code = vec![0x48, 0xb8];
        code.extend_from_slice(&0x2000u64.to_le_bytes());
        code.extend_from_slice(&[0xff, 0xd0]); // call rax
        code.extend_from_slice(&[0x48, 0xb8]);
        code.extend_from_slice(&0x2008u64.to_le_bytes());
        code.extend_from_slice(&[0xff, 0xe0]); // jmp rax
        let function = call_fixture(
            &code,
            &[(0x2000, "custom"), (0x2008, "close")],
            RuntimeDialect::NativeC,
        );
        assert_eq!(function.calls[0].evidence.kind, "indirect");
        assert_eq!(function.calls[0].target.as_deref(), Some("0x2000"));
        assert_eq!(function.calls[0].evidence.arg_status, "unknown_signature");
        assert!(function.calls[0].evidence.arguments.is_empty());
        assert_eq!(function.calls[1].evidence.kind, "tail_indirect");
        assert_eq!(function.calls[1].evidence.arguments[0].status, "unknown");
    }

    #[test]
    fn lifted_calls_separate_go_internal_and_syscall_register_layouts() {
        let mut code = vec![0x48, 0xc7, 0xc7, 4, 0, 0, 0]; // mov rdi,4
        relative_call(&mut code, 0x2000);
        code.extend_from_slice(&[0xb8, 1, 0, 0, 0, 0xbf, 2, 0, 0, 0, 0x0f, 0x05, 0xc3]);
        let function = call_fixture(
            &code,
            &[(0x2000, "runtime.mapaccess2_faststr")],
            RuntimeDialect::Go,
        );
        let go = &function.calls[0].evidence.arguments;
        assert_eq!(go[2].name, "key");
        assert_eq!(go[2].location, "rcx, rdi");
        assert!(go[2]
            .value
            .as_deref()
            .is_some_and(|v| v.ends_with("length 4")));
        let syscall = &function.calls[1];
        assert_eq!(syscall.target_name.as_deref(), Some("syscall.write"));
        assert_eq!(syscall.evidence.arguments[0].value.as_deref(), Some("0x2"));
    }

    #[test]
    fn lifted_calls_group_go_strings_and_slices_using_exact_argument_sizes() {
        let mut code = vec![0x48, 0x8d, 0x05];
        code.extend_from_slice(&(0x3000i32 - 0x1007).to_le_bytes()); // lea rax,[tcp]
        code.extend_from_slice(&[0xbb, 3, 0, 0, 0, 0x48, 0x8d, 0x0d]); // mov ebx,3; lea rcx,...
        code.extend_from_slice(&(0x3003i32 - 0x1013).to_le_bytes()); // lea rcx,[address]
        code.extend_from_slice(&[0xbf, 16, 0, 0, 0, 0x31, 0xf6]); // mov edi,16; xor esi,esi
        relative_call(&mut code, 0x2000);
        code.extend_from_slice(&[
            0x48, 0x8d, 0x5c, 0x24, 8, // lea rbx,[rsp+8]
            0xb9, 3, 0, 0, 0, // mov ecx,3
            0xbf, 8, 0, 0, 0, // mov edi,8
        ]);
        relative_call(&mut code, 0x2008);
        code.push(0xc3);
        let function = call_fixture(
            &code,
            &[
                (0x2000, "crypto/tls.Dial"),
                (0x2008, "crypto/tls.(*Conn).Write"),
            ],
            RuntimeDialect::Go,
        );
        let dial = &function.calls[0].evidence.arguments;
        assert_eq!(dial.len(), 3);
        assert_eq!(dial[0].captured_text.as_deref(), Some("tcp"));
        assert_eq!(dial[1].captured_text.as_deref(), Some("demo.example:443"));
        let write = &function.calls[1].evidence.arguments;
        assert_eq!(write[0].status, "prior_call_return");
        assert_eq!(write[1].name, "buffer");
        assert_eq!(
            write[1].value.as_deref(),
            Some("pointer entry rsp +8, length 3, capacity 8")
        );
        assert_eq!(write[1].captured_text, None);
        assert_eq!(write[1].value_class.as_deref(), Some("buffer"));
        assert_eq!(write[1].length, Some(3));
        assert_eq!(write[1].capacity, Some(8));
    }

    #[test]
    fn lifted_calls_attach_dwarf_formals_and_keep_unverified_native_slots_neutral() {
        use rrudrok_core::dwarf::{DwarfIndex, DwarfSubprogram, DwarfVarInfo};
        let dwarf = DwarfIndex {
            subprograms: vec![DwarfSubprogram {
                name: "process_file".to_string(),
                linkage_name: None,
                low_pc: 0x1000,
                high_pc: 0x1010,
                decl_file: None,
                decl_line: None,
                ret_type: Some("int".to_string()),
                vars: vec![DwarfVarInfo {
                    name: "report_path".to_string(),
                    type_name: "*const char".to_string(),
                    byte_size: Some(8),
                    fbreg_offset: Some(-16),
                    reg: None,
                    is_param: true,
                }],
            }],
            ..Default::default()
        };
        let mut code = vec![0x31, 0xf6]; // xor esi,esi
        relative_call(&mut code, 0x2000);
        code.push(0xc3);
        let function = call_fixture_with_metadata(
            &code,
            &[(0x2000, "open")],
            RuntimeDialect::NativeC,
            Some(dwarf),
            None,
        );
        let arg = &function.calls[0].evidence.arguments[0];
        let source = arg.source.as_ref().expect("metadata-backed parameter");
        assert_eq!(source.kind, "function_parameter");
        assert_eq!(source.name.as_deref(), Some("report_path"));
        assert_eq!(source.ordinal, Some(1));
        assert_eq!(arg.value.as_deref(), Some("entry rdi"));
    }

    #[test]
    fn lifted_calls_group_go_formal_pieces_without_promoting_generated_names() {
        let mut context = GoCodeContext::default();
        context.func_signatures.insert(
            0x1000,
            GoFuncSig {
                receiver: None,
                params: vec![("arg0".to_string(), "string".to_string())],
                returns: Vec::new(),
                variadic: false,
            },
        );
        let mut code = Vec::new();
        relative_call(&mut code, 0x2000);
        code.push(0xc3);
        let function = call_fixture_with_metadata(
            &code,
            &[(0x2000, "os.Open")],
            RuntimeDialect::Go,
            None,
            Some(&context),
        );
        let path = &function.calls[0].evidence.arguments[0];
        let source = path.source.as_ref().expect("typed input");
        assert_eq!(source.kind, "function_parameter");
        assert_eq!(source.name, None);
        assert_eq!(source.ordinal, Some(1));
        assert_eq!(path.value_class.as_deref(), Some("string"));
        assert_eq!(path.length, None);
    }

    #[test]
    fn lifted_calls_mark_open_mode_conditional_when_flags_are_unresolved() {
        let mut code = Vec::new();
        relative_call(&mut code, 0x2000);
        code.push(0xc3);
        let function = call_fixture(&code, &[(0x2000, "open")], RuntimeDialect::NativeC);
        let evidence = &function.calls[0].evidence;
        assert_eq!(evidence.arg_status, "partial");
        assert_eq!(evidence.arguments[2].name, "mode");
        assert_eq!(evidence.arguments[2].status, "conditional");
        assert_eq!(evidence.arguments[2].value, None);
    }

    #[test]
    fn lifted_calls_preserve_go_entry_values_through_compiler_stack_growth_spills() {
        let mut code = vec![0x49, 0x3b, 0x66, 0x10, 0x76, 6]; // cmp rsp,[r14+16]; jbe spill
        relative_call(&mut code, 0x2000);
        code.push(0xc3);
        code.extend_from_slice(&[0x48, 0x89, 0x44, 0x24, 8, 0x48, 0x89, 0x5c, 0x24, 16]);
        relative_call(&mut code, 0x2008);
        code.extend_from_slice(&[0x48, 0x8b, 0x44, 0x24, 8, 0x48, 0x8b, 0x5c, 0x24, 16]);
        let jump = (-(code.len() as i16 + 2)) as i8;
        code.extend_from_slice(&[0xeb, jump as u8]);
        let function = call_fixture(
            &code,
            &[(0x2000, "os.Open"), (0x2008, "runtime.morestack_noctxt")],
            RuntimeDialect::Go,
        );
        let path = &function.calls[0].evidence.arguments[0];
        assert_eq!(path.name, "path");
        assert_eq!(
            path.value.as_deref(),
            Some("pointer entry rax, length entry rbx")
        );
        assert_eq!(path.origin_pcs.len(), 4);
    }

    #[test]
    fn lifted_calls_forget_register_values_after_unmodeled_writes() {
        let mut code = vec![0xb8, 1, 0, 0, 0, 0x0f, 0xa2, 0x89, 0xc7]; // mov eax,1; cpuid; mov edi,eax
        relative_call(&mut code, 0x2000);
        code.push(0xc3);
        let function = call_fixture(&code, &[(0x2000, "close")], RuntimeDialect::NativeC);
        assert_eq!(function.calls[0].evidence.arguments[0].status, "unknown");
        let pseudo = function.pseudocode.expect("pseudocode");
        assert!(!pseudo.complete);
        assert!(pseudo.issues.iter().any(|issue| issue.contains("Cpuid")));
    }

    #[test]
    fn lifted_calls_record_truncation_in_argument_provenance() {
        let mut code = vec![0x89, 0xfe]; // mov esi,edi
        relative_call(&mut code, 0x2000);
        code.push(0xc3);
        let function = call_fixture(&code, &[(0x2000, "write")], RuntimeDialect::NativeC);
        let buffer = &function.calls[0].evidence.arguments[1];
        assert_eq!(buffer.value.as_deref(), Some("low32(entry rdi)"));
        assert_eq!(buffer.origin_pcs, ["0x1000"]);
        assert_eq!(buffer.width_bits, Some(32));
    }

    #[test]
    fn lifted_calls_keep_wide_return_projections_visible() {
        for (mut code, expected) in [
            (Vec::new(), "read"),
            (vec![0xb8, 2, 0, 0, 0, 0x0f, 0x05], "syscall.open"),
        ] {
            if code.is_empty() {
                relative_call(&mut code, 0x2000);
            }
            code.extend_from_slice(&[0x89, 0xc7]); // mov edi,eax
            relative_call(&mut code, 0x2008);
            code.push(0xc3);
            let function = call_fixture(
                &code,
                &[(0x2000, "read"), (0x2008, "close")],
                RuntimeDialect::NativeC,
            );
            let arg = &function.calls[1].evidence.arguments[0];
            assert_eq!(
                arg.source.as_ref().and_then(|s| s.name.as_deref()),
                Some(expected)
            );
            assert_eq!(arg.width_bits, Some(32));
            assert!(!arg.whole_return);
        }
    }

    #[test]
    fn condition_formatting_handles_js_jns_and_non_destructive_cmp() {
        let cmp_flags = Some(("cmp".to_string(), Expr::atom("rdi"), Expr::imm(10)));
        assert_eq!(
            format_condition(Mnemonic::Js, &cmp_flags),
            "(rdi - 0xa) < 0"
        );
        assert_eq!(
            format_condition(Mnemonic::Jns, &cmp_flags),
            "(rdi - 0xa) >= 0"
        );
        let test_flags = Some(("test".to_string(), Expr::atom("rax"), Expr::atom("rax")));
        assert_eq!(format_condition(Mnemonic::Js, &test_flags), "rax < 0");
    }

    #[test]
    fn format_function_signature_avoids_cpp_double_parens_and_uses_dialects() {
        let mut ctx = ElfAnalysisContext {
            images: Vec::new(),
            symbols_by_addr: BTreeMap::new(),
            got_slots: HashMap::new(),
            functions: Vec::new(),
            object_symbols: Vec::new(),
            dwarf_index: Default::default(),
        };
        let _ = &mut ctx;
        assert_eq!(
            format_function_signature(
                &ctx,
                0x401000,
                "EncryptionHandler::encrypt(int)",
                RuntimeDialect::NativeCpp
            ),
            "EncryptionHandler::encrypt(int) {"
        );
        assert_eq!(
            format_function_signature(&ctx, 0x401000, "main.holdState", RuntimeDialect::Go),
            "func main.holdState() {"
        );
        assert_eq!(
            format_function_signature(&ctx, 0x401000, "app::run", RuntimeDialect::Rust),
            "fn app::run() {"
        );
    }

    fn write_test_elf_core(segs: &[(u64, u32, &[u8])]) -> (tempfile::NamedTempFile, ElfCore) {
        let phdr_off = 64u64;
        let phdr_size = (segs.len() as u64) * 56;
        let data_start = ((phdr_off + phdr_size + 0xfff) & !0xfff).max(0x1000);
        let mut elf = vec![0u8; data_start as usize];
        elf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        elf[16..18].copy_from_slice(&4u16.to_le_bytes()); // ET_CORE
        elf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[32..40].copy_from_slice(&phdr_off.to_le_bytes());
        elf[52..54].copy_from_slice(&64u16.to_le_bytes());
        elf[54..56].copy_from_slice(&56u16.to_le_bytes());
        elf[56..58].copy_from_slice(&(segs.len() as u16).to_le_bytes());

        let mut cur_off = data_start;
        for (idx, (vaddr, flags, data)) in segs.iter().enumerate() {
            let p = (phdr_off as usize) + idx * 56;
            elf[p..p + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
            elf[p + 4..p + 8].copy_from_slice(&flags.to_le_bytes());
            elf[p + 8..p + 16].copy_from_slice(&cur_off.to_le_bytes());
            elf[p + 16..p + 24].copy_from_slice(&vaddr.to_le_bytes());
            elf[p + 24..p + 32].copy_from_slice(&vaddr.to_le_bytes());
            elf[p + 32..p + 40].copy_from_slice(&(data.len() as u64).to_le_bytes());
            elf[p + 40..p + 48].copy_from_slice(&(data.len() as u64).to_le_bytes());
            elf[p + 48..p + 56].copy_from_slice(&0x1000u64.to_le_bytes());
            elf.extend_from_slice(data);
            cur_off += data.len() as u64;
        }
        let f = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(f.path(), &elf).unwrap();
        let core = ElfCore::open(f.path()).unwrap();
        (f, core)
    }

    fn add_sym(ctx: &mut ElfAnalysisContext, addr: u64, size: u64, raw_name: &str) {
        ctx.symbols_by_addr.insert(
            addr,
            SymbolInfo {
                addr,
                size,
                name: demangle_symbol(raw_name),
                raw_name: raw_name.to_string(),
                image_path: "/app/bin".to_string(),
                is_plt: false,
                is_func: true,
            },
        );
    }

    fn base_test_ctx(fn_start: u64, fn_end: u64, name: &str) -> ElfAnalysisContext {
        let mut ctx = ElfAnalysisContext {
            images: Vec::new(),
            symbols_by_addr: BTreeMap::new(),
            got_slots: HashMap::new(),
            functions: vec![(fn_start, fn_end, name.to_string(), "/app/bin".to_string())],
            object_symbols: Vec::new(),
            dwarf_index: Default::default(),
        };
        add_sym(&mut ctx, fn_start, fn_end - fn_start, name);
        ctx
    }

    #[test]
    fn direct_caller_pairs_only_forwarded_inputs_with_values_at_its_call_site() {
        let start = 0x400000;
        let helper = start + 0x40;
        let read = start + 0x80;
        let mut bytes = vec![
            0x48, 0x8b, 0x3f, // mov rdi, [rdi]: first input is unknown
            0x48, 0x8d, 0x74, 0x24, 0xf0, // lea rsi, [rsp-16]
            0xba, 16, 0, 0, 0, // mov edx, 16
            0xe8, 0x2e, 0, 0, 0, 0xc3, // call helper; ret
        ];
        let caller_end = start + bytes.len() as u64;
        bytes.resize(0x40, 0x90);
        bytes.extend([0xe8, 0x3b, 0, 0, 0, 0xc3]); // helper calls read; ret
        let (_file, core) = write_test_elf_core(&[(start, 5, &bytes)]);
        let mut ctx = base_test_ctx(start, caller_end, "caller");
        ctx.functions
            .push((helper, helper + 6, "wrapper".into(), "/app/bin".into()));
        add_sym(&mut ctx, helper, 6, "wrapper");
        add_sym(&mut ctx, read, 8, "read");
        ctx.symbols_by_addr.get_mut(&read).unwrap().is_plt = true;
        let selected = [start, helper].into_iter().collect();
        let report = reconstruct_code_with_dialect(
            &core,
            &ctx,
            RuntimeDialect::NativeC,
            None,
            &[start, helper],
            Some(&selected),
        );
        let call = &report
            .functions
            .iter()
            .find(|f| f.start == start)
            .unwrap()
            .calls[0];
        assert_eq!(
            call.evidence.signature_basis.as_deref(),
            Some("observed_callee_input_uses")
        );
        assert_eq!(call.evidence.arg_status, "partial");
        let args = &call.evidence.arguments;
        assert_eq!(
            args.iter().map(|a| a.name.as_str()).collect::<Vec<_>>(),
            ["fd", "buf", "count"]
        );
        assert_eq!(args[0].status, "unknown");
        assert_eq!(args[1].source.as_ref().unwrap().kind, "stack_local");
        assert_eq!(args[2].value.as_deref(), Some("0x10"));
        let proof = args[2].input_use.as_ref().unwrap();
        assert_eq!(
            (proof.slot, proof.pc.as_str(), proof.callee.as_str()),
            (3, "0x400040", "read")
        );
        assert!(report
            .all_calls
            .iter()
            .all(|site| site.input_candidates.is_empty()));
    }

    #[test]
    fn split_code_preserves_core_offsets_and_bytes_beyond_holes() {
        let start = 0x400000;
        // The call crosses adjacent virtual ranges that are separated in the
        // Core file. The trailing return is captured beyond a missing byte.
        let (_file, core) = write_test_elf_core(&[
            (start, 5, &[0xe8, 0]),
            (start + 7, 5, &[0xc3]),
            (start + 2, 5, &[0, 0, 0, 0x90]),
        ]);
        let ctx = base_test_ctx(start, start + 8, "example");
        let result = reconstruct_one(
            &core,
            &ctx,
            start,
            start + 8,
            "example",
            "/app/bin",
            "/app/bin",
            "symbol",
            "dynsym",
            RuntimeDialect::NativeC,
            None,
            None,
            false,
            None,
        );
        assert_eq!(result.instructions.len(), 2);
        assert_eq!(result.instructions[0].file_offset, None);
        assert_eq!(result.instructions[1].file_offset, Some(0x1006));
        assert_eq!(result.gaps.len(), 1);
        assert_eq!(result.gaps[0]["start"], "0x400006");
        assert_eq!(result.gaps[0]["size"], 1);
        assert_eq!(result.fragments[2], (start + 7, Some(0x1002), vec![0xc3]));
        assert!(!result.complete);
    }

    #[test]
    fn non_destructive_cmp_before_reg_overwrite_snapshots_prev_rdi() {
        // 0x400000: cmp rax, 0x10; mov rax, 0x20; je 0x400013; mov eax, 1; ret; xor eax, eax; ret
        let code: Vec<u8> = vec![
            0x48, 0x83, 0xf8, 0x10, 0x48, 0xc7, 0xc0, 0x20, 0x00, 0x00, 0x00, 0x74, 0x06, 0xb8,
            0x01, 0x00, 0x00, 0x00, 0xc3, 0x31, 0xc0, 0xc3,
        ];
        let (_f, core) = write_test_elf_core(&[(0x400_000, 5, &code)]);
        let ctx = base_test_ctx(0x400_000, 0x400_000 + code.len() as u64, "v6_ready_hook");
        let rep = reconstruct_code_with_full_context(
            &core,
            &ctx,
            RuntimeDialect::NativeC,
            None,
            None,
            &[0x400_000],
            None,
        );
        let txt = &rep.functions[0].pseudocode.as_ref().unwrap().text;
        assert!(
            txt.contains("prev_rax") && txt.contains("if (prev_rax == 0x10)"),
            "expected prev_rax snapshot before overwrite:\n{txt}"
        );
        assert!(
            !txt.contains("0x20 == 0x10") && !txt.contains("0x20 != 0x10"),
            "clobbered immediate leaked into branch condition:\n{txt}"
        );
    }

    #[test]
    fn go_idioms_multi_return_err_nil_map_assign_and_live_global() {
        // 0x400000: call 0x400100; test rbx, rbx; je 0x40000d; xor eax, eax; ret;
        // 0x40000d: mov [rip + 0x1fec], rax; ret
        let mut code = vec![
            0xe8, 0xfb, 0x00, 0x00, 0x00, // call 0x400100
            0x48, 0x85, 0xdb, // test rbx, rbx
            0x74, 0x03, // je +3 -> 0x40000d
            0x31, 0xc0, // xor eax, eax
            0xc3, // ret
            0x48, 0x89, 0x05, 0xec, 0x1f, 0x00, 0x00, // mov [0x402000], rax
            0xc3, // ret
        ];
        code.resize(0x104, 0x90);
        let rw = vec![0u8; 64];
        let (_f, core) = write_test_elf_core(&[(0x400_000, 5, &code), (0x402_000, 6, &rw)]);
        let mut ctx = base_test_ctx(0x400_000, 0x400_015, "main.(*Worker).Run");
        add_sym(&mut ctx, 0x400_100, 4, "main.fetch");
        let mut go_ctx = GoCodeContext::default();
        go_ctx
            .globals_by_addr
            .insert(0x402_000, "main.endpointCfg".to_string());
        go_ctx
            .live_globals
            .insert(0x402_000, "string = \"10.0.0.5:8443\"".to_string());
        go_ctx.func_signatures.insert(
            0x400_000,
            GoFuncSig {
                receiver: Some(("recv".into(), "*main.Worker".into())),
                params: vec![("req".into(), "string".into())],
                returns: vec!["int".into(), "error".into()],
                variadic: false,
            },
        );
        let rep = reconstruct_code_with_full_context(
            &core,
            &ctx,
            RuntimeDialect::Go,
            Some(&go_ctx),
            None,
            &[0x400_000],
            None,
        );
        let txt = &rep.functions[0].pseudocode.as_ref().unwrap().text;
        assert!(
            txt.contains("func (recv *main.Worker) Run(req string) (int, error)"),
            "missing typed Go method signature:\n{txt}"
        );
        assert!(
            txt.contains(", err := main.fetch("),
            "missing Go multi-return err capture:\n{txt}"
        );
        assert!(
            txt.contains("err == nil") || txt.contains("err != nil"),
            "missing Go nil error check:\n{txt}"
        );
        assert!(
            txt.contains("// [memory] string = \"10.0.0.5:8443\""),
            "missing live memory global note:\n{txt}"
        );
    }

    #[test]
    fn rust_fat_ptr_str_sret_and_panic_idioms() {
        // 0x400000: mov qword ptr [rdi], 0; mov qword ptr [rdi+8], 1; mov rax, rdi; ret
        let mut code = vec![
            0x48, 0xc7, 0x07, 0x00, 0x00, 0x00, 0x00, // mov [rdi], 0
            0x48, 0xc7, 0x47, 0x08, 0x01, 0x00, 0x00, 0x00, // mov [rdi+8], 1
            0x48, 0x89, 0xf8, // mov rax, rdi
            0xc3, // ret
        ];
        code.resize(0x20, 0x90);
        // 0x400020: call 0x400100 (core::panicking::panic); ret
        code.extend_from_slice(&[0xe8, 0xdb, 0x00, 0x00, 0x00, 0xc3]);
        code.resize(0x104, 0x90);
        let (_f, core) = write_test_elf_core(&[(0x400_000, 5, &code)]);
        let mut ctx = base_test_ctx(0x400_000, 0x400_013, "app::Auth::check");
        ctx.functions.push((
            0x400_020,
            0x400_026,
            "app::fail".to_string(),
            "/app/bin".into(),
        ));
        add_sym(&mut ctx, 0x400_100, 4, "core::panicking::panic");
        let rep = reconstruct_code_with_full_context(
            &core,
            &ctx,
            RuntimeDialect::Rust,
            None,
            None,
            &[0x400_000, 0x400_020],
            Some(&[0x400_000, 0x400_020].into_iter().collect()),
        );
        let t0 = &rep
            .functions
            .iter()
            .find(|f| f.start == 0x400_000)
            .unwrap()
            .pseudocode
            .as_ref()
            .unwrap()
            .text;
        let t1 = &rep
            .functions
            .iter()
            .find(|f| f.start == 0x400_020)
            .unwrap()
            .pseudocode
            .as_ref()
            .unwrap()
            .text;
        assert!(t0.contains("return sret;"), "missing Rust sret:\n{t0}");
        assert!(t1.contains("panic!("), "missing Rust panic! macro:\n{t1}");
    }

    #[test]
    fn cpp_new_coalescing_and_vtable_method_dispatch() {
        // 0x400000: mov edi, 0x20; call 0x400100 (_Znwm); mov rdi, rax; call 0x400120 (Session::Session);
        //           mov rdx, [rax]; mov rdi, rax; call [rdx + 8]; ret
        let mut code = vec![
            0xbf, 0x20, 0x00, 0x00, 0x00, // mov edi, 0x20
            0xe8, 0xf6, 0x00, 0x00, 0x00, // call 0x400100
            0x48, 0x89, 0xc7, // mov rdi, rax
            0xe8, 0x0e, 0x01, 0x00, 0x00, // call 0x400120
            0x48, 0x8b, 0x10, // mov rdx, [rax]
            0x48, 0x89, 0xc7, // mov rdi, rax
            0xff, 0x52, 0x08, // call [rdx + 8]
            0xc3, // ret
        ];
        code.resize(0x130, 0x90);
        let (_f, core) = write_test_elf_core(&[(0x400_000, 5, &code)]);
        let mut ctx = base_test_ctx(0x400_000, 0x400_01c, "run_service()");
        add_sym(&mut ctx, 0x400_100, 4, "_Znwm");
        add_sym(&mut ctx, 0x400_120, 4, "_ZN7SessionC1Ev");
        let mut nctx = NativeCodeContext::default();
        nctx.vtables_by_addr.insert(
            0x403_000,
            VtableMethodMap {
                owner_type: "Session".to_string(),
                methods_by_offset: HashMap::from([(8u64, "Session::process()".to_string())]),
            },
        );
        let rep = reconstruct_code_with_full_context(
            &core,
            &ctx,
            RuntimeDialect::NativeCpp,
            None,
            Some(&nctx),
            &[0x400_000],
            None,
        );
        let txt = &rep.functions[0].pseudocode.as_ref().unwrap().text;
        assert!(
            txt.contains("Session* obj1 = new Session();"),
            "missing C++ new coalescing:\n{txt}"
        );
        assert!(
            txt.contains("->process"),
            "missing C++ vtable method resolution:\n{txt}"
        );
    }

    #[test]
    fn c_posix_flags_and_struct_member_deref() {
        // 0x400000: mov esi, 0x241; mov edx, 0x1a4; call open; mov rdi, [rbx+0x18]; mov edx, 3; call mmap; ret
        let mut code = vec![
            0xbe, 0x41, 0x02, 0x00, 0x00, // mov esi, 0x241
            0xba, 0xa4, 0x01, 0x00, 0x00, // mov edx, 0x1a4
            0xe8, 0xf1, 0x00, 0x00, 0x00, // call 0x400100 (open)
            0x48, 0x8b, 0x7b, 0x18, // mov rdi, [rbx + 0x18]
            0xba, 0x03, 0x00, 0x00, 0x00, // mov edx, 3
            0xe8, 0x03, 0x01, 0x00, 0x00, // call 0x400120 (mmap)
            0xc3, // ret
        ];
        code.resize(0x130, 0x90);
        let (_f, core) = write_test_elf_core(&[(0x400_000, 5, &code)]);
        let mut ctx = base_test_ctx(0x400_000, 0x400_01e, "c_io_probe");
        add_sym(&mut ctx, 0x400_100, 4, "open");
        add_sym(&mut ctx, 0x400_120, 4, "mmap");
        let rep = reconstruct_code_with_full_context(
            &core,
            &ctx,
            RuntimeDialect::NativeC,
            None,
            None,
            &[0x400_000],
            None,
        );
        let txt = &rep.functions[0].pseudocode.as_ref().unwrap().text;
        assert!(
            txt.contains("int fd1 = open(") && txt.contains("O_WRONLY | O_CREAT | O_TRUNC"),
            "missing C open() prototype + flag decoding:\n{txt}"
        );
        assert!(
            txt.contains("rbx->field_18"),
            "missing C member deref ->field_18:\n{txt}"
        );
        assert!(
            txt.contains("PROT_READ | PROT_WRITE"),
            "missing C mmap() prot decoding:\n{txt}"
        );
    }
}
