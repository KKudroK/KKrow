//! Go runtime type catalog & object recovery (go1.26.10 & go1.27.3 `abi.Type`, SwissMap, `hchan`,
//! structs, slices, strings, and interfaces from `eface`/`iface`/`hchan` stack, global, and heap roots).

use crate::go_rt::GoGoroutineStackInfo;
use iced_x86::{Decoder, DecoderOptions, Mnemonic, OpKind, Register};
use kkrow_core::elf_core::ElfCore;
use kkrow_core::elf_image::ElfAnalysisContext;
use kkrow_core::tls_crypto::scan_aes_key_schedules;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

#[path = "go_api.rs"]
mod api;

#[path = "go_http.rs"]
mod http;

#[path = "go_libs.rs"]
mod libs;

const KIND_MASK: u8 = 31;
const KIND_DIRECT_IFACE: u8 = 1 << 5;
const TFLAG_UNCOMMON: u8 = 1 << 0;
const TFLAG_EXTRA_STAR: u8 = 1 << 1;
const TFLAG_DIRECT_IFACE: u8 = 1 << 5;

const KIND_BOOL: u8 = 1;
const KIND_INT: u8 = 2;
const KIND_INT8: u8 = 3;
const KIND_INT16: u8 = 4;
const KIND_INT32: u8 = 5;
const KIND_INT64: u8 = 6;
const KIND_UINT: u8 = 7;
const KIND_UINT8: u8 = 8;
const KIND_UINT16: u8 = 9;
const KIND_UINT32: u8 = 10;
const KIND_UINT64: u8 = 11;
const KIND_UINTPTR: u8 = 12;
const KIND_FLOAT32: u8 = 13;
const KIND_FLOAT64: u8 = 14;
const KIND_ARRAY: u8 = 17;
const KIND_CHAN: u8 = 18;
const KIND_FUNC: u8 = 19;
const KIND_INTERFACE: u8 = 20;
const KIND_MAP: u8 = 21;
const KIND_PTR: u8 = 22;
const KIND_SLICE: u8 = 23;
const KIND_STRING: u8 = 24;
const KIND_STRUCT: u8 = 25;
const KIND_UNSAFE_PTR: u8 = 26;

#[derive(Debug, Clone)]
pub struct GoTypeSummary {
    pub type_addr: u64,
    pub name: String,
    pub kind: String,
    pub size: u64,
    pub fields: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct GoDecodedObject {
    pub address: u64,
    pub holder: String,
    pub kind: String,
    pub type_name: String,
    pub value: Value,
    pub fields: Option<Value>,
    pub entries: Option<Value>,
    pub channel_state: Option<Value>,
    pub semantic_summary: Option<String>,
    pub elem_count: Option<usize>,
}

#[derive(Debug, Clone)]
pub struct GoRecoveredRoot {
    pub kind: String,
    pub root_name: Option<String>,
    pub goroutine_address: Option<String>,
    pub frame_index: Option<i64>,
    pub slot_address: u64,
    pub value_address: Option<u64>,
    pub value_type: String,
    pub func_name: Option<String>,
    pub raw_pc: Option<u64>,
    pub argp: Option<u64>,
    pub frame_identity: Option<String>,
    pub status: String,
    pub basis: String,
}

#[derive(Debug, Clone)]
pub struct GoRecoveredLink {
    pub source_id: String,
    pub source_object_addr: Option<u64>,
    pub source_type: Option<String>,
    pub dst_id: String,
    pub dst_object_addr: Option<u64>,
    pub dst_type: String,
    pub relationship: String,
    pub member_name: Option<String>,
    pub element_index: Option<i64>,
    pub status: String,
    pub basis: String,
}

#[derive(Debug, Clone, Default)]
pub struct GoObjectRecovery {
    pub types: Vec<GoTypeSummary>,
    pub objects: Vec<GoDecodedObject>,
    pub roots: Vec<GoRecoveredRoot>,
    pub links: Vec<GoRecoveredLink>,
    pub total_catalog_types: usize,
    pub http_requests: Vec<Value>,
    pub http_clients: Vec<Value>,
    pub api_requests: Vec<Value>,
    pub api_tokens: Vec<Value>,
    pub cri_objects: Vec<Value>,
    pub tls_sessions: Vec<Value>,
    pub lib_items: Vec<(String, Value)>,
    pub truncated_values: usize,
}

// Depth alone does not bound a branching object graph. Keep a per-root and
// per-target node budget; report omitted values instead of allocating gigabytes.
struct DecodeGuard {
    path: HashSet<(u64, u64)>,
    root_left: usize,
    total_left: usize,
    truncated: usize,
}

impl DecodeGuard {
    fn new() -> Self {
        Self {
            path: HashSet::new(),
            root_left: 512,
            total_left: 50_000,
            truncated: 0,
        }
    }
    fn clear(&mut self) {
        self.path.clear();
        self.root_left = 512;
    }
}

#[derive(Debug, Clone)]
pub(crate) struct AbiStructField {
    pub(crate) name: String,
    pub(crate) typ: u64,
    pub(crate) offset: u64,
}

#[derive(Debug, Clone)]
pub(crate) struct AbiMapLayout {
    pub(crate) key_type: u64,
    pub(crate) elem_type: u64,
    pub(crate) _group_type: u64,
    pub(crate) group_size: u64,
    pub(crate) slot_size: u64,
    pub(crate) elem_off: u64,
    pub(crate) keys_off: u64,
    pub(crate) key_stride: u64,
    pub(crate) elems_off: u64,
    pub(crate) elem_stride: u64,
    pub(crate) flags: u32,
    pub(crate) is_soa: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct AbiTypeInfo {
    pub(crate) addr: u64,
    pub(crate) size: u64,
    pub(crate) ptr_bytes: u64,
    pub(crate) tflag: u8,
    pub(crate) _align: u8,
    pub(crate) kind_raw: u8,
    pub(crate) kind: u8,
    pub(crate) name: String,
    pub(crate) elem: u64,
    pub(crate) array_len: u64,
    pub(crate) fields: Vec<AbiStructField>,
    pub(crate) map_layout: Option<AbiMapLayout>,
}

impl AbiTypeInfo {
    fn direct_iface(&self) -> bool {
        (self.tflag & TFLAG_DIRECT_IFACE) != 0 || (self.kind_raw & KIND_DIRECT_IFACE) != 0
    }
}

#[derive(Default)]
pub(crate) struct ModuleSections {
    pub(crate) data_start: u64,
    pub(crate) data_end: u64,
    pub(crate) bss_start: u64,
    pub(crate) bss_end: u64,
    pub(crate) noptrdata_start: u64,
    pub(crate) noptrdata_end: u64,
    pub(crate) noptrbss_start: u64,
    pub(crate) noptrbss_end: u64,
    pub(crate) types: u64,
    pub(crate) etypes: u64,
    pub(crate) rodata: u64,
    pub(crate) gofunc: u64,
    pub(crate) typedesclen: u64,
    pub(crate) itaboffset: u64,
    pub(crate) itabsize: u64,
    pub(crate) typelinks_ptr: u64,
    pub(crate) typelinks_len: u64,
    pub(crate) itablinks_ptr: u64,
    pub(crate) itablinks_len: u64,
}

fn read_u8(core: &ElfCore, va: u64) -> Option<u8> {
    core.read_virt(va, 1).map(|b| b[0])
}

fn read_u16(core: &ElfCore, va: u64) -> Option<u16> {
    let b = core.read_virt(va, 2)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

fn read_i32(core: &ElfCore, va: u64) -> Option<i32> {
    let b = core.read_virt(va, 4)?;
    Some(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_abi_name(core: &ElfCore, va: u64) -> Option<String> {
    let raw = core.read_virt(va, 260)?;
    if raw.len() < 3 {
        return None;
    }
    let mut idx = 1usize;
    let mut len: usize = 0;
    let mut shift = 0usize;
    loop {
        let b = *raw.get(idx)?;
        idx += 1;
        len |= ((b & 0x7f) as usize) << shift;
        if b < 0x80 {
            break;
        }
        shift += 7;
        if shift >= 28 {
            return None;
        }
    }
    if len == 0 || len > 512 {
        return None;
    }
    let name_bytes = if idx + len <= raw.len() {
        raw[idx..idx + len].to_vec()
    } else {
        core.read_virt(va + idx as u64, len)?
    };
    let s = std::str::from_utf8(&name_bytes).ok()?;
    if s.chars().any(|c| c.is_control()) {
        return None;
    }
    Some(s.to_string())
}

fn kind_name(kind: u8) -> &'static str {
    match kind {
        KIND_BOOL => "bool",
        KIND_INT => "int",
        KIND_INT8 => "int8",
        KIND_INT16 => "int16",
        KIND_INT32 => "int32",
        KIND_INT64 => "int64",
        KIND_UINT => "uint",
        KIND_UINT8 => "uint8",
        KIND_UINT16 => "uint16",
        KIND_UINT32 => "uint32",
        KIND_UINT64 => "uint64",
        KIND_UINTPTR => "uintptr",
        KIND_FLOAT32 => "float32",
        KIND_FLOAT64 => "float64",
        15 => "complex64",
        16 => "complex128",
        KIND_ARRAY => "array",
        KIND_CHAN => "chan",
        KIND_FUNC => "func",
        KIND_INTERFACE => "interface",
        KIND_MAP => "map",
        KIND_PTR => "ptr",
        KIND_SLICE => "slice",
        KIND_STRING => "string",
        KIND_STRUCT => "struct",
        KIND_UNSAFE_PTR => "unsafe.Pointer",
        _ => "unknown",
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum GoMinorAbi {
    Go124,
    Go125,
    #[default]
    Go126,
    Go127,
}

impl GoMinorAbi {
    pub(crate) fn from_version(version: Option<&str>) -> Self {
        match version {
            Some(v) if v.starts_with("go1.24") => Self::Go124,
            Some(v) if v.starts_with("go1.25") => Self::Go125,
            Some(v) if v.starts_with("go1.27") => Self::Go127,
            _ => Self::Go126,
        }
    }

    pub(crate) fn is_go127(self) -> bool {
        matches!(self, Self::Go127)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct GoPrivateAbiOffsets {
    pub(crate) g_stack_lo: u64,
    pub(crate) g_stack_hi: u64,
    pub(crate) g_m: u64,
    pub(crate) g_sched: u64,
    pub(crate) g_sched_sp: u64,
    pub(crate) g_sched_pc: u64,
    pub(crate) g_sched_g: u64,
    pub(crate) g_syscallsp: u64,
    pub(crate) g_syscallpc: u64,
    pub(crate) g_stktopsp: u64,
    pub(crate) g_atomicstatus: u64,
    pub(crate) g_goid: u64,
    pub(crate) g_waitreason: u64,
    pub(crate) m_g0: u64,
    pub(crate) m_curg: u64,
}

impl GoPrivateAbiOffsets {
    pub(crate) const fn for_minor(minor: GoMinorAbi) -> Self {
        match minor {
            // Go 1.24 runtime.gobuf still carried the 8-byte `ret uintptr` field (size=56),
            // shifting fields after runtime.g.sched and runtime.m.curg by +8 bytes vs Go 1.25+.
            GoMinorAbi::Go124 => Self {
                g_stack_lo: 0,
                g_stack_hi: 8,
                g_m: 48,
                g_sched: 56,
                g_sched_sp: 56,
                g_sched_pc: 64,
                g_sched_g: 72,
                g_syscallsp: 112,
                g_syscallpc: 120,
                g_stktopsp: 136,
                g_atomicstatus: 152,
                g_goid: 160,
                g_waitreason: 184,
                m_g0: 0,
                m_curg: 192,
            },
            GoMinorAbi::Go125 | GoMinorAbi::Go126 | GoMinorAbi::Go127 => Self {
                g_stack_lo: 0,
                g_stack_hi: 8,
                g_m: 48,
                g_sched: 56,
                g_sched_sp: 56,
                g_sched_pc: 64,
                g_sched_g: 72,
                g_syscallsp: 104,
                g_syscallpc: 112,
                g_stktopsp: 128,
                g_atomicstatus: 144,
                g_goid: 152,
                g_waitreason: 176,
                m_g0: 0,
                m_curg: 184,
            },
        }
    }
}

fn read_module_sections(core: &ElfCore, mod_va: u64, minor: GoMinorAbi) -> Option<ModuleSections> {
    let noptrdata_start = core.read_u64(mod_va + 192).unwrap_or(0);
    let noptrdata_end = core.read_u64(mod_va + 200).unwrap_or(0);
    let data_start = core.read_u64(mod_va + 208).unwrap_or(0);
    let data_end = core.read_u64(mod_va + 216).unwrap_or(0);
    let bss_start = core.read_u64(mod_va + 224).unwrap_or(0);
    let bss_end = core.read_u64(mod_va + 232).unwrap_or(0);
    let noptrbss_start = core.read_u64(mod_va + 240).unwrap_or(0);
    let noptrbss_end = core.read_u64(mod_va + 248).unwrap_or(0);
    let types = core.read_u64(mod_va + 296)?;
    if types == 0 {
        return None;
    }

    if minor.is_go127() {
        let typedesclen = core.read_u64(mod_va + 304).unwrap_or(0);
        let etypes = core
            .read_u64(mod_va + 312)
            .filter(|&e| e > types)
            .unwrap_or_else(|| types.saturating_add(typedesclen));
        let itaboffset = core.read_u64(mod_va + 320).unwrap_or(0);
        let itabsize = core.read_u64(mod_va + 328).unwrap_or(0);
        let rodata = core.read_u64(mod_va + 336).unwrap_or(0);
        let gofunc = core.read_u64(mod_va + 344).unwrap_or(0);
        Some(ModuleSections {
            data_start,
            data_end,
            bss_start,
            bss_end,
            noptrdata_start,
            noptrdata_end,
            noptrbss_start,
            noptrbss_end,
            types,
            etypes,
            rodata,
            gofunc,
            typedesclen,
            itaboffset,
            itabsize,
            typelinks_ptr: 0,
            typelinks_len: 0,
            itablinks_ptr: 0,
            itablinks_len: 0,
        })
    } else {
        let etypes = core.read_u64(mod_va + 304)?;
        let rodata = core.read_u64(mod_va + 312).unwrap_or(0);
        let gofunc = core.read_u64(mod_va + 320).unwrap_or(0);
        // Go 1.26 added `epclntab uintptr` at moduledata+328, shifting typelinks/itablinks by +8.
        let (tl_off, il_off) = match minor {
            GoMinorAbi::Go124 | GoMinorAbi::Go125 => (352, 376),
            GoMinorAbi::Go126 | GoMinorAbi::Go127 => (360, 384),
        };
        let typelinks_ptr = core.read_u64(mod_va + tl_off).unwrap_or(0);
        let typelinks_len = core.read_u64(mod_va + tl_off + 8).unwrap_or(0);
        let itablinks_ptr = core.read_u64(mod_va + il_off).unwrap_or(0);
        let itablinks_len = core.read_u64(mod_va + il_off + 8).unwrap_or(0);
        Some(ModuleSections {
            data_start,
            data_end,
            bss_start,
            bss_end,
            noptrdata_start,
            noptrdata_end,
            noptrbss_start,
            noptrbss_end,
            types,
            etypes,
            rodata,
            gofunc,
            typedesclen: etypes.saturating_sub(types),
            itaboffset: 0,
            itabsize: 0,
            typelinks_ptr,
            typelinks_len,
            itablinks_ptr,
            itablinks_len,
        })
    }
}

fn parse_abi_type(
    core: &ElfCore,
    types_base: u64,
    addr: u64,
    is_go127: bool,
) -> Option<(AbiTypeInfo, Vec<u64>)> {
    if addr == 0 || addr % 8 != 0 {
        return None;
    }
    let hdr = core.read_virt(addr, 48)?;
    let size = u64::from_le_bytes(hdr[0..8].try_into().unwrap());
    let ptr_bytes = u64::from_le_bytes(hdr[8..16].try_into().unwrap());
    let tflag = hdr[20];
    let align = hdr[21];
    let field_align = hdr[22];
    let kind_raw = hdr[23];
    let kind = kind_raw & KIND_MASK;
    let str_off = u32::from_le_bytes(hdr[40..44].try_into().unwrap());

    if !(1..=26).contains(&kind) || size > (1 << 30) {
        return None;
    }
    if align != 0 && !align.is_power_of_two() {
        return None;
    }
    if field_align != 0 && !field_align.is_power_of_two() {
        return None;
    }
    if ptr_bytes > size && size != 0 {
        return None;
    }
    if str_off == 0 {
        return None;
    }
    let mut name = read_abi_name(core, types_base.saturating_add(str_off as u64))?;
    if (tflag & TFLAG_EXTRA_STAR) != 0 {
        if let Some(stripped) = name.strip_prefix('*') {
            name = stripped.to_string();
        }
    }

    let mut deps = Vec::new();
    let ptr_to_this = i32::from_le_bytes(hdr[44..48].try_into().unwrap());
    if ptr_to_this > 0 {
        deps.push(types_base.saturating_add(ptr_to_this as u64));
    }

    let mut elem = 0u64;
    let mut array_len = 0u64;
    let mut fields = Vec::new();
    let mut map_layout = None;

    match kind {
        KIND_PTR | KIND_SLICE => {
            elem = core.read_u64(addr + 48).unwrap_or(0);
            if elem != 0 {
                deps.push(elem);
            }
        }
        KIND_ARRAY => {
            elem = core.read_u64(addr + 48).unwrap_or(0);
            let slice_ty = core.read_u64(addr + 56).unwrap_or(0);
            array_len = core.read_u64(addr + 64).unwrap_or(0);
            if elem != 0 {
                deps.push(elem);
            }
            if slice_ty != 0 {
                deps.push(slice_ty);
            }
        }
        KIND_CHAN => {
            elem = core.read_u64(addr + 48).unwrap_or(0);
            if elem != 0 {
                deps.push(elem);
            }
        }
        KIND_STRUCT => {
            let fields_ptr = core.read_u64(addr + 56).unwrap_or(0);
            let fields_len = core.read_u64(addr + 64).unwrap_or(0);
            if fields_ptr != 0 && fields_len <= 512 {
                if let Some(fbytes) = core.read_virt(fields_ptr, (fields_len as usize) * 24) {
                    for chunk in fbytes.chunks_exact(24) {
                        let name_ptr = u64::from_le_bytes(chunk[0..8].try_into().unwrap());
                        let f_typ = u64::from_le_bytes(chunk[8..16].try_into().unwrap());
                        let f_off = u64::from_le_bytes(chunk[16..24].try_into().unwrap());
                        if f_typ == 0 {
                            continue;
                        }
                        let fname = read_abi_name(core, name_ptr)
                            .unwrap_or_else(|| format!("field_{f_off}"));
                        deps.push(f_typ);
                        fields.push(AbiStructField {
                            name: fname,
                            typ: f_typ,
                            offset: f_off,
                        });
                    }
                }
            }
        }
        KIND_MAP => {
            let key_type = core.read_u64(addr + 48).unwrap_or(0);
            let elem_type = core.read_u64(addr + 56).unwrap_or(0);
            let group_type = core.read_u64(addr + 64).unwrap_or(0);
            let group_size = core.read_u64(addr + 80).unwrap_or(0);
            for d in [key_type, elem_type, group_type] {
                if d != 0 {
                    deps.push(d);
                }
            }
            let (slot_size, elem_off, keys_off, key_stride, elems_off, elem_stride, flags, is_soa) =
                if is_go127 {
                    let k_off = core.read_u64(addr + 88).unwrap_or(0);
                    let k_str = core.read_u64(addr + 96).unwrap_or(0);
                    let e_offs = core.read_u64(addr + 104).unwrap_or(0);
                    let e_str = core.read_u64(addr + 112).unwrap_or(0);
                    let e_off = core.read_u64(addr + 120).unwrap_or(0);
                    let flags = core.read_u32(addr + 128).unwrap_or(0);
                    let soa = k_off >= 8 && e_offs >= k_off && group_size >= e_offs;
                    (k_off, e_off, k_off, k_str, e_offs, e_str, flags, soa)
                } else {
                    let s_sz = core.read_u64(addr + 88).unwrap_or(0);
                    let e_off = core.read_u64(addr + 96).unwrap_or(0);
                    let flags = core.read_u32(addr + 104).unwrap_or(0);
                    (s_sz, e_off, 0, 0, 0, 0, flags, false)
                };
            if key_type != 0 && elem_type != 0 && group_size >= 8 {
                map_layout = Some(AbiMapLayout {
                    key_type,
                    elem_type,
                    _group_type: group_type,
                    group_size,
                    slot_size,
                    elem_off,
                    keys_off,
                    key_stride,
                    elems_off,
                    elem_stride,
                    flags,
                    is_soa,
                });
            }
        }
        KIND_FUNC => {
            let in_cnt = read_u16(core, addr + 48).unwrap_or(0) as usize;
            let out_cnt = read_u16(core, addr + 50).unwrap_or(0) as usize;
            let total = (in_cnt + out_cnt).min(64);
            for idx in 0..total {
                if let Some(pt) = core.read_u64(addr + 56 + (idx as u64) * 8) {
                    if pt != 0 {
                        deps.push(pt);
                    }
                }
            }
        }
        KIND_INTERFACE => {
            // Optional methods / types can reference other types via typelinks; keep simple.
        }
        _ => {}
    }

    if (tflag & TFLAG_UNCOMMON) != 0
        && !name.contains('.')
        && !name.starts_with('*')
        && !name.starts_with('[')
        && !matches!(
            kind,
            KIND_PTR | KIND_SLICE | KIND_ARRAY | KIND_MAP | KIND_CHAN | KIND_FUNC
        )
    {
        let base_sz: u64 = match kind {
            KIND_STRUCT | KIND_INTERFACE => 80,
            _ => 48,
        };
        if let Some(pkg_off) = read_i32(core, addr + base_sz) {
            if pkg_off > 0 {
                if let Some(pkg) = read_abi_name(core, types_base.saturating_add(pkg_off as u64)) {
                    let short = pkg.rsplit('/').next().unwrap_or(&pkg);
                    if !short.is_empty() && !name.starts_with(&format!("{short}.")) {
                        name = format!("{short}.{name}");
                    }
                }
            }
        }
    }

    Some((
        AbiTypeInfo {
            addr,
            size,
            ptr_bytes,
            tflag,
            _align: align,
            kind_raw,
            kind,
            name,
            elem,
            array_len,
            fields,
            map_layout,
        },
        deps,
    ))
}

fn descriptor_byte_span(core: &ElfCore, addr: u64, info: &AbiTypeInfo, is_go127: bool) -> u64 {
    let base: u64 = match info.kind {
        KIND_PTR | KIND_SLICE => 56,
        KIND_CHAN => 64,
        KIND_ARRAY => 72,
        KIND_STRUCT | KIND_INTERFACE => 80,
        KIND_MAP => {
            if is_go127 {
                136
            } else {
                112
            }
        }
        KIND_FUNC => {
            let in_cnt = read_u16(core, addr + 48).unwrap_or(0) as u64;
            let out_cnt = read_u16(core, addr + 50).unwrap_or(0) as u64;
            56 + (in_cnt + out_cnt) * 8
        }
        _ => 48,
    };
    let uncommon = if (info.tflag & TFLAG_UNCOMMON) != 0 {
        16
    } else {
        0
    };
    (base + uncommon + 7) & !7
}

#[derive(Default)]
pub(crate) struct TypeCatalog {
    pub(crate) go_minor: GoMinorAbi,
    pub(crate) secs: ModuleSections,
    pub(crate) types: BTreeMap<u64, AbiTypeInfo>,
    pub(crate) itabs: HashMap<u64, (u64, u64)>, // itab_va -> (inter_type_va, concrete_type_va)
}

pub(crate) fn build_type_catalog_pub(
    core: &ElfCore,
    mod_va: u64,
    minor: GoMinorAbi,
) -> Option<TypeCatalog> {
    build_type_catalog(core, mod_va, minor)
}

pub(crate) fn build_go_code_context_with_recovery(
    cat: Option<&TypeCatalog>,
    ctx: &ElfAnalysisContext,
    core: Option<&ElfCore>,
    is_go127: bool,
    text_base: Option<u64>,
    recovery: Option<&GoObjectRecovery>,
) -> crate::code_recon::GoCodeContext {
    let mut gctx = crate::code_recon::GoCodeContext::default();
    for sym in &ctx.object_symbols {
        if sym.addr != 0 && !sym.name.is_empty() {
            gctx.globals_by_addr
                .entry(sym.addr)
                .or_insert_with(|| sym.name.clone());
        }
    }
    if let Some(c) = cat {
        for (&tva, ty) in &c.types {
            gctx.types_by_addr
                .insert(tva, (ty.name.clone(), kind_name(ty.kind).to_string()));
            if ty.kind == KIND_STRUCT && !ty.fields.is_empty() {
                let fields: Vec<(u64, String, String)> = ty
                    .fields
                    .iter()
                    .map(|f| {
                        let fty = c
                            .types
                            .get(&f.typ)
                            .map(|t| t.name.clone())
                            .unwrap_or_else(|| "any".to_string());
                        (f.offset, f.name.clone(), fty)
                    })
                    .collect();
                gctx.struct_fields.insert(ty.name.clone(), fields);
            }
        }
        if let (Some(elf), Some(tb)) = (core, text_base) {
            for ty in c.types.values() {
                if (ty.tflag & TFLAG_UNCOMMON) == 0 {
                    continue;
                }
                let base_sz: u64 = match ty.kind {
                    KIND_STRUCT | KIND_INTERFACE => 80,
                    KIND_PTR | KIND_SLICE => 56,
                    KIND_CHAN => 64,
                    KIND_ARRAY => 72,
                    KIND_MAP => {
                        if is_go127 {
                            136
                        } else {
                            112
                        }
                    }
                    _ => 48,
                };
                let uoff = ty.addr.saturating_add(base_sz);
                let Some(mcount) = read_u16(elf, uoff + 4) else {
                    continue;
                };
                let Some(moff) = elf.read_u32(uoff + 8) else {
                    continue;
                };
                if mcount == 0 || mcount > 256 || !(16..=8192).contains(&moff) {
                    continue;
                }
                let arr_va = uoff.saturating_add(moff as u64);
                let Some(mbuf) = elf.read_virt(arr_va, (mcount as usize) * 16) else {
                    continue;
                };
                for chunk in mbuf.chunks_exact(16) {
                    let mtyp_off = i32::from_le_bytes(chunk[4..8].try_into().unwrap());
                    let ifn_off = i32::from_le_bytes(chunk[8..12].try_into().unwrap());
                    let tfn_off = i32::from_le_bytes(chunk[12..16].try_into().unwrap());
                    if mtyp_off <= 0 {
                        continue;
                    }
                    let mtyp_va = c.secs.types.saturating_add(mtyp_off as u64);
                    if !c.types.get(&mtyp_va).is_some_and(|ft| ft.kind == KIND_FUNC) {
                        continue;
                    }
                    let in_cnt = read_u16(elf, mtyp_va + 48).unwrap_or(0) as usize;
                    let out_raw = read_u16(elf, mtyp_va + 50).unwrap_or(0);
                    let variadic = (out_raw & 0x8000) != 0;
                    let out_cnt = (out_raw & 0x7fff) as usize;
                    if in_cnt + out_cnt > 24 {
                        continue;
                    }
                    let type_name_at = |slot: usize| -> String {
                        let ptr = elf.read_u64(mtyp_va + 56 + (slot as u64) * 8).unwrap_or(0);
                        c.types
                            .get(&ptr)
                            .map(|t| t.name.clone())
                            .unwrap_or_else(|| "unknown".to_string())
                    };
                    let params = (0..in_cnt)
                        .map(|i| {
                            let mut pty = type_name_at(i);
                            if variadic && i + 1 == in_cnt {
                                if let Some(elem) = pty.strip_prefix("[]") {
                                    pty = format!("...{elem}");
                                }
                            }
                            (format!("arg{i}"), pty)
                        })
                        .collect();
                    let returns = (0..out_cnt).map(|i| type_name_at(in_cnt + i)).collect();
                    let sig = crate::code_recon::GoFuncSig {
                        receiver: Some(("recv".to_string(), format!("*{}", ty.name))),
                        params,
                        returns,
                        variadic,
                    };
                    if tfn_off > 0 {
                        gctx.func_signatures
                            .insert(tb.saturating_add(tfn_off as u64), sig.clone());
                    }
                    if ifn_off > 0 && ifn_off != tfn_off {
                        gctx.func_signatures
                            .insert(tb.saturating_add(ifn_off as u64), sig);
                    }
                }
            }
        }
    }

    if let Some(rec) = recovery {
        let mut preview_by_addr: HashMap<u64, String> = HashMap::new();
        for obj in &rec.objects {
            let val_preview = obj
                .semantic_summary
                .clone()
                .or_else(|| match &obj.value {
                    Value::String(s) => Some(format!("{s:?}")),
                    Value::Object(map) => {
                        let pairs: Vec<String> = map
                            .iter()
                            .take(3)
                            .map(|(k, v)| format!("{k}={v}"))
                            .collect();
                        (!pairs.is_empty()).then(|| pairs.join(", "))
                    }
                    Value::Number(n) => Some(n.to_string()),
                    Value::Bool(b) => Some(b.to_string()),
                    _ => None,
                })
                .unwrap_or_default();
            let note = if val_preview.is_empty() {
                obj.type_name.clone()
            } else {
                let compact: String = val_preview.chars().take(72).collect();
                format!("{} = {compact}", obj.type_name)
            };
            preview_by_addr.insert(obj.address, note.clone());
            if let Some(sym_name) = obj.holder.strip_prefix("global:") {
                for sym in &ctx.object_symbols {
                    if sym.name == sym_name {
                        gctx.live_globals
                            .entry(sym.addr)
                            .or_insert_with(|| note.clone());
                    }
                }
            }
        }
        for root in &rec.roots {
            if root.kind == "global_var" {
                let target_note = root
                    .value_address
                    .and_then(|va| preview_by_addr.get(&va))
                    .or_else(|| preview_by_addr.get(&root.slot_address))
                    .cloned();
                if let Some(note) = target_note {
                    gctx.live_globals.entry(root.slot_address).or_insert(note);
                }
            }
        }
    }
    gctx
}

pub(crate) fn verify_runtime_private_abi(cat: &TypeCatalog) -> Option<String> {
    let abi = GoPrivateAbiOffsets::for_minor(cat.go_minor);
    let check_struct = |name: &str, expected: &[(&str, u64)]| -> Option<String> {
        let ty = cat
            .types
            .values()
            .find(|t| t.kind == KIND_STRUCT && t.name == name)?;
        if ty.fields.is_empty() {
            return None;
        }
        for &(fname, exp_off) in expected {
            if let Some(f) = ty.fields.iter().find(|f| f.name == fname) {
                if f.offset != exp_off {
                    return Some(format!(
                        "Runtime private ABI offset mismatch on {name}.{fname}: expected +{exp_off}, observed +{}; refusing unsafe runtime-private decoding",
                        f.offset
                    ));
                }
            }
        }
        None
    };

    check_struct(
        "runtime.g",
        &[
            ("stack", abi.g_stack_lo),
            ("m", abi.g_m),
            ("sched", abi.g_sched),
            ("syscallsp", abi.g_syscallsp),
            ("syscallpc", abi.g_syscallpc),
            ("stktopsp", abi.g_stktopsp),
            ("atomicstatus", abi.g_atomicstatus),
            ("goid", abi.g_goid),
            ("waitreason", abi.g_waitreason),
        ],
    )
    .or_else(|| check_struct("runtime.m", &[("g0", abi.m_g0), ("curg", abi.m_curg)]))
    .or_else(|| {
        check_struct(
            "runtime.mspan",
            &[
                ("startAddr", 24),
                ("npages", 32),
                ("freeindex", 48),
                ("nelems", 50),
                ("allocBits", 64),
                ("spanclass", 98),
                ("state", 99),
                ("elemsize", 104),
                ("limit", 112),
                ("largeType", 152),
            ],
        )
    })
}

fn enqueue_type_va(
    va: u64,
    types_base: u64,
    types_hi: u64,
    seen: &mut HashSet<u64>,
    queue: &mut VecDeque<u64>,
) {
    if va >= types_base && va < types_hi && va % 8 == 0 && seen.insert(va) {
        queue.push_back(va);
    }
}

fn build_type_catalog(core: &ElfCore, mod_va: u64, minor: GoMinorAbi) -> Option<TypeCatalog> {
    let is_go127 = minor.is_go127();
    let secs = read_module_sections(core, mod_va, minor)?;
    let types_hi = secs.etypes.max(secs.types.saturating_add(secs.typedesclen));
    if types_hi <= secs.types {
        return None;
    }

    let mut catalog = TypeCatalog {
        go_minor: minor,
        secs,
        types: BTreeMap::new(),
        itabs: HashMap::new(),
    };
    let mut queue: VecDeque<u64> = VecDeque::new();
    let mut seen_q: HashSet<u64> = HashSet::new();
    let types_base = catalog.secs.types;

    // 1. Enumerate typelinks (go1.26)
    if catalog.secs.typelinks_ptr != 0 && catalog.secs.typelinks_len > 0 {
        let count = (catalog.secs.typelinks_len as usize).min(250_000);
        let tl_end = catalog
            .secs
            .typelinks_ptr
            .saturating_add((count * 4) as u64);
        for (piece_va, bytes) in core.pieces(catalog.secs.typelinks_ptr, tl_end) {
            let skip = if piece_va == catalog.secs.typelinks_ptr {
                0
            } else {
                ((4 - (piece_va - catalog.secs.typelinks_ptr) % 4) % 4) as usize
            };
            if skip >= bytes.len() {
                continue;
            }
            for c in bytes[skip..].chunks_exact(4) {
                let off = i32::from_le_bytes([c[0], c[1], c[2], c[3]]);
                if off > 0 {
                    enqueue_type_va(
                        types_base.saturating_add(off as u64),
                        types_base,
                        types_hi,
                        &mut seen_q,
                        &mut queue,
                    );
                }
            }
        }
    }

    // 2. Enumerate itablinks (go1.26)
    if catalog.secs.itablinks_ptr != 0 && catalog.secs.itablinks_len > 0 {
        let count = (catalog.secs.itablinks_len as usize).min(65_536);
        let it_end = catalog
            .secs
            .itablinks_ptr
            .saturating_add((count * 8) as u64);
        for (piece_va, bytes) in core.pieces(catalog.secs.itablinks_ptr, it_end) {
            let skip = if piece_va == catalog.secs.itablinks_ptr {
                0
            } else {
                ((8 - (piece_va - catalog.secs.itablinks_ptr) % 8) % 8) as usize
            };
            if skip >= bytes.len() {
                continue;
            }
            for c in bytes[skip..].chunks_exact(8) {
                let itab_va = u64::from_le_bytes(c.try_into().unwrap());
                if itab_va == 0 {
                    continue;
                }
                if let (Some(inter), Some(concrete)) =
                    (core.read_u64(itab_va), core.read_u64(itab_va + 8))
                {
                    if concrete >= types_base && concrete < types_hi {
                        catalog.itabs.insert(itab_va, (inter, concrete));
                        enqueue_type_va(concrete, types_base, types_hi, &mut seen_q, &mut queue);
                        enqueue_type_va(inter, types_base, types_hi, &mut seen_q, &mut queue);
                    }
                }
            }
        }
    }

    // 2b. BFS drain of initial typelinks/itablinks BEFORE deciding whether linear walk is needed.
    drain_type_queue(
        core,
        types_base,
        types_hi,
        is_go127,
        &mut queue,
        &mut seen_q,
        &mut catalog,
    );

    // 3. Go 1.27+ contiguous descriptor walk over [types + 8 .. types + typedesclen) + static itabs.
    if is_go127 || catalog.types.is_empty() {
        let walk_end = types_base.saturating_add(catalog.secs.typedesclen.min(64 << 20));
        let mut cursor = types_base + 8;
        let mut scanned = 0usize;
        while cursor + 48 <= walk_end && scanned < 250_000 {
            scanned += 1;
            if let Some((info, deps)) = parse_abi_type(core, types_base, cursor, is_go127) {
                let step = descriptor_byte_span(core, cursor, &info, is_go127);
                if seen_q.insert(cursor) {
                    catalog.types.insert(cursor, info);
                }
                for d in deps {
                    enqueue_type_va(d, types_base, types_hi, &mut seen_q, &mut queue);
                }
                cursor = cursor.saturating_add(step.max(48));
            } else {
                cursor += 8;
            }
        }

        if catalog.secs.itaboffset > 0 && catalog.secs.itabsize > 0 {
            let itab_base = types_base.saturating_add(catalog.secs.itaboffset);
            let span = catalog.secs.itabsize.min(8 << 20);
            for (piece_va, ibytes) in core.pieces(itab_base, itab_base.saturating_add(span)) {
                for off in (0..ibytes.len().saturating_sub(24)).step_by(8) {
                    let inter = u64::from_le_bytes(ibytes[off..off + 8].try_into().unwrap());
                    let concrete =
                        u64::from_le_bytes(ibytes[off + 8..off + 16].try_into().unwrap());
                    if inter >= types_base
                        && inter < types_hi
                        && concrete >= types_base
                        && concrete < types_hi
                        && inter != concrete
                    {
                        let itab_va = piece_va + off as u64;
                        if let Some((ci, _)) = parse_abi_type(core, types_base, concrete, is_go127)
                        {
                            if let Some((ii, _)) = parse_abi_type(core, types_base, inter, is_go127)
                            {
                                if ii.kind == KIND_INTERFACE {
                                    catalog.itabs.insert(itab_va, (inter, concrete));
                                    enqueue_type_va(
                                        concrete,
                                        types_base,
                                        types_hi,
                                        &mut seen_q,
                                        &mut queue,
                                    );
                                    enqueue_type_va(
                                        inter,
                                        types_base,
                                        types_hi,
                                        &mut seen_q,
                                        &mut queue,
                                    );
                                    let _ = ci;
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // 4. Scan module .data / .noptrdata / .bss / .rodata for any extra *abi.Type or *itab pointers.
    let mut mod_ranges: Vec<(u64, u64)> = vec![
        (catalog.secs.data_start, catalog.secs.data_end),
        (catalog.secs.bss_start, catalog.secs.bss_end),
        (catalog.secs.noptrdata_start, catalog.secs.noptrdata_end),
    ];
    if catalog.secs.rodata > 0 && catalog.secs.gofunc > catalog.secs.rodata {
        mod_ranges.push((catalog.secs.rodata, catalog.secs.gofunc));
    }
    for (rs, re) in mod_ranges {
        if rs == 0 || re <= rs || (re - rs) > (64 << 20) {
            continue;
        }
        for (piece_va, bytes) in core.pieces(rs, re) {
            let nwords = bytes.len() / 8;
            for i in 0..nwords {
                let w = u64::from_le_bytes(bytes[i * 8..i * 8 + 8].try_into().unwrap());
                if w >= types_base && w < types_hi && w % 8 == 0 {
                    if i + 1 < nwords {
                        let w1 =
                            u64::from_le_bytes(bytes[(i + 1) * 8..(i + 2) * 8].try_into().unwrap());
                        if w1 >= types_base && w1 < types_hi && w1 != w && w1 % 8 == 0 {
                            if let Some((ii, _)) = parse_abi_type(core, types_base, w, is_go127) {
                                if ii.kind == KIND_INTERFACE
                                    && parse_abi_type(core, types_base, w1, is_go127).is_some()
                                {
                                    catalog.itabs.insert(piece_va + (i as u64) * 8, (w, w1));
                                }
                            }
                        }
                    }
                    enqueue_type_va(w, types_base, types_hi, &mut seen_q, &mut queue);
                }
            }
        }
    }

    // 5. BFS transitive closure across struct fields, map keys/elems, slices, pointers, chans.
    drain_type_queue(
        core,
        types_base,
        types_hi,
        is_go127,
        &mut queue,
        &mut seen_q,
        &mut catalog,
    );

    Some(catalog)
}

fn drain_type_queue(
    core: &ElfCore,
    types_base: u64,
    types_hi: u64,
    is_go127: bool,
    queue: &mut VecDeque<u64>,
    seen_q: &mut HashSet<u64>,
    catalog: &mut TypeCatalog,
) {
    while let Some(ty_va) = queue.pop_front() {
        if catalog.types.len() >= 300_000 {
            break;
        }
        if catalog.types.contains_key(&ty_va) {
            continue;
        }
        if let Some((info, deps)) = parse_abi_type(core, types_base, ty_va, is_go127) {
            catalog.types.insert(ty_va, info);
            for d in deps {
                enqueue_type_va(d, types_base, types_hi, seen_q, queue);
            }
        }
    }
}

fn read_go_string(core: &ElfCore, addr: u64) -> Option<String> {
    let ptr = core.read_u64(addr)?;
    let len = core.read_u64(addr.checked_add(8)?)?;
    if len == 0 {
        return Some(String::new());
    }
    if ptr == 0 || len > (1 << 24) {
        return None;
    }
    let to_read = (len as usize).min(4096);
    let truncated = (len as usize) > to_read;
    let bytes = core.read_virt(ptr, to_read)?;
    match std::str::from_utf8(&bytes) {
        Ok(s) => Some(s.to_string()),
        Err(e) if truncated && e.valid_up_to() > 0 => {
            std::str::from_utf8(&bytes[..e.valid_up_to()])
                .ok()
                .map(|s| s.to_string())
        }
        Err(_) => Some(String::from_utf8_lossy(&bytes).to_string()),
    }
}

fn decode_go_value(
    core: &ElfCore,
    cat: &TypeCatalog,
    type_va: u64,
    addr: u64,
    from_direct_iface: bool,
    depth: usize,
    visited: &mut DecodeGuard,
) -> Value {
    let Some(ty) = cat.types.get(&type_va) else {
        return json!(format!("ptr({addr:#x})"));
    };
    if addr == 0 {
        return Value::Null;
    }
    let handle_or_leaf = matches!(
        ty.kind,
        KIND_BOOL
            | KIND_INT
            | KIND_INT8
            | KIND_INT16
            | KIND_INT32
            | KIND_INT64
            | KIND_UINT
            | KIND_UINT8
            | KIND_UINT16
            | KIND_UINT32
            | KIND_UINT64
            | KIND_UINTPTR
            | KIND_STRING
    ) || ty.name.ends_with("poll.FD")
        || ty.name.ends_with("net.netFD")
        || ty.name.ends_with("net.TCPAddr")
        || ty.name.ends_with("net.UDPAddr")
        || ty.name.ends_with("net.UnixAddr")
        || ty.name.ends_with("net.IP")
        || ty.name.ends_with("os.file")
        || ty.name.ends_with("os.File");
    let max_depth = if handle_or_leaf { 10 } else { 6 };
    if depth > max_depth {
        return json!(format!("<depth-limit:{}:{addr:#x}>", ty.name));
    }
    if visited.root_left == 0 || visited.total_left == 0 {
        visited.truncated += 1;
        return json!({"status":"truncated", "reason":"decode_node_budget", "address":format!("{addr:#x}")});
    }
    visited.root_left -= 1;
    visited.total_left -= 1;
    if !visited.path.insert((type_va, addr)) {
        return json!(format!("<cycle:{}:{addr:#x}>", ty.name));
    }

    let out = match ty.kind {
        KIND_BOOL => read_u8(core, addr)
            .map(|b| json!(b != 0))
            .unwrap_or(Value::Null),
        KIND_INT8 => read_u8(core, addr)
            .map(|b| json!(b as i8))
            .unwrap_or(Value::Null),
        KIND_INT16 => read_u16(core, addr)
            .map(|v| json!(v as i16))
            .unwrap_or(Value::Null),
        KIND_INT32 => read_i32(core, addr)
            .map(|v| json!(v))
            .unwrap_or(Value::Null),
        KIND_INT | KIND_INT64 => core
            .read_u64(addr)
            .map(|v| json!(v as i64))
            .unwrap_or(Value::Null),
        KIND_UINT8 => read_u8(core, addr).map(|v| json!(v)).unwrap_or(Value::Null),
        KIND_UINT16 => read_u16(core, addr)
            .map(|v| json!(v))
            .unwrap_or(Value::Null),
        KIND_UINT32 => core.read_u32(addr).map(|v| json!(v)).unwrap_or(Value::Null),
        KIND_UINT | KIND_UINT64 | KIND_UINTPTR | KIND_UNSAFE_PTR => {
            core.read_u64(addr).map(|v| json!(v)).unwrap_or(Value::Null)
        }
        KIND_FLOAT32 => core
            .read_u32(addr)
            .map(|v| json!(f32::from_bits(v)))
            .unwrap_or(Value::Null),
        KIND_FLOAT64 => core
            .read_u64(addr)
            .map(|v| json!(f64::from_bits(v)))
            .unwrap_or(Value::Null),
        KIND_STRING => read_go_string(core, addr)
            .map(|s| json!(s))
            .unwrap_or(Value::Null),
        KIND_PTR => {
            // In an `eface`/`iface`, KindDirectIface holds the target VA directly as the word.
            let target = if from_direct_iface {
                addr
            } else {
                core.read_u64(addr).unwrap_or(0)
            };
            if target == 0 {
                Value::Null
            } else {
                decode_go_value(core, cat, ty.elem, target, false, depth + 1, visited)
            }
        }
        KIND_STRUCT => {
            // Single-pointer direct-iface structs place their single field at `addr` itself when boxed directly in `eface`.
            if from_direct_iface && ty.fields.len() == 1 && ty.size == 8 && ty.ptr_bytes == 8 {
                let f = &ty.fields[0];
                let mut m = Map::new();
                let fv = decode_go_value(core, cat, f.typ, addr, true, depth + 1, visited);
                m.insert(f.name.clone(), fv);
                Value::Object(m)
            } else {
                let mut m = Map::new();
                for f in ty.fields.iter().take(32) {
                    let faddr = addr.saturating_add(f.offset);
                    let fv = decode_go_value(core, cat, f.typ, faddr, false, depth + 1, visited);
                    m.insert(f.name.clone(), fv);
                }
                Value::Object(m)
            }
        }
        KIND_SLICE => {
            let header = addr.checked_add(16).and_then(|last| {
                Some((
                    core.read_u64(addr)?,
                    core.read_u64(last - 8)?,
                    core.read_u64(last)?,
                ))
            });
            let Some((data, len, cap)) = header else {
                visited.path.remove(&(type_va, addr));
                return Value::Null;
            };
            let Some(elem_ty) = cat.types.get(&ty.elem) else {
                return json!({ "data": format!("{data:#x}"), "len": len, "cap": cap });
            };
            if elem_ty.kind == KIND_UINT8 && len > 0 && len <= 4096 && data != 0 {
                if let Some(raw) = core.read_virt(data, len as usize) {
                    if let Ok(s) = std::str::from_utf8(&raw) {
                        if !s
                            .chars()
                            .any(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
                        {
                            visited.path.remove(&(type_va, addr));
                            return json!(s);
                        }
                    }
                    visited.path.remove(&(type_va, addr));
                    return json!(format!("0x{}", hex::encode(&raw)));
                }
            }
            let esz = elem_ty.size.max(1);
            let mut items = Vec::new();
            if data != 0 && len <= cap && len <= 100_000 {
                for idx in 0..len.min(16) {
                    let Some(eva) = idx.checked_mul(esz).and_then(|off| data.checked_add(off))
                    else {
                        break;
                    };
                    items.push(decode_go_value(
                        core,
                        cat,
                        ty.elem,
                        eva,
                        false,
                        depth + 1,
                        visited,
                    ));
                }
            }
            json!(items)
        }
        KIND_ARRAY => {
            if let Some(elem_ty) = cat.types.get(&ty.elem) {
                if elem_ty.kind == KIND_UINT8
                    && elem_ty.size == 1
                    && ty.array_len > 0
                    && ty.array_len <= 4096
                {
                    if let Some(raw) = core.read_virt(addr, ty.array_len as usize) {
                        visited.path.remove(&(type_va, addr));
                        return json!(format!("0x{}", hex::encode(&raw)));
                    }
                }
            }
            let esz = cat.types.get(&ty.elem).map(|t| t.size).unwrap_or(8).max(1);
            let mut items = Vec::new();
            for idx in 0..ty.array_len.min(64) {
                let Some(eva) = idx.checked_mul(esz).and_then(|off| addr.checked_add(off)) else {
                    break;
                };
                items.push(decode_go_value(
                    core,
                    cat,
                    ty.elem,
                    eva,
                    false,
                    depth + 1,
                    visited,
                ));
            }
            json!(items)
        }
        KIND_MAP => {
            let map_va = if from_direct_iface {
                addr
            } else {
                core.read_u64(addr).unwrap_or(0)
            };
            if map_va == 0 {
                Value::Null
            } else {
                let entries = decode_swiss_map(core, cat, ty, map_va, depth + 1, visited);
                json!(entries)
            }
        }
        KIND_CHAN => {
            let ch_va = if from_direct_iface {
                addr
            } else {
                core.read_u64(addr).unwrap_or(0)
            };
            if ch_va == 0 {
                Value::Null
            } else {
                decode_hchan(core, cat, ch_va, depth + 1, visited).unwrap_or(Value::Null)
            }
        }
        KIND_INTERFACE => {
            let w0 = core.read_u64(addr).unwrap_or(0);
            let w1 = addr
                .checked_add(8)
                .and_then(|p| core.read_u64(p))
                .unwrap_or(0);
            if w0 == 0 || w1 == 0 {
                Value::Null
            } else if let Some(&(_, concrete)) = cat.itabs.get(&w0) {
                let is_direct = cat
                    .types
                    .get(&concrete)
                    .map(|t| t.direct_iface())
                    .unwrap_or(false);
                decode_go_value(core, cat, concrete, w1, is_direct, depth + 1, visited)
            } else if let Some(cty) = cat.types.get(&w0) {
                decode_go_value(core, cat, w0, w1, cty.direct_iface(), depth + 1, visited)
            } else {
                json!({ "tab": format!("{w0:#x}"), "data": format!("{w1:#x}") })
            }
        }
        _ => json!(format!("{}:{addr:#x}", ty.name)),
    };

    visited.path.remove(&(type_va, addr));
    out
}

fn decode_swiss_map(
    core: &ElfCore,
    cat: &TypeCatalog,
    map_ty: &AbiTypeInfo,
    map_va: u64,
    depth: usize,
    visited: &mut DecodeGuard,
) -> Vec<Value> {
    let Some(ref layout) = map_ty.map_layout else {
        return Vec::new();
    };
    let Some(used) = core.read_u64(map_va) else {
        return Vec::new();
    };
    let Some(dir_ptr) = core.read_u64(map_va + 16) else {
        return Vec::new();
    };
    let Some(dir_len) = core.read_u64(map_va + 24) else {
        return Vec::new();
    };
    if used == 0 || used > 1_000_000 || dir_ptr == 0 || dir_len > 65_536 {
        return Vec::new();
    }

    let mut group_vas = Vec::new();
    if dir_len == 0 {
        group_vas.push(dir_ptr);
    } else if let Some(dir_bytes) = core.read_virt(dir_ptr, (dir_len as usize) * 8) {
        let mut seen_tables = HashSet::new();
        for c in dir_bytes.chunks_exact(8) {
            let table_va = u64::from_le_bytes(c.try_into().unwrap());
            if table_va == 0 || !seen_tables.insert(table_va) {
                continue;
            }
            let Some(groups_data) = core.read_u64(table_va + 16) else {
                continue;
            };
            let Some(length_mask) = core.read_u64(table_va + 24) else {
                continue;
            };
            if groups_data == 0 || length_mask > 4095 {
                continue;
            }
            let ngroups = (length_mask + 1).min(4096);
            for g in 0..ngroups {
                group_vas.push(groups_data.saturating_add(g * layout.group_size));
                if group_vas.len() >= 512 {
                    break;
                }
            }
            if group_vas.len() >= 512 {
                break;
            }
        }
    }

    let mut entries = Vec::new();
    for gva in group_vas {
        let Some(ctrl) = core.read_virt(gva, 8) else {
            continue;
        };
        for slot in 0..8u64 {
            if (ctrl[slot as usize] & 0x80) != 0 {
                continue;
            }
            let (key_va, elem_va) = if layout.is_soa {
                (
                    gva.saturating_add(layout.keys_off + slot * layout.key_stride),
                    gva.saturating_add(layout.elems_off + slot * layout.elem_stride),
                )
            } else if layout.slot_size > 0 && 8 + 8 * layout.slot_size <= layout.group_size {
                let kv = gva.saturating_add(8 + slot * layout.slot_size);
                (kv, kv.saturating_add(layout.elem_off))
            } else {
                continue;
            };
            let actual_key_va = if (layout.flags & 4) != 0 {
                core.read_u64(key_va).unwrap_or(0)
            } else {
                key_va
            };
            let actual_elem_va = if (layout.flags & 8) != 0 {
                core.read_u64(elem_va).unwrap_or(0)
            } else {
                elem_va
            };
            let k = if actual_key_va == 0 {
                Value::Null
            } else {
                decode_go_value(
                    core,
                    cat,
                    layout.key_type,
                    actual_key_va,
                    false,
                    depth,
                    visited,
                )
            };
            let v = if actual_elem_va == 0 {
                Value::Null
            } else {
                decode_go_value(
                    core,
                    cat,
                    layout.elem_type,
                    actual_elem_va,
                    false,
                    depth,
                    visited,
                )
            };
            entries.push(json!({ "key": k, "value": v }));
            if entries.len() >= 64 {
                return entries;
            }
        }
    }
    entries
}

fn decode_hchan(
    core: &ElfCore,
    cat: &TypeCatalog,
    ch_va: u64,
    depth: usize,
    visited: &mut DecodeGuard,
) -> Option<Value> {
    // Go 1.24 hchan is 104 bytes; Go 1.25+ is 112 bytes; all decoded fields lie within 0..96.
    let bytes = core.read_virt(ch_va, 96)?;
    let qcount = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
    let dataqsiz = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
    let buf = u64::from_le_bytes(bytes[16..24].try_into().unwrap());
    let elemsize = u16::from_le_bytes(bytes[24..26].try_into().unwrap()) as u64;
    let closed = u32::from_le_bytes(bytes[28..32].try_into().unwrap());
    let elemtype = u64::from_le_bytes(bytes[40..48].try_into().unwrap());
    let sendx = u64::from_le_bytes(bytes[48..56].try_into().unwrap());
    let recvx = u64::from_le_bytes(bytes[56..64].try_into().unwrap());
    let recvq_first = u64::from_le_bytes(bytes[64..72].try_into().unwrap());
    let sendq_first = u64::from_le_bytes(bytes[80..88].try_into().unwrap());

    let ety = cat.types.get(&elemtype)?;
    if dataqsiz > 1_000_000 || qcount > dataqsiz || closed > 1 {
        return None;
    }
    if ety.size > 0 && elemsize != ety.size {
        return None;
    }
    if sendx > dataqsiz || recvx > dataqsiz {
        return None;
    }

    let mut buffered = Vec::new();
    if dataqsiz > 0 && qcount > 0 && buf != 0 && elemsize > 0 {
        for i in 0..qcount.min(16) {
            let slot_idx = (recvx + i) % dataqsiz;
            let eva = buf.saturating_add(slot_idx * elemsize);
            buffered.push(decode_go_value(
                core, cat, elemtype, eva, false, depth, visited,
            ));
        }
    }

    let read_sudog_goid = |sudog_va: u64| -> Option<u64> {
        let g_ptr = core.read_u64(sudog_va)?;
        if g_ptr < 0x1_0000 || g_ptr % 8 != 0 {
            return None;
        }
        let stk_lo = core.read_u64(g_ptr)?;
        let stk_hi = core.read_u64(g_ptr + 8)?;
        if stk_lo == 0 || stk_hi <= stk_lo || stk_hi.saturating_sub(stk_lo) > (64 << 20) {
            return None;
        }
        let goid_off = GoPrivateAbiOffsets::for_minor(cat.go_minor).g_goid;
        let goid = core.read_u64(g_ptr + goid_off)?;
        (goid > 0 && goid < 10_000_000).then_some(goid)
    };

    let mut pending_send_elems = Vec::new();
    let mut send_waiter_goids = Vec::new();
    let mut cur = sendq_first;
    let mut seen_send = HashSet::new();
    for _ in 0..16 {
        if cur == 0 || !seen_send.insert(cur) {
            break;
        }
        if let Some(goid) = read_sudog_goid(cur) {
            send_waiter_goids.push(goid);
        }
        let elem_ptr = core.read_u64(cur + 24).unwrap_or(0);
        if elem_ptr != 0 {
            pending_send_elems.push(decode_go_value(
                core, cat, elemtype, elem_ptr, false, depth, visited,
            ));
        }
        cur = core.read_u64(cur + 8).unwrap_or(0);
    }

    let mut recv_waiters = 0usize;
    let mut recv_waiter_goids = Vec::new();
    let mut rcur = recvq_first;
    let mut seen_recv = HashSet::new();
    for _ in 0..64 {
        if rcur == 0 || !seen_recv.insert(rcur) {
            break;
        }
        recv_waiters += 1;
        if let Some(goid) = read_sudog_goid(rcur) {
            recv_waiter_goids.push(goid);
        }
        rcur = core.read_u64(rcur + 8).unwrap_or(0);
    }

    Some(json!({
        "address": format!("{ch_va:#x}"),
        "elem_type": ety.name,
        "qcount": qcount,
        "dataqsiz": dataqsiz,
        "closed": closed != 0,
        "buffered": buffered,
        "pending_send_elems": pending_send_elems,
        "send_waiter_goids": send_waiter_goids,
        "recv_waiters": recv_waiters,
        "recv_waiter_goids": recv_waiter_goids,
    }))
}

fn build_semantic_summary(type_name: &str, kind: &str, val: &Value) -> Option<String> {
    match kind {
        "struct" => {
            if let Some(obj) = val.as_object() {
                if type_name.ends_with("url.URL") {
                    let scheme = obj.get("Scheme").and_then(|v| v.as_str()).unwrap_or("");
                    let host = obj.get("Host").and_then(|v| v.as_str()).unwrap_or("");
                    let path = obj.get("Path").and_then(|v| v.as_str()).unwrap_or("");
                    if !scheme.is_empty() || !host.is_empty() {
                        return Some(format!("{scheme}://{host}{path}"));
                    }
                }
                if type_name.ends_with("http.Request") {
                    let method = obj.get("Method").and_then(|v| v.as_str()).unwrap_or("");
                    let uri = obj.get("RequestURI").and_then(|v| v.as_str()).unwrap_or("");
                    let host = obj.get("Host").and_then(|v| v.as_str()).unwrap_or("");
                    if !method.is_empty() || !host.is_empty() {
                        return Some(format!("{method} {host}{uri}").trim().to_string());
                    }
                }
                if type_name.ends_with("poll.FD") {
                    let sysfd = obj.get("Sysfd").and_then(|v| v.as_i64());
                    let is_file = obj.get("IsStream").and_then(|v| v.as_bool());
                    if let Some(fd) = sysfd {
                        return Some(format!(
                            "Sysfd={fd}{}",
                            is_file
                                .map(|s| format!(", IsStream={s}"))
                                .unwrap_or_default()
                        ));
                    }
                }
                if type_name.ends_with("os.File") {
                    let file_obj = obj
                        .get("file")
                        .and_then(|v| v.as_object())
                        .or_else(|| obj.get("File").and_then(|v| v.as_object()));
                    if let Some(fobj) = file_obj {
                        let name = fobj.get("name").and_then(|v| v.as_str()).unwrap_or("");
                        let sysfd = fobj
                            .get("pfd")
                            .and_then(|p| p.get("Sysfd"))
                            .and_then(|v| v.as_i64());
                        if sysfd.is_some() || !name.is_empty() {
                            return Some(format!(
                                "os.File{}{}",
                                sysfd.map(|fd| format!(" Sysfd={fd}")).unwrap_or_default(),
                                if name.is_empty() {
                                    String::new()
                                } else {
                                    format!(" name=\"{name}\"")
                                }
                            ));
                        }
                    }
                }
                if type_name.ends_with("os.file") {
                    let name = obj.get("name").and_then(|v| v.as_str()).unwrap_or("");
                    let sysfd = obj
                        .get("pfd")
                        .and_then(|p| p.get("Sysfd"))
                        .and_then(|v| v.as_i64());
                    if sysfd.is_some() || !name.is_empty() {
                        return Some(format!(
                            "os.file{}{}",
                            sysfd.map(|fd| format!(" Sysfd={fd}")).unwrap_or_default(),
                            if name.is_empty() {
                                String::new()
                            } else {
                                format!(" name=\"{name}\"")
                            }
                        ));
                    }
                }
                if type_name.ends_with("tls.Conn") {
                    let serv = obj.get("serverName").and_then(|v| v.as_str()).unwrap_or("");
                    let hs = obj.get("isClient").and_then(|v| v.as_bool());
                    if !serv.is_empty() || hs.is_some() {
                        return Some(format!(
                            "tls.Conn serverName=\"{serv}\" isClient={}",
                            hs.map(|b| b.to_string()).unwrap_or_else(|| "?".to_string())
                        ));
                    }
                }
                if type_name.ends_with("net.TCPConn")
                    || type_name.ends_with("net.UnixConn")
                    || type_name.ends_with("net.UDPConn")
                {
                    if let Some(fd_obj) = obj.get("conn").and_then(|c| c.get("fd")) {
                        let sysfd = fd_obj
                            .get("pfd")
                            .and_then(|p| p.get("Sysfd"))
                            .and_then(|v| v.as_i64());
                        let net = fd_obj.get("net").and_then(|v| v.as_str()).unwrap_or("");
                        if let Some(fd) = sysfd {
                            return Some(format!("{type_name} Sysfd={fd} net={net}"));
                        }
                    }
                }
                if type_name.ends_with("net.netFD") {
                    let sysfd = obj
                        .get("pfd")
                        .and_then(|p| p.get("Sysfd"))
                        .and_then(|v| v.as_i64());
                    let net = obj.get("net").and_then(|v| v.as_str()).unwrap_or("");
                    if let Some(fd) = sysfd {
                        return Some(format!("netFD Sysfd={fd} net={net}"));
                    }
                }
                if type_name.contains("aes.Block")
                    || type_name.contains("aes.aesCipher")
                    || type_name.ends_with("gcm.GCM")
                    || type_name.ends_with("gcm.GCMWithCounterNonce")
                    || type_name.ends_with("cipher.gcm")
                    || type_name.ends_with("tls.halfConn")
                {
                    if let Some(kb) = obj.get("key_bits").and_then(|v| v.as_u64()) {
                        return Some(format!("crypto state ({type_name} {kb}-bit key)"));
                    }
                    let rounds = obj
                        .get("rounds")
                        .and_then(|v| v.as_i64())
                        .map(|r| format!(" rounds={r}"))
                        .unwrap_or_default();
                    return Some(format!("crypto state ({type_name}{rounds})"));
                }
                if type_name.ends_with("ExecSyncRequest") {
                    let cid = obj
                        .get("ContainerId")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    let cmd = obj
                        .get("Cmd")
                        .and_then(|v| v.as_array())
                        .map(|a| {
                            a.iter()
                                .filter_map(|x| x.as_str())
                                .collect::<Vec<_>>()
                                .join(" ")
                        })
                        .unwrap_or_default();
                    if !cid.is_empty() || !cmd.is_empty() {
                        return Some(format!("ExecSync container={cid} cmd={cmd}"));
                    }
                }
                let mut pairs = Vec::new();
                for (k, v) in obj.iter().take(4) {
                    let s = match v {
                        Value::String(s) if !s.is_empty() => format!("{k}=\"{s}\""),
                        Value::Number(n) => format!("{k}={n}"),
                        Value::Bool(b) => format!("{k}={b}"),
                        _ => continue,
                    };
                    pairs.push(s);
                }
                if !pairs.is_empty() {
                    return Some(pairs.join(", "));
                }
            }
            None
        }
        "map" => val.as_array().map(|arr| {
            let preview: Vec<String> = arr
                .iter()
                .take(3)
                .filter_map(|e| {
                    let k = e.get("key")?;
                    let v = e.get("value")?;
                    Some(format!("{k}:{v}"))
                })
                .collect();
            if preview.is_empty() {
                format!("{} entries", arr.len())
            } else {
                format!("{} entries [{}]", arr.len(), preview.join("; "))
            }
        }),
        "chan" => {
            let elem = val.get("elem_type").and_then(|v| v.as_str()).unwrap_or("?");
            let qcount = val.get("qcount").and_then(|v| v.as_u64()).unwrap_or(0);
            let cap = val.get("dataqsiz").and_then(|v| v.as_u64()).unwrap_or(0);
            let closed = val.get("closed").and_then(|v| v.as_bool()).unwrap_or(false);
            Some(format!(
                "chan {elem} q={qcount}/{cap}{}",
                if closed { " closed" } else { "" }
            ))
        }
        _ => None,
    }
}

fn is_interesting_handle_internal_type(name: &str) -> bool {
    name == "internal/poll.FD"
        || name == "*internal/poll.FD"
        || name == "internal/poll.pollDesc"
        || name == "internal/nettrace.Trace"
}

fn is_interesting_root_type(ty: &AbiTypeInfo) -> bool {
    if matches!(
        ty.kind,
        KIND_STRUCT | KIND_MAP | KIND_CHAN | KIND_PTR | KIND_SLICE
    ) {
        if ty.name.starts_with("runtime.itab") {
            return false;
        }
        if ty.name.starts_with("internal/") && !is_interesting_handle_internal_type(&ty.name) {
            return false;
        }
        return true;
    }
    false
}

#[derive(Debug, Clone)]
pub(crate) struct LiveSpanRecord {
    pub(crate) span_va: u64,
    pub(crate) start: u64,
    pub(crate) end: u64,
    pub(crate) freeindex: u16,
    pub(crate) nelems: u16,
    pub(crate) alloc_bitmap: Option<Vec<u8>>,
    pub(crate) spanclass: u8,
    pub(crate) elemsize: u64,
    pub(crate) limit: u64,
    pub(crate) large_type: u64,
}

impl LiveSpanRecord {
    fn allocated(&self, slot: usize) -> Option<bool> {
        if slot < usize::from(self.freeindex) {
            return Some(true);
        }
        self.alloc_bitmap
            .as_ref()?
            .get(slot / 8)
            .map(|b| b & (1 << (slot % 8)) != 0)
    }
}

#[derive(Debug, Clone)]
pub(crate) struct LiveHeapHit {
    pub(crate) span_va: u64,
    pub(crate) slot_addr: u64,
    pub(crate) payload_addr: u64,
    pub(crate) payload_cap: u64,
    pub(crate) type_va: Option<u64>,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct LiveHeapIndex {
    spans: Vec<LiveSpanRecord>,
}

impl LiveHeapIndex {
    pub(crate) fn empty() -> Self {
        Self { spans: Vec::new() }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.spans.is_empty()
    }

    pub(crate) fn spans(&self) -> &[LiveSpanRecord] {
        &self.spans
    }

    fn slot_at(&self, addr: u64) -> Option<(&LiveSpanRecord, usize)> {
        let idx = self.spans.partition_point(|s| s.start <= addr);
        let span = self.spans.get(idx.checked_sub(1)?)?;
        let slot = (addr - span.start).checked_div(span.elemsize)?;
        (addr < span.end && slot < u64::from(span.nelems)).then_some((span, slot as usize))
    }

    pub(crate) fn lookup(
        &self,
        core: &ElfCore,
        cat: &TypeCatalog,
        addr: u64,
        types_base: u64,
        types_hi: u64,
    ) -> Option<LiveHeapHit> {
        let (sp, slot_idx) = self.slot_at(addr)?;
        if !sp.allocated(slot_idx)? {
            return None;
        }
        let slot_addr = sp.start.saturating_add((slot_idx as u64) * sp.elemsize);
        let cls = sp.spanclass >> 1;
        let noscan = (sp.spanclass & 1) != 0;
        let (payload_addr, payload_cap, type_va) = if cls == 0 {
            let tv =
                (sp.large_type >= types_base && sp.large_type < types_hi).then_some(sp.large_type);
            (slot_addr, sp.limit.saturating_sub(slot_addr), tv)
        } else if !noscan && sp.elemsize > 512 {
            // Go 1.26/1.27 mallocHeader sits at slot_addr for >512B non-noscan spans.
            let tv = core
                .read_u64(slot_addr)
                .filter(|&w| w >= types_base && w < types_hi);
            (slot_addr + 8, sp.elemsize.saturating_sub(8), tv)
        } else if !noscan && sp.elemsize > 8 {
            // For <=512B spans, real Go 1.26/1.27 uses heapBitsInSpan (payload at slot_addr);
            // synthetic tests may place an 8B *abi.Type header at slot_addr.
            let w0 = core.read_u64(slot_addr).unwrap_or(0);
            let has_inline_hdr = w0 >= types_base
                && w0 < types_hi
                && cat
                    .types
                    .get(&w0)
                    .is_some_and(|ty| ty.size > 0 && ty.size <= sp.elemsize - 8);
            if has_inline_hdr {
                (slot_addr + 8, sp.elemsize.saturating_sub(8), Some(w0))
            } else {
                (slot_addr, sp.elemsize, None)
            }
        } else {
            (slot_addr, sp.elemsize, None)
        };
        if addr < payload_addr || addr >= payload_addr.saturating_add(payload_cap) {
            return None;
        }
        Some(LiveHeapHit {
            span_va: sp.span_va,
            slot_addr,
            payload_addr,
            payload_cap,
            type_va,
        })
    }
}

struct ValidMspan {
    span_va: u64,
    start: u64,
    end: u64,
    freeindex: u16,
    nelems: u16,
    alloc_bits: u64,
    spanclass: u8,
    state: u8,
    user_arena: u8,
    elemsize: u64,
    limit: u64,
    large_type: u64,
}

pub(super) struct MspanSlotSeed {
    pub(super) span_va: u64,
    pub(super) slot_addr: u64,
    pub(super) payload_addr: u64,
    pub(super) type_va: u64,
    pub(super) is_user: bool,
    pub(super) large_or_malloc_hdr: bool,
}

struct MspanDiscovery {
    span_ranges: Vec<(u64, u64)>,
    seeds: Vec<MspanSlotSeed>,
    small_slots: Vec<(u64, u64, u64)>, // (span_va, slot_addr, elemsize)
    noscan_aes_slots: Vec<(u64, u64, u64)>, // (span_va, slot_addr, elemsize)
    malloc_header_addrs: HashSet<u64>,
    live_index: LiveHeapIndex,
}

fn parse_mspan_entry(core: &ElfCore, span_va: u64) -> Option<ValidMspan> {
    if span_va < 0x1_0000 || span_va % 8 != 0 {
        return None;
    }
    let sb = core.read_virt(span_va, 160)?;
    let start = u64::from_le_bytes(sb[24..32].try_into().unwrap());
    let npages = u64::from_le_bytes(sb[32..40].try_into().unwrap());
    let freeindex = u16::from_le_bytes(sb[48..50].try_into().unwrap());
    let nelems = u16::from_le_bytes(sb[50..52].try_into().unwrap());
    let alloc_bits = u64::from_le_bytes(sb[64..72].try_into().unwrap());
    let spanclass = sb[98];
    let state = sb[99];
    let user_arena = sb[101];
    let elemsize = u64::from_le_bytes(sb[104..112].try_into().unwrap());
    let limit = u64::from_le_bytes(sb[112..120].try_into().unwrap());
    let large_type = u64::from_le_bytes(sb[152..160].try_into().unwrap());

    if state > 3 {
        return None;
    }
    let mut end = 0u64;
    if state == 1 || state == 2 {
        if start == 0 || start % 8192 != 0 || npages == 0 || npages > (1 << 20) {
            return None;
        }
        end = start.checked_add(npages.checked_mul(8192)?)?;
        if core.find_mapping(start).is_none_or(|m| !m.is_readable()) {
            return None;
        }
        if state == 1 && user_arena == 0 {
            if nelems == 0 || elemsize == 0 || freeindex > nelems {
                return None;
            }
            if limit <= start
                || limit > end
                || (nelems as u64).saturating_mul(elemsize) > end - start
            {
                return None;
            }
        }
    }

    Some(ValidMspan {
        span_va,
        start,
        end,
        freeindex,
        nelems,
        alloc_bits,
        spanclass,
        state,
        user_arena,
        elemsize,
        limit,
        large_type,
    })
}

fn discover_mspan_typed_slots(core: &ElfCore, cat: &TypeCatalog) -> MspanDiscovery {
    let mut discovery = MspanDiscovery {
        span_ranges: Vec::new(),
        seeds: Vec::new(),
        small_slots: Vec::new(),
        noscan_aes_slots: Vec::new(),
        malloc_header_addrs: HashSet::new(),
        live_index: LiveHeapIndex::empty(),
    };
    let types_base = cat.secs.types;
    let types_hi = cat
        .secs
        .etypes
        .max(cat.secs.types.saturating_add(cat.secs.typedesclen));
    let mut seen_spans = HashSet::new();

    for (rs, re) in [
        (cat.secs.bss_start, cat.secs.bss_end),
        (cat.secs.noptrbss_start, cat.secs.noptrbss_end),
        (cat.secs.data_start, cat.secs.data_end),
        (cat.secs.noptrdata_start, cat.secs.noptrdata_end),
    ] {
        if rs == 0 || re <= rs || (re - rs) > (64 << 20) {
            continue;
        }
        for (_piece_va, bytes) in core.pieces(rs, re) {
            for off in (0..=bytes.len().saturating_sub(24)).step_by(8) {
                let data = u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap());
                let len = u64::from_le_bytes(bytes[off + 8..off + 16].try_into().unwrap());
                let cap = u64::from_le_bytes(bytes[off + 16..off + 24].try_into().unwrap());
                if data == 0
                    || data % 8 != 0
                    || len == 0
                    || len > cap
                    || cap > 262_144
                    || core.find_mapping(data).is_none_or(|m| !m.is_readable())
                {
                    continue;
                }

                // Sample up to 32 initial entries before pulling up to 65536 pointers.
                let sample_len = (len as usize).min(32);
                let Some(sample_bytes) = core.read_virt(data, sample_len * 8) else {
                    continue;
                };
                let mut active_hits = 0usize;
                let mut invalid = false;
                for chunk in sample_bytes.chunks_exact(8) {
                    let sv = u64::from_le_bytes(chunk.try_into().unwrap());
                    if sv == 0 {
                        continue;
                    }
                    match parse_mspan_entry(core, sv) {
                        Some(ms) => {
                            if ms.state == 1 || ms.state == 2 {
                                active_hits += 1;
                            }
                        }
                        None => {
                            invalid = true;
                            break;
                        }
                    }
                }
                if invalid || active_hits == 0 {
                    continue;
                }

                let full_len = (len as usize).min(65_536);
                let ptr_end = data.saturating_add((full_len * 8) as u64);
                for (_pva, ptr_bytes) in core.pieces(data, ptr_end) {
                    for chunk in ptr_bytes.chunks_exact(8) {
                        let sv = u64::from_le_bytes(chunk.try_into().unwrap());
                        if sv == 0 || !seen_spans.insert(sv) {
                            continue;
                        }
                        let Some(ms) = parse_mspan_entry(core, sv) else {
                            continue;
                        };
                        if ms.state != 1 || ms.user_arena != 0 {
                            continue;
                        }
                        discovery.span_ranges.push((ms.start, ms.end));

                        let alloc_bitmap = if ms.alloc_bits != 0 {
                            core.read_virt(ms.alloc_bits, (ms.nelems as usize).div_ceil(8))
                        } else {
                            None
                        };
                        discovery.live_index.spans.push(LiveSpanRecord {
                            span_va: ms.span_va,
                            start: ms.start,
                            end: ms.end,
                            freeindex: ms.freeindex,
                            nelems: ms.nelems,
                            alloc_bitmap: alloc_bitmap.clone(),
                            spanclass: ms.spanclass,
                            elemsize: ms.elemsize,
                            limit: ms.limit,
                            large_type: ms.large_type,
                        });

                        let cls = ms.spanclass >> 1;
                        let noscan = (ms.spanclass & 1) != 0;
                        if noscan {
                            if ms.elemsize >= 240
                                && ms.elemsize <= 2048
                                && discovery.noscan_aes_slots.len() < 32_000
                            {
                                let scan_all_swept = ms.nelems <= 512;
                                for slot_idx in 0..ms.nelems as usize {
                                    let bit_set = alloc_bitmap
                                        .as_ref()
                                        .and_then(|bm| {
                                            bm.get(slot_idx / 8)
                                                .map(|b| (b & (1 << (slot_idx % 8))) != 0)
                                        })
                                        .unwrap_or(false);
                                    if !scan_all_swept
                                        && slot_idx >= ms.freeindex as usize
                                        && !bit_set
                                    {
                                        continue;
                                    }
                                    let slot_addr =
                                        ms.start.saturating_add((slot_idx as u64) * ms.elemsize);
                                    discovery.noscan_aes_slots.push((
                                        ms.span_va,
                                        slot_addr,
                                        ms.elemsize,
                                    ));
                                    if discovery.noscan_aes_slots.len() >= 32_000 {
                                        break;
                                    }
                                }
                            }
                            continue;
                        }
                        if ms.elemsize <= 8 {
                            continue;
                        }

                        for slot_idx in 0..ms.nelems as usize {
                            let bit_set = alloc_bitmap
                                .as_ref()
                                .and_then(|bm| {
                                    bm.get(slot_idx / 8)
                                        .map(|b| (b & (1 << (slot_idx % 8))) != 0)
                                })
                                .unwrap_or(false);
                            if slot_idx >= ms.freeindex as usize && !bit_set {
                                continue;
                            }
                            let slot_addr =
                                ms.start.saturating_add((slot_idx as u64) * ms.elemsize);
                            let (type_va, payload_addr, payload_cap, is_malloc_hdr) = if cls == 0 {
                                (
                                    ms.large_type,
                                    slot_addr,
                                    ms.limit.saturating_sub(slot_addr),
                                    false,
                                )
                            } else if ms.elemsize > 512 {
                                let Some(tv) = core.read_u64(slot_addr) else {
                                    continue;
                                };
                                (tv, slot_addr + 8, ms.elemsize - 8, true)
                            } else {
                                // Go 1.22-1.27 small spans (<=512B) use heapBitsInSpan (NO mallocHeader).
                                // Only match inline *abi.Type if word 0 genuinely points to a sized type <= elemsize - 8.
                                let w0 = core.read_u64(slot_addr).unwrap_or(0);
                                let synthetic_hdr = w0 >= types_base
                                    && w0 < types_hi
                                    && cat.types.get(&w0).is_some_and(|ty| {
                                        ty.size > 0 && ty.size <= ms.elemsize - 8
                                    });
                                if synthetic_hdr {
                                    (w0, slot_addr + 8, ms.elemsize - 8, true)
                                } else {
                                    if discovery.small_slots.len() < 100_000 {
                                        discovery.small_slots.push((
                                            ms.span_va,
                                            slot_addr,
                                            ms.elemsize,
                                        ));
                                    }
                                    continue;
                                }
                            };

                            if type_va < types_base || type_va >= types_hi {
                                continue;
                            }
                            let Some(ty) = cat.types.get(&type_va) else {
                                continue;
                            };
                            if ty.size == 0
                                || ty.size > payload_cap
                                || ty.ptr_bytes == 0
                                || ty.ptr_bytes > ty.size
                                || !is_interesting_root_type(ty)
                            {
                                continue;
                            }
                            if is_malloc_hdr && ms.elemsize > 512 {
                                discovery.malloc_header_addrs.insert(slot_addr);
                            }
                            let is_user = !ty.name.starts_with("runtime.")
                                && !ty.name.starts_with("reflect.")
                                && !ty.name.starts_with("internal/");
                            discovery.seeds.push(MspanSlotSeed {
                                span_va: ms.span_va,
                                slot_addr,
                                payload_addr,
                                type_va,
                                is_user,
                                large_or_malloc_hdr: !is_malloc_hdr || ms.elemsize > 512,
                            });
                        }
                    }
                }
            }
        }
    }

    discovery.live_index.spans.sort_by_key(|s| s.start);
    discovery.seeds.sort_by_key(|s| {
        (
            u8::from(!s.large_or_malloc_hdr),
            u8::from(!s.is_user),
            s.slot_addr,
        )
    });
    discovery
}

struct DecodeCollector {
    objects: Vec<GoDecodedObject>,
    seen_objects: HashSet<(String, u64)>,
    seen_chans: HashSet<u64>,
    runtime_count: usize,
}

impl DecodeCollector {
    fn new() -> Self {
        Self {
            objects: Vec::new(),
            seen_objects: HashSet::new(),
            seen_chans: HashSet::new(),
            runtime_count: 0,
        }
    }

    fn is_full(&self) -> bool {
        self.objects.len() >= 6500
    }

    fn can_accept(&self, type_name: &str) -> bool {
        if self.objects.len() >= 6500 {
            return false;
        }
        let is_noise = (type_name.starts_with("runtime.")
            || type_name.starts_with("reflect.")
            || type_name.starts_with("internal/"))
            && !is_interesting_handle_internal_type(type_name);
        !(is_noise && self.runtime_count >= 400)
    }

    fn push(&mut self, obj: GoDecodedObject) -> bool {
        if !self.can_accept(&obj.type_name) {
            return false;
        }
        let is_noise = (obj.type_name.starts_with("runtime.")
            || obj.type_name.starts_with("reflect.")
            || obj.type_name.starts_with("internal/"))
            && !is_interesting_handle_internal_type(&obj.type_name);
        if is_noise {
            self.runtime_count += 1;
        }
        self.objects.push(obj);
        true
    }
}

fn push_chan_object(
    collector: &mut DecodeCollector,
    core: &ElfCore,
    cat: &TypeCatalog,
    ch_va: u64,
    holder: String,
    explicit_type_name: Option<&str>,
    visited_guard: &mut DecodeGuard,
) {
    if ch_va == 0 || collector.is_full() || collector.seen_chans.contains(&ch_va) {
        return;
    }
    visited_guard.clear();
    let Some(ch_val) = decode_hchan(core, cat, ch_va, 0, visited_guard) else {
        return;
    };
    collector.seen_chans.insert(ch_va);
    if !collector.seen_objects.insert(("chan".to_string(), ch_va)) {
        return;
    }
    let type_name = match explicit_type_name {
        Some(name) if !name.is_empty() => name.to_string(),
        _ => {
            let elem = ch_val
                .get("elem_type")
                .and_then(|v| v.as_str())
                .unwrap_or("any");
            format!("chan {elem}")
        }
    };
    let summary = build_semantic_summary(&type_name, "chan", &ch_val);
    collector.push(GoDecodedObject {
        address: ch_va,
        holder,
        kind: "chan".to_string(),
        type_name,
        value: ch_val.clone(),
        fields: None,
        entries: None,
        channel_state: Some(ch_val),
        semantic_summary: summary,
        elem_count: None,
    });
}

// internal/runtime/gc.SizeClassToSize (amd64, excluding class zero).
const GO_SMALL_SIZE_CLASSES: &[u64] = &[
    8, 16, 24, 32, 48, 64, 80, 96, 112, 128, 144, 160, 176, 192, 208, 224, 240, 256, 288, 320, 352,
    384, 416, 448, 480, 512, 576, 640, 704, 768, 896, 1024, 1152, 1280, 1408, 1536, 1792, 2048,
    2304, 2688, 3072, 3200, 3456, 4096, 4864, 5376, 6144, 6528, 6784, 6912, 8192, 9472, 9728,
    10240, 10880, 12288, 13568, 14336, 16384, 18432, 19072, 20480, 21760, 24576, 27264, 28672,
    32768,
];

fn go_size_class(sz: u64) -> u64 {
    if sz == 0 {
        return 0;
    }
    for &c in GO_SMALL_SIZE_CLASSES {
        if sz <= c {
            return c;
        }
    }
    sz.div_ceil(16) * 16
}

fn is_interesting_child_promotion_type(name: &str) -> bool {
    name.ends_with("os.File")
        || name.ends_with("os.file")
        || name == "internal/poll.FD"
        || name.ends_with("net.TCPConn")
        || name.ends_with("net.UnixConn")
        || name.ends_with("net.UDPConn")
        || name.ends_with("net.netFD")
        || name.ends_with("tls.Conn")
        || name.ends_with("tls.halfConn")
        || name.contains("aes.")
        || name.contains("cipher.")
        || name.contains("hmac.")
}

struct StaticGoTypeInfo {
    global_ptr_types: HashMap<u64, u64>,
    known_alloc_types: HashSet<u64>,
    global_names: HashMap<u64, String>,
    dwarf_global_types: BTreeMap<u64, String>,
}

fn infer_go_static_types(
    core: &ElfCore,
    cat: &TypeCatalog,
    ctx: &ElfAnalysisContext,
    types_base: u64,
    types_hi: u64,
) -> StaticGoTypeInfo {
    let mut info = StaticGoTypeInfo {
        global_ptr_types: HashMap::new(),
        known_alloc_types: HashSet::new(),
        global_names: HashMap::new(),
        dwarf_global_types: BTreeMap::new(),
    };

    for sym in &ctx.object_symbols {
        if sym.addr != 0 && !sym.name.is_empty() {
            info.global_names
                .entry(sym.addr)
                .or_insert_with(|| sym.name.clone());
        }
    }
    let name_to_sym_addr: HashMap<&str, u64> = ctx
        .object_symbols
        .iter()
        .filter(|s| s.addr != 0)
        .map(|s| (s.name.as_str(), s.addr))
        .collect();

    let writable_spans = [
        (cat.secs.data_start, cat.secs.data_end),
        (cat.secs.bss_start, cat.secs.bss_end),
        (cat.secs.noptrdata_start, cat.secs.noptrdata_end),
        (cat.secs.noptrbss_start, cat.secs.noptrbss_end),
    ];
    let in_mod_writable = |addr: u64| -> bool {
        writable_spans
            .iter()
            .any(|&(s, e)| s != 0 && e > s && addr >= s && addr < e)
    };
    let in_ptr_writable = |addr: u64| -> bool {
        (cat.secs.data_start != 0 && addr >= cat.secs.data_start && addr < cat.secs.data_end)
            || (cat.secs.bss_start != 0 && addr >= cat.secs.bss_start && addr < cat.secs.bss_end)
    };

    for dg in ctx
        .dwarf_index
        .as_ref()
        .into_iter()
        .flat_map(|di| di.globals.iter())
    {
        if dg.name.is_empty() {
            continue;
        }
        let va = if dg.addr != 0 && in_mod_writable(dg.addr) {
            dg.addr
        } else if let Some(&sa) = name_to_sym_addr.get(dg.name.as_str()) {
            sa
        } else {
            continue;
        };
        info.global_names
            .entry(va)
            .or_insert_with(|| dg.name.clone());
        if !dg.type_name.is_empty() {
            let tname = &dg.type_name;
            info.dwarf_global_types.insert(va, tname.clone());
        }
    }

    let mut alloc_fns: HashSet<u64> = HashSet::new();
    let mut wb_fns: HashSet<u64> = HashSet::new();
    for (start, _end, name, _) in &ctx.functions {
        if name == "runtime.newobject"
            || name == "runtime.makeslice"
            || name == "runtime.makemap"
            || name == "runtime.makemap_small"
            || name == "runtime.makechan"
        {
            alloc_fns.insert(*start);
        } else if name.starts_with("runtime.gcWriteBarrier") {
            wb_fns.insert(*start);
        }
    }
    if alloc_fns.is_empty() {
        return info;
    }

    #[derive(Clone, Copy)]
    enum RegTag {
        None,
        TypePtr(u64),
        AllocObj(u64),
        GlobalSlot(u64),
    }

    fn reg_idx(r: Register) -> Option<usize> {
        match r {
            Register::RAX | Register::EAX => Some(0),
            Register::RCX | Register::ECX => Some(1),
            Register::RDX | Register::EDX => Some(2),
            Register::RBX | Register::EBX => Some(3),
            Register::RBP => Some(5),
            Register::RSI | Register::ESI => Some(6),
            Register::RDI | Register::EDI => Some(7),
            Register::R8 | Register::R8D => Some(8),
            Register::R9 | Register::R9D => Some(9),
            Register::R10 | Register::R10D => Some(10),
            Register::R11 | Register::R11D => Some(11),
            Register::R12 | Register::R12D => Some(12),
            Register::R13 | Register::R13D => Some(13),
            Register::R15 | Register::R15D => Some(15),
            _ => None,
        }
    }

    let mut candidate_funcs: Vec<(bool, u64, u64)> = ctx
        .functions
        .iter()
        .filter(|(s, e, name, _)| {
            *e > *s
                && !name.starts_with("runtime.")
                && !name.starts_with("internal/")
                && !name.starts_with("vendor/")
        })
        .map(|(s, e, name, _)| (!name.starts_with("main."), *s, *e))
        .collect();
    candidate_funcs.sort_unstable();

    let mut total_code_bytes = 0usize;
    for (_, f_start, f_end) in candidate_funcs.into_iter().take(1500) {
        let f_len = (f_end - f_start).min(64 << 10) as usize;
        if f_len == 0 || total_code_bytes + f_len > (512 << 10) {
            continue;
        }
        let Some(bytes) = core.read_virt(f_start, f_len) else {
            continue;
        };
        total_code_bytes += bytes.len();
        let mut regs = [RegTag::None; 16];
        let mut dec = Decoder::with_ip(64, &bytes, f_start, DecoderOptions::NONE);
        while dec.can_decode() {
            let insn = dec.decode();
            if insn.is_invalid() {
                continue;
            }
            let mn = insn.mnemonic();
            if mn == Mnemonic::Lea && insn.op_count() >= 2 && insn.op0_kind() == OpKind::Register {
                if let Some(d_idx) = reg_idx(insn.op0_register()) {
                    if insn.is_ip_rel_memory_operand() {
                        let target = insn.ip_rel_memory_address();
                        if target >= types_base
                            && target < types_hi
                            && cat.types.contains_key(&target)
                        {
                            regs[d_idx] = RegTag::TypePtr(target);
                        } else if in_ptr_writable(target) {
                            regs[d_idx] = RegTag::GlobalSlot(target);
                        } else {
                            regs[d_idx] = RegTag::None;
                        }
                    } else {
                        regs[d_idx] = RegTag::None;
                    }
                }
            } else if mn == Mnemonic::Mov && insn.op_count() >= 2 {
                if insn.op0_kind() == OpKind::Register && insn.op1_kind() == OpKind::Register {
                    if let Some(d) = reg_idx(insn.op0_register()) {
                        regs[d] = reg_idx(insn.op1_register())
                            .map(|s| regs[s])
                            .unwrap_or(RegTag::None);
                    }
                } else if insn.op0_kind() == OpKind::Memory && insn.op1_kind() == OpKind::Register {
                    if let Some(s) = reg_idx(insn.op1_register()) {
                        if let RegTag::AllocObj(tva) = regs[s] {
                            if insn.is_ip_rel_memory_operand() {
                                let g_va = insn.ip_rel_memory_address();
                                if in_ptr_writable(g_va) {
                                    info.global_ptr_types.entry(g_va).or_insert(tva);
                                }
                            } else if insn.memory_displacement64() == 0
                                && insn.memory_index() == Register::None
                            {
                                if let Some(b_idx) = reg_idx(insn.memory_base()) {
                                    if let RegTag::GlobalSlot(g_va) = regs[b_idx] {
                                        info.global_ptr_types.entry(g_va).or_insert(tva);
                                    }
                                }
                            }
                        }
                    }
                } else if insn.op0_kind() == OpKind::Register {
                    if let Some(d) = reg_idx(insn.op0_register()) {
                        regs[d] = RegTag::None;
                    }
                }
            } else if mn == Mnemonic::Call {
                let target = if insn.op0_kind() == OpKind::NearBranch64 {
                    insn.near_branch64()
                } else {
                    0
                };
                if alloc_fns.contains(&target) {
                    if let RegTag::TypePtr(tva) = regs[0] {
                        info.known_alloc_types.insert(tva);
                        regs[0] = RegTag::AllocObj(tva);
                    } else {
                        regs[0] = RegTag::None;
                    }
                } else if wb_fns.contains(&target) {
                    // Go writeBarrier helper keeps target slot pointer in RDI or R11 on fastpath setups
                    for &slot_r in &[7usize, 11usize, 2usize] {
                        if let RegTag::GlobalSlot(g_va) = regs[slot_r] {
                            for &val_r in &[0usize, 1usize, 3usize, 6usize] {
                                if let RegTag::AllocObj(tva) = regs[val_r] {
                                    info.global_ptr_types.entry(g_va).or_insert(tva);
                                    break;
                                }
                            }
                        }
                    }
                } else {
                    regs[0] = RegTag::None;
                }
            } else if matches!(
                mn,
                Mnemonic::Add
                    | Mnemonic::Sub
                    | Mnemonic::Xor
                    | Mnemonic::Or
                    | Mnemonic::And
                    | Mnemonic::Pop
                    | Mnemonic::Imul
            ) && insn.op_count() >= 1
                && insn.op0_kind() == OpKind::Register
            {
                if let Some(d) = reg_idx(insn.op0_register()) {
                    regs[d] = RegTag::None;
                }
            }
        }
    }

    info
}

fn validate_small_slot_candidate(
    core: &ElfCore,
    cat: &TypeCatalog,
    ty: &AbiTypeInfo,
    slot_bytes: &[u8],
    types_base: u64,
    types_hi: u64,
    known_alloc_types: &HashSet<u64>,
) -> Option<u32> {
    if ty.kind != KIND_STRUCT
        || ty.fields.is_empty()
        || ty.size == 0
        || ty.size as usize > slot_bytes.len()
    {
        return None;
    }
    let read_u64 = |off: usize| -> Option<u64> {
        let s = slot_bytes.get(off..off + 8)?;
        Some(u64::from_le_bytes(s.try_into().ok()?))
    };
    let mut valid_strs = 0u32;
    let mut valid_ptrs = 0u32;
    let mut expected_ptr_fields = 0u32;

    for f in &ty.fields {
        let off = f.offset as usize;
        let Some(fty) = cat.types.get(&f.typ) else {
            continue;
        };
        match fty.kind {
            KIND_STRING => {
                expected_ptr_fields += 1;
                let ptr = read_u64(off)?;
                let len = read_u64(off + 8)?;
                if len == 0 {
                    if ptr != 0
                        && (ptr < 0x1000 || core.find_mapping(ptr).is_none_or(|m| !m.is_readable()))
                    {
                        return None;
                    }
                    continue;
                }
                if ptr < 0x1000
                    || len > (1 << 20)
                    || core.find_mapping(ptr).is_none_or(|m| !m.is_readable())
                {
                    return None;
                }
                let sample = core.read_virt(ptr, (len as usize).min(128))?;
                let Ok(s) = std::str::from_utf8(&sample) else {
                    return None;
                };
                if s.chars()
                    .any(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
                {
                    return None;
                }
                valid_strs += 1;
            }
            KIND_SLICE => {
                expected_ptr_fields += 1;
                let ptr = read_u64(off)?;
                let len = read_u64(off + 8)?;
                let cap = read_u64(off + 16)?;
                if len == 0 && cap == 0 {
                    if ptr != 0 && core.find_mapping(ptr).is_none_or(|m| !m.is_readable()) {
                        return None;
                    }
                    continue;
                }
                if len > cap || cap > 10_000_000 {
                    return None;
                }
                if len > 0
                    && (ptr < 0x1000 || core.find_mapping(ptr).is_none_or(|m| !m.is_readable()))
                {
                    return None;
                }
                if ptr != 0 {
                    valid_ptrs += 1;
                }
            }
            KIND_PTR | KIND_MAP | KIND_CHAN | KIND_FUNC | KIND_UNSAFE_PTR => {
                expected_ptr_fields += 1;
                let ptr = read_u64(off)?;
                if ptr != 0 {
                    if ptr < 0x1_0000
                        || ptr % 8 != 0
                        || core.find_mapping(ptr).is_none_or(|m| !m.is_readable())
                    {
                        return None;
                    }
                    valid_ptrs += 1;
                }
            }
            KIND_INTERFACE => {
                expected_ptr_fields += 1;
                let w0 = read_u64(off)?;
                let w1 = read_u64(off + 8)?;
                if w0 != 0 {
                    let known_tab =
                        (w0 >= types_base && w0 < types_hi && cat.types.contains_key(&w0))
                            || cat.itabs.contains_key(&w0);
                    if !known_tab || w1 < 0x1000 {
                        return None;
                    }
                    valid_ptrs += 1;
                }
            }
            KIND_BOOL if *slot_bytes.get(off)? > 1 => {
                return None;
            }
            _ => {}
        }
    }

    if expected_ptr_fields == 0 && !known_alloc_types.contains(&ty.addr) {
        return None;
    }
    if valid_strs + valid_ptrs == 0 && !known_alloc_types.contains(&ty.addr) {
        return None;
    }
    let is_user = !ty.name.starts_with("runtime.")
        && !ty.name.starts_with("reflect.")
        && !ty.name.starts_with("internal/");
    let is_interesting = is_user || is_interesting_child_promotion_type(&ty.name);
    if !is_interesting && !known_alloc_types.contains(&ty.addr) {
        return None;
    }

    let score = (known_alloc_types.contains(&ty.addr) as u32) * 1000
        + (is_user as u32) * 500
        + (ty.name.starts_with("main.") as u32) * 200
        + valid_strs * 40
        + valid_ptrs * 25
        + (ty.fields.len().min(20) as u32) * 5;
    Some(score)
}

#[allow(clippy::too_many_arguments)]
fn infer_small_slot_type(
    core: &ElfCore,
    cat: &TypeCatalog,
    slot_addr: u64,
    elemsize: u64,
    known_alloc_types: &HashSet<u64>,
    types_base: u64,
    types_hi: u64,
    preferred_types: &[u64],
) -> Option<u64> {
    if elemsize == 0 || elemsize > 512 {
        return None;
    }
    let slot_bytes = core.read_virt(slot_addr, elemsize as usize)?;

    for &tva in preferred_types {
        if let Some(ty) = cat.types.get(&tva) {
            if ty.kind == KIND_STRUCT
                && ty.size > 0
                && go_size_class(ty.size) == elemsize
                && validate_small_slot_candidate(
                    core,
                    cat,
                    ty,
                    &slot_bytes,
                    types_base,
                    types_hi,
                    known_alloc_types,
                )
                .is_some()
            {
                return Some(tva);
            }
        }
    }

    let mut best: Option<(u32, u64)> = None;
    for ty in cat.types.values() {
        if ty.kind != KIND_STRUCT || ty.size == 0 || go_size_class(ty.size) != elemsize {
            continue;
        }
        if let Some(score) = validate_small_slot_candidate(
            core,
            cat,
            ty,
            &slot_bytes,
            types_base,
            types_hi,
            known_alloc_types,
        ) {
            if best.is_none_or(|(bs, _)| score > bs) {
                best = Some((score, ty.addr));
            }
        }
    }
    best.map(|(_, tva)| tva)
}

#[allow(clippy::too_many_arguments)]
fn promote_struct_children(
    core: &ElfCore,
    cat: &TypeCatalog,
    struct_ty: &AbiTypeInfo,
    struct_addr: u64,
    holder: &str,
    promote_depth: usize,
    collector: &mut DecodeCollector,
    links: &mut Vec<GoRecoveredLink>,
    visited_guard: &mut DecodeGuard,
) {
    if struct_ty.kind != KIND_STRUCT || collector.is_full() || promote_depth > 4 {
        return;
    }
    for f in struct_ty.fields.iter().take(32) {
        let Some(fty) = cat.types.get(&f.typ) else {
            continue;
        };
        let field_addr = struct_addr.saturating_add(f.offset);
        match fty.kind {
            KIND_MAP => {
                let Some(map_va) = core.read_u64(field_addr) else {
                    continue;
                };
                if map_va == 0
                    || core.find_mapping(map_va).is_none_or(|m| !m.is_readable())
                    || !collector.can_accept(&fty.name)
                    || !collector.seen_objects.insert((fty.name.clone(), map_va))
                {
                    continue;
                }
                let Some(used) = core.read_u64(map_va) else {
                    continue;
                };
                let Some(dir_len) = core.read_u64(map_va + 24) else {
                    continue;
                };
                if used > 1_000_000 || dir_len > 65_536 {
                    continue;
                }
                visited_guard.clear();
                let map_entries = decode_swiss_map(core, cat, fty, map_va, 0, visited_guard);
                let val = Value::Array(map_entries);
                let cnt = val.as_array().map(|a| a.len());
                let summary = build_semantic_summary(&fty.name, "map", &val);
                collector.push(GoDecodedObject {
                    address: map_va,
                    holder: format!("{holder}.{}", f.name),
                    kind: "map".to_string(),
                    type_name: fty.name.clone(),
                    value: val.clone(),
                    fields: None,
                    entries: Some(val),
                    channel_state: None,
                    semantic_summary: summary,
                    elem_count: cnt,
                });
                links.push(GoRecoveredLink {
                    source_id: format!("object:{struct_addr:#x}"),
                    source_object_addr: Some(struct_addr),
                    source_type: Some(struct_ty.name.clone()),
                    dst_id: format!("object:{map_va:#x}"),
                    dst_object_addr: Some(map_va),
                    dst_type: fty.name.clone(),
                    relationship: "field_ref".to_string(),
                    member_name: Some(format!("/{}", f.name)),
                    element_index: None,
                    status: "observed".to_string(),
                    basis: format!("go_struct_field:{}", struct_ty.name),
                });
            }
            KIND_CHAN => {
                let Some(ch_va) = core.read_u64(field_addr) else {
                    continue;
                };
                push_chan_object(
                    collector,
                    core,
                    cat,
                    ch_va,
                    format!("{holder}.{}", f.name),
                    Some(&fty.name),
                    visited_guard,
                );
                if ch_va != 0 && collector.seen_chans.contains(&ch_va) {
                    links.push(GoRecoveredLink {
                        source_id: format!("object:{struct_addr:#x}"),
                        source_object_addr: Some(struct_addr),
                        source_type: Some(struct_ty.name.clone()),
                        dst_id: format!("object:{ch_va:#x}"),
                        dst_object_addr: Some(ch_va),
                        dst_type: fty.name.clone(),
                        relationship: "field_ref".to_string(),
                        member_name: Some(format!("/{}", f.name)),
                        element_index: None,
                        status: "observed".to_string(),
                        basis: format!("go_struct_field:{}", struct_ty.name),
                    });
                }
            }
            KIND_PTR => {
                let Some(elem_ty) = cat.types.get(&fty.elem) else {
                    continue;
                };
                if elem_ty.kind != KIND_STRUCT
                    || !is_interesting_child_promotion_type(&elem_ty.name)
                {
                    continue;
                }
                let Some(child_va) = core.read_u64(field_addr) else {
                    continue;
                };
                if child_va == 0 || core.find_mapping(child_va).is_none_or(|m| !m.is_readable()) {
                    continue;
                }
                links.push(GoRecoveredLink {
                    source_id: format!("object:{struct_addr:#x}"),
                    source_object_addr: Some(struct_addr),
                    source_type: Some(struct_ty.name.clone()),
                    dst_id: format!("object:{child_va:#x}"),
                    dst_object_addr: Some(child_va),
                    dst_type: elem_ty.name.clone(),
                    relationship: "field_ref".to_string(),
                    member_name: Some(format!("/{}", f.name)),
                    element_index: None,
                    status: "observed".to_string(),
                    basis: format!("go_struct_field:{}", struct_ty.name),
                });
                record_decoded_root(
                    core,
                    cat,
                    fty.elem,
                    elem_ty,
                    child_va,
                    false,
                    format!("{holder}.{}", f.name),
                    promote_depth + 1,
                    collector,
                    links,
                    visited_guard,
                );
            }
            KIND_STRUCT => {
                if is_interesting_child_promotion_type(&fty.name) {
                    promote_struct_children(
                        core,
                        cat,
                        fty,
                        field_addr,
                        &format!("{holder}.{}", f.name),
                        promote_depth + 1,
                        collector,
                        links,
                        visited_guard,
                    );
                }
            }
            KIND_INTERFACE => {
                let Some(w0) = core.read_u64(field_addr) else {
                    continue;
                };
                let Some(w1) = core.read_u64(field_addr + 8) else {
                    continue;
                };
                if w0 == 0 || w1 == 0 {
                    continue;
                }
                let concrete_va = cat.itabs.get(&w0).map(|&(_, c)| c).unwrap_or(w0);
                let Some(cty) = cat.types.get(&concrete_va) else {
                    continue;
                };
                let (target_va, target_ty, target_addr) = if cty.kind == KIND_PTR {
                    let Some(ety) = cat.types.get(&cty.elem) else {
                        continue;
                    };
                    (cty.elem, ety, w1)
                } else {
                    (concrete_va, cty, w1)
                };
                if target_ty.kind == KIND_STRUCT
                    && is_interesting_child_promotion_type(&target_ty.name)
                {
                    links.push(GoRecoveredLink {
                        source_id: format!("object:{struct_addr:#x}"),
                        source_object_addr: Some(struct_addr),
                        source_type: Some(struct_ty.name.clone()),
                        dst_id: format!("object:{target_addr:#x}"),
                        dst_object_addr: Some(target_addr),
                        dst_type: target_ty.name.clone(),
                        relationship: "field_ref".to_string(),
                        member_name: Some(format!("/{}", f.name)),
                        element_index: None,
                        status: "observed".to_string(),
                        basis: format!("go_struct_iface:{}", struct_ty.name),
                    });
                    record_decoded_root(
                        core,
                        cat,
                        target_va,
                        target_ty,
                        target_addr,
                        cty.kind != KIND_PTR && cty.direct_iface(),
                        format!("{holder}.{}", f.name),
                        promote_depth + 1,
                        collector,
                        links,
                        visited_guard,
                    );
                }
            }
            _ => {}
        }
    }
}

fn find_nested_i64_field(v: &Value, key: &str, depth: usize) -> Option<i64> {
    if depth > 4 {
        return None;
    }
    let map = v.as_object()?;
    if let Some(n) = map.get(key).and_then(Value::as_i64) {
        return Some(n);
    }
    for (k, sub) in map {
        if k == key || !sub.is_object() {
            continue;
        }
        if let Some(n) = find_nested_i64_field(sub, key, depth + 1) {
            return Some(n);
        }
    }
    None
}

fn enrich_or_validate_go_crypto_object(
    core: &ElfCore,
    target_ty: &AbiTypeInfo,
    target_addr: u64,
    decoded: &mut Value,
) -> bool {
    let tname = target_ty.name.as_str();
    let is_aes_like = tname == "aes.Block"
        || tname.ends_with(".Block") && tname.contains("aes.")
        || tname.ends_with(".aesCipher")
        || tname.ends_with(".aesCipherGCM")
        || tname.ends_with(".aesCipherAsm")
        || tname.ends_with("aes.CTR")
        || tname.ends_with("aes.CBCEncrypter")
        || tname.ends_with("aes.CBCDecrypter");
    let is_gcm_like = tname.ends_with("gcm.GCM")
        || tname.ends_with("gcm.GCMWithCounterNonce")
        || tname.ends_with("cipher.gcm")
        || tname.ends_with("cipher.gcmFallback");
    if !is_aes_like && !is_gcm_like {
        return true;
    }

    let read_len = (target_ty.size as usize).clamp(240, 1024);
    let key_hit = core.read_virt(target_addr, read_len).and_then(|raw| {
        scan_aes_key_schedules(&raw)
            .into_iter()
            .find(|h| h.offset <= 512)
    });

    if let Some(ref hit) = key_hit {
        if let Some(map) = decoded.as_object_mut() {
            map.insert(
                "Key".to_string(),
                Value::String(format!("0x{}", hex::encode(&hit.key))),
            );
            map.insert("key_bits".to_string(), json!(hit.key.len() * 8));
            map.insert("word_swapped".to_string(), json!(hit.word_swapped));
            map.insert("schedule_offset".to_string(), json!(hit.offset));
        }
        return true;
    }

    if is_aes_like {
        let rounds = find_nested_i64_field(decoded, "rounds", 0);
        if tname.ends_with("Block") || tname.contains("aesCipher") {
            return matches!(rounds, Some(10 | 12 | 14));
        }
        if let Some(r) = rounds {
            if !matches!(r, 10 | 12 | 14) {
                return false;
            }
        }
    }
    if is_gcm_like {
        let nonce_sz = find_nested_i64_field(decoded, "nonceSize", 0);
        let tag_sz = find_nested_i64_field(decoded, "tagSize", 0);
        if nonce_sz.is_some_and(|n| !(8..=32).contains(&n))
            || tag_sz.is_some_and(|t| !(12..=16).contains(&t))
        {
            return false;
        }
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn record_decoded_root(
    core: &ElfCore,
    cat: &TypeCatalog,
    target_ty_va: u64,
    target_ty: &AbiTypeInfo,
    target_addr: u64,
    direct_iface: bool,
    holder: String,
    promote_depth: usize,
    collector: &mut DecodeCollector,
    links: &mut Vec<GoRecoveredLink>,
    visited_guard: &mut DecodeGuard,
) {
    // A type-looking word next to a code pointer or an unaligned byte is not
    // an allocated mutable Go object. Such pairs also occur in static tables.
    if target_addr % u64::from(target_ty._align.max(1)) != 0
        || core
            .find_mapping(target_addr)
            .is_none_or(|m| !m.is_readable() || !m.is_writable() || m.is_executable())
    {
        return;
    }
    if collector.is_full() || !collector.can_accept(&target_ty.name) {
        return;
    }
    if target_ty.kind == KIND_CHAN && collector.seen_chans.contains(&target_addr) {
        return;
    }
    if !collector
        .seen_objects
        .insert((target_ty.name.clone(), target_addr))
    {
        return;
    }

    visited_guard.clear();
    let mut decoded = decode_go_value(
        core,
        cat,
        target_ty_va,
        target_addr,
        direct_iface,
        0,
        visited_guard,
    );
    if decoded.is_null() {
        return;
    }
    if !enrich_or_validate_go_crypto_object(core, target_ty, target_addr, &mut decoded) {
        return;
    }
    let obj_kind = kind_name(target_ty.kind).to_string();
    let (fields, entries, channel_state, elem_count) = match target_ty.kind {
        KIND_STRUCT => (Some(decoded.clone()), None, None, None),
        KIND_MAP => {
            let cnt = decoded.as_array().map(|a| a.len());
            (None, Some(decoded.clone()), None, cnt)
        }
        KIND_CHAN => {
            collector.seen_chans.insert(target_addr);
            (None, None, Some(decoded.clone()), None)
        }
        KIND_SLICE => {
            let cnt = decoded.as_array().map(|a| a.len());
            (None, None, None, cnt)
        }
        _ => (None, None, None, None),
    };
    let summary = build_semantic_summary(&target_ty.name, &obj_kind, &decoded);

    collector.push(GoDecodedObject {
        address: target_addr,
        holder: holder.clone(),
        kind: obj_kind,
        type_name: target_ty.name.clone(),
        value: decoded,
        fields,
        entries,
        channel_state,
        semantic_summary: summary,
        elem_count,
    });

    if target_ty.kind == KIND_STRUCT {
        promote_struct_children(
            core,
            cat,
            target_ty,
            target_addr,
            &holder,
            promote_depth,
            collector,
            links,
            visited_guard,
        );
    }
}

/// Discover and recursively decode Go structs, SwissMaps, channels, slices, and interfaces
/// from `moduledata` type descriptors and stack/global/heap/`mspan` roots.
pub fn recover_go_objects(
    core: &ElfCore,
    mod_va: u64,
    is_go127: bool,
    goroutine_stacks: &[(u64, u64, u64, u64)], // (goid, stack_lo, stack_hi, active_sp)
) -> GoObjectRecovery {
    let minor = if is_go127 {
        GoMinorAbi::Go127
    } else {
        GoMinorAbi::Go126
    };
    let Some(cat) = build_type_catalog(core, mod_va, minor) else {
        return GoObjectRecovery::default();
    };
    let stacks: Vec<GoGoroutineStackInfo> = goroutine_stacks
        .iter()
        .map(
            |&(goid, stack_lo, stack_hi, active_sp)| GoGoroutineStackInfo {
                goid,
                g_addr: 0,
                atomicstatus: 4,
                state_name: "_Gwaiting".to_string(),
                waitreason: None,
                stack_lo,
                stack_hi,
                active_sp,
                tid: None,
                thread_gprs: Vec::new(),
                frames: Vec::new(),
            },
        )
        .collect();
    let ctx = ElfAnalysisContext::build(core);
    recover_go_objects_with_catalog(core, &cat, &stacks, &ctx)
}

pub(crate) fn recover_go_objects_with_catalog(
    core: &ElfCore,
    cat: &TypeCatalog,
    goroutines: &[GoGoroutineStackInfo],
    ctx: &ElfAnalysisContext,
) -> GoObjectRecovery {
    let types_base = cat.secs.types;
    let types_hi = cat
        .secs
        .etypes
        .max(cat.secs.types.saturating_add(cat.secs.typedesclen));
    let goroutine_stacks_owned: Vec<(u64, u64, u64, u64)> = goroutines
        .iter()
        .map(|g| (g.goid, g.stack_lo, g.stack_hi, g.active_sp))
        .collect();
    let goroutine_stacks = goroutine_stacks_owned.as_slice();

    // Build top types summary list (prioritizing user & stdlib structs/maps/chans).
    let mut type_entries: Vec<&AbiTypeInfo> = cat.types.values().collect();
    type_entries.sort_by_key(|t| {
        let is_user = !t.name.starts_with("runtime.") && !t.name.starts_with("internal/");
        let is_composite = matches!(t.kind, KIND_STRUCT | KIND_MAP | KIND_CHAN | KIND_INTERFACE);
        (u8::from(!is_user), u8::from(!is_composite), t.addr)
    });
    let types_summary: Vec<GoTypeSummary> = type_entries
        .into_iter()
        .take(500)
        .map(|t| GoTypeSummary {
            type_addr: t.addr,
            name: t.name.clone(),
            kind: kind_name(t.kind).to_string(),
            size: t.size,
            fields: t
                .fields
                .iter()
                .map(|f| {
                    let fty = cat
                        .types
                        .get(&f.typ)
                        .map(|ft| ft.name.as_str())
                        .unwrap_or("?");
                    format!("{} {} (+{})", f.name, fty, f.offset)
                })
                .collect(),
        })
        .collect();

    let static_info = infer_go_static_types(core, cat, ctx, types_base, types_hi);
    let mspan_disc = discover_mspan_typed_slots(core, cat);
    let mut collector = DecodeCollector::new();
    let mut visited_guard = DecodeGuard::new();
    let mut roots: Vec<GoRecoveredRoot> = Vec::new();
    let mut links: Vec<GoRecoveredLink> = Vec::new();
    let mut seen_root_keys: HashSet<(String, u64, u64)> = HashSet::new();

    let unwrap_ptr_target = |tva: u64, addr: u64| -> (u64, &AbiTypeInfo, u64) {
        let ty = &cat.types[&tva];
        if ty.kind == KIND_PTR {
            if let Some(ety) = cat.types.get(&ty.elem) {
                if let Some(pv) = core.read_u64(addr) {
                    if pv != 0 && core.find_mapping(pv).is_some_and(|m| m.is_readable()) {
                        return (ty.elem, ety, pv);
                    }
                }
            }
        }
        (tva, ty, addr)
    };

    let mod_writable = [
        ("data", cat.secs.data_start, cat.secs.data_end),
        ("bss", cat.secs.bss_start, cat.secs.bss_end),
        (
            "noptrdata",
            cat.secs.noptrdata_start,
            cat.secs.noptrdata_end,
        ),
        ("noptrbss", cat.secs.noptrbss_start, cat.secs.noptrbss_end),
    ];

    // 1. Recover global variable roots across .data / .bss / .noptrdata / .noptrbss (pointer & value globals).
    let mut preferred_known: Vec<u64> = static_info.known_alloc_types.iter().copied().collect();
    // The bounded search returns the first acceptable type. The address is its stable key.
    preferred_known.sort_unstable();
    for (sec_label, s, e) in mod_writable {
        if s == 0 || e <= s || (e - s) > (64 << 20) || collector.is_full() {
            continue;
        }
        let check_ptr_roots = sec_label == "data" || sec_label == "bss";
        for (piece_va, bytes) in core.pieces(s, e) {
            if !check_ptr_roots {
                continue;
            }
            let skip = ((piece_va as usize).wrapping_neg()) % 8;
            if skip + 8 > bytes.len() {
                continue;
            }
            let usable = (bytes.len() - skip) / 8 * 8;
            for (wi, chunk) in bytes[skip..skip + usable].chunks_exact(8).enumerate() {
                if collector.is_full() {
                    break;
                }
                let word_va = piece_va + (skip + wi * 8) as u64;
                let w0 = u64::from_le_bytes(chunk.try_into().unwrap());
                let sym_opt = static_info.global_names.get(&word_va).cloned();
                let global_holder = match sym_opt {
                    Some(ref nm) => format!("global:{nm}"),
                    None => format!("global:{sec_label}@{word_va:#x}"),
                };

                // G1: Statically inferred pointer global (`var heldState *EncryptionState`)
                if let Some(&tva) = static_info.global_ptr_types.get(&word_va) {
                    if w0 >= 0x1_0000
                        && w0 % 8 == 0
                        && core.find_mapping(w0).is_some_and(|m| {
                            m.is_readable() && m.is_writable() && !m.is_executable()
                        })
                        && cat.types.contains_key(&tva)
                    {
                        let (ttva, tty, taddr) = unwrap_ptr_target(tva, w0);
                        if seen_root_keys.insert(("global_var".to_string(), word_va, taddr)) {
                            roots.push(GoRecoveredRoot {
                                kind: "global_var".to_string(),
                                root_name: sym_opt
                                    .clone()
                                    .or_else(|| Some(format!("{sec_label}@{word_va:#x}"))),
                                goroutine_address: None,
                                frame_index: None,
                                slot_address: word_va,
                                value_address: Some(taddr),
                                value_type: tty.name.clone(),
                                func_name: None,
                                raw_pc: None,
                                argp: None,
                                frame_identity: None,
                                status: "confirmed".to_string(),
                                basis: "static_newobject_global_store".to_string(),
                            });
                            links.push(GoRecoveredLink {
                                source_id: format!("root:global:{word_va:#x}"),
                                source_object_addr: None,
                                source_type: None,
                                dst_id: format!("object:{taddr:#x}"),
                                dst_object_addr: Some(taddr),
                                dst_type: tty.name.clone(),
                                relationship: "points_to".to_string(),
                                member_name: sym_opt.clone(),
                                element_index: None,
                                status: "observed".to_string(),
                                basis: "static_newobject_global_store".to_string(),
                            });
                        }
                        record_decoded_root(
                            core,
                            cat,
                            ttva,
                            tty,
                            taddr,
                            false,
                            global_holder,
                            0,
                            &mut collector,
                            &mut links,
                            &mut visited_guard,
                        );
                        continue;
                    }
                }

                // G2: Pointer in .data/.bss pointing directly into an allocated Go mspan slot (including <=512B slots!)
                if w0 >= 0x1_0000 && w0 % 8 == 0 {
                    if let Some(hit) = mspan_disc
                        .live_index
                        .lookup(core, cat, w0, types_base, types_hi)
                    {
                        let inferred_tva = hit.type_va.or_else(|| {
                            infer_small_slot_type(
                                core,
                                cat,
                                hit.payload_addr,
                                hit.payload_cap,
                                &static_info.known_alloc_types,
                                types_base,
                                types_hi,
                                &preferred_known,
                            )
                        });
                        if let Some(tva) = inferred_tva {
                            if let Some(ty) = cat.types.get(&tva) {
                                let is_internal_noise = (ty.name.starts_with("runtime.")
                                    || ty.name.starts_with("reflect.")
                                    || ty.name.starts_with("internal/"))
                                    && !is_interesting_handle_internal_type(&ty.name);
                                if is_interesting_root_type(ty)
                                    && (!is_internal_noise || sym_opt.is_some())
                                {
                                    let (ttva, tty, taddr) = if let Some(ety) = (ty.kind
                                        == KIND_PTR)
                                        .then(|| cat.types.get(&ty.elem))
                                        .flatten()
                                    {
                                        (ty.elem, ety, hit.payload_addr)
                                    } else {
                                        (tva, ty, hit.payload_addr)
                                    };
                                    let root_status = if hit.type_va.is_some() {
                                        "confirmed"
                                    } else {
                                        "probable"
                                    };
                                    if seen_root_keys.insert((
                                        "global_var".to_string(),
                                        word_va,
                                        taddr,
                                    )) {
                                        roots.push(GoRecoveredRoot {
                                            kind: "global_var".to_string(),
                                            root_name: sym_opt.clone().or_else(|| {
                                                Some(format!("{sec_label}@{word_va:#x}"))
                                            }),
                                            goroutine_address: None,
                                            frame_index: None,
                                            slot_address: word_va,
                                            value_address: Some(taddr),
                                            value_type: tty.name.clone(),
                                            func_name: None,
                                            raw_pc: None,
                                            argp: None,
                                            frame_identity: None,
                                            status: root_status.to_string(),
                                            basis: "bss_data_live_heap_root".to_string(),
                                        });
                                        links.push(GoRecoveredLink {
                                            source_id: format!("root:global:{word_va:#x}"),
                                            source_object_addr: None,
                                            source_type: None,
                                            dst_id: format!("object:{taddr:#x}"),
                                            dst_object_addr: Some(taddr),
                                            dst_type: tty.name.clone(),
                                            relationship: "points_to".to_string(),
                                            member_name: sym_opt.clone(),
                                            element_index: None,
                                            status: if root_status == "confirmed" {
                                                "observed"
                                            } else {
                                                "candidate"
                                            }
                                            .to_string(),
                                            basis: "bss_data_live_heap_root".to_string(),
                                        });
                                    }
                                    record_decoded_root(
                                        core,
                                        cat,
                                        ttva,
                                        tty,
                                        taddr,
                                        false,
                                        global_holder,
                                        0,
                                        &mut collector,
                                        &mut links,
                                        &mut visited_guard,
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // G3: DWARF / .symtab named value globals (structs/slices/strings stored inline in .data/.bss)
    for (&g_va, tname) in &static_info.dwarf_global_types {
        if collector.is_full() {
            break;
        }
        let clean_tname = tname.trim();
        let sym_name = static_info
            .global_names
            .get(&g_va)
            .cloned()
            .unwrap_or_else(|| format!("global@{g_va:#x}"));
        if let Some(stripped) = clean_tname.strip_prefix('*') {
            if let Some(ty) = cat.types.values().find(|t| t.name == stripped) {
                if let Some(pv) = core.read_u64(g_va) {
                    if pv != 0 && !seen_root_keys.contains(&("global_var".to_string(), g_va, pv)) {
                        seen_root_keys.insert(("global_var".to_string(), g_va, pv));
                        roots.push(GoRecoveredRoot {
                            kind: "global_var".to_string(),
                            root_name: Some(sym_name.clone()),
                            goroutine_address: None,
                            frame_index: None,
                            slot_address: g_va,
                            value_address: Some(pv),
                            value_type: ty.name.clone(),
                            func_name: None,
                            raw_pc: None,
                            argp: None,
                            frame_identity: None,
                            status: "confirmed".to_string(),
                            basis: "dwarf_global_pointer".to_string(),
                        });
                        record_decoded_root(
                            core,
                            cat,
                            ty.addr,
                            ty,
                            pv,
                            false,
                            format!("global:{sym_name}"),
                            0,
                            &mut collector,
                            &mut links,
                            &mut visited_guard,
                        );
                    }
                }
            }
        } else if let Some(ty) = cat.types.values().find(|t| t.name == clean_tname) {
            if ty.kind == KIND_STRUCT
                && !seen_root_keys.contains(&("global_var".to_string(), g_va, g_va))
            {
                seen_root_keys.insert(("global_var".to_string(), g_va, g_va));
                roots.push(GoRecoveredRoot {
                    kind: "global_var".to_string(),
                    root_name: Some(sym_name.clone()),
                    goroutine_address: None,
                    frame_index: None,
                    slot_address: g_va,
                    value_address: Some(g_va),
                    value_type: ty.name.clone(),
                    func_name: None,
                    raw_pc: None,
                    argp: None,
                    frame_identity: None,
                    status: "confirmed".to_string(),
                    basis: "dwarf_global_value".to_string(),
                });
                record_decoded_root(
                    core,
                    cat,
                    ty.addr,
                    ty,
                    g_va,
                    false,
                    format!("global:{sym_name}"),
                    0,
                    &mut collector,
                    &mut links,
                    &mut visited_guard,
                );
            }
        }
    }

    // 2. Promote active thread registers, GC stackmap pointers, and conservative stack words on goroutines.
    for g in goroutines {
        if collector.is_full() {
            break;
        }
        let g_addr_str = (g.g_addr != 0).then(|| format!("{:#x}", g.g_addr));
        for &(reg_name, reg_val) in &g.thread_gprs {
            if collector.is_full() || reg_val < 0x1_0000 || reg_val % 8 != 0 {
                continue;
            }
            if let Some(hit) = mspan_disc
                .live_index
                .lookup(core, cat, reg_val, types_base, types_hi)
            {
                let inferred_tva = hit.type_va.or_else(|| {
                    infer_small_slot_type(
                        core,
                        cat,
                        hit.payload_addr,
                        hit.payload_cap,
                        &static_info.known_alloc_types,
                        types_base,
                        types_hi,
                        &preferred_known,
                    )
                });
                if let Some(tva) = inferred_tva {
                    if let Some(ty) = cat.types.get(&tva) {
                        let is_user_or_handle = (!ty.name.starts_with("runtime.")
                            && !ty.name.starts_with("reflect.")
                            && !ty.name.starts_with("internal/"))
                            || is_interesting_handle_internal_type(&ty.name);
                        if is_interesting_root_type(ty) && is_user_or_handle {
                            let (ttva, tty, taddr) = if let Some(ety) = (ty.kind == KIND_PTR)
                                .then(|| cat.types.get(&ty.elem))
                                .flatten()
                            {
                                (ty.elem, ety, hit.payload_addr)
                            } else {
                                (tva, ty, hit.payload_addr)
                            };
                            let slot_key = if g.g_addr != 0 { g.g_addr } else { reg_val };
                            if seen_root_keys.insert((
                                "thread_register".to_string(),
                                slot_key,
                                taddr,
                            )) {
                                roots.push(GoRecoveredRoot {
                                    kind: "thread_register".to_string(),
                                    root_name: Some(format!("goid={}:{reg_name}", g.goid)),
                                    goroutine_address: g_addr_str.clone(),
                                    frame_index: Some(0),
                                    slot_address: slot_key,
                                    value_address: Some(taddr),
                                    value_type: tty.name.clone(),
                                    func_name: g.frames.first().and_then(|f| f.func_name.clone()),
                                    raw_pc: g.frames.first().map(|f| f.pc),
                                    argp: None,
                                    frame_identity: Some(format!("tid={}", g.tid.unwrap_or(0))),
                                    status: if hit.type_va.is_some() {
                                        "confirmed"
                                    } else {
                                        "candidate"
                                    }
                                    .to_string(),
                                    basis: "prstatus_gpr_live_heap".to_string(),
                                });
                            }
                            record_decoded_root(
                                core,
                                cat,
                                ttva,
                                tty,
                                taddr,
                                false,
                                format!("goroutine:{}:reg:{reg_name}", g.goid),
                                0,
                                &mut collector,
                                &mut links,
                                &mut visited_guard,
                            );
                        }
                    }
                }
            }
        }

        for fr in &g.frames {
            if collector.is_full() {
                break;
            }
            let fname = fr.func_name.as_deref().unwrap_or("");
            let mut gc_slot_set: HashSet<u64> = HashSet::new();
            for &(slot_va, ptr_val) in fr.gc_live_ptrs.iter().chain(fr.gc_closure_ptrs.iter()) {
                gc_slot_set.insert(slot_va);
                if collector.is_full() {
                    break;
                }
                if let Some(hit) = mspan_disc
                    .live_index
                    .lookup(core, cat, ptr_val, types_base, types_hi)
                {
                    let resolved_tva = hit.type_va.or_else(|| {
                        infer_small_slot_type(
                            core,
                            cat,
                            hit.payload_addr,
                            hit.payload_cap,
                            &static_info.known_alloc_types,
                            types_base,
                            types_hi,
                            &preferred_known,
                        )
                    });
                    if let Some(tva) = resolved_tva {
                        if let Some(ty) = cat.types.get(&tva) {
                            let (target_tva, target_ty, target_addr) = if let Some(ety) = (ty.kind
                                == KIND_PTR)
                                .then(|| cat.types.get(&ty.elem))
                                .flatten()
                            {
                                (ty.elem, ety, hit.payload_addr)
                            } else {
                                (tva, ty, hit.payload_addr)
                            };
                            if seen_root_keys.insert((
                                "goroutine_frame".to_string(),
                                slot_va,
                                target_addr,
                            )) {
                                roots.push(GoRecoveredRoot {
                                    kind: "goroutine_frame".to_string(),
                                    root_name: Some(format!(
                                        "goid={}:frame={}:{}",
                                        g.goid, fr.index, fname
                                    )),
                                    goroutine_address: g_addr_str.clone(),
                                    frame_index: Some(fr.index as i64),
                                    slot_address: slot_va,
                                    value_address: Some(target_addr),
                                    value_type: target_ty.name.clone(),
                                    func_name: fr.func_name.clone(),
                                    raw_pc: Some(fr.pc),
                                    argp: (fr.fp != 0).then_some(fr.fp),
                                    frame_identity: Some(fname.to_string()),
                                    status: if hit.type_va.is_some() {
                                        "confirmed"
                                    } else {
                                        "candidate"
                                    }
                                    .to_string(),
                                    basis: "gopclntab_gc_stackmap".to_string(),
                                });
                            }
                            record_decoded_root(
                                core,
                                cat,
                                target_tva,
                                target_ty,
                                target_addr,
                                false,
                                format!("goroutine:{}:frame:{}:{fname}", g.goid, fr.index),
                                0,
                                &mut collector,
                                &mut links,
                                &mut visited_guard,
                            );
                        }
                    }
                }
            }

            // Conservative frame scan for spilled parameters/locals beyond exact current-PC stackmap bits
            let f_hi = if fr.fp > fr.sp {
                fr.fp.min(fr.sp.saturating_add(4096))
            } else {
                fr.sp.saturating_add(1024).min(g.stack_hi)
            };
            if f_hi > fr.sp && f_hi - fr.sp <= 4096 {
                if let Some(frame_bytes) = core.read_virt(fr.sp, (f_hi - fr.sp) as usize) {
                    for (wi, chunk) in frame_bytes.chunks_exact(8).enumerate() {
                        if collector.is_full() {
                            break;
                        }
                        let slot_va = fr.sp + (wi as u64) * 8;
                        if gc_slot_set.contains(&slot_va) {
                            continue;
                        }
                        let word = u64::from_le_bytes(chunk.try_into().unwrap());
                        if word < 0x1_0000 || word % 8 != 0 {
                            continue;
                        }
                        if let Some(hit) = mspan_disc
                            .live_index
                            .lookup(core, cat, word, types_base, types_hi)
                        {
                            let inferred = hit.type_va.or_else(|| {
                                infer_small_slot_type(
                                    core,
                                    cat,
                                    hit.payload_addr,
                                    hit.payload_cap,
                                    &static_info.known_alloc_types,
                                    types_base,
                                    types_hi,
                                    &preferred_known,
                                )
                            });
                            if let Some(tva) = inferred {
                                if let Some(ty) = cat.types.get(&tva) {
                                    let is_user = !ty.name.starts_with("runtime.")
                                        && !ty.name.starts_with("reflect.")
                                        && !ty.name.starts_with("internal/");
                                    if is_user && is_interesting_root_type(ty) {
                                        let (ttva, tty, taddr) = if let Some(ety) = (ty.kind
                                            == KIND_PTR)
                                            .then(|| cat.types.get(&ty.elem))
                                            .flatten()
                                        {
                                            (ty.elem, ety, hit.payload_addr)
                                        } else {
                                            (tva, ty, hit.payload_addr)
                                        };
                                        if seen_root_keys.insert((
                                            "stack_slot".to_string(),
                                            slot_va,
                                            taddr,
                                        )) {
                                            roots.push(GoRecoveredRoot {
                                                kind: "stack_slot".to_string(),
                                                root_name: Some(format!(
                                                    "goid={}:frame={}:{fname}",
                                                    g.goid, fr.index
                                                )),
                                                goroutine_address: g_addr_str.clone(),
                                                frame_index: Some(fr.index as i64),
                                                slot_address: slot_va,
                                                value_address: Some(taddr),
                                                value_type: tty.name.clone(),
                                                func_name: fr.func_name.clone(),
                                                raw_pc: Some(fr.pc),
                                                argp: (fr.fp != 0).then_some(fr.fp),
                                                frame_identity: Some(fname.to_string()),
                                                status: "candidate".to_string(),
                                                basis: "conservative_stack_slot_live_heap"
                                                    .to_string(),
                                            });
                                        }
                                        record_decoded_root(
                                            core,
                                            cat,
                                            ttva,
                                            tty,
                                            taddr,
                                            false,
                                            format!(
                                                "goroutine:{}:frame:{}:{fname}",
                                                g.goid, fr.index
                                            ),
                                            0,
                                            &mut collector,
                                            &mut links,
                                            &mut visited_guard,
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // 3. Process mspan typed seeds (>512B mallocHeader and large spans).
    for seed in &mspan_disc.seeds {
        if collector.is_full() {
            break;
        }
        let Some(ty) = cat.types.get(&seed.type_va) else {
            continue;
        };
        let (target_ty_va, target_ty, target_addr) = if let Some(ety) = (ty.kind == KIND_PTR)
            .then(|| cat.types.get(&ty.elem))
            .flatten()
        {
            let Some(ptr_val) = core.read_u64(seed.payload_addr) else {
                continue;
            };
            if ptr_val == 0 || core.find_mapping(ptr_val).is_none_or(|m| !m.is_readable()) {
                continue;
            }
            (ty.elem, ety, ptr_val)
        } else {
            (seed.type_va, ty, seed.payload_addr)
        };
        record_decoded_root(
            core,
            cat,
            target_ty_va,
            target_ty,
            target_addr,
            false,
            format!("mspan:{:#x}", seed.span_va),
            0,
            &mut collector,
            &mut links,
            &mut visited_guard,
        );
    }

    // 3b. Recover residual <=512B mspan objects matching statically known `newobject` user types.
    if !preferred_known.is_empty() && !collector.is_full() {
        let known_sizes: HashSet<u64> = preferred_known
            .iter()
            .filter_map(|tva| cat.types.get(tva))
            .filter(|ty| ty.kind == KIND_STRUCT && ty.size > 0 && ty.size <= 512)
            .map(|ty| go_size_class(ty.size))
            .collect();
        let known_only_set: HashSet<u64> = preferred_known.iter().copied().collect();
        for &(span_va, slot_addr, elemsize) in mspan_disc.small_slots.iter().take(40_000) {
            if collector.is_full() {
                break;
            }
            if !known_sizes.contains(&elemsize) {
                continue;
            }
            let Some(bytes) = core.read_virt(slot_addr, elemsize as usize) else {
                continue;
            };
            let mut matched_tva = None;
            for &tva in &preferred_known {
                if let Some(ty) = cat.types.get(&tva) {
                    if ty.kind == KIND_STRUCT
                        && go_size_class(ty.size) == elemsize
                        && validate_small_slot_candidate(
                            core,
                            cat,
                            ty,
                            &bytes,
                            types_base,
                            types_hi,
                            &known_only_set,
                        )
                        .is_some()
                    {
                        matched_tva = Some(tva);
                        break;
                    }
                }
            }
            if let Some(tva) = matched_tva {
                if let Some(ty) = cat.types.get(&tva) {
                    if !collector
                        .seen_objects
                        .contains(&(ty.name.clone(), slot_addr))
                    {
                        record_decoded_root(
                            core,
                            cat,
                            tva,
                            ty,
                            slot_addr,
                            false,
                            format!("mspan:{span_va:#x}"),
                            0,
                            &mut collector,
                            &mut links,
                            &mut visited_guard,
                        );
                    }
                }
            }
        }
    }

    // 3c. Recover noscan heap slots containing AES key schedules (`crypto/aes.aesCipher*`).
    for &(span_va, slot_addr, elemsize) in mspan_disc.noscan_aes_slots.iter().take(32_000) {
        if collector.is_full() {
            break;
        }
        let Some(buf) = core.read_virt(slot_addr, (elemsize as usize).min(2048)) else {
            continue;
        };
        let hits = scan_aes_key_schedules(&buf);
        for hit in hits {
            if hit.offset > 512 {
                continue;
            }
            let key_hex = format!("0x{}", hex::encode(&hit.key));
            let val = json!({
                "Key": key_hex,
                "key_bits": hit.key.len() * 8,
                "word_swapped": hit.word_swapped,
                "schedule_offset": hit.offset,
            });
            if collector
                .seen_objects
                .insert(("crypto/aes.aesCipher".to_string(), slot_addr))
            {
                collector.push(GoDecodedObject {
                    address: slot_addr,
                    holder: format!("mspan:{span_va:#x}:noscan"),
                    kind: "struct".to_string(),
                    type_name: "crypto/aes.aesCipher".to_string(),
                    value: val.clone(),
                    fields: Some(val),
                    entries: None,
                    channel_state: None,
                    semantic_summary: Some(format!(
                        "crypto/aes.aesCipher ({}-bit key)",
                        hit.key.len() * 8
                    )),
                    elem_count: None,
                });
            }
            break;
        }
    }

    // Collect scan regions: goroutine stacks -> .data/.bss/.noptrdata/.noptrbss -> ASLR/Go heap mappings.
    let mut regions: Vec<(u64, String, Vec<u8>)> = Vec::new();
    let mut api_string_roots = HashSet::new();
    let mut stack_ranges: Vec<(u64, u64)> = Vec::new();
    for &(goid, stack_lo, stack_hi, active_sp) in goroutine_stacks {
        if stack_lo == 0 || stack_hi <= stack_lo {
            continue;
        }
        stack_ranges.push((stack_lo, stack_hi));
        let lo = if active_sp >= stack_lo && active_sp < stack_hi {
            active_sp.saturating_sub(256).max(stack_lo)
        } else {
            stack_hi.saturating_sub(64 << 10).max(stack_lo)
        };
        let span = (stack_hi.saturating_sub(lo)).min(256 << 10) as usize;
        if span >= 16 {
            if let Some(bytes) = core.read_virt(lo, span) {
                regions.push((lo, format!("goroutine:{goid}"), bytes));
            }
        }
    }
    for (label, s, e) in mod_writable {
        if s != 0 && e > s && (e - s) <= (64 << 20) {
            for (pva, bytes) in core.pieces(s, e) {
                regions.push((pva, label.to_string(), bytes.to_vec()));
            }
        }
    }

    let mut heap_budget = 32usize << 20;
    let overlaps = |a_s: u64, a_e: u64, b_s: u64, b_e: u64| a_s < b_e && b_s < a_e;
    let mut heap_maps: Vec<_> = core
        .mappings
        .iter()
        .filter(|m| {
            if !m.is_writable() || !m.is_readable() || m.is_executable() {
                return false;
            }
            let in_mspan = mspan_disc
                .span_ranges
                .iter()
                .any(|&(ss, se)| overlaps(m.start, m.end, ss, se));
            if in_mspan {
                return true;
            }
            let in_user_range = m.start >= 0x0010_0000 && m.start < 0x0000_7f00_0000_0000;
            let in_mod = mod_writable
                .iter()
                .any(|&(_, ms, me)| ms != 0 && me > ms && overlaps(m.start, m.end, ms, me));
            let in_stack = stack_ranges
                .iter()
                .any(|&(ss, se)| overlaps(m.start, m.end, ss, se));
            in_user_range && !in_mod && !in_stack
        })
        .collect();
    heap_maps.sort_by_key(|m| {
        let in_mspan = mspan_disc
            .span_ranges
            .iter()
            .any(|&(ss, se)| overlaps(m.start, m.end, ss, se));
        (u8::from(!in_mspan), m.start)
    });
    for m in heap_maps {
        if heap_budget == 0 {
            break;
        }
        let span = ((m.end - m.start) as usize).min(4 << 20).min(heap_budget);
        if span < 16 {
            continue;
        }
        if let Some(bytes) = core.read_virt(m.start, span) {
            heap_budget = heap_budget.saturating_sub(bytes.len());
            regions.push((m.start, format!("heap:{:#x}", m.start), bytes));
        }
    }

    for (base_va, holder, bytes) in &regions {
        let skip = ((*base_va as usize).wrapping_neg()) % 8;
        if skip + 16 > bytes.len() {
            continue;
        }
        let usable = (bytes.len() - skip) / 8 * 8;
        let words: Vec<u64> = bytes[skip..skip + usable]
            .chunks_exact(8)
            .map(|c| u64::from_le_bytes(c.try_into().unwrap()))
            .collect();
        let n = words.len();

        for i in 0..n {
            if collector.is_full() {
                break;
            }
            let w0 = words[i];
            if w0 < 0x10000 || w0 % 8 != 0 {
                continue;
            }

            // A. Direct `*hchan` pointer
            if w0 >= 0x0010_0000
                && !collector.seen_chans.contains(&w0)
                && core
                    .find_mapping(w0)
                    .is_some_and(|m| m.is_readable() && m.is_writable() && !m.is_executable())
            {
                if let Some(et_va) = core.read_u64(w0 + 40) {
                    if et_va >= types_base && et_va < types_hi && cat.types.contains_key(&et_va) {
                        push_chan_object(
                            &mut collector,
                            core,
                            cat,
                            w0,
                            holder.clone(),
                            None,
                            &mut visited_guard,
                        );
                    }
                }
            }

            if i + 1 >= n {
                continue;
            }
            let w1 = words[i + 1];
            let word_va = *base_va + (skip + i * 8) as u64;
            if mspan_disc.malloc_header_addrs.contains(&word_va) {
                continue;
            }

            // B. `eface` (type_va, data_va), `iface` (itab_va, data_va), or fallback inline `malloc_header`
            let resolved_type_va = if let Some(&(_, concrete)) = cat.itabs.get(&w0) {
                Some(concrete)
            } else if cat.types.contains_key(&w0) {
                Some(w0)
            } else {
                None
            };
            let Some(concrete_va) = resolved_type_va else {
                continue;
            };
            let Some(ty) = cat.types.get(&concrete_va) else {
                continue;
            };
            // Primitive string efaces are typed roots too, but do not add them
            // to the legacy object/preview output or consume its object quota.
            if ty.kind == KIND_STRING && w1 != 0 && w1 % 8 == 0 && api_string_roots.len() < 50_000 {
                api_string_roots.insert((w1, ty.addr));
            }
            if !is_interesting_root_type(ty) {
                continue;
            }

            let readable_w1 = w1 != 0 && core.find_mapping(w1).is_some_and(|m| m.is_readable());
            if !readable_w1 {
                if mspan_disc.malloc_header_addrs.is_empty()
                    && holder.starts_with("heap:")
                    && resolved_type_va == Some(w0)
                    && !ty.direct_iface()
                    && ty.size > 8
                    && ty.ptr_bytes > 0
                {
                    record_decoded_root(
                        core,
                        cat,
                        concrete_va,
                        ty,
                        word_va + 8,
                        false,
                        holder.clone(),
                        0,
                        &mut collector,
                        &mut links,
                        &mut visited_guard,
                    );
                }
                continue;
            }

            // Unwrap pointer if root eface holds `*T`
            let (target_ty_va, target_ty, target_addr, direct_iface) = if let Some(ety) = (ty.kind
                == KIND_PTR)
                .then(|| cat.types.get(&ty.elem))
                .flatten()
            {
                (ty.elem, ety, w1, false)
            } else {
                (concrete_va, ty, w1, ty.direct_iface())
            };
            record_decoded_root(
                core,
                cat,
                target_ty_va,
                target_ty,
                target_addr,
                direct_iface,
                holder.clone(),
                0,
                &mut collector,
                &mut links,
                &mut visited_guard,
            );
        }
        if collector.is_full() {
            break;
        }
    }

    // Also sort objects so user (`main.` / app structs / maps / chans) appear first.
    collector.objects.sort_by_key(|o| {
        let is_user = !o.type_name.starts_with("runtime.") && !o.type_name.starts_with("reflect.");
        let is_stack = o.holder.starts_with("goroutine:");
        let is_global = o.holder.starts_with("global:");
        (
            u8::from(!is_user),
            u8::from(!is_global),
            u8::from(!is_stack),
            o.address,
        )
    });

    let mut extra_tls_addrs: Vec<u64> = Vec::new();
    for seed in &mspan_disc.seeds {
        let Some(ty) = cat.types.get(&seed.type_va) else {
            continue;
        };
        let (target_ty, target_addr) = if let Some(ety) = (ty.kind == KIND_PTR)
            .then(|| cat.types.get(&ty.elem))
            .flatten()
        {
            if let Some(ptr_val) = core.read_u64(seed.payload_addr) {
                (ety, ptr_val)
            } else {
                continue;
            }
        } else {
            (ty, seed.payload_addr)
        };
        if target_addr != 0
            && (target_ty.name == "tls.Conn"
                || target_ty.name == "crypto/tls.Conn"
                || target_ty.name.ends_with("/tls.Conn"))
        {
            extra_tls_addrs.push(target_addr);
        }
    }

    let mut api_string_roots: Vec<_> = api_string_roots.into_iter().collect();
    api_string_roots.sort_unstable();
    let api = api::recover_all(core, cat, &collector.objects, &api_string_roots);
    let lib_items = libs::recover_all(core, cat, &collector.objects, &mspan_disc.seeds);

    // Retained responses are HTTP evidence, not additional roots for other graph walks.
    http::supplement_server_responses(core, cat, &mspan_disc.live_index, &mut collector.objects);
    let http_cri = http::recover_all_with_live_heap(
        core,
        cat,
        &collector.objects,
        goroutine_stacks,
        goroutines,
        &mspan_disc.live_index,
        &extra_tls_addrs,
    );
    GoObjectRecovery {
        truncated_values: visited_guard.truncated,
        http_requests: http_cri.requests,
        http_clients: http_cri.clients,
        api_requests: api.requests,
        api_tokens: api.tokens,
        cri_objects: http_cri.cri_objects,
        tls_sessions: http_cri.tls_sessions,
        lib_items,
        types: types_summary,
        objects: collector.objects,
        roots,
        links,
        total_catalog_types: cat.types.len(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mspan_allocation_distinguishes_free_slots_from_missing_bitmap_bytes() {
        let mut span = LiveSpanRecord {
            span_va: 0x10000,
            start: 0x20000,
            end: 0x22000,
            freeindex: 1,
            nelems: 4,
            alloc_bitmap: Some(vec![0b0100]),
            spanclass: 36,
            elemsize: 256,
            limit: 0x20400,
            large_type: 0,
        };
        assert_eq!(span.allocated(0), Some(true));
        assert_eq!(span.allocated(1), Some(false));
        assert_eq!(span.allocated(2), Some(true));
        span.alloc_bitmap = None;
        assert_eq!(span.allocated(0), Some(true));
        assert_eq!(span.allocated(1), None);
        let heap = LiveHeapIndex { spans: vec![span] };
        assert_eq!(heap.slot_at(0x20208).unwrap().1, 2);
        assert!(heap.slot_at(0x20400).is_none());
        assert_eq!(go_size_class(512), 512);
        assert_eq!(go_size_class(520 + 8), 576);
    }

    #[test]
    fn decode_hchan_extracts_send_and_recv_waiter_goids() {
        let base_va = 0x20000u64;
        let mut mem = vec![0u8; 0x8000];
        let put_u64 = |buf: &mut [u8], va: u64, v: u64| {
            let off = (va - base_va) as usize;
            buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
        };
        let put_u16 = |buf: &mut [u8], va: u64, v: u16| {
            let off = (va - base_va) as usize;
            buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
        };

        let ch_va = base_va + 0x100;
        let recv_sudog = base_va + 0x300;
        let send_sudog = base_va + 0x400;
        let recv_g = base_va + 0x600;
        let send_g = base_va + 0x800;
        let send_elem = base_va + 0xa00;
        let elem_type_va = 0x401000u64;

        // runtime.g for recv waiter (goid = 42) and send waiter (goid = 77)
        put_u64(&mut mem, recv_g, 0xc000_1000);
        put_u64(&mut mem, recv_g + 8, 0xc000_3000);
        put_u64(&mut mem, recv_g + 152, 42);

        put_u64(&mut mem, send_g, 0xc000_4000);
        put_u64(&mut mem, send_g + 8, 0xc000_6000);
        put_u64(&mut mem, send_g + 152, 77);

        put_u64(&mut mem, send_elem, 0x1234);

        // sudog structs: +0 = g, +8 = next, +24 = elem
        put_u64(&mut mem, recv_sudog, recv_g);
        put_u64(&mut mem, send_sudog, send_g);
        put_u64(&mut mem, send_sudog + 24, send_elem);

        // hchan: elemsize=8, elemtype=elem_type_va, recvq.first=recv_sudog, sendq.first=send_sudog
        put_u16(&mut mem, ch_va + 24, 8);
        put_u64(&mut mem, ch_va + 40, elem_type_va);
        put_u64(&mut mem, ch_va + 64, recv_sudog);
        put_u64(&mut mem, ch_va + 80, send_sudog);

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
            (80, base_va),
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

        let mut cat = TypeCatalog::default();
        cat.types.insert(
            elem_type_va,
            AbiTypeInfo {
                addr: elem_type_va,
                size: 8,
                ptr_bytes: 0,
                tflag: 0,
                _align: 8,
                kind_raw: KIND_UINT64,
                kind: KIND_UINT64,
                name: "uint64".into(),
                elem: 0,
                array_len: 0,
                fields: Vec::new(),
                map_layout: None,
            },
        );
        let mut guard = DecodeGuard::new();
        let val = decode_hchan(&core, &cat, ch_va, 0, &mut guard).expect("hchan decoded");
        assert_eq!(val["send_waiter_goids"], json!([77]));
        assert_eq!(val["recv_waiter_goids"], json!([42]));
        assert_eq!(val["recv_waiters"], json!(1));
        assert_eq!(val["pending_send_elems"], json!([0x1234u64]));
    }

    #[test]
    fn verify_runtime_private_abi_supports_go124_and_rejects_mismatched_minor() {
        let make_struct = |addr: u64, name: &str, fields: &[(&str, u64)]| AbiTypeInfo {
            addr,
            size: 440,
            ptr_bytes: 128,
            tflag: 0,
            _align: 8,
            kind_raw: KIND_STRUCT,
            kind: KIND_STRUCT,
            name: name.into(),
            elem: 0,
            array_len: 0,
            fields: fields
                .iter()
                .map(|&(fname, offset)| AbiStructField {
                    name: fname.into(),
                    typ: 0,
                    offset,
                })
                .collect(),
            map_layout: None,
        };

        let mut cat124 = TypeCatalog {
            go_minor: GoMinorAbi::Go124,
            ..Default::default()
        };
        cat124.types.insert(
            0x1000,
            make_struct(
                0x1000,
                "runtime.g",
                &[
                    ("stack", 0),
                    ("m", 48),
                    ("sched", 56),
                    ("syscallsp", 112),
                    ("syscallpc", 120),
                    ("stktopsp", 136),
                    ("atomicstatus", 152),
                    ("goid", 160),
                    ("waitreason", 184),
                ],
            ),
        );
        cat124.types.insert(
            0x2000,
            make_struct(0x2000, "runtime.m", &[("g0", 0), ("curg", 192)]),
        );
        assert_eq!(verify_runtime_private_abi(&cat124), None);

        // Same layout under Go126 must still be rejected as an ABI mismatch.
        cat124.go_minor = GoMinorAbi::Go126;
        let err = verify_runtime_private_abi(&cat124).expect("mismatch under Go126");
        assert!(err.contains("runtime.g.syscallsp"), "got: {err}");
    }
}
