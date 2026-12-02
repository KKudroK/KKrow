//! Conservative, single-function call facts. The pseudocode lifter has its own
//! display heuristics; those expressions are not inputs to this analysis.

use crate::code_idioms::lookup_c_prototype;
use crate::code_recon::{
    clean_symbol_display, syscall_name, CallSite, CfgBlock, GoCodeContext, RuntimeDialect,
};
use iced_x86::{
    Decoder, DecoderOptions, FlowControl, Instruction, InstructionInfoFactory, Mnemonic, OpAccess,
    OpKind, Register,
};
use rrudrok_core::{
    elf_core::ElfCore,
    elf_image::{ElfAnalysisContext, LoadedImage},
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, VecDeque};

const SYSV: [Register; 6] = [
    Register::RDI,
    Register::RSI,
    Register::RDX,
    Register::RCX,
    Register::R8,
    Register::R9,
];
const GO: [Register; 9] = [
    Register::RAX,
    Register::RBX,
    Register::RCX,
    Register::RDI,
    Register::RSI,
    Register::R8,
    Register::R9,
    Register::R10,
    Register::R11,
];
const SYSCALL: [Register; 6] = [
    Register::RDI,
    Register::RSI,
    Register::RDX,
    Register::R10,
    Register::R8,
    Register::R9,
];

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct CallEvidence {
    pub kind: String,
    pub target_status: String,
    pub target_basis: Option<String>,
    pub target_slot: Option<String>,
    pub arg_status: String,
    pub signature_basis: Option<String>,
    pub arguments: Vec<CallArgument>,
    pub reachability: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CallArgument {
    pub name: String,
    pub location: String,
    pub status: String,
    pub value: Option<String>,
    pub origin_pcs: Vec<String>,
    pub captured_text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<CallArgumentSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_class: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub length: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capacity: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub width_bits: Option<u8>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub whole_return: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_use: Option<crate::call_inputs::InputUse>,
}

fn is_false(value: &bool) -> bool {
    !value
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallArgumentSource {
    pub kind: String,
    pub name: Option<String>,
    pub ordinal: Option<usize>,
    pub pc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub argv_index: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub startup_proof_pcs: Vec<String>,
}

impl CallArgumentSource {
    fn new(kind: &str) -> Self {
        Self {
            kind: kind.to_string(),
            name: None,
            ordinal: None,
            pc: None,
            argv_index: None,
            startup_proof_pcs: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Value {
    Constant(u64),
    Entry(Register),
    Return(u64),
    Stack(i64),
    ArgvBase,
    ArgvElement { index: u64, load_pc: u64 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Tracked {
    value: Value,
    origins: Vec<u64>,
    low32_only: bool,
}

impl Tracked {
    fn new(value: Value) -> Self {
        Self {
            value,
            origins: Vec::new(),
            low32_only: false,
        }
    }

    fn with_origin(mut self, pc: u64) -> Option<Self> {
        self.origins.push(pc);
        self.origins.sort_unstable();
        self.origins.dedup();
        (self.origins.len() <= 12).then_some(self)
    }

    fn narrow(mut self, size: usize, high_byte: bool) -> Option<Self> {
        if size == 8 {
            return Some(self);
        }
        if let Value::Constant(v) = &mut self.value {
            *v = (*v >> if high_byte { 8 } else { 0 }) & ((1u64 << (8 * size)) - 1);
            Some(self)
        } else if size == 4 && matches!(self.value, Value::Entry(_) | Value::Return(_)) {
            // Keep where the low bits came from without claiming the entire
            // original value (for example a pointer) survived the copy.
            self.low32_only = true;
            Some(self)
        } else {
            None
        }
    }
}

#[derive(Clone, Default)]
struct State {
    registers: [Option<Tracked>; 16],
    stack: BTreeMap<i64, Tracked>,
}

impl State {
    fn entry(dialect: RuntimeDialect) -> Self {
        let mut state = Self::default();
        for &reg in argument_registers(dialect) {
            state.set(reg, Some(Tracked::new(Value::Entry(reg))));
        }
        state.set(Register::RSP, Some(Tracked::new(Value::Stack(0))));
        state
    }

    fn get(&self, register: Register) -> Option<Tracked> {
        let full = register.full_register();
        let index = register_index(full)?;
        let high_byte = matches!(
            register,
            Register::AH | Register::BH | Register::CH | Register::DH
        );
        self.registers[index]
            .clone()?
            .narrow(register.size(), high_byte)
    }

    fn set(&mut self, register: Register, value: Option<Tracked>) {
        if let Some(index) = register_index(register.full_register()) {
            self.registers[index] = value;
        }
    }

    fn merge(&mut self, incoming: &Self) -> bool {
        let mut changed = false;
        for (current, new) in self.registers.iter_mut().zip(&incoming.registers) {
            let merged = agreed(current.as_ref(), new.as_ref());
            changed |= *current != merged;
            *current = merged;
        }
        self.stack.retain(|offset, current| {
            if let Some(merged) = agreed(Some(current), incoming.stack.get(offset)) {
                changed |= *current != merged;
                *current = merged;
                true
            } else {
                changed = true;
                false
            }
        });
        changed
    }

    fn stack_location(&self, base: Register, index: Register, displacement: u64) -> Option<i64> {
        if index != Register::None || !matches!(base, Register::RSP | Register::RBP) {
            return None;
        }
        let Value::Stack(offset) = self.get(base)?.value else {
            return None;
        };
        offset.checked_add(displacement as i64)
    }

    fn clear_stack_range(&mut self, addr: i64, size: u32) {
        if size == 0 {
            self.stack.clear();
        } else {
            self.stack.retain(|slot, _| {
                *slot >= addr.saturating_add(i64::from(size)) || slot.saturating_add(8) <= addr
            });
        }
    }
}

fn agreed(a: Option<&Tracked>, b: Option<&Tracked>) -> Option<Tracked> {
    let (a, b) = (a?, b?);
    if a.value != b.value || a.low32_only != b.low32_only {
        return None;
    }
    let mut merged = a.clone();
    merged.origins.extend(&b.origins);
    merged.origins.sort_unstable();
    merged.origins.dedup();
    (merged.origins.len() <= 12).then_some(merged)
}

fn register_index(full: Register) -> Option<usize> {
    let index = (full as usize).wrapping_sub(Register::RAX as usize);
    (index < 16).then_some(index)
}

fn argument_registers(dialect: RuntimeDialect) -> &'static [Register] {
    if dialect == RuntimeDialect::Go {
        &GO
    } else {
        &SYSV
    }
}

fn dwarf_argument_register(reg: u16) -> Option<Register> {
    Some(match reg {
        0 => Register::RAX,
        1 => Register::RDX,
        2 => Register::RCX,
        3 => Register::RBX,
        4 => Register::RSI,
        5 => Register::RDI,
        8 => Register::R8,
        9 => Register::R9,
        10 => Register::R10,
        11 => Register::R11,
        _ => return None,
    })
}

fn go_parameter_layout(ty: &str) -> Option<(&'static str, usize)> {
    if ty.starts_with('*')
        || ty.starts_with("map[")
        || ty.starts_with("chan ")
        || ty.starts_with("chan<- ")
        || ty.starts_with("<-chan ")
        || ty == "unsafe.Pointer"
    {
        Some(("pointer", 1))
    } else if matches!(
        ty,
        "bool"
            | "byte"
            | "rune"
            | "int"
            | "uint"
            | "uintptr"
            | "int8"
            | "int16"
            | "int32"
            | "int64"
            | "uint8"
            | "uint16"
            | "uint32"
            | "uint64"
    ) {
        Some((if ty == "uintptr" { "unknown" } else { "scalar" }, 1))
    } else if ty == "string" {
        Some(("string", 2))
    } else if ty.starts_with("[]") {
        Some(("buffer", 3))
    } else {
        None
    }
}

fn parse_pc(pc: &str) -> Option<u64> {
    u64::from_str_radix(pc.trim_start_matches("0x"), 16).ok()
}

fn verified_name(raw: String) -> Option<String> {
    let name = clean_symbol_display(&raw);
    if name.strip_prefix("sub_").and_then(parse_pc).is_some() {
        return None;
    }
    Some(name)
}

fn direct_target(insn: &Instruction) -> Option<u64> {
    matches!(
        insn.op0_kind(),
        OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
    )
    .then(|| insn.near_branch_target())
}

pub(crate) struct ProcessMainProof {
    address: u64,
    proof_pcs: Vec<String>,
}

fn executable_range(image: &LoadedImage, address: u64) -> Option<u64> {
    image.load_ranges.iter().find_map(|&(start, end, flags)| {
        (flags & 1 != 0 && (start..end).contains(&address)).then_some(end)
    })
}

fn captured_prefix(core: &ElfCore, start: u64, end: u64) -> Option<&[u8]> {
    core.pieces(start, end)
        .into_iter()
        .next()
        .and_then(|(address, bytes)| (address == start).then_some(bytes))
}

fn rip_slot(instruction: &Instruction) -> Option<u64> {
    (instruction.op0_kind() == OpKind::Memory
        && instruction.memory_base() == Register::RIP
        && instruction.memory_index() == Register::None
        && instruction.segment_prefix() == Register::None)
        .then(|| instruction.ip_rel_memory_address())
}

fn libc_start_binding(
    core: &ElfCore,
    elf: &ElfAnalysisContext,
    image: &LoadedImage,
    call: &Instruction,
) -> Option<Option<u64>> {
    let (slot, stub) = if let Some(stub) = direct_target(call) {
        let end = executable_range(image, stub)?.min(stub.checked_add(16)?);
        let mut decoder = Decoder::with_ip(
            64,
            captured_prefix(core, stub, end)?,
            stub,
            DecoderOptions::NONE,
        );
        let mut jump = decoder.decode();
        if jump.mnemonic() == Mnemonic::Endbr64 {
            jump = decoder.decode();
        }
        if jump.flow_control() != FlowControl::IndirectBranch {
            return None;
        }
        (rip_slot(&jump)?, Some(jump.ip()))
    } else {
        (rip_slot(call)?, None)
    };
    let end = slot.checked_add(8)?;
    if !image
        .load_ranges
        .iter()
        .any(|&(start, stop, flags)| flags & 4 != 0 && slot >= start && end <= stop)
        || elf.got_slots.get(&slot)?.split('@').next()? != "__libc_start_main"
    {
        return None;
    }
    let bound = u64::from_le_bytes(core.slice_virt(slot, 8)?.try_into().ok()?);
    let libc = elf.image_for(bound)?;
    if libc.path.rsplit('/').next()? != "libc.so.6" || executable_range(libc, bound).is_none() {
        return None;
    }
    let symbol = elf.symbols_by_addr.get(&bound)?;
    (!symbol.is_plt
        && symbol.is_func
        && symbol.image_path == libc.path
        && symbol.raw_name.split('@').next()? == "__libc_start_main")
        .then_some(stub)
}

pub(crate) fn prove_process_main(
    core: &ElfCore,
    elf: &ElfAnalysisContext,
) -> Option<ProcessMainProof> {
    let entry = core.captured_process_entry()?;
    let image = elf.image_for(entry)?;
    let header = core.slice_virt(image.base_vaddr, 64)?;
    let entry_from_image = u64::from_le_bytes(header[24..32].try_into().ok()?);
    if &header[..6] != b"\x7fELF\x02\x01"
        || !matches!(u16::from_le_bytes(header[16..18].try_into().ok()?), 2 | 3)
        || u16::from_le_bytes(header[18..20].try_into().ok()?) != 62
        || entry_from_image.checked_add_signed(image.load_bias)? != entry
    {
        return None;
    }
    let end = executable_range(image, entry)?.min(entry.checked_add(96)?);
    let bytes = captured_prefix(core, entry, end)?;
    let mut decoder = Decoder::with_ip(64, bytes, entry, DecoderOptions::NONE);
    let mut state = State::default();
    let mut info = InstructionInfoFactory::new();
    for _ in 0..24 {
        let instruction = decoder.decode();
        if instruction.is_invalid() {
            return None;
        }
        match instruction.flow_control() {
            FlowControl::Call | FlowControl::IndirectCall => {
                let stub = libc_start_binding(core, elf, image, &instruction)?;
                let Tracked {
                    value: Value::Constant(address),
                    origins,
                    ..
                } = state.get(Register::RDI)?
                else {
                    return None;
                };
                if address == entry
                    || origins.is_empty()
                    || executable_range(image, address).is_none()
                    || core.slice_virt(address, 1).is_none()
                {
                    return None;
                }
                let mut proof: Vec<_> = origins
                    .into_iter()
                    .chain([entry, instruction.ip()])
                    .chain(stub)
                    .collect();
                proof.sort_unstable();
                proof.dedup();
                return Some(ProcessMainProof {
                    address,
                    proof_pcs: proof.into_iter().map(|pc| format!("{pc:#x}")).collect(),
                });
            }
            FlowControl::Next => transfer(
                &mut state,
                &instruction,
                &mut info,
                RuntimeDialect::NativeC,
                None,
                false,
            ),
            _ => return None,
        }
    }
    None
}

fn writes(access: OpAccess) -> bool {
    matches!(
        access,
        OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite
    )
}

fn read_operand(state: &State, insn: &Instruction, index: u32) -> Option<Tracked> {
    match insn.op_kind(index) {
        OpKind::Register => state.get(insn.op_register(index)),
        OpKind::Memory if insn.memory_size().size() == 8 => {
            if insn.memory_base().size() == 8
                && insn.memory_index() == Register::None
                && insn.segment_prefix() == Register::None
            {
                if let Some(base) = state
                    .get(insn.memory_base())
                    .filter(|value| value.value == Value::ArgvBase)
                {
                    let offset = i64::try_from(insn.memory_displacement64()).ok()?;
                    if offset % 8 != 0 {
                        return None;
                    }
                    return Some(Tracked {
                        value: Value::ArgvElement {
                            index: offset as u64 / 8,
                            load_pc: insn.ip(),
                        },
                        ..base
                    });
                }
            }
            let offset = state.stack_location(
                insn.memory_base(),
                insn.memory_index(),
                insn.memory_displacement64(),
            )?;
            state.stack.get(&offset).cloned()
        }
        OpKind::Immediate8
        | OpKind::Immediate8_2nd
        | OpKind::Immediate16
        | OpKind::Immediate32
        | OpKind::Immediate64
        | OpKind::Immediate8to16
        | OpKind::Immediate8to32
        | OpKind::Immediate8to64
        | OpKind::Immediate32to64 => Some(Tracked::new(Value::Constant(insn.immediate(index)))),
        _ => None,
    }
}

fn register_result(state: &State, insn: &Instruction) -> Option<Tracked> {
    let dst = insn.op0_register();
    if insn.op0_kind() != OpKind::Register || dst.size() < 4 {
        return None;
    }
    let mut result = match insn.mnemonic() {
        Mnemonic::Mov => read_operand(state, insn, 1)?,
        Mnemonic::Movzx | Mnemonic::Movsx | Mnemonic::Movsxd => {
            let source = read_operand(state, insn, 1)?;
            let Value::Constant(value) = source.value else {
                return None;
            };
            let source_size = if insn.op1_kind() == OpKind::Register {
                insn.op1_register().size()
            } else {
                insn.memory_size().size()
            };
            if !(1..=4).contains(&source_size) {
                return None;
            }
            let shift = 64 - 8 * source_size;
            let extended = if insn.mnemonic() == Mnemonic::Movzx {
                value
            } else {
                (((value << shift) as i64) >> shift) as u64
            };
            Tracked {
                value: Value::Constant(extended),
                ..source
            }
        }
        Mnemonic::Lea if insn.is_ip_rel_memory_operand() => {
            Tracked::new(Value::Constant(insn.ip_rel_memory_address()))
        }
        Mnemonic::Lea => {
            let offset = state.stack_location(
                insn.memory_base(),
                insn.memory_index(),
                insn.memory_displacement64(),
            )?;
            Tracked::new(Value::Stack(offset))
        }
        Mnemonic::Xor | Mnemonic::Sub
            if insn.op1_kind() == OpKind::Register && dst == insn.op1_register() =>
        {
            Tracked::new(Value::Constant(0))
        }
        Mnemonic::Add | Mnemonic::Sub | Mnemonic::And | Mnemonic::Or | Mnemonic::Xor => {
            let lhs = state.get(dst)?;
            let rhs = read_operand(state, insn, 1)?;
            let Value::Constant(right) = rhs.value else {
                return None;
            };
            let value = match lhs.value {
                Value::Constant(left) => Value::Constant(match insn.mnemonic() {
                    Mnemonic::Add => left.wrapping_add(right),
                    Mnemonic::Sub => left.wrapping_sub(right),
                    Mnemonic::And => left & right,
                    Mnemonic::Or => left | right,
                    Mnemonic::Xor => left ^ right,
                    _ => unreachable!(),
                }),
                Value::Stack(offset)
                    if dst == Register::RSP && insn.mnemonic() == Mnemonic::Add =>
                {
                    Value::Stack(offset.checked_add(right as i64)?)
                }
                Value::Stack(offset)
                    if dst == Register::RSP && insn.mnemonic() == Mnemonic::Sub =>
                {
                    Value::Stack(offset.checked_sub(right as i64)?)
                }
                _ => return None,
            };
            Tracked {
                value,
                origins: lhs.origins.into_iter().chain(rhs.origins).collect(),
                low32_only: false,
            }
        }
        _ => return None,
    };
    result = result.narrow(dst.size(), false)?;
    result.with_origin(insn.ip())
}

fn clobber_call(
    state: &mut State,
    dialect: RuntimeDialect,
    syscall: bool,
    returns: bool,
    preserve_stack: bool,
    pc: u64,
) {
    let clobbered: &[Register] = if syscall {
        &[Register::RAX, Register::RCX, Register::R11]
    } else if dialect == RuntimeDialect::Go {
        // Use the union of volatile registers for internal Go and native bridges.
        &[
            Register::RAX,
            Register::RBX,
            Register::RCX,
            Register::RDX,
            Register::RSI,
            Register::RDI,
            Register::R8,
            Register::R9,
            Register::R10,
            Register::R11,
            Register::R12,
            Register::R13,
            Register::R15,
        ]
    } else {
        &[
            Register::RAX,
            Register::RCX,
            Register::RDX,
            Register::RSI,
            Register::RDI,
            Register::R8,
            Register::R9,
            Register::R10,
            Register::R11,
        ]
    };
    for &reg in clobbered {
        state.set(reg, None);
    }
    // A pointer may have escaped to the callee, so do not reuse stack contents.
    if !preserve_stack {
        state.stack.clear();
    }
    if returns {
        state.set(
            Register::RAX,
            Tracked::new(Value::Return(pc)).with_origin(pc),
        );
    }
}

fn transfer(
    state: &mut State,
    insn: &Instruction,
    info: &mut InstructionInfoFactory,
    dialect: RuntimeDialect,
    contract: Option<&Signature>,
    preserve_stack: bool,
) {
    if matches!(
        insn.flow_control(),
        FlowControl::Call | FlowControl::IndirectCall
    ) || insn.mnemonic() == Mnemonic::Syscall
    {
        clobber_call(
            state,
            dialect,
            insn.mnemonic() == Mnemonic::Syscall,
            contract.is_some_and(|s| s.returns),
            preserve_stack,
            insn.ip(),
        );
        return;
    }

    let old_stack = state.get(Register::RSP);
    let dst = insn.op0_register();
    let result = register_result(state, insn);
    let stack_store = if insn.mnemonic() == Mnemonic::Push && insn.stack_pointer_increment() == -8 {
        state
            .stack_location(Register::RSP, Register::None, (-8i64) as u64)
            .zip(read_operand(state, insn, 0).and_then(|v| v.with_origin(insn.ip())))
    } else if insn.mnemonic() == Mnemonic::Mov
        && insn.op0_kind() == OpKind::Memory
        && insn.memory_size().size() == 8
    {
        state
            .stack_location(
                insn.memory_base(),
                insn.memory_index(),
                insn.memory_displacement64(),
            )
            .zip(read_operand(state, insn, 1).and_then(|v| v.with_origin(insn.ip())))
    } else {
        None
    };
    let popped = (insn.mnemonic() == Mnemonic::Pop
        && insn.stack_pointer_increment() == 8
        && insn.op0_kind() == OpKind::Register
        && dst != Register::RSP)
        .then(|| state.stack_location(Register::RSP, Register::None, 0))
        .flatten()
        .and_then(|addr| state.stack.get(&addr).cloned())
        .and_then(|value| value.with_origin(insn.ip()));
    let inspected = info.info(insn);
    for write in inspected
        .used_memory()
        .iter()
        .filter(|m| writes(m.access()))
    {
        if let Some(addr) = state.stack_location(write.base(), write.index(), write.displacement())
        {
            state.clear_stack_range(addr, write.memory_size().size() as u32);
        } else {
            state.stack.clear();
        }
    }
    for write in inspected
        .used_registers()
        .iter()
        .filter(|r| writes(r.access()))
    {
        state.set(write.register(), None);
    }
    if result.is_some() || popped.is_some() {
        state.set(dst, result.or(popped));
    }
    if let Some((addr, value)) = stack_store {
        if state.stack.len() < 64 {
            state.stack.insert(addr, value);
        }
    }
    if let Some(Tracked {
        value: Value::Stack(offset),
        ..
    }) = old_stack
    {
        let delta = insn.stack_pointer_increment();
        if delta > 0 {
            state.clear_stack_range(offset, delta as u32);
        }
        if delta != 0 && !(insn.mnemonic() == Mnemonic::Pop && dst == Register::RSP) {
            state.set(
                Register::RSP,
                offset
                    .checked_add(i64::from(delta))
                    .map(|o| Tracked::new(Value::Stack(o))),
            );
        }
    }
}

struct Target {
    kind: &'static str,
    address: Option<u64>,
    name: Option<String>,
    slot: Option<u64>,
    syscall: Option<i64>,
}

struct CallContext<'a> {
    core: &'a ElfCore,
    elf: &'a ElfAnalysisContext,
    dialect: RuntimeDialect,
    go_ctx: Option<&'a GoCodeContext>,
    start: u64,
    end: u64,
}

impl CallContext<'_> {
    fn parameter_sources(&self) -> HashMap<Register, CallArgumentSource> {
        let mut sources = HashMap::new();
        if self.dialect == RuntimeDialect::Go {
            if let Some(layout) = self
                .go_ctx
                .and_then(|ctx| ctx.func_signatures.get(&self.start))
            {
                let receiver_count = usize::from(layout.receiver.is_some());
                let mut next_slot = 0;
                for (index, (_, ty)) in layout.receiver.iter().chain(&layout.params).enumerate() {
                    let Some((_, width)) = go_parameter_layout(ty) else {
                        break;
                    };
                    let Some(registers) = GO.get(next_slot..next_slot + width) else {
                        break;
                    };
                    let receiver = receiver_count == 1 && index == 0;
                    let mut source = CallArgumentSource::new(if receiver {
                        "function_receiver"
                    } else {
                        "function_parameter"
                    });
                    source.ordinal = (!receiver).then(|| index + 1 - receiver_count);
                    // The runtime type catalog stores the types and order.
                    // Its arg0/recv display names are generated by the analyzer.
                    for &register in registers {
                        sources.insert(register, source.clone());
                    }
                    next_slot += width;
                }
            }
        }
        if let Some(function) = self
            .elf
            .resolve_subprogram(self.start)
            .filter(|f| f.low_pc == self.start && f.vars.len() < 64)
        {
            if let Some(signature) = self
                .dwarf_signature(self.start)
                .filter(|signature| signature.basis == "dwarf_native_c_integer_abi")
            {
                for (index, (name, reg)) in signature
                    .names
                    .into_iter()
                    .zip(signature.registers)
                    .enumerate()
                {
                    sources.insert(
                        reg,
                        CallArgumentSource {
                            kind: "function_parameter".to_string(),
                            ordinal: Some(index + 1),
                            name: (!name.is_empty()).then_some(name),
                            ..CallArgumentSource::default()
                        },
                    );
                }
                return sources;
            }
            let mut dwarf_sources: HashMap<Register, Option<CallArgumentSource>> = HashMap::new();
            for (index, param) in function.vars.iter().filter(|v| v.is_param).enumerate() {
                let Some(reg) = param
                    .reg
                    .and_then(dwarf_argument_register)
                    .filter(|r| argument_registers(self.dialect).contains(r))
                else {
                    continue;
                };
                if param.byte_size.is_none_or(|size| size == 0 || size > 8) {
                    continue;
                }
                let mut source = sources
                    .get(&reg)
                    .cloned()
                    .unwrap_or_else(|| CallArgumentSource {
                        kind: "function_parameter".to_string(),
                        ordinal: Some(index + 1),
                        ..CallArgumentSource::default()
                    });
                source.name = (!param.name.is_empty()).then(|| param.name.clone());
                dwarf_sources
                    .entry(reg)
                    .and_modify(|s| *s = None)
                    .or_insert(Some(source));
            }
            sources.extend(
                dwarf_sources
                    .into_iter()
                    .filter_map(|(reg, source)| source.map(|source| (reg, source))),
            );
        }
        sources
    }

    fn preserves_go_spills(&self, target: &Target) -> bool {
        self.dialect == RuntimeDialect::Go
            && target.kind == "direct"
            // The compiler spills argument registers at entry before this call.
            // Go copies the stack and resumes at the generated reloads.
            && target.name.as_deref().is_some_and(|name| matches!(name,
                "runtime.morestack" | "runtime.morestack.abi0"
                | "runtime.morestack_noctxt" | "runtime.morestack_noctxt.abi0"))
    }

    fn target(&self, insn: &Instruction, state: Option<&State>) -> Option<Target> {
        if insn.mnemonic() == Mnemonic::Syscall {
            let syscall = match state.and_then(|s| s.get(Register::RAX)).map(|v| v.value) {
                Some(Value::Constant(number)) => Some(number as i64),
                _ => None,
            };
            let name = syscall
                .map(syscall_name)
                .filter(|n| *n != "syscall")
                .map(|n| format!("syscall.{n}"));
            return Some(Target {
                kind: "syscall",
                address: None,
                name,
                slot: None,
                syscall,
            });
        }
        let flow = insn.flow_control();
        if !matches!(
            flow,
            FlowControl::Call
                | FlowControl::IndirectCall
                | FlowControl::UnconditionalBranch
                | FlowControl::IndirectBranch
        ) {
            return None;
        }
        let jump = matches!(
            flow,
            FlowControl::UnconditionalBranch | FlowControl::IndirectBranch
        );
        if let Some(address) = direct_target(insn) {
            if jump && (self.start..self.end).contains(&address) {
                return None;
            }
            return Some(Target {
                kind: if jump { "tail_direct" } else { "direct" },
                address: Some(address),
                name: self
                    .elf
                    .resolve_call_target(address)
                    .and_then(verified_name),
                slot: None,
                syscall: None,
            });
        }
        let slot = (insn.op0_kind() == OpKind::Memory && insn.is_ip_rel_memory_operand())
            .then(|| insn.ip_rel_memory_address());
        let mapped = slot.and_then(|addr| self.core.read_u64(addr)).or_else(|| {
            match state
                .and_then(|s| read_operand(s, insn, 0))
                .map(|v| v.value)
            {
                Some(Value::Constant(addr)) => Some(addr),
                _ => None,
            }
        });
        let address = mapped.filter(|addr| {
            self.core
                .segment_at(*addr)
                .is_some_and(|segment| segment.p_flags & 1 != 0)
        });
        let body = address.and_then(|addr| self.elf.resolve_call_target(addr));
        let imported = slot.and_then(|addr| self.elf.got_slots.get(&addr)).cloned();
        let external = address.is_some_and(|addr| !(self.start..self.end).contains(&addr));
        let kind = if !jump {
            "indirect"
        } else if external || imported.is_some() {
            "tail_indirect"
        } else {
            "indirect_branch"
        };
        Some(Target {
            kind,
            address,
            name: body
                .and_then(verified_name)
                .or_else(|| imported.and_then(verified_name)),
            slot,
            syscall: None,
        })
    }

    fn signature(&self, target: &Target, state: Option<&State>) -> Option<Signature> {
        if target.kind == "indirect_branch" {
            return None;
        }
        let name = target.name.as_deref()?;
        if let Some(number) = target.syscall {
            let arg_names: &[&str] = match number {
                0 | 1 => &["fd", "buf", "count"],
                2 => &["pathname", "flags", "mode"],
                3 => &["fd"],
                9 => &["addr", "len", "prot", "flags", "fd", "off"],
                10 => &["addr", "len", "prot"],
                11 => &["addr", "len"],
                16 => &["fd", "request", "arg"],
                35 => &["request", "remaining"],
                39 => &[],
                41 => &["domain", "type", "protocol"],
                42 | 43 | 49 => &["sockfd", "addr", "addrlen"],
                44 | 45 => &["sockfd", "buf", "len", "flags", "addr", "addrlen"],
                46 | 47 => &["sockfd", "message", "flags"],
                50 => &["sockfd", "backlog"],
                59 => &["pathname", "argv", "envp"],
                60 | 231 => &["status"],
                62 => &["pid", "signal"],
                202 => &["addr", "op", "val", "timeout_or_val2", "addr2", "val3"],
                232 => &["epfd", "events", "max_events", "timeout"],
                257 => &["dirfd", "pathname", "flags", "mode"],
                281 => &[
                    "epfd",
                    "events",
                    "max_events",
                    "timeout",
                    "sigmask",
                    "sigset_size",
                ],
                288 => &["sockfd", "addr", "addrlen", "flags"],
                319 => &["name", "flags"],
                _ => return None,
            };
            return Some(Signature::new(
                arg_names,
                &SYSCALL,
                "linux_x86_64_syscall",
                !matches!(number, 60 | 231),
            ));
        }
        if self.dialect == RuntimeDialect::Go {
            return self.go_signature(name, target.address);
        }
        if let Some(signature) = target.address.and_then(|entry| self.dwarf_signature(entry)) {
            return Some(signature);
        }
        let imported = target
            .slot
            .is_some_and(|slot| self.elf.got_slots.contains_key(&slot))
            || target
                .address
                .and_then(|address| self.elf.symbols_by_addr.get(&address))
                .is_some_and(|s| {
                    s.is_plt
                        || s.image_path.rsplit('/').next().is_some_and(|file| {
                            ["libc.so", "libdl.so", "libssl.so", "libcrypto.so"]
                                .iter()
                                .any(|name| file.starts_with(name))
                        })
                });
        if !imported {
            return None;
        }
        let prototype = lookup_c_prototype(name)?;
        let mut names = prototype.arg_names;
        let mut conditional_last = false;
        if matches!(name, "open" | "openat") {
            let flag_index = names.len() - 2;
            match state.and_then(|s| s.get(SYSV[flag_index])).map(|v| v.value) {
                Some(Value::Constant(flags))
                    if (flags & 0x40 == 0) && (flags & 0x410000 != 0x410000) =>
                {
                    names = &names[..names.len() - 1];
                }
                Some(Value::Constant(_)) => {}
                _ => conditional_last = true,
            }
        }
        let mut signature = Signature::new(
            names,
            &SYSV,
            "known_c_api_sysv",
            !prototype.ret_name.is_empty(),
        );
        signature.conditional_last = conditional_last;
        signature.return_width = match prototype.ret_type {
            "int" => Some(32),
            "ssize_t" | "size_t" => Some(64),
            ty if ty.ends_with('*') => Some(64),
            _ => None,
        };
        if let Some(index) = names.iter().position(|arg| *arg == "mode") {
            signature.value_classes[index] = match name {
                "open" | "openat" => Some("scalar"),
                "fopen" => Some("string"),
                _ => None,
            };
        }
        Some(signature)
    }

    fn dwarf_signature(&self, entry: u64) -> Option<Signature> {
        let function = self.elf.resolve_subprogram(entry)?;
        if function.low_pc != entry || function.vars.len() >= 64 {
            return None;
        }
        let parameters: Vec<_> = function.vars.iter().filter(|var| var.is_param).collect();
        let integer_c_abi = self.dialect == RuntimeDialect::NativeC
            && !function.name.contains("::")
            && function
                .linkage_name
                .as_ref()
                .is_none_or(|name| name == &function.name)
            && function
                .ret_type
                .as_deref()
                .and_then(native_type_class)
                .is_some()
            && parameters.len() <= SYSV.len()
            && parameters.iter().enumerate().all(|(index, p)| {
                native_type_class(&p.type_name).is_some()
                    && p.reg
                        .is_none_or(|r| dwarf_argument_register(r) == Some(SYSV[index]))
            });
        let mut names = Vec::new();
        let mut registers = Vec::new();
        for (index, parameter) in parameters.iter().enumerate() {
            let register = if integer_c_abi {
                SYSV[index]
            } else {
                dwarf_argument_register(parameter.reg?)?
            };
            if registers.contains(&register)
                || !SYSV.contains(&register)
                || parameter.byte_size.is_none_or(|size| size == 0 || size > 8)
                || names.contains(&parameter.name)
            {
                return None;
            }
            names.push(parameter.name.clone());
            registers.push(register);
        }
        if names.is_empty() {
            return None;
        }
        Some(Signature {
            names,
            registers,
            basis: if integer_c_abi {
                "dwarf_native_c_integer_abi"
            } else {
                "dwarf_exact_entry_registers"
            },
            returns: function
                .ret_type
                .as_deref()
                .and_then(native_type_class)
                .is_some(),
            return_width: function.ret_type.as_deref().and_then(|ty| match ty {
                "int" | "unsigned int" | "i32" | "u32" => Some(32),
                "ssize_t" | "size_t" | "isize" | "usize" | "i64" | "u64" => Some(64),
                _ => None,
            }),
            conditional_last: false,
            go_groups: BTreeMap::new(),
            value_classes: function
                .vars
                .iter()
                .filter(|v| v.is_param)
                .map(|param| native_type_class(&param.type_name))
                .collect(),
        })
    }

    fn go_signature(&self, name: &str, address: Option<u64>) -> Option<Signature> {
        let runtime: Option<(&[&str], bool)> = match name {
            "os.Open" => Some((&["path_pointer", "path_length"], true)),
            "os.OpenFile" => Some((
                &["path_pointer", "path_length", "flags", "permissions"],
                true,
            )),
            "crypto/tls.Dial" => Some((
                &[
                    "network_pointer",
                    "network_length",
                    "address_pointer",
                    "address_length",
                    "config",
                ],
                true,
            )),
            "crypto/tls.DialWithDialer" => Some((
                &[
                    "dialer",
                    "network_pointer",
                    "network_length",
                    "address_pointer",
                    "address_length",
                    "config",
                ],
                true,
            )),
            "net.Dial" => Some((
                &[
                    "network_pointer",
                    "network_length",
                    "address_pointer",
                    "address_length",
                ],
                true,
            )),
            "net.DialTimeout" => Some((
                &[
                    "network_pointer",
                    "network_length",
                    "address_pointer",
                    "address_length",
                    "timeout",
                ],
                true,
            )),
            "crypto/tls.(*Conn).Read"
            | "crypto/tls.(*Conn).Write"
            | "os.(*File).Read"
            | "os.(*File).Write"
            | "net.(*conn).Read"
            | "net.(*conn).Write"
            | "net.(*TCPConn).Read"
            | "net.(*TCPConn).Write" => Some((
                &[
                    "connection_or_file",
                    "buffer_pointer",
                    "buffer_length",
                    "buffer_capacity",
                ],
                true,
            )),
            "crypto/tls.(*Conn).Close"
            | "os.(*File).Close"
            | "net.(*conn).Close"
            | "net.(*TCPConn).Close" => Some((&["connection_or_file"], true)),
            "runtime.mapaccess1_faststr"
            | "runtime.mapaccess2_faststr"
            | "runtime.mapassign_faststr"
            | "runtime.mapdelete_faststr" => Some((
                &["map_type", "map", "key_pointer", "key_length"],
                !name.contains("mapdelete"),
            )),
            "runtime.makechan" | "runtime.makechan64" => {
                Some((&["channel_type", "capacity"], true))
            }
            "runtime.chansend1" | "runtime.chanrecv1" => {
                Some((&["channel", "value_pointer"], false))
            }
            "runtime.chanrecv2" => Some((&["channel", "value_pointer"], true)),
            "runtime.closechan" => Some((&["channel"], false)),
            "runtime.newproc" => Some((&["function_value"], false)),
            "runtime.newobject" => Some((&["type"], true)),
            "runtime.makeslice" => Some((&["element_type", "length", "capacity"], true)),
            "runtime.growslice" => Some((
                &[
                    "old_pointer",
                    "new_length",
                    "old_capacity",
                    "added_count",
                    "element_type",
                ],
                true,
            )),
            _ => None,
        };
        if let Some((names, returns)) = runtime {
            let basis = if name.starts_with("runtime.") {
                "go_runtime_abi_internal"
            } else {
                "known_go_api_abi_internal"
            };
            return Some(Signature::new(names, &GO, basis, returns));
        }
        if name.ends_with(".abi0") {
            return None;
        }
        let sig = self.go_ctx?.func_signatures.get(&address?)?;
        let mut names = Vec::new();
        let mut go_groups = BTreeMap::new();
        let mut value_classes = Vec::new();
        for (name, ty) in sig.receiver.iter().chain(&sig.params) {
            let name = if name.is_empty() {
                format!("arg{}", names.len() + 1)
            } else {
                name.clone()
            };
            let (class, width) = go_parameter_layout(ty)?;
            match width {
                1 => {
                    names.push(name);
                    value_classes.push(Some(class));
                }
                2 | 3 => {
                    go_groups.insert(names.len(), width);
                    names.extend([format!("{name}_pointer"), format!("{name}_length")]);
                    value_classes.extend([Some("pointer"), Some("scalar")]);
                    if width == 3 {
                        names.push(format!("{name}_capacity"));
                        value_classes.push(Some("scalar"));
                    }
                }
                _ => unreachable!("recognized Go ABI layout has at most three components"),
            }
        }
        if names.len() > GO.len() {
            return None;
        }
        Some(Signature {
            names,
            registers: GO.to_vec(),
            basis: "go_recovered_signature_abi_internal",
            returns: sig.returns.first().is_some_and(|ty| {
                ty.starts_with('*')
                    || matches!(
                        ty.as_str(),
                        "bool" | "int" | "uint" | "uintptr" | "int64" | "uint64"
                    )
            }),
            return_width: None,
            conditional_last: false,
            go_groups,
            value_classes,
        })
    }
}

struct Signature {
    names: Vec<String>,
    registers: Vec<Register>,
    basis: &'static str,
    returns: bool,
    return_width: Option<u8>,
    conditional_last: bool,
    go_groups: BTreeMap<usize, usize>,
    value_classes: Vec<Option<&'static str>>,
}

impl Signature {
    fn new(
        names: &[&str],
        registers: &'static [Register],
        basis: &'static str,
        returns: bool,
    ) -> Self {
        let mut go_groups = BTreeMap::new();
        if matches!(
            basis,
            "go_runtime_abi_internal" | "known_go_api_abi_internal"
        ) {
            for (index, name) in names.iter().enumerate() {
                let Some(base) = name.strip_suffix("_pointer") else {
                    continue;
                };
                if names
                    .get(index + 1)
                    .is_some_and(|name| *name == format!("{base}_length"))
                {
                    let is_slice = names
                        .get(index + 2)
                        .is_some_and(|name| *name == format!("{base}_capacity"));
                    go_groups.insert(index, if is_slice { 3 } else { 2 });
                }
            }
        }
        Self {
            names: names.iter().map(|name| (*name).to_string()).collect(),
            registers: registers.to_vec(),
            basis,
            returns,
            return_width: None,
            conditional_last: false,
            go_groups,
            value_classes: names
                .iter()
                .map(|name| known_argument_class(name))
                .collect(),
        }
    }
}

fn native_type_class(ty: &str) -> Option<&'static str> {
    let ty = ty.trim_start_matches("const ");
    if ty.starts_with('*') || ty.ends_with('*') || ty.starts_with('&') {
        Some("pointer")
    } else if matches!(
        ty,
        "bool"
            | "char"
            | "signed char"
            | "unsigned char"
            | "short"
            | "unsigned short"
            | "int"
            | "unsigned int"
            | "long"
            | "long int"
            | "unsigned long"
            | "long unsigned int"
            | "long long"
            | "long long int"
            | "unsigned long long"
            | "long long unsigned int"
            | "size_t"
            | "ssize_t"
            | "ptrdiff_t"
            | "i8"
            | "u8"
            | "i16"
            | "u16"
            | "i32"
            | "u32"
            | "i64"
            | "u64"
            | "isize"
            | "usize"
    ) {
        Some("scalar")
    } else {
        None
    }
}

fn known_argument_class(name: &str) -> Option<&'static str> {
    if name.ends_with("_pointer") {
        return Some("pointer");
    }
    if name.ends_with("_length") || name.ends_with("_capacity") {
        return Some("scalar");
    }
    match name {
        "pathname" | "filename" | "command" | "symbol" | "s" | "name" => Some("string"),
        "buf" | "buffer" => Some("buffer"),
        "addr" | "config" | "dialer" | "connection_or_file" | "map" | "map_type"
        | "element_type" | "channel" | "channel_type" | "ptr" | "ctx" | "function_value" | "iv"
        | "cipher" | "in" | "out" | "outl" | "events" | "argv" | "envp" | "stream" | "handle"
        | "message" => Some("pointer"),
        "fd" | "dirfd" | "sockfd" | "epfd" | "pid" | "flags" | "permissions" | "count" | "len"
        | "length" | "capacity" | "off" | "domain" | "protocol" | "backlog" | "signal"
        | "status" | "num" | "added_count" | "size" | "nmemb" | "inl" | "prot" | "max_events" => {
            Some("scalar")
        }
        _ => None,
    }
}

fn call_argument(
    name: String,
    register: Register,
    value: Option<Tracked>,
    parameter_sources: &HashMap<Register, CallArgumentSource>,
    dialect: RuntimeDialect,
    class: Option<&str>,
    process_main: Option<&ProcessMainProof>,
) -> CallArgument {
    let (status, text, source) = match value.as_ref().map(|v| &v.value) {
        Some(Value::Constant(n)) => (
            "constant",
            Some(format!("{n:#x}")),
            Some(CallArgumentSource::new("constant")),
        ),
        Some(Value::Entry(reg)) => {
            let source = parameter_sources.get(reg).cloned().or_else(|| {
                let mut source = CallArgumentSource::new("abi_integer_slot");
                source.ordinal = argument_registers(dialect)
                    .iter()
                    .position(|&r| r == *reg)
                    .map(|i| i + 1);
                source.ordinal.map(|_| source)
            });
            (
                "entry_register",
                Some(format!("entry {reg:?}").to_ascii_lowercase()),
                source,
            )
        }
        Some(Value::Return(pc)) => {
            let mut source = CallArgumentSource::new("call_return");
            source.pc = Some(format!("{pc:#x}"));
            (
                "prior_call_return",
                Some(format!("return from {pc:#x}")),
                Some(source),
            )
        }
        Some(Value::Stack(offset)) => (
            "stack_address",
            Some(format!("entry rsp {offset:+}")),
            Some(CallArgumentSource::new(if *offset < 0 {
                "stack_local"
            } else {
                "stack_address"
            })),
        ),
        Some(Value::ArgvBase) => {
            let mut source = CallArgumentSource::new("process_argv_vector");
            source.startup_proof_pcs = process_main
                .map(|main| main.proof_pcs.clone())
                .unwrap_or_default();
            (
                "process_argv_vector",
                Some("argv".to_string()),
                Some(source),
            )
        }
        Some(Value::ArgvElement { index, load_pc }) => {
            let mut source = CallArgumentSource::new("process_argv_element");
            source.argv_index = Some(*index);
            source.pc = Some(format!("{load_pc:#x}"));
            source.startup_proof_pcs = process_main
                .map(|main| main.proof_pcs.clone())
                .unwrap_or_default();
            (
                "process_argv_element",
                Some(format!("argv[{index}]")),
                Some(source),
            )
        }
        None => ("unknown", None, None),
    };
    let width_bits = value
        .as_ref()
        .is_some_and(|tracked| tracked.low32_only)
        .then_some(32);
    let text = if width_bits.is_some() {
        text.map(|text| format!("low32({text})"))
    } else {
        text
    };
    CallArgument {
        name,
        location: format!("{register:?}").to_ascii_lowercase(),
        status: status.to_string(),
        value: text,
        origin_pcs: value
            .into_iter()
            .flat_map(|v| v.origins)
            .map(|pc| format!("{pc:#x}"))
            .collect(),
        captured_text: None,
        source,
        value_class: class
            .or_else(|| {
                matches!(
                    status,
                    "stack_address" | "process_argv_vector" | "process_argv_element"
                )
                .then_some("pointer")
            })
            .map(str::to_string),
        length: None,
        capacity: None,
        width_bits,
        whole_return: false,
        input_use: None,
    }
}

fn captured_argument_text(
    core: &ElfCore,
    signature: &Signature,
    state: &State,
    arguments: &mut [CallArgument],
) {
    let limit = 256;
    for (index, argument) in arguments.iter_mut().enumerate() {
        let Some(Tracked {
            value: Value::Constant(addr),
            ..
        }) = state.get(signature.registers[index])
        else {
            continue;
        };
        let Some(segment) = core.segment_at(addr) else {
            continue;
        };
        if segment.p_flags & 6 != 4 {
            // Writable data can change between the instruction and the capture.
            continue;
        }
        let adjacent_len = (signature.go_groups.get(&index) == Some(&2))
            .then(|| state.get(signature.registers[index + 1]))
            .flatten();
        let bytes = if let Some(Tracked {
            value: Value::Constant(len),
            ..
        }) = adjacent_len
        {
            if len == 0
                || len > limit
                || addr.saturating_add(len) > segment.p_vaddr.saturating_add(segment.p_filesz)
            {
                continue;
            }
            core.read_virt(addr, len as usize)
        } else if signature.basis == "known_c_api_sysv"
            && argument.value_class.as_deref() == Some("string")
        {
            let available = segment
                .p_vaddr
                .saturating_add(segment.p_filesz)
                .saturating_sub(addr);
            core.read_virt(addr, available.min(limit) as usize)
                .and_then(|mut bytes| {
                    bytes.truncate(bytes.iter().position(|&byte| byte == 0)?);
                    Some(bytes)
                })
        } else {
            None
        };
        argument.captured_text = bytes.and_then(|bytes| String::from_utf8(bytes).ok());
    }
}

fn group_go_arguments(
    arguments: Vec<CallArgument>,
    groups: &BTreeMap<usize, usize>,
) -> Vec<CallArgument> {
    let mut arguments = arguments.into_iter().enumerate();
    let mut grouped = Vec::new();
    while let Some((index, pointer)) = arguments.next() {
        let Some(&width) = groups.get(&index) else {
            grouped.push(pointer);
            continue;
        };
        let name = pointer
            .name
            .strip_suffix("_pointer")
            .unwrap_or(&pointer.name);
        let (_, length) = arguments
            .next()
            .expect("signature declares string or slice");
        let mut parts = vec![("pointer", pointer.clone()), ("length", length)];
        if width == 3 {
            parts.push((
                "capacity",
                arguments.next().expect("signature declares slice").1,
            ));
        }
        let values: Vec<_> = parts
            .iter()
            .map(|(key, arg)| {
                let value = arg.value.as_deref().unwrap_or("unknown");
                let display_count = (*key != "pointer")
                    .then(|| {
                        value
                            .strip_prefix("0x")
                            .and_then(|v| u64::from_str_radix(v, 16).ok())
                    })
                    .flatten()
                    .map(|n| n.to_string());
                format!("{key} {}", display_count.as_deref().unwrap_or(value))
            })
            .collect();
        let mut origins: Vec<_> = parts
            .iter()
            .flat_map(|(_, a)| a.origin_pcs.iter().cloned())
            .collect();
        origins.sort_unstable();
        origins.dedup();
        let known = parts.iter().filter(|(_, arg)| arg.value.is_some()).count();
        let source = pointer.source.as_ref().and_then(|first| {
            let all_complete = parts.iter().all(|(_, part)| part.width_bits.is_none());
            if all_complete
                && matches!(
                    first.kind.as_str(),
                    "function_parameter" | "function_receiver"
                )
                && parts
                    .iter()
                    .all(|(_, part)| part.source.as_ref() == Some(first))
            {
                Some(first.clone())
            } else if all_complete
                && parts.iter().all(|(_, part)| {
                    part.source
                        .as_ref()
                        .is_some_and(|s| s.kind == "abi_integer_slot")
                })
            {
                Some(CallArgumentSource::new("abi_integer_slots"))
            } else {
                None
            }
        });
        let component = |index: usize| {
            let argument = &parts.get(index)?.1;
            (argument.status == "constant")
                .then(|| argument.value.as_deref().and_then(parse_pc))
                .flatten()
        };
        grouped.push(CallArgument {
            name: name.to_string(),
            location: parts
                .iter()
                .map(|(_, a)| a.location.as_str())
                .collect::<Vec<_>>()
                .join(", "),
            status: if known == parts.len() {
                "components"
            } else if known > 0 {
                "partial"
            } else {
                "unknown"
            }
            .to_string(),
            value: (known > 0).then(|| values.join(", ")),
            origin_pcs: origins,
            captured_text: pointer.captured_text,
            source,
            value_class: Some(if width == 3 { "buffer" } else { "string" }.to_string()),
            length: component(1),
            capacity: component(2),
            width_bits: None,
            whole_return: false,
            input_use: None,
        });
    }
    grouped
}

fn successors(
    insn: &Instruction,
    starts: &HashMap<u64, usize>,
    target: Option<&Target>,
) -> Vec<usize> {
    let fallthrough = starts.get(&insn.next_ip()).copied();
    let jump = direct_target(insn)
        .or_else(|| target.and_then(|t| t.address))
        .and_then(|pc| starts.get(&pc).copied());
    match insn.flow_control() {
        FlowControl::ConditionalBranch => jump.into_iter().chain(fallthrough).collect(),
        FlowControl::UnconditionalBranch | FlowControl::IndirectBranch => {
            jump.into_iter().collect()
        }
        FlowControl::Return | FlowControl::Exception | FlowControl::Interrupt => Vec::new(),
        _ => fallthrough.into_iter().collect(),
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn extract_calls(
    core: &ElfCore,
    elf: &ElfAnalysisContext,
    instructions: &[Instruction],
    blocks: &[CfgBlock],
    dialect: RuntimeDialect,
    go_ctx: Option<&GoCodeContext>,
    end: u64,
    legacy: Vec<CallSite>,
    process_main: Option<&ProcessMainProof>,
) -> Vec<CallSite> {
    let Some(first) = instructions.first() else {
        return Vec::new();
    };
    let start = first.ip();
    let process_main =
        process_main.filter(|proof| proof.address == start && dialect != RuntimeDialect::Go);
    let context = CallContext {
        core,
        elf,
        dialect,
        go_ctx,
        start,
        end,
    };
    if !instructions.iter().any(|i| {
        i.mnemonic() == Mnemonic::Syscall
            || matches!(
                i.flow_control(),
                FlowControl::Call | FlowControl::IndirectCall | FlowControl::IndirectBranch
            )
            || (i.flow_control() == FlowControl::UnconditionalBranch
                && direct_target(i).is_some_and(|t| !(start..end).contains(&t)))
    }) {
        return Vec::new();
    }

    let ranges: Vec<_> = blocks
        .iter()
        .filter_map(|block| {
            let start = parse_pc(&block.start)?;
            let end = parse_pc(&block.end)?;
            let lower = instructions.partition_point(|i| i.ip() < start);
            let upper = instructions.partition_point(|i| i.ip() < end);
            (lower < upper).then_some(lower..upper)
        })
        .collect();
    let starts: HashMap<_, _> = ranges
        .iter()
        .enumerate()
        .map(|(index, range)| (instructions[range.start].ip(), index))
        .collect();
    let Some(&entry) = starts.get(&start) else {
        return legacy;
    };
    let mut entries = vec![None::<State>; ranges.len()];
    let mut initial = State::entry(dialect);
    if process_main.is_some() {
        initial.set(Register::RSI, Some(Tracked::new(Value::ArgvBase)));
    }
    entries[entry] = Some(initial);
    let mut queue = VecDeque::from([entry]);
    let mut queued = vec![false; ranges.len()];
    queued[entry] = true;
    let mut info = InstructionInfoFactory::new();
    let mut budget = instructions.len().saturating_mul(24).max(256);
    let mut stable = true;
    while let Some(index) = queue.pop_front() {
        let range = ranges[index].clone();
        if range.len() > budget {
            stable = false;
            break;
        }
        budget -= range.len();
        queued[index] = false;
        let mut state = entries[index].clone().expect("queued state exists");
        let code = &instructions[range];
        for insn in code {
            let target = context.target(insn, Some(&state));
            let contract = target
                .as_ref()
                .and_then(|t| context.signature(t, Some(&state)));
            let preserve_stack = target
                .as_ref()
                .is_some_and(|t| context.preserves_go_spills(t));
            transfer(
                &mut state,
                insn,
                &mut info,
                dialect,
                contract.as_ref(),
                preserve_stack,
            );
        }
        let last = &code[code.len() - 1];
        let target = context.target(last, Some(&state));
        for successor in successors(last, &starts, target.as_ref()) {
            let changed = if let Some(previous) = &mut entries[successor] {
                previous.merge(&state)
            } else {
                entries[successor] = Some(state.clone());
                true
            };
            if changed && !queued[successor] {
                queue.push_back(successor);
                queued[successor] = true;
            }
        }
    }

    let legacy: HashMap<_, _> = legacy
        .into_iter()
        .map(|call| (call.pc.clone(), call))
        .collect();
    let parameter_sources = context.parameter_sources();
    let mut calls = Vec::new();
    let mut producer_widths = HashMap::new();
    for (index, range) in ranges.into_iter().enumerate() {
        let mut state = stable.then(|| entries[index].clone()).flatten();
        for insn in &instructions[range] {
            let target = context.target(insn, state.as_ref());
            let contract = target
                .as_ref()
                .and_then(|t| context.signature(t, state.as_ref()));
            let preserve_stack = target
                .as_ref()
                .is_some_and(|t| context.preserves_go_spills(t));
            if let Some(target) = target {
                let pc = format!("{:#x}", insn.ip());
                if let Some(width) = contract.as_ref().and_then(|contract| contract.return_width) {
                    producer_widths.insert(pc.clone(), width);
                }
                let previous = legacy.get(&pc);
                let mut arguments: Vec<_> = contract
                    .as_ref()
                    .map(|s| {
                        s.names
                            .iter()
                            .zip(&s.registers)
                            .enumerate()
                            .map(|(index, (name, &reg))| {
                                call_argument(
                                    name.clone(),
                                    reg,
                                    state.as_ref().and_then(|s| s.get(reg)),
                                    &parameter_sources,
                                    dialect,
                                    s.value_classes.get(index).copied().flatten(),
                                    process_main,
                                )
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                if let (Some(contract), Some(state)) = (&contract, &state) {
                    captured_argument_text(core, contract, state, &mut arguments);
                }
                if contract.as_ref().is_some_and(|s| s.conditional_last) {
                    if let Some(last) = arguments.last_mut() {
                        last.status = "conditional".to_string();
                        last.value = None;
                        last.source = None;
                        last.origin_pcs.clear();
                    }
                }
                if let Some(contract) = contract.as_ref().filter(|s| !s.go_groups.is_empty()) {
                    arguments = group_go_arguments(arguments, &contract.go_groups);
                }
                let arg_status = if state.is_none() {
                    "unavailable"
                } else if contract.is_none() {
                    "unknown_signature"
                } else if arguments
                    .iter()
                    .any(|arg| matches!(arg.status.as_str(), "unknown" | "partial" | "conditional"))
                {
                    "partial"
                } else {
                    "identified"
                };
                let target_status = match (target.address, target.name.as_ref()) {
                    (Some(_), Some(_)) => "resolved_name",
                    (Some(_), None) => "resolved_address",
                    (None, Some(_)) if target.slot.is_some() => "resolved_slot_name",
                    (None, Some(_)) => "resolved_name",
                    (None, None) => "unresolved",
                };
                let input_candidates =
                    if target.kind == "direct" && target.address.is_some() && contract.is_none() {
                        state
                            .as_ref()
                            .map(|state| {
                                argument_registers(dialect)
                                    .iter()
                                    .enumerate()
                                    .map(|(index, &reg)| {
                                        call_argument(
                                            format!("slot_{}", index + 1),
                                            reg,
                                            state.get(reg),
                                            &parameter_sources,
                                            dialect,
                                            None,
                                            process_main,
                                        )
                                    })
                                    .collect()
                            })
                            .unwrap_or_default()
                    } else {
                        Vec::new()
                    };
                calls.push(CallSite {
                    pc,
                    caller: format!("{start:#x}"),
                    target: target.address.map(|addr| format!("{addr:#x}")),
                    target_name: target.name,
                    args: previous.map(|call| call.args.clone()).unwrap_or_default(),
                    tail: target.kind.starts_with("tail_"),
                    input_candidates,
                    evidence: CallEvidence {
                        kind: target.kind.to_string(),
                        target_status: target_status.to_string(),
                        target_basis: if target.kind == "syscall" {
                            target.syscall.map(|_| "syscall_number_register")
                        } else if direct_target(insn).is_some() {
                            Some("relative_instruction_operand")
                        } else if target.slot.is_some() {
                            Some("captured_pointer_or_import_slot")
                        } else {
                            target.address.map(|_| "tracked_indirect_operand")
                        }
                        .map(str::to_string),
                        target_slot: target.slot.map(|addr| format!("{addr:#x}")),
                        arg_status: arg_status.to_string(),
                        signature_basis: contract.as_ref().map(|s| s.basis.to_string()),
                        arguments,
                        reachability: if !stable {
                            "budget_exhausted"
                        } else if state.is_some() {
                            "reachable_in_recovered_graph"
                        } else {
                            "unresolved"
                        }
                        .to_string(),
                    },
                });
            }
            if let Some(state) = &mut state {
                transfer(
                    state,
                    insn,
                    &mut info,
                    dialect,
                    contract.as_ref(),
                    preserve_stack,
                );
            }
        }
    }
    let targets_by_pc: HashMap<_, _> = calls
        .iter()
        .filter_map(|call| {
            if matches!(
                call.evidence.target_status.as_str(),
                "resolved_name" | "resolved_slot_name"
            ) {
                call.target_name
                    .as_ref()
                    .map(|name| (call.pc.clone(), name.clone()))
            } else {
                None
            }
        })
        .collect();
    for arg in calls.iter_mut().flat_map(|call| {
        call.evidence
            .arguments
            .iter_mut()
            .chain(&mut call.input_candidates)
    }) {
        if let Some(source) = arg
            .source
            .as_mut()
            .filter(|source| source.kind == "call_return")
        {
            source.name = source
                .pc
                .as_ref()
                .and_then(|pc| targets_by_pc.get(pc))
                .cloned();
            if let Some(producer_width) = source.pc.as_ref().and_then(|pc| producer_widths.get(pc))
            {
                arg.whole_return = arg.width_bits.is_some_and(|width| width >= *producer_width);
            }
        }
    }
    calls
}
