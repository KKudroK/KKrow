//! Bounded may-effects for direct calls with a caller stack result buffer.
use super::reg;
use crate::code_recon::CodeReport;
use iced_x86::{
    Decoder, DecoderOptions, FlowControl, Instruction, InstructionInfoFactory, Mnemonic, OpAccess,
    OpKind, Register,
};
use rrudrok_core::{elf_core::ElfCore, elf_image::ElfAnalysisContext};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

const MAX_CALLEE_BYTES: usize = 24 * 1024;
const MAX_CALLEE_STEPS: usize = 24_000;
const MAX_DISTINCT_CALLEES: usize = 12;
const VOLATILE: [usize; 9] = [0, 1, 2, 6, 7, 8, 9, 10, 11];

#[derive(Clone, Debug, Serialize)]
pub struct BufferWrite {
    pub pc: u64,
    pub offset: i64,
    pub bytes: usize,
    pub immediate: Option<u64>,
    pub operation: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct CallEffect {
    pub call_pc: u64,
    pub callee: u64,
    pub result_stack_offset_from_call_rsp: i64,
    pub result_reads: Vec<ResultRead>,
    pub possible_writes: Vec<BufferWrite>,
    pub returns_result_pointer_on_observed_paths: usize,
    pub observed_normal_returns: usize,
    pub stack_balanced_at_observed_returns: bool,
    pub unresolved_control_transfers: usize,
    pub budget_reached: bool,
    pub preserved_registers_on_observed_normal_returns: Vec<usize>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ResultRead {
    pub pc: u64,
    pub offset: i64,
    pub bytes: usize,
    pub compared_immediate: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Value {
    EntryRegister(usize),
    Result(i64),
    Stack(i64),
    Immediate(u64),
}

impl Value {
    fn shift(self, offset: i64) -> Option<Self> {
        match self {
            Self::EntryRegister(_) => None,
            Self::Result(old) => old.checked_add(offset).map(Self::Result),
            Self::Stack(old) => old.checked_add(offset).map(Self::Stack),
            Self::Immediate(old) => Some(Self::Immediate(old.wrapping_add_signed(offset))),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct State {
    regs: [Option<Value>; 16],
    spills: BTreeMap<i64, Value>,
}

impl State {
    fn entry() -> Self {
        let mut state = Self::default();
        for index in 0..16 {
            state.regs[index] = Some(Value::EntryRegister(index));
        }
        state.regs[4] = Some(Value::Stack(0));
        state.regs[7] = Some(Value::Result(0));
        state
    }

    fn merge(&mut self, incoming: &Self) -> bool {
        let mut changed = false;
        for (place, other) in self.regs.iter_mut().zip(incoming.regs) {
            if place.is_some() && *place != other {
                *place = None;
                changed = true;
            }
        }
        let before = self.spills.len();
        self.spills
            .retain(|offset, value| incoming.spills.get(offset) == Some(value));
        changed || before != self.spills.len()
    }

    fn get(&self, register: Register) -> Option<Value> {
        let (index, width, _) = reg(register).ok()?;
        match self.regs[index]? {
            value if width == 64 => Some(value),
            Value::Immediate(value) if width == 32 => Some(Value::Immediate(value & 0xffff_ffff)),
            _ => None,
        }
    }

    fn address(&self, inst: &Instruction) -> Option<Value> {
        if inst.memory_index() != Register::None {
            return None;
        }
        self.get(inst.memory_base())?
            .shift(inst.memory_displacement64() as i64)
    }

    fn operand(&self, inst: &Instruction, n: u32) -> Option<Value> {
        match inst.op_kind(n) {
            OpKind::Register => self.get(inst.op_register(n)),
            OpKind::Memory if inst.memory_size().size() == 8 => match self.address(inst)? {
                Value::Stack(slot) => self.spills.get(&slot).copied(),
                _ => None,
            },
            OpKind::Immediate8
            | OpKind::Immediate16
            | OpKind::Immediate32
            | OpKind::Immediate64
            | OpKind::Immediate8to16
            | OpKind::Immediate8to32
            | OpKind::Immediate8to64
            | OpKind::Immediate32to64 => Some(Value::Immediate(inst.immediate(n))),
            _ => None,
        }
    }

    fn stack_store(&mut self, slot: i64, width: usize, value: Option<Value>) {
        self.spills
            .retain(|offset, _| *offset + 8 <= slot || *offset >= slot + width as i64);
        if let Some(value) = value.filter(|_| width == 8 && self.spills.len() < 128) {
            self.spills.insert(slot, value);
        }
    }

    fn step(&mut self, inst: &Instruction, factory: &mut InstructionInfoFactory) {
        if matches!(
            inst.flow_control(),
            FlowControl::Call | FlowControl::IndirectCall
        ) {
            // Model only the normal continuation using the x86-64 register convention.
            for index in VOLATILE {
                self.regs[index] = None;
            }
            return;
        }
        let source = self.operand(inst, 1);
        let destination = self.address(inst);
        let old_rsp = self.regs[4];
        let pop = match (inst.mnemonic(), old_rsp) {
            (Mnemonic::Pop, Some(Value::Stack(offset))) => self.spills.get(&offset).copied(),
            _ => None,
        };
        let info = factory.info(inst);
        let writes = |access| {
            matches!(
                access,
                OpAccess::Write
                    | OpAccess::CondWrite
                    | OpAccess::ReadWrite
                    | OpAccess::ReadCondWrite
            )
        };
        let old_destination = self.get(inst.op0_register());
        for used in info.used_registers() {
            if writes(used.access()) {
                if let Ok((index, _, _)) = reg(used.register()) {
                    self.regs[index] = None;
                }
            }
        }
        if inst.op0_kind() == OpKind::Memory
            && info.used_memory().iter().any(|m| writes(m.access()))
        {
            if let Some(Value::Stack(slot)) = destination {
                let value = if inst.mnemonic() == Mnemonic::Mov {
                    source
                } else {
                    None
                };
                self.stack_store(slot, inst.memory_size().size(), value);
            }
        }
        if matches!(inst.mnemonic(), Mnemonic::Push | Mnemonic::Pop) {
            let updated = old_rsp.and_then(|old| old.shift(inst.stack_pointer_increment() as i64));
            self.regs[4] = updated;
            if inst.mnemonic() == Mnemonic::Push {
                if let Some(Value::Stack(slot)) = updated {
                    self.stack_store(slot, 8, old_destination);
                }
            }
        }
        if inst.op0_kind() != OpKind::Register {
            return;
        }
        if let Ok((index, width, _)) = reg(inst.op0_register()) {
            let value = match inst.mnemonic() {
                Mnemonic::Mov => source,
                Mnemonic::Lea => destination,
                Mnemonic::Pop => pop,
                Mnemonic::Add | Mnemonic::Sub => match (old_destination, source) {
                    (Some(old), Some(Value::Immediate(n))) => {
                        old.shift(if inst.mnemonic() == Mnemonic::Add {
                            n as i64
                        } else {
                            (n as i64).wrapping_neg()
                        })
                    }
                    _ => None,
                },
                Mnemonic::And
                    if index == 4
                        && matches!(old_destination, Some(Value::Stack(_)))
                        && matches!(source, Some(Value::Immediate(n)) if (16..=4096).contains(&n.wrapping_neg())
                        && n.wrapping_neg().is_power_of_two()) =>
                {
                    // Distinct anchor for an aligned frame. RBP still uses the entry anchor.
                    // Only equal anchors may be joined or substituted at a call site.
                    Some(Value::Stack(
                        -0x100_0000 - (inst.ip() & 0xffff) as i64 * 0x10000,
                    ))
                }
                _ => return,
            };
            self.regs[index] = match (width, value) {
                (64, v) => v,
                (32, Some(Value::Immediate(v))) => Some(Value::Immediate(v & 0xffff_ffff)),
                _ => None,
            };
        }
    }
}

fn read_memcpy(ctx: &ElfAnalysisContext, inst: &Instruction) -> bool {
    matches!(inst.flow_control(), FlowControl::IndirectCall)
        && inst.is_ip_rel_memory_operand()
        && ctx
            .got_slots
            .get(&inst.ip_rel_memory_address())
            .is_some_and(|name| name == "memcpy" || name.starts_with("memcpy@"))
}

fn decode(core: &ElfCore, start: u64, end: u64) -> Option<Vec<Instruction>> {
    let size = usize::try_from(end.checked_sub(start)?).ok()?;
    if size == 0 || size > MAX_CALLEE_BYTES {
        return None;
    }
    let data = core.read_virt(start, size)?;
    let insns: Vec<_> = Decoder::with_ip(64, &data, start, DecoderOptions::NONE)
        .into_iter()
        .collect();
    (!insns.iter().any(Instruction::is_invalid) && insns.last()?.next_ip() == end).then_some(insns)
}

#[derive(Default)]
struct Summary {
    writes: Vec<BufferWrite>,
    pointer_returns: usize,
    returns: usize,
    balanced_returns: usize,
    unresolved_transfers: usize,
    budget_reached: bool,
    preserved: Option<BTreeSet<usize>>,
}

fn summarize(ctx: &ElfAnalysisContext, program: &[Instruction]) -> Summary {
    let index: HashMap<_, _> = program
        .iter()
        .enumerate()
        .map(|(n, i)| (i.ip(), n))
        .collect();
    let mut states = vec![None; program.len()];
    states[0] = Some(State::entry());
    let mut queue = VecDeque::from([0]);
    let mut info = InstructionInfoFactory::new();
    let mut steps = 0;
    while let Some(n) = queue.pop_front() {
        if steps >= MAX_CALLEE_STEPS {
            return Summary {
                budget_reached: true,
                ..Summary::default()
            };
        }
        steps += 1;
        let inst = &program[n];
        let mut state = states[n].as_ref().unwrap().clone();
        let copy_result = read_memcpy(ctx, inst).then_some(state.regs[7]).flatten();
        state.step(inst, &mut info);
        if let Some(value) = copy_result {
            state.regs[0] = Some(value);
        }
        let next = match inst.flow_control() {
            FlowControl::ConditionalBranch => {
                [Some(inst.near_branch_target()), Some(inst.next_ip())]
            }
            FlowControl::UnconditionalBranch => [Some(inst.near_branch_target()), None],
            FlowControl::Next | FlowControl::Call | FlowControl::IndirectCall => {
                [Some(inst.next_ip()), None]
            }
            _ => [None; 2],
        };
        for successor in next
            .into_iter()
            .flatten()
            .filter_map(|pc| index.get(&pc).copied())
        {
            let changed = if let Some(old) = states[successor].as_mut() {
                old.merge(&state)
            } else {
                states[successor] = Some(state.clone());
                true
            };
            if changed {
                queue.push_back(successor);
            }
        }
    }
    let mut summary = Summary::default();
    for (inst, state) in program.iter().zip(states) {
        let Some(state) = state else { continue };
        if inst.mnemonic() == Mnemonic::Ret {
            summary.returns += 1;
            summary.balanced_returns += usize::from(state.regs[4] == Some(Value::Stack(0)));
            summary.pointer_returns += usize::from(state.regs[0] == Some(Value::Result(0)));
            let preserved: BTreeSet<_> = (0..16)
                .filter(|&index| state.regs[index] == Some(Value::EntryRegister(index)))
                .collect();
            if let Some(common) = &mut summary.preserved {
                common.retain(|index| preserved.contains(index));
            } else {
                summary.preserved = Some(preserved);
            }
        }
        if matches!(
            inst.flow_control(),
            FlowControl::IndirectBranch | FlowControl::Exception
        ) || (matches!(
            inst.flow_control(),
            FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch
        ) && !index.contains_key(&inst.near_branch_target()))
        {
            summary.unresolved_transfers += 1;
        }
        if read_memcpy(ctx, inst) {
            if let (Some(Value::Result(offset)), Some(Value::Immediate(bytes))) =
                (state.regs[7], state.regs[2])
            {
                if (1..=4096).contains(&bytes) && (0..4096).contains(&offset) {
                    summary.writes.push(BufferWrite {
                        pc: inst.ip(),
                        offset,
                        bytes: bytes as usize,
                        immediate: None,
                        operation: "memcpy",
                    });
                }
            }
        }
        if inst.op0_kind() != OpKind::Memory {
            continue;
        }
        let Some(Value::Result(offset)) = state.address(inst) else {
            continue;
        };
        let size = inst.memory_size().size();
        let writes_dest = matches!(
            info.info(inst).op0_access(),
            OpAccess::Write | OpAccess::ReadWrite | OpAccess::CondWrite | OpAccess::ReadCondWrite
        );
        if !writes_dest || !(0..4096).contains(&offset) || size == 0 {
            continue;
        }
        summary.writes.push(BufferWrite {
            pc: inst.ip(),
            offset,
            bytes: size,
            operation: "store",
            immediate: match (inst.mnemonic(), state.operand(inst, 1)) {
                (Mnemonic::Mov, Some(Value::Immediate(value))) => Some(value),
                _ => None,
            },
        });
    }
    summary
}

fn result_reads(caller: &[Instruction], result: i64, rsp: i64) -> Vec<ResultRead> {
    // Recognize immediate continuation loads/comparisons from the caller frame.
    caller
        .iter()
        .take(12)
        .take_while(|i| i.flow_control() == FlowControl::Next)
        .filter_map(|i| {
            let memory_source = i.op1_kind() == OpKind::Memory
                || (i.mnemonic() == Mnemonic::Cmp && i.op0_kind() == OpKind::Memory);
            if !memory_source
                || i.memory_base() != Register::RSP
                || i.memory_index() != Register::None
            {
                return None;
            }
            let offset = rsp
                .checked_add(i.memory_displacement64() as i64)?
                .checked_sub(result)?;
            if !(0..128).contains(&offset) {
                return None;
            }
            let compared_immediate = match (i.mnemonic(), State::default().operand(i, 1)) {
                (Mnemonic::Cmp, Some(Value::Immediate(v))) => Some(v),
                _ => None,
            };
            Some(ResultRead {
                pc: i.ip(),
                offset,
                bytes: i.memory_size().size(),
                compared_immediate,
            })
        })
        .collect()
}

pub(crate) fn augment(
    core: &ElfCore,
    ctx: &ElfAnalysisContext,
    code: &mut CodeReport,
    seeds: &[u64],
) {
    let mut seen = BTreeSet::new();
    // The outer frames include language entry points and keep this pass small.
    let selected: Vec<_> = seeds
        .iter()
        .rev()
        .filter_map(|pc| {
            code.functions
                .iter()
                .position(|f| f.start <= *pc && *pc < f.end && f.rust_view.is_some())
        })
        .filter(|n| seen.insert(*n))
        .take(16)
        .collect();
    let mut cache = HashMap::new();
    let mut info = InstructionInfoFactory::new();
    for n in selected {
        let function = &mut code.functions[n];
        let Some(program) = decode(core, function.start, function.end) else {
            continue;
        };
        let mut state = State::entry();
        let mut effects = Vec::new();
        for (position, inst) in program.iter().enumerate().take(120) {
            let flow = inst.flow_control();
            if !matches!(
                flow,
                FlowControl::Next | FlowControl::Call | FlowControl::IndirectCall
            ) {
                break;
            }
            if flow == FlowControl::Call && inst.op0_kind() == OpKind::NearBranch64 {
                if let (Some(Value::Stack(result)), Some(Value::Stack(rsp))) =
                    (state.regs[7], state.regs[4])
                {
                    let target = inst.near_branch_target();
                    let reads = result_reads(&program[position + 1..], result, rsp);
                    // The first call can write the parse result that is passed to a second call.
                    let forwarded = program[position + 1..].iter().take(5).any(|i| {
                        i.mnemonic() == Mnemonic::Mov
                            && i.op0_register() == Register::RSI
                            && state.operand(i, 1) == Some(Value::Stack(result))
                    });
                    if !reads.is_empty() || forwarded {
                        if !cache.contains_key(&target) && cache.len() < MAX_DISTINCT_CALLEES {
                            let summary = ctx
                                .functions
                                .iter()
                                .find(|f| {
                                    f.0 == target
                                        && function.module_path.as_deref() == Some(f.3.as_str())
                                })
                                .and_then(|(_, end, _, _)| decode(core, target, *end))
                                .map(|callee| summarize(ctx, &callee));
                            cache.insert(target, summary);
                        }
                        if let Some(Some(summary)) = cache.get(&target) {
                            if !summary.writes.is_empty() {
                                effects.push(CallEffect {
                                    call_pc: inst.ip(),
                                    callee: target,
                                    result_stack_offset_from_call_rsp: result - rsp,
                                    result_reads: reads,
                                    possible_writes: summary.writes.clone(),
                                    returns_result_pointer_on_observed_paths: summary
                                        .pointer_returns,
                                    observed_normal_returns: summary.returns,
                                    stack_balanced_at_observed_returns: summary.returns > 0
                                        && summary.returns == summary.balanced_returns,
                                    unresolved_control_transfers: summary.unresolved_transfers,
                                    budget_reached: summary.budget_reached,
                                    preserved_registers_on_observed_normal_returns: summary
                                        .preserved
                                        .iter()
                                        .flatten()
                                        .copied()
                                        .collect(),
                                });
                            }
                        }
                    }
                }
            }
            state.step(inst, &mut info);
        }
        if !effects.is_empty() {
            function.rust_view = Some(super::uncertain::render_with_effects(
                function.start,
                function.end,
                &program,
                function.complete,
                effects,
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn analyze(bytes: &[u8]) -> Summary {
        let ctx = ElfAnalysisContext {
            images: Vec::new(),
            symbols_by_addr: BTreeMap::new(),
            got_slots: HashMap::new(),
            functions: Vec::new(),
            object_symbols: Vec::new(),
            dwarf_index: None,
        };
        let code: Vec<_> = Decoder::with_ip(64, bytes, 0x1000, DecoderOptions::NONE)
            .into_iter()
            .collect();
        summarize(&ctx, &code)
    }

    #[test]
    fn branch_result_stores_are_possibilities_not_a_selected_return_value() {
        // test esi,esi; je alternative; mov byte [rdi],0; ret;
        // alternative: mov byte [rdi],1; ret
        let result = analyze(&[0x85, 0xf6, 0x74, 4, 0xc6, 7, 0, 0xc3, 0xc6, 7, 1, 0xc3]);
        assert_eq!(result.returns, 2);
        assert_eq!(result.balanced_returns, 2);
        assert_eq!(
            result
                .writes
                .iter()
                .filter_map(|w| w.immediate)
                .collect::<BTreeSet<_>>(),
            BTreeSet::from([0, 1])
        );
        assert_eq!(result.pointer_returns, 0);
    }

    #[test]
    fn nested_call_invalidates_volatile_return_data() {
        // push rbx; mov rbx,rdi; mov eax,7; call unknown;
        // mov [rbx],eax; mov rax,rbx; pop rbx; ret
        let result = analyze(&[
            0x53, 0x48, 0x89, 0xfb, 0xb8, 7, 0, 0, 0, 0xe8, 0, 0, 0, 0, 0x89, 3, 0x48, 0x89, 0xd8,
            0x5b, 0xc3,
        ]);
        assert_eq!(result.writes.len(), 1);
        assert_eq!(result.writes[0].immediate, None);
        assert_eq!(result.writes[0].offset, 0);
        assert_eq!(result.pointer_returns, 1);
        assert_eq!(result.balanced_returns, 1);
    }
}
