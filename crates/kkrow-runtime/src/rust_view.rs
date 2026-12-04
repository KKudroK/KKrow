//! Rust-syntax view of bounded x86-64 instruction behavior, not a source/ABI recovery.
//! Separate from the expression lifter: register widths and CFG state stay explicit.
use iced_x86::{FlowControl, Formatter, Instruction, IntelFormatter, Mnemonic, OpKind, Register};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
pub(crate) mod call_effects;
mod uncertain;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RustView {
    pub text: String,
    pub mode: String,
    pub line_map: Vec<serde_json::Value>,
    pub complete: bool,
    pub issues: Vec<String>,
    pub modeled_instructions: usize,
    pub total_instructions: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub call_effects: Vec<serde_json::Value>,
}

fn reg(r: Register) -> Result<(usize, usize, usize), String> {
    use Register::*;
    let index = match r.full_register() {
        RAX => 0,
        RCX => 1,
        RDX => 2,
        RBX => 3,
        RSP => 4,
        RBP => 5,
        RSI => 6,
        RDI => 7,
        R8 => 8,
        R9 => 9,
        R10 => 10,
        R11 => 11,
        R12 => 12,
        R13 => 13,
        R14 => 14,
        R15 => 15,
        _ => return Err(format!("unsupported register {r:?}")),
    };
    Ok((
        index,
        r.size() * 8,
        if matches!(r, AH | CH | DH | BH) { 8 } else { 0 },
    ))
}

fn read_reg(r: Register) -> Result<String, String> {
    let (i, bits, shift) = reg(r)?;
    Ok(format!("((r[{i}] >> {shift}) as u{bits})"))
}

fn address(i: &Instruction) -> Result<String, String> {
    if matches!(i.memory_segment(), Register::FS | Register::GS) {
        return Err("segment-relative memory requires the captured segment base".into());
    }
    if i.is_ip_rel_memory_operand() {
        return Ok(format!("0x{:x}u64", i.ip_rel_memory_address()));
    }
    let base = i.memory_base();
    let index = i.memory_index();
    let b = if base == Register::None {
        "0u64".into()
    } else {
        format!("({} as u64)", read_reg(base)?)
    };
    let n = if index == Register::None {
        "0u64".into()
    } else {
        format!("({} as u64)", read_reg(index)?)
    };
    let result = format!(
        "{b}.wrapping_add({n}.wrapping_mul({}u64)).wrapping_add(0x{:x}u64)",
        i.memory_index_scale(),
        i.memory_displacement64()
    );
    let addr32 = (base != Register::None && base.size() == 4)
        || (index != Register::None && index.size() == 4);
    Ok(if addr32 {
        format!("({result} as u32 as u64)")
    } else {
        result
    })
}

fn width(i: &Instruction, op: u32) -> Result<usize, String> {
    let bits = match i.op_kind(op) {
        OpKind::Register => reg(i.op_register(op))?.1,
        OpKind::Memory => i.memory_size().size() * 8,
        _ => return Err("unsupported destination kind".into()),
    };
    if matches!(bits, 8 | 16 | 32 | 64) {
        Ok(bits)
    } else {
        Err(format!("unsupported operand width {bits}"))
    }
}

fn read(i: &Instruction, op: u32, bits: usize) -> Result<String, String> {
    Ok(match i.op_kind(op) {
        OpKind::Register => read_reg(i.op_register(op))?,
        OpKind::Memory => {
            let n = width(i, op)?;
            format!(
                "unsafe {{ ({} as *const u{n}).read_unaligned() }}",
                address(i)?
            )
        }
        OpKind::Immediate8 => format!("0x{:x}u{bits}", i.immediate8()),
        OpKind::Immediate16 => format!("0x{:x}u{bits}", i.immediate16()),
        OpKind::Immediate32 => format!("0x{:x}u{bits}", i.immediate32()),
        OpKind::Immediate64 => format!("0x{:x}u64", i.immediate64()),
        OpKind::Immediate8to16 => format!("{}u16", i.immediate8to16() as u16),
        OpKind::Immediate8to32 => format!("{}u32", i.immediate8to32() as u32),
        OpKind::Immediate8to64 => format!("{}u64", i.immediate8to64() as u64),
        OpKind::Immediate32to64 => format!("{}u64", i.immediate32to64() as u64),
        _ => return Err(format!("unsupported operand {:?}", i.op_kind(op))),
    })
}

fn write_reg(r: Register, value: &str) -> Result<String, String> {
    let (index, bits, shift) = reg(r)?;
    Ok(if bits >= 32 {
        format!("r[{index}] = ({value}) as u{bits} as u64;")
    } else {
        let mask = ((1u64 << bits) - 1) << shift;
        format!("r[{index}] = (r[{index}] & !0x{mask:x}u64) | ((({value}) as u{bits} as u64) << {shift});")
    })
}

fn write(i: &Instruction, op: u32, value: &str) -> Result<String, String> {
    match i.op_kind(op) {
        OpKind::Register => write_reg(i.op_register(op), value),
        OpKind::Memory => {
            let bits = width(i, op)?;
            Ok(format!(
                "unsafe {{ ({} as *mut u{bits}).write_unaligned(({value}) as u{bits}); }}",
                address(i)?
            ))
        }
        _ => Err("unsupported write destination".into()),
    }
}

fn condition(m: Mnemonic) -> Option<&'static str> {
    use Mnemonic::*;
    Some(match m {
        Je | Cmove | Sete => "zf",
        Jne | Cmovne | Setne => "!zf",
        Jb | Cmovb | Setb => "cf",
        Jae | Cmovae | Setae => "!cf",
        Jbe | Cmovbe | Setbe => "cf || zf",
        Ja | Cmova | Seta => "!cf && !zf",
        Jl | Cmovl | Setl => "sf != of",
        Jge | Cmovge | Setge => "sf == of",
        Jle | Cmovle | Setle => "zf || sf != of",
        Jg | Cmovg | Setg => "!zf && sf == of",
        Js | Cmovs | Sets => "sf",
        Jns | Cmovns | Setns => "!sf",
        Jo | Cmovo | Seto => "of",
        Jno | Cmovno | Setno => "!of",
        Jp | Cmovp | Setp => "pf",
        Jnp | Cmovnp | Setnp => "!pf",
        _ => return None,
    })
}

fn lift(i: &Instruction) -> Result<Vec<String>, String> {
    use Mnemonic::*;
    if i.has_lock_prefix() || i.has_rep_prefix() || i.has_repne_prefix() {
        // NOP/ENDBR are handled below, including PAUSE's F3 encoding.
        if !matches!(i.mnemonic(), Nop | Endbr64 | Pause) {
            return Err("atomic/repeated instruction semantics not modeled".into());
        }
    }
    let mut out = Vec::new();
    if let Some(cond) = condition(i.mnemonic()) {
        out.push(format!(
            "if !flags_valid {{ todo!(\"unresolved flags at {:#x}\"); }}",
            i.ip()
        ));
        if i.op_count() == 2 {
            let bits = width(i, 0)?;
            out.push(format!("let value = ({}) as u{bits};", read(i, 1, bits)?));
            out.push(format!("if {cond} {{ {} }}", write(i, 0, "value")?));
        } else {
            out.push(format!("let value = ({cond}) as u8;"));
            out.push(write(i, 0, "value")?);
        }
        return Ok(out);
    }
    match i.mnemonic() {
        Nop | Endbr64 | Pause => {}
        Mov | Movzx | Movsx | Movsxd => {
            let dst = width(i, 0)?;
            let value = read(i, 1, dst)?;
            let cast = if matches!(i.mnemonic(), Movsx | Movsxd) {
                let src = width(i, 1)?;
                format!("({value}) as i{src} as i{dst} as u{dst}")
            } else {
                format!("({value}) as u{dst}")
            };
            out.push(format!("let value = {cast};"));
            out.push(write(i, 0, "value")?);
        }
        Lea => {
            if i.op_kind(1) != OpKind::Memory {
                return Err("unexpected LEA operand".into());
            }
            out.push(format!("let value = {};", address(i)?));
            out.push(write(i, 0, "value")?);
        }
        Cmp | Test => {
            let bits = width(i, 0)?;
            out.push(format!("let left = ({}) as u{bits};", read(i, 0, bits)?));
            out.push(format!("let right = ({}) as u{bits};", read(i, 1, bits)?));
            if i.mnemonic() == Cmp {
                out.push("let value = left.wrapping_sub(right);".into());
                out.push("cf = left < right;".into());
                out.push(format!(
                    "of = ((left ^ right) & (left ^ value) & (1u{bits} << {})) != 0;",
                    bits - 1
                ));
            } else {
                out.push("let value = left & right;".into());
                out.push("cf = false; of = false;".into());
            }
            out.push("zf = value == 0;".into());
            out.push(format!("sf = (value as i{bits}) < 0;"));
            out.push("pf = (value as u8).count_ones() % 2 == 0; flags_valid = true;".into());
        }
        Add | Sub | And | Or | Xor | Imul | Inc | Dec | Neg | Not | Shl | Shr | Sar => {
            let bits = width(i, 0)?;
            let first = if i.mnemonic() == Imul && i.op_count() == 3 {
                1
            } else {
                0
            };
            if i.mnemonic() == Imul && i.op_count() < 2 {
                return Err("implicit multiply outputs not modeled".into());
            }
            out.push(format!(
                "let left = ({}) as u{bits};",
                read(i, first, bits)?
            ));
            if i.op_count() >= 2 {
                let second = if i.op_count() == 3 { 2 } else { 1 };
                out.push(format!(
                    "let right = ({}) as u{bits};",
                    read(i, second, bits)?
                ));
            }
            let expr = match i.mnemonic() {
                Add => "left.wrapping_add(right)".into(),
                Sub => "left.wrapping_sub(right)".into(),
                And => "left & right".into(),
                Or => "left | right".into(),
                Xor => "left ^ right".into(),
                Imul => "left.wrapping_mul(right)".into(),
                Inc => "left.wrapping_add(1)".into(),
                Dec => "left.wrapping_sub(1)".into(),
                Neg => "left.wrapping_neg()".into(),
                Not => "!left".into(),
                Shl | Shr | Sar => {
                    let mask = if bits == 64 { 63 } else { 31 };
                    let count = format!("((right as u32) & {mask})");
                    match i.mnemonic() {
                        Shl => format!("left.checked_shl({count}).unwrap_or(0)"),
                        Shr => format!("left.checked_shr({count}).unwrap_or(0)"),
                        _ => format!("((left as i{bits}).checked_shr({count}).unwrap_or(if (left as i{bits}) < 0 {{ -1 }} else {{ 0 }})) as u{bits}"),
                    }
                }
                _ => unreachable!(),
            };
            out.push(format!("let value = {expr};"));
            out.push(write(i, 0, "value")?);
            // Model flags only where defined; never reuse stale flags from a comparison.
            match i.mnemonic() {
                Add | Sub | And | Or | Xor | Inc | Dec | Neg => {
                    match i.mnemonic() {
                        Add => {
                            out.push("cf = value < left;".into());
                            out.push(format!(
                                "of = (!(left ^ right) & (left ^ value) & (1u{bits} << {})) != 0;",
                                bits - 1
                            ));
                        }
                        Sub => {
                            out.push("cf = left < right;".into());
                            out.push(format!(
                                "of = ((left ^ right) & (left ^ value) & (1u{bits} << {})) != 0;",
                                bits - 1
                            ));
                        }
                        Inc => out.push(format!("of = left == ((1u{bits} << {}) - 1);", bits - 1)),
                        Dec => out.push(format!("of = left == (1u{bits} << {});", bits - 1)),
                        Neg => {
                            out.push("cf = left != 0;".into());
                            out.push(format!("of = left == (1u{bits} << {});", bits - 1));
                        }
                        _ => out.push("cf = false; of = false;".into()),
                    }
                    out.push(format!("zf = value == 0; sf = (value as i{bits}) < 0; pf = (value as u8).count_ones() % 2 == 0;"));
                    // INC/DEC preserve CF, so all flags are known only if they were known before.
                    if !matches!(i.mnemonic(), Inc | Dec) {
                        out.push("flags_valid = true;".into());
                    }
                }
                Not => {}
                _ => {
                    if i.rflags_modified() != 0 {
                        out.push("flags_valid = false;".into());
                    }
                }
            }
        }
        Push => {
            // This view models the ordinary 64-bit stack operation only.
            if i.stack_pointer_increment() != -8 {
                return Err("non-64-bit push".into());
            }
            out.push(format!("let value = ({}) as u64;", read(i, 0, 64)?));
            out.push("r[4] = r[4].wrapping_sub(8);".into());
            out.push("unsafe { (r[4] as *mut u64).write_unaligned(value); }".into());
        }
        Pop => {
            if i.stack_pointer_increment() != 8 || i.op_kind(0) != OpKind::Register {
                return Err("unsupported POP destination/width".into());
            }
            out.push("let value = unsafe { (r[4] as *const u64).read_unaligned() };".into());
            out.push("r[4] = r[4].wrapping_add(8);".into());
            out.push(write(i, 0, "value")?);
        }
        Leave => {
            if i.code() != iced_x86::Code::Leaveq {
                return Err("non-64-bit LEAVE".into());
            }
            out.push("r[4] = r[5];".into());
            out.push("r[5] = unsafe { (r[4] as *const u64).read_unaligned() };".into());
            out.push("r[4] = r[4].wrapping_add(8);".into());
        }
        _ => return Err(format!("unsupported instruction {:?}", i.mnemonic())),
    }
    Ok(out)
}

// Definite flag availability at joins: a condition is known only when every
// reachable incoming path supplies modeled flags. Calls have no modeled successor.
fn known_flags(insns: &[Instruction], start: u64) -> BTreeSet<u64> {
    let indices: BTreeMap<u64, usize> =
        insns.iter().enumerate().map(|(n, i)| (i.ip(), n)).collect();
    let mut state = vec![None; insns.len()];
    let mut queue = VecDeque::new();
    if let Some(&n) = indices.get(&start) {
        state[n] = Some(false);
        queue.push_back(n);
    }
    while let Some(n) = queue.pop_front() {
        let i = &insns[n];
        let before = state[n].unwrap();
        let after = match i.mnemonic() {
            Mnemonic::Cmp
            | Mnemonic::Test
            | Mnemonic::Add
            | Mnemonic::Sub
            | Mnemonic::And
            | Mnemonic::Or
            | Mnemonic::Xor
            | Mnemonic::Neg => true,
            Mnemonic::Inc | Mnemonic::Dec => before,
            _ if i.rflags_modified() != 0 => false,
            _ => before,
        };
        let edges = match i.flow_control() {
            FlowControl::Next => vec![i.next_ip()],
            FlowControl::ConditionalBranch => vec![i.next_ip(), i.near_branch_target()],
            FlowControl::UnconditionalBranch => vec![i.near_branch_target()],
            _ => Vec::new(),
        };
        for pc in edges {
            if let Some(&next) = indices.get(&pc) {
                let merged = Some(state[next].map_or(after, |old| old && after));
                if merged != state[next] {
                    state[next] = merged;
                    queue.push_back(next);
                }
            }
        }
    }
    insns
        .iter()
        .enumerate()
        .filter_map(|(n, i)| (state[n] == Some(true)).then_some(i.ip()))
        .collect()
}

// Restructure only our own typed block emitter, never arbitrary source strings.
// Duplicating acyclic joins is bounded; cycles retain the finite state machine.
fn structured_body(lines: &[String], start: u64) -> Option<Vec<String>> {
    let mut blocks = BTreeMap::<u64, Vec<String>>::new();
    let mut current = None;
    for line in lines {
        if let Some(label) = line
            .strip_prefix("            0x")
            .and_then(|s| s.strip_suffix(" => {"))
        {
            current = Some(u64::from_str_radix(label, 16).ok()?);
            blocks.entry(current?).or_default();
        } else if line == "            }" {
            current = None;
        } else if let Some(pc) = current {
            blocks
                .get_mut(&pc)?
                .push(line.strip_prefix("                ")?.to_string());
        }
    }
    fn walk(
        pc: u64,
        blocks: &BTreeMap<u64, Vec<String>>,
        path: &mut BTreeSet<u64>,
        depth: usize,
        budget: &mut usize,
        out: &mut Vec<String>,
    ) -> Option<()> {
        if depth > 32 || !path.insert(pc) {
            return None;
        }
        let indent = "    ".repeat(depth + 1);
        let rows = blocks.get(&pc)?;
        for line in rows {
            if *budget == 0 {
                return None;
            }
            *budget -= 1;
            if let Some(branch) = line.strip_prefix("block = if ") {
                let (cond, tail) = branch.split_once(" { 0x")?;
                let (yes, tail) = tail.split_once(" } else { 0x")?;
                let no = tail.strip_suffix(" };")?;
                out.push(format!("{indent}if {cond} {{"));
                walk(
                    u64::from_str_radix(yes, 16).ok()?,
                    blocks,
                    path,
                    depth + 1,
                    budget,
                    out,
                )?;
                out.push(format!("{indent}}} else {{"));
                walk(
                    u64::from_str_radix(no, 16).ok()?,
                    blocks,
                    path,
                    depth + 1,
                    budget,
                    out,
                )?;
                out.push(format!("{indent}}}"));
                path.remove(&pc);
                return Some(());
            }
            if let Some(next) = line
                .strip_prefix("block = 0x")
                .and_then(|s| s.strip_suffix("; continue;"))
            {
                walk(
                    u64::from_str_radix(next, 16).ok()?,
                    blocks,
                    path,
                    depth + 1,
                    budget,
                    out,
                )?;
                path.remove(&pc);
                return Some(());
            }
            out.push(format!("{indent}{line}"));
            if line.starts_with("return ") || line.starts_with("todo!(") {
                path.remove(&pc);
                return Some(());
            }
        }
        None
    }
    let mut body = Vec::new();
    walk(
        start,
        &blocks,
        &mut BTreeSet::new(),
        0,
        &mut (lines.len() * 2).min(20_000),
        &mut body,
    )?;
    let loop_line = lines.iter().position(|l| l == "    loop {")?;
    let mut result: Vec<_> = lines[..loop_line]
        .iter()
        .filter(|l| !l.starts_with("    let mut block ="))
        .cloned()
        .collect();
    result.extend(body);
    result.push("}".into());
    Some(result)
}

fn named_registers(lines: Vec<String>) -> Vec<String> {
    let names = [
        "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12",
        "r13", "r14", "r15",
    ];
    let used: Vec<_> = names
        .iter()
        .enumerate()
        .map(|(i, name)| (i, name, format!("r[{i}]")))
        .filter(|(_, _, token)| lines.iter().any(|l| l.contains(token)))
        .collect();
    let mut result = Vec::new();
    for mut line in lines {
        let header = line.starts_with("pub unsafe fn ");
        let returning = line.trim_start().starts_with("return ");
        if returning {
            let indent = &line[..line.len() - line.trim_start().len()];
            for (i, name, _) in &used {
                result.push(format!("{indent}r[{i}] = {name};"));
            }
        }
        for (_, name, token) in &used {
            if line.contains(token) {
                line = line.replace(token, name);
            }
        }
        result.push(line);
        if header {
            for (i, name, _) in &used {
                result.push(format!("    let mut {name} = r[{i}];"));
            }
        }
    }
    result
}

pub fn render(start: u64, end: u64, insns: &[Instruction], source_complete: bool) -> RustView {
    if insns.iter().any(|i| {
        matches!(
            i.flow_control(),
            FlowControl::Call | FlowControl::IndirectCall
        )
    }) {
        return uncertain::render(start, end, insns, source_complete);
    }
    let mut issues = Vec::new();
    if !source_complete {
        issues.push("instruction bytes or decoding are incomplete".into());
    }
    let pcs: BTreeSet<u64> = insns.iter().map(Instruction::ip).collect();
    let flags_known = known_flags(insns, start);
    let mut starts = BTreeSet::from([start]);
    for i in insns {
        if matches!(
            i.flow_control(),
            FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch
        ) && pcs.contains(&i.near_branch_target())
        {
            starts.insert(i.near_branch_target());
        }
        if i.flow_control() != FlowControl::Next && pcs.contains(&i.next_ip()) {
            starts.insert(i.next_ip());
        }
    }
    let mut text = vec![
        "// Reconstructed register/memory behavior, not original Rust source or a recovered ABI.".into(),
        "// r: RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI, R8..R15. Return value: exit RAX.".into(),
        "// Review only: dump addresses are not valid in the process running this source.".into(),
        "// Unresolved calls, incoming flags and unsupported effects stop with todo!.".into(),
        "#[allow(unused_variables, unused_assignments, unused_mut, unused_parens, unreachable_code)]".into(),
        format!("pub unsafe fn reconstructed_{start:x}(r: &mut [u64; 16]) -> u64 {{"),
        format!("    let mut block = 0x{start:x}u64;"),
        "    let (mut cf, mut zf, mut sf, mut of, mut pf) = (false, false, false, false, false);".into(),
        "    let mut flags_valid = false;".into(),
        "    loop {".into(), "        match block {".into(),
    ];
    let mut line_map = Vec::new();
    let mut modeled = 0;
    let mut formatter = IntelFormatter::new();
    let mut open = false;
    let mut terminated = false;
    for i in insns {
        if starts.contains(&i.ip()) {
            if open {
                if !terminated {
                    text.push(format!("                block = 0x{:x}; continue;", i.ip()));
                }
                text.push("            }".into());
            }
            text.push(format!("            0x{:x} => {{", i.ip()));
            open = true;
            terminated = false;
        }
        let mut asm = String::new();
        formatter.format(i, &mut asm);
        text.push(format!("                // {:#x}: {asm}", i.ip()));
        line_map.push(serde_json::json!({"line":text.len(),"pcs":[format!("{:#x}",i.ip())]}));
        if condition(i.mnemonic()).is_some() && !flags_known.contains(&i.ip()) {
            issues.push(format!("{:#x}: condition requires modeled flags on its path; incoming or undefined flags stop explicitly",i.ip()));
        }
        let lines = match i.flow_control() {
            FlowControl::Return if i.mnemonic() == Mnemonic::Ret => Ok(vec![
                format!(
                    "r[4] = r[4].wrapping_add({}u64);",
                    i.stack_pointer_increment()
                ),
                "return r[0];".into(),
            ]),
            FlowControl::ConditionalBranch => {
                if let Some(c) = condition(i.mnemonic()) {
                    // Entry/arithmetic flags are not guessed. Runtime guard retains this gap.
                    Ok(vec![
                        format!(
                            "if !flags_valid {{ todo!(\"unresolved flags at {:#x}\"); }}",
                            i.ip()
                        ),
                        format!(
                            "block = if {c} {{ 0x{:x} }} else {{ 0x{:x} }};",
                            i.near_branch_target(),
                            i.next_ip()
                        ),
                        "continue;".into(),
                    ])
                } else {
                    Err("unsupported conditional branch".into())
                }
            }
            FlowControl::UnconditionalBranch if i.op0_kind() == OpKind::NearBranch64 => {
                if !pcs.contains(&i.near_branch_target()) {
                    Err(format!(
                        "jump outside decoded function to {:#x}",
                        i.near_branch_target()
                    ))
                } else {
                    Ok(vec![format!(
                        "block = 0x{:x}; continue;",
                        i.near_branch_target()
                    )])
                }
            }
            FlowControl::Call | FlowControl::IndirectCall => {
                Err(format!("unresolved call ABI and effects: {asm}"))
            }
            FlowControl::Next => lift(i),
            _ => Err(format!("unsupported control flow: {asm}")),
        };
        match lines {
            Ok(lines) => {
                modeled += 1;
                for line in lines {
                    text.push(format!("                {line}"));
                }
            }
            Err(why) => {
                let message = format!("{:#x}: {why}", i.ip());
                issues.push(message.clone());
                text.push(format!("                todo!(\"{{}}\", {:?});", message));
                terminated = true;
            }
        }
        if i.flow_control() != FlowControl::Next {
            terminated = true;
        }
    }
    if open {
        if !terminated {
            text.push(
                "                todo!(\"decoded range ends without a resolved continuation\");"
                    .into(),
            );
            issues.push("decoded range ends without a resolved continuation".into());
        }
        text.push("            }".into());
    }
    if insns.is_empty() {
        issues.push("no decoded instructions".into());
    }
    for i in insns {
        if i.flow_control() == FlowControl::ConditionalBranch
            && (!pcs.contains(&i.near_branch_target()) || !pcs.contains(&i.next_ip()))
        {
            issues.push(format!(
                "{:#x}: conditional edge outside decoded function",
                i.ip()
            ));
        }
    }
    if insns.last().is_some_and(|i| i.next_ip() < end) && !source_complete {
        issues.push("trailing function bytes were not decoded".into());
    }
    text.extend([
        "            _ => todo!(\"unresolved block target\"),".into(),
        "        }".into(),
        "    }".into(),
        "}".into(),
    ]);
    let mode = if let Some(structured) = structured_body(&text, start) {
        text = structured;
        "structured_rust"
    } else {
        "register_state_machine"
    };
    text = named_registers(text);
    // The structural view can duplicate a join, so rebuild source-address mappings.
    line_map = text
        .iter()
        .enumerate()
        .filter_map(|(n, line)| {
            let pc = line.trim_start().strip_prefix("// ")?.split_once(':')?.0;
            u64::from_str_radix(pc.strip_prefix("0x")?, 16).ok()?;
            Some(serde_json::json!({"line":n+1,"pcs":[pc]}))
        })
        .collect();
    issues.sort();
    issues.dedup();
    RustView {
        text: text.join("\n"),
        mode: mode.into(),
        line_map,
        complete: issues.is_empty(),
        issues,
        modeled_instructions: modeled,
        total_instructions: insns.len(),
        call_effects: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iced_x86::{Decoder, DecoderOptions};
    fn view(bytes: &[u8]) -> RustView {
        let i: Vec<_> = Decoder::with_ip(64, bytes, 0x1000, DecoderOptions::NONE)
            .into_iter()
            .collect();
        render(0x1000, 0x1000 + bytes.len() as u64, &i, true)
    }
    #[test]
    fn simple_branches_use_if_else_and_named_values() {
        let v = view(&[
            0x48, 0x83, 0xff, 5, 0x76, 6, 0xb8, 1, 0, 0, 0, 0xc3, 0xb8, 2, 0, 0, 0, 0xc3,
        ]);
        assert_eq!(v.mode, "structured_rust");
        assert!(!v.text.contains("match block"));
        assert!(v.text.contains("if cf || zf {"));
        assert!(v.text.contains("let mut rdi = r[7]"));
        for mapping in &v.line_map {
            let line = v
                .text
                .lines()
                .nth(mapping["line"].as_u64().unwrap() as usize - 1)
                .unwrap();
            assert!(line.contains(mapping["pcs"][0].as_str().unwrap()));
        }
    }
    #[test]
    fn narrow_writes_and_flags_are_explicit() {
        let v = view(&[0xb4, 0x12, 0x89, 0xf8, 0x83, 0xc0, 0x01, 0xc3]);
        assert!(v.text.contains("!0xff00u64"));
        assert!(v.text.contains("as u32 as u64"));
        assert!(v.text.contains("flags_valid = true"));
        assert!(v.complete);
    }
    #[test]
    fn unknown_calls_continue_and_segments_remain_explicit() {
        let call = view(&[0xe8, 0, 0, 0, 0, 0xc3]);
        assert!(!call.complete);
        assert_eq!(call.mode, "uncertainty_aware_rust");
        assert!(call.text.contains("rax = None;"));
        assert!(call.text.contains("0x1005: ret"));
        let tls = view(&[0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0, 0, 0, 0xc3]);
        assert!(tls.issues.iter().any(|s| s.contains("segment-relative")));
    }
    #[test]
    fn backward_branches_have_finite_output() {
        let v = view(&[0x83, 0xff, 0, 0x74, 0x04, 0xff, 0xcf, 0xeb, 0xf7, 0xc3]);
        assert!(v.text.contains("match block"));
        assert!(v.text.contains("block = if zf"));
        assert!(v.text.len() < 8000);
        assert_eq!(v.total_instructions, 5);
    }
    #[test]
    fn truncation_and_atomic_operations_are_not_complete() {
        let v = view(&[0xf0, 0x48, 0x83, 0x07, 1, 0xc3]);
        assert!(!v.complete);
        let i: Vec<_> = Decoder::with_ip(64, &[0x90], 0x1000, DecoderOptions::NONE)
            .into_iter()
            .collect();
        assert!(!render(0x1000, 0x1002, &i, false).complete);
    }
    #[test]
    fn generated_rust_compiles_and_matches_integer_memory_and_branch_oracles() {
        // Execute only against allocated test memory, never capture addresses.
        let programs: &[&[u8]] = &[
            &[0x89, 0xf8, 0x01, 0xf0, 0xc3], // eax = edi + esi
            &[
                0x48, 0x83, 0xff, 5, 0x76, 6, 0xb8, 1, 0, 0, 0, 0xc3, 0xb8, 2, 0, 0, 0, 0xc3,
            ],
            &[
                0x31, 0xc0, 0x48, 0x89, 0xf9, 0x48, 0x85, 0xc9, 0x74, 8, 0x48, 0x01, 0xc8, 0x48,
                0xff, 0xc9, 0xeb, 0xf3, 0xc3,
            ],
            &[
                0x48, 0x8b, 0x47, 8, 0x48, 0x83, 0xc0, 5, 0x48, 0x89, 0x47, 8, 0xc3,
            ],
            &[0xb4, 0x12, 0xc3],             // AH write preserves the other bits
            &[0x89, 0xf8, 0xd2, 0xe0, 0xc3], // shl al,cl: counts 8..31 zero AL
            &[0x55, 0x48, 0x89, 0xe5, 0x48, 0x89, 0xf8, 0xc9, 0xc3],
            &[0xe8, 0, 0, 0, 0, 0xc3],
            &[0xd1, 0xe0, 0x74, 1, 0xc3, 0xc3], // shift flags deliberately unresolved
        ];
        let mut source = String::new();
        for (n, bytes) in programs.iter().enumerate() {
            source.push_str(&format!("mod p{n} {{\n{}\n}}\n", view(bytes).text));
        }
        source.push_str(r#"
fn main() {
    for a in [0u64,1,5,6,255,0x7fffffff,0x80000000,0xffffffff,u64::MAX] {
        for b in [0u64,1,0xffffffff,u64::MAX] {
            let mut r=[0u64;16]; r[7]=a; r[6]=b;
            assert_eq!(unsafe{p0::reconstructed_1000(&mut r)},(a as u32).wrapping_add(b as u32) as u64);
        }
        let mut r=[0u64;16]; r[7]=a;
        assert_eq!(unsafe{p1::reconstructed_1000(&mut r)},if a<=5 {2} else {1});
        let mut r=[0u64;16]; r[0]=a;
        assert_eq!(unsafe{p4::reconstructed_1000(&mut r)},(a & !0xff00)|0x1200);
        for count in [0u64,1,7,8,9,31,32,63,255] {
            let mut r=[0u64;16]; r[7]=a; r[1]=count;
            let low=(a as u8).checked_shl((count as u32)&31).unwrap_or(0);
            let expected=((a as u32 as u64)&!0xff)|(low as u64);
            assert_eq!(unsafe{p5::reconstructed_1000(&mut r)},expected);
        }
    }
    for n in 0..100 {
        let mut r=[0u64;16]; r[7]=n;
        assert_eq!(unsafe{p2::reconstructed_1000(&mut r)},n*(n+1)/2);
    }
    let mut data=[0u64,u64::MAX]; let mut r=[0u64;16]; r[7]=data.as_mut_ptr() as u64;
    assert_eq!(unsafe{p3::reconstructed_1000(&mut r)},4); assert_eq!(data[1],4);
    let mut stack=[0u64;16]; let mut r=[0u64;16];
    r[4]=unsafe{stack.as_mut_ptr().add(8)} as u64; let entry=r[4]; r[5]=1234; r[7]=55;
    assert_eq!(unsafe{p6::reconstructed_1000(&mut r)},55); assert_eq!(r[5],1234); assert_eq!(r[4],entry+8);
    let mut r=[Some(123);16];
    assert_eq!(unsafe{p7::reconstructed_1000(&mut r)},None);
    assert!(r.iter().all(Option::is_none));
    assert!(std::panic::catch_unwind(||{let mut r=[0;16]; unsafe{p8::reconstructed_1000(&mut r)}}).is_err());
}
"#);
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("generated.rs");
        let bin = dir.path().join("generated");
        std::fs::write(&src, source).unwrap();
        let compile = std::process::Command::new("rustc")
            .args(["--edition=2021", "-Awarnings"])
            .arg(&src)
            .arg("-o")
            .arg(&bin)
            .output()
            .unwrap();
        assert!(
            compile.status.success(),
            "{}",
            String::from_utf8_lossy(&compile.stderr)
        );
        let run = std::process::Command::new(bin).output().unwrap();
        assert!(
            run.status.success(),
            "{}",
            String::from_utf8_lossy(&run.stderr)
        );
    }
}
