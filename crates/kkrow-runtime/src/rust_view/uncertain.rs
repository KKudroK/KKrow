//! Review of continuations after unresolved effects. None is never a numeric value.
//! Calls are not executed, and a continuation is conditional on the call returning.
use super::*;

const NAMES: [&str; 16] = [
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13",
    "r14", "r15",
];
const TOKENS: [&str; 16] = [
    "r[0]", "r[1]", "r[2]", "r[3]", "r[4]", "r[5]", "r[6]", "r[7]", "r[8]", "r[9]", "r[10]",
    "r[11]", "r[12]", "r[13]", "r[14]", "r[15]",
];
const ASSIGNMENTS: [&str; 16] = [
    "r[0] = ", "r[1] = ", "r[2] = ", "r[3] = ", "r[4] = ", "r[5] = ", "r[6] = ", "r[7] = ",
    "r[8] = ", "r[9] = ", "r[10] = ", "r[11] = ", "r[12] = ", "r[13] = ", "r[14] = ", "r[15] = ",
];
const VALUES: [&str; 16] = [
    "value_rax",
    "value_rcx",
    "value_rdx",
    "value_rbx",
    "value_rsp",
    "value_rbp",
    "value_rsi",
    "value_rdi",
    "value_r8",
    "value_r9",
    "value_r10",
    "value_r11",
    "value_r12",
    "value_r13",
    "value_r14",
    "value_r15",
];

fn emit(out: &mut Vec<String>, line: impl AsRef<str>) {
    out.push(format!("                {}", line.as_ref()));
}

fn finish(out: &mut Vec<String>, value: &str) {
    for (n, name) in NAMES.iter().enumerate() {
        emit(out, format!("r[{n}] = {name};"));
    }
    emit(out, format!("return {value};"));
}

fn invalidate(out: &mut Vec<String>) {
    // An unresolved Rust ABI does not justify assuming a caller/callee-saved set.
    for name in NAMES {
        emit(out, format!("{name} = None;"));
    }
    emit(out, "flags_valid = false;");
    emit(out, "memory_known = false;");
}

// Determine dependencies from our own small, typed instruction emitter. In
// particular, partial writes read the old destination and conditional writes
// preserve it on the other path. This is not a parser for external source code.
fn dependencies(lines: &[String]) -> (BTreeSet<usize>, BTreeSet<usize>, BTreeSet<usize>) {
    let (mut inputs, mut outputs, mut used, mut defined) = (
        BTreeSet::new(),
        BTreeSet::new(),
        BTreeSet::new(),
        BTreeSet::new(),
    );
    for line in lines {
        for n in 0..16 {
            let token = TOKENS[n];
            if !line.contains(token) {
                continue;
            }
            used.insert(n);
            let assignment = ASSIGNMENTS[n];
            let unconditional = line.strip_prefix(assignment);
            if line.contains(assignment) {
                outputs.insert(n);
            }
            let reads = unconditional.is_none_or(|rhs| rhs.contains(token));
            if reads && !defined.contains(&n) {
                inputs.insert(n);
            }
            if unconditional.is_some() {
                defined.insert(n);
            }
        }
    }
    (inputs, outputs, used)
}

fn instruction(out: &mut Vec<String>, i: &Instruction, lines: &[String]) {
    let (mut inputs, outputs, used) = dependencies(lines);
    // Full-width zeroing idioms recover a known zero even after a clobber.
    if matches!(i.mnemonic(), Mnemonic::Xor | Mnemonic::Sub)
        && i.op0_kind() == OpKind::Register
        && i.op1_kind() == OpKind::Register
        && i.op0_register() == i.op1_register()
        && i.op0_register().size() >= 4
    {
        if let Ok((n, _, _)) = reg(i.op0_register()) {
            inputs.remove(&n);
        }
    }
    let memory = lines
        .iter()
        .any(|s| s.contains("read_unaligned") || s.contains("write_unaligned"));
    let condition_flags = condition(i.mnemonic()).is_some();
    let mut pattern = Vec::new();
    let mut values = Vec::new();
    for &n in &inputs {
        pattern.push(format!("Some(mut value_{})", NAMES[n]));
        values.push(NAMES[n].to_string());
    }
    pattern.push("true".into());
    values.push(
        match (memory, condition_flags) {
            (true, true) => "memory_known && flags_valid",
            (true, false) => "memory_known",
            (false, true) => "flags_valid",
            (false, false) => "true",
        }
        .into(),
    );
    emit(
        out,
        format!(
            "if let ({},) = ({},) {{",
            pattern.join(", "),
            values.join(", ")
        ),
    );
    for &n in used.difference(&inputs) {
        // Only write-before-read temporaries start at zero. No unknown input does.
        emit(out, format!("    let mut value_{} = 0u64;", NAMES[n]));
    }
    for line in lines {
        // The enclosing Option/flags guard handles this without aborting the view.
        if line.starts_with("if !flags_valid {") {
            continue;
        }
        let mut line = line.clone();
        for &n in &used {
            if line.contains(TOKENS[n]) {
                line = line.replace(TOKENS[n], VALUES[n]);
            }
        }
        emit(out, format!("    {line}"));
    }
    for &n in &outputs {
        emit(out, format!("    {} = Some(value_{});", NAMES[n], NAMES[n]));
    }
    emit(out, "} else {");
    emit(
        out,
        "    // Unknown input or memory: propagate None, never reuse an old value.",
    );
    for &n in &outputs {
        emit(out, format!("    {} = None;", NAMES[n]));
    }
    if i.rflags_modified() != 0 {
        emit(out, "    flags_valid = false;");
    }
    if lines.iter().any(|s| s.contains("write_unaligned")) {
        emit(
            out,
            "    memory_known = false; // A skipped unknown write invalidates later reads.",
        );
    }
    emit(out, "}");
}

pub(super) fn render(
    start: u64,
    end: u64,
    insns: &[Instruction],
    source_complete: bool,
) -> RustView {
    render_with_effects(start, end, insns, source_complete, Vec::new())
}

pub(super) fn render_with_effects(
    start: u64,
    end: u64,
    insns: &[Instruction],
    source_complete: bool,
    effects: Vec<super::call_effects::CallEffect>,
) -> RustView {
    let mut issues = Vec::new();
    if !source_complete {
        issues.push("instruction bytes or decoding are incomplete".into());
    }
    let pcs: BTreeSet<_> = insns.iter().map(Instruction::ip).collect();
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
        "// Review only. Some(value) is known under entry-state assumptions; None is unknown.".into(),
        "// Unresolved calls are NOT executed. Later blocks assume the call returns.".into(),
        "// After unresolved effects, registers/flags/memory are unknown. Dump pointers are not live pointers.".into(),
        "// An unknown branch returns None in this review model; both decoded successors remain below.".into(),
        "#[allow(unused_variables, unused_assignments, unused_mut, unused_parens, unreachable_code, irrefutable_let_patterns)]".into(),
        format!("pub unsafe fn reconstructed_{start:x}(r: &mut [Option<u64>; 16]) -> Option<u64> {{"),
    ];
    for (n, name) in NAMES.iter().enumerate() {
        text.push(format!("    let mut {name} = r[{n}];"));
    }
    text.extend([
        "    let (mut cf, mut zf, mut sf, mut of, mut pf) = (false, false, false, false, false);"
            .into(),
        "    let mut flags_valid = false;".into(),
        "    let mut memory_known = true;".into(),
        format!("    let mut block = 0x{start:x}u64;"),
        "    loop {".into(),
        "        match block {".into(),
    ]);
    let mut formatter = IntelFormatter::new();
    let (mut open, mut terminated, mut modeled) = (false, false, 0);
    for i in insns {
        if starts.contains(&i.ip()) {
            if open {
                if !terminated {
                    emit(&mut text, format!("block = 0x{:x}; continue;", i.ip()));
                }
                text.push("            }".into());
            }
            text.push(format!("            0x{:x} => {{", i.ip()));
            open = true;
            terminated = false;
        }
        let mut asm = String::new();
        formatter.format(i, &mut asm);
        emit(&mut text, format!("// {:#x}: {asm}", i.ip()));
        match i.flow_control() {
            FlowControl::Call | FlowControl::IndirectCall => {
                let effect = effects.iter().find(|effect| effect.call_pc == i.ip());
                if let Some(effect) = effect {
                    issues.push(format!("{:#x}: partial call effects: return buffer identified; concrete result and other effects unknown", i.ip()));
                    emit(
                        &mut text,
                        format!(
                            "// CALL RESULT BUFFER: caller rsp {:+#x}; {} possible write sites.",
                            effect.result_stack_offset_from_call_rsp,
                            effect.possible_writes.len()
                        ),
                    );
                    for read in &effect.result_reads {
                        emit(
                            &mut text,
                            format!(
                                "// Caller reads result buffer +{:#x}, {} B at {:#x}.",
                                read.offset, read.bytes, read.pc
                            ),
                        );
                    }
                    let mut writes = effect.possible_writes.iter().collect::<Vec<_>>();
                    writes.sort_by_key(|write| {
                        (write.offset != 0, write.immediate.is_none(), write.pc)
                    });
                    for write in writes.iter().take(6) {
                        emit(
                            &mut text,
                            format!(
                                "// Callee may write +{:#x}, {} B at {:#x} ({}{}).",
                                write.offset,
                                write.bytes,
                                write.pc,
                                write.operation,
                                write
                                    .immediate
                                    .map(|value| format!(", immediate {value:#x}"))
                                    .unwrap_or_default()
                            ),
                        );
                    }
                    emit(&mut text, "// Continue conditionally. The concrete result bytes and untracked effects remain unknown.");
                } else {
                    issues.push(format!("{:#x}: unresolved call ABI and effects: {asm}; continuation assumes return", i.ip()));
                    emit(&mut text, "// UNRESOLVED CALL: continuation assumes return; ABI and memory effects unknown.");
                }
                if effect.is_some_and(|effect| effect.stack_balanced_at_observed_returns) {
                    emit(&mut text, "let pre_call_rsp = rsp;");
                }
                if let Some(effect) =
                    effect.filter(|e| e.unresolved_control_transfers == 0 && !e.budget_reached)
                {
                    for &index in &effect.preserved_registers_on_observed_normal_returns {
                        emit(
                            &mut text,
                            format!("let pre_call_{} = {};", NAMES[index], NAMES[index]),
                        );
                    }
                }
                invalidate(&mut text);
                if let Some(effect) =
                    effect.filter(|e| e.unresolved_control_transfers == 0 && !e.budget_reached)
                {
                    for &index in &effect.preserved_registers_on_observed_normal_returns {
                        emit(
                            &mut text,
                            format!("{} = pre_call_{};", NAMES[index], NAMES[index]),
                        );
                    }
                }
                if effect.is_some_and(|effect| effect.stack_balanced_at_observed_returns) {
                    emit(
                        &mut text,
                        "rsp = pre_call_rsp; // Conditional on a stack-balanced normal return.",
                    );
                }
                // A call is not a known terminator, nor proof that the continuation ran.
                terminated = false;
            }
            FlowControl::Return if i.mnemonic() == Mnemonic::Ret => {
                emit(
                    &mut text,
                    format!(
                        "rsp = rsp.map(|value| value.wrapping_add({}u64));",
                        i.stack_pointer_increment()
                    ),
                );
                finish(&mut text, "rax");
                terminated = true;
                modeled += 1;
            }
            FlowControl::ConditionalBranch => {
                if let Some(cond) = condition(i.mnemonic()) {
                    emit(&mut text, "if !flags_valid {");
                    emit(
                        &mut text,
                        "    // Unknown condition: do not invent which branch is taken.",
                    );
                    finish(&mut text, "None");
                    emit(&mut text, "}");
                    emit(
                        &mut text,
                        format!(
                            "block = if {cond} {{ 0x{:x} }} else {{ 0x{:x} }};",
                            i.near_branch_target(),
                            i.next_ip()
                        ),
                    );
                    emit(&mut text, "continue;");
                    modeled += 1;
                } else {
                    issues.push(format!(
                        "{:#x}: unsupported conditional branch: {asm}",
                        i.ip()
                    ));
                    emit(
                        &mut text,
                        "// Unresolved control transfer; later decoded blocks remain visible.",
                    );
                    invalidate(&mut text);
                    finish(&mut text, "None");
                }
                if !pcs.contains(&i.near_branch_target()) || !pcs.contains(&i.next_ip()) {
                    issues.push(format!(
                        "{:#x}: conditional edge outside decoded function",
                        i.ip()
                    ));
                }
                terminated = true;
            }
            FlowControl::UnconditionalBranch if i.op0_kind() == OpKind::NearBranch64 => {
                if !pcs.contains(&i.near_branch_target()) {
                    issues.push(format!("{:#x}: jump outside decoded function", i.ip()));
                }
                emit(
                    &mut text,
                    format!("block = 0x{:x}; continue;", i.near_branch_target()),
                );
                terminated = true;
                modeled += 1;
            }
            FlowControl::Next => match lift(i) {
                Ok(lines) => {
                    instruction(&mut text, i, &lines);
                    modeled += 1;
                }
                Err(why) => {
                    issues.push(format!("{:#x}: {why}", i.ip()));
                    emit(
                        &mut text,
                        format!("// UNRESOLVED EFFECT: {}", why.replace(['\n', '\r'], " ")),
                    );
                    invalidate(&mut text);
                }
            },
            _ => {
                issues.push(format!("{:#x}: unsupported control flow: {asm}", i.ip()));
                emit(
                    &mut text,
                    "// Unresolved control transfer; later decoded blocks remain visible.",
                );
                invalidate(&mut text);
                finish(&mut text, "None");
                terminated = true;
            }
        }
    }
    if open {
        if !terminated {
            issues.push("decoded range ends without a resolved continuation".into());
            finish(&mut text, "None");
        }
        text.push("            }".into());
    }
    if insns.last().is_some_and(|i| i.next_ip() < end) && !source_complete {
        issues.push("trailing function bytes were not decoded".into());
    }
    text.push("            _ => {".into());
    emit(&mut text, "// Block outside the captured/decoded range.");
    finish(&mut text, "None");
    text.extend([
        "            }".into(),
        "        }".into(),
        "    }".into(),
        "}".into(),
    ]);
    let line_map = text
        .iter()
        .enumerate()
        .filter_map(|(n, line)| {
            let pc = line.trim_start().strip_prefix("// 0x")?.split_once(':')?.0;
            u64::from_str_radix(pc, 16).ok()?;
            Some(serde_json::json!({"line": n + 1, "pcs": [format!("0x{pc}")]}))
        })
        .collect();
    issues.sort();
    issues.dedup();
    RustView {
        text: text.join("\n"),
        mode: "uncertainty_aware_rust".into(),
        line_map,
        complete: false,
        issues,
        modeled_instructions: modeled,
        total_instructions: insns.len(),
        call_effects: effects
            .into_iter()
            .map(|effect| serde_json::json!(effect))
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iced_x86::{Decoder, DecoderOptions};

    fn view(bytes: &[u8]) -> RustView {
        let insns: Vec<_> = Decoder::with_ip(64, bytes, 0x1000, DecoderOptions::NONE)
            .into_iter()
            .collect();
        super::super::render(0x1000, 0x1000 + bytes.len() as u64, &insns, true)
    }

    #[test]
    fn every_decoded_instruction_after_a_call_is_visible_and_mapped() {
        let bytes = [
            0xe8, 0, 0, 0, 0, 0x74, 6, 0xb8, 1, 0, 0, 0, 0xc3, 0xb8, 2, 0, 0, 0, 0xc3,
        ];
        let result = view(&bytes);
        assert!(!result.complete);
        assert!(!result.text.contains("todo!("));
        assert_eq!(result.line_map.len(), result.total_instructions);
        assert!(result.text.contains("0x1007: mov eax,1"));
        assert!(result.text.contains("0x100d: mov eax,2"));
        for mapping in result.line_map {
            let line = result
                .text
                .lines()
                .nth(mapping["line"].as_u64().unwrap() as usize - 1)
                .unwrap();
            assert!(line.contains(mapping["pcs"][0].as_str().unwrap()));
        }
    }

    #[test]
    fn continuations_propagate_unknowns_and_recover_independent_constants() {
        let tails: &[&[u8]] = &[
            &[0x48, 0x83, 0xc0, 1, 0xc3], // return value from the unknown call plus one
            &[0xb8, 7, 0, 0, 0, 0xc3],    // independent constant
            &[0x31, 0xc0, 0xc3],          // zeroing idiom
            &[0xbf, 1, 0, 0, 0, 0x8b, 7, 0xc3], // known address, unknown post-call memory: must NOT dereference 1
            &[0xb0, 1, 0xc3], // low-byte assignment cannot invent unknown upper bits
            &[0x74, 6, 0xb8, 1, 0, 0, 0, 0xc3, 0xb8, 2, 0, 0, 0, 0xc3], // unknown condition
            &[
                0xb8, 1, 0, 0, 0, 0x83, 0xf8, 1, 0x74, 6, 0xb8, 3, 0, 0, 0, 0xc3, 0xb8, 9, 0, 0, 0,
                0xc3,
            ],
            &[0x0f, 0x10, 0xc0, 0xb8, 9, 0, 0, 0, 0xc3], // unsupported SIMD effect followed by constant
            &[0xff, 0xd0, 0xb8, 8, 0, 0, 0, 0xc3],       // second, indirect unresolved call
        ];
        let mut source = String::new();
        for (n, tail) in tails.iter().enumerate() {
            let mut bytes = vec![0xe8, 0, 0, 0, 0];
            bytes.extend_from_slice(tail);
            let result = view(&bytes);
            assert!(!result.complete);
            assert_eq!(result.line_map.len(), result.total_instructions);
            source.push_str(&format!("mod p{n} {{\n{}\n}}\n", result.text));
        }
        let stale_flags = [
            0x48, 0x83, 0xff, 0, 0xe8, 0, 0, 0, 0, 0x74, 6, 0xb8, 1, 0, 0, 0, 0xc3, 0xb8, 2, 0, 0,
            0, 0xc3,
        ];
        source.push_str(&format!("mod p9 {{\n{}\n}}\n", view(&stale_flags).text));
        let unknown_store = [
            0x48, 0x89, 0x07, 0x48, 0x8b, 0x07, 0xc3, 0xe8, 0, 0, 0, 0, 0xc3,
        ];
        source.push_str(&format!("mod p10 {{\n{}\n}}\n", view(&unknown_store).text));
        source.push_str(
            r#"
fn main() {
    for initial in [Some(0),Some(123),Some(u64::MAX),None] {
        let mut r=[initial;16]; assert_eq!(unsafe{p0::reconstructed_1000(&mut r)},None);
        let mut r=[initial;16]; assert_eq!(unsafe{p1::reconstructed_1000(&mut r)},Some(7));
        assert!(r[1..].iter().all(Option::is_none));
        let mut r=[initial;16]; assert_eq!(unsafe{p2::reconstructed_1000(&mut r)},Some(0));
        let mut r=[initial;16]; assert_eq!(unsafe{p3::reconstructed_1000(&mut r)},None);
        let mut r=[initial;16]; assert_eq!(unsafe{p4::reconstructed_1000(&mut r)},None);
        let mut r=[initial;16]; assert_eq!(unsafe{p5::reconstructed_1000(&mut r)},None);
        let mut r=[initial;16]; assert_eq!(unsafe{p6::reconstructed_1000(&mut r)},Some(9));
        let mut r=[initial;16]; assert_eq!(unsafe{p7::reconstructed_1000(&mut r)},Some(9));
        let mut r=[initial;16]; assert_eq!(unsafe{p8::reconstructed_1000(&mut r)},Some(8));
        let mut r=[initial;16]; r[7]=Some(0);
        assert_eq!(unsafe{p9::reconstructed_1000(&mut r)},None);
    }
    let mut data=55u64; let mut r=[Some(0);16]; r[0]=None;
    r[7]=Some((&mut data as *mut u64) as u64);
    assert_eq!(unsafe{p10::reconstructed_1000(&mut r)},None);
    assert_eq!(data,55); // The model must neither invent a write nor trust stale memory.
}
"#,
        );
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("continuations.rs");
        let bin = dir.path().join("continuations");
        std::fs::write(&src, source).unwrap();
        let compiled = std::process::Command::new("rustc")
            .args(["--edition=2021", "-Awarnings"])
            .arg(&src)
            .arg("-o")
            .arg(&bin)
            .output()
            .unwrap();
        assert!(
            compiled.status.success(),
            "{}",
            String::from_utf8_lossy(&compiled.stderr)
        );
        let run = std::process::Command::new(bin).output().unwrap();
        assert!(
            run.status.success(),
            "{}",
            String::from_utf8_lossy(&run.stderr)
        );
    }
}
