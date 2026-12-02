//! Runtime-specific ABI parameter/return inference, prototype dictionaries, non-destructive
//! flag snapshot helpers, and idiom formatters used by `code_recon`.

use iced_x86::{FlowControl, Instruction, Mnemonic, OpKind, Register};
use rrudrok_core::elf_image::ElfAnalysisContext;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GoFuncSig {
    pub receiver: Option<(String, String)>,
    pub params: Vec<(String, String)>,
    pub returns: Vec<String>,
    pub variadic: bool,
}

#[derive(Debug, Clone, Default)]
pub struct VtableMethodMap {
    pub owner_type: String,
    pub methods_by_offset: HashMap<u64, String>,
}

#[derive(Debug, Clone, Default)]
pub struct NativeCodeContext {
    pub vtables_by_addr: HashMap<u64, VtableMethodMap>,
    pub ptr_types_by_global: HashMap<u64, String>,
    pub live_globals: HashMap<u64, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum AbiReg {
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

impl AbiReg {
    pub(crate) fn from_iced(r: Register) -> Option<Self> {
        use AbiReg as A;
        use Register::*;
        Some(match r {
            RAX | EAX | AX | AL | AH => A::Rax,
            RCX | ECX | CX | CL | CH => A::Rcx,
            RDX | EDX | DX | DL | DH => A::Rdx,
            RBX | EBX | BX | BL | BH => A::Rbx,
            RSI | ESI | SI | SIL => A::Rsi,
            RDI | EDI | DI | DIL => A::Rdi,
            RBP | EBP | BP | BPL => A::Rbp,
            RSP | ESP | SP | SPL => A::Rsp,
            R8 | R8D | R8W | R8L => A::R8,
            R9 | R9D | R9W | R9L => A::R9,
            R10 | R10D | R10W | R10L => A::R10,
            R11 | R11D | R11W | R11L => A::R11,
            R12 | R12D | R12W | R12L => A::R12,
            R13 | R13D | R13W | R13L => A::R13,
            R14 | R14D | R14W | R14L => A::R14,
            R15 | R15D | R15W | R15L => A::R15,
            _ => return Option::None,
        })
    }

    pub(crate) fn name(&self) -> &'static str {
        match self {
            AbiReg::Rax => "rax",
            AbiReg::Rcx => "rcx",
            AbiReg::Rdx => "rdx",
            AbiReg::Rbx => "rbx",
            AbiReg::Rsi => "rsi",
            AbiReg::Rdi => "rdi",
            AbiReg::Rbp => "rbp",
            AbiReg::Rsp => "rsp",
            AbiReg::R8 => "r8",
            AbiReg::R9 => "r9",
            AbiReg::R10 => "r10",
            AbiReg::R11 => "r11",
            AbiReg::R12 => "r12",
            AbiReg::R13 => "r13",
            AbiReg::R14 => "r14",
            AbiReg::R15 => "r15",
        }
    }
}

#[derive(Debug, Clone, Default)]
pub(crate) struct InferredAbi {
    pub initial_bindings: BTreeMap<String, String>,
    pub initial_go_types: BTreeMap<String, String>,
    pub initial_cpp_types: BTreeMap<String, String>,
    pub params: Vec<String>,
    pub return_type: Option<String>,
    pub go_multi_return: bool,
    pub rust_sret_reg: Option<String>,
    pub rust_sret_kind: Option<&'static str>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DialectTag {
    Go,
    Rust,
    NativeCpp,
    NativeC,
}

fn collect_read_write_regs(insn: &Instruction) -> (Vec<AbiReg>, Vec<AbiReg>) {
    let mut reads = Vec::new();
    let mut writes = Vec::new();

    if let Some(b) = AbiReg::from_iced(insn.memory_base()) {
        if !matches!(b, AbiReg::Rsp | AbiReg::Rbp | AbiReg::R14) {
            reads.push(b);
        }
    }
    if let Some(ix) = AbiReg::from_iced(insn.memory_index()) {
        reads.push(ix);
    }

    let m = insn.mnemonic();
    if matches!(
        insn.flow_control(),
        FlowControl::Call | FlowControl::UnconditionalBranch
    ) {
        if insn.op_count() > 0 && insn.op0_kind() == OpKind::Register {
            if let Some(r) = AbiReg::from_iced(insn.op_register(0)) {
                reads.push(r);
            }
        }
        return (reads, writes);
    }

    let xor_self = m == Mnemonic::Xor
        && insn.op_count() >= 2
        && insn.op0_kind() == OpKind::Register
        && insn.op1_kind() == OpKind::Register
        && insn.op0_register() == insn.op1_register();
    if xor_self {
        if let Some(r) = AbiReg::from_iced(insn.op0_register()) {
            writes.push(r);
        }
        return (reads, writes);
    }

    let is_pure_write_op0 = matches!(
        m,
        Mnemonic::Mov | Mnemonic::Movzx | Mnemonic::Movsx | Mnemonic::Movsxd | Mnemonic::Lea
    );
    let is_read_only = matches!(m, Mnemonic::Cmp | Mnemonic::Test | Mnemonic::Push);

    for idx in 0..insn.op_count() {
        if insn.op_kind(idx) != OpKind::Register {
            continue;
        }
        let Some(r) = AbiReg::from_iced(insn.op_register(idx)) else {
            continue;
        };
        if matches!(r, AbiReg::Rsp | AbiReg::Rbp | AbiReg::R14) {
            continue;
        }
        if idx == 0 {
            if is_read_only {
                reads.push(r);
            } else if is_pure_write_op0 {
                let is_subreg_preserve = false;
                let _ = is_subreg_preserve;
                writes.push(r);
            } else {
                reads.push(r.clone());
                writes.push(r);
            }
        } else {
            reads.push(r);
        }
    }
    if matches!(m, Mnemonic::Cdqe | Mnemonic::Cdq | Mnemonic::Cqo) {
        reads.push(AbiReg::Rax);
        writes.push(AbiReg::Rax);
    } else if matches!(m, Mnemonic::Idiv | Mnemonic::Div) {
        reads.push(AbiReg::Rax);
        reads.push(AbiReg::Rdx);
        writes.push(AbiReg::Rax);
        writes.push(AbiReg::Rdx);
    }

    (reads, writes)
}

pub(crate) fn parse_go_receiver_from_name(name: &str) -> Option<(bool, String)> {
    // Handles `pkg.(*Type).Method` and `pkg.Type.Method`
    let after_slash = name.rsplit('/').next().unwrap_or(name);
    if let Some(lparen) = after_slash.find(".(*") {
        let pkg = &after_slash[..lparen];
        let rest = &after_slash[lparen + 3..];
        if let Some(rparen) = rest.find(").") {
            let ty = &rest[..rparen];
            if !ty.is_empty() && !pkg.is_empty() {
                return Some((true, format!("{pkg}.{ty}")));
            }
        }
    }
    // Check `pkg.Type.Method` (exactly 2 dots after slash, first token uppercase start on Type)
    let mut parts: Vec<&str> = after_slash.split('.').collect();
    if parts.len() == 3 {
        let ty = parts[1];
        if ty.chars().next().is_some_and(|c| c.is_ascii_uppercase()) {
            let pkg = parts.remove(0);
            return Some((false, format!("{pkg}.{ty}")));
        }
    }
    None
}

pub(crate) fn parse_cpp_params(display_name: &str) -> Option<(Option<String>, Vec<String>)> {
    let class_name = if let Some(pos) = display_name.rfind("::") {
        let before = &display_name[..pos];
        let cls = before
            .rsplit(|c: char| c.is_whitespace() || c == ':')
            .next()
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        cls
    } else {
        None
    };

    let open = display_name.find('(')?;
    let close = display_name.rfind(')')?;
    if close <= open {
        return Some((class_name, Vec::new()));
    }
    let inner = display_name[open + 1..close].trim();
    if inner.is_empty() || inner == "void" {
        return Some((class_name, Vec::new()));
    }
    // Split top-level commas (respecting `<>` and `()`)
    let mut params = Vec::new();
    let mut cur = String::new();
    let mut depth_angle = 0i32;
    let mut depth_paren = 0i32;
    for ch in inner.chars() {
        match ch {
            '<' => {
                depth_angle += 1;
                cur.push(ch);
            }
            '>' => {
                depth_angle = (depth_angle - 1).max(0);
                cur.push(ch);
            }
            '(' => {
                depth_paren += 1;
                cur.push(ch);
            }
            ')' => {
                depth_paren = (depth_paren - 1).max(0);
                cur.push(ch);
            }
            ',' if depth_angle == 0 && depth_paren == 0 => {
                let trimmed = cur.trim().to_string();
                if !trimmed.is_empty() {
                    params.push(trimmed);
                }
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    let last = cur.trim().to_string();
    if !last.is_empty() {
        params.push(last);
    }
    Some((class_name, params))
}

/// Analyze live-in argument registers, return convention, C++ class/params, Go receiver/multi-return,
/// and Rust `(ptr, len)` fat pointers + `sret` hidden return slot.
pub(crate) fn analyze_function_abi(
    insns: &[Instruction],
    ctx: &ElfAnalysisContext,
    fn_start: u64,
    display_name: &str,
    dialect: DialectTag,
    go_sig: Option<&GoFuncSig>,
) -> InferredAbi {
    let mut out = InferredAbi::default();
    if insns.is_empty() {
        return out;
    }

    let abi_order: &[AbiReg] = if dialect == DialectTag::Go {
        &[
            AbiReg::Rax,
            AbiReg::Rbx,
            AbiReg::Rcx,
            AbiReg::Rdi,
            AbiReg::Rsi,
            AbiReg::R8,
            AbiReg::R9,
            AbiReg::R10,
            AbiReg::R11,
        ]
    } else {
        &[
            AbiReg::Rdi,
            AbiReg::Rsi,
            AbiReg::Rdx,
            AbiReg::Rcx,
            AbiReg::R8,
            AbiReg::R9,
        ]
    };

    // Scan entry instructions + early branch blocks conservatively up to first CALL to identify live-ins.
    let mut written: HashSet<AbiReg> = HashSet::new();
    let mut live_in: HashSet<AbiReg> = HashSet::new();
    let mut rbx_before_ret = false;
    let mut rdi_sret_stores = 0usize;
    let mut rdi_sret_ret_rax = false;

    for (idx, insn) in insns.iter().enumerate() {
        let m = insn.mnemonic();
        // Skip Go prologue stack check operands `[r14 + 0x10]`
        if dialect == DialectTag::Go
            && m == Mnemonic::Cmp
            && insn.op0_register() == Register::RSP
            && insn.memory_base() == Register::R14
        {
            continue;
        }
        if idx < 48 {
            let (reads, writes) = collect_read_write_regs(insn);
            for r in reads {
                if !written.contains(&r) && abi_order.contains(&r) {
                    live_in.insert(r);
                }
            }
            for w in writes {
                written.insert(w);
            }
        }
        if dialect == DialectTag::Rust
            && insn.op_count() >= 2
            && insn.op0_kind() == OpKind::Memory
            && AbiReg::from_iced(insn.memory_base()) == Some(AbiReg::Rdi)
            && !written.contains(&AbiReg::Rdi)
        {
            rdi_sret_stores += 1;
        }
        if dialect == DialectTag::Rust
            && m == Mnemonic::Mov
            && insn.op0_kind() == OpKind::Register
            && insn.op1_kind() == OpKind::Register
            && AbiReg::from_iced(insn.op0_register()) == Some(AbiReg::Rax)
            && (AbiReg::from_iced(insn.op1_register()) == Some(AbiReg::Rdi)
                || written.contains(&AbiReg::Rdi))
        {
            rdi_sret_ret_rax = true;
        }
        if matches!(insn.flow_control(), FlowControl::Call) {
            written.insert(AbiReg::Rax);
            written.insert(AbiReg::Rbx);
            written.insert(AbiReg::Rcx);
            written.insert(AbiReg::Rdx);
            written.insert(AbiReg::Rsi);
            written.insert(AbiReg::Rdi);
            written.insert(AbiReg::R8);
            written.insert(AbiReg::R9);
        }
        if matches!(insn.flow_control(), FlowControl::Return) && idx >= 1 {
            // Check 3 preceding instructions for setting RBX in Go
            for back in 1..=3.min(idx) {
                let prev = &insns[idx - back];
                let (_, pw) = collect_read_write_regs(prev);
                if pw.contains(&AbiReg::Rbx) {
                    rbx_before_ret = true;
                }
            }
        }
    }

    match dialect {
        DialectTag::Go => {
            if let Some(sig) = go_sig {
                let mut reg_cursor = 0usize;
                if let Some((is_ptr, ref rtype)) = parse_go_receiver_from_name(display_name) {
                    if reg_cursor < abi_order.len() {
                        let rn = abi_order[reg_cursor].name().to_string();
                        let display_rt = if is_ptr {
                            format!("*{rtype}")
                        } else {
                            rtype.clone()
                        };
                        out.initial_bindings.insert(rn.clone(), "recv".to_string());
                        out.initial_go_types
                            .insert("recv".to_string(), rtype.clone());
                        out.initial_go_types.insert(rn, rtype.clone());
                        reg_cursor += 1;
                        let _ = display_rt;
                    }
                }
                for (pname, pty) in &sig.params {
                    if reg_cursor >= abi_order.len() {
                        break;
                    }
                    let clean_name = if pname.is_empty() {
                        format!("arg{}", out.params.len())
                    } else {
                        pname.clone()
                    };
                    if pty == "string" && reg_cursor + 1 < abi_order.len() {
                        let r_ptr = abi_order[reg_cursor].name();
                        let r_len = abi_order[reg_cursor + 1].name();
                        out.initial_bindings
                            .insert(r_ptr.to_string(), format!("{clean_name}_ptr"));
                        out.initial_bindings
                            .insert(r_len.to_string(), format!("{clean_name}_len"));
                        out.params.push(format!("{clean_name} string"));
                        reg_cursor += 2;
                    } else if pty.starts_with("[]") && reg_cursor + 2 < abi_order.len() {
                        let r_ptr = abi_order[reg_cursor].name();
                        let r_len = abi_order[reg_cursor + 1].name();
                        let r_cap = abi_order[reg_cursor + 2].name();
                        out.initial_bindings
                            .insert(r_ptr.to_string(), format!("{clean_name}_ptr"));
                        out.initial_bindings
                            .insert(r_len.to_string(), format!("{clean_name}_len"));
                        out.initial_bindings
                            .insert(r_cap.to_string(), format!("{clean_name}_cap"));
                        out.params.push(format!("{clean_name} {pty}"));
                        reg_cursor += 3;
                    } else {
                        let r0 = abi_order[reg_cursor].name();
                        out.initial_bindings
                            .insert(r0.to_string(), clean_name.clone());
                        let bare = pty.trim_start_matches('*').to_string();
                        out.initial_go_types
                            .insert(clean_name.clone(), bare.clone());
                        out.initial_go_types.insert(r0.to_string(), bare);
                        out.params.push(format!("{clean_name} {pty}"));
                        reg_cursor += 1;
                    }
                }
                if sig.returns.len() >= 2 {
                    out.go_multi_return = true;
                }
                if !sig.returns.is_empty() {
                    let rstr = if sig.returns.len() == 1 {
                        sig.returns[0].clone()
                    } else {
                        format!("({})", sig.returns.join(", "))
                    };
                    out.return_type = Some(rstr);
                }
                return out;
            }

            // Fallback when Go FuncType descriptor isn't matched: use DWARF or live-in inference
            if let Some(sp) = ctx.resolve_subprogram(fn_start) {
                for (idx, v) in sp.vars.iter().filter(|v| v.is_param).enumerate() {
                    if let Some(reg) = abi_order.get(idx) {
                        out.initial_bindings
                            .insert(reg.name().to_string(), v.name.clone());
                        if !v.type_name.is_empty() {
                            out.initial_go_types.insert(
                                v.name.clone(),
                                v.type_name.trim_start_matches('*').to_string(),
                            );
                        }
                    }
                    if v.type_name.is_empty() {
                        out.params.push(v.name.clone());
                    } else {
                        out.params.push(format!("{} {}", v.name, v.type_name));
                    }
                }
            }
            if out.params.is_empty() {
                let mut reg_cursor = 0usize;
                if let Some((is_ptr, rtype)) = parse_go_receiver_from_name(display_name) {
                    let _ = is_ptr;
                    if live_in.contains(&AbiReg::Rax) {
                        out.initial_bindings
                            .insert("rax".to_string(), "recv".to_string());
                        out.initial_go_types
                            .insert("recv".to_string(), rtype.clone());
                        out.initial_go_types.insert("rax".to_string(), rtype);
                        reg_cursor = 1;
                    }
                }
                let max_in = abi_order
                    .iter()
                    .enumerate()
                    .rev()
                    .find(|(_, r)| live_in.contains(r))
                    .map(|(i, _)| i + 1)
                    .unwrap_or(0)
                    .min(6);
                for (arg_idx, reg) in abi_order.iter().take(max_in).skip(reg_cursor).enumerate() {
                    let aname = format!("arg{arg_idx}");
                    out.initial_bindings
                        .insert(reg.name().to_string(), aname.clone());
                    out.params.push(format!("{aname} uintptr"));
                }
            }
            if rbx_before_ret {
                out.go_multi_return = true;
                out.return_type = Some("(uintptr, error)".to_string());
            }
        }
        DialectTag::Rust => {
            if rdi_sret_stores >= 2 && rdi_sret_ret_rax {
                out.rust_sret_reg = Some("rdi".to_string());
                if display_name.contains("Result<") {
                    out.rust_sret_kind = Some("Result");
                } else if display_name.contains("Option<") {
                    out.rust_sret_kind = Some("Option");
                } else {
                    out.rust_sret_kind = Some("Struct");
                }
            }
            if let Some(sp) = ctx.resolve_subprogram(fn_start) {
                let start_off = usize::from(out.rust_sret_reg.is_some());
                for (idx, v) in sp.vars.iter().filter(|v| v.is_param).enumerate() {
                    if let Some(reg) = abi_order.get(start_off + idx) {
                        out.initial_bindings
                            .insert(reg.name().to_string(), v.name.clone());
                    }
                    if v.type_name.is_empty() {
                        out.params.push(v.name.clone());
                    } else {
                        out.params.push(format!("{}: {}", v.name, v.type_name));
                    }
                }
                return out;
            }
            let start_reg = usize::from(out.rust_sret_reg.is_some());
            let is_method = display_name.contains("::") && !display_name.ends_with("main");
            let max_in = abi_order
                .iter()
                .enumerate()
                .rev()
                .find(|(i, r)| *i >= start_reg && live_in.contains(r))
                .map(|(i, _)| i + 1)
                .unwrap_or(start_reg)
                .min(5);
            let mut idx = start_reg;
            let mut arg_n = 0usize;
            while idx < max_in {
                let reg = &abi_order[idx];
                if idx == start_reg && is_method && display_name.contains("&self") {
                    out.initial_bindings
                        .insert(reg.name().to_string(), "self".to_string());
                    out.params.push("&self".to_string());
                    idx += 1;
                    continue;
                }
                if (display_name.contains("&str") || display_name.contains("&[u8]"))
                    && idx + 1 < max_in
                {
                    let len_reg = &abi_order[idx + 1];
                    let pname = if display_name.contains("&str") {
                        format!("s{arg_n}")
                    } else {
                        format!("slice{arg_n}")
                    };
                    let pty = if display_name.contains("&str") {
                        "&str"
                    } else {
                        "&[u8]"
                    };
                    out.initial_bindings
                        .insert(reg.name().to_string(), format!("{pname}.as_ptr()"));
                    out.initial_bindings
                        .insert(len_reg.name().to_string(), format!("{pname}.len()"));
                    out.params.push(format!("{pname}: {pty}"));
                    arg_n += 1;
                    idx += 2;
                    continue;
                }
                let aname = format!("arg{arg_n}");
                arg_n += 1;
                out.initial_bindings
                    .insert(reg.name().to_string(), aname.clone());
                out.params.push(format!("{aname}: usize"));
                idx += 1;
            }
        }
        DialectTag::NativeCpp => {
            if let Some((class_opt, parsed_params)) = parse_cpp_params(display_name) {
                let mut reg_cursor = 0usize;
                if let Some(ref cls) = class_opt {
                    out.initial_bindings
                        .insert("rdi".to_string(), "this".to_string());
                    out.initial_cpp_types.insert("rdi".to_string(), cls.clone());
                    out.initial_cpp_types
                        .insert("this".to_string(), cls.clone());
                    reg_cursor = 1;
                }
                for (pidx, pty) in parsed_params.iter().enumerate() {
                    let pname = format!("arg{pidx}");
                    if let Some(reg) = abi_order.get(reg_cursor + pidx) {
                        out.initial_bindings
                            .insert(reg.name().to_string(), pname.clone());
                    }
                    out.params.push(format!("{pty} {pname}"));
                }
            } else {
                let max_in = abi_order
                    .iter()
                    .enumerate()
                    .rev()
                    .find(|(_, r)| live_in.contains(r))
                    .map(|(i, _)| i + 1)
                    .unwrap_or(0)
                    .min(4);
                for (idx, reg) in abi_order.iter().take(max_in).enumerate() {
                    let aname = format!("arg{idx}");
                    out.initial_bindings
                        .insert(reg.name().to_string(), aname.clone());
                    out.params.push(format!("uintptr_t {aname}"));
                }
            }
        }
        DialectTag::NativeC => {
            if let Some(sp) = ctx.resolve_subprogram(fn_start) {
                for (idx, v) in sp.vars.iter().filter(|v| v.is_param).enumerate() {
                    if let Some(reg) = abi_order.get(idx) {
                        out.initial_bindings
                            .insert(reg.name().to_string(), v.name.clone());
                    }
                    if v.type_name.is_empty() {
                        out.params.push(format!("uintptr_t {}", v.name));
                    } else {
                        out.params.push(format!("{} {}", v.type_name, v.name));
                    }
                }
                out.return_type = sp.ret_type.clone();
                return out;
            }
            let max_in = abi_order
                .iter()
                .enumerate()
                .rev()
                .find(|(_, r)| live_in.contains(r))
                .map(|(i, _)| i + 1)
                .unwrap_or(0)
                .min(4);
            for (idx, reg) in abi_order.iter().take(max_in).enumerate() {
                let aname = format!("arg{idx}");
                out.initial_bindings
                    .insert(reg.name().to_string(), aname.clone());
                out.params.push(format!("uintptr_t {aname}"));
            }
        }
    }

    out
}

/// Replace whole-word occurrences of `ident` inside `expr` with `replacement`.
pub(crate) fn replace_identifier(expr: &str, ident: &str, replacement: &str) -> String {
    if ident.is_empty() || !expr.contains(ident) {
        return expr.to_string();
    }
    let bytes = expr.as_bytes();
    let ibytes = ident.as_bytes();
    let mut out = String::with_capacity(expr.len());
    let mut i = 0usize;
    let is_id_ch = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    while i < bytes.len() {
        if i + ibytes.len() <= bytes.len() && &bytes[i..i + ibytes.len()] == ibytes {
            let left_ok = i == 0 || !is_id_ch(bytes[i - 1]);
            let right_ok = i + ibytes.len() == bytes.len() || !is_id_ch(bytes[i + ibytes.len()]);
            if left_ok && right_ok {
                out.push_str(replacement);
                i += ibytes.len();
                continue;
            }
        }
        let ch = expr[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Format C / POSIX / libc / OpenSSL pointer member offsets (`ptr + 0x18` -> `ptr->field_18`).
pub(crate) fn format_c_member_deref(addr_expr: &str) -> Option<String> {
    let trimmed = addr_expr.trim();
    let (lhs, rhs) = trimmed.rsplit_once(" + ")?;
    if !lhs.is_empty()
        && lhs
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.'))
        && (rhs.starts_with("0x") || rhs.bytes().all(|b| b.is_ascii_digit()))
    {
        let clean_off = rhs.trim_start_matches("0x");
        return Some(format!("{lhs}->field_{clean_off}"));
    }
    None
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct CProto {
    pub ret_type: &'static str,
    pub ret_name: &'static str,
    pub arg_names: &'static [&'static str],
    pub flag_arg: Option<(usize, &'static str)>,
}

pub(crate) fn lookup_c_prototype(name: &str) -> Option<CProto> {
    Some(match name {
        "open" => CProto {
            ret_type: "int",
            ret_name: "fd",
            arg_names: &["pathname", "flags", "mode"],
            flag_arg: Some((1, "open_flags")),
        },
        "openat" => CProto {
            ret_type: "int",
            ret_name: "fd",
            arg_names: &["dirfd", "pathname", "flags", "mode"],
            flag_arg: Some((2, "open_flags")),
        },
        "read" => CProto {
            ret_type: "ssize_t",
            ret_name: "nread",
            arg_names: &["fd", "buf", "count"],
            flag_arg: None,
        },
        "write" => CProto {
            ret_type: "ssize_t",
            ret_name: "nwritten",
            arg_names: &["fd", "buf", "count"],
            flag_arg: None,
        },
        "close" => CProto {
            ret_type: "int",
            ret_name: "rc",
            arg_names: &["fd"],
            flag_arg: None,
        },
        "mmap" => CProto {
            ret_type: "void*",
            ret_name: "mapped",
            arg_names: &["addr", "len", "prot", "flags", "fd", "off"],
            flag_arg: Some((2, "mmap_prot")),
        },
        "mprotect" => CProto {
            ret_type: "int",
            ret_name: "rc",
            arg_names: &["addr", "len", "prot"],
            flag_arg: Some((2, "mmap_prot")),
        },
        "memfd_create" => CProto {
            ret_type: "int",
            ret_name: "memfd",
            arg_names: &["name", "flags"],
            flag_arg: Some((1, "mfd_flags")),
        },
        "socket" => CProto {
            ret_type: "int",
            ret_name: "sock_fd",
            arg_names: &["domain", "type", "protocol"],
            flag_arg: Some((0, "af_domain")),
        },
        "connect" | "bind" => CProto {
            ret_type: "int",
            ret_name: "rc",
            arg_names: &["sockfd", "addr", "addrlen"],
            flag_arg: None,
        },
        "listen" => CProto {
            ret_type: "int",
            ret_name: "rc",
            arg_names: &["sockfd", "backlog"],
            flag_arg: None,
        },
        "accept" => CProto {
            ret_type: "int",
            ret_name: "client_fd",
            arg_names: &["sockfd", "addr", "addrlen"],
            flag_arg: None,
        },
        "accept4" => CProto {
            ret_type: "int",
            ret_name: "client_fd",
            arg_names: &["sockfd", "addr", "addrlen", "flags"],
            flag_arg: None,
        },
        "execve" => CProto {
            ret_type: "int",
            ret_name: "rc",
            arg_names: &["pathname", "argv", "envp"],
            flag_arg: None,
        },
        "fopen" => CProto {
            ret_type: "FILE*",
            ret_name: "fp",
            arg_names: &["pathname", "mode"],
            flag_arg: None,
        },
        "popen" => CProto {
            ret_type: "FILE*",
            ret_name: "pipe_fp",
            arg_names: &["command", "type"],
            flag_arg: None,
        },
        "fread" | "fwrite" => CProto {
            ret_type: "size_t",
            ret_name: "nitems",
            arg_names: &["ptr", "size", "nmemb", "stream"],
            flag_arg: None,
        },
        "fflush" | "fclose" => CProto {
            ret_type: "int",
            ret_name: "rc",
            arg_names: &["stream"],
            flag_arg: None,
        },
        "malloc" => CProto {
            ret_type: "void*",
            ret_name: "mem",
            arg_names: &["size"],
            flag_arg: None,
        },
        "calloc" => CProto {
            ret_type: "void*",
            ret_name: "mem",
            arg_names: &["count", "size"],
            flag_arg: None,
        },
        "realloc" => CProto {
            ret_type: "void*",
            ret_name: "mem",
            arg_names: &["ptr", "size"],
            flag_arg: None,
        },
        "free" => CProto {
            ret_type: "void",
            ret_name: "",
            arg_names: &["ptr"],
            flag_arg: None,
        },
        "strlen" => CProto {
            ret_type: "size_t",
            ret_name: "len",
            arg_names: &["s"],
            flag_arg: None,
        },
        "strcmp" => CProto {
            ret_type: "int",
            ret_name: "cmp",
            arg_names: &["lhs", "rhs"],
            flag_arg: None,
        },
        "strncmp" | "memcmp" => CProto {
            ret_type: "int",
            ret_name: "cmp",
            arg_names: &["lhs", "rhs", "n"],
            flag_arg: None,
        },
        "getenv" => CProto {
            ret_type: "const char*",
            ret_name: "env_val",
            arg_names: &["name"],
            flag_arg: None,
        },
        "dlopen" => CProto {
            ret_type: "void*",
            ret_name: "dl_handle",
            arg_names: &["filename", "flags"],
            flag_arg: None,
        },
        "dlsym" => CProto {
            ret_type: "void*",
            ret_name: "sym_addr",
            arg_names: &["handle", "symbol"],
            flag_arg: None,
        },
        "SSL_read" | "SSL_write" => CProto {
            ret_type: "int",
            ret_name: "ssl_n",
            arg_names: &["ssl", "buf", "num"],
            flag_arg: None,
        },
        "EVP_DecryptInit_ex" | "EVP_EncryptInit_ex" => CProto {
            ret_type: "int",
            ret_name: "evp_ok",
            arg_names: &["ctx", "cipher", "impl", "key", "iv"],
            flag_arg: None,
        },
        "EVP_DecryptUpdate" | "EVP_EncryptUpdate" => CProto {
            ret_type: "int",
            ret_name: "evp_ok",
            arg_names: &["ctx", "out", "outl", "in", "inl"],
            flag_arg: None,
        },
        "EVP_DecryptFinal_ex" | "EVP_EncryptFinal_ex" => CProto {
            ret_type: "int",
            ret_name: "evp_ok",
            arg_names: &["ctx", "out", "outl"],
            flag_arg: None,
        },
        _ => return None,
    })
}

fn parse_small_int(s: &str) -> Option<i64> {
    let t = s.trim();
    if let Some(h) = t.strip_prefix("0x") {
        i64::from_str_radix(h, 16).ok()
    } else {
        t.parse::<i64>().ok()
    }
}

pub(crate) fn annotate_c_arg(flag_kind: &str, raw: &str) -> Option<String> {
    let v = parse_small_int(raw)?;
    match flag_kind {
        "open_flags" => {
            let mut parts = Vec::new();
            match v & 3 {
                0 => parts.push("O_RDONLY"),
                1 => parts.push("O_WRONLY"),
                2 => parts.push("O_RDWR"),
                _ => {}
            }
            if (v & 0x40) != 0 {
                parts.push("O_CREAT");
            }
            if (v & 0x200) != 0 {
                parts.push("O_TRUNC");
            }
            if (v & 0x400) != 0 {
                parts.push("O_APPEND");
            }
            if (v & 0x80000) != 0 {
                parts.push("O_CLOEXEC");
            }
            (!parts.is_empty()).then(|| format!("{raw} /* {} */", parts.join(" | ")))
        }
        "mmap_prot" => {
            let mut parts = Vec::new();
            if v == 0 {
                parts.push("PROT_NONE");
            }
            if (v & 1) != 0 {
                parts.push("PROT_READ");
            }
            if (v & 2) != 0 {
                parts.push("PROT_WRITE");
            }
            if (v & 4) != 0 {
                parts.push("PROT_EXEC");
            }
            (!parts.is_empty()).then(|| format!("{raw} /* {} */", parts.join(" | ")))
        }
        "mfd_flags" => {
            if (v & 1) != 0 {
                Some(format!("{raw} /* MFD_CLOEXEC */"))
            } else {
                None
            }
        }
        "af_domain" => match v {
            1 => Some(format!("{raw} /* AF_UNIX */")),
            2 => Some(format!("{raw} /* AF_INET */")),
            10 => Some(format!("{raw} /* AF_INET6 */")),
            _ => None,
        },
        _ => None,
    }
}

fn read_short_cstr(core: &rrudrok_core::elf_core::ElfCore, va: u64) -> Option<String> {
    let bytes = core.read_virt(va, 96)?;
    let end = bytes
        .iter()
        .position(|&b| !(0x20..0x7f).contains(&b))
        .unwrap_or(bytes.len());
    (end >= 4).then(|| String::from_utf8_lossy(&bytes[..end]).into_owned())
}

pub(crate) fn populate_native_live_globals(
    core: &rrudrok_core::elf_core::ElfCore,
    ctx: &ElfAnalysisContext,
    rw_refs: &[(u64, usize)],
    nctx: &mut NativeCodeContext,
) {
    let inspect_slot = |va: u64, label: &str, size: usize, nctx: &mut NativeCodeContext| {
        if va == 0 || nctx.live_globals.contains_key(&va) {
            return;
        }
        let read_sz = size.clamp(8, 96);
        let Some(bytes) = core.read_virt(va, read_sz) else {
            return;
        };
        let ptr_target = (bytes.len() >= 8)
            .then(|| u64::from_le_bytes(bytes[0..8].try_into().unwrap()))
            .filter(|&w| w >= 0x1_0000 && core.find_mapping(w).is_some_and(|m| m.is_readable()));
        if let Some(pt) = ptr_target {
            if let Some(cls) = nctx.ptr_types_by_global.get(&va).cloned() {
                nctx.live_globals
                    .insert(va, format!("{cls}* {label} = {pt:#x}"));
                return;
            }
            if let Some(s) = read_short_cstr(core, pt) {
                nctx.live_globals.insert(va, format!("{label} = {s:?}"));
                return;
            }
        }
        if let Some(s) = read_short_cstr(core, va) {
            nctx.live_globals.insert(va, format!("{label} = {s:?}"));
        } else if bytes.len() == 8 || size == 4 {
            let v = if size == 4 {
                u32::from_le_bytes(bytes[0..4].try_into().unwrap()) as u64
            } else {
                u64::from_le_bytes(bytes[0..8].try_into().unwrap())
            };
            if v != 0 {
                nctx.live_globals.insert(va, format!("{label} = {v:#x}"));
            }
        }
    };

    for sym in &ctx.object_symbols {
        if sym.addr != 0 && !sym.name.is_empty() {
            inspect_slot(sym.addr, &sym.name, sym.size as usize, nctx);
        }
    }
    for &(va, span_len) in rw_refs {
        let lbl = format!("rw_global@{va:#x}");
        inspect_slot(va, &lbl, span_len, nctx);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_go_receiver_and_cpp_params() {
        assert_eq!(
            parse_go_receiver_from_name("example.com/app.(*VaultWorker).Handle"),
            Some((true, "app.VaultWorker".to_string()))
        );
        assert_eq!(
            parse_cpp_params("ns::AuditEngine::process(int, char const*)"),
            Some((
                Some("AuditEngine".to_string()),
                vec!["int".to_string(), "char const*".to_string()]
            ))
        );
    }

    #[test]
    fn identifier_replace_respects_boundaries_and_c_flags() {
        assert_eq!(
            replace_identifier("rax < rdi && my_rdi != 0", "rdi", "prev_rdi"),
            "rax < prev_rdi && my_rdi != 0"
        );
        assert_eq!(
            annotate_c_arg("mmap_prot", "0x7").as_deref(),
            Some("0x7 /* PROT_READ | PROT_WRITE | PROT_EXEC */")
        );
        assert_eq!(
            format_c_member_deref("ctx + 0x18").as_deref(),
            Some("ctx->field_18")
        );
    }
}
