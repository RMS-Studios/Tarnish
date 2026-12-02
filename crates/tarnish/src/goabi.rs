//! Go's register calling convention (ABIInternal, Go 1.17+ on amd64).
//!
//! Integer and pointer arguments go in RAX, RBX, RCX, RDI, RSI, R8-R11, and
//! floats in X0-X14, each multi-word value (string, slice, interface) taking
//! one register per word. Results come back in the same registers. Nothing
//! in a stripped binary records a function's types, but two things record
//! where its arguments live:
//!
//! - Before calling `runtime.morestack` to grow the stack, a function spills
//!   every argument register to its argument area, in order, so they survive
//!   the stack copy. That spill block lists the exact argument registers.
//! - The function table's `args` field gives the size of the argument area,
//!   which covers functions too small to have a stack check.
//!
//! Locking these as each function's inputs lets the engine show arguments at
//! call sites (`strings.TrimSpace(s, n)` instead of `strings.TrimSpace()`).

use crate::disasm::{decode_all, function_bytes};
use crate::loader::Image;
use iced_x86::{Code, FlowControl, OpKind, Register};
use std::collections::{BTreeMap, HashSet};

pub const INT_REGS: [&str; 9] = ["RAX", "RBX", "RCX", "RDI", "RSI", "R8", "R9", "R10", "R11"];
const INT_REGS_X86: [Register; 9] = [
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

/// Where one argument word lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arg {
    Int(usize),
    Float(usize),
}

impl Arg {
    pub fn reg(self) -> String {
        match self {
            Arg::Int(i) => INT_REGS[i].to_string(),
            Arg::Float(i) => format!("XMM{i}_Qa"),
        }
    }
}

/// The argument registers of every Go function we can work out.
pub fn arguments(img: &Image) -> BTreeMap<u64, Vec<Arg>> {
    let morestack: HashSet<u64> = img
        .functions
        .values()
        .filter(|f| matches!(f.name.as_deref(), Some("runtime.morestack" | "runtime.morestack_noctxt")))
        .map(|f| f.addr)
        .collect();
    let mut out = BTreeMap::new();
    for f in img.functions.values() {
        let Some(&size) = img.go_args.get(&f.addr) else { continue };
        // ArgsSizeUnknown (-0x80000000): assembly with no declared frame,
        // like the write barriers, which take nothing in the usual registers.
        let size = if size >= 0x8000_0000 { 0 } else { size };
        let Some(bytes) = function_bytes(img, f) else { continue };
        let insns = decode_all(img.bits, bytes, f.addr);
        let args = spilled(&insns, &morestack).filter(|a| !a.is_empty() || size == 0).unwrap_or_else(|| by_size(&insns, size));
        out.insert(f.addr, args);
    }
    out
}

/// The registers stored to the stack right before `call runtime.morestack*`.
fn spilled(insns: &[iced_x86::Instruction], morestack: &HashSet<u64>) -> Option<Vec<Arg>> {
    let k = insns.iter().position(|i| i.flow_control() == FlowControl::Call && morestack.contains(&i.near_branch_target()))?;
    let mut found: Vec<(i64, Arg)> = vec![];
    for i in insns[..k].iter().rev() {
        if i.mnemonic() == iced_x86::Mnemonic::Nop {
            continue;
        }
        let is_store = i.op_count() == 2 && i.op0_kind() == OpKind::Memory && i.op1_kind() == OpKind::Register;
        if !is_store || i.memory_base() != Register::RSP {
            break;
        }
        let r = i.op1_register();
        let arg = if r.is_xmm() {
            Arg::Float(r.number())
        } else {
            match INT_REGS_X86.iter().position(|&x| x == r.full_register()) {
                Some(n) => Arg::Int(n),
                None => break,
            }
        };
        found.push((i.memory_displacement64() as i64, arg));
    }
    found.sort_by_key(|&(d, _)| d);
    Some(found.into_iter().map(|(_, a)| a).collect())
}

/// No stack check (small leaf functions): `size / 8` argument words. They're
/// integers unless the code reads float argument registers before writing them.
fn by_size(insns: &[iced_x86::Instruction], size: u32) -> Vec<Arg> {
    let words = (size / 8) as usize;
    let mut written: HashSet<Register> = HashSet::new();
    let mut floats_read: HashSet<usize> = HashSet::new();
    for i in insns {
        for op in 0..i.op_count() {
            if i.op_kind(op) != OpKind::Register {
                continue;
            }
            let r = i.op_register(op);
            // Operand 0 of most instructions is written (and for SSE
            // arithmetic, also read); later operands are read.
            if r.is_xmm() && r.number() < 15 && (op > 0 || !matches!(i.code(), Code::Movsd_xmm_xmmm64 | Code::Movss_xmm_xmmm32 | Code::Xorps_xmm_xmmm128 | Code::Pxor_xmm_xmmm128)) && !written.contains(&r) {
                floats_read.insert(r.number());
            }
        }
        if i.op_count() > 0 && i.op0_kind() == OpKind::Register {
            written.insert(i.op0_register());
        }
        if i.flow_control() == FlowControl::Call {
            break;
        }
    }
    let nf = (0..15).take_while(|n| floats_read.contains(n)).count().min(words);
    let ni = (words - nf).min(INT_REGS.len());
    (0..ni).map(Arg::Int).chain((0..nf).map(Arg::Float)).collect()
}

/// Result registers, judged from callers: Go treats every register as
/// clobbered by a call, so a caller that reads RAX, RBX, ... or X0, X1, ...
/// right after the call, before writing it, is reading a result. Results are
/// assigned in order, so the highest register read gives the count.
pub fn results(img: &Image) -> BTreeMap<u64, Vec<Arg>> {
    let mut ints: BTreeMap<u64, usize> = BTreeMap::new();
    let mut floats: BTreeMap<u64, usize> = BTreeMap::new();
    for f in img.functions.values() {
        if !img.go_args.contains_key(&f.addr) {
            continue;
        }
        for (callee, after) in crate::disasm::calls(img, f) {
            let Some(name) = img.functions.get(&callee).and_then(|c| c.name.as_deref()) else { continue };
            if crate::session::go_noreturn(name) || !img.go_args.contains_key(&callee) {
                continue;
            }
            for (k, &r) in INT_REGS_X86.iter().enumerate() {
                if crate::disasm::read_after_call(&after, r).is_some() {
                    let e = ints.entry(callee).or_default();
                    *e = (*e).max(k + 1);
                }
            }
            // read_after_call compares full registers; X0's is ZMM0.
            for (k, r) in [Register::ZMM0, Register::ZMM1, Register::ZMM2, Register::ZMM3].into_iter().enumerate() {
                if crate::disasm::read_after_call(&after, r).is_some() {
                    let e = floats.entry(callee).or_default();
                    *e = (*e).max(k + 1);
                }
            }
        }
    }
    let mut out = BTreeMap::new();
    for addr in ints.keys().chain(floats.keys()) {
        let (ni, nf) = (ints.get(addr).copied().unwrap_or(0), floats.get(addr).copied().unwrap_or(0));
        out.insert(*addr, (0..ni).map(Arg::Int).chain((0..nf).map(Arg::Float)).collect());
    }
    out
}

/// Interface method calls in a function: `call [reg + 0x18 + 8*k]`, or a
/// load of that slot into a register and `call reg`. An itab is the interface
/// type, the concrete type, a 32-bit hash and padding, then `Fun[k]` from
/// byte 0x18. Returns (call address, k).
pub fn itab_calls(img: &Image, f: &crate::loader::Function) -> Vec<(u64, usize)> {
    let Some(bytes) = function_bytes(img, f) else { return vec![] };
    let insns = decode_all(img.bits, bytes, f.addr);
    let slot = |i: &iced_x86::Instruction, op: u32| -> Option<usize> {
        if i.op_kind(op) != OpKind::Memory || matches!(i.memory_base(), Register::RSP | Register::RIP | Register::None) || i.memory_index() != Register::None {
            return None;
        }
        let d = i.memory_displacement64();
        ((0x18..0x18 + 8 * 256).contains(&d) && (d - 0x18).is_multiple_of(8)).then(|| ((d - 0x18) / 8) as usize)
    };
    let mut out = vec![];
    for (n, i) in insns.iter().enumerate() {
        if i.flow_control() != FlowControl::IndirectCall {
            continue;
        }
        if let Some(k) = slot(i, 0) {
            out.push((i.ip(), k));
            continue;
        }
        if i.op0_kind() != OpKind::Register {
            continue;
        }
        let r = i.op0_register().full_register();
        // The load of the target, a few instructions back.
        for prev in insns[n.saturating_sub(4)..n].iter().rev() {
            let writes_r = prev.op_count() > 0 && prev.op0_kind() == OpKind::Register && prev.op0_register().full_register() == r;
            if !writes_r {
                continue;
            }
            if prev.mnemonic() == iced_x86::Mnemonic::Mov {
                if let Some(k) = slot(prev, 1) {
                    out.push((i.ip(), k));
                }
            }
            break;
        }
    }
    out
}

/// Signatures for interface method calls worked out from the register ABI
/// alone, for when the interface isn't known (stripped binaries): the
/// arguments are the leading argument registers set just before the call,
/// the results the result registers read right after it. Returns
/// (call address, `<sig>`).
pub fn itab_call_signatures(img: &Image, f: &crate::loader::Function) -> Vec<(u64, String)> {
    use iced_x86::InstructionInfoFactory;
    let sites: HashSet<u64> = itab_calls(img, f).into_iter().map(|s| s.0).collect();
    if sites.is_empty() {
        return vec![];
    }
    let Some(bytes) = function_bytes(img, f) else { return vec![] };
    let insns = decode_all(img.bits, bytes, f.addr);
    let floats = [Register::ZMM0, Register::ZMM1, Register::ZMM2, Register::ZMM3];
    let mut factory = InstructionInfoFactory::new();
    let mut out = vec![];
    for (n, call) in insns.iter().enumerate() {
        if !sites.contains(&call.ip()) {
            continue;
        }
        // Registers written in the straight-line code before the call.
        let mut written: HashSet<Register> = HashSet::new();
        for prev in insns[n.saturating_sub(16)..n].iter().rev() {
            if !matches!(prev.flow_control(), FlowControl::Next) {
                break;
            }
            for r in factory.info(prev).used_registers() {
                if matches!(r.access(), iced_x86::OpAccess::Write | iced_x86::OpAccess::ReadWrite) {
                    written.insert(r.register().full_register());
                }
            }
        }
        let ni = INT_REGS_X86.iter().take_while(|r| written.contains(r)).count().max(1); // the receiver
        let nf = floats.iter().take_while(|r| written.contains(r)).count();
        let args: Vec<Arg> = (0..ni).map(Arg::Int).chain((0..nf).map(Arg::Float)).collect();
        let after: Vec<iced_x86::Instruction> = insns[n + 1..].iter().take(12).cloned().collect();
        let ri = INT_REGS_X86.iter().rposition(|&r| crate::disasm::read_after_call(&after, r).is_some()).map_or(0, |k| k + 1);
        let rf = floats.iter().rposition(|&r| crate::disasm::read_after_call(&after, r).is_some()).map_or(0, |k| k + 1);
        let res: Vec<Arg> = (0..ri).map(Arg::Int).chain((0..rf).map(Arg::Float)).collect();
        // Nothing read after it: the result may still be used further on, so leave it open.
        let results = (!res.is_empty()).then_some(res.as_slice());
        out.push((call.ip(), signature(&args, results, false)));
    }
    out
}

fn type_of(a: Arg) -> &'static str {
    match a {
        Arg::Int(_) => "undef8",
        Arg::Float(_) => "f64",
    }
}

/// Closures (`main.counter.func1`) get their captured variables through a
/// context pointer in RDX, outside the argument registers.
pub fn is_closure(name: &str) -> bool {
    name.rsplit('.').next().is_some_and(|last| last.strip_prefix("func").is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit())))
}

/// Functions the runtime calls that return nothing: `main.main` and package
/// initialisers. Without saying so, one ending in a tail call seems to return
/// whatever that call did.
pub fn returns_nothing(name: &str) -> bool {
    name == "main.main" || name.ends_with(".init") || name.rsplit_once(".init.").is_some_and(|(_, n)| n.chars().all(|c| c.is_ascii_digit()))
}

/// `<sig>` XML locking these argument registers, and the results when known
/// (`Some(&[])`: none).
pub fn signature(args: &[Arg], results: Option<&[Arg]>, closure: bool) -> String {
    let mut x = String::from("<sig>");
    match results {
        Some([]) => x += r#"<ret><typeref name="void"/></ret>"#,
        Some(res) => x += &ret_xml(res),
        None => {}
    }
    if closure {
        x += r#"<param name="closure" regs="RDX"><type name="" metatype="ptr" size="8"><typeref name="undef8"/></type></param>"#;
    }
    for (k, a) in args.iter().enumerate() {
        x += &format!(r#"<param name="param_{}" regs="{}"><typeref name="{}"/></param>"#, k + 1, a.reg(), type_of(*a));
    }
    x + "</sig>"
}

/// One result: its register. Several: a tuple type `results(undef8, float64)` whose
/// fields sit in consecutive words, joined from the registers (the engine
/// wants the highest-offset piece first).
fn ret_xml(res: &[Arg]) -> String {
    if let [one] = res {
        return format!(r#"<ret regs="{}"><typeref name="{}"/></ret>"#, one.reg(), type_of(*one));
    }
    let names: Vec<&str> = res.iter().map(|a| if type_of(*a) == "f64" { "float64" } else { "undef8" }).collect();
    let fields: String = res
        .iter()
        .enumerate()
        .map(|(k, a)| format!(r#"<field name="{k}" offset="{}"><typeref name="{}"/></field>"#, k * 8, type_of(*a)))
        .collect();
    let regs: Vec<String> = res.iter().rev().map(|a| a.reg()).collect();
    format!(
 // The engine names variables after a type's first letter: `rVar2`.
        r#"<ret regs="{}"><type name="results({})" metatype="struct" size="{}" alignment="8">{fields}</type></ret>"#,
        regs.join(","),
        names.join(", "),
        res.len() * 8
    )
}
