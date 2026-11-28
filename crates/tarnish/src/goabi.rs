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

/// `<sig>` XML locking these argument registers, leaving the results inferred.
pub fn signature(args: &[Arg]) -> String {
    let mut x = String::from("<sig>");
    for (k, a) in args.iter().enumerate() {
        let ty = match a {
            Arg::Int(_) => "undef8",
            Arg::Float(_) => "f64",
        };
        x += &format!(r#"<param name="param_{}" regs="{}"><typeref name="{ty}"/></param>"#, k + 1, a.reg());
    }
    x + "</sig>"
}
