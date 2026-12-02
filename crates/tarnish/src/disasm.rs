//! Instruction-level facts Tarnish needs without the full decompiler:
//! position-independent function fingerprints, the data each function
//! references, and what callers do with a callee's return registers.

use crate::loader::{Function, Image};
use iced_x86::{Code, Decoder, DecoderOptions, FlowControl, Instruction, OpKind, Register};

/// Bytes of a function, if its bounds are known and mapped.
pub fn function_bytes<'a>(img: &'a Image, f: &Function) -> Option<&'a [u8]> {
    let end = f.end?;
    let s = img.sections.iter().find(|s| f.addr >= s.addr && end <= s.addr + s.data.len() as u64)?;
    Some(&s.data[(f.addr - s.addr) as usize..(end - s.addr) as usize])
}

pub(crate) fn decode_all(bits: u32, bytes: &[u8], ip: u64) -> Vec<Instruction> {
    let mut d = Decoder::with_ip(bits, bytes, ip, DecoderOptions::NONE);
    let mut out = Vec::new();
    while d.can_decode() {
        let i = d.decode();
        if i.is_invalid() {
            break;
        }
        out.push(i);
    }
    out
}

/// One line of a disassembly listing.
#[derive(Debug, Clone)]
pub struct ListLine {
    pub addr: u64,
    pub bytes: Vec<u8>,
    /// Intel syntax, e.g. `call 0x140001260`; `db 0xcc` for bytes that don't decode.
    pub text: String,
    /// Where a call or jump goes, when it's a fixed address.
    pub target: Option<u64>,
}

/// Disassembles `data` (mapped at `addr`) into listing lines, at most `max`
/// instructions. Bytes that don't decode become one-byte `db` lines so the
/// listing stays in step with the bytes.
pub fn disassemble(bits: u32, addr: u64, data: &[u8], max: usize) -> Vec<ListLine> {
    use iced_x86::{Formatter, IntelFormatter};
    let mut fmt = IntelFormatter::new();
    fmt.options_mut().set_hex_prefix("0x");
    fmt.options_mut().set_hex_suffix("");
    fmt.options_mut().set_uppercase_hex(false);
    fmt.options_mut().set_space_after_operand_separator(true);
    fmt.options_mut().set_first_operand_char_index(8);
    fmt.options_mut().set_branch_leading_zeros(false);

    let mut out = Vec::with_capacity((data.len() / 4).min(max));
    let mut d = Decoder::with_ip(bits, data, addr, DecoderOptions::NONE);
    let mut text = String::new();
    while d.can_decode() && out.len() < max {
        let pos = d.position();
        let ins = d.decode();
        if ins.is_invalid() {
            out.push(ListLine { addr: addr + pos as u64, bytes: vec![data[pos]], text: format!("db      0x{:02x}", data[pos]), target: None });
            d.set_position(pos + 1).ok();
            d.set_ip(addr + pos as u64 + 1);
            continue;
        }
        text.clear();
        fmt.format(&ins, &mut text);
        let target = matches!(ins.op0_kind(), OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64)
            .then(|| ins.near_branch_target());
        out.push(ListLine { addr: ins.ip(), bytes: data[pos..pos + ins.len()].to_vec(), text: text.clone(), target });
    }
    out
}

/// Finds functions the unwind table doesn't list. Leaf functions (no stack
/// frame) need no `.pdata` entry, so in a stripped binary they're only
/// visible as targets of direct calls and tail jumps. Also gives every
/// function without known bounds an end: the next function's start, minus
/// trailing `int3` padding.
pub fn discover(img: &mut Image) {
    let exec: Vec<(u64, u64)> =
        img.sections.iter().filter(|s| s.exec).map(|s| (s.addr, s.addr + s.data.len() as u64)).collect();
    let in_text = |a: u64| exec.iter().any(|&(lo, hi)| a >= lo && a < hi);
    for _pass in 0..6 {
        assign_ends(img);
        let mut found = vec![];
        for f in img.functions.values() {
            let (Some(bytes), Some(end)) = (function_bytes(img, f), f.end) else { continue };
            for i in decode_all(img.bits, bytes, f.addr) {
                let leaves_fn = match i.flow_control() {
                    FlowControl::Call => true,
                    FlowControl::UnconditionalBranch => {
                        let t = i.near_branch_target();
                        t < f.addr || t >= end
                    }
                    _ => false,
                };
                if leaves_fn && matches!(i.op0_kind(), OpKind::NearBranch64 | OpKind::NearBranch32) {
                    let t = i.near_branch_target();
                    if in_text(t) && !img.functions.contains_key(&t) {
                        found.push(t);
                    }
                }
            }
        }
        if found.is_empty() {
            break;
        }
        for addr in found {
            img.functions.entry(addr).or_insert(Function { addr, end: None, name: None, mangled: None, aliases: vec![] });
        }
    }
    assign_ends(img);
}

fn assign_ends(img: &mut Image) {
    let starts: Vec<u64> = img.functions.keys().copied().collect();
    let mut updates = vec![];
    for (k, &a) in starts.iter().enumerate() {
        if img.functions[&a].end.is_some() {
            continue;
        }
        let Some(sec) = img.sections.iter().find(|s| s.exec && a >= s.addr && a < s.addr + s.data.len() as u64) else {
            continue;
        };
        let sec_end = sec.addr + sec.data.len() as u64;
        let mut end = starts.get(k + 1).copied().unwrap_or(sec_end).min(sec_end).min(a + 0x10000);
        while end > a + 1 && sec.data[(end - 1 - sec.addr) as usize] == 0xcc {
            end -= 1;
        }
        updates.push((a, end));
    }
    for (a, e) in updates {
        img.functions.get_mut(&a).unwrap().end = Some(e);
    }
}

/// A fingerprint of a function that survives being linked at a different
/// address: the bytes with every address-dependent field zeroed (RIP-relative
/// displacements, calls and jumps that leave the function, immediates that
/// look like pointers into the image). Same code from the same compiler ->
/// same fingerprint, whatever program it ended up in.
pub fn fingerprint(img: &Image, f: &Function) -> Option<(u64, u32)> {
    let bytes = function_bytes(img, f)?;
    if bytes.len() < 16 {
        return None; // too small to be distinctive
    }
    let end = f.end?;
    let mut masked = bytes.to_vec();
    let mut d = Decoder::with_ip(img.bits, bytes, f.addr, DecoderOptions::NONE);
    let lo = img.sections.iter().map(|s| s.addr).min().unwrap_or(0);
    let hi = img.sections.iter().map(|s| s.addr + s.data.len() as u64).max().unwrap_or(0);
    while d.can_decode() {
        let pos = d.position();
        let ins = d.decode();
        if ins.is_invalid() {
            return None;
        }
        let offs = d.get_constant_offsets(&ins);
        let mut zero = |off: usize, size: usize| {
            for b in &mut masked[pos + off..pos + off + size] {
                *b = 0;
            }
        };
        if offs.has_displacement() && (ins.is_ip_rel_memory_operand() || ins.memory_base() == Register::None) {
            zero(offs.displacement_offset(), offs.displacement_size());
        }
        if offs.has_immediate() {
            let branch = matches!(ins.op0_kind(), OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64);
            let mask = if branch {
                // Calls always; jumps only when they leave the function.
                let t = ins.near_branch_target();
                ins.is_call_near() || t < f.addr || t >= end
            } else {
                (0..ins.op_count())
                    .filter(|&k| {
                        matches!(
                            ins.op_kind(k),
                            OpKind::Immediate32 | OpKind::Immediate64 | OpKind::Immediate32to64
                        )
                    })
                    .any(|k| (lo..hi).contains(&ins.immediate(k)))
            };
            if mask {
                zero(offs.immediate_offset(), offs.immediate_size());
            }
        }
    }
    // FNV-1a
    let mut h: u64 = 0xcbf29ce484222325;
    for b in &masked {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    Some((h, bytes.len() as u32))
}

/// Addresses of data a function takes the address of or loads from
/// (RIP-relative operands), with the instruction that does it.
pub fn data_refs(img: &Image, f: &Function) -> Vec<u64> {
    let Some(bytes) = function_bytes(img, f) else { return vec![] };
    decode_all(img.bits, bytes, f.addr)
        .iter()
        .filter(|i| i.is_ip_rel_memory_operand())
        .map(|i| i.ip_rel_memory_address())
        .collect()
}

/// Direct call targets in a function, with the instructions that follow each call.
pub fn calls(img: &Image, f: &Function) -> Vec<(u64, Vec<Instruction>)> {
    let Some(bytes) = function_bytes(img, f) else { return vec![] };
    let ins = decode_all(img.bits, bytes, f.addr);
    let mut out = vec![];
    for (k, i) in ins.iter().enumerate() {
        if i.is_call_near() && i.op0_kind() == OpKind::NearBranch64 {
            let after: Vec<Instruction> = ins[k + 1..].iter().take(12).cloned().collect();
            out.push((i.near_branch_target(), after));
        }
    }
    out
}

/// Functions that return a Rust scalar pair (`Option<i32>`, `&str`,
/// `Result<u32, E>` ...) in RAX:RDX, judged from their callers: some call
/// site reads RDX after the call without setting it first. Windows' C
/// convention never returns in RDX, so that read only makes sense if the
/// callee put something there. Returns callee -> (RAX width, RDX width).
pub fn infer_pair_returns(img: &Image) -> std::collections::HashMap<u64, (u32, u32)> {
    let mut out: std::collections::HashMap<u64, (u32, u32)> = Default::default();
    for f in img.functions.values() {
        for (callee, after) in calls(img, f) {
            let Some(rdx) = read_after_call(&after, Register::RDX) else { continue };
            // Calls that never return (panics) are followed by unrelated code.
            let name = img.functions.get(&callee).and_then(|c| c.name.as_deref()).unwrap_or("");
            if ["panic", "fail", "abort", "unwrap_failed", "expect_failed", "handle_error", "capacity_overflow", "oom"]
                .iter()
                .any(|k| name.contains(k))
            {
                continue;
            }
            let rax = read_after_call(&after, Register::RAX).unwrap_or(8);
            let e = out.entry(callee).or_insert((0, 0));
            e.0 = e.0.max(rax);
            e.1 = e.1.max(rdx);
        }
    }
    out
}

/// After a call returns, does the caller read `reg` (or part of it) before
/// overwriting it? Returns the width read, in bytes.
pub fn read_after_call(after: &[Instruction], reg: Register) -> Option<u32> {
    use iced_x86::InstructionInfoFactory;
    let mut factory = InstructionInfoFactory::new();
    for i in after {
        // Control flow merges or leaves: stop, we only trust straight-line code.
        if !matches!(i.flow_control(), FlowControl::Next) {
            return None;
        }
        let info = factory.info(i);
        let mut read = None;
        let mut written = false;
        for r in info.used_registers() {
            if r.register().full_register() != reg {
                continue;
            }
            match r.access() {
                iced_x86::OpAccess::Read | iced_x86::OpAccess::CondRead | iced_x86::OpAccess::ReadWrite | iced_x86::OpAccess::ReadCondWrite => {
                    read = Some(r.register().size() as u32);
                }
                iced_x86::OpAccess::Write | iced_x86::OpAccess::CondWrite => written = true,
                _ => {}
            }
        }
        // `xor edx, edx` reads its operands but only to zero the register.
        let zeroing = matches!(i.code(), Code::Xor_r32_rm32 | Code::Xor_r64_rm64)
            && i.op0_register().full_register() == reg
            && i.op1_register().full_register() == reg;
        if let Some(w) = read {
            if !zeroing {
                return Some(w);
            }
        }
        if written {
            return None;
        }
    }
    None
}

/// For a function LLVM gave extra arguments loaded from a vtable: at its
/// first direct call site, the argument registers (0 = RCX, 1 = RDX, 2 = R8,
/// 3 = R9; Windows x64) last set by a load `mov reg, [base + offset]` with an
/// 8-aligned offset past the vtable header, and that offset.
pub fn vtable_slot_args(img: &Image, callee: u64) -> Option<Vec<(usize, u64)>> {
    if img.bits != 64 {
        return None;
    }
    let regs = [Register::RCX, Register::RDX, Register::R8, Register::R9];
    for s in img.sections.iter().filter(|s| s.exec) {
        let ins = decode_all(64, &s.data, s.addr);
        for (k, call) in ins.iter().enumerate() {
            if call.flow_control() != FlowControl::Call || call.near_branch_target() != callee || call.op0_kind() != OpKind::NearBranch64 {
                continue;
            }
            let mut found: Vec<(usize, u64)> = vec![];
            let mut seen = [false; 4];
            for prev in ins[k.saturating_sub(24)..k].iter().rev() {
                if matches!(prev.flow_control(), FlowControl::Call | FlowControl::UnconditionalBranch | FlowControl::Return) {
                    break;
                }
                let dst = prev.op0_register().full_register();
                let Some(r) = regs.iter().position(|&x| x == dst) else { continue };
                if seen[r] || prev.op_count() < 2 {
                    continue;
                }
                seen[r] = true;
                let is_load = matches!(prev.code(), Code::Mov_r64_rm64) && prev.op1_kind() == OpKind::Memory;
                let off = prev.memory_displacement64();
                if is_load && prev.memory_index() == Register::None && off.is_multiple_of(8) && (24..0x1000).contains(&off) {
                    found.push((r, off));
                }
            }
            found.sort_unstable();
            return (!found.is_empty()).then_some(found);
        }
    }
    None
}
