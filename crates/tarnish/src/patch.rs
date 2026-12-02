//! Binary patching: change bytes of the open program and save a patched copy.
//!
//! Edits are given at virtual addresses (what the listing and decompiler
//! show) and mapped back to file offsets through the PE section table or the
//! ELF program headers. Only bytes that exist in the file can be patched;
//! zero-filled memory (`.bss`, the tail of a section) has nowhere to go.
//!
//! An edit is one of:
//! - hex bytes: `90 90`, `e8 00 00 00 00`, `c3`
//! - an instruction (a small x86 assembler): `nop`, `ret`, `int3`,
//!   `jmp 0x140001234`, `call 0x...`, `je 0x...` (any `jcc`),
//!   `mov eax, 1`, `xor eax, eax`, `push 5`, several joined by `;`
//! - a shortcut on the instruction already there: `nop` an instruction
//!   (filled to its length), `flip` a conditional jump (`je` <-> `jne`),
//!   `always` (a conditional jump that always jumps), `never` (one that
//!   never does), `ret N` at a function's start (return N right away)
//!
//! A replacement shorter than the instructions it overwrites is padded with
//! `nop`s to the end of the last one, so the listing stays in step.

use anyhow::{anyhow, bail, Context, Result};
use iced_x86::{Code, Decoder, DecoderOptions, Encoder, FlowControl, Instruction, Register};
use std::path::{Path, PathBuf};

/// One change, in the order made.
#[derive(Debug, Clone)]
pub struct Patch {
    pub addr: u64,
    pub old: Vec<u8>,
    pub new: Vec<u8>,
    /// What was asked for, e.g. `flip` or `mov eax, 1`.
    pub what: String,
}

/// A file mapping: `len` bytes at virtual `addr` come from file offset `off`.
#[derive(Debug, Clone, Copy)]
struct Mapping {
    addr: u64,
    off: usize,
    len: usize,
}

/// The program's file bytes with patches applied.
pub struct Patcher {
    pub path: PathBuf,
    bytes: Vec<u8>,
    map: Vec<Mapping>,
    bits: u32,
    pe_checksum: Option<usize>,
    pub patches: Vec<Patch>,
}

impl Patcher {
    pub fn open(path: &Path) -> Result<Self> {
        let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        Self::from_bytes(path, bytes)
    }

    pub fn from_bytes(path: &Path, bytes: Vec<u8>) -> Result<Self> {
        let mut map = vec![];
        let mut pe_checksum = None;
        let bits;
        match goblin::Object::parse(&bytes).context("parsing executable")? {
            goblin::Object::PE(pe) => {
                bits = if pe.is_64 { 64 } else { 32 };
                for s in &pe.sections {
                    let len = (s.size_of_raw_data as usize).min(if s.virtual_size == 0 { usize::MAX } else { s.virtual_size as usize });
                    map.push(Mapping { addr: pe.image_base as u64 + s.virtual_address as u64, off: s.pointer_to_raw_data as usize, len });
                }
                // CheckSum sits 64 bytes into the optional header.
                let pe_off = u32::from_le_bytes(bytes.get(0x3c..0x40).context("short PE")?.try_into()?) as usize;
                pe_checksum = Some(pe_off + 24 + 64);
            }
            goblin::Object::Elf(elf) => {
                bits = if elf.is_64 { 64 } else { 32 };
                for ph in &elf.program_headers {
                    if ph.p_type == goblin::elf::program_header::PT_LOAD && ph.p_filesz > 0 {
                        map.push(Mapping { addr: ph.p_vaddr, off: ph.p_offset as usize, len: ph.p_filesz as usize });
                    }
                }
            }
            _ => bail!("only Windows (PE) and Linux (ELF) programs can be patched"),
        }
        map.retain(|m| m.off < bytes.len());
        for m in &mut map {
            m.len = m.len.min(bytes.len() - m.off);
        }
        Ok(Self { path: path.to_path_buf(), bytes, map, bits, pe_checksum, patches: vec![] })
    }

    /// File offset of `len` bytes at `addr`, if they're all in the file.
    pub fn offset(&self, addr: u64, len: usize) -> Result<usize> {
        let m = self
            .map
            .iter()
            .find(|m| addr >= m.addr && addr < m.addr + m.len as u64)
            .ok_or_else(|| anyhow!("{addr:#x} isn't backed by bytes in the file (not in a section, or zero-filled memory)"))?;
        let start = (addr - m.addr) as usize;
        if start + len > m.len {
            bail!("{len} bytes at {addr:#x} run past the end of the file's data for that section");
        }
        Ok(m.off + start)
    }

    /// Current bytes (patches applied) at `addr`.
    pub fn read(&self, addr: u64, len: usize) -> Result<&[u8]> {
        let o = self.offset(addr, len)?;
        Ok(&self.bytes[o..o + len])
    }

    /// Writes `new` at `addr` and records it.
    pub fn write(&mut self, addr: u64, new: Vec<u8>, what: &str) -> Result<&Patch> {
        let o = self.offset(addr, new.len())?;
        let old = self.bytes[o..o + new.len()].to_vec();
        self.bytes[o..o + new.len()].copy_from_slice(&new);
        self.patches.push(Patch { addr, old, new, what: what.to_string() });
        Ok(self.patches.last().unwrap())
    }

    /// Takes back the latest patch; returns it so callers can restore `old`.
    pub fn undo(&mut self) -> Option<Patch> {
        let p = self.patches.pop()?;
        if let Ok(o) = self.offset(p.addr, p.old.len()) {
            self.bytes[o..o + p.old.len()].copy_from_slice(&p.old);
        }
        Some(p)
    }

    /// Works out the bytes for an edit at `addr` (see the module docs).
    pub fn assemble_at(&self, addr: u64, edit: &str) -> Result<Vec<u8>> {
        let edit = edit.trim();
        let lower = edit.to_ascii_lowercase();
        let here = || self.instruction_at(addr);
        let bytes = match lower.as_str() {
            "" => bail!("nothing to write"),
            "nop" | "nop instruction" => {
                let ins = here()?;
                vec![0x90; ins.len()]
            }
            "flip" => flip_jump(&self.raw_instruction(addr)?)?,
            "always" | "always jump" => always_jump(&here()?, self.bits)?,
            "never" | "never jump" => {
                let ins = here()?;
                if ins.flow_control() != FlowControl::ConditionalBranch {
                    bail!("the instruction at {addr:#x} isn't a conditional jump");
                }
                vec![0x90; ins.len()]
            }
            _ => {
                if let Some(v) = lower.strip_prefix("ret ").or_else(|| lower.strip_prefix("return ")) {
                    let v = parse_int(v.trim()).ok_or_else(|| anyhow!("`ret N` needs a number, got `{v}`"))?;
                    return_value(v, self.bits)
                } else if let Some(b) = parse_hex_bytes(edit) {
                    b
                } else {
                    assemble(edit, addr, self.bits)?
                }
            }
        };
        self.pad_to_instruction(addr, bytes)
    }

    /// Assembles `edit` and writes it at `addr`.
    pub fn apply(&mut self, addr: u64, edit: &str) -> Result<&Patch> {
        let bytes = self.assemble_at(addr, edit)?;
        self.write(addr, bytes, edit.trim())
    }

    /// The patched file, with the PE checksum brought up to date when the
    /// original had one (drivers and some loaders check it).
    pub fn patched_bytes(&self) -> Vec<u8> {
        let mut out = self.bytes.clone();
        if let Some(at) = self.pe_checksum {
            if out.get(at..at + 4).is_some_and(|c| c != [0, 0, 0, 0]) {
                let sum = pe_checksum(&out, at);
                out[at..at + 4].copy_from_slice(&sum.to_le_bytes());
            }
        }
        out
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if path == self.path {
            bail!("refusing to overwrite the original; save the patched copy under another name");
        }
        std::fs::write(path, self.patched_bytes()).with_context(|| format!("writing {}", path.display()))
    }

    /// `foo.exe` -> `foo.patched.exe`
    pub fn default_output(&self) -> PathBuf {
        let stem = self.path.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "program".into());
        let name = match self.path.extension() {
            Some(e) => format!("{stem}.patched.{}", e.to_string_lossy()),
            None => format!("{stem}.patched"),
        };
        self.path.with_file_name(name)
    }

    fn raw_instruction(&self, addr: u64) -> Result<Vec<u8>> {
        let ins = self.instruction_at(addr)?;
        Ok(self.read(addr, ins.len())?.to_vec())
    }

    fn instruction_at(&self, addr: u64) -> Result<Instruction> {
        let o = self.offset(addr, 1)?;
        let end = (o + 15).min(self.bytes.len());
        let mut d = Decoder::with_ip(self.bits, &self.bytes[o..end], addr, DecoderOptions::NONE);
        let ins = d.decode();
        if ins.is_invalid() {
            bail!("no valid instruction at {addr:#x}");
        }
        Ok(ins)
    }

    /// Pads `bytes` with `nop`s up to the end of the last instruction they
    /// overlap, so no half instruction is left behind.
    fn pad_to_instruction(&self, addr: u64, mut bytes: Vec<u8>) -> Result<Vec<u8>> {
        let mut at = addr;
        let end = addr + bytes.len() as u64;
        while at < end {
            match self.instruction_at(at) {
                Ok(ins) => at += ins.len() as u64,
                Err(_) => return Ok(bytes), // data, not code: write exactly what was given
            }
        }
        if at > end && self.offset(addr, (at - addr) as usize).is_ok() {
            bytes.resize((at - addr) as usize, 0x90);
        }
        Ok(bytes)
    }
}

fn parse_int(s: &str) -> Option<i64> {
    let s = s.trim().replace('_', "");
    let (neg, s) = match s.strip_prefix('-') {
        Some(r) => (true, r.to_string()),
        None => (false, s),
    };
    let v = if let Some(h) = s.strip_prefix("0x") {
        i64::from_str_radix(h, 16).ok()?
    } else if let Some(h) = s.strip_suffix('h') {
        i64::from_str_radix(h, 16).ok()?
    } else {
        s.parse::<i64>().ok()?
    };
    Some(if neg { -v } else { v })
}

/// `90 90`, `9090`, `e8 00 00 00 00`: only hex digits and spaces, an even count.
fn parse_hex_bytes(s: &str) -> Option<Vec<u8>> {
    let digits: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if digits.is_empty() || !digits.len().is_multiple_of(2) || !digits.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    // A lone mnemonic made of hex letters ("add", "dec") isn't bytes.
    if !s.contains(' ') && digits.len() < 4 && digits.chars().any(|c| c.is_ascii_alphabetic()) {
        return None;
    }
    (0..digits.len()).step_by(2).map(|i| u8::from_str_radix(&digits[i..i + 2], 16).ok()).collect()
}

/// `je` <-> `jne` and friends: the condition code's low bit.
fn flip_jump(b: &[u8]) -> Result<Vec<u8>> {
    let mut out = b.to_vec();
    match b {
        [0x70..=0x7f, _] => out[0] ^= 1,
        [0x0f, 0x80..=0x8f, ..] => out[1] ^= 1,
        _ => bail!("not a conditional jump (je/jne/jl/...), can't flip it"),
    }
    Ok(out)
}

/// A conditional jump that always jumps, same length.
fn always_jump(ins: &Instruction, bits: u32) -> Result<Vec<u8>> {
    if ins.flow_control() != FlowControl::ConditionalBranch {
        bail!("the instruction at {:#x} isn't a conditional jump", ins.ip());
    }
    let target = ins.near_branch_target();
    let len = ins.len();
    let code = if len == 2 { short_jmp(bits) } else { near_jmp(bits) };
    let mut b = encode(Instruction::with_branch(code, target)?, ins.ip(), bits)?;
    if b.len() > len {
        bail!("the jump doesn't fit in {len} bytes");
    }
    b.resize(len, 0x90);
    Ok(b)
}

/// `mov eax, v; ret` (or `xor eax, eax; ret` for 0).
fn return_value(v: i64, bits: u32) -> Vec<u8> {
    let mut b = if v == 0 {
        vec![0x31, 0xc0]
    } else if (i32::MIN as i64..=u32::MAX as i64).contains(&v) {
        let mut b = vec![0xb8];
        b.extend_from_slice(&(v as u32).to_le_bytes());
        if bits == 64 && v < 0 {
            // mov rax, sign-extended imm32
            b = vec![0x48, 0xc7, 0xc0];
            b.extend_from_slice(&(v as i32).to_le_bytes());
        }
        b
    } else {
        let mut b = vec![0x48, 0xb8];
        b.extend_from_slice(&v.to_le_bytes());
        b
    };
    b.push(0xc3);
    b
}

fn short_jmp(bits: u32) -> Code {
    if bits == 64 { Code::Jmp_rel8_64 } else { Code::Jmp_rel8_32 }
}

fn near_jmp(bits: u32) -> Code {
    if bits == 64 { Code::Jmp_rel32_64 } else { Code::Jmp_rel32_32 }
}

fn encode(ins: Instruction, ip: u64, bits: u32) -> Result<Vec<u8>> {
    let mut e = Encoder::new(bits);
    e.encode(&ins, ip).map_err(|err| anyhow!("can't encode: {err}"))?;
    Ok(e.take_buffer())
}

fn register(name: &str) -> Option<Register> {
    use Register::*;
    let all = [
        ("rax", RAX), ("rbx", RBX), ("rcx", RCX), ("rdx", RDX), ("rsi", RSI), ("rdi", RDI), ("rbp", RBP), ("rsp", RSP),
        ("r8", R8), ("r9", R9), ("r10", R10), ("r11", R11), ("r12", R12), ("r13", R13), ("r14", R14), ("r15", R15),
        ("eax", EAX), ("ebx", EBX), ("ecx", ECX), ("edx", EDX), ("esi", ESI), ("edi", EDI), ("ebp", EBP), ("esp", ESP),
        ("r8d", R8D), ("r9d", R9D), ("r10d", R10D), ("r11d", R11D), ("r12d", R12D), ("r13d", R13D), ("r14d", R14D), ("r15d", R15D),
        ("al", AL), ("bl", BL), ("cl", CL), ("dl", DL),
    ];
    all.iter().find(|(n, _)| *n == name).map(|(_, r)| *r)
}

/// A small assembler: one or more instructions separated by `;`.
pub fn assemble(text: &str, addr: u64, bits: u32) -> Result<Vec<u8>> {
    let mut out = vec![];
    for part in text.split(';').map(str::trim).filter(|p| !p.is_empty()) {
        let ip = addr + out.len() as u64;
        let b = assemble_one(part, ip, bits).with_context(|| format!("assembling `{part}`"))?;
        out.extend(b);
    }
    if out.is_empty() {
        bail!("nothing to assemble");
    }
    Ok(out)
}

fn assemble_one(text: &str, ip: u64, bits: u32) -> Result<Vec<u8>> {
    let t = text.to_ascii_lowercase();
    let (mn, rest) = t.split_once(char::is_whitespace).map(|(a, b)| (a, b.trim())).unwrap_or((t.as_str(), ""));
    let ops: Vec<&str> = if rest.is_empty() { vec![] } else { rest.split(',').map(str::trim).collect() };
    let b64 = bits == 64;
    let ins = match (mn, ops.as_slice()) {
        ("nop", []) => return Ok(vec![0x90]),
        ("ret", []) => return Ok(vec![0xc3]),
        ("int3", []) => return Ok(vec![0xcc]),
        ("leave", []) => return Ok(vec![0xc9]),
        ("jmp" | "call", [target]) => {
            let target = parse_int(target).ok_or_else(|| anyhow!("`{mn}` needs an address"))? as u64;
            if mn == "call" {
                Instruction::with_branch(if b64 { Code::Call_rel32_64 } else { Code::Call_rel32_32 }, target)?
            } else {
                // Short if it reaches, else near.
                let short = Instruction::with_branch(short_jmp(bits), target)?;
                if let Ok(b) = encode(short, ip, bits) {
                    return Ok(b);
                }
                Instruction::with_branch(near_jmp(bits), target)?
            }
        }
        (j, [target]) if jcc(j, false, b64).is_some() => {
            let target = parse_int(target).ok_or_else(|| anyhow!("`{j}` needs an address"))? as u64;
            if let Ok(b) = encode(Instruction::with_branch(jcc(j, true, b64).unwrap(), target)?, ip, bits) {
                return Ok(b);
            }
            Instruction::with_branch(jcc(j, false, b64).unwrap(), target)?
        }
        ("push", [v]) if parse_int(v).is_some() => {
            let v = parse_int(v).unwrap();
            Instruction::with1(if b64 { Code::Pushq_imm32 } else { Code::Pushd_imm32 }, v as i32)?
        }
        ("push" | "pop", [r]) if register(r).is_some() => {
            let r = register(r).unwrap();
            let code = match (mn, b64) {
                ("push", true) => Code::Push_r64,
                ("push", false) => Code::Push_r32,
                (_, true) => Code::Pop_r64,
                _ => Code::Pop_r32,
            };
            Instruction::with1(code, r)?
        }
        ("mov", [r, v]) if register(r).is_some() && parse_int(v).is_some() => {
            let r = register(r).unwrap();
            let v = parse_int(v).unwrap();
            if r.is_gpr64() {
                if i32::try_from(v).is_ok() {
                    Instruction::with2(Code::Mov_rm64_imm32, r, v as i32)?
                } else {
                    Instruction::with2(Code::Mov_r64_imm64, r, v as u64)?
                }
            } else if r.is_gpr32() {
                Instruction::with2(Code::Mov_r32_imm32, r, v as u32)?
            } else {
                Instruction::with2(Code::Mov_r8_imm8, r, v as u32)?
            }
        }
        ("mov" | "xor" | "add" | "sub" | "cmp" | "test", [a, b]) if register(a).is_some() && register(b).is_some() => {
            let (a, b) = (register(a).unwrap(), register(b).unwrap());
            if a.is_gpr64() != b.is_gpr64() || a.is_gpr32() != b.is_gpr32() {
                bail!("registers of different sizes");
            }
            let w64 = a.is_gpr64();
            let code = match (mn, w64) {
                ("mov", true) => Code::Mov_r64_rm64,
                ("mov", false) => Code::Mov_r32_rm32,
                ("xor", true) => Code::Xor_r64_rm64,
                ("xor", false) => Code::Xor_r32_rm32,
                ("add", true) => Code::Add_r64_rm64,
                ("add", false) => Code::Add_r32_rm32,
                ("sub", true) => Code::Sub_r64_rm64,
                ("sub", false) => Code::Sub_r32_rm32,
                ("cmp", true) => Code::Cmp_r64_rm64,
                ("cmp", false) => Code::Cmp_r32_rm32,
                ("test", true) => Code::Test_rm64_r64,
                _ => Code::Test_rm32_r32,
            };
            Instruction::with2(code, a, b)?
        }
        ("add" | "sub" | "cmp", [r, v]) if register(r).is_some() && parse_int(v).is_some() => {
            let r = register(r).unwrap();
            let v = parse_int(v).unwrap() as i32;
            let code = match (mn, r.is_gpr64()) {
                ("add", true) => Code::Add_rm64_imm32,
                ("add", false) => Code::Add_rm32_imm32,
                ("sub", true) => Code::Sub_rm64_imm32,
                ("sub", false) => Code::Sub_rm32_imm32,
                ("cmp", true) => Code::Cmp_rm64_imm32,
                _ => Code::Cmp_rm32_imm32,
            };
            Instruction::with2(code, r, v)?
        }
        _ => bail!(
            "not understood; write hex bytes (`90 90`) or one of: nop, ret, int3, jmp/call/jcc ADDR, \
             mov/add/sub/cmp REG, N, mov/xor/add/sub/cmp/test REG, REG, push/pop REG, push N"
        ),
    };
    encode(ins, ip, bits)
}

/// Code for a conditional jump mnemonic, short (rel8) or near (rel32).
fn jcc(m: &str, short: bool, b64: bool) -> Option<Code> {
    use Code::*;
    let (s64, n64, s32, n32) = match m {
        "je" | "jz" => (Je_rel8_64, Je_rel32_64, Je_rel8_32, Je_rel32_32),
        "jne" | "jnz" => (Jne_rel8_64, Jne_rel32_64, Jne_rel8_32, Jne_rel32_32),
        "jl" | "jnge" => (Jl_rel8_64, Jl_rel32_64, Jl_rel8_32, Jl_rel32_32),
        "jge" | "jnl" => (Jge_rel8_64, Jge_rel32_64, Jge_rel8_32, Jge_rel32_32),
        "jle" | "jng" => (Jle_rel8_64, Jle_rel32_64, Jle_rel8_32, Jle_rel32_32),
        "jg" | "jnle" => (Jg_rel8_64, Jg_rel32_64, Jg_rel8_32, Jg_rel32_32),
        "jb" | "jc" | "jnae" => (Jb_rel8_64, Jb_rel32_64, Jb_rel8_32, Jb_rel32_32),
        "jae" | "jnc" | "jnb" => (Jae_rel8_64, Jae_rel32_64, Jae_rel8_32, Jae_rel32_32),
        "jbe" | "jna" => (Jbe_rel8_64, Jbe_rel32_64, Jbe_rel8_32, Jbe_rel32_32),
        "ja" | "jnbe" => (Ja_rel8_64, Ja_rel32_64, Ja_rel8_32, Ja_rel32_32),
        "js" => (Js_rel8_64, Js_rel32_64, Js_rel8_32, Js_rel32_32),
        "jns" => (Jns_rel8_64, Jns_rel32_64, Jns_rel8_32, Jns_rel32_32),
        "jo" => (Jo_rel8_64, Jo_rel32_64, Jo_rel8_32, Jo_rel32_32),
        "jno" => (Jno_rel8_64, Jno_rel32_64, Jno_rel8_32, Jno_rel32_32),
        "jp" | "jpe" => (Jp_rel8_64, Jp_rel32_64, Jp_rel8_32, Jp_rel32_32),
        "jnp" | "jpo" => (Jnp_rel8_64, Jnp_rel32_64, Jnp_rel8_32, Jnp_rel32_32),
        _ => return None,
    };
    Some(match (short, b64) {
        (true, true) => s64,
        (false, true) => n64,
        (true, false) => s32,
        (false, false) => n32,
    })
}

/// The PE image checksum (the algorithm `CheckSumMappedFile` uses), with
/// the checksum field at `at` counted as zero.
fn pe_checksum(b: &[u8], at: usize) -> u32 {
    let mut sum: u64 = 0;
    let mut i = 0;
    while i < b.len() {
        let word = if i == at || i == at + 2 {
            0
        } else if i + 1 < b.len() {
            u16::from_le_bytes([b[i], b[i + 1]]) as u64
        } else {
            b[i] as u64
        };
        sum += word;
        sum = (sum & 0xffff) + (sum >> 16);
        i += 2;
    }
    sum = (sum & 0xffff) + (sum >> 16);
    (sum as u32).wrapping_add(b.len() as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_and_asm() {
        assert_eq!(parse_hex_bytes("90 90"), Some(vec![0x90, 0x90]));
        assert_eq!(parse_hex_bytes("e800000000"), Some(vec![0xe8, 0, 0, 0, 0]));
        assert_eq!(parse_hex_bytes("add"), None);
        assert_eq!(assemble("xor eax, eax; ret", 0x1000, 64).unwrap(), vec![0x33, 0xc0, 0xc3]);
        assert_eq!(assemble("mov eax, 1", 0x1000, 64).unwrap(), vec![0xb8, 1, 0, 0, 0]);
        assert_eq!(assemble("jmp 0x1010", 0x1000, 64).unwrap(), vec![0xeb, 0x0e]);
        assert_eq!(assemble("jmp 0x2000", 0x1000, 64).unwrap(), vec![0xe9, 0xfb, 0x0f, 0, 0]);
        assert_eq!(assemble("je 0x1010", 0x1000, 64).unwrap(), vec![0x74, 0x0e]);
        assert_eq!(assemble("call 0x1000", 0x1000, 64).unwrap(), vec![0xe8, 0xfb, 0xff, 0xff, 0xff]);
        assert!(assemble("frobnicate", 0x1000, 64).is_err());
    }

    #[test]
    fn jumps() {
        assert_eq!(flip_jump(&[0x74, 0x10]).unwrap(), vec![0x75, 0x10]);
        assert_eq!(flip_jump(&[0x0f, 0x84, 1, 0, 0, 0]).unwrap(), vec![0x0f, 0x85, 1, 0, 0, 0]);
        assert!(flip_jump(&[0x90]).is_err());
        let mut d = Decoder::with_ip(64, &[0x0f, 0x84, 0x10, 0, 0, 0], 0x1000, DecoderOptions::NONE);
        let b = always_jump(&d.decode(), 64).unwrap();
        // jmp rel32 to the same target (0x1016), padded to 6 bytes
        assert_eq!(b, vec![0xe9, 0x11, 0, 0, 0, 0x90]);
        assert_eq!(return_value(0, 64), vec![0x31, 0xc0, 0xc3]);
        assert_eq!(return_value(1, 64), vec![0xb8, 1, 0, 0, 0, 0xc3]);
    }
}
