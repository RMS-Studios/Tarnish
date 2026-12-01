//! Go's DWARF debug info: real parameter names, result names and types.
//!
//! `go build` keeps DWARF unless told otherwise (`-ldflags=-w`), compressed
//! with zlib: `.zdebug_*` sections on Windows, `SHF_COMPRESSED` `.debug_*`
//! sections on Linux. Every function is a `DW_TAG_subprogram` whose formal
//! parameters include its results, marked `DW_AT_variable_parameter`.
//!
//! Go's DWARF types are mostly ordinary: base types, pointers, structs. Go
//! models its own multi-word types as structs too: `string` is
//! `{str *uint8; len int}`, `[]int` is `{array *int; len int; cap int}`, and
//! an interface type is a typedef of `runtime.iface` / `runtime.eface`.
//!
//! From that this module builds, for each function, an exact engine
//! signature: types defined in the engine, and each argument and result
//! assigned registers by the register ABI (`goabi`): every scalar field of
//! a value takes the next integer or float register, in order.

use crate::goabi::INT_REGS;
use gimli::{AttributeValue, EndianSlice, LittleEndian};
use std::collections::{HashMap, HashSet};
use std::io::Read;

/// Raw DWARF sections by name (`.debug_info`), decompressed.
pub type Sections = HashMap<String, Vec<u8>>;

/// Finds Go's DWARF sections in an executable and decompresses them.
pub fn sections(bytes: &[u8]) -> Sections {
    let mut out = Sections::new();
    match goblin::Object::parse(bytes) {
        Ok(goblin::Object::PE(pe)) => {
            for s in &pe.sections {
                let Ok(name) = s.name() else { continue };
                // The raw size is padded to FileAlignment; the virtual size is exact.
                let start = s.pointer_to_raw_data as usize;
                let len = if s.virtual_size == 0 { s.size_of_raw_data } else { s.virtual_size.min(s.size_of_raw_data) } as usize;
                let Some(raw) = bytes.get(start..start + len) else { continue };
                if let Some(rest) = name.strip_prefix(".zdebug_") {
                    if let Some(d) = zdebug(raw) {
                        out.insert(format!(".debug_{rest}"), d);
                    }
                } else if name.starts_with(".debug_") {
                    out.insert(name.to_string(), raw.to_vec());
                }
            }
        }
        Ok(goblin::Object::Elf(elf)) => {
            for sh in &elf.section_headers {
                let Some(name) = elf.shdr_strtab.get_at(sh.sh_name) else { continue };
                let Some(raw) = bytes.get(sh.sh_offset as usize..(sh.sh_offset + sh.sh_size) as usize) else { continue };
                const SHF_COMPRESSED: u64 = 0x800;
                if let Some(rest) = name.strip_prefix(".zdebug_") {
                    if let Some(d) = zdebug(raw) {
                        out.insert(format!(".debug_{rest}"), d);
                    }
                } else if name.starts_with(".debug_") {
                    if sh.sh_flags & SHF_COMPRESSED != 0 {
                        // Elf64_Chdr: type u32 (1 = zlib), reserved u32, size u64, align u64.
                        if raw.len() > 24 && raw[0] == 1 {
                            if let Some(d) = inflate(&raw[24..]) {
                                out.insert(name.to_string(), d);
                            }
                        }
                    } else {
                        out.insert(name.to_string(), raw.to_vec());
                    }
                }
            }
        }
        _ => {}
    }
    out
}

/// `.zdebug_*`: "ZLIB", the uncompressed size (big-endian u64), zlib data.
fn zdebug(raw: &[u8]) -> Option<Vec<u8>> {
    if raw.len() > 12 && &raw[..4] == b"ZLIB" {
        inflate(&raw[12..])
    } else {
        Some(raw.to_vec())
    }
}

fn inflate(z: &[u8]) -> Option<Vec<u8>> {
    let mut out = vec![];
    flate2::read::ZlibDecoder::new(z).read_to_end(&mut out).ok()?;
    Some(out)
}

/// The parts of one DWARF entry Tarnish uses.
#[derive(Default, Debug, Clone)]
struct Die {
    tag: u16,
    name: String,
    size: Option<u64>,
    ty: Option<u64>,
    encoding: u8,
    member_offset: u64,
    is_result: bool,
    count: Option<u64>,
    low_pc: Option<u64>,
    /// DW_AT_abstract_origin: an inlinable function's out-of-line copy keeps
    /// its name, parameters' names and types on the abstract entry.
    origin: Option<u64>,
    children: Vec<u64>,
}

/// One parameter or result: its Go name and type (a DWARF offset).
#[derive(Debug, Clone)]
pub struct Var {
    pub name: String,
    ty: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct Func {
    pub name: String,
    pub params: Vec<Var>,
    pub results: Vec<Var>,
}

pub struct GoDwarf {
    dies: HashMap<u64, Die>,
    pub funcs: HashMap<u64, Func>,
}

impl GoDwarf {
    pub fn parse(secs: &Sections) -> Option<GoDwarf> {
        secs.get(".debug_info")?;
        let load = |id: gimli::SectionId| -> Result<EndianSlice<'_, LittleEndian>, gimli::Error> {
            Ok(EndianSlice::new(secs.get(id.name()).map(Vec::as_slice).unwrap_or(&[]), LittleEndian))
        };
        let dwarf = gimli::Dwarf::load(load).ok()?;
        let mut dies: HashMap<u64, Die> = HashMap::new();
        let mut units = dwarf.units();
        while let Ok(Some(header)) = units.next() {
            let Ok(unit) = dwarf.unit(header) else { continue };
            let mut cursor = unit.entries();
            let mut stack: Vec<u64> = vec![];
            let mut depth = 0isize;
            while let Ok(Some((delta, e))) = cursor.next_dfs() {
                depth += delta;
                let Some(off) = e.offset().to_debug_info_offset(&unit.header).map(|o| o.0 as u64) else { continue };
                stack.truncate(depth.max(0) as usize);
                if let Some(&parent) = stack.last() {
                    if let Some(p) = dies.get_mut(&parent) {
                        p.children.push(off);
                    }
                }
                let mut d = Die { tag: e.tag().0, ..Default::default() };
                let mut attrs = e.attrs();
                while let Ok(Some(a)) = attrs.next() {
                    match a.name() {
                        gimli::DW_AT_name => {
                            if let Ok(s) = dwarf.attr_string(&unit, a.value()) {
                                d.name = s.to_string_lossy().into_owned();
                            }
                        }
                        gimli::DW_AT_byte_size => d.size = a.udata_value(),
                        gimli::DW_AT_count => d.count = a.udata_value(),
                        gimli::DW_AT_upper_bound => d.count = a.udata_value().map(|u| u + 1),
                        gimli::DW_AT_data_member_location => d.member_offset = a.udata_value().unwrap_or(0),
                        gimli::DW_AT_variable_parameter => d.is_result = matches!(a.value(), AttributeValue::Flag(true)),
                        gimli::DW_AT_encoding => {
                            if let AttributeValue::Encoding(enc) = a.value() {
                                d.encoding = enc.0;
                            }
                        }
                        gimli::DW_AT_low_pc => d.low_pc = dwarf.attr_address(&unit, a.value()).ok().flatten(),
                        gimli::DW_AT_abstract_origin => {
                            d.origin = match a.value() {
                                AttributeValue::UnitRef(o) => o.to_debug_info_offset(&unit.header).map(|o| o.0 as u64),
                                AttributeValue::DebugInfoRef(o) => Some(o.0 as u64),
                                _ => None,
                            }
                        }
                        gimli::DW_AT_type => {
                            d.ty = match a.value() {
                                AttributeValue::UnitRef(o) => o.to_debug_info_offset(&unit.header).map(|o| o.0 as u64),
                                AttributeValue::DebugInfoRef(o) => Some(o.0 as u64),
                                _ => None,
                            }
                        }
                        _ => {}
                    }
                }
                dies.insert(off, d);
                stack.push(off);
            }
        }

        let mut funcs = HashMap::new();
        for d in dies.values() {
            if d.tag != gimli::DW_TAG_subprogram.0 {
                continue;
            }
            let Some(pc) = d.low_pc else { continue };
            let abs = d.origin.and_then(|o| dies.get(&o));
            let name = if d.name.is_empty() { abs.map(|a| a.name.clone()).unwrap_or_default() } else { d.name.clone() };
            let (mut params, mut results) = (vec![], vec![]);
            for c in &d.children {
                let Some(p) = dies.get(c).filter(|p| p.tag == gimli::DW_TAG_formal_parameter.0) else { continue };
                // Fill in from the abstract parameter when this one only points at it.
                let a = p.origin.and_then(|o| dies.get(&o));
                let pname = if p.name.is_empty() { a.map(|a| a.name.clone()).unwrap_or_default() } else { p.name.clone() };
                let ty = p.ty.or(a.and_then(|a| a.ty));
                let is_result = p.is_result || a.is_some_and(|a| a.is_result);
                if ty.is_none() && p.origin.is_none() && p.name.is_empty() {
                    continue;
                }
                let v = Var { name: pname, ty };
                if is_result {
                    results.push(v);
                } else {
                    params.push(v);
                }
            }
            funcs.insert(pc, Func { name, params, results });
        }
        Some(GoDwarf { dies, funcs })
    }

    /// Follows typedefs and qualifiers to the type that has a layout.
    fn underlying(&self, mut off: u64) -> Option<&Die> {
        for _ in 0..16 {
            let d = self.dies.get(&off)?;
            if matches!(d.tag, t if t == gimli::DW_TAG_typedef.0 || t == gimli::DW_TAG_const_type.0 || t == gimli::DW_TAG_volatile_type.0) {
                off = d.ty?;
            } else {
                return Some(d);
            }
        }
        None
    }

    /// The Go name of a type (typedef names win: `main.Shape`, `error`).
    pub fn type_name(&self, off: Option<u64>) -> String {
        let Some(d) = off.and_then(|o| self.dies.get(&o)) else { return "unsafe.Pointer".into() };
        if !d.name.is_empty() {
            return d.name.clone();
        }
        if d.tag == gimli::DW_TAG_pointer_type.0 {
            return format!("*{}", self.type_name(d.ty));
        }
        "?".into()
    }

    fn size_of(&self, off: Option<u64>) -> Option<u64> {
        let Some(off) = off else { return Some(8) }; // a void pointer
        let d = self.underlying(off)?;
        if d.tag == gimli::DW_TAG_pointer_type.0 || d.tag == gimli::DW_TAG_subroutine_type.0 {
            return Some(8);
        }
        d.size
    }

    /// The value's scalar pieces in memory order: what the register ABI
    /// assigns one register each. `None` if it can't go in registers
    /// (arrays of more than one element) or the layout is unknown.
    fn pieces(&self, off: Option<u64>, out: &mut Vec<Piece>, depth: u32) -> Option<()> {
        if depth > 10 {
            return None;
        }
        let Some(off) = off else {
            out.push(Piece::Int(8));
            return Some(());
        };
        let d = self.underlying(off)?;
        let t = d.tag;
        if t == gimli::DW_TAG_pointer_type.0 || t == gimli::DW_TAG_subroutine_type.0 {
            out.push(Piece::Int(8));
        } else if t == gimli::DW_TAG_base_type.0 {
            let size = d.size? as u8;
            match d.encoding {
                // DW_ATE_float
                4 => out.push(Piece::Float(size)),
                // DW_ATE_complex_float: two floats
                3 => {
                    out.push(Piece::Float(size / 2));
                    out.push(Piece::Float(size / 2));
                }
                _ if size == 0 => {}
                _ => out.push(Piece::Int(size)),
            }
        } else if t == gimli::DW_TAG_structure_type.0 {
            for c in &d.children {
                let m = self.dies.get(c)?;
                if m.tag == gimli::DW_TAG_member.0 {
                    self.pieces(m.ty, out, depth + 1)?;
                }
            }
        } else if t == gimli::DW_TAG_array_type.0 {
            let n = d.children.iter().filter_map(|c| self.dies.get(c)).find_map(|s| s.count).unwrap_or(0);
            match n {
                0 => {}
                1 => self.pieces(d.ty, out, depth + 1)?,
                _ => return None,
            }
        } else {
            return None;
        }
        Some(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Piece {
    Int(u8),
    Float(u8),
}

impl Piece {
    fn size(self) -> u64 {
        match self {
            Piece::Int(s) | Piece::Float(s) => s as u64,
        }
    }
}

/// Builds engine types and signatures from Go DWARF.
pub struct Builder<'a> {
    dw: &'a GoDwarf,
    /// `<type>` definitions, in dependency order.
    pub defs: String,
    defined: HashSet<String>,
    in_progress: HashSet<u64>,
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

impl<'a> Builder<'a> {
    pub fn new(dw: &'a GoDwarf) -> Self {
        Builder { dw, defs: String::new(), defined: HashSet::new(), in_progress: HashSet::new() }
    }

    /// A reference to the engine type for a DWARF type, defining it first if
    /// needed: `<typeref name="string"/>` or an inline pointer/array.
    fn type_ref(&mut self, off: Option<u64>) -> String {
        let undef = |n: u64| match n {
            1 => r#"<typeref name="undef1"/>"#.to_string(),
            2 => r#"<typeref name="undef2"/>"#.to_string(),
            4 => r#"<typeref name="undef4"/>"#.to_string(),
            8 => r#"<typeref name="undef8"/>"#.to_string(),
            0 => r#"<typeref name="undef1"/>"#.to_string(),
            n if n > 1 << 24 => r#"<typeref name="undef1"/>"#.to_string(),
            n => format!(r#"<type name="" metatype="array" size="{n}" arraysize="{n}"><typeref name="undef1"/></type>"#),
        };
        let ptr = |inner: String| format!(r#"<type name="" metatype="ptr" size="8">{inner}</type>"#);
        let Some(off) = off else { return ptr(undef(1)) };
        let Some(d) = self.dw.underlying(off).cloned() else { return undef(8) };
        let t = d.tag;
        if t == gimli::DW_TAG_pointer_type.0 {
            // Pointer cycles (a linked list node) end at an untyped pointer.
            if d.ty.is_some_and(|p| self.in_progress.contains(&p)) {
                return ptr(undef(1));
            }
            let inner = self.type_ref(d.ty);
            return ptr(inner);
        }
        if t == gimli::DW_TAG_subroutine_type.0 {
            return ptr(r#"<typeref name="code"/>"#.into());
        }
        if t == gimli::DW_TAG_base_type.0 {
            let size = d.size.unwrap_or(8);
            let core = match (d.encoding, size) {
                (2, 1) => "bool",
                (4, 4) => "f32",
                (4, 8) => "f64",
                (5, 1) => "i8",
                (5, 2) => "i16",
                (5, 4) => "i32",
                (5, 8) => "i64",
                (7 | 8, 1) => "u8",
                (7 | 8, 2) => "u16",
                (7 | 8, 4) => "u32",
                (7 | 8, 8) => "u64",
                _ => return undef(size),
            };
            return format!(r#"<typeref name="{core}"/>"#);
        }
        if t == gimli::DW_TAG_array_type.0 {
            let n = d.children.iter().filter_map(|c| self.dw.dies.get(c)).find_map(|s| s.count).unwrap_or(0);
            let es = self.dw.size_of(d.ty).unwrap_or(0);
            // Zero-length arrays, arrays of zero-size elements, and anything
            // whose stated size doesn't add up: opaque bytes of the right size.
            if n == 0 || es == 0 || d.size.is_some_and(|s| s != n * es) {
                return undef(d.size.unwrap_or(0));
            }
            // The runtime declares `*[1 << 50]T` to index raw memory; the
            // engine's sizes are 32-bit. A pointer to the element says the same.
            if n * es > 1 << 24 {
                return self.type_ref(d.ty);
            }
            let inner = self.type_ref(d.ty);
            return format!(r#"<type name="" metatype="array" size="{}" arraysize="{n}">{inner}</type>"#, n * es);
        }
        if t == gimli::DW_TAG_structure_type.0 {
            // Name it after the typedef when there is one (`main.Shape`
            // rather than `runtime.iface`).
            let mut name = self.dw.type_name(Some(off));
            if name == "?" || name.is_empty() {
                name = format!("struct_{off:x}");
            }
            if self.defined.contains(&name) {
                return format!(r#"<typeref name="{}"/>"#, esc(&name));
            }
            let size = d.size.unwrap_or(0);
            if size == 0 {
                return undef(1);
            }
            self.in_progress.insert(off);
            let mut fields = String::new();
            let mut used: HashSet<u64> = HashSet::new();
            for c in &d.children {
                let Some(m) = self.dw.dies.get(c).cloned() else { continue };
                if m.tag != gimli::DW_TAG_member.0 || self.dw.size_of(m.ty).unwrap_or(0) == 0 || !used.insert(m.member_offset) {
                    continue;
                }
                let inner = self.type_ref(m.ty);
                fields += &format!(r#"<field name="{}" offset="{}">{inner}</field>"#, esc(&m.name), m.member_offset);
            }
            self.in_progress.remove(&off);
            if self.defined.insert(name.clone()) {
                // Alignment must divide the size; Go's never exceeds 8.
                let align = [8u64, 4, 2, 1].into_iter().find(|a| size % a == 0).unwrap_or(1);
                self.defs += &format!(r#"<type name="{}" metatype="struct" size="{size}" alignment="{align}">{fields}</type>"#, esc(&name));
                self.defs.push('\n');
            }
            return format!(r#"<typeref name="{}"/>"#, esc(&name));
        }
        undef(d.size.unwrap_or(8))
    }

    /// The exact `<sig>` for a function, or `None` when some value doesn't
    /// fit the register ABI (then the caller falls back to `goabi`).
    pub fn signature(&mut self, f: &Func, closure: bool) -> Option<String> {
        let mut x = String::from("<sig>");
        // Results.
        let (mut ni, mut nf) = (0usize, 0usize);
        let mut res_parts: Vec<(String, Vec<String>, u64, String)> = vec![]; // (name, regs, size, typeref)
        for r in &f.results {
            let (regs, size) = self.registers(r.ty, &mut ni, &mut nf)?;
            if size == 0 {
                continue;
            }
            let ty = self.type_ref(r.ty);
            res_parts.push((self.dw.type_name(r.ty), regs, size, ty));
        }
        match res_parts.len() {
            0 => x += r#"<ret><typeref name="void"/></ret>"#,
            1 => {
                let (_, regs, _, ty) = &res_parts[0];
                x += &format!(r#"<ret regs="{}">{ty}</ret>"#, join(regs));
            }
            _ => {
                // A tuple of the results, laid out back to back so its bytes
                // line up with the joined registers. The engine names
                // variables after a type's first letter: `rVar2`.
                let names: Vec<&str> = res_parts.iter().map(|p| p.0.as_str()).collect();
                let tuple = format!("results({})", names.join(", "));
                let mut fields = String::new();
                let mut off = 0;
                let mut regs = vec![];
                for (k, (_, r, size, ty)) in res_parts.iter().enumerate() {
                    fields += &format!(r#"<field name="{k}" offset="{off}">{ty}</field>"#);
                    off += size;
                    regs.extend(r.iter().cloned());
                }
                x += &format!(
                    r#"<ret regs="{}"><type name="{}" metatype="struct" size="{off}" alignment="1">{fields}</type></ret>"#,
                    join(&regs),
                    esc(&tuple)
                );
            }
        }
        // Parameters, with fresh register counters.
        let (mut ni, mut nf) = (0usize, 0usize);
        if closure {
            x += r#"<param name="closure" regs="RDX"><type name="" metatype="ptr" size="8"><typeref name="undef8"/></type></param>"#;
        }
        for (k, p) in f.params.iter().enumerate() {
            let (regs, size) = self.registers(p.ty, &mut ni, &mut nf)?;
            if size == 0 {
                continue;
            }
            let ty = self.type_ref(p.ty);
            let name = if is_ident(&p.name) { p.name.clone() } else { format!("param_{}", k + 1) };
            x += &format!(r#"<param name="{}" regs="{}">{ty}</param>"#, esc(&name), join(&regs));
        }
        Some(x + "</sig>")
    }

    /// Registers for one value, in memory order, and its size. Consumes from
    /// the integer and float register counters.
    fn registers(&self, ty: Option<u64>, ni: &mut usize, nf: &mut usize) -> Option<(Vec<String>, u64)> {
        let mut ps = vec![];
        self.dw.pieces(ty, &mut ps, 0)?;
        let size = self.dw.size_of(ty)?;
        // Padding between fields would make the joined registers a different
        // size from the value; don't guess.
        if ps.iter().map(|p| p.size()).sum::<u64>() != size {
            return None;
        }
        let (want_i, want_f) = (ps.iter().filter(|p| matches!(p, Piece::Int(_))).count(), ps.iter().filter(|p| matches!(p, Piece::Float(_))).count());
        if *ni + want_i > INT_REGS.len() || *nf + want_f > 15 {
            return None; // goes on the stack
        }
        let mut regs = vec![];
        for p in ps {
            match p {
                Piece::Int(s) => {
                    regs.push(int_reg(*ni, s)?);
                    *ni += 1;
                }
                Piece::Float(s) => {
                    regs.push(format!("XMM{}_{}", nf, if s == 4 { "Da" } else { "Qa" }));
                    *nf += 1;
                }
            }
        }
        Some((regs, size))
    }
}

/// The engine wants the highest-addressed piece first.
pub(crate) fn join(regs: &[String]) -> String {
    regs.iter().rev().cloned().collect::<Vec<_>>().join(",")
}

/// The `size`-byte part of the `k`th integer argument register.
pub(crate) fn int_reg(k: usize, size: u8) -> Option<String> {
    const NAMES: [[&str; 4]; 9] = [
        ["RAX", "EAX", "AX", "AL"],
        ["RBX", "EBX", "BX", "BL"],
        ["RCX", "ECX", "CX", "CL"],
        ["RDI", "EDI", "DI", "DIL"],
        ["RSI", "ESI", "SI", "SIL"],
        ["R8", "R8D", "R8W", "R8B"],
        ["R9", "R9D", "R9W", "R9B"],
        ["R10", "R10D", "R10W", "R10B"],
        ["R11", "R11D", "R11W", "R11B"],
    ];
    let n = NAMES.get(k)?;
    Some(match size {
        8 => n[0],
        4 => n[1],
        2 => n[2],
        1 => n[3],
        _ => return None,
    }
    .to_string())
}

pub(crate) fn is_ident(s: &str) -> bool {
    !s.is_empty() && s != "_" && s.chars().next().is_some_and(|c| c.is_alphabetic() || c == '_') && s.chars().all(|c| c.is_alphanumeric() || c == '_')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registers_and_names() {
        assert_eq!(int_reg(0, 8).as_deref(), Some("RAX"));
        assert_eq!(int_reg(3, 1).as_deref(), Some("DIL"));
        assert_eq!(int_reg(9, 8), None);
        assert_eq!(join(&["RAX".into(), "RBX".into()]), "RBX,RAX");
        assert!(is_ident("xs"));
        assert!(!is_ident("~r0"));
        assert!(!is_ident("_"));
    }
}
