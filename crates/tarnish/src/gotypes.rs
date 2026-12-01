//! Go's runtime type descriptors, which every Go binary carries (reflection,
//! interface conversions, type switches and the garbage collector need them),
//! stripped or not.
//!
//! The decompiler sees them as bare addresses: `runtime.newobject(0x140174120)`,
//! `if (param_1 == 0x1401845f8)` in a type switch. This module names those
//! addresses: `type(main.Circle)`, `itab(main.Rect, main.Shape)`.
//!
//! - `runtime.moduledata` points at the function table header and holds the
//!   `types`..`etypes` range all type descriptors live in.
//! - A type descriptor (`internal/abi.Type`, amd64) is 48 bytes; its kind is
//!   the byte at +23 and its name a 32-bit offset at +40 from `types`.
//! - A name (`internal/abi.Name`) is a flags byte, a varint length, then bytes.
//! - An itab (an interface's method table for one concrete type) starts with
//!   pointers to the interface type and the concrete type.

use crate::loader::Image;

pub struct GoTypes {
    types: u64,
    etypes: u64,
    /// Interface name -> its descriptor and method names in itab order
    /// (built on first use).
    methods: std::sync::OnceLock<std::collections::HashMap<String, (u64, Vec<String>)>>,
}

const KIND_MASK: u8 = 0x1f;
const KIND_INTERFACE: u8 = 20;
const KIND_FUNC: u8 = 19;
const TFLAG_UNCOMMON: u8 = 1 << 0;
const TFLAG_EXTRA_STAR: u8 = 1 << 1;

impl GoTypes {
    /// Finds `moduledata` (the one word in data that points at the function
    /// table header) and the type range in it.
    pub fn find(img: &Image, pcheader: u64) -> Option<GoTypes> {
        let w = img.bits as u64 / 8;
        if w != 8 {
            return None;
        }
        for s in img.sections.iter().filter(|s| !s.exec) {
            let d = &s.data;
            let mut o = 0;
            while o + 8 <= d.len() {
                if u64::from_le_bytes(d[o..o + 8].try_into().unwrap()) == pcheader {
                    let md = s.addr + o as u64;
                    if let Some(t) = Self::types_range(img, md) {
                        return Some(t);
                    }
                }
                o += 8;
            }
        }
        None
    }

    /// `types` comes after the data/bss bounds and the GC bitmap pointers,
    /// but its position (and what follows it) moves between Go versions. So
    /// try every word of moduledata that points into read-only data, and keep
    /// the one under which the most descriptors decode to sensible names.
    /// Name offsets are relative to `types`, so a wrong base decodes garbage.
    fn types_range(img: &Image, md: u64) -> Option<GoTypes> {
        let mut best: Option<(usize, GoTypes)> = None;
        for k in 20..72u64 {
            let Some(a) = img.read_u64(md + k * 8) else { break };
            let Some(s) = img.sections.iter().find(|s| a >= s.addr && a < s.addr + s.data.len() as u64) else { continue };
            if !s.readonly || s.exec {
                continue;
            }
            let cand = GoTypes { types: a, etypes: s.addr + s.data.len() as u64, methods: Default::default() };
            let score = (0..4096u64).filter(|i| cand.type_name(img, a + i * 8).is_some_and(|n| plausible(&n))).count();
            if score > best.as_ref().map_or(8, |b| b.0) {
                best = Some((score, cand));
            }
        }
        best.map(|b| b.1)
    }

    pub fn describe(&self) -> String {
        format!("type descriptors from {:#x}", self.types)
    }

    fn in_types(&self, a: u64) -> bool {
        a >= self.types && a + 48 <= self.etypes
    }

    /// The name of the type descriptor at `addr`, if it is one.
    pub fn type_name(&self, img: &Image, addr: u64) -> Option<String> {
        if !self.in_types(addr) {
            return None;
        }
        let b = img.read_bytes(addr, 48)?;
        let (tflag, kind) = (b[20], b[23] & KIND_MASK);
        if kind == 0 || kind > 26 {
            return None;
        }
        let off = i32::from_le_bytes(b[40..44].try_into().ok()?);
        if off <= 0 {
            return None;
        }
        let name = self.name_at(img, self.types + off as u64)?;
        let name = if tflag & TFLAG_EXTRA_STAR != 0 { name.strip_prefix('*').unwrap_or(&name).to_string() } else { name };
        Some(name)
    }

    fn name_at(&self, img: &Image, addr: u64) -> Option<String> {
        let head = img.read_bytes(addr, 3)?;
        let (mut n, mut shift, mut i) = (0usize, 0, 1usize);
        loop {
            let b = *head.get(i).or_else(|| img.read_bytes(addr + i as u64, 1).map(|x| &x[0]))?;
            i += 1;
            n |= ((b & 0x7f) as usize) << shift;
            if b & 0x80 == 0 {
                break;
            }
            shift += 7;
            if shift > 21 {
                return None;
            }
        }
        if n == 0 || n > 512 {
            return None;
        }
        let bytes = img.read_bytes(addr + i as u64, n)?;
        let s = std::str::from_utf8(bytes).ok()?;
        s.chars().all(|c| !c.is_control()).then(|| s.to_string())
    }

    /// `(concrete type, interface)` if `addr` is an itab.
    pub fn itab(&self, img: &Image, addr: u64) -> Option<(String, String)> {
        let inter = img.read_u64(addr)?;
        let ty = img.read_u64(addr + 8)?;
        if !self.in_types(inter) || !self.in_types(ty) {
            return None;
        }
        if img.read_bytes(inter + 23, 1)?[0] & KIND_MASK != KIND_INTERFACE {
            return None;
        }
        Some((self.type_name(img, ty)?, self.type_name(img, inter)?))
    }

    /// The methods of a named interface, in the order of its itabs' `Fun`
    /// slots (sorted by name, as the runtime lays them out).
    ///
    /// `internal/abi.InterfaceType` is the 48-byte type header, a package
    /// path name pointer, then `Methods []Imethod`; each `Imethod` is a name
    /// offset and a type offset (32 bits each, relative to `types`).
    pub fn interface_methods(&self, img: &Image, name: &str) -> Option<&[String]> {
        let map = self.methods.get_or_init(|| {
            let mut map = std::collections::HashMap::new();
            let mut a = self.types;
            while a + 80 <= self.etypes {
                if img.read_bytes(a + 23, 1).is_some_and(|k| k[0] & KIND_MASK == KIND_INTERFACE) {
                    if let (Some(n), Some(ms)) = (self.type_name(img, a).filter(|n| plausible(n)), self.imethods(img, a)) {
                        if !ms.is_empty() {
                            map.entry(n).or_insert((a, ms));
                        }
                    }
                }
                a += 8;
            }
            map
        });
        map.get(name).map(|(_, ms)| ms.as_slice())
    }

    /// The signature of method `slot` of a named interface, from its
    /// function type descriptor: the receiver (the interface's data word),
    /// then the method's own parameters and results.
    pub fn interface_method(&self, img: &Image, name: &str, slot: usize) -> Option<crate::gostd::Sig> {
        self.interface_methods(img, name)?;
        let &(iface, _) = self.methods.get()?.get(name)?;
        let (ptr, len) = (img.read_u64(iface + 56)?, img.read_u64(iface + 64)?);
        if slot as u64 >= len {
            return None;
        }
        let b = img.read_bytes(ptr + slot as u64 * 8 + 4, 4)?;
        let off = i32::from_le_bytes(b.try_into().ok()?);
        if off <= 0 {
            return None;
        }
        let (ins, outs) = self.func_type(img, self.types + off as u64)?;
        let value = |k: usize, t: u64, named: bool| -> Option<crate::gostd::Value> {
            let layout = self.layout(img, t, 0)?;
            // Structs stay anonymous: a named one may already be defined from DWARF.
            let ty = if matches!(layout, crate::gostd::Layout::Struct(_)) { String::new() } else { self.type_name(img, t)? };
            Some(crate::gostd::Value { name: if named { format!("p{}", k + 1) } else { String::new() }, ty, layout })
        };
        let recv = crate::gostd::Value {
            name: "recv".into(),
            ty: String::new(),
            layout: crate::gostd::Layout::Int(8, crate::gostd::IntKind::Pointer),
        };
        let mut params = vec![recv];
        for (k, &t) in ins.iter().enumerate() {
            params.push(value(k, t, true)?);
        }
        let results = outs.iter().enumerate().map(|(k, &t)| value(k, t, false)).collect::<Option<Vec<_>>>()?;
        Some(crate::gostd::Sig { params, results })
    }

    /// A function type's parameter and result type descriptors.
    /// `internal/abi.FuncType` is the type header, `InCount` and `OutCount`
    /// (16 bits each, the top bit of OutCount marking `...`), padding to 56
    /// bytes, an `UncommonType` (16 bytes) when the type has one, then
    /// pointers to the parameter types and then the result types.
    fn func_type(&self, img: &Image, ft: u64) -> Option<(Vec<u64>, Vec<u64>)> {
        if !self.in_types(ft) || img.read_bytes(ft + 23, 1)?[0] & KIND_MASK != KIND_FUNC {
            return None;
        }
        let b = img.read_bytes(ft + 20, 32)?;
        let tflag = b[0];
        let inc = u16::from_le_bytes([b[28], b[29]]) as u64;
        let outc = (u16::from_le_bytes([b[30], b[31]]) & 0x7fff) as u64;
        if inc + outc > 64 {
            return None;
        }
        let mut p = ft + 56;
        if tflag & TFLAG_UNCOMMON != 0 {
            p += 16;
        }
        let mut all = vec![];
        for k in 0..inc + outc {
            let t = img.read_u64(p + k * 8)?;
            if !self.in_types(t) {
                return None;
            }
            all.push(t);
        }
        let outs = all.split_off(inc as usize);
        Some((all, outs))
    }

    /// How a value of the type at `t` is passed in registers.
    pub fn layout(&self, img: &Image, t: u64, depth: u32) -> Option<crate::gostd::Layout> {
        use crate::gostd::{IntKind::*, Layout::*};
        if depth > 8 || !self.in_types(t) {
            return None;
        }
        let size = img.read_u64(t)?;
        Some(match img.read_bytes(t + 23, 1)?[0] & KIND_MASK {
            1 => Bool,
            2 | 6 => Int(8, Signed),
            3 => Int(1, Signed),
            4 => Int(2, Signed),
            5 => Int(4, Signed),
            7 | 11 | 12 => Int(8, Unsigned),
            8 => Int(1, Unsigned),
            9 => Int(2, Unsigned),
            10 => Int(4, Unsigned),
            13 => Float(4),
            14 => Float(8),
            15 => Struct(vec![Float(4), Float(4)]),
            16 => Struct(vec![Float(8), Float(8)]),
            // Array: element at +48, length at +64.
            17 => match img.read_u64(t + 64)? {
                0 => Struct(vec![]),
                1 => self.layout(img, img.read_u64(t + 48)?, depth + 1)?,
                _ => return None,
            },
            18 | 19 | 21 | 22 | 26 => Int(8, Pointer),
            KIND_INTERFACE => Iface,
            23 => Slice,
            24 => String,
            // Struct: fields slice at +56; each field is a name, a type and an offset.
            25 => {
                let (ptr, len) = (img.read_u64(t + 56)?, img.read_u64(t + 64)?);
                if len > 64 {
                    return None;
                }
                let mut fields = vec![];
                let mut at = 0;
                for k in 0..len {
                    let ft = img.read_u64(ptr + k * 24 + 8)?;
                    let off = img.read_u64(ptr + k * 24 + 16)?;
                    let fsize = img.read_u64(ft)?;
                    if fsize == 0 {
                        continue;
                    }
                    if off != at {
                        return None; // padding: the registers wouldn't line up with memory
                    }
                    fields.push(self.layout(img, ft, depth + 1)?);
                    at += fsize;
                }
                if at != size {
                    return None;
                }
                Struct(fields)
            }
            _ => return None,
        })
    }

    fn imethods(&self, img: &Image, iface: u64) -> Option<Vec<String>> {
        let (ptr, len, cap) = (img.read_u64(iface + 56)?, img.read_u64(iface + 64)?, img.read_u64(iface + 72)?);
        if len == 0 || len > 256 || cap != len || !self.in_types(ptr) {
            return None;
        }
        let mut out = vec![];
        for k in 0..len {
            let b = img.read_bytes(ptr + k * 8, 4)?;
            let off = i32::from_le_bytes(b.try_into().ok()?);
            if off <= 0 {
                return None;
            }
            out.push(self.name_at(img, self.types + off as u64)?);
        }
        Some(out)
    }

    /// A readable label for a constant address, if it's a type or an itab.
    pub fn label(&self, img: &Image, addr: u64) -> Option<String> {
        if let Some(n) = self.type_name(img, addr) {
            return Some(format!("type({n})"));
        }
        self.itab(img, addr).map(|(t, i)| format!("itab({t}, {i})"))
    }
}

/// Looks like a Go type name: `int`, `*main.Circle`, `[]string`, `map[string]int`.
fn plausible(n: &str) -> bool {
    n.len() <= 80
        && n.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || matches!(c, '*' | '[' | '_'))
        && n.chars().all(|c| c.is_ascii_alphanumeric() || "_.*[]{}(), /;:-".contains(c))
}
