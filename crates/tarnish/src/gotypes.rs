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
}

const KIND_MASK: u8 = 0x1f;
const KIND_INTERFACE: u8 = 20;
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
            let cand = GoTypes { types: a, etypes: s.addr + s.data.len() as u64 };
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
