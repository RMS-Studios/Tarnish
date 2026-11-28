//! Go's function table (`runtime.pclntab`).
//!
//! The Go runtime needs every function's name, size and source position to
//! print stack traces and run the garbage collector, so the linker always
//! embeds this table, even in binaries built with `-ldflags="-s -w"` (which
//! only drops the symbol table and DWARF). Reading it gives a stripped Go
//! binary its function names, exact bounds and source lines for free.
//!
//! Layout (Go 1.18+, `src/runtime/symtab.go` and `cmd/link/internal/ld/pcln.go`):
//!
//! ```text
//! header:  magic u32, 0 u8, 0 u8, minLC u8, ptrSize u8,
//!          nfunc, nfiles, textStart, funcnametab, cutab, filetab, pctab, functab  (ptrSize each)
//! functab: nfunc x (entryoff u32, funcoff u32), then the end entryoff
//! _func:   entryoff u32, nameoff i32, args i32, deferreturn u32, pcsp u32,
//!          pcfile u32, pcln u32, npcdata u32, cuOffset u32, startLine i32, ...
//! ```
//!
//! Go 1.16 and 1.17 use the same tables without `textStart`, and store
//! absolute entry addresses in the function table.

use crate::loader::Image;

/// One function from the table.
#[derive(Debug, Clone)]
pub struct GoFunc {
    pub addr: u64,
    pub end: u64,
    pub name: String,
    /// Source file and line of the function's first instruction.
    pub file: String,
    pub line: u32,
    /// Bytes of arguments and results (the frame the caller reserves).
    pub args: u32,
}

#[derive(Debug, Clone)]
pub struct Table {
    /// Address of the header (`runtime.moduledata` points here).
    pub addr: u64,
    /// Go version range the table format belongs to: "1.16", "1.18" or "1.20".
    pub format: &'static str,
    pub funcs: Vec<GoFunc>,
}

#[derive(Clone, Copy)]
enum Ver {
    V116,
    V118,
    V120,
}

/// Finds and decodes the table, wherever the linker put it.
pub fn read(img: &Image) -> Option<Table> {
    // ELF keeps it in its own section; PE (and anything else) inside a data
    // section, so look for the header and keep the first one that decodes.
    for s in img.sections.iter().filter(|s| !s.exec) {
        let d = &s.data;
        let mut i = 0;
        while i + 8 <= d.len() {
            let magic = u32::from_le_bytes(d[i..i + 4].try_into().unwrap());
            let ver = match magic {
                0xffff_fff1 => Some(Ver::V120),
                0xffff_fff0 => Some(Ver::V118),
                0xffff_fffa => Some(Ver::V116),
                _ => None,
            };
            if let Some(v) = ver {
                if d[i + 4] == 0 && d[i + 5] == 0 && matches!(d[i + 6], 1 | 2 | 4) && matches!(d[i + 7], 4 | 8) {
                    if let Some(mut t) = decode(img, &d[i..], v, s.addr + i as u64) {
                        t.addr = s.addr + i as u64;
                        return Some(t);
                    }
                }
            }
            i += 4; // the table is pointer-aligned
        }
    }
    None
}

struct Reader<'a> {
    d: &'a [u8],
    ptr: usize,
}

impl Reader<'_> {
    fn u32(&self, o: usize) -> Option<u32> {
        Some(u32::from_le_bytes(self.d.get(o..o + 4)?.try_into().ok()?))
    }
    fn uptr(&self, o: usize) -> Option<u64> {
        let b = self.d.get(o..o + self.ptr)?;
        Some(if self.ptr == 8 { u64::from_le_bytes(b.try_into().ok()?) } else { u32::from_le_bytes(b.try_into().ok()?) as u64 })
    }
    fn cstr(&self, o: usize) -> Option<String> {
        let rest = self.d.get(o..)?;
        let n = rest.iter().position(|&b| b == 0)?;
        Some(String::from_utf8_lossy(&rest[..n]).into_owned())
    }
}

fn decode(img: &Image, d: &[u8], ver: Ver, header: u64) -> Option<Table> {
    let quantum = d[6] as u64;
    let r = Reader { d, ptr: d[7] as usize };
    let w = r.ptr;
    let field = |k: usize| r.uptr(8 + k * w);
    let nfunc = field(0)? as usize;
    let (text, names, cutab, filetab, pctab, functab) = match ver {
        Ver::V116 => (0, field(2)?, field(3)?, field(4)?, field(5)?, field(6)?),
        _ => (field(2)?, field(3)?, field(4)?, field(5)?, field(6)?, field(7)?),
    };
    if nfunc == 0 || nfunc > 2_000_000 || [names, cutab, filetab, pctab, functab].iter().any(|&o| o as usize >= d.len()) {
        return None;
    }
    let first_code = img.sections.iter().filter(|s| s.exec).map(|s| s.addr).min()?;
    let ft = functab as usize;
    let text = match ver {
        Ver::V116 => 0,
        // Recent linkers leave textStart 0 on disk (it's filled in at load
        // time). `runtime.moduledata` still has minpc, the first function's
        // address, so text = minpc - its offset. Failing that, assume the
        // first code section (right for PE, not for ELF, whose code segment
        // starts with the file headers).
        _ if text == 0 => {
            let first_off = r.u32(ft).map_or(0, u64::from);
            minpc(img, header).map(|m| m - first_off).unwrap_or(first_code)
        }
        // Otherwise it must point into code, or this wasn't really the header.
        _ => {
            img.sections.iter().find(|s| s.exec && text >= s.addr && text < s.addr + s.data.len() as u64)?;
            text
        }
    };
    let ft = functab as usize;
    // Go 1.18+: (u32 entryoff, u32 funcoff) pairs. 1.16: (uintptr entry, uintptr funcoff).
    let entry_at = |k: usize| match ver {
        Ver::V116 => r.uptr(ft + k * 2 * w),
        _ => r.u32(ft + k * 8).map(|e| text + e as u64),
    };
    let func_at = |k: usize| match ver {
        Ver::V116 => r.uptr(ft + k * 2 * w + w),
        _ => r.u32(ft + k * 8 + 4).map(u64::from),
    };

    let mut funcs = Vec::with_capacity(nfunc);
    for k in 0..nfunc {
        let addr = entry_at(k)?;
        let end = entry_at(k + 1)?;
        let fo = ft + func_at(k)? as usize;
        // The _func record: the entry field is a u32 offset on 1.18+, a uintptr on 1.16.
        let base = match ver {
            Ver::V116 => fo + w,
            _ => fo + 4,
        };
        let nameoff = r.u32(base)? as usize;
        let args = r.u32(base + 4)?;
        let pcfile = r.u32(base + 16)?;
        let pcln = r.u32(base + 20)?;
        let cu = r.u32(base + 28)?;
        let name = r.cstr(names as usize + nameoff)?;
        let file_no = pcvalue_at_entry(d, pctab as usize + pcfile as usize, quantum);
        let line = pcvalue_at_entry(d, pctab as usize + pcln as usize, quantum);
        let file = match (file_no, pcfile) {
            (Some(n), p) if p != 0 && n >= 0 => r
                .u32(cutab as usize + (cu as usize + n as usize) * 4)
                .filter(|&o| o != u32::MAX)
                .and_then(|o| r.cstr(filetab as usize + o as usize))
                .unwrap_or_default(),
            _ => String::new(),
        };
        let line = if pcln == 0 { 0 } else { line.unwrap_or(0).max(0) as u32 };
        if addr == 0 || end <= addr {
            continue;
        }
        funcs.push(GoFunc { addr, end, name, file, line, args });
    }
    let format = match ver {
        Ver::V116 => "1.16",
        Ver::V118 => "1.18",
        Ver::V120 => "1.20",
    };
    (!funcs.is_empty()).then_some(Table { addr: 0, format, funcs })
}

/// `moduledata.minpc`: moduledata starts with a pointer to the header, then
/// six slices and findfunctab (19 words), then minpc.
fn minpc(img: &Image, header: u64) -> Option<u64> {
    for s in img.sections.iter().filter(|s| !s.exec) {
        let mut o = 0;
        while o + 8 <= s.data.len() {
            if u64::from_le_bytes(s.data[o..o + 8].try_into().unwrap()) == header {
                let m = img.read_u64(s.addr + o as u64 + 20 * 8)?;
                if img.sections.iter().any(|x| x.exec && m >= x.addr && m < x.addr + x.data.len() as u64) {
                    return Some(m);
                }
            }
            o += 8;
        }
    }
    None
}

/// The value of a pc-value table at the function's first instruction: the
/// first (value delta, pc delta) pair, starting from -1.
fn pcvalue_at_entry(d: &[u8], off: usize, _quantum: u64) -> Option<i64> {
    let mut p = off;
    let uv = varint(d, &mut p)?;
    if uv == 0 && off != 0 {
        return None; // empty table
    }
    // Zig-zag: low bit set means negative.
    let delta = if uv & 1 != 0 { -(((uv >> 1) + 1) as i64) } else { (uv >> 1) as i64 };
    Some(-1 + delta)
}

fn varint(d: &[u8], p: &mut usize) -> Option<u64> {
    let mut v = 0u64;
    let mut shift = 0;
    loop {
        let b = *d.get(*p)?;
        *p += 1;
        v |= ((b & 0x7f) as u64) << shift;
        if b & 0x80 == 0 {
            return Some(v);
        }
        shift += 7;
        if shift > 63 {
            return None;
        }
    }
}

/// Is this Go function part of the runtime or standard library rather than
/// the program? Go names are `<import path>.<func>`; std packages have no
/// dot in their first path element (`fmt`, `internal/abi`), modules do
/// (`github.com/...`), and the program itself is package `main`.
pub fn is_library_name(name: &str) -> bool {
    let pkg_end = name.rfind('/').map_or(0, |i| i + 1);
    let pkg = &name[..pkg_end + name[pkg_end..].find('.').unwrap_or(name.len() - pkg_end)];
    if pkg == "main" || pkg.starts_with("main.") {
        return false;
    }
    let first = pkg.split('/').next().unwrap_or(pkg);
    !first.contains('.') || first.starts_with("go.") || first.starts_with("type:") || first.starts_with("type.")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn library_names() {
        assert!(is_library_name("runtime.mallocgc"));
        assert!(is_library_name("internal/abi.(*Type).Kind"));
        assert!(is_library_name("fmt.Fprintln"));
        assert!(!is_library_name("main.main"));
        assert!(!is_library_name("main.(*Dog).Speak"));
        assert!(!is_library_name("main.main.func1"));
        assert!(!is_library_name("github.com/rms/tool/pkg.Run"));
    }

    #[test]
    fn zigzag_first_value() {
        // Value delta +11 (encoded 22), pc delta 5: line 10 at entry.
        assert_eq!(pcvalue_at_entry(&[0, 22, 5, 0], 1, 1), Some(10));
        // File index 0: delta +1 (encoded 2).
        assert_eq!(pcvalue_at_entry(&[0, 2, 9, 0], 1, 1), Some(0));
    }
}
