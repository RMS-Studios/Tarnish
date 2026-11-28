//! Turns an executable on disk into what the engine needs: mapped sections,
//! an architecture target, and a function list with names.

use anyhow::{bail, Context, Result};
use goblin::elf::program_header::{PF_W, PT_LOAD};
use goblin::elf::sym::STT_FUNC;
use goblin::Object;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub struct Section {
    pub name: String,
    pub addr: u64,
    pub data: Vec<u8>,
    pub readonly: bool,
    pub exec: bool,
}

#[derive(Clone)]
pub struct Function {
    pub addr: u64,
    /// End address (exclusive), when known from unwind data.
    pub end: Option<u64>,
    /// Demangled, hash-free name if we have one.
    pub name: Option<String>,
    pub mangled: Option<String>,
    /// Earlier names, still accepted when looking a function up.
    pub aliases: Vec<String>,
}

impl Function {
    pub fn display_name(&self) -> String {
        self.name.clone().unwrap_or_else(|| format!("sub_{:x}", self.addr))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceLang {
    Rust,
    Go,
    Unknown,
}

pub struct Image {
    pub path: PathBuf,
    pub format: &'static str,
    pub bits: u32,
    pub target: String,
    pub entry: u64,
    pub sections: Vec<Section>,
    pub functions: BTreeMap<u64, Function>,
    pub symbol_source: String,
    pub lang: SourceLang,
    /// rustc commit hash found in embedded /rustc/<hash>/ paths.
    pub rustc_commit: Option<String>,
    pub pdb_path: Option<PathBuf>,
    pub image_base: u64,
    /// Go only: the toolchain version (`go1.23.4`) from the embedded build info.
    pub go_version: Option<String>,
    /// Go only: each function's source file and line, from `runtime.pclntab`.
    pub go_lines: BTreeMap<u64, (String, u32)>,
    /// Go only: bytes of register/stack arguments each function takes.
    pub go_args: BTreeMap<u64, u32>,
    /// Go only: address of the function table header.
    pub go_pcheader: Option<u64>,
    /// Global variables from the symbol table: (address, name, size).
    pub data_symbols: Vec<(u64, String, u32)>,
    /// Go only: DWARF debug info, when the binary wasn't built with `-w`.
    pub go_dwarf: Option<crate::godwarf::GoDwarf>,
}

impl Image {
    /// Reads mapped bytes (from a single section).
    pub fn read_bytes(&self, addr: u64, len: usize) -> Option<&[u8]> {
        let s = self.sections.iter().find(|s| addr >= s.addr && addr + len as u64 <= s.addr + s.data.len() as u64)?;
        let o = (addr - s.addr) as usize;
        Some(&s.data[o..o + len])
    }

    /// Reads a little-endian u64 from mapped memory.
    pub fn read_u64(&self, addr: u64) -> Option<u64> {
        let s = self.sections.iter().find(|s| addr >= s.addr && addr + 8 <= s.addr + s.data.len() as u64)?;
        let o = (addr - s.addr) as usize;
        Some(u64::from_le_bytes(s.data[o..o + 8].try_into().ok()?))
    }

    /// Gives a function a better name, keeping the old one as an alias.
    pub fn rename(&mut self, addr: u64, name: String) {
        if let Some(f) = self.functions.get_mut(&addr) {
            if let Some(old) = f.name.replace(name) {
                f.aliases.push(old);
            }
        }
    }

    pub fn load(path: &Path) -> Result<Image> {
        let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        let lang = detect_lang(&bytes);
        let mut img = match Object::parse(&bytes).context("parsing executable")? {
            Object::PE(pe) => load_pe(path, &bytes, &pe)?,
            Object::Elf(elf) => load_elf(path, &bytes, &elf)?,
            Object::Mach(_) => bail!("Mach-O isn't supported yet (PE and ELF only)"),
            _ => bail!("unrecognized file format"),
        };
        img.lang = lang;
        img.rustc_commit = rustc_commit(&bytes);
        if lang == SourceLang::Go {
            apply_go_table(&mut img, &bytes);
        }
        crate::disasm::discover(&mut img);
        Ok(img)
    }

    /// Finds a function by hex address, exact name, mangled name, or a unique
    /// substring of the name.
    pub fn resolve(&self, query: &str) -> Result<&Function> {
        let q = query.trim();
        if let Some(hex) = q.strip_prefix("0x").or_else(|| q.strip_prefix("0X")) {
            let addr = u64::from_str_radix(hex, 16).context("bad hex address")?;
            return self
                .functions
                .get(&addr)
                .with_context(|| format!("no known function starts at {addr:#x}"));
        }
        if let Some(rest) = q.strip_prefix("sub_") {
            if let Ok(addr) = u64::from_str_radix(rest, 16) {
                if let Some(f) = self.functions.get(&addr) {
                    return Ok(f);
                }
            }
        }
        let exact: Vec<&Function> = self
            .functions
            .values()
            .filter(|f| f.name.as_deref() == Some(q) || f.mangled.as_deref() == Some(q) || f.aliases.iter().any(|a| a == q))
            .collect();
        if exact.len() == 1 {
            return Ok(exact[0]);
        }
        let partial: Vec<&Function> = if exact.is_empty() {
            self.functions
                .values()
                .filter(|f| f.name.as_deref().is_some_and(|n| n.contains(q)) || f.aliases.iter().any(|a| a.contains(q)))
                .collect()
        } else {
            exact
        };
        match partial.len() {
            0 => bail!("no function matches `{q}` (try `tarnish funcs <file> -f {q}`)"),
            1 => Ok(partial[0]),
            n => {
                let mut msg = format!("`{q}` matches {n} functions, be more specific:\n");
                for f in partial.iter().take(15) {
                    msg += &format!("  {:#x}  {}\n", f.addr, f.display_name());
                }
                if n > 15 {
                    msg += "  ...\n";
                }
                bail!(msg)
            }
        }
    }
}

fn add_name(funcs: &mut BTreeMap<u64, Function>, addr: u64, raw: &str) {
    if addr == 0 || raw.is_empty() {
        return;
    }
    let (name, mangled) = demangle(raw);
    let f = funcs.entry(addr).or_insert(Function { addr, end: None, name: None, mangled: None, aliases: vec![] });
    // Prefer the first real name; don't let a later alias overwrite it.
    if f.name.is_none() {
        f.name = Some(name);
        f.mangled = mangled;
    }
}

/// Returns (display name, original mangled name if it was mangled).
pub fn demangle(raw: &str) -> (String, Option<String>) {
    // MSVC prefixes some Rust symbols with an underscore-less form; rustc-demangle
    // handles both legacy (_ZN...E) and v0 (_R...) manglings.
    match rustc_demangle::try_demangle(raw) {
        Ok(d) => (format!("{d:#}"), Some(raw.to_string())),
        Err(_) => (raw.to_string(), None),
    }
}

/// Set by --no-pdb: behave as if no PDB exists (to test stripped-binary paths).
pub static IGNORE_PDB: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Finds the 40-hex-digit commit in /rustc/<hash>/library/... panic paths.
fn rustc_commit(bytes: &[u8]) -> Option<String> {
    let needle = b"/rustc/";
    let mut i = 0;
    while let Some(p) = bytes[i..].windows(needle.len()).position(|w| w == needle) {
        let s = i + p + needle.len();
        if let Some(h) = bytes.get(s..s + 40) {
            if h.iter().all(|c| c.is_ascii_hexdigit()) {
                return Some(String::from_utf8_lossy(h).into_owned());
            }
        }
        i = s;
    }
    None
}

/// Names, bounds and source lines for every Go function, from the table the
/// Go runtime itself uses (present even when the binary is stripped), and the
/// Go calling convention for the engine.
fn apply_go_table(img: &mut Image, bytes: &[u8]) {
    img.go_version = go_version(bytes);
    // Go 1.17+ passes arguments in registers on amd64 (RAX, RBX, RCX, RDI,
    // RSI, R8-R11), which the engine's golang compiler spec describes.
    if img.bits == 64 {
        img.target = img.target.rsplit_once(':').map(|(a, _)| format!("{a}:golang")).unwrap_or(img.target.clone());
    }
    let Some(t) = crate::gopclntab::read(img) else {
        img.symbol_source += ", no Go function table found";
        return;
    };
    let n = t.funcs.len();
    img.go_pcheader = Some(t.addr);
    // --no-pdb means "as if stripped", so it hides DWARF too.
    if !IGNORE_PDB.load(std::sync::atomic::Ordering::Relaxed) {
        img.go_dwarf = crate::godwarf::GoDwarf::parse(&crate::godwarf::sections(bytes));
        if let Some(d) = &img.go_dwarf {
            img.symbol_source += &format!(", DWARF for {} functions", d.funcs.len());
        }
    }
    for g in t.funcs {
        let f = img.functions.entry(g.addr).or_insert(Function { addr: g.addr, end: None, name: None, mangled: None, aliases: vec![] });
        if let Some(old) = f.name.replace(g.name) {
            if old != "entry" && Some(&old) != f.name.as_ref() {
                f.aliases.push(old);
            }
        }
        f.end = Some(g.end);
        img.go_args.insert(g.addr, g.args);
        if !g.file.is_empty() {
            img.go_lines.insert(g.addr, (g.file, g.line));
        }
    }
    img.symbol_source += &format!(", {n} from the Go function table (format {})", t.format);
}

/// Reads the Go version from the build info blob the linker embeds
/// (`\xff Go buildinf:`, Go 1.13+), falling back to the first `go1.N` string.
fn go_version(bytes: &[u8]) -> Option<String> {
    let magic = b"\xff Go buildinf:";
    if let Some(p) = bytes.windows(magic.len()).position(|w| w == magic) {
        let flags = *bytes.get(p + 15)?;
        // Go 1.18+ inlines the strings after the 32-byte header: varint length, bytes.
        if flags & 2 != 0 {
            let mut i = p + 32;
            let (mut n, mut shift) = (0usize, 0);
            loop {
                let b = *bytes.get(i)?;
                i += 1;
                n |= ((b & 0x7f) as usize) << shift;
                if b & 0x80 == 0 {
                    break;
                }
                shift += 7;
            }
            let v = bytes.get(i..i + n)?;
            if v.starts_with(b"go") {
                return Some(String::from_utf8_lossy(v).into_owned());
            }
        }
    }
    let needle = b"go1.";
    let p = bytes.windows(needle.len()).position(|w| w == needle)?;
    let end = bytes[p..].iter().position(|c| !(c.is_ascii_alphanumeric() || *c == b'.')).map_or(bytes.len(), |e| p + e);
    (end - p < 16).then(|| String::from_utf8_lossy(&bytes[p..end]).into_owned())
}

fn detect_lang(bytes: &[u8]) -> SourceLang {
    let has = |needle: &[u8]| bytes.windows(needle.len()).any(|w| w == needle);
    if has(b"/rustc/") || has(b"\\rustc\\") || has(b"rust_panic") {
        SourceLang::Rust
    } else if has(b"Go build ID") || has(b"go:buildid") || has(b"runtime.gopanic") {
        SourceLang::Go
    } else {
        SourceLang::Unknown
    }
}

fn load_pe(path: &Path, bytes: &[u8], pe: &goblin::pe::PE) -> Result<Image> {
    use goblin::pe::header::{COFF_MACHINE_X86, COFF_MACHINE_X86_64};
    use goblin::pe::section_table::{IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_WRITE};

    let machine = pe.header.coff_header.machine;
    let (bits, target) = match machine {
        COFF_MACHINE_X86_64 => (64, "x86:LE:64:default:windows"),
        COFF_MACHINE_X86 => (32, "x86:LE:32:default:windows"),
        m => bail!("PE machine type {m:#x} isn't supported yet (x86/x64 only)"),
    };
    let base = pe.image_base as u64;

    let mut sections = Vec::new();
    // Windows maps each section in whole pages (SectionAlignment) and zero-fills
    // past its virtual size, so code may legally read up to the page boundary.
    let align = pe
        .header
        .optional_header
        .map(|o| o.windows_fields.section_alignment as usize)
        .filter(|a| a.is_power_of_two() && *a <= 0x10000)
        .unwrap_or(0x1000);
    for (k, s) in pe.sections.iter().enumerate() {
        let start = s.pointer_to_raw_data as usize;
        let raw_len = s.size_of_raw_data as usize;
        let vsize = if s.virtual_size == 0 { s.size_of_raw_data } else { s.virtual_size } as usize;
        let mut mapped = vsize.div_ceil(align) * align;
        // ...but never overlap the next section.
        if let Some(next) = pe.sections.get(k + 1) {
            mapped = mapped.min((next.virtual_address as usize).saturating_sub(s.virtual_address as usize)).max(vsize);
        }
        let mut data = vec![0u8; mapped];
        if start < bytes.len() {
            let n = raw_len.min(vsize).min(bytes.len() - start);
            data[..n].copy_from_slice(&bytes[start..start + n]);
        }
        sections.push(Section {
            name: s.name().unwrap_or("?").to_string(),
            addr: base + s.virtual_address as u64,
            data,
            readonly: s.characteristics & IMAGE_SCN_MEM_WRITE == 0,
            exec: s.characteristics & IMAGE_SCN_MEM_EXECUTE != 0,
        });
    }

    // The import address table sits in read-only .rdata, but on disk its
    // slots hold RVAs of import names; the loader patches in real addresses
    // at runtime. Split it out as writable so the decompiler doesn't fold
    // those RVAs into call targets.
    let iat = pe
        .header
        .optional_header
        .and_then(|o| o.data_directories.get_import_address_table().copied())
        .filter(|d| d.size > 0);
    if let Some(d) = iat {
        let (lo, hi) = (base + d.virtual_address as u64, base + d.virtual_address as u64 + d.size as u64);
        if let Some(k) = sections.iter().position(|s| lo >= s.addr && hi <= s.addr + s.data.len() as u64) {
            let s = sections.remove(k);
            let (a, b) = ((lo - s.addr) as usize, (hi - s.addr) as usize);
            let piece = |name: String, addr: u64, data: &[u8], readonly: bool| Section {
                name,
                addr,
                data: data.to_vec(),
                readonly,
                exec: s.exec,
            };
            let mut parts = vec![];
            if a > 0 {
                parts.push(piece(s.name.clone(), s.addr, &s.data[..a], s.readonly));
            }
            parts.push(piece(".idata$iat".into(), lo, &s.data[a..b], false));
            if b < s.data.len() {
                parts.push(piece(s.name.clone(), hi, &s.data[b..], s.readonly));
            }
            for (i, p) in parts.into_iter().enumerate() {
                sections.insert(k + i, p);
            }
        }
    }

    let mut functions = BTreeMap::new();
    // x64 PEs list every non-leaf function in .pdata, which gives us function
    // starts even when the binary is stripped.
    if let Some(ex) = &pe.exception_data {
        for rf in ex.functions().flatten() {
            let addr = base + rf.begin_address as u64;
            let end = base + rf.end_address as u64;
            let f = functions.entry(addr).or_insert(Function { addr, end: None, name: None, mangled: None, aliases: vec![] });
            f.end = Some(f.end.map_or(end, |e: u64| e.max(end)));
        }
    }

    let mut sources = vec![];
    let entry = base + pe.entry as u64;
    add_name(&mut functions, entry, "entry");

    if !pe.exports.is_empty() {
        sources.push(format!("{} exports", pe.exports.len()));
    }
    // Exports can be data (variables) as well as functions; only the ones in
    // executable sections are code.
    for e in &pe.exports {
        let addr = base + e.rva as u64;
        let in_code = sections.iter().any(|s| s.exec && addr >= s.addr && addr < s.addr + s.data.len() as u64);
        if let (Some(n), true) = (e.name, in_code) {
            add_name(&mut functions, addr, n);
        }
    }

    let data_symbols = coff_data_symbols(bytes, pe, &sections);
    if !data_symbols.is_empty() {
        sources.push(format!("{} COFF data symbols", data_symbols.len()));
    }

    let pdb_path = if IGNORE_PDB.load(std::sync::atomic::Ordering::Relaxed) { None } else { find_pdb(path, pe) };
    match &pdb_path {
        Some(pdb_path) => match read_pdb(pdb_path, base) {
            Ok(syms) => {
                sources.push(format!("{} PDB symbols", syms.len()));
                for (addr, name) in syms {
                    add_name(&mut functions, addr, &name);
                }
            }
            Err(e) => sources.push(format!("PDB unreadable: {e}")),
        },
        None => sources.push("no PDB".into()),
    }

    Ok(Image {
        path: path.to_path_buf(),
        format: "PE",
        bits,
        target: target.into(),
        entry,
        sections,
        functions,
        symbol_source: sources.join(", "),
        lang: SourceLang::Unknown,
        rustc_commit: None,
        pdb_path,
        image_base: base,
        go_version: None,
        go_lines: BTreeMap::new(),
        go_args: BTreeMap::new(),
        go_pcheader: None,
        data_symbols,
        go_dwarf: None,
    })
}

/// Global variables from a PE's COFF symbol table, which MinGW and Go (unless
/// built with `-s`) keep. COFF records no sizes; see `sized`.
fn coff_data_symbols(bytes: &[u8], pe: &goblin::pe::PE, sections: &[Section]) -> Vec<(u64, String, u32)> {
    let ch = &pe.header.coff_header;
    let (Ok(Some(table)), Ok(Some(strtab))) = (ch.symbols(bytes), ch.strings(bytes)) else { return vec![] };
    let base = pe.image_base as u64;
    let mut syms: Vec<(u64, String)> = vec![];
    for (_, _, sym) in table.iter() {
        // External or static symbols defined in a section.
        if sym.section_number <= 0 || !matches!(sym.storage_class, 2 | 3) {
            continue;
        }
        let Some(sec) = pe.sections.get(sym.section_number as usize - 1) else { continue };
        let addr = base + sec.virtual_address as u64 + sym.value as u64;
        let Ok(name) = sym.name(&strtab) else { continue };
        let in_data = sections.iter().any(|s| !s.exec && addr >= s.addr && addr < s.addr + s.data.len() as u64);
        if in_data && is_variable_name(name) {
            syms.push((addr, name.to_string()));
        }
    }
    sized(syms)
}

/// Section markers (`.data`, `runtime.data`) and Go's linker-generated
/// symbols (`go:...`, `type:...`) aren't variables.
fn is_variable_name(n: &str) -> bool {
    // Go's linker marks section bounds with runtime.<section> / runtime.e<section>.
    const MARKERS: &[&str] = &[
        "rodata", "types", "noptrdata", "data", "bss", "noptrbss", "text", "gcdata", "gcbss", "covctrs", "end",
        "pclntab", "gofunc", "itablink", "typelink", "symtab", "noptrbss",
    ];
    let marker = n.strip_prefix("runtime.").is_some_and(|r| MARKERS.contains(&r) || MARKERS.contains(&r.strip_prefix('e').unwrap_or("")));
    !n.is_empty() && !marker && !n.starts_with('.') && !n.starts_with("go:") && !n.starts_with("type:")
}

/// Sizes symbols by the distance to the next one, at most 64 bytes: enough
/// for strings, slices and interfaces without swallowing neighbours.
fn sized(mut syms: Vec<(u64, String)>) -> Vec<(u64, String, u32)> {
    syms.sort();
    syms.dedup_by_key(|s| s.0);
    let next: Vec<u64> = syms.iter().skip(1).map(|s| s.0).chain(std::iter::once(u64::MAX)).collect();
    syms.into_iter().zip(next).map(|((a, n), nx)| (a, n, (nx - a).clamp(1, 64) as u32)).collect()
}

fn find_pdb(exe: &Path, pe: &goblin::pe::PE) -> Option<PathBuf> {
    // Next to the exe first (the common case for something you built or copied),
    // then the absolute path baked into the debug directory.
    let beside = exe.with_extension("pdb");
    if beside.exists() {
        return Some(beside);
    }
    let cv = pe.debug_data.as_ref()?.codeview_pdb70_debug_info.as_ref()?;
    let raw = cv.filename.split(|&b| b == 0).next()?;
    let p = PathBuf::from(String::from_utf8_lossy(raw).to_string());
    if p.exists() {
        return Some(p);
    }
    let named = exe.with_file_name(p.file_name()?);
    named.exists().then_some(named)
}

fn read_pdb(path: &Path, base: u64) -> Result<Vec<(u64, String)>> {
    use pdb::FallibleIterator;
    let file = std::fs::File::open(path)?;
    let mut pdb = pdb::PDB::open(file)?;
    let globals = pdb.global_symbols()?;
    let map = pdb.address_map()?;
    let mut out = Vec::new();

    // Per-module procedure records cover every function with debug info,
    // including Rust's internal (non-exported) ones. Their names are already
    // demangled by rustc, e.g. `rusty::area`.
    let dbi = pdb.debug_information()?;
    let mut modules = dbi.modules()?;
    while let Some(module) = modules.next()? {
        let Some(info) = pdb.module_info(&module)? else { continue };
        let mut syms = info.symbols()?;
        while let Some(sym) = syms.next()? {
            if let Ok(pdb::SymbolData::Procedure(p)) = sym.parse() {
                if let Some(rva) = p.offset.to_rva(&map) {
                    out.push((base + rva.0 as u64, p.name.to_string().into_owned()));
                }
            }
        }
    }

    let mut it = globals.iter();
    while let Some(sym) = it.next()? {
        if let Ok(pdb::SymbolData::Public(p)) = sym.parse() {
            if !p.function {
                continue;
            }
            if let Some(rva) = p.offset.to_rva(&map) {
                out.push((base + rva.0 as u64, p.name.to_string().into_owned()));
            }
        }
    }
    Ok(out)
}

fn load_elf(path: &Path, bytes: &[u8], elf: &goblin::elf::Elf) -> Result<Image> {
    use goblin::elf::header::{EM_386, EM_X86_64};
    let (bits, target) = match elf.header.e_machine {
        EM_X86_64 => (64, "x86:LE:64:default:gcc"),
        EM_386 => (32, "x86:LE:32:default:gcc"),
        m => bail!("ELF machine {m} isn't supported yet (x86/x64 only)"),
    };

    let mut sections = Vec::new();
    for (i, ph) in elf.program_headers.iter().enumerate() {
        if ph.p_type != PT_LOAD || ph.p_memsz == 0 {
            continue;
        }
        let mut data = vec![0u8; ph.p_memsz as usize];
        let off = ph.p_offset as usize;
        if off < bytes.len() {
            let n = (ph.p_filesz as usize).min(data.len()).min(bytes.len() - off);
            data[..n].copy_from_slice(&bytes[off..off + n]);
        }
        sections.push(Section {
            name: format!("LOAD{i}"),
            addr: ph.p_vaddr,
            data,
            readonly: ph.p_flags & PF_W == 0,
            exec: ph.p_flags & 1 != 0,
        });
    }

    let mut functions = BTreeMap::new();
    let mut count = 0;
    for (syms, strtab) in [(&elf.syms, &elf.strtab), (&elf.dynsyms, &elf.dynstrtab)] {
        for s in syms.iter() {
            if s.st_type() != STT_FUNC || s.st_value == 0 {
                continue;
            }
            if let Some(n) = strtab.get_at(s.st_name) {
                add_name(&mut functions, s.st_value, n);
                count += 1;
            }
        }
    }
    add_name(&mut functions, elf.entry, "entry");
    let mut data_symbols = vec![];
    for s in elf.syms.iter() {
        if s.st_type() == goblin::elf::sym::STT_OBJECT && s.st_value != 0 {
            if let Some(n) = elf.strtab.get_at(s.st_name).filter(|n| is_variable_name(n)) {
                data_symbols.push((s.st_value, n.to_string(), s.st_size.clamp(1, 64) as u32));
            }
        }
    }

    Ok(Image {
        path: path.to_path_buf(),
        format: "ELF",
        bits,
        target: target.into(),
        entry: elf.entry,
        sections,
        functions,
        symbol_source: format!("{count} ELF symbols"),
        lang: SourceLang::Unknown,
        rustc_commit: None,
        pdb_path: None,
        image_base: 0,
        go_version: None,
        go_lines: BTreeMap::new(),
        go_args: BTreeMap::new(),
        go_pcheader: None,
        data_symbols,
        go_dwarf: None,
    })
}
