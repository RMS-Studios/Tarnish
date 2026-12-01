//! A loaded binary with the decompiler engine ready to go.
//!
//! Opening does the expensive work once: parse the binary, recover names
//! (PDB or library signatures), load Rust type info, start the engine and
//! feed it types and signatures. After that each `decompile` call only runs
//! the engine on one function and applies the Rust lens.
//!
//! The engine keeps global state and isn't thread-safe, so a `Session` must
//! stay on the thread that created it (it is neither `Send` nor `Sync`).

use crate::loader::{Function, Image, SourceLang};
use crate::rdata::Location;
use crate::rusttypes::EnumLayout;
use crate::{disasm, pdbtypes, rdata, rustify, rusttypes, sigs, specs, vtables};
use anyhow::{anyhow, bail, Result};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use tarnish_engine::Decompiler;

/// What Tarnish learned about a Rust binary from its PDB.
pub struct RustInfo {
    pub db: pdbtypes::TypeDb,
    pub traits: HashMap<String, vtables::Trait>,
}

impl RustInfo {
    /// Loads PDB types and trait vtables, and renames trait impl functions
    /// (`rusty::impl$0::volume` -> `<Dog as Speaker>::volume`).
    fn load(img: &mut Image, notes: &mut Vec<String>) -> Option<RustInfo> {
        let pdb = img.pdb_path.clone()?;
        let db = match pdbtypes::load(&pdb, img.image_base) {
            Ok(db) => db,
            Err(e) => {
                notes.push(format!("skipping PDB types: {e}"));
                return None;
            }
        };
        let traits = vtables::analyze(&db, img);
        for (addr, name) in vtables::impl_names(&traits, img) {
            img.rename(addr, name);
        }
        Some(RustInfo { db, traits })
    }

    fn enum_layouts(&self) -> HashMap<String, EnumLayout> {
        self.db
            .records
            .keys()
            .filter_map(|n| rusttypes::enum_layout(&self.db, n))
            .map(|l| (l.name.clone(), l))
            .collect()
    }

    /// Feeds Rust types and Rust-ABI signatures into the engine. Every
    /// function gets its signature, so calls show typed results too.
    /// Returns the `<sig>` XML used for each function.
    fn apply(&self, d: &mut Decompiler) -> Result<HashMap<u64, String>> {
        let mut tr = rusttypes::Translator::new(&self.db, &self.traits);
        let sigs: HashMap<u64, String> =
            self.db.signatures.iter().filter_map(|(&a, s)| tr.signature(s).map(|x| (a, x))).collect();
        d.define_types(&format!("<types>\n{}</types>", tr.defs)).map_err(|e| anyhow!("defining PDB types: {e}"))?;
        for (&addr, x) in &sigs {
            let _ = d.set_signature(addr, x);
        }
        Ok(sigs)
    }
}

/// One row of the function list.
#[derive(Debug, Clone)]
pub struct FuncEntry {
    pub addr: u64,
    pub name: String,
    /// False for `sub_XXXX` placeholders.
    pub named: bool,
    /// Rust: the program's own source lines this function panics at, if any.
    /// Go: the function's source file and line.
    pub source: String,
    /// Whether this is library code, when the binary says so for certain
    /// (Go's package paths); `None` leaves it to the caller's heuristics.
    pub library: Option<bool>,
}

/// Result of decompiling one function.
#[derive(Debug, Clone)]
pub struct Decompiled {
    pub addr: u64,
    pub name: String,
    /// Comment lines shown above the code: source location, notes.
    pub header: Vec<String>,
    /// Output with Tarnish's Rust lens applied.
    pub rust: String,
    /// The engine's output before the lens.
    pub engine: String,
}

impl Decompiled {
    pub fn text(&self, lens: bool) -> String {
        let mut out = format!("// {} @ {:#x}\n", self.name, self.addr);
        for h in &self.header {
            out.push_str(h);
            out.push('\n');
        }
        out.push_str(if lens { &self.rust } else { &self.engine });
        out
    }
}

pub struct Session {
    pub img: Image,
    pub rust: Option<RustInfo>,
    pub locs: BTreeMap<u64, Location>,
    /// Messages from loading, for the user.
    pub notes: Vec<String>,
    layouts: HashMap<String, EnumLayout>,
    go_types: Option<crate::gotypes::GoTypes>,
    /// Go: types defined for interface method calls, and the functions whose
    /// method calls already have their signatures.
    go_calls: (crate::gostd::Builder, BTreeSet<u64>),
    sigs: HashMap<u64, String>,
    plain: bool,
    d: Decompiler,
}

impl Session {
    /// Opens a binary. `plain` skips all Rust analysis (types, signatures,
    /// pair returns, the lens), leaving the bare engine.
    pub fn open(path: &Path, plain: bool) -> Result<Session> {
        Self::open_with(path, plain, None)
    }

    /// Like `open`, with extra engine types in its XML format.
    pub fn open_with(path: &Path, plain: bool, extra_types: Option<&str>) -> Result<Session> {
        let mut notes = vec![];
        let mut img = Image::load(path)?;
        let rust = if plain { None } else { RustInfo::load(&mut img, &mut notes) };
        if !plain && img.pdb_path.is_none() {
            if let Some((named, ambiguous)) = sigs::identify(&mut img) {
                notes.push(format!("named {named} functions from library signatures ({ambiguous} ambiguous)"));
            }
        }

        let spec_dir = specs::ensure_x86()?;
        let mut d = Decompiler::new();
        for s in &img.sections {
            d.add_section(s.addr, &s.data, s.readonly);
        }
        // Demangled Rust names repeat a lot (generic instances, closures), and
        // the engine's symbol table wants them distinct.
        let mut seen: HashMap<String, u32> = HashMap::new();
        for f in img.functions.values() {
            let n = f.display_name();
            let c = seen.entry(n.clone()).or_insert(0);
            let unique = if *c == 0 { n.clone() } else { format!("{n}#{c}") };
            *c += 1;
            d.add_symbol(f.addr, &unique);
        }
        for (addr, name, size) in &img.data_symbols {
            d.add_data_symbol(*addr, name, *size);
        }
        if let Err(e) = d.init(&spec_dir, &img.target) {
            bail!("engine init failed: {e}");
        }
        if let Some(xml) = extra_types {
            d.define_types(xml).map_err(|e| anyhow!("extra types: {e}"))?;
        }
        let sigs = match &rust {
            Some(r) => r.apply(&mut d)?,
            None => HashMap::new(),
        };
        if img.lang == SourceLang::Go {
            apply_go_signatures(&img, &mut d, &mut notes);
        } else {
            if rust.is_none() && !plain {
                apply_pair_returns(&img, &mut d);
            }
            // Panics never return; otherwise the trap rustc puts after them
            // shows up as `invalidInstructionException()`.
            for f in img.functions.values() {
                if f.name.as_deref().is_some_and(crate::rustidioms::is_noreturn) {
                    let _ = d.set_signature(f.addr, r#"<sig noreturn="true"/>"#);
                }
            }
        }
        let layouts = rust.as_ref().map(RustInfo::enum_layouts).unwrap_or_default();
        let locs = rdata::locations(&img);
        let go_types = img.go_pcheader.and_then(|p| crate::gotypes::GoTypes::find(&img, p));
        if img.lang == SourceLang::Go && go_types.is_none() {
            notes.push("couldn't find Go's type descriptors; types and itabs stay as addresses".into());
        }
        Ok(Session { img, rust, locs, notes, layouts, go_types, go_calls: Default::default(), sigs, plain, d })
    }

    /// All functions worth listing: named ones, plus unnamed ones that point
    /// at the program's own source (or every function with `all`).
    pub fn functions(&self, all: bool) -> Vec<FuncEntry> {
        let mut out = vec![];
        for f in self.img.functions.values() {
            // Go's function table knows every function's source line; Rust
            // only has panic locations, worth showing for unnamed functions.
            let source = if f.name.is_none() || self.img.lang == SourceLang::Go { self.source_lines(f) } else { String::new() };
            if f.name.is_none() && !all && source.is_empty() {
                continue;
            }
            let library = (self.img.lang == SourceLang::Go).then(|| f.name.as_deref().is_none_or(crate::gopclntab::is_library_name));
            out.push(FuncEntry { addr: f.addr, name: f.display_name(), named: f.name.is_some(), source, library });
        }
        out
    }

    /// Where a function's own (non-library) panic locations point: `src\main.rs:24, 31`.
    pub fn source_lines(&self, f: &Function) -> String {
        if let Some((file, line)) = self.img.go_lines.get(&f.addr) {
            return format!("{file}:{line}");
        }
        let mut by_file: BTreeMap<String, BTreeSet<u32>> = Default::default();
        for a in disasm::data_refs(&self.img, f) {
            if let Some(l) = self.locs.get(&a).filter(|l| !l.is_library()) {
                by_file.entry(l.file.clone()).or_default().insert(l.line);
            }
        }
        by_file
            .into_iter()
            .map(|(file, lines)| {
                let ls: Vec<String> = lines.iter().map(u32::to_string).collect();
                format!("{file}:{}", ls.join(", "))
            })
            .collect::<Vec<_>>()
            .join("; ")
    }

    pub fn decompile(&mut self, addr: u64) -> Result<Decompiled> {
        let f = self.img.functions.get(&addr).cloned().unwrap_or(Function {
            addr,
            end: None,
            name: None,
            mangled: None,
            aliases: vec![],
        });
        let mut c = self.d.decompile(addr).map_err(|e| anyhow!("decompiling {addr:#x}: {e}"))?;
        let mut header = vec![];
        let src = self.source_lines(&f);
        if !src.is_empty() {
            header.push(format!("// source: {src}"));
        }
        // LLVM rewrites the calling convention of internal functions (dead
        // arguments removed, pointer arguments replaced by what they point
        // at), so the source-level signature in the PDB can be wrong for the
        // machine code. If locking it leaves unexplained register reads, let
        // the engine infer the parameters instead.
        if let Some(x) = self.sigs.get(&addr).cloned() {
            let odd = unexplained_inputs(&c);
            if !odd.is_empty() {
                let infer = x.replacen("<sig>", r#"<sig inputs="infer">"#, 1);
                if self.d.set_signature(addr, &infer).is_ok() {
                    if let Ok(c2) = self.d.decompile(addr) {
                        c = c2;
                        self.sigs.remove(&addr);
                        header.push(format!(
                            "// tarnish: parameters inferred; the PDB signature doesn't match the code (reads {})",
                            odd.join(", ")
                        ));
                    }
                }
            }
        }
        let rust = if self.plain {
            c.clone()
        } else if self.img.lang == SourceLang::Go {
            let lens = crate::golens::GoLens::new(&self.img, self.go_types.as_ref());
            let out = lens.apply(&c);
            let calls = lens.calls.take();
            if !calls.is_empty() && self.go_calls.1.insert(addr) && self.go_method_signatures(&f, &calls) {
                if let Ok(c2) = self.d.decompile(addr) {
                    c = c2;
                }
                crate::golens::GoLens::new(&self.img, self.go_types.as_ref()).apply(&c)
            } else {
                out
            }
        } else {
            let lens = rustify::Lens::new(&self.layouts).with_image(&self.img, &self.locs);
            match &self.rust {
                Some(r) => lens.with_traits(&r.traits).apply(&c),
                None => lens.apply(&c),
            }
        };
        Ok(Decompiled { addr, name: f.display_name(), header, rust, engine: c })
    }

    /// Interface method calls in a Go function (`s.Area()`): the engine sees an
    /// indirect call with no prototype, so a result (`float64` in X0) is lost.
    /// `calls` are the (itab slot, interface) pairs the lens recognised; when
    /// they account for every itab call in the machine code of that slot, give
    /// those calls the method's signature from its type descriptor. Returns
    /// whether any was set.
    fn go_method_signatures(&mut self, f: &Function, calls: &[(usize, String)]) -> bool {
        let Some(types) = &self.go_types else { return false };
        let sites = crate::goabi::itab_calls(&self.img, f);
        let mut set = false;
        let slots: BTreeSet<usize> = calls.iter().map(|c| c.0).collect();
        for k in slots {
            let ifaces: BTreeSet<&str> = calls.iter().filter(|c| c.0 == k).map(|c| c.1.as_str()).collect();
            let at: Vec<u64> = sites.iter().filter(|s| s.1 == k).map(|s| s.0).collect();
            // One interface per slot, and as many calls in the code as recognised.
            let [iface] = ifaces.into_iter().collect::<Vec<_>>()[..] else { continue };
            if at.len() != calls.iter().filter(|c| c.0 == k).count() {
                continue;
            }
            let Some(sig) = types.interface_method(&self.img, iface, k) else { continue };
            let b = &mut self.go_calls.0;
            let before = b.defs.len();
            let Some(x) = b.signature(&sig) else { continue };
            // Types the program's DWARF already defined are kept; each goes on its own.
            for def in b.defs[before..].lines() {
                let _ = self.d.define_types(&format!("<types>\n{def}\n</types>"));
            }
            for a in at {
                set |= self.d.set_call_signature(f.addr, a, &x).is_ok();
            }
        }
        set
    }

    /// Summary of the binary, one `(label, value)` per line.
    pub fn info(&self) -> Vec<(String, String)> {
        let img = &self.img;
        let named = img.functions.values().filter(|f| f.name.is_some()).count();
        let mut v = vec![
            ("file".into(), img.path.display().to_string()),
            ("format".into(), format!("{} {}-bit", img.format, img.bits)),
            ("target".into(), img.target.clone()),
            ("entry".into(), format!("{:#x}", img.entry)),
            (
                "language".into(),
                match img.lang {
                    SourceLang::Rust => "Rust",
                    SourceLang::Go => "Go",
                    SourceLang::Unknown => "unknown (C/C++?)",
                }
                .into(),
            ),
            ("functions".into(), format!("{} ({} named; {})", img.functions.len(), named, img.symbol_source)),
        ];
        if let Some(c) = &img.rustc_commit {
            v.push(("rustc".into(), c.clone()));
        }
        if let Some(g) = &img.go_version {
            v.push(("go".into(), g.clone()));
        }
        if img.lang == SourceLang::Go {
            v.push((
                "go types".into(),
                match &self.go_types {
                    Some(t) => t.describe(),
                    None => "type descriptors not found".into(),
                },
            ));
            return v; // panic Locations are a Rust thing
        }
        let own: BTreeSet<&str> = self.locs.values().filter(|l| !l.is_library()).map(|l| l.file.as_str()).collect();
        v.push((
            "panics".into(),
            format!(
                "{} locations, {} in the program's own source{}",
                self.locs.len(),
                self.locs.values().filter(|l| !l.is_library()).count(),
                if own.is_empty() { String::new() } else { format!(" ({})", own.into_iter().collect::<Vec<_>>().join(", ")) }
            ),
        ));
        v
    }

    /// `dyn` traits sorted by path.
    pub fn traits(&self) -> Vec<&vtables::Trait> {
        let mut list: Vec<&vtables::Trait> = self.rust.iter().flat_map(|r| r.traits.values()).collect();
        list.sort_by(|a, b| a.path.cmp(&b.path));
        list
    }

    /// Display name of whatever function starts at `addr`.
    pub fn name_of(&self, addr: u64) -> String {
        self.img.functions.get(&addr).map(|f| f.display_name()).unwrap_or_else(|| format!("{addr:#x}"))
    }
}

/// Without a PDB: lock a two-register return on every function whose callers
/// read RDX after calling it (see `disasm::infer_pair_returns`). The engine
/// can't see this from the callee alone, since RDX often still holds an
/// argument on some paths (the `None` path of an `Option<i32>`).
fn apply_pair_returns(img: &Image, d: &mut Decompiler) {
    fn reg(family: [&str; 4], w: u32) -> &str {
        match w {
            1 => family[3],
            2 => family[2],
            4 => family[1],
            _ => family[0],
        }
    }
    let ints = |w: u32| match w {
        1 => "u8",
        2 => "u16",
        4 => "u32",
        _ => "u64",
    };
    for (callee, (rax, rdx)) in disasm::infer_pair_returns(img) {
        let (rax, rdx) = (rax.next_power_of_two().clamp(1, 8), rdx.next_power_of_two().clamp(1, 8));
        let name = format!("({}, {})", ints(rax), ints(rdx));
        let ty = format!(
            r#"<type name="{}" metatype="struct" size="{}" alignment="{}"><field name="0" offset="0"><typeref name="{}"/></field><field name="1" offset="{rax}"><typeref name="{}"/></field></type>"#,
            name.replace('<', "&lt;"),
            rax + rdx,
            rax.max(rdx),
            ints(rax),
            ints(rdx)
        );
        let xml = format!(
            r#"<sig inputs="infer"><ret regs="{},{}">{ty}</ret></sig>"#,
            reg(["RDX", "EDX", "DX", "DL"], rdx),
            reg(["RAX", "EAX", "AX", "AL"], rax)
        );
        let _ = d.set_signature(callee, &xml);
    }
}

/// Go: each function's argument registers (see `goabi`), and the runtime
/// functions that never return. Every Go function starts with a stack check
/// whose slow path calls `runtime.morestack` and jumps back to the top;
/// panics end with a trap. Without marking those, the engine treats both as
/// returning and the function body comes out as one big loop.
fn apply_go_signatures(img: &Image, d: &mut Decompiler, notes: &mut Vec<String>) {
    // The register ABI is amd64 only; 386 passes everything on the stack.
    let args = if img.bits == 64 { crate::goabi::arguments(img) } else { Default::default() };
    let results = if img.bits == 64 { crate::goabi::results(img) } else { Default::default() };
    // With DWARF: exact names and types. The types must be defined before
    // any signature that uses them, so build every signature first.
    let mut exact: HashMap<u64, String> = HashMap::new();
    if let (Some(dw), true) = (&img.go_dwarf, img.bits == 64) {
        let mut b = crate::godwarf::Builder::new(dw);
        for (addr, func) in &dw.funcs {
            // Assembly functions have DWARF entries without parameters; an
            // empty signature from them would hide their real arguments.
            if img.go_lines.get(addr).is_some_and(|(file, _)| file.ends_with(".s")) {
                continue;
            }
            if let Some(x) = b.signature(func, crate::goabi::is_closure(&func.name)) {
                exact.insert(*addr, x);
            }
        }
        let defined = d.define_types(&format!("<types>\n{}</types>", b.defs));
        if let Err(e) = defined {
            notes.push(format!("couldn't use the DWARF types ({e}); arguments come from register use instead"));
            exact.clear();
        }
    }
    // Without DWARF: the standard library's signatures, by name (see gostd).
    if exact.is_empty() && img.bits == 64 {
        let mut b = crate::gostd::Builder::default();
        for f in img.functions.values() {
            let Some(n) = f.name.as_deref() else { continue };
            if img.go_lines.get(&f.addr).is_some_and(|(file, _)| file.ends_with(".s")) {
                continue;
            }
            if let Some(x) = crate::gostd::lookup(n).and_then(|s| b.signature(&s)) {
                exact.insert(f.addr, x);
            }
        }
        if let Err(e) = d.define_types(&format!("<types>\n{}</types>", b.defs)) {
            notes.push(format!("couldn't use the standard library's types ({e})"));
            exact.clear();
        } else if !exact.is_empty() {
            notes.push(format!("typed {} standard library functions from their signatures", exact.len()));
        }
    }
    for f in img.functions.values() {
        let Some(n) = f.name.as_deref() else { continue };
        if go_noreturn(n) {
            let _ = d.set_signature(f.addr, r#"<sig noreturn="true"/>"#);
        } else if n.starts_with("runtime.gcWriteBarrier") {
            // Takes nothing; returns in R11 a buffer the caller stores pointers into.
            let _ = d.set_signature(f.addr, r#"<sig><ret regs="R11"><type name="" metatype="ptr" size="8"><typeref name="undef8"/></type></ret></sig>"#);
        } else if let Some(x) = exact.get(&f.addr).filter(|x| d.set_signature(f.addr, x).is_ok()) {
            let _ = x;
        } else if let Some(a) = args.get(&f.addr) {
            let res = if crate::goabi::returns_nothing(n) { Some(&[][..]) } else { results.get(&f.addr).map(Vec::as_slice) };
            let _ = d.set_signature(f.addr, &crate::goabi::signature(a, res, crate::goabi::is_closure(n)));
        }
    }
}

pub(crate) fn go_noreturn(name: &str) -> bool {
    let Some(f) = name.strip_prefix("runtime.") else { return false };
    matches!(f, "morestack" | "morestack_noctxt" | "morestackc" | "gopanic" | "throw" | "fatal" | "fatalthrow" | "fatalpanic" | "goexit0" | "abort")
        || ((f.starts_with("panic") || f.starts_with("goPanic")) && !f.contains("Check") && !f.contains('.'))
}

/// Registers the decompiler reads that its prototype doesn't explain
/// (`in_R8`, `in_stack_00000028`). If a locked signature produces these,
/// the code doesn't use the declared calling convention.
fn unexplained_inputs(c: &str) -> Vec<String> {
    static RE: std::sync::LazyLock<regex::Regex> =
        std::sync::LazyLock::new(|| regex::Regex::new(r"\bin_(stack_[0-9a-f]+|[A-Z][A-Z0-9_]*)\b").unwrap());
    let mut v: Vec<String> = RE
        .captures_iter(c)
        .map(|m| m[1].to_string())
        .filter(|r| !r.ends_with("_OFFSET")) // in_GS_OFFSET is TLS access, not a parameter
        .collect();
    v.sort();
    v.dedup();
    v
}
