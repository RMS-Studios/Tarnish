mod disasm;
mod loader;
mod pdbtypes;
mod rustify;
mod rdata;
mod rusttypes;
mod sigs;
mod specs;
mod vtables;

use anyhow::{bail, Result};
use clap::{Parser, Subcommand};
use loader::{Image, SourceLang};
use std::collections::HashMap;
use std::path::PathBuf;
use tarnish_engine::Decompiler;

#[derive(Parser)]
#[command(name = "tarnish", version, about = "A Rust-aware decompiler")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
    /// Ignore any PDB, as if the binary were shipped without one
    #[arg(long, global = true)]
    no_pdb: bool,
}

#[derive(Subcommand)]
enum Cmd {
    /// Show format, architecture, sections and detected source language
    Info { file: PathBuf },
    /// List functions
    /// Library signatures for naming functions in stripped binaries
    Sigs {
        #[command(subcommand)]
        action: SigsAction,
    },
    Funcs {
        file: PathBuf,
        /// Only show functions whose name contains this text
        #[arg(short, long)]
        filter: Option<String>,
        /// Include unnamed functions (sub_XXXX)
        #[arg(long)]
        all: bool,
    },
    /// Decompile a function, by name, part of a name, or 0x address
    Decompile {
        file: PathBuf,
        function: String,
        /// Extra types in the engine's XML type format (`<types>...</types>`)
        #[arg(long)]
        types: Option<PathBuf>,
        /// Raw engine output: skip PDB types and Rust-aware rewriting
        #[arg(long)]
        raw: bool,
    },
    /// List traits used as `dyn`: method slots, implementing types and their vtables
    Traits {
        file: PathBuf,
        /// Only traits whose name contains this text
        #[arg(short, long)]
        filter: Option<String>,
    },
    /// Dump PDB type info for a function's signature (development aid)
    #[command(hide = true)]
    Types { file: PathBuf, function: String },
    /// The engine's processor-spec compiler (used internally on first run)
    #[command(hide = true)]
    CompileSpec {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
}

fn main() {
    let cli = Cli::parse();
    loader::IGNORE_PDB.store(cli.no_pdb, std::sync::atomic::Ordering::Relaxed);
    let result = match cli.cmd {
        Cmd::Info { file } => info(file),
        Cmd::Funcs { file, filter, all } => funcs(file, filter, all),
        Cmd::Sigs { action: SigsAction::Add { files } } => sigs::add(&files),
        Cmd::Decompile { file, function, types, raw } => decompile(file, &function, types, raw),
        Cmd::Types { file, function } => dump_types(file, &function),
        Cmd::Traits { file, filter } => traits(file, filter),
        Cmd::CompileSpec { args } => std::process::exit(tarnish_engine::compile_spec(&args)),
    };
    if let Err(e) = result {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}

fn info(file: PathBuf) -> Result<()> {
    let (img, _) = open(&file, false)?;
    let named = img.functions.values().filter(|f| f.name.is_some()).count();
    println!("file      {}", img.path.display());
    println!("format    {} {}-bit", img.format, img.bits);
    println!("target    {}", img.target);
    println!("entry     {:#x}", img.entry);
    println!(
        "language  {}",
        match img.lang {
            SourceLang::Rust => "Rust",
            SourceLang::Go => "Go",
            SourceLang::Unknown => "unknown (C/C++?)",
        }
    );
    println!("functions {} ({} named; {})", img.functions.len(), named, img.symbol_source);
    if let Some(c) = &img.rustc_commit {
        println!("rustc     {c}");
    }
    let locs = rdata::locations(&img);
    let own: std::collections::BTreeSet<&str> =
        locs.values().filter(|l| !l.is_library()).map(|l| l.file.as_str()).collect();
    println!(
        "panics    {} locations, {} in the program's own source{}",
        locs.len(),
        locs.values().filter(|l| !l.is_library()).count(),
        if own.is_empty() { String::new() } else { format!(" ({})", own.into_iter().collect::<Vec<_>>().join(", ")) }
    );
    println!("sections");
    for s in &img.sections {
        let flags = format!(
            "{}{}",
            if s.readonly { "r-" } else { "rw" },
            if s.exec { "x" } else { "-" }
        );
        println!("  {:<10} {:#14x}  {:>10} bytes  {}", s.name, s.addr, s.data.len(), flags);
    }
    Ok(())
}

#[derive(Subcommand)]
enum SigsAction {
    /// Learn signatures from binaries that have PDBs (keyed by their rustc version)
    Add { files: Vec<PathBuf> },
}

/// Loads a binary and names what it can: from the PDB when there is one,
/// otherwise from library signatures for the rustc that built it.
fn open(file: &std::path::Path, raw: bool) -> Result<(Image, Option<RustInfo>)> {
    let mut img = Image::load(file)?;
    if raw {
        return Ok((img, None));
    }
    let info = RustInfo::load(&mut img);
    if img.pdb_path.is_none() {
        if let Some((named, ambiguous)) = sigs::identify(&mut img) {
            eprintln!("tarnish: named {named} functions from library signatures ({ambiguous} ambiguous)");
        }
    }
    Ok((img, info))
}

/// What Tarnish learned about a Rust binary from its PDB.
struct RustInfo {
    db: pdbtypes::TypeDb,
    traits: HashMap<String, vtables::Trait>,
}

impl RustInfo {
    /// Loads PDB types and trait vtables, and renames trait impl functions
    /// (`rusty::impl$0::volume` -> `<Dog as Speaker>::volume`).
    fn load(img: &mut Image) -> Option<RustInfo> {
        let pdb = img.pdb_path.clone()?;
        let db = match pdbtypes::load(&pdb, img.image_base) {
            Ok(db) => db,
            Err(e) => {
                eprintln!("tarnish: skipping PDB types: {e}");
                return None;
            }
        };
        let traits = vtables::analyze(&db, img);
        for (addr, name) in vtables::impl_names(&traits, img) {
            img.rename(addr, name);
        }
        Some(RustInfo { db, traits })
    }

    fn enum_layouts(&self) -> HashMap<String, rusttypes::EnumLayout> {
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
    fn apply(&self, d: &mut Decompiler, focus: u64) -> Result<HashMap<u64, String>> {
        let mut tr = rusttypes::Translator::new(&self.db, &self.traits);
        let mut sigs = HashMap::new();
        let mut skipped_focus = false;
        for (&addr, sig) in &self.db.signatures {
            match tr.signature(sig) {
                Some(x) => {
                    sigs.insert(addr, x);
                }
                None if addr == focus => skipped_focus = true,
                None => {}
            }
        }
        d.define_types(&format!("<types>\n{}</types>", tr.defs))
            .map_err(|e| anyhow::anyhow!("defining PDB types: {e}"))?;
        for (&addr, x) in &sigs {
            if let Err(e) = d.set_signature(addr, x) {
                if addr == focus {
                    eprintln!("tarnish: couldn't apply signature: {e}\n  {x}");
                }
            }
        }
        if skipped_focus {
            eprintln!("tarnish: signature uses a layout Tarnish can't express yet; left to inference");
        }
        Ok(sigs)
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

fn dump_types(file: PathBuf, query: &str) -> Result<()> {
    let img = Image::load(&file)?;
    let f = img.resolve(query)?.clone();
    let Some(pdb) = &img.pdb_path else { bail!("no PDB for this file") };
    let db = pdbtypes::load(pdb, img.image_base)?;
    if std::env::var_os("TARNISH_DUMP_VTABLES").is_some() {
        for (n, a, t) in &db.vtables {
            println!("vtable {a:#x} {n} : {t}");
            if let Some(r) = db.records.get(t) {
                for fl in &r.fields {
                    println!("  +{:<3} {}: {:?}", fl.offset, fl.name, fl.ty);
                }
            }
        }
    }
    let Some(sig) = db.signatures.get(&f.addr) else { bail!("PDB has no signature for {}", f.display_name()) };
    println!("{} :: ret {:?}", f.display_name(), sig.ret);
    for (i, p) in sig.params.iter().enumerate() {
        println!("  param{i}: {p:?}");
    }
    let mut todo: Vec<String> = vec![];
    collect_named(&sig.ret, &mut todo);
    sig.params.iter().for_each(|p| collect_named(p, &mut todo));
    let mut seen = std::collections::HashSet::new();
    while let Some(n) = todo.pop() {
        if !seen.insert(n.clone()) {
            continue;
        }
        if let Some(r) = db.records.get(&n) {
            println!("\n{:?} {} (size {})", r.kind, r.name, r.size);
            for fl in &r.fields {
                println!("  +{:<3} {}: {:?}", fl.offset, fl.name, fl.ty);
                collect_named(&fl.ty, &mut todo);
            }
            for (s, t) in &r.statics {
                let v = db.constants.get(&format!("{}::{s}", r.name));
                println!("  static {s}: {t:?} = {v:?}");
            }
            for nn in &r.nested {
                println!("  nested {nn}");
                todo.push(nn.clone());
            }
        } else if let Some(e) = db.enums.get(&n) {
            println!("\nEnum {} ({:?})", e.name, e.underlying);
            for v in &e.values {
                println!("  {} = {}", v.name, v.value);
            }
        }
    }
    Ok(())
}

fn collect_named(t: &pdbtypes::Ty, out: &mut Vec<String>) {
    match t {
        pdbtypes::Ty::Named { name, .. } => out.push(name.clone()),
        pdbtypes::Ty::Ptr { to, .. } | pdbtypes::Ty::Array { elem: to, .. } => collect_named(to, out),
        _ => {}
    }
}

fn traits(file: PathBuf, filter: Option<String>) -> Result<()> {
    let (img, info) = open(&file, false)?;
    let Some(info) = info else { bail!("no PDB type info for this file") };
    let mut list: Vec<&vtables::Trait> = info.traits.values().collect();
    list.sort_by(|a, b| a.path.cmp(&b.path));
    for t in list {
        if filter.as_deref().is_some_and(|q| !t.path.contains(q)) {
            continue;
        }
        println!("dyn {}  ({})", t.name, t.path);
        for (slot, m) in t.slots.iter().enumerate().skip(vtables::HEADER_SLOTS.len()) {
            println!("  +{:#04x} {m}", slot * 8);
        }
        for imp in &t.impls {
            println!("  impl for {}  vtable @ {:#x}", imp.ty, imp.vtable);
            for (slot, &f) in imp.fns.iter().enumerate().skip(vtables::HEADER_SLOTS.len()) {
                let name = img.functions.get(&f).map(|x| x.display_name()).unwrap_or_else(|| format!("{f:#x}"));
                println!("      {:<10} -> {name}", t.slots.get(slot).map(String::as_str).unwrap_or("?"));
            }
        }
    }
    Ok(())
}

/// Where a function's own (non-library) panic locations point: `src\main.rs:24, 31`.
fn source_lines(img: &Image, locs: &std::collections::BTreeMap<u64, rdata::Location>, f: &loader::Function) -> String {
    let mut by_file: std::collections::BTreeMap<String, std::collections::BTreeSet<u32>> = Default::default();
    for a in disasm::data_refs(img, f) {
        if let Some(l) = locs.get(&a).filter(|l| !l.is_library()) {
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

fn funcs(file: PathBuf, filter: Option<String>, all: bool) -> Result<()> {
    let (img, _) = open(&file, false)?;
    let locs = rdata::locations(&img);
    let mut shown = 0;
    for f in img.functions.values() {
        // Unnamed functions are worth listing when they point at the program's own source.
        let src = if f.name.is_none() { source_lines(&img, &locs, f) } else { String::new() };
        if f.name.is_none() && !all && src.is_empty() {
            continue;
        }
        let name = if src.is_empty() { f.display_name() } else { format!("{}  [{src}]", f.display_name()) };
        if let Some(q) = &filter {
            if !name.contains(q.as_str()) && !f.aliases.iter().any(|a| a.contains(q.as_str())) {
                continue;
            }
        }
        println!("{:#14x}  {}", f.addr, name);
        shown += 1;
    }
    eprintln!("{shown} functions");
    Ok(())
}

fn decompile(file: PathBuf, query: &str, types: Option<PathBuf>, raw: bool) -> Result<()> {
    let (img, rust) = open(&file, raw)?;
    let target = img.resolve(query)?.clone();
    let addr = target.addr;
    let spec_dir = specs::ensure_x86()?;

    let mut d = Decompiler::new();
    for s in &img.sections {
        d.add_section(s.addr, &s.data, s.readonly);
    }
    // Demangled Rust names repeat a lot (generic instances, closures), and the
    // engine's symbol table wants them distinct.
    let mut seen: HashMap<String, u32> = HashMap::new();
    for f in img.functions.values() {
        let n = f.display_name();
        let c = seen.entry(n.clone()).or_insert(0);
        let unique = if *c == 0 { n.clone() } else { format!("{n}#{c}") };
        *c += 1;
        d.add_symbol(f.addr, &unique);
    }
    if let Err(e) = d.init(&spec_dir, &img.target) {
        bail!("engine init failed: {e}");
    }
    if let Some(path) = types {
        let xml = std::fs::read_to_string(&path)?;
        d.define_types(&xml).map_err(|e| anyhow::anyhow!("--types: {e}"))?;
    }
    let sigs = match &rust {
        Some(r) => r.apply(&mut d, addr)?,
        None => HashMap::new(),
    };
    if rust.is_none() && !raw {
        apply_pair_returns(&img, &mut d);
    }

    let mut c = d.decompile(addr).map_err(|e| anyhow::anyhow!("decompiling {addr:#x}: {e}"))?;
    let mut notes = vec![];
    // LLVM rewrites the calling convention of internal functions (dead
    // arguments removed, pointer arguments replaced by what they point at),
    // so the source-level signature in the PDB can be wrong for the machine
    // code. If locking it leaves unexplained register reads, let the engine
    // infer the parameters instead.
    if let Some(x) = sigs.get(&addr) {
        let odd = unexplained_inputs(&c);
        if !odd.is_empty() {
            let infer = x.replacen("<sig>", r#"<sig inputs="infer">"#, 1);
            if d.set_signature(addr, &infer).is_ok() {
                if let Ok(c2) = d.decompile(addr) {
                    c = c2;
                    notes.push(format!(
                        "// tarnish: parameters inferred; the PDB signature doesn't match the code (reads {})",
                        odd.join(", ")
                    ));
                }
            }
        }
    }

    let locs = rdata::locations(&img);
    let c = match (&rust, raw) {
        (_, true) => c,
        (Some(r), false) => {
            let layouts = r.enum_layouts();
            rustify::Lens::new(&layouts).with_traits(&r.traits).with_image(&img, &locs).apply(&c)
        }
        (None, false) => {
            let none = HashMap::new();
            rustify::Lens::new(&none).with_image(&img, &locs).apply(&c)
        }
    };
    println!("// {} @ {:#x}", target.display_name(), target.addr);
    let src = source_lines(&img, &locs, &target);
    if !src.is_empty() {
        println!("// source: {src}");
    }
    for n in notes {
        println!("{n}");
    }
    print!("{c}");
    Ok(())
}

