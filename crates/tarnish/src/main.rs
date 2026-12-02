//! The `tarnish` command-line tool. All the work happens in the library
//! (`tarnish::Session`); this file is argument parsing and printing.

use anyhow::{bail, Result};
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use tarnish::loader::{self, Image};
use tarnish::{pdbtypes, sigs, vtables, Session};

#[derive(Parser)]
#[command(
    name = "tarnish",
    version = concat!(env!("CARGO_PKG_VERSION"), " (commit ", env!("TARNISH_COMMIT"), ")"),
    about = "A decompiler that understands Rust and Go"
)]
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
    /// Library signatures for naming functions in stripped binaries
    Sigs {
        #[command(subcommand)]
        action: SigsAction,
    },
    /// List functions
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
        /// Raw engine output: skip PDB types and the Rust/Go rewriting
        #[arg(long)]
        raw: bool,
    },
    /// Patch bytes or instructions and save a patched copy of the program
    ///
    /// Each --edit is ADDRESS=CHANGE. ADDRESS is 0x..., a function name, or
    /// name+0x10. CHANGE is hex bytes ("90 90"), instructions ("mov eax, 1;
    /// ret"), or a shortcut on the instruction there: nop, flip (je <-> jne),
    /// always / never (a conditional jump), "ret N" (return N at once).
    /// Instructions longer than the one they replace run from a code cave (a
    /// section added to the file); "insert: CODE" runs CODE before the
    /// instruction there and keeps it.
    #[command(after_help = "Examples:
  tarnish patch app.exe -e 0x140001234=nop
  tarnish patch app.exe -e \"check_license=ret 1\" -o app.cracked.exe
  tarnish patch app.exe -e \"main+0x1c=flip\" --show main")]
    Patch {
        file: PathBuf,
        /// ADDRESS=CHANGE, repeatable
        #[arg(short, long = "edit", required = true)]
        edits: Vec<String>,
        /// Where to save (default: NAME.patched.EXT next to the original)
        #[arg(short, long)]
        out: Option<PathBuf>,
        /// Decompile this function after patching, to check the result
        #[arg(long)]
        show: Option<String>,
        /// Show what would change without saving
        #[arg(long)]
        dry_run: bool,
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
    /// Compile the processor specs now instead of on first use (for packaging)
    #[command(hide = true)]
    PrepareSpecs,
    /// The engine's processor-spec compiler (used internally on first run)
    #[command(hide = true)]
    CompileSpec {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
}

#[derive(Subcommand)]
enum SigsAction {
    /// Learn signatures from binaries that have PDBs (keyed by their rustc version)
    Add { files: Vec<PathBuf> },
}

fn main() {
    let cli = Cli::parse();
    loader::IGNORE_PDB.store(cli.no_pdb, std::sync::atomic::Ordering::Relaxed);
    // Look for a newer build while the command runs (internal commands skip it).
    let update = (!matches!(cli.cmd, Cmd::CompileSpec { .. } | Cmd::PrepareSpecs)).then(|| {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(tarnish::update::check(std::time::Duration::from_secs(3)));
        });
        rx
    });
    let result = match cli.cmd {
        Cmd::Info { file } => info(file),
        Cmd::Funcs { file, filter, all } => funcs(file, filter, all),
        Cmd::Sigs { action: SigsAction::Add { files } } => sigs::add(&files),
        Cmd::Decompile { file, function, types, raw } => decompile(file, &function, types, raw),
        Cmd::Types { file, function } => dump_types(file, &function),
        Cmd::Traits { file, filter } => traits(file, filter),
        Cmd::Patch { file, edits, out, show, dry_run } => patch(file, &edits, out, show, dry_run),
        Cmd::PrepareSpecs => tarnish::specs::ensure_x86().map(|d| println!("{}", d.display())),
        Cmd::CompileSpec { args } => std::process::exit(tarnish_engine::compile_spec(&args)),
    };
    if let Some(rx) = update {
        // Don't hold the command up for long on a slow network.
        if let Ok(Some(r)) = rx.recv_timeout(std::time::Duration::from_millis(1500)) {
            eprintln!(
                "\ntarnish: update available: {} (you have {}). It's recommended to update: {}",
                r.title,
                tarnish::build_info::short(),
                r.url
            );
        }
    }
    if let Err(e) = result {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}

fn open(file: &std::path::Path, plain: bool) -> Result<Session> {
    let s = Session::open(file, plain)?;
    for n in &s.notes {
        eprintln!("tarnish: {n}");
    }
    Ok(s)
}

fn info(file: PathBuf) -> Result<()> {
    let s = open(&file, false)?;
    for (k, v) in s.info() {
        println!("{k:<9} {v}");
    }
    println!("sections");
    for sec in &s.img.sections {
        let flags = format!("{}{}", if sec.readonly { "r-" } else { "rw" }, if sec.exec { "x" } else { "-" });
        println!("  {:<10} {:#14x}  {:>10} bytes  {}", sec.name, sec.addr, sec.data.len(), flags);
    }
    Ok(())
}

fn funcs(file: PathBuf, filter: Option<String>, all: bool) -> Result<()> {
    let s = open(&file, false)?;
    let mut shown = 0;
    for f in s.functions(all) {
        let name = if f.source.is_empty() { f.name.clone() } else { format!("{}  [{}]", f.name, f.source) };
        if let Some(q) = &filter {
            let aliases = &s.img.functions[&f.addr].aliases;
            if !name.contains(q.as_str()) && !aliases.iter().any(|a| a.contains(q.as_str())) {
                continue;
            }
        }
        println!("{:#14x}  {}", f.addr, name);
        shown += 1;
    }
    eprintln!("{shown} functions");
    Ok(())
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(" ")
}

fn patch(file: PathBuf, edits: &[String], out: Option<PathBuf>, show: Option<String>, dry_run: bool) -> Result<()> {
    let mut s = open(&file, false)?;
    for e in edits {
        let (a, change) = e.split_once('=').ok_or_else(|| anyhow::anyhow!("`{e}`: write ADDRESS=CHANGE"))?;
        let addr = s.resolve_address(a)?;
        let note = s.patch_preview(addr, change).ok().and_then(|p| p.note);
        let ps = s.patch(addr, change).map_err(|err| err.context(format!("patching {a}")))?;
        for p in ps.iter().rev() {
            println!("{:#x}  {}  ->  {}   ({})", p.addr, hex(&p.old), hex(&p.new), p.what);
        }
        if let Some(n) = note {
            println!("    {n}");
        }
    }
    if let Some(f) = show {
        let addr = s.resolve_address(&f)?;
        let d = s.decompile(addr)?;
        println!();
        print!("{}", d.text(true));
    }
    if dry_run {
        eprintln!("dry run: nothing saved");
        return Ok(());
    }
    let out = out.unwrap_or_else(|| s.patched_path());
    s.save_patched(&out)?;
    eprintln!("saved {}", out.display());
    Ok(())
}

fn decompile(file: PathBuf, query: &str, types: Option<PathBuf>, raw: bool) -> Result<()> {
    let extra = types.map(std::fs::read_to_string).transpose()?;
    let mut s = Session::open_with(&file, raw, extra.as_deref())?;
    for n in &s.notes {
        eprintln!("tarnish: {n}");
    }
    let addr = s.img.resolve(query)?.addr;
    let out = s.decompile(addr)?;
    print!("{}", out.text(!raw));
    Ok(())
}

fn traits(file: PathBuf, filter: Option<String>) -> Result<()> {
    let s = open(&file, false)?;
    if s.rust.is_none() {
        bail!("no PDB type info for this file");
    }
    for t in s.traits() {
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
                println!("      {:<10} -> {}", t.slots.get(slot).map(String::as_str).unwrap_or("?"), s.name_of(f));
            }
        }
    }
    Ok(())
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
            for (st, t) in &r.statics {
                let v = db.constants.get(&format!("{}::{st}", r.name));
                println!("  static {st}: {t:?} = {v:?}");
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
