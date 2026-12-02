//! The background thread that owns the decompiler.
//!
//! The engine keeps global state and isn't thread-safe, so one thread owns
//! the `Session` for its whole life and the UI talks to it through channels.
//! That also keeps the window responsive while a big binary loads.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;
use tarnish::disasm::{self, ListLine};
use tarnish::loader::IGNORE_PDB;
use tarnish::{vtables, Decompiled, FuncEntry, Session};

/// Most instructions one listing will hold (about 100 MB of code).
const MAX_LISTING: usize = 4_000_000;

pub enum Cmd {
    Open { path: PathBuf, ignore_pdb: bool, plain: bool },
    Decompile(u64),
    /// Decompile whatever a name / partial name / `0x` address resolves to.
    DecompileQuery(String),
    /// Disassembly (code) or bytes (data) of one section, by index.
    Listing(usize),
    /// Patch: an address as typed (0x.., name, name+off) and the change.
    Patch { at: String, edit: String },
    /// What a patch would write, without writing it.
    PreviewPatch { at: String, edit: String },
    UndoPatch,
    SavePatched(PathBuf),
}

pub enum Msg {
    Busy(String),
    Opened(Box<Loaded>),
    Decompiled(Box<Decompiled>),
    Listing(Box<Listing>),
    Failed(Failure),
    /// The patches now in effect, after a patch or undo; `changed` is the
    /// address range that changed (decompiles and listings there are stale).
    Patched { patches: Vec<PatchView>, changed: Vec<(u64, u64)>, sections: Vec<SectionInfo> },
    /// Preview for (at, edit): the address and bytes, or why it can't be done.
    PatchPreview { at: String, edit: String, result: Result<PatchPreview, String> },
    Saved(PathBuf),
}

/// What a patch would do: each (address, bytes there now, bytes to write),
/// and a note when it goes through the code cave.
#[derive(Clone)]
pub struct PatchPreview {
    pub writes: Vec<(u64, Vec<u8>, Vec<u8>)>,
    pub note: Option<String>,
}

#[derive(Clone)]
pub struct PatchView {
    pub addr: u64,
    pub old: Vec<u8>,
    pub new: Vec<u8>,
    pub what: String,
}

/// Something that went wrong, with what Tarnish was doing at the time.
#[derive(Clone)]
pub struct Failure {
    /// "decompiling sub_4ba63c", "opening WarpSetup.exe", ...
    pub action: String,
    /// The underlying error message.
    pub detail: String,
}

pub struct Loaded {
    pub path: PathBuf,
    pub info: Vec<(String, String)>,
    pub sections: Vec<SectionInfo>,
    pub functions: Vec<FuncEntry>,
    pub traits: Vec<TraitView>,
    pub notes: Vec<String>,
    /// Every name (and old alias) a function answers to, for code links.
    pub names: HashMap<String, u64>,
    /// Where to start: the program's own `main`, else the entry point.
    pub start: u64,
    pub has_pdb: bool,
    /// Where "Save patched" suggests: `name.patched.exe` next to the file.
    pub patched_path: PathBuf,
    /// "Go" or "Rust" (also for unknown languages, which get the Rust lens).
    pub lang: &'static str,
}

#[derive(Clone)]
pub struct SectionInfo {
    pub name: String,
    pub addr: u64,
    pub len: u64,
    pub readonly: bool,
    pub exec: bool,
}

impl SectionInfo {
    pub fn flags(&self) -> String {
        format!("{}{}", if self.readonly { "r-" } else { "rw" }, if self.exec { "x" } else { "-" })
    }
    pub fn contains(&self, a: u64) -> bool {
        a >= self.addr && a < self.addr + self.len
    }
}

pub struct Listing {
    pub section: usize,
    /// Disassembly, for code sections.
    pub code: Vec<ListLine>,
    /// True if the section had more code than `MAX_LISTING` instructions.
    pub truncated: bool,
    /// Raw bytes, for data sections.
    pub data: Arc<Vec<u8>>,
}

pub struct TraitView {
    pub name: String,
    pub path: String,
    pub methods: Vec<String>,
    pub impls: Vec<ImplView>,
}

pub struct ImplView {
    pub ty: String,
    pub vtable: u64,
    /// (method, function address, function name)
    pub methods: Vec<(String, u64, String)>,
}

pub fn spawn(ctx: eframe::egui::Context) -> (Sender<Cmd>, Receiver<Msg>) {
    let (cmd_tx, cmd_rx) = channel::<Cmd>();
    let (msg_tx, msg_rx) = channel::<Msg>();
    std::thread::Builder::new()
        .name("tarnish-engine".into())
        .spawn(move || run(cmd_rx, msg_tx, ctx))
        .expect("spawning the engine thread");
    (cmd_tx, msg_rx)
}

fn run(rx: Receiver<Cmd>, tx: Sender<Msg>, ctx: eframe::egui::Context) {
    let mut session: Option<Session> = None;
    let send = |m: Msg| {
        let _ = tx.send(m);
        ctx.request_repaint();
    };
    let fail = |action: String, e: anyhow::Error| send(Msg::Failed(Failure { action, detail: format!("{e:#}") }));

    while let Ok(cmd) = rx.recv() {
        match cmd {
            Cmd::Open { path, ignore_pdb, plain } => {
                session = None; // release the old engine first
                send(Msg::Busy(format!("Loading {}…", file_name(&path))));
                IGNORE_PDB.store(ignore_pdb, std::sync::atomic::Ordering::Relaxed);
                match catch(|| Session::open(&path, plain)) {
                    Ok(s) => {
                        send(Msg::Opened(Box::new(loaded(&s, path))));
                        session = Some(s);
                    }
                    Err(e) => fail(format!("opening {}", file_name(&path)), e),
                }
            }
            Cmd::Decompile(addr) => {
                let Some(s) = session.as_mut() else { continue };
                let name = s.name_of(addr);
                send(Msg::Busy(format!("Decompiling {name}…")));
                match catch(|| s.decompile(addr)) {
                    Ok(d) => send(Msg::Decompiled(Box::new(d))),
                    Err(e) => fail(format!("decompiling {name}"), e),
                }
            }
            Cmd::DecompileQuery(q) => {
                let Some(s) = session.as_mut() else { continue };
                let addr = match s.img.resolve(&q) {
                    Ok(f) => f.addr,
                    Err(e) => {
                        fail(format!("looking up \"{q}\""), e);
                        continue;
                    }
                };
                let name = s.name_of(addr);
                send(Msg::Busy(format!("Decompiling {name}…")));
                match catch(|| s.decompile(addr)) {
                    Ok(d) => send(Msg::Decompiled(Box::new(d))),
                    Err(e) => fail(format!("decompiling {name}"), e),
                }
            }
            Cmd::Listing(i) => {
                let Some(s) = session.as_ref() else { continue };
                let Some(sec) = s.img.sections.get(i) else { continue };
                send(Msg::Busy(format!("Reading {}…", sec.name)));
                let listing = if sec.exec {
                    let code = disasm::disassemble(s.img.bits, sec.addr, &sec.data, MAX_LISTING);
                    let truncated = code.len() >= MAX_LISTING;
                    Listing { section: i, code, truncated, data: Arc::new(vec![]) }
                } else {
                    Listing { section: i, code: vec![], truncated: false, data: Arc::new(sec.data.clone()) }
                };
                send(Msg::Listing(Box::new(listing)));
            }
            Cmd::Patch { at, edit } => {
                let Some(s) = session.as_mut() else { continue };
                let r = catch(|| {
                    let addr = s.resolve_address(&at)?;
                    s.patch(addr, &edit)
                });
                match r {
                    Ok(ps) => {
                        let changed = ps.iter().map(|p| (p.addr, p.addr + p.new.len() as u64)).collect();
                        send(Msg::Patched { patches: patch_views(s), changed, sections: section_infos(s) });
                    }
                    Err(e) => fail(format!("patching {at}"), e),
                }
            }
            Cmd::PreviewPatch { at, edit } => {
                let Some(s) = session.as_mut() else { continue };
                let result = catch(|| {
                    let addr = s.resolve_address(&at)?;
                    let plan = s.patch_preview(addr, &edit)?;
                    let writes = plan.writes.into_iter().rev().map(|(a, new)| (a, s.patched_read(a, new.len()), new)).collect();
                    Ok(PatchPreview { writes, note: plan.note })
                })
                .map_err(|e| format!("{e:#}"));
                send(Msg::PatchPreview { at, edit, result });
            }
            Cmd::UndoPatch => {
                let Some(s) = session.as_mut() else { continue };
                let changed = s.undo_patch().iter().map(|p| (p.addr, p.addr + p.old.len() as u64)).collect();
                send(Msg::Patched { patches: patch_views(s), changed, sections: section_infos(s) });
            }
            Cmd::SavePatched(path) => {
                let Some(s) = session.as_ref() else { continue };
                match s.save_patched(&path) {
                    Ok(()) => send(Msg::Saved(path)),
                    Err(e) => fail(format!("saving {}", file_name(&path)), e),
                }
            }
        }
    }
}

/// Runs `f`, turning a panic into an ordinary error so one bad binary can't
/// take the engine thread (and every later request) down with it.
fn catch<T>(f: impl FnOnce() -> anyhow::Result<T>) -> anyhow::Result<T> {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(r) => r,
        Err(p) => {
            let msg = p
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| p.downcast_ref::<&str>().map(|s| s.to_string()))
                .unwrap_or_else(|| "unknown panic".into());
            Err(anyhow::anyhow!("internal error: {msg}"))
        }
    }
}

fn section_infos(s: &Session) -> Vec<SectionInfo> {
    s.img
        .sections
        .iter()
        .map(|sec| SectionInfo { name: sec.name.clone(), addr: sec.addr, len: sec.data.len() as u64, readonly: sec.readonly, exec: sec.exec })
        .collect()
}

fn patch_views(s: &Session) -> Vec<PatchView> {
    s.patches().iter().map(|p| PatchView { addr: p.addr, old: p.old.clone(), new: p.new.clone(), what: p.what.clone() }).collect()
}

fn loaded(s: &Session, path: PathBuf) -> Loaded {
    let functions = s.functions(true);
    let mut names = HashMap::new();
    for f in s.img.functions.values() {
        names.insert(f.display_name(), f.addr);
        for a in &f.aliases {
            names.entry(a.clone()).or_insert(f.addr);
        }
    }
    let start = s
        .img
        .functions
        .values()
        .find(|f| {
            f.name.as_deref().is_some_and(|n| {
                n == "main.main" || n.ends_with("::main") && !["std::", "core::", "alloc::"].iter().any(|p| n.starts_with(p))
            })
        })
        .map(|f| f.addr)
        .unwrap_or(s.img.entry);
    let traits = s
        .traits()
        .into_iter()
        .map(|t| TraitView {
            name: t.name.clone(),
            path: t.path.clone(),
            methods: t.slots.iter().skip(vtables::HEADER_SLOTS.len()).cloned().collect(),
            impls: t
                .impls
                .iter()
                .map(|imp| ImplView {
                    ty: imp.ty.clone(),
                    vtable: imp.vtable,
                    methods: imp
                        .fns
                        .iter()
                        .enumerate()
                        .skip(vtables::HEADER_SLOTS.len())
                        .map(|(slot, &f)| (t.slots.get(slot).cloned().unwrap_or_default(), f, s.name_of(f)))
                        .collect(),
                })
                .collect(),
        })
        .collect();
    let sections = section_infos(s);
    Loaded {
        info: s.info(),
        sections,
        functions,
        traits,
        notes: s.notes.clone(),
        names,
        start,
        has_pdb: s.img.pdb_path.is_some(),
        patched_path: s.patched_path(),
        lang: if s.img.lang == tarnish::loader::SourceLang::Go { "Go" } else { "Rust" },
        path,
    }
}

pub fn file_name(p: &std::path::Path) -> String {
    p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| p.display().to_string())
}

/// A plain-language reason for common errors, shown above the raw message.
pub fn explain(detail: &str) -> Option<String> {
    let d = detail.to_lowercase();
    let addr = detail.split_whitespace().find(|w| w.starts_with("0x")).unwrap_or("an address").trim_end_matches(['.', ',']);
    Some(if d.contains("no bytes mapped") {
        format!(
            "The decompiler needed memory at {addr}, which isn't in any part of the file. The code reads or jumps \
             through memory that only exists while the program runs: tables filled in at startup, packed or \
             self-modifying code, or data rather than code."
        )
    } else if d.contains("isn't inside any section") {
        format!(
            "{addr} isn't part of this program. Only addresses inside its sections can be shown; the Sections tab \
             lists them with their address ranges."
        )
    } else if d.contains("isn't inside a known function") {
        format!("No function Tarnish knows about contains {addr}, so there's nothing to decompile there yet.")
    } else if d.contains("parsing executable") || d.contains("unrecognized file format") {
        "This doesn't look like a Windows (PE) or Linux (ELF) program, or the file is damaged.".into()
    } else if d.contains("isn't supported yet") {
        "Tarnish only decompiles x86 and x86-64 programs so far.".into()
    } else if d.contains("mach-o") {
        "macOS programs (Mach-O) aren't supported yet.".into()
    } else if d.contains("engine init failed") || d.contains("spec") {
        "The decompiler engine couldn't start: its processor description files are missing or broken. \
         Reinstalling Tarnish (or rebuilding) should fix it."
            .into()
    } else if d.contains("no function matches") {
        "No function has that name or address.".into()
    } else if d.contains("matches") && d.contains("functions, be more specific") {
        "More than one function matches that name. Type more of it, or use its address.".into()
    } else if d.contains("no code at that address") {
        "There's no code at that address to decompile.".into()
    } else if d.contains("os error 2") || d.contains("cannot find the file") {
        "The file couldn't be found. It may have been moved or deleted.".into()
    } else if d.contains("os error 5") || d.contains("access is denied") {
        "Windows didn't allow Tarnish to read the file (access denied). It may be in use or protected.".into()
    } else if d.contains("internal error") {
        "Tarnish hit a bug. Please report it with the details below.".into()
    } else {
        return None;
    })
}
