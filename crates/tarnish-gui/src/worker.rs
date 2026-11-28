//! The background thread that owns the decompiler.
//!
//! The engine keeps global state and isn't thread-safe, so one thread owns
//! the `Session` for its whole life and the UI talks to it through channels.
//! That also keeps the window responsive while a big binary loads.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::mpsc::{channel, Receiver, Sender};
use tarnish::loader::IGNORE_PDB;
use tarnish::{vtables, Decompiled, FuncEntry, Session};

pub enum Cmd {
    Open { path: PathBuf, ignore_pdb: bool, plain: bool },
    Decompile(u64),
    /// Decompile whatever a name / partial name / `0x` address resolves to.
    DecompileQuery(String),
}

pub enum Msg {
    Busy(String),
    Opened(Box<Loaded>),
    Decompiled(Box<Decompiled>),
    Error(String),
}

pub struct Loaded {
    pub path: PathBuf,
    pub info: Vec<(String, String)>,
    pub sections: Vec<(String, u64, usize, String)>,
    pub functions: Vec<FuncEntry>,
    pub traits: Vec<TraitView>,
    pub notes: Vec<String>,
    /// Every name (and old alias) a function answers to, for code links.
    pub names: HashMap<String, u64>,
    /// Where to start: the program's own `main`, else the entry point.
    pub start: u64,
    pub has_pdb: bool,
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
    while let Ok(cmd) = rx.recv() {
        match cmd {
            Cmd::Open { path, ignore_pdb, plain } => {
                session = None; // release the old engine first
                send(Msg::Busy(format!("Loading {}…", file_name(&path))));
                IGNORE_PDB.store(ignore_pdb, std::sync::atomic::Ordering::Relaxed);
                match Session::open(&path, plain) {
                    Ok(s) => {
                        send(Msg::Opened(Box::new(loaded(&s, path))));
                        session = Some(s);
                    }
                    Err(e) => send(Msg::Error(format!("{e:#}"))),
                }
            }
            Cmd::Decompile(addr) => {
                let Some(s) = session.as_mut() else { continue };
                send(Msg::Busy(format!("Decompiling {}…", s.name_of(addr))));
                match s.decompile(addr) {
                    Ok(d) => send(Msg::Decompiled(Box::new(d))),
                    Err(e) => send(Msg::Error(format!("{e:#}"))),
                }
            }
            Cmd::DecompileQuery(q) => {
                let Some(s) = session.as_mut() else { continue };
                let addr = match s.img.resolve(&q) {
                    Ok(f) => f.addr,
                    Err(e) => {
                        send(Msg::Error(format!("{e:#}")));
                        continue;
                    }
                };
                send(Msg::Busy(format!("Decompiling {}…", s.name_of(addr))));
                match s.decompile(addr) {
                    Ok(d) => send(Msg::Decompiled(Box::new(d))),
                    Err(e) => send(Msg::Error(format!("{e:#}"))),
                }
            }
        }
    }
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
                n.ends_with("::main") && !["std::", "core::", "alloc::"].iter().any(|p| n.starts_with(p))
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
    let sections = s
        .img
        .sections
        .iter()
        .map(|sec| {
            let flags = format!("{}{}", if sec.readonly { "r-" } else { "rw" }, if sec.exec { "x" } else { "-" });
            (sec.name.clone(), sec.addr, sec.data.len(), flags)
        })
        .collect();
    Loaded {
        info: s.info(),
        sections,
        functions,
        traits,
        notes: s.notes.clone(),
        names,
        start,
        has_pdb: s.img.pdb_path.is_some(),
        path,
    }
}

pub fn file_name(p: &std::path::Path) -> String {
    p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| p.display().to_string())
}
