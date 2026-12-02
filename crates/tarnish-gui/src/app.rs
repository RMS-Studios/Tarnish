//! The Tarnish window.

use crate::code::{self, Kind, Span};
use crate::worker::{self, Cmd, Failure, Listing, Loaded, Msg, PatchPreview, PatchView};
use eframe::egui::{
    self, Align, Color32, CursorIcon, FontId, Key, Layout, RichText, ScrollArea, Sense, TextEdit, TextStyle, Ui,
};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, Sender};
use std::time::Duration;
use tarnish::update::{self, Release};
use tarnish::{build_info, Decompiled};

/// Dev/test hook: open a file, show something, save a PNG of the window, quit.
pub struct ShotPlan {
    pub open: PathBuf,
    pub select: Option<String>,
    /// Like typing into Go To (an address or a name).
    pub goto: Option<String>,
    pub out: PathBuf,
    /// "info", "traits", "notes" or "patches".
    pub tab: Option<String>,
    /// ADDRESS=CHANGE patches to make once it's open.
    pub patches: Vec<String>,
    /// Show the Patch dialog filled in with ADDRESS=CHANGE.
    pub patch_dialog: Option<String>,
}

#[derive(PartialEq, Clone, Copy)]
enum Tab {
    Info,
    Traits,
    Notes,
    Patches,
}

/// The Patch dialog: an address, the change, and what it would write.
struct PatchDialog {
    at: String,
    edit: String,
    /// (at, edit) of the last preview asked for.
    asked: (String, String),
    preview: Option<Result<PatchPreview, String>>,
    focus: bool,
}

impl PatchDialog {
    fn new(addr: u64, edit: &str) -> Self {
        Self { at: format!("{addr:#x}"), edit: edit.into(), asked: Default::default(), preview: None, focus: true }
    }
}

fn hex_bytes(b: &[u8]) -> String {
    let mut s: String = b.iter().take(16).map(|x| format!("{x:02x} ")).collect();
    if b.len() > 16 {
        s.push('…');
    }
    s.trim_end().to_string()
}

#[derive(PartialEq, Clone, Copy)]
enum LeftTab {
    Functions,
    Sections,
}

/// Where the user is looking: a function's decompiled code, or the listing
/// (disassembly / bytes) at an address.
#[derive(PartialEq, Eq, Clone, Copy, Debug)]
enum Place {
    Func(u64),
    Addr(u64),
}

/// A row of a code listing: a function label, or an instruction.
enum Row {
    Label(u64),
    Ins(usize),
}

struct CodeRows {
    rows: Vec<Row>,
    /// Address of each row, for finding where to scroll.
    addrs: Vec<u64>,
}

pub struct App {
    tx: Sender<Cmd>,
    rx: Receiver<Msg>,
    loaded: Option<Loaded>,
    /// Function start -> name, for labels and links in listings.
    func_names: HashMap<u64, String>,
    /// Sorted function starts, for "which function is this address in".
    func_starts: Vec<u64>,
    filter: String,
    show_unnamed: bool,
    hide_library: bool,
    filtered: Vec<usize>,
    filter_dirty: bool,
    place: Option<Place>,
    cache: HashMap<u64, Decompiled>,
    rendered: Option<(u64, bool, Vec<Vec<Span>>)>,
    listings: HashMap<usize, Listing>,
    listing_rows: HashMap<usize, CodeRows>,
    listing_requested: HashSet<usize>,
    /// Scroll the listing to the current address on the next frame.
    scroll_pending: bool,
    history: Vec<Place>,
    pos: usize,
    lens: bool,
    ignore_pdb: bool,
    busy: Option<String>,
    goto: String,
    goto_focus: bool,
    /// The error prompt (open while set).
    failure: Option<Failure>,
    /// The last error, kept so the status bar can reopen it.
    last_failure: Option<Failure>,
    tab: Tab,
    left_tab: LeftTab,
    shot: Option<ShotPlan>,
    shot_frames: u32,
    logo: Option<egui::TextureHandle>,
    /// Newer builds found by the update watcher.
    update_rx: Option<Receiver<Release>>,
    /// A newer build to tell the user about (the prompt is open while set).
    update: Option<Release>,
    /// Patches in effect on the open binary.
    patches: Vec<PatchView>,
    patch_dialog: Option<PatchDialog>,
    /// Where the patched copy was last saved.
    saved_to: Option<PathBuf>,
}

/// Checks for a newer build right away and then every 5 seconds. It stops
/// once it finds one (the prompt is showing), so after the user answers it
/// doesn't ask again until Tarnish is restarted.
fn watch_updates(ctx: egui::Context, fake: bool) -> Option<Receiver<Release>> {
    if !fake && (update::disabled() || !build_info::known()) {
        return None;
    }
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name("update-check".into())
        .spawn(move || loop {
            let found = if fake { Some(fake_release()) } else { update::check(Duration::from_secs(4)) };
            if let Some(r) = found {
                let _ = tx.send(r);
                ctx.request_repaint();
                return;
            }
            std::thread::sleep(Duration::from_secs(5));
        })
        .ok()?;
    Some(rx)
}

/// For screenshots of the prompt before any real release exists.
fn fake_release() -> Release {
    Release {
        commit: "f00dfacecafe0000000000000000000000000000".into(),
        short: "f00dfac".into(),
        commit_time: build_info::commit_time() + 1,
        date: "2026-12-01".into(),
        title: "Tarnish f00dfac (2026-12-01)".into(),
        url: format!("https://github.com/{}/releases/latest", update::REPO),
    }
}

impl App {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        open: Option<PathBuf>,
        ignore_pdb: bool,
        shot: Option<ShotPlan>,
        fake_update: bool,
    ) -> Self {
        style(&cc.egui_ctx);
        let (tx, rx) = worker::spawn(cc.egui_ctx.clone());
        let mut app = App {
            tx,
            rx,
            loaded: None,
            func_names: HashMap::new(),
            func_starts: vec![],
            filter: String::new(),
            show_unnamed: false,
            hide_library: false,
            filtered: vec![],
            filter_dirty: true,
            place: None,
            cache: HashMap::new(),
            rendered: None,
            listings: HashMap::new(),
            listing_rows: HashMap::new(),
            listing_requested: HashSet::new(),
            scroll_pending: false,
            history: vec![],
            pos: 0,
            lens: true,
            ignore_pdb,
            busy: None,
            goto: String::new(),
            goto_focus: false,
            failure: None,
            last_failure: None,
            tab: Tab::Info,
            left_tab: LeftTab::Functions,
            shot,
            shot_frames: 0,
            logo: load_logo(&cc.egui_ctx),
            update_rx: watch_updates(cc.egui_ctx.clone(), fake_update),
            update: None,
            patches: vec![],
            patch_dialog: None,
            saved_to: None,
        };
        if let Some(t) = app.shot.as_ref().and_then(|s| s.tab.as_deref()) {
            app.tab = match t {
                "traits" => Tab::Traits,
                "notes" => Tab::Notes,
                "patches" => Tab::Patches,
                _ => Tab::Info,
            };
            if t == "sections" {
                app.left_tab = LeftTab::Sections;
            }
        }
        let first = app.shot.as_ref().map(|s| s.open.clone()).or(open);
        if let Some(p) = first {
            app.open(p);
        }
        app
    }

    fn open(&mut self, path: PathBuf) {
        self.loaded = None;
        self.func_names.clear();
        self.func_starts.clear();
        self.cache.clear();
        self.rendered = None;
        self.listings.clear();
        self.listing_rows.clear();
        self.listing_requested.clear();
        self.place = None;
        self.history.clear();
        self.pos = 0;
        self.failure = None;
        self.filter_dirty = true;
        self.patches.clear();
        self.patch_dialog = None;
        self.saved_to = None;
        let _ = self.tx.send(Cmd::Open { path, ignore_pdb: self.ignore_pdb, plain: false });
    }

    fn pick_file(&mut self) {
        if let Some(p) = rfd::FileDialog::new()
            .set_title("Open a binary")
            .add_filter("Executables and libraries", &["exe", "dll", "so", "elf", "bin", "out"])
            .add_filter("All files", &["*"])
            .pick_file()
        {
            self.open(p);
        }
    }

    fn fail(&mut self, action: impl Into<String>, detail: impl Into<String>) {
        let f = Failure { action: action.into(), detail: detail.into() };
        self.busy = None;
        self.last_failure = Some(f.clone());
        self.failure = Some(f);
    }

    /// Go somewhere, recording it in the back/forward history.
    fn navigate(&mut self, to: Place) {
        if self.place == Some(to) {
            if let Place::Addr(_) = to {
                self.scroll_pending = true; // re-centre on it
            }
            return;
        }
        self.history.truncate(self.pos + usize::from(!self.history.is_empty()));
        self.history.push(to);
        self.pos = self.history.len() - 1;
        self.show(to);
    }

    fn show(&mut self, to: Place) {
        self.place = Some(to);
        match to {
            Place::Func(a) => {
                if !self.cache.contains_key(&a) {
                    let _ = self.tx.send(Cmd::Decompile(a));
                }
            }
            Place::Addr(a) => {
                self.scroll_pending = true;
                if let Some(i) = self.section_of(a) {
                    if !self.listings.contains_key(&i) && self.listing_requested.insert(i) {
                        let _ = self.tx.send(Cmd::Listing(i));
                    }
                }
            }
        }
    }

    fn back(&mut self) {
        if self.pos > 0 {
            self.pos -= 1;
            self.show(self.history[self.pos]);
        }
    }

    fn forward(&mut self) {
        if self.pos + 1 < self.history.len() {
            self.pos += 1;
            self.show(self.history[self.pos]);
        }
    }

    fn section_of(&self, a: u64) -> Option<usize> {
        self.loaded.as_ref()?.sections.iter().position(|s| s.contains(a))
    }

    /// The function whose start is closest at or before `a`.
    fn function_containing(&self, a: u64) -> Option<u64> {
        let i = self.func_starts.partition_point(|&s| s <= a);
        (i > 0).then(|| self.func_starts[i - 1])
    }

    /// Go To: an address (`0x4b1e60`, `4b1e60`, `sub_4b1e60`) or a function name.
    fn goto_query(&mut self, q: &str) {
        let q = q.trim();
        if q.is_empty() || self.loaded.is_none() {
            return;
        }
        let hex = q.strip_prefix("0x").or_else(|| q.strip_prefix("0X")).or_else(|| q.strip_prefix("sub_")).unwrap_or(q);
        if !hex.is_empty() && hex.len() <= 16 && hex.chars().all(|c| c.is_ascii_hexdigit()) {
            let a = u64::from_str_radix(hex, 16).unwrap_or(0);
            if self.func_names.contains_key(&a) {
                self.navigate(Place::Func(a));
            } else if self.section_of(a).is_some() {
                self.navigate(Place::Addr(a));
            } else {
                self.fail(format!("going to {a:#x}"), format!("{a:#x} isn't inside any section of the file"));
            }
            return;
        }
        let l = self.loaded.as_ref().unwrap();
        if let Some(&a) = l.names.get(q) {
            self.navigate(Place::Func(a));
            return;
        }
        let ql = q.to_lowercase();
        let hits: Vec<(u64, String)> =
            l.functions.iter().filter(|f| f.name.to_lowercase().contains(&ql)).map(|f| (f.addr, f.name.clone())).collect();
        match hits.len() {
            1 => self.navigate(Place::Func(hits[0].0)),
            0 => self.fail(format!("going to \"{q}\""), format!("no function matches `{q}`")),
            n => {
                let list: Vec<String> = hits.iter().take(8).map(|(a, n)| format!("  {a:#x}  {n}")).collect();
                self.fail(
                    format!("going to \"{q}\""),
                    format!("`{q}` matches {n} functions, be more specific:\n{}", list.join("\n")),
                )
            }
        }
    }

    fn poll(&mut self) {
        while let Ok(m) = self.rx.try_recv() {
            match m {
                Msg::Busy(s) => self.busy = Some(s),
                Msg::Failed(f) => {
                    self.busy = None;
                    self.last_failure = Some(f.clone());
                    self.failure = Some(f);
                }
                Msg::Opened(l) => {
                    self.busy = None;
                    let start = l.start;
                    self.func_names = l.functions.iter().map(|f| (f.addr, f.name.clone())).collect();
                    self.func_starts = l.functions.iter().map(|f| f.addr).collect();
                    self.func_starts.sort_unstable();
                    self.loaded = Some(*l);
                    self.filter_dirty = true;
                    if let Some(plan) = &self.shot {
                        for p in &plan.patches {
                            if let Some((at, edit)) = p.split_once('=') {
                                let _ = self.tx.send(Cmd::Patch { at: at.into(), edit: edit.into() });
                            }
                        }
                        if let Some((at, edit)) = plan.patch_dialog.as_deref().and_then(|p| p.split_once('=')) {
                            let mut d = PatchDialog::new(0, edit);
                            d.at = at.into();
                            self.patch_dialog = Some(d);
                        }
                    }
                    let plan = self.shot.as_ref().map(|s| (s.select.clone(), s.goto.clone()));
                    match plan {
                        Some((_, Some(g))) => self.goto_query(&g),
                        Some((Some(q), None)) => {
                            let _ = self.tx.send(Cmd::DecompileQuery(q));
                        }
                        _ => self.navigate(Place::Func(start)),
                    }
                }
                Msg::Decompiled(d) => {
                    self.busy = None;
                    let addr = d.addr;
                    self.cache.insert(addr, *d);
                    if self.place.is_none() {
                        self.navigate(Place::Func(addr));
                    }
                }
                Msg::Patched { patches, changed, sections } => {
                    self.busy = None;
                    self.patches = patches;
                    self.saved_to = None;
                    if let Some(l) = self.loaded.as_mut() {
                        l.sections = sections;
                    }
                    if !changed.is_empty() {
                        self.after_patch(&changed);
                    }
                }
                Msg::PatchPreview { at, edit, result } => {
                    if let Some(d) = self.patch_dialog.as_mut() {
                        if d.asked == (at, edit) {
                            d.preview = Some(result);
                        }
                    }
                }
                Msg::Saved(p) => {
                    self.busy = None;
                    self.saved_to = Some(p);
                }
                Msg::Listing(l) => {
                    self.busy = None;
                    if !l.code.is_empty() {
                        self.listing_rows.insert(l.section, self.code_rows(&l));
                    }
                    self.listings.insert(l.section, *l);
                    self.scroll_pending = true;
                }
            }
        }
    }

    /// Bytes changed: decompiles and the listing of that section are stale.
    fn after_patch(&mut self, changed: &[(u64, u64)]) {
        self.cache.clear();
        self.rendered = None;
        for &(lo, _) in changed {
            if let Some(i) = self.section_of(lo) {
                self.listings.remove(&i);
                self.listing_rows.remove(&i);
                self.listing_requested.remove(&i);
            }
        }
        // Refresh whatever is on screen.
        match self.place {
            Some(Place::Func(a)) => {
                let _ = self.tx.send(Cmd::Decompile(a));
            }
            Some(Place::Addr(a)) => {
                if let Some(i) = self.section_of(a) {
                    if self.listing_requested.insert(i) {
                        let _ = self.tx.send(Cmd::Listing(i));
                    }
                }
            }
            None => {}
        }
    }

    fn patch_now(&mut self, addr: u64, edit: &str) {
        let _ = self.tx.send(Cmd::Patch { at: format!("{addr:#x}"), edit: edit.into() });
    }

    fn save_patched(&mut self) {
        let Some(l) = &self.loaded else { return };
        if self.patches.is_empty() {
            return;
        }
        let suggested = l.patched_path.clone();
        let mut dlg = rfd::FileDialog::new().set_title("Save the patched program");
        if let Some(dir) = suggested.parent() {
            dlg = dlg.set_directory(dir);
        }
        if let Some(name) = suggested.file_name() {
            dlg = dlg.set_file_name(name.to_string_lossy());
        }
        if let Some(p) = dlg.save_file() {
            if p == l.path {
                self.fail("saving the patched program", "Pick another name: the original file is never overwritten.");
                return;
            }
            self.busy = Some("Saving…".into());
            let _ = self.tx.send(Cmd::SavePatched(p));
        }
    }

    /// The Patch dialog (open while `patch_dialog` is set).
    fn patch_prompt(&mut self, ui: &mut Ui) {
        if self.failure.is_some() || self.loaded.is_none() {
            return;
        }
        let Some(d) = self.patch_dialog.as_mut() else { return };
        // Ask the worker what the current text would write.
        if d.asked != (d.at.clone(), d.edit.clone()) {
            d.asked = (d.at.clone(), d.edit.clone());
            d.preview = None;
            if !d.edit.trim().is_empty() {
                let _ = self.tx.send(Cmd::PreviewPatch { at: d.at.clone(), edit: d.edit.clone() });
            }
        }
        let mut apply = false;
        let mut close = false;
        let resp = egui::Modal::new(egui::Id::unique("patch-dialog")).show(ui.ctx(), |ui| {
            ui.set_width(520.0);
            ui.label(RichText::new("Patch").strong().size(18.0));
            ui.label(RichText::new("Changes are made to Tarnish's copy right away; save to write a patched file. The original is never changed.").small().weak());
            ui.add_space(8.0);
            egui::Grid::new("patch-fields").num_columns(2).spacing([10.0, 6.0]).show(ui, |ui| {
                ui.label("Address");
                ui.add(TextEdit::singleline(&mut d.at).font(TextStyle::Monospace).desired_width(380.0).hint_text("0x140001234, a function name, or name+0x10"));
                ui.end_row();
                ui.label("Change");
                let r = ui.add(TextEdit::singleline(&mut d.edit).font(TextStyle::Monospace).desired_width(380.0).hint_text("90 90  ·  mov eax, 1; ret  ·  nop  ·  flip"));
                if std::mem::take(&mut d.focus) {
                    r.request_focus();
                }
                if r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                    apply = true;
                }
                ui.end_row();
            });
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Quick:").small().weak());
                for (label, edit, tip) in [
                    ("NOP", "nop", "Replace the instruction with no-ops"),
                    ("Flip jump", "flip", "je ↔ jne, jl ↔ jge, …"),
                    ("Always jump", "always", "A conditional jump that always jumps"),
                    ("Never jump", "never", "A conditional jump that never jumps"),
                    ("Return 0", "ret 0", "At a function's start: return 0 right away"),
                    ("Return 1", "ret 1", "At a function's start: return 1 right away"),
                ] {
                    if ui.small_button(label).on_hover_text(tip).clicked() {
                        d.edit = edit.into();
                    }
                }
            });
            ui.add_space(6.0);
            match &d.preview {
                None if d.edit.trim().is_empty() => {
                    ui.label(RichText::new("Hex bytes, x86 instructions (separate several with ;), or a quick change above. Code longer than the instruction here runs from a code cave; \"insert: CODE\" runs CODE before it and keeps it.").small().weak());
                }
                None => {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(RichText::new("Working out the bytes…").small().weak());
                    });
                }
                Some(Ok(p)) => {
                    egui::Grid::new("patch-preview").num_columns(2).spacing([10.0, 2.0]).show(ui, |ui| {
                        for (k, (addr, old, new)) in p.writes.iter().enumerate() {
                            let cave = p.note.is_some() && k == 1;
                            ui.label(RichText::new(if cave { "Cave" } else { "At" }).weak());
                            ui.monospace(format!("{addr:#x}  ({} bytes)", new.len()));
                            ui.end_row();
                            if !cave {
                                ui.label(RichText::new("Before").weak());
                                ui.label(RichText::new(hex_bytes(old)).monospace().color(Color32::from_gray(140)));
                                ui.end_row();
                            }
                            ui.label(RichText::new(if cave { "Code" } else { "After" }).weak());
                            ui.label(RichText::new(hex_bytes(new)).monospace().color(ACCENT));
                            ui.end_row();
                        }
                    });
                    if let Some(n) = &p.note {
                        ui.add_space(4.0);
                        ui.add(egui::Label::new(RichText::new(n).small().color(Color32::from_rgb(230, 190, 110))).wrap());
                    }
                }
                Some(Err(e)) => {
                    ui.add(egui::Label::new(RichText::new(e).color(ERROR)).wrap());
                }
            }
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                let ok = matches!(d.preview, Some(Ok(_)));
                if ui.add_enabled(ok, egui::Button::new(RichText::new("  Patch  ").strong())).clicked() {
                    apply = true;
                }
                if ui.button("Cancel").clicked() {
                    close = true;
                }
            });
        });
        let ready = matches!(d.preview, Some(Ok(_)));
        if apply && ready {
            let (at, edit) = (d.at.clone(), d.edit.clone());
            let _ = self.tx.send(Cmd::Patch { at, edit });
            self.busy = Some("Patching…".into());
            close = true;
        }
        if close || resp.should_close() {
            self.patch_dialog = None;
        }
    }

    fn code_rows(&self, l: &Listing) -> CodeRows {
        let mut rows = Vec::with_capacity(l.code.len() + 64);
        let mut addrs = Vec::with_capacity(l.code.len() + 64);
        for (i, line) in l.code.iter().enumerate() {
            if self.func_names.contains_key(&line.addr) {
                rows.push(Row::Label(line.addr));
                addrs.push(line.addr);
            }
            rows.push(Row::Ins(i));
            addrs.push(line.addr);
        }
        CodeRows { rows, addrs }
    }

    fn refilter(&mut self) {
        let Some(l) = &self.loaded else { return };
        let q = self.filter.to_lowercase();
        self.filtered = l
            .functions
            .iter()
            .enumerate()
            .filter(|(_, f)| self.show_unnamed || f.named || !f.source.is_empty())
            .filter(|(_, f)| !self.hide_library || !is_library(f))
            .filter(|(_, f)| q.is_empty() || f.name.to_lowercase().contains(&q) || f.source.to_lowercase().contains(&q))
            .map(|(i, _)| i)
            .collect();
        // The program's own code first, then libraries; each in address order.
        self.filtered.sort_by_key(|&i| (is_library(&l.functions[i]), l.functions[i].addr));
        self.filter_dirty = false;
    }

    fn toolbar(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            if let Some(logo) = &self.logo {
                ui.add(egui::Image::new((logo.id(), egui::vec2(20.0, 20.0))));
            }
            ui.label(RichText::new("Tarnish").strong().size(16.0).color(ACCENT));
            ui.separator();
            if ui.button("Open…").on_hover_text("Open a binary (Ctrl+O). You can also drop a file on the window.").clicked() {
                self.pick_file();
            }
            ui.checkbox(&mut self.ignore_pdb, "Ignore PDB")
                .on_hover_text("Treat the binary as stripped even if its PDB is next to it (applies to the next open)");
            ui.separator();
            let can_back = self.pos > 0;
            let can_fwd = self.pos + 1 < self.history.len();
            if ui.add_enabled(can_back, egui::Button::new("← Back")).on_hover_text("Back (Alt+Left)").clicked() {
                self.back();
            }
            if ui.add_enabled(can_fwd, egui::Button::new("Forward →")).on_hover_text("Forward (Alt+Right)").clicked() {
                self.forward();
            }
            ui.separator();
            let r = ui.add_enabled(
                self.loaded.is_some(),
                TextEdit::singleline(&mut self.goto).hint_text("Go to address or name  (Ctrl+G)").desired_width(230.0),
            );
            if self.goto_focus {
                r.request_focus();
                self.goto_focus = false;
            }
            if r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                let q = self.goto.clone();
                self.goto_query(&q);
            }
            ui.separator();
            let lang = self.loaded.as_ref().map_or("Rust", |l| l.lang);
            ui.toggle_value(&mut self.lens, format!("{lang} lens"))
                .on_hover_text(format!("On: Tarnish's {lang} view. Off: the engine's C-style output."));
            if !self.patches.is_empty() {
                ui.separator();
                let n = self.patches.len();
                if ui
                    .button(RichText::new(format!("{n} patch{}", if n == 1 { "" } else { "es" })).color(Color32::from_rgb(230, 190, 110)))
                    .on_hover_text("Show the patches")
                    .clicked()
                {
                    self.tab = Tab::Patches;
                }
                if ui.button("Save patched…").on_hover_text("Write a patched copy of the program (Ctrl+S)").clicked() {
                    self.save_patched();
                }
            }
            if let Some(l) = &self.loaded {
                ui.separator();
                ui.label(RichText::new(worker::file_name(&l.path)).monospace())
                    .on_hover_text(l.path.display().to_string());
                if l.lang == "Go" {
                    ui.label(RichText::new("Go").small().color(Color32::from_rgb(120, 200, 230)))
                        .on_hover_text("Names, bounds and source lines come from Go's own function table");
                } else if !l.has_pdb {
                    ui.label(RichText::new("no PDB").small().color(Color32::from_rgb(220, 170, 90)))
                        .on_hover_text("Names come from library signatures; types from inference");
                }
            }
        });
    }

    fn status(&mut self, ui: &mut Ui) {
        let mut reopen = false;
        ui.horizontal(|ui| {
            if let Some(b) = &self.busy {
                ui.spinner();
                ui.label(b);
            } else if let Some(f) = &self.last_failure {
                ui.label(RichText::new(format!("Error while {}", f.action)).color(ERROR));
                if ui.link("details").clicked() {
                    reopen = true;
                }
            } else if let Some(l) = &self.loaded {
                let named = l.functions.iter().filter(|f| f.named).count();
                ui.label(format!("{} functions, {} named", l.functions.len(), named));
            } else {
                ui.label("Open a binary to start");
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(RichText::new(format!("build {}", build_info::short())).small().weak())
                    .on_hover_text(format!("Tarnish {} built from commit {}", env!("CARGO_PKG_VERSION"), build_info::COMMIT));
            });
        });
        if reopen {
            self.failure = self.last_failure.clone();
        }
    }

    fn left(&mut self, ui: &mut Ui) {
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.left_tab, LeftTab::Functions, "Functions");
            ui.selectable_value(&mut self.left_tab, LeftTab::Sections, "Sections");
        });
        match self.left_tab {
            LeftTab::Functions => self.functions(ui),
            LeftTab::Sections => self.sections(ui),
        }
    }

    fn sections(&mut self, ui: &mut Ui) {
        ui.separator();
        let Some(l) = &self.loaded else { return };
        let current = match self.place {
            Some(Place::Addr(a)) => self.section_of(a),
            _ => None,
        };
        let mut go = None;
        ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            for (i, s) in l.sections.iter().enumerate() {
                let mono = FontId::monospace(12.5);
                let mut job = egui::text::LayoutJob::default();
                job.append(&format!("{:<11}", s.name), 0.0, egui::TextFormat::simple(mono.clone(), Color32::from_rgb(230, 230, 230)));
                job.append(&format!("{:#x}", s.addr), 6.0, egui::TextFormat::simple(mono.clone(), color(Kind::Number)));
                job.append(&s.flags(), 10.0, egui::TextFormat::simple(mono, if s.exec { ACCENT } else { Color32::from_gray(150) }));
                let r = ui
                    .add(egui::Button::selectable(current == Some(i), job).truncate())
                    .on_hover_text(format!(
                        "{} - {:#x} to {:#x}\n{} bytes, {}\n{}",
                        s.name,
                        s.addr,
                        s.addr + s.len,
                        s.len,
                        s.flags(),
                        if s.exec { "code: shows disassembly" } else { "data: shows bytes" }
                    ));
                if r.clicked() {
                    go = Some(s.addr);
                }
            }
        });
        if let Some(a) = go {
            self.navigate(Place::Addr(a));
        }
    }

    fn functions(&mut self, ui: &mut Ui) {
        let edit = TextEdit::singleline(&mut self.filter).hint_text("Filter functions  (Ctrl+F)").desired_width(f32::INFINITY);
        let r = ui.add(edit);
        if ui.input(|i| i.modifiers.command && i.key_pressed(Key::F)) {
            r.request_focus();
        }
        if r.changed() {
            self.filter_dirty = true;
        }
        ui.horizontal(|ui| {
            if ui.checkbox(&mut self.show_unnamed, "Unnamed").on_hover_text("Also list sub_… functions with no known name").changed() {
                self.filter_dirty = true;
            }
            if ui
                .checkbox(&mut self.hide_library, "Hide library")
                .on_hover_text("Hide std, core, alloc, compiler and C runtime functions")
                .changed()
            {
                self.filter_dirty = true;
            }
        });
        if self.filter_dirty {
            self.refilter();
        }
        ui.label(RichText::new(format!("{} shown", self.filtered.len())).small().weak());
        ui.separator();

        let Some(l) = &self.loaded else { return };
        let current = match self.place {
            Some(Place::Func(a)) => Some(a),
            _ => None,
        };
        let mut clicked = None;
        let row_h = ui.text_style_height(&TextStyle::Monospace) + 4.0;
        ScrollArea::vertical().auto_shrink([false, false]).show_rows(ui, row_h, self.filtered.len(), |ui, range| {
            for &i in &self.filtered[range] {
                let f = &l.functions[i];
                let selected = current == Some(f.addr);
                // One line per row: the name, then (for unnamed functions) the
                // source file:line their panics point at.
                let mono = FontId::monospace(12.5);
                let name_color = if !f.named {
                    Color32::from_gray(150)
                } else if is_library(f) {
                    Color32::from_gray(185)
                } else {
                    Color32::from_rgb(230, 230, 230)
                };
                let mut job = egui::text::LayoutJob::default();
                job.append(&f.name, 0.0, egui::TextFormat::simple(mono.clone(), name_color));
                if !f.source.is_empty() {
                    job.append(&short_source(&f.source), 8.0, egui::TextFormat::simple(mono, ACCENT));
                }
                let r = ui
                    .add(egui::Button::selectable(selected, job).truncate())
                    .on_hover_text(format!(
                        "{:#x}{}",
                        f.addr,
                        if f.source.is_empty() { String::new() } else { format!("\nsource: {}", f.source) }
                    ));
                if r.clicked() {
                    clicked = Some(f.addr);
                }
            }
        });
        if let Some(a) = clicked {
            self.navigate(Place::Func(a));
        }
    }

    fn details(&mut self, ui: &mut Ui) {
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.tab, Tab::Info, "Info");
            ui.selectable_value(&mut self.tab, Tab::Traits, "Traits");
            ui.selectable_value(&mut self.tab, Tab::Notes, "Notes");
            ui.selectable_value(&mut self.tab, Tab::Patches, "Patches");
        });
        ui.separator();
        if self.tab == Tab::Patches {
            self.patches_tab(ui);
            return;
        }
        let Some(l) = &self.loaded else {
            ui.label(RichText::new("Nothing loaded").weak());
            return;
        };
        let mut go = None;
        ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| match self.tab {
            Tab::Info => {
                egui::Grid::new("info").num_columns(2).spacing([10.0, 4.0]).show(ui, |ui| {
                    for (k, v) in &l.info {
                        ui.label(RichText::new(k).strong());
                        ui.add(egui::Label::new(RichText::new(v).monospace()).wrap());
                        ui.end_row();
                    }
                });
                ui.add_space(8.0);
                ui.label(RichText::new("Sections").strong());
                egui::Grid::new("sections").num_columns(4).spacing([10.0, 2.0]).show(ui, |ui| {
                    for s in &l.sections {
                        if ui.link(RichText::new(&s.name).monospace()).on_hover_text("Show in the listing").clicked() {
                            go = Some(Place::Addr(s.addr));
                        }
                        ui.monospace(format!("{:#x}", s.addr));
                        ui.monospace(format!("{}", s.len));
                        ui.monospace(s.flags());
                        ui.end_row();
                    }
                });
            }
            Tab::Traits => {
                if l.traits.is_empty() {
                    ui.label(RichText::new("No trait objects found (this needs PDB type info)").weak());
                }
                for t in &l.traits {
                    egui::CollapsingHeader::new(RichText::new(format!("dyn {}", t.name)).monospace().strong())
                        .id_salt(&t.path)
                        .default_open(!t.path.starts_with("core::") && !t.path.starts_with("std::"))
                        .show(ui, |ui| {
                            ui.label(RichText::new(&t.path).small().weak());
                            ui.label(format!("methods: {}", t.methods.join(", ")));
                            for imp in &t.impls {
                                ui.add_space(4.0);
                                if ui
                                    .link(RichText::new(format!("impl for {}", imp.ty)).monospace().color(ACCENT))
                                    .on_hover_text(format!("vtable @ {:#x}: show it in the listing", imp.vtable))
                                    .clicked()
                                {
                                    go = Some(Place::Addr(imp.vtable));
                                }
                                for (m, addr, name) in &imp.methods {
                                    ui.horizontal(|ui| {
                                        ui.monospace(format!("  {m:<8} →"));
                                        if ui.link(RichText::new(name).monospace()).clicked() {
                                            go = Some(Place::Func(*addr));
                                        }
                                    });
                                }
                            }
                        });
                }
            }
            Tab::Patches => {}
            Tab::Notes => {
                if l.notes.is_empty() {
                    ui.label(RichText::new("No notes").weak());
                }
                for n in &l.notes {
                    ui.label(n);
                }
            }
        });
        if let Some(p) = go {
            self.navigate(p);
        }
    }

    fn patches_tab(&mut self, ui: &mut Ui) {
        if self.loaded.is_none() {
            ui.label(RichText::new("Nothing loaded").weak());
            return;
        }
        let mut go = None;
        let mut undo = false;
        let mut save = false;
        let mut new = false;
        ui.horizontal(|ui| {
            if ui.button("New patch…").on_hover_text("Patch bytes or instructions at an address (Ctrl+P)").clicked() {
                new = true;
            }
            if ui.add_enabled(!self.patches.is_empty(), egui::Button::new("Undo last")).clicked() {
                undo = true;
            }
            if ui.add_enabled(!self.patches.is_empty(), egui::Button::new("Save patched…")).clicked() {
                save = true;
            }
        });
        if let Some(p) = &self.saved_to {
            ui.label(RichText::new(format!("Saved to {}", p.display())).small().color(ACCENT));
        }
        ui.add_space(4.0);
        if self.patches.is_empty() {
            ui.add(
                egui::Label::new(
                    RichText::new("No patches yet. Right-click an instruction in the Listing to NOP it, flip a jump or patch it, or press New patch.")
                        .weak(),
                )
                .wrap(),
            );
        }
        ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            for (i, p) in self.patches.iter().enumerate().rev() {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(format!("{}.", i + 1)).weak());
                    if ui.link(RichText::new(format!("{:#x}", p.addr)).monospace()).on_hover_text("Show in the listing").clicked() {
                        go = Some(Place::Addr(p.addr));
                    }
                    ui.label(RichText::new(&p.what).monospace().color(ACCENT));
                });
                ui.label(RichText::new(format!("   {}", hex_bytes(&p.old))).monospace().small().color(Color32::from_gray(130)));
                ui.label(RichText::new(format!(" → {}", hex_bytes(&p.new))).monospace().small());
                ui.add_space(4.0);
            }
        });
        if undo {
            let _ = self.tx.send(Cmd::UndoPatch);
        }
        if save {
            self.save_patched();
        }
        if new {
            self.open_patch_dialog(None, "");
        }
        if let Some(p) = go {
            self.navigate(p);
        }
    }

    /// Opens the Patch dialog at `addr` (default: what's on screen).
    fn open_patch_dialog(&mut self, addr: Option<u64>, edit: &str) {
        let addr = addr.or(match self.place {
            Some(Place::Func(a)) | Some(Place::Addr(a)) => Some(a),
            None => None,
        });
        if let Some(a) = addr {
            self.patch_dialog = Some(PatchDialog::new(a, edit));
        }
    }

    /// Decompile / Listing switch above the center view.
    fn view_tabs(&mut self, ui: &mut Ui) {
        let (is_func, addr) = match self.place {
            Some(Place::Func(a)) => (true, a),
            Some(Place::Addr(a)) => (false, a),
            None => return,
        };
        let mut go = None;
        ui.horizontal(|ui| {
            if ui.selectable_label(is_func, "Decompile").on_hover_text("Decompiled code of the function").clicked() && !is_func {
                match self.function_containing(addr) {
                    Some(f) => go = Some(Place::Func(f)),
                    None => self.fail(format!("decompiling at {addr:#x}"), format!("{addr:#x} isn't inside a known function")),
                }
            }
            if ui.selectable_label(!is_func, "Listing").on_hover_text("Disassembly and bytes at this address").clicked() && is_func {
                go = Some(Place::Addr(addr));
            }
        });
        if let Some(p) = go {
            self.navigate(p);
        }
    }

    fn center(&mut self, ui: &mut Ui) {
        match self.place {
            None => {
                ui.centered_and_justified(|ui| {
                    ui.label(
                        RichText::new(if self.loaded.is_some() || self.busy.is_some() {
                            "Pick a function or a section on the left"
                        } else {
                            "Open a binary (Ctrl+O) or drop one on the window"
                        })
                        .size(16.0)
                        .weak(),
                    );
                });
            }
            Some(Place::Func(a)) => {
                self.view_tabs(ui);
                self.code(ui, a);
            }
            Some(Place::Addr(a)) => {
                self.view_tabs(ui);
                self.listing(ui, a);
            }
        }
    }

    fn code(&mut self, ui: &mut Ui, addr: u64) {
        let Some(d) = self.cache.get(&addr) else {
            ui.centered_and_justified(|ui| {
                if self.last_failure.as_ref().is_some_and(|f| f.action.contains(&format!("{addr:x}")) || self.busy.is_none()) {
                    ui.label(RichText::new("Couldn't decompile this function").weak());
                } else {
                    ui.spinner();
                }
            });
            return;
        };
        let text = d.text(self.lens);
        let stale = !matches!(&self.rendered, Some((a, lens, _)) if *a == addr && *lens == self.lens);
        if stale {
            let names = self.loaded.as_ref().map(|l| &l.names).cloned().unwrap_or_default();
            self.rendered = Some((addr, self.lens, code::highlight(&text, &names)));
        }

        let mut patch_here = false;
        ui.horizontal(|ui| {
            ui.label(RichText::new(&d.name).monospace().strong().size(15.0));
            ui.label(RichText::new(format!("{addr:#x}")).monospace().weak());
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui.button("Copy").on_hover_text("Copy this function's code").clicked() {
                    ui.ctx().copy_text(text.clone());
                }
                if ui.button("Patch…").on_hover_text("Patch this function, e.g. make it return a value (Ctrl+P)").clicked() {
                    patch_here = true;
                }
            });
        });
        ui.separator();
        if patch_here {
            self.open_patch_dialog(Some(addr), "ret 0");
            return;
        }

        let Some((_, _, lines)) = &self.rendered else { return };
        let font = FontId::monospace(13.5);
        let row_h = ui.fonts_mut(|f| f.row_height(&font)) + 2.0;
        let mut go = None;
        ScrollArea::both().auto_shrink([false, false]).id_salt("code").show_rows(ui, row_h, lines.len(), |ui, range| {
            for (n, spans) in lines[range.clone()].iter().enumerate() {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 0.0;
                    ui.label(RichText::new(format!("{:>4}  ", range.start + n + 1)).font(font.clone()).color(Color32::from_gray(90)));
                    for s in spans {
                        let rt = RichText::new(&s.text).font(font.clone()).color(color(s.kind));
                        match s.link {
                            Some(a) => {
                                let r = ui.add(egui::Label::new(rt).extend().sense(Sense::click()));
                                if r.hovered() {
                                    ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
                                }
                                if r.on_hover_text(format!("Go to {a:#x}")).clicked() {
                                    go = Some(a);
                                }
                            }
                            None => {
                                ui.add(egui::Label::new(rt).extend());
                            }
                        }
                    }
                });
            }
        });
        if let Some(a) = go {
            self.navigate(Place::Func(a));
        }
    }

    fn listing(&mut self, ui: &mut Ui, at: u64) {
        let Some(si) = self.section_of(at) else { return };
        let Some(lst) = self.listings.get(&si) else {
            ui.centered_and_justified(|ui| {
                ui.spinner();
            });
            return;
        };
        let sec = self.loaded.as_ref().unwrap().sections[si].clone();
        ui.horizontal(|ui| {
            ui.label(RichText::new(&sec.name).monospace().strong().size(15.0));
            ui.label(
                RichText::new(format!("{:#x} – {:#x}   {} bytes   {}", sec.addr, sec.addr + sec.len, sec.len, sec.flags()))
                    .monospace()
                    .weak(),
            );
            if lst.truncated {
                ui.label(RichText::new("(first 4 million instructions)").small().color(Color32::from_rgb(220, 170, 90)));
            }
        });
        ui.separator();

        let font = FontId::monospace(13.0);
        let row_h = ui.fonts_mut(|f| f.row_height(&font)) + 2.0;
        // show_rows lays rows out with the item spacing between them.
        let stride = row_h + ui.spacing().item_spacing.y;
        let scroll_to = |row: usize, ui: &Ui| -> f32 { (row as f32 * stride - ui.available_height() * 0.3).max(0.0) };
        let mut go: Option<Place> = None;
        // From a right-click menu: patch right away, or open the dialog.
        let mut quick: Option<(u64, &'static str)> = None;
        let mut dialog: Option<(u64, &'static str)> = None;

        if sec.exec {
            let Some(rows) = self.listing_rows.get(&si) else { return };
            // The row for `at`: the last row starting at or before it.
            let target = rows.addrs.partition_point(|&a| a <= at).saturating_sub(1);
            let target = if rows.addrs.get(target).copied() == Some(at) {
                // prefer a function label over the instruction under it
                rows.addrs.iter().position(|&a| a == at).unwrap_or(target)
            } else {
                target
            };
            let mut area = ScrollArea::both().auto_shrink([false, false]).id_salt(("listing", si));
            if std::mem::take(&mut self.scroll_pending) {
                area = area.vertical_scroll_offset(scroll_to(target, ui));
            }
            area.show_rows(ui, row_h, rows.rows.len(), |ui, range| {
                for r in range {
                    let row = ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 0.0;
                        match rows.rows[r] {
                            Row::Label(a) => {
                                let name = self.func_names.get(&a).cloned().unwrap_or_default();
                                let resp = ui.add(
                                    egui::Label::new(RichText::new(format!("{name}:")).font(font.clone()).color(color(Kind::Func)).strong())
                                        .extend()
                                        .sense(Sense::click()),
                                );
                                if resp.hovered() {
                                    ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
                                }
                                if resp.on_hover_text("Decompile this function").clicked() {
                                    go = Some(Place::Func(a));
                                }
                            }
                            Row::Ins(i) => {
                                let line = &lst.code[i];
                                let here = line.addr <= at && at < line.addr + line.bytes.len() as u64;
                                let addr_color = if here { ACCENT } else { Color32::from_gray(110) };
                                ui.label(RichText::new(format!("  {:0w$x}  ", line.addr, w = if sec.addr > 0xffff_ffff { 12 } else { 8 })).font(font.clone()).color(addr_color));
                                let mut hex: String = line.bytes.iter().take(8).map(|b| format!("{b:02x} ")).collect();
                                if line.bytes.len() > 8 {
                                    hex.push('…');
                                }
                                ui.label(RichText::new(format!("{hex:<26}")).font(font.clone()).color(Color32::from_gray(95)));
                                let (mnem, ops) = line.text.split_once(' ').unwrap_or((&line.text, ""));
                                ui.label(RichText::new(mnem).font(font.clone()).color(color(Kind::Keyword)));
                                ui.label(RichText::new(format!(" {}", ops.trim_start())).font(font.clone()).color(color(Kind::Plain)));
                                if let Some(t) = line.target {
                                    let (label, place) = match self.func_names.get(&t) {
                                        Some(n) => (n.clone(), Place::Func(t)),
                                        None => (format!("{t:#x}"), Place::Addr(t)),
                                    };
                                    ui.label(RichText::new("   ; → ").font(font.clone()).color(color(Kind::Comment)));
                                    let resp = ui.add(
                                        egui::Label::new(RichText::new(label).font(font.clone()).color(color(Kind::Func)))
                                            .extend()
                                            .sense(Sense::click()),
                                    );
                                    if resp.hovered() {
                                        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
                                    }
                                    if resp.clicked() {
                                        go = Some(place);
                                    }
                                }
                            }
                        }
                    });
                    let row = row.response.interact(Sense::click());
                    match rows.rows[r] {
                        Row::Label(a) => {
                            row.context_menu(|ui| {
                                if ui.button("Return 0 right away").clicked() {
                                    quick = Some((a, "ret 0"));
                                    ui.close();
                                }
                                if ui.button("Return 1 right away").clicked() {
                                    quick = Some((a, "ret 1"));
                                    ui.close();
                                }
                                if ui.button("Patch…").clicked() {
                                    dialog = Some((a, ""));
                                    ui.close();
                                }
                            });
                        }
                        Row::Ins(i) => {
                            let line = &lst.code[i];
                            let a = line.addr;
                            let mnem = line.text.split_whitespace().next().unwrap_or("");
                            let cond = mnem.starts_with('j') && mnem != "jmp";
                            row.context_menu(|ui| {
                                ui.label(RichText::new(format!("{a:#x}  {}", line.text.split_whitespace().collect::<Vec<_>>().join(" "))).monospace().small().weak());
                                ui.separator();
                                if ui.button("Patch…").clicked() {
                                    dialog = Some((a, ""));
                                    ui.close();
                                }
                                if ui.button("NOP this instruction").clicked() {
                                    quick = Some((a, "nop"));
                                    ui.close();
                                }
                                if cond {
                                    if ui.button("Flip the condition").on_hover_text("je ↔ jne, jl ↔ jge, …").clicked() {
                                        quick = Some((a, "flip"));
                                        ui.close();
                                    }
                                    if ui.button("Always jump").clicked() {
                                        quick = Some((a, "always"));
                                        ui.close();
                                    }
                                    if ui.button("Never jump").clicked() {
                                        quick = Some((a, "never"));
                                        ui.close();
                                    }
                                }
                                if ui.button("Copy address").clicked() {
                                    ui.ctx().copy_text(format!("{a:#x}"));
                                    ui.close();
                                }
                            });
                        }
                    }
                }
            });
        } else {
            let data = lst.data.clone();
            let rows = data.len().div_ceil(16);
            let target = ((at.saturating_sub(sec.addr)) / 16) as usize;
            let mut area = ScrollArea::both().auto_shrink([false, false]).id_salt(("listing", si));
            if std::mem::take(&mut self.scroll_pending) {
                area = area.vertical_scroll_offset(scroll_to(target, ui));
            }
            area.show_rows(ui, row_h, rows, |ui, range| {
                for r in range {
                    let off = r * 16;
                    let chunk = &data[off..(off + 16).min(data.len())];
                    let row_addr = sec.addr + off as u64;
                    let here = at >= row_addr && at < row_addr + 16;
                    let row = ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 0.0;
                        ui.label(
                            RichText::new(format!("  {:0w$x}  ", row_addr, w = if sec.addr > 0xffff_ffff { 12 } else { 8 }))
                                .font(font.clone())
                                .color(if here { ACCENT } else { Color32::from_gray(110) }),
                        );
                        let mut hex = String::with_capacity(52);
                        for (k, b) in chunk.iter().enumerate() {
                            hex.push_str(&format!("{b:02x} "));
                            if k == 7 {
                                hex.push(' ');
                            }
                        }
                        ui.label(RichText::new(format!("{hex:<50}")).font(font.clone()).color(color(Kind::Number)));
                        let ascii: String =
                            chunk.iter().map(|&b| if (0x20..0x7f).contains(&b) { b as char } else { '·' }).collect();
                        ui.label(RichText::new(ascii).font(font.clone()).color(color(Kind::Str)));
                    });
                    let p = if here { at } else { row_addr };
                    row.response.interact(Sense::click()).context_menu(|ui| {
                        if ui.button(format!("Patch bytes at {p:#x}…")).clicked() {
                            dialog = Some((p, ""));
                            ui.close();
                        }
                        if ui.button("Copy address").clicked() {
                            ui.ctx().copy_text(format!("{p:#x}"));
                            ui.close();
                        }
                    });
                }
            });
        }
        if let Some((a, e)) = quick {
            self.patch_now(a, e);
        }
        if let Some((a, e)) = dialog {
            self.patch_dialog = Some(PatchDialog::new(a, e));
        }
        if let Some(p) = go {
            self.navigate(p);
        }
    }

    fn shortcuts(&mut self, ui: &mut Ui) {
        // Plain `G` (like Ghidra) only when no text box has the keyboard.
        let typing = ui.ctx().egui_wants_keyboard_input();
        let (patch, save, undo) = ui.input(|i| {
            (
                i.modifiers.command && i.key_pressed(Key::P),
                i.modifiers.command && i.key_pressed(Key::S),
                i.modifiers.command && i.key_pressed(Key::Z) && !typing,
            )
        });
        if patch && self.loaded.is_some() && self.patch_dialog.is_none() {
            self.open_patch_dialog(None, "");
        }
        if save {
            self.save_patched();
        }
        if undo && !self.patches.is_empty() {
            let _ = self.tx.send(Cmd::UndoPatch);
        }
        let (open, back, fwd, goto, dropped) = ui.input(|i| {
            (
                i.modifiers.command && i.key_pressed(Key::O),
                i.modifiers.alt && i.key_pressed(Key::ArrowLeft),
                i.modifiers.alt && i.key_pressed(Key::ArrowRight),
                (i.modifiers.command && i.key_pressed(Key::G)) || (i.key_pressed(Key::G) && !typing),
                i.raw.dropped_files.first().map(|f| f.path().to_path_buf()),
            )
        });
        if open {
            self.pick_file();
        }
        if back {
            self.back();
        }
        if fwd {
            self.forward();
        }
        if goto {
            self.goto_focus = true;
        }
        if let Some(p) = dropped {
            self.open(p);
        }
    }

    /// The error prompt: what Tarnish was doing, why it failed in plain
    /// words where we can tell, and the raw message underneath.
    fn error_prompt(&mut self, ui: &mut Ui) {
        let Some(f) = self.failure.clone() else { return };
        let mut close = false;
        let resp = egui::Modal::new(egui::Id::unique("error-prompt")).show(ui.ctx(), |ui| {
            ui.set_width(480.0);
            ui.label(RichText::new("Something went wrong").strong().size(18.0).color(ERROR));
            ui.add_space(4.0);
            ui.label(format!("Tarnish ran into an error while {}.", f.action));
            ui.add_space(8.0);
            ui.label(RichText::new("Why").strong());
            let why = worker::explain(&f.detail).unwrap_or_else(|| f.detail.clone());
            ui.add(egui::Label::new(why).wrap());
            ui.add_space(6.0);
            egui::CollapsingHeader::new("Details").default_open(worker::explain(&f.detail).is_none()).show(ui, |ui| {
                ui.add(egui::Label::new(RichText::new(&f.detail).monospace().small()).wrap());
            });
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if ui.button(RichText::new("  OK  ").strong()).clicked() {
                    close = true;
                }
                if ui.button("Copy details").on_hover_text("Copy the error, e.g. for a bug report").clicked() {
                    ui.ctx().copy_text(format!(
                        "Tarnish {} ({}) error while {}:\n{}",
                        env!("CARGO_PKG_VERSION"),
                        build_info::COMMIT,
                        f.action,
                        f.detail
                    ));
                }
            });
        });
        if close || resp.should_close() {
            self.failure = None;
        }
    }

    /// The "update available" prompt. Update opens the release page; Ignore
    /// (or closing the dialog) dismisses it. Either way the watcher has
    /// already stopped, so it won't ask again until the next launch.
    fn update_prompt(&mut self, ui: &mut Ui) {
        if let Some(rx) = &self.update_rx {
            if let Ok(r) = rx.try_recv() {
                self.update = Some(r);
                self.update_rx = None;
            }
        }
        if self.failure.is_some() {
            return; // one prompt at a time; this one waits
        }
        let Some(r) = self.update.clone() else { return };
        let mut close = false;
        let resp = egui::Modal::new(egui::Id::unique("update-available")).show(ui.ctx(), |ui| {
            ui.set_width(420.0);
            ui.horizontal(|ui| {
                if let Some(logo) = &self.logo {
                    ui.add(egui::Image::new((logo.id(), egui::vec2(36.0, 36.0))));
                }
                ui.vertical(|ui| {
                    ui.label(RichText::new("Update available").strong().size(18.0));
                    ui.label(RichText::new("It's recommended to update.").color(ACCENT));
                });
            });
            ui.add_space(8.0);
            egui::Grid::new("update-versions").num_columns(2).spacing([12.0, 4.0]).show(ui, |ui| {
                ui.label("New build");
                ui.label(RichText::new(format!("{} ({})", r.short, r.date)).monospace().strong());
                ui.end_row();
                ui.label("You have");
                ui.label(RichText::new(build_info::short()).monospace());
                ui.end_row();
            });
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if ui.button(RichText::new("  Update  ").strong()).on_hover_text(&r.url).clicked() {
                    ui.ctx().open_url(egui::OpenUrl::new_tab(&r.url));
                    close = true;
                }
                if ui.button("Ignore").on_hover_text("Don't ask again until Tarnish is restarted").clicked() {
                    close = true;
                }
            });
        });
        if close || resp.should_close() {
            self.update = None;
        }
    }

    fn screenshot(&mut self, ui: &mut Ui) {
        let Some(plan) = &self.shot else { return };
        let shown = match self.place {
            Some(Place::Func(a)) => self.cache.contains_key(&a),
            Some(Place::Addr(a)) => self.section_of(a).is_some_and(|i| self.listings.contains_key(&i)),
            None => false,
        };
        if !(shown || self.failure.is_some()) || self.busy.is_some() {
            return;
        }
        self.shot_frames += 1;
        ui.ctx().request_repaint();
        if self.shot_frames == 4 {
            let out = plan.out.clone();
            ui.ctx().request_screenshot(move |img| {
                let [w, h] = img.size;
                let px: Vec<u8> = img.pixels.iter().flat_map(|c| c.to_srgba_unmultiplied()).collect();
                if let Some(buf) = image::RgbaImage::from_raw(w as u32, h as u32, px) {
                    let _ = buf.save(&out);
                }
                std::process::exit(0);
            });
        }
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        self.poll();
        self.shortcuts(ui);

        egui::Panel::top("toolbar").show(ui, |ui| {
            ui.add_space(3.0);
            self.toolbar(ui);
            ui.add_space(3.0);
        });
        egui::Panel::bottom("status").show(ui, |ui| self.status(ui));
        egui::Panel::left("functions").resizable(true).default_size(330.0).show(ui, |ui| self.left(ui));
        egui::Panel::right("details").resizable(true).default_size(300.0).show(ui, |ui| self.details(ui));
        egui::CentralPanel::default_margins().show(ui, |ui| self.center(ui));

        self.error_prompt(ui);
        self.patch_prompt(ui);
        self.update_prompt(ui);
        self.screenshot(ui);
    }
}

const ERROR: Color32 = Color32::from_rgb(240, 110, 110);
const ACCENT: Color32 = Color32::from_rgb(126, 196, 180);

/// std/core/alloc, compiler support and C runtime code, as opposed to the
/// program's own functions.
fn is_library(f: &tarnish::FuncEntry) -> bool {
    if let Some(known) = f.library {
        return known;
    }
    if !f.source.is_empty() {
        return false; // it panics in the program's own source
    }
    let n = f.name.trim_start_matches('<');
    const PREFIXES: &[&str] = &[
        "std::", "core::", "alloc::", "panic_unwind::", "panic_abort::", "compiler_builtins::",
        "rustc_demangle::", "hashbrown::", "__", "_", "&", "str>", "[",
        // MSVC C/C++ runtime: `__scrt_common_main_seh'::`1'::filt$0, type_info::..., operator delete
        "`", "type_info::", "operator ",
    ];
    if PREFIXES.iter().any(|p| n.starts_with(p)) {
        return true;
    }
    // Plain C symbols, including the C runtime's `main` and `entry`, which in
    // a Rust binary only call into std's runtime; the program's own main is
    // `<crate>::main`.
    f.named && !f.name.contains("::")
}

/// `samples\rusty\src\main.rs:71, 72` -> `main.rs:71, 72`
fn short_source(s: &str) -> String {
    s.split("; ")
        .map(|part| part.rsplit(['\\', '/']).next().unwrap_or(part).to_string())
        .collect::<Vec<_>>()
        .join("; ")
}

fn color(k: Kind) -> Color32 {
    match k {
        Kind::Plain => Color32::from_rgb(212, 212, 212),
        Kind::Keyword => Color32::from_rgb(197, 134, 192),
        Kind::Type => Color32::from_rgb(78, 201, 176),
        Kind::Number => Color32::from_rgb(181, 206, 168),
        Kind::Str => Color32::from_rgb(206, 145, 120),
        Kind::Comment => Color32::from_rgb(106, 153, 85),
        Kind::Func => Color32::from_rgb(220, 220, 170),
        Kind::Variant => Color32::from_rgb(86, 156, 214),
        Kind::Macro => Color32::from_rgb(200, 160, 255),
    }
}

/// The app icon as a texture, for the toolbar.
fn load_logo(ctx: &egui::Context) -> Option<egui::TextureHandle> {
    let img = image::load_from_memory(include_bytes!("../../../assets/icon/tarnish-64.png")).ok()?.to_rgba8();
    let size = [img.width() as usize, img.height() as usize];
    let color = egui::ColorImage::from_rgba_unmultiplied(size, img.as_raw());
    Some(ctx.load_texture("tarnish-logo", color, egui::TextureOptions::LINEAR))
}

fn style(ctx: &egui::Context) {
    ctx.set_theme(egui::Theme::Dark);
    ctx.global_style_mut(|s| {
        s.visuals.selection.bg_fill = Color32::from_rgb(52, 92, 86);
        s.visuals.hyperlink_color = ACCENT;
        s.spacing.item_spacing.y = 2.0;
    });
}
