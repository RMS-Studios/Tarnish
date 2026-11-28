//! The Tarnish window.

use crate::code::{self, Kind, Span};
use crate::worker::{self, Cmd, Loaded, Msg};
use eframe::egui::{
    self, Align, Color32, CursorIcon, FontId, Key, Layout, RichText, ScrollArea, Sense, TextEdit, TextStyle, Ui,
};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, Sender};
use std::time::Duration;
use tarnish::update::{self, Release};
use tarnish::{build_info, Decompiled};

/// Dev/test hook: open a file, show a function, save a PNG of the window, quit.
pub struct ShotPlan {
    pub open: PathBuf,
    pub select: Option<String>,
    pub out: PathBuf,
    /// "info", "traits" or "notes".
    pub tab: Option<String>,
}

#[derive(PartialEq, Clone, Copy)]
enum Tab {
    Info,
    Traits,
    Notes,
}

pub struct App {
    tx: Sender<Cmd>,
    rx: Receiver<Msg>,
    loaded: Option<Loaded>,
    filter: String,
    show_unnamed: bool,
    hide_library: bool,
    filtered: Vec<usize>,
    filter_dirty: bool,
    current: Option<u64>,
    cache: HashMap<u64, Decompiled>,
    rendered: Option<(u64, bool, Vec<Vec<Span>>)>,
    history: Vec<u64>,
    pos: usize,
    lens: bool,
    ignore_pdb: bool,
    busy: Option<String>,
    error: Option<String>,
    tab: Tab,
    shot: Option<ShotPlan>,
    shot_frames: u32,
    logo: Option<egui::TextureHandle>,
    /// Newer builds found by the update watcher.
    update_rx: Option<Receiver<Release>>,
    /// A newer build to tell the user about (the prompt is open while set).
    update: Option<Release>,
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
            filter: String::new(),
            show_unnamed: false,
            hide_library: false,
            filtered: vec![],
            filter_dirty: true,
            current: None,
            cache: HashMap::new(),
            rendered: None,
            history: vec![],
            pos: 0,
            lens: true,
            ignore_pdb,
            busy: None,
            error: None,
            tab: Tab::Info,
            shot,
            shot_frames: 0,
            logo: load_logo(&cc.egui_ctx),
            update_rx: watch_updates(cc.egui_ctx.clone(), fake_update),
            update: None,
        };
        if let Some(t) = app.shot.as_ref().and_then(|s| s.tab.as_deref()) {
            app.tab = match t {
                "traits" => Tab::Traits,
                "notes" => Tab::Notes,
                _ => Tab::Info,
            };
        }
        let first = app.shot.as_ref().map(|s| s.open.clone()).or(open);
        if let Some(p) = first {
            app.open(p);
        }
        app
    }

    fn open(&mut self, path: PathBuf) {
        self.loaded = None;
        self.cache.clear();
        self.rendered = None;
        self.current = None;
        self.history.clear();
        self.pos = 0;
        self.error = None;
        self.filter_dirty = true;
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

    /// Show a function, recording it in the back/forward history.
    fn navigate(&mut self, addr: u64) {
        if self.current == Some(addr) {
            return;
        }
        self.history.truncate(self.pos + usize::from(!self.history.is_empty()));
        self.history.push(addr);
        self.pos = self.history.len() - 1;
        self.show(addr);
    }

    fn show(&mut self, addr: u64) {
        self.current = Some(addr);
        self.error = None;
        if !self.cache.contains_key(&addr) {
            let _ = self.tx.send(Cmd::Decompile(addr));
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

    fn poll(&mut self) {
        while let Ok(m) = self.rx.try_recv() {
            match m {
                Msg::Busy(s) => self.busy = Some(s),
                Msg::Error(e) => {
                    self.busy = None;
                    self.error = Some(e);
                }
                Msg::Opened(l) => {
                    self.busy = None;
                    let start = l.start;
                    self.loaded = Some(*l);
                    self.filter_dirty = true;
                    match self.shot.as_ref().and_then(|s| s.select.clone()) {
                        Some(q) => {
                            let _ = self.tx.send(Cmd::DecompileQuery(q));
                        }
                        None => self.navigate(start),
                    }
                }
                Msg::Decompiled(d) => {
                    self.busy = None;
                    let addr = d.addr;
                    self.cache.insert(addr, *d);
                    if self.current.is_none() || self.shot.is_some() && self.history.is_empty() {
                        self.navigate(addr);
                    }
                }
            }
        }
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
            ui.toggle_value(&mut self.lens, "Rust lens")
                .on_hover_text("On: Tarnish's Rust view. Off: the engine's C-style output.");
            if let Some(l) = &self.loaded {
                ui.separator();
                ui.label(RichText::new(worker::file_name(&l.path)).monospace())
                    .on_hover_text(l.path.display().to_string());
                if !l.has_pdb {
                    ui.label(RichText::new("no PDB").small().color(Color32::from_rgb(220, 170, 90)))
                        .on_hover_text("Names come from library signatures; types from inference");
                }
            }
        });
    }

    fn status(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            if let Some(b) = &self.busy {
                ui.spinner();
                ui.label(b);
            } else if let Some(e) = &self.error {
                ui.label(RichText::new(format!("Error: {e}")).color(Color32::from_rgb(240, 110, 110)));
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
    }

    fn functions(&mut self, ui: &mut Ui) {
        ui.add_space(4.0);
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
        let mut clicked = None;
        let row_h = ui.text_style_height(&TextStyle::Monospace) + 4.0;
        ScrollArea::vertical().auto_shrink([false, false]).show_rows(ui, row_h, self.filtered.len(), |ui, range| {
            for &i in &self.filtered[range] {
                let f = &l.functions[i];
                let selected = self.current == Some(f.addr);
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
            self.navigate(a);
        }
    }

    fn details(&mut self, ui: &mut Ui) {
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.tab, Tab::Info, "Info");
            ui.selectable_value(&mut self.tab, Tab::Traits, "Traits");
            ui.selectable_value(&mut self.tab, Tab::Notes, "Notes");
        });
        ui.separator();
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
                    for (name, addr, len, flags) in &l.sections {
                        ui.monospace(name);
                        ui.monospace(format!("{addr:#x}"));
                        ui.monospace(format!("{len}"));
                        ui.monospace(flags);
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
                                ui.label(RichText::new(format!("impl for {}", imp.ty)).monospace().color(ACCENT))
                                    .on_hover_text(format!("vtable @ {:#x}", imp.vtable));
                                for (m, addr, name) in &imp.methods {
                                    ui.horizontal(|ui| {
                                        ui.monospace(format!("  {m:<8} →"));
                                        if ui.link(RichText::new(name).monospace()).clicked() {
                                            go = Some(*addr);
                                        }
                                    });
                                }
                            }
                        });
                }
            }
            Tab::Notes => {
                if l.notes.is_empty() {
                    ui.label(RichText::new("No notes").weak());
                }
                for n in &l.notes {
                    ui.label(n);
                }
            }
        });
        if let Some(a) = go {
            self.navigate(a);
        }
    }

    fn code(&mut self, ui: &mut Ui) {
        let Some(addr) = self.current else {
            ui.centered_and_justified(|ui| {
                ui.label(
                    RichText::new(if self.loaded.is_some() || self.busy.is_some() {
                        "Pick a function on the left"
                    } else {
                        "Open a binary (Ctrl+O) or drop one on the window"
                    })
                    .size(16.0)
                    .weak(),
                );
            });
            return;
        };
        let Some(d) = self.cache.get(&addr) else {
            ui.centered_and_justified(|ui| {
                ui.spinner();
            });
            return;
        };
        let text = d.text(self.lens);
        let stale = !matches!(&self.rendered, Some((a, lens, _)) if *a == addr && *lens == self.lens);
        if stale {
            let names = self.loaded.as_ref().map(|l| &l.names).cloned().unwrap_or_default();
            self.rendered = Some((addr, self.lens, code::highlight(&text, &names)));
        }

        ui.horizontal(|ui| {
            ui.label(RichText::new(&d.name).monospace().strong().size(15.0));
            ui.label(RichText::new(format!("{addr:#x}")).monospace().weak());
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui.button("Copy").on_hover_text("Copy this function's code").clicked() {
                    ui.ctx().copy_text(text.clone());
                }
            });
        });
        ui.separator();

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
            self.navigate(a);
        }
    }

    fn shortcuts(&mut self, ui: &mut Ui) {
        let (open, back, fwd, dropped) = ui.input(|i| {
            (
                i.modifiers.command && i.key_pressed(Key::O),
                i.modifiers.alt && i.key_pressed(Key::ArrowLeft),
                i.modifiers.alt && i.key_pressed(Key::ArrowRight),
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
        if let Some(p) = dropped {
            self.open(p);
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
        let ready = self.current.is_some_and(|a| self.cache.contains_key(&a)) && self.busy.is_none();
        if !ready {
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
        egui::Panel::left("functions").resizable(true).default_size(330.0).show(ui, |ui| self.functions(ui));
        egui::Panel::right("details").resizable(true).default_size(300.0).show(ui, |ui| self.details(ui));
        egui::CentralPanel::default_margins().show(ui, |ui| self.code(ui));

        self.update_prompt(ui);
        self.screenshot(ui);
    }
}

const ACCENT: Color32 = Color32::from_rgb(126, 196, 180);

/// std/core/alloc, compiler support and C runtime code, as opposed to the
/// program's own functions.
fn is_library(f: &tarnish::FuncEntry) -> bool {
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
