//! Tarnish desktop app.
//!
//! `tarnish-gui [file]` opens the window, optionally with a binary loaded.
//! Test hook: `tarnish-gui --screenshot out.png --open <file> [--select <fn> | --goto <addr-or-name>] [--tab traits|patches] [--patch ADDR=CHANGE]... [--patch-dialog ADDR=CHANGE] [--no-pdb] [--fake-update]`
//! renders the window with that function shown, saves a PNG and exits.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod code;
mod worker;

use std::path::PathBuf;

fn main() -> eframe::Result {
    let args: Vec<String> = std::env::args().skip(1).collect();

    // The spec compiler runs as a child process of whichever Tarnish binary
    // needs it (see tarnish::specs), so the GUI has to answer to it too.
    if args.first().map(String::as_str) == Some("compile-spec") {
        std::process::exit(tarnish_engine::compile_spec(&args[1..]));
    }

    let mut open = None;
    let mut select = None;
    let mut tab = None;
    let mut goto = None;
    let mut shot = None;
    let mut ignore_pdb = false;
    let mut fake_update = false;
    let mut patches = vec![];
    let mut patch_dialog = None;
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--open" => open = it.next().map(PathBuf::from),
            "--select" => select = it.next(),
            "--tab" => tab = it.next(),
            "--goto" => goto = it.next(),
            "--screenshot" => shot = it.next().map(PathBuf::from),
            "--patch" => patches.extend(it.next()),
            "--patch-dialog" => patch_dialog = it.next(),
            "--no-pdb" => ignore_pdb = true,
            "--fake-update" => fake_update = true,
            _ if !a.starts_with("--") => open = Some(PathBuf::from(a)),
            _ => {}
        }
    }
    let plan = match (&shot, &open) {
        (Some(out), Some(file)) => Some(app::ShotPlan { open: file.clone(), select, goto, out: out.clone(), tab, patches, patch_dialog }),
        _ => None,
    };

    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title(format!("Tarnish ({})", tarnish::build_info::short()))
            .with_icon(
                eframe::icon_data::from_png_bytes(include_bytes!("../../../assets/icon/tarnish-256.png"))
                    .expect("bundled icon is a valid PNG"),
            )
            .with_inner_size([1400.0, 860.0])
            .with_min_inner_size([800.0, 500.0])
            .with_drag_and_drop(true),
        ..Default::default()
    };
    eframe::run_native(
        "Tarnish",
        options,
        Box::new(move |cc| Ok(Box::new(app::App::new(cc, open, ignore_pdb, plan, fake_update)))),
    )
}
