//! Embeds the Tarnish icon in `tarnish-gui.exe` (Windows), so it shows in
//! Explorer, on the taskbar and in Alt+Tab. The icon is
//! assets/icon/tarnish.ico, generated from tarnish.svg by `cargo run -p icongen`.

fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let manifest = std::path::PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let ico = manifest.join("../../assets/icon/tarnish.ico").canonicalize().expect("assets/icon/tarnish.ico");
    let rc = std::path::PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("tarnish-gui.rc");
    let ico = ico.to_string_lossy().trim_start_matches(r"\\?\").replace('\\', "\\\\");
    std::fs::write(&rc, format!("1 ICON \"{ico}\"\n")).unwrap();
    embed_resource::compile(&rc, embed_resource::NONE).manifest_optional().unwrap();
    println!("cargo:rerun-if-changed=../../assets/icon/tarnish.ico");
}
