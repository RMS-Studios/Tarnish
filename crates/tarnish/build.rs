//! Build-time setup for the `tarnish` crate:
//!
//! - Stamps the build with the git commit it was built from
//!   (`TARNISH_COMMIT`, `TARNISH_COMMIT_TIME`), read by `tarnish::build_info`.
//!   CI can pass `TARNISH_COMMIT` / `TARNISH_COMMIT_TIME` in the environment
//!   instead; builds outside a git checkout are stamped "unknown".
//! - Embeds the Tarnish icon in `tarnish.exe` (Windows). The icon is
//!   assets/icon/tarnish.ico, generated from tarnish.svg by `cargo run -p icongen`.

use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let root = manifest.join("../..");
    stamp_commit(&root);
    embed_icon(&manifest);
}

fn git(root: &Path, args: &[&str]) -> Option<String> {
    let out = Command::new("git").arg("-C").arg(root).args(args).output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).trim().to_string()).filter(|s| !s.is_empty())
}

fn stamp_commit(root: &Path) {
    println!("cargo:rerun-if-env-changed=TARNISH_COMMIT");
    println!("cargo:rerun-if-env-changed=TARNISH_COMMIT_TIME");
    let commit = std::env::var("TARNISH_COMMIT")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| git(root, &["rev-parse", "HEAD"]))
        .unwrap_or_else(|| "unknown".into());
    let time = std::env::var("TARNISH_COMMIT_TIME")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| git(root, &["log", "-1", "--format=%ct", "HEAD"]))
        .unwrap_or_else(|| "0".into());
    println!("cargo:rustc-env=TARNISH_COMMIT={commit}");
    println!("cargo:rustc-env=TARNISH_COMMIT_TIME={time}");

    // Rebuild the stamp whenever HEAD moves: HEAD itself (branch switches),
    // the branch it points at (new commits), and packed refs.
    let git_dir = root.join(".git");
    if git_dir.is_dir() {
        let head = git_dir.join("HEAD");
        println!("cargo:rerun-if-changed={}", head.display());
        if let Ok(h) = std::fs::read_to_string(&head) {
            if let Some(r) = h.trim().strip_prefix("ref: ") {
                println!("cargo:rerun-if-changed={}", git_dir.join(r).display());
            }
        }
        println!("cargo:rerun-if-changed={}", git_dir.join("packed-refs").display());
    }
}

fn embed_icon(manifest: &Path) {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let ico = manifest.join("../../assets/icon/tarnish.ico").canonicalize().expect("assets/icon/tarnish.ico");
    let rc = PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("tarnish.rc");
    let ico = ico.to_string_lossy().trim_start_matches(r"\\?\").replace('\\', "\\\\");
    std::fs::write(&rc, format!("1 ICON \"{ico}\"\n")).unwrap();
    embed_resource::compile(&rc, embed_resource::NONE).manifest_optional().unwrap();
    println!("cargo:rerun-if-changed=../../assets/icon/tarnish.ico");
}
