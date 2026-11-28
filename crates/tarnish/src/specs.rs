//! Processor specs: copied from engine/specs and compiled to .sla on
//! first use, using the spec compiler built into this binary.

use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Tarnish's home folder: where `engine/specs` lives and where compiled specs
/// and learned signatures go.
///
/// 1. `TARNISH_HOME`, if set.
/// 2. The executable's own folder, if it has `engine/specs` (a release package).
/// 3. The source checkout this binary was built from (development builds).
pub fn home() -> PathBuf {
    if let Ok(h) = std::env::var("TARNISH_HOME") {
        return PathBuf::from(h);
    }
    if let Some(dir) = std::env::current_exe().ok().and_then(|e| e.parent().map(Path::to_path_buf)) {
        if dir.join("engine/specs/x86/x86.ldefs").exists() {
            return dir;
        }
    }
    let dev = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    dev.canonicalize().unwrap_or(dev)
}

/// Returns a directory with ready-to-use x86 specs, building them if needed.
pub fn ensure_x86() -> Result<PathBuf> {
    let home = home();
    let dest = home.join("specs").join("x86");
    let src = home.join("engine/specs/x86");

    if !dest.join("x86.ldefs").exists() {
        if !src.join("x86.ldefs").exists() {
            bail!(
                "x86 processor specs not found in {}",
                src.display()
            );
        }
        std::fs::create_dir_all(&dest)?;
        for entry in std::fs::read_dir(&src)? {
            let p = entry?.path();
            if p.is_file() {
                std::fs::copy(&p, dest.join(p.file_name().unwrap()))?;
            }
        }
    }

    for spec in ["x86-64.slaspec", "x86.slaspec"] {
        let input = dest.join(spec);
        let output = input.with_extension("sla");
        if output.exists() {
            continue;
        }
        eprintln!("tarnish: compiling {spec} (one-time, takes a minute)...");
        let status = Command::new(std::env::current_exe()?)
            .arg("compile-spec")
            .arg(&input)
            .arg(&output)
            .status()
            .context("running the spec compiler")?;
        if !status.success() || !output.exists() {
            let _ = std::fs::remove_file(&output);
            bail!("spec compiler failed on {spec}");
        }
    }
    Ok(dest)
}
