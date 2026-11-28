//! Library function signatures ("FLIRT for Rust").
//!
//! The precompiled parts of std/core/alloc are byte-identical in every program
//! built by the same rustc (unless LTO re-optimises them). So: fingerprint the
//! functions of any binary that has a PDB, keyed by the rustc commit embedded
//! in it, and use those fingerprints to name functions in stripped binaries
//! built by that same compiler.
//!
//! Stored as `sigs/<rustc-commit>.tsig`: one `hash len name` per line.

use crate::disasm;
use crate::loader::Image;
use anyhow::{bail, Context, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

#[derive(Default)]
pub struct SigDb {
    entries: BTreeMap<(u64, u32), BTreeSet<String>>,
}

pub fn path_for(commit: &str) -> PathBuf {
    crate::specs::home().join("sigs").join(format!("{commit}.tsig"))
}

impl SigDb {
    pub fn load(commit: &str) -> Result<SigDb> {
        let mut db = SigDb::default();
        let text = match std::fs::read_to_string(path_for(commit)) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(db),
            Err(e) => return Err(e.into()),
        };
        for line in text.lines() {
            let mut it = line.splitn(3, ' ');
            let (Some(h), Some(l), Some(n)) = (it.next(), it.next(), it.next()) else { continue };
            let (Ok(h), Ok(l)) = (u64::from_str_radix(h, 16), l.parse::<u32>()) else { continue };
            db.entries.entry((h, l)).or_default().insert(n.to_string());
        }
        Ok(db)
    }

    pub fn save(&self, commit: &str) -> Result<()> {
        let p = path_for(commit);
        std::fs::create_dir_all(p.parent().unwrap())?;
        let mut out = String::new();
        for ((h, l), names) in &self.entries {
            for n in names {
                out.push_str(&format!("{h:016x} {l} {n}\n"));
            }
        }
        std::fs::write(&p, out).with_context(|| format!("writing {}", p.display()))
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Adds every named function of a binary that has real names (a PDB or
    /// symbol table). Returns how many new fingerprints were learned.
    pub fn learn(&mut self, img: &Image) -> usize {
        let mut added = 0;
        for f in img.functions.values() {
            let Some(name) = &f.name else { continue };
            if name == "entry" {
                continue;
            }
            if let Some(key) = disasm::fingerprint(img, f) {
                let set = self.entries.entry(key).or_default();
                if set.insert(name.clone()) && set.len() == 1 {
                    added += 1;
                }
            }
        }
        added
    }

    /// Names unnamed functions whose fingerprint maps to exactly one name.
    /// Returns (named, ambiguous) counts.
    pub fn identify(&self, img: &mut Image) -> (usize, usize) {
        let mut hits = vec![];
        let mut ambiguous = 0;
        for f in img.functions.values() {
            if f.name.is_some() {
                continue;
            }
            let Some(key) = disasm::fingerprint(img, f) else { continue };
            match self.entries.get(&key) {
                Some(names) if names.len() == 1 => hits.push((f.addr, names.iter().next().unwrap().clone())),
                Some(_) => ambiguous += 1,
                None => {}
            }
        }
        let n = hits.len();
        for (addr, name) in hits {
            if let Some(f) = img.functions.get_mut(&addr) {
                f.name = Some(name);
            }
        }
        (n, ambiguous)
    }
}

/// `tarnish sigs add <exe>...`: learn fingerprints from binaries with PDBs.
pub fn add(files: &[PathBuf]) -> Result<()> {
    for file in files {
        let img = Image::load(file)?;
        let Some(commit) = img.rustc_commit.clone() else {
            bail!("{}: no rustc commit found; is this a Rust binary?", file.display())
        };
        if img.pdb_path.is_none() {
            bail!("{}: needs its PDB to learn names from", file.display());
        }
        let mut db = SigDb::load(&commit)?;
        let before = db.len();
        let added = db.learn(&img);
        db.save(&commit)?;
        println!(
            "{}: +{added} signatures (rustc {}, {} -> {} total) in {}",
            file.display(),
            &commit[..10],
            before,
            db.len(),
            path_for(&commit).display()
        );
    }
    Ok(())
}

/// Names what it can in a binary without debug info. Quiet if no database exists.
pub fn identify(img: &mut Image) -> Option<(usize, usize)> {
    let commit = img.rustc_commit.clone()?;
    let db = SigDb::load(&commit).ok()?;
    if db.is_empty() {
        eprintln!(
            "tarnish: no signatures for rustc {}; `tarnish sigs add <exe-with-pdb>` built by that compiler",
            &commit[..10]
        );
        return None;
    }
    Some(db.identify(img))
}
