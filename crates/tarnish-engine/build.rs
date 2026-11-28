//! Compiles the decompiler engine in `engine/decompiler` (C++, derived from
//! Ghidra's decompiler, see engine/NOTICE) and its bundled zlib, plus our
//! shim, into static libs linked whole-archive.
//!
//! Whole-archive matters: the engine registers its printers and
//! architectures through static constructors, and the linker would otherwise
//! drop those object files because nothing references them by name.

use std::path::{Path, PathBuf};

// slgh_compile.cc is the processor-spec compiler's main program; it's
// compiled through cpp/spec_compiler.cc with `main` renamed instead.
const SKIP: &[&str] = &["slgh_compile"];

fn main() {
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let engine = manifest.join("../../engine/decompiler");
    let zlib_dir = engine.join("zlib");

    if !engine.join("funcdata.cc").exists() {
        panic!("engine sources not found at {}", engine.display());
    }

    let windows = std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows");
    let msvc = std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc");

    // ---- zlib (C) ----
    let mut z = cc::Build::new();
    z.warnings(false).define("NO_GZIP", None).cargo_metadata(false);
    if msvc {
        z.define("_CRT_SECURE_NO_DEPRECATE", None)
            .define("_CRT_NONSTDC_NO_DEPRECATE", None);
    }
    for f in sorted_files(&zlib_dir, "c") {
        z.file(f);
    }
    z.compile("tarnish_zlib");

    // ---- engine (C++) ----
    let mut b = cc::Build::new();
    b.cpp(true)
        .warnings(false)
        .cargo_metadata(false)
        .include(&engine)
        .include(&zlib_dir)
        .define("LOCAL_ZLIB", None);
    if msvc {
        b.flag("/EHsc").flag("/bigobj").flag("/std:c++17");
    } else {
        b.flag("-std=c++17").flag("-Wno-sign-compare");
    }
    if windows {
        for d in ["WINDOWS", "_WINDOWS", "WIN32", "_WIN32", "WIN64", "_WIN64"] {
            b.define(d, None);
        }
        b.define("_CRT_SECURE_NO_WARNINGS", None);
    } else {
        b.define("LINUX", None).define("_LINUX", None);
    }

    let mut count = 0;
    for f in sorted_files(&engine, "cc") {
        let stem = f.file_stem().unwrap().to_string_lossy().to_string();
        if SKIP.contains(&stem.as_str()) {
            continue;
        }
        b.file(&f);
        count += 1;
    }
    b.file(manifest.join("cpp/shim.cc"));
    b.file(manifest.join("cpp/spec_compiler.cc"));
    b.compile("tarnish_engine");

    let out = std::env::var("OUT_DIR").unwrap();
    println!("cargo:rustc-link-search=native={out}");
    println!("cargo:rustc-link-lib=static:+whole-archive=tarnish_engine");
    println!("cargo:rustc-link-lib=static:+whole-archive=tarnish_zlib");
    if !msvc {
        println!("cargo:rustc-link-lib=stdc++");
    }
    println!("cargo:rerun-if-changed=cpp");
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed={}", engine.display());
    println!("cargo:warning=tarnish-engine: compiled {count} engine sources");
}

fn sorted_files(dir: &Path, ext: &str) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("reading {}: {e}", dir.display()))
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().map_or(false, |x| x == ext))
        .collect();
    v.sort();
    v
}
