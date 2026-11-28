//! Rust facts sitting in read-only data, useful with or without debug info.
//!
//! - `core::panic::Location { file: &str, line: u32, col: u32 }` records,
//!   emitted for every potential panic (unwrap, indexing, overflow, ...).
//!   They tell which source file and line a function came from.
//! - String literal bytes, which Rust stores without a NUL terminator.

use crate::loader::Image;
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq)]
pub struct Location {
    pub file: String,
    pub line: u32,
    pub col: u32,
}

impl Location {
    /// Library code (std, core, alloc, crates from the registry) vs the
    /// program's own source.
    pub fn is_library(&self) -> bool {
        let f = self.file.replace('\\', "/");
        f.starts_with("/rustc/") || f.contains("cargo/registry/") || f.contains("/library/")
    }

    pub fn short(&self) -> String {
        format!("{}:{}:{}", self.file, self.line, self.col)
    }
}

/// Scans read-only sections for `Location` records (24 bytes: ptr, len, line, col).
pub fn locations(img: &Image) -> BTreeMap<u64, Location> {
    let mut out = BTreeMap::new();
    for s in img.sections.iter().filter(|s| s.readonly && !s.exec) {
        let d = &s.data;
        let mut off = 0;
        while off + 24 <= d.len() {
            let ptr = u64::from_le_bytes(d[off..off + 8].try_into().unwrap());
            let len = u64::from_le_bytes(d[off + 8..off + 16].try_into().unwrap());
            let line = u32::from_le_bytes(d[off + 16..off + 20].try_into().unwrap());
            let col = u32::from_le_bytes(d[off + 20..off + 24].try_into().unwrap());
            if (3..=400).contains(&len) && (1..=10_000_000).contains(&line) && (1..=100_000).contains(&col) {
                if let Some(bytes) = img.read_bytes(ptr, len as usize) {
                    if let Ok(file) = std::str::from_utf8(bytes) {
                        if file.ends_with(".rs") && file.chars().all(|c| !c.is_control()) {
                            out.insert(s.addr + off as u64, Location { file: file.to_string(), line, col });
                        }
                    }
                }
            }
            off += 8;
        }
    }
    out
}

/// Text at `addr` of exactly `len` bytes, if it's printable UTF-8.
pub fn string_at(img: &Image, addr: u64, len: usize) -> Option<String> {
    if len == 0 || len > 4096 {
        return None;
    }
    let s = std::str::from_utf8(img.read_bytes(addr, len)?).ok()?;
    s.chars().all(|c| !c.is_control() || c == '\n' || c == '\t').then(|| s.to_string())
}

/// Rust-literal escaping for display.
pub fn quote(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}
