//! Tarnish: a decompiler that understands Rust and Go.
//!
//! The library behind both front ends (the `tarnish` CLI and `tarnish-gui`).
//! Most callers only need [`Session`]: open a binary once, then decompile
//! functions from it as often as they like.

pub mod build_info;
pub mod disasm;
pub mod goabi;
pub mod godwarf;
pub mod goidioms;
pub mod golens;
pub mod gopclntab;
pub mod gostd;
pub mod gotidy;
pub mod gotypes;
pub mod loader;
pub mod patch;
pub mod pdbtypes;
pub mod rdata;
pub mod rustfmt;
pub mod rustidioms;
pub mod rustify;
pub mod rusttypes;
pub mod session;
pub mod sigs;
pub mod specs;
pub mod update;
pub mod vtables;

pub use session::{Decompiled, FuncEntry, Session};
