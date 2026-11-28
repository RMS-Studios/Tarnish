# Changelog

What's new in each Tarnish release. Releases are named after the commit they
were built from (e.g. `Tarnish 0ca9853 (2026-11-28)`).

Add notable changes under **Unreleased** as you make them. When a release is
published, its notes are taken from that section; afterwards, move the items
under a heading for that release (`## Tarnish <hash> (<date>)`) and leave
**Unreleased** empty for the next one.

## Unreleased

The first public release of Tarnish, a Rust-aware decompiler.

### Rust-aware decompiling
- Rust's `Option`, `Result` and enums come out as `Some(x)`, `None`, `Ok(v)` and `matches!(x, Variant)`, including niche-packed layouts like `Result<u16, String>`.
- Slices and `&str` are recognised as pointer + length pairs, and signatures print Rust-style: `fn first_even(param_1: &[i32]) -> Option<i32>`.
- Trait objects: `dyn` calls become method calls (`pets[i].volume()`) with every implementation they can reach listed; impl functions get real names like `<Dog as Speaker>::volume`.
- Detects when LLVM rewrote a function's calling convention and falls back to inferring its parameters.

### Stripped binaries
- Names standard-library functions from signatures learned for the same rustc.
- Finds leaf functions that have no unwind data.
- Recovers `Option`-style pair returns from how callers use them.
- Ties unnamed functions to your own source file and line through Rust's panic locations, and shows string literals as text.

### Desktop app
- Function list with your own code first, a Sections tab, a Decompile view and a Listing view (disassembly with clickable jumps, or hex for data).
- Go To (Ctrl+G), Back/Forward, a Rust lens toggle, and drag-and-drop to open.
- Clear error prompts that say what went wrong and why.
- Tells you when a newer build is out.

### Command line
- `info`, `funcs`, `decompile`, `traits` and `sigs` commands, for scripts and quick checks.
