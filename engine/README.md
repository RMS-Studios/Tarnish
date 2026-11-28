# Tarnish decompiler engine

This directory is Tarnish's decompiler engine. It is derived from the
decompiler in [Ghidra](https://github.com/NationalSecurityAgency/ghidra)
(Apache License 2.0; see [LICENSE](LICENSE) and [NOTICE](NOTICE)) and is
maintained by RMS Studios as part of Tarnish.

## What's here

| Path | What |
|---|---|
| `decompiler/` | The decompiler core: p-code lifting, data-flow analysis, control-flow structuring, type propagation, the C printer, and the processor-spec (SLEIGH) compiler. |
| `decompiler/zlib/` | Bundled zlib, used for compressed `.sla` files. Unmodified. |
| `specs/x86/` | x86 / x86-64 processor and calling-convention specifications. |

## Changes from upstream

Every file that was changed carries a "Modified for Tarnish" line at the top.

- **Subset.** Kept the decompiler library, the spec compiler and the x86
  specs. Removed what Tarnish doesn't use: the Java protocol front end
  (`ghidra_*.cc`, `*_ghidra.cc`), console and test programs, GNU BFD loaders
  (`bfd_arch`, `loadimage_bfd`, `codedata`, `analyzesigs`), the rule compiler
  (`rulecompile`, `unify`, `ruleparse.y`), build files, and spec data the
  engine doesn't read (`.dwarf`, `.opinion`, `.gdis`, register info).
- **Namespace.** `namespace ghidra` is now `namespace tarnish` throughout.
- **Windows fixes.** `slghscan.l`/`slghscan.cc` used `std::stoul` and
  `space.cc` used `strtoul` to parse 64-bit values. `long` is 32 bits on
  Windows, so compiling `x86-64.slaspec` natively failed with "Parsed integer
  is too big". Both now use the `unsigned long long` versions.
- **Install layout.** `filemanage.cc` and `sleigh_arch.cc` look for a
  `Tarnish` root instead of a `Ghidra` one (Tarnish passes spec directories
  explicitly, so this path is rarely used).
- **Comments.** Upstream-specific comments and generator paths in the `.sinc`
  files were reworded or removed.

Tarnish's own code that drives the engine (`crates/tarnish-engine/cpp/shim.cc`)
reaches one private member, `FuncProto::store`, to lock exact parameter
storage; the engine headers themselves were not changed for that.
