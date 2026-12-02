# Contributing to Tarnish

Thanks for helping make Rust binaries readable. This guide covers setting up,
where things live, how to check your change, and what we look for in a pull
request.

## Setup

You need:

- **Rust**: <https://rustup.rs> (on Windows, the MSVC toolchain)
- **A C++ compiler** for the decompiler engine: on Windows, Visual Studio
  Build Tools with the "Desktop development with C++" workload; on Linux,
  `g++` (`sudo apt install build-essential` on Debian/Ubuntu)
- Git

```sh
git clone https://github.com/RMS-Studios/Tarnish.git
cd Tarnish
cargo build
```

Tarnish builds and is tested on Windows and Linux: the CI workflow runs the
tests, clippy and a sample decompile on both for every push and pull request,
so a change that breaks one of them shows up there.

The first build compiles the C++ engine and takes a few minutes; after that
builds are quick. The first decompile also compiles the x86 processor specs
(about a minute, once).

To just use Tarnish, run **`Tarnish.cmd`** (Windows) or **`./tarnish.sh`**
(Linux): it asks whether you want the desktop app or the command line and
starts the existing release build immediately. It builds only the first time,
or when you press **B** (or pass `build`) after changing the code.

### VS Code

Open the folder and accept the recommended extensions (rust-analyzer, C/C++,
Even Better TOML). The workspace includes:

- **Tasks** (Terminal → Run Task): build, release build, test, clippy, build
  the sample binaries, learn std signatures, run the GUI, decompile a sample
  function (with or without its PDB), and the launcher.
- **Debug configs** (Run and Debug): the GUI, the GUI on the sample, and the
  CLI decompiling a function you type in, with and without the PDB.
- **C/C++ IntelliSense** set up for `engine/decompiler`.

## Test subjects

```powershell
cargo build --release -p rusty -p stdref    # rusty with a full PDB, and the std reference
cargo build --profile stripped -p rusty     # rusty as it would ship
tarnish sigs add target/release/stdref.exe  # learn std signatures for this rustc
```

`samples/rusty` is small on purpose: every function exercises one Rust
feature (enums, `Option`/`Result`, slices, trait objects, panics). When you
teach Tarnish something new, add a function to it that shows the feature.

`samples/gopher` is the same for Go (needs [Go](https://go.dev/dl/)); build
it with the "build Go samples" VS Code task, which makes a Windows build with
and without symbols and a stripped Linux build in `target/go`. Functions
there are marked `//go:noinline` so they stay separate.

Pass `--no-pdb` (or tick "Ignore PDB" in the app) to see what Tarnish
recovers from a stripped binary even when the PDB is next to it.

## Where things live

| You want to change... | Look in |
|---|---|
| PE/ELF loading, function discovery | `crates/tarnish/src/loader.rs`, `disasm.rs` |
| Reading PDB types | `pdbtypes.rs` |
| Rust layouts, enums, ABI and signatures | `rusttypes.rs` |
| Trait objects and vtables | `vtables.rs` |
| Library signatures for stripped binaries | `sigs.rs` |
| Panic locations, string literals | `rdata.rs` |
| Rewriting output into Rust (the lens) | `rustify.rs`; standard-library calls (panics, alloc, `?`, `Vec` returns) in `rustidioms.rs`; `print!`/`format!` in `rustfmt.rs` |
| Go: function table, register ABI, type descriptors | `gopclntab.rs`, `goabi.rs`, `gotypes.rs` |
| Go: DWARF names and types | `godwarf.rs` |
| Go: the lens, and runtime calls rewritten as Go | `golens.rs`, `goidioms.rs`; statements rebuilt over several lines (`append`, `fmt.Println` arguments, temporaries) in `gotidy.rs` |
| Go: standard-library signatures for stripped binaries | `gostd.rs`, the table `gostd.tsv` (regenerate with `cd scripts/gostd && go run . > ../../crates/tarnish/src/gostd.tsv`) |
| Opening a binary and decompiling (shared by CLI and GUI) | `session.rs` |
| Binary patching: address to file offset, the small assembler, saving | `patch.rs` (the engine sees patched bytes through `tarnish_write_bytes` in `shim.cc`) |
| Command line | `crates/tarnish/src/main.rs` |
| Desktop app | `crates/tarnish-gui/src/` |
| The C API into the engine | `crates/tarnish-engine/cpp/shim.cc`, `src/lib.rs` |
| The decompiler engine itself | `engine/decompiler/` (see below) |
| The icon | `assets/icon/tarnish.svg`, then `cargo run -p icongen -- --preview sheet.png` to regenerate the PNGs and `.ico` and see every size |

## Before you open a pull request

1. `cargo test -p tarnish -p tarnish-gui` passes.
2. `cargo clippy -p tarnish -p tarnish-gui --all-targets` is clean.
3. You decompiled the functions your change affects, both with the PDB and
   with `--no-pdb`, and compared against the output before your change
   (`--raw` shows the engine's output without Tarnish's rewriting).
4. New lens rules (`rustify.rs`) come with a unit test that feeds in the
   engine's C text and checks the Rust result. The existing tests show the
   pattern.
5. For app changes, include a screenshot. `tarnish-gui --screenshot out.png
   --open <file> --select <function>` renders the window and saves it.

## Releases

Before releasing, write what's new under **Unreleased** in
[CHANGELOG.md](CHANGELOG.md): that section becomes the release notes, along
with the list of commits since the previous release
(`scripts/release-notes.ps1 -Out notes.md` previews them). After the release,
move those items under a heading for it.

A release builds and tests on Windows and Linux, packages each
(`scripts/package.ps1` makes the Windows zip, `scripts/package.sh` the Linux
`.tar.gz`), then publishes both with one `build.json`.

Releases only happen when a maintainer starts one: on GitHub, **Actions →
Release → Run workflow** (choose the branch), or `gh workflow run
release.yml --ref main`. It tests, packages and publishes that branch's
latest commit as `Tarnish <short-hash> (<date>)`; running it again on a
commit that already has a release does nothing. Pushing commits never
publishes anything. The packaging is `scripts/package.ps1`; run it yourself
to try a package (output in `target/dist`). Each release carries a `build.json` that the apps'
update check reads, so a release is also what tells users to update.

Builds are stamped with their commit by `crates/tarnish/build.rs`
(`tarnish::build_info`). Set `TARNISH_NO_UPDATE_CHECK=1` while developing if
the update check gets in your way.

## Changing the engine

`engine/` is derived from Ghidra's decompiler and is under the Apache
License 2.0. Changes there are welcome, with three rules:

- Keep each file's license header.
- When you change a file that hasn't been changed before, add the line
  `/* Modified for Tarnish by RMS Studios, <year>. See engine/README.md. */`
  at the top (`#` instead of `/* */` in `.sinc` files).
- Describe the change under "Changes from upstream" in `engine/README.md`.

The parser sources (`*.y`, `*.l`) and their generated `.cc` files must stay in
sync. If you edit a grammar, regenerate with bison/flex, or make the same edit
in both.

Prefer fixing things on the Tarnish side (`shim.cc`, the Rust crates) when
you can; engine changes are harder to review.

## Style

- Follow the style of the code around you. Lines up to about 120 characters.
- Comments explain *why*: what Rust or the compiler does that makes the code
  necessary. The existing modules are a good model.
- Keep pull requests focused on one thing. Write commit messages that say
  what changed and why.

## Questions and ideas

Ask in [Discussions](https://github.com/RMS-Studios/Tarnish/discussions):
how to use something, whether Tarnish can handle a kind of binary, or an
idea you want to talk through before building it. Issues are for bugs and
concrete feature requests.

## Reporting bugs

Open an issue with:

- what you ran, and what you expected vs what you got
- `tarnish info <file>` output (format, rustc version, PDB or not)
- the decompiled output, with and without `--raw`, for the function involved

Only attach binaries you have the right to share. A small program that
reproduces the problem is best.

Security problems: see [SECURITY.md](SECURITY.md) instead of opening an issue.

## License

By contributing, you agree that your contributions are licensed under the
[Apache License 2.0](LICENSE), as described in its section 5, and that you
have the right to submit them.
