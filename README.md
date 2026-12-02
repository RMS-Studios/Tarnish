<p align="center"><img src="assets/icon/tarnish-128.png" alt="Tarnish" width="112"></p>

# Tarnish

A decompiler that understands Rust and Go, by RMS Studios.

General-purpose decompilers assume binaries came from C or C++. Rust breaks
those assumptions everywhere: `Option`/`Result` come back in two registers,
enums are tagged unions with niche-packed discriminants, slices are
pointer+length pairs, trait objects dispatch through vtables, and LLVM
rewrites the calling convention of internal functions. On Rust code, C-model
decompilers produce output that is technically correct and practically
unreadable. Go has its own calling convention, a runtime that interleaves
stack checks into every function, and strings, slices and interfaces that
are all multi-word values. Tarnish exists to fix that: Rust first, now Go,
Swift next.

```text
C-model output                                   Tarnish
undef8 first_even(i64 param_1, i64 param_2)      fn first_even(param_1: &[i32]) -> Option<i32>
return 1;                                        return Some(uVar1);
return 0;                                        return None;
if (*param_1 == 0)                               if (matches!(param_1, Circle))
(float8)param_1[1] * (float8)param_1[2]          param_1.Rect.w * param_1.Rect.h
(**(code **)(*(i64 *)((i64)&(param_1.ptr)        // dyn Speaker::volume -> Dog, Cat
   ->vtable + iVar3) + 0x18))(...)               param_1.ptr[iVar3 / 0x10].volume()
```

## Screenshots

**Decompile view.** A `dyn Speaker` call rewritten as `.volume()`, with every implementation it can reach, and the trait's vtables on the right.

![Decompiling a function that calls through a trait object](assets/screenshots/decompile.png)

**Listing view.** Disassembly with function labels and clickable jump targets; data sections show as hex.

![The listing view: disassembly of rusty::first_even](assets/screenshots/listing.png)

**Stripped binary, no debug info.** Library functions named from signatures, unnamed functions tagged with the source line they panic at, and an `Option`-style `(0|1, value)` return recovered from how callers use it.

![Decompiling a stripped Rust binary](assets/screenshots/stripped.png)

**Go.** A type switch over an interface: parameter names and types from DWARF, the itab compared against by name, and string literals.

![Decompiling a Go type switch](assets/screenshots/go.png)

## Quick start

Tarnish runs on Windows and Linux (x64). Building it needs Rust and a C++
compiler:

- **Windows:** Rust with the MSVC toolchain, and Visual Studio Build Tools
  with the C++ workload.
- **Linux:** Rust and `g++` (Debian/Ubuntu: `sudo apt install build-essential`).

Everything else is in this repository.

On Windows, double-click **`Tarnish.cmd`** or run it from a terminal; on
Linux, run **`./tarnish.sh`**. It asks whether you want the desktop app or the
command line and starts the existing build right away. It only compiles if
there's no build yet (a few minutes, once) or when you press **B** / pass
`build`; the menu tells you when the source has changed since the last build.
Skip the question with `gui [file]` or `cli <command>`, e.g.
`./tarnish.sh cli info ./some-binary`.

Release downloads come precompiled and never build anything.

## Releases and updates

Releases are published by hand and titled with the commit they were built
from, e.g. **Tarnish 0ca9853 (2026-11-28)**, tagged `build-0ca9853`. Each has
a Windows zip (unzip anywhere, run `Tarnish.cmd`) and a Linux `.tar.gz`
(`tar xzf` it, run `./tarnish.sh`); no Rust needed.

Every build knows the commit it came from: `tarnish --version`, the app's
title bar and its status bar all show it. While the app is open it checks
for a newer build every 5 seconds; when one is out it says so and recommends
updating. **Update** opens the release page; **Ignore** stops it asking until
the next time you start Tarnish. The command line prints a one-line notice
instead. Set `TARNISH_NO_UPDATE_CHECK=1` to turn checks off.

## Build

```powershell
cargo build
cargo build --release -p rusty                 # sample with a full PDB
cargo build --profile stripped -p rusty        # same sample, as shipped
```

The Go sample needs [Go](https://go.dev/dl/) installed; in VS Code, run the
"build Go samples" task, or:

```powershell
cd samples/gopher
go build -trimpath -o ../../target/go/gopher.exe .
go build -trimpath -ldflags="-s -w" -o ../../target/go/gopher-stripped.exe .
```

The first `decompile` compiles the x86 processor specs (about a minute, once).

Working on Tarnish in VS Code: open the folder and accept the recommended
extensions; build, test, run and debug tasks are set up. See
[CONTRIBUTING.md](CONTRIBUTING.md).

## Use

### Desktop app

```powershell
tarnish-gui [file]
```

Open a binary with **Open…** (Ctrl+O) or drop it on the window.

- **Functions** (left): the program's own code first, library code after.
  Unnamed functions show the source line their panics point at
  (`sub_140002050  main.rs:76`). Ctrl+F filters; "Hide library" leaves just
  the program.
- **Sections** (left, second tab): every section of the file with its
  address and permissions; click one to open it in the listing.
- **Decompile / Listing** (center): Decompile shows a function's code; click
  any function name to jump to it. Listing shows the disassembly of code
  sections (function labels, addresses, bytes, instructions, clickable call
  and jump targets) or a hex and ASCII dump of data sections. "Rust lens"
  switches between Tarnish's Rust view and the engine's plain C-style output
  (for Go programs it's the "Go lens").
- **Go to** (Ctrl+G, or G): an address (`0x4b1e60`, `4b1e60`), a `sub_…`
  name or a function name. Back/Forward (Alt+←/→) retrace your steps across
  functions and addresses.
- **Errors** open a prompt that says what Tarnish was doing, why it failed in
  plain words where it can tell, and the raw details to copy into a report.
- **Details** (right): binary info and sections, `dyn` traits with clickable
  implementations, and notes from loading.
- **Ignore PDB** treats the next binary as stripped, to see what Tarnish
  recovers without debug info.
- **Patching**: right-click an instruction in the Listing to NOP it, flip a
  conditional jump (`je` ↔ `jne`), make it always or never jump, or patch it
  with your own bytes or instructions; right-click a function label (or
  press **Patch…** above the decompiled code) to make it return 0 or 1 right
  away. **Patch…** (Ctrl+P) takes an address, a function name or
  `name+0x10`, and shows the bytes before and after. Patches apply at once,
  so the decompile and listing show the patched code; the **Patches** tab
  lists them, Ctrl+Z undoes the last, and **Save patched…** (Ctrl+S) writes
  a copy (`name.patched.exe`). The original file is never changed.
- **Longer code**: instructions longer than the one they replace go in a
  *code cave*, a new executable section Tarnish adds to the file (`.tarnish`
  on Windows; on Linux the `PT_NOTE` segment becomes a loadable one). The
  patched spot jumps there; the cave runs your code, then the original
  instructions the jump covered (re-encoded so their jumps and RIP-relative
  addresses still work), then jumps back. `insert: CODE` runs CODE before
  the instruction and keeps it. The preview says when a patch uses the cave.

The engine runs on its own thread and stays loaded, so moving between
functions is quick and the window never blocks.

### Command line

```powershell
tarnish info      <file>                 # format, rustc version, panic locations
tarnish funcs     <file> [-f text]       # functions; unnamed ones show their source lines
tarnish decompile <file> <function>      # by name, part of a name, sub_<hex> or 0x<addr>
tarnish traits    <file>                 # dyn traits: method slots, implementors, vtables
tarnish sigs add  <exe-with-pdb>...      # learn library signatures for stripped binaries
tarnish patch     <file> -e ADDRESS=CHANGE... [-o out] [--show fn] [--dry-run]
```

`patch` takes one `-e` per change. ADDRESS is `0x...`, a function name, or
`name+0x10`. CHANGE is hex bytes (`90 90`), instructions (`mov eax, 1; ret`,
`jmp 0x140001234`, `je`/`jne`/... , `call`, `push`, `pop`, `xor`/`add`/
`sub`/`cmp`/`test`/`mov` on registers), or a shortcut for the instruction
already there: `nop`, `flip`, `always`, `never`, `ret N`. Instructions longer
than the one they replace run from a code cave added to the file, and
`insert: CODE` runs CODE before the instruction there. A change shorter
than the instructions it covers is padded with `nop`s, the PE checksum is
updated when the file has one, and the patched copy is saved next to the
original unless `-o` says where:

```powershell
tarnish patch app.exe -e "check_license=ret 1" -o app.cracked.exe
tarnish patch app.exe -e "main+0x1c=flip" --show main --dry-run
tarnish patch app.exe -e "check_license=insert: mov ecx, 1" -o app.patched.exe
```

Global flags: `--no-pdb` treats a binary as stripped even if its PDB exists;
`decompile --raw` shows the engine's output without Tarnish's Rust analysis.

## What Tarnish adds

### With debug info (PDB)

- **Rust types** (`pdbtypes.rs`, `rusttypes.rs`). rustc encodes enums as
  `enum2$<T>` unions with per-variant `DISCR_EXACT` / `DISCR_BEGIN..END`
  constants. Tarnish turns them into engine types with Rust names, covering
  tagged enums, overlapping payloads and niche encodings
  (`Result<u16, String>`, where `Ok` is `0xffffffffffffffff` in the `String`'s
  capacity field).
- **Rust's ABI.** Every function's signature is locked to the storage Rust
  actually uses: scalar pairs split across two registers, large values through
  a hidden return slot.
- **Signatures LLVM rewrote.** LLVM may drop arguments of internal functions or
  replace a pointer argument with what it points at. When a declared signature
  leaves registers unexplained, Tarnish falls back to inferring the parameters
  and says so.
- **Trait objects** (`vtables.rs`). Vtable slots are named from the functions
  they point at. Fat pointers get typed vtables, `dyn` calls become method
  calls with their possible targets listed, impl functions are renamed
  (`rusty::impl$0::volume` -> `<Dog as Speaker>::volume`), and vtable
  constants print as `&<Dog as Speaker>::{vtable}`.

### Without debug info (stripped)

- **Library signatures** (`sigs.rs`). Position-independent fingerprints of
  std/core/alloc functions, learned from any binary with a PDB and keyed by
  the rustc commit embedded in the target. On the stripped sample, signatures
  learned from a *different* program (`samples/stdref`) named 211 functions,
  209 exactly right and 2 byte-identical twins.
- **Function discovery** (`disasm.rs`). Leaf functions have no unwind entry;
  they are found as call and tail-jump targets.
- **Pair returns from call sites.** If a caller reads RDX right after a call,
  the callee returns a Rust scalar pair. This recovers `Some(x)`'s payload
  with no debug info at all, and when every return is `(0, _)` or `(1, x)`
  the lens calls it what it is: `fn sub_140001260(..) -> Option<u32>`,
  `return Some(uVar1);`, `return None;`.
- **Panic locations** (`rdata.rs`). Every possible panic embeds
  `Location { file, line, col }`, so unnamed functions are tied to the
  program's own source: `sub_140002050  [src\main.rs:76]`.
- **String literals.** Rust strings are pointer+length, not NUL-terminated;
  `x.ptr = 0x14001d478; x.len = 4;` becomes `x = "8080";`.

### Go

Most of this needs no debug info: the runtime itself depends on the tables
Tarnish reads, so they survive `-ldflags="-s -w"`. When the binary does keep
its DWARF (plain `go build` does), Tarnish uses that too.

```go
// with DWARF
func main.firstWord(s string) (string, error)
  rVar3[0] = strings.TrimSpace(s);
  ...
  rVar4[1].data = main.ErrEmpty[1];
  rVar4[1].tab = main.ErrEmpty[0];
  return "", rVar4[1];

// stripped
func main.greet(param_1 undef8, param_2 undef8) (undef8, undef8)
  rVar1 = "hello, " + unsafe.String(param_1, param_2) + "!";
```

- **Function table** (`gopclntab.rs`). `runtime.pclntab` gives every function
  its name, exact bounds and source file and line, on Windows and Linux, for
  Go 1.16 and later.
- **Register ABI** (`goabi.rs`). Go 1.17+ passes arguments in RAX, RBX, RCX,
  RDI, RSI, R8-R11 and X0-X14. Before growing its stack, every function spills
  its argument registers in order; Tarnish reads that spill to lock each
  function's exact inputs, so calls show their arguments. Results come from
  the callers: Go clobbers every register on a call, so whatever a caller
  reads right after one (RAX, RBX, ... or X0, ...) is a result. Closures get
  their context pointer (RDX) as `closure`.
- **DWARF** (`godwarf.rs`), when present: real parameter and result names and
  types (`func main.describe(s main.Shape) string`), Go's structs for
  strings, slices and interfaces (`xs.len`, `s.tab->Hash`), and global
  variables by name from the symbol table (`main.ErrEmpty`).
- **Runtime control flow.** `runtime.morestack` and the panic functions are
  marked as never returning, so the stack check and bounds checks don't turn
  bodies into loops.
- **Type descriptors** (`gotypes.rs`). Found through `runtime.moduledata`;
  addresses of types and itabs print as `type(main.Circle)` and
  `itab(main.Rect, main.Shape)`, which makes type switches and interface
  conversions readable.
- **The Go lens** (`golens.rs`): no stack-check or write-barrier
  boilerplate, Go signatures, `return a, b;`, string literals
  (`fmt.Sprintf("%s r=%g", ...)`, `key = "total"`), `nil` and `""`, static
  strings as `&"rect"`, and runtime calls as the Go they came from
  (`goidioms.rs`): `make(map[string]int)`, `&m[k]`, `delete(m, k)`,
  `make(chan int, n)`, `c <- v`, `close(c)`, `go f()`, `a + b`, `new(T)`,
  `any(x)`, `panic("negative")`, and `growslice(..) /* append */`.
- **Interface method calls** by name when the variable's interface type is
  known: `(*(code *)s.tab->Fun[0])(s.data)` becomes `s.Area()`, with method
  names read from the interface's runtime type descriptor.

### The Rust lens

`rustify.rs` rewrites the engine's C-shaped output using all of the above:
enum constructors (`return Some(x)`, `__ret = Ok(v)`), `matches!` tag checks,
union fields re-mapped to the variant a branch has established, tuples, `dyn`
method calls, `fn name(param: &T) -> R` signatures, and readable names for
locals. `rustidioms.rs` turns standard-library calls back into Rust: panics
become `panic!("attempt to divide by zero"); // src\main.rs:76:5` (also
bounds checks, `unwrap`, overflow and slice errors, which are marked as never
returning so the trap after them disappears), allocation reads `alloc(size,
align)` / `dealloc(..)`, and printing reads `print!(...)`.

## Layout

| Path | What |
|---|---|
| `crates/tarnish` | The library (`Session`) with all Rust-aware analysis, and the `tarnish` CLI. |
| `crates/tarnish-gui` | The desktop app (egui). |
| `crates/tarnish-engine` | Builds the engine, plus `cpp/shim.cc`, the C API Tarnish drives it through. |
| `engine/decompiler` | The decompiler engine (C++), derived from Ghidra. See Credits. |
| `engine/specs/x86` | x86 processor specifications for the engine. |
| `samples/rusty` | Test subject: enums, `Option`/`Result`, trait objects, panics. |
| `samples/stdref` | Reference program that `tarnish sigs add` learns std signatures from. |
| `samples/gopher` | Go test subject: multiple results, strings, slices, interfaces, closures, panics. |
| `assets/icon` | The Tarnish icon: `tarnish.svg` and the PNG / `.ico` files rendered from it. |
| `tools/icongen` | Renders the icon files from the SVG (`cargo run -p icongen`). |

## Known gaps

- Stripped binaries: `Option` is inferred from `(0|1, value)` returns, but
  other enum *types* aren't recovered yet, and callers still see the pair.
- `print!`/`println!`/`format!` arguments are put back from the stack array
  in the common shapes; when one can't be traced it shows as `_`. Debug vs
  Display vs hex is guessed from where the formatting function lives.
- Niche enums whose payload is a whole struct (`Err(String)`) still show bytes
  through the wrong variant inside the `else` branch.
- The LLVM-signature check only covers the function being decompiled; a
  `&dyn` argument LLVM split into separate method arguments is put back
  from its first call site.
- Patching assembles a small set of x86 instructions; anything else goes in
  as hex bytes. A code cave needs room for one more section header (PE) or a
  `PT_NOTE` segment (ELF); a signed PE loses its signature. The jump into
  the cave takes 5 bytes, so it's refused where another jump lands inside
  them.
- `dyn` calls are rewritten for the two shapes seen so far.
- The lens is text-based; it only rewrites shapes it fully recognises.
- Go without DWARF: result types are only known for the standard library
  and for the program's functions whose bodies show them (strings, slices);
  other results are `undef8` words. Signatures worked out from a body reach
  the callers decompiled after it.
- Go interface calls are named only with DWARF (the interface type has to be
  known); without it the call keeps its result but shows as an itab slot.
- Go assembly functions keep inferred arguments; their DWARF lists none.
- Go on 32-bit x86 gets names and source lines but not argument recovery
  (it passes arguments on the stack).

## Contributing

Questions and ideas go in [Discussions](https://github.com/RMS-Studios/Tarnish/discussions);
bugs go in [Issues](https://github.com/RMS-Studios/Tarnish/issues). See
[CONTRIBUTING.md](CONTRIBUTING.md) for setup, where things live and what a
pull request needs. Please follow the [Code of Conduct](CODE_OF_CONDUCT.md),
and report security issues as described in [SECURITY.md](SECURITY.md).

## Credits

Tarnish's decompiler engine is derived from the decompiler in
[Ghidra](https://github.com/NationalSecurityAgency/ghidra), developed by the
National Security Agency and released under the Apache License 2.0. Ghidra's
decompiler does the core work of turning machine code into structured C:
lifting instructions through its processor specifications, data-flow analysis,
control-flow structuring, and type propagation. Tarnish would not exist
without it.

Changes made to the engine for Tarnish (details in `engine/README.md`):

- Vendored only the decompiler core, its processor-spec compiler, zlib and
  the x86 specifications. Dropped the parts Tarnish doesn't use: the Java
  protocol front end, the console programs, GNU BFD loaders and the rule
  compiler.
- Renamed the C++ namespace `ghidra` to `tarnish`.
- Fixed 64-bit number parsing on Windows (`stoul`/`strtoul` are 32-bit there),
  which broke compiling the x86-64 specification natively.
- Pointed the install-layout lookup at Tarnish and cleaned up comments.

What Tarnish adds on top (`crates/`): the C API and direct memory loading,
Rust-named core types, exact-storage signature locking, PDB type import, Rust
ABI and enum modelling, trait-object recovery, library signatures, function
discovery, call-site pair-return inference, panic-location and string
recovery, the Rust lens, and Go support (function table, register ABI, type
descriptors and the Go lens).

## License

Apache License 2.0, see [LICENSE](LICENSE). See [NOTICE](NOTICE) for
attribution, and [engine/NOTICE](engine/NOTICE) for the engine's original
notice.
