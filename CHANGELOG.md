# Changelog

What's new in each Tarnish release. Releases are named after the commit they
were built from (e.g. `Tarnish 0ca9853 (2026-11-28)`).

Add notable changes under **Unreleased** as you make them. When a release is
published, its notes are taken from that section; afterwards, move the items
under a heading for that release (`## Tarnish <hash> (<date>)`) and leave
**Unreleased** empty for the next one.

## Unreleased

### Patching
- Patch the open program and save a patched copy. In the desktop app, right-click an instruction in the Listing to NOP it, flip a conditional jump, make it always or never jump, or patch it; right-click a function label to make it return 0 or 1 right away. **Patch…** (Ctrl+P) takes an address, function name or `name+0x10` and shows the bytes before and after; the **Patches** tab lists changes, Ctrl+Z undoes the last, **Save patched…** (Ctrl+S) writes `name.patched.exe`. The original is never overwritten.
- Patches apply at once: the decompile and listing show the patched code (the engine now takes byte changes in place and forgets the instructions it had parsed).
- A change can be hex bytes, instructions (`mov eax, 1; ret`, `jmp`/`jcc`/`call` to an address, `push`/`pop`, `xor`/`add`/`sub`/`cmp`/`test`/`mov` on registers) or a shortcut (`nop`, `flip`, `always`, `never`, `ret N`). Short changes are padded with `nop`s to the end of the instruction they cut into; the PE checksum is updated when the file has one.
- `tarnish patch <file> -e ADDRESS=CHANGE... [-o out] [--show fn] [--dry-run]` does the same from the command line.
- Code longer than what it replaces goes in a code cave: a new executable section (`.tarnish`) on Windows, or the `PT_NOTE` segment turned into a loadable one on Linux. The patched spot becomes `jmp cave`; the cave runs the new code, then the original instructions the jump covered (re-encoded, so relative jumps and RIP-relative operands still reach the same places), then jumps back. `insert: CODE` adds code before an instruction and keeps it. The cave shows in Sections and the decompile follows it. Undo takes back the whole edit.
- CI patches the Rust sample through the cave on Windows and Linux and runs it.

### Fixes
- `&dyn Trait` arguments LLVM split into the data pointer plus the methods the function calls (`shout(s, vtable.volume, vtable.louder, n)`) read as the source again: `fn shout(param_1: &dyn Speaker, param_4: u32)` with `param_1.louder(param_4) + param_1.volume()`. The vtable slots come from the first call site.
- Functions with misread jump tables (`std::path::Components::next` and `eq`) decompiled to an error. Jump-table targets outside the function's known bounds are now cut off, and flow that reaches bytes outside the file stops there with a warning instead of failing the whole function.
- The "parameters inferred" note no longer disappears the second time a function is decompiled.
- `return 7;` was dropped by the declaration cleanup, which took it for a variable declaration.
- Stripped Go: interface method calls keep their results (`fVar1 = ...(param_1[1]); t = fVar1 + t`), with argument and result registers read from the code around the call.
- Stripped Go: signatures worked out from a function's body (`func main.greet(param_1 string) string`) are given to the engine, so callers get `sVar6 = main.greet("gopher")` and `slVar8 = main.squares(4)` instead of words. The program's own callees are decompiled first for this.

### Rust
- `println!`, `print!`, `eprintln!` and `format!` come back with their format strings and arguments: `println!("{} = {}", param_1, param_2)` and `Err(format!("out of range: {}", n))` instead of a call with an argument array built on the stack. Tarnish reads rustc's compact format templates, including width, precision and flags (`{:.2}`, `{:08x}`).
- `?` on a `Result`: the branch that copies the error out of the callee's result is `return Err(e); // ?`.
- A `Vec` or `String` returned through the hidden return slot is `return Vec::from_raw_parts(ptr, len, cap)`; growth calls read `RawVec::grow_one` / `RawVec::reserve`, without allocator noise in the names. MSVC's unwind marker stores are gone.
- Standard-library functions no longer lose their arguments with a PDB: Rust's std is shipped with line tables only, which gives every function the placeholder type `void ()`. Tarnish used to lock that in, so calls showed as `_print()` and panics as `panic!("...", _, _)`; panics now show their real values, like `the len is {} but the index is {}", len, i`.
- Fixed: a function returning `HashMap` hung the decompiler. std's `HashMap` wraps hashbrown's, both shortened to the same name, which made a struct that contains itself; clashing type names now get their crate in front (`hashbrown::HashMap<..>`).
- Fixed: functions with an argument split between the last register and the stack (a fourth `&str` on Windows, as in `fn f(a: &str, b: &str) -> Result<..>`) lost their PDB signature.
- Long return types no longer break the `fn name(..) -> T` signature.

### Go
- Stripped Go binaries get the standard library's signatures: calls into about 2,000 exported functions and methods (`strings`, `fmt`, `os`, `strconv`, `time`, `net/http`, ...) are typed, so `strings.TrimSpace(s)` takes and returns a `string` and `strconv.Atoi` returns `(int, error)`. The table is `crates/tarnish/src/gostd.tsv`, written by `scripts/gostd`.
- Stripped functions' own signatures are filled in from how their bodies use them: two words only ever read as a string become a `string` parameter, `return p, len(p), cap(p)` becomes a slice result, and string returns a `string` result. `func main.greet(param_1 undef8, param_2 undef8) (undef8, undef8)` is now `func main.greet(param_1 string) string`.
- `append` reads as `out = append(out, i * i)` instead of the length bump, `growslice` call and store it compiles to.
- `fmt.Println("rect", w, h)`: the `...any` arguments the compiler builds on the stack, one type and data word at a time, are put back as arguments. `fmt.Fprintln(os.Stdout, ...)` is shown as the `fmt.Println(...)` it came from (same for `Print` and `Printf`).
- Interface method calls keep their results: `t += s.Area()` used to lose the `float64` because the engine saw an indirect call with no prototype. The method's signature now comes from the interface's type descriptor and is set on each such call.
- Slices, strings and interfaces assigned a field at a time are assigned whole: `s = text`, `x = arr[:5]`, `w = io.Writer(os.Stdout)`, `return "", main.ErrEmpty`. String literals and other temporaries used once are put back where they are used.
- `main.main` and package initialisers no longer appear to return whatever their last call returned. Write barriers are dropped in stripped binaries too.

## Tarnish 98d14a9 (2026-12-01)

Tarnish now decompiles Go as well as Rust, and runs on Linux as well as Windows.

### Linux
- Tarnish builds and runs on Linux (x64): releases now include `Tarnish-<hash>-linux-x64.tar.gz` with a `tarnish.sh` launcher, and `./tarnish.sh` in a source checkout works like `Tarnish.cmd`.
- A CI workflow builds and tests Windows and Linux on every push and pull request.

### Go
- Every Go function gets its name, exact bounds and source file and line from Go's own function table (`runtime.pclntab`), even in binaries built with `-ldflags="-s -w"`. Works for Windows and Linux, Go 1.16 and later.
- Arguments follow Go's register calling convention, read from the spill code each function has, so calls show what they pass: `strings.TrimSpace(param_1,param_2)`.
- Go's runtime panics and stack-growth check are marked as never returning, so function bodies no longer come out as one big loop.
- A Go lens: drops the stack-check boilerplate, prints Go-style signatures (`func main.divmod(param_1 int64, param_2 int64) (undef8, undef8)`), multiple results as `return a, b;`, string arguments as literals, and type descriptors and itabs by name (`itab(main.Rect, main.Shape)`, `new(int)`, `&"rect"`).
- The desktop app sorts a Go program's own packages first, shows each function's source line, and switches to a "Go lens" toggle.
- Reads Go's DWARF when it's there (plain `go build` keeps it): real parameter and result names and types, like `func main.describe(s main.Shape) string`, with field access on strings, slices and interfaces (`xs.len`, `s.tab->Hash`).
- Without DWARF, results are counted from how callers use them, including float results, so `totalArea` returns `float64` and `divmod` returns two values.
- Runtime calls read as Go: `make(map[string]int)`, `&m[k]`, `delete(m, k)`, `make(chan int, n)`, `c <- v`, `close(c)`, `go f()`, `a + b`, `panic("negative")`; in stripped binaries a string variable shows as `unsafe.String(ptr, len)`.
- Global variables are named from the symbol table when there is one (`main.ErrEmpty`), for Go and other binaries that keep COFF or ELF symbols.
- Write-barrier blocks and argument spills are hidden; closures show their context pointer as `closure`; `nil` and `""` print as such.
- Interface method calls show by name with DWARF: `shapes.array[i].Area()` instead of a call through `tab->Fun[0]`.
- `any(x)` for interface boxing, `new(T)` for Go's specialised allocators, and `growslice(...) /* append */`.

### Rust
- Panics read as Rust: `panic!("attempt to divide by zero"); // src\main.rs:76:5`, plus index out of bounds, `unwrap` on `None`/`Err`, overflow and slice errors. Panicking functions are marked as never returning, so the trap after them no longer shows as `invalidInstructionException()`.
- Stripped binaries: a function whose returns are all `(0, _)` or `(1, x)` is shown as returning `Option`, with `Some(x)` and `None`.
- Allocation reads `alloc(size, align)` / `dealloc(...)`, printing reads `print!(...)`, and the allocator's marker call is hidden.

## Tarnish d71ff28 (2026-11-28)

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
