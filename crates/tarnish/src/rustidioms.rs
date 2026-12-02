//! Rust standard-library calls rewritten as the Rust they came from.
//!
//! - Panics: rustc lowers `a / b`, `xs[i]`, `.unwrap()`, overflow checks and
//!   `panic!` to calls into `core::panicking` and friends. Shown as
//!   `panic!("attempt to divide by zero")`, keeping the `loc!(...)` source
//!   location when the call has one.
//! - `Option`-like returns in stripped binaries: a function whose every
//!   return is `(0, _)` or `(1, x)` returns `Option`: `None` / `Some(x)`.

use regex::Regex;
use std::sync::LazyLock;

/// Functions that never return. Without this the engine continues past a
/// panic into the trap rustc puts after it
/// (`invalidInstructionException()`).
pub fn is_noreturn(name: &str) -> bool {
    name.starts_with("core::panicking::")
        || name.starts_with("std::panicking::begin_panic")
        || name.starts_with("std::panicking::rust_panic")
        || name == "std::process::abort"
        || name == "core::option::unwrap_failed"
        || name == "core::option::expect_failed"
        || name == "core::result::unwrap_failed"
        || name.starts_with("core::slice::index::slice_") && name.ends_with("_fail")
        || name.starts_with("core::str::slice_error_fail")
        || name == "alloc::raw_vec::handle_error"
        || name == "alloc::raw_vec::capacity_overflow"
        || name == "alloc::alloc::handle_alloc_error"
}

/// The message a panicking function prints, given its arguments.
fn message(name: &str, args: &[String]) -> Option<String> {
    let arg = |k: usize| args.get(k).cloned().unwrap_or_else(|| "_".into());
    let q = |s: &str| format!("\"{s}\"");
    Some(match name {
        "core::panicking::panic_bounds_check" => {
            format!("\"index out of bounds: the len is {{}} but the index is {{}}\", {}, {}", arg(1), arg(0))
        }
        "core::option::unwrap_failed" => q("called `Option::unwrap()` on a `None` value"),
        "core::result::unwrap_failed" => q("called `Result::unwrap()` on an `Err` value"),
        // (msg_ptr, msg_len, location): the lens has usually merged the
        // first two into a literal already.
        "core::option::expect_failed" | "core::panicking::panic" => match args.first() {
            Some(s) if s.starts_with('"') => s.clone(),
            _ => q("explicit panic"),
        },
        "core::panicking::panic_fmt" => q("{formatted message}"),
        "core::slice::index::slice_end_index_len_fail" => {
            format!("\"range end index {{}} out of range for slice of length {{}}\", {}, {}", arg(0), arg(1))
        }
        "core::slice::index::slice_start_index_len_fail" => {
            format!("\"range start index {{}} out of range for slice of length {{}}\", {}, {}", arg(0), arg(1))
        }
        "core::slice::index::slice_index_order_fail" => {
            format!("\"slice index starts at {{}} but ends at {{}}\", {}, {}", arg(0), arg(1))
        }
        "core::str::slice_error_fail" => q("byte index is not a char boundary or out of range"),
        "alloc::raw_vec::capacity_overflow" => q("capacity overflow"),
        n => {
            let op = n.strip_prefix("core::panicking::panic_const::panic_const_")?;
            let text = match op {
                "div_by_zero" => "attempt to divide by zero",
                "rem_by_zero" => "attempt to calculate the remainder with a divisor of zero",
                "add_overflow" => "attempt to add with overflow",
                "sub_overflow" => "attempt to subtract with overflow",
                "mul_overflow" => "attempt to multiply with overflow",
                "div_overflow" => "attempt to divide with overflow",
                "rem_overflow" => "attempt to calculate the remainder with overflow",
                "neg_overflow" => "attempt to negate with overflow",
                "shl_overflow" => "attempt to shift left with overflow",
                "shr_overflow" => "attempt to shift right with overflow",
                "async_fn_resumed" => "`async fn` resumed after completion",
                _ => return None,
            };
            q(text)
        }
    })
}

/// Allocation and printing:
/// - `__rustc::__rust_alloc(0x20,8)` -> `alloc(0x20,8)` (size, alignment); same for
///   dealloc, realloc and alloc_zeroed
/// - `__rust_no_alloc_shim_is_unstable_v2();` (a link-time marker call) disappears
/// - `std::io::stdio::_print(args)` -> `print!(args)`: what `print!`/`println!` call
pub fn runtime_calls(lines: Vec<String>) -> Vec<String> {
    lines
        .into_iter()
        .filter(|l| !l.trim_start().starts_with("__rustc::__rust_no_alloc_shim_is_unstable"))
        .map(|l| {
            if !l.contains("__rust") && !l.contains("_print(") {
                return l;
            }
            l.replace("__rustc::__rust_alloc_zeroed(", "alloc_zeroed(")
                .replace("__rustc::__rust_alloc(", "alloc(")
                .replace("__rustc::__rust_dealloc(", "dealloc(")
                .replace("__rustc::__rust_realloc(", "realloc(")
                .replace("std::io::stdio::_print()", "print!(...)")
                .replace("std::io::stdio::_print(", "print!(")
                .replace("std::io::stdio::_eprint()", "eprint!(...)")
                .replace("std::io::stdio::_eprint(", "eprint!(")
        })
        .collect()
}

/// `core::panicking::panic_const::panic_const_div_by_zero(loc!("main.rs:76:5"));`
/// -> `panic!("attempt to divide by zero"); // main.rs:76:5`
pub fn panics(line: &str) -> String {
    static CALL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(\s*)([\w:]+)\((.*)\);$").unwrap());
    let Some(m) = CALL.captures(line) else { return line.to_string() };
    let name = &m[2];
    if !is_noreturn(name) {
        return line.to_string();
    }
    let mut args = split_top(&m[3]);
    // The source location is the last argument when the engine shows it.
    let loc = args.last().and_then(|a| a.strip_prefix("loc!(\"")?.strip_suffix("\")").map(|s| s.replace("\\\\", "\\")));
    if loc.is_some() {
        args.pop();
    }
    let Some(msg) = message(name, &args) else { return line.to_string() };
    match loc {
        Some(l) => format!("{}panic!({msg}); // {l}", &m[1]),
        None => format!("{}panic!({msg});", &m[1]),
    }
}

/// Drops the engine's "does not return" comment above an explicit panic,
/// which says the same thing.
pub fn drop_noreturn_notes(lines: Vec<String>, is_panic: impl Fn(&str) -> bool) -> Vec<String> {
    let mut out: Vec<String> = Vec::with_capacity(lines.len());
    for l in lines {
        if is_panic(l.trim_start()) && out.last().is_some_and(|p| p.trim() == "/* WARNING: Subroutine does not return */") {
            out.pop();
        }
        out.push(l);
    }
    out
}

/// Arguments of a call (or parameters of a signature), split at top-level commas.
pub(crate) fn split_args(s: &str) -> Vec<String> {
    split_top(s)
}

fn split_top(s: &str) -> Vec<String> {
    let (mut out, mut cur, mut depth, mut in_str, mut prev) = (vec![], String::new(), 0i32, false, '\0');
    for c in s.chars() {
        if in_str {
            in_str = !(c == '"' && prev != '\\');
        } else {
            match c {
                '"' => in_str = true,
                '(' | '[' | '<' => depth += 1,
                ')' | ']' | '>' => depth -= 1,
                ',' if depth == 0 => {
                    out.push(std::mem::take(&mut cur).trim().to_string());
                    prev = c;
                    continue;
                }
                _ => {}
            }
        }
        cur.push(c);
        prev = c;
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

/// Stripped binaries: `fn f(..) -> (u32, u32)` whose every return is
/// `return (0, _);` or `return (1, x);` becomes `-> Option<u32>` with
/// `None` / `Some(x)`. Returns whether it rewrote anything.
pub fn option_returns(lines: &mut [String]) -> bool {
    static SIG_RET: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"-> \((u8|u16|u32|u64), (\w+)\)$").unwrap());
    static RET: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(\s*)return \((0|1), (.+)\);$").unwrap());
    let Some(sig) = lines.iter().position(|l| l.starts_with("fn ") && SIG_RET.is_match(l)) else { return false };
    let rets: Vec<usize> = lines.iter().enumerate().filter(|(_, l)| l.trim_start().starts_with("return")).map(|(k, _)| k).collect();
    if rets.is_empty() || !rets.iter().all(|&k| RET.is_match(&lines[k])) {
        return false;
    }
    // Both arms present, or it's just a pair that happens to start with a constant.
    let some = rets.iter().any(|&k| &RET.captures(&lines[k]).unwrap()[2] == "1");
    let none = rets.iter().any(|&k| &RET.captures(&lines[k]).unwrap()[2] == "0");
    if !(some && none) {
        return false;
    }
    for &k in &rets {
        let m = RET.captures(&lines[k]).unwrap();
        lines[k] = if &m[2] == "1" { format!("{}return Some({});", &m[1], &m[3]) } else { format!("{}return None;", &m[1]) };
    }
    let payload = SIG_RET.captures(&lines[sig]).unwrap()[2].to_string();
    lines[sig] = SIG_RET.replace(&lines[sig], format!("-> Option<{payload}>").as_str()).into_owned();
    true
}

/// Standard-library plumbing, in the shape the source had it:
/// - allocator noise: `RawVec<i32,alloc::alloc::Global>` -> `RawVec<i32>`,
///   and the growth calls behind `push`/`extend` named `RawVec::grow_one`
///   / `RawVec::reserve`
/// - the MSVC unwind marker `uStack_48 = 0xfffffffffffffffe;` disappears
/// - a `Vec`/`String` written field by field into the return slot becomes
///   `return Vec::from_raw_parts(ptr, len, cap);`
/// - with a hidden return slot, a final `return (T *)x;` is `return __ret;`
/// - `?`: the branch that copies an `Err` out of a callee's `Result` into
///   the return slot becomes `return Err(e);`
pub fn std_plumbing(lines: Vec<String>) -> Vec<String> {
    static RAWVEC: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"alloc::raw_vec::(?:RawVec<[^()]*?>|impl\$\d+)::(?:\w+::)*(grow_one|do_reserve_and_handle|reserve|finish_grow)(?:<[^()]*>)?\(").unwrap()
    });
    static MARKER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s*(\w+) = 0xfffffffffffffffe;$").unwrap());
    let mut lines: Vec<String> = lines
        .into_iter()
        .map(|l| {
            if !l.contains("alloc::") {
                return l;
            }
            let l = l.replace(",alloc::alloc::Global", "").replace("<alloc::alloc::Global>", "");
            RAWVEC
                .replace_all(&l, |c: &regex::Captures| {
                    let f = if &c[1] == "do_reserve_and_handle" { "reserve" } else { &c[1] };
                    format!("RawVec::{f}(")
                })
                .into_owned()
        })
        .collect();

    // Unwind markers nothing reads.
    let markers: Vec<String> = lines.iter().filter_map(|l| MARKER.captures(l)).map(|c| c[1].to_string()).collect();
    for m in markers {
        let word = Regex::new(&format!(r"\b{}\b", regex::escape(&m))).unwrap();
        let uses = lines.iter().filter(|l| word.is_match(l)).count();
        let decl = lines.iter().filter(|l| word.is_match(l) && is_decl(l)).count();
        if uses == 1 + decl {
            lines.retain(|l| !word.is_match(l));
        }
    }

    lines = raw_parts_returns(lines);
    if lines.iter().any(|l| l.contains("__ret")) {
        static RET_CAST: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(\s*)return \([^()]*\*\).+;$").unwrap());
        for l in lines.iter_mut() {
            if let Some(c) = RET_CAST.captures(l) {
                *l = format!("{}return __ret;", &c[1]);
            }
        }
    }
    err_propagation(lines)
}

/// A local declaration at the top of a body: `  Type name;`.
pub(crate) fn is_decl(l: &str) -> bool {
    static DECL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^  [A-Za-z_&\[(][^=;()]*?[ *][A-Za-z_]\w*;$").unwrap());
    const KEYWORDS: [&str; 6] = ["return ", "goto ", "break", "continue", "do ", "else"];
    DECL.is_match(l) && !KEYWORDS.iter().any(|k| l.trim_start().starts_with(k))
}

/// `__ret->len = A; __ret->buf.inner.cap.0 = B; __ret->buf.inner.ptr.pointer = C;`
/// (any order, `vec.` in front for a `String`), then `return x;` ->
/// `return Vec::from_raw_parts(C, A, B);`
fn raw_parts_returns(lines: Vec<String>) -> Vec<String> {
    static FIELD: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^(\s*)__ret(?:->|\.)(vec\.)?(len|buf\.inner\.cap\.0|buf\.inner\.ptr\.pointer) = (.+);$").unwrap()
    });
    static CAST: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\([^()]*\)").unwrap());
    let mut out: Vec<String> = Vec::with_capacity(lines.len());
    let mut i = 0;
    while i < lines.len() {
        let group: Vec<_> = lines[i..].iter().take(3).map_while(|l| FIELD.captures(l)).collect();
        let ok = group.len() == 3
            && group.iter().all(|g| g.get(2).is_some() == group[0].get(2).is_some())
            && ["len", "buf.inner.cap.0", "buf.inner.ptr.pointer"].iter().all(|f| group.iter().any(|g| &g[3] == *f));
        if !ok {
            out.push(lines[i].clone());
            i += 1;
            continue;
        }
        let get = |f: &str| {
            let v = group.iter().find(|g| &g[3] == f).map(|g| g[4].to_string()).unwrap_or_default();
            CAST.replace(&v, "").trim().to_string()
        };
        let ty = if group[0].get(2).is_some() { "String" } else { "Vec" };
        let indent = group[0][1].to_string();
        let value = format!("{ty}::from_raw_parts({}, {}, {})", get("buf.inner.ptr.pointer"), get("len"), get("buf.inner.cap.0"));
        let next_is_return = lines.get(i + 3).is_some_and(|l| l.trim_start().starts_with("return ") || l.trim() == "return;");
        if next_is_return {
            out.push(format!("{indent}return {value};"));
            i += 4;
        } else {
            out.push(format!("{indent}__ret = {value};"));
            i += 3;
        }
    }
    out
}

/// `?` on a `Result`: after `f(&r, ..)`, the arm of `if (matches!(r, Ok))`
/// that only copies `r` into the return slot is `return Err(r.Err.0);`.
fn err_propagation(lines: Vec<String>) -> Vec<String> {
    static IF: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(\s*)if \((!?)matches!\((\w+), (Ok|Err)\)\) \{$").unwrap());
    let block_end = |lines: &[String], open: usize, indent: &str| -> Option<usize> {
        let close = format!("{indent}}}");
        (open + 1..lines.len()).find(|&j| lines[j] == close)
    };
    let mut lines = lines;
    let mut i = 0;
    while i < lines.len() {
        let Some(m) = IF.captures(&lines[i]) else {
            i += 1;
            continue;
        };
        let indent = m[1].to_string();
        let var = m[3].to_string();
        let then_is_ok = m[2].is_empty() == (&m[4] == "Ok");
        let Some(then_end) = block_end(&lines, i, &indent) else {
            i += 1;
            continue;
        };
        let range = if then_is_ok {
            let has_else = lines.get(then_end + 1).is_some_and(|l| *l == format!("{indent}else {{"));
            has_else.then(|| block_end(&lines, then_end + 1, &indent)).flatten().map(|else_end| (then_end + 2, else_end))
        } else {
            Some((i + 1, then_end))
        };
        if let Some((from, to)) = range {
            if is_err_copy(&lines[from..to], &var) {
                let field = if lines[from..to].iter().any(|l| l.contains(&format!("{var}.Err.0"))) { ".Err.0" } else { "" };
                lines.splice(from..to, [format!("{indent}  return Err({var}{field}); // ?")]);
            }
        }
        i += 1;
    }
    lines
}

/// Every statement copies part of `var` into the return slot (or into a
/// temporary), and at least one writes the slot.
fn is_err_copy(block: &[String], var: &str) -> bool {
    let word = Regex::new(&format!(r"\b{}\b", regex::escape(var))).unwrap();
    let stmts: Vec<&str> = block.iter().map(|l| l.trim()).filter(|l| !l.is_empty() && *l != ";").collect();
    if stmts.is_empty() {
        return false;
    }
    let mut writes_ret = false;
    for s in stmts {
        let s = s.trim_end_matches(';').trim();
        let Some((lhs, rhs)) = s.split_once(" = ") else { return false };
        // Plain copies only: casts and CONCATs of `var`'s parts, no calls.
        let call = rhs.match_indices('(').any(|(k, _)| {
            let before = &rhs[..k];
            let w = before.rsplit(|c: char| !(c.is_alphanumeric() || c == '_')).next().unwrap_or("");
            !w.is_empty() && !w.starts_with("CONCAT")
        });
        if !word.is_match(rhs) || call {
            return false;
        }
        if lhs.contains("__ret") {
            writes_ret = true;
        } else if !lhs.chars().all(|c| c.is_alphanumeric() || c == '_') {
            return false;
        }
    }
    writes_ret
}

/// Last touches on returns through the hidden return slot:
/// - in a function returning `Result<T, String>`, a `String` stored straight
///   into the slot (`__ret = format!(..)`) is the `Err` (the `Ok` tag lives in
///   the `String`'s capacity niche)
/// - `__ret = v;` right before `return __ret;` is `return v;`
pub fn tidy_returns(lines: Vec<String>) -> Vec<String> {
    static STORE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(\s*)__ret = (.+);$").unwrap());
    let string_err = lines.iter().any(|l| l.starts_with("fn ") && l.ends_with(", String>") && l.contains("-> Result<"));
    let mut out: Vec<String> = Vec::with_capacity(lines.len());
    let mut i = 0;
    while i < lines.len() {
        if let Some(m) = STORE.captures(&lines[i]) {
            let mut v = m[2].to_string();
            if string_err && v.starts_with("format!(") {
                v = format!("Err({v})");
            }
            if lines.get(i + 1).is_some_and(|n| n.trim() == "return __ret;") {
                out.push(format!("{}return {v};", &m[1]));
                i += 2;
                continue;
            }
            out.push(format!("{}__ret = {v};", &m[1]));
            i += 1;
            continue;
        }
        out.push(lines[i].clone());
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn panic_messages() {
        assert_eq!(
            panics(r#"    core::panicking::panic_const::panic_const_div_by_zero(loc!("src\\main.rs:76:5"));"#),
            r#"    panic!("attempt to divide by zero"); // src\main.rs:76:5"#
        );
        assert_eq!(
            panics("  core::panicking::panic_bounds_check(i,n,loc!(\"a.rs:3:9\"));"),
            "  panic!(\"index out of bounds: the len is {} but the index is {}\", n, i); // a.rs:3:9"
        );
        assert_eq!(panics("  core::option::unwrap_failed();"), "  panic!(\"called `Option::unwrap()` on a `None` value\");");
        assert_eq!(panics("  foo::bar(x);"), "  foo::bar(x);");
    }

    #[test]
    fn stripped_option() {
        let mut v: Vec<String> = ["fn sub_1(param_1: i64) -> (u32, u32)", "{", "  if (x) {", "    return (0, 0);", "  }", "  return (1, uVar1);", "}"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert!(option_returns(&mut v));
        assert_eq!(v[0], "fn sub_1(param_1: i64) -> Option<u32>");
        assert_eq!(v[3], "    return None;");
        assert_eq!(v[5], "  return Some(uVar1);");
    }
}
