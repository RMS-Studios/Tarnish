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
