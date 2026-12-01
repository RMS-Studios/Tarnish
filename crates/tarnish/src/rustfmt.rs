//! `print!` / `println!` put back together.
//!
//! `println!("{label} = {n}")` compiles to a call
//! `std::io::stdio::_print(template, &args)`: `template` points at a compact
//! byte encoding of the format string in read-only data, and `args` is an
//! array of `(&value, formatting function)` pairs the caller builds on its
//! stack. The lens turns that back into
//! `println!("{} = {}", param_1, param_2);` and drops the setup code.
//!
//! The template (rustc 1.9x and later) is a sequence of:
//! - `0x00`: end
//! - `0x01..=0x7f`: that many bytes of literal text
//! - `0xc0 | bits`: the next argument, followed by a 4-byte options word if
//!   bit 0 is set, a 2-byte width if bit 1 is, and a 2-byte precision if bit 2
//!   is. Options hold the fill character (low 21 bits) and flags: `+` (21),
//!   `-` (22), `#` (23), `0` (24), debug-hex `x?` (25) / `X?` (26).
//!
//! Anything else (an explicit argument index, a long literal) is left alone
//! as `print!(...)`.

use regex::Regex;
use std::sync::LazyLock;

#[derive(Debug, Clone, PartialEq)]
enum Piece {
    Text(String),
    Arg { opts: u32, width: Option<u16>, prec: Option<u16> },
}

fn decode(b: &[u8]) -> Option<Vec<Piece>> {
    let mut out = vec![];
    let mut i = 0;
    loop {
        let c = *b.get(i)?;
        i += 1;
        match c {
            0 => return Some(out),
            1..=0x7f => {
                let n = c as usize;
                let s = std::str::from_utf8(b.get(i..i + n)?).ok()?;
                out.push(Piece::Text(s.to_string()));
                i += n;
            }
            0xc0..=0xc7 => {
                let mut opts = 0x20; // fill ' ', no flags
                let (mut width, mut prec) = (None, None);
                if c & 1 != 0 {
                    opts = u32::from_le_bytes(b.get(i..i + 4)?.try_into().ok()?);
                    i += 4;
                }
                if c & 2 != 0 {
                    width = Some(u16::from_le_bytes(b.get(i..i + 2)?.try_into().ok()?));
                    i += 2;
                }
                if c & 4 != 0 {
                    prec = Some(u16::from_le_bytes(b.get(i..i + 2)?.try_into().ok()?));
                    i += 2;
                }
                out.push(Piece::Arg { opts, width, prec });
            }
            _ => return None,
        }
    }
}

/// Which formatting trait a formatting function implements, as the letter
/// that goes after `:` (`""` for Display). The PDB names impls `impl$N`, so
/// this goes by where the impl lives.
fn trait_letter(f: &str, opts: u32, width: Option<u16>) -> &'static str {
    if opts & (1 << 25) != 0 {
        return "x?";
    }
    if opts & (1 << 26) != 0 {
        return "X?";
    }
    if f.contains("Debug") {
        return "?";
    }
    if f.contains("::fmt::num::imp::") || f.contains("::fmt::float::") || f.ends_with("fmt<str$>") || f.contains("String") {
        return "";
    }
    if f.contains("::fmt::num::impl$") {
        // Integer Debug, Binary, Octal and the hex traits all live here;
        // with zero-padding or a width it's almost always hex.
        return if opts & (1 << 24) != 0 || width.is_some() { "x" } else { "?" };
    }
    if f.starts_with("core::option::") || f.starts_with("core::result::") || f.starts_with("alloc::vec::") || f.contains("slice") {
        return "?";
    }
    ""
}

fn placeholder(opts: u32, width: Option<u16>, prec: Option<u16>, f: &str) -> String {
    let mut spec = String::new();
    let fill = char::from_u32(opts & 0x1f_ffff).unwrap_or(' ');
    if fill != ' ' {
        spec.push(fill);
        spec.push('<');
    }
    if opts & (1 << 21) != 0 {
        spec.push('+');
    }
    if opts & (1 << 22) != 0 {
        spec.push('-');
    }
    if opts & (1 << 23) != 0 {
        spec.push('#');
    }
    if opts & (1 << 24) != 0 {
        spec.push('0');
    }
    if let Some(w) = width {
        spec.push_str(&w.to_string());
    }
    if let Some(p) = prec {
        spec.push_str(&format!(".{p}"));
    }
    spec.push_str(trait_letter(f, opts, width));
    if spec.is_empty() { "{}".into() } else { format!("{{:{spec}}}") }
}

fn escape(s: &str) -> String {
    let mut o = String::new();
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\t' => o.push_str("\\t"),
            '\r' => o.push_str("\\r"),
            '{' => o.push_str("{{"),
            '}' => o.push_str("}}"),
            c => o.push(c),
        }
    }
    o
}

/// Stack offset in an engine name like `ppuStack_20` (0x20).
fn stack_offset(name: &str) -> Option<u64> {
    let (_, hex) = name.rsplit_once("Stack_")?;
    u64::from_str_radix(hex, 16).ok()
}

/// Rewrites `print!(0x14001f648,&ppuStack_20);` (after the lens renamed
/// `_print`) into `println!("{} = {}", param_1, param_2);`. `read` reads
/// bytes from the binary.
pub fn format_calls(lines: Vec<String>, read: impl Fn(u64, usize) -> Option<Vec<u8>>) -> Vec<String> {
    static CALL: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^(\s*)(e?print)!\((0x[0-9a-f]+),\s*(?:\([^()]*\))?&?(\w+)\);$").unwrap());
    static NOARGS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(\s*)(e?print)!\((0x[0-9a-f]+),[^;]*\);$").unwrap());
    // `format!`: `alloc::fmt::format::format_inner(&dst, template, &args);`
    static FORMAT: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^(\s*)(?:[\w.]+ = (?:\([^()]*\))?)?alloc::fmt::format::format_inner\(&?([\w.]+),(0x[0-9a-f]+),\s*(?:\([^()]*\))?&?(\w+)\);$").unwrap()
    });
    static ASSIGN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s*(\w+) = (.+);$").unwrap());
    // `x = v;` or a field of it, `x.Circle.r = v;`
    static SLOT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s*(\w+)((?:\.\w+)*) = (.+);$").unwrap());
    static CAST: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\([^()]*\)").unwrap());

    let mut lines = lines;
    let mut k = 0;
    while k < lines.len() {
        // (indent, macro, where a format! result goes, template, args array)
        let found = if let Some(m) = NOARGS.captures(&lines[k]) {
                Some((m[1].to_string(), m[2].to_string(), None, m[3].to_string(), CALL.captures(&lines[k]).map(|c| c[4].to_string())))
        } else {
            FORMAT
                .captures(&lines[k])
                .map(|m| (m[1].to_string(), "format".to_string(), Some(m[2].to_string()), m[3].to_string(), Some(m[4].to_string())))
        };
        let Some((indent, mac, dst, addr, array)) = found else {
            k += 1;
            continue;
        };
        let Some(addr) = u64::from_str_radix(&addr[2..], 16).ok() else {
            k += 1;
            continue;
        };
        let bytes = [512usize, 256, 128, 64, 32, 16].iter().find_map(|&n| read(addr, n));
        let pieces = bytes.as_deref().and_then(decode);
        let Some(pieces) = pieces else {
            if dst.is_none() {
                lines[k] = format!("{indent}{mac}!(...);");
            }
            k += 1;
            continue;
        };
        let nargs = pieces.iter().filter(|p| matches!(p, Piece::Arg { .. })).count();

        // The latest assignment to `var` (a whole variable, or one of its
        // fields when `field` is set) before the call: (line, rhs, var).
        let assigned = |var: &dyn Fn(&str) -> bool, field: bool, lines: &[String]| -> Option<(usize, String, String)> {
            (0..k).rev().find_map(|j| {
                let a = SLOT.captures(&lines[j])?;
                (var(&a[1]) && (field || a[2].is_empty()))
                    .then(|| (j, CAST.replace(a[3].trim(), "").trim().to_string(), a[1].to_string()))
            })
        };
        let base = array.as_deref().and_then(stack_offset);
        let mut args = vec![];
        let mut setup = vec![];
        let mut temps = vec![];
        for i in 0..nargs as u64 {
            // Slot i of the array: the value pointer, then the function.
            let at = |d: u64| move |n: &str| base.and_then(|b| b.checked_sub(d)).is_some_and(|o| stack_offset(n) == Some(o));
            let slot = assigned(&at(16 * i), true, &lines).zip(assigned(&at(16 * i + 8), true, &lines));
            let Some(((vj, v, _), (fj, f, _))) = slot else {
                args.push(("_".to_string(), String::new()));
                continue;
            };
            let Some(target) = v.strip_prefix('&').map(str::trim).filter(|t| t.chars().all(|c| c.is_alphanumeric() || c == '_')) else {
                args.push(("_".to_string(), String::new()));
                continue;
            };
            setup.push(vj);
            setup.push(fj);
            // What the slot points at: a parameter, or a temporary holding a
            // simple value (`puStack_30 = param_1.ptr`, `uStack_34 = param_2`).
            let simple = |r: &str| !r.is_empty() && r.chars().all(|c| c.is_alphanumeric() || c == '_' || c == '.');
            let value = match assigned(&|n: &str| n == target, false, &lines) {
                Some((tj, rhs, _)) if simple(&rhs) && !rhs.split('.').any(|w| w == target) => {
                    temps.push((target.to_string(), tj));
                    rhs.strip_suffix(".ptr").map(str::to_string).unwrap_or(rhs)
                }
                _ => target.to_string(),
            };
            args.push((value, f));
        }

        let mut fmt = String::new();
        let mut ai = 0;
        for p in &pieces {
            match p {
                Piece::Text(t) => fmt.push_str(t),
                Piece::Arg { opts, width, prec } => {
                    let f = args.get(ai).map(|a| a.1.as_str()).unwrap_or("");
                    fmt.push('\u{0}');
                    fmt.push_str(&placeholder(*opts, *width, *prec, f));
                    fmt.push('\u{0}');
                    ai += 1;
                }
            }
        }
        let (mac, fmt) = match fmt.strip_suffix('\n') {
            Some(f) if dst.is_none() => (format!("{mac}ln"), f.to_string()),
            _ => (mac, fmt),
        };
        // Escape the literal text but not the placeholders.
        let fmt: String = fmt.split('\u{0}').enumerate().map(|(i, s)| if i % 2 == 0 { escape(s) } else { s.to_string() }).collect();
        let mut call = match &dst {
            Some(d) => format!("{indent}{d} = {mac}!(\"{fmt}\""),
            None => format!("{indent}{mac}!(\"{fmt}\""),
        };
        for (v, _) in &args {
            call.push_str(", ");
            call.push_str(v);
        }
        call.push_str(");");
        lines[k] = call;

        // Drop the argument array setup, and temporaries only it used.
        let mut drop: Vec<usize> = setup;
        for (t, tj) in temps {
            let word = Regex::new(&format!(r"\b{}\b", regex::escape(&t))).unwrap();
            let users = lines.iter().enumerate().filter(|(j, l)| word.is_match(l) && !drop.contains(j) && *j != tj && !is_decl(l)).count();
            if users == 0 {
                drop.push(tj);
                // `puStack_30 = param_1.ptr` comes with `uStack_28 = param_1.len`.
                if let (Some(off), Some(rhs)) = (stack_offset(&t), ASSIGN.captures(&lines[tj]).map(|a| a[2].to_string())) {
                    if let Some(base) = rhs.strip_suffix(".ptr") {
                        let len = format!("{base}.len");
                        for (j, l) in lines.iter().enumerate().take(k) {
                            if let Some(a) = ASSIGN.captures(l) {
                                if a[2] == *len && stack_offset(&a[1]) == Some(off.wrapping_sub(8)) {
                                    drop.push(j);
                                }
                            }
                        }
                    }
                }
            }
        }
        drop.sort_unstable();
        drop.dedup();
        for &j in drop.iter().rev() {
            lines.remove(j);
            if j < k {
                k -= 1;
            }
        }
        k += 1;
    }
    drop_dead_decls(lines)
}

fn is_decl(l: &str) -> bool {
    static DECL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^  [A-Za-z_&\[(][^=;()]*?[ *]\w+;$").unwrap());
    DECL.is_match(l)
}

/// Declarations whose variable no longer appears anywhere else.
fn drop_dead_decls(lines: Vec<String>) -> Vec<String> {
    static NAME: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(\w+);$").unwrap());
    let keep: Vec<bool> = lines
        .iter()
        .enumerate()
        .map(|(i, l)| {
            if !is_decl(l) {
                return true;
            }
            let Some(n) = NAME.captures(l) else { return true };
            let word = Regex::new(&format!(r"\b{}\b", regex::escape(&n[1]))).unwrap();
            lines.iter().enumerate().any(|(j, o)| j != i && word.is_match(o))
        })
        .collect();
    let mut out: Vec<String> = lines.into_iter().zip(keep).filter(|(_, k)| *k).map(|(l, _)| l).collect();
    // With every declaration gone, the blank line after them goes too.
    if let Some(open) = out.iter().position(|l| l == "{") {
        if out.get(open + 1).is_some_and(|l| l.trim().is_empty()) {
            out.remove(open + 1);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn templates() {
        // println!("area: {total:.2}")
        let t = b"\x06area: \xc5\x20\x00\x00\x70\x02\x00\x01\n\x00";
        let p = decode(t).unwrap();
        assert_eq!(p.len(), 3);
        assert_eq!(p[1], Piece::Arg { opts: 0x7000_0020, width: None, prec: Some(2) });
        // println!("checksum: {:08x}")
        let p = decode(b"\x0achecksum: \xc3\x20\x00\x00\x69\x08\x00\x01\n\x00").unwrap();
        let Piece::Arg { opts, width, prec } = p[1] else { panic!() };
        assert_eq!(placeholder(opts, width, prec, "core::fmt::num::impl$32::fmt"), "{:08x}");
    }

    #[test]
    fn report() {
        let src = [
            "fn rusty::report(param_1: &str, param_2: u32)",
            "{",
            "  u32 uStack_34;",
            "  u8 *puStack_30;",
            "  u64 uStack_28;",
            "  u8 **ppuStack_20;",
            "  code *pcStack_18;",
            "  u32 *puStack_10;",
            "  code *pcStack_8;",
            "  ",
            "  uStack_28 = param_1.len;",
            "  puStack_30 = param_1.ptr;",
            "  ppuStack_20 = &puStack_30;",
            "  pcStack_18 = core::fmt::impl$82::fmt<str$>;",
            "  puStack_10 = &uStack_34;",
            "  pcStack_8 = core::fmt::num::imp::impl$10::fmt;",
            "  uStack_34 = param_2;",
            "  print!(0x1000,&ppuStack_20);",
            "  return;",
            "}",
        ];
        let lines: Vec<String> = src.iter().map(|s| s.to_string()).collect();
        let tpl = b"\x01\x00\x03 = \xc0\x01\n\x00".to_vec(); // "{} = {}\n" with a leading empty slot
        let tpl = [&[0xc0u8][..], &tpl[2..]].concat();
        let out = format_calls(lines, |a, n| (a == 0x1000).then(|| tpl.iter().copied().chain(std::iter::repeat(0)).take(n).collect()));
        assert_eq!(
            out,
            ["fn rusty::report(param_1: &str, param_2: u32)", "{", "  println!(\"{} = {}\", param_1, param_2);", "  return;", "}"]
        );
    }
}
