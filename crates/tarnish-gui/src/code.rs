//! Splits decompiled code into colored spans, and finds the function names
//! in it that can be clicked to jump to that function.

use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Plain,
    Keyword,
    Type,
    Number,
    Str,
    Comment,
    Func,
    Variant,
    Macro,
}

#[derive(Debug, Clone)]
pub struct Span {
    pub text: String,
    pub kind: Kind,
    /// Function this span names, if it's a known one.
    pub link: Option<u64>,
}

const KEYWORDS: &[&str] = &[
    "fn", "if", "else", "while", "do", "for", "return", "goto", "break", "continue", "switch", "case",
    "default", "let", "match", "loop", "as", "mut", "const", "static", "struct", "enum", "union", "dyn",
    "func", "new",
];
const TYPES: &[&str] = &[
    "i8", "i16", "i32", "i64", "i128", "isize", "u8", "u16", "u32", "u64", "u128", "usize", "f32", "f64",
    "f80", "f128", "bool", "char", "str", "void", "code", "undef1", "undef2", "undef4", "undef8", "c_char",
    "u16char", "Option", "Result", "Box", "Vec", "String", "Self",
    // Go
    "int", "int8", "int16", "int32", "int64", "uint", "uint8", "uint16", "uint32", "uint64", "uintptr",
    "float32", "float64", "string", "byte", "rune", "error", "type", "itab",
];
const VARIANTS: &[&str] = &["Some", "None", "Ok", "Err", "true", "false"];

pub fn highlight(text: &str, names: &HashMap<String, u64>) -> Vec<Vec<Span>> {
    let mut in_block = false;
    text.lines().map(|l| line(l, names, &mut in_block)).collect()
}

fn line(l: &str, names: &HashMap<String, u64>, in_block: &mut bool) -> Vec<Span> {
    let b = l.as_bytes();
    let mut out: Vec<Span> = vec![];
    let mut plain = String::new();
    let mut i = 0;
    let push = |out: &mut Vec<Span>, plain: &mut String, s: Span| {
        if !plain.is_empty() {
            out.push(Span { text: std::mem::take(plain), kind: Kind::Plain, link: None });
        }
        out.push(s);
    };
    while i < b.len() {
        let rest = &l[i..];
        if *in_block {
            let end = rest.find("*/").map(|e| e + 2).unwrap_or(rest.len());
            *in_block = !rest[..end].ends_with("*/");
            push(&mut out, &mut plain, Span { text: rest[..end].into(), kind: Kind::Comment, link: None });
            i += end;
            continue;
        }
        if rest.starts_with("//") {
            push(&mut out, &mut plain, Span { text: rest.into(), kind: Kind::Comment, link: None });
            break;
        }
        if rest.starts_with("/*") {
            *in_block = true;
            continue;
        }
        let c = b[i] as char;
        if c == '"' {
            let mut j = i + 1;
            while j < b.len() && b[j] != b'"' {
                j += if b[j] == b'\\' { 2 } else { 1 };
            }
            let end = (j + 1).min(b.len());
            push(&mut out, &mut plain, Span { text: l[i..end].into(), kind: Kind::Str, link: None });
            i = end;
            continue;
        }
        if c.is_ascii_digit() && !prev_is_word(b, i) {
            let mut j = i + 1;
            while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'.') {
                j += 1;
            }
            push(&mut out, &mut plain, Span { text: l[i..j].into(), kind: Kind::Number, link: None });
            i = j;
            continue;
        }
        // `<Dog as Speaker>::volume`
        if c == '<' {
            if let Some(len) = qualified_impl(rest) {
                let cand = &rest[..len];
                if let Some(&addr) = names.get(cand) {
                    push(&mut out, &mut plain, Span { text: cand.into(), kind: Kind::Func, link: Some(addr) });
                    i += len;
                    continue;
                }
            }
        }
        if c.is_ascii_alphabetic() || c == '_' {
            let (len, linked) = path(rest, names);
            let word = &rest[..len];
            let after = rest[len..].trim_start();
            let kind = if linked.is_some() || (word.contains("::") && after.starts_with('(')) {
                Kind::Func
            } else if after.starts_with('!') && !after.starts_with("!=") {
                Kind::Macro
            } else if KEYWORDS.contains(&word) {
                Kind::Keyword
            } else if TYPES.contains(&word) {
                Kind::Type
            } else if VARIANTS.contains(&word) {
                Kind::Variant
            } else {
                Kind::Plain
            };
            if kind == Kind::Plain {
                plain.push_str(word);
            } else {
                // A macro's `!` belongs with it.
                let (text, extra) = if kind == Kind::Macro && rest[len..].starts_with('!') {
                    (format!("{word}!"), 1)
                } else {
                    (word.to_string(), 0)
                };
                push(&mut out, &mut plain, Span { text, kind, link: linked });
                i += extra;
            }
            i += len;
            continue;
        }
        plain.push(c);
        i += c.len_utf8();
    }
    if !plain.is_empty() {
        out.push(Span { text: plain, kind: Kind::Plain, link: None });
    }
    out
}

fn prev_is_word(b: &[u8], i: usize) -> bool {
    i > 0 && (b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_')
}

/// Length of `<A as B>::name` at the start of `s`, if it has that shape.
fn qualified_impl(s: &str) -> Option<usize> {
    let close = s.find(">::")?;
    let inner = &s[1..close];
    if !inner.contains(" as ") || inner.contains(['(', ')', ';']) {
        return None;
    }
    let tail = &s[close + 3..];
    let n = tail.bytes().take_while(|c| c.is_ascii_alphanumeric() || *c == b'_' || *c == b'$').count();
    (n > 0).then_some(close + 3 + n)
}

/// Reads `a::b::c` (optionally with `<...>` generics) at the start of `s`.
/// Prefers the longest form that names a known function.
/// Returns (length, linked function).
fn path(s: &str, names: &HashMap<String, u64>) -> (usize, Option<u64>) {
    let b = s.as_bytes();
    let ident = |from: usize| {
        let mut j = from;
        while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'_' || b[j] == b'$' || b[j] == b'#') {
            j += 1;
        }
        j
    };
    // Plain `a::b::c`.
    let mut end = ident(0);
    while s[end..].starts_with("::") && ident(end + 2) > end + 2 {
        end = ident(end + 2);
    }
    let mut best = (end, names.get(&s[..end]).copied());

    // Go: `main.(*Circle).Area`, `internal/bytealg.IndexByteString`,
    // `main.counter.func1`. Take the longest run of name characters that is
    // a known function.
    if best.1.is_none() {
        let go_end = b.iter().take(160).position(|&c| !(c.is_ascii_alphanumeric() || b"_./()*-".contains(&c))).unwrap_or(b.len().min(160));
        for e in (end + 1..=go_end).rev() {
            if let Some(&a) = names.get(&s[..e]) {
                return (e, Some(a));
            }
        }
    }

    // With generic arguments: `drop_glue<Vec<u8> >`, `louder<rusty::Dog>`.
    let mut j = end;
    loop {
        if j < b.len() && b[j] == b'<' {
            let mut depth = 0i32;
            let mut k = j;
            while k < b.len() {
                match b[k] {
                    b'<' => depth += 1,
                    b'>' => {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    b'(' | b')' | b';' | b'=' => break,
                    _ => {}
                }
                k += 1;
            }
            if depth != 0 || k >= b.len() {
                break;
            }
            j = k + 1;
        } else if s[j..].starts_with("::") && ident(j + 2) > j + 2 {
            j = ident(j + 2);
        } else {
            break;
        }
        if let Some(&a) = names.get(&s[..j]) {
            best = (j, Some(a));
        }
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn links_and_kinds() {
        let names: HashMap<String, u64> = [
            ("rusty::first_even".to_string(), 1),
            ("<Dog as Speaker>::volume".to_string(), 2),
            ("rusty::Speaker::louder<rusty::Dog>".to_string(), 3),
        ]
        .into_iter()
        .collect();
        let code = "fn f(x: &[i32]) -> Option<i32>\n  y = rusty::first_even(x); // call\n  z = <Dog as Speaker>::volume(p) + rusty::Speaker::louder<rusty::Dog>(p, 3);\n  if (matches!(x, Some)) { return \"hi\"; }";
        let lines = highlight(code, &names);
        let find = |t: &str| lines.iter().flatten().find(|s| s.text == t).cloned();
        assert_eq!(find("fn").unwrap().kind, Kind::Keyword);
        assert_eq!(find("Option").unwrap().kind, Kind::Type);
        assert_eq!(find("rusty::first_even").unwrap().link, Some(1));
        assert_eq!(find("<Dog as Speaker>::volume").unwrap().link, Some(2));
        assert_eq!(find("rusty::Speaker::louder<rusty::Dog>").unwrap().link, Some(3));
        assert_eq!(find("// call").unwrap().kind, Kind::Comment);
        assert_eq!(find("matches!").unwrap().kind, Kind::Macro);
        assert_eq!(find("Some").unwrap().kind, Kind::Variant);
        assert_eq!(find("\"hi\"").unwrap().kind, Kind::Str);
        assert_eq!(find("3").unwrap().kind, Kind::Number);
    }
}
