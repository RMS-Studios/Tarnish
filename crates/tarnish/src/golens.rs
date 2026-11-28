//! The Go lens: rewrites the engine's C-shaped output for Go code.
//!
//! - Drops the stack-growth check every Go function starts with
//!   (`if (sp <= g.stackguard0) runtime.morestack_noctxt();`) and the
//!   argument spills that go with it.
//! - Names the goroutine register (R14 holds the current `g`).
//! - Turns string pointer+length argument pairs into literals:
//!   `fmt.Sprintf(0x1400a95ba,8,...)` -> `fmt.Sprintf("%s %gx%g",...)`.
//! - Names runtime type descriptors and itabs: `type(main.Circle)`,
//!   `itab(main.Rect, main.Shape)`.
//! - Shows multiple results as `r[0]`, `r[1]` and `return a, b;`.
//! - Writes the signature the Go way: `func main.sum(param_1 int64, param_2 int64) int64`.

use crate::gotypes::GoTypes;
use crate::loader::Image;
use crate::rustify::join_wrapped;
use regex::{Captures, Regex};
use std::sync::LazyLock;

pub struct GoLens<'a> {
    pub img: &'a Image,
    pub types: Option<&'a GoTypes>,
}

static NEWOBJ: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"runtime\.newobject\(type\(([^()]+)\)\)").unwrap());
static HEX: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b0x[0-9a-f]{6,16}\b").unwrap());
static STR_ARG: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"([(,]\s*)(0x[0-9a-f]{6,16}),\s*(0x[0-9a-f]+|\d+)(\s*[,)])").unwrap());
static PART: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b(\w+)\._(\d+)_8_\b").unwrap());
static PART_ASSIGN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s*(\w+)\[(\d+)\] = (.+);$").unwrap());
static RETURN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(\s*)return (\w+);$").unwrap());
static DECL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s+(?:\[\d+\])?[\w *]+?\**(\w+)( \[\d+\])?;$").unwrap());
static SPILL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s*(\w+Stack[0-9a-f]{16}) = param_\d+;$").unwrap());
static WIDE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(\s+)undef1 (\w+) \[(\d+)\];$").unwrap());

/// Engine type names (Rust-style core types) -> Go's.
const TYPES: &[(&str, &str)] = &[
    ("i64", "int64"),
    ("u64", "uint64"),
    ("i32", "int32"),
    ("u32", "uint32"),
    ("i16", "int16"),
    ("u16", "uint16"),
    ("i8", "int8"),
    ("u8", "uint8"),
    ("f64", "float64"),
    ("f32", "float32"),
];

impl GoLens<'_> {
    pub fn apply(&self, c: &str) -> String {
        let mut lines = join_wrapped(c);
        lines = drop_stack_check(lines);
        lines = drop_unused_spills(lines);
        for l in lines.iter_mut() {
            *l = l.replace("unaff_R14", "g");
            *l = go_types(l);
            *l = self.strings(l);
            *l = self.constants(l);
            *l = NEWOBJ.replace_all(l, "new($1)").into_owned();
            *l = PART.replace_all(l, |m: &Captures| format!("{}[{}]", &m[1], m[2].parse::<u32>().unwrap() / 8)).into_owned();
            if let Some(m) = WIDE.captures(l) {
                let n: usize = m[3].parse().unwrap();
                if n.is_multiple_of(8) {
                    *l = format!("{}[{}]undef8 {};", &m[1], n / 8, &m[2]);
                }
            }
        }
        lines = multi_returns(lines);
        lines = drop_unused_decls(lines);
        signature(&mut lines);
        let mut out = lines.join("\n");
        out.push('\n');
        out
    }

    /// `0xADDR, LEN` argument pairs whose bytes are text: Go passes a string
    /// as pointer and length, with no NUL terminator to find it by.
    fn strings(&self, l: &str) -> String {
        if !l.contains('(') {
            return l.to_string();
        }
        STR_ARG
            .replace_all(l, |m: &Captures| {
                let addr = u64::from_str_radix(&m[2][2..], 16).ok();
                let len = if let Some(h) = m[3].strip_prefix("0x") { u64::from_str_radix(h, 16).ok() } else { m[3].parse().ok() };
                match (addr, len) {
                    (Some(a), Some(n)) if n > 0 && n <= 4096 => match self.literal(a, n as usize) {
                        Some(s) => format!("{}{}{}", &m[1], s, &m[4]),
                        None => m[0].to_string(),
                    },
                    _ => m[0].to_string(),
                }
            })
            .into_owned()
    }

    fn literal(&self, addr: u64, len: usize) -> Option<String> {
        let s = self.img.sections.iter().find(|s| addr >= s.addr && addr < s.addr + s.data.len() as u64)?;
        if s.exec || !s.readonly {
            return None;
        }
        let bytes = self.img.read_bytes(addr, len)?;
        let text = std::str::from_utf8(bytes).ok()?;
        if text.chars().any(|c| c.is_control() && !matches!(c, '\n' | '\t' | '\r')) {
            return None;
        }
        Some(format!("{text:?}"))
    }

    /// A static Go string header (`{ptr, len}` in read-only data, used when a
    /// constant string is stored in an interface): `&"rect"`.
    fn string_header(&self, addr: u64) -> Option<String> {
        let s = self.img.sections.iter().find(|s| addr >= s.addr && addr < s.addr + s.data.len() as u64)?;
        if s.exec || !s.readonly || !addr.is_multiple_of(8) {
            return None;
        }
        let (ptr, len) = (self.img.read_u64(addr)?, self.img.read_u64(addr + 8)?);
        if len == 0 || len > 4096 {
            return None;
        }
        self.literal(ptr, len as usize).map(|lit| format!("&{lit}"))
    }

    fn constants(&self, l: &str) -> String {
        let Some(t) = self.types else { return l.to_string() };
        HEX.replace_all(l, |m: &Captures| {
            u64::from_str_radix(&m[0][2..], 16)
                .ok()
                .and_then(|a| t.label(self.img, a).or_else(|| self.string_header(a)))
                .unwrap_or_else(|| m[0].to_string())
        })
        .into_owned()
    }
}

fn go_types(l: &str) -> String {
    static WORD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b(i64|u64|i32|u32|i16|u16|i8|u8|f64|f32)\b").unwrap());
    WORD.replace_all(l, |m: &Captures| TYPES.iter().find(|(r, _)| *r == &m[1]).unwrap().1.to_string()).into_owned()
}

/// Removes `if (... g + 0x10 ...) { /* WARNING */ runtime.morestack...(); }`.
fn drop_stack_check(lines: Vec<String>) -> Vec<String> {
    let mut out = Vec::with_capacity(lines.len());
    let mut i = 0;
    while i < lines.len() {
        let l = lines[i].trim();
        if l.starts_with("if (") && l.contains("unaff_R14 + 0x10") && l.ends_with('{') {
            let mut j = i + 1;
            while j < lines.len() && lines[j].trim().starts_with("/*") {
                j += 1;
            }
            if j + 1 < lines.len() && lines[j].trim().starts_with("runtime.morestack") && lines[j + 1].trim() == "}" {
                i = j + 2;
                continue;
            }
        }
        out.push(lines[i].clone());
        i += 1;
    }
    out
}

/// `iStack0000000000000008 = param_1;`: the argument spill for the
/// stack-growth path. Reads of the slot are reads of the argument, as long as
/// neither is assigned anywhere else.
fn drop_unused_spills(lines: Vec<String>) -> Vec<String> {
    let text = lines.join("\n");
    let mut subst: Vec<(String, String)> = vec![];
    for l in &lines {
        if let Some(m) = SPILL.captures(l) {
            let slot = m[1].to_string();
            let param = l.trim().rsplit(' ').next().unwrap().trim_end_matches(';').to_string();
            if count_assign(&text, &slot) == 1 && count_assign(&text, &param) == 0 {
                subst.push((slot, param));
            }
        }
    }
    lines
        .into_iter()
        .filter(|l| !SPILL.captures(l).is_some_and(|m| subst.iter().any(|(s, _)| *s == m[1])))
        // ...and the slot's own declaration.
        .filter(|l| !DECL.captures(l).is_some_and(|m| subst.iter().any(|(s, _)| *s == m[1])))
        .map(|mut l| {
            for (s, p) in &subst {
                if l.contains(s.as_str()) {
                    l = Regex::new(&format!(r"\b{s}\b")).unwrap().replace_all(&l, p.as_str()).into_owned();
                }
            }
            l
        })
        .collect()
}

fn count_assign(text: &str, w: &str) -> usize {
    Regex::new(&format!(r"(?m)^\s*{} = ", regex::escape(w))).unwrap().find_iter(text).count()
}

fn count_word(text: &str, w: &str) -> usize {
    // Ignore string literals (`"%gx%g"` has a word `g` in it).
    static LIT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#""(?:[^"\\]|\\.)*""#).unwrap());
    let text = LIT.replace_all(text, "\"\"");
    Regex::new(&format!(r"\b{}\b", regex::escape(w))).unwrap().find_iter(&text).count()
}

/// Declarations in the function's opening block whose variable isn't used.
fn drop_unused_decls(lines: Vec<String>) -> Vec<String> {
    let Some(open) = lines.iter().position(|l| l.trim() == "{") else { return lines };
    let end = lines[open + 1..].iter().position(|l| l.trim().is_empty()).map_or(open + 1, |e| open + 1 + e);
    let text = lines.join("\n");
    lines
        .iter()
        .enumerate()
        .filter(|(k, l)| {
            if *k <= open || *k >= end {
                return true;
            }
            match DECL.captures(l) {
                Some(m) => count_word(&text, &m[1]) > 1,
                None => true,
            }
        })
        .map(|(_, l)| l.clone())
        .collect()
}

/// `r[1] = b; r[0] = a; return r;` -> `return a, b;`
fn multi_returns(lines: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::with_capacity(lines.len());
    for l in lines {
        if let Some(m) = RETURN.captures(&l) {
            let var = m[2].to_string();
            let mut parts: Vec<(usize, String)> = vec![];
            while let Some(prev) = out.last() {
                match PART_ASSIGN.captures(prev) {
                    Some(p) if p[1] == var => {
                        parts.push((p[2].parse().unwrap(), p[3].to_string()));
                        out.pop();
                    }
                    _ => break,
                }
            }
            parts.sort();
            let complete = !parts.is_empty() && parts.iter().enumerate().all(|(k, (i, _))| k == *i);
            if complete {
                let vals: Vec<String> = parts.into_iter().map(|(_, v)| v).collect();
                out.push(format!("{}return {};", &m[1], vals.join(", ")));
            } else {
                // Not a clean set of parts: put the lines back as they were.
                for (i, v) in parts.into_iter().rev() {
                    out.push(format!("{}{var}[{i}] = {v};", &m[1]));
                }
                out.push(l);
            }
            continue;
        }
        out.push(l);
    }
    out
}

/// `int64 main.sum(int64 param_1,int64 param_2)` ->
/// `func main.sum(param_1 int64, param_2 int64) int64`.
fn signature(lines: &mut [String]) {
    let Some(k) = lines.iter().position(|l| {
        let t = l.trim_start();
        !t.is_empty() && !t.starts_with("//") && !t.starts_with("/*") && l.contains('(')
    }) else {
        return;
    };
    let l = lines[k].clone();
    let Some(close) = l.rfind(')') else { return };
    // The `(` that matches the last `)`.
    let mut depth = 0;
    let mut open = None;
    for (i, ch) in l[..=close].char_indices().rev() {
        match ch {
            ')' => depth += 1,
            '(' => {
                depth -= 1;
                if depth == 0 {
                    open = Some(i);
                    break;
                }
            }
            _ => {}
        }
    }
    let Some(open) = open else { return };
    let head = l[..open].trim_end();
    let Some(sp) = head.rfind(' ') else { return };
    let (ret, name) = (head[..sp].trim(), &head[sp + 1..]);
    let params: Vec<String> = l[open + 1..close]
        .split(',')
        .map(str::trim)
        .filter(|p| !p.is_empty() && *p != "void")
        .map(|p| {
            let p = p.replace(" *", "* ");
            match p.rsplit_once(' ') {
                Some((ty, n)) => format!("{} {}", n, go_ptr(ty)),
                None => p,
            }
        })
        .collect();
    static MULTI: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^undef1\s+\[(\d+)\]$").unwrap());
    let ret = match ret {
        "void" => String::new(),
        // `undef1 [16]`: several results, one register each
        r if MULTI.is_match(r) => {
            let n: usize = MULTI.captures(r).unwrap()[1].parse().unwrap_or(8);
            format!(" ({})", vec!["undef8"; n.div_ceil(8)].join(", "))
        }
        r => format!(" {}", go_ptr(r)),
    };
    lines[k] = format!("func {name}({}){ret}", params.join(", "));
}

/// `undef8*` -> `*undef8`
fn go_ptr(ty: &str) -> String {
    let t = ty.trim();
    let stars = t.chars().rev().take_while(|&c| c == '*').count();
    format!("{}{}", "*".repeat(stars), t[..t.len() - stars].trim())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rewrites_go_shapes() {
        let c = "\nundef1  [16] main.divmod(i64 param_1,i64 param_2)\n\n{\n  i64 iVar1;\n  i64 unaff_R14;\n  undef1 auVar2 [16];\n  i64 iStack0000000000000008;\n  \n  iStack0000000000000008 = param_1;\n  if (&stack0x00000000 <= *(undef1 **)(unaff_R14 + 0x10)) {\n                    /* WARNING: Subroutine does not return */\n    runtime.morestack_noctxt();\n  }\n  iVar1 = param_1 / param_2;\n  auVar2._8_8_ = param_1 % param_2;\n  auVar2._0_8_ = iVar1;\n  return auVar2;\n}\n";
        let mut lines = join_wrapped(c);
        lines = drop_stack_check(lines);
        lines = drop_unused_spills(lines);
        for l in lines.iter_mut() {
            *l = go_types(&l.replace("unaff_R14", "g"));
            *l = PART.replace_all(l, |m: &Captures| format!("{}[{}]", &m[1], m[2].parse::<u32>().unwrap() / 8)).into_owned();
            if let Some(m) = WIDE.captures(l) {
                *l = format!("{}[{}]undef8 {};", &m[1], m[3].parse::<usize>().unwrap() / 8, &m[2]);
            }
        }
        let mut lines = drop_unused_decls(multi_returns(lines));
        signature(&mut lines);
        let out = lines.join("\n");
        assert!(out.contains("func main.divmod(param_1 int64, param_2 int64) (undef8, undef8)"), "{out}");
        assert!(out.contains("return iVar1, param_1 % param_2;"), "{out}");
        assert!(!out.contains("morestack"), "{out}");
        assert!(!out.contains("iStack"), "{out}");
        assert!(!out.contains(" g;"), "{out}");
        assert!(!out.contains("auVar2"), "{out}");
    }
}
