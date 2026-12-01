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
    /// Interface method calls found: (itab slot, interface), in order.
    pub calls: std::cell::RefCell<Vec<(usize, String)>>,
}

impl<'a> GoLens<'a> {
    pub fn new(img: &'a Image, types: Option<&'a GoTypes>) -> Self {
        GoLens { img, types, calls: Default::default() }
    }
}

static NEWOBJ: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"runtime\.newobject\(type\(([^()]+)\)\)").unwrap());
static TUPLE_FIELD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b(rVar\d+)\.(\d+)\b").unwrap());
static TUPLE_TYPE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bresults\(").unwrap());
static HEX: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b0x[0-9a-f]{6,16}\b").unwrap());
static STR_ARG: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"([(,]\s*|return )(0x[0-9a-f]{6,16}),\s*(0x[0-9a-f]+|\d+)(\s*[,);])").unwrap());
static PART: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b(\w+)\._(\d+)_8_\b").unwrap());
static PART_ASSIGN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s*(\w+)\[(\d+)\] = (.+);$").unwrap());
static RETURN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(\s*)return (\w+);$").unwrap());
// A declaration: any type spelling (`internal/abi.ITab *`, `(string, error)`), then the name.
static DECL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s+[^=;\s][^=;]*?[ *](\w+)( \[\d+\])?;$").unwrap());
static SPILL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s*(\w+Stack[0-9a-f]{16}) = (?:\([\w .*/]+\))?([A-Za-z_]\w*(?:\.\w+)?);$").unwrap());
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
        // The engine sometimes wraps a long call so that `;` sits alone.
        let mut joined: Vec<String> = Vec::with_capacity(lines.len());
        for l in lines {
            match joined.last_mut() {
                Some(prev) if l.trim() == ";" => prev.push(';'),
                _ => joined.push(l),
            }
        }
        lines = joined;
        lines = drop_stack_check(lines);
        lines = drop_write_barriers(lines);
        lines = drop_unused_spills(lines);
        lines = self.string_fields(lines);
        for l in lines.iter_mut() {
            *l = l.replace("unaff_R14", "g");
            *l = go_types(l);
            *l = self.strings(l);
            *l = self.constants(l);
            *l = NEWOBJ.replace_all(l, "new($1)").into_owned();
            *l = PART.replace_all(l, |m: &Captures| format!("{}[{}]", &m[1], m[2].parse::<u32>().unwrap() / 8)).into_owned();
            // Result tuples (`results(string, error)`, see goabi and godwarf): `rVar2.1` -> `rVar2[1]`.
            *l = TUPLE_FIELD.replace_all(l, "$1[$2]").into_owned();
            *l = TUPLE_TYPE.replace_all(l, "(").into_owned();
            *l = go_names(l);
            *l = crate::goidioms::rewrite(l);
            if let Some(m) = WIDE.captures(l) {
                let n: usize = m[3].parse().unwrap();
                if n.is_multiple_of(8) {
                    *l = format!("{}[{}]undef8 {};", &m[1], n / 8, &m[2]);
                }
            }
        }
        lines = multi_returns(lines);
        lines = crate::gotidy::apply(lines);
        self.method_calls(&mut lines);
        lines = crate::rustidioms::drop_noreturn_notes(lines, |l| l.starts_with("panic("));
        // Merged returns can now hold string pairs: `return 0x1400a90d5, 4;`.
        for l in lines.iter_mut().filter(|l| l.trim_start().starts_with("return ")) {
            *l = self.strings(l);
        }
        lines = drop_unused_decls(lines);
        signature(&mut lines);
        crate::gotidy::stripped_signature(&mut lines);
        let mut out = lines.join("\n");
        out.push('\n');
        out
    }

    /// `0xADDR, LEN` argument pairs whose bytes are text: Go passes a string
    /// as pointer and length, with no NUL terminator to find it by.
    fn strings(&self, l: &str) -> String {
        if !l.contains('(') && !l.contains("return ") {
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

    /// Interface method calls through the itab, when the variable's type is
    /// known (DWARF): `(*(code *)s.tab->Fun[0])(s.data,x)` -> `s.Area(x)`.
    fn method_calls(&self, lines: &mut [String]) {
        static CALL: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"\(\*\(code \*\)(\w+)(->|\.)tab->Fun\[(\d+)\]\)\((\w+)(?:->|\.)data(,?)").unwrap()
        });
        static DECL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s+([^=;]+?) \*?(\w+);$").unwrap());
        let Some(types) = self.types else { return };
        // Variable -> declared type, from declarations and the signature.
        let mut ty: std::collections::HashMap<String, String> = Default::default();
        for l in lines.iter() {
            if let Some(m) = DECL.captures(l) {
                ty.insert(m[2].to_string(), m[1].trim_end_matches(" *").trim().to_string());
            }
            if l.starts_with("func ") {
                if let (Some(o), Some(c)) = (l.find('('), l.find(')')) {
                    for p in l[o + 1..c].split(", ") {
                        if let Some((n, t)) = p.split_once(' ') {
                            ty.insert(n.to_string(), t.trim_start_matches('*').to_string());
                        }
                    }
                }
            }
        }
        for l in lines.iter_mut() {
            if !l.contains("->Fun[") {
                continue;
            }
            *l = CALL
                .replace_all(l, |m: &Captures| {
                    let (var, slot) = (&m[1], m[3].parse::<usize>().unwrap_or(usize::MAX));
                    let name = (m[1] == m[4])
                        .then(|| ty.get(var))
                        .flatten()
                        .and_then(|t| types.interface_methods(self.img, t))
                        .and_then(|ms| ms.get(slot));
                    match name {
                        Some(n) => {
                            self.calls.borrow_mut().push((slot, ty[var].clone()));
                            format!("{var}.{n}(")
                        }
                        None => m[0].to_string(),
                    }
                })
                .into_owned();
        }
    }

    /// `s.len = 5; s.str = (uint8 *)0x1400aa1ba;` (either order) -> `s = "total";`
    fn string_fields(&self, lines: Vec<String>) -> Vec<String> {
        static LEN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(\s*)(\w+)\.len = (0x[0-9a-f]+|\d+);$").unwrap());
        static PTR: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(\s*)(\w+)\.str = (?:\(uint8 \*\)|\(u8 \*\))?(0x[0-9a-f]+);$").unwrap());
        let num = |s: &str| if let Some(h) = s.strip_prefix("0x") { u64::from_str_radix(h, 16).ok() } else { s.parse().ok() };
        let mut out: Vec<String> = Vec::with_capacity(lines.len());
        let mut i = 0;
        while i < lines.len() {
            if i + 1 < lines.len() {
                let (a, b) = (&lines[i], &lines[i + 1]);
                let pair = match (LEN.captures(a), PTR.captures(b), PTR.captures(a), LEN.captures(b)) {
                    (Some(l), Some(p), _, _) | (_, _, Some(p), Some(l)) if l[2] == p[2] => Some((l[1].to_string(), l[2].to_string(), num(&l[3]), num(&p[3]))),
                    _ => None,
                };
                if let Some((indent, var, Some(n), Some(addr))) = pair {
                    if let Some(lit) = (n > 0 && n <= 4096).then(|| self.literal(addr, n as usize)).flatten() {
                        out.push(format!("{indent}{var} = {lit};"));
                        i += 2;
                        continue;
                    }
                }
            }
            out.push(lines[i].clone());
            i += 1;
        }
        out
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

/// Engine spellings of Go things, made Go-like again:
/// - variables of slice type are named after its first character: `[Var4` -> `slVar4`
/// - Go's map header struct `map<string,int> *` -> `map[string]int`
/// - zero values `(string)ZEXT816(0)` -> `""`, `(error)ZEXT816(0)` -> `nil`
/// - null pointers `(internal/abi.ITab *)0x0` -> `nil`
fn go_names(l: &str) -> String {
    static SLICE_VAR: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\[Var(\d+)").unwrap());
    static MAP_PTR: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bmap<([^<>,]+),([^<>]+)> \*(\)?)").unwrap());
    static MAP_PTR_GO: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\*map<([^<>,]+),([^<>]+)>").unwrap());
    static ZERO: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\(([^()]+)\)ZEXT\d+\(0\)").unwrap());
    static NIL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\([^()]*\*\)0x0\b").unwrap());
    let l = SLICE_VAR.replace_all(l, "slVar$1");
    let l = NIL.replace_all(&l, "nil");
    // In a cast `(map<K,V> *)` no space follows; in a declaration one does.
    let l = MAP_PTR.replace_all(&l, |m: &Captures| format!("map[{}]{}{}", &m[1], &m[2], if m[3].is_empty() { " " } else { ")" }));
    let l = MAP_PTR_GO.replace_all(&l, "map[$1]$2");
    ZERO.replace_all(&l, |m: &Captures| {
        let t = m[1].trim();
        if t == "string" {
            "\"\"".to_string()
        } else if t == "error" || t.starts_with('*') || t.ends_with('*') || t.starts_with("[]") || t.starts_with("interface") || t.contains('.') {
            "nil".to_string()
        } else {
            "0".to_string()
        }
    })
    .into_owned()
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
            // Comments, and the argument spills that go with the stack check.
            while j < lines.len() && (lines[j].trim().starts_with("/*") || SPILL.is_match(&lines[j])) {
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

/// Removes the garbage collector's write barrier: `if (runtime.writeBarrier
/// ...) { ... runtime.gcWriteBarrier2() ... }`. It records pointer stores
/// for the GC; the store itself follows the block.
fn drop_write_barriers(lines: Vec<String>) -> Vec<String> {
    let mut out = Vec::with_capacity(lines.len());
    let mut i = 0;
    while i < lines.len() {
        let t = lines[i].trim();
        if t.starts_with("if (") && (t.contains("runtime.writeBarrier") || t.contains("Ram0")) && t.ends_with('{') {
            let indent = lines[i].len() - lines[i].trim_start().len();
            let close = (i + 1..lines.len()).find(|&j| {
                let l = &lines[j];
                l.trim() == "}" && l.len() - l.trim_start().len() == indent
            });
            if let Some(j) = close {
                let body = &lines[i + 1..j];
                if body.iter().any(|l| l.contains("gcWriteBarrier")) && body.iter().all(|l| !l.contains("return") && !l.trim().starts_with("if")) {
                    i = j + 1;
                    continue;
                }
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
            let param = m[2].to_string();
            let base = param.split('.').next().unwrap_or(&param).to_string();
            if count_word(&text, &slot) <= 2 {
                // Written and never read: drop it (the declaration goes later).
                subst.push((slot, String::new()));
            } else if count_assign(&text, &slot) == 1 && count_assign(&text, &param) == 0 && count_assign_any(&text, &base) == 0 {
                subst.push((slot, param));
            }
        }
    }
    lines
        .into_iter()
        .filter(|l| !SPILL.captures(l).is_some_and(|m| subst.iter().any(|(s, _)| *s == m[1])))
        // ...and the slot's own declaration.
        .filter(|l| !DECL.captures(l).is_some_and(|m| subst.iter().any(|(s, p)| *s == m[1] && !p.is_empty())))
        .map(|mut l| {
            for (s, p) in subst.iter().filter(|(_, p)| !p.is_empty()) {
                if l.contains(s.as_str()) {
                    l = Regex::new(&format!(r"\b{s}\b")).unwrap().replace_all(&l, p.as_str()).into_owned();
                }
            }
            l
        })
        .collect()
}

/// Assignments to a variable or any of its fields (`s = `, `s.len = `).
fn count_assign_any(text: &str, w: &str) -> usize {
    Regex::new(&format!(r"(?m)^\s*{}(\.\w+)* = ", regex::escape(w))).unwrap().find_iter(text).count()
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

/// `r[1] = b; r[0] = a; return r;` -> `return a, b;`. When only some words
/// are set right before the return (`r[3] = 0; r[2] = 0; return r;`), the
/// others still hold what `r` had: `return r[0], r[1], 0, 0;`.
fn multi_returns(lines: Vec<String>) -> Vec<String> {
    static TUPLE_DECL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s*\(([^()]*)\) (\w+);$").unwrap());
    static ARRAY_DECL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s*\[(\d+)\]undef8 (\w+);$").unwrap());
    let mut width: std::collections::HashMap<String, usize> = Default::default();
    for l in &lines {
        if let Some(m) = TUPLE_DECL.captures(l) {
            width.insert(m[2].to_string(), m[1].split(',').count());
        } else if let Some(m) = ARRAY_DECL.captures(l) {
            width.insert(m[2].to_string(), m[1].parse().unwrap_or(0));
        }
    }
    let mut out: Vec<String> = Vec::with_capacity(lines.len());
    for l in lines {
        if let Some(m) = RETURN.captures(&l) {
            if let Some(&n) = width.get(&m[2]) {
                let var = m[2].to_string();
                let mut vals: Vec<String> = (0..n).map(|i| format!("{var}[{i}]")).collect();
                while let Some(p) = out.last().and_then(|prev| PART_ASSIGN.captures(prev)).filter(|p| p[1] == var) {
                    let i: usize = p[2].parse().unwrap();
                    if i >= n || vals[i] != format!("{var}[{i}]") {
                        break;
                    }
                    vals[i] = p[3].to_string();
                    out.pop();
                }
                // Every word unchanged: just `return r;`.
                if vals.iter().enumerate().all(|(i, v)| *v == format!("{var}[{i}]")) {
                    out.push(l);
                    continue;
                }
                out.push(format!("{}return {};", &m[1], vals.join(", ")));
                continue;
            }
        }
        out.push(l);
    }
    multi_returns_untyped(out)
}

/// The same for tuples whose width isn't declared: only complete sets.
fn multi_returns_untyped(lines: Vec<String>) -> Vec<String> {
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
        // The engine sometimes wraps a long call so that `;` sits alone.
        let mut joined: Vec<String> = Vec::with_capacity(lines.len());
        for l in lines {
            match joined.last_mut() {
                Some(prev) if l.trim() == ";" => prev.push(';'),
                _ => joined.push(l),
            }
        }
        lines = joined;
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
