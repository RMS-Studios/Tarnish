//! Signatures of the Go standard library, for stripped Go binaries.
//!
//! A stripped Go binary keeps every function's name (the runtime needs them
//! for stack traces) but no types, so calls into the standard library come
//! out as `undef8` words. The library's exported API never changes
//! incompatibly, so a table of its signatures (`gostd.tsv`, written by
//! `scripts/gostd`) types those calls in any Go version: `strings.TrimSpace`
//! takes a `string` and returns one, `strconv.Atoi` returns `(int, error)`.
//!
//! Each value's register layout comes with it, so these signatures follow the
//! register ABI exactly: integer words in RAX, RBX, RCX, RDI, RSI, R8-R11 and
//! floats in X0-X14, a value that doesn't fit going on the stack (then the
//! function is left to `goabi`).

use crate::godwarf::{int_reg, join};
use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

static TABLE: &str = include_str!("gostd.tsv");

/// One value's register layout.
#[derive(Debug, Clone, PartialEq)]
pub enum Layout {
    /// Integer or pointer word of 1, 2, 4 or 8 bytes; `signed`, or a pointer.
    Int(u8, IntKind),
    Float(u8),
    Bool,
    String,
    Slice,
    Iface,
    Struct(Vec<Layout>),
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum IntKind {
    Signed,
    Unsigned,
    Pointer,
}

#[derive(Debug, Clone)]
pub struct Value {
    pub name: String,
    pub ty: String,
    pub layout: Layout,
}

#[derive(Debug, Clone)]
pub struct Sig {
    pub params: Vec<Value>,
    pub results: Vec<Value>,
}

static SIGS: LazyLock<HashMap<&'static str, (&'static str, &'static str)>> = LazyLock::new(|| {
    TABLE
        .lines()
        .filter_map(|l| {
            let mut it = l.split('\t');
            Some((it.next()?, (it.next()?, it.next().unwrap_or(""))))
        })
        .collect()
});

/// The signature of a standard-library function, by its symbol name.
pub fn lookup(name: &str) -> Option<Sig> {
    let &(params, results) = SIGS.get(name)?;
    let params = split(params).map(|e| {
        let mut it = e.splitn(3, ':');
        let (n, t, l) = (it.next()?, it.next()?, it.next()?);
        Some(Value { name: n.to_string(), ty: t.to_string(), layout: parse_layout(l)? })
    });
    let results = split(results).map(|e| {
        let (t, l) = e.rsplit_once(':')?;
        Some(Value { name: String::new(), ty: t.to_string(), layout: parse_layout(l)? })
    });
    Some(Sig { params: params.collect::<Option<_>>()?, results: results.collect::<Option<_>>()? })
}

pub fn len() -> usize {
    SIGS.len()
}

fn split(s: &str) -> impl Iterator<Item = &str> {
    s.split(';').filter(|e| !e.is_empty())
}

pub fn parse_layout(s: &str) -> Option<Layout> {
    let (l, rest) = parse_one(s)?;
    rest.is_empty().then_some(l)
}

fn parse_one(s: &str) -> Option<(Layout, &str)> {
    if let Some(mut rest) = s.strip_prefix('{') {
        let mut parts = vec![];
        if let Some(r) = rest.strip_prefix('}') {
            return Some((Layout::Struct(parts), r));
        }
        loop {
            let (p, r) = parse_one(rest)?;
            parts.push(p);
            if let Some(r) = r.strip_prefix(',') {
                rest = r;
            } else {
                return Some((Layout::Struct(parts), r.strip_prefix('}')?));
            }
        }
    }
    let head = s.chars().next()?;
    let rest = &s[1..];
    let size = |r: &str| -> Option<(u8, usize)> {
        let d = r.chars().next()?.to_digit(10)? as u8;
        matches!(d, 1 | 2 | 4 | 8).then_some((d, 1))
    };
    Some(match head {
        's' => (Layout::String, rest),
        'l' => (Layout::Slice, rest),
        'p' => (Layout::Int(8, IntKind::Pointer), rest),
        'b' => (Layout::Bool, rest),
        'i' => match size(rest) {
            Some((n, k)) => (Layout::Int(n, IntKind::Signed), &rest[k..]),
            None => (Layout::Iface, rest),
        },
        'u' => {
            let (n, k) = size(rest)?;
            (Layout::Int(n, IntKind::Unsigned), &rest[k..])
        }
        'f' => {
            let (n, k) = size(rest)?;
            (Layout::Float(n), &rest[k..])
        }
        _ => return None,
    })
}

/// One register-sized piece of a value.
#[derive(Clone, Copy)]
enum Piece {
    Int(u8),
    Float(u8),
}

fn pieces(l: &Layout, out: &mut Vec<Piece>) {
    match l {
        Layout::Int(n, _) => out.push(Piece::Int(*n)),
        Layout::Bool => out.push(Piece::Int(1)),
        Layout::Float(n) => out.push(Piece::Float(*n)),
        Layout::String | Layout::Iface => out.extend([Piece::Int(8); 2]),
        Layout::Slice => out.extend([Piece::Int(8); 3]),
        Layout::Struct(fs) => fs.iter().for_each(|f| pieces(f, out)),
    }
}

fn size(l: &Layout) -> u64 {
    let mut ps = vec![];
    pieces(l, &mut ps);
    ps.iter().map(|p| match p {
        Piece::Int(n) | Piece::Float(n) => *n as u64,
    }).sum()
}

/// Builds engine `<sig>`s from table signatures, collecting the `<type>`
/// definitions they use (`string`, `[]string`, `error`, ...).
#[derive(Default)]
pub struct Builder {
    pub defs: String,
    defined: HashSet<String>,
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

const PTR8: &str = r#"<type name="" metatype="ptr" size="8"><typeref name="undef8"/></type>"#;

impl Builder {
    fn define(&mut self, name: &str, body: impl FnOnce(&mut Self) -> String) -> String {
        if !self.defined.contains(name) {
            self.defined.insert(name.to_string());
            let def = body(self);
            self.defs += &def;
            self.defs.push('\n');
        }
        format!(r#"<typeref name="{}"/>"#, esc(name))
    }

    /// The engine type for a value: Go's own names for strings, slices and
    /// interfaces (so variables read `sVar1`, `slVar2`, `eVar3`).
    fn type_ref(&mut self, ty: &str, l: &Layout) -> String {
        match l {
            Layout::Int(n, k) => {
                let core = match (k, n) {
                    (IntKind::Pointer, _) => return PTR8.to_string(),
                    (IntKind::Signed, 1) => "i8",
                    (IntKind::Signed, 2) => "i16",
                    (IntKind::Signed, 4) => "i32",
                    (IntKind::Signed, _) => "i64",
                    (IntKind::Unsigned, 1) => "u8",
                    (IntKind::Unsigned, 2) => "u16",
                    (IntKind::Unsigned, 4) => "u32",
                    (IntKind::Unsigned, _) => "u64",
                };
                format!(r#"<typeref name="{core}"/>"#)
            }
            Layout::Bool => r#"<typeref name="bool"/>"#.to_string(),
            Layout::Float(4) => r#"<typeref name="f32"/>"#.to_string(),
            Layout::Float(_) => r#"<typeref name="f64"/>"#.to_string(),
            Layout::String => self.define("string", |_| {
                r#"<type name="string" metatype="struct" size="16" alignment="8"><field name="str" offset="0"><type name="" metatype="ptr" size="8"><typeref name="u8"/></type></field><field name="len" offset="8"><typeref name="i64"/></field></type>"#.to_string()
            }),
            Layout::Slice => {
                // `...T` (variadic) is a `[]T`.
                let name = ty.strip_prefix("...").map(|t| format!("[]{t}")).unwrap_or_else(|| ty.to_string());
                let name = if name.starts_with("[]") { name } else { format!("[]{name}") };
                self.define(&name, |_| {
                    format!(
                        r#"<type name="{}" metatype="struct" size="24" alignment="8"><field name="array" offset="0">{PTR8}</field><field name="len" offset="8"><typeref name="i64"/></field><field name="cap" offset="16"><typeref name="i64"/></field></type>"#,
                        esc(&name)
                    )
                })
            }
            Layout::Iface => {
                let name = if ty.is_empty() || ty.starts_with("interface") { "any" } else { ty };
                self.define(name, |_| {
                    format!(
                        r#"<type name="{}" metatype="struct" size="16" alignment="8"><field name="tab" offset="0">{PTR8}</field><field name="data" offset="8">{PTR8}</field></type>"#,
                        esc(name)
                    )
                })
            }
            Layout::Struct(fs) => {
                let total = size(l);
                if total == 0 {
                    return r#"<typeref name="undef1"/>"#.to_string();
                }
                let name = if ty.is_empty() || ty == "struct" { format!("struct_{}", self.defined.len()) } else { ty.to_string() };
                let fs = fs.clone();
                self.define(&name, |b| {
                    let mut fields = String::new();
                    let mut off = 0;
                    for (k, f) in fs.iter().enumerate() {
                        let s = size(f);
                        if s == 0 {
                            continue;
                        }
                        let t = b.type_ref("", f);
                        fields += &format!(r#"<field name="_{k}" offset="{off}">{t}</field>"#);
                        off += s;
                    }
                    let align = [8u64, 4, 2, 1].into_iter().find(|a| total.is_multiple_of(*a)).unwrap_or(1);
                    format!(r#"<type name="{}" metatype="struct" size="{total}" alignment="{align}">{fields}</type>"#, esc(&name))
                })
            }
        }
    }

    /// Registers for one value in memory order, or `None` when it goes on
    /// the stack.
    fn registers(l: &Layout, ni: &mut usize, nf: &mut usize) -> Option<Vec<String>> {
        let mut ps = vec![];
        pieces(l, &mut ps);
        let wi = ps.iter().filter(|p| matches!(p, Piece::Int(_))).count();
        let wf = ps.len() - wi;
        if *ni + wi > 9 || *nf + wf > 15 {
            return None;
        }
        ps.into_iter()
            .map(|p| match p {
                Piece::Int(s) => {
                    *ni += 1;
                    int_reg(*ni - 1, s)
                }
                Piece::Float(s) => {
                    *nf += 1;
                    Some(format!("XMM{}_{}", *nf - 1, if s == 4 { "Da" } else { "Qa" }))
                }
            })
            .collect()
    }

    /// The `<sig>` for a table signature; `None` if a value goes on the stack.
    pub fn signature(&mut self, sig: &Sig) -> Option<String> {
        let mut x = String::from("<sig>");
        let (mut ni, mut nf) = (0, 0);
        let mut res: Vec<(&Value, Vec<String>, u64)> = vec![];
        for r in &sig.results {
            let regs = Self::registers(&r.layout, &mut ni, &mut nf)?;
            let s = size(&r.layout);
            if s > 0 {
                res.push((r, regs, s));
            }
        }
        match res.as_slice() {
            [] => x += r#"<ret><typeref name="void"/></ret>"#,
            [(v, regs, _)] => {
                let t = self.type_ref(&v.ty, &v.layout);
                x += &format!(r#"<ret regs="{}">{t}</ret>"#, join(regs));
            }
            _ => {
                let names: Vec<&str> = res.iter().map(|(v, _, _)| v.ty.as_str()).collect();
                let mut fields = String::new();
                let mut regs = vec![];
                let mut off = 0;
                for (k, (v, r, s)) in res.iter().enumerate() {
                    let t = self.type_ref(&v.ty, &v.layout);
                    fields += &format!(r#"<field name="{k}" offset="{off}">{t}</field>"#);
                    off += s;
                    regs.extend(r.iter().cloned());
                }
                x += &format!(
                    r#"<ret regs="{}"><type name="{}" metatype="struct" size="{off}" alignment="1">{fields}</type></ret>"#,
                    join(&regs),
                    esc(&format!("results({})", names.join(", ")))
                );
            }
        }
        let (mut ni, mut nf) = (0, 0);
        for (k, p) in sig.params.iter().enumerate() {
            let regs = Self::registers(&p.layout, &mut ni, &mut nf)?;
            if size(&p.layout) == 0 {
                continue;
            }
            let t = self.type_ref(&p.ty, &p.layout);
            let name = if crate::godwarf::is_ident(&p.name) { p.name.clone() } else { format!("param_{}", k + 1) };
            x += &format!(r#"<param name="{}" regs="{}">{t}</param>"#, esc(&name), join(&regs));
        }
        Some(x + "</sig>")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layouts() {
        assert_eq!(parse_layout("s"), Some(Layout::String));
        assert_eq!(parse_layout("i"), Some(Layout::Iface));
        assert_eq!(parse_layout("i8"), Some(Layout::Int(8, IntKind::Signed)));
        assert_eq!(parse_layout("{u8,i8,p}").map(|l| size(&l)), Some(24));
        assert_eq!(parse_layout("{}"), Some(Layout::Struct(vec![])));
        assert_eq!(parse_layout("x"), None);
    }

    #[test]
    fn table_signatures() {
        assert!(len() > 1000, "{}", len());
        let s = lookup("strings.TrimSpace").unwrap();
        assert_eq!(s.params.len(), 1);
        assert_eq!(s.results[0].layout, Layout::String);
        let mut b = Builder::default();
        let x = b.signature(&s).unwrap();
        assert!(x.contains(r#"<ret regs="RBX,RAX"><typeref name="string"/></ret>"#), "{x}");
        assert!(x.contains(r#"<param name="s" regs="RBX,RAX">"#), "{x}");
        let x = b.signature(&lookup("strconv.Atoi").unwrap()).unwrap();
        assert!(x.contains(r#"regs="RCX,RBX,RAX""#), "{x}");
        assert!(x.contains("results(int, error)"), "{x}");
        assert!(b.defs.contains(r#"<type name="error""#));
    }
}
