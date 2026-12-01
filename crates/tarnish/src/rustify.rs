//! The Rust lens: rewrites the engine's C-shaped output using what Tarnish
//! knows about Rust enum layouts.
//!
//! - `X.tag = Some; X.Some.0 = e; return X;` -> `return Some(e);`
//! - `return (Option<i32>)((u64)e << 0x20);`  -> `return None;` (tag bits are 0)
//! - `X->tag == Circle`, `(i32)X->tag == 1`   -> `matches!(X, Circle)`, `matches!(X, Rect)`
//! - inside `if (matches!(X, Rect))`, union fields Ghidra guessed from another
//!   variant are re-mapped to Rect's field at the same offset
//! - the signature line becomes `fn name(param_1: &Shape) -> f64`
//!
//! It works on text, line by line, so it only rewrites shapes it fully
//! recognises and leaves everything else as the engine printed it.

use crate::rusttypes::EnumLayout;
use regex::{Captures, Regex};
use std::collections::HashMap;
use std::sync::LazyLock;

pub struct Lens<'a> {
    enums: &'a HashMap<String, EnumLayout>,
    traits: Option<&'a HashMap<String, crate::vtables::Trait>>,
    image: Option<(&'a crate::loader::Image, &'a std::collections::BTreeMap<u64, crate::rdata::Location>)>,
}

#[derive(Clone, Copy, PartialEq)]
enum Access {
    Value,
    Pointer,
}

impl<'a> Lens<'a> {
    pub fn new(enums: &'a HashMap<String, EnumLayout>) -> Self {
        Self { enums, traits: None, image: None }
    }

    /// Lets the lens read string literals and panic locations from the binary.
    pub fn with_image(
        mut self,
        img: &'a crate::loader::Image,
        locs: &'a std::collections::BTreeMap<u64, crate::rdata::Location>,
    ) -> Self {
        self.image = Some((img, locs));
        self
    }

    /// `x.ptr = (u8 *)0x14001d478; x.len = 4;` -> `x = "8080";`, and
    /// panic-location constants -> `loc!("src\main.rs:24:9")`.
    fn literals(&self, lines: Vec<String>) -> Vec<String> {
        let Some((img, locs)) = self.image else { return lines };
        static PTR: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"^(\s*)(\w+)\.ptr = \((?:u8|c_char) \*\)(0x[0-9a-f]+);$").unwrap());
        static LEN: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"^\s*(\w+)\.len = (0x[0-9a-f]+|\d+);$").unwrap());
        static HEX: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b0x([0-9a-f]{6,16})\b").unwrap());

        let mut out: Vec<String> = vec![];
        let mut i = 0;
        while i < lines.len() {
            // A ptr store with its len store right before or after it.
            let pair = PTR.captures(&lines[i]).and_then(|p| {
                let var = p[2].to_string();
                let addr = parse_int(&p[3])?;
                let find_len = |k: usize| {
                    LEN.captures(lines.get(k)?).filter(|l| l[1] == var).and_then(|l| parse_int(&l[2]))
                };
                if let Some(n) = find_len(i + 1) {
                    return Some((p[1].to_string(), var, addr, n, i + 1));
                }
                if i > 0 {
                    if let Some(n) = find_len(i - 1) {
                        return Some((p[1].to_string(), var, addr, n, i - 1));
                    }
                }
                None
            });
            if let Some((indent, var, addr, n, other)) = pair {
                if let Some(text) = crate::rdata::string_at(img, addr, n as usize) {
                    if other < i {
                        out.pop(); // the len line we already emitted
                    }
                    out.push(format!("{indent}{var} = {};", crate::rdata::quote(&text)));
                    i = if other > i { other + 1 } else { i + 1 };
                    continue;
                }
            }
            let l = HEX
                .replace_all(&lines[i], |c: &Captures| {
                    let addr = u64::from_str_radix(&c[1], 16).unwrap_or(0);
                    match locs.get(&addr) {
                        Some(loc) => format!("loc!({})", crate::rdata::quote(&loc.short())),
                        None => c[0].to_string(),
                    }
                })
                .into_owned();
            out.push(l);
            i += 1;
        }
        out
    }

    pub fn with_traits(mut self, traits: &'a HashMap<String, crate::vtables::Trait>) -> Self {
        self.traits = Some(traits);
        self
    }

    pub fn apply(&self, c: &str) -> String {
        let vars = self.enum_vars(c);
        let mut lines = join_wrapped(c);
        for l in lines.iter_mut() {
            *l = cleanup_names(&rejoin_halves(l));
        }
        let dyn_notes = self.dyn_calls(&mut lines);
        self.vtable_constants(&mut lines);
        lines = self.literals(lines);
        for l in lines.iter_mut() {
            *l = flatten_payload_union(l);
        }
        lines = lines.into_iter().map(|l| self.tag_checks(&l, &vars)).collect();
        self.fix_guarded_fields(&mut lines, &vars);
        lines = self.constructors(lines, &vars);
        lines = tuples(lines);
        if let Some((ty, _)) = vars.get("__ret") {
            // With a hidden return slot, every return hands back that slot
            // (but leave unit-variant returns like `return None;` alone).
            static RET_ANY: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(\s*)return (\w+);$").unwrap());
            let e = &self.enums[ty];
            for l in lines.iter_mut() {
                if let Some(m) = RET_ANY.captures(l) {
                    if !e.variants.iter().any(|v| v.name == m[2]) {
                        *l = format!("{}return __ret;", &m[1]);
                    }
                }
            }
        }
        lines = lines.into_iter().map(|l| self.cast_returns(&l, &vars)).collect();
        auto_deref(&mut lines, &vars);
        deref_pointer_params(&mut lines);
        drop_unused_decls(&mut lines);
        self.signature(&mut lines);
        for l in lines.iter_mut() {
            *l = crate::rustidioms::panics(l);
        }
        lines = crate::rustidioms::drop_noreturn_notes(lines, |l| {
            l.starts_with("panic!(") || l.split('(').next().is_some_and(crate::rustidioms::is_noreturn)
        });
        lines = crate::rustidioms::runtime_calls(lines);
        lines = crate::rustidioms::std_plumbing(lines);
        if let Some((img, _)) = self.image {
            lines = crate::rustfmt::format_calls(lines, |a, n| img.read_bytes(a, n).map(<[u8]>::to_vec));
        }
        lines = crate::rustidioms::tidy_returns(lines);
        if crate::rustidioms::option_returns(&mut lines) {
            if let Some(at) = lines.iter().position(|l| l.starts_with("fn ")) {
                lines.insert(at, "// tarnish: Option inferred from (0|1, value) returns".into());
            }
        }
        // Where each dyn call can land, just above the signature.
        if let Some(at) = lines.iter().position(|l| l.starts_with("fn ")) {
            for (k, n) in dyn_notes.into_iter().enumerate() {
                lines.insert(at + k, n);
            }
        }
        let mut out = lines.join("\n");
        out.push('\n');
        out
    }

    /// Variables (params and locals) whose type is a known Rust enum.
    fn enum_vars(&self, c: &str) -> HashMap<String, (String, Access)> {
        let mut vars = HashMap::new();
        static DECL: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"^\s*(.+?)\s*(\*?)\s*(\w+);$").unwrap());
        for line in c.lines() {
            if let Some(m) = DECL.captures(line) {
                let ty = m[1].trim();
                if self.enums.contains_key(ty) {
                    let acc = if m[2].is_empty() { Access::Value } else { Access::Pointer };
                    vars.insert(m[3].to_string(), (ty.to_string(), acc));
                }
            }
        }
        if let Some(sig) = c.lines().find(|l| is_sig_line(l)) {
            if let Some((a, b)) = param_span(sig) {
                for p in split_top(&sig[a + 1..b]) {
                    let p = p.trim();
                    let Some(sp) = p.rfind([' ', '*']) else { continue };
                    let name = &p[sp + 1..];
                    let ty_part = p[..=sp].trim();
                    let (ty, acc) = match ty_part.strip_suffix('*') {
                        Some(t) => (t.trim(), Access::Pointer),
                        None => (ty_part, Access::Value),
                    };
                    if self.enums.contains_key(ty) {
                        vars.insert(name.to_string(), (ty.to_string(), acc));
                    }
                }
            }
        }
        vars
    }

    fn variant_by_discr<'e>(&self, e: &'e EnumLayout, d: u64) -> Option<&'e str> {
        e.variants.iter().find(|v| v.discr == Some(d)).map(|v| v.name.as_str())
    }

    /// `X->tag == Circle` / `(i32)X.tag != 1` -> `matches!(X, Circle)` / `!matches!(X, Rect)`
    fn tag_checks(&self, line: &str, vars: &HashMap<String, (String, Access)>) -> String {
        static CMP: LazyLock<Regex> = LazyLock::new(|| {
            // Casts on either side come from Ghidra guessing a union member's type.
            Regex::new(r"(?:\([^()]*\))?(\w+)(?:->|\.)(?:(\w+)\.)?tag (==|!=) (?:\([^()]*\))?(-?\w+)").unwrap()
        });
        CMP.replace_all(line, |m: &Captures| {
            let var = &m[1];
            let Some((ty, _)) = vars.get(var) else { return m[0].to_string() };
            let e = &self.enums[ty];
            let rhs = &m[4];
            let variant = if e.variants.iter().any(|v| v.name == rhs) {
                Some(rhs.to_string())
            } else {
                parse_int(rhs)
                    .map(|d| d & mask(e.tag_size))
                    .and_then(|d| self.variant_by_discr(e, d))
                    .map(str::to_string)
            };
            let Some(v) = variant else { return m[0].to_string() };
            let neg = if &m[3] == "!=" { "!" } else { "" };
            format!("{neg}matches!({var}, {v})")
        })
        .into_owned()
    }

    /// Inside `if (matches!(X, V)) { ... }`, Ghidra may have picked another
    /// variant's union member for an access. Re-map `X.W.f` to V's field at
    /// the same offset and size.
    fn fix_guarded_fields(&self, lines: &mut [String], vars: &HashMap<String, (String, Access)>) {
        static GUARD: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"^\s*(?:\} else )?if \(matches!\((\w+), (\w+)\)\) \{$").unwrap());
        let mut i = 0;
        while i < lines.len() {
            let Some(m) = GUARD.captures(&lines[i]) else {
                i += 1;
                continue;
            };
            let (var, want) = (m[1].to_string(), m[2].to_string());
            let Some((ty, _)) = vars.get(&var) else {
                i += 1;
                continue;
            };
            let e = &self.enums[ty];
            if !e.variants.iter().any(|v| v.name == want) {
                i += 1;
                continue;
            }
            let end = self.remap_block(lines, i, &var, e, &want);
            // `} else {` right after: with two variants, that's the other one.
            if e.variants.len() == 2 && end + 1 < lines.len() && lines[end].trim() == "}" && lines[end + 1].trim() == "else {" {
                let other = e.variants.iter().find(|v| v.name != want).unwrap().name.clone();
                self.remap_block(lines, end + 1, &var, e, &other);
            } else if e.variants.len() == 2 && end < lines.len() && lines[end].trim() == "} else {" {
                let other = e.variants.iter().find(|v| v.name != want).unwrap().name.clone();
                self.remap_block(lines, end, &var, e, &other);
            }
            i += 1;
        }
    }

    /// Trait-object calls -> method calls. Two shapes:
    ///
    /// typed fat pointer (vtable field is our `dyn T::vtable *`):
    ///   `(*x->vtable->volume)(x->pointer, a)`  -> `x.volume(a)`
    /// slice of fat pointers walked by byte offset (loop strength reduction):
    ///   `(**(code **)(*(i64 *)((i64)&(p)->vtable + i) + 0x18))(*(undef8 *)((i64)&(p)->pointer + i))`
    ///   -> `p[i / 0x10].volume()`
    ///
    /// Returns comment lines listing the implementations each method can reach.
    fn dyn_calls(&self, lines: &mut [String]) -> Vec<String> {
        let Some(traits) = self.traits else { return vec![] };
        // Which traits does this function mention? (`dyn Speaker` in the signature or locals)
        let text = lines.join("\n");
        let present: Vec<&crate::vtables::Trait> =
            traits.values().filter(|t| text.contains(&format!("dyn {}", t.name))).collect();

        static TYPED: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"\(\*(?P<x>[\w.]+?|\([^()]+\))(?P<s1>->|\.)vtable->(?P<m>\w+)\)\((?P<x2>[\w.]+?|\([^()]+\))(?P<s2>->|\.)pointer(?P<rest>(?:,[^()]*)?)\)").unwrap()
        });
        static STRIDED: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"\(\*\*\(code \*\*\)\(\*\(\w+ \*\)\(\(i64\)&(?P<p>\([^()]+\)|[\w.]+)->vtable \+ (?P<i>\w+)\) \+ (?P<off>0x[0-9a-f]+|\d+)\)\)\s*\(\*\(\w+ \*\)\(\(i64\)&(?P<p2>\([^()]+\)|[\w.]+)->pointer \+ (?P<i2>\w+)\)(?P<rest>(?:,[^()]*)?)\)").unwrap()
        });

        let mut used: Vec<(String, String)> = vec![]; // (trait, method)
        for l in lines.iter_mut() {
            let typed = TYPED
                .replace_all(l, |c: &Captures| {
                    if c["x"] != c["x2"] {
                        return c[0].to_string();
                    }
                    let m = c["m"].to_string();
                    if let Some(t) = present.iter().find(|t| t.slots.contains(&m)) {
                        used.push((t.name.clone(), m.clone()));
                    }
                    let rest = c["rest"].trim_start_matches(',').trim();
                    format!("{}.{m}({rest})", strip_parens(&c["x"]))
                })
                .into_owned();
            let strided = STRIDED
                .replace_all(&typed, |c: &Captures| {
                    if c["p"] != c["p2"] || c["i"] != c["i2"] {
                        return c[0].to_string();
                    }
                    let Some(slot) = parse_int(&c["off"]).map(|o| (o / 8) as usize) else {
                        return c[0].to_string();
                    };
                    // Only rewrite when one trait in scope explains the slot.
                    let cands: Vec<_> = present.iter().filter(|t| slot < t.slots.len()).collect();
                    let [t] = cands.as_slice() else { return c[0].to_string() };
                    let m = t.slots[slot].clone();
                    used.push((t.name.clone(), m.clone()));
                    let rest = c["rest"].trim_start_matches(',').trim();
                    format!("{}[{} / 0x10].{m}({rest})", strip_parens(&c["p"]), &c["i"])
                })
                .into_owned();
            *l = strided;
        }

        used.sort();
        used.dedup();
        let mut notes = vec![];
        for (tname, m) in used {
            let Some(t) = traits.values().find(|t| t.name == tname) else { continue };
            let Some(slot) = t.slots.iter().position(|s| *s == m) else { continue };
            let targets: Vec<String> = t
                .impls
                .iter()
                .filter_map(|imp| imp.fns.get(slot).filter(|&&f| f != 0).map(|_| imp.ty.clone()))
                .collect();
            notes.push(format!("// dyn {tname}::{m} -> {}", targets.join(", ")));
        }
        notes
    }

    /// `(dyn Speaker::vtable *)0x14001d498` -> `&<Dog as Speaker>::{vtable}`
    fn vtable_constants(&self, lines: &mut [String]) {
        let Some(traits) = self.traits else { return };
        static CONST: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"\(dyn ([\w:<>, ]+?)::vtable \*\)(0x[0-9a-f]+)").unwrap());
        for l in lines.iter_mut() {
            *l = CONST
                .replace_all(l, |c: &Captures| {
                    let addr = parse_int(&c[2]).unwrap_or(0);
                    for t in traits.values().filter(|t| t.name == c[1]) {
                        if let Some(imp) = t.impls.iter().find(|i| i.vtable == addr) {
                            return format!("&<{} as {}>::{{vtable}}", imp.ty, t.name);
                        }
                    }
                    c[0].to_string()
                })
                .into_owned();
        }
    }

    /// Re-maps `var.W.f` to `var.want.f'` (same offset and size) inside the
    /// block opened on line `open`. Returns the index of its closing line.
    fn remap_block(&self, lines: &mut [String], open: usize, var: &str, e: &EnumLayout, want: &str) -> usize {
        let Some(target) = e.variants.iter().find(|v| v.name == want) else { return open };
        let re = Regex::new(&format!(r"\b{}(->|\.)(\w+)\.(\w+)", regex::escape(var))).unwrap();
        let mut depth = 0i32;
        let mut j = open;
        while j < lines.len() {
            depth += lines[j].matches('{').count() as i32;
            depth -= lines[j].matches('}').count() as i32;
            if j > open {
                lines[j] = re
                    .replace_all(&lines[j], |c: &Captures| {
                        let (sep, w, f) = (&c[1], &c[2], &c[3]);
                        if w == want {
                            return c[0].to_string();
                        }
                        let Some(src) = e.variants.iter().find(|v| v.name == w) else {
                            return c[0].to_string();
                        };
                        // The niche union gives non-dataful variants a `tag` field.
                        let src_field = if f == "tag" {
                            Some((e.tag_offset, e.tag_size))
                        } else {
                            src.fields.iter().find(|x| x.0 == f).map(|x| (x.1, x.2.size()))
                        };
                        let Some((off, size)) = src_field else { return c[0].to_string() };
                        match target.fields.iter().find(|x| x.1 == off && x.2.size() == size) {
                            Some((tf, _, _)) => format!("{var}{sep}{want}.{tf}"),
                            None => c[0].to_string(),
                        }
                    })
                    .into_owned();
            }
            if depth == 0 && j > open {
                return j;
            }
            j += 1;
        }
        j
    }

    /// Collapses `X.tag = V; X.V.f = e; ... return X;` into `return V(e);`.
    fn constructors(&self, lines: Vec<String>, vars: &HashMap<String, (String, Access)>) -> Vec<String> {
        static ASSIGN: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"^(\s*)(\w+)(?:->|\.)(?:(\w+)\.)?(\w+) = (.+);$").unwrap());
        static RET: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(\s*)return (\w+);$").unwrap());

        let mut out = vec![];
        let mut i = 0;
        while i < lines.len() {
            // Gather a run of assignments to one enum variable.
            let Some(first) = ASSIGN.captures(&lines[i]) else {
                out.push(lines[i].clone());
                i += 1;
                continue;
            };
            let var = first[2].to_string();
            let Some((ty, _)) = vars.get(&var) else {
                out.push(lines[i].clone());
                i += 1;
                continue;
            };
            let e = &self.enums[ty];
            let mut tag: Option<String> = None;
            let mut vals: Vec<(String, String, String)> = vec![]; // (variant, field, value)
            let mut j = i;
            while j < lines.len() {
                let Some(a) = ASSIGN.captures(&lines[j]) else { break };
                if a[2] != var {
                    break;
                }
                let field = a[4].to_string();
                let value = a[5].to_string();
                if field == "tag" {
                    tag = Some(value);
                } else if let Some(w) = a.get(3) {
                    vals.push((w.as_str().to_string(), field, value));
                } else if let Some((w, f)) = field.split_once('.') {
                    vals.push((w.to_string(), f.to_string(), value));
                } else {
                    break;
                }
                j += 1;
            }
            // With a hidden return slot (`__ret`), the function always returns
            // that slot, whatever register copy Ghidra shows; skip plain
            // `a = b;` copies between the stores and the return.
            if var == "__ret" {
                static COPY: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s*\w+ = \w+;$").unwrap());
                while j < lines.len() && COPY.is_match(&lines[j]) {
                    j += 1;
                }
            }
            let returns = j < lines.len() && RET.captures(&lines[j]).is_some_and(|r| r[2] == var || var == "__ret");
            let built = tag.as_deref().and_then(|t| {
                let variant = e
                    .variants
                    .iter()
                    .find(|v| v.name == t)
                    .or_else(|| parse_int(t).and_then(|d| e.variants.iter().find(|v| v.discr == Some(d))))?;
                // Every payload assignment must belong to the tagged variant.
                if vals.iter().any(|(w, _, _)| w != &variant.name) {
                    return None;
                }
                Some(construct(variant, &vals))
            });
            match (returns, built) {
                (true, Some(expr)) => {
                    let indent = RET.captures(&lines[j]).unwrap()[1].to_string();
                    out.push(format!("{indent}return {expr};"));
                    i = j + 1;
                }
                (false, Some(expr)) if j > i => {
                    // A whole value written in place: `X = Variant(..);`
                    let indent = &first[1];
                    out.push(format!("{indent}{var} = {expr};"));
                    i = j;
                }
                _ => {
                    out.push(lines[i].clone());
                    i += 1;
                }
            }
        }
        out
    }

    /// `return (Option<i32>)((u64)x << 0x20);` -> `return None;` when the
    /// shift leaves the tag bits zero and the zero variant carries no data.
    fn cast_returns(&self, line: &str, _vars: &HashMap<String, (String, Access)>) -> String {
        static CAST: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"^(\s*)return \(([^()]+)\)(.+);$").unwrap());
        static SHIFT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"<< (0x[0-9a-f]+|\d+)\)$").unwrap());
        let Some(m) = CAST.captures(line) else { return line.to_string() };
        let Some(e) = self.enums.get(m[2].trim()) else { return line.to_string() };
        let expr = m[3].trim();
        let tag_value = if let Some(s) = SHIFT.captures(expr) {
            let bits = parse_int(&s[1]).unwrap_or(0);
            (e.tag_offset == 0 && bits >= e.tag_size as u64 * 8).then_some(0)
        } else {
            parse_int(expr.trim_matches(|c| c == '(' || c == ')'))
                .filter(|_| e.tag_offset == 0)
                .map(|v| v & mask(e.tag_size))
        };
        let Some(d) = tag_value else { return line.to_string() };
        match e.variants.iter().find(|v| v.discr == Some(d)) {
            Some(v) if v.fields.is_empty() => format!("{}return {};", &m[1], v.name),
            _ => line.to_string(),
        }
    }

    /// `f64 rusty::area(Shape *param_1)` -> `fn rusty::area(param_1: &Shape) -> f64`
    fn signature(&self, lines: &mut [String]) {
        let Some(idx) = lines.iter().position(|l| is_sig_line(l))
        else {
            return;
        };
        let l = &lines[idx];
        let Some((open, close)) = param_span(l) else { return };
        let head = &l[..open];
        // Names like `<Cat as Speaker>::volume` contain spaces, so split
        // return type from name at the last space/star outside <...>.
        let mut depth = 0i32;
        let mut sp = None;
        for (i, ch) in head.char_indices() {
            match ch {
                '<' => depth += 1,
                '>' => depth -= 1,
                ' ' | '*' if depth == 0 => sp = Some(i),
                _ => {}
            }
        }
        let Some(sp) = sp else { return };
        let name = &head[sp + 1..];
        let mut ret = head[..=sp].trim().to_string();
        let mut params = vec![];
        let mut sret = false;
        for p in split_top(&l[open + 1..close]) {
            let p = p.trim();
            if p.is_empty() || p == "void" {
                continue;
            }
            let Some(sp) = p.rfind([' ', '*']) else { continue };
            let pname = &p[sp + 1..];
            let ty = p[..=sp].trim();
            if pname == "__ret" {
                sret = true;
                continue;
            }
            params.push(format!("{pname}: {}", rust_type(ty)));
        }
        if sret {
            ret = ret.trim_end_matches('*').trim().to_string();
        }
        let ret = rust_type(&ret);
        let arrow = if ret == "void" || ret == "()" { String::new() } else { format!(" -> {ret}") };
        lines[idx] = format!("fn {name}({}){arrow}", params.join(", "));
    }
}

/// References to enums auto-deref in Rust: `param_1->Rect.w` -> `param_1.Rect.w`.
fn auto_deref(lines: &mut [String], vars: &HashMap<String, (String, Access)>) {
    for (name, (_, acc)) in vars {
        if *acc != Access::Pointer {
            continue;
        }
        let re = Regex::new(&format!(r"\b{}->", regex::escape(name))).unwrap();
        for l in lines.iter_mut() {
            *l = re.replace_all(l, format!("{name}.")).into_owned();
        }
    }
}

/// Pointer parameters become `&T` in the signature, so `p->x` reads as `p.x`.
fn deref_pointer_params(lines: &mut [String]) {
    let Some(idx) = lines.iter().position(|l| is_sig_line(l)) else { return };
    let l = lines[idx].clone();
    let Some((a, b)) = param_span(&l) else { return };
    for p in split_top(&l[a + 1..b]) {
        let p = p.trim();
        let Some(star) = p.rfind('*') else { continue };
        let name = p[star + 1..].trim();
        if name.is_empty() || name == "__ret" || !name.chars().all(|c| c.is_alphanumeric() || c == '_') {
            continue;
        }
        let re = Regex::new(&format!(r"\b{}->", regex::escape(name))).unwrap();
        for line in lines.iter_mut().skip(idx + 1) {
            *line = re.replace_all(line, format!("{name}.")).into_owned();
        }
    }
}

/// Drops local declarations whose variable the rewrites made unused.
fn drop_unused_decls(lines: &mut Vec<String>) {
    // A declaration is `  Type name;` with no operators, calls or keywords.
    static DECL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^  [A-Za-z_&\[(][^=;]*?[ *]([A-Za-z_]\w*);$").unwrap());
    let Some(open) = lines.iter().position(|l| l == "{") else { return };
    // The engine always ends the declaration block with a blank line.
    let Some(blank) = lines[open + 1..].iter().position(|l| l.trim().is_empty()).map(|k| open + 1 + k) else {
        return;
    };
    if lines[open + 1..blank].iter().any(|l| !DECL.is_match(l) || l.trim_start().starts_with("return ")) {
        return;
    }
    let mut i = open + 1;
    while i < lines.len() && !lines[i].trim().is_empty() {
        let Some(m) = DECL.captures(&lines[i]) else { break };
        let name = m[1].to_string();
        let word = Regex::new(&format!(r"\b{}\b", regex::escape(&name))).unwrap();
        let used = lines.iter().enumerate().any(|(k, l)| k != i && word.is_match(l));
        if used {
            i += 1;
        } else {
            lines.remove(i);
        }
    }
}

fn construct(v: &crate::rusttypes::VariantLayout, vals: &[(String, String, String)]) -> String {
    if v.fields.is_empty() {
        return v.name.clone();
    }
    let get = |f: &str| vals.iter().find(|x| x.1 == f).map(|x| x.2.clone()).unwrap_or_else(|| "_".into());
    if v.fields.iter().all(|(n, _, _)| n.chars().all(|c| c.is_ascii_digit())) {
        let args: Vec<String> = v.fields.iter().map(|(n, _, _)| get(n)).collect();
        format!("{}({})", v.name, args.join(", "))
    } else {
        let args: Vec<String> = v.fields.iter().map(|(n, _, _)| format!("{n}: {}", get(n))).collect();
        format!("{} {{ {} }}", v.name, args.join(", "))
    }
}

/// C pointer spelling to a Rust reference: `Shape *` -> `&Shape`.
fn rust_type(t: &str) -> String {
    let t = t.trim();
    match t.strip_suffix('*') {
        Some(inner) => format!("&{}", rust_type(inner)),
        None => match t {
            "void" => "()".into(),
            other => other.to_string(),
        },
    }
}

/// `(param_1->v).Circle.r` -> `param_1->Circle.r`, `x.v.Rect.w` -> `x.Rect.w`,
/// `(__ret.Ok).tag` -> `__ret.Ok.tag`
fn flatten_payload_union(line: &str) -> String {
    static PAREN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\((\w+)(->|\.)v\)\.").unwrap());
    static DOT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b(\w+)(->|\.)v\.").unwrap());
    static MEMBER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\((\w+)(->|\.)(\w+)\)\.").unwrap());
    let l = PAREN.replace_all(line, "$1$2");
    let l = DOT.replace_all(&l, "$1$2");
    MEMBER.replace_all(&l, "$1$2$3.").into_owned()
}

/// The engine wraps long statements onto deeper-indented continuation lines;
/// join them so each statement is one line for pattern matching.
pub(crate) fn join_wrapped(c: &str) -> Vec<String> {
    let mut out: Vec<String> = vec![];
    let mut in_body = false;
    for line in c.lines() {
        let indent = line.len() - line.trim_start().len();
        in_body |= line == "{";
        // A long return type puts the signature on two lines, both at
        // column 0: `HashMap<&str, u32> *` then `name(params)`.
        if !in_body && indent == 0 && line.contains('(') {
            if let Some(prev) = out.last_mut() {
                let p = prev.trim();
                if !p.is_empty() && !p.starts_with("//") && !p.contains('(') && !p.ends_with(';') {
                    prev.push(' ');
                    prev.push_str(line);
                    continue;
                }
            }
        }
        if let Some(prev) = out.last_mut() {
            let p = prev.trim_end();
            let prev_indent = prev.len() - prev.trim_start().len();
            let open = !(p.is_empty()
                || p.ends_with(';')
                || p.ends_with('{')
                || p.ends_with('}')
                || p.ends_with(':')
                || p.ends_with("*/")
                || p.starts_with("//"));
            if open && !line.trim().is_empty() && indent > prev_indent + 2 && !line.trim_start().starts_with("/*") {
                prev.push_str(line.trim_start());
                continue;
            }
        }
        out.push(line.to_string());
    }
    out
}

/// `CONCAT44(x.tag._4_4_,x.tag._0_4_)` -> `x.tag`: the engine split a value
/// into halves and glued them back together.
fn rejoin_halves(line: &str) -> String {
    static HALVES: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"CONCAT(\d)(\d)\(([\w.>\-]+)\._(\d+)_(\d+)_,([\w.>\-]+)\._0_(\d+)_\)").unwrap());
    HALVES
        .replace_all(line, |c: &Captures| {
            let (hi, lo) = (&c[3], &c[6]);
            let ok = hi == lo && c[1] == c[5] && c[2] == c[7] && c[4] == c[7];
            if ok { hi.to_string() } else { c[0].to_string() }
        })
        .into_owned()
}

/// The engine names locals after their type's first character, which gives
/// `&Var3` for a `&str` local. That reads as taking an address, so use `rVar3`.
/// Same for tuples (`(Var3`) and arrays (`[Var3`), which become `tVar3` / `aVar3`.
fn cleanup_names(line: &str) -> String {
    static AMP: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"&(Var\d+|Stack_[0-9a-f]+)\b").unwrap());
    static PAREN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\((Var\d+|Stack_[0-9a-f]+)\b").unwrap());
    static BRACKET: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\[(Var\d+|Stack_[0-9a-f]+)\b").unwrap());
    let l = AMP.replace_all(line, "r$1");
    let l = PAREN.replace_all(&l, "t$1");
    BRACKET.replace_all(&l, "a$1").into_owned()
}

/// The function's signature line: the first non-comment line with a parameter list.
fn is_sig_line(l: &str) -> bool {
    let t = l.trim_start();
    !t.is_empty() && !t.starts_with("//") && !t.starts_with("/*") && l.contains('(')
}

/// The parameter list's parentheses on a signature line: the `(` matching
/// the final `)`, so return types like `(u32, u32)` don't confuse it.
fn param_span(line: &str) -> Option<(usize, usize)> {
    let close = line.rfind(')')?;
    let mut depth = 0i32;
    for (i, c) in line[..=close].char_indices().rev() {
        match c {
            ')' => depth += 1,
            '(' => {
                depth -= 1;
                if depth == 0 {
                    return Some((i, close));
                }
            }
            _ => {}
        }
    }
    None
}

/// Tuples: `t.0 = a; t.1 = b; return t;` -> `return (a, b);`, and
/// `return ((u32, u32))((u64)x << 0x20);` -> `return (0, x);`.
fn tuples(lines: Vec<String>) -> Vec<String> {
    static DECL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s*(\(.*\)) (\w+);$").unwrap());
    static ASSIGN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(\s*)(\w+)\.(\d+) = (.+);$").unwrap());
    static RET: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(\s*)return (\w+);$").unwrap());
    static SHIFT: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^(\s*)return \(\((.+)\)\)\(\(u\d+\)(.+) << (0x[0-9a-f]+|\d+)\);$").unwrap());

    let mut arity: HashMap<String, usize> = HashMap::new();
    let mut tuple_types: Vec<String> = vec![];
    for l in &lines {
        if let Some(m) = DECL.captures(l) {
            let n = split_top(&m[1][1..m[1].len() - 1]).len();
            arity.insert(m[2].to_string(), n);
            tuple_types.push(m[1][1..m[1].len() - 1].to_string());
        }
    }
    let mut out = vec![];
    let mut i = 0;
    while i < lines.len() {
        if let Some(s) = SHIFT.captures(&lines[i]) {
            // (u32, u32) shifted left by 32: field 0 is zero, field 1 is x.
            let fields = split_top(&s[2]);
            let first_bits = fields.first().and_then(|f| f.trim().strip_prefix(['u', 'i'])).and_then(|b| b.parse::<u64>().ok());
            if fields.len() == 2 && first_bits == parse_int(&s[4]) {
                out.push(format!("{}return (0, {});", &s[1], s[3].trim()));
                i += 1;
                continue;
            }
        }
        let Some(first) = ASSIGN.captures(&lines[i]) else {
            out.push(lines[i].clone());
            i += 1;
            continue;
        };
        let var = first[2].to_string();
        let Some(&n) = arity.get(&var) else {
            out.push(lines[i].clone());
            i += 1;
            continue;
        };
        let mut vals: Vec<Option<String>> = vec![None; n];
        let mut j = i;
        while j < lines.len() {
            let Some(a) = ASSIGN.captures(&lines[j]) else { break };
            if a[2] != var {
                break;
            }
            let Ok(k) = a[3].parse::<usize>() else { break };
            if k >= n {
                break;
            }
            vals[k] = Some(a[4].to_string());
            j += 1;
        }
        if vals.iter().all(Option::is_some) {
            let tuple = format!("({})", vals.into_iter().flatten().collect::<Vec<_>>().join(", "));
            let indent = first[1].to_string();
            if j < lines.len() && RET.captures(&lines[j]).is_some_and(|r| r[2] == var) {
                out.push(format!("{indent}return {tuple};"));
                i = j + 1;
            } else {
                out.push(format!("{indent}{var} = {tuple};"));
                i = j;
            }
            continue;
        }
        out.push(lines[i].clone());
        i += 1;
    }
    let _ = tuple_types;
    out
}

fn strip_parens(s: &str) -> &str {
    match s.strip_prefix('(').and_then(|x| x.strip_suffix(')')) {
        Some(inner) if !inner.contains(['(', ')']) => inner,
        _ => s,
    }
}

fn split_top(s: &str) -> Vec<String> {
    let mut out = vec![];
    let mut depth = 0;
    let mut cur = String::new();
    for ch in s.chars() {
        match ch {
            '<' | '(' | '[' => {
                depth += 1;
                cur.push(ch)
            }
            '>' | ')' | ']' => {
                depth -= 1;
                cur.push(ch)
            }
            ',' if depth == 0 => out.push(std::mem::take(&mut cur)),
            _ => cur.push(ch),
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur);
    }
    out
}

/// Parses `0x1f`, `31` or `-1` (as two's complement).
fn parse_int(s: &str) -> Option<u64> {
    let s = s.trim();
    if let Some(neg) = s.strip_prefix('-') {
        return parse_int(neg).map(|v| v.wrapping_neg());
    }
    match s.strip_prefix("0x") {
        Some(h) => u64::from_str_radix(h, 16).ok(),
        None => s.parse().ok(),
    }
}

fn mask(size: u32) -> u64 {
    if size >= 8 { u64::MAX } else { (1u64 << (size * 8)) - 1 }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pdbtypes::Ty;
    use crate::rusttypes::{EnumLayout, VariantLayout};

    fn i32_ty() -> Ty {
        Ty::Prim { name: "i32", size: 4 }
    }
    fn f64_ty() -> Ty {
        Ty::Prim { name: "f64", size: 8 }
    }

    fn layouts() -> HashMap<String, EnumLayout> {
        let option = EnumLayout {
            name: "Option<i32>".into(),
            size: 8,
            tag_offset: 0,
            tag_size: 4,
            niche: false,
            variants: vec![
                VariantLayout { name: "None".into(), discr: Some(0), fields: vec![] },
                VariantLayout { name: "Some".into(), discr: Some(1), fields: vec![("0".into(), 4, i32_ty())] },
            ],
        };
        let shape = EnumLayout {
            name: "Shape".into(),
            size: 24,
            tag_offset: 0,
            tag_size: 8,
            niche: false,
            variants: vec![
                VariantLayout { name: "Circle".into(), discr: Some(0), fields: vec![("r".into(), 8, f64_ty())] },
                VariantLayout {
                    name: "Rect".into(),
                    discr: Some(1),
                    fields: vec![("w".into(), 8, f64_ty()), ("h".into(), 16, f64_ty())],
                },
                VariantLayout { name: "Empty".into(), discr: Some(2), fields: vec![] },
            ],
        };
        [option, shape].into_iter().map(|l| (l.name.clone(), l)).collect()
    }

    #[test]
    fn option_constructors_and_none_cast() {
        let l = layouts();
        let c = "Option<i32> f(i64 param_1)\n\n{\n  Option<i32> OVar1;\n  \n  if (param_1 == 0) {\n    return (Option<i32>)((u64)uVar2 << 0x20);\n  }\n  OVar1.Some.0 = 7;\n  OVar1.tag = Some;\n  return OVar1;\n}\n";
        let out = Lens::new(&l).apply(c);
        assert!(out.contains("fn f(param_1: i64) -> Option<i32>"), "{out}");
        assert!(out.contains("return None;"), "{out}");
        assert!(out.contains("return Some(7);"), "{out}");
        assert!(!out.contains("OVar1"), "unused decl should be dropped:\n{out}");
    }

    fn speaker() -> HashMap<String, crate::vtables::Trait> {
        let t = crate::vtables::Trait {
            path: "rusty::Speaker".into(),
            name: "Speaker".into(),
            slots: ["drop_in_place", "size", "align", "volume", "louder"].map(String::from).to_vec(),
            impls: vec![
                crate::vtables::Impl { ty: "Dog".into(), vtable: 0x1000, fns: vec![1, 4, 4, 0x10, 0x20] },
                crate::vtables::Impl { ty: "Cat".into(), vtable: 0x2000, fns: vec![2, 4, 4, 0x30, 0x40] },
            ],
        };
        [(t.path.clone(), t)].into_iter().collect()
    }

    #[test]
    fn dyn_calls_strided_and_typed() {
        let l = layouts();
        let traits = speaker();
        let c = "u32 total(&[Box<dyn Speaker>] param_1, &dyn Speaker param_2)\n\n{\n  i64 iVar3;\n  \n  iVar1 = (**(code **)(*(i64 *)((i64)&(param_1.ptr)->vtable + iVar3) + 0x18))\n                    (*(undef8 *)((i64)&(param_1.ptr)->pointer + iVar3));\n  iVar2 = (*param_2.vtable->louder)(param_2.pointer,7);\n  return iVar1 + iVar2;\n}\n";
        let out = Lens::new(&l).with_traits(&traits).apply(c);
        assert!(out.contains("iVar1 = param_1.ptr[iVar3 / 0x10].volume();"), "{out}");
        assert!(out.contains("iVar2 = param_2.louder(7);"), "{out}");
        assert!(out.contains("// dyn Speaker::volume -> Dog, Cat"), "{out}");
        assert!(out.contains("// dyn Speaker::louder -> Dog, Cat"), "{out}");
    }

    #[test]
    fn tuple_returns_without_types() {
        let l = layouts();
        let c = "(u32, u32) sub_140001260(i64 param_1,i64 param_2)\n\n{\n  (u32, u32) (Var3;\n  \n  if (param_2 == 0) {\n    (Var3.0 = 0;\n    (Var3.1 = 0;\n    return (Var3;\n  }\n  return ((u32, u32))((u64)uVar1 << 0x20);\n}\n";
        let out = Lens::new(&l).apply(c);
        assert!(out.contains("fn sub_140001260(param_1: i64, param_2: i64) -> (u32, u32)"), "{out}");
        assert!(out.contains("return (0, 0);"), "{out}");
        assert!(out.contains("return (0, uVar1);"), "{out}");
        assert!(!out.contains("(Var3"), "{out}");
    }

    #[test]
    fn names_with_spaces_and_no_locals() {
        let l = layouts();
        let c = "u32 <Cat as Speaker>::volume(Cat *param_1)\n\n{\n  return param_1->0 + 1;\n}\n";
        let out = Lens::new(&l).apply(c);
        assert!(out.contains("fn <Cat as Speaker>::volume(param_1: &Cat) -> u32"), "{out}");
        assert!(out.contains("return param_1.0 + 1;"), "{out}");
    }

    #[test]
    fn tag_checks_and_guarded_field_remap() {
        let l = layouts();
        let c = "f64 area(Shape *param_1)\n\n{\n  if ((i32)param_1->tag == 1) {\n    return (param_1->v).Circle.r * (param_1->v).Rect.h;\n  }\n  return 0.0;\n}\n";
        let out = Lens::new(&l).apply(c);
        assert!(out.contains("fn area(param_1: &Shape) -> f64"), "{out}");
        assert!(out.contains("if (matches!(param_1, Rect)) {"), "{out}");
        assert!(out.contains("param_1.Rect.w * param_1.Rect.h"), "{out}");
    }
}
