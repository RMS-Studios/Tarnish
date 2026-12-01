//! Rust layouts and ABI, translated for the decompiler engine.
//!
//! Takes types from `pdbtypes` (rustc's CodeView encoding) and produces:
//! - Ghidra type definitions (XML) with Rust names, e.g. `Option<i32>`, `&[i32]`
//! - function signatures with exact storage, following Rust's own ABI rather
//!   than the C calling convention (scalar pairs in two registers, large
//!   values by hidden pointer).
//!
//! Enums (`enum2$<T>` in the PDB) are modelled three ways:
//! - tagged, payloads don't overlap  -> struct { tag, Some.0, ... }
//! - tagged, payloads overlap        -> struct { tag, v: union { Circle {..}, Rect {..} } }
//! - niche (tag lives inside a field) -> union { Ok {tag, 0}, Err {0} }

use crate::pdbtypes::{RecordKind, Ty, TypeDb};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write;

/// Turns rustc's CodeView type names into Rust syntax with short paths.
pub fn pretty(name: &str) -> String {
    let mut s = name.to_string();
    // Allocator parameters are noise.
    for noise in [",alloc::alloc::Global", ", alloc::alloc::Global"] {
        s = s.replace(noise, "");
    }
    pretty_inner(&s)
}

fn pretty_inner(s: &str) -> String {
    let s = s.trim();
    if let Some(inner) = strip_wrapper(s, "enum2$<") {
        return pretty_inner(inner);
    }
    if let Some(inner) = strip_wrapper(s, "ref$<") {
        return format!("&{}", pretty_inner(inner));
    }
    if let Some(inner) = strip_wrapper(s, "ref_mut$<") {
        return format!("&mut {}", pretty_inner(inner));
    }
    if let Some(inner) = strip_wrapper(s, "ptr_const$<") {
        return format!("*const {}", pretty_inner(inner));
    }
    if let Some(inner) = strip_wrapper(s, "ptr_mut$<") {
        return format!("*mut {}", pretty_inner(inner));
    }
    if let Some(inner) = strip_wrapper(s, "slice2$<") {
        return format!("[{}]", pretty_inner(inner));
    }
    if let Some(inner) = strip_wrapper(s, "dyn$<") {
        return format!("dyn {}", pretty_inner(inner));
    }
    if let Some(inner) = strip_wrapper(s, "tuple$<") {
        let parts: Vec<String> = split_generics(inner).iter().map(|p| pretty_inner(p)).collect();
        return format!("({})", parts.join(", "));
    }
    if let Some(inner) = strip_wrapper(s, "array$<") {
        let parts = split_generics(inner);
        if parts.len() == 2 {
            return format!("[{}; {}]", pretty_inner(&parts[0]), parts[1].trim());
        }
    }
    if s == "str$" {
        return "str".into();
    }
    if s == "tuple$<>" {
        return "()".into();
    }
    // path::to::Name<Args> -> Name<Args>, recursing into Args
    if let Some(lt) = s.find('<') {
        if s.ends_with('>') {
            let head = last_segment(&s[..lt]);
            let args: Vec<String> = split_generics(&s[lt + 1..s.len() - 1]).iter().map(|p| pretty_inner(p)).collect();
            return format!("{head}<{}>", args.join(", "));
        }
    }
    last_segment(s).to_string()
}

fn strip_wrapper<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    s.strip_prefix(prefix)?.strip_suffix('>').map(str::trim)
}

fn last_segment(path: &str) -> &str {
    // Keep `impl$`/closure-ish suffixes readable, just drop the module path.
    path.rsplit("::").next().unwrap_or(path)
}

/// Splits "A,B<C,D>,E" at top-level commas.
fn split_generics(s: &str) -> Vec<String> {
    let mut out = vec![];
    let mut depth = 0;
    let mut cur = String::new();
    for c in s.chars() {
        match c {
            '<' | '(' | '[' => {
                depth += 1;
                cur.push(c)
            }
            '>' | ')' | ']' => {
                depth -= 1;
                cur.push(c)
            }
            ',' if depth == 0 => out.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur);
    }
    out
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

fn field_name(n: &str) -> String {
    // rustc spells tuple fields __0, __1
    match n.strip_prefix("__") {
        Some(d) if d.chars().all(|c| c.is_ascii_digit()) => d.to_string(),
        _ => match n {
            "data_ptr" => "ptr".into(),
            "length" => "len".into(),
            _ => n.to_string(),
        },
    }
}

/// How rustc's ABI sees a type: one scalar, two scalars, or a blob.
#[derive(Debug, Clone, PartialEq)]
pub enum Abi {
    Zst,
    Scalar(Leaf),
    Pair(Leaf, Leaf),
    Aggregate,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Leaf {
    pub offset: u32,
    pub size: u32,
    pub float: bool,
}

/// Rust enum as seen in an `enum2$<T>` union.
#[derive(Debug, Clone)]
pub struct EnumLayout {
    pub name: String,
    pub size: u32,
    pub tag_offset: u32,
    pub tag_size: u32,
    pub niche: bool,
    pub variants: Vec<VariantLayout>,
}

#[derive(Debug, Clone)]
pub struct VariantLayout {
    pub name: String,
    /// Exact discriminant if the variant has one.
    pub discr: Option<u64>,
    pub fields: Vec<(String, u32, Ty)>,
}

pub fn enum_layout(db: &TypeDb, name: &str) -> Option<EnumLayout> {
    if !name.starts_with("enum2$<") {
        return None;
    }
    let u = db.records.get(name)?;
    let tag = u.fields.iter().find(|f| f.name == "tag")?;
    let mut variants = vec![];
    let mut niche = false;
    for f in &u.fields {
        if !f.name.starts_with("variant") {
            continue;
        }
        let Ty::Named { name: vname, .. } = &f.ty else { continue };
        let vrec = db.records.get(vname)?;
        let value = vrec.fields.iter().find(|x| x.name == "value")?;
        let Ty::Named { name: payload_name, .. } = &value.ty else { continue };
        let short = payload_name.rsplit("::").next().unwrap_or(payload_name).to_string();
        let discr = db.constants.get(&format!("{vname}::DISCR_EXACT")).copied();
        if discr.is_none() && db.constants.contains_key(&format!("{vname}::DISCR_BEGIN")) {
            niche = true;
        }
        let fields = db
            .records
            .get(payload_name)
            .map(|p| {
                p.fields
                    .iter()
                    .filter(|x| x.ty.size() > 0)
                    .map(|x| (field_name(&x.name), x.offset, x.ty.clone()))
                    .collect()
            })
            .unwrap_or_default();
        variants.push(VariantLayout { name: short, discr, fields });
    }
    // A payload overlapping the tag also means the tag is a niche.
    let (t0, t1) = (tag.offset, tag.offset + tag.ty.size());
    for v in &variants {
        for (_, off, ty) in &v.fields {
            if *off < t1 && off + ty.size() > t0 {
                niche = true;
            }
        }
    }
    Some(EnumLayout {
        name: pretty(name),
        size: u.size,
        tag_offset: tag.offset,
        tag_size: tag.ty.size(),
        niche,
        variants,
    })
}

/// Collects scalar leaves of a type at their offsets (best effort).
fn leaves(db: &TypeDb, ty: &Ty, base: u32, out: &mut Vec<Leaf>, depth: u32) -> bool {
    if depth > 12 {
        return false;
    }
    match ty {
        Ty::Void => true,
        Ty::Prim { name, size } => {
            out.push(Leaf { offset: base, size: *size, float: name.starts_with('f') });
            true
        }
        Ty::Ptr { size, .. } => {
            out.push(Leaf { offset: base, size: *size, float: false });
            true
        }
        Ty::Array { elem, size } => {
            let es = elem.size();
            if es == 0 {
                return true;
            }
            for i in 0..(size / es) {
                if !leaves(db, elem, base + i * es, out, depth + 1) {
                    return false;
                }
            }
            true
        }
        Ty::Named { name, size } => {
            if *size == 0 {
                return true;
            }
            if let Some(e) = enum_layout(db, name) {
                out.push(Leaf { offset: base + e.tag_offset, size: e.tag_size, float: false });
                for v in &e.variants {
                    for (_, off, fty) in &v.fields {
                        if !leaves(db, fty, base + off, out, depth + 1) {
                            return false;
                        }
                    }
                }
                return true;
            }
            if let Some(e) = db.enums.get(name) {
                out.push(Leaf { offset: base, size: e.underlying.size(), float: false });
                return true;
            }
            let Some(r) = db.records.get(name) else { return false };
            for f in &r.fields {
                if !leaves(db, &f.ty, base + f.offset, out, depth + 1) {
                    return false;
                }
            }
            true
        }
        Ty::Unknown { .. } => false,
    }
}

pub fn abi_of(db: &TypeDb, ty: &Ty) -> Abi {
    if ty.size() == 0 {
        return Abi::Zst;
    }
    let mut ls = vec![];
    if !leaves(db, ty, 0, &mut ls, 0) {
        return Abi::Aggregate;
    }
    // Merge leaves that share an offset (enum variants overlaying each other).
    let mut by_off: BTreeMap<u32, Leaf> = BTreeMap::new();
    for l in ls {
        match by_off.get(&l.offset) {
            Some(prev) if prev.size != l.size || prev.float != l.float => return Abi::Aggregate,
            _ => {
                by_off.insert(l.offset, l);
            }
        }
    }
    let v: Vec<Leaf> = by_off.into_values().collect();
    // Overlapping leaves at different offsets mean it isn't a clean scalar/pair.
    for w in v.windows(2) {
        if w[0].offset + w[0].size > w[1].offset {
            return Abi::Aggregate;
        }
    }
    match v.len() {
        1 if v[0].size == ty.size() => Abi::Scalar(v[0]),
        2 => Abi::Pair(v[0], v[1]),
        _ => Abi::Aggregate,
    }
}

const INT_ARG_REGS: [[&str; 4]; 4] = [
    ["RCX", "ECX", "CX", "CL"],
    ["RDX", "EDX", "DX", "DL"],
    ["R8", "R8D", "R8W", "R8B"],
    ["R9", "R9D", "R9W", "R9B"],
];
const INT_RET_REGS: [[&str; 4]; 2] = [["RAX", "EAX", "AX", "AL"], ["RDX", "EDX", "DX", "DL"]];

fn sub_reg(family: &[&str; 4], size: u32) -> Option<String> {
    Some(
        match size {
            8 => family[0],
            4 => family[1],
            2 => family[2],
            1 => family[3],
            _ => return None,
        }
        .to_string(),
    )
}

fn xmm(n: usize, size: u32) -> Option<String> {
    match size {
        8 => Some(format!("XMM{n}_Qa")),
        4 => Some(format!("XMM{n}_Da")),
        _ => None,
    }
}

/// Byte extents each half of a pair occupies inside the type, padding included.
fn pair_extents(a: Leaf, b: Leaf, total: u32) -> Option<(u32, u32)> {
    let first = b.offset - a.offset;
    let second = total - b.offset;
    let ok = |n: u32| matches!(n, 1 | 2 | 4 | 8);
    (a.offset == 0 && ok(first) && ok(second)).then_some((first, second))
}

/// Builds `<types>` definitions and `<sig>` XML for functions.
pub struct Translator<'a> {
    db: &'a TypeDb,
    traits: &'a HashMap<String, crate::vtables::Trait>,
    defined: HashSet<String>,
    /// Engine name -> the PDB type it was made for. Short names collide
    /// (std's `HashMap` wraps hashbrown's `HashMap`), and two types sharing a
    /// name make a struct that contains itself, which hangs the engine.
    owners: HashMap<String, String>,
    /// PDB type name -> engine name, for types that had to be renamed.
    renamed: HashMap<String, String>,
    pub defs: String,
}

impl<'a> Translator<'a> {
    pub fn new(db: &'a TypeDb, traits: &'a HashMap<String, crate::vtables::Trait>) -> Self {
        Self { db, traits, defined: HashSet::new(), owners: HashMap::new(), renamed: HashMap::new(), defs: String::new() }
    }

    /// For a fat pointer to `dyn Trait`, a typed `vtable` field: pointer to a
    /// struct of named method slots. None if we don't know the trait's slots.
    fn vtable_field(&mut self, rec: &crate::pdbtypes::Record) -> Option<String> {
        let ptr = rec.fields.iter().find(|f| f.name == "pointer")?;
        let Ty::Ptr { to, .. } = &ptr.ty else { return None };
        let Ty::Named { name, .. } = to.as_ref() else { return None };
        let inner = name.strip_prefix("dyn$<")?.strip_suffix('>')?;
        let path = split_generics(inner).first()?.trim().to_string();
        let t = self.traits.get(&path)?;
        let vname = format!("dyn {}::vtable", t.name);
        if self.defined.insert(vname.clone()) {
            let code_ptr = r#"<type name="" metatype="ptr" size="8"><typeref name="code"/></type>"#;
            let mut body = String::new();
            for (i, slot) in t.slots.iter().enumerate() {
                let ty = if i == 1 || i == 2 { r#"<typeref name="u64"/>"# } else { code_ptr };
                let _ = write!(body, r#"<field name="{}" offset="{}">{ty}</field>"#, xml_escape(slot), i * 8);
            }
            let _ = writeln!(
                self.defs,
                r#"<type name="{}" metatype="struct" size="{}" alignment="8">{body}</type>"#,
                xml_escape(&vname),
                t.slots.len() * 8
            );
        }
        Some(format!(
            r#"<type name="" metatype="ptr" size="8"><typeref name="{}"/></type>"#,
            xml_escape(&vname)
        ))
    }

    /// XML that refers to `ty`, defining any named types it needs first.
    fn type_ref(&mut self, ty: &Ty) -> String {
        match ty {
            Ty::Void => "<void/>".into(),
            Ty::Prim { name, .. } => format!(r#"<typeref name="{name}"/>"#),
            Ty::Ptr { to, size } => {
                let inner = match to.as_ref() {
                    // Ghidra has no pointer-to-void; use u8 like a C void*.
                    Ty::Void => r#"<typeref name="u8"/>"#.to_string(),
                    t => self.type_ref(t),
                };
                format!(r#"<type name="" metatype="ptr" size="{size}">{inner}</type>"#)
            }
            Ty::Array { elem, size } => {
                let es = elem.size();
                if es == 0 || *size == 0 || size % es != 0 {
                    return self.type_ref(&Ty::Unknown { size: *size });
                }
                let inner = self.type_ref(elem);
                format!(r#"<type name="" metatype="array" size="{size}" arraysize="{}">{inner}</type>"#, size / es)
            }
            Ty::Named { name, size } => {
                let pretty_name = self.define(name, *size);
                format!(r#"<typeref name="{}"/>"#, xml_escape(&pretty_name))
            }
            Ty::Unknown { size } => match size {
                // Size 0: a function type or something we don't decode; only
                // ever reached through a pointer, so a byte is a fine target.
                0 => r#"<typeref name="undef1"/>"#.to_string(),
                1 | 2 | 4 | 8 => format!(r#"<typeref name="undef{size}"/>"#),
                _ => format!(r#"<type name="" metatype="array" size="{size}" arraysize="{size}"><typeref name="undef1"/></type>"#),
            },
        }
    }

    /// Defines a named PDB type in the engine; returns its engine name.
    fn define(&mut self, name: &str, size: u32) -> String {
        if let Some(n) = self.renamed.get(name) {
            return n.clone();
        }
        let mut pname = pretty(name);
        let key = same_type_key(name);
        match self.owners.get(&pname) {
            Some(owner) if *owner == key => return pname,
            Some(_) => {
                pname = self.unique_name(name, &pname);
                self.renamed.insert(name.to_string(), pname.clone());
            }
            None => {
                if self.defined.contains(&pname) {
                    return pname;
                }
            }
        }
        self.owners.insert(pname.clone(), key);
        self.defined.insert(pname.clone());
        let renamed = self.renamed.contains_key(name);

        if renamed {
            // An enum layout is keyed by its short name, so a renamed enum
            // can't use it; describe it as a struct (or blob) instead.
        } else if let Some(e) = enum_layout(self.db, name) {
            self.define_enum(&e);
            return pname;
        }

        if let Some(e) = enum_layout(self.db, name) {
            self.define_enum(&e);
            return pname;
        }
        if let Some(e) = self.db.enums.get(name).filter(|_| !renamed) {
            let mut x = format!(
                r#"<type name="{}" metatype="enum_uint" size="{}">"#,
                xml_escape(&pname),
                e.underlying.size().max(1)
            );
            for v in &e.values {
                let _ = write!(x, r#"<val name="{}" value="{}"/>"#, xml_escape(&v.name), v.value);
            }
            x.push_str("</type>\n");
            self.defs.push_str(&x);
            return pname;
        }
        let Some(rec) = self.db.records.get(name).cloned() else {
            // Unknown body: an opaque blob of the right size.
            let _ = writeln!(
                self.defs,
                r#"<type name="{}" metatype="struct" size="{}" alignment="1"></type>"#,
                xml_escape(&pname),
                size.max(1)
            );
            return pname;
        };
        let meta = match rec.kind {
            RecordKind::Struct => "struct",
            RecordKind::Union => "union",
        };
        let mut fields: Vec<_> = rec.fields.iter().filter(|f| f.ty.size() > 0).cloned().collect();
        fields.sort_by_key(|f| f.offset);
        let vtable_ty = self.vtable_field(&rec);
        let body: Vec<String> = fields
            .iter()
            .map(|f| {
                let t = match (&vtable_ty, f.name.as_str()) {
                    (Some(v), "vtable") => v.clone(),
                    _ => self.type_ref(&f.ty),
                };
                format!(r#"<field name="{}" offset="{}">{t}</field>"#, xml_escape(&field_name(&f.name)), f.offset)
            })
            .collect();
        let _ = writeln!(
            self.defs,
            r#"<type name="{}" metatype="{meta}" size="{}" alignment="{}">{}</type>"#,
            xml_escape(&pname),
            rec.size.max(1),
            align_of(rec.size),
            body.join("")
        );
        pname
    }

    /// A name for `name` that isn't taken: its crate in front of the short
    /// name (`hashbrown::HashMap<&str, u32>`), then a number if needed.
    fn unique_name(&self, name: &str, short: &str) -> String {
        let krate = name.split("::").next().unwrap_or("").trim_start_matches(|c: char| !c.is_alphanumeric() && c != '_');
        let krate = krate.split(['<', '$']).next_back().unwrap_or(krate);
        let base = if krate.is_empty() || short.starts_with(krate) { short.to_string() } else { format!("{krate}::{short}") };
        let mut n = base.clone();
        let mut i = 2;
        while self.defined.contains(&n) {
            n = format!("{base}#{i}");
            i += 1;
        }
        n
    }

    fn define_enum(&mut self, e: &EnumLayout) {
        let ename = xml_escape(&e.name);
        let tag_name = format!("{}::Tag", e.name);
        let mut tag = format!(
            r#"<type name="{}" metatype="enum_uint" size="{}">"#,
            xml_escape(&tag_name),
            e.tag_size
        );
        for v in &e.variants {
            if let Some(d) = v.discr {
                let _ = write!(tag, r#"<val name="{}" value="{}"/>"#, xml_escape(&v.name), d);
            }
        }
        tag.push_str("</type>\n");
        self.defs.push_str(&tag);
        let tag_ref = format!(r#"<typeref name="{}"/>"#, xml_escape(&tag_name));
        let align = align_of(e.size);

        if e.niche {
            // union { Variant: struct { [tag], fields at absolute offsets } }
            let mut members = String::new();
            for v in &e.variants {
                let vname = format!("{}::{}", e.name, v.name);
                let mut fs: Vec<(u32, String)> = vec![];
                let t0 = e.tag_offset;
                let t1 = t0 + e.tag_size;
                let overlaps_tag = v.fields.iter().any(|(_, o, t)| *o < t1 && o + t.size() > t0);
                if !overlaps_tag {
                    fs.push((t0, format!(r#"<field name="tag" offset="{t0}">{tag_ref}</field>"#)));
                }
                for (n, o, t) in &v.fields {
                    let r = self.type_ref(t);
                    fs.push((*o, format!(r#"<field name="{}" offset="{o}">{r}</field>"#, xml_escape(n))));
                }
                fs.sort_by_key(|x| x.0);
                let body: String = fs.into_iter().map(|x| x.1).collect();
                let _ = writeln!(
                    self.defs,
                    r#"<type name="{}" metatype="struct" size="{}" alignment="{align}">{body}</type>"#,
                    xml_escape(&vname),
                    e.size
                );
                let _ = write!(
                    members,
                    r#"<field name="{}" offset="0"><typeref name="{}"/></field>"#,
                    xml_escape(&v.name),
                    xml_escape(&vname)
                );
            }
            let _ = writeln!(
                self.defs,
                r#"<type name="{ename}" metatype="union" size="{}" alignment="{align}">{members}</type>"#,
                e.size
            );
            return;
        }

        // Tagged. Do any two variants' payloads overlap?
        let mut spans: Vec<(u32, u32)> = vec![];
        let mut overlap = false;
        for v in &e.variants {
            for (_, o, t) in &v.fields {
                let s = (*o, o + t.size());
                if spans.iter().any(|&(a, b)| s.0 < b && a < s.1) {
                    overlap = true;
                }
                spans.push(s);
            }
        }
        let mut fields = vec![(e.tag_offset, format!(r#"<field name="tag" offset="{}">{tag_ref}</field>"#, e.tag_offset))];
        if !overlap {
            for v in &e.variants {
                for (n, o, t) in &v.fields {
                    let r = self.type_ref(t);
                    let fname = xml_escape(&format!("{}.{n}", v.name));
                    fields.push((*o, format!(r#"<field name="{fname}" offset="{o}">{r}</field>"#)));
                }
            }
        } else {
            // struct { tag, v: union { Variant: struct {..} } } with payload offsets relative to the union.
            let start = spans.iter().map(|s| s.0).min().unwrap_or(0);
            let end = e.size;
            let mut members = String::new();
            for v in &e.variants {
                if v.fields.is_empty() {
                    continue;
                }
                let vname = format!("{}::{}", e.name, v.name);
                let body: Vec<String> = v
                    .fields
                    .iter()
                    .map(|(n, o, t)| {
                        let r = self.type_ref(t);
                        format!(r#"<field name="{}" offset="{}">{r}</field>"#, xml_escape(n), o - start)
                    })
                    .collect();
                let _ = writeln!(
                    self.defs,
                    r#"<type name="{}" metatype="struct" size="{}" alignment="{align}">{}</type>"#,
                    xml_escape(&vname),
                    end - start,
                    body.join("")
                );
                let _ = write!(
                    members,
                    r#"<field name="{}" offset="0"><typeref name="{}"/></field>"#,
                    xml_escape(&v.name),
                    xml_escape(&vname)
                );
            }
            let uname = format!("{}::Data", e.name);
            let _ = writeln!(
                self.defs,
                r#"<type name="{}" metatype="union" size="{}" alignment="{align}">{members}</type>"#,
                xml_escape(&uname),
                end - start
            );
            fields.push((start, format!(r#"<field name="v" offset="{start}"><typeref name="{}"/></field>"#, xml_escape(&uname))));
        }
        fields.sort_by_key(|f| f.0);
        let body: String = fields.into_iter().map(|f| f.1).collect();
        let _ = writeln!(
            self.defs,
            r#"<type name="{ename}" metatype="struct" size="{}" alignment="{align}">{body}</type>"#,
            e.size
        );
    }

    /// `<sig>` XML for a function, or None if part of it can't be expressed.
    pub fn signature(&mut self, sig: &crate::pdbtypes::Signature) -> Option<String> {
        let mut x = String::from("<sig>");
        let mut slot = 0usize;

        match abi_of(self.db, &sig.ret) {
            Abi::Zst => x.push_str("<ret><void/></ret>"),
            Abi::Scalar(l) => {
                let reg = if l.float { xmm(0, l.size)? } else { sub_reg(&INT_RET_REGS[0], l.size)? };
                let t = self.type_ref(&sig.ret);
                let _ = write!(x, r#"<ret regs="{reg}">{t}</ret>"#);
            }
            Abi::Pair(a, b) => {
                let (ea, eb) = pair_extents(a, b, sig.ret.size())?;
                let (mut ints, mut floats) = (0, 0);
                let mut pick = |l: Leaf, ext: u32| -> Option<String> {
                    if l.float {
                        floats += 1;
                        xmm(floats - 1, ext)
                    } else {
                        ints += 1;
                        sub_reg(&INT_RET_REGS[ints - 1], ext)
                    }
                };
                let ra = pick(a, ea)?;
                let rb = pick(b, eb)?;
                let t = self.type_ref(&sig.ret);
                let _ = write!(x, r#"<ret regs="{rb},{ra}">{t}</ret>"#);
            }
            Abi::Aggregate if sig.ret.size() <= 8 && matches!(sig.ret.size(), 1 | 2 | 4 | 8) => {
                let reg = sub_reg(&INT_RET_REGS[0], sig.ret.size())?;
                let t = self.type_ref(&sig.ret);
                let _ = write!(x, r#"<ret regs="{reg}">{t}</ret>"#);
            }
            Abi::Aggregate => {
                let t = self.type_ref(&sig.ret);
                let _ = write!(x, r#"<ret indirect="true">{t}</ret>"#);
                slot = 1; // the hidden return pointer takes RCX
            }
        }

        for (i, p) in sig.params.iter().enumerate() {
            let name = format!("param_{}", i + 1);
            match abi_of(self.db, p) {
                Abi::Zst => continue,
                Abi::Scalar(l) => {
                    let st = self.arg_storage(&mut slot, l.float, l.size)?;
                    let t = self.type_ref(p);
                    let _ = write!(x, r#"<param name="{name}" {st}>{t}</param>"#);
                }
                Abi::Pair(a, b) => {
                    let (ea, eb) = pair_extents(a, b, p.size())?;
                    // Each half takes its own positional slot: a register
                    // while they last, then an 8-byte stack slot.
                    let t = self.type_ref(p);
                    if slot >= 4 {
                        // Both halves on the stack, in consecutive slots.
                        if ea != 8 {
                            return None;
                        }
                        let off = 0x28 + 8 * (slot - 4);
                        slot += 2;
                        let _ = write!(x, r#"<param name="{name}" stack="{off:#x}">{t}</param>"#);
                        continue;
                    }
                    let ra = self.arg_reg(&mut slot, a.float, ea)?;
                    let rb = if slot >= 4 {
                        let off = 0x28 + 8 * (slot - 4);
                        slot += 1;
                        format!("stack:{off:#x}:{eb}")
                    } else {
                        self.arg_reg(&mut slot, b.float, eb)?
                    };
                    let _ = write!(x, r#"<param name="{name}" regs="{rb},{ra}">{t}</param>"#);
                }
                Abi::Aggregate if matches!(p.size(), 1 | 2 | 4 | 8) => {
                    let st = self.arg_storage(&mut slot, false, p.size())?;
                    let t = self.type_ref(p);
                    let _ = write!(x, r#"<param name="{name}" {st}>{t}</param>"#);
                }
                Abi::Aggregate => {
                    // Passed by reference.
                    let st = self.arg_storage(&mut slot, false, 8)?;
                    let inner = self.type_ref(p);
                    let t = format!(r#"<type name="" metatype="ptr" size="8">{inner}</type>"#);
                    let _ = write!(x, r#"<param name="{name}" {st}>{t}</param>"#);
                }
            }
        }
        x.push_str("</sig>");
        Some(x)
    }

    fn arg_reg(&self, slot: &mut usize, float: bool, size: u32) -> Option<String> {
        let s = *slot;
        *slot += 1;
        if s >= 4 {
            return None;
        }
        if float { xmm(s, size) } else { sub_reg(&INT_ARG_REGS[s], size) }
    }

    fn arg_storage(&self, slot: &mut usize, float: bool, size: u32) -> Option<String> {
        let s = *slot;
        if s < 4 {
            return Some(format!(r#"regs="{}""#, self.arg_reg(slot, float, size)?));
        }
        *slot += 1;
        // Shadow space is 0x20 bytes above the return address.
        Some(format!(r#"stack="{:#x}""#, 0x28 + 8 * (s - 4)))
    }
}

/// Two PDB names for the same type: the allocator parameter and spaces
/// don't make a different type.
fn same_type_key(name: &str) -> String {
    let mut s = name.to_string();
    for noise in [",alloc::alloc::Global", ", alloc::alloc::Global"] {
        s = s.replace(noise, "");
    }
    s.split_whitespace().collect()
}

fn align_of(size: u32) -> u32 {
    match size {
        0 | 1 => 1,
        2 | 3 => 2,
        4..=7 => 4,
        _ => 8,
    }
}

#[cfg(test)]
mod tests {
    use super::pretty;

    #[test]
    fn pretty_names() {
        assert_eq!(pretty("enum2$<core::option::Option<i32> >"), "Option<i32>");
        assert_eq!(
            pretty("enum2$<core::result::Result<u16,alloc::string::String> >"),
            "Result<u16, String>"
        );
        assert_eq!(pretty("ref$<slice2$<i32> >"), "&[i32]");
        assert_eq!(pretty("ref$<str$>"), "&str");
        assert_eq!(
            pretty("alloc::vec::Vec<alloc::boxed::Box<dyn$<rusty::Speaker>,alloc::alloc::Global>,alloc::alloc::Global>"),
            "Vec<Box<dyn Speaker>>"
        );
        assert_eq!(pretty("tuple$<u32,ref$<str$> >"), "(u32, &str)");
    }
}
