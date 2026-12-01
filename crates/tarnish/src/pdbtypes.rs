//! Reads Rust type information out of MSVC PDBs.
//!
//! rustc on Windows describes Rust types in CodeView records. Structs and
//! pointers are ordinary; enums use a special `enum2$<T>` union encoding
//! (see `crate::rustenum`). This module resolves type indices into a small
//! owned tree that the rest of Tarnish can work with.

use anyhow::Result;
use pdb::{FallibleIterator, TypeData, TypeIndex};
use std::collections::HashMap;
use std::path::Path;

#[derive(Debug, Clone)]
pub enum Ty {
    Void,
    Prim { name: &'static str, size: u32 },
    Ptr { to: Box<Ty>, size: u32 },
    Array { elem: Box<Ty>, size: u32 },
    /// Struct or union, by name (bodies live in `TypeDb::records`).
    Named { name: String, size: u32 },
    Unknown { size: u32 },
}

impl Ty {
    pub fn size(&self) -> u32 {
        match self {
            Ty::Void => 0,
            Ty::Prim { size, .. } | Ty::Ptr { size, .. } | Ty::Array { size, .. } => *size,
            Ty::Named { size, .. } | Ty::Unknown { size } => *size,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Field {
    pub name: String,
    pub offset: u32,
    pub ty: Ty,
}

#[derive(Debug, Clone)]
pub struct Constant {
    pub name: String,
    pub value: u64,
}

#[derive(Debug, Clone)]
pub enum RecordKind {
    Struct,
    Union,
}

#[derive(Debug, Clone)]
pub struct Record {
    pub name: String,
    pub kind: RecordKind,
    pub size: u32,
    pub fields: Vec<Field>,
    /// Static constants (rustc emits DISCR_EXACT / DISCR_BEGIN / NICHE_START etc. this way).
    pub statics: Vec<(String, Ty)>,
    /// Nested type names, e.g. `Variant0`, `VariantNames`.
    pub nested: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct EnumDef {
    pub name: String,
    pub underlying: Ty,
    pub values: Vec<Constant>,
}

#[derive(Debug, Clone)]
pub struct Signature {
    pub ret: Ty,
    pub params: Vec<Ty>,
}

/// Everything Tarnish took from a PDB's type stream.
#[derive(Default)]
pub struct TypeDb {
    pub records: HashMap<String, Record>,
    pub enums: HashMap<String, EnumDef>,
    /// Function address -> signature.
    pub signatures: HashMap<u64, Signature>,
    /// Name -> value of static constant members, keyed "Type::MEMBER".
    pub constants: HashMap<String, u64>,
    /// Vtable instances rustc emitted: (symbol name, address, type name).
    pub vtables: Vec<(String, u64, String)>,
}

pub fn load(path: &Path, base: u64) -> Result<TypeDb> {
    let file = std::fs::File::open(path)?;
    let mut pdb = pdb::PDB::open(file)?;
    let info = pdb.type_information()?;
    let mut finder = info.finder();
    let mut defs: HashMap<String, TypeIndex> = HashMap::new();
    let mut all = Vec::new();
    {
        let mut it = info.iter();
        while let Some(t) = it.next()? {
            finder.update(&it);
            all.push(t.index());
            if let Ok(d) = t.parse() {
                match &d {
                    TypeData::Class(c) if !c.properties.forward_reference() => {
                        defs.insert(c.name.to_string().into_owned(), t.index());
                    }
                    TypeData::Union(u) if !u.properties.forward_reference() => {
                        defs.insert(u.name.to_string().into_owned(), t.index());
                    }
                    TypeData::Enumeration(e) if !e.properties.forward_reference() => {
                        defs.insert(e.name.to_string().into_owned(), t.index());
                    }
                    _ => {}
                }
            }
        }
    }

    let mut r = Resolver { finder: &finder, defs: &defs, db: TypeDb::default() };

    // Signatures for every procedure with debug info.
    let map = pdb.address_map()?;
    let dbi = pdb.debug_information()?;
    let mut modules = dbi.modules()?;
    let mut procs = Vec::new();
    let mut constants = HashMap::new();
    let mut vtable_syms = vec![];
    while let Some(module) = modules.next()? {
        let Some(mi) = pdb.module_info(&module)? else { continue };
        let mut syms = mi.symbols()?;
        // A module built with line tables only (Rust's standard library, as
        // shipped) gives every function the placeholder type `void ()` and
        // no variables. Locking that would hide the real arguments at every
        // call (`_print(args)` showing as `_print()`), so a module without a
        // single variable record contributes no `void ()` signatures.
        let mut module_procs = vec![];
        let mut has_vars = false;
        while let Some(sym) = syms.next()? {
            match sym.parse() {
                Ok(pdb::SymbolData::Procedure(p)) => {
                    if let Some(rva) = p.offset.to_rva(&map) {
                        module_procs.push((base + rva.0 as u64, p.type_index));
                    }
                }
                Ok(
                    pdb::SymbolData::Local(_)
                    | pdb::SymbolData::RegisterRelative(_)
                    | pdb::SymbolData::RegisterVariable(_),
                ) => has_vars = true,
                Ok(pdb::SymbolData::Constant(c)) => {
                    constants.insert(c.name.to_string().into_owned(), variant_u64(c.value));
                }
                Ok(pdb::SymbolData::Data(d)) => {
                    let name = d.name.to_string().into_owned();
                    if name.contains("vtable") {
                        if let Some(rva) = d.offset.to_rva(&map) {
                            vtable_syms.push((name, base + rva.0 as u64, d.type_index));
                        }
                    }
                }
                _ => {}
            }
        }
        procs.extend(module_procs.into_iter().map(|(a, t)| (a, t, has_vars)));
    }
    // Enum discriminants (`enum2$<T>::Variant1::DISCR_EXACT` and friends) are
    // S_CONSTANT records, usually in the global stream.
    let globals = pdb.global_symbols()?;
    let mut git = globals.iter();
    while let Some(sym) = git.next()? {
        match sym.parse() {
            Ok(pdb::SymbolData::Constant(c)) => {
                constants.insert(c.name.to_string().into_owned(), variant_u64(c.value));
            }
            Ok(pdb::SymbolData::Data(d)) => {
                let name = d.name.to_string().into_owned();
                if name.contains("vtable") {
                    if let Some(rva) = d.offset.to_rva(&map) {
                        vtable_syms.push((name, base + rva.0 as u64, d.type_index));
                    }
                }
            }
            _ => {}
        }
    }
    r.db.constants = constants;
    for (name, addr, ti) in vtable_syms {
        let tname = match r.ty(ti) {
            Ty::Named { name, .. } => name,
            other => format!("{other:?}"),
        };
        r.db.vtables.push((name, addr, tname));
    }
    r.db.vtables.sort_by_key(|v| v.1);
    r.db.vtables.dedup_by_key(|v| v.1);
    for (addr, ti, typed) in procs {
        if let Some(sig) = r.signature(ti).filter(|s| typed || !s.params.is_empty() || !matches!(s.ret, Ty::Void)) {
            r.db.signatures.insert(addr, sig);
        }
    }

    // Every enum2$ definition, so callers that only see a type by name can
    // look it up even if no signature mentioned it.
    let names: Vec<String> = defs.keys().filter(|n| n.starts_with("enum2$<")).cloned().collect();
    for n in names {
        r.record_by_name(&n);
    }
    Ok(r.db)
}

struct Resolver<'a, 'b> {
    finder: &'a pdb::ItemFinder<'b, TypeIndex>,
    defs: &'a HashMap<String, TypeIndex>,
    db: TypeDb,
}

impl<'b> Resolver<'_, 'b> {
    fn parse(&self, ti: TypeIndex) -> Option<TypeData<'b>> {
        self.finder.find(ti).ok()?.parse().ok()
    }

    fn signature(&mut self, ti: TypeIndex) -> Option<Signature> {
        let TypeData::Procedure(p) = self.parse(ti)? else { return None };
        let ret = p.return_type.map(|t| self.ty(t)).unwrap_or(Ty::Void);
        let params = match self.parse(p.argument_list)? {
            TypeData::ArgumentList(a) => a.arguments.iter().map(|&t| self.ty(t)).collect(),
            _ => vec![],
        };
        Some(Signature { ret, params })
    }

    fn ty(&mut self, ti: TypeIndex) -> Ty {
        let Some(d) = self.parse(ti) else { return Ty::Unknown { size: 0 } };
        match d {
            TypeData::Primitive(p) => {
                let (name, size) = prim(p.kind);
                if p.indirection.is_some() {
                    let to = if size == 0 { Ty::Void } else { Ty::Prim { name, size } };
                    Ty::Ptr { to: Box::new(to), size: 8 }
                } else if size == 0 {
                    Ty::Void
                } else {
                    Ty::Prim { name, size }
                }
            }
            TypeData::Pointer(p) => {
                let to = self.ty(p.underlying_type);
                Ty::Ptr { to: Box::new(to), size: p.attributes.size() as u32 }
            }
            TypeData::Modifier(m) => self.ty(m.underlying_type),
            TypeData::Array(a) => {
                let elem = self.ty(a.element_type);
                let size = a.dimensions.last().copied().unwrap_or(0);
                Ty::Array { elem: Box::new(elem), size }
            }
            TypeData::Class(c) => {
                let name = c.name.to_string().into_owned();
                let size = self.record_by_name(&name).map(|r| r.size).unwrap_or(c.size as u32);
                Ty::Named { name, size }
            }
            TypeData::Union(u) => {
                let name = u.name.to_string().into_owned();
                let size = self.record_by_name(&name).map(|r| r.size).unwrap_or(u.size as u32);
                Ty::Named { name, size }
            }
            TypeData::Enumeration(e) => {
                let name = e.name.to_string().into_owned();
                let underlying = self.ty(e.underlying_type);
                self.enum_by_name(&name);
                Ty::Named { name, size: underlying.size() }
            }
            _ => Ty::Unknown { size: 0 },
        }
    }

    /// Resolves (and caches) the full definition of a struct/union by name.
    fn record_by_name(&mut self, name: &str) -> Option<Record> {
        if let Some(r) = self.db.records.get(name) {
            return Some(r.clone());
        }
        let &ti = self.defs.get(name)?;
        let (kind, size, fields_ti) = match self.parse(ti)? {
            TypeData::Class(c) => (RecordKind::Struct, c.size as u32, c.fields?),
            TypeData::Union(u) => (RecordKind::Union, u.size as u32, u.fields),
            _ => return None,
        };
        // Insert a placeholder first so self-referential types terminate.
        let placeholder = Record {
            name: name.into(),
            kind: kind.clone(),
            size,
            fields: vec![],
            statics: vec![],
            nested: vec![],
        };
        self.db.records.insert(name.into(), placeholder);

        let mut rec = Record { name: name.into(), kind, size, fields: vec![], statics: vec![], nested: vec![] };
        let mut next = Some(fields_ti);
        while let Some(fti) = next.take() {
            let Some(TypeData::FieldList(list)) = self.parse(fti) else { break };
            for f in list.fields {
                match f {
                    TypeData::Member(m) => {
                        let ty = self.ty(m.field_type);
                        rec.fields.push(Field {
                            name: m.name.to_string().into_owned(),
                            offset: m.offset as u32,
                            ty,
                        });
                    }
                    TypeData::StaticMember(s) => {
                        let ty = self.ty(s.field_type);
                        rec.statics.push((s.name.to_string().into_owned(), ty));
                    }
                    TypeData::Nested(n) => {
                        let full = format!("{name}::{}", n.name);
                        rec.nested.push(full.clone());
                        if let Some(TypeData::Enumeration(_)) = self.parse(n.nested_type) {
                            self.enum_by_name(&full);
                        } else {
                            self.record_by_name(&full);
                        }
                    }
                    _ => {}
                }
            }
            next = list.continuation;
        }
        self.db.records.insert(name.into(), rec.clone());
        Some(rec)
    }

    fn enum_by_name(&mut self, name: &str) -> Option<EnumDef> {
        if let Some(e) = self.db.enums.get(name) {
            return Some(e.clone());
        }
        let &ti = self.defs.get(name)?;
        let TypeData::Enumeration(e) = self.parse(ti)? else { return None };
        let underlying = self.ty(e.underlying_type);
        let mut values = vec![];
        if let Some(TypeData::FieldList(list)) = self.parse(e.fields) {
            for f in list.fields {
                if let TypeData::Enumerate(v) = f {
                    values.push(Constant { name: v.name.to_string().into_owned(), value: variant_u64(v.value) });
                }
            }
        }
        let def = EnumDef { name: name.into(), underlying, values };
        self.db.enums.insert(name.into(), def.clone());
        Some(def)
    }
}

fn variant_u64(v: pdb::Variant) -> u64 {
    use pdb::Variant::*;
    match v {
        U8(x) => x as u64,
        U16(x) => x as u64,
        U32(x) => x as u64,
        U64(x) => x,
        I8(x) => x as u64,
        I16(x) => x as u64,
        I32(x) => x as u64,
        I64(x) => x as u64,
    }
}

fn prim(kind: pdb::PrimitiveKind) -> (&'static str, u32) {
    use pdb::PrimitiveKind::*;
    match kind {
        Void | NoType => ("void", 0),
        Bool8 => ("bool", 1),
        Char | RChar | I8 => ("i8", 1),
        UChar | U8 => ("u8", 1),
        Short | I16 => ("i16", 2),
        UShort | U16 | WChar | RChar16 => ("u16", 2),
        Long | I32 => ("i32", 4),
        ULong | U32 => ("u32", 4),
        RChar32 => ("char", 4),
        Quad | I64 => ("i64", 8),
        UQuad | U64 => ("u64", 8),
        Octa | I128 => ("i128", 16),
        UOcta | U128 => ("u128", 16),
        F32 => ("f32", 4),
        F64 => ("f64", 8),
        _ => ("undef8", 8),
    }
}
