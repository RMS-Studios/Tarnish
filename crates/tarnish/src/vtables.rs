//! Trait objects: what each `dyn Trait` vtable slot means and who implements it.
//!
//! rustc emits one vtable per (type, trait) pair, e.g.
//! `impl$<rusty::Dog, rusty::Speaker>::vtable$`, laid out as
//! `[drop_in_place, size, align, method3, method4, ...]`. The debug info
//! doesn't name the method slots (`__method3`), but the slots point at the
//! implementing functions, whose names end in the method name. Reading the
//! pointers out of the binary gives us both the slot names and, per type,
//! the concrete function a `dyn` call can land on.

use crate::loader::Image;
use crate::pdbtypes::TypeDb;
use crate::rusttypes::pretty;
use std::collections::{BTreeMap, HashMap};

#[derive(Debug, Clone)]
pub struct Trait {
    /// Full rustc path, e.g. `rusty::Speaker` (matches `dyn$<...>` contents).
    pub path: String,
    /// Short display name, e.g. `Speaker`.
    pub name: String,
    /// Slot index -> method name. Slots 0..3 are drop_in_place, size, align.
    pub slots: Vec<String>,
    pub impls: Vec<Impl>,
}

#[derive(Debug, Clone)]
pub struct Impl {
    /// Implementing type, display form (e.g. `Dog`).
    pub ty: String,
    pub vtable: u64,
    /// Slot index -> function address (0 if empty).
    pub fns: Vec<u64>,
}

pub const HEADER_SLOTS: [&str; 3] = ["drop_in_place", "size", "align"];

pub fn analyze(db: &TypeDb, img: &Image) -> HashMap<String, Trait> {
    let mut traits: HashMap<String, Trait> = HashMap::new();
    for (sym, addr, ty_name) in &db.vtables {
        let Some((ty, trait_path)) = parse_vtable_symbol(sym) else { continue };
        let nslots = db.records.get(ty_name).map(|r| (r.size / 8) as usize).unwrap_or(0);
        if nslots < 3 {
            continue;
        }
        let fns: Vec<u64> = (0..nslots).map(|i| img.read_u64(addr + 8 * i as u64).unwrap_or(0)).collect();
        let t = traits.entry(trait_path.clone()).or_insert_with(|| Trait {
            name: pretty(&trait_path),
            path: trait_path.clone(),
            slots: vec![],
            impls: vec![],
        });
        t.impls.push(Impl { ty: pretty(&ty), vtable: *addr, fns });
    }

    // Name each method slot by majority vote over the implementing functions.
    for t in traits.values_mut() {
        let n = t.impls.iter().map(|i| i.fns.len()).max().unwrap_or(0);
        t.slots = (0..n)
            .map(|slot| {
                if slot < 3 {
                    return HEADER_SLOTS[slot].to_string();
                }
                let mut votes: BTreeMap<String, usize> = BTreeMap::new();
                for imp in &t.impls {
                    let Some(&f) = imp.fns.get(slot) else { continue };
                    if let Some(name) = img.functions.get(&f).and_then(|f| f.name.clone()) {
                        *votes.entry(method_name(&name)).or_default() += 1;
                    }
                }
                votes
                    .into_iter()
                    .max_by_key(|(_, c)| *c)
                    .map(|(n, _)| n)
                    .unwrap_or_else(|| format!("method{slot}"))
            })
            .collect();
    }
    traits
}

/// Better names for functions only reachable as trait methods:
/// `rusty::impl$0::volume` -> `<Dog as Speaker>::volume`.
pub fn impl_names(traits: &HashMap<String, Trait>, img: &Image) -> Vec<(u64, String)> {
    let mut out = vec![];
    for t in traits.values() {
        for imp in &t.impls {
            for (slot, &f) in imp.fns.iter().enumerate().skip(3) {
                let Some(cur) = img.functions.get(&f).and_then(|x| x.name.clone()) else { continue };
                // Only replace names that hide the type (`impl$N`); generic
                // defaults like `Speaker::louder<rusty::Cat>` already say it.
                if cur.contains("impl$") {
                    let m = t.slots.get(slot).cloned().unwrap_or_else(|| method_name(&cur));
                    out.push((f, format!("<{} as {}>::{m}", imp.ty, t.name)));
                }
            }
        }
    }
    out
}

/// `impl$<rusty::Dog, rusty::Speaker>::vtable$` -> ("rusty::Dog", "rusty::Speaker")
fn parse_vtable_symbol(sym: &str) -> Option<(String, String)> {
    let inner = sym.strip_prefix("impl$<")?.strip_suffix(">::vtable$")?;
    // Split at the last top-level comma: the type itself may contain commas.
    let mut depth = 0i32;
    let mut split = None;
    for (i, c) in inner.char_indices() {
        match c {
            '<' | '(' | '[' => depth += 1,
            '>' | ')' | ']' => depth -= 1,
            ',' if depth == 0 => split = Some(i),
            _ => {}
        }
    }
    let i = split?;
    Some((inner[..i].trim().to_string(), inner[i + 1..].trim().to_string()))
}

/// Last path segment without generic args: `rusty::Speaker::louder<rusty::Cat>` -> `louder`.
fn method_name(fname: &str) -> String {
    let base = match fname.find('<') {
        Some(i) => &fname[..i],
        None => fname,
    };
    base.rsplit("::").next().unwrap_or(base).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vtable_symbols() {
        assert_eq!(
            parse_vtable_symbol("impl$<rusty::Dog, rusty::Speaker>::vtable$"),
            Some(("rusty::Dog".into(), "rusty::Speaker".into()))
        );
        assert_eq!(
            parse_vtable_symbol("impl$<ref$<i32>, core::fmt::Debug>::vtable$"),
            Some(("ref$<i32>".into(), "core::fmt::Debug".into()))
        );
        assert_eq!(
            parse_vtable_symbol("impl$<std::rt::lang_start::closure_env$0<tuple$<> >, core::ops::function::Fn<tuple$<> > >::vtable$"),
            Some((
                "std::rt::lang_start::closure_env$0<tuple$<> >".into(),
                "core::ops::function::Fn<tuple$<> >".into()
            ))
        );
        assert_eq!(method_name("rusty::Speaker::louder<rusty::Cat>"), "louder");
        assert_eq!(method_name("rusty::impl$0::volume"), "volume");
    }
}
