//! Go lens passes that rebuild Go statements the compiler spread over
//! several lines (see `golens` for the per-line rewrites):
//!
//! - `fmt.Println(a)` whose `a` is a `[]any` built on the stack, element by
//!   element (`uStack_38 = type(string); uStack_30 = &"rect"; ...`), becomes
//!   `fmt.Println("rect", x, y)`.
//! - `append`: the length bump, the `growslice` call when capacity runs out
//!   and the store into the new slot become `out = append(out, v)`.
//! - Multi-word values assigned a field at a time: a slice `s.len = n;
//!   s.array = p; s.cap = c;` becomes `s = p[:n:c]` (or `s = t` when copied
//!   from another slice), a string `s = t`, an interface `w = io.Writer(f)`.
//! - String literals stored in a temporary used once are put back where they
//!   are used: `key = "PORT"; v = os.Getenv(key);` -> `v = os.Getenv("PORT");`.

use regex::{Captures, Regex};
use std::sync::LazyLock;

/// Word occurrences of `w` in `text`, ignoring string literals.
pub(crate) fn count_word(text: &str, w: &str) -> usize {
    static LIT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#""(?:[^"\\]|\\.)*""#).unwrap());
    let text = LIT.replace_all(text, "\"\"");
    word_re(w).find_iter(&text).count()
}

fn word_re(w: &str) -> Regex {
    // `\b` doesn't work around `rVar5[1]`; match on non-word neighbours.
    Regex::new(&format!(r"(?:^|[^\w.]){}(?:$|\W)", regex::escape(w))).unwrap()
}

fn mentions(l: &str, w: &str) -> bool {
    count_word(l, w) > 0
}

/// Replaces word occurrences of `w` by `by`, outside string literals.
fn replace_word(l: &str, w: &str, by: &str) -> String {
    let re = Regex::new(&format!(r"(^|[^\w.]){}($|\W)", regex::escape(w))).unwrap();
    let mut out = String::new();
    // Split around string literals so their contents are left alone.
    let mut rest = l;
    static LIT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#""(?:[^"\\]|\\.)*""#).unwrap());
    while let Some(m) = LIT.find(rest) {
        out += &replace_all_overlapping(&re, &rest[..m.start()], by);
        out += m.as_str();
        rest = &rest[m.end()..];
    }
    out += &replace_all_overlapping(&re, rest, by);
    out
}

/// `re` consumes a neighbour character on each side, so adjacent matches
/// (`a+a`) need a second round.
fn replace_all_overlapping(re: &Regex, s: &str, by: &str) -> String {
    let mut cur = s.to_string();
    for _ in 0..4 {
        let next = re.replace_all(&cur, |m: &Captures| format!("{}{}{}", &m[1], by, &m[2])).into_owned();
        if next == cur {
            break;
        }
        cur = next;
    }
    cur
}

/// `V = ...;` at the start of a line: V.
fn assigned(l: &str) -> Option<&str> {
    let t = l.trim_start();
    let (lhs, _) = t.split_once(" = ")?;
    (!lhs.contains(' ') && !lhs.contains('(')).then_some(lhs)
}

/// A declaration of `v` in the function's opening block: `undef1 **oldPtr;`.
fn is_decl_of(l: &str, v: &str) -> bool {
    let t = l.trim_end();
    l.starts_with("  ")
        && !t.contains(" = ")
        && !t.trim_start().starts_with("return")
        && t.strip_suffix(';').and_then(|s| s.rsplit_once(' ')).is_some_and(|(_, n)| n.trim_start_matches('*') == v)
}

fn indent(l: &str) -> &str {
    &l[..l.len() - l.trim_start().len()]
}

fn is_simple(l: &str) -> bool {
    let t = l.trim();
    t.ends_with(';') && !t.starts_with("return") && !t.starts_with("if") && !t.starts_with("while") && !t.starts_with("for")
}

pub fn apply(lines: Vec<String>) -> Vec<String> {
    let lines = variadic_args(lines);
    let lines = compose(lines);
    let lines = appends(lines);
    let lines = inline_literals(lines);
    let lines = inline_temps(lines);
    print_calls(lines)
}

// --- string literal temporaries ---------------------------------------------------

/// `V = "lit";` then, within the same straight-line run, one statement that
/// reads V once: substitute the literal there, if V isn't read again before
/// it is next assigned.
fn inline_literals(mut lines: Vec<String>) -> Vec<String> {
    static LIT_ASSIGN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"^\s*(\w+) = ("(?:[^"\\]|\\.)*");$"#).unwrap());
    let mut i = 0;
    while i < lines.len() {
        let Some(m) = LIT_ASSIGN.captures(&lines[i]) else {
            i += 1;
            continue;
        };
        let (v, lit) = (m[1].to_string(), m[2].to_string());
        let Some(j) = (i + 1..lines.len()).find(|&j| mentions(&lines[j], &v)) else {
            i += 1;
            continue;
        };
        let straight = lines[i + 1..j].iter().all(|l| is_simple(l));
        let use_line = &lines[j];
        let rhs = use_line.split_once(" = ").map_or(use_line.as_str(), |(_, r)| r);
        let lhs_is_v = assigned(use_line) == Some(v.as_str());
        let reads = count_word(rhs, &v);
        let reads_ok = if lhs_is_v { reads == 1 && count_word(use_line, &v) == 2 } else { count_word(use_line, &v) == 1 };
        let later_ok = lhs_is_v
            || match (j + 1..lines.len()).find(|&k| mentions(&lines[k], &v)) {
                None => true,
                Some(k) => assigned(&lines[k]) == Some(v.as_str()) && count_word(&lines[k], &v) == 1,
            };
        let use_ok = is_simple(use_line) || use_line.trim_start().starts_with("return ");
        {
            if straight && use_ok && reads_ok && later_ok {
                let new = if lhs_is_v {
                    let (l, r) = use_line.split_once(" = ").unwrap();
                    format!("{l} = {}", replace_word(r, &v, &lit))
                } else {
                    replace_word(use_line, &v, &lit)
                };
                lines[j] = new;
                lines.remove(i);
                continue;
            }
        }
        i += 1;
    }
    lines
}

// --- field-at-a-time assignments ---------------------------------------------------

/// Slices, strings and interfaces assigned a field at a time.
fn compose(lines: Vec<String>) -> Vec<String> {
    static FIELD: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^(\s*)(\w+(?:\[\d+\])?)\.(len|array|cap|str|data|tab) = (?:\((?:[\w ./\[\]{}]|\*)+\)\s*)?(.+);$").unwrap());
    let mut out: Vec<String> = Vec::with_capacity(lines.len());
    let mut i = 0;
    while i < lines.len() {
        // Collect a run of field assignments to one variable.
        let Some(first) = FIELD.captures(&lines[i]) else {
            out.push(lines[i].clone());
            i += 1;
            continue;
        };
        let (ind, var) = (first[1].to_string(), first[2].to_string());
        let mut fields: Vec<(String, String)> = vec![];
        let mut j = i;
        while j < lines.len() {
            match FIELD.captures(&lines[j]) {
                Some(m) if m[2] == var && !fields.iter().any(|(f, _)| *f == m[3]) => {
                    fields.push((m[3].to_string(), m[4].to_string()));
                    j += 1;
                }
                _ => break,
            }
        }
        let get = |f: &str| fields.iter().find(|(k, _)| k == f).map(|(_, v)| v.as_str());
        // `t.len`, or `t[1]` when `t` is a pair of words (`main.ErrEmpty[1]`).
        let base_of = |v: &str, f: &str| {
            let word = match f {
                "array" | "str" | "tab" => 0,
                "len" | "data" => 1,
                _ => 2,
            };
            v.strip_suffix(&format!(".{f}"))
                .or_else(|| v.strip_suffix(&format!("[{word}]")).filter(|b| !b.ends_with(']')))
                .map(str::to_string)
        };
        let same_base = |fs: &[&str]| -> Option<String> {
            let b = base_of(get(fs[0])?, fs[0])?;
            fs.iter().all(|f| get(f).and_then(|v| base_of(v, f)).as_deref() == Some(b.as_str())).then_some(b)
        };
        let new = match fields.len() {
            3 if get("len").is_some() && get("array").is_some() && get("cap").is_some() => {
                let (n, a, c) = (get("len").unwrap(), get("array").unwrap(), get("cap").unwrap());
                Some(match same_base(&["array", "len", "cap"]) {
                    Some(b) => format!("{ind}{var} = {b};"),
                    None => {
                        let a = a.strip_prefix('&').unwrap_or(a);
                        if n == c {
                            format!("{ind}{var} = {a}[:{n}];")
                        } else {
                            format!("{ind}{var} = {a}[:{n}:{c}];")
                        }
                    }
                })
            }
            2 if get("len").is_some() && get("str").is_some() => Some(match same_base(&["str", "len"]) {
                Some(b) => format!("{ind}{var} = {b};"),
                None => format!("{ind}{var} = unsafe.String({}, {});", get("str").unwrap(), get("len").unwrap()),
            }),
            2 if get("data").is_some() && get("tab").is_some() => {
                static ITAB: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^itab\((.+), ([^,()]+)\)$").unwrap());
                match (same_base(&["tab", "data"]), ITAB.captures(get("tab").unwrap())) {
                    (Some(b), _) => Some(format!("{ind}{var} = {b};")),
                    (None, Some(m)) => Some(format!("{ind}{var} = {}({});", &m[2], get("data").unwrap())),
                    _ => None,
                }
            }
            _ => None,
        };
        match new {
            Some(n) => {
                out.push(n);
                i = j;
            }
            None => {
                out.push(lines[i].clone());
                i += 1;
            }
        }
    }
    out
}

// --- variadic arguments ---------------------------------------------------------------

/// A `...any` argument the compiler built on the stack: `a.len = 3;
/// a.array = &uStack_38; a.cap = 3;` and each element's type and data words
/// in consecutive stack slots. The call gets the elements back as arguments.
fn variadic_args(mut lines: Vec<String>) -> Vec<String> {
    static ARRAY: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^\s*(\w+)\.array = (?:\([^()]*\))?&(\w*Stack_)([0-9a-f]+);$").unwrap());
    static SLOT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s*(\w*Stack_)([0-9a-f]+) = (.+);$").unwrap());
    let mut k = 0;
    while k < lines.len() {
        let Some(m) = ARRAY.captures(&lines[k]) else {
            k += 1;
            continue;
        };
        let (var, base) = (m[1].to_string(), u64::from_str_radix(&m[3], 16).unwrap_or(0));
        let rebuilt = (|| -> Option<Vec<String>> {
            let len_at = (k.saturating_sub(2)..(k + 3).min(lines.len())).find(|&j| lines[j].trim_start().starts_with(&format!("{var}.len = ")))?;
            let cap_at = (k.saturating_sub(2)..(k + 3).min(lines.len())).find(|&j| lines[j].trim_start().starts_with(&format!("{var}.cap = ")))?;
            let n: u64 = lines[len_at].trim().strip_prefix(&format!("{var}.len = "))?.strip_suffix(';')?.parse().ok()?;
            let c: u64 = lines[cap_at].trim().strip_prefix(&format!("{var}.cap = "))?.strip_suffix(';')?.parse().ok()?;
            if n != c || n == 0 || n > 32 || base < 16 * n - 8 {
                return None;
            }
            // The call that takes it: the next line reading `var`.
            let last = k.max(len_at).max(cap_at);
            let call = (last + 1..lines.len()).find(|&j| mentions(&lines[j], &var))?;
            if count_word(&lines[call], &var) != 1 || (call + 1..lines.len()).any(|j| mentions(&lines[j], &var)) {
                return None;
            }
            let text = lines.join("\n");
            let mut drop: Vec<usize> = vec![k, len_at, cap_at];
            let mut values = vec![];
            for e in 0..n {
                let (t_off, d_off) = (base - 16 * e, base - 16 * e - 8);
                let find_slot = |off: u64| -> Option<(usize, String, String)> {
                    let hex = format!("{off:x}");
                    let at: Vec<usize> = (0..lines.len())
                        .filter(|&j| SLOT.captures(&lines[j]).is_some_and(|s| s[2] == *hex && j < call))
                        .collect();
                    let &[j] = at.as_slice() else { return None };
                    let s = SLOT.captures(&lines[j]).unwrap();
                    let name = format!("{}{}", &s[1], &s[2]);
                    // Assigned once, read nowhere else (beyond its declaration
                    // and the array's base address).
                    if count_word(&text, &name) > 2 + usize::from(off == base) {
                        return None;
                    }
                    Some((j, name, s[3].to_string()))
                };
                let (dj, _, data) = find_slot(d_off)?;
                drop.push(dj);
                match find_slot(t_off) {
                    Some((tj, _, ty)) => {
                        drop.push(tj);
                        values.push(element(&ty, &data)?);
                    }
                    None => {
                        // An interface passed on: its type word is read from
                        // its itab, or nil.
                        let (at, e) = iface_element(&lines, &format!("{off:x}", off = t_off), call)?;
                        drop.extend(at..at + 6);
                        values.push(e);
                    }
                }
            }
            // Rebuild the call.
            let new_call = replace_word(&lines[call], &var, &values.join(", "));
            let mut out = vec![];
            for (j, l) in lines.iter().enumerate() {
                if j == call {
                    out.push(new_call.clone());
                } else if !drop.contains(&j) {
                    out.push(l.clone());
                }
            }
            Some(out)
        })();
        match rebuilt {
            Some(new) => {
                lines = new;
                k = 0;
            }
            None => k += 1,
        }
    }
    lines
}

/// ```text
/// if (E.tab == nil) {
///   uStack_1d8 = nil;
/// }
/// else {
///   uStack_1d8 = (E.tab)->Type;
/// }
/// ```
/// An interface value converted to `any`: E, and where the block starts.
fn iface_element(lines: &[String], hex: &str, before: usize) -> Option<(usize, String)> {
    static IF_NIL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s*if \((.+)\.tab == nil\) \{$").unwrap());
    let slot = Regex::new(&format!(r"^\s*\w*Stack_{hex} = (.+);$")).unwrap();
    (0..before.saturating_sub(5)).find_map(|i| {
        let e = IF_NIL.captures(&lines[i])?[1].to_string();
        let ok = slot.captures(&lines[i + 1]).is_some_and(|m| &m[1] == "nil")
            && lines[i + 2].trim() == "}"
            && lines[i + 3].trim() == "else {"
            && slot.captures(&lines[i + 4]).is_some_and(|m| m[1] == format!("({e}.tab)->Type"))
            && lines[i + 5].trim() == "}";
        ok.then_some((i, e))
    })
}

/// One `any` element from its type and data words.
fn element(ty: &str, data: &str) -> Option<String> {
    static BOXED: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^any\((.+)\)$").unwrap());
    static SMALL: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^(?:runtime\.staticuint64s \+ (?:\([\w ]+\))*(.+) \* 8|(?:\([\w ]+\))*(.+) \* 8 \+ 0x[0-9a-f]+)$").unwrap()
    });
    let t = ty.strip_prefix("type(")?.strip_suffix(')')?;
    if let Some(m) = BOXED.captures(data) {
        return Some(m[1].to_string());
    }
    if let Some(lit) = data.strip_prefix('&').filter(|s| s.starts_with('"')) {
        return Some(lit.to_string());
    }
    if let Some(m) = SMALL.captures(data) {
        return Some(m.get(1).or(m.get(2))?.as_str().to_string());
    }
    let pointer_shaped = t.starts_with('*') || t.starts_with("map[") || t.starts_with("chan ") || t.starts_with("func") || t == "unsafe.Pointer";
    Some(if pointer_shaped {
        data.to_string()
    } else if let Some(d) = data.strip_prefix('&') {
        d.to_string()
    } else {
        format!("*{data}")
    })
}

// --- append ------------------------------------------------------------------------------

/// ```text
/// L = L + 1;
/// if (C < L) {
///   R = growslice([]T, P, L, C) /* append */;
///   C = R.cap; L = R.len; P = R.array;  (or R[2], R[1], R[0])
///   ...reloads of other values...
/// }
/// P[L - 1] = V;                  (or *(T *)(P + -8 + L * 8) = V;)
/// ```
/// becomes `P = append(P, V);`, the slice going by its array's name. Other
/// reads of L and C become `len(P)` and `cap(P)`.
fn appends(lines: Vec<String>) -> Vec<String> {
    static GROW: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^\s*(\w+) = growslice\((\[\][^,]+), (.+), (.+), (.+)\) /\* append \*/;$").unwrap());
    let mut lines = lines;
    let mut changed = true;
    while changed {
        changed = false;
        for g in 0..lines.len() {
            let Some(m) = GROW.captures(&lines[g]) else { continue };
            let (r, p, l, c) = (m[1].to_string(), m[3].to_string(), m[4].to_string(), m[5].to_string());
            if let Some(new) = rewrite_append(&lines, g, &r, &p, &l, &c) {
                lines = new;
                changed = true;
                break;
            }
        }
    }
    lines
}

fn rewrite_append(lines: &[String], g: usize, r: &str, p: &str, l: &str, c: &str) -> Option<Vec<String>> {
    // `if (C < L) {` right before, and `L = L + 1;` right before that.
    let if_at = g.checked_sub(1)?;
    if lines[if_at].trim() != format!("if ({c} < {l}) {{") {
        return None;
    }
    let inc_at = if_at.checked_sub(1)?;
    if lines[inc_at].trim() != format!("{l} = {l} + 1;") {
        return None;
    }
    let ind = indent(&lines[if_at]).to_string();
    let close = (g + 1..lines.len()).find(|&j| lines[j].trim() == "}" && indent(&lines[j]) == ind)?;
    // Inside: only the reloads.
    let field = |f: &str, k: usize| [format!("{r}.{f}"), format!("{r}[{k}]")];
    let mut reloads = vec![];
    for line in &lines[g + 1..close] {
        let (lhs, rhs) = line.trim().strip_suffix(';')?.split_once(" = ")?;
        let rhs = rhs.trim_start_matches('(').split(") ").last().unwrap_or(rhs);
        if lhs == c && field("cap", 2).iter().any(|f| f == rhs)
            || lhs == l && field("len", 1).iter().any(|f| f == rhs)
            || lhs == p && field("array", 0).iter().any(|f| f == rhs)
        {
            continue;
        }
        if mentions(rhs, r) {
            return None;
        }
        reloads.push(line.clone());
    }
    // The store into the new last element.
    let store_at = close + 1;
    let store = lines.get(store_at)?.trim();
    let (dst, v) = store.strip_suffix(';')?.split_once(" = ")?;
    let indexed = dst == format!("{p}[{l} - 1]")
        || dst.starts_with("*(") && dst.ends_with(&format!("({p} + -8 + {l} * 8)"))
        || dst.starts_with("*(") && dst.contains(&format!("{p} + ")) && dst.contains(&format!("{l} * "));
    if !indexed {
        return None;
    }
    let ind0 = indent(&lines[inc_at]).to_string();
    let mut out: Vec<String> = lines[..inc_at].to_vec();
    // The engine's guess at the element type (`(undef1 *)(i * i)`) says nothing.
    static UNDEF_CAST: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\(undef\d+ ?\**\)").unwrap());
    let v = UNDEF_CAST.replace(v, "");
    let v = strip_parens(&v);
    out.push(format!("{ind0}{p} = append({p}, {v});"));
    out.extend(lines[store_at + 1..].iter().cloned());
    // L and C now follow P: drop their initialisation right after the
    // `make`, then read the rest as len(P) and cap(P).
    let make_at = out.iter().position(|x| assigned(x) == Some(p) && x.contains("make([]"));
    if let Some(mk) = make_at {
        let j = mk + 1;
        while j < out.len() && (assigned(&out[j]) == Some(c) || assigned(&out[j]) == Some(l)) && is_simple(&out[j]) {
            out.remove(j);
        }
    }
    // Any other assignment to L or C: give up, the slice isn't just P.
    if out.iter().any(|x| assigned(x) == Some(l) || assigned(x) == Some(c)) {
        return None;
    }
    // A reload that only refreshes a register copy of a parameter (`iVar4 = n;`) can stay out.
    let _ = reloads;
    let decl = is_decl_of;
    let elem = lines[g].split("growslice(").nth(1).and_then(|s| s.split(',').next()).unwrap_or("[]undef8").to_string();
    let out = out
        .into_iter()
        .filter(|x| !decl(x, l) && !decl(x, c))
        .map(|x| if decl(&x, p) { format!("{}{elem} {p};", indent(&x)) } else { x })
        .map(|x| {
            // A slice rebuilt from the three (`slVar4 = P[:L:C];`) is P.
            let x = x.replace(&format!("{p}[:{l}:{c}]"), p);
            let x = if mentions(&x, l) { replace_word(&x, l, &format!("len({p})")) } else { x };
            if mentions(&x, c) {
                replace_word(&x, c, &format!("cap({p})"))
            } else {
                x
            }
        })
        .collect();
    Some(out)
}

// --- signatures of stripped functions -------------------------------------------

/// A stripped binary gives Go functions one `undef8` per register word. Where
/// the body shows what the words are, say so in the signature:
///
/// - two parameters only ever read together as `unsafe.String(a, b)` are a
///   `string` parameter `a`;
/// - results returned as `p, len(p), cap(p)` are a slice `p`;
/// - two result words returned as a string (`"lit"`, `a + b`, `unsafe.String(..)`)
///   are a `string`.
pub fn stripped_signature(lines: &mut [String]) {
    let Some(k) = lines.iter().position(|l| l.starts_with("func ")) else { return };
    let l = &lines[k];
    let Some(open) = l.find('(') else { return };
    // The `)` matching the parameter list's `(`.
    let mut depth = 0;
    let Some(close) = l[open..].char_indices().find_map(|(i, ch)| {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(open + i);
                }
            }
            _ => {}
        }
        None
    }) else {
        return;
    };
    let (name, params, mut ret) = (l[5..open].to_string(), l[open + 1..close].to_string(), l[close + 1..].trim().to_string());
    let mut params: Vec<(String, String)> =
        params.split(", ").filter(|p| !p.is_empty()).filter_map(|p| p.split_once(' ')).map(|(a, b)| (a.to_string(), b.to_string())).collect();
    let body = k + 1;

    // String parameters.
    let mut i = 0;
    while i + 1 < params.len() {
        let (a, b) = (params[i].0.clone(), params[i + 1].0.clone());
        let pair = format!("unsafe.String({a}, {b})");
        let text = lines[body..].join("\n");
        let pairs = text.matches(&pair).count();
        if pairs > 0 && count_word(&text, &a) == pairs && count_word(&text, &b) == pairs && is_word_type(&params[i].1) && is_word_type(&params[i + 1].1) {
            for l in lines[body..].iter_mut() {
                *l = l.replace(&pair, &a);
            }
            params[i].1 = "string".into();
            params.remove(i + 1);
        }
        i += 1;
    }

    // Slice results.
    let returns: Vec<usize> = (body..lines.len()).filter(|&j| lines[j].trim_start().starts_with("return ")).collect();
    // Only untyped results: one `undef8` per word.
    let ws: Vec<&str> = ret.trim_start_matches('(').trim_end_matches(')').split(", ").filter(|w| !w.is_empty()).collect();
    let words = if ws.iter().all(|w| *w == "undef8") { ws.len() } else { 0 };
    let ret_expr = |l: &str| l.trim().strip_prefix("return ").and_then(|r| r.strip_suffix(';')).map(str::to_string);
    if words == 3 && !returns.is_empty() {
        static SLICE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(\w+), len\((\w+)\), cap\((\w+)\)$").unwrap());
        let slices: Option<Vec<String>> =
            returns.iter().map(|&j| ret_expr(&lines[j]).and_then(|e| SLICE.captures(&e).filter(|c| c[1] == c[2] && c[2] == c[3]).map(|c| c[1].to_string()))).collect();
        if let Some(vs) = slices {
            let ty = lines[body..]
                .iter()
                .find_map(|l| l.trim().strip_suffix(&format!(" {};", vs[0])).filter(|t| t.starts_with("[]")).map(str::to_string))
                .unwrap_or_else(|| "[]undef8".into());
            for (&j, v) in returns.iter().zip(&vs) {
                lines[j] = format!("{}return {v};", indent(&lines[j]));
            }
            ret = ty;
        }
    }

    // String results.
    if words == 2 && !returns.is_empty() {
        let exprs: Vec<String> = returns.iter().filter_map(|&j| ret_expr(&lines[j])).collect();
        let stringy = |e: &str| e.starts_with('"') || e.starts_with("unsafe.String(") || e.contains("\" + ") || e.contains(" + \"");
        if exprs.len() == returns.len() && exprs.iter().any(|e| stringy(e)) && exprs.iter().all(|e| !without_literals(e).contains(", ")) {
            ret = "string".into();
        }
    }

    let ps: Vec<String> = params.iter().map(|(n, t)| format!("{n} {t}")).collect();
    lines[k] = format!("func {name}({}){}", ps.join(", "), if ret.is_empty() { String::new() } else { format!(" {ret}") });
}

fn without_literals(s: &str) -> String {
    static LIT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#""(?:[^"\\]|\\.)*""#).unwrap());
    LIT.replace_all(s, "\"\"").into_owned()
}

/// A parameter type that is just a machine word: what stripped code gives.
fn is_word_type(t: &str) -> bool {
    matches!(t, "undef8" | "int64" | "uint64" | "*uint8" | "*undef8" | "*undef1")
}

// --- single-use temporaries ------------------------------------------------------

/// `V = expr;` and then one read of V, a few statements on, with nothing in
/// between touching what `expr` reads: put `expr` there. Only plain locals
/// the engine named (`sVar1`, `slVar4`, `s`), read nowhere else.
fn inline_temps(mut lines: Vec<String>) -> Vec<String> {
    static ASSIGN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s*((\w+)(?:\[\d+\])?) = (.+);$").unwrap());
    static WORDS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[A-Za-z_]\w*").unwrap());
    let mut i = 0;
    while i < lines.len() {
        let Some(m) = ASSIGN.captures(&lines[i]) else {
            i += 1;
            continue;
        };
        let (v, base, expr) = (m[1].to_string(), m[2].to_string(), m[3].to_string());
        let text = lines.join("\n");
        // Declaration, this assignment, one read.
        let declared = lines.iter().any(|l| is_decl_of(l, &base));
        if !declared || count_word(&text, &base) != 3 || (v != base && count_word(&text, &v) != 2) || v.contains("Stack") || expr.contains('&') && expr.contains("Stack") {
            i += 1;
            continue;
        }
        let Some(j) = (i + 1..lines.len()).find(|&j| mentions(&lines[j], &v)) else {
            i += 1;
            continue;
        };
        let reads: Vec<String> = WORDS.find_iter(&expr).map(|w| w.as_str().to_string()).collect();
        let between_ok = j - i <= 8
            && lines[i + 1..j].iter().all(|l| is_simple(l) && assigned(l).is_some_and(|lhs| !reads.iter().any(|r| r == lhs.split(['.', '[']).next().unwrap_or(lhs))) && !l.contains('('));
        let use_line = &lines[j];
        let use_ok = (is_simple(use_line) || use_line.trim_start().starts_with("return ")) && assigned(use_line).is_none_or(|lhs| !mentions(lhs, &base));
        if between_ok && use_ok {
            // Parenthesise operators so precedence holds.
            let e = if expr.contains(' ') && !expr.starts_with('"') && !is_call(&expr) { format!("({expr})") } else { expr.clone() };
            let new = replace_word(use_line, &v, &e);
            let new = new.replace(&format!("return ({expr});"), &format!("return {expr};"));
            let new = new.replace(&format!("= ({expr});"), &format!("= {expr};"));
            lines[j] = new;
            lines.remove(i);
            // and its declaration
            if let Some(d) = lines.iter().position(|l| is_decl_of(l, &base)) {
                lines.remove(d);
            }
            i = 0;
            continue;
        }
        i += 1;
    }
    lines
}

/// `f(x, y)` or `pkg.T(x)`: one call spanning the whole expression.
fn is_call(e: &str) -> bool {
    let Some(open) = e.find('(') else { return false };
    if !e.ends_with(')') || e[..open].contains(' ') {
        return false;
    }
    strip_parens(&e[open..]) != &e[open..] || &e[open..] == "()"
}

/// `fmt.Fprintln(io.Writer(os.Stdout), ...)` is what `fmt.Println(...)`
/// compiles to; same for Print and Printf.
fn print_calls(lines: Vec<String>) -> Vec<String> {
    static PRINT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"fmt\.F(print|println|printf)\(io\.Writer\(os\.Stdout\),\s*").unwrap());
    lines
        .into_iter()
        .map(|l| {
            PRINT
                .replace_all(&l, |m: &Captures| {
                    let f = &m[1];
                    format!("fmt.{}{}(", f[..1].to_uppercase(), &f[1..])
                })
                .into_owned()
        })
        .collect()
}

/// `(a * b)` -> `a * b`, when the parentheses wrap the whole expression.
fn strip_parens(s: &str) -> &str {
    let Some(inner) = s.strip_prefix('(').and_then(|x| x.strip_suffix(')')) else { return s };
    let mut depth = 0;
    for ch in inner.chars() {
        match ch {
            '(' => depth += 1,
            ')' if depth == 0 => return s,
            ')' => depth -= 1,
            _ => {}
        }
    }
    inner
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(src: &str) -> String {
        apply(src.lines().map(str::to_string).collect()).join("\n")
    }

    #[test]
    fn rebuilds_variadic_args() {
        let src = "  uStack_38 = type(string);\n  uStack_30 = &\"rect\";\n  ppuStack_20 = any(*s.data);\n  uStack_28 = type(float64);\n  uStack_10 = any(val);\n  uStack_18 = type(float64);\n  format = \"%s %gx%g\";\n  a.len = 3;\n  a.array = (interface {} *)&uStack_38;\n  a.cap = 3;\n  sVar1 = fmt.Sprintf(format,a);";
        assert_eq!(run(src), "  sVar1 = fmt.Sprintf(\"%s %gx%g\",\"rect\", *s.data, val);");
    }

    #[test]
    fn rebuilds_append() {
        let src = "  oldPtr = make([]int, 0, 2);\n  oldCap = 2;\n  newLen = 0;\n  for (i = 0; i < n; i = i + 1) {\n    newLen = newLen + 1;\n    if (oldCap < newLen) {\n      rVar3 = growslice([]int, oldPtr, newLen, oldCap) /* append */;\n      oldCap = rVar3.cap;\n      newLen = rVar3.len;\n      oldPtr = rVar3.array;\n      iVar2 = n;\n    }\n    oldPtr[newLen - 1] = (undef1 *)(i * i);\n  }\n  slVar4.len = newLen;\n  slVar4.array = (int64 *)oldPtr;\n  slVar4.cap = oldCap;\n  return slVar4;";
        let out = run(src);
        assert!(out.contains("    oldPtr = append(oldPtr, i * i);"), "{out}");
        assert!(out.contains("  slVar4 = oldPtr;"), "{out}");
        assert!(!out.contains("growslice"), "{out}");
        assert!(!out.contains("newLen"), "{out}");
    }

    #[test]
    fn inlines_temps() {
        let src = "  string sVar1;\n  \n  sVar1 = \"hello, \" + name + \"!\";\n  return sVar1;";
        assert_eq!(run(src), "  \n  return \"hello, \" + name + \"!\";");
        let src = "  error e;\n  \n  e.data = main.ErrEmpty[1];\n  e.tab = main.ErrEmpty[0];\n  return \"\", e;";
        assert_eq!(run(src), "  \n  return \"\", main.ErrEmpty;");
        let src = "  io.Writer w;\n  \n  w.data = os.Stdout;\n  w.tab = (internal/abi.ITab *)itab(*os.File, io.Writer);\n  fmt.Fprintln(w,x);";
        assert_eq!(run(src), "  \n  fmt.Println(x);");
    }

    #[test]
    fn types_stripped_signatures() {
        let mut l: Vec<String> = "func main.greet(param_1 undef8, param_2 undef8) (undef8, undef8)\n{\n  return \"hi \" + unsafe.String(param_1, param_2);\n}"
            .lines()
            .map(str::to_string)
            .collect();
        stripped_signature(&mut l);
        assert_eq!(l[0], "func main.greet(param_1 string) string");
        assert_eq!(l[2], "  return \"hi \" + param_1;");
        let mut l: Vec<String> = "func main.squares(param_1 int64) (undef8, undef8, undef8)\n{\n  []int iVar1;\n  return iVar1, len(iVar1), cap(iVar1);\n}"
            .lines()
            .map(str::to_string)
            .collect();
        stripped_signature(&mut l);
        assert_eq!(l[0], "func main.squares(param_1 int64) []int");
        assert_eq!(l[3], "  return iVar1;");
    }

    #[test]
    fn composes_values() {
        assert_eq!(run("  s.len = text.len;\n  s.str = text.str;"), "  s = text;");
        assert_eq!(
            run("  w.data = os.Stdout;\n  w.tab = (internal/abi.ITab *)itab(*os.File, io.Writer);"),
            "  w = io.Writer(os.Stdout);"
        );
        assert_eq!(run("  x.len = 5;\n  x.array = &uStack_2b8;\n  x.cap = 5;"), "  x = uStack_2b8[:5];");
    }

    #[test]
    fn inlines_literals() {
        assert_eq!(run("  key = \"PORT\";\n  sVar1 = os.Getenv(key);"), "  sVar1 = os.Getenv(\"PORT\");");
        assert_eq!(
            run("  sVar1 = \"hello, \";\n  a2 = \"!\";\n  sVar1 = sVar1 + name + a2;\n  return sVar1;"),
            "  sVar1 = \"hello, \" + name + \"!\";\n  return sVar1;"
        );
        // Read again later: keep.
        let keep = "  k = \"a\";\n  f(k);\n  g(k);";
        assert_eq!(run(keep), keep);
    }
}
