//! Go runtime calls rewritten as the Go they came from.
//!
//! The Go compiler lowers many language constructs to runtime calls whose
//! first argument is a type descriptor. With type descriptors named
//! (`gotypes`), these read back naturally:
//!
//! | runtime call                           | Go                      |
//! |----------------------------------------|-------------------------|
//! | `concatstring3(buf, a, b, c)`          | `a + b + c`             |
//! | `mapassign_faststr(t, m, k)`           | `&m[k]`                 |
//! | `mapaccess1_faststr(t, m, k)`          | `&m[k]`                 |
//! | `mapaccess2_faststr(t, m, k)`          | `(&m[k], ok)`           |
//! | `mapdelete_faststr(t, m, k)`           | `delete(m, k)`          |
//! | `makemap_small()` cast to a map type   | `make(map[K]V)`         |
//! | `makemap(type(map[K]V), n, h)`         | `make(map[K]V, n)`      |
//! | `makeslice(type(T), len, cap)`         | `make([]T, len, cap)`   |
//! | `makechan(type(chan T), n)`            | `make(chan T, n)`       |
//! | `chansend1(c, &v)`                     | `c <- v`                |
//! | `chanrecv1(c, &v)`                     | `*&v = <-c`             |
//! | `closechan(c)`                         | `close(c)`              |
//! | `newproc(f)`                           | `go f()`                |
//! | `gopanic(type(T), &v)`                 | `panic(v)`              |
//! | `growslice(p, newLen, oldCap, n, type(T))` | `growslice([]T, p, newLen, oldCap)` (an `append`) |
//! | `convT64(x)`, `convTstring(s)`, ...    | `any(x)`                |
//! | `mallocgc*(size, type(T), ...)`        | `new(T)`                |

use regex::Regex;
use std::sync::LazyLock;

/// Applies every rewrite to one line.
pub fn rewrite(line: &str) -> String {
    static MAKEMAP_SMALL: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\((map\[[^()]*\][^()]*)\)runtime\.makemap_small\(\)").unwrap());
    static MALLOC: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"runtime\.mallocgc\w*\((?:0x[0-9a-f]+|\d+),(?:\([^()]*\))?type\(([^()]+(?:\([^()]*\))?[^()]*)\),(?:true|false|1|0)\)").unwrap());
    let mut l = MAKEMAP_SMALL.replace_all(line, "make($1)").into_owned();
    l = MALLOC.replace_all(&l, "new($1)").into_owned();
    for _ in 0..8 {
        let Some((start, name, args, end)) = find_call(&l) else { break };
        let Some(new) = render(name, &args) else {
            // Leave it, but don't find it again: mark and restore below.
            l = format!("{}runtime\u{1}{}", &l[..start], &l[start + "runtime.".len()..]);
            continue;
        };
        l = format!("{}{}{}", &l[..start], new, &l[end..]);
    }
    l.replace("runtime\u{1}", "runtime.")
}

const NAMES: &[&str] = &[
    "concatstring2",
    "concatstring3",
    "concatstring4",
    "concatstring5",
    "mapassign_faststr",
    "mapassign_fast64",
    "mapassign_fast32",
    "mapassign",
    "mapaccess1_faststr",
    "mapaccess1_fast64",
    "mapaccess1_fast32",
    "mapaccess1",
    "mapaccess2_faststr",
    "mapaccess2_fast64",
    "mapaccess2_fast32",
    "mapaccess2",
    "mapdelete_faststr",
    "mapdelete_fast64",
    "mapdelete_fast32",
    "mapdelete",
    "makemap",
    "makeslice",
    "makechan",
    "chansend1",
    "chanrecv1",
    "closechan",
    "newproc",
    "gopanic",
    "growslice",
    "convT64",
    "convT32",
    "convT16",
    "convTstring",
    "convTslice",
    "convT",
    "convTnoptr",
    "makemap_small",
];

/// The first `runtime.<known>(...)` call: (start, name, top-level args, end after `)`).
fn find_call(l: &str) -> Option<(usize, &'static str, Vec<String>, usize)> {
    let mut from = 0;
    while let Some(p) = l[from..].find("runtime.") {
        let start = from + p;
        let rest = &l[start + "runtime.".len()..];
        let open = rest.find('(');
        if let Some(open) = open {
            if let Some(&name) = NAMES.iter().find(|n| **n == &rest[..open]) {
                let args_start = start + "runtime.".len() + open + 1;
                let (args, end) = split_args(l, args_start)?;
                return Some((start, name, args, end));
            }
        }
        from = start + 1;
    }
    None
}

/// Splits the arguments starting at `from` (just after `(`) at top-level
/// commas. Returns them and the index after the closing `)`.
fn split_args(l: &str, from: usize) -> Option<(Vec<String>, usize)> {
    let mut depth = 0i32;
    let mut args = vec![];
    let mut cur = String::new();
    let mut in_str = false;
    let mut prev = '\0';
    for (i, c) in l[from..].char_indices() {
        if in_str {
            cur.push(c);
            if c == '"' && prev != '\\' {
                in_str = false;
            }
            prev = c;
            continue;
        }
        match c {
            '"' => {
                in_str = true;
                cur.push(c);
            }
            '(' | '[' => {
                depth += 1;
                cur.push(c);
            }
            ')' | ']' if depth > 0 => {
                depth -= 1;
                cur.push(c);
            }
            ')' => {
                if !cur.trim().is_empty() {
                    args.push(cur.trim().to_string());
                }
                return Some((args, from + i + 1));
            }
            ',' if depth == 0 => args.push(std::mem::take(&mut cur).trim().to_string()),
            _ => cur.push(c),
        }
        prev = c;
    }
    None
}

/// `(internal/abi.MapType *)type(map[string]int)` -> `type(map[string]int)`.
fn uncast(a: &str) -> &str {
    let a = a.trim();
    if !a.starts_with('(') {
        return a;
    }
    let mut depth = 0;
    for (i, c) in a.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    let inner = &a[1..i];
                    let rest = a[i + 1..].trim_start();
                    let looks_like_type = !inner.is_empty()
                        && inner.chars().all(|c| c.is_alphanumeric() || "_./[]<>{}, *".contains(c))
                        && !inner.contains("  ");
                    let has_operand =
                        rest.chars().next().is_some_and(|c| c.is_alphanumeric() || c == '_' || c == '&' || c == '(' || c == '"' || c == '*');
                    return if looks_like_type && has_operand { rest } else { a };
                }
            }
            _ => {}
        }
    }
    a
}

/// `type(map[string]int)` -> `map[string]int`
fn type_arg(a: &str) -> Option<&str> {
    uncast(a).strip_prefix("type(")?.strip_suffix(')')
}

/// `want` strings from `args`. Without type information (a stripped binary)
/// a string variable arrives as two words, pointer and length, while a
/// literal is already one token; join adjacent non-literal words pairwise as
/// `unsafe.String(ptr, len)` until the count is right.
fn strings(args: &[&str], want: usize) -> Option<Vec<String>> {
    let mut v: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    while v.len() > want {
        let k = (0..v.len() - 1).find(|&k| !v[k].starts_with('"') && !v[k + 1].starts_with('"'))?;
        let merged = format!("unsafe.String({}, {})", v[k], v[k + 1]);
        v.splice(k..k + 2, [merged]);
    }
    (v.len() == want).then_some(v)
}

/// The map and key of a map call: `(type, m, key)`, where a string key in a
/// stripped binary may be two words.
fn map_key(name: &str, a: &[&str]) -> Option<(String, String)> {
    // A map header on the stack (`make(map)` that doesn't escape) is passed by address.
    let m = |m: &str| m.strip_prefix('&').unwrap_or(m).to_string();
    match a {
        [_, mp, k] => Some((m(mp), k.to_string())),
        [_, mp, p, n] if name.ends_with("_faststr") => Some((m(mp), format!("unsafe.String({p}, {n})"))),
        _ => None,
    }
}

fn render(name: &str, args: &[String]) -> Option<String> {
    let a: Vec<&str> = args.iter().map(|s| uncast(s)).collect();
    let deref_addr = |s: &str| s.strip_prefix('&').map(str::to_string).unwrap_or_else(|| format!("*{s}"));
    Some(match name {
        n if n.starts_with("concatstring") => {
            // First argument is the optional stack buffer, then N strings.
            let want: usize = n["concatstring".len()..].parse().ok()?;
            let parts = strings(&a[1..], want)?;
            parts.join(" + ")
        }
        n if n.starts_with("mapassign") || n.starts_with("mapaccess1") => {
            let (m, k) = map_key(n, &a)?;
            format!("&{m}[{k}]")
        }
        n if n.starts_with("mapaccess2") => {
            let (m, k) = map_key(n, &a)?;
            format!("(&{m}[{k}], ok)")
        }
        n if n.starts_with("mapdelete") => {
            let (m, k) = map_key(n, &a)?;
            format!("delete({m}, {k})")
        }
        "makemap" => {
            let t = type_arg(a.first()?)?;
            match a.get(1) {
                Some(n) if *n != "0" => format!("make({t}, {n})"),
                _ => format!("make({t})"),
            }
        }
        "makeslice" => {
            let [t, len, cap] = a[..] else { return None };
            let t = type_arg(t)?;
            if len == cap {
                format!("make([]{t}, {len})")
            } else {
                format!("make([]{t}, {len}, {cap})")
            }
        }
        "makechan" => {
            let [t, n] = a[..] else { return None };
            let t = type_arg(t)?;
            if n == "0" {
                format!("make({t})")
            } else {
                format!("make({t}, {n})")
            }
        }
        "chansend1" => {
            let [c, v] = a[..] else { return None };
            format!("{c} <- {}", deref_addr(v))
        }
        "chanrecv1" => {
            let [c, v] = a[..] else { return None };
            format!("{} = <-{c}", deref_addr(v))
        }
        "closechan" => format!("close({})", a.first()?),
        "newproc" => format!("go {}()", a.first()?),
        // The slice an `append` outgrew: the new element is stored right after.
        "growslice" => {
            let [p, len, cap, _, t] = a[..] else { return None };
            format!("growslice([]{}, {p}, {len}, {cap}) /* append */", type_arg(t)?)
        }
        // Boxing a value into an interface's data word.
        "convTstring" if a.len() == 2 => format!("any(unsafe.String({}, {}))", a[0], a[1]),
        n if n.starts_with("convT") => format!("any({})", a.first()?),
        "makemap_small" => "make(map)".to_string(),
        "gopanic" => {
            let [_, v] = a[..] else { return None };
            // `&"negative"`: the interface's data word points at a static string header.
            format!("panic({})", v.strip_prefix('&').filter(|s| s.starts_with('"')).unwrap_or(v))
        }
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rewrites_runtime_calls() {
        assert_eq!(rewrite("  s = runtime.concatstring3((uint8 (*) [32])0x0,a,name,b);"), "  s = a + name + b;");
        assert_eq!(
            rewrite("  p = runtime.mapassign_faststr((internal/abi.MapType *)type(map[string]int),(internal/runtime/maps.Map *)m,k);"),
            "  p = &m[k];"
        );
        assert_eq!(rewrite("  runtime.mapdelete_faststr(type(map[string]int),m,key);"), "  delete(m, key);");
        assert_eq!(rewrite("  m = (map[string]int)runtime.makemap_small();"), "  m = make(map[string]int);");
        assert_eq!(rewrite("  c = runtime.makechan(type(chan int),n);"), "  c = make(chan int, n);");
        assert_eq!(rewrite("  runtime.chansend1(c,&v);"), "  c <- v;");
        assert_eq!(rewrite("  runtime.gopanic(type(string),&\"negative\");"), "  panic(\"negative\");");
        assert_eq!(rewrite("  runtime.memmove(a,b,n);"), "  runtime.memmove(a,b,n);");
        assert_eq!(rewrite("  x = runtime.makeslice(type(int),n,n);"), "  x = make([]int, n);");
        // Stripped: strings as pointer and length words.
        assert_eq!(rewrite("  r = runtime.concatstring3(0,\"hi \",p1,p2,\"!\");"), "  r = \"hi \" + unsafe.String(p1, p2) + \"!\";");
        assert_eq!(rewrite("  q = runtime.mapassign_faststr(type(map[string]int),m,p,n);"), "  q = &m[unsafe.String(p, n)];");
        assert_eq!(rewrite("  u = runtime.convT64(x);"), "  u = any(x);");
        assert_eq!(
            rewrite("  f = (runtime.funcval *)runtime.mallocgcSmallScanNoHeaderSC3(0x18,(internal/abi.Type *)type(struct { F uintptr; X0 int }),true);"),
            "  f = (runtime.funcval *)new(struct { F uintptr; X0 int });"
        );
        assert_eq!(
            rewrite("  r = runtime.growslice(p,n,c,1,(internal/abi.Type *)type(int));"),
            "  r = growslice([]int, p, n, c) /* append */;"
        );
    }
}
