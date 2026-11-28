//! Not a test subject: a reference program. It exercises a broad slice of
//! std so that `tarnish sigs add` learns the fingerprints of std, core and
//! alloc functions as compiled by the installed rustc. Those fingerprints
//! then name library functions inside stripped binaries from the same
//! compiler.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fmt::Write as _;
use std::hint::black_box;
use std::io::{Read, Write};
use std::sync::{Arc, Mutex, RwLock};

#[derive(Debug, Clone, PartialEq)]
enum Token {
    Num(i64),
    Word(String),
    Op(char),
}

trait Visit {
    fn visit(&self, out: &mut String);
}

impl Visit for Token {
    fn visit(&self, out: &mut String) {
        let _ = write!(out, "{self:?};");
    }
}

fn lex(s: &str) -> Vec<Token> {
    s.split_whitespace()
        .map(|w| {
            if let Ok(n) = w.parse::<i64>() {
                Token::Num(n)
            } else if w.len() == 1 && "+-*/".contains(w) {
                Token::Op(w.chars().next().unwrap())
            } else {
                Token::Word(w.to_lowercase())
            }
        })
        .collect()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let text = format!("{} 12 + 7 * hello World {:.3} {:x} {:>8}", args.len(), 3.5f64, 255u32, "pad");
    let toks = lex(black_box(&text));

    let mut out = String::new();
    for t in &toks {
        (t as &dyn Visit).visit(&mut out);
    }

    let mut counts: HashMap<String, usize> = HashMap::new();
    let mut seen = HashSet::new();
    let mut ordered = BTreeMap::new();
    for (i, t) in toks.iter().enumerate() {
        *counts.entry(format!("{t:?}")).or_default() += 1;
        seen.insert(i % 3);
        ordered.insert(i, t.clone());
    }
    let mut q: VecDeque<u64> = (0..32).collect();
    q.rotate_left(5);
    let mut v: Vec<u64> = q.iter().map(|x| x.wrapping_mul(2654435761) % 1000).collect();
    v.sort_unstable();
    v.dedup();
    let total: u64 = v.iter().sum();

    let shared = Arc::new(Mutex::new(0u64));
    let rw = Arc::new(RwLock::new(vec![1u8, 2, 3]));
    let handles: Vec<_> = (0..2)
        .map(|k| {
            let s = Arc::clone(&shared);
            let r = Arc::clone(&rw);
            std::thread::spawn(move || {
                *s.lock().unwrap() += k + r.read().unwrap().len() as u64;
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }

    let maybe: Option<&u64> = v.get(black_box(3));
    let parsed: Result<u16, _> = black_box("70000").parse::<u16>();
    let utf = String::from_utf8(black_box(vec![0x68, 0x69])).unwrap_or_default();
    let mut buf = Vec::new();
    let _ = std::io::Cursor::new(b"abc".to_vec()).read_to_end(&mut buf);
    let path = std::path::Path::new(black_box("C:/a/b/c.txt"));

    let stdout = std::io::stdout();
    let mut lock = stdout.lock();
    let _ = writeln!(
        lock,
        "{out}\n{} {} {total} {:?} {:?} {:?} {:?} {} {:?} {:?}",
        counts.len(),
        seen.len(),
        ordered.keys().last(),
        maybe,
        parsed,
        utf,
        *shared.lock().unwrap(),
        path.extension(),
        std::env::var("PATH").map(|p| p.len())
    );
    eprintln!("done {}", buf.len());
    if args.len() > 5 {
        panic!("too many args: {}", args.len());
    }
}
