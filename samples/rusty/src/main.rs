//! Test subject for Tarnish. Each function is `#[inline(never)]` so it survives
//! as its own symbol in a release build, and each one exercises a Rust layout
//! that Ghidra's C model handles badly.

use std::hint::black_box;

#[derive(Debug, Clone, Copy)]
pub enum Shape {
    Circle { r: f64 },
    Rect { w: f64, h: f64 },
    Empty,
}

#[inline(never)]
pub fn area(s: Shape) -> f64 {
    match s {
        Shape::Circle { r } => 3.14159 * r * r,
        Shape::Rect { w, h } => w * h,
        Shape::Empty => 0.0,
    }
}

#[inline(never)]
pub fn parse_port(s: &str) -> Result<u16, String> {
    let n: u32 = s.trim().parse().map_err(|_| format!("not a number: {s}"))?;
    if n == 0 || n > 65535 {
        return Err(format!("out of range: {n}"));
    }
    Ok(n as u16)
}

#[inline(never)]
pub fn first_even(v: &[i32]) -> Option<i32> {
    v.iter().copied().find(|x| x % 2 == 0)
}

pub trait Speaker {
    fn volume(&self) -> u32;
    fn louder(&self, by: u32) -> u32 {
        self.volume() * by
    }
}

pub struct Dog(u32);
pub struct Cat(u32);

impl Speaker for Dog {
    fn volume(&self) -> u32 {
        self.0 * 3
    }
}

impl Speaker for Cat {
    fn volume(&self) -> u32 {
        self.0 + 1
    }
}

#[inline(never)]
pub fn total_volume(xs: &[Box<dyn Speaker>]) -> u32 {
    xs.iter().map(|s| s.volume()).sum()
}

#[inline(never)]
pub fn shout(s: &dyn Speaker, n: u32) -> u32 {
    s.louder(n) + s.volume()
}

#[inline(never)]
pub fn nth_word(s: &str, n: usize) -> &str {
    s.split(' ').nth(n).unwrap()
}

#[inline(never)]
pub fn per_item(total: u32, items: u32) -> u32 {
    total / items
}

#[inline(never)]
pub fn checksum(data: &[u8]) -> u32 {
    let mut h: u32 = 0x811c9dc5;
    for &b in data {
        h ^= b as u32;
        h = h.wrapping_mul(0x01000193);
    }
    h
}

fn main() {
    let shapes = [Shape::Circle { r: 2.0 }, Shape::Rect { w: 3.0, h: 4.0 }, Shape::Empty];
    let total: f64 = shapes.iter().map(|s| area(black_box(*s))).sum();
    println!("area: {total:.2}");

    for p in ["8080", "0", "nope"] {
        match parse_port(black_box(p)) {
            Ok(n) => println!("port {n}"),
            Err(e) => println!("error: {e}"),
        }
    }

    println!("first even: {:?}", first_even(black_box(&[1, 3, 6, 7])));

    let pets: Vec<Box<dyn Speaker>> = vec![Box::new(Dog(2)), Box::new(Cat(5))];
    println!("volume: {}", total_volume(black_box(&pets)));
    println!("shout: {}", shout(black_box(pets[1].as_ref()), black_box(3)));
    println!("checksum: {:08x}", checksum(black_box(b"tarnish")));
    println!("word: {}", nth_word(black_box("ink and salt"), black_box(2)));
    println!("per item: {}", per_item(black_box(12), black_box(5)));
}
