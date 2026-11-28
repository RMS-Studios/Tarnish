//! Renders `assets/icon/tarnish.svg` into the files the apps use:
//! `tarnish-<size>.png` for each size and a multi-size `tarnish.ico`.
//!
//!     cargo run -p icongen [-- --preview <sheet.png>]
//!
//! The outputs are committed, so building Tarnish doesn't need this tool.

use resvg::tiny_skia::{self, FilterQuality, Pixmap, PixmapPaint, Transform};
use resvg::usvg;
use std::path::PathBuf;

const SIZES: [u32; 7] = [16, 24, 32, 48, 64, 128, 256];

fn main() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../assets/icon");
    let svg = std::fs::read_to_string(dir.join("tarnish.svg")).expect("reading tarnish.svg");
    let tree = usvg::Tree::from_str(&svg, &usvg::Options::default()).expect("parsing tarnish.svg");

    let mut icon = ico::IconDir::new(ico::ResourceType::Icon);
    let mut renders = vec![];
    for size in SIZES {
        let pix = render(&tree, size);
        let png = pix.encode_png().expect("encoding png");
        std::fs::write(dir.join(format!("tarnish-{size}.png")), &png).expect("writing png");
        let image = ico::IconImage::read_png(std::io::Cursor::new(&png)).expect("reading png back");
        icon.add_entry(ico::IconDirEntry::encode(&image).expect("encoding ico entry"));
        renders.push(pix);
    }
    let mut f = std::fs::File::create(dir.join("tarnish.ico")).expect("creating tarnish.ico");
    icon.write(&mut f).expect("writing tarnish.ico");
    println!("wrote {} sizes and tarnish.ico to {}", SIZES.len(), dir.display());

    let args: Vec<String> = std::env::args().collect();
    if let Some(i) = args.iter().position(|a| a == "--preview") {
        let out = args.get(i + 1).expect("--preview needs a path");
        preview(&renders).save_png(out).expect("writing preview");
        println!("preview: {out}");
    }
}

fn render(tree: &usvg::Tree, size: u32) -> Pixmap {
    let mut pix = Pixmap::new(size, size).unwrap();
    let s = tree.size();
    let scale = size as f32 / s.width().max(s.height());
    resvg::render(tree, Transform::from_scale(scale, scale), &mut pix.as_mut());
    pix
}

/// Every size at 1:1 on a dark and a light strip, plus the three smallest
/// blown up 6x with nearest-neighbour so individual pixels are visible.
fn preview(renders: &[Pixmap]) -> Pixmap {
    let (w, h) = (1500u32, 620u32);
    let mut sheet = Pixmap::new(w, h).unwrap();
    let mut fill = |y: f32, hh: f32, rgb: (u8, u8, u8)| {
        let rect = tiny_skia::Rect::from_xywh(0.0, y, w as f32, hh).unwrap();
        let mut p = tiny_skia::Paint::default();
        p.set_color_rgba8(rgb.0, rgb.1, rgb.2, 255);
        sheet.fill_rect(rect, &p, Transform::identity(), None);
    };
    fill(0.0, 310.0, (30, 30, 30));
    fill(310.0, 310.0, (243, 243, 243));

    for (row, y0) in [(0, 20.0), (1, 330.0)] {
        let _ = row;
        let mut x = 20.0;
        for p in renders {
            sheet.draw_pixmap(x as i32, (y0 + (256 - p.height()) as f32) as i32, p.as_ref(), &PixmapPaint::default(), Transform::identity(), None);
            x += p.width() as f32 + 24.0;
        }
        // 6x zooms of 16, 24 and 32 next to them.
        let mut zx = x + 10.0;
        for p in renders.iter().take(3) {
            let paint = PixmapPaint { quality: FilterQuality::Nearest, ..Default::default() };
            let k = 6.0;
            let t = Transform::from_row(k, 0.0, 0.0, k, zx, y0 + 256.0 - p.height() as f32 * k);
            sheet.draw_pixmap(0, 0, p.as_ref(), &paint, t, None);
            zx += p.width() as f32 * k + 16.0;
        }
    }
    sheet
}
