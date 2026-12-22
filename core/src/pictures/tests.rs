//! Pictures made into icons (pictures.rs): each kind read by its bytes, made
//! ours and small enough, and an SVG drawn with no script and nothing
//! loaded.

use std::net::TcpListener;

use resvg::tiny_skia::{IntSize, Pixmap, PremultipliedColorU8};

use super::*;

/// A PNG of `w` by `h` pixels, each pixel's color (not premultiplied) from
/// `color`, encoded by tiny-skia.
fn png_of(w: u32, h: u32, color: impl Fn(u32, u32) -> [u8; 4]) -> Vec<u8> {
    let mut data = Vec::with_capacity((w * h * 4) as usize);
    for y in 0..h {
        for x in 0..w {
            let [r, g, b, a] = color(x, y);
            let pre = |c: u8| ((c as u16 * a as u16 + 127) / 255) as u8;
            data.extend_from_slice(&[pre(r), pre(g), pre(b), a]);
        }
    }
    Pixmap::from_vec(data, IntSize::from_wh(w, h).unwrap())
        .unwrap()
        .encode_png()
        .unwrap()
}

fn read(png: &[u8]) -> Pixmap {
    Pixmap::decode_png(png).expect("a PNG this made")
}

fn rgba(pixel: Option<PremultipliedColorU8>) -> [u8; 4] {
    let p = pixel.expect("a pixel inside the picture");
    [p.red(), p.green(), p.blue(), p.alpha()]
}

/// Within a few steps of a color: a picture drawn at another size is
/// filtered, which can be off by one or two.
fn near(pixel: Option<PremultipliedColorU8>, color: [u8; 4]) -> bool {
    rgba(pixel)
        .iter()
        .zip(color)
        .all(|(a, b)| a.abs_diff(b) <= 4)
}

const RED: [u8; 4] = [255, 0, 0, 255];
const BLUE: [u8; 4] = [0, 0, 255, 255];
const CLEAR: [u8; 4] = [0, 0, 0, 0];

/// A 1 by 1 GIF whose pixel is red.
const GIF: &[u8] = &[
    b'G', b'I', b'F', b'8', b'9', b'a', 1, 0, 1, 0, 0x80, 0, 0, 0xFF, 0, 0, 0, 0, 0, 0x2C, 0, 0, 0,
    0, 1, 0, 1, 0, 0, 2, 2, 0x44, 1, 0, 0x3B,
];

/// A bitmap's header (BITMAPINFOHEADER): `h` counts an ICO's mask too.
fn dib_header(w: i32, h: i32, bits: u16, colors: u32) -> Vec<u8> {
    let mut header = Vec::new();
    header.extend_from_slice(&40u32.to_le_bytes());
    header.extend_from_slice(&w.to_le_bytes());
    header.extend_from_slice(&h.to_le_bytes());
    header.extend_from_slice(&1u16.to_le_bytes());
    header.extend_from_slice(&bits.to_le_bytes());
    header.extend_from_slice(&[0; 16]);
    header.extend_from_slice(&colors.to_le_bytes());
    header.extend_from_slice(&[0; 4]);
    header
}

/// An ICO with one image.
fn ico_of(w: u8, h: u8, image: &[u8]) -> Vec<u8> {
    let mut ico = vec![0, 0, 1, 0, 1, 0, w, h, 0, 0, 1, 0, 32, 0];
    ico.extend_from_slice(&(image.len() as u32).to_le_bytes());
    ico.extend_from_slice(&22u32.to_le_bytes());
    ico.extend_from_slice(image);
    ico
}

#[test]
fn what_a_picture_is_comes_from_its_bytes() {
    assert_eq!(kind_of(&png_of(1, 1, |_, _| RED)), Some(Kind::Png));
    assert_eq!(kind_of(GIF), Some(Kind::Gif));
    assert_eq!(kind_of(&[0xFF, 0xD8, 0xFF, 0xE0]), Some(Kind::Jpeg));
    assert_eq!(kind_of(b"RIFF\0\0\0\0WEBPVP8 "), Some(Kind::Webp));
    assert_eq!(kind_of(&[0, 0, 1, 0, 1, 0]), Some(Kind::Ico));
    assert_eq!(kind_of(b"BM\0\0"), Some(Kind::Bmp));
    assert_eq!(
        kind_of(b"<svg xmlns='http://www.w3.org/2000/svg'/>"),
        Some(Kind::Svg)
    );
    assert_eq!(
        kind_of(b"\xEF\xBB\xBF  <?xml version='1.0'?>\n<!-- a logo -->\n<svg/>"),
        Some(Kind::Svg)
    );
    // A page that names an SVG isn't one, and neither is text, whatever
    // it's called.
    assert_eq!(
        kind_of(b"<!doctype html><html><body><svg/></body></html>"),
        None
    );
    assert_eq!(kind_of(b"just words <svg>"), None);
    assert_eq!(kind_of(b""), None);
    assert_eq!(
        icon_png(
            b"<html><head><title>Not found</title></head></html>",
            &FETCHED
        ),
        Err(PictureError::NotAPicture)
    );
}

#[test]
fn a_png_is_drawn_again_square_and_never_larger() {
    // Twice as wide as tall: 64 by 32 in the middle of a 64-pixel square.
    let made = icon_png(
        &png_of(300, 150, |x, _| if x < 150 { RED } else { BLUE }),
        &PICKED,
    )
    .unwrap();
    assert!(crate::picked_icon::png_fits(&made));
    let drawn = read(&made);
    assert_eq!((drawn.width(), drawn.height()), (64, 64));
    assert_eq!(rgba(drawn.pixel(32, 2)), CLEAR);
    assert!(near(drawn.pixel(8, 32), RED));
    assert!(near(drawn.pixel(56, 32), BLUE));

    // A 16-pixel icon stays 16 pixels, pixel for pixel.
    let small = png_of(16, 16, |x, y| if (x + y) % 2 == 0 { RED } else { BLUE });
    let drawn = read(&icon_png(&small, &FETCHED).unwrap());
    assert_eq!((drawn.width(), drawn.height()), (16, 16));
    assert_eq!(rgba(drawn.pixel(0, 0)), RED);
    assert_eq!(rgba(drawn.pixel(1, 0)), BLUE);
}

#[test]
fn a_gif_ico_and_bmp_are_read() {
    let drawn = read(&icon_png(GIF, &FETCHED).unwrap());
    assert_eq!((drawn.width(), drawn.height()), (1, 1));
    assert_eq!(rgba(drawn.pixel(0, 0)), RED);

    // An ICO with a PNG inside.
    let ico = ico_of(32, 32, &png_of(32, 32, |_, _| BLUE));
    let drawn = read(&icon_png(&ico, &FETCHED).unwrap());
    assert_eq!((drawn.width(), drawn.height()), (32, 32));
    assert_eq!(rgba(drawn.pixel(16, 16)), BLUE);

    // 32 bits a pixel, bottom row first: its own alpha.
    let mut image = dib_header(2, 4, 32, 0);
    image.extend_from_slice(&[0, 0, 255, 255, 255, 0, 0, 255]); // bottom: red, blue
    image.extend_from_slice(&[255, 0, 0, 255, 0, 0, 0, 0]); // top: blue, clear
    image.extend_from_slice(&[0; 8]); // the mask, unused
    let drawn = read(&icon_png(&ico_of(2, 2, &image), &FETCHED).unwrap());
    assert_eq!(rgba(drawn.pixel(0, 0)), BLUE);
    assert_eq!(rgba(drawn.pixel(1, 0)), CLEAR);
    assert_eq!(rgba(drawn.pixel(0, 1)), RED);
    assert_eq!(rgba(drawn.pixel(1, 1)), BLUE);

    // 24 bits a pixel: its mask says the second pixel is transparent.
    let mut image = dib_header(2, 2, 24, 0);
    image.extend_from_slice(&[255, 0, 0, 0, 255, 0, 0, 0]);
    image.extend_from_slice(&[0b0100_0000, 0, 0, 0]);
    let drawn = read(&icon_png(&ico_of(2, 1, &image), &FETCHED).unwrap());
    assert_eq!(rgba(drawn.pixel(0, 0)), BLUE);
    assert_eq!(rgba(drawn.pixel(1, 0)), CLEAR);

    // 8 bits a pixel, with two colors.
    let mut image = dib_header(2, 2, 8, 2);
    image.extend_from_slice(&[0, 0, 255, 0, 255, 255, 255, 0]); // red, white
    image.extend_from_slice(&[1, 0, 0, 0]);
    image.extend_from_slice(&[0; 4]);
    let drawn = read(&icon_png(&ico_of(2, 1, &image), &FETCHED).unwrap());
    assert_eq!(rgba(drawn.pixel(0, 0)), [255, 255, 255, 255]);
    assert_eq!(rgba(drawn.pixel(1, 0)), RED);

    // A BMP file, 24 bits a pixel, opaque.
    let mut bmp = b"BM".to_vec();
    bmp.extend_from_slice(&62u32.to_le_bytes());
    bmp.extend_from_slice(&[0; 4]);
    bmp.extend_from_slice(&54u32.to_le_bytes());
    bmp.extend_from_slice(&dib_header(2, 1, 24, 0));
    bmp.extend_from_slice(&[0, 0, 255, 255, 0, 0, 0, 0]);
    let drawn = read(&icon_png(&bmp, &PICKED).unwrap());
    assert_eq!(rgba(drawn.pixel(0, 0)), RED);
    assert_eq!(rgba(drawn.pixel(1, 0)), BLUE);
}

#[test]
fn an_svg_is_drawn_at_the_size_wanted() {
    let svg = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><rect width="10" height="10" fill="#ff0000"/></svg>"##;
    let made = icon_png(svg, &PICKED).unwrap();
    assert!(crate::picked_icon::png_fits(&made));
    let drawn = read(&made);
    assert_eq!((drawn.width(), drawn.height()), (64, 64));
    assert_eq!(rgba(drawn.pixel(32, 32)), RED);

    // A PNG inside it, from a data: address, is drawn.
    let inner = STANDARD.encode(png_of(4, 4, |_, _| BLUE));
    let svg = format!(
        r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><image width="10" height="10" href="data:image/png;base64,{inner}"/></svg>"#
    );
    let drawn = read(&icon_png(svg.as_bytes(), &PICKED).unwrap());
    assert!(near(drawn.pixel(32, 32), BLUE));
}

#[test]
fn a_websites_svg_is_never_drawn() {
    let svg = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><rect width="10" height="10" fill="#ff0000"/></svg>"##;
    assert!(icon_png(svg, &PICKED).is_ok());
    // Whatever it's called: what it is comes from its bytes.
    assert_eq!(icon_png(svg, &FETCHED), Err(PictureError::NotAPicture));
}

#[test]
fn an_svg_runs_no_script_and_loads_nothing() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let dir = std::env::temp_dir().join(format!("pb-pictures-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("red.png");
    std::fs::write(&file, png_of(10, 10, |_, _| RED)).unwrap();
    let file = file.display().to_string();
    let web = format!("http://127.0.0.1:{port}");
    let svg = format!(
        r##"<?xml version="1.0"?>
<?xml-stylesheet href="{web}/sheet.css"?>
<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" viewBox="0 0 10 10">
  <style>@import url("{web}/import.css"); .far {{ fill: url({web}/paint.svg#p) }}</style>
  <script>document.title = "ran"; fetch("{web}/script");</script>
  <image width="10" height="10" href="{web}/web.png"/>
  <image width="10" height="10" xlink:href="{file}"/>
  <image width="10" height="10" href="file://{file}"/>
  <use href="{web}/other.svg#a"/>
  <rect class="far" x="0" y="0" width="2" height="2"/>
  <rect x="4" y="4" width="2" height="2" fill="#0000ff"/>
</svg>"##
    );
    let drawn = read(&icon_png(svg.as_bytes(), &PICKED).unwrap());
    // Where the file's red picture would have been, nothing; the rectangle
    // the SVG draws itself, drawn.
    assert_eq!(rgba(drawn.pixel(60, 60)), CLEAR);
    assert_eq!(rgba(drawn.pixel(32, 32)), BLUE);
    listener.set_nonblocking(true).unwrap();
    assert!(listener.accept().is_err(), "nothing may be asked for");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn an_svg_too_large_to_draw_is_refused_first() {
    let open = r#"<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" viewBox="0 0 10 10">"#;
    // Too deep.
    let deep = format!("{open}{}{}</svg>", "<g>".repeat(70), "</g>".repeat(70));
    assert_eq!(
        icon_png(deep.as_bytes(), &PICKED),
        Err(PictureError::TooLarge)
    );
    // Too many elements.
    let many = format!(
        "{open}{}</svg>",
        r#"<rect width="1" height="1"/>"#.repeat(10_001)
    );
    assert_eq!(
        icon_png(many.as_bytes(), &PICKED),
        Err(PictureError::TooLarge)
    );
    // Few elements that repeat each other: 10 to the 6th once drawn.
    let mut bomb = format!(r#"{open}<defs><rect id="l0" width="1" height="1"/>"#);
    for level in 1..=6 {
        bomb.push_str(&format!(r#"<g id="l{level}">"#));
        for _ in 0..10 {
            bomb.push_str(&format!(r##"<use href="#l{}"/>"##, level - 1));
        }
        bomb.push_str("</g>");
    }
    bomb.push_str(r##"</defs><use href="#l6"/></svg>"##);
    assert_eq!(
        icon_png(bomb.as_bytes(), &PICKED),
        Err(PictureError::TooLarge)
    );
    // A `<use>` of what holds it counts as nothing, and the rest is drawn.
    let looped = format!(
        r##"{open}<g id="a"><use xlink:href="#a"/><rect width="10" height="10" fill="#ff0000"/></g></svg>"##
    );
    let drawn = read(&icon_png(looped.as_bytes(), &PICKED).unwrap());
    assert_eq!(rgba(drawn.pixel(32, 32)), RED);
    // And an SVG larger than its limit isn't read at all.
    let padded = format!("{open}<!-- {} --></svg>", "x".repeat(PICKED.svg));
    assert_eq!(
        icon_png(padded.as_bytes(), &PICKED),
        Err(PictureError::TooLarge)
    );
}

/// An SVG with one element shown, the last of `levels`, each of which is
/// written from the id of the one before it.
fn chained(levels: usize, level: impl Fn(&str, &str) -> String, shown: &str) -> String {
    let mut svg = String::from(
        r##"<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" viewBox="0 0 10 10"><g id="none"/><rect id="l0" width="1" height="1"/>"##,
    );
    for n in 1..=levels {
        svg.push_str(&level(&format!("l{n}"), &format!("l{}", n - 1)));
    }
    svg + &shown.replace("LAST", &format!("l{levels}")) + "</svg>"
}

#[test]
fn everything_an_svg_repeats_is_counted() {
    let ten = |what: String| what.repeat(10);
    let shown_by_use = r##"<use href="#LAST"/>"##;
    let small = r##"width="9" height="9""##;
    // Ten of the one before, a million of the first: each way to name it.
    let bombs: Vec<(&str, String)> = vec![
        (
            "xlink:href",
            chained(
                6,
                |id, of| {
                    format!(
                        r##"<g id="{id}">{}</g>"##,
                        ten(format!(r##"<use xlink:href="#{of}"/>"##))
                    )
                },
                shown_by_use,
            ),
        ),
        (
            "an xlink:href, written before the href that counts",
            chained(
                6,
                |id, of| {
                    format!(
                        r##"<g id="{id}">{}</g>"##,
                        ten(format!(r##"<use xlink:href="#none" href="#{of}"/>"##))
                    )
                },
                shown_by_use,
            ),
        ),
        (
            "a space before the name",
            chained(
                6,
                |id, of| {
                    format!(
                        r##"<g id="{id}">{}</g>"##,
                        ten(format!(r##"<use href=" #{of}"/>"##))
                    )
                },
                shown_by_use,
            ),
        ),
        (
            "a second element by the same name",
            chained(
                6,
                |id, of| {
                    format!(
                        r##"<g id="{id}">{}</g><g id="{id}"/>"##,
                        ten(format!(r##"<use href="#{of}"/>"##))
                    )
                },
                shown_by_use,
            ),
        ),
        (
            "masks",
            chained(
                6,
                |id, of| {
                    format!(
                        r##"<mask id="{id}">{}</mask>"##,
                        ten(format!(r##"<rect {small} mask="url(#{of})"/>"##))
                    )
                },
                &format!(r##"<rect {small} mask="url(#LAST)"/>"##),
            ),
        ),
        (
            "clip paths",
            chained(
                6,
                |id, of| {
                    format!(
                        r##"<clipPath id="{id}">{}</clipPath>"##,
                        ten(format!(r##"<rect {small} clip-path='url("#{of}")'/>"##))
                    )
                },
                &format!(r##"<rect {small} style="clip-path: url(#LAST)"/>"##),
            ),
        ),
        (
            "patterns, by a style sheet",
            chained(
                6,
                |id, of| {
                    format!(
                        r##"<style>.{id} {{ fill: url(#{of}) }}</style><pattern id="{id}" width="1" height="1">{}</pattern>"##,
                        ten(format!(r##"<rect class="{id}" {small}/>"##))
                    )
                },
                &format!(r##"<rect {small} fill="url(#LAST) red"/>"##),
            ),
        ),
        (
            "patterns, inherited from outside",
            chained(
                6,
                |id, of| {
                    format!(
                        r##"<g stroke="url(#{of})"><pattern id="{id}" width="1" height="1">{}</pattern></g>"##,
                        ten(format!(r##"<rect {small}/>"##))
                    )
                },
                &format!(r##"<g fill="url(#LAST)"><rect {small}/></g>"##),
            ),
        ),
        (
            "patterns inherited where something else is said too",
            chained(
                6,
                |id, of| {
                    format!(
                        r##"<pattern id="{id}" width="1" height="1"><g fill="url(#{of})">{}</g></pattern>"##,
                        ten(format!(
                            r##"<rect {small} fill="none" style="fill: inherit"/>"##
                        ))
                    )
                },
                &format!(r##"<rect {small} fill="url(#LAST)"/>"##),
            ),
        ),
        ("an entity of text, named many times", {
            // 120 MB of text once read, from 182 KB, with `<svg` in its
            // first 4 KB, where it's known by.
            let big = "x".repeat(2_000);
            let many = "&e;".repeat(60_000);
            format!(
                r#"<?xml version="1.0"?><!DOCTYPE svg [<!ENTITY e "{big}">]><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><desc>{many}</desc></svg>"#
            )
        }),
        (
            "entities inside entities",
            format!(
                r#"<?xml version="1.0"?><!DOCTYPE svg [<!ENTITY a "aaaaaaaaaaaaaaaa"><!ENTITY b "{}">]><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><text>&b;</text></svg>"#,
                "&a;".repeat(200)
            ),
        ),
        ("text a tref copies", {
            let blob = "x".repeat(10_000);
            let ten = |s: &str| s.repeat(10);
            format!(
                r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><defs><g id="blob">{blob}</g><text id="t"><tref href="#blob"/></text><g id="g1">{}</g><g id="g2">{}</g></defs><use href="#g2"/></svg>"##,
                ten(r##"<use href="#t"/>"##),
                ten(r##"<use href="#g1"/>"##),
            )
        }),
        ("text repeated", {
            let ten = |s: &str| s.repeat(10);
            format!(
                r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><defs><text id="t">{}</text><g id="g1">{}</g><g id="g2">{}</g></defs><use href="#g2"/></svg>"##,
                "x".repeat(10_000),
                ten(r##"<use href="#t"/>"##),
                ten(r##"<use href="#g1"/>"##),
            )
        }),
        (
            "patterns that take another's content",
            chained(
                6,
                |id, of| {
                    format!(
                        r##"<pattern id="{id}" href="#c{id}"/><pattern id="c{id}" width="1" height="1">{}</pattern>"##,
                        ten(format!(r##"<rect {small} fill="url(#{of})"/>"##))
                    )
                },
                &format!(r##"<rect {small} fill="url(#LAST)"/>"##),
            ),
        ),
        (
            "markers",
            chained(
                6,
                |id, of| {
                    format!(
                        r##"<marker id="{id}"><path style="marker: url(#{of})" d="M0 0{}"/></marker>"##,
                        "h1".repeat(10)
                    )
                },
                r##"<path marker-start="url(#LAST)" d="M0 0h1"/>"##,
            ),
        ),
        (
            "filters",
            chained(
                6,
                |id, of| {
                    format!(
                        r##"<filter id="f{id}"><feImage href="#{of}"/></filter><g id="{id}">{}</g>"##,
                        ten(format!(r##"<rect {small} filter="url(#f{id})"/>"##))
                    )
                },
                shown_by_use,
            ),
        ),
        // Each inside the next, and none repeated: too deep to follow.
        (
            "a long chain of masks",
            chained(
                1000,
                |id, of| format!(r##"<mask id="{id}"><rect {small} mask="url(#{of})"/></mask>"##),
                &format!(r##"<rect {small} mask="url(#LAST)"/>"##),
            ),
        ),
        (
            "two that repeat each other",
            chained(
                1,
                |_, _| {
                    let of = |id: &str| ten(format!(r##"<use href="#{id}"/>"##));
                    format!(r##"<g id="a">{}</g><g id="b">{}</g>"##, of("b"), of("a"))
                },
                r##"<use href="#a"/>"##,
            ),
        ),
        // One pattern, drawn on 40,000 pixels a side.
        (
            "a huge pattern",
            chained(
                0,
                |_, _| String::new(),
                r##"<pattern id="p" width="6250" height="6250" patternUnits="userSpaceOnUse"><rect width="1" height="1"/></pattern><mask id="m"><rect width="9" height="9" fill="url(#p)"/></mask><rect width="9" height="9" mask="url(#m)"/>"##,
            ),
        ),
    ];
    for (what, svg) in &bombs {
        assert!(svg.len() < PICKED.svg, "{what}");
        assert_eq!(
            icon_png(svg.as_bytes(), &PICKED),
            Err(PictureError::TooLarge),
            "{what}"
        );
    }
}

#[test]
fn an_svg_as_drawing_programs_write_them_is_drawn() {
    let inner = STANDARD.encode(png_of(4, 4, |_, _| BLUE));
    // A clip path and a gradient by a style sheet, a filter's shadow, a mask,
    // and a picture in a pattern, each used as it's meant to be, among 2,000
    // shapes with a gradient of their own.
    let svg = format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" viewBox="0 0 100 100">
<defs>
  <style>.a {{ clip-path: url(#clip); }} .b {{ fill: url(#warm); marker: none }}</style>
  <clipPath id="clip"><rect width="100" height="100"/></clipPath>
  <linearGradient id="colors"><stop offset="0" stop-color="#ff0000"/><stop offset="1" stop-color="#ff0000"/></linearGradient>
  <linearGradient id="warm" xlink:href="#colors"/>
  <filter id="shadow"><feGaussianBlur stdDeviation="1"/><feMerge><feMergeNode/><feMergeNode in="SourceGraphic"/></feMerge></filter>
  <mask id="half"><rect width="50" height="100" fill="white"/></mask>
  <pattern id="picture" width="1" height="1" patternContentUnits="objectBoundingBox"><use xlink:href="#image" transform="scale(.25)"/></pattern>
  <image id="image" width="4" height="4" xlink:href="data:image/png;base64,{inner}"/>
</defs>
<g class="a"><g filter="url(#shadow)" mask="url(#half)"><rect class="b" width="100" height="100"/></g>{}</g>
<rect x="60" width="40" height="40" fill="url(#picture)"/>
</svg>"##,
        r##"<path fill="url(#warm)" d="M0 90h1v1z"/>"##.repeat(2000)
    );
    let drawn = read(&icon_png(svg.as_bytes(), &PICKED).unwrap());
    // As drawing programs write one: a DOCTYPE, with no entities, and a
    // line of text, which isn't drawn.
    let old = r##"<?xml version="1.0"?><!DOCTYPE svg PUBLIC "-//W3C//DTD SVG 1.1//EN" "http://www.w3.org/Graphics/SVG/1.1/DTD/svg11.dtd">
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><title>Logo</title><rect width="10" height="10" fill="#ff0000"/><text>Example Co.</text></svg>"##;
    assert_eq!(
        rgba(read(&icon_png(old.as_bytes(), &PICKED).unwrap()).pixel(32, 32)),
        RED
    );
    let at = |x: u32, y: u32| drawn.pixel(x * drawn.width() / 100, y * drawn.height() / 100);
    assert!(near(at(25, 50), RED));
    assert!(near(at(80, 20), BLUE));
    assert_eq!(rgba(at(80, 70)), CLEAR);
}

#[test]
fn an_svg_with_entities_is_refused_before_its_read() {
    let svg = r#"<!DOCTYPE svg [<!ENTITY a "1">]><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10" data-x="&a;&a;"><rect width="1" height="1"/></svg>"#;
    assert_eq!(
        icon_png(svg.as_bytes(), &PICKED),
        Err(PictureError::TooLarge)
    );
    assert_eq!(checked_svg(svg), Err(PictureError::TooLarge));
}

#[test]
fn inherit_over_fill_none_still_counts_for_depth() {
    // 70 chained 1x1 patterns, deeper than MOST_DEPTH, each behind
    // `fill="none" style="fill: inherit"`.
    let svg = chained(
        70,
        |id, of| {
            format!(
                r##"<pattern id="{id}" width="1" height="1" patternUnits="userSpaceOnUse"><g fill="url(#{of})"><g fill="none" style="fill: inherit"><rect width="1" height="1"/></g></g></pattern>"##
            )
        },
        r##"<rect width="9" height="9" fill="url(#LAST)"/>"##,
    );
    assert_eq!(checked_svg(&svg), Err(PictureError::TooLarge));
}

#[test]
fn a_picture_over_its_limits_is_refused_by_its_header() {
    // A header that asks for a huge picture: never decoded.
    let mut huge = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR".to_vec();
    huge.extend_from_slice(&5000u32.to_be_bytes());
    huge.extend_from_slice(&5000u32.to_be_bytes());
    huge.extend_from_slice(&[8, 6, 0, 0, 0]);
    assert_eq!(icon_png(&huge, &PICKED), Err(PictureError::TooLarge));
    // Larger than a website's icon may be, but a picked picture may be.
    let wide = png_of(2000, 10, |_, _| RED);
    assert_eq!(icon_png(&wide, &FETCHED), Err(PictureError::TooLarge));
    let drawn = read(&icon_png(&wide, &PICKED).unwrap());
    assert_eq!((drawn.width(), drawn.height()), (64, 64));
    // A file larger than its limit isn't read.
    let mut long = png_of(1, 1, |_, _| RED);
    long.resize(FETCHED.file + 1, 0);
    assert_eq!(icon_png(&long, &FETCHED), Err(PictureError::TooLarge));
    // A picture that doesn't decode isn't one.
    let mut broken = png_of(8, 8, |_, _| RED);
    let end = broken.len() - 20;
    broken[33..end].fill(0xAB);
    assert_eq!(icon_png(&broken, &FETCHED), Err(PictureError::NotAPicture));
    assert_eq!(
        icon_png(
            &[0xFF, 0xD8, 0xFF, 0xC0, 0, 11, 8, 0, 16, 0, 16, 3],
            &FETCHED
        ),
        Err(PictureError::NotAPicture)
    );
}

#[test]
fn a_busy_picture_is_made_smaller_until_it_fits() {
    // Noise, which compresses badly: 64 pixels a side is far over 2,700
    // bytes as a PNG, so a smaller side is used.
    let mut seed = 0x2545_F491u32;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        seed
    };
    let noise: Vec<[u8; 4]> = (0..128 * 128)
        .map(|_| {
            let v = next().to_le_bytes();
            [v[0], v[1], v[2], 255]
        })
        .collect();
    let picture = png_of(128, 128, |x, y| noise[(y * 128 + x) as usize]);
    let made = icon_png(&picture, &PICKED).unwrap();
    assert!(made.len() <= crate::picked_icon::MOST_PNG);
    assert!(crate::picked_icon::png_fits(&made));
    let side = read(&made).width();
    assert!(SIDES.contains(&side) && side < 64, "{side}");
    // A website's icon may be larger, so it keeps more of it.
    let fetched = read(&icon_png(&picture, &FETCHED).unwrap()).width();
    assert!(fetched > side, "{fetched} {side}");
}
