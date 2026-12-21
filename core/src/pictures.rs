//! Pictures made into a login's icon (the meta repo's DESIGN.md, "Website
//! icons for a local vault, and icons people pick (D44)", "The renderer"):
//! a picture the person picks, or an icon a website serves, decoded here
//! and drawn again on a transparent square, then encoded as a PNG of our
//! own. Only that PNG is ever kept.
//!
//! - **What's read, by its first bytes:** PNG, JPEG, GIF (its first
//!   frame), WebP, ICO (or CUR), BMP, and SVG. Never by a name or a
//!   `Content-Type`.
//! - **SVG**, only from the person's own files (never a website's: those
//!   are refused, as `FETCHED` says), is drawn by resvg, which has no script engine, with an image
//!   resolver that refuses every address but a `data:` picture (checked as
//!   any picture is) and never reads a file, and no fonts, so text isn't
//!   drawn. Before it's drawn, its size is bounded: how deep it nests, how
//!   many elements it has, how many once everything an element names (by
//!   `<use>`, a mask, a pattern) is counted as what it repeats (drawn.rs),
//!   and how large its patterns are.
//! - **PNG, JPEG, GIF, and WebP** are decoded by resvg's own decoders, once
//!   their headers say they're within the limits; ICO's and BMP's bitmaps
//!   here.
//! - **Shrinking:** halved until it's at most twice the size wanted, then
//!   drawn at that size, centered, keeping its shape. Never made larger.
//! - **The PNG:** 64 pixels a side, then 48, 32, 24, or 16, until it's
//!   under its limit (`Limits::png`).

use std::sync::Arc;

use base64::{engine::general_purpose::STANDARD, Engine};
use resvg::tiny_skia::{FilterQuality, IntSize, Pixmap, PixmapPaint, Transform};
use resvg::usvg;
use resvg::usvg::roxmltree;

mod drawn;

/// What a picture may be, and what it's made into.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The most bytes read as a picture.
    pub file: usize,
    /// The most bytes of an SVG; 0 for none at all.
    pub svg: usize,
    /// The most pixels a side of a picture that isn't an SVG, by its header.
    pub side: u32,
    /// The most bytes of the PNG made from it.
    pub png: usize,
}

/// A picture the person picks for a login: the PNG goes in the login
/// (picked_icon.rs), so it's at most `picked_icon::MOST_PNG`.
pub const PICKED: Limits = Limits {
    file: 5 * 1024 * 1024,
    svg: 1024 * 1024,
    side: 4096,
    png: crate::picked_icon::MOST_PNG,
};

/// An icon a website serves, for a local vault's website icons: it never
/// leaves the vault, so its PNG may be larger. Never an SVG: what one draws
/// can't be bounded well enough to draw a stranger's (DESIGN.md in the meta
/// repo, "The renderer"), so the site's letter shows instead.
pub const FETCHED: Limits = Limits {
    file: 256 * 1024,
    svg: 0,
    side: 1024,
    png: 16 * 1024,
};

/// The sides tried, largest first, until the PNG is under its limit. 16 by
/// 16 pixels is at most about 1.1 KB, so the last one always is.
pub const SIDES: [u32; 5] = [64, 48, 32, 24, 16];

/// How deep an SVG may nest, as usvg counts it (each `<use>` too), and
/// through the masks, patterns, and such its elements name.
const MOST_DEPTH: u32 = 64;
/// How many elements an SVG may have.
const MOST_ELEMENTS: usize = 10_000;
/// How many once everything an element names is counted as what it repeats.
const MOST_DRAWN: u64 = 20_000;
/// How many pixels an SVG's patterns may take at once, each inside the last.
const MOST_PATTERN_PIXELS: u64 = 1024 * 1024;
/// How many nodes of any kind (text and comments too) are read at all.
const MOST_NODES: u32 = 50_000;
/// A picture inside an SVG (a `data:` address): at most this many pixels a
/// side.
const MOST_INNER_SIDE: u32 = 1024;
/// How many of an ICO's images are looked at.
const MOST_ICO_IMAGES: usize = 64;

const PNG_SIGNATURE: &[u8] = b"\x89PNG\r\n\x1a\n";

/// Why a picture wasn't made into an icon.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PictureError {
    /// Not a picture this reads, or one that doesn't decode.
    NotAPicture,
    /// Larger than its limits.
    TooLarge,
}

impl std::fmt::Display for PictureError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            PictureError::NotAPicture => {
                "PassBundle couldn't read that picture. Use a PNG, JPEG, GIF, WebP, ICO, BMP, or SVG file."
            }
            PictureError::TooLarge => {
                "That picture is too large. Use one under 5 MB and 4,096 pixels a side."
            }
        })
    }
}

impl std::error::Error for PictureError {}

/// What a file is, by its first bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Png,
    Jpeg,
    Gif,
    Webp,
    Ico,
    Bmp,
    Svg,
}

/// What `bytes` are, by how they start (and, for SVG, by its text near
/// the start); None for anything else.
pub fn kind_of(bytes: &[u8]) -> Option<Kind> {
    if bytes.starts_with(PNG_SIGNATURE) {
        Some(Kind::Png)
    } else if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some(Kind::Jpeg)
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        Some(Kind::Gif)
    } else if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        Some(Kind::Webp)
    } else if bytes.starts_with(&[0, 0, 1, 0]) || bytes.starts_with(&[0, 0, 2, 0]) {
        Some(Kind::Ico)
    } else if bytes.starts_with(b"BM") {
        Some(Kind::Bmp)
    } else if is_svg(bytes) {
        Some(Kind::Svg)
    } else {
        None
    }
}

/// SVG's text: markup from the start (after a byte order mark and white
/// space), with `<svg` in its first 4 KB and no `<html` there.
fn is_svg(bytes: &[u8]) -> bool {
    let head = &bytes[..bytes.len().min(4096)];
    let head = head.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(head);
    let first = head.iter().find(|b| !b.is_ascii_whitespace());
    if first != Some(&b'<') {
        return false;
    }
    let lower = head.to_ascii_lowercase();
    contains(&lower, b"<svg") && !contains(&lower, b"<html")
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// A picture made into an icon's PNG, drawn again here on a transparent
/// square: `SIDES` in turn, until it's at most `limits.png` bytes.
pub fn icon_png(bytes: &[u8], limits: &Limits) -> Result<Vec<u8>, PictureError> {
    if bytes.len() > limits.file {
        return Err(PictureError::TooLarge);
    }
    let picture = match kind_of(bytes).ok_or(PictureError::NotAPicture)? {
        Kind::Svg if limits.svg == 0 => return Err(PictureError::NotAPicture),
        Kind::Svg => {
            if bytes.len() > limits.svg {
                return Err(PictureError::TooLarge);
            }
            Picture::Vector(Box::new(svg_tree(bytes)?))
        }
        Kind::Ico => Picture::Raster(ico(bytes, limits.side)?),
        Kind::Bmp => Picture::Raster(bmp(bytes, limits.side)?),
        raster => Picture::Raster(decoded(bytes, raster, limits.side)?),
    };
    for side in SIDES {
        let png = picture.drawn(side)?;
        if png.len() <= limits.png {
            return Ok(png);
        }
    }
    Err(PictureError::TooLarge)
}

/// A picture, read: an SVG's tree, or a bitmap's pixels.
enum Picture {
    Vector(Box<usvg::Tree>),
    Raster(Pixmap),
}

impl Picture {
    /// Drawn on a transparent square at most `side` pixels a side, as a PNG.
    fn drawn(&self, side: u32) -> Result<Vec<u8>, PictureError> {
        let canvas = match self {
            Picture::Vector(tree) => {
                let size = tree.size();
                let (w, h) = (size.width(), size.height());
                let drawable = w.is_finite() && h.is_finite() && w > 0.0 && h > 0.0;
                if !drawable {
                    return Err(PictureError::NotAPicture);
                }
                let scale = side as f32 / w.max(h);
                let mut canvas = Pixmap::new(side, side).ok_or(PictureError::TooLarge)?;
                let transform = Transform::from_row(
                    scale,
                    0.0,
                    0.0,
                    scale,
                    (side as f32 - w * scale) / 2.0,
                    (side as f32 - h * scale) / 2.0,
                );
                resvg::render(tree, transform, &mut canvas.as_mut());
                canvas
            }
            Picture::Raster(pixmap) => shrunk(pixmap, side)?,
        };
        canvas.encode_png().map_err(|_| PictureError::NotAPicture)
    }
}

/// A bitmap on a square of at most `side` pixels (never larger than the
/// bitmap was), keeping its shape, centered on whole pixels: halved until it's at most
/// twice the size it's drawn at, so the last step skips no pixels.
fn shrunk(picture: &Pixmap, side: u32) -> Result<Pixmap, PictureError> {
    let (w, h) = (picture.width(), picture.height());
    let largest = w.max(h);
    let side = side.min(largest).max(1);
    let scale = side as f32 / largest as f32;
    let drawn_w = ((w as f32 * scale).round() as u32).clamp(1, side);
    let drawn_h = ((h as f32 * scale).round() as u32).clamp(1, side);
    let mut halved: Option<Pixmap> = None;
    loop {
        let from = halved.as_ref().unwrap_or(picture);
        if from.width() <= drawn_w * 2 && from.height() <= drawn_h * 2 {
            break;
        }
        let (half_w, half_h) = (
            from.width().div_ceil(2).max(drawn_w),
            from.height().div_ceil(2).max(drawn_h),
        );
        let mut half = Pixmap::new(half_w, half_h).ok_or(PictureError::TooLarge)?;
        half.draw_pixmap(
            0,
            0,
            from.as_ref(),
            &PixmapPaint {
                quality: FilterQuality::Bilinear,
                ..PixmapPaint::default()
            },
            Transform::from_scale(
                half_w as f32 / from.width() as f32,
                half_h as f32 / from.height() as f32,
            ),
            None,
        );
        halved = Some(half);
    }
    let from = halved.as_ref().unwrap_or(picture);
    let mut canvas = Pixmap::new(side, side).ok_or(PictureError::TooLarge)?;
    let (sx, sy) = (
        drawn_w as f32 / from.width() as f32,
        drawn_h as f32 / from.height() as f32,
    );
    let same = from.width() == drawn_w && from.height() == drawn_h;
    canvas.draw_pixmap(
        0,
        0,
        from.as_ref(),
        &PixmapPaint {
            quality: if same {
                FilterQuality::Nearest
            } else {
                FilterQuality::Bicubic
            },
            ..PixmapPaint::default()
        },
        Transform::from_row(
            sx,
            0.0,
            0.0,
            sy,
            ((side - drawn_w) / 2) as f32,
            ((side - drawn_h) / 2) as f32,
        ),
        None,
    );
    Ok(canvas)
}

/// The sides a picture's header says it has, each 1 to `most`.
fn sides(bytes: &[u8], most: u32) -> Result<(u32, u32), PictureError> {
    let (w, h) = crate::icons::size_of(bytes).ok_or(PictureError::NotAPicture)?;
    if w == 0 || h == 0 {
        return Err(PictureError::NotAPicture);
    }
    if w > most || h > most {
        return Err(PictureError::TooLarge);
    }
    Ok((w, h))
}

/// How usvg reads an SVG here: nothing deeper than `MOST_DEPTH`.
fn options() -> usvg::Options {
    usvg::Options {
        max_depth: MOST_DEPTH,
        ..usvg::Options::default()
    }
}

/// What an SVG's `<image>` may show: a PNG, JPEG, GIF, or WebP from a
/// `data:` address, at most `most` pixels a side by its header. Every other
/// address (a website's, a file's) is refused, and so is an SVG inside an
/// SVG. Nothing is fetched or read.
fn resolvers(most: u32) -> usvg::Resolvers<'static> {
    usvg::Resolvers {
        image_href: usvg::ImageHrefResolver {
            resolve_data: Box::new(move |_, data, _, _| embedded(data, most)),
            resolve_string: Box::new(|_, _, _| None),
        },
    }
}

fn embedded(data: Arc<Vec<u8>>, most: u32) -> Option<usvg::ImageKind> {
    sides(&data, most).ok()?;
    match kind_of(&data)? {
        Kind::Png => Some(usvg::ImageKind::PNG(data)),
        Kind::Jpeg => Some(usvg::ImageKind::JPEG(data)),
        Kind::Gif => Some(usvg::ImageKind::GIF(data)),
        Kind::Webp => Some(usvg::ImageKind::WEBP(data)),
        _ => None,
    }
}

/// An SVG, checked (`checked_svg`), then read by usvg.
fn svg_tree(bytes: &[u8]) -> Result<usvg::Tree, PictureError> {
    let text = std::str::from_utf8(bytes).map_err(|_| PictureError::NotAPicture)?;
    checked_svg(text)?;
    let tree = usvg::Tree::from_str(text, &options(), &resolvers(MOST_INNER_SIDE))
        .map_err(|_| PictureError::NotAPicture)?;
    // At the largest size it's drawn.
    let scale = SIDES[0] as f32 / tree.size().width().max(tree.size().height());
    let scale = Transform::from_scale(scale, scale);
    if !patterns_fit(tree.root(), scale, MOST_PATTERN_PIXELS) {
        return Err(PictureError::TooLarge);
    }
    Ok(tree)
}

/// Whether an SVG is small enough to draw: at most `MOST_ELEMENTS`
/// elements, and no more than its limits once everything an element names
/// is counted as what it repeats (`drawn::check`).
fn checked_svg(text: &str) -> Result<(), PictureError> {
    // The XML reader expands an entity as often as it's named, with no limit
    // of its own: none at all, then. A DOCTYPE without any is read as before.
    if text.contains("<!ENTITY") {
        return Err(PictureError::TooLarge);
    }
    let document = roxmltree::Document::parse_with_options(
        text,
        roxmltree::ParsingOptions {
            allow_dtd: true,
            nodes_limit: MOST_NODES,
            entity_resolver: None,
        },
    )
    .map_err(|_| PictureError::NotAPicture)?;
    let root = document.root_element();
    if root.tag_name().name() != "svg" {
        return Err(PictureError::NotAPicture);
    }
    if root.descendants().filter(|n| n.is_element()).count() > MOST_ELEMENTS {
        return Err(PictureError::TooLarge);
    }
    drawn::check(root)
}

/// Whether the patterns `group` is painted with are small enough: resvg
/// draws each on a bitmap of its own, as large as the pattern says, while
/// those it's inside wait. `left` is how many pixels they may still take.
fn patterns_fit(group: &usvg::Group, scale: Transform, left: u64) -> bool {
    group.children().iter().all(|node| match node {
        usvg::Node::Group(inner) => {
            let scale = scale.pre_concat(inner.transform());
            let mut fit = patterns_fit(inner, scale, left);
            // Its masks, and what its filters show.
            node.subroots(|root| fit = fit && patterns_fit(root, scale, left));
            fit
        }
        usvg::Node::Path(path) => {
            let fill = path.fill().map(|fill| fill.paint());
            let stroke = path.stroke().map(|stroke| stroke.paint());
            fill.into_iter().chain(stroke).all(|paint| {
                let usvg::Paint::Pattern(pattern) = paint else {
                    return true;
                };
                let (sx, sy) = scale.pre_concat(pattern.transform()).get_scale();
                let rect = pattern.rect();
                let (w, h) = ((rect.width() * sx).round(), (rect.height() * sy).round());
                match left.checked_sub((w as u64).saturating_mul(h as u64)) {
                    Some(left) => patterns_fit(pattern.root(), Transform::from_scale(sx, sy), left),
                    None => false,
                }
            })
        }
        _ => true,
    })
}

/// A PNG, JPEG, GIF, or WebP, decoded by resvg's own decoders: as an SVG
/// that shows it at its own size, from a `data:` address, drawn pixel for
/// pixel. One that doesn't decode draws nothing, which counts as not a
/// picture.
fn decoded(bytes: &[u8], kind: Kind, most: u32) -> Result<Pixmap, PictureError> {
    let (w, h) = sides(bytes, most)?;
    let mime = match kind {
        Kind::Png => "image/png",
        Kind::Jpeg => "image/jpeg",
        Kind::Gif => "image/gif",
        Kind::Webp => "image/webp",
        _ => return Err(PictureError::NotAPicture),
    };
    let svg = format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{w}\" height=\"{h}\" viewBox=\"0 0 {w} {h}\">\
         <image width=\"{w}\" height=\"{h}\" preserveAspectRatio=\"none\" image-rendering=\"optimizeSpeed\" \
         href=\"data:{mime};base64,{}\"/></svg>",
        STANDARD.encode(bytes)
    );
    let tree = usvg::Tree::from_str(&svg, &options(), &resolvers(most))
        .map_err(|_| PictureError::NotAPicture)?;
    let mut pixmap = Pixmap::new(w, h).ok_or(PictureError::TooLarge)?;
    resvg::render(&tree, Transform::default(), &mut pixmap.as_mut());
    if pixmap.pixels().iter().all(|p| p.alpha() == 0) {
        return Err(PictureError::NotAPicture);
    }
    Ok(pixmap)
}

fn le16(b: &[u8], at: usize) -> Option<u32> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?) as u32)
}

fn le32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn le_i32(b: &[u8], at: usize) -> Option<i32> {
    Some(i32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// An ICO's (or CUR's) best image: the smallest at least 64 pixels a side,
/// or else the largest, each a PNG or a bitmap. One that doesn't decode is
/// passed over for the next best.
fn ico(bytes: &[u8], most: u32) -> Result<Pixmap, PictureError> {
    let count = le16(bytes, 4).ok_or(PictureError::NotAPicture)? as usize;
    let mut images: Vec<(u32, &[u8])> = Vec::new();
    for i in 0..count.min(MOST_ICO_IMAGES) {
        let entry = 6 + 16 * i;
        let side = |at: usize| bytes.get(at).map(|&v| if v == 0 { 256 } else { v as u32 });
        let (Some(w), Some(h), Some(size), Some(offset)) = (
            side(entry),
            side(entry + 1),
            le32(bytes, entry + 8),
            le32(bytes, entry + 12),
        ) else {
            break;
        };
        let (size, offset) = (size as usize, offset as usize);
        if let Some(image) = offset
            .checked_add(size)
            .and_then(|end| bytes.get(offset..end))
        {
            images.push((w.max(h), image));
        }
    }
    // The smallest at least 64 first, then the rest largest first.
    images.sort_by_key(|(side, _)| {
        if *side >= 64 {
            (0, *side as i64)
        } else {
            (1, -(*side as i64))
        }
    });
    let mut why = PictureError::NotAPicture;
    for (_, image) in images {
        let read = if image.starts_with(PNG_SIGNATURE) {
            decoded(image, Kind::Png, most)
        } else {
            match le32(image, 0) {
                Some(header) => dib(image, None, header as usize, true, most),
                None => Err(PictureError::NotAPicture),
            }
        };
        match read {
            Ok(pixmap) => return Ok(pixmap),
            Err(PictureError::TooLarge) => why = PictureError::TooLarge,
            Err(PictureError::NotAPicture) => {}
        }
    }
    Err(why)
}

/// A BMP file: its file header (14 bytes, with where its pixels start),
/// then a bitmap.
fn bmp(bytes: &[u8], most: u32) -> Result<Pixmap, PictureError> {
    let pixels = le32(bytes, 10).ok_or(PictureError::NotAPicture)? as usize;
    let bitmap = bytes.get(14..).ok_or(PictureError::NotAPicture)?;
    let header = le32(bitmap, 0).ok_or(PictureError::NotAPicture)? as usize;
    let pixels = pixels.checked_sub(14).ok_or(PictureError::NotAPicture)?;
    dib(bitmap, Some(pixels), header, false, most)
}

/// A bitmap (BITMAPINFOHEADER or later): 1, 4, 8, 24, or 32 bits a pixel,
/// uncompressed (or 32 bits with the usual masks). In an ICO its height
/// counts its mask too, which follows its pixels: a bit for each pixel, set
/// where it's transparent. `pixels`: where its pixels start, which a BMP
/// file says; in an ICO they follow the colors.
fn dib(
    bytes: &[u8],
    pixels: Option<usize>,
    header: usize,
    in_ico: bool,
    most: u32,
) -> Result<Pixmap, PictureError> {
    use PictureError::{NotAPicture, TooLarge};
    if header < 40 {
        return Err(NotAPicture);
    }
    let width = le_i32(bytes, 4).ok_or(NotAPicture)?;
    let height = le_i32(bytes, 8).ok_or(NotAPicture)?;
    let bits = le16(bytes, 14).ok_or(NotAPicture)?;
    let compression = le32(bytes, 16).ok_or(NotAPicture)?;
    let colors_used = le32(bytes, 32).ok_or(NotAPicture)?;
    if width <= 0 || height == 0 || (in_ico && height < 0) {
        return Err(NotAPicture);
    }
    let w = width.unsigned_abs();
    let top_down = height < 0;
    let h = if in_ico {
        height.unsigned_abs() / 2
    } else {
        height.unsigned_abs()
    };
    if h == 0 {
        return Err(NotAPicture);
    }
    if w > most || h > most {
        return Err(TooLarge);
    }
    match (bits, compression) {
        (1 | 4 | 8 | 24 | 32, 0) | (32, 3) => {}
        _ => return Err(NotAPicture),
    }
    // Three masks after the header, for 32 bits with masks in a 40-byte one.
    let masks = if compression == 3 && header == 40 {
        12
    } else {
        0
    };
    let palette_at = header.checked_add(masks).ok_or(NotAPicture)?;
    let palette_len: usize = if bits <= 8 {
        let most_colors = 1u32 << bits;
        let colors = if colors_used == 0 || colors_used > most_colors {
            most_colors
        } else {
            colors_used
        };
        colors as usize
    } else {
        0
    };
    let palette_end = palette_at.checked_add(palette_len * 4).ok_or(NotAPicture)?;
    let palette = bytes.get(palette_at..palette_end).ok_or(NotAPicture)?;
    let pixels_at = pixels.unwrap_or(palette_end);
    let (w, h) = (w as usize, h as usize);
    let stride = (w * bits as usize).div_ceil(32) * 4;
    let mask_stride = w.div_ceil(32) * 4;
    let rows = bytes
        .get(pixels_at..pixels_at.checked_add(stride * h).ok_or(NotAPicture)?)
        .ok_or(NotAPicture)?;
    let mask = if in_ico {
        let at = pixels_at + stride * h;
        bytes.get(at..at + mask_stride * h)
    } else {
        None
    };
    let mut rgba = vec![0u8; w * h * 4];
    for y in 0..h {
        let row_at = if top_down { y } else { h - 1 - y };
        let row = &rows[row_at * stride..row_at * stride + stride];
        for x in 0..w {
            let (b, g, r, a) = match bits {
                32 => (row[x * 4], row[x * 4 + 1], row[x * 4 + 2], row[x * 4 + 3]),
                24 => (row[x * 3], row[x * 3 + 1], row[x * 3 + 2], 255),
                _ => {
                    let index = match bits {
                        8 => row[x] as usize,
                        4 => {
                            let shift = if x % 2 == 0 { 4 } else { 0 };
                            ((row[x / 2] >> shift) & 0x0F) as usize
                        }
                        _ => ((row[x / 8] >> (7 - x % 8)) & 1) as usize,
                    };
                    match palette.get(index * 4..index * 4 + 3) {
                        Some(c) => (c[0], c[1], c[2], 255),
                        None => (0, 0, 0, 255),
                    }
                }
            };
            let at = (y * w + x) * 4;
            rgba[at..at + 4].copy_from_slice(&[r, g, b, a]);
        }
    }
    // A 32-bit bitmap whose alpha is all 0 has none: its mask (in an ICO)
    // says what's transparent, and otherwise every pixel is opaque.
    let has_alpha = bits == 32 && rgba.chunks(4).any(|p| p[3] != 0);
    if !has_alpha {
        for y in 0..h {
            let row_at = if top_down { y } else { h - 1 - y };
            for x in 0..w {
                let clear = mask.is_some_and(|mask| {
                    (mask[row_at * mask_stride + x / 8] >> (7 - x % 8)) & 1 == 1
                });
                rgba[(y * w + x) * 4 + 3] = if clear { 0 } else { 255 };
            }
        }
    }
    // tiny-skia's pixels are premultiplied.
    for pixel in rgba.chunks_mut(4) {
        let a = pixel[3] as u16;
        for channel in &mut pixel[..3] {
            *channel = ((*channel as u16 * a + 127) / 255) as u8;
        }
    }
    let size = IntSize::from_wh(w as u32, h as u32).ok_or(NotAPicture)?;
    Pixmap::from_vec(rgba, size).ok_or(NotAPicture)
}

#[cfg(test)]
mod tests;
