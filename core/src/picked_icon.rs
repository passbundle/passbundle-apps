//! An icon the person picks for a login (the meta repo's DESIGN.md, "Website
//! icons for a local vault, and icons people pick (D44)"): one of the
//! folder icons' symbols with one of their tones, or a small PNG of their
//! own. It's kept in the login itself, in a hidden custom field named
//! `keykeeper.icon`, so it goes wherever the login goes: every device, the
//! web vault, the extension, exports, and a local vault moved into an
//! account. What's in the field is JSON, written in exactly one form:
//!
//! ```text
//! {"v":1,"symbol":"bank","tone":"emerald"}
//! {"v":1,"png":"iVBORw0KGgo..."}
//! ```
//!
//! The PNG is at most `MOST_PNG` bytes and 64 pixels a side, so the field's
//! encrypted value stays under upstream's limit of 5,000 characters (see
//! `MOST_PNG`). A reader takes `v` 1 and ignores members it doesn't know;
//! anything else isn't a picked icon, and stays in the item as it is.

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};

/// The field's name. Our own data, so the apps never show or edit it as a
/// custom field (vault.rs, `RESERVED_FIELD_PREFIX`).
pub const FIELD: &str = "keykeeper.icon";

/// The most a picked PNG may be, in bytes. Upstream refuses an encrypted
/// field value over 5,000 characters: a type 2 string is 72 characters
/// (`2.`, the IV's 24, two `|`, and the MAC's 44) and its ciphertext's
/// base64, and AES-CBC always pads to the next 16 bytes, so 3,695 bytes of
/// value fit. 2,700 bytes of PNG are 3,600 characters of base64, 3,616 with
/// the JSON around them, which encrypt to 3,632 bytes and 4,916 characters.
pub const MOST_PNG: usize = 2_700;

/// The most an encrypted field value may be, as upstream counts it.
pub const MOST_ENCRYPTED: usize = 5_000;

/// The most a side of a picked PNG may be, in pixels.
pub const MOST_SIDE: u32 = 64;

/// A login's picked icon.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PickedIcon {
    /// One of the folder icons' symbols, in one of their tones, by name.
    Symbol { symbol: String, tone: String },
    /// A PNG of the person's own, as the core drew it again.
    Picture { png: Vec<u8> },
}

/// Short, plain names only, as a folder's look has them (places.rs).
fn plain_name(name: &str) -> bool {
    let mut chars = name.chars();
    name.len() <= 32
        && chars.next().is_some_and(|c| c.is_ascii_lowercase())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// Whether `png` is a picture a picked icon may hold: a PNG of at most
/// `MOST_PNG` bytes whose header says 1 to `MOST_SIDE` pixels a side.
pub fn png_fits(png: &[u8]) -> bool {
    png.len() <= MOST_PNG
        && png.starts_with(b"\x89PNG\r\n\x1a\n")
        && crate::icons::size_of(png)
            .is_some_and(|(w, h)| (1..=MOST_SIDE).contains(&w) && (1..=MOST_SIDE).contains(&h))
}

impl PickedIcon {
    /// A field's value read as a picked icon, or None for anything that
    /// isn't one (which stays in the item, and the login shows what it would
    /// without one).
    pub fn parse(text: &str) -> Option<PickedIcon> {
        let value: Value = serde_json::from_str(text).ok()?;
        if value["v"].as_u64() != Some(1) {
            return None;
        }
        if let (Some(symbol), Some(tone)) = (value["symbol"].as_str(), value["tone"].as_str()) {
            return (plain_name(symbol) && plain_name(tone)).then(|| PickedIcon::Symbol {
                symbol: symbol.to_owned(),
                tone: tone.to_owned(),
            });
        }
        let encoded = value["png"].as_str()?;
        // A little more than the most a PNG may be: decoding nothing larger.
        if encoded.len() > MOST_PNG.div_ceil(3) * 4 {
            return None;
        }
        let png = STANDARD.decode(encoded).ok()?;
        png_fits(&png).then_some(PickedIcon::Picture { png })
    }

    /// What the field holds, in exactly the form it's written in.
    pub fn text(&self) -> String {
        match self {
            PickedIcon::Symbol { symbol, tone } => format!(
                "{{\"v\":1,\"symbol\":{},\"tone\":{}}}",
                Value::from(symbol.as_str()),
                Value::from(tone.as_str())
            ),
            PickedIcon::Picture { png } => {
                format!("{{\"v\":1,\"png\":\"{}\"}}", STANDARD.encode(png))
            }
        }
    }

    /// What the screens are given: `{symbol, tone}` or `{png}` (base64).
    pub fn view(&self) -> Value {
        match self {
            PickedIcon::Symbol { symbol, tone } => json!({ "symbol": symbol, "tone": tone }),
            PickedIcon::Picture { png } => json!({ "png": STANDARD.encode(png) }),
        }
    }

    /// One the editor sends (`{symbol, tone}` or `{png}`), checked as a
    /// reader checks the field; None for anything else.
    pub fn from_view(view: &Value) -> Option<PickedIcon> {
        if let (Some(symbol), Some(tone)) = (view["symbol"].as_str(), view["tone"].as_str()) {
            return (plain_name(symbol) && plain_name(tone)).then(|| PickedIcon::Symbol {
                symbol: symbol.to_owned(),
                tone: tone.to_owned(),
            });
        }
        let png = STANDARD.decode(view["png"].as_str()?).ok()?;
        png_fits(&png).then_some(PickedIcon::Picture { png })
    }

    /// An item's picked icon: its first field by that name, when that one
    /// is one. Only a login's counts.
    pub fn of(item: &crate::vault::Item) -> Option<PickedIcon> {
        if item.kind != crate::vault::ItemKind::Login {
            return None;
        }
        let field = item.fields.iter().find(|f| f.name == FIELD)?;
        PickedIcon::parse(field.value.as_str())
    }
}

/// The length of a type 2 string of `plain` bytes: `2.`, the IV's base64,
/// `|`, the ciphertext's, `|`, and the MAC's.
pub fn encrypted_length(plain: usize) -> usize {
    let ciphertext = (plain / 16 + 1) * 16;
    2 + 24 + 1 + ciphertext.div_ceil(3) * 4 + 1 + 44
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A PNG's signature and header, saying `w` by `h`, and filler to make
    /// it `len` bytes: what's checked here is what a reader checks.
    fn png(w: u32, h: u32, len: usize) -> Vec<u8> {
        let mut png = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR".to_vec();
        png.extend_from_slice(&w.to_be_bytes());
        png.extend_from_slice(&h.to_be_bytes());
        png.extend_from_slice(&[8, 6, 0, 0, 0]);
        png.resize(len.max(png.len()), 0);
        png
    }

    #[test]
    fn a_symbol_reads_and_writes_in_one_form() {
        let icon = PickedIcon::parse(r#"{ "tone": "emerald", "symbol": "bank", "v": 1 }"#).unwrap();
        assert_eq!(
            icon,
            PickedIcon::Symbol {
                symbol: "bank".into(),
                tone: "emerald".into()
            }
        );
        assert_eq!(icon.text(), r#"{"v":1,"symbol":"bank","tone":"emerald"}"#);
        assert_eq!(PickedIcon::parse(&icon.text()), Some(icon.clone()));
        assert_eq!(icon.view(), json!({ "symbol": "bank", "tone": "emerald" }));
        assert_eq!(PickedIcon::from_view(&icon.view()), Some(icon));
        // A newer app's name is still a name: it shows as the key glyph.
        assert!(PickedIcon::parse(r#"{"v":1,"symbol":"rocket-2","tone":"teal"}"#).is_some());
    }

    #[test]
    fn a_picture_reads_and_writes_in_one_form() {
        let bytes = png(64, 64, 900);
        let text = format!(r#"{{"v":1,"png":"{}"}}"#, STANDARD.encode(&bytes));
        let icon = PickedIcon::parse(&text).unwrap();
        assert_eq!(icon, PickedIcon::Picture { png: bytes.clone() });
        assert_eq!(icon.text(), text);
        assert_eq!(PickedIcon::from_view(&icon.view()), Some(icon));
    }

    #[test]
    fn anything_else_is_no_picked_icon() {
        for text in [
            "",
            "bank",
            "{}",
            r#"{"symbol":"bank","tone":"emerald"}"#,
            r#"{"v":2,"symbol":"bank","tone":"emerald"}"#,
            r#"{"v":1.5,"symbol":"bank","tone":"emerald"}"#,
            r#"{"v":"1","symbol":"bank","tone":"emerald"}"#,
            r#"{"v":1,"symbol":"Bank","tone":"emerald"}"#,
            r#"{"v":1,"symbol":"bank","tone":""}"#,
            r#"{"v":1,"symbol":"bank"}"#,
            r#"{"v":1,"symbol":"a-very-long-name-that-goes-past-32","tone":"gold"}"#,
            r#"{"v":1,"symbol":"<svg>","tone":"gold"}"#,
            r#"{"v":1,"png":"not base64!"}"#,
            r#"{"v":1,"png":""}"#,
            r#"{"v":1,"png":"R0lGODlhAQABAAAAACw="}"#,
        ] {
            assert_eq!(PickedIcon::parse(text), None, "{text}");
        }
        // Too large, by bytes or by sides.
        for bytes in [png(64, 64, MOST_PNG + 1), png(65, 64, 100), png(64, 0, 100)] {
            let text = format!(r#"{{"v":1,"png":"{}"}}"#, STANDARD.encode(&bytes));
            assert_eq!(PickedIcon::parse(&text), None);
            assert!(!png_fits(&bytes));
        }
        assert!(png_fits(&png(64, 64, MOST_PNG)));
        assert!(png_fits(&png(1, 1, 40)));
    }

    #[test]
    fn the_largest_picture_fits_upstreams_limit_once_encrypted() {
        let largest = PickedIcon::Picture {
            png: png(64, 64, MOST_PNG),
        };
        let text = largest.text();
        assert_eq!(text.len(), 3_616);
        assert_eq!(encrypted_length(text.len()), 4_916);
        assert!(encrypted_length(text.len()) <= MOST_ENCRYPTED);
        // And what the arithmetic says, with the core's own encryption.
        let key = crate::crypto::SymmetricKey::from_bytes(&[7; 64]).unwrap();
        let encrypted = key.encrypt_str(&text).to_string();
        assert_eq!(encrypted.len(), encrypted_length(text.len()));
        // The most a value may be, and one byte more.
        assert_eq!(encrypted_length(3_695), MOST_ENCRYPTED);
        assert!(encrypted_length(3_696) > MOST_ENCRYPTED);
    }
}
