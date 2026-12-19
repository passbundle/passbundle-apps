//! The file's JSON, as it's written. Once a parser has read a number, `4`,
//! `4.0`, and `4e0` are the same one, and a field given twice is there once.
//! So this takes each value's own text (serde_json's raw values), which has
//! been checked to be JSON and nothing more. Nothing is collected, however
//! many fields or elements there are: each goes to the caller as it's read.

use std::borrow::Cow;
use std::fmt;

use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::Deserialize;
use serde_json::value::RawValue;
use zeroize::Zeroizing;

use super::MOST_NUMBER;

/// How deep JSON nests at most: what serde_json, which reads the items,
/// takes before it refuses.
pub(super) const MOST_NESTED: usize = 127;

/// Each field of the JSON object that's all of `text`, in order: its name,
/// and its value's own text. `false` from `field` stops. Answers whether
/// `text` is one JSON object, with nothing but whitespace around it, and
/// `field` never stopped.
pub(crate) fn each_field<'a>(text: &'a str, field: impl FnMut(&str, &'a str) -> bool) -> bool {
    /// Only copied if it's escaped.
    #[derive(Deserialize)]
    struct Name<'a>(#[serde(borrow)] Cow<'a, str>);
    struct Fields<F>(F);
    impl<'a, F: FnMut(&str, &'a str) -> bool> Visitor<'a> for Fields<F> {
        type Value = ();

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("an object")
        }

        fn visit_map<A: MapAccess<'a>>(mut self, mut map: A) -> Result<(), A::Error> {
            while let Some((name, value)) = map.next_entry::<Name<'a>, &'a RawValue>()? {
                if !(self.0)(&name.0, value.get()) {
                    return Err(de::Error::custom("stopped"));
                }
            }
            Ok(())
        }
    }
    let mut json = serde_json::Deserializer::from_str(text);
    json.deserialize_map(Fields(field)).is_ok() && json.end().is_ok()
}

/// As `each_field`, for each element of a JSON array.
pub(crate) fn each_element<'a>(text: &'a str, element: impl FnMut(&'a str) -> bool) -> bool {
    struct Elements<F>(F);
    impl<'a, F: FnMut(&'a str) -> bool> Visitor<'a> for Elements<F> {
        type Value = ();

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("an array")
        }

        fn visit_seq<A: SeqAccess<'a>>(mut self, mut array: A) -> Result<(), A::Error> {
            while let Some(value) = array.next_element::<&'a RawValue>()? {
                if !(self.0)(value.get()) {
                    return Err(de::Error::custom("stopped"));
                }
            }
            Ok(())
        }
    }
    let mut json = serde_json::Deserializer::from_str(text);
    json.deserialize_seq(Elements(element)).is_ok() && json.end().is_ok()
}

/// A number written the one way it may be: digits only, no leading zero (0
/// itself is `0`), and at most 2^53 - 1. Read into 64 bits.
pub(super) fn number(text: &str) -> Option<u64> {
    let plain = match text.as_bytes() {
        [b'0'] => true,
        [b'1'..=b'9', rest @ ..] => rest.iter().all(u8::is_ascii_digit),
        _ => false,
    };
    // Parsing refuses what 64 bits don't hold; it never wraps.
    text.parse()
        .ok()
        .filter(|number| plain && *number <= MOST_NUMBER)
}

/// What a JSON string says, from its own text. None if it isn't a string,
/// or isn't one Rust can hold (half a surrogate pair, escaped).
pub(super) fn string(text: &str) -> Option<String> {
    serde_json::from_str(text).ok()
}

/// Whether JSON nests deeper than `most`. `text` has been checked to be
/// JSON, so a bracket outside a string always opens or closes something.
pub(super) fn nests_deeper(text: &str, most: usize) -> bool {
    let mut depth = 0usize;
    let mut rest = text;
    loop {
        let (outside, after) = rest.split_once('"').unwrap_or((rest, ""));
        for byte in outside.bytes() {
            match byte {
                b'[' | b'{' if depth == most => return true,
                b'[' | b'{' => depth += 1,
                b']' | b'}' => depth = depth.saturating_sub(1),
                _ => {}
            }
        }
        if after.is_empty() {
            return false;
        }
        rest = after.split_at(string_length(after)).1;
    }
}

/// How long the rest of a string is, from just after its opening quote and
/// with its closing one: up to the first quote that isn't escaped, which is
/// one after an even number of backslashes. All of `rest` if there isn't
/// one, which in JSON there always is.
fn string_length(rest: &str) -> usize {
    let mut length = 0;
    while let Some((inside, _)) = rest.split_at(length).1.split_once('"') {
        let backslashes = inside.bytes().rev().take_while(|b| *b == b'\\').count();
        length += inside.len() + 1;
        if backslashes % 2 == 0 {
            return length;
        }
    }
    rest.len()
}

/// `text` with each of its strings `change` gives another for replaced by
/// it, and every other byte as it was: the order of the fields, how each
/// number is written, whitespace, and what's given twice. `change` gets what
/// each string says, names included, and gives what goes between the quotes,
/// which it must not need to escape. `text` has been checked to be JSON.
/// `room` is an empty string to write into.
pub(super) fn replace_strings<E>(
    text: &str,
    mut room: Zeroizing<String>,
    mut change: impl FnMut(&str) -> Result<Option<String>, E>,
) -> Result<Zeroizing<String>, E> {
    let mut rest = text;
    while let Some(quote) = rest.find('"') {
        let (before, quoted) = rest.split_at(quote);
        room.push_str(before);
        // The opening quote, then the rest of the string.
        let length = 1 + string_length(quoted.split_at(1).1);
        let (quoted, after) = quoted.split_at(length);
        let unescaped;
        let says = if quoted.contains('\\') {
            unescaped = string(quoted).map(Zeroizing::new);
            unescaped.as_ref().map(|says| says.as_str())
        } else {
            quoted.strip_prefix('"').and_then(|s| s.strip_suffix('"'))
        };
        match says.map(&mut change).transpose()?.flatten() {
            Some(new) => {
                room.push('"');
                room.push_str(&new);
                room.push('"');
            }
            None => room.push_str(quoted),
        }
        rest = after;
    }
    room.push_str(rest);
    Ok(room)
}
