//! The recovery code (DESIGN.md in the meta repo, "Getting back into a
//! personal account", "The recovery code (D47.1)"): a second key to the vault,
//! on paper. Twelve words from EFF's long list (7,776 words, 155 bits), made on
//! the device from the OS's random source. HKDF-SHA256 of the words gives a
//! 32-byte proof, which the device sends to show it has the code and the server
//! keeps only as its SHA-256, and a 64-byte wrap key, which never leaves the
//! device and wraps the user key as a type 2 string the server keeps and can't
//! open.
//!
//! Pinned by docs/vectors/recovery-code-v1.json in the meta repo, copied into
//! tests/vectors/recovery-code-v1.json.

use std::collections::HashSet;
use std::fmt;
use std::sync::OnceLock;

use base64::{engine::general_purpose::STANDARD, Engine};
use hkdf::Hkdf;
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::{EncString, SymmetricKey};
use crate::error::{Error, Result};

/// How many words a recovery code has.
pub const WORD_COUNT: usize = 12;

/// EFF's long list has 7,776 words.
const LIST_SIZE: usize = 7_776;

/// The largest multiple of 7,776 below 65,536 (7,776 times 8): a 2-byte value
/// at or above it is dropped, so every word is equally likely.
pub const LIMIT: u16 = 62_208;

/// HKDF-Extract's salt; the input keying material is the code's canonical text.
pub const SALT: &str = "passbundle recovery code v1";

/// HKDF-Expand's info for the 32-byte proof.
pub const PROOF_INFO: &str = "proof";

/// HKDF-Expand's info for the 64-byte wrap key.
pub const WRAP_INFO: &str = "wrap";

/// What the screens say when a recovery code's wrap doesn't open to the user key.
pub const DIDNT_OPEN: &str = "Your recovery code didn't open your vault.";

const PROOF_BYTES: usize = 32;
const WRAP_KEY_BYTES: usize = 64;
const IV_BYTES: usize = 16;
const MAC_BYTES: usize = 32;
/// A 64-byte key under AES-256-CBC with PKCS#7 padding.
const WRAP_CIPHERTEXT_BYTES: usize = 80;

/// Picks 12 words from EFF's long list using the OS's random source.
pub fn new_words() -> Vec<&'static str> {
    new_words_from(&mut |bytes| OsRng.fill_bytes(bytes))
}

/// Picks 12 words from a given byte source: each 2 bytes, read big-endian,
/// below 62,208 picks the word at the remainder by 7,776; anything at or above
/// 62,208 is dropped and the next 2 bytes are read.
pub(crate) fn new_words_from(random: &mut dyn FnMut(&mut [u8])) -> Vec<&'static str> {
    let list = crate::generator::words();
    debug_assert_eq!(list.len(), LIST_SIZE);
    let mut out = Vec::with_capacity(WORD_COUNT);
    let mut buf = [0u8; WORD_COUNT * 2];
    while out.len() < WORD_COUNT {
        let asked = 2 * (WORD_COUNT - out.len());
        random(&mut buf[..asked]);
        for &pair in buf[..asked].as_chunks::<2>().0 {
            let value = u16::from_be_bytes(pair);
            if value < LIMIT {
                out.push(list[usize::from(value) % LIST_SIZE]);
            }
        }
    }
    buf.zeroize();
    out
}

/// Why a typed recovery code isn't taken; only the first problem in the
/// design's order is reported.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// A character outside ASCII (U+0000..=U+007F).
    Character,
    /// A 32-character base32 two-step login recovery code was typed here.
    TwoStepCode,
    /// A word at `position` (counting from 1) isn't on EFF's long list.
    Word { position: usize },
    /// Every word is on the list, and there are `count` instead of 12.
    Count { count: usize },
}

impl Refusal {
    /// What the screen says under the recovery code field.
    pub fn message(&self) -> String {
        match *self {
            Refusal::Character => "That has a character a recovery code doesn't.".to_owned(),
            Refusal::TwoStepCode => {
                "That's a two-step recovery code. This field takes your 12-word recovery code."
                    .to_owned()
            }
            Refusal::Word { position } => {
                format!("Word {position} isn't one of the recovery code's words. Check it.")
            }
            Refusal::Count { count } => {
                format!("A recovery code has {WORD_COUNT} words. That's {count}.")
            }
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message())
    }
}

fn on_word_list(word: &str) -> bool {
    static WORD_SET: OnceLock<HashSet<&'static str>> = OnceLock::new();
    WORD_SET
        .get_or_init(|| crate::generator::words().iter().copied().collect())
        .contains(word)
}

/// Whether typed text is a two-step recovery code: with every space (U+0020),
/// tab (U+0009), line feed (U+000A), carriage return (U+000D), and hyphen
/// taken out, exactly 32 characters of A-Z, a-z, or 2-7.
pub fn is_two_step_recovery_code(typed: &str) -> bool {
    let mut count = 0usize;
    for b in typed.bytes() {
        match b {
            b' ' | b'\t' | b'\n' | b'\r' | b'-' => {}
            b'A'..=b'Z' | b'a'..=b'z' | b'2'..=b'7' => {
                count += 1;
                if count > 32 {
                    return false;
                }
            }
            _ => return false,
        }
    }
    count == 32
}

/// Reads back a typed recovery code in the design's order: any character
/// outside ASCII (U+0000..=U+007F) is refused; a two-step recovery code is
/// recognized; A to Z are lowercased, and a word is a run of a to z and
/// hyphens while every other ASCII character separates words; each word must
/// be on EFF's long list, checked before the count; and there must be 12.
/// Returns the canonical text: the 12 words joined by single spaces.
pub fn read(typed: &str) -> std::result::Result<String, Refusal> {
    if !typed.is_ascii() {
        return Err(Refusal::Character);
    }
    if is_two_step_recovery_code(typed) {
        return Err(Refusal::TwoStepCode);
    }
    let lowered = Zeroizing::new(typed.to_ascii_lowercase());
    let words: Vec<&str> = lowered
        .split(|c: char| !(c.is_ascii_lowercase() || c == '-'))
        .filter(|word| !word.is_empty())
        .collect();
    for (i, word) in words.iter().enumerate() {
        if !on_word_list(word) {
            return Err(Refusal::Word { position: i + 1 });
        }
    }
    if words.len() != WORD_COUNT {
        return Err(Refusal::Count { count: words.len() });
    }
    Ok(words.join(" "))
}

/// What a recovery code's canonical text derives to.
#[derive(Clone, PartialEq, Eq)]
pub struct Secrets {
    /// What the device sends, in standard base64, to show it has the code.
    pub proof: Zeroizing<[u8; 32]>,
    /// The key that wraps the user key as a type 2 string; never sent.
    pub wrap_key: SymmetricKey,
}

impl fmt::Debug for Secrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secrets(..)")
    }
}

/// Derives the 32-byte proof and 64-byte wrap key from a recovery code's
/// canonical text using HKDF-SHA256. Refuses text that `read` doesn't give
/// back unchanged.
pub fn secrets(canonical: &str) -> Result<Secrets> {
    match read(canonical).map(Zeroizing::new) {
        Ok(read_back) if read_back.as_str() == canonical => {}
        _ => return Err(Error::Refused("that isn't a recovery code's text")),
    }
    let (mut prk, hkdf) = Hkdf::<Sha256>::extract(Some(SALT.as_bytes()), canonical.as_bytes());
    let mut proof = Zeroizing::new([0u8; PROOF_BYTES]);
    hkdf.expand(PROOF_INFO.as_bytes(), &mut *proof)
        .expect("32 bytes is a valid HKDF length");
    let mut wrap_bytes = Zeroizing::new([0u8; WRAP_KEY_BYTES]);
    hkdf.expand(WRAP_INFO.as_bytes(), &mut *wrap_bytes)
        .expect("64 bytes is a valid HKDF length");
    prk.zeroize();
    let wrap_key = SymmetricKey::from_bytes(&*wrap_bytes)?;
    Ok(Secrets { proof, wrap_key })
}

/// Encodes a 32-byte proof in standard base64, as `keykeeperRecoveryProof`
/// carries it.
pub fn proof_text(proof: &[u8; 32]) -> String {
    STANDARD.encode(proof)
}

/// Hashes a 32-byte proof with SHA-256 and encodes the digest in standard
/// base64, as the server stores it.
pub fn proof_hash(proof: &[u8; 32]) -> String {
    STANDARD.encode(Sha256::digest(proof))
}

/// Strict standard base64: padded, no base64url, no whitespace, and no bits
/// set after the last byte, so every byte slice has one valid text.
pub(crate) fn decode_strict_base64(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(4) {
        return None;
    }
    let bytes = STANDARD.decode(text).ok()?;
    (STANDARD.encode(&bytes) == text).then_some(bytes)
}

/// Whether `value` has the form the server takes for a proof: strict standard
/// base64 of 32 bytes.
pub fn is_proof_form(value: &str) -> bool {
    decode_strict_base64(value)
        .map(Zeroizing::new)
        .is_some_and(|bytes| bytes.len() == PROOF_BYTES)
}

fn parse_wrap(wrap: &str) -> Option<EncString> {
    let rest = wrap.strip_prefix("2.")?;
    let mut parts = rest.split('|');
    let (Some(iv), Some(data), Some(mac), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return None;
    };
    let iv: [u8; IV_BYTES] = decode_strict_base64(iv)?.try_into().ok()?;
    let data = decode_strict_base64(data)?;
    if data.len() != WRAP_CIPHERTEXT_BYTES {
        return None;
    }
    let mac: [u8; MAC_BYTES] = decode_strict_base64(mac)?.try_into().ok()?;
    Some(EncString::Aes { iv, data, mac })
}

/// Whether `value` has the form the server takes for a recovery code wrap:
/// `2.<iv>|<data>|<mac>`, each strict standard base64 of a 16-byte IV, an
/// 80-byte ciphertext, and a 32-byte MAC.
pub fn is_wrap_form(value: &str) -> bool {
    parse_wrap(value).is_some()
}

/// Wraps the 64-byte user key under the wrap key with a random IV, as a type 2
/// string.
pub fn wrap_user_key(user_key: &SymmetricKey, wrap_key: &SymmetricKey) -> String {
    wrap_key.encrypt(&user_key.to_bytes()).to_string()
}

pub(crate) fn wrap_user_key_with_iv(
    user_key: &SymmetricKey,
    wrap_key: &SymmetricKey,
    iv: [u8; 16],
) -> String {
    wrap_key
        .encrypt_with_iv(&user_key.to_bytes(), iv)
        .to_string()
}

/// Where opening a recovery code wrap was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WrapRefusal {
    /// Not a recovery code wrap's form (`is_wrap_form`).
    Form,
    /// Its HMAC-SHA256 doesn't check under this wrap key, before any decryption.
    Mac,
    /// Its MAC checked, and it didn't open to a 64-byte symmetric key.
    Key,
}

/// Opens a recovery code wrap with the wrap key: checks its form first, then
/// its MAC in constant time before any decryption, then that the plaintext is
/// a 64-byte key.
pub fn open_wrap(
    wrap: &str,
    wrap_key: &SymmetricKey,
) -> std::result::Result<SymmetricKey, WrapRefusal> {
    let Some(enc) = parse_wrap(wrap) else {
        return Err(WrapRefusal::Form);
    };
    let plain = enc.decrypt(wrap_key).map_err(|err| match err {
        Error::Refused(_) => WrapRefusal::Mac,
        _ => WrapRefusal::Key,
    })?;
    SymmetricKey::from_bytes(&plain).map_err(|_| WrapRefusal::Key)
}

/// A newly made recovery code, checked on the device before anything is shown
/// or sent.
#[derive(Clone, PartialEq, Eq)]
pub struct NewCode {
    /// The 12 words, in order, for the sheet.
    pub words: Vec<&'static str>,
    /// The canonical text: the 12 words joined by single spaces.
    pub code: Zeroizing<String>,
    /// The proof's SHA-256, in standard base64.
    pub proof_hash: String,
    /// The user key wrapped under the code's wrap key: a type 2 string.
    pub wrap: String,
}

impl fmt::Debug for NewCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NewCode(..)")
    }
}

/// Makes a new recovery code for `user_key` from the OS's random source, and
/// checks it by reading its text back, deriving the proof and wrap key, and
/// opening its own wrap back to `user_key` before returning it.
pub fn make(user_key: &SymmetricKey) -> Result<NewCode> {
    make_from(user_key, &mut |bytes| OsRng.fill_bytes(bytes))
}

/// Said when a new code fails the device's own check: nothing is kept or sent.
const DIDNT_CHECK_OUT: &str =
    "the recovery code this device made didn't check out, so it wasn't kept. Try again";

/// `make` with a given byte source, for the tests: the words, then the IV.
pub(crate) fn make_from(
    user_key: &SymmetricKey,
    random: &mut dyn FnMut(&mut [u8]),
) -> Result<NewCode> {
    let words = new_words_from(random);
    let code = Zeroizing::new(words.join(" "));
    let read_back = Zeroizing::new(read(&code).map_err(|_| Error::Refused(DIDNT_CHECK_OUT))?);
    if *read_back != *code {
        return Err(Error::Refused(DIDNT_CHECK_OUT));
    }
    let mut iv = [0u8; IV_BYTES];
    random(&mut iv);
    let wrap = wrap_user_key_with_iv(user_key, &secrets(&code)?.wrap_key, iv);

    let typed = secrets(&read_back)?;
    let opened = open_wrap(&wrap, &typed.wrap_key).map_err(|_| Error::Refused(DIDNT_CHECK_OUT))?;
    if opened != *user_key {
        return Err(Error::Refused(DIDNT_CHECK_OUT));
    }
    Ok(NewCode {
        words,
        code,
        proof_hash: proof_hash(&typed.proof),
        wrap,
    })
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use super::*;

    fn vectors() -> Value {
        serde_json::from_str(include_str!("../tests/vectors/recovery-code-v1.json")).unwrap()
    }

    fn hex(value: &Value) -> Vec<u8> {
        let text = value.as_str().unwrap();
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn word_list_and_derivation_constants_match_the_vectors_and_every_word_reads_back() {
        let v = vectors();
        assert_eq!(v["wordList"]["words"], LIST_SIZE);
        assert_eq!(v["wordList"]["perCode"], WORD_COUNT);
        assert_eq!(v["wordList"]["limit"], u64::from(LIMIT));
        assert_eq!(usize::from(LIMIT), LIST_SIZE * 8);

        assert_eq!(v["derivation"]["salt"], SALT);
        assert_eq!(v["derivation"]["proofInfo"], PROOF_INFO);
        assert_eq!(v["derivation"]["proofBytes"], PROOF_BYTES);
        assert_eq!(v["derivation"]["wrapInfo"], WRAP_INFO);
        assert_eq!(v["derivation"]["wrapKeyBytes"], WRAP_KEY_BYTES);

        let list = crate::generator::words();
        assert_eq!(list.len(), LIST_SIZE);
        for &word in list {
            assert!(!word.is_empty(), "empty word on list");
            assert!(
                word.chars().all(|c| c.is_ascii_lowercase() || c == '-'),
                "{word}"
            );
            assert!(
                !word.starts_with('-') && !word.ends_with('-') && !word.contains("--"),
                "{word}"
            );
        }
        // Every word on EFF's long list (648 groups of 12) reads back as itself.
        for chunk in list.as_chunks::<WORD_COUNT>().0 {
            let code = chunk.join(" ");
            assert_eq!(read(&code), Ok(code));
        }
    }

    #[test]
    fn generation_matches_the_vectors_and_drops_values_at_or_above_the_limit() {
        let v = vectors();
        let mut saw_dropped = false;
        for entry in v["generation"].as_array().unwrap() {
            let name = entry["name"].as_str().unwrap();
            let stream = hex(&entry["randomness"]);
            let mut offset = 0usize;
            let words = new_words_from(&mut |out| {
                out.copy_from_slice(&stream[offset..offset + out.len()]);
                offset += out.len();
            });
            let takes = entry["takes"].as_array().unwrap();
            if takes.iter().any(|t| !t["accepted"].as_bool().unwrap()) {
                saw_dropped = true;
            }
            assert_eq!(offset, takes.len() * 2, "{name}");
            let expected: Vec<&str> = entry["words"]
                .as_array()
                .unwrap()
                .iter()
                .map(|w| w.as_str().unwrap())
                .collect();
            assert_eq!(words, expected, "{name}");
            assert_eq!(words.join(" "), entry["code"].as_str().unwrap(), "{name}");
        }
        assert!(saw_dropped);

        let generated = new_words();
        assert_eq!(generated.len(), WORD_COUNT);
        assert!(generated.iter().all(|w| on_word_list(w)));
    }

    #[test]
    fn typed_forms_read_back_or_are_refused_in_the_designs_order_with_exact_messages() {
        let v = vectors();
        for entry in v["typed"].as_array().unwrap() {
            let name = entry["name"].as_str().unwrap();
            let typed = entry["typed"].as_str().unwrap();
            let actual = read(typed);
            if let Some(canonical) = entry["canonical"].as_str() {
                assert_eq!(actual, Ok(canonical.to_owned()), "{name}");
            } else {
                let expected = match entry["refusedAt"].as_str().unwrap() {
                    "character" => Refusal::Character,
                    "two-step code" => Refusal::TwoStepCode,
                    "word" => Refusal::Word {
                        position: entry["position"].as_u64().unwrap() as usize,
                    },
                    "count" => Refusal::Count {
                        count: entry["count"].as_u64().unwrap() as usize,
                    },
                    other => panic!("unexpected refusal {other}"),
                };
                assert_eq!(actual, Err(expected), "{name}");
            }
        }

        assert_eq!(
            Refusal::Character.message(),
            "That has a character a recovery code doesn't."
        );
        assert_eq!(
            Refusal::TwoStepCode.message(),
            "That's a two-step recovery code. This field takes your 12-word recovery code."
        );
        assert_eq!(
            Refusal::Word { position: 5 }.message(),
            "Word 5 isn't one of the recovery code's words. Check it."
        );
        assert_eq!(
            Refusal::Count { count: 11 }.message(),
            "A recovery code has 12 words. That's 11."
        );
    }

    #[test]
    fn two_step_recovery_codes_are_recognized_and_refused_ones_are_not() {
        let v = vectors();
        let two_step = &v["twoStep"];
        for entry in two_step["codes"].as_array().unwrap() {
            let name = entry["name"].as_str().unwrap();
            let typed = entry["typed"].as_str().unwrap();
            assert!(is_two_step_recovery_code(typed), "{name}");
            assert_eq!(read(typed), Err(Refusal::TwoStepCode), "{name}");
        }
        let other = two_step["other"]["typed"].as_str().unwrap();
        assert!(is_two_step_recovery_code(other));
        assert_eq!(read(other), Err(Refusal::TwoStepCode));

        for entry in two_step["refused"].as_array().unwrap() {
            let name = entry["name"].as_str().unwrap();
            let typed = entry["typed"].as_str().unwrap();
            assert!(!is_two_step_recovery_code(typed), "{name}");
            assert_ne!(read(typed), Err(Refusal::TwoStepCode), "{name}");
        }
    }

    #[test]
    fn codes_derive_the_vectors_proof_hash_and_wrap_and_open_to_the_user_key() {
        let v = vectors();
        let mut seen_proofs = Vec::new();
        let mut seen_wrap_keys = Vec::new();
        for entry in v["codes"].as_array().unwrap() {
            let name = entry["name"].as_str().unwrap();
            let code = entry["code"].as_str().unwrap();
            let canonical = entry["canonical"].as_str().unwrap();
            assert_eq!(read(code), Ok(canonical.to_owned()), "{name}");
            assert_eq!(
                canonical.as_bytes(),
                hex(&entry["ikm"]).as_slice(),
                "{name}"
            );

            let (prk, _) = Hkdf::<Sha256>::extract(Some(SALT.as_bytes()), canonical.as_bytes());
            assert_eq!(prk.as_slice(), hex(&entry["prk"]).as_slice(), "{name}");

            let derived = secrets(canonical).unwrap();
            assert_eq!(
                proof_text(&derived.proof),
                entry["proof"].as_str().unwrap(),
                "{name}"
            );
            assert_eq!(
                proof_hash(&derived.proof),
                entry["proofHash"].as_str().unwrap(),
                "{name}"
            );
            assert_eq!(
                &*derived.wrap_key.to_bytes(),
                hex(&entry["wrapKey"]).as_slice(),
                "{name}"
            );

            let user_key = SymmetricKey::from_bytes(&hex(&entry["userKey"])).unwrap();
            let iv: [u8; IV_BYTES] = hex(&entry["iv"]).try_into().unwrap();
            let wrap = wrap_user_key_with_iv(&user_key, &derived.wrap_key, iv);
            assert_eq!(wrap, entry["wrap"].as_str().unwrap(), "{name}");
            assert_eq!(open_wrap(&wrap, &derived.wrap_key), Ok(user_key), "{name}");

            assert!(!seen_proofs.contains(&*derived.proof), "{name}");
            assert!(!seen_wrap_keys.contains(&derived.wrap_key), "{name}");
            seen_proofs.push(*derived.proof);
            seen_wrap_keys.push(derived.wrap_key.clone());

            assert_eq!(format!("{derived:?}"), "Secrets(..)");
        }

        // secrets accepts only canonical recovery code text.
        let ben = v["codes"][0]["canonical"].as_str().unwrap();
        let extra_space = ben.replacen(' ', "  ", 1);
        let leading_space = format!(" {ben}");
        let capitals = ben.to_ascii_uppercase();
        let eleven = ben.rsplit_once(' ').unwrap().0;
        for non_canonical in [
            extra_space.as_str(),
            leading_space.as_str(),
            capitals.as_str(),
            eleven,
            "",
        ] {
            let err = secrets(non_canonical).unwrap_err();
            assert!(!err.to_string().contains("viable"));
        }
    }

    #[test]
    fn wrong_keys_and_malformed_or_wrong_size_wraps_are_refused_in_order() {
        let v = vectors();
        for entry in v["wrongKeys"].as_array().unwrap() {
            let name = entry["name"].as_str().unwrap();
            let wrap = entry["wrap"].as_str().unwrap();
            let wrap_key = SymmetricKey::from_bytes(&hex(&entry["wrapKey"])).unwrap();
            assert_eq!(entry["refusedAt"], "mac", "{name}");
            assert_eq!(open_wrap(wrap, &wrap_key), Err(WrapRefusal::Mac), "{name}");
        }

        let ben = &v["codes"][0];
        let wrap_key = SymmetricKey::from_bytes(&hex(&ben["wrapKey"])).unwrap();
        let iv: [u8; IV_BYTES] = hex(&ben["iv"]).try_into().unwrap();
        let wrap = ben["wrap"].as_str().unwrap();

        // A changed wrap (ciphertext or MAC byte altered) is refused at the MAC.
        let mut raw_parts: Vec<&str> = wrap.strip_prefix("2.").unwrap().split('|').collect();
        let mut data = decode_strict_base64(raw_parts[1]).unwrap();
        data[0] ^= 0x01;
        let altered_data = STANDARD.encode(&data);
        raw_parts[1] = &altered_data;
        let tampered = format!("2.{}", raw_parts.join("|"));
        assert_eq!(open_wrap(&tampered, &wrap_key), Err(WrapRefusal::Mac));

        // Wrong form is refused at Form before MAC, including 32-byte and
        // 96-byte plaintexts whose ciphertexts are 48 and 112 bytes rather
        // than 80, even under the right wrap key.
        for bad_form in ["", "4.AAAA", "pq1.AAAA", "2.AAAA|BBBB|CCCC"] {
            assert_eq!(
                open_wrap(bad_form, &wrap_key),
                Err(WrapRefusal::Form),
                "{bad_form}"
            );
        }
        let wrap_32 = wrap_key.encrypt_with_iv(&[0x11; 32], iv).to_string();
        let wrap_96 = wrap_key.encrypt_with_iv(&[0x22; 96], iv).to_string();
        assert_eq!(open_wrap(&wrap_32, &wrap_key), Err(WrapRefusal::Form));
        assert_eq!(open_wrap(&wrap_96, &wrap_key), Err(WrapRefusal::Form));

        // An 80-byte ciphertext whose MAC checks under wrap_key, holding 65 or
        // 79 bytes instead of 64, passes Form and Mac and is refused at Key.
        for wrong_key_len in [65usize, 79] {
            let wrong_plain = vec![0x33u8; wrong_key_len];
            let wrong_wrap = wrap_key.encrypt_with_iv(&wrong_plain, iv).to_string();
            assert!(is_wrap_form(&wrong_wrap));
            assert_eq!(open_wrap(&wrong_wrap, &wrap_key), Err(WrapRefusal::Key));
        }

        assert_eq!(DIDNT_OPEN, "Your recovery code didn't open your vault.");
    }

    #[test]
    fn proof_and_wrap_forms_match_the_vectors_and_enforce_strict_base64() {
        let v = vectors();
        for entry in v["forms"]["proofs"].as_array().unwrap() {
            let name = entry["name"].as_str().unwrap();
            let value = entry["value"].as_str().unwrap();
            assert_eq!(
                is_proof_form(value),
                entry["valid"].as_bool().unwrap(),
                "{name}"
            );
        }
        for entry in v["forms"]["wraps"].as_array().unwrap() {
            let name = entry["name"].as_str().unwrap();
            let value = entry["value"].as_str().unwrap();
            assert_eq!(
                is_wrap_form(value),
                entry["valid"].as_bool().unwrap(),
                "{name}"
            );
        }

        // Strict standard base64 refuses missing padding, whitespace, and
        // non-zero trailing bits after the 32nd byte.
        let valid_proof = v["forms"]["proofs"][0]["value"].as_str().unwrap();
        assert!(!is_proof_form(valid_proof.trim_end_matches('=')));
        assert!(!is_proof_form(&format!(" {valid_proof}")));
        assert!(!is_proof_form(&format!("{valid_proof}\n")));
        // Replace final 'Q=' (010000, low 2 bits 00) with 'R=' (010001, low bit 1).
        let non_zero_trailing = format!("{}R=", &valid_proof[..valid_proof.len() - 2]);
        assert!(!is_proof_form(&non_zero_trailing));
    }

    #[test]
    fn make_from_reproduces_bens_first_code_and_make_checks_its_own_wrap() {
        let v = vectors();
        let ben = &v["codes"][0];
        let user_key = SymmetricKey::from_bytes(&hex(&ben["userKey"])).unwrap();
        let iv = hex(&ben["iv"]);
        let list = crate::generator::words();

        // Word indexes as 2-byte big-endian values, followed by the 16-byte IV.
        let mut bytes = Vec::new();
        for word in ben["canonical"].as_str().unwrap().split(' ') {
            let index = list.iter().position(|&w| w == word).unwrap() as u16;
            bytes.extend_from_slice(&index.to_be_bytes());
        }
        bytes.extend_from_slice(&iv);
        let mut cursor = 0usize;
        let made = make_from(&user_key, &mut |out| {
            out.copy_from_slice(&bytes[cursor..cursor + out.len()]);
            cursor += out.len();
        })
        .unwrap();
        assert_eq!(cursor, bytes.len());
        assert_eq!(made.words.join(" "), ben["canonical"].as_str().unwrap());
        assert_eq!(*made.code, ben["canonical"].as_str().unwrap());
        assert_eq!(made.proof_hash, ben["proofHash"].as_str().unwrap());
        assert_eq!(made.wrap, ben["wrap"].as_str().unwrap());
        assert_eq!(format!("{made:?}"), "NewCode(..)");

        // Also with the generation vector's stream (which drops two values >= 62,208)
        // followed immediately by the IV.
        let generation = &v["generation"][0];
        let taken = generation["takes"].as_array().unwrap().len() * 2;
        let mut with_drops = hex(&generation["randomness"])[..taken].to_vec();
        with_drops.extend_from_slice(&iv);
        let mut cursor = 0usize;
        let made_with_drops = make_from(&user_key, &mut |out| {
            out.copy_from_slice(&with_drops[cursor..cursor + out.len()]);
            cursor += out.len();
        })
        .unwrap();
        assert_eq!(cursor, with_drops.len());
        assert_eq!(made_with_drops, made);

        // From the OS's random source: opens back to the user key, and two
        // calls produce different words and different IVs.
        let first = make(&user_key).unwrap();
        let second = make(&user_key).unwrap();
        assert_ne!(first.words, second.words);
        fn iv_of(w: &str) -> &str {
            w.strip_prefix("2.").unwrap().split('|').next().unwrap()
        }
        assert_ne!(iv_of(&first.wrap), iv_of(&second.wrap));

        let read_back = read(&first.code).unwrap();
        let derived = secrets(&read_back).unwrap();
        assert_eq!(proof_hash(&derived.proof), first.proof_hash);
        assert!(is_proof_form(&proof_text(&derived.proof)));
        assert!(is_wrap_form(&first.wrap));
        assert_eq!(
            open_wrap(&first.wrap, &derived.wrap_key),
            Ok(user_key.clone())
        );

        let random_wrap = wrap_user_key(&user_key, &derived.wrap_key);
        assert_ne!(random_wrap, first.wrap);
        assert_eq!(open_wrap(&random_wrap, &derived.wrap_key), Ok(user_key));
    }
}
