//! The hybrid wrap (DESIGN.md in the meta repo, "Quantum-safe encryption",
//! "Key wrapping: one hybrid, in HPKE", "Keys", and "Formats"): every key one
//! person or device shares with another is wrapped with MLKEM1024-P384 (HPKE
//! KEM 0x0051) in HPKE's base mode (RFC 9180), with HKDF-SHA384 and
//! AES-256-GCM, so it stays safe while either ML-KEM-1024 or P-384 holds.
//!
//! The KEM is `draft-irtf-cfrg-concrete-hybrid-kems-04`'s, over
//! `draft-irtf-cfrg-hybrid-kems-12`'s CG framework, composed here from
//! RustCrypto's `ml-kem` and `p384` with `sha3`: a 32-byte seed, SHAKE256 to
//! 112 bytes, the first 64 ML-KEM-1024's seed and the last 48 P-384's scalar
//! (rejected, not reduced, if it's zero or not below the order); the shared
//! secret is SHA3-256 of ML-KEM's shared secret, P-384's (the X coordinate),
//! the ephemeral point, the recipient's point, and the label
//! `MLKEM1024-P384`. HPKE's key schedule is RFC 9180's, with `hkdf` and
//! `sha2`, and the AEAD `aes-gcm`'s.
//!
//! Pinned by docs/vectors/hybrid-wrap-v1.json and the official vectors it's
//! made from (`draft-ietf-hpke-pq-05` A.6, `draft-irtf-cfrg-concrete-hybrid-kems-04`
//! B.3), copied into tests/vectors, and checked against Go's own HPKE in the
//! meta repo's Tier 1 (`interop open-hybrid` opens Go's new wraps).
//!
//! The formats, all integers big-endian:
//!
//! - A hybrid public key, 1,668 bytes: format 1, the KEM id (2 bytes), then
//!   ML-KEM-1024's public key (1,568 bytes) and the P-384 point,
//!   uncompressed (97 bytes).
//! - Its private form, 35 bytes, kept as a type 2 string under the account's
//!   user key or the organization's key: format 1, the KEM id, the seed.
//! - A wrap, `pq1.` and the standard base64 of 1,785 bytes: format 1, the
//!   KEM, KDF, and AEAD ids, the purpose (1 byte), the SHA-256 of the
//!   recipient's public key (32 bytes), HPKE's `enc` (1,665 bytes), and
//!   HPKE's ciphertext (the 64-byte key and the 16-byte tag). `info` is
//!   `passbundle wrap v1`, a zero byte, and the purpose's name; `aad` is the
//!   40 header bytes, a zero byte, and the context's fields joined with zero
//!   bytes.

use crate::crypto::{EncString, SymmetricKey};
use crate::error::{Error, Result};

// The same KEM, purposes and wrap in the core and the desktop agent.
// Keep the vault types and word list on the core's side.
include!("hybrid/hpke.rs");

/// An account's or organization's fingerprint phrase (DESIGN.md, Q8): about
/// 103 bits, where upstream's 5 words are about 64.
pub const PHRASE_WORDS: usize = 8;

impl HybridKey {
    /// The private form as a type 2 string under the account's user key or
    /// the organization's key, as the server keeps it.
    pub fn seal_private_form(&self, key: &SymmetricKey) -> EncString {
        key.encrypt(&self.private_form())
    }

    /// The key pair from its type 2 string, as the server sends it.
    pub fn open_private_form(text: &str, key: &SymmetricKey) -> Result<HybridKey> {
        let form = EncString::parse(text)?.decrypt(key)?;
        HybridKey::from_private_form(&form)
    }

    /// The upstream fingerprint phrase over this public key, 8 words.
    pub fn fingerprint_phrase(&self, material: &str) -> Vec<&'static str> {
        fingerprint_phrase(material, &self.public_key)
    }

    /// Opens a wrap as a 64-byte symmetric key.
    pub fn open_key(&self, wrap: &str, purpose: Purpose, context: &[&str]) -> Result<SymmetricKey> {
        SymmetricKey::from_bytes(&self.open(wrap, purpose, context)?[..])
    }
}

/// Wraps a symmetric key for a recipient, purpose and context.
pub fn wrap_key(
    recipient: &[u8],
    purpose: Purpose,
    context: &[&str],
    key: &SymmetricKey,
) -> Result<String> {
    let bytes: Zeroizing<[u8; 64]> = Zeroizing::new(
        key.to_bytes()[..]
            .try_into()
            .expect("a symmetric key is 64 bytes"),
    );
    wrap(recipient, purpose, context, &bytes)
}

/// Checks a wrap's form without opening it, as the server does before it
/// keeps one: every check made before decapsulating, its header naming the
/// recipient whose public key has the SHA-256 `recipient_sha256`.
pub fn check_wrap_form(wrap: &str, purpose: Purpose, recipient_sha256: &[u8; 32]) -> Result<()> {
    read_wrap(wrap, purpose, recipient_sha256)
        .map(|_| ())
        .map_err(Error::from)
}

/// `wrap` with fixed KEM randomness, for the vectors.
#[cfg(test)]
pub(crate) fn wrap_with_randomness(
    recipient: &[u8],
    purpose: Purpose,
    context: &[&str],
    key: &[u8; 64],
    randomness: &[u8; 80],
) -> Result<String> {
    wrap_with(recipient, purpose, context, key, randomness)
}

/// Upstream's fingerprint phrase (`KeyService.getFingerprint`) over a hybrid
/// public key's 1,668 bytes: SHA-256 of the key, HKDF-Expand-SHA256 under
/// the material (the account's or organization's id) to 32 bytes, read as
/// one big-endian number, written in base 7,776 from its lowest digit up,
/// one word of EFF's long list per digit: 8 words (DESIGN.md, Q8).
pub fn fingerprint_phrase(material: &str, public_key: &[u8]) -> Vec<&'static str> {
    let key_hash = Sha256::digest(public_key);
    let hkdf = Hkdf::<Sha256>::from_prk(&key_hash).expect("a SHA-256 hash is a PRK");
    let mut number = [0u8; 32];
    hkdf.expand(material.as_bytes(), &mut number)
        .expect("32 bytes is a valid HKDF length");
    let words = crate::generator::words();
    let base = words.len() as u32;
    let mut phrase = Vec::with_capacity(PHRASE_WORDS);
    for _ in 0..PHRASE_WORDS {
        let mut remainder = 0u32;
        for byte in number.iter_mut() {
            let value = (remainder << 8) | u32::from(*byte);
            *byte = (value / base) as u8;
            remainder = value % base;
        }
        phrase.push(words[remainder as usize]);
    }
    phrase
}

impl Refusal {
    #[cfg(test)]
    pub(crate) fn name(self) -> &'static str {
        match self {
            Refusal::Prefix => "prefix",
            Refusal::Base64 => "base64",
            Refusal::Format => "format",
            Refusal::Suite => "suite",
            Refusal::Length => "length",
            Refusal::Purpose => "purpose",
            Refusal::Recipient => "recipient",
            Refusal::Open => "open",
        }
    }
}

#[cfg(test)]
mod tests;
