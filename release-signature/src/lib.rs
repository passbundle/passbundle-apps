//! Composite ML-DSA-87 and ECDSA P-384 signatures (RFC 10073,
//! `id-MLDSA87-ECDSA-P384-SHA512`) on what PassBundle's software installs or
//! takes: desktop releases (the core's updater), the desktop agent's releases
//! (its update task), and the site rules feed, with a root's signature over a
//! signing key and its dates (the meta repo's DESIGN.md, "Quantum-safe
//! encryption", "Signatures"). A signature is taken only when both halves
//! check, so it holds while either ML-DSA-87 or P-384 does.
//!
//! As RFC 10073 has it, with M the signed bytes and ctx the use's string
//! ([`Purpose::ctx`]), so a signature made for one use never passes for
//! another:
//!
//! ```text
//! M'         = Prefix || Label || len(ctx) (1 byte) || ctx || SHA-512(M)
//! signature  = ML-DSA-87.Sign(M', context = Label) (4,627 bytes)
//!              || ECDSA P-384 with SHA-384 over M' (DER, at most 104 bytes)
//! public key = ML-DSA-87's key (2,592 bytes) || the P-384 point, uncompressed (97 bytes)
//! ```
//!
//! A `.csig` file holds the signature's standard base64, with white space
//! around it allowed. The test vectors are the meta repo's
//! docs/vectors/signed-releases-v2.json (a copy in tests/vectors), made by Go's
//! crypto/mldsa and crypto/ecdsa and checked by Node's.

#[cfg(feature = "sign")]
pub mod sign;

use base64::Engine;
use ml_dsa::{EncodedVerifyingKey, MlDsa87};
use p384::ecdsa::signature::Verifier;
use sha2::{Digest, Sha512};

/// RFC 10073's Prefix.
pub const PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
/// RFC 10073's Label for `id-MLDSA87-ECDSA-P384-SHA512`, also ML-DSA's own context.
pub const LABEL: &[u8] = b"COMPSIG-MLDSA87-ECDSA-P384-SHA512";

/// A composite public key: ML-DSA-87's, then the P-384 point, uncompressed.
pub const PUBLIC_KEY_LEN: usize = MLDSA_PUBLIC_KEY_LEN + 97;
const MLDSA_PUBLIC_KEY_LEN: usize = 2592;
/// ML-DSA-87's half of a signature.
pub const MLDSA_SIGNATURE_LEN: usize = 4627;
/// The most ECDSA P-384's half can be in DER.
pub const MAX_ECDSA_SIGNATURE_LEN: usize = 104;
/// The most a `.csig` file may be: the longest signature's base64 is 6,308
/// characters.
pub const MAX_SIGNATURE_FILE: usize = 8 << 10;

/// What a signature is for: each its own ctx (DESIGN.md, "Signatures",
/// "What's signed").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    /// A Windows or Linux release's manifest, for the app's own updater.
    DesktopRelease,
    /// A release's manifest for the desktop agent's update task.
    AgentRelease,
    /// A command-line tool release's manifest.
    CliRelease,
    /// A site rules feed's manifest.
    SiteRules,
    /// A root's signature over a signing key and its dates.
    SigningKey,
}

impl Purpose {
    pub const fn ctx(self) -> &'static [u8] {
        match self {
            Purpose::DesktopRelease => b"PassBundle desktop release v2",
            Purpose::AgentRelease => b"PassBundle agent release v2",
            Purpose::CliRelease => b"PassBundle CLI release v2",
            Purpose::SiteRules => b"PassBundle site rules v2",
            Purpose::SigningKey => b"PassBundle signing key v1",
        }
    }
}

/// Why a signature isn't taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// Not a composite signature: not strict base64, or not ML-DSA-87's
    /// 4,627 bytes then one DER ECDSA signature with nothing after it.
    Form,
    /// The ML-DSA-87 half doesn't check (the ECDSA half does).
    MlDsa,
    /// The ECDSA P-384 half doesn't check (the ML-DSA-87 half does).
    Ecdsa,
    /// Neither half checks.
    Both,
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Refused::Form => "it isn't a signature",
            Refused::MlDsa => "its ML-DSA-87 signature doesn't check",
            Refused::Ecdsa => "its ECDSA P-384 signature doesn't check",
            Refused::Both => "it isn't signed with this key",
        })
    }
}

/// A composite public key, ready to check signatures.
pub struct PublicKey {
    ml: ml_dsa::VerifyingKey<MlDsa87>,
    ec: p384::ecdsa::VerifyingKey,
}

impl std::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PublicKey(ML-DSA-87 and ECDSA P-384)")
    }
}

impl PublicKey {
    /// The key from its 2,689 bytes, or None. The P-384 point must be
    /// uncompressed and on the curve.
    pub fn from_bytes(bytes: &[u8]) -> Option<PublicKey> {
        if bytes.len() != PUBLIC_KEY_LEN {
            return None;
        }
        let (ml, ec) = bytes.split_at(MLDSA_PUBLIC_KEY_LEN);
        if ec.first() != Some(&0x04) {
            return None;
        }
        let ml = EncodedVerifyingKey::<MlDsa87>::try_from(ml).ok()?;
        Some(PublicKey {
            ml: ml_dsa::VerifyingKey::<MlDsa87>::decode(&ml),
            ec: p384::ecdsa::VerifyingKey::from_sec1_bytes(ec).ok()?,
        })
    }

    /// The key from its standard base64, as verifiers have it built in.
    pub fn from_base64(text: &str) -> Option<PublicKey> {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(text)
            .ok()?;
        PublicKey::from_bytes(&bytes)
    }
}

/// RFC 10073's message representative for `message` signed for `purpose`.
pub fn m_prime(purpose: Purpose, message: &[u8]) -> Vec<u8> {
    let ctx = purpose.ctx();
    let length = u8::try_from(ctx.len()).expect("every ctx is shorter than 256 bytes");
    let mut m = Vec::with_capacity(PREFIX.len() + LABEL.len() + 1 + ctx.len() + 64);
    m.extend_from_slice(PREFIX);
    m.extend_from_slice(LABEL);
    m.push(length);
    m.extend_from_slice(ctx);
    m.extend_from_slice(&Sha512::digest(message));
    m
}

/// A `.csig` file's signature: strict standard base64 (padded, nothing set
/// past the end), with ASCII white space around it allowed; None for
/// anything else, or a file larger than [`MAX_SIGNATURE_FILE`].
pub fn signature_from_file(file: &[u8]) -> Option<Vec<u8>> {
    if file.len() > MAX_SIGNATURE_FILE {
        return None;
    }
    base64::engine::general_purpose::STANDARD
        .decode(file.trim_ascii())
        .ok()
}

/// Whether `signature` is `key`'s over `message` for `purpose`: both halves
/// must check. Both are always checked, so the refusal says which failed.
pub fn verify(
    key: &PublicKey,
    purpose: Purpose,
    message: &[u8],
    signature: &[u8],
) -> Result<(), Refused> {
    if signature.len() <= MLDSA_SIGNATURE_LEN
        || signature.len() > MLDSA_SIGNATURE_LEN + MAX_ECDSA_SIGNATURE_LEN
    {
        return Err(Refused::Form);
    }
    let (ml, der) = signature.split_at(MLDSA_SIGNATURE_LEN);
    let Some((r, s)) = der_integers(der) else {
        return Err(Refused::Form);
    };
    let m = m_prime(purpose, message);
    match (
        mldsa_half_checks(key, &m, ml),
        ecdsa_half_checks(key, &m, r, s),
    ) {
        (true, true) => Ok(()),
        (false, true) => Err(Refused::MlDsa),
        (true, false) => Err(Refused::Ecdsa),
        (false, false) => Err(Refused::Both),
    }
}

/// Whether the ML-DSA-87 half checks over M', with RFC 10073's label as
/// ML-DSA's own context.
fn mldsa_half_checks(key: &PublicKey, m: &[u8], half: &[u8]) -> bool {
    ml_dsa::Signature::<MlDsa87>::try_from(half)
        .is_ok_and(|sig| key.ml.verify_with_context(m, LABEL, &sig))
}

/// Whether the ECDSA P-384 half, (r, s), checks over M' with SHA-384.
fn ecdsa_half_checks(key: &PublicKey, m: &[u8], r: &[u8], s: &[u8]) -> bool {
    ecdsa_signature(r, s).is_some_and(|sig| key.ec.verify(m, &sig).is_ok())
}

/// [`verify`] for a `.csig` file's contents.
pub fn verify_file(
    key: &PublicKey,
    purpose: Purpose,
    message: &[u8],
    file: &[u8],
) -> Result<(), Refused> {
    let signature = signature_from_file(file).ok_or(Refused::Form)?;
    verify(key, purpose, message, &signature)
}

/// The two integers of a DER ECDSA-Sig-Value, only if it's exactly DER:
/// definite minimal lengths, positive minimal integers, nothing after.
fn der_integers(der: &[u8]) -> Option<(&[u8], &[u8])> {
    let (&tag, rest) = der.split_first()?;
    if tag != 0x30 {
        return None;
    }
    let (body, rest) = der_take(rest)?;
    if !rest.is_empty() {
        return None;
    }
    let (r, body) = der_integer(body)?;
    let (s, body) = der_integer(body)?;
    body.is_empty().then_some((r, s))
}

/// A DER length and the bytes it covers. One byte below 0x80, or 0x81 and
/// one byte of at least 0x80, is all a P-384 signature can need.
fn der_take(input: &[u8]) -> Option<(&[u8], &[u8])> {
    let (&first, rest) = input.split_first()?;
    let (length, rest) = match first {
        0..=0x7f => (usize::from(first), rest),
        0x81 => {
            let (&length, rest) = rest.split_first()?;
            if length < 0x80 {
                return None;
            }
            (usize::from(length), rest)
        }
        _ => return None,
    };
    (rest.len() >= length).then(|| rest.split_at(length))
}

fn der_integer(input: &[u8]) -> Option<(&[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    if tag != 0x02 {
        return None;
    }
    let (value, rest) = der_take(rest)?;
    let (&first, tail) = value.split_first()?;
    // Negative, or a zero byte that isn't needed.
    if first & 0x80 != 0 || (first == 0 && tail.first().is_some_and(|b| b & 0x80 == 0)) {
        return None;
    }
    Some((value, rest))
}

/// (r, s) as P-384's signature, or None when either isn't in [1, n - 1].
fn ecdsa_signature(r: &[u8], s: &[u8]) -> Option<p384::ecdsa::Signature> {
    p384::ecdsa::Signature::from_scalars(field_bytes(r)?, field_bytes(s)?).ok()
}

fn field_bytes(int: &[u8]) -> Option<p384::FieldBytes> {
    let int = int.strip_prefix(&[0u8]).unwrap_or(int);
    if int.len() > 48 {
        return None;
    }
    let mut out = p384::FieldBytes::default();
    out[48 - int.len()..].copy_from_slice(int);
    Some(out)
}

/// Seconds since 1970 for a time written as a signing key's dates are:
/// RFC 3339, UTC, whole seconds, as `2026-12-06T00:00:00Z`. None for
/// anything else, a day that doesn't exist included.
pub fn parse_time(text: &str) -> Option<i64> {
    let b = text.as_bytes();
    if b.len() != 20 {
        return None;
    }
    for (i, &c) in b.iter().enumerate() {
        let fits = match i {
            4 | 7 => c == b'-',
            10 => c == b'T',
            13 | 16 => c == b':',
            19 => c == b'Z',
            _ => c.is_ascii_digit(),
        };
        if !fits {
            return None;
        }
    }
    let number = |from: usize, to: usize| {
        b[from..to]
            .iter()
            .fold(0i64, |n, &c| n * 10 + i64::from(c - b'0'))
    };
    let (year, month, day) = (number(0, 4), number(5, 7), number(8, 10));
    let (hour, minute, second) = (number(11, 13), number(14, 16), number(17, 19));
    if !(1..=12).contains(&month)
        || !(1..=days_in_month(year, month)).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    Some(days_from_civil(year, month, day) * 86_400 + hour * 3_600 + minute * 60 + second)
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        2 if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Days since 1970-01-01 for a day of the proleptic Gregorian calendar.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year.rem_euclid(400);
    let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// What a root signs for a signing key: its public key, a zero byte, its
/// start, a zero byte, and its end.
pub fn certificate_message(key: &[u8], start: &str, end: &str) -> Vec<u8> {
    let mut m = Vec::with_capacity(key.len() + start.len() + end.len() + 2);
    m.extend_from_slice(key);
    m.push(0);
    m.extend_from_slice(start.as_bytes());
    m.push(0);
    m.extend_from_slice(end.as_bytes());
    m
}

/// Why a root's signature over a signing key isn't taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertificateRefused {
    /// The root's signature doesn't check.
    Signature(Refused),
    /// Signed, but its start or end isn't a time as `2026-12-06T00:00:00Z`,
    /// or its start is after its end.
    Dates,
    /// Signed, but the time it's checked at is before its start or after
    /// its end.
    Outside,
    /// Signed, but what it names isn't a public key.
    Key,
}

/// The signing key `key` (its 2,689 bytes), if `signature` is the root's
/// over it and its dates, and `at` (seconds since 1970) is within them,
/// start and end included. The signature is checked before anything it
/// signs is read.
pub fn certified(
    root: &PublicKey,
    key: &[u8],
    start: &str,
    end: &str,
    signature: &[u8],
    at: i64,
) -> Result<PublicKey, CertificateRefused> {
    verify(
        root,
        Purpose::SigningKey,
        &certificate_message(key, start, end),
        signature,
    )
    .map_err(CertificateRefused::Signature)?;
    let (Some(from), Some(to)) = (parse_time(start), parse_time(end)) else {
        return Err(CertificateRefused::Dates);
    };
    if from > to {
        return Err(CertificateRefused::Dates);
    }
    if !(from..=to).contains(&at) {
        return Err(CertificateRefused::Outside);
    }
    PublicKey::from_bytes(key).ok_or(CertificateRefused::Key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_use_has_its_own_ctx() {
        let all = [
            Purpose::DesktopRelease,
            Purpose::AgentRelease,
            Purpose::CliRelease,
            Purpose::SiteRules,
            Purpose::SigningKey,
        ];
        for (i, a) in all.iter().enumerate() {
            for b in &all[i + 1..] {
                assert_ne!(a.ctx(), b.ctx());
            }
        }
        assert_eq!(
            Purpose::DesktopRelease.ctx(),
            b"PassBundle desktop release v2"
        );
        assert_eq!(Purpose::SigningKey.ctx(), b"PassBundle signing key v1");
    }

    #[test]
    fn m_prime_is_rfc_10073s() {
        let m = m_prime(Purpose::CliRelease, b"abc");
        let ctx = b"PassBundle CLI release v2";
        assert_eq!(&m[..32], PREFIX);
        assert_eq!(&m[32..65], LABEL);
        assert_eq!(usize::from(m[65]), ctx.len());
        assert_eq!(&m[66..66 + ctx.len()], ctx);
        assert_eq!(&m[66 + ctx.len()..], Sha512::digest(b"abc").as_slice());
    }

    #[test]
    fn signature_files_are_strict_base64_with_white_space_around() {
        assert_eq!(signature_from_file(b" AAEC\r\n"), Some(vec![0, 1, 2]));
        assert_eq!(signature_from_file(b"\tAAEC\x0c"), Some(vec![0, 1, 2]));
        for bad in [
            &b"AA EC"[..],
            b"AAE",
            b"AAF=",
            b"AA-C",
            b"AA\nEC",
            b"\x0bAAEC",
        ] {
            assert_eq!(signature_from_file(bad), None, "{bad:?}");
        }
        assert_eq!(
            signature_from_file("A".repeat(MAX_SIGNATURE_FILE + 4).as_bytes()),
            None
        );
    }

    #[test]
    fn ecdsa_halves_must_be_exactly_der() {
        assert_eq!(
            der_integers(&[0x30, 6, 2, 1, 5, 2, 1, 7]),
            Some((&[5u8][..], &[7u8][..]))
        );
        // r with a 0x00 it needs (0x80 would be negative), and with one it doesn't.
        assert!(der_integers(&[0x30, 7, 2, 2, 0, 0x80, 2, 1, 7]).is_some());
        assert_eq!(der_integers(&[0x30, 7, 2, 2, 0, 0x7f, 2, 1, 7]), None);
        // Negative; a byte after; a short form written long; the wrong length.
        assert_eq!(der_integers(&[0x30, 6, 2, 1, 0x85, 2, 1, 7]), None);
        assert_eq!(der_integers(&[0x30, 6, 2, 1, 5, 2, 1, 7, 0]), None);
        assert_eq!(der_integers(&[0x30, 0x81, 6, 2, 1, 5, 2, 1, 7]), None);
        assert_eq!(der_integers(&[0x30, 7, 2, 1, 5, 2, 1, 7]), None);
        assert_eq!(der_integers(&[0x31, 6, 2, 1, 5, 2, 1, 7]), None);
        assert_eq!(der_integers(&[0x30, 6, 2, 1, 5, 3, 1, 7]), None);
        assert_eq!(der_integers(&[0x30, 4, 2, 0, 2, 0]), None);
        // Zero is a well-formed integer, but never a signature's r or s.
        let (r, s) = der_integers(&[0x30, 6, 2, 1, 0, 2, 1, 7]).unwrap();
        assert!(ecdsa_signature(r, s).is_none());
    }

    #[test]
    fn times_are_rfc_3339_utc_whole_seconds() {
        assert_eq!(parse_time("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_time("2026-12-06T00:00:00Z"), Some(1_796_515_200));
        assert_eq!(parse_time("2028-02-29T23:59:59Z"), Some(1_835_481_599));
        assert_eq!(parse_time("2000-03-01T00:00:00Z"), Some(951_868_800));
        for bad in [
            "2027-02-29T00:00:00Z",
            "2100-02-29T00:00:00Z",
            "2026-04-31T00:00:00Z",
            "2026-13-01T00:00:00Z",
            "2026-00-01T00:00:00Z",
            "2026-12-00T00:00:00Z",
            "2026-12-06T24:00:00Z",
            "2026-12-06T00:60:00Z",
            "2026-12-06T00:00:60Z",
            "2026-12-06T00:00:00.000Z",
            "2026-12-06T00:00:00+00:00",
            "2026-12-06t00:00:00Z",
            "2026-12-06 00:00:00Z",
            "2026-12-6T00:00:00Z",
            "+2026-12-06T00:00:00Z",
            "\u{ff12}026-12-06T00:00:00Z",
        ] {
            assert_eq!(parse_time(bad), None, "{bad}");
        }
    }

    /// Each half on its own, against the vectors: the good signatures' both
    /// check, and an ML-DSA half made with the use's ctx in place of the
    /// label doesn't.
    #[test]
    fn each_half_checks_on_its_own() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../tests/vectors/signed-releases-v2.json")).unwrap();
        let key = PublicKey::from_base64(v["keys"]["test"]["publicKey"].as_str().unwrap()).unwrap();
        let purpose = |name: &str| match name {
            "desktop" => Purpose::DesktopRelease,
            "agent" => Purpose::AgentRelease,
            "cli" => Purpose::CliRelease,
            _ => Purpose::SiteRules,
        };
        let halves = |case: &serde_json::Value| {
            let raw = signature_from_file(case["signature"].as_str().unwrap().as_bytes()).unwrap();
            let m = m_prime(
                purpose(case["use"].as_str().unwrap()),
                case["manifest"].as_str().unwrap().as_bytes(),
            );
            (raw, m)
        };
        for case in v["signed"].as_array().unwrap() {
            let (raw, m) = halves(case);
            let (ml, der) = raw.split_at(MLDSA_SIGNATURE_LEN);
            let (r, s) = der_integers(der).unwrap();
            assert!(mldsa_half_checks(&key, &m, ml), "{}", case["name"]);
            assert!(ecdsa_half_checks(&key, &m, r, s), "{}", case["name"]);
        }
        let label = v["refused"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| {
                r["name"]
                    .as_str()
                    .unwrap()
                    .contains("in place of RFC 10073's label")
            })
            .collect::<Vec<_>>();
        assert_eq!(label.len(), 4);
        for case in label {
            let (raw, m) = halves(case);
            let (ml, der) = raw.split_at(MLDSA_SIGNATURE_LEN);
            let (r, s) = der_integers(der).unwrap();
            assert!(!mldsa_half_checks(&key, &m, ml), "{}", case["name"]);
            assert!(ecdsa_half_checks(&key, &m, r, s), "{}", case["name"]);
        }
    }

    #[test]
    fn a_certificate_signs_the_key_and_its_dates_with_zero_bytes_between() {
        assert_eq!(
            certificate_message(&[1, 2], "s", "e"),
            vec![1, 2, 0, b's', 0, b'e']
        );
    }
}
