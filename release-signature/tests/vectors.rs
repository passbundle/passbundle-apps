//! Every vector in the meta repo's docs/vectors/signed-releases-v2.json: the
//! copy in tests/vectors, which CI keeps the same as the meta repo's. Made by
//! Go's crypto/mldsa and crypto/ecdsa, checked by Node's, and here by
//! RustCrypto's, as the core and the desktop agent check releases.

use base64::Engine;
use passbundle_release_signature::{
    certificate_message, certified, m_prime, parse_time, verify_file, CertificateRefused,
    PublicKey, Purpose, Refused, LABEL, PREFIX,
};
use serde::Deserialize;

const VECTORS: &str = include_str!("vectors/signed-releases-v2.json");

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Vectors {
    prefix: String,
    label: String,
    contexts: Contexts,
    keys: Keys,
    signed: Vec<Signed>,
    refused: Vec<RefusedCase>,
    certificates: Vec<Certificate>,
    refused_certificates: Vec<RefusedCertificate>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Contexts {
    desktop: String,
    agent: String,
    cli: String,
    site_rules: String,
    signing_key: String,
}

#[derive(Deserialize)]
struct Keys {
    test: Key,
    root: Key,
    other: Key,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Key {
    mldsa_seed: String,
    ecdsa_private: String,
    public_key: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Signed {
    name: String,
    #[serde(rename = "use")]
    purpose: String,
    key: String,
    manifest: String,
    m_prime: String,
    signature: String,
}

#[derive(Deserialize)]
struct RefusedCase {
    name: String,
    #[serde(rename = "use")]
    purpose: String,
    key: String,
    manifest: String,
    signature: String,
    why: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Certificate {
    name: String,
    root: String,
    key: String,
    start: String,
    end: String,
    signed: String,
    signature: String,
    taken_at: Vec<String>,
    refused_at: Vec<String>,
}

#[derive(Deserialize)]
struct RefusedCertificate {
    name: String,
    root: String,
    key: String,
    start: String,
    end: String,
    signature: String,
    at: String,
    why: String,
}

const PURPOSES: [Purpose; 5] = [
    Purpose::DesktopRelease,
    Purpose::AgentRelease,
    Purpose::CliRelease,
    Purpose::SiteRules,
    Purpose::SigningKey,
];

fn vectors() -> Vectors {
    serde_json::from_str(VECTORS).expect("the vectors are JSON")
}

fn purpose(name: &str) -> Purpose {
    match name {
        "desktop" => Purpose::DesktopRelease,
        "agent" => Purpose::AgentRelease,
        "cli" => Purpose::CliRelease,
        "siteRules" => Purpose::SiteRules,
        "signingKey" => Purpose::SigningKey,
        _ => panic!("no use {name}"),
    }
}

fn refused(why: &str) -> Refused {
    match why {
        "form" => Refused::Form,
        "mldsa" => Refused::MlDsa,
        "ecdsa" => Refused::Ecdsa,
        "both" => Refused::Both,
        _ => panic!("no reason {why}"),
    }
}

fn key_bytes(v: &Vectors, name: &str) -> Vec<u8> {
    let key = match name {
        "test" => &v.keys.test,
        "root" => &v.keys.root,
        "other" => &v.keys.other,
        _ => panic!("no key {name}"),
    };
    base64::engine::general_purpose::STANDARD
        .decode(&key.public_key)
        .expect("a key is base64")
}

fn key(v: &Vectors, name: &str) -> PublicKey {
    PublicKey::from_bytes(&key_bytes(v, name)).expect("a composite public key")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn signature(text: &str) -> Vec<u8> {
    base64::engine::general_purpose::STANDARD
        .decode(text.trim_ascii())
        .expect("a signature is base64")
}

fn time(text: &str) -> i64 {
    parse_time(text).expect("a time")
}

#[test]
fn the_constants_are_the_vectors() {
    let v = vectors();
    assert_eq!(v.prefix.as_bytes(), PREFIX);
    assert_eq!(v.label.as_bytes(), LABEL);
    assert_eq!(v.contexts.desktop.as_bytes(), Purpose::DesktopRelease.ctx());
    assert_eq!(v.contexts.agent.as_bytes(), Purpose::AgentRelease.ctx());
    assert_eq!(v.contexts.cli.as_bytes(), Purpose::CliRelease.ctx());
    assert_eq!(v.contexts.site_rules.as_bytes(), Purpose::SiteRules.ctx());
    assert_eq!(v.contexts.signing_key.as_bytes(), Purpose::SigningKey.ctx());
}

#[test]
fn m_prime_is_rfc_10073s_for_every_use() {
    let v = vectors();
    for s in &v.signed {
        assert_eq!(
            hex(&m_prime(purpose(&s.purpose), s.manifest.as_bytes())),
            s.m_prime,
            "{}",
            s.name
        );
    }
}

#[test]
fn every_signed_manifest_is_taken_for_its_use() {
    let v = vectors();
    assert!(v.signed.len() >= 5);
    for s in &v.signed {
        assert_eq!(
            verify_file(
                &key(&v, &s.key),
                purpose(&s.purpose),
                s.manifest.as_bytes(),
                s.signature.as_bytes()
            ),
            Ok(()),
            "{}",
            s.name
        );
    }
}

#[test]
fn a_signed_manifest_is_refused_for_every_other_use() {
    let v = vectors();
    for s in &v.signed {
        let p = purpose(&s.purpose);
        for other in PURPOSES.into_iter().filter(|&o| o != p) {
            assert_eq!(
                verify_file(
                    &key(&v, &s.key),
                    other,
                    s.manifest.as_bytes(),
                    s.signature.as_bytes()
                ),
                Err(Refused::Both),
                "{} as {other:?}",
                s.name
            );
        }
    }
}

/// The refusals the vectors give for `why`, each refused for it.
fn refusals_for(why: &str) {
    let v = vectors();
    let cases: Vec<&RefusedCase> = v.refused.iter().filter(|r| r.why == why).collect();
    assert!(cases.len() >= 8, "{why}");
    for r in cases {
        assert_eq!(
            verify_file(
                &key(&v, &r.key),
                purpose(&r.purpose),
                r.manifest.as_bytes(),
                r.signature.as_bytes()
            ),
            Err(refused(&r.why)),
            "{}",
            r.name
        );
    }
}

#[test]
fn a_signature_that_isnt_a_composite_one_is_refused() {
    refusals_for("form");
}

#[test]
fn a_signature_whose_ml_dsa_half_fails_is_refused() {
    refusals_for("mldsa");
}

#[test]
fn a_signature_whose_ecdsa_half_fails_is_refused() {
    refusals_for("ecdsa");
}

#[test]
fn a_signature_neither_half_of_which_checks_is_refused() {
    refusals_for("both");
}

#[test]
fn every_vector_refusal_has_a_reason() {
    let v = vectors();
    assert!(v.refused.len() >= 60);
    for r in &v.refused {
        assert!(
            ["form", "mldsa", "ecdsa", "both"].contains(&r.why.as_str()),
            "{}",
            r.name
        );
    }
}

#[test]
fn a_root_certifies_a_signing_key_only_within_its_dates() {
    let v = vectors();
    assert!(!v.certificates.is_empty());
    for c in &v.certificates {
        let root = key(&v, &c.root);
        let certified_key = key_bytes(&v, &c.key);
        assert_eq!(
            hex(&certificate_message(&certified_key, &c.start, &c.end)),
            c.signed,
            "{}",
            c.name
        );
        let sig = signature(&c.signature);
        for at in &c.taken_at {
            let k = certified(&root, &certified_key, &c.start, &c.end, &sig, time(at))
                .unwrap_or_else(|e| panic!("{} at {at}: {e:?}", c.name));
            // The key it gives is the one it certifies: it checks what that key signed.
            for s in v.signed.iter().filter(|s| s.key == c.key) {
                assert_eq!(
                    verify_file(
                        &k,
                        purpose(&s.purpose),
                        s.manifest.as_bytes(),
                        s.signature.as_bytes()
                    ),
                    Ok(())
                );
            }
        }
        for at in &c.refused_at {
            assert_eq!(
                certified(&root, &certified_key, &c.start, &c.end, &sig, time(at)).err(),
                Some(CertificateRefused::Outside),
                "{} at {at}",
                c.name
            );
        }
    }
}

#[test]
fn every_refused_certificate_is_refused_for_its_reason() {
    let v = vectors();
    assert!(v.refused_certificates.iter().any(|c| c.why == "dates"));
    for c in &v.refused_certificates {
        let expected = match c.why.as_str() {
            "dates" => CertificateRefused::Dates,
            "outside" => CertificateRefused::Outside,
            why => CertificateRefused::Signature(refused(why)),
        };
        assert_eq!(
            certified(
                &key(&v, &c.root),
                &key_bytes(&v, &c.key),
                &c.start,
                &c.end,
                &signature(&c.signature),
                time(&c.at)
            )
            .err(),
            Some(expected),
            "{}",
            c.name
        );
    }
}

#[test]
fn a_key_that_isnt_one_is_refused() {
    let v = vectors();
    let mut bytes = key_bytes(&v, "test");
    assert!(PublicKey::from_bytes(&bytes[..bytes.len() - 1]).is_none());
    // A compressed point, the same length padded: only uncompressed points.
    bytes[2592] = 0x02;
    assert!(PublicKey::from_bytes(&bytes).is_none());
    // A point that isn't on the curve.
    let mut off = key_bytes(&v, "test");
    let last = off.len() - 1;
    off[last] ^= 1;
    assert!(PublicKey::from_bytes(&off).is_none());
    assert!(PublicKey::from_base64(&v.keys.test.public_key).is_some());
    assert!(PublicKey::from_base64("not a key").is_none());
}

fn unhex(text: &str) -> Vec<u8> {
    assert_eq!(text.len() % 2, 0);
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
        .collect()
}

#[test]
fn the_keys_seeds_are_ml_dsas_and_p384s_sizes() {
    let v = vectors();
    for k in [&v.keys.test, &v.keys.root, &v.keys.other] {
        assert_eq!(unhex(&k.mldsa_seed).len(), 32);
        assert_eq!(unhex(&k.ecdsa_private).len(), 48);
    }
}

/// The signer for tests (the sign feature) signs every vector the vectors'
/// key signed exactly as Go did: deterministic ML-DSA-87 and RFC 6979 ECDSA.
#[cfg(feature = "sign")]
#[test]
fn the_test_signer_makes_the_vectors_signatures_byte_for_byte() {
    use passbundle_release_signature::sign::KeyPair;
    let v = vectors();
    let pair = |k: &Key| {
        let seed: [u8; 32] = unhex(&k.mldsa_seed).try_into().unwrap();
        let scalar: [u8; 48] = unhex(&k.ecdsa_private).try_into().unwrap();
        KeyPair::from_seeds(&seed, &scalar).unwrap()
    };
    for (name, k) in [
        ("test", &v.keys.test),
        ("root", &v.keys.root),
        ("other", &v.keys.other),
    ] {
        assert_eq!(pair(k).public_key(), key_bytes(&v, name), "{name}");
    }
    let test = pair(&v.keys.test);
    for s in v.signed.iter().filter(|s| s.name.ends_with(", as signed")) {
        assert_eq!(
            test.sign_file(purpose(&s.purpose), s.manifest.as_bytes()),
            s.signature,
            "{}",
            s.name
        );
    }
    let root = pair(&v.keys.root);
    for c in &v.certificates {
        let message = certificate_message(&key_bytes(&v, &c.key), &c.start, &c.end);
        assert_eq!(
            root.sign_file(Purpose::SigningKey, &message),
            c.signature,
            "{}",
            c.name
        );
    }
}
