//! The user key's signing key and signed proofs (DESIGN.md in the meta repo,
//! "Getting back into a personal account", "What the server stores and
//! answers", "The user key's signing key"): every device that holds the user
//! key derives the same ECDSA P-384 signing key from it and the account's id.
//! The server keeps only the 97-byte uncompressed public key, and a device
//! proves it holds the user key by signing a fresh 32-byte server challenge
//! with the hash of what changes (`register`, `finish`, or `without-current`).
//! Also builds the message a phone's P-256 biometric reset key signs ("A
//! device that still unlocks", "The immediate reset, with a biometric key").
//!
//! Pinned by docs/vectors/recovery-code-v1.json in the meta repo, copied into
//! tests/vectors/recovery-code-v1.json.

use std::fmt;

use base64::{engine::general_purpose::STANDARD, Engine};
use hkdf::Hkdf;
use p256::PublicKey as P256PublicKey;
use p384::ecdsa::{
    signature::{Signer, Verifier},
    Signature, SigningKey as P384SigningKey, VerifyingKey,
};
use p384::elliptic_curve::{
    bigint::{Encoding, NonZero, U448},
    Curve,
};
use p384::{NistP384, PublicKey as P384PublicKey};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::SymmetricKey;
use crate::error::{Error, Result};
use crate::kdf::Kdf;
use crate::recovery_code::decode_strict_base64;

/// HKDF-SHA256's salt for deriving the user key's signing key; `info` is the
/// account's id.
pub const SIGNING_SALT: &str = "passbundle user key signing key v1";

/// What every message signed by the user key's signing key starts with.
pub const PROOF_LABEL: &str = "passbundle user key proof v1";

/// What the new master password values' hash starts with.
pub const VALUES_LABEL: &str = "passbundle new master password v1";

/// What every message signed by a phone's biometric reset key starts with.
pub const BIOMETRIC_LABEL: &str = "passbundle biometric reset v1";

/// 64 bits more than P-384's 384-bit order (FIPS 186-5, A.2.1).
const SEED_BYTES: usize = 56;
const SCALAR_BYTES: usize = 48;
/// SEC1 uncompressed P-384 point: 0x04, then x and y (48 bytes each).
const SIGNING_PUBLIC_KEY_BYTES: usize = 97;
/// SEC1 uncompressed P-256 point: 0x04, then x and y (32 bytes each).
const BIOMETRIC_PUBLIC_KEY_BYTES: usize = 65;
/// Fixed-width ECDSA P-384 signature: r then s, 48 bytes each.
const SIGNATURE_BYTES: usize = 96;

/// What a user key proof signature is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    /// Registering the signing key's public key on the server.
    Register,
    /// Finishing an account recovery request.
    Finish,
    /// Setting a new master password from a device that still unlocks.
    WithoutCurrent,
}

impl Purpose {
    /// Its wire name in the signed proof message.
    pub fn as_str(&self) -> &'static str {
        match self {
            Purpose::Register => "register",
            Purpose::Finish => "finish",
            Purpose::WithoutCurrent => "without-current",
        }
    }
}

/// The account's ECDSA P-384 signing key, derived from the user key and the
/// account's id. Never leaves the device.
#[derive(Clone, PartialEq, Eq)]
pub struct SigningKey(P384SigningKey);

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SigningKey(..)")
    }
}

impl SigningKey {
    /// Derives the account's signing key from `user_key` and `user_id` via
    /// HKDF-SHA256 to 56 bytes, reduced big-endian modulo `n - 1` plus 1 on
    /// P-384. Refuses an empty `user_id`.
    pub fn derive(user_key: &SymmetricKey, user_id: &str) -> Result<SigningKey> {
        if user_id.is_empty() {
            return Err(Error::Refused("the signing key needs the account's id"));
        }
        let seed = Self::seed(user_key, user_id);
        Ok(Self::from_seed(&seed))
    }

    pub(crate) fn seed(user_key: &SymmetricKey, user_id: &str) -> Zeroizing<[u8; 56]> {
        let ikm = user_key.to_bytes();
        let (mut prk, hkdf) = Hkdf::<Sha256>::extract(Some(SIGNING_SALT.as_bytes()), &ikm);
        let mut okm = Zeroizing::new([0u8; SEED_BYTES]);
        hkdf.expand(user_id.as_bytes(), &mut *okm)
            .expect("56 bytes is a valid HKDF length");
        prk.zeroize();
        okm
    }

    pub(crate) fn from_seed(seed: &[u8; 56]) -> SigningKey {
        let mut order_wide = [0u8; SEED_BYTES];
        order_wide[SEED_BYTES - SCALAR_BYTES..].copy_from_slice(&NistP384::ORDER.to_be_bytes());
        let n = U448::from_be_bytes(order_wide);
        let n_minus_one = Option::<NonZero<U448>>::from(NonZero::new(n.wrapping_sub(&U448::ONE)))
            .expect("P-384's order minus 1 is non-zero");

        let mut wide = U448::from_be_bytes(*seed);
        let mut reduced = wide.rem(&n_minus_one).wrapping_add(&U448::ONE);
        let mut reduced_bytes = Zeroizing::new(reduced.to_be_bytes());
        wide.zeroize();
        reduced.zeroize();

        let mut d = Zeroizing::new([0u8; SCALAR_BYTES]);
        d.copy_from_slice(&reduced_bytes[SEED_BYTES - SCALAR_BYTES..]);
        reduced_bytes.zeroize();

        let key = P384SigningKey::from_slice(&*d).expect("d is in 1..n");
        SigningKey(key)
    }

    #[cfg(test)]
    pub(crate) fn d_bytes(&self) -> Zeroizing<[u8; 48]> {
        let mut out = Zeroizing::new([0u8; SCALAR_BYTES]);
        out.copy_from_slice(&self.0.to_bytes());
        out
    }

    /// The 97-byte SEC1 uncompressed public key (`0x04`, then `x` and `y`).
    pub fn public_key(&self) -> [u8; 97] {
        self.0
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .try_into()
            .expect("an uncompressed P-384 public key is 97 bytes")
    }

    /// The uncompressed public key in standard base64, as `keykeeperSigningKey`
    /// and the registration request carry it.
    pub fn public_key_text(&self) -> String {
        STANDARD.encode(self.public_key())
    }

    /// Signs a user key proof message with ECDSA P-384 and SHA-384 using
    /// RFC 6979's deterministic nonces: `r` then `s`, 48 bytes each, not
    /// normalized to low `s`, encoded in standard base64.
    pub fn sign(
        &self,
        purpose: Purpose,
        user_id: &str,
        challenge: &[u8; 32],
        hash: &[u8; 32],
    ) -> String {
        let message = proof_message(purpose, user_id, challenge, hash);
        let signature: Signature = self.0.sign(&message);
        STANDARD.encode(signature.to_bytes())
    }
}

/// Formats KDF settings as `values_hash` takes them:
/// `type:iterations:memory:parallelism`, with memory (in MiB) and parallelism
/// empty for PBKDF2.
pub fn kdf_text(kdf: &Kdf) -> String {
    match *kdf {
        Kdf::Pbkdf2 { iterations } => format!("0:{iterations}::"),
        Kdf::Argon2id {
            iterations,
            memory_mib,
            parallelism,
        } => format!("1:{iterations}:{memory_mib}:{parallelism}"),
    }
}

/// The new values a `finish`, `without-current`, or biometric reset signature
/// binds, each as sent to the server. Absent fields are empty (`Default`).
/// Its `Debug` shows none of them: the master password's hash is among them.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct NewValues<'a> {
    /// The recovery request's id; empty for a reset from an unlocked device.
    pub request_id: &'a str,
    /// The new master password's login hash.
    pub master_password_hash: &'a str,
    /// The user key encrypted under the new stretched master key.
    pub key: &'a str,
    /// The KDF settings, as `kdf_text` formats them.
    pub kdf: &'a str,
    /// The new recovery code's proof hash, when sent.
    pub recovery_code_proof_hash: &'a str,
    /// The new recovery code's user key wrap, when sent.
    pub recovery_code_wrap: &'a str,
    /// Empty in every finish our apps send: a helper recovery's finish sends
    /// no new halves, as the recovered device remembers no list to check a
    /// helper key against (recovery_helpers.rs, `CheckedHelperKey`). The
    /// four helper fields stay in what's signed, empty, as for a recovery
    /// code; the vectors still sign some, for the format.
    pub helper_half_wrap: &'a str,
    /// Empty, as `helper_half_wrap`.
    pub server_half: &'a str,
    /// Empty, as `helper_half_wrap`.
    pub approval_key: &'a str,
    /// Empty, as `helper_half_wrap`.
    pub key_wrap: &'a str,
}

impl fmt::Debug for NewValues<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NewValues(..)")
    }
}

/// Hashes `VALUES_LABEL` and each field of `values` in order, each followed by
/// a zero byte, with SHA-256.
pub fn values_hash(values: &NewValues<'_>) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for part in [
        VALUES_LABEL,
        values.request_id,
        values.master_password_hash,
        values.key,
        values.kdf,
        values.recovery_code_proof_hash,
        values.recovery_code_wrap,
        values.helper_half_wrap,
        values.server_half,
        values.approval_key,
        values.key_wrap,
    ] {
        hasher.update(part.as_bytes());
        hasher.update([0u8]);
    }
    hasher.finalize().into()
}

/// Hashes a 97-byte signing public key with SHA-256, as a `register` proof
/// binds it.
pub fn register_hash(public_key: &[u8; 97]) -> [u8; 32] {
    Sha256::digest(public_key).into()
}

/// Builds the message the user key's signing key signs: `PROOF_LABEL`, the
/// purpose, and the account's id, each followed by a zero byte, then the
/// 32-byte challenge and the 32-byte hash.
pub fn proof_message(
    purpose: Purpose,
    user_id: &str,
    challenge: &[u8; 32],
    hash: &[u8; 32],
) -> Vec<u8> {
    let purpose = purpose.as_str();
    let mut out = Vec::with_capacity(
        PROOF_LABEL.len()
            + 1
            + purpose.len()
            + 1
            + user_id.len()
            + 1
            + challenge.len()
            + hash.len(),
    );
    for part in [PROOF_LABEL, purpose, user_id] {
        out.extend_from_slice(part.as_bytes());
        out.push(0);
    }
    out.extend_from_slice(challenge);
    out.extend_from_slice(hash);
    out
}

/// Checks whether `signature` (strict standard base64 of `r` then `s`, 96
/// bytes) verifies under `public_key` (97-byte uncompressed P-384 point on the
/// curve) for this purpose, non-empty `user_id`, 32-byte `challenge`, and
/// 32-byte `hash`. Returns `false` for anything malformed.
pub fn proof_checks(
    public_key: &[u8],
    purpose: Purpose,
    user_id: &str,
    challenge: &[u8],
    hash: &[u8],
    signature: &str,
) -> bool {
    if user_id.is_empty() || public_key.len() != SIGNING_PUBLIC_KEY_BYTES || public_key[0] != 0x04 {
        return false;
    }
    let (Ok(challenge), Ok(hash)) = (challenge.try_into(), hash.try_into()) else {
        return false;
    };
    let Some(sig_bytes) = decode_strict_base64(signature) else {
        return false;
    };
    if sig_bytes.len() != SIGNATURE_BYTES {
        return false;
    }
    let Ok(verifying_key) = VerifyingKey::from_sec1_bytes(public_key) else {
        return false;
    };
    let Ok(sig) = Signature::from_slice(&sig_bytes) else {
        return false;
    };
    let message = proof_message(purpose, user_id, challenge, hash);
    verifying_key.verify(&message, &sig).is_ok()
}

/// Parses a signing public key as the server takes it: strict standard base64
/// of a 97-byte uncompressed P-384 point (`0x04`, `x`, `y`) on the curve and
/// not the identity.
pub fn signing_public_key_from(value: &str) -> Option<[u8; 97]> {
    let bytes: [u8; SIGNING_PUBLIC_KEY_BYTES] = decode_strict_base64(value)?.try_into().ok()?;
    if bytes[0] != 0x04 {
        return None;
    }
    P384PublicKey::from_sec1_bytes(&bytes).ok()?;
    Some(bytes)
}

/// Parses a biometric reset public key as the server takes it: strict standard
/// base64 of a 65-byte uncompressed P-256 point (`0x04`, `x`, `y`) on the curve
/// and not the identity.
pub fn biometric_public_key_from(value: &str) -> Option<[u8; 65]> {
    let bytes: [u8; BIOMETRIC_PUBLIC_KEY_BYTES] = decode_strict_base64(value)?.try_into().ok()?;
    if bytes[0] != 0x04 {
        return None;
    }
    P256PublicKey::from_sec1_bytes(&bytes).ok()?;
    Some(bytes)
}

/// Builds the message a phone's biometric reset key signs: `BIOMETRIC_LABEL`,
/// the account's id, and the device's identifier, each followed by a zero byte,
/// then the 32-byte challenge and the 32-byte values' hash.
pub fn biometric_message(
    user_id: &str,
    device_id: &str,
    challenge: &[u8; 32],
    hash: &[u8; 32],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        BIOMETRIC_LABEL.len()
            + 1
            + user_id.len()
            + 1
            + device_id.len()
            + 1
            + challenge.len()
            + hash.len(),
    );
    for part in [BIOMETRIC_LABEL, user_id, device_id] {
        out.extend_from_slice(part.as_bytes());
        out.push(0);
    }
    out.extend_from_slice(challenge);
    out.extend_from_slice(hash);
    out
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

    fn b64_32(value: &Value) -> [u8; 32] {
        decode_strict_base64(value.as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap()
    }

    fn hex_32(value: &Value) -> [u8; 32] {
        hex(value).try_into().unwrap()
    }

    fn purpose_of(text: &str) -> Purpose {
        match text {
            "register" => Purpose::Register,
            "finish" => Purpose::Finish,
            "without-current" => Purpose::WithoutCurrent,
            other => panic!("unexpected purpose {other}"),
        }
    }

    fn values_from(v: &Value) -> NewValues<'_> {
        NewValues {
            request_id: v["requestId"].as_str().unwrap_or(""),
            master_password_hash: v["masterPasswordHash"].as_str().unwrap_or(""),
            key: v["key"].as_str().unwrap_or(""),
            kdf: v["kdf"].as_str().unwrap_or(""),
            recovery_code_proof_hash: v["recoveryCodeProofHash"].as_str().unwrap_or(""),
            recovery_code_wrap: v["recoveryCodeWrap"].as_str().unwrap_or(""),
            helper_half_wrap: v["helperHalfWrap"].as_str().unwrap_or(""),
            server_half: v["serverHalf"].as_str().unwrap_or(""),
            approval_key: v["approvalKey"].as_str().unwrap_or(""),
            key_wrap: v["keyWrap"].as_str().unwrap_or(""),
        }
    }

    fn signing_key_named(v: &Value, name: &str) -> SigningKey {
        let entry = v["signingKeys"]
            .as_array()
            .unwrap()
            .iter()
            .find(|k| k["name"].as_str() == Some(name))
            .unwrap();
        let user_key = SymmetricKey::from_bytes(&hex(&entry["userKey"])).unwrap();
        SigningKey::derive(&user_key, entry["userId"].as_str().unwrap()).unwrap()
    }

    #[test]
    fn derivation_labels_match_the_vectors_and_keep_domains_apart() {
        let v = vectors();
        assert_eq!(v["derivation"]["signingSalt"], SIGNING_SALT);
        assert_eq!(v["derivation"]["proofLabel"], PROOF_LABEL);
        assert_eq!(v["derivation"]["valuesLabel"], VALUES_LABEL);
        assert_eq!(v["derivation"]["biometricLabel"], BIOMETRIC_LABEL);
        assert_ne!(SIGNING_SALT, PROOF_LABEL);
        assert_ne!(PROOF_LABEL, VALUES_LABEL);
        assert_ne!(PROOF_LABEL, BIOMETRIC_LABEL);
        assert_ne!(VALUES_LABEL, BIOMETRIC_LABEL);
    }

    #[test]
    fn signing_keys_derive_the_vectors_seed_scalar_and_public_key_and_refuse_an_empty_id() {
        let v = vectors();
        for entry in v["signingKeys"].as_array().unwrap() {
            let name = entry["name"].as_str().unwrap();
            let user_id = entry["userId"].as_str().unwrap();
            let user_key = SymmetricKey::from_bytes(&hex(&entry["userKey"])).unwrap();

            let seed = SigningKey::seed(&user_key, user_id);
            assert_eq!(&seed[..], hex(&entry["okm"]).as_slice(), "{name}");

            let key = SigningKey::derive(&user_key, user_id).unwrap();
            assert_eq!(&key.d_bytes()[..], hex(&entry["d"]).as_slice(), "{name}");
            assert_eq!(
                key.public_key_text(),
                entry["publicKey"].as_str().unwrap(),
                "{name}"
            );
            assert_eq!(SigningKey::from_seed(&seed), key, "{name}");
            assert_eq!(format!("{key:?}"), "SigningKey(..)");

            let other =
                SigningKey::derive(&user_key, "00000000-0000-4000-8000-000000000001").unwrap();
            assert_ne!(other.d_bytes(), key.d_bytes(), "{name}");
            assert_ne!(other.public_key(), key.public_key(), "{name}");
        }

        let user_key = SymmetricKey::from_bytes(&hex(&v["signingKeys"][0]["userKey"])).unwrap();
        let err = SigningKey::derive(&user_key, "").unwrap_err();
        assert!(!err.to_string().is_empty());
    }

    #[test]
    fn challenges_hash_build_messages_sign_byte_for_byte_and_verify() {
        let v = vectors();
        for entry in v["challenges"].as_array().unwrap() {
            let name = entry["name"].as_str().unwrap();
            let key = signing_key_named(&v, entry["signingKey"].as_str().unwrap());
            let purpose_str = entry["purpose"].as_str().unwrap();
            let purpose = purpose_of(purpose_str);
            assert_eq!(purpose.as_str(), purpose_str);
            let user_id = entry["userId"].as_str().unwrap();
            let challenge = b64_32(&entry["challenge"]);

            let computed_hash = match purpose {
                Purpose::Register => {
                    assert!(entry["values"].is_null(), "{name}");
                    register_hash(&key.public_key())
                }
                Purpose::Finish | Purpose::WithoutCurrent => {
                    values_hash(&values_from(&entry["values"]))
                }
            };
            let expected_hash = hex_32(&entry["hash"]);
            assert_eq!(computed_hash, expected_hash, "{name}");

            let message = proof_message(purpose, user_id, &challenge, &computed_hash);
            assert_eq!(message, hex(&entry["message"]), "{name}");

            let signature = key.sign(purpose, user_id, &challenge, &computed_hash);
            let expected_sig = entry["signature"].as_str().unwrap();
            assert_eq!(signature, expected_sig, "{name}");
            assert!(
                proof_checks(
                    &key.public_key(),
                    purpose,
                    user_id,
                    &challenge,
                    &computed_hash,
                    expected_sig,
                ),
                "{name}"
            );
        }
    }

    #[test]
    fn signature_refusals_and_malformed_proof_inputs_do_not_check() {
        let v = vectors();
        for entry in v["signatureRefusals"].as_array().unwrap() {
            let name = entry["name"].as_str().unwrap();
            let key = signing_key_named(&v, entry["signingKey"].as_str().unwrap());
            let purpose = purpose_of(entry["purpose"].as_str().unwrap());
            let user_id = entry["userId"].as_str().unwrap();
            let challenge = b64_32(&entry["challenge"]);
            let hash = hex_32(&entry["hash"]);
            let signature = entry["signature"].as_str().unwrap();
            assert!(
                !proof_checks(
                    &key.public_key(),
                    purpose,
                    user_id,
                    &challenge,
                    &hash,
                    signature,
                ),
                "{name}"
            );
        }

        let valid = &v["challenges"][1];
        let key = signing_key_named(&v, valid["signingKey"].as_str().unwrap());
        let pub_key = key.public_key();
        let purpose = purpose_of(valid["purpose"].as_str().unwrap());
        let user_id = valid["userId"].as_str().unwrap();
        let challenge = b64_32(&valid["challenge"]);
        let hash = hex_32(&valid["hash"]);
        let sig = valid["signature"].as_str().unwrap();
        assert!(proof_checks(
            &pub_key, purpose, user_id, &challenge, &hash, sig
        ));

        // Signature not 96 bytes.
        let short_sig = STANDARD.encode([0u8; 95]);
        let long_sig = STANDARD.encode([0u8; 97]);
        assert!(!proof_checks(
            &pub_key, purpose, user_id, &challenge, &hash, &short_sig
        ));
        assert!(!proof_checks(
            &pub_key, purpose, user_id, &challenge, &hash, &long_sig
        ));
        assert!(!proof_checks(
            &pub_key, purpose, user_id, &challenge, &hash, ""
        ));

        // Signature not strict standard base64 (base64url or whitespace).
        let url_sig = sig.replace('+', "-").replace('/', "_");
        assert_ne!(url_sig, sig);
        assert!(!proof_checks(
            &pub_key, purpose, user_id, &challenge, &hash, &url_sig
        ));
        assert!(!proof_checks(
            &pub_key,
            purpose,
            user_id,
            &challenge,
            &hash,
            &format!(" {sig}"),
        ));

        // Key not 97 bytes or off the curve.
        assert!(!proof_checks(
            &pub_key[..96],
            purpose,
            user_id,
            &challenge,
            &hash,
            sig
        ));
        let mut off_curve = pub_key;
        off_curve[96] ^= 1;
        assert!(!proof_checks(
            &off_curve, purpose, user_id, &challenge, &hash, sig
        ));

        // Challenge or hash not 32 bytes, or empty user_id.
        assert!(!proof_checks(
            &pub_key,
            purpose,
            user_id,
            &challenge[..31],
            &hash,
            sig
        ));
        assert!(!proof_checks(
            &pub_key,
            purpose,
            user_id,
            &challenge,
            &hash[..31],
            sig
        ));
        assert!(!proof_checks(&pub_key, purpose, "", &challenge, &hash, sig));
    }

    #[test]
    fn kdf_text_formats_both_kdfs_and_values_hash_binds_every_field() {
        assert_eq!(
            kdf_text(&Kdf::Pbkdf2 {
                iterations: 600_000
            }),
            "0:600000::"
        );
        assert_eq!(
            kdf_text(&Kdf::Argon2id {
                iterations: 6,
                memory_mib: 64,
                parallelism: 4,
            }),
            "1:6:64:4"
        );

        let full = NewValues {
            request_id: "req-1",
            master_password_hash: "mph-1",
            key: "2.iv|data|mac",
            kdf: "1:6:64:4",
            recovery_code_proof_hash: "proof-hash-1",
            recovery_code_wrap: "2.wrap-1",
            helper_half_wrap: "pq1.half-1",
            server_half: "server-half-1",
            approval_key: "approval-1",
            key_wrap: "2.key-wrap-1",
        };
        let base = values_hash(&full);
        let edited = [
            NewValues {
                request_id: "req-2",
                ..full
            },
            NewValues {
                master_password_hash: "mph-2",
                ..full
            },
            NewValues {
                key: "2.iv|data|mac-2",
                ..full
            },
            NewValues {
                kdf: "0:600000::",
                ..full
            },
            NewValues {
                recovery_code_proof_hash: "proof-hash-2",
                ..full
            },
            NewValues {
                recovery_code_wrap: "2.wrap-2",
                ..full
            },
            NewValues {
                helper_half_wrap: "pq1.half-2",
                ..full
            },
            NewValues {
                server_half: "server-half-2",
                ..full
            },
            NewValues {
                approval_key: "approval-2",
                ..full
            },
            NewValues {
                key_wrap: "2.key-wrap-2",
                ..full
            },
        ];
        let mut hashes = vec![base];
        for variant in &edited {
            let h = values_hash(variant);
            assert!(!hashes.contains(&h));
            hashes.push(h);
        }

        // Field boundaries cannot shift across the zero-byte terminator.
        let left = values_hash(&NewValues {
            request_id: "ab",
            master_password_hash: "c",
            ..NewValues::default()
        });
        let right = values_hash(&NewValues {
            request_id: "a",
            master_password_hash: "bc",
            ..NewValues::default()
        });
        assert_ne!(left, right);

        // Absent fields left to Default hash as empty, matching the vectors'
        // without-current challenge.
        let v = vectors();
        let without_current = &v["challenges"][3];
        let minimal = NewValues {
            master_password_hash: without_current["values"]["masterPasswordHash"]
                .as_str()
                .unwrap(),
            key: without_current["values"]["key"].as_str().unwrap(),
            kdf: without_current["values"]["kdf"].as_str().unwrap(),
            ..NewValues::default()
        };
        assert_eq!(values_hash(&minimal), hex_32(&without_current["hash"]));
    }

    #[test]
    fn public_key_forms_accept_only_uncompressed_points_on_their_curves() {
        let v = vectors();
        for entry in v["publicKeyForms"]["signingKeys"].as_array().unwrap() {
            let name = entry["name"].as_str().unwrap();
            let value = entry["value"].as_str().unwrap();
            let parsed = signing_public_key_from(value);
            if entry["valid"].as_bool().unwrap() {
                let expected: [u8; SIGNING_PUBLIC_KEY_BYTES] =
                    STANDARD.decode(value).unwrap().try_into().unwrap();
                assert_eq!(parsed, Some(expected), "{name}");
            } else {
                assert_eq!(parsed, None, "{name}");
            }
        }

        for entry in v["publicKeyForms"]["biometricKeys"].as_array().unwrap() {
            let name = entry["name"].as_str().unwrap();
            let value = entry["value"].as_str().unwrap();
            let parsed = biometric_public_key_from(value);
            if entry["valid"].as_bool().unwrap() {
                let expected: [u8; BIOMETRIC_PUBLIC_KEY_BYTES] =
                    STANDARD.decode(value).unwrap().try_into().unwrap();
                assert_eq!(parsed, Some(expected), "{name}");
            } else {
                assert_eq!(parsed, None, "{name}");
            }
        }
    }

    #[test]
    fn biometric_reset_message_matches_the_vector_verifies_and_refuses_others() {
        use p256::ecdsa::{
            signature::Verifier as _, Signature as P256Signature, SigningKey as P256SigningKey,
            VerifyingKey as P256VerifyingKey,
        };

        let v = vectors();
        let bio = &v["biometric"];
        let pub_bytes = biometric_public_key_from(bio["publicKey"].as_str().unwrap()).unwrap();
        let priv_key = P256SigningKey::from_slice(&hex(&bio["privateKey"])).unwrap();
        assert_eq!(
            priv_key.verifying_key().to_encoded_point(false).as_bytes(),
            &pub_bytes[..]
        );
        let verifying_key = P256VerifyingKey::from_sec1_bytes(&pub_bytes).unwrap();

        let hash = values_hash(&values_from(&bio["values"]));
        assert_eq!(hash, hex_32(&bio["hash"]));

        let user_id = bio["userId"].as_str().unwrap();
        let device_id = bio["deviceId"].as_str().unwrap();
        let challenge = b64_32(&bio["challenge"]);
        let message = biometric_message(user_id, device_id, &challenge, &hash);
        assert_eq!(message, hex(&bio["message"]));

        let sig_bytes = decode_strict_base64(bio["signature"].as_str().unwrap()).unwrap();
        let signature = P256Signature::from_slice(&sig_bytes).unwrap();
        assert!(verifying_key.verify(&message, &signature).is_ok());

        for refusal in bio["refusals"].as_array().unwrap() {
            let name = refusal["name"].as_str().unwrap();
            let msg = biometric_message(
                refusal["userId"].as_str().unwrap(),
                refusal["deviceId"].as_str().unwrap(),
                &b64_32(&refusal["challenge"]),
                &hex_32(&refusal["hash"]),
            );
            let verified = decode_strict_base64(refusal["signature"].as_str().unwrap())
                .and_then(|bytes| P256Signature::from_slice(&bytes).ok())
                .is_some_and(|sig| verifying_key.verify(&msg, &sig).is_ok());
            assert!(!verified, "{name}");
        }

        // Domain separation: neither message ever starts with the other's label.
        for purpose in [Purpose::Register, Purpose::Finish, Purpose::WithoutCurrent] {
            let proof_msg = proof_message(purpose, user_id, &challenge, &hash);
            assert!(!message.starts_with(PROOF_LABEL.as_bytes()));
            assert!(!proof_msg.starts_with(BIOMETRIC_LABEL.as_bytes()));
        }
    }
}
