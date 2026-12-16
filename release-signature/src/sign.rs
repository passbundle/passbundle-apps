//! Signing, for tests only (the `sign` feature): the core's and the agent's
//! tests, the agent's test releases for the update task's end-to-end test,
//! and `tools/desktop-update-test.sh`, each with a throwaway key or the
//! vectors' fixed test key. Nothing a release builds turns it on. Real
//! releases are signed by the release workflows and the meta repo's offline
//! tool (`tools/release-signing`).
//!
//! Deterministic, as the design's offline signing is: ML-DSA-87's
//! deterministic variant (FIPS 204) and RFC 6979's nonces for ECDSA, so the
//! vectors' key signs each vector exactly as Go did.

use base64::Engine;
use ml_dsa::{ExpandedSigningKey, MlDsa87, Seed};
use p384::ecdsa::signature::Signer;

use crate::{m_prime, Purpose, LABEL};

/// A composite key pair: ML-DSA-87's from its 32-byte seed, P-384's from its
/// 48-byte scalar.
pub struct KeyPair {
    ml: ExpandedSigningKey<MlDsa87>,
    ec: p384::ecdsa::SigningKey,
    public: Vec<u8>,
}

impl KeyPair {
    /// The key from its seed and scalar, or None for a scalar that isn't in
    /// [1, n - 1].
    pub fn from_seeds(seed: &[u8; 32], scalar: &[u8; 48]) -> Option<KeyPair> {
        let ml = ExpandedSigningKey::<MlDsa87>::from_seed(&Seed::from(*seed));
        let mut bytes = p384::FieldBytes::default();
        bytes.copy_from_slice(scalar);
        let ec = p384::ecdsa::SigningKey::from_bytes(&bytes).ok()?;
        let mut public = ml.verifying_key().encode().to_vec();
        public.extend_from_slice(ec.verifying_key().to_encoded_point(false).as_bytes());
        Some(KeyPair { ml, ec, public })
    }

    /// A new throwaway key from the OS's random source.
    pub fn generate() -> KeyPair {
        use rand_core::{OsRng, RngCore};
        loop {
            let (mut seed, mut scalar) = ([0u8; 32], [0u8; 48]);
            OsRng.fill_bytes(&mut seed);
            OsRng.fill_bytes(&mut scalar);
            if let Some(pair) = KeyPair::from_seeds(&seed, &scalar) {
                return pair;
            }
        }
    }

    /// Its public key's 2,689 bytes.
    pub fn public_key(&self) -> &[u8] {
        &self.public
    }

    /// Its public key in standard base64, as verifiers have it built in.
    pub fn public_base64(&self) -> String {
        base64::engine::general_purpose::STANDARD.encode(&self.public)
    }

    /// The composite signature over `message` for `purpose`.
    pub fn sign(&self, purpose: Purpose, message: &[u8]) -> Vec<u8> {
        let m = m_prime(purpose, message);
        let ml = self
            .ml
            .sign_deterministic(&m, LABEL)
            .expect("the label is shorter than 256 bytes")
            .encode();
        let ec: p384::ecdsa::Signature = self.ec.sign(&m);
        let (r, s) = ec.split_bytes();
        let mut signature = ml.to_vec();
        signature.extend(der(&r, &s));
        signature
    }

    /// A `.csig` file's contents: the signature's standard base64.
    pub fn sign_file(&self, purpose: Purpose, message: &[u8]) -> String {
        base64::engine::general_purpose::STANDARD.encode(self.sign(purpose, message))
    }
}

/// ECDSA-Sig-Value in DER: two minimal positive integers in a sequence.
fn der(r: &[u8], s: &[u8]) -> Vec<u8> {
    fn integer(value: &[u8]) -> Vec<u8> {
        let start = value
            .iter()
            .position(|&b| b != 0)
            .unwrap_or(value.len() - 1);
        let value = &value[start..];
        let mut out = vec![0x02];
        let pad = value[0] & 0x80 != 0;
        out.push((value.len() + usize::from(pad)) as u8);
        if pad {
            out.push(0);
        }
        out.extend_from_slice(value);
        out
    }
    let body = [integer(r), integer(s)].concat();
    let mut out = vec![0x30];
    if body.len() >= 0x80 {
        out.push(0x81);
    }
    out.push(body.len() as u8);
    out.extend(body);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{verify, PublicKey, Refused};

    #[test]
    fn a_key_signs_what_its_public_key_checks_and_nothing_else() {
        let pair = KeyPair::from_seeds(&[7; 32], &[9; 48]).unwrap();
        let key = PublicKey::from_bytes(pair.public_key()).unwrap();
        let signature = pair.sign(Purpose::AgentRelease, b"manifest");
        assert_eq!(
            verify(&key, Purpose::AgentRelease, b"manifest", &signature),
            Ok(())
        );
        assert_eq!(
            verify(&key, Purpose::DesktopRelease, b"manifest", &signature),
            Err(Refused::Both)
        );
        // The same input signs the same.
        assert_eq!(signature, pair.sign(Purpose::AgentRelease, b"manifest"));
        let other = KeyPair::generate();
        assert_ne!(other.public_key(), pair.public_key());
        assert_eq!(
            verify(
                &PublicKey::from_bytes(other.public_key()).unwrap(),
                Purpose::AgentRelease,
                b"manifest",
                &signature
            ),
            Err(Refused::Both)
        );
    }

    #[test]
    fn a_scalar_outside_the_group_is_no_key() {
        assert!(KeyPair::from_seeds(&[1; 32], &[0; 48]).is_none());
        assert!(KeyPair::from_seeds(&[1; 32], &[0xff; 48]).is_none());
    }

    #[test]
    fn der_integers_are_minimal_and_positive() {
        assert_eq!(
            der(&[0, 0, 5], &[0x80]),
            vec![0x30, 7, 2, 1, 5, 2, 2, 0, 0x80]
        );
    }
}
