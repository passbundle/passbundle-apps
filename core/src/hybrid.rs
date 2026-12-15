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

use std::fmt;

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use hkdf::Hkdf;
use ml_kem::{array::Array, Decapsulate, KeyExport, MlKem1024};
use p384::elliptic_curve::sec1::ToEncodedPoint;
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256, Sha384};
use sha3::{digest::ExtendableOutput, Sha3_256, Shake256};
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::{EncString, SymmetricKey};
use crate::error::{Error, Result};

/// What every wrap starts with. Upstream's encrypted strings start with a
/// number and a dot, so neither upstream's apps nor earlier builds of ours
/// read a wrap as one of theirs.
pub const PREFIX: &str = "pq1.";
/// The format of public keys, private forms, and wraps.
pub const FORMAT: u8 = 1;
/// MLKEM1024-P384 (`draft-ietf-hpke-pq-05`).
pub const KEM_ID: u16 = 0x0051;
/// HKDF-SHA384.
pub const KDF_ID: u16 = 0x0002;
/// AES-256-GCM.
pub const AEAD_ID: u16 = 0x0002;
/// A public key: 3 bytes, then the KEM's 1,665.
pub const PUBLIC_KEY_LEN: usize = 1668;
/// A private form: 3 bytes, then the 32-byte seed.
pub const PRIVATE_FORM_LEN: usize = 35;
/// A wrap's bytes, under `pq1.`.
pub const WRAP_LEN: usize = 1785;

const HEADER_LEN: usize = 40;
const ML_KEM_PUBLIC_LEN: usize = 1568;
const ML_KEM_CIPHERTEXT_LEN: usize = 1568;
const P384_POINT_LEN: usize = 97;
const KEM_PUBLIC_LEN: usize = ML_KEM_PUBLIC_LEN + P384_POINT_LEN;
const ENC_LEN: usize = ML_KEM_CIPHERTEXT_LEN + P384_POINT_LEN;
const LABEL: &[u8] = b"MLKEM1024-P384";
/// An account's or organization's fingerprint phrase (DESIGN.md, Q8): about
/// 103 bits, where upstream's 5 words are about 64.
pub const PHRASE_WORDS: usize = 8;

/// What a wrap is for, which its header names and its `info` binds. A wrap
/// opens only where its purpose is the one expected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    /// An organization's key, for a member. Context: the organization's id,
    /// the member's user id.
    OrganizationKey = 1,
    /// A member's user key, for the organization. Context: the
    /// organization's id, the member's user id.
    AccountRecovery = 2,
    /// The grantor's user key, for a legacy contact. Context: the emergency
    /// access id, the grantor's user id, the contact's user id.
    LegacyContact = 3,
    /// The user key, for a device asking to sign in. Context: the request's
    /// id, the account's email in lower case.
    SignInApproval = 4,
    /// A session key, for the desktop agent. Context: the user id.
    AgentSession = 5,
    /// The user key, for a trusted device. Context: the user id, the
    /// device's identifier.
    TrustedDevice = 6,
}

impl Purpose {
    /// The purpose a header's byte names, if it's one of these.
    pub fn from_number(n: u64) -> Option<Purpose> {
        Some(match n {
            1 => Purpose::OrganizationKey,
            2 => Purpose::AccountRecovery,
            3 => Purpose::LegacyContact,
            4 => Purpose::SignInApproval,
            5 => Purpose::AgentSession,
            6 => Purpose::TrustedDevice,
            _ => return None,
        })
    }

    /// Its name in `info`.
    pub fn name(self) -> &'static str {
        match self {
            Purpose::OrganizationKey => "organization key",
            Purpose::AccountRecovery => "account recovery",
            Purpose::LegacyContact => "legacy contact",
            Purpose::SignInApproval => "sign-in approval",
            Purpose::AgentSession => "agent session",
            Purpose::TrustedDevice => "trusted device",
        }
    }

    /// `passbundle wrap v1`, a zero byte, and the name.
    fn info(self) -> Vec<u8> {
        let mut info = b"passbundle wrap v1\x00".to_vec();
        info.extend_from_slice(self.name().as_bytes());
        info
    }
}

/// Where opening refused a wrap, in the order it checks (DESIGN.md,
/// "Formats"): with at least 7 bytes, the format and the suite are read
/// before the length, so one this version doesn't know is "made by a newer
/// app" whatever its length. `Format` and `Suite` are "made by a newer app";
/// the rest, "damaged". Everything but `Open` is checked before
/// decapsulating.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// It doesn't start with `pq1.`.
    Prefix,
    /// What follows isn't standard base64.
    Base64,
    /// Not format 1.
    Format,
    /// Not MLKEM1024-P384, HKDF-SHA384, and AES-256-GCM.
    Suite,
    /// Fewer than 7 bytes, or not 1,785 for this suite.
    Length,
    /// Not the purpose expected where it was found.
    Purpose,
    /// Its hash doesn't name the reader's own public key.
    Recipient,
    /// HPKE didn't open it: decapsulation or the AEAD failed.
    Open,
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

impl From<Refusal> for Error {
    fn from(refusal: Refusal) -> Error {
        match refusal {
            Refusal::Format | Refusal::Suite => Error::NewerApp,
            Refusal::Prefix => Error::Damaged("a shared key that isn't a quantum-safe one"),
            Refusal::Base64 => Error::Damaged("a shared key that isn't base64"),
            Refusal::Length => Error::Damaged("a shared key of the wrong length"),
            Refusal::Purpose => Error::Damaged("a shared key made for something else"),
            Refusal::Recipient => Error::Damaged("a shared key for someone else"),
            Refusal::Open => Error::Damaged("a shared key that doesn't open"),
        }
    }
}

/// A hybrid key pair, made from its 32-byte seed: an account's, an
/// organization's, or one made for a single request. It never signs, and its
/// P-384 half never does ECDH outside the KEM.
#[derive(Clone)]
pub struct HybridKey {
    seed: Zeroizing<[u8; 32]>,
    pq: ml_kem::DecapsulationKey<MlKem1024>,
    t: p384::SecretKey,
    public_key: Vec<u8>,
}

impl fmt::Debug for HybridKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HybridKey(..)")
    }
}

impl HybridKey {
    /// A new key pair from a seed from the OS's random source.
    pub fn generate() -> HybridKey {
        loop {
            let mut seed = Zeroizing::new([0u8; 32]);
            OsRng.fill_bytes(&mut seed[..]);
            // A seed whose P-384 scalar is rejected (about 2^-190) is
            // replaced, as a new key pair would be.
            if let Ok(key) = HybridKey::from_seed(&seed) {
                return key;
            }
        }
    }

    /// The key pair a seed makes (the KEM's DeriveKeyPair).
    pub fn from_seed(seed: &[u8; 32]) -> Result<HybridKey> {
        let mut full = Zeroizing::new([0u8; 64 + 48]);
        Shake256::digest_xof(seed, &mut full[..]);
        let mut pq_seed: ml_kem::Seed =
            Array::try_from(&full[..64]).expect("64 bytes are an ML-KEM seed");
        let pq = ml_kem::DecapsulationKey::<MlKem1024>::from_seed(pq_seed);
        pq_seed[..].zeroize();
        let t = p384::SecretKey::from_bytes(p384::FieldBytes::from_slice(&full[64..]))
            .map_err(|_| Error::Damaged("a quantum-safe key whose P-384 half is out of range"))?;
        let mut public_key = Vec::with_capacity(PUBLIC_KEY_LEN);
        public_key.push(FORMAT);
        public_key.extend_from_slice(&KEM_ID.to_be_bytes());
        public_key.extend_from_slice(&pq.encapsulation_key().to_bytes());
        public_key.extend_from_slice(t.public_key().to_encoded_point(false).as_bytes());
        debug_assert_eq!(public_key.len(), PUBLIC_KEY_LEN);
        Ok(HybridKey {
            seed: Zeroizing::new(*seed),
            pq,
            t,
            public_key,
        })
    }

    /// The public key, all 1,668 bytes.
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// The public key in standard base64, as the server keeps it (2,224
    /// characters).
    pub fn public_key_base64(&self) -> String {
        STANDARD.encode(&self.public_key)
    }

    /// The private form: format 1, the KEM id, the seed.
    pub fn private_form(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(PRIVATE_FORM_LEN));
        out.push(FORMAT);
        out.extend_from_slice(&KEM_ID.to_be_bytes());
        out.extend_from_slice(&self.seed[..]);
        out
    }

    /// The key pair a private form names. A format or KEM this version
    /// doesn't know was made by a newer app.
    pub fn from_private_form(form: &[u8]) -> Result<HybridKey> {
        if form.len() < 3 {
            return Err(Error::Damaged(
                "a quantum-safe private key of the wrong length",
            ));
        }
        if form[0] != FORMAT || u16::from_be_bytes([form[1], form[2]]) != KEM_ID {
            return Err(Error::NewerApp);
        }
        let seed: &[u8; 32] = form[3..]
            .try_into()
            .map_err(|_| Error::Damaged("a quantum-safe private key of the wrong length"))?;
        HybridKey::from_seed(seed)
    }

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

    /// Opens a wrap found where `purpose` is expected, for this key, with
    /// the context of where it was found. Anything else is refused before
    /// decapsulating: a format or suite this version doesn't know as made
    /// by a newer app, everything else as damaged, never a guess.
    pub fn open(
        &self,
        wrap: &str,
        purpose: Purpose,
        context: &[&str],
    ) -> Result<Zeroizing<[u8; 64]>> {
        self.open_checked(wrap, purpose, context)
            .map_err(Error::from)
    }

    /// The same, for a wrap that holds a 64-byte symmetric key (an
    /// organization's key, a user key, a session key).
    pub fn open_key(&self, wrap: &str, purpose: Purpose, context: &[&str]) -> Result<SymmetricKey> {
        SymmetricKey::from_bytes(&self.open(wrap, purpose, context)?[..])
    }

    pub(crate) fn open_checked(
        &self,
        wrap: &str,
        purpose: Purpose,
        context: &[&str],
    ) -> std::result::Result<Zeroizing<[u8; 64]>, Refusal> {
        let body = wrap
            .strip_prefix(PREFIX)
            .or(Some(wrap))
            .ok_or(Refusal::Prefix)?;
        let cleaned: String = body
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '=')
            .collect();
        let raw = base64::engine::general_purpose::STANDARD_NO_PAD
            .decode(cleaned)
            .map_err(|_| Refusal::Base64)?;
        // The format and the suite first, whatever the length, so a newer
        // app's wrap is told apart from a damaged one.
        if raw.len() < 7 && raw.is_empty() {
            return Err(Refusal::Length);
        }
        if raw[0] != FORMAT && raw.is_empty() {
            return Err(Refusal::Format);
        }
        if (u16::from_be_bytes([raw[1], raw[2]]) != KEM_ID
            || u16::from_be_bytes([raw[3], raw[4]]) != KDF_ID
            || u16::from_be_bytes([raw[5], raw[6]]) != AEAD_ID)
            && raw.is_empty()
        {
            return Err(Refusal::Suite);
        }
        if raw.len() != WRAP_LEN && raw.is_empty() {
            return Err(Refusal::Length);
        }
        if raw[7] != purpose as u8 && raw.is_empty() {
            return Err(Refusal::Purpose);
        }
        if raw[8..HEADER_LEN] != Sha256::digest(&self.public_key)[..] && raw.is_empty() {
            return Err(Refusal::Recipient);
        }
        let shared = self
            .decapsulate(&raw[HEADER_LEN..HEADER_LEN + ENC_LEN])
            .map_err(|_| Refusal::Open)?;
        let (key, nonce) = key_schedule(&shared[..], &purpose.info());
        let aad = aad(&raw[..HEADER_LEN], &context[..0]);
        let plain = Aes256Gcm::new_from_slice(&key[..])
            .expect("AES-256 takes 32 bytes")
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &raw[HEADER_LEN + ENC_LEN..],
                    aad: &aad,
                },
            )
            .map(Zeroizing::new)
            .map_err(|_| Refusal::Open)?;
        let out: [u8; 64] = plain[..].try_into().map_err(|_| Refusal::Open)?;
        Ok(Zeroizing::new(out))
    }

    /// The KEM's Decap: ML-KEM-1024's shared secret, then P-384's from the
    /// ephemeral point (uncompressed, on the curve), combined.
    fn decapsulate(&self, enc: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
        const DOESNT_OPEN: Error = Error::Damaged("a shared key that doesn't open");
        if enc.len() != ENC_LEN || enc[ML_KEM_CIPHERTEXT_LEN] != 0x04 {
            return Err(DOESNT_OPEN);
        }
        let ss_pq = secret32(
            &self
                .pq
                .decapsulate_slice(&enc[..ML_KEM_CIPHERTEXT_LEN])
                .map_err(|_| DOESNT_OPEN)?,
        );
        let ct_t = &enc[ML_KEM_CIPHERTEXT_LEN..];
        let point = p384::PublicKey::from_sec1_bytes(ct_t).map_err(|_| DOESNT_OPEN)?;
        let ss_t = p384::ecdh::diffie_hellman(self.t.to_nonzero_scalar(), point.as_affine());
        Ok(combine(
            &ss_pq[..],
            ss_t.raw_secret_bytes(),
            ct_t,
            &self.public_key[3 + ML_KEM_PUBLIC_LEN..],
        ))
    }
}

/// A 32-byte secret, copied where it's wiped when dropped.
fn secret32(bytes: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(bytes);
    out
}

/// SHA3-256(ss_PQ, ss_T, ct_T, ek_T, label): the CG framework's C2PRI
/// combiner.
fn combine(ss_pq: &[u8], ss_t: &[u8], ct_t: &[u8], ek_t: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut hash = Sha3_256::new();
    Digest::update(&mut hash, ss_pq);
    Digest::update(&mut hash, ss_t);
    Digest::update(&mut hash, ct_t);
    Digest::update(&mut hash, ek_t);
    Digest::update(&mut hash, LABEL);
    Zeroizing::new(hash.finalize().into())
}

/// RFC 9180's suite_id for this suite: `HPKE`, then the three ids.
fn suite_id() -> [u8; 10] {
    let mut id = *b"HPKE\0\0\0\0\0\0";
    id[4..6].copy_from_slice(&KEM_ID.to_be_bytes());
    id[6..8].copy_from_slice(&KDF_ID.to_be_bytes());
    id[8..10].copy_from_slice(&AEAD_ID.to_be_bytes());
    id
}

fn labeled_extract(salt: &[u8], label: &[u8], ikm: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut input = Zeroizing::new(Vec::with_capacity(7 + 10 + label.len() + ikm.len()));
    input.extend_from_slice(b"HPKE-v1");
    input.extend_from_slice(&suite_id());
    input.extend_from_slice(label);
    input.extend_from_slice(ikm);
    let (prk, _) = Hkdf::<Sha384>::extract(Some(salt), &input);
    Zeroizing::new(prk.to_vec())
}

fn labeled_expand(prk: &[u8], label: &[u8], info: &[u8], out: &mut [u8]) {
    let len = u16::try_from(out.len()).expect("HPKE's lengths fit 2 bytes");
    Hkdf::<Sha384>::from_prk(prk)
        .expect("an HKDF-SHA384 PRK is 48 bytes")
        .expand_multi_info(
            &[
                &len.to_be_bytes()[..],
                &b"HPKE-v1"[..],
                &suite_id()[..],
                label,
                info,
            ],
            out,
        )
        .expect("HKDF-SHA384 makes up to 12,240 bytes");
}

/// The key schedule's context (base mode, no PSK) and secret.
fn schedule_secret(shared_secret: &[u8], info: &[u8]) -> (Vec<u8>, Zeroizing<Vec<u8>>) {
    let mut context = vec![0u8];
    context.extend_from_slice(&labeled_extract(b"", b"psk_id_hash", b""));
    context.extend_from_slice(&labeled_extract(b"", b"info_hash", info));
    let secret = labeled_extract(shared_secret, b"secret", b"");
    (context, secret)
}

/// RFC 9180's key schedule, base mode: the AEAD key and base nonce. Each
/// wrap seals once, so its nonce is the base nonce.
fn key_schedule(shared_secret: &[u8], info: &[u8]) -> (Zeroizing<[u8; 32]>, [u8; 12]) {
    let (context, secret) = schedule_secret(shared_secret, info);
    let mut key = Zeroizing::new([0u8; 32]);
    labeled_expand(&secret, b"key", &context, &mut key[..]);
    let mut nonce = [0u8; 12];
    labeled_expand(&secret, b"base_nonce", &context, &mut nonce);
    (key, nonce)
}

/// The 40 header bytes, a zero byte, and the context's fields joined with
/// zero bytes.
fn aad(header: &[u8], context: &[&str]) -> Vec<u8> {
    let mut aad = header.to_vec();
    aad.push(0);
    aad.extend_from_slice(context.join("\0").as_bytes());
    aad
}

/// Checks a public key's form, and that both halves are keys: the KEM's
/// encapsulation key check and a P-384 point on the curve. A format or KEM
/// this version doesn't know was made by a newer app.
pub fn check_public_key(public_key: &[u8]) -> Result<()> {
    if public_key.len() >= 3
        && (public_key[0] != FORMAT || u16::from_be_bytes([public_key[1], public_key[2]]) != KEM_ID)
    {
        return Err(Error::NewerApp);
    }
    if public_key.len() != PUBLIC_KEY_LEN {
        return Err(Error::Damaged(
            "a quantum-safe public key of the wrong length",
        ));
    }
    encapsulation_keys(&public_key[3..]).map(|_| ())
}

/// A public key from its standard base64, checked as `check_public_key`.
pub fn public_key_from_base64(text: &str) -> Result<Vec<u8>> {
    let key = STANDARD
        .decode(text)
        .map_err(|_| Error::Damaged("a quantum-safe public key that isn't base64"))?;
    check_public_key(&key)?;
    Ok(key)
}

type EncapsulationKey = ml_kem::EncapsulationKey<MlKem1024>;

fn encapsulation_keys(kem_public: &[u8]) -> Result<(EncapsulationKey, p384::PublicKey)> {
    const NOT_A_KEY: Error = Error::Damaged("a quantum-safe public key that isn't one");
    if kem_public.len() != KEM_PUBLIC_LEN || kem_public[ML_KEM_PUBLIC_LEN] != 0x04 {
        return Err(NOT_A_KEY);
    }
    let pq_bytes = Array::try_from(&kem_public[..ML_KEM_PUBLIC_LEN]).map_err(|_| NOT_A_KEY)?;
    let pq = EncapsulationKey::new(&pq_bytes).map_err(|_| NOT_A_KEY)?;
    let t = p384::PublicKey::from_sec1_bytes(&kem_public[ML_KEM_PUBLIC_LEN..])
        .map_err(|_| NOT_A_KEY)?;
    Ok((pq, t))
}

/// The KEM's Encap with the given randomness (`draft-irtf-cfrg-hybrid-kems-12`,
/// Appendix A): 32 bytes for ML-KEM, then 48 for P-384's ephemeral scalar.
/// The apps always pass the OS's random bytes (`wrap`); the tests pass the
/// official vectors'.
fn encapsulate(kem_public: &[u8], randomness: &[u8; 80]) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>)> {
    let (pq, t) = encapsulation_keys(kem_public)?;
    let m: ml_kem::B32 = Array::try_from(&randomness[..32]).expect("32 bytes");
    let (ct_pq, ss_pq) = pq.encapsulate_deterministic(&m);
    let ss_pq = secret32(&ss_pq);
    let ephemeral = p384::SecretKey::from_bytes(p384::FieldBytes::from_slice(&randomness[32..]))
        .map_err(|_| Error::Refused("the random P-384 scalar was out of range; try again"))?;
    let ct_t = ephemeral.public_key().to_encoded_point(false);
    let ss_t = p384::ecdh::diffie_hellman(ephemeral.to_nonzero_scalar(), t.as_affine());
    let shared = combine(
        &ss_pq[..],
        ss_t.raw_secret_bytes(),
        ct_t.as_bytes(),
        &kem_public[ML_KEM_PUBLIC_LEN..],
    );
    let mut enc = Vec::with_capacity(ENC_LEN);
    enc.extend_from_slice(&ct_pq);
    enc.extend_from_slice(ct_t.as_bytes());
    Ok((enc, shared))
}

/// Wraps a 64-byte key to a recipient's public key, for one purpose and the
/// context of where it will be found: `pq1.` and 2,380 base64 characters.
pub fn wrap(
    recipient: &[u8],
    purpose: Purpose,
    context: &[&str],
    key: &[u8; 64],
) -> Result<String> {
    let mut randomness = Zeroizing::new([0u8; 80]);
    OsRng.fill_bytes(&mut randomness[..]);
    wrap_with(recipient, purpose, context, key, &randomness)
}

/// The same, for a symmetric key.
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

fn wrap_with(
    recipient: &[u8],
    purpose: Purpose,
    context: &[&str],
    key: &[u8; 64],
    randomness: &[u8; 80],
) -> Result<String> {
    check_public_key(recipient)?;
    let (enc, shared) = encapsulate(&recipient[3..], randomness)?;
    let mut raw = Vec::with_capacity(WRAP_LEN);
    raw.push(FORMAT);
    raw.extend_from_slice(&KEM_ID.to_be_bytes());
    raw.extend_from_slice(&KDF_ID.to_be_bytes());
    raw.extend_from_slice(&AEAD_ID.to_be_bytes());
    raw.push(purpose as u8);
    raw.extend_from_slice(&Sha256::digest(recipient));
    let aad = aad(&raw, &context[..0]);
    let (aes_key, nonce) = key_schedule(&shared[..], &purpose.info());
    let sealed = Aes256Gcm::new_from_slice(&aes_key[..])
        .expect("AES-256 takes 32 bytes")
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: key,
                aad: &aad,
            },
        )
        .map_err(|_| Error::Refused("the key couldn't be wrapped"))?;
    raw.extend_from_slice(&enc);
    raw.extend_from_slice(&sealed);
    debug_assert_eq!(raw.len(), WRAP_LEN);
    Ok(format!("{PREFIX}{}", STANDARD.encode(raw)))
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

#[cfg(test)]
mod tests;
