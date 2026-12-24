//! Recovery helpers (DESIGN.md in the meta repo, "Getting back into a
//! personal account", "Recovery helpers"): the encryption for someone the
//! person names to approve getting back in from the helper's own device,
//! without ever seeing the vault.
//!
//! For each entry (one helper's helping device), the person's device makes
//! two random 64-byte halves. The recovery key is HKDF-SHA256 of both, in
//! order, for that entry and person, and the user key is kept under it as a
//! type 2 string (the key wrap). The helper's half is wrapped to the helper
//! key of that device (a hybrid wrap of purpose 7); the server's half is
//! sealed by the server. The approval key, from the helper's half alone, MACs
//! every message the helper's device sends about a request and its check-ins.
//! When a helper approves, their device hands its half to the request's own
//! key (purpose 8); after the wait, the asking device opens it, makes the
//! recovery key with the server's half, opens the key wrap, and keeps the
//! user key only if the account's key pair it opens has the SHA-256 the
//! number bound.
//!
//! Keys are checked with bound comparisons: six digits from a commitment and
//! both devices' nonces, every other input frozen first, in an order each
//! device keeps on its own disk (`TyperOrder`, `ShowerOrder`, `KeptOrder`).
//! The helper's device pins each person it helps under a key from its helper
//! key's seed (`Pin`); the person's devices keep one list of helpers under
//! the user key with a counter (`HelperList`) and refuse an older one.
//!
//! A half is sealed only to a key one of two checks made: the list the
//! device remembers holding it for that entry, or a comparison whose number
//! just matched (`CheckedHelperKey`, `CheckedRequestKey`). Nothing makes
//! one from a key the server names, so a helper recovery's finish, whose
//! device remembers no list, sends no new halves.
//!
//! Pinned by docs/vectors/recovery-helpers-v1.json in the meta repo, copied
//! into tests/vectors/. The server's seal of its half and of the approval key
//! is the server's alone: the core never holds the seal key.

use std::hint::black_box;

use base64::{engine::general_purpose::STANDARD, Engine};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::crypto::{EncString, SymmetricKey};
use crate::error::{Error, Result};
use crate::hybrid::{self, HybridKey, Purpose};
use crate::store::Store;

/// The recovery key's HKDF salt.
pub const HELPER_SALT: &str = "passbundle recovery helper v1";
/// The approval key's HKDF salt, a string of its own, not a MAC's label.
pub const APPROVAL_SALT: &str = "passbundle helper approval key v1";
/// The approval's number and commitments.
pub const NUMBER_LABEL: &str = "passbundle helper number v1";
/// The confirmation's number and commitments.
pub const CONFIRM_LABEL: &str = "passbundle helper confirm v1";
/// The person's helper list.
pub const LIST_LABEL: &str = "passbundle helper list v1";
/// The helper's pin of a person: its plaintext's label and its key's salt.
pub const PIN_LABEL: &str = "passbundle helped pin v1";
/// A helping device's check-in.
pub const ALIVE_LABEL: &str = "passbundle helper alive v1";
/// The MAC on opening a request.
pub const OPEN_LABEL: &str = "passbundle helper open v1";
/// The MAC on approving one.
pub const APPROVE_LABEL: &str = "passbundle helper approval v1";
/// The MAC on denying one.
pub const DENY_LABEL: &str = "passbundle helper deny v1";
/// The MAC on a wrong number.
pub const WRONG_NUMBER_LABEL: &str = "passbundle helper wrong number v1";
/// How many digits a comparison's number has.
pub const DIGITS: usize = 6;
/// The most rounds a comparison has.
pub const ROUNDS: u8 = 3;
/// The most rounds a typer counts for one helper key of an entry, and for
/// the entry across all its keys, between matches; and for a request.
pub const ROUNDS_PER_KEY: u8 = 3;
pub const ROUNDS_PER_ENTRY: u8 = 6;
pub const ROUNDS_PER_REQUEST: u8 = 3;

/// What the asking device says when the user key it opened doesn't open the
/// account's key pair with the hash its number bound.
pub const NOT_YOUR_KEYS: &str = "These keys aren't your account's, so nothing was kept.";
/// What a device says when asked to wrap to a key other than the one it
/// checked, or for another entry.
pub const NOT_THE_CHECKED_KEY: &str = "That isn't the key that was checked, so nothing was sent.";

const HALF_BYTES: usize = 64;

type HmacSha256 = Hmac<Sha256>;

/// SHA-256 of a hybrid public key's 1,668 bytes, as every number, pin, list,
/// and wrap context names a key.
pub fn key_sha256(public_key: &[u8]) -> [u8; 32] {
    Sha256::digest(public_key).into()
}

/// Lowercase hex, as a wrap's context writes a key's hash.
fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    bytes
        .iter()
        .flat_map(|b| [DIGITS[usize::from(b >> 4)], DIGITS[usize::from(b & 15)]])
        .map(char::from)
        .collect()
}

/// Compares in time that doesn't depend on where they differ.
fn same(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let differ = a
        .iter()
        .zip(b)
        .fold(0u8, |differ, (x, y)| differ | black_box(x ^ y));
    black_box(differ) == 0
}

/// A field followed by a zero byte, as every hashed or MAC'd string is.
fn field(out: &mut Vec<u8>, text: &str) {
    out.extend_from_slice(text.as_bytes());
    out.push(0);
}

fn hkdf_into(ikm: &[u8], salt: &str, info: &[u8], out: &mut [u8]) {
    Hkdf::<Sha256>::new(Some(salt.as_bytes()), ikm)
        .expand(info, out)
        .expect("HKDF-SHA256 makes up to 8,160 bytes");
}

/// The entry's id, a zero byte, and the person's id: the info of both keys
/// made from the halves.
fn entry_info(entry_id: &str, person_id: &str) -> Vec<u8> {
    let mut info = entry_id.as_bytes().to_vec();
    info.push(0);
    info.extend_from_slice(person_id.as_bytes());
    info
}

/// 32 bytes from their standard base64, as the server sends nonces,
/// commitments, MACs, and challenges: anything else is refused.
pub fn thirty_two_bytes(text: &str) -> Result<[u8; 32]> {
    STANDARD
        .decode(text)
        .ok()
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        .ok_or(Error::Damaged("a value that isn't 32 bytes of base64"))
}

/// One of an entry's two 64-byte halves: the helper's or the server's.
pub struct Half(Zeroizing<[u8; HALF_BYTES]>);

impl Half {
    /// A new half from the OS's random source.
    pub fn generate() -> Half {
        let mut bytes = Zeroizing::new([0u8; HALF_BYTES]);
        OsRng.fill_bytes(&mut bytes[..]);
        Half(bytes)
    }

    /// A half from its 64 bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Half> {
        let array: [u8; HALF_BYTES] = bytes
            .try_into()
            .map_err(|_| Error::Damaged("a helper's half of the wrong length"))?;
        Ok(Half(Zeroizing::new(array)))
    }

    /// A half from its standard base64, as the server hands back its own.
    pub fn from_base64(text: &str) -> Result<Half> {
        let bytes = Zeroizing::new(
            STANDARD
                .decode(text)
                .map_err(|_| Error::Damaged("a helper's half that isn't base64"))?,
        );
        Half::from_bytes(&bytes)
    }

    /// Its standard base64, to send the server's half to the server.
    pub fn to_base64(&self) -> Zeroizing<String> {
        Zeroizing::new(STANDARD.encode(&self.0[..]))
    }

    fn bytes(&self) -> &[u8; HALF_BYTES] {
        &self.0
    }
}

/// An entry's two new halves: the helper's, then the server's.
pub fn new_halves() -> (Half, Half) {
    (Half::generate(), Half::generate())
}

/// The recovery key: HKDF-SHA256 of the helper's half then the server's
/// half, for one entry and person, 64 bytes. Neither half opens anything
/// alone, nor in the other order, nor for another entry or person.
pub fn recovery_key(
    helper_half: &Half,
    server_half: &Half,
    entry_id: &str,
    person_id: &str,
) -> SymmetricKey {
    let mut both = Zeroizing::new([0u8; 2 * HALF_BYTES]);
    both[..HALF_BYTES].copy_from_slice(helper_half.bytes());
    both[HALF_BYTES..].copy_from_slice(server_half.bytes());
    let mut key = Zeroizing::new([0u8; 64]);
    hkdf_into(
        &both[..],
        HELPER_SALT,
        &entry_info(entry_id, person_id),
        &mut key[..],
    );
    SymmetricKey::from_bytes(&key[..]).expect("64 bytes are a symmetric key")
}

/// The user key as a type 2 string under the recovery key, which the server
/// keeps.
pub fn key_wrap(recovery_key: &SymmetricKey, user_key: &SymmetricKey) -> EncString {
    recovery_key.encrypt(&user_key.to_bytes())
}

/// The user key from the key wrap. A wrong half, entry, or person fails the
/// wrap's MAC.
pub fn open_key_wrap(recovery_key: &SymmetricKey, key_wrap: &str) -> Result<SymmetricKey> {
    EncString::parse(key_wrap)?.decrypt_key(recovery_key)
}

/// The approval key, from the helper's half alone: what every message the
/// helper's device sends is MAC'd under, and what the person's device sends
/// the server once, for it to seal.
pub struct ApprovalKey(Zeroizing<[u8; 32]>);

/// What a helper's device says about a request, each with a MAC of its own.
pub enum Message<'a> {
    /// Opening it, over the commitment it stored.
    Open(&'a [u8; 32]),
    /// Approving it, over the number's hash.
    Approve(&'a Number),
    /// A number that didn't match, over the number's hash.
    WrongNumber(&'a Number),
    /// Saying no.
    Deny,
}

impl ApprovalKey {
    /// HKDF-SHA256 of the helper's half, for one entry and person, 32 bytes.
    pub fn new(helper_half: &Half, entry_id: &str, person_id: &str) -> ApprovalKey {
        let mut key = Zeroizing::new([0u8; 32]);
        hkdf_into(
            &helper_half.bytes()[..],
            APPROVAL_SALT,
            &entry_info(entry_id, person_id),
            &mut key[..],
        );
        ApprovalKey(key)
    }

    /// Its standard base64, sent once when the person confirms the helper.
    pub fn to_base64(&self) -> Zeroizing<String> {
        Zeroizing::new(STANDARD.encode(&self.0[..]))
    }

    fn hmac(&self) -> HmacSha256 {
        <HmacSha256 as Mac>::new_from_slice(&self.0[..]).expect("HMAC takes any key length")
    }

    fn message(
        &self,
        request_id: &str,
        entry_id: &str,
        round: u8,
        message: &Message,
    ) -> HmacSha256 {
        let (label, extra): (&str, &[u8]) = match message {
            Message::Open(commitment) => (OPEN_LABEL, &commitment[..]),
            Message::Approve(number) => (APPROVE_LABEL, &number.0[..]),
            Message::WrongNumber(number) => (WRONG_NUMBER_LABEL, &number.0[..]),
            Message::Deny => (DENY_LABEL, &[]),
        };
        let mut input = Vec::new();
        field(&mut input, label);
        field(&mut input, request_id);
        field(&mut input, entry_id);
        input.push(round);
        input.extend_from_slice(extra);
        let mut mac = self.hmac();
        mac.update(&input);
        mac
    }

    /// The MAC on a message about a request: HMAC-SHA256 over its kind's
    /// label, the request's id, and the entry's id (each followed by a zero
    /// byte), the round, and what that kind binds.
    pub fn mac(&self, request_id: &str, entry_id: &str, round: u8, message: &Message) -> [u8; 32] {
        self.message(request_id, entry_id, round, message)
            .finalize()
            .into_bytes()
            .into()
    }

    /// Whether a message's MAC checks, in constant time, as the server
    /// checks each one.
    pub fn checks(
        &self,
        request_id: &str,
        entry_id: &str,
        round: u8,
        message: &Message,
        mac: &[u8],
    ) -> bool {
        self.message(request_id, entry_id, round, message)
            .verify_slice(mac)
            .is_ok()
    }

    fn alive(&self, entry_id: &str, challenge: &[u8; 32]) -> HmacSha256 {
        let mut input = Vec::new();
        field(&mut input, ALIVE_LABEL);
        field(&mut input, entry_id);
        input.extend_from_slice(challenge);
        let mut mac = self.hmac();
        mac.update(&input);
        mac
    }

    /// A helping device's check-in for one entry: HMAC-SHA256 over
    /// `passbundle helper alive v1` and the entry's id (each followed by a
    /// zero byte), then the server's fresh 32-byte challenge.
    pub fn alive_mac(&self, entry_id: &str, challenge: &[u8; 32]) -> [u8; 32] {
        self.alive(entry_id, challenge)
            .finalize()
            .into_bytes()
            .into()
    }

    /// Whether a check-in's MAC checks, in constant time.
    pub fn alive_checks(&self, entry_id: &str, challenge: &[u8; 32], mac: &[u8]) -> bool {
        self.alive(entry_id, challenge).verify_slice(mac).is_ok()
    }
}

/// What a helper's half is wrapped for: its purpose 7 context.
pub struct HalfContext<'a> {
    pub entry_id: &'a str,
    pub person_id: &'a str,
    pub helper_id: &'a str,
    pub person_key_sha256: &'a [u8; 32],
}

impl HalfContext<'_> {
    fn fields(&self) -> [String; 4] {
        [
            self.entry_id.to_owned(),
            self.person_id.to_owned(),
            self.helper_id.to_owned(),
            hex(self.person_key_sha256),
        ]
    }
}

/// What a helper's half handed to a request is wrapped for: its purpose 8
/// context, the values the approval's number bound.
pub struct HandOffContext<'a> {
    pub request_id: &'a str,
    pub entry_id: &'a str,
    pub person_id: &'a str,
    pub helper_id: &'a str,
    pub person_key_sha256: &'a [u8; 32],
}

impl HandOffContext<'_> {
    fn fields(&self) -> [String; 5] {
        [
            self.request_id.to_owned(),
            self.entry_id.to_owned(),
            self.person_id.to_owned(),
            self.helper_id.to_owned(),
            hex(self.person_key_sha256),
        ]
    }
}

fn strs<const N: usize>(fields: &[String; N]) -> [&str; N] {
    std::array::from_fn(|i| fields[i].as_str())
}

/// A helper key the person's device may wrap a helper's half to, with the
/// entry it's for. Only two things make one (M3, H-B): the list this device
/// remembers holding that key for that entry (`HelperList::checked_key`),
/// or a confirmation whose number just matched for it
/// (`TyperOrder::checked_helper_key`). Nothing makes one from a key the
/// server names, or from a helper key that came with a release: a helper
/// recovery's finish sends no new halves.
#[derive(Clone)]
pub struct CheckedHelperKey {
    public_key: Vec<u8>,
    entry_id: String,
    person_id: String,
    helper_id: String,
    person_key_sha256: [u8; 32],
}

impl CheckedHelperKey {
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// Its SHA-256, as the list names it.
    pub fn sha256(&self) -> [u8; 32] {
        key_sha256(&self.public_key)
    }

    pub fn entry_id(&self) -> &str {
        &self.entry_id
    }

    pub fn helper_id(&self) -> &str {
        &self.helper_id
    }

    /// The purpose 7 context of a half wrapped to it.
    pub fn half_context(&self) -> HalfContext<'_> {
        HalfContext {
            entry_id: &self.entry_id,
            person_id: &self.person_id,
            helper_id: &self.helper_id,
            person_key_sha256: &self.person_key_sha256,
        }
    }
}

/// A request's key a helper's device may hand its half to, with the values
/// its number bound: made only by an approval whose number just matched
/// (`TyperOrder::checked_request_key`), from the key kept with that round's
/// commitment, never one fetched again.
#[derive(Clone)]
pub struct CheckedRequestKey {
    public_key: Vec<u8>,
    request_id: String,
    entry_id: String,
    person_id: String,
    helper_id: String,
    person_key_sha256: [u8; 32],
}

impl CheckedRequestKey {
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    pub fn sha256(&self) -> [u8; 32] {
        key_sha256(&self.public_key)
    }

    pub fn request_id(&self) -> &str {
        &self.request_id
    }

    /// The purpose 8 context of the hand-off: the values the number bound.
    pub fn hand_off_context(&self) -> HandOffContext<'_> {
        HandOffContext {
            request_id: &self.request_id,
            entry_id: &self.entry_id,
            person_id: &self.person_id,
            helper_id: &self.helper_id,
            person_key_sha256: &self.person_key_sha256,
        }
    }
}

/// The person's device wraps a helper's half to a checked helper key, for
/// the entry it was checked for.
pub fn wrap_helper_half(key: &CheckedHelperKey, half: &Half) -> Result<String> {
    let fields = key.half_context().fields();
    hybrid::wrap(
        &key.public_key,
        Purpose::RecoveryHelper,
        &strs(&fields),
        half.bytes(),
    )
}

/// The helper's device opens its half with the context from its own pin of
/// the person, never from the server.
pub fn open_helper_half(helper_key: &HybridKey, wrap: &str, pin: &Pin) -> Result<Half> {
    let fields = pin.half_context().fields();
    let bytes = helper_key.open(wrap, Purpose::RecoveryHelper, &strs(&fields))?;
    Ok(Half(bytes))
}

/// The helper's device hands its half to the request key its approval
/// checked, in the context its number bound.
pub fn wrap_hand_off(key: &CheckedRequestKey, half: &Half) -> Result<String> {
    let fields = key.hand_off_context().fields();
    hybrid::wrap(
        &key.public_key,
        Purpose::RecoveryHandOff,
        &strs(&fields),
        half.bytes(),
    )
}

/// The asking device opens the hand-off with its request's key and the
/// context its number bound.
pub fn open_hand_off(
    request_key: &HybridKey,
    wrap: &str,
    context: &HandOffContext,
) -> Result<Half> {
    let fields = context.fields();
    let bytes = request_key.open(wrap, Purpose::RecoveryHandOff, &strs(&fields))?;
    Ok(Half(bytes))
}

/// Whether the user key opens the account's private form to a key pair whose
/// public key has the SHA-256 the number bound (the one in the helper's
/// pin). A server that made up a user key and a key pair of its own can't
/// pass it.
pub fn check_recovered_keys(
    user_key: &SymmetricKey,
    account_private_form: &str,
    bound_person_key_sha256: &[u8; 32],
) -> Result<()> {
    let account = HybridKey::open_private_form(account_private_form, user_key)
        .map_err(|_| Error::Refused(NOT_YOUR_KEYS))?;
    if same(&key_sha256(account.public_key()), bound_person_key_sha256) {
        Ok(())
    } else {
        Err(Error::Refused(NOT_YOUR_KEYS))
    }
}

/// What a released helper request hands the asking device.
pub struct Release<'a> {
    pub hand_off: &'a str,
    pub server_half: &'a Half,
    pub key_wrap: &'a str,
    /// The account's hybrid private form, as the server keeps it.
    pub account_private_form: &'a str,
}

/// The asking device's end of a helper request: it opens the hand-off with
/// its request's key and the context its number bound, makes the recovery
/// key with the server's half, opens the key wrap, and keeps the user key
/// only if it opens the account's key pair with the hash the number bound.
pub fn recover_user_key(
    request_key: &HybridKey,
    context: &HandOffContext,
    release: &Release,
) -> Result<SymmetricKey> {
    let helper_half = open_hand_off(request_key, release.hand_off, context)?;
    let key = recovery_key(
        &helper_half,
        release.server_half,
        context.entry_id,
        context.person_id,
    );
    let user_key = open_key_wrap(&key, release.key_wrap)?;
    check_recovered_keys(
        &user_key,
        release.account_private_form,
        context.person_key_sha256,
    )?;
    Ok(user_key)
}

/// The helper's pin of a person (H5): what the helper's device checked,
/// kept as a type 2 string under a key from its helper key's seed, never
/// the helper's user key. The helper's app shows the person from it, opens
/// its half with its context, and refuses any entry or request it has none
/// for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pin {
    helper_id: String,
    entry_id: String,
    person_id: String,
    person_email: String,
    person_key_sha256: [u8; 32],
}

/// "This names someone you haven't checked. Nothing was sent."
pub const NOT_PINNED: &str = "This names someone you haven't checked. Nothing was sent.";

fn seed_of(helper_key: &HybridKey) -> Zeroizing<[u8; 32]> {
    let form = helper_key.private_form();
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(&form[3..]);
    seed
}

/// The pin's key: HKDF-SHA256 of the helper key's seed, salt
/// `passbundle helped pin v1`, info the helper's id, 64 bytes.
fn pin_key(helper_key: &HybridKey, helper_id: &str) -> SymmetricKey {
    let seed = seed_of(helper_key);
    let mut key = Zeroizing::new([0u8; 64]);
    hkdf_into(&seed[..], PIN_LABEL, helper_id.as_bytes(), &mut key[..]);
    SymmetricKey::from_bytes(&key[..]).expect("64 bytes are a symmetric key")
}

/// Reads fields each followed by a zero byte, then a fixed number of bytes,
/// with nothing left over.
struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn text(&mut self) -> Option<&'a str> {
        let end = self.0.iter().position(|&b| b == 0)?;
        let text = std::str::from_utf8(&self.0[..end]).ok()?;
        self.0 = &self.0[end + 1..];
        Some(text)
    }

    fn bytes<const N: usize>(&mut self) -> Option<[u8; N]> {
        if self.0.len() < N {
            return None;
        }
        let out = self.0[..N].try_into().ok()?;
        self.0 = &self.0[N..];
        Some(out)
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

fn no_zero(texts: &[&str]) -> bool {
    texts.iter().all(|t| !t.as_bytes().contains(&0))
}

impl Pin {
    /// A pin of a person the helper's device just checked.
    pub fn new(
        helper_id: &str,
        entry_id: &str,
        person_id: &str,
        person_email: &str,
        person_key_sha256: [u8; 32],
    ) -> Result<Pin> {
        if !no_zero(&[helper_id, entry_id, person_id, person_email]) {
            return Err(Error::Damaged("a pin with a zero byte in it"));
        }
        Ok(Pin {
            helper_id: helper_id.to_owned(),
            entry_id: entry_id.to_owned(),
            person_id: person_id.to_owned(),
            person_email: person_email.to_owned(),
            person_key_sha256,
        })
    }

    /// `passbundle helped pin v1`, the entry's id, the person's id and email
    /// (each followed by a zero byte), and the person's key hash.
    pub fn plaintext(&self) -> Vec<u8> {
        let mut out = Vec::new();
        field(&mut out, PIN_LABEL);
        field(&mut out, &self.entry_id);
        field(&mut out, &self.person_id);
        field(&mut out, &self.person_email);
        out.extend_from_slice(&self.person_key_sha256);
        out
    }

    /// The pin as the device keeps it, and the server keeps a copy of.
    pub fn seal(&self, helper_key: &HybridKey) -> EncString {
        pin_key(helper_key, &self.helper_id).encrypt(&self.plaintext())
    }

    #[cfg(test)]
    fn seal_with_iv(&self, helper_key: &HybridKey, iv: [u8; 16]) -> EncString {
        pin_key(helper_key, &self.helper_id).encrypt_with_iv(&self.plaintext(), iv)
    }

    /// A pin this device keeps (or the server's copy of it), opened with
    /// the helper key's seed for the helper `helper_id`. Anything that
    /// isn't one, or was changed, is refused.
    pub fn open(sealed: &str, helper_key: &HybridKey, helper_id: &str) -> Result<Pin> {
        const NOT_A_PIN: Error = Error::Damaged("a record of someone you help that isn't one");
        let plain = EncString::parse(sealed)?.decrypt(&pin_key(helper_key, helper_id))?;
        let mut fields = Fields(&plain);
        if fields.text() != Some(PIN_LABEL) {
            return Err(NOT_A_PIN);
        }
        let (Some(entry_id), Some(person_id), Some(person_email)) =
            (fields.text(), fields.text(), fields.text())
        else {
            return Err(NOT_A_PIN);
        };
        let Some(person_key_sha256) = fields.bytes::<32>() else {
            return Err(NOT_A_PIN);
        };
        if !fields.is_empty() {
            return Err(NOT_A_PIN);
        }
        Pin::new(
            helper_id,
            entry_id,
            person_id,
            person_email,
            person_key_sha256,
        )
    }

    /// Whether this pin names exactly this entry, person, email, and key:
    /// a server that says otherwise about an entry or request is refused
    /// with `NOT_PINNED`.
    pub fn names(
        &self,
        entry_id: &str,
        person_id: &str,
        email: &str,
        key_sha256: &[u8; 32],
    ) -> bool {
        self.entry_id == entry_id
            && self.person_id == person_id
            && self.person_email == email
            && same(&self.person_key_sha256, key_sha256)
    }

    pub fn helper_id(&self) -> &str {
        &self.helper_id
    }

    pub fn entry_id(&self) -> &str {
        &self.entry_id
    }

    pub fn person_id(&self) -> &str {
        &self.person_id
    }

    /// The person's email as pinned, the one the helper's app shows.
    pub fn person_email(&self) -> &str {
        &self.person_email
    }

    pub fn person_key_sha256(&self) -> &[u8; 32] {
        &self.person_key_sha256
    }

    /// The purpose 7 context of this entry's half, from the pin alone.
    pub fn half_context(&self) -> HalfContext<'_> {
        HalfContext {
            entry_id: &self.entry_id,
            person_id: &self.person_id,
            helper_id: &self.helper_id,
            person_key_sha256: &self.person_key_sha256,
        }
    }

    /// The purpose 8 context for handing this entry's half to a request,
    /// from the pin alone but the request's id.
    pub fn hand_off_context<'a>(&'a self, request_id: &'a str) -> HandOffContext<'a> {
        HandOffContext {
            request_id,
            entry_id: &self.entry_id,
            person_id: &self.person_id,
            helper_id: &self.helper_id,
            person_key_sha256: &self.person_key_sha256,
        }
    }
}

/// A helper's kind on the list: named by the person, or a family's owner.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HelperKind {
    Named,
    Family,
}

impl HelperKind {
    pub fn name(self) -> &'static str {
        match self {
            HelperKind::Named => "named",
            HelperKind::Family => "family",
        }
    }

    pub fn from_name(name: &str) -> Option<HelperKind> {
        match name {
            "named" => Some(HelperKind::Named),
            "family" => Some(HelperKind::Family),
            _ => None,
        }
    }
}

/// One entry on the person's helper list: the helping device's entry, its
/// helper, and the SHA-256 of the helper key it was confirmed for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListEntry {
    pub entry_id: String,
    pub helper_id: String,
    pub helper_email: String,
    pub kind: HelperKind,
    pub key_sha256: [u8; 32],
}

/// The person's helper list (M-D): one type 2 string under the user key,
/// with a counter that goes up with every change, its entries in the order
/// of their ids.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HelperList {
    person_id: String,
    counter: u64,
    entries: Vec<ListEntry>,
}

/// Why a device refuses a helper list the server gives it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListRefusal {
    /// A lower counter than the one it remembers.
    Older,
    /// No list at all, once it has seen one.
    NoList,
    /// The counter it remembers, with other contents.
    OtherContent,
}

impl ListRefusal {
    pub fn name(self) -> &'static str {
        match self {
            ListRefusal::Older => "older",
            ListRefusal::NoList => "no list",
            ListRefusal::OtherContent => "other content",
        }
    }
}

/// The latest list a device accepted for an account, kept where signing out
/// doesn't clear it (M8): its counter and its contents.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RememberedList {
    counter: u64,
    /// The list's plaintext, in standard base64.
    contents: String,
}

impl RememberedList {
    pub fn counter(&self) -> u64 {
        self.counter
    }

    /// The list remembered, read back from its contents.
    pub fn list(&self) -> Result<HelperList> {
        let plain = STANDARD
            .decode(&self.contents)
            .map_err(|_| Error::Damaged("a remembered helper list that isn't base64"))?;
        HelperList::from_plaintext(&plain)
    }
}

impl HelperList {
    /// A list of these entries at this counter, in the order of their ids.
    /// Two entries with one id, or a field with a zero byte, are refused.
    pub fn new(person_id: &str, counter: u64, mut entries: Vec<ListEntry>) -> Result<HelperList> {
        entries.sort_by(|a, b| a.entry_id.cmp(&b.entry_id));
        if entries.windows(2).any(|w| w[0].entry_id == w[1].entry_id) {
            return Err(Error::Damaged("a helper list with an entry twice"));
        }
        let fine = no_zero(&[person_id])
            && entries
                .iter()
                .all(|e| no_zero(&[&e.entry_id, &e.helper_id, &e.helper_email]));
        if !fine {
            return Err(Error::Damaged("a helper list with a zero byte in it"));
        }
        Ok(HelperList {
            person_id: person_id.to_owned(),
            counter,
            entries,
        })
    }

    /// The next list, with these entries and the counter up by one.
    pub fn next(&self, entries: Vec<ListEntry>) -> Result<HelperList> {
        let counter = self
            .counter
            .checked_add(1)
            .ok_or(Error::Damaged("a helper list's counter at its end"))?;
        HelperList::new(&self.person_id, counter, entries)
    }

    pub fn person_id(&self) -> &str {
        &self.person_id
    }

    pub fn counter(&self) -> u64 {
        self.counter
    }

    pub fn entries(&self) -> &[ListEntry] {
        &self.entries
    }

    /// `passbundle helper list v1`, the person's id (each followed by a zero
    /// byte), the counter (8 bytes, big-endian), then each entry: its id, the
    /// helper's id, email, and kind (each followed by a zero byte), and the
    /// helper key's SHA-256.
    pub fn plaintext(&self) -> Vec<u8> {
        let mut out = Vec::new();
        field(&mut out, LIST_LABEL);
        field(&mut out, &self.person_id);
        out.extend_from_slice(&self.counter.to_be_bytes());
        for e in &self.entries {
            field(&mut out, &e.entry_id);
            field(&mut out, &e.helper_id);
            field(&mut out, &e.helper_email);
            field(&mut out, e.kind.name());
            out.extend_from_slice(&e.key_sha256);
        }
        out
    }

    fn from_plaintext(plain: &[u8]) -> Result<HelperList> {
        const NOT_A_LIST: Error = Error::Damaged("a helper list that isn't one");
        let mut fields = Fields(plain);
        // The label, as every other byte, is checked by writing the list
        // again below: only the one form is taken.
        fields.text().ok_or(NOT_A_LIST)?;
        let person_id = fields.text().ok_or(NOT_A_LIST)?;
        let counter = u64::from_be_bytes(fields.bytes::<8>().ok_or(NOT_A_LIST)?);
        let mut entries = Vec::new();
        while !fields.is_empty() {
            let (Some(entry_id), Some(helper_id), Some(helper_email), Some(kind)) =
                (fields.text(), fields.text(), fields.text(), fields.text())
            else {
                return Err(NOT_A_LIST);
            };
            let kind = HelperKind::from_name(kind).ok_or(NOT_A_LIST)?;
            let key_sha256 = fields.bytes::<32>().ok_or(NOT_A_LIST)?;
            entries.push(ListEntry {
                entry_id: entry_id.to_owned(),
                helper_id: helper_id.to_owned(),
                helper_email: helper_email.to_owned(),
                kind,
                key_sha256,
            });
        }
        let list = HelperList::new(person_id, counter, entries)?;
        // Only the one way to write it: entries in the order of their ids.
        if list.plaintext() != plain {
            return Err(NOT_A_LIST);
        }
        Ok(list)
    }

    /// The list under the person's user key, as the server keeps it.
    pub fn seal(&self, user_key: &SymmetricKey) -> EncString {
        user_key.encrypt(&self.plaintext())
    }

    #[cfg(test)]
    fn seal_with_iv(&self, user_key: &SymmetricKey, iv: [u8; 16]) -> EncString {
        user_key.encrypt_with_iv(&self.plaintext(), iv)
    }

    /// The list the server keeps, opened with the person's user key; one
    /// for another person is refused.
    pub fn open(sealed: &str, user_key: &SymmetricKey, person_id: &str) -> Result<HelperList> {
        let plain = EncString::parse(sealed)?.decrypt(user_key)?;
        let list = HelperList::from_plaintext(&plain)?;
        if list.person_id != person_id {
            return Err(Error::Damaged("a helper list for someone else"));
        }
        Ok(list)
    }

    /// Whether the list holds exactly this entry: its helper, email, kind,
    /// and helper key. A half is wrapped only to a key the list holds (H-B).
    pub fn holds(&self, entry: &ListEntry) -> bool {
        self.entries.iter().any(|e| {
            e.entry_id == entry.entry_id
                && e.helper_id == entry.helper_id
                && e.helper_email == entry.helper_email
                && e.kind == entry.kind
                && same(&e.key_sha256, &entry.key_sha256)
        })
    }

    /// This list as a device remembers it once it accepts it.
    pub fn remembered(&self) -> RememberedList {
        RememberedList {
            counter: self.counter,
            contents: STANDARD.encode(self.plaintext()),
        }
    }

    /// A helper key new halves may go to without a comparison (M3, H-B):
    /// only on a device that remembers this very list (its counter and its
    /// contents, so a counter at least as high as the list's), only for an
    /// entry it holds, and only if the key offered is the one the list
    /// holds for it. `person_key_sha256` is the person's own account key's.
    pub fn checked_key(
        &self,
        remembered: &RememberedList,
        entry_id: &str,
        offered: &[u8],
        person_key_sha256: &[u8; 32],
    ) -> Result<CheckedHelperKey> {
        if *remembered != self.remembered() {
            return Err(Error::Refused(
                "This device hasn't seen your latest list of helpers, so nothing was sent. Check the helper again.",
            ));
        }
        let entry = self
            .entries
            .iter()
            .find(|e| e.entry_id == entry_id)
            .ok_or(Error::Refused(NOT_THE_CHECKED_KEY))?;
        if !same(&key_sha256(offered), &entry.key_sha256) {
            return Err(Error::Refused(NOT_THE_CHECKED_KEY));
        }
        hybrid::check_public_key(offered)?;
        Ok(CheckedHelperKey {
            public_key: offered.to_vec(),
            entry_id: entry.entry_id.clone(),
            person_id: self.person_id.clone(),
            helper_id: entry.helper_id.clone(),
            person_key_sha256: *person_key_sha256,
        })
    }
}

/// Whether a device takes the list the server gives it (`received`), given
/// the latest it accepted (`remembered`): never a lower counter, never no
/// list once it has seen one (M3), and never other contents at the counter
/// it remembers (L-a). The web vault's re-seal at a key change, at the same
/// counter with the same contents under the new user key, is taken.
pub fn accept_list(
    remembered: Option<&RememberedList>,
    received: Option<&HelperList>,
) -> std::result::Result<(), ListRefusal> {
    let Some(remembered) = remembered else {
        return Ok(());
    };
    let Some(received) = received else {
        return Err(ListRefusal::NoList);
    };
    if received.counter < remembered.counter {
        return Err(ListRefusal::Older);
    }
    if received.counter == remembered.counter
        && remembered.contents != STANDARD.encode(received.plaintext())
    {
        return Err(ListRefusal::OtherContent);
    }
    Ok(())
}

/// Which bound comparison: confirming a helper's key, or approving a
/// request. Each has its own label, in its commitments and its number.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Confirm,
    Approval,
}

impl Protocol {
    fn label(self) -> &'static str {
        match self {
            Protocol::Confirm => CONFIRM_LABEL,
            Protocol::Approval => NUMBER_LABEL,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Protocol::Confirm => "confirm",
            Protocol::Approval => "approval",
        }
    }
}

/// The shower's commitment: SHA-256 of the protocol's label and `commit`,
/// the entry's (confirming) or request's (approving) id (each followed by a
/// zero byte), the round, the SHA-256 of the key being checked, and its
/// 32-byte nonce.
pub fn commitment(
    protocol: Protocol,
    id: &str,
    round: u8,
    key_sha256: &[u8; 32],
    nonce: &[u8; 32],
) -> [u8; 32] {
    let mut input = Vec::new();
    field(&mut input, protocol.label());
    field(&mut input, "commit");
    field(&mut input, id);
    input.push(round);
    input.extend_from_slice(key_sha256);
    input.extend_from_slice(nonce);
    Sha256::digest(&input).into()
}

/// Whether a revealed nonce matches the commitment kept for its round, in
/// constant time.
pub fn commitment_checks(
    protocol: Protocol,
    id: &str,
    round: u8,
    key_sha256: &[u8; 32],
    nonce: &[u8; 32],
    kept: &[u8; 32],
) -> bool {
    same(&commitment(protocol, id, round, key_sha256, nonce), kept)
}

/// A comparison's number: the 32-byte hash both devices work out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Number([u8; 32]);

impl Number {
    pub fn hash(&self) -> &[u8; 32] {
        &self.0
    }

    /// The six digits: the hash's first 8 bytes, read big-endian, modulo
    /// 1,000,000, with leading zeros.
    pub fn digits(&self) -> String {
        let first = u64::from_be_bytes(self.0[..8].try_into().expect("8 bytes"));
        format!("{:06}", first % 1_000_000)
    }

    /// As the shower's screen shows it, in two groups of three: "623 956".
    pub fn shown(&self) -> String {
        let digits = self.digits();
        format!("{} {}", &digits[..3], &digits[3..])
    }

    /// Whether what the person typed is this number, spaces aside, in
    /// constant time.
    pub fn matches_typed(&self, typed: &str) -> bool {
        let typed: String = typed.chars().filter(|c| !c.is_whitespace()).collect();
        same(typed.as_bytes(), self.digits().as_bytes())
    }
}

/// The inputs of an approval's number.
pub struct ApprovalNumber<'a> {
    pub request_id: &'a str,
    pub entry_id: &'a str,
    pub person_id: &'a str,
    pub helper_id: &'a str,
    pub round: u8,
    pub request_key_sha256: &'a [u8; 32],
    pub person_key_sha256: &'a [u8; 32],
    pub asker_nonce: &'a [u8; 32],
    pub helper_nonce: &'a [u8; 32],
}

impl ApprovalNumber<'_> {
    /// SHA-256 of `passbundle helper number v1`, `number`, the request's id,
    /// the entry's id, the person's id, and the helper's id (each followed
    /// by a zero byte), the round, the request key's hash, the person's key
    /// hash, the asking device's nonce, and the helper's.
    pub fn number(&self) -> Number {
        let mut input = Vec::new();
        field(&mut input, NUMBER_LABEL);
        field(&mut input, "number");
        field(&mut input, self.request_id);
        field(&mut input, self.entry_id);
        field(&mut input, self.person_id);
        field(&mut input, self.helper_id);
        input.push(self.round);
        input.extend_from_slice(self.request_key_sha256);
        input.extend_from_slice(self.person_key_sha256);
        input.extend_from_slice(self.asker_nonce);
        input.extend_from_slice(self.helper_nonce);
        Number(Sha256::digest(&input).into())
    }
}

/// The inputs of a confirmation's number.
pub struct ConfirmNumber<'a> {
    pub entry_id: &'a str,
    pub person_id: &'a str,
    pub person_email: &'a str,
    pub helper_id: &'a str,
    pub helper_email: &'a str,
    pub round: u8,
    pub helper_key_sha256: &'a [u8; 32],
    pub person_key_sha256: &'a [u8; 32],
    pub helper_nonce: &'a [u8; 32],
    pub person_nonce: &'a [u8; 32],
}

impl ConfirmNumber<'_> {
    /// SHA-256 of `passbundle helper confirm v1`, `number`, the entry's id,
    /// the person's id and email, and the helper's id and email (each
    /// followed by a zero byte), the round, the helper key's hash, the
    /// person's key hash, the helper's nonce, and the person's.
    pub fn number(&self) -> Number {
        let mut input = Vec::new();
        field(&mut input, CONFIRM_LABEL);
        field(&mut input, "number");
        field(&mut input, self.entry_id);
        field(&mut input, self.person_id);
        field(&mut input, self.person_email);
        field(&mut input, self.helper_id);
        field(&mut input, self.helper_email);
        input.push(self.round);
        input.extend_from_slice(self.helper_key_sha256);
        input.extend_from_slice(self.person_key_sha256);
        input.extend_from_slice(self.helper_nonce);
        input.extend_from_slice(self.person_nonce);
        Number(Sha256::digest(&input).into())
    }
}

/// The inputs of a number a device doesn't make itself, frozen before its
/// nonce (H-A). For an approval: the entry's id, the person's id and key
/// hash (from the helper's pin on the helper's device, from the server on
/// the asking device), and the helper's id. For a confirmation: the
/// person's id, email, and key hash, and the helper's id and email. The
/// comparison's id, the round, and the key checked are the order's own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NumberInputs {
    Approval {
        entry_id: String,
        person_id: String,
        helper_id: String,
        person_key_sha256: [u8; 32],
    },
    Confirm {
        person_id: String,
        person_email: String,
        helper_id: String,
        helper_email: String,
        person_key_sha256: [u8; 32],
    },
}

impl NumberInputs {
    fn protocol(&self) -> Protocol {
        match self {
            NumberInputs::Approval { .. } => Protocol::Approval,
            NumberInputs::Confirm { .. } => Protocol::Confirm,
        }
    }

    /// The form an order keeps and compares: the protocol's name and each
    /// field (each followed by a zero byte), then the key hash.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        field(&mut out, self.protocol().name());
        let hash = match self {
            NumberInputs::Approval {
                entry_id,
                person_id,
                helper_id,
                person_key_sha256,
            } => {
                for f in [entry_id, person_id, helper_id] {
                    field(&mut out, f);
                }
                person_key_sha256
            }
            NumberInputs::Confirm {
                person_id,
                person_email,
                helper_id,
                helper_email,
                person_key_sha256,
            } => {
                for f in [person_id, person_email, helper_id, helper_email] {
                    field(&mut out, f);
                }
                person_key_sha256
            }
        };
        out.extend_from_slice(hash);
        out
    }

    fn decode(bytes: &[u8]) -> Option<NumberInputs> {
        let mut fields = Fields(bytes);
        let inputs = match fields.text()? {
            "approval" => {
                let (entry_id, person_id, helper_id) =
                    (fields.text()?, fields.text()?, fields.text()?);
                NumberInputs::Approval {
                    entry_id: entry_id.to_owned(),
                    person_id: person_id.to_owned(),
                    helper_id: helper_id.to_owned(),
                    person_key_sha256: fields.bytes::<32>()?,
                }
            }
            "confirm" => {
                let (person_id, person_email, helper_id, helper_email) = (
                    fields.text()?,
                    fields.text()?,
                    fields.text()?,
                    fields.text()?,
                );
                NumberInputs::Confirm {
                    person_id: person_id.to_owned(),
                    person_email: person_email.to_owned(),
                    helper_id: helper_id.to_owned(),
                    helper_email: helper_email.to_owned(),
                    person_key_sha256: fields.bytes::<32>()?,
                }
            }
            _ => return None,
        };
        fields.is_empty().then_some(inputs)
    }
}

/// Why a comparison refused a step (the vectors' `order` cases). The ones
/// that `ends()` end the comparison for good, with the warning.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OrderRefusal {
    /// A round above 3.
    AboveThree,
    /// Not the round after the last one taken (or round 0).
    NotNext,
    /// A second commitment in a round.
    SecondCommitment,
    /// Not for the round, or the step, the comparison is at.
    NotCurrent,
    /// The nonce asked for before the inputs were frozen, or the reveal
    /// before them.
    NoInputs,
    /// A frozen input changed. Ends it.
    InputsChanged,
    /// The reveal before the nonce it answers.
    NoNonce,
    /// A reveal that doesn't match its commitment. Ends it.
    Commitment,
    /// A typed number that doesn't match. Ends it.
    Mismatch,
    /// A second number typed in a round.
    AlreadyTyped,
    /// A second, different typer nonce in a round. Ends it.
    SecondNonce,
    /// The shower's nonce opened again.
    AlreadyRevealed,
    /// The comparison has ended.
    Ended,
    /// The number matched: nothing more to take.
    Done,
    /// A commitment naming something that isn't a key.
    NotAKey,
    /// What the order keeps can't make the number.
    Unreadable,
    /// The rounds this key, entry, or request may take are used up.
    TooManyTries,
    /// An approval is one comparison: there's no second for a request.
    OneComparison,
}

impl OrderRefusal {
    pub fn name(self) -> &'static str {
        match self {
            OrderRefusal::AboveThree => "above 3",
            OrderRefusal::NotNext => "not next",
            OrderRefusal::SecondCommitment => "second commitment",
            OrderRefusal::NotCurrent => "not current",
            OrderRefusal::NoInputs => "no inputs",
            OrderRefusal::InputsChanged => "inputs changed",
            OrderRefusal::NoNonce => "no nonce",
            OrderRefusal::Commitment => "commitment",
            OrderRefusal::Mismatch => "mismatch",
            OrderRefusal::AlreadyTyped => "already typed",
            OrderRefusal::SecondNonce => "second nonce",
            OrderRefusal::AlreadyRevealed => "already revealed",
            OrderRefusal::Ended => "ended",
            OrderRefusal::Done => "done",
            OrderRefusal::NotAKey => "not a key",
            OrderRefusal::Unreadable => "unreadable",
            OrderRefusal::TooManyTries => "too many tries",
            OrderRefusal::OneComparison => "one comparison",
        }
    }

    /// Whether it ends the comparison for good.
    pub fn ends(self) -> bool {
        matches!(
            self,
            OrderRefusal::InputsChanged
                | OrderRefusal::Commitment
                | OrderRefusal::Mismatch
                | OrderRefusal::SecondNonce
        )
    }
}

type Step<T> = std::result::Result<T, OrderRefusal>;

fn new_nonce() -> [u8; 32] {
    let mut nonce = [0u8; 32];
    OsRng.fill_bytes(&mut nonce);
    nonce
}

/// One round as the typer keeps it.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
struct TyperRound {
    round: u8,
    #[serde(with = "b64")]
    key: Vec<u8>,
    #[serde(with = "b64_32")]
    commitment: [u8; 32],
    #[serde(with = "b64_opt", default)]
    inputs: Option<Vec<u8>>,
    #[serde(with = "b64_32_opt", default)]
    nonce: Option<[u8; 32]>,
    #[serde(with = "b64_32_opt", default)]
    reveal: Option<[u8; 32]>,
    #[serde(default)]
    typed: Option<bool>,
}

/// The typer's side of a bound comparison (the person's device confirming a
/// helper, the helper's device approving a request), with its order rules:
/// one commitment a round, kept with the full key it names before the
/// nonce; any round from 1 to 3 as the first it takes, then only the next,
/// never above 3; its nonce only once the inputs are frozen; a reveal only
/// for the current round, after its nonce, matching the kept commitment;
/// one typed number a round. A reveal that doesn't match, a changed input,
/// or a wrong number ends everything.
///
/// Its rounds are counted from the moment each nonce is made to be sent,
/// whatever then happens: three a helper key and six an entry until a match
/// when confirming (across new comparisons too, `again`), three a request
/// when approving. At either limit no new commitment is taken. Only
/// `KeptOrder::nonce` gives a nonce out, once its count is on disk.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TyperOrder {
    protocol: Protocol,
    id: String,
    rounds: Vec<TyperRound>,
    ended: bool,
    #[serde(default)]
    tries: Tries,
}

/// The rounds a typer has counted since its last match: each one from the
/// moment its nonce is made to be sent, written down with it, whether the
/// round then matches, mismatches, runs out, or fails, since a server in
/// the middle sees both numbers once the shower reveals and can drop every
/// round that won't match before anyone types. Only a match clears it:
/// nothing the server sends (a new key, a new list, an invitation), nor a
/// restart, nor a new comparison does.
#[derive(Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
struct Tries {
    total: u8,
    keys: Vec<KeyTries>,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
struct KeyTries {
    #[serde(with = "b64_32")]
    key_sha256: [u8; 32],
    rounds: u8,
}

impl Tries {
    fn for_key(&self, key_sha256: &[u8; 32]) -> u8 {
        self.keys
            .iter()
            .find(|k| k.key_sha256 == *key_sha256)
            .map_or(0, |k| k.rounds)
    }

    fn count(&mut self, key_sha256: [u8; 32]) {
        self.total = self.total.saturating_add(1);
        match self.keys.iter_mut().find(|k| k.key_sha256 == key_sha256) {
            Some(k) => k.rounds = k.rounds.saturating_add(1),
            None => self.keys.push(KeyTries {
                key_sha256,
                rounds: 1,
            }),
        }
    }
}

impl TyperOrder {
    /// A comparison not yet begun, for an entry's id (confirming) or a
    /// request's (approving).
    pub fn new(protocol: Protocol, id: &str) -> TyperOrder {
        TyperOrder {
            protocol,
            id: id.to_owned(),
            rounds: Vec::new(),
            ended: false,
            tries: Tries::default(),
        }
    }

    pub fn protocol(&self) -> Protocol {
        self.protocol
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    /// How many rounds it has counted since its last match.
    pub fn tries_counted(&self) -> u8 {
        self.tries.total
    }

    /// A new comparison for the same entry, when the person checks the
    /// helper again: its rounds start over, the rounds it counted don't.
    /// An approval is one comparison a request.
    pub fn again(&mut self) -> Step<()> {
        if self.protocol == Protocol::Approval {
            return Err(OrderRefusal::OneComparison);
        }
        self.rounds.clear();
        self.ended = false;
        Ok(())
    }

    /// Whether a round with this key may still be counted: three a key and
    /// six an entry when confirming, three a request when approving.
    fn may_count(&self, key_sha256: &[u8; 32]) -> bool {
        match self.protocol {
            Protocol::Confirm => {
                self.tries.total < ROUNDS_PER_ENTRY
                    && self.tries.for_key(key_sha256) < ROUNDS_PER_KEY
            }
            // Three a request already: its rounds are numbered 1 to 3, one
            // comparison a request (`again`), and its record stays while
            // it counts (`may_forget`).
            Protocol::Approval => true,
        }
    }

    /// Whether it ended with the warning.
    pub fn ended(&self) -> bool {
        self.ended
    }

    fn done(&self) -> bool {
        self.rounds.iter().any(|r| r.typed == Some(true))
    }

    fn end(&mut self, refusal: OrderRefusal) -> OrderRefusal {
        self.ended = true;
        refusal
    }

    fn open(&self) -> Step<()> {
        if self.ended {
            return Err(OrderRefusal::Ended);
        }
        Ok(())
    }

    fn current(&mut self, round: u8) -> Step<&mut TyperRound> {
        match self.rounds.last_mut() {
            Some(r) if r.round == round => Ok(r),
            _ => Err(OrderRefusal::NotCurrent),
        }
    }

    /// Takes a round's commitment with the full key it names, and keeps
    /// both before anything else.
    pub fn commit(&mut self, round: u8, key: &[u8], commitment: &[u8; 32]) -> Step<()> {
        self.open()?;
        if self.done() {
            return Err(OrderRefusal::Done);
        }
        if round > ROUNDS {
            return Err(OrderRefusal::AboveThree);
        }
        if round == 0 {
            return Err(OrderRefusal::NotNext);
        }
        if let Some(last) = self.rounds.last() {
            if round == last.round {
                return Err(OrderRefusal::SecondCommitment);
            }
            if round != last.round + 1 {
                return Err(OrderRefusal::NotNext);
            }
        }
        if hybrid::check_public_key(key).is_err() {
            return Err(OrderRefusal::NotAKey);
        }
        if !self.may_count(&key_sha256(key)) {
            return Err(OrderRefusal::TooManyTries);
        }
        self.rounds.push(TyperRound {
            round,
            key: key.to_vec(),
            commitment: *commitment,
            inputs: None,
            nonce: None,
            reveal: None,
            typed: None,
        });
        Ok(())
    }

    /// Freezes the round's inputs (`NumberInputs::encode`): the same again
    /// is taken, any change ends everything.
    pub fn freeze(&mut self, round: u8, inputs: &[u8]) -> Step<()> {
        self.open()?;
        let current = self.current(round)?;
        let changed = match &current.inputs {
            Some(kept) => kept[..] != inputs[..],
            None => {
                current.inputs = Some(inputs.to_vec());
                false
            }
        };
        if changed {
            return Err(self.end(OrderRefusal::InputsChanged));
        }
        Ok(())
    }

    /// The typer's nonce for the round, made once its inputs are frozen and
    /// kept, and counted as it's made: asked again, the same one. Only
    /// `KeptOrder::nonce` gives it out, once the count is on disk.
    fn nonce(&mut self, round: u8) -> Step<[u8; 32]> {
        self.open()?;
        let current = self.current(round)?;
        if current.inputs.is_none() {
            return Err(OrderRefusal::NoInputs);
        }
        if let Some(nonce) = current.nonce {
            return Ok(nonce);
        }
        let nonce = new_nonce();
        current.nonce = Some(nonce);
        let key = key_sha256(&current.key);
        self.tries.count(key);
        Ok(nonce)
    }

    /// Takes the shower's revealed nonce: only for the current round, only
    /// after its own nonce, and only if it matches the kept commitment.
    pub fn reveal(&mut self, round: u8, nonce: &[u8; 32]) -> Step<()> {
        self.open()?;
        let (protocol, id) = (self.protocol, self.id.clone());
        let current = self.current(round)?;
        if current.nonce.is_none() {
            return Err(OrderRefusal::NoNonce);
        }
        let key = key_sha256(&current.key);
        if commitment_checks(protocol, &id, round, &key, nonce, &current.commitment) {
            current.reveal = Some(*nonce);
            return Ok(());
        }
        Err(self.end(OrderRefusal::Commitment))
    }

    /// Takes whether the number typed in the round matched: once a round,
    /// only after the reveal. A wrong number ends everything.
    pub fn typed(&mut self, round: u8, matches: bool) -> Step<()> {
        self.open()?;
        let current = self.current(round)?;
        if current.reveal.is_none() {
            return Err(OrderRefusal::NotCurrent);
        }
        if current.typed.is_some() {
            return Err(OrderRefusal::AlreadyTyped);
        }
        current.typed = Some(matches);
        if !matches {
            return Err(self.end(OrderRefusal::Mismatch));
        }
        // A match clears the count.
        self.tries = Tries::default();
        Ok(())
    }

    /// The round's number from what the order kept alone: its frozen
    /// inputs, the key it kept, the reveal, and its own nonce.
    pub fn number(&self, round: u8) -> Step<Number> {
        let r = self
            .rounds
            .last()
            .filter(|r| r.round == round)
            .ok_or(OrderRefusal::NotCurrent)?;
        let (Some(inputs), Some(own), Some(theirs)) = (&r.inputs, &r.nonce, &r.reveal) else {
            return Err(OrderRefusal::NotCurrent);
        };
        let inputs = NumberInputs::decode(inputs).ok_or(OrderRefusal::Unreadable)?;
        let key = key_sha256(&r.key);
        match (self.protocol, &inputs) {
            (
                Protocol::Approval,
                NumberInputs::Approval {
                    entry_id,
                    person_id,
                    helper_id,
                    person_key_sha256,
                },
            ) => Ok(ApprovalNumber {
                request_id: &self.id,
                entry_id,
                person_id,
                helper_id,
                round,
                request_key_sha256: &key,
                person_key_sha256,
                asker_nonce: theirs,
                helper_nonce: own,
            }
            .number()),
            (
                Protocol::Confirm,
                NumberInputs::Confirm {
                    person_id,
                    person_email,
                    helper_id,
                    helper_email,
                    person_key_sha256,
                },
            ) => Ok(ConfirmNumber {
                entry_id: &self.id,
                person_id,
                person_email,
                helper_id,
                helper_email,
                round,
                helper_key_sha256: &key,
                person_key_sha256,
                helper_nonce: theirs,
                person_nonce: own,
            }
            .number()),
            _ => Err(OrderRefusal::Unreadable),
        }
    }

    /// Takes the number the person typed for the round, checked against
    /// the one the order's own values make.
    pub fn type_number(&mut self, round: u8, typed: &str) -> Step<()> {
        self.open()?;
        let matches = self.number(round)?.matches_typed(typed);
        self.typed(round, matches)
    }

    /// The round whose number matched, with its frozen inputs.
    fn matched(&self) -> Option<(&TyperRound, NumberInputs)> {
        let round = self.rounds.iter().find(|r| r.typed == Some(true))?;
        let inputs = NumberInputs::decode(round.inputs.as_deref()?)?;
        Some((round, inputs))
    }

    /// After a confirmation's number matched: the helper key it matched
    /// for, the one kept with that round's commitment, and the only one
    /// this device may wrap that entry's half to.
    pub fn checked_helper_key(&self) -> Option<CheckedHelperKey> {
        let (round, inputs) = self.matched()?;
        match (self.protocol, inputs) {
            (
                Protocol::Confirm,
                NumberInputs::Confirm {
                    person_id,
                    helper_id,
                    person_key_sha256,
                    ..
                },
            ) => Some(CheckedHelperKey {
                public_key: round.key.clone(),
                entry_id: self.id.clone(),
                person_id,
                helper_id,
                person_key_sha256,
            }),
            _ => None,
        }
    }

    /// After an approval's number matched: the request key it matched for,
    /// the one kept with that round's commitment, with the values the
    /// number bound, the only key this device may hand its half to.
    pub fn checked_request_key(&self) -> Option<CheckedRequestKey> {
        let (round, inputs) = self.matched()?;
        match (self.protocol, inputs) {
            (
                Protocol::Approval,
                NumberInputs::Approval {
                    entry_id,
                    person_id,
                    helper_id,
                    person_key_sha256,
                },
            ) => Some(CheckedRequestKey {
                public_key: round.key.clone(),
                request_id: self.id.clone(),
                entry_id,
                person_id,
                helper_id,
                person_key_sha256,
            }),
            _ => None,
        }
    }

    /// How many rounds this comparison has taken, whatever keys their
    /// commitments named: never more than three in all, so a server that
    /// swaps the key each round gets no more guesses at the number.
    pub fn rounds_taken(&self) -> usize {
        self.rounds.len()
    }

    /// The round's own nonce once made, to send again after a restart.
    pub fn nonce_made(&self, round: u8) -> Option<[u8; 32]> {
        self.rounds
            .iter()
            .find(|r| r.round == round)
            .and_then(|r| r.nonce)
    }
}

/// One round as the shower keeps it.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
struct ShowerRound {
    round: u8,
    #[serde(with = "b64_32")]
    nonce: [u8; 32],
    #[serde(with = "b64_32_opt", default)]
    typer_nonce: Option<[u8; 32]>,
    #[serde(with = "b64_opt", default)]
    inputs: Option<Vec<u8>>,
    #[serde(default)]
    revealed: bool,
}

/// The shower's side of a bound comparison (the helper's device confirming,
/// the asking device approving), the device whose key is checked: rounds
/// one at a time from 1, at most three; its nonce opened only once it holds
/// the typer's nonce and every input for the round, and only once. A
/// second, different typer nonce, or a changed input, ends everything.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ShowerOrder {
    protocol: Protocol,
    id: String,
    #[serde(with = "b64_32")]
    key_sha256: [u8; 32],
    rounds: Vec<ShowerRound>,
    ended: bool,
}

impl ShowerOrder {
    /// A comparison not yet begun, for the entry's id (confirming) or the
    /// request's (approving), checking the key whose SHA-256 this is.
    pub fn new(protocol: Protocol, id: &str, key_sha256: [u8; 32]) -> ShowerOrder {
        ShowerOrder {
            protocol,
            id: id.to_owned(),
            key_sha256,
            rounds: Vec::new(),
            ended: false,
        }
    }

    pub fn protocol(&self) -> Protocol {
        self.protocol
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn ended(&self) -> bool {
        self.ended
    }

    fn end(&mut self, refusal: OrderRefusal) -> OrderRefusal {
        self.ended = true;
        refusal
    }

    fn current(&mut self, round: u8) -> Step<&mut ShowerRound> {
        if self.ended {
            return Err(OrderRefusal::Ended);
        }
        match self.rounds.last_mut() {
            Some(r) if r.round == round => Ok(r),
            _ => Err(OrderRefusal::NotCurrent),
        }
    }

    /// Starts a round: a new nonce, kept, and the commitment to send.
    pub fn commit(&mut self, round: u8) -> Step<[u8; 32]> {
        if self.ended {
            return Err(OrderRefusal::Ended);
        }
        if round > ROUNDS {
            return Err(OrderRefusal::AboveThree);
        }
        let last = self.rounds.last().map_or(0, |r| r.round);
        if round != last + 1 {
            return Err(OrderRefusal::NotNext);
        }
        let nonce = new_nonce();
        self.rounds.push(ShowerRound {
            round,
            nonce,
            typer_nonce: None,
            inputs: None,
            revealed: false,
        });
        Ok(commitment(
            self.protocol,
            &self.id,
            round,
            &self.key_sha256,
            &nonce,
        ))
    }

    /// The round's commitment again, to send after a restart.
    pub fn commitment(&self, round: u8) -> Option<[u8; 32]> {
        self.rounds
            .iter()
            .find(|r| r.round == round)
            .map(|r| commitment(self.protocol, &self.id, round, &self.key_sha256, &r.nonce))
    }

    /// Takes the typer's nonce for the current round: the same again is
    /// taken, another ends everything.
    pub fn typer_nonce(&mut self, round: u8, nonce: &[u8; 32]) -> Step<()> {
        let current = self.current(round)?;
        let second = match current.typer_nonce {
            Some(kept) => kept != *nonce,
            None => {
                current.typer_nonce = Some(*nonce);
                false
            }
        };
        if second {
            return Err(self.end(OrderRefusal::SecondNonce));
        }
        Ok(())
    }

    /// Freezes the round's inputs: the same again is taken, any change ends
    /// everything, before or after the reveal.
    pub fn freeze(&mut self, round: u8, inputs: &[u8]) -> Step<()> {
        let current = self.current(round)?;
        let changed = match &current.inputs {
            Some(kept) => kept[..] != inputs[..],
            None => {
                current.inputs = Some(inputs.to_vec());
                false
            }
        };
        if changed {
            return Err(self.end(OrderRefusal::InputsChanged));
        }
        Ok(())
    }

    /// Opens the round's nonce: only once it holds the typer's nonce and
    /// every input, and only once.
    pub fn reveal(&mut self, round: u8) -> Step<[u8; 32]> {
        let current = self.current(round)?;
        if current.typer_nonce.is_none() {
            return Err(OrderRefusal::NoNonce);
        }
        if current.inputs.is_none() {
            return Err(OrderRefusal::NoInputs);
        }
        if current.revealed {
            return Err(OrderRefusal::AlreadyRevealed);
        }
        current.revealed = true;
        Ok(current.nonce)
    }

    /// The round's nonce once opened, to send again after a restart.
    pub fn revealed_nonce(&self, round: u8) -> Option<[u8; 32]> {
        self.rounds
            .iter()
            .find(|r| r.round == round && r.revealed)
            .map(|r| r.nonce)
    }

    /// The number the shower's screen shows for the round, from what the
    /// order kept alone, once its nonce is open.
    pub fn number(&self, round: u8) -> Step<Number> {
        let r = self
            .rounds
            .last()
            .filter(|r| r.round == round && r.revealed)
            .ok_or(OrderRefusal::NotCurrent)?;
        let (Some(inputs), Some(theirs)) = (&r.inputs, &r.typer_nonce) else {
            return Err(OrderRefusal::NotCurrent);
        };
        let inputs = NumberInputs::decode(inputs).ok_or(OrderRefusal::Unreadable)?;
        match (self.protocol, &inputs) {
            (
                Protocol::Approval,
                NumberInputs::Approval {
                    entry_id,
                    person_id,
                    helper_id,
                    person_key_sha256,
                },
            ) => Ok(ApprovalNumber {
                request_id: &self.id,
                entry_id,
                person_id,
                helper_id,
                round,
                request_key_sha256: &self.key_sha256,
                person_key_sha256,
                asker_nonce: &r.nonce,
                helper_nonce: theirs,
            }
            .number()),
            (
                Protocol::Confirm,
                NumberInputs::Confirm {
                    person_id,
                    person_email,
                    helper_id,
                    helper_email,
                    person_key_sha256,
                },
            ) => Ok(ConfirmNumber {
                entry_id: &self.id,
                person_id,
                person_email,
                helper_id,
                helper_email,
                round,
                helper_key_sha256: &self.key_sha256,
                person_key_sha256,
                helper_nonce: &r.nonce,
                person_nonce: theirs,
            }
            .number()),
            _ => Err(OrderRefusal::Unreadable),
        }
    }
}

/// An order a device keeps on its own disk.
pub trait Order: Clone + PartialEq + Serialize + serde::de::DeserializeOwned {
    /// "typer" or "shower", in its file's name.
    const ROLE: &'static str;
    fn protocol(&self) -> Protocol;
    fn id(&self) -> &str;
    /// Whether its record may be deleted.
    fn may_forget(&self) -> bool {
        true
    }
}

impl Order for TyperOrder {
    const ROLE: &'static str = "typer";
    fn protocol(&self) -> Protocol {
        self.protocol
    }
    fn id(&self) -> &str {
        &self.id
    }
    /// Not while it counts rounds: deleting it would clear them.
    fn may_forget(&self) -> bool {
        self.tries.total == 0
    }
}

impl Order for ShowerOrder {
    const ROLE: &'static str = "shower";
    fn protocol(&self) -> Protocol {
        self.protocol
    }
    fn id(&self) -> &str {
        &self.id
    }
}

/// A lowercase UUID, as the server writes every id: the only names an
/// order's file takes.
fn lowercase_uuid(id: &str) -> bool {
    id.len() == 36
        && id.char_indices().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => c == '-',
            _ => c.is_ascii_digit() || ('a'..='f').contains(&c),
        })
}

/// A comparison's order kept in storage, not memory: each step is written
/// to the device's own disk, whole, before its answer is given, so a
/// restart at any step can't take a round again or skip one.
pub struct KeptOrder<T: Order> {
    store: Store,
    name: String,
    order: T,
}

#[derive(Serialize, Deserialize)]
struct OrderFile<T> {
    version: u8,
    order: T,
}

impl<T: Order> KeptOrder<T> {
    fn name(protocol: Protocol, id: &str) -> Result<String> {
        if !lowercase_uuid(id) {
            return Err(Error::Damaged("a comparison whose id isn't one"));
        }
        Ok(format!("helper-{}-{}-{id}.json", T::ROLE, protocol.name()))
    }

    /// The order kept for this comparison, or `fresh` (written first) if
    /// there's none yet. A file that can't be read is refused, never taken
    /// as a fresh start.
    pub fn open(store: Store, fresh: T) -> Result<KeptOrder<T>> {
        let name = Self::name(fresh.protocol(), fresh.id())?;
        let text = store
            .read_existing(&name)
            .map_err(|_| Error::Damaged("the record of a comparison that couldn't be read"))?;
        let Some(text) = text else {
            let kept = KeptOrder {
                store,
                name,
                order: fresh,
            };
            kept.write(&kept.order)?;
            return Ok(kept);
        };
        let file: OrderFile<T> = serde_json::from_str(&text)
            .map_err(|_| Error::Damaged("the record of a comparison that isn't one"))?;
        if file.version != 1 {
            return Err(Error::NewerApp);
        }
        if file.order.protocol() != fresh.protocol() || file.order.id() != fresh.id() {
            return Err(Error::Damaged("the record of another comparison"));
        }
        Ok(KeptOrder {
            store,
            name,
            order: file.order,
        })
    }

    fn write(&self, order: &T) -> Result<()> {
        let text = serde_json::to_string(&OrderFile { version: 1, order })
            .map_err(|_| Error::Damaged("a comparison that couldn't be written down"))?;
        self.store.write(&self.name, &text)
    }

    pub fn order(&self) -> &T {
        &self.order
    }

    /// Deletes the record, once the request or confirmation is over for
    /// good (finished, ended, or canceled): a comparison still going whose
    /// record is gone could take a round again. A typer's isn't deleted
    /// while it counts rounds since its last match.
    pub fn forget(self) -> Result<()> {
        if !self.order.may_forget() {
            return Err(Error::Refused(
                "This comparison's rounds are kept until one matches, so its record stays.",
            ));
        }
        self.store.remove_existing(&self.name)
    }

    /// Takes one step: on a copy, written to disk if it changed anything
    /// (a refusal that ends the comparison included), and only then kept
    /// and answered. If the write fails, nothing changed.
    pub fn step<R>(&mut self, step: impl FnOnce(&mut T) -> Step<R>) -> Result<Step<R>> {
        let mut next = self.order.clone();
        let answer = step(&mut next);
        if next != self.order {
            self.write(&next)?;
            self.order = next;
        }
        Ok(answer)
    }
}

impl KeptOrder<TyperOrder> {
    /// The typer's nonce for the round, to send: counted against the
    /// comparison's tries and written to disk before it's given.
    pub fn nonce(&mut self, round: u8) -> Result<Step<[u8; 32]>> {
        self.step(|o| o.nonce(round))
    }
}

mod b64 {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&STANDARD.encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(d)?;
        STANDARD.decode(text).map_err(serde::de::Error::custom)
    }
}

mod b64_opt {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
        match bytes {
            Some(bytes) => s.serialize_some(&STANDARD.encode(bytes)),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<u8>>, D::Error> {
        Option::<String>::deserialize(d)?
            .map(|text| STANDARD.decode(text).map_err(serde::de::Error::custom))
            .transpose()
    }
}

mod b64_32 {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&STANDARD.encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        let text = String::deserialize(d)?;
        super::thirty_two_bytes(&text).map_err(|_| serde::de::Error::custom("not 32 bytes"))
    }
}

mod b64_32_opt {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &Option<[u8; 32]>, s: S) -> Result<S::Ok, S::Error> {
        match bytes {
            Some(bytes) => s.serialize_some(&STANDARD.encode(bytes)),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<[u8; 32]>, D::Error> {
        Option::<String>::deserialize(d)?
            .map(|text| {
                super::thirty_two_bytes(&text).map_err(|_| serde::de::Error::custom("not 32 bytes"))
            })
            .transpose()
    }
}

#[cfg(test)]
mod tests;
