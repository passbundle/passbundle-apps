//! The local vault's file against docs/vectors/local-vault-v1.json (copied
//! into tests/vectors), byte for byte, and what its vectors leave to these
//! tests (limits.rs). Every byte changed, every length cut, random edits,
//! and what's left in memory are in tests/local_vault.rs.

mod backups;
mod export;
mod icons;
mod limits;
mod links;
mod managed;
mod marks;
mod merging;
mod pin;
mod power;
mod processes;
mod remembered;
mod restore;
mod saving;
mod unknown;
mod values;
mod vault;
mod vectors;

use std::cell::Cell;
use std::collections::VecDeque;
use std::io::Cursor;
use std::sync::OnceLock;

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::Value;

use super::keys::{header_mac, Random};
use super::*;
use crate::crypto::SymmetricKey;
use hmac::Mac as _;
use sha2::{Digest, Sha256};

pub(super) fn vectors() -> &'static Value {
    static VECTORS: OnceLock<Value> = OnceLock::new();
    VECTORS.get_or_init(|| {
        serde_json::from_str(include_str!("../../tests/vectors/local-vault-v1.json")).unwrap()
    })
}

pub(super) fn text(v: &Value) -> &str {
    v.as_str().unwrap()
}

pub(super) fn b64(v: &Value) -> Vec<u8> {
    STANDARD.decode(text(v)).unwrap()
}

fn array<const N: usize>(v: &Value) -> [u8; N] {
    b64(v).try_into().unwrap()
}

fn key(v: &Value) -> SymmetricKey {
    SymmetricKey::from_bytes(&b64(v)).unwrap()
}

thread_local! {
    static NO_MEMORY: Cell<bool> = const { Cell::new(false) };
}

/// Whether this test's reservations of the KDF's memory fail: memory.rs asks
/// only where it's built for tests.
pub(super) fn no_memory() -> bool {
    NO_MEMORY.get()
}

pub(super) fn without_memory<T>(run: impl FnOnce() -> T) -> T {
    NO_MEMORY.set(true);
    let result = run();
    NO_MEMORY.set(false);
    result
}

/// Fixed values, each used once and all of them used.
#[derive(Default)]
struct Fixed {
    vault_id: Option<String>,
    salt: Option<[u8; 16]>,
    user_key: Option<SymmetricKey>,
    ivs: VecDeque<[u8; 16]>,
}

impl Random for Fixed {
    fn vault_id(&mut self) -> String {
        self.vault_id.take().unwrap()
    }

    fn salt(&mut self) -> [u8; 16] {
        self.salt.take().unwrap()
    }

    fn user_key(&mut self) -> SymmetricKey {
        self.user_key.take().unwrap()
    }

    fn iv(&mut self) -> [u8; 16] {
        self.ivs.pop_front().unwrap()
    }
}

impl Drop for Fixed {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            assert!(
                self.vault_id.is_none()
                    && self.salt.is_none()
                    && self.user_key.is_none()
                    && self.ivs.is_empty(),
                "a fixed value wasn't used"
            );
        }
    }
}

fn read(file: &[u8]) -> Result<Checked<Cursor<&[u8]>>> {
    Checked::read(Cursor::new(file))
}

fn open(file: &[u8], password: &[u8]) -> Result<Opened> {
    read(file)?.open(&MasterPassword::for_opening(password)?)
}

fn open_with_key(file: &[u8], key: &SymmetricKey) -> Result<Opened> {
    read(file)?.open_with_key(key)
}

const WRONG_PASSWORD: FileError = FileError::WrongPassword {
    unknown_character: false,
};

/// What the vectors call each refusal.
fn because(v: &Value) -> FileError {
    match text(v) {
        "notAVault" => FileError::NotAVault,
        "newerApp" => FileError::NewerApp,
        "notWhole" => FileError::NotWhole,
        "damaged" => FileError::Damaged,
        "tooLarge" => FileError::TooLarge,
        "weakKdf" => FileError::RefusedSettings,
        "wrongPassword" => WRONG_PASSWORD,
        "changed" => FileError::Changed,
        other => panic!("{other}"),
    }
}

/// The whole file, as it's written.
fn bytes(file: &File) -> Vec<u8> {
    let mut out = Vec::new();
    file.write_to(&mut out).unwrap();
    out
}

/// `saves`' user key, and save 4's header and body.
fn small() -> (SymmetricKey, String, Vec<u8>) {
    let saves = &vectors()["saves"];
    let header = text(&saves["save4"]["header"]);
    let body = b64(&saves["save4"]["file"]).split_off(START + header.len() + CHECKSUM + MAC);
    (key(&saves["userKey"]), header.to_owned(), body)
}

/// A file whole and right but for what's in its header or its body, put
/// together without any of the writer's checks.
fn file_of(header: &[u8], body: &[u8], user_key: &SymmetricKey) -> Vec<u8> {
    let mut file = SIGNATURE.to_vec();
    file.extend_from_slice(&VERSION.to_be_bytes());
    file.extend_from_slice(&u32::try_from(header.len()).unwrap().to_be_bytes());
    file.extend_from_slice(header);
    let checksum = Sha256::digest(&file);
    let mac = header_mac(user_key, &file).finalize().into_bytes();
    file.extend_from_slice(&checksum);
    file.extend_from_slice(&mac);
    file.extend_from_slice(body);
    file
}

/// Save 4 with this body, as plain text, however wrong it is, and this
/// `filesLength`.
fn with_body_text(body: &str, files_length: u64) -> Vec<u8> {
    use crate::crypto::FileToEncrypt;
    let (user_key, header, _) = small();
    let mut plain = FileToEncrypt::with_room(body.len()).unwrap();
    let mut left = body.as_bytes();
    while !left.is_empty() {
        plain.read_from(&mut left, usize::MAX).unwrap();
    }
    let body = plain.encrypt(&keys::body_key(&user_key));
    let mut header = Header::parse(header.as_bytes()).unwrap();
    header.body_length = body.len() as u64;
    header.body_sha256 = Sha256::digest(&body).into();
    header.files_length = files_length;
    file_of(header.text().as_bytes(), &body, &user_key)
}

/// The attachments a vault lists, and where each is, or None when its list
/// can't be right.
fn placed(opened: &Opened) -> Option<Vec<Attachment>> {
    let mut files = Vec::new();
    let listed = opened.each_attachment(|file| {
        files.push(file);
        Ok(())
    });
    assert!(listed == Ok(true) || files.is_empty());
    listed.unwrap().then_some(files)
}

/// Save 4's header with one part of it as text changed.
fn with_header(old: &str, new: &str) -> Vec<u8> {
    let (user_key, header, body) = small();
    assert_eq!(header.matches(old).count(), 1, "{old} in {header}");
    file_of(header.replace(old, new).as_bytes(), &body, &user_key)
}

fn body(text: &str) -> Result<Body> {
    Body::new(zeroize::Zeroizing::new(text.to_owned()))
}
