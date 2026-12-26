//! Getting back into a personal account from this device: the recovery
//! code's path, and a lost second step (DESIGN.md in the meta repo, "Getting
//! back into a personal account", its first part: "The recovery code
//! (D47.1)", "Using it", steps 2 to 8, "The recovery session", "Finishing",
//! and "A lost second step (D47.4)"; the API is passbundle-server's
//! `keykeeper_recovery` grants on the token endpoint, its status route, and
//! its finish). Everything here is by server and email: the account may be
//! locked on this device, or never signed in to here. accounts.rs's
//! accounts/getting_back.rs ties it to the accounts: which device identifier
//! a request is made with, and the sign-in it ends in.
//!
//! - **In memory only,** for one request at a time (a newer one replaces
//!   it): the recovery code's proof (`Zeroizing`), from the words checking
//!   out until the wait starts or the steps are left, and the second step's
//!   offer; then, after the wait and for the finishing screens only, the user
//!   key the words opened, the proof again (for a fresh recovery session),
//!   the recovery session and its challenge, the account's id, KDF settings,
//!   and master password policy, the request, and the new master password's
//!   values and new code. The words are never kept. `GettingBack::leave`
//!   drops all of it, and so do locking and signing out (the web build's
//!   review, RW-R5).
//! - **Kept on this device,** by server and email, so the person can close
//!   PassBundle and come back (step 5, "the apps in the OS's secret store
//!   beside the refresh token"): the request's id and this device's token for
//!   it, and, once it's released, what only the release carries (the wrap,
//!   the account's id, its private keys under the user key, its KDF settings
//!   and policy), all of it ciphertext the server keeps too, which only the
//!   words open ("Settled in the web build"). Sealed to the device where it
//!   can seal (`SecretStore::seal_to_device`: Android's Keystore, the Mac's
//!   Secure Enclave, the iPhone's Keychain, Windows' data protection), in a
//!   file in `recovery/` named by a hash of the server and email, never the
//!   email; in the OS's store where it can't (Linux, `Secret::RecoveryRequest`,
//!   never the Mac's keychain); in memory where neither works, which the
//!   screens say (`keptHere`: closing PassBundle ends it on this device).
//!   Beside them, `recovery/kept.json`, an index with nothing secret in it
//!   (server, email, the request's id, kind, start and end, and when what a
//!   release gave stops being kept), so that every start of the core and
//!   every call here sweeps what's past its end without opening any seal.
//!   What a release gave is kept until the request's own end, its release
//!   plus 7 days (RW-R3); a request that was never released, until 30 days
//!   after its wait's end, when the server ends one nobody came back for; a
//!   request still at its email code, an hour, as the server keeps one. Each
//!   goes at once when the request is canceled, ends, or finishes, at any
//!   sign-in to its account on this device, and at its sign-out.
//! - **A new sheet the server never took is said** (RW-R1): the new code is
//!   shown, and two of its words typed back, before the finish is sent, so
//!   a finish that's refused answers `notSaved`, and one whose answer never
//!   came `unknown`, for the screens' sentences.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::{EncString, PrivateKey, SymmetricKey};
use crate::device_approval::parse_date;
use crate::error::{Error, Result};
use crate::hybrid::HybridKey;
use crate::kdf::{normalize_email, Kdf, MasterKey, Prelogin};
use crate::master_password_policy::MasterPasswordPolicy;
use crate::recovery_code::{self, NewCode};
use crate::secrets::{Secret, SecretStore};
use crate::security_key::{KeyAnswer, SecurityKeyRequest};
use crate::server::{now, Device, Granted, RecoveryFinish, Server, Session};
use crate::store::Store;
use crate::two_step::{self, Offer};
use crate::user_key_signing::{kdf_text, values_hash, NewValues, Purpose, SigningKey};

#[cfg(test)]
mod tests;

/// The server's sentences a request's device hears when it can't go on
/// (the API's "Shared strings"): it's over, and what's kept of it goes.
pub const ENDED: &str = "This request has ended. Start again.";
pub const CANCELED: &str = "This was canceled from one of your devices or your email.";
pub const EMAIL_STOPPED: &str = "This server stopped sending email, so recovering a lost second step is off until it does. Your recovery code still works.";
pub const STRICT: &str = "This account is set to Strict, so this way back is off.";
/// Words that aren't this account's code, or no such account: one answer.
pub const NOT_RIGHT: &str = "That recovery code isn't right.";
const TOO_MANY_SECOND_STEPS: &str = "Too many wrong second steps. Try again tomorrow.";

/// The server's own refusals that end a request: what's kept of it goes.
/// Not "That recovery code isn't right.": at the release it's words typed
/// wrong, and the request goes on.
const ENDING: [&str; 5] = [
    ENDED,
    CANCELED,
    EMAIL_STOPPED,
    STRICT,
    TOO_MANY_SECOND_STEPS,
];

/// This device has nothing of a request for the server and email asked.
pub const NOTHING_KEPT: &str = "PassBundle on this device isn't getting back into that account. Start again with your recovery code.";
/// A released request whose wrap this device no longer has: the release's
/// answer is the only one that carries it, and it was on another device,
/// or swept, or left. The request is forgotten.
pub const RELEASE_GONE: &str = "PassBundle on this device no longer has what opens your vault for this request, so it can't finish it. Start again with your recovery code.";
const STEPS_FIRST: &str = "Start getting back in with your recovery code first.";
const OPEN_FIRST: &str = "Type your recovery code again to open your vault first.";
const PASSWORD_FIRST: &str = "Choose your new master password first.";
const CODE_FIRST: &str = "Make your new recovery code first.";
const EMAIL_FIRST: &str = "Type your account's email first.";
const COUNTED_ONLY: &str = "Use your authenticator app or your security key here.";
const KEY_FIRST: &str = "Ask for the security key check first.";
const AUTHENTICATOR_CODE: &str = "Enter the code from your authenticator app.";
const LOST_IS_PASSWORDS: &str =
    "This request is for a lost second step. Sign in with your master password to finish it.";
pub(crate) const CODE_IS_WORDS: &str =
    "This request is for your recovery code. Type your recovery code to finish it.";

/// The sign-in's words for a security key's answer the server didn't take
/// (app.rs, `finish_with_key`).
const KEY_NOT_TAKEN: &str =
    "The server didn't take the security key's answer. Try again, or use another way to sign in.";

const DAY: u64 = 86_400;
/// What a release gave is kept for as long as the server gives a released
/// request fresh sessions: 7 days.
pub const RELEASE_KEPT: u64 = 7 * DAY;
/// A request nobody came back for ends 30 days after its wait (the API's
/// 3.1, "Coming back").
pub const UNCLAIMED: u64 = 30 * DAY;
/// A request that got no further than its email code ends within the hour
/// of its start.
pub const UNFINISHED_STEPS: u64 = 3_600;

/// Which request: the server and email as a sign-in keeps them, and this
/// device's identifier for it, the same for the whole request (and for the
/// sign-in it ends in).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct For {
    pub server: String,
    pub email: String,
    pub device: String,
}

impl For {
    pub fn new(server: &str, email: &str, device: &str) -> For {
        For {
            server: server.trim().trim_end_matches('/').to_owned(),
            email: normalize_email(email),
            device: device.to_owned(),
        }
    }

    fn is(&self, server: &str, email: &str) -> bool {
        self.server == server && self.email == email
    }

    /// Its server, as this device asks it.
    fn server(&self) -> Result<Server> {
        Server::new(&self.server, Device::this_one(&self.device))
    }
}

// ---------------------------------------------------------------------------
// What's kept on this device.

/// Where a kept request is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Place {
    /// Sealed to this device, in `recovery/<name>.sealed`.
    Device,
    /// In the OS's secret store (`Secret::RecoveryRequest`).
    Store,
    /// In memory only: closing PassBundle ends it on this device.
    Memory,
}

/// A kept request as the index lists it: nothing secret.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Listed {
    /// A hash of the server and email (`name`), for the sealed file's name.
    pub name: String,
    pub server: String,
    pub email: String,
    pub id: String,
    /// "code" or "second-step".
    pub kind: String,
    pub started_at: Option<String>,
    pub ends_at: Option<String>,
    pub ends_two_step: bool,
    /// Seconds since 1970 when what its release gave stops being kept (and
    /// it with it), once it's released.
    pub released_until: Option<u64>,
    /// Seconds since 1970 when it's swept (`sweep_at`).
    pub sweep_at: u64,
    pub place: Place,
}

#[derive(Default, Serialize, Deserialize)]
struct Index {
    requests: Vec<Listed>,
}

/// What a release gave, which a fresh recovery session never carries
/// again: the wrap (the user key under the words' wrap key), the account's
/// id, its private keys under the user key, its KDF settings, and its
/// master password policy, with when this device got it (its own clock).
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Released {
    pub wrap: String,
    pub user_id: String,
    pub private_key: String,
    pub kem_private_key: Option<String>,
    pub kdf: u8,
    pub kdf_iterations: u32,
    pub kdf_memory: Option<u32>,
    pub kdf_parallelism: Option<u32>,
    pub policy: Value,
    pub released_at: u64,
}

impl Released {
    fn prelogin(&self) -> Prelogin {
        Prelogin {
            kdf: self.kdf,
            kdf_iterations: self.kdf_iterations,
            kdf_memory: self.kdf_memory,
            kdf_parallelism: self.kdf_parallelism,
        }
    }
}

/// A kept request, as it's sealed: which one, this device's token for it
/// (wiped when it's dropped), where it stands, and what its release gave.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Record {
    pub to: For,
    pub id: String,
    pub token: String,
    pub kind: String,
    pub started_at: Option<String>,
    pub ends_at: Option<String>,
    pub ends_two_step: bool,
    /// Seconds since 1970 when this device first kept it.
    pub kept_at: u64,
    pub released: Option<Released>,
}

impl Drop for Record {
    fn drop(&mut self) {
        self.token.zeroize();
        if let Some(released) = &mut self.released {
            released.wrap.zeroize();
        }
    }
}

/// When a kept request is swept: what its release gave, 7 days after the
/// release; a request never released, 30 days after its wait's end; one
/// still at its email code, an hour after this device kept it.
pub fn sweep_at(record: &Record) -> u64 {
    if let Some(released) = &record.released {
        return released.released_at + RELEASE_KEPT;
    }
    match record.ends_at.as_deref().and_then(parse_date) {
        Some(end) => end + UNCLAIMED,
        None => record.kept_at + UNFINISHED_STEPS,
    }
}

/// A kept request's name: the first 16 bytes of SHA-256 of a label, the
/// server, and the email, each but the last followed by a zero byte, in
/// lowercase hex. The email is never in a file's name, and the name is the
/// account id the Mac's and the iPhone's seal take (32 lowercase hex
/// digits).
pub fn name(server: &str, email: &str) -> String {
    let mut hash = Sha256::new();
    hash.update(b"passbundle recovery request v1\0");
    hash.update(server.as_bytes());
    hash.update([0]);
    hash.update(email.as_bytes());
    hash.finalize()[..16]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// The requests this device keeps (see the module's comment).
pub struct Kept {
    /// `recovery/` in the app's folder; None beside the app, which keeps
    /// nothing on its disk.
    dir: Option<PathBuf>,
    secrets: Arc<dyn SecretStore>,
    /// Those kept in memory only, with their sealed text's plain form.
    memory: Vec<(Listed, Zeroizing<String>)>,
}

const INDEX: &str = "kept.json";

impl Kept {
    pub fn new(dir: Option<PathBuf>, secrets: Arc<dyn SecretStore>) -> Kept {
        Kept {
            dir,
            secrets,
            memory: Vec::new(),
        }
    }

    fn store(&self) -> Option<Store> {
        self.dir.as_ref().map(Store::new)
    }

    fn index(&self) -> Index {
        self.store()
            .and_then(|store| store.read(INDEX))
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default()
    }

    fn save_index(&self, index: &Index) -> Result<()> {
        let store = self.store().ok_or(Error::SignedOut)?;
        if index.requests.is_empty() {
            return store.remove_existing(INDEX);
        }
        store.write(
            INDEX,
            &serde_json::to_string_pretty(index).expect("the index always serializes"),
        )
    }

    /// Every kept request, on the disk's index and in memory.
    pub fn listed(&self) -> Vec<Listed> {
        let mut all = self.index().requests;
        all.extend(self.memory.iter().map(|(listed, _)| listed.clone()));
        all
    }

    /// The kept request for this server and email, as the index lists it.
    pub fn find(&self, server: &str, email: &str) -> Option<Listed> {
        self.listed()
            .into_iter()
            .find(|l| l.server == server && l.email == email)
    }

    /// The kept request for this server and email, opened: None when
    /// there's none, or what's kept doesn't open (the device's key is gone,
    /// or it was changed), which is then forgotten.
    pub fn get(&mut self, server: &str, email: &str) -> Option<Record> {
        let listed = self.find(server, email)?;
        let opened = self.open(&listed);
        if opened.is_none() {
            self.forget(server, email);
        }
        opened
    }

    fn open(&self, listed: &Listed) -> Option<Record> {
        let text: Zeroizing<String> = match listed.place {
            Place::Device => {
                let kept = self.store()?.read(&format!("{}.sealed", listed.name))?;
                let sealed = STANDARD.decode(kept.trim()).ok()?;
                let plain = self.secrets.open_from_device(&listed.name, &sealed)?;
                Zeroizing::new(String::from_utf8(plain.to_vec()).ok()?)
            }
            Place::Store => {
                self.secrets
                    .get_secret(Secret::RecoveryRequest, &listed.server, &listed.email)?
            }
            Place::Memory => self
                .memory
                .iter()
                .find(|(l, _)| l.name == listed.name)
                .map(|(_, text)| text.clone())?,
        };
        let record: Record = serde_json::from_str(&text).ok()?;
        record
            .to
            .is(&listed.server, &listed.email)
            .then_some(record)
    }

    /// Keeps a request, in place of any kept for its server and email:
    /// sealed to the device where it can, in the OS's store where it can't,
    /// in memory where neither works. Where it went.
    pub fn keep(&mut self, record: &Record) -> Place {
        let (server, email) = (record.to.server.clone(), record.to.email.clone());
        self.forget(&server, &email);
        let name = name(&server, &email);
        let text = Zeroizing::new(serde_json::to_string(record).expect("a record serializes"));
        let mut listed = Listed {
            name: name.clone(),
            server: server.clone(),
            email: email.clone(),
            id: record.id.clone(),
            kind: record.kind.clone(),
            started_at: record.started_at.clone(),
            ends_at: record.ends_at.clone(),
            ends_two_step: record.ends_two_step,
            released_until: record
                .released
                .as_ref()
                .map(|r| r.released_at + RELEASE_KEPT),
            sweep_at: sweep_at(record),
            place: Place::Memory,
        };
        if let Some(store) = self.store() {
            let file = format!("{name}.sealed");
            let sealed = self
                .secrets
                .seals_to_device()
                .then(|| self.secrets.seal_to_device(&name, text.as_bytes()))
                .flatten();
            if let Some(sealed) = sealed {
                if store.write(&file, &STANDARD.encode(sealed)).is_ok() {
                    listed.place = Place::Device;
                    if self.add(&listed).is_ok() {
                        return Place::Device;
                    }
                    store.remove(&file);
                }
            }
            if self
                .secrets
                .keep_secret(Secret::RecoveryRequest, &server, &email, &text)
            {
                listed.place = Place::Store;
                if self.add(&listed).is_ok() {
                    return Place::Store;
                }
                self.secrets
                    .forget_secret(Secret::RecoveryRequest, &server, &email);
            }
        }
        listed.place = Place::Memory;
        self.memory.push((listed, text));
        Place::Memory
    }

    fn add(&self, listed: &Listed) -> Result<()> {
        let mut index = self.index();
        index.requests.retain(|l| l.name != listed.name);
        index.requests.push(listed.clone());
        self.save_index(&index)
    }

    /// Forgets the request kept for this server and email, wherever it is:
    /// its sealed file, the OS store's entry (none on the Mac), and its line
    /// in the index, or what's in memory.
    pub fn forget(&mut self, server: &str, email: &str) {
        let name = name(server, email);
        self.memory.retain(|(l, _)| l.name != name);
        let Some(store) = self.store() else {
            return;
        };
        let mut index = self.index();
        let before = index.requests.len();
        let listed: Vec<Listed> = index
            .requests
            .iter()
            .filter(|l| l.name == name)
            .cloned()
            .collect();
        index.requests.retain(|l| l.name != name);
        store.remove(&format!("{name}.sealed"));
        if listed.iter().any(|l| l.place == Place::Store) {
            self.secrets
                .forget_secret(Secret::RecoveryRequest, server, email);
        }
        if index.requests.len() != before {
            let _ = self.save_index(&index);
        }
    }

    /// Sweeps what's past its end (`sweep_at`), by the index alone: no seal
    /// is opened and nothing is read from the OS's store. A sealed file the
    /// index doesn't list (a write that stopped part way) goes too.
    pub fn sweep(&mut self) {
        self.sweep_by(now());
    }

    /// `sweep`, as at `now` (seconds since 1970).
    pub(crate) fn sweep_by(&mut self, now: u64) {
        self.memory.retain(|(l, _)| l.sweep_at > now);
        let Some(store) = self.store() else {
            return;
        };
        let mut index = self.index();
        let (gone, kept): (Vec<Listed>, Vec<Listed>) =
            index.requests.drain(..).partition(|l| l.sweep_at <= now);
        index.requests = kept;
        for listed in &gone {
            store.remove(&format!("{}.sealed", listed.name));
            if listed.place == Place::Store {
                self.secrets
                    .forget_secret(Secret::RecoveryRequest, &listed.server, &listed.email);
            }
        }
        if !gone.is_empty() {
            let _ = self.save_index(&index);
        }
        let Some(dir) = &self.dir else {
            return;
        };
        let listed: Vec<String> = index
            .requests
            .iter()
            .map(|l| format!("{}.sealed", l.name))
            .collect();
        for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            let file = entry.file_name().to_string_lossy().into_owned();
            let ours = file.strip_suffix(".sealed").is_some_and(|stem| {
                stem.len() == 32
                    && stem
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            });
            if ours && !listed.contains(&file) {
                store.remove(&file);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// The steps, in memory.

/// The recovery code's steps before the wait, or a lost second step's
/// before its wait, in memory.
struct Asking {
    server: Server,
    to: For,
    /// The recovery code's proof, standard base64, until the wait starts;
    /// None on the password grant's lost second step.
    proof: Option<Zeroizing<String>>,
    /// "I lost my second step too" was asked (`keykeeperLostSecondStep`).
    lost: bool,
    /// The second step's stage: what it offers (authenticator and security
    /// key only), when the server made it, whether its security key
    /// challenge was tried, and the request made from it.
    offer: Option<Offer>,
    offered_at: Instant,
    spent: bool,
    key_request: Option<SecurityKeyRequest>,
    /// The request's id, this device's token for it, and its kind, once the
    /// server gave them.
    request: Option<(String, Zeroizing<String>, String)>,
    /// A lost second step on the password grant: the account here whose
    /// sign-in waits for its second step, which sends its steps.
    password_app: Option<String>,
}

/// Which of the recovery code's grant's steps is sent.
#[derive(Clone, Copy)]
enum Step<'a> {
    /// The first step: the email and the proof, with "I lost my second step
    /// too" when it was asked; again for a fresh second step's challenge.
    First,
    /// The first step's fields again with a second step that counts: its
    /// provider (0 or 7, as text) and its code or answer.
    Second(&'a str, &'a str),
    /// The request's id and token with the email's code, or with none (""),
    /// which sends another code.
    Email(&'a str),
}

impl Asking {
    /// A step's fields (the API's 3.1, exactly), and what no refusal may
    /// quote: the proof, the request's token, a second step's code, the
    /// email's code. The email goes only until there's a request's id.
    fn fields<'a>(&'a self, step: Step<'a>) -> Result<Form<'a>> {
        if let Step::Email(code) = step {
            let (id, token, _) = self
                .request
                .as_ref()
                .ok_or(Error::Recovery(STEPS_FIRST.into()))?;
            let mut fields = vec![
                ("keykeeperRecoveryId", id.as_str()),
                ("keykeeperRecoveryToken", token.as_str()),
            ];
            if !code.is_empty() {
                fields.push(("keykeeperRecoveryEmailCode", code));
            }
            return Ok(Form {
                fields,
                secrets: vec![token.as_str(), code],
            });
        }
        let proof = self
            .proof
            .as_deref()
            .ok_or(Error::Recovery(STEPS_FIRST.into()))?;
        let mut fields = vec![
            ("username", self.to.email.as_str()),
            ("keykeeperRecoveryProof", proof.as_str()),
        ];
        let mut secrets = vec![proof.as_str()];
        match step {
            Step::Second(provider, token) => {
                fields.push(("twoFactorProvider", provider));
                fields.push(("twoFactorToken", token));
                secrets.push(token);
            }
            _ if self.lost => fields.push(("keykeeperLostSecondStep", "start")),
            _ => {}
        }
        Ok(Form { fields, secrets })
    }
}

/// A step's form fields, and what no refusal of it may quote.
struct Form<'a> {
    fields: Vec<(&'a str, &'a str)>,
    secrets: Vec<&'a str>,
}

/// A new master password's values, made with the account's own KDF
/// settings, for the finish.
struct NewPassword {
    hash: Zeroizing<String>,
    key: String,
    stretched: SymmetricKey,
    /// The leaked passwords' service couldn't be asked: the next unlock
    /// with it asks (pwned_passwords.rs).
    unchecked: bool,
    entering: crate::app::Entering,
}

/// After the wait, for the finishing screens only.
struct Finishing {
    server: Server,
    to: For,
    id: String,
    token: Zeroizing<String>,
    proof: Zeroizing<String>,
    user_key: SymmetricKey,
    wrap: String,
    user_id: String,
    prelogin: Prelogin,
    kdf: Kdf,
    policy: Value,
    session: Zeroizing<String>,
    challenge: [u8; 32],
    password: Option<NewPassword>,
    code: Option<NewCode>,
}

/// A request's step, as the server answered it (its `KeykeeperRecovery`).
enum Stage {
    SecondStep {
        offer: Offer,
        lost: bool,
    },
    Email {
        id: String,
        token: Zeroizing<String>,
        kind: String,
        email_to: Option<String>,
        expires_at: Option<String>,
    },
    Waiting {
        id: String,
        token: Option<Zeroizing<String>>,
        kind: String,
        started_at: Option<String>,
        ends_at: String,
        ends_two_step: bool,
    },
}

fn unreadable() -> Error {
    Error::Malformed("an account recovery answer".into())
}

/// A request's id, as the server gives one: letters, digits, and hyphens.
fn is_id(id: &str) -> bool {
    (1..=40).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// This device's token for a request, as the server gives one (43
/// characters of base64url); a little room either way.
fn is_token(token: &str) -> bool {
    (16..=128).contains(&token.len())
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn is_date(value: &Value) -> bool {
    value.as_str().and_then(parse_date).is_some()
}

fn date(value: &Value) -> Option<String> {
    value.as_str().filter(|_| is_date(value)).map(str::to_owned)
}

fn read_stage(body: &Value, base: &str) -> Result<Stage> {
    let stage = &body["KeykeeperRecovery"];
    let kind = || {
        stage["kind"]
            .as_str()
            .filter(|k| matches!(*k, "code" | "second-step"))
            .map(str::to_owned)
            .ok_or_else(unreadable)
    };
    let id = || {
        stage["id"]
            .as_str()
            .filter(|id| is_id(id))
            .map(str::to_owned)
            .ok_or_else(unreadable)
    };
    let token = || {
        stage["token"]
            .as_str()
            .filter(|t| is_token(t))
            .map(|t| Zeroizing::new(t.to_owned()))
    };
    match stage["stage"].as_str() {
        Some("second-step") => {
            let mut offer = Offer::read(body, base).ok_or_else(unreadable)?;
            // Only the second steps that count here (H-D): an authenticator
            // app's code and a security key or passkey.
            offer
                .providers
                .retain(|p| matches!(*p, two_step::AUTHENTICATOR | two_step::SECURITY_KEY));
            offer.email = None;
            offer.duo = None;
            offer.yubikey_nfc = false;
            Ok(Stage::SecondStep {
                offer,
                lost: stage["lostSecondStep"] == true,
            })
        }
        Some("email") => Ok(Stage::Email {
            id: id()?,
            token: token().ok_or_else(unreadable)?,
            kind: kind()?,
            email_to: stage["emailTo"].as_str().map(str::to_owned),
            expires_at: date(&stage["expiresAt"]),
        }),
        Some("waiting") => Ok(Stage::Waiting {
            id: id()?,
            token: token(),
            kind: kind()?,
            started_at: date(&stage["startedAt"]),
            ends_at: date(&stage["endsAt"]).ok_or_else(unreadable)?,
            ends_two_step: stage["endsTwoStep"] == true,
        }),
        _ => Err(unreadable()),
    }
}

/// The two-step screen's offer, as `pb_sign_in` answers one (ffi.rs,
/// `step`), with only the second steps that count here, and whether "I
/// lost my second step too" may be offered.
fn second_step_answer(offer: &Offer, lost: bool) -> Value {
    json!({
        "stage": "secondStep",
        "providers": offer.providers,
        "email": null,
        "yubikeyNfc": false,
        "securityKey": crate::security_key::here(),
        "securityKeyWhyNot": crate::security_key::why_not_here(),
        "lostSecondStep": lost,
    })
}

fn kept_here(place: Place) -> bool {
    place != Place::Memory
}

/// Whether a refusal ends the request: the server's sentence for one that's
/// over (canceled, ended, email stopped, Strict, too many wrong second
/// steps).
pub(crate) fn ends(error: &Error) -> bool {
    matches!(error, Error::Recovery(words) if ENDING.contains(&words.as_str()))
}

/// A second step the server didn't take, in the sign-in's words: an
/// authenticator app's (whose own words quote the server's time and this
/// device's address) and a security key's. The request's own refusals stay
/// the server's.
fn second_step_refused(error: Error, provider: u8) -> Error {
    let Error::Recovery(words) = &error else {
        return error;
    };
    if words.starts_with("Invalid TOTP code") {
        return Error::WrongCode;
    }
    let keys = ["Can't recover login challenge", "Credential not present"];
    if provider == two_step::SECURITY_KEY
        && (keys.contains(&words.as_str()) || !words.ends_with('.'))
    {
        return Error::TwoStep(KEY_NOT_TAKEN);
    }
    error
}

/// The words, read as the recovery code's sheet has them (each refusal's
/// exact sentence: recovery_code.rs), then the proof and the wrap key.
/// Nothing is sent until they check out.
fn read_words(words: &str) -> Result<recovery_code::Secrets> {
    let canonical = Zeroizing::new(
        recovery_code::read(words).map_err(|refusal| Error::Recovery(refusal.message()))?,
    );
    recovery_code::secrets(&canonical)
}

/// A release's private keys, checked to open with the user key from the
/// words (their MACs first, M11): the RSA private key, and the hybrid
/// private form where the account has one. Any failure is "Your recovery
/// code didn't open your vault."
fn opens(user_key: &SymmetricKey, private_key: &str, kem: Option<&str>) -> Result<()> {
    let didnt = || Error::Recovery(recovery_code::DIDNT_OPEN.into());
    let der = EncString::parse(private_key)
        .and_then(|e| e.decrypt(user_key))
        .map_err(|_| didnt())?;
    PrivateKey::from_pkcs8_der(&der).map_err(|_| didnt())?;
    if let Some(kem) = kem {
        HybridKey::open_private_form(kem, user_key).map_err(|_| didnt())?;
    }
    Ok(())
}

/// The user key a wrap holds, opened with the words' wrap key: checked
/// against the account's private keys before anything of it is kept.
fn open_release(
    wrap: &str,
    wrap_key: &SymmetricKey,
    private_key: &str,
    kem: Option<&str>,
) -> Result<SymmetricKey> {
    let user_key = recovery_code::open_wrap(wrap, wrap_key)
        .map_err(|_| Error::Recovery(recovery_code::DIDNT_OPEN.into()))?;
    opens(&user_key, private_key, kem)?;
    Ok(user_key)
}

/// A recovery session and its challenge, from a release's or a fresh
/// session's answer.
fn session_of(body: &Value) -> Result<(Zeroizing<String>, [u8; 32])> {
    let session = body["KeykeeperRecoverySession"]
        .as_str()
        .filter(|t| is_token(t))
        .ok_or_else(unreadable)?;
    let challenge: [u8; 32] = body["KeykeeperRecovery"]["challenge"]
        .as_str()
        .and_then(recovery_code::decode_strict_base64)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(unreadable)?;
    Ok((Zeroizing::new(session.to_owned()), challenge))
}

/// What the finish came to, for accounts/getting_back.rs: the sign-in to
/// keep (with which account, its KDF settings, and the leaked passwords'
/// check that waits), or what the screens say.
pub enum Finished {
    SignedIn(Box<SignedIn>),
    Answer(Value),
}

/// A finish's sign-in: its session (its user key the recovered one), the
/// server as this device asks it, which account, its KDF settings, whether
/// the new master password's leaked passwords' check waits, and what the
/// sign-in keeps of that password for the checks after it.
pub struct SignedIn {
    pub session: Box<Session>,
    pub server: Server,
    pub to: For,
    pub prelogin: Prelogin,
    pub unchecked: bool,
    pub entering: crate::app::Entering,
}

/// What a refused finish says besides the server's words (RW-R1, RA-R1,
/// RA-R2): `notSaved`, the new sheet surely wasn't kept; `unknown`, no
/// answer came from the server itself, so it can't be told; `codeGone`,
/// Strict is on now, so neither sheet works; `canceled` beside `notSaved`,
/// when what canceled it may have been a new recovery code or turning the
/// code off elsewhere, so the old sheet may not work either; and `ended`,
/// the request is over and forgotten here.
pub(crate) fn finish_refused(error: Error, ended: bool) -> Value {
    let field = crate::app::personal::sheet_failure(&error);
    let mut answer = json!({ "ok": false, "error": error.to_string(), "offline": error.offline() });
    answer[field] = true.into();
    if matches!(&error, Error::Recovery(words) if words == CANCELED) {
        answer["canceled"] = true.into();
    }
    answer["ended"] = ended.into();
    answer
}

/// Getting back in, on this device: what's kept, and the steps in memory.
pub struct GettingBack {
    pub(crate) kept: Kept,
    asking: Option<Asking>,
    finishing: Option<Finishing>,
}

impl GettingBack {
    /// What's kept in `dir` (the app folder's `recovery/`), swept now;
    /// nothing on the disk for None (beside the app).
    pub fn new(dir: Option<PathBuf>, secrets: Arc<dyn SecretStore>) -> GettingBack {
        let mut kept = Kept::new(dir, secrets);
        kept.sweep();
        GettingBack {
            kept,
            asking: None,
            finishing: None,
        }
    }

    /// Drops every step in memory: the proof, the second step, and the
    /// finishing screens' user key, session, and new values. What's kept
    /// stays.
    pub fn leave(&mut self) {
        self.asking = None;
        self.finishing = None;
    }

    /// `leave`, for one account only: a sign-in to it, or its sign-out.
    pub fn leave_for(&mut self, server: &str, email: &str) {
        if self.asking.as_ref().is_some_and(|a| a.to.is(server, email)) {
            self.asking = None;
        }
        if self
            .finishing
            .as_ref()
            .is_some_and(|f| f.to.is(server, email))
        {
            self.finishing = None;
        }
    }

    /// Forgets everything of a request for this server and email: what's
    /// kept, and what's in memory (Start again, a sign-in to the account,
    /// its sign-out, its end).
    pub fn forget(&mut self, server: &str, email: &str) {
        let (server, email) = (
            server.trim().trim_end_matches('/').to_owned(),
            normalize_email(email),
        );
        self.leave_for(&server, &email);
        self.kept.forget(&server, &email);
    }

    /// The sign-in of the account here `app` was given up: a lost second
    /// step's steps on it go too (what's kept of its request stays, until
    /// its end).
    pub(crate) fn sign_in_given_up(&mut self, app: &str) {
        if self.password_app() == Some(app) {
            self.asking = None;
        }
    }

    /// The lost second step's steps, when they're the password grant's:
    /// which account here sends them.
    pub(crate) fn password_app(&self) -> Option<&str> {
        self.asking.as_ref()?.password_app.as_deref()
    }

    /// The request the finishing screens are for.
    pub(crate) fn finishing_for(&self) -> Option<&For> {
        self.finishing.as_ref().map(|f| &f.to)
    }

    fn keep_stage(&mut self, record: Record) -> Place {
        self.kept.keep(&record)
    }

    /// Takes a step's answer (`granted`, the server's 400 with its
    /// `KeykeeperRecovery`): the second step's offer kept in memory, the
    /// request kept on this device once it has an id and token, the proof
    /// forgotten once it's waiting. The stage, as the screens show it.
    fn took(&mut self, mut asking: Asking, mut body: Value) -> Result<Value> {
        let read = read_stage(&body, asking.server.base());
        crate::server::wipe_json(&mut body);
        match read? {
            Stage::SecondStep { offer, lost } => {
                let answer = second_step_answer(&offer, lost);
                asking.offer = Some(offer);
                asking.offered_at = Instant::now();
                asking.spent = false;
                asking.key_request = None;
                self.asking = Some(asking);
                Ok(answer)
            }
            Stage::Email {
                id,
                token,
                kind,
                email_to,
                expires_at,
            } => {
                let kept_at = now();
                let place = self.keep_stage(Record {
                    to: asking.to.clone(),
                    id: id.clone(),
                    token: token.to_string(),
                    kind: kind.clone(),
                    started_at: None,
                    ends_at: None,
                    ends_two_step: false,
                    kept_at,
                    released: None,
                });
                asking.request = Some((id.clone(), token, kind.clone()));
                asking.offer = None;
                asking.key_request = None;
                self.asking = Some(asking);
                Ok(json!({
                    "stage": "email",
                    "id": id,
                    "kind": kind,
                    "emailTo": email_to,
                    "expiresAt": expires_at,
                    "keptHere": kept_here(place),
                }))
            }
            Stage::Waiting {
                id,
                token,
                kind,
                started_at,
                ends_at,
                ends_two_step,
            } => {
                let token = token
                    .or_else(|| {
                        asking
                            .request
                            .as_ref()
                            .filter(|(kept, _, _)| *kept == id)
                            .map(|(_, token, _)| token.clone())
                    })
                    .ok_or_else(unreadable)?;
                let place = self.keep_stage(Record {
                    to: asking.to.clone(),
                    id: id.clone(),
                    token: token.to_string(),
                    kind: kind.clone(),
                    started_at: started_at.clone(),
                    ends_at: Some(ends_at.clone()),
                    ends_two_step,
                    kept_at: now(),
                    released: None,
                });
                // The proof, the offer, and the request in memory go: the
                // wait has started.
                drop(asking);
                Ok(json!({
                    "stage": "waiting",
                    "id": id,
                    "kind": kind,
                    "startedAt": started_at,
                    "endsAt": ends_at,
                    "endsTwoStep": ends_two_step,
                    "keptHere": kept_here(place),
                }))
            }
        }
    }

    /// A step's refusal: the steps stay for another try, unless it ended
    /// the request, which is then forgotten here.
    fn refused(&mut self, asking: Asking, error: Error) -> Error {
        if ends(&error) {
            if asking.request.is_some() {
                self.kept.forget(&asking.to.server, &asking.to.email);
            }
        } else {
            self.asking = Some(asking);
        }
        error
    }

    /// Sends one of the recovery code's grant's steps for `asking` and takes
    /// its answer (`took`), or its refusal (`refused`): a second step the
    /// server didn't take in the sign-in's words.
    fn send(&mut self, asking: Asking, step: Step<'_>) -> Result<Value> {
        let granted = asking.fields(step).and_then(|form| {
            asking
                .server
                .recovery_code_grant(&form.fields, &form.secrets)
        });
        match granted {
            Ok(Granted::Stage(body)) => self.took(asking, body),
            // A release answers only a request's id and token after its
            // wait (`release`), never these steps.
            Ok(Granted::Released(mut body)) => {
                crate::server::wipe_json(&mut body);
                Err(self.refused(asking, unreadable()))
            }
            Err(e) => {
                let e = match step {
                    Step::Second(provider, _) => {
                        second_step_refused(e, provider.parse().unwrap_or_default())
                    }
                    _ => e,
                };
                Err(self.refused(asking, e))
            }
        }
    }

    /// The recovery code's first step (DESIGN.md, "Using it", step 2): the
    /// words read first (nothing is sent until they check out), then the
    /// email, the proof, and this device, with "I lost my second step too"
    /// when `lost`. A newer request replaces any in memory. The stage it
    /// gets to: the second step, the email code, or the wait. A refusal
    /// leaves nothing in memory.
    pub fn start(&mut self, to: For, words: &str, lost: bool) -> Result<Value> {
        self.kept.sweep();
        let secrets = read_words(words)?;
        if to.email.is_empty() {
            return Err(Error::Recovery(EMAIL_FIRST.into()));
        }
        let proof = Zeroizing::new(recovery_code::proof_text(&secrets.proof));
        drop(secrets);
        let server = to.server()?;
        self.leave();
        let asking = Asking {
            server,
            to,
            proof: Some(proof),
            lost,
            offer: None,
            offered_at: Instant::now(),
            spent: false,
            key_request: None,
            request: None,
            password_app: None,
        };
        let answer = self.send(asking, Step::First);
        if answer.is_err() {
            // Nothing to try again from: the first step starts over.
            self.asking = None;
        }
        answer
    }

    fn asking_second_step(&mut self) -> Result<Asking> {
        match self.asking.take() {
            Some(asking) if asking.offer.is_some() && asking.proof.is_some() => Ok(asking),
            other => {
                self.asking = other;
                Err(Error::Recovery(STEPS_FIRST.into()))
            }
        }
    }

    /// The second step that counts here (step 3): the first step's fields
    /// again with `twoFactorProvider` and `twoFactorToken`, an authenticator
    /// app's code (0) or a security key's answer (7), and never anything
    /// else (no remembered device's token, no two-step recovery code).
    pub fn second_step(&mut self, provider: u8, token: &str) -> Result<Value> {
        self.kept.sweep();
        if !matches!(provider, two_step::AUTHENTICATOR | two_step::SECURITY_KEY) {
            return Err(Error::Recovery(COUNTED_ONLY.into()));
        }
        let token = Zeroizing::new(token.trim().to_owned());
        if token.is_empty() {
            return Err(Error::Recovery(AUTHENTICATOR_CODE.into()));
        }
        let mut asking = self.asking_second_step()?;
        if provider == two_step::SECURITY_KEY {
            asking.spent = true;
        }
        let provider = provider.to_string();
        self.send(asking, Step::Second(&provider, &token))
    }

    /// "I lost my second step too" (L-k), from the second step's stage: the
    /// first step again with `keykeeperLostSecondStep=start`. The server
    /// says why where it isn't for this account (a server that sends no
    /// email, a two-step rule).
    pub fn lost_second_step(&mut self) -> Result<Value> {
        self.kept.sweep();
        let mut asking = self.asking_second_step()?;
        asking.lost = true;
        self.send(asking, Step::First)
    }

    /// The security key request for the second step's stage, from its
    /// `TwoFactorProviders2["7"]`, with a fresh challenge (the first step
    /// sent again) when the last was tried or is a few minutes old. None
    /// when that answer went past the second step (it's then the stage).
    pub fn key_request(&mut self) -> Result<Option<Value>> {
        self.kept.sweep();
        let asking = self.asking_second_step()?;
        let fresh = asking.spent || asking.offered_at.elapsed() > Duration::from_secs(240);
        let mut asking = if fresh {
            // The first step again, without the "I lost my second step too"
            // that may have been refused before: the server's stage now.
            let mut asking = asking;
            asking.lost = false;
            let answer = self.send(asking, Step::First)?;
            if answer["stage"] != "secondStep" {
                return Ok(Some(answer));
            }
            self.asking
                .take()
                .ok_or(Error::Recovery(STEPS_FIRST.into()))?
        } else {
            asking
        };
        let options = asking
            .offer
            .as_ref()
            .filter(|o| o.providers.contains(&two_step::SECURITY_KEY))
            .and_then(|offer| offer.security_key.clone());
        let Some(options) = options else {
            self.asking = Some(asking);
            return Err(Error::TwoStep(
                "The server doesn't offer a security key for this account now. Use another way to sign in.",
            ));
        };
        let request = SecurityKeyRequest::new(&options, asking.server.base());
        match request {
            Ok(request) => {
                asking.key_request = Some(request);
                self.asking = Some(asking);
                Ok(None)
            }
            Err(e) => {
                self.asking = Some(asking);
                Err(e)
            }
        }
    }

    /// The security key request `key_request` made, for the key to sign.
    pub fn key_pending(&self) -> Result<SecurityKeyRequest> {
        self.asking
            .as_ref()
            .and_then(|a| a.key_request.clone())
            .ok_or(Error::Recovery(KEY_FIRST.into()))
    }

    /// The security key's answer to `request`, which must be the one made,
    /// sent as the second step (7).
    pub fn key_answer(
        &mut self,
        request: &SecurityKeyRequest,
        answer: &KeyAnswer,
    ) -> Result<Value> {
        let pending = self.key_pending()?;
        if pending.client_data_json != request.client_data_json {
            return Err(Error::Canceled);
        }
        if let Some(asking) = &mut self.asking {
            asking.key_request = None;
        }
        let token = Zeroizing::new(pending.token(answer)?);
        self.second_step(two_step::SECURITY_KEY, &token)
    }

    /// The email code (step 4), on the recovery code's grant: the request's
    /// id and token with the 8 digits, or with none, which sends another
    /// code. With the code, the wait starts and the proof is forgotten.
    pub fn email_code(&mut self, code: &str) -> Result<Value> {
        self.kept.sweep();
        let code = Self::typed_code(code)?;
        let asking = match self.asking.take() {
            Some(a) if a.request.is_some() && a.password_app.is_none() => a,
            other => {
                self.asking = other;
                return Err(Error::Recovery(STEPS_FIRST.into()));
            }
        };
        self.send(asking, Step::Email(&code))
    }

    /// The email's code as typed: 8 digits (new_device.rs's check), or
    /// nothing, which asks for another.
    pub(crate) fn typed_code(code: &str) -> Result<Zeroizing<String>> {
        Ok(Zeroizing::new(match code.trim() {
            "" => String::new(),
            typed => crate::new_device::email_code(typed)?,
        }))
    }

    /// A lost second step's request on the password grant, as the account
    /// here sends it (`password_app`): where it got to, read as the code
    /// grant's steps are. `app` is that account, `to` its server, email, and
    /// device. Its master password stays in that sign-in, never here.
    pub(crate) fn took_password_stage(&mut self, app: &str, to: For, body: Value) -> Result<Value> {
        let request = self
            .asking
            .take()
            .filter(|a| a.password_app.as_deref() == Some(app) && a.to == to)
            .and_then(|a| a.request.clone());
        let server = to.server()?;
        let asking = Asking {
            server,
            to,
            proof: None,
            lost: true,
            offer: None,
            offered_at: Instant::now(),
            spent: false,
            key_request: None,
            request,
            password_app: Some(app.to_owned()),
        };
        self.took(asking, body)
    }

    /// A lost second step's sign-in after its wait answered with the wait
    /// again: its end kept, as the screens show it. Anything else isn't a
    /// stage this step has.
    pub(crate) fn took_waiting(&mut self, record: &Record, body: Value) -> Result<Value> {
        let asking = Asking {
            server: record.to.server()?,
            to: record.to.clone(),
            proof: None,
            lost: true,
            offer: None,
            offered_at: Instant::now(),
            spent: false,
            key_request: None,
            request: Some((
                record.id.clone(),
                Zeroizing::new(record.token.clone()),
                record.kind.clone(),
            )),
            password_app: None,
        };
        let others = self.asking.take();
        let answer = self.took(asking, body);
        self.asking = others;
        match answer {
            Ok(answer) if answer["stage"] == "waiting" => Ok(answer),
            Ok(_) => Err(unreadable()),
            Err(e) => Err(e),
        }
    }

    /// The request the password grant's email code goes with: its id and
    /// this device's token.
    pub(crate) fn password_request(&self) -> Result<(String, Zeroizing<String>)> {
        self.asking
            .as_ref()
            .filter(|a| a.password_app.is_some())
            .and_then(|a| a.request.as_ref())
            .map(|(id, token, _)| (id.clone(), token.clone()))
            .ok_or(Error::Recovery(STEPS_FIRST.into()))
    }

    /// A password grant's step was refused: as a code grant's is.
    pub(crate) fn password_refused(&mut self, error: Error) -> Error {
        if let Some(asking) = self.asking.take() {
            return self.refused(asking, error);
        }
        error
    }

    /// The request kept here for this server and email, as the sign-in
    /// screen and the waiting page show it: `{id, kind, startedAt, endsAt,
    /// endsTwoStep, released, keptHere}`, or null. Read from the index
    /// alone: no seal is opened.
    pub fn kept(&mut self, server: &str, email: &str) -> Value {
        self.kept.sweep();
        let (server, email) = (server.trim().trim_end_matches('/'), normalize_email(email));
        match self.kept.find(server, &email) {
            Some(l) => json!({
                "id": l.id,
                "kind": l.kind,
                "startedAt": l.started_at,
                "endsAt": l.ends_at,
                "endsTwoStep": l.ends_two_step,
                "released": l.released_until.is_some(),
                "keptHere": kept_here(l.place),
            }),
            None => Value::Null,
        }
    }

    /// Every request kept here, for the app's first screen: `[{server,
    /// email, kind, endsAt, released, keptHere}]`.
    pub fn kept_all(&mut self) -> Value {
        self.kept.sweep();
        Value::Array(
            self.kept
                .listed()
                .into_iter()
                .map(|l| {
                    json!({
                        "server": l.server,
                        "email": l.email,
                        "kind": l.kind,
                        "endsAt": l.ends_at,
                        "released": l.released_until.is_some(),
                        "keptHere": kept_here(l.place),
                    })
                })
                .collect(),
        )
    }

    /// How the request kept for this server and email stands, as the
    /// server says (the API's 4): `{id, kind, stage, startedAt, endsAt,
    /// message, serverDate, forgotten}`. One that's canceled or over is
    /// forgotten here (`forgotten`), with the server's `message`; one whose
    /// end moved (the server was down) is kept with its new end.
    pub fn status(&mut self, server: &str, email: &str) -> Result<Value> {
        self.kept.sweep();
        let (server, email) = (
            server.trim().trim_end_matches('/').to_owned(),
            normalize_email(email),
        );
        let record = self
            .kept
            .get(&server, &email)
            .ok_or(Error::Recovery(NOTHING_KEPT.into()))?;
        let asked = record
            .to
            .server()?
            .recovery_status(&record.id, &record.token);
        let mut answer = match asked {
            Ok(answer) => answer,
            Err(e) => {
                if ends(&e) {
                    self.forget(&server, &email);
                }
                return Err(e);
            }
        };
        let valid = answer["id"] == record.id.as_str()
            && answer["stage"].is_string()
            && answer["kind"].is_string()
            && (answer["message"].is_null() || answer["message"].is_string());
        if !valid {
            return Err(unreadable());
        }
        let over = answer["message"].is_string();
        if over {
            self.forget(&server, &email);
        } else if let Some(ends_at) = date(&answer["endsAt"]) {
            if record.ends_at.as_deref() != Some(&ends_at) {
                let mut moved = record.clone();
                moved.ends_at = Some(ends_at);
                self.kept.keep(&moved);
            }
        }
        answer["forgotten"] = over.into();
        if let Some(fields) = answer.as_object_mut() {
            fields.remove("object");
        }
        Ok(answer)
    }

    /// Coming back after the wait (steps 6 and 7): the words read again
    /// (the same refusals), and the grant sent with the kept request's id
    /// and token and the proof. Before its end, the wait again. Released,
    /// the wrap opened with the words' wrap key and the user key checked
    /// against the account's private keys, or "Your recovery code didn't
    /// open your vault." and nothing kept; then, for the finishing screens,
    /// the user key, the proof, the session and its challenge, the account's
    /// id, KDF settings, and policy, in memory, and what the release gave
    /// kept with the request until its end. Released before (a fresh
    /// session), the wrap kept here (in memory, or with the request), which
    /// the words must open too; with none kept, it says so and the request
    /// is forgotten. `{stage: "waiting", ...}` or `{stage: "opened"}`.
    pub fn release(&mut self, server: &str, email: &str, words: &str) -> Result<Value> {
        self.kept.sweep();
        let secrets = read_words(words)?;
        let (server, email) = (
            server.trim().trim_end_matches('/').to_owned(),
            normalize_email(email),
        );
        let record = self
            .kept
            .get(&server, &email)
            .ok_or(Error::Recovery(NOTHING_KEPT.into()))?;
        if record.kind != "code" {
            return Err(Error::Recovery(LOST_IS_PASSWORDS.into()));
        }
        let proof = Zeroizing::new(recovery_code::proof_text(&secrets.proof));
        let wrap_key = secrets.wrap_key.clone();
        drop(secrets);
        let to = record.to.clone();
        let api = to.server()?;
        let fields = [
            ("keykeeperRecoveryId", record.id.as_str()),
            ("keykeeperRecoveryToken", record.token.as_str()),
            ("keykeeperRecoveryProof", proof.as_str()),
        ];
        let granted = api.recovery_code_grant(&fields, &[&record.token, &proof]);
        let mut body = match granted {
            Ok(Granted::Released(body)) => body,
            Ok(Granted::Stage(mut body)) => {
                let read = read_stage(&body, api.base());
                crate::server::wipe_json(&mut body);
                let Stage::Waiting {
                    id,
                    kind,
                    started_at,
                    ends_at,
                    ends_two_step,
                    ..
                } = read?
                else {
                    return Err(unreadable());
                };
                if id != record.id {
                    return Err(unreadable());
                }
                if record.ends_at.as_deref() != Some(&ends_at) {
                    let mut moved = record.clone();
                    moved.ends_at = Some(ends_at.clone());
                    self.kept.keep(&moved);
                }
                let place = self
                    .kept
                    .find(&server, &email)
                    .map_or(Place::Memory, |l| l.place);
                return Ok(json!({
                    "stage": "waiting",
                    "id": id,
                    "kind": kind,
                    "startedAt": started_at,
                    "endsAt": ends_at,
                    "endsTwoStep": ends_two_step,
                    "keptHere": kept_here(place),
                }));
            }
            Err(e) => {
                if ends(&e) {
                    self.forget(&server, &email);
                }
                return Err(e);
            }
        };
        let opened = self.opened(record, to, api, proof, &wrap_key, &body);
        crate::server::wipe_json(&mut body);
        opened.map(|()| json!({ "stage": "opened" }))
    }

    /// A release's or a fresh session's answer, opened for the finishing
    /// screens (`release`).
    fn opened(
        &mut self,
        record: Record,
        to: For,
        api: Server,
        proof: Zeroizing<String>,
        wrap_key: &SymmetricKey,
        body: &Value,
    ) -> Result<()> {
        let (session, challenge) = session_of(body)?;
        let policy = body["MasterPasswordPolicy"].clone();
        let released = match body["KeykeeperRecovery"]["kind"].as_str() {
            // The release: the only answer that carries these.
            Some("code") => {
                let text = |value: &Value| value.as_str().map(str::to_owned);
                let number = |key: &str| body[key].as_u64().and_then(|n| u32::try_from(n).ok());
                let (Some(wrap), Some(user_id), Some(private_key)) = (
                    text(&body["KeykeeperRecovery"]["wrap"]),
                    text(&body["UserId"]).filter(|id| !id.is_empty()),
                    text(&body["PrivateKey"]),
                ) else {
                    return Err(unreadable());
                };
                let released = Released {
                    wrap,
                    user_id,
                    private_key,
                    kem_private_key: text(&body["KeykeeperKemPrivateKey"]),
                    kdf: body["Kdf"]
                        .as_u64()
                        .and_then(|n| u8::try_from(n).ok())
                        .ok_or_else(unreadable)?,
                    kdf_iterations: number("KdfIterations").ok_or_else(unreadable)?,
                    kdf_memory: number("KdfMemory"),
                    kdf_parallelism: number("KdfParallelism"),
                    policy: policy.clone(),
                    released_at: now(),
                };
                // Its KDF settings within a prelogin's bounds, before
                // anything is kept.
                Kdf::from_prelogin(&released.prelogin())?;
                released
            }
            // A fresh session: the wrap this device has, open in memory for
            // this request (the words must open it to the same key), or
            // kept with it since its release.
            Some("session") => {
                if let Some(finishing) = self.finishing.as_mut().filter(|f| f.id == record.id) {
                    let user_key = recovery_code::open_wrap(&finishing.wrap, wrap_key)
                        .map_err(|_| Error::Recovery(recovery_code::DIDNT_OPEN.into()))?;
                    if user_key != finishing.user_key {
                        return Err(Error::Recovery(recovery_code::DIDNT_OPEN.into()));
                    }
                    finishing.proof = proof;
                    finishing.session = session;
                    finishing.challenge = challenge;
                    finishing.policy = policy;
                    return Ok(());
                }
                match record.released.clone() {
                    Some(mut released) => {
                        released.policy = policy.clone();
                        released
                    }
                    None => {
                        self.forget(&to.server, &to.email);
                        return Err(Error::Recovery(RELEASE_GONE.into()));
                    }
                }
            }
            _ => return Err(unreadable()),
        };
        let user_key = open_release(
            &released.wrap,
            wrap_key,
            &released.private_key,
            released.kem_private_key.as_deref(),
        )?;
        let prelogin = released.prelogin();
        let kdf = Kdf::from_prelogin(&prelogin)?;
        self.finishing = Some(Finishing {
            server: api,
            to,
            id: record.id.clone(),
            token: Zeroizing::new(record.token.clone()),
            proof,
            user_key,
            wrap: released.wrap.clone(),
            user_id: released.user_id.clone(),
            prelogin,
            kdf,
            policy,
            session,
            challenge,
            password: None,
            code: None,
        });
        self.asking = None;
        let mut with_release = record.clone();
        with_release.released = Some(released);
        self.kept.keep(&with_release);
        Ok(())
    }

    fn finishing(&mut self) -> Result<&mut Finishing> {
        self.finishing
            .as_mut()
            .ok_or(Error::Recovery(OPEN_FIRST.into()))
    }

    /// The new master password (DESIGN.md, "Master password rules (D47.3)",
    /// step 8; "Settled in the web build": it meets the organization's
    /// policy): password_rules.rs's rules for the account's email, then the
    /// policy the release or the latest session carried, then the leaked
    /// passwords' check (taken when the service can't be reached, and asked
    /// again at the next unlock with it, as at sign-up). Then the new master
    /// key with the account's own KDF settings, and the new login hash and
    /// the user key under the new stretched key, kept in memory for the
    /// finish. The first problem is the error.
    pub fn new_password(&mut self, password: &str) -> Result<()> {
        let finishing = self.finishing()?;
        let email = finishing.to.email.clone();
        crate::password_rules::check(password, Some(&email), None)
            .map_err(Error::MasterPassword)?;
        MasterPasswordPolicy::from_token(&json!({ "MasterPasswordPolicy": finishing.policy }))
            .check(password, &email)?;
        let unchecked = crate::signup::leaked_check(password)?;
        let kdf = finishing.kdf;
        let master = MasterKey::derive(password, &email, &kdf)?;
        let stretched = master.stretch();
        let finishing = self.finishing()?;
        let key = stretched
            .encrypt(&finishing.user_key.to_bytes())
            .to_string();
        finishing.password = Some(NewPassword {
            hash: Zeroizing::new(master.login_hash(password)),
            key,
            stretched,
            unchecked,
            entering: crate::app::Entering::of(password, &email),
        });
        Ok(())
    }

    /// A new recovery code for the opened user key (recovery_code.rs,
    /// `make`, checked on the device before it's shown): its words, for the
    /// sheet. A second call replaces it.
    pub fn new_code(&mut self) -> Result<Zeroizing<String>> {
        let finishing = self.finishing()?;
        finishing.code = None;
        let made = recovery_code::make(&finishing.user_key)?;
        let words = made.code.clone();
        finishing.code = Some(made);
        Ok(words)
    }

    /// The finish (DESIGN.md, "Finishing"; the API's 3.2): signed, purpose
    /// `finish`, by the user key's signing key over the latest session's
    /// challenge and the hash of the values sent (the request's id, the new
    /// hash, the new key, the KDF settings, and the new code's proof hash
    /// and wrap), and sent with the recovery session. Its 15 minutes run
    /// out: one fresh session (the grant with the id, the token, and the
    /// proof), signed again over its challenge, and sent again. Then the
    /// sign-in to keep, or what the screens say: saved without a sign-in
    /// (single sign-on, a two-step rule), or refused with `notSaved` or
    /// `unknown`. What's kept of the request goes once it's saved, and when
    /// a refusal ends it.
    pub fn finish(&mut self) -> Result<Finished> {
        let finishing = self.finishing()?;
        if finishing.password.is_none() {
            return Err(Error::Recovery(PASSWORD_FIRST.into()));
        }
        if finishing.code.is_none() {
            return Err(Error::Recovery(CODE_FIRST.into()));
        }
        let mut fresh = false;
        loop {
            let finishing = self.finishing.as_ref().expect("checked above");
            let body = finish_body(finishing)?;
            let password = finishing.password.as_ref().expect("checked above");
            let sent = finishing.server.recovery_finish(
                &finishing.session,
                body,
                &password.stretched,
                &finishing.user_key,
            );
            match sent {
                Ok(RecoveryFinish::SignedIn(session)) => {
                    let f = self.finishing.take().expect("checked above");
                    self.kept.forget(&f.to.server, &f.to.email);
                    let password = f.password.expect("checked above");
                    return Ok(Finished::SignedIn(Box::new(SignedIn {
                        session,
                        server: f.server,
                        to: f.to.clone(),
                        prelogin: f.prelogin.clone(),
                        unchecked: password.unchecked,
                        entering: password.entering,
                    })));
                }
                Ok(RecoveryFinish::Saved {
                    said,
                    sso,
                    two_step,
                }) => {
                    let f = self.finishing.take().expect("checked above");
                    self.kept.forget(&f.to.server, &f.to.email);
                    return Ok(Finished::Answer(json!({
                        "ok": false,
                        "saved": true,
                        "error": said,
                        "sso": sso,
                        "twoStepRequiredBy": two_step,
                        "webVault": two_step.as_ref().map(|_| f.to.server.clone()),
                    })));
                }
                // One fresh session, signed again over its challenge.
                Ok(RecoveryFinish::SessionEnded(_)) if !fresh => {
                    fresh = true;
                    if let Err(e) = self.fresh_session() {
                        return Ok(Finished::Answer(self.finish_ends(e)));
                    }
                }
                Ok(RecoveryFinish::SessionEnded(said)) => {
                    return Ok(Finished::Answer(self.finish_ends(Error::Recovery(said))));
                }
                Err(e) => return Ok(Finished::Answer(self.finish_ends(e))),
            }
        }
    }

    /// A refused finish's answer (`finish_refused`): a refusal that ends the
    /// request forgets it here, and with it the finishing screens'; any
    /// other leaves them for another try.
    fn finish_ends(&mut self, error: Error) -> Value {
        let ended = ends(&error);
        if ended {
            if let Some(to) = self.finishing.as_ref().map(|f| f.to.clone()) {
                self.forget(&to.server, &to.email);
            }
        }
        finish_refused(error, ended)
    }

    /// A fresh recovery session for the request being finished: the grant
    /// with its id, its token, and the proof kept in memory. Its answer is
    /// the new session and challenge, and nothing else.
    fn fresh_session(&mut self) -> Result<()> {
        let finishing = self
            .finishing
            .as_ref()
            .ok_or(Error::Recovery(OPEN_FIRST.into()))?;
        let fields = [
            ("keykeeperRecoveryId", finishing.id.as_str()),
            ("keykeeperRecoveryToken", finishing.token.as_str()),
            ("keykeeperRecoveryProof", finishing.proof.as_str()),
        ];
        let granted = finishing
            .server
            .recovery_code_grant(&fields, &[&finishing.token, &finishing.proof])?;
        let Granted::Released(mut body) = granted else {
            return Err(unreadable());
        };
        let read = if body["KeykeeperRecovery"]["kind"] == "session" {
            session_of(&body)
        } else {
            Err(unreadable())
        };
        let policy = body["MasterPasswordPolicy"].clone();
        crate::server::wipe_json(&mut body);
        let (session, challenge) = read?;
        let finishing = self.finishing.as_mut().expect("found above");
        finishing.session = session;
        finishing.challenge = challenge;
        finishing.policy = policy;
        Ok(())
    }
}

/// The finish's body (the API's 3.2), signed over the latest session's
/// challenge and the hash of exactly these values.
fn finish_body(finishing: &Finishing) -> Result<Value> {
    let password = finishing
        .password
        .as_ref()
        .ok_or(Error::Recovery(PASSWORD_FIRST.into()))?;
    let code = finishing
        .code
        .as_ref()
        .ok_or(Error::Recovery(CODE_FIRST.into()))?;
    let kdf = kdf_text(&finishing.kdf);
    let hash = values_hash(&NewValues {
        request_id: &finishing.id,
        master_password_hash: &password.hash,
        key: &password.key,
        kdf: &kdf,
        recovery_code_proof_hash: &code.proof_hash,
        recovery_code_wrap: &code.wrap,
        ..NewValues::default()
    });
    let signing = SigningKey::derive(&finishing.user_key, &finishing.user_id)?;
    let signature = signing.sign(
        Purpose::Finish,
        &finishing.user_id,
        &finishing.challenge,
        &hash,
    );
    drop(signing);
    Ok(json!({
        "masterPasswordHash": password.hash.as_str(),
        "key": password.key,
        "kdf": crate::server::kdf_body(&finishing.kdf),
        "recoveryCodeProofHash": code.proof_hash,
        "recoveryCodeWrap": code.wrap,
        "signature": signature,
        "clientId": finishing.server.client_id(),
    }))
}
