//! A signed-in account's side of getting back in (DESIGN.md in the meta
//! repo, "Getting back into a personal account", its first part; the API is
//! passbundle-server's `keykeeper_recovery`, `keykeeper_sign_in_history`, and
//! `two_factor/authenticator`):
//!
//! - The user key's signing key ("What the server stores and answers"):
//!   compared after every unlock or sign-in with the master password, and
//!   registered with that password's hash when the server has none or
//!   another. The hash is kept from that unlock until its one check, then
//!   wiped, as locking wipes it.
//! - What the sync says (must change the master password, a recovery code,
//!   Strict, email stopped) and a sign-in's latest finished recovery, for the
//!   notice "Your account was recovered on <device> at <time>." and its
//!   "This wasn't me".
//! - Settings, "Getting back in": the code, the waits, and Strict, each
//!   change with the master password typed for it, checked against the open
//!   vault first, so a wrong one sends nothing. A new code's sheet is shown
//!   before the server has it, so a save that fails says whether it surely
//!   didn't happen (`notSaved`) or can't be told (`unknown`), as the web
//!   build's review asked (RW-R1).
//! - What's waiting, Cancel, and what to offer after one; the sign-in
//!   history and signing a device out; the two-step check-up; an
//!   authenticator app set up right after sign-up (R7); and changing the
//!   master password, by our rules and the organizations' policy.
//! - The lines over the vault about two-step login: the server's nudge, or
//!   for the second week after skipping the second step at sign-up, the
//!   skip's line in its place (two_step_nudge.rs).
//! - "Do you still remember it" (remember_check.rs): whether the lock
//!   screen asks for the master password this time, "Not now", and the
//!   clock a right master password starts again.
//! - What this device answered of the notices over the vault ("Notices
//!   and Cancel"): the requests answered "It's me" here, the ended ones and
//!   the line about email shown here, and the open requests the last
//!   waiting list had, for autofill's line and push's count (`Noticed`).
//!
//! Nothing here is written to disk but the recovered notice, what the
//! notices kept, the dates "Not now" keeps, the day the second step was
//! skipped, and the remember checks' dates, none of them secret.

use super::{App, Date, SecurityKeyRequest, Step};
use crate::remember_check::{self, RememberCheck};
use crate::server::{Recovered, RecoveryRequest as Request};
use crate::user_key_signing::{register_hash, Purpose, SigningKey};
use crate::{recovery_code, Error, Result};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex, Weak};
use std::time::SystemTime;
use zeroize::Zeroizing;

#[derive(Default)]
pub(super) struct Personal {
    pub(super) signing_hash: Option<Zeroizing<String>>,
    registering: Option<Weak<Mutex<Option<Registration>>>>,
    sheet: Option<Sheet>,
    setup: Option<Setup>,
    pub(super) signing_up: bool,
    key_request: Option<SecurityKeyRequest>,
    /// The latest unlock or confirmation with a PIN, biometrics, or
    /// Windows Hello, and when, which a reset from this device takes as the
    /// unlock made for it (unlocked_reset.rs).
    pub(super) proven: Option<(std::time::Instant, super::Unlocked)>,
    /// A reset from this device under way (unlocked_reset.rs).
    pub(super) reset: Option<super::unlocked_reset::Reset>,
}

/// Locking while the server is still preparing a challenge cancels the
/// proof and wipes the hash. The call itself owns it for at most one try.
impl Drop for Personal {
    fn drop(&mut self) {
        if let Some(pending) = self.registering.take().and_then(|w| w.upgrade()) {
            pending.lock().unwrap_or_else(|e| e.into_inner()).take();
        }
    }
}

pub(crate) struct Registration {
    key: SigningKey,
    hash: Zeroizing<String>,
    id: String,
}

pub(crate) enum SigningCall {
    Nothing,
    Same,
    Register {
        server: Box<super::Server>,
        access: Zeroizing<String>,
        pending: Arc<Mutex<Option<Registration>>>,
    },
}

impl SigningCall {
    fn run(self) -> Result<&'static str> {
        let (server, access, pending) = match self {
            Self::Nothing => return Ok("nothing"),
            Self::Same => return Ok("same"),
            Self::Register {
                server,
                access,
                pending,
            } => (server, access, pending),
        };
        let answer = server.recovery_as(&access, Request::Challenge)?;
        let challenge = answer["challenge"].as_str().ok_or_else(unreadable)?;
        let bytes = recovery_code::decode_strict_base64(challenge)
            .and_then(|v| v.try_into().ok())
            .ok_or_else(unreadable)?;
        let Some(Registration { key, hash, id }) =
            pending.lock().unwrap_or_else(|e| e.into_inner()).take()
        else {
            return Ok("nothing");
        };
        let signature = key.sign(
            Purpose::Register,
            &id,
            &bytes,
            &register_hash(&key.public_key()),
        );
        let public = key.public_key_text();
        drop(key);
        let registered = server.recovery_as(
            &access,
            Request::Register {
                hash: &hash,
                public: &public,
                challenge,
                signature: &signature,
            },
        )?;
        if registered["registered"] != true {
            return Err(unreadable());
        }
        Ok("registered")
    }
}

pub(crate) fn signing_outcome(call: Result<SigningCall>) -> Value {
    match call.and_then(SigningCall::run) {
        Ok(outcome) => json!({"outcome":outcome}),
        Err(e) => json!({"outcome":"failed","why":e.to_string()}),
    }
}

struct Sheet {
    hash: Zeroizing<String>,
    proof: String,
    wrap: String,
}

struct Setup {
    hash: Zeroizing<String>,
    verification: Option<Zeroizing<String>>,
}

fn unreadable() -> Error {
    Error::Malformed("an account recovery answer".into())
}
fn checked(value: Value, valid: bool) -> Result<Value> {
    if valid {
        Ok(value)
    } else {
        Err(unreadable())
    }
}

fn fields(value: &Value, strings: &[&str], flags: &[&str]) -> bool {
    strings.iter().all(|k| value[k].is_string()) && flags.iter().all(|k| value[k].is_boolean())
}
fn nullable(value: &Value, key: &str, valid: impl FnOnce(&Value) -> bool) -> bool {
    value.get(key).is_some_and(|v| v.is_null() || valid(v))
}
fn rows(value: &Value, key: &str, valid: impl Fn(&Value) -> bool) -> bool {
    value[key]
        .as_array()
        .is_some_and(|list| list.iter().all(valid))
}
fn source(value: &Value) -> bool {
    nullable(value, "locationSource", |v| {
        v["name"].is_string() && nullable(v, "url", Value::is_string)
    })
}
fn waits(value: &Value) -> bool {
    let hours = |v: &Value| v["hours"].as_u64().is_some_and(|n| n <= 2160);
    ["code", "secondStep"].iter().all(|k| {
        let w = &value["waits"][k];
        hours(w) && nullable(w, "lowered", |v| hours(v) && v["takesEffect"].is_string())
    })
}
fn settings(value: Value) -> Result<Value> {
    let strict = &value["strict"];
    let valid = nullable(&value, "code", |c| c["createdAt"].is_string())
        && waits(&value)
        && fields(strict, &["policy"], &["on", "passkeyOnly"])
        && nullable(strict, "organization", Value::is_string)
        && ["turningOff", "passkeyOnlyTurningOff"]
            .iter()
            .all(|k| nullable(strict, k, |v| fields(v, &["id", "endsAt"], &["mayCancel"])))
        && value["sendsEmail"].is_boolean();
    checked(value, valid)
}
fn hours(n: i32) -> Result<Option<u16>> {
    match n {
        -1 => Ok(None),
        0..=2160 => Ok(Some(n as u16)),
        _ => Err(Error::Recovery(
            "Choose a whole number of hours from 0 to 2160.".into(),
        )),
    }
}

impl App {
    pub(super) fn kept_profile(&self) -> Result<Value> {
        serde_json::from_str(&self.store.sync().ok_or(Error::SignedOut)?).map_err(|_| unreadable())
    }

    pub(super) fn request(&mut self, request: Request<'_>) -> Result<Value> {
        let server = self.server.as_ref().ok_or(Error::SignedOut)?;
        let session = self.session.as_mut().ok_or(Error::SignedOut)?;
        server.recovery(session, request)
    }

    fn checked_hash(&self, password: &str) -> Result<Zeroizing<String>> {
        let settings = self.settings.as_ref().ok_or(Error::SignedOut)?;
        let sync = super::Sync::from_json(&self.store.sync().ok_or(Error::SignedOut)?)?;
        let vault = self.vault.as_ref().ok_or(Error::SignedOut)?;
        let (user, master) =
            crate::vault::user_key_from_password(&sync, &settings.prelogin(), password)?;
        if user != *vault.user_key() {
            return Err(Error::WrongPassword);
        }
        Ok(Zeroizing::new(master.login_hash(password)))
    }

    pub fn recovery_flags(&self) -> Result<Value> {
        let sync = self.kept_profile()?;
        let profile = &sync["profile"];
        let flag = |key: &str| match profile.get(key) {
            None => Ok(false),
            Some(value) => value.as_bool().ok_or_else(unreadable),
        };
        Ok(json!({
            "mustChangePassword":flag("keykeeperMustChangePassword")?,
            "recoveryCode":flag("keykeeperRecoveryCode")?,
            "strict":flag("keykeeperStrict")?,
            "emailStopped":flag("keykeeperEmailStopped")?,
            "masterPassword":!super::delete_account::no_master_password(&sync),
            "policyLine":self.master_password_line(&sync),
        }))
    }

    pub fn signing_key_check(&mut self) -> Value {
        signing_outcome(self.signing_call())
    }

    /// Only the comparison needs the open vault. In particular neither
    /// round trip to the server should hold the accounts lock.
    pub(crate) fn signing_call(&mut self) -> Result<SigningCall> {
        let Some(hash) = self.personal.signing_hash.take() else {
            return Ok(SigningCall::Nothing);
        };
        let vault = self.vault.as_ref().ok_or(Error::SignedOut)?;
        let id = vault.user_id.clone();
        let key = SigningKey::derive(vault.user_key(), &id)?;
        if self.kept_profile()?["profile"]["keykeeperSigningKey"] == key.public_key_text() {
            return Ok(SigningCall::Same);
        }
        let server = self.server.as_ref().ok_or(Error::SignedOut)?;
        let session = self.session.as_mut().ok_or(Error::SignedOut)?;
        // The check follows the unlock's sync, which got a fresh session:
        // without one (offline, or the server didn't answer), nothing is
        // asked now, and never while the core is held for the screens. The
        // next unlock with the master password tries again.
        if session.access_token.is_empty() || session.expires_at <= crate::server::now() + 60 {
            return Ok(SigningCall::Nothing);
        }
        let pending = Arc::new(Mutex::new(Some(Registration { key, hash, id })));
        self.personal.registering = Some(Arc::downgrade(&pending));
        Ok(SigningCall::Register {
            server: Box::new(server.clone()),
            access: session.access_token.clone(),
            pending,
        })
    }

    pub fn recovery_settings(&mut self) -> Result<Value> {
        let mut page = settings(self.request(Request::Settings)?)?;
        // Strict leaves two ways in ("What's left", "Businesses"), and its
        // switch says each where it applies.
        //
        // An organization's reset is the server's word: being enrolled isn't
        // enough, since a company's only owner is, and nobody there could
        // reset hers. A server that doesn't say leaves the promise out,
        // never the page.
        let way_back = self
            .request(Request::WayBack)
            .ok()
            .filter(|said| said["known"] == true)
            .unwrap_or_default();
        // A legacy contact named for Takeover (type 1) and confirmed,
        // waiting, or approved (statuses 2 to 4; invited or only accepted
        // can't take over), as the web vault decides it: upstream's `GET
        // /api/emergency-access/trusted`, left out the same way.
        let takeover = self.request(Request::TrustedContacts).is_ok_and(|list| {
            list["data"].as_array().is_some_and(|contacts| {
                contacts
                    .iter()
                    .any(|c| c["type"] == 1 && matches!(c["status"].as_u64(), Some(2..=4)))
            })
        });
        page["organizationRecovery"] = way_back["ways"]
            .as_array()
            .is_some_and(|ways| ways.iter().any(|way| way == "organization"))
            .into();
        page["waitingFor"] = way_back["waitingFor"].as_str().into();
        page["onlyOwnerOf"] = way_back["onlyOwnerOf"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|company| company["name"].as_str().unwrap_or_default())
            .collect::<Vec<_>>()
            .into();
        page["legacyTakeover"] = takeover.into();
        Ok(page)
    }
    pub fn recovery_set_waits(&mut self, password: &str, code: i32, second: i32) -> Result<Value> {
        let (code, second) = (hours(code)?, hours(second)?);
        let hash = self.checked_hash(password)?;
        settings(self.request(Request::Waits {
            hash: &hash,
            code,
            second,
        })?)
    }
    pub fn recovery_new_code(&mut self, password: &str) -> Result<Zeroizing<String>> {
        self.recovery_new_code_drop();
        let hash = self.checked_hash(password)?;
        let made = recovery_code::make(self.vault.as_ref().ok_or(Error::SignedOut)?.user_key())?;
        self.personal.sheet = Some(Sheet {
            hash,
            proof: made.proof_hash,
            wrap: made.wrap,
        });
        Ok(made.code)
    }
    pub fn recovery_new_code_drop(&mut self) {
        self.personal.sheet = None;
    }
    pub fn recovery_new_code_save(&mut self) -> Result<Value> {
        let sheet = self
            .personal
            .sheet
            .take()
            .ok_or_else(|| Error::Recovery("Make a new recovery code first.".into()))?;
        settings(self.request(Request::Code {
            hash: &sheet.hash,
            proof: &sheet.proof,
            wrap: &sheet.wrap,
        })?)
    }
    pub fn recovery_code_off(&mut self, password: &str) -> Result<Value> {
        let hash = self.checked_hash(password)?;
        let result = settings(self.request(Request::CodeOff(&hash))?)?;
        self.recovery_new_code_drop();
        Ok(result)
    }
    pub fn recovery_strict_on(&mut self, password: &str) -> Result<Value> {
        let hash = self.checked_hash(password)?;
        let result = settings(self.request(Request::StrictOn(&hash))?)?;
        self.recovery_new_code_drop();
        Ok(result)
    }
    pub fn recovery_strict_off(&mut self, password: &str, only: bool) -> Result<Value> {
        let hash = self.checked_hash(password)?;
        settings(self.request(Request::StrictOff(&hash, only))?)
    }

    /// What's waiting, asked with the app held throughout: the bridge asks
    /// without holding it (`pb_recovery_waiting`), then reads the answer
    /// here (`recovery_waiting_read`).
    pub fn recovery_waiting(&mut self) -> Result<Value> {
        let fetched = self.push_call()?.recovery_waiting();
        self.recovery_waiting_read(fetched)
    }

    /// The waiting list as the server answered it, checked to be whole,
    /// with what this device keeps about it beside each part (`Noticed`):
    /// `itsMe` on each open request answered "It's me" here, `shown` on
    /// each ended one shown here, `thisDevice` on a recovery this device
    /// finished, and `emailStoppedShown` once the line about email was said
    /// here. What's kept about requests and ended ones the list no longer
    /// has is let go, and the open requests that aren't this device's own
    /// are kept for autofill to count.
    pub(crate) fn recovery_waiting_read(&self, fetched: Result<Value>) -> Result<Value> {
        let mut v = checked_waiting(fetched?)?;
        let mut noticed = self.noticed();
        let before = noticed.clone();
        let id = |r: &Value| r["id"].as_str().unwrap_or_default().to_owned();
        let open: Vec<String> = v["data"].as_array().into_iter().flatten().map(id).collect();
        let ended: Vec<String> = v["recent"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|r| shown_key(&id(r), r["what"].as_str().unwrap_or_default()))
            .collect();
        noticed.its_me.retain(|i| open.contains(i));
        noticed.shown.retain(|k| ended.contains(k));
        noticed.waiting = v["data"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|r| r["thisDevice"] != true)
            .map(id)
            .collect();
        for r in v["data"].as_array_mut().into_iter().flatten() {
            r["itsMe"] = noticed.its_me.contains(&id(r)).into();
        }
        // A recovery this device finished is its own, as its sign-in's
        // notice says (`recovered_notice`): its line isn't shown here.
        let own = self
            .store
            .read("recovered.json")
            .and_then(|s| serde_json::from_str::<Recovered>(&s).ok())
            .filter(|n| n.device_identifier == self.device_identifier())
            .map(|n| n.id);
        for r in v["recent"].as_array_mut().into_iter().flatten() {
            let key = shown_key(&id(r), r["what"].as_str().unwrap_or_default());
            r["shown"] = noticed.shown.contains(&key).into();
            let mine = own.is_some() && own.as_deref() == r["id"].as_str();
            r["thisDevice"] = mine.into();
        }
        v["emailStoppedShown"] = noticed.email_stopped.into();
        // Only the app keeps what this device noticed: beside it (iOS's
        // AutoFill extension) the list is read and nothing is written, so
        // an "It's me" the app writes at the same moment is never lost.
        if noticed != before && !self.beside {
            // A folder that can't be written leaves the answer as it is:
            // the next one tries again.
            let _ = self.keep_noticed(&noticed);
        }
        Ok(v)
    }

    /// How many requests to get into the account a waiting list just read
    /// (`recovery_waiting_read`) has that aren't this device's own, less
    /// those answered "It's me" here: `{waiting}`, a number only, from the
    /// answer itself, as beside the app nothing of it is kept.
    pub fn recovery_waiting_count(&self, list: &Value) -> Value {
        let waiting = list["data"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|r| r["thisDevice"] != true && r["itsMe"] != true)
            .count();
        json!({ "waiting": waiting })
    }

    fn noticed(&self) -> Noticed {
        self.store
            .read(NOTICED)
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    fn keep_noticed(&self, noticed: &Noticed) -> Result<()> {
        let text = serde_json::to_string(noticed).map_err(|_| unreadable())?;
        self.store.write(NOTICED, &text)
    }

    /// The prompt or a line over the vault was answered here, so this
    /// device doesn't show it again: `what` is "itsMe" for an open
    /// request's prompt (by its `id`), "emailStopped" for the line about
    /// email (no `id`), or an ended one's `what` ("finished", "canceled",
    /// "not-deleted", "wrong-second-step") for its line. Kept in the
    /// account's folder, locked or not; nothing is sent.
    pub fn recovery_seen(&self, id: &str, what: &str) -> Result<()> {
        let mut noticed = self.noticed();
        let add = |list: &mut Vec<String>, key: String| {
            if !list.contains(&key) {
                list.push(key);
            }
            // Never more than the list could have: the server lists
            // what ended in the last 7 days.
            let over = list.len().saturating_sub(KEPT_AT_MOST);
            list.drain(..over);
        };
        let an_id = !id.is_empty()
            && id.len() <= 64
            && id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
        match what {
            "emailStopped" => noticed.email_stopped = true,
            "itsMe" if an_id => add(&mut noticed.its_me, id.to_owned()),
            "finished" | "canceled" | "not-deleted" | "wrong-second-step" if an_id => {
                add(&mut noticed.shown, shown_key(id, what))
            }
            _ => {
                return Err(Error::Recovery(
                    "That isn't something PassBundle shows here.".into(),
                ))
            }
        }
        self.keep_noticed(&noticed)
    }

    /// How many requests to get into the account the last waiting list had
    /// that weren't this device's own, less those answered "It's me" here,
    /// for autofill's line after it unlocks: `{waiting}`, a number only.
    /// Nothing is sent here: autofill asks the server first
    /// (`recovery_waiting`, through ffi.rs's `recovery_waiting_now`), and
    /// this is what that answer, or the app's last one, left.
    pub fn recovery_waiting_kept(&self) -> Value {
        let noticed = self.noticed();
        let waiting = noticed
            .waiting
            .iter()
            .filter(|id| !noticed.its_me.contains(id))
            .count();
        json!({ "waiting": waiting })
    }

    /// The open requests answered "It's me" here, which push's count leaves
    /// out as the prompt does (push.rs).
    pub(crate) fn recovery_its_me(&self) -> Vec<String> {
        self.noticed().its_me
    }
}

/// What this device keeps about the notices over the vault (DESIGN.md in
/// the meta repo, "Notices and Cancel"), in the account's folder, none of
/// it secret: the open requests answered "It's me" here, the ended ones
/// shown here (by id and what ended), whether the server's line about
/// email was said here, and the open requests the last waiting list had
/// that weren't this device's own, which autofill counts.
#[derive(Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct Noticed {
    its_me: Vec<String>,
    shown: Vec<String>,
    email_stopped: bool,
    waiting: Vec<String>,
}

const NOTICED: &str = "recovery-notices.json";

/// The day Skip was pressed at sign-up's second step, on this device.
const SKIPPED: &str = "two-step-skipped";

/// The most of each list kept: far more than a week's requests.
const KEPT_AT_MOST: usize = 200;

fn shown_key(id: &str, what: &str) -> String {
    format!("{id}:{what}")
}

/// The waiting list's answer, checked to be whole.
fn checked_waiting(v: Value) -> Result<Value> {
    let common = |r: &Value| {
        ["device", "ipAddress", "location"]
            .iter()
            .all(|k| nullable(r, k, Value::is_string))
    };
    let valid = waits(&v)
        && v["serverDate"].is_string()
        && source(&v)
        && nullable(&v, "notice", Value::is_string)
        && rows(&v, "data", |r| {
            common(r)
                && fields(
                    r,
                    &["id", "kind", "stage", "startedAt", "endsAt"],
                    &["thisDevice", "approved", "endsTwoStep", "mayCancel"],
                )
                && nullable(r, "deviceType", Value::is_i64)
                && nullable(r, "organization", Value::is_string)
        })
        && rows(&v, "recent", |r| {
            common(r)
                && fields(r, &["id", "kind", "what", "at"], &["afterRelease"])
                && nullable(r, "canceledBy", |by| {
                    by["by"].is_string() && nullable(by, "device", Value::is_string)
                })
        });
    checked(v, valid)
}

impl App {
    pub fn recovery_cancel(&mut self, id: &str) -> Result<Value> {
        let v = self.request(Request::Cancel(id))?;
        let valid = v["id"] == id
            && v["canceled"] == true
            && fields(&v, &["kind"], &["afterRelease"])
            && nullable(&v, "device", Value::is_string);
        checked(v, valid)
    }

    pub fn sign_ins(&mut self) -> Result<Value> {
        let v = self.request(Request::SignIns)?;
        let common = |r: &Value| {
            fields(
                r,
                &["deviceIdentifier", "device"],
                &["thisDevice", "canSignOut"],
            ) && r["deviceType"].is_i64()
        };
        let valid = source(&v)
            && v["keptDays"].is_u64()
            && rows(&v, "signedIn", |r| {
                common(r) && fields(r, &["signedIn", "lastUsed"], &[])
            })
            && rows(&v, "data", |r| {
                common(r)
                    && fields(r, &["id", "date", "how", "ipAddress"], &[])
                    && nullable(r, "location", Value::is_string)
            });
        checked(v, valid)
    }

    pub fn sign_out_device(&mut self, id: &str) -> Result<Value> {
        let mut v = self.request(Request::SignOut(id))?;
        if !v["signedOut"].is_string() {
            return Err(unreadable());
        }
        v["thisDeviceSignedOut"] = json!(id == self.device_identifier());
        Ok(v)
    }

    /// "This wasn't me" for a recovery another device finished: `{signedOut,
    /// mustChangePassword, newPasswordSet}`. Where it says the next unlock
    /// asks for a new master password, the kept sync is marked so at once,
    /// but never where that recovery set a new one (`newPasswordSet`, every
    /// kind but a lost second step's): the person never knew it, so nothing
    /// may ask them for it (passbundle-server, RW2-1), even where an older
    /// server says otherwise. They set their own from a device that still
    /// unlocks.
    pub fn recovered_not_me(&mut self, id: &str) -> Result<Value> {
        let v = self.request(Request::NotMe(id))?;
        let valid = fields(
            &v,
            &["signedOut"],
            &["mustChangePassword", "newPasswordSet"],
        );
        if valid && v["mustChangePassword"] == true && v["newPasswordSet"] != true {
            let mut sync = self.kept_profile()?;
            sync["profile"]["keykeeperMustChangePassword"] = true.into();
            self.store.save_sync(&sync.to_string())?;
        }
        checked(v, valid)
    }

    pub(super) fn keep_recovered(&self, notice: Option<Recovered>) {
        if let Some(n) = notice {
            if let Ok(text) = serde_json::to_string(&n) {
                let _ = self.store.write("recovered.json", &text);
            }
        } else {
            self.store.remove("recovered.json");
        }
    }

    fn seen(&self) -> Vec<String> {
        self.store
            .read("recovered-seen.json")
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }
    pub fn recovered_notice(&self) -> Value {
        let notice = self
            .store
            .read("recovered.json")
            .and_then(|s| serde_json::from_str::<Recovered>(&s).ok())
            .filter(|n| {
                n.device_identifier != self.device_identifier() && !self.seen().contains(&n.id)
            })
            .map(|n| {
                json!({"id":n.id,"kind":n.kind,"device":n.device,"at":n.at,"mayAnswer":n.may_answer})
            });
        json!({"notice":notice})
    }
    pub fn recovered_notice_seen(&self, id: &str) -> Result<()> {
        if self.recovered_notice()["notice"]["id"] == id {
            let mut seen = self.seen();
            seen.push(id.into());
            self.store
                .write("recovered-seen.json", &json!(seen).to_string())?;
        }
        Ok(())
    }

    pub fn two_step_checkup(&mut self) -> Result<Value> {
        let mut v = self.request(Request::Checkup)?;
        if !v["due"].is_boolean() || !rows(&v, "providers", Value::is_u64) {
            return Err(unreadable());
        }
        if self.store.read("checkup-date") == Some(Date::today().iso()) {
            v["due"] = false.into();
        }
        // How this device reaches a security key, as a sign-in's offer
        // says it, for the check's own screen.
        v["securityKey"] = crate::security_key::here().into();
        v["securityKeyWhyNot"] = crate::security_key::why_not_here().into();
        Ok(v)
    }
    pub fn two_step_checkup_not_now(&self) -> Result<()> {
        self.store.write("checkup-date", &Date::today().iso())
    }
    /// A code as a sign-in takes it: an authenticator app's trimmed, a
    /// YubiKey's read as the key types it (two_step.rs), refused before
    /// anything is sent when it can't be one.
    pub fn two_step_checkup_answer(&mut self, provider: u8, token: &str) -> Result<Value> {
        let token = match provider {
            super::two_step::YUBIKEY => Zeroizing::new(super::two_step::yubikey_otp(token)?),
            super::two_step::SECURITY_KEY => Zeroizing::new(token.to_owned()),
            _ => Zeroizing::new(token.trim().to_owned()),
        };
        let v = self.request(Request::Check(provider, &token))?;
        let valid = v["works"].is_boolean();
        checked(v, valid)
    }
    pub fn checkup_key_request(&mut self) -> Result<()> {
        self.personal.key_request = None;
        let v = self.request(Request::KeyRequest)?;
        let base = self.server.as_ref().ok_or(Error::SignedOut)?.base();
        let options = super::Offer::read(&v, base)
            .and_then(|offer| offer.security_key)
            .ok_or_else(unreadable)?;
        self.personal.key_request = Some(SecurityKeyRequest::new(&options, base)?);
        Ok(())
    }
    pub fn checkup_request(&self) -> Result<SecurityKeyRequest> {
        self.personal
            .key_request
            .clone()
            .ok_or_else(|| Error::Recovery("Ask for a security key check first.".into()))
    }
    pub fn checkup_key_answer(
        &mut self,
        request: &SecurityKeyRequest,
        answer: &super::KeyAnswer,
    ) -> Result<Value> {
        let pending = self.checkup_request()?;
        if pending.client_data_json != request.client_data_json {
            return Err(Error::Canceled);
        }
        self.personal.key_request = None;
        let token = Zeroizing::new(pending.token(answer)?);
        self.two_step_checkup_answer(super::two_step::SECURITY_KEY, &token)
    }

    /// The week-after-skipping reminder belongs to this device and account.
    pub fn two_step_skipped(&self) -> Result<()> {
        self.store.write(SKIPPED, &Date::today().iso())
    }

    /// The lines about two-step login over the vault, as its server says
    /// now (`two_step_nudge`), with the day Skip was pressed here at
    /// sign-up: `{twoStepNudge, twoStepSkipped, twoStepCheckup}`. In the
    /// skip's second week the nudge to set it up gives way to the skip's
    /// line, in the server's form (`withEmail`, `checkOff`, `noEmail`, from
    /// `/api/config`, both on where it doesn't say); from its third, or once
    /// the server nudges for a stronger method, the skip is let go and the
    /// usual nudge goes on. With no nudge from the server (a second step set
    /// up, or "Not now"), neither shows. `twoStepCheckup` is the check-up
    /// while it's due (`two_step_checkup`'s answer), or null: asked here,
    /// with the sync, so the screens never wait on the network for it.
    pub fn two_step_lines(&mut self) -> Value {
        use crate::two_step_nudge::{since_skip, SinceSkip, SkippedLine, TwoStepNudge};
        let nudge = self.two_step_nudge();
        let skipped = self
            .store
            .read(SKIPPED)
            .and_then(|day| Date::parse_iso(day.trim()));
        let line = match (skipped, nudge) {
            (Some(_), Some(TwoStepNudge::Stronger)) => {
                self.store.remove(SKIPPED);
                None
            }
            (Some(day), Some(TwoStepNudge::SetUp)) => match since_skip(day, Date::today()) {
                SinceSkip::FirstWeek => None,
                SinceSkip::SecondWeek => {
                    let config = self
                        .server
                        .as_ref()
                        .and_then(|server| server.recovery_config().ok());
                    let on = |key: &str| config.as_ref().is_none_or(|c| c[key] != false);
                    Some(SkippedLine::of(on("sendsEmail"), on("newDeviceCheck")))
                }
                SinceSkip::Over => {
                    self.store.remove(SKIPPED);
                    None
                }
            },
            _ => None,
        };
        // Anything that goes wrong (a server without it, say) is no line.
        let checkup = self.two_step_checkup().ok().filter(|v| v["due"] == true);
        json!({
            "twoStepNudge": if line.is_some() { None } else { nudge },
            "twoStepSkipped": line,
            "twoStepCheckup": checkup,
        })
    }

    /// "Not now" on the skip's line: the skip is let go on this device, and
    /// the usual nudge goes on from the next sync. Nothing is sent.
    pub fn two_step_skipped_not_now(&self) {
        self.store.remove(SKIPPED);
    }

    /// Whether the lock screen asks for the master password this time, where
    /// a PIN or biometrics is on (remember_check.rs): `{due}`. Read from the
    /// account's folder, locked or not. With nothing kept yet (the account's
    /// first unlock here since this came in), the clock starts now.
    pub fn remember_check(&self) -> Result<Value> {
        let now = SystemTime::now();
        let kept = self.store.read(remember_check::FILE);
        let check = match kept.as_deref().and_then(RememberCheck::parse) {
            Some(check) => check,
            None => {
                if self.settings.is_none() {
                    return Err(Error::SignedOut);
                }
                let started = RememberCheck::started(now);
                self.store.write(remember_check::FILE, &started.text())?;
                started
            }
        };
        Ok(json!({ "due": check.due(now) }))
    }

    /// "Not now" to the check: it asks again in a day.
    pub fn remember_check_not_now(&self) -> Result<()> {
        let now = SystemTime::now();
        let kept = self.store.read(remember_check::FILE);
        let check = kept
            .as_deref()
            .and_then(RememberCheck::parse)
            .unwrap_or_else(|| RememberCheck::started(now));
        self.store
            .write(remember_check::FILE, &check.not_now(now).text())
    }

    /// A right master password, at an unlock or a sign-in: the clock starts
    /// again, a check that was due passed. A folder that can't be written
    /// leaves it as it was, which only ever asks sooner.
    pub(super) fn remembered_with_master_password(&self) {
        let now = SystemTime::now();
        let kept = self
            .store
            .read(remember_check::FILE)
            .as_deref()
            .and_then(RememberCheck::parse);
        let after = RememberCheck::after_master_password(kept, now);
        let _ = self.store.write(remember_check::FILE, &after.text());
    }

    pub fn two_step_setup_done(&mut self) {
        self.personal.signing_up = false;
        self.personal.setup = None;
    }
    pub(crate) fn setup_after_signup_step(&mut self) {
        self.personal.signing_up = true;
    }
    pub(crate) fn setup_after_signup(&mut self, hash: Zeroizing<String>) {
        self.personal.setup = Some(Setup {
            hash,
            verification: None,
        });
    }
    fn setup(&mut self) -> Result<&mut Setup> {
        self.personal.setup.as_mut().ok_or_else(|| {
            Error::Recovery("Set up an authenticator app in the web vault after sign-up.".into())
        })
    }
    pub fn authenticator_start(&mut self) -> Result<Value> {
        let setup = self.setup()?;
        setup.verification = None;
        let hash = setup.hash.clone();
        let mut v = self.request(Request::Authenticator(&hash))?;
        let result = (|| {
            if v["authenticator"]["enabled"] == true {
                return Err(Error::Recovery(
                    "An authenticator app is already set up.".into(),
                ));
            }
            let key = v["authenticator"]["key"]
                .as_str()
                .filter(|s| {
                    s.len() == 32
                        && s.bytes()
                            .all(|b| b.is_ascii_uppercase() || matches!(b, b'2'..=b'7'))
                })
                .ok_or_else(unreadable)?;
            let token = v["userVerificationToken"]
                .as_str()
                .filter(|s| !s.is_empty())
                .ok_or_else(unreadable)?;
            let email = self.account().ok_or(Error::SignedOut)?.1;
            let mut label = String::new();
            for b in email.bytes() {
                use std::fmt::Write;
                if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                    label.push(char::from(b));
                } else {
                    let _ = write!(label, "%{b:02X}");
                }
            }
            self.setup()?.verification = Some(Zeroizing::new(token.to_owned()));
            let uri = Zeroizing::new(format!(
                "otpauth://totp/PassBundle:{label}?secret={key}&issuer=PassBundle"
            ));
            Ok(json!({"key":key,"uri":uri.as_str()}))
        })();
        crate::server::wipe_json(&mut v);
        result
    }
    pub fn authenticator_finish(&mut self, key: &str, code: &str) -> Result<Value> {
        let verification = self.setup()?.verification.clone().ok_or_else(|| {
            Error::Recovery("Start setting up the authenticator app first.".into())
        })?;
        let mut v = self.request(Request::Activate {
            key,
            code,
            verification: &verification,
        })?;
        self.two_step_setup_done();
        let mut answer = json!({});
        if let Some(code) = v["keykeeperRecoveryCode"].as_str() {
            answer["twoStepRecoveryCode"] = json!(code);
        }
        let valid = v["authenticator"]["enabled"] == true;
        crate::server::wipe_json(&mut v);
        checked(answer, valid)
    }

    /// Once the server accepts the change the old session and password
    /// must stop working here, even if the next sign-in needs a second step.
    pub fn change_master_password(
        &mut self,
        current: &str,
        new: &str,
    ) -> std::result::Result<Step, NotChanged> {
        let hash = self.checked_hash(current)?;
        let mut sync = self.kept_profile()?;
        let settings = self.settings.as_ref().ok_or(Error::SignedOut)?;
        let server = settings.server.clone();
        let email = settings.email.clone();
        crate::password_rules::check(new, Some(&email), sync["profile"]["name"].as_str())
            .map_err(Error::MasterPassword)?;
        crate::master_password_policy::MasterPasswordPolicy::from_sync(&sync).check(new, &email)?;
        let unchecked = crate::signup::leaked_check(new)?;
        let kdf = crate::kdf::Kdf::from_prelogin(&settings.prelogin())?;
        let master = crate::kdf::MasterKey::derive(new, &email, &kdf)?;
        let new_hash = Zeroizing::new(master.login_hash(new));
        let key = master
            .stretch()
            .encrypt(
                &self
                    .vault
                    .as_ref()
                    .ok_or(Error::SignedOut)?
                    .user_key()
                    .to_bytes(),
            )
            .to_string();
        self.request(Request::Password {
            current: &hash,
            new: &new_hash,
            key: &key,
        })
        .map_err(NotChanged::sent)?;
        self.lock();
        if let Some(settings) = &self.settings {
            super::forget_refresh_token(&*self.secrets, &self.store, settings);
        }
        crate::pin::forget_for_new_master_password(&self.store);
        sync["profile"]["key"] = key.into();
        sync["profile"]["keykeeperMustChangePassword"] = false.into();
        if self.store.save_sync(&sync.to_string()).is_err() {
            self.store.forget_vault();
        }
        self.set_check_state(crate::store::MasterPasswordCheck {
            unchecked,
            leaked: false,
        });
        // A new master password set here: the remember checks start again.
        let _ = self.store.write(
            remember_check::FILE,
            &RememberCheck::started(SystemTime::now()).text(),
        );
        self.sign_in(&server, &email, new)
            .map_err(NotChanged::after)
    }
}

/// Whether the server took a new master password, for what the person is
/// told when they can't go on with it at once (docs/core.md, "A new master
/// password's answer").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Took {
    Yes,
    No,
    /// It may have: nothing says.
    Unsure,
}

impl Took {
    pub fn name(self) -> &'static str {
        match self {
            Took::Yes => "yes",
            Took::No => "no",
            Took::Unsure => "unsure",
        }
    }

    /// What an error of the request itself says. No: nothing was sent (this
    /// device refused it, or found no server to send it to), or the server
    /// refused it. A connection that dropped, no answer in time, a server or
    /// a gateway in trouble (5xx, or a 408), and an answer that can't be read
    /// or is too big say nothing: the server may have it.
    pub fn of(error: &Error) -> Took {
        use crate::error::Unreached;
        match error {
            Error::Status(status) if *status >= 500 || *status == 408 => Took::Unsure,
            Error::Malformed(_) | Error::Redirected(_) | Error::TooBig { .. } => Took::Unsure,
            Error::Network { why, .. } => match why {
                Unreached::NotFound | Unreached::Certificate => Took::No,
                Unreached::NoAnswer | Unreached::TimedOut => Took::Unsure,
            },
            _ => Took::No,
        }
    }
}

/// A change of the master password that didn't finish: whether the server
/// has the new one, and why.
#[derive(Debug, PartialEq)]
pub struct NotChanged {
    pub took: Took,
    pub why: Error,
}

impl NotChanged {
    /// The request with the new one failed.
    fn sent(why: Error) -> NotChanged {
        NotChanged {
            took: Took::of(&why),
            why,
        }
    }

    /// The server has it: signing in with it is what failed.
    pub(crate) fn after(why: Error) -> NotChanged {
        NotChanged {
            took: Took::Yes,
            why,
        }
    }
}

/// Before anything was sent.
impl From<Error> for NotChanged {
    fn from(why: Error) -> NotChanged {
        NotChanged {
            took: Took::No,
            why,
        }
    }
}

/// The server's refusal of a new recovery code in Settings while the account
/// is set to Strict (passbundle-server, `NO_CODE_UNDER_STRICT`): the finish
/// says Strict in other words (`getting_back::STRICT`).
pub const STRICT_NO_CODE: &str = "This account is set to Strict, so it has no recovery code.";

/// What a refusal after a new sheet was shown means for the sheets (the
/// web build's review, RW-R1; the apps' review, RA-R1 and RA-R2):
/// `unknown` when no answer came from the server itself (nothing came back,
/// an answer that can't be read or is too big, or a gateway's 5xx or a 408,
/// which can come after the server saved it), so the person keeps both; `codeGone`
/// when Strict is on now, which deleted the old code too, so neither sheet
/// works; else `notSaved`, the server's own refusal before anything was
/// saved, so the old one still works.
pub fn sheet_failure(error: &Error) -> &'static str {
    match error {
        Error::Status(status) if *status >= 500 || *status == 408 => "unknown",
        Error::Malformed(_) | Error::TooBig { .. } => "unknown",
        e if e.offline() => "unknown",
        Error::Recovery(words)
            if words == crate::getting_back::STRICT || words == STRICT_NO_CODE =>
        {
            "codeGone"
        }
        _ => "notSaved",
    }
}

/// DESIGN.md, "After a Cancel, the fix for what it shows". A released
/// request always takes precedence over the ordinary advice for its kind.
pub fn after_cancel(kind: &str, device: &str, released: bool) -> Value {
    if released {
        return json!({
            "sentence": "It was canceled after that device received your vault's key. Change your encryption key to lock it out.",
            "action": "keyChange",
        });
    }
    match kind {
        "code" => json!({
            "sentence": "Someone has your recovery code. Make a new one.",
            "action": "newCode",
        }),
        "second-step" => json!({
            "sentence": "Someone knows your master password. Change it.",
            "action": "changePassword",
        }),
        "pin-reset" => {
            let device = if device.is_empty() {
                "that device"
            } else {
                device
            };
            json!({
                "sentence": format!("Someone has {device} unlocked. Sign it out."),
                "action": "signOutDevice",
            })
        }
        "delete" => json!({
            "sentence": "Someone may have your email. Change its password and turn on its own two-step login.",
            "action": null,
        }),
        _ => json!({"sentence": null, "action": null}),
    }
}
