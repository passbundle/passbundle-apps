//! A new master password from a device that still unlocks (DESIGN.md in the
//! meta repo, "Getting back into a personal account": "A device that still
//! unlocks (D47.5)", its first part only, so every reset takes the recovery
//! code's wait; "Master password rules (D47.3)"; "What the server stores and
//! answers", "The user key's signing key", purpose `without-current`; the
//! API is passbundle-server's `keykeeper_unlocked_reset`, the API brief's
//! section 11). The vault is open here, so no key moves: the user key goes
//! under a new master key, with a signature by the user key's signing key
//! over the challenge and those values, which a session alone can't make.
//!
//! - **The unlock made for this:** the PIN typed (or typed again while the
//!   vault is open, `confirm_reset_with_pin`), the phone's or the Mac's
//!   biometric prompt that says "Set a new master password", or Windows
//!   Hello's own prompt. Each unlock or confirmation with one of them is
//!   noted (`proven`), and the first challenge takes it within two minutes,
//!   with the approval it may also have confirmed. What it was says why the
//!   reset waits (`unlockedWith`).
//! - **The challenge** (`POST /api/keykeeper/password/without-current/
//!   challenge`): the second step the account has, as the sign-in's offer
//!   (never the remember-me token or the two-step recovery code), the code
//!   by email where the server sends one, and the wait. Kept in memory until
//!   it's used, replaced, or the account locks; asked again before a second
//!   step that needs a fresh one (a security key's, Duo's) or once it's 4
//!   minutes old. Where email codes to the account's own address are among
//!   the account's methods, the reset's own code stands for the second step
//!   (the server's `KeykeeperSameCode`, L-d), so nothing more is asked.
//! - **The new master password:** our rules for the account's email and
//!   name, the organizations' policy in the sync, and the leaked passwords'
//!   check (taken when the service can't be reached, and asked again at the
//!   next unlock with it); the new master key with the account's own KDF
//!   settings. Kept in memory with the email's code until the save, since a
//!   security key's or Duo's answer goes with them at once.
//! - **The save** (`POST /api/keykeeper/password/without-current`): signed,
//!   purpose `without-current`, over the latest challenge and the values'
//!   hash, with the request's id, the code's proof hash, and its wrap empty.
//!   Waiting: the request, which this device's notices leave out and the
//!   remember checks wait for. A wait of none (`done`) ended every session,
//!   this one too: as after a password change, the account locks, its
//!   refresh token and PIN go, and it signs in again with the new one. A
//!   second step the server asks for again is its offer again; every other
//!   refusal is the server's sentence, but a second step's checks' own
//!   words, which say the method's.

use std::time::{Duration, Instant, SystemTime};

use serde_json::{json, Value};
use zeroize::Zeroizing;

use super::{App, Step};
use crate::kdf::{Kdf, MasterKey};
use crate::master_password_policy::MasterPasswordPolicy;
use crate::recovery_code::decode_strict_base64;
use crate::remember_check::{self, RememberCheck};
use crate::security_key::{KeyAnswer, SecurityKeyRequest};
use crate::server::RecoveryRequest as Request;
use crate::two_step::{self, Offer};
use crate::user_key_signing::{kdf_text, values_hash, NewValues, Purpose, SigningKey};
use crate::{Error, Result};

#[cfg(test)]
#[path = "unlocked_reset_tests.rs"]
mod tests;

/// What unlocked the vault for this, which says why the reset waits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unlocked {
    /// The PIN: "A PIN is easier to watch over a shoulder than a
    /// fingerprint, ..."
    Pin,
    /// Windows Hello, through the desktop agent: "Windows Hello also takes
    /// your Windows PIN, ..."
    WindowsHello,
    /// A fingerprint or face, with no biometric key registered (the first
    /// part has none): "This device can't show our server that it was your
    /// fingerprint or face, ..."
    Biometric,
}

impl Unlocked {
    /// As the screens read it.
    pub fn name(self) -> &'static str {
        match self {
            Unlocked::Pin => "pin",
            Unlocked::WindowsHello => "windowsHello",
            Unlocked::Biometric => "biometric",
        }
    }

    /// The desktop agent's biometrics: Windows Hello on Windows, Touch ID
    /// where the Mac uses the agent's.
    pub(crate) fn agent() -> Unlocked {
        if cfg!(windows) {
            Unlocked::WindowsHello
        } else {
            Unlocked::Biometric
        }
    }
}

/// How long the unlock made for this counts: the screens ask for the
/// challenge right after it.
const PROOF_LASTS: Duration = Duration::from_secs(120);

/// The challenge is good for 5 minutes; one this old is asked for again
/// before a typed second step goes with it.
const CHALLENGE_FRESH_FOR: Duration = Duration::from_secs(240);

/// The unlock made for this is missing, too old, or the vault locked
/// since: the screens start again from it.
pub const UNLOCK_AGAIN: &str = "Unlock again to set a new master password on this device.";
const PASSWORD_FIRST: &str = "Choose your new master password first.";
const NO_SECOND_STEP: &str = "PassBundle can't use this account's second step here, so it can't set a new master password on this device. Use your recovery code instead.";
const PICK_A_WAY: &str = "Choose how to do your second step.";
const YUBIKEY_NOT_TAKEN: &str =
    "That YubiKey code didn't work. Touch your YubiKey again, or use another way.";
const DUO_NOT_TAKEN: &str = "Duo didn't let this through. Continue with Duo to try again.";
const KEY_NOT_TAKEN: &str =
    "The server didn't take the security key's answer. Try again, or use another way.";
const NO_KEY: &str =
    "The server doesn't offer a security key for this account now. Use another way.";
const NO_DUO: &str = "The server doesn't offer Duo for this account now. Use another way.";

/// The server's sentences about the code by email, said under its field.
pub const EMAIL_CODE_REFUSALS: [&str; 3] = [
    "Enter the code we sent to your email.",
    "That code didn't work. Check the email and try again.",
    "That code can't be used anymore. Ask for another one.",
];

/// A reset under way, from its first challenge: in memory only, wiped when
/// it's saved or left, or the account locks.
pub(super) struct Reset {
    unlocked_with: Unlocked,
    /// The latest challenge, and as the server sent it.
    challenge: [u8; 32],
    challenge_text: String,
    asked_at: Instant,
    /// The second step the server offers, as a sign-in's.
    offer: Offer,
    /// Email codes to the account's own address are a method of its: the
    /// reset's own code stands for the second step.
    same_code: bool,
    /// The server sends a code by email for the reset.
    sends_email: bool,
    email_code: Option<Zeroizing<String>>,
    password: Option<NewPassword>,
    key_request: Option<SecurityKeyRequest>,
}

/// The new master password and what's sent for it.
struct NewPassword {
    /// For signing in again after a wait of none.
    password: Zeroizing<String>,
    hash: Zeroizing<String>,
    /// The user key under the new stretched master key.
    key: String,
    kdf: Kdf,
    /// The leaked passwords' service couldn't be asked.
    unchecked: bool,
}

/// What a save answered.
#[derive(Debug, PartialEq)]
pub enum ResetSaved {
    /// For the screens: the request waiting (`stage` "waiting"), or the
    /// second step asked for again (`stage` "secondStep", the offer).
    Answer(Value),
    /// Saved at once (`stage` "done"): the answer, and where signing in
    /// again with the new master password got to.
    SignedInAgain(Value, Result<Step>),
}

fn unreadable() -> Error {
    Error::Malformed("an answer about a new master password".into())
}

/// A second step the server didn't take, in the method's own words.
fn not_taken(provider: u8) -> Error {
    match provider {
        two_step::YUBIKEY => Error::TwoStep(YUBIKEY_NOT_TAKEN),
        two_step::DUO => Error::TwoStep(DUO_NOT_TAKEN),
        two_step::SECURITY_KEY => Error::TwoStep(KEY_NOT_TAKEN),
        _ => Error::WrongCode,
    }
}

/// The offer, as the two-step screen draws it (ffi.rs, `step`'s
/// `twoFactor`): nothing where the reset's own code stands for it.
fn offer_json(offer: &Offer, same_code: bool) -> Value {
    let providers = if same_code {
        &[][..]
    } else {
        &offer.providers[..]
    };
    json!({
        "secondStep": !providers.is_empty(),
        "providers": providers,
        "email": offer.email,
        "yubikeyNfc": offer.yubikey_nfc,
        "securityKey": crate::security_key::here(),
        "securityKeyWhyNot": crate::security_key::why_not_here(),
    })
}

/// The server's offer, with whether the reset's own code stands for it.
fn read_offer(answer: &Value, base: &str) -> Result<(Offer, bool)> {
    let asked = answer["TwoFactorProviders"]
        .as_array()
        .ok_or_else(unreadable)?;
    let offer = Offer::read(answer, base).ok_or_else(unreadable)?;
    let same_code = offer.providers.contains(&two_step::EMAIL)
        && answer["TwoFactorProviders2"]["1"]["KeykeeperSameCode"] == true;
    if !asked.is_empty() && offer.providers.is_empty() {
        return Err(Error::Recovery(NO_SECOND_STEP.into()));
    }
    Ok((offer, same_code))
}

/// A challenge as the server sent it (the API's 11), checked to be whole.
struct Challenge {
    bytes: [u8; 32],
    text: String,
    offer: Offer,
    same_code: bool,
    /// What the screens say about the email and the wait.
    said: Value,
}

fn read_challenge(answer: &Value, base: &str) -> Result<Challenge> {
    let text = answer["challenge"].as_str().ok_or_else(unreadable)?;
    let bytes: [u8; 32] = decode_strict_base64(text)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(unreadable)?;
    let nullable = |key: &str| {
        answer
            .get(key)
            .is_some_and(|v| v.is_null() || v.is_string())
    };
    let wait = answer["waitHours"].as_u64().filter(|hours| *hours <= 2160);
    let (Some(wait), true, true, true, true) = (
        wait,
        answer["expiresAt"].is_string(),
        answer["emailSent"].is_boolean(),
        nullable("emailTo"),
        nullable("emailExpiresAt"),
    ) else {
        return Err(unreadable());
    };
    let (offer, same_code) = read_offer(answer, base)?;
    let said = json!({
        "emailTo": answer["emailTo"],
        "emailSent": answer["emailSent"],
        "emailExpiresAt": answer["emailExpiresAt"],
        "sendsEmail": answer["emailTo"].is_string(),
        "waitHours": wait,
    });
    Ok(Challenge {
        bytes,
        text: text.to_owned(),
        offer,
        same_code,
        said,
    })
}

/// The save's answer when it's taken (`{id, kind, stage, startedAt,
/// endsAt}`), checked to be whole, with when it ends in milliseconds since
/// 1970.
fn read_saved(answer: &Value) -> Result<(Value, u64)> {
    let ends = answer["endsAt"]
        .as_str()
        .and_then(crate::device_approval::parse_date)
        .ok_or_else(unreadable)?
        .saturating_mul(1000);
    let valid = answer["id"].is_string()
        && answer["kind"] == "pin-reset"
        && matches!(answer["stage"].as_str(), Some("waiting" | "done"))
        && answer["startedAt"].is_string();
    if !valid {
        return Err(unreadable());
    }
    let said = json!({
        "id": answer["id"],
        "kind": answer["kind"],
        "stage": answer["stage"],
        "startedAt": answer["startedAt"],
        "endsAt": answer["endsAt"],
    });
    Ok((said, ends))
}

impl App {
    /// The PIN, biometrics, or Windows Hello unlocked the vault, or confirmed
    /// it's the person while it's open: what a reset's first challenge takes
    /// as the unlock made for it.
    pub(crate) fn proven(&mut self, with: Unlocked) {
        self.personal.proven = Some((Instant::now(), with));
    }

    fn reset(&mut self) -> Result<&mut Reset> {
        self.personal
            .reset
            .as_mut()
            .ok_or_else(|| Error::Recovery(UNLOCK_AGAIN.into()))
    }

    /// The reset's challenge (`POST /api/keykeeper/password/without-current/
    /// challenge`), from the open vault: the first one takes the unlock made
    /// for it, and any after it goes on with the same reset. `send_code`
    /// sends another code by email; `provider` 1 sends the email method's
    /// code where it goes to another address. Answers what the screens show:
    /// the offer (`secondStep`, `providers`, `email`, `yubikeyNfc`,
    /// `securityKey`, `securityKeyWhyNot`), `emailTo`, `emailSent`,
    /// `emailExpiresAt`, `sendsEmail`, `waitHours`, and `unlockedWith`.
    /// Never the challenge.
    pub fn reset_challenge(&mut self, send_code: bool, provider: Option<u8>) -> Result<Value> {
        if self.vault.is_none() {
            return Err(Error::SignedOut);
        }
        let unlocked_with = match &self.personal.reset {
            Some(reset) => reset.unlocked_with,
            None => self
                .personal
                .proven
                .filter(|(at, _)| at.elapsed() < PROOF_LASTS)
                .map(|(_, with)| with)
                .ok_or_else(|| Error::Recovery(UNLOCK_AGAIN.into()))?,
        };
        let mut answer = self.request(Request::ResetChallenge {
            send_code,
            provider,
        })?;
        let base = self.server.as_ref().ok_or(Error::SignedOut)?.base();
        let read = read_challenge(&answer, base);
        crate::server::wipe_json(&mut answer);
        let Challenge {
            bytes,
            text,
            offer,
            same_code,
            mut said,
        } = read?;
        let sends_email = said["sendsEmail"] == true;
        for (k, v) in offer_json(&offer, same_code)
            .as_object()
            .into_iter()
            .flatten()
        {
            said[k] = v.clone();
        }
        said["unlockedWith"] = unlocked_with.name().into();
        match self.personal.reset.as_mut() {
            Some(reset) => {
                reset.challenge = bytes;
                reset.challenge_text = text;
                reset.asked_at = Instant::now();
                reset.offer = offer;
                reset.same_code = same_code;
                reset.sends_email = sends_email;
                reset.key_request = None;
            }
            None => {
                // Used up, with an approval the same prompt confirmed.
                self.personal.proven = None;
                self.confirmed = None;
                self.personal.reset = Some(Reset {
                    unlocked_with,
                    challenge: bytes,
                    challenge_text: text,
                    asked_at: Instant::now(),
                    offer,
                    same_code,
                    sends_email,
                    email_code: None,
                    password: None,
                    key_request: None,
                });
            }
        }
        Ok(said)
    }

    /// The code from the email, kept for the save. Nothing is sent.
    pub fn reset_email_code(&mut self, code: &str) -> Result<()> {
        let code = code.trim();
        if code.is_empty() || code.chars().count() > 64 {
            return Err(Error::Recovery(EMAIL_CODE_REFUSALS[0].into()));
        }
        self.reset()?.email_code = Some(Zeroizing::new(code.to_owned()));
        Ok(())
    }

    /// The new master password, checked and kept for the save: our rules
    /// for the account's email and name, then the organizations' policy in
    /// the sync, then the leaked passwords' check; then the new master key
    /// with the account's KDF settings, its login hash, and the user key
    /// under its stretched key. The first problem is the error.
    pub fn reset_new_password(&mut self, password: &str) -> Result<()> {
        self.reset()?;
        let sync = self.kept_profile()?;
        let settings = self.settings.as_ref().ok_or(Error::SignedOut)?;
        let email = settings.email.clone();
        crate::password_rules::check(password, Some(&email), sync["profile"]["name"].as_str())
            .map_err(Error::MasterPassword)?;
        MasterPasswordPolicy::from_sync(&sync).check(password, &email)?;
        let unchecked = crate::signup::leaked_check(password)?;
        let kdf = Kdf::from_prelogin(&settings.prelogin())?;
        let master = MasterKey::derive(password, &email, &kdf)?;
        let user_key = self.vault.as_ref().ok_or(Error::SignedOut)?.user_key();
        let key = master.stretch().encrypt(&user_key.to_bytes()).to_string();
        let hash = Zeroizing::new(master.login_hash(password));
        self.reset()?.password = Some(NewPassword {
            password: Zeroizing::new(password.to_owned()),
            hash,
            key,
            kdf,
            unchecked,
        });
        Ok(())
    }

    /// The save with a typed second step (`provider` 0, 1, or 3 with its
    /// `token`), or none where the challenge asked none: asks a fresh
    /// challenge first once the last is 4 minutes old.
    pub fn reset_save(&mut self, provider: Option<u8>, token: &str) -> Result<ResetSaved> {
        let reset = self.reset()?;
        let second = if reset.same_code {
            Some((two_step::EMAIL, Zeroizing::new(String::new())))
        } else if reset.offer.providers.is_empty() {
            None
        } else {
            let provider = provider
                .filter(|p| reset.offer.providers.contains(p))
                .ok_or(Error::TwoStep(PICK_A_WAY))?;
            let token = match provider {
                two_step::AUTHENTICATOR | two_step::EMAIL => token.trim().to_owned(),
                two_step::YUBIKEY => two_step::yubikey_otp(token)?,
                _ => return Err(Error::TwoStep(PICK_A_WAY)),
            };
            if token.is_empty() {
                return Err(Error::WrongCode);
            }
            Some((provider, Zeroizing::new(token)))
        };
        if reset.password.is_none() {
            return Err(Error::Recovery(PASSWORD_FIRST.into()));
        }
        if reset.asked_at.elapsed() > CHALLENGE_FRESH_FOR {
            self.reset_challenge(false, None)?;
        }
        self.send_reset(second)
    }

    /// A security key's check for the reset: a fresh challenge, whose
    /// answer carries a WebAuthn request of the reset's own, kept for
    /// `reset_key_answer`.
    pub fn reset_key_request(&mut self) -> Result<()> {
        self.reset()?.key_request = None;
        self.reset_challenge(false, None)?;
        let base = self
            .server
            .as_ref()
            .ok_or(Error::SignedOut)?
            .base()
            .to_owned();
        let reset = self.reset()?;
        if reset.same_code || !reset.offer.providers.contains(&two_step::SECURITY_KEY) {
            return Err(Error::TwoStep(NO_KEY));
        }
        let options = reset
            .offer
            .security_key
            .clone()
            .ok_or(Error::TwoStep(NO_KEY))?;
        reset.key_request = Some(SecurityKeyRequest::new(&options, &base)?);
        Ok(())
    }

    /// The check `reset_key_request` prepared, for asking the key without
    /// the app held.
    pub fn reset_key_pending(&mut self) -> Result<SecurityKeyRequest> {
        self.reset()?
            .key_request
            .clone()
            .ok_or(Error::TwoStep(NO_KEY))
    }

    /// The save with the security key's answer to `request` (provider 7),
    /// at once, while its challenge is fresh. A check prepared since in its
    /// place is `Canceled`.
    pub fn reset_key_answer(
        &mut self,
        request: &SecurityKeyRequest,
        answer: &KeyAnswer,
    ) -> Result<ResetSaved> {
        let pending = self.reset_key_pending()?;
        if pending.client_data_json != request.client_data_json {
            return Err(Error::Canceled);
        }
        self.reset()?.key_request = None;
        let token = Zeroizing::new(pending.token(answer)?);
        self.send_reset(Some((two_step::SECURITY_KEY, token)))
    }

    /// Duo's Universal Prompt address for the reset, for the browser, from
    /// a fresh challenge (whose Duo state is the reset's own).
    pub fn reset_duo_address(&mut self) -> Result<String> {
        self.reset_challenge(false, None)?;
        let reset = self.reset()?;
        if reset.same_code || !reset.offer.providers.contains(&two_step::DUO) {
            return Err(Error::TwoStep(NO_DUO));
        }
        reset
            .offer
            .duo
            .as_ref()
            .map(|duo| duo.url.clone())
            .ok_or(Error::TwoStep(NO_DUO))
    }

    /// The save with Duo's answer as the browser hands it back (provider 2),
    /// checked against the reset's Duo state (two_step.rs, `Duo::token`).
    pub fn reset_duo_finish(&mut self, link: &str) -> Result<ResetSaved> {
        let duo = self
            .reset()?
            .offer
            .duo
            .clone()
            .ok_or(Error::TwoStep(NO_DUO))?;
        let token = Zeroizing::new(duo.token(link)?);
        self.send_reset(Some((two_step::DUO, token)))
    }

    /// The screens left the reset: what it kept goes.
    pub fn reset_leave(&mut self) {
        self.personal.reset = None;
    }

    /// The save itself, signed over the latest challenge.
    fn send_reset(&mut self, second: Option<(u8, Zeroizing<String>)>) -> Result<ResetSaved> {
        let reset = self.reset()?;
        let password = reset
            .password
            .as_ref()
            .ok_or_else(|| Error::Recovery(PASSWORD_FIRST.into()))?;
        if reset.sends_email && reset.email_code.is_none() {
            return Err(Error::Recovery(EMAIL_CODE_REFUSALS[0].into()));
        }
        let (hash, key, kdf) = (password.hash.clone(), password.key.clone(), password.kdf);
        let (challenge, challenge_text) = (reset.challenge, reset.challenge_text.clone());
        let email_code = reset.email_code.clone();
        let vault = self.vault.as_ref().ok_or(Error::SignedOut)?;
        let user_id = vault.user_id.clone();
        let kdf_signed = kdf_text(&kdf);
        let values = values_hash(&NewValues {
            master_password_hash: &hash,
            key: &key,
            kdf: &kdf_signed,
            ..NewValues::default()
        });
        let signing = SigningKey::derive(vault.user_key(), &user_id)?;
        let signature = signing.sign(Purpose::WithoutCurrent, &user_id, &challenge, &values);
        drop(signing);
        let sent = self.request(Request::Reset {
            hash: &hash,
            key: &key,
            kdf: &kdf,
            challenge: &challenge_text,
            signature: &signature,
            email_code: email_code.as_deref().map(String::as_str),
            second_step: second.as_ref().map(|(p, token)| (*p, token.as_str())),
        });
        let mut answer = match sent {
            Ok(answer) => answer,
            Err(Error::WrongCode) => {
                return Err(not_taken(
                    second.map_or(two_step::AUTHENTICATOR, |(p, _)| p),
                ))
            }
            Err(e) => return Err(e),
        };
        if answer["TwoFactorProviders"].is_array() {
            let base = self.server.as_ref().ok_or(Error::SignedOut)?.base();
            let read = read_offer(&answer, base);
            crate::server::wipe_json(&mut answer);
            let (offer, same_code) = read?;
            let reset = self.reset()?;
            let mut said = offer_json(&offer, same_code);
            reset.offer = offer;
            reset.same_code = same_code;
            reset.key_request = None;
            said["stage"] = "secondStep".into();
            return Ok(ResetSaved::Answer(said));
        }
        let (mut said, ends) = read_saved(&answer)?;
        let reset = self.personal.reset.take().expect("found above");
        let password = reset.password.expect("found above");
        said["unlockedWith"] = reset.unlocked_with.name().into();
        self.set_check_state(crate::store::MasterPasswordCheck {
            unchecked: password.unchecked,
            leaked: false,
        });
        if said["stage"] == "waiting" {
            // No check before it takes effect: the old one is the one
            // forgotten, and the new one doesn't unlock here yet.
            let _ = self
                .store
                .write(remember_check::FILE, &RememberCheck::waiting(ends).text());
            return Ok(ResetSaved::Answer(said));
        }
        Ok(ResetSaved::SignedInAgain(
            said,
            self.signed_in_again(password),
        ))
    }

    /// Saved at once: every session ended, this one too. As after a
    /// password change, the account locks, its refresh token and PIN go,
    /// the kept vault takes the new wrap, the remember checks start again,
    /// and it signs in again with the new master password.
    fn signed_in_again(&mut self, password: NewPassword) -> Result<Step> {
        let mut sync = self.kept_profile()?;
        let settings = self.settings.as_ref().ok_or(Error::SignedOut)?;
        let (server, email) = (settings.server.clone(), settings.email.clone());
        self.lock();
        if let Some(settings) = &self.settings {
            super::forget_refresh_token(&*self.secrets, &self.store, settings);
        }
        crate::pin::forget(&self.store);
        sync["profile"]["key"] = password.key.clone().into();
        sync["profile"]["keykeeperMustChangePassword"] = false.into();
        if self.store.save_sync(&sync.to_string()).is_err() {
            self.store.forget_vault();
        }
        let _ = self.store.write(
            remember_check::FILE,
            &RememberCheck::started(SystemTime::now()).text(),
        );
        self.sign_in(&server, &email, &password.password)
    }
}
