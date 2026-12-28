//! The person's PassBundle server: prelogin, signing in (with two-step login
//! and the new-device check), refreshing the session, sync, and saving items
//! (docs/core.md, "Signing in" and "Network"). HTTPS only, except to this
//! computer.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Deserialize;
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::crypto::{EncString, SymmetricKey};
use crate::error::{BadAddress, Error, NoNewAccounts, Result};
use crate::kdf::{normalize_email, Kdf, MasterKey, Prelogin};
use crate::net::{self, http, RootCerts};
use crate::new_device::{self, Held};
use crate::sso;
use crate::two_step::Offer;
use crate::vault::Sync;

/// This app, as the server records it.
#[derive(Clone, Debug)]
pub struct Device {
    /// Upstream's device types: 6 Windows, 7 macOS, 8 Linux (desktop), 0 Android, 1 iOS.
    pub kind: u8,
    pub name: String,
    /// Made once per install and kept by the app.
    pub identifier: String,
}

impl Device {
    /// This computer or phone, with the identifier the app keeps.
    pub fn this_one(identifier: &str) -> Device {
        let (kind, os) = if cfg!(target_os = "windows") {
            (6, "Windows")
        } else if cfg!(target_os = "macos") {
            (7, "macOS")
        } else if cfg!(target_os = "android") {
            (0, "Android")
        } else if cfg!(target_os = "ios") {
            (1, "iOS")
        } else {
            (8, "Linux")
        };
        Device {
            kind,
            name: format!("PassBundle on {os}"),
            identifier: identifier.to_owned(),
        }
    }

    /// A new identifier for a new install.
    pub fn new_identifier() -> String {
        uuid::Uuid::new_v4().to_string()
    }

    fn client_id(&self) -> &'static str {
        if self.kind <= 1 {
            "mobile"
        } else {
            "desktop"
        }
    }
}

/// The account's latest finished recovery, as a sign-in's answer carries it
/// for 90 days (`KeykeeperRecovered`; DESIGN.md in the meta repo, "Sign-in
/// history and 'This wasn't me'"), for "Your account was recovered on
/// <device> at <time>." Nothing in it is secret, so it's kept in the
/// account's folder. `MayAnswer` is false once the account's sessions have
/// ended since that recovery, when "This wasn't me" has nothing left to do
/// and the sign-in history is offered instead ("Settled in the web build");
/// a server from before it said nothing, and the route itself still refuses.
#[derive(Clone, serde::Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub(crate) struct Recovered {
    pub id: String,
    pub kind: String,
    pub device: String,
    pub device_identifier: String,
    pub at: String,
    #[serde(default = "answerable")]
    pub may_answer: bool,
}

fn answerable() -> bool {
    true
}

/// A signed-in session. The user key opens the vault and the tokens reach the server.
pub struct Session {
    pub(crate) recovered: Option<Recovered>,
    pub(crate) signing_hash: Option<Zeroizing<String>>,
    pub access_token: Zeroizing<String>,
    /// For the OS's secret store (docs/core.md, "What's kept where").
    pub refresh_token: Zeroizing<String>,
    /// Seconds since 1970 when the access token stops working.
    pub expires_at: u64,
    pub(crate) user_key: SymmetricKey,
    /// What the sign-in gave this device to send back next time (upstream's
    /// `TwoFactorToken`): the new-device check's token, or two-step login's
    /// "Don't ask again". The app keeps it in the OS's secret store.
    pub(crate) device_token: Option<Zeroizing<String>>,
}

impl Session {
    pub fn user_key(&self) -> &SymmetricKey {
        &self.user_key
    }

    /// The device token this sign-in gave, if any (`device_token`).
    pub fn device_token(&self) -> Option<&str> {
        self.device_token.as_deref().map(String::as_str)
    }

    /// Whether this session began from another device's approval
    /// (device_signin.rs), as its access token says (`signed_in_with`): such
    /// a session doesn't approve a "Sign in with a device" request. False
    /// until the session has an access token (unlocking from the kept sync
    /// leaves it empty until the first refresh), and from a server that
    /// doesn't say.
    pub fn from_approval(&self) -> bool {
        signed_in_with(&self.access_token).as_deref() == Some("authrequest")
    }
}

/// How the session an access token belongs to signed in, as passbundle-server
/// puts it in the token (`keykeeper_signin`: "password", "authrequest",
/// "sso", or an API key's), from refresh to refresh. Read from the token's
/// claims without checking its signature: it decides only what the screens
/// offer, and the server checks it again for anything it allows. None from a
/// server that doesn't say, or for a token that isn't a JWT.
pub(crate) fn signed_in_with(access_token: &str) -> Option<String> {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    let claims = access_token.split('.').nth(1)?;
    let claims = URL_SAFE_NO_PAD.decode(claims.trim_end_matches('=')).ok()?;
    let claims: Value = serde_json::from_slice(&claims).ok()?;
    claims["keykeeper_signin"].as_str().map(str::to_owned)
}

/// Two-step login's second step: the method, as the server numbers them
/// (two_step.rs), and its code or answer.
#[derive(Clone, Debug)]
pub struct TwoFactor {
    pub provider: u8,
    pub code: String,
    /// Skip the second step on this device for a while.
    pub remember: bool,
}

/// A sign-in waiting for its second step, or for the new-device check. It
/// keeps what the KDF made, so finishing doesn't derive the master key
/// again, or a single sign-on's code and verifier, which go again with the
/// second step.
pub struct PendingSignIn {
    /// The email typed: the account's for a password, the one single
    /// sign-on was started with (its device token, an emailed code).
    email: String,
    /// What it signs in with: the master password, another device's
    /// approval, or an organization's single sign-on.
    proof: Proof,
    /// The device token this device was given last time (secrets.rs), sent
    /// as two-step login's "remember" token (provider 5) until the server
    /// answers with two-step login instead.
    remembered: Option<Zeroizing<String>>,
    /// The server answered the device token with two-step login: the token
    /// is no good, and the app forgets it, as upstream's apps do.
    pub(crate) forget_remembered: bool,
    /// The new-device check holding this sign-in, from the server's latest
    /// answer, with this device's token for it; None while two-step login
    /// is what it waits for.
    pub(crate) check: Option<Held>,
    /// What the server offers, from its latest answer.
    pub offer: Offer,
    /// When the server made `offer`: Duo's address and a security key's
    /// challenge in it don't last.
    pub(crate) offered_at: Instant,
    /// Duo's address or the security key's challenge in `offer` was tried:
    /// the server took it, so the next try needs a new one.
    pub(crate) spent: bool,
}

/// What a sign-in proves, sent again with each of its tries.
enum Proof {
    /// The master password: its login hash, sent, and the stretched master
    /// key, which opens the user key in the server's answer. Kept so the KDF
    /// runs once.
    Password {
        login_hash: Zeroizing<String>,
        stretched: SymmetricKey,
    },
    /// Another device's approval (device_signin.rs): the request's id and
    /// access code, sent as `authRequest` and the password, and the user key
    /// the approval brought, which must open the account's private key in
    /// the server's answer.
    Approval {
        request: String,
        access_code: Zeroizing<String>,
        user_key: SymmetricKey,
    },
    /// An organization's single sign-on (sso.rs): the server's one-time code
    /// with this sign-in's PKCE verifier and redirect. The master password
    /// comes after (`SsoSignedIn`).
    Sso(sso::Redeem),
}

impl PendingSignIn {
    /// Whether it's a single sign-on, whose answer waits for the master
    /// password (`Next::Sso`).
    pub fn is_sso(&self) -> bool {
        matches!(self.proof, Proof::Sso(_))
    }

    /// A sign-in with another device's approval of the request `request`
    /// (device_signin.rs): its access code, and the user key it brought.
    /// `remembered` is this device's device token, sent as a password
    /// sign-in sends it.
    pub(crate) fn approved(
        email: &str,
        request: &str,
        access_code: &str,
        user_key: SymmetricKey,
        remembered: Option<Zeroizing<String>>,
    ) -> PendingSignIn {
        PendingSignIn {
            email: normalize_email(email),
            proof: Proof::Approval {
                request: request.to_owned(),
                access_code: Zeroizing::new(access_code.to_owned()),
                user_key,
            },
            remembered: remembered.filter(|t| !t.trim().is_empty()),
            forget_remembered: false,
            check: None,
            offer: Offer::default(),
            offered_at: Instant::now(),
            spent: false,
        }
    }

    fn renew(&mut self, offer: Offer) {
        self.offer = offer;
        self.offered_at = Instant::now();
        self.spent = false;
    }

    /// The new-device check holding it, as the screens show it.
    pub fn check(&self) -> Option<&new_device::Check> {
        self.check.as_ref().map(|held| &held.check)
    }
}

enum Token {
    Done(Session),
    /// A single sign-on went through: the master password opens the key.
    Sso(SsoSignedIn),
    TwoFactor(Offer),
    NewDevice(Held),
    /// A step of a lost second step's request (`send_lost_second_step`):
    /// the server's whole answer, with its `KeykeeperRecovery`.
    Recovery(Value),
}

/// What the password grant with a lost second step's fields came to
/// (`Server::send_lost_second_step`; DESIGN.md in the meta repo, "A lost
/// second step (D47.4)"): where a sign-in got to, as `send_sign_in` says it
/// (an account without two-step login just signs in, and the end of the wait
/// is a sign-in), or a step of the request, as the server answered it: its
/// whole 400 answer, with `KeykeeperRecovery` (the email stage or the
/// waiting stage), for getting_back.rs to read.
pub enum LostNext {
    Next(Box<Next>),
    Stage(Value),
}

/// `LostNext`, for a sign-in made with a lost second step's request
/// (`Server::sign_in_past_lost_second_step`): the sign-in, as
/// `sign_in_remembered` says it, or a step of the request.
pub enum LostSignIn {
    SignIn(Box<SignIn>),
    Stage(Value),
}

/// What the recovery code's grant answered one of its steps
/// (`Server::recovery_code_grant`; DESIGN.md in the meta repo, "The recovery
/// code (D47.1)", "Using it"): a step, the server's whole 400 answer with its
/// `KeykeeperRecovery` (the second step, the email code, or the wait), or,
/// after the wait, its 200: the release, or a fresh recovery session. Each
/// for getting_back.rs to read, which wipes it.
pub enum Granted {
    Stage(Value),
    Released(Value),
}

/// A lost second step's fields for the password grant (`token_with`), and
/// what no refusal may quote.
type RecoveryFields<'a> = (&'a [(&'a str, &'a str)], &'a [&'a str]);

/// What finishing a recovery came to (`Server::recovery_finish`; DESIGN.md
/// in the meta repo, "Finishing"), besides a refusal, which is an error with
/// the server's sentence.
pub enum RecoveryFinish {
    /// Saved, and this device is signed in: the session, its user key opened
    /// with the new master password and checked to be the one recovered.
    SignedIn(Box<Session>),
    /// The recovery session's 15 minutes ran out, or a newer one ended it,
    /// and nothing was saved (401, with the server's sentence): a fresh
    /// session can try again.
    SessionEnded(String),
    /// Saved, and not signed in: the person's organization requires its
    /// single sign-on (with its identifier), or a two-step rule requires a
    /// method they don't have (who requires it). `said` is the server's
    /// sentence.
    Saved {
        said: String,
        sso: Option<String>,
        two_step: Option<Vec<String>>,
    },
}

/// A finish the server saved and answered with a sign-in this device can't
/// use (one it can't read, or whose key isn't the one recovered).
pub const SAVED_NOT_SIGNED_IN: &str = "Your new master password and recovery code are saved, but PassBundle couldn't sign in on this device. Sign in with your new master password.";

pub enum SignIn {
    Done(Session),
    NeedsTwoFactor(PendingSignIn),
    /// The new-device check holds it (`PendingSignIn::check`): another of
    /// the account's devices approves it, or a code by email.
    NeedsApproval(PendingSignIn),
}

/// Where a waiting sign-in got to after another answer from the server.
pub enum Next {
    Done(Session),
    /// A single sign-on went through (`SsoSignedIn`): the master password
    /// unlocks next.
    Sso(SsoSignedIn),
    /// Two-step login: what's offered is in the sign-in's `offer`.
    TwoFactor,
    /// The new-device check: it's in the sign-in's `check`.
    NewDevice,
}

/// Where a device registers its push endpoint (push.rs).
const PUSH_PATH: &str = "/api/keykeeper/push/unified-push";

/// What a refresh grant made outside the core gave (`Server::refreshed`).
#[derive(Clone)]
pub struct Refreshed {
    pub(crate) access_token: Zeroizing<String>,
    pub(crate) refresh_token: Option<Zeroizing<String>>,
    pub(crate) expires_at: u64,
}

#[derive(Deserialize)]
struct TokenResponse {
    #[serde(rename = "KeykeeperRecovered")]
    recovered: Option<Recovered>,
    access_token: String,
    refresh_token: Option<String>,
    expires_in: u64,
    #[serde(rename = "Key")]
    key: Option<String>,
    #[serde(rename = "TwoFactorToken")]
    two_factor_token: Option<String>,
    /// The account's private key, under the user key: what a user key from
    /// another device's approval must open (device_signin.rs).
    #[serde(rename = "PrivateKey")]
    private_key: Option<String>,
    /// How the account unlocks: for single sign-on, the master password's
    /// KDF settings and salt.
    #[serde(rename = "UserDecryptionOptions", default)]
    decryption: Option<Decryption>,
}

/// The token answer's `UserDecryptionOptions`, the part the core reads.
#[derive(Deserialize)]
struct Decryption {
    #[serde(rename = "HasMasterPassword", default)]
    has_master_password: Option<bool>,
    #[serde(rename = "MasterPasswordUnlock", default)]
    master_password_unlock: Option<MasterPasswordUnlock>,
}

#[derive(Deserialize)]
struct MasterPasswordUnlock {
    #[serde(rename = "Kdf")]
    kdf: UnlockKdf,
    /// The KDF's salt: the account's email.
    #[serde(rename = "Salt")]
    salt: String,
}

#[derive(Deserialize)]
struct UnlockKdf {
    #[serde(rename = "KdfType")]
    kdf: u8,
    #[serde(rename = "Iterations")]
    iterations: u32,
    #[serde(rename = "Memory", default)]
    memory: Option<u32>,
    #[serde(rename = "Parallelism", default)]
    parallelism: Option<u32>,
}

/// A single sign-on the server took (sso.rs): its session, waiting for the
/// master password, which opens the account key on this device (DESIGN.md,
/// "In the desktop and phone apps": single sign-on signs in, the master
/// password unlocks). In memory only.
pub struct SsoSignedIn {
    recovered: Option<Recovered>,
    email: String,
    prelogin: Prelogin,
    kdf: Kdf,
    key: EncString,
    access_token: Zeroizing<String>,
    refresh_token: Zeroizing<String>,
    expires_at: u64,
    device_token: Option<Zeroizing<String>>,
}

impl SsoSignedIn {
    /// The account's email, as the server keeps it (the KDF's salt).
    pub fn email(&self) -> &str {
        &self.email
    }

    /// The account's KDF settings, as a prelogin would say them.
    pub fn prelogin(&self) -> &Prelogin {
        &self.prelogin
    }

    /// The session, once the master password opens the account key. A wrong
    /// one is `WrongPassword`, and this waits for another try.
    pub fn unlock(&self, password: &str) -> Result<Session> {
        let master = MasterKey::derive(password, &self.email, &self.kdf)?;
        let user_key = match self.key.decrypt_key(&master.stretch()) {
            Err(Error::Refused(_)) => return Err(Error::WrongPassword),
            other => other?,
        };
        Ok(Session {
            recovered: self.recovered.clone(),
            signing_hash: Some(Zeroizing::new(master.login_hash(password))),
            access_token: self.access_token.clone(),
            refresh_token: self.refresh_token.clone(),
            expires_at: self.expires_at,
            user_key,
            device_token: self.device_token.clone(),
        })
    }

    /// A single sign-on's token answer, read: the account key, its KDF
    /// settings (held to a prelogin's bounds) and salt. An account without a
    /// master password (someone invited, at their first single sign-on) is
    /// sent to the web vault to set one, and nothing is kept.
    fn read(token: TokenResponse, web_vault: &str) -> Result<SsoSignedIn> {
        let no_master_password = || Error::SsoNoMasterPassword {
            web_vault: web_vault.to_owned(),
        };
        let decryption = token.decryption.as_ref();
        if decryption.and_then(|d| d.has_master_password) == Some(false) {
            return Err(no_master_password());
        }
        let (Some(key), Some(unlock)) = (
            token.key.as_deref().filter(|k| !k.is_empty()),
            decryption.and_then(|d| d.master_password_unlock.as_ref()),
        ) else {
            return Err(no_master_password());
        };
        let prelogin = Prelogin {
            kdf: unlock.kdf.kdf,
            kdf_iterations: unlock.kdf.iterations,
            kdf_memory: unlock.kdf.memory,
            kdf_parallelism: unlock.kdf.parallelism,
        };
        let kdf = Kdf::from_prelogin(&prelogin)?;
        let email = normalize_email(&unlock.salt);
        if email.is_empty() {
            return Err(Error::Malformed("a sign-in answer with no salt".into()));
        }
        Ok(SsoSignedIn {
            recovered: token.recovered,
            email,
            prelogin,
            kdf,
            key: EncString::parse(key)?,
            access_token: Zeroizing::new(token.access_token),
            refresh_token: Zeroizing::new(token.refresh_token.unwrap_or_default()),
            expires_at: now() + token.expires_in,
            device_token: token
                .two_factor_token
                .filter(|t| !t.trim().is_empty())
                .map(Zeroizing::new),
        })
    }
}

/// The whole vault, without the list of websites that count as one.
const SYNC_PATH: &str = "/api/sync?excludeDomains=true";

/// The largest answer to anything but the vault and a file: the largest of
/// those is an item's history, at most about 8 MB (DESIGN.md in the meta
/// repo).
const MAX_ANSWER: u64 = 10 * 1024 * 1024;

/// The largest vault, as the server sends it (`SYNC_PATH`): about 35,000
/// items. A phone sets it, since reading a vault takes many times its size
/// in memory for a moment: with one of 63 MB, the whole app took up to 1.3 GB
/// on an Android emulator with 3 GB, and 430 MB with one of 11 MB (measured
/// in December 2026).
const MAX_VAULT: u64 = 64 * 1024 * 1024;

/// How long the vault may take to come once it starts: 20 MB at about
/// 3 Mbit/s, or the largest at 9. A connection that stops partway holds the
/// app for this long, so it's no longer than that.
const VAULT_TIME: Duration = Duration::from_secs(60);

/// The largest attachment file upstream's servers take: 500 MB before
/// encryption, so a little more as stored (the server allows 501 MiB).
const MAX_ATTACHMENT: u64 = 501 * 1024 * 1024 + 1;

/// The vault's own time limits: 30 seconds for each step until it starts to
/// come, as a whole call gets (connecting keeps its own 10), and `VAULT_TIME`
/// from there.
fn vault_times<B>(request: net::RequestBuilder<B>) -> net::RequestBuilder<B> {
    let step = Some(Duration::from_secs(30));
    request
        .config()
        .timeout_global(None)
        .timeout_resolve(step)
        .timeout_send_request(step)
        .timeout_recv_response(step)
        .timeout_recv_body(Some(VAULT_TIME))
        .build()
}

/// How long an attachment's download may take once it starts: 500 MB at
/// about 2.5 Mbit/s.
const ATTACHMENT_TIME: Duration = Duration::from_secs(30 * 60);

/// An attachment's file to fetch (`Server::attachment_download`).
pub struct Download {
    agent: net::Client,
    url: String,
}

impl Download {
    /// The file, still encrypted, up to the largest upstream takes. The
    /// file itself may take up to half an hour to come, not the 30 seconds
    /// other calls get; each step before it (looking up the name,
    /// connecting, sending the request, and the answer starting) still gets
    /// those. A redirect isn't followed: it's `Redirected`.
    pub fn fetch(&self) -> Result<Vec<u8>> {
        let mut response = self
            .agent
            .get(&self.url)
            .config()
            .timeout_global(None)
            .timeout_resolve(Some(Duration::from_secs(30)))
            .timeout_connect(Some(Duration::from_secs(30)))
            .timeout_send_request(Some(Duration::from_secs(30)))
            .timeout_recv_response(Some(Duration::from_secs(30)))
            .timeout_recv_body(Some(ATTACHMENT_TIME))
            .build()
            .call()
            .map_err(|e| Error::unreached(&self.url, &e))?;
        let status = response.status();
        if status.is_redirection() {
            return Err(Error::Redirected(crate::error::host_of(&self.url)));
        }
        if !status.is_success() {
            return Err(Error::Status(status.as_u16()));
        }
        response
            .body_mut()
            .with_config()
            .limit(MAX_ATTACHMENT)
            .read_to_vec()
            .map_err(|e| Error::unreached(&self.url, &e))
    }
}

/// How long the server gets to answer once a file is with it: it writes the
/// file before it says so.
const UPLOAD_ANSWER_TIME: Duration = Duration::from_secs(5 * 60);

/// A file's upload, ready to go (`Server::start_attachment`,
/// `Server::start_file_send`): where the encrypted file goes, the name it's
/// sent under (its encrypted name, as the other apps send it), and how the
/// server's refusals are said. Sending needs nothing else of the server, the
/// session, or the app, so the file can travel while the app does other
/// things, as a `Download` does.
pub struct Upload {
    agent: net::Client,
    url: String,
    auth: Zeroizing<String>,
    file_name: String,
    refusal: fn(Error) -> Error,
}

/// A multipart form with one file in it, read piece by piece, so the file
/// isn't copied to send it: what comes before the file, the file, and what
/// closes the form. `sent` hears how much of the file has gone before each
/// piece, and stops the upload by answering false.
struct FormBody<'a> {
    parts: [&'a [u8]; 3],
    part: usize,
    at: usize,
    sent: &'a mut dyn FnMut(u64) -> bool,
    canceled: bool,
}

impl std::io::Read for FormBody<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        /// The most handed over at once, so progress is said often.
        const PIECE: usize = 64 * 1024;
        loop {
            let Some(part) = self.parts.get(self.part) else {
                return Ok(0);
            };
            if self.part == 1 && !(self.sent)(self.at as u64) {
                self.canceled = true;
                return Err(std::io::Error::other("canceled"));
            }
            let left = &part[self.at..];
            if left.is_empty() {
                self.part += 1;
                self.at = 0;
                continue;
            }
            let n = left.len().min(buf.len()).min(PIECE);
            buf[..n].copy_from_slice(&left[..n]);
            self.at += n;
            return Ok(n);
        }
    }
}

impl Upload {
    /// Sends the encrypted file. `sent` hears how many of its bytes have
    /// gone, and stops the upload by answering false (`Error::Canceled`).
    /// The file may take up to half an hour to go, as a download may, and
    /// each step before it (looking up the name, connecting, sending the
    /// request) 30 seconds, as other calls; the server's refusal comes back
    /// in plain words (`file_refusal`, or `send_file_refusal` for a file
    /// Send's). A redirect isn't followed: it's `Redirected`.
    pub fn send(&self, file: &[u8], sent: &mut dyn FnMut(u64) -> bool) -> Result<()> {
        let boundary = format!("PassBundle-{}", uuid::Uuid::new_v4().simple());
        let head = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"data\"; filename=\"{}\"\r\nContent-Type: application/octet-stream\r\n\r\n",
            self.file_name
        );
        let tail = format!("\r\n--{boundary}--\r\n");
        let length = head.len() + file.len() + tail.len();
        let mut body = FormBody {
            parts: [head.as_bytes(), file, tail.as_bytes()],
            part: 0,
            at: 0,
            sent,
            canceled: false,
        };
        // The length is said up front, as the server checks it against the
        // one the upload was started with before it reads the file.
        let response = self
            .agent
            .post(&self.url)
            .header("Authorization", self.auth.as_str())
            .header(
                "Content-Type",
                format!("multipart/form-data; boundary={boundary}"),
            )
            .header("Content-Length", length.to_string())
            .config()
            .timeout_global(None)
            .timeout_resolve(Some(Duration::from_secs(30)))
            .timeout_connect(Some(Duration::from_secs(30)))
            .timeout_send_request(Some(Duration::from_secs(30)))
            .timeout_send_body(Some(ATTACHMENT_TIME))
            .timeout_recv_response(Some(UPLOAD_ANSWER_TIME))
            .timeout_recv_body(Some(Duration::from_secs(30)))
            .build()
            .send(net::SendBody::from_reader(&mut body));
        if body.canceled {
            return Err(Error::Canceled);
        }
        let mut response = response.map_err(|e| Error::unreached(&self.url, &e))?;
        let status = response.status().as_u16();
        if (200..300).contains(&status) {
            return Ok(());
        }
        if response.status().is_redirection() {
            return Err(Error::Redirected(crate::error::host_of(&self.url)));
        }
        let text = response.body_mut().read_to_string().unwrap_or_default();
        let body: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
        // The session was good when the upload started, so a 401 here is
        // the server's refusal, not a reason to sign the person out.
        Err((self.refusal)(
            message_of(&body).map_or(Error::Status(status), Error::Server),
        ))
    }
}

/// The server's refusals of a file, in plain words (upstream's sentences
/// say "cipher", shout, or give numbers nobody asked for). Anything else
/// stays as it is.
fn file_refusal(error: Error) -> Error {
    let Error::Server(said) = &error else {
        return error;
    };
    let said = said.to_lowercase();
    let has = |words: &str| said.contains(words);
    if has("storage limit reached") {
        Error::Refused("your server's room for files is full. Delete some attachments, or ask whoever runs it for more room")
    } else if has("storage limit exceeded") {
        Error::Refused("your server doesn't have room for this file. Delete some attachments, or ask whoever runs it for more room")
    } else if has("max file size") {
        Error::Refused("that file is larger than your server takes")
    } else if has("attachments are disabled") {
        Error::Refused("whoever runs your server has turned attachments off")
    } else if has("not write accessible") || has("cannot be deleted by user") {
        Error::Refused(
            "you can view this item but not change it, so you can't change its attachments",
        )
    } else if has("size mismatch") {
        Error::Refused("the file didn't arrive whole. Try again")
    } else if has("attachment doesn't exist")
        || has("attachment doesn't belong")
        || has("attachment from other cipher")
    {
        Error::Damaged("no such attachment")
    } else {
        error
    }
}

#[derive(Clone)]
pub struct Server {
    base: String,
    agent: net::Client,
    device: Device,
    /// The refresh token the server last said is over (`refused_grant`),
    /// shared by every copy of this: calls are made with one while the app
    /// is held by nobody (app.rs, `settle_session`).
    ended: Arc<Mutex<Option<Zeroizing<String>>>>,
    /// For requests nobody waits for (`for_extras`): how long each may take
    /// in all, and whether one of them didn't get through, after which no
    /// more are sent with this copy. None for the usual limits.
    extras: Option<Extras>,
    /// One refresh of the session at a time, for every copy of this.
    refreshing: Arc<OneRefresh>,
}

/// How long a refresh waits for one already on its way, unless the caller
/// gives it its own limit.
pub const REFRESH_WAIT: Duration = Duration::from_secs(30);

/// One refresh of an account's session at a time, whoever asks (a sync, the
/// sign-in requests on a timer, push): a refresh asked for while another is
/// on its way waits for it, with a limit, and takes what it got if it used
/// the same refresh token, so the same token is never sent twice at once
/// (a server that replaces the refresh token on each refresh would refuse
/// the second, which reads as the session's end). The mark is let go however
/// the refresh ends, a panic included.
#[derive(Default)]
pub(crate) struct OneRefresh {
    state: Mutex<RefreshState>,
    over: std::sync::Condvar,
}

#[derive(Default)]
struct RefreshState {
    /// A refresh is on its way.
    on: bool,
    /// How many callers wait for it.
    waiting: usize,
    /// The refresh that just ended, for those that waited for it only: the
    /// refresh token it used, and what it got. Nothing of it is kept once
    /// they have it.
    last: Option<(Zeroizing<String>, Result<Refreshed>)>,
}

/// Lets go of the mark as a refresh ends, however it ends.
struct RefreshOver<'a>(&'a OneRefresh);

impl Drop for RefreshOver<'_> {
    fn drop(&mut self) {
        self.0
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .on = false;
        self.0.over.notify_all();
    }
}

impl OneRefresh {
    /// `refresh` with `token`, unless a refresh is on its way: then waits up
    /// to `wait` for it to end, and answers what it got if it used `token`
    /// too (else refreshes after it). Still on its way after `wait`: `late`.
    pub(crate) fn run(
        &self,
        token: &str,
        wait: Duration,
        late: impl FnOnce() -> Error,
        refresh: impl FnOnce() -> Result<Refreshed>,
    ) -> Result<Refreshed> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.on {
            state.waiting += 1;
            state = self
                .over
                .wait_timeout_while(state, wait, |state| state.on)
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .0;
            state.waiting -= 1;
            let still_on = state.on;
            let got = state
                .last
                .as_ref()
                .filter(|(used, _)| !still_on && used.as_str() == token)
                .map(|(_, got)| got.clone());
            if state.waiting == 0 {
                state.last = None;
            }
            if still_on {
                return Err(late());
            }
            if let Some(got) = got {
                return got;
            }
        }
        state.on = true;
        state.last = None;
        drop(state);
        let over = RefreshOver(self);
        let got = refresh();
        {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.waiting > 0 {
                state.last = Some((Zeroizing::new(token.to_owned()), got.clone()));
            }
        }
        drop(over);
        got
    }
}

/// How long a request nobody waits for may take in all: what a sync asks
/// besides the vault itself (the generator's settings, the two-step lines,
/// organizations' numbers and events, leftovers to delete).
pub const EXTRAS_LIMIT: Duration = Duration::from_secs(10);

/// How long the refresh that starts a sync nobody asked for (as the vault
/// opens, after an unlock) may take in all.
pub const OPENING_REFRESH_LIMIT: Duration = Duration::from_secs(10);

#[derive(Clone)]
struct Extras {
    within: Duration,
    /// One request didn't get through (no answer in time, no connection):
    /// shared by this copy's clones, never by the account's own server.
    missed: Arc<std::sync::atomic::AtomicBool>,
}

/// Whether the token endpoint's answer to a refresh is the server's own
/// "this session is over": upstream's 400 with `invalid_grant`, whatever
/// ended it. Nothing else is, since the organizations' items leave this
/// device on it (access_lost.rs): not a timeout or no connection, a server in
/// trouble (5xx), too many tries, or a page that isn't the server's, whatever
/// its status.
fn refused_grant(status: u16, body: &Value) -> bool {
    status == 400 && body["error"] == "invalid_grant"
}

pub(crate) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// An id the server gave, for a path: letters, digits, and hyphens only (a
/// UUID), so nothing in it can change which path is called.
fn path_id(id: &str) -> Result<&str> {
    if !id.is_empty()
        && id.len() <= 64
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        Ok(id)
    } else {
        Err(Error::Malformed("an id that isn't one".into()))
    }
}

/// Whether a URL may be used: HTTPS anywhere, or plain HTTP to this
/// computer only (`net::this_computer`, which also keeps a proxy from it).
fn allowed(url: &str) -> bool {
    if url.starts_with("https://") {
        return true;
    }
    let Some(rest) = url.strip_prefix("http://") else {
        return false;
    };
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    // A name and password before an `@` would put "localhost" in front of
    // another host (http://localhost:80@vault.example.test).
    if host.contains('@') {
        return false;
    }
    let host = if host.starts_with('[') {
        host.split(']').next().map(|h| &h[1..])
    } else {
        host.split(':').next()
    };
    host.is_some_and(net::this_computer)
}

/// Where a redirect from `base` points, when that's an HTTPS address the
/// person could enter instead (docs/core.md, "Checking a server"):
/// `https://` and its host, with its port if it names one, and nothing else
/// of it. None for anything else: plain HTTP, an address that isn't whole,
/// or the same server.
fn moved_to(location: Option<&str>, base: &str) -> Option<String> {
    let uri = location?.trim().parse::<http::Uri>().ok()?;
    if !uri.scheme_str()?.eq_ignore_ascii_case("https") {
        return None;
    }
    let host = uri
        .host()
        .filter(|host| !host.is_empty() && host.len() <= 253)?;
    let to = match uri.port_u16() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    };
    let same =
        base.starts_with("https://") && crate::error::host_of(base).eq_ignore_ascii_case(&to);
    (!same).then(|| format!("https://{to}"))
}

/// The server's message from an error answer, in the shapes it uses.
/// Whether a refused sign-in is the server's setup session for two-step
/// login (`KeykeeperTwoStepSetup`), and who requires it. The core never uses
/// the session's token: setting it up is the web vault's.
fn setup_two_step_first(body: &Value) -> Option<Vec<String>> {
    body["KeykeeperTwoStepSetup"].as_str()?;
    Some(
        body["KeykeeperTwoStepRequiredBy"]
            .as_array()
            .map(|names| {
                names
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default(),
    )
}

/// A Send the server answered with.
fn send_answer(answer: Value) -> Result<crate::send::SendData> {
    serde_json::from_value(answer)
        .map_err(|e| Error::Malformed(format!("a Send the core can't read ({e})")))
}

/// The server's refusals of a file Send's file, in plain words: its room
/// for Sends' files (`USER_SEND_LIMIT`, which is the server's, whatever the
/// person's plan), file Sends turned off, and a file that didn't arrive
/// whole; then the refusals of any Send (`send_refusal`). Where plans are
/// enforced, a Free account's refusal ("Sending files is part of Premium")
/// stays the server's own sentence, as an attachment's does.
fn send_file_refusal(error: Error) -> Error {
    let Error::Server(said) = &error else {
        return error;
    };
    let said = said.to_lowercase();
    let has = |words: &str| said.contains(words);
    if has("send storage limit reached") {
        Error::Refused("your server's room for Sends' files is full. Delete some file Sends, or ask whoever runs it for more room")
    } else if has("send storage limit exceeded") {
        Error::Refused("your server doesn't have room for this file. Delete some file Sends, or ask whoever runs it for more room")
    } else if has("file uploads are disabled") {
        Error::Refused("whoever runs your server has turned off sending files")
    } else if has("send file size does not match") {
        Error::Refused("the file didn't arrive whole. Try again")
    } else {
        send_refusal(error)
    }
}

/// The server's refusals of a Send (DESIGN.md, "Errors in plain words"),
/// said as the app says things. Anything else stays as the server put it.
fn send_refusal(error: Error) -> Error {
    let Error::Server(message) = &error else {
        return error;
    };
    let said = message.to_lowercase();
    if said.contains("only able to delete an existing send") {
        Error::Refused("an organization you're in doesn't let you make or edit Sends. You can still delete them")
    } else if said.contains("not allowed to hide your email") {
        Error::Refused("an organization you're in doesn't let Sends hide your email. Turn off \"Hide my email\" to save it")
    } else if said.contains("deletion date that far into the future") {
        Error::Refused(
            "a Send is deleted within 31 days at the most. Choose an earlier deletion date",
        )
    } else if said.contains("email verification is not supported") {
        Error::Refused("your server doesn't take Sends that ask for an email address")
    } else if said.contains("can't change type") {
        Error::Refused("a Send's kind can't change")
    } else if said.contains("send not found") || said.contains("not owned by user") {
        Error::Damaged("no such Send")
    } else {
        error
    }
}

/// The recovery API has two error formats, including on 401 and 429.
fn recovery_answer(status: u16, mut body: Value, secrets: &[&str]) -> Result<Value> {
    if (200..300).contains(&status) {
        return Ok(body);
    }
    // A gateway's answer or a timeout (a proxy's 502 or 504, Cloudflare's
    // 524, a 408), with or without words of its own: never the server's
    // refusal, and it may come after the server saved what was sent, so
    // it's said by its status alone (app/personal.rs, `sheet_failure`).
    if status >= 500 || status == 408 {
        wipe_json(&mut body);
        return Err(Error::Status(status));
    }
    let message = [
        "/message",
        "/error_description",
        "/ErrorModel/Message",
        "/errorModel/message",
    ]
    .into_iter()
    .find_map(|key| {
        body.pointer(key)
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
    });
    let refusal = match message {
        // Never put a credential echoed by a server in an error.
        Some(words) if secrets.iter().any(|s| !s.is_empty() && words.contains(s)) => {
            Error::Status(status)
        }
        Some(words) if status == 401 && words == Error::RecoverySessionEnded.to_string() => {
            Error::RecoverySessionEnded
        }
        Some(words) => Error::Recovery(words.to_owned()),
        None => return Server::checked(status, body),
    };
    wipe_json(&mut body);
    Err(refusal)
}

/// JSON containing credentials lives only for the request or bridge answer.
pub(crate) fn wipe_json(value: &mut Value) {
    use zeroize::Zeroize;
    match value {
        Value::String(s) => s.zeroize(),
        Value::Array(a) => a.iter_mut().for_each(wipe_json),
        Value::Object(o) => o.values_mut().for_each(wipe_json),
        _ => {}
    }
}

fn encoded(mut body: Value) -> Zeroizing<String> {
    let text = Zeroizing::new(body.to_string());
    wipe_json(&mut body);
    text
}

/// Signed-in requests in DESIGN.md, "Getting back into a personal account".
/// No caller supplies a URL, HTTP method, or arbitrary request body.
pub enum RecoveryRequest<'a> {
    Challenge,
    Register {
        hash: &'a str,
        public: &'a str,
        challenge: &'a str,
        signature: &'a str,
    },
    Settings,
    WayBack,
    TrustedContacts,
    Waits {
        hash: &'a str,
        code: Option<u16>,
        second: Option<u16>,
    },
    Code {
        hash: &'a str,
        proof: &'a str,
        wrap: &'a str,
    },
    CodeOff(&'a str),
    StrictOn(&'a str),
    StrictOff(&'a str, bool),
    Waiting,
    Cancel(&'a str),
    NotMe(&'a str),
    SignIns,
    SignOut(&'a str),
    Checkup,
    KeyRequest,
    Check(u8, &'a str),
    Authenticator(&'a str),
    Activate {
        key: &'a str,
        code: &'a str,
        verification: &'a str,
    },
    Password {
        current: &'a str,
        new: &'a str,
        key: &'a str,
    },
    /// A new master password from a device that still unlocks, its
    /// challenge (the API's 11): another code by email (`send_code`), or
    /// the email method's code (`provider` 1) where it goes to another
    /// address than the account's.
    ResetChallenge {
        send_code: bool,
        provider: Option<u8>,
    },
    /// The reset itself, signed over the latest challenge: the new values,
    /// the code by email where the server sends one, and the second step
    /// (`provider` and `token`, empty where the provider needs none).
    Reset {
        hash: &'a str,
        key: &'a str,
        kdf: &'a Kdf,
        challenge: &'a str,
        signature: &'a str,
        email_code: Option<&'a str>,
        second_step: Option<(u8, &'a str)>,
    },
}

/// KDF settings as a new master password's body carries them (the API's
/// 3.2 and 11): `kdfType` and `iterations`, and for Argon2id its memory (in
/// MiB) and parallelism.
pub(crate) fn kdf_body(kdf: &Kdf) -> Value {
    match *kdf {
        Kdf::Pbkdf2 { iterations } => json!({ "kdfType": 0, "iterations": iterations }),
        Kdf::Argon2id {
            iterations,
            memory_mib,
            parallelism,
        } => json!({
            "kdfType": 1,
            "iterations": iterations,
            "memory": memory_mib,
            "parallelism": parallelism,
        }),
    }
}

fn segment(id: &str) -> Result<&str> {
    if (1..=40).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        Ok(id)
    } else {
        Err(Error::Recovery("That isn't a device or request ID.".into()))
    }
}

impl Server {
    pub fn recovery_config(&self) -> Result<Value> {
        let (status, body) = self.config_answer()?;
        let config = recovery_answer(status, body, &[])?;
        if !config["version"].is_string() {
            return Err(self.not_a_server());
        }
        let flags = &config["keykeeper"];
        let email = flags["sendsEmail"].as_bool();
        let check = flags["newDeviceCheck"].as_bool();
        Ok(
            json!({"sendsEmail":email.unwrap_or(true),"newDeviceCheck":check.unwrap_or(true),"known":email.is_some()&&check.is_some()}),
        )
    }

    /// Keep the same authorization and refresh rules as the other calls.
    pub fn recovery(&self, session: &mut Session, request: RecoveryRequest<'_>) -> Result<Value> {
        if session.expires_at <= now() + 60 {
            self.refresh(session)?;
        }
        self.recovery_as(&session.access_token, request)
    }

    /// With a current token, so a background check need not hold the app.
    pub(crate) fn recovery_as(&self, access: &str, request: RecoveryRequest<'_>) -> Result<Value> {
        use RecoveryRequest::*;
        let path;
        let ask_key = matches!(request, KeyRequest);
        let (method, route, data) = match request {
            Challenge => (
                "POST",
                "/api/keykeeper/user-key-signing-key/challenge",
                None,
            ),
            Register {
                hash,
                public,
                challenge,
                signature,
            } => (
                "PUT",
                "/api/keykeeper/user-key-signing-key",
                Some(
                    json!({"masterPasswordHash":hash,"publicKey":public,"challenge":challenge,"signature":signature}),
                ),
            ),
            Settings => ("GET", "/api/keykeeper/recovery", None),
            WayBack => ("GET", "/api/keykeeper/way-back", None),
            TrustedContacts => ("GET", "/api/emergency-access/trusted", None),
            Waits { hash, code, second } => {
                let mut body = json!({"masterPasswordHash":hash});
                if let Some(hours) = code {
                    body["code"] = hours.into();
                }
                if let Some(hours) = second {
                    body["secondStep"] = hours.into();
                }
                ("PUT", "/api/keykeeper/recovery/waits", Some(body))
            }
            Code { hash, proof, wrap } => (
                "POST",
                "/api/keykeeper/recovery/code",
                Some(
                    json!({"masterPasswordHash":hash,"recoveryCodeProofHash":proof,"recoveryCodeWrap":wrap}),
                ),
            ),
            CodeOff(hash) => (
                "DELETE",
                "/api/keykeeper/recovery/code",
                Some(json!({"masterPasswordHash":hash})),
            ),
            StrictOn(hash) => (
                "PUT",
                "/api/keykeeper/recovery/strict",
                Some(json!({"masterPasswordHash":hash,"passkeyOnly":false})),
            ),
            StrictOff(hash, only) => (
                "POST",
                "/api/keykeeper/recovery/strict/off",
                Some(json!({"masterPasswordHash":hash,"passkeyOnly":only})),
            ),
            Waiting => ("GET", "/api/keykeeper/recovery/waiting", None),
            Cancel(id) => {
                let id = segment(id)?;
                path = format!("/api/keykeeper/recovery/requests/{id}/cancel");
                ("POST", path.as_str(), None)
            }
            NotMe(id) => {
                let id = segment(id)?;
                path = format!("/api/keykeeper/recovered/{id}/not-me");
                ("POST", path.as_str(), None)
            }
            SignIns => ("GET", "/api/keykeeper/sign-ins", None),
            SignOut(id) => {
                let id = segment(id)?;
                path = format!("/api/keykeeper/sign-ins/{id}/sign-out");
                ("POST", path.as_str(), None)
            }
            Checkup => ("GET", "/api/keykeeper/two-step-checkup", None),
            KeyRequest => (
                "POST",
                "/api/keykeeper/two-step-checkup",
                Some(json!({"twoFactorProvider":7})),
            ),
            Check(provider, token) => (
                "POST",
                "/api/keykeeper/two-step-checkup",
                Some(json!({"twoFactorProvider":provider,"twoFactorToken":token})),
            ),
            Authenticator(hash) => (
                "POST",
                "/api/two-factor/get-authenticator",
                Some(json!({"masterPasswordHash":hash})),
            ),
            Activate {
                key,
                code,
                verification,
            } => (
                "PUT",
                "/api/two-factor/authenticator",
                Some(json!({"key":key,"token":code,"userVerificationToken":verification})),
            ),
            Password { current, new, key } => (
                "POST",
                "/api/accounts/password",
                Some(json!({"masterPasswordHash":current,"newMasterPasswordHash":new,"key":key})),
            ),
            ResetChallenge {
                send_code,
                provider,
            } => {
                let mut body = json!({"clientId":self.client_id(),"sendCode":send_code});
                if let Some(provider) = provider {
                    body["twoFactorProvider"] = provider.into();
                }
                (
                    "POST",
                    "/api/keykeeper/password/without-current/challenge",
                    Some(body),
                )
            }
            Reset {
                hash,
                key,
                kdf,
                challenge,
                signature,
                email_code,
                second_step,
            } => {
                let mut body = json!({
                    "masterPasswordHash": hash,
                    "key": key,
                    "kdf": kdf_body(kdf),
                    "challenge": challenge,
                    "signature": signature,
                    "clientId": self.client_id(),
                });
                if let Some(code) = email_code {
                    body["emailCode"] = code.into();
                }
                if let Some((provider, token)) = second_step {
                    body["twoFactorProvider"] = provider.into();
                    if !token.is_empty() {
                        body["twoFactorToken"] = token.into();
                    }
                }
                (
                    "POST",
                    "/api/keykeeper/password/without-current",
                    Some(body),
                )
            }
        };
        let (status, mut body) = self.call_as(access, method, route, data)?;
        if ask_key && status == 400 && body["TwoFactorProviders2"]["7"].is_object() {
            return Ok(body);
        }
        if let Reset { second_step, .. } = request {
            // The second step asked for (again): its offer, for the screens.
            if status == 400 && body["TwoFactorProviders"].is_array() {
                return Ok(body);
            }
            // One the server didn't take: its checks' own words (an
            // authenticator app's quote the server's time and this device's
            // address), never a sentence of the reset's, which all end with
            // a full stop.
            let token_sent = second_step.is_some_and(|(_, token)| !token.is_empty());
            if status == 400
                && token_sent
                && message_of(&body).is_some_and(|words| !words.trim_end().ends_with('.'))
            {
                wipe_json(&mut body);
                return Err(Error::WrongCode);
            }
        }
        // The server says a master password changed with nothing at all, or
        // with JSON. A page in its place (a sign-in page of the network's, a
        // proxy's own) says nothing about it.
        if matches!(request, Password { .. }) && (200..300).contains(&status) && body.is_string() {
            wipe_json(&mut body);
            return Err(Error::Malformed(
                "the answer to a new master password".into(),
            ));
        }
        // Check refusals before handing them to the screens, including
        // when a server quotes a value it could not accept.
        let mut secrets = [access, "", "", "", ""];
        match request {
            Register { hash, .. }
            | Waits { hash, .. }
            | CodeOff(hash)
            | StrictOn(hash)
            | StrictOff(hash, _)
            | Authenticator(hash) => secrets[1] = hash,
            Code { hash, proof, wrap } => secrets = [access, hash, proof, wrap, ""],
            Check(_, token) => secrets[1] = token,
            Activate {
                key,
                code,
                verification,
            } => secrets = [access, key, code, verification, ""],
            Password { current, new, key } => secrets = [access, current, new, key, ""],
            Reset {
                hash,
                signature,
                email_code,
                second_step,
                ..
            } => {
                secrets = [
                    access,
                    hash,
                    signature,
                    email_code.unwrap_or(""),
                    second_step.map_or("", |(_, token)| token),
                ]
            }
            _ => {}
        }
        recovery_answer(status, body, &secrets)
    }

    /// One step of the recovery code's grant (DESIGN.md in the meta repo,
    /// "The recovery code (D47.1)", "Using it"; the API's `POST
    /// /identity/connect/token` with `grant_type=keykeeper_recovery_code`):
    /// the grant, this device's identifier, type, and name, as a sign-in
    /// sends them and the same for the whole request, and `fields`, which
    /// getting_back.rs picks for each step. Nothing else: no scope, no
    /// client, and never two-step login's remembered token. A step (400 with
    /// `KeykeeperRecovery`) and the 200 after the wait come back whole
    /// (`Granted`); a refusal is the server's sentence (`Error::Recovery`),
    /// or its status where the sentence quotes one of `secrets` (the proof,
    /// the request's token, the email's code, a second step's).
    pub fn recovery_code_grant(
        &self,
        fields: &[(&str, &str)],
        secrets: &[&str],
    ) -> Result<Granted> {
        let kind = self.device.kind.to_string();
        let mut form: Vec<(&str, &str)> = vec![
            ("grant_type", "keykeeper_recovery_code"),
            ("deviceType", kind.as_str()),
            ("deviceIdentifier", self.device.identifier.as_str()),
            ("deviceName", self.device.name.as_str()),
        ];
        form.extend_from_slice(fields);
        let (status, body) = self.answer(
            self.agent
                .post(self.url("/identity/connect/token"))
                .send_form(form),
        )?;
        if (200..=299).contains(&status) {
            return Ok(Granted::Released(body));
        }
        if status == 400 && body["KeykeeperRecovery"].is_object() {
            return Ok(Granted::Stage(body));
        }
        Err(recovery_answer(status, body, secrets)
            .err()
            .unwrap_or(Error::Status(status)))
    }

    /// How a recovery request stands, for the device that asked (`POST
    /// /api/keykeeper/recovery/requests/<id>/status`, with its token in the
    /// body, never in the address): the server's answer, `{id, kind, stage,
    /// startedAt, endsAt, message, serverDate}`. Any session's or none: the
    /// token is what shows it's this device's. One that's gone, or isn't
    /// this token's, is refused with the server's sentence ("This request
    /// has ended. Start again.").
    pub fn recovery_status(&self, id: &str, token: &str) -> Result<Value> {
        let id = segment(id)?;
        let (status, body) = self.answer(
            self.agent
                .post(self.url(&format!("/api/keykeeper/recovery/requests/{id}/status")))
                .config()
                .timeout_global(Some(Duration::from_secs(15)))
                .build()
                .send_json(json!({ "token": token })),
        )?;
        recovery_answer(status, body, &[token])
    }

    /// Finishes a recovery (DESIGN.md in the meta repo, "Finishing"; `POST
    /// /api/keykeeper/recovery/finish`, with the recovery session as its
    /// bearer, never a session's access token): `body` as getting_back.rs
    /// made and signed it. A 200 is a sign-in for this device, read as a
    /// password sign-in's answer is: its `Key` must open with `stretched`,
    /// the new master password's, to `user_key`, the one recovered, or
    /// nothing of it is kept. Saved but not signed in (single sign-on, or a
    /// two-step rule's setup session) and the session's end are
    /// `RecoveryFinish`'s; any other refusal is the server's sentence, never
    /// one that quotes the session, the new hash, or the new code's values.
    pub fn recovery_finish(
        &self,
        recovery_session: &str,
        body: Value,
        stretched: &SymmetricKey,
        user_key: &SymmetricKey,
    ) -> Result<RecoveryFinish> {
        let quoted: Vec<String> = ["masterPasswordHash", "recoveryCodeProofHash", "signature"]
            .iter()
            .filter_map(|k| body[*k].as_str().map(str::to_owned))
            .collect();
        let login_hash =
            Zeroizing::new(body["masterPasswordHash"].as_str().unwrap_or("").to_owned());
        let (status, mut answer) = self.call_as(
            recovery_session,
            "POST",
            "/api/keykeeper/recovery/finish",
            Some(body),
        )?;
        let mut secrets: Vec<&str> = vec![recovery_session];
        secrets.extend(quoted.iter().map(String::as_str));
        if status == 401 {
            let said = message_of(&answer).filter(|m| !secrets.iter().any(|s| m.contains(s)));
            wipe_json(&mut answer);
            return Ok(RecoveryFinish::SessionEnded(said.unwrap_or_else(|| {
                "Your 15 minutes to finish ran out. Type your recovery code again to go on."
                    .to_owned()
            })));
        }
        // Both come after the save (the API's 3.2): the new master password
        // is set, and the person signs in that way next.
        if status == 400 {
            let two_step = setup_two_step_first(&answer);
            if answer["SsoOrganizationIdentifier"].is_string() || two_step.is_some() {
                let sso = answer["SsoOrganizationIdentifier"]
                    .as_str()
                    .and_then(|id| sso::identifier(id).ok());
                let said = message_of(&answer).unwrap_or_default();
                wipe_json(&mut answer);
                return Ok(RecoveryFinish::Saved {
                    said,
                    sso,
                    two_step,
                });
            }
        }
        let answer = recovery_answer(status, answer, &secrets)?;
        // Saved, whatever comes next: a sign-in this device can't read, or
        // whose key isn't the one recovered, is kept nowhere, and the person
        // signs in with the new master password.
        let unread = || RecoveryFinish::Saved {
            said: SAVED_NOT_SIGNED_IN.to_owned(),
            sso: None,
            two_step: None,
        };
        let Ok(token) = serde_json::from_value::<TokenResponse>(answer) else {
            return Ok(unread());
        };
        let opened = token
            .key
            .as_deref()
            .and_then(|key| EncString::parse(key).ok())
            .and_then(|key| key.decrypt_key(stretched).ok());
        if opened.as_ref() != Some(user_key) {
            return Ok(unread());
        }
        Ok(RecoveryFinish::SignedIn(Box::new(Session {
            recovered: token.recovered,
            signing_hash: Some(login_hash),
            access_token: Zeroizing::new(token.access_token),
            refresh_token: Zeroizing::new(token.refresh_token.unwrap_or_default()),
            expires_at: now() + token.expires_in,
            user_key: user_key.clone(),
            device_token: token
                .two_factor_token
                .filter(|t| !t.trim().is_empty())
                .map(Zeroizing::new),
        })))
    }
}

fn message_of(body: &Value) -> Option<String> {
    for key in ["message", "Message", "error_description", "ErrorModel"] {
        match &body[key] {
            Value::String(s) if !s.is_empty() => return Some(s.clone()),
            Value::Object(o) => {
                if let Some(Value::String(s)) = o.get("Message").or_else(|| o.get("message")) {
                    return Some(s.clone());
                }
            }
            _ => {}
        }
    }
    None
}

/// The items a refusal names ("Ciphers[3].Notes" in `validationErrors`), whose
/// message says nothing by itself: "The model state is invalid."
fn not_taken(refusal: &Value) -> Option<Error> {
    let errors = refusal["validationErrors"].as_object()?;
    let place = |at: &str| at.strip_prefix("Ciphers[")?.split(']').next()?.parse().ok();
    let mut items: Vec<(usize, String)> = errors
        .iter()
        .filter_map(|(at, why)| Some((place(at)?, why[0].as_str()?.to_owned())))
        .collect();
    items.sort();
    (!items.is_empty()).then_some(Error::NotTaken(items))
}

/// Whether a server takes new accounts, as its public settings say
/// (`/api/config`, `settings.disableUserRegistration`): `Some(false)` when
/// it says it takes none. A server that takes them only from some addresses
/// says it takes them, and refuses the others when asked (`no_new_accounts`).
/// `None` when it doesn't say, as an older server, or says something else.
fn takes_new_accounts(config: &Value) -> Option<bool> {
    config["settings"]["disableUserRegistration"]
        .as_bool()
        .map(|closed| !closed)
}

/// Why a server won't start a new account, when it says which beside its
/// message (`keykeeperNewAccounts`: "closed" or "address"). Without it, or
/// with anything else there, the answer is read as any other refusal.
fn no_new_accounts(refusal: &Value) -> Option<NoNewAccounts> {
    match refusal["keykeeperNewAccounts"].as_str()? {
        "closed" => Some(NoNewAccounts::Closed),
        "address" => Some(NoNewAccounts::Address),
        _ => None,
    }
}

/// The one certificate every connection trusts instead of the OS's, once a
/// test tool that drives the whole app against a throwaway HTTPS server
/// says so (`trust_only_for_tests`). Only in builds with the `test-trust`
/// feature, such as the `interop` example; never the app's.
#[cfg(feature = "test-trust")]
static TEST_TRUST: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();

/// Makes every connection from now on trust this certificate (PEM) instead
/// of the OS's, for a test tool driving the app (`App`) against a throwaway
/// HTTPS server. Only with the `test-trust` feature.
#[cfg(feature = "test-trust")]
pub fn trust_only_for_tests(pem: &[u8]) {
    let _ = TEST_TRUST.set(pem.to_vec());
}

/// The upstream client version whose vault format the core reads (the web
/// vault and extension PassBundle ships, passbundle-clients' base), sent with
/// every call to the server (`Bitwarden-Client-Version`, upstream's wire
/// name). The server holds back what an older client can't read: a client
/// that doesn't say gets no SSH keys at all.
pub const CLIENT_VERSION: &str = "2026.8.0";

impl Server {
    pub fn new(url: &str, device: Device) -> Result<Server> {
        #[cfg(feature = "test-trust")]
        if let Some(pem) = TEST_TRUST.get() {
            return Self::new_trusting(url, device, pem);
        }
        // The OS's own certificate checks, so an office's root works as in its browser.
        Self::build(url, device, RootCerts::PlatformVerifier)
    }

    /// Trusting one certificate (PEM) instead of the OS's, for tests against a
    /// throwaway HTTPS server. Only in builds with the `test-trust` feature,
    /// such as the `interop` example; never the app's.
    #[cfg(feature = "test-trust")]
    pub fn new_trusting(url: &str, device: Device, pem: &[u8]) -> Result<Server> {
        let cert = net::Certificate::from_pem(pem)
            .map_err(|e| Error::Malformed(format!("a certificate the core can't read ({e})")))?;
        Self::build(
            url,
            device,
            RootCerts::Specific(std::sync::Arc::new(vec![cert])),
        )
    }

    fn build(url: &str, device: Device, roots: RootCerts) -> Result<Server> {
        let base = url.trim().trim_end_matches('/').to_owned();
        if base.is_empty() {
            return Err(Error::BadAddress(BadAddress::Empty));
        }
        // A scheme with nothing after it ("https://").
        if url.trim().ends_with("://") {
            return Err(Error::BadAddress(BadAddress::NotAnAddress));
        }
        if !allowed(&base) {
            return Err(Error::BadAddress(
                if base.starts_with("http://") || !base.contains("://") {
                    BadAddress::NotHttps
                } else {
                    BadAddress::NotAnAddress
                },
            ));
        }
        // A name to reach: "https://" alone, or a space in it, isn't one.
        let host = crate::error::host_of(&base);
        if host.is_empty() || host.contains(char::is_whitespace) {
            return Err(Error::BadAddress(BadAddress::NotAnAddress));
        }
        // A server reached over HTTPS is only ever left for HTTPS: no link
        // it gives goes to plain HTTP, and no redirect is followed at all.
        // (Plain HTTP is only for a server on this computer, `allowed`.)
        let agent = net::account_server(base.starts_with("https://"), roots);
        Ok(Server {
            base,
            agent,
            device,
            ended: Arc::default(),
            extras: None,
            refreshing: Arc::default(),
        })
    }

    /// A copy of this for requests nobody waits for: each may take
    /// `EXTRAS_LIMIT` in all, and once one of them doesn't get through, the
    /// rest aren't sent (they answer as offline). Each sync makes its own.
    pub(crate) fn for_extras(&self) -> Server {
        Server {
            extras: Some(Extras {
                within: EXTRAS_LIMIT,
                missed: Arc::default(),
            }),
            ..self.clone()
        }
    }

    /// Whether a request of this copy for extras didn't get through.
    pub(crate) fn extras_missed(&self) -> bool {
        self.extras
            .as_ref()
            .is_some_and(|e| e.missed.load(std::sync::atomic::Ordering::SeqCst))
    }

    /// Before a request: offline at once, without sending it, where an
    /// earlier one for extras didn't get through.
    fn extras_go(&self) -> Result<()> {
        if self.extras_missed() {
            return Err(Error::Network {
                host: crate::error::host_of(&self.base),
                why: crate::error::Unreached::TimedOut,
            });
        }
        Ok(())
    }

    /// A request with this copy's limit for extras, if it's one for them.
    fn limited<B>(&self, request: net::RequestBuilder<B>) -> net::RequestBuilder<B> {
        match &self.extras {
            Some(extras) => request.config().timeout_global(Some(extras.within)).build(),
            None => request,
        }
    }

    /// A request that didn't get through, noted for extras (`extras_go`).
    fn unreached(&self, e: &net::Error) -> Error {
        if let Some(extras) = &self.extras {
            extras
                .missed
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
        Error::unreached(&self.base, e)
    }

    /// The refresh token the server said is over since this was last asked.
    pub(crate) fn take_ended(&self) -> Option<Zeroizing<String>> {
        self.ended
            .lock()
            .unwrap_or_else(|held| held.into_inner())
            .take()
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.base, path)
    }

    /// Reads an answer: the body on success, the server's words otherwise.
    /// A redirect isn't followed (net.rs): whatever the call, it's
    /// `Redirected`, and nothing more is sent.
    fn answer(
        &self,
        response: std::result::Result<http::Response<net::Body>, net::Error>,
    ) -> Result<(u16, Value)> {
        self.answer_of(false, response)
    }

    /// `answer`, to a request for the `vault` or for anything else.
    fn answer_of(
        &self,
        vault: bool,
        response: std::result::Result<http::Response<net::Body>, net::Error>,
    ) -> Result<(u16, Value)> {
        let response = response.map_err(|e| self.unreached(&e))?;
        if response.status().is_redirection() {
            return Err(Error::Redirected(crate::error::host_of(&self.base)));
        }
        self.read(response, vault)
    }

    /// `answer`, for the first thing asked of an address (`check`,
    /// `prelogin`): a redirect means there's no PassBundle server at it, and
    /// where it points, when that's another HTTPS address, is said for the
    /// person to enter (`Moved`). It's never followed.
    fn answer_first(
        &self,
        response: std::result::Result<http::Response<net::Body>, net::Error>,
    ) -> Result<(u16, Value)> {
        let response = response.map_err(|e| self.unreached(&e))?;
        if response.status().is_redirection() {
            let location = response
                .headers()
                .get("Location")
                .and_then(|to| to.to_str().ok());
            return Err(match moved_to(location, &self.base) {
                Some(to) => Error::Moved {
                    host: crate::error::host_of(&self.base),
                    to,
                },
                None => self.not_a_server(),
            });
        }
        self.read(response, false).map_err(|e| match e {
            Error::TooBig { .. } => self.not_a_server(),
            e => e,
        })
    }

    /// The answer itself, no larger than `MAX_VAULT` for the `vault` and
    /// `MAX_ANSWER` for anything else.
    fn read(&self, mut response: http::Response<net::Body>, vault: bool) -> Result<(u16, Value)> {
        let status = response.status().as_u16();
        let mut text = Zeroizing::new(
            response
                .body_mut()
                .with_config()
                .limit(if vault { MAX_VAULT } else { MAX_ANSWER })
                .lossy_utf8(true)
                .read_to_string()
                .map_err(|e| match e {
                    net::Error::BodyExceedsLimit(_) => Error::TooBig { vault },
                    e => Error::unreached(&self.base, &e),
                })?,
        );
        let body = if text.trim().is_empty() {
            Value::Null
        } else {
            serde_json::from_str(&text)
                .unwrap_or_else(|_| Value::String(std::mem::take(&mut *text)))
        };
        Ok((status, body))
    }

    pub(crate) fn checked(status: u16, body: Value) -> Result<Value> {
        match status {
            200..=299 => Ok(body),
            401 => Err(Error::SignedOut),
            429 => Err(Error::TooManyTries),
            _ => Err(not_taken(&body)
                .or_else(|| message_of(&body).map(Error::Server))
                .unwrap_or(Error::Status(status))),
        }
    }

    /// The account's KDF settings: the first thing signing in asks, so an
    /// address that answers, but not as a PassBundle server does (a web
    /// page, a page that isn't there, an answer that isn't the server's),
    /// is said to be one (`NotAServer`), never quoted.
    pub fn prelogin(&self, email: &str) -> Result<Prelogin> {
        let (status, body) = self.answer_first(
            self.agent
                .post(self.url("/identity/accounts/prelogin"))
                .send_json(json!({ "email": normalize_email(email) })),
        )?;
        // A page that isn't there, or a site that wants its own sign-in: not
        // a PassBundle server. The server's own refusals (its words, too
        // many tries, a problem of its own) say so.
        if matches!(status, 401 | 403 | 404 | 405) {
            return Err(self.not_a_server());
        }
        serde_json::from_value(Self::checked(status, body)?).map_err(|_| self.not_a_server())
    }

    fn not_a_server(&self) -> Error {
        Error::NotAServer(crate::error::host_of(&self.base))
    }

    /// Whether a PassBundle server answers at this address, before
    /// anything is sent to it (docs/core.md, "Checking a server"): its
    /// configuration, which every upstream server gives without signing
    /// in, as JSON with its version. A web page, a missing page, or
    /// anything else is `NotAServer`; a redirect to another HTTPS address
    /// says where, never following it (`Moved`); a server that can't be
    /// reached says why (`Network`).
    pub fn check(&self) -> Result<()> {
        self.takes_new_accounts().map(|_| ())
    }

    /// `check`, and what the same answer says about new accounts
    /// (`takes_new_accounts`): the sign-in screen offers making one unless
    /// the server says it takes none.
    pub fn takes_new_accounts(&self) -> Result<Option<bool>> {
        let (status, body) = self.config_answer()?;
        self.config_checked(status, body)
    }

    fn config_answer(&self) -> Result<(u16, Value)> {
        self.extras_go()?;
        self.answer_first(
            self.limited(
                self.agent
                    .get(self.url("/api/config"))
                    .config()
                    .timeout_global(Some(Duration::from_secs(15)))
                    .build(),
            )
            .call(),
        )
    }

    fn config_checked(&self, status: u16, body: Value) -> Result<Option<bool>> {
        match Self::checked(status, body) {
            Ok(body) if body["version"].is_string() => Ok(takes_new_accounts(&body)),
            Err(Error::TooManyTries) => Err(Error::TooManyTries),
            Err(Error::Status(code)) if code >= 500 => Err(Error::Status(code)),
            _ => Err(self.not_a_server()),
        }
    }

    /// Signs in with the master password. The KDF settings are checked before
    /// anything is derived; the user key is opened on the device, so a wrong
    /// password fails here as well as on the server.
    pub fn sign_in(&self, email: &str, password: &str) -> Result<SignIn> {
        let prelogin = self.prelogin(email)?;
        self.sign_in_with(&prelogin, email, password)
    }

    /// Signs in with a prelogin answer the app already asked for (and keeps).
    pub fn sign_in_with(&self, prelogin: &Prelogin, email: &str, password: &str) -> Result<SignIn> {
        self.sign_in_remembered(prelogin, email, password, None)
    }

    /// Signs in as `sign_in_with`, sending the device token this device was
    /// given last time (`remembered`), so it isn't new to the account.
    pub fn sign_in_remembered(
        &self,
        prelogin: &Prelogin,
        email: &str,
        password: &str,
        remembered: Option<Zeroizing<String>>,
    ) -> Result<SignIn> {
        let kdf = Kdf::from_prelogin(prelogin)?;
        let master = MasterKey::derive(password, email, &kdf)?;
        let mut pending = PendingSignIn {
            email: normalize_email(email),
            proof: Proof::Password {
                login_hash: Zeroizing::new(master.login_hash(password)),
                stretched: master.stretch(),
            },
            remembered: remembered.filter(|t| !t.trim().is_empty()),
            forget_remembered: false,
            check: None,
            offer: Offer::default(),
            offered_at: Instant::now(),
            spent: false,
        };
        Ok(match self.send_sign_in(&mut pending, None, None)? {
            Next::Done(session) => SignIn::Done(session),
            Next::TwoFactor => SignIn::NeedsTwoFactor(pending),
            Next::NewDevice => SignIn::NeedsApproval(pending),
            Next::Sso(_) => return Err(Error::Malformed("a single sign-on's answer".into())),
        })
    }

    /// A single sign-on's code to redeem (sso.rs), as a sign-in that may wait
    /// for two-step login like any other: `send_sign_in` sends it. `email`
    /// is the one typed; `remembered` is this device's token for it, sent as
    /// two-step login's remembered token.
    pub fn sso_sign_in(
        &self,
        email: &str,
        redeem: sso::Redeem,
        remembered: Option<Zeroizing<String>>,
    ) -> PendingSignIn {
        PendingSignIn {
            email: normalize_email(email),
            proof: Proof::Sso(redeem),
            remembered: remembered.filter(|t| !t.trim().is_empty()),
            forget_remembered: false,
            check: None,
            offer: Offer::default(),
            offered_at: Instant::now(),
            spent: false,
        }
    }

    /// The SSO identifier of the organization whose verified domain the
    /// email is at, as the web vault finds it (`POST
    /// /api/organizations/domain/sso/verified`): None when there's none, or
    /// the server doesn't say.
    pub fn sso_identifier_for(&self, email: &str) -> Result<Option<String>> {
        let (status, body) = self.answer(
            self.agent
                .post(self.url("/api/organizations/domain/sso/verified"))
                .send_json(json!({ "email": normalize_email(email) })),
        )?;
        if status == 429 {
            return Err(Error::TooManyTries);
        }
        if !(200..=299).contains(&status) {
            return Ok(None);
        }
        Ok(body["data"]
            .as_array()
            .and_then(|found| found.first())
            .and_then(|first| first["organizationIdentifier"].as_str())
            .and_then(|id| sso::identifier(id).ok()))
    }

    /// Whether an organization uses this SSO identifier with its single
    /// sign-on on (`GET /identity/sso/prevalidate`), before the browser opens.
    pub fn sso_prevalidate(&self, identifier: &str) -> Result<()> {
        let (status, body) = self.answer(
            self.agent
                .get(self.url("/identity/sso/prevalidate"))
                .query("domainHint", identifier)
                .call(),
        )?;
        match status {
            200..=299 => Ok(()),
            400 | 404 => Err(Error::Sso(sso::NO_SUCH_ORGANIZATION)),
            _ => Self::checked(status, body).map(|_| ()),
        }
    }

    /// This app's client, as the server names it: `desktop` or `mobile`.
    pub fn client_id(&self) -> &'static str {
        self.device.client_id()
    }

    /// Finishes a sign-in with its second step. A wrong code leaves `pending`
    /// waiting, for another try without deriving the master key again, with
    /// what the server offers now if it said.
    pub fn finish_sign_in(
        &self,
        pending: &mut PendingSignIn,
        second: &TwoFactor,
    ) -> Result<Session> {
        match self.send_sign_in(pending, Some(second), None)? {
            Next::Done(session) => Ok(session),
            Next::TwoFactor => Err(Error::WrongCode),
            // An account with two-step login isn't asked; one that turned it
            // off meanwhile starts over.
            Next::NewDevice => Err(Error::TwoStep(
                "This sign-in waits for approval from another of your devices now. Start over to see its number.",
            )),
            Next::Sso(_) => Err(Error::Malformed("a single sign-on's answer".into())),
        }
    }

    /// Sends a waiting sign-in again (the same request as signing in), with
    /// its second step, or the new-device check's token or emailed code
    /// (`new_device`, upstream's `newDeviceOtp`), and keeps what the server
    /// answers in `pending`: what two-step login offers now, or the check.
    pub fn send_sign_in(
        &self,
        pending: &mut PendingSignIn,
        second: Option<&TwoFactor>,
        new_device: Option<&str>,
    ) -> Result<Next> {
        if second.is_some_and(|s| {
            matches!(
                s.provider,
                crate::two_step::DUO | crate::two_step::SECURITY_KEY
            )
        }) {
            pending.spent = true;
        }
        match self.token(pending, second, new_device)? {
            Token::Done(session) => {
                pending.check = None;
                Ok(Next::Done(session))
            }
            Token::Sso(signed_in) => {
                pending.check = None;
                Ok(Next::Sso(signed_in))
            }
            Token::TwoFactor(offer) => {
                pending.renew(offer);
                pending.check = None;
                Ok(Next::TwoFactor)
            }
            Token::NewDevice(held) => {
                pending.check = Some(held);
                Ok(Next::NewDevice)
            }
            // Only a lost second step's fields are answered so.
            Token::Recovery(_) => Err(Error::Malformed("an account recovery answer".into())),
        }
    }

    /// A waiting password sign-in sent again with a lost second step's
    /// fields (DESIGN.md in the meta repo, "A lost second step (D47.4)"; the
    /// server's `keykeeperLostSecondStep`, `keykeeperRecoveryId`,
    /// `keykeeperRecoveryToken`, and `keykeeperRecoveryEmailCode`): the same
    /// request as signing in, with none of two-step login's fields, not even
    /// this device's remembered token. Only for the master password's
    /// sign-in: it's what the request rests on. Its answer: the email stage
    /// or the waiting stage (`LostNext::Stage`), or where the sign-in got to,
    /// kept in `pending` as `send_sign_in` keeps it. A refusal is the
    /// server's sentence (`Error::Recovery`), never one that quotes the
    /// master password's hash, the request's token, or the email's code, and
    /// a wrong password is `WrongSignIn`, as at any sign-in.
    pub fn send_lost_second_step(
        &self,
        pending: &mut PendingSignIn,
        fields: &[(&str, &str)],
    ) -> Result<LostNext> {
        let Proof::Password { login_hash, .. } = &pending.proof else {
            return Err(Error::Recovery(
                "Getting past a lost second step takes your master password. Sign in with it, then choose I lost my second step.".into(),
            ));
        };
        let login_hash = login_hash.clone();
        let mut secrets: Vec<&str> = vec![&login_hash];
        secrets.extend(
            fields
                .iter()
                .filter(|(name, _)| {
                    matches!(
                        *name,
                        "keykeeperRecoveryToken" | "keykeeperRecoveryEmailCode"
                    )
                })
                .map(|(_, value)| *value),
        );
        match self.token_with(pending, None, None, Some((fields, &secrets)))? {
            Token::Recovery(body) => Ok(LostNext::Stage(body)),
            Token::Done(session) => {
                pending.check = None;
                Ok(LostNext::Next(Box::new(Next::Done(session))))
            }
            Token::TwoFactor(offer) => {
                pending.renew(offer);
                pending.check = None;
                Ok(LostNext::Next(Box::new(Next::TwoFactor)))
            }
            Token::NewDevice(held) => {
                pending.check = Some(held);
                Ok(LostNext::Next(Box::new(Next::NewDevice)))
            }
            Token::Sso(_) => Err(Error::Malformed("a single sign-on's answer".into())),
        }
    }

    /// Signs in with the master password and a lost second step's request
    /// (`fields`: its id and this device's token), after its wait
    /// (DESIGN.md in the meta repo, "A lost second step (D47.4)", "After the
    /// wait"): the master password typed again, its KDF run once, and the
    /// password grant sent as `send_lost_second_step` sends it. Before the
    /// wait's end, the waiting stage again (`LostSignIn::Stage`); after it,
    /// a sign-in, as `sign_in_remembered` answers one, whose
    /// `TwoFactorToken` is this device's token from now on.
    pub fn sign_in_past_lost_second_step(
        &self,
        prelogin: &Prelogin,
        email: &str,
        password: &str,
        fields: &[(&str, &str)],
    ) -> Result<LostSignIn> {
        let kdf = Kdf::from_prelogin(prelogin)?;
        let master = MasterKey::derive(password, email, &kdf)?;
        let mut pending = PendingSignIn {
            email: normalize_email(email),
            proof: Proof::Password {
                login_hash: Zeroizing::new(master.login_hash(password)),
                stretched: master.stretch(),
            },
            remembered: None,
            forget_remembered: false,
            check: None,
            offer: Offer::default(),
            offered_at: Instant::now(),
            spent: false,
        };
        Ok(match self.send_lost_second_step(&mut pending, fields)? {
            LostNext::Stage(body) => LostSignIn::Stage(body),
            LostNext::Next(next) => LostSignIn::SignIn(Box::new(match *next {
                Next::Done(session) => SignIn::Done(session),
                Next::TwoFactor => SignIn::NeedsTwoFactor(pending),
                Next::NewDevice => SignIn::NeedsApproval(pending),
                Next::Sso(_) => return Err(Error::Malformed("a single sign-on's answer".into())),
            })),
        })
    }

    /// How the new-device check holding `pending` stands now (`POST
    /// /api/keykeeper/new-device-check/status`, with its id and this
    /// device's token, never in the address): kept in `pending`. One that's
    /// gone (its time is up) is `Ended`.
    pub fn new_device_status(&self, pending: &mut PendingSignIn) -> Result<()> {
        self.new_device_call(pending, "/api/keykeeper/new-device-check/status")
    }

    /// "Email me a code" for the new-device check holding `pending`: the
    /// server sends one now, or, when the account has devices that can
    /// approve, starts the day's wait ("Can't use your other devices?").
    pub fn new_device_email(&self, pending: &mut PendingSignIn) -> Result<()> {
        self.new_device_call(pending, "/api/keykeeper/new-device-check/email")
    }

    fn new_device_call(&self, pending: &mut PendingSignIn, path: &str) -> Result<()> {
        let held = pending.check.as_mut().ok_or(Error::SignedOut)?;
        let (status, body) = self.answer(
            self.agent
                .post(self.url(path))
                .config()
                .timeout_global(Some(Duration::from_secs(15)))
                .build()
                .send_json(json!({ "id": held.check.id, "token": held.token.as_str() })),
        )?;
        if status == 404 {
            held.check.status = new_device::Status::Ended;
            return Ok(());
        }
        // The server's own words for a code it won't send (three sent
        // already, say), rather than "too many tries".
        if status == 429 {
            if let Some(m) = message_of(&body) {
                return Err(Error::Server(m));
            }
        }
        held.check.update(&Self::checked(status, body)?)
    }

    /// Asks the server what it offers again, for a new Duo address or
    /// security key challenge: the same request as signing in, without a
    /// second step. If two-step login went off meanwhile, that's where the
    /// sign-in got to: the session, or a single sign-on's answer.
    pub fn renew_offer(&self, pending: &mut PendingSignIn) -> Result<Option<Next>> {
        match self.send_sign_in(pending, None, None)? {
            next @ (Next::Done(_) | Next::Sso(_)) => Ok(Some(next)),
            Next::TwoFactor | Next::NewDevice => Ok(None),
        }
    }

    /// The server's address, as the app signs in to it.
    pub fn base(&self) -> &str {
        &self.base
    }

    /// Asks the server to email a sign-in code (provider 1): with the
    /// master password's hash; for a sign-in with another device's approval,
    /// the request's id and access code (upstream's fields), never a
    /// password; or for a single sign-on, with this device, which the server
    /// knows is waiting for its second step.
    pub fn send_email_code(&self, pending: &PendingSignIn) -> Result<()> {
        let body = match &pending.proof {
            Proof::Password { login_hash, .. } => json!({
                "email": pending.email,
                "masterPasswordHash": login_hash.as_str(),
            }),
            Proof::Approval {
                request,
                access_code,
                ..
            } => json!({
                "email": pending.email,
                "authRequestId": request,
                "authRequestAccessCode": access_code.as_str(),
            }),
            Proof::Sso(_) => json!({
                "email": pending.email,
                "deviceIdentifier": self.device.identifier,
            }),
        };
        let (status, body) = self.answer(
            self.agent
                .post(self.url("/api/two-factor/send-email-login"))
                .send_json(body),
        )?;
        Self::checked(status, body).map(|_| ())
    }

    fn token(
        &self,
        pending: &mut PendingSignIn,
        second: Option<&TwoFactor>,
        new_device: Option<&str>,
    ) -> Result<Token> {
        self.token_with(pending, second, new_device, None)
    }

    /// `token`, or with a lost second step's fields (`recovery`: the fields,
    /// and what no refusal may quote): then none of two-step login's fields
    /// go, the request's step comes back as `Token::Recovery`, and a refusal
    /// is the server's sentence.
    fn token_with(
        &self,
        pending: &mut PendingSignIn,
        second: Option<&TwoFactor>,
        new_device: Option<&str>,
        recovery: Option<RecoveryFields<'_>>,
    ) -> Result<Token> {
        let kind = self.device.kind.to_string();
        // An approval's request (upstream's `authRequest`), sent after the
        // device, as upstream sends it.
        let request = match &pending.proof {
            Proof::Approval { request, .. } => Some(request.as_str()),
            Proof::Password { .. } | Proof::Sso(_) => None,
        };
        let mut form: Vec<(&str, &str)> = match &pending.proof {
            // The master password's hash.
            Proof::Password { login_hash, .. } => vec![
                ("grant_type", "password"),
                ("username", pending.email.as_str()),
                ("password", login_hash.as_str()),
            ],
            // An approval's access code, as the password, with its request
            // (below).
            Proof::Approval { access_code, .. } => vec![
                ("grant_type", "password"),
                ("username", pending.email.as_str()),
                ("password", access_code.as_str()),
            ],
            // A single sign-on's code, with the verifier for the challenge
            // it started with and the same redirect (sso.rs).
            Proof::Sso(redeem) => vec![
                ("grant_type", "authorization_code"),
                ("code", redeem.code.as_str()),
                ("code_verifier", redeem.verifier.as_str()),
                ("redirect_uri", redeem.redirect_uri.as_str()),
            ],
        };
        form.extend([
            ("scope", "api offline_access"),
            ("client_id", self.device.client_id()),
            ("deviceType", kind.as_str()),
            ("deviceIdentifier", self.device.identifier.as_str()),
            ("deviceName", self.device.name.as_str()),
        ]);
        if let Some(request) = request {
            form.push(("authRequest", request));
        }
        let provider;
        // The device token, as two-step login's "remember" token, where
        // upstream's apps send it: so this device isn't new to the account
        // (the new-device check), and two-step login's "Don't ask again"
        // holds.
        let remembered = recovery.is_none() && second.is_none() && pending.remembered.is_some();
        if let Some((fields, _)) = recovery {
            // A lost second step's request: none of two-step login's fields.
            form.extend_from_slice(fields);
        } else if let Some(second) = second {
            provider = second.provider.to_string();
            form.push(("twoFactorProvider", provider.as_str()));
            form.push(("twoFactorToken", second.code.trim()));
            form.push(("twoFactorRemember", if second.remember { "1" } else { "0" }));
        } else if let Some(token) = &pending.remembered {
            form.push(("twoFactorProvider", "5"));
            form.push(("twoFactorToken", token.as_str()));
            form.push(("twoFactorRemember", "0"));
        }
        if let Some(otp) = new_device {
            form.push(("newDeviceOtp", otp));
        }
        let (status, body) = self.answer(
            self.agent
                .post(self.url("/identity/connect/token"))
                .send_form(form),
        )?;
        // A lost second step's request: its step, or a refusal in the
        // server's words. What any sign-in can answer (the new-device check,
        // two-step login's setup session, single sign-on, two-step login, a
        // wrong password) is read below, as for any sign-in.
        if let Some((_, secrets)) = recovery.filter(|_| !(200..=299).contains(&status)) {
            if status == 400 && body["KeykeeperRecovery"].is_object() {
                return Ok(Token::Recovery(body));
            }
            let as_any_sign_in = status == 400
                && (new_device::held(&body).is_some()
                    || setup_two_step_first(&body).is_some()
                    || body["SsoOrganizationIdentifier"].is_string()
                    || Offer::read(&body, &self.base).is_some()
                    || message_of(&body)
                        .is_some_and(|m| m.to_lowercase().contains("password is incorrect")));
            if !as_any_sign_in {
                return Err(recovery_answer(status, body, secrets)
                    .err()
                    .unwrap_or(Error::Status(status)));
            }
        }
        if status == 400 {
            // The password checked out, but this device is new to the
            // account: the new-device check holds the sign-in until it's
            // approved. Before two-step login's offer and the code check
            // below, which would call it a wrong code.
            if let Some(held) = new_device::held(&body) {
                return Ok(Token::NewDevice(held));
            }
            // The password (and any email code) checked out, but a rule
            // requires two-step login, which isn't set up: a setup session
            // for the web vault, not a sign-in. Before the code check below,
            // which would call it a wrong code.
            if let Some(required_by) = setup_two_step_first(&body) {
                return Err(Error::SetUpTwoStepFirst {
                    required_by,
                    web_vault: self.base.clone(),
                });
            }
            // The password checked out, and an organization requires its
            // single sign-on: that sign-in instead, with its identifier
            // (sso.rs), or, for someone not linked to it yet, linking in the
            // web vault first. The core never uses the linking session. A
            // sign-in with another device's approval keeps the server's
            // sentence (below), said under the master password
            // (device_signin.rs).
            if let Some(identifier) = body["SsoOrganizationIdentifier"]
                .as_str()
                .filter(|_| request.is_none())
            {
                if body["KeykeeperSsoLinkSession"].is_string() {
                    return Err(Error::LinkSsoFirst {
                        web_vault: self.base.clone(),
                    });
                }
                if let Ok(identifier) = sso::identifier(identifier) {
                    return Err(Error::UseSso { identifier });
                }
            }
            if let Some(offer) = Offer::read(&body, &self.base) {
                // The device token was sent, and the server asks for two-step
                // login instead: it's no good anymore.
                if remembered {
                    pending.remembered = None;
                    pending.forget_remembered = true;
                }
                return Ok(Token::TwoFactor(offer));
            }
            // The server's words for a wrong email or password, or code,
            // become the core's; any other refusal (a disabled account, say)
            // keeps the server's. The server answers a wrong password and an
            // email with no account the same ("Username or password is
            // incorrect"), and so does the core: never which one it was.
            return Err(match message_of(&body) {
                Some(m) if m.to_lowercase().contains("password is incorrect") => Error::WrongSignIn,
                // An approval the server won't sign in with: used already,
                // past its 15 minutes, or asked from another address
                // (device_signin.rs). Never a wrong code.
                Some(m)
                    if request.is_some()
                        && ["access code is incorrect", "auth request not found"]
                            .iter()
                            .any(|said| m.to_lowercase().contains(said)) =>
                {
                    crate::device_signin::UNUSABLE
                }
                _ if second.is_some() => Error::WrongCode,
                Some(m) => new_device::refusal(&m).unwrap_or(Error::Server(m)),
                None => Error::WrongSignIn,
            });
        }
        let body = Self::checked(status, body)?;
        let token: TokenResponse = serde_json::from_value(body)
            .map_err(|_| Error::Malformed("a sign-in answer it doesn't know".into()))?;
        let user_key = match &pending.proof {
            Proof::Password { stretched, .. } => {
                let key = EncString::parse(
                    token
                        .key
                        .as_deref()
                        .ok_or(Error::Malformed("a sign-in answer with no key".into()))?,
                )?;
                match key.decrypt_key(stretched) {
                    Err(Error::Refused(_)) => return Err(Error::WrongSignIn),
                    other => other?,
                }
            }
            // The approval's user key, only if it's this account's: it
            // opens the account's private key in the answer, before anything
            // of the sign-in is kept.
            Proof::Approval { user_key, .. } => {
                crate::device_signin::opens_account(user_key, token.private_key.as_deref())?;
                user_key.clone()
            }
            // The code is used: the core never sends it again (app.rs).
            Proof::Sso(_) => return Ok(Token::Sso(SsoSignedIn::read(token, &self.base)?)),
        };
        Ok(Token::Done(Session {
            recovered: token.recovered,
            signing_hash: match &pending.proof {
                Proof::Password { login_hash, .. } => Some(login_hash.clone()),
                _ => None,
            },
            access_token: Zeroizing::new(token.access_token),
            refresh_token: Zeroizing::new(token.refresh_token.unwrap_or_default()),
            expires_at: now() + token.expires_in,
            user_key,
            device_token: token
                .two_factor_token
                .filter(|t| !t.trim().is_empty())
                .map(Zeroizing::new),
        }))
    }

    /// A new access token from the refresh token.
    pub fn refresh(&self, session: &mut Session) -> Result<()> {
        self.refresh_within(session, None)
    }

    /// `refresh`, given up after `within` where it's set.
    fn refresh_within(&self, session: &mut Session, within: Option<Duration>) -> Result<()> {
        let refreshed = self.refreshed(&session.refresh_token, within)?;
        session.access_token = refreshed.access_token;
        if let Some(refresh) = refreshed.refresh_token {
            session.refresh_token = refresh;
        }
        session.expires_at = refreshed.expires_at;
        Ok(())
    }

    /// A new access token for a refresh token (upstream's refresh grant),
    /// given up after `within` where it's set (the usual limits otherwise).
    /// The server refusing the token itself is a session that's over
    /// (`SignedOut`, and `take_ended`); anything else is an error of its own
    /// (`refused_grant`). Made only through `OneRefresh` (`refreshed`).
    fn refresh_grant_within(
        &self,
        refresh_token: &str,
        within: Option<Duration>,
    ) -> Result<TokenResponse> {
        self.extras_go()?;
        let mut request = self.agent.post(self.url("/identity/connect/token"));
        if let Some(within) = within {
            request = request.config().timeout_global(Some(within)).build();
        }
        let request = self.limited(request);
        let (status, body) = self.answer(request.send_form([
            ("grant_type", "refresh_token"),
            ("client_id", self.device.client_id()),
            ("refresh_token", refresh_token),
        ]))?;
        if refused_grant(status, &body) {
            *self.ended.lock().unwrap_or_else(|held| held.into_inner()) =
                Some(Zeroizing::new(refresh_token.to_owned()));
            return Err(Error::SignedOut);
        }
        // Anything else that isn't a new token, a 401 too, says nothing about
        // the session.
        if status == 401 {
            return Err(Error::Status(status));
        }
        serde_json::from_value(Self::checked(status, body)?)
            .map_err(|_| Error::Malformed("a session answer it doesn't know".into()))
    }

    /// A refresh grant made without the core held (app.rs, `PushPrep`):
    /// the new access token, when it ends, and the refresh token the server
    /// gave back with it, if any. Given up after `within` where it's set.
    pub fn refreshed(&self, refresh_token: &str, within: Option<Duration>) -> Result<Refreshed> {
        self.refreshing.run(
            refresh_token,
            within.unwrap_or(REFRESH_WAIT),
            || Error::Network {
                host: crate::error::host_of(&self.base),
                why: crate::error::Unreached::TimedOut,
            },
            || {
                let token = self.refresh_grant_within(refresh_token, within)?;
                Ok(Refreshed {
                    access_token: Zeroizing::new(token.access_token),
                    refresh_token: token.refresh_token.map(Zeroizing::new),
                    expires_at: now() + token.expires_in,
                })
            },
        )
    }

    /// What's waiting (`GET /api/keykeeper/recovery/waiting`), given up
    /// after `within`: the phones' autofill asks it right after an unlock,
    /// and nothing may wait on that long. Read as `recovery_as` reads it.
    pub fn recovery_waiting_within(&self, access: &str, within: Duration) -> Result<Value> {
        let auth = Zeroizing::new(format!("Bearer {access}"));
        let response = self
            .agent
            .get(self.url("/api/keykeeper/recovery/waiting"))
            .header("Authorization", auth.as_str())
            .config()
            .timeout_global(Some(within))
            .build()
            .call();
        let (status, body) = self.answer(response)?;
        recovery_answer(status, body, &[access])
    }

    /// An access token from the refresh token kept for an account, without
    /// its vault open (push.rs), and the refresh token the server gave back
    /// with it, if any.
    pub fn access_token_from(
        &self,
        refresh_token: &str,
    ) -> Result<(Zeroizing<String>, Option<Zeroizing<String>>)> {
        let refreshed = self.refreshed(refresh_token, None)?;
        Ok((refreshed.access_token, refreshed.refresh_token))
    }

    /// The server's push to phones for this device (push.rs; DESIGN.md in
    /// the meta repo, "Push to phones"): whether it pushes, its VAPID key,
    /// and whether this device's endpoint is there. A server without it (an
    /// older one) pushes nothing. At most 10 seconds.
    pub fn push_settings(&self, access_token: &str) -> Result<Value> {
        let response = self
            .agent
            .get(self.url(PUSH_PATH))
            .header("Authorization", &format!("Bearer {access_token}"))
            .config()
            .timeout_global(Some(Duration::from_secs(10)))
            .build()
            .call();
        let (status, body) = self.answer(response)?;
        if matches!(status, 404 | 405) {
            return Ok(json!({ "enabled": false, "vapidPublicKey": null, "registered": false }));
        }
        Self::checked(status, body)
    }

    /// Keeps this device's push endpoint on the server, with the keys
    /// messages to it are encrypted to (base64url, as the distributor's
    /// library gives them): the server's settings for it afterwards.
    pub fn register_push(
        &self,
        access_token: &str,
        endpoint: &str,
        public_key: &str,
        auth: &str,
    ) -> Result<Value> {
        let response = self
            .agent
            .put(self.url(PUSH_PATH))
            .header("Authorization", &format!("Bearer {access_token}"))
            .config()
            .timeout_global(Some(Duration::from_secs(10)))
            .build()
            .send_json(json!({ "endpoint": endpoint, "publicKey": public_key, "auth": auth }));
        let (status, body) = self.answer(response)?;
        Self::checked(status, body)
    }

    /// Removes this device's push endpoint from the server.
    pub fn unregister_push(&self, access_token: &str) -> Result<()> {
        let response = self
            .agent
            .delete(self.url(PUSH_PATH))
            .header("Authorization", &format!("Bearer {access_token}"))
            .config()
            .timeout_global(Some(Duration::from_secs(10)))
            .build()
            .call();
        let (status, body) = self.answer(response)?;
        // A server without push to phones has nothing to remove.
        if matches!(status, 404 | 405) {
            return Ok(());
        }
        Self::checked(status, body).map(|_| ())
    }

    /// Deletes the account and everything that's its own, as upstream's
    /// apps ask it, with the master password's hash typed for it, which the
    /// server checks (the meta repo's DESIGN.md, "Deleting an account (R6,
    /// decided)"). While the person is an organization's only owner the
    /// server keeps it, and says so in its words (app/delete_account.rs).
    pub fn delete_account(&self, session: &mut Session, master_password_hash: &str) -> Result<()> {
        self.call(
            session,
            "DELETE",
            "/api/accounts",
            Some(json!({ "masterPasswordHash": master_password_hash })),
        )
        .map(|_| ())
    }

    /// Calls the API with the session, refreshing it first when it's about to expire.
    fn call(
        &self,
        session: &mut Session,
        method: &str,
        path: &str,
        body: Option<Value>,
    ) -> Result<Value> {
        let (status, body) = self.call_answered(session, method, path, body)?;
        Self::checked(status, body)
    }

    /// `call`, with the server's status as it answered. A 401 alone doesn't
    /// say the session is over (a proxy's sign-in page answers one too): a
    /// new access token is asked for, and only the server refusing that is
    /// `SignedOut`. With a new one the call is made again, once: a 401 means
    /// the first did nothing.
    fn call_answered(
        &self,
        session: &mut Session,
        method: &str,
        path: &str,
        body: Option<Value>,
    ) -> Result<(u16, Value)> {
        if session.expires_at <= now() + 60 {
            self.refresh(session)?;
        }
        let body = body.map(encoded);
        let body = body.as_ref().map(|text| text.as_str());
        let answered = self.send_as(&session.access_token, method, path, body)?;
        if answered.0 != 401 {
            return Ok(answered);
        }
        self.refresh(session)?;
        match self.send_as(&session.access_token, method, path, body)? {
            (401, _) => Err(Error::Status(401)),
            answered => Ok(answered),
        }
    }

    fn call_as(
        &self,
        access: &str,
        method: &str,
        path: &str,
        body: Option<Value>,
    ) -> Result<(u16, Value)> {
        let body = body.map(encoded);
        self.send_as(
            access,
            method,
            path,
            body.as_ref().map(|text| text.as_str()),
        )
    }

    /// `call_as`, with the body as it goes over the wire.
    fn send_as(
        &self,
        access: &str,
        method: &str,
        path: &str,
        body: Option<&str>,
    ) -> Result<(u16, Value)> {
        self.extras_go()?;
        let auth = Zeroizing::new(format!("Bearer {access}"));
        let url = self.url(path);
        let vault = path == SYNC_PATH;
        let response = match (method, body) {
            ("GET", _) if vault => self
                .limited(vault_times(self.agent.get(&url)))
                .header("Authorization", auth.as_str())
                .call(),
            ("GET", _) => self
                .limited(self.agent.get(&url))
                .header("Authorization", auth.as_str())
                .call(),
            ("POST", None) => self
                .limited(self.agent.post(&url))
                .header("Authorization", auth.as_str())
                .send_empty(),
            ("POST", Some(b)) => self
                .limited(self.agent.post(&url))
                .header("Authorization", auth.as_str())
                .header("Content-Type", "application/json")
                .send(b),
            ("PUT", Some(b)) => self
                .limited(self.agent.put(&url))
                .header("Authorization", auth.as_str())
                .header("Content-Type", "application/json")
                .send(b),
            ("PUT", None) => self
                .limited(self.agent.put(&url))
                .header("Authorization", auth.as_str())
                .send_empty(),
            ("DELETE", None) => self
                .limited(self.agent.delete(&url))
                .header("Authorization", auth.as_str())
                .call(),
            // Upstream's delete for several items says which in its body.
            ("DELETE", Some(b)) => self
                .limited(self.agent.delete(&url))
                .header("Authorization", auth.as_str())
                .force_send_body()
                .header("Content-Type", "application/json")
                .send(b),
            _ => unreachable!("only the methods above are used"),
        };
        self.answer_of(vault, response)
    }

    /// The organizations whose owners and admins see how many of the
    /// person's own passwords are weak, reused, or exposed, by name: those
    /// they've joined that have "Members' own passwords" on (DESIGN.md in the
    /// meta repo). None when the server doesn't have it (an older or other
    /// server).
    pub fn own_health_seen_by(&self, session: &mut Session) -> Result<Option<Vec<String>>> {
        let (status, body) =
            self.call_answered(session, "GET", "/api/keykeeper/own-health/seen-by", None)?;
        if matches!(status, 404 | 405) {
            return Ok(None);
        }
        let body = Self::checked(status, body)?;
        Ok(Some(
            body["data"]
                .as_array()
                .map(|orgs| {
                    orgs.iter()
                        .filter_map(|o| o["name"].as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default(),
        ))
    }

    /// Tells the server how many of the person's own logins have weak or
    /// reused passwords (health.rs, `OwnCounts`): numbers only, which their
    /// organizations' owners and admins see (DESIGN.md in the meta repo,
    /// "Members' own passwords"). Whether the server kept them (it doesn't
    /// once no organization of theirs has the setting on), or None when the
    /// server doesn't take them (an older or other server).
    pub fn report_own_health(
        &self,
        session: &mut Session,
        counts: &crate::health::OwnCounts,
    ) -> Result<Option<bool>> {
        let body = serde_json::to_value(counts).expect("counts always serialize");
        let (status, body) =
            self.call_answered(session, "PUT", "/api/keykeeper/own-health", Some(body))?;
        if matches!(status, 404 | 405) {
            return Ok(None);
        }
        let body = Self::checked(status, body)?;
        Ok(Some(body["kept"].as_bool() != Some(false)))
    }

    /// Tells the account's organizations' event logs what the person did
    /// with their items (activity.rs; DESIGN.md in the meta repo, "Activity
    /// from the apps"): upstream's `POST /events/collect`, each event as
    /// upstream's apps send it, at most `activity::BATCH` at once, and at
    /// most 15 seconds. With a session's access token, as
    /// `pending_sign_in_requests`, so it can go without holding the app.
    /// Any answer but success is this batch not taken.
    pub fn collect_events(
        &self,
        access_token: &str,
        events: &[crate::activity::Event],
    ) -> Result<()> {
        let body = Value::Array(events.iter().map(crate::activity::Event::request).collect());
        let response = self
            .agent
            .post(self.url("/events/collect"))
            .header("Authorization", &format!("Bearer {access_token}"))
            .config()
            .timeout_global(Some(Duration::from_secs(15)))
            .build();
        self.extras_go()?;
        let response = self.limited(response).send_json(body);
        let (status, body) = self.answer(response)?;
        Self::checked(status, body).map(|_| ())
    }

    /// Which nudge about two-step login the vault shows, if any
    /// (two_step_nudge.rs): None from a server without it (an older or other
    /// server), as from one that says none.
    pub fn two_step_nudge(
        &self,
        session: &mut Session,
    ) -> Result<Option<crate::two_step_nudge::TwoStepNudge>> {
        let (status, body) =
            self.call_answered(session, "GET", "/api/keykeeper/two-step-nudge", None)?;
        if matches!(status, 404 | 405) {
            return Ok(None);
        }
        Ok(crate::two_step_nudge::from_answer(&Self::checked(
            status, body,
        )?))
    }

    /// The organizations that can't let the person in until they turn on
    /// two-step login, by name (`GET
    /// /api/keykeeper/organizations/two-step-needed`): none from a server
    /// that doesn't say.
    pub fn two_step_needed(&self, session: &mut Session) -> Result<Vec<String>> {
        let path = "/api/keykeeper/organizations/two-step-needed";
        let (status, body) = self.call_answered(session, "GET", path, None)?;
        if matches!(status, 404 | 405) {
            return Ok(Vec::new());
        }
        let body = Self::checked(status, body)?;
        let named = body["data"].as_array().into_iter().flatten();
        Ok(named
            .filter_map(|org| org["name"].as_str())
            .map(str::to_owned)
            .collect())
    }

    /// Changes the person's own "Ask again before signing in with a passkey"
    /// (passkey_ask_again.rs; `PUT /api/keykeeper/accounts/passkey-ask-again`),
    /// with their master password's hash, as the server asks before such a
    /// change (the meta repo's DESIGN.md, "Confirming sensitive changes").
    /// Their chosen sites come encrypted with their account's key.
    pub fn set_passkey_ask_again(
        &self,
        session: &mut Session,
        mode: &str,
        encrypted_sites: Option<&str>,
        master_password_hash: &str,
    ) -> Result<Value> {
        self.call(
            session,
            "PUT",
            "/api/keykeeper/accounts/passkey-ask-again",
            Some(json!({
                "mode": mode,
                "encryptedSites": encrypted_sites,
                "masterPasswordHash": master_password_hash,
            })),
        )
    }

    /// "Not now", to either nudge about two-step login: the server hides
    /// both for 90 days, on every device.
    pub fn dismiss_two_step_nudge(&self, session: &mut Session) -> Result<()> {
        self.call(
            session,
            "POST",
            "/api/keykeeper/two-step-nudge/dismiss",
            Some(json!({})),
        )
        .map(|_| ())
    }

    /// An organization's public keys as the server serves them to its members
    /// (`GET /api/organizations/<id>/keys`, which upstream's enrollment
    /// asks): `{publicKey, keykeeperKemPublicKey}`, base64. Account recovery
    /// at unlock takes only the quantum-safe one, and only if it's the pinned
    /// one (recovery.rs).
    pub fn organization_keys(&self, session: &mut Session, organization_id: &str) -> Result<Value> {
        self.call(
            session,
            "GET",
            &format!("/api/organizations/{}/keys", path_id(organization_id)?),
            None,
        )
    }

    /// Enrolls the person in an organization's account recovery with their
    /// user key wrapped to its pinned quantum-safe key (recovery.rs, a `pq1.`
    /// string): upstream's
    /// `PUT /api/organizations/<id>/users/<user id>/reset-password-enrollment`
    /// with `resetPasswordKey` alone, which passbundle-server takes without
    /// the master password from a confirmed member who isn't enrolled yet
    /// in an organization that enrolls everyone automatically (DESIGN.md in
    /// the meta repo, "Enrolling at unlock").
    pub fn enroll_in_recovery(
        &self,
        session: &mut Session,
        organization_id: &str,
        user_id: &str,
        wrapped_user_key: &str,
    ) -> Result<()> {
        self.call(
            session,
            "PUT",
            &format!(
                "/api/organizations/{}/users/{}/reset-password-enrollment",
                path_id(organization_id)?,
                path_id(user_id)?
            ),
            Some(json!({ "resetPasswordKey": wrapped_user_key })),
        )
        .map(|_| ())
    }

    /// The whole vault, as the server sends it, and its text to keep (still encrypted).
    pub fn sync(&self, session: &mut Session) -> Result<(Sync, String)> {
        self.sync_refreshing_within(session, None)
    }

    /// `sync`, its session refreshed first where it needs it with that
    /// refresh given up after `within` (the usual limits without it). A
    /// refresh that doesn't get through is never the session's end: only the
    /// server's refusal of the token is (`refused_grant`).
    pub fn sync_refreshing_within(
        &self,
        session: &mut Session,
        within: Option<Duration>,
    ) -> Result<(Sync, String)> {
        if session.expires_at <= now() + 60 {
            self.refresh_within(session, within)?;
        }
        let body = self.call(session, "GET", SYNC_PATH, None)?;
        let text = body.to_string();
        Ok((Sync::from_json(&text)?, text))
    }

    /// The account's settings document (synced_settings), still encrypted,
    /// or none saved yet.
    pub fn settings(&self, session: &mut Session) -> Result<Option<String>> {
        let body = self.call(session, "GET", "/api/keykeeper/settings", None)?;
        Ok(body["data"].as_str().map(str::to_owned))
    }

    /// Saves the account's settings document, already encrypted.
    pub fn save_settings(&self, session: &mut Session, data: &str) -> Result<()> {
        self.call(
            session,
            "PUT",
            "/api/keykeeper/settings",
            Some(json!({ "data": data })),
        )
        .map(|_| ())
    }

    /// Saves an item `Vault::encrypt_item` made: new when it has no id.
    pub fn save_item(
        &self,
        session: &mut Session,
        id: Option<&str>,
        encrypted: Value,
        collection_ids: &[String],
    ) -> Result<Value> {
        match id {
            Some(id) => self.call(
                session,
                "PUT",
                &format!("/api/ciphers/{id}"),
                Some(encrypted),
            ),
            None if encrypted["organizationId"].is_string() => self.call(
                session,
                "POST",
                "/api/ciphers/create",
                Some(json!({ "cipher": encrypted, "collectionIds": collection_ids })),
            ),
            None => self.call(session, "POST", "/api/ciphers", Some(encrypted)),
        }
    }

    /// Saves new items to the person's own vault in one request, as
    /// upstream's importers do (`POST /api/ciphers/import`): each already
    /// encrypted by `Vault::encrypt_item`, and `folder_of` putting some of
    /// them (by their place in `ciphers`) in `folders`, each an existing
    /// folder's id (with its encrypted name) or a new folder's encrypted name.
    pub fn import_items(
        &self,
        session: &mut Session,
        ciphers: &[Value],
        folders: &[(Option<String>, String)],
        folder_of: &[(usize, usize)],
    ) -> Result<()> {
        let folders: Vec<Value> = folders
            .iter()
            .map(|(id, name)| json!({ "id": id, "name": name }))
            .collect();
        let relationships: Vec<Value> = folder_of
            .iter()
            .map(|(item, folder)| json!({ "key": item, "value": folder }))
            .collect();
        self.call(
            session,
            "POST",
            "/api/ciphers/import",
            Some(json!({
                "ciphers": ciphers,
                "folders": folders,
                "folderRelationships": relationships,
            })),
        )
        .map(|_| ())
    }

    /// Puts an organization's item in these of its shared folders (and out
    /// of the others the person reaches), as upstream's apps do.
    pub fn set_item_collections(
        &self,
        session: &mut Session,
        id: &str,
        collection_ids: &[String],
    ) -> Result<()> {
        self.call(
            session,
            "PUT",
            &format!("/api/ciphers/{id}/collections_v2"),
            Some(json!({ "collectionIds": collection_ids })),
        )
        .map(|_| ())
    }

    /// Favorites an item, or not, and leaves its folder as it is: only the
    /// person's own marks, so an item they can't edit takes it too, and
    /// nothing is encrypted again (upstream's partial update).
    pub fn set_favorite(
        &self,
        session: &mut Session,
        id: &str,
        folder_id: Option<&str>,
        favorite: bool,
    ) -> Result<()> {
        self.call(
            session,
            "PUT",
            &format!("/api/ciphers/{id}/partial"),
            Some(json!({ "folderId": folder_id, "favorite": favorite })),
        )
        .map(|_| ())
    }

    /// Archives an item, or takes it out of the archive (passbundle-server,
    /// `PUT /api/ciphers/<id>/archive` and `/unarchive`): the person's own
    /// mark, as a favorite is, so nothing is encrypted again. Answers the
    /// item as the server keeps it now, as a sync has it.
    pub fn set_archived(&self, session: &mut Session, id: &str, archived: bool) -> Result<Value> {
        let path = if archived {
            format!("/api/ciphers/{id}/archive")
        } else {
            format!("/api/ciphers/{id}/unarchive")
        };
        self.call(session, "PUT", &path, None)
    }

    /// Saves new items into one of an organization's shared folders, as
    /// upstream's importers do for an organization
    /// (`POST /api/ciphers/import-organization`): each already encrypted
    /// with the organization's key, every one in `collection_id`, which the
    /// person may add items to (the server checks). The shared folder goes
    /// as it is, by its id and encrypted name.
    pub fn import_organization_items(
        &self,
        session: &mut Session,
        organization_id: &str,
        ciphers: &[Value],
        collection_id: &str,
        collection_name: &str,
    ) -> Result<()> {
        let relationships: Vec<Value> = (0..ciphers.len())
            .map(|item| json!({ "key": item, "value": 0 }))
            .collect();
        self.call(
            session,
            "POST",
            &format!("/api/ciphers/import-organization?organizationId={organization_id}"),
            Some(json!({
                "ciphers": ciphers,
                "collections": [{ "id": collection_id, "name": collection_name }],
                "collectionRelationships": relationships,
            })),
        )
        .map(|_| ())
    }

    /// An item's past versions (passbundle-server, keykeeper_cipher_history.rs):
    /// `{hidePasswords, savedBy, data: [{id, revisionDate, savedBy, cipher}]}`,
    /// newest first, each version's `cipher` encrypted as the item is.
    pub fn item_history(&self, session: &mut Session, id: &str) -> Result<Value> {
        self.call(
            session,
            "GET",
            &format!("/api/keykeeper/ciphers/{id}/history"),
            None,
        )
    }

    /// Clears an item's history, or deletes one of its versions.
    pub fn delete_history(
        &self,
        session: &mut Session,
        id: &str,
        version: Option<&str>,
    ) -> Result<()> {
        let path = match version {
            Some(v) => format!("/api/keykeeper/ciphers/{id}/history/{v}"),
            None => format!("/api/keykeeper/ciphers/{id}/history"),
        };
        self.call(session, "DELETE", &path, None).map(|_| ())
    }

    /// A website's icon from the server's icon service (`<server>/icons/<host>/icon.png`),
    /// as the web vault shows it: no session, at most 512 KB and 10 seconds,
    /// and None where there's none. The server's 19 by 19 fallback counts as
    /// none, and so do a redirect and an image the tiles don't draw or that's
    /// larger than an icon (icons.rs, `acceptable`).
    pub fn icon(&self, host: &str) -> Result<Option<Vec<u8>>> {
        let mut response = self
            .agent
            .get(self.url(&format!("/icons/{host}/icon.png")))
            .config()
            .timeout_global(Some(Duration::from_secs(10)))
            // An icon comes from the server itself: a redirect is none.
            .max_redirects(0)
            .build()
            .call()
            .map_err(|e| Error::unreached(&self.base, &e))?;
        if response.status().as_u16() != 200 {
            return Ok(None);
        }
        let bytes = response
            .body_mut()
            .with_config()
            .limit(512 * 1024)
            .read_to_vec()
            .map_err(|e| Error::unreached(&self.base, &e))?;
        Ok(Some(bytes).filter(|b| !crate::icons::is_fallback(b) && crate::icons::acceptable(b)))
    }

    /// A website's change-password page from the server's icon service
    /// (`<server>/icons/change-password-uri?uri=`), as the web vault asks for
    /// it: no session, at most 64 KB and 10 seconds. None where the server
    /// has none, answers anything but 200, or answers with a page that isn't
    /// on the website's own host (change_password.rs, `answer_fits`).
    pub fn change_password_uri(&self, website: &str, host: &str) -> Result<Option<String>> {
        let mut response = self
            .agent
            .get(self.url("/icons/change-password-uri"))
            .query("uri", website)
            .config()
            .timeout_global(Some(Duration::from_secs(10)))
            .max_redirects(0)
            .build()
            .call()
            .map_err(|e| Error::unreached(&self.base, &e))?;
        if response.status().as_u16() != 200 {
            return Ok(None);
        }
        let text = response
            .body_mut()
            .with_config()
            .limit(64 * 1024)
            .read_to_string()
            .map_err(|e| Error::unreached(&self.base, &e))?;
        let page = serde_json::from_str::<Value>(&text)
            .ok()
            .and_then(|answer| answer["uri"].as_str().map(str::to_owned));
        Ok(page.filter(|page| crate::change_password::answer_fits(page, host)))
    }

    /// Makes a shared folder in an organization (upstream's collection),
    /// its name already encrypted with the organization's key, given to
    /// nobody: owners and admins see every one. Answers its id.
    pub fn create_collection(
        &self,
        session: &mut Session,
        organization_id: &str,
        name: &str,
    ) -> Result<String> {
        let answer = self.call(
            session,
            "POST",
            &format!("/api/organizations/{organization_id}/collections"),
            Some(json!({ "name": name, "externalId": null, "groups": [], "users": [] })),
        )?;
        answer["id"]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| Error::Malformed("a shared folder answer with no id".into()))
    }

    /// An attachment's file, as the server stores it (still encrypted).
    pub fn attachment(
        &self,
        session: &mut Session,
        cipher_id: &str,
        attachment_id: &str,
    ) -> Result<Vec<u8>> {
        self.attachment_download(session, cipher_id, attachment_id)?
            .fetch()
    }

    /// Where an attachment's file is: the server says, and it's fetched from
    /// there without the session's token, only from the server's own address
    /// or over HTTPS, and only from there: a redirect isn't followed. Fetching
    /// it needs nothing else of the server or the session, so it can happen
    /// while the app does other things.
    pub fn attachment_download(
        &self,
        session: &mut Session,
        cipher_id: &str,
        attachment_id: &str,
    ) -> Result<Download> {
        let answer = self.call(
            session,
            "GET",
            &format!("/api/ciphers/{cipher_id}/attachment/{attachment_id}"),
            None,
        )?;
        let url = answer["url"]
            .as_str()
            .ok_or_else(|| Error::Malformed("an attachment answer with no address".into()))?;
        let url = if url.starts_with('/') {
            self.url(url)
        } else {
            url.to_owned()
        };
        if !(url.starts_with(&format!("{}/", self.base)) || url.starts_with("https://")) {
            return Err(Error::Refused("an attachment's address that isn't secure"));
        }
        Ok(Download {
            agent: self.agent.clone(),
            url,
        })
    }

    /// Starts an attachment (upstream's two-step upload): the server makes
    /// its record and answers its id, and the file follows (`Upload::send`).
    /// `key` and `file_name` are encrypted already, and `size` is the
    /// encrypted file's length. The file goes to this server at the path
    /// the other apps use, never to an address the answer names; an answer
    /// that asks for anything else (another kind of storage) is refused,
    /// and the record it made is deleted.
    pub fn start_attachment(
        &self,
        session: &mut Session,
        cipher_id: &str,
        key: &str,
        file_name: &str,
        size: u64,
    ) -> Result<(String, Upload)> {
        let cipher_id = path_id(cipher_id)?;
        // The name goes into a header's quotes: an encrypted string has
        // nothing that could end them, and anything else isn't sent.
        if file_name
            .bytes()
            .any(|b| b == b'"' || b == b'\\' || b.is_ascii_control())
        {
            return Err(Error::Damaged("a file name that isn't encrypted"));
        }
        let answer = self
            .call(
                session,
                "POST",
                &format!("/api/ciphers/{cipher_id}/attachment/v2"),
                Some(json!({
                    "key": key,
                    "fileName": file_name,
                    "fileSize": size,
                    "adminRequest": false,
                })),
            )
            .map_err(file_refusal)?;
        let id = answer["attachmentId"]
            .as_str()
            .ok_or_else(|| Error::Malformed("an attachment answer with no id".into()))?
            .to_owned();
        let direct = answer["fileUploadType"].as_u64() == Some(0);
        if path_id(&id).is_err() || !direct {
            // Its record is made already; it never gets a file.
            let _ = self.delete_attachment(session, cipher_id, &id);
            return Err(Error::Malformed(
                "a way to upload a file that PassBundle doesn't know".into(),
            ));
        }
        Ok((
            id.clone(),
            Upload {
                agent: self.agent.clone(),
                url: self.url(&format!("/api/ciphers/{cipher_id}/attachment/{id}")),
                auth: Zeroizing::new(format!("Bearer {}", session.access_token.as_str())),
                file_name: file_name.to_owned(),
                refusal: file_refusal,
            },
        ))
    }

    /// Deletes an attachment: its record, and its file if it has one.
    pub fn delete_attachment(
        &self,
        session: &mut Session,
        cipher_id: &str,
        attachment_id: &str,
    ) -> Result<()> {
        let (cipher_id, attachment_id) = (path_id(cipher_id)?, path_id(attachment_id)?);
        self.call(
            session,
            "DELETE",
            &format!("/api/ciphers/{cipher_id}/attachment/{attachment_id}"),
            None,
        )
        .map(|_| ())
        .map_err(file_refusal)
    }

    /// Makes a folder; `name` is already encrypted. Answers its id.
    pub fn create_folder(&self, session: &mut Session, name: &str) -> Result<String> {
        let answer = self.call(
            session,
            "POST",
            "/api/folders",
            Some(json!({ "name": name })),
        )?;
        answer["id"]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| Error::Malformed("a folder answer with no id".into()))
    }

    /// Renames a folder; `name` is already encrypted.
    pub fn rename_folder(&self, session: &mut Session, id: &str, name: &str) -> Result<()> {
        self.call(
            session,
            "PUT",
            &format!("/api/folders/{id}"),
            Some(json!({ "name": name })),
        )
        .map(|_| ())
    }

    /// Deletes a folder; its items stay, in no folder.
    pub fn delete_folder(&self, session: &mut Session, id: &str) -> Result<()> {
        self.call(session, "DELETE", &format!("/api/folders/{id}"), None)
            .map(|_| ())
    }

    /// Moves an item to the trash.
    /// Makes a text Send (DESIGN.md, "Send in the apps"): the server's
    /// answer, the Send as it keeps it.
    pub fn create_send(&self, session: &mut Session, body: Value) -> Result<crate::send::SendData> {
        let answer = self
            .call(session, "POST", "/api/sends", Some(body))
            .map_err(send_refusal)?;
        send_answer(answer)
    }

    /// Starts a file Send (upstream's two steps, as the web vault sends
    /// one): the server makes the Send and answers it, and the file follows
    /// (`Upload::send`). `body` is the Send with every field encrypted
    /// already (`SendDraft::body`), and `size` the encrypted file's length.
    /// The file goes to this server at the path the other apps use, never
    /// to an address the answer names; an answer that asks for anything
    /// else (another kind of storage) is refused, and the Send it made is
    /// deleted.
    pub fn start_file_send(
        &self,
        session: &mut Session,
        mut body: Value,
        size: u64,
    ) -> Result<(crate::send::SendData, Upload)> {
        // The name goes into a header's quotes, and the server checks the
        // file comes under the name it keeps: an encrypted string has
        // nothing that could end them, and anything else isn't sent.
        let file_name = body["file"]["fileName"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        if file_name.is_empty()
            || file_name
                .bytes()
                .any(|b| b == b'"' || b == b'\\' || b.is_ascii_control())
        {
            return Err(Error::Damaged("a file name that isn't encrypted"));
        }
        body["fileLength"] = json!(size);
        let answer = self
            .call(session, "POST", "/api/sends/file/v2", Some(body))
            .map_err(send_file_refusal)?;
        let send = send_answer(answer["sendResponse"].clone())?;
        let id = path_id(&send.id)?.to_owned();
        let file_id = send
            .file
            .as_ref()
            .and_then(|f| f.id.clone())
            .unwrap_or_default();
        let direct = answer["fileUploadType"].as_u64() == Some(0);
        if path_id(&file_id).is_err() || !direct {
            // It's made already; it never gets a file.
            let _ = self.delete_send(session, &id);
            return Err(Error::Malformed(
                "a way to upload a file that PassBundle doesn't know".into(),
            ));
        }
        let upload = Upload {
            agent: self.agent.clone(),
            url: self.url(&format!("/api/sends/{id}/file/{file_id}")),
            auth: Zeroizing::new(format!("Bearer {}", session.access_token.as_str())),
            file_name,
            refusal: send_file_refusal,
        };
        Ok((send, upload))
    }

    /// Edits one of the person's Sends: its kind and a file Send's file
    /// stay; a password is changed only if the body has one.
    pub fn update_send(
        &self,
        session: &mut Session,
        id: &str,
        body: Value,
    ) -> Result<crate::send::SendData> {
        let id = path_id(id)?;
        let answer = self
            .call(session, "PUT", &format!("/api/sends/{id}"), Some(body))
            .map_err(send_refusal)?;
        send_answer(answer)
    }

    /// Takes a Send's password away.
    pub fn remove_send_password(
        &self,
        session: &mut Session,
        id: &str,
    ) -> Result<crate::send::SendData> {
        let id = path_id(id)?;
        let answer = self
            .call(
                session,
                "PUT",
                &format!("/api/sends/{id}/remove-password"),
                None,
            )
            .map_err(send_refusal)?;
        send_answer(answer)
    }

    /// Deletes one of the person's Sends, and its file if it has one.
    pub fn delete_send(&self, session: &mut Session, id: &str) -> Result<()> {
        let id = path_id(id)?;
        self.call(session, "DELETE", &format!("/api/sends/{id}"), None)
            .map(|_| ())
            .map_err(send_refusal)
    }

    pub fn trash_item(&self, session: &mut Session, id: &str) -> Result<()> {
        self.call(session, "PUT", &format!("/api/ciphers/{id}/delete"), None)
            .map(|_| ())
    }

    /// Moves several items to the trash in one call (upstream's bulk
    /// delete). The server stops at the first it refuses, with the ones it
    /// took before that in the trash already.
    pub fn trash_items(&self, session: &mut Session, ids: &[String]) -> Result<()> {
        self.call(
            session,
            "PUT",
            "/api/ciphers/delete",
            Some(json!({ "ids": ids })),
        )
        .map(|_| ())
    }

    /// Restores several items from the trash in one call (upstream's bulk
    /// restore, `PUT /api/ciphers/restore`). The server stops at the first
    /// it refuses, with the ones it took before that restored already.
    pub fn restore_items(&self, session: &mut Session, ids: &[String]) -> Result<()> {
        self.call(
            session,
            "PUT",
            "/api/ciphers/restore",
            Some(json!({ "ids": ids })),
        )
        .map(|_| ())
    }

    /// Deletes several items from the trash for good in one call
    /// (upstream's bulk delete, `DELETE /api/ciphers`), their attachments
    /// and history with them. The server stops at the first it refuses,
    /// with the ones it took before that gone already.
    pub fn delete_items(&self, session: &mut Session, ids: &[String]) -> Result<()> {
        self.call(
            session,
            "DELETE",
            "/api/ciphers",
            Some(json!({ "ids": ids })),
        )
        .map(|_| ())
    }

    /// Archives several items, or takes them out of the archive, in one
    /// call (upstream's `PUT /api/ciphers/archive` and `/unarchive`, which
    /// its apps use for one item too): the person's own mark, as for one
    /// item, so nothing is encrypted again. The server stops at the first
    /// it refuses, with the ones before it done.
    pub fn archive_items(
        &self,
        session: &mut Session,
        ids: &[String],
        archived: bool,
    ) -> Result<()> {
        let path = if archived {
            "/api/ciphers/archive"
        } else {
            "/api/ciphers/unarchive"
        };
        self.call(session, "PUT", path, Some(json!({ "ids": ids })))
            .map(|_| ())
    }

    /// Puts several items in one of the person's folders, or in none, in
    /// one call (upstream's bulk move): only their own filing of each, so
    /// nothing is encrypted again. The server moves the ones the person
    /// has, and says so if that wasn't all of them.
    pub fn move_items(
        &self,
        session: &mut Session,
        ids: &[String],
        folder_id: Option<&str>,
    ) -> Result<()> {
        self.call(
            session,
            "PUT",
            "/api/ciphers/move",
            Some(json!({ "ids": ids, "folderId": folder_id })),
        )
        .map(|_| ())
    }

    /// Whether this device has finished a sign-in to the account with this
    /// email, so it may ask to sign in with a device (upstream's `GET
    /// /api/devices/knowndevice`, with the email in base64url and this
    /// install's identifier). A server answers the same for an email with no
    /// account as for a device it doesn't know.
    pub fn known_device(&self, email: &str) -> Result<bool> {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
        let (status, body) = self.answer(
            self.agent
                .get(self.url("/api/devices/knowndevice"))
                .header(
                    "X-Request-Email",
                    &URL_SAFE_NO_PAD.encode(normalize_email(email)),
                )
                .header("X-Device-Identifier", &self.device.identifier)
                .config()
                .timeout_global(Some(Duration::from_secs(15)))
                .build()
                .call(),
        )?;
        Ok(Self::checked(status, body)?.as_bool() == Some(true))
    }

    /// Asks to sign in with a device (device_signin.rs; `POST
    /// /api/auth-requests`, type 0, "authenticate and unlock"): the email,
    /// this device's identifier, the request's public key (SubjectPublicKeyInfo
    /// DER, base64), and its access code, with this device's type in
    /// `Device-Type`, which the server keeps and checks when the answer is
    /// read and at the sign-in. The request's id.
    pub fn ask_to_sign_in(
        &self,
        email: &str,
        public_key: &str,
        access_code: &str,
    ) -> Result<String> {
        let (status, body) = self.answer(
            self.agent
                .post(self.url("/api/auth-requests"))
                .header("Device-Type", &self.device.kind.to_string())
                .config()
                .timeout_global(Some(Duration::from_secs(15)))
                .build()
                .send_json(json!({
                    "email": normalize_email(email),
                    "deviceIdentifier": self.device.identifier,
                    "publicKey": public_key,
                    "accessCode": access_code,
                    "type": 0,
                })),
        )?;
        let body = Self::checked(status, body)?;
        let id = body["id"]
            .as_str()
            .ok_or(Error::Malformed("a sign-in request with no id".into()))?;
        Ok(path_id(id)?.to_owned())
    }

    /// The answer to a sign-in request this device made (`GET
    /// /api/auth-requests/<id>/response?code=`, with `Device-Type`): the
    /// server's status and body as they came, for device_signin.rs to read.
    /// The access code goes in the address, as upstream sends it: the
    /// server's own log leaves it out. At most 15 seconds, as it's asked
    /// again soon.
    pub fn sign_in_answer(&self, id: &str, access_code: &str) -> Result<(u16, Value)> {
        // Letters and digits only (device_signin::ACCESS_CODE_ALPHABET):
        // nothing in it needs encoding.
        if !access_code.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(Error::Malformed("an access code that isn't one".into()));
        }
        self.answer(
            self.agent
                .get(self.url(&format!(
                    "/api/auth-requests/{}/response?code={access_code}",
                    path_id(id)?
                )))
                .header("Device-Type", &self.device.kind.to_string())
                .config()
                .timeout_global(Some(Duration::from_secs(15)))
                .build()
                .call(),
        )
    }

    /// Sign-in requests waiting for this account's answer (device_approval.rs),
    /// as the server lists them, and the server's clock (its `Date`), so how
    /// long each has left is by the server's time, not this device's. With
    /// a session's access token, so the app needn't be held while it's asked
    /// (`App::sign_in_requests_call`); at most 10 seconds, as the app asks
    /// again soon.
    pub fn pending_sign_in_requests(&self, access_token: &str) -> Result<(Value, Option<u64>)> {
        let response = self
            .agent
            .get(self.url("/api/auth-requests/pending"))
            .header("Authorization", &format!("Bearer {access_token}"))
            .config()
            .timeout_global(Some(Duration::from_secs(10)))
            .build()
            .call();
        let server_now = response
            .as_ref()
            .ok()
            .and_then(|r| r.headers().get("Date"))
            .and_then(|d| d.to_str().ok())
            .and_then(crate::device_approval::parse_http_date);
        let (status, body) = self.answer(response)?;
        Ok((Self::checked(status, body)?, server_now))
    }

    /// One sign-in request, as the server has it now: whether it's still
    /// waiting, and its public key.
    pub fn sign_in_request(&self, session: &mut Session, id: &str) -> Result<Value> {
        self.call(
            session,
            "GET",
            &format!("/api/auth-requests/{}", path_id(id)?),
            None,
        )
    }

    /// Answers a sign-in request from this device: approved with the user
    /// key wrapped to the request's public key (the hybrid wrap, `pq1.`), or
    /// denied with nothing.
    pub fn answer_sign_in_request(
        &self,
        session: &mut Session,
        id: &str,
        wrapped_user_key: Option<&str>,
    ) -> Result<Value> {
        self.call(
            session,
            "PUT",
            &format!("/api/auth-requests/{}", path_id(id)?),
            Some(json!({
                "deviceIdentifier": self.device.identifier,
                "key": wrapped_user_key,
                "masterPasswordHash": null,
                "requestApproved": wrapped_user_key.is_some(),
            })),
        )
    }

    /// Sign-ins on new devices waiting for this account's approval
    /// (new_device.rs, `GET /api/keykeeper/new-device-checks`), as the
    /// server lists them, never with their numbers. With a session's access
    /// token, as `pending_sign_in_requests`, and at most 10 seconds. A server
    /// without the new-device check (an older one) has none.
    pub fn waiting_new_devices(&self, access_token: &str) -> Result<Value> {
        let response = self
            .agent
            .get(self.url("/api/keykeeper/new-device-checks"))
            .header("Authorization", &format!("Bearer {access_token}"))
            .config()
            .timeout_global(Some(Duration::from_secs(10)))
            .build()
            .call();
        let (status, body) = self.answer(response)?;
        if matches!(status, 404 | 405) {
            return Ok(json!({ "data": [] }));
        }
        Self::checked(status, body)
    }

    /// Approves another device's sign-in with the number typed (`number`,
    /// two digits, checked first), or denies it (None). No key goes with
    /// either: the number, shown only on the new device, is the proof that
    /// the person is at both. A wrong number denies it, at once.
    pub fn answer_new_device(
        &self,
        session: &mut Session,
        id: &str,
        number: Option<&str>,
    ) -> Result<new_device::Answered> {
        let id = path_id(id)?;
        let (path, body) = match number {
            Some(typed) => (
                format!("/api/keykeeper/new-device-checks/{id}/approve"),
                json!({ "number": new_device::typed_number(typed)? }),
            ),
            None => (
                format!("/api/keykeeper/new-device-checks/{id}/deny"),
                json!({}),
            ),
        };
        let (status, body) = self.call_answered(session, "POST", &path, Some(body))?;
        if status == 404 {
            return Err(Error::Refused(
                "that sign-in has ended, or was answered on another device",
            ));
        }
        Self::checked(status, body).map(|body| new_device::Answered::read(&body))
    }

    /// For tests and setup: any call, signed in.
    #[doc(hidden)]
    pub fn raw(
        &self,
        session: &mut Session,
        method: &str,
        path: &str,
        body: Option<Value>,
    ) -> Result<Value> {
        self.call(session, method, path, body)
    }

    /// Makes the account on the server (docs/core.md, "Making an account"),
    /// as upstream's apps do: asks for a token for the email, then sends the
    /// account with it. A server that emails the token instead (it checks
    /// the address) is refused here: the person finishes from that email.
    /// A server that takes no new accounts, or none for this address,
    /// refuses the first step and says which (`NoNewAccounts`).
    pub fn register(&self, account: &crate::signup::NewAccount) -> Result<()> {
        let (status, body) = self.answer(
            self.agent
                .post(self.url("/identity/accounts/register/send-verification-email"))
                .send_json(json!({
                    "email": account.email,
                    "name": account.name,
                    "receiveMarketingEmails": false,
                })),
        )?;
        if status == 400 {
            if let Some(why) = no_new_accounts(&body) {
                return Err(Error::NoNewAccounts(why));
            }
        }
        let token = if account.choice.is_some() {
            recovery_answer(status, body, &[])?
        } else {
            Self::checked(status, body)?
        };
        // A token is a JWT: three base64url parts. Anything else (a web page
        // at a wrong address, say) isn't one, and nothing more is sent.
        let jwt = |t: &str| {
            let parts: Vec<&str> = t.split('.').collect();
            parts.len() == 3
                && parts.iter().all(|p| {
                    !p.is_empty()
                        && p.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                })
        };
        let token = Zeroizing::new(match token {
            Value::String(text) => text,
            _ => String::new(),
        });
        if token.is_empty() {
            return Err(Error::Refused(
                "this server finishes new accounts by email, so open the link it sent, then sign in here",
            ));
        }
        if !jwt(&token) {
            return Err(Error::Malformed(
                "not a token where the server should give one (is the address right?)".into(),
            ));
        }
        let data = encoded(account.finish_body(&token));
        self.answer(
            self.agent
                .post(self.url("/identity/accounts/register/finish"))
                .header("Content-Type", "application/json")
                .send(data.as_str()),
        )
        .and_then(|(status, body)| {
            if account.choice.is_some() {
                recovery_answer(status, body, &[&token, &account.login_hash])
            } else {
                Self::checked(status, body)
            }
        })
        // Sent, but no answer, or none that can be read: it may be there.
        .map_err(|e| match e {
            Error::Network { .. } | Error::TooBig { .. } => Error::AccountMade {
                sure: false,
                why: Box::new(e),
            },
            e => e,
        })?;
        Ok(())
    }

    /// For tests and setup: an unauthenticated POST.
    #[doc(hidden)]
    pub fn raw_post(&self, path: &str, body: Value) -> Result<Value> {
        let (status, body) = self.answer(self.agent.post(self.url(path)).send_json(body))?;
        Self::checked(status, body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a_token(access: &str) -> Result<Refreshed> {
        Ok(Refreshed {
            access_token: Zeroizing::new(access.into()),
            refresh_token: None,
            expires_at: 1,
        })
    }

    fn late() -> Error {
        Error::Network {
            host: "vault.example.test".into(),
            why: crate::error::Unreached::TimedOut,
        }
    }

    #[test]
    fn a_refresh_asked_for_while_one_is_on_its_way_waits_and_takes_what_it_got() {
        let one = Arc::new(OneRefresh::default());
        let (started, first) = std::sync::mpsc::channel();
        let made = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (first_one, first_made) = (one.clone(), made.clone());
        let ahead = std::thread::spawn(move || {
            first_one.run("refresh-1", REFRESH_WAIT, late, || {
                first_made.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                started.send(()).unwrap();
                std::thread::sleep(Duration::from_millis(300));
                a_token("access-1")
            })
        });
        first.recv().unwrap();
        let second = one.run("refresh-1", REFRESH_WAIT, late, || {
            made.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            a_token("access-2")
        });
        assert_eq!(*second.unwrap().access_token, "access-1");
        assert_eq!(*ahead.join().unwrap().unwrap().access_token, "access-1");
        assert_eq!(made.load(std::sync::atomic::Ordering::SeqCst), 1);
        // Nothing of it is kept once the one that waited has it.
        assert!(one.state.lock().unwrap().last.is_none());
        one.run("refresh-1", REFRESH_WAIT, late, || a_token("access-3"))
            .unwrap();
        assert!(one.state.lock().unwrap().last.is_none());
    }

    #[test]
    fn a_refresh_waits_for_one_on_its_way_only_as_long_as_its_limit() {
        let one = Arc::new(OneRefresh::default());
        let (started, first) = std::sync::mpsc::channel();
        let first_one = one.clone();
        let ahead = std::thread::spawn(move || {
            first_one.run("refresh-1", REFRESH_WAIT, late, || {
                started.send(()).unwrap();
                std::thread::sleep(Duration::from_secs(3));
                a_token("access-1")
            })
        });
        first.recv().unwrap();
        let asked = Instant::now();
        let waited = one.run("refresh-1", Duration::from_millis(200), late, || {
            panic!("not while the other is on its way")
        });
        assert!(waited.is_err_and(|e| e.offline()));
        assert!(
            asked.elapsed() < Duration::from_secs(2),
            "{:?}",
            asked.elapsed()
        );
        ahead.join().unwrap().unwrap();
    }

    #[test]
    fn a_refresh_that_fails_or_panics_always_lets_the_next_one_go() {
        let one = OneRefresh::default();
        let failed = one.run("refresh-1", REFRESH_WAIT, late, || Err(late()));
        assert!(failed.is_err());
        let asked = Instant::now();
        let next = one.run("refresh-1", REFRESH_WAIT, late, || a_token("access-2"));
        assert_eq!(*next.unwrap().access_token, "access-2");
        assert!(asked.elapsed() < Duration::from_secs(1));

        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            one.run("refresh-1", REFRESH_WAIT, late, || panic!("in the middle"))
        }));
        assert!(panicked.is_err());
        let asked = Instant::now();
        let after = one.run("refresh-1", REFRESH_WAIT, late, || a_token("access-3"));
        assert_eq!(*after.unwrap().access_token, "access-3");
        assert!(asked.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn the_servers_refusals_of_a_send_are_said_in_plain_words() {
        let said = |message: &str| send_refusal(Error::Server(message.into())).to_string();
        assert_eq!(
            said("Due to an Enterprise Policy, you are only able to delete an existing Send."),
            "An organization you're in doesn't let you make or edit Sends. You can still delete them."
        );
        assert!(said("Due to an Enterprise Policy, you are not allowed to hide your email address from recipients when creating or editing a Send.")
            .starts_with("An organization you're in doesn't let Sends hide your email."));
        assert_eq!(
            said("You cannot have a Send with a deletion date that far into the future. Adjust the Deletion Date to a value less than 31 days from now and try again."),
            "A Send is deleted within 31 days at the most. Choose an earlier deletion date."
        );
        assert_eq!(
            said("Send not found"),
            "That Send isn't here anymore. Sync to see what's there now."
        );
        // Anything else stays as the server put it.
        assert_eq!(
            send_refusal(Error::Server("Something new".into())),
            Error::Server("Something new".into())
        );
        assert_eq!(send_refusal(Error::Status(500)), Error::Status(500));
    }

    /// A server on this computer that answers each request with the next
    /// of `answers`, and says which paths were asked for.
    fn answering(answers: Vec<Vec<u8>>) -> (String, std::thread::JoinHandle<Vec<String>>) {
        let (url, served) = answering_with_bodies(answers);
        let paths = std::thread::spawn(move || {
            served
                .join()
                .unwrap()
                .into_iter()
                .map(|(path, _)| path)
                .collect()
        });
        (url, paths)
    }

    /// `answering`, saying what each request sent too (its body).
    fn answering_with_bodies(
        answers: Vec<Vec<u8>>,
    ) -> (String, std::thread::JoinHandle<Vec<(String, String)>>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let served = std::thread::spawn(move || {
            let mut asked = Vec::new();
            for answer in answers {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut request = Vec::new();
                let mut byte = [0u8; 1];
                while !request.ends_with(b"\r\n\r\n") && stream.read(&mut byte).unwrap_or(0) == 1 {
                    request.push(byte[0]);
                }
                let line = String::from_utf8_lossy(&request);
                let path = line.split(' ').nth(1).unwrap_or_default().to_owned();
                // A request's body (a sign-in's form) is read before the
                // answer, so the connection never closes while it's sent.
                let length = line
                    .lines()
                    .find_map(|h| {
                        let (name, value) = h.split_once(':')?;
                        name.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse::<usize>().ok())?
                    })
                    .unwrap_or(0);
                let mut body = vec![0u8; length];
                let _ = stream.read_exact(&mut body);
                asked.push((path, String::from_utf8_lossy(&body).into_owned()));
                let _ = stream.write_all(&answer);
            }
            asked
        });
        (url, served)
    }

    fn answer(status: &str, headers: &str, body: &[u8]) -> Vec<u8> {
        let mut answer = format!(
            "HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        answer.extend_from_slice(body);
        answer
    }

    fn png(side: u32) -> Vec<u8> {
        let mut png = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR".to_vec();
        png.extend_from_slice(&side.to_be_bytes());
        png.extend_from_slice(&side.to_be_bytes());
        png.extend_from_slice(&[8, 6, 0, 0, 0]);
        png
    }

    /// What the server says when a rule requires two-step login that isn't
    /// set up: a setup session, not a sign-in.
    const SET_UP_FIRST: &[u8] = br#"{"error":"invalid_grant","error_description":"Acme Dental requires two-step login.","KeykeeperTwoStepSetup":"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_abcde","KeykeeperTwoStepRequiredBy":["Acme Dental"],"ErrorModel":{"Message":"Acme Dental requires two-step login.","Object":"error"}}"#;

    fn test_prelogin() -> crate::kdf::Prelogin {
        crate::kdf::Prelogin {
            kdf: 0,
            kdf_iterations: 600_000,
            kdf_memory: None,
            kdf_parallelism: None,
        }
    }

    #[test]
    fn require_single_sign_on_hands_its_identifier_to_single_sign_on() {
        let json = "Content-Type: application/json\r\n";
        // As the server answers a password that checked out
        // (passbundle-server, password_login).
        let required = br#"{"error":"invalid_grant","error_description":"Your organization requires you to sign in with single sign-on.","SsoOrganizationIdentifier":"acme-dental","ErrorModel":{"Message":"Your organization requires you to sign in with single sign-on.","Object":"error"}}"#;
        let (url, _) = answering(vec![answer("400 Bad Request", json, required)]);
        let server = Server::new(&url, Device::this_one("")).unwrap();
        assert_eq!(
            server
                .sign_in_with(&test_prelogin(), "ana@acme.test", "correct horse battery")
                .err(),
            Some(Error::UseSso {
                identifier: "acme-dental".into()
            })
        );
        // Not linked yet: a linking session, which only the web vault uses.
        let link_first = br#"{"error":"invalid_grant","error_description":"Your organization requires single sign-on. Link your Microsoft account to continue.","SsoOrganizationIdentifier":"acme-dental","KeykeeperSsoLinkSession":"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_abcde","ErrorModel":{"Message":"x","Object":"error"}}"#;
        let (url, _) = answering(vec![answer("400 Bad Request", json, link_first)]);
        let server = Server::new(&url, Device::this_one("")).unwrap();
        let refused = server
            .sign_in_with(&test_prelogin(), "ana@acme.test", "correct horse battery")
            .err();
        assert_eq!(
            refused,
            Some(Error::LinkSsoFirst {
                web_vault: url.clone()
            })
        );
        assert!(refused
            .unwrap()
            .to_string()
            .contains(&format!("the web vault at {url} with your master password")));
        // An identifier that isn't one is said as the server put it.
        let odd = br#"{"error":"invalid_grant","error_description":"Your organization requires you to sign in with single sign-on.","SsoOrganizationIdentifier":"a b"}"#;
        let (url, _) = answering(vec![answer("400 Bad Request", json, odd)]);
        let server = Server::new(&url, Device::this_one("")).unwrap();
        assert_eq!(
            server
                .sign_in_with(&test_prelogin(), "ana@acme.test", "correct horse battery")
                .err(),
            Some(Error::Server(
                "Your organization requires you to sign in with single sign-on.".into()
            ))
        );
    }

    /// Someone whose organization recovered their account, in an app that
    /// doesn't ask for a new master password (passbundle-server,
    /// keykeeper_given_password::check_sign_in): the server's own sentence,
    /// with where to go, never a wrong password or code.
    #[test]
    fn a_master_password_they_were_given_sends_them_to_the_web_vault() {
        let json = "Content-Type: application/json\r\n";
        let said = "Your organization gave you a new master password, so choose your own first. Open https://vault.example.test in a browser, sign in with the one you were given, and choose your own there. Then sign in here with your own.";
        let given = serde_json::json!({
            "error": "invalid_grant",
            "error_description": said,
            "KeykeeperChoosePassword": true,
            "ErrorModel": { "Message": said, "Object": "error" },
        })
        .to_string();
        let (url, _) = answering(vec![answer("400 Bad Request", json, given.as_bytes())]);
        let server = Server::new(&url, Device::this_one("")).unwrap();
        let refused = server
            .sign_in_with(&test_prelogin(), "ana@acme.test", "correct horse battery")
            .err();
        assert_eq!(refused, Some(Error::Server(said.into())));
        assert_eq!(
            refused.unwrap().to_string(),
            format!("Your server said: {said}")
        );
    }

    #[test]
    fn a_single_sign_ons_answer_is_held_to_the_kdf_bounds() {
        let json = "Content-Type: application/json\r\n";
        let weak = br#"{"access_token":"a","expires_in":3600,"refresh_token":"r","Key":"2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","UserDecryptionOptions":{"HasMasterPassword":true,"MasterPasswordUnlock":{"Kdf":{"KdfType":0,"Iterations":5000},"Salt":"ana@acme.test"}}}"#;
        let (url, served) = answering_with_bodies(vec![answer("200 OK", json, weak)]);
        let server = Server::new(&url, Device::this_one("")).unwrap();
        let redeem = crate::sso::Started::on_a_phone("acme").redeem(Zeroizing::new("c".into()));
        let mut pending = server.sso_sign_in("ana@acme.test", redeem, None);
        assert!(pending.is_sso());
        assert!(matches!(
            server.send_sign_in(&mut pending, None, None),
            Err(Error::WeakKdf(_))
        ));
        let (path, body) = served.join().unwrap().remove(0);
        assert_eq!(path, "/identity/connect/token");
        assert!(body.contains("grant_type=authorization_code"));
        assert!(body.contains("redirect_uri=com.passbundle.app%3A%2Fsso"));
        assert!(!body.contains("password="));
    }

    #[test]
    fn a_role_that_needs_two_step_login_is_sent_to_the_web_vault() {
        let json = "Content-Type: application/json\r\n";
        let (url, served) = answering(vec![answer("400 Bad Request", json, SET_UP_FIRST)]);
        let server = Server::new(&url, Device::this_one("")).unwrap();
        let refused = server
            .sign_in_with(&test_prelogin(), "ana@acme.test", "correct horse battery")
            .err();
        assert_eq!(
            refused,
            Some(Error::SetUpTwoStepFirst {
                required_by: vec!["Acme Dental".into()],
                web_vault: url.clone(),
            })
        );
        assert_eq!(served.join().unwrap(), ["/identity/connect/token"]);

        // After an email code that checked out, the same: never a wrong code.
        let asked = br#"{"error":"invalid_grant","TwoFactorProviders":["1"],"TwoFactorProviders2":{"1":null}}"#;
        let (url, _) = answering(vec![
            answer("400 Bad Request", json, asked),
            answer("400 Bad Request", json, SET_UP_FIRST),
        ]);
        let server = Server::new(&url, Device::this_one("")).unwrap();
        let SignIn::NeedsTwoFactor(mut pending) = server
            .sign_in_with(&test_prelogin(), "ana@acme.test", "correct horse battery")
            .unwrap()
        else {
            panic!("an email code should be asked for");
        };
        let code = TwoFactor {
            provider: 1,
            code: "123456".into(),
            remember: false,
        };
        let refused = server.finish_sign_in(&mut pending, &code).err();
        assert_eq!(
            refused,
            Some(Error::SetUpTwoStepFirst {
                required_by: vec!["Acme Dental".into()],
                web_vault: url,
            })
        );
    }

    #[test]
    fn the_message_says_who_requires_it_and_where_to_set_it_up() {
        let message = |names: &[&str]| {
            Error::SetUpTwoStepFirst {
                required_by: names.iter().map(|n| (*n).to_owned()).collect(),
                web_vault: "https://vault.example.test".into(),
            }
            .to_string()
        };
        assert_eq!(
            message(&["Acme Dental"]),
            "Acme Dental requires two-step login. Set it up in the web vault at https://vault.example.test (an authenticator app, a security key or passkey, or Duo), then sign in here again."
        );
        assert!(message(&["Acme Dental", "Contoso IT"]).starts_with(
            "Acme Dental and Contoso IT require two-step login. Set it up in the web vault"
        ));
        assert!(message(&["Acme Dental", "Contoso IT", "Fabrikam"]).starts_with(
            "Acme Dental, Contoso IT, and Fabrikam require two-step login. Set it up in the web vault"
        ));
        assert!(message(&[])
            .starts_with("Your organization requires two-step login. Set it up in the web vault"));
        // Other refusals keep the server's words.
        assert_eq!(
            setup_two_step_first(&json!({ "message": "Username or password is incorrect." })),
            None
        );
    }

    #[test]
    fn a_change_password_page_from_the_server_is_only_ever_on_the_sites_own_host() {
        let json = "Content-Type: application/json\r\n";
        let (url, asked) = answering(vec![
            answer(
                "200 OK",
                json,
                br#"{"uri":"https://shop.example.test/.well-known/change-password"}"#,
            ),
            // Another site's page is never opened for this one.
            answer(
                "200 OK",
                json,
                br#"{"uri":"https://evil.example.test/.well-known/change-password"}"#,
            ),
            answer("200 OK", json, br#"{"uri":null}"#),
            answer("404 Not Found", json, b"{}"),
        ]);
        let server = Server::new(&url, Device::this_one("")).unwrap();
        let ask =
            || server.change_password_uri("https://shop.example.test/sign-in", "shop.example.test");
        assert_eq!(
            ask().unwrap().as_deref(),
            Some("https://shop.example.test/.well-known/change-password")
        );
        assert_eq!(ask().unwrap(), None);
        assert_eq!(ask().unwrap(), None);
        assert_eq!(ask().unwrap(), None);
        let asked = asked.join().unwrap();
        assert_eq!(
            asked[0],
            "/icons/change-password-uri?uri=https%3A%2F%2Fshop.example.test%2Fsign-in"
        );
    }

    #[test]
    fn an_icon_is_the_servers_own_and_icon_sized() {
        // A redirect, even to the same server, is no icon, and isn't
        // followed: the next request is the next host's.
        let small = png(32);
        let (url, served) = answering(vec![
            answer(
                "302 Found",
                "Location: /icons/elsewhere.example/icon.png\r\n",
                b"",
            ),
            answer("200 OK", "Content-Type: image/png\r\n", &small),
        ]);
        let server = Server::new(&url, Device::this_one("")).unwrap();
        assert_eq!(server.icon("shop.example").unwrap(), None);
        assert_eq!(server.icon("next.example").unwrap(), Some(small.clone()));
        assert_eq!(
            served.join().unwrap(),
            [
                "/icons/shop.example/icon.png",
                "/icons/next.example/icon.png"
            ]
        );

        // A picture far larger than an icon (a small file that would take
        // 576 MB to draw) is none.
        let (url, _) = answering(vec![answer(
            "200 OK",
            "Content-Type: image/png\r\n",
            &png(12000),
        )]);
        let server = Server::new(&url, Device::this_one("")).unwrap();
        assert_eq!(server.icon("big.example").unwrap(), None);
    }

    #[test]
    fn an_address_that_isnt_a_passbundle_server_says_so_and_never_quotes_it() {
        let page = b"<!DOCTYPE html><html><body>Welcome to nginx!</body></html>";
        let html = || answer("200 OK", "Content-Type: text/html\r\n", page);
        let json = "Content-Type: application/json\r\n";
        let not_a_server = |url: &str| Error::NotAServer(url.trim_start_matches("http://").into());

        // Signing in asks for the KDF settings first: a web page there, or
        // a page that isn't, is no PassBundle server.
        for (status, body) in [
            ("200 OK", &page[..]),
            ("404 Not Found", b"Not Found"),
            ("405 Method Not Allowed", b""),
        ] {
            let (url, served) =
                answering(vec![answer(status, "Content-Type: text/html\r\n", body)]);
            let server = Server::new(&url, Device::this_one("")).unwrap();
            let refused = server.prelogin("ana@example.test").unwrap_err();
            assert_eq!(refused, not_a_server(&url), "{status}");
            assert!(refused.about_the_server());
            assert!(!refused.to_string().contains("nginx"), "{refused}");
            assert!(!refused.to_string().contains("DOCTYPE"), "{refused}");
            assert_eq!(served.join().unwrap(), ["/identity/accounts/prelogin"]);
        }

        // Checking a server: its configuration, with its version, before
        // anything is sent to it.
        let config = br#"{"version":"2026.6.0","server":{"name":"PassBundle"}}"#;
        let (url, served) = answering(vec![answer("200 OK", json, config), html()]);
        let server = Server::new(&url, Device::this_one("")).unwrap();
        assert_eq!(server.check(), Ok(()));
        assert_eq!(server.check(), Err(not_a_server(&url)));
        assert_eq!(served.join().unwrap(), ["/api/config", "/api/config"]);

        // A server's own trouble says so, with what to do.
        let (url, _) = answering(vec![answer("503 Service Unavailable", "", b"")]);
        let server = Server::new(&url, Device::this_one("")).unwrap();
        assert_eq!(server.check(), Err(Error::Status(503)));

        // Nothing listening there: it couldn't connect, and it says where.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let closed = format!("http://{}", listener.local_addr().unwrap());
        drop(listener);
        let server = Server::new(&closed, Device::this_one("")).unwrap();
        let refused = server.check().unwrap_err();
        assert_eq!(
            refused,
            Error::Network {
                host: closed.trim_start_matches("http://").into(),
                why: crate::error::Unreached::NoAnswer,
            }
        );
        assert!(refused.about_the_server() && refused.offline());
    }

    #[test]
    fn a_server_says_whether_it_takes_new_accounts_with_its_configuration() {
        let config = |text: &str| serde_json::from_str::<Value>(text).unwrap();
        // It says it takes none.
        assert_eq!(
            takes_new_accounts(&config(
                r#"{"version":"2026.6.0","settings":{"disableUserRegistration":true}}"#
            )),
            Some(false)
        );
        // It says it takes them.
        assert_eq!(
            takes_new_accounts(&config(
                r#"{"version":"2026.6.0","settings":{"disableUserRegistration":false}}"#
            )),
            Some(true)
        );
        // An older server's answer, without its settings, or without that
        // one: it doesn't say.
        for older in [
            r#"{"version":"2026.6.0","server":{"name":"PassBundle"}}"#,
            r#"{"version":"2026.6.0","settings":{}}"#,
            r#"{"version":"2026.6.0","settings":null}"#,
        ] {
            assert_eq!(takes_new_accounts(&config(older)), None, "{older}");
        }
        // Something else where yes or no should be says nothing either.
        for wrong in [
            r#"{"settings":{"disableUserRegistration":"true"}}"#,
            r#"{"settings":{"disableUserRegistration":1}}"#,
            r#"{"settings":{"disableUserRegistration":null}}"#,
            r#"{"settings":{"disableUserRegistration":{"closed":true}}}"#,
            r#"{"settings":[true]}"#,
            r#"{"settings":"disableUserRegistration"}"#,
            r#"{"disableUserRegistration":true}"#,
            r#""closed""#,
            "null",
        ] {
            assert_eq!(takes_new_accounts(&config(wrong)), None, "{wrong}");
        }

        // Checking a server asks once, and the one answer says both: a
        // server that takes no new accounts is a PassBundle server all the
        // same.
        let json = "Content-Type: application/json\r\n";
        let closed = br#"{"version":"2026.6.0","settings":{"disableUserRegistration":true}}"#;
        let open = br#"{"version":"2026.6.0","settings":{"disableUserRegistration":false}}"#;
        let older = br#"{"version":"2026.6.0"}"#;
        let (url, served) = answering(vec![
            answer("200 OK", json, closed),
            answer("200 OK", json, closed),
            answer("200 OK", json, open),
            answer("200 OK", json, older),
            answer(
                "200 OK",
                json,
                br#"{"settings":{"disableUserRegistration":true}}"#,
            ),
            answer("503 Service Unavailable", "", b""),
        ]);
        let server = Server::new(&url, Device::this_one("")).unwrap();
        assert_eq!(server.takes_new_accounts(), Ok(Some(false)));
        assert_eq!(server.check(), Ok(()));
        assert_eq!(server.takes_new_accounts(), Ok(Some(true)));
        assert_eq!(server.takes_new_accounts(), Ok(None));
        // No version: not a PassBundle server, whatever else it says.
        assert_eq!(
            server.takes_new_accounts(),
            Err(Error::NotAServer(url.trim_start_matches("http://").into()))
        );
        assert_eq!(server.takes_new_accounts(), Err(Error::Status(503)));
        assert_eq!(served.join().unwrap(), ["/api/config"; 6]);
    }

    /// A new account as the first step sends it: its email, and no name.
    /// Nothing else of it leaves before the server gives a token.
    fn new_account(email: &str) -> crate::signup::NewAccount {
        let key = SymmetricKey::generate();
        crate::signup::NewAccount {
            choice: None,
            email: email.into(),
            name: None,
            login_hash: Zeroizing::new("not sent at the first step".into()),
            kdf: crate::signup::KDF,
            user_key: key.encrypt(b"user key"),
            public_key: Vec::new(),
            private_key: key.encrypt(b"private key"),
            hybrid_public_key: String::new(),
            hybrid_private_key: key.encrypt(b"hybrid private form"),
        }
    }

    /// The server's refusal of a new account's first step, as it sends it
    /// (passbundle-server, `new_account_refused`), with `code` beside the
    /// message when there is one.
    fn refusal(message: &str, code: Option<Value>) -> Vec<u8> {
        let mut body = json!({
            "message": message,
            "error": "",
            "error_description": "",
            "validationErrors": { "": [message] },
            "errorModel": { "message": message, "object": "error" },
            "exceptionMessage": null,
            "exceptionStackTrace": null,
            "innerExceptionMessage": null,
            "object": "error",
        });
        if let Some(code) = code {
            body["keykeeperNewAccounts"] = code;
        }
        answer(
            "400 Bad Request",
            "Content-Type: application/json\r\n",
            body.to_string().as_bytes(),
        )
    }

    #[test]
    fn a_refused_new_account_says_why_when_the_server_does() {
        let body = |text: &str| serde_json::from_str::<Value>(text).unwrap();
        assert_eq!(
            no_new_accounts(&body(r#"{"keykeeperNewAccounts":"closed"}"#)),
            Some(NoNewAccounts::Closed)
        );
        assert_eq!(
            no_new_accounts(&body(r#"{"keykeeperNewAccounts":"address"}"#)),
            Some(NoNewAccounts::Address)
        );
        // An older server's refusal has no reason; one this app doesn't
        // know, or something that isn't a reason, is none either.
        for none in [
            r#"{"message":"Registration not allowed or user already exists"}"#,
            r#"{"keykeeperNewAccounts":"later"}"#,
            r#"{"keykeeperNewAccounts":"Closed"}"#,
            r#"{"keykeeperNewAccounts":""}"#,
            r#"{"keykeeperNewAccounts":true}"#,
            r#"{"keykeeperNewAccounts":1}"#,
            r#"{"keykeeperNewAccounts":null}"#,
            r#"{"keykeeperNewAccounts":["closed"]}"#,
            r#"{"keykeeperNewAccounts":{"reason":"closed"}}"#,
            r#"{"errorModel":{"keykeeperNewAccounts":"closed"}}"#,
            r#""closed""#,
            "null",
        ] {
            assert_eq!(no_new_accounts(&body(none)), None, "{none}");
        }

        // Making an account: the first step's refusal says which, and
        // nothing more is sent.
        let account = new_account("ana@example.test");
        for (code, why, words) in [
            (
                "closed",
                NoNewAccounts::Closed,
                "This server isn't taking new accounts.",
            ),
            (
                "address",
                NoNewAccounts::Address,
                "New accounts aren't open for that address.",
            ),
        ] {
            let (url, served) = answering(vec![refusal(words, Some(json!(code)))]);
            let server = Server::new(&url, Device::this_one("")).unwrap();
            let refused = server.register(&account).unwrap_err();
            assert_eq!(refused, Error::NoNewAccounts(why));
            assert_eq!(refused.to_string(), words);
            assert!(!refused.about_the_server() && !refused.offline());
            assert_eq!(
                served.join().unwrap(),
                ["/identity/accounts/register/send-verification-email"]
            );
        }

        // An older server's refusal, a reason this app doesn't know, and
        // one of the wrong kind are said as before: in the server's words.
        for code in [None, Some(json!("later")), Some(json!(true))] {
            let (url, served) = answering(vec![refusal(
                "Registration not allowed or user already exists",
                code.clone(),
            )]);
            let server = Server::new(&url, Device::this_one("")).unwrap();
            assert_eq!(
                server.register(&account),
                Err(Error::Server(
                    "Registration not allowed or user already exists".into()
                )),
                "{code:?}"
            );
            assert_eq!(served.join().unwrap().len(), 1);
        }

        // Only a refusal carries a reason: an answer that isn't one (the
        // server's own trouble) is read as it was.
        let (url, _) = answering(vec![answer(
            "500 Internal Server Error",
            "Content-Type: application/json\r\n",
            br#"{"keykeeperNewAccounts":"closed"}"#,
        )]);
        let server = Server::new(&url, Device::this_one("")).unwrap();
        assert_eq!(server.register(&account), Err(Error::Status(500)));
    }

    #[test]
    fn an_address_that_cant_be_used_says_why() {
        let bad = |url: &str| Server::new(url, Device::this_one("")).err();
        assert_eq!(bad(""), Some(Error::BadAddress(BadAddress::Empty)));
        assert_eq!(bad("   "), Some(Error::BadAddress(BadAddress::Empty)));
        assert_eq!(
            bad("http://vault.example.test"),
            Some(Error::BadAddress(BadAddress::NotHttps))
        );
        assert_eq!(
            bad("vault.example.test"),
            Some(Error::BadAddress(BadAddress::NotHttps))
        );
        assert_eq!(
            bad("ftp://vault.example.test"),
            Some(Error::BadAddress(BadAddress::NotAnAddress))
        );
        assert_eq!(
            bad("https://"),
            Some(Error::BadAddress(BadAddress::NotAnAddress))
        );
        assert_eq!(
            bad("https://vault example"),
            Some(Error::BadAddress(BadAddress::NotAnAddress))
        );
        assert!(bad("https://vault.example.test").is_none());
        assert!(Error::BadAddress(BadAddress::NotHttps).about_the_server());
    }

    #[test]
    fn an_access_token_says_whether_its_session_began_from_an_approval() {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
        let token = |claims: Value| {
            format!(
                "eyJhbGciOiJSUzI1NiJ9.{}.c2lnbmF0dXJl",
                URL_SAFE_NO_PAD.encode(claims.to_string())
            )
        };
        let mut session = a_session();
        session.access_token = Zeroizing::new(token(json!({ "keykeeper_signin": "authrequest" })));
        assert!(session.from_approval());
        for other in [
            token(json!({ "keykeeper_signin": "password" })),
            token(json!({ "keykeeper_signin": "sso" })),
            // A server that doesn't say, a token that isn't a JWT, and the
            // empty token a session has before its first refresh.
            token(json!({ "sub": "u" })),
            "not-a-jwt".to_owned(),
            "a.%%%.b".to_owned(),
            String::new(),
        ] {
            session.access_token = Zeroizing::new(other.clone());
            assert!(!session.from_approval(), "{other}");
        }
        assert_eq!(
            signed_in_with(&token(json!({ "keykeeper_signin": "password" }))).as_deref(),
            Some("password")
        );
    }

    #[test]
    fn an_answer_is_read_only_with_an_access_code_that_needs_no_encoding() {
        let server = Server::new("http://127.0.0.1:9", Device::this_one("d")).unwrap();
        for code in ["abc#def", "abc/def", "abc%20", "abc def", "abc&code=x"] {
            assert!(
                matches!(
                    server.sign_in_answer("6f1c2b0e-0000-4000-8000-000000000001", code),
                    Err(Error::Malformed(_))
                ),
                "{code}"
            );
        }
        assert!(matches!(
            server.sign_in_answer("../../api/sync", "abc"),
            Err(Error::Malformed(_))
        ));
    }

    #[test]
    fn a_wrong_email_and_a_wrong_password_are_said_the_same() {
        // The server's answer for both: it doesn't say which, and nor does
        // the core, so nobody learns which emails have accounts.
        let wrong = br#"{"error":"invalid_grant","error_description":"Username or password is incorrect. Try again","ErrorModel":{"Message":"Username or password is incorrect. Try again","Object":"error"}}"#;
        let json = "Content-Type: application/json\r\n";
        let (url, _) = answering(vec![
            answer("400 Bad Request", json, wrong),
            answer("400 Bad Request", json, wrong),
            answer("400 Bad Request", json, b"{}"),
        ]);
        let server = Server::new(&url, Device::this_one("")).unwrap();
        let said = |email: &str| {
            server
                .sign_in_with(&test_prelogin(), email, "not the password")
                .err()
        };
        let no_account = said("nobody@example.test");
        let wrong_password = said("ana@example.test");
        let no_words = said("ana@example.test");
        assert_eq!(no_account, Some(Error::WrongSignIn));
        assert_eq!(wrong_password, no_account);
        assert_eq!(no_words, no_account);
        assert_eq!(
            Error::WrongSignIn.to_string(),
            "That email or master password isn't right."
        );
        assert!(!Error::WrongSignIn.about_the_server());
    }

    const PASSWORD: &str = "correct horse battery";
    const CHECK_TOKEN: &str = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_abcde";
    const JSON: &str = "Content-Type: application/json\r\n";

    /// The server holding a sign-in for the new-device check, with how it
    /// stands (`status`, `email`), as passbundle-server answers.
    fn held_answer(status: &str, email: &str) -> Vec<u8> {
        let body = json!({
            "error": "invalid_grant",
            "error_description": "new device verification required",
            "ErrorModel": { "Message": "new device verification required", "Object": "error" },
            "KeykeeperNewDeviceCheck": {
                "id": "5f0c6f1e-6f3b-4a43-9a52-0d3f1c2b7e11",
                "token": CHECK_TOKEN,
                "number": "47",
                "status": status,
                "deniedWhy": null,
                "expiresAt": "2026-11-08T12:10:00.000000Z",
                "approvers": email != "now",
                "email": email,
                "emailAfter": null,
                "codeSent": false,
                "object": "keykeeperNewDeviceCheck",
            },
        });
        answer("400 Bad Request", JSON, body.to_string().as_bytes())
    }

    /// How a check stands, as the status and email calls answer.
    fn state_answer(status: &str, email: &str, code_sent: bool) -> Vec<u8> {
        let body = json!({
            "id": "5f0c6f1e-6f3b-4a43-9a52-0d3f1c2b7e11",
            "number": "47",
            "status": status,
            "deniedWhy": if status == "denied" { json!("number") } else { Value::Null },
            "expiresAt": "2026-11-08T12:10:00.000000Z",
            "approvers": email != "now",
            "email": email,
            "emailAfter": null,
            "codeSent": code_sent,
            "emailTo": if code_sent { json!("a***@example.test") } else { Value::Null },
            "object": "keykeeperNewDeviceCheck",
        });
        answer("200 OK", JSON, body.to_string().as_bytes())
    }

    /// A sign-in that went through for `email` with `PASSWORD`: its user key
    /// sealed with the stretched master key, as the server keeps it, and
    /// the device token the server gives with it, if any.
    fn signed_in_answer(email: &str, device_token: Option<&str>) -> Vec<u8> {
        let kdf = Kdf::from_prelogin(&test_prelogin()).unwrap();
        let master = MasterKey::derive(PASSWORD, email, &kdf).unwrap();
        let key = master
            .stretch()
            .encrypt(&SymmetricKey::generate().to_bytes())
            .to_string();
        let mut body = json!({
            "access_token": "access",
            "refresh_token": "refresh",
            "expires_in": 3600,
            "Key": key,
        });
        if let Some(token) = device_token {
            body["TwoFactorToken"] = json!(token);
        }
        answer("200 OK", JSON, body.to_string().as_bytes())
    }

    /// A sign-in's form, field by field.
    fn form(body: &str) -> std::collections::HashMap<String, String> {
        let decode = |text: &str| {
            let bytes = text.replace('+', " ").into_bytes();
            let mut out = Vec::new();
            let mut i = 0;
            while i < bytes.len() {
                if bytes[i] == b'%' && i + 2 < bytes.len() {
                    let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap();
                    out.push(u8::from_str_radix(hex, 16).unwrap());
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
            String::from_utf8(out).unwrap()
        };
        body.split('&')
            .filter_map(|pair| pair.split_once('='))
            .map(|(k, v)| (decode(k), decode(v)))
            .collect()
    }

    #[test]
    fn a_new_device_waits_then_finishes_with_its_token_and_gets_a_device_token() {
        let email = "ana@example.test";
        let (url, served) = answering_with_bodies(vec![
            held_answer("waiting", "later"),
            state_answer("waiting", "later", false),
            state_answer("approved", "later", false),
            signed_in_answer(email, Some("device-token-1")),
        ]);
        let server = Server::new(&url, Device::this_one("this-device")).unwrap();
        let SignIn::NeedsApproval(mut pending) = server
            .sign_in_with(&test_prelogin(), email, PASSWORD)
            .unwrap()
        else {
            panic!("the new-device check should hold it");
        };
        let check = pending.check().unwrap().clone();
        assert_eq!(check.number, "47");
        assert_eq!(check.status, new_device::Status::Waiting);
        assert_eq!(check.email, new_device::Email::Later);

        server.new_device_status(&mut pending).unwrap();
        assert_eq!(pending.check().unwrap().status, new_device::Status::Waiting);
        server.new_device_status(&mut pending).unwrap();
        assert_eq!(
            pending.check().unwrap().status,
            new_device::Status::Approved
        );
        let token = pending.check.as_ref().unwrap().token.clone();
        let Next::Done(session) = server
            .send_sign_in(&mut pending, None, Some(token.as_str()))
            .unwrap()
        else {
            panic!("an approved check should finish the sign-in");
        };
        assert_eq!(session.device_token(), Some("device-token-1"));
        assert!(pending.check().is_none());

        let asked = served.join().unwrap();
        let paths: Vec<&str> = asked.iter().map(|(p, _)| p.as_str()).collect();
        assert_eq!(
            paths,
            [
                "/identity/connect/token",
                "/api/keykeeper/new-device-check/status",
                "/api/keykeeper/new-device-check/status",
                "/identity/connect/token",
            ]
        );
        // The first sign-in had no device token to send, and no check.
        let first = form(&asked[0].1);
        assert!(!first.contains_key("twoFactorProvider"));
        assert!(!first.contains_key("newDeviceOtp"));
        assert_eq!(first["deviceIdentifier"], "this-device");
        // Asking how it stands sends the id and this device's token, in the
        // body, never the address.
        let status: Value = serde_json::from_str(&asked[1].1).unwrap();
        assert_eq!(
            status,
            json!({ "id": "5f0c6f1e-6f3b-4a43-9a52-0d3f1c2b7e11", "token": CHECK_TOKEN })
        );
        // Finishing is the same sign-in again, with the check's token.
        let last = form(&asked[3].1);
        assert_eq!(last["newDeviceOtp"], CHECK_TOKEN);
        assert_eq!(last["password"], first["password"]);
        assert_eq!(last["deviceIdentifier"], "this-device");
        assert_eq!(last["deviceType"], first["deviceType"]);
    }

    #[test]
    fn a_device_token_is_sent_as_two_step_logins_remember_token_and_dropped_when_refused() {
        let email = "ana@example.test";
        let two_step = br#"{"error":"invalid_grant","TwoFactorProviders":["0"],"TwoFactorProviders2":{"0":null}}"#;
        let (url, served) = answering_with_bodies(vec![
            signed_in_answer(email, None),
            answer("400 Bad Request", JSON, two_step),
            answer("400 Bad Request", JSON, two_step),
        ]);
        let server = Server::new(&url, Device::this_one("this-device")).unwrap();
        let kept = || Some(Zeroizing::new("device-token-1".to_owned()));
        // Known: straight in, and nothing new to keep.
        let SignIn::Done(session) = server
            .sign_in_remembered(&test_prelogin(), email, PASSWORD, kept())
            .unwrap()
        else {
            panic!("a known device should sign in");
        };
        assert_eq!(session.device_token(), None);
        // The account has two-step login now: the token is no good, and is
        // dropped, so asking for a new offer doesn't send it again.
        let SignIn::NeedsTwoFactor(mut pending) = server
            .sign_in_remembered(&test_prelogin(), email, PASSWORD, kept())
            .unwrap()
        else {
            panic!("two-step login should be asked for");
        };
        assert!(pending.forget_remembered);
        assert!(server.renew_offer(&mut pending).unwrap().is_none());

        let asked = served.join().unwrap();
        for (_, body) in &asked[..2] {
            let sent = form(body);
            assert_eq!(sent["twoFactorProvider"], "5");
            assert_eq!(sent["twoFactorToken"], "device-token-1");
            assert_eq!(sent["twoFactorRemember"], "0");
        }
        assert!(!form(&asked[2].1).contains_key("twoFactorProvider"));
    }

    #[test]
    fn an_email_code_is_sent_or_waited_for_and_a_wrong_one_is_said_plainly() {
        let email = "ana@example.test";
        let wrong = br#"{"error":"invalid_grant","error_description":"That code didn't work. Check the email and try again.","ErrorModel":{"Message":"That code didn't work. Check the email and try again.","Object":"error"}}"#;
        let three = br#"{"message":"A code was sent three times already. Check your email, or sign in again later.","object":"error"}"#;
        let (url, served) = answering_with_bodies(vec![
            held_answer("waiting", "now"),
            state_answer("waiting", "now", true),
            answer("429 Too Many Requests", JSON, three),
            answer("400 Bad Request", JSON, wrong),
            signed_in_answer(email, Some("device-token-2")),
            answer(
                "404 Not Found",
                JSON,
                br#"{"message":"This sign-in has ended. Sign in again."}"#,
            ),
        ]);
        let server = Server::new(&url, Device::this_one("this-device")).unwrap();
        let SignIn::NeedsApproval(mut pending) = server
            .sign_in_with(&test_prelogin(), email, PASSWORD)
            .unwrap()
        else {
            panic!("the new-device check should hold it");
        };
        assert_eq!(pending.check().unwrap().email, new_device::Email::Now);
        server.new_device_email(&mut pending).unwrap();
        assert!(pending.check().unwrap().code_sent);
        assert_eq!(
            pending.check().unwrap().email_to.as_deref(),
            Some("a***@example.test")
        );
        // The server's own words for a code it won't send again.
        assert_eq!(
            server.new_device_email(&mut pending),
            Err(Error::Server(
                "A code was sent three times already. Check your email, or sign in again later."
                    .into()
            ))
        );
        assert_eq!(
            server
                .send_sign_in(&mut pending, None, Some("12345678"))
                .err(),
            Some(Error::TwoStep(
                "That code didn't work. Check the email and try again."
            ))
        );
        // A wrong code leaves it waiting for another try.
        assert!(pending.check().is_some());
        assert!(matches!(
            server.send_sign_in(&mut pending, None, Some("87654321")),
            Ok(Next::Done(_))
        ));
        // A check that's gone, ended.
        let SignIn::NeedsApproval(mut again) = ({
            let (url, _) = answering(vec![held_answer("waiting", "now")]);
            Server::new(&url, Device::this_one("this-device"))
                .unwrap()
                .sign_in_with(&test_prelogin(), email, PASSWORD)
                .unwrap()
        }) else {
            panic!("the new-device check should hold it");
        };
        server.new_device_status(&mut again).unwrap();
        assert_eq!(again.check().unwrap().status, new_device::Status::Ended);

        let asked = served.join().unwrap();
        assert_eq!(asked[1].0, "/api/keykeeper/new-device-check/email");
        assert_eq!(form(&asked[3].1)["newDeviceOtp"], "12345678");
        assert_eq!(form(&asked[4].1)["newDeviceOtp"], "87654321");
    }

    #[test]
    fn approving_sends_only_a_two_digit_number_and_says_what_happened() {
        let (url, served) = answering_with_bodies(vec![
            answer("200 OK", JSON, br#"{"approved":true,"denied":false}"#),
            answer(
                "200 OK",
                JSON,
                br#"{"approved":false,"denied":true,"deniedWhy":"number"}"#,
            ),
            answer(
                "200 OK",
                JSON,
                br#"{"approved":false,"denied":true,"deniedWhy":"denied"}"#,
            ),
            answer(
                "404 Not Found",
                JSON,
                br#"{"message":"This sign-in has ended or was answered"}"#,
            ),
        ]);
        let server = Server::new(&url, Device::this_one("approving")).unwrap();
        let mut session = Session {
            recovered: None,
            signing_hash: None,
            access_token: Zeroizing::new("access".into()),
            refresh_token: Zeroizing::new("refresh".into()),
            expires_at: now() + 3600,
            user_key: SymmetricKey::generate(),
            device_token: None,
        };
        // Nothing is sent for anything but two digits.
        for typed in ["", "4", "470", "ab"] {
            assert_eq!(
                server.answer_new_device(&mut session, "check-1", Some(typed)),
                Err(Error::TwoStep(
                    "Type the two-digit number shown on the new device."
                ))
            );
        }
        assert_eq!(
            server.answer_new_device(&mut session, "check-1", Some(" 47 ")),
            Ok(new_device::Answered::Approved)
        );
        assert_eq!(
            server.answer_new_device(&mut session, "check-2", Some("12")),
            Ok(new_device::Answered::WrongNumber)
        );
        assert_eq!(
            server.answer_new_device(&mut session, "check-3", None),
            Ok(new_device::Answered::Denied)
        );
        assert!(matches!(
            server.answer_new_device(&mut session, "check-4", None),
            Err(Error::Refused(_))
        ));
        let asked = served.join().unwrap();
        assert_eq!(
            asked
                .iter()
                .map(|(p, b)| (p.as_str(), serde_json::from_str::<Value>(b).unwrap()))
                .collect::<Vec<_>>(),
            [
                (
                    "/api/keykeeper/new-device-checks/check-1/approve",
                    json!({ "number": "47" })
                ),
                (
                    "/api/keykeeper/new-device-checks/check-2/approve",
                    json!({ "number": "12" })
                ),
                ("/api/keykeeper/new-device-checks/check-3/deny", json!({})),
                ("/api/keykeeper/new-device-checks/check-4/deny", json!({})),
            ]
        );
    }

    #[test]
    fn https_anywhere_and_plain_http_only_to_this_computer() {
        for ok in [
            "https://vault.example.test",
            "http://localhost:8000",
            "http://LocalHost:8000",
            "http://127.0.0.1:8591/",
            "http://127.0.0.2:8591/",
            "http://127.255.255.254",
            "http://[::1]:80",
            "http://[::ffff:127.0.0.1]:80",
        ] {
            assert!(allowed(ok), "{ok}");
        }
        for refused in [
            "http://vault.example.test",
            "http://127.0.0.1.example.test",
            "http://localhost.example.test",
            "http://localhost.:8000",
            "http://vault.localhost:8000",
            "http://vault.localhost.example.test",
            "http://notlocalhost",
            "http://128.0.0.1",
            "http://126.255.255.255",
            "http://0.0.0.0",
            "http://[::2]",
            "http://[::ffff:10.0.0.5]",
            "ftp://localhost",
            "localhost:8000",
            "http://10.0.0.5",
            "http://localhost:80@vault.example.test",
            "http://localhost@vault.example.test/",
            "http://[::1]@vault.example.test",
        ] {
            assert!(!allowed(refused), "{refused}");
        }
        assert!(Server::new("http://vault.example.test", Device::this_one("x")).is_err());
    }

    #[test]
    fn a_redirect_says_where_only_when_its_another_https_address() {
        let base = "https://old.example.test";
        let moved = |to: &str| moved_to(Some(to), base);
        assert_eq!(
            moved("https://new.example.test/api/config"),
            Some("https://new.example.test".into())
        );
        // Its port, and nothing else of it: no name or password, path, or
        // query.
        assert_eq!(
            moved("HTTPS://ana:secret@new.example.test:8443/vault/api/config?token=x#y"),
            Some("https://new.example.test:8443".into())
        );
        assert_eq!(
            moved("https://[2001:db8::1]/"),
            Some("https://[2001:db8::1]".into())
        );
        // Plain HTTP, an address that isn't whole, the same server, or no
        // address at all: nothing to enter instead.
        for none in [
            "http://new.example.test/api/config",
            "/api/config",
            "//new.example.test/api/config",
            "new.example.test",
            "https://old.example.test/vault/api/config",
            "https://OLD.example.test",
            "ftp://new.example.test",
            "https://",
            "https://new example.test",
            "",
        ] {
            assert_eq!(moved(none), None, "{none}");
        }
        assert_eq!(moved_to(None, base), None);
        // A server on this computer over plain HTTP may point to its HTTPS.
        assert_eq!(
            moved_to(Some("https://localhost:8443/"), "http://localhost:8443"),
            Some("https://localhost:8443".into())
        );
    }

    #[test]
    fn a_redirect_is_never_followed_and_says_so() {
        // Where each redirect points: nothing may reach it.
        let elsewhere = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        elsewhere.set_nonblocking(true).unwrap();
        let to = format!("http://{}/elsewhere", elsewhere.local_addr().unwrap());
        for status in [
            "301 Moved Permanently",
            "302 Found",
            "303 See Other",
            "307 Temporary Redirect",
            "308 Permanent Redirect",
        ] {
            let redirect = |to: &str| answer(status, &format!("Location: {to}\r\n"), b"");
            let (url, served) = answering(vec![
                redirect(&to),
                redirect("https://new.example.test/api/config"),
                redirect(&to),
                redirect("https://new.example.test/identity/accounts/prelogin"),
                redirect(&to),
                redirect(&to),
                redirect(&to),
            ]);
            let host = url.trim_start_matches("http://").to_owned();
            let server = Server::new(&url, Device::this_one("device-1")).unwrap();

            // Checking a server: no PassBundle server here, and where it
            // points when that's an HTTPS address to enter instead.
            assert_eq!(server.check(), Err(Error::NotAServer(host.clone())));
            let moved = server.check().unwrap_err();
            assert_eq!(
                moved,
                Error::Moved {
                    host: host.clone(),
                    to: "https://new.example.test".into(),
                }
            );
            assert!(moved.about_the_server() && !moved.offline());
            // The same for signing in, whose first call checks it.
            assert_eq!(
                server.prelogin("ana@example.test"),
                Err(Error::NotAServer(host.clone()))
            );
            assert!(matches!(
                server.prelogin("ana@example.test"),
                Err(Error::Moved { .. })
            ));
            // Anything else fails, with the email and device id the known
            // device check sends going nowhere else.
            let redirected = Err(Error::Redirected(host.clone()));
            assert_eq!(
                server.known_device("ana@example.test").map(|_| ()),
                redirected
            );
            let download = Download {
                agent: server.agent.clone(),
                url: format!("{url}/attachments/file-1"),
            };
            assert_eq!(download.fetch().map(|_| ()), redirected);
            let upload = Upload {
                agent: server.agent.clone(),
                url: format!("{url}/api/ciphers/cipher-1/attachment/file-1"),
                auth: Zeroizing::new("Bearer a.b.c".into()),
                file_name: "2.a|b|c".into(),
                refusal: file_refusal,
            };
            assert_eq!(upload.send(b"file", &mut |_| true), redirected);
            assert_eq!(
                served.join().unwrap(),
                [
                    "/api/config",
                    "/api/config",
                    "/identity/accounts/prelogin",
                    "/identity/accounts/prelogin",
                    "/api/devices/knowndevice",
                    "/attachments/file-1",
                    "/api/ciphers/cipher-1/attachment/file-1",
                ],
                "{status}"
            );
            assert!(elsewhere.accept().is_err(), "{status}");
        }
    }

    /// A request whole: its head as text, and its body's bytes.
    type Asked = (String, Vec<u8>);

    /// A server on this computer that answers each request with the next of
    /// `answers`, and gives back each request whole.
    fn answering_whole(answers: Vec<Vec<u8>>) -> (String, std::thread::JoinHandle<Vec<Asked>>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let served = std::thread::spawn(move || {
            let mut asked = Vec::new();
            for answer in answers {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut request = Vec::new();
                let mut byte = [0u8; 1];
                while !request.ends_with(b"\r\n\r\n") && stream.read(&mut byte).unwrap_or(0) == 1 {
                    request.push(byte[0]);
                }
                let head = String::from_utf8_lossy(&request).into_owned();
                let length = head
                    .lines()
                    .find_map(|h| {
                        let (name, value) = h.split_once(':')?;
                        name.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse::<usize>().ok())?
                    })
                    .unwrap_or(0);
                let mut body = vec![0u8; length];
                let _ = stream.read_exact(&mut body);
                asked.push((head, body));
                let _ = stream.write_all(&answer);
            }
            asked
        });
        (url, served)
    }

    fn a_session() -> Session {
        Session {
            recovered: None,
            signing_hash: None,
            access_token: Zeroizing::new("access".into()),
            refresh_token: Zeroizing::new("refresh".into()),
            expires_at: now() + 3600,
            user_key: SymmetricKey::generate(),
            device_token: None,
        }
    }

    const ITEM: &str = "0b6f4a4e-7d1c-4e7e-9d57-3d8a5a1c2f10";
    const FILE: &str = "8Qv2kLm4TzYp1WcXn0Rs";

    #[test]
    fn the_server_says_which_nudge_about_two_step_login_and_not_now_goes_to_it() {
        use crate::two_step_nudge::TwoStepNudge;
        let json = "Content-Type: application/json\r\n";
        let (url, served) = answering_with_bodies(vec![
            answer("200 OK", json, br#"{"show":true,"nudge":"setUp"}"#),
            answer("200 OK", json, br#"{"show":false,"nudge":"stronger"}"#),
            // A server from before the second nudge.
            answer("200 OK", json, br#"{"show":true}"#),
            answer("200 OK", json, br#"{"show":false,"nudge":null}"#),
            // A server without it: an older one, or someone else's.
            answer("404 Not Found", "", b""),
            answer("200 OK", json, br#"{"show":false,"nudge":null}"#),
        ]);
        let server = Server::new(&url, Device::this_one("nudge")).unwrap();
        let mut session = a_session();
        let mut ask = || server.two_step_nudge(&mut session);
        assert_eq!(ask(), Ok(Some(TwoStepNudge::SetUp)));
        assert_eq!(ask(), Ok(Some(TwoStepNudge::Stronger)));
        assert_eq!(ask(), Ok(Some(TwoStepNudge::SetUp)));
        assert_eq!(ask(), Ok(None));
        assert_eq!(ask(), Ok(None));
        server.dismiss_two_step_nudge(&mut session).unwrap();
        let asked = served.join().unwrap();
        assert_eq!(
            asked.iter().map(|(p, _)| p.as_str()).collect::<Vec<_>>(),
            [
                "/api/keykeeper/two-step-nudge",
                "/api/keykeeper/two-step-nudge",
                "/api/keykeeper/two-step-nudge",
                "/api/keykeeper/two-step-nudge",
                "/api/keykeeper/two-step-nudge",
                "/api/keykeeper/two-step-nudge/dismiss",
            ]
        );
        assert_eq!(asked[5].1, "{}");

        // A server that can't be reached is an error, which the app takes
        // as no nudge.
        let gone = Server::new("http://127.0.0.1:9", Device::this_one("nudge")).unwrap();
        assert!(gone.two_step_nudge(&mut a_session()).is_err());
    }

    #[test]
    fn a_shared_folder_is_made_with_its_encrypted_name_given_to_nobody() {
        let (url, served) = answering_with_bodies(vec![answer(
            "200 OK",
            "Content-Type: application/json\r\n",
            br#"{"id":"c1","object":"collection"}"#,
        )]);
        let server = Server::new(&url, Device::this_one("folders")).unwrap();
        let mut session = a_session();
        let id = server
            .create_collection(&mut session, "o1", "2.name")
            .unwrap();
        assert_eq!(id, "c1");
        let (path, body) = served.join().unwrap().remove(0);
        assert_eq!(path, "/api/organizations/o1/collections");
        let body: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            body,
            json!({ "name": "2.name", "externalId": null, "groups": [], "users": [] })
        );
    }

    fn started() -> Vec<u8> {
        answer(
            "200 OK",
            "",
            json!({
                "object": "attachment-fileUpload",
                "attachmentId": FILE,
                "url": "https://elsewhere.example.test/upload",
                "fileUploadType": 0,
                "cipherResponse": {},
            })
            .to_string()
            .as_bytes(),
        )
    }

    #[test]
    fn a_file_goes_up_in_two_steps_as_one_form_with_its_length_said_first() {
        let (url, served) = answering_whole(vec![started(), answer("200 OK", "", b"")]);
        let server = Server::new(&url, Device::this_one("attaching")).unwrap();
        let mut session = a_session();
        let file: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        let name =
            "2.AAAAAAAAAAAAAAAAAAAAAA==|bmFtZQ==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        let (id, upload) = server
            .start_attachment(&mut session, ITEM, "2.key", name, file.len() as u64)
            .unwrap();
        assert_eq!(id, FILE);
        let mut heard = Vec::new();
        upload
            .send(&file, &mut |sent| {
                heard.push(sent);
                true
            })
            .unwrap();
        // Progress only ever grows, in pieces, and ends at the whole file.
        assert!(heard.len() > 3, "{heard:?}");
        assert!(heard.windows(2).all(|w| w[0] <= w[1]), "{heard:?}");
        assert_eq!(heard.first(), Some(&0));
        assert_eq!(heard.last(), Some(&(file.len() as u64)));

        let asked = served.join().unwrap();
        let (head, body) = &asked[0];
        assert!(head.starts_with(&format!("POST /api/ciphers/{ITEM}/attachment/v2 ")));
        let sent: Value = serde_json::from_slice(body).unwrap();
        assert_eq!(
            sent,
            json!({"key": "2.key", "fileName": name, "fileSize": 200_000, "adminRequest": false})
        );
        // The file goes to this server, at the other apps' path, whatever
        // address the answer named.
        let (head, body) = &asked[1];
        assert!(
            head.starts_with(&format!("POST /api/ciphers/{ITEM}/attachment/{FILE} ")),
            "{head}"
        );
        let lower = head.to_lowercase();
        assert!(lower.contains("authorization: bearer access\r\n"), "{head}");
        assert!(!lower.contains("transfer-encoding"), "{head}");
        let boundary = lower
            .lines()
            .find_map(|l| l.strip_prefix("content-type: multipart/form-data; boundary="))
            .expect("a multipart form")
            .to_owned();
        let boundary = &head[lower.find(&boundary).unwrap()..][..boundary.len()];
        let before = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"data\"; filename=\"{name}\"\r\nContent-Type: application/octet-stream\r\n\r\n"
        );
        let after = format!("\r\n--{boundary}--\r\n");
        assert_eq!(body.len(), before.len() + file.len() + after.len());
        assert!(body.starts_with(before.as_bytes()));
        assert!(body.ends_with(after.as_bytes()));
        assert_eq!(&body[before.len()..before.len() + file.len()], &file[..]);
    }

    #[test]
    fn a_canceled_upload_stops_partway_and_says_so() {
        let (url, _served) = answering_whole(vec![started(), answer("200 OK", "", b"")]);
        let server = Server::new(&url, Device::this_one("attaching")).unwrap();
        let mut session = a_session();
        let file = vec![7u8; 4_000_000];
        let (_, upload) = server
            .start_attachment(&mut session, ITEM, "2.key", "2.name", file.len() as u64)
            .unwrap();
        let mut last = 0;
        let result = upload.send(&file, &mut |sent| {
            last = sent;
            sent < 1_000_000
        });
        assert_eq!(result, Err(Error::Canceled));
        assert!((1_000_000..4_000_000).contains(&last), "{last}");
    }

    #[test]
    fn the_servers_refusals_of_a_file_are_said_in_plain_words() {
        let refusal = |words: &str| {
            answer(
                "400 Bad Request",
                "",
                json!({"message": words, "errorModel": {"message": words}})
                    .to_string()
                    .as_bytes(),
            )
        };
        let (url, _served) = answering_whole(vec![
            refusal("Attachment storage limit reached! Delete some attachments to free up space"),
            refusal("Attachment storage limit exceeded with this file"),
            refusal("Attachments are disabled"),
            refusal("Cipher is not write accessible"),
            started(),
            refusal("Attachment size mismatch (expected within [1, 2], got 3)"),
            started(),
            answer("413 Payload Too Large", "", b"<html>too large</html>"),
            refusal("Attachment doesn't exist"),
            refusal("Attachment from other cipher"),
            refusal("Cipher cannot be deleted by user"),
        ]);
        let server = Server::new(&url, Device::this_one("attaching")).unwrap();
        let mut session = a_session();
        let mut start = || {
            server
                .start_attachment(&mut session, ITEM, "2.key", "2.name", 100)
                .map(|(_, upload)| upload)
        };
        let said = |e: Error| e.to_string();
        assert_eq!(
            said(start().err().unwrap()),
            "Your server's room for files is full. Delete some attachments, or ask whoever runs it for more room."
        );
        assert_eq!(
            said(start().err().unwrap()),
            "Your server doesn't have room for this file. Delete some attachments, or ask whoever runs it for more room."
        );
        assert_eq!(
            said(start().err().unwrap()),
            "Whoever runs your server has turned attachments off."
        );
        assert_eq!(
            said(start().err().unwrap()),
            "You can view this item but not change it, so you can't change its attachments."
        );
        let upload = start().unwrap();
        assert_eq!(
            said(upload.send(&[1; 100], &mut |_| true).unwrap_err()),
            "The file didn't arrive whole. Try again."
        );
        let upload = start().unwrap();
        assert_eq!(
            said(upload.send(&[1; 100], &mut |_| true).unwrap_err()),
            "That's larger than your server takes (error 413)."
        );
        assert_eq!(
            said(
                server
                    .delete_attachment(&mut session, ITEM, FILE)
                    .unwrap_err()
            ),
            "That attachment isn't here anymore. Sync to see what's there now."
        );
        // The server's words when deleting: another item's attachment, and
        // an item the person may only view.
        assert_eq!(
            said(
                server
                    .delete_attachment(&mut session, ITEM, FILE)
                    .unwrap_err()
            ),
            "That attachment isn't here anymore. Sync to see what's there now."
        );
        assert_eq!(
            said(
                server
                    .delete_attachment(&mut session, ITEM, FILE)
                    .unwrap_err()
            ),
            "You can view this item but not change it, so you can't change its attachments."
        );
    }

    #[test]
    fn an_upload_the_app_doesnt_know_is_refused_and_its_record_deleted() {
        let elsewhere = answer(
            "200 OK",
            "",
            json!({"attachmentId": FILE, "url": "https://blob.example.test/x", "fileUploadType": 1})
                .to_string()
                .as_bytes(),
        );
        let (url, served) = answering_whole(vec![elsewhere, answer("200 OK", "", b"{}")]);
        let server = Server::new(&url, Device::this_one("attaching")).unwrap();
        let mut session = a_session();
        assert!(matches!(
            server.start_attachment(&mut session, ITEM, "2.key", "2.name", 100),
            Err(Error::Malformed(_))
        ));
        let asked = served.join().unwrap();
        assert!(asked[1]
            .0
            .starts_with(&format!("DELETE /api/ciphers/{ITEM}/attachment/{FILE} ")));
        // Ids and names that could change the path or the form are never sent.
        let (url, _) = answering_whole(vec![]);
        let server = Server::new(&url, Device::this_one("attaching")).unwrap();
        assert!(server
            .start_attachment(&mut session, "../x", "2.key", "2.name", 1)
            .is_err());
        assert!(server
            .start_attachment(&mut session, ITEM, "2.key", "a\"b", 1)
            .is_err());
        assert!(server
            .start_attachment(&mut session, ITEM, "2.key", "a\r\nb", 1)
            .is_err());
        assert!(server.delete_attachment(&mut session, ITEM, "a/b").is_err());
    }

    const SEND: &str = "6a1f7e2c-3b4d-4e5f-8a9b-0c1d2e3f4a5b";
    const SEND_FILE: &str = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
    const SEND_FILE_NAME: &str =
        "2.AAAAAAAAAAAAAAAAAAAAAA==|ZmxvYXI=|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

    /// A file Send's body as `SendDraft::body` makes it, every field
    /// encrypted already.
    fn file_send_body() -> Value {
        json!({
            "type": 1,
            "name": "2.name",
            "notes": null,
            "key": "2.seed",
            "maxAccessCount": null,
            "expirationDate": null,
            "deletionDate": "2026-11-23T12:00:00Z",
            "password": null,
            "emails": null,
            "disabled": false,
            "hideEmail": false,
            "file": { "fileName": SEND_FILE_NAME },
        })
    }

    /// The server's answer to a new file Send: the Send, and where its file
    /// goes (an address the core never uses).
    fn file_send_made(upload_type: u64) -> Vec<u8> {
        answer(
            "200 OK",
            "",
            json!({
                "fileUploadType": upload_type,
                "object": "send-fileUpload",
                "url": "https://elsewhere.example.test/upload",
                "sendResponse": {
                    "id": SEND, "accessId": "ah8fBzs9TkKj1Qb-AQ", "type": 1,
                    "name": "2.name", "key": "2.seed",
                    "file": { "id": SEND_FILE, "fileName": SEND_FILE_NAME, "size": "200000", "sizeName": "195.31 KB" },
                    "deletionDate": "2026-11-23T12:00:00.000000Z", "object": "send",
                },
            })
            .to_string()
            .as_bytes(),
        )
    }

    #[test]
    fn a_file_send_goes_up_in_two_steps_as_the_web_vault_sends_one() {
        let (url, served) = answering_whole(vec![file_send_made(0), answer("200 OK", "", b"")]);
        let server = Server::new(&url, Device::this_one("sending")).unwrap();
        let mut session = a_session();
        let file: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        let (send, upload) = server
            .start_file_send(&mut session, file_send_body(), file.len() as u64)
            .unwrap();
        assert_eq!(send.id, SEND);
        let mut heard = Vec::new();
        upload
            .send(&file, &mut |sent| {
                heard.push(sent);
                true
            })
            .unwrap();
        assert_eq!(heard.last(), Some(&(file.len() as u64)));

        let asked = served.join().unwrap();
        // The Send, with the encrypted file's length added.
        let (head, body) = &asked[0];
        assert!(head.starts_with("POST /api/sends/file/v2 "), "{head}");
        let sent: Value = serde_json::from_slice(body).unwrap();
        let mut expected = file_send_body();
        expected["fileLength"] = json!(200_000);
        assert_eq!(sent, expected);
        // The file goes to this server, at the web vault's path, under the
        // encrypted name the server keeps, whatever address it named.
        let (head, body) = &asked[1];
        assert!(
            head.starts_with(&format!("POST /api/sends/{SEND}/file/{SEND_FILE} ")),
            "{head}"
        );
        assert!(head
            .to_lowercase()
            .contains("authorization: bearer access\r\n"));
        let disposition = format!(
            "Content-Disposition: form-data; name=\"data\"; filename=\"{SEND_FILE_NAME}\"\r\n"
        );
        assert!(String::from_utf8_lossy(&body[..300]).contains(&disposition));
        assert!(body.windows(file.len()).any(|w| w == &file[..]));
    }

    #[test]
    fn the_servers_refusals_of_a_file_send_are_said_in_plain_words() {
        let refusal = |words: &str| {
            answer(
                "400 Bad Request",
                "",
                json!({"message": words, "errorModel": {"message": words}})
                    .to_string()
                    .as_bytes(),
            )
        };
        let (url, _served) = answering_whole(vec![
            refusal("Send storage limit reached! Delete some sends to free up space"),
            refusal("Send storage limit exceeded with this file"),
            refusal("File uploads are disabled"),
            refusal("Due to an Enterprise Policy, you are only able to delete an existing Send."),
            refusal("Sending files is part of Premium. Sending text is free."),
            file_send_made(0),
            refusal("Send file size does not match."),
            file_send_made(0),
            refusal("Send not found. Unable to save the file."),
        ]);
        let server = Server::new(&url, Device::this_one("sending")).unwrap();
        let mut session = a_session();
        let mut start = || {
            server
                .start_file_send(&mut session, file_send_body(), 100)
                .map(|(_, upload)| upload)
        };
        let said = |e: Error| e.to_string();
        assert_eq!(
            said(start().err().unwrap()),
            "Your server's room for Sends' files is full. Delete some file Sends, or ask whoever runs it for more room."
        );
        assert_eq!(
            said(start().err().unwrap()),
            "Your server doesn't have room for this file. Delete some file Sends, or ask whoever runs it for more room."
        );
        assert_eq!(
            said(start().err().unwrap()),
            "Whoever runs your server has turned off sending files."
        );
        assert_eq!(
            said(start().err().unwrap()),
            "An organization you're in doesn't let you make or edit Sends. You can still delete them."
        );
        // Where plans are enforced, a Free account hears the server's own
        // sentence, as for an attachment.
        assert_eq!(
            said(start().err().unwrap()),
            "Your server said: Sending files is part of Premium. Sending text is free."
        );
        let upload = start().unwrap();
        assert_eq!(
            said(upload.send(&[1; 100], &mut |_| true).unwrap_err()),
            "The file didn't arrive whole. Try again."
        );
        let upload = start().unwrap();
        assert_eq!(
            said(upload.send(&[1; 100], &mut |_| true).unwrap_err()),
            "That Send isn't here anymore. Sync to see what's there now."
        );
    }

    #[test]
    fn a_file_send_upload_the_app_doesnt_know_is_refused_and_the_send_deleted() {
        let (url, served) = answering_whole(vec![file_send_made(1), answer("200 OK", "", b"")]);
        let server = Server::new(&url, Device::this_one("sending")).unwrap();
        let mut session = a_session();
        assert!(matches!(
            server.start_file_send(&mut session, file_send_body(), 100),
            Err(Error::Malformed(_))
        ));
        let asked = served.join().unwrap();
        assert!(asked[1]
            .0
            .starts_with(&format!("DELETE /api/sends/{SEND} ")));
        // A name that isn't encrypted, or none, is never sent.
        let (url, served) = answering_whole(vec![]);
        let server = Server::new(&url, Device::this_one("sending")).unwrap();
        for name in [json!("a\"b"), json!("a\r\nb"), json!(""), Value::Null] {
            let mut body = file_send_body();
            body["file"]["fileName"] = name;
            assert_eq!(
                server.start_file_send(&mut session, body, 1).err(),
                Some(Error::Damaged("a file name that isn't encrypted"))
            );
        }
        drop(server);
        assert!(served.join().unwrap().is_empty());
    }
}
