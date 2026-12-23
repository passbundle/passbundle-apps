//! Getting back in against an in-memory stand-in for the server
//! (net/pretend.rs, `answering_with_authorization`), which answers each step
//! of the recovery code's grant, the password grant's lost second step, the
//! status route, and the finish as the API file shows them (its 3.1, 3.2, 4,
//! and 10), and checks the finish's signature as the server does. Every
//! request is written down, so each step's fields can be checked exactly.

use super::*;
use crate::accounts::{Accounts, Came};
use crate::app::Step;
use crate::net::pretend::answering_with_authorization;
use crate::secrets::MemorySecretStore;
use crate::user_key_signing::proof_checks;
use std::collections::BTreeMap;
use std::sync::Mutex;

const SERVER: &str = "https://vault.example.test";
const EMAIL: &str = "ana.lopez@example.test";
const PASSWORD: &str = "correct horse battery staple 1";
const ID: &str = "6f1c2a9e-1b2c-4d5e-8f90-1234567890ab";
const CODE: &str = "12345678";
const NEW: &str = "Seven mallards fly west past 25 yellow boats!";
const KNOWN: &str = "known-device-token-known-device-token-known";
const TOTP_REFUSED: &str = "Invalid TOTP code! Server time: 2026-12-23 10:41:00 UTC IP: 127.0.0.1";

fn token() -> String {
    "t".repeat(43)
}

/// Seconds since 1970 as the server writes a date (RFC 3339, UTC, with
/// microseconds), so the stand-in's dates are always from now.
fn date_at(seconds: u64) -> String {
    let days = (seconds / 86_400) as i64;
    let rest = seconds % 86_400;
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.000000Z",
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    )
}

#[test]
fn the_stand_ins_dates_read_back() {
    for at in [0, 951_782_400, 1_766_400_000, now()] {
        assert_eq!(parse_date(&date_at(at)), Some(at), "{}", date_at(at));
    }
    assert_eq!(date_at(1_766_400_000), "2025-12-22T10:40:00.000000Z");
}

fn vectors() -> Value {
    serde_json::from_str(include_str!("../../tests/vectors/core-v1.json")).unwrap()
}

fn user_key() -> SymmetricKey {
    SymmetricKey::from_bytes(
        &STANDARD
            .decode(vectors()["keys"]["userKey"].as_str().unwrap())
            .unwrap(),
    )
    .unwrap()
}

fn user_id() -> String {
    vectors()["sync"]["profile"]["id"]
        .as_str()
        .unwrap()
        .to_owned()
}

struct Folder(PathBuf);
impl Folder {
    fn new() -> Self {
        Self(std::env::temp_dir().join(format!("pb-getting-back-{}", uuid::Uuid::new_v4())))
    }
}
impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A request the stand-in had: its method, path, `Authorization`, and its
/// form (the token endpoint's) or JSON body.
#[derive(Clone, Debug)]
struct Sent {
    method: String,
    path: String,
    bearer: Option<String>,
    form: BTreeMap<String, String>,
    json: Value,
}

/// A form as a browser encodes one: `+` for a space, `%XX` for the rest.
fn form(body: &str) -> BTreeMap<String, String> {
    let decode = |s: &str| {
        let bytes = s.replace('+', " ").into_bytes();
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
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            (decode(k), decode(v))
        })
        .collect()
}

/// The stand-in's account and its one request.
struct StandIn {
    sent: Vec<Sent>,
    two_step: bool,
    sends_email: bool,
    strict: bool,
    /// The request's wait has ended.
    waited: bool,
    /// "none", "email", "waiting", "released", "canceled", "done".
    stage: &'static str,
    kind: &'static str,
    /// The request ends with two-step login off ("I lost my second step
    /// too").
    ends_two_step: bool,
    /// The proof the account's code gives, and its wrap.
    proof: String,
    wrap: String,
    login_hash: String,
    key: String,
    sessions: u8,
    session: Option<String>,
    challenge: [u8; 32],
    policy: Value,
    private_key: Value,
    kem_private_key: Value,
    /// The next token grant gets this.
    refusal: Option<(u16, Value)>,
    /// The next finish's session has run out.
    expire_finish: bool,
    finish_answer: Option<(u16, Value)>,
    /// A security key's next answer is refused.
    refuse_key: bool,
    email_codes: usize,
    finished_with: Option<Value>,
    /// The request's start and end, as its stages say them, and its end
    /// as its status says it (later: the server was down).
    started_at: String,
    ends_at: String,
    moved_to: String,
}

impl StandIn {
    fn new(words: &str) -> Self {
        let v = vectors();
        let secrets = recovery_code::secrets(words).unwrap();
        StandIn {
            sent: vec![],
            two_step: false,
            sends_email: true,
            strict: false,
            waited: false,
            stage: "none",
            kind: "code",
            ends_two_step: false,
            proof: recovery_code::proof_text(&secrets.proof),
            wrap: recovery_code::wrap_user_key(&user_key(), &secrets.wrap_key),
            login_hash: v["account"]["pbkdf2"]["loginHash"]
                .as_str()
                .unwrap()
                .to_owned(),
            key: v["account"]["pbkdf2"]["protectedUserKey"]
                .as_str()
                .unwrap()
                .to_owned(),
            sessions: 0,
            session: None,
            challenge: [0; 32],
            policy: Value::Null,
            private_key: v["sync"]["profile"]["privateKey"].clone(),
            kem_private_key: v["sync"]["profile"]["keykeeperKemPrivateKey"].clone(),
            refusal: None,
            expire_finish: false,
            finish_answer: None,
            refuse_key: false,
            email_codes: 0,
            finished_with: None,
            started_at: date_at(now()),
            ends_at: date_at(now() + 3 * DAY),
            moved_to: date_at(now() + 4 * DAY),
        }
    }

    fn refuse(status: u16, words: &str) -> (u16, String) {
        (
            status,
            json!({"message": words, "errorModel": {"message": words, "object": "error"}, "error": "", "error_description": "", "object": "error"}).to_string(),
        )
    }

    fn stage_answer(message: &str, recovery: Value) -> (u16, String) {
        (
            400,
            json!({"error": "invalid_grant", "error_description": message,
                "ErrorModel": {"Message": message, "Object": "error"}, "KeykeeperRecovery": recovery})
            .to_string(),
        )
    }

    fn email_stage(&self) -> (u16, String) {
        Self::stage_answer(
            "Enter the code we sent to your email.",
            json!({"id": ID, "token": token(), "kind": self.kind, "stage": "email",
                "emailTo": "an**@example.test", "expiresAt": date_at(now() + 600)}),
        )
    }

    fn waiting_stage(&self, with_token: bool) -> (u16, String) {
        let mut recovery = json!({"id": ID, "kind": self.kind, "stage": "waiting",
            "startedAt": self.started_at, "endsAt": self.ends_at,
            "endsTwoStep": self.kind == "second-step" || self.ends_two_step});
        if with_token {
            recovery["token"] = token().into();
        }
        Self::stage_answer(
            "Your request is waiting. Come back to this device when its wait ends.",
            recovery,
        )
    }

    fn second_step_stage() -> (u16, String) {
        (
            400,
            json!({"message": "Two factor required.", "error": "invalid_grant",
                "error_description": "Two factor required.",
                // An emailed code doesn't count here: the server never offers
                // one, and the core keeps only 0 and 7 if it did.
                "TwoFactorProviders": ["0", "7", "1"],
                "TwoFactorProviders2": {"0": null, "1": {"Email": "a***@example.test"},
                    "7": {"challenge": STANDARD.encode([7u8; 32]), "rpId": "vault.example.test",
                        "allowCredentials": [{"id": "AQID", "type": "public-key"}]}},
                "MasterPasswordPolicy": null,
                "KeykeeperRecovery": {"stage": "second-step", "lostSecondStep": true}})
            .to_string(),
        )
    }

    fn new_session(&mut self) -> String {
        self.sessions += 1;
        let session = format!("{}{}", "s".repeat(42), self.sessions);
        self.session = Some(session.clone());
        self.challenge = [self.sessions; 32];
        session
    }

    fn signed_in(&self) -> (u16, String) {
        (
            200,
            json!({"access_token": "a.b.c", "expires_in": 3600, "token_type": "Bearer",
                "refresh_token": "next", "Key": self.key, "TwoFactorToken": KNOWN})
            .to_string(),
        )
    }

    fn code_grant(&mut self, f: &BTreeMap<String, String>) -> (u16, String) {
        if let Some(id) = f.get("keykeeperRecoveryId") {
            if id != ID || f.get("keykeeperRecoveryToken") != Some(&token()) {
                return Self::refuse(400, ENDED);
            }
            return match self.stage {
                "email" => match f.get("keykeeperRecoveryEmailCode").map(String::as_str) {
                    None => {
                        self.email_codes += 1;
                        self.email_stage()
                    }
                    Some(CODE) => {
                        self.stage = "waiting";
                        self.waiting_stage(false)
                    }
                    Some(_) => {
                        Self::refuse(400, "That code didn't work. Check the email and try again.")
                    }
                },
                "waiting" | "released" => {
                    if f.get("keykeeperRecoveryProof") != Some(&self.proof) {
                        return Self::refuse(400, NOT_RIGHT);
                    }
                    if !self.waited {
                        return self.waiting_stage(false);
                    }
                    let session = self.new_session();
                    let challenge = STANDARD.encode(self.challenge);
                    if self.stage == "released" {
                        return (
                            200,
                            json!({"KeykeeperRecoverySession": session, "expires_in": 900,
                                "MasterPasswordPolicy": self.policy,
                                "KeykeeperRecovery": {"kind": "session", "challenge": challenge}})
                            .to_string(),
                        );
                    }
                    self.stage = "released";
                    (
                        200,
                        json!({"KeykeeperRecoverySession": session, "expires_in": 900,
                            "UserId": user_id(), "PrivateKey": self.private_key,
                            "KeykeeperKemPrivateKey": self.kem_private_key,
                            "Kdf": 0, "KdfIterations": 600000, "KdfMemory": null, "KdfParallelism": null,
                            "MasterPasswordPolicy": self.policy,
                            "KeykeeperRecovery": {"kind": "code", "wrap": self.wrap, "challenge": challenge}})
                        .to_string(),
                    )
                }
                "canceled" => Self::refuse(400, CANCELED),
                _ => Self::refuse(400, ENDED),
            };
        }
        if f.get("username").map(String::as_str) != Some(EMAIL)
            || f.get("keykeeperRecoveryProof") != Some(&self.proof)
        {
            return Self::refuse(400, NOT_RIGHT);
        }
        let lost = f.get("keykeeperLostSecondStep").map(String::as_str) == Some("start");
        if self.two_step && !lost {
            match (
                f.get("twoFactorProvider").map(String::as_str),
                f.get("twoFactorToken"),
            ) {
                (Some("0"), Some(t)) if t == "123456" => {}
                (Some("0"), Some(_)) => return Self::refuse(400, TOTP_REFUSED),
                (Some("7"), Some(_)) if self.refuse_key => {
                    self.refuse_key = false;
                    return Self::refuse(400, "Credential not present");
                }
                (Some("7"), Some(t)) if t.starts_with('{') => {}
                _ => return Self::second_step_stage(),
            }
        }
        if lost && !self.sends_email {
            return Self::refuse(400, "This server can't send email, so these ways back aren't available here. Use your recovery code, or ask whoever runs this server to set up email.");
        }
        self.kind = "code";
        self.ends_two_step = lost;
        if self.sends_email {
            self.stage = "email";
            self.email_stage()
        } else {
            self.stage = "waiting";
            self.waiting_stage(true)
        }
    }

    fn password_grant(&mut self, f: &BTreeMap<String, String>) -> (u16, String) {
        if f.get("password") != Some(&self.login_hash) {
            return Self::refuse(400, "Username or password is incorrect. Try again");
        }
        if let Some(id) = f.get("keykeeperRecoveryId") {
            if id != ID || f.get("keykeeperRecoveryToken") != Some(&token()) {
                return Self::refuse(400, ENDED);
            }
            return match self.stage {
                "email" => match f.get("keykeeperRecoveryEmailCode").map(String::as_str) {
                    Some(CODE) => {
                        self.stage = "waiting";
                        self.waiting_stage(false)
                    }
                    None => self.email_stage(),
                    Some(_) => {
                        Self::refuse(400, "That code didn't work. Check the email and try again.")
                    }
                },
                "waiting" if !self.waited => self.waiting_stage(false),
                "waiting" => {
                    self.stage = "done";
                    self.two_step = false;
                    self.signed_in()
                }
                "canceled" => Self::refuse(400, CANCELED),
                _ => Self::refuse(400, ENDED),
            };
        }
        if f.get("keykeeperLostSecondStep").map(String::as_str) == Some("start") {
            if self.strict {
                return Self::refuse(400, STRICT);
            }
            if self.two_step {
                self.kind = "second-step";
                self.stage = "email";
                return self.email_stage();
            }
        }
        let second = f.get("twoFactorProvider").map(String::as_str);
        if self.two_step
            && !(second == Some("0")
                && f.get("twoFactorToken").map(String::as_str) == Some("123456"))
        {
            return (
                400,
                json!({"TwoFactorProviders": ["0"], "TwoFactorProviders2": {"0": null},
                    "error": "invalid_grant", "error_description": "Two factor required."})
                .to_string(),
            );
        }
        self.signed_in()
    }

    fn finish(&mut self, bearer: Option<&str>, body: &Value) -> (u16, String) {
        let ended = "Your 15 minutes to finish ran out. Type your recovery code again to go on.";
        let current = self.session.as_ref().map(|s| format!("Bearer {s}"));
        if bearer.is_none() || bearer.map(str::to_owned) != current {
            return Self::refuse(401, ended);
        }
        if std::mem::take(&mut self.expire_finish) {
            self.session = None;
            return Self::refuse(401, ended);
        }
        if let Some((status, answer)) = self.finish_answer.take() {
            return (status, answer.to_string());
        }
        let text = |k: &str| body[k].as_str().unwrap_or_default().to_owned();
        let kdf = format!("{}:{}::", body["kdf"]["kdfType"], body["kdf"]["iterations"]);
        let hash = values_hash(&NewValues {
            request_id: ID,
            master_password_hash: &text("masterPasswordHash"),
            key: &text("key"),
            kdf: &kdf,
            recovery_code_proof_hash: &text("recoveryCodeProofHash"),
            recovery_code_wrap: &text("recoveryCodeWrap"),
            ..NewValues::default()
        });
        let public = SigningKey::derive(&user_key(), &user_id())
            .unwrap()
            .public_key();
        if !proof_checks(
            &public,
            Purpose::Finish,
            &user_id(),
            &self.challenge,
            &hash,
            &text("signature"),
        ) {
            return Self::refuse(400, "This device couldn't show that it opened your account's key, so nothing was saved. Start again.");
        }
        self.login_hash = text("masterPasswordHash");
        self.key = text("key");
        self.stage = "done";
        self.session = None;
        self.finished_with = Some(body.clone());
        self.signed_in()
    }

    fn reply(
        &mut self,
        method: &str,
        path: &str,
        bearer: Option<&str>,
        text: &str,
    ) -> (u16, String) {
        let json: Value = serde_json::from_str(text).unwrap_or_default();
        let f = form(text);
        self.sent.push(Sent {
            method: method.into(),
            path: path.into(),
            bearer: bearer.map(str::to_owned),
            form: f.clone(),
            json: json.clone(),
        });
        if path.starts_with("/range/") {
            return (0, String::new());
        }
        let v = vectors();
        match path {
            "/api/config" => (200, json!({"version": "2026"}).to_string()),
            "/identity/accounts/prelogin" => (200, v["account"]["pbkdf2"]["prelogin"].to_string()),
            "/identity/connect/token" => {
                if let Some((status, answer)) = self.refusal.take() {
                    return (status, answer.to_string());
                }
                match f.get("grant_type").map(String::as_str) {
                    Some("keykeeper_recovery_code") => self.code_grant(&f),
                    Some("password") => self.password_grant(&f),
                    _ => (
                        200,
                        json!({"access_token": "a.b.c", "expires_in": 3600}).to_string(),
                    ),
                }
            }
            "/api/sync" => {
                let mut sync = v["sync"].clone();
                sync["profile"]["key"] = self.key.clone().into();
                (200, sync.to_string())
            }
            "/api/keykeeper/recovery/finish" => self.finish(bearer, &json),
            _ if path == format!("/api/keykeeper/recovery/requests/{ID}/status") => {
                if json["token"] != token() {
                    return (404, json!({"message": ENDED}).to_string());
                }
                let message = match self.stage {
                    "canceled" => json!(CANCELED),
                    "done" => json!(ENDED),
                    _ => Value::Null,
                };
                (
                    200,
                    json!({"id": ID, "kind": self.kind, "stage": self.stage,
                        "startedAt": self.started_at, "endsAt": self.moved_to,
                        "message": message, "serverDate": date_at(now()),
                        "object": "keykeeperRecoveryStatus"})
                    .to_string(),
                )
            }
            _ => (404, "{}".into()),
        }
    }
}

type State = Arc<Mutex<StandIn>>;

/// A test with a stand-in whose account has a recovery code with these
/// words, and a folder of its own.
fn stand_in(test: impl FnOnce(State, &Folder, &str)) {
    let words = recovery_code::make(&user_key()).unwrap().code;
    let folder = Folder::new();
    let state = Arc::new(Mutex::new(StandIn::new(&words)));
    let answering_state = state.clone();
    answering_with_authorization(
        move |m, p, a, b| answering_state.lock().unwrap().reply(m, p, a, b),
        || test(state, &folder, &words),
    );
}

fn sent(state: &State) -> Vec<Sent> {
    state.lock().unwrap().sent.clone()
}

fn token_forms(state: &State) -> Vec<BTreeMap<String, String>> {
    sent(state)
        .into_iter()
        .filter(|s| s.path == "/identity/connect/token")
        .map(|s| s.form)
        .collect()
}

fn last_form(state: &State) -> BTreeMap<String, String> {
    token_forms(state).pop().unwrap()
}

fn names(form: &BTreeMap<String, String>) -> Vec<&str> {
    form.keys().map(String::as_str).collect()
}

/// The device's fields, the same on every step.
const DEVICE: [&str; 3] = ["deviceIdentifier", "deviceName", "deviceType"];

fn with(extra: &[&'static str]) -> Vec<&'static str> {
    let mut all: Vec<&str> = DEVICE.to_vec();
    all.push("grant_type");
    all.extend_from_slice(extra);
    all.sort();
    all
}

/// Accounts on `folder`, sealing with `key` as one device would.
fn accounts_on(folder: &Folder, secrets: Arc<dyn SecretStore>) -> Accounts {
    Accounts::open(&folder.0, secrets)
}

fn sealing(key: &SymmetricKey) -> Arc<dyn SecretStore> {
    Arc::new(MemorySecretStore::with_device_key(key.clone()))
}

fn error(result: Result<Value>) -> String {
    result.unwrap_err().to_string()
}

/// Up to the finishing screens: a server without two-step login or email,
/// its wait passed, and the release opened.
fn opened(state: &State, accounts: &mut Accounts, words: &str) {
    state.lock().unwrap().sends_email = false;
    assert_eq!(
        accounts
            .recovery_start(SERVER, EMAIL, words, false)
            .unwrap()["stage"],
        "waiting"
    );
    state.lock().unwrap().waited = true;
    assert_eq!(
        accounts.recovery_release(SERVER, EMAIL, words).unwrap(),
        json!({"stage": "opened"})
    );
}

#[test]
fn each_step_sends_exactly_its_fields() {
    stand_in(|state, folder, words| {
        let secrets = Arc::new(MemorySecretStore::default());
        // A device token from an earlier sign-in, which no step may send.
        secrets.keep_secret(crate::secrets::Secret::DeviceToken, SERVER, EMAIL, KNOWN);
        let mut accounts = accounts_on(folder, secrets);
        state.lock().unwrap().two_step = true;

        // The first step: the second step's stage, with only 0 and 7.
        let stage = accounts
            .recovery_start(SERVER, EMAIL, words, false)
            .unwrap();
        assert_eq!(stage["stage"], "secondStep");
        assert_eq!(stage["providers"], json!([0, 7]));
        assert_eq!(stage["lostSecondStep"], true);
        assert_eq!(stage["email"], Value::Null);
        let first = last_form(&state);
        assert_eq!(names(&first), with(&["keykeeperRecoveryProof", "username"]));
        assert_eq!(first["grant_type"], "keykeeper_recovery_code");
        assert_eq!(first["username"], EMAIL);
        let proof = recovery_code::proof_text(&recovery_code::secrets(words).unwrap().proof);
        assert_eq!(first["keykeeperRecoveryProof"], proof);

        // Retries with an authenticator app's code and a security key's
        // answer: the first step's fields with the second step's.
        assert_eq!(
            error(accounts.recovery_second_step(0, " 000000 ")),
            Error::WrongCode.to_string()
        );
        let retry = last_form(&state);
        assert_eq!(
            names(&retry),
            with(&[
                "keykeeperRecoveryProof",
                "twoFactorProvider",
                "twoFactorToken",
                "username"
            ])
        );
        assert_eq!(
            (
                retry["twoFactorProvider"].as_str(),
                retry["twoFactorToken"].as_str()
            ),
            ("0", "000000")
        );
        state.lock().unwrap().refuse_key = true;
        assert!(accounts.recovery_key_request().unwrap().is_none());
        let request = accounts.recovery_key_pending().unwrap();
        assert_eq!(request.origin, SERVER);
        let mut auth = <sha2::Sha256 as Digest>::digest(request.rp_id.as_bytes()).to_vec();
        auth.extend([1, 0, 0, 0, 0]);
        let answer = KeyAnswer {
            credential_id: vec![1, 2, 3],
            authenticator_data: auth,
            signature: vec![1],
            user_handle: None,
            used_app_id: false,
        };
        assert_eq!(
            error(accounts.recovery_key_answer(&request, &answer)),
            KEY_NOT_TAKEN
        );
        let keyed = last_form(&state);
        assert_eq!(keyed["twoFactorProvider"], "7");
        assert_eq!(keyed["twoFactorToken"], request.token(&answer).unwrap());
        // The key's challenge was tried: a new one comes with the first step
        // again, and then the key's answer goes through.
        let before = token_forms(&state).len();
        assert!(accounts.recovery_key_request().unwrap().is_none());
        assert_eq!(token_forms(&state).len(), before + 1);
        assert_eq!(
            names(&last_form(&state)),
            with(&["keykeeperRecoveryProof", "username"])
        );
        let request = accounts.recovery_key_pending().unwrap();
        let stage = accounts.recovery_key_answer(&request, &answer).unwrap();
        assert_eq!(stage["stage"], "email");
        assert_eq!(stage["id"], ID);
        assert_eq!(stage["kind"], "code");
        assert_eq!(stage["keptHere"], true);
        assert!(stage.get("token").is_none());

        // Another code, then the code: the request's id and token alone, no
        // email and no proof.
        assert_eq!(
            accounts.recovery_email_code("").unwrap_stage()["stage"],
            "email"
        );
        let another = last_form(&state);
        assert_eq!(
            names(&another),
            with(&["keykeeperRecoveryId", "keykeeperRecoveryToken"])
        );
        assert_eq!(state.lock().unwrap().email_codes, 1);
        assert_eq!(
            accounts
                .recovery_email_code("1234567")
                .unwrap_err()
                .to_string(),
            "Enter the 8-digit code from the email."
        );
        let waiting = accounts.recovery_email_code("1234 5678").unwrap_stage();
        let code = last_form(&state);
        assert_eq!(
            names(&code),
            with(&[
                "keykeeperRecoveryEmailCode",
                "keykeeperRecoveryId",
                "keykeeperRecoveryToken"
            ])
        );
        assert_eq!(code["keykeeperRecoveryEmailCode"], CODE);
        assert_eq!(code["keykeeperRecoveryToken"], token());
        let (started_at, ends_at) = {
            let s = state.lock().unwrap();
            (s.started_at.clone(), s.ends_at.clone())
        };
        assert_eq!(
            waiting,
            json!({"stage": "waiting", "id": ID, "kind": "code",
                "startedAt": started_at, "endsAt": ends_at,
                "endsTwoStep": false, "keptHere": true})
        );
        // The proof is gone once the request waits.
        assert_eq!(
            error(accounts.recovery_second_step(0, "123456")),
            STEPS_FIRST
        );

        // Coming back: before the end, the wait; after it, the release; and
        // a fresh session, each with the id, the token, and the proof.
        assert_eq!(
            accounts.recovery_release(SERVER, EMAIL, words).unwrap()["stage"],
            "waiting"
        );
        let back = last_form(&state);
        assert_eq!(
            names(&back),
            with(&[
                "keykeeperRecoveryId",
                "keykeeperRecoveryProof",
                "keykeeperRecoveryToken"
            ])
        );
        assert_eq!(back["keykeeperRecoveryProof"], proof);
        state.lock().unwrap().waited = true;
        assert_eq!(
            accounts.recovery_release(SERVER, EMAIL, words).unwrap()["stage"],
            "opened"
        );
        accounts.recovery_new_password(NEW).unwrap();
        accounts.recovery_new_sheet().unwrap();
        state.lock().unwrap().expire_finish = true;
        let finished = accounts.recovery_finish().unwrap();
        assert!(matches!(finished, Came::Step(Step::Done)));
        let forms = token_forms(&state);
        let fresh = forms.last().unwrap();
        assert_eq!(names(fresh), names(&back));
        assert_eq!(fresh["keykeeperRecoveryProof"], proof);

        // The same device throughout, never a remembered device's token or a
        // two-step recovery code, and nothing of a sign-in's own.
        let recovery: Vec<&BTreeMap<String, String>> = forms
            .iter()
            .filter(|f| f["grant_type"] == "keykeeper_recovery_code")
            .collect();
        assert!(recovery.len() >= 9, "{recovery:?}");
        for f in &recovery {
            for name in DEVICE {
                assert_eq!(f[name], first[name], "{name}");
            }
            assert!(!matches!(
                f.get("twoFactorProvider").map(String::as_str),
                Some("5" | "8")
            ));
            assert!(f.values().all(|v| v != KNOWN));
            for never in [
                "scope",
                "client_id",
                "twoFactorRemember",
                "password",
                "newDeviceOtp",
            ] {
                assert!(!f.contains_key(never), "{never}");
            }
        }
    });
}

/// The stage a step that can sign in answered.
trait Staged {
    fn unwrap_stage(self) -> Value;
}
impl Staged for Result<Came> {
    fn unwrap_stage(self) -> Value {
        match self.unwrap() {
            Came::Stage(stage) => stage,
            Came::Step(step) => panic!("signed in: {step:?}"),
        }
    }
}

#[test]
fn the_words_and_the_steps_are_checked_before_anything_is_sent() {
    stand_in(|state, folder, words| {
        let mut accounts = accounts_on(folder, Arc::new(MemorySecretStore::default()));
        let list: Vec<&str> = words.split(' ').collect();
        let wrong_word = [&list[..4], &["notaword"], &list[5..]].concat().join(" ");
        let eleven = list[..11].join(" ");
        for (typed, said) in [
            (
                format!("{words} \u{e9}"),
                "That has a character a recovery code doesn't.",
            ),
            (
                "ABCD EFGH IJKL MNOP QRST UVWX YZ23 4567".to_owned(),
                "That's a two-step recovery code. This field takes your 12-word recovery code.",
            ),
            (
                wrong_word,
                "Word 5 isn't one of the recovery code's words. Check it.",
            ),
            (eleven, "A recovery code has 12 words. That's 11."),
        ] {
            assert_eq!(
                error(accounts.recovery_start(SERVER, EMAIL, &typed, false)),
                said
            );
            assert_eq!(
                error(accounts.recovery_release(SERVER, EMAIL, &typed)),
                said
            );
        }
        // The sheet's numbers and commas, and capitals, are taken.
        let numbered: String = list
            .iter()
            .enumerate()
            .map(|(i, w)| format!("{}. {},", i + 1, w.to_uppercase()))
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(
            error(accounts.recovery_start(SERVER, "", &numbered, false)),
            EMAIL_FIRST
        );
        // Steps with nothing started, and second steps that don't count.
        assert_eq!(
            error(accounts.recovery_second_step(0, "123456")),
            STEPS_FIRST
        );
        for provider in [1, 2, 3, 5, 8] {
            assert_eq!(
                error(accounts.recovery_second_step(provider, "x")),
                COUNTED_ONLY
            );
        }
        assert_eq!(error(accounts.recovery_lost_second_step()), STEPS_FIRST);
        assert_eq!(
            accounts.recovery_email_code(CODE).unwrap_err().to_string(),
            STEPS_FIRST
        );
        assert_eq!(
            error(accounts.recovery_release(SERVER, EMAIL, words)),
            NOTHING_KEPT
        );
        assert_eq!(error(accounts.recovery_status(SERVER, EMAIL)), NOTHING_KEPT);
        assert_eq!(
            accounts.recovery_new_password(NEW).unwrap_err().to_string(),
            OPEN_FIRST
        );
        assert!(accounts.recovery_finish().is_err());
        assert!(accounts.recovery_key_pending().is_err());
        assert!(sent(&state).is_empty(), "{:?}", sent(&state));
        // Taken as typed with the sheet's numbers: it's sent.
        assert_eq!(
            accounts
                .recovery_start(SERVER, EMAIL, &numbered, false)
                .unwrap()["stage"],
            "email"
        );
        assert_eq!(sent(&state).len(), 1);
    });
}

#[test]
fn stages_and_refusals_are_the_servers() {
    stand_in(|state, folder, words| {
        let mut accounts = accounts_on(folder, Arc::new(MemorySecretStore::default()));
        for (status, words_said) in [
            (400, NOT_RIGHT),
            (400, "This account can't be recovered with its code yet. It needs one unlock with its master password in an up-to-date PassBundle app first."),
            (429, "Too many tries for this account. Wait a minute and try again."),
            (429, "Too many requests"),
            (400, "This user has been disabled"),
        ] {
            state.lock().unwrap().refusal = Some((status, json!({"message": words_said, "object": "error"})));
            assert_eq!(error(accounts.recovery_start(SERVER, EMAIL, words, false)), words_said);
        }
        // A sentence that quotes the proof is never said.
        let proof = recovery_code::proof_text(&recovery_code::secrets(words).unwrap().proof);
        state.lock().unwrap().refusal = Some((400, json!({"message": format!("Bad {proof}")})));
        let said = error(accounts.recovery_start(SERVER, EMAIL, words, false));
        assert!(!said.contains(&proof), "{said}");
        // A stage that isn't one.
        state.lock().unwrap().refusal = Some((
            400,
            json!({"error": "invalid_grant", "KeykeeperRecovery": {"stage": "email", "id": "../x", "token": token(), "kind": "code"}}),
        ));
        assert!(matches!(
            accounts.recovery_start(SERVER, EMAIL, words, false),
            Err(Error::Malformed(_))
        ));
        // A server that sends no email: straight to the wait, its token in it.
        state.lock().unwrap().sends_email = false;
        let waiting = accounts
            .recovery_start(SERVER, EMAIL, words, false)
            .unwrap();
        assert_eq!(waiting["stage"], "waiting");
        assert!(waiting.get("token").is_none());
        assert_eq!(accounts.recovery_kept(SERVER, EMAIL)["id"], ID);
        // Another code's 429, at the email stage, in the server's words, and
        // the stage stays.
        state.lock().unwrap().sends_email = true;
        state.lock().unwrap().stage = "none";
        assert_eq!(
            accounts
                .recovery_start(SERVER, EMAIL, words, false)
                .unwrap()["stage"],
            "email"
        );
        let three = "A code was sent three times already. Check your email, or start again later.";
        state.lock().unwrap().refusal = Some((429, json!({"message": three})));
        assert_eq!(
            accounts.recovery_email_code("").unwrap_err().to_string(),
            three
        );
        assert_eq!(
            accounts
                .recovery_email_code("00000000")
                .unwrap_err()
                .to_string(),
            "That code didn't work. Check the email and try again."
        );
        // One that ends the request forgets it here.
        state.lock().unwrap().refusal = Some((400, json!({"message": ENDED})));
        assert_eq!(
            accounts.recovery_email_code(CODE).unwrap_err().to_string(),
            ENDED
        );
        assert_eq!(accounts.recovery_kept(SERVER, EMAIL), Value::Null);
        assert_eq!(
            accounts.recovery_email_code(CODE).unwrap_err().to_string(),
            STEPS_FIRST
        );
        // "I lost my second step too" on a server without email: its
        // sentence, and the second step's stage stays.
        {
            let mut s = state.lock().unwrap();
            s.two_step = true;
            s.sends_email = false;
            s.stage = "none";
        }
        assert_eq!(
            accounts
                .recovery_start(SERVER, EMAIL, words, false)
                .unwrap()["stage"],
            "secondStep"
        );
        assert!(
            error(accounts.recovery_lost_second_step()).starts_with("This server can't send email")
        );
        let lost = last_form(&state);
        assert_eq!(
            names(&lost),
            with(&[
                "keykeeperLostSecondStep",
                "keykeeperRecoveryProof",
                "username"
            ])
        );
        assert_eq!(lost["keykeeperLostSecondStep"], "start");
        assert_eq!(
            accounts.recovery_second_step(0, "123456").unwrap()["stage"],
            "waiting"
        );
        assert!(!last_form(&state).contains_key("keykeeperLostSecondStep"));
    });
}

/// Every file under `dir`, as bytes.
fn files(dir: &std::path::Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut all = Vec::new();
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let path = entry.path();
        if path.is_dir() {
            all.extend(files(&path));
        } else {
            all.push((path.clone(), std::fs::read(&path).unwrap()));
        }
    }
    all
}

#[test]
fn a_kept_request_comes_back_after_a_restart_and_goes_when_it_ends() {
    stand_in(|state, folder, words| {
        let device = SymmetricKey::generate();
        state.lock().unwrap().sends_email = false;
        {
            let mut accounts = accounts_on(folder, sealing(&device));
            let waiting = accounts
                .recovery_start(SERVER, EMAIL, words, false)
                .unwrap();
            assert_eq!(waiting["keptHere"], true);
        }
        // The core opened again on the same device: it's there, from the
        // index alone, and its token in no file in the clear.
        let mut accounts = accounts_on(folder, sealing(&device));
        let kept = accounts.recovery_kept(SERVER, EMAIL);
        let (started_at, ends_at, moved_to) = {
            let s = state.lock().unwrap();
            (s.started_at.clone(), s.ends_at.clone(), s.moved_to.clone())
        };
        assert_eq!(
            kept,
            json!({"id": ID, "kind": "code", "startedAt": started_at,
                "endsAt": ends_at, "endsTwoStep": false,
                "released": false, "keptHere": true})
        );
        assert_eq!(
            accounts.recovery_kept(&format!(" {SERVER}/ "), " Ana.Lopez@Example.Test ")["id"],
            ID
        );
        assert_eq!(
            accounts.recovery_kept_all(),
            json!([{"server": SERVER, "email": EMAIL, "kind": "code",
                "endsAt": ends_at, "released": false, "keptHere": true}])
        );
        let all = files(&folder.0);
        let name = name(SERVER, EMAIL);
        assert!(all
            .iter()
            .any(|(p, _)| p.ends_with(format!("recovery/{name}.sealed"))));
        for (path, bytes) in &all {
            let text = String::from_utf8_lossy(bytes);
            assert!(!text.contains(&token()), "{path:?}");
            assert!(!text.contains(&STANDARD.encode(token())), "{path:?}");
            let file = path.file_name().unwrap().to_string_lossy();
            assert!(!file.contains("ana"), "{path:?}");
        }
        // Another device opens nothing of it, and forgets it.
        let mut elsewhere = accounts_on(folder, sealing(&SymmetricKey::generate()));
        assert_eq!(
            error(elsewhere.recovery_status(SERVER, EMAIL)),
            NOTHING_KEPT
        );
        assert_eq!(elsewhere.recovery_kept(SERVER, EMAIL), Value::Null);
        drop(elsewhere);

        // The status, with the token: open; then canceled, forgotten.
        let mut accounts = accounts_on(folder, sealing(&device));
        state.lock().unwrap().stage = "none";
        accounts
            .recovery_start(SERVER, EMAIL, words, false)
            .unwrap();
        let status = accounts.recovery_status(SERVER, EMAIL).unwrap();
        assert_eq!(status["message"], Value::Null);
        assert_eq!(status["forgotten"], false);
        assert!(status["serverDate"].as_str().and_then(parse_date).is_some());
        let asked = sent(&state).pop().unwrap();
        assert_eq!(
            asked.path,
            format!("/api/keykeeper/recovery/requests/{ID}/status")
        );
        assert_eq!(asked.json, json!({"token": token()}));
        assert_eq!(asked.bearer, None);
        // Its end moved later (the server was down): kept with it.
        assert_eq!(accounts.recovery_kept(SERVER, EMAIL)["endsAt"], moved_to);
        state.lock().unwrap().stage = "canceled";
        let status = accounts.recovery_status(SERVER, EMAIL).unwrap();
        assert_eq!(
            (status["message"].as_str(), status["forgotten"].as_bool()),
            (Some(CANCELED), Some(true))
        );
        assert_eq!(accounts.recovery_kept(SERVER, EMAIL), Value::Null);
        assert!(!files(&folder.0)
            .iter()
            .any(|(p, _)| p.extension().is_some_and(|e| e == "sealed")));

        // Swept after its end: 30 days after its wait's.
        state.lock().unwrap().stage = "none";
        accounts
            .recovery_start(SERVER, EMAIL, words, false)
            .unwrap();
        let end = parse_date(&ends_at).unwrap();
        accounts.getting_back().kept.sweep_by(end + UNCLAIMED - 1);
        assert_eq!(accounts.recovery_kept(SERVER, EMAIL)["id"], ID);
        accounts.getting_back().kept.sweep_by(end + UNCLAIMED);
        assert!(accounts.getting_back().kept.listed().is_empty());

        // Forgotten at a sign-in to the account, and at its sign-out.
        state.lock().unwrap().stage = "none";
        accounts
            .recovery_start(SERVER, EMAIL, words, false)
            .unwrap();
        assert_eq!(
            accounts.sign_in(SERVER, EMAIL, PASSWORD).unwrap(),
            Step::Done
        );
        assert_eq!(accounts.recovery_kept(SERVER, EMAIL), Value::Null);
        state.lock().unwrap().stage = "none";
        accounts
            .recovery_start(SERVER, EMAIL, words, false)
            .unwrap();
        assert_eq!(accounts.recovery_kept(SERVER, EMAIL)["id"], ID);
        let id = accounts.active().unwrap().to_owned();
        accounts.sign_out(&id);
        assert_eq!(accounts.recovery_kept(SERVER, EMAIL), Value::Null);
        // Start again.
        state.lock().unwrap().stage = "none";
        accounts
            .recovery_start(SERVER, EMAIL, words, false)
            .unwrap();
        accounts.recovery_forget(SERVER, EMAIL);
        assert_eq!(accounts.recovery_kept(SERVER, EMAIL), Value::Null);
    });
}

/// A store that keeps nothing and seals nothing: what's kept stays in
/// memory only.
struct Keeps;
impl SecretStore for Keeps {
    fn keep_secret(&self, _: Secret, _: &str, _: &str, _: &str) -> bool {
        false
    }
    fn get_secret(&self, _: Secret, _: &str, _: &str) -> Option<Zeroizing<String>> {
        None
    }
    fn forget_secret(&self, _: Secret, _: &str, _: &str) {}
}

#[test]
fn where_the_device_cant_seal_the_os_store_keeps_it_and_where_neither_can_memory_does() {
    stand_in(|state, folder, words| {
        state.lock().unwrap().sends_email = false;
        // The OS's store (Linux's Secret Service), by server and email.
        let store = Arc::new(MemorySecretStore::without_device_seal());
        let mut accounts = accounts_on(folder, store.clone());
        assert_eq!(
            accounts
                .recovery_start(SERVER, EMAIL, words, false)
                .unwrap()["keptHere"],
            true
        );
        let kept = store
            .get_secret(Secret::RecoveryRequest, SERVER, EMAIL)
            .unwrap();
        assert!(kept.contains(&token()));
        assert!(!files(&folder.0)
            .iter()
            .any(|(_, b)| String::from_utf8_lossy(b).contains(&token())));
        drop(accounts);
        let mut accounts = accounts_on(folder, store.clone());
        assert_eq!(accounts.recovery_kept(SERVER, EMAIL)["keptHere"], true);
        assert_eq!(accounts.recovery_status(SERVER, EMAIL).unwrap()["id"], ID);
        accounts.recovery_forget(SERVER, EMAIL);
        assert!(store
            .get_secret(Secret::RecoveryRequest, SERVER, EMAIL)
            .is_none());

        // Neither: in memory, said, and gone with the core.
        let mut accounts = accounts_on(folder, Arc::new(Keeps));
        state.lock().unwrap().stage = "none";
        assert_eq!(
            accounts
                .recovery_start(SERVER, EMAIL, words, false)
                .unwrap()["keptHere"],
            false
        );
        assert_eq!(accounts.recovery_kept(SERVER, EMAIL)["keptHere"], false);
        assert_eq!(accounts.recovery_status(SERVER, EMAIL).unwrap()["id"], ID);
        assert!(!folder.0.join("recovery").join(INDEX).exists());
        drop(accounts);
        let mut accounts = accounts_on(folder, Arc::new(Keeps));
        assert_eq!(accounts.recovery_kept(SERVER, EMAIL), Value::Null);
    });
}

/// A device's store that writes down what's asked of it.
#[derive(Default)]
struct Asked {
    inner: MemorySecretStore,
    asked: Mutex<Vec<String>>,
}
impl SecretStore for Asked {
    fn keep_secret(&self, s: Secret, server: &str, email: &str, value: &str) -> bool {
        self.asked.lock().unwrap().push(format!("keep {s:?}"));
        self.inner.keep_secret(s, server, email, value)
    }
    fn get_secret(&self, s: Secret, server: &str, email: &str) -> Option<Zeroizing<String>> {
        self.asked.lock().unwrap().push(format!("get {s:?}"));
        self.inner.get_secret(s, server, email)
    }
    fn forget_secret(&self, s: Secret, server: &str, email: &str) {
        self.asked.lock().unwrap().push(format!("forget {s:?}"));
        self.inner.forget_secret(s, server, email)
    }
    fn seals_to_device(&self) -> bool {
        self.inner.seals_to_device()
    }
    fn seal_to_device(&self, account: &str, plain: &[u8]) -> Option<Vec<u8>> {
        self.asked.lock().unwrap().push("seal".into());
        self.inner.seal_to_device(account, plain)
    }
    fn open_from_device(&self, account: &str, sealed: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        self.asked.lock().unwrap().push("open".into());
        self.inner.open_from_device(account, sealed)
    }
}

#[test]
fn starting_the_core_opens_no_seal_and_asks_no_store() {
    stand_in(|state, folder, words| {
        state.lock().unwrap().sends_email = false;
        let device = SymmetricKey::generate();
        accounts_on(folder, sealing(&device))
            .recovery_start(SERVER, EMAIL, words, false)
            .unwrap();
        let asked = Arc::new(Asked {
            inner: MemorySecretStore::with_device_key(device),
            ..Asked::default()
        });
        let mut accounts = accounts_on(folder, asked.clone());
        assert!(asked.asked.lock().unwrap().is_empty());
        // Nor reading what's kept.
        assert_eq!(accounts.recovery_kept(SERVER, EMAIL)["id"], ID);
        assert_eq!(accounts.recovery_kept_all()[0]["email"], EMAIL);
        assert!(
            asked.asked.lock().unwrap().is_empty(),
            "{:?}",
            asked.asked.lock().unwrap()
        );
        // A store's entry past its end is forgotten by the index alone.
        let mut index: Index = serde_json::from_str(
            &std::fs::read_to_string(folder.0.join("recovery").join(INDEX)).unwrap(),
        )
        .unwrap();
        index.requests[0].place = Place::Store;
        index.requests[0].sweep_at = 1;
        std::fs::write(
            folder.0.join("recovery").join(INDEX),
            serde_json::to_string(&index).unwrap(),
        )
        .unwrap();
        drop(accounts);
        let _accounts = accounts_on(folder, asked.clone());
        assert_eq!(*asked.asked.lock().unwrap(), ["forget RecoveryRequest"]);
        assert!(!folder.0.join("recovery").join(INDEX).exists());
    });
}

#[test]
fn the_release_opens_the_wrap_checks_the_keys_and_keeps_what_it_gave_until_its_end() {
    stand_in(|state, folder, words| {
        let device = SymmetricKey::generate();
        let mut accounts = accounts_on(folder, sealing(&device));
        state.lock().unwrap().sends_email = false;
        accounts
            .recovery_start(SERVER, EMAIL, words, false)
            .unwrap();
        state.lock().unwrap().waited = true;
        // A private key the recovered key doesn't open: nothing is kept.
        let other = SymmetricKey::generate();
        state.lock().unwrap().private_key = other.encrypt(b"not this account's").to_string().into();
        assert_eq!(
            error(accounts.recovery_release(SERVER, EMAIL, words)),
            recovery_code::DIDNT_OPEN
        );
        assert_eq!(accounts.recovery_kept(SERVER, EMAIL)["released"], false);
        assert_eq!(
            accounts.recovery_new_sheet().unwrap_err().to_string(),
            OPEN_FIRST
        );
        // Nor a hybrid private form that doesn't open (a fresh release for
        // the test: the stand-in releases again).
        {
            let mut s = state.lock().unwrap();
            s.private_key = vectors()["sync"]["profile"]["privateKey"].clone();
            s.kem_private_key = other.encrypt(&[1, 0, 1]).to_string().into();
            s.stage = "waiting";
        }
        assert_eq!(
            error(accounts.recovery_release(SERVER, EMAIL, words)),
            recovery_code::DIDNT_OPEN
        );
        assert_eq!(accounts.recovery_kept(SERVER, EMAIL)["released"], false);
        {
            let mut s = state.lock().unwrap();
            s.kem_private_key = vectors()["sync"]["profile"]["keykeeperKemPrivateKey"].clone();
            s.stage = "waiting";
            s.policy = json!({"MinLength": 50, "RequireUpper": true});
        }
        assert_eq!(
            accounts.recovery_release(SERVER, EMAIL, words).unwrap()["stage"],
            "opened"
        );
        let kept = accounts.recovery_kept(SERVER, EMAIL);
        assert_eq!(
            (kept["released"].as_bool(), kept["keptHere"].as_bool()),
            (Some(true), Some(true))
        );
        // The policy the release carried holds the new master password.
        assert_eq!(
            accounts.recovery_new_password(NEW).unwrap_err().to_string(),
            "Your organization requires at least 50 characters."
        );
        drop(accounts);

        // The core opened again: a fresh session (the request is released)
        // opens the wrap kept with it, with the words typed again.
        let mut accounts = accounts_on(folder, sealing(&device));
        assert_eq!(
            accounts.recovery_new_sheet().unwrap_err().to_string(),
            OPEN_FIRST
        );
        state.lock().unwrap().policy = Value::Null;
        assert_eq!(
            accounts.recovery_release(SERVER, EMAIL, words).unwrap()["stage"],
            "opened"
        );
        assert_eq!(state.lock().unwrap().stage, "released");
        accounts.recovery_new_password(NEW).unwrap();
        // Words that are a code, but not this one: the server says so.
        let others = recovery_code::make(&other).unwrap().code;
        assert_eq!(
            error(accounts.recovery_release(SERVER, EMAIL, &others)),
            NOT_RIGHT
        );
        // Kept only until the release's end.
        let released_at = accounts
            .getting_back()
            .kept
            .get(SERVER, EMAIL)
            .unwrap()
            .released
            .as_ref()
            .unwrap()
            .released_at;
        accounts
            .getting_back()
            .kept
            .sweep_by(released_at + RELEASE_KEPT - 1);
        assert_eq!(accounts.recovery_kept(SERVER, EMAIL)["released"], true);
        accounts
            .getting_back()
            .kept
            .sweep_by(released_at + RELEASE_KEPT);
        assert_eq!(accounts.recovery_kept(SERVER, EMAIL), Value::Null);

        // Released before, with nothing of it kept here (another device's,
        // or swept): said, and the request forgotten.
        accounts.recovery_leave();
        let record = Record {
            to: For::new(SERVER, EMAIL, "elsewhere"),
            id: ID.into(),
            token: token(),
            kind: "code".into(),
            started_at: None,
            ends_at: Some(date_at(now() + 3 * DAY)),
            ends_two_step: false,
            kept_at: now(),
            released: None,
        };
        accounts.getting_back().kept.keep(&record);
        assert_eq!(
            error(accounts.recovery_release(SERVER, EMAIL, words)),
            RELEASE_GONE
        );
        assert_eq!(accounts.recovery_kept(SERVER, EMAIL), Value::Null);
    });
}

#[test]
fn the_finish_signs_the_latest_challenge_and_signs_in_with_the_new_password() {
    stand_in(|state, folder, words| {
        let mut accounts = accounts_on(folder, Arc::new(MemorySecretStore::default()));
        opened(&state, &mut accounts, words);
        assert_eq!(
            accounts.recovery_finish().unwrap_err().to_string(),
            PASSWORD_FIRST
        );
        let refused = accounts.recovery_new_password("short").unwrap_err();
        assert!(matches!(refused, Error::MasterPassword(_)), "{refused}");
        assert!(matches!(
            accounts.recovery_new_password("ana.lopez is my name and it's long"),
            Err(Error::MasterPassword(crate::password_rules::Refusal::Email))
        ));
        accounts.recovery_new_password(NEW).unwrap();
        assert_eq!(
            accounts.recovery_finish().unwrap_err().to_string(),
            CODE_FIRST
        );
        let first = accounts.recovery_new_sheet().unwrap();
        let last = accounts.recovery_new_sheet().unwrap();
        assert!(*first != *last);
        // Its session ran out: one fresh one, signed over its own challenge.
        state.lock().unwrap().expire_finish = true;
        let finished = accounts.recovery_finish().unwrap();
        assert!(matches!(finished, Came::Step(Step::Done)));
        let finishes: Vec<Sent> = sent(&state)
            .into_iter()
            .filter(|s| s.path == "/api/keykeeper/recovery/finish")
            .collect();
        assert_eq!(finishes.len(), 2);
        assert!(finishes.iter().all(|f| f.method == "POST"));
        assert_eq!(
            finishes[0].bearer.as_deref(),
            Some(format!("Bearer {}1", "s".repeat(42)).as_str())
        );
        assert_eq!(
            finishes[1].bearer.as_deref(),
            Some(format!("Bearer {}2", "s".repeat(42)).as_str())
        );
        let body = &finishes[1].json;
        let fields: Vec<&str> = body
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            fields,
            [
                "clientId",
                "kdf",
                "key",
                "masterPasswordHash",
                "recoveryCodeProofHash",
                "recoveryCodeWrap",
                "signature"
            ]
        );
        assert_eq!(body["kdf"], json!({"kdfType": 0, "iterations": 600000}));
        let text = |k: &str| body[k].as_str().unwrap().to_owned();
        let hash = values_hash(&NewValues {
            request_id: ID,
            master_password_hash: &text("masterPasswordHash"),
            key: &text("key"),
            kdf: "0:600000::",
            recovery_code_proof_hash: &text("recoveryCodeProofHash"),
            recovery_code_wrap: &text("recoveryCodeWrap"),
            ..NewValues::default()
        });
        let public = SigningKey::derive(&user_key(), &user_id())
            .unwrap()
            .public_key();
        assert!(proof_checks(
            &public,
            Purpose::Finish,
            &user_id(),
            &[2; 32],
            &hash,
            &text("signature")
        ));
        assert!(!proof_checks(
            &public,
            Purpose::Finish,
            &user_id(),
            &[1; 32],
            &hash,
            &text("signature")
        ));
        // The new values: the new master password's, the same user key, and
        // the last code made.
        let kdf = Kdf::Pbkdf2 {
            iterations: 600_000,
        };
        let master = MasterKey::derive(NEW, EMAIL, &kdf).unwrap();
        assert_eq!(text("masterPasswordHash"), master.login_hash(NEW));
        let key = EncString::parse(&text("key"))
            .unwrap()
            .decrypt_key(&master.stretch())
            .unwrap();
        assert!(key == user_key());
        let secrets = recovery_code::secrets(&last).unwrap();
        assert_eq!(
            text("recoveryCodeProofHash"),
            recovery_code::proof_hash(&secrets.proof)
        );
        assert!(
            recovery_code::open_wrap(&text("recoveryCodeWrap"), &secrets.wrap_key).unwrap()
                == user_key()
        );
        // Signed in: the vault open with the new master password, this
        // device's token kept, and nothing of the recovery left.
        let id = accounts.active().unwrap().to_owned();
        let app = accounts.app(&id).unwrap();
        assert!(app.vault().unwrap().user_key() == &user_key());
        assert_eq!(app.kept_device_token(SERVER, EMAIL).as_deref(), Some(KNOWN));
        app.lock();
        assert_eq!(app.unlock(PASSWORD), Err(Error::WrongPassword));
        app.unlock(NEW).unwrap();
        // The leaked passwords' service didn't answer: the unlock asks.
        assert!(app.master_password_to_check().is_some());
        assert_eq!(accounts.recovery_kept(SERVER, EMAIL), Value::Null);
        assert_eq!(
            accounts.recovery_new_sheet().unwrap_err().to_string(),
            OPEN_FIRST
        );
    });
}

#[test]
fn a_finish_refused_says_whether_the_new_sheet_was_saved() {
    stand_in(|state, folder, words| {
        let mut accounts = accounts_on(folder, Arc::new(MemorySecretStore::default()));
        opened(&state, &mut accounts, words);
        accounts.recovery_new_password(NEW).unwrap();
        accounts.recovery_new_sheet().unwrap();
        let answer = |accounts: &mut Accounts| match accounts.recovery_finish().unwrap() {
            Came::Stage(answer) => answer,
            Came::Step(step) => panic!("{step:?}"),
        };
        // Refused: not saved, and it can be tried again.
        let used = "That's the recovery code you just used. Make a new one.";
        state.lock().unwrap().finish_answer = Some((400, json!({"message": used})));
        assert_eq!(
            answer(&mut accounts),
            json!({"ok": false, "error": used, "offline": false, "notSaved": true, "ended": false})
        );
        // No answer: can't be told.
        state.lock().unwrap().finish_answer = Some((0, Value::Null));
        let lost = answer(&mut accounts);
        assert_eq!(
            (lost["unknown"].as_bool(), lost["offline"].as_bool()),
            (Some(true), Some(true))
        );
        // Saved, but single sign-on, or a two-step rule's setup, comes next.
        state.lock().unwrap().finish_answer = Some((
            400,
            json!({"error": "invalid_grant", "error_description": "Your organization requires you to sign in with single sign-on.",
                "SsoOrganizationIdentifier": "acme", "ErrorModel": {"Message": "Your organization requires you to sign in with single sign-on.", "Object": "error"}}),
        ));
        let saved = answer(&mut accounts);
        assert_eq!(
            (
                saved["saved"].as_bool(),
                saved["sso"].as_str(),
                saved["error"].as_str()
            ),
            (
                Some(true),
                Some("acme"),
                Some("Your organization requires you to sign in with single sign-on.")
            )
        );
        assert_eq!(accounts.recovery_kept(SERVER, EMAIL), Value::Null);
        assert_eq!(
            accounts.recovery_new_sheet().unwrap_err().to_string(),
            OPEN_FIRST
        );

        state.lock().unwrap().stage = "none";
        state.lock().unwrap().waited = false;
        opened(&state, &mut accounts, words);
        accounts.recovery_new_password(NEW).unwrap();
        accounts.recovery_new_sheet().unwrap();
        let rule = "Acme Dental requires two-step login for your role. Set it up in the web vault at https://vault.example.test, then sign in again.";
        state.lock().unwrap().finish_answer = Some((
            400,
            json!({"error": "invalid_grant", "error_description": rule, "KeykeeperTwoStepSetup": "setup",
                "KeykeeperTwoStepRequiredBy": ["Acme Dental"], "ErrorModel": {"Message": rule, "Object": "error"}}),
        ));
        let saved = answer(&mut accounts);
        assert_eq!(saved["twoStepRequiredBy"], json!(["Acme Dental"]));
        assert_eq!(saved["webVault"], SERVER);
        assert_eq!(saved["saved"], true);

        // Canceled meanwhile: not saved, over, and forgotten here. What
        // canceled it may have been a new recovery code, or turning the
        // code off, elsewhere, so the screens can't say the old sheet still
        // works (the review, RA-R2).
        state.lock().unwrap().stage = "none";
        state.lock().unwrap().waited = false;
        opened(&state, &mut accounts, words);
        accounts.recovery_new_password(NEW).unwrap();
        accounts.recovery_new_sheet().unwrap();
        state.lock().unwrap().finish_answer = Some((400, json!({"message": CANCELED})));
        assert_eq!(
            answer(&mut accounts),
            json!({"ok": false, "error": CANCELED, "offline": false, "notSaved": true,
                "canceled": true, "ended": true})
        );
        assert_eq!(accounts.recovery_kept(SERVER, EMAIL), Value::Null);
        assert_eq!(
            accounts.recovery_new_sheet().unwrap_err().to_string(),
            OPEN_FIRST
        );
        // Leaving drops the opened key and the session.
        state.lock().unwrap().stage = "none";
        state.lock().unwrap().waited = false;
        opened(&state, &mut accounts, words);
        accounts.recovery_leave();
        assert_eq!(
            accounts.recovery_new_sheet().unwrap_err().to_string(),
            OPEN_FIRST
        );
        // And so does locking any account.
        assert_eq!(
            accounts.recovery_release(SERVER, EMAIL, words).unwrap()["stage"],
            "opened"
        );
        accounts.lock("anything");
        assert_eq!(
            accounts.recovery_new_sheet().unwrap_err().to_string(),
            OPEN_FIRST
        );
    });
}

#[test]
fn a_lost_second_step_waits_then_signs_in_with_the_master_password_typed_again() {
    stand_in(|state, folder, words| {
        let secrets = Arc::new(MemorySecretStore::default());
        let mut accounts = accounts_on(folder, secrets.clone());
        state.lock().unwrap().two_step = true;
        assert!(matches!(
            accounts.sign_in(SERVER, EMAIL, PASSWORD).unwrap(),
            Step::TwoFactor(_)
        ));
        // Strict: the server's sentence, and the sign-in still waits.
        state.lock().unwrap().strict = true;
        assert_eq!(
            accounts.lost_second_step_start().unwrap_err().to_string(),
            STRICT
        );
        state.lock().unwrap().strict = false;
        let stage = accounts.lost_second_step_start().unwrap_stage();
        assert_eq!(
            (
                stage["stage"].as_str(),
                stage["kind"].as_str(),
                stage["keptHere"].as_bool()
            ),
            (Some("email"), Some("second-step"), Some(true))
        );
        let start = last_form(&state);
        let hash = vectors()["account"]["pbkdf2"]["loginHash"]
            .as_str()
            .unwrap()
            .to_owned();
        let mut sign_in: Vec<&str> = with(&[
            "client_id",
            "keykeeperLostSecondStep",
            "password",
            "scope",
            "username",
        ]);
        assert_eq!(names(&start), sign_in);
        assert_eq!(
            (start["grant_type"].as_str(), start["password"].as_str()),
            ("password", hash.as_str())
        );
        assert_eq!(start["keykeeperLostSecondStep"], "start");
        // The email's code, on the same password sign-in; then the wait, and
        // the sign-in is given up.
        let waiting = accounts.recovery_email_code(CODE).unwrap_stage();
        assert_eq!(
            (waiting["stage"].as_str(), waiting["endsTwoStep"].as_bool()),
            (Some("waiting"), Some(true))
        );
        let code = last_form(&state);
        sign_in.retain(|n| *n != "keykeeperLostSecondStep");
        sign_in.extend([
            "keykeeperRecoveryEmailCode",
            "keykeeperRecoveryId",
            "keykeeperRecoveryToken",
        ]);
        sign_in.sort();
        assert_eq!(names(&code), sign_in);
        assert_eq!(code["password"], hash);
        assert!(!accounts.get("").is_some_and(crate::app::App::signing_in));
        assert_eq!(accounts.recovery_kept(SERVER, EMAIL)["kind"], "second-step");
        assert_eq!(
            error(accounts.recovery_release(SERVER, EMAIL, words)),
            LOST_IS_PASSWORDS
        );
        // Before its end, the wait again; a wrong password, refused.
        assert_eq!(
            accounts
                .lost_second_step_finish(SERVER, EMAIL, "not it at all, not even close")
                .unwrap_err(),
            Error::WrongSignIn
        );
        assert_eq!(
            accounts
                .lost_second_step_finish(SERVER, EMAIL, PASSWORD)
                .unwrap_stage()["stage"],
            "waiting"
        );
        let again = last_form(&state);
        sign_in.retain(|n| *n != "keykeeperRecoveryEmailCode");
        assert_eq!(names(&again), sign_in);
        assert!(accounts.active().is_none());
        // After it: signed in, its device token kept, the request forgotten.
        state.lock().unwrap().waited = true;
        assert!(matches!(
            accounts
                .lost_second_step_finish(SERVER, EMAIL, PASSWORD)
                .unwrap(),
            Came::Step(Step::Done)
        ));
        let id = accounts.active().unwrap().to_owned();
        assert!(accounts.get(&id).unwrap().vault().is_some());
        assert_eq!(
            accounts
                .get(&id)
                .unwrap()
                .kept_device_token(SERVER, EMAIL)
                .as_deref(),
            Some(KNOWN)
        );
        assert_eq!(accounts.recovery_kept(SERVER, EMAIL), Value::Null);
        // Two-step login is off now: the sign-in opened its setup, as
        // sign-up's does, for the app's "Add a second step".
        let before = sent(&state).len();
        let _ = accounts.app(&id).unwrap().authenticator_start();
        assert!(sent(&state)[before..]
            .iter()
            .any(|s| s.path == "/api/two-factor/get-authenticator"));
        // No two-step login's field went with any of it.
        for f in token_forms(&state).iter().filter(|f| {
            f.contains_key("keykeeperRecoveryId") || f.contains_key("keykeeperLostSecondStep")
        }) {
            assert!(
                !f.contains_key("twoFactorProvider") && !f.contains_key("twoFactorToken"),
                "{f:?}"
            );
        }
    });
}

#[test]
fn a_recovery_that_turns_two_step_login_off_opens_its_setup_and_no_other_does() {
    const NO_SETUP: &str = "Set up an authenticator app in the web vault after sign-up.";
    // Two-step login as it was: the sign-in opens no setup.
    stand_in(|state, folder, words| {
        let mut accounts = accounts_on(folder, Arc::new(MemorySecretStore::default()));
        opened(&state, &mut accounts, words);
        accounts.recovery_new_password(NEW).unwrap();
        accounts.recovery_new_sheet().unwrap();
        assert!(matches!(
            accounts.recovery_finish().unwrap(),
            Came::Step(Step::Done)
        ));
        let id = accounts.active().unwrap().to_owned();
        let before = sent(&state).len();
        assert_eq!(
            accounts
                .app(&id)
                .unwrap()
                .authenticator_start()
                .unwrap_err()
                .to_string(),
            NO_SETUP
        );
        assert_eq!(sent(&state).len(), before);
    });
    // "I lost my second step too": its end turns two-step login off, and
    // the sign-in opens the authenticator app's setup.
    stand_in(|state, folder, words| {
        let mut accounts = accounts_on(folder, Arc::new(MemorySecretStore::default()));
        state.lock().unwrap().two_step = true;
        assert_eq!(
            accounts
                .recovery_start(SERVER, EMAIL, words, false)
                .unwrap()["stage"],
            "secondStep"
        );
        assert_eq!(
            accounts.recovery_lost_second_step().unwrap()["stage"],
            "email"
        );
        let waiting = accounts.recovery_email_code(CODE).unwrap_stage();
        assert_eq!(
            (waiting["stage"].as_str(), waiting["endsTwoStep"].as_bool()),
            (Some("waiting"), Some(true))
        );
        state.lock().unwrap().waited = true;
        assert_eq!(
            accounts.recovery_release(SERVER, EMAIL, words).unwrap(),
            json!({"stage": "opened"})
        );
        accounts.recovery_new_password(NEW).unwrap();
        accounts.recovery_new_sheet().unwrap();
        assert!(matches!(
            accounts.recovery_finish().unwrap(),
            Came::Step(Step::Done)
        ));
        let id = accounts.active().unwrap().to_owned();
        let before = sent(&state).len();
        let refused = accounts.app(&id).unwrap().authenticator_start();
        assert_ne!(
            refused.err().map(|e| e.to_string()).as_deref(),
            Some(NO_SETUP)
        );
        assert!(sent(&state)[before..]
            .iter()
            .any(|s| s.path == "/api/two-factor/get-authenticator"));
    });
}

#[test]
fn an_account_without_two_step_login_just_signs_in() {
    stand_in(|state, folder, _| {
        let mut accounts = accounts_on(folder, Arc::new(MemorySecretStore::default()));
        assert_eq!(
            error(accounts.lost_second_step_start().map(|_| Value::Null)),
            "Sign in with your master password first, then choose I lost my second step."
        );
        state.lock().unwrap().two_step = true;
        assert!(matches!(
            accounts.sign_in(SERVER, EMAIL, PASSWORD).unwrap(),
            Step::TwoFactor(_)
        ));
        // Two-step login went off meanwhile.
        state.lock().unwrap().two_step = false;
        assert!(matches!(
            accounts.lost_second_step_start().unwrap(),
            Came::Step(Step::Done)
        ));
        assert!(accounts.active().is_some());
    });
}

/// A gateway's answer after the finish was sent (a proxy's bare 502 or 504,
/// Cloudflare's 524, a 503, a 408, or a gateway's own words in JSON) can
/// come after the server saved it, so the screens can't say "The recovery
/// code you just wrote down wasn't saved. Your old one still works: keep
/// it." They say it can't be told, and to keep both sheets (the review,
/// RA-R1).
#[test]
fn a_gateway_error_after_the_finish_cannot_say_the_new_sheet_was_not_saved() {
    stand_in(|state, folder, words| {
        let mut accounts = accounts_on(folder, Arc::new(MemorySecretStore::default()));
        opened(&state, &mut accounts, words);
        accounts.recovery_new_password(NEW).unwrap();
        accounts.recovery_new_sheet().unwrap();
        let gateway = json!({"message": "Endpoint request timed out"});
        for (status, body) in [
            (502, Value::Null),
            (504, Value::Null),
            (503, Value::Null),
            (524, Value::Null),
            (408, Value::Null),
            (504, gateway.clone()),
            (500, gateway),
        ] {
            state.lock().unwrap().finish_answer = Some((status, body));
            let Came::Stage(answer) = accounts.recovery_finish().unwrap() else {
                panic!("a stage");
            };
            assert_eq!(answer["notSaved"], Value::Null, "{status}: {answer}");
            assert_eq!(answer["unknown"], true, "{status}: {answer}");
            assert_eq!(answer["ended"], false, "{status}: {answer}");
        }
    });
}

/// A finish refused because Strict went on meanwhile (on another device, or
/// by an organization's policy) can't say "Your old one still works":
/// turning Strict on deleted the old code's wrap and proof, so neither sheet
/// opens the vault now (the review, RA-R2).
#[test]
fn a_finish_refused_for_strict_does_not_say_the_old_sheet_works() {
    stand_in(|state, folder, words| {
        let mut accounts = accounts_on(folder, Arc::new(MemorySecretStore::default()));
        opened(&state, &mut accounts, words);
        accounts.recovery_new_password(NEW).unwrap();
        accounts.recovery_new_sheet().unwrap();
        state.lock().unwrap().finish_answer = Some((400, json!({ "message": STRICT })));
        let Came::Stage(answer) = accounts.recovery_finish().unwrap() else {
            panic!("a stage");
        };
        assert_eq!(answer["ended"], true, "{answer}");
        assert_ne!(answer["notSaved"], true, "{answer}");
        assert_eq!(answer["codeGone"], true, "{answer}");
        assert_eq!(accounts.recovery_kept(SERVER, EMAIL), Value::Null);
    });
}
