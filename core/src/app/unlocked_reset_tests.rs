//! Part 6 of "Getting back into a personal account" against an in-memory
//! stand-in (net/pretend.rs's `answering`, as personal_tests.rs has it): a
//! new master password from a device that still unlocks (unlocked_reset.rs;
//! the API brief's section 11), its signature checked against the account's
//! signing key and the recovery code vectors' `without-current` signature;
//! the "do you still remember it" clock as the account keeps it
//! (remember_check.rs); and the line a week after skipping the second step
//! at sign-up (two_step_nudge.rs).

use super::*;
use crate::app::PinStatus;
use crate::crypto::{EncString, SymmetricKey};
use crate::expiration::Date;
use crate::net::pretend::answering;
use crate::secrets::MemorySecretStore;
use crate::store::Store;
use crate::user_key_signing::proof_checks;
use base64::{engine::general_purpose::STANDARD, Engine};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

const SERVER: &str = "https://vault.example.test";
const CHALLENGE: &str = "/api/keykeeper/password/without-current/challenge";
const RESET: &str = "/api/keykeeper/password/without-current";
const NEW: &str = "Seven mallards fly west past 25 yellow boats!";
const CODE: &str = "12345678";
const PIN: &str = "2580";
const STATE: &str = "Q1w2E3r4T5y6U7i8O9p0AaSsDdFfGgHh";

fn vectors() -> Value {
    serde_json::from_str(include_str!("../../tests/vectors/core-v1.json")).unwrap()
}

struct Folder(PathBuf);
impl Folder {
    fn new() -> Self {
        Self(std::env::temp_dir().join(format!("pb-reset-{}", uuid::Uuid::new_v4())))
    }
}
impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Duo's authorize address as the server makes it, coming back to this
/// server with `STATE` (two_step.rs's tests make the same).
fn duo_url() -> String {
    let claims = json!({
        "response_type": "code",
        "redirect_uri": format!("{SERVER}/duo-redirect-connector.html?client=desktop"),
        "state": STATE,
    });
    let jwt = format!(
        "eyJhbGciOiJIUzUxMiJ9.{}.c2lnbmF0dXJl",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(claims.to_string())
    );
    format!(
        "https://api-1a2b3c4d.duosecurity.com/oauth/v1/authorize?response_type=code&request={jwt}"
    )
}

/// A security key's request as the server sends it.
fn key_options() -> Value {
    json!({"challenge":STANDARD.encode([7u8;32]),"rpId":"vault.example.test","allowCredentials":[{"id":"AQID","type":"public-key"}]})
}

/// One server per test; anything it doesn't know is refused, never the
/// network.
struct StandIn {
    sync: Value,
    sent: Vec<(String, String, Value)>,
    /// The challenge's offer: `TwoFactorProviders` and `TwoFactorProviders2`.
    providers: Value,
    providers2: Value,
    /// Where the code by email went, or null on a server without email.
    email_to: Value,
    /// How many challenges were made: the nth is 32 bytes of n.
    challenges: u8,
    /// A refusal of the next challenge, once.
    challenge_refused: Option<(u16, Value)>,
    /// The save's next answers, in turn; then a request waiting.
    saves: Vec<(u16, Value)>,
    /// The two-step nudge the server gives, its `/api/config` flags, and
    /// its check-up's answer (none: the route isn't there).
    nudge: Value,
    config: Value,
    checkup: Option<Value>,
}

impl StandIn {
    fn new() -> Self {
        Self {
            sync: vectors()["sync"].take(),
            sent: vec![],
            providers: json!(["0"]),
            providers2: json!({"0": null}),
            email_to: json!("an**@example.test"),
            challenges: 0,
            challenge_refused: None,
            saves: vec![],
            nudge: json!({"show": false, "nudge": null}),
            config: json!({"sendsEmail": true, "newDeviceCheck": true}),
            checkup: None,
        }
    }

    fn reply(&mut self, method: &str, path: &str, text: &str) -> (u16, String) {
        let body: Value = serde_json::from_str(text).unwrap_or_default();
        self.sent.push((method.into(), path.into(), body.clone()));
        let answer = match path {
            "/api/config" => json!({"version":"2026","keykeeper":self.config}),
            "/identity/accounts/prelogin" => vectors()["account"]["pbkdf2"]["prelogin"].take(),
            "/identity/connect/token" => {
                json!({"access_token":"a.b.c","expires_in":3600,"refresh_token":"next","Key":self.sync["profile"]["key"]})
            }
            "/api/sync" => self.sync.clone(),
            // The leaked passwords' service doesn't answer: taken, and
            // asked again at the next unlock.
            _ if path.starts_with("/range/") => return (0, String::new()),
            "/api/keykeeper/two-step-nudge" => self.nudge.clone(),
            "/api/keykeeper/two-step-checkup" => match &self.checkup {
                Some(answer) => answer.clone(),
                None => return (404, "{}".into()),
            },
            "/api/accounts/password" => {
                self.sync["profile"]["key"] = body["key"].clone();
                Value::Null
            }
            CHALLENGE => {
                if let Some((status, refused)) = self.challenge_refused.take() {
                    return (status, refused.to_string());
                }
                self.challenges += 1;
                let mut answer = json!({
                    "TwoFactorProviders": self.providers,
                    "TwoFactorProviders2": self.providers2,
                    "challenge": STANDARD.encode([self.challenges; 32]),
                    "expiresAt": "2026-12-23T10:46:00.000000Z",
                    "emailTo": self.email_to,
                    "emailSent": self.challenges == 1 || body["sendCode"] == true,
                    "emailExpiresAt": if self.email_to.is_null() { Value::Null } else { json!("2026-12-23T10:51:00.000000Z") },
                    "waitHours": 72,
                    "object": "keykeeperResetChallenge",
                });
                if body["twoFactorProvider"] == 1 {
                    answer["emailSent"] = true.into();
                }
                answer
            }
            RESET => {
                if !self.saves.is_empty() {
                    let (status, answer) = self.saves.remove(0);
                    if answer["stage"] == "done" {
                        self.sync["profile"]["key"] = body["key"].clone();
                    }
                    return (status, answer.to_string());
                }
                waiting("waiting")
            }
            _ => return (404, "{}".into()),
        };
        (200, answer.to_string())
    }

    /// The bodies sent to a path, in order.
    fn bodies(&self, path: &str) -> Vec<Value> {
        self.sent
            .iter()
            .filter(|(_, p, _)| p == path)
            .map(|(_, _, b)| b.clone())
            .collect()
    }
}

fn waiting(stage: &str) -> Value {
    json!({"id":"reset-1","kind":"pin-reset","stage":stage,"startedAt":"2026-12-23T10:41:00.000000Z","endsAt":"2026-12-26T10:41:00.000000Z","object":"keykeeperReset"})
}

/// A refusal in the server's plain shape (the API brief's 0).
fn refusal(words: &str) -> Value {
    json!({"message":words,"validationErrors":{"":[words]},"errorModel":{"message":words,"object":"error"},"error":"","error_description":"","object":"error"})
}

type State = Arc<Mutex<StandIn>>;

/// Signed in to the stand-in (made as `setup` says first), the vault open,
/// what was sent so far forgotten.
fn signed_in(setup: impl FnOnce(&mut StandIn), test: impl FnOnce(&mut App, &str, State)) {
    let folder = Folder::new();
    let mut stand_in = StandIn::new();
    setup(&mut stand_in);
    let state = Arc::new(Mutex::new(stand_in));
    let answering_state = state.clone();
    answering(
        move |m, p, b| answering_state.lock().unwrap().reply(m, p, b),
        || {
            let v = vectors();
            let mut app = App::open(
                Store::new(&folder.0),
                Box::new(MemorySecretStore::default()),
            );
            let password = v["account"]["password"].as_str().unwrap();
            let email = v["account"]["salt"].as_str().unwrap();
            assert_eq!(app.sign_in(SERVER, email, password).unwrap(), Step::Done);
            state.lock().unwrap().sent.clear();
            test(&mut app, password, state)
        },
    );
}

/// The PIN set, and the vault locked and unlocked with it in the reset's
/// own dialog: the unlock made for a reset.
fn unlocked_with_pin(app: &mut App, password: &str) {
    app.set_pin(password, PIN).unwrap();
    app.lock();
    app.unlock_for_reset_with_pin(PIN).unwrap();
}

/// The challenge, the email's code, and the new master password.
fn ready(app: &mut App) -> Value {
    let answer = app.reset_challenge(false, None).unwrap();
    app.reset_email_code(CODE).unwrap();
    app.reset_new_password(NEW).unwrap();
    answer
}

fn email(app: &App) -> String {
    app.account().unwrap().1.to_owned()
}

fn new_master(app: &App) -> MasterKey {
    let kdf = Kdf::from_prelogin(&app.settings.as_ref().unwrap().prelogin()).unwrap();
    MasterKey::derive(NEW, &email(app), &kdf).unwrap()
}

/// The answer a save gave the screens.
fn answered(saved: Result<ResetSaved>) -> Value {
    match saved.unwrap() {
        ResetSaved::Answer(said) => said,
        ResetSaved::SignedInAgain(..) => panic!("not saved at once"),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn the_challenge_takes_the_unlock_made_for_it_and_offers_what_a_sign_in_would() {
    signed_in(
        |s| {
            s.providers = json!(["0", "5", "8", "7", "3", "1"]);
            s.providers2 = json!({
                "0": null, "5": null, "8": null,
                "7": key_options(),
                "3": {"Nfc": true},
                "1": {"Email": "an***@other.example.test"},
            });
        },
        |app, password, state| {
            // Unlocked with the master password: no unlock made for it.
            assert_eq!(
                app.reset_challenge(false, None),
                Err(Error::Recovery(UNLOCK_AGAIN.into()))
            );
            assert!(state.lock().unwrap().sent.is_empty());
            // One made over two minutes ago doesn't count either.
            app.personal.proven = Instant::now()
                .checked_sub(Duration::from_secs(150))
                .map(|at| (at, Unlocked::Pin));
            assert_eq!(
                app.reset_challenge(false, None),
                Err(Error::Recovery(UNLOCK_AGAIN.into()))
            );
            unlocked_with_pin(app, password);
            let answer = app.reset_challenge(false, None).unwrap();
            assert_eq!(answer["providers"], json!([0, 7, 3, 1]));
            assert_eq!(answer["secondStep"], true);
            assert_eq!(answer["email"], "an***@other.example.test");
            assert_eq!(answer["yubikeyNfc"], true);
            assert_eq!(answer["unlockedWith"], "pin");
            assert_eq!(answer["waitHours"], 72);
            assert_eq!(answer["sendsEmail"], true);
            assert_eq!(answer["emailTo"], "an**@example.test");
            assert_eq!(answer["emailSent"], true);
            assert!(answer.get("challenge").is_none());
            // Another code, and the email method's code: the same reset,
            // without another unlock.
            assert_eq!(
                app.reset_challenge(true, None).unwrap()["unlockedWith"],
                "pin"
            );
            app.reset_challenge(false, Some(1)).unwrap();
            // The phones' tests run on a phone, where this app is "mobile".
            let client = app.server.as_ref().unwrap().client_id();
            let sent = state.lock().unwrap().bodies(CHALLENGE);
            assert_eq!(
                sent,
                vec![
                    json!({"clientId":client,"sendCode":false}),
                    json!({"clientId":client,"sendCode":true}),
                    json!({"clientId":client,"sendCode":false,"twoFactorProvider":1}),
                ]
            );
            // Locking drops it, and the unlock it took.
            app.lock();
            app.unlock(password).unwrap();
            assert_eq!(
                app.reset_challenge(false, None),
                Err(Error::Recovery(UNLOCK_AGAIN.into()))
            );
            assert_eq!(
                app.reset_save(None, ""),
                Err(Error::Recovery(UNLOCK_AGAIN.into()))
            );
        },
    );
}

#[test]
fn a_reset_is_signed_over_the_latest_challenge_and_exactly_the_values_it_sends() {
    signed_in(
        |_| {},
        |app, password, state| {
            let user_key = app.vault().unwrap().user_key().clone();
            let user_id = app.vault().unwrap().user_id.clone();
            unlocked_with_pin(app, password);
            ready(app);
            // A fresh challenge since: the save signs over it.
            app.reset_challenge(false, None).unwrap();
            let answer = answered(app.reset_save(Some(two_step::AUTHENTICATOR), " 123456 "));
            assert_eq!(
                answer,
                json!({"id":"reset-1","kind":"pin-reset","stage":"waiting","startedAt":"2026-12-23T10:41:00.000000Z","endsAt":"2026-12-26T10:41:00.000000Z","unlockedWith":"pin"})
            );
            let body = state.lock().unwrap().bodies(RESET).pop().unwrap();
            let keys: Vec<&str> = body
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect();
            assert_eq!(
                keys,
                [
                    "challenge",
                    "clientId",
                    "emailCode",
                    "kdf",
                    "key",
                    "masterPasswordHash",
                    "signature",
                    "twoFactorProvider",
                    "twoFactorToken",
                ]
            );
            let master = new_master(app);
            assert!(body["masterPasswordHash"] == master.login_hash(NEW));
            assert_eq!(body["kdf"], json!({"kdfType":0,"iterations":600000}));
            assert_eq!(body["challenge"], STANDARD.encode([2u8; 32]));
            assert_eq!(body["emailCode"], CODE);
            assert_eq!(body["twoFactorProvider"], 0);
            assert_eq!(body["twoFactorToken"], "123456");
            assert_eq!(body["clientId"], app.server.as_ref().unwrap().client_id());
            // The same user key, under the new master key: no key moves.
            let key = EncString::parse(body["key"].as_str().unwrap()).unwrap();
            assert!(key.decrypt_key(&master.stretch()).unwrap() == user_key);
            // The signature: the account's signing key, purpose
            // without-current, over that challenge and these values, with
            // the request's id and the code's proof hash and wrap empty.
            let public = SigningKey::derive(&user_key, &user_id)
                .unwrap()
                .public_key();
            let hash = values_hash(&NewValues {
                master_password_hash: body["masterPasswordHash"].as_str().unwrap(),
                key: body["key"].as_str().unwrap(),
                kdf: "0:600000::",
                ..NewValues::default()
            });
            let signature = body["signature"].as_str().unwrap();
            let (latest, first) = ([2u8; 32], [1u8; 32]);
            assert!(proof_checks(
                &public,
                Purpose::WithoutCurrent,
                &user_id,
                &latest,
                &hash,
                signature
            ));
            assert!(!proof_checks(
                &public,
                Purpose::Finish,
                &user_id,
                &latest,
                &hash,
                signature
            ));
            assert!(!proof_checks(
                &public,
                Purpose::WithoutCurrent,
                &user_id,
                &first,
                &hash,
                signature
            ));
            let other = values_hash(&NewValues {
                request_id: "reset-1",
                master_password_hash: body["masterPasswordHash"].as_str().unwrap(),
                key: body["key"].as_str().unwrap(),
                kdf: "0:600000::",
                ..NewValues::default()
            });
            assert!(!proof_checks(
                &public,
                Purpose::WithoutCurrent,
                &user_id,
                &latest,
                &other,
                signature
            ));
            // Waiting: the reset is over here, the vault still open, the old
            // master password still the one it opens with, and no remember
            // check until it takes effect.
            assert_eq!(
                app.reset_save(None, ""),
                Err(Error::Recovery(UNLOCK_AGAIN.into()))
            );
            assert!(app.vault().is_some());
            let kept = RememberCheck::parse(&app.store.read(crate::remember_check::FILE).unwrap())
                .unwrap();
            assert_eq!(kept.waiting_until, Some(1_798_281_660_000));
            assert_eq!(app.remember_check().unwrap()["due"], false);
            app.lock();
            app.unlock(password).unwrap();
            assert_eq!(app.pin_status(), PinStatus::On);
            // The leaked passwords' service didn't answer: asked again at
            // the next unlock with the new one.
            assert!(app.check_state().unchecked);
        },
    );
}

#[test]
fn the_vectors_without_current_signature_is_what_the_reset_makes() {
    let v: Value =
        serde_json::from_str(include_str!("../../tests/vectors/recovery-code-v1.json")).unwrap();
    let vector = v["challenges"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["purpose"] == "without-current")
        .unwrap();
    let ben = &v["signingKeys"][0];
    assert_eq!(vector["signingKey"], ben["name"]);
    let values = &vector["values"];
    // As unlocked_reset.rs's save makes them: the request's id, the code's
    // proof hash and wrap, and the helper's fields empty.
    for empty in ["requestId", "recoveryCodeProofHash", "recoveryCodeWrap"] {
        assert_eq!(values[empty], "", "{empty}");
    }
    let hash = values_hash(&NewValues {
        master_password_hash: values["masterPasswordHash"].as_str().unwrap(),
        key: values["key"].as_str().unwrap(),
        kdf: values["kdf"].as_str().unwrap(),
        ..NewValues::default()
    });
    assert_eq!(hex(&hash), vector["hash"].as_str().unwrap());
    assert_eq!(
        kdf_text(&Kdf::Argon2id {
            iterations: 6,
            memory_mib: 64,
            parallelism: 4
        }),
        values["kdf"].as_str().unwrap()
    );
    let user_key = SymmetricKey::from_bytes(&unhex(ben["userKey"].as_str().unwrap())).unwrap();
    let user_id = vector["userId"].as_str().unwrap();
    let key = SigningKey::derive(&user_key, user_id).unwrap();
    let challenge: [u8; 32] = STANDARD
        .decode(vector["challenge"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let signature = key.sign(Purpose::WithoutCurrent, user_id, &challenge, &hash);
    assert_eq!(signature, vector["signature"].as_str().unwrap());
    assert!(proof_checks(
        &key.public_key(),
        Purpose::WithoutCurrent,
        user_id,
        &challenge,
        &hash,
        &signature
    ));
}

#[test]
fn a_new_master_password_is_refused_by_our_rules_and_a_policy_before_anything_is_sent() {
    signed_in(
        |s| {
            let org = s.sync["profile"]["organizations"][0]["id"].clone();
            s.sync["policies"] =
                json!([{"type":1,"enabled":true,"organizationId":org,"data":{"minLength":50}}]);
        },
        |app, password, state| {
            // The organization's policy came with the sign-in's sync.
            app.sync().unwrap();
            unlocked_with_pin(app, password);
            app.reset_challenge(false, None).unwrap();
            assert!(matches!(
                app.reset_new_password("short"),
                Err(Error::MasterPassword(crate::password_rules::Refusal::Short))
            ));
            assert!(matches!(
                app.reset_new_password("ana.lopez@example.test is my whole life"),
                Err(Error::MasterPassword(crate::password_rules::Refusal::Email))
            ));
            assert_eq!(
                app.reset_new_password(NEW),
                Err(Error::Recovery(
                    "Your organization requires at least 50 characters.".into()
                ))
            );
            // Nothing to save yet.
            app.reset_email_code(CODE).unwrap();
            assert_eq!(
                app.reset_save(Some(0), "123456"),
                Err(Error::Recovery(
                    "Choose your new master password first.".into()
                ))
            );
            assert!(state.lock().unwrap().bodies(RESET).is_empty());
            // A code that can't be one is refused here.
            assert_eq!(
                app.reset_email_code("   "),
                Err(Error::Recovery(EMAIL_CODE_REFUSALS[0].into()))
            );
        },
    );
}

#[test]
fn a_wait_of_none_signs_in_again_with_the_new_master_password() {
    signed_in(
        |s| s.saves = vec![(200, waiting("done"))],
        |app, password, state| {
            unlocked_with_pin(app, password);
            ready(app);
            let ResetSaved::SignedInAgain(said, step) = app.reset_save(Some(0), "123456").unwrap()
            else {
                panic!("saved at once");
            };
            assert_eq!(said["stage"], "done");
            assert_eq!(said["unlockedWith"], "pin");
            assert_eq!(step.unwrap(), Step::Done);
            // Signed in again: the token endpoint was asked after the save.
            let s = state.lock().unwrap();
            let after = s.sent.iter().rposition(|(_, p, _)| p == RESET).unwrap();
            assert!(s.sent[after..]
                .iter()
                .any(|(_, p, _)| p == "/identity/connect/token"));
            drop(s);
            // The PIN went with the old wrap, and the new master password
            // opens the kept vault; the old one doesn't.
            assert_eq!(app.pin_status(), PinStatus::Off);
            app.lock();
            assert_eq!(app.unlock(password), Err(Error::WrongPassword));
            app.unlock(NEW).unwrap();
            // The remember checks start again.
            let kept = RememberCheck::parse(&app.store.read(crate::remember_check::FILE).unwrap())
                .unwrap();
            assert_eq!((kept.passed, kept.waiting_until), (0, None));
        },
    );
}

#[test]
fn a_save_whose_answer_says_nothing_leaves_every_way_in_on_this_device() {
    use crate::app::Took;
    for (status, body, took) in [
        (400, refusal("Start again."), Took::No),
        (429, Value::Null, Took::No),
        (408, Value::Null, Took::Unsure),
        (503, refusal("Something went wrong."), Took::Unsure),
        (302, Value::Null, Took::Unsure),
        (0, Value::Null, Took::Unsure),
    ] {
        signed_in(
            |s| {
                s.providers = json!([]);
                s.saves = vec![(status, body)];
            },
            |app, password, state| {
                unlocked_with_pin(app, password);
                ready(app);
                let failed = app.reset_save(None, "").err().unwrap();
                assert_eq!(Took::of(&failed), took, "{status}: {failed:?}");
                assert_eq!(state.lock().unwrap().bodies(RESET).len(), 1, "{status}");
                app.lock();
                assert_eq!(app.unlock(NEW), Err(Error::WrongPassword), "{status}");
                app.unlock_with_pin(PIN).unwrap();
                app.lock();
                app.unlock(password).unwrap();
            },
        );
    }
}

#[test]
fn the_second_step_asked_again_is_its_offer_again_and_a_wrong_one_says_the_methods_words() {
    signed_in(
        |s| {
            s.providers = json!(["0", "3"]);
            s.providers2 = json!({"0": null, "3": {"Nfc": false}});
            s.saves = vec![
                (
                    400,
                    json!({"TwoFactorProviders":["3"],"TwoFactorProviders2":{"3":{"Nfc":true}},"message":"Two factor required.","error":"invalid_grant","error_description":"Two factor required."}),
                ),
                (
                    400,
                    refusal(
                        "Invalid TOTP code! Server time: 2026-12-23 10:41:00 UTC IP: 203.0.113.7",
                    ),
                ),
                (400, refusal("Invalid Yubikey OTP")),
                (
                    400,
                    refusal("That code didn't work. Check the email and try again."),
                ),
                (429, refusal("Too many requests")),
            ];
        },
        |app, password, _| {
            unlocked_with_pin(app, password);
            ready(app);
            let again = answered(app.reset_save(Some(0), "123456"));
            assert_eq!(again["stage"], "secondStep");
            assert_eq!(again["providers"], json!([3]));
            assert_eq!(again["yubikeyNfc"], true);
            // The authenticator isn't offered now.
            assert_eq!(
                app.reset_save(Some(0), "123456"),
                Err(Error::TwoStep(PICK_A_WAY))
            );
            let otp = "cccjgjgkhcbbirdrfdnlnghhfgrtnnlgedjlftrbdeut";
            // The server's own words for a wrong code quote its time and
            // this device's address: the method's words instead.
            app.personal.reset.as_mut().unwrap().offer.providers = vec![0, 3];
            assert_eq!(app.reset_save(Some(0), "123456"), Err(Error::WrongCode));
            assert_eq!(
                app.reset_save(Some(3), otp),
                Err(Error::TwoStep(YUBIKEY_NOT_TAKEN))
            );
            // A refusal of the reset's own is its sentence, and the reset
            // stays for another try.
            assert_eq!(
                app.reset_save(Some(3), otp),
                Err(Error::Recovery(
                    "That code didn't work. Check the email and try again.".into()
                ))
            );
            assert_eq!(
                app.reset_save(Some(3), otp),
                Err(Error::Recovery("Too many requests".into()))
            );
            assert!(app.personal.reset.is_some());
            // A YubiKey's code that can't be one is refused before sending.
            assert!(matches!(
                app.reset_save(Some(3), "not it"),
                Err(Error::TwoStep(_))
            ));
        },
    );
}

/// Where email codes to the account's own address are its only method, the
/// server lists no second step, and the reset's own code is all it takes
/// (L-d).
#[test]
fn the_resets_own_code_stands_for_email_codes_that_are_the_accounts_only_method() {
    signed_in(
        |s| {
            s.providers = json!([]);
            s.providers2 = json!({});
        },
        |app, password, state| {
            unlocked_with_pin(app, password);
            let answer = ready(app);
            assert_eq!(answer["secondStep"], false);
            assert_eq!(answer["providers"], json!([]));
            answered(app.reset_save(None, ""));
            let body = state.lock().unwrap().bodies(RESET).pop().unwrap();
            assert!(body.get("twoFactorProvider").is_none());
            assert!(body.get("twoFactorToken").is_none());
            assert_eq!(body["emailCode"], CODE);
        },
    );
}

#[test]
fn without_email_or_a_second_step_the_save_carries_neither() {
    signed_in(
        |s| {
            s.providers = json!([]);
            s.providers2 = json!({});
            s.email_to = Value::Null;
        },
        |app, password, state| {
            unlocked_with_pin(app, password);
            let answer = app.reset_challenge(false, None).unwrap();
            assert_eq!(
                (answer["sendsEmail"].clone(), answer["secondStep"].clone()),
                (json!(false), json!(false))
            );
            app.reset_new_password(NEW).unwrap();
            answered(app.reset_save(None, ""));
            let body = state.lock().unwrap().bodies(RESET).pop().unwrap();
            for absent in ["emailCode", "twoFactorProvider", "twoFactorToken"] {
                assert!(body.get(absent).is_none(), "{absent}");
            }
        },
    );
}

#[test]
fn on_a_server_with_email_the_code_comes_first() {
    signed_in(
        |s| s.providers = json!([]),
        |app, password, state| {
            unlocked_with_pin(app, password);
            app.reset_challenge(false, None).unwrap();
            app.reset_new_password(NEW).unwrap();
            assert_eq!(
                app.reset_save(None, ""),
                Err(Error::Recovery(EMAIL_CODE_REFUSALS[0].into()))
            );
            assert!(state.lock().unwrap().bodies(RESET).is_empty());
        },
    );
}

#[test]
fn a_security_keys_answer_goes_at_once_over_a_fresh_challenge() {
    use sha2::{Digest, Sha256};
    signed_in(
        |s| {
            s.providers = json!(["7"]);
            s.providers2 = json!({"7": key_options()});
        },
        |app, password, state| {
            unlocked_with_pin(app, password);
            ready(app);
            assert!(app.reset_save(Some(7), "typed").is_err());
            app.reset_key_request().unwrap();
            let request = app.reset_key_pending().unwrap();
            assert_eq!(request.origin, SERVER);
            let mut auth = Sha256::digest(request.rp_id.as_bytes()).to_vec();
            auth.extend([1, 0, 0, 0, 0]);
            let answer = crate::security_key::KeyAnswer {
                credential_id: vec![1, 2, 3],
                authenticator_data: auth,
                signature: vec![1],
                user_handle: None,
                used_app_id: false,
            };
            answered(app.reset_key_answer(&request, &answer));
            let body = state.lock().unwrap().bodies(RESET).pop().unwrap();
            assert_eq!(body["twoFactorProvider"], 7);
            assert!(body["twoFactorToken"] == request.token(&answer).unwrap());
            // Over the challenge the key's request came with.
            assert_eq!(state.lock().unwrap().challenges, 2);
            assert_eq!(body["challenge"], STANDARD.encode([2u8; 32]));
        },
    );
}

#[test]
fn duo_goes_by_the_resets_own_state() {
    signed_in(
        |s| {
            s.providers = json!(["2"]);
            s.providers2 = json!({"2": {"AuthUrl": duo_url()}});
        },
        |app, password, state| {
            unlocked_with_pin(app, password);
            ready(app);
            assert_eq!(app.reset_duo_address().unwrap(), duo_url());
            assert!(app
                .reset_duo_finish("passbundle://duo-callback?code=abc&state=another0000000000")
                .is_err());
            answered(
                app.reset_duo_finish(&format!("passbundle://duo-callback?code=abc&state={STATE}")),
            );
            let body = state.lock().unwrap().bodies(RESET).pop().unwrap();
            assert_eq!(body["twoFactorProvider"], 2);
            assert_eq!(body["twoFactorToken"], format!("abc|{STATE}"));
        },
    );
}

#[test]
fn the_challenges_refusals_are_the_servers_sentences() {
    for words in [
        "This account is set to Strict, so this way back is off.",
        "Your master password can't be set this way yet. Your account needs one unlock with its master password in an up-to-date PassBundle app first.",
        "A new master password is already waiting to take effect. Cancel it first if you want to set another.",
        "This session started with another device's approval or an API key, so it can't set a new master password. Use a device you signed in to with your master password or single sign-on.",
    ] {
        signed_in(
            |s| s.challenge_refused = Some((400, refusal(words))),
            |app, password, _| {
                unlocked_with_pin(app, password);
                assert_eq!(app.reset_challenge(false, None), Err(Error::Recovery(words.into())));
                // Nothing was taken: the next try needs no new unlock.
                app.reset_challenge(false, None).unwrap();
            },
        );
    }
}

#[test]
fn every_unlock_made_for_it_says_what_it_was_and_confirms_no_approval() {
    signed_in(
        |_| {},
        |app, password, _| {
            let key = app.vault().unwrap().user_key().clone();
            // The PIN typed again while open: a wrong one counts as a try.
            app.set_pin(password, PIN).unwrap();
            assert_eq!(
                app.confirm_reset_with_pin("0000"),
                Err(Error::WrongPin { left: 4 })
            );
            app.confirm_reset_with_pin(PIN).unwrap();
            assert_eq!(
                app.reset_challenge(false, None).unwrap()["unlockedWith"],
                "pin"
            );
            app.reset_leave();
            // The PIN typed in the reset's dialog on the lock screen.
            app.lock();
            app.unlock_for_reset_with_pin(PIN).unwrap();
            assert_eq!(
                app.reset_challenge(false, None).unwrap()["unlockedWith"],
                "pin"
            );
            app.reset_leave();
            // The reset's own biometric prompt, locked and open. Neither
            // confirms a sign-in's approval.
            app.lock();
            app.unlock_for_reset_with_key(key.clone()).unwrap();
            assert_eq!(
                app.reset_challenge(false, None).unwrap()["unlockedWith"],
                "biometric"
            );
            app.reset_leave();
            app.confirm_reset_with_key(key.clone()).unwrap();
            assert!(app.confirmed.is_none());
            assert_eq!(
                app.reset_challenge(false, None).unwrap()["unlockedWith"],
                "biometric"
            );
            app.reset_leave();
            // Another account's key, or one out of date, proves nothing.
            assert!(app
                .confirm_reset_with_key(SymmetricKey::generate())
                .is_err());
            assert!(app.reset_challenge(false, None).is_err());
            // The master password typed proves nothing for it.
            app.lock();
            app.unlock(password).unwrap();
            assert!(app.reset_challenge(false, None).is_err());
        },
    );
}

#[test]
fn the_remember_clock_starts_at_the_first_ask_and_a_right_master_password_resets_it() {
    signed_in(
        |_| {},
        |app, password, _| {
            // The sign-in with the master password started it.
            let file = crate::remember_check::FILE;
            let kept = |app: &App| RememberCheck::parse(&app.store.read(file).unwrap()).unwrap();
            assert_eq!(kept(app).passed, 0);
            assert_eq!(app.remember_check().unwrap()["due"], false);
            // Three days on: due.
            let three_days_ago = crate::remember_check::millis(SystemTime::now()) - 3 * 86_400_000;
            let mut check = kept(app);
            check.from = three_days_ago;
            app.store.write(file, &check.text()).unwrap();
            assert_eq!(app.remember_check().unwrap()["due"], true);
            // Not now: not again today.
            app.remember_check_not_now().unwrap();
            assert_eq!(app.remember_check().unwrap()["due"], false);
            // The master password typed: passed, the next in a month.
            app.lock();
            app.unlock(password).unwrap();
            assert_eq!(kept(app).passed, 1);
            assert_eq!(kept(app).not_now, None);
            assert_eq!(app.remember_check().unwrap()["due"], false);
            // Nothing kept: it starts at the first ask.
            app.store.remove(file);
            assert_eq!(app.remember_check().unwrap()["due"], false);
            assert_eq!(kept(app).passed, 0);
        },
    );
}

#[test]
fn a_new_master_password_set_here_starts_the_remember_clock_again() {
    signed_in(
        |_| {},
        |app, password, _| {
            let file = crate::remember_check::FILE;
            let mut check = RememberCheck::parse(&app.store.read(file).unwrap()).unwrap();
            check.passed = 2;
            app.store.write(file, &check.text()).unwrap();
            assert_eq!(
                app.change_master_password(password, NEW).unwrap(),
                Step::Done
            );
            let after = RememberCheck::parse(&app.store.read(file).unwrap()).unwrap();
            assert_eq!(after.passed, 0);
        },
    );
}

#[test]
fn a_week_after_skipping_the_skips_line_takes_the_nudges_place_for_a_week() {
    let skipped_days_ago = |app: &App, days: i64| {
        let day = Date::today().plus_days(-days).unwrap();
        app.store.write("two-step-skipped", &day.iso()).unwrap();
    };
    signed_in(
        |s| s.nudge = json!({"show": true, "nudge": "setUp"}),
        |app, _, state| {
            // No skip here: the usual nudge.
            assert_eq!(
                app.two_step_lines(),
                json!({"twoStepNudge":"setUp","twoStepSkipped":null,"twoStepCheckup":null})
            );
            // Its first week: the usual nudge.
            skipped_days_ago(app, 6);
            assert_eq!(
                app.two_step_lines(),
                json!({"twoStepNudge":"setUp","twoStepSkipped":null,"twoStepCheckup":null})
            );
            // Its second: the line in the server's form.
            skipped_days_ago(app, 7);
            assert_eq!(
                app.two_step_lines(),
                json!({"twoStepNudge":null,"twoStepSkipped":"withEmail","twoStepCheckup":null})
            );
            state.lock().unwrap().config = json!({"sendsEmail": false, "newDeviceCheck": true});
            assert_eq!(app.two_step_lines()["twoStepSkipped"], "noEmail");
            state.lock().unwrap().config = json!({"sendsEmail": true, "newDeviceCheck": false});
            assert_eq!(app.two_step_lines()["twoStepSkipped"], "checkOff");
            // A server that doesn't say: both on.
            state.lock().unwrap().config = Value::Null;
            assert_eq!(app.two_step_lines()["twoStepSkipped"], "withEmail");
            // Not now: the skip goes, and the usual nudge from then on.
            app.two_step_skipped_not_now();
            assert_eq!(app.two_step_lines()["twoStepNudge"], "setUp");
            // After its week: the usual nudge, and the skip goes.
            skipped_days_ago(app, 14);
            assert_eq!(app.two_step_lines()["twoStepNudge"], "setUp");
            assert!(app.store.read("two-step-skipped").is_none());
            // No nudge from the server (a second step set up, say): neither,
            // and the skip stays.
            skipped_days_ago(app, 8);
            state.lock().unwrap().nudge = json!({"show": false, "nudge": null});
            assert_eq!(
                app.two_step_lines(),
                json!({"twoStepNudge":null,"twoStepSkipped":null,"twoStepCheckup":null})
            );
            assert!(app.store.read("two-step-skipped").is_some());
            // Email codes since: the stronger nudge, and the skip goes.
            state.lock().unwrap().nudge = json!({"show": false, "nudge": "stronger"});
            assert_eq!(app.two_step_lines()["twoStepNudge"], "stronger");
            assert!(app.store.read("two-step-skipped").is_none());
        },
    );
}

#[test]
fn the_check_up_comes_with_the_lines_while_its_due() {
    signed_in(
        |s| s.checkup = Some(json!({"due": true, "providers": [0, 7]})),
        |app, _, state| {
            let lines = app.two_step_lines();
            assert_eq!(lines["twoStepCheckup"]["providers"], json!([0, 7]));
            assert_eq!(
                lines["twoStepCheckup"]["securityKey"],
                json!(crate::security_key::here())
            );
            // Not now: not again today, on this device.
            app.two_step_checkup_not_now().unwrap();
            assert_eq!(app.two_step_lines()["twoStepCheckup"], Value::Null);
            app.store.remove("checkup-date");
            state.lock().unwrap().checkup = Some(json!({"due": false, "providers": [0]}));
            assert_eq!(app.two_step_lines()["twoStepCheckup"], Value::Null);
            // A code as a sign-in takes it, before anything is sent.
            assert!(matches!(
                app.two_step_checkup_answer(two_step::YUBIKEY, "not a yubikey"),
                Err(Error::TwoStep(_))
            ));
        },
    );
}

/// Only the reset's own prompt is the unlock made for it (the review,
/// RA-R7): an ordinary PIN or biometric unlock, or a biometric confirmation
/// of a sign-in's approval, in the last 2 minutes isn't, so a screen that
/// asked for the challenge without the reset's prompt would be refused.
#[test]
fn an_ordinary_unlock_or_approval_is_not_the_unlock_made_for_a_reset() {
    signed_in(
        |_| {},
        |app, password, state| {
            let key = app.vault().unwrap().user_key().clone();
            app.set_pin(password, PIN).unwrap();
            app.lock();
            app.unlock_with_pin(PIN).unwrap();
            assert_eq!(
                app.reset_challenge(false, None),
                Err(Error::Recovery(UNLOCK_AGAIN.into()))
            );
            app.lock();
            app.unlock_with_key(key.clone()).unwrap();
            assert_eq!(
                app.reset_challenge(false, None),
                Err(Error::Recovery(UNLOCK_AGAIN.into()))
            );
            app.confirm_approval_with_key(key).unwrap();
            assert_eq!(
                app.reset_challenge(false, None),
                Err(Error::Recovery(UNLOCK_AGAIN.into()))
            );
            // The approval's confirmation is still the approval's.
            assert!(app.confirmed.is_some());
            assert!(state.lock().unwrap().bodies(CHALLENGE).is_empty());
        },
    );
}

/// The server no longer says the reset's own code stands for the second
/// step (passbundle-server#157): beside another method it doesn't offer
/// email codes to the account's own address at all, so the core offers what
/// the server lists and sends a second step only with its own code. An
/// older server's `KeykeeperSameCode` is never read: its email method is
/// offered like any other, and needs its code.
#[test]
fn the_reset_offers_the_servers_methods_as_listed_and_never_sends_one_without_its_code() {
    signed_in(
        |s| {
            s.providers = json!(["0"]);
            s.providers2 = json!({"0": null});
        },
        |app, password, state| {
            unlocked_with_pin(app, password);
            let answer = ready(app);
            assert_eq!(answer["secondStep"], true);
            assert_eq!(answer["providers"], json!([0]));
            assert_eq!(app.reset_save(None, ""), Err(Error::TwoStep(PICK_A_WAY)));
            assert_eq!(
                app.reset_save(Some(1), "87654321"),
                Err(Error::TwoStep(PICK_A_WAY))
            );
            assert!(state.lock().unwrap().bodies(RESET).is_empty());
            answered(app.reset_save(Some(0), "123456"));
            let body = state.lock().unwrap().bodies(RESET).pop().unwrap();
            assert_eq!(
                (
                    body["twoFactorProvider"].clone(),
                    body["twoFactorToken"].clone()
                ),
                (json!(0), json!("123456"))
            );
        },
    );
    signed_in(
        |s| {
            s.providers = json!(["0", "1"]);
            s.providers2 =
                json!({"0": null, "1": {"Email": "an**@example.test", "KeykeeperSameCode": true}});
        },
        |app, password, state| {
            unlocked_with_pin(app, password);
            let answer = ready(app);
            assert_eq!(answer["secondStep"], true);
            assert_eq!(answer["providers"], json!([0, 1]));
            assert_eq!(app.reset_save(None, ""), Err(Error::TwoStep(PICK_A_WAY)));
            assert_eq!(app.reset_save(Some(1), " "), Err(Error::WrongCode));
            assert!(state.lock().unwrap().bodies(RESET).is_empty());
            answered(app.reset_save(Some(1), "87654321"));
            let body = state.lock().unwrap().bodies(RESET).pop().unwrap();
            assert_eq!(
                (
                    body["twoFactorProvider"].clone(),
                    body["twoFactorToken"].clone()
                ),
                (json!(1), json!("87654321"))
            );
        },
    );
}

/// When a new master password turns this device's PIN off, the vault says
/// so once (the lead's call in W3-2's fix round; "Settled in our apps"):
/// changed here, set by a reset whose wait was none, or changed elsewhere
/// and found when the PIN no longer fits the kept vault. Nothing is noted
/// on a device that had no PIN, and setting a PIN again lets it go.
#[test]
fn a_new_master_password_that_turns_the_pin_off_is_noted_once() {
    signed_in(
        |s| s.saves = vec![(200, waiting("done"))],
        |app, password, _| {
            assert!(!app.pin_turned_off());
            // Changed here.
            app.set_pin(password, PIN).unwrap();
            assert_eq!(
                app.change_master_password(password, NEW).unwrap(),
                Step::Done
            );
            assert_eq!(app.pin_status(), PinStatus::Off);
            assert!(app.pin_turned_off());
            app.pin_turned_off_said();
            assert!(!app.pin_turned_off());
            // No PIN, nothing to say.
            assert_eq!(
                app.change_master_password(NEW, password).unwrap(),
                Step::Done
            );
            assert!(!app.pin_turned_off());
            // A reset from this device whose wait was none.
            unlocked_with_pin(app, password);
            ready(app);
            let ResetSaved::SignedInAgain(_, step) = app.reset_save(Some(0), "123456").unwrap()
            else {
                panic!("saved at once");
            };
            assert_eq!(step.unwrap(), Step::Done);
            assert!(app.pin_turned_off());
            // A new PIN lets the line go.
            app.set_pin(NEW, PIN).unwrap();
            assert!(!app.pin_turned_off());
            // Changed elsewhere: the kept vault's key isn't the one the PIN
            // was made for any more.
            app.lock();
            let mut sync: Value = serde_json::from_str(&app.store.sync().unwrap()).unwrap();
            let other = SymmetricKey::generate();
            sync["profile"]["key"] = other.encrypt(&other.to_bytes()).to_string().into();
            app.store.save_sync(&sync.to_string()).unwrap();
            assert_eq!(app.unlock_with_pin(PIN), Err(Error::NoPin));
            assert!(app.pin_turned_off());
        },
    );
}

/// The PIN line says why only where the core knows it (the recheck's
/// RA2-5): a master password changed here, or by a reset here, is said as
/// such; a PIN found out of date at an unlock, which a new master password,
/// new sign-in settings, or a new key elsewhere all cause, is said neutrally.
#[test]
fn the_pin_line_names_why_only_where_the_core_knows_it() {
    signed_in(
        |s| s.saves = vec![(200, waiting("done"))],
        |app, password, _| {
            let why = |app: &App| -> Value {
                let note = app.store.read(crate::pin::TURNED_OFF).expect("noted");
                serde_json::from_str::<Value>(&note).unwrap()["why"].clone()
            };
            app.set_pin(password, PIN).unwrap();
            app.change_master_password(password, NEW).unwrap();
            assert_eq!(why(app), "masterPassword");
            // A reset whose wait was none.
            app.set_pin(NEW, PIN).unwrap();
            app.change_master_password(NEW, password).unwrap();
            app.pin_turned_off_said();
            unlocked_with_pin(app, password);
            ready(app);
            assert!(matches!(
                app.reset_save(Some(0), "123456").unwrap(),
                ResetSaved::SignedInAgain(..)
            ));
            assert_eq!(why(app), "masterPassword");
            // Out of date at an unlock: the cause isn't known here.
            app.pin_turned_off_said();
            app.set_pin(NEW, PIN).unwrap();
            app.lock();
            let mut sync: Value = serde_json::from_str(&app.store.sync().unwrap()).unwrap();
            let other = SymmetricKey::generate();
            sync["profile"]["key"] = other.encrypt(&other.to_bytes()).to_string().into();
            app.store.save_sync(&sync.to_string()).unwrap();
            assert_eq!(app.unlock_with_pin(PIN), Err(Error::NoPin));
            assert_eq!(why(app), Value::Null);
        },
    );
}
