//! The first part of "Getting back into a personal account" against an
//! in-memory stand-in. It sees the HTTP requests, including the sign-in
//! after changing a password, without needing a socket or an external site.

use super::*;
use crate::accounts::Accounts;
use crate::net::pretend::answering;
use crate::recovery_code::{self, open_wrap};
use crate::secrets::MemorySecretStore;
use crate::user_key_signing::{proof_checks, register_hash, Purpose, SigningKey};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

pub(super) const SERVER: &str = "https://vault.example.test";
const SETTINGS: &str = "/api/keykeeper/recovery";
const SIGNING: &str = "/api/keykeeper/user-key-signing-key";
const SECRET: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub(super) fn vectors() -> Value {
    serde_json::from_str(include_str!("../../tests/vectors/core-v1.json")).unwrap()
}
fn settings() -> Value {
    json!({"code":{"createdAt":"today"},"waits":{
        "code":{"hours":72,"lowered":{"hours":0,"takesEffect":"later"}},
        "secondStep":{"hours":168,"lowered":null}},
        "strict":{"on":false,"passkeyOnly":false,"turningOff":null,"passkeyOnlyTurningOff":null,"policy":"members","organization":null},
        "sendsEmail":true})
}
pub(super) struct Folder(pub(super) PathBuf);
impl Folder {
    pub(super) fn new() -> Self {
        Self(std::env::temp_dir().join(format!("pb-personal-{}", uuid::Uuid::new_v4())))
    }
}
impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// One server per test. Unrecognized paths get a refusal, never the network.
pub(super) struct StandIn {
    pub(super) sync: Value,
    pub(super) sent: Vec<(String, String, Value)>,
    pub(super) refusal: Option<(u16, Value)>,
    recovered: Value,
    pub(super) second: bool,
    pub(super) expired: bool,
    /// What a refresh is answered instead of a new token.
    pub(super) refresh_says: Option<(u16, String)>,
    /// What a sync is answered instead, once.
    pub(super) sync_says: Option<(u16, String)>,
    /// What a new master password is answered instead, once the server has
    /// it (0: the connection drops), and a sign-in with it.
    password_says: Option<(u16, String)>,
    sign_in_says: Option<(u16, String)>,
    remembered: bool,
    checkups: usize,
    /// `GET /api/emergency-access/trusted`'s answer, or None for a server
    /// that doesn't have the route.
    trusted: Option<Value>,
    /// `GET /api/keykeeper/way-back`'s answer, or None for a server that
    /// doesn't have the route.
    way_back: Option<(u16, Value)>,
    /// Where the history's and the waiting list's places come from.
    location_source: Value,
    /// The waiting list's open requests and what ended lately.
    waiting: (Value, Value),
    /// "This wasn't me"'s answer about `request-1`.
    not_me: Value,
}
impl StandIn {
    fn new() -> Self {
        Self {
            sync: vectors()["sync"].take(),
            sent: vec![],
            refusal: None,
            recovered: Value::Null,
            second: false,
            expired: false,
            refresh_says: None,
            sync_says: None,
            password_says: None,
            sign_in_says: None,
            remembered: false,
            checkups: 0,
            not_me: json!({"signedOut":"Phone","mustChangePassword":true,"newPasswordSet":false}),
            // A confirmed contact for View, and one for Takeover that only
            // accepted: neither can take the account over.
            trusted: Some(json!({"data":[{"type":0,"status":2},{"type":1,"status":1}]})),
            way_back: None,
            location_source: Value::Null,
            waiting: (json!([]), json!([])),
        }
    }
    fn reply(&mut self, method: &str, path: &str, text: &str) -> (u16, String) {
        let body: Value = serde_json::from_str(text).unwrap_or_default();
        self.sent.push((method.into(), path.into(), body.clone()));
        if path.starts_with("/range/") {
            return (0, String::new());
        }
        let answer = match path {
            "/api/config" => json!({"version":"2026"}),
            "/identity/accounts/prelogin" => vectors()["account"]["pbkdf2"]["prelogin"].take(),
            "/identity/accounts/register/send-verification-email" => json!("a.b.c"),
            "/identity/accounts/register/finish" => {
                if let Some((status, v)) = self.refusal.take() {
                    return (status, v.to_string());
                }
                self.sync = json!({"profile":{"id":"new-user","email":body["email"],"name":"Ana",
                  "key":body["userSymmetricKey"],"privateKey":body["userAsymmetricKeys"]["encryptedPrivateKey"],
                  "keykeeperKemPublicKey":body["keykeeperKemPublicKey"],"keykeeperKemPrivateKey":body["keykeeperKemPrivateKey"],
                  "organizations":[]},"ciphers":[],"folders":[],"collections":[],"policies":[],"sends":[]});
                json!({"object":"registerFinish"})
            }
            "/identity/connect/token" => {
                if self.expired {
                    assert!(text.contains("grant_type=refresh_token"));
                    return (400, json!({"error":"invalid_grant"}).to_string());
                }
                if text.contains("grant_type=refresh_token") {
                    if let Some(says) = &self.refresh_says {
                        return says.clone();
                    }
                }
                if text.contains("grant_type=password") {
                    if let Some(says) = self.sign_in_says.take() {
                        return says;
                    }
                }
                if self.second && text.contains("grant_type=password") {
                    return (
                        400,
                        json!({"TwoFactorProviders":["0"],"TwoFactorProviders2":{"0":null}})
                            .to_string(),
                    );
                }
                self.remembered = text.contains("twoFactorProvider=5")
                    && text.contains("twoFactorToken=remembered");
                json!({"access_token":"a.b.c","expires_in":3600,"refresh_token":"next","TwoFactorToken":"remembered","Key":self.sync["profile"]["key"],"KeykeeperRecovered":self.recovered})
            }
            "/api/sync" => match self.sync_says.take() {
                Some(says) => return says,
                None => self.sync.clone(),
            },
            _ if self.refusal.is_some() => {
                let (status, v) = self.refusal.take().unwrap();
                return (status, v.to_string());
            }
            "/api/keykeeper/user-key-signing-key/challenge" => {
                json!({"challenge":STANDARD.encode([9u8;32])})
            }
            SIGNING => json!({"registered":true}),
            "/api/emergency-access/trusted" => match &self.trusted {
                Some(list) => list.clone(),
                None => return (404, "{}".into()),
            },
            "/api/keykeeper/way-back" => match &self.way_back {
                Some((status, said)) => return (*status, said.to_string()),
                None => return (404, "{}".into()),
            },
            "/api/keykeeper/recovery/waiting" => {
                let (data, recent) = self.waiting.clone();
                json!({"data":data,"recent":recent,"waits":settings()["waits"],"notice":null,"serverDate":"now","locationSource":self.location_source})
            }
            "/api/auth-requests/pending" => json!({"data":[]}),
            "/api/keykeeper/organizations/two-step-needed" => {
                json!({"data":[{"organizationId":"o1","name":"Contoso"}]})
            }
            "/api/keykeeper/recovery/requests/request-1/cancel" => {
                json!({"id":"request-1","canceled":true,"kind":"code","device":null,"afterRelease":true})
            }
            "/api/keykeeper/recovered/request-1/not-me" => self.not_me.clone(),
            "/api/keykeeper/sign-ins" => {
                json!({"signedIn":[],"data":[],"locationSource":self.location_source,"keptDays":90})
            }
            _ if path.ends_with("/sign-out") => json!({"signedOut":"Phone"}),
            _ if path.starts_with(SETTINGS) => settings(),
            "/api/accounts/password" => {
                if let Some(says) = self.password_says.take() {
                    return says;
                }
                self.sync["profile"]["key"] = body["key"].clone();
                Value::Null
            }
            "/api/keykeeper/two-step-checkup" if method == "GET" => {
                json!({"due":true,"providers":[0,7]})
            }
            "/api/keykeeper/two-step-checkup" => {
                self.checkups += 1;
                if body.get("twoFactorToken").is_none() {
                    return (400,json!({"TwoFactorProviders":["7"],"TwoFactorProviders2":{"7":{"challenge":STANDARD.encode([7u8;32]),"rpId":"vault.example.test","allowCredentials":[{"id":"AQID","type":"public-key"}]}}}).to_string());
                }
                json!({"works":body["twoFactorProvider"]==7})
            }
            "/api/two-factor/get-authenticator" => {
                json!({"authenticator":{"enabled":false,"key":SECRET},"userVerificationToken":"verified"})
            }
            "/api/two-factor/authenticator" => {
                json!({"authenticator":{"enabled":true,"key":SECRET},"keykeeperRecoveryCode":"once"})
            }
            _ => return (404, "{}".into()),
        };
        (200, answer.to_string())
    }
}
pub(super) type StateOfServer = Arc<Mutex<StandIn>>;
pub(super) fn server(test: impl FnOnce(StateOfServer, &Folder)) {
    let folder = Folder::new();
    let state = Arc::new(Mutex::new(StandIn::new()));
    let answering_state = state.clone();
    answering(
        move |m, p, b| answering_state.lock().unwrap().reply(m, p, b),
        || test(state, &folder),
    );
}

pub(super) fn sample(test: impl FnOnce(&mut App, &str, StateOfServer)) {
    server(|state, folder| {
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
    });
}

fn last(state: &StateOfServer, method: &str, path: &str) -> Value {
    let s = state.lock().unwrap();
    let (m, p, body) = s.sent.last().unwrap();
    assert_eq!(m, method);
    assert_eq!(p, path);
    body.clone()
}

#[test]
fn signing_once_per_password_unlock() {
    sample(|app, password, state| {
        let vault = app.vault().unwrap();
        let id = vault.user_id.clone();
        let key = SigningKey::derive(vault.user_key(), &id).unwrap();
        assert_eq!(app.signing_key_check()["outcome"], "registered");
        let body = last(&state, "PUT", SIGNING);
        assert!(body["masterPasswordHash"] == vectors()["account"]["pbkdf2"]["loginHash"]);
        assert_eq!(body["publicKey"], key.public_key_text());
        assert_eq!(body["challenge"], STANDARD.encode([9u8; 32]));
        assert!(proof_checks(
            &key.public_key(),
            Purpose::Register,
            &id,
            &[9; 32],
            &register_hash(&key.public_key()),
            body["signature"].as_str().unwrap()
        ));
        state.lock().unwrap().sent.clear();
        assert_eq!(app.signing_key_check()["outcome"], "nothing");
        assert!(state.lock().unwrap().sent.is_empty());
        for (stored, expected) in [
            (key.public_key_text(), "same"),
            ("different".into(), "registered"),
        ] {
            state.lock().unwrap().sync["profile"]["keykeeperSigningKey"] = stored.into();
            app.lock();
            app.unlock(password).unwrap();
            app.sync().unwrap();
            state.lock().unwrap().sent.clear();
            assert_eq!(app.signing_key_check()["outcome"], expected);
            assert_eq!(
                state.lock().unwrap().sent.len(),
                if expected == "same" { 0 } else { 2 }
            );
        }
        app.set_pin(password, "2580").unwrap();
        app.lock();
        app.unlock_with_pin("2580").unwrap();
        state.lock().unwrap().sent.clear();
        assert_eq!(app.signing_key_check()["outcome"], "nothing");
        assert!(state.lock().unwrap().sent.is_empty());
    });
}

#[test]
fn a_refused_registration_waits_for_another_password() {
    sample(|app, password, state| {
        state.lock().unwrap().refusal = Some((429, json!({"message":"Wait a bit."})));
        assert_eq!(
            app.signing_key_check(),
            json!({"outcome":"failed","why":"Wait a bit."})
        );
        assert_eq!(app.signing_key_check()["outcome"], "nothing");
        app.lock();
        app.unlock(password).unwrap();
        // Without the unlock's sync (offline), nothing is asked, and the
        // core isn't held while a server doesn't answer.
        state.lock().unwrap().sent.clear();
        assert_eq!(app.signing_key_check()["outcome"], "nothing");
        assert!(state.lock().unwrap().sent.is_empty());
        app.lock();
        app.unlock(password).unwrap();
        app.sync().unwrap();
        assert_eq!(app.signing_key_check()["outcome"], "registered");
    });
}

#[test]
fn settings_bodies_and_sheet_lifetime() {
    sample(|app, password, state| {
        let hash = &vectors()["account"]["pbkdf2"]["loginHash"];
        let mut page = settings();
        page["organizationRecovery"] = false.into();
        page["waitingFor"] = Value::Null;
        page["onlyOwnerOf"] = json!([]);
        page["legacyTakeover"] = false.into();
        assert_eq!(app.recovery_settings().unwrap(), page);
        {
            let sent = &state.lock().unwrap().sent;
            let asked: Vec<_> = sent
                .iter()
                .map(|(m, p, _)| (m.as_str(), p.as_str()))
                .collect();
            assert_eq!(
                asked,
                [
                    ("GET", SETTINGS),
                    ("GET", "/api/keykeeper/way-back"),
                    ("GET", "/api/emergency-access/trusted")
                ]
            );
        }
        assert_eq!(app.recovery_set_waits(password, 0, -1).unwrap(), settings());
        assert!(
            last(&state, "PUT", "/api/keykeeper/recovery/waits")
                == json!({"masterPasswordHash":hash,"code":0})
        );
        app.recovery_set_waits(password, -1, 2160).unwrap();
        assert!(
            last(&state, "PUT", "/api/keykeeper/recovery/waits")
                == json!({"masterPasswordHash":hash,"secondStep":2160})
        );
        let code = app.recovery_new_code(password).unwrap();
        let secrets = recovery_code::secrets(&code).unwrap();
        assert_eq!(app.recovery_new_code_save().unwrap(), settings());
        let body = last(&state, "POST", "/api/keykeeper/recovery/code");
        assert!(
            body["masterPasswordHash"] == *hash
                && body["recoveryCodeProofHash"] == recovery_code::proof_hash(&secrets.proof)
        );
        let user = open_wrap(
            body["recoveryCodeWrap"].as_str().unwrap(),
            &secrets.wrap_key,
        )
        .unwrap();
        assert!(user == *app.vault().unwrap().user_key());
        assert!(app.recovery_new_code_save().is_err());
        assert_eq!(app.recovery_code_off(password).unwrap(), settings());
        assert!(
            last(&state, "DELETE", "/api/keykeeper/recovery/code")
                == json!({"masterPasswordHash":hash})
        );
        assert_eq!(app.recovery_strict_on(password).unwrap(), settings());
        assert!(
            last(&state, "PUT", "/api/keykeeper/recovery/strict")
                == json!({"masterPasswordHash":hash,"passkeyOnly":false})
        );
        assert_eq!(app.recovery_strict_off(password, true).unwrap(), settings());
        assert!(
            last(&state, "POST", "/api/keykeeper/recovery/strict/off")
                == json!({"masterPasswordHash":hash,"passkeyOnly":true})
        );
        app.recovery_new_code(password).unwrap();
        app.recovery_new_code_drop();
        assert!(app.recovery_new_code_save().is_err());
        app.recovery_new_code(password).unwrap();
        app.lock();
        assert!(app.recovery_new_code_save().is_err());
    });
}

/// Strict's switch says a legacy contact can still take the account over
/// only where one can: named for Takeover, and confirmed, waiting, or
/// approved, as the web vault decides it.
#[test]
fn a_legacy_contact_who_can_take_over_is_said() {
    sample(|app, _, state| {
        let line = |app: &mut App| app.recovery_settings().unwrap()["legacyTakeover"].clone();
        assert_eq!(line(app), json!(false));
        for (contacts, can) in [
            (json!([{"type":1,"status":2}]), true),
            (json!([{"type":1,"status":3}]), true),
            (json!([{"type":1,"status":4}]), true),
            (json!([{"type":1,"status":0},{"type":0,"status":4}]), false),
            (json!([]), false),
            (json!({"no":"list"}), false),
        ] {
            state.lock().unwrap().trusted = Some(json!({"data":contacts}));
            assert_eq!(line(app), json!(can), "{contacts}");
        }
        // A server without the route: the page, without the line.
        state.lock().unwrap().trusted = None;
        assert_eq!(line(app), json!(false));
    });
}

/// Who in an organization could reset the master password is the server's
/// word (`GET /api/keykeeper/way-back`), never the enrollment alone: a
/// company's only owner is enrolled, and nobody can reset hers.
#[test]
fn an_organizations_reset_is_promised_only_where_someone_could() {
    sample(|app, _, state| {
        state.lock().unwrap().sync["profile"]["organizations"][0]["resetPasswordEnrolled"] =
            true.into();
        app.sync().unwrap();
        let mut says = |answer: Option<(u16, Value)>| {
            state.lock().unwrap().way_back = answer;
            let page = app.recovery_settings().unwrap();
            json!([
                page["organizationRecovery"],
                page["waitingFor"],
                page["onlyOwnerOf"]
            ])
        };
        let said = |ways: Value, waiting: Value, alone: Value| {
            json!({ "known": true, "ways": ways, "strict": false, "waitingFor": waiting,
                "onlyOwnerOf": alone, "none": false, "remind": false })
        };
        let alone = json!([{ "id": "o1", "name": "Harbor Dental" }]);
        let nothing = json!([false, null, []]);

        // The only owner of a company.
        assert_eq!(
            says(Some((200, said(json!([]), Value::Null, alone.clone())))),
            json!([false, null, ["Harbor Dental"]])
        );
        // Someone there could.
        assert_eq!(
            says(Some((
                200,
                said(json!(["code", "organization"]), Value::Null, json!([]))
            ))),
            json!([true, null, []])
        );
        // Another way in is no organization's.
        assert_eq!(
            says(Some((
                200,
                said(json!(["code", "legacyContact"]), Value::Null, json!([]))
            ))),
            nothing
        );
        // Someone there could, once they're let in.
        assert_eq!(
            says(Some((
                200,
                said(json!([]), json!("Harbor Dental"), json!([]))
            ))),
            json!([false, "Harbor Dental", []])
        );
        // One company covers them, and another is only theirs.
        assert_eq!(
            says(Some((
                200,
                said(json!(["organization"]), Value::Null, alone)
            ))),
            json!([true, null, ["Harbor Dental"]])
        );

        // A server that hasn't the address, can't be reached, is in trouble,
        // answers something else, or doesn't say who's asking: no promise,
        // and still the page.
        let mut unknown = said(json!(["organization"]), json!("Harbor Dental"), json!([]));
        unknown["known"] = false.into();
        for answer in [
            None,
            Some((0, Value::Null)),
            Some((503, json!({}))),
            Some((200, json!("a page"))),
            Some((200, json!({ "ways": ["organization"] }))),
            Some((200, unknown)),
        ] {
            assert_eq!(says(answer.clone()), nothing, "{answer:?}");
        }
    });
}

/// A location database's credit may have no address of its own (the
/// API's `locationSource.url` is a string or null): the history and the
/// waiting list still read.
#[test]
fn a_credit_without_its_address() {
    sample(|app, _, state| {
        for source in [
            json!({"name":"IP Geolocation by DB-IP","url":null}),
            json!({"name":"IP Geolocation by DB-IP","url":"https://db-ip.com"}),
            Value::Null,
        ] {
            state.lock().unwrap().location_source = source.clone();
            assert_eq!(app.sign_ins().unwrap()["locationSource"], source);
            assert_eq!(app.recovery_waiting().unwrap()["locationSource"], source);
        }
        for refused in [
            json!({"url":"https://db-ip.com"}),
            json!({"name":7,"url":null}),
        ] {
            state.lock().unwrap().location_source = refused;
            assert!(app.sign_ins().is_err());
            assert!(app.recovery_waiting().is_err());
        }
    });
}

#[test]
fn refusals_before_and_after_sending() {
    sample(|app, password, state| {
        for result in [
            app.recovery_set_waits("bad", 0, 0),
            app.recovery_code_off("bad"),
            app.recovery_strict_on("bad"),
            app.recovery_strict_off("bad", false),
        ] {
            assert_eq!(result, Err(Error::WrongPassword));
        }
        assert!(matches!(
            app.recovery_new_code("bad"),
            Err(Error::WrongPassword)
        ));
        assert!(app.recovery_set_waits(password, 2161, 0).is_err());
        assert!(app.recovery_set_waits(password, 0, -2).is_err());
        assert!(app.recovery_cancel("../elsewhere").is_err());
        assert!(state.lock().unwrap().sent.is_empty());
        let refusals = [
            (
                400,
                json!({"message":"First.","error_description":"Other."}),
                "First.",
            ),
            (
                429,
                json!({"message":"","error_description":"Second."}),
                "Second.",
            ),
            (
                401,
                json!({"ErrorModel":{"Message":"Your session has ended, so nothing was saved. Sign in again."}}),
                "Your session has ended, so nothing was saved. Sign in again.",
            ),
            (400, json!({"errorModel":{"message":"Fourth."}}), "Fourth."),
            (400, json!({"message":"Fifth."}), "Fifth."),
            (400, json!({"message":"Sixth."}), "Sixth."),
        ];
        for (index, (status, body, words)) in refusals.into_iter().enumerate() {
            state.lock().unwrap().refusal = Some((status, body));
            let result = match index {
                0 => app.recovery_settings(),
                1 => app.recovery_set_waits(password, 0, 0),
                2 => app.recovery_code_off(password),
                3 => app.recovery_strict_on(password),
                4 => app.recovery_strict_off(password, false),
                _ => {
                    app.recovery_new_code(password).unwrap();
                    app.recovery_new_code_save()
                }
            };
            let error = result.unwrap_err();
            assert_eq!(error.signed_out(), status == 401);
            assert_eq!(error.to_string(), words);
        }
        assert!(app.recovery_new_code_save().is_err());
        state.lock().unwrap().refusal = Some((400, json!({"message":"Invalid code 012345."})));
        let refusal = app.two_step_checkup_answer(0, "012345").unwrap_err();
        assert!(!refusal.to_string().contains("012345"));
        state.lock().unwrap().refusal = Some((200, json!({"code":null})));
        assert!(app.recovery_settings().is_err());
    });
}

#[test]
fn locked_flags_notices_waiting_and_history() {
    server(|state, folder| {
        let v = vectors();
        let email = v["account"]["salt"].as_str().unwrap();
        let password = v["account"]["password"].as_str().unwrap();
        let store = Store::new(&folder.0);
        let secrets = Arc::new(MemorySecretStore::default());
        let open = || App::open(store.clone(), Box::new(secrets.clone()));
        let mut app = open();
        {
            let mut s = state.lock().unwrap();
            s.recovered = json!({"Id":"request-1","Kind":"second-step","Device":"Phone","DeviceIdentifier":"other","At":"now","ignored":"omit"});
            s.sync["profile"]["keykeeperRecoveryCode"] = true.into();
            s.sync["profile"]["keykeeperEmailStopped"] = true.into();
            s.sync["userDecryption"] = json!({"masterPasswordUnlock":null});
        }
        app.sign_in(SERVER, email, password).unwrap();
        let device = app.device_identifier();
        assert_eq!(app.sign_ins().unwrap()["keptDays"], 90);
        assert_eq!(
            app.sign_out_device("other").unwrap()["thisDeviceSignedOut"],
            false
        );
        assert_eq!(
            app.sign_out_device(&device).unwrap()["thisDeviceSignedOut"],
            true
        );
        assert_eq!(
            app.recovered_not_me("request-1").unwrap()["mustChangePassword"],
            true
        );
        assert_eq!(
            app.recovery_cancel("request-1").unwrap()["afterRelease"],
            true
        );
        app.lock();
        let mut app = open();
        assert_eq!(
            app.recovery_flags().unwrap(),
            json!({"mustChangePassword":true,"recoveryCode":true,"strict":false,"emailStopped":true,"masterPassword":false,"policyLine":null})
        );
        assert_eq!(
            app.recovered_notice()["notice"],
            json!({"id":"request-1","kind":"second-step","device":"Phone","at":"now","mayAnswer":true})
        );
        app.recovered_notice_seen("request-1").unwrap();
        assert!(open().recovered_notice()["notice"].is_null());
        assert_eq!(app.recovery_waiting().unwrap()["data"], json!([]));
        assert!(app.vault().is_none());
        state.lock().unwrap().recovered = json!({"Id":"request-2","Kind":"code","Device":"Phone","DeviceIdentifier":device,"At":"now"});
        app.sign_in(SERVER, email, password).unwrap();
        assert!(app.recovered_notice()["notice"].is_null());
        // Once the sessions ended after it, the server says so.
        state.lock().unwrap().recovered = json!({"Id":"request-3","Kind":"code","Device":"Phone","DeviceIdentifier":"other","At":"now","MayAnswer":false});
        app.sign_in(SERVER, email, password).unwrap();
        assert_eq!(app.recovered_notice()["notice"]["mayAnswer"], false);
    });
}

#[test]
fn checkup_has_its_own_challenge() {
    use sha2::{Digest, Sha256};
    sample(|app, _, state| {
        assert_eq!(app.two_step_checkup().unwrap()["due"], true);
        app.two_step_checkup_not_now().unwrap();
        assert_eq!(app.two_step_checkup().unwrap()["due"], false);
        assert_eq!(
            app.two_step_checkup_answer(0, "012345").unwrap()["works"],
            false
        );
        assert!(
            last(&state, "POST", "/api/keykeeper/two-step-checkup")
                == json!({"twoFactorToken":"012345","twoFactorProvider":0})
        );
        app.checkup_key_request().unwrap();
        let request = app.checkup_request().unwrap();
        assert_eq!(request.origin, SERVER);
        let mut auth = Sha256::digest(request.rp_id.as_bytes()).to_vec();
        auth.extend([1, 0, 0, 0, 0]);
        let answer = KeyAnswer {
            credential_id: vec![1, 2, 3],
            authenticator_data: auth,
            signature: vec![1],
            user_handle: None,
            used_app_id: false,
        };
        assert_eq!(
            app.checkup_key_answer(&request, &answer).unwrap()["works"],
            true
        );
        let body = last(&state, "POST", "/api/keykeeper/two-step-checkup");
        assert_eq!(body["twoFactorProvider"], 7);
        assert!(body["twoFactorToken"] == request.token(&answer).unwrap());
        assert!(app.checkup_request().is_err());
        assert!(app.authenticator_start().is_err());
    });
}

pub(super) const NEW: &str = "Seven mallards fly west past 25 yellow boats!";
#[test]
fn changing_a_password_rewraps_the_same_key_and_remembers_the_device() {
    sample(|app, password, state| {
        let user = app.vault().unwrap().user_key().clone();
        let email = app.account().unwrap().1.to_string();
        assert_eq!(
            app.change_master_password("wrong", NEW),
            Err(NotChanged::from(Error::WrongPassword))
        );
        assert!(app.change_master_password(password, "short").is_err());
        assert!(state.lock().unwrap().sent.is_empty());
        assert_eq!(
            app.change_master_password(password, NEW).unwrap(),
            Step::Done
        );
        let master = crate::kdf::MasterKey::derive(
            NEW,
            &email,
            &crate::kdf::Kdf::from_prelogin(&app.settings.as_ref().unwrap().prelogin()).unwrap(),
        )
        .unwrap();
        let s = state.lock().unwrap();
        let (_, _, body) = s
            .sent
            .iter()
            .find(|(m, p, _)| m == "POST" && p == "/api/accounts/password")
            .unwrap();
        assert_eq!(body.as_object().unwrap().len(), 3);
        assert!(body["masterPasswordHash"] == vectors()["account"]["pbkdf2"]["loginHash"]);
        assert!(body["newMasterPasswordHash"] == master.login_hash(NEW));
        assert!(
            EncString::parse(body["key"].as_str().unwrap())
                .unwrap()
                .decrypt_key(&master.stretch())
                .unwrap()
                == user
        );
        assert!(s.remembered);
        assert!(app.master_password_to_check().is_some());
    });
}

/// How a change of a master password was answered, where it wasn't taken for
/// sure, and whether that says the server has the new one.
const ANSWERS: [(u16, &str, Took); 9] = [
    (400, r#"{"message":"That can't be used."}"#, Took::No),
    (401, "", Took::No),
    (429, "", Took::No),
    (408, "", Took::Unsure),
    (500, r#"{"message":"Something went wrong."}"#, Took::Unsure),
    (502, "<html>Bad gateway</html>", Took::Unsure),
    (302, "", Took::Unsure),
    // A page in the answer's place, as a hotel's Wi-Fi gives.
    (200, "<html>Welcome</html>", Took::Unsure),
    // The connection drops, or is refused.
    (0, "", Took::Unsure),
];

#[test]
fn only_a_refusal_says_the_master_password_didnt_change_and_this_device_keeps_the_old_one() {
    for (status, body, took) in ANSWERS {
        sample(|app, password, state| {
            app.set_pin(password, "2580").unwrap();
            state.lock().unwrap().password_says = Some((status, body.into()));
            let failed = app.change_master_password(password, NEW).unwrap_err();
            assert_eq!(failed.took, took, "{status} {body}: {failed:?}");
            // Sent once: what comes of it is this one answer's to say.
            let sent = &state.lock().unwrap().sent;
            let changes = sent
                .iter()
                .filter(|(_, p, _)| p == "/api/accounts/password");
            assert_eq!(changes.count(), 1, "{status}");
            // What this device accepts, whatever the server did with it.
            assert!(app.vault().is_some(), "{status}: the form is still open");
            app.lock();
            assert_eq!(app.unlock(NEW), Err(Error::WrongPassword), "{status}");
            app.unlock(password).unwrap();
            app.lock();
            app.unlock_with_pin("2580").unwrap();
        });
    }
}

#[test]
fn what_never_left_this_device_didnt_change_the_master_password() {
    use crate::error::Unreached;
    let unreached = |why| Error::Network {
        host: "vault.example.test".into(),
        why,
    };
    for (error, took) in [
        (unreached(Unreached::NotFound), Took::No),
        (unreached(Unreached::Certificate), Took::No),
        (
            Error::Proxy {
                setting: "HTTPS_PROXY",
                socks: true,
            },
            Took::No,
        ),
        (Error::WrongPassword, Took::No),
        (Error::SignedOut, Took::No),
        (unreached(Unreached::NoAnswer), Took::Unsure),
        (unreached(Unreached::TimedOut), Took::Unsure),
        (Error::TooBig { vault: false }, Took::Unsure),
    ] {
        assert_eq!(Took::of(&error), took, "{error:?}");
    }
    sample(|app, password, state| {
        for (current, new) in [("wrong", NEW), (password, "short")] {
            let refused = app.change_master_password(current, new).unwrap_err();
            assert_eq!(refused.took, Took::No);
        }
        assert!(state.lock().unwrap().sent.is_empty());
    });
}

#[test]
fn once_the_server_took_it_only_the_new_one_opens_the_vault_here_whatever_the_sign_in_said() {
    for (status, body) in [(503, ""), (0, ""), (400, r#"{"error":"invalid_grant"}"#)] {
        sample(|app, password, state| {
            app.set_pin(password, "2580").unwrap();
            state.lock().unwrap().sign_in_says = Some((status, body.into()));
            let failed = app.change_master_password(password, NEW).unwrap_err();
            assert_eq!(failed.took, Took::Yes, "{status}: {failed:?}");
            assert!(app.vault().is_none());
            assert_eq!(app.pin_status(), crate::app::PinStatus::Off);
            assert_eq!(app.unlock(password), Err(Error::WrongPassword));
            app.unlock(NEW).unwrap();
        });
    }
}

#[test]
fn password_change_can_need_the_second_step() {
    sample(|app, password, state| {
        state.lock().unwrap().second = true;
        assert!(matches!(
            app.change_master_password(password, NEW),
            Ok(Step::TwoFactor(_))
        ));
        assert!(app.signing_in());
        app.cancel_sign_in();
        assert_eq!(app.unlock(password), Err(Error::WrongPassword));
        app.unlock(NEW).unwrap();
    });
}

#[test]
fn signup_code_strict_retry_and_authenticator() {
    server(|state, folder| {
        let mut accounts = Accounts::open(&folder.0, Arc::new(MemorySecretStore::default()));
        let generation = accounts.drop_signup();
        let prepared = crate::signup::PreparedAccount::prepare(
            SERVER.into(),
            "ana+mobile@example.test",
            Some("Ana"),
            Zeroizing::new(NEW.to_owned()),
        )
        .unwrap();
        accounts.keep_signup(generation, prepared).unwrap();
        assert_eq!(
            accounts.finish_signup(false).unwrap_err().to_string(),
            "Choose what happens if you forget your master password first."
        );
        let prepared = accounts.prepared_signup().unwrap();
        let first = prepared.sheet_words().unwrap();
        assert!(first == prepared.sheet_words().unwrap());
        prepared.forget_code();
        let second = prepared.sheet_words().unwrap();
        assert!(*first != *second);
        let body = prepared.account.finish_body("token");
        let proof = body["keykeeperRecoveryCodeProofHash"].as_str().unwrap();
        let wrap = body["keykeeperRecoveryCodeWrap"].as_str().unwrap();
        assert!(recovery_code::is_proof_form(proof) && recovery_code::is_wrap_form(wrap));
        assert!(body.get("keykeeperStrict").is_none());
        let secrets = recovery_code::secrets(&second).unwrap();
        let user = open_wrap(wrap, &secrets.wrap_key).unwrap();
        assert!(proof == recovery_code::proof_hash(&secrets.proof));
        assert!(open_wrap(wrap, &recovery_code::secrets(&first).unwrap().wrap_key).is_err());
        prepared.forget_code();
        let dropped = prepared.account.finish_body("token");
        assert!(
            dropped.get("keykeeperRecoveryCodeWrap").is_none()
                && dropped.get("keykeeperRecoveryCodeProofHash").is_none()
        );
        assert!(prepared.choose(false).is_err());
        prepared.make_code().unwrap();
        prepared.choose(true).unwrap();
        let strict = prepared.account.finish_body("token");
        assert_eq!(strict["keykeeperStrict"], true);
        assert!(
            strict.get("keykeeperRecoveryCodeWrap").is_none()
                && strict.get("keykeeperRecoveryCodeProofHash").is_none()
        );
        state.lock().unwrap().refusal = Some((429, json!({"message":"Try again."})));
        assert_eq!(
            accounts.finish_signup(true).unwrap_err().to_string(),
            "Try again."
        );
        assert!(
            accounts
                .prepared_signup()
                .unwrap()
                .account
                .finish_body("token")
                == strict
        );
        assert_eq!(accounts.finish_signup(true).unwrap(), Step::Done);
        assert!(accounts.prepared_signup().is_err());
        let app = accounts.active_app().unwrap();
        assert!(app.vault().unwrap().user_key() == &user);
        assert!(app.store.read("two-step-skipped").is_none());
        app.two_step_skipped().unwrap();
        assert_eq!(
            app.store.read("two-step-skipped"),
            Some(super::Date::today().iso())
        );
        assert_eq!(app.signing_key_check()["outcome"], "registered");
        let start = app.authenticator_start().unwrap();
        assert!(
            last(&state, "POST", "/api/two-factor/get-authenticator")["masterPasswordHash"]
                == body["masterPasswordHash"]
        );
        assert!(start["key"] == SECRET);
        assert!(start["uri"]==format!("otpauth://totp/PassBundle:ana%2Bmobile%40example.test?secret={SECRET}&issuer=PassBundle"));
        assert!(
            app.authenticator_finish(SECRET, "012345").unwrap()["twoStepRecoveryCode"] == "once"
        );
        assert!(
            last(&state, "PUT", "/api/two-factor/authenticator")
                == json!({"key":SECRET,"token":"012345","userVerificationToken":"verified"})
        );
        assert!(app.authenticator_start().is_err());
    });
}

#[test]
fn cancel_advice_and_older_config() {
    use personal::after_cancel;
    for (kind, action) in [
        ("code", "newCode"),
        ("second-step", "changePassword"),
        ("pin-reset", "signOutDevice"),
    ] {
        assert_eq!(after_cancel(kind, "Phone", false)["action"], action);
        assert_eq!(after_cancel(kind, "Phone", true)["action"], "keyChange");
    }
    assert_eq!(
        after_cancel("delete", "", false),
        json!({"sentence":"Someone may have your email. Change its password and turn on its own two-step login.","action":null})
    );
    server(|_, _| {
        assert_eq!(
            Server::new(SERVER, Device::this_one("d"))
                .unwrap()
                .recovery_config()
                .unwrap(),
            json!({"known":false,"sendsEmail":true,"newDeviceCheck":true})
        )
    });
    answering(
        |_, _, _| {
            (
                200,
                json!({"version":"1","keykeeper":{"sendsEmail":false,"newDeviceCheck":false}})
                    .to_string(),
            )
        },
        || {
            assert_eq!(
                Server::new(SERVER, Device::this_one("d"))
                    .unwrap()
                    .recovery_config()
                    .unwrap(),
                json!({"known":true,"sendsEmail":false,"newDeviceCheck":false})
            );
        },
    );
}

#[test]
fn a_refused_sheet_differs_from_a_lost_answer() {
    sample(|app, password, state| {
        for (status, expected) in [(400, "notSaved"), (0, "unknown"), (200, "unknown")] {
            app.recovery_new_code(password).unwrap();
            state.lock().unwrap().refusal = Some((status, json!({"message":"Not accepted."})));
            let error = app.recovery_new_code_save().unwrap_err();
            assert_eq!(personal::sheet_failure(&error), expected);
            assert!(app.recovery_new_code_save().is_err());
        }
    });
}

#[test]
fn locking_cancels_a_registration_and_post_signup_setup() {
    sample(|app, password, state| {
        let registration = app.signing_call();
        app.setup_after_signup(Zeroizing::new("test".into()));
        app.two_step_setup_done();
        assert!(app.authenticator_start().is_err());
        app.setup_after_signup(Zeroizing::new("test".into()));
        app.lock();
        app.unlock(password).unwrap();
        assert!(app.authenticator_start().is_err());
        assert_eq!(
            personal::signing_outcome(registration)["outcome"],
            "nothing"
        );
        assert!(!state
            .lock()
            .unwrap()
            .sent
            .iter()
            .any(|(_, path, _)| path == SIGNING));
    });
}

#[test]
fn locked_waiting_cannot_sign_back_in() {
    sample(|app, _, state| {
        app.lock();
        state.lock().unwrap().expired = true;
        assert_eq!(app.recovery_waiting(), Err(Error::SignedOut));
        let s = state.lock().unwrap();
        assert_eq!(s.sent.len(), 1);
        assert_eq!(s.sent[0].1, "/identity/connect/token");
        assert!(app.vault().is_none());
    });
}

#[test]
fn only_the_last_signup_sheet_is_registered() {
    server(|state, folder| {
        let mut accounts = Accounts::open(&folder.0, Arc::new(MemorySecretStore::default()));
        let generation = accounts.drop_signup();
        let prepared = crate::signup::PreparedAccount::prepare(
            SERVER.into(),
            "ana@example.test",
            None,
            Zeroizing::new(NEW.to_owned()),
        )
        .unwrap();
        accounts.keep_signup(generation, prepared).unwrap();
        let first = accounts.prepared_signup().unwrap().make_code().unwrap();
        let last = accounts.prepared_signup().unwrap().make_code().unwrap();
        assert_eq!(accounts.finish_signup(false).unwrap(), Step::Done);
        assert!(accounts.prepared_signup().is_err());
        let app = accounts.active_app().unwrap();
        app.two_step_setup_done();
        assert!(app.authenticator_start().is_err());
        let s = state.lock().unwrap();
        let (_, _, body) = s
            .sent
            .iter()
            .find(|(m, p, _)| m == "POST" && p == "/identity/accounts/register/finish")
            .unwrap();
        assert!(body.get("keykeeperStrict").is_none());
        let wrap = body["keykeeperRecoveryCodeWrap"].as_str().unwrap();
        let secrets = recovery_code::secrets(&last).unwrap();
        assert!(
            body["keykeeperRecoveryCodeProofHash"] == recovery_code::proof_hash(&secrets.proof)
        );
        assert!(app.vault().unwrap().user_key() == &open_wrap(wrap, &secrets.wrap_key).unwrap());
        assert!(open_wrap(wrap, &recovery_code::secrets(&first).unwrap().wrap_key).is_err());
    });
}

/// An open request in the waiting list, as the server lists one.
fn open_request(id: &str, here: bool) -> Value {
    json!({"id":id,"kind":"code","stage":"waiting","startedAt":"then","endsAt":"later",
      "thisDevice":here,"approved":false,"endsTwoStep":false,"mayCancel":true,
      "device":"Web vault in Firefox","deviceType":10,"ipAddress":null,"location":null,
      "organization":null})
}

/// What ended lately, as the server lists it.
fn ended(id: &str, what: &str) -> Value {
    json!({"id":id,"kind":"code","what":what,"at":"then","afterRelease":false,
      "device":null,"ipAddress":null,"location":null,"canceledBy":null})
}

/// "It's me", a line shown, and the line about email, each kept on this
/// device across the app opening again, locked or not, and let go once the
/// list no longer has what they're about; autofill's count and push's leave
/// out this device's own requests and those answered "It's me".
#[test]
fn what_the_notices_keep_and_count() {
    server(|state, folder| {
        let v = vectors();
        let email = v["account"]["salt"].as_str().unwrap();
        let password = v["account"]["password"].as_str().unwrap();
        let store = Store::new(&folder.0);
        let secrets = Arc::new(MemorySecretStore::default());
        let open = || App::open(store.clone(), Box::new(secrets.clone()));
        let mut app = open();
        app.sign_in(SERVER, email, password).unwrap();
        state.lock().unwrap().waiting = (
            json!([
                open_request("r1", false),
                open_request("r2", true),
                open_request("r3", false)
            ]),
            json!([ended("e1", "finished"), ended("e2", "wrong-second-step")]),
        );
        // The first is a recovery this device finished, as its sign-in said.
        app.keep_recovered(Some(crate::server::Recovered {
            id: "e1".into(),
            kind: "code".into(),
            device: "An app on macOS".into(),
            device_identifier: app.device_identifier(),
            at: "then".into(),
            may_answer: true,
        }));
        let flags = |list: &Value, part: &str, key: &str| -> Vec<Value> {
            list[part]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| r[key].clone())
                .collect()
        };
        let list = app.recovery_waiting().unwrap();
        assert_eq!(flags(&list, "data", "itsMe"), [false, false, false]);
        assert_eq!(flags(&list, "recent", "shown"), [false, false]);
        assert_eq!(flags(&list, "recent", "thisDevice"), [true, false]);
        assert_eq!(list["emailStoppedShown"], false);
        assert_eq!(app.recovery_waiting_kept(), json!({"waiting":2}));
        assert_eq!(app.push_call().unwrap().waiting().unwrap().recoveries, 2);

        app.recovery_seen("r1", "itsMe").unwrap();
        app.recovery_seen("e1", "finished").unwrap();
        app.recovery_seen("", "emailStopped").unwrap();
        // Saying it twice keeps it once.
        app.recovery_seen("r1", "itsMe").unwrap();
        for (id, what) in [
            ("", "itsMe"),
            ("r1", "shown"),
            ("r1/2", "itsMe"),
            ("e1", ""),
        ] {
            assert!(app.recovery_seen(id, what).is_err(), "{id} {what}");
        }
        assert_eq!(app.recovery_waiting_kept(), json!({"waiting":1}));
        assert_eq!(app.push_call().unwrap().waiting().unwrap().recoveries, 1);

        // Opened again, locked: asked with the refresh token kept beside
        // the vault, and what this device answered is still here.
        app.lock();
        let mut app = open();
        assert!(app.vault().is_none());
        assert_eq!(app.recovery_waiting_kept(), json!({"waiting":1}));
        let list = app.recovery_waiting().unwrap();
        assert_eq!(flags(&list, "data", "itsMe"), [true, false, false]);
        assert_eq!(flags(&list, "recent", "shown"), [true, false]);
        assert_eq!(list["emailStoppedShown"], true);
        assert_eq!(app.push_call().unwrap().waiting().unwrap().recoveries, 1);
        let kept: Value =
            serde_json::from_str(&store.read("recovery-notices.json").unwrap()).unwrap();
        assert_eq!(kept["itsMe"], json!(["r1"]));
        assert_eq!(kept["waiting"], json!(["r1", "r3"]));

        // Gone from the list, then back: what was kept of it went.
        state.lock().unwrap().waiting = (json!([open_request("r3", false)]), json!([]));
        app.recovery_waiting().unwrap();
        assert_eq!(app.recovery_waiting_kept(), json!({"waiting":1}));
        state.lock().unwrap().waiting = (
            json!([open_request("r1", false)]),
            json!([ended("e1", "finished")]),
        );
        let list = app.recovery_waiting().unwrap();
        assert_eq!(flags(&list, "data", "itsMe"), [false]);
        assert_eq!(flags(&list, "recent", "shown"), [false]);
        // The line about email is said once on this device, whatever comes.
        assert_eq!(list["emailStoppedShown"], true);
        // An answer that can't be read changes nothing kept.
        state.lock().unwrap().waiting = (json!([{"id":"r9"}]), json!([]));
        assert!(app.recovery_waiting().is_err());
        assert_eq!(app.recovery_waiting_kept(), json!({"waiting":1}));
    });
}

/// Settings' "Make a new recovery code" after a gateway's answer (a proxy's
/// bare 504, a 502 with a gateway's own words, a 408) can't tell whether
/// the server saved the new sheet, so it says to keep both (the review,
/// RA-R1). Strict turned on meanwhile deleted the old code too, so neither
/// sheet works; any other refusal in the server's words was before
/// anything was saved.
#[test]
fn a_gateway_timeout_after_a_new_code_cannot_say_it_was_not_saved() {
    sample(|app, password, state| {
        for (status, body) in [
            (504, Value::Null),
            (502, json!({"message": "Bad gateway"})),
            (408, Value::Null),
        ] {
            app.recovery_new_code(password).unwrap();
            state.lock().unwrap().refusal = Some((status, body));
            let error = app.recovery_new_code_save().unwrap_err();
            assert_eq!(
                personal::sheet_failure(&error),
                "unknown",
                "{status}: {error:?}"
            );
        }
        assert_eq!(
            personal::sheet_failure(&Error::TooBig { vault: false }),
            "unknown"
        );
        app.recovery_new_code(password).unwrap();
        let strict = "This account is set to Strict, so this way back is off.";
        state.lock().unwrap().refusal = Some((400, json!({ "message": strict })));
        let error = app.recovery_new_code_save().unwrap_err();
        assert_eq!(error.to_string(), strict);
        assert_eq!(personal::sheet_failure(&error), "codeGone");
        app.recovery_new_code(password).unwrap();
        state.lock().unwrap().refusal = Some((400, json!({ "message": "Not accepted." })));
        let error = app.recovery_new_code_save().unwrap_err();
        assert_eq!(personal::sheet_failure(&error), "notSaved");
    });
}

/// Settings' "Make a new recovery code" refused because Strict is on now, in
/// the server's own words for it ("...so it has no recovery code.", the
/// recheck's RA2-3), and in the finish's ("...so this way back is off."):
/// turning Strict on deleted the old code too, so neither sheet works.
#[test]
fn a_new_code_refused_for_strict_in_either_sentence_says_neither_works() {
    sample(|app, password, state| {
        for strict in [
            "This account is set to Strict, so it has no recovery code.",
            "This account is set to Strict, so this way back is off.",
        ] {
            app.recovery_new_code(password).unwrap();
            state.lock().unwrap().refusal = Some((400, json!({ "message": strict })));
            let error = app.recovery_new_code_save().unwrap_err();
            assert_eq!(error.to_string(), strict);
            assert_eq!(personal::sheet_failure(&error), "codeGone", "{strict}");
        }
    });
}

/// Beside the app (iOS's AutoFill extension), the waiting list is read and
/// counted but nothing of it is kept: only the app writes what this device
/// noticed (`recovery-notices.json`), so an "It's me" the app writes at the
/// same moment is never lost (the recheck's RA2-2).
#[test]
fn beside_the_app_the_waiting_list_is_read_without_keeping_anything() {
    sample(|app, _, state| {
        state.lock().unwrap().waiting = (
            json!([open_request("r1", false), open_request("r2", true)]),
            json!([ended("e1", "finished")]),
        );
        assert!(app.store.read("recovery-notices.json").is_none());
        app.read_beside();
        let list = app.recovery_waiting().unwrap();
        assert_eq!(list["data"].as_array().unwrap().len(), 2);
        assert!(app.store.read("recovery-notices.json").is_none());
    });
}

/// "This wasn't me" about a recovery that set a new master password (every
/// kind but a lost second step's): the person never knew that one, so nothing
/// here asks them for a new master password then, as the server says now
/// (passbundle-server, RW2-1), and even where an older server says otherwise.
/// About a lost second step's, the master password is the person's own, and
/// the next unlock asks for a new one.
#[test]
fn this_wasnt_me_asks_for_no_master_password_the_person_never_knew() {
    sample(|app, _, state| {
        let marked = |app: &mut App| app.recovery_flags().unwrap()["mustChangePassword"].clone();
        for (must_change, new_set) in [(false, true), (true, true)] {
            state.lock().unwrap().not_me = json!({"signedOut":"Phone","mustChangePassword":must_change,"newPasswordSet":new_set});
            let answer = app.recovered_not_me("request-1").unwrap();
            assert_eq!(answer["newPasswordSet"], true);
            assert_eq!(marked(app), false, "{must_change} {new_set}");
        }
        state.lock().unwrap().not_me =
            json!({"signedOut":"Phone","mustChangePassword":true,"newPasswordSet":false});
        app.recovered_not_me("request-1").unwrap();
        assert_eq!(marked(app), true);
    });
}
