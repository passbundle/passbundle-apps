//! What the agent says to the browser extension: upstream's native-messaging
//! protocol for biometric unlock (as upstream's desktop app speaks it in
//! `apps/desktop/src/services/biometric-message-handler.service.ts`), plus our
//! hybrid setup and enrollment commands. The OS prompts and key storage
//! are behind [`Biometrics`], so every rule here is tested without them.
//! See DESIGN.md, "Biometric unlock".

use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use zeroize::{Zeroize, Zeroizing};

use crate::{channel::SessionKey, reminders::Reminders};

/// Both sides ignore messages more than this far from their own clock.
const MESSAGE_VALID_MS: u64 = 10_000;
/// After someone cancels a prompt, no new prompt for this long, so a program
/// can't nag them into approving.
const AFTER_CANCEL: Duration = Duration::from_secs(10);
/// How many channels one connection keeps. The extension and the app each
/// have one, named by an id of 36 characters.
const MOST_SESSIONS: usize = 8;
const LONGEST_APP_ID: usize = 128;
/// The user keys the extension can hand over: 64 bytes for upstream's
/// AES-CBC-HMAC keys, more for its newer COSE keys.
const USER_KEY_BYTES: std::ops::RangeInclusive<usize> = 32..=1024;

/// Upstream's `BiometricsStatus` (libs/key-management/src/biometrics/biometrics-status.ts).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(dead_code)] // Every value is part of the protocol; platforms use some.
pub enum BiometricsStatus {
    Available = 0,
    UnlockNeeded = 1,
    HardwareUnavailable = 2,
    AutoSetupNeeded = 3,
    ManualSetupNeeded = 4,
    PlatformUnsupported = 5,
    DesktopDisconnected = 6,
    NotEnabledLocally = 7,
    NotEnabledInConnectedDesktopApp = 8,
    NativeMessagingPermissionMissing = 9,
}

/// Overwrites the user key in a message or reply before it's dropped.
fn forget_key(message: &mut Value) {
    if let Some(Value::String(key)) = message.get_mut("userKeyB64") {
        key.zeroize();
    }
}

/// A message the extension sent, its user key wiped however the agent is
/// done with it, early returns included.
struct Wiped(Value);

impl Drop for Wiped {
    fn drop(&mut self) {
        forget_key(&mut self.0);
    }
}

/// The person's answer to a prompt.
#[derive(Debug, PartialEq, Eq)]
pub enum Answer<T> {
    Approved(T),
    Canceled,
    /// The prompt couldn't be shown or didn't finish: a locked or busy
    /// device, say. The stored key stays; the next try may work.
    Failed(String),
    /// The stored key can't be opened and never will be: Windows Hello was
    /// set up again, the fingerprints changed, or the stored key is damaged.
    Lost(String),
}

/// Windows Hello or Touch ID, and where enrolled keys are kept.
pub trait Biometrics: Send + Sync {
    /// Whether this computer can prompt at all.
    fn status(&self) -> BiometricsStatus;
    fn is_enrolled(&self, user_id: &str) -> bool;
    /// Prompts with `reason`; stores `user_key` only if approved.
    fn enroll(&self, user_id: &str, user_key: &[u8], reason: &str) -> Answer<()>;
    /// Prompts with `reason`; returns the stored key if approved.
    fn unlock(&self, user_id: &str, reason: &str) -> Answer<Zeroizing<Vec<u8>>>;
    fn authenticate(&self, reason: &str) -> Answer<()>;
    fn remove(&self, user_id: &str);
}

/// One prompt at a time across every connection, and a pause after a cancel.
#[derive(Default)]
pub struct PromptGate {
    last_cancel: Mutex<Option<Instant>>,
    showing: Mutex<()>,
}

impl PromptGate {
    fn prompt<T>(&self, now: Instant, show: impl FnOnce() -> Answer<T>) -> Answer<T> {
        // Waits for a prompt already showing, rather than stacking two; then
        // looks for a cancel, which may be that prompt's. So requests that
        // waited behind one that was canceled are refused too.
        let _showing = self.showing.lock().unwrap();
        if let Some(at) = *self.last_cancel.lock().unwrap() {
            if now.saturating_duration_since(at) < AFTER_CANCEL {
                return Answer::Canceled;
            }
        }
        let answer = show();
        if matches!(
            answer,
            Answer::Canceled | Answer::Failed(_) | Answer::Lost(_)
        ) {
            *self.last_cancel.lock().unwrap() = Some(Instant::now());
        }
        answer
    }
}

/// What the agent knows about who it's talking to, for prompt text.
pub struct Context {
    /// The browser that started the host, such as "Firefox", or "your browser".
    pub browser: String,
    /// "Windows Hello" or "Touch ID".
    pub method: &'static str,
}

/// One connection from the extension (one native-messaging host process).
pub struct Connection<'a> {
    biometrics: &'a dyn Biometrics,
    gate: &'a PromptGate,
    context: Context,
    /// The setup user and key for each appId.
    sessions: HashMap<String, (String, SessionKey)>,
    now_ms: Box<dyn Fn() -> i64 + Send + 'a>,
    /// What the tray says about items expiring, which the app tells it.
    reminders: Option<&'a Reminders>,
}

impl<'a> Connection<'a> {
    pub fn new(biometrics: &'a dyn Biometrics, gate: &'a PromptGate, context: Context) -> Self {
        Self {
            biometrics,
            gate,
            context,
            sessions: HashMap::new(),
            now_ms: Box::new(|| {
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_millis() as i64)
                    .unwrap_or(0)
            }),
            reminders: None,
        }
    }

    /// Where the app's expiration reminders go: the tray.
    pub fn with_reminders(mut self, reminders: &'a Reminders) -> Self {
        self.reminders = Some(reminders);
        self
    }

    #[cfg(test)]
    fn with_clock(mut self, now_ms: impl Fn() -> i64 + Send + 'a) -> Self {
        self.now_ms = Box::new(now_ms);
        self
    }

    /// Handles one frame from the extension. Returns the frame to send back,
    /// if any.
    pub fn handle(&mut self, frame: &str) -> Option<String> {
        let outer: Value = serde_json::from_str(frame).ok()?;
        // The extension's second port carries the SDK's own IPC, which the
        // agent doesn't speak (DESIGN.md: not upstream's "shared unlock").
        if outer.get("type").is_some() {
            return None;
        }
        let app_id = outer.get("appId")?.as_str()?.to_owned();
        if app_id.len() > LONGEST_APP_ID {
            return None;
        }
        let message = outer.get("message")?;
        match message.get("command").and_then(Value::as_str) {
            Some("setupEncryption") => return self.setup_encryption(app_id, message),
            // Signed out, the extension has no account to set up a channel
            // for, and asks for the computer's status in the clear: the one
            // thing answered that way.
            Some("getBiometricsStatus") => return self.status_in_the_clear(app_id, message),
            _ => {}
        }
        let encrypted = message.get("encryptedString")?.as_str()?;
        let Some((setup_user, session)) = self.sessions.get(&app_id) else {
            return Some(invalidate(&app_id));
        };
        // Messages can carry the user key: every copy here is overwritten
        // before it's dropped (serde_json's own buffers are gone by then).
        let Ok(plaintext) = session.decrypt(encrypted).map(Zeroizing::new) else {
            self.sessions.remove(&app_id);
            return Some(invalidate(&app_id));
        };
        let inner = Wiped(serde_json::from_str(&plaintext).ok()?);
        if !self.fresh(&inner.0) {
            return None;
        }
        let message_id = inner.0.get("messageId")?.as_i64()?;
        let command = inner.0.get("command")?.as_str()?.to_owned();
        if inner.0["userId"].as_str() != Some(setup_user.as_str()) {
            self.sessions.remove(&app_id);
            return Some(invalidate(&app_id));
        }
        let reply = self.command(&command, setup_user, &inner.0);
        drop(inner);
        let mut reply = reply?;
        reply.insert("command".into(), json!(command));
        reply.insert("messageId".into(), json!(message_id));
        // Stamped as it's sent: a prompt can take most of the extension's
        // 60 seconds, and it drops replies more than 10 seconds old.
        reply.insert("timestamp".into(), json!((self.now_ms)()));
        let mut reply = Value::Object(reply);
        let plain = Zeroizing::new(reply.to_string());
        forget_key(&mut reply);
        let enc_string = session.encrypt(&plain);
        Some(
            json!({
                "appId": app_id,
                "messageId": message_id,
                "message": enc_string_object(&enc_string),
            })
            .to_string(),
        )
    }

    fn fresh(&self, message: &Value) -> bool {
        message
            .get("timestamp")
            .and_then(Value::as_i64)
            .is_some_and(|t| (self.now_ms)().abs_diff(t) <= MESSAGE_VALID_MS)
    }

    /// Answers a setup with the session key wrapped to the caller's key, or
    /// says it's refused (a stale clock, no user id, a key that isn't a
    /// hybrid one: an RSA key from an older caller, say), so the caller
    /// stops waiting. The answer names the setup's `messageId`.
    fn setup_encryption(&mut self, app_id: String, message: &Value) -> Option<String> {
        let message_id = message
            .get("messageId")
            .and_then(Value::as_i64)
            .unwrap_or(-1);
        let Some((user_id, session, shared_secret)) = self.new_session(message) else {
            // Whatever this caller had is over too.
            self.sessions.remove(&app_id);
            return Some(
                json!({
                    "appId": app_id,
                    "command": "setupEncryption",
                    "messageId": message_id,
                    "refused": true,
                })
                .to_string(),
            );
        };
        // Any user may set up a channel: enrolling needs one, and nothing is
        // returned without a prompt. (Upstream answers `wrongUserId` for an
        // account its desktop app doesn't have; the agent has none.)
        if self.sessions.len() >= MOST_SESSIONS && !self.sessions.contains_key(&app_id) {
            // Nobody real gets here. Whoever had one of these is told to
            // start over.
            self.sessions.clear();
        }
        self.sessions.insert(app_id.clone(), (user_id, session));
        Some(
            json!({
                "appId": app_id,
                "command": "setupEncryption",
                "messageId": message_id,
                "sharedSecret": shared_secret,
            })
            .to_string(),
        )
    }

    /// A new session for a setup the agent takes: its user, its key, and the
    /// key wrapped for the caller.
    fn new_session(&self, message: &Value) -> Option<(String, SessionKey, String)> {
        if !self.fresh(message) {
            return None;
        }
        let user_id = message
            .get("userId")?
            .as_str()
            .filter(|id| !id.is_empty())?;
        let public_key = STANDARD.decode(message.get("publicKey")?.as_str()?).ok()?;
        let session = SessionKey::generate();
        let shared_secret = session.wrap_for(&public_key, user_id).ok()?;
        Some((user_id.to_owned(), session, shared_secret))
    }

    /// The computer's biometrics status, in the clear: what a signed-out
    /// extension asks (`getBiometricsStatus`), which says nothing about any
    /// account and returns no key.
    fn status_in_the_clear(&self, app_id: String, message: &Value) -> Option<String> {
        if !self.fresh(message) {
            return None;
        }
        let message_id = message.get("messageId")?.as_i64()?;
        Some(
            json!({
                "appId": app_id,
                "messageId": message_id,
                "message": {
                    "command": "getBiometricsStatus",
                    "messageId": message_id,
                    "response": self.biometrics.status() as i32,
                    "timestamp": (self.now_ms)(),
                },
            })
            .to_string(),
        )
    }

    fn command(
        &self,
        command: &str,
        user_id: &str,
        message: &Value,
    ) -> Option<serde_json::Map<String, Value>> {
        let mut reply = serde_json::Map::new();
        let now = Instant::now();
        let (browser, method) = (self.context.browser.as_str(), self.context.method);
        match command {
            "getBiometricsStatus" => {
                reply.insert("response".into(), json!(self.biometrics.status() as i32));
            }
            "getBiometricsStatusForUser" => {
                let status = match self.biometrics.status() {
                    BiometricsStatus::Available if !self.biometrics.is_enrolled(user_id) => {
                        BiometricsStatus::NotEnabledInConnectedDesktopApp
                    }
                    status => status,
                };
                reply.insert("response".into(), json!(status as i32));
            }
            "authenticateWithBiometrics" => {
                let reason = format!("Confirm it's you in {browser}");
                let answer = self
                    .gate
                    .prompt(now, || self.biometrics.authenticate(&reason));
                reply.insert(
                    "response".into(),
                    json!(matches!(answer, Answer::Approved(()))),
                );
            }
            // Keykeeper: our app confirming it's the person, to approve a
            // sign-in from another device: the same key, behind the same
            // prompt, which says so where the OS shows our words (not
            // Windows Hello's key prompt, which has its own).
            "unlockWithBiometricsForUser" | "keykeeper.biometric.approve" => {
                let mut unlocked = false;
                if self.biometrics.is_enrolled(user_id) {
                    let reason = if command == "keykeeper.biometric.approve" {
                        format!("Approve a sign-in to {}", crate::brand::NAME)
                    } else {
                        format!("Unlock {} in {browser}", crate::brand::NAME)
                    };
                    match self
                        .gate
                        .prompt(now, || self.biometrics.unlock(user_id, &reason))
                    {
                        Answer::Approved(key) => {
                            reply.insert("userKeyB64".into(), json!(STANDARD.encode(&*key)));
                            unlocked = true;
                        }
                        // Nothing lost: the person can try again.
                        Answer::Canceled | Answer::Failed(_) => {}
                        // The stored key can't be opened any more (the
                        // person's Windows Hello or fingerprints changed,
                        // say). Forget it, so the extension asks for the
                        // master password and offers to turn this on again.
                        Answer::Lost(_) => self.biometrics.remove(user_id),
                    }
                }
                reply.insert("response".into(), json!(unlocked));
            }
            "keykeeper.biometric.enroll" => {
                let key = message
                    .get("userKeyB64")
                    .and_then(Value::as_str)
                    .and_then(|k| STANDARD.decode(k).ok())
                    .map(Zeroizing::new)
                    .filter(|k| USER_KEY_BYTES.contains(&k.len()));
                // Prompt text only: no control or direction characters,
                // and no longer than an email can be.
                let email: String = message
                    .get("email")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .chars()
                    .filter(|c| !c.is_control() && !is_format(*c))
                    .take(254)
                    .collect();
                let email = match email.trim() {
                    "" => "this account",
                    email => email,
                };
                let enrolled = match key {
                    Some(key) if !user_id.is_empty() => {
                        let reason =
                            format!("Turn on unlock with {method} for {email} in {browser}");
                        let answer = self
                            .gate
                            .prompt(now, || self.biometrics.enroll(user_id, &key, &reason));
                        matches!(answer, Answer::Approved(()))
                    }
                    _ => false,
                };
                reply.insert("response".into(), json!(enrolled));
            }
            "keykeeper.biometric.remove" => {
                // The extension stamps every message with the active
                // account; logging out another one names it.
                let target = message
                    .get("forUserId")
                    .and_then(Value::as_str)
                    .unwrap_or(user_id);
                self.biometrics.remove(target);
                reply.insert("response".into(), json!(true));
            }
            // Keykeeper: the app saying how many of an account's items expire
            // soon and have expired, for the tray (reminders.rs): two numbers,
            // from which the agent makes its own words.
            "keykeeper.reminders" => {
                let counts = crate::reminders::parse(message);
                let (Some(reminders), Some(counts)) = (self.reminders, counts) else {
                    reply.insert("response".into(), json!(false));
                    return Some(reply);
                };
                if user_id.is_empty() {
                    reply.insert("response".into(), json!(false));
                    return Some(reply);
                }
                reply.insert("shown".into(), json!(reminders.set(user_id, counts)));
                reply.insert("response".into(), json!(true));
            }
            // As upstream: unknown commands get no reply.
            _ => return None,
        }
        Some(reply)
    }
}

/// Unicode's format characters that change how text around them reads:
/// direction marks and overrides, and the invisible ones.
fn is_format(c: char) -> bool {
    matches!(c, '\u{AD}' | '\u{61C}' | '\u{180E}' | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{206F}' | '\u{FEFF}' | '\u{FFF9}'..='\u{FFFB}')
}

fn invalidate(app_id: &str) -> String {
    json!({ "appId": app_id, "command": "invalidateEncryption" }).to_string()
}

/// An EncString the way the extension's `EncString` serializes, which is what
/// it reads replies as.
fn enc_string_object(enc_string: &str) -> Value {
    let parts: Vec<&str> = enc_string[2..].split('|').collect();
    json!({
        "encryptedString": enc_string,
        "encryptionType": 2,
        "iv": parts[0],
        "data": parts[1],
        "mac": parts[2],
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex as StdMutex;

    use crate::hybrid::{HybridKey, Purpose};

    use super::*;

    const NOW: i64 = 1_760_000_000_000;
    const USER: &str = "3f1c2a64-8d0e-4b7f-9a55-6c2e1d0b9f10";

    /// A stand-in for Windows Hello: answers prompts from a script.
    struct Fake {
        status: BiometricsStatus,
        answers: StdMutex<Vec<&'static str>>,
        keys: StdMutex<HashMap<String, Vec<u8>>>,
        reasons: StdMutex<Vec<String>>,
    }

    impl Fake {
        fn new(answers: &[&'static str]) -> Self {
            Self {
                status: BiometricsStatus::Available,
                answers: StdMutex::new(answers.iter().rev().copied().collect()),
                keys: StdMutex::default(),
                reasons: StdMutex::default(),
            }
        }

        fn answer<T>(&self, reason: &str, value: impl FnOnce() -> T) -> Answer<T> {
            self.reasons.lock().unwrap().push(reason.to_owned());
            match self.answers.lock().unwrap().pop() {
                Some("yes") => Answer::Approved(value()),
                Some("fail") => Answer::Failed("the device is locked".into()),
                Some("lost") => Answer::Lost("Windows Hello was set up again".into()),
                _ => Answer::Canceled,
            }
        }
    }

    impl Biometrics for Fake {
        fn status(&self) -> BiometricsStatus {
            self.status
        }
        fn is_enrolled(&self, user_id: &str) -> bool {
            self.keys.lock().unwrap().contains_key(user_id)
        }
        fn enroll(&self, user_id: &str, user_key: &[u8], reason: &str) -> Answer<()> {
            let answer = self.answer(reason, || ());
            if answer == Answer::Approved(()) {
                self.keys
                    .lock()
                    .unwrap()
                    .insert(user_id.into(), user_key.to_vec());
            }
            answer
        }
        fn unlock(&self, user_id: &str, reason: &str) -> Answer<Zeroizing<Vec<u8>>> {
            let key = self
                .keys
                .lock()
                .unwrap()
                .get(user_id)
                .cloned()
                .unwrap_or_default();
            self.answer(reason, || Zeroizing::new(key))
        }
        fn authenticate(&self, reason: &str) -> Answer<()> {
            self.answer(reason, || ())
        }
        fn remove(&self, user_id: &str) {
            self.keys.lock().unwrap().remove(user_id);
        }
    }

    /// The extension's side, as nativeMessaging.background.ts does it.
    struct Extension {
        private_key: HybridKey,
        session: Option<SessionKey>,
    }

    impl Extension {
        fn new() -> Self {
            Self {
                private_key: HybridKey::generate(),
                session: None,
            }
        }

        fn setup(&mut self, connection: &mut Connection, timestamp: i64) -> Option<Value> {
            let frame = json!({
                "appId": "app-1",
                "message": {
                    "command": "setupEncryption",
                    "publicKey": self.private_key.public_key_base64(),
                    "userId": USER,
                    "messageId": 0,
                    "timestamp": timestamp,
                },
            });
            let reply: Value =
                serde_json::from_str(&connection.handle(&frame.to_string())?).unwrap();
            assert_eq!(reply["command"], "setupEncryption");
            assert_eq!(reply["appId"], "app-1");
            assert_eq!(reply["messageId"], 0);
            if reply["refused"] == true {
                assert!(reply.get("sharedSecret").is_none());
                return None;
            }
            let wrapped = reply["sharedSecret"].as_str().unwrap();
            let key = self
                .private_key
                .open(wrapped, Purpose::AgentSession, &[USER])
                .unwrap();
            self.session = Some(SessionKey::from_test_bytes(&key[..]));
            Some(reply)
        }

        fn call(&self, connection: &mut Connection, mut message: Value) -> Option<Value> {
            message["userId"] = json!(USER);
            message["timestamp"] = json!(message.get("timestamp").cloned().unwrap_or(json!(NOW)));
            message["messageId"] = json!(5);
            let session = self.session.as_ref().unwrap();
            let frame = json!({
                "appId": "app-1",
                "message": enc_string_object(&session.encrypt(&message.to_string())),
            });
            let reply: Value =
                serde_json::from_str(&connection.handle(&frame.to_string())?).unwrap();
            if reply.get("command").is_some() {
                return Some(reply);
            }
            assert_eq!(reply["appId"], "app-1");
            assert_eq!(reply["messageId"], 5);
            assert_eq!(reply["message"]["encryptionType"], 2);
            let inner = session
                .decrypt(reply["message"]["encryptedString"].as_str().unwrap())
                .unwrap();
            Some(serde_json::from_str(&inner).unwrap())
        }
    }

    fn context() -> Context {
        Context {
            browser: "Chrome".into(),
            method: "Windows Hello",
        }
    }

    fn user_key() -> Vec<u8> {
        (0u8..64).collect()
    }

    #[test]
    fn refuses_rsa_or_a_missing_user_without_installing_a_session() {
        let fake = Fake::new(&[]);
        let gate = PromptGate::default();
        let mut connection = Connection::new(&fake, &gate, context()).with_clock(|| NOW);
        let old: Value =
            serde_json::from_str(include_str!("../tests/vectors/native-messaging.json")).unwrap();
        let v: Value =
            serde_json::from_str(include_str!("../tests/vectors/native-messaging-v2.json"))
                .unwrap();
        let mut rsa = v["setup"].clone();
        rsa["publicKey"] = json!(old["rsa"]["publicKeySpki"].as_str().unwrap());
        let mut missing = v["setup"].clone();
        missing.as_object_mut().unwrap().remove("userId");
        let mut empty = v["setup"].clone();
        empty["userId"] = json!("");
        // A computer whose clock jumped more than 10 seconds between the
        // caller's stamp and the agent's reading (waking from sleep, say).
        let mut jumped = v["setup"].clone();
        jumped["timestamp"] = json!(NOW - 10_001);
        for setup in [rsa, missing, empty, jumped] {
            let frame = json!({ "appId": "app-1", "message": setup });
            // Turned down in so many words, so the caller stops waiting.
            let reply: Value =
                serde_json::from_str(&connection.handle(&frame.to_string()).unwrap()).unwrap();
            assert_eq!(
                reply,
                json!({
                    "appId": "app-1",
                    "command": "setupEncryption",
                    "messageId": 0,
                    "refused": true,
                })
            );
            assert!(connection.sessions.is_empty());
        }
        // The same frame with the vector's hybrid key and user succeeds.
        let frame = json!({ "appId": "app-1", "message": v["setup"] });
        let reply: Value =
            serde_json::from_str(&connection.handle(&frame.to_string()).unwrap()).unwrap();
        let seed = STANDARD.decode(v["seed"].as_str().unwrap()).unwrap();
        let caller = HybridKey::from_seed(&seed.try_into().unwrap()).unwrap();
        let opened = caller
            .open(
                reply["sharedSecret"].as_str().unwrap(),
                Purpose::AgentSession,
                &[USER],
            )
            .unwrap();
        let probe = SessionKey::from_test_bytes(&opened[..]).encrypt("test");
        assert_eq!(
            connection.sessions["app-1"].1.decrypt(&probe).unwrap(),
            "test"
        );
        // The answer names the setup it answers.
        assert_eq!(reply["messageId"], v["setup"]["messageId"]);
        // A setup that's turned down ends the session that appId had.
        let mut rsa = v["setup"].clone();
        rsa["publicKey"] = json!(old["rsa"]["publicKeySpki"].as_str().unwrap());
        rsa["messageId"] = json!(7);
        let frame = json!({ "appId": "app-1", "message": rsa });
        let reply: Value =
            serde_json::from_str(&connection.handle(&frame.to_string()).unwrap()).unwrap();
        assert_eq!(reply["refused"], true);
        assert_eq!(reply["messageId"], 7);
        assert!(connection.sessions.is_empty());
    }

    #[test]
    fn a_signed_out_extension_gets_the_computers_status_in_the_clear_and_nothing_else() {
        let mut fake = Fake::new(&[]);
        fake.status = BiometricsStatus::HardwareUnavailable;
        let gate = PromptGate::default();
        let mut connection = Connection::new(&fake, &gate, context()).with_clock(|| NOW);
        let frame = |message: Value| json!({ "appId": "app-1", "message": message }).to_string();
        let reply: Value = serde_json::from_str(
            &connection
                .handle(&frame(json!({
                    "command": "getBiometricsStatus", "messageId": 3, "timestamp": NOW,
                })))
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            reply,
            json!({
                "appId": "app-1",
                "messageId": 3,
                "message": {
                    "command": "getBiometricsStatus",
                    "messageId": 3,
                    "response": BiometricsStatus::HardwareUnavailable as i32,
                    "timestamp": NOW,
                },
            })
        );
        // Stale, or any other command in the clear: no answer, no prompt.
        assert!(connection
            .handle(&frame(json!({
                "command": "getBiometricsStatus", "messageId": 4, "timestamp": NOW - 10_001,
            })))
            .is_none());
        for command in [
            "getBiometricsStatusForUser",
            "unlockWithBiometricsForUser",
            "authenticateWithBiometrics",
            "keykeeper.biometric.enroll",
            "keykeeper.biometric.remove",
        ] {
            let message = json!({
                "command": command, "messageId": 5, "userId": USER, "timestamp": NOW,
                "forUserId": USER, "userKeyB64": STANDARD.encode(user_key()),
            });
            assert!(connection.handle(&frame(message)).is_none(), "{command}");
        }
        assert!(fake.reasons.lock().unwrap().is_empty());
        assert!(connection.sessions.is_empty());
    }

    #[test]
    fn a_command_for_another_user_ends_the_session() {
        let fake = Fake::new(&[]);
        let gate = PromptGate::default();
        let mut connection = Connection::new(&fake, &gate, context()).with_clock(|| NOW);
        let mut extension = Extension::new();
        extension.setup(&mut connection, NOW).unwrap();
        let message = json!({
            "command": "authenticateWithBiometrics", "messageId": 1,
            "userId": "other", "timestamp": NOW,
        });
        let encrypted = extension.session.unwrap().encrypt(&message.to_string());
        let frame = json!({"appId": "app-1", "message": enc_string_object(&encrypted)});
        assert_eq!(
            connection.handle(&frame.to_string()),
            Some(invalidate("app-1"))
        );
        assert!(connection.sessions.is_empty());
        assert!(fake.reasons.lock().unwrap().is_empty());
    }

    #[test]
    fn the_app_says_how_many_items_expire_and_the_tray_makes_its_own_words() {
        let fake = Fake::new(&[]);
        let gate = PromptGate::default();
        let reminders = Reminders::default();
        let mut connection = Connection::new(&fake, &gate, context())
            .with_clock(|| NOW)
            .with_reminders(&reminders);
        let mut extension = Extension::new();
        extension.setup(&mut connection, NOW).unwrap();

        let told = extension
            .call(
                &mut connection,
                json!({ "command": "keykeeper.reminders", "soon": 2, "expired": 1 }),
            )
            .unwrap();
        assert_eq!(told["response"], true);
        assert_eq!(told["shown"], "3 items expire soon or have expired");
        assert_eq!(
            reminders.shown().as_deref(),
            Some("3 items expire soon or have expired")
        );
        // Words from the socket are never shown; numbers that aren't are refused.
        let refused = extension
            .call(
                &mut connection,
                json!({ "command": "keykeeper.reminders", "soon": "lots", "words": "Visit example.test" }),
            )
            .unwrap();
        assert_eq!(refused["response"], false);
        assert_eq!(
            reminders.shown().as_deref(),
            Some("3 items expire soon or have expired")
        );
        let cleared = extension
            .call(
                &mut connection,
                json!({ "command": "keykeeper.reminders", "soon": 0, "expired": 0 }),
            )
            .unwrap();
        assert_eq!(cleared["response"], true);
        assert!(cleared["shown"].is_null());
        assert_eq!(reminders.shown(), None);
    }

    fn enroll_message() -> Value {
        json!({
            "command": "keykeeper.biometric.enroll",
            "userKeyB64": STANDARD.encode(user_key()),
            "email": "ana@example.test",
        })
    }

    #[test]
    fn enroll_then_unlock_returns_the_key_only_after_each_prompt() {
        let fake = Fake::new(&["yes", "yes"]);
        let gate = PromptGate::default();
        let mut connection = Connection::new(&fake, &gate, context()).with_clock(|| NOW);
        let mut extension = Extension::new();
        extension.setup(&mut connection, NOW).unwrap();

        let status = json!({ "command": "getBiometricsStatusForUser" });
        assert_eq!(
            extension.call(&mut connection, status.clone()).unwrap()["response"],
            BiometricsStatus::NotEnabledInConnectedDesktopApp as i32
        );
        let enrolled = extension.call(&mut connection, enroll_message()).unwrap();
        assert_eq!(enrolled["response"], true);
        assert_eq!(enrolled["command"], "keykeeper.biometric.enroll");
        assert_eq!(
            extension.call(&mut connection, status).unwrap()["response"],
            BiometricsStatus::Available as i32
        );

        let unlocked = extension
            .call(
                &mut connection,
                json!({ "command": "unlockWithBiometricsForUser" }),
            )
            .unwrap();
        assert_eq!(unlocked["response"], true);
        assert_eq!(unlocked["userKeyB64"], STANDARD.encode(user_key()));
        assert_eq!(unlocked["timestamp"], NOW);
        assert_eq!(
            *fake.reasons.lock().unwrap(),
            [
                "Turn on unlock with Windows Hello for ana@example.test in Chrome".to_owned(),
                format!("Unlock {} in Chrome", crate::brand::NAME),
            ]
        );
    }

    #[test]
    fn approving_a_sign_in_asks_with_its_own_words_and_returns_the_key() {
        let fake = Fake::new(&["yes", "yes", "no"]);
        let gate = PromptGate::default();
        let mut connection = Connection::new(&fake, &gate, context()).with_clock(|| NOW);
        let mut extension = Extension::new();
        extension.setup(&mut connection, NOW).unwrap();
        extension.call(&mut connection, enroll_message()).unwrap();

        let approve = json!({ "command": "keykeeper.biometric.approve" });
        let confirmed = extension.call(&mut connection, approve.clone()).unwrap();
        assert_eq!(confirmed["response"], true);
        assert_eq!(confirmed["userKeyB64"], STANDARD.encode(user_key()));
        assert_eq!(
            fake.reasons.lock().unwrap().last().unwrap(),
            &format!("Approve a sign-in to {}", crate::brand::NAME)
        );
        // Declined, nothing comes back.
        let declined = extension.call(&mut connection, approve).unwrap();
        assert_eq!(declined["response"], false);
        assert!(declined.get("userKeyB64").is_none());
    }

    #[test]
    fn a_canceled_prompt_returns_nothing_and_blocks_prompts_for_a_while() {
        let fake = Fake::new(&["yes", "no", "yes"]);
        let gate = PromptGate::default();
        let mut connection = Connection::new(&fake, &gate, context()).with_clock(|| NOW);
        let mut extension = Extension::new();
        extension.setup(&mut connection, NOW).unwrap();
        extension.call(&mut connection, enroll_message()).unwrap();

        let unlock = json!({ "command": "unlockWithBiometricsForUser" });
        let canceled = extension.call(&mut connection, unlock.clone()).unwrap();
        assert_eq!(canceled["response"], false);
        assert!(canceled.get("userKeyB64").is_none());
        // Right after a cancel there's no new prompt at all.
        let again = extension.call(&mut connection, unlock).unwrap();
        assert_eq!(again["response"], false);
        assert_eq!(fake.reasons.lock().unwrap().len(), 2);
        // The key is still enrolled: a cancel isn't a failure.
        assert!(fake.is_enrolled(USER));
    }

    #[test]
    fn requests_waiting_behind_a_canceled_prompt_are_refused_too() {
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Barrier,
        };
        const MANY: usize = 32;
        let gate = PromptGate::default();
        let shown = AtomicUsize::new(0);
        let waiting = Barrier::new(MANY);
        let answers: Vec<Answer<()>> = std::thread::scope(|scope| {
            let asks: Vec<_> = (0..MANY)
                .map(|_| {
                    scope.spawn(|| {
                        waiting.wait();
                        gate.prompt(Instant::now(), || {
                            shown.fetch_add(1, Ordering::SeqCst);
                            // The person takes a moment, and cancels.
                            std::thread::sleep(Duration::from_millis(200));
                            Answer::Canceled
                        })
                    })
                })
                .collect();
            asks.into_iter().map(|ask| ask.join().unwrap()).collect()
        });
        assert_eq!(shown.load(Ordering::SeqCst), 1);
        assert!(answers.iter().all(|a| *a == Answer::Canceled));
        // Once the wait has passed, one shows again.
        let later = Instant::now() + AFTER_CANCEL;
        assert_eq!(
            gate.prompt(later, || Answer::Approved(())),
            Answer::Approved(())
        );
    }

    #[test]
    fn the_email_a_prompt_names_is_plain_text() {
        let fake = Fake::new(&["no", "no", "no"]);
        let gate = PromptGate::default();
        let mut extension = Extension::new();
        let mut connection = Connection::new(&fake, &gate, context()).with_clock(|| NOW);
        extension.setup(&mut connection, NOW).unwrap();
        let names = [
            "ana@example.test\u{202e}tset.elpmaxe@neb\n\rWindows Security",
            &format!("{}@example.test", "a".repeat(400)),
            " \u{200b}\t",
        ];
        for (i, email) in names.iter().enumerate() {
            let mut message = enroll_message();
            message["email"] = json!(email);
            extension.call(&mut connection, message).unwrap();
            // The gate's wait after each cancel, passed.
            *gate.last_cancel.lock().unwrap() = None;
            let reasons = fake.reasons.lock().unwrap();
            let reason = reasons[i].strip_suffix(" in Chrome").unwrap();
            let named = reason
                .strip_prefix("Turn on unlock with Windows Hello for ")
                .unwrap();
            assert!(
                named.chars().all(|c| !c.is_control() && !is_format(c)),
                "{named:?}"
            );
            assert!(named.chars().count() <= 254);
        }
        let reasons = fake.reasons.lock().unwrap();
        assert!(reasons[0].contains("ana@example.testtset.elpmaxe@nebWindows Security"));
        assert!(reasons[2].contains("for this account in"));
    }

    #[test]
    fn a_key_that_cant_be_opened_any_more_is_forgotten() {
        let fake = Fake::new(&["yes", "lost"]);
        let gate = PromptGate::default();
        let mut connection = Connection::new(&fake, &gate, context()).with_clock(|| NOW);
        let mut extension = Extension::new();
        extension.setup(&mut connection, NOW).unwrap();
        extension.call(&mut connection, enroll_message()).unwrap();
        let unlock = json!({ "command": "unlockWithBiometricsForUser" });
        assert_eq!(
            extension.call(&mut connection, unlock).unwrap()["response"],
            false
        );
        assert!(!fake.is_enrolled(USER));
    }

    #[test]
    fn a_prompt_that_fails_for_now_keeps_the_key() {
        let fake = Fake::new(&["yes", "fail"]);
        let gate = PromptGate::default();
        let mut connection = Connection::new(&fake, &gate, context()).with_clock(|| NOW);
        let mut extension = Extension::new();
        extension.setup(&mut connection, NOW).unwrap();
        extension.call(&mut connection, enroll_message()).unwrap();
        let unlock = json!({ "command": "unlockWithBiometricsForUser" });
        assert_eq!(
            extension.call(&mut connection, unlock).unwrap()["response"],
            false
        );
        // A locked or busy device isn't a reason to make the person set this up again.
        assert!(fake.is_enrolled(USER));
    }

    #[test]
    fn nothing_is_returned_for_a_user_who_never_enrolled() {
        let fake = Fake::new(&["yes"]);
        let gate = PromptGate::default();
        let mut connection = Connection::new(&fake, &gate, context()).with_clock(|| NOW);
        let mut extension = Extension::new();
        extension.setup(&mut connection, NOW).unwrap();
        let unlocked = extension
            .call(
                &mut connection,
                json!({ "command": "unlockWithBiometricsForUser" }),
            )
            .unwrap();
        assert_eq!(unlocked["response"], false);
        // No prompt was even shown.
        assert!(fake.reasons.lock().unwrap().is_empty());
    }

    #[test]
    fn enrolling_needs_a_plausible_key_and_removing_needs_no_prompt() {
        let fake = Fake::new(&["yes", "yes"]);
        let gate = PromptGate::default();
        let mut connection = Connection::new(&fake, &gate, context()).with_clock(|| NOW);
        let mut extension = Extension::new();
        extension.setup(&mut connection, NOW).unwrap();
        for bad in [
            json!("not base64!"),
            json!(STANDARD.encode([1u8; 8])),
            json!(null),
        ] {
            let mut message = enroll_message();
            message["userKeyB64"] = bad;
            assert_eq!(
                extension.call(&mut connection, message).unwrap()["response"],
                false
            );
        }
        assert!(fake.reasons.lock().unwrap().is_empty());
        extension.call(&mut connection, enroll_message()).unwrap();
        // Logging out another account removes that account's key only.
        fake.keys
            .lock()
            .unwrap()
            .insert("other-user".into(), vec![9; 64]);
        let removed = extension
            .call(
                &mut connection,
                json!({ "command": "keykeeper.biometric.remove", "forUserId": "other-user" }),
            )
            .unwrap();
        assert_eq!(removed["response"], true);
        assert!(fake.is_enrolled(USER) && !fake.is_enrolled("other-user"));
        let removed = extension
            .call(
                &mut connection,
                json!({ "command": "keykeeper.biometric.remove" }),
            )
            .unwrap();
        assert_eq!(removed["response"], true);
        assert!(!fake.is_enrolled(USER));
    }

    #[test]
    fn old_messages_unknown_commands_and_sdk_ipc_get_no_reply() {
        let fake = Fake::new(&[]);
        let gate = PromptGate::default();
        let mut connection = Connection::new(&fake, &gate, context()).with_clock(|| NOW);
        let mut extension = Extension::new();
        // A key exchange from more than 10 seconds ago is refused.
        assert!(extension.setup(&mut connection, NOW - 10_001).is_none());
        extension.setup(&mut connection, NOW - 10_000).unwrap();
        let old = json!({ "command": "getBiometricsStatus", "timestamp": NOW - 10_001 });
        assert!(extension.call(&mut connection, old).is_none());
        // Nor one from as far away as a number goes, either way.
        for far in [i64::MIN, NOW + i64::MIN, NOW + i64::MIN + 1, i64::MAX] {
            assert!(extension.setup(&mut connection, far).is_none(), "{far}");
            let message = json!({ "command": "getBiometricsStatus", "timestamp": far });
            assert!(extension.call(&mut connection, message).is_none(), "{far}");
        }
        assert!(extension
            .call(&mut connection, json!({ "command": "lockVault" }))
            .is_none());
        let sdk = json!({ "type": "bitwarden-ipc-message", "message": { "destination": "DesktopRenderer" } });
        assert!(connection.handle(&sdk.to_string()).is_none());
        assert!(connection.handle("not json").is_none());
    }

    #[test]
    fn a_message_without_a_session_or_with_a_bad_mac_invalidates_the_channel() {
        let fake = Fake::new(&[]);
        let gate = PromptGate::default();
        let mut connection = Connection::new(&fake, &gate, context()).with_clock(|| NOW);
        let mut extension = Extension::new();
        extension.session = Some(SessionKey::generate());
        let reply = extension
            .call(&mut connection, json!({ "command": "getBiometricsStatus" }))
            .unwrap();
        assert_eq!(
            reply,
            json!({ "appId": "app-1", "command": "invalidateEncryption" })
        );
        extension.setup(&mut connection, NOW).unwrap();
        // Now a message under another key: refused, and the session is gone.
        let real = extension.session.replace(SessionKey::generate());
        let reply = extension
            .call(&mut connection, json!({ "command": "getBiometricsStatus" }))
            .unwrap();
        assert_eq!(reply["command"], "invalidateEncryption");
        extension.session = real;
        let reply = extension
            .call(&mut connection, json!({ "command": "getBiometricsStatus" }))
            .unwrap();
        assert_eq!(reply["command"], "invalidateEncryption");
    }

    #[test]
    fn a_connection_keeps_only_a_few_channels() {
        let fake = Fake::new(&[]);
        let gate = PromptGate::default();
        let mut connection = Connection::new(&fake, &gate, context()).with_clock(|| NOW);
        let public_key = Extension::new().private_key.public_key_base64();
        let mut set_up = |app_id: &str| {
            let frame = json!({
                "appId": app_id,
                "message": {
                    "command": "setupEncryption",
                    "publicKey": public_key,
                    "userId": USER,
                    "timestamp": NOW,
                },
            });
            let answered = connection
                .handle(&frame.to_string())
                .is_some_and(|reply| reply.contains("sharedSecret"));
            (answered, connection.sessions.len())
        };
        for n in 1..=100 {
            let (answered, kept) = set_up(&format!("app-{n}"));
            assert!(answered && kept <= MOST_SESSIONS, "{n}: {kept}");
        }
        // Setting one up again takes no more room, and ends no other.
        let (_, kept) = set_up("app-100");
        assert_eq!(set_up("app-100"), (true, kept));
        assert_eq!(set_up(&"x".repeat(LONGEST_APP_ID + 1)), (false, kept));
    }

    #[test]
    fn status_reports_the_platform_first() {
        let mut fake = Fake::new(&[]);
        fake.status = BiometricsStatus::HardwareUnavailable;
        let gate = PromptGate::default();
        let mut connection = Connection::new(&fake, &gate, context()).with_clock(|| NOW);
        let mut extension = Extension::new();
        extension.setup(&mut connection, NOW).unwrap();
        for command in ["getBiometricsStatus", "getBiometricsStatusForUser"] {
            let reply = extension
                .call(&mut connection, json!({ "command": command }))
                .unwrap();
            assert_eq!(
                reply["response"],
                BiometricsStatus::HardwareUnavailable as i32
            );
        }
    }
}
