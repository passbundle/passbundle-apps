//! Unlocking with Windows Hello or Touch ID through the desktop agent
//! (docs/core.md, "Unlock with Windows Hello or Touch ID"). The app is one
//! more client of the agent, on the agent's own socket, speaking the protocol
//! the browser extension does, and sharing its enrollment. It sends nothing
//! until it knows it reached the agent installed next to the app.

use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::{engine::general_purpose::STANDARD, Engine};
use passbundle_ipc::{read_frame, write_frame, ClientStream};
use serde_json::{json, Value};
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::{EncString, PrivateKey, SymmetricKey};
use crate::error::{Error, Result};

/// What the agent says about unlocking an account this way.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// Turned on for this account: the app can offer it.
    SetUp,
    /// Available here, but not turned on for this account.
    NotSetUp,
    /// No Windows Hello or Touch ID on this computer, or not set up in the OS.
    Unavailable,
}

/// How the agent's prompts name the app ("Unlock PassBundle in the PassBundle app").
const CALLER: &str = "the PassBundle app";
/// Both sides drop a message more than 10 seconds from their clock.
const VALID_MS: u64 = 10_000;

fn is_fresh(message: &Value, now: i64) -> bool {
    message["timestamp"]
        .as_i64()
        .is_some_and(|t| now.abs_diff(t) <= VALID_MS)
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// The agent's socket failed partway: it stopped answering. (Its words are
/// the OS's, which nobody needs to read.)
fn lost(_: std::io::Error) -> Error {
    Error::AgentStopped
}

/// How long a connection waits for an agent this program just started to
/// listen. It normally does within a second; a computer still busy signing
/// in can take longer.
const STARTING_FOR: Duration = Duration::from_secs(10);
/// How often a connection tries again meanwhile.
const STARTING_RETRY: Duration = Duration::from_millis(50);

/// The agent this program started last (`Agent::start`), while it may not
/// be listening yet.
static STARTING: Mutex<Option<Starting>> = Mutex::new(None);

struct Starting {
    address: PathBuf,
    agent: Arc<Mutex<Child>>,
    since: Instant,
}

/// Whether an agent this program started for `address` may still be on its
/// way: started less than `STARTING_FOR` ago, and still running. One that
/// exited (another was already running, or it couldn't listen) isn't.
fn starting(address: &Path) -> bool {
    let mut last = STARTING.lock().unwrap_or_else(PoisonError::into_inner);
    let Some(started) = last.as_ref() else {
        return false;
    };
    let running = matches!(
        started
            .agent
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .try_wait(),
        Ok(None)
    );
    if !running || started.since.elapsed() >= STARTING_FOR {
        *last = None;
        return false;
    }
    started.address == address
}

/// The agent's socket. While an agent this program started is on its way,
/// nothing there yet means not yet, rather than no agent: the app starts
/// the agent as it opens, and asks it about Windows Hello right away.
fn reach(address: &Path) -> Result<ClientStream> {
    loop {
        match passbundle_ipc::connect(address) {
            Ok(stream) => return Ok(stream),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
                ) && starting(address) =>
            {
                std::thread::sleep(STARTING_RETRY)
            }
            Err(_) => return Err(Error::NoAgent),
        }
    }
}

/// An agent this program started. It keeps running when this is dropped.
pub struct StartedAgent(Arc<Mutex<Child>>);

impl StartedAgent {
    /// Stops it (the core's tests).
    pub fn stop(&self) {
        let mut agent = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let _ = agent.kill();
        let _ = agent.wait();
    }
}

/// Overwrites a user key in a message before it's dropped.
fn forget_key(message: &mut Value) {
    if let Some(Value::String(key)) = message.get_mut("userKeyB64") {
        key.zeroize();
    }
}

pub struct Agent {
    stream: ClientStream,
    app_id: String,
    session: SymmetricKey,
    user_id: String,
    next_message: i64,
}

impl Agent {
    /// Where this person's agent listens, and the agent installed next to this program.
    pub fn installed() -> Result<(PathBuf, PathBuf)> {
        let program = std::env::current_exe().map_err(|_| Error::NoAgent)?;
        Ok((
            passbundle_ipc::address(crate::brand::NAME, crate::brand::DOMAIN),
            passbundle_ipc::agent_next_to(&program, crate::brand::NAME),
        ))
    }

    /// Starts the agent installed next to this program when it isn't running,
    /// so its tray is there (and Windows Hello with it). It keeps running when
    /// the app closes; only one runs per person. Returns whether it started one.
    pub fn start_installed() -> Result<bool> {
        let (address, program) = Agent::installed()?;
        Ok(Agent::start(&address, Command::new(program))?.is_some())
    }

    /// Starts the agent `command` runs, unless one listens at `address`
    /// already or this program started one there that's still on its way.
    /// Until it listens, `connect_once_started` waits for it (while it runs,
    /// and `STARTING_FOR` at most) instead of finding no agent.
    pub fn start(address: &Path, mut command: Command) -> Result<Option<StartedAgent>> {
        if passbundle_ipc::connect(address).is_ok() || starting(address) {
            return Ok(None);
        }
        if !Path::new(command.get_program()).is_file() {
            return Err(Error::NoAgent);
        }
        let agent = Arc::new(Mutex::new(command.spawn().map_err(|_| Error::NoAgent)?));
        *STARTING.lock().unwrap_or_else(PoisonError::into_inner) = Some(Starting {
            address: address.to_owned(),
            agent: Arc::clone(&agent),
            since: Instant::now(),
        });
        Ok(Some(StartedAgent(agent)))
    }

    /// Connects to the agent at `address`, which must be the program at
    /// `expected`, and sets up the encrypted channel for `user_id`.
    pub fn connect(address: &Path, expected: &Path, user_id: &str) -> Result<Agent> {
        Agent::open(address, expected, user_id, |address| {
            passbundle_ipc::connect(address).map_err(|_| Error::NoAgent)
        })
    }

    /// `connect`, except that while an agent this program started
    /// (`Agent::start`) is on its way, nothing at `address` yet means not
    /// yet: it waits for the agent to listen, `STARTING_FOR` at most. It can
    /// wait that long, so it's never called while holding the accounts
    /// (ffi.rs).
    pub fn connect_once_started(address: &Path, expected: &Path, user_id: &str) -> Result<Agent> {
        Agent::open(address, expected, user_id, reach)
    }

    /// Reaches the agent at `address` with `reach`, and sets up the channel.
    fn open(
        address: &Path,
        expected: &Path,
        user_id: &str,
        reach: fn(&Path) -> Result<ClientStream>,
    ) -> Result<Agent> {
        let mut stream = reach(address)?;
        if !passbundle_ipc::reached(&stream, expected) {
            return Err(Error::Refused(
                "the program there isn't PassBundle's desktop agent",
            ));
        }
        let hello = json!({ "keykeeper.host": { "browser": CALLER } });
        write_frame(&mut stream, hello.to_string().as_bytes()).map_err(lost)?;

        // The key exchange: a new RSA key; the agent's 64-byte session key comes back wrapped with it.
        let key = PrivateKey::generate()?;
        let app_id = uuid::Uuid::new_v4().to_string();
        let setup = json!({
            "appId": app_id,
            "message": {
                "command": "setupEncryption",
                "publicKey": STANDARD.encode(key.public_key_der()),
                "userId": user_id,
                "timestamp": now_ms(),
            },
        });
        write_frame(&mut stream, setup.to_string().as_bytes()).map_err(lost)?;
        let session = loop {
            let frame = read_frame(&mut stream)
                .map_err(lost)?
                .ok_or(Error::NoAgent)?;
            let reply: Value = serde_json::from_slice(&frame)
                .map_err(|_| Error::Damaged("an answer from the agent"))?;
            if reply["appId"] != app_id.as_str() || reply["command"] != "setupEncryption" {
                continue;
            }
            let wrapped = reply["sharedSecret"]
                .as_str()
                .ok_or(Error::Damaged("the agent's session key"))?;
            let data = STANDARD
                .decode(wrapped)
                .map_err(|_| Error::Damaged("the agent's session key"))?;
            break SymmetricKey::from_bytes(&key.decrypt(&EncString::Rsa {
                sha256: false,
                data,
            })?)?;
        };
        Ok(Agent {
            stream,
            app_id,
            session,
            user_id: user_id.to_owned(),
            next_message: 0,
        })
    }

    /// One command over the channel, and the agent's answer to it.
    fn call(&mut self, command: &str, extra: Value) -> Result<Value> {
        self.next_message += 1;
        let id = self.next_message;
        let mut message = json!({ "command": command, "messageId": id, "userId": self.user_id, "timestamp": now_ms() });
        if let (Some(m), Value::Object(extra)) = (message.as_object_mut(), extra) {
            m.extend(extra);
        }
        let plain = Zeroizing::new(message.to_string());
        forget_key(&mut message);
        let encrypted = self.session.encrypt(plain.as_bytes()).to_string();
        let frame = json!({ "appId": self.app_id, "messageId": id, "message": { "encryptedString": encrypted } });
        write_frame(&mut self.stream, frame.to_string().as_bytes()).map_err(lost)?;
        loop {
            let frame = read_frame(&mut self.stream)
                .map_err(lost)?
                .ok_or(Error::NoAgent)?;
            let outer: Value = serde_json::from_slice(&frame)
                .map_err(|_| Error::Damaged("an answer from the agent"))?;
            if outer["command"] == "invalidateEncryption" {
                return Err(Error::Refused(
                    "the desktop agent ended the encrypted session",
                ));
            }
            if outer["appId"] != self.app_id.as_str() || outer["messageId"] != id {
                continue;
            }
            let enc = outer["message"]["encryptedString"]
                .as_str()
                .ok_or(Error::Damaged("an answer from the agent"))?;
            let text = EncString::parse(enc)?.decrypt_string(&self.session)?;
            let inner: Value = serde_json::from_str(&text)
                .map_err(|_| Error::Damaged("an answer from the agent"))?;
            if inner["messageId"] != id || !is_fresh(&inner, now_ms()) {
                return Err(Error::Refused(
                    "an answer from the agent was stale or for another request",
                ));
            }
            return Ok(inner);
        }
    }

    pub fn status(&mut self) -> Result<Status> {
        let reply = self.call("getBiometricsStatusForUser", json!({}))?;
        Ok(match reply["response"].as_i64() {
            Some(0) => Status::SetUp,
            // Not turned on for this account (upstream's "not enabled in the connected desktop app").
            Some(8) => Status::NotSetUp,
            _ => Status::Unavailable,
        })
    }

    /// Turns it on for this account: the agent asks for Windows Hello or Touch
    /// ID, then keeps the user key sealed. Returns whether the person agreed.
    pub fn enroll(&mut self, user_key: &SymmetricKey, email: &str) -> Result<bool> {
        let key_b64 = Zeroizing::new(STANDARD.encode(&*user_key.to_bytes()));
        let mut extra = json!({ "userKeyB64": key_b64.as_str(), "email": email });
        let reply = self.call("keykeeper.biometric.enroll", extra.clone());
        forget_key(&mut extra);
        Ok(reply?["response"] == true)
    }

    /// Asks for Windows Hello or Touch ID and returns the user key, or None if
    /// the person cancelled (or it isn't turned on for this account).
    pub fn unlock(&mut self) -> Result<Option<SymmetricKey>> {
        self.key_after("unlockWithBiometricsForUser")
    }

    /// The same key, behind a prompt that says it's to approve a sign-in
    /// from another device (docs/core.md, "Approving a sign-in"). None if
    /// the person cancelled.
    pub fn unlock_to_approve(&mut self) -> Result<Option<SymmetricKey>> {
        self.key_after("keykeeper.biometric.approve")
    }

    fn key_after(&mut self, command: &str) -> Result<Option<SymmetricKey>> {
        let mut reply = self.call(command, json!({}))?;
        let key = match (reply["response"] == true, reply["userKeyB64"].as_str()) {
            (true, Some(b64)) => {
                let bytes = Zeroizing::new(
                    STANDARD
                        .decode(b64)
                        .map_err(|_| Error::Damaged("the key from the agent"))?,
                );
                Some(SymmetricKey::from_bytes(&bytes)?)
            }
            _ => None,
        };
        forget_key(&mut reply);
        Ok(key)
    }

    /// How many of this account's items expire soon and how many have
    /// expired (expiration.rs), for the agent's tray: two numbers, never
    /// which items; the agent makes its own words from them. Zeros clear it.
    /// Answers the words the tray now shows, if any.
    pub fn reminders(&mut self, counts: crate::expiration::Counts) -> Result<Option<String>> {
        // An older agent doesn't know the command and never answers: don't
        // wait on it for long (where the socket can say so).
        #[cfg(unix)]
        let _ = self
            .stream
            .set_read_timeout(Some(std::time::Duration::from_secs(10)));
        let reply = self.call(
            "keykeeper.reminders",
            json!({ "soon": counts.soon, "expired": counts.expired }),
        )?;
        Ok(reply["shown"].as_str().map(str::to_owned))
    }

    /// Turns it off for this account (for the extension too: it's one enrollment).
    pub fn remove(&mut self) -> Result<()> {
        self.call("keykeeper.biometric.remove", json!({}))
            .map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_answer_from_about_now_is_fresh() {
        const NOW: i64 = 1_760_000_000_000;
        for near in [NOW - 10_000, NOW, NOW + 10_000] {
            assert!(is_fresh(&json!({ "timestamp": near }), NOW), "{near}");
        }
        for far in [
            NOW - 10_001,
            NOW + 10_001,
            NOW + i64::MIN,
            i64::MIN,
            i64::MAX,
        ] {
            assert!(!is_fresh(&json!({ "timestamp": far }), NOW), "{far}");
        }
        assert!(!is_fresh(&json!({}), NOW));
    }

    /// The protocol's vectors (agent/tests/vectors/native-messaging.json),
    /// which upstream's own crypto also checks: the core's half of the channel
    /// makes and opens exactly what the agent and the extension do.
    #[test]
    fn speaks_the_channel_as_the_vectors_say() {
        let v: Value = serde_json::from_str(include_str!(
            "../../agent/tests/vectors/native-messaging.json"
        ))
        .unwrap();
        let b64 = |v: &Value| STANDARD.decode(v.as_str().unwrap()).unwrap();
        let session = SymmetricKey::from_bytes(&b64(&v["sessionKey"])).unwrap();
        for m in v["messages"].as_array().unwrap() {
            let enc = m["encString"].as_str().unwrap();
            assert_eq!(
                &*EncString::parse(enc)
                    .unwrap()
                    .decrypt_string(&session)
                    .unwrap(),
                m["plaintext"].as_str().unwrap()
            );
            let iv: [u8; 16] = b64(&m["iv"]).try_into().unwrap();
            assert_eq!(
                session
                    .encrypt_with_iv(m["plaintext"].as_str().unwrap().as_bytes(), iv)
                    .to_string(),
                enc
            );
        }
        let private = PrivateKey::from_pkcs8_der(&b64(&v["rsa"]["privateKeyPkcs8"])).unwrap();
        assert_eq!(private.public_key_der(), b64(&v["rsa"]["publicKeySpki"]));
        let unwrapped = private
            .decrypt(&EncString::Rsa {
                sha256: false,
                data: b64(&v["rsa"]["wrappedSessionKey"]),
            })
            .unwrap();
        assert_eq!(*unwrapped, b64(&v["sessionKey"]));
    }
}
