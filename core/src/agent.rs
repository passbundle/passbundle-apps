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

use crate::crypto::{EncString, SymmetricKey};
use crate::error::{Error, Result};
use crate::hybrid::{HybridKey, Purpose};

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
/// How long the app waits for the agent to set up the channel, or to answer
/// anything that shows no prompt: an agent that doesn't answer (one from
/// before piece 9, say) is given up on, never waited on forever.
const ANSWER_WAIT: Duration = Duration::from_secs(10);
/// How long it waits for an answer that a prompt comes before: the person
/// has up to 60 seconds, as the extension gives them.
const PROMPT_WAIT: Duration = Duration::from_secs(65);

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

fn open_session(key: &HybridKey, wrapped: &str, user_id: &str) -> Result<SymmetricKey> {
    key.open_key(wrapped, Purpose::AgentSession, &[user_id])
}

/// Which agent to ask, and for whom: read from the app, then used without
/// it, so the bridge never holds the accounts while it waits on the agent
/// (ffi.rs, `gathered_then`).
#[derive(Clone, Debug)]
pub struct Target {
    pub address: PathBuf,
    pub program: PathBuf,
    pub user_id: String,
}

impl Target {
    pub fn connect(&self) -> Result<Agent> {
        Agent::connect(&self.address, &self.program, &self.user_id)
    }

    /// `connect`, waiting for an agent this program just started to listen
    /// (`Agent::connect_once_started`). Never while holding the accounts.
    pub fn connect_once_started(&self) -> Result<Agent> {
        Agent::connect_once_started(&self.address, &self.program, &self.user_id)
    }
}

/// Turns biometric unlock off in the agent for each of `removals`, one
/// after another, as signing out and the local vaults' changes leave it for
/// later (`Accounts::take_agent_removals`). A failure is let go, as those
/// always let it go. Never while holding the accounts (ffi.rs,
/// `on_accounts`).
pub fn remove_all(removals: Vec<Target>) {
    for target in removals {
        let _ = target.connect().and_then(|mut agent| agent.remove());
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
        Agent::connect_within(address, expected, user_id, ANSWER_WAIT)
    }

    /// `connect`, except that while an agent this program started
    /// (`Agent::start`) is on its way, nothing at `address` yet means not
    /// yet: it waits for the agent to listen, `STARTING_FOR` at most. It can
    /// wait that long, so it's never called while holding the accounts: the
    /// bridge calls it only from the second half of `gathered_then` (ffi.rs).
    pub fn connect_once_started(address: &Path, expected: &Path, user_id: &str) -> Result<Agent> {
        Agent::open(address, expected, user_id, ANSWER_WAIT, reach)
    }

    fn connect_within(
        address: &Path,
        expected: &Path,
        user_id: &str,
        wait: Duration,
    ) -> Result<Agent> {
        Agent::open(address, expected, user_id, wait, |address| {
            passbundle_ipc::connect(address).map_err(|_| Error::NoAgent)
        })
    }

    /// Reaches the agent at `address` with `reach`, and sets up the channel.
    fn open(
        address: &Path,
        expected: &Path,
        user_id: &str,
        wait: Duration,
        reach: fn(&Path) -> Result<ClientStream>,
    ) -> Result<Agent> {
        if user_id.is_empty() {
            return Err(Error::Refused("the agent needs a user id"));
        }
        let mut stream = reach(address)?;
        if !passbundle_ipc::reached(&stream, expected) {
            return Err(Error::Refused(
                "the program there isn't PassBundle's desktop agent",
            ));
        }
        stream.set_read_timeout(Some(wait)).map_err(lost)?;
        let hello = json!({ "keykeeper.host": { "browser": CALLER } });
        write_frame(&mut stream, hello.to_string().as_bytes()).map_err(lost)?;

        // A fresh recipient for this connection only.
        let key = HybridKey::generate();
        let app_id = uuid::Uuid::new_v4().to_string();
        let setup = json!({
            "appId": app_id,
            "message": {
                "command": "setupEncryption",
                "publicKey": key.public_key_base64(),
                "userId": user_id,
                "messageId": 0,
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
            // An agent that turns the setup down says so (its clock is far
            // from this one, say), and the app stops at once.
            let Some(wrapped) = reply["sharedSecret"].as_str() else {
                return Err(Error::Refused(
                    "the desktop agent turned down the encrypted session; quit PassBundle and open it again",
                ));
            };
            break open_session(&key, wrapped, user_id)?;
        };
        Ok(Agent {
            stream,
            app_id,
            session,
            user_id: user_id.to_owned(),
            next_message: 0,
        })
    }

    /// One command over the channel, and the agent's answer to it, waited
    /// for up to `wait`.
    fn call(&mut self, command: &str, extra: Value, wait: Duration) -> Result<Value> {
        self.stream.set_read_timeout(Some(wait)).map_err(lost)?;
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
            // An answer can carry the user key: every copy is wiped.
            let text = Zeroizing::new(EncString::parse(enc)?.decrypt_string(&self.session)?);
            let mut inner: Value = serde_json::from_str(&text)
                .map_err(|_| Error::Damaged("an answer from the agent"))?;
            if inner["messageId"] != id || !is_fresh(&inner, now_ms()) {
                forget_key(&mut inner);
                return Err(Error::Refused(
                    "an answer from the agent was stale or for another request",
                ));
            }
            return Ok(inner);
        }
    }

    pub fn status(&mut self) -> Result<Status> {
        let reply = self.call("getBiometricsStatusForUser", json!({}), ANSWER_WAIT)?;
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
        let reply = self.call("keykeeper.biometric.enroll", extra.clone(), PROMPT_WAIT);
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
        let mut reply = self.call(command, json!({}), PROMPT_WAIT)?;
        let key = match (reply["response"] == true, reply["userKeyB64"].as_str()) {
            (true, Some(b64)) => STANDARD
                .decode(b64)
                .map(Zeroizing::new)
                .map_err(|_| Error::Damaged("the key from the agent"))
                .and_then(|bytes| SymmetricKey::from_bytes(&bytes))
                .map(Some),
            _ => Ok(None),
        };
        // Wiped whether or not the key was one.
        forget_key(&mut reply);
        key
    }

    /// How many of this account's items expire soon and how many have
    /// expired (expiration.rs), for the agent's tray: two numbers, never
    /// which items; the agent makes its own words from them. Zeros clear it.
    /// Answers the words the tray now shows, if any.
    pub fn reminders(&mut self, counts: crate::expiration::Counts) -> Result<Option<String>> {
        // An older agent doesn't know the command and never answers: don't
        // wait on it for long.
        let reply = self.call(
            "keykeeper.reminders",
            json!({ "soon": counts.soon, "expired": counts.expired }),
            ANSWER_WAIT,
        )?;
        Ok(reply["shown"].as_str().map(str::to_owned))
    }

    /// Turns it off for this account (for the extension too: it's one enrollment).
    pub fn remove(&mut self) -> Result<()> {
        self.call("keykeeper.biometric.remove", json!({}), ANSWER_WAIT)
            .map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A stand-in agent in this test program on a private socket: it reads
    /// the hello and the setup, then does what `answer` says with the setup.
    /// Computers only: phones have no desktop agent, and no socket folder
    /// tests can write to.
    #[cfg(not(phone))]
    fn stand_in(
        name: &str,
        answer: impl FnOnce(&Value) -> Option<Value> + Send + 'static,
    ) -> (PathBuf, std::thread::JoinHandle<()>) {
        let base = if cfg!(unix) {
            PathBuf::from("/tmp")
        } else {
            std::env::temp_dir()
        };
        let home = base.join(format!("pb-{name}-{}", uuid::Uuid::new_v4().simple()));
        let address =
            passbundle_ipc::address_for(home.as_os_str(), crate::brand::NAME, crate::brand::DOMAIN);
        let listener = passbundle_ipc::Listener::bind(&address).unwrap();
        let agent = std::thread::spawn(move || {
            let mut stream = listener.accept().unwrap();
            let _hello = read_frame(&mut stream).unwrap().unwrap();
            let setup: Value =
                serde_json::from_slice(&read_frame(&mut stream).unwrap().unwrap()).unwrap();
            match answer(&setup) {
                Some(reply) => write_frame(&mut stream, reply.to_string().as_bytes()).unwrap(),
                // An agent from before piece 9: it says nothing, and keeps
                // the connection open until the app hangs up.
                None => while let Ok(Some(_)) = read_frame(&mut stream) {},
            }
            let _ = std::fs::remove_dir_all(home);
        });
        (address, agent)
    }

    #[cfg(not(phone))]
    #[test]
    fn an_agent_that_says_nothing_is_given_up_on() {
        let (address, agent) = stand_in("quiet-agent", |_| None);
        let this = std::env::current_exe().unwrap();
        let started = std::time::Instant::now();
        let error = Agent::connect_within(&address, &this, "ana", Duration::from_millis(500))
            .err()
            .expect("no session from an agent that says nothing");
        assert_eq!(error, Error::AgentStopped);
        assert!(started.elapsed() < Duration::from_secs(5));
        agent.join().unwrap();
    }

    #[cfg(not(phone))]
    #[test]
    fn an_agent_that_turns_the_setup_down_is_heard_at_once() {
        // As the agent answers a setup whose clock is more than 10 seconds
        // from its own (a computer waking up, say).
        let (address, agent) = stand_in("refusing-agent", |setup| {
            Some(json!({
                "appId": setup["appId"],
                "command": "setupEncryption",
                "messageId": setup["message"]["messageId"],
                "refused": true,
            }))
        });
        let this = std::env::current_exe().unwrap();
        let started = std::time::Instant::now();
        let error = Agent::connect_within(&address, &this, "ana", Duration::from_secs(30))
            .err()
            .expect("no session from an agent that turned it down");
        assert!(matches!(error, Error::Refused(_)), "{error:?}");
        assert!(started.elapsed() < Duration::from_secs(10));
        agent.join().unwrap();
    }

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

    /// The fixed agent reply and type 2 messages also checked by Go.
    #[test]
    fn speaks_the_channel_as_the_vectors_say() {
        let v: Value = serde_json::from_str(include_str!(
            "../../agent/tests/vectors/native-messaging-v2.json"
        ))
        .unwrap();
        let b64 = |v: &Value| STANDARD.decode(v.as_str().unwrap()).unwrap();
        let key = HybridKey::from_seed(&b64(&v["seed"]).try_into().unwrap()).unwrap();
        assert_eq!(key.public_key_base64(), v["setup"]["publicKey"]);
        let user = v["setup"]["userId"].as_str().unwrap();
        let wrapped = v["sharedSecret"].as_str().unwrap();
        let session = open_session(&key, wrapped, user).unwrap();
        assert_eq!(session.to_bytes()[..], b64(&v["sessionKey"]));
        assert!(open_session(&key, wrapped, "another user").is_err());
        assert!(open_session(&HybridKey::generate(), wrapped, user).is_err());
        let old: Value = serde_json::from_str(include_str!(
            "../../agent/tests/vectors/native-messaging.json"
        ))
        .unwrap();
        assert!(open_session(
            &key,
            old["rsa"]["wrappedSessionKey"].as_str().unwrap(),
            user
        )
        .is_err());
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
    }
}
