//! Serves the extension: accepts the native-messaging host's connections on
//! the agent's socket and answers each with [`protocol::Connection`]. Nothing
//! here listens on the network. Only a program installed with the agent (its
//! host, or the app) is answered ([`Peers`]; DESIGN.md, "Biometric unlock").

use std::{
    io,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    thread,
    time::{Duration, Instant},
};

use serde_json::Value;

use crate::{
    biometrics,
    ipc::{self, read_frame, write_frame},
    protocol::{Biometrics, Connection, Context, PromptGate},
    reminders::Reminders,
};

/// The first frame a host sends: who started it, for prompt text.
pub const HELLO: &str = "keykeeper.host";

/// How many connections at once: each browser profile with the extension has
/// one, and the app one while it asks for something. Each takes a thread, so
/// a program that opens more is hung up on.
const MOST_CONNECTIONS: usize = 64;

/// How long the agent waits before it listens again after its socket fails,
/// one pause per failure in a row. After the last it stops, and the agent
/// exits (main.rs), so the app's next start starts a new one.
pub const LISTEN_AGAIN_AFTER: [Duration; 6] = [
    Duration::from_millis(100),
    Duration::from_millis(250),
    Duration::from_millis(500),
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(4),
];

/// A socket that served this long before it failed starts the count of
/// failures in a row over.
const SETTLED: Duration = Duration::from_secs(60);

/// Where connections come from: the agent's socket ([`ipc::Listener`]).
pub trait Accept {
    fn accept(&self) -> io::Result<ipc::ServerStream>;
}

impl Accept for ipc::Listener {
    fn accept(&self) -> io::Result<ipc::ServerStream> {
        ipc::Listener::accept(self)
    }
}

/// Who the agent answers: a program installed with it, as the OS names the
/// program at the other end (`passbundle_ipc::installed_with`). The host
/// beside it and the app it's in or beside each find the agent the same way,
/// so each side checks the other.
pub struct Peers {
    agent: PathBuf,
    /// A test that is the app itself (core/tests/agent.rs, the app's tests):
    /// the program `PASSBUNDLE_AGENT_TEST_PEER` names, in test builds only.
    test: Option<PathBuf>,
}

impl Peers {
    /// This agent's.
    pub fn installed() -> Peers {
        let agent = std::env::current_exe().unwrap_or_default();
        #[cfg(feature = "test-authenticator")]
        let test = std::env::var_os("PASSBUNDLE_AGENT_TEST_PEER").map(PathBuf::from);
        #[cfg(not(feature = "test-authenticator"))]
        let test = None;
        Peers { agent, test }
    }

    /// Those of the agent at `agent`.
    pub fn of(agent: PathBuf) -> Peers {
        Peers { agent, test: None }
    }

    fn take(&self, program: &Path) -> bool {
        let same = |a: &Path, b: &Path| match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
            (Ok(a), Ok(b)) => a == b,
            _ => false,
        };
        passbundle_ipc::installed_with(&self.agent, program, crate::brand::NAME)
            || self.test.as_deref().is_some_and(|test| same(test, program))
    }
}

pub struct Server {
    biometrics: Box<dyn Biometrics>,
    peers: Peers,
    gate: PromptGate,
    /// What the tray says about items expiring (reminders.rs).
    reminders: Arc<Reminders>,
    connections: AtomicUsize,
}

/// One of the `MOST_CONNECTIONS`, given back when it's dropped.
struct Place(Arc<Server>);

impl Place {
    fn take(server: &Arc<Server>) -> Option<Place> {
        let place = Place(Arc::clone(server));
        let taken = server.connections.fetch_add(1, Ordering::SeqCst);
        (taken < MOST_CONNECTIONS).then_some(place)
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.0.connections.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Server {
    pub fn new(biometrics: Box<dyn Biometrics>, reminders: Arc<Reminders>) -> Arc<Self> {
        Self::answering(Peers::installed(), biometrics, reminders)
    }

    pub fn answering(
        peers: Peers,
        biometrics: Box<dyn Biometrics>,
        reminders: Arc<Reminders>,
    ) -> Arc<Self> {
        Arc::new(Self {
            peers,
            biometrics,
            gate: PromptGate::default(),
            reminders,
            connections: AtomicUsize::new(0),
        })
    }

    /// Accepts connections until the listener fails, and says why; each
    /// connection gets a thread. The listener is closed by then.
    pub fn serve(self: Arc<Self>, listener: impl Accept) -> io::Error {
        loop {
            let stream = match listener.accept() {
                Ok(stream) => stream,
                Err(error) => return error,
            };
            let Some(place) = Place::take(&self) else {
                continue;
            };
            thread::spawn(move || {
                if let Err(e) = place.0.handle(stream) {
                    eprintln!("connection ended: {e}");
                }
            });
        }
    }

    /// Serves on `listener` and, each time a socket fails, on a new one from
    /// `listen`, after the next of `pauses`. A socket that serves `SETTLED`
    /// before it fails starts the pauses over. Says why it stopped once they
    /// run out: the agent then exits rather than stay in the tray with no
    /// socket, which no app or extension could reach.
    pub fn keep_serving<L: Accept>(
        self: Arc<Self>,
        mut listener: L,
        mut listen: impl FnMut() -> io::Result<L>,
        pauses: &[Duration],
    ) -> io::Error {
        let mut failed = 0;
        loop {
            let since = Instant::now();
            let mut error = Arc::clone(&self).serve(listener);
            if since.elapsed() >= SETTLED {
                failed = 0;
            }
            listener = loop {
                let Some(pause) = pauses.get(failed) else {
                    return error;
                };
                eprintln!("listening again for the extension after: {error}");
                failed += 1;
                thread::sleep(*pause);
                match listen() {
                    Ok(listener) => break listener,
                    Err(e) => error = e,
                }
            };
        }
    }

    fn handle(&self, mut stream: ipc::ServerStream) -> io::Result<()> {
        // Nothing is read from a program that isn't installed with the agent.
        if !ipc::client_program(&stream).is_some_and(|program| self.peers.take(&program)) {
            return Ok(());
        }
        let mut browser = String::from("your browser");
        let mut connection: Option<Connection> = None;
        let mut first = true;
        while let Some(frame) = read_frame(&mut stream)? {
            let Ok(text) = std::str::from_utf8(&frame) else {
                continue;
            };
            // Only the first frame may name the caller: the host's, before
            // anything it passes on from whoever started it.
            let said_hello = std::mem::take(&mut first);
            if connection.is_none() {
                if let Some(name) = hello(text).filter(|_| said_hello) {
                    browser = name;
                    continue;
                }
                connection = Some(
                    Connection::new(
                        self.biometrics.as_ref(),
                        &self.gate,
                        Context {
                            browser: browser.clone(),
                            method: biometrics::METHOD,
                        },
                    )
                    .with_reminders(&self.reminders),
                );
            }
            if let Some(reply) = connection.as_mut().unwrap().handle(text) {
                write_frame(&mut stream, reply.as_bytes())?;
            }
        }
        Ok(())
    }
}

/// The browser's name from a host's hello, if this frame is one.
fn hello(text: &str) -> Option<String> {
    let value: Value = serde_json::from_str(text).ok()?;
    let name = value.get(HELLO)?.get("browser")?.as_str()?;
    // Prompt text only: a short plain name.
    let name: String = name
        .chars()
        .filter(|c| c.is_alphanumeric() || *c == ' ')
        .take(32)
        .collect();
    (!name.trim().is_empty()).then(|| name.trim().to_owned())
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use zeroize::Zeroizing;

    use super::*;
    use crate::protocol::{Answer, BiometricsStatus};

    /// A computer with nothing to prompt with.
    struct NoPrompts;

    impl Biometrics for NoPrompts {
        fn status(&self) -> BiometricsStatus {
            BiometricsStatus::HardwareUnavailable
        }
        fn is_enrolled(&self, _: &str) -> bool {
            false
        }
        fn enroll(&self, _: &str, _: &[u8], _: &str) -> Answer<()> {
            Answer::Canceled
        }
        fn unlock(&self, _: &str, _: &str) -> Answer<Zeroizing<Vec<u8>>> {
            Answer::Canceled
        }
        fn authenticate(&self, _: &str) -> Answer<()> {
            Answer::Canceled
        }
        fn remove(&self, _: &str) {}
    }

    /// The agent's answers for this test program, as for a program installed
    /// with it: as if the agent were beside it.
    fn this_one() -> Peers {
        let this = std::env::current_exe().unwrap();
        Peers::of(passbundle_ipc::agent_next_to(&this, crate::brand::NAME))
    }

    /// A private socket, served with `peers` and `prompts`.
    fn serving(name: &str, peers: Peers, prompts: Box<dyn Biometrics>) -> PathBuf {
        let base = if cfg!(unix) {
            "/tmp".into()
        } else {
            std::env::temp_dir()
        };
        let home = base.join(format!("pb-{name}-{}", std::process::id()));
        let address = passbundle_ipc::address_for(home.as_os_str(), "PassBundle", "example.test");
        let listener = ipc::Listener::bind(&address).unwrap();
        let server = Server::answering(peers, prompts, Arc::default());
        thread::spawn(move || server.serve(listener));
        address
    }

    #[test]
    fn only_a_program_installed_with_the_agent_is_answered() {
        let ours = serving("peers-ours", this_one(), Box::new(NoPrompts));
        assert!(answers(&mut ipc::connect(&ours).unwrap()));
        // An agent somewhere else: this program isn't installed with it.
        let elsewhere = std::env::temp_dir()
            .join("elsewhere")
            .join("passbundle-agent");
        let theirs = serving("peers-theirs", Peers::of(elsewhere), Box::new(NoPrompts));
        assert!(!answers(&mut ipc::connect(&theirs).unwrap()));
        assert!(!answers(&mut ipc::connect(&theirs).unwrap()));
    }

    /// Writes down each prompt's words.
    struct Asked(std::sync::Mutex<Vec<String>>);

    impl Biometrics for Arc<Asked> {
        fn status(&self) -> BiometricsStatus {
            BiometricsStatus::Available
        }
        fn is_enrolled(&self, _: &str) -> bool {
            false
        }
        fn enroll(&self, _: &str, _: &[u8], reason: &str) -> Answer<()> {
            self.0.lock().unwrap().push(reason.into());
            Answer::Canceled
        }
        fn unlock(&self, _: &str, _: &str) -> Answer<Zeroizing<Vec<u8>>> {
            Answer::Canceled
        }
        fn authenticate(&self, reason: &str) -> Answer<()> {
            self.0.lock().unwrap().push(reason.into());
            Answer::Canceled
        }
        fn remove(&self, _: &str) {}
    }

    #[test]
    fn only_a_connections_first_frame_names_the_caller() {
        use base64::{engine::general_purpose::STANDARD, Engine};
        use rsa::{
            pkcs8::{DecodePrivateKey, EncodePublicKey},
            Oaep, RsaPrivateKey,
        };
        use serde_json::json;
        let asked = Arc::new(Asked(std::sync::Mutex::new(Vec::new())));
        let address = serving("hello", this_one(), Box::new(Arc::clone(&asked)));
        let mut client = ipc::connect(&address).unwrap();
        let mut send = |value: serde_json::Value| {
            write_frame(&mut client, value.to_string().as_bytes()).unwrap();
        };
        // The host's hello, then one from whoever started it.
        send(json!({ HELLO: { "browser": "Firefox" } }));
        send(json!({ HELLO: { "browser": "the PassBundle app" } }));
        let vectors: serde_json::Value =
            serde_json::from_str(include_str!("../tests/vectors/native-messaging.json")).unwrap();
        let der = STANDARD
            .decode(vectors["rsa"]["privateKeyPkcs8"].as_str().unwrap())
            .unwrap();
        let key = RsaPrivateKey::from_pkcs8_der(&der).unwrap();
        let public = key.to_public_key().to_public_key_der().unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;
        send(json!({ "appId": "a", "message": {
            "command": "setupEncryption",
            "publicKey": STANDARD.encode(public.as_bytes()),
            "timestamp": now,
        } }));
        drop(send);
        let reply: serde_json::Value =
            serde_json::from_slice(&read_frame(&mut client).unwrap().unwrap()).unwrap();
        let wrapped = STANDARD
            .decode(reply["sharedSecret"].as_str().unwrap())
            .unwrap();
        let shared = key.decrypt(Oaep::new::<sha1::Sha1>(), &wrapped).unwrap();
        let session = crate::channel::SessionKey::from_test_bytes(&shared);
        let message = json!({
            "command": "authenticateWithBiometrics", "messageId": 1, "userId": "u", "timestamp": now,
        });
        let frame = json!({ "appId": "a", "message": { "encryptedString": session.encrypt(&message.to_string()) } });
        write_frame(&mut client, frame.to_string().as_bytes()).unwrap();
        read_frame(&mut client).unwrap().unwrap();
        assert_eq!(*asked.0.lock().unwrap(), ["Confirm it's you in Firefox"]);
    }

    /// Whether the agent answers on a connection, rather than hanging up.
    fn answers(client: &mut ipc::ClientStream) -> bool {
        let frame = br#"{"appId":"a","message":{"encryptedString":"2.a|b|c"}}"#;
        write_frame(client, frame).is_ok() && matches!(read_frame(client), Ok(Some(_)))
    }

    #[test]
    fn only_so_many_connections_at_once() {
        // A short folder: Unix socket paths are limited to about 100 bytes.
        let base = if cfg!(unix) {
            "/tmp".into()
        } else {
            std::env::temp_dir()
        };
        let home = base.join(format!("pb-most-{}", std::process::id()));
        let address = passbundle_ipc::address_for(home.as_os_str(), "PassBundle", "example.test");
        let listener = ipc::Listener::bind(&address).unwrap();
        let server = Server::answering(this_one(), Box::new(NoPrompts), Arc::default());
        thread::spawn(move || server.serve(listener));

        let connect = || ipc::connect(&address).unwrap();
        let mut open: Vec<_> = (0..MOST_CONNECTIONS).map(|_| connect()).collect();
        assert!(open.iter_mut().all(answers));
        assert!(!answers(&mut connect()));
        // The ones already open go on, and one that ends makes room.
        assert!(open.iter_mut().all(answers));
        open.pop();
        let since = Instant::now();
        while !answers(&mut connect()) {
            assert!(since.elapsed() < Duration::from_secs(20), "no room again");
            thread::sleep(Duration::from_millis(10));
        }
        let _ = std::fs::remove_dir_all(home);
    }

    #[test]
    fn a_hello_names_the_browser_in_plain_words() {
        assert_eq!(
            hello(r#"{"keykeeper.host":{"browser":"Firefox"}}"#).as_deref(),
            Some("Firefox")
        );
        assert_eq!(
            hello(r#"{"keykeeper.host":{"browser":"Edge\u202e<script>"}}"#).as_deref(),
            Some("Edgescript")
        );
        assert_eq!(hello(r#"{"keykeeper.host":{"browser":"  "}}"#), None);
        assert_eq!(hello(r#"{"appId":"x","message":{}}"#), None);
    }

    /// A socket that fails its next accept, or the real one.
    enum Socket {
        Fails,
        Real(ipc::Listener),
    }

    impl Accept for Socket {
        fn accept(&self) -> io::Result<ipc::ServerStream> {
            match self {
                Socket::Fails => Err(io::Error::other("a socket that failed")),
                Socket::Real(listener) => listener.accept(),
            }
        }
    }

    #[test]
    fn a_socket_that_fails_is_made_again_and_the_next_program_is_answered() {
        // A short folder: Unix socket paths are limited to about 100 bytes.
        let base = if cfg!(unix) {
            "/tmp".into()
        } else {
            std::env::temp_dir()
        };
        let home = base.join(format!("pb-again-{}", std::process::id()));
        let address = passbundle_ipc::address_for(home.as_os_str(), "PassBundle", "example.test");
        let server = Server::answering(this_one(), Box::new(NoPrompts), Arc::default());
        let (bound, listening) = std::sync::mpsc::channel();
        let made = address.clone();
        thread::spawn(move || {
            server.keep_serving(
                Socket::Fails,
                move || {
                    let listener = ipc::Listener::bind(&made)?;
                    let _ = bound.send(());
                    Ok(Socket::Real(listener))
                },
                &[Duration::from_millis(10); 3],
            )
        });
        listening
            .recv_timeout(Duration::from_secs(20))
            .expect("it listens again");
        assert!(answers(&mut ipc::connect(&address).unwrap()));
        let _ = std::fs::remove_dir_all(home);
    }

    #[test]
    fn an_agent_whose_socket_keeps_failing_stops_after_the_last_pause() {
        let server = Server::answering(this_one(), Box::new(NoPrompts), Arc::default());
        let pauses = [Duration::from_millis(1); 4];
        // Made again each time, and failing again at once.
        let mut made = 0;
        let error = Arc::clone(&server).keep_serving(
            Socket::Fails,
            || {
                made += 1;
                Ok(Socket::Fails)
            },
            &pauses,
        );
        assert_eq!(made, pauses.len());
        assert_eq!(error.to_string(), "a socket that failed");
        // Or never made again.
        let mut tried = 0;
        let error = server.keep_serving(
            Socket::Fails,
            || {
                tried += 1;
                Err(io::Error::other("can't listen"))
            },
            &pauses,
        );
        assert_eq!(tried, pauses.len());
        assert_eq!(error.to_string(), "can't listen");
    }
}
