//! Serves the extension: accepts the native-messaging host's connections on
//! the agent's socket and answers each with [`protocol::Connection`]. Nothing
//! here listens on the network.

use std::{
    io,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    thread,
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

pub struct Server {
    biometrics: Box<dyn Biometrics>,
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
        Arc::new(Self {
            biometrics,
            gate: PromptGate::default(),
            reminders,
            connections: AtomicUsize::new(0),
        })
    }

    /// Accepts connections until the listener fails; each gets a thread.
    pub fn serve(self: Arc<Self>, listener: ipc::Listener) -> io::Result<()> {
        loop {
            let stream = listener.accept()?;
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

    fn handle(&self, mut stream: ipc::ServerStream) -> io::Result<()> {
        let mut browser = String::from("your browser");
        let mut connection: Option<Connection> = None;
        while let Some(frame) = read_frame(&mut stream)? {
            let Ok(text) = std::str::from_utf8(&frame) else {
                continue;
            };
            if connection.is_none() {
                if let Some(name) = hello(text) {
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
        let server = Server::new(Box::new(NoPrompts), Arc::default());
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
}
