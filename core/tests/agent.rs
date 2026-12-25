//! The core against a real desktop agent, built with its stand-in for Windows
//! Hello (agent: `cargo build --features test-authenticator`), over a real
//! socket: turning unlock on, unlocking, another account, cancelling, turning
//! it off, a program pretending to be the agent, the agent hanging up on a
//! program that isn't installed with it, and an agent still starting. Set
//! PB_TEST_AGENT to that build's `passbundle-agent`; without it, these tests
//! say so and pass.

use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::{Duration, Instant};

use passbundle_core::agent::{Agent, StartedAgent, Status};
use passbundle_core::crypto::SymmetricKey;
use passbundle_core::Error;

/// A private agent: its own home folder (so its own socket), and the stand-in's answers.
struct TestAgent {
    child: Child,
    home: PathBuf,
    program: PathBuf,
    address: PathBuf,
}

/// The agent's test build, from PB_TEST_AGENT.
fn test_build() -> Option<PathBuf> {
    let program = std::env::var_os("PB_TEST_AGENT").map(PathBuf::from);
    if program.is_none() {
        eprintln!("PB_TEST_AGENT isn't set; skipping the agent tests.");
    }
    program
}

/// A new home folder for an agent of its own, and that agent's address.
fn private_home() -> (PathBuf, PathBuf) {
    // Short: Unix socket paths are limited to about 100 bytes, and macOS's temporary folder is long.
    let base = if cfg!(unix) {
        PathBuf::from("/tmp")
    } else {
        std::env::temp_dir()
    };
    let home = base.join(format!("pb-core-agent-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&home).unwrap();
    let address = passbundle_ipc::address_for(
        home.as_os_str(),
        passbundle_core::brand::NAME,
        passbundle_core::brand::DOMAIN,
    );
    (home, address)
}

/// The agent at `program`, serving from `home` with the stand-in's answers,
/// and answering this test program, as it answers the app, if `us`.
fn serving(program: &Path, home: &Path, us: bool) -> Command {
    let mut command = Command::new(program);
    command
        .arg("--serve")
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("LOCALAPPDATA", home)
        .env("PASSBUNDLE_AGENT_TEST_HOME", home)
        .env("PASSBUNDLE_AGENT_TEST_AUTHENTICATOR", home);
    if us {
        command.env(
            "PASSBUNDLE_AGENT_TEST_PEER",
            std::env::current_exe().unwrap(),
        );
    }
    command
}

/// An agent `Agent::start` started, stopped when the test ends, passed or
/// not: one left running would keep the test's output open.
struct Stops(StartedAgent);

impl Drop for Stops {
    fn drop(&mut self) {
        self.0.stop();
    }
}

/// How long a slow agent waits before it listens, and again before it takes
/// the first connection (the agent's PASSBUNDLE_AGENT_TEST_SLOW_START).
const SLOW_START: &str = "1000";

impl TestAgent {
    /// One that answers this test program, as it answers the app.
    fn start() -> Option<TestAgent> {
        Self::answering(true)
    }

    /// One that answers this test program only if `us`: otherwise only what's
    /// installed with it, which this isn't.
    fn answering(us: bool) -> Option<TestAgent> {
        Self::launch(us, false)
    }

    /// One that waits before it listens, and again before it takes the first
    /// connection, as on a computer busy signing in: this test program's
    /// check that it listens connects and hangs up in between, as the app's
    /// does as it opens (`Agent::start_installed`).
    fn starting_slowly() -> Option<TestAgent> {
        Self::launch(true, true)
    }

    fn launch(us: bool, slowly: bool) -> Option<TestAgent> {
        let program = test_build()?;
        let (home, address) = private_home();
        let mut command = serving(&program, &home, us);
        if slowly {
            command.env("PASSBUNDLE_AGENT_TEST_SLOW_START", SLOW_START);
        }
        let child = command.spawn().expect("the agent starts");
        let started = Instant::now();
        while passbundle_ipc::connect(&address).is_err() {
            assert!(
                started.elapsed() < Duration::from_secs(20),
                "the agent didn't start listening"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
        Some(TestAgent {
            child,
            home,
            program,
            address,
        })
    }

    /// The stand-in's next answers, one per prompt: true approves, false cancels.
    fn answers(&self, answers: &[bool]) {
        let text: Vec<&str> = answers
            .iter()
            .map(|a| if *a { "yes" } else { "no" })
            .collect();
        std::fs::write(self.home.join("answers"), text.join("\n")).unwrap();
    }

    fn prompts(&self) -> String {
        std::fs::read_to_string(self.home.join("prompts")).unwrap_or_default()
    }

    fn connect(&self, user_id: &str) -> Agent {
        Agent::connect(&self.address, &self.program, user_id).expect("connects to the agent")
    }
}

impl Drop for TestAgent {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.home);
    }
}

#[test]
fn turns_on_unlocks_keeps_accounts_apart_cancels_and_turns_off() {
    let Some(agent) = TestAgent::start() else {
        return;
    };
    let user_key = SymmetricKey::generate();

    let mut ana = agent.connect("ana-user-id");
    assert_eq!(ana.status().unwrap(), Status::NotSetUp);
    // Nothing comes back for an account that hasn't turned it on, and nobody is asked.
    assert!(ana.unlock().unwrap().is_none());
    assert_eq!(agent.prompts(), "");

    agent.answers(&[true]);
    assert!(ana.enroll(&user_key, "ana@example.test").unwrap());
    assert_eq!(ana.status().unwrap(), Status::SetUp);
    assert!(
        agent
            .prompts()
            .contains("ana@example.test in the PassBundle app"),
        "{}",
        agent.prompts()
    );

    // A new connection, as the app's next unlock: the same key comes back.
    let mut later = agent.connect("ana-user-id");
    agent.answers(&[true]);
    assert_eq!(later.unlock().unwrap(), Some(user_key.clone()));
    assert!(
        agent
            .prompts()
            .contains("Unlock PassBundle in the PassBundle app"),
        "{}",
        agent.prompts()
    );

    // Another account gets nothing.
    let mut ben = agent.connect("ben-user-id");
    assert_eq!(ben.status().unwrap(), Status::NotSetUp);
    assert!(ben.unlock().unwrap().is_none());

    // Cancelling the prompt returns nothing and keeps it turned on.
    agent.answers(&[false]);
    assert!(later.unlock().unwrap().is_none());
    assert_eq!(later.status().unwrap(), Status::SetUp);

    // Turning it off.
    later.remove().unwrap();
    assert_eq!(later.status().unwrap(), Status::NotSetUp);
}

/// Expiration reminders (src/expiration.rs): each account tells the agent
/// how many of its items expire soon and have expired; the agent adds them
/// up in its own words, and zeros take an account's away.
#[test]
fn tells_the_agent_how_many_items_expire_and_zeros_clear_them() {
    use passbundle_core::expiration::Counts;
    let Some(agent) = TestAgent::start() else {
        return;
    };
    let mut ana = agent.connect("ana-user-id");
    assert_eq!(
        ana.reminders(Counts {
            soon: 2,
            expired: 0
        })
        .unwrap()
        .as_deref(),
        Some("2 items expire soon")
    );
    let mut ben = agent.connect("ben-user-id");
    assert_eq!(
        ben.reminders(Counts {
            soon: 0,
            expired: 1
        })
        .unwrap()
        .as_deref(),
        Some("3 items expire soon or have expired")
    );
    assert_eq!(
        ana.reminders(Counts::default()).unwrap().as_deref(),
        Some("1 item has expired")
    );
    assert_eq!(ben.reminders(Counts::default()).unwrap(), None);
    // Nobody was asked for Windows Hello or Touch ID.
    assert_eq!(agent.prompts(), "");
}

/// Checking that the agent runs, as the app does as it opens, connects and
/// hangs up. On Windows, a check that came and went while the agent wasn't
/// yet waiting for a connection made it stop listening, so it answered
/// nobody after: not the app, and not the browser extension.
#[test]
fn checking_the_agent_runs_while_it_starts_doesnt_stop_it_answering() {
    let Some(agent) = TestAgent::starting_slowly() else {
        return;
    };
    let mut ana = agent.connect("ana-user-id");
    assert_eq!(ana.status().unwrap(), Status::NotSetUp);
    // And the one after.
    let mut ben = agent.connect("ben-user-id");
    assert_eq!(ben.status().unwrap(), Status::NotSetUp);
}

/// The app starts the agent as it opens, when it isn't running, and asks it
/// about Windows Hello right away, before it listens: asked without holding
/// the accounts (`connect_once_started`), that waits for the agent instead
/// of finding none, which left the lock screen without Windows Hello.
/// Anything else doesn't wait, and an agent that ends without listening
/// isn't waited for.
#[test]
fn asking_the_agent_the_app_just_started_waits_for_it_to_listen() {
    let Some(program) = test_build() else {
        return;
    };
    let (home, address) = private_home();
    let mut slow = serving(&program, &home, true);
    slow.env("PASSBUNDLE_AGENT_TEST_SLOW_START", SLOW_START);
    let started = Stops(
        Agent::start(&address, slow)
            .unwrap()
            .expect("nothing listens there yet, so it starts one"),
    );
    // It isn't listening yet, and starting it again doesn't start another.
    assert!(passbundle_ipc::connect(&address).is_err());
    assert!(Agent::start(&address, serving(&program, &home, true))
        .unwrap()
        .is_none());
    assert_eq!(
        Agent::connect(&address, &program, "ana-user-id").err(),
        Some(Error::NoAgent)
    );
    let asked = Agent::connect_once_started(&address, &program, "ana-user-id")
        .and_then(|mut ana| ana.status());
    drop(started);
    assert_eq!(asked, Ok(Status::NotSetUp));
    let _ = std::fs::remove_dir_all(&home);

    // One that ends without listening: the agent asked for something it doesn't do.
    let (home, address) = private_home();
    let mut ends = Command::new(&program);
    ends.arg("--no-such-thing");
    let since = Instant::now();
    let _ends = Stops(Agent::start(&address, ends).unwrap().expect("starts one"));
    assert_eq!(
        Agent::connect_once_started(&address, &program, "ana-user-id").err(),
        Some(Error::NoAgent)
    );
    // Not for the most a start is waited for (10 seconds).
    assert!(
        since.elapsed() < Duration::from_secs(5),
        "{:?}",
        since.elapsed()
    );
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn the_agent_hangs_up_on_a_program_not_installed_with_it() {
    let Some(agent) = TestAgent::answering(false) else {
        return;
    };
    // This test program is the agent's, and reaches it, but isn't beside it.
    let refused = Agent::connect(&agent.address, &agent.program, "ana-user-id").err();
    // It hangs up before reading anything: as the app sees it, the agent
    // stopped, or never answered.
    assert!(
        matches!(refused, Some(Error::NoAgent | Error::AgentStopped)),
        "{refused:?}"
    );
    assert_eq!(agent.prompts(), "");
}

#[test]
fn refuses_a_program_pretending_to_be_the_agent() {
    let Some(agent) = std::env::var_os("PB_TEST_AGENT").map(PathBuf::from) else {
        eprintln!("PB_TEST_AGENT isn't set; skipping the agent tests.");
        return;
    };
    // On a thread of its own, so a wait that never ends fails this in a
    // minute, not the whole run once its time is up.
    let checking = std::thread::spawn(move || a_pretender_is_refused(&agent));
    let limit = Instant::now() + Duration::from_secs(60);
    while !checking.is_finished() {
        assert!(
            Instant::now() < limit,
            "after 60 seconds, the pretender's listener still waits for a caller, or the app for the pretender"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    if let Err(why) = checking.join() {
        std::panic::resume_unwind(why);
    }
}

fn a_pretender_is_refused(agent: &Path) {
    let base = if cfg!(unix) {
        PathBuf::from("/tmp")
    } else {
        std::env::temp_dir()
    };
    let home = base.join(format!("pb-core-fake-{}", uuid::Uuid::new_v4().simple()));
    let address = passbundle_ipc::address_for(
        home.as_os_str(),
        passbundle_core::brand::NAME,
        passbundle_core::brand::DOMAIN,
    );
    // This test program makes the socket first, as another program could while the agent isn't running.
    let listener = passbundle_ipc::Listener::bind(&address).unwrap();
    let accepting = std::thread::spawn(move || listener.accept().map(|_| ()));
    let refused = Agent::connect(&address, agent, "ana-user-id").err();
    assert!(matches!(refused, Some(Error::Refused(_))), "{refused:?}");
    // On Windows, a caller that hung up before the listener waited is nobody
    // to it, and it waits for the next: call until it has heard one. The
    // agent loses nothing by that: that caller wanted nothing more, and the
    // next one's pipe is made before the agent waits again.
    while !accepting.is_finished() {
        assert!(Agent::connect(&address, agent, "ana-user-id").is_err());
        std::thread::sleep(Duration::from_millis(20));
    }
    let _ = accepting.join();
    let _ = std::fs::remove_dir_all(&home);
    // And with nothing listening at all, there's no agent.
    assert_eq!(
        Agent::connect(&address, agent, "ana-user-id").err(),
        Some(Error::NoAgent)
    );
}

#[test]
fn the_app_turns_it_on_unlocks_with_it_and_signing_out_turns_it_off() {
    use passbundle_core::app::{App, State};
    use passbundle_core::secrets::MemorySecretStore;
    use passbundle_core::store::{Settings, Store};

    let Some(agent) = TestAgent::start() else {
        return;
    };
    // The vectors' sample vault, kept on this device as if signed in.
    let v: serde_json::Value = serde_json::from_str(include_str!("vectors/core-v1.json")).unwrap();
    let pre = &v["account"]["pbkdf2"]["prelogin"];
    let dir = std::env::temp_dir().join(format!(
        "pb-core-app-agent-{}",
        uuid::Uuid::new_v4().simple()
    ));
    let store = Store::new(&dir);
    store
        .save_settings(&Settings {
            server: "https://vault.example.test".into(),
            email: v["account"]["salt"].as_str().unwrap().into(),
            kdf: 0,
            kdf_iterations: pre["kdfIterations"].as_u64().unwrap() as u32,
            kdf_memory: None,
            kdf_parallelism: None,
            device_identifier: "d".into(),
        })
        .unwrap();
    store.save_sync(&v["sync"].to_string()).unwrap();
    let mut app = App::open(store, Box::new(MemorySecretStore::default()));
    app.use_agent_at(agent.address.clone(), agent.program.clone());

    assert_eq!(app.biometric_status().unwrap(), Status::NotSetUp);
    app.unlock(v["account"]["password"].as_str().unwrap())
        .unwrap();
    agent.answers(&[true]);
    assert!(app.enroll_biometric().unwrap());
    app.lock();
    assert!(matches!(app.state(), State::Locked { .. }));

    // Unlocked with the agent's key, no master password, no KDF.
    assert_eq!(app.biometric_status().unwrap(), Status::SetUp);
    agent.answers(&[true]);
    assert!(app.unlock_with_biometric().unwrap());
    assert!(matches!(app.state(), State::Unlocked { .. }));
    assert_eq!(
        app.vault().unwrap().items.len(),
        v["opened"]["items"].as_object().unwrap().len()
    );

    // Confirming it's the person, to approve a sign-in from another device
    // (or turn off asking): the agent's own prompt for it, and the key must
    // be this vault's. Unlocking isn't confirming; cancelling confirms
    // nothing.
    assert_eq!(
        app.set_confirm_approvals(false),
        Err(passbundle_core::Error::ConfirmFirst)
    );
    agent.answers(&[true]);
    assert!(app.confirm_approval_with_biometric().unwrap());
    app.set_confirm_approvals(false).unwrap();
    app.set_confirm_approvals(true).unwrap();
    agent.answers(&[false]);
    assert!(!app.confirm_approval_with_biometric().unwrap());
    assert_eq!(
        app.set_confirm_approvals(false),
        Err(passbundle_core::Error::ConfirmFirst)
    );

    app.sign_out();
    // The agent is told after, as the bridge tells it once it lets go of
    // the accounts (ffi.rs, `on_accounts`).
    app.run_agent_removals();
    assert_eq!(
        Agent::connect(
            &agent.address,
            &agent.program,
            v["sync"]["profile"]["id"].as_str().unwrap()
        )
        .unwrap()
        .status()
        .unwrap(),
        Status::NotSetUp
    );
    let _ = std::fs::remove_dir_all(dir);
}

/// A vault a PIN opened doesn't hand its user key to the agent (DESIGN.md in
/// the meta repo, "Unlock with a PIN"): turning biometric unlock on is
/// refused without a prompt, until the master password unlocks.
#[test]
fn a_vault_a_pin_opened_cant_turn_biometric_unlock_on() {
    use passbundle_core::app::App;
    use passbundle_core::secrets::MemorySecretStore;
    use passbundle_core::store::{Settings, Store};

    let Some(agent) = TestAgent::start() else {
        return;
    };
    let v: serde_json::Value = serde_json::from_str(include_str!("vectors/core-v1.json")).unwrap();
    let pre = &v["account"]["pbkdf2"]["prelogin"];
    let dir = std::env::temp_dir().join(format!(
        "pb-core-app-agent-pin-{}",
        uuid::Uuid::new_v4().simple()
    ));
    let store = Store::new(&dir);
    store
        .save_settings(&Settings {
            server: "https://vault.example.test".into(),
            email: v["account"]["salt"].as_str().unwrap().into(),
            kdf: 0,
            kdf_iterations: pre["kdfIterations"].as_u64().unwrap() as u32,
            kdf_memory: None,
            kdf_parallelism: None,
            device_identifier: "d".into(),
        })
        .unwrap();
    store.save_sync(&v["sync"].to_string()).unwrap();
    let password = v["account"]["password"].as_str().unwrap();
    let mut app = App::open(store, Box::new(MemorySecretStore::default()));
    app.use_agent_at(agent.address.clone(), agent.program.clone());

    app.unlock(password).unwrap();
    app.set_pin(password, "2580").unwrap();
    app.lock();
    app.unlock_with_pin("2580").unwrap();
    // The stand-in would agree; it's never asked.
    agent.answers(&[true]);
    let refused = app.enroll_biometric().unwrap_err();
    assert_eq!(
        refused.to_string(),
        "Unlock with your master password to turn this on."
    );
    assert_eq!(agent.prompts(), "");
    assert_eq!(app.biometric_status().unwrap(), Status::NotSetUp);

    // The master password, and it's the agent's to ask.
    app.lock();
    app.unlock(password).unwrap();
    assert!(app.enroll_biometric().unwrap());
    assert_eq!(app.biometric_status().unwrap(), Status::SetUp);

    // Biometric unlock, once on, works beside the PIN; each opens the vault.
    app.lock();
    agent.answers(&[true]);
    assert!(app.unlock_with_biometric().unwrap());
    assert!(!app.opened_with_pin());
    app.lock();
    app.unlock_with_pin("2580").unwrap();
    assert!(app.opened_with_pin());

    app.sign_out();
    let _ = std::fs::remove_dir_all(dir);
}

/// Two accounts on one computer (DESIGN.md in the meta repo, "Several
/// accounts in the apps"): the agent keeps each one's key by its id on the
/// server, so each turns it on, unlocks with its own, and signing out of one
/// turns off only its own.
#[test]
fn each_account_has_its_own_and_signing_out_of_one_leaves_the_other() {
    use passbundle_core::accounts::Accounts;
    use passbundle_core::app::State;
    use passbundle_core::crypto::PrivateKey;
    use passbundle_core::kdf::{Kdf, MasterKey};
    use passbundle_core::secrets::MemorySecretStore;
    use passbundle_core::store::{Settings, Store};

    let Some(agent) = TestAgent::start() else {
        return;
    };
    let dir = std::env::temp_dir().join(format!(
        "pb-core-accounts-agent-{}",
        uuid::Uuid::new_v4().simple()
    ));
    // The vectors' sample vault, and a second account's of its own.
    let v: serde_json::Value = serde_json::from_str(include_str!("vectors/core-v1.json")).unwrap();
    let pre = &v["account"]["pbkdf2"]["prelogin"];
    let keep = |id: &str, email: &str, iterations: u32, sync: &str| {
        let store = Store::new(dir.join("accounts").join(id));
        store
            .save_settings(&Settings {
                server: "https://vault.example.test".into(),
                email: email.into(),
                kdf: 0,
                kdf_iterations: iterations,
                kdf_memory: None,
                kdf_parallelism: None,
                device_identifier: "d".into(),
            })
            .unwrap();
        store.save_sync(sync).unwrap();
    };
    let a = "a".repeat(32);
    let b = "b".repeat(32);
    keep(
        &a,
        v["account"]["salt"].as_str().unwrap(),
        pre["kdfIterations"].as_u64().unwrap() as u32,
        &v["sync"].to_string(),
    );
    let (email, password) = ("ben@home.example.test", "ben's own password 1");
    let master = MasterKey::derive(
        password,
        email,
        &Kdf::Pbkdf2 {
            iterations: 600_000,
        },
    )
    .unwrap();
    let user = SymmetricKey::generate();
    let private = PrivateKey::generate().unwrap();
    let ben = serde_json::json!({
        "profile": {
            "id": uuid::Uuid::new_v4().to_string(),
            "email": email,
            "key": master.stretch().encrypt(&user.to_bytes()).to_string(),
            "privateKey": user.encrypt(&private.to_pkcs8_der()).to_string(),
        },
        "ciphers": [],
    });
    keep(&b, email, 600_000, &ben.to_string());

    let mut accounts = Accounts::open(&dir, std::sync::Arc::new(MemorySecretStore::default()));
    accounts.use_agent_at(agent.address.clone(), agent.program.clone());
    accounts
        .app(&a)
        .unwrap()
        .unlock(v["account"]["password"].as_str().unwrap())
        .unwrap();
    accounts.app(&b).unwrap().unlock(password).unwrap();
    // Each turns it on for itself.
    assert_eq!(
        accounts.app(&a).unwrap().biometric_status().unwrap(),
        Status::NotSetUp
    );
    agent.answers(&[true, true]);
    assert!(accounts.app(&a).unwrap().enroll_biometric().unwrap());
    assert_eq!(
        accounts.app(&b).unwrap().biometric_status().unwrap(),
        Status::NotSetUp
    );
    assert!(accounts.app(&b).unwrap().enroll_biometric().unwrap());
    accounts.lock(&a);
    accounts.lock(&b);

    // Each unlocks with its own key: the other's stays locked.
    agent.answers(&[true]);
    assert!(accounts.app(&b).unwrap().unlock_with_biometric().unwrap());
    assert!(matches!(accounts.state(&b), State::Unlocked { .. }));
    assert!(matches!(accounts.state(&a), State::Locked { .. }));
    agent.answers(&[true]);
    assert!(accounts.app(&a).unwrap().unlock_with_biometric().unwrap());
    assert!(matches!(accounts.state(&a), State::Unlocked { .. }));

    // Signing out of one turns off its own only.
    accounts.sign_out(&a);
    let status = |user_id: &str| {
        Agent::connect(&agent.address, &agent.program, user_id)
            .unwrap()
            .status()
            .unwrap()
    };
    // Signing out never asks the agent itself: what holds the accounts
    // tells it after letting go (ffi.rs, `on_accounts`).
    assert_eq!(
        status(v["sync"]["profile"]["id"].as_str().unwrap()),
        Status::SetUp
    );
    accounts.run_agent_removals();
    assert_eq!(
        status(v["sync"]["profile"]["id"].as_str().unwrap()),
        Status::NotSetUp
    );
    assert_eq!(
        status(ben["profile"]["id"].as_str().unwrap()),
        Status::SetUp
    );
    assert_eq!(
        accounts.app(&b).unwrap().biometric_status().unwrap(),
        Status::SetUp
    );
    let _ = std::fs::remove_dir_all(dir);
}

/// A local vault's key (DESIGN.md in the meta repo, "PIN and biometrics
/// (piece 8)"): kept under this device's id for the vault, never the vault
/// id in its file, beside an account whose id on its server is that file's.
/// Turned on, used, and removed by a new master password and by deleting the
/// vault, each leaving the account's; and a key the vault's header doesn't
/// take kept until the master password shows it's another one.
#[test]
fn a_local_vault_keeps_its_own_key_under_its_id_here_beside_an_account_with_its_file_id() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use passbundle_core::accounts::Accounts;
    use passbundle_core::local::LocalError;
    use passbundle_core::secrets::MemorySecretStore;
    use std::sync::Arc;
    let Some(agent) = TestAgent::start() else {
        return;
    };
    let v: serde_json::Value =
        serde_json::from_str(include_str!("vectors/local-vault-v1.json")).unwrap();
    let saves = &v["saves"];
    let vault_id = saves["vaultId"].as_str().unwrap();
    let b64 = |v: &serde_json::Value| STANDARD.decode(v.as_str().unwrap()).unwrap();
    let password = b64(&saves["passwordBytes"]);
    let user_key = SymmetricKey::from_bytes(&b64(&saves["userKey"])).unwrap();
    let dir = std::env::temp_dir().join(format!(
        "pb-core-agent-local-{}",
        uuid::Uuid::new_v4().simple()
    ));
    let id = "00112233445566778899aabbccddeeff";
    std::fs::create_dir_all(dir.join("local").join(id)).unwrap();
    let file = b64(&saves["save4"]["file"]);
    std::fs::write(dir.join("local").join(id).join("vault"), &file).unwrap();
    let mut accounts = Accounts::open(&dir, Arc::new(MemorySecretStore::default()));
    accounts.use_agent_at(agent.address.clone(), agent.program.clone());

    // An account whose id on its server is the vault file's, with its own key.
    let theirs = SymmetricKey::generate();
    agent.answers(&[true]);
    assert!(agent
        .connect(vault_id)
        .enroll(&theirs, "ana@example.test")
        .unwrap());

    // The vault turns it on, named in the prompt, under its id here.
    assert_eq!(
        accounts.local_biometric_status(id).unwrap(),
        Status::NotSetUp
    );
    accounts.local(id).unwrap().unlock(&password).unwrap();
    agent.answers(&[true]);
    assert!(accounts.local_biometric_enroll(id).unwrap());
    assert!(
        agent
            .prompts()
            .contains("On this device in the PassBundle app"),
        "{}",
        agent.prompts()
    );
    assert_eq!(accounts.local_biometric_status(id).unwrap(), Status::SetUp);
    agent.answers(&[true]);
    assert_eq!(agent.connect(id).unlock().unwrap(), Some(user_key.clone()));
    agent.answers(&[true]);
    assert_eq!(
        agent.connect(vault_id).unlock().unwrap(),
        Some(theirs.clone())
    );

    // Locked, it unlocks with it.
    accounts.lock(id);
    agent.answers(&[true]);
    assert_eq!(
        accounts.local_biometric_unlock(id, "Windows Hello"),
        Ok(true)
    );
    assert!(accounts.local(id).unwrap().is_unlocked());

    // A changed file: its key isn't taken, and stays, as does the account's.
    accounts.lock(id);
    let length = u32::from_be_bytes(file[12..16].try_into().unwrap()) as usize;
    let mut changed = file.clone();
    let at = 16
        + std::str::from_utf8(&file[16..16 + length])
            .unwrap()
            .find("\"saved\":4")
            .unwrap()
        + 8;
    changed[at] = b'7';
    use sha2::{Digest, Sha256};
    let checksum = Sha256::digest(&changed[..16 + length]);
    changed[16 + length..16 + length + 32].copy_from_slice(&checksum);
    std::fs::write(dir.join("local").join(id).join("vault"), &changed).unwrap();
    agent.answers(&[true]);
    assert_eq!(
        accounts.local_biometric_unlock(id, "Windows Hello"),
        Err(LocalError::UseMasterPassword {
            with: "Windows Hello"
        })
    );
    std::fs::write(dir.join("local").join(id).join("vault"), &file).unwrap();
    accounts.local_open(id, &password).unwrap();
    // The agent is told after, as the bridge tells it once it lets go of
    // the accounts (ffi.rs, `on_accounts`): here, nothing.
    accounts.run_agent_removals();
    assert_eq!(accounts.local_biometric_status(id).unwrap(), Status::SetUp);

    // A new master password set elsewhere (the vectors' save 5): the old key
    // isn't taken, and goes once the new master password opens the vault.
    accounts.lock(id);
    let changed = b64(&v["newPassword"]["save5"]["file"]);
    std::fs::write(dir.join("local").join(id).join("vault"), &changed).unwrap();
    agent.answers(&[true]);
    assert!(accounts
        .local_biometric_unlock(id, "Windows Hello")
        .is_err());
    assert_eq!(accounts.local_biometric_status(id).unwrap(), Status::SetUp);
    let password = b64(&v["newPassword"]["passwordBytes"]);
    accounts.local_open(id, &password).unwrap();
    accounts.run_agent_removals();
    assert_eq!(
        accounts.local_biometric_status(id).unwrap(),
        Status::NotSetUp
    );
    assert_eq!(agent.connect(vault_id).status().unwrap(), Status::SetUp);
    agent.answers(&[true]);
    assert!(accounts.local_biometric_enroll(id).unwrap());

    // A new master password removes the vault's own, and only its own. A
    // backup from before it, for "Replace" below.
    let backup = dir.join("before.pbvault");
    accounts.local(id).unwrap().back_up(&backup, false).unwrap();
    let new = "Hx7$kTq2-Rn5!wBz8mc pacific";
    accounts
        .local_new_password(id, &password, new.as_bytes())
        .unwrap();
    accounts.run_agent_removals();
    assert_eq!(
        accounts.local_biometric_status(id).unwrap(),
        Status::NotSetUp
    );
    assert_eq!(agent.connect(vault_id).status().unwrap(), Status::SetUp);

    // On again, then "Replace" with that backup (D45): the key opened the
    // vault that was here, under the newer master password, so it goes, and
    // only it.
    agent.answers(&[true]);
    assert!(accounts.local_biometric_enroll(id).unwrap());
    accounts.restore_open(&backup, &password).unwrap();
    assert_eq!(accounts.restore(id).unwrap(), id);
    accounts.run_agent_removals();
    assert_eq!(
        accounts.local_biometric_status(id).unwrap(),
        Status::NotSetUp
    );
    assert_eq!(agent.connect(vault_id).status().unwrap(), Status::SetUp);

    // On again, then deleting the vault removes it, and only it.
    agent.answers(&[true]);
    assert!(accounts.local_biometric_enroll(id).unwrap());
    accounts.delete_local(id, &password).unwrap();
    assert_eq!(agent.connect(id).status().unwrap(), Status::SetUp);
    accounts.run_agent_removals();
    assert_eq!(agent.connect(id).status().unwrap(), Status::NotSetUp);
    assert_eq!(agent.connect(vault_id).status().unwrap(), Status::SetUp);
    let _ = std::fs::remove_dir_all(&dir);
}
