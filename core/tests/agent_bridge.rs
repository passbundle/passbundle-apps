//! The bridge (ffi.rs) never holds the accounts while it waits on the
//! desktop agent.
//!
//! Asking whether an account can unlock with Windows Hello waits for an
//! agent the app just started, which isn't listening yet, without holding
//! the accounts: what else the app asks meanwhile (the list of accounts)
//! answers at once.
//!
//! Signing out, and a local vault's open with its master password, new
//! master password, and delete, each turn biometric unlock off in the agent
//! after letting go of the accounts. Against an agent that takes its time (a
//! stand-in in this test program that holds each connection until the test
//! lets it go), the accounts answer at once meanwhile, and each call still
//! asks the agent before it answers. The open needs a biometric key the
//! master password shows to be out of date, which the real agent's test
//! build gives. Not on the Mac, whose app turns these off in its own Swift,
//! never in the agent (`App::biometric_removal`).
//!
//! Set PB_TEST_AGENT as for tests/agent.rs; without it, these say so and
//! pass. Only with the ffi and test-hooks features (`pb_use_agent_home`).
#![cfg(all(
    feature = "ffi",
    feature = "test-hooks",
    not(any(target_os = "android", target_os = "ios"))
))]

use std::ffi::{c_char, CStr, CString};
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use passbundle_core::agent::{Agent, StartedAgent};
use passbundle_core::ffi::*;
use passbundle_core::store::{Settings, Store};
use serde_json::Value;

/// The bridge is the whole program's: one set of accounts (`pb_open`), one
/// agent (`pb_use_agent_home`), one lock. Each test here holds this while it
/// uses it, so they take turns: at once, each opened the other's accounts
/// and asked the other's agent, and one's work under the lock (a local
/// vault's key, derived as it opens) held up the other's `pb_accounts`.
static BRIDGE: Mutex<()> = Mutex::new(());

fn bridge() -> MutexGuard<'static, ()> {
    BRIDGE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What a call answered, as JSON, freed with `pb_free`.
fn answer(ptr: *mut c_char) -> Value {
    // SAFETY: the core returned it, NUL-terminated, and it's freed once.
    let text = unsafe { CStr::from_ptr(ptr) }
        .to_string_lossy()
        .into_owned();
    unsafe { pb_free(ptr) };
    serde_json::from_str(&text).unwrap()
}

/// An agent `Agent::start` started, stopped when the test ends, passed or
/// not: one left running would keep the test's output open.
struct Stops(StartedAgent);

impl Drop for Stops {
    fn drop(&mut self) {
        self.0.stop();
    }
}

#[test]
fn waiting_for_an_agent_thats_starting_doesnt_hold_up_the_rest_of_the_app() {
    let _bridge = bridge();
    let Some(program) = std::env::var_os("PB_TEST_AGENT").map(PathBuf::from) else {
        eprintln!("PB_TEST_AGENT isn't set; skipping the agent tests.");
        return;
    };
    // The vectors' sample vault, kept on this device as if signed in.
    let v: Value = serde_json::from_str(include_str!("vectors/core-v1.json")).unwrap();
    let pre = &v["account"]["pbkdf2"]["prelogin"];
    let dir = std::env::temp_dir().join(format!(
        "pb-core-agent-bridge-{}",
        uuid::Uuid::new_v4().simple()
    ));
    let id = "c".repeat(32);
    let store = Store::new(dir.join("accounts").join(&id));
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

    // An agent of its own, which waits a second before it listens.
    // Short: Unix socket paths are limited to about 100 bytes.
    let base = if cfg!(unix) {
        PathBuf::from("/tmp")
    } else {
        std::env::temp_dir()
    };
    let home = base.join(format!("pb-core-bridge-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&home).unwrap();
    let address = passbundle_ipc::address_for(
        home.as_os_str(),
        passbundle_core::brand::NAME,
        passbundle_core::brand::DOMAIN,
    );
    let mut slow = Command::new(&program);
    slow.arg("--serve")
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("LOCALAPPDATA", &home)
        .env("PASSBUNDLE_AGENT_TEST_HOME", &home)
        .env("PASSBUNDLE_AGENT_TEST_AUTHENTICATOR", &home)
        .env(
            "PASSBUNDLE_AGENT_TEST_PEER",
            std::env::current_exe().unwrap(),
        )
        .env("PASSBUNDLE_AGENT_TEST_SLOW_START", "1000");

    let opened = CString::new(dir.to_str().unwrap()).unwrap();
    let agent_home = CString::new(home.to_str().unwrap()).unwrap();
    let agent_program = CString::new(program.to_str().unwrap()).unwrap();
    unsafe {
        assert_eq!(answer(pb_open(opened.as_ptr(), true))["ok"], true);
        assert_eq!(
            answer(pb_use_agent_home(
                agent_home.as_ptr(),
                agent_program.as_ptr()
            ))["ok"],
            true
        );
    }
    let started = Stops(
        Agent::start(&address, slow)
            .unwrap()
            .expect("nothing listens there yet, so it starts one"),
    );

    let (asking, asked) = std::sync::mpsc::channel();
    let account = CString::new(id).unwrap();
    let status = std::thread::spawn(move || {
        let _ = asking.send(());
        answer(unsafe { pb_biometric_status(account.as_ptr()) })
    });
    asked.recv().unwrap();
    // Meanwhile the accounts answer at once, every time, until it's done.
    let mut meanwhile = 0;
    while !status.is_finished() {
        let since = Instant::now();
        let accounts = answer(pb_accounts());
        assert!(
            since.elapsed() < Duration::from_millis(500),
            "the accounts waited {:?} for the agent",
            since.elapsed()
        );
        assert!(accounts["accounts"].is_array(), "{accounts}");
        meanwhile += 1;
        // Not all at once: a lock taken back to back can keep the other
        // thread from ever getting it.
        std::thread::sleep(Duration::from_millis(10));
    }
    let status = status.join().unwrap();
    drop(started);
    // It waited for the agent, and the agent answered.
    assert_eq!(status["status"], "notSetUp", "{status}");
    assert!(meanwhile > 1, "{meanwhile}");
    let _ = std::fs::remove_dir_all(&home);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Turning it off: on Windows and Linux, where the agent keeps it.
#[cfg(not(target_os = "macos"))]
mod removals {
    use std::ffi::{c_char, CStr, CString};
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command};
    use std::sync::mpsc::{channel, Receiver, Sender};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::{Duration, Instant};

    use base64::{engine::general_purpose::STANDARD, Engine};
    use passbundle_core::ffi::*;
    use passbundle_core::store::{Settings, Store};
    use serde_json::Value;

    use super::answer;

    fn c(text: &str) -> CString {
        CString::new(text).unwrap()
    }

    /// A new home folder for an agent. Short: Unix socket paths are limited to
    /// about 100 bytes.
    fn agent_home(name: &str) -> PathBuf {
        let base = if cfg!(unix) {
            PathBuf::from("/tmp")
        } else {
            std::env::temp_dir()
        };
        let home = base.join(format!("pb-{name}-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&home).unwrap();
        home
    }

    fn address(home: &Path) -> PathBuf {
        passbundle_ipc::address_for(
            home.as_os_str(),
            passbundle_core::brand::NAME,
            passbundle_core::brand::DOMAIN,
        )
    }

    /// The agent's test build, serving from `home` and answering this test
    /// program as it answers the app; stopped when this is dropped, passed or
    /// not.
    struct RealAgent {
        child: Child,
        home: PathBuf,
    }

    impl RealAgent {
        /// Started, not yet known to listen: `listening` says when it does.
        fn start(program: &Path) -> RealAgent {
            let home = agent_home("bridge-real");
            let child = Command::new(program)
                .arg("--serve")
                .env("HOME", &home)
                .env("USERPROFILE", &home)
                .env("LOCALAPPDATA", &home)
                .env("PASSBUNDLE_AGENT_TEST_HOME", &home)
                .env("PASSBUNDLE_AGENT_TEST_AUTHENTICATOR", &home)
                .env(
                    "PASSBUNDLE_AGENT_TEST_PEER",
                    std::env::current_exe().unwrap(),
                )
                .spawn()
                .expect("the agent starts");
            RealAgent { child, home }
        }

        /// Waits until the agent answers for `vault`, through the bridge: a
        /// whole question and answer, never a connection that hangs up at once
        /// (on Windows, one can stop an agent that's starting from listening).
        fn listening(&self, vault: &CStr) {
            let started = Instant::now();
            loop {
                let said = answer(unsafe { pb_biometric_status(vault.as_ptr()) });
                if said["status"] == "notSetUp" {
                    return;
                }
                assert!(
                    started.elapsed() < Duration::from_secs(20),
                    "the agent didn't start listening: {said}"
                );
                thread::sleep(Duration::from_millis(100));
            }
        }

        /// The stand-in's next answer to a prompt: yes.
        fn agrees(&self) {
            std::fs::write(self.home.join("answers"), "yes").unwrap();
        }
    }

    impl Drop for RealAgent {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
            let _ = std::fs::remove_dir_all(&self.home);
        }
    }

    /// An agent that takes its time: a stand-in in this test program, which
    /// says when a connection comes and holds it without a word until the test
    /// lets it go (or 10 seconds pass).
    struct SlowAgent {
        home: PathBuf,
        asked: Receiver<()>,
        release: Sender<()>,
    }

    impl SlowAgent {
        fn start() -> SlowAgent {
            let home = agent_home("bridge-slow");
            let listener = passbundle_ipc::Listener::bind(&address(&home)).unwrap();
            let (came, asked) = channel();
            let (release, released) = channel::<()>();
            let released = Arc::new(Mutex::new(released));
            thread::spawn(move || {
                while let Ok(connection) = listener.accept() {
                    let _ = came.send(());
                    let released = Arc::clone(&released);
                    thread::spawn(move || {
                        let _ = released
                            .lock()
                            .unwrap()
                            .recv_timeout(Duration::from_secs(10));
                        drop(connection);
                    });
                }
            });
            SlowAgent {
                home,
                asked,
                release,
            }
        }

        /// Makes `call` on a thread of its own and, while this agent holds the
        /// connection the call made, asks for the accounts: each answer comes
        /// at once. Then lets the call go on, and gives what it answered.
        fn while_asked(&self, call: impl FnOnce() -> Value + Send + 'static) -> Value {
            let calling = thread::spawn(call);
            self.asked
                .recv_timeout(Duration::from_secs(120))
                .expect("the call asks the agent");
            for _ in 0..5 {
                let since = Instant::now();
                let accounts = answer(pb_accounts());
                assert!(
                    since.elapsed() < Duration::from_millis(500),
                    "the accounts waited {:?} for the agent",
                    since.elapsed()
                );
                assert!(accounts["accounts"].is_array(), "{accounts}");
                thread::sleep(Duration::from_millis(10));
            }
            self.release.send(()).unwrap();
            calling.join().unwrap()
        }
    }

    impl Drop for SlowAgent {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.home);
        }
    }

    /// The managed values this computer has, read as none until this is
    /// dropped: local vaults are allowed whatever the computer it runs on says.
    struct NothingManaged;

    impl NothingManaged {
        fn here() -> NothingManaged {
            let none = c("{}");
            unsafe { answer(pb_test_managed(none.as_ptr())) };
            NothingManaged
        }
    }

    impl Drop for NothingManaged {
        fn drop(&mut self) {
            let places = c("null");
            unsafe { answer(pb_test_managed(places.as_ptr())) };
        }
    }

    /// Calls a local vault's bridge call that takes its id and a password.
    fn with_password(
        call: unsafe extern "C" fn(*const c_char, *const u8, usize) -> *mut c_char,
        id: &str,
        password: &[u8],
    ) -> Value {
        let id = c(id);
        answer(unsafe { call(id.as_ptr(), password.as_ptr(), password.len()) })
    }

    #[test]
    fn signing_out_and_a_local_vaults_changes_tell_the_agent_without_holding_the_accounts() {
        let _bridge = super::bridge();
        let Some(program) = std::env::var_os("PB_TEST_AGENT").map(PathBuf::from) else {
            eprintln!("PB_TEST_AGENT isn't set; skipping the agent tests.");
            return;
        };
        let _managed = NothingManaged::here();
        let dir = std::env::temp_dir().join(format!(
            "pb-core-agent-bridge-{}",
            uuid::Uuid::new_v4().simple()
        ));

        // An account: the vectors' sample vault, kept on this device as if signed in.
        let v: Value = serde_json::from_str(include_str!("vectors/core-v1.json")).unwrap();
        let pre = &v["account"]["pbkdf2"]["prelogin"];
        let account = "c".repeat(32);
        let store = Store::new(dir.join("accounts").join(&account));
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

        // A local vault: the vectors' save 4, under its id here.
        let l: Value = serde_json::from_str(include_str!("vectors/local-vault-v1.json")).unwrap();
        let b64 = |v: &Value| STANDARD.decode(v.as_str().unwrap()).unwrap();
        let id = "00112233445566778899aabbccddeeff";
        let vault_file = dir.join("local").join(id).join("vault");
        std::fs::create_dir_all(vault_file.parent().unwrap()).unwrap();
        std::fs::write(&vault_file, b64(&l["saves"]["save4"]["file"])).unwrap();
        let password = b64(&l["saves"]["passwordBytes"]);

        let opened = c(dir.to_str().unwrap());
        let use_agent = |home: &Path, program: &Path| {
            let (home, program) = (c(home.to_str().unwrap()), c(program.to_str().unwrap()));
            let used = answer(unsafe { pb_use_agent_home(home.as_ptr(), program.as_ptr()) });
            assert_eq!(used["ok"], true, "{used}");
        };
        unsafe {
            assert_eq!(answer(pb_open(opened.as_ptr(), true))["ok"], true);
        }

        // With the real agent: the vault's biometric unlock turned on, then a
        // new master password set elsewhere (the vectors' save 5), so the key
        // the agent gives back no longer opens it.
        let real = RealAgent::start(&program);
        use_agent(&real.home, &program);
        let vault = c(id);
        real.listening(&vault);
        let opened_with = with_password(pb_local_open, id, &password);
        assert_eq!(opened_with["ok"], true, "{opened_with}");
        real.agrees();
        let on = answer(unsafe { pb_biometric_enroll(vault.as_ptr()) });
        assert_eq!(on["on"], true, "{on}");
        answer(unsafe { pb_lock(vault.as_ptr()) });
        std::fs::write(&vault_file, b64(&l["newPassword"]["save5"]["file"])).unwrap();
        real.agrees();
        let refused = answer(unsafe { pb_biometric_unlock(vault.as_ptr()) });
        assert_ne!(refused["ok"], true, "{refused}");
        drop(real);

        // Now an agent that takes its time, for each call that turns it off.
        let slow = SlowAgent::start();
        let this = std::env::current_exe().unwrap();
        use_agent(&slow.home, &this);

        // The new master password opens it, and shows the agent's key out of date.
        let new = b64(&l["newPassword"]["passwordBytes"]);
        let opened_with = {
            let new = new.clone();
            slow.while_asked(move || with_password(pb_local_open, id, &new))
        };
        assert_eq!(opened_with["ok"], true, "{opened_with}");

        // Another new master password: the key opened the one before.
        let newer = b"Hx7$kTq2-Rn5!wBz8mc pacific".to_vec();
        let changed = {
            let (new, newer) = (new.clone(), newer.clone());
            slow.while_asked(move || {
                let vault = c(id);
                answer(unsafe {
                    pb_local_new_password(
                        vault.as_ptr(),
                        new.as_ptr(),
                        new.len(),
                        newer.as_ptr(),
                        newer.len(),
                    )
                })
            })
        };
        assert_eq!(changed["ok"], true, "{changed}");

        // Deleting the vault.
        let deleted = slow.while_asked(move || with_password(pb_local_delete, id, &newer));
        assert_eq!(deleted["ok"], true, "{deleted}");

        // Signing out of the account.
        let signed_out = slow.while_asked(move || {
            let account = c(&account);
            answer(unsafe { pb_sign_out(account.as_ptr()) })
        });
        assert_eq!(signed_out["ok"], true, "{signed_out}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
