//! Signing in again to an account on this device, whose server asks for an
//! authenticator app's code after the master password: the account is locked
//! until the code is in, and what locks a vault meets a sign-in that waits
//! (docs/core.md in the meta repo, "Signing in while it locks"). The computer
//! sleeping or its screen locking ends it, by the same setting and company
//! rule that lock an open vault; the time to lock never does; and whatever
//! ends it wipes what was kept of the master password for it, which this
//! looks for in every block of memory in use, and in each one given back, so
//! it's a test of its own.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::UnsafeCell;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use passbundle_core::accounts::Accounts;
use passbundle_core::app::Step;
use passbundle_core::autolock::{Preferences, Readings};
use passbundle_core::kdf::{Kdf, MasterKey};
use passbundle_core::secrets::MemorySecretStore;
use serde_json::{json, Value};

/// The system's allocator, keeping where each block in use is.
struct Kept {
    taken: AtomicBool,
    blocks: UnsafeCell<[(usize, usize); SLOTS]>,
}

/// Far more than these tests have in use at once.
const SLOTS: usize = 1 << 20;
/// A slot whose block was freed.
const FREED: usize = 1;
/// The master password's hash is 44 letters, and a key 64 bytes.
const SMALLEST: usize = 32;

unsafe impl Sync for Kept {}

#[global_allocator]
static ALLOCATOR: Kept = Kept {
    taken: AtomicBool::new(false),
    blocks: UnsafeCell::new([(0, 0); SLOTS]),
};

impl Kept {
    /// The blocks, by one thread at a time. `with` never allocates.
    fn blocks<T>(&self, with: impl FnOnce(&mut [(usize, usize); SLOTS]) -> T) -> T {
        while self.taken.swap(true, Ordering::Acquire) {
            std::hint::spin_loop();
        }
        let answer = with(unsafe { &mut *self.blocks.get() });
        self.taken.store(false, Ordering::Release);
        answer
    }

    fn slots(at: usize) -> impl Iterator<Item = usize> {
        let first = (at >> 4).wrapping_mul(0x9E37_79B9) % SLOTS;
        (0..SLOTS).map(move |n| (first + n) % SLOTS)
    }

    /// How many blocks in use have `bytes` in them.
    fn holding(&self, bytes: &[u8]) -> usize {
        self.blocks(|blocks| {
            let in_use = blocks.iter().filter(|(at, _)| *at > FREED);
            in_use
                .filter(|(at, size)| {
                    let block = unsafe { std::slice::from_raw_parts(*at as *const u8, *size) };
                    block.windows(bytes.len()).any(|found| found == bytes)
                })
                .count()
        })
    }
}

/// What the server gets of the master password, and what opens the vault.
struct Secrets {
    hash: [u8; 44],
    key: [u8; 64],
}

/// While set, each block given back with either still in it counts.
static LOOKING: AtomicBool = AtomicBool::new(false);
static SECRETS: OnceLock<Secrets> = OnceLock::new();
static GIVEN_BACK: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Kept {
    /// Zeroed, so what a block has in it was put there by whoever has it.
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let at = unsafe { System.alloc_zeroed(layout) };
        if layout.size() >= SMALLEST && !at.is_null() {
            self.blocks(|blocks| {
                let mut slots = Kept::slots(at as usize);
                let free = slots.find(|slot| blocks[*slot].0 <= FREED);
                blocks[free.expect("room for every block")] = (at as usize, layout.size());
            });
        }
        at
    }

    unsafe fn dealloc(&self, at: *mut u8, layout: Layout) {
        if LOOKING.load(Ordering::SeqCst) {
            if let Some(Secrets { hash, key }) = SECRETS.get() {
                let block = unsafe { std::slice::from_raw_parts(at, layout.size()) };
                if block.windows(44).any(|b| b == hash) || block.windows(64).any(|b| b == key) {
                    GIVEN_BACK.fetch_add(1, Ordering::SeqCst);
                }
            }
        }
        if layout.size() >= SMALLEST {
            self.blocks(|blocks| {
                for slot in Kept::slots(at as usize) {
                    match blocks[slot].0 {
                        0 => break,
                        found if found == at as usize => {
                            blocks[slot] = (FREED, 0);
                            break;
                        }
                        _ => {}
                    }
                }
            });
        }
        unsafe { System.dealloc(at, layout) }
    }
}

/// One at a time: they all look at the same memory.
fn alone() -> MutexGuard<'static, ()> {
    static ONE: Mutex<()> = Mutex::new(());
    ONE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// On a thread of its own: what it leaves on its stack goes with it, as
/// nothing wipes that (docs/core.md, "Memory").
fn apart<T: Send>(what: impl FnOnce() -> T + Send) -> T {
    std::thread::scope(|scope| scope.spawn(what).join().unwrap())
}

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors/core-v1.json")).unwrap()
}

/// The vectors' account, on a device where it's signed in, and a stand-in
/// for its server, which asks for a code once `asks` says so.
struct Device {
    dir: PathBuf,
    server: String,
    email: String,
    password: String,
    asks: Arc<AtomicBool>,
    accounts: Accounts,
    id: String,
}

impl Device {
    fn new(lock_on_sleep: bool, company: Value) -> Device {
        let v = vectors();
        let mut sync = v["sync"].clone();
        sync["policies"] = company;
        let (prelogin, key) = (
            v["account"]["pbkdf2"]["prelogin"].clone(),
            v["account"]["pbkdf2"]["protectedUserKey"].clone(),
        );
        let asks = Arc::new(AtomicBool::new(false));
        let code = asks.clone();
        let http = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let server = format!("http://{}", http.server_addr());
        std::thread::spawn(move || {
            for request in http.incoming_requests() {
                let path = request.url().split('?').next().unwrap_or("").to_owned();
                let (status, body) = match path.as_str() {
                    "/identity/accounts/prelogin" => (200, prelogin.clone()),
                    "/identity/connect/token" if code.load(Ordering::SeqCst) => (
                        400,
                        json!({
                            "error": "invalid_grant", "error_description": "Two factor required.",
                            "TwoFactorProviders": ["0"], "TwoFactorProviders2": { "0": null },
                        }),
                    ),
                    "/identity/connect/token" => (
                        200,
                        json!({
                            "access_token": "a.b.c", "expires_in": 3600, "refresh_token": "next",
                            "token_type": "Bearer", "Key": key,
                        }),
                    ),
                    "/api/sync" => (200, sync.clone()),
                    _ => (404, json!({ "message": "Not found" })),
                };
                let json = tiny_http::Header::from_bytes("Content-Type", "application/json");
                // The connection goes with the answer, and what was sent on it.
                let close = tiny_http::Header::from_bytes("Connection", "close");
                let _ = request.respond(
                    tiny_http::Response::from_string(body.to_string())
                        .with_status_code(status)
                        .with_header(json.unwrap())
                        .with_header(close.unwrap()),
                );
            }
        });
        let dir =
            std::env::temp_dir().join(format!("pb-core-waiting-{}", uuid::Uuid::new_v4().simple()));
        let mut accounts = Accounts::open(&dir, Arc::new(MemorySecretStore::default()));
        let email = v["account"]["salt"].as_str().unwrap().to_owned();
        let password = v["account"]["password"].as_str().unwrap().to_owned();
        assert_eq!(
            accounts.sign_in(&server, &email, &password).unwrap(),
            Step::Done
        );
        let id = accounts.active().unwrap().to_owned();
        let chosen = Preferences {
            lock_after_minutes: Some(1),
            lock_on_sleep,
        };
        let app = accounts.app(&id).unwrap();
        app.set_preferences(chosen).unwrap();
        asks.store(true, Ordering::SeqCst);
        Device {
            dir,
            server,
            email,
            password,
            asks,
            accounts,
            id,
        }
    }

    /// Another account is kept here too, locked. Its id.
    fn beside(&mut self) -> String {
        let other = "0f1e2d3c4b5a69788796a5b4c3d2e1f0".to_owned();
        let read = |path: PathBuf| -> Value {
            serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
        };
        let mine = self.dir.join("accounts").join(&self.id);
        let folder = self.dir.join("accounts").join(&other);
        std::fs::create_dir_all(&folder).unwrap();
        let mut settings = read(mine.join("settings.json"));
        settings["email"] = "someone.else@example.test".into();
        let mut sync = read(mine.join("sync.json"));
        sync["profile"]["id"] = "7b2a1d3f-9c4e-4d6f-a071-8b9c0d1e2f30".into();
        sync["profile"]["email"] = settings["email"].clone();
        let list = self.dir.join("accounts.json");
        let mut accounts = read(list.clone());
        let kept = accounts["accounts"].as_array_mut().unwrap();
        kept.push(json!({ "id": other }));
        for (path, value) in [
            (folder.join("settings.json"), settings),
            (folder.join("sync.json"), sync),
            (list, accounts),
        ] {
            std::fs::write(path, value.to_string()).unwrap();
        }
        self.accounts = Accounts::open(&self.dir, Arc::new(MemorySecretStore::default()));
        assert_eq!(self.accounts.summaries().len(), 2);
        assert_eq!(self.accounts.active(), Some(self.id.as_str()));
        other
    }

    /// Signs in again: the master password is right, and the code is asked
    /// for.
    fn master_password(&mut self) {
        self.asks.store(true, Ordering::SeqCst);
        let step = self
            .accounts
            .sign_in(&self.server, &self.email, &self.password);
        assert!(matches!(step, Ok(Step::TwoFactor(_))), "{step:?}");
        assert!(self.waits());
        assert!(!self.accounts.is_unlocked(&self.id));
    }

    /// Types the code, which the server takes. Whether that signed in.
    fn code(&mut self) -> bool {
        self.asks.store(false, Ordering::SeqCst);
        self.accounts.finish_sign_in(0, "123456", false) == Ok(Step::Done)
    }

    fn waits(&self) -> bool {
        self.accounts
            .summaries()
            .iter()
            .any(|a| a.signing_in.is_some())
    }

    fn ended(&self) -> bool {
        self.accounts.summaries().iter().any(|a| a.sign_in_ended)
    }

    fn locks(&self) -> u32 {
        self.accounts.summaries().iter().map(|a| a.locks).sum()
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn company(data: Value) -> Value {
    json!([{
        "id": "p-lock", "organizationId": "o", "type": 9, "enabled": true,
        "data": data, "object": "policy",
    }])
}

fn awake(asleep: u64) -> Readings {
    Readings {
        idle: Some(Duration::ZERO),
        screen_locked: Some(false),
        asleep: Some(Duration::from_secs(asleep)),
    }
}

fn screen_locked() -> Readings {
    Readings {
        screen_locked: Some(true),
        ..awake(0)
    }
}

#[test]
fn the_computer_sleeping_or_its_screen_locking_ends_it_only_where_that_locks_an_open_vault() {
    let _alone = alone();
    type Way = (&'static str, fn(&mut Accounts));
    let ways: [Way; 3] = [
        ("the notice before it sleeps", |accounts| {
            accounts.sleeping();
        }),
        ("it slept between two checks", |accounts| {
            accounts.tick(&awake(10));
            accounts.tick(&awake(40));
        }),
        ("its screen locked", |accounts| {
            accounts.tick(&screen_locked());
        }),
    ];
    let required = company(json!({ "type": "onSystemLock", "action": "lock" }));
    let settings = [
        ("chosen", true, json!([]), true),
        ("not chosen", false, json!([]), false),
        ("required by the company", false, required, true),
    ];
    for (setting, chosen, rule, ends) in settings {
        for (what, away) in &ways {
            let why = format!("{what}, {setting}");
            let mut device = Device::new(chosen, rule.clone());
            // As an open vault does.
            away(&mut device.accounts);
            assert_eq!(!device.accounts.is_unlocked(&device.id), ends, "{why}");
            let locks = device.locks();
            assert_eq!(locks, u32::from(ends), "{why}");
            assert!(!device.ended(), "{why}: nothing waited");

            device.master_password();
            away(&mut device.accounts);
            assert_eq!(device.waits(), !ends, "{why}");
            assert_eq!(device.ended(), ends, "{why}");
            assert_eq!(device.locks(), locks + u32::from(ends), "{why}");
            assert_eq!(device.code(), !ends, "{why}");
            assert_eq!(device.accounts.is_unlocked(&device.id), !ends, "{why}");
            if !ends {
                continue;
            }
            // The master password still opens the vault kept here, and the
            // lock screen has nothing more to say.
            let password = device.password.clone();
            let app = device.accounts.app(&device.id).unwrap();
            app.unlock(&password).unwrap();
            assert!(!device.ended(), "{why}");
        }
    }
}

#[test]
fn a_sign_in_that_starts_counts_from_then_what_the_computer_does() {
    let _alone = alone();
    let mut device = Device::new(true, json!([]));
    device.accounts.tick(&awake(10));
    device.accounts.lock(&device.id.clone());
    // Asleep for hours before it, while nothing asked.
    device.master_password();
    device.accounts.tick(&awake(9_000));
    assert!(device.waits() && !device.ended());
    assert!(device.code());
}

#[test]
fn the_time_to_lock_never_ends_it() {
    let _alone = alone();
    let immediately = company(json!({ "type": "immediately", "action": "lock" }));
    let signs_out = company(json!({ "type": "custom", "minutes": 1, "action": "logOut" }));
    for rule in [json!([]), immediately, signs_out] {
        let mut device = Device::new(true, rule);
        let id = device.id.clone();
        let hour = Duration::from_secs(60 * 60);
        // Waiting, an hour goes by, and the app leaves the screen.
        device.master_password();
        let locks = device.locks();
        let app = device.accounts.app(&id).unwrap();
        let later = (Instant::now() + hour, SystemTime::now() + hour);
        let silent = Readings::default();
        assert_eq!(app.tick_at(&silent, later.0, later.1), None);
        assert!(!device.accounts.left());
        assert!(device.waits() && !device.ended());
        assert_eq!(device.locks(), locks);
        assert!(device.code());
        assert!(device.accounts.is_unlocked(&id));
        // Signing in is using it: its time starts again.
        assert!(device.accounts.tick(&silent).is_empty());
        assert!(device.accounts.is_unlocked(&id));
    }

    // Something else opened the vault meanwhile (a phone's autofill, for the
    // mailbox with the code), and it's that vault's time.
    let immediately = company(json!({ "type": "immediately", "action": "lock" }));
    let mut device = Device::new(true, immediately);
    let (id, password) = (device.id.clone(), device.password.clone());
    device.master_password();
    let app = device.accounts.app(&id).unwrap();
    app.unlock(&password).unwrap();
    assert!(device.accounts.left());
    assert!(!device.accounts.is_unlocked(&id));
    assert!(device.waits() && !device.ended());
    assert!(device.code());
}

#[test]
fn picking_the_account_its_for_or_one_that_isnt_here_leaves_it_waiting() {
    let _alone = alone();
    let mut device = Device::new(true, json!([]));
    let (id, other) = (device.id.clone(), device.beside());
    // From the other account's screens (a new master password for this one).
    device.accounts.switch(&other).unwrap();
    device.master_password();
    device.accounts.switch(&id).unwrap();
    assert!(device.waits());
    assert!(device.accounts.switch("not here").is_err());
    assert!(device.waits());
    assert!(device.code());
    assert!(device.accounts.is_unlocked(&id));

    // One to an account being added is the screens' to give up: they do, in
    // the same call as the switch.
    device.asks.store(true, Ordering::SeqCst);
    let new = device
        .accounts
        .sign_in(&device.server, "new@example.test", "not it");
    assert!(matches!(new, Ok(Step::TwoFactor(_))), "{new:?}");
    device.accounts.switch(&other).unwrap();
    assert!(device.accounts.waiting_sign_in().is_some());
}

#[test]
fn whatever_ends_it_leaves_nothing_of_the_master_password_in_memory() {
    let _alone = alone();
    let secrets = SECRETS.get_or_init(|| {
        apart(|| {
            let v = vectors();
            let pre = serde_json::from_value(v["account"]["pbkdf2"]["prelogin"].clone()).unwrap();
            let (password, email) = (
                v["account"]["password"].as_str().unwrap(),
                v["account"]["salt"].as_str().unwrap(),
            );
            let master =
                MasterKey::derive(password, email, &Kdf::from_prelogin(&pre).unwrap()).unwrap();
            Secrets {
                hash: master.login_hash(password).as_bytes().try_into().unwrap(),
                key: master.stretch().to_bytes().as_slice().try_into().unwrap(),
            }
        })
    });
    let held = || {
        (
            ALLOCATOR.holding(&secrets.hash),
            ALLOCATOR.holding(&secrets.key),
        )
    };
    type End = (&'static str, fn(&mut Device));
    let ends: [End; 8] = [
        ("Cancel", |d| d.accounts.cancel_sign_in()),
        ("another account picked", |d| {
            let summaries = d.accounts.summaries();
            let other = summaries.iter().find(|a| a.id != d.id).unwrap();
            d.accounts.switch(&other.id).unwrap();
            assert_eq!(d.accounts.waiting_sign_in(), None);
            assert!(!d.ended(), "the person left it, no lock ended it");
        }),
        ("Lock", |d| d.accounts.lock(&d.id.clone())),
        ("sleep", |d| {
            assert!(d.accounts.sleeping());
        }),
        ("the screen locking", |d| {
            assert_eq!(d.accounts.tick(&screen_locked()).len(), 1);
        }),
        ("Sign out, which removes the account", |d| {
            d.accounts.sign_out(&d.id.clone());
            assert!(d.accounts.summaries().is_empty());
        }),
        ("a newer sign-in to another account", |d| {
            let other = d
                .accounts
                .sign_in(&d.server, "someone@example.test", "not it");
            assert!(matches!(other, Ok(Step::TwoFactor(_))), "{other:?}");
            assert!(!d.waits(), "the account's own is over");
            // That one, being added, goes too.
            d.accounts.cancel_sign_in();
        }),
        ("a newer sign-in to it", |d| {
            // The one before it goes as this one starts, so one's left.
            let (server, email) = (d.server.clone(), d.email.clone());
            let before = d.accounts.waiting_sign_in();
            let newer = d.accounts.sign_in(&server, &email, "not it");
            assert!(matches!(newer, Ok(Step::TwoFactor(_))), "{newer:?}");
            assert_eq!(d.accounts.summaries().len(), 1);
            assert!(d.waits());
            assert_ne!(d.accounts.waiting_sign_in(), before, "told apart");
        }),
    ];
    for (what, end) in ends {
        let mut device = apart(|| {
            let mut device = Device::new(true, json!([]));
            // The vault opened with it before, and is over.
            device.accounts.lock(&device.id.clone());
            if what == "another account picked" {
                device.beside();
            }
            device
        });
        assert_eq!(held(), (0, 0), "{what}: before");
        apart(|| device.master_password());
        let (hashes, keys) = held();
        assert!(hashes >= 1 && keys >= 1, "{what}: it's kept while it waits");
        GIVEN_BACK.store(0, Ordering::SeqCst);
        LOOKING.store(true, Ordering::SeqCst);
        end(&mut device);
        LOOKING.store(false, Ordering::SeqCst);
        assert_eq!(held(), (0, 0), "{what}: the hash, and the key");
        let given_back = GIVEN_BACK.load(Ordering::SeqCst);
        assert_eq!(given_back, 0, "{what}: given back with either in it");
        if what != "a newer sign-in to it" {
            assert!(!device.waits(), "{what}");
            assert!(!device.code(), "{what}: the code finishes nothing");
        }
    }

    // Done, nothing of it is left either.
    let mut device = apart(|| Device::new(true, json!([])));
    apart(|| {
        device.master_password();
        assert!(device.code());
    });
    device.accounts.lock(&device.id.clone());
    assert_eq!(held(), (0, 0), "done, then locked");
}
