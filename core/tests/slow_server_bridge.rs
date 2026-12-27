//! The app stays usable on a slow connection, through the bridge the app
//! calls: what asks the server on a timer leaves the rest of the app free
//! while it waits for it, and locking, by the person or by the time, takes
//! effect while the app is busy with a slower call, in the order asked,
//! before anything can read the vault; what a tap reads meanwhile answers
//! busy instead of waiting. And whichever call hears that the session is
//! over, with the app let go or while a sync has it, what organizations
//! shared is gone before the call answers, while any other answer to a
//! refresh of the session changes nothing. The app is kept busy on purpose
//! here (`pb_test_busy`, `pb_test_hold`, or a server that doesn't answer).
//! Only with the ffi and test-hooks features.
#![cfg(all(
    feature = "ffi",
    feature = "test-hooks",
    not(any(target_os = "android", target_os = "ios"))
))]

use std::ffi::{c_char, CStr, CString};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use passbundle_core::ffi::*;
use serde_json::{json, Value};

#[path = "support/losing_proxy.rs"]
mod losing_proxy;
#[path = "support/stand_in.rs"]
mod stand_in;
use losing_proxy::{Lose, LosingProxy};
use stand_in::core_vectors;

/// The bridge is the whole program's: each test here takes its turn.
static BRIDGE: Mutex<()> = Mutex::new(());

fn bridge() -> MutexGuard<'static, ()> {
    BRIDGE.lock().unwrap_or_else(PoisonError::into_inner)
}

fn c(text: &str) -> CString {
    CString::new(text).unwrap()
}

/// What a call answered, as JSON, freed with `pb_free`.
fn answer(ptr: *mut c_char) -> Value {
    if ptr.is_null() {
        return Value::Null;
    }
    // SAFETY: the core returned it, NUL-terminated, and it's freed once.
    let text = unsafe { CStr::from_ptr(ptr) }
        .to_string_lossy()
        .into_owned();
    unsafe { pb_free(ptr) };
    serde_json::from_str(&text).unwrap_or(Value::String(text))
}

fn folder(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "pb-core-slow-{name}-{}",
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// The vectors' account signed in through the bridge to a stand-in for its
/// server, which answers a refresh of the session `late` seconds late (0: at
/// once). Its id on this device, and its master password.
fn signed_in(name: &str, late: Arc<AtomicU64>) -> (String, String) {
    signed_in_under(name, late, json!([]))
}

/// `signed_in`, to a server whose organizations have these policies.
fn signed_in_under(name: &str, late: Arc<AtomicU64>, policies: Value) -> (String, String) {
    signed_in_to(name, late, |sync| sync["policies"] = policies)
}

/// `signed_in`, to a server whose sync `edit` has changed.
fn signed_in_to(
    name: &str,
    late: Arc<AtomicU64>,
    edit: impl FnOnce(&mut Value),
) -> (String, String) {
    let v = core_vectors();
    let mut sync = v["sync"].clone();
    edit(&mut sync);
    let email = v["account"]["salt"].as_str().unwrap().to_owned();
    let password = v["account"]["password"].as_str().unwrap().to_owned();
    let account = v["account"]["pbkdf2"].clone();
    let (url, _log) =
        stand_in::stand_in_answering(vec![], &[], move |method, path| match (method, path) {
            ("POST", "/identity/accounts/prelogin") => Some((200, account["prelogin"].clone())),
            ("POST", "/identity/connect/token") => {
                std::thread::sleep(Duration::from_secs(late.load(Ordering::SeqCst)));
                Some((
                    200,
                    json!({
                        "access_token": "a.b.c", "expires_in": 3600, "refresh_token": "next",
                        "token_type": "Bearer", "Key": account["protectedUserKey"],
                    }),
                ))
            }
            ("GET", path) if path.starts_with("/api/sync") => Some((200, sync.clone())),
            _ => None,
        });
    let dir = folder(name);
    let app = c(dir.to_str().unwrap());
    unsafe {
        answer(pb_open(app.as_ptr(), true));
        let (server, mail, typed) = (c(&url), c(&email), c(&password));
        let signed_in = answer(pb_sign_in(server.as_ptr(), mail.as_ptr(), typed.as_ptr()));
        assert_eq!(signed_in["step"], "done", "{signed_in}");
        (signed_in["account"].as_str().unwrap().to_owned(), password)
    }
}

/// How long the app's own calls found the core busy (`pb_tick`, which never
/// waits), asked every 20 ms for `long`.
fn busy_for(long: Duration) -> Duration {
    let mut busy = Duration::ZERO;
    let end = Instant::now() + long;
    while Instant::now() < end {
        let asked = Instant::now();
        if answer(pb_tick())["busy"] == true {
            busy += Duration::from_millis(20);
        }
        std::thread::sleep(Duration::from_millis(20).saturating_sub(asked.elapsed()));
    }
    busy
}

#[test]
fn asking_for_sign_in_requests_refreshes_the_session_while_the_rest_of_the_app_goes_on() {
    let _bridge = bridge();
    let late = Arc::new(AtomicU64::new(0));
    let (id, password) = signed_in("requests", late.clone());
    let account = c(&id);
    // Unlocked again: the session needs a refresh before it asks anything.
    unsafe {
        answer(pb_lock(account.as_ptr()));
        let typed = c(&password);
        let unlocked = answer(pb_unlock(account.as_ptr(), typed.as_ptr()));
        assert_eq!(unlocked["ok"], true, "{unlocked}");
        // Whatever the screen of the computer running this does.
        let awake = c(r#"{"lockAfterMinutes":15,"lockOnSleep":false}"#);
        assert_eq!(
            answer(pb_set_preferences(account.as_ptr(), awake.as_ptr()))["ok"],
            true
        );
    }
    late.store(3, Ordering::SeqCst);
    let asking = {
        let id = id.clone();
        std::thread::spawn(move || {
            let account = c(&id);
            answer(unsafe { pb_sign_in_requests(account.as_ptr()) })
        })
    };
    std::thread::sleep(Duration::from_millis(200));
    let busy = busy_for(Duration::from_millis(2500));
    let asked = asking.join().unwrap();
    assert_eq!(asked["ok"], true, "{asked}");
    assert!(busy < Duration::from_millis(500), "{busy:?}");
}

fn state(account: &CString) -> Value {
    answer(unsafe { pb_state(account.as_ptr()) })["state"].clone()
}

#[test]
fn lock_asked_while_the_app_is_busy_answers_at_once_and_nothing_reads_the_vault_after_it() {
    let _bridge = bridge();
    let (id, _) = signed_in("lock", Arc::default());
    let (account, item, what) = (c(&id), c(stand_in::MAIL), c("password"));
    unsafe {
        assert!(answer(pb_item(account.as_ptr(), item.as_ptr())).is_object());
        answer(pb_test_busy(1500));
        let asked = Instant::now();
        let locked = answer(pb_lock(account.as_ptr()));
        assert!(
            asked.elapsed() < Duration::from_millis(300),
            "{:?}",
            asked.elapsed()
        );
        assert_eq!(locked["pending"], true, "{locked}");
        // Asked after the lock: it waits for the busy call, and finds the
        // vault locked.
        assert_eq!(
            answer(pb_item(account.as_ptr(), item.as_ptr())),
            Value::Null
        );
        assert_eq!(
            answer(pb_reveal(account.as_ptr(), item.as_ptr(), what.as_ptr())),
            Value::Null
        );
        let anything = c("");
        assert_eq!(
            answer(pb_list(account.as_ptr(), anything.as_ptr())),
            serde_json::json!([])
        );
    }
    assert_eq!(state(&account), "locked");
}

#[test]
fn an_unlock_and_a_lock_asked_while_the_app_is_busy_take_effect_in_the_order_asked() {
    let _bridge = bridge();
    let (id, password) = signed_in("order", Arc::default());
    let account = c(&id);
    let unlock = |id: String, password: String| {
        std::thread::spawn(move || {
            let (account, typed) = (c(&id), c(&password));
            answer(unsafe { pb_unlock(account.as_ptr(), typed.as_ptr()) })
        })
    };
    // Locked, then an unlock: the vault is open, as the screens show it.
    unsafe {
        answer(pb_test_busy(1500));
        assert_eq!(answer(pb_lock(account.as_ptr()))["pending"], true);
    }
    let unlocked = unlock(id.clone(), password.clone()).join().unwrap();
    assert_eq!(unlocked["ok"], true, "{unlocked}");
    assert_eq!(state(&account), "unlocked");

    // An unlock, then a lock before the unlock could start: locked.
    unsafe {
        answer(pb_lock(account.as_ptr()));
        answer(pb_test_busy(1500));
    }
    let unlocking = unlock(id.clone(), password.clone());
    std::thread::sleep(Duration::from_millis(200));
    unsafe {
        assert_eq!(answer(pb_lock(account.as_ptr()))["pending"], true);
    }
    unlocking.join().unwrap();
    assert_eq!(state(&account), "locked");

    // An unlock still on its way to the accounts while they're free, and
    // Lock gets them first: still locked once the unlock has run.
    answer(pb_test_waits_first(1000));
    let unlocking = unlock(id.clone(), password.clone());
    std::thread::sleep(Duration::from_millis(300));
    unsafe {
        let locked = answer(pb_lock(account.as_ptr()));
        assert_eq!(locked["state"], "locked", "{locked}");
        assert!(locked.get("pending").is_none(), "{locked}");
    }
    let unlocked = unlocking.join().unwrap();
    assert_eq!(unlocked["ok"], true, "{unlocked}");
    assert_eq!(state(&account), "locked");
}

#[test]
fn a_lock_asked_while_a_sync_waits_on_a_server_that_never_answers_takes_effect_when_the_sync_gives_up(
) {
    let _bridge = bridge();
    let late = Arc::new(AtomicU64::new(0));
    let (id, password) = signed_in("never", late.clone());
    let account = c(&id);
    unsafe {
        answer(pb_lock(account.as_ptr()));
        let typed = c(&password);
        assert_eq!(
            answer(pb_unlock(account.as_ptr(), typed.as_ptr()))["ok"],
            true
        );
    }
    late.store(120, Ordering::SeqCst);
    let syncing = {
        let id = id.clone();
        std::thread::spawn(move || {
            let account = c(&id);
            answer(unsafe { pb_sync_opening(account.as_ptr()) })
        })
    };
    std::thread::sleep(Duration::from_millis(300));
    let asked = Instant::now();
    unsafe {
        assert_eq!(answer(pb_lock(account.as_ptr()))["pending"], true);
    }
    assert!(asked.elapsed() < Duration::from_millis(300));
    let synced = syncing.join().unwrap();
    assert_eq!(synced["offline"], true, "{synced}");
    assert_eq!(state(&account), "locked");
}

#[test]
fn auto_lock_while_the_app_is_busy_is_decided_on_time_and_use_meanwhile_counts() {
    let _bridge = bridge();
    let (id, password) = signed_in("auto", Arc::default());
    let account = c(&id);
    let one_minute = c(r#"{"lockAfterMinutes":1,"lockOnSleep":false}"#);
    unsafe {
        answer(pb_test_os_quiet(true));
        assert_eq!(
            answer(pb_set_preferences(account.as_ptr(), one_minute.as_ptr()))["ok"],
            true
        );
        // Its minute is up while the app is busy: the tick says so now.
        answer(pb_test_used_ago(account.as_ptr(), 61));
        answer(pb_test_busy(1500));
        let ticked = answer(pb_tick());
        assert_eq!(ticked["busy"], true, "{ticked}");
        assert_eq!(ticked["lockedNow"], serde_json::json!([id]), "{ticked}");
    }
    assert_eq!(state(&account), "locked");

    // Used during a busy stretch: that counts, and it doesn't lock under
    // the person's finger.
    unsafe {
        let typed = c(&password);
        assert_eq!(
            answer(pb_unlock(account.as_ptr(), typed.as_ptr()))["ok"],
            true
        );
        answer(pb_test_used_ago(account.as_ptr(), 58));
        answer(pb_test_busy(4000));
        std::thread::sleep(Duration::from_millis(100));
        answer(pb_used(account.as_ptr()));
        std::thread::sleep(Duration::from_millis(2500));
        let ticked = answer(pb_tick());
        assert_eq!(ticked["busy"], true, "{ticked}");
        assert_eq!(ticked["lockedNow"], serde_json::json!([]), "{ticked}");
    }
    // Once the app isn't busy, it hasn't been a minute since that use.
    std::thread::sleep(Duration::from_millis(1600));
    let ticked = answer(pb_tick());
    assert_eq!(ticked["locked"], false, "{ticked}");
    assert_eq!(state(&account), "unlocked");

    // A vault kept on this device only, too.
    let name = c("Busy");
    let typed = "correct horse battery staple, kept here";
    let made = answer(unsafe { pb_local_make(name.as_ptr(), typed.as_ptr(), typed.len()) });
    assert_eq!(made["ok"], true, "{made}");
    let local_id = made["id"].as_str().unwrap().to_owned();
    let local = c(&local_id);
    unsafe {
        assert_eq!(
            answer(pb_set_preferences(local.as_ptr(), one_minute.as_ptr()))["ok"],
            true
        );
        answer(pb_test_used_ago(local.as_ptr(), 61));
        answer(pb_test_busy(1500));
        let ticked = answer(pb_tick());
        assert_eq!(ticked["busy"], true, "{ticked}");
        assert_eq!(
            ticked["lockedNow"],
            serde_json::json!([local_id]),
            "{ticked}"
        );
    }
    assert_eq!(state(&local), "locked");
    answer(pb_test_os_quiet(false));
}

/// The app left the screen, or the computer went to sleep, during a slower
/// call: the next tick says at once which accounts lock for it, and which stay
/// open, so the screens never take "busy" for "still unlocked".
#[test]
fn leaving_or_sleep_while_the_app_is_busy_says_at_once_who_locks_and_who_stays_open() {
    let _bridge = bridge();
    // Its organization has it lock as the app leaves the screen.
    let immediately = json!([{
        "id": "p-lock", "organizationId": "o", "type": 9, "enabled": true,
        "data": { "type": "immediately", "action": "lock" }, "object": "policy",
    }]);
    let (id, password) = signed_in_under("left", Arc::default(), immediately);
    let account = c(&id);
    let typed = "correct horse battery staple, kept here";
    unsafe {
        answer(pb_test_os_quiet(true));
        let name = c("Stays");
        let made = answer(pb_local_make(name.as_ptr(), typed.as_ptr(), typed.len()));
        assert_eq!(made["ok"], true, "{made}");
        let local_id = made["id"].as_str().unwrap().to_owned();
        let local = c(&local_id);
        let prefer = |id: &CString, choices: &str| {
            let choices = c(choices);
            let set = answer(pb_set_preferences(id.as_ptr(), choices.as_ptr()));
            assert_eq!(set["ok"], true, "{set}");
        };
        let most = 20_000;

        // One locks as the app leaves the screen, the other after a while.
        prefer(&account, r#"{"lockAfterMinutes":15,"lockOnSleep":false}"#);
        prefer(&local, r#"{"lockAfterMinutes":15,"lockOnSleep":false}"#);
        answer(pb_test_hold(most));
        let ticked = answer(pb_tick());
        assert_eq!(ticked["lockedNow"], json!([]), "{ticked}");
        assert_eq!(ticked["open"].as_array().unwrap().len(), 2, "{ticked}");
        assert_eq!(answer(pb_left())["busy"], true);
        let ticked = answer(pb_tick());
        assert_eq!(ticked["lockedNow"], json!([id]), "{ticked}");
        assert_eq!(ticked["open"], json!([local_id]), "{ticked}");
        // Said once, and never open again while the app is busy.
        let ticked = answer(pb_tick());
        assert_eq!(ticked["lockedNow"], json!([]), "{ticked}");
        assert_eq!(ticked["open"], json!([local_id]), "{ticked}");
        answer(pb_test_let_go());
        assert_eq!(state(&account), "locked");
        assert_eq!(state(&local), "unlocked");

        // Sleep locks the one that chose it. The one locked before isn't open.
        prefer(&local, r#"{"lockAfterMinutes":15,"lockOnSleep":true}"#);
        answer(pb_test_hold(most));
        assert_eq!(answer(pb_sleeping())["busy"], true);
        let ticked = answer(pb_tick());
        assert_eq!(ticked["lockedNow"], json!([local_id]), "{ticked}");
        assert_eq!(ticked["open"], json!([]), "{ticked}");
        answer(pb_test_let_go());
        assert_eq!(state(&local), "locked");

        // What left the screen then is done with: the next busy call locks
        // nobody for it.
        let typed = c(&password);
        let unlocked = answer(pb_unlock(account.as_ptr(), typed.as_ptr()));
        assert_eq!(unlocked["ok"], true, "{unlocked}");
        answer(pb_test_hold(most));
        let ticked = answer(pb_tick());
        assert_eq!(ticked["open"], json!([id]), "{ticked}");
        answer(pb_test_let_go());
        assert_eq!(state(&account), "unlocked");

        // Sleep locks nobody who didn't choose it.
        answer(pb_test_hold(most));
        assert_eq!(answer(pb_sleeping())["busy"], true);
        let ticked = answer(pb_tick());
        assert_eq!(ticked["lockedNow"], json!([]), "{ticked}");
        assert_eq!(ticked["open"], json!([id]), "{ticked}");
        answer(pb_test_let_go());
        assert_eq!(state(&account), "unlocked");
        answer(pb_test_os_quiet(false));
    }
}

/// An account that's signed in to again over its open vault, at a server that
/// asks for an authenticator app's code after the master password.
struct SigningInAgain {
    id: String,
    server: String,
    email: String,
    password: String,
    /// The server asks for the code, instead of taking the sign-in.
    asks: Arc<AtomicBool>,
    /// A sign-in's answer is held until this is false.
    held: Arc<AtomicBool>,
}

impl SigningInAgain {
    /// Its organizations have these policies, and the person these choices.
    fn new(name: &str, policies: Value, choices: &str) -> SigningInAgain {
        let v = core_vectors();
        let mut sync = v["sync"].clone();
        sync["policies"] = policies;
        let account = v["account"]["pbkdf2"].clone();
        let (asks, held) = (
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
        );
        let (code, holds) = (asks.clone(), held.clone());
        let (server, _log) = stand_in::stand_in_answering(vec![], &[], move |method, path| match (
            method, path,
        ) {
            ("POST", "/identity/accounts/prelogin") => Some((200, account["prelogin"].clone())),
            ("POST", TOKEN) => {
                while holds.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Some(if code.load(Ordering::SeqCst) {
                    (
                        400,
                        json!({
                            "error": "invalid_grant", "error_description": "Two factor required.",
                            "TwoFactorProviders": ["0"], "TwoFactorProviders2": { "0": null },
                        }),
                    )
                } else {
                    (
                        200,
                        json!({
                            "access_token": "a.b.c", "expires_in": 3600, "refresh_token": "next",
                            "token_type": "Bearer", "Key": account["protectedUserKey"],
                        }),
                    )
                })
            }
            ("GET", path) if path.starts_with("/api/sync") => Some((200, sync.clone())),
            _ => None,
        });
        let dir = folder(name);
        let app = c(dir.to_str().unwrap());
        answer(unsafe { pb_open(app.as_ptr(), true) });
        answer(pb_test_os_quiet(true));
        let mut it = SigningInAgain {
            id: String::new(),
            server,
            email: v["account"]["salt"].as_str().unwrap().to_owned(),
            password: v["account"]["password"].as_str().unwrap().to_owned(),
            asks,
            held,
        };
        let signed_in = it.master_password();
        assert_eq!(signed_in["step"], "done", "{signed_in}");
        it.id = signed_in["account"].as_str().unwrap().to_owned();
        let (account, choices) = (c(&it.id), c(choices));
        let set = answer(unsafe { pb_set_preferences(account.as_ptr(), choices.as_ptr()) });
        assert_eq!(set["ok"], true, "{set}");
        it.asks.store(true, Ordering::SeqCst);
        it
    }

    fn master_password(&self) -> Value {
        let (server, mail, typed) = (c(&self.server), c(&self.email), c(&self.password));
        answer(unsafe { pb_sign_in(server.as_ptr(), mail.as_ptr(), typed.as_ptr()) })
    }

    /// The master password, and `meanwhile` while the server has it.
    fn master_password_while(&self, meanwhile: impl FnOnce()) -> Value {
        self.held.store(true, Ordering::SeqCst);
        std::thread::scope(|scope| {
            let signing_in = scope.spawn(|| self.master_password());
            let since = Instant::now();
            while answer(pb_tick())["busy"] != true {
                assert!(since.elapsed() < Duration::from_secs(10));
                std::thread::sleep(Duration::from_millis(10));
            }
            meanwhile();
            self.held.store(false, Ordering::SeqCst);
            signing_in.join().unwrap()
        })
    }

    /// The code, right. Whether it finished the sign-in.
    fn code(&self) -> Value {
        self.asks.store(false, Ordering::SeqCst);
        let typed = c("123456");
        answer(unsafe { pb_finish_sign_in(0, typed.as_ptr(), false) })
    }

    fn state(&self) -> Value {
        state(&c(&self.id))
    }

    /// The account, as the list of them has it.
    fn account(&self) -> Value {
        answer(pb_accounts())["accounts"][0].clone()
    }
}

/// Signing in again over an open vault locks the account until the code is
/// in. The time to lock coming meanwhile, or the app leaving the screen for
/// the code, takes nothing from it: the code still works.
#[test]
fn the_time_to_lock_leaves_a_sign_in_waiting_for_its_code() {
    let _bridge = bridge();
    let it = SigningInAgain::new(
        "code-time",
        json!([]),
        r#"{"lockAfterMinutes":1,"lockOnSleep":true}"#,
    );
    // While the code is asked for.
    let locks = it.account()["locks"].clone();
    let asked = it.master_password();
    assert_eq!(asked["step"], "twoFactor");
    assert!(asked["signingIn"].is_u64(), "{asked}");
    assert_eq!(it.state(), "locked");
    let account = c(&it.id);
    answer(unsafe { pb_test_used_ago(account.as_ptr(), 120) });
    answer(pb_left());
    answer(pb_tick());
    // Also while the core is busy with a slower call.
    answer(pb_test_hold(30_000));
    assert_eq!(answer(pb_left())["busy"], true);
    let ticked = answer(pb_tick());
    assert_eq!(
        (&ticked["open"], &ticked["lockedNow"]),
        (&json!([]), &json!([]))
    );
    answer(pb_test_let_go());
    let now = it.account();
    assert_eq!(now["signingIn"], asked["signingIn"], "{now}");
    assert_eq!(now["signInEnded"], false, "{now}");
    assert_eq!(now["locks"], locks, "{now}");
    let done = it.code();
    assert_eq!(done["step"], "done", "{done}");
    assert_eq!(it.state(), "unlocked");
    // Its time starts again with it.
    assert_eq!(answer(pb_tick())["locked"], false);
    assert_eq!(it.state(), "unlocked");

    // While the server still has the master password.
    it.asks.store(true, Ordering::SeqCst);
    answer(unsafe { pb_test_used_ago(account.as_ptr(), 120) });
    let asked = it.master_password_while(|| {
        assert_eq!(answer(pb_tick())["busy"], true);
    });
    assert_eq!(asked["step"], "twoFactor", "{asked}");
    assert_eq!(it.state(), "locked");
    let done = it.code();
    assert_eq!(done["step"], "done", "{done}");
    answer(pb_test_os_quiet(false));
}

/// The same where the organization locks as the app leaves the screen, which
/// is where the person has to go for the code.
#[test]
fn leaving_for_the_code_while_the_server_has_the_master_password_doesnt_lose_the_sign_in() {
    let _bridge = bridge();
    let it = SigningInAgain::new(
        "code-left",
        json!([{
            "id": "p-lock", "organizationId": "o", "type": 9, "enabled": true,
            "data": { "type": "immediately", "action": "lock" }, "object": "policy",
        }]),
        r#"{"lockAfterMinutes":15,"lockOnSleep":true}"#,
    );
    let id = json!([it.id]);
    let asked = it.master_password_while(|| {
        assert_eq!(answer(pb_left())["busy"], true);
        assert_eq!(answer(pb_tick())["lockedNow"], id);
    });
    assert_eq!(asked["step"], "twoFactor", "{asked}");
    let done = it.code();
    assert_eq!(done["step"], "done", "{done}");
    answer(pb_test_os_quiet(false));
}

/// Lock, and the computer sleeping where the person chose that it locks, end
/// it: the code finishes nothing after them, and the account stays locked.
#[test]
fn lock_and_sleep_end_a_sign_in_waiting_for_its_code() {
    let _bridge = bridge();
    let it = SigningInAgain::new(
        "code-lock",
        json!([]),
        r#"{"lockAfterMinutes":15,"lockOnSleep":true}"#,
    );
    let account = c(&it.id);
    let lock = || answer(unsafe { pb_lock(account.as_ptr()) });
    let sleep = || answer(pb_sleeping());
    let ways: [(&str, &dyn Fn() -> Value); 2] = [("Lock", &lock), ("sleep", &sleep)];
    let mut wrong = vec![];
    for (what, real) in ways {
        for during in [false, true] {
            it.asks.store(true, Ordering::SeqCst);
            let asked = if during {
                it.master_password_while(|| {
                    real();
                })
            } else {
                let asked = it.master_password();
                real();
                asked
            };
            assert_eq!(asked["step"], "twoFactor", "{asked}");
            // What the screens go by: over, by a lock that ends it.
            let now = it.account();
            assert_eq!(now["signingIn"], json!(null), "{what}, {during}: {now}");
            assert_eq!(now["signInEnded"], true, "{what}, {during}: {now}");
            let done = it.code();
            if done["ok"] == true || it.state() != "locked" {
                wrong.push(format!("{what}, while the server has it: {during}"));
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "the code still opened the vault after: {wrong:#?}"
    );
    answer(pb_test_os_quiet(false));
}

/// The computer sleeping ends it as well while the core is busy with another
/// call: as soon as that's done.
#[test]
fn sleep_while_the_core_is_busy_ends_a_sign_in_waiting_for_its_code() {
    let _bridge = bridge();
    let it = SigningInAgain::new(
        "code-busy",
        json!([]),
        r#"{"lockAfterMinutes":15,"lockOnSleep":true}"#,
    );
    assert_eq!(it.master_password()["step"], "twoFactor");
    answer(pb_test_hold(30_000));
    assert_eq!(answer(pb_sleeping())["busy"], true);
    assert_eq!(answer(pb_tick())["lockedNow"], json!([it.id]));
    answer(pb_test_let_go());
    let now = it.account();
    assert_eq!(
        (&now["signingIn"], &now["signInEnded"]),
        (&json!(null), &json!(true))
    );
    assert_eq!(it.code()["ok"], false);
    answer(pb_test_os_quiet(false));
}

/// A sign-in the person leaves is over at once, and never waits for a slower
/// call to say so: while one has the app, the sign-in goes as soon as that's
/// done, and a newer one asked for after it doesn't go with it.
#[test]
fn a_sign_in_left_while_the_app_is_busy_goes_as_soon_as_its_free_and_a_newer_one_stays() {
    let _bridge = bridge();
    let it = SigningInAgain::new(
        "code-left",
        json!([]),
        r#"{"lockAfterMinutes":15,"lockOnSleep":true}"#,
    );
    let left = |now: Value| {
        // Left, not ended by a lock: the lock screen says nothing of it.
        assert_eq!(
            (&now["signingIn"], &now["signInEnded"]),
            (&json!(null), &json!(false)),
            "{now}"
        );
    };
    assert_eq!(it.master_password()["step"], "twoFactor");
    assert_eq!(answer(pb_leave_sign_in())["ok"], true);
    left(it.account());

    it.asks.store(true, Ordering::SeqCst);
    assert_eq!(it.master_password()["step"], "twoFactor");
    answer(pb_test_hold(30_000));
    let since = Instant::now();
    assert_eq!(answer(pb_leave_sign_in())["ok"], true);
    assert!(since.elapsed() < Duration::from_secs(2), "it didn't wait");
    assert_eq!(answer(pb_test_let_go())["held"], true);
    left(it.account());
    assert_eq!(it.code()["ok"], false);

    it.asks.store(true, Ordering::SeqCst);
    assert_eq!(it.master_password()["step"], "twoFactor");
    answer(pb_test_hold(30_000));
    answer(pb_leave_sign_in());
    let newer = std::thread::scope(|scope| {
        let signing_in = scope.spawn(|| it.master_password());
        std::thread::sleep(Duration::from_millis(500));
        assert_eq!(answer(pb_test_let_go())["held"], true);
        signing_in.join().unwrap()
    });
    assert_eq!(newer["step"], "twoFactor", "{newer}");
    assert_eq!(it.account()["signingIn"], newer["signingIn"]);
    assert_eq!(it.code()["step"], "done");
    answer(pb_test_os_quiet(false));
}

/// A sign-in asked for before the vault was to lock, which only gets its turn
/// after it: the time to lock leaves it waiting for its code, and the computer
/// sleeping ends it.
#[test]
fn a_sign_in_still_waiting_its_turn_goes_on_after_the_time_to_lock_and_not_after_sleep() {
    let _bridge = bridge();
    let it = SigningInAgain::new(
        "code-turn",
        json!([]),
        r#"{"lockAfterMinutes":1,"lockOnSleep":true}"#,
    );
    let account = c(&it.id);
    for sleeps in [false, true] {
        it.asks.store(true, Ordering::SeqCst);
        if !sleeps {
            answer(unsafe { pb_test_used_ago(account.as_ptr(), 120) });
        }
        answer(pb_test_hold(30_000));
        let asked = std::thread::scope(|scope| {
            let signing_in = scope.spawn(|| it.master_password());
            // It's asked for by now, and the core is still held.
            std::thread::sleep(Duration::from_millis(500));
            if sleeps {
                assert_eq!(answer(pb_sleeping())["busy"], true);
            }
            assert_eq!(answer(pb_tick())["lockedNow"], json!([it.id]));
            assert_eq!(answer(pb_test_let_go())["held"], true);
            signing_in.join().unwrap()
        });
        assert_eq!(asked["step"], "twoFactor", "{asked}");
        let now = it.account();
        assert_eq!(now["signingIn"].is_null(), sleeps, "{now}");
        assert_eq!(now["signInEnded"], sleeps, "{now}");
        assert_eq!(it.code()["ok"], !sleeps);
        assert_eq!(it.state(), if sleeps { "locked" } else { "unlocked" });
    }
    answer(pb_test_os_quiet(false));
}

/// The server takes a change of the master password, and the connection drops
/// before its answer, or a proxy answers in its place: the bridge says nobody
/// can tell, and the change was sent once. A request that's sent again by
/// itself one day would need more than its last answer to say so.
#[test]
fn a_change_whose_answer_is_lost_was_sent_once_and_says_nobody_can_tell() {
    let _bridge = bridge();
    let v = core_vectors();
    let account = v["account"]["pbkdf2"].clone();
    let (url, log) =
        stand_in::stand_in_answering(vec![], &[], move |method, path| match (method, path) {
            ("POST", "/identity/accounts/prelogin") => Some((200, account["prelogin"].clone())),
            ("POST", TOKEN) => Some((
                200,
                json!({
                    "access_token": "a.b.c", "expires_in": 3600, "refresh_token": "next",
                    "token_type": "Bearer", "Key": account["protectedUserKey"],
                }),
            )),
            ("POST", CHANGE) => Some((200, Value::Null)),
            _ => None,
        });
    let proxy = LosingProxy::to(&url);
    let email = v["account"]["salt"].as_str().unwrap();
    let password = v["account"]["password"].as_str().unwrap();
    for (n, lose) in [Lose::Answer, Lose::AnswerAs502, Lose::Request]
        .into_iter()
        .enumerate()
    {
        let dir = folder("lost-answer");
        let (app, server) = (c(dir.to_str().unwrap()), c(&proxy.url));
        let (mail, typed, new) = (
            c(email),
            c(password),
            c("Seven mallards fly west past 25 yellow boats!"),
        );
        // Nobody asks about leaked passwords from here.
        let nowhere = c("http://127.0.0.1:9/range/");
        let sent = || {
            let log = log.lock().unwrap();
            log.iter()
                .filter(|(asked, _)| asked.contains(CHANGE))
                .count()
        };
        unsafe {
            answer(pb_open(app.as_ptr(), true));
            answer(pb_test_pwned_passwords(nowhere.as_ptr()));
            let signed_in = answer(pb_sign_in(server.as_ptr(), mail.as_ptr(), typed.as_ptr()));
            assert_eq!(signed_in["step"], "done", "{signed_in}");
            let id = c(signed_in["account"].as_str().unwrap());
            let before = sent();
            proxy.lose(CHANGE, lose);
            let failed = answer(pb_change_master_password(
                id.as_ptr(),
                typed.as_ptr(),
                new.as_ptr(),
            ));
            assert_eq!(failed["ok"], false, "{lose:?}: {failed}");
            assert_eq!(failed["changed"], "unsure", "{lose:?}: {failed}");
            assert!(proxy.lost_all());
            assert_eq!(sent() - before, usize::from(n < 2), "{lose:?}");
            assert_eq!(state(&id), "unlocked");
        }
    }
}

/// A secret copied before a slower call leaves the clipboard on time, however
/// long that call has the app. Uses the real clipboard, so it runs only where
/// PB_TEST_CLIPBOARD is set (clipboard.rs).
#[cfg(not(any(target_os = "android", target_os = "ios")))]
#[test]
fn a_copied_secret_leaves_the_clipboard_on_time_while_the_app_is_busy() {
    if std::env::var_os("PB_TEST_CLIPBOARD").is_none() {
        eprintln!("PB_TEST_CLIPBOARD isn't set; skipping the clipboard test.");
        return;
    }
    let _bridge = bridge();
    let mut clipboard = arboard::Clipboard::new().unwrap();
    let mut read = || clipboard.get_text().unwrap_or_default();
    let secret = "not-a-real-password-12";
    passbundle_core::clipboard::copy_secret(secret, Duration::from_secs(2)).unwrap();
    answer(pb_test_hold(30_000));
    assert_eq!(read(), secret);
    std::thread::sleep(Duration::from_secs(4));
    assert_eq!(read(), "", "cleared after the delay");
    assert_eq!(
        answer(pb_test_let_go())["held"],
        true,
        "it waited for the app"
    );
}

/// What the app's tests of a slow connection stand on: the core is held until
/// the test lets go, a call that waits for it finds the hold over, and a hold
/// nobody lets go of doesn't last.
#[test]
fn the_core_is_held_until_a_test_lets_go_and_what_waited_for_it_finds_the_hold_over() {
    let _bridge = bridge();
    let most = 30_000;
    let let_go = || answer(pb_test_let_go())["held"].clone();
    let held = || answer(pb_test_held())["held"].clone();
    assert_eq!(held(), false);
    assert_eq!(let_go(), false);

    // What doesn't wait answers while the core is still held.
    answer(pb_test_hold(most));
    assert_eq!(answer(pb_accounts_now())["busy"], true);
    assert_eq!(held(), true);
    // Another hold ends the one before it, instead of waiting for it.
    answer(pb_test_hold(most));
    assert_eq!(held(), true);
    assert_eq!(let_go(), true);
    assert_eq!(held(), false);
    assert_ne!(answer(pb_accounts_now())["busy"], true);

    // What waits for it only answers once the hold has ended by itself, and
    // both ways of asking say so.
    answer(pb_test_hold(50));
    answer(pb_accounts());
    assert_eq!(held(), false);
    assert_eq!(let_go(), false);
}

#[test]
fn what_a_tap_reads_only_if_the_app_is_free_answers_busy_at_once_and_says_so() {
    let _bridge = bridge();
    let (id, _) = signed_in("if-free", Arc::new(AtomicU64::new(0)));
    let account = c(&id);
    unsafe {
        // Free: read as usual, and nothing found the app busy.
        assert_eq!(answer(pb_if_free(true))["busy"], false);
        let read = answer(pb_preferences(account.as_ptr()));
        assert!(read.get("busy").is_none(), "{read}");
        assert_eq!(answer(pb_if_free(false))["busy"], false);

        // Busy: busy at once, without waiting, and every call after it too,
        // so what the screens read together is all dropped.
        answer(pb_test_busy(1500));
        answer(pb_if_free(true));
        let asked = Instant::now();
        assert_eq!(answer(pb_preferences(account.as_ptr()))["busy"], true);
        assert!(
            asked.elapsed() < Duration::from_millis(300),
            "{:?}",
            asked.elapsed()
        );
        std::thread::sleep(Duration::from_millis(1700));
        assert_eq!(answer(pb_lock_policy(account.as_ptr()))["busy"], true);
        assert_eq!(answer(pb_if_free(false))["busy"], true);

        // Without it, calls wait for the app as before.
        let read = answer(pb_preferences(account.as_ptr()));
        assert!(read.get("busy").is_none(), "{read}");
    }
}

/// The sample's one item an organization shared, and one of the person's own.
const SHARED: &str = "4e5f6071-8293-4a41-bcd2-e3f405162738";
const OWN: &str = stand_in::MAIL;

/// What the server answers a refresh with: a new token, a status and body,
/// or nothing (the connection drops).
#[derive(Clone, Debug)]
enum Refresh {
    Token,
    Says(u16, Value),
    Nothing,
}

/// An account signed in to a stand-in for its server, unlocked again, so its
/// session needs a refresh before it asks the server anything.
struct NeedsRefresh {
    id: String,
    password: String,
    dir: PathBuf,
    proxy: LosingProxy,
    says: Arc<Mutex<Refresh>>,
    /// A refresh is held until this is false.
    held: Arc<AtomicBool>,
    asked: stand_in::Asked,
}

const TOKEN: &str = "/identity/connect/token";
const CHANGE: &str = "/api/accounts/password";

impl NeedsRefresh {
    fn new(name: &str) -> NeedsRefresh {
        let v = core_vectors();
        let email = v["account"]["salt"].as_str().unwrap().to_owned();
        let password = v["account"]["password"].as_str().unwrap().to_owned();
        let account = v["account"]["pbkdf2"].clone();
        let says = Arc::new(Mutex::new(Refresh::Token));
        let held = Arc::new(AtomicBool::new(false));
        let (now, holds) = (says.clone(), held.clone());
        let (url, asked) =
            stand_in::stand_in_answering(vec![], &[], move |method, path| match (method, path) {
                ("POST", "/identity/accounts/prelogin") => Some((200, account["prelogin"].clone())),
                ("POST", TOKEN) => {
                    while holds.load(Ordering::SeqCst) {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    Some(match now.lock().unwrap().clone() {
                        Refresh::Says(status, body) => (status, body),
                        _ => (
                            200,
                            json!({
                                "access_token": "a.b.c", "expires_in": 3600,
                                "refresh_token": "next", "token_type": "Bearer",
                                "Key": account["protectedUserKey"],
                            }),
                        ),
                    })
                }
                _ => None,
            });
        let proxy = LosingProxy::to(&url);
        let dir = folder(name);
        let app = c(dir.to_str().unwrap());
        let id = unsafe {
            answer(pb_open(app.as_ptr(), true));
            let (server, mail, typed) = (c(&proxy.url), c(&email), c(&password));
            let signed_in = answer(pb_sign_in(server.as_ptr(), mail.as_ptr(), typed.as_ptr()));
            assert_eq!(signed_in["step"], "done", "{signed_in}");
            signed_in["account"].as_str().unwrap().to_owned()
        };
        let it = NeedsRefresh {
            id,
            password,
            dir,
            proxy,
            says,
            held,
            asked,
        };
        it.unlocked_again();
        // Whatever the screen of the computer running this does.
        let (account, awake) = (
            c(&it.id),
            c(r#"{"lockAfterMinutes":15,"lockOnSleep":false}"#),
        );
        let set = answer(unsafe { pb_set_preferences(account.as_ptr(), awake.as_ptr()) });
        assert_eq!(set["ok"], true, "{set}");
        assert!(it.kept().contains(SHARED));
        it
    }

    fn unlocked_again(&self) {
        let (account, typed) = (c(&self.id), c(&self.password));
        let unlocked = unsafe {
            answer(pb_lock(account.as_ptr()));
            answer(pb_unlock(account.as_ptr(), typed.as_ptr()))
        };
        assert_eq!(unlocked["ok"], true, "{unlocked}");
    }

    fn answers(&self, refresh: &Refresh) {
        *self.says.lock().unwrap() = refresh.clone();
        if matches!(refresh, Refresh::Nothing) {
            self.proxy.lose(TOKEN, Lose::Answer);
        }
    }

    fn refreshes(&self) -> usize {
        let asked = self.asked.lock().unwrap();
        asked.iter().filter(|(a, _)| a.ends_with(TOKEN)).count()
    }

    /// The vault as this device keeps it, read without the core.
    fn kept(&self) -> String {
        fn all(dir: &std::path::Path, found: &mut String) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    all(&path, found);
                } else if path.file_name().is_some_and(|name| name == "sync.json") {
                    found.push_str(&std::fs::read_to_string(path).unwrap());
                }
            }
        }
        let mut found = String::new();
        all(&self.dir, &mut found);
        assert!(found.contains(OWN), "no vault kept in {:?}", self.dir);
        found
    }

    fn reads(&self, id: &str) -> bool {
        let (account, item) = (c(&self.id), c(id));
        answer(unsafe { pb_item(account.as_ptr(), item.as_ptr()) }).is_object()
    }

    /// Everything is as it was, and a server that works is all it takes.
    fn as_it_was(&self, why: &str) {
        assert!(self.kept().contains(SHARED), "{why}");
        assert!(self.reads(SHARED) && self.reads(OWN), "{why}");
        self.answers(&Refresh::Token);
        let account = c(&self.id);
        let synced = answer(unsafe { pb_sync(account.as_ptr()) });
        assert_eq!(synced["ok"], true, "{why}: {synced}");
        assert!(self.reads(SHARED) && self.reads(OWN), "{why}");
        self.unlocked_again();
    }
}

/// The server's own word that the session is over.
fn over() -> Refresh {
    Refresh::Says(400, json!({ "error": "invalid_grant" }))
}

/// Every other answer to a refresh, none at all included: an outage, too
/// many tries, or something in between that isn't the server.
fn not_over() -> Vec<Refresh> {
    let grant = json!({ "error": "invalid_grant" });
    let page = Value::from("<html>Sign in to the hotel's Wi-Fi</html>");
    vec![
        Refresh::Nothing,
        Refresh::Says(400, json!({ "error": "invalid_client" })),
        Refresh::Says(400, json!({ "message": "Bad request" })),
        Refresh::Says(400, page.clone()),
        Refresh::Says(401, grant.clone()),
        Refresh::Says(423, json!({ "message": "Locked" })),
        Refresh::Says(423, grant.clone()),
        Refresh::Says(429, json!({ "error": "too_many_requests" })),
        Refresh::Says(429, grant.clone()),
        Refresh::Says(500, json!({})),
        Refresh::Says(502, page),
        Refresh::Says(503, grant),
        Refresh::Says(504, json!({})),
    ]
}

type Call = unsafe extern "C" fn(*const c_char) -> *mut c_char;

/// The calls that refresh a session on their own, the app held (a sync) or
/// let go (the ones asked on a timer, and a phone's push), and whether the
/// app is locked as they're made.
const CALLS: [(&str, Call, bool); 6] = [
    ("sync", pb_sync, false),
    ("sign-in requests", pb_sign_in_requests, false),
    ("getting back in", pb_recovery_waiting, false),
    ("getting back in, locked", pb_recovery_waiting, true),
    ("push", pb_push_settings, false),
    ("push, locked", pb_waiting_sign_ins, true),
];

#[test]
fn whichever_call_hears_the_session_is_over_whats_shared_is_gone_before_it_answers() {
    let _bridge = bridge();
    for (what, call, locked) in CALLS {
        let it = NeedsRefresh::new("over");
        let account = c(&it.id);
        if locked {
            answer(unsafe { pb_lock(account.as_ptr()) });
        }
        it.answers(&over());
        let said = answer(unsafe { call(account.as_ptr()) });
        // Read before anything else asks the core: PassBundle may stop here,
        // as a phone's push with the app closed does.
        let kept = it.kept();
        assert!(!kept.contains(SHARED), "{what}: {said}");
        assert_eq!(said["signedOut"], true, "{what}: {said}");
        if locked {
            let typed = c(&it.password);
            answer(unsafe { pb_unlock(account.as_ptr(), typed.as_ptr()) });
        }
        assert!(!it.reads(SHARED) && it.reads(OWN), "{what}");
    }
}

#[test]
fn any_other_answer_to_a_refresh_or_none_leaves_the_session_and_whats_shared() {
    let _bridge = bridge();
    let it = NeedsRefresh::new("not-over");
    let account = c(&it.id);
    for (what, call, locked) in CALLS {
        if locked {
            answer(unsafe { pb_lock(account.as_ptr()) });
        }
        // None of these refreshes it, so each call after needs one again.
        for refresh in not_over() {
            let why = format!("{what}, {refresh:?}");
            it.answers(&refresh);
            let before = it.refreshes();
            let said = answer(unsafe { call(account.as_ptr()) });
            assert_eq!(it.refreshes(), before + 1, "{why}");
            assert!(it.proxy.lost_all(), "{why}");
            assert_ne!(said["ok"], true, "{why}: {said}");
            assert_ne!(said["signedOut"], true, "{why}: {said}");
            assert!(it.kept().contains(SHARED), "{why}");
            assert!(locked || it.reads(SHARED), "{why}");
        }
        if locked {
            it.unlocked_again();
        }
        it.as_it_was(what);
    }
}

/// The sign-in requests and a sync, both of which need the session
/// refreshed: the requests ask first, with the app let go, and the sync has
/// the app and waits for the same refresh as the server answers it. Answers
/// both, what this device kept as the first of them answered, and how many
/// refreshes were sent.
fn while_a_sync_waits(it: &NeedsRefresh, refresh: &Refresh) -> (Value, Value, usize) {
    it.held.store(true, Ordering::SeqCst);
    it.answers(refresh);
    let before = it.refreshes();
    let calls = |call: Call| {
        let id = it.id.clone();
        std::thread::spawn(move || answer(unsafe { call(c(&id).as_ptr()) }))
    };
    let asking = calls(pb_sign_in_requests);
    let since = Instant::now();
    while it.refreshes() == before {
        assert!(since.elapsed() < Duration::from_secs(10));
        std::thread::sleep(Duration::from_millis(10));
    }
    let syncing = calls(pb_sync);
    while answer(pb_tick())["busy"] != true {
        assert!(since.elapsed() < Duration::from_secs(10));
        std::thread::sleep(Duration::from_millis(10));
    }
    std::thread::sleep(Duration::from_millis(100));
    it.held.store(false, Ordering::SeqCst);
    let (asked, synced) = (asking.join().unwrap(), syncing.join().unwrap());
    (asked, synced, it.refreshes() - before)
}

#[test]
fn a_session_thats_over_as_a_sync_waits_for_the_same_refresh_is_over_once_for_both() {
    let _bridge = bridge();
    let it = NeedsRefresh::new("over-sync");
    let (asked, synced, refreshes) = while_a_sync_waits(&it, &over());
    assert_eq!(refreshes, 1);
    assert!(!it.kept().contains(SHARED));
    assert_eq!(synced["signedOut"], true, "{synced}");
    assert_eq!(asked["signedOut"], true, "{asked}");
    assert!(!it.reads(SHARED) && it.reads(OWN));
    // Signed in again, nothing late from before takes it away.
    it.answers(&Refresh::Token);
    let v = core_vectors();
    let (server, mail, typed) = (
        c(&it.proxy.url),
        c(v["account"]["salt"].as_str().unwrap()),
        c(&it.password),
    );
    let signed_in = answer(unsafe { pb_sign_in(server.as_ptr(), mail.as_ptr(), typed.as_ptr()) });
    assert_eq!(signed_in["step"], "done", "{signed_in}");
    assert!(it.reads(SHARED) && it.reads(OWN));
}

#[test]
fn any_other_answer_as_a_sync_waits_for_the_same_refresh_leaves_everything() {
    let _bridge = bridge();
    let it = NeedsRefresh::new("not-over-sync");
    for refresh in not_over() {
        let why = format!("{refresh:?}");
        let (asked, synced, refreshes) = while_a_sync_waits(&it, &refresh);
        assert_eq!(refreshes, 1, "{why}");
        for said in [&asked, &synced] {
            assert_ne!(said["ok"], true, "{why}: {said}");
            assert_ne!(said["signedOut"], true, "{why}: {said}");
        }
        assert!(it.kept().contains(SHARED), "{why}");
        assert!(it.reads(SHARED), "{why}");
    }
    it.as_it_was("after all of them");
    // And one that gets through brings both what they asked for.
    let (asked, synced, refreshes) = while_a_sync_waits(&it, &Refresh::Token);
    assert_eq!(refreshes, 1);
    assert_eq!(asked["ok"], true, "{asked}");
    assert_eq!(synced["ok"], true, "{synced}");
    assert!(it.reads(SHARED) && it.reads(OWN));
}

/// What the phones are told of a new passkey's new login
/// (`pb_passkey_logins`), before they ask to save it: where an organization
/// keeps items out of Personal it goes in a shared folder, which is named,
/// since others can use it there.
#[test]
fn the_phones_are_told_the_shared_folder_a_passkeys_new_login_goes_in() {
    let _bridge = bridge();
    let request = c(&json!({
        "rpId": "new.example.test", "userHandle": "dXNlcg", "exclude": [],
    })
    .to_string());
    for (name, role, folder) in [("bound", 2, json!("IT")), ("owner", 0, Value::Null)] {
        let (account, _) = signed_in_to(name, Arc::default(), |sync| {
            let organization = &mut sync["profile"]["organizations"][0];
            organization["type"] = role.into();
            let id = organization["id"].clone();
            sync["policies"] = json!([{ "organizationId": id, "type": 5, "enabled": true }]);
        });
        let said = answer(unsafe { pb_passkey_logins(request.as_ptr()) });
        let there = &said["accounts"][0];
        assert_eq!(there["id"], account, "{name}: {said}");
        assert_eq!(there["newLogin"], true, "{name}: {said}");
        assert_eq!(there["newLoginFolder"], folder, "{name}: {said}");
    }
}
