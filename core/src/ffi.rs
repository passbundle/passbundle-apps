//! The app's bridge: plain C functions for Flutter's dart:ffi, around the
//! accounts signed in on this device (accounts.rs), each an `App`. No key
//! crosses it, and a secret crosses only when the person reveals it or edits
//! it (docs/core.md, "Memory" and "The bridge to the app"). Strings in and
//! out are UTF-8 JSON; free every returned string with `pb_free`. Calls that
//! take a while (signing in, unlocking, syncing, saving) are made from a
//! background isolate; the app doesn't read while one is running.
//!
//! Every call about an account takes the account's id on this device first
//! (`account`): the one the screens showed when they made the call, so a
//! call can't land on another account the screens switched to meanwhile.
//! "" is the account being signed in to; an id that isn't here sees an app
//! with nothing in it (`App::nobody`). DESIGN.md in the meta repo, "Several
//! accounts in the apps".
//!
//! A local vault's id (local/, DESIGN.md in the meta repo, "A local vault in
//! the core (piece 4)", "The bridge") is taken by every call about a vault
//! (`with_vault`, which hands the call a `Target`), and refused by an
//! account's (`with_app`), never falling through to `App::nobody`. Its life
//! has calls of its own (`pb_local_*`), which take its master password as
//! bytes and a length, never as text, and so do its backups' (piece 5).
//!
//! A panic never crosses into Dart or Swift: each call catches it and
//! answers `STOPPED` (`caught` and the helpers around it). One that got
//! past them would stop the app at the function's edge, as Rust does for
//! `extern "C"` since 1.81, and never unwind into code that can't.
//! tests/bridge.rs checks each function here for both this and its null
//! pointers.

use std::ffi::{c_char, CStr, CString};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, TryLockError};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::accounts::Accounts;
use crate::agent::Status;
use crate::app::{App, Prepared, State, Step, Took};
use crate::autolock::{self, Preferences, Reason};
use crate::error::Error;
use crate::expiration;
use crate::generator;
use crate::local::{LocalError, LocalVault, RestoreError};
use crate::opened::Opened;
use crate::secrets::{MemorySecretStore, OsSecretStore, SecretStore};
use crate::store::Store;
use crate::templates;
use crate::totp::Totp;
use crate::vault::{
    Card, Field, Identity, Item, ItemDraft, ItemKind, Vault, EXPIRES_FIELD, SECRET_DETAILS,
};

static APP: Mutex<Option<Accounts>> = Mutex::new(None);
/// The OS said the computer is going to sleep while a slow call had the app:
/// the app hears it as soon as that call is done.
static SLEEP_NOTICE: AtomicBool = AtomicBool::new(false);
/// The same for the app leaving the screen (a phone's "Immediately").
static LEFT_NOTICE: AtomicBool = AtomicBool::new(false);

/// What was asked of an account while the app was busy with a slower call:
/// applied, in order, as soon as that call is done and before anything else
/// can read the account (`notices`).
enum Asked {
    /// The person used the app then (`pb_used`).
    Used { id: String, wall: SystemTime },
    /// The person locked it (`pb_lock`).
    Lock(String),
    /// It was to lock then, and why (`pb_tick`): it does, or signs out where
    /// its policy says so.
    TimeUp(String, Reason),
    /// The person left the sign-in that waits (`pb_leave_sign_in`).
    LeaveSignIn,
}

/// What was asked, each with when.
static ASKED: Mutex<Vec<(Instant, Asked)>> = Mutex::new(Vec::new());

/// When each call now waiting for the accounts was asked for (`relock`).
static WAITING: Mutex<Vec<Instant>> = Mutex::new(Vec::new());

/// Each account the person locked, or whose time was up, while the app was
/// busy, with when: a call asked for before then that opens it again (an
/// unlock waiting its turn) has it locked again as that call ends
/// (`relock`). And whether it was only because its time was up.
static LOCKED_AT: Mutex<Vec<(String, Instant, bool)>> = Mutex::new(Vec::new());

/// One call waiting for the accounts, from when it was asked for until it
/// has them, however it ends.
struct Waiting(Instant);

impl Waiting {
    /// A call asked for now: when, taken with the list held, so a lock asked
    /// for before it is never missed (`relock`).
    fn now() -> Waiting {
        let mut waiting = WAITING
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let asked = Instant::now();
        waiting.push(asked);
        Waiting(asked)
    }
}

impl Drop for Waiting {
    fn drop(&mut self) {
        let mut waiting = WAITING
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(at) = waiting.iter().position(|asked| *asked == self.0) {
            waiting.remove(at);
        }
    }
}

/// The accounts for a call asked for now, once nothing else has them, and
/// when it was asked for.
fn take_accounts() -> (MutexGuard<'static, Option<Accounts>>, Instant) {
    let waiting = Waiting::now();
    #[cfg(feature = "test-hooks")]
    {
        let ms = TEST_WAITS_FIRST.swap(0, Ordering::SeqCst);
        if ms > 0 {
            std::thread::sleep(std::time::Duration::from_millis(ms));
        }
    }
    let guard = APP.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    (guard, waiting.0)
}

/// Each open account's lock watch, and each one's with a sign-in waiting for
/// its code, as the accounts last had it (`notices`): how `pb_tick` decides
/// an account's time while the app is busy.
static WATCHES: Mutex<Vec<(String, crate::autolock::LockWatch)>> = Mutex::new(Vec::new());

fn ask(asked: Asked) {
    ASKED
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .push((Instant::now(), asked));
}

/// Stops watching an account's time: it's been asked to lock.
fn unwatch(id: &str) {
    WATCHES
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .retain(|(watched, _)| watched != id);
}

fn text(ptr: *const c_char) -> String {
    if ptr.is_null() {
        return String::new();
    }
    // SAFETY: the caller passes a NUL-terminated UTF-8 string it owns for the call.
    unsafe { CStr::from_ptr(ptr) }
        .to_string_lossy()
        .into_owned()
}

fn out(mut value: Value) -> *mut c_char {
    let text = value.to_string();
    crate::server::wipe_json(&mut value);
    CString::new(text)
        .map(CString::into_raw)
        .unwrap_or(std::ptr::null_mut())
}

/// A panic in the core, caught at the bridge: nothing the person did, and
/// trying again usually works.
const STOPPED: &str =
    "Something went wrong inside PassBundle. Try again; if it keeps happening, quit PassBundle and open it again.";

/// Runs a call that needs no accounts, turning a panic into an error.
fn caught(call: impl FnOnce() -> Value) -> *mut c_char {
    out(catch_unwind(AssertUnwindSafe(call))
        .unwrap_or_else(|_| json!({ "ok": false, "error": STOPPED })))
}

/// Hands bytes over to Swift, which frees them with `pb_free_secret`: null
/// if there are none, if the call panicked, or if there's nowhere to say how
/// many. `len` gets how many.
///
/// # Safety
/// `len` is null or points to writable memory, for the call.
#[cfg(any(target_os = "ios", target_os = "macos"))]
unsafe fn hand_over<T: AsRef<[u8]> + zeroize::Zeroize>(
    len: *mut usize,
    call: impl FnOnce() -> Option<Zeroizing<T>>,
) -> *mut u8 {
    if len.is_null() {
        return std::ptr::null_mut();
    }
    let Some(value) = catch_unwind(AssertUnwindSafe(call)).ok().flatten() else {
        return std::ptr::null_mut();
    };
    let bytes: Box<[u8]> = (*value).as_ref().into();
    *len = bytes.len();
    Box::into_raw(bytes).cast()
}

/// What Swift does with a key it opened: "" if it worked, else the words to
/// show.
#[cfg(any(target_os = "ios", target_os = "macos"))]
fn words(call: impl FnOnce() -> Result<(), String>) -> *mut c_char {
    let why = match catch_unwind(AssertUnwindSafe(call)) {
        Ok(Ok(())) => String::new(),
        Ok(Err(why)) => why,
        Err(_) => STOPPED.to_owned(),
    };
    CString::new(why).unwrap_or_default().into_raw()
}

/// Runs a call on the accounts, turning a panic into an error instead of
/// unwinding into Dart.
fn with_accounts(call: impl FnOnce(&mut Accounts) -> Value) -> *mut c_char {
    out(accounts_value(call))
}

fn accounts_value(call: impl FnOnce(&mut Accounts) -> Value) -> Value {
    catch_unwind(AssertUnwindSafe(|| {
        if let Some(was_busy) = IF_FREE.get() {
            // `pb_if_free`: the accounts now, or nothing.
            if was_busy {
                return busy_answer();
            }
            let guard = match APP.try_lock() {
                Ok(guard) => guard,
                Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
                Err(TryLockError::WouldBlock) => {
                    IF_FREE.set(Some(true));
                    return busy_answer();
                }
            };
            return on_accounts(guard, Instant::now(), call);
        }
        let (guard, asked) = take_accounts();
        on_accounts(guard, asked, call)
    }))
    .unwrap_or_else(|_| json!({ "ok": false, "error": STOPPED }))
}

fn busy_answer() -> Value {
    json!({ "ok": false, "busy": true })
}

thread_local! {
    /// While the screens read only if the core is free (`pb_if_free`):
    /// whether one of the calls found it busy since.
    static IF_FREE: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
}

/// For what a tap reads on the screens' own thread while a slower call (a
/// sync, say) may have the app: with `on`, the calls this thread makes from
/// now on run only if the accounts are free at once, and answer `{ok:
/// false, busy: true}` instead of waiting, as does every call after one that
/// found them busy; without, calls wait again, and the answer's `busy` says
/// whether one of them found the accounts busy meanwhile, so the screens
/// drop what they read and show it once they're free.
#[no_mangle]
pub extern "C" fn pb_if_free(on: bool) -> *mut c_char {
    caught(|| {
        let was = IF_FREE.replace(on.then_some(false));
        json!({ "busy": was == Some(true) })
    })
}

/// `with_accounts`, for calls that wait on the network or the desktop
/// agent's socket: run on a thread of the core's own. Dart signals the
/// threads that run Dart (its profiler, in debug builds), and a signal
/// arriving in a blocking read or connect ends it with "Interrupted system
/// call".
fn with_accounts_waiting(call: impl FnOnce(&mut Accounts) -> Value + Send) -> *mut c_char {
    out(std::thread::scope(|scope| {
        scope
            .spawn(|| {
                OWN_THREAD.set(true);
                accounts_value(call)
            })
            .join()
            .unwrap_or_else(|_| json!({ "ok": false, "error": STOPPED }))
    }))
}

thread_local! {
    /// This is one of the core's own threads (`with_accounts_waiting`,
    /// `gathered_then`), where a call may wait on the desktop agent; Dart's
    /// threads never do.
    static OWN_THREAD: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// For a call to the desktop agent: `gather` reads what it needs under the
/// accounts' lock, then `talk` asks the agent without it, on a thread of the
/// core's own (as `with_accounts_waiting`). So an agent that's slow, or never
/// answers, can't hold up unlocking with the master password or signing
/// out. `talk` takes the lock again itself for anything it does after.
fn gathered_then<T>(
    gather: impl FnOnce(&mut Accounts) -> std::result::Result<T, Value> + Send,
    talk: impl FnOnce(T) -> Value + Send,
) -> *mut c_char {
    let stopped = || json!({ "ok": false, "error": STOPPED });
    out(std::thread::scope(|scope| {
        scope
            .spawn(|| {
                OWN_THREAD.set(true);
                let gathered = catch_unwind(AssertUnwindSafe(|| {
                    let (guard, asked) = take_accounts();
                    on_accounts(guard, asked, gather)
                }));
                match gathered {
                    Ok(Ok(gathered)) => catch_unwind(AssertUnwindSafe(|| talk(gathered)))
                        .unwrap_or_else(|_| stopped()),
                    Ok(Err(answer)) => answer,
                    Err(_) => stopped(),
                }
            })
            .join()
            .unwrap_or_else(|_| stopped())
    }))
}

/// `with_accounts`, but None instead of waiting while a slow call (a sync,
/// say) has the app.
fn with_accounts_now(call: impl FnOnce(&mut Accounts) -> Value) -> Option<*mut c_char> {
    let guard = match APP.try_lock() {
        Ok(guard) => guard,
        Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
        Err(TryLockError::WouldBlock) => return None,
    };
    Some(out(catch_unwind(AssertUnwindSafe(|| {
        on_accounts(guard, Instant::now(), call)
    }))
    .unwrap_or_else(|_| json!({ "ok": false, "error": STOPPED }))))
}

/// A call on the accounts, asked for at `asked`: what was asked of them
/// while the app was busy is applied before it and after it, and an account
/// locked after it was asked for is locked again as it ends (`relock`).
fn on_accounts<T>(
    mut guard: MutexGuard<'_, Option<Accounts>>,
    asked: Instant,
    call: impl FnOnce(&mut Accounts) -> T,
) -> T {
    let accounts = guard.get_or_insert_with(|| {
        let dir = Store::default_dir();
        Accounts::open(&dir, secrets(&dir))
    });
    notices(accounts);
    let value = call(accounts);
    notices(accounts);
    relock(accounts, asked);
    let removals = accounts.take_agent_removals();
    drop(guard);
    tell_agent_after(removals);
    value
}

/// Turns biometric unlock off in the desktop agent where signing out, by
/// the person or by policy, or a local vault's change left it for later
/// (`Accounts::take_agent_removals`), once the accounts are let go: a slow
/// or silent agent never holds up anything else. On a thread of the core's
/// own it's done before the call answers, as it was before; from one of
/// Dart's (a tick's policy sign-out, say), on a thread of its own, so the
/// screens never wait on the agent.
fn tell_agent_after(removals: Vec<crate::agent::Target>) {
    if removals.is_empty() {
        return;
    }
    if OWN_THREAD.get() {
        crate::agent::remove_all(removals);
    } else {
        std::thread::spawn(move || crate::agent::remove_all(removals));
    }
}

/// Why an account's call refuses a local vault's id (`on_account`).
#[derive(Clone, Copy)]
enum NotLocal {
    /// It needs an account: a server, a session, or the account's keys.
    Account,
    /// It takes the master password as text; a local vault's own calls
    /// take it as bytes and a length (`pb_local_*`).
    PasswordAsText,
    /// A later piece brings it to local vaults.
    NotYet,
}

impl NotLocal {
    fn words(self) -> &'static str {
        match self {
            NotLocal::Account => "A vault on this device doesn't do that: it has no account.",
            NotLocal::PasswordAsText => {
                "A vault on this device takes its master password through its own calls, as bytes."
            }
            NotLocal::NotYet => "PassBundle can't do that with a vault on this device yet.",
        }
    }

    /// The refusal: nothing was done, and nothing was sent.
    fn refused(self) -> Value {
        json!({ "ok": false, "error": self.words(), "local": true })
    }
}

/// One account's app: the one named, or for "" the one being signed in
/// to. An account that isn't here sees an app for no account, with nothing
/// in it, that keeps nothing. A local vault's id is refused (`why`), and the
/// call isn't made.
fn on_account(
    accounts: &mut Accounts,
    account: &str,
    why: NotLocal,
    call: impl FnOnce(&mut App) -> Value,
) -> Value {
    if accounts.is_local(account) {
        return why.refused();
    }
    match accounts.app(account) {
        Some(app) => call(app),
        None => call(&mut App::nobody()),
    }
}

/// Runs a call on one account's app (`on_account`).
fn with_app(account: &str, call: impl FnOnce(&mut App) -> Value) -> *mut c_char {
    with_app_or(account, NotLocal::Account, call)
}

/// `with_app`, refusing a local vault's id with `why`.
fn with_app_or(account: &str, why: NotLocal, call: impl FnOnce(&mut App) -> Value) -> *mut c_char {
    with_accounts(|accounts| on_account(accounts, account, why, call))
}

fn app_value(account: &str, call: impl FnOnce(&mut App) -> Value) -> Value {
    app_value_or(account, NotLocal::Account, call)
}

fn app_value_or(account: &str, why: NotLocal, call: impl FnOnce(&mut App) -> Value) -> Value {
    accounts_value(|accounts| on_account(accounts, account, why, call))
}

/// `with_app`, on a thread of the core's own (`with_accounts_waiting`).
fn with_app_waiting(account: &str, call: impl FnOnce(&mut App) -> Value + Send) -> *mut c_char {
    with_app_waiting_or(account, NotLocal::Account, call)
}

fn with_app_waiting_or(
    account: &str,
    why: NotLocal,
    call: impl FnOnce(&mut App) -> Value + Send,
) -> *mut c_char {
    with_accounts_waiting(|accounts| on_account(accounts, account, why, call))
}

/// Whether `id` is a local vault's here.
fn is_local(id: &str) -> bool {
    accounts_value(|accounts| json!(accounts.is_local(id))) == json!(true)
}

/// What a call about a vault is made on: an account's app, or a local
/// vault (DESIGN.md in the meta repo, "A local vault in the core (piece
/// 4)", "The bridge").
enum Target<'a> {
    Account(&'a mut App),
    Local(&'a mut LocalVault),
}

impl Target<'_> {
    /// Its items and folders, while it's unlocked.
    fn vault(&self) -> Option<&Vault> {
        match self {
            Target::Account(app) => app.vault(),
            Target::Local(vault) => vault.vault(),
        }
    }

    /// Whether an item's secrets may leave the core now.
    fn may_use(&self, item: &Item) -> bool {
        match self {
            Target::Account(app) => app.may_use(item),
            Target::Local(vault) => vault.may_use(item),
        }
    }

    /// Which giving of the master password is current.
    fn grant(&self) -> u64 {
        match self {
            Target::Account(app) => app.grant(),
            Target::Local(vault) => vault.grant(),
        }
    }

    /// An attachment that's on its way or to be deleted on the server: a
    /// local vault has none (attachments are piece 12).
    fn hides_attachment(&self, attachment_id: &str) -> bool {
        match self {
            Target::Account(app) => app.hides_attachment(attachment_id),
            Target::Local(_) => false,
        }
    }

    fn is_local(&self) -> bool {
        matches!(self, Target::Local(_))
    }
}

/// A vault's call: an account's app (as `on_account`, with `App::nobody`
/// for an id that isn't here), or a local vault.
fn on_vault(accounts: &mut Accounts, id: &str, call: impl FnOnce(Target) -> Value) -> Value {
    if let Some(vault) = accounts.local(id) {
        return call(Target::Local(vault));
    }
    match accounts.app(id) {
        Some(app) => call(Target::Account(app)),
        None => call(Target::Account(&mut App::nobody())),
    }
}

/// Runs a call about a vault (`on_vault`).
fn with_vault(id: &str, call: impl FnOnce(Target) -> Value) -> *mut c_char {
    with_accounts(|accounts| on_vault(accounts, id, call))
}

fn vault_value(id: &str, call: impl FnOnce(Target) -> Value) -> Value {
    accounts_value(|accounts| on_vault(accounts, id, call))
}

/// `with_vault`, on a thread of the core's own (`with_accounts_waiting`).
fn with_vault_waiting(id: &str, call: impl FnOnce(Target) -> Value + Send) -> *mut c_char {
    with_accounts_waiting(|accounts| on_vault(accounts, id, call))
}

/// What the screens are told when something wasn't done to a local vault:
/// its words, with `local: true`, and what they need to say more: wrong
/// tries in a row (`tries`, and `unknownCharacter`), a vault locked by a new
/// master password elsewhere (`locked`), an item or folder another window
/// changed (`changed`), a save the disk didn't confirm (`notConfirmed`), a
/// file that isn't whole (`notWhole`, with `previous` when an earlier copy
/// can be opened instead, and `previousAt`, that copy's date in
/// milliseconds since 1970, for `pb_local_use_previous`), and local vaults
/// not allowed here (`off`, why not, as `pb_local_allowed` says it).
fn local_failed(error: LocalError) -> Value {
    let mut answer = json!({ "ok": false, "error": error.to_string(), "local": true });
    match error {
        LocalError::WrongPassword {
            unknown_character,
            tries,
        } => {
            answer["tries"] = json!(tries);
            answer["unknownCharacter"] = json!(unknown_character);
        }
        LocalError::Locked | LocalError::NewPassword => answer["locked"] = json!(true),
        LocalError::Changed { id, folder } => {
            answer["changed"] = json!({ "id": id, "folder": folder });
        }
        LocalError::NotConfirmed { new_password } => {
            answer["notConfirmed"] = json!(true);
            answer["newPassword"] = json!(new_password);
        }
        LocalError::NotWhole { previous, .. } => {
            answer["notWhole"] = json!(true);
            answer["previous"] = json!(previous.is_some());
            answer["previousAt"] = json!(previous.map(|copy| millis(copy.date)));
        }
        LocalError::Restore(RestoreError::WrongPassword {
            unknown_character,
            tries,
        }) => {
            answer["tries"] = json!(tries);
            answer["unknownCharacter"] = json!(unknown_character);
        }
        LocalError::Off { why, .. } => answer["off"] = json!(why.why()),
        LocalError::UseMasterPassword { .. } => answer["useMasterPassword"] = json!(true),
        _ => {}
    }
    answer
}

fn local_done(result: Result<(), LocalError>) -> Value {
    match result {
        Ok(()) => json!({ "ok": true }),
        Err(e) => local_failed(e),
    }
}

/// A password (or a key) given as bytes and a length, wiped when it's
/// dropped: never cut at a zero byte or changed where it isn't UTF-8 (`text`
/// would do both). Null, or a length of 0, is nothing.
///
/// # Safety
/// `bytes` is null, or points to `len` readable bytes, for the call.
unsafe fn password_bytes(bytes: *const u8, len: usize) -> Zeroizing<Vec<u8>> {
    if bytes.is_null() || len == 0 {
        return Zeroizing::new(Vec::new());
    }
    Zeroizing::new(std::slice::from_raw_parts(bytes, len).to_vec())
}

/// An attachment: the account's app says where its file is (checking the
/// item may be used), then the download, opening it, and `then` happen
/// without the app, so a long download doesn't hold up its other calls
/// (locking, the screens' reads). On a thread of the core's own, as
/// `with_app_waiting`.
fn attachment_then(
    account: &str,
    id: &str,
    attachment_id: &str,
    then: impl FnOnce(crate::app::AttachmentFile) -> Value + Send,
) -> Value {
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                let mut to_fetch = None;
                // A local vault's attachments are piece 12's.
                let asked = app_value_or(account, NotLocal::NotYet, |app| {
                    match app.attachment_to_fetch(id, attachment_id) {
                        Ok(file) => {
                            to_fetch = Some(file);
                            json!({ "ok": true })
                        }
                        Err(e) => failed(e),
                    }
                });
                match to_fetch {
                    Some(file) => catch_unwind(AssertUnwindSafe(|| then(file)))
                        .unwrap_or_else(|_| json!({ "ok": false, "error": STOPPED })),
                    None => asked,
                }
            })
            .join()
            .unwrap_or_else(|_| json!({ "ok": false, "error": STOPPED }))
    })
}

/// What the OS said while a slow call had the app, and what a server said
/// about a session's end: for every account.
fn notices(accounts: &mut Accounts) {
    accounts.settle_sessions();
    if SLEEP_NOTICE.swap(false, Ordering::SeqCst) {
        accounts.sleeping();
    }
    if LEFT_NOTICE.swap(false, Ordering::SeqCst) {
        accounts.left();
    }
    // What was asked while the app was busy, in the order asked, before
    // anything reads the accounts.
    let asked = {
        let mut asked = ASKED
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        std::mem::take(&mut *asked)
    };
    for (at, asked) in asked {
        match asked {
            Asked::Used { id, wall } => accounts.used_at(&id, at, wall),
            Asked::Lock(id) => {
                accounts.lock(&id);
                locked_at(id, at, false);
            }
            Asked::TimeUp(id, why) => {
                accounts.time_up(&id, why);
                locked_at(id, at, !why.away());
            }
            Asked::LeaveSignIn => accounts.cancel_sign_in(),
        }
    }
    *WATCHES
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = accounts.watches();
}

/// The account locked at `at`, because its time was up (`by_time`) or not.
fn locked_at(id: String, at: Instant, by_time: bool) {
    LOCKED_AT
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .push((id, at, by_time));
}

/// As a call asked for at `asked` ends: an account locked while the app was
/// busy, after that call was asked for, is locked again, so a call asked
/// for before the lock (an unlock waiting its turn) never leaves it open
/// after it. One opened again by a call asked for after the lock stays open:
/// that was the person's last word. A sign-in such a call left waiting for
/// its code goes on when it was only the time (`Accounts::lock_by_time`).
/// Kept only while a call asked for before the lock still waits.
fn relock(accounts: &mut Accounts, asked: Instant) {
    let first_waiting = WAITING
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .iter()
        .min()
        .copied();
    LOCKED_AT
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .retain(|(id, at, by_time)| {
            if *at > asked && *by_time {
                accounts.lock_by_time(id);
            } else if *at > asked {
                accounts.lock(id);
            } else if accounts.is_unlocked(id) {
                return false;
            }
            first_waiting.is_some_and(|waiting| waiting < *at)
        });
}

/// On a phone, locks first each account whose time is up (docs/phones.md,
/// "Locking"), for the calls that autofill, passkeys, and the phone's own
/// native code make. They reach the core whether or not the app's screens
/// are running, and the screens ask whether to lock (`pb_tick`) only while
/// they show an account as unlocked: a vault that autofill unlocked with
/// biometrics, with the screens closed or showing it locked, would
/// otherwise stay open past its time.
fn lock_if_due(accounts: &mut Accounts) {
    #[cfg(phone)]
    {
        // iOS's AutoFill extension holds a vault for one request, and locks
        // every account as it ends (`pb_autofill_close`): there's no wait to
        // count, and a policy's sign-out is the app's to do.
        if accounts.is_beside() {
            return;
        }
        notices(accounts);
        let _ = accounts.tick(&autolock::readings());
    }
    #[cfg(not(phone))]
    let _ = accounts;
}

/// The accounts, for a phone's native code: None while a slow call has
/// them, or before the core is open.
#[cfg(any(phone, target_os = "macos"))]
fn accounts_now() -> Option<MutexGuard<'static, Option<Accounts>>> {
    let mut guard = match APP.try_lock() {
        Ok(guard) => guard,
        Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
        Err(TryLockError::WouldBlock) => return None,
    };
    // What was asked while the app was busy, first: a vault the person
    // locked meanwhile is locked before anything reads it.
    if let Some(accounts) = guard.as_mut() {
        notices(accounts);
    }
    Some(guard)
}

/// The phone's screen went off (Android's broadcast, which the app's native
/// code hears for the whole process, screens or not): each account locks if
/// its person chose that, or its policy says so, now or as soon as a slow
/// call that has the app is done. Whether one locked now, or may once that
/// call is done.
#[cfg(target_os = "android")]
pub(crate) fn screen_off() -> bool {
    let Some(mut guard) = accounts_now() else {
        SLEEP_NOTICE.store(true, Ordering::SeqCst);
        return true;
    };
    guard.as_mut().is_some_and(Accounts::sleeping)
}

/// Autofill or a passkey handed its answer back: a fill's values, or a
/// passkey's signature or new passkey, or that there's none (Kotlin's
/// FillActivity and PasskeyActivity, as they finish). Nothing of PassBundle's
/// is on the screen anymore, so each account with "Immediately" chosen, or
/// its policy's, locks now, as when the app's own screens leave
/// (`App::left`), or as soon as a slow call that has the app is done.
/// Whether one locked now, or may once that call is done. Never waits for
/// the app: Kotlin calls it on the main thread.
#[cfg(target_os = "android")]
pub(crate) fn answered() -> bool {
    let Some(mut guard) = accounts_now() else {
        LEFT_NOTICE.store(true, Ordering::SeqCst);
        return true;
    };
    guard.as_mut().is_some_and(Accounts::left)
}

/// Autofill or a passkey unlocked an account and handed back a list to
/// pick from (Kotlin's FillActivity and PasskeyActivity): with
/// "Immediately", the vault stays open for the pick only (`App::offered`),
/// and if nothing is picked, locks when the wait is over. On a thread of the
/// core's own, so it never holds up Kotlin's main thread; a check that comes
/// first (any call autofill or a passkey makes) locks then too.
#[cfg(target_os = "android")]
pub(crate) fn offered() {
    fn on_open(call: impl FnOnce(&mut Accounts)) {
        let _ = catch_unwind(AssertUnwindSafe(|| {
            let (mut guard, _) = take_accounts();
            if let Some(accounts) = guard.as_mut() {
                notices(accounts);
                call(accounts);
            }
        }));
    }
    std::thread::spawn(|| {
        on_open(Accounts::offered);
        std::thread::sleep(crate::app::PICK_WAIT + std::time::Duration::from_secs(1));
        on_open(lock_if_due);
    });
}

fn secrets(dir: &std::path::Path) -> Arc<dyn SecretStore> {
    // Test builds (the test-hooks feature) can keep the refresh token in
    // memory, never in the OS's store; a release always uses the OS's.
    #[cfg(feature = "test-hooks")]
    if std::env::var("PB_SECRETS").as_deref() == Ok("memory") {
        return Arc::new(MemorySecretStore::default());
    }
    Arc::new(OsSecretStore::new(dir))
}

fn failed(e: Error) -> Value {
    json!({
        "ok": false,
        "error": e.to_string(),
        "signedOut": e.signed_out(),
        // This device couldn't reach the server: the screens say they show
        // the copy kept here, and that a change waits for the connection.
        "offline": e.offline(),
        // About the server's address, not the email or password: the
        // sign-in screen says it under the server field (docs/core.md,
        // "Checking a server"). A new master password the rules refuse is
        // said under its own.
        "field": if e.about_the_server() {
            json!("server")
        } else if matches!(e, Error::MasterPassword(_)) {
            json!("password")
        } else {
            Value::Null
        },
        // Making an account got to the server: signing in is what's left.
        "accountMade": matches!(e, Error::AccountMade { .. }),
        // Making an account: the server takes none ("closed"), or none for
        // this address ("address"). The sign-in screen has the words.
        "newAccounts": match e {
            Error::NoNewAccounts(crate::error::NoNewAccounts::Closed) => json!("closed"),
            Error::NoNewAccounts(crate::error::NoNewAccounts::Address) => json!("address"),
            _ => Value::Null,
        },
        // Approving a sign-in waits for biometrics or the master password.
        "confirmFirst": e == Error::ConfirmFirst,
        // The person stopped an upload: nothing to say.
        "canceled": e == Error::Canceled,
        // Require single sign-on answered a password sign-in: its SSO
        // identifier, for the screen's single sign-on (sso.rs).
        "sso": match &e {
            Error::UseSso { identifier } => json!(identifier),
            _ => Value::Null,
        },
        // A security key asks for its PIN, or didn't take the one sent: the
        // two-step screen shows the PIN's field (`why`: asks, wrong,
        // lastTry, freshStart, notAPin), with the key's tries left when it
        // said. Never the PIN.
        "securityKeyPin": match &e {
            Error::KeyPin(pin) => json!({ "why": pin.why(), "left": pin.left() }),
            _ => Value::Null,
        },
    })
}

fn done(result: crate::Result<()>) -> Value {
    match result {
        Ok(()) => json!({ "ok": true }),
        Err(e) => failed(e),
    }
}

fn step(result: crate::Result<Step>) -> Value {
    match result {
        Ok(Step::Done) => json!({ "ok": true, "step": "done" }),
        Ok(Step::TwoFactor(offer)) => json!({
            "ok": true,
            "step": "twoFactor",
            // The methods offered that the apps do (two_step.rs); a
            // recovery code (8) always works besides.
            "providers": offer.providers,
            "email": offer.email,
            "yubikeyNfc": offer.yubikey_nfc,
            // How this device reaches a security key, or null where it can't.
            "securityKey": crate::security_key::here(),
            // And why not, where it can't: the app shows it in place of the
            // key's button.
            "securityKeyWhyNot": crate::security_key::why_not_here(),
        }),
        Ok(Step::NewDevice(check)) => json!({
            "ok": true,
            "step": "newDevice",
            "check": new_device_check(&check),
        }),
        Ok(Step::DeviceSignIn(request)) => json!({
            "ok": true,
            "step": "deviceSignIn",
            "request": device_sign_in(&request),
        }),
        // A single sign-on went through: the master password for the
        // account's email unlocks next (`pb_sso_unlock`).
        Ok(Step::MasterPassword(email)) => json!({
            "ok": true,
            "step": "masterPassword",
            "email": email,
        }),
        Err(e) => failed(e),
    }
}

/// A request to sign in with a device, as its screen shows it
/// (device_signin.rs): `{email, fingerprint, status ("waiting", "denied",
/// "expired", "badKey", "unusable"), secondsLeft}`. Never its key or access
/// code.
fn device_sign_in(request: &crate::device_signin::Request) -> Value {
    json!({
        "email": request.email,
        "fingerprint": request.fingerprint,
        "status": request.status.name(),
        "secondsLeft": request.left,
    })
}

/// A sign-in the new-device check holds, as the waiting screen shows it
/// (new_device.rs): `{id, number, status ("waiting", "approved", "denied",
/// "ended"), deniedWhy, expiresAt, approvers, email ("now", "later",
/// "waiting", "never"), emailAfter, codeSent, emailTo}`. Never its token.
fn new_device_check(check: &crate::new_device::Check) -> Value {
    json!({
        "id": check.id,
        "number": check.number,
        "status": check.status.name(),
        "deniedWhy": check.denied_why,
        "expiresAt": check.expires_at,
        "approvers": check.approvers,
        "email": check.email.name(),
        "emailAfter": check.email_after,
        "codeSent": check.code_sent,
        "emailTo": check.email_to,
    })
}

fn state_of(state: State) -> Value {
    match state {
        State::SignedOut { server, email } => {
            json!({ "state": "signedOut", "server": server, "email": email })
        }
        State::Locked { server, email } => {
            json!({ "state": "locked", "server": server, "email": email })
        }
        State::Unlocked { server, email } => {
            json!({ "state": "unlocked", "server": server, "email": email })
        }
    }
}

/// The accounts signed in here, and the local vaults after them, as the
/// account menu shows them: `{active, accounts: [{id, server, email, state,
/// name, tone}], most, tones, last: {server, email}}`. `active` is the one
/// the screens show (null when there's none); `name` what the person calls
/// an account (null until they name it), and `tone` its color, one of
/// `tones`; `last` the server and email last signed in to or out of. A
/// local vault (DESIGN.md in the meta repo, "The screens (piece 7)") has
/// `local: true`, no server or email, its `name` (null for "On this
/// device") and `tone` from local.json, and whether it's read-only here
/// (`readOnly`, as `local_state` says it).
fn accounts_json(accounts: &Accounts) -> Value {
    let mut list: Vec<Value> = accounts
        .summaries()
        .into_iter()
        .map(|a| {
            json!({
                "id": a.id,
                "server": a.server,
                "email": a.email,
                "state": if a.unlocked { "unlocked" } else { "locked" },
                "name": a.name,
                "tone": a.tone,
                "signingIn": a.signing_in,
                "signInEnded": a.sign_in_ended,
                "locks": a.locks,
            })
        })
        .collect();
    let vaults = accounts.local_summaries();
    if !vaults.is_empty() {
        let (read_only, words) = read_only();
        for v in vaults {
            list.push(json!({
                "id": v.id,
                "local": true,
                "server": null,
                "email": null,
                "state": if v.unlocked { "unlocked" } else { "locked" },
                "name": v.name,
                "tone": v.tone,
                "readOnly": read_only,
                "readOnlyWords": words,
            }));
        }
    }
    json!({
        "active": accounts.shown(),
        "accounts": list,
        "most": crate::accounts::MOST,
        "tones": crate::accounts::TONES,
        "last": accounts.last().map(|l| json!({ "server": l.server, "email": l.email })),
    })
}

/// What an item is labeled with when it's listed beside other accounts'
/// (autofill, passkeys): its account's name, or email, while more than one
/// account is signed in here; nothing otherwise.
fn account_label(accounts: &Accounts, id: &str) -> Option<String> {
    (accounts.summaries().len() > 1).then(|| accounts.label(id))
}

fn kind(kind: ItemKind) -> &'static str {
    match kind {
        ItemKind::Login => "login",
        ItemKind::SecureNote => "note",
        ItemKind::Card => "card",
        ItemKind::Identity => "identity",
        ItemKind::SshKey => "sshKey",
        ItemKind::BankAccount => "bankAccount",
        ItemKind::DriversLicense => "driversLicense",
        ItemKind::Passport => "passport",
        ItemKind::Other(_) => "other",
    }
}

/// Where an item is, as the web vault's list shows it beside each item: an
/// organization's item by its first shared folder (or the organization), a
/// person's own by its folder, or Personal.
fn place(vault: &Vault, item: &Item) -> String {
    if let Some(org) = &item.organization_id {
        let mut folders: Vec<&String> = item
            .collection_ids
            .iter()
            .filter_map(|c| vault.collections.get(c))
            .collect();
        folders.sort_by_key(|n| n.to_lowercase());
        return folders
            .first()
            .map(|n| (*n).clone())
            .or_else(|| vault.organizations.get(org).cloned())
            .unwrap_or_default();
    }
    item.folder_id
        .as_ref()
        .and_then(|f| vault.folders.get(f))
        .cloned()
        .unwrap_or_else(|| "Personal".to_owned())
}

/// What the person may do with an item, for the screens to offer only what
/// the server allows (docs/core.md, "Folders and permissions").
fn permissions(vault: &Vault, item: &Item) -> Value {
    let grid = vault.grid(item);
    json!({
        "edit": grid.edit,
        "seePasswords": grid.see_passwords,
        "delete": grid.delete,
        "share": grid.share,
        "viewHistory": grid.view_history,
        "clearHistory": grid.view_history && vault.may_clear_history(item),
    })
}

fn summary(vault: &Vault, item: &Item) -> Value {
    let template = templates::template_of(item);
    json!({
        "id": item.id,
        "kind": kind(item.kind),
        "category": templates::category(item),
        "name": item.name,
        "subtitle": item.card.as_ref().map(|c| c.summary())
            .or_else(|| item.identity.as_ref().map(|i| i.full_name()))
            .or_else(|| item.ssh_key.as_ref().and_then(|k| k.fingerprint.clone()))
            .or_else(|| item.details.iter().find(|d| !d.secret).map(|d| d.value.as_str().to_owned()))
            .or_else(|| item.username.clone())
            .or_else(|| item.uris.first().cloned())
            .unwrap_or_default(),
        "website": item.uris.first(),
        // The host its tile's icon is for (icons.rs), for a login.
        "iconHost": (item.kind == ItemKind::Login).then(|| item.uris.first().and_then(|u| crate::icons::host_of(u))).flatten(),
        // A login's picked icon (picked_icon.rs), which wins over its
        // website's: `{symbol, tone}` or `{png}` (base64), or null.
        "picked": crate::picked_icon::PickedIcon::of(item).map(|icon| icon.view()),
        "favorite": item.favorite,
        // In the Archive: out of the lists, search, and filling.
        "archived": item.archived,
        // In the trash: only in the Trash view, which restores it or
        // deletes it for good.
        "deleted": item.deleted,
        // Asks for the master password before its secrets are used.
        "reprompt": item.kept.reprompt != 0,
        "folderId": item.folder_id,
        "folder": item.folder_id.as_ref().and_then(|f| vault.folders.get(f)),
        "organizationId": item.organization_id,
        "organization": item.organization_id.as_ref().and_then(|o| vault.organizations.get(o)),
        "collectionIds": item.collection_ids,
        "where": place(vault, item),
        "template": template.as_ref().map(|(_, name, _)| name),
        // Its template's id, for a built-in template's own glyph.
        "templateId": template.as_ref().map(|(id, _, _)| id),
        // A custom template (a note that defines one), and a copy an MSP
        // keeps in its clients' Templates folder, which lists show only
        // while that folder is open.
        "isTemplate": templates::definition_of(item).is_some(),
        "mspCopy": templates::is_msp_copy(item),
        // When it expires, from today (expiration.rs): `{date, state, days,
        // label}`, or null.
        "expiry": expiration::view(item, expiration::Date::today()),
    })
}

/// Opens the app on a folder of its own instead of the usual one, with the
/// refresh tokens kept in memory when `memory_secrets`: for tests, tools,
/// and phones (whose folder only the OS knows). Answers the accounts
/// (`pb_accounts`), with the state of the one the screens show.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_open(dir: *const c_char, memory_secrets: bool) -> *mut c_char {
    let dir = text(dir);
    let secrets: Arc<dyn SecretStore> = if memory_secrets {
        Arc::new(self::memory_secrets())
    } else {
        Arc::new(OsSecretStore::new(std::path::Path::new(&dir)))
    };
    *APP.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) =
        Some(Accounts::open(std::path::Path::new(&dir), secrets));
    with_accounts(|accounts| opened(accounts))
}

/// The accounts, and the state of the one the screens show (`ok`, for the
/// calls that answer with them when they've done what was asked).
fn opened(accounts: &Accounts) -> Value {
    let mut answer = accounts_json(accounts);
    answer["ok"] = json!(true);
    let shown = accounts.shown().unwrap_or_default().to_owned();
    if let (Value::Object(map), Value::Object(state)) = (&mut answer, state_json(accounts, &shown))
    {
        map.extend(state);
    }
    answer
}

/// An account's state (`state_of`), or a local vault's (`local_state`).
fn state_json(accounts: &Accounts, id: &str) -> Value {
    match accounts.local_ref(id) {
        Some(vault) => local_state(accounts, vault),
        None => state_of(accounts.state(id)),
    }
}

/// Whether local vaults are read-only here now, and the words for one
/// that's here (DESIGN.md in the meta repo, "The managed setting (piece
/// 6)"): `pb_local_allowed`'s `why`, read again now, or null.
fn read_only() -> (Option<&'static str>, Option<String>) {
    match crate::managed::local_vaults() {
        crate::managed::LocalVaults::Allowed => (None, None),
        why => (
            why.why(),
            Some(
                LocalError::Off {
                    why,
                    existing: true,
                }
                .to_string(),
            ),
        ),
    }
}

/// The accounts signed in here (`accounts_json`), and the state of the one
/// the screens show.
#[no_mangle]
pub extern "C" fn pb_accounts() -> *mut c_char {
    with_accounts(|accounts| opened(accounts))
}

/// `pb_accounts`, or `{ok: false, busy: true}` instead of waiting while the
/// core is busy with a slower call (a sync, say): for what the screens ask on
/// a timer, which skips a turn rather than wait.
#[no_mangle]
pub extern "C" fn pb_accounts_now() -> *mut c_char {
    with_accounts_now(|accounts| opened(accounts))
        .unwrap_or_else(|| out(json!({ "ok": false, "busy": true })))
}

/// For the core's tests (the test-hooks feature, never a release): the
/// account was last used `seconds` ago, as its wait to lock by itself counts.
///
/// # Safety
/// `account` is null or a NUL-terminated UTF-8 string, valid for the call.
#[cfg(feature = "test-hooks")]
#[no_mangle]
pub unsafe extern "C" fn pb_test_used_ago(account: *const c_char, seconds: u64) -> *mut c_char {
    let account = text(account);
    with_accounts(|accounts| {
        let ago = std::time::Duration::from_secs(seconds);
        let (now, wall) = (Instant::now(), SystemTime::now());
        accounts.used_at(&account, now - ago, wall - ago);
        json!({ "ok": true })
    })
}

/// For the core's tests (the test-hooks feature, never a release): with
/// `on`, `pb_tick` decides from the app's own use only, as if the OS said
/// nothing (no idle time, no screen lock, no sleep), whatever the computer
/// running the tests is doing.
#[cfg(feature = "test-hooks")]
#[no_mangle]
pub extern "C" fn pb_test_os_quiet(on: bool) -> *mut c_char {
    TEST_OS_QUIET.store(on, Ordering::SeqCst);
    caught(|| json!({ "ok": true }))
}

#[cfg(feature = "test-hooks")]
static TEST_OS_QUIET: AtomicBool = AtomicBool::new(false);

/// For the core's tests (the test-hooks feature, never a release): the next
/// call that waits for the accounts waits `ms` milliseconds more first, as
/// if the thread it's on were slow to get its turn, while the accounts are
/// free meanwhile.
#[cfg(feature = "test-hooks")]
#[no_mangle]
pub extern "C" fn pb_test_waits_first(ms: u64) -> *mut c_char {
    TEST_WAITS_FIRST.store(ms, Ordering::SeqCst);
    caught(|| json!({ "ok": true }))
}

#[cfg(feature = "test-hooks")]
static TEST_WAITS_FIRST: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// What the OS says now, for `pb_tick` (`pb_test_os_quiet`).
fn tick_readings() -> autolock::Readings {
    #[cfg(feature = "test-hooks")]
    if TEST_OS_QUIET.load(Ordering::SeqCst) {
        return autolock::Readings {
            idle: None,
            screen_locked: None,
            asleep: None,
        };
    }
    autolock::readings()
}

/// For the app's tests (the test-hooks feature, never a release): the core
/// is busy with a call of its own for `ms` milliseconds, as with a slow one,
/// and what the OS said meanwhile is heard as that call ends. Answers once
/// that call has started.
#[cfg(feature = "test-hooks")]
#[no_mangle]
pub extern "C" fn pb_test_busy(ms: u64) -> *mut c_char {
    caught(|| {
        let (has, started) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            OWN_THREAD.set(true);
            accounts_value(|_| {
                let _ = has.send(());
                std::thread::sleep(std::time::Duration::from_millis(ms));
                Value::Null
            })
        });
        let _ = started.recv();
        json!({ "ok": true })
    })
}

/// For the app's tests (the test-hooks feature, never a release): the core
/// is busy with a call of its own, as in `pb_test_busy`, until the test lets
/// go of it (`pb_test_let_go`), so what the screens do meanwhile is told by
/// the order of events, however slow the computer is. A test that never lets
/// go doesn't hold the core forever: after `most` milliseconds the call ends
/// by itself. A hold from before is let go of first. Answers once the call
/// has started.
#[cfg(feature = "test-hooks")]
#[no_mangle]
pub extern "C" fn pb_test_hold(most: u64) -> *mut c_char {
    caught(|| {
        let_go();
        let (has, started) = std::sync::mpsc::channel();
        let (go, told) = std::sync::mpsc::channel::<()>();
        let call = std::thread::spawn(move || {
            OWN_THREAD.set(true);
            accounts_value(|_| {
                TEST_HELD.store(true, Ordering::SeqCst);
                let _ = has.send(());
                let _ = told.recv_timeout(std::time::Duration::from_millis(most));
                // Before the accounts are free, so whoever waited for them
                // finds the hold over.
                TEST_HELD.store(false, Ordering::SeqCst);
                Value::Null
            });
        });
        let _ = started.recv();
        *test_hold() = Some((go, call));
        json!({ "ok": true })
    })
}

/// For the app's tests (the test-hooks feature, never a release): whether
/// `pb_test_hold` still holds the core. Whatever waited for the core before
/// this was asked finds it false.
#[cfg(feature = "test-hooks")]
#[no_mangle]
pub extern "C" fn pb_test_held() -> *mut c_char {
    caught(|| json!({ "held": TEST_HELD.load(Ordering::SeqCst) }))
}

/// For the app's tests (the test-hooks feature, never a release): lets go of
/// the core (`pb_test_hold`), and answers once it's free, with whether it was
/// still held.
#[cfg(feature = "test-hooks")]
#[no_mangle]
pub extern "C" fn pb_test_let_go() -> *mut c_char {
    caught(|| json!({ "held": let_go() }))
}

#[cfg(feature = "test-hooks")]
fn let_go() -> bool {
    let hold = test_hold().take();
    let held = TEST_HELD.load(Ordering::SeqCst);
    if let Some((go, call)) = hold {
        let _ = go.send(());
        let _ = call.join();
    }
    held
}

/// What ends the call that holds the core, and its thread.
#[cfg(feature = "test-hooks")]
type TestHold = (std::sync::mpsc::Sender<()>, std::thread::JoinHandle<()>);

#[cfg(feature = "test-hooks")]
fn test_hold() -> MutexGuard<'static, Option<TestHold>> {
    static HOLD: Mutex<Option<TestHold>> = Mutex::new(None);
    HOLD.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[cfg(feature = "test-hooks")]
static TEST_HELD: AtomicBool = AtomicBool::new(false);

/// The screens show this account, or local vault, now; the one they showed
/// stays as it is, unlocked or locked. Answers as `pb_accounts`, or the
/// words to show.
///
/// # Safety
/// `account` is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_switch(account: *const c_char) -> *mut c_char {
    let account = text(account);
    with_accounts(|accounts| match accounts.switch(&account) {
        Ok(()) => opened(accounts),
        Err(e) => failed(e),
    })
}

/// Names an account here and picks its color, from `{name, tone}`: `name`
/// (empty or null for its email) at most 40 characters, `tone` one of
/// `pb_accounts`' `tones` (null keeps its color). Kept on this device only.
/// Answers as `pb_accounts`, or the words to show.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_set_account_label(
    account: *const c_char,
    label: *const c_char,
) -> *mut c_char {
    let account = text(account);
    let label: Value = serde_json::from_str(&text(label)).unwrap_or(Value::Null);
    let (name, tone) = (label["name"].as_str(), label["tone"].as_str());
    with_accounts(|accounts| {
        // A local vault's name and color are local.json's (piece 7).
        if accounts.is_local(&account) {
            return match accounts.set_local_label(&account, name, tone) {
                Ok(()) => opened(accounts),
                Err(e) => local_failed(e),
            };
        }
        match accounts.set_label(&account, name, tone) {
            Ok(()) => opened(accounts),
            Err(e) => failed(e),
        }
    })
}

/// What a search finds in every unlocked account and local vault (the "All
/// accounts" place; a local vault's from piece 7): each item's summary, as
/// `pb_list` gives it, with its account's or vault's id on this device
/// (`account`), by name. Nothing of a locked one. A local vault's items are
/// only read here, never sent.
///
/// # Safety
/// `query` is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_list_all(query: *const c_char) -> *mut c_char {
    let query = text(query);
    with_accounts(|accounts| {
        Value::Array(
            accounts
                .search_all(&query)
                .into_iter()
                .map(|(id, vault, item)| {
                    let mut listed = summary(vault, item);
                    listed["account"] = json!(id);
                    listed
                })
                .collect(),
        )
    })
}

/// Gives up the sign-in waiting for its second step, or for another
/// device's approval (its key with it), and the account being added:
/// answers as `pb_accounts`.
#[no_mangle]
pub extern "C" fn pb_cancel_sign_in() -> *mut c_char {
    with_accounts(|accounts| {
        accounts.cancel_sign_in();
        opened(accounts)
    })
}

/// `pb_cancel_sign_in`, for a sign-in the person left: it never waits.
/// While the app is busy with a slower call, the sign-in goes as soon as that
/// call is done, before anything asked for later (`notices`), so it never
/// takes a newer one with it. Answers `{ok: true}`.
#[no_mangle]
pub extern "C" fn pb_leave_sign_in() -> *mut c_char {
    with_accounts_now(|accounts| {
        accounts.cancel_sign_in();
        json!({ "ok": true })
    })
    .unwrap_or_else(|| {
        ask(Asked::LeaveSignIn);
        out(json!({ "ok": true }))
    })
}

/// Talks to the agent whose home folder is `home` and whose program is
/// `program`, instead of the one installed next to the app: for tests (the
/// test-hooks feature). No other build has it.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[cfg(feature = "test-hooks")]
#[no_mangle]
pub unsafe extern "C" fn pb_use_agent_home(
    home: *const c_char,
    program: *const c_char,
) -> *mut c_char {
    let (home, program) = (text(home), text(program));
    with_accounts(|accounts| {
        let address = passbundle_ipc::address_for(
            std::ffi::OsStr::new(&home),
            crate::brand::NAME,
            crate::brand::DOMAIN,
        );
        accounts.use_agent_at(address, program.into());
        json!({ "ok": true })
    })
}

/// What unlocking with the OS's biometrics is called here.
fn method() -> &'static str {
    if cfg!(target_os = "windows") {
        "Windows Hello"
    } else if cfg!(target_os = "macos") {
        "Touch ID"
    } else {
        "biometrics"
    }
}

/// Whether this account can unlock with Windows Hello or Touch ID here:
/// "setUp", "notSetUp", "unavailable", or "noAgent" (the desktop agent isn't
/// running), with the method's name. "unsupported" where it can't work at
/// all, so the screens don't offer it: the Mac, until the agent's Touch ID
/// is signed (DESIGN.md, "Biometric unlock"), and Linux, which has no agent.
/// An agent that says it can (the test builds' stand-in) is taken at its word.
///
/// # Safety
/// `account` is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_biometric_status(account: *const c_char) -> *mut c_char {
    let account = text(account);
    gathered_then(
        |accounts| {
            // A local vault's is under its id here (piece 8).
            Ok(if accounts.is_local(&account) {
                accounts.local_biometric_status_target(&account)
            } else {
                match accounts.app(&account) {
                    Some(app) => app.agent_target(),
                    None => App::nobody().agent_target(),
                }
            })
        },
        |target| {
            let said = target.and_then(|target| target.connect_once_started()?.status());
            json!({ "status": biometric_status_here(said), "method": method() })
        },
    )
}

/// What the screens are told about unlocking with biometrics, from what the
/// agent says (`pb_biometric_status`).
fn biometric_status_here(said: crate::Result<Status>) -> &'static str {
    let windows = cfg!(target_os = "windows");
    match said {
        Ok(Status::SetUp) => "setUp",
        Ok(Status::NotSetUp) => "notSetUp",
        Ok(Status::Unavailable) if windows => "unavailable",
        Err(Error::NoAgent) if windows => "noAgent",
        Err(_) if windows => "unavailable",
        Ok(Status::Unavailable) | Err(_) => "unsupported",
    }
}

/// Starts the desktop agent installed next to the app if it isn't running
/// (its tray, and Windows Hello). `started` says whether it started one.
#[no_mangle]
pub extern "C" fn pb_start_agent() -> *mut c_char {
    caught(|| match crate::agent::Agent::start_installed() {
        Ok(started) => json!({ "ok": true, "started": started }),
        Err(e) => failed(e),
    })
}

/// Turns it on (the agent asks); `on` says whether the person agreed.
///
/// # Safety
/// `account` is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_biometric_enroll(account: *const c_char) -> *mut c_char {
    let account = text(account);
    gathered_then(
        |accounts| {
            if accounts.is_local(&account) {
                return match accounts.local_biometric_enrollment(&account) {
                    Ok(enrollment) => Ok((enrollment, true)),
                    Err(e) => Err(local_failed(e)),
                };
            }
            let enrollment = match accounts.app(&account) {
                Some(app) => app.biometric_enrollment(),
                None => App::nobody().biometric_enrollment(),
            };
            enrollment
                .map(|enrollment| (enrollment, false))
                .map_err(failed)
        },
        |((target, key, email), local)| match target
            .connect_once_started()
            .and_then(|mut agent| agent.enroll(&key, &email))
        {
            Ok(on) => json!({ "ok": true, "on": on }),
            Err(e) if local => local_failed(LocalError::Core(e)),
            Err(e) => failed(e),
        },
    )
}

/// Unlocks with it (the agent asks); `unlocked` is false if the person cancelled.
///
/// # Safety
/// `account` is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_biometric_unlock(account: *const c_char) -> *mut c_char {
    let account = text(account);
    gathered_then(
        |accounts| {
            if accounts.is_local(&account) {
                return match accounts.local_agent_target(&account) {
                    Ok(target) => Ok((target, true)),
                    Err(e) => Err(local_failed(LocalError::Core(e))),
                };
            }
            let target = match accounts.app(&account) {
                Some(app) => app.agent_target(),
                None => App::nobody().agent_target(),
            };
            target.map(|target| (target, false)).map_err(failed)
        },
        |(target, local)| {
            let fail = |e| {
                if local {
                    local_failed(LocalError::Core(e))
                } else {
                    failed(e)
                }
            };
            let mut agent = match target.connect_once_started() {
                Ok(agent) => agent,
                Err(e) => return fail(e),
            };
            let key = match agent.unlock() {
                Ok(Some(key)) => key,
                Ok(None) => return json!({ "ok": true, "unlocked": false }),
                Err(e) => return fail(e),
            };
            // A key a local vault's header doesn't take asks for the master
            // password, and the agent keeps it (`useMasterPassword`).
            if local {
                return accounts_value(|accounts| {
                    match accounts.local_unlock_with_biometric_key(&account, &key, method()) {
                        Ok(unlocked) => json!({ "ok": true, "unlocked": unlocked }),
                        Err(e) => local_failed(e),
                    }
                });
            }
            // A key that no longer opens the vault turns it off, as
            // `App::unlock_with_biometric` does.
            let mut out_of_date = false;
            let answer = app_value(&account, |app| match app.unlock_with_key(key) {
                Ok(()) => json!({ "ok": true, "unlocked": true }),
                Err(Error::Refused(why)) => {
                    out_of_date = true;
                    failed(Error::Refused(why))
                }
                Err(e) => failed(e),
            });
            if out_of_date {
                let _ = agent.remove();
            }
            answer
        },
    )
}

/// `pb_biometric_unlock` from the reset's own dialog on the lock screen
/// (Windows Hello through the desktop agent): the unlock made for a new
/// master password from this device (`pb_reset_challenge`). An account's
/// only; answers as `pb_biometric_unlock`.
///
/// # Safety
/// `account` is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_reset_unlock_biometric(account: *const c_char) -> *mut c_char {
    let account = text(account);
    // As `pb_biometric_unlock`: the agent asks without the accounts held.
    gathered_then(
        |accounts| {
            if accounts.is_local(&account) {
                return Err(NotLocal::Account.refused());
            }
            match accounts.app(&account) {
                Some(app) => app.agent_target(),
                None => App::nobody().agent_target(),
            }
            .map_err(failed)
        },
        |target| {
            let mut agent = match target.connect_once_started() {
                Ok(agent) => agent,
                Err(e) => return failed(e),
            };
            let key = match agent.unlock() {
                Ok(Some(key)) => key,
                Ok(None) => return json!({ "ok": true, "unlocked": false }),
                Err(e) => return failed(e),
            };
            // A key that no longer opens the vault turns it off.
            let mut out_of_date = false;
            let answer = app_value(&account, |app| {
                match app.unlock_for_reset_with_agent_key(key) {
                    Ok(()) => json!({ "ok": true, "unlocked": true }),
                    Err(Error::Refused(why)) => {
                        out_of_date = true;
                        failed(Error::Refused(why))
                    }
                    Err(e) => failed(e),
                }
            });
            if out_of_date {
                let _ = agent.remove();
            }
            answer
        },
    )
}

/// Turns it off, for the browser extension too.
///
/// # Safety
/// `account` is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_biometric_remove(account: *const c_char) -> *mut c_char {
    let account = text(account);
    gathered_then(
        |accounts| {
            let removal = if accounts.is_local(&account) {
                accounts.local_biometric_removal(&account)
            } else {
                match accounts.app(&account) {
                    Some(app) => app.biometric_removal(),
                    None => App::nobody().biometric_removal(),
                }
            };
            removal.map_err(failed)
        },
        |removal| match removal {
            Some(target) => done(
                target
                    .connect_once_started()
                    .and_then(|mut agent| agent.remove()),
            ),
            None => done(Ok(())),
        },
    )
}

/// Whether this account can unlock with a PIN on this device (DESIGN.md in
/// the meta repo, "Unlock with a PIN"): `status` is "on", "off",
/// "unsupported" where the device has nowhere to seal one (the screens
/// don't show the setting), or "policy" when an organization doesn't allow
/// it. `openedWithPin` says a PIN opened the vault that's open now, when
/// biometric unlock can't be turned on. `turnedOff` says a change to the
/// account turned this device's PIN off since the vault last said so
/// (`pb_pin_turned_off_said`), and `turnedOffWhy` why, where the core knows
/// it: "masterPassword" for a new one set from this device (a password
/// change, a reset, or a recovery finished here), else null (found out of
/// date at an unlock or a sync: a new master password, KDF settings, or key
/// set elsewhere). `minCharacters` and `maxCharacters` are a PIN's length.
///
/// # Safety
/// `account` is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_pin_status(account: *const c_char) -> *mut c_char {
    let account = text(account);
    with_accounts(|accounts| {
        let secrets = accounts.secrets();
        if let Some(vault) = accounts.local(&account) {
            return local_pin_status(vault, &*secrets);
        }
        on_account(accounts, &account, NotLocal::Account, |app| pin_status(app))
    })
}

fn pin_status(app: &App) -> Value {
    json!({
        "ok": true,
        "status": app.pin_status().name(),
        "openedWithPin": app.opened_with_pin(),
        "turnedOff": app.pin_turned_off(),
        "turnedOffWhy": app.pin_turned_off_why(),
        "minCharacters": crate::pin::MIN_CHARACTERS,
        "maxCharacters": crate::pin::MAX_CHARACTERS,
    })
}

/// A local vault's, as `pin_status` (piece 8): never "policy".
fn local_pin_status(vault: &LocalVault, secrets: &dyn SecretStore) -> Value {
    json!({
        "ok": true,
        "status": vault.pin_status(secrets).name(),
        "openedWithPin": vault.opened_with_pin(),
        "minCharacters": crate::pin::MIN_CHARACTERS,
        "maxCharacters": crate::pin::MAX_CHARACTERS,
    })
}

/// Sets the account's PIN, while unlocked: the master password is checked
/// first, as unlocking checks it. `{ok}`, or the words to show. Neither
/// string is kept; both are wiped when the call is done.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_pin_set(
    account: *const c_char,
    master_password: *const c_char,
    pin: *const c_char,
) -> *mut c_char {
    let account = text(account);
    let master_password = Zeroizing::new(text(master_password));
    let pin = Zeroizing::new(text(pin));
    // A local vault's takes its master password as bytes:
    // `pb_local_pin_set`.
    with_app_or(&account, NotLocal::PasswordAsText, |app| {
        done(app.set_pin(&master_password, &pin))
    })
}

/// Unlocks the account with its PIN. `{ok}`, or the words to show, with
/// `pinOn`: whether the account still has a PIN to try. It doesn't after
/// the fifth wrong try in a row, or when the PIN was out of date, and the
/// lock screen then asks for the master password.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_pin_unlock(account: *const c_char, pin: *const c_char) -> *mut c_char {
    let account = text(account);
    let pin = Zeroizing::new(text(pin));
    with_accounts(|accounts| {
        // A local vault's (piece 8): a PIN its header doesn't take asks for
        // the master password (`useMasterPassword`), with the PIN kept.
        let secrets = accounts.secrets();
        if let Some(vault) = accounts.local(&account) {
            return match vault.unlock_with_pin(&*secrets, &pin) {
                Ok(()) => json!({ "ok": true }),
                Err(e) => {
                    let mut answer = local_failed(e);
                    answer["pinOn"] =
                        json!(vault.pin_status(&*secrets) == crate::app::PinStatus::On);
                    answer
                }
            };
        }
        on_account(accounts, &account, NotLocal::Account, |app| {
            match app.unlock_with_pin(&pin) {
                Ok(()) => json!({ "ok": true }),
                Err(e) => {
                    let mut answer = failed(e);
                    answer["pinOn"] = json!(app.pin_status() == crate::app::PinStatus::On);
                    answer
                }
            }
        })
    })
}

/// The PIN typed in the reset's own dialog on the lock screen ("Set a new
/// master password on this device"): unlocks as `pb_pin_unlock` does, and
/// it's the unlock made for a new master password from this device
/// (`pb_reset_challenge`), which an ordinary unlock isn't. An account's
/// only; answers as `pb_pin_unlock`.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_reset_unlock_pin(
    account: *const c_char,
    pin: *const c_char,
) -> *mut c_char {
    let account = text(account);
    let pin = Zeroizing::new(text(pin));
    with_app(&account, |app| match app.unlock_for_reset_with_pin(&pin) {
        Ok(()) => json!({ "ok": true }),
        Err(e) => {
            let mut answer = failed(e);
            answer["pinOn"] = json!(app.pin_status() == crate::app::PinStatus::On);
            answer
        }
    })
}

/// Turns the account's PIN off. Answers as `pb_pin_status`.
///
/// # Safety
/// `account` is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_pin_remove(account: *const c_char) -> *mut c_char {
    let account = text(account);
    with_accounts(|accounts| {
        let secrets = accounts.secrets();
        if let Some(vault) = accounts.local(&account) {
            return match vault.remove_pin() {
                Ok(()) => local_pin_status(vault, &*secrets),
                Err(e) => local_failed(e),
            };
        }
        on_account(accounts, &account, NotLocal::Account, |app| {
            app.remove_pin();
            pin_status(app)
        })
    })
}

/// The vault said a new master password turned this device's PIN off (its
/// line was closed, `pb_pin_status`'s `turnedOff`): it isn't said again.
/// Nothing is sent. An account's only; answers as `pb_pin_status`.
///
/// # Safety
/// `account` is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_pin_turned_off_said(account: *const c_char) -> *mut c_char {
    let account = text(account);
    with_app(&account, |app| {
        app.pin_turned_off_said();
        pin_status(app)
    })
}

/// The app's Swift gives the core its seal to the device and the opening of
/// it, once at start and only where the device has what they need (a Mac
/// with a Secure Enclave, an iPhone): `secrets::DeviceSealCall`. Without
/// them no PIN is offered. The iPhone's AutoFill extension never calls this.
#[cfg(any(target_os = "ios", target_os = "macos"))]
#[no_mangle]
pub extern "C" fn pb_set_device_seal(
    seal: crate::secrets::DeviceSealCall,
    open: crate::secrets::DeviceSealCall,
) {
    crate::secrets::set_device_seal(seal, open);
}

/// The store `pb_open` makes when it's asked to keep secrets in memory. It
/// seals nothing to the device, as on Linux, so no PIN is offered, unless a
/// test build was asked to stand in for a device that can
/// (`pb_test_device_seal`). That stand-in's key is one for the process, so
/// opening the core again (a test's restart) still opens what was sealed
/// before.
fn memory_secrets() -> MemorySecretStore {
    #[cfg(feature = "test-hooks")]
    if TEST_DEVICE_SEALS.load(Ordering::SeqCst) {
        static DEVICE_KEY: std::sync::OnceLock<crate::crypto::SymmetricKey> =
            std::sync::OnceLock::new();
        return MemorySecretStore::with_device_key(
            DEVICE_KEY
                .get_or_init(crate::crypto::SymmetricKey::generate)
                .clone(),
        );
    }
    MemorySecretStore::without_device_seal()
}

/// Whether the memory store `pb_open` makes next can seal to the device,
/// for tests (the test-hooks feature). Off until a test turns it on: the
/// screens' tests show a device with no PIN, as Linux and a Mac without a
/// Secure Enclave are, and the PIN's tests turn it on.
#[cfg(feature = "test-hooks")]
static TEST_DEVICE_SEALS: AtomicBool = AtomicBool::new(false);

#[cfg(feature = "test-hooks")]
#[no_mangle]
pub extern "C" fn pb_test_device_seal(seals: bool) -> *mut c_char {
    TEST_DEVICE_SEALS.store(seals, Ordering::SeqCst);
    out(json!({ "ok": true }))
}

/// For the Mac's test program (tools/mac-touch-id-test), in test builds:
/// seals `plain` for `account` with the seal the app's Swift gave
/// (`pb_set_device_seal`), as setting a PIN does, and opens it again, as
/// unlocking does. `seals` says whether the core was given one; `sealed` is
/// what it would keep (base64), `opened` what that opens to, and `asOther`
/// whether it opened as `other`, another account's, which it never may.
/// Nothing is kept, and no keychain is read.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[cfg(all(feature = "test-hooks", target_os = "macos"))]
#[no_mangle]
pub unsafe extern "C" fn pb_test_device_seal_round_trip(
    account: *const c_char,
    other: *const c_char,
    plain: *const c_char,
) -> *mut c_char {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let (account, other, plain) = (text(account), text(other), text(plain));
    let store = OsSecretStore::new(std::path::Path::new("."));
    let sealed = store.seal_to_device(&account, plain.as_bytes());
    let opened = sealed
        .as_deref()
        .and_then(|sealed| store.open_from_device(&account, sealed))
        .and_then(|opened| String::from_utf8(opened.to_vec()).ok());
    let as_other = sealed
        .as_deref()
        .and_then(|sealed| store.open_from_device(&other, sealed))
        .is_some();
    out(json!({
        "ok": true,
        "seals": store.seals_to_device(),
        "sealed": sealed.map(|sealed| STANDARD.encode(sealed)),
        "opened": opened,
        "asOther": as_other,
    }))
}

#[no_mangle]
pub extern "C" fn pb_version() -> *mut c_char {
    out(json!(crate::version()))
}

/// Where to sign in: `ours`, PassBundle's own server, and `managed`, the
/// server an organization set by policy (managed.rs), which then is the one.
/// And `contactPage`, the website's page for asking for an account while
/// PassBundle's server takes no new ones.
#[no_mangle]
pub extern "C" fn pb_servers() -> *mut c_char {
    caught(|| {
        json!({
            "ours": crate::brand::SERVER,
            "managed": crate::managed::server(),
            "contactPage": crate::brand::CONTACT_PAGE,
        })
    })
}

/// An account's state: signed out, locked, or unlocked, with the server and
/// email. For "" (no account, or one being added), signed out, with the
/// server and email being signed in to, or last signed in to or out of.
///
/// # Safety
/// `account` is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_state(account: *const c_char) -> *mut c_char {
    let account = text(account);
    with_accounts(|accounts| state_json(accounts, &account))
}

/// A local vault's state, as `pb_state` says an account's: locked or
/// unlocked, with no server or email, and `local: true`; with its `name`
/// (null for "On this device") and `tone`, and whether it's read-only here,
/// read again now (`readOnly`: "managed", "off", or "notRead", with the
/// words for a vault that's here, `readOnlyWords`; null when it isn't).
fn local_state(accounts: &Accounts, vault: &LocalVault) -> Value {
    let id = vault.id().as_str();
    let listed = accounts.local_summaries().into_iter().find(|v| v.id == id);
    let (read_only, words) = read_only();
    json!({
        "state": if vault.is_unlocked() { "unlocked" } else { "locked" },
        "server": null,
        "email": null,
        "local": true,
        "name": listed.as_ref().and_then(|v| v.name.clone()),
        "tone": listed.map(|v| v.tone),
        "readOnly": read_only,
        "readOnlyWords": words,
    })
}

/// Where signing in got to (`step`): done, with the account signed in to,
/// which the screens show now (`account`); or a step it waits on, with which
/// sign-in that is (`signingIn`, as `pb_accounts` has it).
fn signed_in(accounts: &Accounts, result: crate::Result<Step>) -> Value {
    let done = matches!(result, Ok(Step::Done));
    let mut answer = step(result);
    if done {
        answer["account"] = json!(accounts.active());
    } else if let Some(waits) = accounts.waiting_sign_in() {
        answer["signingIn"] = waits.into();
    }
    answer
}

/// Signs in: to an account here already with the same server and email
/// (signing in again), or a new one, which joins the others (up to
/// `accounts::MOST`; `pb_accounts` says how many there are).
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_sign_in(
    server: *const c_char,
    email: *const c_char,
    password: *const c_char,
) -> *mut c_char {
    let (server, email, password) = (text(server), text(email), Zeroizing::new(text(password)));
    with_accounts_waiting(|accounts| {
        let result = accounts.sign_in(&server, &email, &password);
        signed_in(accounts, result)
    })
}

// Personal account recovery (DESIGN.md, "Getting back into a personal account").
fn recovery_result(result: crate::Result<Value>) -> Value {
    match result {
        Ok(mut value) => {
            value["ok"] = true.into();
            value
        }
        Err(e) => failed(e),
    }
}

fn sheet_words(result: crate::Result<Zeroizing<String>>) -> Value {
    recovery_result(
        result.map(|words| json!({"words":words.split_ascii_whitespace().collect::<Vec<_>>()})),
    )
}

// A device name isn't unique. Only an identifier or an explicit session
// end can tell us to remove the account on this device.
fn device_result(
    accounts: &mut Accounts,
    id: &str,
    call: impl FnOnce(&mut App) -> crate::Result<Value>,
) -> Value {
    let mut ended = false;
    let mut answer = on_account(accounts, id, NotLocal::Account, |app| {
        let result = call(app);
        ended = matches!(result, Err(Error::RecoverySessionEnded));
        recovery_result(result)
    });
    if ended || answer["thisDeviceSignedOut"] == true || answer["sessionEnded"] == true {
        accounts.sign_out(id);
        let mut list = accounts_json(accounts);
        answer["thisDeviceSignedOut"] = true.into();
        answer["active"] = list["active"].take();
        answer["accounts"] = list["accounts"].take();
    }
    answer
}

/// Making an account, before its step "If you forget your master password"
/// (DESIGN.md in the meta repo, "Strict: no way back (D54)", "At personal
/// sign-up, a step of its own"; docs/core.md, "Making an account"): checks
/// that a PassBundle server answers at `server`, that `email` is an address
/// and the master password meets the rules for it and `name`
/// (password_rules.rs), and that it isn't in the leaked passwords' list
/// (taken when the service can't be reached, and asked again at the
/// account's first unlock); then makes the account's keys, the slow part,
/// and keeps them in memory, one sign-up at a time: a newer one, or
/// `pb_sign_up_drop`, replaces it, and a slow one that finishes after either
/// is let go (`canceled`). Nothing is sent to the server. `{ok}`, or the
/// first problem (a password's with `field: "password"`, a server's with
/// `field: "server"`).
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_sign_up_prepare(
    server: *const c_char,
    email: *const c_char,
    name: *const c_char,
    password: *const c_char,
) -> *mut c_char {
    let server = text(server);
    let email = text(email);
    let name = text(name);
    let password = Zeroizing::new(text(password));
    out(waiting(|| {
        let mut generation = None;
        let start = accounts_value(|a| {
            generation = Some(a.drop_signup());
            json!({"ok":true})
        });
        let Some(generation) = generation else {
            return start;
        };
        let name = (!name.trim().is_empty()).then_some(name.as_str());
        match crate::signup::PreparedAccount::prepare(server, &email, name, password) {
            Ok(prepared) => accounts_value(|a| done(a.keep_signup(generation, prepared))),
            Err(e) => failed(e),
        }
    }))
}

/// The recovery code for the prepared sign-up's "Keep a way back" (DESIGN.md
/// in the meta repo, "The recovery code (D47.1)", "Making it"): made for its
/// new user key, and checked on the device, the first time; the same sheet
/// each time it's asked again (Back, then Continue), until Strict is picked,
/// `pb_sign_up_forget_code`, or sign-up is left. `{ok, words}`, the 12 words
/// in order. Only the code's proof hash and wrap go with the account; the
/// words never leave the device.
///
/// # Safety
/// No pointers are required.
#[no_mangle]
pub extern "C" fn pb_sign_up_recovery_code() -> *mut c_char {
    with_accounts(|a| sheet_words(a.prepared_signup().and_then(|p| p.sheet_words())))
}

/// Strict was picked, or the person went back past the recovery step
/// ("Going back"): the prepared sheet is forgotten, and nothing of it is
/// sent; the account's keys stay. `{ok}`, with or without a sign-up
/// prepared.
///
/// # Safety
/// No pointers are required.
#[no_mangle]
pub extern "C" fn pb_sign_up_forget_code() -> *mut c_char {
    with_accounts(|a| {
        if let Ok(p) = a.prepared_signup() {
            p.forget_code();
        }
        json!({"ok":true})
    })
}

/// Sends the prepared account with its choice (DESIGN.md in the meta repo,
/// "At personal sign-up, a step of its own"): with `strict`,
/// `keykeeperStrict` and no code; otherwise the code
/// `pb_sign_up_recovery_code` made, which must have been made ("Choose what
/// happens if you forget your master password first."). Then signs in to
/// it: the same answer as `pb_sign_in`, and the second step's setup can
/// follow (`pb_authenticator_start`). A refusal before the server has the
/// account keeps the preparation for another try, with the server's
/// sentence; once it has it, `accountMade`, and the sheet is never sent
/// again.
///
/// # Safety
/// No pointers are required.
#[no_mangle]
pub extern "C" fn pb_sign_up_finish(strict: bool) -> *mut c_char {
    with_accounts_waiting(|a| {
        // As on the original form, identify the server's own refusal.
        let result = a.finish_signup(strict).map_err(|e| match e {
            Error::Recovery(message) => Error::Server(message),
            other => other,
        });
        signed_in(a, result)
    })
}

/// Leaves sign-up: the prepared account's keys, its master password, and
/// its sheet are forgotten, and a slow preparation still running is let go
/// when it finishes. `{ok}`.
///
/// # Safety
/// No pointers are required.
#[no_mangle]
pub extern "C" fn pb_sign_up_drop() -> *mut c_char {
    with_accounts(|a| {
        a.drop_signup();
        json!({"ok":true})
    })
}

/// What a server says about getting back in, before signing in or making an
/// account there (`GET /api/config`'s `keykeeper`; DESIGN.md in the meta
/// repo, "A server that sends no email (R5, decided)"): `{ok, sendsEmail,
/// newDeviceCheck, known}`, for the sign-up step's paths, the confirm on
/// Skip, and whether "I lost my second step" is offered. A server that
/// doesn't say (`known` false) is taken as sending email, with the
/// new-device check on. Nothing is kept. An address that isn't a PassBundle
/// server's is `failed`, with `field: "server"`.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_server_recovery_config(server: *const c_char) -> *mut c_char {
    let server = text(server);
    out(waiting(|| {
        use crate::server::{Device, Server};
        recovery_result(
            Server::new(&server, Device::this_one(&Device::new_identifier()))
                .and_then(|s| s.recovery_config()),
        )
    }))
}

/// The user key's signing key (DESIGN.md in the meta repo, "What the server
/// stores and answers", "The user key's signing key"), which the app asks
/// once the sync after an unlock or a sign-in with the master password is
/// done: the key derived from the open vault, compared with the one the
/// sync carries, and registered with that master password's hash (a fresh
/// challenge, signed `register`) when the server has none or another. Once
/// per such unlock; never after a PIN, biometrics, or single sign-on
/// without the master password, and never without a fresh session. Neither
/// round trip holds the accounts. `{ok, outcome}`: "nothing", "same",
/// "registered", or "failed" with `why`, which the screens needn't show:
/// the next unlock with the master password tries again.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_signing_key_check(account: *const c_char) -> *mut c_char {
    let account = text(account);
    out(waiting(|| {
        let mut call = None;
        let answer = app_value(&account, |app| {
            call = Some(app.signing_call());
            Value::Null
        });
        match call {
            Some(call) => recovery_result(Ok(crate::app::personal::signing_outcome(call))),
            None => answer,
        }
    }))
}

/// What the account's kept sync says about getting back in, read even while
/// it's locked: `{ok, mustChangePassword, recoveryCode, strict,
/// emailStopped, masterPassword, policyLine}`. `mustChangePassword`: "This wasn't me"
/// was used, and the next unlock asks for a new master password before the
/// vault opens; `emailStopped`: say once on this device that the server
/// stopped sending email; `masterPassword`: the account has one (not a
/// member who signs in only with single sign-on); `policyLine`: null, or
/// why the master password it was unlocked with here has to be changed before
/// the vault opens, naming the organizations whose policy it doesn't meet and
/// what's missing (`App::hold_to_policy`). A flag the sync doesn't have is
/// false. Nothing is sent.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_recovery_flags(account: *const c_char) -> *mut c_char {
    let account = text(account);
    with_app_waiting(&account, |app| recovery_result(app.recovery_flags()))
}

/// `pb_recovery_flags`, or `{ok: false, busy: true}` instead of waiting while
/// the core is busy: for the screens as an account unlocks, which then ask
/// `pb_recovery_flags` on an isolate of their own.
///
/// # Safety
/// `account` is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_recovery_flags_now(account: *const c_char) -> *mut c_char {
    let account = text(account);
    with_accounts_now(|accounts| {
        on_account(accounts, &account, NotLocal::Account, |app| {
            recovery_result(app.recovery_flags())
        })
    })
    .unwrap_or_else(|| out(json!({ "ok": false, "busy": true })))
}

/// The account's latest finished recovery, as its latest sign-in's answer
/// carried it (`KeykeeperRecovered`, kept in its folder), for "Your account
/// was recovered on <device> at <time>." with "This wasn't me": `{ok,
/// notice}`, null when there's none, it was this device's own, or this
/// device showed it before (`pb_recovered_notice_seen`); otherwise `{id,
/// kind, device, at, mayAnswer}`, where `mayAnswer` false means the
/// account's sessions have ended since, so "This wasn't me" opens the
/// sign-in history instead ("Settled in the web build"). Nothing is sent.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_recovered_notice(account: *const c_char) -> *mut c_char {
    let account = text(account);
    with_app_waiting(&account, |app| recovery_result(Ok(app.recovered_notice())))
}

/// The notice `pb_recovered_notice` answered with this `id` was shown: this
/// device doesn't show it again, whatever later sign-ins carry. Any other id
/// changes nothing. `{ok}`.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_recovered_notice_seen(
    account: *const c_char,
    id: *const c_char,
) -> *mut c_char {
    let account = text(account);
    let id = text(id);
    with_app_waiting(&account, |app| done(app.recovered_notice_seen(&id)))
}

/// "This wasn't me" for another device's recovery of the account (`POST
/// /api/keykeeper/recovered/<id>/not-me`; "Settled in the web build"): the
/// server signs that device out, has every device ask for a new master
/// password at its next unlock (kept here too, as `pb_recovery_flags`'s
/// `mustChangePassword`), and cancels what waits. `{ok, signedOut (the
/// device, in the server's words), mustChangePassword, newPasswordSet}`.
/// Where the server says this device's session ended, the account is signed
/// out here as `pb_sign_out` does, and the answer has
/// `thisDeviceSignedOut`, with `active` and `accounts` as `pb_accounts`
/// says them.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_recovered_not_me(
    account: *const c_char,
    id: *const c_char,
) -> *mut c_char {
    let account = text(account);
    let id = text(id);
    with_accounts_waiting(|a| device_result(a, &account, |app| app.recovered_not_me(&id)))
}

/// Settings, "Getting back in" (DESIGN.md in the meta repo, "In Settings";
/// `GET /api/keykeeper/recovery`): `{ok, code, waits, strict, sendsEmail,
/// organizationRecovery, waitingFor, onlyOwnerOf, legacyTakeover}`, checked
/// to be whole. `code`:
/// null, or `{createdAt}`; `waits.code` and `waits.secondStep`: each
/// `{hours, lowered}`, `lowered` null or `{hours, takesEffect}` (a lower
/// wait takes effect only after the old one); `strict`: `{on, passkeyOnly,
/// policy, organization, turningOff, passkeyOnlyTurningOff}`, the last two
/// null or `{id, endsAt, mayCancel}`. The two ways in Strict leaves, for
/// its switch's lines ("Strict: no way back (D54)"): `organizationRecovery`,
/// someone in an organization could reset the master password now;
/// `waitingFor`, null or the organization where someone could once it lets
/// the person in; `onlyOwnerOf`, the companies whose account recovery covers
/// everyone but the person, their only owner (all three from `GET
/// /api/keykeeper/way-back`; false, null, and none when the server doesn't
/// say); `legacyTakeover`, a legacy contact can take the account over
/// (upstream's `GET /api/emergency-access/trusted`: one named for Takeover
/// and confirmed, waiting, or approved; false when the server doesn't
/// answer it). Only from a session that signed in with the master password
/// or single sign-on; otherwise the server's sentence. The changes below
/// answer without the last four.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_recovery_settings(account: *const c_char) -> *mut c_char {
    let account = text(account);
    with_app_waiting(&account, |app| recovery_result(app.recovery_settings()))
}

/// Changes the account's waits (DESIGN.md in the meta repo, "Waits"; `PUT
/// /api/keykeeper/recovery/waits`), in whole hours from 0 to 2160, -1 for
/// one left as it is, with the master password typed for it: checked
/// against the open vault first, so a wrong one sends nothing, and sent as
/// its hash. Raising takes effect at once, lowering only after the old wait,
/// as the server keeps them. The same answer as `pb_recovery_settings`, as
/// they are now.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_recovery_set_waits(
    account: *const c_char,
    password: *const c_char,
    code_hours: i32,
    second_step_hours: i32,
) -> *mut c_char {
    let account = text(account);
    let password = Zeroizing::new(text(password));
    with_app_waiting(&account, |app| {
        recovery_result(app.recovery_set_waits(&password, code_hours, second_step_hours))
    })
}

/// "Make a new recovery code" (DESIGN.md in the meta repo, "In Settings"):
/// with the master password typed for it, checked against the open vault
/// first, a new code for the vault's user key, checked on the device, kept
/// in memory with that password's hash until `pb_recovery_new_code_save`
/// sends it, or `pb_recovery_new_code_drop`, locking, or another one forgets
/// it. `{ok, words}`, the 12 words in order, before anything is sent: the
/// sheet is shown, and two of its words typed back, first.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_recovery_new_code(
    account: *const c_char,
    password: *const c_char,
) -> *mut c_char {
    let account = text(account);
    let password = Zeroizing::new(text(password));
    with_app_waiting(&account, |app| {
        sheet_words(app.recovery_new_code(&password))
    })
}

/// Sends the code `pb_recovery_new_code` made (`POST
/// /api/keykeeper/recovery/code`: its proof hash and wrap, with the master
/// password's hash), and forgets it whatever the answer. Once it's saved,
/// the old sheet stops working, and every recovery code request is
/// canceled. The same answer as `pb_recovery_settings`. Refused,
/// `notSaved: true` (the screens add "The recovery code you just wrote down
/// wasn't saved. Your old one still works: keep it."); with no answer, or
/// one that can't be read, `unknown: true` (the web build's review, RW-R1).
/// With none made, "Make a new recovery code first."
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_recovery_new_code_save(account: *const c_char) -> *mut c_char {
    let account = text(account);
    with_app_waiting(&account, |app| match app.recovery_new_code_save() {
        Ok(v) => recovery_result(Ok(v)),
        Err(e) => {
            let field = crate::app::personal::sheet_failure(&e);
            let mut result = failed(e);
            result[field] = json!(true);
            result
        }
    })
}

/// The sheet `pb_recovery_new_code` made was closed without saving: it, and
/// the master password's hash kept with it, are forgotten, and nothing is
/// sent. `{ok}`.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_recovery_new_code_drop(account: *const c_char) -> *mut c_char {
    let account = text(account);
    with_app_waiting(&account, |app| {
        app.recovery_new_code_drop();
        json!({"ok":true})
    })
}

/// "Turn off the recovery code" (`DELETE /api/keykeeper/recovery/code`),
/// with the master password typed for it, checked against the open vault
/// first: the server deletes the code's wrap and proof hash, and cancels
/// every recovery code request. A new sheet waiting to be saved is
/// forgotten. The same answer as `pb_recovery_settings`.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_recovery_code_off(
    account: *const c_char,
    password: *const c_char,
) -> *mut c_char {
    let account = text(account);
    let password = Zeroizing::new(text(password));
    with_app_waiting(&account, |app| {
        recovery_result(app.recovery_code_off(&password))
    })
}

/// Turns Strict on, at once (D54; `PUT /api/keykeeper/recovery/strict`),
/// with the master password typed for it, checked against the open vault
/// first: the server deletes the recovery code and cancels every request. A
/// new sheet waiting to be saved is forgotten. The same answer as
/// `pb_recovery_settings`.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_recovery_strict_on(
    account: *const c_char,
    password: *const c_char,
) -> *mut c_char {
    let account = text(account);
    let password = Zeroizing::new(text(password));
    with_app_waiting(&account, |app| {
        recovery_result(app.recovery_strict_on(&password))
    })
}

/// Starts turning Strict off (`POST /api/keykeeper/recovery/strict/off`),
/// or with `passkey_only` only its "Only a passkey or security key" tick: a
/// request that waits 7 days, with the notices and Cancel every wait has.
/// With the master password typed for it, checked against the open vault
/// first. The same answer as `pb_recovery_settings`, with its `turningOff`
/// (or `passkeyOnlyTurningOff`).
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_recovery_strict_off(
    account: *const c_char,
    password: *const c_char,
    passkey_only: bool,
) -> *mut c_char {
    let account = text(account);
    let password = Zeroizing::new(text(password));
    with_app_waiting(&account, |app| {
        recovery_result(app.recovery_strict_off(&password, passkey_only))
    })
}

/// What's waiting to get into the account, for the prompt over the vault
/// and the OS's notification (DESIGN.md in the meta repo, "Notices and
/// Cancel"; `GET /api/keykeeper/recovery/waiting`), unlocked or locked (a
/// locked one asks with its kept refresh token, as push.rs does): `{ok,
/// data, recent, waits, notice, locationSource, serverDate,
/// emailStoppedShown}`, checked to be whole. `data`: each open request,
/// `{id, kind, stage, startedAt, endsAt, thisDevice, approved, endsTwoStep,
/// mayCancel, device, deviceType, ipAddress, location, organization,
/// itsMe}`; `recent`: what ended lately, `{id, kind, what, at,
/// afterRelease, device, ipAddress, location, canceledBy, mayAnswer,
/// shown, thisDevice}`, `thisDevice` for a recovery this device finished;
/// `notice`: the server's line when it stopped sending email; `serverDate`,
/// to correct this device's clock. `itsMe`, `shown`, and
/// `emailStoppedShown` say what this device answered already
/// (`pb_recovery_seen`). The app is held only to get the session and to
/// read the answer, never while the server is asked, as the sign-in
/// requests are asked: the screens ask this every 10 seconds. Where the
/// device keeps no refresh token beside the vault (the Mac), a locked
/// account is `signedOut` with nothing sent.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_recovery_waiting(account: *const c_char) -> *mut c_char {
    let account = text(account);
    out(waiting(|| {
        let mut prep = None;
        let asked = app_value(&account, |app| match app.push_prep() {
            Ok(p) => {
                prep = Some(p);
                Value::Null
            }
            Err(e) => failed(e),
        });
        let Some(prep) = prep else {
            return asked;
        };
        // The server, with the core let go: a session refreshed first is
        // handed back after.
        let fetched = match prep.call(None) {
            Ok((call, refreshed)) => {
                if let Some(refreshed) = &refreshed {
                    let _ = app_value(&account, |app| {
                        app.push_refreshed(&prep, refreshed);
                        Value::Null
                    });
                }
                call.recovery_waiting()
            }
            Err(e) => Err(e),
        };
        app_value(&account, |app| {
            recovery_result(app.recovery_waiting_read(fetched))
        })
    }))
}

/// The prompt or a line over the vault was answered on this device, so it
/// isn't shown here again (DESIGN.md in the meta repo, "Notices and
/// Cancel"), kept in the account's folder, locked or not: `what` is
/// "itsMe" for an open request's prompt (its `id`), "emailStopped" for the
/// line about email (`id` empty), or an ended one's `what` ("finished",
/// "canceled", "not-deleted", "wrong-second-step") for its line. `{ok}`.
/// Nothing is sent.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_recovery_seen(
    account: *const c_char,
    id: *const c_char,
    what: *const c_char,
) -> *mut c_char {
    let (account, id, what) = (text(account), text(id), text(what));
    with_app(&account, |app| done(app.recovery_seen(&id, &what)))
}

/// How many requests to get into the account the app's last waiting list
/// had that weren't this device's own, less those answered "It's me" here,
/// `{ok, waiting}`, a number only. Read from the account's folder, locked
/// or not; nothing is sent (`pb_recovery_waiting_now` asks first).
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_recovery_waiting_kept(account: *const c_char) -> *mut c_char {
    caught(|| recovery_waiting_kept(&text(account)))
}

/// `pb_recovery_waiting_kept`, and the count `recovery_waiting_now` gives.
pub(crate) fn recovery_waiting_kept(account: &str) -> Value {
    app_value(account, |app| {
        recovery_result(Ok(app.recovery_waiting_kept()))
    })
}

/// For the phones' autofill right after it unlocks ("Notices and Cancel":
/// at every unlock, autofill's too, the device asks first and shows the
/// prompt; the line is "Someone is getting back into your account", with
/// Review): asks the server what's waiting (`GET
/// /api/keykeeper/recovery/waiting`, with the session the unlock opened),
/// then counts the requests that aren't this device's own, less those
/// answered "It's me" here: `{ok, waiting, asked}`, a number only, `asked`
/// false when the server couldn't be asked within 5 seconds (offline,
/// signed out, slow, no session on this device), when the count is what the
/// app last heard. The core is held only to take what asking needs and to
/// read the answer: the session is refreshed without it (`PushPrep`), and
/// given back only to the same open vault, so every other call goes on
/// meanwhile. It never opens the core's accounts (iOS's extension may have
/// closed them), and beside the app it keeps nothing of the answer. Waits
/// on the network: never on a phone's main thread.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_recovery_waiting_now(account: *const c_char) -> *mut c_char {
    let account = text(account);
    out(waiting(|| recovery_waiting_now(&account)))
}

/// `pb_recovery_waiting_now`, for Android's autofill too (android.rs).
pub(crate) fn recovery_waiting_now(account: &str) -> Value {
    // What reaching the server takes, the core held only for that, and only
    // where its accounts are open: never opening them (after iOS's
    // `pb_autofill_close`, nothing may open them again in the extension).
    let prep = match open_app(account, |app| app.push_prep()) {
        Ok(Ok(prep)) => prep,
        Ok(Err(_)) => return counted(account, None),
        Err(refused) => return refused,
    };
    // The server, with the core let go, and given up on after a few seconds
    // in all: nothing waits on it (ending the iPhone's request waits for
    // it), and the fill screens go on meanwhile. A session it refreshed goes
    // back to the same open vault only.
    let asked = catch_unwind(AssertUnwindSafe(|| -> Option<crate::Result<Value>> {
        let by = std::time::Instant::now() + AUTOFILL_ASKS_FOR;
        let left = || by.saturating_duration_since(std::time::Instant::now());
        let (call, refreshed) = prep.call(Some(left())).ok()?;
        if let Some(refreshed) = &refreshed {
            open_app(account, |app| app.push_refreshed(&prep, refreshed)).ok()?;
        }
        let left = left();
        if left.is_zero() {
            return None;
        }
        Some(call.recovery_waiting_within(left))
    }))
    .ok()
    .flatten();
    counted(account, asked)
}

/// Autofill's count, read under the core again: from the answer itself
/// (`asked`), since beside the app (the iPhone's extension) nothing of it is
/// kept, or, with none, from what the app last heard. `{ok, waiting,
/// asked}`.
fn counted(account: &str, asked: Option<crate::Result<Value>>) -> Value {
    let counted = open_app(account, |app| {
        let read = asked.map(|fetched| app.recovery_waiting_read(fetched));
        match read {
            Some(Ok(list)) => {
                let mut v = app.recovery_waiting_count(&list);
                v["asked"] = true.into();
                v
            }
            _ => {
                let mut v = app.recovery_waiting_kept();
                v["asked"] = false.into();
                v
            }
        }
    });
    match counted {
        Ok(v) => recovery_result(Ok(v)),
        Err(refused) => refused,
    }
}

/// How long autofill's ask after an unlock gives the server, its session's
/// refresh and the list together: after that, what the app last heard
/// counts.
const AUTOFILL_ASKS_FOR: std::time::Duration = std::time::Duration::from_secs(5);

/// `app_value`, but only where the accounts are open: it never opens them,
/// as every other call does (`on_accounts`). Refused, as the screens read a
/// refusal, for a local vault's id, and as signed out where the accounts
/// aren't open or the account isn't here.
fn open_app<T>(account: &str, call: impl FnOnce(&mut App) -> T) -> std::result::Result<T, Value> {
    catch_unwind(AssertUnwindSafe(|| {
        let (mut guard, asked) = take_accounts();
        let Some(accounts) = guard.as_mut() else {
            return Err(failed(Error::SignedOut));
        };
        notices(accounts);
        if accounts.is_local(account) {
            return Err(NotLocal::Account.refused());
        }
        let value = accounts.app(account).map(call);
        notices(accounts);
        relock(accounts, asked);
        value.ok_or_else(|| failed(Error::SignedOut))
    }))
    .unwrap_or_else(|_| Err(json!({ "ok": false, "error": STOPPED })))
}

/// "Cancel it" (`POST /api/keykeeper/recovery/requests/<id>/cancel`), from
/// any of the account's sessions: `{ok, canceled, id, kind, device,
/// afterRelease}`, `afterRelease` meaning the device that asked already had
/// the vault's key (`pb_recovery_after_cancel` says what to offer). An id
/// that isn't one is refused before anything is sent; one the server
/// doesn't have, or a policy's, is its sentence.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_recovery_cancel(
    account: *const c_char,
    id: *const c_char,
) -> *mut c_char {
    let account = text(account);
    let id = text(id);
    with_app_waiting(&account, |app| recovery_result(app.recovery_cancel(&id)))
}

/// What to say and offer after a Cancel (DESIGN.md in the meta repo, "After
/// a Cancel, the fix for what it shows"), by the request's `kind` and the
/// `device` that asked: `{ok, sentence, action}`, `action` being "newCode",
/// "changePassword", "signOutDevice", "keyChange" (whatever the kind, with
/// `after_release`), or null. Nothing is sent or kept.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_recovery_after_cancel(
    kind: *const c_char,
    device: *const c_char,
    after_release: bool,
) -> *mut c_char {
    let kind = text(kind);
    let device = text(device);
    caught(|| {
        recovery_result(Ok(crate::app::personal::after_cancel(
            &kind,
            &device,
            after_release,
        )))
    })
}

/// Sign-in history (DESIGN.md in the meta repo, "Sign-in history and 'This
/// wasn't me'"; `GET /api/keykeeper/sign-ins`): `{ok, signedIn, data,
/// keptDays, locationSource}`, checked to be whole. `signedIn`: each device
/// signed in now, `{deviceIdentifier, device, deviceType, thisDevice,
/// canSignOut, signedIn, lastUsed}`; `data`: each sign-in in the last
/// `keptDays`, `{id, date, how, deviceIdentifier, device, deviceType,
/// thisDevice, canSignOut, ipAddress, location}`.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_sign_ins(account: *const c_char) -> *mut c_char {
    let account = text(account);
    with_app_waiting(&account, |app| recovery_result(app.sign_ins()))
}

/// "Sign out this device", from the sign-in history (`POST
/// /api/keykeeper/sign-ins/<deviceIdentifier>/sign-out`): `{ok, signedOut
/// (the device, in the server's words), thisDeviceSignedOut}`. When it's
/// this device, by its identifier (a name isn't unique), or the server says
/// this session ended, the account is signed out here too, as `pb_sign_out`
/// does, and the answer has `active` and `accounts`, as `pb_accounts` says
/// them.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_sign_out_device(
    account: *const c_char,
    device_identifier: *const c_char,
) -> *mut c_char {
    let account = text(account);
    let device_identifier = text(device_identifier);
    with_accounts_waiting(|a| {
        device_result(a, &account, |app| app.sign_out_device(&device_identifier))
    })
}

/// Whether to show "Check your second step still works" over the vault
/// (DESIGN.md in the meta repo, "Two-step login at sign-up (D47.2)", "The
/// check-up, a week later"; `GET /api/keykeeper/two-step-checkup`): `{ok,
/// due, providers, securityKey, securityKeyWhyNot}`, `due` false for the
/// rest of the day after "Not now" (`pb_two_step_checkup_not_now`),
/// `providers` the methods it can check, and how this device reaches a
/// security key (or why it can't), as a sign-in's offer says it.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_two_step_checkup(account: *const c_char) -> *mut c_char {
    let account = text(account);
    with_app_waiting(&account, |app| recovery_result(app.two_step_checkup()))
}

/// "Not now" on the check-up: it isn't due again on this device until
/// tomorrow (today's date, kept in the account's folder). `{ok}`.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_two_step_checkup_not_now(account: *const c_char) -> *mut c_char {
    let account = text(account);
    with_app_waiting(&account, |app| done(app.two_step_checkup_not_now()))
}

/// The check-up's "Check it" with a code (`POST
/// /api/keykeeper/two-step-checkup`, `provider` and `token` as a sign-in
/// sends them: an authenticator app's trimmed, a YubiKey's read as the key
/// types it, refused before anything is sent when it can't be one): `{ok,
/// works}`, a wrong code being `works: false`, not a refusal. A refusal
/// never quotes the code. A security key's check goes
/// through `pb_two_step_checkup_key_request` and
/// `pb_two_step_checkup_key_answer`.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_two_step_checkup_answer(
    account: *const c_char,
    provider: u8,
    token: *const c_char,
) -> *mut c_char {
    let account = text(account);
    let token = Zeroizing::new(text(token));
    with_app_waiting(&account, |app| {
        recovery_result(app.two_step_checkup_answer(provider, &token))
    })
}

/// Prepares the check-up's security key check: a challenge of its own from
/// the server, kept apart from a sign-in's and a recovery's, for
/// `pb_two_step_checkup_key_answer`. `{ok}`.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_two_step_checkup_key_request(account: *const c_char) -> *mut c_char {
    let account = text(account);
    with_app_waiting(&account, |app| done(app.checkup_key_request()))
}

/// Asks the security key for the check `pb_two_step_checkup_key_request`
/// prepared, without the accounts while the key waits for the person (with
/// the PIN the person typed after the key asked for one: `pin` empty for
/// none, and on its last try only with `last_try`), then sends its answer as
/// provider 7. `{ok, works}`, or `securityKeyPin` (`failed`) when the key
/// asks for its PIN. A check prepared since in its place is `canceled`.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_two_step_checkup_key_answer(
    account: *const c_char,
    pin: *const c_char,
    last_try: bool,
) -> *mut c_char {
    let account = text(account);
    let pin = Zeroizing::new(text(pin));
    out(waiting(|| {
        let mut request = None;
        let asked = accounts_value(|a| {
            on_account(a, &account, NotLocal::Account, |app| {
                match app.checkup_request() {
                    Ok(r) => {
                        request = Some(r);
                        json!({"ok":true})
                    }
                    Err(e) => failed(e),
                }
            })
        });
        let Some(request) = request else { return asked };
        let pin = if pin.is_empty() {
            None
        } else {
            match crate::security_key::Pin::new(&pin, last_try) {
                Ok(p) => Some(p),
                Err(e) => return failed(e),
            }
        };
        let answer = match crate::security_key::ask(&request, pin.as_ref()) {
            Ok(answer) => answer,
            Err(e) => return failed(e),
        };
        accounts_value(|a| {
            on_account(a, &account, NotLocal::Account, |app| {
                recovery_result(app.checkup_key_answer(&request, &answer))
            })
        })
    }))
}

/// "Skip for now" at sign-up's second step: today's date, kept in the
/// account's folder on this device, for the line shown a week later in
/// place of the nudge ("A week after skipping"). `{ok}`.
///
/// # Safety
/// The pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_two_step_skipped(account: *const c_char) -> *mut c_char {
    let account = text(account);
    with_app_waiting(&account, |app| done(app.two_step_skipped()))
}

/// For the app's tests (the test-hooks feature, never a release): whether
/// `words`, the sheet the screens showed, are the code sign-up sent
/// (`proof`, its proof hash, and `wrap`, as the server got them), and open
/// the signed-in account's user key. `{ok}`, true when all of that holds.
///
/// # Safety
/// All pointers are null or NUL-terminated UTF-8 strings valid for the call.
#[cfg(feature = "test-hooks")]
#[no_mangle]
pub unsafe extern "C" fn pb_test_signup_sheet(
    account: *const c_char,
    words: *const c_char,
    proof: *const c_char,
    wrap: *const c_char,
) -> *mut c_char {
    use crate::recovery_code::{open_wrap, proof_hash, read, secrets};
    let account = text(account);
    let words = Zeroizing::new(text(words));
    let proof = text(proof);
    let wrap = text(wrap);
    with_app(&account, |app| {
        let matches = read(&words)
            .ok()
            .and_then(|code| secrets(&Zeroizing::new(code)).ok())
            .filter(|s| proof_hash(&s.proof) == proof)
            .and_then(|s| open_wrap(&wrap, &s.wrap_key).ok())
            .is_some_and(|key| app.vault().is_some_and(|v| v.user_key() == &key));
        json!({"ok":matches})
    })
}

/// The second step's setup after sign-up is over (set up, skipped, or
/// left): the master password's hash it was kept with, and an authenticator
/// app's verification token, are wiped. `{ok}`.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_two_step_setup_done(account: *const c_char) -> *mut c_char {
    let account = text(account);
    with_app_waiting(&account, |app| {
        app.two_step_setup_done();
        json!({"ok":true})
    })
}

/// Sets up an authenticator app right after sign-up (R7; `POST
/// /api/two-factor/get-authenticator`, with the master password's hash kept
/// from the sign-up's sign-in): `{ok, key, uri}`, its key (32 base32
/// characters) and its `otpauth://` link with the account's email, for the
/// QR code (`pb_qr`). Refused once one is set up, or when the setup isn't
/// open (`pb_two_step_setup_done`).
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_authenticator_start(account: *const c_char) -> *mut c_char {
    let account = text(account);
    with_app_waiting(&account, |app| recovery_result(app.authenticator_start()))
}

/// The authenticator app's first code, with the key `pb_authenticator_start`
/// gave (`PUT /api/two-factor/authenticator`, with its verification token):
/// once the server takes it, two-step login is on and the setup is over.
/// `{ok}`, with `twoStepRecoveryCode` when the server made the two-step
/// recovery code, to show once. A code it didn't take leaves the setup open
/// for another.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_authenticator_finish(
    account: *const c_char,
    key: *const c_char,
    code: *const c_char,
) -> *mut c_char {
    let account = text(account);
    let key = Zeroizing::new(text(key));
    let code = Zeroizing::new(text(code));
    with_app_waiting(&account, |app| {
        recovery_result(app.authenticator_finish(&key, &code))
    })
}

/// A link's QR code, made on this device (qr.rs: byte mode, level M,
/// versions 1 to 10), for the authenticator app's key: `{ok, size,
/// modules}`, `modules` the rows from the top, each module 1 for dark and 0
/// for light, with no quiet zone. Nothing is sent or kept.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_qr(input: *const c_char) -> *mut c_char {
    let input = Zeroizing::new(text(input));
    caught(|| {
        recovery_result(
            crate::qr::encode(&input)
                .map(|modules| json!({"size":modules.len(),"modules":modules})),
        )
    })
}

/// Changes the account's master password (DESIGN.md in the meta repo,
/// "Master password rules (D47.3)"; `POST /api/accounts/password`): the
/// current one checked against the open vault first; the new one by the
/// rules for the account's email and name, the organizations' policy in its
/// sync, and the leaked passwords' check (taken when the service can't be
/// reached, and asked again at the next unlock); then the same user key
/// under the new master key, with the account's KDF settings. Once the
/// server has it, the account locks, its refresh token and PIN go, and it
/// signs in again with the new one: the same answer as `pb_sign_in`
/// (two-step login may follow), and `changed`: whether the server has the
/// new one, "yes", "no", or "unsure" (`Took`).
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_change_master_password(
    account: *const c_char,
    current: *const c_char,
    new: *const c_char,
) -> *mut c_char {
    let account = text(account);
    let current = Zeroizing::new(text(current));
    let new = Zeroizing::new(text(new));
    with_accounts_waiting(|a| {
        if a.is_local(&account) {
            return NotLocal::Account.refused();
        }
        match a.change_master_password(&account, &current, &new) {
            Ok(step) => {
                let mut answer = signed_in(a, Ok(step));
                answer["changed"] = Took::Yes.name().into();
                answer
            }
            Err(not) => {
                let mut answer = failed(not.why);
                answer["changed"] = not.took.name().into();
                answer
            }
        }
    })
}

// A new master password from a device that still unlocks (app/
// unlocked_reset.rs; DESIGN.md in the meta repo, "A device that still
// unlocks (D47.5)", its first part: every reset on the recovery code's
// wait), from an account's open vault, after the unlock made for it (its
// PIN, its biometrics' prompt that says "Set a new master password", or
// Windows Hello's own). In memory only, until it's saved or left, or the
// account locks. A refusal is `failed`'s, with `field` "emailCode" for the
// code by email's, "password" for the new master password's (the rules,
// the leaked passwords' check, and the organization's policy), and
// "secondStep" for the second step's.

/// A reset's refusal, with the field it's about.
fn reset_failed(e: Error) -> Value {
    let field = match &e {
        Error::Recovery(words) if crate::app::EMAIL_CODE_REFUSALS.contains(&words.as_str()) => {
            Some("emailCode")
        }
        Error::Recovery(words) if words.starts_with("Your organization requires") => {
            Some("password")
        }
        Error::WrongCode | Error::TwoStep(_) => Some("secondStep"),
        _ => None,
    };
    let mut answer = failed(e);
    if let Some(field) = field {
        answer["field"] = field.into();
    }
    answer
}

fn reset_result(result: crate::Result<Value>) -> Value {
    match result {
        Ok(value) => recovery_result(Ok(value)),
        Err(e) => reset_failed(e),
    }
}

fn reset_done(result: crate::Result<()>) -> Value {
    reset_result(result.map(|()| json!({})))
}

/// What a reset's save answered: `stage` "waiting" with the request
/// (`id`, `kind`, `startedAt`, `endsAt`, `unlockedWith`); "secondStep" with
/// the offer again, as `pb_reset_challenge` answers it, when the server
/// asks for the second step again; or "done", saved at once, with where
/// signing in again with the new master password got to, as `pb_sign_in`
/// answers (`ok` false with its `error` when that sign-in didn't finish).
/// A save that failed says in `changed` whether the server may have it all
/// the same: "no" or "unsure" (`Took`).
fn reset_answer(accounts: &Accounts, result: crate::Result<crate::app::ResetSaved>) -> Value {
    use crate::app::ResetSaved;
    match result {
        Ok(ResetSaved::Answer(said)) => recovery_result(Ok(said)),
        Ok(ResetSaved::SignedInAgain(said, step)) => {
            let mut answer = signed_in(accounts, step);
            for (key, value) in said.as_object().into_iter().flatten() {
                answer[key] = value.clone();
            }
            answer
        }
        Err(e) => {
            let took = Took::of(&e);
            let mut answer = reset_failed(e);
            answer["changed"] = took.name().into();
            answer
        }
    }
}

/// A provider as the bridge takes it: a negative number for none.
fn provider_of(provider: i32) -> Option<u8> {
    u8::try_from(provider).ok()
}

/// The PIN typed again while the account is unlocked, as the unlock made
/// for a reset from this device: checked as unlocking checks it, wrong
/// tries counted the same. `{ok}`, or the PIN's refusal with `pinOn`, as
/// `pb_pin_unlock` answers. Nothing is sent.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_reset_confirm_pin(
    account: *const c_char,
    pin: *const c_char,
) -> *mut c_char {
    let account = text(account);
    let pin = Zeroizing::new(text(pin));
    with_app(&account, |app| match app.confirm_reset_with_pin(&pin) {
        Ok(()) => json!({ "ok": true }),
        Err(e) => {
            let mut answer = failed(e);
            answer["pinOn"] = json!(app.pin_status() == crate::app::PinStatus::On);
            answer
        }
    })
}

/// The reset's challenge (`POST /api/keykeeper/password/without-current/
/// challenge`): the first one within two minutes of the unlock made for it,
/// any after it with the same reset. `send_code` sends another code by
/// email; `provider` 1 sends the email method's code where it goes to
/// another address (a negative number for none). `{ok, secondStep,
/// providers, email, yubikeyNfc, securityKey, securityKeyWhyNot, emailTo,
/// emailSent, emailExpiresAt, sendsEmail, waitHours, unlockedWith}`,
/// `unlockedWith` being "pin", "windowsHello", or "biometric", and
/// `providers` empty where the reset's own code by email stands for the
/// second step. Never the challenge.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_reset_challenge(
    account: *const c_char,
    send_code: bool,
    provider: i32,
) -> *mut c_char {
    let account = text(account);
    with_app_waiting(&account, |app| {
        reset_result(app.reset_challenge(send_code, provider_of(provider)))
    })
}

/// The code from the reset's email, kept for the save. `{ok}`. Nothing is
/// sent.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_reset_email_code(
    account: *const c_char,
    code: *const c_char,
) -> *mut c_char {
    let account = text(account);
    let code = Zeroizing::new(text(code));
    with_app(&account, |app| reset_done(app.reset_email_code(&code)))
}

/// The reset's new master password, checked (our rules for the account's
/// email and name, the organizations' policy, the leaked passwords' check)
/// and kept for the save with the user key under it. `{ok}`.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_reset_new_password(
    account: *const c_char,
    password: *const c_char,
) -> *mut c_char {
    let account = text(account);
    let password = Zeroizing::new(text(password));
    with_app_waiting(&account, |app| {
        reset_done(app.reset_new_password(&password))
    })
}

/// The reset's save (`POST /api/keykeeper/password/without-current`),
/// signed over the latest challenge, with the email's code and the new
/// master password kept, and a typed second step: `provider` 0, 1, or 3
/// with its `token`, or a negative number where the challenge asked none.
/// As `reset_answer` says.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_reset_save(
    account: *const c_char,
    provider: i32,
    token: *const c_char,
) -> *mut c_char {
    let account = text(account);
    let token = Zeroizing::new(text(token));
    with_accounts_waiting(|a| {
        if a.is_local(&account) {
            return NotLocal::Account.refused();
        }
        let result = a.reset_save(&account, |app| {
            app.reset_save(provider_of(provider), &token)
        });
        reset_answer(a, result)
    })
}

/// Prepares the reset's security key check: a fresh challenge, whose
/// WebAuthn request is the reset's own, for `pb_reset_key_answer`. `{ok}`.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_reset_key_request(account: *const c_char) -> *mut c_char {
    let account = text(account);
    with_app_waiting(&account, |app| reset_done(app.reset_key_request()))
}

/// Asks the security key for the check `pb_reset_key_request` prepared,
/// without the accounts while the key waits for the person (with the PIN
/// the person typed after the key asked for one: `pin` empty for none, and
/// on its last try only with `last_try`), then saves with its answer as
/// provider 7, at once. As `reset_answer` says, or `securityKeyPin`
/// (`failed`) when the key asks for its PIN. A check prepared since in its
/// place is `canceled`.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_reset_key_answer(
    account: *const c_char,
    pin: *const c_char,
    last_try: bool,
) -> *mut c_char {
    let account = text(account);
    let pin = Zeroizing::new(text(pin));
    out(waiting(|| {
        let mut request = None;
        let asked = accounts_value(|a| {
            on_account(a, &account, NotLocal::Account, |app| {
                match app.reset_key_pending() {
                    Ok(r) => {
                        request = Some(r);
                        json!({"ok":true})
                    }
                    Err(e) => reset_failed(e),
                }
            })
        });
        let Some(request) = request else { return asked };
        let pin = if pin.is_empty() {
            None
        } else {
            match crate::security_key::Pin::new(&pin, last_try) {
                Ok(p) => Some(p),
                Err(e) => return reset_failed(e),
            }
        };
        let answer = match crate::security_key::ask(&request, pin.as_ref()) {
            Ok(answer) => answer,
            Err(e) => return reset_failed(e),
        };
        accounts_value(|a| {
            let result = a.reset_save(&account, |app| app.reset_key_answer(&request, &answer));
            reset_answer(a, result)
        })
    }))
}

/// Duo's Universal Prompt address for the reset, from a fresh challenge,
/// for the browser: `{ok, url}`.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_reset_duo_address(account: *const c_char) -> *mut c_char {
    let account = text(account);
    with_app_waiting(&account, |app| {
        reset_result(app.reset_duo_address().map(|url| json!({ "url": url })))
    })
}

/// The reset's save with Duo's answer, the link the browser hands back
/// (`passbundle://duo-callback?...`), checked against the reset's Duo
/// state. As `reset_answer` says.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_reset_duo_finish(
    account: *const c_char,
    link: *const c_char,
) -> *mut c_char {
    let account = text(account);
    let link = Zeroizing::new(text(link));
    with_accounts_waiting(|a| {
        if a.is_local(&account) {
            return NotLocal::Account.refused();
        }
        let result = a.reset_save(&account, |app| app.reset_duo_finish(&link));
        reset_answer(a, result)
    })
}

/// The screens left the reset: what it kept in memory (the challenge, the
/// email's code, the new master password) goes. `{ok}`.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_reset_leave(account: *const c_char) -> *mut c_char {
    let account = text(account);
    with_app(&account, |app| {
        app.reset_leave();
        json!({ "ok": true })
    })
}

/// Whether the lock screen asks for the master password this time where a
/// PIN, biometrics, or Windows Hello is on ("Do you still remember it",
/// remember_check.rs: 3 days after the account's first unlock here or a
/// new master password, a month after that, then every three months):
/// `{ok, due}`, read from the account's folder, locked or not. Nothing is
/// sent.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_remember_check(account: *const c_char) -> *mut c_char {
    let account = text(account);
    with_app(&account, |app| recovery_result(app.remember_check()))
}

/// `pb_remember_check`, or `{ok: false, busy: true}` instead of waiting while
/// the app is busy with a slower call: for the lock screen as it opens,
/// which then asks for the master password until `pb_remember_check` says.
///
/// # Safety
/// `account` is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_remember_check_now(account: *const c_char) -> *mut c_char {
    let account = text(account);
    with_accounts_now(|accounts| {
        on_account(accounts, &account, NotLocal::Account, |app| {
            recovery_result(app.remember_check())
        })
    })
    .unwrap_or_else(|| out(json!({ "ok": false, "busy": true })))
}

/// "Not now" to the check: it asks again in a day. `{ok}`.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_remember_check_not_now(account: *const c_char) -> *mut c_char {
    let account = text(account);
    with_app(&account, |app| done(app.remember_check_not_now()))
}

/// "Not now" on the line a week after skipping the second step at sign-up
/// (`twoStepSkipped` in `pb_sync`'s answer): the skip is let go on this
/// device, and the usual nudge goes on. `{ok}`. Nothing is sent.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_two_step_skipped_not_now(account: *const c_char) -> *mut c_char {
    let account = text(account);
    with_app(&account, |app| {
        app.two_step_skipped_not_now();
        json!({ "ok": true })
    })
}

// Getting back into an account from this device (getting_back.rs; DESIGN.md
// in the meta repo, "The recovery code (D47.1)", "Using it", and "A lost
// second step (D47.4)"): by server and email, never an account's id, since
// the account may not be on this device. Each step's answer is a stage for
// the screens, `{ok, stage, ...}`: "secondStep" (as `pb_sign_in`'s
// `twoFactor`: `providers`, only 0 and 7, `email` null, `yubikeyNfc` false,
// `securityKey`, `securityKeyWhyNot`, and `lostSecondStep`, whether "I lost
// my second step too" may be offered), "email" (`id`, `kind`, `emailTo`,
// masked, `expiresAt`, and `keptHere`), "waiting" (`id`, `kind`,
// `startedAt`, `endsAt`, `endsTwoStep`, and `keptHere`: false when this
// device keeps the request in memory only, so closing PassBundle ends it
// here), or "opened" (after the wait, the vault opened for the finishing
// screens). Never the request's token, the proof, or a session. A refusal is
// `failed`'s, with the server's sentence or the core's.

/// A step that can end in a sign-in: its stage, or where the sign-in got
/// to, as `pb_sign_in` answers.
fn came(accounts: &Accounts, result: crate::Result<crate::accounts::Came>) -> Value {
    match result {
        Ok(crate::accounts::Came::Stage(stage)) if stage["ok"] == false => stage,
        Ok(crate::accounts::Came::Stage(stage)) => recovery_result(Ok(stage)),
        Ok(crate::accounts::Came::Step(step)) => signed_in(accounts, Ok(step)),
        Err(e) => failed(e),
    }
}

/// "Forgot your master password?", "Use my recovery code" (DESIGN.md in
/// the meta repo, "Using it", step 2): the words read as the sheet has them
/// (each refusal's own sentence, and nothing sent until they check out),
/// then the first step of the recovery code's grant for the account at
/// `server` with `email`, with this device's identifier, type, and name, as
/// a sign-in sends them; `lost_second_step` adds "I lost my second step too"
/// (offered only where a second step stage said `lostSecondStep`, and
/// `pb_server_recovery_config` says the server sends email). The proof stays
/// in memory until the wait starts or `pb_recovery_leave`; the words are
/// never kept. A request in memory from before is replaced. Answers the
/// stage it got to (above): the second step, the email code, or, on a server
/// that sends no email, the wait. From the email stage on, the request is
/// kept on this device by server and email (`pb_recovery_kept`).
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_recovery_start(
    server: *const c_char,
    email: *const c_char,
    words: *const c_char,
    lost_second_step: bool,
) -> *mut c_char {
    let (server, email) = (text(server), text(email));
    let words = Zeroizing::new(text(words));
    with_accounts_waiting(|a| {
        recovery_result(a.recovery_start(&server, &email, &words, lost_second_step))
    })
}

/// The second step that counts, at the recovery code's second step stage
/// (step 3): the first step's fields again with `provider` and `token`, an
/// authenticator app's code (0); a security key's answer (7) comes through
/// `pb_recovery_key_answer`. Any other provider is refused before anything
/// is sent, and a remembered device's token or a two-step recovery code is
/// never sent here. Answers the next stage; a code the server didn't take is
/// `failed` in the sign-in's words, and the stage stays for another try
/// (the server ends the request after 5 wrong ones).
///
/// # Safety
/// `token` is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_recovery_second_step(
    provider: u8,
    token: *const c_char,
) -> *mut c_char {
    let token = Zeroizing::new(text(token));
    with_accounts_waiting(|a| recovery_result(a.recovery_second_step(provider, &token)))
}

/// Prepares the security key's check for the recovery code's second step
/// stage, from the stage's `TwoFactorProviders2["7"]`, with a fresh
/// challenge (the first step sent again) when the last was tried or is a
/// few minutes old. `{ok}` once it's ready for `pb_recovery_key_answer`; or,
/// when that fresh first step went past the second step, its stage.
#[no_mangle]
pub extern "C" fn pb_recovery_key_request() -> *mut c_char {
    with_accounts_waiting(|a| match a.recovery_key_request() {
        Ok(None) => json!({ "ok": true }),
        Ok(Some(stage)) => recovery_result(Ok(stage)),
        Err(e) => failed(e),
    })
}

/// Asks the security key for the check `pb_recovery_key_request` prepared
/// (with the PIN the person typed, when the key asked for one: `pin` empty
/// for none, and on its last try only with `last_try`), without the
/// accounts while the key waits for the person, then sends its answer as
/// the second step (7). Answers the next stage, or `securityKeyPin` when the
/// key asks for its PIN (`failed`). The PIN is in memory for this call only.
///
/// # Safety
/// `pin` is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_recovery_key_answer(pin: *const c_char, last_try: bool) -> *mut c_char {
    let pin = Zeroizing::new(text(pin));
    out(waiting(|| {
        let mut request = None;
        let asked = accounts_value(|a| match a.recovery_key_pending() {
            Ok(r) => {
                request = Some(r);
                json!({ "ok": true })
            }
            Err(e) => failed(e),
        });
        let Some(request) = request else { return asked };
        let pin = if pin.is_empty() {
            None
        } else {
            match crate::security_key::Pin::new(&pin, last_try) {
                Ok(p) => Some(p),
                Err(e) => return failed(e),
            }
        };
        let answer = match catch_unwind(AssertUnwindSafe(|| {
            crate::security_key::ask(&request, pin.as_ref())
        })) {
            Ok(Ok(answer)) => answer,
            Ok(Err(e)) => return failed(e),
            Err(_) => return json!({ "ok": false, "error": STOPPED }),
        };
        accounts_value(|a| recovery_result(a.recovery_key_answer(&request, &answer)))
    }))
}

/// "I lost my second step too" (L-k), at the recovery code's second step
/// stage: the first step again with `keykeeperLostSecondStep=start`. The
/// request then waits at least 7 days and ends with two-step login off. The
/// server says why where it isn't for this account (a server that sends no
/// email, a two-step rule), and the stage stays. Answers the next stage.
#[no_mangle]
pub extern "C" fn pb_recovery_lost_second_step() -> *mut c_char {
    with_accounts_waiting(|a| recovery_result(a.recovery_lost_second_step()))
}

/// The email's code at a request's email stage (step 4): the 8 digits
/// (checked first), or "" for another code (at most 3 in all). On the
/// recovery code's grant, with the request's id and token; on a lost second
/// step's, with the password sign-in waiting for its second step, which the
/// wait then gives up (the master password is typed again at its end,
/// `pb_lost_second_step_finish`). Answers the next stage (the email stage
/// again, or the wait, kept by server and email); the server's refusals
/// ("That code didn't work. Check the email and try again." and the like,
/// 429s included) are its sentences, and leave the stage for another try.
///
/// # Safety
/// `code` is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_recovery_email_code(code: *const c_char) -> *mut c_char {
    let code = Zeroizing::new(text(code));
    with_accounts_waiting(|a| {
        let result = a.recovery_email_code(&code);
        came(a, result)
    })
}

/// The request this device keeps for the account at `server` with
/// `email`, for the sign-in screen ("You're getting back into this account.
/// Your vault opens on December 18 at 10:41.") and the waiting page:
/// `{ok, kept}`, with `kept` null when there's none, or `{id, kind ("code" or
/// "second-step"), startedAt, endsAt, endsTwoStep, released, keptHere}`
/// (`released`: what its release gave is kept here, so the words alone go
/// on). Read from what's kept alone, without asking the server or opening
/// what's sealed; what's past its end is swept first.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_recovery_kept(
    server: *const c_char,
    email: *const c_char,
) -> *mut c_char {
    let (server, email) = (text(server), text(email));
    with_accounts(|a| json!({ "ok": true, "kept": a.recovery_kept(&server, &email) }))
}

/// Every request this device keeps, for the app's first screen to offer
/// going back to one: `{ok, kept: [{server, email, kind, endsAt, released,
/// keptHere}]}`. Read and swept as `pb_recovery_kept` is.
#[no_mangle]
pub extern "C" fn pb_recovery_kept_all() -> *mut c_char {
    with_accounts(|a| json!({ "ok": true, "kept": a.recovery_kept_all() }))
}

/// How the request kept for the account at `server` with `email` stands,
/// as its server says (`POST /api/keykeeper/recovery/requests/<id>/status`,
/// with this device's token), for the waiting page: `{ok, id, kind, stage,
/// startedAt, endsAt, message, serverDate, forgotten}`. A canceled or ended
/// one has the server's `message` ("This was canceled from one of your
/// devices or your email.") and is forgotten here (`forgotten`); `serverDate`
/// lets the screens correct this device's clock. One the server no longer
/// has is `failed` with its sentence, and forgotten too.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_recovery_status(
    server: *const c_char,
    email: *const c_char,
) -> *mut c_char {
    let (server, email) = (text(server), text(email));
    with_accounts_waiting(|a| recovery_result(a.recovery_status(&server, &email)))
}

/// Start again: forgets the request this device keeps for the account at
/// `server` with `email`, what its release gave, and its steps in memory.
/// Nothing is sent: on the server it waits until it ends, or is canceled.
/// `{ok}`.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_recovery_forget(
    server: *const c_char,
    email: *const c_char,
) -> *mut c_char {
    let (server, email) = (text(server), text(email));
    with_accounts(|a| {
        a.recovery_forget(&server, &email);
        json!({ "ok": true })
    })
}

/// Coming back after the wait (DESIGN.md in the meta repo, "Using it",
/// steps 6 and 7): the words typed again (read as at the start), and the
/// grant with the request kept for `server` and `email` and the proof.
/// Before its end, the "waiting" stage again. Released, the user key from
/// the words opens the wrap and the account's private keys (their MACs
/// first), or "Your recovery code didn't open your vault." and nothing is
/// kept; then the finishing screens' state goes in memory (the user key,
/// the proof, the recovery session and its challenge, the account's id, KDF
/// settings, and master password policy), and what the release gave is kept
/// with the request until 7 days after it ("Settled in the web build").
/// Released before (a fresh session, after PassBundle was closed, say), the
/// wrap kept here opens with the words; with none kept here it says so, and
/// the request is forgotten. Answers `{ok, stage: "opened"}` or the wait.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_recovery_release(
    server: *const c_char,
    email: *const c_char,
    words: *const c_char,
) -> *mut c_char {
    let (server, email) = (text(server), text(email));
    let words = Zeroizing::new(text(words));
    with_accounts_waiting(|a| recovery_result(a.recovery_release(&server, &email, &words)))
}

/// The new master password, at the end of a recovery (DESIGN.md in the
/// meta repo, "Master password rules (D47.3)", step 8): the rules for the
/// account's email (password_rules.rs; a refusal has `field: "password"`),
/// then its organizations' master password policy as the release or the
/// latest session carried it, then the leaked passwords' check (taken when
/// the service can't be reached, and asked again at the next unlock with
/// it). Then the new master key with the account's own KDF settings, whose
/// login hash and user key wrap wait in memory for `pb_recovery_finish`;
/// the password itself is never kept. `{ok}`, or the first problem.
///
/// # Safety
/// `password` is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_recovery_new_password(password: *const c_char) -> *mut c_char {
    let password = Zeroizing::new(text(password));
    with_accounts_waiting(|a| done(a.recovery_new_password(&password)))
}

/// The new recovery code, at the end of a recovery (step 8): made for the
/// vault's user key the words opened, and checked on the device before it's
/// shown (recovery_code.rs). `{ok, words}`, the 12 words in order, for the
/// sheet, shown and two of its words typed back before `pb_recovery_finish`.
/// A second call replaces it; only the last one made is sent. (Settings'
/// own new code, for an account signed in, is `pb_recovery_new_code`.)
#[no_mangle]
pub extern "C" fn pb_recovery_new_sheet() -> *mut c_char {
    with_accounts(|a| sheet_words(a.recovery_new_sheet()))
}

/// The finish (DESIGN.md in the meta repo, "Finishing"; `POST
/// /api/keykeeper/recovery/finish`): the new master password's hash and the
/// user key under the new master key, the KDF settings, and the new code's
/// proof hash and wrap, signed (purpose `finish`) over the latest recovery
/// session's challenge by the user key's signing key. A session whose 15
/// minutes ran out gets one fresh session, signed again. Saved, this device
/// signs in as a password sign-in does (the account here already, or a new
/// one: the same answer as `pb_sign_in`), and everything of the recovery
/// goes: memory, the kept request, and what its release gave. Saved but not
/// signed in, `{ok: false, saved: true, error}` with the server's sentence,
/// and `sso` (the organization's SSO identifier) or `twoStepRequiredBy` (and
/// `webVault`, where to set two-step login up). Refused, `{ok: false, error,
/// notSaved: true}` ("The recovery code you just wrote down wasn't saved.
/// Your old one still works: keep it."); with no answer, `unknown: true`
/// ("PassBundle couldn't tell whether your new recovery code was saved. Keep
/// both sheets until you can sign in."); either with `ended` when the
/// request is over (canceled, ended), and then forgotten here.
#[no_mangle]
pub extern "C" fn pb_recovery_finish() -> *mut c_char {
    with_accounts_waiting(|a| {
        let result = a.recovery_finish();
        came(a, result)
    })
}

/// Leaves getting back in: drops everything of it in memory (the proof,
/// the second step's offer, the opened user key, the recovery session, the
/// new password's values, the new code), as locking and signing out do (the
/// web build's review, RW-R5). What's kept stays, for coming back. `{ok}`.
#[no_mangle]
pub extern "C" fn pb_recovery_leave() -> *mut c_char {
    with_accounts(|a| {
        a.recovery_leave();
        json!({ "ok": true })
    })
}

/// "I lost my second step" (DESIGN.md in the meta repo, "A lost second
/// step (D47.4)"), from the two-step screen of the password sign-in waiting
/// for its second step, where the server sends email: the password grant
/// again with `keykeeperLostSecondStep=start` and none of two-step login's
/// fields. Answers the "email" stage (`kind: "second-step"`, then
/// `pb_recovery_email_code`, and the wait, `endsTwoStep: true`), kept by the
/// account's server and email; for an account without two-step login, the
/// sign-in, as `pb_sign_in` answers. A refusal (Strict, a server that sends
/// no email, a two-step rule) is the server's sentence, and the sign-in
/// keeps waiting for another way.
#[no_mangle]
pub extern "C" fn pb_lost_second_step_start() -> *mut c_char {
    with_accounts_waiting(|a| {
        let result = a.lost_second_step_start();
        came(a, result)
    })
}

/// After a lost second step's wait: signs in to the account at `server`
/// with `email` and its master password, typed again, with the request kept
/// for them, from the device it was made on. Before its end, the "waiting"
/// stage again; after it, a sign-in, as `pb_sign_in` answers (two-step login
/// is off, and this device's token is kept), and the request is forgotten.
/// A wrong password can be tried again; a canceled or ended request is the
/// server's sentence, and forgotten here.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_lost_second_step_finish(
    server: *const c_char,
    email: *const c_char,
    password: *const c_char,
) -> *mut c_char {
    let (server, email) = (text(server), text(email));
    let password = Zeroizing::new(text(password));
    with_accounts_waiting(|a| {
        let result = a.lost_second_step_finish(&server, &email, &password);
        came(a, result)
    })
}

/// Whether a master password can be an account's, by the rules
/// (password_rules.rs; DESIGN.md in the meta repo, "Master password rules
/// (D47.3)"), for the account with this email and name (either may be
/// empty): `{ok}`, or `{ok: false, error, why}` with the first problem's
/// words and its name. Every rule but the leaked passwords' one, which
/// making the account asks (`pb_sign_up_prepare`). Nothing is kept or sent.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_master_password_check(
    email: *const c_char,
    name: *const c_char,
    password: *const c_char,
) -> *mut c_char {
    let (email, name) = (text(email), text(name));
    let password = Zeroizing::new(text(password));
    out(catch_unwind(AssertUnwindSafe(|| {
        match crate::password_rules::check(&password, given(&email), given(&name)) {
            Ok(()) => json!({ "ok": true }),
            Err(why) => json!({ "ok": false, "error": why.words(), "why": why.name() }),
        }
    }))
    .unwrap_or_else(|_| json!({ "ok": false, "error": STOPPED })))
}

/// A master password to suggest for the account with this email and name
/// (either may be empty): six random words the rules take for it
/// (password_rules.rs, `suggest`). `{ok, password}`, or the words to show
/// when none was found. Nothing is kept.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_master_password_suggest(
    email: *const c_char,
    name: *const c_char,
) -> *mut c_char {
    let (email, name) = (text(email), text(name));
    out(catch_unwind(AssertUnwindSafe(|| {
        match crate::password_rules::suggest(given(&email), given(&name)) {
            Some(suggested) => json!({ "ok": true, "password": suggested.as_str() }),
            None => json!({ "ok": false, "error": crate::password_rules::SUGGESTION_FAILED }),
        }
    }))
    .unwrap_or_else(|_| json!({ "ok": false, "error": STOPPED })))
}

/// Text from the app, or None for empty or white space.
fn given(text: &str) -> Option<&str> {
    Some(text.trim()).filter(|t| !t.is_empty())
}

/// A master password set here that couldn't be checked against leaked
/// passwords when it was (pwned_passwords.rs) is asked about at the next
/// unlock with it, once: the app calls this once the unlock's own sync is
/// done. `{ok, leaked}`: whether the vault says "Your master password is in
/// a list of leaked passwords. Change it." (password_rules.rs,
/// `LEAKED_LATER`), which `pb_master_password_leaked_said` ends. With no
/// answer, the next unlock asks again. The service is asked without holding
/// the accounts, so nothing else waits for it.
///
/// # Safety
/// `account` is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_master_password_check_at_unlock(account: *const c_char) -> *mut c_char {
    let account = text(account);
    let mut asking = None;
    let taken = app_value(&account, |app| {
        asking = app.master_password_to_check();
        json!({ "ok": true })
    });
    if taken["ok"] != true {
        return out(taken);
    }
    if let Some((hash, generation)) = asking {
        let seen = std::thread::scope(|scope| {
            scope
                .spawn(|| crate::pwned_passwords::times_seen(&hash))
                .join()
                .unwrap_or(Err(crate::pwned_passwords::Unanswered))
        });
        // For this unlock only: a later one's answer wins.
        app_value(&account, |app| {
            app.master_password_checked(seen, generation);
            Value::Null
        });
    }
    with_app(
        &account,
        |app| json!({ "ok": true, "leaked": app.master_password_leaked() }),
    )
}

/// The vault said its master password is in a list of leaked passwords
/// (`pb_master_password_check_at_unlock`): it isn't said again. `{ok}`.
///
/// # Safety
/// `account` is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_master_password_leaked_said(account: *const c_char) -> *mut c_char {
    let account = text(account);
    with_app(&account, |app| {
        app.master_password_leaked_said();
        json!({ "ok": true })
    })
}

/// Have I Been Pwned's Pwned Passwords at `url` (a stand-in's range API,
/// ending in "/range/") instead of the service, for the app's tests (the
/// test-hooks feature, never a release); "" for the service again. `{ok}`.
///
/// # Safety
/// `url` is null or a NUL-terminated UTF-8 string, valid for the call.
#[cfg(feature = "test-hooks")]
#[no_mangle]
pub unsafe extern "C" fn pb_test_pwned_passwords(url: *const c_char) -> *mut c_char {
    let url = text(url);
    crate::pwned_passwords::test_hooks::use_stand_in(Some(url).filter(|u| !u.is_empty()));
    out(json!({ "ok": true }))
}

/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_finish_sign_in(
    provider: u8,
    code: *const c_char,
    remember: bool,
) -> *mut c_char {
    let code = text(code);
    with_accounts_waiting(|accounts| {
        let result = accounts.finish_sign_in(provider, &code, remember);
        signed_in(accounts, result)
    })
}

/// Asks to sign in with another device's approval (DESIGN.md in the meta
/// repo, "Our apps asking"), on a device that has signed in to the account
/// before: the same answer as `pb_sign_in`, `deviceSignIn` with the phrase to
/// compare. Asked again, it sends a new request in this one's place
/// ("Resend"). `pb_cancel_sign_in` gives it up.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_sign_in_with_device(
    server: *const c_char,
    email: *const c_char,
) -> *mut c_char {
    let (server, email) = (text(server), text(email));
    with_accounts_waiting(|accounts| {
        let result = accounts.sign_in_with_device(&server, &email);
        asked_device(accounts, result)
    })
}

/// `signed_in`, and on a failure whether a request to sign in with a device
/// still waits (`asking`): a moment offline or a problem of the server's
/// leaves it waiting; a refusal of the sign-in ends it.
fn asked_device(accounts: &Accounts, result: crate::Result<Step>) -> Value {
    let mut answer = signed_in(accounts, result);
    if answer["ok"] != json!(true) {
        answer["asking"] = json!(accounts.asking_device());
    }
    answer
}

/// How the request to sign in with a device stands now, asked every 5
/// seconds while it waits: the same answer as `pb_sign_in` (`deviceSignIn`
/// with how it stands, `twoFactor`, or `done` once it's approved and the
/// vault is open).
#[no_mangle]
pub extern "C" fn pb_device_sign_in_status() -> *mut c_char {
    with_accounts_waiting(|accounts| {
        let result = accounts.device_sign_in_status();
        asked_device(accounts, result)
    })
}

/// How the new-device check holding the sign-in stands now, asked every 3
/// seconds while it waits: the same answer as `pb_sign_in` (`newDevice`
/// with how it stands, or `done` once it's approved and the sign-in
/// finished with its token).
#[no_mangle]
pub extern "C" fn pb_new_device_status() -> *mut c_char {
    with_accounts_waiting(|accounts| {
        let result = accounts.new_device_status();
        signed_in(accounts, result)
    })
}

/// "Email me a code" for the sign-in the new-device check holds (or, with
/// devices that can approve, "Can't use your other devices?"): the same
/// answer as `pb_sign_in`, with how it stands now.
#[no_mangle]
pub extern "C" fn pb_new_device_email() -> *mut c_char {
    with_accounts_waiting(|accounts| {
        let result = accounts.new_device_email();
        signed_in(accounts, result)
    })
}

/// Finishes the sign-in the new-device check holds with the code from the
/// email: the same answer as `pb_sign_in`.
///
/// # Safety
/// `code` is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_new_device_code(code: *const c_char) -> *mut c_char {
    let code = text(code);
    with_accounts_waiting(|accounts| {
        let result = accounts.finish_new_device_with_code(&code);
        signed_in(accounts, result)
    })
}

/// Asks the server to email the code, for the sign-in waiting for one.
#[no_mangle]
pub extern "C" fn pb_send_email_code() -> *mut c_char {
    with_accounts_waiting(|accounts| done(accounts.send_email_code()))
}

/// Duo's address for the sign-in waiting for its second step, for the
/// browser: `{ok, url}`, or the answer of a sign-in that went through
/// without it (as `pb_sign_in`'s). On Windows and Linux, this app becomes
/// the one `passbundle://` links open first, for Duo's way back, unless
/// they open it already, as where the installer put it (two_step.rs,
/// `take_links`).
#[no_mangle]
pub extern "C" fn pb_duo_start() -> *mut c_char {
    with_accounts_waiting(|accounts| match accounts.duo_address() {
        Ok(Prepared::Ready(url)) => match crate::two_step::take_links() {
            Ok(()) => json!({ "ok": true, "url": url }),
            Err(e) => failed(e),
        },
        Ok(Prepared::SignedIn(step)) => signed_in(accounts, Ok(step)),
        Err(e) => failed(e),
    })
}

/// Two-step login's second step with Duo's answer, the link the browser
/// came back with: the same answer as `pb_sign_in`.
///
/// # Safety
/// `link` is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_duo_finish(link: *const c_char, remember: bool) -> *mut c_char {
    let link = text(link);
    with_accounts_waiting(|accounts| {
        let result = accounts.finish_with_duo(&link, remember);
        signed_in(accounts, result)
    })
}

/// Two-step login's second step with a security key (security_key): the
/// server's request, then the key asked (which waits for the person, so
/// the other calls don't wait on it), then the answer sent. The same answer
/// as `pb_sign_in`; a key that asks for its PIN answers with
/// `securityKeyPin` (`failed`), and the app tries again with
/// `pb_security_key_sign_in_with_pin`.
#[no_mangle]
pub extern "C" fn pb_security_key_sign_in(remember: bool) -> *mut c_char {
    security_key_sign_in(None, remember)
}

/// `pb_security_key_sign_in` with the PIN the person typed after a key
/// asked for it (security_key/client_pin.rs): sent to the key only if it
/// asks for it again, and on its last try only with `last_try`. It's in
/// memory for this call only, and overwritten after; what can't be a key's
/// PIN is refused before any key is asked.
///
/// # Safety
/// `pin` is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_security_key_sign_in_with_pin(
    pin: *const c_char,
    remember: bool,
    last_try: bool,
) -> *mut c_char {
    let typed = Zeroizing::new(text(pin));
    let pin = match crate::security_key::Pin::new(&typed, last_try) {
        Ok(pin) => pin,
        Err(e) => return out(failed(e)),
    };
    drop(typed);
    security_key_sign_in(Some(&pin), remember)
}

fn security_key_sign_in(pin: Option<&crate::security_key::Pin>, remember: bool) -> *mut c_char {
    out(std::thread::scope(|scope| {
        scope
            .spawn(|| {
                let mut prepared = None;
                let asked = accounts_value(|accounts| match accounts.security_key_request() {
                    Ok(Prepared::Ready(request)) => {
                        prepared = Some(request);
                        json!({ "ok": true })
                    }
                    Ok(Prepared::SignedIn(step)) => signed_in(accounts, Ok(step)),
                    Err(e) => failed(e),
                });
                let Some((id, request)) = prepared else {
                    return asked;
                };
                let answer = match catch_unwind(AssertUnwindSafe(|| {
                    crate::security_key::ask(&request, pin)
                })) {
                    Ok(Ok(answer)) => answer,
                    Ok(Err(e)) => return failed(e),
                    Err(_) => return json!({ "ok": false, "error": STOPPED }),
                };
                accounts_value(|accounts| {
                    let result = accounts.finish_with_key(&id, &request, &answer, remember);
                    signed_in(accounts, result)
                })
            })
            .join()
            .unwrap_or_else(|_| json!({ "ok": false, "error": STOPPED }))
    }))
}

/// Stops a security key's wait (`pb_security_key_sign_in`), from any thread.
#[no_mangle]
pub extern "C" fn pb_security_key_cancel() -> *mut c_char {
    crate::security_key::cancel();
    out(json!({ "ok": true }))
}

/// Single sign-on (sso.rs; DESIGN.md in the meta repo, "In the desktop and
/// phone apps"): the SSO identifier of the organization whose verified
/// domain the email is at, as the web vault finds it: `{ok, identifier}`,
/// null when there's none, or the words to show (about the server's address
/// with `field`).
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_sso_identifier(
    server: *const c_char,
    email: *const c_char,
) -> *mut c_char {
    let (server, email) = (text(server), text(email));
    if email.trim().is_empty() {
        return out(failed(Error::Sso(crate::sso::EMAIL_FIRST)));
    }
    // Its own thread, as the other calls that wait on the network.
    out(std::thread::scope(|scope| {
        scope
            .spawn(|| {
                catch_unwind(AssertUnwindSafe(|| {
                    match crate::server::Server::new(&server, crate::server::Device::this_one(""))
                        .and_then(|s| s.sso_identifier_for(&email))
                    {
                        Ok(identifier) => json!({ "ok": true, "identifier": identifier }),
                        Err(e) => failed(e),
                    }
                }))
                .unwrap_or_else(|_| json!({ "ok": false, "error": STOPPED }))
            })
            .join()
            .unwrap_or_else(|_| json!({ "ok": false, "error": STOPPED }))
    }))
}

/// Starts a single sign-on with an organization's SSO identifier, for the
/// account with this email (`Accounts::start_sso`): `{ok, url, listens}`,
/// the address to open in the browser, and whether the answer comes back
/// to this computer (`pb_sso_wait`) or as a phone's link (`pb_sso_finish`).
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_sso_start(
    server: *const c_char,
    email: *const c_char,
    identifier: *const c_char,
) -> *mut c_char {
    let (server, email, identifier) = (text(server), text(email), text(identifier));
    with_accounts_waiting(
        |accounts| match accounts.start_sso(&server, &email, &identifier) {
            Ok(start) => json!({ "ok": true, "url": start.url, "listens": start.listens }),
            Err(e) => failed(e),
        },
    )
}

/// On a computer, waits for the browser's answer to the single sign-on
/// under way, at its listener, without the accounts (so the other calls
/// don't wait on it), until it comes, `pb_sso_cancel`, or ten minutes; then
/// redeems it: the same answer as `pb_sign_in` (`masterPassword` next, or
/// two-step login).
#[no_mangle]
pub extern "C" fn pb_sso_wait() -> *mut c_char {
    out(std::thread::scope(|scope| {
        scope
            .spawn(|| {
                let mut taken = None;
                let asked = accounts_value(|accounts| match accounts.sso_wait() {
                    Ok(wait) => {
                        taken = Some(wait);
                        json!({ "ok": true })
                    }
                    Err(e) => failed(e),
                });
                let Some((id, wait)) = taken else {
                    return asked;
                };
                let waited = catch_unwind(AssertUnwindSafe(|| {
                    wait.listener
                        .wait(&wait.state, crate::sso::cancel_flag(), wait.until)
                }))
                .unwrap_or(Err(Error::Sso(crate::sso::CANCELED)));
                // The listener closes here, whatever came.
                drop(wait);
                accounts_value(|accounts| {
                    let result = accounts.finish_sso(&id, waited);
                    signed_in(accounts, result)
                })
            })
            .join()
            .unwrap_or_else(|_| json!({ "ok": false, "error": STOPPED }))
    }))
}

/// Stops the computer's wait for single sign-on (`pb_sso_wait`), from any
/// thread: it answers that the sign-in wasn't finished.
#[no_mangle]
pub extern "C" fn pb_sso_cancel() -> *mut c_char {
    crate::sso::cancel();
    out(json!({ "ok": true }))
}

/// On a phone, the link the browser came back with (empty when it was
/// closed without one), for the single sign-on under way: checked to be
/// its, then redeemed. The same answer as `pb_sign_in`.
///
/// # Safety
/// `link` is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_sso_finish(link: *const c_char) -> *mut c_char {
    let link = text(link);
    with_accounts_waiting(|accounts| {
        let result = accounts.finish_sso_link(&link);
        signed_in(accounts, result)
    })
}

/// The master password after a single sign-on: it opens the account key on
/// this device, then the vault syncs and opens. The same answer as
/// `pb_sign_in`; a wrong one can be tried again.
///
/// # Safety
/// `password` is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_sso_unlock(password: *const c_char) -> *mut c_char {
    let password = Zeroizing::new(text(password));
    with_accounts_waiting(|accounts| {
        let result = accounts.unlock_after_sso(&password);
        signed_in(accounts, result)
    })
}

/// A second copy of the app, opened by the OS with Duo's link (Windows and
/// Linux): leaves it for the copy that's signing in, which picks it up with
/// `pb_handed_over_link`. Whether it was a link to leave.
///
/// # Safety
/// `link` is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_hand_over_link(link: *const c_char) -> *mut c_char {
    let link = text(link);
    caught(|| json!({ "ok": crate::two_step::hand_over(&Store::default_dir(), &link) }))
}

/// The link a second copy of the app left (`pb_hand_over_link`), once, or null.
#[no_mangle]
pub extern "C" fn pb_handed_over_link() -> *mut c_char {
    caught(|| json!(crate::two_step::handed_over(&Store::default_dir())))
}

/// Unlocks an account with its master password: `{ok, ms}`, or the words to
/// show. One that doesn't open the vault kept here says so (`wrongPassword`),
/// and whether the server is known to have ended the session since that vault
/// came down (`signedOutByServer`): the lock screen then says that a master
/// password changed elsewhere signs in, and offers it.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_unlock(account: *const c_char, password: *const c_char) -> *mut c_char {
    let account = text(account);
    let password = Zeroizing::new(text(password));
    with_app_or(&account, NotLocal::PasswordAsText, |app| {
        let started = Instant::now();
        match app.unlock(&password) {
            Ok(()) => json!({ "ok": true, "ms": started.elapsed().as_millis() as u64 }),
            Err(e) => {
                let wrong = e == Error::WrongPassword;
                let mut answer = failed(e);
                answer["wrongPassword"] = json!(wrong);
                answer["signedOutByServer"] = json!(wrong && app.signed_out_by_server());
                answer
            }
        }
    })
}

/// Brings an account up to date from its server: `{ok, twoStepNudge,
/// twoStepSkipped, twoStepCheckup}`, with which nudge about two-step login
/// its vault shows ("setUp", "stronger", or null; two_step_nudge.rs), asked
/// once the sync is in, or in its place, for the second week after skipping
/// the second step at sign-up here, the skip's line in its server's form
/// ("withEmail", "checkOff", "noEmail", or null); and the second step's
/// check-up while it's due, as `pb_two_step_checkup` answers it, or null;
/// and the organizations that can't let the person in until they turn on
/// two-step login, by name (`twoStepNeeded`).
/// Offline, how old the copy kept here is (`keptSecondsAgo`). Signed out,
/// whether what organizations shared left this device with the session
/// (`sharedGone`).
///
/// # Safety
/// `account` is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_sync(account: *const c_char) -> *mut c_char {
    let account = text(account);
    with_app_waiting(&account, |app| {
        let synced = app.sync();
        synced_answer(app, synced)
    })
}

/// `pb_sync`, for the sync the vault starts as it opens after an unlock,
/// which nobody asked for: its refresh of the session is given up sooner
/// (`App::sync_opening`). Answers as `pb_sync`.
///
/// # Safety
/// `account` is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_sync_opening(account: *const c_char) -> *mut c_char {
    let account = text(account);
    with_app_waiting(&account, |app| {
        let synced = app.sync_opening();
        synced_answer(app, synced)
    })
}

/// What `pb_sync` answers once the sync is done or isn't: the lines after
/// it are asked as the sync's extras were (`App::with_extras`).
fn synced_answer(app: &mut App, synced: crate::Result<()>) -> Value {
    match synced {
        Ok(()) => {
            let mut answer = app.with_extras(|app| {
                let mut answer = app.two_step_lines();
                answer["twoStepNeeded"] = app.two_step_needed().into();
                answer
            });
            answer["ok"] = true.into();
            answer
        }
        // Offline: how old the copy kept here is, for the screens to say.
        Err(e) if e.offline() => {
            let mut answer = failed(e);
            answer["keptSecondsAgo"] = json!(app.kept_age().map(|age| age.as_secs()));
            answer
        }
        Err(e) => {
            let mut answer = failed(e);
            answer["sharedGone"] = app.shared_gone().into();
            answer
        }
    }
}

/// What the person can no longer reach in their organizations, once a sync
/// found it (app/access.rs), until `pb_access_lost_said`: `{ok, lines,
/// twoStep, withoutSession}`, a line for each organization, and one about two-step login
/// where having none may be why (or null). And whether the open vault has no
/// session now (`withoutSession`), which any call may have found out.
///
/// # Safety
/// `account` is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_access_lost(account: *const c_char) -> *mut c_char {
    let account = text(account);
    with_app(&account, |app| {
        let (lines, two_step) = app.access_lost();
        json!({
            "ok": true,
            "lines": lines,
            "twoStep": two_step,
            "withoutSession": app.without_session(),
        })
    })
}

/// The person closed those lines: `{ok}`.
///
/// # Safety
/// `account` is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_access_lost_said(account: *const c_char) -> *mut c_char {
    let account = text(account);
    with_app(&account, |app| done(app.access_lost_said()))
}

/// Account recovery at unlock (app/recovery.rs; DESIGN.md in the meta repo,
/// "Enrolling at unlock", "Our apps"), which the app calls once the unlock's
/// own sync is done: `{ok, tried}`, each organization tried with whether it
/// was `enrolled`, and `why` not. Nothing is for the screens to show.
///
/// The pin is the organization key fingerprint an administrator set. On a
/// phone, only the app's own Kotlin or Swift can read it (the MDM's managed
/// configuration), so it's `pin` as the app hands it on; on a computer the
/// core reads its own (managed.rs) and `pin` is never looked at.
///
/// # Safety
/// `account` and `pin` are each null or a NUL-terminated UTF-8 string,
/// valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_recovery_at_unlock(
    account: *const c_char,
    pin: *const c_char,
) -> *mut c_char {
    let account = text(account);
    #[cfg(phone)]
    let pin = Some(text(pin)).filter(|pin| !pin.is_empty());
    #[cfg(not(phone))]
    let pin = {
        let _ = pin;
        crate::managed::organization_key()
    };
    with_app_waiting(&account, move |app| {
        let tried: Vec<Value> = app
            .recovery_at_unlock(pin.as_deref())
            .into_iter()
            .map(|t| {
                json!({
                    "organization": t.organization_id,
                    "enrolled": t.outcome == crate::recovery::Outcome::Enrolled,
                    "why": t.outcome.why(),
                })
            })
            .collect();
        json!({ "ok": true, "tried": tried })
    })
}

/// Whether a sign-in with the account's passkeys asks the person first
/// (passkey_ask_again.rs; the meta repo's DESIGN.md, "Asking again before a
/// passkey sign-in (D38)"), from its last sync: `{ok, mode, sites,
/// organizations}`, the person's own setting (its sites opened with the user
/// key, so only while the vault is open) and, for each organization that
/// asks, a sentence saying what it asks ("Acme Dental asks on every site.").
/// An account's only.
///
/// # Safety
/// `account` is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_passkey_ask_again(account: *const c_char) -> *mut c_char {
    let account = text(account);
    with_app(&account, |app| {
        if app.vault().is_none() {
            return failed(Error::SignedOut);
        }
        let ask = app.passkey_ask_again();
        let mut answer = ask.own.to_json();
        answer["ok"] = json!(true);
        answer["organizations"] = json!(ask.organization_words());
        answer
    })
}

/// Changes the person's own "Ask again before signing in with a passkey":
/// `mode` "off", "everySite", or "chosenSites", with `sites` one per line,
/// and the master password, checked on the device and then sent as the
/// server's hash. `{ok}`, then a sync has brought it back; or the words (a
/// line that isn't a site says which).
///
/// # Safety
/// Each pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_set_passkey_ask_again(
    account: *const c_char,
    mode: *const c_char,
    sites: *const c_char,
    password: *const c_char,
) -> *mut c_char {
    let (account, mode, sites) = (text(account), text(mode), text(sites));
    let password = Zeroizing::new(text(password));
    with_app_waiting(&account, |app| {
        done(app.set_passkey_ask_again(&mode, &sites, &password))
    })
}

/// "Not now", to either nudge about two-step login (two_step_nudge.rs): the
/// server hides both for 90 days, on every device. `{ok}`.
///
/// # Safety
/// `account` is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_dismiss_two_step_nudge(account: *const c_char) -> *mut c_char {
    let account = text(account);
    with_app_waiting(&account, |app| done(app.dismiss_two_step_nudge()))
}

/// Whether a PassBundle server answers at an address, before signing in or
/// making an account there (docs/core.md, "Checking a server"): `{ok}`, or
/// what's wrong, with `field: "server"`. With `newAccounts`, "open" or
/// "closed", when the server says whether it takes new accounts.
///
/// # Safety
/// `server` is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_check_server(server: *const c_char) -> *mut c_char {
    let server = text(server);
    // Its own thread, as the other calls that wait on the network.
    out(std::thread::scope(|scope| {
        scope
            .spawn(|| {
                catch_unwind(AssertUnwindSafe(|| {
                    match crate::server::Server::new(&server, crate::server::Device::this_one(""))
                        .and_then(|s| s.takes_new_accounts())
                    {
                        Ok(takes) => json!({
                            "ok": true,
                            "newAccounts": takes.map(|yes| if yes { "open" } else { "closed" }),
                        }),
                        Err(e) => failed(e),
                    }
                }))
                .unwrap_or_else(|_| json!({ "ok": false, "error": STOPPED }))
            })
            .join()
            .unwrap_or_else(|_| json!({ "ok": false, "error": STOPPED }))
    }))
}

/// How strong a master password is as it's typed, by zxcvbn (health.rs),
/// with the words that make it easy to guess (`hints`, a JSON array: the
/// email and name): `{score, word}`, 0 to 4 and "weak", "good", or
/// "strong". Nothing is kept or sent.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_password_strength(
    password: *const c_char,
    hints: *const c_char,
) -> *mut c_char {
    let password = Zeroizing::new(text(password));
    let hints: Vec<String> = serde_json::from_str(&text(hints)).unwrap_or_default();
    // An email's parts count as words too ("ana.lopez@example.test").
    let words: Vec<&str> = hints
        .iter()
        .flat_map(|h| h.split(|c: char| !c.is_alphanumeric()))
        .chain(hints.iter().map(String::as_str))
        .filter(|w| w.chars().count() >= 3)
        .collect();
    caught(|| {
        let score = crate::health::strength(&password, &words);
        json!({ "score": score, "word": crate::health::word(score) })
    })
}

/// Saves the generator's settings to the server now, or takes its newer ones
/// (synced_settings): the apps call it when the generator closes.
///
/// # Safety
/// `account` is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_sync_settings(account: *const c_char) -> *mut c_char {
    let account = text(account);
    with_app_waiting(&account, |app| {
        app.new_extras();
        done(app.with_extras(App::sync_settings))
    })
}

/// Locks one account, or a local vault; the others stay as they are.
/// Answers its state (`pb_state`). While the app is busy with a slower call,
/// it's locked as soon as that call is done, before anything can read it
/// (`notices`), and the answer is `{state: "locked", pending: true}`: the
/// screens show it locked from then on.
///
/// # Safety
/// `account` is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_lock(account: *const c_char) -> *mut c_char {
    let account = text(account);
    with_accounts_now(|accounts| {
        accounts.lock(&account);
        // A call asked for before it that's still on its way (an unlock
        // waiting its turn) locks it again as it ends (`relock`).
        locked_at(account.clone(), Instant::now(), false);
        state_json(accounts, &account)
    })
    .unwrap_or_else(|| {
        // Busy: locked as soon as the slower call is done, before anything
        // reads the account (`notices`). The screens show it locked now.
        unwatch(&account);
        ask(Asked::Lock(account));
        out(json!({ "state": "locked", "pending": true }))
    })
}

/// An account's app, for a phone's native code, after locking each account
/// whose time is up: None while a slow call has the app, before the core is
/// open, or for an account that isn't here.
#[cfg(any(phone, target_os = "macos"))]
fn on_phone<T>(account: &str, call: impl FnOnce(&mut App) -> Option<T>) -> Option<T> {
    let mut guard = accounts_now()?;
    let accounts = guard.as_mut()?;
    lock_if_due(accounts);
    if account.is_empty() {
        return None;
    }
    call(accounts.app(account)?)
}

/// An item's value for the clipboard, for the phone app's native piece
/// (android.rs, or `pb_secret` for iOS's Swift): never a secret the
/// person's shared folder hides from them (`App::value_to_copy`). None while
/// locked, while a slow call has the app, or if there's nothing to copy.
/// With no id and `TYPED`, what the person selected in a secret field
/// (`typed_for_copy`).
#[cfg(phone)]
pub(crate) fn value_for_copy(account: &str, id: &str, what: &str) -> Option<Zeroizing<String>> {
    if id.is_empty() && what == crate::app::TYPED {
        return typed_for_copy(account);
    }
    on_phone(account, |app| app.value_to_copy(id, what).ok())
}

/// What the person selected in a secret field they showed, as
/// `pb_keep_typed` kept it, taken once (`App::take_typed`): it's wiped once
/// the phone's native piece has it. Locked, or signed out on the sign-in
/// screen ("" is the account being signed in to), as the master password's
/// field is. None while a slow call has the app, or if nothing is kept.
#[cfg(phone)]
fn typed_for_copy(account: &str) -> Option<Zeroizing<String>> {
    let mut guard = accounts_now()?;
    let accounts = guard.as_mut()?;
    lock_if_due(accounts);
    accounts.app_kept(account)?.take_typed().ok()
}

/// Android's autofill filled an item (android.rs, `filled`): its
/// organization's event log hears of it (`App::note`). Never waits: nothing
/// is noted while a slow call has the app, or for an account that's locked.
#[cfg(target_os = "android")]
pub(crate) fn filled(account: &str, id: &str) {
    on_phone(account, |app| {
        app.note(id, crate::activity::Action::Filled).then_some(())
    });
}

/// An item's value for Android's autofill to fill (android.rs), or iOS's
/// AutoFill extension (`pb_fill_secret`): as for copying, except that a
/// secret a shared folder hides still fills, as upstream's apps fill it,
/// without the person seeing it.
#[cfg(phone)]
pub(crate) fn value_for_fill(account: &str, id: &str, what: &str) -> Option<Zeroizing<String>> {
    on_phone(account, |app| app.value(id, what).ok())
}

/// Whether an item's value is one its organization hides from the person
/// (`App::hides`), for Android's autofill, which knows whether a field would
/// show it. True for an account that's locked or busy.
#[cfg(target_os = "android")]
pub(crate) fn hides_value(account: &str, id: &str, what: &str) -> bool {
    on_phone(account, |app| Some(app.hides(id, what))).unwrap_or(true)
}

/// An item's value for the iOS app's Swift to put on the pasteboard
/// ("username", "password", "totp", "notes", or "field:<index>"; or, with
/// no id, "typed": what the person selected in a secret field, taken once),
/// as UTF-8 bytes, without passing through Dart; null while locked or busy,
/// or if there's nothing to copy. `len` gets its length. Free it with
/// `pb_free_secret`, which wipes it first.
///
/// # Safety
/// `account`, `id`, and `what` are NUL-terminated UTF-8 strings, and `len`
/// points to writable memory, for the call.
#[cfg(target_os = "ios")]
#[no_mangle]
pub unsafe extern "C" fn pb_secret(
    account: *const c_char,
    id: *const c_char,
    what: *const c_char,
    len: *mut usize,
) -> *mut u8 {
    let (account, id, what) = (text(account), text(id), text(what));
    hand_over(len, || value_for_copy(&account, &id, &what))
}

/// Wipes and frees what `pb_secret` or `pb_user_key` returned.
///
/// # Safety
/// `bytes` and `len` are what `pb_secret` or `pb_user_key` returned and set,
/// or null, and aren't used after.
#[cfg(any(target_os = "ios", target_os = "macos"))]
#[no_mangle]
pub unsafe extern "C" fn pb_free_secret(bytes: *mut u8, len: usize) {
    if bytes.is_null() {
        return;
    }
    let mut owned = Box::from_raw(std::ptr::slice_from_raw_parts_mut(bytes, len));
    zeroize::Zeroize::zeroize(&mut *owned);
}

/// An unlocked account's user key, for the app's Swift to keep for
/// unlocking that account with Face ID or Touch ID, without passing through
/// Dart: on iOS in the Keychain (docs/phones.md, "Unlocking with
/// biometrics"), on the Mac sealed to a Secure Enclave key (the meta repo's
/// docs/core.md, "The Mac without an Apple developer account"); null while
/// it's locked or busy. `len` gets its length. Free it with
/// `pb_free_secret`, which wipes it.
///
/// # Safety
/// `account` is a NUL-terminated UTF-8 string, and `len` points to writable
/// memory, for the call.
#[cfg(any(target_os = "ios", target_os = "macos"))]
#[no_mangle]
pub unsafe extern "C" fn pb_user_key(account: *const c_char, len: *mut usize) -> *mut u8 {
    let account = text(account);
    hand_over(len, || user_key_for_biometric(&account))
}

/// Opens an account's kept vault with the user key Swift opened after Face
/// ID or Touch ID (the account's Keychain item on iOS, its Secure Enclave
/// seal on the Mac): "" if it opened, else
/// the words to show. A key that no longer opens it means biometric unlock
/// is out of date, and is turned off. Free the answer with `pb_free`.
///
/// # Safety
/// `account` is a NUL-terminated UTF-8 string, and `key` is null or points
/// to `len` readable bytes, for the call.
#[cfg(any(target_os = "ios", target_os = "macos"))]
#[no_mangle]
pub unsafe extern "C" fn pb_unlock_with_key(
    account: *const c_char,
    key: *const u8,
    len: usize,
) -> *mut c_char {
    let (account, key) = (text(account), password_bytes(key, len));
    words(|| unlock_with_key_for_biometric(&account, &key))
}

/// The user key Swift opened after Face ID or Touch ID, as for
/// `pb_unlock_with_key`, given back to confirm it's the person approving a
/// sign-in to that account, never to unlock: "" if it's that account's open
/// vault's, else the words to show. Free the answer with `pb_free`.
///
/// # Safety
/// `account` is a NUL-terminated UTF-8 string, and `key` is null or points
/// to `len` readable bytes, for the call.
#[cfg(any(target_os = "ios", target_os = "macos"))]
#[no_mangle]
pub unsafe extern "C" fn pb_confirm_approval_with_key(
    account: *const c_char,
    key: *const u8,
    len: usize,
) -> *mut c_char {
    let (account, key) = (text(account), password_bytes(key, len));
    words(|| confirm_approval_with_key_for_biometric(&account, &key))
}

/// `pb_unlock_with_key`, after the reset's own prompt ("Set a new master
/// password") on the lock screen: the unlock made for a new master password
/// from this device (`pb_reset_challenge`). An account's only: "" if it
/// opened, else the words to show. Free the answer with `pb_free`.
///
/// # Safety
/// `account` is a NUL-terminated UTF-8 string, and `key` is null or points
/// to `len` readable bytes, for the call.
#[cfg(any(target_os = "ios", target_os = "macos"))]
#[no_mangle]
pub unsafe extern "C" fn pb_reset_unlock_with_key(
    account: *const c_char,
    key: *const u8,
    len: usize,
) -> *mut c_char {
    let (account, key) = (text(account), password_bytes(key, len));
    words(|| unlock_for_reset_with_key_for_biometric(&account, &key))
}

/// The key Swift opened after the reset's own prompt while the account is
/// unlocked ("Set a new master password"): the unlock made for a new master
/// password from this device, if it's the open vault's; it confirms no
/// sign-in's approval. "" if so, else the words to show. Free the answer
/// with `pb_free`.
///
/// # Safety
/// `account` is a NUL-terminated UTF-8 string, and `key` is null or points
/// to `len` readable bytes, for the call.
#[cfg(any(target_os = "ios", target_os = "macos"))]
#[no_mangle]
pub unsafe extern "C" fn pb_reset_confirm_with_key(
    account: *const c_char,
    key: *const u8,
    len: usize,
) -> *mut c_char {
    let (account, key) = (text(account), password_bytes(key, len));
    words(|| confirm_reset_with_key_for_biometric(&account, &key))
}

/// What Swift does when the core turns an account's biometric unlock off
/// (signing out, or a key that's out of date): it deletes what it keeps for
/// that account (its Keychain item on iOS, its sealed key on the Mac). Swift
/// sets it at start.
#[cfg(any(target_os = "ios", target_os = "macos"))]
static REMOVE_BIOMETRIC: std::sync::OnceLock<extern "C" fn(*const c_char)> =
    std::sync::OnceLock::new();

/// Swift's function to turn an account's biometric unlock off (it's given
/// the account's id on this device), set once at start.
#[cfg(any(target_os = "ios", target_os = "macos"))]
#[no_mangle]
pub extern "C" fn pb_set_remove_biometric(remove: extern "C" fn(*const c_char)) {
    let _ = REMOVE_BIOMETRIC.set(remove);
}

/// Turns an account's biometric unlock off on iOS and the Mac: Swift
/// deletes what it keeps for it.
#[cfg(any(target_os = "ios", target_os = "macos"))]
pub(crate) fn remove_biometric(account: &str) {
    let Some(remove) = REMOVE_BIOMETRIC.get() else {
        return;
    };
    if let Ok(account) = CString::new(account) {
        remove(account.as_ptr());
    }
}

/// Opens the accounts the app keeps in the App Group folder `dir`, for iOS's
/// AutoFill extension (docs/phones.md, "Autofill"): all locked, read beside
/// the app without changing its folder (`Accounts::open_beside`), with the
/// refresh tokens in the Keychain group the two share. Answers as
/// `pb_accounts`. Free it with `pb_free`.
///
/// # Safety
/// `dir` is a NUL-terminated UTF-8 string, valid for the call.
#[cfg(target_os = "ios")]
#[no_mangle]
pub unsafe extern "C" fn pb_autofill_open(dir: *const c_char) -> *mut c_char {
    let dir = text(dir);
    let secrets: Arc<dyn SecretStore> = Arc::new(OsSecretStore::new(std::path::Path::new(&dir)));
    *APP.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) =
        Some(Accounts::open_beside(std::path::Path::new(&dir), secrets));
    with_accounts(|accounts| opened(accounts))
}

/// Ends an AutoFill request: every account locks (its keys and everything
/// decrypted wiped), and the accounts are let go, so nothing of the vault
/// stays in the extension's process, which iOS may keep for the next one.
#[cfg(target_os = "ios")]
#[no_mangle]
pub extern "C" fn pb_autofill_close() -> *mut c_char {
    let app = || APP.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let locked = caught(|| {
        if let Some(accounts) = app().as_mut() {
            let ids: Vec<String> = accounts.summaries().into_iter().map(|a| a.id).collect();
            for id in ids {
                accounts.lock(&id);
            }
        }
        json!({ "ok": true })
    });
    // Let go whatever happened above.
    *app() = None;
    locked
}

/// The logins for a website, for iOS's AutoFill extension, as `fillable`
/// has them: from every account unlocked in the extension, names and
/// usernames only, never a password. Free it with `pb_free`.
///
/// # Safety
/// `domain` is a NUL-terminated UTF-8 string, valid for the call.
#[cfg(target_os = "ios")]
#[no_mangle]
pub unsafe extern "C" fn pb_fillable(domain: *const c_char) -> *mut c_char {
    caught(|| fillable("", &text(domain)))
}

/// A login's value for iOS's AutoFill extension to fill ("username" or
/// "password"), from the account named, as UTF-8 bytes; null while it's
/// locked or busy, or if there's none. Taken only once the person picks the
/// login. `len` gets its length. Free it with `pb_free_secret`, which wipes
/// it first.
///
/// # Safety
/// `account`, `id`, and `what` are NUL-terminated UTF-8 strings, and `len`
/// points to writable memory, for the call.
#[cfg(target_os = "ios")]
#[no_mangle]
pub unsafe extern "C" fn pb_fill_secret(
    account: *const c_char,
    id: *const c_char,
    what: *const c_char,
    len: *mut usize,
) -> *mut u8 {
    let (account, id, what) = (text(account), text(id), text(what));
    hand_over(len, || value_for_fill(&account, &id, &what))
}

/// What iOS may suggest above the keyboard, for the app to give iOS after
/// each sync (docs/phones.md, "Autofill"): from every unlocked account,
/// `[{account, id, username, domain}]`, never a password. Free it with
/// `pb_free`.
#[cfg(target_os = "ios")]
#[no_mangle]
pub extern "C" fn pb_suggestions() -> *mut c_char {
    with_accounts(|accounts| {
        Value::Array(
            accounts
                .unlocked()
                .flat_map(|(account, vault)| {
                    vault.suggestions().into_iter().map(move |s| {
                        json!({
                            "account": account,
                            "id": s.id,
                            "username": s.username,
                            "domain": s.domain,
                        })
                    })
                })
                .collect(),
        )
    })
}

/// The passkeys iOS may list in its passkey sheet, for the app to give iOS
/// after each sync (docs/phones.md, "Passkeys"): from every unlocked account,
/// `[{account, id, rpId, userName, credentialId, userHandle}]`, the IDs in
/// base64url, never a key. Free it with `pb_free`.
#[cfg(target_os = "ios")]
#[no_mangle]
pub extern "C" fn pb_passkey_suggestions() -> *mut c_char {
    with_accounts(|accounts| {
        Value::Array(
            accounts
                .unlocked()
                .flat_map(|(account, vault)| {
                    vault.passkey_suggestions().into_iter().map(move |s| {
                        json!({
                            "account": account,
                            "id": s.id,
                            "rpId": s.rp_id,
                            "userName": s.user_name,
                            "credentialId": base64url(&s.credential_id),
                            "userHandle": base64url(&s.user_handle),
                        })
                    })
                })
                .collect(),
        )
    })
}

/// Opens the core on the Android app's folder, unless it's open already: the
/// autofill service can start the app's process without its screens.
#[cfg(target_os = "android")]
pub(crate) fn open_if_closed(dir: &str) {
    let mut guard = APP.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    if guard.is_none() {
        let secrets = Arc::new(OsSecretStore::new(std::path::Path::new(dir)));
        *guard = Some(Accounts::open(std::path::Path::new(dir), secrets));
    }
}

/// What autofill offers while an account is unlocked (`fillable`,
/// `cards_and_identities`), with `locked: false` and the `account` the
/// screens show added; else `locked` while no account is unlocked (with the
/// account the screens show, to unlock, and its name when there's more than
/// one), `signedOut` with no account, and `busy` while a slow call has the
/// app.
#[cfg(phone)]
fn for_autofill(offer: impl FnOnce(&Accounts) -> Value) -> Value {
    let Some(mut guard) = accounts_now() else {
        return json!({ "busy": true });
    };
    let Some(accounts) = guard.as_mut() else {
        return json!({ "locked": true, "signedOut": true });
    };
    lock_if_due(accounts);
    let Some(shown) = accounts.active().map(str::to_owned) else {
        return json!({ "locked": true, "signedOut": true });
    };
    if accounts.unlocked().next().is_none() {
        // Which account unlocking opens, by name, when there's more than one.
        return json!({
            "locked": true,
            "signedOut": false,
            "account": shown,
            "accountLabel": account_label(accounts, &shown),
        });
    }
    let mut answer = offer(accounts);
    answer["locked"] = json!(false);
    answer["account"] = json!(shown);
    answer
}

/// The logins for an Android app or the page a browser shows, for its
/// autofill (android.rs), or for a website in iOS's AutoFill extension
/// (`pb_fillable`), from every unlocked account: names and usernames only,
/// each with its account's id on this device (`account`), which filling it
/// names, and with more than one account here, the account's name or email
/// (`accountLabel`), and whether it has a one-time code to fill (`totp`:
/// a key, where codes show, codes.rs), never the code or its key. `locked`, `signedOut`, and `busy` as `for_autofill`
/// says. `account` is the one the screens show.
#[cfg(phone)]
pub(crate) fn fillable(package: &str, domain: &str) -> Value {
    use crate::matching::Target;
    let target = if domain.is_empty() {
        Target::App(package)
    } else {
        Target::Website(domain)
    };
    for_autofill(|accounts| {
        // Each account's own rule for codes: its vault's Premium.
        let has_code = |account: &str, i: &crate::vault::Item| {
            accounts
                .unlocked()
                .any(|(id, vault)| id == account && vault.has_code(i))
        };
        let items: Vec<Value> = accounts
            .fillable(&target)
            .into_iter()
            .map(|(account, i)| {
                json!({
                    "id": i.id,
                    "account": account,
                    "accountLabel": account_label(accounts, account),
                    "name": i.name,
                    "username": i.username,
                    "reprompt": i.kept.reprompt != 0,
                    "totp": has_code(account, i),
                    "https": crate::matching::saved_for_https(i, &target),
                })
            })
            .collect();
        json!({ "items": items })
    })
}

/// The cards and identities for Android's autofill (android.rs), from every
/// unlocked account: every one in use, whatever the app or the site, since
/// they aren't for a website (matching.rs, `fills_anywhere`). Names and
/// plain subtitles only (`matching::fill_subtitle`), never a number or a
/// code, each with its `account` and `accountLabel` as `fillable` gives
/// them, as `{cards, identities}`; `locked`, `signedOut`, and `busy` as
/// `for_autofill` says.
#[cfg(target_os = "android")]
pub(crate) fn cards_and_identities() -> Value {
    for_autofill(|accounts| {
        let offered = |kind| -> Vec<Value> {
            accounts
                .fillable_anywhere(kind)
                .into_iter()
                .map(|(account, vault, i)| {
                    json!({
                        "id": i.id,
                        "account": account,
                        "accountLabel": account_label(accounts, account),
                        "name": i.name,
                        "subtitle": crate::matching::fill_subtitle(i, vault.grid(i).see_passwords),
                        "reprompt": i.kept.reprompt != 0,
                    })
                })
                .collect()
        };
        json!({
            "cards": offered(ItemKind::Card),
            "identities": offered(ItemKind::Identity),
        })
    })
}

/// Android's autofill on a website in a browser (android.rs, `fill_rules`;
/// docs/phones.md, "Autofill"): which of an item's values its fill rules put
/// into which of the page's fields, and which fields they and the account's
/// "Never fill this field on this site" list keep empty
/// (`App::fill_plan`), as `{fills, never}`, each field by its place in the
/// page's `fields`. Names of values only, never a value: those come from
/// `value_for_fill` once they're filled. `{"locked": true}` while that
/// account is locked or busy, or for an item it hasn't in use; `{"error"}`
/// for a page that isn't one.
#[cfg(target_os = "android")]
pub(crate) fn fill_rules(account: &str, id: &str, page: &str) -> Value {
    let Ok(page) = serde_json::from_str::<crate::fill_rules::Page>(page) else {
        return json!({ "error": "not a page" });
    };
    on_phone(account, |app| app.fill_plan(id, &page).ok())
        .and_then(|plan| serde_json::to_value(plan).ok())
        .unwrap_or_else(|| json!({ "locked": true }))
}

/// What Android's autofill needs before it offers to save a card or an
/// address someone typed (Saving.kt; docs/phones.md, "Autofill"), from
/// every unlocked account: whether any of them may make one (`mayAdd`: no
/// organization's policy there removes the kind, restricted_types.rs), and
/// what tells a new one from one they have (matching.rs, `SaveHints`): each
/// card's last 4 digits, and each identity's street and postal code, never
/// a whole number. `locked`, `signedOut`, and `busy` as `for_autofill` says.
#[cfg(target_os = "android")]
pub(crate) fn save_hints() -> Value {
    for_autofill(|accounts| {
        let hints = accounts.save_hints();
        let addresses: Vec<Value> = hints
            .addresses
            .iter()
            .map(|(street, postal_code)| json!({ "street": street, "postalCode": postal_code }))
            .collect();
        json!({
            "card": {
                "mayAdd": !accounts.may_add(ItemKind::Card).is_empty(),
                "last4": hints.last4,
            },
            "identity": {
                "mayAdd": !accounts.may_add(ItemKind::Identity).is_empty(),
                "addresses": addresses,
            },
        })
    })
}

/// A card or an address someone asked Android's autofill to save, once
/// PassBundle is unlocked to save it (PassBundleAutofill.takeSave): the
/// item an unlocked account has of it already, if any (`saved`, with its
/// `account`, `id`, and `name`), so it isn't saved again; and the unlocked
/// accounts that may make one (`mayAdd`, the shown one first). `kind` is
/// "card", by its `number`, or "identity", by its `street` (the first line)
/// and `postal_code`. `locked`, `signedOut`, and `busy` as `for_autofill`
/// says.
#[cfg(target_os = "android")]
pub(crate) fn already_saved(kind: &str, number: &str, street: &str, postal_code: &str) -> Value {
    for_autofill(|accounts| {
        let (kind, found) = match kind {
            "card" => (ItemKind::Card, accounts.card_with_number(number)),
            "identity" => (
                ItemKind::Identity,
                accounts.identity_at(street, postal_code),
            ),
            _ => return json!({ "saved": null, "mayAdd": [] }),
        };
        json!({
            "saved": found.map(|(account, i)| json!({ "account": account, "id": i.id, "name": i.name })),
            "mayAdd": accounts.may_add(kind),
        })
    })
}

/// The master password, for a login that asks for it again before Android's
/// autofill fills it (android.rs): `{ok}`, or the words to show.
#[cfg(target_os = "android")]
pub(crate) fn confirm_master_password(account: &str, id: &str, password: &str) -> Value {
    accounts_value(|accounts| {
        lock_if_due(accounts);
        on_account(accounts, account, NotLocal::PasswordAsText, |app| {
            done(app.confirm_master_password(id, password))
        })
    })
}

/// Unlocks an account with its master password, for Android's autofill
/// while it's locked and there's no biometric unlock (FillActivity.kt): as
/// the lock screen does (`pb_unlock`), the account named. `{ok}`, or the
/// words to show.
#[cfg(target_os = "android")]
pub(crate) fn unlock_with_master_password(account: &str, password: &str) -> Value {
    accounts_value(|accounts| {
        lock_if_due(accounts);
        if account.is_empty() {
            return failed(Error::SignedOut);
        }
        on_account(accounts, account, NotLocal::PasswordAsText, |app| {
            done(app.unlock(password))
        })
    })
}

/// An unlocked account's user key, for the phone app to seal for that
/// account's biometric unlock (android.rs, or `pb_user_key` for iOS's
/// Keychain). None while it's locked or busy, and while the vault is one a
/// PIN opened. A local vault's too, by its id here (piece 8).
#[cfg(any(phone, target_os = "macos"))]
pub(crate) fn user_key_for_biometric(account: &str) -> Option<Zeroizing<Vec<u8>>> {
    if let Some(key) = local_user_key_for_biometric(account) {
        return key;
    }
    on_phone(account, |app| {
        // Never from a vault a PIN opened: the master password unlocks it
        // first (app/pin.rs).
        if app.opened_with_pin() {
            return None;
        }
        Some(Zeroizing::new(app.vault()?.user_key().to_bytes().to_vec()))
    })
}

/// A local vault's user key, for the Mac's and Android's own biometric
/// store (piece 8): Some(None) for a local vault that's locked, busy, or
/// one a PIN opened; None when `account` isn't a local vault's.
#[cfg(any(phone, target_os = "macos"))]
fn local_user_key_for_biometric(account: &str) -> Option<Option<Zeroizing<Vec<u8>>>> {
    let Some(mut guard) = accounts_now() else {
        return Some(None);
    };
    let accounts = guard.as_mut()?;
    lock_if_due(accounts);
    let vault = accounts.local(account)?;
    Some(
        vault
            .user_key_for_biometric()
            .map(|key| Zeroizing::new(key.to_bytes().to_vec())),
    )
}

/// The account a phone's biometric key is given back to, after its prompt:
/// the error's words when it isn't here or the core is busy.
#[cfg(any(phone, target_os = "macos"))]
fn for_biometric(
    account: &str,
    key: &[u8],
    unlocking: bool,
    call: impl FnOnce(&mut App, crate::crypto::SymmetricKey) -> crate::Result<()>,
) -> Result<(), String> {
    let Some(mut guard) = accounts_now() else {
        return Err("PassBundle is busy; try again.".into());
    };
    let accounts = guard.as_mut().ok_or_else(|| Error::SignedOut.to_string())?;
    // A local vault's: only to unlock (approving a sign-in is an account's),
    // and a key its header doesn't take asks for the master password and
    // is kept (piece 8).
    if accounts.is_local(account) {
        if !unlocking {
            return Err(NotLocal::Account.words().into());
        }
        let key = crate::crypto::SymmetricKey::from_bytes(key).map_err(|e| e.to_string())?;
        let vault = accounts
            .local(account)
            .ok_or_else(|| Error::SignedOut.to_string())?;
        return vault
            .unlock_with_biometric_key(&key, method())
            .map_err(|e| e.to_string());
    }
    let app = (!account.is_empty())
        .then(|| accounts.app(account))
        .flatten()
        .ok_or_else(|| Error::SignedOut.to_string())?;
    let key = crate::crypto::SymmetricKey::from_bytes(key).map_err(|e| e.to_string())?;
    match call(&mut *app, key) {
        // Not this account's vault's key (its keys changed): out of date,
        // and turned off.
        Err(e @ Error::Refused(_)) => {
            let _ = app.remove_biometric();
            Err(e.to_string())
        }
        other => other.map_err(|e| e.to_string()),
    }
}

/// The user key the phone app's biometric prompt opened, from the account's
/// own Keystore key or Keychain item, given back to confirm it's the person
/// approving a sign-in to that account (android.rs, or
/// `pb_confirm_approval_with_key` for iOS): never to unlock. The error's
/// words otherwise; a key that isn't that account's open vault's turns its
/// biometric unlock off, as unlocking does.
#[cfg(any(phone, target_os = "macos"))]
pub(crate) fn confirm_approval_with_key_for_biometric(
    account: &str,
    key: &[u8],
) -> Result<(), String> {
    for_biometric(account, key, false, App::confirm_approval_with_key)
}

/// Opens an account's kept vault with the user key the phone app's
/// biometric unlock opened, from that account's own Keystore key or Keychain
/// item (android.rs, or `pb_unlock_with_key` for iOS); the error's words
/// otherwise.
#[cfg(any(phone, target_os = "macos"))]
pub(crate) fn unlock_with_key_for_biometric(account: &str, key: &[u8]) -> Result<(), String> {
    for_biometric(account, key, true, App::unlock_with_key)
}

/// `unlock_with_key_for_biometric`, after the reset's own prompt: the unlock
/// made for a new master password from this device (android.rs, or
/// `pb_reset_unlock_with_key`). An account's only.
#[cfg(any(phone, target_os = "macos"))]
pub(crate) fn unlock_for_reset_with_key_for_biometric(
    account: &str,
    key: &[u8],
) -> Result<(), String> {
    for_biometric(account, key, false, App::unlock_for_reset_with_key)
}

/// The key the reset's own prompt opened while the account is unlocked,
/// compared with the open vault's: the unlock made for a new master
/// password from this device (android.rs, or `pb_reset_confirm_with_key`).
/// An account's only; it confirms no sign-in's approval.
#[cfg(any(phone, target_os = "macos"))]
pub(crate) fn confirm_reset_with_key_for_biometric(
    account: &str,
    key: &[u8],
) -> Result<(), String> {
    for_biometric(account, key, false, App::confirm_reset_with_key)
}

/// When to lock by itself: `lockAfterMinutes` (null: only when the app
/// closes) and `lockOnSleep` (when the screen locks or the computer sleeps).
///
/// # Safety
/// `account` is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_preferences(account: *const c_char) -> *mut c_char {
    let account = text(account);
    with_vault(&account, |target| match target {
        Target::Account(app) => json!(app.preferences()),
        Target::Local(vault) => json!(vault.preferences()),
    })
}

/// The organizations' "Vault lock" policy (docs/core.md, "Locking by
/// policy"): `maxMinutes` (the longest wait, or null), `immediately`,
/// `onSystemLock`, and `signOut`; and `removeUnlockWithPin`, from their
/// "Remove Unlock with PIN" policy (which `pb_pin_status` answers as
/// "policy"). All off when no organization sets them.
///
/// # Safety
/// `account` is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_lock_policy(account: *const c_char) -> *mut c_char {
    let account = text(account);
    with_vault(&account, |target| match target {
        Target::Account(app) => json!(app.lock_policy()),
        // No organization's policy reaches a local vault.
        Target::Local(_) => json!(crate::lock_policy::LockPolicy::default()),
    })
}

/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_set_preferences(
    account: *const c_char,
    preferences: *const c_char,
) -> *mut c_char {
    let account = text(account);
    let preferences = serde_json::from_str::<Preferences>(&text(preferences));
    with_vault(&account, |target| match (target, preferences) {
        (Target::Account(app), Ok(preferences)) => done(app.set_preferences(preferences)),
        (Target::Local(vault), Ok(preferences)) => local_done(vault.set_preferences(preferences)),
        (_, Err(_)) => failed(Error::Damaged("those choices")),
    })
}

/// The person used the app just now, in this account: its wait starts
/// again (the others keep theirs). While the app is busy with a slower call,
/// it counts all the same: for `pb_tick` at once, and for the account as
/// soon as that call is done.
///
/// # Safety
/// `account` is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_used(account: *const c_char) -> *mut c_char {
    let account = text(account);
    with_accounts_now(|accounts| {
        accounts.used(&account);
        json!({ "ok": true })
    })
    .unwrap_or_else(|| {
        // Busy: counted now for the time `pb_tick` watches, and told the
        // account as soon as it can be.
        let (at, wall) = (Instant::now(), SystemTime::now());
        if let Some((_, watch)) = WATCHES
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .iter_mut()
            .find(|(id, _)| *id == account)
        {
            watch.used(at, wall);
        }
        ask(Asked::Used { id: account, wall });
        out(json!({ "ok": true }))
    })
}

/// Whether any account, or local vault, is unlocked now: the app keeps
/// asking `pb_tick` while one is.
fn any_unlocked(accounts: &Accounts) -> bool {
    accounts.summaries().iter().any(|a| a.unlocked)
        || accounts.locals().iter().any(LocalVault::is_unlocked)
}

/// Locks each account whose time is up, by its own choices and policy
/// (docs/core.md, "Locking by itself"). The app asks every two seconds while
/// any account is unlocked: `locked` says whether one locked (or signed out)
/// just now, `reason` why the first did ("idle", "screenLocked", "slept"),
/// and `unlocked` whether any still is; with the accounts as they are now
/// (`active`, `accounts`, as `pb_accounts`), so the screens see one that
/// locked or unlocked some other way (autofill, say). While the app is busy
/// with a slower call, `busy` is true, and each account whose time is up by
/// what the accounts last said (and any use since), or that locks because
/// the app left the screen or the computer slept meanwhile, is in
/// `lockedNow`: it locks, or signs out where its policy says so, as soon as
/// that call is done, before anything can read it, and the screens show it
/// locked now. `open` has the others that were unlocked as that call began:
/// one the screens show unlocked that isn't among them locked some other way
/// before it, and they show it locked too.
#[no_mangle]
pub extern "C" fn pb_tick() -> *mut c_char {
    // Asked outside the app's lock: on Linux it's a D-Bus call.
    let readings = tick_readings();
    with_accounts_now(|accounts| {
        let locked = accounts.tick(&readings);
        let mut answer = accounts_json(accounts);
        answer["busy"] = json!(false);
        answer["locked"] = json!(!locked.is_empty());
        answer["reason"] = json!(locked.first().map(|(_, r)| r.name()));
        answer["unlocked"] = json!(any_unlocked(accounts));
        answer
    })
    .unwrap_or_else(|| {
        // Busy: each account whose time is up, as the accounts last had it
        // and with any use since, locks as soon as the slower call is done
        // (`notices`); the screens show it locked now (`lockedNow`).
        let (now, wall) = (Instant::now(), SystemTime::now());
        // The app left the screen, or the computer slept, meanwhile: those
        // that lock for it do so as that call ends, too.
        let left = LEFT_NOTICE.load(Ordering::SeqCst);
        let slept = SLEEP_NOTICE.load(Ordering::SeqCst);
        let (mut due, mut open) = (Vec::new(), Vec::new());
        WATCHES
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .retain_mut(|(id, watch)| {
                let why = (slept && watch.locks_on_sleep())
                    .then_some(Reason::Slept)
                    .or_else(|| watch.due(&readings, now, wall))
                    .or((left && watch.locks_on_leaving()).then_some(Reason::Idle));
                match why {
                    Some(why) => {
                        ask(Asked::TimeUp(id.clone(), why));
                        due.push(id.clone());
                        // Locked by its time, the computer may still sleep
                        // before the call is done, which ends more.
                        watch.close();
                    }
                    None if !watch.is_closed() => open.push(id.clone()),
                    None => {}
                }
                !why.is_some_and(Reason::away)
            });
        out(json!({
            "busy": true,
            "locked": !due.is_empty(),
            "lockedNow": due,
            "open": open,
            "unlocked": true,
        }))
    })
}

/// The app left the screen (a phone's app switcher or home): each account
/// whose person chose "Immediately", or whose policy says so, locks now.
/// `locked` says whether one did.
#[no_mangle]
pub extern "C" fn pb_left() -> *mut c_char {
    with_accounts_now(|accounts| json!({ "busy": false, "locked": accounts.left() }))
        .unwrap_or_else(|| {
            LEFT_NOTICE.store(true, Ordering::SeqCst);
            out(json!({ "busy": true, "locked": false }))
        })
}

/// The app is about to end (its window closed, Quit, an update): a secret
/// copied from it leaves the clipboard now, if it's still there, as what
/// clears it after 30 seconds ends with the app. It waits for that a second
/// at most, and never for the accounts. `{ok}`.
#[no_mangle]
pub extern "C" fn pb_ending() -> *mut c_char {
    caught(|| {
        crate::clipboard::clear_before_ending(std::time::Duration::from_secs(1));
        json!({ "ok": true })
    })
}

/// The OS says the computer is about to sleep: each account whose person
/// chose that, or whose policy says so, locks now, or as soon as a slow call
/// that has the app is done. `locked` says whether one did.
#[no_mangle]
pub extern "C" fn pb_sleeping() -> *mut c_char {
    with_accounts_now(|accounts| json!({ "busy": false, "locked": accounts.sleeping() }))
        .unwrap_or_else(|| {
            SLEEP_NOTICE.store(true, Ordering::SeqCst);
            out(json!({ "busy": true, "locked": false }))
        })
}

/// Signs out of one account: its vault, session, and biometric unlock are
/// forgotten, and its folder, and the others stay as they are. Answers as
/// `pb_accounts`: the screens show the first of the others, if any.
///
/// # Safety
/// `account` is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_sign_out(account: *const c_char) -> *mut c_char {
    let account = text(account);
    with_accounts_waiting(|accounts| {
        // A local vault is never signed out of: "Delete this vault" takes
        // its place (`pb_local_delete`).
        if accounts.is_local(&account) {
            return NotLocal::Account.refused();
        }
        accounts.sign_out(&account);
        opened(accounts)
    })
}

/// Deletes an account on its server, and everything that's its own (every
/// item, attachment, and Send), with its master password typed for it
/// (DESIGN.md in the meta repo, "Deleting an account (R6, decided)";
/// app/delete_account.rs), then signs this device out of it and removes
/// everything of it kept here (`Accounts::delete_account`). Once it's gone,
/// answers as `pb_sign_out`. Otherwise nothing changed, and the words to
/// show come with what the screens need to say more: `onlyOwner` (and
/// `owns`, the organizations the person owns, by name) while they're an
/// organization's only owner, `noMasterPassword` for an account without
/// one, each with `webVault`, the web vault's address; and `offline` and
/// `signedOut`, as every call's. A local vault is refused: "Delete this
/// vault" is its own (`pb_local_delete`).
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_delete_account(
    account: *const c_char,
    password: *const c_char,
) -> *mut c_char {
    let account = text(account);
    let password = Zeroizing::new(text(password));
    with_accounts_waiting(|accounts| {
        if accounts.is_local(&account) {
            return NotLocal::Account.refused();
        }
        match accounts.delete_account(&account, &password) {
            Ok(()) => opened(accounts),
            Err(why) => not_deleted(why),
        }
    })
}

/// Why an account wasn't deleted (`pb_delete_account`), for the screens.
fn not_deleted(why: crate::app::NotDeleted) -> Value {
    use crate::app::NotDeleted;
    let mut answer = match &why {
        NotDeleted::Error(e) => failed(e.clone()),
        _ => json!({ "ok": false, "offline": false, "signedOut": false }),
    };
    answer["error"] = json!(why.to_string());
    match why {
        NotDeleted::OnlyOwner { owns, web_vault } => {
            answer["onlyOwner"] = json!(true);
            answer["owns"] = json!(owns);
            answer["webVault"] = json!(web_vault);
        }
        NotDeleted::NoMasterPassword { web_vault } => {
            answer["noMasterPassword"] = json!(true);
            answer["webVault"] = json!(web_vault);
        }
        NotDeleted::Error(_) | NotDeleted::ChangedElsewhere => {}
    }
    answer
}

/// Where items live, as the web vault's menu has it (places.rs): the
/// person's own folders (Personal's), and each organization with its shared
/// folders, by name, each nested inside the one its name starts with, with
/// what the person can do there (`grid`; `canCreate` means new items may go
/// in it). Each has `id`, `name` (the whole name), `label` (what it's called
/// where it sits), `depth`, and `parentId`; a shared folder has its `look`
/// (`{icon, tone}`, or null for the plain folder; places.rs).
///
/// # Safety
/// `account` is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_places(account: *const c_char) -> *mut c_char {
    let account = text(account);
    with_vault(&account, |app| {
        let Some(vault) = app.vault() else {
            return json!({ "folders": [], "organizations": [] });
        };
        let nested = |entries: Vec<(String, String)>| crate::places::nest(&entries);
        let folders: Vec<Value> = nested(
            vault
                .folders
                .iter()
                .map(|(id, name)| (id.clone(), name.clone()))
                .collect(),
        )
        .into_iter()
        .map(|n| json!({ "id": n.id, "name": n.name, "label": n.label, "depth": n.depth, "parentId": n.parent }))
        .collect();
        let mut organizations: Vec<(&String, &String)> = vault.organizations.iter().collect();
        organizations.sort_by_key(|(_, name)| name.to_lowercase());
        let organizations: Vec<Value> = organizations
            .into_iter()
            .map(|(id, name)| {
                let collections: Vec<Value> = nested(
                    vault
                        .collection_orgs
                        .iter()
                        .filter(|(_, org)| *org == id)
                        .filter_map(|(c, _)| vault.collections.get(c).map(|n| (c.clone(), n.clone())))
                        .collect(),
                )
                .into_iter()
                .map(|n| {
                    let grid = vault.collection_grids.get(&n.id).copied().unwrap_or_default();
                    json!({
                        "id": n.id, "name": n.name, "label": n.label, "depth": n.depth, "parentId": n.parent,
                        "grid": grid, "canCreate": grid.create,
                        "look": vault.collection_looks.get(&n.id),
                    })
                })
                .collect();
                // Whether the person may make shared folders there (owners
                // and admins; the server refuses anyone else).
                json!({
                    "id": id, "name": name, "collections": collections,
                    "canMakeFolders": vault.makes_folders.contains(id),
                })
            })
            .collect();
        json!({ "folders": folders, "organizations": organizations, "newItems": new_items(&app) })
    })
}

/// Where a new item may go (`App::new_item_places`; a local vault's own
/// folders), for the editor's Folder picker: `{personal, keepsItemsOut,
/// start}`. Personal and the
/// person's own folders take new items unless an organization keeps items
/// out of Personal (`personal` false, the organization in `keepsItemsOut`,
/// by name); then only the shared folders with `canCreate`, starting in
/// `start` (`{organizationId, collectionId}`), and with no such folder
/// (`start` null), nowhere: the editor isn't opened.
fn new_items(target: &Target) -> Value {
    let Target::Account(app) = target else {
        // A local vault's own folders, or none: no organization keeps an
        // item out of it.
        return json!({ "personal": true, "keepsItemsOut": null, "start": null });
    };
    let places = app.new_item_places();
    json!({
        "personal": places.personal(),
        "keepsItemsOut": places.keeps_items_out,
        "start": places.start.map(|(organization, folder)| json!({
            "organizationId": organization, "collectionId": folder,
        })),
    })
}

/// Templates to make new items from, grouped as the web vault's New item
/// picker groups them (templates.rs): `[{name, templates: [{id, name, base,
/// category, fields: [{label, kind, value, expires}], source, from}]}]`. A
/// field's `kind` is text, hidden, boolean, or a template's own (date, url,
/// email, phone, number, totp); `expires` marks the date that is a new
/// item's expiration date.
///
/// # Safety
/// `account` is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_templates(account: *const c_char) -> *mut c_char {
    let account = text(account);
    with_vault(&account, |app| match app.vault() {
        Some(vault) => json!(templates::groups(vault, |item| app.may_use(item))),
        None => json!([{ "name": "Built-in", "templates": templates::built_in() }]),
    })
}

/// "Save as template" (templates.rs, `from_item`): a new custom template's
/// start from a login or a note, `{base, name, fields: [{label, kind,
/// expires}]}`, its custom fields by label and kind, never their values;
/// null for an item that's already a template, or a kind templates don't
/// cover.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_template_from_item(
    account: *const c_char,
    id: *const c_char,
) -> *mut c_char {
    let account = text(account);
    let id = text(id);
    with_vault(&account, |app| {
        let Some(item) = app.vault().and_then(|v| v.item(&id)) else {
            return Value::Null;
        };
        match templates::from_item(item) {
            Some((base, fields)) => json!({ "base": base, "name": item.name, "fields": fields }),
            None => Value::Null,
        }
    })
}

/// The kinds of item New may not offer, as `pb_list` names kinds
/// (`["card"]`): those an organization's "Remove card item type" policy
/// removes (restricted_types.rs), from the open vault; none while locked.
///
/// # Safety
/// `account` is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_restricted_kinds(account: *const c_char) -> *mut c_char {
    let account = text(account);
    with_vault(&account, |app| match app.vault() {
        Some(vault) => vault
            .restricted
            .removed()
            .map(|n| kind(ItemKind::from(n)))
            .filter(|k| *k != "other")
            .collect(),
        None => json!([]),
    })
}

/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_list(account: *const c_char, query: *const c_char) -> *mut c_char {
    let account = text(account);
    let query = text(query);
    with_vault(&account, |app| match app.vault() {
        Some(vault) => Value::Array(
            vault
                .search(&query)
                .into_iter()
                .map(|i| summary(vault, i))
                .collect(),
        ),
        None => json!([]),
    })
}

/// One item, as its view shows it before anything is revealed.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_item(account: *const c_char, id: *const c_char) -> *mut c_char {
    let account = text(account);
    let id = text(id);
    with_vault(&account, |app| {
        let Some(vault) = app.vault() else {
            return Value::Null;
        };
        let Some(item) = vault.item(&id) else {
            return Value::Null;
        };
        let mut view = summary(vault, item);
        // An item that asks for the master password shows its name until
        // it's given, as upstream's apps do.
        view["reprompt"] = json!(item.kept.reprompt != 0);
        view["mayUse"] = json!(app.may_use(item));
        // One of the person's own where an organization keeps items out of
        // Personal: that organization, by name. The server refuses a change
        // to it then, so it isn't editable; the web vault can move it to a
        // shared folder.
        view["keptOutBy"] = json!(vault.keeps_out(item));
        if !app.may_use(item) {
            return view;
        }
        view["grant"] = json!(app.grant());
        view["permissions"] = permissions(vault, item);
        view["created"] = json!(item.creation_date);
        view["revisionDate"] = json!(item.revision_date);
        view["passwordChanged"] = json!(item.kept.password_revision_date);
        // How strong its password is (health.rs), for someone who may see it.
        if let Some(password) = item.password.as_ref().filter(|p| {
            !p.is_empty() && item.kind == ItemKind::Login && vault.grid(item).see_passwords
        }) {
            let hints: Vec<&str> = [item.username.as_deref(), Some(item.name.as_str())]
                .into_iter()
                .flatten()
                .collect();
            view["strength"] = json!(crate::health::word(crate::health::strength(
                password, &hints
            )));
        }
        if let Some((id, name, category)) = templates::template_of(item) {
            view["template"] = json!({ "id": id, "name": name, "category": category });
        }
        if let Some(d) = templates::definition_of(item) {
            view["definition"] = json!({ "base": d.base, "from": d.from });
        }
        // A bank account's, driver's license's, or passport's values; the
        // secrets show only when revealed (`pb_reveal` with their key).
        view["details"] = item
            .details
            .iter()
            .map(|d| json!({ "key": d.key, "label": d.label, "secret": d.secret, "value": if d.secret { None } else { Some(d.value.as_str()) } }))
            .collect();
        view["username"] = json!(item.username);
        view["uris"] = json!(item.uris);
        view["collectionIds"] = json!(item.collection_ids);
        view["hasPassword"] = json!(item.password.is_some());
        // A code to show (`hasTotp`), or a key whose code needs Premium
        // (codes.rs): the view says so in its place, and the editor still
        // has the key.
        view["hasTotp"] = json!(vault.has_code(item));
        view["codeNeedsPremium"] = json!(vault.code_needs_premium(item));
        // Whether two-step codes show for it at all, for a template's one-time
        // code fields (`pb_field_code`).
        view["showsCodes"] = json!(vault.shows_code(item));
        view["hasNotes"] = json!(item.notes.is_some());
        // Each field's upstream type: 0 text, 1 hidden, 2 yes or no, 3 linked;
        // and its kind, which its template may give it (templates.rs,
        // `Typing`): a date, a website, and so on, and whether it's the
        // expiration date.
        let typing = templates::typing_of(item);
        let kinds = templates::field_kinds(item);
        view["fields"] = item
            .fields
            .iter()
            .zip(&item.kept.field_kinds)
            .zip(&kinds)
            .map(|((f, (kind, _)), field_kind)| json!({ "name": f.name, "hidden": f.hidden, "type": kind, "kind": field_kind, "expires": typing.is_expiration(&f.name, *kind) && !f.reserved(), "reserved": f.reserved(), "editable": f.edited_by_the_app(*kind), "value": if f.hidden || f.reserved() { None } else { Some(f.value.as_str()) } }))
            .collect();
        // The expiration date set on it, if any, and when it reminds: `value`
        // as the field holds it (null for the default) and in words.
        view["expires"] = json!(item
            .fields
            .iter()
            .find(|f| f.name == EXPIRES_FIELD)
            .map(|f| f.value.as_str()));
        let remind = expiration::Remind::of(item);
        view["remind"] = json!({ "value": remind.stored(), "words": remind.words() });
        // A card's and an identity's plain details, and which secrets they have.
        if let Some(card) = &item.card {
            view["card"] = json!({
                "cardholderName": card.cardholder_name,
                "brand": card.brand,
                "expiration": card.expiration(),
                "expMonth": card.exp_month,
                "expYear": card.exp_year,
                "hasNumber": card.number.as_ref().is_some_and(|n| !n.is_empty()),
                "hasCode": card.code.as_ref().is_some_and(|c| !c.is_empty()),
            });
        }
        // Not one whose file is still on its way, or that's to be deleted
        // on the server (app/files.rs).
        view["attachments"] = item
            .attachments
            .iter()
            .filter(|a| !app.hides_attachment(&a.id))
            .map(
                |a| json!({ "id": a.id, "name": a.name, "size": a.size, "opens": a.key.is_some() }),
            )
            .collect();
        // Whether files may be attached to it and its attachments deleted
        // (app/files.rs, `may_change`): where the person may edit it, out
        // of the trash. As the web vault, without needing to see passwords.
        view["changesAttachments"] = json!(vault.grid(item).edit && !item.deleted);
        // A login's passkey: who it's for, never its key.
        if let Some(passkey) = &item.passkey {
            view["passkey"] = json!({
                "rpId": passkey.rp_id,
                "rpName": passkey.rp_name,
                "userName": passkey.user_name,
                "created": passkey.creation_date,
                "usable": passkey.usable,
            });
        }
        if let Some(key) = &item.ssh_key {
            view["sshKey"] = json!({
                "publicKey": key.public_key,
                "fingerprint": key.fingerprint,
                "hasPrivateKey": key.private_key.as_ref().is_some_and(|k| !k.is_empty()),
            });
        }
        if let Some(identity) = &item.identity {
            let has = |s: &Option<Zeroizing<String>>| s.as_ref().is_some_and(|s| !s.is_empty());
            view["identity"] = json!({
                "fullName": Some(identity.full_name()).filter(|n| !n.is_empty()),
                "title": identity.title,
                "firstName": identity.first_name,
                "middleName": identity.middle_name,
                "lastName": identity.last_name,
                "address1": identity.address1,
                "address2": identity.address2,
                "address3": identity.address3,
                "city": identity.city,
                "state": identity.state,
                "postalCode": identity.postal_code,
                "country": identity.country,
                "company": identity.company,
                "email": identity.email,
                "phone": identity.phone,
                "username": identity.username,
                "address": identity.address(),
                "hasSsn": has(&identity.ssn),
                "hasPassportNumber": has(&identity.passport_number),
                "hasLicenseNumber": has(&identity.license_number),
            });
        }
        // The app edits logins, notes, cards, and identities, where the
        // person may; the web vault edits SSH keys and the newer kinds, and
        // the item says so (`editInWebVault`), so Edit isn't just gone. A
        // local vault's are in no web vault: they're shown, copied, and
        // deleted (DESIGN.md in the meta repo, "What works and what doesn't").
        let may_edit = vault.grid(item).edit
            && vault.grid(item).see_passwords
            && vault.keeps_out(item).is_none();
        let app_edits = matches!(
            item.kind,
            ItemKind::Login | ItemKind::SecureNote | ItemKind::Card | ItemKind::Identity
        );
        view["editable"] = json!(app_edits && may_edit);
        view["editInWebVault"] = json!(!app_edits && may_edit && !item.deleted && !app.is_local());
        if app.is_local() {
            // Attachments come to local vaults with piece 12.
            view["changesAttachments"] = json!(false);
            view["local"] = json!(true);
            // A kind the apps can't edit yet says so, where an account's
            // says the web vault edits it (DESIGN.md in the meta repo,
            // "What works and what doesn't"; the words are the refusal's).
            if !app_edits && may_edit && !item.deleted {
                view["cantEditKind"] = json!(LocalError::CantEditKind.to_string());
            }
            // Its server keeps an account's item's versions: a local
            // vault's has none.
            view["permissions"]["viewHistory"] = json!(false);
            view["permissions"]["clearHistory"] = json!(false);
            // Read-only where local vaults aren't allowed now (piece 6): no
            // Edit and no trash, as the core refuses both.
            if let (Some(why), _) = read_only() {
                view["readOnly"] = json!(why);
                view["editable"] = json!(false);
                view["permissions"]["edit"] = json!(false);
                view["permissions"]["delete"] = json!(false);
                view["changesAttachments"] = json!(false);
                if let Value::Object(map) = &mut view {
                    map.remove("cantEditKind");
                }
            }
        }
        view
    })
}

/// Favorites an item or not (`favorite` "true" or "false"), then syncs:
/// `{ok}`, or the words to show.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_set_favorite(
    account: *const c_char,
    id: *const c_char,
    favorite: *const c_char,
) -> *mut c_char {
    let account = text(account);
    let (id, favorite) = (text(id), text(favorite) == "true");
    with_vault_waiting(&account, |target| match target {
        Target::Account(app) => done(app.set_favorite(&id, favorite)),
        Target::Local(vault) => local_done(vault.set_favorite(&id, favorite)),
    })
}

/// The account's archived items (not those in the trash) that a search
/// finds, as `pb_list` lists items in use: the Archive view.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_archived(account: *const c_char, query: *const c_char) -> *mut c_char {
    let account = text(account);
    let query = text(query);
    with_vault(&account, |app| match app.vault() {
        Some(vault) => Value::Array(
            vault
                .archived(&query)
                .into_iter()
                .map(|i| summary(vault, i))
                .collect(),
        ),
        None => json!([]),
    })
}

/// The account's items in the trash that a search finds (archived ones
/// too), as `pb_list` lists items in use: the Trash view.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_trashed(account: *const c_char, query: *const c_char) -> *mut c_char {
    let account = text(account);
    let query = text(query);
    with_vault(&account, |app| match app.vault() {
        Some(vault) => Value::Array(
            vault
                .trashed(&query)
                .into_iter()
                .map(|i| summary(vault, i))
                .collect(),
        ),
        None => json!([]),
    })
}

/// Archives an item (`archived` "true") or takes it out of the archive,
/// then syncs: `{ok, synced}`, or the words to show.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_set_archived(
    account: *const c_char,
    id: *const c_char,
    archived: *const c_char,
) -> *mut c_char {
    let account = text(account);
    let (id, archived) = (text(id), text(archived) == "true");
    with_vault_waiting(&account, |target| match target {
        Target::Account(app) => match app.set_archived(&id, archived) {
            Ok(synced) => json!({ "ok": true, "synced": synced }),
            Err(e) => failed(e),
        },
        // Saved on this device: nothing to sync.
        Target::Local(vault) => local_done(vault.set_archived(&id, archived)),
    })
}

/// What exporting offers (DESIGN.md in the meta repo, "Archive, export,
/// and import in the apps"): `{ok, forbiddenBy, items, csvItems}`: the organization whose
/// policy doesn't let the person export their own items (null when it
/// may), how many of their own items a `.json` holds, and how many logins
/// and notes a `.csv` does.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_export_info(account: *const c_char) -> *mut c_char {
    let account = text(account);
    with_vault(&account, |target| {
        let Some(vault) = target.vault() else {
            return match target {
                Target::Local(_) => local_failed(LocalError::Locked),
                Target::Account(_) => failed(Error::SignedOut),
            };
        };
        // No organization's policy reaches a local vault.
        let forbidden_by = match &target {
            Target::Account(app) => app.export_forbidden_by(),
            Target::Local(_) => None,
        };
        let own: Vec<&Item> = vault
            .items
            .iter()
            .filter(|i| i.organization_id.is_none() && !i.deleted)
            .collect();
        json!({
            "ok": true,
            "forbiddenBy": forbidden_by,
            "items": own.iter().filter(|i| !matches!(i.kind, ItemKind::Other(_))).count(),
            "csvItems": own.iter().filter(|i| matches!(i.kind, ItemKind::Login | ItemKind::SecureNote)).count(),
            "inOrganization": vault.in_an_organization(),
        })
    })
}

/// The master password, to export: `{ok}`, good for one export within ten
/// minutes, or the words to show (a wrong one is said as that).
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_confirm_export(
    account: *const c_char,
    password: *const c_char,
) -> *mut c_char {
    let account = text(account);
    let password = Zeroizing::new(text(password));
    with_app_waiting_or(&account, NotLocal::PasswordAsText, |app| {
        done(app.confirm_export(&password))
    })
}

/// Writes an export at `path`: `format` "json", "csv", or "encrypted_json"
/// (with `file_password`), once the master password was given
/// (`pb_confirm_export`). `{ok, items, leftOut}`, or the words to show.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_export(
    account: *const c_char,
    format: *const c_char,
    path: *const c_char,
    file_password: *const c_char,
) -> *mut c_char {
    let account = text(account);
    let format = text(format);
    let path = text(path);
    let file_password = Zeroizing::new(text(file_password));
    with_vault_waiting(&account, |target| {
        let Some(format) = crate::export::Format::named(&format) else {
            return failed(Error::Refused("PassBundle doesn't export that format"));
        };
        let password = Some(file_password.as_str()).filter(|p| !p.is_empty());
        let path = std::path::Path::new(&path);
        let wrote = |made: crate::app::Exported| json!({ "ok": true, "items": made.items, "leftOut": made.left_out });
        match target {
            Target::Account(app) => app
                .export_to(format, path, password)
                .map_or_else(failed, wrote),
            Target::Local(vault) => vault
                .export_to(format, path, password)
                .map_or_else(local_failed, wrote),
        }
    })
}

/// What a file read to import holds, for the person to see before
/// anything is saved, and where it may go.
fn import_summary(app: &App) -> Value {
    let Some(parsed) = app.pending_import() else {
        return failed(Error::Refused("choose a file to import first"));
    };
    let kinds = parsed.kinds();
    let count = |k: u8| kinds.get(&k).copied().unwrap_or(0);
    json!({
        "ok": true,
        "read": "read",
        "protected": parsed.protected,
        "items": parsed.items.len() - parsed.saved,
        "saved": parsed.saved,
        "kinds": {
            "login": count(1), "note": count(2), "card": count(3), "identity": count(4),
            "sshKey": count(5), "other": count(6) + count(7) + count(8),
        },
        "folders": parsed.folders.len(),
        "archived": parsed.items.iter().filter(|i| i.archived_date.is_some()).count(),
        "toCheck": parsed.to_check.len(),
        "checkFolder": parsed.check_folder,
        "leftOut": parsed.left_out.iter().map(|(why, n)| json!({ "why": why.name(), "count": n })).collect::<Vec<_>>(),
        "renamed": parsed.renamed,
        // Where it may go: Personal, unless an organization keeps items out
        // of it, and the shared folders the person may add items to.
        "personal": app.keeps_items_out().is_none(),
        "keepsItemsOut": app.keeps_items_out(),
        "sharedFolders": app.import_shared_folders().into_iter().map(|(id, name, org, org_name)| json!({
            "id": id, "name": name, "organizationId": org, "organization": org_name,
        })).collect::<Vec<_>>(),
    })
}

/// Reads a file to import (DESIGN.md in the meta repo, "Export and import
/// in the apps"): `format` the one the person chose ("json", "csv",
/// "chrome", "edge", "brave", "opera", "vivaldi", "firefox", "safari",
/// "1password-csv", "1password-1pux", "lastpass-csv"), the file at `path`,
/// and a password-protected file's password once it's asked for (empty
/// before). `{ok, read: "needsPassword" or "wrongPassword"}`, or what it
/// holds (`import_summary`); nothing is sent.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_import_read(
    account: *const c_char,
    format: *const c_char,
    path: *const c_char,
    file_password: *const c_char,
) -> *mut c_char {
    let account = text(account);
    let format = text(format);
    let path = text(path);
    let file_password = Zeroizing::new(text(file_password));
    with_app_waiting_or(&account, NotLocal::NotYet, |app| {
        let Some(format) = crate::import::Format::named(&format) else {
            return failed(Error::Refused(
                "PassBundle doesn't import that format yet; import it in the web vault",
            ));
        };
        let password = Some(file_password.as_str()).filter(|p| !p.is_empty());
        match app.read_import(format, std::path::Path::new(&path), password) {
            Ok(crate::app::ImportRead::Read) => import_summary(app),
            Ok(crate::app::ImportRead::NeedsPassword) => {
                json!({ "ok": true, "read": "needsPassword" })
            }
            Ok(crate::app::ImportRead::WrongPassword) => {
                json!({ "ok": true, "read": "wrongPassword" })
            }
            Err(e) => failed(e),
        }
    })
}

/// Saves the file read last (`pb_import_read`) where the person chose:
/// `to` "personal", or "folder:" and a shared folder's id. Then syncs.
/// `{ok, added, synced}`; or the words to show, with how many the server
/// has (`saved`) and how many are left (`left`), which saving again sends,
/// or whether only a sync can say which those are (`unsure`), or whether the
/// words say all of it, with the items the server refused (`named`).
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_import_save(account: *const c_char, to: *const c_char) -> *mut c_char {
    let account = text(account);
    let to = text(to);
    with_app_waiting_or(&account, NotLocal::NotYet, |app| {
        let destination = match to.strip_prefix("folder:") {
            Some(id) => crate::app::Destination::SharedFolder(id.to_owned()),
            None => crate::app::Destination::Personal,
        };
        match app.save_import(&destination) {
            Ok(saved) => json!({ "ok": true, "added": saved.added, "synced": saved.synced }),
            Err(e) => {
                let unsure = matches!(e, Error::ImportUnsure { .. });
                let refusal = app.import_refusal(&e);
                let mut answer = failed(e);
                if let Some((words, named)) = refusal {
                    answer["error"] = json!(words);
                    answer["named"] = json!(named);
                }
                let pending = app.pending_import();
                answer["saved"] = json!(pending.map_or(0, |p| p.saved));
                answer["left"] = json!(pending.map_or(0, |p| p.items.len() - p.saved));
                answer["unsure"] = json!(unsure);
                answer
            }
        }
    })
}

/// Gives up the file read last, wiping what it held: `{ok}`.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_import_cancel(account: *const c_char) -> *mut c_char {
    let account = text(account);
    with_app_or(&account, NotLocal::NotYet, |app| {
        app.cancel_import();
        json!({ "ok": true })
    })
}

/// How the app looks on this device: `{showIcons}`.
#[no_mangle]
pub extern "C" fn pb_appearance() -> *mut c_char {
    with_accounts(|accounts| json!(accounts.appearance()))
}

/// Changes how the app looks: `{showIcons}`. Turning icons off forgets the
/// ones kept.
///
/// # Safety
/// `appearance` is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_set_appearance(appearance: *const c_char) -> *mut c_char {
    let appearance = serde_json::from_str::<crate::store::Appearance>(&text(appearance));
    with_accounts(|accounts| match appearance {
        Ok(a) => done(accounts.set_appearance(a)),
        Err(_) => failed(Error::Damaged("those choices")),
    })
}

/// Whether PassBundle's windows may be in screenshots, screen recordings,
/// and screen sharing on this computer: `{allow}`, false until the person
/// allows them (macOS and Windows keep them out; DESIGN.md, "Screenshots").
/// Test builds (the test-hooks feature) allow them with
/// PB_ALLOW_SCREENSHOTS=1, for CI's screenshots of the real window; a
/// release reads no such setting.
#[no_mangle]
pub extern "C" fn pb_screenshots() -> *mut c_char {
    with_accounts(|accounts| {
        #[cfg(feature = "test-hooks")]
        if std::env::var("PB_ALLOW_SCREENSHOTS").as_deref() == Ok("1") {
            return json!({ "allow": true });
        }
        json!(accounts.screenshots())
    })
}

/// Allows screenshots of PassBundle on this computer, or keeps it out of
/// them again: `{allow}`. `{ok}`, or the words to show.
///
/// # Safety
/// `screenshots` is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_set_screenshots(screenshots: *const c_char) -> *mut c_char {
    let screenshots = serde_json::from_str::<crate::store::Screenshots>(&text(screenshots));
    with_accounts(|accounts| match screenshots {
        Ok(s) => done(accounts.set_screenshots(s)),
        Err(_) => failed(Error::Damaged("that choice")),
    })
}

/// A website's icon for a login's tile (icons.rs): `{ok, icon}`, the image
/// in base64, or `{ok, icon: null}` where there's none (or icons are off,
/// or the vault is locked). From the server's icon service the first time,
/// away from the app's other calls, then from memory while the vault stays
/// open; nothing of it is written to the device. It's asked of the
/// account's own server, and kept with that account only.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_icon(account: *const c_char, host: *const c_char) -> *mut c_char {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let (account, host) = (text(account), text(host));
    // A local vault's: only what it keeps, while its icon setting is on
    // (DESIGN.md in the meta repo, "Website icons for a local vault, and
    // icons people pick (D44)"). Nothing is fetched here: the vault asks
    // each site itself, as it opens (`pb_local_icons_refresh`).
    if is_local(&account) {
        let icon = accounts_value(|accounts| {
            let on = accounts.local_icons_on(&account);
            match accounts.local(&account) {
                Some(vault) if on => {
                    json!(vault.kept_site_icon(&host).map(|png| STANDARD.encode(png)))
                }
                _ => Value::Null,
            }
        });
        return out(json!({ "ok": true, "icon": icon }));
    }
    // Only a host name the core would make.
    if crate::icons::host_of(&format!("https://{host}")).as_deref() != Some(host.as_str()) {
        return out(json!({ "ok": false, "error": "not a website's host" }));
    }
    #[cfg(feature = "test-hooks")]
    if let Some(icon) = TEST_ICONS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(&host)
    {
        return out(json!({ "ok": true, "icon": STANDARD.encode(icon) }));
    }
    let mut source = None;
    let mut kept = None;
    let _ = app_value(&account, |app| {
        source = app.icon_source();
        kept = app
            .kept_icon(&host)
            .map(|icon| icon.map(|bytes| STANDARD.encode(bytes)));
        Value::Null
    });
    let Some((server, session)) = source else {
        return out(json!({ "ok": true, "icon": null }));
    };
    if let Some(kept) = kept {
        return out(json!({ "ok": true, "icon": kept }));
    }
    out(waiting(|| {
        let fetched = crate::server::Server::new(&server, crate::server::Device::this_one(""))
            .and_then(|s| s.icon(&host));
        match fetched {
            Ok(icon) => {
                let encoded = icon.as_deref().map(|bytes| STANDARD.encode(bytes));
                let _ = app_value(&account, |app| {
                    app.keep_icon(session, &host, icon);
                    Value::Null
                });
                json!({ "ok": true, "icon": encoded })
            }
            Err(e) => failed(e),
        }
    }))
}

/// Websites' icons `pb_icon` answers with instead of asking a server, for
/// tests (the test-hooks feature): `{"<host>": "<base64>"}`, replacing any
/// given before; `{}` for none.
#[cfg(feature = "test-hooks")]
static TEST_ICONS: std::sync::Mutex<std::collections::BTreeMap<String, Vec<u8>>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());

/// # Safety
/// `icons` is null or a NUL-terminated UTF-8 string, valid for the call.
#[cfg(feature = "test-hooks")]
#[no_mangle]
pub unsafe extern "C" fn pb_test_icons(icons: *const c_char) -> *mut c_char {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let given: std::collections::BTreeMap<String, String> =
        serde_json::from_str(&text(icons)).unwrap_or_default();
    let decoded = given
        .into_iter()
        .filter_map(|(host, icon)| Some((host, STANDARD.decode(icon).ok()?)))
        .collect();
    *TEST_ICONS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = decoded;
    out(json!({ "ok": true }))
}

/// A local vault's website icon setting (DESIGN.md in the meta repo,
/// "Website icons for a local vault, and icons people pick (D44)"):
/// `{ok, setting, device, on}`: its own ("device", "on", or "off"), the
/// device's (true for on), and whether icons are on for it.
///
/// # Safety
/// `id` is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_local_icons(id: *const c_char) -> *mut c_char {
    let id = text(id);
    with_accounts(|accounts| {
        let device = accounts.local_icons().on;
        let on = accounts.local_icons_on(&id);
        match accounts.local(&id) {
            Some(vault) => json!({
                "ok": true,
                "setting": vault.icon_setting().name(),
                "device": device,
                "on": on,
            }),
            None => json!({ "ok": false, "error": "That vault isn't on this device." }),
        }
    })
}

/// Chooses a local vault's own website icon setting: "device", "on", or
/// "off". `{ok, on}`: whether icons are on for it now. It's in the vault's
/// folder, not its file, so it changes where local vaults are read-only too.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_set_local_icons(
    id: *const c_char,
    setting: *const c_char,
) -> *mut c_char {
    let (id, setting) = (text(id), text(setting));
    let Some(setting) = crate::local::IconSetting::parse(&setting) else {
        return out(failed(Error::Refused("that isn't a website icon setting")));
    };
    with_accounts(|accounts| {
        let chosen = match accounts.local(&id) {
            Some(vault) => vault.set_icon_setting(setting),
            None => return json!({ "ok": false, "error": "That vault isn't on this device." }),
        };
        match chosen {
            Ok(()) => json!({ "ok": true, "on": accounts.local_icons_on(&id) }),
            Err(e) => local_failed(e),
        }
    })
}

/// The device's website icon setting, for the local vaults that use it:
/// `{on}`, off until the person turns it on.
#[no_mangle]
pub extern "C" fn pb_local_icons_device() -> *mut c_char {
    with_accounts(|accounts| json!(accounts.local_icons()))
}

/// Sets the device's website icon setting for local vaults: `{on}`.
///
/// # Safety
/// `icons` is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_set_local_icons_device(icons: *const c_char) -> *mut c_char {
    let icons = serde_json::from_str::<crate::store::LocalIcons>(&text(icons));
    with_accounts(|accounts| match icons {
        Ok(icons) => done(accounts.set_local_icons(icons)),
        Err(_) => failed(Error::Damaged("that choice")),
    })
}

/// Asks each site in a local vault that's due for its own icon, while the
/// vault's icon setting is on (site_icons.rs), and keeps what they answered
/// in the vault, in one save: `{ok, asked, kept}`. Nothing is asked with it
/// off, while it's locked, or where local vaults can't change. The sites
/// are asked without holding the app, four at a time, on a thread of the
/// core's own; what they answered is kept only if the vault is still open
/// as it was.
///
/// # Safety
/// `id` is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_local_icons_refresh(id: *const c_char) -> *mut c_char {
    let id = text(id);
    out(waiting(|| {
        let mut due = None;
        let asked = accounts_value(|accounts| {
            let on = accounts.local_icons_on(&id);
            match accounts.local(&id) {
                Some(vault) => {
                    if on {
                        due = vault.sites_due(crate::site_icons::now_ms());
                    }
                    json!({ "ok": true, "asked": 0, "kept": 0 })
                }
                None => json!({ "ok": false, "error": "That vault isn't on this device." }),
            }
        });
        let Some((opening, sites)) = due.filter(|(_, sites)| !sites.is_empty()) else {
            return asked;
        };
        let found = crate::site_icons::fetch_all(&crate::site_icons::Asker::new(), &sites);
        accounts_value(|accounts| match accounts.local(&id) {
            Some(vault) => {
                match vault.keep_site_icons(opening, found, crate::site_icons::now_ms()) {
                    Ok(kept) => json!({ "ok": true, "asked": sites.len(), "kept": kept }),
                    Err(e) => local_failed(e),
                }
            }
            None => json!({ "ok": true, "asked": sites.len(), "kept": 0 }),
        })
    }))
}

/// A picture from the person's files made into a login's picked icon
/// (pictures.rs, `PICKED`): read here, drawn again on a transparent square,
/// and encoded as a small PNG of the core's own, which the editor saves in
/// the login (picked_icon.rs). `{ok, png}` (base64), or the words to show.
/// Nothing is sent, and no vault is involved.
///
/// # Safety
/// `path` is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_icon_picture(path: *const c_char) -> *mut c_char {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use std::io::Read;
    let path = text(path);
    out(waiting(|| {
        let most = crate::pictures::PICKED.file as u64 + 1;
        let mut bytes = Vec::new();
        let read =
            std::fs::File::open(&path).and_then(|file| file.take(most).read_to_end(&mut bytes));
        if read.is_err() {
            return json!({ "ok": false, "error": "PassBundle couldn't open that file." });
        }
        match crate::pictures::icon_png(&bytes, &crate::pictures::PICKED) {
            Ok(png) => json!({ "ok": true, "png": STANDARD.encode(png) }),
            Err(e) => json!({ "ok": false, "error": e.to_string() }),
        }
    }))
}

/// Website icons for tests (the test-hooks feature): `{"here": true}` lets
/// local vaults ask stand-in sites on this computer, and `{"laterDays": n}`
/// makes the icons' clock n days later, so kept ones come due.
///
/// # Safety
/// `given` is null or a NUL-terminated UTF-8 string, valid for the call.
#[cfg(feature = "test-hooks")]
#[no_mangle]
pub unsafe extern "C" fn pb_test_site_icons(given: *const c_char) -> *mut c_char {
    let given: Value = serde_json::from_str(&text(given)).unwrap_or_default();
    if let Some(here) = given["here"].as_bool() {
        crate::site_icons::test_hooks::set_here(here);
    }
    if let Some(days) = given["laterDays"].as_u64() {
        crate::site_icons::test_hooks::set_later_days(days);
    }
    out(json!({ "ok": true }))
}

/// Items given expiration dates and reminder days whenever a vault opens,
/// for tests (the test-hooks feature): `{"<item id>": {"expires":
/// "YYYY-MM-DD", "remind": "7,1"}}`, replacing any given before; `{}` for
/// none. Lock and unlock (or sync) for an open vault to take them.
///
/// # Safety
/// `given` is null or a NUL-terminated UTF-8 string, valid for the call.
#[cfg(feature = "test-hooks")]
#[no_mangle]
pub unsafe extern "C" fn pb_test_expiration(given: *const c_char) -> *mut c_char {
    let given: std::collections::BTreeMap<String, Value> =
        serde_json::from_str(&text(given)).unwrap_or_default();
    *crate::vault::test_hooks::EXPIRING
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = given
        .into_iter()
        .filter_map(|(id, v)| {
            let date = v["expires"].as_str()?.to_owned();
            Some((id, (date, v["remind"].as_str().map(str::to_owned))))
        })
        .collect();
    out(json!({ "ok": true }))
}

/// Items given more fields whenever a vault opens, for tests (the
/// test-hooks feature): `{"<item id>": [{"name", "value", "type"}]}`, each
/// added after the item's own fields with upstream's type (0 text, 1
/// hidden, 2 yes or no), replacing any given before; `{}` for none. Lock and
/// unlock for an open vault to take them.
///
/// # Safety
/// `given` is null or a NUL-terminated UTF-8 string, valid for the call.
#[cfg(feature = "test-hooks")]
#[no_mangle]
pub unsafe extern "C" fn pb_test_fields(given: *const c_char) -> *mut c_char {
    let given: std::collections::BTreeMap<String, Vec<Value>> =
        serde_json::from_str(&text(given)).unwrap_or_default();
    *crate::vault::test_hooks::FIELDS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = given
        .into_iter()
        .map(|(id, fields)| {
            let fields = fields
                .iter()
                .filter_map(|f| {
                    Some((
                        f["name"].as_str()?.to_owned(),
                        f["value"].as_str().unwrap_or_default().to_owned(),
                        u8::try_from(f["type"].as_u64().unwrap_or(0)).ok()?,
                    ))
                })
                .collect();
            (id, fields)
        })
        .collect();
    out(json!({ "ok": true }))
}

/// The expiration reminders due now for an account's open vault
/// (expiration.rs), each said once: `{ok, title, due: {soon, expired},
/// standing: {soon, expired}}`. `title` is what to say ("2 items expire
/// soon"), null when nothing is due; `standing` is every item at one of its
/// steps, shown before or not, which a computer's desktop agent is told for
/// its tray. On a phone, `delivered` is the days whose reminder the phone
/// said while PassBundle was closed (`["YYYY-MM-DD"]`; null, or anything
/// else, for none): what they covered counts as shown first
/// (`App::reminders`).
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_reminders(
    account: *const c_char,
    delivered: *const c_char,
) -> *mut c_char {
    let account = text(account);
    let delivered: Vec<expiration::Date> = serde_json::from_str::<Vec<String>>(&text(delivered))
        .unwrap_or_default()
        .iter()
        .filter_map(|day| expiration::Date::parse_iso(day))
        .collect();
    let said = |found: expiration::Check| {
        json!({
            "ok": true,
            "title": expiration::words(found.due),
            "due": found.due,
            "standing": found.standing,
        })
    };
    with_vault(&account, |target| match target {
        Target::Account(app) => app.reminders(&delivered).map_or_else(failed, said),
        Target::Local(vault) => vault.reminders(&delivered).map_or_else(local_failed, said),
    })
}

/// What a phone says while PassBundle is closed (docs/phones.md), for every
/// account on it: `{ok, days: [{date, soon, expired}]}`, the days from today
/// with reminders ("YYYY-MM-DD"), soonest first, at most 30, each with how
/// many items expire soon and how many have expired, never which. Each
/// unlocked account's are worked out again first (`Accounts::reminder_plan`).
/// The phone makes its own words from the two numbers.
#[no_mangle]
pub extern "C" fn pb_reminder_plan() -> *mut c_char {
    with_accounts(|accounts| {
        let days: Vec<Value> = accounts
            .reminder_plan()
            .into_iter()
            .map(|(date, counts)| {
                json!({ "date": date.iso(), "soon": counts.soon, "expired": counts.expired })
            })
            .collect();
        json!({ "ok": true, "days": days })
    })
}

/// The logins with something to fix (health.rs), and the items expired or
/// expiring within 30 days (expiration.rs): `{ok, items: [{id, weak, reused,
/// unsecured, expires}]}`, `expires` an expiring item's label, else null.
/// Judged away from the app's other calls.
///
/// # Safety
/// `account` is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_health(account: *const c_char) -> *mut c_char {
    let account = text(account);
    let mut logins = None;
    let mut expiring = Vec::new();
    let _ = vault_value(&account, |target| {
        if let Some(vault) = target.vault() {
            logins = Some(crate::health::logins(vault));
            expiring = expiration::expiring(vault, expiration::Date::today())
                .into_iter()
                .map(|(item, status)| (item.id.clone(), expiration::label(status)))
                .collect();
        }
        Value::Null
    });
    let Some(logins) = logins else {
        return out(json!({ "ok": true, "items": [] }));
    };
    out(waiting(
        || json!({ "ok": true, "items": health_items(crate::health::report(&logins), &expiring) }),
    ))
}

/// The organizations whose owners and admins see how many of the person's
/// own passwords are weak, reused, or exposed (never which ones), by name, as
/// the server's `seen-by` last said this unlock (App::own_health_seen_by):
/// `["Harbor Dental"]`, or `[]` when none does. For the line Health and
/// Settings show the person (meta DESIGN.md, "Members' own passwords"). Test
/// builds (the test-hooks feature) answer what `pb_test_own_health_seen_by`
/// gave instead, when it gave something.
///
/// # Safety
/// `account` is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_own_health_seen_by(account: *const c_char) -> *mut c_char {
    let account = text(account);
    with_app(&account, |app| {
        #[cfg(feature = "test-hooks")]
        if let Some(given) = TEST_SEEN_BY
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
        {
            return json!(given);
        }
        json!(app.own_health_seen_by())
    })
}

/// Names `pb_own_health_seen_by` answers with instead of the server's, for
/// tests (the test-hooks feature): a list, replacing any given before, or
/// `null` for the core's own again.
#[cfg(feature = "test-hooks")]
static TEST_SEEN_BY: std::sync::Mutex<Option<Vec<String>>> = std::sync::Mutex::new(None);

/// # Safety
/// `names` is null or a NUL-terminated UTF-8 string, valid for the call.
#[cfg(feature = "test-hooks")]
#[no_mangle]
pub unsafe extern "C" fn pb_test_own_health_seen_by(names: *const c_char) -> *mut c_char {
    *TEST_SEEN_BY
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) =
        serde_json::from_str::<Option<Vec<String>>>(&text(names)).unwrap_or_default();
    out(json!({ "ok": true }))
}

/// Health's items: each login with a password to fix, and each item expired
/// or expiring within 30 days (`expires`, its label), each item once.
fn health_items(issues: Vec<crate::health::Issues>, expiring: &[(String, String)]) -> Vec<Value> {
    let label = |id: &str| {
        expiring
            .iter()
            .find(|(e, _)| e == id)
            .map(|(_, l)| l.clone())
    };
    let mut items: Vec<Value> = issues
        .iter()
        .map(|i| {
            let mut v = json!(i);
            v["expires"] = json!(label(&i.id));
            v
        })
        .collect();
    for (id, label) in expiring {
        if !issues.iter().any(|i| &i.id == id) {
            items.push(json!({ "id": id, "weak": false, "reused": 0, "unsecured": false, "expires": label }));
        }
    }
    items
}

/// An item's past versions (history.rs), from the server: `{ok,
/// hidePasswords, canRestore, canClear, unreadable, versions: [{id,
/// revisionDate, savedBy, opens, restorable, changes, rows}]}`, newest
/// first, without the versions that look the same as the one before
/// (`history::distinct`). A secret's values in `rows` are null
/// (`pb_item_version` shows them).
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_history(account: *const c_char, id: *const c_char) -> *mut c_char {
    let account = text(account);
    let id = text(id);
    with_app_waiting(&account, |app| match app.history(&id) {
        Ok(_) => history_view(app, &id),
        Err(e) => failed(e),
    })
}

fn history_view(app: &App, id: &str) -> Value {
    let (Some(vault), Some(history)) = (app.vault(), app.kept_history(id)) else {
        return failed(Error::Damaged("no such item"));
    };
    let Some(current) = vault.item(id) else {
        return failed(Error::Damaged("no such item"));
    };
    let grid = vault.grid(current);
    let editable = matches!(
        current.kind,
        ItemKind::Login | ItemKind::SecureNote | ItemKind::Card | ItemKind::Identity
    );
    let can_restore = editable && grid.edit && grid.see_passwords && !current.deleted;
    let opened: Vec<&Item> = history
        .versions
        .iter()
        .filter_map(|v| v.item.as_ref())
        .collect();
    let listed = crate::history::distinct(&opened, current);
    let mut opened_at = 0;
    let mut versions = Vec::new();
    for v in &history.versions {
        let saved_by = crate::history::saved_by(&v.saved_by, &vault.user_id);
        let base = json!({ "id": v.id, "revisionDate": v.revision_date, "savedBy": saved_by });
        match &v.item {
            None if history.hide_passwords => versions.push(base),
            None => {}
            Some(item) => {
                let show = listed[opened_at];
                opened_at += 1;
                if !show {
                    continue;
                }
                let rows = crate::history::rows(item, current, false);
                let mut view = base;
                view["opens"] = json!(true);
                view["changes"] = json!(rows.iter().filter(|r| r.changed).count());
                view["restorable"] = json!(
                    can_restore
                        && item.kind == current.kind
                        && item.organization_id == current.organization_id
                        && item.kept.key == current.kept.key
                );
                view["rows"] = json!(rows);
                versions.push(view);
            }
        }
    }
    let unreadable = if history.hide_passwords {
        0
    } else {
        history.versions.iter().filter(|v| v.item.is_none()).count()
    };
    json!({
        "ok": true,
        "hidePasswords": history.hide_passwords,
        "canRestore": can_restore,
        "canClear": grid.view_history && vault.may_clear_history(current),
        "unreadable": unreadable,
        "versions": versions,
    })
}

/// One version beside the item now, with its secrets when `reveal` is
/// "true" (and the person may see them): `{ok, rows}`. From the history
/// `pb_history` asked for last. `dropsPasskeys` says who each passkey is for
/// that restoring it would take from the item (`Vault::restore_drops`).
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_item_version(
    account: *const c_char,
    id: *const c_char,
    version_id: *const c_char,
    reveal: *const c_char,
) -> *mut c_char {
    let account = text(account);
    let (id, version_id, reveal) = (text(id), text(version_id), text(reveal) == "true");
    with_app(&account, |app| {
        let (Some(vault), Some(history)) = (app.vault(), app.kept_history(&id)) else {
            return failed(Error::Damaged("no such version"));
        };
        let Some(current) = vault.item(&id) else {
            return failed(Error::Damaged("no such item"));
        };
        let Some(version) = history
            .versions
            .iter()
            .find(|v| v.id == version_id)
            .and_then(|v| v.item.as_ref())
        else {
            return failed(Error::Damaged("no such version"));
        };
        let reveal = reveal && vault.grid(current).see_passwords && app.may_use(current);
        json!({
            "ok": true,
            "rows": crate::history::rows(version, current, reveal),
            "dropsPasskeys": vault.restore_drops(version, current),
        })
    })
}

/// Restores one of an item's versions as a normal edit, then syncs: `{ok}`,
/// or the words to show. From the history `pb_history` asked for last.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_restore_version(
    account: *const c_char,
    id: *const c_char,
    version_id: *const c_char,
) -> *mut c_char {
    let account = text(account);
    let (id, version_id) = (text(id), text(version_id));
    with_app_waiting(&account, |app| done(app.restore_version(&id, &version_id)))
}

/// Clears an item's history (`version_id` empty) or deletes one version:
/// `{ok}`, or the words to show.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_delete_history(
    account: *const c_char,
    id: *const c_char,
    version_id: *const c_char,
) -> *mut c_char {
    let account = text(account);
    let (id, version_id) = (text(id), text(version_id));
    with_app_waiting(&account, |app| {
        done(app.delete_history(&id, Some(version_id.as_str()).filter(|v| !v.is_empty())))
    })
}

/// Makes a folder: `{ok, id}`, or the words to show.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_create_folder(
    account: *const c_char,
    name: *const c_char,
) -> *mut c_char {
    let account = text(account);
    let name = text(name);
    with_vault_waiting(&account, |target| match target {
        Target::Account(app) => match app.create_folder(&name) {
            Ok(id) => json!({ "ok": true, "id": id }),
            Err(e) => failed(e),
        },
        Target::Local(vault) => match vault.create_folder(&name) {
            Ok(id) => json!({ "ok": true, "id": id }),
            Err(e) => local_failed(e),
        },
    })
}

/// Makes a shared folder in an organization where the person may
/// (`App::create_collection`), then syncs: `{ok, id}`, or the words to show.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_create_collection(
    account: *const c_char,
    organization: *const c_char,
    name: *const c_char,
) -> *mut c_char {
    let (account, organization, name) = (text(account), text(organization), text(name));
    with_app_waiting(&account, |app| {
        match app.create_collection(&organization, &name) {
            Ok(id) => json!({ "ok": true, "id": id }),
            Err(e) => failed(e),
        }
    })
}

/// "Change password" for a login (change_password.rs): the site's own
/// change-password page from Apple's list; else, for someone who shows
/// websites' icons, the one the server's icon service knows; else the
/// website itself: `{ok, url}`, or the words to show for a login with no
/// website. The server is asked without holding up the app's other calls.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_change_password_page(
    account: *const c_char,
    id: *const c_char,
) -> *mut c_char {
    let (account, id) = (text(account), text(id));
    let mut websites = Vec::new();
    let mut source = None;
    let asked = vault_value(&account, |target| match target {
        Target::Account(app) => match app.change_password_websites(&id) {
            Ok(found) => {
                websites = found;
                source = app.icon_source();
                json!({ "ok": true })
            }
            Err(e) => failed(e),
        },
        // The app's own list, then the site itself: a local vault's server
        // is no one's (DESIGN.md in the meta repo, "Nothing on the network").
        Target::Local(vault) => match vault.vault() {
            None => local_failed(LocalError::Locked),
            Some(opened) => match opened.item(&id) {
                None => local_failed(LocalError::NoSuchItem),
                Some(item) => {
                    if item.kind == ItemKind::Login {
                        websites = crate::change_password::websites(&item.uris);
                    }
                    json!({ "ok": true })
                }
            },
        },
    });
    if asked["ok"] != true {
        return out(asked);
    }
    let Some((first, _)) = websites.first() else {
        return out(failed(Error::Refused("this login has no website to open")));
    };
    if let Some(page) = websites
        .iter()
        .find_map(|(_, host)| crate::change_password::listed_page(host))
    {
        return out(json!({ "ok": true, "url": page }));
    }
    let first = first.clone();
    let Some((server, _)) = source else {
        return out(json!({ "ok": true, "url": first }));
    };
    out(waiting(move || {
        let server = crate::server::Server::new(&server, crate::server::Device::this_one(""));
        let found = server.ok().and_then(|server| {
            websites.iter().find_map(|(address, host)| {
                server.change_password_uri(address, host).ok().flatten()
            })
        });
        json!({ "ok": true, "url": found.unwrap_or(first) })
    }))
}

/// Renames a folder: `{ok}`, or the words to show.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_rename_folder(
    account: *const c_char,
    id: *const c_char,
    name: *const c_char,
) -> *mut c_char {
    let account = text(account);
    let (id, name) = (text(id), text(name));
    with_vault_waiting(&account, |target| match target {
        Target::Account(app) => done(app.rename_folder(&id, &name)),
        Target::Local(vault) => local_done(vault.rename_folder(&id, &name)),
    })
}

/// Deletes a folder; its items stay, in no folder: `{ok}`, or the words to show.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_delete_folder(
    account: *const c_char,
    id: *const c_char,
) -> *mut c_char {
    let account = text(account);
    let id = text(id);
    with_vault_waiting(&account, |target| match target {
        Target::Account(app) => done(app.delete_folder(&id)),
        Target::Local(vault) => local_done(vault.delete_folder(&id)),
    })
}

/// Saves one of an item's attachments to the Downloads folder (docs/core.md,
/// "Attachments"): `{ok, path}`, or the words to show.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_save_attachment(
    account: *const c_char,
    id: *const c_char,
    attachment_id: *const c_char,
) -> *mut c_char {
    let account = text(account);
    let (id, attachment_id) = (text(id), text(attachment_id));
    out(attachment_then(
        &account,
        &id,
        &attachment_id,
        |file| match file.save() {
            Ok(path) => json!({ "ok": true, "path": path.to_string_lossy() }),
            Err(e) => failed(e),
        },
    ))
}

/// Saves one of an item's attachments in `dir` (an iPhone's Documents folder,
/// which Files shows): `{ok, path}`, or the words to show.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_save_attachment_in(
    account: *const c_char,
    id: *const c_char,
    attachment_id: *const c_char,
    dir: *const c_char,
) -> *mut c_char {
    let account = text(account);
    let (id, attachment_id, dir) = (text(id), text(attachment_id), text(dir));
    out(attachment_then(
        &account,
        &id,
        &attachment_id,
        |file| match file.save_in(std::path::Path::new(&dir)) {
            Ok(path) => json!({ "ok": true, "path": path.to_string_lossy() }),
            Err(e) => failed(e),
        },
    ))
}

/// The upload under way, for every screen that asks (`pb_upload_progress`)
/// and the person's Cancel (`pb_upload_cancel`). One at a time.
static UPLOAD: crate::app::Progress = crate::app::Progress::new();
static UPLOADING: AtomicBool = AtomicBool::new(false);
/// The upload's step that has the app, or waits for it (0 when none): the
/// screens don't read from the core then, as with any slow call. Each step
/// has a number of its own, so the go-ahead for one never lets another by.
static UPLOAD_WANTS_APP: AtomicU64 = AtomicU64::new(0);
static UPLOAD_STEPS: AtomicU64 = AtomicU64::new(0);
/// The step the screens have stopped reading from the core for
/// (`pb_upload_go`).
static UPLOAD_GO: AtomicU64 = AtomicU64::new(0);
/// How long a step waits for the screens' go-ahead before it takes the app
/// anyway: a screen's read then waits for the step, which is all the
/// go-ahead spares it.
const UPLOAD_GO_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// Attaches the file at `path` to an item, under `name` (the file's own
/// name when empty), with the item's account's keys (docs/core.md,
/// "Attachments"): `{ok, id, synced}`, or the words to show (`canceled`
/// when the person stopped it, with nothing to say). `synced` is false when
/// the server has the file but the sync after didn't come through.
///
/// Slow: from a background isolate. The app is held only for the moments
/// that need it (app/files.rs, `attach`), so the screens' reads, locking,
/// and `pb_upload_progress` go on while the file travels. Before each of
/// those moments, `pb_upload_progress` says `wantsApp`, and the step waits
/// for the screens to stop reading from the core (`pb_upload_go`). One
/// file at a time: a second call while one runs is refused.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_attach_file(
    account: *const c_char,
    id: *const c_char,
    path: *const c_char,
    name: *const c_char,
) -> *mut c_char {
    let account = text(account);
    let (id, path, name) = (text(id), text(path), text(name));
    caught(|| attach_file(&account, &id, &path, &name))
}

/// What `pb_attach_file` does. A local vault's attachments are piece 12's:
/// refused at the first step, before anything is read (`upload_file`).
fn attach_file(account: &str, id: &str, path: &str, name: &str) -> Value {
    upload_file(account, NotLocal::NotYet, |on_app| {
        let path = std::path::Path::new(path);
        match crate::app::attach(on_app, id, path, name, &UPLOAD) {
            Ok(attached) => json!({ "ok": true, "id": attached.id, "synced": attached.synced }),
            Err(e) => failed(e),
        }
    })
}

/// A file's upload (an attachment's or a file Send's), on a thread of the
/// core's own (as `with_app_waiting`): `go` runs the upload, taking the
/// account's app only when it asks for it, and only once the screens have
/// stopped reading from the core (`pb_upload_go`), or after a short wait.
/// One file at a time. A local vault's id is refused (`why`) at the first
/// step that asks for the app, which comes before the file is read; the
/// check takes no lock of its own, so an account's upload starts as soon as
/// it did.
fn upload_file(
    account: &str,
    why: NotLocal,
    go: impl FnOnce(crate::app::Reach<'_>) -> Value + Send,
) -> Value {
    if UPLOADING.swap(true, Ordering::SeqCst) {
        return failed(Error::Refused(
            "another file is still uploading. Wait for it to finish, or cancel it",
        ));
    }
    UPLOAD.begin();
    let mut refused = None;
    let done = std::thread::scope(|scope| {
        scope
            .spawn(|| {
                catch_unwind(AssertUnwindSafe(|| {
                    let mut on_app = |call: &mut dyn FnMut(&mut App)| {
                        let step = UPLOAD_STEPS.fetch_add(1, Ordering::SeqCst) + 1;
                        UPLOAD_WANTS_APP.store(step, Ordering::SeqCst);
                        let asked = Instant::now();
                        while UPLOAD_GO.load(Ordering::SeqCst) != step
                            && asked.elapsed() < UPLOAD_GO_WAIT
                        {
                            std::thread::sleep(std::time::Duration::from_millis(5));
                        }
                        let answer = app_value_or(account, why, |app| {
                            call(app);
                            Value::Null
                        });
                        if answer["local"] == true {
                            refused = Some(answer);
                        }
                        UPLOAD_WANTS_APP.store(0, Ordering::SeqCst);
                    };
                    let done = go(&mut on_app);
                    refused.take().unwrap_or(done)
                }))
                .unwrap_or_else(|_| json!({ "ok": false, "error": STOPPED }))
            })
            .join()
            .unwrap_or_else(|_| json!({ "ok": false, "error": STOPPED }))
    });
    UPLOAD.end();
    // A step that stopped partway (a panic) leaves nothing said to have it.
    UPLOAD_WANTS_APP.store(0, Ordering::SeqCst);
    UPLOADING.store(false, Ordering::SeqCst);
    done
}

/// How far the upload under way is: `{phase, done, total, wantsApp}`, the
/// phase one of "reading", "encrypting", "sending", "finishing", or null
/// when no file is uploading; `done` and `total` are bytes of that phase
/// (`total` 0 when it has no amount to show); `wantsApp` the number of the
/// step that has the app or waits for it, 0 when none: the screens don't
/// read from the core until it's 0 again, and say so with `pb_upload_go`.
/// Never waits for the app.
#[no_mangle]
pub extern "C" fn pb_upload_progress() -> *mut c_char {
    let (done, total) = UPLOAD.amounts();
    out(json!({
        "phase": UPLOAD.phase().map(crate::app::Phase::word),
        "done": done,
        "total": total,
        "wantsApp": UPLOAD_WANTS_APP.load(Ordering::SeqCst),
    }))
}

/// The screens have stopped reading from the core for the upload's step
/// numbered `step` (`pb_upload_progress`, `wantsApp`): it may take the app.
#[no_mangle]
pub extern "C" fn pb_upload_go(step: u64) {
    UPLOAD_GO.store(step, Ordering::SeqCst);
}

/// The largest file the app attaches here (app/files.rs, `MAX_FILE`):
/// `{bytes, refusal}`, the words for a larger one. A phone's picker asks
/// before it copies a file into the app's cache, so one that's too large is
/// never copied.
#[no_mangle]
pub extern "C" fn pb_attach_limit() -> *mut c_char {
    out(json!({
        "bytes": crate::app::MAX_FILE,
        "refusal": crate::app::too_large().to_string(),
    }))
}

/// The person's Cancel for the upload under way: it stops at the next
/// piece, and the record the server made for it is deleted. Once the server
/// has the whole file, it's attached. Never waits for the app.
#[no_mangle]
pub extern "C" fn pb_upload_cancel() {
    UPLOAD.cancel();
}

/// Deletes one of an item's attachments, then syncs: `{ok, synced}`, or the
/// words to show. Slow: from a background isolate.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_delete_attachment(
    account: *const c_char,
    id: *const c_char,
    attachment_id: *const c_char,
) -> *mut c_char {
    let account = text(account);
    let (id, attachment_id) = (text(id), text(attachment_id));
    with_app_waiting_or(&account, NotLocal::NotYet, |app| {
        match app.delete_attachment(&id, &attachment_id) {
            Ok(synced) => json!({ "ok": true, "synced": synced }),
            Err(e) => failed(e),
        }
    })
}

/// Writes an attachment into a file Android opened for it (android.rs):
/// `{ok}`, or the words to show. Slow: off the main thread.
#[cfg(target_os = "android")]
pub(crate) fn write_attachment_to(account: &str, id: &str, attachment_id: &str, fd: i32) -> Value {
    attachment_then(account, id, attachment_id, |file| done(file.write_to(fd)))
}

/// The logins with a passkey for a site (its ID), for a phone's list of
/// passkeys (docs/phones.md, "Passkeys"), from every unlocked account:
/// `{locked, account}` while none is (the account the screens show, to
/// unlock), or `{account, accounts: [{id, label}], items: [{id, account,
/// accountLabel, name, userName, userDisplayName, credentialId, userHandle,
/// discoverable, reprompt}]}`, the IDs in base64url, each with its account's
/// id on this device, which signing with it names, and with more than one
/// account here, its name or email. `accounts` are the unlocked ones, the
/// one shown first, where a new passkey can go. Never a key.
///
/// # Safety
/// `rp_id` is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_passkeys(rp_id: *const c_char) -> *mut c_char {
    caught(|| passkeys(&text(rp_id)))
}

/// The unlocked accounts, the one the screens show first, as `{id, label}`:
/// where a new passkey can go.
fn unlocked_accounts(accounts: &Accounts, shown: &str) -> Vec<Value> {
    let mut unlocked: Vec<Value> = accounts
        .unlocked()
        .map(|(id, _)| json!({ "id": id, "label": accounts.label(id) }))
        .collect();
    unlocked.sort_by_key(|a| a["id"] != json!(shown));
    unlocked
}

/// The unlocked accounts, as `unlocked_accounts` has them, each saying
/// whether a new passkey can go in a new login there (`newLogin`), and if
/// not, why (`noNewLogin`), in the words the phones show in place of
/// offering one (`App::no_new_passkey_login`); and the shared folder it
/// goes in, by name, where it's not Personal (`newLoginFolder`,
/// `App::new_passkey_login_folder`).
fn new_login_accounts(accounts: &Accounts, shown: &str) -> Vec<Value> {
    let mut unlocked = unlocked_accounts(accounts, shown);
    for account in &mut unlocked {
        let app = account["id"].as_str().and_then(|id| accounts.get(id));
        let why = app.and_then(App::no_new_passkey_login);
        account["newLogin"] = json!(why.is_none());
        account["noNewLogin"] = json!(why);
        account["newLoginFolder"] = json!(app.and_then(App::new_passkey_login_folder));
    }
    unlocked
}

/// `pb_passkeys`, for Android's JNI too.
pub(crate) fn passkeys(rp_id: &str) -> Value {
    accounts_value(|accounts| {
        lock_if_due(accounts);
        let Some(shown) = accounts.active().map(str::to_owned) else {
            return json!({ "locked": true, "signedOut": true });
        };
        let several = accounts.summaries().len() > 1;
        let unlocked = unlocked_accounts(accounts, &shown);
        if unlocked.is_empty() {
            return json!({ "locked": true, "account": shown });
        }
        // Whether each account asks the person again before signing in with
        // a passkey for this site (passkey_ask_again.rs): read once each.
        let mut asks_again: std::collections::HashMap<String, bool> =
            std::collections::HashMap::new();
        let items: Vec<Value> = accounts
            .passkeys_for(rp_id)
            .into_iter()
            .filter_map(|(account, item)| {
                let passkey = item.passkey.as_ref()?;
                let raw = crate::passkey::credential_id(&passkey.credential_id).ok()?;
                let ask_again = *asks_again.entry(account.to_owned()).or_insert_with(|| {
                    accounts
                        .get(account)
                        .is_none_or(|app| app.passkey_ask_again().asks(rp_id))
                });
                Some(json!({
                    "id": item.id,
                    "account": account,
                    "accountLabel": several.then(|| accounts.label(account)),
                    "name": item.name,
                    "userName": passkey.user_name,
                    "userDisplayName": passkey.user_display_name,
                    "credentialId": base64url(&raw),
                    "userHandle": passkey.user_handle,
                    // A site that names no credential gets only these.
                    "discoverable": passkey.discoverable,
                    "reprompt": item.kept.reprompt != 0,
                    // The person confirms it's them first, whatever the site
                    // asks for (DESIGN.md in the meta repo, "Asking again
                    // before a passkey sign-in (D38)").
                    "askAgain": ask_again,
                }))
            })
            .collect();
        json!({ "locked": false, "account": shown, "accounts": unlocked, "items": items })
    })
}

/// Runs a slow call on a thread of the core's own, as `with_app_waiting`.
fn waiting(call: impl FnOnce() -> Value + Send) -> Value {
    std::thread::scope(|scope| {
        scope
            .spawn(call)
            .join()
            .unwrap_or_else(|_| json!({ "ok": false, "error": "The core stopped unexpectedly." }))
    })
}

/// Signs in to a site with a login's passkey (docs/core.md, "Passkeys"), from
/// the account named:
/// `{ok, authenticatorData, signature, credentialId, userHandle}` in
/// base64url, or the words to show. `client_data_hash` is base64url (32
/// bytes); `user_verified` is "true" when the person proved who they are in
/// this sign-in. Waits on the network when the passkey counts its uses
/// (refused at once, in words that say why, where its login is one of the
/// person's own that an organization keeps out of Personal).
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_passkey_assert(
    account: *const c_char,
    id: *const c_char,
    rp_id: *const c_char,
    client_data_hash: *const c_char,
    user_verified: *const c_char,
) -> *mut c_char {
    let (account, id, rp_id, hash, verified) = (
        text(account),
        text(id),
        text(rp_id),
        text(client_data_hash),
        text(user_verified),
    );
    out(waiting(|| {
        passkey_assert(&account, &id, &rp_id, &hash, verified == "true")
    }))
}

/// `pb_passkey_assert`, for Android's JNI too (off the main thread).
pub(crate) fn passkey_assert(
    account: &str,
    id: &str,
    rp_id: &str,
    client_data_hash: &str,
    user_verified: bool,
) -> Value {
    use base64::Engine;
    let hash: Option<[u8; 32]> = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(client_data_hash.trim_end_matches('='))
        .ok()
        .and_then(|h| h.try_into().ok());
    let Some(hash) = hash else {
        return failed(Error::Damaged("a client data hash that isn't 32 bytes"));
    };
    accounts_value(|accounts| {
        lock_if_due(accounts);
        // A local vault's passkeys are piece 9's.
        on_account(accounts, account, NotLocal::NotYet, |app| {
            match app.passkey_assert(id, rp_id, &hash, user_verified) {
                Ok(a) => json!({
                    "ok": true,
                    "authenticatorData": base64url(&a.authenticator_data),
                    "signature": base64url(&a.signature),
                    "credentialId": base64url(&a.credential_id),
                    // None stored: left out, as WebAuthn has it, rather than empty.
                    "userHandle": (!a.user_handle.is_empty()).then(|| base64url(&a.user_handle)),
                }),
                Err(e) => failed(e),
            }
        })
    })
}

/// A new passkey's request, as the phones send it (`pb_passkey_logins`,
/// `pb_passkey_create`): its site's ID, the account's user handle (base64url
/// in the request), the credential IDs the site has already (`exclude`,
/// base64url), and the Android app asking (`app`, its package, once the
/// site's asset links name it; none for a browser, and on iOS).
struct PasskeyRequest {
    rp_id: String,
    user_handle: Vec<u8>,
    exclude: Vec<Vec<u8>>,
    app: Option<String>,
}

impl PasskeyRequest {
    /// From the request's JSON; None without a site's ID or a user handle.
    fn read(r: &Value) -> Option<PasskeyRequest> {
        use base64::Engine;
        let decode = |text: &str| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(text.trim_end_matches('='))
                .ok()
        };
        let rp_id = r["rpId"].as_str()?.to_owned();
        let user_handle = r["userHandle"].as_str().and_then(decode)?;
        let exclude = r["exclude"]
            .as_array()
            .map(|ids| {
                ids.iter()
                    .filter_map(|id| id.as_str().and_then(decode))
                    .collect()
            })
            .unwrap_or_default();
        let app = r["app"]
            .as_str()
            .filter(|a| !a.is_empty())
            .map(str::to_owned);
        Some(PasskeyRequest {
            rp_id,
            user_handle,
            exclude,
            app,
        })
    }

    fn site(&self) -> crate::matching::PasskeySite<'_> {
        crate::matching::PasskeySite {
            rp_id: &self.rp_id,
            user_handle: &self.user_handle,
            app: self.app.as_deref(),
        }
    }
}

/// Where a new passkey can go (docs/core.md, "Passkeys", "Where it goes"),
/// for a phone to ask before it's made, from every unlocked account: from
/// `{rpId, userHandle, exclude, app}` as `pb_passkey_create` takes them,
/// `{locked, account}` while none is unlocked (the account the screens
/// show, to unlock), or `{ok, locked: false, account, accounts: [{id,
/// label, newLogin, noNewLogin, newLoginFolder}], excluded, items: [{id, account,
/// accountLabel, name, userName, replaces, passkeyUserName, reprompt}]}`.
/// `excluded` says an unlocked account has one of the site's `exclude`
/// passkeys already: nothing is offered then, and the site is told so, as
/// WebAuthn has it. `items` are the logins it can go in (matching.rs,
/// `Vault::passkey_target`), each with its account's id on this device
/// and, with more than one account here, its name or email; `replaces`
/// marks the one with the site's passkey for this account, which the new
/// one would replace (its account name on the site in `passkeyUserName`),
/// and those come first. `accounts` are the unlocked ones, the one shown
/// first, each saying whether a new login can go in it (`newLogin`), as
/// `pb_passkey_create` would make one (`App::new_passkey_login`), and if
/// not, the words to show in place of offering one (`noNewLogin`): where
/// an organization keeps items out of Personal and the person has no
/// shared folder to add to, or a policy removes logins. Never a key or a
/// password.
///
/// # Safety
/// `request` is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_passkey_logins(request: *const c_char) -> *mut c_char {
    caught(|| passkey_logins(&text(request)))
}

/// `pb_passkey_logins`, for Android's JNI too.
pub(crate) fn passkey_logins(request: &str) -> Value {
    let r: Value = serde_json::from_str(request).unwrap_or(Value::Null);
    let Some(request) = PasskeyRequest::read(&r) else {
        return failed(Error::Damaged(
            "a passkey request without a site or an account",
        ));
    };
    accounts_value(|accounts| {
        lock_if_due(accounts);
        let Some(shown) = accounts.active().map(str::to_owned) else {
            return json!({ "locked": true, "signedOut": true });
        };
        let unlocked = new_login_accounts(accounts, &shown);
        if unlocked.is_empty() {
            return json!({ "locked": true, "account": shown });
        }
        let excluded = accounts.has_passkey_among(&request.rp_id, &request.exclude);
        let items: Vec<Value> = if excluded {
            Vec::new()
        } else {
            accounts
                .passkey_logins(&request.site())
                .into_iter()
                .map(|(account, item, replaces)| {
                    json!({
                        "id": item.id,
                        "account": account,
                        "accountLabel": account_label(accounts, account),
                        "name": item.name,
                        "userName": item.username,
                        "replaces": replaces,
                        "passkeyUserName": item
                            .passkey
                            .as_ref()
                            .filter(|_| replaces)
                            .and_then(|p| p.user_name.as_deref()),
                        "reprompt": item.kept.reprompt != 0,
                    })
                })
                .collect()
        };
        json!({
            "ok": true,
            "locked": false,
            "account": shown,
            "accounts": unlocked,
            "excluded": excluded,
            "items": items,
        })
    })
}

/// Makes a passkey for a site (docs/core.md, "Passkeys", "Making one"), from
/// `{account, rpId, rpName, userHandle, userName, userDisplayName,
/// userVerified, discoverable, login, exclude, app}` (IDs and the user
/// handle in base64url; `account` the account it goes in, by its id on this
/// device; `login` the item it goes in, one `pb_passkey_logins` offered, or
/// null for a new login; `app` the Android app asking, by its package, once
/// the site's asset links name it): `{ok, itemId, credentialId,
/// attestationObject, authenticatorData, publicKey}` in base64url, or the
/// words to show. Waits on the network: it's saved first.
///
/// # Safety
/// `request` is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_passkey_create(request: *const c_char) -> *mut c_char {
    let request = text(request);
    out(waiting(|| passkey_create(&request)))
}

/// `pb_passkey_create`, for Android's JNI too (off the main thread).
pub(crate) fn passkey_create(request: &str) -> Value {
    let r: Value = serde_json::from_str(request).unwrap_or(Value::Null);
    let Some(PasskeyRequest {
        rp_id,
        user_handle,
        exclude,
        app: package,
    }) = PasskeyRequest::read(&r)
    else {
        return failed(Error::Damaged(
            "a passkey request without a site or an account",
        ));
    };
    let text_of = |key: &str| r[key].as_str().map(str::to_owned);
    let (rp_name, user_name, user_display_name, login) = (
        text_of("rpName"),
        text_of("userName"),
        text_of("userDisplayName"),
        text_of("login"),
    );
    let user_verified = r["userVerified"].as_bool() == Some(true);
    let discoverable = r["discoverable"].as_bool() != Some(false);
    let account = r["account"].as_str().unwrap_or_default().to_owned();
    accounts_value(|accounts| {
        lock_if_due(accounts);
        // A local vault's passkeys are piece 9's.
        on_account(accounts, &account, NotLocal::NotYet, |app| {
            match app.passkey_create(&crate::app::NewPasskey {
                rp_id: &rp_id,
                rp_name: rp_name.as_deref(),
                user_handle: &user_handle,
                user_name: user_name.as_deref(),
                user_display_name: user_display_name.as_deref(),
                user_verified,
                discoverable,
                login: login.as_deref(),
                exclude: &exclude,
                app: package.as_deref(),
            }) {
                Ok(made) => json!({
                    "ok": true,
                    "itemId": made.item_id,
                    "credentialId": base64url(&made.credential_id),
                    "attestationObject": base64url(&made.attestation_object),
                    "authenticatorData": base64url(&made.authenticator_data),
                    "publicKey": base64url(&made.public_key),
                }),
                Err(e) => {
                    // The site's own "already registered" (InvalidStateError).
                    let excluded = e == Error::Refused(crate::app::ALREADY_HAS_PASSKEY);
                    let mut answer = failed(e);
                    answer["excluded"] = json!(excluded);
                    answer
                }
            }
        })
    })
}

/// The master password as proof the person is who they are, for a passkey
/// (Android's JNI): `{ok}`, or the words to show. Slow (the KDF).
#[cfg(target_os = "android")]
pub(crate) fn check_master_password(account: &str, password: &str) -> Value {
    accounts_value(|accounts| {
        lock_if_due(accounts);
        on_account(accounts, account, NotLocal::PasswordAsText, |app| {
            done(app.check_master_password(password))
        })
    })
}

fn base64url(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// Sign-in requests waiting for this account's answer (docs/core.md,
/// "Approving a sign-in"), from the server, newest first: `{ok, requests:
/// [{id, device, ip, location, locationSource, fingerprint, ageSeconds,
/// secondsLeft}], checks: [{id,
/// device, deviceType, ip, location, ageSeconds, secondsLeft, emailAfter}],
/// locationSource: {name, url}}`, `checks` being sign-ins on new devices
/// waiting for approval with the number they show (new_device.rs), and
/// `locationSource` who the locations are from (null when the server has
/// none; each request carries its own). Only while unlocked; the app asks
/// every few seconds then.
///
/// The server is asked without holding the app, on a thread of the core's
/// own, so the screens' reads and locking go on meanwhile. What it lists is
/// kept with the account asked for, which alone can approve them. A server
/// that can't list new devices' checks lists none.
///
/// Then, at most once a minute, what waits for the account's organizations'
/// event logs goes to its server the same way (app/activity.rs): upstream's
/// apps send theirs every minute while unlocked.
///
/// # Safety
/// `account` is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_sign_in_requests(account: *const c_char) -> *mut c_char {
    let account = text(account);
    out(std::thread::scope(|scope| {
        scope
            .spawn(|| {
                let mut prep = None;
                let asked = app_value(&account, |app| match app.sign_in_requests_prep() {
                    Ok(p) => {
                        prep = Some(p);
                        json!({ "ok": true })
                    }
                    Err(e) => failed(e),
                });
                let Some(prep) = prep else { return asked };
                // The session refreshed, if it needs it, with the app let go.
                let call = match prep.call() {
                    Ok((call, refreshed)) => {
                        if let Some(refreshed) = &refreshed {
                            let _ = app_value(&account, |app| {
                                app.sign_in_requests_refreshed(&prep, refreshed);
                                Value::Null
                            });
                        }
                        call
                    }
                    Err(e) => return not_refreshed(&account, e),
                };
                let fetched = call.fetch();
                let checks = call.fetch_new_devices();
                send_activity_when_due(&account);
                app_value(&account, |app| {
                    match fetched.and_then(|f| app.keep_sign_in_requests(&call, f)) {
                        Ok(requests) => {
                            let (checks, source) = app
                                .keep_new_device_checks(&call, checks)
                                .unwrap_or_default();
                            json!({
                                "ok": true,
                                "requests": sign_in_requests(&requests),
                                // A session that began from another
                                // device's approval approves none.
                                "approves": call.approves,
                                "checks": new_device_checks(&checks),
                                "locationSource": source.map(|s| json!({ "name": s.name, "url": s.url })),
                            })
                        }
                        Err(e) => failed(e),
                    }
                })
            })
            .join()
            .unwrap_or_else(|_| json!({ "ok": false, "error": "The core stopped unexpectedly." }))
    }))
}

/// Why a session refreshed with the app let go wasn't. Where the server said
/// the session is over, what that takes with it (`App::settle_session`) is
/// done before this answers, as for a call that has the app: a phone may
/// stop PassBundle right after a push's calls.
fn not_refreshed(account: &str, why: Error) -> Value {
    if why.signed_out() {
        let _ = app_value(account, |_| Value::Null);
    }
    failed(why)
}

/// Sends what waits for an account's organizations' event logs, if a
/// minute has gone by since the last try (app/activity.rs), without holding
/// the app while its server is asked. What isn't taken waits.
fn send_activity_when_due(account: &str) {
    let mut prep = None;
    app_value(account, |app| {
        prep = app.activity_prep(true).ok().flatten();
        Value::Null
    });
    let Some(prep) = prep else { return };
    // The session refreshed, if it needs it, with the app let go.
    let taken = match prep.call() {
        Ok((call, refreshed)) => {
            if let Some(refreshed) = &refreshed {
                app_value(account, |app| {
                    app.activity_refreshed(&prep, refreshed);
                    Value::Null
                });
            }
            call.send().0
        }
        Err(_) => Vec::new(),
    };
    app_value(account, |app| {
        app.activity_sent(&taken);
        Value::Null
    });
}

/// Push to phones (push.rs; DESIGN.md in the meta repo, "Push to phones"):
/// an account's push call, made ready without asking the server (locking
/// the account first if its time is up), then, with the core free for the
/// app's other calls, the session refreshed if it needs it and `then`, on a
/// thread of the core's own, as the sign-in requests are asked. Locked or
/// not: the phone's own code asks when a message comes, with PassBundle
/// closed.
fn push_value(account: &str, then: impl FnOnce(&crate::push::PushCall) -> Value + Send) -> Value {
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                let mut prep = None;
                let asked = accounts_value(|accounts| {
                    lock_if_due(accounts);
                    if account.is_empty() {
                        return failed(Error::SignedOut);
                    }
                    on_account(accounts, account, NotLocal::Account, |app| {
                        match app.push_prep() {
                            Ok(p) => {
                                prep = Some(p);
                                json!({ "ok": true })
                            }
                            Err(e) => failed(e),
                        }
                    })
                });
                let Some(prep) = prep else { return asked };
                // The session refreshed, if it needs it, with the app let go.
                let call = match prep.call(None) {
                    Ok((call, refreshed)) => {
                        if let Some(refreshed) = &refreshed {
                            let _ = app_value(account, |app| {
                                app.push_refreshed(&prep, refreshed);
                                Value::Null
                            });
                        }
                        call
                    }
                    Err(e) => return not_refreshed(account, e),
                };
                catch_unwind(AssertUnwindSafe(|| then(&call)))
                    .unwrap_or_else(|_| json!({ "ok": false, "error": STOPPED }))
            })
            .join()
            .unwrap_or_else(|_| json!({ "ok": false, "error": STOPPED }))
    })
}

fn push_settings_json(settings: crate::push::Settings) -> Value {
    json!({
        "ok": true,
        "enabled": settings.enabled,
        "vapidPublicKey": settings.vapid_public_key,
        "registered": settings.registered,
    })
}

/// The account's server's push to phones, for this device: `{ok, enabled,
/// vapidPublicKey, registered}`, or why not (`signedOut` when its session
/// is over). Locked or not.
pub(crate) fn push_settings(account: &str) -> Value {
    push_value(account, |call| match call.settings() {
        Ok(settings) => push_settings_json(settings),
        Err(e) => failed(e),
    })
}

/// Keeps this device's push endpoint on the account's server, with the
/// keys the distributor's library made (base64url): the settings after, as
/// `push_settings` answers them. Locked or not.
pub(crate) fn push_register(account: &str, endpoint: &str, public_key: &str, auth: &str) -> Value {
    push_value(account, |call| {
        match call.register(endpoint, public_key, auth) {
            Ok(settings) => push_settings_json(settings),
            Err(e) => failed(e),
        }
    })
}

/// Removes this device's push endpoint from the account's server: `{ok}`.
pub(crate) fn push_unregister(account: &str) -> Value {
    push_value(account, |call| done(call.unregister()))
}

/// How many sign-ins wait for the account's answer, for a message that
/// says one does, and how many requests to get back into it wait that
/// this device didn't start and wasn't told "It's me" of: `{ok, requests,
/// checks, recoveries}`, numbers only, never which. Locked or not.
pub(crate) fn waiting_sign_ins(account: &str) -> Value {
    push_value(account, |call| match call.waiting() {
        Ok(waiting) => json!({
            "ok": true,
            "requests": waiting.requests,
            "checks": waiting.checks,
            "recoveries": waiting.recoveries,
        }),
        Err(e) => failed(e),
    })
}

/// `push_settings`, for the phones' own code (Android's through JNI).
///
/// # Safety
/// `account` is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_push_settings(account: *const c_char) -> *mut c_char {
    caught(|| push_settings(&text(account)))
}

/// `push_register`.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_push_register(
    account: *const c_char,
    endpoint: *const c_char,
    public_key: *const c_char,
    auth: *const c_char,
) -> *mut c_char {
    caught(|| {
        push_register(
            &text(account),
            &text(endpoint),
            &text(public_key),
            &text(auth),
        )
    })
}

/// `push_unregister`.
///
/// # Safety
/// `account` is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_push_unregister(account: *const c_char) -> *mut c_char {
    caught(|| push_unregister(&text(account)))
}

/// `waiting_sign_ins`.
///
/// # Safety
/// `account` is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_waiting_sign_ins(account: *const c_char) -> *mut c_char {
    caught(|| waiting_sign_ins(&text(account)))
}

fn sign_in_requests(requests: &[crate::device_approval::SignInRequest]) -> Vec<Value> {
    requests
        .iter()
        .map(|r| {
            json!({
                "id": r.id,
                "deviceId": r.device_id,
                "deviceType": r.device_type,
                "device": r.device,
                "ip": r.ip,
                "location": r.location,
                "locationSource": r.location_source.as_ref().map(|s| json!({ "name": s.name, "url": s.url })),
                "fingerprint": r.fingerprint,
                "ageSeconds": r.age,
                "secondsLeft": r.left,
            })
        })
        .collect()
}

fn new_device_checks(checks: &[crate::new_device::Waiting]) -> Vec<Value> {
    checks
        .iter()
        .map(|c| {
            json!({
                "id": c.id,
                "device": c.device,
                "deviceType": c.device_type,
                "ip": c.ip,
                "location": c.location,
                "ageSeconds": c.age,
                "secondsLeft": c.left,
                "emailAfter": c.email_after,
            })
        })
        .collect()
}

/// Approves (`approve`: "true") another device's sign-in that the new-device
/// check holds, with the number the person typed (two digits, checked
/// before anything is sent), or denies it: `{ok, answered}`, `answered`
/// being "approved", "denied", or "wrongNumber" (the number wasn't the new
/// device's, so the server denied it). No confirmation first: approving
/// sends no key.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_answer_new_device_check(
    account: *const c_char,
    id: *const c_char,
    number: *const c_char,
    approve: *const c_char,
) -> *mut c_char {
    let account = text(account);
    let (id, number, approve) = (text(id), text(number), text(approve) == "true");
    with_app_waiting(&account, |app| {
        match app.answer_new_device_check(&id, approve.then_some(number.as_str())) {
            Ok(answered) => json!({ "ok": true, "answered": answered.name() }),
            Err(e) => failed(e),
        }
    })
}

/// Approves (`approve`: "true") or denies a listed sign-in request. Approving
/// takes the fingerprint phrase the person was shown, and may answer
/// `confirmFirst`: ask for biometrics or the master password, then again.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_answer_sign_in_request(
    account: *const c_char,
    id: *const c_char,
    fingerprint: *const c_char,
    approve: *const c_char,
) -> *mut c_char {
    let account = text(account);
    let (id, fingerprint, approve) = (text(id), text(fingerprint), text(approve) == "true");
    with_app_waiting(&account, |app| {
        done(app.answer_sign_in_request(&id, &fingerprint, approve))
    })
}

/// The master password, as the person confirming it's them to approve a
/// sign-in: `{ok}`, or the words to show.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_confirm_with_master_password(
    account: *const c_char,
    password: *const c_char,
) -> *mut c_char {
    let account = text(account);
    let password = Zeroizing::new(text(password));
    with_app_waiting(&account, |app| {
        done(app.confirm_with_master_password(&password))
    })
}

/// Windows Hello or Touch ID through the desktop agent, as the person
/// confirming it's them to approve a sign-in (or turn off asking): `{ok,
/// confirmed}`, `confirmed` false if they cancelled. Phones confirm through
/// their own code instead (android.rs, `pb_confirm_approval_with_key`).
///
/// # Safety
/// `account` is null or a NUL-terminated UTF-8 string, valid for the call.
#[cfg(not(phone))]
#[no_mangle]
pub unsafe extern "C" fn pb_confirm_approval_with_biometric(account: *const c_char) -> *mut c_char {
    let account = text(account);
    gathered_then(
        |accounts| {
            if accounts.is_local(&account) {
                return Err(NotLocal::Account.refused());
            }
            let target = match accounts.app(&account) {
                Some(app) => app.biometric_approval_target(),
                None => App::nobody().biometric_approval_target(),
            };
            target.map_err(failed)
        },
        |target| {
            let mut agent = match target.connect_once_started() {
                Ok(agent) => agent,
                Err(e) => return failed(e),
            };
            let key = match agent.unlock_to_approve() {
                Ok(Some(key)) => key,
                Ok(None) => return json!({ "ok": true, "confirmed": false }),
                Err(e) => return failed(e),
            };
            // As `App::confirm_approval_with_biometric`: a key that no
            // longer opens the vault turns that unlock off.
            let mut out_of_date = false;
            let answer = app_value(&account, |app| match app.confirm_approval_with_key(key) {
                Ok(()) => json!({ "ok": true, "confirmed": true }),
                Err(Error::Refused(why)) => {
                    out_of_date = true;
                    failed(Error::Refused(why))
                }
                Err(e) => failed(e),
            });
            if out_of_date {
                let _ = agent.remove();
            }
            answer
        },
    )
}

/// Windows Hello through the desktop agent while the account is unlocked,
/// from the reset's own dialog: the unlock made for a new master password
/// from this device (`pb_reset_challenge`). `{ok, confirmed}`, `confirmed`
/// false if the person cancelled; it confirms no sign-in's approval. Phones
/// and the Mac give their own prompt's key instead (android.rs,
/// `pb_reset_confirm_with_key`).
///
/// # Safety
/// `account` is null or a NUL-terminated UTF-8 string, valid for the call.
#[cfg(not(phone))]
#[no_mangle]
pub unsafe extern "C" fn pb_reset_confirm_biometric(account: *const c_char) -> *mut c_char {
    let account = text(account);
    // As `pb_confirm_approval_with_biometric`: the agent asks without the
    // accounts held. It confirms no sign-in's approval.
    gathered_then(
        |accounts| {
            if accounts.is_local(&account) {
                return Err(NotLocal::Account.refused());
            }
            match accounts.app(&account) {
                Some(app) => app.agent_target(),
                None => App::nobody().agent_target(),
            }
            .map_err(failed)
        },
        |target| {
            let mut agent = match target.connect_once_started() {
                Ok(agent) => agent,
                Err(e) => return failed(e),
            };
            let key = match agent.unlock_to_approve() {
                Ok(Some(key)) => key,
                Ok(None) => return json!({ "ok": true, "confirmed": false }),
                Err(e) => return failed(e),
            };
            let mut out_of_date = false;
            let answer = app_value(&account, |app| {
                match app.confirm_reset_with_agent_key(key) {
                    Ok(()) => json!({ "ok": true, "confirmed": true }),
                    Err(Error::Refused(why)) => {
                        out_of_date = true;
                        failed(Error::Refused(why))
                    }
                    Err(e) => failed(e),
                }
            });
            if out_of_date {
                let _ = agent.remove();
            }
            answer
        },
    )
}

/// Whether approving a sign-in asks for biometrics or the master password
/// first on this device: `{confirm}`.
///
/// # Safety
/// `account` is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_approvals(account: *const c_char) -> *mut c_char {
    let account = text(account);
    with_app(
        &account,
        |app| json!({ "confirm": app.confirm_approvals() }),
    )
}

/// Turning it off needs the person to have confirmed it's them just now
/// (`confirmFirst` otherwise), and uses that up.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the
/// call; `confirm` is "true" or "false".
#[no_mangle]
pub unsafe extern "C" fn pb_set_approvals(
    account: *const c_char,
    confirm: *const c_char,
) -> *mut c_char {
    let account = text(account);
    let confirm = text(confirm) == "true";
    with_app(&account, |app| done(app.set_confirm_approvals(confirm)))
}

/// Checks the master password for an item that asks for it again (docs/core.md,
/// "Asking for the master password again"): `{ok}`, or the words to show.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_confirm_master_password(
    account: *const c_char,
    id: *const c_char,
    password: *const c_char,
) -> *mut c_char {
    let account = text(account);
    let id = text(id);
    let password = Zeroizing::new(text(password));
    with_app_waiting_or(&account, NotLocal::PasswordAsText, |app| {
        done(app.confirm_master_password(&id, &password))
    })
}

/// A secret, while the person reveals it or edits the item: "password",
/// "notes", "totp" (the secret itself, for the editor), or "field:<index>".
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_reveal(
    account: *const c_char,
    id: *const c_char,
    what: *const c_char,
) -> *mut c_char {
    let account = text(account);
    let (id, what) = (text(id), text(what));
    with_vault(&account, |app| {
        let Some(item) = app.vault().and_then(|v| v.item(&id)) else {
            return Value::Null;
        };
        if !app.may_use(item) {
            return Value::Null;
        }
        // Never a secret someone may not see (their shared folder hides passwords).
        if item.is_secret(&what) && app.vault().is_some_and(|v| !v.grid(item).see_passwords) {
            return Value::Null;
        }
        if let Some(detail) = item.details.iter().find(|d| d.key == what) {
            return json!(detail.value.as_str());
        }
        let secret = match what.as_str() {
            "password" => item.password.as_ref().map(|p| p.as_str()),
            "notes" => item.notes.as_ref().map(|n| n.as_str()),
            "totp" => item.totp.as_ref().map(|t| t.as_str()),
            // A card's or an identity's secrets.
            what if SECRET_DETAILS.contains(&what) => {
                return json!(item.detail(what).as_deref().map(String::as_str));
            }
            other => other
                .strip_prefix("field:")
                .and_then(|i| i.parse::<usize>().ok())
                .and_then(|i| item.fields.get(i))
                .map(|f| f.value.as_str()),
        };
        json!(secret)
    })
}

/// Copies a value without it passing through Dart: "username", "password",
/// "totp", "notes", or "field:<index>". Secrets clear after 30 seconds.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_copy(
    account: *const c_char,
    id: *const c_char,
    what: *const c_char,
) -> *mut c_char {
    let account = text(account);
    let (id, what) = (text(id), text(what));
    with_vault(&account, |target| match target {
        Target::Account(app) => done(app.copy(&id, &what)),
        Target::Local(vault) => local_done(vault.copy(&id, &what)),
    })
}

/// Tells an organization's event log what the person did with one of its
/// items (activity.rs; DESIGN.md in the meta repo, "Activity from the
/// apps"), as upstream's apps tell theirs: `what` is "viewed" (its details
/// shown), "shown:<what>" (one of its secrets shown, as `pb_reveal` names
/// them), "shownInEditor" (the editor's Show, which shows them all), or
/// "filled" (iOS's AutoFill filled it). Copying is noted as the core copies
/// (`App::value_to_copy`). Nothing for the person's own items: `{ok,
/// noted}`. A local vault has no organization, and is refused.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_activity(
    account: *const c_char,
    id: *const c_char,
    what: *const c_char,
) -> *mut c_char {
    let account = text(account);
    let (id, what) = (text(id), text(what));
    with_app(&account, |app| {
        match crate::activity::Action::from_words(&what) {
            Some(action) => json!({ "ok": true, "noted": app.note(&id, action) }),
            None => json!({ "ok": false, "error": "PassBundle doesn't know that action." }),
        }
    })
}

/// The account's organizations that see what the person does with their
/// items in the apps, by name (`App::activity_seen_by`), for Settings'
/// line: `{seenBy}`, empty while locked or while none does. A local vault's
/// is refused.
///
/// # Safety
/// `account` is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_activity_seen(account: *const c_char) -> *mut c_char {
    let account = text(account);
    with_app(&account, |app| json!({ "seenBy": app.activity_seen_by() }))
}

/// The item's current one-time code and the seconds it has left; null
/// where codes don't show (codes.rs).
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_totp(account: *const c_char, id: *const c_char) -> *mut c_char {
    let account = text(account);
    let id = text(id);
    with_vault(&account, |app| {
        // Not for someone whose shared folder hides the item's passwords,
        // nor without Premium or an organization that gives codes.
        let Some(secret) = app
            .vault()
            .and_then(|v| {
                v.item(&id)
                    .filter(|i| v.grid(i).see_passwords && v.shows_code(i))
            })
            .filter(|i| app.may_use(i))
            .and_then(|i| i.totp.as_ref())
        else {
            return Value::Null;
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        match Totp::parse(secret) {
            Ok(totp) => {
                json!({ "code": totp.code_at(now), "secondsLeft": totp.seconds_left(now), "period": totp.period() })
            }
            Err(e) => json!({ "error": e.to_string() }),
        }
    })
}

/// A template's one-time code field's current code, as `pb_totp` gives a
/// login's: `index` is the field's place among the item's fields, in
/// digits, and only a hidden field whose kind is a one-time code
/// (templates.rs) has one. The same rule: never for someone whose shared
/// folder hides the item's passwords, and only with Premium or an
/// organization that gives codes.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_field_code(
    account: *const c_char,
    id: *const c_char,
    index: *const c_char,
) -> *mut c_char {
    let account = text(account);
    let id = text(id);
    let index = text(index).parse::<usize>().ok();
    with_vault(&account, |app| {
        let Some(index) = index else {
            return Value::Null;
        };
        let Some(secret) = app
            .vault()
            .and_then(|v| {
                v.item(&id)
                    .filter(|i| v.grid(i).see_passwords && v.shows_code(i))
            })
            .filter(|i| app.may_use(i))
            .and_then(|i| templates::field_code_key(i, index))
        else {
            return Value::Null;
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        match Totp::parse(secret) {
            Ok(totp) => {
                json!({ "code": totp.code_at(now), "secondsLeft": totp.seconds_left(now), "period": totp.period() })
            }
            Err(e) => json!({ "error": e.to_string() }),
        }
    })
}

/// Saves an item from the editor: `id` empty for a new one. The draft is
/// `{name, note, username, password, totp, notes, uris, fields: [{name,
/// value, type}], folderId, organizationId, collectionIds, favorite,
/// template: {id, name}}`: a field's `type` is upstream's (0 text, 1
/// hidden, 2 yes or no), and `template` names the template a new item is
/// made from. For an organization's item being edited, `collectionIds` are
/// the shared folders it's to be in. `reprompt` (true or false) sets whether
/// it asks for the master password; without it, it stays as it is.
/// `typing` (`{types: {label: kind}, expires: label}`) is the fields' kinds
/// from a template, for its marker or a template's definition; without it,
/// they stay as they are. `newTemplate` ("login" or "note") makes a new note
/// a custom template whose new items are those. `opened` (`{revisionDate,
/// collectionIds}`, as `pb_item` had them) is the version of the item the
/// editor opened: with another one here by now, nothing is saved. Answers
/// `{ok, id, synced}`.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_save(
    account: *const c_char,
    id: *const c_char,
    draft: *const c_char,
) -> *mut c_char {
    let account = text(account);
    let id = text(id);
    let draft_json = Zeroizing::new(text(draft));
    with_vault_waiting(&account, |app| {
        let d: Value = match serde_json::from_str(&draft_json) {
            Ok(d) => d,
            Err(e) => {
                return failed(Error::Malformed(format!(
                    "a draft the core can't read ({e})"
                )))
            }
        };
        let string = |key: &str| d[key].as_str().filter(|s| !s.is_empty()).map(str::to_owned);
        let secret = |key: &str| string(key).map(Zeroizing::new);
        // A card's or an identity's details, by upstream's names.
        let part = |kind: &str, key: &str| {
            d[kind][key]
                .as_str()
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        };
        let card = d["card"].is_object().then(|| Card {
            cardholder_name: part("card", "cardholderName"),
            brand: part("card", "brand"),
            exp_month: part("card", "expMonth"),
            exp_year: part("card", "expYear"),
            number: part("card", "number").map(Zeroizing::new),
            code: part("card", "code").map(Zeroizing::new),
        });
        let identity = d["identity"].is_object().then(|| Identity {
            title: part("identity", "title"),
            first_name: part("identity", "firstName"),
            middle_name: part("identity", "middleName"),
            last_name: part("identity", "lastName"),
            address1: part("identity", "address1"),
            address2: part("identity", "address2"),
            address3: part("identity", "address3"),
            city: part("identity", "city"),
            state: part("identity", "state"),
            postal_code: part("identity", "postalCode"),
            country: part("identity", "country"),
            company: part("identity", "company"),
            email: part("identity", "email"),
            phone: part("identity", "phone"),
            username: part("identity", "username"),
            ssn: part("identity", "ssn").map(Zeroizing::new),
            passport_number: part("identity", "passportNumber").map(Zeroizing::new),
            license_number: part("identity", "licenseNumber").map(Zeroizing::new),
        });
        let draft = ItemDraft {
            note: d["note"].as_bool().unwrap_or(false),
            card,
            identity,
            name: string("name").unwrap_or_default(),
            notes: secret("notes"),
            username: string("username"),
            password: secret("password"),
            totp: secret("totp"),
            uris: d["uris"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|u| u.as_str())
                .filter(|u| !u.trim().is_empty())
                .map(|u| u.trim().to_owned())
                .collect(),
            fields: d["fields"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|f| {
                    // Upstream's field type (0 text, 1 hidden, 2 yes or no), or `hidden`.
                    let kind =
                        f["type"]
                            .as_u64()
                            .unwrap_or(if f["hidden"].as_bool() == Some(true) {
                                1
                            } else {
                                0
                            });
                    let value = f["value"].as_str().unwrap_or_default().to_owned();
                    Field {
                        name: f["name"].as_str().unwrap_or_default().to_owned(),
                        value: Zeroizing::new(if kind == 2 && value != "true" {
                            "false".to_owned()
                        } else {
                            value
                        }),
                        hidden: kind == 1,
                        boolean: kind == 2,
                    }
                })
                .collect(),
            folder_id: string("folderId"),
            organization_id: string("organizationId"),
            favorite: d["favorite"].as_bool().unwrap_or(false),
            template: match (d["template"]["id"].as_str(), d["template"]["name"].as_str()) {
                (Some(id), Some(name)) if !id.is_empty() && !name.trim().is_empty() => {
                    Some((id.to_owned(), name.trim().to_owned()))
                }
                _ => None,
            },
            // The fields' kinds, only the well-formed ones (templates.rs).
            typing: d["typing"].as_object().map(templates::Typing::of_json),
            new_template: match d["newTemplate"].as_str() {
                Some("login") => Some(templates::Base::Login),
                Some("note") => Some(templates::Base::Note),
                _ => None,
            },
            expiration: None,
            // The editor's "Ask for master password"; a draft that doesn't
            // say keeps what the item does.
            reprompt: d["reprompt"].as_bool(),
            icon: None,
            opened: d["opened"].as_object().map(|opened| {
                let ids = opened.get("collectionIds").and_then(Value::as_array);
                let ids = ids.into_iter().flatten().filter_map(Value::as_str);
                Opened::new(
                    opened
                        .get("revisionDate")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    ids.map(str::to_owned).collect(),
                )
            }),
        };
        // The editor's "Expires" and "Remind me": a draft that names them
        // sets both (no date clears them); one that doesn't keeps the item's.
        let mut draft = draft;
        if let Some(expires) = d.get("expires") {
            let date =
                match expires.as_str().map(str::trim).filter(|e| !e.is_empty()) {
                    None => None,
                    Some(text) => match expiration::Date::parse_iso(text) {
                        Some(date) => Some(date),
                        None => return failed(Error::Refused(
                            "write the expiration date as year, month, and day, such as 2027-03-31",
                        )),
                    },
                };
            let remind = d["remind"]
                .as_str()
                .and_then(expiration::Remind::parse)
                .unwrap_or_default();
            draft.expiration = Some(crate::vault::Expiration { date, remind });
        }
        // The editor's "Icon": null takes a picked icon away, one of its
        // forms (`{symbol, tone}` or `{png}`) gives it, and a draft that
        // doesn't name it keeps the item's.
        if let Some(icon) = d.get("icon") {
            draft.icon = match icon {
                Value::Null => Some(None),
                given => match crate::picked_icon::PickedIcon::from_view(given) {
                    Some(icon) => Some(Some(icon)),
                    None => {
                        return failed(Error::Refused(
                            "that icon isn't one PassBundle keeps: a symbol and a color, or a small picture",
                        ))
                    }
                },
            };
        }
        if draft.name.trim().is_empty() {
            return failed(Error::Refused("an item needs a name"));
        }
        let collections: Vec<String> = d["collectionIds"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|c| c.as_str().map(str::to_owned))
            .collect();
        if draft.organization_id.is_some() && collections.is_empty() {
            return failed(Error::Refused("an organization's item needs a collection"));
        }
        // An item that asks for the master password saves only from an
        // editor opened while it was given (its `grant`), whose fields hold
        // the item's secrets rather than blanks.
        let asks = app
            .vault()
            .and_then(|v| v.item(&id))
            .is_some_and(|item| item.kept.reprompt != 0);
        if asks && d["grant"].as_u64() != Some(app.grant()) {
            return failed(Error::MasterPasswordFirst);
        }
        let id = Some(id.as_str()).filter(|i| !i.is_empty());
        match app {
            // Saved once the server has it: `synced` says whether the sync
            // after it came through (App::save).
            Target::Account(app) => match app.save(id, &draft, &collections) {
                Ok(saved) => json!({ "ok": true, "id": saved.id, "synced": saved.synced }),
                Err(e) => failed(e),
            },
            // Saved on this device, merged with another window's save
            // (local/vault.rs): nothing to sync.
            Target::Local(vault) => match vault.save(id, &draft) {
                Ok(id) => json!({ "ok": true, "id": id }),
                Err(e) => local_failed(e),
            },
        }
    })
}

/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_trash(account: *const c_char, id: *const c_char) -> *mut c_char {
    let account = text(account);
    let id = text(id);
    with_vault_waiting(&account, |target| match target {
        Target::Account(app) => done(app.trash(&id)),
        Target::Local(vault) => local_done(vault.trash(&id)),
    })
}

/// What `pb_bulk` would do with several items (docs/core.md, "Selecting
/// several items"), from the vault kept here, with nothing sent. `ids` is a
/// JSON list; `action` is what to do (`Bulk::from_json`). `{ok, go,
/// skipped}`: the ids it would be done for, and `{id, why}` for each it
/// would leave as it is.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_bulk_plan(
    account: *const c_char,
    ids: *const c_char,
    action: *const c_char,
) -> *mut c_char {
    let account = text(account);
    let ids: Vec<String> = serde_json::from_str(&text(ids)).unwrap_or_default();
    let action = text(action);
    with_vault(&account, |target| {
        let action = match crate::app::Bulk::from_json(&action) {
            Ok(action) => action,
            Err(e) => return failed(e),
        };
        match target {
            Target::Account(app) => app
                .bulk_plan(&ids, &action)
                .map_or_else(failed, |plan| plan.json()),
            Target::Local(vault) => vault
                .bulk_plan(&ids, &action)
                .map_or_else(local_failed, |plan| plan.json()),
        }
    })
}

/// Does one thing to several items, then syncs once (`App::bulk`).
/// `password` is the master password, for the items that ask for it, or
/// empty to leave those as they are; a wrong one does nothing. `{ok, done,
/// skipped, failed, error, offline, signedOut, synced}`: the ids it's done
/// for, `{id, why}` for each left as it is, and the ids it failed for with
/// the words to show.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_bulk(
    account: *const c_char,
    ids: *const c_char,
    action: *const c_char,
    password: *const c_char,
) -> *mut c_char {
    let account = text(account);
    let ids: Vec<String> = serde_json::from_str(&text(ids)).unwrap_or_default();
    let action = text(action);
    let password = Zeroizing::new(text(password));
    with_vault_waiting(&account, |target| {
        let password = Some(password.as_str()).filter(|p| !p.is_empty());
        let action = match crate::app::Bulk::from_json(&action) {
            Ok(action) => action,
            Err(e) => return failed(e),
        };
        match target {
            Target::Account(app) => app
                .bulk(&ids, &action, password)
                .map_or_else(failed, |outcome| outcome.json()),
            // A local vault's master password crosses as bytes
            // (`pb_local_bulk`); without it, the same.
            Target::Local(_) if password.is_some() => NotLocal::PasswordAsText.refused(),
            Target::Local(vault) => vault
                .bulk(&ids, &action, None)
                .map_or_else(local_failed, |outcome| outcome.json()),
        }
    })
}

/// A new password or passphrase (`generator::Options`, as JSON; missing
/// choices take the defaults, and null takes the last choices), held to the
/// organizations' policy. The choices become the next ones on this device.
/// `{ok, password, options}`, with the choices it was made with.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_generate(
    account: *const c_char,
    options: *const c_char,
) -> *mut c_char {
    let account = text(account);
    let given = text(options);
    let options = match given.trim() {
        "" | "null" => None,
        given => match serde_json::from_str::<generator::Options>(given) {
            Ok(options) => Some(options),
            Err(_) => return out(failed(Error::Damaged("those choices"))),
        },
    };
    with_vault(&account, |target| match target {
        Target::Account(app) => {
            let options = options.unwrap_or_else(|| app.generator_options());
            match app.generate(&options) {
                Ok((p, held)) => json!({ "ok": true, "password": p.as_str(), "options": held }),
                Err(e) => failed(e),
            }
        }
        Target::Local(vault) => {
            let options = options.unwrap_or_else(|| vault.generator_options());
            match vault.generate(&options) {
                Ok((p, held)) => json!({ "ok": true, "password": p.as_str(), "options": held }),
                Err(e) => local_failed(e),
            }
        }
    })
}

/// Takes what the generator shows as its last value, which Copy then copies
/// (`App::keep_generated`): `{ok}`.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_keep_generated(
    account: *const c_char,
    shown: *const c_char,
) -> *mut c_char {
    let account = text(account);
    let shown = Zeroizing::new(text(shown));
    with_vault(&account, |target| match target {
        Target::Account(app) => done(app.keep_generated(&shown)),
        Target::Local(vault) => local_done(vault.keep_generated(&shown)),
    })
}

/// Copies what the person selected in a secret field they showed (a
/// password in the editor, the master password, a PIN), as a secret:
/// `App::copy_typed`, which wipes it once copied and never puts it in the
/// generator's history: `{ok}`, or why not. On a computer; a phone copies
/// it through its own native piece (`pb_keep_typed`).
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_copy_typed(
    account: *const c_char,
    selected: *const c_char,
) -> *mut c_char {
    let account = text(account);
    let selected = Zeroizing::new(text(selected));
    with_vault(&account, |target| match target {
        Target::Account(app) => done(app.copy_typed(&selected)),
        Target::Local(vault) => local_done(vault.copy_typed(&selected)),
    })
}

/// Keeps what the person selected in a secret field they showed for a
/// phone's native piece to copy, which asks for it as `copy` asks for an
/// item's values, with no id and `TYPED` (`value_for_copy`), and takes it
/// once (`App::keep_typed`): `{ok}`, or why not.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_keep_typed(
    account: *const c_char,
    selected: *const c_char,
) -> *mut c_char {
    let account = text(account);
    let selected = Zeroizing::new(text(selected));
    with_vault(&account, |target| match target {
        Target::Account(app) => done(app.keep_typed(&selected)),
        Target::Local(vault) => local_done(vault.keep_typed(&selected)),
    })
}

/// The generator's history (`App::generator_history`): what it made that the
/// person copied or used since the vault was unlocked, newest first, `{ok,
/// history: [{value, at}]}`, `at` in seconds since 1970. In memory only, and
/// forgotten when the vault locks.
///
/// # Safety
/// `account` is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_generator_history(account: *const c_char) -> *mut c_char {
    let account = text(account);
    let listed = |kept: &[(Zeroizing<String>, u64)]| {
        json!({
            "ok": true,
            "history": kept
                .iter()
                .map(|(value, at)| json!({ "value": value.as_str(), "at": at }))
                .collect::<Vec<_>>(),
        })
    };
    with_vault(&account, |target| match target {
        Target::Account(app) => app.generator_history().map_or_else(failed, listed),
        Target::Local(vault) => vault.generator_history().map_or_else(local_failed, listed),
    })
}

/// Forgets the generator's history now: `{ok}`.
///
/// # Safety
/// `account` is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_clear_generator_history(account: *const c_char) -> *mut c_char {
    let account = text(account);
    with_vault(&account, |target| {
        match target {
            Target::Account(app) => app.clear_generator_history(),
            Target::Local(vault) => vault.clear_generator_history(),
        }
        json!({ "ok": true })
    })
}

/// The generator's last choices on this device (`generator::Options`), held
/// to the organizations' policy.
///
/// # Safety
/// `account` is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_generator_options(account: *const c_char) -> *mut c_char {
    let account = text(account);
    with_vault(&account, |target| match target {
        Target::Account(app) => json!(app.generator_options()),
        Target::Local(vault) => json!(vault.generator_options()),
    })
}

/// The organizations' "Password generator" policy (docs/core.md, "New
/// passwords"): `kind` (the only kind allowed, or null), `minLength`,
/// `uppercase`, `lowercase`, `digits`, `symbols`, `minDigits`,
/// `minSymbols`, `minWords`, `capitalize`, and `includeNumber`. Nothing set
/// when no organization sets it.
///
/// # Safety
/// `account` is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_generator_policy(account: *const c_char) -> *mut c_char {
    let account = text(account);
    with_vault(&account, |target| match target {
        Target::Account(app) => json!(app.generator_policy()),
        // No organization's policy reaches a local vault.
        Target::Local(_) => json!(crate::generator_policy::GeneratorPolicy::default()),
    })
}

/// The person's plans, for Settings (core/src/plans.rs; DESIGN.md in the
/// meta repo, "Plans and billing"): `enforced`, and where it's true, `own`
/// (their own plan), `premiumFromOrganization`, and `organizations`, the
/// ones they own or are an admin of (`id`, `name`, `role`, `plan`). Each plan
/// is `keykeeperPlan` as the server sent it at the last sync: `plan`,
/// `state`, `freeUntil`, `freeWhy`, `until`, `renews`, `endsAt`,
/// `storageGb`, `people`, `coveredBy`, and `canManage`.
///
/// # Safety
/// `account` is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_plans(account: *const c_char) -> *mut c_char {
    let account = text(account);
    with_app(&account, |app| json!(app.plans()))
}

/// Updates from PassBundle's releases on Windows and Linux (src/updates), for
/// Settings' Updates (app/lib/updates.dart): each call on a thread of the
/// core's own, since checking and downloading wait on the network (see
/// `with_app_waiting`). Where the app doesn't update itself this way (the
/// Mac has its own updater), each says so.
#[cfg(not(phone))]
fn on_updates(call: impl FnOnce(&crate::updates::Context) -> Value + Send) -> *mut c_char {
    let stopped = || json!({ "ok": false, "error": "The core stopped unexpectedly." });
    out(std::thread::scope(|scope| {
        scope
            .spawn(|| {
                catch_unwind(AssertUnwindSafe(|| {
                    match crate::updates::Context::for_this_app() {
                        Some(ctx) => call(&ctx),
                        None => json!({ "ok": false, "error": "PassBundle doesn't update itself here." }),
                    }
                }))
                .unwrap_or_else(|_| stopped())
            })
            .join()
            .unwrap_or_else(|_| stopped())
    }))
}

/// This copy's version, whether it checks once a day, why it can't update
/// itself if it can't (`installNote`), and an update that didn't happen
/// (`failed`).
#[cfg(not(phone))]
#[no_mangle]
pub extern "C" fn pb_update_status() -> *mut c_char {
    on_updates(crate::updates::status)
}

/// Looks for a newer release: `{ok, available, version, notes}`; `quiet`
/// is the check as the app opens, at most once a day.
#[cfg(not(phone))]
#[no_mangle]
pub extern "C" fn pb_update_check(quiet: bool) -> *mut c_char {
    on_updates(|ctx| crate::updates::check(ctx, quiet))
}

/// Downloads and checks the update the last check found, and starts
/// putting it in place: `{ok, restart}`, and then the app quits.
#[cfg(not(phone))]
#[no_mangle]
pub extern "C" fn pb_update_install() -> *mut c_char {
    on_updates(crate::updates::install)
}

/// How far the download is: `{percent}`.
#[cfg(not(phone))]
#[no_mangle]
pub extern "C" fn pb_update_progress() -> *mut c_char {
    caught(crate::updates::progress)
}

/// Turns the daily check on or off.
#[cfg(not(phone))]
#[no_mangle]
pub extern "C" fn pb_update_auto(on: bool) -> *mut c_char {
    on_updates(|ctx| {
        crate::updates::set_auto(ctx, on);
        json!({ "ok": true })
    })
}

/// The app has drawn its first frame: `{updated}` or `{failed}` when an
/// update just finished, either way.
#[cfg(not(phone))]
#[no_mangle]
pub extern "C" fn pb_update_started() -> *mut c_char {
    on_updates(crate::updates::started)
}

// Importing from the browsers on this computer (browser_import.rs; meta
// repo DESIGN.md, "Automatic import"). Computers only.

/// Where this person's browsers are, and the OS's keys for them. Builds with
/// test hooks never look at the real ones: only at the made-up browsers a
/// test points them at (`pb_test_browsers`), else at none. Nor do the core's
/// own tests.
#[cfg(not(phone))]
fn browsers_here() -> Option<(
    passbundle_browsers::Home,
    Box<dyn passbundle_browsers::Keys>,
)> {
    #[cfg(feature = "test-hooks")]
    {
        crate::browser_import::test_hooks::home().map(|home| {
            let keys: Box<dyn passbundle_browsers::Keys> =
                Box::new(passbundle_browsers::fixtures::TestKeys::default());
            (home, keys)
        })
    }
    #[cfg(all(not(feature = "test-hooks"), test))]
    {
        None
    }
    #[cfg(all(not(feature = "test-hooks"), not(test)))]
    {
        passbundle_browsers::Home::this_person().map(|home| {
            let keys: Box<dyn passbundle_browsers::Keys> =
                Box::new(passbundle_browsers::SystemKeys);
            (home, keys)
        })
    }
}

#[cfg(not(phone))]
fn profile_json(profile: &passbundle_browsers::Profile) -> Value {
    json!({
        "id": profile.id,
        "browser": profile.browser.key(),
        "browserName": profile.browser.name(),
        "browserShort": profile.browser.short(),
        "name": profile.name,
        "email": profile.email,
        "managedBy": profile.managed_by,
        "default": profile.default,
    })
}

/// The browser profiles on this computer, for the import screen, chosen by
/// the rules for this account (DESIGN.md, "Which browser profiles"): `{ok,
/// profiles: [{id, browser, browserName, browserShort, name, email,
/// managedBy, default, chosen, rule, personal, open, savingOn}], guided:
/// [{browser, browserName, browserShort, words}], ask, keepsItemsOut}`. `rule` is
/// "yourEmail", "workDomain", "browserDefault", "everyProfile" (no company is
/// involved), or null; `ask` that no rule chose any. Reads no passwords. Unlocked only.
///
/// # Safety
/// `account` is null or a NUL-terminated UTF-8 string, valid for the call.
#[cfg(not(phone))]
#[no_mangle]
pub unsafe extern "C" fn pb_browser_profiles(account: *const c_char) -> *mut c_char {
    let account = text(account);
    with_app_or(&account, NotLocal::NotYet, |app| {
        let Some((home, _)) = browsers_here() else {
            return json!({ "ok": true, "profiles": [], "guided": [], "ask": false, "keepsItemsOut": null });
        };
        match app.browser_profiles(&home) {
            Ok(found) => json!({
                "ok": true,
                "profiles": found.profiles.iter().map(|listed| {
                    let mut p = profile_json(&listed.profile);
                    p["chosen"] = json!(listed.choice.chosen);
                    p["rule"] = json!(listed.choice.rule.map(|r| match r {
                        crate::browser_import::Rule::YourEmail => "yourEmail",
                        crate::browser_import::Rule::WorkDomain => "workDomain",
                        crate::browser_import::Rule::BrowserDefault => "browserDefault",
                        crate::browser_import::Rule::EveryProfile => "everyProfile",
                    }));
                    p["personal"] = json!(listed.choice.personal);
                    p["open"] = json!(listed.open);
                    p["savingOn"] = json!(listed.saving_on);
                    p
                }).collect::<Vec<_>>(),
                "guided": found.guided.iter().map(|b| json!({
                    "browser": b.key(),
                    "browserName": b.name(),
                    "browserShort": b.short(),
                    "words": crate::browser_import::guided_words(*b, crate::browser_import::Why::OnlyTheBrowser),
                })).collect::<Vec<_>>(),
                "ask": found.ask,
                "keepsItemsOut": found.organizations.keeps_items_out,
            }),
            Err(e) => failed(e),
        }
    })
}

/// Whether to offer importing from the browsers now, by itself: once per
/// account on this device, after unlocking, when there's a browser profile
/// to import from. Answering yes counts as offered. `{ok, offer}`.
///
/// # Safety
/// `account` is null or a NUL-terminated UTF-8 string, valid for the call.
#[cfg(not(phone))]
#[no_mangle]
pub unsafe extern "C" fn pb_browser_import_offer(account: *const c_char) -> *mut c_char {
    let account = text(account);
    with_app_or(&account, NotLocal::NotYet, |app| {
        if app.browser_import_offered() || app.vault().is_none() {
            return json!({ "ok": true, "offer": false });
        }
        let any = browsers_here()
            .is_some_and(|(home, _)| !passbundle_browsers::find_profiles(&home).is_empty());
        if !any {
            return json!({ "ok": true, "offer": false });
        }
        // Offered once, even if keeping that fails (then maybe again).
        let _ = app.set_browser_import_offered();
        json!({ "ok": true, "offer": true })
    })
}

/// Imports from the browser profiles the person chose just now, and no
/// others: `request` is `{profiles: [id], primaryPasswords: {id: password}}`
/// (Firefox's, typed for this import only). Answers `{ok, added, toCheck,
/// alreadyThere, empty, neverSave, unreadable, checkFolders, synced,
/// profiles: [{id, browser, browserName, browserShort, name, outcome,
/// logins, words}]}`, `outcome` one of "read", "needsPrimaryPassword",
/// "wrongPrimaryPassword", "guided" (with `words`: why, and what to do), or
/// "gone". Each new login is encrypted here with the account's keys before
/// it's sent.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[cfg(not(phone))]
#[no_mangle]
pub unsafe extern "C" fn pb_browser_import(
    account: *const c_char,
    request: *const c_char,
) -> *mut c_char {
    use crate::browser_import::Outcome;
    let account = text(account);
    let request = Zeroizing::new(text(request));
    with_app_waiting_or(&account, NotLocal::NotYet, |app| {
        let Ok(asked) = serde_json::from_str::<Value>(&request) else {
            return failed(Error::Malformed(
                "an import request the core can't read".into(),
            ));
        };
        let chosen: Vec<String> = asked["profiles"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|id| id.as_str().map(str::to_owned))
            .collect();
        let primary: std::collections::HashMap<String, Zeroizing<String>> = asked
            ["primaryPasswords"]
            .as_object()
            .into_iter()
            .flatten()
            .filter_map(|(id, p)| Some((id.clone(), Zeroizing::new(p.as_str()?.to_owned()))))
            .collect();
        drop(asked);
        let Some((home, keys)) = browsers_here() else {
            return failed(Error::Refused(
                "PassBundle found no browsers on this computer",
            ));
        };
        match app.import_from_browsers(&home, keys.as_ref(), &chosen, &primary) {
            Ok(imported) => json!({
                "ok": true,
                "added": imported.added,
                "toCheck": imported.to_check,
                "alreadyThere": imported.already_there,
                "empty": imported.empty,
                "neverSave": imported.never_save,
                "unreadable": imported.unreadable,
                "checkFolders": imported.check_folders,
                "synced": imported.synced,
                "profiles": imported.profiles.iter().map(|(id, profile, outcome)| {
                    let mut p = match profile {
                        Some(profile) => profile_json(profile),
                        None => json!({ "id": id }),
                    };
                    let (name, logins, words) = match outcome {
                        Outcome::Read { logins } => ("read", Some(*logins), None),
                        Outcome::NeedsPrimaryPassword => ("needsPrimaryPassword", None, None),
                        Outcome::WrongPrimaryPassword => ("wrongPrimaryPassword", None, None),
                        Outcome::Guided(why) => (
                            "guided",
                            None,
                            profile.as_ref().map(|p| crate::browser_import::guided_words(p.browser, *why)),
                        ),
                        Outcome::Gone => ("gone", None, None),
                    };
                    p["outcome"] = json!(name);
                    p["logins"] = json!(logins);
                    p["words"] = json!(words);
                    p
                }).collect::<Vec<_>>(),
            }),
            Err(e) => failed(e),
        }
    })
}

/// Turns off the chosen profiles' own password saving, leaving what they
/// saved: `ids` is a JSON list of profile ids. `{ok, profiles: [{id,
/// browser, browserName, browserShort, name, result, byHand, shared}]}`,
/// `result` one of "done", "alreadyOff", "closeFirst" (the browser is open),
/// "shared" (left as it was: a change could reach the person's other
/// computers, or wouldn't count here), "companyOff" or "companyOn" (a
/// company's policy decides it), or "failed"; `byHand` how to do it in the
/// browser itself; and `shared`, with that result, why and how to do it.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[cfg(not(phone))]
#[no_mangle]
pub unsafe extern "C" fn pb_browser_turn_off(
    account: *const c_char,
    ids: *const c_char,
) -> *mut c_char {
    use crate::browser_import::TurnOff;
    let account = text(account);
    let ids: Vec<String> = serde_json::from_str(&text(ids)).unwrap_or_default();
    with_app_or(&account, NotLocal::NotYet, |app| {
        let Some((home, _)) = browsers_here() else {
            return json!({ "ok": true, "profiles": [] });
        };
        match app.turn_off_browser_saving(&home, &ids) {
            Ok(results) => json!({
                "ok": true,
                "profiles": results.iter().map(|(id, profile, result)| {
                    let mut p = match profile {
                        Some(profile) => profile_json(profile),
                        None => json!({ "id": id }),
                    };
                    p["result"] = json!(match result {
                        TurnOff::Done => "done",
                        TurnOff::AlreadyOff => "alreadyOff",
                        TurnOff::CloseFirst => "closeFirst",
                        TurnOff::Shared => "shared",
                        TurnOff::CompanyOff => "companyOff",
                        TurnOff::CompanyOn => "companyOn",
                        TurnOff::Failed => "failed",
                    });
                    p["byHand"] = json!(profile
                        .as_ref()
                        .map(|p| crate::browser_import::turn_off_by_hand(p.browser)));
                    p["shared"] = json!(profile
                        .as_ref()
                        .filter(|_| *result == TurnOff::Shared)
                        .map(|p| crate::browser_import::shared_words(p.browser)));
                    p
                }).collect::<Vec<_>>(),
            }),
            Err(e) => failed(e),
        }
    })
}

/// For the app's tests (test hooks only): makes the sample browsers
/// (browser_import.rs, `make_sample`) for `email` in the folder `root`, laid
/// out as `platform` ("windows", "mac", "linux", or "" for this computer's)
/// lays one out, and points the core at them. An empty `root` points it at
/// none. `{ok, primaryPassword}`, the sample Firefox profile's made-up one.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[cfg(all(feature = "test-hooks", not(phone)))]
#[no_mangle]
pub unsafe extern "C" fn pb_test_browsers(
    root: *const c_char,
    platform: *const c_char,
    email: *const c_char,
) -> *mut c_char {
    use passbundle_browsers::Platform;
    let (root, platform, email) = (text(root), text(platform), text(email));
    let platform = match platform.as_str() {
        "windows" => Platform::Windows,
        "mac" => Platform::Mac,
        "linux" => Platform::Linux,
        _ => Platform::this(),
    };
    let hooks = &crate::browser_import::test_hooks::HOME;
    if root.is_empty() {
        *hooks.lock().unwrap_or_else(|p| p.into_inner()) = None;
    } else {
        let root = std::path::PathBuf::from(root);
        crate::browser_import::test_hooks::make_sample(&root, platform, &email);
        *hooks.lock().unwrap_or_else(|p| p.into_inner()) = Some((root, platform));
    }
    out(
        json!({ "ok": true, "primaryPassword": crate::browser_import::test_hooks::PRIMARY_PASSWORD }),
    )
}

/// For the app's tests (test hooks only): the browser profiles read since
/// the last time this was asked, by id. `{ok, read: [id]}`.
#[cfg(all(feature = "test-hooks", not(phone)))]
#[no_mangle]
pub extern "C" fn pb_test_browsers_read() -> *mut c_char {
    let read = std::mem::take(
        &mut *crate::browser_import::test_hooks::READ
            .lock()
            .unwrap_or_else(|p| p.into_inner()),
    );
    out(json!({ "ok": true, "read": read }))
}

// The managed setting (DESIGN.md in the meta repo, "The managed setting
// (piece 6)"): whether vaults that are only on this device may be made,
// restored, and changed here. A computer's core reads it from where only an
// administrator writes (managed.rs); a phone's own code hands it on.

/// Whether local vaults may be made, restored, and changed on this device
/// now: `{ok, allowed, why}`, with `why` null when they may, else
/// `"managed"` (the device is managed and doesn't say `on`), `"off"`
/// (nothing manages it, and it says `off`), or `"notRead"` (a phone whose
/// own code hasn't handed the core its managed configuration yet), with the
/// words the screens say for making or restoring one (`words`, only then).
/// A vault already here still opens, backs up, exports, and deletes, and
/// nothing else (`pb_state` says its own words). Read again at each call.
#[no_mangle]
pub extern "C" fn pb_local_allowed() -> *mut c_char {
    caught(|| {
        let here = crate::managed::local_vaults();
        let mut answer = json!({
            "ok": true,
            "allowed": here == crate::managed::LocalVaults::Allowed,
            "why": here.why(),
        });
        if here != crate::managed::LocalVaults::Allowed {
            answer["words"] = json!(LocalError::Off {
                why: here,
                existing: false
            }
            .to_string());
        }
        answer
    })
}

/// The iPhone's app delegate hands the core the MDM's managed app
/// configuration (`com.apple.configuration.managed`), which only Swift can
/// read: the server, the organization key fingerprint, and `local_vaults`,
/// each the text the MDM set ("" or null for none). As the app launches,
/// before any Dart runs, and again whenever the MDM changes it. Until then
/// local vaults are refused (`notRead`). Android's Kotlin hands the same
/// through JNI (android.rs, `managed`); a computer's core reads its own.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[cfg(target_os = "ios")]
#[no_mangle]
pub unsafe extern "C" fn pb_set_managed(
    server_url: *const c_char,
    org_key_fingerprint: *const c_char,
    local_vaults: *const c_char,
) {
    crate::managed::hand_on(
        &text(server_url),
        &text(org_key_fingerprint),
        &text(local_vaults),
    );
}

/// Stands in for the places an administrator sets the managed values, for
/// tests (the test-hooks feature): `{"ServerUrl", "OrgKeyFingerprint",
/// "LocalVaults"}`, each text or left out, read in their place from now;
/// `{"notRead": true}`, a phone whose own code hasn't handed them on yet;
/// anything that isn't that (`null`, or nothing) goes back to the places.
///
/// # Safety
/// `given` is null or a NUL-terminated UTF-8 string, valid for the call.
#[cfg(feature = "test-hooks")]
#[no_mangle]
pub unsafe extern "C" fn pb_test_managed(given: *const c_char) -> *mut c_char {
    let given: Option<serde_json::Map<String, Value>> = serde_json::from_str(&text(given)).ok();
    // A phone before its own code handed the values on: the screens' words
    // for it, on a computer (piece 7).
    if given
        .as_ref()
        .is_some_and(|values| values.get("notRead") == Some(&json!(true)))
    {
        crate::managed::test_hooks::give_not_read();
        return out(json!({ "ok": true }));
    }
    let policy = given.map(|values| {
        let value = |name: &str| values.get(name).and_then(Value::as_str).map(str::to_owned);
        crate::managed::Policy {
            server_url: value("ServerUrl"),
            org_key_fingerprint: value("OrgKeyFingerprint"),
            local_vaults: value("LocalVaults"),
        }
    });
    crate::managed::test_hooks::give(policy);
    out(json!({ "ok": true }))
}

/// The network recorder (net/recorder.rs), for the app's tests (the
/// test-hooks feature, never a release): `on` starts one that refuses every
/// lookup and connection the core's clients would make, if none is on;
/// `{ok, contacts}` answers what it has written down so far, each
/// `{purpose, step, host, port}`. Off, it answers what it wrote down, and
/// stops.
#[cfg(feature = "test-hooks")]
#[no_mangle]
pub extern "C" fn pb_test_network(on: bool) -> *mut c_char {
    use crate::net::recorder::{Mode, Recorder};
    static RECORDING: Mutex<Option<Recorder>> = Mutex::new(None);
    let mut recording = RECORDING
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if on && recording.is_none() {
        *recording = Some(Recorder::start(Mode::Refuse));
    }
    let contacts: Vec<Value> = recording
        .as_ref()
        .map(Recorder::contacts)
        .unwrap_or_default()
        .into_iter()
        .map(|c| {
            json!({
                "purpose": format!("{:?}", c.purpose),
                "step": format!("{:?}", c.step),
                "host": c.host,
                "port": c.port,
            })
        })
        .collect();
    if !on {
        *recording = None;
    }
    out(json!({ "ok": true, "contacts": contacts }))
}

/// The next save of the local vault `id` isn't confirmed by the disk, as if
/// its folder's flush after the rename failed (the flush is still made),
/// for the app's tests of what the screens say then (the test-hooks
/// feature, never a release). `{ok}`.
///
/// # Safety
/// `id` is null or a NUL-terminated UTF-8 string, for the call.
#[cfg(feature = "test-hooks")]
#[no_mangle]
pub unsafe extern "C" fn pb_test_unconfirmed(id: *const c_char) -> *mut c_char {
    crate::local::test_hooks::unconfirm_next(&text(id));
    out(json!({ "ok": true }))
}

// A local vault's life (DESIGN.md in the meta repo, "A local vault in the
// core (piece 4)", "The bridge"): its master password crosses as bytes and a
// length, never as text, so it's never cut at a zero byte or changed where
// it isn't UTF-8 before the core puts it in NFC. The app calls these from
// piece 7 (app/lib/local_vault.dart).

/// Makes a local vault named `name`, under a new master password (checked
/// as the design says, in NFC: broken text, a character PassBundle doesn't
/// know, fewer than 12 characters, or not strong, and only the first
/// problem is said): `{ok, id}`, its id here, and it's open. Refused when
/// five accounts and vaults are here.
///
/// # Safety
/// `name` is null or a NUL-terminated UTF-8 string, and `password` is null
/// or points to `len` readable bytes, for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_local_make(
    name: *const c_char,
    password: *const u8,
    len: usize,
) -> *mut c_char {
    let name = text(name);
    let password = password_bytes(password, len);
    with_accounts(|accounts| match accounts.make_local(&password, &name) {
        Ok(id) => json!({ "ok": true, "id": id }),
        Err(e) => local_failed(e),
    })
}

/// Whether a new vault's master password can be set, and the second one
/// typed is the same, without making a vault (DESIGN.md in the meta repo,
/// "The screens (piece 7)"): the checks `pb_local_make` makes, by the same
/// function, in NFC, then the two compared in NFC. `{ok}`, or the first
/// problem's words with the field it's about (`field`: "password" or
/// "again"). Both cross as bytes and a length; nothing is kept.
///
/// # Safety
/// `password` and `again` are each null or point to `len` and `again_len`
/// readable bytes, for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_local_check_password(
    password: *const u8,
    len: usize,
    again: *const u8,
    again_len: usize,
) -> *mut c_char {
    let password = password_bytes(password, len);
    let again = password_bytes(again, again_len);
    caught(|| match LocalVault::check_new_password(&password, &again) {
        Ok(()) => json!({ "ok": true }),
        Err((why, field)) => {
            let mut answer = local_failed(why);
            answer["field"] = json!(field);
            answer
        }
    })
}

/// A master password to suggest for a new vault: six random words from the
/// generator's list, which `pb_local_check_password` takes. `{ok,
/// password}`. Nothing is kept.
#[no_mangle]
pub extern "C" fn pb_local_suggest() -> *mut c_char {
    caught(|| json!({ "ok": true, "password": crate::local::suggest().as_str() }))
}

/// Deletes a local vault without its master password, for someone who has
/// forgotten it, once its name (as `pb_accounts` gives it, "On this device"
/// for none) and the word "delete" are typed, white space at either end and
/// case not counting: `{ok}`, or the words to show. It can't be undone.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the
/// call.
#[no_mangle]
pub unsafe extern "C" fn pb_local_delete_forgotten(
    id: *const c_char,
    name: *const c_char,
    word: *const c_char,
) -> *mut c_char {
    let (id, name, word) = (text(id), text(name), text(word));
    with_accounts_waiting(|accounts| local_done(accounts.delete_local_forgotten(&id, &name, &word)))
}

/// Opens a local vault with its master password, however its characters
/// were typed (NFC): `{ok}`, or the words with how many wrong ones in a row
/// (`tries`; after three, the words say the file may have been changed).
///
/// # Safety
/// `id` is null or a NUL-terminated UTF-8 string, and `password` is null or
/// points to `len` readable bytes, for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_local_open(
    id: *const c_char,
    password: *const u8,
    len: usize,
) -> *mut c_char {
    let id = text(id);
    let password = password_bytes(password, len);
    // After the master password: its PIN and biometric key checked against
    // what it opened, and "Checking it's remembered" passed (piece 8).
    with_accounts_waiting(|accounts| local_done(accounts.local_open(&id, &password)))
}

/// A local vault whose file doesn't open (`pb_local_open` answers
/// `notWhole`, with `previous` and `previousAt`): its newest earlier copy
/// that's whole made the vault, once the person chooses it, with the
/// damaged file kept beside it as `damaged-<n>` (DESIGN.md in the meta repo,
/// "Saving without losing it", "Choosing a previous copy"). Only the newest
/// whole one, found again as it's done, and never while the vault's file is
/// whole. `{ok, at, keptAs}`: the copy's date (milliseconds since 1970) and
/// the name the damaged file was kept under (null when there was no file);
/// the vault then opens with that copy's master password (`pb_local_open`).
/// It works where this device doesn't allow local vaults too: it puts back
/// an earlier save, as opening one would.
///
/// # Safety
/// `id` is null or a NUL-terminated UTF-8 string, for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_local_use_previous(id: *const c_char) -> *mut c_char {
    let id = text(id);
    with_accounts_waiting(|accounts| match accounts.local(&id) {
        Some(vault) => match vault.use_previous() {
            Ok((copy, kept_as)) => {
                json!({ "ok": true, "at": millis(copy.date), "keptAs": kept_as })
            }
            Err(e) => local_failed(e),
        },
        None => local_failed(LocalError::Missing),
    })
}

/// Deletes a local vault, its folder and everything in it, once its master
/// password is given: `{ok}`, or the words to show. It can't be undone.
///
/// # Safety
/// `id` is null or a NUL-terminated UTF-8 string, and `password` is null or
/// points to `len` readable bytes, for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_local_delete(
    id: *const c_char,
    password: *const u8,
    len: usize,
) -> *mut c_char {
    let id = text(id);
    let password = password_bytes(password, len);
    with_accounts_waiting(|accounts| local_done(accounts.delete_local(&id, &password)))
}

/// A new master password for a local vault: the current one typed again
/// (never a PIN or biometrics), then the new one, checked as making a vault
/// checks it. `{ok, oldCopies}`: how many of its earlier copies on this
/// device still open with the old one, which couldn't be deleted.
///
/// # Safety
/// `id` is null or a NUL-terminated UTF-8 string; `current` and `new` are
/// each null or point to `current_len` and `new_len` readable bytes, for
/// the call.
#[no_mangle]
pub unsafe extern "C" fn pb_local_new_password(
    id: *const c_char,
    current: *const u8,
    current_len: usize,
    new: *const u8,
    new_len: usize,
) -> *mut c_char {
    let id = text(id);
    let current = password_bytes(current, current_len);
    let new = password_bytes(new, new_len);
    // Its PIN and biometric key go: they opened the old one (piece 8).
    with_accounts_waiting(
        |accounts| match accounts.local_new_password(&id, &current, &new) {
            Ok(left) => json!({ "ok": true, "oldCopies": left.len() }),
            Err(e) => local_failed(e),
        },
    )
}

/// The master password, for an item of a local vault that asks for it
/// again (`pb_confirm_master_password` for an account's): `{ok}`, and that
/// item's secrets may be used, or the words to show.
///
/// # Safety
/// `id` and `item` are each null or a NUL-terminated UTF-8 string, and
/// `password` is null or points to `len` readable bytes, for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_local_confirm_master_password(
    id: *const c_char,
    item: *const c_char,
    password: *const u8,
    len: usize,
) -> *mut c_char {
    let (id, item) = (text(id), text(item));
    let password = password_bytes(password, len);
    with_accounts_waiting(|accounts| match accounts.local(&id) {
        Some(vault) => local_done(vault.confirm_master_password(&item, &password)),
        None => local_failed(LocalError::Missing),
    })
}

/// The master password, to export a local vault (`pb_confirm_export` for an
/// account's): `{ok}`, good for one export (`pb_export`) within ten
/// minutes, or the words to show.
///
/// # Safety
/// `id` is null or a NUL-terminated UTF-8 string, and `password` is null or
/// points to `len` readable bytes, for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_local_confirm_export(
    id: *const c_char,
    password: *const u8,
    len: usize,
) -> *mut c_char {
    let id = text(id);
    let password = password_bytes(password, len);
    with_accounts_waiting(|accounts| match accounts.local(&id) {
        Some(vault) => local_done(vault.confirm_export(&password)),
        None => local_failed(LocalError::Missing),
    })
}

/// `pb_bulk`, on a local vault, with its master password for the items
/// that ask for it (as bytes; a length of 0 leaves them as they are). A
/// wrong one does nothing at all. `{ok, done, skipped, failed}`, as
/// `pb_bulk` answers, with `changed` among the reasons for an item another
/// PassBundle window changed since.
///
/// # Safety
/// `id`, `ids`, and `action` are each null or a NUL-terminated UTF-8
/// string, and `password` is null or points to `len` readable bytes, for
/// the call.
#[no_mangle]
pub unsafe extern "C" fn pb_local_bulk(
    id: *const c_char,
    ids: *const c_char,
    action: *const c_char,
    password: *const u8,
    len: usize,
) -> *mut c_char {
    let id = text(id);
    let ids: Vec<String> = serde_json::from_str(&text(ids)).unwrap_or_default();
    let action = text(action);
    let password = password_bytes(password, len);
    with_accounts_waiting(|accounts| {
        let action = match crate::app::Bulk::from_json(&action) {
            Ok(action) => action,
            Err(e) => return failed(e),
        };
        let typed = Some(password.as_slice()).filter(|p| !p.is_empty());
        match accounts.local(&id) {
            Some(vault) => vault
                .bulk(&ids, &action, typed)
                .map_or_else(local_failed, |outcome| outcome.json()),
            None => local_failed(LocalError::Missing),
        }
    })
}

// A local vault's backups (DESIGN.md in the meta repo, "Backups in the core
// (piece 5)"): saving one with no master password asked, when the last one
// was and the reminder, and restoring one with its own master password, as
// bytes and a length. The app's Dart calls none of these before piece 7.

/// Milliseconds since 1970, as the screens take a time.
fn millis(at: SystemTime) -> u64 {
    at.duration_since(UNIX_EPOCH).map_or(0, |since| {
        u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
    })
}

/// Saves a backup of an open local vault at `path`, from the pickers Export
/// uses, with no master password asked: its own file, as it is, written in
/// pieces, flushed, read back, and opened with the keys in memory before it
/// answers `{ok, recorded, attachmentsLeftOut}`. Never through a link, never
/// over anything at `path`, and a failure leaves no part of it there. With
/// `hand_on`, `path` is in the app's own folder for a phone's picker to copy
/// (`handOnFile`), and it's the last backup only once
/// `pb_local_backup_handed_on` says the picker kept it. `recorded`: when it
/// was is kept (not for one to hand on). `attachmentsLeftOut`: how many the
/// vault lists that a backup doesn't have yet (piece 12).
///
/// # Safety
/// `id` and `path` are each null or a NUL-terminated UTF-8 string, for the
/// call.
#[no_mangle]
pub unsafe extern "C" fn pb_local_backup(
    id: *const c_char,
    path: *const c_char,
    hand_on: bool,
) -> *mut c_char {
    let (id, path) = (text(id), text(path));
    with_accounts_waiting(|accounts| match accounts.local(&id) {
        Some(vault) => match vault.back_up(std::path::Path::new(&path), hand_on) {
            Ok(done) => json!({
                "ok": true,
                "recorded": done.recorded,
                "attachmentsLeftOut": done.left_out,
            }),
            Err(e) => local_failed(e),
        },
        None => local_failed(LocalError::Missing),
    })
}

/// A phone's picker kept the backup `pb_local_backup` wrote to hand on: it's
/// the vault's last backup from now. `{ok, recorded}`, or the words when
/// none is waiting.
///
/// # Safety
/// `id` is null or a NUL-terminated UTF-8 string, for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_local_backup_handed_on(id: *const c_char) -> *mut c_char {
    let id = text(id);
    with_accounts(|accounts| match accounts.local(&id) {
        Some(vault) => match vault.handed_on() {
            Ok(recorded) => json!({ "ok": true, "recorded": recorded }),
            Err(e) => local_failed(e),
        },
        None => local_failed(LocalError::Missing),
    })
}

/// When a local vault was last backed up on this device (`lastBackup`, in
/// milliseconds since 1970, or null), which Settings always shows, and
/// whether the backup reminder is due now (`remind`: only while it's open).
///
/// # Safety
/// `id` is null or a NUL-terminated UTF-8 string, for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_local_backup_status(id: *const c_char) -> *mut c_char {
    let id = text(id);
    with_accounts(|accounts| match accounts.local(&id) {
        Some(vault) => json!({
            "ok": true,
            "lastBackup": vault.last_backup().map(|last| millis(last.at)),
            "remind": vault.backup_reminder(),
        }),
        None => local_failed(LocalError::Missing),
    })
}

/// "Not now" to a local vault's backup reminder: it waits a week. `{ok}`.
///
/// # Safety
/// `id` is null or a NUL-terminated UTF-8 string, for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_local_backup_not_now(id: *const c_char) -> *mut c_char {
    let id = text(id);
    with_accounts(|accounts| match accounts.local(&id) {
        Some(vault) => local_done(vault.backup_not_now()),
        None => local_failed(LocalError::Missing),
    })
}

/// Sets a local vault's PIN, while it's open (DESIGN.md in the meta repo,
/// "PIN and biometrics (piece 8)"): its master password as bytes and a
/// length, checked first in NFC, and the PIN as text, as typed, as an
/// account's. `{ok}`, or the words to show. Neither is kept; both are wiped
/// when the call is done.
///
/// # Safety
/// `id` and `pin` are each null or a NUL-terminated UTF-8 string, and
/// `password` is null or points to `len` readable bytes, for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_local_pin_set(
    id: *const c_char,
    password: *const u8,
    len: usize,
    pin: *const c_char,
) -> *mut c_char {
    let id = text(id);
    let password = password_bytes(password, len);
    let pin = Zeroizing::new(text(pin));
    with_accounts_waiting(|accounts| {
        let secrets = accounts.secrets();
        match accounts.local(&id) {
            Some(vault) => local_done(vault.set_pin(&*secrets, &password, &pin)),
            None => local_failed(LocalError::Missing),
        }
    })
}

/// Whether "Checking it's remembered" asks for a local vault's master
/// password now (piece 8): `{ok, due}`. The screens ask only where a PIN
/// or biometrics is on.
///
/// # Safety
/// `id` is null or a NUL-terminated UTF-8 string, for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_local_remembered(id: *const c_char) -> *mut c_char {
    let id = text(id);
    with_accounts(|accounts| match accounts.local(&id) {
        Some(vault) => json!({ "ok": true, "due": vault.remembered_due() }),
        None => local_failed(LocalError::Missing),
    })
}

/// "Not now" to "Checking it's remembered": it asks again in a day. `{ok}`.
///
/// # Safety
/// `id` is null or a NUL-terminated UTF-8 string, for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_local_remembered_not_now(id: *const c_char) -> *mut c_char {
    let id = text(id);
    with_accounts(|accounts| match accounts.local(&id) {
        Some(vault) => local_done(vault.remembered_not_now()),
        None => local_failed(LocalError::Missing),
    })
}

/// Whether the file at `path` is a whole vault, before its master password
/// is asked for: `{ok}`, or the words for why not (not a vault, made by a
/// newer PassBundle, not whole, damaged, too large, settings PassBundle
/// doesn't use). Nothing changes.
///
/// # Safety
/// `path` is null or a NUL-terminated UTF-8 string, for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_local_restore_check(path: *const c_char) -> *mut c_char {
    let path = text(path);
    with_accounts_waiting(
        |accounts| match accounts.restore_check(std::path::Path::new(&path)) {
            Ok(()) => json!({ "ok": true }),
            Err(e) => local_failed(e),
        },
    )
}

/// Opens the backup at `path` with its master password, however its
/// characters were typed (NFC), and holds it to restore: `{ok, name, items,
/// attachments, missing, neverSeen, warning, here}`. `items` doesn't count
/// the trash; `missing` is how many attachments it lists that aren't all in
/// the file. `here` is the vault on this device that's a copy of it, or
/// null: `{id, items (null if it can't be counted without its password),
/// savesApart (more than 0 when the one here is newer), mayReplace, why,
/// otherPassword (it has another master password than the backup, D45)}`.
/// With none, `neverSeen` is true and `warning` has the words to show. A
/// wrong password answers the words with `tries`. Nothing on the disk
/// changes.
///
/// # Safety
/// `path` is null or a NUL-terminated UTF-8 string, and `password` is null
/// or points to `len` readable bytes, for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_local_restore_open(
    path: *const c_char,
    password: *const u8,
    len: usize,
) -> *mut c_char {
    let path = text(path);
    let password = password_bytes(password, len);
    with_accounts_waiting(|accounts| {
        match accounts.restore_open(std::path::Path::new(&path), &password) {
            Ok(backup) => {
                let here = backup.here.as_ref().map(|(id, here)| {
                    json!({
                        "id": id,
                        "items": here.items,
                        "savesApart": here.saves_apart,
                        "mayReplace": here.may_replace.is_ok(),
                        "why": here.may_replace.as_ref().err().map(ToString::to_string),
                        "otherPassword": here.other_password,
                    })
                });
                let never_seen = here.is_none();
                json!({
                    "ok": true,
                    "name": backup.name,
                    "items": backup.items,
                    "attachments": backup.attachments,
                    "missing": backup.missing,
                    "neverSeen": never_seen,
                    "warning": never_seen.then_some(crate::local::NEVER_SEEN),
                    "here": here,
                })
            }
            Err(e) => local_failed(e),
        }
    })
}

/// Restores the backup `pb_local_restore_open` holds: with `id` empty, as a
/// vault of its own under a new id here (refused while a vault here is a
/// copy of it, or five accounts and vaults are here); otherwise in place of
/// the vault here with that id, a copy of it under any master password,
/// which is kept as a previous copy and under a name of its own in its
/// folder, `replaced-<when>`, that nothing cleans up ("Replace", D45; where
/// it had another master password, its PIN and biometrics go, as after a
/// new one). `{ok, id}`, and it's open and the one shown, and one
/// restored as its own is listed in `local.json` in the first color free,
/// by the name `pb_local_restore_open` answered where a name given here may
/// be that (else as "On this device"; piece 7); or the words, and the
/// backup is still held to try again.
///
/// # Safety
/// `id` is null or a NUL-terminated UTF-8 string, for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_local_restore(id: *const c_char) -> *mut c_char {
    let id = text(id);
    with_accounts_waiting(|accounts| match accounts.restore(&id) {
        Ok(id) => json!({ "ok": true, "id": id }),
        Err(e) => local_failed(e),
    })
}

/// Lets go of the backup held to restore, wiping its keys and items: `{ok}`.
#[no_mangle]
pub extern "C" fn pb_local_restore_cancel() -> *mut c_char {
    with_accounts(|accounts| {
        accounts.restore_cancel();
        json!({ "ok": true })
    })
}

/// Frees a string the core returned.
///
/// # Safety
/// `ptr` is null or a string this core returned, not yet freed.
#[no_mangle]
pub unsafe extern "C" fn pb_free(ptr: *mut c_char) {
    if !ptr.is_null() {
        // SAFETY: ptr came from CString::into_raw in this module and is freed once.
        drop(Zeroizing::new(
            unsafe { CString::from_raw(ptr) }.into_bytes_with_nul(),
        ));
    }
}

/// A Send as its list and its editor show it (DESIGN.md, "Send in the
/// apps"): never its key or seed, and its text and note only with `full`.
fn send_view(send: &crate::send::Send, now: &str, full: bool) -> Value {
    let mut view = json!({
        "id": send.id,
        "kind": send.kind.word(),
        "name": send.name,
        "opens": send.opens,
        "hasPassword": send.has_password,
        "asksForEmail": send.asks_for_email,
        "disabled": send.disabled,
        "hideEmail": send.hide_email,
        "deletionDate": send.deletion_date,
        "expirationDate": send.expiration_date,
        "maxAccessCount": send.max_access_count,
        "accessCount": send.access_count,
        "expired": send.expired(now),
        "usedUp": send.used_up(),
        "fileName": send.file_name,
        "fileSize": send.file_size,
        "revisionDate": send.revision_date,
    });
    if full {
        view["notes"] = json!(send.notes.as_deref());
        view["text"] = json!(send.text.as_deref());
        view["hidden"] = json!(send.hidden);
    }
    view
}

/// The account's Sends, newest change first, with the organizations' Send
/// policies: `{sends, policy: {disabled, noHidingEmail}}`, or null while
/// it's locked.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_sends(account: *const c_char) -> *mut c_char {
    let account = text(account);
    with_app(&account, |app| {
        if app.vault().is_none() {
            return Value::Null;
        }
        let now = crate::vault::now_iso8601();
        // A file Send whose file is still on its way, or that's to be
        // deleted, isn't listed (app/send_files.rs).
        let mut sends: Vec<&crate::send::Send> = app
            .sends()
            .iter()
            .filter(|s| !app.hides_send(&s.id))
            .collect();
        sends.sort_by(|a, b| b.revision_date.cmp(&a.revision_date));
        let policy = app.send_policy();
        json!({
            "sends": sends.iter().map(|s| send_view(s, &now, false)).collect::<Vec<_>>(),
            "policy": { "disabled": policy.disabled, "noHidingEmail": policy.no_hiding_email },
        })
    })
}

/// One Send, for its editor: what the list has, and its text, note, and
/// whether the text starts hidden. Null if there's none by that id.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_send(account: *const c_char, id: *const c_char) -> *mut c_char {
    let account = text(account);
    let id = text(id);
    with_app(&account, |app| {
        let now = crate::vault::now_iso8601();
        app.vault()
            .and_then(|v| v.send(&id))
            .map_or(Value::Null, |s| send_view(s, &now, true))
    })
}

/// A Send's draft from the editor's JSON: `{kind ("text" or "file"),
/// name, notes, text, hidden, maxAccessCount, expirationDate,
/// deletionDate, disabled, hideEmail}`.
fn send_draft(d: &Value) -> crate::send::SendDraft {
    let string = |key: &str| d[key].as_str().filter(|s| !s.is_empty()).map(str::to_owned);
    crate::send::SendDraft {
        kind: match d["kind"].as_str() {
            Some("file") => Some(crate::send::SendKind::File),
            Some("text") => Some(crate::send::SendKind::Text),
            _ => None,
        },
        name: d["name"].as_str().unwrap_or_default().to_owned(),
        notes: string("notes").map(Zeroizing::new),
        text: string("text").map(Zeroizing::new),
        hidden: d["hidden"] == true,
        max_access_count: d["maxAccessCount"].as_u64(),
        expiration_date: string("expirationDate"),
        deletion_date: string("deletionDate").unwrap_or_default(),
        disabled: d["disabled"] == true,
        hide_email: d["hideEmail"] == true,
    }
}

/// Makes a text Send (`id` empty) or edits one, then syncs: `{ok, id,
/// synced}`, or the words to show. `draft` is the editor's JSON
/// (`send_draft`); `password`, a new password (empty leaves it as it is),
/// comes apart from it, is hashed with the Send's seed for the server, and
/// is wiped. Slow: from a background isolate.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_save_send(
    account: *const c_char,
    id: *const c_char,
    draft: *const c_char,
    password: *const c_char,
) -> *mut c_char {
    let account = text(account);
    let id = text(id);
    let draft_json = Zeroizing::new(text(draft));
    let password = Zeroizing::new(text(password));
    with_app_waiting(&account, move |app| {
        let d: Value = match serde_json::from_str(&draft_json) {
            Ok(d) => d,
            Err(e) => {
                return failed(Error::Malformed(format!(
                    "a draft the core can't read ({e})"
                )))
            }
        };
        let draft = send_draft(&d);
        let id = Some(id.as_str()).filter(|i| !i.is_empty());
        let password = Some(password).filter(|p| !p.is_empty());
        match app.save_send(id, &draft, password) {
            Ok(saved) => json!({ "ok": true, "id": saved.id, "synced": saved.synced }),
            Err(e) => failed(e),
        }
    })
}

/// Makes a file Send of the file at `path`, named `name` (the file's own
/// name when empty), with the account's keys (docs/core.md, "Send"):
/// `{ok, id, synced}`, or the words to show (`canceled` when the person
/// stopped it, with nothing to say). `draft` is the editor's JSON
/// (`send_draft`); `password`, empty for none, comes apart from it, is
/// hashed with the Send's seed for the server, and is wiped. `synced` is
/// false when the Send is made but the sync after didn't come through; it's
/// listed all the same, and its link can be copied.
///
/// Slow: from a background isolate. As `pb_attach_file`, the app is held
/// only for the moments that need it (app/send_files.rs, `send_file`), with
/// the same `pb_upload_progress`, `pb_upload_go`, and `pb_upload_cancel`.
/// One file at a time, of either kind.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_send_file(
    account: *const c_char,
    draft: *const c_char,
    path: *const c_char,
    name: *const c_char,
    password: *const c_char,
) -> *mut c_char {
    let account = text(account);
    let draft_json = Zeroizing::new(text(draft));
    let (path, name) = (text(path), text(name));
    let password = Zeroizing::new(text(password));
    let d: Value = match serde_json::from_str(&draft_json) {
        Ok(d) => d,
        Err(e) => {
            return out(failed(Error::Malformed(format!(
                "a draft the core can't read ({e})"
            ))))
        }
    };
    let mut draft = send_draft(&d);
    draft.kind = Some(crate::send::SendKind::File);
    let password = Some(password).filter(|p| !p.is_empty());
    // A local vault has no Send: refused before anything is read.
    out(upload_file(&account, NotLocal::Account, |on_app| {
        let path = std::path::Path::new(&path);
        match crate::app::send_file(on_app, &draft, path, &name, password, &UPLOAD) {
            Ok(saved) => json!({ "ok": true, "id": saved.id, "synced": saved.synced }),
            Err(e) => failed(e),
        }
    }))
}

/// The largest file a file Send takes from this device (app/files.rs,
/// `MAX_FILE`, under what the server takes): `{bytes, refusal}`, the words
/// for a larger one, so the screen says the limit before a file is chosen
/// and a phone's picker doesn't copy a larger one.
#[no_mangle]
pub extern "C" fn pb_send_file_limit() -> *mut c_char {
    out(json!({
        "bytes": crate::app::MAX_FILE,
        "refusal": crate::app::FileUse::Sending.too_large().to_string(),
    }))
}

/// Takes a Send's password away, then syncs: `{ok, synced}`. Slow.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_remove_send_password(
    account: *const c_char,
    id: *const c_char,
) -> *mut c_char {
    let account = text(account);
    let id = text(id);
    with_app_waiting(&account, move |app| match app.remove_send_password(&id) {
        Ok(synced) => json!({ "ok": true, "synced": synced }),
        Err(e) => failed(e),
    })
}

/// Deletes a Send, then syncs: `{ok, synced}`. Slow.
///
/// # Safety
/// Every pointer is null or a NUL-terminated UTF-8 string, valid for the call.
#[no_mangle]
pub unsafe extern "C" fn pb_delete_send(account: *const c_char, id: *const c_char) -> *mut c_char {
    let account = text(account);
    let id = text(id);
    with_app_waiting(&account, move |app| match app.delete_send(&id) {
        Ok(synced) => json!({ "ok": true, "synced": synced }),
        Err(e) => failed(e),
    })
}
