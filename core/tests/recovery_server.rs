//! Getting back into an account, the core against a real PassBundle server
//! (tools/test-server.sh; DESIGN.md in the meta repo, "Getting back into a
//! personal account", "Tests": "the core against a real server for each
//! path"), with real keys throughout and only the core's own calls, as an
//! app makes them (accounts.rs and getting_back.rs): signing up with a
//! recovery code and registering the user key's signing key; forgetting the
//! master password and getting back in with the code on another device, the
//! request kept there, seen and canceled from a device still signed in, and
//! its wait made to pass; Strict at sign-up; a lost second step, which a
//! server that sends no email (as test-server.sh's doesn't) refuses; and a
//! new master password set from a device that still unlocks with its PIN,
//! on the recovery code's wait, seen and canceled from another device.
//!
//! Set PB_TEST_SERVER to the server's URL and PB_TEST_SERVER_DB to its
//! database (`<data folder>/db.sqlite3`, which the tests change to stand in
//! for a wait passing, as the meta repo's e2e/tests/support/recovery-server.ts
//! does, with python3's sqlite3 module); without them these tests say so and
//! pass, unless PB_TEST_SERVERS_REQUIRED is set, as in tests/server.rs. Only
//! with the test-hooks feature: the leaked passwords' check that making an
//! account asks goes to a closed port on this computer, so nothing leaves it
//! (and the check is taken, as when the service can't be reached).
#![cfg(feature = "test-hooks")]

use std::path::PathBuf;
use std::sync::Arc;

use passbundle_core::accounts::{Accounts, Came};
use passbundle_core::app::{ResetSaved, Step};
use passbundle_core::secrets::MemorySecretStore;
use passbundle_core::signup::PreparedAccount;
use passbundle_core::totp::Totp;
use passbundle_core::Error;
use serde_json::Value;
use zeroize::Zeroizing;

const PASSWORD: &str = "Quietly folding maps beside 41 sleepy lighthouses";
const NEW: &str = "Seven mallards fly west past 25 yellow boats tonight";
const NOT_RIGHT: &str = "That recovery code isn't right.";
const CANCELED: &str = "This was canceled from one of your devices or your email.";
const NO_EMAIL: &str = "This server can't send email, so these ways back aren't available here. Use your recovery code, or ask whoever runs this server to set up email.";

/// The variable `name`, or None for a test to skip `what`, said on stderr;
/// a failure instead where PB_TEST_SERVERS_REQUIRED is set (tests/server.rs's
/// `test_server`).
fn variable(name: &str, what: &str) -> Option<String> {
    if let Ok(value) = std::env::var(name) {
        return Some(value);
    }
    let required = std::env::var_os("PB_TEST_SERVERS_REQUIRED").is_some_and(|v| !v.is_empty());
    assert!(
        !required,
        "{name} isn't set, and PB_TEST_SERVERS_REQUIRED says this run starts every test server: the step that should have set it didn't, so {what} would have tested nothing."
    );
    eprintln!("{name} isn't set; skipping {what}.");
    None
}

/// The server, and its database, for a test of `what`.
fn server(what: &str) -> Option<(String, String)> {
    let url = variable("PB_TEST_SERVER", what)?;
    let db = variable("PB_TEST_SERVER_DB", what)?;
    passbundle_core::pwned_passwords::test_hooks::use_stand_in(Some(
        "http://127.0.0.1:9/range/".into(),
    ));
    Some((url, db))
}

fn new_email(prefix: &str) -> String {
    format!(
        "{prefix}-{}@core.example.test",
        &uuid::Uuid::new_v4().to_string()[..8]
    )
}

/// One device: the app's folder, its own install, and its own store.
struct Device {
    dir: PathBuf,
    secrets: Arc<MemorySecretStore>,
    accounts: Accounts,
}

impl Device {
    fn new() -> Device {
        let dir = std::env::temp_dir().join(format!(
            "pb-core-recovery-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let secrets = Arc::new(MemorySecretStore::default());
        let accounts = Accounts::open(&dir, secrets.clone());
        Device {
            dir,
            secrets,
            accounts,
        }
    }

    /// The core opened again on the same device (PassBundle closed and
    /// opened).
    fn again(&mut self) {
        self.accounts = Accounts::open(&self.dir, self.secrets.clone());
    }

    fn active(&mut self) -> &mut passbundle_core::app::App {
        self.accounts.active_app().expect("an account shown")
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Makes a personal account on `device` as the sign-up screens do: the
/// keys, then "Keep a way back" (its sheet's words, answered) or Strict,
/// then the sign-in, and the signing key registered at its first check.
fn sign_up(device: &mut Device, url: &str, email: &str, strict: bool) -> Option<String> {
    let generation = device.accounts.drop_signup();
    let prepared = PreparedAccount::prepare(
        url.into(),
        email,
        Some("Ana"),
        Zeroizing::new(PASSWORD.into()),
    )
    .unwrap();
    device.accounts.keep_signup(generation, prepared).unwrap();
    let words = if strict {
        None
    } else {
        let words = device
            .accounts
            .prepared_signup()
            .unwrap()
            .sheet_words()
            .unwrap();
        Some(words.to_string())
    };
    assert_eq!(device.accounts.finish_signup(strict).unwrap(), Step::Done);
    assert_eq!(device.active().signing_key_check()["outcome"], "registered");
    words
}

/// As if `hours` had passed for a request (and its person's sign-ins so
/// far), in the server's database: recovery-server.ts's `age`.
fn age(db: &str, id: &str, hours: u64) {
    let back = format!("-{hours} hours");
    let at = |column: &str| format!("{column} = strftime('%Y-%m-%d %H:%M:%f', {column}, ?)");
    let columns = [
        "created_at",
        "started_at",
        "ends_at",
        "reminder_reserved_at",
        "reminder_sent_at",
    ];
    let set: Vec<String> = columns.iter().map(|c| at(c)).collect();
    let mut params: Vec<String> = columns.iter().map(|_| back.clone()).collect();
    params.push(id.to_owned());
    assert_eq!(
        sql(
            db,
            &format!(
                "UPDATE keykeeper_recovery_requests SET {} WHERE uuid = ?",
                set.join(", ")
            ),
            &params
        ),
        1,
        "the request {id}"
    );
    sql(
        db,
        &format!(
            "UPDATE keykeeper_sign_in_history SET {} WHERE user_uuid = (SELECT user_uuid FROM keykeeper_recovery_requests WHERE uuid = ?)",
            at("created_at")
        ),
        &[back, id.to_owned()],
    );
}

/// Runs one statement against the server's database with python3's sqlite3
/// module, as the server's own tests stand in for time: how many rows it
/// changed.
fn sql(db: &str, statement: &str, params: &[String]) -> usize {
    let out = std::process::Command::new("python3")
        .arg("-I")
        .arg("-c")
        .arg(
            "import sqlite3, sys\n\
             db = sqlite3.connect(sys.argv[1])\n\
             db.execute('PRAGMA busy_timeout = 5000')\n\
             changed = db.execute(sys.argv[2], sys.argv[3:]).rowcount\n\
             db.commit()\n\
             print(changed)",
        )
        .arg(db)
        .arg(statement)
        .args(params)
        .output()
        .expect("python3 runs");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().parse().unwrap()
}

/// The hours from a stage's start to its end, and one more.
fn hours_of(stage: &Value) -> u64 {
    let at = |key: &str| {
        let text = stage[key].as_str().unwrap();
        let (date, time) = text.trim_end_matches('Z').split_once('T').unwrap();
        let d: Vec<i64> = date.split('-').map(|p| p.parse().unwrap()).collect();
        let t: Vec<f64> = time.split(':').map(|p| p.parse().unwrap()).collect();
        // Days from 1970 (Howard Hinnant's days_from_civil).
        let (y, m) = if d[1] <= 2 {
            (d[0] - 1, d[1] + 9)
        } else {
            (d[0], d[1] - 3)
        };
        let era = y.div_euclid(400);
        let yoe = y - era * 400;
        let doy = (153 * m + 2) / 5 + d[2] - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        let days = era * 146_097 + doe - 719_468;
        days as f64 * 86_400.0 + t[0] * 3600.0 + t[1] * 60.0 + t[2]
    };
    ((at("endsAt") - at("startedAt")) / 3600.0).ceil() as u64 + 1
}

#[test]
fn signing_up_with_a_code_registers_the_signing_key_and_an_unlock_finds_it_the_same() {
    let Some((url, _)) = server("signing up with a recovery code") else {
        return;
    };
    let mut device = Device::new();
    let email = new_email("signing");
    sign_up(&mut device, &url, &email, false).unwrap();
    let id = device.accounts.active().unwrap().to_owned();
    device.accounts.lock(&id);
    let app = device.accounts.app(&id).unwrap();
    app.unlock(PASSWORD).unwrap();
    app.sync().unwrap();
    assert_eq!(app.signing_key_check()["outcome"], "same");
}

#[test]
fn a_forgotten_master_password_comes_back_with_the_code_after_its_wait() {
    let Some((url, db)) = server("getting back in with a recovery code") else {
        return;
    };
    let email = new_email("forgot");
    let mut signed_in = Device::new();
    let words = sign_up(&mut signed_in, &url, &email, false).unwrap();

    // Another device: the words, and, on a server that sends no email,
    // straight to the wait, kept there.
    let mut asking = Device::new();
    let waiting = asking
        .accounts
        .recovery_start(&url, &email, &words, false)
        .unwrap();
    assert_eq!(waiting["stage"], "waiting", "{waiting}");
    assert_eq!(waiting["kind"], "code");
    assert_eq!(waiting["keptHere"], true);
    let request = waiting["id"].as_str().unwrap().to_owned();
    asking.again();
    assert_eq!(asking.accounts.recovery_kept(&url, &email)["id"], request);
    // The device still signed in sees it, and the asking one's status says
    // it's waiting.
    let listed = signed_in.active().recovery_waiting().unwrap();
    assert!(
        listed["data"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["id"] == request.as_str()),
        "{listed}"
    );
    let status = asking.accounts.recovery_status(&url, &email).unwrap();
    assert_eq!(
        (status["stage"].as_str(), status["forgotten"].as_bool()),
        (Some("waiting"), Some(false))
    );
    // Before its end, the wait again.
    assert_eq!(
        asking
            .accounts
            .recovery_release(&url, &email, &words)
            .unwrap()["stage"],
        "waiting"
    );

    // The wait passes: released, the vault's key opened here, a new master
    // password and a new code, and the finish signs this device in.
    age(&db, &request, hours_of(&waiting));
    assert_eq!(
        asking
            .accounts
            .recovery_release(&url, &email, &words)
            .unwrap()["stage"],
        "opened"
    );
    assert_eq!(
        asking.accounts.recovery_kept(&url, &email)["released"],
        true
    );
    asking.accounts.recovery_new_password(NEW).unwrap();
    let new_words = asking.accounts.recovery_new_sheet().unwrap().to_string();
    let finished = asking.accounts.recovery_finish().unwrap();
    assert!(matches!(finished, Came::Step(Step::Done)), "{finished:?}");
    assert_eq!(asking.accounts.recovery_kept(&url, &email), Value::Null);
    let id = asking.accounts.active().unwrap().to_owned();
    asking.accounts.lock(&id);
    asking.accounts.app(&id).unwrap().unlock(NEW).unwrap();

    // The old master password, and the old code, are refused.
    let mut third = Device::new();
    assert_eq!(
        third.accounts.sign_in(&url, &email, PASSWORD).unwrap_err(),
        Error::WrongSignIn
    );
    assert_eq!(
        third
            .accounts
            .recovery_start(&url, &email, &words, false)
            .unwrap_err()
            .to_string(),
        NOT_RIGHT
    );

    // A second request, with the new code, canceled from the device signed
    // in: the asking device hears so, and forgets it.
    let waiting = third
        .accounts
        .recovery_start(&url, &email, &new_words, false)
        .unwrap();
    assert_eq!(waiting["stage"], "waiting");
    let second = waiting["id"].as_str().unwrap().to_owned();
    asking.active().sync().unwrap();
    let canceled = asking.active().recovery_cancel(&second).unwrap();
    assert_eq!(canceled["canceled"], true);
    let status = third.accounts.recovery_status(&url, &email).unwrap();
    assert_eq!(
        (status["message"].as_str(), status["forgotten"].as_bool()),
        (Some(CANCELED), Some(true))
    );
    assert_eq!(third.accounts.recovery_kept(&url, &email), Value::Null);
}

#[test]
fn strict_at_sign_up_keeps_no_code_on_the_server() {
    let Some((url, _)) = server("Strict at sign-up") else {
        return;
    };
    let mut device = Device::new();
    let email = new_email("strict");
    assert!(sign_up(&mut device, &url, &email, true).is_none());
    // Any words answer as no code at all would.
    let key = passbundle_core::crypto::SymmetricKey::generate();
    let words = passbundle_core::recovery_code::make(&key).unwrap().code;
    let mut asking = Device::new();
    assert_eq!(
        asking
            .accounts
            .recovery_start(&url, &email, &words, false)
            .unwrap_err()
            .to_string(),
        NOT_RIGHT
    );
}

#[test]
fn a_server_that_sends_no_email_refuses_a_lost_second_step() {
    let Some((url, _)) = server("a lost second step without email") else {
        return;
    };
    let mut device = Device::new();
    let email = new_email("lost");
    let words = sign_up(&mut device, &url, &email, false).unwrap();
    // An authenticator app, set up right after sign-up as the screens do.
    let app = device.active();
    let started = app.authenticator_start().unwrap();
    let key = started["key"].as_str().unwrap().to_owned();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let code = Totp::parse(&key).unwrap().code_at(now);
    app.authenticator_finish(&key, &code).unwrap();

    // On the password sign-in's two-step screen.
    let mut other = Device::new();
    assert!(matches!(
        other.accounts.sign_in(&url, &email, PASSWORD).unwrap(),
        Step::TwoFactor(_)
    ));
    assert_eq!(
        other
            .accounts
            .lost_second_step_start()
            .unwrap_err()
            .to_string(),
        NO_EMAIL
    );
    // On the recovery code's path: not offered, and refused if asked.
    let mut asking = Device::new();
    let second = asking
        .accounts
        .recovery_start(&url, &email, &words, false)
        .unwrap();
    assert_eq!(second["stage"], "secondStep", "{second}");
    assert_eq!(second["lostSecondStep"], false);
    assert!(second["providers"].as_array().unwrap().contains(&0.into()));
    assert_eq!(
        asking
            .accounts
            .recovery_lost_second_step()
            .unwrap_err()
            .to_string(),
        NO_EMAIL
    );
}

#[test]
fn a_new_master_password_from_a_device_that_still_unlocks_waits_and_another_cancels_it() {
    let Some((url, _)) = server("a reset from a device that still unlocks") else {
        return;
    };
    let email = new_email("reset");
    let mut phone = Device::new();
    sign_up(&mut phone, &url, &email, false).unwrap();
    let id = phone.accounts.active().unwrap().to_owned();
    // Another device signed in, which hears of it and cancels it.
    let mut laptop = Device::new();
    assert_eq!(
        laptop.accounts.sign_in(&url, &email, PASSWORD).unwrap(),
        Step::Done
    );
    // The PIN, then an unlock with it in the reset's own dialog: the unlock
    // made for the reset (DESIGN.md, "A device that still unlocks (D47.5)").
    // An ordinary unlock with it isn't.
    phone
        .accounts
        .app(&id)
        .unwrap()
        .set_pin(PASSWORD, "2580")
        .unwrap();
    phone.accounts.lock(&id);
    let app = phone.accounts.app(&id).unwrap();
    app.unlock_with_pin("2580").unwrap();
    assert!(app.reset_challenge(false, None).is_err());
    phone.accounts.lock(&id);
    let app = phone.accounts.app(&id).unwrap();
    app.unlock_for_reset_with_pin("2580").unwrap();
    app.sync().unwrap();
    let challenge = app.reset_challenge(false, None).unwrap();
    assert_eq!(challenge["unlockedWith"], "pin", "{challenge}");
    assert_eq!(challenge["waitHours"], 72, "{challenge}");
    app.reset_new_password(NEW).unwrap();
    let ResetSaved::Answer(saved) = app.reset_save(None, "").unwrap() else {
        panic!("saved at once, with the recovery code's wait of 3 days");
    };
    assert_eq!(saved["stage"], "waiting", "{saved}");
    assert_eq!(saved["kind"], "pin-reset", "{saved}");
    // The phone's own request, as its waiting list has it.
    let own = app.recovery_waiting().unwrap();
    assert!(
        own["data"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["kind"] == "pin-reset" && r["thisDevice"] == true),
        "{own}"
    );
    // The laptop sees it as another device's, and cancels it.
    let waiting = laptop.active().recovery_waiting().unwrap();
    let request = waiting["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["kind"] == "pin-reset")
        .unwrap_or_else(|| panic!("listed: {waiting}"))
        .clone();
    assert_eq!(request["thisDevice"], false);
    let canceled = laptop
        .active()
        .recovery_cancel(request["id"].as_str().unwrap())
        .unwrap();
    assert_eq!(canceled["canceled"], true, "{canceled}");
    assert_eq!(canceled["kind"], "pin-reset");
    // Nothing changed: the old master password still signs in, the new one doesn't.
    let mut third = Device::new();
    assert!(third.accounts.sign_in(&url, &email, NEW).is_err());
    assert_eq!(
        third.accounts.sign_in(&url, &email, PASSWORD).unwrap(),
        Step::Done
    );
}
