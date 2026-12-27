//! Copy and Cut in a secret field the person showed (a password in the
//! editor, the master password, a PIN): what's selected is copied as a
//! secret and wiped (`copy_typed`), or kept for a phone's own copying,
//! which takes it once (`keep_typed`, `take_typed`). It never goes in the
//! generator's history, and locking and signing out drop it. On the
//! vectors' sample vault kept on this device. The real clipboard only where
//! PB_TEST_CLIPBOARD is set (CI's machines, Linux on a virtual display),
//! never on someone's own computer.

use std::path::PathBuf;

use passbundle_core::app::{App, TYPED};
use passbundle_core::generator::Options;
use passbundle_core::secrets::MemorySecretStore;
use passbundle_core::store::{Settings, Store};

/// The sample vault, locked, in a folder of its own, and its master password.
fn sample() -> (App, PathBuf, String) {
    let v: serde_json::Value = serde_json::from_str(include_str!("vectors/core-v1.json")).unwrap();
    let pre = &v["account"]["pbkdf2"]["prelogin"];
    let dir = std::env::temp_dir().join(format!("pb-core-typed-{}", uuid::Uuid::new_v4().simple()));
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
    let app = App::open(Store::new(&dir), Box::new(MemorySecretStore::default()));
    let password = v["account"]["password"].as_str().unwrap().to_owned();
    (app, dir, password)
}

#[test]
fn a_selection_is_taken_once_and_never_goes_in_the_generators_history() {
    let (mut app, dir, password) = sample();
    // Locked: the lock screen's master password field copies too.
    app.keep_typed("not-a-real-password-5").unwrap();
    assert_eq!(app.take_typed().unwrap().as_str(), "not-a-real-password-5");
    // Taken once: nothing is kept after.
    assert!(app.take_typed().is_err());

    app.unlock(&password).unwrap();
    let (made, _) = app.generate(&Options::default()).unwrap();
    app.keep_typed("not-a-real-password-6").unwrap();
    // A newer selection takes the place of one not taken yet.
    app.keep_typed("not-a-real-password-7").unwrap();
    // It isn't the generator's: its Copy still copies what it made, and its
    // history has none of it.
    assert_eq!(app.value("", "generated").unwrap().as_str(), made.as_str());
    assert!(app.generator_history().unwrap().is_empty());
    // Nor an item's value, so nothing fills it.
    assert!(app.value("", TYPED).is_err());
    assert!(app.value_to_copy("", TYPED).is_err());
    assert_eq!(app.take_typed().unwrap().as_str(), "not-a-real-password-7");
    assert!(app.take_typed().is_err());
    assert!(app.generator_history().unwrap().is_empty());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn nothing_selected_copies_nothing_and_says_so() {
    let (mut app, dir, password) = sample();
    app.unlock(&password).unwrap();
    app.keep_typed("not-a-real-password-8").unwrap();
    let said = app.keep_typed("").unwrap_err().to_string();
    assert_eq!(said, "Nothing is selected to copy.");
    // What was kept before is gone too.
    assert!(app.take_typed().is_err());
    // Copying nothing stops before the clipboard.
    let said = app.copy_typed("").unwrap_err().to_string();
    assert_eq!(said, "Nothing is selected to copy.");
    assert!(app.take_typed().is_err());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn locking_and_signing_out_drop_it() {
    let (mut app, dir, password) = sample();
    app.unlock(&password).unwrap();
    app.keep_typed("not-a-real-password-9").unwrap();
    app.lock();
    assert!(app.take_typed().is_err());

    app.unlock(&password).unwrap();
    app.keep_typed("not-a-real-password-10").unwrap();
    app.sign_out();
    assert!(app.take_typed().is_err());
    let _ = std::fs::remove_dir_all(dir);
}

/// Uses the real clipboard, so it runs only where PB_TEST_CLIPBOARD is set.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
#[test]
fn copying_it_puts_it_on_the_clipboard_and_wipes_it() {
    if std::env::var_os("PB_TEST_CLIPBOARD").is_none() {
        eprintln!("PB_TEST_CLIPBOARD isn't set; skipping the clipboard test.");
        return;
    }
    let (mut app, dir, password) = sample();
    app.unlock(&password).unwrap();
    app.copy_typed("not-a-real-password-11").unwrap();
    let mut clipboard = arboard::Clipboard::new().unwrap();
    assert_eq!(clipboard.get_text().unwrap(), "not-a-real-password-11");
    // Copied, it's no longer kept: nothing for a phone's copying to take,
    // and nothing in the generator's history.
    assert!(app.take_typed().is_err());
    assert!(app.generator_history().unwrap().is_empty());
    let _ = clipboard.clear();
    let _ = std::fs::remove_dir_all(dir);
}
