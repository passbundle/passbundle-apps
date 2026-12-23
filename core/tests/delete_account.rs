//! Deleting the account from the apps (app/delete_account.rs; the meta
//! repo's DESIGN.md, "Deleting an account (R6, decided)", "In our apps"),
//! on the vectors' sample vault kept on this device and against a stand-in
//! for the server (tests/support/stand_in.rs): a wrong master password, or a
//! vault that isn't open, is said on the device and nothing is sent; the
//! right one goes as the server's hash, after what waits for the
//! organizations' event logs; the server's refusal for an organization's
//! only owner names the ones the person owns, and its refusal of a master
//! password changed elsewhere says so; an account without a master password
//! goes to the web vault; offline, nothing changes. With two accounts side
//! by side, the one deleted is signed out and gone from this device, with
//! its refresh token and the email the sign-in screen would fill in, and
//! the other stays as it was. (tests/local_walk.rs has the bridge refusing a
//! local vault, and tests/server.rs the same against a real server.)

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use passbundle_core::accounts::Accounts;
use passbundle_core::activity::Action;
use passbundle_core::app::NotDeleted;
use passbundle_core::error::Error;
use passbundle_core::secrets::{MemorySecretStore, SecretStore};
use passbundle_core::store::{Settings, Store};
use serde_json::{json, Value};

#[path = "support/stand_in.rs"]
mod stand_in;
use stand_in::{core_vectors, sent, stand_in, stand_in_answering, Asked, Sample, OFFICE_WIFI};

const DELETE: &str = "DELETE /api/accounts";

/// The sample account's master password's hash, as the server keeps it.
fn login_hash() -> Value {
    core_vectors()["account"]["pbkdf2"]["loginHash"].clone()
}

/// What the stand-in was asked, but for refreshing the session.
fn asked(log: &Asked) -> Vec<String> {
    log.lock()
        .unwrap()
        .iter()
        .map(|(asked, _)| asked.clone())
        .filter(|asked| !asked.starts_with("POST /identity/"))
        .collect()
}

#[test]
fn a_wrong_master_password_or_a_locked_vault_is_said_on_the_device_and_nothing_is_sent() {
    let (url, log) = stand_in(vec![]);
    let sample = Sample::new(&url, &[], |_| {});
    let mut app = sample.unlocked();
    assert_eq!(
        app.delete_account("not the master password"),
        Err(NotDeleted::Error(Error::WrongPassword))
    );
    assert!(app.vault().is_some());

    app.lock();
    let locked = app.delete_account(&sample.password).unwrap_err();
    assert_eq!(locked.to_string(), "Unlock PassBundle first.");
    assert!(log.lock().unwrap().is_empty());
}

#[test]
fn the_right_one_goes_as_the_servers_hash_after_what_waits_for_the_event_logs() {
    let (url, log) = stand_in(vec![]);
    let sample = Sample::new(&url, &[], |sync| {
        sync["profile"]["organizations"][0]["useEvents"] = true.into();
    });
    let mut app = sample.unlocked();
    assert!(app.note(OFFICE_WIFI, Action::Viewed));

    app.delete_account(&sample.password).unwrap();
    assert_eq!(asked(&log), ["POST /events/collect", DELETE]);
    assert_eq!(
        sent(&log, DELETE),
        [json!({ "masterPasswordHash": login_hash() })]
    );
}

#[test]
fn an_organizations_only_owner_is_told_which_they_own_and_nothing_changes() {
    let (url, log) = stand_in(vec![("/api/accounts", "Can't delete last owner")]);
    let sample = Sample::new(&url, &[], |_| {});
    let mut app = sample.unlocked();

    let refused = app.delete_account(&sample.password).unwrap_err();
    assert_eq!(
        refused,
        NotDeleted::OnlyOwner {
            owns: vec!["Contoso".into()],
            web_vault: url.clone(),
        }
    );
    assert_eq!(
        refused.to_string(),
        format!(
            "Your account wasn't deleted, because you're the only owner of Contoso. In the web vault at {url}, make someone else an owner there, or delete Contoso, then try again."
        )
    );
    assert_eq!(sent(&log, DELETE).len(), 1);
    // Still here, open, and signed in: it syncs.
    assert!(app.vault().is_some());
    app.sync().unwrap();

    // Owning none, as the last sync has it: said without names.
    let sample = Sample::new(&url, &[], |sync| {
        sync["profile"]["organizations"][0]["type"] = 2.into();
    });
    let refused = sample
        .unlocked()
        .delete_account(&sample.password)
        .unwrap_err();
    assert!(
        matches!(&refused, NotDeleted::OnlyOwner { owns, .. } if owns.is_empty()),
        "{refused:?}"
    );
}

#[test]
fn a_master_password_the_server_doesnt_take_was_changed_elsewhere() {
    let (url, _) = stand_in(vec![("/api/accounts", "Invalid password")]);
    let sample = Sample::new(&url, &[], |_| {});
    let refused = sample
        .unlocked()
        .delete_account(&sample.password)
        .unwrap_err();
    assert_eq!(refused, NotDeleted::ChangedElsewhere);
    assert_eq!(
        refused.to_string(),
        "Your server didn't take that master password. If you changed it on another device, sync, then try again with the new one."
    );
}

#[test]
fn an_account_without_a_master_password_goes_to_the_web_vault_and_nothing_is_sent() {
    let (url, log) = stand_in(vec![]);
    let sample = Sample::new(&url, &[], |sync| {
        sync["userDecryption"] = json!({ "masterPasswordUnlock": null, "userKeyId": null });
    });
    let mut app = sample.unlocked();
    let refused = app.delete_account(&sample.password).unwrap_err();
    assert_eq!(
        refused,
        NotDeleted::NoMasterPassword {
            web_vault: url.clone()
        }
    );
    assert!(
        refused
            .to_string()
            .contains(&format!("Open the web vault at {url}/#/recover-delete,")),
        "{refused}"
    );
    assert!(log.lock().unwrap().is_empty());
}

#[test]
fn offline_nothing_changes() {
    // A server that isn't there: nothing answers on this port.
    let gone = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", gone.local_addr().unwrap());
    drop(gone);
    let sample = Sample::new(&url, &[], |_| {});
    let mut app = sample.unlocked();
    let NotDeleted::Error(e) = app.delete_account(&sample.password).unwrap_err() else {
        panic!("offline is the core's own error");
    };
    assert!(e.offline(), "{e}");
    assert!(app.vault().is_some());
    assert!(sample.path("sync.json").exists());
}

/// An account kept on this device in its own folder (accounts.rs), the
/// vectors' sample vault, signed in to `server` with a refresh token kept.
fn account_folder(dir: &Path, id: &str, server: &str, secrets: &Arc<dyn SecretStore>) {
    let v = core_vectors();
    let pre = &v["account"]["pbkdf2"]["prelogin"];
    let email = v["account"]["salt"].as_str().unwrap();
    let store = Store::new(dir.join("accounts").join(id));
    store
        .save_settings(&Settings {
            server: server.into(),
            email: email.into(),
            kdf: 0,
            kdf_iterations: pre["kdfIterations"].as_u64().unwrap() as u32,
            kdf_memory: None,
            kdf_parallelism: None,
            device_identifier: "d".into(),
        })
        .unwrap();
    store.save_sync(&v["sync"].to_string()).unwrap();
    assert!(secrets.keep(server, email, "kept-refresh-token"));
}

fn folder() -> PathBuf {
    std::env::temp_dir().join(format!(
        "pb-core-delete-account-{}",
        uuid::Uuid::new_v4().simple()
    ))
}

#[test]
fn deleted_its_gone_from_this_device_and_the_other_account_stays() {
    // The work account's server keeps it once, as for an only owner.
    let keeps = Arc::new(AtomicBool::new(true));
    let keeping = keeps.clone();
    let (work_url, work_log) = stand_in_answering(vec![], &[], move |method, path| {
        (method == "DELETE" && path == "/api/accounts" && keeping.load(Ordering::SeqCst))
            .then(|| (400, json!({ "message": "Can't delete last owner" })))
    });
    let (other_url, other_log) = stand_in(vec![]);
    let dir = folder();
    let secrets: Arc<dyn SecretStore> = Arc::new(MemorySecretStore::default());
    let (work, other) = ("a".repeat(32), "b".repeat(32));
    account_folder(&dir, &work, &work_url, &secrets);
    account_folder(&dir, &other, &other_url, &secrets);
    let v = core_vectors();
    let (email, password) = (
        v["account"]["salt"].as_str().unwrap(),
        v["account"]["password"].as_str().unwrap(),
    );
    let mut accounts = Accounts::open(&dir, secrets.clone());
    for id in [&work, &other] {
        accounts.app(id).unwrap().unlock(password).unwrap();
    }
    // The accounts here, by id, in any order.
    let here = |accounts: &Accounts| -> Vec<String> {
        let mut ids: Vec<String> = accounts.summaries().into_iter().map(|s| s.id).collect();
        ids.sort();
        ids
    };

    // Kept by the server, or a wrong master password: nothing changes here.
    assert!(matches!(
        accounts.delete_account(&work, password),
        Err(NotDeleted::OnlyOwner { .. })
    ));
    assert_eq!(
        accounts.delete_account(&work, "not the master password"),
        Err(NotDeleted::Error(Error::WrongPassword))
    );
    assert_eq!(here(&accounts), [work.as_str(), other.as_str()]);
    assert!(dir.join("accounts").join(&work).exists());
    assert!(secrets.get(&work_url, email).is_some());
    assert!(accounts.app(&work).unwrap().vault().is_some());

    keeps.store(false, Ordering::SeqCst);
    accounts.delete_account(&work, password).unwrap();
    assert_eq!(sent(&work_log, DELETE).len(), 2);
    assert!(sent(&other_log, DELETE).is_empty());
    // Gone from this device: its folder, its refresh token, and the email
    // the sign-in screen would have filled in.
    assert_eq!(here(&accounts), [other.as_str()]);
    assert!(!dir.join("accounts").join(&work).exists());
    assert!(secrets.get(&work_url, email).is_none());
    assert_eq!(accounts.last(), None);
    // The other is as it was: open, with its refresh token.
    assert!(accounts.app(&other).unwrap().vault().is_some());
    assert!(secrets.get(&other_url, email).is_some());
    // An account that isn't here: signed out, and nothing sent.
    assert_eq!(
        accounts.delete_account(&work, password),
        Err(NotDeleted::Error(Error::SignedOut))
    );
    assert_eq!(sent(&work_log, DELETE).len(), 2);

    // Opened again, the device has the other only, and no email to fill in.
    drop(accounts);
    let accounts = Accounts::open(&dir, secrets.clone());
    assert_eq!(here(&accounts), [other.as_str()]);
    assert_eq!(accounts.last(), None);
    let _ = std::fs::remove_dir_all(dir);
}
