//! What organizations shared leaves this device when the server ends the
//! session, or takes the person's access away (DESIGN.md in the meta repo,
//! "When access goes"; access.rs), against personal_tests.rs's
//! stand-in for the server.

use super::personal_tests::{sample, server, vectors, StateOfServer, SERVER};
use super::*;
use crate::accounts::Accounts;
use crate::expiration::{Schedule, Shown, ShownReminders};
use crate::secrets::MemorySecretStore;
use serde_json::{json, Value};
use std::path::Path;
use std::sync::Arc;

/// The sample's one item of Contoso's, and one of the person's own.
const SHARED: &str = "4e5f6071-8293-4a41-bcd2-e3f405162738";
const OWN: &str = "3d4e5f60-7182-4930-abc1-d2e3f4051627";
const FOLDER: &str = "2c3d4e5f-6071-4829-9ab0-c1d2e3f40516";
const MARK: &str = "session-ended";
const NOTICE: &str = "access-lost.json";
const SIGNED_OUT: &str = "signed-out-by-server";

fn over() -> (u16, String) {
    (400, json!({ "error": "invalid_grant" }).to_string())
}

/// The next call has to ask for a new access token first, which is answered
/// `says`.
fn refused_with(app: &mut App, state: &StateOfServer, says: (u16, String)) {
    app.session.as_mut().unwrap().expires_at = 0;
    state.lock().unwrap().refresh_says = Some(says);
}

/// Everything PassBundle keeps in its folder, as one text.
fn on_disk(dir: &Path) -> String {
    let mut all = String::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            all.push_str(&on_disk(&path));
        } else {
            all.push_str(&String::from_utf8_lossy(&std::fs::read(&path).unwrap()));
        }
    }
    all
}

fn folder(app: &App) -> std::path::PathBuf {
    app.store.dir().unwrap().to_owned()
}

/// Everything of Contoso's a kept copy could hold: the item and its contents,
/// the shared folder, and the organization's key.
fn of_contoso(sync: &Value) -> Vec<String> {
    let item = sync["ciphers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == SHARED)
        .unwrap();
    let mut all = vec![
        SHARED.to_owned(),
        FOLDER.to_owned(),
        sync["profile"]["organizations"][0]["key"]
            .as_str()
            .unwrap()
            .to_owned(),
        sync["collections"][0]["name"].as_str().unwrap().to_owned(),
    ];
    let mut inside = vec![item];
    while let Some(value) = inside.pop() {
        match value {
            Value::String(text) if text.starts_with("2.") => all.push(text.clone()),
            Value::Object(fields) => inside.extend(fields.values()),
            Value::Array(values) => inside.extend(values),
            _ => {}
        }
    }
    assert!(all.len() > 6, "the item's own encrypted values too");
    all
}

fn assert_shared_gone(app: &App, sync: &Value) {
    // The notice has ids and Contoso's name until the person closes it, and
    // nothing an item held.
    let notice = std::fs::read_to_string(folder(app).join(NOTICE)).unwrap_or_default();
    let kept = on_disk(&folder(app)).replace(&notice, "");
    for secret in of_contoso(sync) {
        assert!(!kept.contains(&secret), "still on disk: {secret}");
        let an_id = secret == SHARED || secret == FOLDER;
        assert!(
            an_id || !notice.contains(&secret),
            "in the notice: {secret}"
        );
    }
    if let Some(vault) = app.vault() {
        assert!(vault.item(SHARED).is_none());
        assert!(vault.item(OWN).is_some());
        // Their names stay, for their rules; no key of theirs does.
        assert!(vault.collections.is_empty() && !vault.in_an_organization());
    }
}

fn assert_all_here(app: &App) {
    let vault = app.vault().unwrap();
    assert!(vault.item(SHARED).is_some() && vault.item(OWN).is_some());
    assert_eq!(vault.collections.len(), 1);
    assert!(app.store.sync().unwrap().contains(SHARED));
}

#[test]
fn an_outage_never_empties_the_app() {
    let page = "<html><body>Sign in to the hotel's Wi-Fi</body></html>";
    let grant = json!({ "error": "invalid_grant" }).to_string();
    for says in [
        // No answer: offline, a timeout, or a certificate that isn't right.
        (0, String::new()),
        // The server, or what's in front of it, in trouble, whatever it says.
        (500, String::new()),
        (502, page.to_owned()),
        (
            503,
            json!({ "message": "The server can't do this just now" }).to_string(),
        ),
        (503, grant.clone()),
        (504, String::new()),
        // Too many tries.
        (429, json!({ "error": "too_many_requests" }).to_string()),
        (429, grant.clone()),
        // A captive portal's page, whatever its status.
        (200, page.to_owned()),
        (400, page.to_owned()),
        (401, page.to_owned()),
        (403, page.to_owned()),
        (404, page.to_owned()),
        (511, page.to_owned()),
        // A proxy's or another server's own words.
        (401, grant.clone()),
        (403, grant),
        (400, "{}".to_owned()),
        (400, json!({ "error": "invalid_client" }).to_string()),
        (400, json!({ "error": "invalid_request" }).to_string()),
        (400, json!({ "message": "Bad request" }).to_string()),
        (200, "{}".to_owned()),
    ] {
        sample(|app, password, state| {
            let before = on_disk(&folder(app));
            refused_with(app, &state, says.clone());
            let error = app.sync().unwrap_err();
            assert!(!error.signed_out(), "{says:?}: {error}");
            assert!(!app.settle_session(), "{says:?}");
            assert_all_here(app);
            assert!(!app.shared_gone(), "{says:?}");
            assert!(on_disk(&folder(app)) == before, "{says:?}: the kept copy");
            assert!(!app.signed_out_by_server(), "{says:?}");
            assert!(!folder(app).join(SIGNED_OUT).exists(), "{says:?}");
            // Offline it still opens, with the same session.
            app.lock();
            app.unlock(password).unwrap();
            assert_all_here(app);
            state.lock().unwrap().refresh_says = None;
            app.sync().unwrap();
            assert_all_here(app);
        });
    }
}

#[test]
fn a_refused_call_with_a_session_that_goes_on_takes_nothing() {
    // A proxy in the way answers the API with its own 401: the server gives
    // a new access token, so the session isn't over.
    sample(|app, _, state| {
        state.lock().unwrap().sync_says = Some((401, "{}".into()));
        app.sync().unwrap();
        assert_all_here(app);
    });
}

#[test]
fn the_servers_no_takes_what_was_shared_and_leaves_the_persons_own() {
    sample(|app, password, state| {
        let sync = state.lock().unwrap().sync.clone();
        app.keep_icon(app.icon_session, "intranet.contoso.example", Some(vec![1]));
        app.history = Some(History {
            id: SHARED.into(),
            hide_passwords: false,
            versions: vec![],
        });
        app.reprompted = Some(SHARED.into());
        let shown = |id: &str| {
            let date = "2027-01-01".to_owned();
            let level = "today".to_owned();
            (id.to_owned(), Shown { date, level })
        };
        let due = ShownReminders::from([shown(SHARED), shown(OWN)]);
        app.store.save_shown_reminders(&due).unwrap();
        let schedule = Schedule::from([
            ("2027-01-01".to_owned(), due.clone()),
            (
                "2027-01-02".to_owned(),
                ShownReminders::from([shown(SHARED)]),
            ),
        ]);
        app.store.save_reminder_schedule(&schedule).unwrap();
        let synced = std::fs::metadata(folder(app).join("sync.json")).unwrap();
        let (icons, grant) = (app.icon_session, app.grant);

        refused_with(app, &state, over());
        assert_eq!(app.sync(), Err(Error::SignedOut));
        assert!(app.shared_gone());
        assert_shared_gone(app, &sync);
        // What was made from it, too.
        assert!(app.history.is_none() && app.reprompted.is_none());
        assert!(app.icon_session > icons && app.grant > grant);
        assert_eq!(app.kept_icon("intranet.contoso.example"), None);
        assert_eq!(
            app.store.shown_reminders(),
            ShownReminders::from([shown(OWN)])
        );
        assert_eq!(app.store.reminder_schedule().len(), 1);
        assert!(!folder(app).join(MARK).exists());
        // The copy says how old it is, as before.
        let kept = std::fs::metadata(folder(app).join("sync.json")).unwrap();
        assert_eq!(kept.modified().unwrap(), synced.modified().unwrap());
        // There's no session left to try again with.
        assert!(app.session.is_none());
        let email = app.settings.as_ref().unwrap().email.clone();
        assert!(app.secrets.get(SERVER, &email).is_none());

        // The person's own still open offline.
        app.lock();
        app.unlock(password).unwrap();
        assert_shared_gone(app, &sync);
        assert_eq!(app.sync(), Err(Error::SignedOut));
        assert!(app.shared_gone());

        // Signing in again brings the rest back, and says nothing of it.
        state.lock().unwrap().refresh_says = None;
        assert_eq!(app.sign_in(SERVER, &email, password).unwrap(), Step::Done);
        assert_all_here(app);
        assert!(!app.shared_gone());
        assert_eq!(app.access_lost(), (vec![], None));
    });
}

#[test]
fn a_locked_app_hears_it_too() {
    sample(|app, password, state| {
        let sync = state.lock().unwrap().sync.clone();
        app.lock();
        state.lock().unwrap().refresh_says = Some(over());
        // As a phone's push finds out, with the vault closed.
        assert!(app.push_call().is_err());
        assert!(app.settle_session());
        assert_shared_gone(app, &sync);
        app.unlock(password).unwrap();
        assert_shared_gone(app, &sync);
    });
}

#[test]
fn a_session_from_before_the_last_sign_in_takes_nothing() {
    sample(|app, password, state| {
        refused_with(app, &state, over());
        // A call of the old session's, answered after the person signed in
        // again.
        let old = app.server.clone().unwrap();
        let session = app.session.as_mut().unwrap();
        let older = zeroize::Zeroizing::new("an older one".to_owned());
        let now = std::mem::replace(&mut session.refresh_token, older);
        assert_eq!(old.refresh(session), Err(Error::SignedOut));
        session.refresh_token = now;
        assert!(!app.settle_session());
        assert_all_here(app);
        app.lock();
        app.unlock(password).unwrap();
        assert_all_here(app);
    });
}

#[test]
fn stopped_halfway_it_finishes_at_the_next_start() {
    server(|state, dir| {
        let v = vectors();
        let password = v["account"]["password"].as_str().unwrap();
        let email = v["account"]["salt"].as_str().unwrap();
        let sync = state.lock().unwrap().sync.clone();
        let store = Store::new(&dir.0);
        let secrets = || Box::new(MemorySecretStore::default());
        let mut app = App::open(store.clone(), secrets());
        app.sign_in(SERVER, email, password).unwrap();
        // The kept sync can't be rewritten (as if PassBundle was stopped
        // right after marking it): nothing reads what was shared in it.
        let in_the_way = dir.0.join("sync.json.partial");
        std::fs::create_dir(&in_the_way).unwrap();
        refused_with(&mut app, &state, over());
        assert_eq!(app.sync(), Err(Error::SignedOut));
        assert!(app.shared_gone());
        assert!(app.vault().unwrap().item(SHARED).is_none());
        assert!(dir.0.join(MARK).is_file());
        assert!(on_disk(&dir.0).contains(SHARED), "not rewritten yet");
        assert!(!store.sync().unwrap().contains(SHARED));
        drop(app);
        std::fs::remove_dir(&in_the_way).unwrap();

        // The next start does the rest, before anything is unlocked.
        let mut app = App::open(store.clone(), secrets());
        app.finish_ended_session();
        assert!(!dir.0.join(MARK).exists());
        assert_shared_gone(&app, &sync);
        app.unlock(password).unwrap();
        assert_shared_gone(&app, &sync);
    });
}

#[test]
fn a_new_sync_reads_whole_whatever_the_last_session_left() {
    let dir = super::personal_tests::Folder::new();
    let store = Store::new(&dir.0);
    let sync = vectors()["sync"].to_string();
    store.save_sync(&sync).unwrap();
    // Marked, and never rewritten: a disk that took nothing until now.
    store.write(MARK, "").unwrap();
    assert!(!store.sync().unwrap().contains(SHARED));
    store.save_sync(&sync).unwrap();
    assert_eq!(store.sync().as_deref(), Some(sync.as_str()));
    store.finish_ended_session().unwrap();
    assert_eq!(store.sync().as_deref(), Some(sync.as_str()));
}

#[test]
fn every_account_finishes_it_as_the_app_opens_and_a_reader_beside_it_changes_nothing() {
    let dir = super::personal_tests::Folder::new();
    let id = "8d1f0a526f0b4b8e9c551f2e3d4c5b6a";
    let store = Store::new(dir.0.join("accounts").join(id));
    let sync = vectors()["sync"].clone();
    store.save_sync(&sync.to_string()).unwrap();
    store
        .save_settings(&Settings {
            server: SERVER.into(),
            email: "ana@example.test".into(),
            kdf: 0,
            kdf_iterations: 600_000,
            kdf_memory: None,
            kdf_parallelism: None,
            device_identifier: "d".into(),
        })
        .unwrap();
    std::fs::write(
        dir.0.join("accounts.json"),
        json!({ "accounts": [{ "id": id }], "last": id }).to_string(),
    )
    .unwrap();
    store.write(MARK, "").unwrap();
    let marked = on_disk(&dir.0);
    let beside = Accounts::open_beside(&dir.0, Arc::new(MemorySecretStore::default()));
    drop(beside);
    assert!(on_disk(&dir.0) == marked);
    drop(Accounts::open(
        &dir.0,
        Arc::new(MemorySecretStore::default()),
    ));
    let kept = on_disk(&dir.0);
    for secret in of_contoso(&sync) {
        assert!(!kept.contains(&secret), "still on disk: {secret}");
    }
    assert!(kept.contains(OWN));
}

#[test]
fn a_disk_that_takes_nothing_tries_again_at_the_next_sync() {
    sample(|app, _, state| {
        let sync = state.lock().unwrap().sync.clone();
        let in_the_way = folder(app).join(format!("{MARK}.partial"));
        std::fs::create_dir(&in_the_way).unwrap();
        refused_with(app, &state, over());
        assert_eq!(app.sync(), Err(Error::SignedOut));
        // Out of reach on the screens at least, and the session's token is
        // kept, so the server's no is heard again.
        assert!(app.vault().unwrap().item(SHARED).is_none());
        let email = app.settings.as_ref().unwrap().email.clone();
        assert!(app.secrets.get(SERVER, &email).is_some());
        std::fs::remove_dir(&in_the_way).unwrap();
        app.lock();
        let password = vectors()["account"]["password"].clone();
        app.unlock(password.as_str().unwrap()).unwrap();
        assert_eq!(app.sync(), Err(Error::SignedOut));
        assert_shared_gone(app, &sync);
    });
}

#[test]
fn an_account_in_no_organization_keeps_everything() {
    server(|state, dir| {
        let v = vectors();
        {
            let sync = &mut state.lock().unwrap().sync;
            sync["profile"]["organizations"] = json!([]);
            sync["collections"] = json!([]);
            let items = sync["ciphers"].as_array_mut().unwrap();
            items.retain(|c| c["id"] != SHARED);
        }
        let secrets = Box::new(MemorySecretStore::default());
        let mut app = App::open(Store::new(&dir.0), secrets);
        let password = v["account"]["password"].as_str().unwrap();
        app.sign_in(SERVER, v["account"]["salt"].as_str().unwrap(), password)
            .unwrap();
        let path = folder(&app).join("sync.json");
        let before = (
            std::fs::read(&path).unwrap(),
            std::fs::metadata(&path).unwrap().modified().unwrap(),
        );
        let items = app.vault().unwrap().items.len();
        let grant = app.grant;
        refused_with(&mut app, &state, over());
        assert_eq!(app.sync(), Err(Error::SignedOut));
        let after = (
            std::fs::read(&path).unwrap(),
            std::fs::metadata(&path).unwrap().modified().unwrap(),
        );
        assert!(before == after, "the kept copy, untouched");
        assert!(!app.shared_gone() && app.grant == grant);
        assert_eq!(app.vault().unwrap().items.len(), items);
        // That the session is over is known all the same.
        assert!(app.signed_out_by_server());
        app.lock();
        app.unlock(password).unwrap();
        assert_eq!(app.vault().unwrap().items.len(), items);
    });
}

/// The server's next sync has the person out of Contoso.
fn removed(state: &StateOfServer, two_step: bool) {
    let sync = &mut state.lock().unwrap().sync;
    sync["profile"]["organizations"] = json!([]);
    sync["profile"]["twoFactorEnabled"] = two_step.into();
    sync["collections"] = json!([]);
    let items = sync["ciphers"].as_array_mut().unwrap();
    items.retain(|c| c["id"] != SHARED);
}

#[test]
fn removed_from_an_organization_its_items_go_at_the_next_sync_and_its_said_once() {
    sample(|app, password, state| {
        let sync = state.lock().unwrap().sync.clone();
        app.reprompted = Some(SHARED.into());
        assert_eq!(app.access_lost(), (vec![], None));
        removed(&state, true);
        // Offline meanwhile, everything's still there to read.
        state.lock().unwrap().sync_says = Some((0, String::new()));
        app.sync().unwrap_err();
        assert_all_here(app);

        app.sync().unwrap();
        assert_shared_gone(app, &sync);
        assert!(app.reprompted.is_none());
        let line = "You no longer have access to Contoso, so its items are gone from this device.";
        assert_eq!(app.access_lost(), (vec![line.to_owned()], None));
        // Until the person closes it: another sync, a lock, and a restart
        // don't say it twice, or lose it.
        app.sync().unwrap();
        app.lock();
        app.unlock(password).unwrap();
        let again = App::open(app.store.clone(), Box::new(MemorySecretStore::default()));
        assert_eq!(again.access_lost(), (vec![line.to_owned()], None));
        app.access_lost_said().unwrap();
        app.sync().unwrap();
        assert_eq!(app.access_lost(), (vec![], None));
        assert!(!folder(app).join(NOTICE).exists());
    });
}

#[test]
fn removed_for_having_no_two_step_login_it_says_how_to_come_back() {
    sample(|app, _, state| {
        removed(&state, false);
        app.sync().unwrap();
        let (_, two_step) = app.access_lost();
        assert_eq!(
            two_step.unwrap(),
            "Your account has no two-step login. If Contoso requires it now, set it up, then ask an owner or admin there to let you back in."
        );
    });
}

#[test]
fn a_shared_folder_taken_back_takes_its_items() {
    sample(|app, _, state| {
        let sync = state.lock().unwrap().sync.clone();
        {
            let sync = &mut state.lock().unwrap().sync;
            sync["profile"]["organizations"][0]["type"] = 2.into();
        }
        app.sync().unwrap();
        {
            let sync = &mut state.lock().unwrap().sync;
            sync["collections"] = json!([]);
            let items = sync["ciphers"].as_array_mut().unwrap();
            items.retain(|c| c["id"] != SHARED);
        }
        app.sync().unwrap();
        let vault = app.vault().unwrap();
        assert!(vault.item(SHARED).is_none() && vault.collections.is_empty());
        let kept = on_disk(&folder(app));
        assert!(!kept.contains(sync["collections"][0]["name"].as_str().unwrap()));
        let line = "You no longer have access to a shared folder in Contoso, so 1 item is gone from this device.";
        assert_eq!(app.access_lost(), (vec![line.to_owned()], None));
        app.sign_out();
        assert!(!folder(app).join(NOTICE).exists());
    });
}

#[test]
fn stopped_before_the_new_sync_was_kept_it_still_says_so_once() {
    sample(|app, password, state| {
        removed(&state, true);
        let in_the_way = folder(app).join("sync.json.partial");
        std::fs::create_dir(&in_the_way).unwrap();
        assert!(app.sync().is_err());
        std::fs::remove_dir(&in_the_way).unwrap();
        app.lock();
        app.unlock(password).unwrap();
        app.sync().unwrap();
        let line = "You no longer have access to Contoso, so its items are gone from this device.";
        assert_eq!(app.access_lost(), (vec![line.to_owned()], None));
    });
}

#[test]
fn an_organization_waiting_for_two_step_login_is_asked_about_only_while_one_waits() {
    sample(|app, _, state| {
        app.sync().unwrap();
        state.lock().unwrap().sent.clear();
        assert!(app.two_step_needed().is_empty());
        assert!(state.lock().unwrap().sent.is_empty());
        state.lock().unwrap().sync["profile"]["organizationsNew"] =
            json!([{ "id": "o1", "name": "Contoso", "key": null, "status": 1 }]);
        app.sync().unwrap();
        assert_eq!(app.two_step_needed(), ["Contoso"]);
        // Anything that goes wrong is no line.
        state.lock().unwrap().refusal = Some((503, json!({})));
        assert!(app.two_step_needed().is_empty());
    });
}

/// The lock screen's sentence for a master password that doesn't open the
/// vault kept here goes by this (ffi.rs, `pb_unlock`): known from the
/// server's no on, while it's locked and after a restart too, and until the
/// person signed in again or out.
#[test]
fn that_the_server_ended_the_session_is_known_until_the_next_sign_in_or_out() {
    server(|state, dir| {
        let v = vectors();
        let password = v["account"]["password"].as_str().unwrap();
        let email = v["account"]["salt"].as_str().unwrap();
        let store = Store::new(&dir.0);
        let secrets = || Box::new(MemorySecretStore::default());
        let mut app = App::open(store.clone(), secrets());
        app.sign_in(SERVER, email, password).unwrap();
        assert!(!app.signed_out_by_server());
        // Heard while it's locked, as by the app's look every minute.
        app.lock();
        state.lock().unwrap().refresh_says = Some(over());
        assert!(app.push_call().is_err());
        assert!(app.settle_session());
        assert!(app.signed_out_by_server());
        assert_eq!(std::fs::read(dir.0.join(SIGNED_OUT)).unwrap(), b"");
        drop(app);

        // After a restart, and with the vault open and locked again: only a
        // sign-in ends it. What opens the vault here is what did before.
        let mut app = App::open(store.clone(), secrets());
        assert!(app.signed_out_by_server());
        let changed = "Seven mallards fly west past 25 yellow boats!";
        assert_eq!(app.unlock(changed), Err(Error::WrongPassword));
        app.unlock(password).unwrap();
        assert_eq!(app.sync(), Err(Error::SignedOut));
        app.lock();
        assert!(app.signed_out_by_server());
        state.lock().unwrap().refresh_says = None;
        app.sign_in(SERVER, email, password).unwrap();
        assert!(!app.signed_out_by_server());
        assert!(!dir.0.join(SIGNED_OUT).exists());

        // Signing out leaves nothing of it.
        refused_with(&mut app, &state, over());
        assert_eq!(app.sync(), Err(Error::SignedOut));
        assert!(app.signed_out_by_server());
        app.sign_out();
        assert!(!dir.0.join(SIGNED_OUT).exists());
        assert!(!app.signed_out_by_server());
    });
}

/// One left behind by accident picks a sentence, and nothing else: the
/// right master password opens the vault, everything shared is still in it,
/// and the next sync takes the file away.
#[test]
fn a_leftover_note_that_the_session_ended_never_keeps_the_right_password_out() {
    sample(|app, password, _| {
        app.lock();
        app.store.write(SIGNED_OUT, "").unwrap();
        assert!(app.signed_out_by_server());
        assert_eq!(
            app.unlock("not the master password"),
            Err(Error::WrongPassword)
        );
        app.unlock(password).unwrap();
        assert_all_here(app);
        app.sync().unwrap();
        assert_all_here(app);
        assert!(!app.signed_out_by_server());
        assert!(!folder(app).join(SIGNED_OUT).exists());
    });
}

/// Nothing is written for an account whose vault isn't kept here: its
/// folder isn't made again.
#[test]
fn no_vault_kept_here_no_note() {
    let dir = super::personal_tests::Folder::new();
    let store = Store::new(dir.0.join("accounts").join("gone"));
    store.end_session().unwrap();
    assert!(!store.signed_out_by_server());
    assert!(!dir.0.join("accounts").exists());
}
