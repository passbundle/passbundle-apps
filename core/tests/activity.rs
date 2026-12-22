//! What the apps tell an organization's event log (meta repo DESIGN.md,
//! "Activity from the apps"), against a stand-in for the server: what the
//! person does with an organization's item is noted, never with their own
//! items, kept on the device across a restart, and sent to the account's
//! own server as upstream's apps send it, at most 500 to a request, a batch
//! the server doesn't take kept for the next try. Two accounts side by side
//! each send only to their own server, and what iOS's AutoFill noted beside
//! the app is sent once. (core/src/activity.rs has which action makes which
//! type; tests/local_walk.rs has the bridge refusing a local vault.)

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use passbundle_core::accounts::Accounts;
use passbundle_core::activity::{Action, BATCH};
use passbundle_core::app::App;
use passbundle_core::crypto::SymmetricKey;
use passbundle_core::export;
use passbundle_core::secrets::{MemorySecretStore, SecretStore};
use passbundle_core::store::{Settings, Store};
use serde_json::{json, Value};

#[path = "support/stand_in.rs"]
mod stand_in;
use stand_in::{
    core_vectors, open, sent, stand_in, stand_in_answering, Asked, Sample, BACKUP, MAIL,
    OFFICE_WIFI, ORG,
};

const COLLECT: &str = "POST /events/collect";

/// The sample vault, its organization keeping events or not.
fn sample(server: &str, events: bool) -> Sample {
    Sample::new(server, &[], |sync| {
        sync["profile"]["organizations"][0]["useEvents"] = events.into();
    })
}

/// Each request to `/events/collect`, as the events' types and items.
fn collected(asked: &Asked) -> Vec<Vec<(u64, Value)>> {
    sent(asked, COLLECT)
        .iter()
        .map(|body| {
            body.as_array()
                .unwrap()
                .iter()
                .map(|e| (e["type"].as_u64().unwrap(), e["cipherId"].clone()))
                .collect()
        })
        .collect()
}

#[test]
fn what_the_person_does_with_an_organizations_login_is_noted_and_sent_as_upstreams_apps_send_it() {
    let (url, asked) = stand_in(vec![]);
    let sample = sample(&url, true);
    let mut app = sample.unlocked();
    assert_eq!(app.activity_seen_by(), ["Contoso"]);

    assert!(app.note(OFFICE_WIFI, Action::Viewed));
    assert!(app.note(OFFICE_WIFI, Action::Shown("password")));
    assert_eq!(
        app.value_to_copy(OFFICE_WIFI, "password").unwrap().as_str(),
        "not-a-real-password-2"
    );
    assert!(app.note(OFFICE_WIFI, Action::Filled));
    // Upstream has no event for copying a username.
    app.value_to_copy(OFFICE_WIFI, "username").unwrap();
    assert!(!app.note(OFFICE_WIFI, Action::Shown("notes")));
    assert_eq!(app.activity_waiting(), 4);

    // The person's own items: nothing, whatever they do.
    assert!(!app.note(MAIL, Action::Viewed));
    assert!(!app.note(MAIL, Action::Shown("password")));
    assert!(!app.note(MAIL, Action::Shown("field:1")));
    app.value_to_copy(MAIL, "password").unwrap();
    app.value_to_copy(MAIL, "field:1").unwrap();
    assert!(!app.note(MAIL, Action::Filled));
    // Nor an item that isn't there.
    assert!(!app.note("no-such-item", Action::Viewed));
    assert_eq!(app.activity_waiting(), 4);
    assert_eq!(sent(&asked, COLLECT), [] as [Value; 0], "nothing sent yet");

    assert_eq!(app.send_activity().unwrap(), 4);
    let bodies = sent(&asked, COLLECT);
    assert_eq!(bodies.len(), 1);
    let events = bodies[0].as_array().unwrap();
    let kinds: Vec<u64> = events.iter().map(|e| e["type"].as_u64().unwrap()).collect();
    assert_eq!(kinds, [1107, 1108, 1111, 1114]);
    for event in events {
        // Upstream's request, and nothing about what's in the item.
        let mut keys: Vec<&str> = event
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort();
        assert_eq!(keys, ["cipherId", "date", "organizationId", "type"]);
        assert_eq!(event["cipherId"], OFFICE_WIFI);
        assert_eq!(event["organizationId"], ORG);
        // As upstream's toISOString writes it: UTC, to the millisecond.
        let date = event["date"].as_str().unwrap();
        assert_eq!(
            (date.len(), &date[10..11], &date[19..20]),
            (24, "T", "."),
            "{date}"
        );
        assert!(date.ends_with('Z'), "{date}");
    }
    assert_eq!(app.activity_waiting(), 0, "what was taken is gone");
    assert_eq!(app.send_activity().unwrap(), 0);
    assert_eq!(sent(&asked, COLLECT).len(), 1, "nothing more to send");

    // Locked, nothing is noted.
    app.lock();
    assert_eq!(app.activity_seen_by(), [] as [String; 0]);
    assert!(!app.note(OFFICE_WIFI, Action::Viewed));
    assert_eq!(app.activity_waiting(), 0);
}

/// The sample's key named `name` in the vectors.
fn vectors_key(name: &str) -> SymmetricKey {
    use base64::Engine;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(core_vectors()["keys"][name].as_str().unwrap())
        .unwrap();
    SymmetricKey::from_bytes(&bytes).unwrap()
}

/// The sample's organization login, Office Wi-Fi, given Backup service's
/// passkey (for backup.example.test), encrypted with the organization's key.
fn office_wifi_with_a_passkey(sync: &mut Value) {
    let (item_key, organization_key) = (vectors_key("itemKey"), vectors_key("organizationKey"));
    let ciphers = sync["ciphers"].as_array_mut().unwrap();
    let theirs =
        ciphers.iter().find(|c| c["id"] == BACKUP).unwrap()["login"]["fido2Credentials"][0].clone();
    let mut passkey = serde_json::Map::new();
    for (field, value) in theirs.as_object().unwrap() {
        let moved = match value.as_str() {
            Some(sealed) if sealed.starts_with("2.") => json!(organization_key
                .encrypt_str(open(&item_key, value).as_str())
                .to_string()),
            _ => value.clone(),
        };
        passkey.insert(field.clone(), moved);
    }
    let wifi = ciphers.iter_mut().find(|c| c["id"] == OFFICE_WIFI).unwrap();
    wifi["login"]["fido2Credentials"] = json!([passkey]);
}

/// A passkey sign-in is a use of its login, as a fill is (meta DESIGN.md,
/// "When a login was last used"): with an organization's login, a fill in
/// its log where it keeps one; with the person's own, or a refused one,
/// nothing.
#[test]
fn a_passkey_sign_in_with_an_organizations_login_is_a_fill_in_its_log() {
    for events in [true, false] {
        let (url, asked) = stand_in(vec![]);
        let sample = Sample::new(&url, &[], |sync| {
            sync["profile"]["organizations"][0]["useEvents"] = events.into();
            office_wifi_with_a_passkey(sync);
        });
        let mut app = sample.unlocked();
        let hash = [7u8; 32];
        assert!(app
            .passkey_assert(OFFICE_WIFI, "another.example.test", &hash, true)
            .is_err());
        app.passkey_assert(BACKUP, "backup.example.test", &hash, true)
            .unwrap();
        assert_eq!(app.activity_waiting(), 0);
        app.passkey_assert(OFFICE_WIFI, "backup.example.test", &hash, true)
            .unwrap();
        if events {
            assert_eq!(app.activity_waiting(), 1);
            assert_eq!(app.send_activity().unwrap(), 1);
            assert_eq!(collected(&asked), [vec![(1114, json!(OFFICE_WIFI))]]);
        } else {
            assert_eq!(app.activity_waiting(), 0);
            assert_eq!(sent(&asked, COLLECT), [] as [Value; 0]);
        }
    }
}

#[test]
fn nothing_is_noted_where_the_organization_keeps_no_events() {
    let (url, asked) = stand_in(vec![]);
    let sample = sample(&url, false);
    let mut app = sample.unlocked();
    assert_eq!(app.activity_seen_by(), [] as [String; 0]);
    assert!(!app.note(OFFICE_WIFI, Action::Viewed));
    assert!(!app.note(OFFICE_WIFI, Action::Shown("password")));
    app.value_to_copy(OFFICE_WIFI, "password").unwrap();
    assert!(!app.note(OFFICE_WIFI, Action::Filled));
    assert_eq!(app.activity_waiting(), 0);
    // Nor an export.
    let path = sample.path("export.json");
    app.confirm_export(&sample.password).unwrap();
    app.export_to(export::Format::Json, &path, None).unwrap();
    assert_eq!(app.activity_waiting(), 0);
    assert_eq!(app.send_activity().unwrap(), 0);
    assert_eq!(sent(&asked, COLLECT), [] as [Value; 0]);
}

#[test]
fn an_export_says_so_with_no_item_or_organization_in_it() {
    let (url, asked) = stand_in(vec![]);
    let sample = sample(&url, true);
    let mut app = sample.unlocked();
    let path = sample.path("export.json");
    app.confirm_export(&sample.password).unwrap();
    app.export_to(export::Format::Json, &path, None).unwrap();
    assert_eq!(app.send_activity().unwrap(), 1);
    let bodies = sent(&asked, COLLECT);
    assert_eq!(bodies[0][0]["type"], 1007);
    assert_eq!(bodies[0][0]["cipherId"], Value::Null);
    assert_eq!(bodies[0][0]["organizationId"], Value::Null);
}

#[test]
fn what_waits_is_kept_across_a_restart_and_sent_from_the_next_unlock() {
    let (url, asked) = stand_in(vec![]);
    let sample = sample(&url, true);
    {
        let app = sample.unlocked();
        assert!(app.note(OFFICE_WIFI, Action::Viewed));
        assert!(app.note(OFFICE_WIFI, Action::Shown("password")));
        // The app stops before anything is sent.
    }
    assert!(sample.path("events.json").is_file());
    assert_eq!(sent(&asked, COLLECT), [] as [Value; 0]);

    let mut app = sample.unlocked();
    assert_eq!(app.activity_waiting(), 2);
    assert_eq!(app.send_activity().unwrap(), 2);
    assert_eq!(
        collected(&asked),
        [vec![(1107, json!(OFFICE_WIFI)), (1108, json!(OFFICE_WIFI))]]
    );
    assert!(
        !sample.path("events.json").exists(),
        "nothing waiting, no file"
    );
}

#[test]
fn a_long_backlog_goes_in_batches_of_500_oldest_first() {
    let (url, asked) = stand_in(vec![]);
    let sample = sample(&url, true);
    let mut app = sample.unlocked();
    for _ in 0..1_200 {
        assert!(app.note(OFFICE_WIFI, Action::Viewed));
    }
    assert_eq!(app.activity_waiting(), 1_200);
    assert_eq!(app.send_activity().unwrap(), 1_200);
    let sizes: Vec<usize> = collected(&asked).iter().map(Vec::len).collect();
    assert_eq!(sizes, [BATCH, BATCH, 200]);
    assert_eq!(app.activity_waiting(), 0);
}

#[test]
fn a_batch_the_server_doesnt_take_is_kept_with_everything_after_it_and_sent_next_time() {
    // The second request fails; every other is taken.
    let tries = Arc::new(AtomicUsize::new(0));
    let counted = tries.clone();
    let (url, asked) = stand_in_answering(vec![], &[], move |method, path| {
        if method == "POST" && path == "/events/collect" {
            let at = counted.fetch_add(1, Ordering::SeqCst);
            return Some(if at == 1 {
                (500, json!({ "message": "Not now." }))
            } else {
                (200, Value::Null)
            });
        }
        None
    });
    let sample = sample(&url, true);
    let mut app = sample.unlocked();
    for _ in 0..1_200 {
        app.note(OFFICE_WIFI, Action::Viewed);
    }
    assert!(app.note(OFFICE_WIFI, Action::Filled), "the newest");
    assert!(app.send_activity().is_err());
    // The first batch was taken; the second wasn't, and the third wasn't tried.
    assert_eq!(tries.load(Ordering::SeqCst), 2);
    assert_eq!(app.activity_waiting(), 701);

    assert_eq!(app.send_activity().unwrap(), 701);
    let batches = collected(&asked);
    let sizes: Vec<usize> = batches.iter().map(Vec::len).collect();
    assert_eq!(sizes, [BATCH, BATCH, BATCH, 201]);
    // The one refused went again, whole, and the newest came last.
    assert_eq!(batches[1], batches[2]);
    assert_eq!(batches[3].last().unwrap().0, 1114);
    assert_eq!(app.activity_waiting(), 0);
}

#[test]
fn offline_what_waits_stays_until_the_server_is_back() {
    // A server that isn't there: nothing answers on this port.
    let gone = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", gone.local_addr().unwrap());
    drop(gone);
    let sample = sample(&url, true);
    let mut app = sample.unlocked();
    assert!(app.note(OFFICE_WIFI, Action::Viewed));
    assert!(app.send_activity().is_err());
    assert_eq!(app.activity_waiting(), 1);
}

/// An account kept on this device in its own folder (accounts.rs), the
/// vectors' sample vault, signed in to `server` with a refresh token kept,
/// its organization keeping events.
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
    let mut sync = v["sync"].clone();
    for c in sync["ciphers"].as_array_mut().unwrap() {
        c["edit"] = true.into();
        c["viewPassword"] = true.into();
    }
    sync["collections"][0]["keykeeper"] = json!({
        "seePasswords": true, "create": true, "edit": true, "delete": true, "export": true,
        "share": true, "print": true, "viewHistory": true, "manage": false,
    });
    sync["profile"]["organizations"][0]["useEvents"] = true.into();
    store.save_sync(&sync.to_string()).unwrap();
    assert!(secrets.keep(server, email, "kept-refresh-token"));
}

fn folder() -> PathBuf {
    std::env::temp_dir().join(format!(
        "pb-core-activity-{}",
        uuid::Uuid::new_v4().simple()
    ))
}

fn unlocked<'a>(accounts: &'a mut Accounts, id: &str) -> &'a mut App {
    let password = core_vectors()["account"]["password"]
        .as_str()
        .unwrap()
        .to_owned();
    let app = accounts.app(id).unwrap();
    app.unlock(&password).unwrap();
    app
}

#[test]
fn two_accounts_events_go_only_to_their_own_server() {
    let (work_url, work_asked) = stand_in(vec![]);
    let (other_url, other_asked) = stand_in(vec![]);
    let dir = folder();
    let secrets: Arc<dyn SecretStore> = Arc::new(MemorySecretStore::default());
    let (work, other) = ("a".repeat(32), "b".repeat(32));
    account_folder(&dir, &work, &work_url, &secrets);
    account_folder(&dir, &other, &other_url, &secrets);
    let mut accounts = Accounts::open(&dir, secrets.clone());

    // The same organization's login, in each account: viewed in one, its
    // password copied in the other.
    assert!(unlocked(&mut accounts, &work).note(OFFICE_WIFI, Action::Viewed));
    unlocked(&mut accounts, &other)
        .value_to_copy(OFFICE_WIFI, "password")
        .unwrap();
    assert_eq!(accounts.app(&work).unwrap().activity_waiting(), 1);
    assert_eq!(accounts.app(&other).unwrap().activity_waiting(), 1);

    assert_eq!(accounts.app(&work).unwrap().send_activity().unwrap(), 1);
    assert_eq!(accounts.app(&other).unwrap().send_activity().unwrap(), 1);
    assert_eq!(collected(&work_asked), [vec![(1107, json!(OFFICE_WIFI))]]);
    assert_eq!(collected(&other_asked), [vec![(1111, json!(OFFICE_WIFI))]]);

    // Signing out of one sends what waits for it first, to its own server
    // only, and the other's stays.
    assert!(accounts
        .app(&work)
        .unwrap()
        .note(OFFICE_WIFI, Action::Filled));
    assert!(accounts
        .app(&other)
        .unwrap()
        .note(OFFICE_WIFI, Action::Shown("password")));
    accounts.sign_out(&work);
    assert_eq!(
        collected(&work_asked),
        [
            vec![(1107, json!(OFFICE_WIFI))],
            vec![(1114, json!(OFFICE_WIFI))]
        ]
    );
    assert_eq!(collected(&other_asked).len(), 1);
    assert!(!dir.join("accounts").join(&work).exists());
    assert_eq!(accounts.app(&other).unwrap().activity_waiting(), 1);
    assert_eq!(accounts.app(&other).unwrap().send_activity().unwrap(), 1);
    assert_eq!(
        collected(&other_asked),
        [
            vec![(1111, json!(OFFICE_WIFI))],
            vec![(1108, json!(OFFICE_WIFI))]
        ]
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn what_autofill_noted_beside_the_app_is_sent_by_the_app_once() {
    let (url, asked) = stand_in(vec![]);
    let dir = folder();
    let secrets: Arc<dyn SecretStore> = Arc::new(MemorySecretStore::default());
    let id = "c".repeat(32);
    account_folder(&dir, &id, &url, &secrets);
    let account = dir.join("accounts").join(&id);
    // The app's list of accounts, which the extension reads beside it.
    std::fs::write(
        dir.join("accounts.json"),
        json!({ "accounts": [{ "id": id }], "active": id }).to_string(),
    )
    .unwrap();

    // iOS's AutoFill, beside the app: it never writes the app's queue, and
    // never sends.
    {
        let mut beside = Accounts::open_beside(&dir, secrets.clone());
        let app = unlocked(&mut beside, &id);
        assert!(app.note(OFFICE_WIFI, Action::Filled));
        assert!(!app.note(MAIL, Action::Filled));
        assert_eq!(app.send_activity().unwrap(), 0);
    }
    assert!(!account.join("events.json").exists());
    assert_eq!(
        std::fs::read_dir(account.join("events-beside"))
            .unwrap()
            .count(),
        1
    );
    assert_eq!(sent(&asked, COLLECT), [] as [Value; 0]);

    // The app takes it in and sends it, once.
    let mut accounts = Accounts::open(&dir, secrets);
    let app = unlocked(&mut accounts, &id);
    assert_eq!(app.send_activity().unwrap(), 1);
    assert_eq!(collected(&asked), [vec![(1114, json!(OFFICE_WIFI))]]);
    assert_eq!(
        std::fs::read_dir(account.join("events-beside"))
            .unwrap()
            .count(),
        0
    );
    assert_eq!(app.send_activity().unwrap(), 0);
    assert_eq!(collected(&asked).len(), 1);
    let _ = std::fs::remove_dir_all(dir);
}
