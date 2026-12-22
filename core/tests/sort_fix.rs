//! Fixing a sort (src/sort_fix.rs; the meta repo's DESIGN.md, "Work and
//! personal", "Fixing a sort"), with a work account and a personal one
//! signed in side by side, each to a stand-in for its own server: a login
//! an import sorted into the person's own folder in Work moves to the
//! personal account (its copy saved there first, marked with the import's
//! date, then the work server takes it out, which logs it), and one sorted
//! into Personal moves into the own folder in Work, and the personal one to
//! the person's trash. The copy has everything the login has. A refusal from
//! the work server deletes the copy again; no answer keeps it unless a sync
//! says the login is still there. Nothing is offered after 7 days, without
//! the date, with the other account locked, or from a shared folder that
//! isn't the person's own, and one that can't move whole, or that the
//! organization doesn't let them see or share, says why instead.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use passbundle_core::accounts::Accounts;
use passbundle_core::error::Error;
use passbundle_core::secrets::{MemorySecretStore, SecretStore};
use passbundle_core::sort_fix::{seconds_of, WINDOW_SECS};
use passbundle_core::store::{Settings, Store};
use serde_json::{json, Value};

#[path = "support/stand_in.rs"]
mod stand_in;
use passbundle_core::crypto::{EncString, SymmetricKey};
use stand_in::{core_vectors, sent, user_key, StandIn, BACKUP, IT, MAIL, OFFICE_WIFI, ORG};

const WORK_ID: &str = "0000000000000000000000000000000a";
const HOME_ID: &str = "0000000000000000000000000000000b";

/// Seconds since 1970 as the server writes a time.
fn iso(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rest = secs % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.000000Z",
        rest / 3_600,
        rest % 3_600 / 60,
        rest % 60
    )
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// The work account's sync: the sample, the person a member of Contoso
/// (not its owner) with its "Remove individual vault" on, IT their own
/// folder there, and Office Wi-Fi in it sorted by an import at `sorted`.
fn work_sync(sync: &mut Value, sorted: &str) {
    sync["profile"]["organizations"][0]["type"] = 2.into();
    sync["policies"] = json!([{ "organizationId": ORG, "type": 5, "enabled": true }]);
    sync["collections"][0]["type"] = 1.into();
    sync["collections"][0]["defaultUserCollectionEmail"] = Value::Null;
    sync["collections"][0]["keykeeper"] = json!({
        "seePasswords": true, "create": true, "edit": true, "delete": true, "export": true,
        "share": true, "print": true, "viewHistory": true, "manage": false,
    });
    for c in sync["ciphers"].as_array_mut().unwrap() {
        c["edit"] = true.into();
        c["viewPassword"] = true.into();
        c["permissions"] = json!({ "delete": true, "restore": true });
        if c["id"] == OFFICE_WIFI {
            c["keykeeperSortedAt"] = sorted.into();
        }
    }
}

/// The personal account's sync: the sample with no policy, and Example
/// Mail, without its attachments, sorted by an import at `sorted`.
fn home_sync(sync: &mut Value, sorted: &str) {
    sync["policies"] = json!([]);
    for c in sync["ciphers"].as_array_mut().unwrap() {
        c["edit"] = true.into();
        c["viewPassword"] = true.into();
        if c["id"] == MAIL {
            c["keykeeperSortedAt"] = sorted.into();
            c["attachments"] = Value::Null;
        }
    }
}

/// Both accounts on this device, each kept as its server keeps it, with a
/// refresh token, unlocked.
struct Both {
    dir: std::path::PathBuf,
    accounts: Accounts,
    work: StandIn,
    home: StandIn,
}

impl Drop for Both {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn both(sorted: &str, refuse_work: Vec<(&'static str, &'static str)>) -> Both {
    both_with(sorted, StandIn::start(refuse_work, &[]), |_| {}, |_| {})
}

/// `both`, with the work account's stand-in, and each account's sync
/// changed once it's set up.
fn both_with(
    sorted: &str,
    work: StandIn,
    edit_work: impl FnOnce(&mut Value),
    edit_home: impl FnOnce(&mut Value),
) -> Both {
    let v = core_vectors();
    let pre = &v["account"]["pbkdf2"]["prelogin"];
    let email = v["account"]["salt"].as_str().unwrap().to_owned();
    let password = v["account"]["password"].as_str().unwrap().to_owned();
    let home = StandIn::start(vec![], &[]);
    work_sync(&mut work.sync.lock().unwrap(), sorted);
    edit_work(&mut work.sync.lock().unwrap());
    home_sync(&mut home.sync.lock().unwrap(), sorted);
    edit_home(&mut home.sync.lock().unwrap());
    let dir = std::env::temp_dir().join(format!(
        "pb-core-sort-fix-{}",
        uuid::Uuid::new_v4().simple()
    ));
    let secrets = Arc::new(MemorySecretStore::default());
    for (id, server) in [(WORK_ID, &work), (HOME_ID, &home)] {
        let store = Store::new(dir.join("accounts").join(id));
        store
            .save_settings(&Settings {
                server: server.url.clone(),
                email: email.clone(),
                kdf: 0,
                kdf_iterations: pre["kdfIterations"].as_u64().unwrap() as u32,
                kdf_memory: None,
                kdf_parallelism: None,
                device_identifier: "d".into(),
            })
            .unwrap();
        store
            .save_sync(&server.sync.lock().unwrap().to_string())
            .unwrap();
        assert!(secrets.keep(&server.url, &email, "kept-refresh-token"));
    }
    let mut accounts = Accounts::open(&dir, secrets);
    for id in [WORK_ID, HOME_ID] {
        accounts.app(id).unwrap().unlock(&password).unwrap();
    }
    Both {
        dir,
        accounts,
        work,
        home,
    }
}

#[test]
fn a_login_sorted_into_work_moves_to_the_personal_account_and_the_work_server_takes_it_out() {
    let sorted = iso(now() - 86_400);
    let mut b = both(&sorted, vec![]);
    assert_eq!(
        b.accounts
            .app(WORK_ID)
            .unwrap()
            .vault()
            .unwrap()
            .own_folder(ORG),
        Some(IT)
    );
    let fix = b.accounts.sort_fix(WORK_ID, OFFICE_WIFI).unwrap();
    assert!(!fix.to_work);
    assert_eq!(fix.other, HOME_ID);
    assert_eq!(fix.menu, "Move to Personal");
    assert_eq!(
        fix.question,
        "Move Office Wi-Fi to your personal account? It goes to Contoso's trash, where its owners and admins can restore it, and Contoso's event log shows that one of your items moved to your personal account."
    );
    assert_eq!(fix.done, "Moved to Personal.");

    let copy = b.accounts.move_sorted(WORK_ID, OFFICE_WIFI).unwrap();
    // The copy, in the personal account, nobody's but the person's.
    let made = sent(&b.home.asked, "POST /api/ciphers");
    assert_eq!(made.len(), 1);
    assert!(made[0]["organizationId"].is_null());
    // Marked there with the import's date, so the 7 days don't start again.
    let marked = sent(&b.home.asked, "POST /api/keykeeper/ciphers/sorted");
    assert_eq!(marked, vec![json!({ "ids": [copy], "sortedAt": sorted })]);
    // Then out of Work, by the work server, which logs it.
    let out = sent(
        &b.work.asked,
        &format!("POST /api/keykeeper/ciphers/{OFFICE_WIFI}/move-to-personal"),
    );
    assert_eq!(out.len(), 1);
    // Nothing deleted on either side by the app itself.
    assert!(sent(&b.home.asked, "DELETE /api/ciphers").is_empty());
    assert!(sent(&b.work.asked, "DELETE /api/ciphers").is_empty());
}

#[test]
fn a_refusal_from_the_work_server_deletes_the_copy_again() {
    let sorted = iso(now() - 86_400);
    let words =
        "Items in Work can be moved to Personal only in the 7 days after an import sorted them.";
    // The question passes; the move itself is refused.
    let mut b = both(
        &sorted,
        vec![(
            "/api/keykeeper/ciphers/4e5f6071-8293-4a41-bcd2-e3f405162738/move-to-personal",
            words,
        )],
    );
    let refused = b.accounts.move_sorted(WORK_ID, OFFICE_WIFI).unwrap_err();
    assert_eq!(refused, Error::Server(words.into()));
    let made = sent(&b.home.asked, "POST /api/ciphers");
    assert_eq!(made.len(), 1);
    // Never marked there.
    assert!(sent(&b.home.asked, "POST /api/keykeeper").is_empty());
    // The copy, given its id by the stand-in, deleted for good again.
    let deleted = sent(&b.home.asked, "DELETE /api/ciphers");
    assert_eq!(deleted.len(), 1);
    assert_eq!(deleted[0]["ids"].as_array().unwrap().len(), 1);
    assert!(deleted[0]["ids"][0]
        .as_str()
        .unwrap()
        .starts_with("00000000-0000-4000-9000-"));
}

#[test]
fn a_login_sorted_into_personal_moves_into_the_persons_own_folder_in_work() {
    let sorted = iso(now() - 3 * 86_400);
    let mut b = both(&sorted, vec![]);
    let fix = b.accounts.sort_fix(HOME_ID, MAIL).unwrap();
    assert!(fix.to_work);
    assert_eq!(fix.other, WORK_ID);
    assert_eq!(fix.menu, "Move to Work");
    assert_eq!(
        fix.question,
        "Move Example Mail to Work? Contoso's owners and admins will be able to see it. The one in Personal goes to your trash."
    );
    let copy = b.accounts.move_sorted(HOME_ID, MAIL).unwrap();
    // A copy in their own folder in Contoso, under Contoso's key.
    let made = sent(&b.work.asked, "POST /api/ciphers/create");
    assert_eq!(made.len(), 1);
    assert_eq!(made[0]["collectionIds"], json!([IT]));
    assert_eq!(made[0]["cipher"]["organizationId"], ORG);
    let marked = sent(&b.work.asked, "POST /api/keykeeper/ciphers/sorted");
    assert_eq!(marked, vec![json!({ "ids": [copy], "sortedAt": sorted })]);
    // Then the personal one to the person's own trash, never for good,
    // by its server, which checks it again.
    assert_eq!(
        sent(
            &b.home.asked,
            &format!("POST /api/keykeeper/ciphers/{MAIL}/move-to-work")
        )
        .len(),
        1
    );
    assert!(sent(&b.home.asked, "DELETE /api/ciphers").is_empty());
    let home = b.accounts.app(HOME_ID).unwrap().vault().unwrap();
    assert!(home.item(MAIL).unwrap().deleted);
    // Nothing went to the work server about the personal account but the item.
    assert!(sent(&b.work.asked, "POST /api/keykeeper/ciphers/sorted")
        .iter()
        .all(|m| m["ids"] == json!([copy])));
}

#[test]
fn nothing_is_offered_after_seven_days_or_where_it_cant_move() {
    let sorted = iso(now() - 86_400);
    let at = seconds_of(&sorted).unwrap();
    let mut b = both(&sorted, vec![]);
    // Within the 7 days, and not after.
    assert!(b
        .accounts
        .sort_fix_at(WORK_ID, OFFICE_WIFI, at + WINDOW_SECS)
        .is_some());
    assert_eq!(
        b.accounts
            .sort_fix_at(WORK_ID, OFFICE_WIFI, at + WINDOW_SECS + 1),
        None
    );
    // An item no import sorted.
    let backup = "5f607182-93a4-4b52-cde3-f40516273849";
    assert_eq!(b.accounts.sort_fix(HOME_ID, backup), None);
    // With the other account locked.
    b.accounts.lock(HOME_ID);
    assert_eq!(b.accounts.sort_fix(WORK_ID, OFFICE_WIFI), None);
    // The server refuses after the 7 days too: moving says so first.
    assert!(matches!(
        b.accounts.move_sorted(WORK_ID, OFFICE_WIFI),
        Err(Error::Refused(_))
    ));
}

#[test]
fn only_from_the_persons_own_folder_and_with_attachments_it_says_why_not() {
    let sorted = iso(now() - 86_400);
    let mut b = both(&sorted, vec![]);
    // IT someone else's own folder, as an admin sees it: no move out.
    {
        let mut sync = b.work.sync.lock().unwrap();
        sync["collections"][0]["defaultUserCollectionEmail"] = "someone@contoso.example".into();
        let store = Store::new(b.dir.join("accounts").join(WORK_ID));
        store.save_sync(&sync.to_string()).unwrap();
    }
    let password = core_vectors()["account"]["password"]
        .as_str()
        .unwrap()
        .to_owned();
    b.accounts.lock(WORK_ID);
    b.accounts.app(WORK_ID).unwrap().unlock(&password).unwrap();
    assert_eq!(b.accounts.sort_fix(WORK_ID, OFFICE_WIFI), None);
    // Example Mail with its attachments, which a move would leave behind.
    let mut b = both(&sorted, vec![]);
    {
        let mut sync = b.home.sync.lock().unwrap();
        for c in sync["ciphers"].as_array_mut().unwrap() {
            if c["id"] == MAIL {
                c["attachments"] =
                    json!([{ "id": "a1", "fileName": "2.x|y|z", "key": null, "size": 1 }]);
            }
        }
        let store = Store::new(b.dir.join("accounts").join(HOME_ID));
        store.save_sync(&sync.to_string()).unwrap();
    }
    b.accounts.lock(HOME_ID);
    b.accounts.app(HOME_ID).unwrap().unlock(&password).unwrap();
    let why = "This login has attachments, which can't move with it, so it stays in this account.";
    let fix = b.accounts.sort_fix(HOME_ID, MAIL).unwrap();
    assert_eq!(fix.why_not, Some(why));
    assert_eq!(
        b.accounts.move_sorted(HOME_ID, MAIL).unwrap_err(),
        Error::Server(why.into())
    );
    assert!(sent(&b.work.asked, "POST /api/ciphers").is_empty());
}

fn org_key() -> SymmetricKey {
    use base64::Engine;
    let key = core_vectors()["keys"]["organizationKey"].clone();
    let key = base64::engine::general_purpose::STANDARD
        .decode(key.as_str().unwrap())
        .unwrap();
    SymmetricKey::from_bytes(&key).unwrap()
}

/// The item with this id in a sync.
fn cipher<'a>(sync: &'a mut Value, id: &str) -> &'a mut Value {
    let ciphers = sync["ciphers"].as_array_mut().unwrap();
    ciphers.iter_mut().find(|c| c["id"] == id).unwrap()
}

/// Gives a login everything one can have, encrypted with `key`, besides
/// files: earlier passwords, a passkey, websites matched in their own ways
/// (one of them twice), and every kind of field, ours too.
fn everything(c: &mut Value, key: &SymmetricKey) {
    let enc = |text: &str| Value::from(key.encrypt_str(text).to_string());
    c["notes"] = enc("A note");
    c["favorite"] = true.into();
    c["archivedDate"] = "2026-11-01T10:00:00.123456Z".into();
    c["passwordHistory"] = json!([
        { "password": enc("the one before"), "lastUsedDate": "2026-03-01T10:00:00.000Z" },
        { "password": enc("the first one"), "lastUsedDate": "2025-03-01T10:00:00.000Z" },
    ]);
    let uri = |at: &str, how: Value| json!({ "uri": enc(at), "uriChecksum": null, "match": how });
    c["login"] = json!({
        "username": enc("ana"),
        "password": enc("the one now"),
        "totp": enc("JBSWY3DPEHPK3PXP"),
        "passwordRevisionDate": "2026-03-01T10:00:00.000Z",
        "autofillOnPageLoad": true,
        "uris": [
            uri("https://shop.example.org/", 1.into()),
            uri("https://shop.example.org/", 3.into()),
            uri("https://other.example.org/", Value::Null),
        ],
        "fido2Credentials": [{
            "credentialId": enc("0b3e5a1c-1111-4222-8333-444455556666"),
            "keyType": enc("public-key"),
            "keyAlgorithm": enc("ECDSA"),
            "keyCurve": enc("P-256"),
            "keyValue": enc("the passkey's private key"),
            "rpId": enc("shop.example.org"),
            "rpName": enc("Shop"),
            "userHandle": enc("dXNlcg"),
            "userName": enc("ana"),
            "userDisplayName": enc("Ana"),
            "counter": enc("7"),
            "discoverable": enc("true"),
            "creationDate": "2026-01-01T10:00:00.000Z",
        }],
    });
    let field = |name: &str, value: &str, kind: u8, linked: Value| json!({ "name": enc(name), "value": enc(value), "type": kind, "linkedId": linked });
    c["fields"] = json!([
        field("Branch", "Spokane", 0, Value::Null),
        field("Recovery code", "1111-2222", 1, Value::Null),
        field("Shared", "true", 2, Value::Null),
        { "name": enc("User"), "value": null, "type": 3, "linkedId": 100 },
        field("keykeeper.expires", "2027-01-31", 0, Value::Null),
        field("keykeeper.somethingNew", "{\"kept\":true}", 0, Value::Null),
    ]);
}

/// A login as saved, every encrypted string opened with `key`, without what
/// isn't its contents: whose it is, where it is, and when it was saved.
fn opened(c: &Value, key: &SymmetricKey) -> Value {
    fn open(value: &Value, key: &SymmetricKey) -> Value {
        match value {
            Value::String(s) if s.starts_with("2.") => EncString::parse(s)
                .unwrap()
                .decrypt_string(key)
                .unwrap()
                .as_str()
                .into(),
            Value::Array(all) => all.iter().map(|v| open(v, key)).collect(),
            Value::Object(all) => Value::Object(
                all.iter()
                    .map(|(name, v)| (name.clone(), open(v, key)))
                    .collect(),
            ),
            other => other.clone(),
        }
    }
    let mut contents = json!({});
    for name in [
        "type",
        "name",
        "notes",
        "favorite",
        "reprompt",
        "archivedDate",
        "passwordHistory",
        "fields",
        "login",
    ] {
        contents[name] = open(&c[name], key);
    }
    // Written again with every save, from the address beside it.
    for uri in contents["login"]["uris"].as_array_mut().unwrap() {
        uri["uriChecksum"] = Value::Null;
    }
    contents
}

#[test]
fn a_moved_login_has_everything_it_had_both_ways() {
    let sorted = iso(now() - 86_400);
    let work = StandIn::start(vec![], &[]);
    // Into Work: one with its own item key, so nothing of it opens with the
    // account's.
    let mut item_key = None;
    let mut b = both_with(
        &sorted,
        work,
        |work| everything(cipher(work, OFFICE_WIFI), &org_key()),
        |home| {
            let c = cipher(home, BACKUP);
            let key = EncString::parse(c["key"].as_str().unwrap())
                .unwrap()
                .decrypt_key(&user_key())
                .unwrap();
            everything(c, &key);
            c["attachments"] = Value::Null;
            c["keykeeperSortedAt"] = sorted.as_str().into();
            item_key = Some(key);
        },
    );
    let had = opened(
        cipher(&mut b.home.sync.lock().unwrap(), BACKUP),
        &item_key.unwrap(),
    );
    assert_eq!(b.accounts.sort_fix(HOME_ID, BACKUP).unwrap().why_not, None);
    let copy = b.accounts.move_sorted(HOME_ID, BACKUP).unwrap();
    let saved = cipher(&mut b.work.sync.lock().unwrap(), &copy).clone();
    assert_eq!(opened(&saved, &org_key()), had);
    assert!(saved["key"].is_null() && saved["folderId"].is_null());
    // And it signs in there: the passkey opens in the work account.
    let work = b.accounts.app(WORK_ID).unwrap().vault().unwrap();
    let passkey = work.item(&copy).unwrap().passkey.as_ref().unwrap();
    assert_eq!(
        (passkey.rp_id.as_str(), passkey.counter),
        ("shop.example.org", 7)
    );

    // Out of Work.
    let had = opened(
        cipher(&mut b.work.sync.lock().unwrap(), OFFICE_WIFI),
        &org_key(),
    );
    let copy = b.accounts.move_sorted(WORK_ID, OFFICE_WIFI).unwrap();
    let saved = cipher(&mut b.home.sync.lock().unwrap(), &copy).clone();
    assert_eq!(opened(&saved, &user_key()), had);
}

#[test]
fn one_whose_password_is_hidden_or_that_cant_be_shared_or_opened_whole_says_why_and_copies_nothing()
{
    let sorted = iso(now() - 86_400);
    let not_allowed = "Your organization doesn't let you see this login's password and share it, so it stays in Work.";
    let not_all = "Part of this login can't be opened here, so it can't move without losing it. Update PassBundle and try again.";
    let grid = |change: (&str, bool)| {
        let mut grid = json!({
            "seePasswords": true, "create": true, "edit": true, "delete": true, "export": true,
            "share": true, "print": true, "viewHistory": true, "manage": false,
        });
        grid[change.0] = change.1.into();
        grid
    };
    type Edit = Box<dyn Fn(&mut Value)>;
    let cases: Vec<(&str, &str, Edit)> = vec![
        ("hidden", not_allowed, {
            let grid = grid(("seePasswords", false));
            Box::new(move |s| s["collections"][0]["keykeeper"] = grid.clone())
        }),
        ("viewPassword", not_allowed, {
            Box::new(|s| cipher(s, OFFICE_WIFI)["viewPassword"] = false.into())
        }),
        ("no delete", not_allowed, {
            Box::new(|s| cipher(s, OFFICE_WIFI)["permissions"]["delete"] = false.into())
        }),
        ("no share", not_allowed, {
            let grid = grid(("share", false));
            Box::new(move |s| s["collections"][0]["keykeeper"] = grid.clone())
        }),
        ("a passkey value that isn't encrypted", not_all, {
            Box::new(|s| {
                let c = cipher(s, OFFICE_WIFI);
                everything(c, &org_key());
                c["login"]["fido2Credentials"][0]["keyValue"] = "not encrypted".into();
            })
        }),
        ("a passkey value of an unknown kind", not_all, {
            Box::new(|s| {
                let c = cipher(s, OFFICE_WIFI);
                everything(c, &org_key());
                c["login"]["fido2Credentials"][0]["somethingNew"] = "plain".into();
            })
        }),
        ("a passkey under another key", not_all, {
            Box::new(|s| {
                let other = SymmetricKey::generate().encrypt_str("7").to_string();
                let c = cipher(s, OFFICE_WIFI);
                everything(c, &org_key());
                c["login"]["fido2Credentials"][0]["counter"] = other.into();
            })
        }),
    ];
    for (what, why, edit) in cases {
        let mut b = both_with(&sorted, StandIn::start(vec![], &[]), |s| edit(s), |_| {});
        let fix = b.accounts.sort_fix(WORK_ID, OFFICE_WIFI).unwrap();
        assert_eq!(fix.why_not, Some(why), "{what}");
        let refused = b.accounts.move_sorted(WORK_ID, OFFICE_WIFI).unwrap_err();
        assert_eq!(refused, Error::Server(why.into()), "{what}");
        assert!(
            sent(&b.home.asked, "POST /api/ciphers").is_empty(),
            "{what}"
        );
        assert!(
            sent(&b.work.asked, "POST /api/keykeeper").is_empty(),
            "{what}"
        );
    }
}

#[test]
fn one_that_asks_for_the_master_password_moves_only_once_its_given_and_still_asks() {
    let sorted = iso(now() - 86_400);
    let mut b = both_with(
        &sorted,
        StandIn::start(vec![], &[]),
        |work| cipher(work, OFFICE_WIFI)["reprompt"] = 1.into(),
        |_| {},
    );
    assert_eq!(
        b.accounts.move_sorted(WORK_ID, OFFICE_WIFI).unwrap_err(),
        Error::MasterPasswordFirst
    );
    assert!(sent(&b.home.asked, "POST /api/ciphers").is_empty());
    let password = core_vectors()["account"]["password"].clone();
    let work = b.accounts.app(WORK_ID).unwrap();
    work.confirm_master_password(OFFICE_WIFI, password.as_str().unwrap())
        .unwrap();
    b.accounts.move_sorted(WORK_ID, OFFICE_WIFI).unwrap();
    assert_eq!(sent(&b.home.asked, "POST /api/ciphers")[0]["reprompt"], 1);
}

#[test]
fn a_move_with_no_clear_answer_never_deletes_the_only_copy() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    let sorted = iso(now() - 86_400);
    // A server failing with words in its answer: still no clear answer.
    let failing = || {
        (
            503,
            json!({ "message": "The server is busy. Try again later." }),
        )
    };
    // `went`: whether the server took it out before its answer was lost;
    // `asked`: how many questions it answers before it fails them too.
    let unclear = |went: bool, answers: usize| {
        let (gone, asked) = (
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicUsize::new(0)),
        );
        StandIn::start_answering(vec![], &[], move |_, path| {
            if path.ends_with("/move-to-personal") {
                gone.store(went, Ordering::SeqCst);
                return Some(failing());
            }
            if path.ends_with("/move-check") {
                if asked.fetch_add(1, Ordering::SeqCst) >= answers {
                    return Some(failing());
                }
                return Some((200, json!({ "moved": gone.load(Ordering::SeqCst) })));
            }
            None
        })
    };
    // It went: the server says so when asked again, and the copy stays.
    let mut b = both_with(&sorted, unclear(true, 2), |_| {}, |_| {});
    assert!(b.accounts.move_sorted(WORK_ID, OFFICE_WIFI).is_ok());
    assert!(sent(&b.home.asked, "DELETE /api/ciphers").is_empty());
    // It didn't: the copy goes again.
    let mut b = both_with(&sorted, unclear(false, 2), |_| {}, |_| {});
    assert!(b.accounts.move_sorted(WORK_ID, OFFICE_WIFI).is_err());
    assert_eq!(sent(&b.home.asked, "DELETE /api/ciphers").len(), 1);
    // Nobody can say: both stay, and it says so.
    let mut b = both_with(&sorted, unclear(true, 1), |_| {}, |_| {});
    let unsure = b.accounts.move_sorted(WORK_ID, OFFICE_WIFI).unwrap_err();
    assert!(
        unsure.to_string().contains("both copies are kept"),
        "{unsure}"
    );
    assert_eq!(sent(&b.home.asked, "POST /api/ciphers").len(), 1);
    assert!(sent(&b.home.asked, "DELETE /api/ciphers").is_empty());
}

#[test]
fn when_its_server_says_no_first_nothing_is_written_in_the_other_account() {
    let sorted = iso(now() - 86_400);
    let words = "Someone else at your organization has changed this item, so it stays in Work.";
    let no = move |_: &str, path: &str| {
        path.ends_with("/move-check")
            .then(|| (400, json!({ "message": words })))
    };
    let mut b = both_with(
        &sorted,
        StandIn::start_answering(vec![], &[], no),
        |_| {},
        |_| {},
    );
    assert_eq!(
        b.accounts.move_sorted(WORK_ID, OFFICE_WIFI).unwrap_err(),
        Error::Server(words.into())
    );
    assert!(
        sent(&b.home.asked, "POST /api/").is_empty(),
        "no copy, no mark"
    );
    assert!(sent(
        &b.work.asked,
        "POST /api/keykeeper/ciphers/4e5f6071-8293-4a41-bcd2-e3f405162738/move-to"
    )
    .is_empty());
}

#[test]
fn a_login_in_another_folder_too_isnt_offered() {
    let sorted = iso(now() - 86_400);
    let b = both_with(
        &sorted,
        StandIn::start(vec![], &[]),
        |work| {
            cipher(work, OFFICE_WIFI)["collectionIds"] =
                json!([IT, "9c3d4e5f-6071-4829-9ab0-c1d2e3f40516"]);
        },
        |_| {},
    );
    assert_eq!(b.accounts.sort_fix(WORK_ID, OFFICE_WIFI), None);
}

#[test]
fn every_part_of_a_mark_is_sent_whatever_one_before_answered() {
    use passbundle_core::server::{Device, Server, SignIn};
    use std::sync::atomic::{AtomicUsize, Ordering};
    let v = core_vectors();
    let account = v["account"]["pbkdf2"].clone();
    let password = v["account"]["password"].as_str().unwrap().to_owned();
    let parts = Arc::new(AtomicUsize::new(0));
    let counted = parts.clone();
    let it = StandIn::start_answering(vec![], &[], move |method, path| match (method, path) {
        ("POST", "/identity/accounts/prelogin") => Some((200, account["prelogin"].clone())),
        ("POST", "/identity/connect/token") => Some((
            200,
            json!({
                "access_token": "a.b.c", "expires_in": 3600, "refresh_token": "next",
                "token_type": "Bearer", "Key": account["protectedUserKey"],
            }),
        )),
        // The first part fails; the rest are taken.
        ("POST", "/api/keykeeper/ciphers/sorted") => {
            Some(match counted.fetch_add(1, Ordering::SeqCst) {
                0 => (500, json!(null)),
                _ => (200, json!({ "marked": [] })),
            })
        }
        _ => None,
    });
    let server = Server::new(&it.url, Device::this_one("d")).unwrap();
    let SignIn::Done(mut session) = server.sign_in("ana.lopez@example.test", &password).unwrap()
    else {
        panic!("the stand-in lets it in");
    };
    let ids: Vec<String> = (0..600).map(|i| format!("item-{i}")).collect();
    assert!(!passbundle_core::sorted::mark(&server, &mut session, &ids));
    assert_eq!(parts.load(Ordering::SeqCst), 3);
}
