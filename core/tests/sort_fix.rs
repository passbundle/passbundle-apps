//! Fixing a sort (src/sort_fix.rs; the meta repo's DESIGN.md, "Work and
//! personal", "Fixing a sort"), with a work account and a personal one
//! signed in side by side, each to a stand-in for its own server: a login
//! an import sorted into the person's own folder in Work moves to the
//! personal account (its copy saved there first, marked with the import's
//! date, then the work server takes it out, which logs it), and one sorted
//! into Personal moves into the own folder in Work. A refusal from the work
//! server deletes the copy again. Nothing is offered after 7 days, without
//! the date, with the other account locked, from a shared folder that isn't
//! the person's own, or for an item with attachments.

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
use stand_in::{core_vectors, sent, StandIn, IT, MAIL, OFFICE_WIFI, ORG};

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
    let v = core_vectors();
    let pre = &v["account"]["pbkdf2"]["prelogin"];
    let email = v["account"]["salt"].as_str().unwrap().to_owned();
    let password = v["account"]["password"].as_str().unwrap().to_owned();
    let work = StandIn::start(refuse_work, &[]);
    let home = StandIn::start(vec![], &[]);
    work_sync(&mut work.sync.lock().unwrap(), sorted);
    home_sync(&mut home.sync.lock().unwrap(), sorted);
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
    let mut b = both(&sorted, vec![("/api/keykeeper/ciphers/", words)]);
    let refused = b.accounts.move_sorted(WORK_ID, OFFICE_WIFI).unwrap_err();
    assert_eq!(refused, Error::Server(words.into()));
    let made = sent(&b.home.asked, "POST /api/ciphers");
    assert_eq!(made.len(), 1);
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
        "Move Example Mail to Work? Contoso's owners and admins will be able to see it."
    );
    let copy = b.accounts.move_sorted(HOME_ID, MAIL).unwrap();
    // A copy in their own folder in Contoso, under Contoso's key.
    let made = sent(&b.work.asked, "POST /api/ciphers/create");
    assert_eq!(made.len(), 1);
    assert_eq!(made[0]["collectionIds"], json!([IT]));
    assert_eq!(made[0]["cipher"]["organizationId"], ORG);
    let marked = sent(&b.work.asked, "POST /api/keykeeper/ciphers/sorted");
    assert_eq!(marked, vec![json!({ "ids": [copy], "sortedAt": sorted })]);
    // Then the personal one, deleted for good.
    assert_eq!(
        sent(&b.home.asked, "DELETE /api/ciphers"),
        vec![json!({ "ids": [MAIL] })]
    );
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
fn only_from_the_persons_own_folder_and_never_with_attachments() {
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
    assert_eq!(b.accounts.sort_fix(HOME_ID, MAIL), None);
}
