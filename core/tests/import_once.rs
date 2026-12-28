//! An import never saves an item twice, however its requests fail (meta
//! repo DESIGN.md, "Archive, export, and import in the apps", "Saved
//! once"): refused partway, refused whole, or done with the answer lost,
//! with and without a sync to look at afterward, then saved again. Against
//! the stand-in for the server (support/stand_in.rs) behind a proxy that
//! loses what each test says (support/losing_proxy.rs).

use passbundle_core::app::{App, Destination, ImportRead};
use passbundle_core::crypto::{EncString, SymmetricKey};
use passbundle_core::error::Error;
use passbundle_core::import::Format;
use passbundle_core::kdf::{Kdf, MasterKey};
use serde_json::{json, Value};

#[path = "support/losing_proxy.rs"]
mod losing_proxy;
#[path = "support/stand_in.rs"]
mod stand_in;
use losing_proxy::{Lose, LosingProxy};
use stand_in::{core_vectors, open, sent, user_key, Sample, StandIn, IT, ORG, PARTWAY};

const PERSONAL: &str = "POST /api/ciphers/import";
const SHARED: &str = "POST /api/ciphers/import-organization";

/// The stand-in, the proxy in front of it, and the sample vault unlocked
/// here, signed in through the proxy.
struct Setup {
    server: StandIn,
    proxy: LosingProxy,
    sample: Sample,
    app: App,
}

fn setup() -> Setup {
    let server = StandIn::start(vec![], &[]);
    let proxy = LosingProxy::to(&server.url);
    let sample = Sample::new(&proxy.url, &[], |_| {});
    let app = sample.unlocked();
    Setup {
        server,
        proxy,
        sample,
        app,
    }
}

impl Setup {
    /// Reads a `.json` export of logins by these names, each in a folder of
    /// the file's when it has one.
    fn read(&mut self, items: &[(&str, Option<&str>)]) {
        let mut folders: Vec<&str> = items.iter().filter_map(|(_, f)| *f).collect();
        folders.sort();
        folders.dedup();
        self.read_with(items, &folders);
    }

    fn read_with(&mut self, items: &[(&str, Option<&str>)], folders: &[&str]) {
        let file = json!({
            "encrypted": false,
            "folders": folders.iter().map(|f| json!({ "id": f, "name": f })).collect::<Vec<_>>(),
            "items": items.iter().enumerate().map(|(at, (name, folder))| json!({
                "id": format!("item-{at}"), "type": 1, "name": name, "folderId": folder,
                "login": { "username": "ana", "password": "made-up-password", "uris": [] },
            })).collect::<Vec<_>>(),
        });
        let path = self.sample.path("export.json");
        std::fs::write(&path, file.to_string()).unwrap();
        assert_eq!(
            self.app.read_import(Format::Json, &path, None).unwrap(),
            ImportRead::Read
        );
    }

    fn read_numbered(&mut self, count: usize) {
        let names: Vec<String> = (0..count).map(|n| format!("Imported {n}")).collect();
        let items: Vec<(&str, Option<&str>)> = names.iter().map(|n| (n.as_str(), None)).collect();
        self.read(&items);
    }

    /// How many are saved, of the import waiting here.
    fn saved(&self) -> usize {
        self.app.pending_import().unwrap().saved
    }

    /// The names of the items on the server that weren't there at first,
    /// as `key` opens them (what it doesn't open is left out), in order.
    fn there(&self, key: &SymmetricKey) -> Vec<String> {
        let sync = self.server.sync.lock().unwrap();
        let mut names: Vec<String> = sync["ciphers"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|c| c["id"].as_str().unwrap().contains("-4000-9000-"))
            .filter_map(|c| {
                EncString::parse(c["name"].as_str()?)
                    .ok()?
                    .decrypt_string(key)
                    .ok()
            })
            .map(|n| n.as_str().to_owned())
            .collect();
        names.sort();
        names
    }

    fn folders_there(&self) -> Vec<String> {
        let sync = self.server.sync.lock().unwrap();
        let mut names: Vec<String> = sync["folders"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|f| f["id"].as_str().unwrap().starts_with("f0000000"))
            .map(|f| open(&user_key(), &f["name"]))
            .collect();
        names.sort();
        names
    }

    fn imports(&self) -> usize {
        sent(&self.server.asked, PERSONAL).len()
    }
}

fn org_key() -> SymmetricKey {
    use base64::Engine;
    SymmetricKey::from_bytes(
        &base64::engine::general_purpose::STANDARD
            .decode(core_vectors()["keys"]["organizationKey"].as_str().unwrap())
            .unwrap(),
    )
    .unwrap()
}

fn names(range: std::ops::Range<usize>) -> Vec<String> {
    let mut names: Vec<String> = range.map(|n| format!("Imported {n}")).collect();
    names.sort();
    names
}

fn it() -> Destination {
    Destination::SharedFolder(IT.into())
}

/// The words when nothing says which items arrived.
fn cant_tell(e: &Error) -> bool {
    e.to_string()
        .contains("can't tell which items arrived until it can sync")
}

#[test]
fn refused_partway_by_a_server_that_saved_some_sends_only_the_rest() {
    let mut s = setup();
    s.read_numbered(5);
    s.server.refuse_after.lock().unwrap().push(Some(2));
    let refused = s.app.save_import(&Destination::Personal).unwrap_err();
    assert_eq!(refused.to_string(), format!("Your server said: {PARTWAY}"));
    assert_eq!(s.saved(), 2);

    let saved = s.app.save_import(&Destination::Personal).unwrap();
    // Each item counted once, the first try's too.
    assert_eq!(saved.added, 5);
    assert!(saved.synced);
    assert_eq!(s.there(&user_key()), names(0..5));
    assert!(s.app.pending_import().is_none());
}

#[test]
fn refused_whole_saves_nothing_and_sends_the_same_bytes_again() {
    let mut s = setup();
    s.read_numbered(5);
    s.server.refuse_after.lock().unwrap().push(Some(0));
    assert!(s.app.save_import(&Destination::Personal).is_err());
    assert_eq!(s.saved(), 0);
    assert_eq!(s.app.save_import(&Destination::Personal).unwrap().added, 5);
    assert_eq!(s.there(&user_key()), names(0..5));
    let sent = sent(&s.server.asked, PERSONAL);
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0]["ciphers"], sent[1]["ciphers"]);
}

#[test]
fn saved_with_the_answer_lost_is_saved() {
    for lost in [Lose::Answer, Lose::AnswerAs502] {
        let mut s = setup();
        s.read(&[("Bank", Some("Money")), ("Forum", None)]);
        s.proxy.lose("/api/ciphers/import", lost);
        // The sync after it shows them all, so the import is done.
        let saved = s.app.save_import(&Destination::Personal).unwrap();
        assert!(s.proxy.lost_all());
        assert_eq!(saved.added, 2);
        assert!(saved.synced);
        assert!(s.app.pending_import().is_none());
        assert_eq!(s.there(&user_key()), ["Bank", "Forum"]);
        assert_eq!(s.folders_there(), ["Money"]);
        assert_eq!(s.imports(), 1);
    }
}

#[test]
fn with_the_answer_and_the_sync_lost_nothing_is_sent_until_a_sync_says_whats_there() {
    let mut s = setup();
    s.read_numbered(3);
    s.proxy.lose("/api/ciphers/import", Lose::Answer);
    s.proxy.lose("/api/sync", Lose::Request);
    let unsure = s.app.save_import(&Destination::Personal).unwrap_err();
    assert!(cant_tell(&unsure), "{unsure}");
    assert_eq!(s.saved(), 0);

    // The sync before the next try fails too: nothing is sent.
    s.proxy.lose("/api/sync", Lose::Request);
    let still = s.app.save_import(&Destination::Personal).unwrap_err();
    assert!(cant_tell(&still), "{still}");
    assert!(s.proxy.lost_all());
    assert_eq!(s.imports(), 1);

    // Then it works, and finds them all there.
    let saved = s.app.save_import(&Destination::Personal).unwrap();
    assert_eq!(saved.added, 3);
    assert_eq!(s.imports(), 1);
    assert_eq!(s.there(&user_key()), names(0..3));
}

#[test]
fn refused_partway_with_the_sync_lost_sends_only_the_rest_after_the_next_sync() {
    let mut s = setup();
    s.read_numbered(5);
    s.server.refuse_after.lock().unwrap().push(Some(3));
    s.proxy.lose("/api/sync", Lose::Request);
    let unsure = s.app.save_import(&Destination::Personal).unwrap_err();
    // The server's own sentence, and that it can't tell.
    assert!(unsure.to_string().contains(PARTWAY), "{unsure}");
    assert!(cant_tell(&unsure), "{unsure}");
    assert_eq!(s.app.save_import(&Destination::Personal).unwrap().added, 5);
    assert_eq!(s.there(&user_key()), names(0..5));
    let sent = sent(&s.server.asked, PERSONAL);
    assert_eq!(sent[1]["ciphers"].as_array().unwrap().len(), 2);
}

#[test]
fn a_request_the_server_finishes_after_the_sync_isnt_sent_again() {
    let mut s = setup();
    s.read_numbered(3);
    // Given up on, with nothing saved yet when the sync looks.
    s.server.refuse_after.lock().unwrap().push(Some(0));
    s.proxy.lose("/api/ciphers/import", Lose::AnswerAs502);
    let failed = s.app.save_import(&Destination::Personal).unwrap_err();
    assert_eq!(failed, Error::Status(502));
    assert_eq!(s.saved(), 0);
    // Then the server gets to it.
    let body = sent(&s.server.asked, PERSONAL).remove(0);
    for (at, cipher) in body["ciphers"].as_array().unwrap().iter().enumerate() {
        let mut cipher = cipher.clone();
        cipher["id"] = format!("00000000-0000-4000-9000-00000000010{at}").into();
        s.server.sync.lock().unwrap()["ciphers"]
            .as_array_mut()
            .unwrap()
            .push(cipher);
    }
    // To a shared folder this time: still the same items, already there.
    assert_eq!(s.app.save_import(&it()).unwrap().added, 3);
    assert_eq!(s.there(&user_key()), names(0..3));
    assert!(sent(&s.server.asked, SHARED).is_empty());
}

#[test]
fn a_folder_whose_answer_is_lost_isnt_made_again() {
    for sync_lost in [false, true] {
        let mut s = setup();
        s.read(&[
            ("Bank", Some("Money")),
            ("Forum", Some("Reading")),
            ("Mail", Some("Work")),
        ]);
        // Money is made, and its answer lost.
        s.proxy.lose("/api/folders", Lose::Answer);
        if sync_lost {
            s.proxy.lose("/api/sync", Lose::Request);
        }
        let failed = s.app.save_import(&Destination::Personal).unwrap_err();
        assert_eq!(cant_tell(&failed), sync_lost, "{failed}");
        assert_eq!(s.folders_there(), ["Money"]);
        assert_eq!(s.imports(), 0);

        assert_eq!(s.app.save_import(&Destination::Personal).unwrap().added, 3);
        assert_eq!(s.folders_there(), ["Money", "Reading", "Work"]);
        assert_eq!(s.there(&user_key()), ["Bank", "Forum", "Mail"]);
    }
}

#[test]
fn folders_made_before_one_that_fails_arent_made_again() {
    let mut s = setup();
    s.read(&[("Bank", Some("Money")), ("Forum", Some("Reading"))]);
    // Money is made; the request for Reading never gets there.
    s.proxy.lose("/api/folders", Lose::Nothing);
    s.proxy.lose("/api/folders", Lose::Request);
    assert!(s.app.save_import(&Destination::Personal).is_err());
    assert!(s.proxy.lost_all());
    assert_eq!(s.folders_there(), ["Money"]);
    assert_eq!(s.app.save_import(&Destination::Personal).unwrap().added, 2);
    assert_eq!(s.folders_there(), ["Money", "Reading"]);
}

#[test]
fn a_folder_no_item_goes_in_is_made_once() {
    let mut s = setup();
    let items: Vec<(String, Option<&str>)> = (0..600)
        .map(|n| (format!("Imported {n}"), Some("Work/Servers")))
        .collect();
    let items: Vec<(&str, Option<&str>)> = items.iter().map(|(n, f)| (n.as_str(), *f)).collect();
    // Three requests, all taken.
    s.read_with(&items, &["Work", "Work/Servers"]);
    assert_eq!(
        s.app.save_import(&Destination::Personal).unwrap().added,
        600
    );
    assert_eq!(s.folders_there(), ["Work", "Work/Servers"]);

    // The first one's answer lost, then refused partway.
    let mut s = setup();
    s.read_with(&items, &["Work", "Work/Servers"]);
    s.proxy.lose("/api/ciphers/import", Lose::Answer);
    assert!(s.app.save_import(&Destination::Personal).is_err());
    s.server.refuse_after.lock().unwrap().push(Some(1));
    assert!(s.app.save_import(&Destination::Personal).is_err());
    assert_eq!(
        s.app.save_import(&Destination::Personal).unwrap().added,
        600
    );
    assert_eq!(s.folders_there(), ["Work", "Work/Servers"]);
}

#[test]
fn a_folder_made_for_the_import_and_renamed_meanwhile_is_still_the_imports() {
    let mut s = setup();
    s.read(&[("Bank", Some("Money")), ("Broker", Some("Money"))]);
    s.server.refuse_after.lock().unwrap().push(Some(1));
    assert!(s.app.save_import(&Destination::Personal).is_err());
    for f in s.server.sync.lock().unwrap()["folders"]
        .as_array_mut()
        .unwrap()
    {
        if f["id"].as_str().unwrap().starts_with("f0000000") {
            f["name"] = user_key().encrypt_str("Finance").to_string().into();
        }
    }
    s.app.save_import(&Destination::Personal).unwrap();
    assert_eq!(s.folders_there(), ["Finance"]);
    assert_eq!(s.there(&user_key()), ["Bank", "Broker"]);
}

#[test]
fn what_didnt_arrive_goes_to_another_destination_and_what_did_stays() {
    let mut s = setup();
    s.read_numbered(5);
    s.server.refuse_after.lock().unwrap().push(Some(2));
    assert!(s.app.save_import(&Destination::Personal).is_err());
    assert_eq!(s.saved(), 2);
    let saved = s.app.save_import(&it()).unwrap();
    assert_eq!(saved.added, 5);
    assert_eq!(s.there(&user_key()), names(0..2));
    assert_eq!(s.there(&org_key()), names(2..5));
}

#[test]
fn another_destination_is_only_sent_to_once_a_sync_says_what_the_first_got() {
    let mut s = setup();
    s.read_numbered(4);
    s.server.refuse_after.lock().unwrap().push(Some(3));
    s.proxy.lose("/api/sync", Lose::Request);
    assert!(cant_tell(
        &s.app.save_import(&Destination::Personal).unwrap_err()
    ));
    s.proxy.lose("/api/sync", Lose::Request);
    assert!(cant_tell(&s.app.save_import(&it()).unwrap_err()));
    assert!(sent(&s.server.asked, SHARED).is_empty());
    assert_eq!(s.app.save_import(&it()).unwrap().added, 4);
    assert_eq!(s.there(&user_key()), names(0..3));
    assert_eq!(s.there(&org_key()), ["Imported 3"]);
}

#[test]
fn back_at_the_first_destination_the_same_bytes_go_again() {
    let mut s = setup();
    s.read_numbered(2);
    for to in [Destination::Personal, it()] {
        s.server.refuse_after.lock().unwrap().push(Some(0));
        assert!(s.app.save_import(&to).is_err());
    }
    assert_eq!(s.app.save_import(&Destination::Personal).unwrap().added, 2);
    let sent: Vec<Value> = sent(&s.server.asked, PERSONAL)
        .into_iter()
        .filter(|b| b["folders"].is_array())
        .collect();
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0]["ciphers"], sent[1]["ciphers"]);
}

#[test]
fn two_items_with_the_same_contents_both_come_in() {
    let mut s = setup();
    s.read(&[("Bank", None), ("Bank", None), ("Bank", None)]);
    s.server.refuse_after.lock().unwrap().push(Some(1));
    assert!(s.app.save_import(&Destination::Personal).is_err());
    assert_eq!(s.saved(), 1);
    assert_eq!(s.app.save_import(&Destination::Personal).unwrap().added, 3);
    assert_eq!(s.there(&user_key()), ["Bank", "Bank", "Bank"]);
}

#[test]
fn an_item_seen_to_arrive_then_deleted_or_edited_elsewhere_isnt_sent_again() {
    let mut s = setup();
    s.read_numbered(5);
    s.server.refuse_after.lock().unwrap().push(Some(3));
    assert!(s.app.save_import(&Destination::Personal).is_err());
    assert_eq!(s.saved(), 3);
    {
        let mut sync = s.server.sync.lock().unwrap();
        let ciphers = sync["ciphers"].as_array_mut().unwrap();
        let at = |n: &str, ciphers: &[Value]| {
            ciphers
                .iter()
                .position(|c| {
                    EncString::parse(c["name"].as_str().unwrap())
                        .and_then(|e| e.decrypt_string(&user_key()))
                        .is_ok_and(|name| name.as_str() == n)
                })
                .unwrap()
        };
        let deleted = at("Imported 0", ciphers);
        ciphers.remove(deleted);
        // An edit elsewhere encrypts the whole item again.
        let edited = at("Imported 1", ciphers);
        ciphers[edited]["name"] = user_key().encrypt_str("Renamed").to_string().into();
        // One in the trash is still there.
        let trashed = at("Imported 2", ciphers);
        ciphers[trashed]["deletedDate"] = "2026-12-01T10:00:00.000000Z".into();
    }
    assert_eq!(s.app.save_import(&Destination::Personal).unwrap().added, 5);
    assert_eq!(
        s.there(&user_key()),
        ["Imported 2", "Imported 3", "Imported 4", "Renamed"]
    );
}

#[test]
fn any_sync_between_tries_sees_what_arrived() {
    let mut s = setup();
    s.read_numbered(3);
    s.proxy.lose("/api/ciphers/import", Lose::Answer);
    s.proxy.lose("/api/sync", Lose::Request);
    assert!(s.app.save_import(&Destination::Personal).is_err());
    // The app's own sync sees them, and then they're deleted elsewhere.
    s.app.sync().unwrap();
    assert_eq!(s.saved(), 3);
    s.server.sync.lock().unwrap()["ciphers"]
        .as_array_mut()
        .unwrap()
        .retain(|c| !c["id"].as_str().unwrap().contains("-4000-9000-"));
    assert_eq!(s.app.save_import(&Destination::Personal).unwrap().added, 3);
    assert_eq!(s.imports(), 1);
}

#[test]
fn an_item_in_the_trash_before_the_first_sync_counts_as_there() {
    let mut s = setup();
    s.read_numbered(3);
    s.proxy.lose("/api/ciphers/import", Lose::Answer);
    s.proxy.lose("/api/sync", Lose::Request);
    assert!(s.app.save_import(&Destination::Personal).is_err());
    for c in s.server.sync.lock().unwrap()["ciphers"]
        .as_array_mut()
        .unwrap()
    {
        if c["id"].as_str().unwrap().contains("-4000-9000-") {
            c["deletedDate"] = "2026-12-01T10:00:00.000000Z".into();
        }
    }
    assert_eq!(s.app.save_import(&Destination::Personal).unwrap().added, 3);
    assert_eq!(s.imports(), 1);
}

#[test]
fn into_a_shared_folder_the_same() {
    // Refused partway.
    let mut s = setup();
    s.read_numbered(5);
    s.server.refuse_after.lock().unwrap().push(Some(2));
    assert!(s.app.save_import(&it()).is_err());
    assert_eq!(s.saved(), 2);
    assert_eq!(s.app.save_import(&it()).unwrap().added, 5);
    assert_eq!(s.there(&org_key()), names(0..5));
    let path = format!("{SHARED}?organizationId={ORG}");
    assert_eq!(
        sent(&s.server.asked, &path)[1]["ciphers"]
            .as_array()
            .unwrap()
            .len(),
        3
    );

    // Saved, and the answer lost, then the sync too.
    let mut s = setup();
    s.read_numbered(3);
    s.proxy
        .lose("/api/ciphers/import-organization", Lose::Answer);
    s.proxy.lose("/api/sync", Lose::Request);
    assert!(cant_tell(&s.app.save_import(&it()).unwrap_err()));
    assert_eq!(s.app.save_import(&it()).unwrap().added, 3);
    assert_eq!(s.there(&org_key()), names(0..3));
    assert_eq!(sent(&s.server.asked, SHARED).len(), 1);
}

#[test]
fn a_second_request_that_fails_sends_only_what_it_didnt_save() {
    let mut s = setup();
    s.read_numbered(600);
    s.server
        .refuse_after
        .lock()
        .unwrap()
        .extend([None, Some(100)]);
    assert!(s.app.save_import(&Destination::Personal).is_err());
    assert_eq!(s.saved(), 350);
    // The 250 left go in one request, whose answer is lost.
    s.proxy.lose("/api/ciphers/import", Lose::Answer);
    let saved = s.app.save_import(&Destination::Personal).unwrap();
    assert_eq!(saved.added, 600);
    assert_eq!(s.there(&user_key()), names(0..600));

    // The first taken, the second's answer lost, and a third left to send.
    let mut s = setup();
    s.read_numbered(600);
    s.proxy.lose("/api/ciphers/import", Lose::Nothing);
    s.proxy.lose("/api/ciphers/import", Lose::Answer);
    assert!(s.app.save_import(&Destination::Personal).is_err());
    assert_eq!(s.saved(), 500);
    assert_eq!(
        s.app.save_import(&Destination::Personal).unwrap().added,
        600
    );
    assert_eq!(s.there(&user_key()), names(0..600));
}

/// The account's key changed on another device: everything of the
/// person's own under a new key, encrypted again, with the same master
/// password.
fn change_the_key(s: &Setup) -> SymmetricKey {
    let (old, new) = (user_key(), SymmetricKey::generate());
    fn again(value: &mut Value, old: &SymmetricKey, new: &SymmetricKey) {
        match value {
            Value::String(text) => {
                let opened = EncString::parse(text).and_then(|e| e.decrypt(old));
                if let Ok(plain) = opened {
                    *text = new.encrypt(&plain).to_string();
                }
            }
            Value::Array(list) => list.iter_mut().for_each(|v| again(v, old, new)),
            Value::Object(map) => map.values_mut().for_each(|v| again(v, old, new)),
            _ => {}
        }
    }
    let v = core_vectors();
    let master = MasterKey::derive(
        &s.sample.password,
        v["account"]["salt"].as_str().unwrap(),
        &Kdf::Pbkdf2 {
            iterations: v["account"]["pbkdf2"]["prelogin"]["kdfIterations"]
                .as_u64()
                .unwrap() as u32,
        },
    )
    .unwrap();
    let mut sync = s.server.sync.lock().unwrap();
    again(&mut sync, &old, &new);
    sync["profile"]["key"] = master.stretch().encrypt(&new.to_bytes()).to_string().into();
    new
}

#[test]
fn after_a_key_change_whats_left_goes_under_the_new_key() {
    let mut s = setup();
    s.read_numbered(4);
    s.server.refuse_after.lock().unwrap().push(Some(2));
    assert!(s.app.save_import(&Destination::Personal).is_err());
    assert_eq!(s.saved(), 2);

    let new = change_the_key(&s);
    // The vault open here is under the old key: nothing goes under it.
    assert!(s.app.save_import(&Destination::Personal).is_err());
    assert_eq!(s.imports(), 1);
    // Opened with the new one, only the rest goes, encrypted under it.
    s.app.unlock(&s.sample.password).unwrap();
    assert_eq!(s.app.save_import(&Destination::Personal).unwrap().added, 4);
    assert_eq!(s.there(&new), names(0..4));
    assert!(s.there(&user_key()).is_empty());
}

#[test]
fn after_a_key_change_nobody_can_tell_what_a_lost_answer_saved_so_nothing_is_sent() {
    let mut s = setup();
    s.read_numbered(4);
    s.proxy.lose("/api/ciphers/import", Lose::Answer);
    s.proxy.lose("/api/sync", Lose::Request);
    assert!(cant_tell(
        &s.app.save_import(&Destination::Personal).unwrap_err()
    ));
    let new = change_the_key(&s);
    assert!(s.app.sync().is_err());
    s.app.unlock(&s.sample.password).unwrap();
    // They're there, under the new key, with new names: none matches.
    let gave_up = s.app.save_import(&Destination::Personal).unwrap_err();
    assert!(
        gave_up.to_string().contains("choose the file again"),
        "{gave_up}"
    );
    assert!(s.app.pending_import().is_none());
    assert_eq!(s.imports(), 1);
    assert_eq!(s.there(&new), names(0..4));
}

#[test]
fn once_a_shared_folder_is_out_of_sight_nobody_can_tell_what_a_lost_answer_saved() {
    let mut s = setup();
    s.read_numbered(3);
    s.proxy
        .lose("/api/ciphers/import-organization", Lose::Answer);
    s.proxy.lose("/api/sync", Lose::Request);
    assert!(cant_tell(&s.app.save_import(&it()).unwrap_err()));
    // The person is taken out of the folder, and out of sight of its items.
    {
        let mut sync = s.server.sync.lock().unwrap();
        sync["collections"] = json!([]);
        let ciphers = sync["ciphers"].as_array_mut().unwrap();
        ciphers.retain(|c| c["organizationId"].is_null());
    }
    let gave_up = s.app.save_import(&Destination::Personal).unwrap_err();
    assert!(
        gave_up.to_string().contains("choose the file again"),
        "{gave_up}"
    );
    assert!(s.app.pending_import().is_none());
    assert_eq!(s.imports(), 1);
}

#[test]
fn signed_out_partway_says_so_and_that_it_cant_tell() {
    let mut s = setup();
    s.read_numbered(3);
    // Still signed in as it's sent: the session has its token by now.
    s.app.sync().unwrap();
    s.proxy.lose("/api/ciphers/import", Lose::Answer);
    *s.server.signed_out.lock().unwrap() = true;
    let unsure = s.app.save_import(&Destination::Personal).unwrap_err();
    assert!(unsure.signed_out());
    assert!(cant_tell(&unsure), "{unsure}");
    assert!(unsure.to_string().contains("Sign in again."), "{unsure}");
    assert_eq!(s.imports(), 1);
}

#[test]
fn locking_and_signing_out_drop_an_import_partly_saved() {
    for sign_out in [false, true] {
        let mut s = setup();
        s.read_numbered(4);
        s.server.refuse_after.lock().unwrap().push(Some(2));
        assert!(s.app.save_import(&Destination::Personal).is_err());
        if sign_out {
            s.app.sign_out();
        } else {
            s.app.lock();
        }
        assert!(s.app.pending_import().is_none());
        assert!(s.app.save_import(&Destination::Personal).is_err());
        assert_eq!(s.imports(), 1);
    }
}
