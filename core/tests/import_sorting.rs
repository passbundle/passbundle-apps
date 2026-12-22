//! A file import into a work account sorts each item first (meta repo
//! DESIGN.md, "Work and personal", "Imports sort before saving";
//! app/sorted_import.rs): the vectors' sample vault as a member of Contoso,
//! which keeps items out of Personal, with its shared folder as their own
//! folder (upstream's type 1, sent without an email to its member), and, on
//! the same device when a test says so, a personal account whose email is
//! `ana.lopez@gmail.com`. Work items go to the own folder under the
//! organization's key; personal ones to the personal account's own server,
//! or they're counted; the rest wait for the review's answers. Each
//! account's server hears only about its own items.

use passbundle_core::import::Format;
use passbundle_core::import_sort::Place;
use serde_json::{json, Value};

#[path = "support/stand_in.rs"]
mod stand_in;
use stand_in::{open, sent, user_key, Sample, StandIn, IT, ORG};

#[path = "support/personal.rs"]
mod personal;
use personal::{under_personal_email, PERSONAL_EMAIL};

/// A member of Contoso, which keeps items out of Personal, with its shared
/// folder as their own folder when `own_folder`.
fn as_member(sync: &mut Value, own_folder: bool) {
    sync["profile"]["organizations"][0]["type"] = 2.into();
    sync["policies"] = json!([{ "organizationId": ORG, "type": 5, "enabled": true }]);
    if own_folder {
        sync["collections"][0]["type"] = 1.into();
        sync["collections"][0]["defaultUserCollectionEmail"] = Value::Null;
    }
}

/// The sample as someone's personal account: no organization, and their
/// personal email.
fn as_personal(sync: &mut Value) {
    sync["policies"] = json!([]);
    sync["profile"]["organizations"] = json!([]);
    under_personal_email(sync);
    sync["collections"] = json!([]);
    let mine: Vec<Value> = sync["ciphers"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["organizationId"].is_null())
        .cloned()
        .collect();
    sync["ciphers"] = json!(mine);
}

/// A browser's export with a work login (the work email), a personal one
/// (the personal account's email), one nothing says anything about, and
/// one whose signals disagree (the organization's domain, a personal
/// email). The work email's domain, `example.test`, is the organization's.
const MIXED: &str = "name,url,username,password,note\r\n\
crm.example.test,https://crm.example.test/,ana.lopez@example.test,Vq8#nTz2!kLp5@Rw,\r\n\
netflix.example,https://www.netflix.example/,ana.lopez@gmail.com,netflix1,\r\n\
forum.example.org,https://forum.example.org/,ana,Hd4$wQm9!xZt7#Lb,\r\n\
shop.example.test,https://shop.example.test/,ana.lopez@gmail.com,Hd4$wQm9!xZt7#Lb,\r\n";

/// Everything a stand-in was sent, as one text.
fn everything(it: &StandIn) -> String {
    it.asked
        .lock()
        .unwrap()
        .iter()
        .map(|(_, body)| body.to_string())
        .collect::<Vec<_>>()
        .join("\n")
}

fn org_imports(it: &StandIn) -> Vec<Value> {
    sent(
        &it.asked,
        &format!("POST /api/ciphers/import-organization?organizationId={ORG}"),
    )
}

#[test]
fn work_items_go_to_the_own_folder_and_personal_ones_are_counted_without_a_personal_account() {
    let it = StandIn::start(vec![], &[]);
    as_member(&mut it.sync.lock().unwrap(), true);
    let sample = Sample::new(&it.url, &[], |s| as_member(s, true));
    let mut app = sample.unlocked();
    let path = sample.path("Chrome Passwords.csv");
    std::fs::write(&path, MIXED).unwrap();
    app.read_import(Format::Chromium("Google Chrome"), &path, None)
        .unwrap();
    let review = app.sort_pending_import(None).unwrap();
    assert_eq!(
        review
            .iter()
            .map(|r| (r.site.as_str(), r.username.as_str(), r.start))
            .collect::<Vec<_>>(),
        [
            ("forum.example.org", "ana", Place::Skip),
            ("shop.example.test", PERSONAL_EMAIL, Place::Work),
        ]
    );
    // Nothing sent yet.
    assert!(sent(&it.asked, "POST /api/ciphers/import").is_empty());

    // Forum left out; shop kept at Work, where it started.
    let done = app
        .save_sorted_import(&[Some(Place::Skip), None], None)
        .unwrap();
    assert_eq!(done.organization, "Contoso");
    assert_eq!(
        (
            done.to_work,
            done.to_personal,
            done.not_imported,
            done.skipped
        ),
        (2, 0, 1, 1)
    );
    assert_eq!(done.personal_email, None);
    assert_eq!((done.weak, done.reused), (0, 0));
    assert!(app.pending_import().is_none());

    // One request, into the own folder, under Contoso's key, and none into
    // Personal.
    let imports = org_imports(&it);
    assert_eq!(imports.len(), 1);
    assert_eq!(sent(&it.asked, "POST /api/ciphers/import").len(), 1);
    assert_eq!(imports[0]["collections"][0]["id"], IT);
    let ciphers = imports[0]["ciphers"].as_array().unwrap();
    assert_eq!(ciphers.len(), 2);
    assert!(ciphers.iter().all(|c| c["organizationId"] == ORG));
    // Marked sorted, on its own server.
    let marks = sent(&it.asked, "POST /api/keykeeper/ciphers/sorted");
    assert_eq!(marks.len(), 1);
    assert_eq!(marks[0]["ids"].as_array().unwrap().len(), 2);
    let all = everything(&it);
    for plain in [
        "netflix1",
        "netflix.example",
        "forum.example.org",
        "Vq8#nTz2!kLp5@Rw",
    ] {
        assert!(!all.contains(plain), "{plain} was sent");
    }
}

#[test]
fn personal_items_go_to_the_personal_account_here_and_never_to_the_work_server() {
    let work = StandIn::start(vec![], &[]);
    as_member(&mut work.sync.lock().unwrap(), true);
    let personal = StandIn::start(vec![], &[]);
    as_personal(&mut personal.sync.lock().unwrap());
    let work_sample = Sample::new(&work.url, &[], |s| as_member(s, true));
    let personal_sample = Sample::new(&personal.url, &[], as_personal);
    let mut app = work_sample.unlocked();
    let mut mine = personal_sample.unlocked();
    let path = work_sample.path("Chrome Passwords.csv");
    std::fs::write(&path, MIXED).unwrap();
    app.read_import(Format::Chromium("Google Chrome"), &path, None)
        .unwrap();
    let side = mine.import_personal_side().unwrap();
    assert_eq!(side.email, PERSONAL_EMAIL);
    assert_eq!(app.sort_pending_import(Some(&side)).unwrap().len(), 2);

    // Forum to Personal; shop left at Work.
    let done = app
        .save_sorted_import(&[Some(Place::Personal), None], Some(&mut mine))
        .unwrap();
    assert_eq!(
        (
            done.to_work,
            done.to_personal,
            done.not_imported,
            done.skipped
        ),
        (2, 2, 0, 0)
    );
    assert_eq!(done.personal_email.as_deref(), Some(PERSONAL_EMAIL));
    assert_eq!(
        (done.weak, done.reused),
        (1, 2),
        "netflix1 weak; forum and shop share one"
    );

    // Into the personal account's own Personal, under its user key.
    let key = user_key();
    let imports = sent(&personal.asked, "POST /api/ciphers/import");
    assert_eq!(imports.len(), 1);
    let mut sites: Vec<String> = imports[0]["ciphers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| {
            assert!(c["organizationId"].is_null());
            open(&key, &c["login"]["uris"][0]["uri"])
        })
        .collect();
    sites.sort();
    assert_eq!(
        sites,
        ["https://forum.example.org/", "https://www.netflix.example/"]
    );
    assert_eq!(
        sent(&personal.asked, "POST /api/keykeeper/ciphers/sorted").len(),
        1
    );

    // The work server got the work items only, and nothing of the personal
    // account's.
    let imports = org_imports(&work);
    assert_eq!(imports.len(), 1);
    assert_eq!(imports[0]["ciphers"].as_array().unwrap().len(), 2);
    assert_eq!(sent(&work.asked, "POST /api/ciphers/import").len(), 1);
    let all = everything(&work);
    for plain in [
        "netflix1",
        "netflix.example",
        "forum.example.org",
        PERSONAL_EMAIL,
    ] {
        assert!(!all.contains(plain), "{plain} reached the work server");
    }
}

#[test]
fn a_personal_part_that_fails_goes_on_from_whats_left_and_work_isnt_sent_twice() {
    let work = StandIn::start(vec![], &[]);
    as_member(&mut work.sync.lock().unwrap(), true);
    let personal = StandIn::start(vec![], &[]);
    as_personal(&mut personal.sync.lock().unwrap());
    // The personal account's first import request is refused before it
    // saves anything; the next is taken.
    personal.refuse_after.lock().unwrap().push(Some(0));
    let work_sample = Sample::new(&work.url, &[], |s| as_member(s, true));
    let personal_sample = Sample::new(&personal.url, &[], as_personal);
    let mut app = work_sample.unlocked();
    let mut mine = personal_sample.unlocked();
    let path = work_sample.path("Chrome Passwords.csv");
    std::fs::write(&path, MIXED).unwrap();
    app.read_import(Format::Chromium("Google Chrome"), &path, None)
        .unwrap();
    let side = mine.import_personal_side().unwrap();
    app.sort_pending_import(Some(&side)).unwrap();
    assert!(app
        .save_sorted_import(&[Some(Place::Personal), None], Some(&mut mine))
        .is_err());
    assert_eq!(org_imports(&work).len(), 1);

    let done = app.save_sorted_import(&[], Some(&mut mine)).unwrap();
    assert_eq!((done.to_work, done.to_personal), (2, 2));
    // Work wasn't sent again; Personal was, the second time only taken.
    assert_eq!(org_imports(&work).len(), 1);
    assert_eq!(sent(&personal.asked, "POST /api/ciphers/import").len(), 2);
}

#[test]
fn sorting_again_after_a_personal_part_failed_keeps_whats_left_of_it() {
    let work = StandIn::start(vec![], &[]);
    as_member(&mut work.sync.lock().unwrap(), true);
    let personal = StandIn::start(vec![], &[]);
    as_personal(&mut personal.sync.lock().unwrap());
    personal.refuse_after.lock().unwrap().push(Some(0));
    let work_sample = Sample::new(&work.url, &[], |s| as_member(s, true));
    let personal_sample = Sample::new(&personal.url, &[], as_personal);
    let mut app = work_sample.unlocked();
    let mut mine = personal_sample.unlocked();
    // Only what sorts by itself: no review, so the screen's Import sorts
    // and saves in one go, and again when it's tried again.
    let sure: String = MIXED
        .lines()
        .filter(|l| !l.starts_with("forum") && !l.starts_with("shop"))
        .map(|l| format!("{l}\r\n"))
        .collect();
    let path = work_sample.path("Chrome Passwords.csv");
    std::fs::write(&path, sure).unwrap();
    app.read_import(Format::Chromium("Google Chrome"), &path, None)
        .unwrap();
    let side = mine.import_personal_side().unwrap();
    assert!(app.sort_pending_import(Some(&side)).unwrap().is_empty());
    assert!(app.save_sorted_import(&[], Some(&mut mine)).is_err());

    assert!(app.sort_pending_import(Some(&side)).unwrap().is_empty());
    let done = app.save_sorted_import(&[], Some(&mut mine)).unwrap();
    assert_eq!((done.to_work, done.to_personal), (1, 1));
    assert_eq!(org_imports(&work).len(), 1);
    let sites: Vec<String> = sent(&personal.asked, "POST /api/ciphers/import")[1]["ciphers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| open(&user_key(), &c["login"]["uris"][0]["uri"]))
        .collect();
    assert_eq!(sites, ["https://www.netflix.example/"]);
}

#[test]
fn whats_left_of_a_personal_part_waits_for_its_own_account_unlocked() {
    let work = StandIn::start(vec![], &[]);
    as_member(&mut work.sync.lock().unwrap(), true);
    let personal = StandIn::start(vec![], &[]);
    as_personal(&mut personal.sync.lock().unwrap());
    // The personal account's first import saves one, then is refused.
    personal.refuse_after.lock().unwrap().push(Some(1));
    let before = personal.sync.lock().unwrap()["ciphers"]
        .as_array()
        .unwrap()
        .len();
    let work_sample = Sample::new(&work.url, &[], |s| as_member(s, true));
    let personal_sample = Sample::new(&personal.url, &[], as_personal);
    let mut app = work_sample.unlocked();
    let mut mine = personal_sample.unlocked();
    let path = work_sample.path("Chrome Passwords.csv");
    std::fs::write(&path, MIXED).unwrap();
    app.read_import(Format::Chromium("Google Chrome"), &path, None)
        .unwrap();
    let side = mine.import_personal_side().unwrap();
    app.sort_pending_import(Some(&side)).unwrap();
    // Netflix, the forum, and the shop to Personal; the work login to Work.
    let both_personal = [Some(Place::Personal), Some(Place::Personal)];
    assert!(app
        .save_sorted_import(&both_personal, Some(&mut mine))
        .is_err());

    // Locked now: what's left waits, and nothing is sent.
    mine.lock();
    let waiting = app.save_sorted_import(&[], Some(&mut mine)).unwrap_err();
    assert!(waiting.to_string().contains(PERSONAL_EMAIL), "{waiting}");
    assert!(app.save_sorted_import(&[], None).is_err());
    assert_eq!(sent(&personal.asked, "POST /api/ciphers/import").len(), 1);

    // Unlocked: the rest goes there, once, and Work isn't sent again.
    mine.unlock(&personal_sample.password).unwrap();
    app.save_sorted_import(&[], Some(&mut mine)).unwrap();
    assert_eq!(sent(&personal.asked, "POST /api/ciphers/import").len(), 2);
    let after = personal.sync.lock().unwrap()["ciphers"]
        .as_array()
        .unwrap()
        .len();
    assert_eq!(
        after - before,
        3,
        "netflix, the forum, and the shop, each once"
    );
    assert_eq!(org_imports(&work).len(), 1);
}

#[test]
fn a_login_in_the_own_folder_doesnt_make_its_site_work() {
    use base64::Engine;
    let key = base64::engine::general_purpose::STANDARD
        .decode(
            stand_in::core_vectors()["keys"]["organizationKey"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
    let key = passbundle_core::crypto::SymmetricKey::from_bytes(&key).unwrap();
    // A forum login, sorted into the person's own folder before.
    let with_forum = |sync: &mut Value| {
        as_member(sync, true);
        for c in sync["ciphers"].as_array_mut().unwrap() {
            if c["id"] == stand_in::OFFICE_WIFI {
                let uri = key.encrypt_str("https://forum.example.org/").to_string();
                c["login"]["uris"] = json!([{ "uri": uri, "match": null }]);
            }
        }
    };
    let asked_about_the_forum = |edit: &dyn Fn(&mut Value)| {
        let sample = Sample::new("https://vault.example.test", &[], edit);
        let mut app = sample.unlocked();
        let path = sample.path("Chrome Passwords.csv");
        std::fs::write(&path, MIXED).unwrap();
        app.read_import(Format::Chromium("Google Chrome"), &path, None)
            .unwrap();
        let rows = app.sort_pending_import(None).unwrap();
        rows.iter().any(|r| r.site == "forum.example.org")
    };
    assert!(asked_about_the_forum(&with_forum));
    // In one of the organization's own shared folders too, it's Work.
    assert!(!asked_about_the_forum(&|sync| {
        with_forum(sync);
        for c in sync["ciphers"].as_array_mut().unwrap() {
            if c["id"] == stand_in::OFFICE_WIFI {
                c["collectionIds"] = json!([IT, "9c3d4e5f-6071-4829-9ab0-c1d2e3f40516"]);
            }
        }
    }));
}

#[test]
fn without_the_own_folder_nothing_is_sorted_or_sent() {
    let it = StandIn::start(vec![], &[]);
    as_member(&mut it.sync.lock().unwrap(), false);
    let sample = Sample::new(&it.url, &[], |s| as_member(s, false));
    let mut app = sample.unlocked();
    assert_eq!(app.import_sorting().unwrap().own_folder, None);
    let path = sample.path("Chrome Passwords.csv");
    std::fs::write(&path, MIXED).unwrap();
    app.read_import(Format::Chromium("Google Chrome"), &path, None)
        .unwrap();
    let refused = app.sort_pending_import(None).unwrap_err();
    assert!(
        refused
            .to_string()
            .starts_with("Your folder in your organization isn't ready yet."),
        "{refused}"
    );
    assert!(app.save_sorted_import(&[], None).is_err());
    assert!(sent(&it.asked, "POST /api/ciphers/import").is_empty());
}
