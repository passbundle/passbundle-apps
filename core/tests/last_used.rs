//! When each login was last used, between two of an account's devices
//! (meta DESIGN.md, "When a login was last used"), against a stand-in for
//! the server (tests/support/stand_in.rs), which keeps the account's days as
//! the server does: one encrypted blob it can't read. Each device notes its
//! own uses, once a day per login; each sync merges its days with the
//! server's copy, item by item, and writes them back only when the server's
//! copy lacks something. Nothing about an item is ever saved to the item.

use passbundle_core::expiration::Date;
use serde_json::{json, Value};

#[path = "support/stand_in.rs"]
mod stand_in;
use stand_in::{open, user_key, Sample, StandIn, BACKUP, GATE, MAIL, OFFICE_WIFI};

const LAST_USED: &str = "/api/keykeeper/last-used";

/// The days the server keeps, opened with the account's key.
fn on_server(server: &StandIn) -> Value {
    let data = server.last_used.lock().unwrap().clone().expect("saved");
    serde_json::from_str(&open(&user_key(), &json!(data))).unwrap()
}

/// How many times the days were saved to the server.
fn saves(server: &StandIn) -> usize {
    server
        .asked
        .lock()
        .unwrap()
        .iter()
        .filter(|(asked, _)| asked == &format!("PUT {LAST_USED}"))
        .count()
}

/// Whether anything was saved to an item, or sent about one.
fn items_touched(server: &StandIn) -> Vec<String> {
    server
        .asked
        .lock()
        .unwrap()
        .iter()
        .map(|(asked, _)| asked.clone())
        .filter(|asked| asked.contains("/api/ciphers") || asked.contains("/events"))
        .collect()
}

#[test]
fn each_devices_days_reach_the_server_and_the_other_device() {
    let server = StandIn::start(vec![], &[]);
    let (laptop, phone) = (
        Sample::new(&server.url, &[], |_| {}),
        Sample::new(&server.url, &[], |_| {}),
    );
    let (mut on_laptop, mut on_phone) = (laptop.unlocked(), phone.unlocked());
    // The laptop copies Mail's password; the phone opens Backup's website.
    on_laptop.value_to_copy(MAIL, "password").unwrap();
    on_phone.opened_website(BACKUP);
    let today = Date::today();
    assert_eq!(
        on_laptop.last_used(MAIL),
        Some((Some(today), "Today".to_owned()))
    );
    assert_eq!(
        on_laptop.last_used(BACKUP),
        Some((None, "Not used yet".to_owned()))
    );

    on_laptop.sync().unwrap();
    on_phone.sync().unwrap();
    on_laptop.sync().unwrap();
    for app in [&on_laptop, &on_phone] {
        assert_eq!(app.last_used(MAIL), Some((Some(today), "Today".to_owned())));
        assert_eq!(
            app.last_used(BACKUP),
            Some((Some(today), "Today".to_owned()))
        );
        // The organization's login nobody used here, and a note, which
        // isn't a login.
        assert_eq!(
            app.last_used(OFFICE_WIFI),
            Some((None, "Not used yet".to_owned()))
        );
        assert_eq!(app.last_used(GATE), None);
    }
    let days = on_server(&server);
    let mut items = serde_json::Map::new();
    items.insert(MAIL.into(), today.iso().into());
    items.insert(BACKUP.into(), today.iso().into());
    assert_eq!(days["type"], "passbundle.last-used");
    assert_eq!(days["items"], Value::Object(items));
    assert_eq!(days["since"], today.iso());
    // Each device wrote what the server's copy lacked: the laptop its day,
    // then the phone the two together. The laptop's last sync found them all.
    assert_eq!(saves(&server), 2);
    assert_eq!(items_touched(&server), [] as [String; 0]);
}

#[test]
fn a_second_use_the_same_day_and_a_sync_with_nothing_new_send_nothing() {
    let server = StandIn::start(vec![], &[]);
    let sample = Sample::new(&server.url, &[], |_| {});
    let mut app = sample.unlocked();
    app.value_to_copy(MAIL, "password").unwrap();
    app.sync().unwrap();
    assert_eq!(saves(&server), 1);

    // The same login again today, copied and opened: nothing new.
    app.value_to_copy(MAIL, "password").unwrap();
    app.opened_website(MAIL);
    app.sync().unwrap();
    assert_eq!(saves(&server), 1);

    // Viewing it, revealing its password, and copying its username aren't
    // using it.
    assert!(app.vault().unwrap().item(BACKUP).is_some());
    app.value(BACKUP, "password").unwrap();
    app.value_to_copy(BACKUP, "username").unwrap();
    assert_eq!(
        app.last_used(BACKUP),
        Some((None, "Not used yet".to_owned()))
    );
    // Nor is anything done with an item that isn't a login.
    app.opened_website(GATE);
    app.sync().unwrap();
    assert_eq!(saves(&server), 1);
    assert_eq!(on_server(&server)["items"].as_object().unwrap().len(), 1);
    assert_eq!(items_touched(&server), [] as [String; 0]);
}

#[test]
fn the_first_sync_starts_the_counting_and_a_locked_vault_notes_nothing() {
    let server = StandIn::start(vec![], &[]);
    let sample = Sample::new(&server.url, &[], |_| {});
    let mut app = sample.unlocked();
    app.sync().unwrap();
    // Nothing used yet, but the day it started counting goes to the server,
    // for the other devices to count from too.
    let days = on_server(&server);
    assert_eq!(days["since"], Date::today().iso());
    assert_eq!(days["items"], json!({}));
    let (not_used, counting) = app.not_used();
    assert!(not_used.is_empty());
    assert_eq!(counting.since, Some(Date::today()));
    assert!(!counting.full);

    app.lock();
    app.opened_website(MAIL);
    assert_eq!(app.last_used(MAIL), None);
    app.unlock(&sample.password).unwrap();
    assert_eq!(app.last_used(MAIL), Some((None, "Not used yet".to_owned())));
}

#[test]
fn an_older_day_on_the_server_never_wins_over_a_later_one_here() {
    let server = StandIn::start(vec![], &[]);
    let sample = Sample::new(&server.url, &[], |_| {});
    let mut app = sample.unlocked();
    // Another device wrote Mail last used in March, and Backup in May,
    // counting since January.
    let theirs = json!({
        "type": "passbundle.last-used",
        "since": "2026-01-02",
        "items": { MAIL: "2026-03-02", BACKUP: "2026-05-04" },
    });
    *server.last_used.lock().unwrap() =
        Some(user_key().encrypt_str(&theirs.to_string()).to_string());
    app.value_to_copy(MAIL, "password").unwrap();
    app.sync().unwrap();
    let days = on_server(&server);
    assert_eq!(days["since"], "2026-01-02");
    assert_eq!(days["items"][MAIL], Date::today().iso());
    assert_eq!(days["items"][BACKUP], "2026-05-04");
    assert_eq!(
        app.last_used(BACKUP),
        Some((Date::parse_iso("2026-05-04"), "May 2026".to_owned()))
    );
}
