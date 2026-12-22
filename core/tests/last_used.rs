//! When each login was last used, between two of an account's devices
//! (meta DESIGN.md, "When a login was last used"), against a stand-in for
//! the server (tests/support/stand_in.rs), which keeps the account's days as
//! the server does: one encrypted blob it can't read. Each device notes its
//! own uses, once a day per login; each sync merges its days with the
//! server's copy, item by item, and writes them back only when the server's
//! copy lacks something. Nothing about an item is ever saved to the item.
//! A passkey sign-in counts as a use, as a fill does; a refused one doesn't.
//! Health's "Not used in the last 30, 90 or 180 days" reads the days back.

use passbundle_core::app::App;
use passbundle_core::expiration::Date;
use passbundle_core::last_used::Report;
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
    let today = Date::today();
    assert_eq!(days["since"], today.iso());
    assert_eq!(days["items"], json!({}));
    // Counted since today: counting's first week, so no span lists anything
    // yet, and each says when it started and that the list fills in.
    let reports = app.not_used();
    assert_eq!(
        reports.iter().map(|r| r.span).collect::<Vec<_>>(),
        [30, 90, 180]
    );
    for report in &reports {
        assert_eq!(report.since, Some(today));
        assert!(!report.full);
        assert!(report.settling);
        assert_eq!(
            report.heading,
            format!(
                "Counting started on {}. This list fills in after a week.",
                passbundle_core::last_used::month_day(today)
            )
        );
        assert!(listed(report).is_empty());
    }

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

/// This device keeps the days only as the server keeps them: the same
/// ciphertext, padded, which says nothing of which logins were used or how
/// many. Locked, nothing reads them; unlocked again, they're all there.
#[test]
fn this_device_keeps_only_the_servers_ciphertext() {
    let server = StandIn::start(vec![], &[]);
    let sample = Sample::new(&server.url, &[], |_| {});
    let mut app = sample.unlocked();
    app.value_to_copy(MAIL, "password").unwrap();
    let kept = || -> Value {
        serde_json::from_str(&std::fs::read_to_string(sample.path("last-used.json")).unwrap())
            .unwrap()
    };
    // Before any sync: already encrypted, at once.
    let before = kept();
    let text = before.to_string();
    assert!(
        !text.contains(MAIL) && !text.contains(&Date::today().iso()),
        "{text}"
    );
    assert!(before["sealed"].as_str().unwrap().starts_with("2."));

    app.sync().unwrap();
    let sealed = kept()["sealed"].clone();
    assert_eq!(
        sealed,
        json!(server.last_used.lock().unwrap().clone().unwrap())
    );
    let opened = open(&user_key(), &sealed);
    assert_eq!(opened.len() % 4096, 0);
    assert_eq!(
        serde_json::from_str::<Value>(&opened).unwrap()["items"][MAIL],
        Date::today().iso()
    );

    // Two more logins used: the same length on the server.
    let length = sealed.as_str().unwrap().len();
    app.opened_website(BACKUP);
    app.passkey_assert(BACKUP, "backup.example.test", &[7u8; 32], true)
        .unwrap();
    app.sync().unwrap();
    assert_eq!(saves(&server), 2);
    assert_eq!(
        server.last_used.lock().unwrap().clone().unwrap().len(),
        length
    );

    app.lock();
    assert_eq!(app.last_used(MAIL), None);
    app.unlock(&sample.password).unwrap();
    assert_eq!(
        app.last_used(MAIL),
        Some((Some(Date::today()), "Today".to_owned()))
    );
    assert_eq!(
        app.last_used(BACKUP),
        Some((Some(Date::today()), "Today".to_owned()))
    );
}

/// A report's logins, by id, each with its last day.
fn listed(report: &Report) -> Vec<(&str, Option<Date>)> {
    report
        .logins
        .iter()
        .map(|(id, day)| (id.as_str(), *day))
        .collect()
}

/// The report for a span.
fn span(app: &App, days: i64) -> Report {
    app.not_used().into_iter().find(|r| r.span == days).unwrap()
}

fn days_ago(days: i64) -> Date {
    Date::today().plus_days(-days).unwrap()
}

/// Sets when an item was made, as the server says it, in a sync.
fn made_on(sync: &mut Value, id: &str, day: Date) {
    for c in sync["ciphers"].as_array_mut().unwrap() {
        if c["id"] == id {
            c["creationDate"] = format!("{}T00:00:00.000Z", day.iso()).into();
        }
    }
}

#[test]
fn each_span_lists_what_wasnt_used_since_it_looks_back_to() {
    let server = StandIn::start(vec![], &[]);
    // Mail was made 50 days ago and never used; Backup and the office's
    // Wi-Fi were made long ago, Backup last used 120 days ago and the Wi-Fi
    // exactly 90.
    let made = |sync: &mut Value| {
        made_on(sync, MAIL, days_ago(50));
        made_on(sync, BACKUP, days_ago(400));
        made_on(sync, OFFICE_WIFI, days_ago(400));
    };
    made(&mut server.sync.lock().unwrap());
    let sample = Sample::new(&server.url, &[], made);
    let theirs = json!({
        "type": "passbundle.last-used",
        "since": days_ago(200).iso(),
        "items": { BACKUP: days_ago(120).iso(), OFFICE_WIFI: days_ago(90).iso() },
    });
    *server.last_used.lock().unwrap() =
        Some(user_key().encrypt_str(&theirs.to_string()).to_string());
    let mut app = sample.unlocked();
    app.sync().unwrap();

    // Counted for 200 days: every span is whole.
    let thirty = span(&app, 30);
    assert!(thirty.full);
    assert!(!thirty.settling);
    assert_eq!(thirty.heading, "Not used in the last 30 days");
    assert_eq!(
        listed(&thirty),
        [
            (BACKUP, Some(days_ago(120))),
            (MAIL, None),
            (OFFICE_WIFI, Some(days_ago(90)))
        ]
    );
    // 90, the one shown first: Mail is younger than the span, and the Wi-Fi
    // was used on the very day it looks back to.
    let ninety = span(&app, 90);
    assert_eq!(ninety.heading, "Not used in the last 90 days");
    assert_eq!(listed(&ninety), [(BACKUP, Some(days_ago(120)))]);
    let half_year = span(&app, 180);
    assert_eq!(half_year.heading, "Not used in the last 180 days");
    assert!(listed(&half_year).is_empty());
    assert_eq!(passbundle_core::last_used::DEFAULT_SPAN, 90);
}

#[test]
fn a_passkey_sign_in_is_a_use_and_a_refused_one_isnt() {
    let server = StandIn::start(vec![], &[]);
    let sample = Sample::new(&server.url, &[], |_| {});
    let mut app = sample.unlocked();
    let hash = [7u8; 32];
    // Refused: another site's, and a login with no passkey.
    assert!(app
        .passkey_assert(BACKUP, "another.example.test", &hash, true)
        .is_err());
    assert!(app
        .passkey_assert(MAIL, "backup.example.test", &hash, true)
        .is_err());
    assert_eq!(
        app.last_used(BACKUP),
        Some((None, "Not used yet".to_owned()))
    );
    assert_eq!(app.last_used(MAIL), Some((None, "Not used yet".to_owned())));
    // Signed in with Backup service's passkey: today.
    app.passkey_assert(BACKUP, "backup.example.test", &hash, true)
        .unwrap();
    assert_eq!(
        app.last_used(BACKUP),
        Some((Some(Date::today()), "Today".to_owned()))
    );
    assert_eq!(app.last_used(MAIL), Some((None, "Not used yet".to_owned())));
    app.sync().unwrap();
    assert_eq!(on_server(&server)["items"][BACKUP], Date::today().iso());
    assert_eq!(items_touched(&server), [] as [String; 0]);
}

/// A use iOS's AutoFill noted beside the app, in a file this sync can't read
/// (here, while its permissions shut everyone out): it isn't lost. The sync
/// leaves the file, and the next one takes the day in and removes it.
#[cfg(unix)]
#[test]
fn a_fill_this_sync_cant_read_comes_in_at_the_next() {
    use std::os::unix::fs::PermissionsExt;
    let server = StandIn::start(vec![], &[]);
    let sample = Sample::new(&server.url, &[], |_| {});
    let mut app = sample.unlocked();
    let today = Date::today();
    passbundle_core::store::Store::new(sample.path(""))
        .note_beside(MAIL, today, &user_key())
        .unwrap();
    let file = std::fs::read_dir(sample.path("last-used-beside"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o000)).unwrap();
    // Someone who reads anything anyway (root) can't make this failure.
    if std::fs::read_to_string(&file).is_ok() {
        return;
    }
    app.sync().unwrap();
    assert!(file.exists(), "a file this sync couldn't read stays");
    assert_eq!(app.last_used(MAIL), Some((None, "Not used yet".to_owned())));

    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    app.sync().unwrap();
    assert_eq!(app.last_used(MAIL), Some((Some(today), "Today".to_owned())));
    assert!(!file.exists(), "taken in, then removed");
    assert_eq!(on_server(&server)["items"][MAIL], today.iso());
}
