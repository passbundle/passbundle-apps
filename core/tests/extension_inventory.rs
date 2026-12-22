//! The browser extensions on a computer, for the organizations that see
//! them (meta repo DESIGN.md, "Browser extension management"), on made-up
//! profiles in throwaway folders (the browsers crate's fixtures), from the
//! vectors' sample vault, signed in to a stand-in for the server on this
//! computer that says which organizations see the computer and keeps what
//! it's sent. Never a real browser profile.
//!
//! Work and other profiles (another profile's name and email never sent),
//! every profile on a computer the install command set up and work profiles
//! only elsewhere (the others not even read), nothing sent while no
//! organization sees it, sent once and again only when it changes, the
//! organizations that see it change, or a day passes, across a restart, a
//! damaged file sent as an incomplete read, each read counted past the last
//! one the server has, and a server without it asked no more.
#![cfg(not(any(target_os = "android", target_os = "ios")))]

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use passbundle_browsers::fixtures::{
    extensions_read_under, ChromiumExtension, ChromiumProfile, FirefoxAddOn, FirefoxProfile,
    Fixture,
};
use passbundle_browsers::{Browser, Platform};
use passbundle_core::app::App;
use passbundle_core::extension_inventory::{report, Here, Source, MOST_PROFILES};
use passbundle_core::secrets::{MemorySecretStore, SecretStore};
use passbundle_core::store::{Settings, Store};
use serde_json::{json, Value};

const PLATFORMS: [Platform; 3] = [Platform::Windows, Platform::Mac, Platform::Linux];
/// The sample vault's organization, and its own email.
const ORG: &str = "8f9a7c1e-3b2d-4e5f-9a8b-7c6d5e4f3a2b";
const EMAIL: &str = "ana.lopez@example.test";
const LASTPASS: &str = "hdokiejnpimakedhajhdlcegeplioahd";
const UBLOCK_LITE: &str = "ddkjiahejlhfcafbddmgiahcphecmpfh";
const COUPONS: &str = "ponmlkjihgfedcbaponmlkjihgfedcba";
const SSO: &str = "aaaabbbbccccddddeeeeffffgggghhhh";

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors/core-v1.json")).unwrap()
}

/// What the stand-in says, and what it was sent.
#[derive(Default)]
struct Said {
    /// `seen-by`'s organizations, by id and name; None answers 404, as a
    /// server without it does.
    seen_by: Option<Vec<(String, String)>>,
    /// Whether it keeps a report.
    keeps: bool,
    /// The count of a newer read it says it has instead.
    newer: Option<i64>,
    /// How many times `seen-by` was asked.
    asked: usize,
    /// Each report, as sent.
    reports: Vec<Value>,
}

type Shared = Arc<Mutex<Said>>;

/// A stand-in for the server: a session for the refresh token, the sample
/// vault's sync (its organization, Contoso, at the email domain
/// contoso.test; or, `personal`, in no organization, with only its own
/// items), and the inventory's routes.
fn stand_in(said: Shared, personal: bool) -> String {
    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let url = format!("http://{}", server.server_addr().to_ip().unwrap());
    let mut sync = vectors()["sync"].clone();
    sync["profile"]["organizations"][0]["keykeeperEmailDomains"] = json!(["contoso.test"]);
    if personal {
        sync["profile"]["organizations"] = json!([]);
        sync["collections"] = json!([]);
        sync["policies"] = json!([]);
        let own: Vec<Value> = sync["ciphers"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|c| c["organizationId"].is_null())
            .cloned()
            .collect();
        sync["ciphers"] = json!(own);
    }
    std::thread::spawn(move || {
        for mut request in server.incoming_requests() {
            let path = request.url().to_owned();
            let put = request.method() == &tiny_http::Method::Put;
            let mut body = String::new();
            request.as_reader().read_to_string(&mut body).unwrap();
            let mut state = said.lock().unwrap();
            let (status, answer) = if path == "/identity/connect/token" {
                (
                    200,
                    json!({ "access_token": "a.b.c", "expires_in": 3600, "refresh_token": "next", "token_type": "Bearer" }),
                )
            } else if path.starts_with("/api/sync") {
                (200, sync.clone())
            } else if path == "/api/keykeeper/extension-inventory/seen-by" {
                state.asked += 1;
                match &state.seen_by {
                    Some(orgs) => {
                        let data: Vec<Value> = orgs
                            .iter()
                            .map(|(id, name)| json!({ "id": id, "name": name }))
                            .collect();
                        (200, json!({ "object": "list", "data": data }))
                    }
                    None => (404, json!({})),
                }
            } else if path == "/api/keykeeper/extension-inventory" && put {
                state.reports.push(serde_json::from_str(&body).unwrap());
                (
                    200,
                    json!({
                        "object": "keykeeperExtensionInventory",
                        "kept": state.keeps,
                        "newer": state.newer,
                        "alerts": 0,
                    }),
                )
            } else {
                (404, json!({}))
            };
            drop(state);
            let _ = request.respond(
                tiny_http::Response::from_string(answer.to_string())
                    .with_status_code(status)
                    .with_header(
                        tiny_http::Header::from_bytes("Content-Type", "application/json").unwrap(),
                    ),
            );
        }
    });
    url
}

/// The sample vault kept in a folder, signed in to `server`.
struct Sample {
    dir: PathBuf,
    password: String,
    secrets: Arc<MemorySecretStore>,
}

impl Sample {
    fn new(server: &str) -> Sample {
        let v = vectors();
        let pre = &v["account"]["pbkdf2"]["prelogin"];
        let dir = std::env::temp_dir().join(format!(
            "pb-core-extensions-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let store = Store::new(&dir);
        store
            .save_settings(&Settings {
                server: server.into(),
                email: EMAIL.into(),
                kdf: 0,
                kdf_iterations: pre["kdfIterations"].as_u64().unwrap() as u32,
                kdf_memory: None,
                kdf_parallelism: None,
                device_identifier: "d".into(),
            })
            .unwrap();
        store.save_sync(&v["sync"].to_string()).unwrap();
        let secrets = Arc::new(MemorySecretStore::default());
        assert!(secrets.keep(server, EMAIL, "kept-refresh-token"));
        Sample {
            dir,
            password: v["account"]["password"].as_str().unwrap().into(),
            secrets,
        }
    }

    /// The app, unlocked, looking at `computer`'s browsers.
    fn unlocked(&self, computer: &Source) -> App {
        let mut app = App::open(Store::new(&self.dir), Box::new(self.secrets.clone()));
        app.watch_extensions(Some(computer.clone()));
        app.unlock(&self.password).unwrap();
        app
    }

    fn store(&self) -> Store {
        Store::new(&self.dir)
    }
}

impl Drop for Sample {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Where the app looks: the fixture's made-up browsers, every profile when
/// `managed`, on a computer named TEST-PC.
fn looking_at(fixture: &Fixture, managed: bool) -> Source {
    let home = fixture.home.clone();
    Arc::new(move || {
        Some(Here {
            home: home.clone(),
            every_profile: managed,
            computer: Some("TEST-PC".into()),
        })
    })
}

/// A computer with Chrome's default profile (signed in to nothing), its
/// Work profile (signed in with the account's email), its Home profile
/// (another account), Edge's profile signed in at Contoso's domain, and
/// Firefox's default profile, each with extensions.
fn computer(platform: Platform) -> Fixture {
    let fixture = Fixture::new(platform);
    let default = fixture.chromium(ChromiumProfile::new(Browser::Chrome, "Default", "Person 1"));
    fixture.chromium_extensions(
        &default,
        &[ChromiumExtension::new(
            UBLOCK_LITE,
            "uBlock Origin Lite",
            "2025.1.1",
        )],
    );
    let work = fixture.chromium(ChromiumProfile {
        email: Some(EMAIL),
        ..ChromiumProfile::new(Browser::Chrome, "Profile 1", "Work")
    });
    fixture.chromium_extensions(
        &work,
        &[
            ChromiumExtension::new(LASTPASS, "LastPass: Free Password Manager", "4.150.0")
                .permissions(&["tabs", "scripting"])
                .hosts(&["<all_urls>"]),
            ChromiumExtension::new(SSO, "Contoso Single Sign-On", "1.0").location(9, false),
        ],
    );
    let home = fixture.chromium(ChromiumProfile {
        email: Some("ana.home@mail.example.test"),
        ..ChromiumProfile::new(Browser::Chrome, "Profile 2", "Home stuff")
    });
    fixture.chromium_extensions(
        &home,
        &[ChromiumExtension::new(COUPONS, "Coupon Helper", "3.0").location(2, false)],
    );
    let edge = fixture.chromium(ChromiumProfile {
        email: Some("ana.lopez@contoso.test"),
        ..ChromiumProfile::new(Browser::Edge, "Default", "Contoso")
    });
    fixture.chromium_extensions(
        &edge,
        &[ChromiumExtension::new(
            UBLOCK_LITE,
            "uBlock Origin Lite",
            "2025.1.1",
        )],
    );
    let firefox = fixture.firefox(FirefoxProfile {
        default: true,
        email: Some("ana.home@mail.example.test"),
        ..FirefoxProfile::new("abc.default-release", "default-release")
    });
    fixture.firefox_add_ons(
        &firefox,
        &[FirefoxAddOn::new(
            "support@lastpass.com",
            "LastPass",
            "4.150.0",
        )],
    );
    fixture
}

fn contoso() -> Option<Vec<(String, String)>> {
    Some(vec![(ORG.to_owned(), "Contoso".to_owned())])
}

fn said(seen_by: Option<Vec<(String, String)>>, keeps: bool) -> Shared {
    Arc::new(Mutex::new(Said {
        seen_by,
        keeps,
        ..Said::default()
    }))
}

fn reports(said: &Shared) -> Vec<Value> {
    said.lock().unwrap().reports.clone()
}

fn asked(said: &Shared) -> usize {
    said.lock().unwrap().asked
}

/// A profile in a report, by its browser and whether it's work, and its
/// extensions' ids.
fn listed(report: &Value) -> Vec<(String, bool, Option<String>, Vec<String>)> {
    report["profiles"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| {
            (
                p["browser"].as_str().unwrap().to_owned(),
                p["work"].as_bool().unwrap(),
                p["name"].as_str().map(str::to_owned),
                p["extensions"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|e| e["id"].as_str().unwrap().to_owned())
                    .collect(),
            )
        })
        .collect()
}

#[test]
fn every_profile_on_a_managed_computer_and_only_work_profiles_named() {
    for platform in PLATFORMS {
        let fixture = computer(platform);
        let shared = said(contoso(), true);
        let sample = Sample::new(&stand_in(shared.clone(), false));
        let mut app = sample.unlocked(&looking_at(&fixture, true));
        app.sync().unwrap();

        let sent = reports(&shared);
        assert_eq!(sent.len(), 1, "{platform:?}");
        let report = &sent[0];
        assert_eq!(report["computer"], "TEST-PC");
        let mut profiles = listed(report);
        profiles.sort();
        let ids = |list: &[&str]| list.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            profiles,
            [
                // Chrome's default profile, signed in to nothing: another profile.
                ("chrome".to_owned(), false, None, ids(&[UBLOCK_LITE])),
                // Signed in to another account: another profile, unnamed.
                ("chrome".to_owned(), false, None, ids(&[COUPONS])),
                // Signed in with the account's email: work, by its name.
                (
                    "chrome".to_owned(),
                    true,
                    Some("Work".to_owned()),
                    ids(&[SSO, LASTPASS])
                ),
                // Signed in at Contoso's domain: work.
                (
                    "edge".to_owned(),
                    true,
                    Some("Contoso".to_owned()),
                    ids(&[UBLOCK_LITE])
                ),
                (
                    "firefox".to_owned(),
                    false,
                    None,
                    ids(&["support@lastpass.com"])
                ),
            ],
            "{platform:?}"
        );
        // Another profile is never named, and nobody's email goes.
        for profile in report["profiles"].as_array().unwrap() {
            if profile["work"] == false {
                let mut keys: Vec<&str> = profile
                    .as_object()
                    .unwrap()
                    .keys()
                    .map(String::as_str)
                    .collect();
                keys.sort_unstable();
                assert_eq!(keys, ["browser", "extensions", "work"]);
            }
        }
        let text = report.to_string();
        for never in [
            "Home stuff",
            "Person 1",
            "default-release",
            "ana.home",
            EMAIL,
            "contoso.test",
            "Profile 2",
        ] {
            assert!(!text.contains(never), "{never} was sent: {text}");
        }
        // Each extension with its fields and flags.
        let work = report["profiles"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["name"] == "Work")
            .unwrap();
        let lastpass = work["extensions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["id"] == LASTPASS)
            .unwrap();
        assert_eq!(
            lastpass,
            &json!({
                "id": LASTPASS,
                "name": "LastPass: Free Password Manager",
                "version": "4.150.0",
                "source": "store",
                "enabled": true,
                "permissions": ["scripting", "tabs"],
                "hosts": ["<all_urls>"],
                "flags": ["passwordManager", "allSites", "everyPage"],
            })
        );
        let (names, every_profile) = app.extension_inventory_seen_by();
        assert_eq!((names, every_profile), (&["Contoso".to_owned()][..], true));
    }
}

#[test]
fn only_work_profiles_on_a_computer_nobody_manages_and_the_others_never_read() {
    let fixture = computer(Platform::Linux);
    let shared = said(contoso(), true);
    let sample = Sample::new(&stand_in(shared.clone(), false));
    let mut app = sample.unlocked(&looking_at(&fixture, false));
    app.sync().unwrap();
    let sent = reports(&shared);
    assert_eq!(sent.len(), 1);
    let mut profiles = listed(&sent[0]);
    profiles.sort();
    assert_eq!(
        profiles
            .iter()
            .map(|(browser, work, name, _)| (browser.as_str(), *work, name.as_deref()))
            .collect::<Vec<_>>(),
        [
            ("chrome", true, Some("Work")),
            ("edge", true, Some("Contoso"))
        ]
    );
    // Only the two work profiles' extensions were read: Chrome's Work
    // profile and Edge's.
    let read = extensions_read_under(&fixture.root);
    assert_eq!(read.len(), 2, "{read:?}");
    for dir in &read {
        let name = dir.file_name().unwrap().to_string_lossy().into_owned();
        let browser = dir.parent().unwrap().to_string_lossy().into_owned();
        assert!(
            (name == "Profile 1" && browser.ends_with("google-chrome"))
                || (name == "Default" && browser.ends_with("microsoft-edge")),
            "{dir:?}"
        );
    }
    assert!(!app.extension_inventory_seen_by().1);
}

#[test]
fn nothing_is_read_or_sent_while_no_organization_sees_it() {
    let fixture = computer(Platform::Linux);
    // The organization has it off: asked, and nothing read or sent.
    let shared = said(Some(vec![]), true);
    let sample = Sample::new(&stand_in(shared.clone(), false));
    let mut app = sample.unlocked(&looking_at(&fixture, true));
    app.sync().unwrap();
    assert_eq!(asked(&shared), 1);
    assert!(reports(&shared).is_empty());
    assert!(app.extension_inventory_seen_by().0.is_empty());
    assert!(extensions_read_under(&fixture.root).is_empty());

    // An account in no organization: not even asked.
    let fixture = computer(Platform::Linux);
    let shared = said(contoso(), true);
    let sample = Sample::new(&stand_in(shared.clone(), true));
    let mut app = sample.unlocked(&looking_at(&fixture, true));
    app.sync().unwrap();
    assert_eq!(asked(&shared), 0);
    assert!(reports(&shared).is_empty());
    assert!(extensions_read_under(&fixture.root).is_empty());
}

#[test]
fn sent_once_and_again_only_when_it_changes_or_a_day_passes_even_after_a_restart() {
    let fixture = computer(Platform::Linux);
    let source = looking_at(&fixture, true);
    let shared = said(contoso(), true);
    let sample = Sample::new(&stand_in(shared.clone(), false));
    let mut app = sample.unlocked(&source);
    app.sync().unwrap();
    assert_eq!((asked(&shared), reports(&shared).len()), (1, 1));
    let (sent_fingerprint, _) = sample.store().extension_inventory_sent().unwrap();

    // Within the hour: not looked at again.
    app.sync().unwrap();
    assert_eq!((asked(&shared), reports(&shared).len()), (1, 1));

    // Looked at again, the same: not sent again.
    app.watch_extensions(Some(source.clone()));
    app.sync().unwrap();
    assert_eq!((asked(&shared), reports(&shared).len()), (2, 1));

    // Nor after a restart: what was sent is kept in the account's folder.
    drop(app);
    let mut app = sample.unlocked(&source);
    app.sync().unwrap();
    assert_eq!((asked(&shared), reports(&shared).len()), (3, 1));

    // A new extension in a profile: sent.
    let work = fixture
        .home
        .app_data
        .join("google-chrome")
        .join("Profile 1");
    fixture.chromium_extensions(
        &work,
        &[ChromiumExtension::new(COUPONS, "Coupon Helper", "3.0").location(2, false)],
    );
    app.watch_extensions(Some(source.clone()));
    app.sync().unwrap();
    assert_eq!(reports(&shared).len(), 2);
    let (fingerprint, _) = sample.store().extension_inventory_sent().unwrap();
    assert_ne!(fingerprint, sent_fingerprint);

    // A day after the last, the same: sent again.
    let day_ago = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        - 24 * 60 * 60;
    let revision = sample.store().extension_inventory_revision();
    sample
        .store()
        .save_extension_inventory_sent(&fingerprint, day_ago, revision)
        .unwrap();
    app.watch_extensions(Some(source.clone()));
    app.sync().unwrap();
    let sent = reports(&shared);
    assert_eq!(sent.len(), 3);
    let without_count = |r: &Value| {
        let mut r = r.clone();
        r.as_object_mut().unwrap().remove("revision");
        r
    };
    assert_eq!(without_count(&sent[1]), without_count(&sent[2]));
    // Each read counted past the last.
    let counts: Vec<i64> = sent
        .iter()
        .map(|r| r["revision"].as_i64().unwrap())
        .collect();
    assert!(counts.windows(2).all(|w| w[0] < w[1]), "{counts:?}");
    assert!(sent.iter().all(|r| r["complete"] == true));
}

/// Another organization comes to see the computer: the same read goes
/// again, for both, since the server keeps one only for the organizations it
/// was sent for.
#[test]
fn sent_again_when_the_organizations_that_see_it_change() {
    let fixture = computer(Platform::Linux);
    let source = looking_at(&fixture, true);
    let shared = said(contoso(), true);
    let sample = Sample::new(&stand_in(shared.clone(), false));
    let mut app = sample.unlocked(&source);
    app.sync().unwrap();
    assert_eq!(reports(&shared).len(), 1);
    shared.lock().unwrap().seen_by = Some(vec![
        (ORG.to_owned(), "Contoso".to_owned()),
        (
            "1c2d3e4f-0000-4000-8000-00000000f00d".to_owned(),
            "Fabrikam".to_owned(),
        ),
    ]);
    app.watch_extensions(Some(source.clone()));
    app.sync().unwrap();
    assert_eq!(reports(&shared).len(), 2);
    assert_eq!(
        reports(&shared)[0]["profiles"],
        reports(&shared)[1]["profiles"]
    );
}

/// A file that can't be read makes the report say it's incomplete, never
/// that the profile has no extensions; restored, the next look sends the
/// whole read.
#[test]
fn a_damaged_file_is_sent_as_an_incomplete_read() {
    let fixture = computer(Platform::Linux);
    let source = looking_at(&fixture, true);
    let shared = said(contoso(), true);
    let sample = Sample::new(&stand_in(shared.clone(), false));
    let mut app = sample.unlocked(&source);
    app.sync().unwrap();
    let firefox = fixture
        .home
        .home
        .join(".mozilla")
        .join("firefox")
        .join("Profiles")
        .join("abc.default-release");
    let kept = std::fs::read(firefox.join("extensions.json")).unwrap();
    std::fs::write(firefox.join("extensions.json"), "{ damaged").unwrap();
    app.watch_extensions(Some(source.clone()));
    app.sync().unwrap();
    std::fs::write(firefox.join("extensions.json"), &kept).unwrap();
    app.watch_extensions(Some(source.clone()));
    app.sync().unwrap();
    let sent = reports(&shared);
    assert_eq!(sent.len(), 3);
    assert_eq!(
        sent.iter()
            .map(|r| r["complete"].clone())
            .collect::<Vec<_>>(),
        [json!(true), json!(false), json!(true)]
    );
    let firefox_listed = |r: &Value| {
        r["profiles"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["browser"] == "firefox")
            .unwrap()["extensions"]
            .as_array()
            .unwrap()
            .len()
    };
    assert_eq!(
        sent.iter().map(firefox_listed).collect::<Vec<_>>(),
        [1, 0, 1]
    );
}

/// The server has a newer read from here than the one sent: the next look
/// counts from the server's and sends again.
#[test]
fn a_newer_read_on_the_server_is_counted_from() {
    let fixture = computer(Platform::Linux);
    let source = looking_at(&fixture, true);
    let shared = said(contoso(), true);
    let far_ahead = 4_102_444_800_000; // 2100
    shared.lock().unwrap().newer = Some(far_ahead);
    let sample = Sample::new(&stand_in(shared.clone(), false));
    let mut app = sample.unlocked(&source);
    app.sync().unwrap();
    assert!(sample.store().extension_inventory_sent().is_none());
    assert_eq!(sample.store().extension_inventory_revision(), far_ahead);
    shared.lock().unwrap().newer = None;
    app.watch_extensions(Some(source.clone()));
    app.sync().unwrap();
    let sent = reports(&shared);
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[1]["revision"], json!(far_ahead + 1));
    assert!(sample.store().extension_inventory_sent().is_some());
}

/// More profiles than a report takes: the work ones go first, and the read
/// says it was cut.
#[test]
fn past_fifty_profiles_the_read_is_incomplete() {
    let fixture = Fixture::new(Platform::Linux);
    for n in 0..MOST_PROFILES {
        fixture.chromium(ChromiumProfile::new(
            Browser::Chrome,
            &format!("Profile {n}"),
            &format!("Person {n}"),
        ));
    }
    let here = Here {
        home: fixture.home.clone(),
        every_profile: true,
        computer: Some("TEST-PC".into()),
    };
    let fifty = report(&here, EMAIL, &[]);
    assert_eq!(fifty["profiles"].as_array().unwrap().len(), MOST_PROFILES);
    assert_eq!(fifty["complete"], true);
    fixture.chromium(ChromiumProfile {
        email: Some(EMAIL),
        ..ChromiumProfile::new(Browser::Chrome, "Profile 99", "Work")
    });
    let more = report(&here, EMAIL, &[]);
    let profiles = more["profiles"].as_array().unwrap();
    assert_eq!(profiles.len(), MOST_PROFILES);
    assert_eq!(more["complete"], false);
    assert_eq!(profiles[0]["name"], "Work");
}

#[test]
fn a_server_without_it_is_asked_no_more_this_unlock_and_a_refusal_forgets_what_was_sent() {
    let fixture = computer(Platform::Linux);
    let source = looking_at(&fixture, true);
    let shared = said(None, true);
    let sample = Sample::new(&stand_in(shared.clone(), false));
    let mut app = sample.unlocked(&source);
    app.sync().unwrap();
    app.watch_extensions(Some(source.clone()));
    app.sync().unwrap();
    assert_eq!((asked(&shared), reports(&shared).len()), (1, 0));
    // Locked and unlocked again: asked again.
    app.lock();
    app.unlock(&sample.password).unwrap();
    app.sync().unwrap();
    assert_eq!(asked(&shared), 2);

    // Turned off as it was sent: nothing kept, so nothing remembered.
    let fixture = computer(Platform::Linux);
    let shared = said(contoso(), false);
    let sample = Sample::new(&stand_in(shared.clone(), false));
    let mut app = sample.unlocked(&looking_at(&fixture, true));
    app.sync().unwrap();
    assert_eq!(reports(&shared).len(), 1);
    assert!(sample.store().extension_inventory_sent().is_none());
    assert!(app.extension_inventory_seen_by().0.is_empty());
}
