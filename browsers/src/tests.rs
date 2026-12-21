//! The browsers' own layouts and encryption, on made-up profiles with known
//! fake passwords in throwaway folders (fixtures.rs). Every platform's layout
//! is tested on every computer; Windows' real data protection only on
//! Windows. No test looks at a real profile.

use std::collections::BTreeMap;
use std::path::Path;

use serde_json::{json, Value};

use crate::fixtures::{
    ChromiumProfile, Fake, FirefoxCipher, FirefoxProfile, Fixture, Sealed, TestKeys,
};
use crate::{
    find_profiles, read_logins, saving_on, turn_off_saving, Browser, KeyError, Platform, Profile,
    Read, TurnOff, Why,
};

const PLATFORMS: [Platform; 3] = [Platform::Windows, Platform::Mac, Platform::Linux];

fn work_logins() -> Vec<Fake> {
    vec![
        Fake::new(
            "https://mail.acme.test/login",
            "ana@acme.test",
            "correct-horse-1",
        )
        .with_note("The shared inbox too"),
        Fake::new("https://crm.acme.test/", "ana", "battery-staple-2"),
        Fake::never_save("https://never.example.test/"),
        Fake::new("https://empty.example.test/", "nobody", ""),
        Fake::new("androidapp://com.acme.timesheets", "ana", "app-password-3"),
    ]
}

/// Each site's username, password, and note.
type Sites = BTreeMap<String, (String, String, Option<String>)>;

/// What a read found: the sites, and the never-save, empty, and unreadable counts.
fn found(read: Read) -> (Sites, usize, usize, usize) {
    match read {
        Read::Logins {
            logins,
            never_save,
            empty,
            unreadable,
        } => (
            logins
                .into_iter()
                .map(|l| {
                    (
                        l.url,
                        (
                            l.username,
                            l.password.as_str().to_owned(),
                            l.note.map(|n| n.as_str().to_owned()),
                        ),
                    )
                })
                .collect(),
            never_save,
            empty,
            unreadable,
        ),
        Read::NeedsPrimaryPassword => panic!("asked for a Primary Password"),
        Read::WrongPrimaryPassword => panic!("a wrong Primary Password"),
        Read::Guided(why) => panic!("went to the guided import: {why:?}"),
    }
}

fn guided(read: Read) -> Why {
    match read {
        Read::Guided(why) => why,
        _ => panic!("expected the guided import"),
    }
}

fn by_id<'a>(profiles: &'a [Profile], id_end: &str) -> &'a Profile {
    profiles
        .iter()
        .find(|p| p.id.ends_with(id_end))
        .unwrap_or_else(|| {
            panic!(
                "no profile {id_end} in {:?}",
                profiles.iter().map(|p| &p.id).collect::<Vec<_>>()
            )
        })
}

/// Every file's bytes under a folder.
fn snapshot(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut files = BTreeMap::new();
    let mut stack = vec![dir.to_owned()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap().flatten() {
            let path = entry.path();
            let kind = std::fs::symlink_metadata(&path).unwrap().file_type();
            let bytes = if kind.is_symlink() {
                std::fs::read_link(&path)
                    .unwrap()
                    .to_string_lossy()
                    .as_bytes()
                    .to_vec()
            } else if kind.is_dir() {
                stack.push(path);
                continue;
            } else {
                std::fs::read(&path).unwrap()
            };
            files.insert(path.to_string_lossy().into_owned(), bytes);
        }
    }
    files
}

#[test]
fn finds_each_profile_with_who_its_signed_in_as_without_reading_a_password() {
    for platform in PLATFORMS {
        let fixture = Fixture::new(platform);
        fixture.chromium(ChromiumProfile {
            logins: work_logins(),
            ..ChromiumProfile::new(Browser::Chrome, "Default", "Person 1")
        });
        fixture.chromium(ChromiumProfile {
            email: Some("Ana@Acme.test"),
            hosted_domain: Some("acme.test"),
            logins: work_logins(),
            ..ChromiumProfile::new(Browser::Chrome, "Profile 1", "Work")
        });
        fixture.chromium(ChromiumProfile::new(Browser::Edge, "Default", "Profile 1"));
        fixture.firefox(FirefoxProfile {
            default: true,
            email: Some("ana.home@mail.test"),
            ..FirefoxProfile::new("abc123.default-release", "default-release")
        });
        fixture.firefox(FirefoxProfile::new("xyz789.default", "default"));

        let profiles = find_profiles(&fixture.home);
        let summary: Vec<(Browser, &str, Option<&str>, bool)> = profiles
            .iter()
            .map(|p| (p.browser, p.name.as_str(), p.email.as_deref(), p.default))
            .collect();
        assert_eq!(
            summary,
            [
                (Browser::Chrome, "Person 1", None, true),
                (Browser::Chrome, "Work", Some("ana@acme.test"), false),
                (Browser::Edge, "Profile 1", None, true),
                (
                    Browser::Firefox,
                    "default-release",
                    Some("ana.home@mail.test"),
                    true
                ),
                (Browser::Firefox, "default", None, false),
            ],
            "{platform:?}"
        );
        assert_eq!(
            by_id(&profiles, "Profile 1").managed_by.as_deref(),
            Some("acme.test")
        );
        // Ids say which browser and which folder, and are the same each time.
        assert!(profiles[1].id.starts_with("chrome:"), "{}", profiles[1].id);
        assert_eq!(find_profiles(&fixture.home), profiles);
    }
}

#[test]
fn a_home_with_no_browsers_has_no_profiles() {
    let fixture = Fixture::new(Platform::this());
    assert!(find_profiles(&fixture.home).is_empty());
}

#[test]
fn reads_chromium_passwords_as_each_platform_keeps_them() {
    for (platform, sealed) in [
        (Platform::Mac, Sealed::Usual),
        (Platform::Linux, Sealed::Usual),
        (Platform::Linux, Sealed::Keyring),
        (Platform::Windows, Sealed::Usual),
    ] {
        for browser in [Browser::Chrome, Browser::Edge, Browser::Brave] {
            let fixture = Fixture::new(platform);
            fixture.chromium(ChromiumProfile {
                logins: work_logins(),
                account_logins: vec![Fake::new(
                    "https://docs.acme.test/",
                    "ana@acme.test",
                    "kept-for-account-4",
                )],
                sealed,
                ..ChromiumProfile::new(browser, "Default", "Person 1")
            });
            let profiles = find_profiles(&fixture.home);
            let keys = TestKeys::default();
            let before = snapshot(&fixture.root);
            let (logins, never_save, empty, unreadable) =
                found(read_logins(&profiles[0], &keys, None));
            assert_eq!(
                logins.keys().collect::<Vec<_>>(),
                [
                    "androidapp://com.acme.timesheets",
                    "https://crm.acme.test/",
                    "https://docs.acme.test/",
                    "https://mail.acme.test/login",
                ],
                "{platform:?} {sealed:?} {browser:?}"
            );
            assert_eq!(
                logins["https://mail.acme.test/login"],
                (
                    "ana@acme.test".to_owned(),
                    "correct-horse-1".to_owned(),
                    Some("The shared inbox too".to_owned())
                )
            );
            assert_eq!(logins["https://docs.acme.test/"].1, "kept-for-account-4");
            assert_eq!((never_save, empty, unreadable), (1, 1, 0));
            // The key once, however many passwords; none on Linux without a keyring.
            let expected = if platform == Platform::Linux && sealed == Sealed::Usual {
                0
            } else {
                1
            };
            assert_eq!(keys.asked.get(), expected, "{platform:?} {sealed:?}");
            // Reading changes nothing in the profile.
            assert_eq!(snapshot(&fixture.root), before);
        }
    }
}

#[cfg(windows)]
#[test]
fn reads_chromium_passwords_with_windows_own_data_protection() {
    let fixture = Fixture::new(Platform::Windows);
    fixture.chromium(ChromiumProfile {
        logins: work_logins(),
        sealed: Sealed::RealWindows,
        ..ChromiumProfile::new(Browser::Edge, "Default", "Profile 1")
    });
    let profiles = find_profiles(&fixture.home);
    let (logins, ..) = found(read_logins(&profiles[0], &crate::SystemKeys, None));
    assert_eq!(logins["https://crm.acme.test/"].1, "battery-staple-2");
}

#[test]
fn chromes_app_bound_encryption_goes_to_the_guided_import_without_opening_anything() {
    let fixture = Fixture::new(Platform::Windows);
    fixture.chromium(ChromiumProfile {
        logins: work_logins(),
        sealed: Sealed::AppBound,
        ..ChromiumProfile::new(Browser::Chrome, "Default", "Person 1")
    });
    let profiles = find_profiles(&fixture.home);
    let keys = TestKeys::default();
    assert_eq!(
        guided(read_logins(&profiles[0], &keys, None)),
        Why::OnlyTheBrowser
    );
    // Not even the key that opens the rest was asked for.
    assert_eq!(keys.asked.get(), 0);
}

#[test]
fn a_keychain_that_says_no_or_a_locked_keyring_goes_to_the_guided_import() {
    for (platform, sealed, refusal, why) in [
        (
            Platform::Mac,
            Sealed::Usual,
            KeyError::Denied,
            Why::Declined,
        ),
        (Platform::Mac, Sealed::Usual, KeyError::NotFound, Why::NoKey),
        (
            Platform::Linux,
            Sealed::Keyring,
            KeyError::Locked,
            Why::KeyringLocked,
        ),
        (
            Platform::Linux,
            Sealed::Keyring,
            KeyError::Unavailable,
            Why::NoKey,
        ),
        (
            Platform::Windows,
            Sealed::Usual,
            KeyError::NotFound,
            Why::NoKey,
        ),
    ] {
        let fixture = Fixture::new(platform);
        fixture.chromium(ChromiumProfile {
            logins: work_logins(),
            sealed,
            ..ChromiumProfile::new(Browser::Chrome, "Default", "Person 1")
        });
        let profiles = find_profiles(&fixture.home);
        let keys = TestKeys::refusing(refusal);
        assert_eq!(
            guided(read_logins(&profiles[0], &keys, None)),
            why,
            "{platform:?}"
        );
        // Asked once, not once per password.
        assert_eq!(keys.asked.get(), 1);
    }
}

#[test]
fn reads_firefox_logins_with_each_cipher_and_database_scheme() {
    for cipher in [
        FirefoxCipher::TripleDes,
        FirefoxCipher::Aes,
        FirefoxCipher::OldDatabase,
    ] {
        for platform in PLATFORMS {
            let fixture = Fixture::new(platform);
            fixture.firefox(FirefoxProfile {
                default: true,
                logins: vec![
                    Fake::new("https://mail.acme.test", "ana@acme.test", "firefox-pass-1"),
                    Fake::new("https://wiki.acme.test", "", "only-a-password-2"),
                    Fake::new("https://empty.acme.test", "x", ""),
                    Fake::new("chrome://FirefoxAccounts", "ana@acme.test", "not-a-site"),
                ],
                cipher,
                ..FirefoxProfile::new("abc.default-release", "default-release")
            });
            let profiles = find_profiles(&fixture.home);
            let before = snapshot(&fixture.root);
            let (logins, never_save, empty, unreadable) =
                found(read_logins(&profiles[0], &TestKeys::default(), None));
            assert_eq!(
                logins,
                BTreeMap::from([
                    (
                        "https://mail.acme.test".to_owned(),
                        (
                            "ana@acme.test".to_owned(),
                            "firefox-pass-1".to_owned(),
                            None
                        )
                    ),
                    (
                        "https://wiki.acme.test".to_owned(),
                        (String::new(), "only-a-password-2".to_owned(), None)
                    ),
                ]),
                "{cipher:?} {platform:?}"
            );
            assert_eq!((never_save, empty, unreadable), (0, 1, 0));
            assert_eq!(snapshot(&fixture.root), before);
        }
    }
}

#[test]
fn firefox_asks_for_its_primary_password_and_refuses_a_wrong_one() {
    for cipher in [
        FirefoxCipher::TripleDes,
        FirefoxCipher::Aes,
        FirefoxCipher::OldDatabase,
    ] {
        let fixture = Fixture::new(Platform::this());
        // A Primary Password this test made up.
        let primary = "test-primary-password-for-this-test";
        fixture.firefox(FirefoxProfile {
            default: true,
            logins: vec![Fake::new(
                "https://bank.example.test",
                "ana",
                "behind-the-primary-1",
            )],
            primary_password: Some(primary),
            cipher,
            ..FirefoxProfile::new("abc.default-release", "default-release")
        });
        let profiles = find_profiles(&fixture.home);
        let before = snapshot(&fixture.root);
        let keys = TestKeys::default();
        assert!(matches!(
            read_logins(&profiles[0], &keys, None),
            Read::NeedsPrimaryPassword
        ));
        assert!(matches!(
            read_logins(&profiles[0], &keys, Some("")),
            Read::NeedsPrimaryPassword
        ));
        assert!(matches!(
            read_logins(&profiles[0], &keys, Some("not-the-primary-password")),
            Read::WrongPrimaryPassword
        ));
        let (logins, ..) = found(read_logins(&profiles[0], &keys, Some(primary)));
        assert_eq!(
            logins["https://bank.example.test"].1,
            "behind-the-primary-1"
        );
        // Nothing was written anywhere: the Primary Password isn't kept.
        let after = snapshot(&fixture.root);
        assert_eq!(after, before);
        assert!(!after.values().any(|bytes| bytes
            .windows(primary.len())
            .any(|w| w == primary.as_bytes())));
    }
}

/// The key databases Firefox 159 itself wrote for two throwaway profiles in
/// a container (tools/real-browsers/seed.py): each one's salt and its
/// "password-check", under no Primary Password and under a made-up one. The
/// fixtures are this crate's reading of the format; these are Firefox's.
#[test]
fn opens_the_password_check_as_firefox_itself_wrote_it() {
    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }
    let opens = |salt: &str, check: &str, password: &str| {
        crate::nss::decrypt_pbe(&hex(check), &hex(salt), password.as_bytes())
            .is_some_and(|plain| plain.as_slice() == b"password-check")
    };

    // No Primary Password: a 20-byte salt.
    let salt = "9FD41B59ABF515AE4CA2393A0B04D0293E8B801C";
    let check = "308181306D06092A864886F70D01050D3060304106092A864886F70D01050C30340420EE710A50\
                 03B016106498D62B99B16E846E607AA5AED149A01823A6324933B246020101020120300A06082A\
                 864886F70D0209301B060960864801650304012A040EEC4F86A3CE23C763F1DD6A4C034704106C\
                 B0B9C1016FEB4C495955D7AE530CD3";
    assert!(opens(salt, check, ""));
    assert!(!opens(salt, check, "made-up-primary-password-for-ci-4"));

    // A made-up Primary Password: a 48-byte salt.
    let salt = "0DB495CE54517E8D41DC46E060C3B596D6C9C757BA123D1E682C23AD70F11612F6B60AAF1895BE\
                1C2421D19D746C3DD9";
    let check = "308182306E06092A864886F70D01050D3061304206092A864886F70D01050C30350420776998D6\
                 93A3ED27B9DB34A15B778A347E8DDBFB1EC174E8672601FC8BA0E81202022710020120300A0608\
                 2A864886F70D0209301B060960864801650304012A040E75AA84A97FB919D42EF1A6C9214F0410\
                 A7BE8A5C3540F99BE8721E58E240B6D3";
    assert!(opens(salt, check, "made-up-primary-password-for-ci-4"));
    assert!(!opens(salt, check, ""));
    assert!(!opens(salt, check, "not-the-primary-password"));
}

#[test]
fn a_primary_password_given_for_a_profile_without_one_is_ignored() {
    let fixture = Fixture::new(Platform::this());
    fixture.firefox(FirefoxProfile {
        default: true,
        logins: vec![Fake::new("https://a.example.test", "ana", "no-primary-1")],
        ..FirefoxProfile::new("abc.default-release", "default-release")
    });
    let profiles = find_profiles(&fixture.home);
    let (logins, ..) = found(read_logins(
        &profiles[0],
        &TestKeys::default(),
        Some("anything"),
    ));
    assert_eq!(logins.len(), 1);
}

#[test]
fn a_profile_with_nothing_saved_reads_as_none() {
    let fixture = Fixture::new(Platform::this());
    fixture.chromium(ChromiumProfile::new(Browser::Chrome, "Default", "Person 1"));
    let dir = fixture.firefox(FirefoxProfile::new(
        "abc.default-release",
        "default-release",
    ));
    std::fs::remove_file(dir.join("logins.json")).unwrap();
    for profile in find_profiles(&fixture.home) {
        let (logins, ..) = found(read_logins(&profile, &TestKeys::default(), None));
        assert!(logins.is_empty());
    }
}

#[test]
fn damaged_files_go_to_the_guided_import() {
    let fixture = Fixture::new(Platform::Linux);
    let chrome = fixture.chromium(ChromiumProfile {
        logins: work_logins(),
        ..ChromiumProfile::new(Browser::Chrome, "Default", "Person 1")
    });
    std::fs::write(chrome.join("Login Data"), b"not a database at all").unwrap();
    let firefox = fixture.firefox(FirefoxProfile {
        logins: work_logins(),
        ..FirefoxProfile::new("abc.default-release", "default-release")
    });
    std::fs::write(firefox.join("logins.json"), b"{ not json").unwrap();
    for profile in find_profiles(&fixture.home) {
        assert_eq!(
            guided(read_logins(&profile, &TestKeys::default(), None)),
            Why::Damaged
        );
    }
}

#[test]
fn turns_off_chromiums_password_saving_and_keeps_every_other_setting() {
    let fixture = Fixture::new(Platform::this());
    let dir = fixture.chromium(ChromiumProfile {
        logins: work_logins(),
        ..ChromiumProfile::new(Browser::Chrome, "Default", "Person 1")
    });
    let profiles = find_profiles(&fixture.home);
    let saved = std::fs::read(dir.join("Login Data")).unwrap();
    assert_eq!(saving_on(&profiles[0]), Some(true));
    assert_eq!(turn_off_saving(&profiles[0]), TurnOff::Done);
    let prefs: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("Preferences")).unwrap()).unwrap();
    assert_eq!(prefs["credentials_enable_service"], false);
    assert_eq!(prefs["credentials_enable_autosignin"], false);
    assert_eq!(prefs["profile"]["name"], "x");
    assert_eq!(saving_on(&profiles[0]), Some(false));
    assert_eq!(turn_off_saving(&profiles[0]), TurnOff::AlreadyOff);
    // Disabled, not purged: the saved passwords are as they were.
    assert_eq!(std::fs::read(dir.join("Login Data")).unwrap(), saved);
}

#[test]
fn turns_off_firefoxs_password_saving_and_keeps_every_other_setting() {
    let fixture = Fixture::new(Platform::this());
    let dir = fixture.firefox(FirefoxProfile {
        default: true,
        logins: vec![Fake::new("https://a.example.test", "ana", "kept-1")],
        ..FirefoxProfile::new("abc.default-release", "default-release")
    });
    let profiles = find_profiles(&fixture.home);
    let saved = std::fs::read(dir.join("logins.json")).unwrap();
    assert_eq!(saving_on(&profiles[0]), Some(true));
    assert_eq!(turn_off_saving(&profiles[0]), TurnOff::Done);
    let prefs = std::fs::read_to_string(dir.join("prefs.js")).unwrap();
    assert!(prefs.contains("user_pref(\"browser.startup.page\", 3);"));
    assert!(prefs.contains("user_pref(\"signon.rememberSignons\", false);"));
    assert!(prefs.contains("user_pref(\"signon.autofillForms\", false);"));
    assert_eq!(saving_on(&profiles[0]), Some(false));
    assert_eq!(turn_off_saving(&profiles[0]), TurnOff::AlreadyOff);
    assert_eq!(std::fs::read(dir.join("logins.json")).unwrap(), saved);
    // A user.js that turns saving on is the person's own: left alone.
    std::fs::write(
        dir.join("user.js"),
        "user_pref(\"signon.rememberSignons\", true);\n",
    )
    .unwrap();
    assert_eq!(saving_on(&profiles[0]), Some(true));
    assert_eq!(turn_off_saving(&profiles[0]), TurnOff::Failed);
}

/// A made-up profile of a Chromium browser, by its settings, made and found.
fn with_settings(fixture: &Fixture, made: ChromiumProfile<'_>) -> Profile {
    let dir = fixture.chromium(made);
    find_profiles(&fixture.home)
        .into_iter()
        .find(|p| p.dir == dir)
        .unwrap()
}

fn preferences(profile: &Profile) -> Value {
    serde_json::from_str(&std::fs::read_to_string(profile.dir.join("Preferences")).unwrap())
        .unwrap()
}

/// Turning saving off comes to this, and changes nothing on the computer.
fn changes_nothing(fixture: &Fixture, profile: &Profile, comes_to: TurnOff, what: &str) {
    let before = snapshot(&fixture.root);
    assert_eq!(turn_off_saving(profile), comes_to, "{what}");
    assert_eq!(snapshot(&fixture.root), before, "{what}");
}

const MINE: &str = "ana@acme.test";

#[test]
fn chromes_account_copy_decides_where_there_is_one_and_is_never_changed() {
    for platform in PLATFORMS {
        // The computer's own copy says the opposite each time.
        for (account, comes_to) in [(true, TurnOff::Shared), (false, TurnOff::AlreadyOff)] {
            let fixture = Fixture::new(platform);
            let mut made = ChromiumProfile::new(Browser::Chrome, "Default", "Person 1")
                .syncing(MINE, json!({ "credentials_enable_service": account }));
            made.preferences["credentials_enable_service"] = json!(!account);
            let profile = with_settings(&fixture, made);
            assert_eq!(saving_on(&profile), Some(account));
            changes_nothing(
                &fixture,
                &profile,
                comes_to,
                &format!("{platform:?} {account}"),
            );
        }
    }
}

#[test]
fn chromes_own_copy_decides_where_the_account_has_none_or_doesnt_sync_settings() {
    let mut not_synced = ChromiumProfile::new(Browser::Chrome, "Default", "Person 1")
        .syncing(MINE, json!({ "credentials_enable_service": true }));
    not_synced.preferences["dual_layer_user_pref_store"]["user_selected_sync_types"] =
        json!(["typedUrls"]);
    let none = ChromiumProfile::new(Browser::Chrome, "Default", "Person 1")
        .syncing(MINE, json!({ "browser": { "theme": 1 } }));
    for made in [none, not_synced] {
        let fixture = Fixture::new(Platform::this());
        let account = made.preferences["account_values"].clone();
        let profile = with_settings(&fixture, made);
        assert_eq!(saving_on(&profile), Some(true));
        assert_eq!(turn_off_saving(&profile), TurnOff::Done);
        assert_eq!(saving_on(&profile), Some(false));
        let after = preferences(&profile);
        assert_eq!(after["credentials_enable_service"], false);
        assert_eq!(after["credentials_enable_autosignin"], false);
        assert_eq!(after["account_values"], account);
    }
}

#[test]
fn chromes_automatic_sign_in_is_left_to_the_account_that_has_its_own_copy() {
    let fixture = Fixture::new(Platform::this());
    let made = ChromiumProfile::new(Browser::Chrome, "Default", "Person 1")
        .syncing(MINE, json!({ "credentials_enable_autosignin": true }));
    let profile = with_settings(&fixture, made);
    assert_eq!(turn_off_saving(&profile), TurnOff::Done);
    let after = preferences(&profile);
    assert_eq!(after["credentials_enable_service"], false);
    assert!(after.get("credentials_enable_autosignin").is_none());
    assert_eq!(
        after["account_values"],
        json!({ "credentials_enable_autosignin": true })
    );
    changes_nothing(&fixture, &profile, TurnOff::AlreadyOff, "again");
}

#[test]
fn a_chrome_from_before_it_kept_the_copies_apart_is_left_alone_while_signed_in() {
    // Signed in by the browser's list of profiles, and by the profile's own
    // settings in either file.
    for how in ["Local State", "Preferences", "Secure Preferences"] {
        let fixture = Fixture::new(Platform::this());
        let mut made = ChromiumProfile::new(Browser::Chrome, "Default", "Person 1");
        let account = json!({ "google": { "services": { "account_id": "made-up" } } });
        match how {
            "Local State" => made.email = Some(MINE),
            "Preferences" => made.preferences = account.clone(),
            _ => {}
        }
        let profile = with_settings(&fixture, made);
        if how == "Secure Preferences" {
            std::fs::write(profile.dir.join(how), account.to_string()).unwrap();
        }
        assert_eq!(saving_on(&profile), Some(true), "{how}");
        changes_nothing(&fixture, &profile, TurnOff::Shared, how);
    }
}

#[test]
fn the_other_chromium_browsers_are_left_alone_with_any_sign_of_an_account() {
    let signs = [
        json!({ "google": { "services": { "account_id": "made-up" } } }),
        json!({ "account_info": [{ "email": MINE }] }),
        json!({ "account_values": { "credentials_enable_service": true } }),
        json!({ "sync": { "transport_data_per_account": { "made-up": {} } } }),
        // Brave's sync has no account: a chain of computers with one seed.
        json!({ "brave_sync_v2": { "seed": "made-up" } }),
    ];
    for browser in [Browser::Edge, Browser::Brave, Browser::Vivaldi] {
        for sign in &signs {
            let fixture = Fixture::new(Platform::this());
            let made = ChromiumProfile {
                preferences: sign.clone(),
                ..ChromiumProfile::new(browser, "Default", "Person 1")
            };
            let profile = with_settings(&fixture, made);
            let what = format!("{browser:?} {sign}");
            changes_nothing(&fixture, &profile, TurnOff::Shared, &what);
        }
        // As Chrome keeps it, which isn't shown to be how these do.
        let fixture = Fixture::new(Platform::this());
        let made = ChromiumProfile::new(browser, "Default", "Person 1").syncing(MINE, json!({}));
        let profile = with_settings(&fixture, made);
        changes_nothing(&fixture, &profile, TurnOff::Shared, browser.name());
        // No account: this computer's own, as before.
        let fixture = Fixture::new(Platform::this());
        let made = ChromiumProfile {
            preferences: json!({
                "account_info": [],
                "google": { "services": { "account_id": "" } },
                "brave_sync_v2": { "seed": "" },
            }),
            ..ChromiumProfile::new(browser, "Default", "Person 1")
        };
        let profile = with_settings(&fixture, made);
        assert_eq!(turn_off_saving(&profile), TurnOff::Done, "{browser:?}");
        assert_eq!(saving_on(&profile), Some(false));
    }
    // Opera's account isn't anywhere PassBundle knows to look.
    let fixture = Fixture::new(Platform::this());
    let opera = ChromiumProfile::new(Browser::Opera, "Default", "Person 1");
    let opera = with_settings(&fixture, opera);
    changes_nothing(&fixture, &opera, TurnOff::Shared, "Opera");
}

#[test]
fn two_copies_that_differ_in_a_browser_that_doesnt_say_which_counts_are_neither_on_nor_off() {
    for (computer, account, says) in [
        (false, true, None),
        (true, false, None),
        (false, false, Some(false)),
        (true, true, Some(true)),
    ] {
        let fixture = Fixture::new(Platform::this());
        let mut made = ChromiumProfile::new(Browser::Edge, "Default", "Person 1")
            .syncing(MINE, json!({ "credentials_enable_service": account }));
        made.preferences["credentials_enable_service"] = json!(computer);
        let profile = with_settings(&fixture, made);
        assert_eq!(saving_on(&profile), says);
        let comes_to = if says == Some(false) {
            TurnOff::AlreadyOff
        } else {
            TurnOff::Shared
        };
        changes_nothing(
            &fixture,
            &profile,
            comes_to,
            &format!("{computer} {account}"),
        );
    }
}

#[test]
fn a_firefox_that_syncs_its_settings_is_left_alone() {
    const SYNC: &str = "user_pref(\"services.sync.username\", \"ana@acme.test\");\n";
    const NOT_SETTINGS: &str = "user_pref(\"services.sync.engine.prefs\", false);\n";
    const OFF: &str = "user_pref(\"signon.rememberSignons\", false);\n";
    const OTHER_OFF: &str = "user_pref(\"services.sync.engine.tabs\", false);\n";
    let made = |prefs: &str, user: &str| {
        let fixture = Fixture::new(Platform::this());
        let dir = fixture.firefox(FirefoxProfile {
            email: Some(MINE),
            prefs,
            ..FirefoxProfile::new("abc.default-release", "default-release")
        });
        if !user.is_empty() {
            std::fs::write(dir.join("user.js"), user).unwrap();
        }
        let profile = find_profiles(&fixture.home).remove(0);
        (fixture, profile)
    };
    let others = [SYNC, OTHER_OFF].concat();
    for (prefs, user) in [(SYNC, ""), ("", SYNC), (others.as_str(), "")] {
        let (fixture, profile) = made(prefs, user);
        assert_eq!(saving_on(&profile), Some(true));
        changes_nothing(&fixture, &profile, TurnOff::Shared, prefs);
    }
    // Off already, whoever turned it off: said, and nothing changed.
    let (fixture, profile) = made(&[SYNC, OFF].concat(), "");
    assert_eq!(saving_on(&profile), Some(false));
    changes_nothing(&fixture, &profile, TurnOff::AlreadyOff, "off");
    // Signed in without Sync, or syncing other things: this computer's own.
    let no_settings = [SYNC, NOT_SETTINGS].concat();
    for (prefs, user) in [
        ("", ""),
        ("user_pref(\"services.sync.username\", \"\");\n", ""),
        (no_settings.as_str(), ""),
        (SYNC, NOT_SETTINGS),
    ] {
        let (_fixture, profile) = made(prefs, user);
        assert_eq!(turn_off_saving(&profile), TurnOff::Done, "{prefs}{user}");
        assert_eq!(saving_on(&profile), Some(false));
    }
}

/// A made-up computer with one profile, whose own saving is on, and a
/// company's policies for its browser.
fn under_policy(platform: Platform, browser: Browser, policies: Value) -> (Fixture, Profile) {
    let fixture = Fixture::new(platform);
    match browser {
        Browser::Firefox => {
            fixture.firefox(FirefoxProfile::new(
                "abc.default-release",
                "default-release",
            ));
        }
        _ => {
            fixture.chromium(ChromiumProfile::new(browser, "Default", "Person 1"));
        }
    }
    fixture.policies(browser, policies);
    let profile = find_profiles(&fixture.home).remove(0);
    (fixture, profile)
}

#[test]
fn a_companys_policy_decides_before_the_profiles_own_setting() {
    const OFF: (Option<bool>, TurnOff) = (Some(false), TurnOff::CompanyOff);
    const ON: (Option<bool>, TurnOff) = (Some(true), TurnOff::CompanyOn);
    let chromium = [
        Browser::Chrome,
        Browser::Edge,
        Browser::Brave,
        Browser::Vivaldi,
        Browser::Chromium,
    ];
    let mut cases: Vec<(Browser, Value, (Option<bool>, TurnOff))> = Vec::new();
    for browser in chromium {
        cases.push((browser, json!({ "PasswordManagerEnabled": false }), OFF));
        cases.push((browser, json!({ "PasswordManagerEnabled": true }), ON));
    }
    for (name, says, comes_to) in [
        ("PasswordManagerEnabled", false, OFF),
        ("OfferToSaveLogins", false, OFF),
        ("PasswordManagerEnabled", true, ON),
        ("OfferToSaveLogins", true, ON),
    ] {
        let policies = json!({ "EnterprisePoliciesEnabled": true, name: says });
        cases.push((Browser::Firefox, policies, comes_to));
    }
    // Firefox's two, off where either is.
    for (manager, offer) in [(false, true), (true, false)] {
        let policies = json!({
            "EnterprisePoliciesEnabled": true,
            "PasswordManagerEnabled": manager,
            "OfferToSaveLogins": offer,
        });
        cases.push((Browser::Firefox, policies, OFF));
    }
    for platform in PLATFORMS {
        for (browser, policies, (on, comes_to)) in &cases {
            let what = format!("{platform:?} {browser:?} {policies}");
            let (fixture, profile) = under_policy(platform, *browser, policies.clone());
            assert_eq!(saving_on(&profile), *on, "{what}");
            changes_nothing(&fixture, &profile, *comes_to, &what);
        }
    }
}

#[test]
fn a_companys_policy_comes_before_an_account_and_an_open_browser() {
    // Signed in to an account that has saving on, and open now.
    let fixture = Fixture::new(Platform::Linux);
    let chrome = fixture.chromium(
        ChromiumProfile::new(Browser::Chrome, "Default", "Person 1")
            .syncing(MINE, json!({ "credentials_enable_service": true })),
    );
    #[cfg(unix)]
    std::os::unix::fs::symlink(
        format!("testhost-{}", std::process::id()),
        chrome.parent().unwrap().join("SingletonLock"),
    )
    .unwrap();
    // Windows makes no such link without admin rights.
    #[cfg(not(unix))]
    let _ = &chrome;
    let before = find_profiles(&fixture.home).remove(0);
    changes_nothing(&fixture, &before, TurnOff::Shared, "no policy");
    fixture.policies(Browser::Chrome, json!({ "PasswordManagerEnabled": false }));
    let profile = find_profiles(&fixture.home).remove(0);
    changes_nothing(&fixture, &profile, TurnOff::CompanyOff, "a policy");
}

#[test]
fn no_policy_another_one_or_one_that_cant_be_read_leaves_the_profiles_own_setting() {
    for platform in PLATFORMS {
        for browser in [Browser::Chrome, Browser::Firefox] {
            for policies in [
                json!({}),
                json!({ "EnterprisePoliciesEnabled": true, "HomepageLocation": "x" }),
                json!({ "EnterprisePoliciesEnabled": true, "PasswordManagerEnabled": "no" }),
                json!("not policies"),
            ] {
                let what = format!("{platform:?} {browser:?} {policies}");
                let (_fixture, profile) = under_policy(platform, browser, policies);
                assert_eq!(saving_on(&profile), Some(true), "{what}");
                assert_eq!(turn_off_saving(&profile), TurnOff::Done, "{what}");
            }
        }
        // Another browser's policy isn't this one's, and Opera's are
        // nowhere PassBundle knows.
        let (fixture, chrome) = under_policy(
            platform,
            Browser::Chrome,
            json!({ "HomepageLocation": "x" }),
        );
        fixture.policies(Browser::Edge, json!({ "PasswordManagerEnabled": false }));
        assert_eq!(saving_on(&chrome), Some(true));
        let (_fixture, opera) = under_policy(
            platform,
            Browser::Opera,
            json!({ "PasswordManagerEnabled": false }),
        );
        assert_eq!(saving_on(&opera), Some(true));
    }
    // On a Mac, Firefox reads none until it's told to.
    let policies = json!({ "PasswordManagerEnabled": false });
    let (_fixture, mac) = under_policy(Platform::Mac, Browser::Firefox, policies);
    assert_eq!(saving_on(&mac), Some(true));
}

#[test]
fn linuxs_policy_files_are_read_as_each_browser_reads_them() {
    let fixture = Fixture::new(Platform::Linux);
    fixture.chromium(ChromiumProfile::new(Browser::Chrome, "Default", "Person 1"));
    let firefox = fixture.firefox(FirefoxProfile::new(
        "abc.default-release",
        "default-release",
    ));
    let write = |file: &str, text: &str| {
        let file = fixture.root.join(file);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(file, text).unwrap();
    };
    let says = || -> Vec<Option<bool>> {
        find_profiles(&fixture.home)
            .iter()
            .map(|p| p.saving_policy)
            .collect()
    };
    assert_eq!(says(), [None, None]);

    // Chrome: the last file by name that has the policy decides, one that
    // can't be read is skipped, and a recommended one isn't a policy.
    const CHROME: &str = "etc/opt/chrome/policies";
    write(
        &format!("{CHROME}/recommended/a.json"),
        r#"{ "PasswordManagerEnabled": false }"#,
    );
    assert_eq!(says()[0], None);
    write(
        &format!("{CHROME}/managed/10.json"),
        r#"{ "PasswordManagerEnabled": true }"#,
    );
    write(
        &format!("{CHROME}/managed/20.json"),
        r#"{ "PasswordManagerEnabled": false }"#,
    );
    write(&format!("{CHROME}/managed/30.json"), r#"{ "Other": 1 }"#);
    write(&format!("{CHROME}/managed/40.json"), "{ not json");
    assert_eq!(says()[0], Some(false));

    // Firefox: its installation's own file, until there's a system-wide one,
    // which hides it whatever it says.
    let opened_by = |folder: &str| {
        let noted = format!("[Compatibility]\nLastVersion=159.0\nLastPlatformDir={folder}\n");
        std::fs::write(firefox.join("compatibility.ini"), noted).unwrap();
    };
    write(
        "usr/lib/firefox/distribution/policies.json",
        r#"{ "policies": { "OfferToSaveLogins": false } }"#,
    );
    assert_eq!(says()[1], None);
    opened_by("/usr/lib/firefox");
    assert_eq!(says()[1], Some(false));
    opened_by("/opt/firefox");
    assert_eq!(says()[1], None);
    opened_by("/usr/lib/firefox");
    const SYSTEM: &str = "etc/firefox/policies/policies.json";
    write(SYSTEM, r#"{ "policies": { "HomepageURL": "x" } }"#);
    assert_eq!(says()[1], None);
    write(SYSTEM, r#"{ "policies": { "OfferToSaveLogins": 0 } }"#);
    assert_eq!(says()[1], Some(false));
    // The Flatpak's has folders of its own, which this computer's aren't.
    opened_by("/app/lib/firefox");
    assert_eq!(says()[1], None);
}

#[test]
fn saving_the_person_turns_back_on_stays_on() {
    let fixture = Fixture::new(Platform::this());
    let chrome = fixture.chromium(ChromiumProfile {
        logins: work_logins(),
        ..ChromiumProfile::new(Browser::Chrome, "Default", "Person 1")
    });
    let firefox = fixture.firefox(FirefoxProfile {
        logins: vec![Fake::new("https://a.example.test", "ana", "kept-1")],
        ..FirefoxProfile::new("abc.default-release", "default-release")
    });
    for profile in find_profiles(&fixture.home) {
        assert_eq!(turn_off_saving(&profile), TurnOff::Done);
    }
    // As each browser's own setting writes it.
    for file in [chrome.join("Preferences"), firefox.join("prefs.js")] {
        let text = std::fs::read_to_string(&file).unwrap();
        let on = text
            .replace(
                "\"credentials_enable_service\":false",
                "\"credentials_enable_service\":true",
            )
            .replace("user_pref(\"signon.rememberSignons\", false);\n", "");
        assert_ne!(on, text);
        std::fs::write(&file, on).unwrap();
    }
    let before = snapshot(&fixture.root);
    for profile in find_profiles(&fixture.home) {
        let (logins, ..) = found(read_logins(&profile, &TestKeys::default(), None));
        assert!(!logins.is_empty());
        assert_eq!(saving_on(&profile), Some(true), "{}", profile.id);
    }
    assert_eq!(snapshot(&fixture.root), before);
}

#[cfg(unix)]
#[test]
fn an_open_browser_is_asked_to_close_first_and_nothing_is_changed() {
    let fixture = Fixture::new(Platform::Linux);
    let chrome = fixture.chromium(ChromiumProfile::new(Browser::Chrome, "Default", "Person 1"));
    let firefox = fixture.firefox(FirefoxProfile::new(
        "abc.default-release",
        "default-release",
    ));
    // Running: links to this test's own process, as the browsers make them.
    let me = std::process::id();
    std::os::unix::fs::symlink(
        format!("testhost-{me}"),
        chrome.parent().unwrap().join("SingletonLock"),
    )
    .unwrap();
    std::os::unix::fs::symlink(format!("127.0.0.1:+{me}"), firefox.join("lock")).unwrap();
    let before = snapshot(&fixture.root);
    for profile in find_profiles(&fixture.home) {
        assert!(crate::is_open(&profile), "{}", profile.id);
        assert_eq!(
            turn_off_saving(&profile),
            TurnOff::CloseFirst,
            "{}",
            profile.id
        );
    }
    assert_eq!(snapshot(&fixture.root), before);
    // Nobody is asked to close a browser for a change that won't be made.
    let path = chrome.join("Preferences");
    let own = std::fs::read(&path).unwrap();
    let synced = ChromiumProfile::new(Browser::Chrome, "Default", "Person 1")
        .syncing(MINE, json!({ "credentials_enable_service": true }));
    std::fs::write(&path, synced.preferences.to_string()).unwrap();
    assert_eq!(
        turn_off_saving(&find_profiles(&fixture.home)[0]),
        TurnOff::Shared
    );
    std::fs::write(&path, own).unwrap();
    // Closed (a link left by a process that's gone): changed.
    for (link, target) in [
        (
            chrome.parent().unwrap().join("SingletonLock"),
            "testhost-999999999",
        ),
        (firefox.join("lock"), "127.0.0.1:+999999999"),
    ] {
        std::fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink(target, &link).unwrap();
    }
    for profile in find_profiles(&fixture.home) {
        assert!(!crate::is_open(&profile), "{}", profile.id);
        assert_eq!(turn_off_saving(&profile), TurnOff::Done, "{}", profile.id);
    }
}

#[test]
fn safari_is_the_guided_import_on_a_mac() {
    assert_eq!(
        crate::guided_only(&Fixture::new(Platform::Mac).home),
        [Browser::Safari]
    );
    assert!(crate::guided_only(&Fixture::new(Platform::Windows).home).is_empty());
}

#[test]
fn a_list_that_points_outside_the_persons_own_folders_is_never_followed() {
    let fixture = Fixture::new(Platform::Linux);
    fixture.chromium(ChromiumProfile {
        logins: work_logins(),
        ..ChromiumProfile::new(Browser::Chrome, "Default", "Person 1")
    });
    // Someone else's profile, outside this home folder.
    let elsewhere = Fixture::new(Platform::Linux);
    let theirs = elsewhere.firefox(FirefoxProfile {
        default: true,
        logins: vec![Fake::new(
            "https://theirs.example.test",
            "bo",
            "not-yours-1",
        )],
        ..FirefoxProfile::new("theirs.default-release", "default-release")
    });
    // Local State naming a folder above the browser's, and profiles.ini
    // pointing at the other folder, plainly and through "..".
    let chrome = fixture.chromium_dir(Browser::Chrome);
    let state_path = chrome.join("Local State");
    let mut state: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&state_path).unwrap()).unwrap();
    state["profile"]["info_cache"][".."] = serde_json::json!({ "name": "Up" });
    std::fs::write(&state_path, state.to_string()).unwrap();
    std::fs::write(chrome.parent().unwrap().join("Preferences"), "{}").unwrap();
    let firefox_root = fixture.home.home.join(".mozilla").join("firefox");
    std::fs::create_dir_all(&firefox_root).unwrap();
    let up = std::iter::repeat_n("..", 8).collect::<Vec<_>>().join("/");
    std::fs::write(
        firefox_root.join("profiles.ini"),
        format!(
            "[Profile0]\nName=absolute\nIsRelative=0\nPath={}\n\n[Profile1]\nName=relative\nIsRelative=1\nPath={up}{}\n",
            theirs.display(),
            theirs.display()
        ),
    )
    .unwrap();
    let names: Vec<String> = find_profiles(&fixture.home)
        .into_iter()
        .map(|p| p.name)
        .collect();
    assert_eq!(names, ["Person 1"]);
}
