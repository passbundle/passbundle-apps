//! The inventory of browser extensions (extensions.rs), on made-up profiles
//! for each browser, laid out for each platform on every computer, with
//! real-looking preferences and manifests and no extension code
//! (fixtures.rs). Nothing beyond each extension's own fields is read, and
//! nothing is changed. No test looks at a real profile.

use std::collections::BTreeMap;
use std::path::Path;

use crate::fixtures::{
    ChromiumExtension, ChromiumProfile, FirefoxAddOn, FirefoxProfile, Fixture, NEVER_READ,
};
use crate::{
    every_site, find_profiles, password_manager, read_extensions, Browser, Extension, Flag,
    Platform, Profile, Source,
};

const PLATFORMS: [Platform; 3] = [Platform::Windows, Platform::Mac, Platform::Linux];

const LASTPASS: &str = "hdokiejnpimakedhajhdlcegeplioahd";
const UBLOCK_LITE: &str = "ddkjiahejlhfcafbddmgiahcphecmpfh";
const DARK_READER: &str = "eimadpbcbfnmbkopoojfekhnkhdbieeh";
const SCREEN_RECORDER: &str = "hniebljpgcogalllopnjokppmgbhaden";
const EXTENSION_MANAGER: &str = "gjldcdngmdknpinoemndlidpcabkggco";
const DEV_TOOL: &str = "abcdefghijklmnopabcdefghijklmnop";
const SIDELOADED: &str = "ponmlkjihgfedcbaponmlkjihgfedcba";
const POLICY: &str = "aaaabbbbccccddddeeeeffffgggghhhh";
const COMPONENT: &str = "mhjfbmdgcfjbbpaeojofohoefgiehjai";
const THEME: &str = "iiiijjjjkkkkllllmmmmnnnnoooopppp";
const TAKEN_DOWN: &str = "bbbbccccddddeeeeffffgggghhhhiiii";
const PASSBUNDLE: &str = "kkkkllllmmmmnnnnoooopppphhhhgggg";

/// Every extension a Chromium profile has, in Preferences and Secure
/// Preferences, as Chrome writes them.
fn chromium_extensions() -> Vec<ChromiumExtension> {
    vec![
        // Another password manager, from its store, with all sites and scripting.
        ChromiumExtension::new(LASTPASS, "LastPass: Free Password Manager", "4.150.0")
            .permissions(&["tabs", "storage", "scripting", "cookies"])
            .hosts(&["<all_urls>"]),
        // Asks for nothing much: no flags.
        ChromiumExtension::new(UBLOCK_LITE, "uBlock Origin Lite", "2025.1.1")
            .permissions(&["declarativeNetRequest", "storage"]),
        // Content scripts on every site; its name only in its default locale;
        // its manifest only in its own folder; in Secure Preferences.
        ChromiumExtension {
            localized: true,
            manifest_on_disk: true,
            secure: true,
            ..ChromiumExtension::new(DARK_READER, "Dark Reader", "4.9.96")
                .permissions(&["storage"])
                .scripts(&["*://*/*"])
        },
        // Captures the screen; turned off.
        ChromiumExtension {
            enabled: false,
            ..ChromiumExtension::new(SCREEN_RECORDER, "Screen Recorder", "2.1.0")
                .permissions(&["desktopCapture", "tabCapture"])
        },
        // Manages other extensions, with what Chromium recorded it was granted
        // in place of the manifest's.
        ChromiumExtension {
            active: Some((
                vec!["management".into()],
                vec!["https://intranet.acme.test/*".into()],
                vec![],
            )),
            ..ChromiumExtension::new(EXTENSION_MANAGER, "Extension Manager", "1.4")
                .permissions(&["management", "debugger"])
                .hosts(&["<all_urls>"])
        },
        // Loaded unpacked, its manifest in the folder it was loaded from.
        ChromiumExtension {
            manifest_on_disk: true,
            ..ChromiumExtension::new(DEV_TOOL, "Team Dev Tool", "0.0.1").location(4, false)
        },
        // Put there by another program.
        ChromiumExtension::new(SIDELOADED, "Coupon Helper", "3.0")
            .location(2, false)
            .permissions(&["proxy"]),
        // An administrator's policy.
        ChromiumExtension::new(POLICY, "Acme Single Sign-On", "1.2.3")
            .location(9, false)
            .hosts(&["https://*.acme.test/*"]),
        // The browser's own, and a theme: left out.
        ChromiumExtension::new(COMPONENT, "Chrome PDF Viewer", "1").location(5, false),
        ChromiumExtension {
            theme: true,
            ..ChromiumExtension::new(THEME, "Just Black", "3")
        },
        // Taken down from its store, as the browser's blocklist says.
        ChromiumExtension {
            blocklisted: true,
            ..ChromiumExtension::new(TAKEN_DOWN, "Free VPN Forever", "9.9")
        },
        // PassBundle's own, never another password manager.
        ChromiumExtension::new(PASSBUNDLE, "PassBundle", "2026.12.0")
            .location(4, false)
            .permissions(&["tabs", "storage", "scripting", "nativeMessaging"])
            .hosts(&["<all_urls>"]),
    ]
}

fn by_id<'a>(found: &'a [Extension], id: &str) -> &'a Extension {
    found.iter().find(|e| e.id == id).unwrap_or_else(|| {
        panic!(
            "no extension {id} in {:?}",
            found.iter().map(|e| &e.id).collect::<Vec<_>>()
        )
    })
}

fn profile_in(profiles: &[Profile], browser: Browser) -> &Profile {
    profiles
        .iter()
        .find(|p| p.browser == browser)
        .expect("the browser's profile")
}

/// Every file's bytes under a folder.
fn snapshot(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut files = BTreeMap::new();
    let mut stack = vec![dir.to_owned()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap().flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else {
                files.insert(
                    path.to_string_lossy().into_owned(),
                    std::fs::read(&path).unwrap(),
                );
            }
        }
    }
    files
}

#[test]
fn lists_each_chromium_extension_with_where_it_came_from_and_its_flags_on_every_platform() {
    for platform in PLATFORMS {
        let fixture = Fixture::new(platform);
        let dir = fixture.chromium(ChromiumProfile {
            email: Some("ana@acme.test"),
            ..ChromiumProfile::new(Browser::Chrome, "Default", "Work")
        });
        fixture.chromium_extensions(&dir, &chromium_extensions());
        let profiles = find_profiles(&fixture.home);
        let listing = read_extensions(profile_in(&profiles, Browser::Chrome));
        assert!(listing.complete, "{platform:?}");
        let found = listing.extensions;

        // The browser's own and the theme are left out; sorted by id.
        let ids: Vec<&str> = found.iter().map(|e| e.id.as_str()).collect();
        let mut expected = [
            LASTPASS,
            UBLOCK_LITE,
            DARK_READER,
            SCREEN_RECORDER,
            EXTENSION_MANAGER,
            DEV_TOOL,
            SIDELOADED,
            POLICY,
            TAKEN_DOWN,
            PASSBUNDLE,
        ];
        expected.sort_unstable();
        assert_eq!(ids, expected, "{platform:?}");

        let lastpass = by_id(&found, LASTPASS);
        assert_eq!(
            (
                lastpass.name.as_str(),
                lastpass.version.as_str(),
                lastpass.source,
                lastpass.enabled
            ),
            (
                "LastPass: Free Password Manager",
                "4.150.0",
                Source::Store,
                true
            )
        );
        assert_eq!(
            lastpass.permissions,
            ["cookies", "scripting", "storage", "tabs"]
        );
        assert_eq!(lastpass.hosts, ["<all_urls>"]);
        assert_eq!(
            lastpass.flags,
            [
                Flag::PasswordManager,
                Flag::AllSites,
                Flag::EveryPage,
                Flag::Cookies
            ]
        );

        let quiet = by_id(&found, UBLOCK_LITE);
        assert!(quiet.flags.is_empty(), "{quiet:?}");

        // Its name from its default locale, its manifest from its folder,
        // from Secure Preferences; content scripts on every site.
        let dark = by_id(&found, DARK_READER);
        assert_eq!(
            (dark.name.as_str(), dark.version.as_str()),
            ("Dark Reader", "4.9.96")
        );
        assert_eq!(dark.hosts, ["*://*/*"]);
        assert_eq!(dark.flags, [Flag::AllSites, Flag::EveryPage]);

        let recorder = by_id(&found, SCREEN_RECORDER);
        assert!(!recorder.enabled);
        assert_eq!(recorder.flags, [Flag::CapturesScreen]);

        // What Chromium recorded it was granted wins over its manifest.
        let manager = by_id(&found, EXTENSION_MANAGER);
        assert_eq!(manager.permissions, ["management"]);
        assert_eq!(manager.hosts, ["https://intranet.acme.test/*"]);
        assert_eq!(manager.flags, [Flag::ManagesExtensions]);

        let dev = by_id(&found, DEV_TOOL);
        assert_eq!(
            (dev.name.as_str(), dev.source),
            ("Team Dev Tool", Source::Unpacked)
        );
        assert_eq!(dev.flags, [Flag::Unpacked]);

        let sideloaded = by_id(&found, SIDELOADED);
        assert_eq!(sideloaded.source, Source::Sideloaded);
        assert_eq!(sideloaded.flags, [Flag::EveryPage, Flag::Sideloaded]);

        let policy = by_id(&found, POLICY);
        assert_eq!(policy.source, Source::Policy);
        // A domain's every subdomain isn't every site.
        assert!(policy.flags.is_empty(), "{policy:?}");

        assert_eq!(by_id(&found, TAKEN_DOWN).flags, [Flag::OffStore]);

        // PassBundle's own reaches every page, and isn't another password manager.
        let own = by_id(&found, PASSBUNDLE);
        assert_eq!(own.flags, [Flag::AllSites, Flag::EveryPage, Flag::Unpacked]);
    }
}

#[test]
fn edge_and_brave_profiles_read_the_same_way_and_edges_own_store_counts() {
    for platform in PLATFORMS {
        let fixture = Fixture::new(platform);
        let edge = fixture.chromium(ChromiumProfile::new(Browser::Edge, "Default", "Profile 1"));
        fixture.chromium_extensions(
            &edge,
            &[ChromiumExtension {
                edge_store: true,
                ..ChromiumExtension::new(
                    "jbkfoedolllekgbhcbcoahefnbanhhlh",
                    "Password Vault for Edge",
                    "2025.12.0",
                )
                .location(1, false)
            }],
        );
        let brave = fixture.chromium(ChromiumProfile::new(Browser::Brave, "Default", "Person 1"));
        fixture.chromium_extensions(
            &brave,
            &[ChromiumExtension::new(
                UBLOCK_LITE,
                "uBlock Origin Lite",
                "2025.1.1",
            )],
        );
        let profiles = find_profiles(&fixture.home);
        let on_edge = read_extensions(profile_in(&profiles, Browser::Edge)).extensions;
        assert_eq!(on_edge.len(), 1, "{platform:?}");
        // From Edge's store, by its update address; a password manager by its store id.
        assert_eq!(on_edge[0].source, Source::Store);
        assert_eq!(on_edge[0].flags, [Flag::PasswordManager]);
        let on_brave = read_extensions(profile_in(&profiles, Browser::Brave)).extensions;
        assert_eq!(
            on_brave.iter().map(|e| e.id.as_str()).collect::<Vec<_>>(),
            [UBLOCK_LITE]
        );
    }
}

#[test]
fn lists_each_firefox_add_on_on_every_platform() {
    for platform in PLATFORMS {
        let fixture = Fixture::new(platform);
        let dir = fixture.firefox(FirefoxProfile {
            default: true,
            ..FirefoxProfile::new("abcd1234.default-release", "default-release")
        });
        fixture.firefox_add_ons(
            &dir,
            &[
                FirefoxAddOn::new(
                    "support@lastpass.com",
                    "LastPass: Free Password Manager",
                    "4.150.0",
                )
                .permissions(
                    &["tabs", "storage", "webRequest", "cookies"],
                    &["<all_urls>"],
                ),
                FirefoxAddOn::new("uBlock0@raymondhill.net", "uBlock Origin", "1.62.0")
                    .permissions(&["storage", "dns"], &[]),
                FirefoxAddOn {
                    installed_by: Some("enterprise-policy".into()),
                    ..FirefoxAddOn::new("sso@acme.test", "Acme Single Sign-On", "1.2.3")
                },
                FirefoxAddOn {
                    location: "app-temporary".into(),
                    installed_by: Some("temporary-addon".into()),
                    active: false,
                    ..FirefoxAddOn::new("dev-tool@acme.test", "Team Dev Tool", "0.0.1")
                },
                FirefoxAddOn {
                    foreign_install: true,
                    location: "app-system-share".into(),
                    ..FirefoxAddOn::new("coupons@helper.example", "Coupon Helper", "3.0")
                        .permissions(&["management"], &[])
                },
                FirefoxAddOn {
                    blocked: true,
                    ..FirefoxAddOn::new("free-vpn@forever.example", "Free VPN Forever", "9.9")
                },
                // Firefox's own, a theme, and a dictionary: left out.
                FirefoxAddOn {
                    location: "app-builtin".into(),
                    ..FirefoxAddOn::new("formautofill@mozilla.org", "Form Autofill", "1.0")
                },
                FirefoxAddOn {
                    location: "app-system-defaults".into(),
                    ..FirefoxAddOn::new("pictureinpicture@mozilla.org", "Picture-In-Picture", "1.0")
                },
                FirefoxAddOn {
                    kind: "theme".into(),
                    ..FirefoxAddOn::new("firefox-compact-dark@mozilla.org", "Dark", "1.3")
                },
                FirefoxAddOn {
                    kind: "dictionary".into(),
                    ..FirefoxAddOn::new(
                        "en-US@dictionaries.addons.mozilla.org",
                        "English Dictionary",
                        "1.0",
                    )
                },
            ],
        );
        let profiles = find_profiles(&fixture.home);
        let listing = read_extensions(profile_in(&profiles, Browser::Firefox));
        assert!(listing.complete, "{platform:?}");
        let found = listing.extensions;
        let ids: Vec<&str> = found.iter().map(|e| e.id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "coupons@helper.example",
                "dev-tool@acme.test",
                "free-vpn@forever.example",
                "sso@acme.test",
                "support@lastpass.com",
                "uBlock0@raymondhill.net",
            ],
            "{platform:?}"
        );
        let lastpass = by_id(&found, "support@lastpass.com");
        assert_eq!(lastpass.source, Source::Store);
        assert_eq!(
            lastpass.permissions,
            ["cookies", "storage", "tabs", "webRequest"]
        );
        assert_eq!(
            lastpass.flags,
            [
                Flag::PasswordManager,
                Flag::AllSites,
                Flag::EveryPage,
                Flag::Cookies
            ]
        );
        assert!(by_id(&found, "uBlock0@raymondhill.net").flags.is_empty());
        assert_eq!(by_id(&found, "sso@acme.test").source, Source::Policy);
        let dev = by_id(&found, "dev-tool@acme.test");
        assert_eq!((dev.source, dev.enabled), (Source::Unpacked, false));
        assert_eq!(dev.flags, [Flag::Unpacked]);
        let coupons = by_id(&found, "coupons@helper.example");
        assert_eq!(coupons.source, Source::Sideloaded);
        assert_eq!(coupons.flags, [Flag::ManagesExtensions, Flag::Sideloaded]);
        assert_eq!(
            by_id(&found, "free-vpn@forever.example").flags,
            [Flag::OffStore]
        );
    }
}

#[test]
fn nothing_beyond_each_extensions_own_fields_is_read_and_nothing_changes() {
    for platform in PLATFORMS {
        let fixture = Fixture::new(platform);
        let chrome = fixture.chromium(ChromiumProfile::new(Browser::Chrome, "Default", "Person 1"));
        fixture.chromium_extensions(&chrome, &chromium_extensions());
        let firefox = fixture.firefox(FirefoxProfile {
            default: true,
            ..FirefoxProfile::new("abcd1234.default-release", "default-release")
        });
        fixture.firefox_add_ons(
            &firefox,
            &[
                FirefoxAddOn::new("support@lastpass.com", "LastPass", "4.150.0")
                    .permissions(&["tabs"], &["<all_urls>"]),
            ],
        );
        let before = snapshot(&fixture.root);
        let profiles = find_profiles(&fixture.home);
        let read: Vec<Extension> = profiles
            .iter()
            .flat_map(|p| read_extensions(p).extensions)
            .collect();
        assert!(read.len() > 2, "{platform:?}");
        let said = format!("{read:?}");
        for never in NEVER_READ {
            assert!(
                !said.contains(never),
                "{never} was read on {platform:?}: {said}"
            );
        }
        // Firefox's optional permissions aren't granted, so they aren't counted.
        assert!(read
            .iter()
            .all(|e| !e.permissions.iter().any(|p| p.contains("optional"))));
        assert_eq!(
            snapshot(&fixture.root),
            before,
            "{platform:?}: reading changed a profile"
        );
    }
}

/// A profile with no extensions yet is a complete read of none. A file that
/// can't be parsed is an incomplete read, never an empty list, and the
/// other file's extensions still count; restored, it's whole again, and only
/// an extension really gone is gone.
#[test]
fn a_damaged_file_is_an_incomplete_read_never_an_empty_one() {
    let fixture = Fixture::new(Platform::this());
    let chrome = fixture.chromium(ChromiumProfile::new(Browser::Chrome, "Default", "Person 1"));
    let firefox = fixture.firefox(FirefoxProfile::new(
        "abcd1234.default-release",
        "default-release",
    ));
    let profiles = find_profiles(&fixture.home);
    for profile in &profiles {
        let listing = read_extensions(profile);
        assert!(listing.complete, "{}", profile.id);
        assert!(listing.extensions.is_empty(), "{}", profile.id);
    }
    fixture.chromium_extensions(
        &chrome,
        &[
            ChromiumExtension::new(LASTPASS, "LastPass", "4.150.0").hosts(&["<all_urls>"]),
            ChromiumExtension {
                secure: true,
                ..ChromiumExtension::new(SIDELOADED, "Coupon Helper", "3.0").location(2, false)
            },
        ],
    );
    let lastpass = || {
        FirefoxAddOn::new("support@lastpass.com", "LastPass", "4.150.0")
            .permissions(&["tabs"], &["<all_urls>"])
    };
    fixture.firefox_add_ons(&firefox, &[lastpass()]);
    let ids = |listing: &crate::Listing| {
        listing
            .extensions
            .iter()
            .map(|e| e.id.clone())
            .collect::<Vec<_>>()
    };
    let chrome_profile = profile_in(&profiles, Browser::Chrome);
    let firefox_profile = profile_in(&profiles, Browser::Firefox);
    let whole_chrome = read_extensions(chrome_profile);
    assert!(whole_chrome.complete);
    assert_eq!(ids(&whole_chrome).len(), 2);
    let whole_firefox = read_extensions(firefox_profile);
    assert!(whole_firefox.complete);
    assert_eq!(ids(&whole_firefox), ["support@lastpass.com"]);

    // Damaged: Firefox's one file, and one of Chrome's two.
    let kept = std::fs::read(firefox.join("extensions.json")).unwrap();
    std::fs::write(firefox.join("extensions.json"), "[1, 2").unwrap();
    let preferences = std::fs::read(chrome.join("Preferences")).unwrap();
    std::fs::write(chrome.join("Preferences"), "{ not json").unwrap();
    let broken_firefox = read_extensions(firefox_profile);
    assert!(!broken_firefox.complete);
    let broken_chrome = read_extensions(chrome_profile);
    assert!(!broken_chrome.complete);
    assert_eq!(ids(&broken_chrome), [SIDELOADED]);

    // Restored: whole again.
    std::fs::write(firefox.join("extensions.json"), &kept).unwrap();
    std::fs::write(chrome.join("Preferences"), &preferences).unwrap();
    assert_eq!(read_extensions(firefox_profile), whole_firefox);
    assert_eq!(read_extensions(chrome_profile), whole_chrome);

    // Uninstalled: a complete read of none.
    fixture.firefox_add_ons(&firefox, &[]);
    let none = read_extensions(firefox_profile);
    assert!(none.complete && none.extensions.is_empty());

    // An extension whose path points outside the profile's Extensions folder
    // isn't followed there.
    std::fs::write(
        chrome.join("Preferences"),
        serde_json::json!({ "extensions": { "settings": { LASTPASS: {
            "location": 1, "from_webstore": true, "path": "../../../elsewhere",
        } } } })
        .to_string(),
    )
    .unwrap();
    std::fs::write(chrome.join("Secure Preferences"), "{}").unwrap();
    let elsewhere = fixture.root.join("elsewhere");
    std::fs::create_dir_all(&elsewhere).unwrap();
    std::fs::write(
        elsewhere.join("manifest.json"),
        r#"{"name": "Not Read", "version": "6.6.6"}"#,
    )
    .unwrap();
    let found = read_extensions(chrome_profile).extensions;
    assert_eq!(found.len(), 1);
    // Known by its id, with nothing of the manifest it would have reached.
    assert_eq!(
        (found[0].name.as_str(), found[0].version.as_str()),
        (LASTPASS, "")
    );
    assert_eq!(found[0].flags, [Flag::PasswordManager]);
}

/// What an extension was granted once (`granted_permissions`) is never
/// read: without what it has now, only its manifest counts.
#[test]
fn what_an_extension_was_granted_once_is_never_read() {
    let fixture = Fixture::new(Platform::this());
    let chrome = fixture.chromium(ChromiumProfile::new(Browser::Chrome, "Default", "Person 1"));
    fixture.chromium_extensions(
        &chrome,
        &[ChromiumExtension {
            granted_only: Some((vec!["cookies".into()], vec!["<all_urls>".into()], vec![])),
            ..ChromiumExtension::new(UBLOCK_LITE, "uBlock Origin Lite", "2025.1.1")
                .permissions(&["storage"])
        }],
    );
    let profiles = find_profiles(&fixture.home);
    let found = read_extensions(profile_in(&profiles, Browser::Chrome)).extensions;
    assert_eq!(found[0].permissions, ["storage"]);
    assert!(found[0].hosts.is_empty());
    assert!(found[0].flags.is_empty(), "{:?}", found[0]);
}

/// 200 hosts and every site, as Chrome and Firefox keep them: the flags
/// come from all of them, the report keeps 200 with the one that reaches
/// every site, and the read says it was cut.
#[test]
fn flags_come_from_everything_before_a_list_is_cut() {
    let fixture = Fixture::new(Platform::this());
    let mut hosts: Vec<String> = (0..200)
        .map(|n| format!("http://a{n:03}.example.test/*"))
        .collect();
    hosts.push("https://*/*".into());
    let hosts: Vec<&str> = hosts.iter().map(String::as_str).collect();
    let chrome = fixture.chromium(ChromiumProfile::new(Browser::Chrome, "Default", "Person 1"));
    fixture.chromium_extensions(
        &chrome,
        &[ChromiumExtension::new(DARK_READER, "Page Helper", "1.0")
            .permissions(&["tabs"])
            .hosts(&hosts)],
    );
    let firefox = fixture.firefox(FirefoxProfile::new(
        "abcd1234.default-release",
        "default-release",
    ));
    fixture.firefox_add_ons(
        &firefox,
        &[
            FirefoxAddOn::new("helper@pages.example", "Page Helper", "1.0")
                .permissions(&["tabs"], &hosts),
        ],
    );
    for profile in find_profiles(&fixture.home) {
        let listing = read_extensions(&profile);
        assert!(!listing.complete, "{}", profile.id);
        let found = &listing.extensions[0];
        assert_eq!(
            found.flags,
            [Flag::AllSites, Flag::EveryPage],
            "{}",
            profile.id
        );
        assert_eq!(found.hosts.len(), 200, "{}", profile.id);
        assert!(
            found.hosts.iter().any(|h| h == "https://*/*"),
            "{}",
            profile.id
        );
    }
}

/// A profile's 300 extensions are a complete read; past that, 300 go,
/// flagged ones first, and the read says it was cut.
#[test]
fn past_three_hundred_extensions_the_flagged_ones_stay_and_the_read_is_incomplete() {
    let fixture = Fixture::new(Platform::this());
    let firefox = fixture.firefox(FirefoxProfile::new(
        "abcd1234.default-release",
        "default-release",
    ));
    let plain = |n: usize| FirefoxAddOn::new(&format!("plain{n:03}@example.test"), "Plain", "1.0");
    let mut add_ons: Vec<FirefoxAddOn> = (0..300).map(plain).collect();
    fixture.firefox_add_ons(&firefox, &add_ons);
    let profiles = find_profiles(&fixture.home);
    let listing = read_extensions(&profiles[0]);
    assert!(listing.complete);
    assert_eq!(listing.extensions.len(), 300);

    // A 301st, sorting last and flagged: it stays, and a plain one goes.
    add_ons.push(FirefoxAddOn {
        foreign_install: true,
        ..FirefoxAddOn::new("zz-coupons@helper.example", "Coupon Helper", "3.0")
    });
    fixture.firefox_add_ons(&firefox, &add_ons);
    let listing = read_extensions(&profiles[0]);
    assert!(!listing.complete);
    assert_eq!(listing.extensions.len(), 300);
    assert_eq!(
        listing.extensions.last().map(|e| e.id.as_str()),
        Some("zz-coupons@helper.example")
    );
}

/// Firefox keeps where an add-on's scripts run among its origins, not apart,
/// so reaching every site alone doesn't make it read every page there: that
/// takes an API that reads pages too.
#[test]
fn a_firefox_add_on_that_reaches_every_site_reads_every_page_only_with_an_api_for_it() {
    let fixture = Fixture::new(Platform::this());
    let firefox = fixture.firefox(FirefoxProfile::new(
        "abcd1234.default-release",
        "default-release",
    ));
    fixture.firefox_add_ons(
        &firefox,
        &[FirefoxAddOn::new("reach@example.test", "Reach", "1.0")
            .permissions(&["storage"], &["<all_urls>"])],
    );
    let profiles = find_profiles(&fixture.home);
    let found = read_extensions(&profiles[0]).extensions;
    assert_eq!(found[0].flags, [Flag::AllSites]);
}

#[test]
fn password_managers_by_store_id_or_by_name_in_whole_words() {
    for (id, name) in [
        (LASTPASS, "Whatever it's called now"),
        (
            "aeblfdkhhhdcdjpifhhbdiojplfjncoa",
            "1Password: Password Manager",
        ),
        ("nngceckbapebfimnlniiiahkandclblb", "Password Manager"),
        ("{446900e4-71c2-419f-a6a7-df9c091e268b}", "Password Manager"),
        ("unknown-id@example.test", "Dashlane: Password Manager"),
        (
            "unknown-id@example.test",
            "Keeper® Password Manager & Digital Vault",
        ),
        (
            "unknown-id@example.test",
            "NordPass® Password Manager & Digital Wallet",
        ),
        (
            "unknown-id@example.test",
            "Proton Pass: Free Password Manager",
        ),
        ("unknown-id@example.test", "KeePassXC-Browser"),
    ] {
        assert!(password_manager(id, name), "{id} {name}");
    }
    for (id, name) in [
        (PASSBUNDLE, "PassBundle"),
        ("unknown-id@example.test", "Tab Keeper"),
        ("unknown-id@example.test", "Openpass Helper"),
        ("unknown-id@example.test", "Password Generator"),
        ("unknown-id@example.test", "Bookkeeper Pro"),
    ] {
        assert!(!password_manager(id, name), "{id} {name}");
    }
}

#[test]
fn every_site_is_a_pattern_whose_host_is_any() {
    for all in [
        "<all_urls>",
        "*://*/*",
        "https://*/*",
        "http://*/",
        "*://*/path*",
    ] {
        assert!(every_site(all), "{all}");
    }
    for some in [
        "https://*.acme.test/*",
        "https://acme.test/*",
        "file:///*",
        "chrome://*/*",
        "storage",
    ] {
        assert!(!every_site(some), "{some}");
    }
}
