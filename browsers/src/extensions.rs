//! The extensions in a browser profile, for the inventory an organization
//! sees (meta repo DESIGN.md, "Browser extension management"): each one's
//! id, name, version, where it came from, whether it's on, its permissions
//! and host access, and its flags. Nothing else.
//!
//! - **Chromium browsers:** the profile's `Preferences` and `Secure
//!   Preferences`, only `extensions.settings`, and in each extension's entry
//!   only the fields below. Where an entry doesn't carry its manifest, the
//!   extension's own `manifest.json` (in the profile's `Extensions` folder, or
//!   the folder an unpacked one was loaded from), and for a name like
//!   `__MSG_appName__`, that one message from its default locale.
//! - **Firefox:** the profile's `extensions.json`, only the fields below.
//! - **Never** history, cookies, other browsing data, an extension's storage
//!   or its code, or any other preference. Nothing is written, and the
//!   browser can be open.
//!
//! The browser's own parts (Chromium's component extensions, Firefox's
//! built-in and system add-ons), themes, dictionaries, and language packs are
//! left out.

use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;

use serde::Deserialize;
use serde_json::Value;

use crate::{Browser, Profile};

/// Where an extension came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Source {
    /// Its store, or with the browser by default.
    Store,
    /// An administrator's policy.
    Policy,
    /// Loaded unpacked (developer mode), or from the command line.
    Unpacked,
    /// Put there by another program, or from a file: not from a store.
    Sideloaded,
}

impl Source {
    /// Its name in a report.
    pub fn key(self) -> &'static str {
        match self {
            Source::Store => "store",
            Source::Policy => "policy",
            Source::Unpacked => "unpacked",
            Source::Sideloaded => "sideloaded",
        }
    }
}

/// What makes an extension worth an admin's look.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Flag {
    /// Another password manager.
    PasswordManager,
    /// Host access to every site.
    AllSites,
    /// Reads or changes every page.
    EveryPage,
    /// Reads cookies.
    Cookies,
    /// Manages other extensions.
    ManagesExtensions,
    /// Captures the screen.
    CapturesScreen,
    Sideloaded,
    Unpacked,
    /// The browser says its store took it down.
    OffStore,
}

impl Flag {
    /// Its name in a report.
    pub fn key(self) -> &'static str {
        match self {
            Flag::PasswordManager => "passwordManager",
            Flag::AllSites => "allSites",
            Flag::EveryPage => "everyPage",
            Flag::Cookies => "cookies",
            Flag::ManagesExtensions => "managesExtensions",
            Flag::CapturesScreen => "capturesScreen",
            Flag::Sideloaded => "sideloaded",
            Flag::Unpacked => "unpacked",
            Flag::OffStore => "offStore",
        }
    }
}

/// One extension, as read: nothing else of it is kept.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Extension {
    pub id: String,
    pub name: String,
    pub version: String,
    pub source: Source,
    /// Turned on in the browser.
    pub enabled: bool,
    /// Its API permissions, sorted, each once.
    pub permissions: Vec<String>,
    /// Its host access: the patterns of the sites it reaches, sorted, each once.
    pub hosts: Vec<String>,
    /// In the order of `Flag`.
    pub flags: Vec<Flag>,
}

/// The most a report takes, as the server checks it: longer names are cut,
/// and anything else too long is left out.
const MOST_NAME: usize = 128;
const MOST_VERSION: usize = 64;
const MOST_ID: usize = 128;
const MOST_ITEM: usize = 256;
const MOST_LISTED: usize = 200;
/// The most extensions one profile reports.
pub const MOST_EXTENSIONS: usize = 300;
/// The largest file read: a manifest or a messages file is a few kilobytes.
const MOST_FILE: u64 = 4 << 20;

/// The extensions in this profile, sorted by id. Read only: nothing is
/// changed, and nothing beyond the fields above is kept.
pub fn read(profile: &Profile) -> Vec<Extension> {
    let mut found = match profile.browser {
        Browser::Firefox => firefox(profile),
        Browser::Safari => Vec::new(),
        _ => chromium(profile),
    };
    found.sort_by(|a, b| a.id.cmp(&b.id));
    found.dedup_by(|a, b| a.id == b.id);
    found.truncate(MOST_EXTENSIONS);
    found
}

fn read_json(path: &Path) -> Option<Value> {
    let file = std::fs::File::open(path).ok()?;
    if file.metadata().ok()?.len() > 64 << 20 {
        return None;
    }
    serde_json::from_reader(std::io::BufReader::new(file)).ok()
}

fn read_small_json(path: &Path) -> Option<Value> {
    if std::fs::metadata(path).ok()?.len() > MOST_FILE {
        return None;
    }
    serde_json::from_str(&std::fs::read_to_string(path).ok()?).ok()
}

/// One line of text, without control characters, at most `most` characters.
fn clean(text: &str, most: usize) -> String {
    text.chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .chars()
        .take(most)
        .collect::<String>()
        .trim()
        .to_owned()
}

/// The strings in a JSON list (and, for Chromium's permissions with
/// settings, each object's one key), cleaned; too long ones left out.
fn strings(value: &Value) -> Vec<String> {
    value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|item| match item {
            Value::String(s) => Some(s.clone()),
            Value::Object(o) if o.len() == 1 => o.keys().next().cloned(),
            _ => None,
        })
        .filter(|s| s.chars().count() <= MOST_ITEM && !s.chars().any(char::is_control))
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect()
}

/// Sorted, each once, at most MOST_LISTED.
fn sorted(items: impl IntoIterator<Item = String>) -> Vec<String> {
    items
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .take(MOST_LISTED)
        .collect()
}

/// A host pattern, not an API permission: `<all_urls>`, or `scheme://...`.
fn is_host(pattern: &str) -> bool {
    pattern == "<all_urls>" || pattern.contains("://")
}

/// A pattern that reaches every site: `<all_urls>`, or a web pattern whose
/// host is `*` (`*://*/*`, `https://*/*`).
pub fn every_site(pattern: &str) -> bool {
    if pattern == "<all_urls>" {
        return true;
    }
    let Some((scheme, rest)) = pattern.split_once("://") else {
        return false;
    };
    let host = rest.split('/').next().unwrap_or_default();
    matches!(scheme, "*" | "http" | "https" | "ws" | "wss") && host == "*"
}

// The data: other password managers, by store id and by name.

#[derive(Deserialize)]
struct Managers {
    managers: Vec<Manager>,
}

#[derive(Deserialize)]
struct Manager {
    phrases: Vec<String>,
    ids: Vec<String>,
}

fn managers() -> &'static [Manager] {
    static LIST: OnceLock<Vec<Manager>> = OnceLock::new();
    LIST.get_or_init(|| {
        serde_json::from_str::<Managers>(include_str!("password_managers.json"))
            .expect("password_managers.json is valid")
            .managers
    })
}

/// A name's words: lowercase, split at anything but a letter or a digit.
fn words(text: &str) -> Vec<String> {
    text.to_lowercase()
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Whether an extension is another password manager: its store id is one
/// on the list, or its name has one of the list's phrases as whole words.
/// PassBundle's own never is: neither its ids nor its name are on the list.
pub fn password_manager(id: &str, name: &str) -> bool {
    let named = words(name);
    managers().iter().any(|m| {
        m.ids.iter().any(|known| known.eq_ignore_ascii_case(id))
            || m.phrases.iter().any(|phrase| {
                let phrase = words(phrase);
                !phrase.is_empty() && named.windows(phrase.len()).any(|w| w == phrase.as_slice())
            })
    })
}

/// What an extension's permissions and host access come to.
struct Reach<'a> {
    permissions: &'a [String],
    hosts: &'a [String],
    /// Where its content scripts run, apart from `hosts`.
    scripts: &'a [String],
}

/// Its flags, in the order of `Flag`.
fn flags(id: &str, name: &str, source: Source, reach: Reach<'_>, off_store: bool) -> Vec<Flag> {
    let has = |p: &str| reach.permissions.iter().any(|x| x == p);
    let all_sites = reach.hosts.iter().any(|h| every_site(h));
    let scripts_everywhere = reach.scripts.iter().any(|h| every_site(h));
    let reaches_pages = [
        "scripting",
        "tabs",
        "webRequest",
        "webRequestBlocking",
        "declarativeNetRequestWithHostAccess",
    ]
    .iter()
    .any(|p| has(*p));
    let every_page =
        scripts_everywhere || (all_sites && reaches_pages) || has("debugger") || has("proxy");
    [
        (Flag::PasswordManager, password_manager(id, name)),
        (Flag::AllSites, all_sites),
        (Flag::EveryPage, every_page),
        (Flag::Cookies, has("cookies")),
        (Flag::ManagesExtensions, has("management")),
        (
            Flag::CapturesScreen,
            has("desktopCapture") || has("tabCapture"),
        ),
        (Flag::Sideloaded, source == Source::Sideloaded),
        (Flag::Unpacked, source == Source::Unpacked),
        (Flag::OffStore, off_store),
    ]
    .into_iter()
    .filter(|(_, on)| *on)
    .map(|(flag, _)| flag)
    .collect()
}

// Chromium.

/// What a missing field reads as.
static NULL: Value = Value::Null;

/// A Chromium extension's id: 32 letters from a to p.
fn chromium_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| (b'a'..=b'p').contains(&b))
}

/// The stores Chromium browsers update extensions from: Chrome's (which
/// Brave and Vivaldi use too), Edge's, and Opera's.
fn store_update(url: &Value) -> bool {
    let Some(url) = url.as_str() else {
        return false;
    };
    let host = url
        .strip_prefix("https://")
        .and_then(|rest| rest.split('/').next())
        .unwrap_or_default();
    matches!(
        host,
        "clients2.google.com" | "edge.microsoft.com" | "extension-updates.opera.com"
    )
}

/// Each extension's entry in the profile's preferences, `Secure Preferences`
/// over `Preferences` field by field, as Chromium keeps some in each.
fn chromium_entries(profile: &Profile) -> Vec<(String, serde_json::Map<String, Value>)> {
    let mut entries: Vec<(String, serde_json::Map<String, Value>)> = Vec::new();
    for file in ["Preferences", "Secure Preferences"] {
        let Some(mut prefs) = read_json(&profile.dir.join(file)) else {
            continue;
        };
        // Only extensions.settings; the rest is dropped as it's read.
        let Some(Value::Object(settings)) =
            prefs.pointer_mut("/extensions/settings").map(Value::take)
        else {
            continue;
        };
        for (id, entry) in settings {
            let Value::Object(entry) = entry else {
                continue;
            };
            match entries.iter_mut().find(|(known, _)| known == &id) {
                Some((_, kept)) => kept.extend(entry),
                None => entries.push((id, entry)),
            }
        }
    }
    entries
}

/// The folder an extension is installed in: a plain relative path in the
/// profile's `Extensions` folder (never `..`), or, for one loaded unpacked,
/// the folder it was loaded from.
fn chromium_dir(
    profile: &Profile,
    entry: &serde_json::Map<String, Value>,
    unpacked: bool,
) -> Option<PathBuf> {
    let path = PathBuf::from(entry.get("path")?.as_str()?);
    if path.is_absolute() {
        return unpacked.then_some(path);
    }
    if path.components().all(|c| matches!(c, Component::Normal(_))) {
        Some(profile.dir.join("Extensions").join(path))
    } else {
        None
    }
}

/// A name like `__MSG_appName__`, as its default locale has it; anything
/// else as it is.
fn localized(name: &str, dir: Option<&Path>, manifest: &Value) -> Option<String> {
    let Some(key) = name
        .strip_prefix("__MSG_")
        .and_then(|k| k.strip_suffix("__"))
    else {
        return Some(name.to_owned());
    };
    let locale = manifest["default_locale"].as_str()?;
    if locale.is_empty()
        || !locale
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return None;
    }
    let messages = read_small_json(&dir?.join("_locales").join(locale).join("messages.json"))?;
    let (_, message) = messages
        .as_object()?
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))?;
    message["message"].as_str().map(str::to_owned)
}

fn chromium(profile: &Profile) -> Vec<Extension> {
    chromium_entries(profile)
        .into_iter()
        .filter_map(|(id, entry)| chromium_extension(profile, &id, &entry))
        .collect()
}

fn chromium_extension(
    profile: &Profile,
    id: &str,
    entry: &serde_json::Map<String, Value>,
) -> Option<Extension> {
    if !chromium_id(id) {
        return None;
    }
    let field = |key: &str| entry.get(key).unwrap_or(&NULL);
    let location = field("location").as_i64().unwrap_or(0);
    // The browser's own parts.
    if matches!(location, 5 | 10) {
        return None;
    }
    let unpacked = matches!(location, 4 | 8);
    let dir = chromium_dir(profile, entry, unpacked);
    let manifest = match field("manifest") {
        Value::Object(_) => field("manifest").clone(),
        _ => dir
            .as_deref()
            .and_then(|d| read_small_json(&d.join("manifest.json")))
            .unwrap_or(Value::Null),
    };
    if manifest.get("theme").is_some() {
        return None;
    }
    let name = manifest["name"]
        .as_str()
        .and_then(|n| localized(n, dir.as_deref(), &manifest))
        .map(|n| clean(&n, MOST_NAME))
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| id.to_owned());
    let version = manifest["version"]
        .as_str()
        .map(|v| clean(v, MOST_VERSION))
        .unwrap_or_default();

    let from_store =
        field("from_webstore").as_bool() == Some(true) || store_update(&manifest["update_url"]);
    let by_default = field("was_installed_by_default").as_bool() == Some(true)
        || field("was_installed_by_oem").as_bool() == Some(true);
    let source = match location {
        7 | 9 => Source::Policy,
        4 | 8 => Source::Unpacked,
        1 if from_store => Source::Store,
        2 | 3 | 6 if by_default => Source::Store,
        _ => Source::Sideloaded,
    };
    let disabled_for = match field("disable_reasons") {
        Value::Number(n) => n.as_u64().unwrap_or(1) != 0,
        Value::Array(reasons) => !reasons.is_empty(),
        _ => false,
    };
    let enabled = !disabled_for && field("state").as_i64() != Some(0);
    // Chromium's blocklist: malware, a security problem, a policy
    // violation, or potentially unwanted. It marks what the store took down.
    let off_store = ["blacklist_state", "blocklist_state"]
        .iter()
        .any(|&k| matches!(field(k).as_i64(), Some(1..=4)));

    // What it has now, where the preferences say; else what its manifest asks for.
    let granted = [field("active_permissions"), field("granted_permissions")]
        .into_iter()
        .find(|p| p.is_object());
    let (permissions, hosts, scripts) = match granted {
        Some(granted) => {
            let mut permissions = strings(&granted["api"]);
            permissions.extend(strings(&granted["manifest_permissions"]));
            (
                permissions,
                strings(&granted["explicit_host"]),
                strings(&granted["scriptable_host"]),
            )
        }
        None => {
            let (mut hosts, permissions): (Vec<String>, Vec<String>) =
                strings(&manifest["permissions"])
                    .into_iter()
                    .partition(|p| is_host(p));
            hosts.extend(strings(&manifest["host_permissions"]));
            let scripts: Vec<String> = manifest["content_scripts"]
                .as_array()
                .into_iter()
                .flatten()
                .flat_map(|script| strings(&script["matches"]))
                .collect();
            (permissions, hosts, scripts)
        }
    };
    let permissions = sorted(permissions);
    let hosts = sorted(hosts.into_iter().chain(scripts.iter().cloned()));
    let flags = flags(
        id,
        &name,
        source,
        Reach {
            permissions: &permissions,
            hosts: &hosts,
            scripts: &scripts,
        },
        off_store,
    );
    Some(Extension {
        id: id.to_owned(),
        name,
        version,
        source,
        enabled,
        permissions,
        hosts,
        flags,
    })
}

// Firefox.

/// Firefox's own add-ons, never a person's.
const FIREFOX_OWN: [&str; 3] = ["app-builtin", "app-system-defaults", "app-system-addons"];
/// Where add-ons that another program put there are.
const FIREFOX_ELSEWHERE: [&str; 6] = [
    "app-global",
    "app-system-local",
    "app-system-share",
    "app-system-user",
    "winreg-app-global",
    "winreg-app-user",
];

fn firefox(profile: &Profile) -> Vec<Extension> {
    let Some(mut file) = read_json(&profile.dir.join("extensions.json")) else {
        return Vec::new();
    };
    let Value::Array(addons) = file["addons"].take() else {
        return Vec::new();
    };
    addons.iter().filter_map(firefox_add_on).collect()
}

fn firefox_add_on(addon: &Value) -> Option<Extension> {
    let kind = addon["type"].as_str().unwrap_or("extension");
    if !matches!(kind, "extension" | "webextension") {
        return None;
    }
    let location = addon["location"].as_str().unwrap_or_default();
    if FIREFOX_OWN.contains(&location) {
        return None;
    }
    let id = addon["id"].as_str().filter(|id| {
        (1..=MOST_ID).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_graphic())
    })?;
    let name = addon["defaultLocale"]["name"]
        .as_str()
        .map(|n| clean(n, MOST_NAME))
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| id.to_owned());
    let version = addon["version"]
        .as_str()
        .map(|v| clean(v, MOST_VERSION))
        .unwrap_or_default();
    let enabled = match addon["active"].as_bool() {
        Some(active) => active,
        None => {
            addon["userDisabled"].as_bool() != Some(true)
                && addon["appDisabled"].as_bool() != Some(true)
        }
    };
    let installed_by = addon["installTelemetryInfo"]["source"].as_str();
    let source = if installed_by == Some("enterprise-policy") {
        Source::Policy
    } else if location == "app-temporary" || installed_by == Some("temporary-addon") {
        Source::Unpacked
    } else if addon["foreignInstall"].as_bool() == Some(true)
        || FIREFOX_ELSEWHERE.contains(&location)
        || installed_by == Some("file-url")
    {
        Source::Sideloaded
    } else {
        Source::Store
    };
    let off_store = addon["blocklistState"].as_i64() == Some(2);
    let permissions = sorted(strings(&addon["userPermissions"]["permissions"]));
    let hosts = sorted(strings(&addon["userPermissions"]["origins"]));
    let flags = flags(
        id,
        &name,
        source,
        Reach {
            permissions: &permissions,
            hosts: &hosts,
            scripts: &[],
        },
        off_store,
    );
    Some(Extension {
        id: id.to_owned(),
        name,
        version,
        source,
        enabled,
        permissions,
        hosts,
        flags,
    })
}
