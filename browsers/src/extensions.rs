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
//!   or its code, or any other preference. Each file is parsed into the
//!   fields above alone, and the rest is skipped as it's read, never held.
//!   Nothing is written, and the browser can be open.
//!
//! A read is **complete** only when every file that lists a profile's
//! extensions was read and nothing was left out for a limit: a damaged or
//! oversized file, or a list past the limits, says so instead of looking
//! like a profile with fewer extensions. Flags come from everything an
//! extension has, before its lists are cut to what a report takes.
//!
//! The browser's own parts (Chromium's component extensions, Firefox's
//! built-in and system add-ons), themes, dictionaries, and language packs are
//! left out.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;

use serde::de::{DeserializeOwned, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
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

/// A profile's extensions, as read.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Listing {
    /// Sorted by id.
    pub extensions: Vec<Extension>,
    /// Every file that lists them was read, and nothing was left out for a
    /// limit. A file that isn't there (a profile with no extensions yet) is
    /// nothing to read; one that can't be opened or parsed, or is too big,
    /// makes the read incomplete, never an empty list.
    pub complete: bool,
}

/// The most a report takes, as the server checks it: longer names are cut,
/// and anything else too long is left out (the read is then incomplete).
const MOST_NAME: usize = 128;
const MOST_VERSION: usize = 64;
const MOST_ID: usize = 128;
const MOST_ITEM: usize = 256;
/// The most permissions, or hosts, one extension reports.
pub const MOST_LISTED: usize = 200;
/// The most extensions one profile reports.
pub const MOST_EXTENSIONS: usize = 300;
/// The largest preferences or `extensions.json` read.
const MOST_LIST_FILE: u64 = 64 << 20;
/// The largest file read for one extension: a manifest or a messages file
/// is a few kilobytes.
const MOST_FILE: u64 = 4 << 20;

/// The extensions in this profile, sorted by id, and whether the read was
/// complete. Read only: nothing is changed, and nothing beyond the fields
/// above is kept. Past MOST_EXTENSIONS, flagged ones are kept first.
pub fn read(profile: &Profile) -> Listing {
    let mut listing = match profile.browser {
        Browser::Firefox => firefox(profile),
        Browser::Safari => Listing {
            extensions: Vec::new(),
            complete: true,
        },
        _ => chromium(profile),
    };
    let found = &mut listing.extensions;
    found.sort_by(|a, b| a.id.cmp(&b.id));
    found.dedup_by(|a, b| a.id == b.id);
    if found.len() > MOST_EXTENSIONS {
        found.sort_by(|a, b| (a.flags.is_empty(), &a.id).cmp(&(b.flags.is_empty(), &b.id)));
        found.truncate(MOST_EXTENSIONS);
        found.sort_by(|a, b| a.id.cmp(&b.id));
        listing.complete = false;
    }
    listing
}

/// What reading a file came to.
enum File<T> {
    /// It isn't there: nothing to read.
    Missing,
    Read(T),
    /// It's there, and couldn't be opened or parsed, or is over `most`.
    Failed,
}

/// A JSON file, into `T`, which names the only fields kept: the rest is
/// skipped as it's parsed, never held.
fn read_file<T: DeserializeOwned>(path: &Path, most: u64) -> File<T> {
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return File::Missing,
        Err(_) => return File::Failed,
    };
    match file.metadata() {
        Ok(meta) if meta.len() <= most => {}
        _ => return File::Failed,
    }
    match serde_json::from_reader(std::io::BufReader::new(file)) {
        Ok(read) => File::Read(read),
        Err(_) => File::Failed,
    }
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

/// A JSON list of strings, as Chromium and Firefox keep permissions: each
/// string, trimmed, and for one of Chromium's permissions with settings (an
/// object with one key), its name. Anything else in it, or anything but a
/// list, is skipped as it's parsed.
#[derive(Clone, Debug, Default)]
struct Strings(Vec<String>);

impl<'de> Deserialize<'de> for Strings {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct List;
        impl<'de> Visitor<'de> for List {
            type Value = Strings;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a list of strings")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Strings, A::Error> {
                let mut items = Vec::new();
                while let Some(Item(item)) = seq.next_element()? {
                    items.extend(item);
                }
                Ok(Strings(items))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Strings, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(Strings::default())
            }
            fn visit_str<E>(self, _: &str) -> Result<Strings, E> {
                Ok(Strings::default())
            }
            fn visit_bool<E>(self, _: bool) -> Result<Strings, E> {
                Ok(Strings::default())
            }
            fn visit_i64<E>(self, _: i64) -> Result<Strings, E> {
                Ok(Strings::default())
            }
            fn visit_u64<E>(self, _: u64) -> Result<Strings, E> {
                Ok(Strings::default())
            }
            fn visit_f64<E>(self, _: f64) -> Result<Strings, E> {
                Ok(Strings::default())
            }
            fn visit_unit<E>(self) -> Result<Strings, E> {
                Ok(Strings::default())
            }
        }
        d.deserialize_any(List)
    }
}

/// One entry of `Strings`.
struct Item(Option<String>);

impl<'de> Deserialize<'de> for Item {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct One;
        impl<'de> Visitor<'de> for One {
            type Value = Item;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a string")
            }
            fn visit_str<E>(self, s: &str) -> Result<Item, E> {
                let s = s.trim();
                Ok(Item((!s.is_empty()).then(|| s.to_owned())))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Item, A::Error> {
                let mut keys = Vec::new();
                while let Some((key, IgnoredAny)) = map.next_entry::<String, IgnoredAny>()? {
                    keys.push(key);
                }
                Ok(Item(match keys.as_slice() {
                    [one] => Some(one.trim().to_owned()).filter(|k| !k.is_empty()),
                    _ => None,
                }))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Item, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(Item(None))
            }
            fn visit_bool<E>(self, _: bool) -> Result<Item, E> {
                Ok(Item(None))
            }
            fn visit_i64<E>(self, _: i64) -> Result<Item, E> {
                Ok(Item(None))
            }
            fn visit_u64<E>(self, _: u64) -> Result<Item, E> {
                Ok(Item(None))
            }
            fn visit_f64<E>(self, _: f64) -> Result<Item, E> {
                Ok(Item(None))
            }
            fn visit_unit<E>(self) -> Result<Item, E> {
                Ok(Item(None))
            }
        }
        d.deserialize_any(One)
    }
}

fn list(strings: Option<&Strings>) -> Vec<String> {
    strings.map(|s| s.0.clone()).unwrap_or_default()
}

/// What goes in a report of a list: sorted, each once, without control
/// characters or anything over MOST_ITEM characters, at most MOST_LISTED,
/// with patterns that reach every site kept first, so the list still shows
/// what made its flags. True when something was left out.
fn sendable(items: &[String]) -> (Vec<String>, bool) {
    let fits: BTreeSet<String> = items
        .iter()
        .filter(|s| s.chars().count() <= MOST_ITEM && !s.chars().any(char::is_control))
        .cloned()
        .collect();
    let unique = items.iter().collect::<BTreeSet<_>>().len();
    let mut cut = fits.len() < unique;
    if fits.len() <= MOST_LISTED {
        return (fits.into_iter().collect(), cut);
    }
    cut = true;
    let (broad, rest): (Vec<String>, Vec<String>) = fits.into_iter().partition(|p| every_site(p));
    let kept: BTreeSet<String> = broad.into_iter().chain(rest).take(MOST_LISTED).collect();
    (kept.into_iter().collect(), cut)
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
    .into_iter()
    .any(has);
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

/// An extension as it goes in a report: its flags from everything it has,
/// then its lists cut to what a report takes. True when a list was cut.
#[allow(clippy::too_many_arguments)]
fn extension(
    id: &str,
    name: String,
    version: String,
    source: Source,
    enabled: bool,
    permissions: &[String],
    hosts: &[String],
    scripts: &[String],
    off_store: bool,
) -> (Extension, bool) {
    // Its host access is where it reaches, its scripts' too.
    let all_hosts: Vec<String> = hosts.iter().chain(scripts).cloned().collect();
    let reach = Reach {
        permissions,
        hosts: &all_hosts,
        scripts,
    };
    let flags = flags(id, &name, source, reach, off_store);
    let (permissions, cut_permissions) = sendable(permissions);
    let (hosts, cut_hosts) = sendable(&all_hosts);
    (
        Extension {
            id: id.to_owned(),
            name,
            version,
            source,
            enabled,
            permissions,
            hosts,
            flags,
        },
        cut_permissions || cut_hosts,
    )
}

// Chromium.

/// A Chromium profile's preferences: only `extensions.settings`.
#[derive(Deserialize)]
struct ChromiumPrefs {
    extensions: Option<ChromiumSection>,
}

#[derive(Deserialize)]
struct ChromiumSection {
    settings: Option<BTreeMap<String, ChromiumEntry>>,
}

/// One extension's entry in the preferences: only these fields. Never
/// `granted_permissions` (what it was once given), nor its settings,
/// preferences, or events.
#[derive(Clone, Default, Deserialize)]
struct ChromiumEntry {
    location: Option<Value>,
    path: Option<Value>,
    manifest: Option<Manifest>,
    from_webstore: Option<Value>,
    was_installed_by_default: Option<Value>,
    was_installed_by_oem: Option<Value>,
    disable_reasons: Option<Value>,
    state: Option<Value>,
    blacklist_state: Option<Value>,
    blocklist_state: Option<Value>,
    active_permissions: Option<Granted>,
}

impl ChromiumEntry {
    /// `later`'s fields over these, where it has them, as Chromium keeps
    /// some of an extension's fields in each preferences file.
    fn overlay(&mut self, later: ChromiumEntry) {
        macro_rules! over {
            ($($field:ident),*) => {
                $(if later.$field.is_some() {
                    self.$field = later.$field;
                })*
            };
        }
        over!(
            location,
            path,
            manifest,
            from_webstore,
            was_installed_by_default,
            was_installed_by_oem,
            disable_reasons,
            state,
            blacklist_state,
            blocklist_state,
            active_permissions
        );
    }
}

/// What Chromium records an extension has now.
#[derive(Clone, Default, Deserialize)]
struct Granted {
    api: Option<Strings>,
    manifest_permissions: Option<Strings>,
    explicit_host: Option<Strings>,
    scriptable_host: Option<Strings>,
}

/// An extension's manifest: only these fields.
#[derive(Clone, Default, Deserialize)]
struct Manifest {
    name: Option<Value>,
    version: Option<Value>,
    default_locale: Option<Value>,
    update_url: Option<Value>,
    theme: Option<IgnoredAny>,
    permissions: Option<Strings>,
    host_permissions: Option<Strings>,
    content_scripts: Option<Vec<ContentScript>>,
}

#[derive(Clone, Default, Deserialize)]
struct ContentScript {
    matches: Option<Strings>,
}

/// One message of an extension's locale: only its text.
#[derive(Deserialize)]
struct Message {
    message: Option<Value>,
}

/// A Chromium extension's id: 32 letters from a to p.
fn chromium_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| (b'a'..=b'p').contains(&b))
}

/// The stores Chromium browsers update extensions from: Chrome's (which
/// Brave and Vivaldi use too), Edge's, and Opera's.
fn store_update(url: Option<&Value>) -> bool {
    let Some(url) = url.and_then(Value::as_str) else {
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
/// over `Preferences` field by field, as Chromium keeps some in each, and
/// whether both files that are there were read.
fn chromium_entries(profile: &Profile) -> (Vec<(String, ChromiumEntry)>, bool) {
    let mut entries: Vec<(String, ChromiumEntry)> = Vec::new();
    let mut complete = true;
    for file in ["Preferences", "Secure Preferences"] {
        let prefs = match read_file::<ChromiumPrefs>(&profile.dir.join(file), MOST_LIST_FILE) {
            File::Read(prefs) => prefs,
            File::Missing => continue,
            File::Failed => {
                complete = false;
                continue;
            }
        };
        let settings = prefs
            .extensions
            .and_then(|e| e.settings)
            .unwrap_or_default();
        for (id, entry) in settings {
            match entries.iter_mut().find(|(known, _)| known == &id) {
                Some((_, kept)) => kept.overlay(entry),
                None => entries.push((id, entry)),
            }
        }
    }
    (entries, complete)
}

/// The folder an extension is installed in: a plain relative path in the
/// profile's `Extensions` folder (never `..`), or, for one loaded unpacked,
/// the folder it was loaded from.
fn chromium_dir(profile: &Profile, entry: &ChromiumEntry, unpacked: bool) -> Option<PathBuf> {
    let path = PathBuf::from(entry.path.as_ref()?.as_str()?);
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
fn localized(name: &str, dir: Option<&Path>, manifest: &Manifest) -> Option<String> {
    let Some(key) = name
        .strip_prefix("__MSG_")
        .and_then(|k| k.strip_suffix("__"))
    else {
        return Some(name.to_owned());
    };
    let locale = text(&manifest.default_locale)?;
    if locale.is_empty()
        || !locale
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return None;
    }
    let path = dir?.join("_locales").join(locale).join("messages.json");
    let File::Read(messages) = read_file::<BTreeMap<String, Message>>(&path, MOST_FILE) else {
        return None;
    };
    let (_, message) = messages.iter().find(|(k, _)| k.eq_ignore_ascii_case(key))?;
    message.message.as_ref()?.as_str().map(str::to_owned)
}

fn chromium(profile: &Profile) -> Listing {
    let (entries, mut complete) = chromium_entries(profile);
    let mut extensions = Vec::new();
    for (id, entry) in entries {
        if let Some((extension, whole)) = chromium_extension(profile, &id, &entry) {
            extensions.push(extension);
            complete &= whole;
        }
    }
    Listing {
        extensions,
        complete,
    }
}

/// One Chromium extension, and whether all of it was read.
fn chromium_extension(
    profile: &Profile,
    id: &str,
    entry: &ChromiumEntry,
) -> Option<(Extension, bool)> {
    if !chromium_id(id) {
        return None;
    }
    let location = number(&entry.location).unwrap_or(0);
    // The browser's own parts.
    if matches!(location, 5 | 10) {
        return None;
    }
    let unpacked = matches!(location, 4 | 8);
    let dir = chromium_dir(profile, entry, unpacked);
    let mut whole = true;
    let manifest = match &entry.manifest {
        Some(manifest) => manifest.clone(),
        None => match dir
            .as_deref()
            .map(|d| read_file::<Manifest>(&d.join("manifest.json"), MOST_FILE))
        {
            Some(File::Read(manifest)) => manifest,
            Some(File::Failed) => {
                whole = false;
                Manifest::default()
            }
            Some(File::Missing) | None => Manifest::default(),
        },
    };
    if manifest.theme.is_some() {
        return None;
    }
    let name = text(&manifest.name)
        .and_then(|n| localized(n, dir.as_deref(), &manifest))
        .map(|n| clean(&n, MOST_NAME))
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| id.to_owned());
    let version = text(&manifest.version)
        .map(|v| clean(v, MOST_VERSION))
        .unwrap_or_default();

    let from_store = yes(&entry.from_webstore) || store_update(manifest.update_url.as_ref());
    let by_default = yes(&entry.was_installed_by_default) || yes(&entry.was_installed_by_oem);
    let source = match location {
        7 | 9 => Source::Policy,
        4 | 8 => Source::Unpacked,
        1 if from_store => Source::Store,
        2 | 3 | 6 if by_default => Source::Store,
        _ => Source::Sideloaded,
    };
    let disabled_for = match &entry.disable_reasons {
        Some(Value::Number(n)) => n.as_u64().unwrap_or(1) != 0,
        Some(Value::Array(reasons)) => !reasons.is_empty(),
        _ => false,
    };
    let enabled = !disabled_for && number(&entry.state) != Some(0);
    // Chromium's blocklist: malware, a security problem, a policy
    // violation, or potentially unwanted. It marks what the store took down.
    let off_store = [&entry.blacklist_state, &entry.blocklist_state]
        .into_iter()
        .any(|state| matches!(number(state), Some(1..=4)));

    // What it has now, where the preferences say; else what its manifest
    // asks for. Never what it was granted once (`granted_permissions`).
    let (permissions, hosts, scripts) = match &entry.active_permissions {
        Some(granted) => {
            let mut permissions = list(granted.api.as_ref());
            permissions.extend(list(granted.manifest_permissions.as_ref()));
            (
                permissions,
                list(granted.explicit_host.as_ref()),
                list(granted.scriptable_host.as_ref()),
            )
        }
        None => {
            let (mut hosts, permissions): (Vec<String>, Vec<String>) =
                list(manifest.permissions.as_ref())
                    .into_iter()
                    .partition(|p| is_host(p));
            hosts.extend(list(manifest.host_permissions.as_ref()));
            let scripts: Vec<String> = manifest
                .content_scripts
                .iter()
                .flatten()
                .flat_map(|script| list(script.matches.as_ref()))
                .collect();
            (permissions, hosts, scripts)
        }
    };
    let (extension, cut) = extension(
        id,
        name,
        version,
        source,
        enabled,
        &permissions,
        &hosts,
        &scripts,
        off_store,
    );
    Some((extension, whole && !cut))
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

/// Firefox's `extensions.json`: only its add-ons.
#[derive(Deserialize)]
struct FirefoxFile {
    addons: Option<Vec<AddOn>>,
}

/// One add-on: only these fields.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AddOn {
    id: Option<Value>,
    #[serde(rename = "type")]
    kind: Option<Value>,
    location: Option<Value>,
    default_locale: Option<Locale>,
    version: Option<Value>,
    active: Option<Value>,
    user_disabled: Option<Value>,
    app_disabled: Option<Value>,
    install_telemetry_info: Option<Telemetry>,
    foreign_install: Option<Value>,
    blocklist_state: Option<Value>,
    user_permissions: Option<UserPermissions>,
}

#[derive(Deserialize)]
struct Locale {
    name: Option<Value>,
}

#[derive(Deserialize)]
struct Telemetry {
    source: Option<Value>,
}

/// What the person granted it. Firefox keeps where its content scripts run
/// among `origins` with its host access, not apart: so the every-page flag
/// for scripts alone (Chromium's `scriptable_host`) can't be told there, and
/// an add-on that reaches every site gets it only with an API that reads
/// pages.
#[derive(Deserialize)]
struct UserPermissions {
    permissions: Option<Strings>,
    origins: Option<Strings>,
}

fn firefox(profile: &Profile) -> Listing {
    let addons =
        match read_file::<FirefoxFile>(&profile.dir.join("extensions.json"), MOST_LIST_FILE) {
            File::Read(file) => file.addons.unwrap_or_default(),
            File::Missing => Vec::new(),
            File::Failed => {
                return Listing {
                    extensions: Vec::new(),
                    complete: false,
                }
            }
        };
    let mut complete = true;
    let mut extensions = Vec::new();
    for (extension, whole) in addons.iter().filter_map(firefox_add_on) {
        extensions.push(extension);
        complete &= whole;
    }
    Listing {
        extensions,
        complete,
    }
}

/// A field's text, if it's text.
fn text(field: &Option<Value>) -> Option<&str> {
    field.as_ref().and_then(Value::as_str)
}

/// Whether a field is `true`.
fn yes(field: &Option<Value>) -> bool {
    field.as_ref().and_then(Value::as_bool) == Some(true)
}

/// A field's whole number, if it's one.
fn number(field: &Option<Value>) -> Option<i64> {
    field.as_ref().and_then(Value::as_i64)
}

fn firefox_add_on(addon: &AddOn) -> Option<(Extension, bool)> {
    let kind = text(&addon.kind).unwrap_or("extension");
    if !matches!(kind, "extension" | "webextension") {
        return None;
    }
    let location = text(&addon.location).unwrap_or_default();
    if FIREFOX_OWN.contains(&location) {
        return None;
    }
    let id = text(&addon.id).filter(|id| {
        (1..=MOST_ID).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_graphic())
    })?;
    let name = addon
        .default_locale
        .as_ref()
        .and_then(|l| text(&l.name))
        .map(|n| clean(n, MOST_NAME))
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| id.to_owned());
    let version = text(&addon.version)
        .map(|v| clean(v, MOST_VERSION))
        .unwrap_or_default();
    let enabled = addon
        .active
        .as_ref()
        .and_then(Value::as_bool)
        .unwrap_or_else(|| !yes(&addon.user_disabled) && !yes(&addon.app_disabled));
    let installed_by = addon
        .install_telemetry_info
        .as_ref()
        .and_then(|t| text(&t.source));
    let source = if installed_by == Some("enterprise-policy") {
        Source::Policy
    } else if location == "app-temporary" || installed_by == Some("temporary-addon") {
        Source::Unpacked
    } else if yes(&addon.foreign_install)
        || FIREFOX_ELSEWHERE.contains(&location)
        || installed_by == Some("file-url")
    {
        Source::Sideloaded
    } else {
        Source::Store
    };
    let off_store = number(&addon.blocklist_state) == Some(2);
    let granted = addon.user_permissions.as_ref();
    let permissions = list(granted.and_then(|g| g.permissions.as_ref()));
    let hosts = list(granted.and_then(|g| g.origins.as_ref()));
    let (extension, cut) = extension(
        id,
        name,
        version,
        source,
        enabled,
        &permissions,
        &hosts,
        &[],
        off_store,
    );
    Some((extension, !cut))
}
