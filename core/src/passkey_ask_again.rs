//! Asking again before a passkey sign-in (the meta repo's DESIGN.md,
//! "Passkeys", "Asking again before a passkey sign-in (D38)"). An unlocked
//! vault counts as verified, as before, unless the person's own setting, or
//! an organization they're a confirmed member of with its membership on, asks
//! again on every site or on chosen sites. The stricter wins: any that asks
//! for a passkey's relying party ID asks.
//!
//! The server sends an organization's setting with each organization in a
//! sync (`keykeeperPasskeyAskAgain`: `{"mode", "sites"}`), and the person's on
//! their profile, their chosen sites encrypted with their account's key
//! (`{"mode", "encryptedSites"}`, a JSON list of sites once opened). A chosen
//! site covers a passkey whose relying party ID is that domain or one under
//! it. The site rules are the server's and the clients' too, tested on the
//! same cases.

use serde_json::{json, Value};

use crate::crypto::{EncString, SymmetricKey};

/// The most sites one setting names.
pub const MAX_SITES: usize = 100;

/// The longest a site may be, as a host name is.
const MAX_SITE: usize = 253;

/// A confirmed membership, as a sync says it.
const CONFIRMED: i64 = 2;

/// When PassBundle asks again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Never: an unlocked vault counts as verified.
    Off,
    /// Before every passkey sign-in.
    EverySite,
    /// Before a passkey sign-in on the sites chosen.
    ChosenSites,
}

impl Mode {
    /// Its name on the server and the bridge.
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Off => "off",
            Mode::EverySite => "everySite",
            Mode::ChosenSites => "chosenSites",
        }
    }

    pub fn parse(text: &str) -> Option<Mode> {
        match text {
            "off" => Some(Mode::Off),
            "everySite" => Some(Mode::EverySite),
            "chosenSites" => Some(Mode::ChosenSites),
            _ => None,
        }
    }
}

/// A site as a setting keeps it, or None if it isn't one: lowercased and
/// trimmed, with anything up to `://`, and from the first `/`, `?`, `#`, or
/// `:` after it, taken off, and one dot at the end; then a host name of
/// letters, digits, and hyphens between dots, each part 1 to 63 characters
/// that doesn't start or end with a hyphen, at most 253 in all, whose last
/// part isn't all digits (an IP address is no relying party ID).
pub fn site(text: &str) -> Option<String> {
    let text = text.trim().to_ascii_lowercase();
    let rest = match text.find("://") {
        Some(at) => &text[at + 3..],
        None => text.as_str(),
    };
    let end = rest.find(['/', '?', '#', ':']).unwrap_or(rest.len());
    let host = &rest[..end];
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.is_empty() || host.len() > MAX_SITE {
        return None;
    }
    let parts: Vec<&str> = host.split('.').collect();
    let good = |part: &&str| {
        !part.is_empty()
            && part.len() <= 63
            && part
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            && !part.starts_with('-')
            && !part.ends_with('-')
    };
    if !parts.iter().all(good)
        || parts
            .last()
            .is_some_and(|last| last.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    Some(host.to_owned())
}

/// Sites as typed, one per line: each checked, the same one kept once, in
/// their order, blank lines not counting. Refused with the first line that
/// isn't a site (counting from 1), and with none or more than MAX_SITES.
pub fn chosen_sites<'a>(lines: impl IntoIterator<Item = &'a str>) -> Result<Vec<String>, String> {
    let mut sites: Vec<String> = Vec::new();
    for (at, line) in lines.into_iter().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let Some(site) = site(line) else {
            return Err(format!(
                "Line {} isn't a site, such as example.com.",
                at + 1
            ));
        };
        if !sites.contains(&site) {
            sites.push(site);
        }
    }
    if sites.is_empty() {
        return Err("Add at least one site, such as example.com.".to_owned());
    }
    if sites.len() > MAX_SITES {
        return Err(format!("Choose at most {MAX_SITES} sites."));
    }
    Ok(sites)
}

/// Whether a chosen site covers a passkey's relying party ID: the same
/// domain, or one under it.
pub fn covers(site: &str, rp_id: &str) -> bool {
    let rp_id = rp_id.trim().to_ascii_lowercase();
    rp_id == site
        || rp_id
            .strip_suffix(site)
            .is_some_and(|before| before.ends_with('.'))
}

/// One setting, its sites readable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Setting {
    pub mode: Mode,
    /// Empty unless the mode is ChosenSites.
    pub sites: Vec<String>,
}

impl Setting {
    pub fn off() -> Setting {
        Setting {
            mode: Mode::Off,
            sites: Vec::new(),
        }
    }

    fn every_site() -> Setting {
        Setting {
            mode: Mode::EverySite,
            sites: Vec::new(),
        }
    }

    /// Whether it asks before a sign-in with a passkey for this relying
    /// party ID.
    pub fn asks(&self, rp_id: &str) -> bool {
        match self.mode {
            Mode::Off => false,
            Mode::EverySite => true,
            Mode::ChosenSites => self.sites.iter().any(|site| covers(site, rp_id)),
        }
    }

    /// Sites from a JSON list, checked; none if it isn't one.
    fn sites_of(value: Option<&Value>) -> Vec<String> {
        let Some(list) = value.and_then(Value::as_array) else {
            return Vec::new();
        };
        chosen_sites(list.iter().filter_map(Value::as_str)).unwrap_or_default()
    }

    /// An organization's, as a sync carries it: off for an older server and
    /// anything this version doesn't know, and for chosen sites with none
    /// that are sites, so what can't be read never asks on sites nobody
    /// chose.
    pub fn of_organization(value: Option<&Value>) -> Setting {
        let mode = value
            .and_then(|v| v.get("mode"))
            .and_then(Value::as_str)
            .and_then(Mode::parse);
        match mode {
            Some(Mode::EverySite) => Setting::every_site(),
            Some(Mode::ChosenSites) => {
                let sites = Setting::sites_of(value.and_then(|v| v.get("sites")));
                if sites.is_empty() {
                    Setting::off()
                } else {
                    Setting {
                        mode: Mode::ChosenSites,
                        sites,
                    }
                }
            }
            _ => Setting::off(),
        }
    }

    /// The person's own, as their profile in a sync carries it, their sites
    /// opened with their account's key. Chosen sites that can't be opened
    /// (no key, or not theirs) ask on every site: the person asked for more,
    /// so a list that can't be read never asks for less.
    pub fn own(value: Option<&Value>, user_key: Option<&SymmetricKey>) -> Setting {
        let mode = value
            .and_then(|v| v.get("mode"))
            .and_then(Value::as_str)
            .and_then(Mode::parse);
        let encrypted = value
            .and_then(|v| v.get("encryptedSites"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty());
        match (mode, encrypted) {
            (Some(Mode::EverySite), _) => Setting::every_site(),
            (Some(Mode::ChosenSites), Some(encrypted)) => {
                let opened = user_key.and_then(|key| {
                    let text = EncString::parse(encrypted).ok()?.decrypt_string(key).ok()?;
                    serde_json::from_str::<Value>(&text).ok()
                });
                let sites = Setting::sites_of(opened.as_ref());
                if sites.is_empty() {
                    Setting::every_site()
                } else {
                    Setting {
                        mode: Mode::ChosenSites,
                        sites,
                    }
                }
            }
            _ => Setting::off(),
        }
    }

    /// As the bridge answers it: `{mode, sites}`.
    pub fn to_json(&self) -> Value {
        json!({ "mode": self.mode.as_str(), "sites": self.sites })
    }
}

/// The person's chosen sites as their profile keeps them: a JSON list,
/// encrypted with their account's key.
pub fn seal_sites(sites: &[String], user_key: &SymmetricKey) -> String {
    user_key
        .encrypt_str(&serde_json::to_string(sites).unwrap_or_else(|_| "[]".to_owned()))
        .to_string()
}

/// What an account's last sync asks before a passkey sign-in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AskAgain {
    pub own: Setting,
    /// Each organization the account is a confirmed member of, with its
    /// membership on, by name: only these count.
    pub organizations: Vec<(String, Setting)>,
}

impl AskAgain {
    /// From the sync's text, the person's sites opened with `user_key`.
    /// Without a sync, nothing asks.
    pub fn from_sync(text: Option<&str>, user_key: Option<&SymmetricKey>) -> AskAgain {
        let sync = text.and_then(|t| serde_json::from_str::<Value>(t).ok());
        let profile = sync.as_ref().and_then(|s| s.get("profile"));
        let own = Setting::own(
            profile.and_then(|p| p.get("keykeeperPasskeyAskAgain")),
            user_key,
        );
        let organizations = profile
            .and_then(|p| p.get("organizations"))
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter(|o| {
                o.get("status").and_then(Value::as_i64) == Some(CONFIRMED)
                    && o.get("enabled").and_then(Value::as_bool) == Some(true)
            })
            .map(|o| {
                (
                    o.get("name")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned(),
                    Setting::of_organization(o.get("keykeeperPasskeyAskAgain")),
                )
            })
            .collect();
        AskAgain { own, organizations }
    }

    /// Whether a sign-in with a passkey for this relying party ID asks the
    /// person first: theirs, or any organization's (the stricter wins).
    pub fn asks(&self, rp_id: &str) -> bool {
        self.own.asks(rp_id) || self.organizations.iter().any(|(_, s)| s.asks(rp_id))
    }

    /// What each organization that asks says, for the person's own
    /// setting's screen: "Acme Dental asks on every site." or "Acme Dental
    /// asks on: bank.test, mail.test."
    pub fn organization_words(&self) -> Vec<String> {
        self.organizations
            .iter()
            .filter_map(|(name, setting)| match setting.mode {
                Mode::Off => None,
                Mode::EverySite => Some(format!("{name} asks on every site.")),
                Mode::ChosenSites => Some(format!("{name} asks on: {}.", setting.sites.join(", "))),
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The cases every copy of the site rules is tested on: the server's
    /// (keykeeper_passkey_ask_again.rs) and the clients'
    /// (passkey-ask-again.spec.ts) too.
    const KEPT: [(&str, &str); 11] = [
        ("example.com", "example.com"),
        ("  Example.COM  ", "example.com"),
        ("https://www.example.com/login?next=1", "www.example.com"),
        ("example.com:8443", "example.com"),
        ("example.com.", "example.com"),
        ("http://example.com#top", "example.com"),
        ("localhost", "localhost"),
        ("xn--bcher-kva.example", "xn--bcher-kva.example"),
        ("login.example.co.uk", "login.example.co.uk"),
        ("a-b.example", "a-b.example"),
        ("4chan.org", "4chan.org"),
    ];

    const REFUSED: [&str; 14] = [
        "",
        "   ",
        "https://",
        "exa mple.com",
        "example..com",
        ".example.com",
        "-example.com",
        "example-.com",
        "bücher.example",
        "user@example.com",
        "*.example.com",
        "example.com..",
        "192.168.1.1",
        "example_site.com",
    ];

    #[test]
    fn each_site_is_kept_or_refused_by_the_same_rules_everywhere() {
        for (typed, kept) in KEPT {
            assert_eq!(site(typed).as_deref(), Some(kept), "{typed:?}");
        }
        for typed in REFUSED {
            assert_eq!(site(typed), None, "{typed:?}");
        }
        let part = "a".repeat(63);
        assert!(site(&format!("{part}.com")).is_some());
        assert!(site(&format!("{}.com", "a".repeat(64))).is_none());
        let long = [part.as_str(), part.as_str(), part.as_str(), &"b".repeat(61)].join(".");
        assert_eq!(long.len(), 253);
        assert_eq!(site(&long).as_deref(), Some(long.as_str()));
        assert!(site(&format!("c{long}")).is_none());
    }

    #[test]
    fn chosen_sites_are_checked_line_by_line_and_cover_their_own_domain_and_those_under_it() {
        assert_eq!(
            chosen_sites(["Example.com", "", "https://example.com/x", "bank.test"]),
            Ok(vec!["example.com".to_owned(), "bank.test".to_owned()])
        );
        assert_eq!(
            chosen_sites(["", "bank.test", "x y"]),
            Err("Line 3 isn't a site, such as example.com.".to_owned())
        );
        assert_eq!(
            chosen_sites(["  "]),
            Err("Add at least one site, such as example.com.".to_owned())
        );
        let many: Vec<String> = (0..=MAX_SITES).map(|n| format!("site{n}.test")).collect();
        assert_eq!(
            chosen_sites(many.iter().map(String::as_str)),
            Err("Choose at most 100 sites.".to_owned())
        );
        assert!(covers("example.com", "example.com"));
        assert!(covers("example.com", "login.example.com"));
        assert!(covers("example.com", "Login.Example.com"));
        assert!(!covers("example.com", "notexample.com"));
        assert!(!covers("example.com", "example.com.evil.test"));
        assert!(!covers("login.example.com", "example.com"));
    }

    fn sync(own: Value, organizations: Value) -> String {
        json!({ "profile": { "keykeeperPasskeyAskAgain": own, "organizations": organizations } })
            .to_string()
    }

    fn org(name: &str, status: i64, setting: Value) -> Value {
        json!({ "name": name, "status": status, "enabled": true, "keykeeperPasskeyAskAgain": setting })
    }

    #[test]
    fn nothing_asks_without_a_setting_as_before() {
        let ask = AskAgain::from_sync(None, None);
        assert!(!ask.asks("bank.test"));
        let ask = AskAgain::from_sync(Some(&sync(Value::Null, json!([]))), None);
        assert_eq!(ask.own, Setting::off());
        assert!(!ask.asks("bank.test"));
    }

    #[test]
    fn the_persons_sites_are_opened_with_their_key_and_ask_on_every_site_when_they_cant_be() {
        let key = SymmetricKey::generate();
        let sealed = seal_sites(&["bank.test".to_owned()], &key);
        let own = json!({ "mode": "chosenSites", "encryptedSites": sealed });
        let ask = AskAgain::from_sync(Some(&sync(own.clone(), json!([]))), Some(&key));
        assert_eq!(ask.own.sites, vec!["bank.test".to_owned()]);
        assert!(ask.asks("login.bank.test"));
        assert!(!ask.asks("mail.test"));
        // Another key, or none: every site.
        let other = SymmetricKey::generate();
        for key in [Some(&other), None] {
            let ask = AskAgain::from_sync(Some(&sync(own.clone(), json!([]))), key);
            assert_eq!(ask.own.mode, Mode::EverySite);
            assert!(ask.asks("mail.test"));
        }
        let every = json!({ "mode": "everySite", "encryptedSites": null });
        assert!(AskAgain::from_sync(Some(&sync(every, json!([]))), None).asks("mail.test"));
    }

    #[test]
    fn the_stricter_wins_and_only_confirmed_memberships_that_are_on_count() {
        let chosen = json!({ "mode": "chosenSites", "sites": ["mail.test"] });
        let every = json!({ "mode": "everySite", "sites": [] });
        let own = json!({ "mode": "off" });
        let orgs = json!([
            org("Acme Dental", 2, chosen),
            org("Invited Co", 0, every.clone())
        ]);
        let ask = AskAgain::from_sync(Some(&sync(own.clone(), orgs)), None);
        assert!(ask.asks("mail.test"));
        assert!(!ask.asks("bank.test"));
        assert_eq!(
            ask.organization_words(),
            ["Acme Dental asks on: mail.test."]
        );
        // A membership that's off doesn't count either.
        let mut off = org("Revoked Co", 2, every.clone());
        off["enabled"] = json!(false);
        assert!(
            !AskAgain::from_sync(Some(&sync(own.clone(), json!([off]))), None).asks("bank.test")
        );
        // An organization's every site beats the person's chosen sites.
        let orgs = json!([org("Northwind", 2, every)]);
        let ask = AskAgain::from_sync(Some(&sync(own, orgs)), None);
        assert!(ask.asks("bank.test"));
        assert_eq!(ask.organization_words(), ["Northwind asks on every site."]);
        // What can't be read is off.
        for setting in [
            json!({ "mode": "always" }),
            json!({ "mode": "chosenSites", "sites": [] }),
            json!({ "mode": "chosenSites", "sites": ["not a site"] }),
            Value::Null,
        ] {
            assert_eq!(
                Setting::of_organization(Some(&setting)),
                Setting::off(),
                "{setting}"
            );
        }
    }
}
