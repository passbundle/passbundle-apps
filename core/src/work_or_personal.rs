//! Whether a login looks like work, looks personal, or the signals don't say
//! (the meta repo's DESIGN.md, "Work and personal", "One classifier"). The
//! save prompt's nudge and the imports' sorting ask it, on the device:
//! nothing it reads or decides is sent anywhere. The web vault and the
//! browser extension answer the same (passbundle-clients,
//! libs/common/src/vault/keykeeper/work-or-personal.ts), and both answer the
//! meta repo's docs/vectors/work-or-personal-v1.json, copied here as
//! tests/vectors/work-or-personal-v1.json.

use std::collections::HashSet;

/// The answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkOrPersonal {
    Work,
    Personal,
    Unsure,
}

impl WorkOrPersonal {
    pub fn as_str(self) -> &'static str {
        match self {
            WorkOrPersonal::Work => "work",
            WorkOrPersonal::Personal => "personal",
            WorkOrPersonal::Unsure => "unsure",
        }
    }
}

/// The login being saved or imported: its username and its websites.
#[derive(Clone, Debug, Default)]
pub struct LoginToSort<'a> {
    pub username: Option<&'a str>,
    pub uris: Vec<&'a str>,
}

/// What the work account knows, all of it already on the device.
#[derive(Clone, Debug, Default)]
pub struct WorkSide {
    /// Its organizations' email domains (`keykeeperEmailDomains`).
    pub org_domains: Vec<String>,
    /// The work sites its organizations' owners and admins listed
    /// (`keykeeperWorkSites`).
    pub work_sites: Vec<String>,
    /// The websites of the logins in its organizations' folders the person
    /// reaches.
    pub shared_websites: Vec<String>,
    /// The work account's own email.
    pub email: String,
    /// The usernames of the work account's logins.
    pub usernames: Vec<String>,
}

/// What the personal account signed in on the same device knows.
#[derive(Clone, Debug, Default)]
pub struct PersonalSide {
    pub email: String,
    pub usernames: Vec<String>,
}

/// A signal that a login is work.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkSignal {
    WorkSite,
    OrganizationsLogin,
    OrganizationsWebsite,
    WorkEmail,
    OrganizationsEmailDomain,
    UsedInWork,
}

/// A signal that a login is personal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PersonalSignal {
    PersonalEmail,
    PersonalEmailProvider,
    UsedInPersonal,
}

/// The answer, with the signals that gave it (the review pre-sorts by them).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sorting {
    pub answer: WorkOrPersonal,
    pub work: Vec<WorkSignal>,
    pub personal: Vec<PersonalSignal>,
}

/// Where the import's review starts an unsure row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReviewStart {
    Work,
    Skip,
}

impl Sorting {
    /// Work where the signals disagree (one of them was the
    /// organization's), Skip where there were none.
    pub fn review_start(&self) -> ReviewStart {
        if self.work.is_empty() {
            ReviewStart::Skip
        } else {
            ReviewStart::Work
        }
    }
}

/// A short list of personal email providers, the same in every app (the
/// vectors' `personalProviders`).
pub const PERSONAL_PROVIDERS: &[&str] = &[
    "aol.com",
    "fastmail.com",
    "gmail.com",
    "gmx.com",
    "gmx.de",
    "gmx.net",
    "googlemail.com",
    "hey.com",
    "hotmail.co.uk",
    "hotmail.com",
    "icloud.com",
    "live.com",
    "mac.com",
    "mail.com",
    "me.com",
    "msn.com",
    "outlook.com",
    "pm.me",
    "proton.me",
    "protonmail.com",
    "tuta.io",
    "tutanota.com",
    "web.de",
    "yahoo.co.uk",
    "yahoo.com",
    "yandex.com",
    "ymail.com",
    "zoho.com",
];

fn is_provider(domain: &str) -> bool {
    PERSONAL_PROVIDERS.contains(&domain)
}

/// A domain as typed, compared: trimmed, lower case, without a leading "@"
/// or trailing dots, and with other letters than ASCII in its `xn--` form
/// (`ascii_name`). Empty for one that has no such form.
pub fn normalize_domain(value: &str) -> String {
    let d = value.trim().to_lowercase();
    let d = d.strip_prefix('@').unwrap_or(&d);
    ascii_name(d.trim_end_matches('.')).unwrap_or_default()
}

/// A name as browsers read a website's host (WHATWG URL's domain to ASCII),
/// the same in the clients and the vectors' checker: ASCII as it is; with
/// other letters, its `xn--` form ("bücher.example" is
/// "xn--bcher-kva.example"). None for a name it refuses ("a⒈.example"): a
/// login at such a website goes to the review (`sort_login`).
fn ascii_name(name: &str) -> Option<String> {
    if name.is_ascii() {
        return Some(name.to_owned());
    }
    let url = url::Url::parse(&format!("http://{name}/")).ok()?;
    url.host_str().map(str::to_owned)
}

fn normalize_username(value: &str) -> String {
    value.trim().to_lowercase()
}

/// The domain of a username that is an email address, or none.
pub fn email_domain(username: &str) -> Option<String> {
    let name = normalize_username(username);
    let at = name.find('@')?;
    if at == 0 || Some(at) != name.rfind('@') {
        return None;
    }
    let d = normalize_domain(&name[at + 1..]);
    if !d.contains('.') || d.starts_with('.') || d.chars().any(char::is_whitespace) {
        return None;
    }
    Some(d)
}

/// A website's host, or none for anything that isn't a website: with "://",
/// only http and https; without, the whole text is the address, as long as
/// any ":" in its name comes after a domain and before a port
/// ("example.com:8443"), so "mailto:", "tel:", and "javascript:" aren't. The
/// host is what comes before the first "/", "\\", "?", or "#" (browsers read
/// a backslash there as a slash), without anything up to an "@" and without a
/// ":port"; an IPv6 address keeps its brackets. Then as a domain is
/// (`normalize_domain`), so a name with other letters than ASCII is in its
/// `xn--` form; none for one that has no such form (`unresolvable`). No URL
/// parser for the rest, so every app reads it the same.
pub fn website_host(uri: &str) -> Option<String> {
    host_text(uri)
        .and_then(|host| ascii_name(&host))
        .filter(|h| !h.is_empty())
}

/// Whether a website's host has letters other than ASCII and no `xn--` form:
/// nothing can say which site it is, so its login goes to the review.
pub fn unresolvable(uri: &str) -> bool {
    host_text(uri).is_some_and(|host| ascii_name(&host).is_none())
}

/// `website_host`'s reading of the address, before the name's `xn--` form.
fn host_text(uri: &str) -> Option<String> {
    let mut rest = uri.trim();
    if let Some(marker) = rest.find("://") {
        let scheme = rest[..marker].to_lowercase();
        if scheme != "http" && scheme != "https" {
            return None;
        }
        rest = &rest[marker + 3..];
    } else if !rest.starts_with('[') {
        let before = rest.split(['/', '\\', '?', '#']).next().unwrap_or("");
        if let Some((name, port)) = before.split_once(':') {
            let name = name.rsplit('@').next().unwrap_or(name);
            if !name.contains('.') || !port.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
        }
    }
    let mut host = match rest.find(['/', '\\', '?', '#']) {
        Some(end) => &rest[..end],
        None => rest,
    };
    if let Some(at) = host.rfind('@') {
        host = &host[at + 1..];
    }
    // An IPv6 address has colons of its own, inside its brackets.
    let port = match host.strip_prefix('[').and_then(|h| h.find(']')) {
        Some(end) => Some(end + 2),
        None => host.find(':'),
    };
    if let Some(end) = port {
        host = &host[..end];
    }
    let host = host.trim().to_lowercase();
    let host = host
        .strip_prefix('@')
        .unwrap_or(&host)
        .trim_end_matches('.')
        .to_owned();
    (!host.is_empty()).then_some(host)
}

/// A host without one leading "www.", as the organization's logins and "No"
/// per site go by.
pub fn bare_host(host: &str) -> &str {
    host.strip_prefix("www.").unwrap_or(host)
}

/// The site a "No" to the nudge is remembered for: the first website's
/// host, without "www.".
pub fn nudge_site(login: &LoginToSort) -> Option<String> {
    login
        .uris
        .iter()
        .find_map(|u| website_host(u))
        .map(|h| bare_host(&h).to_owned())
}

fn at_or_under(host: &str, domain: &str) -> bool {
    host == domain
        || host
            .strip_suffix(domain)
            .is_some_and(|rest| rest.ends_with('.'))
}

/// Whether a login looks like work, looks personal, or the signals don't
/// say, and why.
pub fn sort_login(
    login: &LoginToSort,
    work: &WorkSide,
    personal: Option<&PersonalSide>,
) -> Sorting {
    // A website nothing can name: the review asks.
    if login.uris.iter().any(|u| unresolvable(u)) {
        return Sorting {
            answer: WorkOrPersonal::Unsure,
            work: Vec::new(),
            personal: Vec::new(),
        };
    }
    let hosts: Vec<String> = login.uris.iter().filter_map(|u| website_host(u)).collect();

    // The organization's own sites: work, whatever the username.
    let work_sites: Vec<String> = work
        .work_sites
        .iter()
        .map(|d| normalize_domain(d))
        .filter(|d| !d.is_empty())
        .collect();
    if hosts
        .iter()
        .any(|h| work_sites.iter().any(|d| at_or_under(h, d)))
    {
        return Sorting {
            answer: WorkOrPersonal::Work,
            work: vec![WorkSignal::WorkSite],
            personal: Vec::new(),
        };
    }
    let shared: HashSet<String> = work
        .shared_websites
        .iter()
        .filter_map(|u| website_host(u))
        .map(|h| bare_host(&h).to_owned())
        .collect();
    if hosts.iter().any(|h| shared.contains(bare_host(h))) {
        return Sorting {
            answer: WorkOrPersonal::Work,
            work: vec![WorkSignal::OrganizationsLogin],
            personal: Vec::new(),
        };
    }

    let name = normalize_username(login.username.unwrap_or(""));
    let work_email = normalize_username(&work.email);
    let mut org_domains: HashSet<String> = work
        .org_domains
        .iter()
        .map(|d| normalize_domain(d))
        .filter(|d| !d.is_empty())
        .collect();
    if let Some(d) = email_domain(&work_email).filter(|d| !is_provider(d)) {
        org_domains.insert(d);
    }
    let work_names: HashSet<String> = work
        .usernames
        .iter()
        .map(|u| normalize_username(u))
        .filter(|u| !u.is_empty())
        .collect();
    let personal_email = personal
        .map(|p| normalize_username(&p.email))
        .unwrap_or_default();
    let personal_names: HashSet<String> = personal
        .map(|p| {
            p.usernames
                .iter()
                .map(|u| normalize_username(u))
                .filter(|u| !u.is_empty())
                .collect()
        })
        .unwrap_or_default();

    let mut work_signals = Vec::new();
    let mut personal_signals = Vec::new();
    if hosts
        .iter()
        .any(|h| org_domains.iter().any(|d| at_or_under(h, d)))
    {
        work_signals.push(WorkSignal::OrganizationsWebsite);
    }
    if !name.is_empty() {
        let domain = email_domain(&name);
        if !work_email.is_empty() && name == work_email {
            work_signals.push(WorkSignal::WorkEmail);
        }
        if domain.as_ref().is_some_and(|d| org_domains.contains(d)) {
            work_signals.push(WorkSignal::OrganizationsEmailDomain);
        }
        if work_names.contains(&name) && !personal_names.contains(&name) {
            work_signals.push(WorkSignal::UsedInWork);
        }
        if !personal_email.is_empty() && name == personal_email {
            personal_signals.push(PersonalSignal::PersonalEmail);
        }
        if domain
            .as_ref()
            .is_some_and(|d| is_provider(d) && !org_domains.contains(d))
        {
            personal_signals.push(PersonalSignal::PersonalEmailProvider);
        }
        if personal_names.contains(&name) && !work_names.contains(&name) {
            personal_signals.push(PersonalSignal::UsedInPersonal);
        }
    }
    let answer = match (work_signals.is_empty(), personal_signals.is_empty()) {
        (false, true) => WorkOrPersonal::Work,
        (true, false) => WorkOrPersonal::Personal,
        _ => WorkOrPersonal::Unsure,
    };
    Sorting {
        answer,
        work: work_signals,
        personal: personal_signals,
    }
}

/// Whether a login looks like work, looks personal, or the signals don't say.
pub fn work_or_personal(
    login: &LoginToSort,
    work: &WorkSide,
    personal: Option<&PersonalSide>,
) -> WorkOrPersonal {
    sort_login(login, work, personal).answer
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn vectors() -> Value {
        serde_json::from_str(include_str!("../tests/vectors/work-or-personal-v1.json")).unwrap()
    }

    fn strings(value: &Value) -> Vec<String> {
        value
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_owned())
            .collect()
    }

    #[test]
    fn answers_every_vector() {
        let vectors = vectors();
        let cases = vectors["cases"].as_array().unwrap();
        assert!(cases.len() >= 60, "{} cases", cases.len());
        for case in cases {
            let name = case["name"].as_str().unwrap();
            let uris = strings(&case["login"]["uris"]);
            let login = LoginToSort {
                username: case["login"]["username"].as_str(),
                uris: uris.iter().map(String::as_str).collect(),
            };
            let w = &case["work"];
            let work = WorkSide {
                org_domains: strings(&w["orgDomains"]),
                work_sites: strings(&w["workSites"]),
                shared_websites: strings(&w["sharedWebsites"]),
                email: w["email"].as_str().unwrap().to_owned(),
                usernames: strings(&w["usernames"]),
            };
            let personal = case["personal"].as_object().map(|p| PersonalSide {
                email: p["email"].as_str().unwrap().to_owned(),
                usernames: strings(&p["usernames"]),
            });
            let answer = work_or_personal(&login, &work, personal.as_ref());
            assert_eq!(
                answer.as_str(),
                case["expected"].as_str().unwrap(),
                "{name}"
            );
        }
    }

    #[test]
    fn keeps_the_vectors_list_of_providers() {
        let listed = strings(&vectors()["personalProviders"]);
        let ours: Vec<String> = PERSONAL_PROVIDERS.iter().map(|p| (*p).to_owned()).collect();
        assert_eq!(ours, listed);
    }

    #[test]
    fn reads_a_websites_host_as_the_vectors_do() {
        assert_eq!(
            website_host("https://ana@Portal.Example.test:8443/a?b#c").as_deref(),
            Some("portal.example.test")
        );
        assert_eq!(
            website_host("portal.example.test/login").as_deref(),
            Some("portal.example.test")
        );
        assert_eq!(website_host("androidapp://com.example.app"), None);
        assert_eq!(website_host(""), None);
    }

    #[test]
    fn remembers_a_no_for_the_first_websites_host_without_www() {
        let login = LoginToSort {
            username: None,
            uris: vec!["androidapp://x", "https://www.Shop.example.test/cart"],
        };
        assert_eq!(nudge_site(&login).as_deref(), Some("shop.example.test"));
        assert_eq!(nudge_site(&LoginToSort::default()), None);
    }

    #[test]
    fn starts_an_unsure_row_at_work_when_its_signals_disagree_and_at_skip_when_there_are_none() {
        let work = WorkSide {
            org_domains: vec!["harbor-dental.example".into()],
            email: "ana@harbor-dental.example".into(),
            ..WorkSide::default()
        };
        let disagree = sort_login(
            &LoginToSort {
                username: Some("ana.lopez@gmail.com"),
                uris: vec!["https://harbor-dental.example/"],
            },
            &work,
            None,
        );
        assert_eq!(disagree.answer, WorkOrPersonal::Unsure);
        assert_eq!(disagree.review_start(), ReviewStart::Work);
        let none = sort_login(
            &LoginToSort {
                username: Some("ana"),
                uris: vec!["https://forum.example.org/"],
            },
            &work,
            None,
        );
        assert_eq!(none.answer, WorkOrPersonal::Unsure);
        assert_eq!(none.review_start(), ReviewStart::Skip);
    }
}
