//! The save prompt's nudge to the other account (the meta repo's DESIGN.md,
//! "Work and personal", "Nudges both ways", D57.4): saving into the
//! personal account a login that looks like work offers "Save it in Work
//! instead?", and saving into the work account one that looks personal
//! offers "Save it in Personal instead?". Only with a work account and a
//! personal account both signed in on this device; never for "unsure". It
//! never blocks, nothing about it is sent anywhere, and "No" is remembered
//! per site on this device (`Accounts::save_nudge_no`).

use serde_json::Value;

use crate::vault::Vault;
use crate::work_or_personal::{self, LoginToSort, PersonalSide, WorkOrPersonal, WorkSide};

/// What one account tells the nudge: whether it's a work account, and what
/// it knows as either side. A locked account knows only what its kept sync
/// says in the clear (its email, its organizations' email domains and work
/// sites, and their policies), never its logins.
#[derive(Clone, Debug, Default)]
pub struct Sides {
    pub work: bool,
    pub as_work: WorkSide,
    pub as_personal: PersonalSide,
}

impl Sides {
    /// An unlocked account's, from its vault.
    pub fn of(vault: &Vault) -> Sides {
        Sides {
            work: vault.work_account,
            as_work: vault.work_side(),
            as_personal: vault.personal_side(),
        }
    }

    /// A locked account's, from its kept sync: none if it can't be read.
    pub fn kept(sync: &str) -> Option<Sides> {
        let sync: Value = serde_json::from_str(sync).ok()?;
        let email = sync
            .pointer("/profile/email")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let organizations: Vec<&Value> = sync
            .pointer("/profile/organizations")
            .and_then(Value::as_array)
            .map(|a| a.iter().collect())
            .unwrap_or_default();
        let listed = |field: &str| -> Vec<String> {
            let mut all: Vec<String> = organizations
                .iter()
                .filter_map(|o| o[field].as_array())
                .flatten()
                .filter_map(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .map(str::to_owned)
                .collect();
            all.sort();
            all.dedup();
            all
        };
        let work = sync["policies"].as_array().into_iter().flatten().any(|p| {
            p["type"].as_u64() == Some(5)
                && p["enabled"] == true
                && organizations.iter().any(|o| o["id"] == p["organizationId"])
        });
        Some(Sides {
            work,
            as_work: WorkSide {
                org_domains: listed("keykeeperEmailDomains"),
                work_sites: listed("keykeeperWorkSites"),
                shared_websites: Vec::new(),
                email: email.clone(),
                usernames: Vec::new(),
            },
            as_personal: PersonalSide {
                email,
                usernames: Vec::new(),
            },
        })
    }
}

/// The nudge, as the save prompt shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Nudge {
    /// The other account, by its id on this device.
    pub account: String,
    /// Offering the work account (the login looks like work); otherwise the
    /// personal one.
    pub to_work: bool,
    /// "This looks like a work login. Save it in Work instead?"
    pub line: String,
    /// "Save in Work"
    pub button: String,
    /// The other account's email, under the line.
    pub email: String,
    /// The site a "No" is remembered for.
    pub site: String,
    /// The other account is unlocked: "Save in Work" opens its editor at
    /// once, and otherwise after its unlock.
    pub unlocked: bool,
}

/// Offering the other account: true for Work, false for Personal; none
/// when the login doesn't look like the other account's, or the two aren't
/// one work and one personal account.
pub fn offer(here: &Sides, other: &Sides, login: &LoginToSort) -> Option<bool> {
    if here.work == other.work {
        return None;
    }
    let (work, personal) = if here.work {
        (&here.as_work, &other.as_personal)
    } else {
        (&other.as_work, &here.as_personal)
    };
    match (
        here.work,
        work_or_personal::work_or_personal(login, work, Some(personal)),
    ) {
        (false, WorkOrPersonal::Work) => Some(true),
        (true, WorkOrPersonal::Personal) => Some(false),
        _ => None,
    }
}

/// The site a "No" is remembered for: the first website's host without
/// "www.", or for an app with no website, its first address as given.
pub fn site(login: &LoginToSort) -> Option<String> {
    work_or_personal::nudge_site(login).or_else(|| {
        login
            .uris
            .iter()
            .map(|u| u.trim().to_lowercase())
            .find(|u| !u.is_empty())
    })
}

/// The words, with the other account called by the name the person gave
/// it here, or else Work or Personal.
pub fn words(to_work: bool, name: Option<&str>) -> (String, String) {
    let kind = if to_work { "work" } else { "personal" };
    let name =
        name.filter(|n| !n.trim().is_empty())
            .unwrap_or(if to_work { "Work" } else { "Personal" });
    (
        format!("This looks like a {kind} login. Save it in {name} instead?"),
        format!("Save in {name}"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn work() -> Sides {
        Sides {
            work: true,
            as_work: WorkSide {
                org_domains: vec!["harbor-dental.example".into()],
                email: "ana@harbor-dental.example".into(),
                ..WorkSide::default()
            },
            as_personal: PersonalSide {
                email: "ana@harbor-dental.example".into(),
                usernames: Vec::new(),
            },
        }
    }

    fn personal() -> Sides {
        Sides {
            work: false,
            as_work: WorkSide {
                email: "ana.lopez@gmail.com".into(),
                ..WorkSide::default()
            },
            as_personal: PersonalSide {
                email: "ana.lopez@gmail.com".into(),
                usernames: vec!["analopez88".into()],
            },
        }
    }

    fn login<'a>(username: &'a str, uri: &'a str) -> LoginToSort<'a> {
        LoginToSort {
            username: Some(username),
            uris: vec![uri],
        }
    }

    #[test]
    fn offers_work_for_a_work_login_saved_into_personal() {
        let l = login(
            "ana@harbor-dental.example",
            "https://login.microsoftonline.com/",
        );
        assert_eq!(offer(&personal(), &work(), &l), Some(true));
    }

    #[test]
    fn offers_personal_for_a_personal_login_saved_into_work() {
        let l = login("analopez88", "https://www.hulu.com/");
        assert_eq!(offer(&work(), &personal(), &l), Some(false));
    }

    #[test]
    fn says_nothing_where_the_login_belongs_or_its_unsure() {
        // Already where it looks like it goes.
        let w = login(
            "ana@harbor-dental.example",
            "https://login.microsoftonline.com/",
        );
        assert_eq!(offer(&work(), &personal(), &w), None);
        let p = login("ana.lopez@gmail.com", "https://www.netflix.com/");
        assert_eq!(offer(&personal(), &work(), &p), None);
        // Unsure.
        let u = login("ana", "https://forum.example.org/");
        assert_eq!(offer(&work(), &personal(), &u), None);
        assert_eq!(offer(&personal(), &work(), &u), None);
    }

    #[test]
    fn says_nothing_without_one_work_and_one_personal_account() {
        let l = login(
            "ana@harbor-dental.example",
            "https://login.microsoftonline.com/",
        );
        assert_eq!(offer(&personal(), &personal(), &l), None);
        let p = login("analopez88", "https://www.hulu.com/");
        assert_eq!(offer(&work(), &work(), &p), None);
    }

    #[test]
    fn remembers_a_no_by_the_websites_host_or_an_apps_address() {
        assert_eq!(
            site(&login("a", "https://www.Shop.example.test/cart")).as_deref(),
            Some("shop.example.test")
        );
        assert_eq!(
            site(&login("a", "androidapp://com.Example.App")).as_deref(),
            Some("androidapp://com.example.app")
        );
        assert_eq!(site(&LoginToSort::default()), None);
    }

    #[test]
    fn says_it_in_the_designs_words_with_the_accounts_own_name() {
        assert_eq!(
            words(true, None),
            (
                "This looks like a work login. Save it in Work instead?".to_owned(),
                "Save in Work".to_owned()
            )
        );
        assert_eq!(
            words(false, None),
            (
                "This looks like a personal login. Save it in Personal instead?".to_owned(),
                "Save in Personal".to_owned()
            )
        );
        assert_eq!(
            words(true, Some("Harbor")),
            (
                "This looks like a work login. Save it in Harbor instead?".to_owned(),
                "Save in Harbor".to_owned()
            )
        );
        assert_eq!(words(false, Some("  ")).1, "Save in Personal");
    }

    #[test]
    fn a_locked_accounts_kept_sync_says_whether_its_work_and_never_its_logins() {
        let sync = serde_json::json!({
            "profile": {
                "email": "ana@harbor-dental.example",
                "organizations": [{
                    "id": "o1",
                    "keykeeperEmailDomains": ["harbor-dental.example"],
                    "keykeeperWorkSites": ["intuit.com", " "],
                }],
            },
            "policies": [{ "organizationId": "o1", "type": 5, "enabled": true }],
            "ciphers": [{ "id": "c", "login": { "username": "2.x|y|z" } }],
        });
        let sides = Sides::kept(&sync.to_string()).unwrap();
        assert!(sides.work);
        assert_eq!(sides.as_work.org_domains, vec!["harbor-dental.example"]);
        assert_eq!(sides.as_work.work_sites, vec!["intuit.com"]);
        assert_eq!(sides.as_work.email, "ana@harbor-dental.example");
        assert!(sides.as_work.usernames.is_empty());
        assert!(sides.as_work.shared_websites.is_empty());
        // The policy off, or another organization's: a personal account.
        let mut off = sync.clone();
        off["policies"][0]["enabled"] = false.into();
        assert!(!Sides::kept(&off.to_string()).unwrap().work);
        let mut elsewhere = sync;
        elsewhere["policies"][0]["organizationId"] = "o2".into();
        assert!(!Sides::kept(&elsewhere.to_string()).unwrap().work);
        assert!(Sides::kept("not json").is_none());
    }
}
