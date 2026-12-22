//! Sorting an import into a work account before anything is saved (meta
//! repo DESIGN.md, "Work and personal", "Imports sort before saving"): where
//! an organization's "Remove individual vault" binds the person, each login
//! goes to their own folder (Work), to their personal account on this
//! device (Personal), or to one short review first, by the classifier
//! (work_or_personal.rs). The browser import (app/sorted_import.rs) and the
//! file import (app/transfer.rs) both sort this way. All of it on the
//! device: nothing about the personal account is sent to the work
//! account's server.

use serde_json::Value;

use crate::work_or_personal::{
    sort_login, LoginToSort, PersonalSide, ReviewStart, WorkOrPersonal, WorkSide,
};

/// Where a login goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    /// The person's own folder in the organization.
    Work,
    /// Their personal account on this device, if one is signed in and
    /// unlocked; else it isn't imported, and is counted.
    Personal,
    /// Not imported, by the person's choice on the review.
    Skip,
}

impl Place {
    /// As the bridge says it: "work", "personal", or "skip".
    pub fn key(self) -> &'static str {
        match self {
            Place::Work => "work",
            Place::Personal => "personal",
            Place::Skip => "skip",
        }
    }

    pub fn from_key(key: &str) -> Option<Place> {
        match key {
            "work" => Some(Place::Work),
            "personal" => Some(Place::Personal),
            "skip" => Some(Place::Skip),
            _ => None,
        }
    }
}

/// What the classifier said about one login.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sorted {
    /// It goes here without asking.
    Goes(Place),
    /// The review asks, starting at this place: Work where the signals
    /// disagree (one of them was the organization's), Skip where there were
    /// none.
    Review(Place),
}

/// Sorts one login: its username and its websites, against what the work
/// account and the personal account on this device know.
pub fn sort(
    username: Option<&str>,
    uris: &[&str],
    work: &WorkSide,
    personal: Option<&PersonalSide>,
) -> Sorted {
    let sorting = sort_login(
        &LoginToSort {
            username,
            uris: uris.to_vec(),
        },
        work,
        personal,
    );
    match sorting.answer {
        WorkOrPersonal::Work => Sorted::Goes(Place::Work),
        WorkOrPersonal::Personal => Sorted::Goes(Place::Personal),
        WorkOrPersonal::Unsure => Sorted::Review(match sorting.review_start() {
            ReviewStart::Work => Place::Work,
            ReviewStart::Skip => Place::Skip,
        }),
    }
}

/// A website as the review shows it: its host without "www.", or the
/// address as it is when it isn't a website (an Android app's).
pub fn site_of(uri: &str) -> String {
    match crate::work_or_personal::website_host(uri) {
        Some(host) => crate::work_or_personal::bare_host(&host).to_owned(),
        None => uri.trim().to_owned(),
    }
}

/// Each review row's place: the person's answer, or where it started when
/// they left it. Personal, with no personal account to put it in, is Skip:
/// the review doesn't offer it then.
pub fn answered(starts: &[Place], answers: &[Option<Place>], personal_here: bool) -> Vec<Place> {
    starts
        .iter()
        .enumerate()
        .map(|(at, start)| {
            let place = answers.get(at).copied().flatten().unwrap_or(*start);
            if place == Place::Personal && !personal_here {
                Place::Skip
            } else {
                place
            }
        })
        .collect()
}

/// The review's answers as the bridge sends them: a list of "work",
/// "personal", "skip", or null for a row left as it started.
pub fn answers_from(value: &Value) -> Vec<Option<Place>> {
    value
        .as_array()
        .into_iter()
        .flatten()
        .map(|a| a.as_str().and_then(Place::from_key))
        .collect()
}

/// Whether a kept sync's account is a work account: one of its
/// organizations has "Remove individual vault" on, whether or not it binds
/// the person ("Nudges both ways"). Any other account is a personal one.
/// For an account that's locked too, from what it keeps on this device.
pub fn is_work_sync(sync: Option<&str>) -> bool {
    let Some(sync) = sync.and_then(|s| serde_json::from_str::<Value>(s).ok()) else {
        return false;
    };
    let organizations: Vec<&str> = sync
        .pointer("/profile/organizations")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|o| o["id"].as_str())
        .collect();
    sync["policies"].as_array().into_iter().flatten().any(|p| {
        p["type"].as_u64() == Some(5)
            && p["enabled"] == true
            && p["organizationId"]
                .as_str()
                .is_some_and(|o| organizations.contains(&o))
    })
}

/// How many of these logins (password, username) have a weak password, and
/// how many share their password with another of them, as Health judges
/// them, for the last screen.
pub fn weak_and_reused(logins: &[(&str, &str)]) -> (usize, usize) {
    let with_password: Vec<&(&str, &str)> = logins.iter().filter(|(p, _)| !p.is_empty()).collect();
    let weak = with_password
        .iter()
        .filter(|(p, u)| crate::health::is_weak(p, u))
        .count();
    let reused = with_password
        .iter()
        .filter(|(p, _)| with_password.iter().filter(|(q, _)| q == p).count() > 1)
        .count();
    (weak, reused)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn work() -> WorkSide {
        WorkSide {
            org_domains: vec!["harbor-dental.example".into()],
            work_sites: vec!["intuit.com".into(), "dentalsupply.example".into()],
            shared_websites: vec!["https://qbo.intuit.com/app".into()],
            email: "ana@harbor-dental.example".into(),
            usernames: vec!["ana@harbor-dental.example".into()],
        }
    }

    fn personal() -> PersonalSide {
        PersonalSide {
            email: "ana.lopez@gmail.com".into(),
            usernames: vec!["analopez88".into()],
        }
    }

    // The rows of DESIGN.md's "Trying it by hand".
    #[test]
    fn sorts_the_hand_tests_rows_as_the_design_says() {
        let p = personal();
        let rows: [(&str, &str, Sorted); 11] = [
            (
                "portal.harbor-dental.example",
                "ana@harbor-dental.example",
                Sorted::Goes(Place::Work),
            ),
            (
                "login.microsoftonline.com",
                "ana@harbor-dental.example",
                Sorted::Goes(Place::Work),
            ),
            (
                "qbo.intuit.com",
                "harbor.payroll@gmail.com",
                Sorted::Goes(Place::Work),
            ),
            (
                "www.dentalsupply.example",
                "orders@gmail.com",
                Sorted::Goes(Place::Work),
            ),
            (
                "www.chase.com",
                "ana.lopez@gmail.com",
                Sorted::Goes(Place::Personal),
            ),
            (
                "www.netflix.com",
                "ana.lopez@gmail.com",
                Sorted::Goes(Place::Personal),
            ),
            ("www.hulu.com", "analopez88", Sorted::Goes(Place::Personal)),
            (
                "www.disneyplus.com",
                "ana.lopez@gmail.com",
                Sorted::Goes(Place::Personal),
            ),
            (
                "www.amazon.com",
                "ana@harbor-dental.example",
                Sorted::Goes(Place::Work),
            ),
            ("forum.example.org", "ana", Sorted::Review(Place::Skip)),
            (
                "portal.harbor-dental.example",
                "ana.lopez@gmail.com",
                Sorted::Review(Place::Work),
            ),
        ];
        for (site, username, expected) in rows {
            let uri = format!("https://{site}/");
            assert_eq!(
                sort(Some(username), &[uri.as_str()], &work(), Some(&p)),
                expected,
                "{site} {username}"
            );
        }
    }

    #[test]
    fn the_review_keeps_its_starts_takes_answers_and_never_personal_without_an_account() {
        let starts = [Place::Work, Place::Skip, Place::Skip];
        let answers = answers_from(&json!(["skip", "personal", null, "work"]));
        assert_eq!(
            answers,
            vec![
                Some(Place::Skip),
                Some(Place::Personal),
                None,
                Some(Place::Work)
            ]
        );
        assert_eq!(
            answered(&starts, &answers, true),
            vec![Place::Skip, Place::Personal, Place::Skip]
        );
        assert_eq!(
            answered(&starts, &answers, false),
            vec![Place::Skip, Place::Skip, Place::Skip]
        );
        assert_eq!(answered(&starts, &[], true), starts.to_vec());
        assert_eq!(answers_from(&json!("work")), Vec::<Option<Place>>::new());
    }

    #[test]
    fn a_work_account_has_an_organization_with_remove_individual_vault_on() {
        let sync = |policies: Value| {
            json!({ "profile": { "organizations": [{ "id": "o1" }] }, "policies": policies })
                .to_string()
        };
        let on = json!([{ "organizationId": "o1", "type": 5, "enabled": true }]);
        assert!(is_work_sync(Some(sync(on).as_str())));
        let off = json!([{ "organizationId": "o1", "type": 5, "enabled": false }]);
        assert!(!is_work_sync(Some(sync(off).as_str())));
        let other = json!([{ "organizationId": "o2", "type": 5, "enabled": true }]);
        assert!(!is_work_sync(Some(sync(other).as_str())));
        let single_org = json!([{ "organizationId": "o1", "type": 3, "enabled": true }]);
        assert!(!is_work_sync(Some(sync(single_org).as_str())));
        assert!(!is_work_sync(None));
    }

    #[test]
    fn counts_weak_and_reused_as_health_does() {
        let (weak, reused) = weak_and_reused(&[
            ("Supplies1", "orders@gmail.com"),
            ("netflix1", "ana.lopez@gmail.com"),
            ("tR7#vLq9!mWz2@pK", "analopez88"),
            ("tR7#vLq9!mWz2@pK", "ana.lopez@gmail.com"),
            ("", "nobody"),
        ]);
        assert_eq!((weak, reused), (2, 2));
    }
}
