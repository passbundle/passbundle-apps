//! The browser extensions on this computer, for the organizations that see
//! them (meta repo DESIGN.md, "Browser extension management"; computers
//! only). The browsers crate (../browsers) finds the profiles and lists each
//! one's extensions from its own files; this decides which profiles go in
//! and how each is named, builds the report, and says when to send it
//! (app.rs, `report_extensions`, after a sync).
//!
//! - **Only a member's work account sends it,** while an organization they've
//!   joined sees it (the server's `seen-by`); never a personal account or a
//!   vault on this device only.
//! - **Which profiles:** on a computer the install command set up, every
//!   profile; elsewhere, only work profiles. A work profile is signed in
//!   with the person's PassBundle email, at one of the domains of an
//!   organization that sees the inventory, or managed by one of them, and
//!   is sent with its name; any other only as "another profile": no name,
//!   no email, no folder.
//! - **When:** at most once an hour while unlocked, and sent only when it
//!   differs from the last one this account sent from here, or the
//!   organizations that see it changed (the server keeps a report only for
//!   the ones it was sent for), or a day after it.
//! - **Complete or not:** a damaged or oversized file, or more than a report
//!   takes (MOST_PROFILES, the browsers crate's limits, MOST_BYTES), makes
//!   the report say so (`complete: false`): the organization sees the time
//!   of the last complete read, never "no extensions" from a read that
//!   failed.
//! - **In order:** each report has this account's count of its reads here
//!   (`revision`, from the time in milliseconds, always above the last), so
//!   one that took longer on the way never replaces a newer read.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use passbundle_browsers::{self as browsers, Home};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// Where to look, and how much to report.
#[derive(Clone, Debug)]
pub struct Here {
    /// The person's own folders, where their browsers keep their profiles.
    pub home: Home,
    /// Every profile, on a computer the install command set up; otherwise
    /// work profiles only.
    pub every_profile: bool,
    /// The computer's name, in place of the OS's (tests).
    pub computer: Option<String>,
}

/// Where the browsers are, asked each time a report is built: None looks at
/// none. The app's bridge gives this person's (ffi.rs); tests give made-up
/// ones.
pub type Source = Arc<dyn Fn() -> Option<Here> + Send + Sync>;

/// How often the profiles are looked at again while an account is unlocked.
pub const LOOK_EVERY: Duration = Duration::from_secs(60 * 60);
/// A report that hasn't changed is sent again after this long.
pub const SEND_EVERY_SECS: u64 = 24 * 60 * 60;
/// The most profiles one report has, as the server takes it.
pub const MOST_PROFILES: usize = 50;
/// The most a report's profiles come to, as JSON: below the server's 4 MB
/// (4,194,304 bytes), with room to spare. Past it, extensions are left out,
/// those without a flag first, and the report is incomplete.
pub const MOST_BYTES: usize = 4_000_000;

/// The source every account's app uses unless it was given its own: the
/// app's bridge sets it as the accounts open (ffi.rs).
static EVERYWHERE: Mutex<Option<Source>> = Mutex::new(None);

/// Gives every account's app the source, from now on.
pub fn watch_everywhere(source: Source) {
    *EVERYWHERE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(source);
}

/// The source the bridge set, if any.
pub fn everywhere() -> Option<Source> {
    EVERYWHERE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone()
}

/// What an account's app keeps about the inventory while it runs; the rest
/// (what was sent last) is in its folder (store.rs).
#[derive(Default)]
pub struct Watch {
    /// This account's own source, before the bridge's (tests).
    pub source: Option<Source>,
    /// When the profiles were last looked at, this unlock.
    pub looked: Option<std::time::Instant>,
    /// The server doesn't have it: not asked again this unlock.
    pub unheard: bool,
    /// The organizations that see this computer, by name, as the server's
    /// `seen-by` last said this unlock; empty when none does.
    pub seen_by: Vec<String>,
    /// The report goes for every profile (a computer the install command
    /// set up), as last looked.
    pub every_profile: bool,
}

impl Watch {
    /// Forgets what this unlock learned (the vault locked).
    pub fn forget(&mut self) {
        self.looked = None;
        self.unheard = false;
        self.seen_by.clear();
    }
}

/// The email domains of these organizations, from the kept sync
/// (`keykeeperEmailDomains` on each, passbundle-server): what makes a
/// profile signed in at one of them a work profile.
pub fn domains_of(sync: Option<&str>, organizations: &[String]) -> Vec<String> {
    let Some(sync) = sync.and_then(|t| serde_json::from_str::<Value>(t).ok()) else {
        return Vec::new();
    };
    let mut domains: Vec<String> = ["/profile/organizations", "/profile/organizationsNew"]
        .iter()
        .filter_map(|p| sync.pointer(p).and_then(Value::as_array))
        .flatten()
        .filter(|o| {
            o["id"].as_str().is_some_and(|id| {
                organizations
                    .iter()
                    .any(|seen| seen.eq_ignore_ascii_case(id))
            })
        })
        .filter_map(|o| o["keykeeperEmailDomains"].as_array())
        .flatten()
        .filter_map(Value::as_str)
        .map(|d| d.trim().trim_start_matches('@').to_lowercase())
        .filter(|d| d.contains('.'))
        .collect();
    domains.sort();
    domains.dedup();
    domains
}

/// One line, without control characters, at most `most` characters.
fn one_line(text: &str, most: usize) -> String {
    text.chars()
        .filter(|c| !c.is_control())
        .take(most)
        .collect::<String>()
        .trim()
        .to_owned()
}

/// The computer's own name, as its OS has it (without a domain), at most 64
/// characters; None where it can't be read.
fn os_computer_name() -> Option<String> {
    #[cfg(windows)]
    let name = std::env::var("COMPUTERNAME").ok();
    #[cfg(unix)]
    let name = {
        let mut buffer = [0u8; 256];
        // SAFETY: gethostname writes at most `buffer.len()` bytes into it.
        let done =
            unsafe { libc::gethostname(buffer.as_mut_ptr().cast::<libc::c_char>(), buffer.len()) };
        (done == 0).then(|| {
            let end = buffer.iter().position(|&b| b == 0).unwrap_or(buffer.len());
            String::from_utf8_lossy(&buffer[..end]).into_owned()
        })
    };
    #[cfg(not(any(windows, unix)))]
    let name: Option<String> = None;
    name.map(|n| n.split('.').next().unwrap_or_default().to_owned())
        .map(|n| one_line(&n, 64))
        .filter(|n| !n.is_empty())
}

/// The report for this computer, for this person: each profile that goes
/// in, by browser, a work profile with its name and any other as "another
/// profile", with its extensions, and whether the read was complete. Only
/// work profiles' extensions are read unless `here.every_profile`. Its
/// count of reads (`revision`) is added as it's sent.
pub fn report(here: &Here, email: &str, domains: &[String]) -> Value {
    let mut profiles: Vec<(bool, browsers::Profile)> = browsers::find_profiles(&here.home)
        .into_iter()
        .map(|p| (browsers::is_work(&p, email, domains), p))
        .filter(|(work, _)| *work || here.every_profile)
        .collect();
    // Work profiles first, if there are ever more than the server takes.
    profiles.sort_by_key(|(work, _)| !*work);
    let mut complete = profiles.len() <= MOST_PROFILES;
    profiles.truncate(MOST_PROFILES);
    let mut sent: Vec<Value> = profiles
        .iter()
        .map(|(work, profile)| {
            let listing = browsers::read_extensions(profile);
            complete &= listing.complete;
            let extensions: Vec<Value> = listing
                .extensions
                .iter()
                .map(|e| {
                    json!({
                        "id": e.id,
                        "name": e.name,
                        "version": e.version,
                        "source": e.source.key(),
                        "enabled": e.enabled,
                        "permissions": e.permissions,
                        "hosts": e.hosts,
                        "flags": e.flags.iter().map(|f| f.key()).collect::<Vec<_>>(),
                    })
                })
                .collect();
            let mut entry = json!({
                "browser": profile.browser.key(),
                "work": work,
                "extensions": extensions,
            });
            if *work {
                let name = one_line(&profile.name, 128);
                entry["name"] = json!(if name.is_empty() {
                    "Work".to_owned()
                } else {
                    name
                });
            }
            entry
        })
        .collect();
    complete &= !fit(&mut sent, MOST_BYTES);
    let computer = here
        .computer
        .as_deref()
        .map(|c| one_line(c, 64))
        .filter(|c| !c.is_empty())
        .or_else(os_computer_name);
    json!({ "computer": computer, "profiles": sent, "complete": complete })
}

/// The size of JSON as sent.
fn size(values: &[Value]) -> usize {
    serde_json::to_string(values).map_or(usize::MAX, |text| text.len())
}

/// Keeps the profiles within `most` bytes of JSON, leaving out extensions,
/// those without a flag first, then those of later profiles (other
/// profiles come after work ones), then larger ones; and if that's not
/// enough, whole profiles from the end. True when anything was left out.
pub fn fit(profiles: &mut Vec<Value>, most: usize) -> bool {
    let mut total = size(profiles);
    if total <= most {
        return false;
    }
    // (has a flag, profile, size, extension), in the order they go.
    let mut candidates: Vec<(bool, usize, usize, usize)> = Vec::new();
    for (p, profile) in profiles.iter().enumerate() {
        for (e, extension) in profile["extensions"]
            .as_array()
            .into_iter()
            .flatten()
            .enumerate()
        {
            let flagged = extension["flags"].as_array().is_some_and(|f| !f.is_empty());
            candidates.push((flagged, p, size(std::slice::from_ref(extension)) - 1, e));
        }
    }
    candidates.sort_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1)).then(b.2.cmp(&a.2)));
    let whole = profiles.clone();
    let mut out: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); whole.len()];
    let mut next = candidates.into_iter();
    loop {
        let mut more = false;
        while total > most {
            let Some((_, p, bytes, e)) = next.next() else {
                break;
            };
            out[p].insert(e);
            total = total.saturating_sub(bytes);
            more = true;
        }
        *profiles = whole
            .iter()
            .zip(&out)
            .map(|(profile, out)| {
                let mut kept = profile.clone();
                if let Some(extensions) = kept["extensions"].as_array_mut() {
                    *extensions = extensions
                        .iter()
                        .enumerate()
                        .filter(|(e, _)| !out.contains(e))
                        .map(|(_, extension)| extension.clone())
                        .collect();
                }
                kept
            })
            .collect();
        total = size(profiles);
        if total <= most || !more {
            break;
        }
    }
    while size(profiles) > most && profiles.pop().is_some() {}
    true
}

/// What a report is, to tell whether it changed: the SHA-256 of its JSON
/// and of the organizations it goes to, by id, so a report goes again when
/// they change (the server keeps one only for the organizations it was sent
/// for).
pub fn fingerprint(report: &Value, seen_by: &[String]) -> String {
    let mut seen_by = seen_by.to_vec();
    seen_by.sort();
    let both = json!({ "report": report, "seenBy": seen_by });
    Sha256::digest(both.to_string().as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// This read's count: the time in milliseconds, or one past the last count
/// if the clock is behind it.
pub fn next_revision(last: i64, now_millis: i64) -> i64 {
    now_millis.max(last.saturating_add(1)).max(1)
}

/// Whether a report goes now: it differs from the last one sent from here
/// (`last`, its fingerprint and when, in seconds since 1970), or that one is
/// a day old, or its time is more than a day ahead of the clock (the clock
/// was put back): a report never waits longer than a day.
pub fn due(fingerprint: &str, last: Option<(String, u64)>, now: u64) -> bool {
    match last {
        Some((sent, at)) => {
            sent != fingerprint
                || now.saturating_sub(at) >= SEND_EVERY_SECS
                || at > now.saturating_add(SEND_EVERY_SECS)
        }
        None => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_report_goes_when_it_changes_or_a_day_after_the_last() {
        let now = 1_767_225_600;
        assert!(due("a", None, now));
        assert!(!due("a", Some(("a".into(), now - 60)), now));
        assert!(due("b", Some(("a".into(), now - 60)), now));
        assert!(due("a", Some(("a".into(), now - SEND_EVERY_SECS)), now));
        // A clock that went back doesn't send it again and again, and one put
        // back a year still sends it daily.
        assert!(!due("a", Some(("a".into(), now + 600)), now));
        assert!(due(
            "a",
            Some(("a".into(), now + 365 * SEND_EVERY_SECS)),
            now
        ));
    }

    #[test]
    fn only_the_seeing_organizations_domains_count() {
        let sync = json!({ "profile": {
            "organizations": [
                { "id": "ORG-A", "keykeeperEmailDomains": ["@Acme.test", "notadomain"] },
                { "id": "org-b", "keykeeperEmailDomains": ["fabrikam.test"] },
            ],
            "organizationsNew": [{ "id": "org-c", "keykeeperEmailDomains": ["contoso.test"] }],
        }})
        .to_string();
        assert_eq!(
            domains_of(Some(sync.as_str()), &["org-a".into(), "org-c".into()]),
            ["acme.test", "contoso.test"]
        );
        assert!(domains_of(Some(sync.as_str()), &[]).is_empty());
        assert!(domains_of(None, &["org-a".into()]).is_empty());
    }

    #[test]
    fn the_same_report_for_the_same_organizations_has_the_same_fingerprint() {
        let a = json!({ "computer": "PC", "profiles": [] });
        let b = json!({ "computer": "PC", "profiles": [] });
        let c = json!({ "computer": "PC2", "profiles": [] });
        let one = ["org-a".to_owned()];
        let two = ["org-b".to_owned(), "org-a".to_owned()];
        assert_eq!(fingerprint(&a, &one), fingerprint(&b, &one));
        assert_ne!(fingerprint(&a, &one), fingerprint(&c, &one));
        // Another organization sees it: it goes again.
        assert_ne!(fingerprint(&a, &one), fingerprint(&a, &two));
        assert_eq!(
            fingerprint(&a, &two),
            fingerprint(&a, &["org-a".to_owned(), "org-b".to_owned()])
        );
        assert_eq!(fingerprint(&a, &one).len(), 64);
    }

    #[test]
    fn each_read_counts_past_the_last_even_with_a_clock_behind() {
        assert_eq!(next_revision(0, 1_767_225_600_000), 1_767_225_600_000);
        assert_eq!(
            next_revision(1_767_225_600_000, 1_767_225_600_000),
            1_767_225_600_001
        );
        // A year back: still one past the last.
        assert_eq!(
            next_revision(1_798_761_600_000, 1_767_225_600_000),
            1_798_761_600_001
        );
        assert_eq!(next_revision(0, 0), 1);
    }

    fn extension(id: &str, flagged: bool, padding: usize) -> Value {
        json!({
            "id": id, "name": "x".repeat(padding), "version": "1", "source": "store",
            "enabled": true, "permissions": [], "hosts": [],
            "flags": if flagged { json!(["sideloaded"]) } else { json!([]) },
        })
    }

    #[test]
    fn a_report_past_its_size_leaves_out_unflagged_extensions_first() {
        let mut profiles = vec![
            json!({ "browser": "chrome", "work": true, "name": "Work", "extensions": [
                extension("work-plain", false, 100), extension("work-flagged", true, 100),
            ] }),
            json!({ "browser": "chrome", "work": false, "extensions": [
                extension("other-plain", false, 100), extension("other-flagged", true, 100),
            ] }),
        ];
        let whole = profiles.clone();
        assert!(!fit(&mut profiles, 10_000));
        assert_eq!(profiles, whole);
        let most = size(&whole) - 50;
        assert!(fit(&mut profiles, most));
        assert!(size(&profiles) <= most);
        let ids: Vec<&str> = profiles
            .iter()
            .flat_map(|p| p["extensions"].as_array().unwrap())
            .map(|e| e["id"].as_str().unwrap())
            .collect();
        // The other profile's plain one went first.
        assert_eq!(ids, ["work-plain", "work-flagged", "other-flagged"]);
        let most = size(&whole) - 400;
        let mut profiles = whole.clone();
        assert!(fit(&mut profiles, most));
        let ids: Vec<&str> = profiles
            .iter()
            .flat_map(|p| p["extensions"].as_array().unwrap())
            .map(|e| e["id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, ["work-flagged", "other-flagged"]);
    }
}
