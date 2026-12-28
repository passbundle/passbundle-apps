//! "Do you still remember it" checks for an account (DESIGN.md in the meta
//! repo, "Getting back into a personal account": "A device that still
//! unlocks (D47.5)", its last point, and "Choices made here": 3 days, a
//! month, then every 3 months, in our apps only). Where a PIN, biometrics,
//! or Windows Hello is on, the app asks for the master password instead at
//! an unlock 3 days after the account's first unlock on the device (or
//! after the master password was last set there), a month after that, then
//! every three months. "Not now" asks again the next day; a right master
//! password resets the clock; a new master password set on the device
//! starts it again. Beside a local vault's "Checking it's remembered"
//! (local/remembered.rs), which has a schedule of its own.
//!
//! Its dates are kept in the account's folder (`remember-check.json`), in
//! milliseconds since 1970 (UTC), and nothing secret is. Only the rules are
//! here; the account reads and writes the file (app.rs, `remember_check`).

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

/// The file in the account's folder.
pub const FILE: &str = "remember-check.json";

const DAY: u64 = 24 * 60 * 60;

/// The first check comes this long after the master password was first
/// typed or set on this device.
pub const FIRST: Duration = Duration::from_secs(3 * DAY);
/// The second, this long after the first was passed: a month.
pub const SECOND: Duration = Duration::from_secs(30 * DAY);
/// Every one after that, this long after the last: three months.
pub const EVERY: Duration = Duration::from_secs(90 * DAY);
/// "Not now" puts it off this long.
pub const NOT_NOW: Duration = Duration::from_secs(DAY);
/// After this many checks passed, each one waits `EVERY`.
const STEPS: u32 = 2;

/// What `remember-check.json` holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RememberCheck {
    /// When the wait for the next check began: the master password typed
    /// or set here, or the last check passed.
    pub from: u64,
    /// How many checks have been passed since the master password was set
    /// here, up to `STEPS`.
    pub passed: u32,
    /// The last "Not now", if there was one since.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_now: Option<u64>,
    /// A new master password set on this device waits to take effect until
    /// then (a reset from a device that still unlocks, on the recovery
    /// code's wait): no check before it, since the old master password is
    /// the one forgotten and the new one doesn't unlock here yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waiting_until: Option<u64>,
}

/// Milliseconds since 1970, as the file keeps them.
pub fn millis(at: SystemTime) -> u64 {
    at.duration_since(UNIX_EPOCH).map_or(0, |since| {
        u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
    })
}

/// Whether `wait` has gone by since `at`. A time later than now (a clock
/// set back) is no wait: it comes early, never late.
fn waited(at: u64, wait: Duration, now: u64) -> bool {
    at > now || now - at >= u64::try_from(wait.as_millis()).unwrap_or(u64::MAX)
}

/// How long the wait is after `passed` checks.
fn wait_after(passed: u32) -> Duration {
    match passed {
        0 => FIRST,
        1 => SECOND,
        _ => EVERY,
    }
}

impl RememberCheck {
    /// The clock starts: the account's first unlock on this device, or a
    /// new master password set here that takes effect now.
    pub fn started(now: SystemTime) -> RememberCheck {
        RememberCheck {
            from: millis(now),
            passed: 0,
            not_now: None,
            waiting_until: None,
        }
    }

    /// A new master password set here that takes effect at `ends`
    /// (milliseconds since 1970): the clock starts then.
    pub fn waiting(ends: u64) -> RememberCheck {
        RememberCheck {
            from: ends,
            passed: 0,
            not_now: None,
            waiting_until: Some(ends),
        }
    }

    /// Read from the file; None if it isn't one.
    pub fn parse(text: &str) -> Option<RememberCheck> {
        serde_json::from_str(text).ok()
    }

    pub fn text(&self) -> String {
        serde_json::to_string(self).expect("it's JSON")
    }

    /// A new master password from this device is still waiting.
    fn held(&self, now: u64) -> bool {
        self.waiting_until.is_some_and(|until| now < until)
    }

    /// Whether a check is due by its dates, "Not now" aside.
    fn due_by_dates(&self, now: u64) -> bool {
        !self.held(now) && waited(self.from, wait_after(self.passed), now)
    }

    /// Whether the lock screen asks now: due by its dates, and not put off
    /// by a "Not now" in the last day.
    pub fn due(&self, now: SystemTime) -> bool {
        let now = millis(now);
        self.due_by_dates(now) && self.not_now.is_none_or(|at| waited(at, NOT_NOW, now))
    }

    /// After a right master password (an unlock or a sign-in with it): the
    /// clock starts again from now. A check that was due is passed, and the
    /// next one waits the next step's time. With no file, it starts now;
    /// while a new master password from here is waiting, nothing changes.
    pub fn after_master_password(kept: Option<RememberCheck>, now: SystemTime) -> RememberCheck {
        let Some(kept) = kept else {
            return RememberCheck::started(now);
        };
        let at = millis(now);
        if kept.held(at) {
            return kept;
        }
        let passed = if kept.due_by_dates(at) {
            (kept.passed + 1).min(STEPS)
        } else {
            kept.passed
        };
        RememberCheck {
            from: at,
            passed,
            not_now: None,
            waiting_until: None,
        }
    }

    /// "Not now": it asks again in a day.
    pub fn not_now(self, now: SystemTime) -> RememberCheck {
        RememberCheck {
            not_now: Some(millis(now)),
            ..self
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const START: u64 = 1_800_000_000_000;

    fn at(ms: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_millis(ms)
    }

    fn days(n: u64) -> u64 {
        n * DAY * 1000
    }

    #[test]
    fn three_days_then_a_month_then_every_three_months() {
        let mut check = RememberCheck::started(at(START));
        assert!(!check.due(at(START + days(3) - 1)));
        assert!(check.due(at(START + days(3))));
        // Passed on day 4: a month from then.
        let passed = START + days(4);
        check = RememberCheck::after_master_password(Some(check), at(passed));
        assert_eq!((check.from, check.passed), (passed, 1));
        assert!(!check.due(at(passed + days(30) - 1)));
        assert!(check.due(at(passed + days(30))));
        // Then every three months, however many times it's passed.
        for step in 1..4 {
            let passed_again = check.from + days(31);
            check = RememberCheck::after_master_password(Some(check), at(passed_again));
            assert_eq!(check.passed, 2, "step {step}");
            assert!(!check.due(at(passed_again + days(90) - 1)));
            assert!(check.due(at(passed_again + days(90))));
            check = RememberCheck::after_master_password(Some(check), at(passed_again + days(90)));
            assert_eq!(check.passed, 2);
        }
    }

    #[test]
    fn not_now_asks_again_the_next_day() {
        let due = START + days(3);
        let check = RememberCheck::started(at(START)).not_now(at(due));
        assert!(!check.due(at(due + days(1) - 1)));
        assert!(check.due(at(due + days(1))));
        // It still counts as due: the next right master password passes it.
        let passed = RememberCheck::after_master_password(Some(check), at(due + 60_000));
        assert_eq!(passed.passed, 1);
        assert_eq!(passed.not_now, None);
    }

    #[test]
    fn a_right_master_password_resets_the_clock_without_passing_a_check() {
        let check = RememberCheck::started(at(START));
        let typed = START + days(2);
        let after = RememberCheck::after_master_password(Some(check), at(typed));
        assert_eq!((after.from, after.passed), (typed, 0));
        assert!(!after.due(at(START + days(3))));
        assert!(after.due(at(typed + days(3))));
        // No file: it starts now.
        let first = RememberCheck::after_master_password(None, at(START));
        assert_eq!(first, RememberCheck::started(at(START)));
    }

    #[test]
    fn a_new_master_password_starts_it_again() {
        let mut check = RememberCheck::started(at(START));
        check = RememberCheck::after_master_password(Some(check), at(START + days(3)));
        assert_eq!(check.passed, 1);
        let set = START + days(10);
        let again = RememberCheck::started(at(set));
        assert_eq!(again.passed, 0);
        assert!(again.due(at(set + days(3))));
    }

    #[test]
    fn a_new_master_password_still_waiting_holds_every_check_until_it_takes_effect() {
        let ends = START + days(3);
        let check = RememberCheck::waiting(ends);
        assert!(!check.due(at(START)));
        assert!(!check.due(at(ends - 1)));
        assert!(!check.due(at(ends + days(3) - 1)));
        assert!(check.due(at(ends + days(3))));
        // A master password typed meanwhile (the old one) changes nothing.
        let typed = RememberCheck::after_master_password(Some(check), at(START + days(1)));
        assert_eq!(typed, check);
        // Once it's in, the sign-in with it starts the clock.
        let signed_in = RememberCheck::after_master_password(Some(check), at(ends + 5));
        assert_eq!((signed_in.from, signed_in.passed), (ends + 5, 0));
        assert_eq!(signed_in.waiting_until, None);
    }

    #[test]
    fn a_clock_set_back_asks_early_never_late() {
        let check = RememberCheck::started(at(START + days(5)));
        assert!(check.due(at(START)));
    }

    #[test]
    fn the_file_reads_back_and_refuses_what_isnt_one() {
        let check = RememberCheck::waiting(START).not_now(at(START + 1));
        assert_eq!(RememberCheck::parse(&check.text()), Some(check));
        let started = RememberCheck::started(at(START));
        assert_eq!(started.text(), format!(r#"{{"from":{START},"passed":0}}"#));
        assert_eq!(RememberCheck::parse("not json"), None);
        assert_eq!(RememberCheck::parse(r#"{"from":"x"}"#), None);
    }
}
