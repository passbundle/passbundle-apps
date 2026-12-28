//! The nudges about two-step login above the vault's list (DESIGN.md in the
//! meta repo, "A nudge for everyone else"): to set it up, for someone with no
//! two-step login at all, and to add a stronger method, for someone whose
//! only second step is email codes. The server decides who sees which
//! (`GET /api/keykeeper/two-step-nudge`), only for people no rule requires
//! it of, and keeps "Not now" for the account, one for both, for 90 days on
//! every device (`POST /api/keykeeper/two-step-nudge/dismiss`). The apps
//! can't set up two-step login themselves: Set it up opens the web vault's
//! two-step settings.
//!
//! Nothing here holds anything up: offline, signed out, or a server without
//! the endpoint (an older one, or someone else's), nothing shows.
//!
//! And the line a week after skipping the second step at sign-up (DESIGN.md
//! in the meta repo, "Two-step login at sign-up (D47.2)", "A week after
//! skipping"; "Settled in the web build": the usual nudge in the first week,
//! then for a week the skip's line in its place, then the usual nudge
//! again), from the day Skip was pressed, kept in the account's folder on
//! this device (app/personal.rs). Its words follow the server's: whether it
//! sends email and has the new-device check on (`SkippedLine`).

use serde::Serialize;
use serde_json::Value;

use crate::expiration::Date;

/// Which nudge the vault shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum TwoStepNudge {
    /// No two-step login at all: "Your password is all that protects your
    /// account. ..."
    SetUp,
    /// Email codes and nothing else: "Codes by email are only as safe as
    /// your email account. ..."
    Stronger,
}

/// The nudge in the server's answer, if any. A server from before the
/// second nudge says only `show` (the first nudge); a newer one says which
/// in `nudge`, and keeps `show` for the first only. A nudge this core
/// doesn't know shows nothing.
pub fn from_answer(answer: &Value) -> Option<TwoStepNudge> {
    match answer.get("nudge") {
        None => (answer.get("show").and_then(Value::as_bool) == Some(true))
            .then_some(TwoStepNudge::SetUp),
        Some(nudge) => match nudge.as_str() {
            Some("setUp") => Some(TwoStepNudge::SetUp),
            Some("stronger") => Some(TwoStepNudge::Stronger),
            _ => None,
        },
    }
}

/// Which of its server's forms the line a week after skipping takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum SkippedLine {
    /// Email and the new-device check on: "Without a second step, your
    /// master password and a check by email are enough to sign in on a new
    /// device."
    WithEmail,
    /// The new-device check off: "Without a second step, your master
    /// password alone is enough to sign in on a new device."
    CheckOff,
    /// No email, with the check on: "Without a second step, your master
    /// password alone can be enough to sign in on a new device."
    NoEmail,
}

impl SkippedLine {
    /// The form for a server, as its `/api/config` says (`keykeeper`'s
    /// `sendsEmail` and `newDeviceCheck`; both on where it doesn't say).
    pub fn of(sends_email: bool, new_device_check: bool) -> SkippedLine {
        if !new_device_check {
            SkippedLine::CheckOff
        } else if !sends_email {
            SkippedLine::NoEmail
        } else {
            SkippedLine::WithEmail
        }
    }
}

/// Where a skip kept on this device stands on `today`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SinceSkip {
    /// Its first 7 days: the usual nudge.
    FirstWeek,
    /// Days 7 to 13: its line, in the usual nudge's place.
    SecondWeek,
    /// From day 14: the usual nudge again, and the skip is let go.
    Over,
}

/// `skipped`, the day Skip was pressed, as of `today`. A day later than
/// today (a clock set back) is its first week.
pub fn since_skip(skipped: Date, today: Date) -> SinceSkip {
    match skipped.days_until(today) {
        days if days >= 14 => SinceSkip::Over,
        days if days >= 7 => SinceSkip::SecondWeek,
        _ => SinceSkip::FirstWeek,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn the_skip_line_takes_the_week_after_the_first_and_the_servers_form() {
        let skipped = Date::new(2026, 12, 20).unwrap();
        let on = |days| since_skip(skipped, skipped.plus_days(days).unwrap());
        assert_eq!(on(0), SinceSkip::FirstWeek);
        assert_eq!(on(6), SinceSkip::FirstWeek);
        assert_eq!(on(7), SinceSkip::SecondWeek);
        assert_eq!(on(13), SinceSkip::SecondWeek);
        assert_eq!(on(14), SinceSkip::Over);
        assert_eq!(on(400), SinceSkip::Over);
        assert_eq!(on(-3), SinceSkip::FirstWeek);
        assert_eq!(SkippedLine::of(true, true), SkippedLine::WithEmail);
        assert_eq!(SkippedLine::of(true, false), SkippedLine::CheckOff);
        assert_eq!(SkippedLine::of(false, false), SkippedLine::CheckOff);
        assert_eq!(SkippedLine::of(false, true), SkippedLine::NoEmail);
        assert_eq!(json!(SkippedLine::WithEmail), json!("withEmail"));
        assert_eq!(json!(SkippedLine::CheckOff), json!("checkOff"));
        assert_eq!(json!(SkippedLine::NoEmail), json!("noEmail"));
    }

    #[test]
    fn the_server_names_the_nudge_and_an_older_one_says_only_show() {
        assert_eq!(
            from_answer(&json!({ "show": true, "nudge": "setUp" })),
            Some(TwoStepNudge::SetUp)
        );
        assert_eq!(
            from_answer(&json!({ "show": false, "nudge": "stronger" })),
            Some(TwoStepNudge::Stronger)
        );
        assert_eq!(from_answer(&json!({ "show": false, "nudge": null })), None);
        // A server from before the second nudge.
        assert_eq!(
            from_answer(&json!({ "show": true })),
            Some(TwoStepNudge::SetUp)
        );
        assert_eq!(from_answer(&json!({ "show": false })), None);
        // Anything else shows nothing: a nudge from a newer server this
        // doesn't know, or an answer that isn't the server's.
        assert_eq!(
            from_answer(&json!({ "show": true, "nudge": "somethingNew" })),
            None
        );
        assert_eq!(from_answer(&json!(null)), None);
        assert_eq!(from_answer(&json!("<html>")), None);
    }

    #[test]
    fn each_nudge_reaches_the_screens_by_name() {
        assert_eq!(json!(TwoStepNudge::SetUp), json!("setUp"));
        assert_eq!(json!(TwoStepNudge::Stronger), json!("stronger"));
        assert_eq!(json!(None::<TwoStepNudge>), json!(null));
    }
}
