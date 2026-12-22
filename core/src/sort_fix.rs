//! Fixing a sort (the meta repo's DESIGN.md, "Work and personal", "Fixing a
//! sort"): for 7 days after an import, its person can move a login it
//! sorted to the other account, from "All accounts", the one place that
//! shows both. Moving one out of Work is never silent: the work account's
//! server moves it to the organization's trash, where an owner or admin can
//! restore it, and logs it in the organization's event log. Moving one
//! into Work saves a copy in the person's own folder and moves the personal
//! one to their trash. The copy has everything the login has
//! (`Vault::encrypt_moved`); one with something a copy can't have, or whose
//! password the organization hides, isn't offered the move, and says why.
//! Either way the login keeps its import's date, so the 7 days don't start
//! again, and after them neither move is offered.

use std::time::{SystemTime, UNIX_EPOCH};

use crate::accounts::Accounts;
use crate::app::App;
use crate::error::{Error, Result};
use crate::server::MoveAnswer;
use crate::vault::{Item, ItemKind, Vault};

/// How long a sorted login may be moved: 7 days.
pub const WINDOW_SECS: u64 = 7 * 86_400;

/// Said when the app can't tell whether a move went: both copies are kept.
const UNCLEAR: &str =
    "PassBundle couldn't tell whether the login moved, so both copies are kept. Check both accounts, and delete the one you don't want.";

/// Why a login can't move, in place of the move.
const HAS_FILES: &str =
    "This login has attachments, which can't move with it, so it stays in this account.";
const NOT_ALLOWED: &str =
    "Your organization doesn't let you see this login's password and share it, so it stays in Work.";
const NOT_ALL_OPENS: &str =
    "Part of this login can't be opened here, so it can't move without losing it. Update PassBundle and try again.";

/// A move "All accounts" offers for an item, with its words.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SortFix {
    /// Into the work account; otherwise into the personal one.
    pub to_work: bool,
    /// The other account, by its id on this device.
    pub other: String,
    /// "Move to Personal" or "Move to Work", on the item's menu.
    pub menu: String,
    /// The question before it moves.
    pub question: String,
    /// What's said once it moved.
    pub done: String,
    /// Why it can't move, when it can't: said in place of the move.
    pub why_not: Option<&'static str>,
}

/// Seconds since 1970 of an RFC 3339 time as the server writes it
/// ("2026-12-17T10:00:00.123456Z", or with an offset like "+01:00"); none
/// for anything else.
pub fn seconds_of(text: &str) -> Option<u64> {
    let b = text.trim().as_bytes();
    if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || !matches!(b[10], b'T' | b't' | b' ') {
        return None;
    }
    let number = |from: usize, to: usize| -> Option<i64> {
        let part = std::str::from_utf8(b.get(from..to)?).ok()?;
        part.bytes()
            .all(|c| c.is_ascii_digit())
            .then(|| part.parse().ok())?
    };
    let (year, month, day) = (number(0, 4)?, number(5, 7)?, number(8, 10)?);
    if b[13] != b':' || b[16] != b':' {
        return None;
    }
    let (hour, minute, second) = (number(11, 13)?, number(14, 16)?, number(17, 19)?);
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    // The fraction of a second, then the zone.
    let mut at = 19;
    if b.get(at) == Some(&b'.') {
        at += 1;
        while b.get(at).is_some_and(u8::is_ascii_digit) {
            at += 1;
        }
    }
    let offset = match b.get(at..)? {
        [b'Z' | b'z'] => 0,
        [sign @ (b'+' | b'-'), h1, h2, b':', m1, m2] => {
            let digits = [*h1, *h2, *m1, *m2];
            if !digits.iter().all(u8::is_ascii_digit) {
                return None;
            }
            let value = |d: &[u8]| i64::from(d[0] - b'0') * 10 + i64::from(d[1] - b'0');
            let minutes = value(&digits[0..2]) * 60 + value(&digits[2..4]);
            if *sign == b'+' {
                minutes * 60
            } else {
                -minutes * 60
            }
        }
        _ => return None,
    };
    // Howard Hinnant's days_from_civil.
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    u64::try_from(days * 86_400 + hour * 3_600 + minute * 60 + second - offset).ok()
}

/// Whether a login sorted at `sorted_at` may still be moved at `now`:
/// within 7 days after, and not a date from the future (a minute's
/// difference between clocks allowed).
pub fn within_window(sorted_at: &str, now: u64) -> bool {
    seconds_of(sorted_at).is_some_and(|at| at <= now + 60 && now.saturating_sub(at) <= WINDOW_SECS)
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// The organization whose own folder this item is in, in a work account.
/// The organization whose own folder this item is in, and in no other
/// folder: one another folder's people reach isn't the person's to take out.
fn own_folder_of<'a>(vault: &'a Vault, item_collections: &[String]) -> Option<(&'a str, &'a str)> {
    let [only] = item_collections else {
        return None;
    };
    vault
        .own_folders
        .iter()
        .find(|(_, folder)| *folder == only)
        .map(|(org, folder)| (org.as_str(), folder.as_str()))
}

/// Why this login can't move out of `here`, into the organization given in
/// `theirs` or its Personal; None when it can, with everything it has.
fn why_not(here: &Vault, item: &Item, theirs: &Vault, into: Option<&str>) -> Option<&'static str> {
    let grid = here.grid(item);
    if !(grid.see_passwords && grid.share && grid.delete) {
        return Some(NOT_ALLOWED);
    }
    if !item.attachments.is_empty() {
        return Some(HAS_FILES);
    }
    theirs
        .encrypt_moved(here, item, into)
        .is_err()
        .then_some(NOT_ALL_OPENS)
}

impl Accounts {
    /// The move "All accounts" offers for an item, now (`sort_fix_at`).
    pub fn sort_fix(&self, account: &str, item_id: &str) -> Option<SortFix> {
        self.sort_fix_at(account, item_id, now_secs())
    }

    /// The move "All accounts" offers for an item at `now`: only for a
    /// login an import sorted, within 7 days of that import, with the other
    /// kind of account signed in and unlocked here. Out of Work only from
    /// the person's own folder; into Work only where the work account has
    /// one. Never for an item in the trash. One that can't move whole, or
    /// that the organization doesn't let them take, says why instead
    /// (`why_not`).
    pub fn sort_fix_at(&self, account: &str, item_id: &str, now: u64) -> Option<SortFix> {
        let here = self.get(account)?.vault()?;
        let item = here.item(item_id)?;
        if item.kind != ItemKind::Login || item.deleted {
            return None;
        }
        if !within_window(here.sorted_at.get(item_id)?, now) {
            return None;
        }
        let summaries = self.summaries();
        let (other, theirs) = summaries.iter().filter(|s| s.id != account).find_map(|s| {
            let vault = self.get(&s.id)?.vault()?;
            (vault.work_account != here.work_account).then_some((s, vault))
        })?;
        let mut into = None;
        let organization = if here.work_account {
            // Out of Work: from the person's own folder only.
            let (org, _) = own_folder_of(here, &item.collection_ids)?;
            here.organizations.get(org)?.clone()
        } else {
            // Into Work: a Personal item, into their own folder there.
            if item.organization_id.is_some() {
                return None;
            }
            let (org, _) = theirs.own_folders.iter().next()?;
            into = Some(org.as_str());
            theirs.organizations.get(org)?.clone()
        };
        let to_work = !here.work_account;
        let named = item.name.as_str();
        let (menu, question, done) = if to_work {
            (
                "Move to Work".to_owned(),
                format!("Move {named} to Work? {organization}'s owners and admins will be able to see it. The one in Personal goes to your trash."),
                "Moved to Work.".to_owned(),
            )
        } else {
            (
                "Move to Personal".to_owned(),
                format!(
                    "Move {named} to your personal account? It goes to {organization}'s trash, where its owners and admins can restore it, and {organization}'s event log shows that one of your items moved to your personal account."
                ),
                "Moved to Personal.".to_owned(),
            )
        };
        Some(SortFix {
            to_work,
            other: other.id.clone(),
            menu,
            question,
            done,
            why_not: why_not(here, item, theirs, into),
        })
    }

    /// Moves a login an import sorted to the other account (`sort_fix`),
    /// with everything it has, keeping its import's date. The account it's
    /// in is the judge (the meta repo's DESIGN.md, "Fixing a sort"): its
    /// server says first whether it may go, at the revision this app has,
    /// and nothing is written anywhere when it says no. Then its copy is
    /// saved in the other account, then this account's server takes it out
    /// into its trash after checking everything again; only then is the copy
    /// marked with the import's date. If that's refused, the copy is deleted
    /// again; when there's no clear answer, the server is asked whether it
    /// went, and the copy is deleted only once the server says it didn't,
    /// else both stay. One that asks for the master password needs it first.
    /// Answers the new item's id, in the other account.
    pub fn move_sorted(&mut self, account: &str, item_id: &str) -> Result<String> {
        let fix = self.sort_fix(account, item_id).ok_or(Error::Refused(
            "it can only move in the 7 days after an import sorted it",
        ))?;
        if let Some(why) = fix.why_not {
            return Err(Error::Server(why.into()));
        }
        let (body, folders, sorted_at, revision) = {
            let app = self.get(account).ok_or(Error::SignedOut)?;
            let here = app.vault().ok_or(Error::SignedOut)?;
            let item = here.item(item_id).ok_or(Error::Damaged("no such item"))?;
            if !app.may_use(item) {
                return Err(Error::MasterPasswordFirst);
            }
            let sorted_at = here
                .sorted_at
                .get(item_id)
                .cloned()
                .ok_or(Error::Damaged("no such item"))?;
            let revision = item
                .revision_date
                .clone()
                .ok_or(Error::Refused("sync first"))?;
            let theirs = self
                .get(&fix.other)
                .and_then(App::vault)
                .ok_or(Error::SignedOut)?;
            let place = match fix.to_work {
                true => Some(theirs.own_folders.iter().next().ok_or(Error::Refused(
                    "your folder in the organization isn't ready yet",
                ))?),
                false => None,
            };
            let body = theirs.encrypt_moved(here, item, place.map(|(org, _)| org.as_str()))?;
            let folders: Vec<String> = place
                .map(|(_, folder)| folder.clone())
                .into_iter()
                .collect();
            (body, folders, sorted_at, revision)
        };
        // Asked first: a no means nothing is written in the other account.
        match ask(self.app(account), item_id, &revision) {
            MoveAnswer::Movable => {}
            MoveAnswer::Moved => return Err(Error::Server(UNCLEAR.into())),
            MoveAnswer::Refused(why) | MoveAnswer::Unclear(why) => return Err(why),
        }
        let other = self.app(&fix.other).ok_or(Error::SignedOut)?;
        let saved = other.save_moved(body, &folders)?;
        let app = self.app(account).ok_or(Error::SignedOut)?;
        let taken = match app.connection() {
            Some((server, session)) => server.take_out(session, item_id, fix.to_work, &revision),
            None => MoveAnswer::Refused(Error::SignedOut),
        };
        let went = match taken {
            MoveAnswer::Moved | MoveAnswer::Movable => Ok(()),
            MoveAnswer::Refused(why) => Err((why, false)),
            // No clear answer: the server says whether it went.
            MoveAnswer::Unclear(why) => match ask(Some(&mut *app), item_id, &revision) {
                MoveAnswer::Moved => Ok(()),
                MoveAnswer::Movable | MoveAnswer::Refused(_) => Err((why, false)),
                MoveAnswer::Unclear(_) => Err((why, true)),
            },
        };
        let _ = app.sync();
        match went {
            Ok(()) => {
                let other = self.app(&fix.other).ok_or(Error::SignedOut)?;
                mark_sorted_for_move(other, &saved.id, &sorted_at);
                Ok(saved.id)
            }
            // Nobody can say: both stay.
            Err((_, true)) => Err(Error::Server(UNCLEAR.into())),
            // It didn't go: the copy goes again.
            Err((why, false)) => {
                if let Some(other) = self.app(&fix.other) {
                    let _ = delete_for_good(other, &saved.id);
                    let _ = other.sync();
                }
                Err(why)
            }
        }
    }
}

/// This account's server's answer to whether the login may move, at the
/// revision this app has (`Server::move_check`).
fn ask(app: Option<&mut App>, item_id: &str, revision: &str) -> MoveAnswer {
    match app.and_then(App::connection) {
        Some((server, session)) => server.move_check(session, item_id, revision),
        None => MoveAnswer::Refused(Error::SignedOut),
    }
}

/// Marks a moved login as sorted on its new account's server, with the
/// date of the import that sorted it. A server without the route leaves it
/// unmarked, and nothing more is offered for it; that's never an error,
/// since the move itself is done.
fn mark_sorted_for_move(app: &mut App, id: &str, sorted_at: &str) {
    if let Some((server, session)) = app.connection() {
        let _ = server.post_sorted_marks(session, &[id.to_owned()], sorted_at);
    }
    let _ = app.sync();
}

/// Deletes the copy a refused move made, for good (upstream's bulk delete):
/// never the login itself.
fn delete_for_good(app: &mut App, id: &str) -> Result<()> {
    let (server, session) = app.connection().ok_or(Error::SignedOut)?;
    server.delete_items(session, &[id.to_owned()])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_servers_times() {
        assert_eq!(seconds_of("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            seconds_of("2026-12-17T10:00:00.123456Z"),
            Some(1_797_501_600)
        );
        assert_eq!(seconds_of("2026-12-17T11:00:00+01:00"), Some(1_797_501_600));
        assert_eq!(seconds_of("2026-12-17T09:30:00-00:30"), Some(1_797_501_600));
        assert_eq!(seconds_of("2000-02-29T00:00:00.000Z"), Some(951_782_400));
        for bad in [
            "",
            "2026-12-17",
            "2026-12-17T10:00:00",
            "2026-13-01T00:00:00Z",
            "not a time at all!!",
        ] {
            assert_eq!(seconds_of(bad), None, "{bad}");
        }
    }

    #[test]
    fn moves_for_seven_days_after_the_import_and_never_from_the_future() {
        let at = "2026-12-17T10:00:00Z";
        let sorted = seconds_of(at).unwrap();
        assert!(within_window(at, sorted));
        assert!(within_window(at, sorted + WINDOW_SECS));
        assert!(!within_window(at, sorted + WINDOW_SECS + 1));
        assert!(within_window(at, sorted - 60));
        assert!(!within_window(at, sorted - 3_600));
        assert!(!within_window("yesterday", sorted));
    }
}
