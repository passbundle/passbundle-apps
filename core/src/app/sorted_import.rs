//! Importing into a work account sorts each login first (meta repo
//! DESIGN.md, "Work and personal", "Imports sort before saving";
//! import_sort.rs for the rules). Where an organization's "Remove individual
//! vault" binds the person, a login goes to their own folder in it (Work),
//! to their personal account when it's signed in and unlocked on this
//! device (Personal), or to one short review first. Each is compared with
//! the account it goes to, so one already there is left out there. What
//! goes to the personal account is encrypted with its keys and sent to its
//! own server only: nothing about it reaches the work account's server.
//!
//! The browser import here is two steps: `sort_browser_import` reads the
//! chosen profiles and sorts what they hold, keeping it in memory until the
//! review is answered (or none was needed), and `finish_browser_import`
//! saves each part where it goes, then marks what it sorted on each
//! account's own server (sorted.rs).

#[cfg(not(phone))]
use std::collections::HashSet;

use serde_json::Value;
#[cfg(not(phone))]
use zeroize::Zeroizing;

use super::App;
#[cfg(not(phone))]
use crate::error::{Error, Result};
use crate::import_sort::Place;

/// An import into a work account whose own folder isn't there yet: nothing
/// is read, and nothing is sent. The screens name the organization.
#[cfg(not(phone))]
pub(crate) const OWN_FOLDER_NOT_READY: Error = Error::Refused(
    "your folder in your organization isn't ready yet. It's made the next time an owner or admin has PassBundle open. Try again later",
);

#[cfg(not(phone))]
const NOTHING_SORTED: Error = Error::Refused("choose the profiles to import first");

#[cfg(not(phone))]
const DOESNT_SORT: Error =
    Error::Refused("this account's imports go to Personal, so there's nothing to sort");

/// What sorting an import into this account needs to know, for the screens:
/// the organization whose "Remove individual vault" binds the person, and
/// their own folder there, if it's been made.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sorting {
    pub organization_id: String,
    pub organization: String,
    pub own_folder: Option<String>,
}

/// A login the review asks about, as the screen shows it: its site, its
/// username, and where the review starts it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReviewRow {
    pub site: String,
    pub username: String,
    pub start: Place,
}

/// Logins saved by one account's part of an import.
#[cfg(not(phone))]
pub(crate) struct SavedLogins {
    /// New logins saved, of which `to_check` differ from one already there
    /// for the same site and username.
    pub added: usize,
    pub to_check: usize,
    pub already_there: usize,
    /// Personal's "Check these" folders used.
    pub check_folders: Vec<String>,
    pub synced: bool,
    /// Each new login's password and username, for the weak and reused
    /// counts, wiped when this goes.
    pub judged: Vec<(Zeroizing<String>, String)>,
}

/// A browser import read and sorted, waiting for the review's answers.
/// Its logins wipe themselves when it goes: saved, given up, or locked.
#[cfg(not(phone))]
pub(crate) struct PendingSort {
    sorting: Sorting,
    own_folder: String,
    profiles: Vec<(
        String,
        Option<passbundle_browsers::Profile>,
        crate::browser_import::Outcome,
    )>,
    work: Vec<(passbundle_browsers::Browser, passbundle_browsers::Login)>,
    personal: Vec<(passbundle_browsers::Browser, passbundle_browsers::Login)>,
    review: Vec<(
        passbundle_browsers::Browser,
        passbundle_browsers::Login,
        Place,
    )>,
    empty: usize,
    never_save: usize,
    unreadable: usize,
}

/// What a sorted browser import came to, for the last screen. Nothing
/// secret.
#[cfg(not(phone))]
#[derive(Debug)]
pub struct SortedImported {
    pub profiles: Vec<(
        String,
        Option<passbundle_browsers::Profile>,
        crate::browser_import::Outcome,
    )>,
    pub organization: String,
    /// New logins in the person's own folder, of which `differ` have a
    /// different password from a login already in Work for the same site
    /// and username.
    pub to_work: usize,
    pub differ: usize,
    /// New logins in the personal account, of which `to_check` went to its
    /// "Check these" folders.
    pub to_personal: usize,
    pub to_check: usize,
    pub check_folders: Vec<String>,
    /// The personal account they went to, by email.
    pub personal_email: Option<String>,
    /// Personal logins left out: no personal account was unlocked here.
    pub not_imported: usize,
    /// Left out by the person, on the review.
    pub skipped: usize,
    /// Already in the account each would have gone to, or twice among the
    /// profiles read.
    pub already_there: usize,
    pub weak: usize,
    pub reused: usize,
    pub empty: usize,
    pub never_save: usize,
    pub unreadable: usize,
    /// Whether the syncs after saving came through.
    pub synced: bool,
}

impl App {
    /// Whether an import into this account sorts first, from what it keeps:
    /// an organization's "Remove individual vault" binds the person (not its
    /// owners and admins, and not an MSP's staff, as the server has it),
    /// with their own folder there once it's made.
    pub fn import_sorting(&self) -> Option<Sorting> {
        let sync: Value = serde_json::from_str(&self.store.sync()?).ok()?;
        let organizations = sync.pointer("/profile/organizations")?.as_array()?;
        let (organization_id, organization) = sync["policies"]
            .as_array()?
            .iter()
            .filter(|p| p["type"].as_u64() == Some(5) && p["enabled"] == true)
            .find_map(|p| {
                let o = organizations
                    .iter()
                    .find(|o| o["id"] == p["organizationId"])?;
                let exempt =
                    matches!(o["type"].as_i64(), Some(0 | 1)) || o["keykeeperFromMsp"] == true;
                if exempt {
                    return None;
                }
                Some((
                    o["id"].as_str()?.to_owned(),
                    o["name"].as_str().unwrap_or_default().to_owned(),
                ))
            })?;
        let own_folder = self
            .vault
            .as_ref()
            .and_then(|v| v.own_folder(&organization_id))
            .map(str::to_owned);
        Some(Sorting {
            organization_id,
            organization,
            own_folder,
        })
    }

    /// Whether this account is a work account, from what it keeps here, so
    /// for a locked one too (import_sort.rs, `is_work_sync`).
    pub fn is_work_account_here(&self) -> bool {
        crate::import_sort::is_work_sync(self.store.sync().as_deref())
    }

    /// What this account tells the classifier as the personal account on
    /// this device: its email and its logins' usernames, while it's
    /// unlocked (work_or_personal.rs).
    pub fn import_personal_side(&self) -> Option<crate::work_or_personal::PersonalSide> {
        self.vault.as_ref().map(|v| v.personal_side())
    }

    /// Unlocked, with a session: an import can save here.
    #[cfg(not(phone))]
    fn can_save(&self) -> bool {
        self.vault.is_some() && self.server.is_some() && self.session.is_some()
    }

    /// Marks the items an import sent, found by their encrypted names in
    /// the sync kept since, as sorted, on this account's own server
    /// (sorted.rs). A server without it leaves them as they are.
    #[cfg(not(phone))]
    fn mark_sorted(&mut self, names: &HashSet<String>) {
        let ids = crate::sorted::ids_sent(self.store.sync().as_deref(), names);
        if ids.is_empty() {
            return;
        }
        if let (Some(server), Some(session)) = (&self.server, self.session.as_mut()) {
            crate::sorted::mark(server, session, &ids);
        }
    }

    /// Reads the browser profiles the person chose, and no others, and sorts
    /// what they hold for this work account (`import_sorting`): each login
    /// to Work, to Personal (with `personal`, what the personal account
    /// unlocked on this device knows), or to the review, which this
    /// answers. Nothing is sent. Nothing is read when the person's own folder
    /// isn't there yet, or the account is locked.
    #[cfg(not(phone))]
    pub fn sort_browser_import(
        &mut self,
        home: &passbundle_browsers::Home,
        keys: &dyn passbundle_browsers::Keys,
        chosen: &[String],
        primary_passwords: &std::collections::HashMap<String, Zeroizing<String>>,
        personal: Option<&crate::work_or_personal::PersonalSide>,
    ) -> Result<Vec<ReviewRow>> {
        use crate::import_sort::Sorted;
        self.pending_sort = None;
        if !self.can_save() {
            return Err(Error::SignedOut);
        }
        let sorting = self.import_sorting().ok_or(DOESNT_SORT)?;
        let own_folder = sorting.own_folder.clone().ok_or(OWN_FOLDER_NOT_READY)?;
        if self
            .vault
            .as_ref()
            .is_some_and(|v| v.restricted.refuses_new(crate::vault::ItemKind::Login))
        {
            return Err(super::REMOVED_KIND);
        }
        // What's there now, so "already there" is.
        self.sync()?;
        let vault = self.vault.as_ref().ok_or(Error::SignedOut)?;
        // A sync can take the folder away (deleted meanwhile).
        if vault.own_folder(&sorting.organization_id) != Some(own_folder.as_str()) {
            return Err(OWN_FOLDER_NOT_READY);
        }
        let work_side = vault.work_side();
        let gathered = crate::browser_import::gather(home, keys, chosen, primary_passwords);
        let mut pending = PendingSort {
            sorting,
            own_folder,
            profiles: gathered.profiles,
            work: Vec::new(),
            personal: Vec::new(),
            review: Vec::new(),
            empty: gathered.empty,
            never_save: gathered.never_save,
            unreadable: gathered.unreadable,
        };
        let mut rows = Vec::new();
        for (browser, login) in gathered.logins {
            let sorted = crate::import_sort::sort(
                Some(login.username.as_str()),
                &[login.url.as_str()],
                &work_side,
                personal,
            );
            match sorted {
                Sorted::Goes(Place::Work) => pending.work.push((browser, login)),
                Sorted::Goes(_) => pending.personal.push((browser, login)),
                Sorted::Review(start) => {
                    rows.push(ReviewRow {
                        site: crate::browser_import::site_name(&login.url),
                        username: login.username.clone(),
                        start,
                    });
                    pending.review.push((browser, login, start));
                }
            }
        }
        self.pending_sort = Some(pending);
        Ok(rows)
    }

    /// Saves the browser import sorted last (`sort_browser_import`), with
    /// the review's answers, one for each row in its order (None leaves a
    /// row where it started): Work to the person's own folder, encrypted
    /// with the organization's key; Personal to `personal`, the personal
    /// account on this device, when it's unlocked, encrypted with its keys
    /// and sent to its own server, else counted as not imported; Skip
    /// nowhere. Then each account syncs and marks what it was sent as
    /// sorted (sorted.rs). Work goes first: when the personal part fails,
    /// Work's are saved, and importing again leaves them out.
    #[cfg(not(phone))]
    pub fn finish_browser_import(
        &mut self,
        answers: &[Option<Place>],
        personal: Option<&mut App>,
    ) -> Result<SortedImported> {
        let pending = self.pending_sort.take().ok_or(NOTHING_SORTED)?;
        let personal = personal.filter(|p| p.can_save());
        let starts: Vec<Place> = pending.review.iter().map(|(_, _, start)| *start).collect();
        let places = crate::import_sort::answered(&starts, answers, personal.is_some());
        let mut work = pending.work;
        let mut to_personal = pending.personal;
        let mut skipped = 0;
        for ((browser, login, _), place) in pending.review.into_iter().zip(places) {
            match place {
                Place::Work => work.push((browser, login)),
                Place::Personal => to_personal.push((browser, login)),
                Place::Skip => skipped += 1,
            }
        }
        let saved_work =
            self.save_to_own_folder(&pending.sorting.organization_id, &pending.own_folder, work)?;
        let mut judged = saved_work.judged;
        let mut imported = SortedImported {
            profiles: pending.profiles,
            organization: pending.sorting.organization,
            to_work: saved_work.added,
            differ: saved_work.to_check,
            to_personal: 0,
            to_check: 0,
            check_folders: Vec::new(),
            personal_email: None,
            not_imported: 0,
            skipped,
            already_there: saved_work.already_there,
            weak: 0,
            reused: 0,
            empty: pending.empty,
            never_save: pending.never_save,
            unreadable: pending.unreadable,
            synced: saved_work.synced,
        };
        match personal {
            Some(personal) => {
                imported.personal_email = personal.vault.as_ref().map(|v| v.email.clone());
                if !to_personal.is_empty() {
                    let saved = personal.save_browser_logins(to_personal)?;
                    imported.to_personal = saved.added;
                    imported.to_check = saved.to_check;
                    imported.check_folders = saved.check_folders;
                    imported.already_there += saved.already_there;
                    imported.synced &= saved.synced;
                    judged.extend(saved.judged);
                }
            }
            None => imported.not_imported = to_personal.len(),
        }
        let pairs: Vec<(&str, &str)> = judged
            .iter()
            .map(|(password, username)| (password.as_str(), username.as_str()))
            .collect();
        (imported.weak, imported.reused) = crate::import_sort::weak_and_reused(&pairs);
        Ok(imported)
    }

    /// Gives up the browser import sorted last, wiping what it read.
    #[cfg(not(phone))]
    pub fn cancel_browser_import(&mut self) {
        self.pending_sort = None;
    }

    /// Saves these logins to the person's own folder in the organization,
    /// each compared with what the work account has (browser_import.rs,
    /// `plan`): one already there is left out, and one whose password
    /// differs goes there too, counted. Encrypted with the organization's
    /// key, at most `BATCH` to a request, then synced and marked sorted.
    #[cfg(not(phone))]
    fn save_to_own_folder(
        &mut self,
        organization_id: &str,
        own_folder: &str,
        logins: Vec<(passbundle_browsers::Browser, passbundle_browsers::Login)>,
    ) -> Result<SavedLogins> {
        use crate::browser_import::{self as import, BATCH};
        let vault = self.vault.as_ref().ok_or(Error::SignedOut)?;
        let mut plan = import::plan(vault, logins);
        let mut saved = SavedLogins {
            added: plan.new.len(),
            to_check: plan.to_check(),
            already_there: plan.already_there,
            check_folders: Vec::new(),
            synced: true,
            judged: judged_of(&plan),
        };
        if plan.new.is_empty() {
            return Ok(saved);
        }
        let name = vault
            .collections
            .get(own_folder)
            .ok_or(OWN_FOLDER_NOT_READY)?;
        let encrypted_name = vault.encrypt_collection_name(organization_id, name)?;
        for new in &mut plan.new {
            new.draft.organization_id = Some(organization_id.to_owned());
        }
        let ciphers = plan
            .new
            .iter()
            .map(|new| vault.encrypt_item(&new.draft, None))
            .collect::<Result<Vec<_>>>()?;
        let names: HashSet<String> = crate::sorted::names_of(&ciphers).collect();
        let (Some(server), Some(session)) = (&self.server, self.session.as_mut()) else {
            return Err(Error::SignedOut);
        };
        let mut sent = Ok(());
        for batch in ciphers.chunks(BATCH) {
            sent = server.import_organization_items(
                session,
                organization_id,
                batch,
                own_folder,
                &encrypted_name,
            );
            if sent.is_err() {
                break;
            }
        }
        saved.synced = self.sync().is_ok();
        sent?;
        self.mark_sorted(&names);
        Ok(saved)
    }

    /// Saves these logins to Personal, each compared with what's there
    /// (browser_import.rs, `plan`): the ones to compare go in their
    /// browser's "Check these" folder, made first if the vault doesn't have
    /// it. Encrypted here with this account's keys, at most `BATCH` to a
    /// request, then synced. The plain browser import and an import's
    /// personal part both save this way; the personal part's are then
    /// marked sorted, on this account's own server.
    #[cfg(not(phone))]
    pub(crate) fn save_browser_logins(
        &mut self,
        logins: Vec<(passbundle_browsers::Browser, passbundle_browsers::Login)>,
    ) -> Result<SavedLogins> {
        let (saved, names) = self.send_browser_logins(logins)?;
        self.mark_sorted(&names);
        Ok(saved)
    }

    /// `save_browser_logins`, without marking them: with the encrypted names
    /// of what it sent.
    #[cfg(not(phone))]
    pub(crate) fn send_browser_logins(
        &mut self,
        logins: Vec<(passbundle_browsers::Browser, passbundle_browsers::Login)>,
    ) -> Result<(SavedLogins, HashSet<String>)> {
        use crate::browser_import::{self as import, BATCH};
        let vault = self.vault.as_ref().ok_or(Error::SignedOut)?;
        let plan = import::plan(vault, logins);
        let check_browsers = plan.check_browsers();
        let check_folders: Vec<String> = check_browsers
            .iter()
            .map(|b| import::check_folder(*b))
            .collect();
        let mut kept: Vec<Option<String>> = check_folders
            .iter()
            .map(|name| {
                vault
                    .folders
                    .iter()
                    .find(|(_, n)| *n == name)
                    .map(|(id, _)| id.clone())
            })
            .collect();
        let folder_names: Vec<String> = check_folders
            .iter()
            .map(|n| vault.user_key().encrypt_str(n).to_string())
            .collect();
        let ciphers = plan
            .new
            .iter()
            .map(|new| vault.encrypt_item(&new.draft, None))
            .collect::<Result<Vec<_>>>()?;
        let names: HashSet<String> = crate::sorted::names_of(&ciphers).collect();
        let mut saved = SavedLogins {
            added: plan.new.len(),
            to_check: plan.to_check(),
            already_there: plan.already_there,
            check_folders,
            synced: true,
            judged: judged_of(&plan),
        };
        let (Some(server), Some(session)) = (&self.server, self.session.as_mut()) else {
            return Err(Error::SignedOut);
        };
        // The folders first, so every request puts its items in the same ones.
        for (id, name) in kept.iter_mut().zip(&folder_names) {
            if id.is_none() && !ciphers.is_empty() {
                *id = Some(server.create_folder(session, name)?);
            }
        }
        let folders: Vec<(Option<String>, String)> = kept.into_iter().zip(folder_names).collect();
        let mut sent = Ok(());
        for (n, batch) in ciphers.chunks(BATCH).enumerate() {
            let first = n * BATCH;
            let folder_of: Vec<(usize, usize)> = plan.new[first..first + batch.len()]
                .iter()
                .enumerate()
                .filter(|(_, new)| new.to_check)
                .filter_map(|(i, new)| {
                    check_browsers
                        .iter()
                        .position(|b| *b == new.browser)
                        .map(|folder| (i, folder))
                })
                .collect();
            sent = server.import_items(session, batch, &folders, &folder_of);
            if sent.is_err() {
                break;
            }
        }
        saved.synced = self.sync().is_ok();
        sent?;
        Ok((saved, names))
    }
}

/// Each new login's password and username, for the weak and reused counts.
#[cfg(not(phone))]
fn judged_of(plan: &crate::browser_import::Plan) -> Vec<(Zeroizing<String>, String)> {
    plan.new
        .iter()
        .filter_map(|new| {
            let password = new.draft.password.as_ref()?;
            Some((
                Zeroizing::new(password.as_str().to_owned()),
                new.draft.username.clone().unwrap_or_default(),
            ))
        })
        .collect()
}
