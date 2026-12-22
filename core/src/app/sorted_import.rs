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

use super::{App, Destination};
use crate::error::{Error, Result};
use crate::import_sort::{Place, Sorted};

/// An import into a work account whose own folder isn't there yet: nothing
/// is read, and nothing is sent. The screens name the organization.
pub(crate) const OWN_FOLDER_NOT_READY: Error = Error::Refused(
    "your folder in your organization isn't ready yet. It's made the next time an owner or admin has PassBundle open. Try again later",
);

#[cfg(not(phone))]
const NOTHING_SORTED: Error = Error::Refused("choose the profiles to import first");

const FILE_NOT_SORTED: Error = Error::Refused("choose a file to import first");

/// A file import that was sent in part already keeps going where it was
/// going: what arrived is kept by its place in the file.
const SENT_ALREADY: Error = Error::Refused(
    "part of this file was imported already. Import it again into the same place, or choose the file again",
);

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

/// A file import into a work account, sorted (app/transfer.rs reads it).
pub(crate) struct FileSort {
    organization: String,
    own_folder: String,
    /// Before the review's answers: what the classifier said about each
    /// item, by its place. None once the file is split.
    sorted: Option<Vec<Sorted>>,
    /// After: the personal account's part, until it's saved, and which
    /// account it's for (its server and email): only that one takes it.
    personal: Option<crate::import::Parsed>,
    personal_account: Option<(String, String)>,
    to_work: usize,
    not_imported: usize,
    skipped: usize,
    weak: usize,
    reused: usize,
}

/// What a sorted file import came to, for the last screen. Nothing secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SortedFileImport {
    pub organization: String,
    /// Items that went to the person's own folder.
    pub to_work: usize,
    /// Items that went to the personal account on this device, by email.
    pub to_personal: usize,
    pub personal_email: Option<String>,
    /// Personal items left out: no personal account was unlocked here.
    pub not_imported: usize,
    /// Left out by the person, on the review.
    pub skipped: usize,
    pub weak: usize,
    pub reused: usize,
    pub synced: bool,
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

    /// This account's server and email, while it's unlocked with a session:
    /// which account an import's personal part is for.
    fn account_here(&self) -> Option<(String, String)> {
        if !self.can_save_import() {
            return None;
        }
        let settings = self.settings.as_ref()?;
        Some((settings.server.clone(), settings.email.to_lowercase()))
    }

    /// Unlocked, with a session: an import can save here.
    fn can_save_import(&self) -> bool {
        self.vault.is_some() && self.server.is_some() && self.session.is_some()
    }

    /// Marks these items as sorted, on this account's own server
    /// (sorted.rs). A server without it leaves them as they are.
    fn mark_imported(&mut self, ids: &[String]) {
        if ids.is_empty() {
            return;
        }
        if let (Some(server), Some(session)) = (&self.server, self.session.as_mut()) {
            crate::sorted::mark(server, session, ids);
        }
    }

    /// Marks the items an import sent, found by their encrypted names in
    /// the sync kept since, as sorted.
    #[cfg(not(phone))]
    fn mark_imported_names(&mut self, names: &HashSet<String>) {
        let ids = crate::sorted::ids_sent(self.store.sync().as_deref(), names);
        self.mark_imported(&ids);
    }

    /// Sorts the file read last (`read_import`) for this work account: each
    /// item to Work, to Personal (with `personal`, what the personal account
    /// unlocked on this device knows), or to the review, which this
    /// answers, as the browser import sorts (a card or a note, with no
    /// username or website, is asked about). Nothing is sent. Refused when
    /// the person's own folder isn't made yet.
    pub fn sort_pending_import(
        &mut self,
        personal: Option<&crate::work_or_personal::PersonalSide>,
    ) -> Result<Vec<ReviewRow>> {
        // Sorted and answered already, and saved in part: what's left waits
        // to be saved, the personal account's part too, which sorting again
        // would lose. There's nothing more to ask.
        if self
            .pending_file_sort
            .as_ref()
            .is_some_and(|sort| sort.sorted.is_none())
        {
            return Ok(Vec::new());
        }
        self.pending_file_sort = None;
        let pending = self.pending_import.as_ref().ok_or(FILE_NOT_SORTED)?;
        if pending.sending.requests > 0 {
            return Err(SENT_ALREADY);
        }
        let sorting = self.import_sorting().ok_or(DOESNT_SORT)?;
        let own_folder = sorting.own_folder.clone().ok_or(OWN_FOLDER_NOT_READY)?;
        let vault = self.vault.as_ref().ok_or(Error::SignedOut)?;
        let work_side = vault.work_side();
        let mut rows = Vec::new();
        let sorted: Vec<Sorted> = pending
            .items
            .iter()
            .map(|item| {
                let uris: Vec<&str> = item.uris.iter().map(|(u, _)| u.as_str()).collect();
                let sorted =
                    crate::import_sort::sort(item.username.as_deref(), &uris, &work_side, personal);
                if let Sorted::Review(start) = sorted {
                    rows.push(ReviewRow {
                        site: uris
                            .first()
                            .map(|u| crate::import_sort::site_of(u))
                            .unwrap_or_else(|| item.name.clone()),
                        username: item.username.clone().unwrap_or_default(),
                        start,
                    });
                }
                sorted
            })
            .collect();
        self.pending_file_sort = Some(FileSort {
            organization: sorting.organization,
            own_folder,
            sorted: Some(sorted),
            personal: None,
            personal_account: None,
            to_work: 0,
            not_imported: 0,
            skipped: 0,
            weak: 0,
            reused: 0,
        });
        Ok(rows)
    }

    /// Saves the file sorted last (`sort_pending_import`), with the
    /// review's answers in its order (None leaves a row where it started):
    /// Work to the person's own folder, under the organization's key;
    /// Personal to `personal`, the personal account on this device, when
    /// it's unlocked, into its Personal with the file's folders, else
    /// counted, not imported; Skip nowhere. Each part is saved as any import
    /// is, never twice (import/sending.rs), then marked sorted on its own
    /// account's server. When a part fails, what's left of it waits here:
    /// saving again goes on from there, without sorting again.
    pub fn save_sorted_import(
        &mut self,
        answers: &[Option<Place>],
        personal: Option<&mut App>,
    ) -> Result<SortedFileImport> {
        let mut personal = personal.filter(|p| p.can_save_import());
        let mut sort = self.pending_file_sort.take().ok_or(FILE_NOT_SORTED)?;
        if let Some(sorted) = sort.sorted.take() {
            let pending = self.pending_import.as_mut().ok_or(FILE_NOT_SORTED)?;
            let starts: Vec<Place> = sorted
                .iter()
                .filter_map(|s| match s {
                    Sorted::Review(start) => Some(*start),
                    Sorted::Goes(_) => None,
                })
                .collect();
            let mut answered =
                crate::import_sort::answered(&starts, answers, personal.is_some()).into_iter();
            let places: Vec<Place> = sorted
                .iter()
                .map(|s| match s {
                    Sorted::Goes(place) => *place,
                    Sorted::Review(_) => answered.next().unwrap_or(Place::Skip),
                })
                .collect();
            let here = personal.is_some();
            let judged: Vec<(&str, &str)> = pending
                .items
                .iter()
                .zip(&places)
                .filter(|(item, place)| {
                    item.kind == 1
                        && (**place == Place::Work || (**place == Place::Personal && here))
                })
                .filter_map(|(item, _)| {
                    Some((
                        item.password.as_deref()?.as_str(),
                        item.username.as_deref().unwrap_or(""),
                    ))
                })
                .collect();
            (sort.weak, sort.reused) = crate::import_sort::weak_and_reused(&judged);
            let to_personal: Vec<usize> = (0..places.len())
                .filter(|at| places[*at] == Place::Personal)
                .collect();
            let part = pending.take_items(&to_personal);
            // What's left is Work and Skip, in order.
            let rest: Vec<Place> = places
                .into_iter()
                .filter(|p| *p != Place::Personal)
                .collect();
            let to_skip: Vec<usize> = (0..rest.len())
                .filter(|at| rest[*at] == Place::Skip)
                .collect();
            sort.skipped = pending.take_items(&to_skip).items.len();
            sort.to_work = pending.items.len();
            if here {
                sort.personal = Some(part);
                sort.personal_account = personal.as_ref().and_then(|p| p.account_here());
            } else {
                sort.not_imported = part.items.len();
            }
        }
        // The work part first, into the person's own folder.
        let work_left = self
            .pending_import
            .as_ref()
            .is_some_and(|p| p.saved < p.items.len());
        let mut synced = true;
        if work_left {
            let before = crate::sorted::ids(self.store.sync().as_deref());
            let own_folder = sort.own_folder.clone();
            match self.save_import(&Destination::SharedFolder(own_folder.clone())) {
                Ok(saved) => synced &= saved.synced,
                Err(why) => {
                    self.pending_file_sort = Some(sort);
                    return Err(why);
                }
            }
            let new = crate::sorted::ids_new(self.store.sync().as_deref(), &before, |c| {
                c["collectionIds"]
                    .as_array()
                    .is_some_and(|ids| ids.iter().any(|id| *id == own_folder.as_str()))
            });
            self.mark_imported(&new);
        } else {
            self.pending_import = None;
        }
        // Then the personal part, in the personal account's own Personal.
        let mut to_personal = 0;
        let personal_email = personal
            .as_ref()
            .and_then(|p| p.vault.as_ref().map(|v| v.email.clone()));
        if let Some(part) = sort.personal.take() {
            // Only the account it was split for, unlocked: else what's left
            // waits for it, so nothing is lost or sent twice.
            let theirs = personal
                .as_ref()
                .is_some_and(|p| p.account_here() == sort.personal_account);
            if !theirs {
                let email = sort
                    .personal_account
                    .as_ref()
                    .map(|(_, email)| email.clone())
                    .unwrap_or_default();
                sort.personal = Some(part);
                self.pending_file_sort = Some(sort);
                return Err(Error::Server(format!(
                    "Unlock {email} to bring the rest of your personal logins in, then choose Import again."
                )));
            }
            match personal.as_mut() {
                Some(p) => {
                    let before = crate::sorted::ids(p.store.sync().as_deref());
                    p.pending_import = Some(part);
                    match p.save_import(&Destination::Personal) {
                        Ok(saved) => {
                            to_personal = saved.added;
                            synced &= saved.synced;
                        }
                        Err(why) => {
                            // What's left waits here, to go on from.
                            sort.personal = p.pending_import.take();
                            self.pending_file_sort = Some(sort);
                            return Err(why);
                        }
                    }
                    let new = crate::sorted::ids_new(p.store.sync().as_deref(), &before, |c| {
                        c["organizationId"].is_null()
                    });
                    p.mark_imported(&new);
                }
                None => sort.not_imported += part.items.len(),
            }
        }
        Ok(SortedFileImport {
            organization: sort.organization,
            to_work: sort.to_work,
            to_personal,
            personal_email,
            not_imported: sort.not_imported,
            skipped: sort.skipped,
            weak: sort.weak,
            reused: sort.reused,
            synced,
        })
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
        if !self.can_save_import() {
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
        let mut personal = personal.filter(|p| p.can_save_import());
        let waiting = self.pending_sort.as_ref().ok_or(NOTHING_SORTED)?;
        let starts: Vec<Place> = waiting.review.iter().map(|(_, _, start)| *start).collect();
        let places = crate::import_sort::answered(&starts, answers, personal.is_some());
        // What the personal account has now, so "already there" is, before
        // anything is saved: if it can't say, nothing has changed and the
        // import still waits.
        let any_personal = !waiting.personal.is_empty() || places.contains(&Place::Personal);
        if let Some(personal) = personal.as_mut().filter(|_| any_personal) {
            personal.sync()?;
        }
        let pending = self.pending_sort.take().ok_or(NOTHING_SORTED)?;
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
        self.mark_imported_names(&names);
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
        self.mark_imported_names(&names);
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
