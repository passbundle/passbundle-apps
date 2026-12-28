//! Exporting and importing a file (meta repo DESIGN.md, "Export and import
//! in the apps"; export.rs and import.rs for the formats).
//!
//! - **Exporting takes the master password itself** (`confirm_export`),
//!   never a PIN or biometrics ("Unlock with a PIN": "exporting ... take the
//!   master password itself"), and it's good for one export, within
//!   `EXPORT_CONFIRMATION_LASTS`. An organization's "Remove individual vault
//!   export" policy refuses it, where a server offers that policy.
//! - **Importing reads first and saves later:** `read_import` reads and sorts
//!   the file and keeps what it found here, in memory, for the person to see;
//!   `save_import` encrypts it with the keys of where it goes and sends it,
//!   never twice (import/sending.rs).
//!   Where an organization keeps items out of Personal, Personal isn't
//!   offered, and a shared folder the person may add to is.

use std::collections::HashSet;
use std::time::{Duration, Instant};

use super::App;
use crate::error::{Error, Result};
use crate::export::{self, Format as ExportFormat};
use crate::import::{self, Format as ImportFormat, Parsed, Read};
use crate::kdf::Kdf;
use crate::vault::Sync;

/// How long the master password, given to export, lasts: time to pick
/// where the file goes.
pub const EXPORT_CONFIRMATION_LASTS: Duration = Duration::from_secs(10 * 60);

/// The largest file PassBundle imports.
pub const MAX_IMPORT_BYTES: u64 = 100 * 1024 * 1024;

/// At most this many items go to the server in one request.
const BATCH: usize = 250;

/// An export, written: how many items are in it, and how many of the
/// person's own aren't.
#[derive(Debug, PartialEq, Eq)]
pub struct Exported {
    pub items: usize,
    pub left_out: usize,
}

/// Where an import's items go.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Destination {
    /// The person's own items, with the file's folders.
    Personal,
    /// One of an organization's shared folders, by its id: every item goes
    /// in it, and the file's folders aren't kept.
    SharedFolder(String),
}

/// An import, saved: how many items (each once, however many tries it
/// took), and whether the sync after it came through (the vault shows them
/// either way, at the next sync if not now).
#[derive(Debug, PartialEq, Eq)]
pub struct ImportSaved {
    pub added: usize,
    pub synced: bool,
}

/// What reading a file to import came to.
#[derive(Debug, PartialEq, Eq)]
pub enum ImportRead {
    /// Read: what it holds waits here (`App::pending_import`).
    Read,
    /// A password-protected file: its password, please.
    NeedsPassword,
    /// That isn't the file's password.
    WrongPassword,
}

/// Importing into Personal, where an organization keeps items out of it.
const KEEPS_ITEMS_OUT: Error = Error::Refused(
    "your organization keeps items out of Personal, so PassBundle can't import there. Choose a shared folder you can add to, or ask an admin for one",
);

const FORBIDDEN: Error =
    Error::Refused("an organization you're in doesn't let you export your own items");
pub(crate) const CONFIRM_FIRST: Error =
    Error::Refused("type your master password first, then export");
/// The most items a refused import names (`App::import_refusal`).
const NAMED: usize = 10;

const NOTHING_READ: Error = Error::Refused("choose a file to import first");
const TOO_LARGE: Error = Error::Refused("that file is larger than PassBundle imports (100 MB)");
const UNREADABLE: Error = Error::Refused(
    "PassBundle couldn't read that file. Check that it's still there, then choose it again",
);
/// No sync can show what a request whose answer was lost saved: the items'
/// key changed since, so they're all encrypted again, or they're where the
/// person can't see them.
const CANT_TELL: Error = Error::Refused(
    "your account's keys, or your access to that shared folder, changed during this import, so PassBundle can't tell which items arrived. Check what's there, then choose the file again",
);
const NOT_THERE: Error = Error::Refused(
    "that shared folder isn't one you can add items to. Choose another, or sync to see what's there now",
);

impl App {
    /// The organization whose policy doesn't let this person export their
    /// own items, by name, from the kept sync; None when they may.
    pub fn export_forbidden_by(&self) -> Option<String> {
        import::forbids_export(self.store.sync().as_deref())
    }

    /// The master password, given to export: checked the way unlocking
    /// checks it, never a PIN's or biometrics' session standing in. Good for
    /// one export (`export_to`) within `EXPORT_CONFIRMATION_LASTS`.
    pub fn confirm_export(&mut self, password: &str) -> Result<()> {
        self.export_confirmed = None;
        if self.export_forbidden_by().is_some() {
            return Err(FORBIDDEN);
        }
        self.check_master_password(password)?;
        self.export_confirmed = Some(Instant::now());
        Ok(())
    }

    /// Makes the export and writes it at `path` (where the person chose to
    /// save it, or a phone's own folder that hands it on): the master
    /// password must have been given just now (`confirm_export`), and that
    /// confirmation is used up. A password-protected one is under
    /// `file_password`, with this account's own KDF settings.
    pub fn export_to(
        &mut self,
        format: ExportFormat,
        path: &std::path::Path,
        file_password: Option<&str>,
    ) -> Result<Exported> {
        let confirmed = self
            .export_confirmed
            .take()
            .is_some_and(|at| at.elapsed() < EXPORT_CONFIRMATION_LASTS);
        if !confirmed {
            return Err(CONFIRM_FIRST);
        }
        if self.export_forbidden_by().is_some() {
            return Err(FORBIDDEN);
        }
        let vault = self.vault.as_ref().ok_or(Error::SignedOut)?;
        let made = match format {
            ExportFormat::Json => export::json(vault)?,
            ExportFormat::Csv => export::csv(vault)?,
            ExportFormat::PasswordProtected => {
                let password = file_password
                    .filter(|p| !p.is_empty())
                    .ok_or(Error::Refused(
                        "a password-protected export needs a file password",
                    ))?;
                let settings = self.settings.as_ref().ok_or(Error::SignedOut)?;
                let kdf = Kdf::from_prelogin(&settings.prelogin())?;
                let plain = export::json(vault)?;
                export::Made {
                    text: export::protect(&plain.text, password, &kdf)?,
                    items: plain.items,
                    left_out: plain.left_out,
                }
            }
        };
        export::write(path, &made.text)?;
        // Upstream's apps tell the person's organizations they exported
        // their own items (app/activity.rs).
        self.note_exported();
        Ok(Exported {
            items: made.items,
            left_out: made.left_out,
        })
    }

    /// Reads a file to import, in the format the person chose, with the
    /// password a password-protected `.json` is under once they've given it
    /// (`Read::NeedsPassword` asks for it). What's in it waits here
    /// (`pending_import`) until it's saved or given up; nothing is sent.
    pub fn read_import(
        &mut self,
        format: ImportFormat,
        path: &std::path::Path,
        file_password: Option<&str>,
    ) -> Result<ImportRead> {
        self.pending_import = None;
        let vault = self.vault.as_ref().ok_or(Error::SignedOut)?;
        let size = std::fs::metadata(path).map_err(|_| UNREADABLE)?.len();
        if size > MAX_IMPORT_BYTES {
            return Err(TOO_LARGE);
        }
        // Read here, in memory: a .1pux is unpacked from these bytes too.
        let bytes = zeroize::Zeroizing::new(std::fs::read(path).map_err(|_| UNREADABLE)?);
        Ok(match import::read(format, &bytes, file_password, vault)? {
            Read::Parsed(parsed) => {
                self.pending_import = Some(parsed);
                ImportRead::Read
            }
            Read::NeedsPassword => ImportRead::NeedsPassword,
            Read::WrongPassword => ImportRead::WrongPassword,
        })
    }

    /// What the file read last holds, waiting to be saved.
    pub fn pending_import(&self) -> Option<&Parsed> {
        self.pending_import.as_ref()
    }

    /// Gives up the file read last, wiping what it held.
    pub fn cancel_import(&mut self) {
        self.pending_import = None;
    }

    /// The organization that keeps this person's items out of Personal, by
    /// name, from the kept sync.
    pub fn keeps_items_out(&self) -> Option<String> {
        import::keeps_items_out(self.store.sync().as_deref())
    }

    /// The shared folders an import may go to: those the person may add
    /// items to, whose organization's key they have, by name. Where an
    /// organization keeps items out of Personal, a new passkey's login goes
    /// in the first (`App::passkey_create`).
    pub fn import_shared_folders(&self) -> Vec<(String, String, String, String)> {
        let Some(vault) = self.vault.as_ref() else {
            return Vec::new();
        };
        let mut folders: Vec<(String, String, String, String)> = vault
            .collections
            .iter()
            .filter(|(id, _)| vault.collection_grids.get(*id).is_some_and(|g| g.create))
            .filter_map(|(id, name)| {
                let org = vault.collection_orgs.get(id)?;
                let org_name = vault.organizations.get(org)?;
                Some((id.clone(), name.clone(), org.clone(), org_name.clone()))
            })
            .collect();
        folders.sort_by(|a, b| {
            (a.3.to_lowercase(), a.1.to_lowercase()).cmp(&(b.3.to_lowercase(), b.1.to_lowercase()))
        });
        folders
    }

    /// Saves the file read last where the person chose, then syncs: each
    /// item encrypted on this device with the keys of where it goes, at most
    /// `BATCH` to a request. Personal gets the file's folders (one already
    /// there of the same name is used) and, for a browser's export, its
    /// "Check these" folder.
    ///
    /// When a request fails, or its answer is lost, the sync says which
    /// items arrived (import/sending.rs; `Parsed::saved` counts them), and
    /// saving again sends only the rest, wherever it goes this time. Saving
    /// again syncs first: the server may have finished a request given up
    /// on since. Until a sync comes through, nothing more is sent
    /// (`ImportUnsure`). If they all turn out to have arrived, it's saved.
    pub fn save_import(&mut self, to: &Destination) -> Result<ImportSaved> {
        let before = match &self.pending_import {
            Some(pending) => pending.sending.requests,
            None => return Err(NOTHING_READ),
        };
        if self.vault.is_none() {
            return Err(Error::SignedOut);
        }
        if before > 0 {
            if let Err(why) = self.sync() {
                return Err(unsure(why));
            }
            if self.all_arrived()? {
                return Ok(self.import_saved(true));
            }
        }
        let Err(why) = self.send_import(to) else {
            let synced = self.sync().is_ok();
            return Ok(self.import_saved(synced));
        };
        let pending = self.pending_import.as_ref();
        if pending.is_some_and(|p| p.sending.requests == before) {
            // Refused here, with nothing sent.
            return Err(why);
        }
        match self.sync() {
            Ok(()) if self.all_arrived()? => Ok(self.import_saved(true)),
            Ok(()) => Err(why),
            Err(Error::SignedOut) => Err(unsure(Error::SignedOut)),
            Err(_) => Err(unsure(why)),
        }
    }

    /// What the person reads when the server refused part of the import
    /// waiting here: the items it named, by their names in the file, how many
    /// are saved, and what to do; and whether it named any it could be about.
    /// None for any other error. The names are for the screen only, so no
    /// `Error` has them.
    pub fn import_refusal(&self, error: &Error) -> Option<(String, bool)> {
        let pending = self.pending_import.as_ref()?;
        let (batch, all) = (&pending.sending.batch, pending.items.len());
        let (first, last) = (batch.first()? + 1, batch.last()? + 1);
        let refused: Option<Vec<(usize, &str)>> = match error {
            Error::NotTaken(items) => items
                .iter()
                .map(|(at, why)| Some((*batch.get(*at)?, why.as_str())))
                .collect(),
            Error::Server(_) | Error::Status(400..=407 | 409..=499) => None,
            _ => return None,
        };
        let Some(refused) = refused else {
            let words = format!("{error} It didn't say which item, if it's about one. This part of the import was items {first} to {last} of {all}.");
            return Some((words, false));
        };
        let long = |why: &str| why.starts_with("The field Notes exceeds the maximum");
        let mut lines: Vec<String> = refused
            .iter()
            .take(NAMED)
            .map(|(at, why)| {
                let words: Vec<&str> = pending.items[*at].name.split_whitespace().collect();
                // Upstream's importers name one without a name "--".
                let name = match words[..] {
                    [] | ["--"] => format!("Item {} of the import, which has no name", at + 1),
                    _ => format!("\"{}\"", words.join(" ")),
                };
                match long(why) {
                    true => format!("{name}: its note is longer than your server takes."),
                    false => format!("{name}: your server said \"{why}\""),
                }
            })
            .collect();
        if refused.len() > NAMED {
            lines.push(format!("And {} more.", refused.len() - NAMED));
        }
        // What fits of each once encrypted, in thousands of characters: fewer
        // of an alphabet whose letters take two bytes or more.
        let fits = |(at, why): &(usize, &str)| {
            let limit: usize = why.split(' ').find_map(|w| w.parse().ok())?;
            let note = pending.items[*at].notes.as_ref()?;
            let bytes = limit.saturating_sub(100) / 4 * 3;
            Some(bytes * note.chars().count() / note.len().max(1) / 1000)
        };
        let most = refused.iter().filter_map(fits).min().unwrap_or(0);
        let fix = match refused.iter().all(|(_, why)| long(why)) && most > 0 {
            true if refused.len() > 1 => format!("Shorten each note to {most},000 characters"),
            true => format!("Shorten the note to {most},000 characters"),
            false => "Change that".to_owned(),
        };
        let (saved, twice) = match pending.saved {
            0 => ("None of the items are saved".to_owned(), ""),
            n => (format!("{n} of {all} items are saved, and the rest aren't"), " It brings in everything it has, so first delete the items that are saved, or take them out of the file. Otherwise you can have them twice. Trying this file again saves nothing twice, but stops here again."),
        };
        let words = format!("{saved}, because your server refused:\n{}\n{fix} in the app the file is from, or in the file, and import the new file.{twice}", lines.join("\n"));
        Some((words, true))
    }

    /// Every item of the import is saved: it's done, and forgotten.
    fn import_saved(&mut self, synced: bool) -> ImportSaved {
        let added = self.pending_import.take().map_or(0, |p| p.saved);
        ImportSaved { added, synced }
    }

    /// Marks the items (and folders) of the import waiting here that a sync,
    /// as the server sent it, shows arrived. Every sync does, so one that
    /// arrived and was deleted elsewhere before the next try isn't sent again.
    pub(super) fn look_for_imported(&mut self, sync: &Sync) {
        let (Some(vault), Some(pending)) = (&self.vault, self.pending_import.as_mut()) else {
            return;
        };
        if pending.sending.can_tell(vault) {
            pending.sending.look(sync);
            pending.saved = pending.sending.arrived();
        }
    }

    /// Whether every item of the import has arrived, after a sync. An
    /// import whose sync can't show what did is given up: sending any of it
    /// again could save an item twice.
    fn all_arrived(&mut self) -> Result<bool> {
        let pending = self.pending_import.as_ref().ok_or(NOTHING_READ)?;
        if pending.sending.unsure.is_some() {
            self.pending_import = None;
            return Err(CANT_TELL);
        }
        Ok(pending.saved == pending.items.len())
    }

    /// Sends what hasn't arrived of the import, up to the first request that
    /// fails, marking what each request the server took had, and counting
    /// the requests (`Sending::requests`).
    fn send_import(&mut self, to: &Destination) -> Result<()> {
        if *to == Destination::Personal && self.keeps_items_out().is_some() {
            return Err(KEEPS_ITEMS_OUT);
        }
        let (Some(pending), Some(vault), Some(server), Some(session)) = (
            self.pending_import.as_mut(),
            self.vault.as_ref(),
            self.server.as_ref(),
            self.session.as_mut(),
        ) else {
            return Err(Error::SignedOut);
        };
        pending.sending.batch.clear();
        match to {
            Destination::Personal => {
                let left = pending.sending.prepare(vault, &pending.items, None)?;
                // Each folder the items go in, as the file names them, then
                // the one to compare in.
                let mut names = pending.folders.clone();
                names.extend(pending.check_folder.clone());
                let mut folder_of_item: Vec<Option<usize>> =
                    pending.items.iter().map(|i| i.folder).collect();
                if pending.check_folder.is_some() {
                    for at in &pending.to_check {
                        folder_of_item[*at] = Some(names.len() - 1);
                    }
                }
                pending.sending.name_folders(vault, &names);
                // The ones left to fill are made first, so every request puts
                // its items in the same ones. The others go with the first
                // request, and only that one: the server makes a folder for
                // every request that names it without an id.
                let in_use: HashSet<usize> =
                    left.iter().filter_map(|i| folder_of_item[*i]).collect();
                let mut empty = Vec::new();
                for (at, name) in names.iter().enumerate() {
                    let used = in_use.contains(&at);
                    let folder = &mut pending.sending.folders[at];
                    // Made before, unless it was deleted since and is needed.
                    if let Some(id) = &folder.id {
                        if vault.folders.contains_key(id) || !used {
                            continue;
                        }
                    }
                    folder.id = vault
                        .folders
                        .iter()
                        .find(|(_, n)| *n == name)
                        .map(|(id, _)| id.clone());
                    if folder.id.is_some() {
                        continue;
                    }
                    if !used {
                        empty.push(at);
                        continue;
                    }
                    pending.sending.requests += 1;
                    folder.id = Some(server.create_folder(session, &folder.name)?);
                }
                for batch in left.chunks(BATCH) {
                    let ciphers = pending.sending.batch(None, batch)?;
                    // The folders these items go in.
                    let mut used: Vec<usize> =
                        batch.iter().filter_map(|i| folder_of_item[*i]).collect();
                    used.sort_unstable();
                    used.dedup();
                    let folders: Vec<(Option<String>, String)> = used
                        .iter()
                        .copied()
                        .chain(std::mem::take(&mut empty))
                        .map(|f| &pending.sending.folders[f])
                        .map(|f| (f.id.clone(), f.name.clone()))
                        .collect();
                    let folder_of: Vec<(usize, usize)> = batch
                        .iter()
                        .enumerate()
                        .filter_map(|(at, i)| {
                            let folder = used.binary_search(&folder_of_item[*i]?).ok()?;
                            Some((at, folder))
                        })
                        .collect();
                    pending.sending.requests += 1;
                    pending.sending.unsure = Some(to.clone());
                    pending.sending.batch = batch.to_vec();
                    server.import_items(session, &ciphers, &folders, &folder_of)?;
                    pending.took(batch);
                }
            }
            Destination::SharedFolder(id) => {
                let may = vault.collection_grids.get(id).is_some_and(|g| g.create);
                let (Some(org), Some(name), true) = (
                    vault.collection_orgs.get(id),
                    vault.collections.get(id),
                    may,
                ) else {
                    return Err(NOT_THERE);
                };
                let encrypted_name = vault.encrypt_collection_name(org, name)?;
                let left = pending.sending.prepare(vault, &pending.items, Some(org))?;
                for batch in left.chunks(BATCH) {
                    let ciphers = pending.sending.batch(Some(org), batch)?;
                    pending.sending.requests += 1;
                    pending.sending.unsure = Some(to.clone());
                    pending.sending.batch = batch.to_vec();
                    server.import_organization_items(
                        session,
                        org,
                        &ciphers,
                        id,
                        &encrypted_name,
                    )?;
                    pending.took(batch);
                }
            }
        }
        Ok(())
    }
}

fn unsure(why: Error) -> Error {
    Error::ImportUnsure { why: Box::new(why) }
}

impl Parsed {
    /// The server took the request with these items, and said so.
    fn took(&mut self, batch: &[usize]) {
        for at in batch {
            self.sending.mark_arrived(*at);
        }
        self.saved = self.sending.arrived();
        self.sending.unsure = None;
        self.sending.batch.clear();
    }
}
