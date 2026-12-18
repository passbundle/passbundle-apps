//! Where local vaults are kept: `local/` in the app's folder, beside
//! `accounts/` and never in it, with a folder for each vault (the meta
//! repo's DESIGN.md, "Where it lives" and "The order of the calls, on each
//! system"). Listing them, making one, opening one, choosing a previous copy
//! of one, and deleting one are here; saving is saving.rs.

use std::ffi::OsString;
use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use super::disk::{Folder, Kind};
use super::saving::{is_just, may_take_lock, second_name, write_new, Kept, Newer};
use super::{Body, Checked, FileError, Header, MasterPassword, Opened, Unlocked};
use crate::crypto::SymmetricKey;

/// The names in a vault's folder that are the core's.
pub(super) const VAULT: &str = "vault";
/// A save being written.
pub(super) const PARTIAL: &str = "vault.partial";
/// The old file on its way to being `previous-1`.
pub(super) const KEEPING: &str = "previous.partial";
pub(super) const PREVIOUS: [&str; 3] = ["previous-1", "previous-2", "previous-3"];
pub(super) const LOCK: &str = "lock";
/// A damaged `vault`, kept when a previous copy is chosen: `damaged-1` and
/// on, never written over.
const DAMAGED: &str = "damaged-";
/// The vault a backup replaced, kept by "Replace" under a name that says
/// when (restore.rs, `replaced-2026-12-15-143005`; D45): never written over,
/// and removed only with the vault's folder.
pub(super) const REPLACED: &str = "replaced-";
const MOST_DAMAGED: u32 = 99;

/// The longest a save waits for another to let go of the lock.
const LOCK_WAIT: Duration = Duration::from_secs(10);

/// The most of a choice file that's read: they're a few hundred bytes.
const MOST_CHOICE: u64 = 1024 * 1024;

/// A vault's own choices, kept beside its file (the meta repo's DESIGN.md,
/// "Where it lives"; "A local vault in the core (piece 4)"), each as an
/// account keeps its own: the only names besides piece 3's that the core
/// writes in a vault's folder, and never one from a file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Choice {
    /// When to lock by itself (`autolock::Preferences`).
    Preferences,
    /// The generator's last choices (`generator::Options`).
    Generator,
    /// Which expiration reminders were shown (`expiration::ShownReminders`).
    Reminders,
    /// A phone's reminders waiting for while the app is closed
    /// (`expiration::Schedule`).
    Schedule,
    /// When the person last said "Not now" to the backup reminder
    /// (backups.rs).
    BackupReminder,
    /// The vault's PIN (piece 8, vault/unlock.rs): `crate::pin`'s file, the
    /// record sealed to the device, with its count of wrong tries.
    Pin,
    /// When "Checking it's remembered" next asks for the master password
    /// (piece 8, remembered.rs).
    Remembered,
    /// Its own website icon setting (vault/icons.rs).
    SiteIcons,
}

impl Choice {
    pub const ALL: [Choice; 8] = [
        Choice::Preferences,
        Choice::Generator,
        Choice::Reminders,
        Choice::Schedule,
        Choice::BackupReminder,
        Choice::Pin,
        Choice::Remembered,
        Choice::SiteIcons,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Choice::Preferences => "preferences.json",
            Choice::Generator => "generator.json",
            Choice::Reminders => "reminders.json",
            Choice::Schedule => "schedule.json",
            Choice::BackupReminder => "backup-reminder.json",
            Choice::Pin => "pin.json",
            Choice::Remembered => "remembered.json",
            Choice::SiteIcons => "site-icons.json",
        }
    }

    /// The new file a write makes before it's renamed into place.
    fn partial(self) -> String {
        format!("{}.partial", self.name())
    }
}

/// Why something wasn't saved, made, opened, chosen, or deleted. In every
/// case it isn't done, and each says what's on the disk.
#[derive(Debug)]
pub enum KeepError {
    /// Another PassBundle held the vault's lock for as long as a save
    /// waits. Nothing changed.
    Busy,
    /// Something else saved the vault since this process opened or saved
    /// it: what's on the disk, opened. Nothing was saved.
    Newer(Box<Newer>),
    /// The vault was saved under another master password since. Nothing was
    /// saved.
    NewPassword,
    /// What's on the disk is an older save of the vault, or one that went
    /// another way. Nothing changed.
    Older,
    /// There's no such vault, or no `vault` in its folder. Nothing changed.
    Missing,
    /// `vault` (or the copy asked for) isn't whole, or something other than
    /// PassBundle changed it: why. Nothing changed.
    OnDisk(FileError),
    /// A link, a junction, a folder, or something else where one of the
    /// core's files should be, or a folder that isn't the person's: never
    /// followed or deleted. Nothing changed.
    NotOurs,
    /// The vault can't be saved as it is (saved as many times as it can
    /// be, too large, or no memory). Nothing changed.
    Refused(FileError),
    /// A file couldn't be made, written, flushed, read, linked, copied,
    /// renamed, or deleted, and how. `vault` is as it was.
    Io(io::ErrorKind),
    /// What was read back isn't what was written. `vault` is as it was.
    ReadBack,
    /// The new `vault` is in place, but the disk didn't confirm it's kept,
    /// so a power cut could still bring back the one before. Not reported
    /// as saved; the vault in memory goes on from the new file.
    NotConfirmed,
    /// Canceling "Make a vault" found a vault in the folder. Nothing was
    /// deleted.
    IsAVault,
}

impl From<io::Error> for KeepError {
    fn from(error: io::Error) -> Self {
        if super::disk::is_not_ours(&error) {
            KeepError::NotOurs
        } else {
            KeepError::Io(error.kind())
        }
    }
}

/// A vault's folder, as this device names it: 32 lowercase hex digits from
/// this device's own random source, never from a file.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FolderId(String);

impl FolderId {
    fn new() -> FolderId {
        FolderId(uuid::Uuid::new_v4().simple().to_string())
    }

    /// None if it isn't one this device would make.
    pub fn parse(text: &str) -> Option<FolderId> {
        (text.len() == 32 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
            .then(|| FolderId(text.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for FolderId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// What's in `local/`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Found {
    /// A vault's folder: `vault` or a previous copy is in it. Whether it's
    /// whole is for opening to say.
    Vault(FolderId),
    /// A vault being made, never saved: neither is in it.
    BeingMade(FolderId),
    /// Anything else: a link, a file, another name, or a folder that can't
    /// be looked at. Left alone.
    Other(OsString),
}

/// One of the three previous copies.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PreviousCopy {
    One,
    Two,
    Three,
}

impl PreviousCopy {
    pub const ALL: [PreviousCopy; 3] = [PreviousCopy::One, PreviousCopy::Two, PreviousCopy::Three];

    pub fn name(self) -> &'static str {
        PREVIOUS[self as usize]
    }
}

/// A previous copy that's whole, offered in place of a `vault` that isn't.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Previous {
    pub copy: PreviousCopy,
    /// How many times it had been saved, by its header: until it's opened
    /// with the password, only the file's word.
    pub saved: u64,
    /// Its file's date.
    pub date: SystemTime,
}

/// A vault's `vault`, read up to where the password is needed.
pub enum Opening {
    Whole(Box<Whole>),
    /// `vault` isn't there (`why` is None) or isn't whole. The newest
    /// previous copy that's whole is a choice (`Local::use_previous`), never
    /// opened in its place.
    NotWhole {
        why: Option<FileError>,
        previous: Option<Previous>,
    },
}

impl fmt::Debug for Opening {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Opening::Whole(_) => f.write_str("Whole(..)"),
            Opening::NotWhole { why, previous } => f
                .debug_struct("NotWhole")
                .field("why", why)
                .field("previous", previous)
                .finish(),
        }
    }
}

/// What choosing the newest previous copy did (`Local::use_newest_previous`).
#[derive(Debug, PartialEq, Eq)]
pub enum PutBack {
    /// That copy is the vault now; a damaged `vault` was kept under the
    /// name given (None: there was no `vault`).
    Done {
        previous: Previous,
        damaged: Option<String>,
    },
    /// `vault` is whole: nothing changed.
    Whole,
    /// A newer PassBundle saved `vault` (its version isn't this one's),
    /// which isn't damage: nothing changed.
    NewerApp,
    /// `vault` isn't there (None) or isn't whole, and no previous copy is
    /// whole: nothing changed.
    NoneWhole(Option<FileError>),
}

/// A whole `vault`, before its password.
pub struct Whole {
    local: Local,
    id: FolderId,
    checked: Checked<File>,
}

impl Whole {
    /// What its header says, as far as the file's word goes.
    pub fn header(&self) -> &Header {
        self.checked.header()
    }

    /// Opens it with its master password, which can be tried again.
    pub fn open(&mut self, password: &MasterPassword) -> Result<(Kept, Body), FileError> {
        let opened = self.checked.open(password)?;
        Ok(self.kept(opened))
    }

    /// Opens it with its user key (a PIN's, or biometrics').
    pub fn open_with_key(&mut self, user_key: &SymmetricKey) -> Result<(Kept, Body), FileError> {
        let opened = self.checked.open_with_key(user_key)?;
        Ok(self.kept(opened))
    }

    fn kept(&self, opened: Opened) -> (Kept, Body) {
        let kept = Kept {
            local: self.local.clone(),
            id: self.id.clone(),
            vault: opened.vault,
            mac: self.checked.mac(),
            unconfirmed: None,
        };
        (kept, opened.body)
    }
}

/// `local/` in the app's folder.
#[derive(Clone, Debug)]
pub struct Local {
    app: PathBuf,
    pub(super) wait: Duration,
}

impl Local {
    /// The local vaults kept in the app's folder `app`.
    pub fn in_app_folder(app: &Path) -> Local {
        Local {
            app: app.to_owned(),
            wait: LOCK_WAIT,
        }
    }

    /// As this, waiting this long for a lock.
    #[cfg(test)]
    pub(super) fn waiting(&self, wait: Duration) -> Local {
        Local {
            app: self.app.clone(),
            wait,
        }
    }

    fn dir(&self) -> PathBuf {
        self.app.join("local")
    }

    /// The app's folder, where `local.json` is (backups.rs).
    pub(super) fn app(&self) -> &Path {
        &self.app
    }

    /// A vault's folder, opened: neither it nor `local/` may be a link, and
    /// both must be the person's. `private` closes either to others where
    /// it's open to them.
    pub(super) fn vault_folder(&self, id: &FolderId, private: bool) -> Result<Folder, KeepError> {
        let local = Folder::open(&self.dir()).map_err(missing)?;
        let folder = local.folder(id.as_str()).map_err(missing)?;
        if private {
            local.keep_private()?;
            folder.keep_private()?;
        }
        Ok(folder)
    }

    /// Every vault's folder, and everything else in `local/`, which is left
    /// as it is. Nothing changes. A `local/` that can't be read is an error;
    /// only one that isn't there yet means there are none.
    pub fn list(&self) -> Result<Vec<Found>, KeepError> {
        let local = match Folder::open(&self.dir()) {
            Ok(local) => local,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(error.into()),
        };
        let mut found: Vec<Found> = local
            .names()?
            .into_iter()
            .map(|name| {
                let Some(id) = name.to_str().and_then(FolderId::parse) else {
                    return Found::Other(name);
                };
                if !matches!(local.kind(&name), Ok(Kind::Folder)) {
                    return Found::Other(name);
                }
                match local
                    .folder(&name)
                    .and_then(|folder| holds_a_vault(&folder))
                {
                    Ok(true) => Found::Vault(id),
                    Ok(false) => Found::BeingMade(id),
                    Err(_) => Found::Other(name),
                }
            })
            .collect();
        found.sort_by_key(|found| match found {
            Found::Vault(id) | Found::BeingMade(id) => id.as_str().to_owned(),
            Found::Other(name) => name.to_string_lossy().into_owned(),
        });
        Ok(found)
    }

    /// Makes a vault: its folder, and its first save, of `body` under
    /// `vault`'s keys (`Unlocked::create`). Until the whole file is in
    /// place, the folder doesn't look like a vault. If it fails before
    /// then, what was made is deleted, as canceling would. `NotConfirmed`
    /// means the vault is in its folder, which `list` finds, but the disk
    /// didn't confirm it's kept.
    pub fn make(&self, vault: &Unlocked, body: &Body) -> Result<Kept, KeepError> {
        let saved = vault.save(body).map_err(KeepError::Refused)?;
        let id = self.make_first(|folder| write_new(folder, &saved, body))?;
        Ok(Kept {
            local: self.clone(),
            id,
            mac: saved.file.mac(),
            vault: saved.vault,
            unconfirmed: None,
        })
    }

    /// Making a vault's folder and putting its first file in place, steps 1
    /// to 6 of "Making a vault": `write` is steps 3 and 4, `PARTIAL` made
    /// new, written, flushed, and read back. A vault made, or a backup
    /// restored as a vault of its own (restore.rs). Gives its id.
    pub(super) fn make_first(
        &self,
        write: impl FnOnce(&Folder) -> Result<(), KeepError>,
    ) -> Result<FolderId, KeepError> {
        // 1. The app's folder, as the app makes it, if it isn't there yet.
        crate::store::private_dir(&self.app)?;
        let (local, made) = Folder::open_or_make(&self.dir())?;
        if made {
            Folder::flush_path(&self.app)?;
        }
        local.keep_private()?;
        // 2.
        let mut id = FolderId::new();
        let mut tries = 0;
        loop {
            match local.make_folder(id.as_str()) {
                Ok(()) => break,
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists && tries < 3 => {
                    tries += 1;
                    id = FolderId::new();
                }
                Err(error) => return Err(error.into()),
            }
        }
        let first = || -> Result<Folder, KeepError> {
            local.flush(None)?;
            let folder = local.folder(id.as_str())?;
            // 3 and 4.
            write(&folder)?;
            // 5.
            if folder.kind(VAULT)? != Kind::Missing {
                return Err(KeepError::NotOurs);
            }
            folder.rename(PARTIAL, VAULT)?;
            Ok(folder)
        };
        let folder = match first() {
            Ok(folder) => folder,
            Err(error) => {
                let _ = self.remove(&id, true);
                return Err(error);
            }
        };
        // 6.
        folder
            .flush(Some(VAULT))
            .map_err(|_| KeepError::NotConfirmed)?;
        Ok(id)
    }

    /// A vault's `vault`, read up to its password, or why it can't be and
    /// the newest previous copy that's whole. Nothing changes, and nothing
    /// waits for the lock: a save never changes a file in place, so this
    /// keeps reading the file it opened.
    pub fn open(&self, id: &FolderId) -> Result<Opening, KeepError> {
        let folder = self.vault_folder(id, false)?;
        let why = match folder.kind(VAULT)? {
            Kind::Missing => None,
            Kind::File => match Checked::read(folder.read(VAULT)?) {
                Ok(checked) => {
                    return Ok(Opening::Whole(Box::new(Whole {
                        local: self.clone(),
                        id: id.clone(),
                        checked,
                    })))
                }
                Err(why) => Some(why),
            },
            Kind::Folder | Kind::Other => return Err(KeepError::NotOurs),
        };
        Ok(Opening::NotWhole {
            why,
            previous: newest_whole(&folder),
        })
    }

    /// Makes a previous copy the vault, under the lock. A `vault` that's
    /// there is kept first, as `damaged-<n>` for the first `n` that's free,
    /// never written over: its name is given back. `vault` is never missing
    /// on the way.
    pub fn use_previous(
        &self,
        id: &FolderId,
        copy: PreviousCopy,
    ) -> Result<Option<String>, KeepError> {
        let folder = self.vault_folder(id, true)?;
        may_take_lock()?;
        let _lock = folder.lock(LOCK, self.wait)?.ok_or(KeepError::Busy)?;
        // 1.
        look_at_names(&folder, true)?;
        put_back(&folder, copy)
    }

    /// What opening offers for a `vault` that isn't whole, once the person
    /// chooses it: the newest previous copy that's whole made the vault, as
    /// `use_previous` makes one, the damaged `vault` kept. Under the lock,
    /// `vault` is read again and the newest whole copy found again, so a
    /// `vault` that's whole by then (another PassBundle restored a backup in
    /// its place), or one a newer PassBundle saved, is never put aside for
    /// an older copy, and a copy is never one older than the newest: either
    /// way nothing changes.
    pub fn use_newest_previous(&self, id: &FolderId) -> Result<PutBack, KeepError> {
        let folder = self.vault_folder(id, true)?;
        may_take_lock()?;
        let _lock = folder.lock(LOCK, self.wait)?.ok_or(KeepError::Busy)?;
        look_at_names(&folder, true)?;
        let why = match folder.kind(VAULT)? {
            Kind::Missing => None,
            _ => match Checked::read(folder.read(VAULT)?) {
                Ok(_) => return Ok(PutBack::Whole),
                // Not damage: an older copy would hide what it saved.
                Err(FileError::NewerApp) => return Ok(PutBack::NewerApp),
                Err(why) => Some(why),
            },
        };
        let Some(previous) = newest_whole(&folder) else {
            return Ok(PutBack::NoneWhole(why));
        };
        let damaged = put_back(&folder, previous.copy)?;
        Ok(PutBack::Done { previous, damaged })
    }

    /// One of a vault's choice files, as text: None if it isn't there, isn't
    /// a plain file (a link is never followed), is larger than one is, or
    /// can't be read. Nothing changes.
    pub fn read_choice(&self, id: &FolderId, choice: Choice) -> Option<String> {
        let folder = self.vault_folder(id, false).ok()?;
        let file = folder.read(choice.name()).ok()?;
        let mut text = String::new();
        file.take(MOST_CHOICE + 1)
            .read_to_string(&mut text)
            .ok()
            .filter(|read| (*read as u64) <= MOST_CHOICE)?;
        Some(text)
    }

    /// Whether one of a vault's choice files is there, as a plain file.
    pub fn has_choice(&self, id: &FolderId, choice: Choice) -> bool {
        self.vault_folder(id, false)
            .and_then(|folder| Ok(folder.kind(choice.name())?))
            .is_ok_and(|kind| kind == Kind::File)
    }

    /// Writes one of a vault's choice files, whole or not at all, under the
    /// vault's lock: in its folder, which must be there (writing one never
    /// makes it), as a new file (0600, never through a link) renamed into
    /// place. A link or anything but a plain file at its name, or at its
    /// partial file's, stops it with nothing changed. Not flushed: they're
    /// the vault's choices, not its items.
    pub fn write_choice(&self, id: &FolderId, choice: Choice, text: &str) -> Result<(), KeepError> {
        let folder = self.vault_folder(id, true)?;
        may_take_lock()?;
        let _lock = folder.lock(LOCK, self.wait)?.ok_or(KeepError::Busy)?;
        let (name, partial) = (choice.name(), choice.partial());
        for name in [name, partial.as_str()] {
            if !matches!(folder.kind(name)?, Kind::Missing | Kind::File) {
                return Err(KeepError::NotOurs);
            }
        }
        folder.remove(&partial)?;
        let written = (|| -> Result<(), KeepError> {
            let mut file = folder.create(&partial)?;
            file.write_all(text.as_bytes())?;
            drop(file);
            folder.rename(&partial, name)?;
            Ok(())
        })();
        if written.is_err() {
            let _ = folder.remove(&partial);
        }
        written
    }

    /// Deletes one of a vault's choice files, under the vault's lock: a
    /// plain file, or nothing if none is there. A link or anything but a
    /// plain file at its name stops it, and is left.
    pub fn remove_choice(&self, id: &FolderId, choice: Choice) -> Result<(), KeepError> {
        let folder = self.vault_folder(id, false)?;
        may_take_lock()?;
        let _lock = folder.lock(LOCK, self.wait)?.ok_or(KeepError::Busy)?;
        folder.remove(choice.name())?;
        Ok(())
    }

    /// Deletes a vault's folder and everything in it: "Delete this vault".
    /// Its callers come in piece 4.
    pub fn delete(&self, id: &FolderId) -> Result<(), KeepError> {
        self.remove(id, false)
    }

    /// Cancels "Make a vault": deletes a vault's folder that has no `vault`
    /// and no previous copy in it, and nothing else.
    pub fn cancel(&self, id: &FolderId) -> Result<(), KeepError> {
        self.remove(id, true)
    }

    /// The one function that deletes a vault's folder, and nothing outside
    /// it. Under the lock, everything in it is looked at first, and a link
    /// or anything but a plain file or folder stops it with nothing
    /// deleted. Then every file but `vault` and `lock`, folders from the
    /// inside out, `vault`, `lock` once it's let go, and the folder itself.
    fn remove(&self, id: &FolderId, unfinished: bool) -> Result<(), KeepError> {
        let local = Folder::open(&self.dir()).map_err(missing)?;
        let folder = local.folder(id.as_str()).map_err(missing)?;
        may_take_lock()?;
        let lock = folder.lock(LOCK, self.wait)?.ok_or(KeepError::Busy)?;
        if unfinished && holds_a_vault(&folder)? {
            return Err(KeepError::IsAVault);
        }
        let inside = walk(&folder)?;
        remove_all(&folder, inside, &[VAULT, LOCK])?;
        folder.remove(VAULT)?;
        drop(lock);
        folder.remove(LOCK)?;
        drop(folder);
        local.remove_folder(id.as_str())?;
        local.flush(None)?;
        Ok(())
    }
}

/// A folder that isn't there is a vault that isn't.
fn missing(error: io::Error) -> KeepError {
    if error.kind() == io::ErrorKind::NotFound {
        KeepError::Missing
    } else {
        error.into()
    }
}

/// Steps 1 (the chosen copy read again) to 5 of "Choosing a previous
/// copy", once the vault's lock is held and its names were looked at:
/// `copy` made the vault, a `vault` that's there kept as `damaged-<n>`
/// first, whose name is given back.
fn put_back(folder: &Folder, copy: PreviousCopy) -> Result<Option<String>, KeepError> {
    let chosen = copy.name();
    if folder.kind(chosen)? != Kind::File {
        return Err(KeepError::Missing);
    }
    Checked::read(folder.read(chosen)?).map_err(KeepError::OnDisk)?;
    folder.remove(PARTIAL)?;
    folder.remove(KEEPING)?;
    // 2 and 3.
    let damaged = if folder.kind(VAULT)? == Kind::File {
        Some(keep_damaged(folder)?)
    } else {
        None
    };
    // 4.
    let made = second_name(folder, chosen, PARTIAL).and_then(|()| {
        let mut partial = folder.read(PARTIAL)?;
        let mut source = Vec::new();
        folder.read(chosen)?.read_to_end(&mut source)?;
        if !is_just(&mut partial, &[&source])? {
            return Err(KeepError::ReadBack);
        }
        Ok(())
    });
    if let Err(error) = made {
        let _ = folder.remove(PARTIAL);
        return Err(error);
    }
    // 5.
    if let Err(error) = folder.rename(PARTIAL, VAULT) {
        let _ = folder.remove(PARTIAL);
        return Err(error.into());
    }
    folder
        .flush(Some(VAULT))
        .map_err(|_| KeepError::NotConfirmed)?;
    Ok(damaged)
}

/// Steps 2 and 3 of choosing a previous copy: a damaged `vault` kept as
/// `damaged-<n>`, for the first `n` that's free, by a second name or a copy,
/// never written over; then the folder flushed. Gives its name. Replacing a
/// vault whose `vault` isn't whole with a backup keeps it the same way
/// (restore.rs).
pub(super) fn keep_damaged(folder: &Folder) -> Result<String, KeepError> {
    let name = (1..=MOST_DAMAGED)
        .map(|n| format!("{DAMAGED}{n}"))
        .find(|name| matches!(folder.kind(name), Ok(Kind::Missing)))
        .ok_or(KeepError::Io(io::ErrorKind::AlreadyExists))?;
    if let Err(error) = second_name(folder, VAULT, &name) {
        // Part of a copy of its own is deleted; a name something else took
        // meanwhile is left.
        if !matches!(
            error,
            KeepError::Io(io::ErrorKind::AlreadyExists) | KeepError::NotOurs
        ) {
            let _ = folder.remove(&name);
        }
        return Err(error);
    }
    folder.flush(Some(&name))?;
    Ok(name)
}

/// Step 3 of a save: `vault` a plain file (or, where `vault_may_be_missing`,
/// not there), and each previous copy and partial file a plain file or not
/// there. Anything else stops it before anything changes.
pub(super) fn look_at_names(folder: &Folder, vault_may_be_missing: bool) -> Result<(), KeepError> {
    match folder.kind(VAULT)? {
        Kind::File => {}
        Kind::Missing if vault_may_be_missing => {}
        Kind::Missing => return Err(KeepError::Missing),
        Kind::Folder | Kind::Other => return Err(KeepError::NotOurs),
    }
    for name in PREVIOUS.iter().chain(&[PARTIAL, KEEPING]) {
        match folder.kind(name)? {
            Kind::Missing | Kind::File => {}
            Kind::Folder | Kind::Other => return Err(KeepError::NotOurs),
        }
    }
    Ok(())
}

/// Whether a vault's folder has `vault` or a previous copy in it, as
/// anything at all.
fn holds_a_vault(folder: &Folder) -> io::Result<bool> {
    for name in std::iter::once(&VAULT).chain(&PREVIOUS) {
        if folder.kind(name)? != Kind::Missing {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The previous copy that's whole and was saved the most times, by its
/// header (the lowest number, when two say the same), with its file's date.
pub(super) fn newest_whole(folder: &Folder) -> Option<Previous> {
    PreviousCopy::ALL
        .into_iter()
        .filter_map(|copy| {
            if folder.kind(copy.name()).ok()? != Kind::File {
                return None;
            }
            let file = folder.read(copy.name()).ok()?;
            let date = file.metadata().ok()?.modified().ok()?;
            let checked = Checked::read(file).ok()?;
            Some(Previous {
                copy,
                saved: checked.header().saved(),
                date,
            })
        })
        .max_by(|a, b| a.saved.cmp(&b.saved).then(b.copy.cmp(&a.copy)))
}

/// What's in a folder that's being deleted.
enum Entry {
    File(OsString),
    Folder(OsString, Folder, Vec<Entry>),
}

/// Everything in `folder`, and in the folders in it, looked at without
/// following anything: a link or anything but a plain file or folder is
/// `NotOurs`.
fn walk(folder: &Folder) -> Result<Vec<Entry>, KeepError> {
    let mut entries = Vec::new();
    for name in folder.names()? {
        match folder.kind(&name)? {
            Kind::Missing => {}
            Kind::File => entries.push(Entry::File(name)),
            Kind::Folder => {
                let inner = folder.folder(&name)?;
                let inside = walk(&inner)?;
                entries.push(Entry::Folder(name, inner, inside));
            }
            Kind::Other => return Err(KeepError::NotOurs),
        }
    }
    Ok(entries)
}

/// Deletes what `walk` found, but for the files named in `keep`.
fn remove_all(folder: &Folder, entries: Vec<Entry>, keep: &[&str]) -> Result<(), KeepError> {
    for entry in entries {
        match entry {
            Entry::File(name) => {
                if !keep.iter().any(|kept| name == *kept) {
                    folder.remove(&name)?;
                }
            }
            Entry::Folder(name, inner, inside) => {
                remove_all(&inner, inside, &[])?;
                drop(inner);
                folder.remove_folder(&name)?;
            }
        }
    }
    Ok(())
}
