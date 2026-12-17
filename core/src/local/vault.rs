//! A local vault, as the app uses one (the meta repo's DESIGN.md, "A local
//! vault in the core (piece 4)"): made, opened, locked, deleted, and given a
//! new master password, with its items and folders, and every change saved
//! by piece 3 and merged with what another PassBundle saved meanwhile.
//!
//! It has no server, session, or token, and none of an account's calls
//! (`App`'s), so nothing that needs one can be called on it. These don't
//! compile:
//!
//! ```compile_fail,E0599
//! fn f(vault: &mut passbundle_core::local::LocalVault) {
//!     vault.sign_out();
//! }
//! ```
//!
//! ```compile_fail,E0599
//! fn f(vault: &mut passbundle_core::local::LocalVault) {
//!     let _ = vault.sync();
//! }
//! ```
//!
//! ```compile_fail,E0609
//! fn f(vault: &passbundle_core::local::LocalVault) {
//!     let _: &passbundle_core::server::Server = &vault.server;
//! }
//! ```
//!
//! ```compile_fail,E0609
//! fn f(vault: &passbundle_core::local::LocalVault) {
//!     let _: &passbundle_core::server::Session = &vault.session;
//! }
//! ```
//!
//! ```compile_fail,E0308
//! fn f(vault: &mut passbundle_core::local::LocalVault) {
//!     let _: &mut passbundle_core::app::App = vault;
//! }
//! ```
//!
//! What it does have compiles, so the ones above fail for what they name:
//!
//! ```
//! fn f(vault: &mut passbundle_core::local::LocalVault) {
//!     vault.lock();
//!     let _ = vault.is_unlocked();
//!     let _ = vault.vault();
//! }
//! ```

use std::fmt;
use std::time::{Instant, SystemTime};

use zeroize::Zeroizing;

use super::edit::{folder_of, Change, List, Refused, Step};
use super::{
    items, json, BackupError, Body, CantSet, Choice, FileError, FolderId, KeepError, Kept, Local,
    MasterPassword, NewMasterPassword, Opening, Previous, PreviousCopy, PutBack, RestoreError,
    Unlocked,
};
use crate::autolock::{AutoLock, Preferences};
use crate::crypto::SymmetricKey;
use crate::managed::{self, LocalVaults};
use crate::vault::{now_iso8601, Item, ItemDraft, ItemKind, Vault};

mod backups;
mod choices;
mod export;
mod icons;
mod marks;
mod unlock;
mod values;

pub use backups::{BackedUp, Here};
pub use icons::IconSetting;
pub use unlock::{A_PIN, SERVER};

/// How many times a change is made again on another process's save before
/// it gives up: each try takes the lock again.
const TRIES: usize = 5;

/// A local vault, locked or unlocked. Locked, it's only where it is.
pub struct LocalVault {
    local: Local,
    id: FolderId,
    open: Option<Open>,
    /// Wrong master passwords since it last opened, in memory.
    wrong_tries: u32,
    /// Counts each time the master password is given for an item that asks
    /// for it again, or forgotten (locking), as `App::grant` does: an editor
    /// opened under one grant can't save under another.
    grant: u64,
    /// When to lock by itself (`Choice::Preferences`), and when it was last
    /// used (choices.rs).
    preferences: Preferences,
    autolock: AutoLock,
    /// What the person selected in a secret field they showed, for a phone's
    /// own copying to take, as `App::keep_typed` keeps it: locked too, since
    /// the master password's field is on the lock screen; wiped as it's
    /// taken, and when the vault locks (values.rs).
    typed: Option<Zeroizing<String>>,
    /// The save count of a backup written for a phone's picker to copy,
    /// until the app says the picker kept it (backups.rs). Not a secret,
    /// so locking keeps it.
    to_hand_on: Option<u64>,
    /// A PIN opened it, until it locks or opens another way (unlock.rs):
    /// biometrics can't be turned on then.
    opened_with_pin: bool,
    /// The SHA-256 of a biometric key the vault's header didn't take, in
    /// this run, until the vault next opens: only to tell, once the master
    /// password opens it, whether that key was an old one. Wiped when it's
    /// let go of, and never on the disk.
    failed_key: Option<Zeroizing<[u8; 32]>>,
    /// The biometric key is out of date (another user key than the master
    /// password opened, or a new master password), for `Accounts` to
    /// remove where it's kept (`take_stale_biometric`).
    stale_biometric: bool,
    /// How many times it has opened in this run: what sites answered is
    /// kept only for the opening it was asked for (icons.rs).
    openings: u64,
}

/// What's in memory while it's unlocked, all of it dropped (and wiped) when
/// it locks.
struct Open {
    /// Its keys, and the MAC of the file this process last opened or saved.
    kept: Kept,
    /// The body as of then: what each change is made from.
    body: Body,
    /// Its items and folders, opened.
    vault: Vault,
    /// The item the master password, asked for again, was given for.
    reprompted: Option<String>,
    /// Previous copies that open with an old master password and couldn't
    /// be deleted.
    old_copies: Vec<PreviousCopy>,
    /// The generator's last value, which its Copy copies, and its history:
    /// what it made that the person copied or used, newest first, with when
    /// (values.rs). In memory only.
    generated: Option<Zeroizing<String>>,
    generator_history: Vec<(Zeroizing<String>, u64)>,
    /// When the master password was given to export (export.rs): one
    /// export, within `EXPORT_CONFIRMATION_LASTS`.
    export_confirmed: Option<Instant>,
    /// Its website icons, as its body keeps them, opened once it's asked
    /// for one, and forgotten when the body changes (icons.rs).
    icons: Option<crate::site_icons::Cache>,
}

/// Why something wasn't done to a local vault. Whatever it is, nothing was
/// saved unless it says so.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LocalError {
    /// It's locked.
    Locked,
    /// That isn't its master password, and how many wrong ones in a row.
    /// `unknown_character`: what was typed has a character this app's
    /// Unicode doesn't know, so a newer PassBundle may open it.
    WrongPassword {
        unknown_character: bool,
        tries: u32,
    },
    /// A new master password that can't be set, and the first reason.
    CantSet(CantSet),
    /// Its `vault` isn't there (`why` is None) or isn't whole: the newest
    /// whole previous copy, if any, is a choice (`LocalVault::use_previous`).
    NotWhole {
        why: Option<FileError>,
        previous: Option<Previous>,
    },
    /// Another PassBundle changed this item (or folder) since this one last
    /// opened or saved the vault. Nothing was saved, and the vault shows
    /// what's on the disk now.
    Changed {
        id: String,
        folder: bool,
    },
    /// Another PassBundle saved the vault under a new master password.
    /// Nothing was saved, and it's locked: open it with the new one.
    NewPassword,
    /// Another PassBundle is saving the vault, or kept saving it.
    Busy,
    /// The change is in the vault's file, but the disk didn't confirm it's
    /// kept, so a power cut could bring back the one before. The vault in
    /// memory has it. `new_password`: it was a new master password, which
    /// is the one in use now.
    NotConfirmed {
        new_password: bool,
    },
    /// What's on the disk is an older save than the one open here, or one
    /// that went another way. Nothing changed.
    Older,
    /// The vault isn't on this device anymore.
    Missing,
    /// The vault's file on the disk isn't whole, or something other than
    /// PassBundle changed it. Nothing changed.
    OnDisk(FileError),
    /// Something other than PassBundle's own files is in the vault's
    /// folder where one of them should be. Nothing changed.
    NotOurs,
    /// The disk couldn't be written (`full`: it's out of space).
    Disk {
        full: bool,
    },
    /// What was saved didn't read back the same. The vault is as it was.
    ReadBack,
    /// The file refuses it: too large, saved as many times as it can be,
    /// settings it doesn't take, or not enough memory.
    File(FileError),
    NoSuchItem,
    NoSuchFolder,
    /// The item asks for the master password first.
    MasterPasswordFirst,
    /// SSH keys and upstream's newer kinds: the app can't edit them yet.
    CantEditKind,
    /// A kind of item a newer PassBundle made: it can be trashed, restored,
    /// and deleted for good, and nothing else.
    NewerKind,
    /// The item is in the trash: restore it first.
    InTrash,
    /// A local vault has no organizations.
    NoOrganizations,
    /// A folder needs a name.
    FolderName,
    /// What the core's item code says (a reserved field's name, say).
    Core(crate::Error),
    /// Five accounts and local vaults are here already.
    TooMany,
    /// A backup wasn't saved, and why. Nothing of it was left behind.
    Backup(BackupError),
    /// A backup wasn't restored, and why. Nothing here changed.
    Restore(RestoreError),
    /// Vaults that are only on this device aren't allowed here now
    /// (managed.rs), and why: nothing was made, restored, or changed.
    /// `existing`: it was a vault here, which still opens, backs up,
    /// exports, and deletes.
    Off {
        why: LocalVaults,
        existing: bool,
    },
    /// A new master password typed a second time isn't the same, in NFC.
    NotTheSame,
    /// A vault's name is longer than an account's may be, or has a
    /// character that can't be in one (accounts.rs, `named`).
    Name,
    /// `local.json` is there but isn't the form this reads, so its names,
    /// colors, and order weren't changed (listed.rs): it's never written
    /// over.
    ListNotRead,
    /// Deleting a vault without its master password needs its name and the
    /// word "delete" typed, and they weren't.
    DeleteNotConfirmed,
    /// A PIN's or a biometric key (`with`: "a PIN", "Windows Hello", ...)
    /// that the vault's header doesn't take, or a PIN made for another
    /// `key` or vault id than the file says: the master password tells an
    /// old key from a changed file (unlock.rs). Nothing was counted or
    /// removed.
    UseMasterPassword {
        with: &'static str,
    },
    /// An earlier copy was asked for, but its `vault` is whole now: nothing
    /// changed.
    NotDamaged,
}

/// Whether this device allows vaults that are only on it to be made,
/// restored, or changed now (DESIGN.md in the meta repo, "The managed
/// setting (piece 6)"), read again each time. Each call that does any of
/// those asks first, before anything else, and `commit` asks again for
/// every change it saves. `existing`: for a vault that's here.
pub(crate) fn may_change(existing: bool) -> Result<(), LocalError> {
    match managed::local_vaults() {
        LocalVaults::Allowed => Ok(()),
        why => Err(LocalError::Off { why, existing }),
    }
}

impl From<KeepError> for LocalError {
    fn from(error: KeepError) -> Self {
        match error {
            KeepError::Busy => LocalError::Busy,
            // Made again on it by `commit`; anywhere else, nothing was saved.
            KeepError::Newer(_) => LocalError::Busy,
            KeepError::NewPassword => LocalError::NewPassword,
            KeepError::Older => LocalError::Older,
            KeepError::Missing => LocalError::Missing,
            KeepError::OnDisk(why) => LocalError::OnDisk(why),
            KeepError::NotOurs | KeepError::IsAVault => LocalError::NotOurs,
            KeepError::Refused(why) => LocalError::File(why),
            KeepError::Io(kind) => LocalError::Disk {
                full: kind == std::io::ErrorKind::StorageFull,
            },
            KeepError::ReadBack => LocalError::ReadBack,
            KeepError::NotConfirmed => LocalError::NotConfirmed {
                new_password: false,
            },
        }
    }
}

impl From<FileError> for LocalError {
    fn from(error: FileError) -> Self {
        match error {
            FileError::Io(kind) => LocalError::Disk {
                full: kind == std::io::ErrorKind::StorageFull,
            },
            FileError::WrongPassword { unknown_character } => LocalError::WrongPassword {
                unknown_character,
                tries: 0,
            },
            why => LocalError::File(why),
        }
    }
}

/// A master password the screens suggest for a new vault (DESIGN.md in the
/// meta repo, "The master password", "Suggest one"): six random words from
/// the generator's list (EFF's long list, 77.5 bits), between hyphens, and
/// one `NewMasterPassword::for_setting` takes. A suggestion it wouldn't take
/// (none is likely: each word is 3 to 9 letters) is made again.
pub fn suggest() -> Zeroizing<String> {
    let options = crate::generator::Options {
        kind: crate::generator::Kind::Passphrase,
        words: 6,
        separator: "-".to_owned(),
        capitalize: false,
        include_number: false,
        ..crate::generator::Options::default()
    };
    loop {
        let suggested = crate::generator::passphrase(&options).expect("six words always make one");
        if NewMasterPassword::for_setting(suggested.as_bytes()).is_ok() {
            return suggested;
        }
    }
}

impl LocalVault {
    /// Whether `typed` can be a new vault's master password, and `again` is
    /// the same, without making one: the checks `make` makes
    /// (`NewMasterPassword::for_setting`, in NFC: broken text, a character
    /// PassBundle doesn't know, fewer than 12 characters, not strong), then
    /// the two compared in NFC. Only the first problem is given, with the
    /// field it's about ("password" or "again"). Nothing is kept.
    pub fn check_new_password(
        typed: &[u8],
        again: &[u8],
    ) -> Result<(), (LocalError, &'static str)> {
        let password = NewMasterPassword::for_setting(typed)
            .map_err(|why| (LocalError::CantSet(why), "password"))?;
        if !password.is_typed_again(again) {
            return Err((LocalError::NotTheSame, "again"));
        }
        Ok(())
    }

    /// Makes a vault in `local/`, under a new master password (checked as
    /// `NewMasterPassword::for_setting` checks it, in NFC), named `name`,
    /// with nothing in it. It's unlocked.
    pub fn make(local: &Local, password: &[u8], name: &str) -> Result<LocalVault, LocalError> {
        may_change(false)?;
        let password = NewMasterPassword::for_setting(password).map_err(LocalError::CantSet)?;
        let keys = Unlocked::create(&password)?;
        let name = keys.user_key().encrypt_str(name.trim()).to_string();
        let text = format!(
            r#"{{"name":{},"folders":[],"ciphers":[],"removed":[],"files":[]}}"#,
            serde_json::to_string(&name).expect("a string")
        );
        let body = Body::new(Zeroizing::new(text))?;
        let kept = local.make(&keys, &body)?;
        let mut vault = LocalVault::locked(local, kept.id().clone());
        vault.opened(kept, body);
        // "Checking it's remembered" counts from now (piece 8). If it can't
        // be written, it starts at the next master password unlock.
        let _ = vault.start_remembered(SystemTime::now());
        Ok(vault)
    }

    /// A vault in `local/`, locked, with its choices of when to lock.
    pub fn locked(local: &Local, id: FolderId) -> LocalVault {
        let preferences = local
            .read_choice(&id, Choice::Preferences)
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default();
        LocalVault {
            local: local.clone(),
            id,
            open: None,
            wrong_tries: 0,
            grant: 0,
            preferences,
            autolock: AutoLock::new(Instant::now(), SystemTime::now()),
            typed: None,
            to_hand_on: None,
            opened_with_pin: false,
            failed_key: None,
            stale_biometric: false,
            openings: 0,
        }
    }

    /// Its folder, as this device names it.
    pub fn id(&self) -> &FolderId {
        &self.id
    }

    pub fn is_unlocked(&self) -> bool {
        self.open.is_some()
    }

    /// Its items and folders, while it's unlocked.
    pub fn vault(&self) -> Option<&Vault> {
        self.open.as_ref().map(|open| &open.vault)
    }

    /// Its name, while it's unlocked.
    pub fn name(&self) -> Option<String> {
        let open = self.open.as_ref()?;
        items::name(&open.body, open.kept.vault().user_key())
    }

    /// Previous copies that open with an old master password, which a
    /// stopped new password left and that couldn't be deleted yet.
    pub fn old_copies(&self) -> &[PreviousCopy] {
        self.open.as_ref().map_or(&[], |open| &open.old_copies)
    }

    /// Opens it with its master password, as typed: in NFC, so however a
    /// character was typed. A wrong one counts, until one opens it. Then
    /// what a stopped new master password left is finished.
    pub fn unlock(&mut self, typed: &[u8]) -> Result<(), LocalError> {
        if self.open.is_some() {
            return Ok(());
        }
        let mut whole = self.whole()?;
        let opened = MasterPassword::for_opening(typed).and_then(|password| whole.open(&password));
        match opened {
            Ok((kept, body)) => {
                // A biometric key that failed in this run, which the master
                // password now tells from this user key (unlock.rs).
                let failed = self.failed_key.take();
                self.opened(kept, body);
                self.after_master_password(failed);
                Ok(())
            }
            Err(FileError::WrongPassword { unknown_character }) => {
                self.wrong_tries = self.wrong_tries.saturating_add(1);
                Err(LocalError::WrongPassword {
                    unknown_character,
                    tries: self.wrong_tries,
                })
            }
            Err(why) => Err(why.into()),
        }
    }

    /// Opens it with its user key, which a PIN or biometrics will give
    /// (piece 8), and the tests.
    pub fn unlock_with_key(&mut self, user_key: &SymmetricKey) -> Result<(), LocalError> {
        if self.open.is_some() {
            return Ok(());
        }
        let (kept, body) = self.whole()?.open_with_key(user_key)?;
        self.opened(kept, body);
        Ok(())
    }

    /// Its newest previous copy that's whole made the vault, for a `vault`
    /// that isn't whole (DESIGN.md in the meta repo, "Saving without losing
    /// it", "Choosing a previous copy"), once the person chooses it: the
    /// damaged file is kept as `damaged-<n>`, and the vault then opens with
    /// that copy's master password as usual. Only the newest whole one, as
    /// opening offered it, found again under the vault's lock, and never
    /// while `vault` is whole. It puts back an earlier save of the same
    /// vault so that it opens, and changes nothing in it, so it works where
    /// this device doesn't allow local vaults too (DESIGN.md in the meta
    /// repo, "The managed setting (piece 6)": a damaged vault is never left
    /// with only deleting it). Gives the copy (its date) and the name the
    /// damaged file was kept under.
    pub fn use_previous(&mut self) -> Result<(Previous, Option<String>), LocalError> {
        match self.local.use_newest_previous(&self.id)? {
            PutBack::Done { previous, damaged } => Ok((previous, damaged)),
            PutBack::Whole => Err(LocalError::NotDamaged),
            PutBack::NewerApp => Err(LocalError::NotWhole {
                why: Some(FileError::NewerApp),
                previous: None,
            }),
            PutBack::NoneWhole(why) => Err(LocalError::NotWhole {
                why,
                previous: None,
            }),
        }
    }

    /// Its `vault`, whole, up to its password. One a newer PassBundle
    /// saved isn't damage, so no earlier copy is offered in its place.
    fn whole(&self) -> Result<Box<super::Whole>, LocalError> {
        match self.local.open(&self.id)? {
            Opening::Whole(whole) => Ok(whole),
            Opening::NotWhole {
                why: Some(FileError::NewerApp),
                ..
            } => Err(LocalError::NotWhole {
                why: Some(FileError::NewerApp),
                previous: None,
            }),
            Opening::NotWhole { why, previous } => Err(LocalError::NotWhole { why, previous }),
        }
    }

    /// Now open: its items opened, and what a stopped new password left
    /// deleted where it can be.
    fn opened(&mut self, kept: Kept, body: Body) {
        let vault = items::opened(&body, kept.vault().vault_id(), kept.vault().user_key());
        let old_copies = match kept.finish_new_password() {
            Ok(Some(left)) => left,
            // Held, or not the vault in memory: the next opening tries.
            Ok(None) | Err(_) => Vec::new(),
        };
        self.wrong_tries = 0;
        // Opened by the caller's way: a PIN says so after this (unlock.rs),
        // and a failed biometric key's hash is let go of.
        self.opened_with_pin = false;
        self.failed_key = None;
        // Opening it is using it: its wait to lock starts now.
        self.autolock.used(Instant::now(), SystemTime::now());
        self.open = Some(Open {
            kept,
            body,
            vault,
            reprompted: None,
            old_copies,
            generated: None,
            generator_history: Vec::new(),
            export_confirmed: None,
            icons: None,
        });
        self.openings = self.openings.wrapping_add(1);
    }

    /// Locks it: its keys, body, and items are dropped, each wiped, with the
    /// generator's last value and history and what was selected in a secret
    /// field.
    pub fn lock(&mut self) {
        self.typed = None;
        self.opened_with_pin = false;
        if self.open.take().is_some() {
            self.grant += 1;
        }
    }

    /// Its user key, for the tests.
    #[cfg(test)]
    pub(super) fn user_key(&self) -> Option<&SymmetricKey> {
        Some(self.open.as_ref()?.kept.vault().user_key())
    }

    /// Whether a failed biometric key's hash is held, for the tests.
    #[cfg(test)]
    pub(super) fn failed_key_kept(&self) -> bool {
        self.failed_key.is_some()
    }

    /// Its body's JSON, for the tests.
    #[cfg(test)]
    pub(super) fn body_text(&self) -> Option<&str> {
        Some(self.open.as_ref()?.body.text())
    }

    fn unlocked(&self) -> Result<&Open, LocalError> {
        self.open.as_ref().ok_or(LocalError::Locked)
    }

    /// Whether `typed` is its master password, in NFC, checked with the
    /// vault's own salt and KDF settings against the key in memory.
    pub fn check_master_password(&self, typed: &[u8]) -> Result<(), LocalError> {
        let open = self.unlocked()?;
        let password = MasterPassword::for_opening(typed)?;
        if open.kept.vault().is_master_password(&password)? {
            Ok(())
        } else {
            Err(LocalError::WrongPassword {
                unknown_character: password.unknown_character(),
                tries: 0,
            })
        }
    }

    /// Deletes the vault, its folder and everything in it, once its master
    /// password (in NFC) is given: checked against the key in memory, or,
    /// locked, by opening the file with it. Piece 3's `Local::delete` is
    /// the only function that deletes a vault's folder; a vault whose
    /// password is forgotten goes through it without this, from the screens
    /// once its name and "delete" are typed (piece 7).
    pub fn delete(&mut self, typed: &[u8]) -> Result<(), LocalError> {
        if self.open.is_some() {
            self.check_master_password(typed)?;
        } else {
            let password = MasterPassword::for_opening(typed)?;
            match self.whole()?.open(&password) {
                Ok(_) => {}
                Err(FileError::WrongPassword { unknown_character }) => {
                    return Err(LocalError::WrongPassword {
                        unknown_character,
                        tries: 0,
                    })
                }
                Err(why) => return Err(why.into()),
            }
        }
        self.delete_now()
    }

    /// Deletes the vault without its master password, for someone who has
    /// forgotten it: only once the screens had its name and the word
    /// "delete" typed (accounts.rs, `delete_local_forgotten`, checks them).
    /// The same function deletes the folder.
    pub(crate) fn delete_forgotten(&mut self) -> Result<(), LocalError> {
        self.delete_now()
    }

    /// Piece 3's `Local::delete`, the only function that deletes a vault's
    /// folder, then its entry in `local.json`.
    fn delete_now(&mut self) -> Result<(), LocalError> {
        self.local.delete(&self.id)?;
        // When it was last backed up, its name, and its color go with it.
        // If `local.json` can't be written, its entry stays, naming a vault
        // that isn't here.
        let _ = super::backups::forget(self.local.app(), &self.id);
        self.lock();
        Ok(())
    }

    /// A new master password: the current one typed again (never a PIN or
    /// biometrics), then the new one's checks, both in NFC. Every value is
    /// encrypted again under a new user key where it is, and saved as one
    /// save; if another PassBundle saved since, the new password is set on
    /// what it saved. Gives the previous copies that still open with the
    /// old password and couldn't be deleted.
    pub fn change_password(
        &mut self,
        current: &[u8],
        new: &[u8],
    ) -> Result<Vec<PreviousCopy>, LocalError> {
        may_change(true)?;
        self.check_master_password(current)?;
        let new = NewMasterPassword::for_setting(new).map_err(LocalError::CantSet)?;
        for _ in 0..TRIES {
            let open = self.open.as_mut().ok_or(LocalError::Locked)?;
            let (keys, body) = open.kept.vault().change_password(&open.body, &new)?;
            match open.kept.change_to(&keys, &body) {
                Ok(left) => {
                    open.moved_on(body);
                    open.old_copies = left.clone();
                    // The PIN and biometrics opened the old one (unlock.rs).
                    self.after_new_password();
                    return Ok(left);
                }
                Err(KeepError::Newer(newer)) => {
                    let body = open.kept.take(*newer);
                    open.moved_on(body);
                }
                Err(KeepError::NewPassword) => {
                    self.lock();
                    return Err(LocalError::NewPassword);
                }
                Err(KeepError::NotConfirmed) => {
                    open.moved_on(body);
                    // The new one is in use all the same.
                    self.after_new_password();
                    return Err(LocalError::NotConfirmed { new_password: true });
                }
                Err(error) => return Err(error.into()),
            }
        }
        Err(LocalError::Busy)
    }

    /// Saves a change, made on the body as this process last opened or
    /// saved it. When another PassBundle saved since, its save becomes the
    /// vault here and the change is made again on it, refused if anything
    /// it touches isn't what it had.
    fn commit(&mut self, change: &Change) -> Result<(), LocalError> {
        self.commit_each(change.clone(), false).map(|_| ())
    }

    /// `commit`, where with `each` every item is a change of its own (a
    /// bulk action): an item that isn't what it had is left out, and the
    /// rest are saved. Answers the items left out; with all of them left
    /// out, nothing is saved.
    fn commit_each(&mut self, mut change: Change, each: bool) -> Result<Vec<String>, LocalError> {
        // Every change asks again here, so one a later piece adds (import, a
        // copy from an account, attachments, saving through autofill, a
        // passkey's counter) is refused while local vaults are off unless
        // it says why not. Moving into an account (piece 13) is allowed
        // while they're off: its one save marking what moved comes here
        // too, and piece 13 lets that one through by its own name.
        may_change(true)?;
        let mut left = Vec::new();
        let mut tries = 0;
        while tries < TRIES {
            let open = self.open.as_mut().ok_or(LocalError::Locked)?;
            let text = match change.made_on(open.body.text()) {
                Ok(text) => text,
                Err(Refused::Changed(List::Items, id)) if each => {
                    change.steps.retain(|step| step.id != id);
                    change.removed.retain(|(removed, _)| *removed != id);
                    left.push(id);
                    if change.steps.is_empty() {
                        return Ok(left);
                    }
                    continue;
                }
                Err(refused) => {
                    return Err(match refused {
                        Refused::Changed(list, id) => LocalError::Changed {
                            id,
                            folder: list == List::Folders,
                        },
                        Refused::Damaged => LocalError::OnDisk(FileError::Damaged),
                        Refused::NoMemory => LocalError::File(FileError::NoMemory),
                    })
                }
            };
            tries += 1;
            let body = Body::new(text)?;
            match open.kept.save(&body) {
                Ok(()) => {
                    open.moved_on(body);
                    return Ok(left);
                }
                Err(KeepError::Newer(newer)) => {
                    let body = open.kept.take(*newer);
                    open.moved_on(body);
                }
                Err(KeepError::NewPassword) => {
                    self.lock();
                    return Err(LocalError::NewPassword);
                }
                Err(KeepError::NotConfirmed) => {
                    open.moved_on(body);
                    return Err(LocalError::NotConfirmed {
                        new_password: false,
                    });
                }
                Err(error) => return Err(error.into()),
            }
        }
        Err(LocalError::Busy)
    }

    /// `commit`, for the tests' own changes.
    #[cfg(test)]
    pub(super) fn commit_for_tests(&mut self, change: &Change) -> Result<(), LocalError> {
        self.commit(change)
    }

    /// Whether an item's secrets may leave the core now: it doesn't ask for
    /// the master password again, or it was given for it.
    pub fn may_use(&self, item: &Item) -> bool {
        item.kept.reprompt == 0
            || self
                .open
                .as_ref()
                .is_some_and(|open| open.reprompted.as_deref() == Some(item.id.as_str()))
    }

    /// Which giving of the master password is current (`App::grant`).
    pub fn grant(&self) -> u64 {
        self.grant
    }

    /// Checks the master password, in NFC, for an item that asks for it
    /// again; if it's right, that item's secrets may be used (`may_use`).
    pub fn confirm_master_password(&mut self, id: &str, typed: &[u8]) -> Result<(), LocalError> {
        self.unlocked()?
            .vault
            .item(id)
            .ok_or(LocalError::NoSuchItem)?;
        self.check_master_password(typed)?;
        let open = self.open.as_mut().ok_or(LocalError::Locked)?;
        open.reprompted = Some(id.to_owned());
        self.grant += 1;
        Ok(())
    }

    /// Saves an item, new (no id) or edited, as the editor gives it, and
    /// answers its id. Checked first as `App::save` checks an account's own
    /// items. A new item gets an id and its dates; an edit is put into the
    /// item's stored text, keeping what it doesn't write.
    pub fn save(&mut self, id: Option<&str>, draft: &ItemDraft) -> Result<String, LocalError> {
        may_change(true)?;
        let open = self.unlocked()?;
        let vault = &open.vault;
        if draft.organization_id.is_some() {
            return Err(LocalError::NoOrganizations);
        }
        if draft
            .folder_id
            .as_ref()
            .is_some_and(|folder| !vault.folders.contains_key(folder))
        {
            return Err(LocalError::NoSuchFolder);
        }
        let editing = match id {
            Some(id) => Some(vault.item(id).ok_or(LocalError::NoSuchItem)?),
            None => None,
        };
        if let Some(item) = editing {
            match item.kind {
                ItemKind::Login | ItemKind::SecureNote | ItemKind::Card | ItemKind::Identity => {}
                ItemKind::Other(_) => return Err(LocalError::NewerKind),
                _ => return Err(LocalError::CantEditKind),
            }
            // The editor reveals the item's secrets into its fields: before
            // the master password is given, they'd be saved empty.
            if !self.may_use(item) {
                return Err(LocalError::MasterPasswordFirst);
            }
        }
        let request = vault
            .encrypt_item(draft, editing)
            .map_err(LocalError::Core)?;
        let now = now_iso8601();
        let unreadable = LocalError::OnDisk(FileError::Damaged);
        let step = match editing {
            None => {
                let id = uuid::Uuid::new_v4().to_string();
                Step {
                    list: List::Items,
                    now: Some(items::new_item(&request, &id, &now).ok_or(unreadable)?),
                    id,
                    was: None,
                }
            }
            Some(item) => {
                let was = open.text_of(List::Items, &item.id)?;
                let key = vault.item_value_key(item).map_err(LocalError::Core)?;
                let now = items::edited(&was, &request, &now, key).ok_or(unreadable)?;
                Step {
                    list: List::Items,
                    id: item.id.clone(),
                    was: Some(was),
                    now: Some(now),
                }
            }
        };
        let id = step.id.clone();
        let mut change = Change::of(step);
        // A folder another PassBundle deleted meanwhile isn't one to put it in.
        change.folders.extend(draft.folder_id.clone());
        self.commit(&change)?;
        Ok(id)
    }

    /// Makes a folder, its name under the user key, and answers its id.
    pub fn create_folder(&mut self, name: &str) -> Result<String, LocalError> {
        may_change(true)?;
        let name = folder_name(name)?;
        let open = self.unlocked()?;
        let id = uuid::Uuid::new_v4().to_string();
        let encrypted = open.kept.vault().user_key().encrypt_str(name);
        let step = Step {
            list: List::Folders,
            id: id.clone(),
            was: None,
            now: Some(items::new_folder(&id, &encrypted, &now_iso8601())),
        };
        self.commit(&Change::of(step))?;
        Ok(id)
    }

    /// Renames a folder: the rest of its text stays.
    pub fn rename_folder(&mut self, id: &str, name: &str) -> Result<(), LocalError> {
        may_change(true)?;
        let name = folder_name(name)?;
        let open = self.unlocked()?;
        if !open.vault.folders.contains_key(id) {
            return Err(LocalError::NoSuchFolder);
        }
        let was = open.text_of(List::Folders, id)?;
        let key = open.kept.vault().user_key();
        let fresh = serde_json::json!({
            "name": key.encrypt_str(name).to_string(),
            "revisionDate": now_iso8601(),
        });
        let now = items::merged(&was, fresh.as_object().expect("an object"), key)
            .ok_or(LocalError::OnDisk(FileError::Damaged))?;
        let step = Step {
            list: List::Folders,
            id: id.to_owned(),
            was: Some(was),
            now: Some(now),
        };
        self.commit(&Change::of(step))
    }

    /// Deletes a folder for good: each item in it goes in no folder, and the
    /// folder's id and date go in `removed`.
    pub fn delete_folder(&mut self, id: &str) -> Result<(), LocalError> {
        may_change(true)?;
        let open = self.unlocked()?;
        let was = open.text_of(List::Folders, id)?;
        let now = now_iso8601();
        let key = open.kept.vault().user_key();
        let to_none = serde_json::json!({ "folderId": null, "revisionDate": now });
        let mut steps = vec![Step {
            list: List::Folders,
            id: id.to_owned(),
            was: Some(was),
            now: None,
        }];
        let mut had = Vec::new();
        for (item, text) in open.items_in(id) {
            let moved = items::merged(&text, to_none.as_object().expect("an object"), key)
                .ok_or(LocalError::OnDisk(FileError::Damaged))?;
            had.push(item.clone());
            steps.push(Step {
                list: List::Items,
                id: item,
                was: Some(text),
                now: Some(moved),
            });
        }
        let change = Change {
            steps,
            removed: vec![(id.to_owned(), now)],
            emptied: vec![(id.to_owned(), had)],
            folders: Vec::new(),
            icons: None,
        };
        self.commit(&change)
    }
}

impl Open {
    /// Takes `body` as what's on the disk now, with its items opened.
    fn moved_on(&mut self, body: Body) {
        let keys = self.kept.vault();
        self.vault = items::opened(&body, keys.vault_id(), keys.user_key());
        self.body = body;
        self.icons = None;
    }

    /// An item's or a folder's text in the body, as it's written.
    fn text_of(&self, list: List, id: &str) -> Result<String, LocalError> {
        let missing = match list {
            List::Items => LocalError::NoSuchItem,
            List::Folders => LocalError::NoSuchFolder,
        };
        let name = match list {
            List::Items => "ciphers",
            List::Folders => "folders",
        };
        let mut found = Vec::new();
        json::each_field(self.body.text(), |field, value| {
            if field == name {
                json::each_element(value, |element| {
                    if super::edit::id_of(element).as_deref() == Some(id) {
                        found.push(element.to_owned());
                    }
                    true
                });
            }
            true
        });
        match found.len() {
            1 => Ok(found.remove(0)),
            _ => Err(missing),
        }
    }

    /// The items in a folder, by id, with each one's text.
    fn items_in(&self, folder: &str) -> Vec<(String, String)> {
        let mut found = Vec::new();
        json::each_field(self.body.text(), |field, value| {
            if field == "ciphers" {
                json::each_element(value, |element| {
                    if folder_of(element).as_deref() == Some(folder) {
                        if let Some(id) = super::edit::id_of(element) {
                            found.push((id, element.to_owned()));
                        }
                    }
                    true
                });
            }
            true
        });
        found
    }
}

/// A folder's name: what was typed, trimmed, and not empty.
fn folder_name(name: &str) -> Result<&str, LocalError> {
    let name = name.trim();
    if name.is_empty() {
        return Err(LocalError::FolderName);
    }
    Ok(name)
}

impl fmt::Debug for LocalVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalVault")
            .field("id", &self.id)
            .field("unlocked", &self.open.is_some())
            .finish_non_exhaustive()
    }
}

impl fmt::Display for LocalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LocalError::Locked => write!(f, "This vault is locked. Open it with its master password."),
            LocalError::WrongPassword { unknown_character: true, .. } => write!(f, "That master password isn't right, or it has a character this version of PassBundle doesn't know. Update PassBundle, then try again."),
            LocalError::WrongPassword { tries, .. } if *tries >= 3 => write!(f, "That master password isn't right. If you're sure it is, this vault's file may have been changed: restore a backup of it."),
            LocalError::WrongPassword { .. } => write!(f, "That master password isn't right."),
            LocalError::CantSet(CantSet::NotText) => write!(f, "This password has a character that can't be used. Type it again."),
            LocalError::CantSet(CantSet::Unassigned) => write!(f, "This password has a character PassBundle doesn't know yet. Use another."),
            LocalError::CantSet(CantSet::TooShort) => write!(f, "Use at least 12 characters."),
            LocalError::CantSet(CantSet::NotStrong) => write!(f, "This password is too easy to guess. Make it longer, or use Suggest one."),
            LocalError::CantSet(CantSet::NoMemory) | LocalError::File(FileError::NoMemory) => write!(f, "This device doesn't have enough free memory right now. Close other apps, then try again."),
            LocalError::NotWhole { why: Some(FileError::NewerApp), .. } => write!(f, "A newer version of PassBundle saved this vault. Update PassBundle, then open it."),
            LocalError::NotWhole { previous: Some(_), .. } => write!(f, "This vault's file is damaged or missing. PassBundle can open its newest earlier copy instead."),
            LocalError::NotWhole { previous: None, .. } => write!(f, "This vault's file is damaged or missing, and there's no earlier copy of it here. Restore a backup of it."),
            LocalError::Changed { folder: false, .. } => write!(f, "This item was changed in another PassBundle window, so this wasn't saved. It shows what's saved now. Make your change again."),
            LocalError::Changed { folder: true, .. } => write!(f, "This folder was changed in another PassBundle window, so this wasn't saved. It shows what's saved now. Try again."),
            LocalError::NewPassword => write!(f, "This vault's master password was changed in another PassBundle window, so this wasn't saved. Open the vault with the new master password."),
            LocalError::Busy => write!(f, "Another PassBundle window is saving this vault. Try again in a moment."),
            LocalError::NotConfirmed { new_password: false } => write!(f, "This device didn't confirm the save, so it may be lost if the power goes. Save again to be sure."),
            LocalError::NotConfirmed { new_password: true } => write!(f, "Your new master password is the one in use, but this device didn't confirm the save. If the power goes before you change something else, the old master password may open the vault instead."),
            LocalError::Older => write!(f, "The copy of this vault on this device is older than the one open here, so nothing was saved. Lock the vault, then open it again."),
            LocalError::Missing => write!(f, "This vault isn't on this device anymore."),
            LocalError::OnDisk(_) => write!(f, "This vault's file on this device is damaged, or something other than PassBundle changed it, so nothing was saved. Lock the vault, then open it again."),
            LocalError::NotOurs => write!(f, "Something other than PassBundle's own files is in this vault's folder, so nothing was changed."),
            LocalError::Disk { full: true } => write!(f, "This device is out of space, so nothing was saved. Free some space, then try again."),
            LocalError::Disk { full: false } => write!(f, "PassBundle couldn't save to this device, so nothing was saved. Try again."),
            LocalError::ReadBack => write!(f, "What PassBundle saved didn't read back the same, so it kept the vault as it was. Check this device's storage, then try again."),
            LocalError::File(FileError::TooLarge) => write!(f, "This is more than a vault can hold, so it wasn't saved."),
            LocalError::File(FileError::NoMoreSaves) => write!(f, "This vault can't be saved again. Export it, then import the export into a new vault."),
            LocalError::File(FileError::ValueDoesntOpen) => write!(f, "Something in this vault doesn't open, so its master password wasn't changed."),
            LocalError::File(_) => write!(f, "This vault's file can't be saved as it is. Lock the vault, then open it again."),
            LocalError::NoSuchItem => write!(f, "That item isn't here anymore."),
            LocalError::NoSuchFolder => write!(f, "That folder isn't here anymore."),
            LocalError::MasterPasswordFirst => write!(f, "This item asks for your master password first."),
            LocalError::CantEditKind => write!(f, "PassBundle can't edit this kind of item yet."),
            LocalError::NewerKind => write!(f, "A newer version of PassBundle made this item. Update PassBundle to change it."),
            LocalError::InTrash => write!(f, "This item is in the trash. Restore it first."),
            LocalError::NoOrganizations => write!(f, "A vault on this device has no organizations, so an item can't go in one."),
            LocalError::FolderName => write!(f, "A folder needs a name."),
            LocalError::Core(error) => write!(f, "{error}"),
            LocalError::TooMany => write!(f, "PassBundle keeps up to {} accounts and vaults on this device. Delete a vault or sign out of an account to add another.", crate::accounts::MOST),
            LocalError::Backup(BackupError::There) => write!(f, "There's already a file with that name there, so the backup wasn't saved. Choose another name."),
            LocalError::Backup(BackupError::NoFolder) => write!(f, "That folder isn't there, so the backup wasn't saved. Choose another place."),
            LocalError::Backup(BackupError::Disk { full: true }) => write!(f, "There isn't room there for the backup, so it wasn't saved. Choose another place, or free some space."),
            LocalError::Backup(BackupError::Disk { full: false }) => write!(f, "PassBundle couldn't save the backup there, so it wasn't saved. Choose another place, then try again."),
            LocalError::Backup(BackupError::ReadBack) => write!(f, "The backup didn't read back the same as this vault, so it wasn't saved. Check the drive, then try again."),
            LocalError::Backup(BackupError::NoneToHandOn) => write!(f, "There's no backup waiting to be saved. Make the backup again."),
            LocalError::Restore(RestoreError::File(FileError::NotAVault)) => write!(f, "This file isn't a PassBundle vault."),
            LocalError::Restore(RestoreError::File(FileError::NewerApp)) => write!(f, "A newer version of PassBundle made this file. Update PassBundle, then try again."),
            LocalError::Restore(RestoreError::File(FileError::NotWhole)) => write!(f, "This file isn't whole: part of it is missing. Try another copy of this backup."),
            LocalError::Restore(RestoreError::File(FileError::Damaged)) => write!(f, "This file is damaged. Try another copy of this backup."),
            LocalError::Restore(RestoreError::File(FileError::TooLarge)) => write!(f, "This file is larger than a vault can be, so PassBundle won't open it."),
            LocalError::Restore(RestoreError::File(FileError::RefusedSettings)) => write!(f, "This file asks for settings PassBundle doesn't use, so it won't open it."),
            LocalError::Restore(RestoreError::File(FileError::Changed)) => write!(f, "Something other than PassBundle changed this file."),
            LocalError::Restore(RestoreError::File(FileError::NoMemory)) => write!(f, "This device doesn't have enough free memory right now. Close other apps, then try again."),
            LocalError::Restore(RestoreError::File(FileError::Io(std::io::ErrorKind::NotFound))) => write!(f, "That file isn't there anymore."),
            LocalError::Restore(RestoreError::File(FileError::WrongPassword { .. })) | LocalError::Restore(RestoreError::WrongPassword { tries: 0..=2, unknown_character: false }) => write!(f, "That master password doesn't open this backup."),
            LocalError::Restore(RestoreError::File(_)) => write!(f, "PassBundle couldn't read this file. Try again."),
            LocalError::Restore(RestoreError::WrongPassword { unknown_character: true, .. }) => write!(f, "That master password doesn't open this backup, or it has a character this version of PassBundle doesn't know. Update PassBundle, then try again."),
            LocalError::Restore(RestoreError::WrongPassword { .. }) => write!(f, "That master password doesn't open this backup. If you're sure it's right, this file may have been changed: try another backup of it."),
            LocalError::Restore(RestoreError::NothingOpen) => write!(f, "Choose a backup and type its master password first."),
            LocalError::Restore(RestoreError::Here) => write!(f, "This vault is on this device already. Replace the one here with it, or cancel."),
            LocalError::Restore(RestoreError::NotACopy) => write!(f, "That vault on this device isn't a copy of this backup, so it wasn't replaced."),
            LocalError::Restore(RestoreError::OtherPassword) => write!(f, "The vault on this device has another master password than this backup, so PassBundle can't replace it with this backup yet. Nothing changed."),
            LocalError::NotTheSame => write!(f, "The two master passwords don't match."),
            LocalError::Name => write!(f, "A vault's name is at most 40 characters, with no tabs or line breaks."),
            LocalError::ListNotRead => write!(f, "PassBundle can't read its list of the vaults on this device, so it left the list as it is and didn't keep this."),
            LocalError::DeleteNotConfirmed => write!(f, "Type the vault's name and the word delete, as shown, to delete it."),
            LocalError::UseMasterPassword { with } => write!(f, "Unlocking with {with} doesn't open this vault as it is now. Use your master password."),
            LocalError::NotDamaged => write!(f, "This vault's file isn't damaged now, so PassBundle left it as it is. Open it with its master password."),
            LocalError::Off { why: LocalVaults::NotRead, .. } => write!(f, "PassBundle hasn't read this device's settings yet, so it can't make or change a vault that's only on this device. Close PassBundle and open it again."),
            LocalError::Off { why, existing } => {
                match why {
                    LocalVaults::TurnedOff => write!(f, "Vaults that are only on this device are turned off here by an administrator")?,
                    _ => write!(f, "Your organization manages PassBundle on this device and doesn't allow vaults that are only on this device")?,
                }
                if *existing {
                    write!(f, ", so this one can't be changed. You can still open it, back it up, export it, or delete it.")
                } else {
                    write!(f, ".")
                }
            }
        }
    }
}

impl std::error::Error for LocalError {}
