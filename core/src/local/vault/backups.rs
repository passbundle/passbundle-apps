//! A local vault's backups (the meta repo's DESIGN.md, "Backups" and
//! "Backups in the core (piece 5)"): saving one, with no master password
//! asked, from the vault open here; when the last one was; the reminder;
//! and a backup restored as a vault of its own, or in place of this one,
//! which is kept in its folder under a name of its own (D45).
//! The file and disk work is local/backups.rs and local/restore.rs.

use std::path::Path;
use std::time::SystemTime;

use super::super::backups::{self, item_count, listed_files, LastBackup};
use super::super::{items, Backup, BackupError, Choice, KeepError, Local};
use super::{may_change, LocalError, LocalVault, TRIES};

/// A backup saved: whether `local.json` now says so (not for one to hand
/// on, nor if it couldn't be written), and how many attachments the body
/// lists that the backup doesn't have (all of them, before piece 12).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BackedUp {
    pub recorded: bool,
    pub left_out: usize,
}

/// A vault here that's a copy of a backup being restored (the same
/// `vaultId`), shown beside it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Here {
    /// How many items it has, not counting the trash: when it's open here,
    /// or its file opens with the backup's key. Otherwise None.
    pub items: Option<usize>,
    /// How many more times it was saved than the backup: more than 0 when
    /// it's the newer, less when it's the older. By its file's word.
    pub saves_apart: i64,
    /// Whether "Replace" can replace it, or why not.
    pub may_replace: Result<(), LocalError>,
    /// It has another master password than the backup (D45): replaced,
    /// the vault opens with the backup's, and its PIN and biometrics go, as
    /// after a new master password.
    pub other_password: bool,
}

impl LocalVault {
    /// Saves a backup at `to`, a path from the pickers Export uses, with no
    /// master password asked: the vault must be open. What's written is its
    /// `vault` on the disk, the save open here or a newer one another
    /// PassBundle made, which is taken in first, as a save takes it in
    /// (local/backups.rs, `write`). `hand_on`: it's a file in the app's own
    /// folder that a phone's picker copies, so it isn't the last backup
    /// until `handed_on` says the picker kept it.
    pub fn back_up(&mut self, to: &Path, hand_on: bool) -> Result<BackedUp, LocalError> {
        self.back_up_at(to, hand_on, SystemTime::now())
    }

    /// `back_up`, at a given time (tests).
    pub fn back_up_at(
        &mut self,
        to: &Path,
        hand_on: bool,
        now: SystemTime,
    ) -> Result<BackedUp, LocalError> {
        let mut tries = 0;
        let mut source = loop {
            let open = self.open.as_mut().ok_or(LocalError::Locked)?;
            match open.kept.current() {
                Ok(source) => break source,
                Err(KeepError::Newer(newer)) if tries < TRIES => {
                    tries += 1;
                    let body = open.kept.take(*newer);
                    open.moved_on(body);
                }
                Err(KeepError::Newer(_)) => return Err(LocalError::Busy),
                Err(KeepError::NewPassword) => {
                    self.lock();
                    return Err(LocalError::NewPassword);
                }
                Err(error) => return Err(error.into()),
            }
        };
        let open = self.unlocked()?;
        let saved = open.kept.vault().saved();
        backups::write(to, &mut source, open.kept.vault().user_key(), &open.body)?;
        let left_out = listed_files(&open.body);
        let recorded = if hand_on {
            self.to_hand_on = Some(saved);
            false
        } else {
            self.to_hand_on = None;
            backups::record(self.local.app(), &self.id, LastBackup { at: now, saved }).is_ok()
        };
        Ok(BackedUp { recorded, left_out })
    }

    /// A phone's picker kept the backup `back_up` wrote to hand on: it's the
    /// last backup from now. Whether `local.json` now says so.
    pub fn handed_on(&mut self) -> Result<bool, LocalError> {
        self.handed_on_at(SystemTime::now())
    }

    /// `handed_on`, at a given time (tests).
    pub fn handed_on_at(&mut self, now: SystemTime) -> Result<bool, LocalError> {
        let saved = self
            .to_hand_on
            .take()
            .ok_or(LocalError::Backup(BackupError::NoneToHandOn))?;
        Ok(backups::record(self.local.app(), &self.id, LastBackup { at: now, saved }).is_ok())
    }

    /// When it was last backed up on this device, and which save: Settings
    /// always says. None if it never was here.
    pub fn last_backup(&self) -> Option<LastBackup> {
        backups::last_backup(self.local.app(), &self.id)
    }

    /// Whether the backup reminder is due now ("Backups"): only while it's
    /// open, since it counts the items.
    pub fn backup_reminder(&self) -> bool {
        self.backup_reminder_at(SystemTime::now())
    }

    /// `backup_reminder`, at a given time (tests).
    pub fn backup_reminder_at(&self, now: SystemTime) -> bool {
        let Some(open) = self.open.as_ref() else {
            return false;
        };
        let not_now = self
            .local
            .read_choice(&self.id, Choice::BackupReminder)
            .and_then(|text| backups::not_now_of(&text));
        backups::reminder_due(
            item_count(&open.vault),
            open.kept.vault().saved(),
            self.last_backup(),
            not_now,
            now,
        )
    }

    /// "Not now" to the backup reminder: it waits a week. Kept in the
    /// vault's folder, as which reminders were shown are.
    pub fn backup_not_now(&mut self) -> Result<(), LocalError> {
        self.backup_not_now_at(SystemTime::now())
    }

    /// `backup_not_now`, at a given time (tests).
    pub fn backup_not_now_at(&mut self, now: SystemTime) -> Result<(), LocalError> {
        self.local
            .write_choice(
                &self.id,
                Choice::BackupReminder,
                &backups::not_now_text(now),
            )
            .map_err(LocalError::from)
    }

    /// Restores `backup` as a vault of its own, under a new id here: open,
    /// as a vault just made is. Its first file is the backup's own part,
    /// the same bytes.
    pub fn restore(local: &Local, backup: &mut Backup) -> Result<LocalVault, LocalError> {
        may_change(false)?;
        let (kept, body) = local.restore_new(backup)?;
        let mut vault = LocalVault::locked(local, kept.id().clone());
        vault.opened(kept, body);
        // A vault of its own here, with no PIN or biometrics, and no dates
        // for "Checking it's remembered" yet: they start when it's next
        // opened with its master password, or a PIN or biometrics is turned
        // on (piece 8, vault/unlock.rs).
        Ok(vault)
    }

    /// Whether this vault is a copy of `backup` (the same `vaultId`, by
    /// what its file says), and if so what's shown beside it.
    pub fn beside(&self, backup: &Backup) -> Option<Here> {
        let identity = self.local.identity(&self.id)?;
        if identity.vault_id() != backup.vault_id() {
            return None;
        }
        let items = match self.open.as_ref() {
            Some(open) => Some(item_count(&open.vault)),
            None => self.items_with(backup),
        };
        let apart = i128::from(identity.saved()) - i128::from(backup.saved());
        let replaceable = self.local.may_replace(&self.id, backup);
        Some(Here {
            items,
            saves_apart: i64::try_from(apart).unwrap_or_default(),
            other_password: replaceable
                .as_ref()
                .is_ok_and(|replaceable| replaceable.other_password),
            may_replace: replaceable.map(|_| ()),
        })
    }

    /// How many items its file has, opened with the backup's key, when it
    /// opens with it (the same master password). Nothing is kept open.
    fn items_with(&self, backup: &Backup) -> Option<usize> {
        let mut whole = self.whole().ok()?;
        let (kept, body) = whole.open_with_key(backup.user_key()).ok()?;
        let vault = items::opened(&body, kept.vault().vault_id(), backup.user_key());
        Some(item_count(&vault))
    }

    /// "Replace": `backup`, a copy of this vault, saved in its place under
    /// the backup's own keys, with this one kept as a previous copy and, in
    /// its folder, under a name of its own that nothing cleans up
    /// (local/restore.rs, `Local::replace`; D45). It's open afterwards, with
    /// the backup's master password. Where this vault had another one, its
    /// PIN and biometric key opened that, so both go and "Checking it's
    /// remembered" starts again, as after a new master password: also when
    /// the disk didn't confirm the replace, which is in place all the same.
    /// Gives the name the vault that was here is kept under.
    pub fn replace_with(&mut self, backup: &Backup) -> Result<String, LocalError> {
        may_change(true)?;
        // As the restore page showed it; the replace asks again under the
        // lock.
        let other = self
            .local
            .may_replace(&self.id, backup)
            .is_ok_and(|replaceable| replaceable.other_password);
        match self.local.replace(&self.id, backup) {
            Ok(replaced) => {
                self.lock();
                self.opened(replaced.kept, replaced.body);
                if replaced.other_password {
                    self.after_new_password();
                }
                Ok(replaced.kept_as)
            }
            Err(error) => {
                // In place, but not confirmed: what's open here isn't it.
                if matches!(error, LocalError::NotConfirmed { .. }) {
                    self.lock();
                    if other {
                        self.after_new_password();
                    }
                }
                Err(error)
            }
        }
    }
}
