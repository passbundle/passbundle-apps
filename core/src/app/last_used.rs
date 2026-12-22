//! The account's last-used days, on this device and on its server
//! (last_used.rs; meta DESIGN.md, "When a login was last used"). A login
//! filled, signed in to with its passkey, its password or one-time code
//! copied, or its website opened is noted here, once a day per item; each sync merges this device's days with
//! the server's copy, item by item, and writes them back only when the
//! server's lacks something. The server keeps them encrypted with the
//! account's user key, and never learns which item was used; this device
//! keeps the same ciphertext, padded (last_used.rs), so the days are
//! readable only in memory while the account is unlocked. Nothing is noted
//! for a local vault, which has no account.

use super::App;
use crate::crypto::SymmetricKey;
use crate::error::{Error, Result};
use crate::expiration::Date;
use crate::last_used::{self, Days, Report};
use crate::synced_settings;
use crate::vault::ItemKind;

impl App {
    /// The account the days kept here are for: its server and email.
    fn days_account(&self) -> Option<String> {
        self.settings
            .as_ref()
            .map(|s| synced_settings::account(&s.server, &s.email))
    }

    /// The key the days are kept with: the account's user key, while it's
    /// unlocked, with or without a session on its server.
    fn days_key(&self) -> Option<&SymmetricKey> {
        self.vault.as_ref().map(|vault| vault.user_key())
    }

    /// The days kept here for this account, opened; none while locked.
    fn kept_days(&self, today: Date) -> Days {
        match (self.days_account(), self.days_key()) {
            (Some(account), Some(key)) => self.days_kept(&account, key, today),
            _ => Days::default(),
        }
    }

    /// The days kept here for `account`, opened with its key. In a test
    /// build, days a test gave (`test_hooks::give`) are kept first, sealed.
    fn days_kept(&self, account: &str, key: &SymmetricKey, today: Date) -> Days {
        #[cfg(feature = "test-hooks")]
        if let Some(days) = test_hooks::take(today) {
            if let Some(sealed) = last_used::seal(&days, key) {
                let _ = self.store.save_last_used(account, &sealed);
            }
        }
        self.store.last_used(account, key, today)
    }

    /// Notes that the person used a login today: filled it, copied its
    /// password or code, or opened its website from it. Nothing for any
    /// other kind of item, nor while locked. A second use the same day
    /// writes nothing. Beside the app (iOS's AutoFill), it's a file of its
    /// own the app takes in at its next sync. Never fails what it's noted for.
    pub(crate) fn note_use(&self, id: &str) {
        let Some(item) = self.vault.as_ref().and_then(|v| v.item(id)) else {
            return;
        };
        if item.kind != ItemKind::Login {
            return;
        }
        let (Some(account), Some(key)) = (self.days_account(), self.days_key()) else {
            return;
        };
        let today = Date::today();
        if self.beside {
            let _ = self.store.note_beside(id, today, key);
            return;
        }
        let mut days = self.days_kept(&account, key, today);
        if days.note(id, today) {
            // Never past what the server takes, so what's kept can be sent.
            days.prune(|_| true, today);
            if let Some(sealed) = last_used::seal(&days, key) {
                let _ = self.store.save_last_used(&account, &sealed);
            }
        }
    }

    /// The person opened a login's website from it, which the app does
    /// itself (the browser): a use, as filling it is.
    pub fn opened_website(&self, id: &str) {
        self.note_use(id);
    }

    /// When a login was last used, as its view says it ("Today", "3 days
    /// ago", "March 2026", or "Not used yet"), and the day; None for any
    /// other kind of item, or while locked.
    pub fn last_used(&self, id: &str) -> Option<(Option<Date>, String)> {
        let item = self.vault.as_ref()?.item(id)?;
        if item.kind != ItemKind::Login {
            return None;
        }
        let today = Date::today();
        let day = self.kept_days(today).items.get(id).copied();
        Some((day, last_used::words(day, today)))
    }

    /// Health's "Not used in the last 30, 90 or 180 days": for each span
    /// (`last_used::SPANS`), its heading and its logins, each with its last
    /// day if it has one. Nothing while locked.
    pub fn not_used(&self) -> Vec<Report> {
        let Some(vault) = self.vault.as_ref() else {
            return Vec::new();
        };
        let today = Date::today();
        last_used::reports(vault, &self.kept_days(today), today)
    }

    /// After each sync: takes in what iOS's AutoFill noted beside the app,
    /// reads the server's copy, merges this device's days with it (the
    /// later day per item, the earlier start), keeps the result here, and
    /// writes it back only when the server's copy lacks something. Counting
    /// starts with the first sync that finds none anywhere. Not again this
    /// unlock once a server says it doesn't keep them; never beside the app.
    pub(crate) fn sync_last_used(&mut self) -> Result<()> {
        if self.beside || self.last_used_unheard {
            return Ok(());
        }
        let account = self.days_account().ok_or(Error::SignedOut)?;
        let key = self.days_key().ok_or(Error::SignedOut)?.clone();
        let today = Date::today();
        let mut days = self.days_kept(&account, &key, today);
        let (beside, files) = self.store.beside_uses(today, &key);
        for (id, day) in &beside {
            days.take(id, *day);
        }
        let (Some(server), Some(session), Some(vault)) =
            (&self.server, self.session.as_mut(), &self.vault)
        else {
            return Err(Error::SignedOut);
        };
        let Some(remote) = server.last_used(session)? else {
            // A server without them: kept here all the same.
            self.last_used_unheard = true;
            days.prune(|_| true, today);
            if let Some(sealed) = last_used::seal(&days, &key) {
                self.store.save_last_used(&account, &sealed)?;
                self.store.remove_beside(&files);
            }
            return Ok(());
        };
        let theirs = remote
            .as_deref()
            .and_then(|data| last_used::open(data, &key, today));
        let mut merged = match &theirs {
            Some(theirs) => days.merged(theirs),
            None => days,
        };
        merged.start(today);
        let here = last_used::ids(vault);
        merged.prune(|id| here.contains(id), today);
        if let (Some(data), true) = (remote.as_deref(), theirs.as_ref() == Some(&merged)) {
            // The server's copy is this device's: kept here as the server keeps it.
            self.store.save_last_used(&account, data)?;
            self.store.remove_beside(&files);
            return Ok(());
        }
        // Past what the server takes even now: nothing is kept or sent, and
        // what waits beside the app waits.
        let Some(sealed) = last_used::seal(&merged, &key) else {
            return Ok(());
        };
        self.store.save_last_used(&account, &sealed)?;
        self.store.remove_beside(&files);
        server.save_last_used(session, &sealed)?;
        Ok(())
    }
}

/// Days a test gives, kept for the next account read while unlocked, as
/// the core keeps them (the test-hooks feature; ffi.rs, `pb_test_last_used`).
#[cfg(feature = "test-hooks")]
pub mod test_hooks {
    use std::sync::Mutex;

    use serde_json::Value;

    use crate::expiration::Date;
    use crate::last_used::Days;

    static GIVEN: Mutex<Option<Value>> = Mutex::new(None);

    /// Gives the document, `{"type": "passbundle.last-used", "since",
    /// "items"}`, replacing any given before; `null` for none.
    pub fn give(document: Value) {
        *GIVEN
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) =
            (!document.is_null()).then_some(document);
    }

    pub(super) fn take(today: Date) -> Option<Days> {
        let given = GIVEN
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()?;
        Days::from_document(&given, today)
    }
}
