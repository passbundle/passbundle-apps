//! The account's last-used days, on this device and on its server
//! (last_used.rs; meta DESIGN.md, "When a login was last used"). A login
//! filled, its password or one-time code copied, or its website opened is
//! noted here, once a day per item; each sync merges this device's days with
//! the server's copy, item by item, and writes them back only when the
//! server's lacks something. The server keeps them encrypted with the
//! account's user key, and never learns which item was used. Nothing is
//! noted for a local vault, which has no account.

use super::App;
use crate::crypto::EncString;
use crate::error::{Error, Result};
use crate::expiration::Date;
use crate::last_used::{self, Counting, Days, NotUsed};
use crate::synced_settings;
use crate::vault::ItemKind;

impl App {
    /// The account the days kept here are for: its server and email.
    fn days_account(&self) -> Option<String> {
        self.settings
            .as_ref()
            .map(|s| synced_settings::account(&s.server, &s.email))
    }

    /// The days kept here for this account.
    fn kept_days(&self, today: Date) -> Days {
        match self.days_account() {
            Some(account) => self.store.last_used(&account, today),
            None => Days::default(),
        }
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
        let Some(account) = self.days_account() else {
            return;
        };
        let today = Date::today();
        if self.beside {
            let _ = self.store.note_beside(id, today);
            return;
        }
        let mut days = self.store.last_used(&account, today);
        if days.note(id, today) {
            let _ = self.store.save_last_used(&account, &days);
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

    /// Health's "Not used in 6 months": each login, with its last day if it
    /// has one, and how long the account has counted. Nothing while locked.
    pub fn not_used(&self) -> (NotUsed, Counting) {
        let today = Date::today();
        let days = self.kept_days(today);
        let counting = last_used::counting(&days, today);
        match self.vault.as_ref() {
            Some(vault) => (last_used::not_used(vault, &days, today), counting),
            None => (Vec::new(), counting),
        }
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
        let (Some(server), Some(session), Some(vault)) =
            (&self.server, self.session.as_mut(), &self.vault)
        else {
            return Err(Error::SignedOut);
        };
        let today = Date::today();
        let key = session.user_key().clone();
        let mut days = self.store.last_used(&account, today);
        let (beside, files) = self.store.beside_uses(today);
        for (id, day) in &beside {
            days.take(id, *day);
        }
        let Some(remote) = server.last_used(session)? else {
            // A server without them: kept here all the same.
            self.last_used_unheard = true;
            self.store.save_last_used(&account, &days)?;
            self.store.remove_beside(&files);
            return Ok(());
        };
        let theirs = remote.as_deref().and_then(|data| {
            let text = EncString::parse(data).ok()?.decrypt_string(&key).ok()?;
            Days::parse(&text, today)
        });
        let mut merged = match &theirs {
            Some(theirs) => days.merged(theirs),
            None => days,
        };
        merged.start(today);
        let here = last_used::ids(vault);
        merged.prune(|id| here.contains(id), today);
        self.store.save_last_used(&account, &merged)?;
        self.store.remove_beside(&files);
        if theirs.as_ref() != Some(&merged) {
            let data = key.encrypt_str(&merged.text()).to_string();
            server.save_last_used(session, &data)?;
        }
        Ok(())
    }
}
