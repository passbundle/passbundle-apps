//! When the person loses access to what organizations shared: the session
//! the server ended, and access that changed (access_lost.rs says what
//! leaves this device then; here it leaves the open vault too).

use super::{forget_refresh_token, App};
use crate::access_lost;
use crate::store::Store;
use crate::vault::{Sync, Vault};

/// Before a sync replaces the kept one: what the person can no longer reach
/// in it is written down to be said (`App::access_lost`), first, so stopping
/// between the two says it anyway. Answers whether anything went now.
pub(super) fn note_access_lost(store: &Store, new: &str) -> bool {
    let Some(old) = store.sync() else {
        return false;
    };
    let before = store.access_lost();
    let lost = before.clone().after(&old, new);
    if lost != before {
        let _ = store.save_access_lost(&lost);
    }
    lost != before && !lost.is_empty()
}

impl App {
    /// Whether the server has said this account's session is over, with
    /// what that takes with it (`session_ended`) done. Asked after every
    /// call (ffi.rs, `notices`), so it's done before a screen hears of it,
    /// whichever call found out, one made while the app was held by nobody
    /// or while the vault is locked included. Only for the session there is:
    /// one ended before the person signed in again is no reason to take
    /// anything.
    pub fn settle_session(&mut self) -> bool {
        let Some(ended) = self.server.as_ref().and_then(|s| s.take_ended()) else {
            return false;
        };
        // iOS's AutoFill extension writes nothing the app keeps; the app
        // hears it from the server itself.
        if self.beside {
            return false;
        }
        let ours = match (&self.session, &self.settings) {
            (Some(session), _) => *session.refresh_token == *ended,
            (None, Some(settings)) => self
                .secrets
                .get(&settings.server, &settings.email)
                .is_some_and(|kept| *kept == *ended),
            (None, None) => false,
        };
        if ours {
            self.session_ended();
        }
        ours
    }

    /// The account's own files, as the app opens it: an ended session's sync
    /// that PassBundle stopped before rewriting is rewritten now.
    pub(crate) fn finish_ended_session(&self) {
        let _ = self.store.finish_ended_session();
    }

    /// The server ended the session: what organizations shared leaves this
    /// device, from the copy kept here first, then from the open vault with
    /// everything made from it. The person's own items stay, to read, and
    /// signing in again brings the rest back. An account in no organization
    /// keeps all of it.
    fn session_ended(&mut self) {
        let marked = self.store.end_session().is_ok();
        self.session = None;
        // How a new master password, new KDF settings, or a rotated key
        // first shows here: the PIN goes at once (app/pin.rs).
        crate::pin::forget(&self.store);
        // On a full disk nothing could be marked: the refresh token stays,
        // so the next sync hears it again, and tries again.
        if marked {
            if let Some(settings) = &self.settings {
                forget_refresh_token(&*self.secrets, &self.store, settings);
            }
        }
        let Some(text) = self.store.sync() else {
            return;
        };
        let own = access_lost::without_shared(&text);
        if own.is_none() && !access_lost::shared_is_gone(&text) {
            return;
        }
        self.forget_shared(&own.unwrap_or(text));
    }

    /// Opens the vault again from `own`, a sync without what was shared, and
    /// forgets what was made from the one before.
    fn forget_shared(&mut self, own: &str) {
        self.forget_from_lost();
        // The tray's count has the shared items in it: the screens tell it
        // again from what's left.
        if self.told_agent {
            self.tell_agent(crate::expiration::Counts::default());
        }
        let Some(vault) = &self.vault else {
            return;
        };
        let key = vault.user_key().clone();
        match Sync::from_json(own).and_then(|sync| Vault::open(&sync, key)) {
            Ok(vault) => self.vault = Some(vault),
            // It opened before, so it opens now; if not, nothing shared
            // stays in reach.
            Err(_) => self.lock(),
        }
    }

    /// What an item that's gone left behind in memory: a value copied from
    /// it, its past versions, the master password asked for it, and what was
    /// worked out from every item.
    pub(super) fn forget_from_lost(&mut self) {
        crate::clipboard::clear_now();
        self.reprompted = None;
        self.grant += 1;
        self.history = None;
        self.typed = None;
        self.forget_icons();
        self.own_weak.clear();
        self.own_health = None;
        self.own_health_seen_by.clear();
    }

    /// Whether the session is over and what organizations shared left with
    /// it: the screens say it comes back with the next sign-in.
    pub fn shared_gone(&self) -> bool {
        self.session.is_none()
            && self
                .store
                .sync()
                .is_some_and(|text| access_lost::shared_is_gone(&text))
    }

    /// Whether the server ended this account's session and nobody signed in
    /// to it again here since (`Store::signed_out_by_server`): known while
    /// it's locked too, and after a restart.
    pub fn signed_out_by_server(&self) -> bool {
        self.store.signed_out_by_server()
    }

    /// Whether the vault is open with no session to bring it up to date: the
    /// server ended it, or none was kept.
    pub fn without_session(&self) -> bool {
        self.vault.is_some() && self.session.is_none()
    }

    /// What the person can no longer reach, a line for each organization,
    /// and the line about two-step login where that may be why, until they
    /// close it (`access_lost_said`).
    pub fn access_lost(&self) -> (Vec<String>, Option<String>) {
        let lost = self.store.access_lost();
        (lost.lines(), lost.two_step_line())
    }

    /// The person closed the lines about access they lost.
    pub fn access_lost_said(&mut self) -> crate::Result<()> {
        self.store.save_access_lost(&Default::default())
    }
}
