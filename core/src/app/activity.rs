//! An account's side of what the apps tell its organizations' event logs
//! (activity.rs; DESIGN.md in the meta repo, "Activity from the apps"):
//! noting what the person did with an organization's item, while it's
//! unlocked, and sending what waits to the account's own server, with its
//! own session, at most `activity::BATCH` to a request.
//!
//! - **Noted** as it happens, into the account's own folder
//!   (`activity::Queue`), so it's kept across restarts and while offline.
//!   Beside the app (iOS's AutoFill extension), into a file of its own that
//!   the app takes in.
//! - **Sent** after each sync (`App::sync`), before signing out
//!   (`Accounts::sign_out`), and at most once a minute with the check for
//!   sign-in requests, without holding the app (`activity_call`, ffi.rs).
//!   What the server doesn't take waits for the next try.

use std::time::{Duration, Instant, SystemTime};

use zeroize::Zeroizing;

use super::App;
use crate::activity::{self, Action, Event, Queue};
use crate::error::{Error, Result};
use crate::server::{Refreshed, Server};

/// How often what waits is sent with the check for sign-in requests, as
/// upstream's apps send theirs: every minute.
pub const SEND_EVERY: Duration = Duration::from_secs(60);

/// A send taken out (`activity_call`) and never given back (`activity_sent`)
/// stops counting as under way after this long.
const SENDING_LASTS: Duration = Duration::from_secs(120);

/// What sending the events waiting for one account needs, so the bridge can
/// send them without holding the app: its server, a session token good for
/// a minute more, and the events, oldest first.
pub struct ActivityCall {
    server: Server,
    access_token: Zeroizing<String>,
    events: Vec<Event>,
}

/// What sending the events takes, made ready in the core without asking
/// the server (`App::activity_prep`).
pub struct ActivityPrep {
    token: crate::app::TokenPrep,
    events: Vec<Event>,
}

impl ActivityPrep {
    /// The call, the session refreshed first where it needs it, apart from
    /// the app's other calls; what a refresh gave comes with it.
    pub fn call(&self) -> Result<(ActivityCall, Option<Refreshed>)> {
        let (access_token, refreshed) = self.token.access(None)?;
        Ok((
            ActivityCall {
                server: self.token.server().clone(),
                access_token,
                events: self.events.clone(),
            },
            refreshed,
        ))
    }
}

impl ActivityCall {
    /// How many it holds.
    pub fn len(&self) -> usize {
        self.events.len()
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    /// Sends them, oldest first, at most `activity::BATCH` to a request,
    /// stopping at the first request the server doesn't take: the `seq`s of
    /// those it took (`App::activity_sent` takes them off), and why it
    /// stopped, if it did.
    pub fn send(&self) -> (Vec<u64>, Result<()>) {
        let mut taken = Vec::new();
        for batch in self.events.chunks(activity::BATCH) {
            if let Err(e) = self.server.collect_events(&self.access_token, batch) {
                return (taken, Err(e));
            }
            taken.extend(batch.iter().map(|e| e.seq));
        }
        (taken, Ok(()))
    }
}

impl App {
    /// Notes what the person did with an item for its organization's event
    /// log: only an organization's item, where its organization keeps
    /// events, and only what upstream's apps report (activity.rs). Nothing
    /// for the person's own items, or while locked. Whether anything was
    /// noted; it waits on this device until it's sent.
    pub fn note(&self, id: &str, action: Action) -> bool {
        let Some(vault) = self.vault.as_ref() else {
            return false;
        };
        let Some(item) = vault.item(id).filter(|_| !vault.hides(id)) else {
            return false;
        };
        let Some(organization) = activity::organization_of(vault, item) else {
            return false;
        };
        let date = crate::vault::now_iso8601();
        let events: Vec<Event> = activity::types(item, action)
            .into_iter()
            .map(|kind| Event::new(kind, Some(item.id.as_str()), Some(organization), &date))
            .collect();
        self.keep_activity(events)
    }

    /// Notes an export of the person's own items ("Exported their vault",
    /// upstream's 1007, with no item or organization in it), as upstream's
    /// apps do while any of the person's organizations keeps events.
    pub(crate) fn note_exported(&self) -> bool {
        let Some(vault) = self.vault.as_ref() else {
            return false;
        };
        if vault.uses_events.is_empty() {
            return false;
        }
        let date = crate::vault::now_iso8601();
        self.keep_activity(vec![Event::new(activity::EXPORTED, None, None, &date)])
    }

    fn keep_activity(&self, events: Vec<Event>) -> bool {
        if events.is_empty() {
            return false;
        }
        // Beside the app, never a file the app writes.
        if self.beside {
            return activity::keep_beside(&self.store, &events).is_ok();
        }
        let mut queue = Queue::read(&self.store);
        queue.add(events);
        queue.save(&self.store).is_ok()
    }

    /// The account's organizations that see what the person does with their
    /// items here, by name, in order: those whose event log takes what the
    /// apps report, and whose key the person has (`Vault::uses_events`). For
    /// the line Settings shows. None while locked.
    pub fn activity_seen_by(&self) -> Vec<String> {
        let Some(vault) = self.vault.as_ref() else {
            return Vec::new();
        };
        let mut names: Vec<String> = vault
            .uses_events
            .iter()
            .filter_map(|id| vault.organizations.get(id).cloned())
            .collect();
        names.sort_by_key(|name| name.to_lowercase());
        names
    }

    /// How many events wait on this device for the account's server.
    pub fn activity_waiting(&self) -> usize {
        Queue::read(&self.store).events.len()
    }

    /// What sending this account's waiting events needs, so the bridge can
    /// send them without holding the app (`ActivityCall::send`, then
    /// `activity_sent`), with what iOS's AutoFill noted taken in first.
    /// None when nothing waits, while a send is under way, beside the app,
    /// and with `due_only`, within a minute of the last try. Signed out
    /// while locked: there's no session then, as upstream's apps send only
    /// while unlocked.
    pub fn activity_call(&mut self, due_only: bool) -> Result<Option<ActivityCall>> {
        let Some(events) = self.activity_events(due_only) else {
            return Ok(None);
        };
        let (Some(server), Some(session)) = (&self.server, self.session.as_mut()) else {
            return Err(Error::SignedOut);
        };
        let now = Instant::now();
        self.activity_tried = Some(now);
        let wall = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if session.expires_at <= wall + 60 {
            server.refresh(session)?;
        }
        self.activity_sending = Some(now);
        Ok(Some(ActivityCall {
            server: server.clone(),
            access_token: session.access_token.clone(),
            events,
        }))
    }

    /// What waits to be sent, if it's time to send it (`activity_call`).
    fn activity_events(&self, due_only: bool) -> Option<Vec<Event>> {
        if self.beside {
            return None;
        }
        let now = Instant::now();
        if self
            .activity_sending
            .is_some_and(|at| now.duration_since(at) < SENDING_LASTS)
        {
            return None;
        }
        if due_only
            && self
                .activity_tried
                .is_some_and(|at| now.duration_since(at) < SEND_EVERY)
        {
            return None;
        }
        let mut queue = Queue::read(&self.store);
        activity::take_in_beside(&self.store, &mut queue);
        (!queue.events.is_empty()).then_some(queue.events)
    }

    /// `activity_call`, without asking the server here: the session is
    /// refreshed, if it needs it, apart from the app's other calls
    /// (`ActivityPrep::call`), and handed back (`activity_refreshed`). The
    /// sending counts from now, until `activity_sent`.
    pub fn activity_prep(&mut self, due_only: bool) -> Result<Option<ActivityPrep>> {
        let Some(events) = self.activity_events(due_only) else {
            return Ok(None);
        };
        let token = self.token_prep(false)?;
        let now = Instant::now();
        self.activity_tried = Some(now);
        self.activity_sending = Some(now);
        Ok(Some(ActivityPrep { token, events }))
    }

    /// What `ActivityPrep::call` refreshed, handed back to the account
    /// (`token_refreshed`).
    pub fn activity_refreshed(&mut self, prep: &ActivityPrep, refreshed: &Refreshed) {
        self.token_refreshed(&prep.token, refreshed);
    }

    /// Takes off what the server took (`ActivityCall::send`); the rest
    /// waits for the next try. Locked or not.
    pub fn activity_sent(&mut self, taken: &[u64]) {
        self.activity_sending = None;
        if taken.is_empty() {
            return;
        }
        let mut queue = Queue::read(&self.store);
        queue.remove(taken);
        let _ = queue.save(&self.store);
    }

    /// Sends what waits now, with the app held: after a sync, before
    /// signing out, and in tests. How many the server took, or why it
    /// stopped (what it took before that is taken off all the same).
    pub fn send_activity(&mut self) -> Result<usize> {
        let Some(call) = self.activity_call(false)? else {
            return Ok(0);
        };
        let (taken, sent) = call.send();
        self.activity_sent(&taken);
        sent.map(|()| taken.len())
    }
}
