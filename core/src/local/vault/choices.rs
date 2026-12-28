//! A local vault's own choices and what it does by itself (the meta repo's
//! DESIGN.md, "A local vault in the core (piece 4)", "The rest"): locking by
//! itself, and expiration reminders, each as an account's (`App::tick`,
//! `App::reminders`), with the files an account keeps in its folder kept in
//! the vault's (`Choice`). No organization's policy reaches it.

use std::time::{Instant, SystemTime};

use super::{LocalError, LocalVault};
use crate::autolock::{Preferences, Readings, Reason};
use crate::expiration::{self, Check, Date, Schedule, ShownReminders};
use crate::local::Choice;

impl LocalVault {
    /// When it locks by itself (docs/core.md, "Locking by itself"): the
    /// defaults until the person chooses.
    pub fn preferences(&self) -> Preferences {
        self.preferences
    }

    /// Keeps new choices of when it locks by itself, in its folder.
    pub fn set_preferences(&mut self, preferences: Preferences) -> Result<(), LocalError> {
        preferences.check().map_err(LocalError::Core)?;
        let text =
            serde_json::to_string_pretty(&preferences).expect("preferences always serialize");
        self.local
            .write_choice(&self.id, Choice::Preferences, &text)?;
        self.preferences = preferences;
        Ok(())
    }

    /// It was used just now: its wait starts again.
    pub fn used(&mut self) {
        self.autolock.used(Instant::now(), SystemTime::now());
    }

    /// It was last used then: tests, and use that came while the app was
    /// busy (accounts.rs, `used_at`).
    pub(crate) fn used_at(&mut self, now: Instant, wall: SystemTime) {
        self.autolock.used(now, wall);
    }

    /// What deciding whether its time is up takes, while it's open, for
    /// while the app is busy (`LockWatch`), as an account's (`App::watch`).
    pub fn watch(&self) -> Option<crate::autolock::LockWatch> {
        self.open.as_ref()?;
        Some(crate::autolock::LockWatch::new(
            self.autolock.clone(),
            self.preferences,
            None,
            false,
        ))
    }

    /// Its time was up while the app was busy (`LockWatch::due`): it locks,
    /// if it's open.
    pub fn time_up_now(&mut self) {
        if self.open.is_some() {
            self.lock();
        }
    }

    /// Locks if it's time to, from what the OS says, as `App::tick` does;
    /// returns why it locked.
    pub fn tick(&mut self, readings: &Readings) -> Option<Reason> {
        self.tick_at(readings, Instant::now(), SystemTime::now())
    }

    /// `tick`, at a given time (tests).
    pub fn tick_at(
        &mut self,
        readings: &Readings,
        now: Instant,
        wall: SystemTime,
    ) -> Option<Reason> {
        self.open.as_ref()?;
        let reason = self
            .autolock
            .check(&self.preferences, readings, now, wall)?;
        self.lock();
        Some(reason)
    }

    /// The app left the screen: locks if the person chose "Immediately".
    /// Whether it locked.
    pub fn left(&mut self) -> bool {
        if self.open.is_none() || !self.preferences.immediately() {
            return false;
        }
        self.lock();
        true
    }

    /// The computer is about to sleep: locks if the person chose that.
    /// Whether it locked.
    pub fn sleeping(&mut self) -> bool {
        if self.open.is_none() || !self.preferences.lock_on_sleep {
            return false;
        }
        self.lock();
        true
    }

    /// The expiration reminders due now, each said once, as `App::reminders`
    /// finds them: which were shown is kept in the vault's folder
    /// (`Choice::Reminders`), and on a phone `delivered` is the days it said
    /// while the app was closed (`Choice::Schedule`).
    pub fn reminders(&mut self, delivered: &[Date]) -> Result<Check, LocalError> {
        self.reminders_on(delivered, Date::today())
    }

    /// `reminders`, on a given day (tests).
    pub fn reminders_on(&mut self, delivered: &[Date], today: Date) -> Result<Check, LocalError> {
        let vault = &self.unlocked()?.vault;
        let mut shown: ShownReminders = self.choice(Choice::Reminders);
        let mut scheduled: Schedule = self.choice(Choice::Schedule);
        expiration::mark_delivered(vault, &scheduled, delivered, today, &mut shown);
        let found = expiration::check(vault, &mut shown, today);
        self.keep_choice(Choice::Reminders, &shown)?;
        // A computer keeps no schedule, and gets none here.
        if self.local.has_choice(&self.id, Choice::Schedule) {
            scheduled.retain(|day, _| Date::parse_iso(day).is_some_and(|d| d > today));
            self.keep_choice(Choice::Schedule, &scheduled)?;
        }
        Ok(found)
    }

    /// Works out again the reminders a phone says for this vault while the
    /// app is closed, as `App::schedule_reminders` does.
    pub fn schedule_reminders(&mut self, today: Date) -> Result<(), LocalError> {
        let vault = &self.unlocked()?.vault;
        let shown: ShownReminders = self.choice(Choice::Reminders);
        let mut next: Schedule = self.choice(Choice::Schedule);
        next.retain(|day, _| Date::parse_iso(day).is_some_and(|d| d <= today));
        next.extend(expiration::schedule(vault, &shown, today));
        self.keep_choice(Choice::Schedule, &next)
    }

    /// The reminders a phone has waiting for this vault, as last worked out.
    pub fn reminder_schedule(&self) -> Schedule {
        self.choice(Choice::Schedule)
    }

    /// One of its choice files, read; the defaults when it isn't there or
    /// can't be read.
    fn choice<T: serde::de::DeserializeOwned + Default>(&self, choice: Choice) -> T {
        self.local
            .read_choice(&self.id, choice)
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default()
    }

    fn keep_choice<T: serde::Serialize>(
        &self,
        choice: Choice,
        value: &T,
    ) -> Result<(), LocalError> {
        let text = serde_json::to_string_pretty(value).expect("choices always serialize");
        self.local
            .write_choice(&self.id, choice, &text)
            .map_err(LocalError::from)
    }
}
