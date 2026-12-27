//! One account's state, as the screens see it: signed out, locked, or
//! unlocked, and everything they ask for. One per account signed in on this
//! device (accounts.rs, which the bridge, ffi.rs, holds), each with its own
//! folder, keys, choices, and lock. See docs/core.md: signing in (with the
//! master password, or another device's approval), two-step login, the
//! new-device check, unlocking from the kept sync, and syncing with the kept
//! refresh token.

use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime};

use zeroize::Zeroizing;

use crate::agent::{self, Agent};
use crate::autolock::{AutoLock, Preferences, Readings, Reason};
use crate::clipboard;
use crate::crypto::{EncString, SymmetricKey};
use crate::device_approval::{self, SignInRequest};
use crate::device_signin;
use crate::error::{Error, Result};
use crate::expiration::Date;
use crate::generator;
use crate::generator_policy::GeneratorPolicy;
use crate::kdf::{normalize_email, Prelogin};
use crate::lock_policy::LockPolicy;
use crate::master_password_policy::{self, MasterPasswordPolicy, Measured};
use crate::new_device;
use crate::opened::{Opened, SavedHere};
use crate::secrets::{Secret, SecretStore};
use crate::security_key::{KeyAnswer, SecurityKeyRequest};
use crate::server::{
    Device, Download, Next, PendingSignIn, Refreshed, Server, Session, SignIn, SsoSignedIn,
    TwoFactor,
};
use crate::sso;
use crate::store::{Settings, Store};
use crate::synced_settings::{self, Known};
use crate::two_step::{self, Offer};
use crate::vault::{Item, ItemDraft, Sync, Vault};

mod access;
mod activity;
pub(crate) mod bulk;
mod delete_account;
mod getting_back;
pub(crate) use getting_back::Lost;
pub mod personal;
pub use delete_account::NotDeleted;
mod fill_plan;
mod pin;
mod recovery;
mod unlocked_reset;
pub use activity::{ActivityCall, SEND_EVERY as ACTIVITY_SEND_EVERY};
pub use bulk::{Bulk, Outcome, Plan, Skip};
mod files;
pub use files::{attach, too_large, Adding, Attached, FileUse, Phase, Progress, Reach, MAX_FILE};
pub use personal::{NotChanged, Took};
pub use pin::PinStatus;
pub use unlocked_reset::{ResetSaved, Unlocked, EMAIL_CODE_REFUSALS};
mod send_files;
pub use send_files::{send_file, MakingFileSend};
mod sends;
pub use sends::SavedSend;
mod transfer;
pub(crate) use transfer::CONFIRM_FIRST;
pub use transfer::{Destination, Exported, ImportRead, ImportSaved, EXPORT_CONFIRMATION_LASTS};
#[cfg(test)]
mod memory_tests;
#[cfg(test)]
mod sso_tests;

/// What `copy` copies for a Send's link, with the Send's id.
pub const SEND_LINK: &str = "sendLink";

/// What a phone's own copying asks for, with no id, to copy what the person
/// selected in a secret field they showed (`keep_typed`, `take_typed`).
pub const TYPED: &str = "typed";

/// Why there's nothing to copy from a field: nothing in it is selected.
pub const NOTHING_SELECTED: &str = "nothing is selected to copy";

#[derive(Debug, PartialEq, Eq)]
pub enum State {
    /// Nothing kept: sign in. The server and email of the last account, if any.
    SignedOut {
        server: Option<String>,
        email: Option<String>,
    },
    /// A vault kept on this device: unlock it with the master password.
    Locked {
        server: String,
        email: String,
    },
    Unlocked {
        server: String,
        email: String,
    },
}

/// An item saved (`App::save`): its id, and whether the sync after it came
/// through. When it didn't, the item is saved all the same, and this device
/// shows it; the rest of the vault catches up at the next sync.
#[derive(Debug, PartialEq, Eq)]
pub struct Saved {
    pub id: String,
    pub synced: bool,
}

/// A second step made ready (Duo's address, a security key's request), or
/// a sign-in that went through without it, and where it got to (`Done`, or
/// a single sign-on's master password).
#[derive(Debug, PartialEq, Eq)]
pub enum Prepared<T> {
    Ready(T),
    SignedIn(Step),
}

/// Where signing in got to.
#[derive(Debug, PartialEq, Eq)]
pub enum Step {
    Done,
    /// The second step, with what the server offers (two_step.rs).
    TwoFactor(Offer),
    /// The new-device check holds it (new_device.rs): the number to type on
    /// another of the account's devices, and how it stands. Ask how it
    /// stands every few seconds (`new_device_status`).
    NewDevice(new_device::Check),
    /// Signing in with a device (device_signin.rs): the phrase to compare
    /// on the approving device, and how the request stands. Ask how it
    /// stands every few seconds while it waits (`device_sign_in_status`).
    DeviceSignIn(device_signin::Request),
    /// A single sign-on went through (sso.rs): the master password for this
    /// email unlocks next (`unlock_after_sso`).
    MasterPassword(String),
}

/// A single sign-on started (`App::start_sso`): the address for the
/// browser, and whether the answer comes back to this computer's listener
/// (`App::sso_listener`) or as a phone's link (`App::finish_sso_link`).
#[derive(Debug, PartialEq, Eq)]
pub struct SsoStart {
    pub url: String,
    pub listens: bool,
}

/// What `App::fresh_offer` found: what the server offers now, or where a
/// sign-in that went through meanwhile got to.
enum Fresh {
    Offer(Offer),
    Went(Step),
}

/// Where a single sign-on goes: the server as it's kept, the email typed
/// (which account, until the server says, and its device token), and this
/// device's identifier, which the session is the server's for.
#[derive(Clone)]
struct SsoFor {
    server: String,
    email: String,
    device_identifier: String,
}

/// What the computer's wait for a single sign-on needs, taken from the app
/// so it waits without it (ffi.rs): the listener, the sign-in's state, and
/// when the wait ends.
pub struct SsoWait {
    pub listener: sso::Listener,
    pub state: Zeroizing<String>,
    pub until: Instant,
}

/// How many of what the generator made its history keeps.
pub const GENERATOR_HISTORY: usize = 20;

/// Puts what the generator shows at the top of its history, with when
/// (seconds since 1970): once each, so the same one again moves to the top,
/// and at most `GENERATOR_HISTORY`. An account's and a local vault's alike.
pub(crate) fn keep_in_history(history: &mut Vec<(Zeroizing<String>, u64)>, shown: &str) {
    if shown.is_empty() {
        return;
    }
    history.retain(|(kept, _)| kept.as_str() != shown);
    let now = SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    history.insert(0, (Zeroizing::new(shown.to_owned()), now));
    history.truncate(GENERATOR_HISTORY);
}

/// What a sign-in under way keeps of the master password it started with,
/// in memory only: its hash, for a check against leaked passwords that
/// waits, and its measure, for the organizations' policy. Never the password.
pub struct Entering {
    hash: crate::pwned_passwords::Hash,
    measured: Measured,
}

impl Entering {
    pub(crate) fn of(password: &str, email: &str) -> Self {
        Self {
            hash: crate::pwned_passwords::Hash::of(password),
            measured: Measured::of(password, email),
        }
    }
}

pub struct App {
    personal: personal::Personal,
    /// This account's own id on this device (accounts.rs): its folder's
    /// name, and what a phone's biometric unlock keeps its key under. Empty
    /// for an app opened on a folder of its own (`App::open`).
    id: String,
    store: Store,
    /// What's the device's, not the account's: how the app looks, and
    /// whether screenshots are allowed. The account's own store, for an app
    /// opened on a folder of its own.
    device: Store,
    /// This install's device identifier, for signing in when this account
    /// has none kept yet (accounts.rs): one per install, as upstream's apps
    /// have it.
    install_identifier: Option<String>,
    secrets: Box<dyn SecretStore>,
    settings: Option<Settings>,
    server: Option<Server>,
    session: Option<Session>,
    pending: Option<PendingSignIn>,
    /// How many sign-ins started, since the app did.
    sign_ins: u32,
    /// Locking ended the sign-in that waited (`lock_for_good`).
    sign_in_ended: bool,
    locks: u32,
    /// A request to sign in with a device, waiting for another device's
    /// approval (device_signin.rs): its private key and access code, in
    /// memory only, until it ends.
    asking: Option<AskingHere>,
    /// A single sign-on started here, until its answer comes back (sso.rs):
    /// its verifier and state, in memory only.
    sso: Option<sso::Started>,
    /// Where that single sign-on goes.
    sso_for: Option<SsoFor>,
    /// A single sign-on that went through, waiting for the master password.
    sso_signed_in: Option<SsoSignedIn>,
    vault: Option<Vault>,
    /// The agent's address and program, when not the ones installed next to this app (tests).
    agent: Option<(PathBuf, PathBuf)>,
    preferences: Preferences,
    /// The organizations' "Vault lock" policy, from the kept sync.
    policy: LockPolicy,
    generator_policy: GeneratorPolicy,
    /// Attachments this app started on the server that the item doesn't
    /// show: on their way, or to delete there (files.rs). In memory only.
    uploads: Vec<files::Unfinished>,
    /// The organizations' Send policies, from the kept sync (send.rs).
    send_policy: crate::send::SendPolicy,
    /// File Sends this app made on the server that the list doesn't show:
    /// on their way, or to delete there (send_files.rs). In memory only.
    unfinished_sends: Vec<send_files::UnfinishedSend>,
    /// The item whose secrets the master password, asked for again, let
    /// out (docs/core.md, "Asking for the master password again"): until
    /// another item asks, or the vault locks.
    reprompted: Option<String>,
    /// Counts each time `reprompted` is given or forgotten, so an editor
    /// opened before can't save over an item's secrets (`grant`).
    grant: u64,
    autolock: AutoLock,
    /// The last item whose history was asked for, as the server sent it and
    /// opened (history.rs): to show a version's secrets, or restore it,
    /// without asking again. Forgotten when the vault locks.
    history: Option<History>,
    /// What the last editor to save an item made of it.
    saved_here: Option<SavedHere>,
    /// The generator's last password or passphrase, which its Copy copies
    /// (as `value("", "generated")`), so it clears like any secret. Forgotten
    /// when the vault locks.
    generated: Option<Zeroizing<String>>,
    /// The generator's history: what it made that the person copied or used,
    /// newest first, with when (seconds since 1970), at most
    /// `GENERATOR_HISTORY` of them. In memory only, forgotten (and wiped)
    /// when the vault locks.
    generator_history: Vec<(Zeroizing<String>, u64)>,
    /// What the person selected in a secret field they showed (a password
    /// in the editor, the master password, a PIN), for that field's Copy
    /// and Cut (docs/core.md, "Memory"): copied as any secret, never put in
    /// the generator's history, and wiped once copied (`copy_typed`, or a
    /// phone's own copying through `take_typed`). Forgotten when the vault
    /// locks, as `generated` is.
    typed: Option<Zeroizing<String>>,
    /// Websites' icons, in memory while the vault is open (icons.rs).
    icons: crate::icons::Cache,
    /// Counts each time the icons are emptied (locking, signing out,
    /// turning them off), so one fetched before isn't kept after.
    icon_session: u64,
    /// Sign-in requests from the last listing, and when they were listed
    /// (docs/core.md, "Approving a sign-in"): an approval goes only to the
    /// key of one listed here, whose phrase the person saw. Forgotten when
    /// the vault locks.
    sign_in_requests: Option<(Instant, Vec<SignInRequest>)>,
    /// When the person last confirmed it's them (biometrics or the master
    /// password) to approve a sign-in; one confirmation, one approval.
    confirmed: Option<Instant>,
    /// Opened beside the app by iOS's AutoFill extension
    /// (`Accounts::open_beside`): it never syncs, which would write the
    /// app's kept vault in the folder the app keeps it in. A passkey it saves
    /// goes to the server, and the app's next sync brings it.
    beside: bool,
    /// With "Immediately": autofill or a passkey unlocked the vault away
    /// from the app's screens and showed what there is to pick (`offered`).
    /// It locks when the pick's answer is handed back (`left`), or at this
    /// time (on either clock) if nothing is picked.
    pick_by: Option<(Instant, SystemTime)>,
    /// The person's own logins' numbers last told the server this unlock
    /// (DESIGN.md in the meta repo, "Members' own passwords"), and whether
    /// the server doesn't take them; forgotten when the vault locks.
    own_health: Option<crate::health::OwnCounts>,
    own_health_unheard: bool,
    /// The organizations whose owners and admins see those numbers, by name,
    /// as the server's `seen-by` last said this unlock (`report_own_health`
    /// asks it), for the line the screens show the person; empty when none
    /// does. Forgotten when the vault locks.
    own_health_seen_by: Vec<String>,
    /// Each own login's weak-or-not, by id and revision (health::own_counts).
    own_weak: std::collections::HashMap<String, bool>,
    /// The desktop agent's tray was told of items to be reminded about, so
    /// signing out tells it there are none.
    told_agent: bool,
    /// Biometric unlock to turn off in the desktop agent, left for whoever
    /// holds the app to do once it lets go (`take_agent_removals`): signing
    /// out, by the person or by policy, never waits on the agent.
    agent_removals: Vec<agent::Target>,
    /// A PIN opened the vault that's open now (app/pin.rs): until it locks,
    /// or the master password unlocks it. Biometric unlock can't be turned
    /// on meanwhile.
    opened_with_pin: bool,
    /// When the master password was given to export (app/transfer.rs): one
    /// export, within a few minutes. Forgotten when the vault locks.
    export_confirmed: Option<Instant>,
    /// A file read to import, waiting for the person to see what's in it and
    /// say where it goes (app/transfer.rs). Forgotten, and its secrets
    /// wiped, when it's saved or given up, or the vault locks.
    pending_import: Option<crate::import::Parsed>,
    /// This unlock (or sign-in) had its try at account recovery
    /// (app/recovery.rs): one per unlock, whatever happened. Forgotten when
    /// the vault locks, and at each sign-in.
    recovery_tried: bool,
    /// The master password's hash, for its check against leaked passwords
    /// (pwned_passwords.rs), when one set here couldn't be checked then and
    /// this unlock was with it: asked once, then forgotten
    /// (`master_password_to_check`), and forgotten when the vault locks.
    unchecked_master_password: Option<crate::pwned_passwords::Hash>,
    /// Which unlock `unchecked_master_password` is for: an answer that comes
    /// back for an earlier one is let go.
    check_generation: u64,
    /// The master password a sign-in is under way with, as its hash and its
    /// measure, from its first step going through until it's done: then a
    /// check that waits is asked (`entered_with_master_password`), and it's
    /// held to the organizations' policy (`hold_to_policy`). Forgotten when
    /// the vault locks, the sign-in is called off, or it fails after that.
    entering_with: Option<Entering>,
    /// The master password that opened the vault, measured, until the next
    /// sync has the organizations' policy to hold it to (`hold_to_policy`).
    /// Forgotten when the vault locks.
    measured: Option<Measured>,
    /// Why that master password has to be changed, in the app's words, while
    /// an organization's policy asks more of it. Forgotten when the vault
    /// locks; that it does is kept (`master_password_policy::WEAK`).
    policy_line: Option<String>,
    /// The account's server limited for the requests nobody waits for
    /// (`Server::for_extras`), for the sync under way and the lines after it
    /// (`with_extras`): once one of them doesn't get through, the rest
    /// aren't sent. Each sync starts with a new one.
    extras: Option<Server>,
    /// The check as the disk last had it, or as it's been changed since:
    /// what the disk wouldn't take is kept here and written again
    /// (`check_unsaved`), and a file that couldn't be read leaves this.
    master_password_check: Option<crate::store::MasterPasswordCheck>,
    check_unsaved: bool,
    /// The account (server, email) whose check made on this device
    /// (pending_checks.rs) became its own here, until the disk has its own:
    /// then the device's goes.
    check_taken_over: Option<(String, String)>,
    /// Checks for accounts made on this device that aren't signed in yet
    /// (pending_checks.rs), shared by every account here.
    pending_checks: Option<crate::pending_checks::PendingChecks>,
    /// When the events waiting for the account's organizations' event logs
    /// were last tried (app/activity.rs), and when a send of them was taken
    /// out without the app held, until it's given back. In memory only.
    activity_tried: Option<Instant>,
    activity_sending: Option<Instant>,
}

/// Importing from the browsers, when an organization keeps items out of
/// Personal (upstream's personal ownership policy), as the guided import says it.
#[cfg(not(phone))]
const KEEPS_ITEMS_OUT: &str = "your organization keeps items out of Personal, so PassBundle can't import your browsers' passwords there. Ask an admin for a shared folder you can add to, then export from your browser and choose Import to bring that file into the shared folder";

/// How long a list that autofill or a passkey showed, having unlocked the
/// vault with "Immediately" chosen, waits to be picked from (`App::offered`).
pub const PICK_WAIT: std::time::Duration = std::time::Duration::from_secs(60);

/// Turning biometric unlock on in a vault a PIN opened (app/pin.rs).
pub(crate) const BIOMETRICS_AFTER_PIN: Error =
    Error::Refused("unlock with your master password to turn this on");

/// Saving a kind of item an organization's "Remove card item type" policy
/// removes (restricted_types.rs).
const REMOVED_KIND: Error =
    Error::Refused("an organization you're in doesn't allow that kind of item");

/// Saving an item whose editor was open since before the version that's here
/// now (`Opened`).
const CHANGED_ELSEWHERE: Error = Error::Refused(
    "This item was changed somewhere else while you had it open, so your changes weren't saved. What you typed is still here: copy what you need, then open the item again",
);

/// A new item nobody picked a place for (`App::new_item_place`), where an
/// organization keeps items out of Personal and the person has no shared
/// folder to add to: the import's words for it (transfer.dart in the app).
const NO_SHARED_FOLDER: Error = Error::Refused(
    "your organization keeps items out of Personal, and you have no shared folder you can add to. Ask an admin for one, then try again",
);

/// A new item saved to Personal where an organization keeps items out of
/// it (`App::new_item_places`), as the import says it (app/transfer.rs).
const NOT_IN_PERSONAL: Error = Error::Refused(
    "your organization keeps items out of Personal, so PassBundle can't save it there. Choose a shared folder you can add to, or ask an admin for one",
);

/// A change to one of the person's own items where an organization keeps
/// items out of Personal (`Vault::keeps_out`): the server refuses it, and
/// moving it to a shared folder is the web vault's.
const OWN_ITEM_KEPT_OUT: Error = Error::Refused(
    "your organization keeps items out of Personal, so this item can't be changed. You can move it to a shared folder in the web vault",
);

/// Signing in with a passkey that counts its sign-ins, in one of the
/// person's own logins where an organization keeps items out of Personal
/// (`Vault::keeps_out`): the raised counter has to be saved in the login,
/// and the server refuses any change to it, so it's refused before
/// anything is signed (`App::passkey_assert`; docs/core.md in the meta
/// repo, "Passkeys", "A counter that can't be saved", says why it isn't
/// signed without saving).
const COUNTING_PASSKEY_KEPT_OUT: Error = Error::Refused(
    "your organization keeps items out of Personal, so this login can't be changed. Its passkey counts its sign-ins, and signing in would change the login. You can move it to a shared folder in the web vault, then try again",
);

/// How long confirming it's you lasts, to approve a sign-in.
const CONFIRMATION_LASTS: std::time::Duration = std::time::Duration::from_secs(60);

/// Approving a "Sign in with a device" request from a session that itself
/// began from an approval: the server refuses it (DESIGN.md in the meta
/// repo, "Approving a sign-in from another device", "Who approves").
const APPROVAL_SESSION: Error = Error::Refused(
    "this device signed in with another device's approval, so it can't approve another device's sign-in. To approve one here, sign out, then sign in with your master password or single sign-on",
);

/// A request to sign in with a device (device_signin.rs), with the server
/// it went to and the account's settings, which the account takes once the
/// sign-in goes through: until then, nothing of the account here changes.
struct AskingHere {
    server: Server,
    settings: Settings,
    asking: device_signin::Asking,
}

/// An item's past versions, opened (`App::history`).
pub struct History {
    pub id: String,
    /// The person can't see the item's passwords: only when and by whom.
    pub hide_passwords: bool,
    /// Newest first; a version that doesn't open has no item.
    pub versions: Vec<Version>,
}

pub struct Version {
    pub id: String,
    pub revision_date: Option<String>,
    pub saved_by: serde_json::Value,
    pub item: Option<Item>,
}

impl App {
    pub fn open(store: Store, secrets: Box<dyn SecretStore>) -> App {
        let device = store.clone();
        App::open_in("", store, device, secrets)
    }

    /// One account of several (accounts.rs): `id` is its own on this device,
    /// `store` its folder, and `device` the app's, for what's the device's.
    pub fn open_in(id: &str, store: Store, device: Store, secrets: Box<dyn SecretStore>) -> App {
        let settings = store.settings();
        let server = settings
            .as_ref()
            .and_then(|s| Server::new(&s.server, Device::this_one(&s.device_identifier)).ok());
        let preferences = store.preferences();
        if let Some(dir) = store.dir() {
            crate::icons::forget_kept(dir);
        }
        App {
            personal: Default::default(),
            id: id.to_owned(),
            store,
            device,
            install_identifier: None,
            secrets,
            settings,
            server,
            session: None,
            pending: None,
            sign_ins: 0,
            sign_in_ended: false,
            locks: 0,
            asking: None,
            sso: None,
            sso_for: None,
            sso_signed_in: None,
            vault: None,
            agent: None,
            preferences,
            policy: LockPolicy::default(),
            generator_policy: GeneratorPolicy::default(),
            uploads: Vec::new(),
            send_policy: crate::send::SendPolicy::default(),
            unfinished_sends: Vec::new(),
            reprompted: None,
            grant: 0,
            autolock: AutoLock::new(Instant::now(), SystemTime::now()),
            history: None,
            saved_here: None,
            generated: None,
            generator_history: Vec::new(),
            typed: None,
            icons: crate::icons::Cache::default(),
            icon_session: 0,
            sign_in_requests: None,
            confirmed: None,
            beside: false,
            pick_by: None,
            own_health: None,
            own_health_unheard: false,
            own_health_seen_by: Vec::new(),
            own_weak: Default::default(),
            told_agent: false,
            agent_removals: Vec::new(),
            opened_with_pin: false,
            export_confirmed: None,
            pending_import: None,
            recovery_tried: false,
            unchecked_master_password: None,
            check_generation: 0,
            entering_with: None,
            measured: None,
            policy_line: None,
            extras: None,
            check_taken_over: None,
            master_password_check: None,
            check_unsaved: false,
            pending_checks: None,
            activity_tried: None,
            activity_sending: None,
        }
    }

    /// An app for no account: signed out, with nothing kept and nowhere to
    /// keep anything (`Store::none`). What a call for an account that isn't
    /// on this device sees (accounts.rs).
    pub fn nobody() -> App {
        App::open_in(
            "",
            Store::none(),
            Store::none(),
            Box::new(crate::secrets::MemorySecretStore::default()),
        )
    }

    /// This account's own id on this device (accounts.rs).
    pub fn id(&self) -> &str {
        &self.id
    }

    /// The server and email signed in to (or being signed in to).
    pub fn account(&self) -> Option<(&str, &str)> {
        self.settings
            .as_ref()
            .map(|s| (s.server.as_str(), s.email.as_str()))
    }

    /// Opened beside the app by another process (iOS's AutoFill extension):
    /// it never syncs (`sync`).
    pub(crate) fn read_beside(&mut self) {
        self.beside = true;
    }

    /// The device identifier a sign-in uses when this account has none kept.
    pub fn use_install_identifier(&mut self, identifier: &str) {
        self.install_identifier = Some(identifier.to_owned());
    }

    /// Whether a sign-in waits for its second step (`finish_sign_in`), for
    /// the new-device check (`new_device_status`), for another device's
    /// approval (`device_sign_in_status`), or for a single sign-on's answer
    /// or the master password after it.
    pub fn signing_in(&self) -> bool {
        self.pending.is_some()
            || self.asking.is_some()
            || self.sso.is_some()
            || self.sso_signed_in.is_some()
    }

    /// The sign-in that waits, by its number among those started: how the
    /// screens tell the one an answer is about from a newer one.
    pub fn waiting_sign_in(&self) -> Option<u32> {
        self.signing_in().then_some(self.sign_ins)
    }

    /// Whether a request to sign in with a device waits for its answer
    /// (`device_sign_in_status`).
    pub fn asking_device(&self) -> bool {
        self.asking.is_some()
    }

    /// Gives up on a sign-in waiting for its second step, or for another
    /// device's approval (whose private key goes with it): the account is
    /// as it was kept (its server and email as on this device).
    pub fn cancel_sign_in(&mut self) {
        self.personal.signing_up = false;
        self.pending = None;
        self.asking = None;
        self.entering_with = None;
        self.forget_sso();
        self.settings = self.store.settings();
        self.server = self
            .settings
            .as_ref()
            .and_then(|s| Server::new(&s.server, Device::this_one(&s.device_identifier)).ok());
    }

    /// Whether this account has a vault kept on this device (it's signed
    /// in, locked or not).
    pub fn has_vault(&self) -> bool {
        self.store.has_sync()
    }

    /// The account's id on its server, from the open vault or the kept sync.
    pub fn user_id_kept(&self) -> Option<String> {
        self.user_id().ok()
    }

    /// Talks to the agent at `address`, which must be the program at `program` (tests).
    pub fn use_agent_at(&mut self, address: PathBuf, program: PathBuf) {
        self.agent = Some((address, program));
    }

    pub fn state(&self) -> State {
        match (&self.settings, &self.vault, self.store.has_sync()) {
            (Some(s), Some(_), _) => State::Unlocked {
                server: s.server.clone(),
                email: s.email.clone(),
            },
            (Some(s), None, true) => State::Locked {
                server: s.server.clone(),
                email: s.email.clone(),
            },
            (s, _, _) => State::SignedOut {
                server: s.as_ref().map(|s| s.server.clone()),
                email: s.as_ref().map(|s| s.email.clone()),
            },
        }
    }

    pub fn vault(&self) -> Option<&Vault> {
        self.vault.as_ref()
    }

    /// Makes an account on the server (docs/core.md, "Making an account"),
    /// then signs in to it, as `sign_in`. Slow: the master key twice, and a
    /// new RSA key pair (`register` takes one made beforehand, away from the
    /// app).
    pub fn sign_up(
        &mut self,
        server_url: &str,
        email: &str,
        name: Option<&str>,
        password: &str,
    ) -> Result<Step> {
        // A server address that can't be used, or that isn't a PassBundle
        // server's, is refused before the slow part.
        Server::new(server_url, Device::this_one(&Device::new_identifier()))?.check()?;
        let account = crate::signup::NewAccount::make(email, name, password)?;
        self.register(server_url, &account, password)
    }

    /// Sends a new account to the server, then signs in to it with the
    /// settings it was made with (not what the server says now). Once the
    /// server has it, a failure says so (`Error::AccountMade`): signing in
    /// is what's left, not making it again.
    pub fn register(
        &mut self,
        server_url: &str,
        account: &crate::signup::NewAccount,
        password: &str,
    ) -> Result<Step> {
        let identifier = self.device_identifier();
        let server = Server::new(server_url, Device::this_one(&identifier))?;
        server.register(account)?;
        let prelogin = Prelogin::of(&account.kdf);
        self.sign_in_as(
            server_url,
            server,
            identifier,
            &prelogin,
            &account.email,
            password,
        )
        .map_err(|e| Error::AccountMade {
            sure: true,
            why: Box::new(e),
        })
    }

    /// One identifier per install, whichever account signs in: this
    /// account's, or the install's (accounts.rs), or a new one.
    pub(crate) fn device_identifier(&self) -> String {
        self.settings
            .as_ref()
            .map(|s| s.device_identifier.clone())
            .or_else(|| self.install_identifier.clone())
            .unwrap_or_else(Device::new_identifier)
    }

    /// Signs in to a server: the vault comes down, is kept, and opens.
    pub fn sign_in(&mut self, server_url: &str, email: &str, password: &str) -> Result<Step> {
        let identifier = self.device_identifier();
        let server = Server::new(server_url, Device::this_one(&identifier))?;
        let prelogin = server.prelogin(email)?;
        self.sign_in_as(server_url, server, identifier, &prelogin, email, password)
    }

    fn sign_in_as(
        &mut self,
        server_url: &str,
        server: Server,
        identifier: String,
        prelogin: &Prelogin,
        email: &str,
        password: &str,
    ) -> Result<Step> {
        self.start_signing_in();
        // Kept only once the first step goes through.
        let entering = Entering::of(password, email);
        let (kept_server, kept_email) = (
            server_url.trim().trim_end_matches('/').to_owned(),
            normalize_email(email),
        );
        // What this device was given when it last signed in to the account,
        // kept by its server and email whether or not the account is on
        // this device now: so it isn't new to the account again.
        let remembered = self
            .secrets
            .get_secret(Secret::DeviceToken, &kept_server, &kept_email);
        let signed_in = server.sign_in_remembered(prelogin, email, password, remembered)?;
        self.entering_with = Some(entering);
        self.settings = Some(Settings {
            server: kept_server,
            email: kept_email,
            kdf: prelogin.kdf,
            kdf_iterations: prelogin.kdf_iterations,
            kdf_memory: prelogin.kdf_memory,
            kdf_parallelism: prelogin.kdf_parallelism,
            device_identifier: identifier,
        });
        self.server = Some(server);
        match signed_in {
            SignIn::Done(session) => self.signed_in(session),
            SignIn::NeedsTwoFactor(pending) | SignIn::NeedsApproval(pending) => {
                self.pending = Some(pending);
                self.waiting_step()
            }
        }
    }

    /// Asks to sign in with a device (device_signin.rs; DESIGN.md in the
    /// meta repo, "Our apps asking"): the KDF settings first, as a password
    /// sign-in has them, so the master password unlocks later; then, only on
    /// a device that has signed in to the account before, a new key pair and
    /// access code, and the request. Its phrase, for the person to compare
    /// on the approving device; then ask how it stands every few seconds
    /// (`device_sign_in_status`). Asking again (the screen's "Resend") sends
    /// a new request, which replaces this one, and drops its key.
    pub fn sign_in_with_device(&mut self, server_url: &str, email: &str) -> Result<Step> {
        let identifier = self.device_identifier();
        let server = Server::new(server_url, Device::this_one(&identifier))?;
        let prelogin = server.prelogin(email)?;
        crate::kdf::Kdf::from_prelogin(&prelogin)?;
        if !server.known_device(email)? {
            return Err(device_signin::NOT_KNOWN_HERE);
        }
        self.start_signing_in();
        let asking = device_signin::Asking::start(&server, email)?;
        let request = asking.request(Instant::now());
        self.asking = Some(AskingHere {
            settings: Settings {
                server: server_url.trim().trim_end_matches('/').to_owned(),
                email: normalize_email(email),
                kdf: prelogin.kdf,
                kdf_iterations: prelogin.kdf_iterations,
                kdf_memory: prelogin.kdf_memory,
                kdf_parallelism: prelogin.kdf_parallelism,
                device_identifier: identifier,
            },
            server,
            asking,
        });
        Ok(Step::DeviceSignIn(request))
    }

    /// How the request to sign in with a device stands now, asked every few
    /// seconds while it waits (the core asks the server only every 5
    /// seconds, then 10: device_signin.rs). Once it's approved, the core
    /// opens the user key, signs in with the approval, and opens the vault
    /// with it (`Done`), or two-step login follows (`TwoFactor`). A denial,
    /// the 15 minutes, a key that doesn't open this account, or an approval
    /// the server won't sign in with ends it, and says so (`DeviceSignIn`
    /// with that status); so does any other refusal of the sign-in (an
    /// organization's rules), as an error. Whatever ends it drops its private
    /// key. Offline, it waits, and signs in once the server can be reached.
    pub fn device_sign_in_status(&mut self) -> Result<Step> {
        self.device_sign_in_status_at(Instant::now())
    }

    pub(crate) fn device_sign_in_status_at(&mut self, now: Instant) -> Result<Step> {
        let here = self.asking.as_mut().ok_or(Error::SignedOut)?;
        let user_key = match here.asking.ask_at(&here.server, now)? {
            device_signin::Next::Waiting => {
                return Ok(Step::DeviceSignIn(here.asking.request(now)))
            }
            device_signin::Next::Ended(status) => return Ok(self.device_sign_in_ended(status, now)),
            device_signin::Next::Approved(user_key) => user_key,
        };
        let (request, access_code, email) = here.asking.proof();
        let remembered = self.secrets.get_secret(
            Secret::DeviceToken,
            &here.settings.server,
            &here.settings.email,
        );
        let mut pending =
            PendingSignIn::approved(email, request, access_code, user_key.clone(), remembered);
        match here.server.send_sign_in(&mut pending, None, None) {
            // Not reached: tried again at the next ask, without asking the
            // server for the answer again.
            Err(e) if e.offline() => {
                here.asking.keep_approved(user_key);
                Err(e)
            }
            Err(e) if e == device_signin::BAD_KEY => {
                Ok(self.device_sign_in_ended(device_signin::Status::BadKey, now))
            }
            Err(e) if e == device_signin::UNUSABLE => {
                Ok(self.device_sign_in_ended(device_signin::Status::Unusable, now))
            }
            Err(e) => {
                // An organization's rules, or the server's own refusal: said
                // where a password sign-in says it.
                self.asking = None;
                Err(e)
            }
            Ok(next) => {
                let here = self.asking.take().expect("asked above");
                self.settings = Some(here.settings);
                self.server = Some(here.server);
                match next {
                    Next::Done(session) => self.signed_in(session),
                    Next::TwoFactor | Next::NewDevice => {
                        self.pending = Some(pending);
                        self.waiting_step()
                    }
                    // Only a single sign-on's code is answered so (server.rs).
                    Next::Sso(_) => Err(Error::Malformed("a single sign-on's answer".into())),
                }
            }
        }
    }

    /// A request to sign in with a device ended as `status`: its key and
    /// code are dropped, and the screens hear how it ended.
    fn device_sign_in_ended(&mut self, status: device_signin::Status, now: Instant) -> Step {
        let ended = self
            .asking
            .take()
            .map(|here| here.asking.request_as(status, now));
        Step::DeviceSignIn(ended.unwrap_or(device_signin::Request {
            email: String::new(),
            fingerprint: String::new(),
            status,
            left: 0,
        }))
    }

    /// What a sign-in waits for now, as the server last said: two-step
    /// login or the new-device check. A device token the server answered
    /// with two-step login instead is forgotten, as upstream's apps do.
    fn waiting_step(&mut self) -> Result<Step> {
        let pending = self.pending.as_mut().ok_or(Error::SignedOut)?;
        if std::mem::take(&mut pending.forget_remembered) {
            let kept = if pending.is_sso() {
                self.sso_for.clone().map(|f| (f.server, f.email))
            } else {
                self.settings
                    .as_ref()
                    .map(|s| (s.server.clone(), s.email.clone()))
            };
            if let Some((server, email)) = kept {
                self.secrets
                    .forget_secret(Secret::DeviceToken, &server, &email);
            }
        }
        Ok(match pending.check() {
            Some(check) => Step::NewDevice(check.clone()),
            None => Step::TwoFactor(pending.offer.clone()),
        })
    }

    /// Where a waiting sign-in got to after the server's answer.
    fn next_step(&mut self, next: Result<Next>) -> Result<Step> {
        let next = match next {
            Ok(next) => next,
            // A single sign-on's code is never sent again once the server
            // refused it, other than as a wrong second step: it's used up.
            Err(e) => {
                if self.pending.as_ref().is_some_and(PendingSignIn::is_sso)
                    && e != Error::WrongCode
                    && !matches!(e, Error::Network { .. })
                {
                    self.pending = None;
                    self.forget_sso();
                }
                return Err(e);
            }
        };
        match next {
            Next::Done(session) => {
                self.pending = None;
                self.signed_in(session)
            }
            Next::Sso(signed_in) => {
                self.pending = None;
                let email = signed_in.email().to_owned();
                self.sso_signed_in = Some(signed_in);
                Ok(Step::MasterPassword(email))
            }
            Next::TwoFactor | Next::NewDevice => self.waiting_step(),
        }
    }

    /// Forgets a single sign-on: started, or waiting for the master password.
    fn forget_sso(&mut self) {
        self.sso = None;
        self.sso_for = None;
        self.sso_signed_in = None;
    }

    /// Starts a single sign-on with an organization's SSO identifier
    /// (sso.rs; DESIGN.md in the meta repo, "In the desktop and phone
    /// apps"): the identifier is checked on the device and by the server,
    /// then the sign-in's verifier, state, and (on a computer) listener are
    /// made, and the address for the browser comes back. `email` is the one
    /// typed: which account this is, until the server says.
    pub fn start_sso(
        &mut self,
        server_url: &str,
        email: &str,
        identifier: &str,
    ) -> Result<SsoStart> {
        if email.trim().is_empty() {
            return Err(Error::Sso(sso::EMAIL_FIRST));
        }
        let identifier = sso::identifier(identifier)?;
        let device_identifier = self.device_identifier();
        let server = Server::new(server_url, Device::this_one(&device_identifier))?;
        server.sso_prevalidate(&identifier)?;
        let started = sso::Started::here(&identifier)?;
        self.start_sso_with(server_url, server, device_identifier, email, started)
    }

    /// `start_sso` with a sign-in made already, on a server for this
    /// device's identifier: for tests, which choose a phone's sign-in on a
    /// computer (`sso::Started::on_a_phone`).
    pub fn start_sso_with(
        &mut self,
        server_url: &str,
        server: Server,
        device_identifier: String,
        email: &str,
        started: sso::Started,
    ) -> Result<SsoStart> {
        self.start_signing_in();
        let start = SsoStart {
            url: started.authorize_url(server.base(), server.client_id()),
            listens: started.listens(),
        };
        self.server = Some(server);
        self.sso_for = Some(SsoFor {
            server: server_url.trim().trim_end_matches('/').to_owned(),
            email: normalize_email(email),
            device_identifier,
        });
        self.sso = Some(started);
        Ok(start)
    }

    /// The computer's listener for the single sign-on started here, for its
    /// wait, which happens without the app (ffi.rs), once.
    pub fn sso_wait(&mut self) -> Result<SsoWait> {
        let started = self.sso.as_mut().ok_or(Error::Sso(sso::NOT_STARTED))?;
        let listener = started
            .take_listener()
            .ok_or(Error::Sso(sso::NOT_STARTED))?;
        Ok(SsoWait {
            listener,
            state: Zeroizing::new(started.state().to_owned()),
            until: started.until,
        })
    }

    /// The single sign-on's answer, as the computer's wait got it: its code,
    /// redeemed, or why there's none (Cancel, the time up), which ends it.
    pub fn finish_sso(&mut self, waited: Result<Zeroizing<String>>) -> Result<Step> {
        match waited {
            Ok(code) => self.redeem_sso(code),
            Err(e) => {
                self.forget_sso();
                Err(e)
            }
        }
    }

    /// The single sign-on's answer as a phone hands it back: the link,
    /// checked to be this sign-in's (sso.rs), then redeemed. An empty link
    /// is a browser closed without one, which ends it.
    pub fn finish_sso_link(&mut self, link: &str) -> Result<Step> {
        if link.trim().is_empty() {
            self.forget_sso();
            return Err(Error::Sso(sso::CANCELED));
        }
        let started = self.sso.as_ref().ok_or(Error::Sso(sso::NOT_STARTED))?;
        // A computer's sign-in comes back to its listener, never as a link.
        if started.listens() {
            return Err(Error::Sso(sso::ANOTHER_SIGN_IN));
        }
        let code = started.code_from_link(link)?;
        self.redeem_sso(code)
    }

    /// Redeems the single sign-on's code, once: the sign-in is used up
    /// whatever the server says, though two-step login may follow with it.
    fn redeem_sso(&mut self, code: Zeroizing<String>) -> Result<Step> {
        let started = self.sso.take().ok_or(Error::Sso(sso::NOT_STARTED))?;
        let to = self.sso_for.clone().ok_or(Error::Sso(sso::NOT_STARTED))?;
        let server = self.server.as_ref().ok_or(Error::SignedOut)?;
        let remembered = self
            .secrets
            .get_secret(Secret::DeviceToken, &to.server, &to.email);
        let mut pending = server.sso_sign_in(&to.email, started.redeem(code), remembered);
        let next = server.send_sign_in(&mut pending, None, None);
        self.pending = Some(pending);
        self.next_step(next)
    }

    /// The master password after a single sign-on: it opens the account key
    /// on this device, and then it's an ordinary sign-in (the session and
    /// refresh token kept, the vault synced and opened). A wrong one can be
    /// tried again.
    pub fn unlock_after_sso(&mut self, password: &str) -> Result<Step> {
        let signed_in = self
            .sso_signed_in
            .as_ref()
            .ok_or(Error::Sso(sso::NOT_STARTED))?;
        let session = signed_in.unlock(password)?;
        let to = self.sso_for.take().ok_or(Error::Sso(sso::NOT_STARTED))?;
        let signed_in = self.sso_signed_in.take().expect("checked above");
        let prelogin = signed_in.prelogin();
        self.settings = Some(Settings {
            server: to.server,
            email: signed_in.email().to_owned(),
            kdf: prelogin.kdf,
            kdf_iterations: prelogin.kdf_iterations,
            kdf_memory: prelogin.kdf_memory,
            kdf_parallelism: prelogin.kdf_parallelism,
            device_identifier: to.device_identifier,
        });
        self.entering_with = Some(Entering::of(password, signed_in.email()));
        self.signed_in(session)
    }

    /// How the new-device check holding this sign-in stands now (asked
    /// every 3 seconds while it waits): waiting, denied, or ended, with what
    /// a code by email can do. Once it's approved, the sign-in finishes with
    /// the check's token, and this is `Done`.
    pub fn new_device_status(&mut self) -> Result<Step> {
        let (Some(server), Some(pending)) = (&self.server, &mut self.pending) else {
            return Err(Error::SignedOut);
        };
        server.new_device_status(pending)?;
        match pending.check().map(|c| c.status) {
            Some(new_device::Status::Approved) => {
                let token = pending
                    .check
                    .as_ref()
                    .map(|held| held.token.clone())
                    .ok_or(Error::SignedOut)?;
                let next = server.send_sign_in(pending, None, Some(token.as_str()));
                self.next_step(next)
            }
            Some(_) => self.waiting_step(),
            None => Err(Error::SignedOut),
        }
    }

    /// "Email me a code" (or, with devices that can approve, "Can't use
    /// your other devices?"), for the sign-in the new-device check holds.
    pub fn new_device_email(&mut self) -> Result<Step> {
        let (Some(server), Some(pending)) = (&self.server, &mut self.pending) else {
            return Err(Error::SignedOut);
        };
        server.new_device_email(pending)?;
        self.waiting_step()
    }

    /// Finishes the sign-in the new-device check holds with the code sent
    /// by email (8 digits, checked first). A wrong one can be tried again.
    pub fn finish_new_device_with_code(&mut self, code: &str) -> Result<Step> {
        let code = new_device::email_code(code)?;
        let (Some(server), Some(pending)) = (&self.server, &mut self.pending) else {
            return Err(Error::SignedOut);
        };
        if pending.check.is_none() {
            return Err(Error::SignedOut);
        }
        let next = server.send_sign_in(pending, None, Some(&code));
        self.next_step(next)
    }

    /// Two-step login's second step with a code: an authenticator app's, an
    /// emailed one, a YubiKey's, or a recovery code (two_step.rs). A wrong
    /// code can be tried again. Duo and a security key have their own
    /// (`finish_with_duo`, `finish_with_key`).
    pub fn finish_sign_in(&mut self, provider: u8, code: &str, remember: bool) -> Result<Step> {
        let code = match provider {
            two_step::AUTHENTICATOR | two_step::EMAIL => code.trim().to_owned(),
            two_step::YUBIKEY => two_step::yubikey_otp(code)?,
            two_step::RECOVERY_CODE => two_step::recovery_code(code)?,
            _ => {
                return Err(Error::TwoStep(
                    "PassBundle can't finish that kind of two-step login with a code.",
                ))
            }
        };
        let finished = self.finish_second_step(provider, code, remember);
        match (provider, finished) {
            (two_step::RECOVERY_CODE, Err(Error::WrongCode)) => Err(Error::TwoStep(
                "That recovery code isn't right. Check it, or use another way to sign in.",
            )),
            (two_step::YUBIKEY, Err(Error::WrongCode)) => Err(Error::TwoStep(
                "That YubiKey code didn't work. Touch your YubiKey again, or use another way to sign in.",
            )),
            (_, finished) => finished,
        }
    }

    fn finish_second_step(&mut self, provider: u8, code: String, remember: bool) -> Result<Step> {
        let (Some(server), Some(pending)) = (&self.server, &mut self.pending) else {
            return Err(Error::SignedOut);
        };
        let next = server.send_sign_in(
            pending,
            Some(&TwoFactor {
                provider,
                code,
                remember,
            }),
            None,
        )?;
        match next {
            // Two-step login again: the code wasn't right.
            Next::TwoFactor => Err(Error::WrongCode),
            next => self.next_step(Ok(next)),
        }
    }

    /// What the server offers now, new from it when what this sign-in has
    /// is spent or old (`fresh_for`). A sign-in that went through meanwhile
    /// (two-step login turned off elsewhere) finishes, and where it got to
    /// comes back instead.
    fn fresh_offer(&mut self, fresh_for: Duration) -> Result<Fresh> {
        let (Some(server), Some(pending)) = (&self.server, &mut self.pending) else {
            return Err(Error::SignedOut);
        };
        if pending.spent || pending.offered_at.elapsed() > fresh_for {
            let renewed = server.renew_offer(pending);
            match renewed {
                Ok(Some(next)) => return self.next_step(Ok(next)).map(Fresh::Went),
                Ok(None) => {}
                Err(e) => return self.next_step(Err(e)).map(Fresh::Went),
            }
        }
        self.pending
            .as_ref()
            .map(|p| Fresh::Offer(p.offer.clone()))
            .ok_or(Error::SignedOut)
    }

    /// Duo's Universal Prompt address for this sign-in, for the browser:
    /// a new one unless the server made this one in the last minute (Duo
    /// gives a sign-in five minutes), or `SignedIn` if the sign-in went
    /// through without it.
    pub fn duo_address(&mut self) -> Result<Prepared<String>> {
        let offer = match self.fresh_offer(Duration::from_secs(60))? {
            Fresh::Offer(offer) => offer,
            Fresh::Went(step) => return Ok(Prepared::SignedIn(step)),
        };
        let duo = offer.duo.ok_or(Error::TwoStep(
            "The server doesn't offer Duo for this account now. Use another way to sign in.",
        ))?;
        Ok(Prepared::Ready(duo.url))
    }

    /// Two-step login's second step with Duo: its answer as the browser
    /// hands it back (two_step.rs, `Duo::token`).
    pub fn finish_with_duo(&mut self, link: &str, remember: bool) -> Result<Step> {
        let duo = self
            .pending
            .as_ref()
            .and_then(|p| p.offer.duo.clone())
            .ok_or(Error::TwoStep(
                "That Duo answer was for another sign-in. Continue with Duo again.",
            ))?;
        let token = duo.token(link)?;
        match self.finish_second_step(two_step::DUO, token, remember) {
            Err(Error::WrongCode) => Err(Error::TwoStep(
                "Duo didn't let this sign-in through. Continue with Duo to try again.",
            )),
            finished => finished,
        }
    }

    /// The security key request for this sign-in (security_key), with a new
    /// challenge if the last was tried or is a few minutes old, or
    /// `SignedIn` if the sign-in went through without it.
    pub fn security_key_request(&mut self) -> Result<Prepared<SecurityKeyRequest>> {
        let offer = match self.fresh_offer(Duration::from_secs(240))? {
            Fresh::Offer(offer) => offer,
            Fresh::Went(step) => return Ok(Prepared::SignedIn(step)),
        };
        let server = self.server.as_ref().ok_or(Error::SignedOut)?;
        let options = offer.security_key.ok_or(Error::TwoStep(
            "The server doesn't offer a security key for this account now. Use another way to sign in.",
        ))?;
        SecurityKeyRequest::new(&options, server.base()).map(Prepared::Ready)
    }

    /// Two-step login's second step with a security key's answer to
    /// `request`, checked first (security_key::webauthn).
    pub fn finish_with_key(
        &mut self,
        request: &SecurityKeyRequest,
        answer: &KeyAnswer,
        remember: bool,
    ) -> Result<Step> {
        let token = request.token(answer)?;
        match self.finish_second_step(two_step::SECURITY_KEY, token, remember) {
            Err(Error::WrongCode) => Err(Error::TwoStep(
                "The server didn't take the security key's answer. Try again, or use another way to sign in.",
            )),
            finished => finished,
        }
    }

    /// Asks the server to email the code, for a sign-in waiting on one.
    pub fn send_email_code(&self) -> Result<()> {
        let (Some(server), Some(pending)) = (&self.server, &self.pending) else {
            return Err(Error::SignedOut);
        };
        server.send_email_code(pending)
    }

    fn signed_in(&mut self, mut session: Session) -> Result<Step> {
        // Here only while this goes through: anything below that fails
        // leaves nothing of the master password behind.
        let entering = self.entering_with.take();
        let settings = self.settings.as_ref().expect("set before signing in");
        // What the server gave this device to show next time: kept before
        // anything else, so a sign-in that stops part way still has it.
        if let Some(token) = session.device_token.take() {
            self.secrets.keep_secret(
                Secret::DeviceToken,
                &settings.server,
                &settings.email,
                &token,
            );
        }
        self.store.save_settings(settings)?;
        keep_refresh_token(&*self.secrets, &self.store, settings, &session);
        let signing_up = std::mem::take(&mut self.personal.signing_up);
        let signing_hash = session.signing_hash.take();
        let recovered = session.recovered.take();
        self.session = Some(session);
        // Signing in is an unlock too: account recovery gets its try.
        self.recovery_tried = false;
        // The sync has the policies the master password is held to.
        self.measured = entering.as_ref().map(|e| e.measured);
        if let Err(e) = self.sync() {
            self.measured = None;
            return Err(e);
        }
        if signing_up {
            if let Some(hash) = &signing_hash {
                self.setup_after_signup(hash.clone());
            }
        }
        self.personal.signing_hash = signing_hash;
        self.keep_recovered(recovered);
        self.autolock = AutoLock::new(Instant::now(), SystemTime::now());
        // With the master password (not a device's approval or single
        // sign-on without one): a check that waits is asked now.
        self.entered_with_master_password(entering.map(|e| e.hash));
        Ok(Step::Done)
    }

    /// Unlocks the vault kept on this device, without the network. The kept
    /// refresh token, if any, lets `sync` bring it up to date afterwards.
    pub fn unlock(&mut self, password: &str) -> Result<()> {
        let settings = self.settings.as_ref().ok_or(Error::SignedOut)?;
        let text = self.store.sync().ok_or(Error::SignedOut)?;
        let sync = Sync::from_json(&text)?;
        let (key, master) =
            crate::vault::user_key_from_password(&sync, &settings.prelogin(), password)?;
        self.opened(Vault::open(&sync, key)?);
        if !self.beside {
            self.personal.signing_hash = Some(Zeroizing::new(master.login_hash(password)));
        }
        // The master password, typed and right: wrong PINs before it no
        // longer count (app/pin.rs). Never from beside the app.
        if !self.beside {
            crate::pin::clear_tries(&self.store);
        }
        self.measured = Some(Measured::of(password, &self.email()));
        self.hold_to_policy(&text);
        self.entered_with_master_password(Some(crate::pwned_passwords::Hash::of(password)));
        Ok(())
    }

    /// The account's email, as this device has it.
    fn email(&self) -> String {
        self.settings
            .as_ref()
            .map(|s| s.email.clone())
            .unwrap_or_default()
    }

    /// Holds the master password that opened the vault to the organizations'
    /// policy with "enforce on sign-in", as `text`, a sync, has it
    /// (master_password_policy.rs; DESIGN.md in the meta repo, "Business
    /// rules in our apps"): at an unlock the kept sync, so offline too, and
    /// then the first sync after it, or a sign-in's. One that doesn't meet
    /// it still opens the vault, and the app asks for a new one in its place
    /// (`master_password_line`), on this device until it's changed, whatever
    /// unlocks it next. Nothing here judges a PIN, biometrics, or another
    /// device's approval, which have no master password to look at.
    fn hold_to_policy(&mut self, text: &str) {
        let Some(measured) = self.measured else {
            return;
        };
        if self.beside {
            return;
        }
        let Ok(sync) = serde_json::from_str::<serde_json::Value>(text) else {
            return;
        };
        self.policy_line = MasterPasswordPolicy::line(&sync, Some(&measured));
        match (&self.policy_line, sync["profile"]["key"].as_str()) {
            (Some(_), Some(key)) => {
                // Not kept: it's said now, and at the next unlock with the
                // master password again.
                let _ = self
                    .store
                    .write(master_password_policy::WEAK, &crate::pin::made_for(key));
            }
            _ => self.store.remove(master_password_policy::WEAK),
        }
    }

    /// Why the master password has to be changed before the vault opens,
    /// naming the organizations that ask and what's missing, as `sync`, the
    /// kept one, has their policy: what this unlock found (`hold_to_policy`),
    /// or that an unlock before it did. None once a new master password is
    /// set, here or anywhere, or no organization enforces its policy any
    /// more.
    fn master_password_line(&self, sync: &serde_json::Value) -> Option<String> {
        if !MasterPasswordPolicy::enforced(sync) {
            return None;
        }
        self.policy_line.clone().or_else(|| {
            let key = sync["profile"]["key"].as_str()?;
            let weak = self.store.read(master_password_policy::WEAK)?;
            if weak != crate::pin::made_for(key) {
                return None;
            }
            MasterPasswordPolicy::line(sync, None)
        })
    }

    /// Checks for the accounts made on this device that aren't signed in
    /// yet (`Accounts`, pending_checks.rs).
    pub(crate) fn use_pending_checks(&mut self, pending: crate::pending_checks::PendingChecks) {
        self.pending_checks = Some(pending);
    }

    /// The master password's check as this app knows it: the disk's, or
    /// what's changed since that the disk didn't take, which is written again
    /// now. A file that can't be read leaves what was known.
    fn check_state(&mut self) -> crate::store::MasterPasswordCheck {
        if self.check_unsaved {
            if let Some(check) = self.master_password_check {
                self.check_unsaved = self.store.save_master_password_check(&check).is_err();
                self.check_saved();
                return check;
            }
        }
        match self.store.read_master_password_check() {
            Ok(check) => {
                self.master_password_check = Some(check);
                check
            }
            Err(_) => self.master_password_check.unwrap_or_default(),
        }
    }

    /// Keeps the check, on the disk if it takes it, and in any case here
    /// until it does (`check_state`).
    fn set_check_state(&mut self, check: crate::store::MasterPasswordCheck) {
        self.master_password_check = Some(check);
        self.check_unsaved = self.store.save_master_password_check(&check).is_err();
        self.check_saved();
    }

    /// Once the disk has the account's own check, the device's check taken
    /// over for it (`check_taken_over`) goes, so it's never taken over again.
    fn check_saved(&mut self) {
        if self.check_unsaved {
            return;
        }
        let Some(taken) = self.check_taken_over.take() else {
            return;
        };
        let still = self
            .settings
            .as_ref()
            .is_some_and(|s| s.server == taken.0 && s.email == taken.1);
        if let (true, Some(pending)) = (still, &self.pending_checks) {
            pending.remove(&taken.0, &taken.1);
        }
    }

    /// A master password set here that couldn't be checked against leaked
    /// passwords when it was (password_rules.rs, pwned_passwords.rs): the
    /// next unlock with it asks again, starting with this one. Only that it
    /// waits is kept, never anything of it.
    pub fn master_password_unchecked(&mut self, password: &str) {
        let mut check = self.check_state();
        check.unchecked = true;
        self.set_check_state(check);
        if !self.beside {
            self.check_generation += 1;
            self.unchecked_master_password = Some(crate::pwned_passwords::Hash::of(password));
        }
    }

    /// A sign-in or an unlock with the master password went through: a
    /// check made on this device for this account before it was here
    /// (pending_checks.rs) becomes its own, and one that waits is asked once
    /// in this unlock (`master_password_to_check`). The "do you still
    /// remember it" clock starts again from it.
    fn entered_with_master_password(&mut self, hash: Option<crate::pwned_passwords::Hash>) {
        let Some(hash) = hash else {
            return;
        };
        if self.beside {
            return;
        }
        self.remembered_with_master_password();
        let account = self
            .settings
            .as_ref()
            .map(|s| (s.server.clone(), s.email.clone()));
        let mut check = self.check_state();
        let pending = self.pending_checks.clone();
        if let (Some(account), Some(pending)) = (account, &pending) {
            // Taken over once: what's been answered since, even only in
            // memory, isn't made to wait again.
            if self.check_taken_over.as_ref() != Some(&account)
                && pending.contains(&account.0, &account.1)
            {
                check.unchecked = true;
                // The device's goes once the account's own is kept
                // (`check_saved`), now or when the disk takes it.
                self.check_taken_over = Some(account);
                self.set_check_state(check);
            }
        }
        if check.unchecked {
            self.check_generation += 1;
            self.unchecked_master_password = Some(hash);
        }
    }

    /// The hash to ask about, once per unlock with the master password,
    /// while its check waits, and which unlock it's for; not kept here after
    /// this. None when there's nothing to ask.
    pub fn master_password_to_check(&mut self) -> Option<(crate::pwned_passwords::Hash, u64)> {
        self.unchecked_master_password
            .take()
            .map(|hash| (hash, self.check_generation))
    }

    /// What the service answered for the unlock `generation`: once it has,
    /// the master password isn't asked about again, and one it has seen is
    /// said over the vault (`master_password_leaked`). No answer leaves it
    /// for the next unlock, and an answer for an earlier unlock than the
    /// latest is let go.
    pub fn master_password_checked(
        &mut self,
        seen: std::result::Result<u64, crate::pwned_passwords::Unanswered>,
        generation: u64,
    ) {
        if generation != self.check_generation {
            return;
        }
        if let Ok(seen) = seen {
            if self.check_state().unchecked {
                self.set_check_state(crate::store::MasterPasswordCheck {
                    unchecked: false,
                    leaked: seen > 0,
                });
            }
        }
    }

    /// Whether the vault says "Your master password is in a list of leaked
    /// passwords. Change it." (password_rules.rs, `LEAKED_LATER`): from the
    /// check at an unlock until it's been said (`master_password_leaked_said`).
    pub fn master_password_leaked(&mut self) -> bool {
        self.check_state().leaked
    }

    /// It's been said: not again, even if the disk doesn't take it now.
    pub fn master_password_leaked_said(&mut self) {
        let mut check = self.check_state();
        check.leaked = false;
        self.set_check_state(check);
    }

    fn opened(&mut self, vault: Vault) {
        self.personal = Default::default();
        let settings = self.settings.as_ref().expect("checked before opening");
        self.session = kept_refresh_token(&*self.secrets, &self.store, settings, vault.user_key())
            .map(|refresh_token| Session {
                recovered: None,
                signing_hash: None,
                access_token: Default::default(),
                refresh_token,
                expires_at: 0,
                user_key: vault.user_key().clone(),
                device_token: None,
            });
        self.vault = Some(vault);
        let kept = self.store.sync();
        self.policy = kept
            .as_deref()
            .map(LockPolicy::from_sync)
            .unwrap_or_default();
        self.generator_policy = kept
            .as_deref()
            .map(GeneratorPolicy::from_sync)
            .unwrap_or_default();
        self.send_policy = kept
            .as_deref()
            .map(crate::send::SendPolicy::from_sync)
            .unwrap_or_default();
        self.autolock = AutoLock::new(Instant::now(), SystemTime::now());
        self.sign_in_ended = false;
        // Whatever opened it; unlocking with a PIN says so afterwards.
        self.opened_with_pin = false;
        // A PIN the organization no longer allows goes at the next unlock,
        // if no sync took it first (app/pin.rs).
        if self.policy.remove_unlock_with_pin && !self.beside {
            crate::pin::forget(&self.store);
        }
    }

    /// How long ago the vault kept here was synced, by its file's time.
    pub fn kept_age(&self) -> Option<std::time::Duration> {
        self.store.sync_age()
    }

    /// The account's id: the open vault's, or the kept sync's.
    fn user_id(&self) -> Result<String> {
        if let Some(vault) = &self.vault {
            return Ok(vault.user_id.clone());
        }
        Ok(
            Sync::from_json(&self.store.sync().ok_or(Error::SignedOut)?)?
                .profile
                .id,
        )
    }

    fn agent(&self) -> Result<Agent> {
        self.agent_target()?.connect()
    }

    /// Which agent to ask about this account, and its id: the bridge reads
    /// it here, then talks to the agent without holding the accounts.
    pub fn agent_target(&self) -> Result<agent::Target> {
        let (address, program) = match &self.agent {
            Some(found) => found.clone(),
            None => Agent::installed()?,
        };
        Ok(agent::Target {
            address,
            program,
            user_id: self.user_id()?,
        })
    }

    /// Whether this account can unlock with Windows Hello or Touch ID here
    /// (docs/core.md, "Unlock with Windows Hello or Touch ID").
    pub fn biometric_status(&self) -> Result<agent::Status> {
        self.agent()?.status()
    }

    /// Turns it on, while unlocked: the agent asks, then keeps the user key
    /// sealed (the same enrollment as the extension's). Returns whether the person agreed.
    pub fn enroll_biometric(&self) -> Result<bool> {
        let (target, key, email) = self.biometric_enrollment()?;
        target.connect()?.enroll(&key, &email)
    }

    /// What turning it on gives the agent: where it is, the user key, and
    /// the email its prompt names. Refused while locked, or opened with a PIN.
    pub fn biometric_enrollment(&self) -> Result<(agent::Target, SymmetricKey, String)> {
        let vault = self.vault.as_ref().ok_or(Error::SignedOut)?;
        if self.opened_with_pin {
            return Err(BIOMETRICS_AFTER_PIN);
        }
        Ok((
            self.agent_target()?,
            vault.user_key().clone(),
            vault.email.clone(),
        ))
    }

    /// Unlocks the kept vault with the user key the agent returns. False if
    /// the person cancelled. A key that no longer opens the vault (the account's
    /// keys changed) turns it off, and the master password is needed.
    pub fn unlock_with_biometric(&mut self) -> Result<bool> {
        let mut agent = self.agent()?;
        let Some(key): Option<SymmetricKey> = agent.unlock()? else {
            return Ok(false);
        };
        match self.unlock_with_key(key) {
            Err(Error::Refused(why)) => {
                let _ = agent.remove();
                Err(Error::Refused(why))
            }
            other => other.map(|()| true),
        }
    }

    /// `unlock_with_key`, with the key the desktop agent gave after Windows
    /// Hello's prompt, started from the reset's own dialog on the lock screen
    /// (the bridge asks the agent without holding the accounts,
    /// `pb_reset_unlock_biometric`): the unlock made for a new master password
    /// from this device (unlocked_reset.rs).
    pub fn unlock_for_reset_with_agent_key(&mut self, key: SymmetricKey) -> Result<()> {
        self.unlock_with_key(key)?;
        self.proven(Unlocked::agent());
        Ok(())
    }

    /// Opens the kept vault with a user key the OS kept for biometric unlock
    /// (the desktop agent's, or a phone's Keystore or Keychain), without the
    /// KDF. A key that no longer opens it (the account's keys changed) is
    /// refused, and the caller turns that unlock off. An ordinary unlock:
    /// only `unlock_for_reset_with_key` is the unlock made for a reset.
    pub fn unlock_with_key(&mut self, key: SymmetricKey) -> Result<()> {
        let text = self.store.sync().ok_or(Error::SignedOut)?;
        match Vault::open(&Sync::from_json(&text)?, key) {
            Ok(vault) => {
                self.opened(vault);
                Ok(())
            }
            Err(Error::Refused(_)) | Err(Error::Damaged(_)) => Err(Error::Refused(
                "that unlock is out of date; use your master password, then turn it on again",
            )),
            Err(e) => Err(e),
        }
    }

    /// `unlock_with_key`, with the key the reset's own prompt gave (a phone's
    /// or the Mac's, saying "Set a new master password"): the unlock made for
    /// a new master password from this device (unlocked_reset.rs).
    pub fn unlock_for_reset_with_key(&mut self, key: SymmetricKey) -> Result<()> {
        self.unlock_with_key(key)?;
        self.proven(Unlocked::Biometric);
        Ok(())
    }

    /// Turns it off (for the extension too: it's one enrollment). On Android
    /// the app's own Keystore key and the user key it sealed go instead, on
    /// iOS the Keychain item, and in the Mac app the user key sealed to the
    /// Secure Enclave (its Swift): this account's, by its id on this device.
    pub fn remove_biometric(&self) -> Result<()> {
        match self.biometric_removal()? {
            Some(target) => target.connect()?.remove(),
            None => Ok(()),
        }
    }

    /// What signing out left for the desktop agent (`sign_out`), taken
    /// once, for the bridge to tell it after it lets go of the accounts
    /// (`agent::remove_all`).
    pub fn take_agent_removals(&mut self) -> Vec<agent::Target> {
        std::mem::take(&mut self.agent_removals)
    }

    /// Tells the desktop agent now what signing out left for it, for
    /// callers that don't hold the app for anything else (the core's tests).
    pub fn run_agent_removals(&mut self) {
        agent::remove_all(self.take_agent_removals());
    }

    /// Turns it off where the device itself keeps it (a phone, or the Mac
    /// app's Swift), or says which agent to tell, for the bridge to tell
    /// without holding the accounts.
    pub fn biometric_removal(&self) -> Result<Option<agent::Target>> {
        #[cfg(target_os = "android")]
        {
            crate::android::remove_biometric(&self.id);
            Ok(None)
        }
        #[cfg(all(any(target_os = "ios", target_os = "macos"), feature = "ffi"))]
        {
            crate::ffi::remove_biometric(&self.id);
            Ok(None)
        }
        #[cfg(not(any(
            target_os = "android",
            all(any(target_os = "ios", target_os = "macos"), feature = "ffi")
        )))]
        self.agent_target().map(Some)
    }

    /// Brings the vault up to date from the server and keeps the new sync.
    /// Signed out (the server ended the session) leaves the person's own
    /// items open, to read; what organizations shared goes
    /// (`settle_session`). Any other failure changes nothing here.
    /// Never beside the app (`beside`).
    pub fn sync(&mut self) -> Result<()> {
        self.sync_refreshing_within(None)
    }

    /// The sync the vault starts as it opens after an unlock, which nobody
    /// asked for: its refresh of the session is given up after
    /// `OPENING_REFRESH_LIMIT`. One that doesn't get through leaves the
    /// session and its refresh token as they are, for the next sync.
    pub fn sync_opening(&mut self) -> Result<()> {
        self.sync_refreshing_within(Some(crate::server::OPENING_REFRESH_LIMIT))
    }

    fn sync_refreshing_within(&mut self, within: Option<std::time::Duration>) -> Result<()> {
        if self.beside {
            return Err(Error::Refused(
                "PassBundle's app brings this account up to date",
            ));
        }
        // An ended session's sync, where a full disk stopped it from being
        // rewritten.
        let _ = self.store.finish_ended_session();
        // The account the vault kept here is (its id on the server).
        let kept = self.user_id().ok();
        // This sync's requests nobody waits for get a limit of their own.
        self.new_extras();
        // What this app started on the server and didn't finish is deleted
        // there first, so the vault that comes doesn't list it (files.rs,
        // send_files.rs).
        self.with_extras(|app| {
            app.delete_unfinished();
            app.delete_unfinished_sends();
        });
        let (Some(server), Some(settings)) = (&self.server, &self.settings) else {
            return Err(Error::SignedOut);
        };
        let Some(session) = self.session.as_mut() else {
            return Err(Error::SignedOut);
        };
        let (sync, text) = match server.sync_refreshing_within(session, within) {
            Ok(synced) => synced,
            Err(e) => {
                self.settle_session();
                return Err(e);
            }
        };
        if let Err(e) = same_account(kept.as_deref(), &sync.profile.id) {
            self.session = None;
            forget_refresh_token(&*self.secrets, &self.store, settings);
            return Err(e);
        }
        let lost = access::note_access_lost(&self.store, &text);
        self.store.save_sync(&text)?;
        self.policy = LockPolicy::from_sync(&text);
        self.generator_policy = GeneratorPolicy::from_sync(&text);
        pin::after_sync(&self.store, &self.policy, sync.profile.key.as_deref());
        self.send_policy = crate::send::SendPolicy::from_sync(&text);
        // The server may have issued a new refresh token.
        keep_refresh_token(&*self.secrets, &self.store, settings, session);
        self.vault = Some(Vault::open(&sync, session.user_key().clone())?);
        // Once an unlock: a policy turned on while the vault is open waits
        // for the next one, as in the web vault.
        self.hold_to_policy(&text);
        self.measured = None;
        if lost {
            self.forget_from_lost();
        }
        self.look_for_imported(&sync);
        self.forget_deleted();
        self.forget_deleted_sends();
        self.with_extras(|app| {
            // A server without them, or one that's gone for a moment, leaves
            // the generator's settings as they are here.
            let _ = app.sync_settings();
            app.report_own_health();
            // What waits for the organizations' event logs goes too, and
            // never fails a sync: what isn't taken waits (app/activity.rs).
            let _ = app.send_activity();
        });
        Ok(())
    }

    /// The next requests nobody waits for get a limit of their own, as at the
    /// start of a sync (`with_extras`).
    pub fn new_extras(&mut self) {
        self.extras = None;
    }

    /// Runs `call` with the account's server limited for requests nobody
    /// waits for (`Server::for_extras`): what a sync asks besides the vault,
    /// and the lines asked after it. Within one sync, once one of them
    /// doesn't get through, the rest aren't sent.
    pub fn with_extras<T>(&mut self, call: impl FnOnce(&mut App) -> T) -> T {
        let Some(full) = self.server.clone() else {
            return call(self);
        };
        let limited = self.extras.get_or_insert_with(|| full.for_extras()).clone();
        self.server = Some(limited);
        let done = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| call(self)));
        // The account's own server again, whatever the call did with the copy.
        if self.server.is_some() {
            self.server = Some(full);
        }
        match done {
            Ok(value) => value,
            Err(panic) => std::panic::resume_unwind(panic),
        }
    }

    /// Tells the server how many of the person's own logins have weak or
    /// reused passwords (health.rs, `own_counts`), numbers only, for their
    /// organizations' owners and admins: only while an organization they've
    /// joined has "Members' own passwords" on, which the server says
    /// (`own_health_seen_by`), once each unlock and again when the numbers
    /// change, and not again this unlock once a server says it doesn't take
    /// them. Never fails a sync. What `seen-by` answers is kept for the
    /// person to see (`own_health_seen_by`).
    fn report_own_health(&mut self) {
        if self.own_health_unheard {
            return;
        }
        let (Some(server), Some(session), Some(vault)) =
            (&self.server, self.session.as_mut(), &self.vault)
        else {
            return;
        };
        if !vault.in_an_organization() {
            self.own_health_seen_by.clear();
            return;
        }
        let counts = crate::health::own_counts(vault, &mut self.own_weak);
        if self.own_health == Some(counts) {
            return;
        }
        match server.own_health_seen_by(session) {
            Ok(Some(seen_by)) => {
                let nobody = seen_by.is_empty();
                self.own_health_seen_by = seen_by;
                if nobody {
                    return;
                }
            }
            Ok(None) => {
                self.own_health_unheard = true;
                self.own_health_seen_by.clear();
                return;
            }
            // Tried again at the next sync.
            Err(_) => return,
        }
        match server.report_own_health(session, &counts) {
            Ok(Some(true)) => self.own_health = Some(counts),
            // Turned off since: nothing was kept, nobody sees them, and
            // they're sent again later.
            Ok(Some(false)) => self.own_health_seen_by.clear(),
            Ok(None) => {
                self.own_health_unheard = true;
                self.own_health_seen_by.clear();
            }
            // Tried again at the next sync.
            Err(_) => {}
        }
    }

    /// The organizations whose owners and admins see how many of the
    /// person's own passwords are weak, reused, or exposed, by name, as the
    /// server last said this unlock (`report_own_health`); empty when none
    /// does, or before the first sync. For the line the screens show.
    pub fn own_health_seen_by(&self) -> &[String] {
        &self.own_health_seen_by
    }

    /// What the person's own logins' numbers were last told the server as,
    /// this unlock (`report_own_health`).
    pub fn own_health_reported(&self) -> Option<crate::health::OwnCounts> {
        self.own_health
    }

    /// Which nudge about two-step login this account's vault shows
    /// (two_step_nudge.rs), as its server says now: asked after a sync the
    /// person started (`pb_sync`), never with each save. None for anything
    /// that goes wrong (offline, signed out, a server without it): the nudge
    /// never holds anything up.
    pub fn two_step_nudge(&mut self) -> Option<crate::two_step_nudge::TwoStepNudge> {
        let (Some(server), Some(session)) = (&self.server, self.session.as_mut()) else {
            return None;
        };
        server.two_step_nudge(session).ok().flatten()
    }

    /// The organizations waiting for the person to turn on two-step login
    /// before they can get in, by name, as the web vault and the extension
    /// say it: asked after a sync the person started (`pb_sync`), and only
    /// while one they accepted hasn't let them in. None for anything that
    /// goes wrong, as `two_step_nudge`.
    pub fn two_step_needed(&mut self) -> Vec<String> {
        if !self
            .store
            .sync()
            .is_some_and(|text| crate::access_lost::waits_to_get_in(&text))
        {
            return Vec::new();
        }
        let (Some(server), Some(session)) = (&self.server, self.session.as_mut()) else {
            return Vec::new();
        };
        server.two_step_needed(session).unwrap_or_default()
    }

    /// Whether a sign-in with this account's passkeys asks the person first,
    /// and where (passkey_ask_again.rs; the meta repo's DESIGN.md, "Asking
    /// again before a passkey sign-in (D38)"), from the last sync: their own
    /// setting, or an organization's. Their chosen sites are opened with the
    /// user key while the vault is open; locked, they ask on every site.
    pub fn passkey_ask_again(&self) -> crate::passkey_ask_again::AskAgain {
        crate::passkey_ask_again::AskAgain::from_sync(
            self.store.sync().as_deref(),
            self.vault.as_ref().map(|vault| vault.user_key()),
        )
    }

    /// Changes the person's own setting, `mode` ("off", "everySite", or
    /// "chosenSites", with `sites` one per line, checked here and encrypted
    /// with the user key), with their master password: checked on this
    /// device first, then sent as the server's hash, never kept (DESIGN.md,
    /// "Confirming sensitive changes"). Then a sync brings it back.
    pub fn set_passkey_ask_again(&mut self, mode: &str, sites: &str, password: &str) -> Result<()> {
        use crate::passkey_ask_again::{chosen_sites, seal_sites, Mode};
        let mode =
            Mode::parse(mode).ok_or(Error::Refused("Choose off, every site, or these sites."))?;
        let vault = self.vault.as_ref().ok_or(Error::SignedOut)?;
        let sealed = match mode {
            Mode::ChosenSites => Some(seal_sites(
                &chosen_sites(sites.lines()).map_err(Error::PasskeySites)?,
                vault.user_key(),
            )),
            Mode::Off | Mode::EverySite => None,
        };
        // A wrong master password is said here, and never reaches the server.
        self.check_master_password(password)?;
        let email = self.account().ok_or(Error::SignedOut)?.1.to_owned();
        let prelogin = self.settings.as_ref().ok_or(Error::SignedOut)?.prelogin();
        let kdf = crate::kdf::Kdf::from_prelogin(&prelogin)?;
        let hash = Zeroizing::new(
            crate::kdf::MasterKey::derive(password, &email, &kdf)?.login_hash(password),
        );
        let (Some(server), Some(session)) = (&self.server, self.session.as_mut()) else {
            return Err(Error::SignedOut);
        };
        server.set_passkey_ask_again(session, mode.as_str(), sealed.as_deref(), &hash)?;
        self.sync()
    }

    /// "Not now", to either nudge about two-step login: the server hides
    /// both for 90 days, on every device.
    pub fn dismiss_two_step_nudge(&mut self) -> Result<()> {
        let (Some(server), Some(session)) = (&self.server, self.session.as_mut()) else {
            return Err(Error::SignedOut);
        };
        server.dismiss_two_step_nudge(session)
    }

    /// The expiration reminders due today (expiration.rs), each marked shown
    /// so it's said once, and every item at one of its steps whether shown
    /// before or not. On a computer, the desktop agent's tray is told those
    /// two numbers (and never which items), on a thread of its own.
    ///
    /// On a phone, `delivered` is the days whose reminder the phone said
    /// while PassBundle was closed (docs/phones.md): the steps they covered
    /// count as shown first, so they aren't said again, and the days up to
    /// today then leave the phone's schedule (`schedule_reminders`).
    pub fn reminders(&mut self, delivered: &[Date]) -> Result<crate::expiration::Check> {
        self.reminders_on(delivered, Date::today())
    }

    /// `reminders`, on a given day (tests).
    pub fn reminders_on(
        &mut self,
        delivered: &[Date],
        today: Date,
    ) -> Result<crate::expiration::Check> {
        let vault = self.vault.as_ref().ok_or(Error::SignedOut)?;
        let mut shown = self.store.shown_reminders();
        let mut scheduled = self.store.reminder_schedule();
        crate::expiration::mark_delivered(vault, &scheduled, delivered, today, &mut shown);
        let found = crate::expiration::check(vault, &mut shown, today);
        self.store.save_shown_reminders(&shown)?;
        // A computer keeps no schedule, and gets none here.
        if self.store.has_reminder_schedule() {
            scheduled.retain(|day, _| Date::parse_iso(day).is_some_and(|d| d > today));
            self.store.save_reminder_schedule(&scheduled)?;
        }
        if found.standing.total() > 0 || self.told_agent {
            self.tell_agent(found.standing);
        }
        Ok(found)
    }

    /// Works out again the reminders a phone says for this account while
    /// PassBundle is closed, from the open vault and what was shown: the days
    /// after `today` (expiration.rs, `schedule`). What was waiting for today
    /// and before stays, until `reminders` hears whether the phone said it.
    pub fn schedule_reminders(&mut self, today: Date) -> Result<()> {
        let vault = self.vault.as_ref().ok_or(Error::SignedOut)?;
        let shown = self.store.shown_reminders();
        let mut next = self.store.reminder_schedule();
        next.retain(|day, _| Date::parse_iso(day).is_some_and(|d| d <= today));
        next.extend(crate::expiration::schedule(vault, &shown, today));
        self.store.save_reminder_schedule(&next)
    }

    /// The reminders a phone has waiting for this account, as last worked out.
    pub fn reminder_schedule(&self) -> crate::expiration::Schedule {
        self.store.reminder_schedule()
    }

    /// Tells the desktop agent how many of this account's items to remind
    /// about, without waiting for it: an agent that doesn't know the command
    /// never answers. Phones have no agent.
    fn tell_agent(&mut self, counts: crate::expiration::Counts) {
        #[cfg(not(phone))]
        {
            let Ok(user_id) = self.user_id() else { return };
            let found = match &self.agent {
                Some(found) => Ok(found.clone()),
                None => Agent::installed(),
            };
            let Ok((address, program)) = found else {
                return;
            };
            self.told_agent = counts.total() > 0;
            std::thread::spawn(move || {
                if let Ok(mut agent) = Agent::connect(&address, &program, &user_id) {
                    let _ = agent.reminders(counts);
                }
            });
        }
        #[cfg(phone)]
        let _ = counts;
    }

    /// The generator's settings and the server's copy (synced_settings):
    /// saves a change made here, or takes the server's, or gives the server
    /// these if it has none this account can read.
    pub fn sync_settings(&mut self) -> Result<()> {
        let (Some(server), Some(settings)) = (&self.server, &self.settings) else {
            return Err(Error::SignedOut);
        };
        let Some(session) = self.session.as_mut() else {
            return Err(Error::SignedOut);
        };
        let key = session.user_key().clone();
        let account = synced_settings::account(&settings.server, &settings.email);
        let here = self.store.generator_options();
        let known = self.store.synced_settings();
        let seen = synced_settings::seen(known.as_ref(), &account);
        let now = synced_settings::now_ms();
        let save = |session: &mut Session, doc: serde_json::Map<String, serde_json::Value>| {
            let data = key.encrypt_str(&synced_settings::text(&doc)).to_string();
            server.save_settings(session, &data).map(|()| doc)
        };
        let ours = |doc| Known {
            account: account.clone(),
            settings: doc,
            generator: here.clone(),
        };
        let known = match synced_settings::step(known.as_ref(), &account, &here, now) {
            synced_settings::Step::Save(doc) => ours(save(session, doc)?),
            synced_settings::Step::Read => {
                let remote = server.settings(session)?.and_then(|data| {
                    let text = EncString::parse(&data).ok()?.decrypt_string(&key).ok()?;
                    synced_settings::parse(&text)
                });
                match (remote, known) {
                    // None this account can read: this device's.
                    (None, _) => ours(save(
                        session,
                        synced_settings::document(&serde_json::Map::new(), &here, seen, now),
                    )?),
                    // Older than one this device has seen: a server handing
                    // back an old copy. This device's goes back instead.
                    (Some(doc), Some(k)) if synced_settings::rev_of(&doc) < seen => ours(save(
                        session,
                        synced_settings::document(&k.settings, &here, seen, now),
                    )?),
                    (Some(doc), _) => {
                        let taken = synced_settings::take(&doc, &here);
                        self.store.save_generator_options(&taken)?;
                        Known {
                            account,
                            settings: doc,
                            generator: taken,
                        }
                    }
                }
            }
        };
        self.store.save_synced_settings(&known)
    }

    /// When to lock by itself (docs/core.md, "Locking by itself").
    pub fn preferences(&self) -> Preferences {
        self.preferences
    }

    /// The organizations' "Vault lock" policy (docs/core.md, "Locking by policy").
    pub fn lock_policy(&self) -> LockPolicy {
        self.policy
    }

    /// What it locks by: the person's choices held to the policy.
    fn held(&self) -> Preferences {
        self.policy.apply(&self.preferences)
    }

    /// It's to lock: does, or signs out if the policy says so. A sign-in
    /// waiting for its code ends with it when the computer is `away`, not
    /// when it's the time.
    fn time_up(&mut self, away: bool) {
        if self.policy.sign_out {
            self.sign_out();
        } else if away {
            self.lock_for_good();
        } else {
            self.lock_by_time();
        }
    }

    /// Locked already, with a sign-in waiting for its code: the computer
    /// sleeping, or its screen locking, ends that, where it locks the vault.
    fn waits_for_code(&self) -> bool {
        self.vault.is_none() && self.signing_in()
    }

    /// The generator's last choices, kept on this device, held to the
    /// organizations' policy.
    pub fn generator_options(&self) -> generator::Options {
        self.generator_policy.apply(&self.store.generator_options())
    }

    /// The organizations' "Password generator" policy (docs/core.md, "New passwords").
    pub fn generator_policy(&self) -> GeneratorPolicy {
        self.generator_policy
    }

    /// The person's plans, as the last sync kept on this device says them
    /// (plans.rs): nothing where the server doesn't enforce plans.
    pub fn plans(&self) -> crate::plans::Plans {
        self.store
            .sync()
            .as_deref()
            .map(crate::plans::Plans::from_sync)
            .unwrap_or_default()
    }

    /// A new password or passphrase, from the choices held to the policy,
    /// which become the next choices. Answers what it made, and the choices
    /// it made it with.
    pub fn generate(
        &mut self,
        options: &generator::Options,
    ) -> Result<(Zeroizing<String>, generator::Options)> {
        let held = self.generator_policy.apply(options);
        let made = generator::generate(&held)?;
        self.store.save_generator_options(&held)?;
        if self.vault.is_some() {
            self.generated = Some(Zeroizing::new(made.as_str().to_owned()));
        }
        Ok((made, held))
    }

    /// Takes what the generator shows as its last value, for its Copy to
    /// copy (`value("", "generated")`): what the person sees, even if
    /// something else made one since (Android's offer to save a sign-in
    /// opens an editor with a generator of its own). Only while unlocked.
    /// It goes in the generator's history too (`generator_history`): the
    /// apps take it this way when the person copies it or uses it in an item.
    pub fn keep_generated(&mut self, shown: &str) -> Result<()> {
        if self.vault.is_none() {
            return Err(Error::SignedOut);
        }
        self.generated = Some(Zeroizing::new(shown.to_owned()));
        keep_in_history(&mut self.generator_history, shown);
        Ok(())
    }

    /// The generator's history, newest first: what it made that the person
    /// copied or used since the vault was unlocked, with when. Only while
    /// unlocked; nothing of it is written anywhere.
    pub fn generator_history(&self) -> Result<&[(Zeroizing<String>, u64)]> {
        if self.vault.is_none() {
            return Err(Error::SignedOut);
        }
        Ok(&self.generator_history)
    }

    /// Forgets the generator's history now.
    pub fn clear_generator_history(&mut self) {
        self.generator_history.clear();
    }

    /// Keeps what the person selected in a secret field they showed, for a
    /// phone's own copying to take (`take_typed`, through `TYPED`), in
    /// place of anything kept before. Locked or signed out too: the master
    /// password's and a PIN's fields are on the lock and sign-in screens. It
    /// isn't the generator's, so it never goes in its history.
    pub fn keep_typed(&mut self, selected: &str) -> Result<()> {
        self.typed = None;
        if selected.is_empty() {
            return Err(Error::Refused(NOTHING_SELECTED));
        }
        self.typed = Some(Zeroizing::new(selected.to_owned()));
        Ok(())
    }

    /// What `keep_typed` kept, once: it's no longer kept after this, and
    /// is wiped when what's handed back is dropped.
    pub fn take_typed(&mut self) -> Result<Zeroizing<String>> {
        self.typed.take().ok_or(Error::Refused(NOTHING_SELECTED))
    }

    /// Copies what the person selected in a secret field they showed, as a
    /// secret (`clipboard::copy_secret`: kept out of clipboard history and
    /// the cloud clipboard, on this Mac only, and cleared after 30 seconds),
    /// and wipes it, copied or not. On a computer; a phone's own copying
    /// takes it instead (`keep_typed`).
    pub fn copy_typed(&mut self, selected: &str) -> Result<()> {
        self.keep_typed(selected)?;
        let typed = self.take_typed()?;
        clipboard::copy_secret(&typed, clipboard::CLEAR_AFTER)
    }

    pub fn set_preferences(&mut self, preferences: Preferences) -> Result<()> {
        preferences.check()?;
        self.store.save_preferences(&preferences)?;
        self.preferences = preferences;
        Ok(())
    }

    /// The app was used just now (the screens say, at most about once a second).
    /// Its screens are in front, so a wait for a pick (`offered`) is over.
    pub fn used(&mut self) {
        self.used_at(Instant::now(), SystemTime::now());
    }

    /// `used`, at a given time: one that came while the app was busy, told
    /// as soon as it isn't.
    pub fn used_at(&mut self, now: Instant, wall: SystemTime) {
        self.autolock.used(now, wall);
        self.pick_by = None;
    }

    /// What deciding whether this vault's time is up takes, while it's open
    /// or a sign-in waits for its code (`LockWatch`), for while the app is
    /// busy.
    pub fn watch(&self) -> Option<crate::autolock::LockWatch> {
        let closed = self.vault.is_none();
        if closed && !self.waits_for_code() {
            return None;
        }
        Some(crate::autolock::LockWatch::new(
            self.autolock.clone(),
            self.held(),
            self.pick_by,
            closed,
        ))
    }

    /// It was to lock while the app was busy (`LockWatch::due`), and why: it
    /// does, or signs out where the policy says so, as `tick` does, if it's
    /// open.
    pub fn time_up_now(&mut self, why: Reason) {
        if self.vault.is_some() {
            self.time_up(why.away());
        } else if why.away() && self.waits_for_code() {
            self.lock_for_good();
        }
    }

    /// Autofill or a passkey unlocked the vault while the app's screens
    /// weren't in front, and handed back a list to pick from (Android's
    /// "Unlock PassBundle", docs/phones.md, "Locking"). With "Immediately"
    /// chosen, or the policy's, the vault stays open for the pick only: it
    /// locks when the pick's fill or passkey is handed back (`left`), or after
    /// `PICK_WAIT` if nothing is picked.
    pub fn offered(&mut self) {
        self.offered_at(Instant::now(), SystemTime::now());
    }

    /// `offered`, at a given time (tests).
    pub fn offered_at(&mut self, now: Instant, wall: SystemTime) {
        if self.vault.is_some() && self.held().immediately() {
            self.pick_by = Some((now + PICK_WAIT, wall + PICK_WAIT));
        }
    }

    /// Locks if it's time to, from what the OS says; returns why it locked.
    /// The app asks every two seconds while unlocked.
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
        let waits = self.waits_for_code();
        if self.vault.is_none() && !waits {
            return None;
        }
        let held = self.held();
        let checked = self.autolock.check(&held, readings, now, wall);
        if waits {
            let reason = checked.filter(|reason| reason.away())?;
            self.lock_for_good();
            return Some(reason);
        }
        // "Immediately", and a list autofill or a passkey showed that nothing
        // was picked from in time (`offered`).
        let unpicked = held.immediately()
            && self
                .pick_by
                .is_some_and(|(by, by_wall)| now >= by || wall >= by_wall);
        let reason = checked.or(unpicked.then_some(Reason::Idle))?;
        self.time_up(reason.away());
        Some(reason)
    }

    /// The app left the screen (a phone's app switcher or home, a computer's
    /// window closed or minimized, or on Android autofill or a passkey
    /// handing back its answer): locks if the person chose "Immediately" on
    /// a phone, or the policy says so. Returns whether it locked.
    pub fn left(&mut self) -> bool {
        if self.vault.is_none() || !self.held().immediately() {
            return false;
        }
        self.time_up(false);
        true
    }

    /// The OS says the computer is about to sleep (or a phone's screen went
    /// off): locks if the person chose that, or the policy says so, and ends
    /// a sign-in waiting for its code. Returns whether it did either.
    pub fn sleeping(&mut self) -> bool {
        if !self.held().lock_on_sleep || self.vault.is_none() && !self.waits_for_code() {
            return false;
        }
        if self.vault.is_some() {
            self.time_up(true);
        } else {
            self.lock_for_good();
        }
        true
    }

    /// Drops every key and everything decrypted, and a sign-in waiting for
    /// what comes after the master password, with all it kept.
    pub fn lock(&mut self) {
        self.close();
        self.pending = None;
        self.asking = None;
        self.forget_sso();
        self.entering_with = None;
        self.sign_in_ended = false;
    }

    /// Its time is up: `lock`, except for a sign-in waiting for its code,
    /// which goes on (docs/core.md, "Signing in while it locks").
    pub fn lock_by_time(&mut self) {
        if self.vault.is_some() {
            self.close();
        }
    }

    /// `lock` by the person, or because the computer sleeps or its screen
    /// locked: a sign-in that waited is over, and the lock screen says so
    /// (`sign_in_ended`).
    pub fn lock_for_good(&mut self) {
        let waited = self.signing_in();
        let ended = waited || self.sign_in_ended;
        self.lock();
        self.locks += 1;
        if waited {
            // Its server and email as this device keeps them.
            self.cancel_sign_in();
        }
        self.sign_in_ended = ended;
    }

    /// Whether locking ended a sign-in that waited for its code, since the
    /// last one started or the vault opened.
    pub fn sign_in_ended(&self) -> bool {
        self.sign_in_ended
    }

    /// How often it was locked by the person, or because the computer slept
    /// or its screen locked (`lock_for_good`), since the app started: the
    /// screens leave a sign-in screen when it changes.
    pub fn locks(&self) -> u32 {
        self.locks
    }

    /// A sign-in starts: locked, and counting anew what the computer does
    /// from here on, for one that waits (`tick`).
    fn start_signing_in(&mut self) {
        self.lock();
        self.sign_ins += 1;
        self.autolock = AutoLock::new(Instant::now(), SystemTime::now());
    }

    /// Drops the vault's keys and everything decrypted.
    fn close(&mut self) {
        self.personal = Default::default();
        self.own_health = None;
        self.own_health_unheard = false;
        self.own_health_seen_by.clear();
        self.own_weak.clear();
        self.pick_by = None;
        self.sign_in_requests = None;
        self.confirmed = None;
        self.reprompted = None;
        self.grant += 1;
        self.history = None;
        self.generated = None;
        self.generator_history.clear();
        self.typed = None;
        self.forget_icons();
        self.vault = None;
        self.session = None;
        self.opened_with_pin = false;
        self.export_confirmed = None;
        self.pending_import = None;
        self.recovery_tried = false;
        self.unchecked_master_password = None;
        self.measured = None;
        self.policy_line = None;
        self.activity_tried = None;
    }

    /// Forgets the vault and the session on this device, unlocking with
    /// Windows Hello or Touch ID if it was on, and the PIN if one was set
    /// (`Store::forget_vault`); keeps the server and email. The desktop
    /// agent is told to turn it off later (`take_agent_removals`), never
    /// while the app is held; a phone's own, and the Mac app's, go now.
    pub fn sign_out(&mut self) {
        if self.store.has_sync() {
            if let Ok(Some(target)) = self.biometric_removal() {
                self.agent_removals.push(target);
            }
        }
        // The agent's tray stops saying this account's items expire.
        if self.told_agent {
            self.tell_agent(crate::expiration::Counts::default());
        }
        if let Some(s) = &self.settings {
            forget_refresh_token(&*self.secrets, &self.store, s);
        }
        self.store.forget_vault();
        // What its organizations' event logs didn't take goes with it, so
        // nothing of it is sent for another account (app/activity.rs).
        crate::activity::forget(&self.store);
        self.forget_uploads();
        self.forget_unfinished_sends();
        self.lock();
    }

    /// Checks the master password for an item that asks for it again; if
    /// it's right, that item's secrets may be used (`may_use`).
    pub fn confirm_master_password(&mut self, id: &str, password: &str) -> Result<()> {
        let settings = self.settings.as_ref().ok_or(Error::SignedOut)?;
        let text = self.store.sync().ok_or(Error::SignedOut)?;
        let vault = self.vault.as_ref().ok_or(Error::SignedOut)?;
        vault.item(id).ok_or(Error::Damaged("no such item"))?;
        if !vault.is_master_password(&Sync::from_json(&text)?, &settings.prelogin(), password)? {
            return Err(Error::WrongPassword);
        }
        self.reprompted = Some(id.to_owned());
        self.grant += 1;
        Ok(())
    }

    /// Checks the master password as proof the person is who they are (a
    /// passkey's user verification), without granting anything.
    pub fn check_master_password(&self, password: &str) -> Result<()> {
        let settings = self.settings.as_ref().ok_or(Error::SignedOut)?;
        let text = self.store.sync().ok_or(Error::SignedOut)?;
        let vault = self.vault.as_ref().ok_or(Error::SignedOut)?;
        if !vault.is_master_password(&Sync::from_json(&text)?, &settings.prelogin(), password)? {
            return Err(Error::WrongPassword);
        }
        Ok(())
    }

    /// Whether approving a sign-in asks for biometrics or the master
    /// password first, on this device (on until turned off).
    pub fn confirm_approvals(&self) -> bool {
        self.store.approvals().confirm
    }

    /// Turning it on needs nothing; turning it off needs the person to have
    /// confirmed it's them in the last minute (as approving does), and uses
    /// that confirmation up, so nobody at an unlocked device turns it off and
    /// approves without them.
    pub fn set_confirm_approvals(&mut self, confirm: bool) -> Result<()> {
        if !confirm && self.confirm_approvals() {
            let confirmed = self.take_confirmation();
            if !confirmed {
                return Err(Error::ConfirmFirst);
            }
        }
        self.store
            .save_approvals(&crate::store::Approvals { confirm })
    }

    /// Whether the person confirmed it's them in the last minute; either way
    /// the confirmation is used up.
    fn take_confirmation(&mut self) -> bool {
        self.confirmed
            .take()
            .is_some_and(|at| at.elapsed() < CONFIRMATION_LASTS)
    }

    /// The master password, as the person confirming it's them, to approve a
    /// sign-in or turn off asking for that.
    pub fn confirm_with_master_password(&mut self, password: &str) -> Result<()> {
        self.confirmed = None;
        self.check_master_password(password)?;
        self.confirmed = Some(Instant::now());
        Ok(())
    }

    /// Biometrics, as the person confirming it's them for the same: the user
    /// key the OS kept for biometric unlock (the phone's Keystore or
    /// Keychain), given back after its prompt, must be the open vault's
    /// (compared in constant time). Only the approval prompt's own call comes
    /// here, never unlocking, a reset's prompt (`confirm_reset_with_key`), or
    /// a passkey's check that it's the person. A key that isn't this vault's
    /// means that unlock is out of date.
    pub fn confirm_approval_with_key(&mut self, key: SymmetricKey) -> Result<()> {
        self.confirmed = None;
        self.same_as_open(&key)?;
        self.confirmed = Some(Instant::now());
        Ok(())
    }

    /// The key the OS kept for biometric unlock is the open vault's
    /// (compared in constant time); else that unlock is out of date.
    fn same_as_open(&self, key: &SymmetricKey) -> Result<()> {
        let vault = self.vault.as_ref().ok_or(Error::SignedOut)?;
        if !same_key(vault.user_key(), key) {
            return Err(Error::Refused(
                "that unlock is out of date; use your master password, then turn it on again",
            ));
        }
        Ok(())
    }

    /// The same key, given back after the reset's own prompt while the vault
    /// is open ("Set a new master password"): the unlock made for a new
    /// master password from this device (unlocked_reset.rs). It confirms no
    /// sign-in's approval.
    pub fn confirm_reset_with_key(&mut self, key: SymmetricKey) -> Result<()> {
        self.same_as_open(&key)?;
        self.proven(Unlocked::Biometric);
        Ok(())
    }

    /// On a computer: Windows Hello or Touch ID through the desktop agent,
    /// its prompt saying it's to approve a sign-in, then
    /// `confirm_approval_with_key`. False if the person cancelled. A key that
    /// no longer opens the vault turns that unlock off, as unlocking does.
    pub fn confirm_approval_with_biometric(&mut self) -> Result<bool> {
        let mut agent = self.biometric_approval_target()?.connect()?;
        let Some(key) = agent.unlock_to_approve()? else {
            return Ok(false);
        };
        match self.confirm_approval_with_key(key) {
            Err(Error::Refused(why)) => {
                let _ = agent.remove();
                Err(Error::Refused(why))
            }
            other => other.map(|()| true),
        }
    }

    /// The key the desktop agent gave after Windows Hello's prompt, started
    /// from the reset's own dialog while the vault is open (the bridge asks
    /// the agent without holding the accounts, `pb_reset_confirm_biometric`):
    /// the unlock made for a new master password from this device, if it's
    /// the open vault's. It confirms no sign-in's approval.
    pub fn confirm_reset_with_agent_key(&mut self, key: SymmetricKey) -> Result<()> {
        self.same_as_open(&key)?;
        self.proven(Unlocked::agent());
        Ok(())
    }

    /// Forgets any earlier confirmation, and says which agent asks for this
    /// one (`confirm_approval_with_biometric`, which the bridge does in
    /// parts, without holding the accounts while the agent asks).
    pub fn biometric_approval_target(&mut self) -> Result<agent::Target> {
        self.confirmed = None;
        self.agent_target()
    }

    /// Sign-in requests waiting for this account's answer, newest first,
    /// from the server, while unlocked (docs/core.md, "Approving a
    /// sign-in"). They're kept, so an approval goes only to one of them.
    pub fn sign_in_requests(&mut self) -> Result<Vec<SignInRequest>> {
        let call = self.sign_in_requests_call()?;
        let fetched = call.fetch()?;
        self.keep_sign_in_requests(&call, fetched)
    }

    /// What asking the server for sign-in requests needs, so the bridge can
    /// ask without holding the app (the app asks every few seconds, and the
    /// screens read the core meanwhile): the server, and a session token
    /// that's good for a minute more (refreshed here first if not).
    pub fn sign_in_requests_call(&mut self) -> Result<SignInRequestsCall> {
        let email = self.vault.as_ref().ok_or(Error::SignedOut)?.email.clone();
        let (Some(server), Some(session)) = (&self.server, self.session.as_mut()) else {
            return Err(Error::SignedOut);
        };
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if session.expires_at <= now + 60 {
            server.refresh(session)?;
        }
        Ok(SignInRequestsCall {
            server: server.clone(),
            access_token: session.access_token.clone(),
            email,
            approves: !session.from_approval(),
        })
    }

    /// What asking the server about push to phones needs (push.rs), whether
    /// or not the vault is unlocked: the server, and a session token. With
    /// the vault open, the session's (refreshed first if it's about to end).
    /// Locked, one from the refresh token the OS's secret store keeps beside
    /// the vault (on Android, sealed with a Keystore key that needs no
    /// unlocking), which never needs a key from the vault; where the store
    /// doesn't keep refresh tokens (the Mac's seals them under the user
    /// key), only while unlocked. A refresh token the server no longer takes
    /// is a session that's over (`SignedOut`). It carries the requests to get
    /// back in answered "It's me" here, which its count leaves out.
    pub fn push_call(&mut self) -> Result<crate::push::PushCall> {
        let settings = self.settings.as_ref().ok_or(Error::SignedOut)?;
        let server = self.server.as_ref().ok_or(Error::SignedOut)?;
        if let Some(session) = self.session.as_mut() {
            let now = SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            if session.expires_at <= now + 60 {
                server.refresh(session)?;
            }
            let call = crate::push::PushCall::new(
                server.clone(),
                session.access_token.clone(),
                settings.email.clone(),
            );
            return Ok(call.with_its_me(self.recovery_its_me()));
        }
        if !self.secrets.keeps_refresh_tokens() || !self.store.has_sync() {
            return Err(Error::SignedOut);
        }
        let refresh = self
            .secrets
            .get(&settings.server, &settings.email)
            .ok_or(Error::SignedOut)?;
        let (access_token, renewed) = server.access_token_from(&refresh)?;
        if let Some(renewed) = renewed.filter(|r| **r != *refresh) {
            self.secrets
                .keep(&settings.server, &settings.email, &renewed);
        }
        let call = crate::push::PushCall::new(server.clone(), access_token, settings.email.clone());
        Ok(call.with_its_me(self.recovery_its_me()))
    }

    /// `push_call` without the network: what reaching the server takes,
    /// taken under the core's lock, so that a session that needs refreshing
    /// is refreshed without it (`PushPrep::call`), and what that gave is
    /// handed back under the lock again (`push_refreshed`), only to the same
    /// session. The waiting list's asks use it (ffi.rs): every other call,
    /// autofill's fill and list among them, goes on meanwhile.
    pub fn push_prep(&self) -> Result<PushPrep> {
        let settings = self.settings.as_ref().ok_or(Error::SignedOut)?;
        Ok(PushPrep {
            token: self.token_prep(true)?,
            email: settings.email.clone(),
            its_me: self.recovery_its_me(),
        })
    }

    /// What reaching the server takes, without asking it (`TokenPrep`): the
    /// open session's access token while it's good for a minute more, else
    /// its refresh token; with `locked_too`, while locked, the refresh token
    /// the OS's secret store keeps beside the vault, where it keeps them.
    pub fn token_prep(&self, locked_too: bool) -> Result<TokenPrep> {
        let settings = self.settings.as_ref().ok_or(Error::SignedOut)?;
        let server = self.server.as_ref().ok_or(Error::SignedOut)?.clone();
        let token = match &self.session {
            Some(session) if session.expires_at > crate::server::now() + 60 => {
                PrepToken::Ready(session.access_token.clone())
            }
            Some(session) => PrepToken::Session {
                refresh: session.refresh_token.clone(),
                grant: self.grant,
            },
            None => {
                if !locked_too || !self.secrets.keeps_refresh_tokens() || !self.store.has_sync() {
                    return Err(Error::SignedOut);
                }
                let refresh = self
                    .secrets
                    .get(&settings.server, &settings.email)
                    .ok_or(Error::SignedOut)?;
                PrepToken::Kept { refresh }
            }
        };
        Ok(TokenPrep { server, token })
    }

    /// What `PushPrep::call` refreshed, handed back to the account
    /// (`token_refreshed`).
    pub fn push_refreshed(&mut self, prep: &PushPrep, refreshed: &Refreshed) {
        self.token_refreshed(&prep.token, refreshed);
    }

    /// What asking for sign-in requests needs, without asking the server
    /// here: `SignInRequestsPrep::call` refreshes the session apart from
    /// the app's other calls, if it needs it. Only while unlocked.
    pub fn sign_in_requests_prep(&self) -> Result<SignInRequestsPrep> {
        let email = self.vault.as_ref().ok_or(Error::SignedOut)?.email.clone();
        Ok(SignInRequestsPrep {
            token: self.token_prep(false)?,
            email,
        })
    }

    /// What `SignInRequestsPrep::call` refreshed, handed back to the
    /// account (`token_refreshed`).
    pub fn sign_in_requests_refreshed(&mut self, prep: &SignInRequestsPrep, refreshed: &Refreshed) {
        self.token_refreshed(&prep.token, refreshed);
    }

    /// What `TokenPrep::access` refreshed, handed back to the account: the
    /// open session takes the new access token (and a refresh token the
    /// server renewed) only if it's still the same session of the same open
    /// vault (no lock since, the refresh token the one that was used);
    /// locked, a renewed refresh token is kept as `push_call` keeps it.
    pub fn token_refreshed(&mut self, prep: &TokenPrep, refreshed: &Refreshed) {
        match &prep.token {
            PrepToken::Ready(_) => {}
            PrepToken::Session { refresh, grant } => {
                if *grant != self.grant {
                    return;
                }
                let Some(session) = self.session.as_mut() else {
                    return;
                };
                if session.refresh_token.as_str() != refresh.as_str() {
                    return;
                }
                session.access_token = refreshed.access_token.clone();
                session.expires_at = refreshed.expires_at;
                if let Some(renewed) = &refreshed.refresh_token {
                    session.refresh_token = renewed.clone();
                }
            }
            PrepToken::Kept { refresh } => {
                let Some(settings) = &self.settings else {
                    return;
                };
                if let Some(renewed) = refreshed
                    .refresh_token
                    .as_ref()
                    .filter(|r| r.as_str() != refresh.as_str())
                {
                    self.secrets
                        .keep(&settings.server, &settings.email, renewed);
                }
            }
        }
    }

    /// Keeps what the server listed (`SignInRequestsCall::fetch`), for the
    /// account it was asked for, if its vault is still the one open.
    pub fn keep_sign_in_requests(
        &mut self,
        call: &SignInRequestsCall,
        (body, server_now): (serde_json::Value, Option<u64>),
    ) -> Result<Vec<SignInRequest>> {
        let vault = self.vault.as_ref().ok_or(Error::SignedOut)?;
        if vault.email != call.email {
            return Err(Error::SignedOut);
        }
        // The server's clock, or this device's if it didn't say.
        let server_now = server_now.unwrap_or_else(|| {
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0)
        });
        // A session that began from an approval approves none: none listed.
        let requests = if call.approves {
            device_approval::parse_pending(&body, &call.email, server_now)
        } else {
            Vec::new()
        };
        self.sign_in_requests = Some((Instant::now(), requests));
        Ok(self.kept_sign_in_requests())
    }

    /// The requests from the last listing as they stand now, without the
    /// server: one whose time is up is gone.
    pub fn kept_sign_in_requests(&self) -> Vec<SignInRequest> {
        let Some((listed, requests)) = &self.sign_in_requests else {
            return Vec::new();
        };
        let elapsed = listed.elapsed().as_secs();
        requests.iter().filter_map(|r| r.after(elapsed)).collect()
    }

    /// Sign-ins on new devices waiting for this account's approval
    /// (new_device.rs), from the server, newest first, while unlocked, and
    /// who the locations are from. Listed beside the sign-in requests
    /// (`sign_in_requests`); never their numbers.
    pub fn new_device_checks(
        &mut self,
    ) -> Result<(Vec<new_device::Waiting>, Option<new_device::LocationSource>)> {
        let call = self.sign_in_requests_call()?;
        let fetched = call.fetch_new_devices();
        self.keep_new_device_checks(&call, fetched)
    }

    /// What `SignInRequestsCall::fetch_new_devices` listed, for the account
    /// it was asked for, if its vault is still the one open.
    pub fn keep_new_device_checks(
        &self,
        call: &SignInRequestsCall,
        fetched: Result<serde_json::Value>,
    ) -> Result<(Vec<new_device::Waiting>, Option<new_device::LocationSource>)> {
        let vault = self.vault.as_ref().ok_or(Error::SignedOut)?;
        if vault.email != call.email {
            return Err(Error::SignedOut);
        }
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        Ok(new_device::parse_waiting(&fetched?, now))
    }

    /// Approves another device's sign-in with the number the person typed,
    /// the one that device shows (two digits, checked before anything is
    /// sent), or denies it (`number` None). Approving sends no key, so it
    /// asks for no confirmation first: the number, shown only on the new
    /// device, is the proof that the person is at both. A wrong number
    /// denies it (`WrongNumber`): each takes one try.
    pub fn answer_new_device_check(
        &mut self,
        id: &str,
        number: Option<&str>,
    ) -> Result<new_device::Answered> {
        if let Some(typed) = number {
            new_device::typed_number(typed)?;
        }
        if self.vault.is_none() {
            return Err(Error::SignedOut);
        }
        let (Some(server), Some(session)) = (&self.server, self.session.as_mut()) else {
            return Err(Error::SignedOut);
        };
        server.answer_new_device(session, id, number)
    }

    /// Approves or denies a listed sign-in request. Approving sends the user
    /// key wrapped to the request's public key, and only when:
    /// - `fingerprint` is the phrase of the request the core listed (what
    ///   the person saw), and the server still has it waiting with that key;
    /// - the person confirmed it's them in the last minute, where this
    ///   device asks for that (`confirm_approvals`).
    pub fn answer_sign_in_request(
        &mut self,
        id: &str,
        fingerprint: &str,
        approve: bool,
    ) -> Result<()> {
        let answered = self.answer_sign_in_request_once(id, fingerprint, approve);
        // One confirmation, one answer: used up by an approval, a denial, or
        // anything that went wrong.
        self.confirmed = None;
        answered
    }

    fn answer_sign_in_request_once(
        &mut self,
        id: &str,
        fingerprint: &str,
        approve: bool,
    ) -> Result<()> {
        // The server refuses an approval from a session that began from one;
        // nothing is sent.
        if approve && self.session.as_ref().is_some_and(Session::from_approval) {
            return Err(APPROVAL_SESSION);
        }
        let request = self
            .kept_sign_in_requests()
            .into_iter()
            .find(|r| r.id == id)
            .ok_or(Error::Refused(
                "that sign-in request has expired or was answered",
            ))?;
        if approve {
            if request.fingerprint != fingerprint {
                return Err(Error::Refused(
                    "the fingerprint phrase isn't that sign-in request's",
                ));
            }
            let confirmed = self
                .confirmed
                .is_some_and(|at| at.elapsed() < CONFIRMATION_LASTS);
            if self.confirm_approvals() && !confirmed {
                return Err(Error::ConfirmFirst);
            }
        }
        let vault = self.vault.as_ref().ok_or(Error::SignedOut)?;
        let (Some(server), Some(session)) = (&self.server, self.session.as_mut()) else {
            return Err(Error::SignedOut);
        };
        // Still waiting, with the key the person saw the phrase of.
        let now = server.sign_in_request(session, id)?;
        if now["requestApproved"].as_bool().is_some() || !now["responseDate"].is_null() {
            return Err(Error::Refused("that sign-in request was already answered"));
        }
        let wrapped = if approve {
            let key = now["publicKey"].as_str().and_then(|k| {
                base64::Engine::decode(&base64::engine::general_purpose::STANDARD, k).ok()
            });
            if key.as_deref() != Some(request.public_key()) {
                return Err(Error::Refused(
                    "that sign-in request changed since it was shown; deny it",
                ));
            }
            // The hybrid wrap, purpose 4, for this request and the account's
            // email (DESIGN.md, "Quantum-safe requests").
            Some(device_approval::wrap_user_key(
                request.public_key(),
                &request.id,
                &vault.email,
                vault.user_key(),
            )?)
        } else {
            None
        };
        server.answer_sign_in_request(session, id, wrapped.as_deref())?;
        if let Some((_, requests)) = &mut self.sign_in_requests {
            requests.retain(|r| r.id != id);
        }
        Ok(())
    }

    /// Which giving of the master password is current: the editor of an
    /// item that asks for it hands this back when saving, and a save from
    /// an editor opened under another is refused.
    pub fn grant(&self) -> u64 {
        self.grant
    }

    /// Whether an item's secrets may leave the core now: it doesn't ask for
    /// the master password again, or it was given for it.
    pub fn may_use(&self, item: &Item) -> bool {
        item.kept.reprompt == 0 || self.reprompted.as_deref() == Some(item.id.as_str())
    }

    /// An attachment's file, downloaded and opened (docs/core.md,
    /// "Attachments"): its name and contents, in memory.
    pub fn attachment(
        &mut self,
        id: &str,
        attachment_id: &str,
    ) -> Result<(String, Zeroizing<Vec<u8>>)> {
        self.attachment_to_fetch(id, attachment_id)?.open()
    }

    /// What fetching an attachment needs, once the server has said where its
    /// file is: the rest (the download, decrypting, saving) happens without
    /// the app, so a long download doesn't hold up its other calls.
    pub fn attachment_to_fetch(&mut self, id: &str, attachment_id: &str) -> Result<AttachmentFile> {
        let vault = self.vault.as_ref().ok_or(Error::SignedOut)?;
        let item = vault.item(id).ok_or(Error::Damaged("no such item"))?;
        if !self.may_use(item) {
            return Err(Error::MasterPasswordFirst);
        }
        let attachment = item
            .attachments
            .iter()
            .find(|a| a.id == attachment_id)
            .ok_or(Error::Damaged("no such attachment"))?;
        let key = attachment
            .key
            .clone()
            .ok_or(Error::Damaged("an attachment that can't be opened"))?;
        let name = attachment.name.clone();
        let (Some(server), Some(settings), Some(session)) =
            (&self.server, &self.settings, self.session.as_mut())
        else {
            return Err(Error::SignedOut);
        };
        let download = match server.attachment_download(session, id, attachment_id) {
            Ok(download) => download,
            Err(e) => {
                self.settle_session();
                return Err(e);
            }
        };
        // Asking may have refreshed the session, and the server may have
        // issued a new refresh token, as for a sync.
        keep_refresh_token(&*self.secrets, &self.store, settings, session);
        Ok(AttachmentFile {
            name,
            key,
            download,
        })
    }

    /// Saves an attachment to the Downloads folder (the home folder if
    /// there's none), next to anything of the same name rather than over
    /// it; answers where.
    pub fn save_attachment(&mut self, id: &str, attachment_id: &str) -> Result<PathBuf> {
        self.attachment_to_fetch(id, attachment_id)?.save()
    }

    /// Saves an attachment in `dir` (an iPhone's Documents folder, which
    /// Files shows), the same way.
    pub fn save_attachment_in(
        &mut self,
        id: &str,
        attachment_id: &str,
        dir: &std::path::Path,
    ) -> Result<PathBuf> {
        self.attachment_to_fetch(id, attachment_id)?.save_in(dir)
    }

    /// Saves an item, new (no id) or edited, then syncs. An organization's
    /// item being edited goes into `collection_ids` (its shared folders) as
    /// well, when they're given and differ from the ones it's in.
    ///
    /// Once the server has it, it's saved, whatever happens next: a sync
    /// that fails then (the connection dropped, say) doesn't make it a
    /// failure, or Save again would make a second one (`Saved::synced`).
    /// The item as the server saved it goes in the vault kept here, so it
    /// shows until a sync brings the rest.
    pub fn save(
        &mut self,
        id: Option<&str>,
        draft: &ItemDraft,
        collection_ids: &[String],
    ) -> Result<Saved> {
        let vault = self.vault.as_ref().ok_or(Error::SignedOut)?;
        // An organization's "Remove card item type" policy: an item it
        // leaves out isn't here, and no item becomes a kind it removes
        // (restricted_types.rs).
        if id.is_some_and(|id| vault.hides(id)) {
            return Err(Error::Damaged("no such item"));
        }
        let editing = id.and_then(|id| vault.item(id));
        if vault.restricted.refuses_new(draft.kind())
            && editing.is_none_or(|item| item.kind != draft.kind())
        {
            return Err(REMOVED_KIND);
        }
        // An organization's "Remove individual vault": nothing new in
        // Personal, and no change to the person's own items, as the server
        // has it; a new one goes in a shared folder (`new_item_places`).
        if id.is_none() && draft.organization_id.is_none() && vault.keeps_items_out.is_some() {
            return Err(NOT_IN_PERSONAL);
        }
        if editing.is_some_and(|item| vault.keeps_out(item).is_some()) {
            return Err(OWN_ITEM_KEPT_OUT);
        }
        // The editor reveals an item's secrets into its fields; one that asks
        // for the master password can't be edited before it's given, or its
        // empty fields would be saved over its secrets.
        if editing.is_some_and(|item| !self.may_use(item)) {
            return Err(Error::MasterPasswordFirst);
        }
        // Nor can one whose secrets the person may not see: the editor
        // would have saved blanks over them (docs/core.md, "Folders and
        // permissions"). The web vault edits those.
        if editing.is_some_and(|item| !vault.grid(item).see_passwords) {
            return Err(Error::Refused(
                "you can't see this item's passwords, so edit it in the web vault",
            ));
        }
        // Nor over a version its editor never showed: a sync may have brought
        // one while it was open. What it saved itself doesn't count. Nothing
        // syncs between here and the save: this call has the app to itself.
        if let (Some(item), Some(opened)) = (editing, &draft.opened) {
            let now = Opened::of(item);
            let saved_here = self.saved_here.as_ref();
            let its_own = saved_here.is_some_and(|saved| saved.made(&item.id, opened, &now));
            if !opened.same(&now) && !its_own {
                return Err(CHANGED_ELSEWHERE);
            }
        }
        let moved = editing.filter(|item| moves(item, collection_ids));
        // A move between shared folders is checked before anything is saved.
        if let Some(item) = moved {
            may_place(vault, item, collection_ids)?;
        }
        let moved = moved.is_some();
        let held = editing.map_or(Vec::new(), |item| item.collection_ids.clone());
        let body = vault.encrypt_item(draft, editing)?;
        let (Some(server), Some(session)) = (&self.server, self.session.as_mut()) else {
            return Err(Error::SignedOut);
        };
        let saved = server.save_item(session, id, body, collection_ids)?;
        // Then its shared folders, which the server changes on their own:
        // saved either way, so a refusal still leaves this device up to date.
        let placed = match (moved, id) {
            (true, Some(id)) => server.set_item_collections(session, id, collection_ids),
            _ => Ok(()),
        };
        if let (Some(id), Some(opened)) = (id, &draft.opened) {
            let folders = if moved && placed.is_ok() {
                collection_ids.to_vec()
            } else {
                held
            };
            let date = saved["revisionDate"].as_str().map(str::to_owned);
            let now = Opened::new(date, folders);
            self.saved_here = Some(SavedHere::new(id, opened, now));
        }
        let synced = self.sync();
        if synced.is_err() {
            // Shown as saved; a vault the answer doesn't open stays as it was.
            let _ = self.keep_saved("ciphers", &saved);
        }
        // The move's refusal, if any: the item is saved, but not moved.
        placed?;
        Ok(Saved {
            id: id
                .map(str::to_owned)
                .or_else(|| saved["id"].as_str().map(str::to_owned))
                .unwrap_or_default(),
            synced: synced.is_ok(),
        })
    }

    /// Puts an item or a folder as the server saved it (its answer to the
    /// save, which is as a sync has it) in the vault kept here (`list`:
    /// "ciphers" or "folders"), in place of the one it was or as a new one,
    /// and opens the vault again with it. For a save whose sync didn't come
    /// through; the next sync replaces the whole vault with the server's.
    /// Nothing is kept if the vault doesn't open with it.
    fn keep_saved(&mut self, list: &str, saved: &serde_json::Value) -> Result<()> {
        let id = saved["id"]
            .as_str()
            .ok_or(Error::Damaged("the server didn't say which item it saved"))?;
        let key = self
            .vault
            .as_ref()
            .ok_or(Error::SignedOut)?
            .user_key()
            .clone();
        let mut kept: serde_json::Value =
            serde_json::from_str(&self.store.sync().ok_or(Error::SignedOut)?)
                .map_err(|_| Error::Damaged("the vault kept here"))?;
        if kept[list].is_null() {
            kept[list] = serde_json::json!([]);
        }
        let listed = kept[list]
            .as_array_mut()
            .ok_or(Error::Damaged("the vault kept here"))?;
        match listed.iter_mut().find(|c| c["id"] == id) {
            Some(was) => *was = saved.clone(),
            None => listed.push(saved.clone()),
        }
        let text = kept.to_string();
        let vault = Vault::open(&Sync::from_json(&text)?, key)?;
        self.store.save_sync(&text)?;
        self.vault = Some(vault);
        Ok(())
    }

    /// Makes a folder, its name under the user key, as folders are
    /// (docs/core.md, "Items"), then syncs. Answers its id. Once the server
    /// has made it, it's made: a sync that fails then leaves it in the vault
    /// kept here (as `save` does), so trying again doesn't make another.
    pub fn create_folder(&mut self, name: &str) -> Result<String> {
        let name = Self::folder_name(name)?;
        let vault = self.vault.as_ref().ok_or(Error::SignedOut)?;
        let encrypted = vault.user_key().encrypt_str(&name).to_string();
        let (Some(server), Some(session)) = (&self.server, self.session.as_mut()) else {
            return Err(Error::SignedOut);
        };
        let id = server.create_folder(session, &encrypted)?;
        if self.sync().is_err() {
            let made = serde_json::json!({ "id": id, "name": encrypted, "object": "folder" });
            let _ = self.keep_saved("folders", &made);
        }
        Ok(id)
    }

    /// Makes a shared folder in an organization where the person may
    /// (`Vault::makes_folders`), its name encrypted with the organization's
    /// key, then syncs. Answers its id. A nested one is named for its parent
    /// ("Clients" inside "Work" is "Work/Clients"), as upstream's apps nest
    /// them. Nobody is given it: the organization's owners and admins see
    /// every shared folder, and give it to others in the web vault.
    pub fn create_collection(&mut self, organization_id: &str, name: &str) -> Result<String> {
        let name = Self::folder_name(name)?;
        let vault = self.vault.as_ref().ok_or(Error::SignedOut)?;
        if !vault.organizations.contains_key(organization_id) {
            return Err(Error::Damaged("no such organization"));
        }
        if !vault.makes_folders.contains(organization_id) {
            return Err(Error::Refused(
                "only the organization's owners and admins make its shared folders",
            ));
        }
        let encrypted = vault.encrypt_collection_name(organization_id, &name)?;
        let (Some(server), Some(session)) = (&self.server, self.session.as_mut()) else {
            return Err(Error::SignedOut);
        };
        let id = server.create_collection(session, organization_id, &encrypted)?;
        // Shown once a sync brings it: a shared folder isn't kept on its own.
        let _ = self.sync();
        Ok(id)
    }

    /// A login's websites that "Change password" can open a page for
    /// (change_password.rs, `websites`), in the item's order: none for an
    /// item that isn't a login, or has no website.
    pub fn change_password_websites(&self, id: &str) -> Result<Vec<(String, String)>> {
        let vault = self.vault.as_ref().ok_or(Error::SignedOut)?;
        let item = vault.item(id).ok_or(Error::Damaged("no such item"))?;
        if item.kind != crate::vault::ItemKind::Login {
            return Ok(Vec::new());
        }
        Ok(crate::change_password::websites(&item.uris))
    }

    /// Renames a folder, then syncs.
    pub fn rename_folder(&mut self, id: &str, name: &str) -> Result<()> {
        let name = Self::folder_name(name)?;
        let vault = self.vault.as_ref().ok_or(Error::SignedOut)?;
        if !vault.folders.contains_key(id) {
            return Err(Error::Damaged("no such folder"));
        }
        let encrypted = vault.user_key().encrypt_str(&name).to_string();
        let (Some(server), Some(session)) = (&self.server, self.session.as_mut()) else {
            return Err(Error::SignedOut);
        };
        server.rename_folder(session, id, &encrypted)?;
        self.sync()
    }

    /// Deletes a folder, then syncs; its items stay, in no folder.
    pub fn delete_folder(&mut self, id: &str) -> Result<()> {
        let (Some(server), Some(session)) = (&self.server, self.session.as_mut()) else {
            return Err(Error::SignedOut);
        };
        server.delete_folder(session, id)?;
        self.sync()
    }

    /// The profiles in the browsers on this computer, chosen by the rules
    /// for this account (browser_import.rs, DESIGN.md's "Which browser
    /// profiles"). Unlocked only; reads no passwords.
    #[cfg(not(phone))]
    pub fn browser_profiles(
        &self,
        home: &passbundle_browsers::Home,
    ) -> Result<crate::browser_import::Found> {
        let vault = self.vault.as_ref().ok_or(Error::SignedOut)?;
        Ok(crate::browser_import::find(
            home,
            &vault.email,
            self.store.sync().as_deref(),
        ))
    }

    /// Imports the passwords saved in the browser profiles the person just
    /// chose (`chosen`, by id), and no others (browser_import.rs): each new
    /// login is encrypted here with this account's keys, as any new item
    /// is, and saved to Personal, at most `BATCH` to a request; the ones to
    /// compare go in their browser's "Check these" folder, made first if the
    /// vault doesn't have it. Then syncs. Firefox's Primary Passwords, by
    /// profile id, are used for this read only. Nothing is read when the
    /// account is locked, has no session, or an organization keeps its items
    /// out of Personal. A request that fails may have saved some of them:
    /// importing again leaves out what's there, and it syncs first, so
    /// that's what's on the server now, even when the sync after the failure
    /// didn't come through. Nothing is read if that sync fails.
    #[cfg(not(phone))]
    pub fn import_from_browsers(
        &mut self,
        home: &passbundle_browsers::Home,
        keys: &dyn passbundle_browsers::Keys,
        chosen: &[String],
        primary_passwords: &std::collections::HashMap<String, Zeroizing<String>>,
    ) -> Result<crate::browser_import::Imported> {
        use crate::browser_import::{self as import, Organizations, BATCH};
        if self.vault.is_none() || self.server.is_none() || self.session.is_none() {
            return Err(Error::SignedOut);
        }
        if Organizations::from_sync(self.store.sync().as_deref())
            .keeps_items_out
            .is_some()
        {
            return Err(Error::Refused(KEEPS_ITEMS_OUT));
        }
        if self
            .vault
            .as_ref()
            .is_some_and(|v| v.restricted.refuses_new(crate::vault::ItemKind::Login))
        {
            return Err(REMOVED_KIND);
        }
        self.sync()?;
        let gathered = import::gather(home, keys, chosen, primary_passwords);
        let vault = self.vault.as_ref().ok_or(Error::SignedOut)?;
        let plan = import::plan(vault, gathered.logins);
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
        let names: Vec<String> = check_folders
            .iter()
            .map(|n| vault.user_key().encrypt_str(n).to_string())
            .collect();
        let ciphers = plan
            .new
            .iter()
            .map(|new| vault.encrypt_item(&new.draft, None))
            .collect::<Result<Vec<_>>>()?;
        let (Some(server), Some(session)) = (&self.server, self.session.as_mut()) else {
            return Err(Error::SignedOut);
        };
        // The folders first, so every request puts its items in the same ones.
        for (id, name) in kept.iter_mut().zip(&names) {
            if id.is_none() && !ciphers.is_empty() {
                *id = Some(server.create_folder(session, name)?);
            }
        }
        let folders: Vec<(Option<String>, String)> = kept.into_iter().zip(names).collect();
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
        let synced = self.sync().is_ok();
        sent?;
        Ok(import::Imported {
            profiles: gathered.profiles,
            added: plan.new.len(),
            to_check: plan.to_check(),
            already_there: plan.already_there,
            empty: gathered.empty,
            never_save: gathered.never_save,
            unreadable: gathered.unreadable,
            check_folders,
            synced,
        })
    }

    /// Turns off the chosen browser profiles' own password saving, leaving
    /// what they saved (browser_import.rs). Unlocked only.
    #[cfg(not(phone))]
    pub fn turn_off_browser_saving(
        &self,
        home: &passbundle_browsers::Home,
        chosen: &[String],
    ) -> Result<
        Vec<(
            String,
            Option<passbundle_browsers::Profile>,
            crate::browser_import::TurnOff,
        )>,
    > {
        if self.vault.is_none() {
            return Err(Error::SignedOut);
        }
        Ok(crate::browser_import::turn_off(home, chosen))
    }

    /// Whether importing from this computer's browsers was offered to this
    /// account here already: once by itself, then from the menu.
    pub fn browser_import_offered(&self) -> bool {
        self.store.browser_import_offered()
    }

    pub fn set_browser_import_offered(&self) -> Result<()> {
        self.store.save_browser_import_offered()
    }

    /// A folder's name, trimmed; refused when empty.
    fn folder_name(name: &str) -> Result<String> {
        let name = name.trim();
        if name.is_empty() {
            return Err(Error::Refused("a folder needs a name"));
        }
        Ok(name.to_owned())
    }

    /// The logins in use with a passkey for a site (by its ID), that the core
    /// can sign with, for a phone's list of passkeys (docs/phones.md,
    /// "Passkeys"). Not one in the trash or archived.
    pub fn passkeys_for(&self, rp_id: &str) -> Vec<&Item> {
        let Some(vault) = self.vault.as_ref() else {
            return Vec::new();
        };
        vault
            .items
            .iter()
            .filter(|i| i.in_use())
            .filter(|i| {
                i.passkey
                    .as_ref()
                    .is_some_and(|p| p.usable && p.rp_id == rp_id)
            })
            .collect()
    }

    /// Signs in to a site with a login's passkey (docs/core.md, "Passkeys"):
    /// the authenticator data and the signature over it and the client data
    /// hash. `user_verified` says the person proved who they are in this
    /// sign-in. A login that asks for the master password asks first (and
    /// giving it counts as proof). A passkey that counts its uses has its
    /// counter raised and the login saved before it signs; offline, it's
    /// refused. So is one that counts in a login the server won't take a
    /// change to, one of the person's own where an organization keeps items
    /// out of Personal (`Vault::keeps_out`), before anything is signed: a
    /// site may refuse a counter that didn't move, and one raised but not
    /// saved would be used again next time (docs/core.md, "Passkeys").
    pub fn passkey_assert(
        &mut self,
        id: &str,
        rp_id: &str,
        client_data_hash: &[u8; 32],
        user_verified: bool,
    ) -> Result<PasskeyAssertion> {
        use crate::passkey::{authenticator_data, credential_id, flags};
        let vault = self.vault.as_ref().ok_or(Error::SignedOut)?;
        let item = vault.item(id).ok_or(Error::Damaged("no such item"))?;
        if !self.may_use(item) {
            return Err(Error::MasterPasswordFirst);
        }
        if item.deleted {
            return Err(Error::Refused("that login is in the trash"));
        }
        if item.archived {
            return Err(Error::Refused("that login is archived"));
        }
        // Proof is what the caller just asked for, never an earlier grant.
        let verified = user_verified;
        let passkey = item
            .passkey
            .as_ref()
            .ok_or(Error::Damaged("a login with no passkey"))?;
        if passkey.rp_id != rp_id {
            return Err(Error::Refused("it's a passkey for another site"));
        }
        // One that counts saves its login as it signs in, which the server
        // refuses for one of the person's own where an organization keeps
        // items out of Personal: said here, before anything is signed or
        // sent, in words that say what to do.
        if passkey.counter > 0 && vault.keeps_out(item).is_some() {
            return Err(COUNTING_PASSKEY_KEPT_OUT);
        }
        let key = passkey.key()?;
        let raw_id = credential_id(&passkey.credential_id)?;
        let user_handle = match &passkey.user_handle {
            Some(handle) => crate::passkey::base64_either(handle)
                .ok_or(Error::Damaged("a passkey's user handle that isn't base64"))?,
            None => Vec::new(),
        };
        let mut counter = passkey.counter;
        if counter > 0 {
            counter = counter
                .checked_add(1)
                .ok_or(Error::Refused("a passkey's counter is at its end"))?;
            let stored = item
                .kept
                .fido2_credentials
                .as_ref()
                .ok_or(Error::Damaged("a login with no passkey"))?;
            let body = vault.encrypt_item_with(
                &ItemDraft::of(item),
                Some(item),
                Some(passkey.with_counter(stored, counter)),
            )?;
            let collection_ids = item.collection_ids.clone();
            let (Some(server), Some(session)) = (&self.server, self.session.as_mut()) else {
                return Err(Error::SignedOut);
            };
            server.save_item(session, Some(id), body, &collection_ids)?;
            // Saved: a sync that fails now only leaves this device behind, and
            // the next use is refused by the server's revision check rather
            // than reusing a counter.
            let _ = self.sync();
        }
        let mut set = flags::USER_PRESENT | flags::BACKUP_ELIGIBLE | flags::BACKED_UP;
        if verified {
            set |= flags::USER_VERIFIED;
        }
        let authenticator_data = authenticator_data(rp_id, set, counter, None);
        let signature = key.sign(&authenticator_data, client_data_hash);
        Ok(PasskeyAssertion {
            authenticator_data,
            signature,
            credential_id: raw_id,
            user_handle,
        })
    }

    /// Makes a passkey for a site (docs/core.md, "Passkeys", "Making one"):
    /// a new ES256 key in upstream's format, saved into the login `new.login`
    /// names (replacing the site's passkey for this account if it has it,
    /// keeping its password, and filling in its username if it had none) or
    /// a new login for the site, before the site hears of it. The login must
    /// be one the phones offer for it (`Vault::passkey_target`); a new one
    /// goes in Personal, or in a shared folder where an organization keeps
    /// items out of Personal, and only where the phones would offer a new
    /// login (`new_passkey_login`). Refused, with nothing made, if the vault
    /// already has one of the site's `exclude` credentials; offline, it's
    /// refused too.
    pub fn passkey_create(&mut self, new: &NewPasskey<'_>) -> Result<PasskeyMade> {
        use crate::passkey::{
            attestation_object, authenticator_data, credential_id, flags, Attested, Key,
        };
        use base64::Engine;
        let b64url = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let vault = self.vault.as_ref().ok_or(Error::SignedOut)?;
        if vault.has_passkey_among(new.rp_id, new.exclude) {
            return Err(Error::Refused(ALREADY_HAS_PASSKEY));
        }
        let site = crate::matching::PasskeySite {
            rp_id: new.rp_id,
            user_handle: new.user_handle,
            app: new.app,
        };
        let editing = match new.login {
            Some(id) => {
                let item = vault.item(id).ok_or(Error::Damaged("no such item"))?;
                // Only a login the phones would offer: one the person may
                // change, with this account's passkey for the site or none.
                vault.passkey_target(item, &site)?;
                if !self.may_use(item) {
                    return Err(Error::MasterPasswordFirst);
                }
                Some(item)
            }
            None => None,
        };
        // A new login's place, checked before anything is made, as the
        // phones checked it before offering one (`new_passkey_login`):
        // Personal, or a shared folder where an organization keeps items
        // out of it.
        let place = match editing {
            Some(_) => None,
            None => self.new_passkey_login()?,
        };
        let mut draft = match editing {
            Some(item) => ItemDraft::of(item),
            // Named after the site's ID, which the passkey is bound to, not
            // the name the site gives itself, which any site can make up.
            None => ItemDraft {
                name: new.rp_id.to_owned(),
                uris: vec![format!("https://{}", new.rp_id)],
                organization_id: place.as_ref().map(|(org, _)| org.clone()),
                ..ItemDraft::default()
            },
        };
        if draft.username.as_deref().is_none_or(str::is_empty) {
            draft.username = new.user_name.map(str::to_owned);
        }
        let key = Key::generate();
        let stored_id = crate::passkey::new_credential_id();
        let raw_id = credential_id(&stored_id)?;
        let value_key = vault.value_key(&draft, editing)?;
        let enc = |text: &str| serde_json::Value::String(value_key.encrypt_str(text).to_string());
        let credential = serde_json::json!([{
            "credentialId": enc(&stored_id),
            "keyType": enc("public-key"),
            "keyAlgorithm": enc("ECDSA"),
            "keyCurve": enc("P-256"),
            "keyValue": enc(&key.to_stored()?),
            "rpId": enc(new.rp_id),
            "rpName": new.rp_name.map(enc),
            "userHandle": enc(&b64url(new.user_handle)),
            "userName": new.user_name.map(enc),
            "counter": enc("0"),
            "userDisplayName": new.user_display_name.map(enc),
            "discoverable": enc(if new.discoverable { "true" } else { "false" }),
            "creationDate": crate::vault::now_iso8601(),
        }]);
        let body = vault.encrypt_item_with(&draft, editing, Some(credential))?;
        let collection_ids = match (editing, place) {
            (Some(item), _) => item.collection_ids.clone(),
            (None, Some((_, folder))) => vec![folder],
            (None, None) => Vec::new(),
        };
        let (Some(server), Some(session)) = (&self.server, self.session.as_mut()) else {
            return Err(Error::SignedOut);
        };
        let saved = server.save_item(session, new.login, body, &collection_ids)?;
        let item_id = match new.login {
            Some(id) => id.to_owned(),
            None => saved["id"]
                .as_str()
                .map(str::to_owned)
                .ok_or(Error::Damaged("the server didn't say which login it saved"))?,
        };
        // Saved: the site gets its answer even if this sync fails.
        let _ = self.sync();
        let mut set = flags::USER_PRESENT | flags::BACKUP_ELIGIBLE | flags::BACKED_UP;
        if new.user_verified {
            set |= flags::USER_VERIFIED;
        }
        let authenticator_data = authenticator_data(
            new.rp_id,
            set,
            0,
            Some(&Attested {
                credential_id: &raw_id,
                public: key.public(),
            }),
        );
        Ok(PasskeyMade {
            attestation_object: attestation_object(&authenticator_data),
            authenticator_data,
            public_key: key.public_der()?,
            credential_id: raw_id,
            item_id,
        })
    }

    /// Where a new item goes when nobody picks a place for it (a new
    /// passkey's login): Personal (None), or where an organization keeps
    /// items out of it, a shared folder (`new_item_places`, `start`), as its
    /// organization and its id. With none, it's refused, saying what to do.
    fn new_item_place(&self) -> Result<Option<(String, String)>> {
        let places = self.new_item_places();
        if places.nowhere() {
            return Err(NO_SHARED_FOLDER);
        }
        Ok(places.start)
    }

    /// Where a new passkey's new login goes (`passkey_create` with no
    /// login named), as the editor makes one: Personal (None), or where an
    /// organization keeps items out of it, a shared folder
    /// (`new_item_place`), as its organization and its id. Refused where
    /// none can be made: an organization's policy removes logins
    /// (restricted_types.rs), or keeps items out of Personal and the person
    /// has no shared folder to add to. The phones ask first, before they
    /// offer a new login (`no_new_passkey_login`).
    pub fn new_passkey_login(&self) -> Result<Option<(String, String)>> {
        let vault = self.vault.as_ref().ok_or(Error::SignedOut)?;
        if vault.restricted.refuses_new(crate::vault::ItemKind::Login) {
            return Err(REMOVED_KIND);
        }
        self.new_item_place()
    }

    /// Why a new passkey can't go in a new login in this account, in the
    /// words the phones show in place of offering one, before anyone picks
    /// it (`pb_passkey_logins`, each account's `noNewLogin`); None where it
    /// can (`new_passkey_login`). With nowhere to put it, the organization
    /// keeping items out of Personal is named, as the editor's New names it
    /// (`NewItemPlaces::nowhere_words`).
    pub fn no_new_passkey_login(&self) -> Option<String> {
        let refused = self.new_passkey_login().err()?;
        let named = (refused == NO_SHARED_FOLDER)
            .then(|| self.new_item_places().nowhere_words())
            .flatten();
        Some(named.unwrap_or_else(|| refused.to_string()))
    }

    /// The shared folder a new passkey's new login would go in
    /// (`new_passkey_login`), by name, for the phones to say before it's
    /// saved: others can use it there (`pb_passkey_logins`, each account's
    /// `newLoginFolder`). None where it goes in Personal, or nowhere.
    pub fn new_passkey_login_folder(&self) -> Option<String> {
        let (_, folder) = self.new_passkey_login().ok()??;
        self.vault.as_ref()?.collections.get(&folder).cloned()
    }

    /// Where a new item may go, the one rule every screen that makes one
    /// keeps to (the editor, Android's autofill saving into it, and a new
    /// passkey's login): Personal and the person's own folders, unless an
    /// organization keeps items out of Personal (`Vault::keeps_items_out`;
    /// the server would refuse it there). Then only a shared folder the
    /// person may add items to, as an import has them
    /// (`import_shared_folders`), starting in the first where they may also
    /// edit items and see passwords, before any other.
    ///
    /// Why those first: a passkey in a folder that hides passwords still
    /// signs in (it's used and never shown, as a hidden password still
    /// fills: `passkey_assert` doesn't ask for see passwords), so such a
    /// folder is used when it's the only one. But its login can't take the
    /// account's next passkey for the site in place of this one
    /// (`Vault::passkey_target` needs edit and see passwords, as the editor
    /// does), so signing up there again would leave two.
    pub fn new_item_places(&self) -> NewItemPlaces {
        let Some(vault) = self.vault.as_ref() else {
            return NewItemPlaces::default();
        };
        let Some(keeps_items_out) = vault.keeps_items_out.clone() else {
            return NewItemPlaces::default();
        };
        let shared: Vec<(String, String)> = self
            .import_shared_folders()
            .into_iter()
            .map(|(folder, _, organization, _)| (organization, folder))
            .collect();
        let replaceable = |id: &str| {
            vault
                .collection_grids
                .get(id)
                .is_some_and(|g| g.edit && g.see_passwords)
        };
        let start = shared
            .iter()
            .find(|(_, folder)| replaceable(folder))
            .or_else(|| shared.first())
            .cloned();
        NewItemPlaces {
            keeps_items_out: Some(keeps_items_out),
            shared,
            start,
        }
    }

    /// Favorites an item or not, then syncs: the person's own mark, as
    /// upstream's partial update keeps it, so an item they can't edit takes
    /// it too.
    pub fn set_favorite(&mut self, id: &str, favorite: bool) -> Result<()> {
        let vault = self.vault.as_ref().ok_or(Error::SignedOut)?;
        let item = vault.item(id).ok_or(Error::Damaged("no such item"))?;
        let folder = item.folder_id.clone();
        let (Some(server), Some(session)) = (&self.server, self.session.as_mut()) else {
            return Err(Error::SignedOut);
        };
        server.set_favorite(session, id, folder.as_deref(), favorite)?;
        self.sync()
    }

    /// Archives an item, or takes it out of the archive (`archived` false),
    /// then syncs: the person's own mark, as the server keeps it, so an item
    /// they can't edit takes it too. Archived items stay out of the lists,
    /// search, and filling (`Item::in_use`). Answers whether the sync after
    /// it came through; the item shows as it now is either way.
    pub fn set_archived(&mut self, id: &str, archived: bool) -> Result<bool> {
        let vault = self.vault.as_ref().ok_or(Error::SignedOut)?;
        let item = vault.item(id).ok_or(Error::Damaged("no such item"))?;
        if item.deleted {
            return Err(Error::Refused(
                "that item is in the trash; restore it first",
            ));
        }
        let (Some(server), Some(session)) = (&self.server, self.session.as_mut()) else {
            return Err(Error::SignedOut);
        };
        let saved = server.set_archived(session, id, archived)?;
        let synced = self.sync().is_ok();
        if !synced {
            // Shown as it is now; a vault the answer doesn't open stays as it was.
            let _ = self.keep_saved("ciphers", &saved);
        }
        Ok(synced)
    }

    /// How the app looks on this device: whether logins show their
    /// websites' icons.
    pub fn appearance(&self) -> crate::store::Appearance {
        self.device.appearance()
    }

    /// Whether PassBundle's windows may be in screenshots, screen
    /// recordings, and screen sharing on this computer (`store::Screenshots`).
    pub fn screenshots(&self) -> crate::store::Screenshots {
        self.device.screenshots()
    }

    pub fn set_screenshots(&mut self, screenshots: crate::store::Screenshots) -> Result<()> {
        self.device.save_screenshots(&screenshots)
    }

    pub fn set_appearance(&mut self, appearance: crate::store::Appearance) -> Result<()> {
        self.device.save_appearance(&appearance)?;
        self.appearance_changed();
        Ok(())
    }

    /// How the app looks changed (here, or for another account on this
    /// device): with icons off, the ones kept go.
    pub fn appearance_changed(&mut self) {
        if !self.device.appearance().show_icons {
            self.forget_icons();
        }
    }

    /// What fetching a website's icon needs, away from the app (ffi.rs,
    /// `pb_icon`): the server's address, and which emptying of the icons
    /// it's for (`keep_icon`), while the vault is open and icons are on.
    pub fn icon_source(&self) -> Option<(String, u64)> {
        self.vault.as_ref()?;
        if !self.device.appearance().show_icons {
            return None;
        }
        let server = self.settings.as_ref()?.server.clone();
        Some((server, self.icon_session))
    }

    /// A host's icon as the server gave it while the vault's been open:
    /// Some(Some(icon)), Some(None) when it had none, None to ask it.
    pub fn kept_icon(&mut self, host: &str) -> Option<Option<&[u8]>> {
        self.icon_source()?;
        self.icons.get(host)
    }

    /// Keeps what the server answered for a host, if the icons haven't been
    /// emptied since `icon_source` said `session`.
    pub fn keep_icon(&mut self, session: u64, host: &str, icon: Option<Vec<u8>>) {
        if self.icon_source().is_some_and(|(_, now)| now == session) {
            self.icons.put(host, icon);
        }
    }

    fn forget_icons(&mut self) {
        self.icons.clear();
        self.icon_session += 1;
    }

    /// An item's past versions (history.rs), from the server, opened: kept
    /// until another item's are asked for, or the vault locks.
    pub fn history(&mut self, id: &str) -> Result<&History> {
        let vault = self.vault.as_ref().ok_or(Error::SignedOut)?;
        let item = vault.item(id).ok_or(Error::Damaged("no such item"))?;
        if !self.may_use(item) {
            return Err(Error::MasterPasswordFirst);
        }
        let (Some(server), Some(session)) = (&self.server, self.session.as_mut()) else {
            return Err(Error::SignedOut);
        };
        let answer = server.item_history(session, id)?;
        let hide_passwords = answer["hidePasswords"].as_bool() != Some(false);
        let versions = answer["data"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|v| Version {
                id: v["id"].as_str().unwrap_or_default().to_owned(),
                revision_date: v["revisionDate"].as_str().map(str::to_owned),
                saved_by: v["savedBy"].clone(),
                // Without the item's passwords, the server sends no contents.
                item: (!hide_passwords && v["cipher"].is_object())
                    .then(|| vault.open_version(&v["cipher"]).ok())
                    .flatten(),
            })
            .collect();
        self.history = Some(History {
            id: id.to_owned(),
            hide_passwords,
            versions,
        });
        Ok(self.history.as_ref().expect("just kept"))
    }

    /// The kept history of an item, if it's the one asked for last.
    pub fn kept_history(&self, id: &str) -> Option<&History> {
        self.history.as_ref().filter(|h| h.id == id)
    }

    /// Puts an item back as one of its versions had it (asked for with
    /// `history`), as a normal edit, then syncs.
    pub fn restore_version(&mut self, id: &str, version_id: &str) -> Result<()> {
        let vault = self.vault.as_ref().ok_or(Error::SignedOut)?;
        let current = vault.item(id).ok_or(Error::Damaged("no such item"))?;
        if !self.may_use(current) {
            return Err(Error::MasterPasswordFirst);
        }
        let grid = vault.grid(current);
        if !grid.edit || !grid.see_passwords || current.deleted {
            return Err(Error::Refused("you can't restore this item's versions"));
        }
        let version = self
            .kept_history(id)
            .and_then(|h| h.versions.iter().find(|v| v.id == version_id))
            .and_then(|v| v.item.as_ref())
            .ok_or(Error::Damaged("no such version"))?;
        let body = vault.encrypt_restore(version, current)?;
        let collections = current.collection_ids.clone();
        let (Some(server), Some(session)) = (&self.server, self.session.as_mut()) else {
            return Err(Error::SignedOut);
        };
        server.save_item(session, Some(id), body, &collections)?;
        self.history = None;
        self.sync()
    }

    /// Clears an item's history for everyone (no `version_id`), or deletes
    /// one version, where the person may (the server decides too).
    pub fn delete_history(&mut self, id: &str, version_id: Option<&str>) -> Result<()> {
        let vault = self.vault.as_ref().ok_or(Error::SignedOut)?;
        let item = vault.item(id).ok_or(Error::Damaged("no such item"))?;
        if !vault.may_clear_history(item) {
            return Err(Error::Refused("you can't clear this item's history"));
        }
        let (Some(server), Some(session)) = (&self.server, self.session.as_mut()) else {
            return Err(Error::SignedOut);
        };
        server.delete_history(session, id, version_id)?;
        self.history = None;
        Ok(())
    }

    pub fn trash(&mut self, id: &str) -> Result<()> {
        // One an organization's "Remove card item type" policy leaves out
        // isn't here.
        if self.vault.as_ref().is_some_and(|v| v.hides(id)) {
            return Err(Error::Damaged("no such item"));
        }
        let (Some(server), Some(session)) = (&self.server, self.session.as_mut()) else {
            return Err(Error::SignedOut);
        };
        server.trash_item(session, id)?;
        self.sync()
    }

    /// Copies one of an item's values: "username", "password", "totp" (the
    /// current code, where codes show: codes.rs), "notes", "field:<index>",
    /// or a card's or an identity's (`Item::detail`); or a Send's link
    /// (`SEND_LINK`, with the Send's id). Secrets clear after 30 seconds.
    pub fn copy(&self, id: &str, what: &str) -> Result<()> {
        // The generator's password, and a Send's link (`id` is the Send's):
        // whoever has the link opens the Send, so it's a secret.
        if (id.is_empty() && what == "generated") || what == SEND_LINK {
            return clipboard::copy_secret(&self.value(id, what)?, clipboard::CLEAR_AFTER);
        }
        let item = self
            .vault
            .as_ref()
            .and_then(|v| v.item(id))
            .ok_or(Error::Damaged("no such item"))?;
        if copies_plain(item, what) {
            return clipboard::copy_text(&self.value_to_copy(id, what)?);
        }
        clipboard::copy_secret(&self.value_to_copy(id, what)?, clipboard::CLEAR_AFTER)
    }

    /// The value `copy` copies, on a computer or (through its native piece)
    /// a phone: never a secret the person's shared folder hides from them,
    /// as the screens never offer it (`Item::is_secret`). Every copy of an
    /// item's value comes through here, so the copy is noted here for the
    /// item's organization's event log, as upstream's apps note it
    /// (app/activity.rs): nothing for the person's own items.
    pub fn value_to_copy(&self, id: &str, what: &str) -> Result<zeroize::Zeroizing<String>> {
        if self.hides(id, what) {
            return Err(Error::Refused(
                "your organization hides this item's passwords from you",
            ));
        }
        let value = self.value(id, what)?;
        self.note(id, crate::activity::Action::Copied(what));
        Ok(value)
    }

    /// Whether an item's value is one the person's shared folder hides from
    /// them (`Item::is_secret`): it may fill where they don't see it, and is
    /// never shown or copied.
    pub fn hides(&self, id: &str, what: &str) -> bool {
        self.vault.as_ref().is_some_and(|vault| {
            vault
                .item(id)
                .is_some_and(|item| item.is_secret(what) && !vault.grid(item).see_passwords)
        })
    }

    /// The value `copy` copies. On phones the app's native piece puts it on
    /// the clipboard itself (docs/phones.md, "Copying"), and autofill fills
    /// from it. An item's current code only where codes show (codes.rs).
    pub fn value(&self, id: &str, what: &str) -> Result<zeroize::Zeroizing<String>> {
        if what == SEND_LINK {
            return self.send_link(id);
        }
        // The generator's last password, for its Copy.
        if id.is_empty() && what == "generated" {
            return self
                .generated
                .as_ref()
                .filter(|_| self.vault.is_some())
                .map(|g| Zeroizing::new(g.as_str().to_owned()))
                .ok_or(Error::Damaged("nothing to copy"));
        }
        let vault = self.vault.as_ref().ok_or(Error::Damaged("no such item"))?;
        let item = vault.item(id).ok_or(Error::Damaged("no such item"))?;
        item_value(vault, item, what, self.may_use(item))
    }
}

/// Whether `copy` copies `what` of `item` as plain text, not a secret: its
/// username, and a card's or an identity's plain details. An account's and
/// a local vault's (local/vault/values.rs) alike.
pub(crate) fn copies_plain(item: &Item, what: &str) -> bool {
    let plain_detail = item.details.iter().any(|d| d.key == what && !d.secret);
    what == "username" || crate::vault::PLAIN_DETAILS.contains(&what) || plain_detail
}

/// One of an item's values, as `App::value` gives it, for an account and a
/// local vault (local/vault/values.rs) alike: anything but the username only
/// where the item's secrets may be used (`may_use`), and its current code
/// only where codes show (codes.rs).
pub(crate) fn item_value(
    vault: &Vault,
    item: &Item,
    what: &str,
    may_use: bool,
) -> Result<zeroize::Zeroizing<String>> {
    if what != "username" && !may_use {
        return Err(Error::MasterPasswordFirst);
    }
    if what == "username" {
        return Ok(zeroize::Zeroizing::new(
            item.username.clone().unwrap_or_default(),
        ));
    }
    if let Some(detail) = item.detail(what) {
        return Ok(detail);
    }
    if let Some(detail) = item.details.iter().find(|d| d.key == what) {
        return Ok(Zeroizing::new(detail.value.as_str().to_owned()));
    }
    let secret = match what {
        "password" => item.password.as_ref().map(|p| p.as_str().to_owned()),
        "notes" => item.notes.as_ref().map(|n| n.as_str().to_owned()),
        "totp" => {
            // Only where Premium or the item's organization gives codes
            // (codes.rs): the key stays, for the editor.
            if !vault.shows_code(item) {
                return Err(Error::Refused(crate::codes::NEEDS_PREMIUM));
            }
            let totp = crate::totp::Totp::parse(
                item.totp
                    .as_deref()
                    .ok_or(Error::Damaged("no one-time code"))?,
            )?;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            Some(totp.code_at(now))
        }
        // A template's one-time code field's current code
        // (templates.rs), by the same rule as a login's.
        other if other.starts_with("fieldCode:") => {
            if !vault.shows_code(item) {
                return Err(Error::Refused(crate::codes::NEEDS_PREMIUM));
            }
            let key = other
                .strip_prefix("fieldCode:")
                .and_then(|i| i.parse::<usize>().ok())
                .and_then(|i| crate::templates::field_code_key(item, i))
                .ok_or(Error::Damaged("no one-time code"))?;
            let totp = crate::totp::Totp::parse(key)?;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            Some(totp.code_at(now))
        }
        other => other
            .strip_prefix("field:")
            .and_then(|i| i.parse::<usize>().ok())
            .and_then(|i| item.fields.get(i))
            .map(|f| f.value.as_str().to_owned()),
    }
    .map(zeroize::Zeroizing::new)
    .ok_or(Error::Damaged("nothing to copy"))?;
    Ok(secret)
}

/// Why making a passkey was refused when the site already has one of its
/// credentials in the vault (WebAuthn's InvalidStateError).
pub const ALREADY_HAS_PASSKEY: &str =
    "PassBundle already has a passkey for this account on this site";

/// What asking the server about an account needs, taken from the app under
/// the core's lock (`App::push_prep`) and used without it.
pub struct PushPrep {
    token: TokenPrep,
    email: String,
    its_me: Vec<String>,
}

/// What reaching an account's server takes, made ready in the core without
/// asking the server (`App::token_prep`): the server, and the access token
/// to ask with or the refresh token to get one with. A session that needs
/// refreshing is refreshed apart from the app's other calls
/// (`TokenPrep::access`), and what that gave is handed back to the account
/// (`App::token_refreshed`), only to the same session.
pub struct TokenPrep {
    server: Server,
    token: PrepToken,
}

impl TokenPrep {
    /// The server it's for.
    pub(crate) fn server(&self) -> &Server {
        &self.server
    }

    /// The access token to ask with, refreshing the session first where it
    /// needs it, apart from the app's other calls, and one refresh of the session at
    /// a time (`Server::refreshed`). What a refresh gave comes with it, for
    /// `App::token_refreshed`.
    pub fn access(
        &self,
        within: Option<std::time::Duration>,
    ) -> Result<(Zeroizing<String>, Option<Refreshed>)> {
        match &self.token {
            PrepToken::Ready(access) => Ok((access.clone(), None)),
            PrepToken::Session { refresh, .. } | PrepToken::Kept { refresh } => {
                let refreshed = self.server.refreshed(refresh, within)?;
                Ok((refreshed.access_token.clone(), Some(refreshed)))
            }
        }
    }
}

/// The access token to ask with, or the refresh token to get one with.
enum PrepToken {
    /// The open session's, good for a minute more.
    Ready(Zeroizing<String>),
    /// The open session's refresh token: its access token ends within a
    /// minute (an unlock's session has none yet). `grant` is the app's
    /// count of locks when it was taken, so what it refreshed goes back
    /// only to that same open vault.
    Session {
        refresh: Zeroizing<String>,
        grant: u64,
    },
    /// Locked: the refresh token kept beside the vault.
    Kept { refresh: Zeroizing<String> },
}

impl PushPrep {
    /// The call, refreshing the session first where it needs it: never with
    /// the core held. `within` gives each request up after that long (the
    /// usual limits without it). What a refresh gave goes back with it, for
    /// `App::push_refreshed`.
    pub fn call(
        &self,
        within: Option<std::time::Duration>,
    ) -> Result<(crate::push::PushCall, Option<Refreshed>)> {
        let (access, refreshed) = self.token.access(within)?;
        let call =
            crate::push::PushCall::new(self.token.server.clone(), access, self.email.clone())
                .with_its_me(self.its_me.clone());
        Ok((call, refreshed))
    }
}

/// What asking the server for sign-in requests needs, made ready in the core
/// (`App::sign_in_requests_prep`); the session is refreshed, if it needs it,
/// apart from the app's other calls (`call`).
pub struct SignInRequestsPrep {
    token: TokenPrep,
    email: String,
}

impl SignInRequestsPrep {
    /// The call, the session refreshed first where it needs it, apart from
    /// the app's other calls; what a refresh gave comes with it, for
    /// `App::sign_in_requests_refreshed`.
    pub fn call(&self) -> Result<(SignInRequestsCall, Option<Refreshed>)> {
        let (access, refreshed) = self.token.access(None)?;
        // As `Session::from_approval` reads it, from the token it asks with.
        let approves = crate::server::signed_in_with(&access).as_deref() != Some("authrequest");
        Ok((
            SignInRequestsCall {
                server: self.token.server.clone(),
                access_token: access,
                email: self.email.clone(),
                approves,
            },
            refreshed,
        ))
    }
}

/// Asking the server for sign-in requests without holding the app
/// (`App::sign_in_requests_call`).
pub struct SignInRequestsCall {
    server: Server,
    access_token: Zeroizing<String>,
    email: String,
    /// Whether this session may approve a "Sign in with a device" request:
    /// not one that began from an approval itself (`Session::from_approval`).
    pub approves: bool,
}

impl SignInRequestsCall {
    /// The server's list, and its clock; for a session that may not approve
    /// one, none, without asking.
    pub fn fetch(&self) -> Result<(serde_json::Value, Option<u64>)> {
        if !self.approves {
            return Ok((serde_json::json!({ "data": [] }), None));
        }
        self.server.pending_sign_in_requests(&self.access_token)
    }

    /// The server's list of sign-ins on new devices waiting for approval
    /// (new_device.rs), with its clock in it (`serverDate`).
    pub fn fetch_new_devices(&self) -> Result<serde_json::Value> {
        self.server.waiting_new_devices(&self.access_token)
    }
}

/// Whether putting an organization's item in `collection_ids` (its shared
/// folders) changes where it is: they're given, and aren't the ones it's in.
fn moves(item: &Item, collection_ids: &[String]) -> bool {
    let mut held = item.collection_ids.clone();
    let mut asked = collection_ids.to_vec();
    held.sort();
    asked.sort();
    asked.dedup();
    item.organization_id.is_some() && !asked.is_empty() && held != asked
}

/// Whether the person may move an organization's item into `collection_ids`
/// from the shared folders it's in, checked as the server checks it
/// (change_item_folders): share in each folder it leaves, and create in each
/// it joins, with share on the item. Folders the person doesn't reach stay
/// as they are. The one check for a move, from the editor (`App::save`) or
/// for several items at once (`App::bulk`).
fn may_place(vault: &Vault, item: &Item, collection_ids: &[String]) -> Result<()> {
    let grid = vault.grid(item);
    if !grid.edit {
        return Err(Error::Refused(
            "your organization doesn't let you change this item's shared folders",
        ));
    }
    let leaves = item
        .collection_ids
        .iter()
        .filter(|c| !collection_ids.contains(c));
    for c in leaves {
        if vault.collection_grids.get(c).is_some_and(|g| !g.share) {
            return Err(Error::Refused(
                "your organization doesn't let you move items out of this shared folder",
            ));
        }
    }
    let joins = collection_ids
        .iter()
        .filter(|c| !item.collection_ids.contains(c));
    for c in joins {
        if !grid.share || !vault.collection_grids.get(c).is_some_and(|g| g.create) {
            return Err(Error::Refused(
                "your organization doesn't let you add this item to that shared folder",
            ));
        }
    }
    Ok(())
}

/// Keeps the session's refresh token: in the OS's secret store, or where
/// that doesn't keep them (the Mac's: secrets.rs), sealed under a key from
/// the account's user key in the account's folder.
fn keep_refresh_token(
    secrets: &dyn SecretStore,
    store: &Store,
    settings: &Settings,
    session: &Session,
) {
    if secrets.keeps_refresh_tokens() {
        secrets.keep(&settings.server, &settings.email, &session.refresh_token);
    } else {
        let sealed = crate::secrets::seal_refresh_token(session.user_key(), &session.refresh_token);
        if let Err(e) = store.save_sealed_refresh_token(&sealed) {
            // Nothing to stop for: the session goes on, and at worst the
            // next unlock asks to sign in again. Said on standard error,
            // without the token, so a run from a terminal shows why.
            use std::io::Write;
            let why = match e {
                Error::Disk { full: true } => "this device is out of space",
                _ => "its folder couldn't be written",
            };
            let _ = writeln!(
                std::io::stderr(),
                "PassBundle: the session wasn't kept for next time ({why}), so the next unlock may ask to sign in again."
            );
        }
    }
}

/// The refresh token kept for the account, with its vault just opened by
/// `user_key`: a sealed one opens only with it.
fn kept_refresh_token(
    secrets: &dyn SecretStore,
    store: &Store,
    settings: &Settings,
    user_key: &SymmetricKey,
) -> Option<Zeroizing<String>> {
    if secrets.keeps_refresh_tokens() {
        secrets.get(&settings.server, &settings.email)
    } else {
        crate::secrets::open_refresh_token(user_key, &store.sealed_refresh_token()?)
    }
}

/// Forgets the account's refresh token, wherever it's kept.
fn forget_refresh_token(secrets: &dyn SecretStore, store: &Store, settings: &Settings) {
    secrets.forget(&settings.server, &settings.email);
    store.forget_sealed_refresh_token();
}

/// A sync is for the account whose vault is kept here, by its id on the
/// server, or for a new one (nothing kept yet): a server that answers with
/// another account's vault is refused, and nothing of it is kept. An
/// account's id never changes, then, once it's on this device, and two
/// accounts here never share one (accounts.rs refuses a new one that would):
/// the desktop agent keeps each account's biometric key by it (DESIGN.md in
/// the meta repo, "Several accounts in the apps").
fn same_account(kept: Option<&str>, synced: &str) -> Result<()> {
    match kept {
        Some(kept) if kept != synced => Err(Error::Refused(
            "the server sent another account's vault; sign out, then sign in again",
        )),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod same_account_tests {
    use super::*;

    #[test]
    fn a_sync_is_for_the_account_kept_here_or_a_new_one() {
        assert_eq!(same_account(None, "a"), Ok(()));
        assert_eq!(same_account(Some("a"), "a"), Ok(()));
        assert!(matches!(
            same_account(Some("a"), "b"),
            Err(Error::Refused(_))
        ));
    }
}

/// Whether two keys are the same, in constant time.
fn same_key(a: &SymmetricKey, b: &SymmetricKey) -> bool {
    let (a, b) = (a.to_bytes(), b.to_bytes());
    a.len() == b.len() && a.iter().zip(b.iter()).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

/// Where a new item may go (`App::new_item_places`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NewItemPlaces {
    /// The organization that keeps items out of Personal, by name; None
    /// where Personal and the person's own folders take new items.
    pub keeps_items_out: Option<String>,
    /// Where an organization keeps items out of Personal, the shared
    /// folders a new item may go in, as their organization's id and their
    /// own, in the order an import offers them.
    pub shared: Vec<(String, String)>,
    /// Where a new item starts, and goes when nobody picks a place: one of
    /// `shared`; None for Personal, or for nowhere at all (`nowhere`).
    pub start: Option<(String, String)>,
}

impl NewItemPlaces {
    /// Personal takes new items.
    pub fn personal(&self) -> bool {
        self.keeps_items_out.is_none()
    }

    /// Nowhere takes one: an organization keeps items out of Personal, and
    /// the person has no shared folder to add to.
    pub fn nowhere(&self) -> bool {
        !self.personal() && self.start.is_none()
    }

    /// What's said where nowhere takes a new item: the import's words
    /// (`NO_SHARED_FOLDER`), naming the organization, as the editor's New
    /// says them (places.dart in the app, `nowhereWords`) and the phones'
    /// passkey sheets say them in place of a new login
    /// (`App::no_new_passkey_login`). None where somewhere takes one.
    pub fn nowhere_words(&self) -> Option<String> {
        let organization = self.keeps_items_out.as_deref().filter(|_| self.nowhere())?;
        Some(format!(
            "{organization} keeps items out of Personal, and you have no shared folder you can add to. Ask an admin for one, then try again."
        ))
    }
}

#[cfg(test)]
mod new_item_places_tests {
    use super::*;

    #[test]
    fn nowhere_is_said_in_the_imports_words_naming_the_organization() {
        let nowhere = NewItemPlaces {
            keeps_items_out: Some("Contoso".into()),
            shared: Vec::new(),
            start: None,
        };
        assert!(nowhere.nowhere());
        assert_eq!(
            nowhere.nowhere_words(),
            Some(
                NO_SHARED_FOLDER
                    .to_string()
                    .replacen("Your organization", "Contoso", 1)
            )
        );
        assert_eq!(
            nowhere.nowhere_words().as_deref(),
            Some("Contoso keeps items out of Personal, and you have no shared folder you can add to. Ask an admin for one, then try again.")
        );
        // A shared folder to add to, or Personal: nothing to say.
        let folder = (String::from("contoso"), String::from("it"));
        let shared = NewItemPlaces {
            shared: vec![folder.clone()],
            start: Some(folder),
            ..nowhere
        };
        assert_eq!(shared.nowhere_words(), None);
        assert_eq!(NewItemPlaces::default().nowhere_words(), None);
    }
}

/// A passkey to make (`App::passkey_create`): what the site asked for.
pub struct NewPasskey<'a> {
    pub rp_id: &'a str,
    pub rp_name: Option<&'a str>,
    /// The site's ID for the account.
    pub user_handle: &'a [u8],
    pub user_name: Option<&'a str>,
    pub user_display_name: Option<&'a str>,
    /// The person proved who they are in this sign-up.
    pub user_verified: bool,
    pub discoverable: bool,
    /// The login it goes in; None for a new login for the site.
    pub login: Option<&'a str>,
    /// The site's credentials it already has (`excludeCredentials`), raw.
    pub exclude: &'a [Vec<u8>],
    /// The Android app asking, by its package, once the site's asset links
    /// name it: its own logins may take the passkey too
    /// (`matching::PasskeySite`). None for a browser, and on iOS.
    pub app: Option<&'a str>,
}

/// What making a passkey answers (WebAuthn's attestation), for the OS to
/// hand the site, and the login it went in.
pub struct PasskeyMade {
    pub credential_id: Vec<u8>,
    pub attestation_object: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    /// SubjectPublicKeyInfo, DER.
    pub public_key: Vec<u8>,
    pub item_id: String,
}

/// What signing in with a passkey answers (WebAuthn's assertion), for the
/// OS to hand the site.
pub struct PasskeyAssertion {
    pub authenticator_data: Vec<u8>,
    pub signature: Vec<u8>,
    pub credential_id: Vec<u8>,
    pub user_handle: Vec<u8>,
}

/// An attachment to fetch, open, and save (`App::attachment_to_fetch`),
/// away from the app: nothing here needs it.
pub struct AttachmentFile {
    name: String,
    key: SymmetricKey,
    download: Download,
}

impl AttachmentFile {
    /// Its name and contents: downloaded, then opened in memory.
    pub fn open(self) -> Result<(String, Zeroizing<Vec<u8>>)> {
        let file = self.download.fetch()?;
        Ok((self.name, crate::crypto::decrypt_file(file, &self.key)?))
    }

    /// Saves it to the Downloads folder (the home folder if there's none).
    pub fn save(self) -> Result<PathBuf> {
        let dir = dirs::download_dir()
            .or_else(dirs::home_dir)
            .ok_or(Error::Damaged("no folder to save to"))?;
        let path = self.save_in(&dir)?;
        mark_downloaded(&path);
        Ok(path)
    }

    /// Saves it in `dir`, next to anything of the same name rather than
    /// over it, under a name that can't leave the folder; answers where.
    pub fn save_in(self, dir: &std::path::Path) -> Result<PathBuf> {
        use std::io::Write;
        let (name, contents) = self.open()?;
        let (path, mut file) = create_free(dir, &name)?;
        let written = file
            .write_all(contents.as_slice())
            .and_then(|()| file.sync_all());
        drop(file);
        if written.is_err() {
            // Nothing half written stays behind; the file is this call's own.
            let _ = std::fs::remove_file(&path);
            return Err(Error::Damaged("the file couldn't be written"));
        }
        Ok(path)
    }

    /// Writes it into a file the OS opened for it (Android's Downloads,
    /// through MediaStore), so it never passes through Java.
    #[cfg(unix)]
    pub fn write_to(self, fd: std::os::fd::RawFd) -> Result<()> {
        use std::io::Write;
        use std::os::fd::FromRawFd;
        let (_, contents) = self.open()?;
        // SAFETY: `fd` is an open, writable file the caller owns and closes;
        // ManuallyDrop keeps this from closing it too.
        let mut file = std::mem::ManuallyDrop::new(unsafe { std::fs::File::from_raw_fd(fd) });
        file.write_all(contents.as_slice())
            .and_then(|()| file.flush())
            .map_err(|_| Error::Damaged("the file couldn't be written"))
    }
}

/// Marks a saved file as downloaded, as browsers do, so the OS asks before
/// opening an app or script that came in one (macOS's quarantine, Windows'
/// Mark of the Web). Best effort: the file is saved either way.
fn mark_downloaded(path: &std::path::Path) {
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::ffi::OsStrExt;
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let value = format!("0081;{now:08x};PassBundle;");
        if let Ok(path) = std::ffi::CString::new(path.as_os_str().as_bytes()) {
            // SAFETY: both strings are NUL-terminated and live for the call.
            unsafe {
                libc::setxattr(
                    path.as_ptr(),
                    c"com.apple.quarantine".as_ptr(),
                    value.as_ptr().cast(),
                    value.len(),
                    0,
                    0,
                );
            }
        }
    }
    #[cfg(windows)]
    {
        let mut stream = path.as_os_str().to_owned();
        stream.push(":Zone.Identifier");
        let _ = std::fs::write(stream, "[ZoneTransfer]\r\nZoneId=3\r\n");
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    let _ = path;
}

/// Creates a new file in `dir` for one named `name`: the name made safe
/// (`safe_name`), then "name (1).ext", and so on. Each try creates the file
/// only if nothing is there, not even a link, so it never writes over
/// anything or through a link out of the folder. Only the person can read it.
fn create_free(dir: &std::path::Path, name: &str) -> Result<(PathBuf, std::fs::File)> {
    let safe = safe_name(name);
    let (stem, ext) = match safe.rfind('.') {
        Some(at) if at > 0 => (&safe[..at], &safe[at..]),
        _ => (safe.as_str(), ""),
    };
    for n in 0..10_000 {
        let path = if n == 0 {
            dir.join(&safe)
        } else {
            dir.join(format!("{stem} ({n}){ext}"))
        };
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        match options.open(&path) {
            Ok(file) => return Ok((path, file)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(_) => return Err(Error::Damaged("the file couldn't be written")),
        }
    }
    Err(Error::Damaged("the file couldn't be written"))
}

/// An attachment's name made safe for a file name: one name in the folder
/// (no separators or other characters file systems refuse), not hidden, not
/// one of Windows' device names, without the invisible characters that can
/// make "invoice\u{202E}fdp.exe" look like "invoiceexe.pdf", and short
/// enough for any file system.
fn safe_name(name: &str) -> String {
    /// Invisible characters that change how a name reads: bidirectional
    /// controls, zero-width ones, and other formatting characters.
    fn invisible(c: char) -> bool {
        matches!(c,
            '\u{00AD}' | '\u{061C}' | '\u{180E}' | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{206F}' | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}')
    }
    let safe: String = name
        .chars()
        .map(|c| {
            if "/\\:*?\"<>|".contains(c) || c.is_control() || invisible(c) {
                '_'
            } else {
                c
            }
        })
        .collect();
    // Not hidden (no leading dot, spaces before it or not), and no trailing
    // dots or spaces, which Windows drops.
    let safe = safe
        .trim_start_matches(|c: char| c == '.' || c.is_whitespace())
        .trim_end_matches(|c: char| c == '.' || c.is_whitespace());
    let mut safe = if safe.is_empty() {
        "attachment".to_owned()
    } else {
        safe.to_owned()
    };
    // Windows' device names, with or without an extension, and with spaces
    // before it, aren't files.
    let device = safe
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end()
        .to_uppercase();
    let numbered = |prefix: &str| {
        device.strip_prefix(prefix).is_some_and(|n| {
            matches!(
                n,
                "0" | "1"
                    | "2"
                    | "3"
                    | "4"
                    | "5"
                    | "6"
                    | "7"
                    | "8"
                    | "9"
                    | "\u{B9}"
                    | "\u{B2}"
                    | "\u{B3}"
            )
        })
    };
    if matches!(
        device.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) || numbered("COM")
        || numbered("LPT")
    {
        safe.insert(0, '_');
    }
    // At most 200 bytes, which leaves room for " (n)" within the usual
    // 255: the stem shortens, at a character's edge, and the extension stays.
    const MOST: usize = 200;
    if safe.len() > MOST {
        let (stem, ext) = match safe.rfind('.') {
            Some(at) if at > 0 && safe.len() - at <= 16 => (&safe[..at], &safe[at..]),
            _ => (safe.as_str(), ""),
        };
        let mut end = MOST - ext.len();
        while !stem.is_char_boundary(end) {
            end -= 1;
        }
        safe = format!("{}{ext}", &stem[..end]);
    }
    safe
}

#[cfg(test)]
mod attachment_tests {
    use super::{create_free, safe_name};

    fn new_dir() -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("pb-free-path-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_saved_file_never_replaces_another_or_leaves_its_folder() {
        let dir = new_dir();
        let made = |name: &str| create_free(&dir, name).unwrap().0;
        assert_eq!(made("codes.txt"), dir.join("codes.txt"));
        assert_eq!(made("codes.txt"), dir.join("codes (1).txt"));
        assert_eq!(made("codes.txt"), dir.join("codes (2).txt"));
        assert_eq!(made("../../etc/passwd"), dir.join("_.._etc_passwd"));
        assert_eq!(made(""), dir.join("attachment"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_link_in_the_folder_is_never_written_through() {
        use std::os::unix::fs::PermissionsExt;
        let dir = new_dir();
        let outside = dir.join("outside");
        std::fs::create_dir_all(dir.join("downloads")).unwrap();
        let downloads = dir.join("downloads");
        // A dangling link, and one to a file that's there.
        std::os::unix::fs::symlink(&outside, downloads.join("codes.txt")).unwrap();
        std::fs::write(dir.join("kept.txt"), "kept").unwrap();
        std::os::unix::fs::symlink(dir.join("kept.txt"), downloads.join("notes.txt")).unwrap();
        let (path, _) = create_free(&downloads, "codes.txt").unwrap();
        assert_eq!(path, downloads.join("codes (1).txt"));
        assert!(!outside.exists());
        let (path, _) = create_free(&downloads, "notes.txt").unwrap();
        assert_eq!(path, downloads.join("notes (1).txt"));
        assert_eq!(
            std::fs::read_to_string(dir.join("kept.txt")).unwrap(),
            "kept"
        );
        // Only the person can read what's saved.
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// macOS asks before opening an app or script saved from an attachment.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_saved_file_is_marked_as_downloaded() {
        use super::mark_downloaded;
        let dir = new_dir();
        let (path, _) = create_free(&dir, "tool.command").unwrap();
        mark_downloaded(&path);
        let marked = std::process::Command::new("xattr")
            .args(["-p", "com.apple.quarantine"])
            .arg(&path)
            .output()
            .unwrap();
        assert!(String::from_utf8_lossy(&marked.stdout).contains(";PassBundle;"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn names_are_made_safe() {
        assert_eq!(safe_name(".hidden"), "hidden");
        assert_eq!(safe_name(" .bashrc"), "bashrc");
        assert_eq!(safe_name("notes. "), "notes");
        assert_eq!(safe_name("nul.txt"), "_nul.txt");
        assert_eq!(safe_name("COM1"), "_COM1");
        assert_eq!(safe_name("CON .txt"), "_CON .txt");
        assert_eq!(safe_name("com\u{B9}.txt"), "_com\u{B9}.txt");
        assert_eq!(safe_name("CONIN$"), "_CONIN$");
        assert_eq!(safe_name("console.txt"), "console.txt");
        assert_eq!(safe_name("invoice\u{202E}fdp.exe"), "invoice_fdp.exe");
        assert_eq!(safe_name("a\u{200B}b.txt"), "a_b.txt");
        let long = format!("{}.pdf", "\u{e9}".repeat(150));
        let short = safe_name(&long);
        assert!(short.len() <= 200 && short.ends_with(".pdf"), "{short}");
        assert!(short.starts_with('\u{e9}'));
    }
}

#[cfg(test)]
mod device_token_tests {
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::secrets::MemorySecretStore;

    /// A stand-in server: prelogin, then each sign-in answered with the
    /// next of `answers` (status, JSON). Each sign-in's form, as sent.
    fn stand_in(answers: Vec<(u16, &'static str)>) -> (String, Arc<Mutex<Vec<String>>>) {
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let url = format!("http://{}", server.server_addr().to_ip().unwrap());
        let sent = Arc::new(Mutex::new(Vec::new()));
        let log = sent.clone();
        std::thread::spawn(move || {
            let mut answers = answers.into_iter();
            for mut request in server.incoming_requests() {
                let json = |status: u16, body: &str| {
                    tiny_http::Response::from_string(body)
                        .with_status_code(status)
                        .with_header(
                            tiny_http::Header::from_bytes("Content-Type", "application/json")
                                .unwrap(),
                        )
                };
                if request.url() == "/identity/accounts/prelogin" {
                    let prelogin = r#"{"kdf":0,"kdfIterations":600000}"#;
                    let _ = request.respond(json(200, prelogin));
                    continue;
                }
                let mut body = String::new();
                let _ = request.as_reader().read_to_string(&mut body);
                log.lock().unwrap().push(body);
                let (status, answer) = answers.next().unwrap_or((500, "{}"));
                let _ = request.respond(json(status, answer));
            }
        });
        (url, sent)
    }

    const TWO_STEP: &str =
        r#"{"error":"invalid_grant","TwoFactorProviders":["0"],"TwoFactorProviders2":{"0":null}}"#;
    const HELD: &str = r#"{"error":"invalid_grant","error_description":"new device verification required","KeykeeperNewDeviceCheck":{"id":"5f0c6f1e-6f3b-4a43-9a52-0d3f1c2b7e11","token":"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_abcde","number":"47","status":"waiting","deniedWhy":null,"expiresAt":"2026-11-08T12:10:00.000000Z","approvers":true,"email":"later","emailAfter":null,"codeSent":false,"object":"keykeeperNewDeviceCheck"}}"#;

    #[test]
    fn the_kept_device_token_is_sent_and_forgotten_only_when_two_step_login_is_asked_for() {
        let (url, sent) = stand_in(vec![(400, HELD), (400, TWO_STEP)]);
        let email = "ana@example.test";
        let secrets = Arc::new(MemorySecretStore::default());
        // Kept from a sign-in before, by the server and email as typed:
        // the account isn't on this device now.
        assert!(secrets.keep_secret(Secret::DeviceToken, &url, email, "device-token-1"));
        let dir = std::env::temp_dir().join(format!("pb-device-token-{}", uuid::Uuid::new_v4()));
        let mut app = App::open(Store::new(&dir), Box::new(secrets.clone()));

        // Sent, and the server holds it anyway (a new device to it): the
        // number to show, and the token stays.
        let Step::NewDevice(check) = app
            .sign_in(
                &format!("{url}/"),
                " Ana@Example.test ",
                "correct horse battery",
            )
            .unwrap()
        else {
            panic!("the new-device check should hold it");
        };
        assert_eq!(check.number, "47");
        assert!(app.signing_in());
        assert!(secrets
            .get_secret(Secret::DeviceToken, &url, email)
            .is_some());

        // Two-step login instead: the token is no good, and goes.
        let step = app.sign_in(&url, email, "correct horse battery").unwrap();
        assert!(matches!(step, Step::TwoFactor(_)));
        assert!(secrets
            .get_secret(Secret::DeviceToken, &url, email)
            .is_none());

        let sent = sent.lock().unwrap();
        for form in sent.iter() {
            assert!(form.contains("twoFactorProvider=5"), "{form}");
            assert!(form.contains("twoFactorToken=device-token-1"), "{form}");
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The master password's hash, kept from a sign-in's first step for the
    /// check that may wait (`entered_with_master_password`), never outlives a
    /// sign-in that doesn't go through: turned down, called off, or failing
    /// at its first sync. A wrong code at the second step keeps it for the
    /// next try of that step.
    #[test]
    fn nothing_of_the_master_password_stays_after_a_sign_in_that_doesnt_go_through() {
        const REFUSED: &str =
            r#"{"error":"invalid_grant","error_description":"invalid_username_or_password"}"#;
        const WRONG_CODE: &str = r#"{"error":"invalid_grant","error_description":"Two-step token is invalid. Try again.","ErrorModel":{"Message":"Two-step token is invalid. Try again.","Object":"error"}}"#;
        let email = "ana@example.test";
        let password = "correct horse battery";
        let dir = std::env::temp_dir().join(format!("pb-entering-{}", uuid::Uuid::new_v4()));
        let mut app = App::open(
            Store::new(&dir),
            Box::new(Arc::new(MemorySecretStore::default())),
        );

        let (url, _) = stand_in(vec![(400, REFUSED)]);
        assert!(app.sign_in(&url, email, password).is_err());
        assert!(app.entering_with.is_none());

        let (url, _) = stand_in(vec![(400, TWO_STEP)]);
        assert!(matches!(
            app.sign_in(&url, email, password).unwrap(),
            Step::TwoFactor(_)
        ));
        assert!(app.entering_with.is_some());
        app.cancel_sign_in();
        assert!(app.entering_with.is_none());

        let (url, sent) = stand_in(vec![(400, TWO_STEP), (400, WRONG_CODE)]);
        assert!(matches!(
            app.sign_in(&url, email, password).unwrap(),
            Step::TwoFactor(_)
        ));
        assert!(app.finish_sign_in(0, "123456", false).is_err());
        assert_eq!(sent.lock().unwrap().len(), 2);
        assert!(app.signing_in() && app.entering_with.is_some());

        // The second step went through; the vault couldn't come down.
        let (url, _) = stand_in(vec![]);
        app.server = Some(Server::new(&url, Device::this_one("device-1")).unwrap());
        let session = Session {
            recovered: None,
            signing_hash: None,
            access_token: Zeroizing::new("access".into()),
            refresh_token: Zeroizing::new("refresh".into()),
            expires_at: u64::MAX,
            user_key: SymmetricKey::generate(),
            device_token: None,
        };
        assert!(app.signed_in(session).is_err());
        assert!(app.entering_with.is_none());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_number_that_isnt_two_digits_is_refused_before_anything_is_sent() {
        let mut app = App::nobody();
        assert_eq!(
            app.answer_new_device_check("check-1", Some("4")),
            Err(Error::TwoStep(
                "Type the two-digit number shown on the new device."
            ))
        );
        // Two digits, but no vault open here: nothing to approve from.
        assert_eq!(
            app.answer_new_device_check("check-1", Some("47")),
            Err(Error::SignedOut)
        );
    }
}

#[cfg(test)]
mod master_password_check_tests {
    use super::*;
    use crate::pwned_passwords::Unanswered;
    use crate::secrets::MemorySecretStore;
    use crate::store::MasterPasswordCheck;

    /// A master password set here that couldn't be checked against leaked
    /// passwords (password_rules.rs, pwned_passwords.rs): kept as waiting on
    /// the disk, never anything of it, and asked about once per unlock
    /// until the service answers; one it has seen is said once.
    #[test]
    fn an_unchecked_master_password_is_asked_about_once_an_unlock_until_answered() {
        let dir = std::env::temp_dir().join(format!(
            "pb-core-unchecked-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let kept = || Store::new(&dir).master_password_check();
        let mut app = App::open(Store::new(&dir), Box::new(MemorySecretStore::default()));
        assert!(app.master_password_to_check().is_none());
        assert!(!app.master_password_leaked());

        app.master_password_unchecked("seven owls hum softly at dawn");
        assert_eq!(
            kept(),
            MasterPasswordCheck {
                unchecked: true,
                leaked: false
            }
        );
        let file = std::fs::read_to_string(dir.join("master-password-check.json")).unwrap();
        assert!(!file.contains("owls"), "{file}");
        assert!(!file.contains("61824"), "{file}");
        // Once for this unlock, and no more.
        let (_, first) = app.master_password_to_check().unwrap();
        assert!(app.master_password_to_check().is_none());
        // No answer: still waiting, and nothing to say.
        app.master_password_checked(Err(Unanswered), first);
        assert!(kept().unchecked);
        assert!(!app.master_password_leaked());
        // Locking forgets the hash.
        app.master_password_unchecked("seven owls hum softly at dawn");
        app.lock();
        assert!(app.master_password_to_check().is_none());
        assert!(kept().unchecked);

        // Answered for an earlier unlock than the latest: let go.
        app.master_password_unchecked("seven owls hum softly at dawn");
        let (_, latest) = app.master_password_to_check().unwrap();
        app.master_password_checked(Ok(4), first);
        assert_eq!(
            kept(),
            MasterPasswordCheck {
                unchecked: true,
                leaked: false
            }
        );
        // Answered, not seen: nothing waits, and nothing is kept.
        app.master_password_checked(Ok(0), latest);
        assert_eq!(kept(), MasterPasswordCheck::default());
        assert!(!dir.join("master-password-check.json").exists());

        // Answered, seen: said once.
        app.master_password_unchecked("password password");
        let (_, asked) = app.master_password_to_check().unwrap();
        app.master_password_checked(Ok(3), asked);
        assert_eq!(
            kept(),
            MasterPasswordCheck {
                unchecked: false,
                leaked: true
            }
        );
        assert!(app.master_password_leaked());
        app.master_password_leaked_said();
        assert!(!app.master_password_leaked());
        assert!(!dir.join("master-password-check.json").exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Two unlocks whose checks overlap: only the latest's answer counts.
    #[test]
    fn an_earlier_unlocks_answer_never_overrides_the_latest() {
        let dir =
            std::env::temp_dir().join(format!("pb-core-overlap-{}", uuid::Uuid::new_v4().simple()));
        let kept = || Store::new(&dir).master_password_check();
        let mut app = App::open(Store::new(&dir), Box::new(MemorySecretStore::default()));
        app.master_password_unchecked("seven owls hum softly at dawn");
        let (_, one) = app.master_password_to_check().unwrap();
        app.lock();
        app.master_password_unchecked("seven owls hum softly at dawn");
        let (_, two) = app.master_password_to_check().unwrap();
        // The second answers first, and leaked; the first's late answer is let go.
        app.master_password_checked(Ok(2), two);
        app.master_password_checked(Ok(0), one);
        assert!(kept().leaked);
        assert!(app.master_password_leaked());
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The disk won't take it: the check still waits for this run, the
    /// notice isn't repeated once said, and both are written once it does.
    #[test]
    fn what_the_disk_wont_take_is_kept_and_written_later() {
        let dir =
            std::env::temp_dir().join(format!("pb-core-full-{}", uuid::Uuid::new_v4().simple()));
        let file = dir.join("master-password-check.json");
        // Something in the way of the write's own new file.
        let in_the_way = dir.join("master-password-check.json.partial");
        std::fs::create_dir_all(in_the_way.join("in-the-way")).unwrap();
        let kept = || Store::new(&dir).master_password_check();
        let mut app = App::open(Store::new(&dir), Box::new(MemorySecretStore::default()));
        app.master_password_unchecked("seven owls hum softly at dawn");
        assert_eq!(kept(), MasterPasswordCheck::default());
        let (_, asked) = app.master_password_to_check().unwrap();
        // The answer, a match, isn't written either, but the vault says it.
        app.master_password_checked(Ok(5), asked);
        assert!(app.master_password_leaked());
        std::fs::remove_dir_all(&in_the_way).unwrap();
        assert!(app.master_password_leaked());
        assert!(kept().leaked);
        // Said, while the file can't be taken away: not said again.
        std::fs::remove_file(&file).unwrap();
        std::fs::create_dir_all(file.join("in-the-way")).unwrap();
        app.master_password_leaked_said();
        assert!(!app.master_password_leaked());
        std::fs::remove_dir_all(&file).unwrap();
        assert!(!app.master_password_leaked());
        assert_eq!(kept(), MasterPasswordCheck::default());
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A file that's there but can't be read, or is cut short, isn't taken
    /// for none.
    #[test]
    fn a_check_that_cant_be_read_keeps_what_was_known() {
        for damage in ["a folder", "cut short"] {
            let dir = std::env::temp_dir()
                .join(format!("pb-core-unread-{}", uuid::Uuid::new_v4().simple()));
            let file = dir.join("master-password-check.json");
            let mut app = App::open(Store::new(&dir), Box::new(MemorySecretStore::default()));
            app.master_password_unchecked("password password");
            let (_, asked) = app.master_password_to_check().unwrap();
            app.master_password_checked(Ok(3), asked);
            assert!(app.master_password_leaked());
            let whole = std::fs::read_to_string(&file).unwrap();
            std::fs::remove_file(&file).unwrap();
            if damage == "a folder" {
                std::fs::create_dir(&file).unwrap();
            } else {
                std::fs::write(&file, &whole[..whole.len() / 2]).unwrap();
            }
            assert!(app.master_password_leaked(), "{damage}");
            assert!(
                Store::new(&dir).read_master_password_check().is_err(),
                "{damage}"
            );
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    /// A check made on this device for an account before it was here, taken
    /// over at its sign-in while the disk wouldn't take the account's own:
    /// once it does, the device's goes, so a match said and put away is
    /// never asked about or said again, after a restart too.
    #[test]
    fn a_check_taken_over_while_the_disk_wont_take_it_is_finished_once_it_does() {
        let root =
            std::env::temp_dir().join(format!("pb-core-taken-{}", uuid::Uuid::new_v4().simple()));
        let (account, device) = (root.join("account"), root.join("device"));
        let (server, email) = ("https://vault.example.test", "ana@example.test");
        let password = "seven owls hum softly at dawn";
        let open = || {
            let mut app = App::open(Store::new(&account), Box::new(MemorySecretStore::default()));
            app.use_pending_checks(crate::pending_checks::PendingChecks::open(Store::new(
                &device,
            )));
            app.settings = Some(Settings {
                server: server.into(),
                email: email.into(),
                kdf: 0,
                kdf_iterations: 600_000,
                kdf_memory: None,
                kdf_parallelism: None,
                device_identifier: "device-1".into(),
            });
            app
        };
        let waiting = || {
            crate::pending_checks::PendingChecks::open(Store::new(&device)).contains(server, email)
        };
        crate::pending_checks::PendingChecks::open(Store::new(&device)).add(server, email);

        // Signed in while the account's own check can't be written.
        let in_the_way = account.join("master-password-check.json.partial");
        std::fs::create_dir_all(in_the_way.join("in-the-way")).unwrap();
        let mut app = open();
        app.entered_with_master_password(Some(crate::pwned_passwords::Hash::of(password)));
        assert!(waiting());
        let (_, asked) = app.master_password_to_check().unwrap();

        // The disk takes it before the service answers: the next look
        // writes it, and the device's is done with.
        std::fs::remove_dir_all(&in_the_way).unwrap();
        assert!(!app.master_password_leaked());
        assert!(!waiting());
        app.master_password_checked(Ok(5), asked);
        assert!(app.master_password_leaked());
        app.master_password_leaked_said();

        // The next unlock, and after a restart: nothing asked, nothing said.
        app.lock();
        app.entered_with_master_password(Some(crate::pwned_passwords::Hash::of(password)));
        assert!(app.master_password_to_check().is_none());
        let mut again = open();
        again.entered_with_master_password(Some(crate::pwned_passwords::Hash::of(password)));
        assert!(again.master_password_to_check().is_none());
        assert!(!again.master_password_leaked());
        let _ = std::fs::remove_dir_all(root);
    }
}

#[cfg(test)]
mod business_policy_tests;

#[cfg(test)]
mod access_tests;
#[cfg(test)]
mod personal_tests;
