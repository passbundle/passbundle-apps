//! Several accounts on one device (DESIGN.md in the meta repo, "Several
//! accounts in the apps"): up to five signed in at once, a work account and
//! a personal one, say. Each is an `App` of its own, with its own folder,
//! session, keys, choices, and lock, and nothing of one is reachable from
//! another: every call across the bridge (ffi.rs) names the account it's
//! for, and a call for an account that isn't here sees an app with nothing
//! in it (`App::nobody`).
//!
//! Kept in the app's folder:
//! - `accounts.json`: the accounts, in the order they were added, each
//!   with the name and color the person gave it (Work, Personal), the one
//!   the screens showed last, this install's device identifier, and the
//!   server and email last signed in to or out of (for the sign-in screen).
//!   Nothing secret.
//! - `accounts/<id>/`: each account's own store (store.rs): its server,
//!   email, KDF settings, kept sync, and choices. `<id>` is made on this
//!   device (32 hex digits) and says nothing about the account; a phone's
//!   biometric unlock keeps the account's key under it too.
//! - What's the device's (how the app looks, whether screenshots are
//!   allowed), and the OS secret store's refresh tokens, each named by its
//!   account's server and email (secrets.rs).
//!
//! An install from before several accounts kept its one account in the
//! app's folder itself; opening carries it over as the first account.
//!
//! Local vaults (local/, DESIGN.md in the meta repo, "A local vault in the
//! core (piece 4)", "The bridge") are kept beside the accounts: each vault's
//! folder in `local/` is found as the app opens and held, locked, as a
//! `LocalVault`, and nothing of one is in accounts.json. `app` never answers
//! a local vault's id; `local` does. A backup being restored ("Backups in
//! the core (piece 5)") is held here too, opened, until it's restored as a
//! vault of its own or in place of the one here that's a copy of it. Their
//! names, colors, and order, and whether one is the vault the screens show,
//! are `local.json`'s ("The screens (piece 7)", local/listed.rs), and up to
//! `MOST` accounts and local vaults are here in all.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Instant, SystemTime};

use serde::{Deserialize, Serialize};

use crate::app::{App, NotChanged, Prepared, SsoStart, SsoWait, State, Step};
use crate::autolock::{Readings, Reason};
use crate::crypto::SymmetricKey;
use crate::error::{Error, Result};
use crate::expiration::{Counts, Date, Schedule};
use crate::kdf::normalize_email;
use crate::local::{Backup, FileError, Found, Here, Local, LocalError, LocalVault, RestoreError};
use crate::secrets::SecretStore;
use crate::security_key::{KeyAnswer, SecurityKeyRequest};
use crate::server::Device;
use crate::store::{self, Appearance, Screenshots, Store};
use crate::vault::Vault;

mod getting_back;
pub use getting_back::Came;

/// The most accounts signed in on one device, as the browser extension allows.
pub const MOST: usize = 5;

/// The colors an account can be shown in: the flat tile tones the apps draw
/// items' kinds in (app/lib/theme.dart), by name. A new account gets the
/// first one no other account here has.
pub const TONES: [&str; 10] = [
    "sapphire",
    "emerald",
    "amethyst",
    "topaz",
    "ruby",
    "turquoise",
    "garnet",
    "aquamarine",
    "onyx",
    "gold",
];

/// The longest name an account or a local vault can be given, in
/// characters.
pub const NAME_LONGEST: usize = 40;

/// What a local vault is called until the person names it (DESIGN.md in the
/// meta repo, "On this device only (local vaults)", "Words").
pub const ON_THIS_DEVICE: &str = "On this device";

/// An account's own files, which an install from before several accounts
/// kept in the app's folder: carried over into the account's folder, with
/// `settings.json` last.
const ACCOUNT_FILES: [&str; 5] = [
    "sync.json",
    "preferences.json",
    "generator.json",
    "generator-synced.json",
    "approvals.json",
];

/// accounts.json.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct Index {
    /// This install's device identifier, the same for every account, as
    /// upstream's apps have it: the server sees one device, and an account
    /// signed in again is the same device it was.
    device: Option<String>,
    accounts: Vec<Entry>,
    /// The account the screens showed last.
    active: Option<String>,
    last: Option<Last>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Entry {
    id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tone: Option<String>,
}

/// What the person calls an account here, and its color: its own on this
/// device, never sent anywhere.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Label {
    /// Work, Personal: none until the person names it (the screens show
    /// its email then).
    pub name: Option<String>,
    /// One of `TONES`.
    pub tone: String,
}

/// The server and email last signed in to or out of, for the sign-in screen.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Last {
    pub server: String,
    pub email: String,
}

/// One account, as the account menu shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Summary {
    pub id: String,
    pub server: String,
    pub email: String,
    pub unlocked: bool,
    pub name: Option<String>,
    pub tone: String,
    /// The sign-in to it that waits for what comes after the master password
    /// (`App::waiting_sign_in`).
    pub signing_in: Option<u32>,
    /// Locking ended one that waited (`App::sign_in_ended`).
    pub sign_in_ended: bool,
    /// `App::locks`.
    pub locks: u32,
}

pub struct Accounts {
    /// The app's folder.
    dir: PathBuf,
    /// What's the device's, in the app's folder.
    device: Store,
    secrets: Arc<dyn SecretStore>,
    /// The accounts signed in, in the order they were added.
    list: Vec<App>,
    /// The one the screens show.
    active: Option<String>,
    /// An account being signed in to that isn't here yet: it joins `list`
    /// once its vault has come down (`promote`). Made when first asked for,
    /// in a folder of its own that nothing is written to before then.
    adding: Option<App>,
    prepared: Option<crate::signup::PreparedAccount>,
    preparing: u64,
    /// The account whose sign-in waits for its second step, or for another
    /// device's approval: one of `list` (signing in again), or "" for
    /// `adding`.
    signing_in: Option<String>,
    install: String,
    last: Option<Last>,
    /// The agent's address and program, when not the installed one (tests).
    agent: Option<(PathBuf, PathBuf)>,
    /// Biometric unlock to turn off in the desktop agent: a local vault's,
    /// and an account's taken off this device. Left for whoever holds the
    /// accounts to do once it lets go (`take_agent_removals`).
    agent_removals: Vec<crate::agent::Target>,
    /// Each account's name and color, by its id.
    labels: HashMap<String, Label>,
    /// Opened beside the app by another process, iOS's AutoFill extension
    /// (`open_beside`): it reads what the app keeps and never changes the
    /// app's folder (no accounts.json, no folders removed, no policy's sign
    /// out), since the app may be signing in or out in it meanwhile.
    beside: bool,
    /// `local/` in the app's folder, and the local vaults in it, in the
    /// order they were found and made: each locked until it's opened.
    local: Local,
    locals: Vec<LocalVault>,
    /// A backup opened to restore (`restore_open`), until it's restored or
    /// let go; and the file wrong master passwords were last typed for, and
    /// how many in a row.
    restoring: Option<Backup>,
    restore_tries: Option<(PathBuf, u32)>,
    /// Accounts made on this device whose master password's check waits
    /// until they're signed in to here (pending_checks.rs). None beside the
    /// app, which never takes one over.
    pending_checks: Option<crate::pending_checks::PendingChecks>,
    /// The local vault the screens show, when it's one (`local.json`'s
    /// `shown`); `active` stays the account shown last, as accounts.json
    /// keeps it for an older version.
    shown_local: Option<String>,
    /// Getting back into an account, by server and email (getting_back.rs):
    /// the requests kept in `recovery/` in the app's folder, and the steps
    /// in memory. Beside the app, nothing is kept on its disk.
    getting_back: crate::getting_back::GettingBack,
}

/// One local vault, as the account menu shows it (piece 7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalSummary {
    pub id: String,
    /// What the person called it, or None for "On this device".
    pub name: Option<String>,
    /// One of `TONES`: its own, or for one `local.json` doesn't give one,
    /// the first free.
    pub tone: String,
    pub unlocked: bool,
}

/// A backup opened to restore, as the screens show it before "Restore" or
/// "Replace" (`Accounts::restore_open`).
#[derive(Debug)]
pub struct Restorable {
    pub name: Option<String>,
    pub items: usize,
    pub attachments: usize,
    pub missing: usize,
    /// The vault here that's a copy of it, by its id here, if there's one:
    /// otherwise this device has never seen it.
    pub here: Option<(String, Here)>,
}

/// An account's id on this device: 32 hex digits, made here.
fn new_id() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

/// Whether `id` is one this device makes, so a folder named after it is
/// one of ours, inside the accounts folder.
pub fn is_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The server and email as a sign-in keeps them (`App::sign_in_as`).
fn as_kept(server: &str, email: &str) -> (String, String) {
    (
        server.trim().trim_end_matches('/').to_owned(),
        normalize_email(email),
    )
}

impl Accounts {
    /// The accounts kept in the app's folder `dir`, all locked; an install
    /// from before several accounts carried over first.
    pub fn open(dir: &Path, secrets: Arc<dyn SecretStore>) -> Accounts {
        let device = Store::new(dir);
        let device_for_checks = device.clone();
        let mut index: Index = device
            .read("accounts.json")
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default();
        index.accounts.retain(|e| is_id(&e.id));
        carry_over(dir, &mut index);
        let folders = dir.join("accounts");
        // In the index's order, then any folder signed in to that it doesn't
        // list (a sign-in that finished as the app stopped). A folder with
        // no vault (one signed out of, or a sign-in given up) goes.
        let mut ids: Vec<String> = Vec::new();
        for entry in &index.accounts {
            if !ids.contains(&entry.id) {
                ids.push(entry.id.clone());
            }
        }
        let mut found: Vec<String> = fs::read_dir(&folders)
            .into_iter()
            .flatten()
            .filter_map(|e| e.ok()?.file_name().into_string().ok())
            .filter(|name| is_id(name) && !ids.contains(name))
            .collect();
        found.sort();
        ids.extend(found);
        let mut kept = Vec::new();
        let mut dropped = Vec::new();
        for id in ids {
            let store = Store::new(folders.join(&id));
            match store.settings() {
                Some(_) if store.has_sync() => kept.push(id),
                settings => {
                    dropped.extend(settings.map(|s| (s.server, s.email)));
                    remove_folder(&folders, &id);
                }
            }
        }
        // A refresh token a dropped folder's sign-in kept (its vault never
        // came down), unless an account that's kept is the same one.
        for (server, email) in dropped {
            let same = kept.iter().any(|id| {
                Store::new(folders.join(id))
                    .settings()
                    .is_some_and(|s| s.server == server && s.email == email)
            });
            if !same {
                secrets.forget(&server, &email);
            }
        }
        let install = index
            .device
            .clone()
            .or_else(|| {
                kept.iter().find_map(|id| {
                    Store::new(folders.join(id))
                        .settings()
                        .map(|s| s.device_identifier)
                })
            })
            .unwrap_or_else(Device::new_identifier);
        let active = index
            .active
            .clone()
            .filter(|a| kept.contains(a))
            .or_else(|| kept.first().cloned());
        // Swept as it's opened: every start of the core.
        let getting_back =
            crate::getting_back::GettingBack::new(Some(dir.join("recovery")), secrets.clone());
        let mut accounts = Accounts {
            dir: dir.to_owned(),
            device,
            secrets,
            list: Vec::new(),
            active,
            adding: None,
            prepared: None,
            preparing: 0,
            signing_in: None,
            install,
            last: index.last.clone(),
            agent: None,
            agent_removals: Vec::new(),
            labels: HashMap::new(),
            beside: false,
            local: Local::in_app_folder(dir),
            locals: Vec::new(),
            restoring: None,
            restore_tries: None,
            pending_checks: Some(crate::pending_checks::PendingChecks::open(
                device_for_checks,
            )),
            shown_local: None,
            getting_back,
        };
        accounts.list = kept.iter().map(|id| accounts.app_for(id)).collect();
        accounts.list.iter().for_each(App::finish_ended_session);
        accounts.find_locals();
        // The local vault the screens showed last, if it's still here.
        let listed = crate::local::listed::read(dir);
        accounts.shown_local = listed.shown.filter(|id| accounts.is_local(id));
        // Each one's name and color as kept, a color of its own where it has
        // none (an install from before, a sign-in that finished as the app
        // stopped), and a name only as the person gave it.
        for id in &kept {
            let entry = index.accounts.iter().find(|e| &e.id == id);
            let name = entry
                .and_then(|e| e.name.clone())
                .and_then(|n| named(&n).ok().flatten());
            let tone = entry
                .and_then(|e| e.tone.clone())
                .filter(|t| TONES.contains(&t.as_str()));
            let tone = tone.unwrap_or_else(|| accounts.free_tone());
            accounts.labels.insert(id.clone(), Label { name, tone });
        }
        accounts.save();
        accounts
    }

    /// The accounts the app keeps in its folder `dir`, all locked, for
    /// another process that reads them beside it: iOS's AutoFill extension
    /// (docs/phones.md, "Autofill"). Only the accounts accounts.json lists
    /// whose vault is kept, in its order, with their names and colors; an
    /// install from before several accounts, or a sign-in the app hasn't
    /// finished, has none here until the app opens it. Nothing in the
    /// folder changes: the app does all the keeping, and locking is the
    /// only thing that ends an account's vault here.
    pub fn open_beside(dir: &Path, secrets: Arc<dyn SecretStore>) -> Accounts {
        let device = Store::new(dir);
        let index: Index = device
            .read("accounts.json")
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default();
        let folders = dir.join("accounts");
        let mut kept: Vec<String> = Vec::new();
        for entry in &index.accounts {
            let store = Store::new(folders.join(&entry.id));
            if is_id(&entry.id)
                && !kept.contains(&entry.id)
                && store.settings().is_some()
                && store.has_sync()
            {
                kept.push(entry.id.clone());
            }
        }
        let install = index.device.clone().unwrap_or_else(Device::new_identifier);
        let active = index
            .active
            .clone()
            .filter(|a| kept.contains(a))
            .or_else(|| kept.first().cloned());
        let getting_back = crate::getting_back::GettingBack::new(None, secrets.clone());
        let mut accounts = Accounts {
            dir: dir.to_owned(),
            device,
            secrets,
            list: Vec::new(),
            active,
            adding: None,
            prepared: None,
            preparing: 0,
            signing_in: None,
            install,
            last: None,
            agent: None,
            agent_removals: Vec::new(),
            labels: HashMap::new(),
            beside: true,
            // The iPhone's AutoFill extension opens no local vault yet
            // (DESIGN.md in the meta repo, piece 11).
            local: Local::in_app_folder(dir),
            locals: Vec::new(),
            restoring: None,
            restore_tries: None,
            pending_checks: None,
            shown_local: None,
            getting_back,
        };
        accounts.list = kept
            .iter()
            .map(|id| {
                let mut app = accounts.app_for(id);
                app.read_beside();
                app
            })
            .collect();
        for id in &kept {
            let entry = index.accounts.iter().find(|e| &e.id == id);
            let name = entry
                .and_then(|e| e.name.clone())
                .and_then(|n| named(&n).ok().flatten());
            let tone = entry
                .and_then(|e| e.tone.clone())
                .filter(|t| TONES.contains(&t.as_str()));
            let tone = tone.unwrap_or_else(|| accounts.free_tone());
            accounts.labels.insert(id.clone(), Label { name, tone });
        }
        accounts
    }

    /// Whether these are the app's accounts read by another process beside
    /// it (`open_beside`).
    pub fn is_beside(&self) -> bool {
        self.beside
    }

    /// Holds each vault's folder in `local/` not held yet, locked: what
    /// `Local::list` calls a vault. A folder being made, or anything else
    /// there, is left alone, and a `local/` that can't be read holds none.
    /// Nothing in `local/` changes.
    fn find_locals(&mut self) {
        let Ok(found) = self.local.list() else {
            return;
        };
        for found in found {
            if let Found::Vault(id) = found {
                let held = self.locals.iter().any(|v| *v.id() == id);
                if !held && !self.list.iter().any(|a| a.id() == id.as_str()) {
                    self.locals.push(LocalVault::locked(&self.local, id));
                }
            }
        }
    }

    /// Whether `id` is a local vault's here.
    pub fn is_local(&self, id: &str) -> bool {
        self.locals.iter().any(|v| v.id().as_str() == id)
    }

    /// A local vault, by its id here.
    pub fn local(&mut self, id: &str) -> Option<&mut LocalVault> {
        self.locals.iter_mut().find(|v| v.id().as_str() == id)
    }

    /// The local vaults here, in the order they were found and made.
    pub fn locals(&self) -> &[LocalVault] {
        &self.locals
    }

    /// Makes a local vault, under a new master password (as `LocalVault::make`
    /// checks it), named `name`; it's open. Refused while this device doesn't
    /// allow local vaults (managed.rs), and when `MOST` accounts and
    /// local vaults are here already. A vault the disk didn't confirm is
    /// made all the same: it's held, locked, and opens with its password.
    pub fn make_local(
        &mut self,
        password: &[u8],
        name: &str,
    ) -> std::result::Result<String, LocalError> {
        // Whether this device allows it comes first, before how many are here.
        crate::local::may_change(false)?;
        if self.list.len() + self.locals.len() >= MOST {
            return Err(LocalError::TooMany);
        }
        match LocalVault::make(&self.local, password, name) {
            Ok(vault) => {
                let id = vault.id().as_str().to_owned();
                // Listed with its name and the first color free, and shown.
                // A local.json that can't be read is left as it is: the
                // vault is made all the same, as "On this device".
                let name = named(name).ok().flatten();
                let tone = self.free_tone();
                let _ = crate::local::listed::label(
                    &self.dir,
                    vault.id(),
                    name.as_deref(),
                    Some(&tone),
                );
                self.locals.push(vault);
                self.show_local(Some(id.clone()));
                Ok(id)
            }
            Err(error) => {
                self.find_locals();
                Err(error)
            }
        }
    }

    /// Deletes a local vault, once its master password is given
    /// (`LocalVault::delete`), and lets it go.
    pub fn delete_local(
        &mut self,
        id: &str,
        password: &[u8],
    ) -> std::result::Result<(), LocalError> {
        let at = self
            .locals
            .iter()
            .position(|v| v.id().as_str() == id)
            .ok_or(LocalError::Missing)?;
        self.locals[at].delete(password)?;
        self.let_go_of(at);
        // Its PIN went with its folder; its biometric key is kept elsewhere.
        self.leave_local_removal(id);
        Ok(())
    }

    /// Deletes a local vault without its master password, for someone who
    /// has forgotten it, once its name as the screens show it and the word
    /// "delete" were typed (white space at either end and case don't
    /// count): the same function deletes its folder (`LocalVault::delete`).
    pub fn delete_local_forgotten(
        &mut self,
        id: &str,
        name: &str,
        word: &str,
    ) -> std::result::Result<(), LocalError> {
        let at = self
            .locals
            .iter()
            .position(|v| v.id().as_str() == id)
            .ok_or(LocalError::Missing)?;
        let shown = self
            .local_name(id)
            .unwrap_or_else(|| ON_THIS_DEVICE.to_owned());
        let same = |typed: &str, wanted: &str| typed.trim().to_lowercase() == wanted.to_lowercase();
        if !same(name, &shown) || !same(word, "delete") {
            return Err(LocalError::DeleteNotConfirmed);
        }
        self.locals[at].delete_forgotten()?;
        self.let_go_of(at);
        self.leave_local_removal(id);
        Ok(())
    }

    /// The store that seals to the device, shared by every account and local
    /// vault here: a local vault's PIN is sealed with it (piece 8).
    pub fn secrets(&self) -> Arc<dyn SecretStore> {
        self.secrets.clone()
    }

    /// Opens a local vault with its master password (`LocalVault::unlock`),
    /// then removes its biometric key where it's kept if the master password
    /// showed it to be out of date (piece 8).
    pub fn local_open(&mut self, id: &str, typed: &[u8]) -> std::result::Result<(), LocalError> {
        let vault = self.local(id).ok_or(LocalError::Missing)?;
        let opened = vault.unlock(typed);
        let stale = vault.take_stale_biometric();
        if stale {
            self.leave_local_removal(id);
        }
        opened
    }

    /// A new master password for a local vault (`LocalVault::change_password`):
    /// its PIN goes there, and its biometric key here, since both opened the
    /// old one. Gives the previous copies that still open with the old one.
    pub fn local_new_password(
        &mut self,
        id: &str,
        current: &[u8],
        new: &[u8],
    ) -> std::result::Result<Vec<crate::local::PreviousCopy>, LocalError> {
        let vault = self.local(id).ok_or(LocalError::Missing)?;
        let changed = vault.change_password(current, new);
        if vault.take_stale_biometric() {
            self.leave_local_removal(id);
        }
        changed
    }

    /// The desktop agent, for a local vault: under its id here, never the
    /// vault id in its file (DESIGN.md in the meta repo, "PIN and biometrics
    /// (piece 8)").
    /// Linux has no agent, so there a local vault never looks for one, and
    /// connects to no socket for it (the strace check, DESIGN.md "Nothing on
    /// the network", step 6): only a test's stand-in (`use_agent_at`).
    fn local_agent(&self, id: &str) -> Result<crate::agent::Agent> {
        self.local_agent_target(id)?.connect()
    }

    /// Which agent to ask about a local vault, under its id here: the bridge
    /// reads it here, then talks to the agent without holding the accounts.
    pub fn local_agent_target(&self, id: &str) -> Result<crate::agent::Target> {
        let (address, program) = match &self.agent {
            Some(found) => found.clone(),
            None if cfg!(target_os = "linux") => return Err(Error::NoAgent),
            None => crate::agent::Agent::installed()?,
        };
        Ok(crate::agent::Target {
            address,
            program,
            user_id: id.to_owned(),
        })
    }

    /// Whether a local vault can unlock with Windows Hello (or the agent's
    /// stand-in) here.
    pub fn local_biometric_status(&self, id: &str) -> Result<crate::agent::Status> {
        self.local_biometric_status_target(id)?.connect()?.status()
    }

    /// Which agent `local_biometric_status` asks, for a local vault here.
    pub fn local_biometric_status_target(&self, id: &str) -> Result<crate::agent::Target> {
        if !self.is_local(id) {
            return Err(Error::SignedOut);
        }
        self.local_agent_target(id)
    }

    /// Turns it on for an open local vault, not one a PIN opened: the agent
    /// asks, naming the vault, then keeps the user key under its id here.
    /// Whether the person agreed.
    pub fn local_biometric_enroll(&self, id: &str) -> std::result::Result<bool, LocalError> {
        let (target, key, name) = self.local_biometric_enrollment(id)?;
        target
            .connect()
            .and_then(|mut agent| agent.enroll(&key, &name))
            .map_err(LocalError::Core)
    }

    /// What turning it on for a local vault gives the agent: where it is,
    /// the vault's user key, and the name its prompt says.
    pub fn local_biometric_enrollment(
        &self,
        id: &str,
    ) -> std::result::Result<(crate::agent::Target, SymmetricKey, String), LocalError> {
        let vault = self.local_ref(id).ok_or(LocalError::Missing)?;
        if !vault.is_unlocked() {
            return Err(LocalError::Locked);
        }
        let key = vault
            .user_key_for_biometric()
            .ok_or(LocalError::Core(crate::app::BIOMETRICS_AFTER_PIN))?
            .clone();
        let name = self
            .local_name(id)
            .unwrap_or_else(|| ON_THIS_DEVICE.to_owned());
        let target = self.local_agent_target(id).map_err(LocalError::Core)?;
        Ok((target, key, name))
    }

    /// Unlocks a local vault with the key the agent keeps under its id here
    /// (`LocalVault::unlock_with_biometric_key`). False if the person
    /// cancelled. A key the vault's header doesn't take asks for the master
    /// password, and the agent keeps it.
    pub fn local_biometric_unlock(
        &mut self,
        id: &str,
        method: &'static str,
    ) -> std::result::Result<bool, LocalError> {
        if !self.is_local(id) {
            return Err(LocalError::Missing);
        }
        let key = self
            .local_agent(id)
            .and_then(|mut agent| agent.unlock())
            .map_err(LocalError::Core)?;
        let Some(key) = key else {
            return Ok(false);
        };
        self.local_unlock_with_biometric_key(id, &key, method)
    }

    /// The second half of `local_biometric_unlock`, with the key the agent
    /// gave: the bridge asks the agent without holding the accounts.
    pub fn local_unlock_with_biometric_key(
        &mut self,
        id: &str,
        key: &SymmetricKey,
        method: &'static str,
    ) -> std::result::Result<bool, LocalError> {
        let vault = self.local(id).ok_or(LocalError::Missing)?;
        vault.unlock_with_biometric_key(key, method).map(|()| true)
    }

    /// Turns a local vault's biometric unlock off where it's kept, by its
    /// id here: Android's own Keystore key and sealed key, and the Mac
    /// app's file (its Swift), now; the desktop agent's later
    /// (`take_agent_removals`), never while the accounts are held. Another's
    /// is never touched. A failure is let go, as it always was here.
    fn leave_local_removal(&mut self, id: &str) {
        if let Ok(Some(target)) = self.local_biometric_removal(id) {
            self.agent_removals.push(target);
        }
    }

    /// What's left for the desktop agent: biometric unlock to turn off, for
    /// local vaults and for accounts signed out (`App::sign_out`), taken
    /// once. The bridge tells the agent after it lets go of the accounts
    /// (ffi.rs, `on_accounts`), so a slow or silent agent never holds up
    /// unlocking, signing out, or anything else.
    pub fn take_agent_removals(&mut self) -> Vec<crate::agent::Target> {
        let mut removals = std::mem::take(&mut self.agent_removals);
        for app in self.list.iter_mut().chain(self.adding.as_mut()) {
            removals.extend(app.take_agent_removals());
        }
        removals
    }

    /// Tells the desktop agent now what's left for it, for callers that
    /// don't hold the accounts for anything else (the core's tests).
    pub fn run_agent_removals(&mut self) {
        crate::agent::remove_all(self.take_agent_removals());
    }

    /// Turns it off where the device itself keeps it, or says which agent
    /// to tell, for the bridge to tell without holding the accounts.
    pub fn local_biometric_removal(&self, id: &str) -> Result<Option<crate::agent::Target>> {
        #[cfg(target_os = "android")]
        {
            crate::android::remove_biometric(id);
            Ok(None)
        }
        #[cfg(all(any(target_os = "ios", target_os = "macos"), feature = "ffi"))]
        {
            crate::ffi::remove_biometric(id);
            Ok(None)
        }
        #[cfg(not(any(
            target_os = "android",
            all(any(target_os = "ios", target_os = "macos"), feature = "ffi")
        )))]
        self.local_agent_target(id).map(Some)
    }

    /// A local vault that was deleted: let go of, and not shown.
    fn let_go_of(&mut self, at: usize) {
        let vault = self.locals.remove(at);
        if self.shown_local.as_deref() == Some(vault.id().as_str()) {
            self.show_local(None);
        }
    }

    /// The local vault the screens show (None: an account, or with none,
    /// the first local vault), kept in `local.json` for the next start. If
    /// it can't be written, the next start shows the account shown last.
    fn show_local(&mut self, id: Option<String>) {
        let folder = id
            .as_deref()
            .and_then(|id| self.local_ref(id))
            .map(|v| v.id().clone());
        let _ = crate::local::listed::show(&self.dir, folder.as_ref());
        self.shown_local = id;
    }

    /// A local vault, by its id here, to read.
    pub fn local_ref(&self, id: &str) -> Option<&LocalVault> {
        self.locals.iter().find(|v| v.id().as_str() == id)
    }

    /// The local vaults, as the account menu shows them, in `local.json`'s
    /// order and the ones it doesn't list after, as they were found and
    /// made: each one's name, and its color, or the first color free for
    /// one that has none.
    pub fn local_summaries(&self) -> Vec<LocalSummary> {
        if self.locals.is_empty() {
            return Vec::new();
        }
        let listed = crate::local::listed::read(&self.dir);
        let tone_of = |id: &str| {
            listed
                .tones
                .get(id)
                .filter(|t| TONES.contains(&t.as_str()))
                .cloned()
        };
        let mut taken: Vec<String> = self.labels.values().map(|l| l.tone.clone()).collect();
        taken.extend(self.locals.iter().filter_map(|v| tone_of(v.id().as_str())));
        let mut vaults: Vec<&LocalVault> = self.locals.iter().collect();
        vaults.sort_by_key(|vault| {
            listed
                .order
                .iter()
                .position(|id| id == vault.id().as_str())
                .unwrap_or(usize::MAX)
        });
        vaults
            .into_iter()
            .map(|vault| {
                let id = vault.id().as_str();
                let tone = tone_of(id).unwrap_or_else(|| {
                    let free = TONES
                        .iter()
                        .find(|t| !taken.iter().any(|k| k == *t))
                        .unwrap_or(&TONES[0])
                        .to_string();
                    taken.push(free.clone());
                    free
                });
                LocalSummary {
                    id: id.to_owned(),
                    name: listed.names.get(id).and_then(|n| named(n).ok().flatten()),
                    tone,
                    unlocked: vault.is_unlocked(),
                }
            })
            .collect()
    }

    /// What a local vault is called on this device, if it was given a name.
    pub fn local_name(&self, id: &str) -> Option<String> {
        self.local_summaries()
            .into_iter()
            .find(|v| v.id == id)
            .and_then(|v| v.name)
    }

    /// Names a local vault here and picks its color, in `local.json`: as
    /// `set_label` for an account, refused with nothing changed when the
    /// name is too long or holds a control character, the color isn't one
    /// of `TONES`, or `local.json` can't be read.
    pub fn set_local_label(
        &mut self,
        id: &str,
        name: Option<&str>,
        tone: Option<&str>,
    ) -> std::result::Result<(), LocalError> {
        let folder = self.local_ref(id).ok_or(LocalError::Missing)?.id().clone();
        let name = match name {
            Some(name) => named(name).map_err(|_| LocalError::Name)?,
            None => None,
        };
        if tone.is_some_and(|t| !TONES.contains(&t)) {
            return Err(LocalError::Name);
        }
        // One it lists without a color keeps the one it's shown in.
        let tone = tone.map(str::to_owned).or_else(|| {
            self.local_summaries()
                .into_iter()
                .find(|v| v.id == id)
                .map(|v| v.tone)
        });
        crate::local::listed::label(&self.dir, &folder, name.as_deref(), tone.as_deref())
            .map_err(|_| LocalError::ListNotRead)
    }

    /// Whether the file at `path` is a whole vault, before its password
    /// ("Opening one, in order", steps 1 to 7). Nothing changes.
    pub fn restore_check(&self, path: &Path) -> std::result::Result<(), LocalError> {
        Backup::check(path).map_err(|why| LocalError::Restore(RestoreError::File(why)))
    }

    /// Opens the backup at `path` with its master password (in NFC) and
    /// holds it to restore, letting go of any held before: what it is, and
    /// the vault here that's a copy of it. Wrong ones are counted for that
    /// file. Nothing on the disk changes.
    pub fn restore_open(
        &mut self,
        path: &Path,
        typed: &[u8],
    ) -> std::result::Result<Restorable, LocalError> {
        self.restoring = None;
        let backup = match Backup::open(path, typed) {
            Ok(backup) => backup,
            Err(FileError::WrongPassword { unknown_character }) => {
                let tries = match &self.restore_tries {
                    Some((last, tries)) if last == path => tries.saturating_add(1),
                    _ => 1,
                };
                self.restore_tries = Some((path.to_owned(), tries));
                return Err(LocalError::Restore(RestoreError::WrongPassword {
                    unknown_character,
                    tries,
                }));
            }
            Err(why) => return Err(LocalError::Restore(RestoreError::File(why))),
        };
        self.restore_tries = None;
        let here = self
            .locals
            .iter()
            .find_map(|vault| Some((vault.id().as_str().to_owned(), vault.beside(&backup)?)));
        let restorable = Restorable {
            name: backup.name().map(str::to_owned),
            items: backup.items(),
            attachments: backup.attachments(),
            missing: backup.missing(),
            here,
        };
        self.restoring = Some(backup);
        Ok(restorable)
    }

    /// Restores the backup held (`restore_open`): with `replace` empty, as a
    /// vault of its own, under a new id here, open, refused while a vault
    /// here is a copy of it (no "Keep both") or five accounts and vaults
    /// are here; otherwise in place of the vault here with that id, which
    /// must be a copy of it, under any master password, kept as a previous
    /// copy and under a name of its own in its folder (D45); where it had
    /// another master password, its PIN and biometric key go, as after a
    /// new master password (`local_new_password`). Gives its id. The
    /// backup is let go once it's restored; a refusal or a failure keeps it,
    /// to try again. Either is refused first while this device doesn't allow
    /// local vaults (managed.rs). The vault restored is the one shown, and
    /// one restored as its own is listed in `local.json` as a vault made
    /// here is, in the first color free, by the name the backup has where
    /// it's one an account may have here (`named`, as `set_local_label`
    /// checks it), else as "On this device" (piece 7). A vault replaced
    /// keeps its own name and color.
    pub fn restore(&mut self, replace: &str) -> std::result::Result<String, LocalError> {
        // Whether this device allows it comes first, before what's held or here.
        crate::local::may_change(!replace.is_empty())?;
        let backup = self
            .restoring
            .as_mut()
            .ok_or(LocalError::Restore(RestoreError::NothingOpen))?;
        let id = if replace.is_empty() {
            if self
                .locals
                .iter()
                .any(|vault| vault.beside(backup).is_some())
            {
                return Err(LocalError::Restore(RestoreError::Here));
            }
            if self.list.len() + self.locals.len() >= MOST {
                return Err(LocalError::TooMany);
            }
            // The name the restore page showed, checked as a name given here
            // is: one that's missing, too long, or holds a control
            // character lists it with none ("On this device").
            let name = backup.name().and_then(|name| named(name).ok().flatten());
            let vault = LocalVault::restore(&self.local, backup)?;
            let id = vault.id().as_str().to_owned();
            // Listed as a vault made here is, with that name and the first
            // color free. A local.json that can't be read is left as it is:
            // the vault is restored all the same.
            let tone = self.free_tone();
            let _ =
                crate::local::listed::label(&self.dir, vault.id(), name.as_deref(), Some(&tone));
            self.locals.push(vault);
            id
        } else {
            let vault = self
                .locals
                .iter_mut()
                .find(|vault| vault.id().as_str() == replace)
                .ok_or(LocalError::Missing)?;
            let replaced = vault.replace_with(backup);
            // Under another master password, the biometric key opened the
            // vault that was here: it goes, as after a new one.
            if vault.take_stale_biometric() {
                self.leave_local_removal(replace);
            }
            replaced?;
            replace.to_owned()
        };
        self.restoring = None;
        // The vault restored is the one the screens show, as one made is.
        self.show_local(Some(id.clone()));
        Ok(id)
    }

    /// Lets go of the backup held to restore, wiping its keys and body.
    pub fn restore_cancel(&mut self) {
        self.restoring = None;
        self.restore_tries = None;
    }

    fn folders(&self) -> PathBuf {
        self.dir.join("accounts")
    }

    /// An account's app, on its own folder.
    fn app_for(&self, id: &str) -> App {
        let mut app = App::open_in(
            id,
            Store::new(self.folders().join(id)),
            self.device.clone(),
            Box::new(self.secrets.clone()),
        );
        app.use_install_identifier(&self.install);
        if let Some(pending) = &self.pending_checks {
            app.use_pending_checks(pending.clone());
        }
        if let Some((address, program)) = &self.agent {
            app.use_agent_at(address.clone(), program.clone());
        }
        app
    }

    /// Keeps accounts.json. A failure to write it leaves the folders, which
    /// are what count, as they are: the next start finds them again.
    fn save(&self) {
        if self.beside {
            return;
        }
        let index = Index {
            device: Some(self.install.clone()),
            accounts: self
                .list
                .iter()
                .map(|a| {
                    let label = self.labels.get(a.id());
                    Entry {
                        id: a.id().to_owned(),
                        name: label.and_then(|l| l.name.clone()),
                        tone: label.map(|l| l.tone.clone()),
                    }
                })
                .collect(),
            active: self.active.clone(),
            last: self.last.clone(),
        };
        let _ = self.device.write(
            "accounts.json",
            &serde_json::to_string_pretty(&index).expect("the index always serializes"),
        );
    }

    /// The accounts signed in, in the order they were added.
    pub fn summaries(&self) -> Vec<Summary> {
        self.list
            .iter()
            .map(|app| {
                let (server, email) = app.account().unwrap_or_default();
                let label = self.labels.get(app.id()).cloned().unwrap_or_default();
                Summary {
                    id: app.id().to_owned(),
                    server: server.to_owned(),
                    email: email.to_owned(),
                    unlocked: app.vault().is_some(),
                    name: label.name,
                    tone: label.tone,
                    signing_in: app.waiting_sign_in(),
                    sign_in_ended: app.sign_in_ended(),
                    locks: app.locks(),
                }
            })
            .collect()
    }

    /// The first color no account or local vault here has (the first again
    /// when all ten are taken, which five never do).
    fn free_tone(&self) -> String {
        let vaults: Vec<String> = self.local_summaries().into_iter().map(|v| v.tone).collect();
        TONES
            .iter()
            .find(|t| {
                !self.labels.values().any(|l| l.tone == **t) && !vaults.iter().any(|v| v == *t)
            })
            .unwrap_or(&TONES[0])
            .to_string()
    }

    /// What an account is called here: the name the person gave it, else
    /// its email.
    pub fn label(&self, id: &str) -> String {
        self.labels
            .get(id)
            .and_then(|l| l.name.clone())
            .or_else(|| {
                self.get(id)
                    .and_then(App::account)
                    .map(|(_, e)| e.to_owned())
            })
            .unwrap_or_default()
    }

    /// Names an account here and picks its color: `name` trimmed (none to
    /// go back to its email), at most `NAME_LONGEST` characters; `tone` one of
    /// `TONES`, or none to keep its color. Kept on this device only.
    pub fn set_label(&mut self, id: &str, name: Option<&str>, tone: Option<&str>) -> Result<()> {
        if !self.list.iter().any(|a| a.id() == id) {
            return Err(Error::SignedOut);
        }
        let name = match name {
            Some(name) => named(name)?,
            None => None,
        };
        if tone.is_some_and(|t| !TONES.contains(&t)) {
            return Err(Error::Refused("that isn't one of the colors"));
        }
        let free = self.free_tone();
        let label = self.labels.entry(id.to_owned()).or_insert(Label {
            name: None,
            tone: free,
        });
        label.name = name;
        if let Some(tone) = tone {
            label.tone = tone.to_owned();
        }
        self.save();
        Ok(())
    }

    /// Each unlocked account's logins for an app or a website (autofill),
    /// with the account each is in: the one the screens show first, then
    /// the others in the order they were added.
    pub fn fillable<'a>(
        &'a self,
        target: &crate::matching::Target<'_>,
    ) -> Vec<(&'a str, &'a crate::vault::Item)> {
        self.unlocked_shown_first()
            .flat_map(|(id, vault)| vault.matching(target).into_iter().map(move |i| (id, i)))
            .collect()
    }

    /// Each unlocked account's cards or identities, which autofill offers
    /// whatever the app or the site (matching.rs, `fills_anywhere`), with
    /// the account and vault each is in, as `fillable` orders them.
    pub fn fillable_anywhere(
        &self,
        kind: crate::vault::ItemKind,
    ) -> Vec<(&str, &Vault, &crate::vault::Item)> {
        self.unlocked_shown_first()
            .flat_map(|(id, vault)| {
                vault
                    .fillable_anywhere(kind)
                    .into_iter()
                    .map(move |i| (id, vault, i))
            })
            .collect()
    }

    /// The card with this number that an unlocked account has already, the
    /// shown account's first, with its account: Android's autofill doesn't
    /// save it again (matching.rs, `card_with_number`).
    pub fn card_with_number(&self, number: &str) -> Option<(&str, &crate::vault::Item)> {
        self.unlocked_shown_first()
            .find_map(|(id, vault)| vault.card_with_number(number).map(|i| (id, i)))
    }

    /// The identity at this address (its first street line and postal
    /// code) that an unlocked account has already, as `card_with_number`
    /// finds a card (matching.rs, `identity_at`).
    pub fn identity_at(
        &self,
        street: &str,
        postal_code: &str,
    ) -> Option<(&str, &crate::vault::Item)> {
        self.unlocked_shown_first()
            .find_map(|(id, vault)| vault.identity_at(street, postal_code).map(|i| (id, i)))
    }

    /// The unlocked accounts where a new item of this kind may be made (no
    /// organization's policy there removes it, restricted_types.rs), the
    /// shown one first.
    pub fn may_add(&self, kind: crate::vault::ItemKind) -> Vec<&str> {
        self.unlocked_shown_first()
            .filter(|(_, vault)| !vault.restricted.refuses_new(kind))
            .map(|(id, _)| id)
            .collect()
    }

    /// What tells a new card or address from one in any unlocked account,
    /// for Android's own check before it offers to save (matching.rs,
    /// `SaveHints`): never a whole number.
    pub fn save_hints(&self) -> crate::matching::SaveHints {
        crate::matching::save_hints(self.unlocked().flat_map(|(_, vault)| {
            vault
                .items
                .iter()
                .map(move |i| (i, vault.grid(i).see_passwords))
        }))
    }

    /// Each unlocked account's logins with a passkey for a site (by its ID),
    /// with the account each is in, as `fillable` orders them.
    pub fn passkeys_for<'a>(&'a self, rp_id: &str) -> Vec<(&'a str, &'a crate::vault::Item)> {
        let mut found = Vec::new();
        for app in self.shown_first() {
            for item in app.passkeys_for(rp_id) {
                found.push((app.id(), item));
            }
        }
        found
    }

    /// Each unlocked account's logins a new passkey for `site` may go in
    /// (matching.rs, `Vault::passkey_target`), with the account each is in
    /// and whether it replaces the login's passkey: those that replace one
    /// first, then as `fillable` orders them.
    pub fn passkey_logins<'a>(
        &'a self,
        site: &crate::matching::PasskeySite<'_>,
    ) -> Vec<(&'a str, &'a crate::vault::Item, bool)> {
        let mut found: Vec<(&str, &crate::vault::Item, bool)> = self
            .unlocked_shown_first()
            .flat_map(|(id, vault)| {
                vault
                    .passkey_logins(site)
                    .into_iter()
                    .map(move |(i, replaces)| (id, i, replaces))
            })
            .collect();
        // Stable: within each, the account order stays.
        found.sort_by_key(|(_, _, replaces)| !replaces);
        found
    }

    /// Whether an unlocked account has one of a site's passkeys by their
    /// credential IDs (raw): one the site lists among those it has already
    /// (`excludeCredentials`), as `Vault::has_passkey_among` finds it.
    pub fn has_passkey_among(&self, rp_id: &str, ids: &[Vec<u8>]) -> bool {
        self.unlocked()
            .any(|(_, vault)| vault.has_passkey_among(rp_id, ids))
    }

    /// What a search finds in every unlocked account and local vault (the
    /// "All accounts" place; a local vault's from piece 7), with the
    /// account or vault each item is in and its vault: by name, as one
    /// account's list is, and for the same name, the one shown first, then
    /// the accounts, then the local vaults. Only this: autofill's and
    /// passkeys' calls across accounts (`unlocked_shown_first`) leave local
    /// vaults out until pieces 9 and 11.
    pub fn search_all<'a>(
        &'a self,
        query: &str,
    ) -> Vec<(&'a str, &'a Vault, &'a crate::vault::Item)> {
        let mut vaults: Vec<(&str, &Vault)> = self.unlocked_shown_first().collect();
        vaults.extend(
            self.locals
                .iter()
                .filter_map(|local| Some((local.id().as_str(), local.vault()?))),
        );
        if let Some(at) = self
            .shown()
            .and_then(|shown| vaults.iter().position(|(id, _)| *id == shown))
        {
            let shown = vaults.remove(at);
            vaults.insert(0, shown);
        }
        let mut found: Vec<(&str, &Vault, &crate::vault::Item)> = vaults
            .into_iter()
            .flat_map(|(id, vault)| vault.search(query).into_iter().map(move |i| (id, vault, i)))
            .collect();
        // Stable: within a name, the account order stays.
        found.sort_by_key(|(_, _, i)| i.name.to_lowercase());
        found
    }

    /// The accounts, the one shown first.
    fn shown_first(&self) -> impl Iterator<Item = &App> {
        let shown = self.active.as_deref();
        self.list
            .iter()
            .filter(move |a| Some(a.id()) == shown)
            .chain(self.list.iter().filter(move |a| Some(a.id()) != shown))
    }

    /// Each unlocked account's vault, the one shown first.
    fn unlocked_shown_first(&self) -> impl Iterator<Item = (&str, &Vault)> {
        self.shown_first()
            .filter_map(|a| a.vault().map(|v| (a.id(), v)))
    }

    /// The account the screens show, if any is signed in.
    pub fn active(&self) -> Option<&str> {
        self.active.as_deref()
    }

    /// What the screens show: the local vault shown, if one is, else the
    /// account shown, else the first local vault, if there's one.
    pub fn shown(&self) -> Option<&str> {
        self.shown_local
            .as_deref()
            .filter(|id| self.is_local(id))
            .or(self.active.as_deref())
            .or_else(|| {
                // The first in the menu.
                let first = self.local_summaries().into_iter().next()?;
                self.local_ref(&first.id).map(|v| v.id().as_str())
            })
    }

    /// The server and email last signed in to or out of.
    pub fn last(&self) -> Option<&Last> {
        self.last.as_ref()
    }

    /// The screens show this account now (it's kept for the next start).
    /// Nothing of the one they showed changes: it stays unlocked or locked.
    pub fn switch(&mut self, id: &str) -> Result<()> {
        let local = self.is_local(id);
        if !local && !self.list.iter().any(|a| a.id() == id) {
            return Err(Error::SignedOut);
        }
        // A sign-in that waits for a code, to another account here: its
        // screen is gone, so nobody could finish it. One to this account
        // goes on, and one to an account being added is the screens' to give
        // up (`cancel_sign_in`).
        let waits_for = self.signing_in.as_deref();
        if waits_for.is_some_and(|to| to != id && !to.is_empty()) {
            self.give_up_others(id);
        }
        if local {
            self.show_local(Some(id.to_owned()));
            return Ok(());
        }
        self.active = Some(id.to_owned());
        self.save();
        if self.shown_local.is_some() {
            self.show_local(None);
        }
        Ok(())
    }

    /// An account's app: one signed in, or for "" the account being signed
    /// in to (made when first asked for). None for any other id.
    pub fn app(&mut self, id: &str) -> Option<&mut App> {
        if id.is_empty() {
            if self.adding.is_none() {
                let adding = self.app_for(&new_id());
                self.adding = Some(adding);
            }
            return self.adding.as_mut();
        }
        self.list.iter_mut().find(|a| a.id() == id)
    }

    /// An account's app, if it's here: one signed in, or for "" the account
    /// being signed in to, if one is.
    pub fn get(&self, id: &str) -> Option<&App> {
        if id.is_empty() {
            return self.adding.as_ref();
        }
        self.list.iter().find(|a| a.id() == id)
    }

    /// The one the screens show.
    pub fn active_app(&mut self) -> Option<&mut App> {
        let id = self.active.clone()?;
        self.list.iter_mut().find(|a| a.id() == id)
    }

    /// An account's state; for "", signed out, with the server and email
    /// being signed in to, or last signed in to or out of.
    pub fn state(&self, id: &str) -> State {
        match self.get(id) {
            Some(app) if !id.is_empty() || app.account().is_some() => app.state(),
            _ if !id.is_empty() => State::SignedOut {
                server: None,
                email: None,
            },
            _ => State::SignedOut {
                server: self.last.as_ref().map(|l| l.server.clone()),
                email: self.last.as_ref().map(|l| l.email.clone()),
            },
        }
    }

    /// Which app a sign-in to this server and email goes to: the account's,
    /// if it's here (signing in again), or a new one's ("").
    fn route(&self, server: &str, email: &str) -> Result<String> {
        let (server, email) = as_kept(server, email);
        if let Some(app) = self
            .list
            .iter()
            .find(|a| a.account() == Some((server.as_str(), email.as_str())))
        {
            return Ok(app.id().to_owned());
        }
        if self.list.len() + self.locals.len() >= MOST {
            return Err(if self.locals.is_empty() {
                Error::TooManyAccounts
            } else {
                Error::TooManyAccountsAndVaults
            });
        }
        Ok(String::new())
    }

    /// A sign-in that starts gives up any other waiting for its second step.
    fn give_up_others(&mut self, id: &str) {
        if let Some(other) = self.signing_in.take() {
            if other != id {
                if let Some(app) = self.app_kept(&other) {
                    app.cancel_sign_in();
                }
                self.getting_back.sign_in_given_up(&other);
            }
        }
    }

    /// An account's app, if it's here, without making one (`app` makes
    /// one for ""): one signed in, or for "" the account being signed in
    /// to, if one is.
    pub(crate) fn app_kept(&mut self, id: &str) -> Option<&mut App> {
        if id.is_empty() {
            return self.adding.as_mut();
        }
        self.list.iter_mut().find(|a| a.id() == id)
    }

    /// Signs in to an account: the vault comes down, is kept, and opens, and
    /// the screens show it. An account that's here already (the same server
    /// and email) is signed in to again in its own folder; any other is
    /// added, up to `MOST`.
    pub fn sign_in(&mut self, server: &str, email: &str, password: &str) -> Result<Step> {
        let id = self.route(server, email)?;
        self.give_up_others(&id);
        let signed_in = self
            .app(&id)
            .expect("routed to one")
            .sign_in(server, email, password);
        self.after(&id, signed_in)
    }

    /// Asks to sign in to an account with another device's approval
    /// (`App::sign_in_with_device`), routed as `sign_in`: the phrase to
    /// compare. Asking again sends a new request in its place ("Resend").
    pub fn sign_in_with_device(&mut self, server: &str, email: &str) -> Result<Step> {
        let id = self.route(server, email)?;
        self.give_up_others(&id);
        let asked = self
            .app(&id)
            .expect("routed to one")
            .sign_in_with_device(server, email);
        self.after(&id, asked)
    }

    /// The sign-in that waits for what comes after the master password, by
    /// its account's count (`App::waiting_sign_in`): one at most does.
    pub fn waiting_sign_in(&self) -> Option<u32> {
        self.get(self.signing_in.as_deref()?)?.waiting_sign_in()
    }

    /// Whether a request to sign in with a device waits for its answer, for
    /// the account being signed in to.
    pub fn asking_device(&self) -> bool {
        self.signing_in
            .as_deref()
            .and_then(|id| self.get(id))
            .is_some_and(App::asking_device)
    }

    /// How the request to sign in with a device stands now
    /// (`App::device_sign_in_status`); `Done` once it's approved and the
    /// vault is open.
    pub fn device_sign_in_status(&mut self) -> Result<Step> {
        let id = self.signing_in.clone().ok_or(Error::SignedOut)?;
        let asked = self
            .app_kept(&id)
            .ok_or(Error::SignedOut)?
            .device_sign_in_status();
        self.after(&id, asked)
    }

    /// Makes an account on the server, then signs in to it (`App::register`);
    /// it's added as a new one. `unchecked`: its master password couldn't be
    /// checked against leaked passwords (pwned_passwords.rs), so its next
    /// sign-in or unlock with it asks again, starting with this sign-in's: it
    /// waits by the account's server and email (pending_checks.rs) from
    /// before the server is asked, so a first sign-in that fails, or the app
    /// stopping, loses nothing, and only this account asks.
    pub fn register(
        &mut self,
        server: &str,
        account: &crate::signup::NewAccount,
        password: &str,
        unchecked: bool,
    ) -> Result<Step> {
        let id = self.route(server, &account.email)?;
        if !id.is_empty() {
            return Err(Error::AlreadyHere);
        }
        self.give_up_others(&id);
        let (kept_server, kept_email) = as_kept(server, &account.email);
        // Whether this added the check: one that already waited (an account
        // made here before with this address) is never this one to take back.
        let added = unchecked
            && self
                .pending_checks
                .as_ref()
                .is_some_and(|pending| pending.add(&kept_server, &kept_email));
        let app = self.app(&id).expect("routed to one");
        let made = app.register(server, account, password);
        // Turned down by the server: there's no account to ask about.
        if added && !(made.is_ok() || matches!(made, Err(Error::AccountMade { .. }))) {
            if let Some(pending) = &self.pending_checks {
                pending.remove(&kept_server, &kept_email);
            }
        }
        let accepted = made.is_ok();
        let result = self.after(&id, made);
        // A promotion failure after registration still means the server
        // has the account. Never offer to send this sheet again.
        if accepted && account.choice.is_some() {
            result.map_err(|why| Error::AccountMade {
                sure: true,
                why: Box::new(why),
            })
        } else {
            result
        }
    }

    /// Drop the sheet before preparing another account. A slow preparation
    /// that finishes after Back, or after a newer one, cannot replace it.
    pub fn drop_signup(&mut self) -> u64 {
        self.prepared = None;
        self.preparing = self.preparing.wrapping_add(1);
        self.preparing
    }
    pub fn keep_signup(
        &mut self,
        generation: u64,
        prepared: crate::signup::PreparedAccount,
    ) -> Result<()> {
        if self.preparing != generation {
            return Err(Error::Canceled);
        }
        self.prepared = Some(prepared);
        Ok(())
    }
    pub fn prepared_signup(&mut self) -> Result<&mut crate::signup::PreparedAccount> {
        self.prepared
            .as_mut()
            .ok_or_else(|| Error::Recovery("Start making your account again.".into()))
    }
    pub fn finish_signup(&mut self, strict: bool) -> Result<Step> {
        self.prepared_signup()?.choose(strict)?;
        let prepared = self.prepared.take().ok_or(Error::Canceled)?;
        let result = self.register(
            &prepared.server,
            &prepared.account,
            &prepared.password,
            prepared.unchecked,
        );
        match &result {
            Ok(Step::Done) => {
                if let Some(app) = self.active_app() {
                    app.setup_after_signup(prepared.account.login_hash);
                }
            }
            Ok(_) => {
                if let Some(app) = self.adding.as_mut() {
                    app.setup_after_signup_step();
                }
            }
            Err(Error::AccountMade { sure: true, .. }) => {}
            Err(_) => self.prepared = Some(prepared),
        }
        result
    }

    pub fn change_master_password(
        &mut self,
        id: &str,
        current: &str,
        new: &str,
    ) -> std::result::Result<Step, NotChanged> {
        let step = self
            .app_kept(id)
            .ok_or(Error::SignedOut)?
            .change_master_password(current, new)?;
        self.give_up_others(id);
        self.after(id, Ok(step)).map_err(NotChanged::after)
    }

    /// A save of a new master password from a device that still unlocks
    /// (app/unlocked_reset.rs), made by `call` on the account `id`: where it
    /// took effect at once and the account signed in again with it, the
    /// others give up their sign-ins and that one goes on as a sign-in does,
    /// as after `change_master_password`.
    pub fn reset_save(
        &mut self,
        id: &str,
        call: impl FnOnce(&mut App) -> Result<crate::app::ResetSaved>,
    ) -> Result<crate::app::ResetSaved> {
        use crate::app::ResetSaved;
        match call(self.app_kept(id).ok_or(Error::SignedOut)?)? {
            ResetSaved::SignedInAgain(said, Ok(step)) => {
                self.give_up_others(id);
                let step = self.after(id, Ok(step));
                Ok(ResetSaved::SignedInAgain(said, step))
            }
            other => Ok(other),
        }
    }

    /// Two-step login's second step, for the sign-in waiting for it.
    pub fn finish_sign_in(&mut self, provider: u8, code: &str, remember: bool) -> Result<Step> {
        let id = self.signing_in.clone().ok_or(Error::SignedOut)?;
        let finished = self
            .app_kept(&id)
            .ok_or(Error::SignedOut)?
            .finish_sign_in(provider, code, remember);
        self.after(&id, finished)
    }

    /// How the new-device check holding the sign-in stands now
    /// (`App::new_device_status`); `Done` once it's approved and finished.
    pub fn new_device_status(&mut self) -> Result<Step> {
        let id = self.signing_in.clone().ok_or(Error::SignedOut)?;
        let asked = self
            .app_kept(&id)
            .ok_or(Error::SignedOut)?
            .new_device_status();
        self.after(&id, asked)
    }

    /// "Email me a code", for the sign-in the new-device check holds.
    pub fn new_device_email(&mut self) -> Result<Step> {
        let id = self.signing_in.clone().ok_or(Error::SignedOut)?;
        let asked = self
            .app_kept(&id)
            .ok_or(Error::SignedOut)?
            .new_device_email();
        self.after(&id, asked)
    }

    /// Finishes the sign-in the new-device check holds with the code sent
    /// by email.
    pub fn finish_new_device_with_code(&mut self, code: &str) -> Result<Step> {
        let id = self.signing_in.clone().ok_or(Error::SignedOut)?;
        let finished = self
            .app_kept(&id)
            .ok_or(Error::SignedOut)?
            .finish_new_device_with_code(code);
        self.after(&id, finished)
    }

    /// Asks the server to email the code, for the sign-in waiting for one.
    pub fn send_email_code(&mut self) -> Result<()> {
        let id = self.signing_in.clone().ok_or(Error::SignedOut)?;
        self.get(&id).ok_or(Error::SignedOut)?.send_email_code()
    }

    /// Duo's address for the sign-in waiting for its second step
    /// (`App::duo_address`), or `SignedIn` if it went through without it.
    pub fn duo_address(&mut self) -> Result<Prepared<String>> {
        let id = self.signing_in.clone().ok_or(Error::SignedOut)?;
        let asked = self.app_kept(&id).ok_or(Error::SignedOut)?.duo_address();
        match asked {
            Ok(Prepared::SignedIn(step)) => self.after(&id, Ok(step)).map(Prepared::SignedIn),
            other => other,
        }
    }

    /// Two-step login's second step with Duo's answer, for the sign-in waiting for it.
    pub fn finish_with_duo(&mut self, link: &str, remember: bool) -> Result<Step> {
        let id = self.signing_in.clone().ok_or(Error::SignedOut)?;
        let finished = self
            .app_kept(&id)
            .ok_or(Error::SignedOut)?
            .finish_with_duo(link, remember);
        self.after(&id, finished)
    }

    /// The security key request for the sign-in waiting for its second step
    /// (`App::security_key_request`), and which sign-in it's for.
    pub fn security_key_request(&mut self) -> Result<Prepared<(String, SecurityKeyRequest)>> {
        let id = self.signing_in.clone().ok_or(Error::SignedOut)?;
        let asked = self
            .app_kept(&id)
            .ok_or(Error::SignedOut)?
            .security_key_request();
        match asked {
            Ok(Prepared::Ready(request)) => Ok(Prepared::Ready((id, request))),
            Ok(Prepared::SignedIn(step)) => self.after(&id, Ok(step)).map(Prepared::SignedIn),
            Err(e) => Err(e),
        }
    }

    /// Two-step login's second step with a security key's answer, for the
    /// sign-in `security_key_request` was for, if it's still the one waiting.
    pub fn finish_with_key(
        &mut self,
        id: &str,
        request: &SecurityKeyRequest,
        answer: &KeyAnswer,
        remember: bool,
    ) -> Result<Step> {
        if self.signing_in.as_deref() != Some(id) {
            return Err(Error::TwoStep("That sign-in was given up. Sign in again."));
        }
        let finished = self
            .app_kept(id)
            .ok_or(Error::SignedOut)?
            .finish_with_key(request, answer, remember);
        self.after(id, finished)
    }

    /// Starts a single sign-on (`App::start_sso`) for the account with the
    /// email typed: the one here already with the same server and email
    /// (signing in again), or a new one. The address for the browser.
    pub fn start_sso(&mut self, server: &str, email: &str, identifier: &str) -> Result<SsoStart> {
        let id = self.route(server, email)?;
        self.give_up_others(&id);
        let started = self
            .app(&id)
            .expect("routed to one")
            .start_sso(server, email, identifier);
        let waiting = self.get(&id).is_some_and(App::signing_in);
        self.signing_in = waiting.then(|| id.clone());
        started
    }

    /// The computer's listener for the single sign-on under way, and which
    /// sign-in it's for (`App::sso_wait`): the wait happens without the
    /// accounts (ffi.rs).
    pub fn sso_wait(&mut self) -> Result<(String, SsoWait)> {
        let id = self
            .signing_in
            .clone()
            .ok_or(Error::Sso(crate::sso::NOT_STARTED))?;
        let wait = self
            .app_kept(&id)
            .ok_or(Error::Sso(crate::sso::NOT_STARTED))?
            .sso_wait()?;
        Ok((id, wait))
    }

    /// The computer's wait came back (`App::finish_sso`), for the sign-in
    /// `sso_wait` was for, if it's still the one under way.
    pub fn finish_sso(
        &mut self,
        id: &str,
        waited: Result<zeroize::Zeroizing<String>>,
    ) -> Result<Step> {
        if self.signing_in.as_deref() != Some(id) {
            return Err(Error::Sso(crate::sso::NOT_STARTED));
        }
        let finished = self
            .app_kept(id)
            .ok_or(Error::Sso(crate::sso::NOT_STARTED))?
            .finish_sso(waited);
        self.after(id, finished)
    }

    /// A phone's link back from single sign-on (`App::finish_sso_link`).
    pub fn finish_sso_link(&mut self, link: &str) -> Result<Step> {
        let id = self
            .signing_in
            .clone()
            .ok_or(Error::Sso(crate::sso::NOT_STARTED))?;
        let finished = self
            .app_kept(&id)
            .ok_or(Error::Sso(crate::sso::NOT_STARTED))?
            .finish_sso_link(link);
        self.after(&id, finished)
    }

    /// The master password after a single sign-on (`App::unlock_after_sso`).
    pub fn unlock_after_sso(&mut self, password: &str) -> Result<Step> {
        let id = self
            .signing_in
            .clone()
            .ok_or(Error::Sso(crate::sso::NOT_STARTED))?;
        let unlocked = self
            .app_kept(&id)
            .ok_or(Error::Sso(crate::sso::NOT_STARTED))?
            .unlock_after_sso(password);
        self.after(&id, unlocked)
    }

    /// Where a sign-in got to.
    fn after(&mut self, id: &str, step: Result<Step>) -> Result<Step> {
        let waiting = self.get(id).is_some_and(App::signing_in);
        self.signing_in = waiting.then(|| id.to_owned());
        match step {
            Ok(Step::Done) => self.promote(id).map(|()| Step::Done),
            other => other,
        }
    }

    /// A sign-in is done: a new account joins the others, unless the server
    /// says it's one of them under another email or server (its id), and the
    /// screens show it.
    fn promote(&mut self, id: &str) -> Result<()> {
        let id = if id.is_empty() {
            let app = self.adding.take().expect("the account signed in to");
            let user = app.vault().map(|v| v.user_id.clone());
            if user.is_some() && self.list.iter().any(|a| a.user_id_kept() == user) {
                self.discard(app);
                return Err(Error::AlreadyHere);
            }
            let id = app.id().to_owned();
            let tone = self.free_tone();
            self.labels.insert(id.clone(), Label { name: None, tone });
            self.list.push(app);
            id
        } else {
            id.to_owned()
        };
        if let Some((server, email)) = self
            .get(&id)
            .and_then(App::account)
            .map(|(s, e)| (s.to_owned(), e.to_owned()))
        {
            // A sign-in to the account, any way, ends what this device kept
            // of a request to get back into it (getting_back.rs; DESIGN.md
            // in the meta repo, "Settled in the web build").
            self.getting_back.forget(&server, &email);
            self.last = Some(Last { server, email });
        }
        self.active = Some(id);
        self.save();
        if self.shown_local.is_some() {
            self.show_local(None);
        }
        Ok(())
    }

    /// Drops an account that never joined (`adding`): its refresh token and
    /// its folder. Never its biometric unlock: what the desktop agent keeps
    /// is by the account's id on the server, which may be another account's
    /// here (`promote`), and a new account has none on a phone.
    fn discard(&self, mut app: App) {
        app.lock();
        if let Some((server, email)) = app.account() {
            self.secrets.forget(server, email);
        }
        remove_folder(&self.folders(), app.id());
    }

    /// Gives up the sign-in waiting for its second step, and the account
    /// being added: the screens go back to the account they showed.
    pub fn cancel_sign_in(&mut self) {
        if let Some(id) = self.signing_in.take() {
            if let Some(app) = self.app_kept(&id) {
                app.cancel_sign_in();
            }
            // A lost second step's steps go with the sign-in they're on.
            self.getting_back.sign_in_given_up(&id);
        }
        if let Some(app) = self.adding.take() {
            self.discard(app);
        }
    }

    /// Locks one account, or a local vault; the others stay as they are.
    pub fn lock(&mut self, id: &str) {
        // The finishing screens' user key, proof, and session go with any
        // lock (the web build's review, RW-R5).
        self.getting_back.leave();
        if let Some(vault) = self.local(id) {
            vault.lock();
        } else if let Some(app) = self.app_kept(id) {
            app.lock_for_good();
        }
        self.settle_sign_in();
    }

    /// An account whose time was up while a call asked for before that still
    /// waited, as that call ends: locked again if the call opened it. A
    /// sign-in the call left waiting for its code goes on
    /// (`App::lock_by_time`).
    pub fn lock_by_time(&mut self, id: &str) {
        if let Some(vault) = self.local(id) {
            vault.lock();
        } else if self.is_unlocked(id) {
            self.getting_back.leave();
            if let Some(app) = self.app_kept(id) {
                app.lock_by_time();
            }
        }
    }

    /// After locking: a sign-in that ended with it is no longer the one
    /// under way.
    fn settle_sign_in(&mut self) {
        let ended = |app: &App| !app.signing_in();
        let Some(id) = self.signing_in.clone() else {
            return;
        };
        if self.list.iter().any(|app| app.id() == id && ended(app)) {
            self.signing_in = None;
            // A lost second step's steps go with the sign-in they're on.
            self.getting_back.sign_in_given_up(&id);
        }
    }

    /// Signs out of one account: its vault, session, and biometric unlock
    /// are forgotten (`App::sign_out`), then its folder. The others stay as
    /// they are; the screens show the first of them, if there's one.
    pub fn sign_out(&mut self, id: &str) {
        if id.is_empty() {
            self.cancel_sign_in();
            return;
        }
        let Some(at) = self.list.iter().position(|a| a.id() == id) else {
            return;
        };
        // What waits for its organizations' event logs goes first, once,
        // while its session works, as upstream's apps send theirs before
        // signing out (app/activity.rs). What doesn't go goes with it.
        let _ = self.list[at].send_activity();
        self.list[at].sign_out();
        self.signed_out_of(at);
        self.remove_at(at);
    }

    /// Signing out of an account ends what this device kept of a request
    /// to get back into it, and every step of one in memory, as locking
    /// does (getting_back.rs; "Settled in the web build", RW-R5).
    fn signed_out_of(&mut self, at: usize) {
        self.getting_back.leave();
        if let Some((server, email)) = self.list[at]
            .account()
            .map(|(s, e)| (s.to_owned(), e.to_owned()))
        {
            self.getting_back.forget(&server, &email);
        }
    }

    /// Deletes an account on its server, with its master password typed
    /// for it (`App::delete_account`), then signs this device out of it as
    /// `sign_out` does and removes everything of it kept here: its folder,
    /// and the server and email the sign-in screen would have filled in.
    /// While the server keeps it, nothing changes here.
    pub fn delete_account(
        &mut self,
        id: &str,
        password: &str,
    ) -> std::result::Result<(), crate::app::NotDeleted> {
        let Some(at) = self.list.iter().position(|a| a.id() == id) else {
            return Err(Error::SignedOut.into());
        };
        self.list[at].delete_account(password)?;
        self.list[at].sign_out();
        self.signed_out_of(at);
        self.remove_at(at);
        self.last = None;
        self.save();
        Ok(())
    }

    /// Takes an account that's signed out (by `sign_out`, or a policy's
    /// "sign out" when its time came) off this device.
    fn remove_at(&mut self, at: usize) {
        let mut app = self.list.remove(at);
        // What its sign-out left for the desktop agent stays to be done.
        self.agent_removals.extend(app.take_agent_removals());
        app.lock();
        if let Some((server, email)) = app.account() {
            self.last = Some(Last {
                server: server.to_owned(),
                email: email.to_owned(),
            });
        }
        let id = app.id().to_owned();
        self.labels.remove(&id);
        remove_folder(&self.folders(), &id);
        if self.signing_in.as_deref() == Some(id.as_str()) {
            self.signing_in = None;
        }
        if self.active.as_deref() == Some(id.as_str()) {
            self.active = self.list.first().map(|a| a.id().to_owned());
        }
        self.save();
    }

    /// Takes off this device each account whose policy signed it out.
    fn sweep(&mut self) {
        // Beside the app, an account it signed out of meanwhile is the
        // app's to remove.
        if self.beside {
            return;
        }
        while let Some(at) = self.list.iter().position(|a| !a.has_vault()) {
            self.remove_at(at);
        }
    }

    /// Locks each account whose time is up, by its own choices and policy
    /// (`App::tick`), and each local vault by its own choices; answers which
    /// locked, and why.
    pub fn tick(&mut self, readings: &Readings) -> Vec<(String, Reason)> {
        let mut locked = Vec::new();
        for app in &mut self.list {
            if let Some(reason) = app.tick(readings) {
                locked.push((app.id().to_owned(), reason));
            }
        }
        for vault in &mut self.locals {
            if let Some(reason) = vault.tick(readings) {
                locked.push((vault.id().as_str().to_owned(), reason));
            }
        }
        self.settle_sign_in();
        self.sweep();
        locked
    }

    /// `tick`, at a given time (tests).
    #[cfg(test)]
    pub fn tick_at(&mut self, readings: &Readings, now: Instant, wall: SystemTime) -> Vec<String> {
        let mut locked = Vec::new();
        for app in &mut self.list {
            if app.tick_at(readings, now, wall).is_some() {
                locked.push(app.id().to_owned());
            }
        }
        for vault in &mut self.locals {
            if vault.tick_at(readings, now, wall).is_some() {
                locked.push(vault.id().as_str().to_owned());
            }
        }
        self.sweep();
        locked
    }

    /// The app left the screen: each account locks if its own choice, or
    /// its policy, is "Immediately" (`App::left`), and each local vault by
    /// its own choice. Whether any did.
    pub fn left(&mut self) -> bool {
        let mut any = false;
        for app in &mut self.list {
            any |= app.left();
        }
        for vault in &mut self.locals {
            any |= vault.left();
        }
        self.sweep();
        any
    }

    /// Each account whose server said its session is over since this was
    /// last asked: what organizations shared leaves it now (app/access.rs).
    #[cfg(feature = "ffi")]
    pub(crate) fn settle_sessions(&mut self) {
        for app in &mut self.list {
            app.settle_session();
        }
    }

    /// The computer is about to sleep (or a phone's screen went off): each
    /// account locks if its own choice, or its policy, says to, and each
    /// local vault by its own choice. Whether any did.
    pub fn sleeping(&mut self) -> bool {
        // A backup opened to restore is let go, whatever the choices: it's
        // open, and it's no vault's yet.
        self.restoring = None;
        let mut any = false;
        for app in &mut self.list {
            any |= app.sleeping();
        }
        for vault in &mut self.locals {
            any |= vault.sleeping();
        }
        self.settle_sign_in();
        self.sweep();
        any
    }

    /// Autofill or a passkey unlocked an account away from the screens and
    /// showed a list to pick from (`App::offered`).
    pub fn offered(&mut self) {
        for app in &mut self.list {
            app.offered();
        }
    }

    /// The person used the app just now, in this account or local vault
    /// (its own wait starts again; the others keep theirs).
    pub fn used(&mut self, id: &str) {
        if let Some(vault) = self.local(id) {
            vault.used();
        } else if let Some(app) = self.app_kept(id) {
            app.used();
        }
    }

    /// `used`, at the time it was: use that came while the app was busy.
    pub fn used_at(&mut self, id: &str, now: Instant, wall: SystemTime) {
        if let Some(vault) = self.local(id) {
            vault.used_at(now, wall);
        } else if let Some(app) = self.app_kept(id) {
            app.used_at(now, wall);
        }
    }

    /// Whether this account's, or local vault's, vault is open now.
    pub fn is_unlocked(&self, id: &str) -> bool {
        match self.local_ref(id) {
            Some(vault) => vault.is_unlocked(),
            None => self.get(id).is_some_and(|app| app.vault().is_some()),
        }
    }

    /// What deciding each open account's time takes, or that of one with a
    /// sign-in waiting for its code (`App::watch`), by its id, for while the
    /// app is busy.
    pub fn watches(&self) -> Vec<(String, crate::autolock::LockWatch)> {
        let accounts = self
            .list
            .iter()
            .filter_map(|app| app.watch().map(|watch| (app.id().to_owned(), watch)));
        let locals = self.locals.iter().filter_map(|vault| {
            vault
                .watch()
                .map(|watch| (vault.id().as_str().to_owned(), watch))
        });
        accounts.chain(locals).collect()
    }

    /// An account that was to lock while the app was busy, and why: it does,
    /// or signs out where its policy says so (`App::time_up_now`).
    pub fn time_up(&mut self, id: &str, why: Reason) {
        if let Some(vault) = self.local(id) {
            vault.time_up_now();
        } else if let Some(app) = self.app_kept(id) {
            app.time_up_now(why);
        }
        self.settle_sign_in();
        self.sweep();
    }

    /// The device's website icon setting for local vaults, which each one
    /// uses unless it chooses for itself (local/vault/icons.rs): off until
    /// the person turns it on.
    pub fn local_icons(&self) -> store::LocalIcons {
        self.device.local_icons()
    }

    pub fn set_local_icons(&mut self, icons: store::LocalIcons) -> Result<()> {
        self.device.save_local_icons(&icons)
    }

    /// Whether a local vault's website icons are on: its own setting, or
    /// the device's. False for an id that isn't a local vault's here.
    pub fn local_icons_on(&self, id: &str) -> bool {
        let device = self.device.local_icons().on;
        self.locals
            .iter()
            .any(|v| v.id().as_str() == id && v.icon_setting().on(device))
    }

    /// How the app looks on this device, for every account.
    pub fn appearance(&self) -> Appearance {
        self.device.appearance()
    }

    pub fn set_appearance(&mut self, appearance: Appearance) -> Result<()> {
        self.device.save_appearance(&appearance)?;
        for app in self.list.iter_mut().chain(self.adding.as_mut()) {
            app.appearance_changed();
        }
        Ok(())
    }

    /// Whether screenshots of PassBundle are allowed on this computer.
    pub fn screenshots(&self) -> Screenshots {
        self.device.screenshots()
    }

    pub fn set_screenshots(&mut self, screenshots: Screenshots) -> Result<()> {
        self.device.save_screenshots(&screenshots)
    }

    /// Every account talks to the agent at `address`, which must be the
    /// program at `program` (tests).
    pub fn use_agent_at(&mut self, address: PathBuf, program: PathBuf) {
        for app in self.list.iter_mut().chain(self.adding.as_mut()) {
            app.use_agent_at(address.clone(), program.clone());
        }
        self.agent = Some((address, program));
    }

    /// What a phone says while PassBundle is closed, for every account and
    /// local vault here (docs/phones.md): each unlocked one's reminders
    /// worked out again (`App::schedule_reminders`), each locked one's as
    /// they were last, added up by day from today, the soonest 30 days
    /// (expiration.rs, `plan`). Beside the app, nothing.
    pub fn reminder_plan(&mut self) -> Vec<(Date, Counts)> {
        self.reminder_plan_on(Date::today())
    }

    /// `reminder_plan`, on a given day (tests).
    pub fn reminder_plan_on(&mut self, today: Date) -> Vec<(Date, Counts)> {
        if self.beside {
            return Vec::new();
        }
        for app in &mut self.list {
            if app.vault().is_some() {
                let _ = app.schedule_reminders(today);
            }
        }
        for vault in &mut self.locals {
            if vault.is_unlocked() {
                let _ = vault.schedule_reminders(today);
            }
        }
        let schedules: Vec<Schedule> = self
            .list
            .iter()
            .map(App::reminder_schedule)
            .chain(self.locals.iter().map(LocalVault::reminder_schedule))
            .collect();
        crate::expiration::plan(&schedules, today)
    }

    /// Each account's open vault, with its id: what's unlocked now.
    pub fn unlocked(&self) -> impl Iterator<Item = (&str, &Vault)> {
        self.list
            .iter()
            .filter_map(|a| a.vault().map(|v| (a.id(), v)))
    }
}

/// A name for an account, as the person typed it: trimmed, none when
/// empty; refused when longer than `NAME_LONGEST` or holding a control
/// character.
fn named(name: &str) -> Result<Option<String>> {
    let name = name.trim();
    if name.chars().count() > NAME_LONGEST {
        return Err(Error::Refused("an account's name is at most 40 characters"));
    }
    if name.chars().any(char::is_control) {
        return Err(Error::Refused(
            "an account's name can't hold that character",
        ));
    }
    Ok((!name.is_empty()).then(|| name.to_owned()))
}

/// Removes an account's folder: only one named as this device names them.
fn remove_folder(folders: &Path, id: &str) {
    if is_id(id) {
        let _ = fs::remove_dir_all(folders.join(id));
    }
}

/// An install from before several accounts kept its one account in the
/// app's folder itself: it becomes an account like any other, in a folder
/// of its own, and the one the screens show. Only its own files move;
/// what's the device's stays. One that was signed out leaves its server and
/// email for the sign-in screen, and its device identifier.
///
/// Biometric unlock on a computer is the desktop agent's, by the account's
/// id on the server, so it carries over as it is. A phone's was kept for
/// the one account; the phone's own code removes it, and the app offers it
/// again after the next unlock with the master password.
fn carry_over(dir: &Path, index: &mut Index) {
    let legacy = Store::new(dir);
    let Some(settings) = legacy.settings() else {
        return;
    };
    if index.device.is_none() {
        index.device = Some(settings.device_identifier.clone());
    }
    let folders = dir.join("accounts");
    if !legacy.has_sync() {
        index.last = Some(Last {
            server: settings.server,
            email: settings.email,
        });
        for name in ACCOUNT_FILES.iter().chain(&["settings.json"]) {
            let _ = fs::remove_file(dir.join(name));
        }
        return;
    }
    // The same account in a folder already (only tests put one back), or a
    // new folder.
    let id = index
        .accounts
        .iter()
        .map(|e| e.id.clone())
        .find(|id| {
            Store::new(folders.join(id))
                .settings()
                .is_some_and(|s| s.server == settings.server && s.email == settings.email)
        })
        .unwrap_or_else(new_id);
    let to = folders.join(&id);
    if store::private_dir(&folders)
        .and_then(|()| store::private_dir(&to))
        .is_err()
    {
        return;
    }
    for name in ACCOUNT_FILES {
        let from = dir.join(name);
        if from.is_file() {
            let _ = fs::rename(&from, to.join(name));
        }
    }
    if fs::rename(dir.join("settings.json"), to.join("settings.json")).is_err() {
        return;
    }
    if !index.accounts.iter().any(|e| e.id == id) {
        index.accounts.push(Entry {
            id: id.clone(),
            name: None,
            tone: None,
        });
    }
    index.active = Some(id);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::autolock::Preferences;
    use crate::crypto::{PrivateKey, SymmetricKey};
    use crate::kdf::{Kdf, MasterKey};
    use crate::secrets::MemorySecretStore;
    use crate::store::Settings;
    use std::sync::OnceLock;
    use std::time::Duration;

    /// A vault of its own, as a server would send it: its own user key,
    /// private key, and master password, and one login.
    struct Made {
        email: &'static str,
        password: &'static str,
        server: &'static str,
        user_id: String,
        sync: String,
        login: &'static str,
    }

    fn make(
        email: &'static str,
        password: &'static str,
        server: &'static str,
        login: &'static str,
    ) -> Made {
        make_with(email, password, server, login, |_| Vec::new())
    }

    /// As `make`, with more items after the login, their values encrypted
    /// with the account's key (`enc`).
    fn make_with(
        email: &'static str,
        password: &'static str,
        server: &'static str,
        login: &'static str,
        more: impl Fn(&dyn Fn(&str) -> String) -> Vec<serde_json::Value>,
    ) -> Made {
        let master = MasterKey::derive(
            password,
            email,
            &Kdf::Pbkdf2 {
                iterations: 600_000,
            },
        )
        .unwrap();
        let user = SymmetricKey::generate();
        let private = PrivateKey::generate().unwrap();
        let user_id = uuid::Uuid::new_v4().to_string();
        let enc = |text: &str| user.encrypt_str(text).to_string();
        let mut ciphers = vec![serde_json::json!({
            "id": uuid::Uuid::new_v4().to_string(),
            "organizationId": null,
            "folderId": null,
            "type": 1,
            "key": null,
            "favorite": false,
            "reprompt": 0,
            "revisionDate": "2026-11-06T12:00:00.000Z",
            "creationDate": "2026-11-06T12:00:00.000Z",
            "deletedDate": null,
            "collectionIds": [],
            "name": enc(login),
            "notes": null,
            "login": {
                "username": enc(email),
                "password": enc("not-a-real-password"),
                // A site both accounts have a login for.
                "uris": [{ "uri": enc("https://shared.example.test/sign-in"), "match": null }],
            },
        })];
        ciphers.extend(more(&enc));
        let sync = serde_json::json!({
            "object": "sync",
            "profile": {
                "id": user_id,
                "email": email,
                "key": master.stretch().encrypt(&user.to_bytes()).to_string(),
                "privateKey": user.encrypt(&private.to_pkcs8_der()).to_string(),
                "organizations": [],
            },
            "folders": [],
            "collections": [],
            "ciphers": ciphers,
            "policies": [],
        })
        .to_string();
        Made {
            email,
            password,
            server,
            user_id,
            sync,
            login,
        }
    }

    /// A work account and a personal one, on servers of their own: made
    /// once (the KDF and the RSA key take a moment).
    fn work() -> &'static Made {
        static MADE: OnceLock<Made> = OnceLock::new();
        MADE.get_or_init(|| {
            make(
                "ana@work.example.test",
                "work password 1",
                "https://vault.work.example.test",
                "Payroll",
            )
        })
    }

    fn personal() -> &'static Made {
        static MADE: OnceLock<Made> = OnceLock::new();
        MADE.get_or_init(|| {
            make(
                "ana@home.example.test",
                "personal password 1",
                "https://vault.passbundle.example.test",
                "Bank",
            )
        })
    }

    /// A card or an identity (`kind` 3 or 4) for `make_with`, in the trash
    /// or archived when it says so.
    fn wallet_item(
        enc: &dyn Fn(&str) -> String,
        kind: u8,
        name: &str,
        deleted: bool,
        archived: bool,
    ) -> serde_json::Value {
        let mut item = serde_json::json!({
            "id": uuid::Uuid::new_v4().to_string(),
            "organizationId": null,
            "folderId": null,
            "type": kind,
            "key": null,
            "favorite": false,
            "reprompt": 0,
            "revisionDate": "2026-11-06T12:00:00.000Z",
            "creationDate": "2026-11-06T12:00:00.000Z",
            "deletedDate": deleted.then_some("2026-11-07T12:00:00.000Z"),
            "archivedDate": archived.then_some("2026-11-07T12:00:00.000Z"),
            "collectionIds": [],
            "name": enc(name),
            "notes": null,
        });
        if kind == 3 {
            item["card"] = serde_json::json!({
                "cardholderName": enc("Ana López"),
                "brand": enc("Visa"),
                "number": enc("4111111111111111"),
                "expMonth": enc("7"),
                "expYear": enc("2029"),
                "code": enc("123"),
            });
        } else {
            item["identity"] = serde_json::json!({
                "firstName": enc("Ana"),
                "lastName": enc("López"),
                "city": enc("Springfield"),
            });
        }
        item
    }

    /// Two accounts with cards and identities, some in the trash or
    /// archived: made once, as `work` and `personal` are.
    fn shopper(which: usize) -> &'static Made {
        static MADE: [OnceLock<Made>; 2] = [OnceLock::new(), OnceLock::new()];
        MADE[which].get_or_init(|| {
            let (email, server) = [
                ("ana@shop.example.test", "https://vault.shop.example.test"),
                ("ana@store.example.test", "https://vault.store.example.test"),
            ][which];
            make_with(email, "shopping password 1", server, "Shop", move |enc| {
                let mine = |name: &str| format!("{name} {}", which + 1);
                vec![
                    wallet_item(enc, 3, &mine("Visa"), false, false),
                    wallet_item(enc, 3, &mine("Amex"), true, false),
                    wallet_item(enc, 3, &mine("Debit"), false, false),
                    wallet_item(enc, 4, &mine("Home"), false, false),
                    wallet_item(enc, 4, &mine("Old address"), false, true),
                ]
            })
        })
    }

    /// A note that expires on `date` for `make_with`, as the web vault
    /// sets it: a text field, its name and value encrypted.
    fn expiring_note(enc: &dyn Fn(&str) -> String, name: &str, date: &str) -> serde_json::Value {
        serde_json::json!({
            "id": uuid::Uuid::new_v4().to_string(),
            "organizationId": null,
            "folderId": null,
            "type": 2,
            "key": null,
            "favorite": false,
            "reprompt": 0,
            "revisionDate": "2026-11-06T12:00:00.000Z",
            "creationDate": "2026-11-06T12:00:00.000Z",
            "deletedDate": null,
            "collectionIds": [],
            "name": enc(name),
            "notes": null,
            "secureNote": { "type": 0 },
            "fields": [{
                "name": enc(crate::vault::EXPIRES_FIELD),
                "value": enc(date),
                "type": 0,
                "linkedId": null,
            }],
        })
    }

    /// Two accounts with notes that expire: the first a certificate on
    /// December 1, 2026, the second a domain on the same day and a license
    /// on November 20. Made once, as `work` and `personal` are.
    fn expiring(which: usize) -> &'static Made {
        static MADE: [OnceLock<Made>; 2] = [OnceLock::new(), OnceLock::new()];
        MADE[which].get_or_init(|| {
            let (email, server) = [
                ("ana@certs.example.test", "https://vault.certs.example.test"),
                (
                    "ana@domains.example.test",
                    "https://vault.domains.example.test",
                ),
            ][which];
            make_with(
                email,
                "expiring password 1",
                server,
                "Sign-in",
                move |enc| {
                    if which == 0 {
                        vec![expiring_note(enc, "Server certificate", "2026-12-01")]
                    } else {
                        vec![
                            expiring_note(enc, "Domain", "2026-12-01"),
                            expiring_note(enc, "License", "2026-11-20"),
                        ]
                    }
                },
            )
        })
    }

    fn settings(made: &Made, device: &str) -> Settings {
        Settings {
            server: made.server.into(),
            email: made.email.into(),
            kdf: 0,
            kdf_iterations: 600_000,
            kdf_memory: None,
            kdf_parallelism: None,
            device_identifier: device.into(),
        }
    }

    fn new_dir() -> PathBuf {
        std::env::temp_dir().join(format!("pb-accounts-{}", uuid::Uuid::new_v4().simple()))
    }

    /// An account kept in its own folder, as a sign-in leaves it.
    fn keep(dir: &Path, made: &Made) -> String {
        let id = new_id();
        let store = Store::new(dir.join("accounts").join(&id));
        store.save_settings(&settings(made, "the-install")).unwrap();
        store.save_sync(&made.sync).unwrap();
        id
    }

    fn open(dir: &Path) -> Accounts {
        Accounts::open(dir, Arc::new(MemorySecretStore::default()))
    }

    fn names(accounts: &mut Accounts, id: &str) -> Vec<String> {
        accounts
            .app(id)
            .and_then(|a| a.vault())
            .map(|v| v.items.iter().map(|i| i.name.clone()).collect())
            .unwrap_or_default()
    }

    /// Local vaults beside the accounts (DESIGN.md in the meta repo, "A
    /// local vault in the core (piece 4)", "The bridge"): found in `local/`
    /// as the app opens, each locked; made up to five accounts and vaults in
    /// all; locked, used, and locked by itself as accounts are; deleted with
    /// A local vault whose file says an account's id on its server, beside
    /// that account (piece 8): each one's PIN is its own, in its own folder,
    /// sealed for its own id here, and wrapped for its own server ("local"
    /// for the vault): setting, using, and removing either leaves the
    /// other's, and neither's record opens as the other's.
    #[test]
    fn a_local_vaults_pin_and_an_accounts_with_its_file_id_never_touch_each_other() {
        use crate::app::PinStatus;
        use crate::pin::{For, Kept as KeptPin, Opened, Record};
        use base64::{engine::general_purpose::STANDARD, Engine};
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../tests/vectors/local-vault-v1.json")).unwrap();
        let saves = &v["saves"];
        let vault_id = saves["vaultId"].as_str().unwrap();
        let dir = new_dir();
        // The account's id on its server is the vault file's id.
        let made = work();
        let mut sync: serde_json::Value = serde_json::from_str(&made.sync).unwrap();
        sync["profile"]["id"] = vault_id.into();
        let account = new_id();
        let store = Store::new(dir.join("accounts").join(&account));
        store.save_settings(&settings(made, "the-install")).unwrap();
        store.save_sync(&sync.to_string()).unwrap();
        let local = "00112233445566778899aabbccddeeff";
        let folder = dir.join("local").join(local);
        fs::create_dir_all(&folder).unwrap();
        let file = STANDARD
            .decode(saves["save4"]["file"].as_str().unwrap())
            .unwrap();
        fs::write(folder.join("vault"), file).unwrap();
        let password = STANDARD
            .decode(saves["passwordBytes"].as_str().unwrap())
            .unwrap();
        let secrets = Arc::new(MemorySecretStore::default());
        let mut accounts = Accounts::open(&dir, secrets.clone());

        let app = accounts.app(&account).unwrap();
        app.unlock(made.password).unwrap();
        app.set_pin(made.password, "2580").unwrap();
        app.lock();
        let vault = accounts.local(local).unwrap();
        vault.unlock(&password).unwrap();
        vault.set_pin(&*secrets, &password, "2580").unwrap();
        vault.lock();
        let account_file = dir.join("accounts").join(&account).join("pin.json");
        let local_file = folder.join("pin.json");
        let kept = |path: &Path| KeptPin::parse(&fs::read_to_string(path).unwrap()).unwrap();
        assert_eq!(kept(&local_file).vault_id(), Some(vault_id));
        assert_eq!(kept(&account_file).vault_id(), None);

        // Neither's seal opens as the other's id here, and neither's record
        // opens for the other's server, though the ids on it are the same.
        let record = |path: &Path, id: &str| {
            secrets
                .open_from_device(id, &kept(path).sealed().unwrap())
                .map(|r| Record::from_json(&r).unwrap())
        };
        assert!(record(&local_file, &account).is_none());
        assert!(record(&account_file, local).is_none());
        let theirs = record(&account_file, &account).unwrap();
        let as_local = For {
            server: "local",
            user_id: vault_id,
            account: &account,
        };
        assert!(matches!(
            theirs.open("2580", &as_local),
            Ok(Opened::WrongPin)
        ));
        let ours = record(&local_file, local).unwrap();
        let as_account = For {
            server: made.server,
            user_id: vault_id,
            account: local,
        };
        assert!(matches!(
            ours.open("2580", &as_account),
            Ok(Opened::WrongPin)
        ));

        // Each opens its own; removing one leaves the other.
        accounts
            .local(local)
            .unwrap()
            .unlock_with_pin(&*secrets, "2580")
            .unwrap();
        accounts
            .app(&account)
            .unwrap()
            .unlock_with_pin("2580")
            .unwrap();
        accounts.local(local).unwrap().remove_pin().unwrap();
        assert!(!local_file.exists() && account_file.exists());
        assert_eq!(accounts.app(&account).unwrap().pin_status(), PinStatus::On);
        let vault = accounts.local(local).unwrap();
        vault.set_pin(&*secrets, &password, "2580").unwrap();
        accounts.app(&account).unwrap().remove_pin();
        assert!(local_file.exists() && !account_file.exists());
        assert_eq!(
            accounts.local(local).unwrap().pin_status(&*secrets),
            PinStatus::On
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// their master password and let go; never an account's app; and none
    /// beside the app (the iPhone's AutoFill extension, piece 11).
    #[test]
    fn local_vaults_are_held_beside_the_accounts_up_to_five_in_all() {
        let dir = new_dir();
        let w = keep(&dir, work());
        let mut accounts = open(&dir);
        let password = "Zr4#p\u{e9}Lq8-vWm2!xKt9s\u{f1}b".as_bytes();
        let id = accounts.make_local(password, "Here").unwrap();
        assert!(accounts.is_local(&id) && !accounts.is_local(&w));
        assert!(accounts.app(&id).is_none() && accounts.get(&id).is_none());
        assert_eq!(
            accounts.summaries().len(),
            1,
            "the account menu's, with piece 7"
        );
        assert!(accounts.local(&id).unwrap().is_unlocked());
        // Fifteen minutes, as a computer has it at first (a phone, five).
        accounts
            .local(&id)
            .unwrap()
            .set_preferences(Preferences {
                lock_after_minutes: Some(15),
                lock_on_sleep: true,
            })
            .unwrap();
        accounts.lock(&id);
        assert!(!accounts.local(&id).unwrap().is_unlocked());
        accounts.local(&id).unwrap().unlock(password).unwrap();
        // The app was used in it: its wait starts again. Locked by itself
        // when that's up, and by the computer going to sleep.
        accounts.used(&id);
        let (now, wall) = (Instant::now(), SystemTime::now());
        assert!(accounts.tick_at(&Readings::default(), now, wall).is_empty());
        let later = Duration::from_secs(16 * 60);
        assert_eq!(
            accounts.tick_at(&Readings::default(), now + later, wall + later),
            vec![id.clone()]
        );
        // Used, by its id, after it was opened: its own wait starts again,
        // so fifteen minutes from `now` is less than fifteen since then.
        accounts.local(&id).unwrap().unlock(password).unwrap();
        accounts.local(&id).unwrap().used_at(now, wall);
        accounts.used(&id);
        let fifteen = Duration::from_secs(15 * 60);
        assert!(accounts
            .tick_at(&Readings::default(), now + fifteen, wall + fifteen)
            .is_empty());
        // The app's own tick, with the screen locked.
        let locked = accounts.tick(&Readings {
            screen_locked: Some(true),
            ..Readings::default()
        });
        assert_eq!(locked, vec![(id.clone(), Reason::ScreenLocked)]);
        accounts.local(&id).unwrap().unlock(password).unwrap();
        assert!(accounts.sleeping());
        assert!(!accounts.local(&id).unwrap().is_unlocked());

        // Found again as the app opens, locked, beside the account.
        drop(accounts);
        let mut accounts = open(&dir);
        assert!(accounts.is_local(&id) && accounts.app(&w).is_some());
        assert!(!accounts.local(&id).unwrap().is_unlocked());
        // Up to five in all: the account, and four vaults.
        for _ in 0..3 {
            accounts.make_local(password, "More").unwrap();
        }
        assert_eq!(
            accounts.make_local(password, "Sixth"),
            Err(LocalError::TooMany)
        );
        assert_eq!(accounts.locals().len(), 4);
        // Deleted with its master password, and let go.
        assert!(matches!(
            accounts.delete_local(&id, b"not it at all"),
            Err(LocalError::WrongPassword { .. })
        ));
        accounts.delete_local(&id, password).unwrap();
        assert!(!accounts.is_local(&id));
        assert!(!dir.join("local").join(&id).exists());
        assert_eq!(
            accounts.delete_local(&id, password),
            Err(LocalError::Missing)
        );
        accounts.make_local(password, "Fifth").unwrap();

        let beside = Accounts::open_beside(&dir, Arc::new(MemorySecretStore::default()));
        assert!(beside.locals().is_empty());
        drop(accounts);
        let _ = fs::remove_dir_all(&dir);
    }

    /// The account menu with local vaults in it (DESIGN.md in the meta repo,
    /// "The screens (piece 7)"): each vault listed in local.json with its
    /// name and color, in its order, after the accounts; the one shown kept
    /// for the next start, and an account shown again once it's switched to
    /// or signed in to; a folder local.json doesn't list shown too, never
    /// deleted; a local.json that can't be read never written over; up to
    /// five accounts and vaults in all, a sixth account refused with words
    /// that count vaults; and a vault deleted without its master password
    /// only once its name and "delete" are typed.
    #[test]
    fn local_vaults_are_listed_named_shown_and_counted_with_the_accounts() {
        let dir = new_dir();
        let w = keep(&dir, work());
        let mut accounts = open(&dir);
        let password = "Zr4#p\u{e9}Lq8-vWm2!xKt9s\u{f1}b".as_bytes();
        assert_eq!(accounts.shown(), Some(w.as_str()));
        // Made: named, given the first color no account has, and shown.
        let home = accounts.make_local(password, "  Home  ").unwrap();
        assert_eq!(accounts.shown(), Some(home.as_str()));
        assert_eq!(accounts.active(), Some(w.as_str()), "accounts.json's");
        let listed = accounts.local_summaries();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].name.as_deref(), Some("Home"));
        assert_eq!(listed[0].tone, "emerald", "the work account is sapphire");
        assert!(listed[0].unlocked);
        // One without a name is "On this device", and its color its own.
        let unnamed = accounts.make_local(password, "").unwrap();
        assert_eq!(accounts.local_summaries()[1].name, None);
        assert_eq!(accounts.local_summaries()[1].tone, "amethyst");
        accounts
            .set_local_label(&unnamed, Some("Travel"), Some("ruby"))
            .unwrap();
        assert_eq!(
            accounts.set_local_label(&unnamed, Some(&"x".repeat(41)), None),
            Err(LocalError::Name)
        );
        assert_eq!(
            accounts.set_local_label(&unnamed, None, Some("plaid")),
            Err(LocalError::Name)
        );
        assert_eq!(accounts.local_name(&unnamed).as_deref(), Some("Travel"));
        // Switching: to the account, then a vault, kept for the next start.
        accounts.switch(&w).unwrap();
        assert_eq!(accounts.shown(), Some(w.as_str()));
        accounts.switch(&unnamed).unwrap();
        drop(accounts);
        let accounts = open(&dir);
        assert_eq!(accounts.shown(), Some(unnamed.as_str()));
        let order: Vec<String> = accounts
            .local_summaries()
            .into_iter()
            .map(|v| v.id)
            .collect();
        assert_eq!(order, [home.clone(), unnamed.clone()]);
        assert_eq!(accounts.local_summaries()[1].tone, "ruby");

        // A folder local.json doesn't list: shown after the listed ones, as
        // "On this device", in the first color free; never deleted.
        let found = "0123456789abcdef0123456789abcdef";
        let vectors: serde_json::Value =
            serde_json::from_str(include_str!("../tests/vectors/local-vault-v1.json")).unwrap();
        use base64::{engine::general_purpose::STANDARD, Engine};
        let file = STANDARD
            .decode(vectors["vault"]["file"].as_str().unwrap())
            .unwrap();
        fs::create_dir_all(dir.join("local").join(found)).unwrap();
        fs::write(dir.join("local").join(found).join("vault"), file).unwrap();
        drop(accounts);
        let mut accounts = open(&dir);
        let listed = accounts.local_summaries();
        assert_eq!(listed[2].id, found);
        assert_eq!(
            (listed[2].name.clone(), listed[2].tone.as_str()),
            (None, "amethyst")
        );
        assert!(dir.join("local").join(found).join("vault").exists());

        // A local.json that can't be read is left as it is: names aren't
        // changed, and it's never written over.
        let kept = fs::read(dir.join("local.json")).unwrap();
        fs::write(dir.join("local.json"), "not json").unwrap();
        assert_eq!(
            accounts.set_local_label(&home, Some("Changed"), None),
            Err(LocalError::ListNotRead)
        );
        assert_eq!(
            fs::read_to_string(dir.join("local.json")).unwrap(),
            "not json"
        );
        fs::write(dir.join("local.json"), &kept).unwrap();

        // Five in all: one account and three vaults are four; one more
        // vault, and a sixth of either is refused, with words that count both.
        let fifth = accounts.make_local(password, "Fifth").unwrap();
        assert_eq!(
            accounts.make_local(password, "Sixth"),
            Err(LocalError::TooMany)
        );
        assert_eq!(
            accounts.route(work().server, "someone@else.example.test"),
            Err(Error::TooManyAccountsAndVaults)
        );
        assert!(Error::TooManyAccountsAndVaults
            .to_string()
            .contains("accounts and vaults"));
        assert_eq!(accounts.route(work().server, work().email).unwrap(), w);

        // Deleting without the master password: only with its name, as the
        // menu shows it, and the word "delete".
        for (name, word) in [("Fifth", "remove"), ("Fift", "delete"), ("", "")] {
            assert_eq!(
                accounts.delete_local_forgotten(&fifth, name, word),
                Err(LocalError::DeleteNotConfirmed),
                "{name} {word}"
            );
        }
        assert!(dir.join("local").join(&fifth).join("vault").exists());
        assert_eq!(accounts.shown(), Some(fifth.as_str()), "made, it's shown");
        accounts
            .delete_local_forgotten(&fifth, " fifth ", "Delete")
            .unwrap();
        assert!(!dir.join("local").join(&fifth).exists());
        assert!(!accounts.is_local(&fifth));
        assert_eq!(
            accounts.shown(),
            Some(w.as_str()),
            "deleted, the account shows"
        );
        // One with no name: its name is "On this device".
        accounts
            .delete_local_forgotten(found, "On this device", "delete")
            .unwrap();
        assert!(!dir.join("local").join(found).exists());
        // The one shown, deleted: the account shows, and local.json says so.
        accounts.switch(&unnamed).unwrap();
        assert_eq!(accounts.shown(), Some(unnamed.as_str()));
        accounts.delete_local(&unnamed, password).unwrap();
        assert_eq!(accounts.shown(), Some(w.as_str()));
        let local: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(dir.join("local.json")).unwrap()).unwrap();
        assert!(local.get("shown").is_none(), "{local}");
        assert_eq!(local["vaults"].as_array().unwrap().len(), 1, "{local}");

        // A vault shown, then a sign-in that finishes: the account signed in
        // to shows, and local.json no longer says the vault is.
        accounts.switch(&home).unwrap();
        let adding_id = accounts.app("").unwrap().id().to_owned();
        let store = Store::new(dir.join("accounts").join(&adding_id));
        store
            .save_settings(&settings(personal(), "the-install"))
            .unwrap();
        store.save_sync(&personal().sync).unwrap();
        accounts.adding = Some(accounts.app_for(&adding_id));
        accounts
            .adding
            .as_mut()
            .unwrap()
            .unlock(personal().password)
            .unwrap();
        accounts.promote("").unwrap();
        assert_eq!(accounts.shown(), Some(adding_id.as_str()));
        let local: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(dir.join("local.json")).unwrap()).unwrap();
        assert!(local.get("shown").is_none(), "{local}");
        drop(accounts);
        let _ = fs::remove_dir_all(&dir);
    }

    /// iOS's AutoFill extension reads the app's folder beside it: the
    /// accounts the app lists with a vault, in its order and with their
    /// labels, all locked, and it changes nothing there. A sign-in the app
    /// hasn't finished, and an install from before, stay as they are for the
    /// app; a policy's sign-out and the wait don't run beside it.
    #[test]
    fn opened_beside_the_app_reads_and_changes_nothing() {
        let dir = new_dir();
        let w = keep(&dir, work());
        let p = keep(&dir, personal());
        let mut app = open(&dir);
        app.switch(&p).unwrap();
        app.set_label(&w, Some("Work"), None).unwrap();
        let order: Vec<String> = app.summaries().into_iter().map(|s| s.id).collect();
        drop(app);
        // A sign-in the app is part way through: settings, no vault yet.
        let signing_in = new_id();
        Store::new(dir.join("accounts").join(&signing_in))
            .save_settings(&settings(work(), "the-install"))
            .unwrap();
        // Files of an install from before several accounts.
        Store::new(&dir)
            .save_settings(&settings(personal(), "the-install"))
            .unwrap();
        let index = fs::read_to_string(dir.join("accounts.json")).unwrap();

        let mut beside = Accounts::open_beside(&dir, Arc::new(MemorySecretStore::default()));
        assert!(beside.is_beside());
        let ids: Vec<String> = beside.summaries().into_iter().map(|s| s.id).collect();
        assert_eq!(ids, order);
        assert_eq!(beside.active(), Some(p.as_str()));
        assert_eq!(beside.label(&w), "Work");
        assert_eq!(beside.label(&p), personal().email);
        assert!(beside.summaries().iter().all(|s| !s.unlocked));

        // Unlocking and finding logins, then locking, as the extension does.
        beside.app(&w).unwrap().unlock(work().password).unwrap();
        let found = beside.fillable(&crate::matching::Target::Website("shared.example.test"));
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].0, w);
        let _ = beside.tick(&Readings::default());
        // It never syncs, which would write the app's kept vault: a passkey
        // it saves reaches the app through the app's own next sync.
        assert!(matches!(
            beside.app(&w).unwrap().sync(),
            Err(Error::Refused(_))
        ));
        beside.lock(&w);
        beside.switch(&w).unwrap();
        drop(beside);

        // Nothing of the app's changed: its index, its kept vaults, the
        // sign-in part way, and the install from before.
        let kept = Store::new(dir.join("accounts").join(&w));
        assert_eq!(kept.sync().as_deref(), Some(work().sync.as_str()));
        assert_eq!(
            fs::read_to_string(dir.join("accounts.json")).unwrap(),
            index
        );
        assert!(dir
            .join("accounts")
            .join(&signing_in)
            .join("settings.json")
            .is_file());
        assert!(dir.join("settings.json").is_file());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn two_accounts_unlock_lock_and_see_only_their_own() {
        let dir = new_dir();
        let w = keep(&dir, work());
        let p = keep(&dir, personal());
        let mut accounts = open(&dir);
        let ids: Vec<String> = accounts.summaries().into_iter().map(|s| s.id).collect();
        assert_eq!(ids.len(), 2);
        assert!(ids.contains(&w) && ids.contains(&p));
        // All locked at start.
        assert!(accounts.summaries().iter().all(|s| !s.unlocked));

        // Each opens with its own master password only.
        assert_eq!(
            accounts.app(&w).unwrap().unlock(personal().password),
            Err(Error::WrongPassword)
        );
        accounts.app(&w).unwrap().unlock(work().password).unwrap();
        assert!(matches!(accounts.state(&w), State::Unlocked { .. }));
        assert!(matches!(accounts.state(&p), State::Locked { .. }));
        assert_eq!(names(&mut accounts, &w), vec![work().login]);
        assert!(names(&mut accounts, &p).is_empty());

        accounts
            .app(&p)
            .unwrap()
            .unlock(personal().password)
            .unwrap();
        assert_eq!(names(&mut accounts, &p), vec![personal().login]);
        assert_eq!(names(&mut accounts, &w), vec![work().login]);
        // Each its own keys.
        let key = |accounts: &mut Accounts, id: &str| {
            accounts
                .app(id)
                .unwrap()
                .vault()
                .unwrap()
                .user_key()
                .to_bytes()
                .to_vec()
        };
        assert_ne!(key(&mut accounts, &w), key(&mut accounts, &p));
        // One account's user key doesn't open the other's vault.
        let work_key = SymmetricKey::from_bytes(&key(&mut accounts, &w)).unwrap();
        accounts.lock(&p);
        assert!(accounts.app(&p).unwrap().unlock_with_key(work_key).is_err());
        assert!(matches!(accounts.state(&p), State::Locked { .. }));

        // Locking one leaves the other open.
        accounts
            .app(&p)
            .unwrap()
            .unlock(personal().password)
            .unwrap();
        accounts.lock(&w);
        assert!(matches!(accounts.state(&w), State::Locked { .. }));
        assert!(matches!(accounts.state(&p), State::Unlocked { .. }));
        assert!(names(&mut accounts, &w).is_empty());
        assert_eq!(names(&mut accounts, &p), vec![personal().login]);
        let unlocked: Vec<&str> = accounts.unlocked().map(|(id, _)| id).collect();
        assert_eq!(unlocked, vec![p.as_str()]);

        // An id that isn't here reaches nothing.
        assert!(accounts.app("0123456789abcdef0123456789abcdef").is_none());
        assert!(accounts.get("not an id").is_none());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn each_keeps_its_own_choices_and_locks_on_its_own_time() {
        let dir = new_dir();
        let w = keep(&dir, work());
        let p = keep(&dir, personal());
        let mut accounts = open(&dir);
        // Work locks after a minute, Personal after 15, and neither on sleep.
        let one = Preferences {
            lock_after_minutes: Some(1),
            lock_on_sleep: false,
        };
        let fifteen = Preferences {
            lock_after_minutes: Some(15),
            lock_on_sleep: true,
        };
        accounts.app(&w).unwrap().set_preferences(one).unwrap();
        accounts.app(&p).unwrap().set_preferences(fifteen).unwrap();
        // Kept in each account's own folder.
        assert_eq!(Store::new(dir.join("accounts").join(&w)).preferences(), one);
        assert_eq!(
            Store::new(dir.join("accounts").join(&p)).preferences(),
            fifteen
        );
        assert!(!dir.join("preferences.json").exists());

        accounts.app(&w).unwrap().unlock(work().password).unwrap();
        accounts
            .app(&p)
            .unwrap()
            .unlock(personal().password)
            .unwrap();
        let start = Instant::now();
        let wall = SystemTime::now();
        let idle = |secs: u64| Readings {
            idle: Some(Duration::from_secs(secs)),
            ..Readings::default()
        };
        // Two minutes idle: Work's minute is up, Personal's 15 aren't.
        let locked = accounts.tick_at(
            &idle(120),
            start + Duration::from_secs(120),
            wall + Duration::from_secs(120),
        );
        assert_eq!(locked, vec![w.clone()]);
        assert!(matches!(accounts.state(&w), State::Locked { .. }));
        assert!(matches!(accounts.state(&p), State::Unlocked { .. }));
        // The computer sleeping locks Personal, whose choice that is.
        assert!(accounts.sleeping());
        assert!(matches!(accounts.state(&p), State::Locked { .. }));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn signing_out_of_one_leaves_the_others() {
        let dir = new_dir();
        let w = keep(&dir, work());
        let p = keep(&dir, personal());
        let mut accounts = open(&dir);
        accounts.switch(&w).unwrap();
        accounts
            .app(&p)
            .unwrap()
            .unlock(personal().password)
            .unwrap();
        accounts.app(&w).unwrap().unlock(work().password).unwrap();
        accounts.sign_out(&w);
        // Gone from this device: its folder, and from the list.
        assert!(!dir.join("accounts").join(&w).exists());
        let left: Vec<String> = accounts.summaries().into_iter().map(|s| s.id).collect();
        assert_eq!(left, vec![p.clone()]);
        assert!(accounts.app(&w).is_none());
        // The other is as it was, and the screens show it.
        assert!(matches!(accounts.state(&p), State::Unlocked { .. }));
        assert_eq!(accounts.active(), Some(p.as_str()));
        assert_eq!(names(&mut accounts, &p), vec![personal().login]);
        // The sign-in screen offers the one signed out of.
        assert_eq!(
            accounts.last(),
            Some(&Last {
                server: work().server.into(),
                email: work().email.into()
            })
        );
        // And the next start finds only the one.
        drop(accounts);
        let mut again = open(&dir);
        assert_eq!(again.summaries().len(), 1);
        assert_eq!(again.active(), Some(p.as_str()));
        again.sign_out(&p);
        assert!(again.summaries().is_empty());
        assert_eq!(again.active(), None);
        assert!(matches!(
            again.state(""),
            State::SignedOut { email: Some(e), .. } if e == personal().email
        ));
        let _ = fs::remove_dir_all(dir);
    }

    /// Local vaults are kept in `local/`, beside `accounts/` (DESIGN.md in
    /// the meta repo, "Where it lives"). Opening, which deletes folders in
    /// `accounts/` with no kept sync and carries an install from before
    /// over, signing out of each account, which takes its folder off this
    /// device, and opening again leave every file in `local/` as it was.
    /// There's no "delete all data" to try.
    #[test]
    fn opening_and_signing_out_of_accounts_leave_local_vaults_alone() {
        fn files_in(dir: &Path, all: &mut Vec<(PathBuf, Option<Vec<u8>>)>) {
            for entry in fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    all.push((path.clone(), None));
                    files_in(&path, all);
                } else {
                    all.push((path.clone(), Some(fs::read(&path).unwrap())));
                }
            }
        }
        let local_files = |dir: &Path| {
            let mut all = Vec::new();
            files_in(&dir.join("local"), &mut all);
            all.sort();
            all
        };
        let dir = new_dir();
        // A local vault saved twice, and one being made.
        let body =
            |text: &str| crate::local::Body::new(zeroize::Zeroizing::new(text.to_owned())).unwrap();
        let password =
            crate::local::NewMasterPassword::for_setting(b"tq7-Vbx!92kLmz#Rw4pe").unwrap();
        let keys = crate::local::Unlocked::create(&password).unwrap();
        let local = crate::local::Local::in_app_folder(&dir);
        let mut kept = local
            .make(&keys, &body(r#"{"ciphers":[],"files":[]}"#))
            .unwrap();
        kept.save(&body(r#"{"ciphers":[{"id":"a"}],"files":[]}"#))
            .unwrap();
        fs::create_dir(dir.join("local").join(new_id())).unwrap();
        let before = local_files(&dir);
        assert_eq!(before.len(), 5);
        // Two accounts, a sign-in given up, and an install from before
        // signed out of.
        let w = keep(&dir, work());
        let p = keep(&dir, personal());
        let given_up = new_id();
        Store::new(dir.join("accounts").join(&given_up))
            .save_preferences(&Preferences::default())
            .unwrap();
        Store::new(&dir)
            .save_settings(&settings(personal(), "the-install"))
            .unwrap();
        let mut accounts = open(&dir);
        assert!(!dir.join("accounts").join(&given_up).exists());
        assert!(!dir.join("settings.json").exists());
        assert_eq!(local_files(&dir), before);
        accounts.sign_out(&w);
        assert!(!dir.join("accounts").join(&w).exists());
        assert_eq!(local_files(&dir), before);
        drop(accounts);
        let mut accounts = open(&dir);
        accounts.sign_out(&p);
        assert!(accounts.summaries().is_empty());
        drop(accounts);
        drop(open(&dir));
        assert_eq!(local_files(&dir), before);
        let _ = fs::remove_dir_all(dir);
    }

    /// A phone's reminders while PassBundle is closed, for every account on
    /// it (docs/phones.md): each unlocked one's worked out again, a locked
    /// one's kept as it was, added up by day; what the phone said counts as
    /// shown in its own account only; signing out takes an account's days
    /// off; and a computer, which never asks, keeps no schedule.
    #[test]
    fn a_phones_reminders_are_every_accounts_added_up_by_day() {
        use crate::expiration::{Counts, Date};
        let day = |text: &str| Date::parse_iso(text).unwrap();
        let c = |soon, expired| Counts { soon, expired };
        let dir = new_dir();
        let certs = keep(&dir, expiring(0));
        let domains = keep(&dir, expiring(1));
        let mut accounts = open(&dir);
        accounts
            .app(&certs)
            .unwrap()
            .unlock(expiring(0).password)
            .unwrap();
        accounts
            .app(&domains)
            .unwrap()
            .unlock(expiring(1).password)
            .unwrap();

        // The 5th: the app said the 30-day steps due today in each account.
        let today = day("2026-11-05");
        for (id, due) in [(&certs, 1), (&domains, 2)] {
            let found = accounts.app(id).unwrap().reminders_on(&[], today).unwrap();
            assert_eq!(found.due, c(due, 0));
        }
        // A computer stops there: no schedule kept.
        assert!(!dir
            .join("accounts")
            .join(&certs)
            .join("schedule.json")
            .exists());
        let plan = accounts.reminder_plan_on(today);
        assert_eq!(
            plan,
            vec![
                // The license's week and day before, and once it's expired.
                (day("2026-11-13"), c(1, 0)),
                (day("2026-11-19"), c(1, 0)),
                (day("2026-11-21"), c(0, 1)),
                // The certificate's and the domain's week, day, and expiry.
                (day("2026-11-24"), c(2, 0)),
                (day("2026-11-30"), c(2, 0)),
                (day("2026-12-02"), c(0, 2)),
            ]
        );
        // What each account keeps: ids, dates, and steps, never a name.
        let kept =
            fs::read_to_string(dir.join("accounts").join(&domains).join("schedule.json")).unwrap();
        assert!(kept.contains("2026-11-20") && kept.contains("\"7\""));
        assert!(!kept.contains("License") && !kept.contains("Domain"));

        // The certificate's account locks: its days stay as they were.
        accounts.lock(&certs);
        assert_eq!(accounts.reminder_plan_on(today), plan);

        // The 13th: the phone said the license's week at 9:00, and the app
        // opening after doesn't say it again; its days up to today go.
        let on = day("2026-11-13");
        let found = accounts
            .app(&domains)
            .unwrap()
            .reminders_on(&[on], on)
            .unwrap();
        assert_eq!((found.due.total(), found.standing.soon), (0, 2));
        let left = accounts.app(&domains).unwrap().reminder_schedule();
        assert!(left.keys().all(|d| d.as_str() > "2026-11-13"));
        assert_eq!(
            accounts.reminder_plan_on(on)[0],
            (day("2026-11-19"), c(1, 0))
        );
        // The certificate's account wasn't told: what it had waiting stays,
        // for when it's unlocked again.
        assert_eq!(accounts.app(&certs).unwrap().reminder_schedule().len(), 3);

        // Signing out of the domains: only the certificate's days are left.
        accounts.sign_out(&domains);
        assert_eq!(
            accounts.reminder_plan_on(on),
            vec![
                (day("2026-11-24"), c(1, 0)),
                (day("2026-11-30"), c(1, 0)),
                (day("2026-12-02"), c(0, 1)),
            ]
        );
        accounts.sign_out(&certs);
        assert!(accounts.reminder_plan_on(on).is_empty());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn a_policy_that_signs_out_takes_only_its_own_account_off() {
        let dir = new_dir();
        let w = keep(&dir, work());
        let p = keep(&dir, personal());
        // Work's organization signs out after a minute.
        let mut sync: serde_json::Value = serde_json::from_str(&work().sync).unwrap();
        sync["profile"]["organizations"] = serde_json::json!([{
            "id": "11111111-2222-4333-8444-555555555555", "name": "Work", "key": null,
            "status": 2, "type": 2, "enabled": true, "usePolicies": true,
        }]);
        sync["policies"] = serde_json::json!([{
            "id": "p", "organizationId": "11111111-2222-4333-8444-555555555555", "type": 9,
            "enabled": true, "data": { "minutes": 1, "action": "logOut", "type": "custom" },
        }]);
        Store::new(dir.join("accounts").join(&w))
            .save_sync(&sync.to_string())
            .unwrap();
        let mut accounts = open(&dir);
        accounts.app(&w).unwrap().unlock(work().password).unwrap();
        accounts
            .app(&p)
            .unwrap()
            .unlock(personal().password)
            .unwrap();
        assert!(accounts.app(&w).unwrap().lock_policy().sign_out);
        let later = Duration::from_secs(120);
        let idle = Readings {
            idle: Some(later),
            ..Readings::default()
        };
        let locked = accounts.tick_at(&idle, Instant::now() + later, SystemTime::now() + later);
        assert_eq!(locked, vec![w.clone()]);
        let left: Vec<String> = accounts.summaries().into_iter().map(|s| s.id).collect();
        assert_eq!(left, vec![p.clone()]);
        assert!(!dir.join("accounts").join(&w).exists());
        assert!(matches!(accounts.state(&p), State::Unlocked { .. }));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn carries_over_an_install_from_before_several_accounts() {
        let dir = new_dir();
        // As an earlier build kept its one account: in the app's folder.
        let legacy = Store::new(&dir);
        legacy
            .save_settings(&settings(work(), "kept-device"))
            .unwrap();
        legacy.save_sync(&work().sync).unwrap();
        let chosen = Preferences {
            lock_after_minutes: Some(5),
            lock_on_sleep: false,
        };
        legacy.save_preferences(&chosen).unwrap();
        legacy
            .save_approvals(&crate::store::Approvals { confirm: false })
            .unwrap();
        // The device's own choices.
        legacy
            .save_screenshots(&Screenshots { allow: true })
            .unwrap();
        legacy
            .save_appearance(&Appearance { show_icons: false })
            .unwrap();

        let mut accounts = open(&dir);
        let summaries = accounts.summaries();
        assert_eq!(summaries.len(), 1);
        let id = summaries[0].id.clone();
        assert!(is_id(&id));
        assert_eq!(summaries[0].email, work().email);
        assert_eq!(accounts.active(), Some(id.as_str()));
        // Its files moved into its own folder; the device's stayed.
        let own = dir.join("accounts").join(&id);
        for name in [
            "settings.json",
            "sync.json",
            "preferences.json",
            "approvals.json",
        ] {
            assert!(own.join(name).is_file(), "{name} moved");
            assert!(!dir.join(name).exists(), "{name} isn't left behind");
        }
        assert!(dir.join("screenshots.json").is_file());
        assert!(dir.join("appearance.json").is_file());
        assert_eq!(accounts.screenshots(), Screenshots { allow: true });
        assert_eq!(accounts.appearance(), Appearance { show_icons: false });
        // The same account: its choices, device identifier, and vault.
        let app = accounts.app(&id).unwrap();
        assert_eq!(app.preferences(), chosen);
        assert!(!app.confirm_approvals());
        app.unlock(work().password).unwrap();
        assert_eq!(names(&mut accounts, &id), vec![work().login]);
        assert_eq!(
            Store::new(&own).settings().unwrap().device_identifier,
            "kept-device"
        );
        // Done once: the next start opens the same account.
        drop(accounts);
        let again = open(&dir);
        assert_eq!(
            again
                .summaries()
                .into_iter()
                .map(|s| s.id)
                .collect::<Vec<_>>(),
            vec![id.clone()]
        );
        assert_eq!(again.install, "kept-device");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn carries_over_a_signed_out_install_as_the_sign_in_screens_server_and_email() {
        let dir = new_dir();
        let legacy = Store::new(&dir);
        legacy
            .save_settings(&settings(work(), "kept-device"))
            .unwrap();
        legacy.save_preferences(&Preferences::default()).unwrap();
        let accounts = open(&dir);
        assert!(accounts.summaries().is_empty());
        assert_eq!(accounts.active(), None);
        assert_eq!(accounts.install, "kept-device");
        assert!(matches!(
            accounts.state(""),
            State::SignedOut { server: Some(s), email: Some(e) } if s == work().server && e == work().email
        ));
        assert!(!dir.join("settings.json").exists());
        assert!(!dir.join("preferences.json").exists());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn keeps_a_sign_in_that_finished_as_the_app_stopped_and_drops_what_was_given_up() {
        let dir = new_dir();
        let w = keep(&dir, work());
        // A sign-in given up: a folder with choices but no vault.
        let given_up = new_id();
        Store::new(dir.join("accounts").join(&given_up))
            .save_preferences(&Preferences::default())
            .unwrap();
        // And one whose vault never came down, though its session was kept.
        let unsynced = new_id();
        Store::new(dir.join("accounts").join(&unsynced))
            .save_settings(&settings(personal(), "the-install"))
            .unwrap();
        let secrets = Arc::new(MemorySecretStore::default());
        secrets.keep(personal().server, personal().email, "a refresh token");
        secrets.keep(work().server, work().email, "work's refresh token");
        // Something that isn't one of ours stays.
        fs::write(dir.join("accounts").join("theirs.txt"), "x").unwrap();
        let accounts = Accounts::open(&dir, secrets.clone());
        assert!(!dir.join("accounts").join(&unsynced).exists());
        assert!(secrets.get(personal().server, personal().email).is_none());
        assert!(secrets.get(work().server, work().email).is_some());
        // Not in accounts.json (there's none), but signed in: kept.
        assert_eq!(
            accounts
                .summaries()
                .into_iter()
                .map(|s| s.id)
                .collect::<Vec<_>>(),
            vec![w.clone()]
        );
        assert!(!dir.join("accounts").join(&given_up).exists());
        assert!(dir.join("accounts").join("theirs.txt").exists());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn switching_shows_another_without_changing_either() {
        let dir = new_dir();
        let w = keep(&dir, work());
        let p = keep(&dir, personal());
        let mut accounts = open(&dir);
        accounts.app(&w).unwrap().unlock(work().password).unwrap();
        accounts.switch(&p).unwrap();
        assert_eq!(accounts.active(), Some(p.as_str()));
        assert!(matches!(accounts.state(&w), State::Unlocked { .. }));
        assert!(matches!(accounts.state(&p), State::Locked { .. }));
        assert_eq!(
            accounts.switch("0123456789abcdef0123456789abcdef"),
            Err(Error::SignedOut)
        );
        assert_eq!(accounts.active(), Some(p.as_str()));
        drop(accounts);
        // Kept for the next start.
        assert_eq!(open(&dir).active(), Some(p.as_str()));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn a_new_sign_in_is_refused_at_the_most_and_routed_to_one_already_here() {
        let dir = new_dir();
        let w = keep(&dir, work());
        let accounts = open(&dir);
        // The same server and email (as typed, any case, with a slash): that account.
        assert_eq!(
            accounts
                .route(
                    &format!("  {}/ ", work().server),
                    &work().email.to_uppercase()
                )
                .unwrap(),
            w
        );
        assert_eq!(
            accounts
                .route(work().server, "someone@else.example.test")
                .unwrap(),
            ""
        );
        drop(accounts);
        for _ in 1..MOST {
            keep(&dir, personal());
        }
        let accounts = open(&dir);
        assert_eq!(accounts.summaries().len(), MOST);
        assert_eq!(
            accounts.route(work().server, "someone@else.example.test"),
            Err(Error::TooManyAccounts)
        );
        // One that's here can still sign in again.
        assert_eq!(accounts.route(work().server, work().email).unwrap(), w);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn a_new_account_the_server_says_is_one_already_here_is_dropped() {
        let dir = new_dir();
        let w = keep(&dir, work());
        let mut accounts = open(&dir);
        // As if signing in to the same account under another email had
        // brought down its vault: it doesn't join, and leaves nothing.
        let adding = accounts.app("").unwrap();
        let adding_id = adding.id().to_owned();
        let store = Store::new(dir.join("accounts").join(&adding_id));
        let mut other = settings(work(), "the-install");
        other.email = "renamed@work.example.test".into();
        store.save_settings(&other).unwrap();
        store.save_sync(&work().sync).unwrap();
        accounts.adding = Some(accounts.app_for(&adding_id));
        accounts
            .adding
            .as_mut()
            .unwrap()
            .unlock(work().password)
            .unwrap();
        assert_eq!(accounts.promote(""), Err(Error::AlreadyHere));
        assert_eq!(
            accounts
                .summaries()
                .into_iter()
                .map(|s| s.id)
                .collect::<Vec<_>>(),
            vec![w]
        );
        assert!(!dir.join("accounts").join(&adding_id).exists());
        assert!(accounts.adding.is_none());
        let _ = work().user_id.len();
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn giving_up_on_adding_an_account_leaves_nothing() {
        let dir = new_dir();
        let w = keep(&dir, work());
        let mut accounts = open(&dir);
        accounts.switch(&w).unwrap();
        // The sign-in screen's own choices go in the new account's folder.
        let adding = accounts.app("").unwrap();
        let adding_id = adding.id().to_owned();
        adding.set_preferences(Preferences::default()).unwrap();
        assert!(dir.join("accounts").join(&adding_id).exists());
        accounts.cancel_sign_in();
        assert!(!dir.join("accounts").join(&adding_id).exists());
        assert_eq!(accounts.active(), Some(w.as_str()));
        assert_eq!(accounts.summaries().len(), 1);
        // Asked again, it's a new one.
        assert_ne!(accounts.app("").unwrap().id(), adding_id);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn names_and_colors_are_each_accounts_own_and_kept() {
        let dir = new_dir();
        let w = keep(&dir, work());
        let p = keep(&dir, personal());
        let mut accounts = open(&dir);
        // A color each, a different one; no name until one is given.
        let tones: Vec<String> = accounts.summaries().into_iter().map(|s| s.tone).collect();
        assert_eq!(tones, vec!["sapphire", "emerald"]);
        assert_eq!(accounts.label(&w), work().email);
        accounts
            .set_label(&w, Some("  Work "), Some("ruby"))
            .unwrap();
        // Found by id: the folders' order is their ids' (no accounts.json).
        let of = |accounts: &Accounts, id: &str| {
            let s = accounts
                .summaries()
                .into_iter()
                .find(|s| s.id == id)
                .unwrap();
            (s.name, s.tone)
        };
        assert_eq!(
            of(&accounts, &w),
            (Some("Work".to_owned()), "ruby".to_owned())
        );
        assert_eq!(accounts.label(&w), "Work");
        assert_eq!(accounts.label(&p), personal().email);
        // Only a name a person would type, and only the colors there are.
        let long = "x".repeat(NAME_LONGEST + 1);
        assert!(matches!(
            accounts.set_label(&w, Some(&long), None),
            Err(Error::Refused(_))
        ));
        assert!(matches!(
            accounts.set_label(&w, Some("Wo\nrk"), None),
            Err(Error::Refused(_))
        ));
        assert!(matches!(
            accounts.set_label(&w, None, Some("plaid")),
            Err(Error::Refused(_))
        ));
        assert_eq!(
            accounts.set_label("0123456789abcdef0123456789abcdef", Some("Mine"), None),
            Err(Error::SignedOut)
        );
        assert_eq!(accounts.label(&w), "Work");
        accounts.set_label(&p, Some("Personal"), None).unwrap();
        let personal_tone = of(&accounts, &p).1;
        assert_ne!(personal_tone, "ruby");
        // Kept on this device, for the next start.
        drop(accounts);
        let mut again = open(&dir);
        assert_eq!(of(&again, &w), (Some("Work".to_owned()), "ruby".to_owned()));
        assert_eq!(
            of(&again, &p),
            (Some("Personal".to_owned()), personal_tone.clone())
        );
        // An empty name goes back to the email.
        again.set_label(&p, Some(" "), None).unwrap();
        assert_eq!(again.label(&p), personal().email);
        // Signing out forgets its name; a new account gets a free color.
        again.sign_out(&w);
        let first_free = TONES.iter().find(|t| **t != personal_tone).unwrap();
        assert_eq!(again.free_tone(), *first_free);
        let _ = fs::remove_dir_all(dir);
    }

    /// "All accounts" with local vaults in it (DESIGN.md in the meta repo,
    /// "The screens (piece 7)", "The second half"): an unlocked local
    /// vault's items are searched with the accounts', each with its vault's
    /// id, by name, the one shown first for the same name; a locked one's
    /// aren't; and autofill's and passkeys' calls across accounts still
    /// leave local vaults out (pieces 9 and 11).
    #[test]
    fn all_accounts_lists_an_unlocked_local_vaults_items_and_autofill_still_leaves_them_out() {
        use crate::matching::Target;
        use crate::vault::ItemDraft;
        let dir = new_dir();
        let w = keep(&dir, work());
        let mut accounts = open(&dir);
        accounts.app(&w).unwrap().unlock(work().password).unwrap();
        let password = "Zr4#p\u{e9}Lq8-vWm2!xKt9s\u{f1}b".as_bytes();
        let login = |name: &str| ItemDraft {
            name: name.to_owned(),
            username: Some("ana@example.test".to_owned()),
            uris: vec!["https://shared.example.test/sign-in".to_owned()],
            ..ItemDraft::default()
        };
        let home = accounts.make_local(password, "Home").unwrap();
        accounts
            .local(&home)
            .unwrap()
            .save(None, &login("Payroll"))
            .unwrap();
        accounts
            .local(&home)
            .unwrap()
            .save(None, &login("Alarm"))
            .unwrap();
        let travel = accounts.make_local(password, "Travel").unwrap();
        accounts
            .local(&travel)
            .unwrap()
            .save(None, &login("Zoo"))
            .unwrap();
        let found = |accounts: &Accounts, query: &str| -> Vec<(String, String)> {
            accounts
                .search_all(query)
                .into_iter()
                .map(|(id, _, i)| (id.to_owned(), i.name.clone()))
                .collect()
        };
        // Travel is shown (made last): by name, and for "Payroll", which the
        // account and Home both have, the account before the local vault.
        assert_eq!(accounts.shown(), Some(travel.as_str()));
        assert_eq!(
            found(&accounts, ""),
            vec![
                (home.clone(), "Alarm".to_owned()),
                (w.clone(), "Payroll".to_owned()),
                (home.clone(), "Payroll".to_owned()),
                (travel.clone(), "Zoo".to_owned()),
            ]
        );
        // Home shown: its "Payroll" first.
        accounts.switch(&home).unwrap();
        assert_eq!(
            found(&accounts, "pay"),
            vec![
                (home.clone(), "Payroll".to_owned()),
                (w.clone(), "Payroll".to_owned()),
            ]
        );
        // A locked local vault's items aren't there.
        accounts.lock(&home);
        assert_eq!(
            found(&accounts, ""),
            vec![
                (w.clone(), "Payroll".to_owned()),
                (travel.clone(), "Zoo".to_owned()),
            ]
        );
        // Autofill and passkeys leave the local vaults out, open or not.
        accounts.local(&home).unwrap().unlock(password).unwrap();
        let site = Target::Website("shared.example.test");
        let filled: Vec<&str> = accounts
            .fillable(&site)
            .into_iter()
            .map(|(id, _)| id)
            .collect();
        assert_eq!(filled, vec![w.as_str()]);
        let handle = [1u8; 16];
        let new_passkey = crate::matching::PasskeySite {
            rp_id: "shared.example.test",
            user_handle: &handle,
            app: None,
        };
        let offered: Vec<&str> = accounts
            .passkey_logins(&new_passkey)
            .into_iter()
            .map(|(id, _, _)| id)
            .collect();
        assert_eq!(offered, vec![w.as_str()]);
        assert_eq!(
            accounts.may_add(crate::vault::ItemKind::Card),
            vec![w.as_str()]
        );
        drop(accounts);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn every_unlocked_accounts_logins_fill_and_search_together_each_with_its_account() {
        use crate::matching::Target;
        let dir = new_dir();
        let w = keep(&dir, work());
        let p = keep(&dir, personal());
        let mut accounts = open(&dir);
        accounts.switch(&p).unwrap();
        accounts.app(&w).unwrap().unlock(work().password).unwrap();
        accounts
            .app(&p)
            .unwrap()
            .unlock(personal().password)
            .unwrap();
        let site = Target::Website("shared.example.test");
        // Both accounts' logins for the site, the shown one's first.
        let filled: Vec<(String, String)> = accounts
            .fillable(&site)
            .into_iter()
            .map(|(id, i)| (id.to_owned(), i.name.clone()))
            .collect();
        assert_eq!(
            filled,
            vec![
                (p.clone(), personal().login.to_owned()),
                (w.clone(), work().login.to_owned())
            ]
        );
        // Searching every account: by name, each with its account.
        let found: Vec<(String, String)> = accounts
            .search_all("")
            .into_iter()
            .map(|(id, _, i)| (id.to_owned(), i.name.clone()))
            .collect();
        assert_eq!(
            found,
            vec![
                (p.clone(), "Bank".to_owned()),
                (w.clone(), "Payroll".to_owned())
            ]
        );
        let paid: Vec<&str> = accounts
            .search_all("pay")
            .into_iter()
            .map(|(id, _, _)| id)
            .collect();
        assert_eq!(paid, vec![w.as_str()]);
        // Where a new passkey for the site can go: each account's login for
        // it, as autofill orders them, neither with one to replace.
        let handle = [1u8; 16];
        let new_passkey = crate::matching::PasskeySite {
            rp_id: "shared.example.test",
            user_handle: &handle,
            app: None,
        };
        let offered: Vec<(String, String, bool)> = accounts
            .passkey_logins(&new_passkey)
            .into_iter()
            .map(|(id, i, replaces)| (id.to_owned(), i.name.clone(), replaces))
            .collect();
        assert_eq!(
            offered,
            vec![
                (p.clone(), personal().login.to_owned(), false),
                (w.clone(), work().login.to_owned(), false)
            ]
        );
        assert!(!accounts.has_passkey_among("shared.example.test", &[handle.to_vec()]));
        // A locked account offers nothing.
        accounts.lock(&w);
        let filled: Vec<&str> = accounts
            .fillable(&site)
            .into_iter()
            .map(|(id, _)| id)
            .collect();
        assert_eq!(filled, vec![p.as_str()]);
        assert!(accounts.search_all("pay").is_empty());
        let offered: Vec<&str> = accounts
            .passkey_logins(&new_passkey)
            .into_iter()
            .map(|(id, _, _)| id)
            .collect();
        assert_eq!(offered, vec![p.as_str()]);
        accounts.lock(&p);
        assert!(accounts.fillable(&site).is_empty());
        assert!(accounts.passkeys_for("shared.example.test").is_empty());
        assert!(accounts.passkey_logins(&new_passkey).is_empty());
        let _ = fs::remove_dir_all(dir);
    }

    /// Autofill offers cards and identities whatever the app or the site:
    /// every unlocked account's in use, by name, the shown account's first,
    /// each with its account; none of a locked account's.
    #[test]
    fn every_unlocked_accounts_cards_and_identities_fill_anywhere() {
        use crate::vault::ItemKind;
        let dir = new_dir();
        let a = keep(&dir, shopper(0));
        let b = keep(&dir, shopper(1));
        let mut accounts = open(&dir);
        accounts.switch(&b).unwrap();
        for id in [&a, &b] {
            accounts
                .app(id)
                .unwrap()
                .unlock("shopping password 1")
                .unwrap();
        }
        let names = |accounts: &Accounts, kind| -> Vec<(String, String)> {
            accounts
                .fillable_anywhere(kind)
                .into_iter()
                .map(|(id, _, i)| (id.to_owned(), i.name.clone()))
                .collect()
        };
        assert_eq!(
            names(&accounts, ItemKind::Card),
            vec![
                (b.clone(), "Debit 2".to_owned()),
                (b.clone(), "Visa 2".to_owned()),
                (a.clone(), "Debit 1".to_owned()),
                (a.clone(), "Visa 1".to_owned()),
            ]
        );
        assert_eq!(
            names(&accounts, ItemKind::Identity),
            vec![
                (b.clone(), "Home 2".to_owned()),
                (a.clone(), "Home 1".to_owned())
            ]
        );
        // Never a login, which matches by its websites instead.
        assert!(names(&accounts, ItemKind::Login).is_empty());
        // Each with its own vault, for what the person may see of it.
        let (_, vault, visa) = accounts.fillable_anywhere(ItemKind::Card)[1];
        assert!(vault.grid(visa).see_passwords);
        assert_eq!(crate::matching::fill_subtitle(visa, true), "Visa, *1111");
        // A locked account offers none.
        accounts.lock(&b);
        assert_eq!(
            names(&accounts, ItemKind::Card),
            vec![
                (a.clone(), "Debit 1".to_owned()),
                (a.clone(), "Visa 1".to_owned())
            ]
        );
        accounts.lock(&a);
        assert!(names(&accounts, ItemKind::Card).is_empty());
        assert!(names(&accounts, ItemKind::Identity).is_empty());
        let _ = fs::remove_dir_all(dir);
    }

    /// Android's autofill doesn't save again a card that an unlocked account
    /// has, by its number however it's typed, the shown account's first;
    /// a locked account's doesn't count. What tells them apart before
    /// Android asks is their last 4 digits, never a whole number.
    #[test]
    fn a_card_already_saved_is_found_in_any_unlocked_account() {
        use crate::vault::ItemKind;
        let dir = new_dir();
        let a = keep(&dir, shopper(0));
        let b = keep(&dir, shopper(1));
        let mut accounts = open(&dir);
        accounts.switch(&b).unwrap();
        // Locked, there's nothing to compare with, and nowhere to save.
        assert!(accounts.card_with_number("4111111111111111").is_none());
        assert!(accounts.may_add(ItemKind::Card).is_empty());
        assert_eq!(accounts.save_hints(), crate::matching::SaveHints::default());
        for id in [&a, &b] {
            accounts
                .app(id)
                .unwrap()
                .unlock("shopping password 1")
                .unwrap();
        }
        let found = |accounts: &Accounts, number: &str| {
            accounts
                .card_with_number(number)
                .map(|(id, i)| (id.to_owned(), i.name.clone()))
        };
        // The first in use by name (the Amex is in the trash), the shown account's first.
        assert_eq!(
            found(&accounts, "4111 1111 1111 1111"),
            Some((b.clone(), "Debit 2".to_owned()))
        );
        assert_eq!(found(&accounts, "4111 1111 1111 1112"), None);
        assert_eq!(
            accounts.may_add(ItemKind::Card),
            vec![b.as_str(), a.as_str()]
        );
        let hints = accounts.save_hints();
        assert_eq!(hints.last4, vec!["1111".to_owned()]);
        // These identities have no street or postal code to tell them by.
        assert!(hints.addresses.is_empty());
        assert!(accounts.identity_at("1 Example Street", "62701").is_none());
        accounts.lock(&b);
        assert_eq!(
            found(&accounts, "4111111111111111"),
            Some((a.clone(), "Debit 1".to_owned()))
        );
        assert_eq!(accounts.may_add(ItemKind::Card), vec![a.as_str()]);
        accounts.lock(&a);
        assert_eq!(found(&accounts, "4111111111111111"), None);
        let _ = fs::remove_dir_all(dir);
    }

    /// An organization's "Remove card item type" policy is its own
    /// account's: that account's cards are offered and listed nowhere, while
    /// another unlocked account without it still offers its own.
    #[test]
    fn a_policy_that_removes_cards_holds_only_in_its_own_account() {
        use crate::vault::ItemKind;
        let dir = new_dir();
        let a = keep(&dir, shopper(0));
        let b = keep(&dir, shopper(1));
        let mut sync: serde_json::Value = serde_json::from_str(&shopper(0).sync).unwrap();
        sync["profile"]["organizations"] = serde_json::json!([{
            "id": "11111111-2222-4333-8444-555555555555", "name": "Shop", "key": null,
            "status": 2, "type": 2, "enabled": true, "usePolicies": true,
        }]);
        sync["policies"] = serde_json::json!([{
            "id": "p", "organizationId": "11111111-2222-4333-8444-555555555555", "type": 15,
            "enabled": true, "data": null, "object": "policy",
        }]);
        Store::new(dir.join("accounts").join(&a))
            .save_sync(&sync.to_string())
            .unwrap();
        let mut accounts = open(&dir);
        accounts.switch(&a).unwrap();
        for id in [&a, &b] {
            accounts
                .app(id)
                .unwrap()
                .unlock("shopping password 1")
                .unwrap();
        }
        let offered = |accounts: &Accounts, kind| -> Vec<(String, String)> {
            accounts
                .fillable_anywhere(kind)
                .into_iter()
                .map(|(id, _, i)| (id.to_owned(), i.name.clone()))
                .collect()
        };
        // Autofill: the other account's cards only; identities from both.
        assert_eq!(
            offered(&accounts, ItemKind::Card),
            vec![
                (b.clone(), "Debit 2".to_owned()),
                (b.clone(), "Visa 2".to_owned()),
            ]
        );
        assert_eq!(
            offered(&accounts, ItemKind::Identity),
            vec![
                (a.clone(), "Home 1".to_owned()),
                (b.clone(), "Home 2".to_owned())
            ]
        );
        // "All accounts" and the account's own list: none of its cards, in
        // the trash or not, and the other's are there.
        let found: Vec<(String, String)> = accounts
            .search_all("")
            .into_iter()
            .map(|(id, _, i)| (id.to_owned(), i.name.clone()))
            .collect();
        assert_eq!(
            found,
            vec![
                (b.clone(), "Debit 2".to_owned()),
                (a.clone(), "Home 1".to_owned()),
                (b.clone(), "Home 2".to_owned()),
                (a.clone(), "Shop".to_owned()),
                (b.clone(), "Shop".to_owned()),
                (b.clone(), "Visa 2".to_owned()),
            ]
        );
        assert_eq!(
            names(&mut accounts, &a),
            vec!["Home 1", "Old address 1", "Shop"]
        );
        assert_eq!(names(&mut accounts, &b).len(), 6);
        // Making a card: refused in that account only.
        let vault = accounts.app(&a).unwrap().vault().unwrap();
        assert!(vault.restricted.refuses_new(ItemKind::Card));
        assert!(!vault.restricted.refuses_new(ItemKind::Identity));
        let vault = accounts.app(&b).unwrap().vault().unwrap();
        assert!(!vault.restricted.refuses_new(ItemKind::Card));
        // Autofill's offer to save a card: only into the other account, and
        // a card the policy leaves out isn't one the person has.
        assert_eq!(accounts.may_add(ItemKind::Card), vec![b.as_str()]);
        assert_eq!(
            accounts.may_add(ItemKind::Identity),
            vec![a.as_str(), b.as_str()]
        );
        assert_eq!(
            accounts
                .card_with_number("4111111111111111")
                .map(|(id, _)| id.to_owned()),
            Some(b.clone())
        );
        // Locked, the other account's cards go too; unlocked again, the
        // policy still holds.
        accounts.lock(&b);
        assert!(offered(&accounts, ItemKind::Card).is_empty());
        accounts.lock(&a);
        accounts
            .app(&a)
            .unwrap()
            .unlock("shopping password 1")
            .unwrap();
        assert!(offered(&accounts, ItemKind::Card).is_empty());
        assert_eq!(offered(&accounts, ItemKind::Identity).len(), 1);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn the_devices_own_choices_are_every_accounts() {
        let dir = new_dir();
        let w = keep(&dir, work());
        let p = keep(&dir, personal());
        let mut accounts = open(&dir);
        accounts
            .set_appearance(Appearance { show_icons: false })
            .unwrap();
        assert_eq!(
            accounts.app(&w).unwrap().appearance(),
            Appearance { show_icons: false }
        );
        assert_eq!(
            accounts.app(&p).unwrap().appearance(),
            Appearance { show_icons: false }
        );
        accounts
            .app(&w)
            .unwrap()
            .set_screenshots(Screenshots { allow: true })
            .unwrap();
        assert_eq!(accounts.screenshots(), Screenshots { allow: true });
        assert!(dir.join("appearance.json").is_file());
        assert!(!dir
            .join("accounts")
            .join(&w)
            .join("appearance.json")
            .exists());
        let _ = fs::remove_dir_all(dir);
    }
}
