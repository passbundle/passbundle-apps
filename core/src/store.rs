//! What the app keeps on this device (docs/core.md, "What's kept where"):
//! the server, email, KDF settings, and this install's device identifier, the
//! person's choices for locking, and the last sync as the server sent it (its
//! secrets still encrypted). The
//! refresh token goes to the OS's secret store instead (`secrets`). Nothing
//! decrypted is ever written. With several accounts (accounts.rs), each has
//! a store of its own, in its own folder, and the app's folder keeps what's
//! the device's: how the app looks, and whether screenshots are allowed.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::access_lost::{self, AccessLost};
use crate::autolock::Preferences;
use crate::error::{Error, Result};
use crate::generator;
use crate::kdf::Prelogin;
use crate::synced_settings;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Settings {
    pub server: String,
    pub email: String,
    pub kdf: u8,
    pub kdf_iterations: u32,
    pub kdf_memory: Option<u32>,
    pub kdf_parallelism: Option<u32>,
    pub device_identifier: String,
}

impl Settings {
    pub fn prelogin(&self) -> Prelogin {
        Prelogin {
            kdf: self.kdf,
            kdf_iterations: self.kdf_iterations,
            kdf_memory: self.kdf_memory,
            kdf_parallelism: self.kdf_parallelism,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Store {
    /// None: a store that keeps nothing and has nothing (`Store::none`).
    dir: Option<PathBuf>,
}

/// How the app looks, kept on this device: whether logins show their
/// websites' icons from the server (upstream's "Show website icons", on
/// until turned off).
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Appearance {
    pub show_icons: bool,
}

impl Default for Appearance {
    fn default() -> Self {
        Appearance { show_icons: true }
    }
}

/// Approving a sign-in from another device, kept on this device
/// (docs/core.md, "Approving a sign-in"): whether approving asks for
/// biometrics or the master password first (on until turned off).
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Approvals {
    pub confirm: bool,
}

impl Default for Approvals {
    fn default() -> Self {
        Approvals { confirm: true }
    }
}

/// Screenshots of PassBundle on a computer, kept on this device: off until
/// the person allows them, so on macOS and Windows its windows stay out of
/// screenshots, screen recordings, and screen sharing (DESIGN.md in the meta
/// repo, "Screenshots"). Linux has no way to keep a window out.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Screenshots {
    pub allow: bool,
}

/// The account's master password and leaked passwords, kept on this device
/// (password_rules.rs, pwned_passwords.rs): whether the one set here couldn't
/// be checked then, so the next unlock with it asks again (`unchecked`), and
/// whether that found it in a list of leaked passwords, for the vault to say
/// (`leaked`). Never anything of the password.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct MasterPasswordCheck {
    pub unchecked: bool,
    pub leaked: bool,
}

/// Where `MasterPasswordCheck` is kept, only while one of them is true.
const MASTER_PASSWORD_CHECK: &str = "master-password-check.json";

/// Website icons for the vaults on this device that use the device's
/// setting (the meta repo's DESIGN.md, "Website icons for a local vault,
/// and icons people pick (D44)"): off until the person turns them on. Each
/// local vault can say on or off for itself instead (local/vault/icons.rs).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct LocalIcons {
    pub on: bool,
}

/// The account's sealed refresh token, on the Mac (secrets.rs).
const SEALED_REFRESH_TOKEN: &str = "session.sealed";

/// The expiration reminders a phone has waiting for the account (expiration.rs).
const REMINDER_SCHEDULE: &str = "schedule.json";

/// Marks a kept sync whose session the server ended (`end_session`), until
/// the next one: an empty file.
const SESSION_ENDED: &str = "session-ended";

/// Says the server ended the account's session, until a sync is kept again
/// or the vault is forgotten: an empty file, for every account. It only
/// picks what the lock screen says to a master password that doesn't open
/// the vault (`signed_out_by_server`), and never whether one does.
const SIGNED_OUT_BY_SERVER: &str = "signed-out-by-server";

impl Store {
    /// The app's own folder: the OS's local app data folder (AppData\Local on
    /// Windows, Application Support on macOS, ~/.local/share on Linux), in
    /// "PassBundle". Test builds (the test-hooks feature) take PB_DATA_DIR
    /// instead when it's set.
    pub fn default_dir() -> PathBuf {
        #[cfg(feature = "test-hooks")]
        if let Some(dir) = std::env::var_os("PB_DATA_DIR") {
            return PathBuf::from(dir);
        }
        dirs::data_local_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("PassBundle")
    }

    pub fn new(dir: impl Into<PathBuf>) -> Store {
        Store {
            dir: Some(dir.into()),
        }
    }

    /// A store with nothing in it that keeps nothing: what a call for an
    /// account that isn't on this device (any more) sees, so it can't read or
    /// write another's (accounts.rs). Writing to it is refused.
    pub fn none() -> Store {
        Store { dir: None }
    }

    fn path(&self, name: &str) -> Option<PathBuf> {
        self.dir.as_ref().map(|dir| dir.join(name))
    }

    /// Writes a file whole or not at all, readable only by this user from the
    /// moment it's made, in a folder only they can open.
    pub(crate) fn write(&self, name: &str, text: &str) -> Result<()> {
        let Some(dir) = &self.dir else {
            return Err(Error::SignedOut);
        };
        private_dir(dir).map_err(disk)?;
        let target = dir.join(name);
        let partial = dir.join(format!("{name}.partial"));
        write_new(&partial, text.as_bytes()).map_err(disk)?;
        fs::rename(&partial, &target).map_err(disk)
    }

    pub(crate) fn read(&self, name: &str) -> Option<String> {
        fs::read_to_string(self.path(name)?).ok()
    }

    /// `read`, telling a file that isn't there (`Ok(None)`) from one that
    /// couldn't be read.
    pub(crate) fn read_existing(&self, name: &str) -> std::io::Result<Option<String>> {
        let Some(path) = self.path(name) else {
            return Ok(None);
        };
        match fs::read_to_string(path) {
            Ok(text) => Ok(Some(text)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// `remove`, saying whether the file is gone.
    pub(crate) fn remove_existing(&self, name: &str) -> Result<()> {
        let Some(path) = self.path(name) else {
            return Ok(());
        };
        match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(disk(e)),
        }
    }

    /// Removes a file, if it's there.
    pub(crate) fn remove(&self, name: &str) {
        if let Some(path) = self.path(name) {
            let _ = fs::remove_file(path);
        }
    }

    /// Whether a sync is kept, without reading it.
    pub fn has_sync(&self) -> bool {
        self.path("sync.json").is_some_and(|p| p.is_file())
    }

    pub fn settings(&self) -> Option<Settings> {
        serde_json::from_str(&self.read("settings.json")?).ok()
    }

    pub fn save_settings(&self, settings: &Settings) -> Result<()> {
        self.write(
            "settings.json",
            &serde_json::to_string_pretty(settings).expect("settings always serialize"),
        )
    }

    /// When to lock by itself; the defaults until the person chooses.
    pub fn preferences(&self) -> Preferences {
        self.read("preferences.json")
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default()
    }

    pub fn save_preferences(&self, preferences: &Preferences) -> Result<()> {
        self.write(
            "preferences.json",
            &serde_json::to_string_pretty(preferences).expect("preferences always serialize"),
        )
    }

    /// The generator's last choices; the defaults until the person makes one.
    pub fn generator_options(&self) -> generator::Options {
        self.read("generator.json")
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default()
    }

    pub fn save_generator_options(&self, options: &generator::Options) -> Result<()> {
        self.write(
            "generator.json",
            &serde_json::to_string_pretty(options).expect("options always serialize"),
        )
    }

    /// What the server has of the generator's settings, as far as this
    /// device knows (synced_settings).
    pub fn synced_settings(&self) -> Option<synced_settings::Known> {
        serde_json::from_str(&self.read("generator-synced.json")?).ok()
    }

    pub fn save_synced_settings(&self, known: &synced_settings::Known) -> Result<()> {
        self.write(
            "generator-synced.json",
            &serde_json::to_string_pretty(known).expect("settings always serialize"),
        )
    }

    /// The last sync, as the server sent it. Once the server has ended the
    /// session, what organizations shared isn't in it, for any reader and
    /// from the moment that's marked (`end_session`).
    pub fn sync(&self) -> Option<String> {
        let text = self.read("sync.json")?;
        Some(match self.session_ended() {
            true => access_lost::without_shared(&text).unwrap_or(text),
            false => text,
        })
    }

    pub fn save_sync(&self, text: &str) -> Result<()> {
        self.write("sync.json", text)?;
        // Only once it's written: stopped before, the old one still reads
        // without what was shared.
        self.remove(SESSION_ENDED);
        self.remove(SIGNED_OUT_BY_SERVER);
        Ok(())
    }

    fn session_ended(&self) -> bool {
        self.path(SESSION_ENDED).is_some_and(|p| p.is_file())
    }

    /// Whether the server ended the account's session, and nobody signed in
    /// to it again on this device since: the vault kept here is then the one
    /// from before, which a master password changed since doesn't open.
    pub fn signed_out_by_server(&self) -> bool {
        self.path(SIGNED_OUT_BY_SERVER).is_some_and(|p| p.is_file())
    }

    /// The server ended the session: what organizations shared leaves the
    /// kept sync, and the reminders kept for its items, until the next one
    /// comes (access_lost.rs). Marked first, by a file of its own, so
    /// stopping partway loses none of it: the kept sync reads without it at
    /// once (`sync`), and `finish_ended_session` does the rest, now or the
    /// next time the app opens. An error is that it couldn't be marked.
    /// Nothing changes in the vault of an account that's in no organization.
    /// That the session ended is noted for every account
    /// (`signed_out_by_server`), if the disk takes it.
    pub(crate) fn end_session(&self) -> Result<()> {
        if self.has_sync() {
            let _ = self.write(SIGNED_OUT_BY_SERVER, "");
        }
        let shared = self
            .read("sync.json")
            .is_some_and(|text| access_lost::without_shared(&text).is_some());
        if shared {
            self.write(SESSION_ENDED, "")?;
            let _ = self.finish_ended_session();
        }
        Ok(())
    }

    /// What `end_session` marked and didn't get to. The kept sync keeps its
    /// time, which says how old the copy is. One that can't be read or
    /// written now stays marked, for the next time.
    pub(crate) fn finish_ended_session(&self) -> Result<()> {
        if !self.session_ended() {
            return Ok(());
        }
        let kept = self.read_existing("sync.json").map_err(disk)?;
        if let Some(own) = kept.and_then(|text| access_lost::without_shared(&text)) {
            let ids = access_lost::item_ids(&own);
            let mut shown = self.shown_reminders();
            shown.retain(|id, _| ids.contains(id));
            let _ = self.save_shown_reminders(&shown);
            if self.has_reminder_schedule() {
                let mut schedule = self.reminder_schedule();
                schedule
                    .values_mut()
                    .for_each(|due| due.retain(|id, _| ids.contains(id)));
                schedule.retain(|_, due| !due.is_empty());
                let _ = self.save_reminder_schedule(&schedule);
            }
            let path = self.path("sync.json").ok_or(Error::SignedOut)?;
            let synced = fs::metadata(&path).and_then(|m| m.modified());
            self.write("sync.json", &own)?;
            if let Ok(synced) = synced {
                let _ = fs::OpenOptions::new()
                    .write(true)
                    .open(&path)
                    .and_then(|file| file.set_modified(synced));
            }
        }
        self.remove(SESSION_ENDED);
        Ok(())
    }

    /// What the person can't reach anymore and hasn't been told
    /// (access_lost.rs).
    pub(crate) fn access_lost(&self) -> AccessLost {
        self.read(access_lost::FILE)
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default()
    }

    pub(crate) fn save_access_lost(&self, lost: &AccessLost) -> Result<()> {
        if lost.is_empty() {
            return self.remove_existing(access_lost::FILE);
        }
        self.write(
            access_lost::FILE,
            &serde_json::to_string_pretty(lost).expect("a notice always serializes"),
        )
    }

    /// How long ago the last sync was kept, by its file's time.
    pub fn sync_age(&self) -> Option<std::time::Duration> {
        let modified = fs::metadata(self.path("sync.json")?)
            .ok()?
            .modified()
            .ok()?;
        std::time::SystemTime::now().duration_since(modified).ok()
    }

    /// The account's refresh token, sealed (secrets.rs, `seal_refresh_token`),
    /// where the OS's store doesn't keep one (the Mac's).
    pub fn sealed_refresh_token(&self) -> Option<String> {
        self.read(SEALED_REFRESH_TOKEN)
    }

    pub fn save_sealed_refresh_token(&self, sealed: &str) -> Result<()> {
        self.write(SEALED_REFRESH_TOKEN, sealed)
    }

    pub fn forget_sealed_refresh_token(&self) {
        if let Some(path) = self.path(SEALED_REFRESH_TOKEN) {
            let _ = fs::remove_file(path);
        }
    }

    /// Signing out forgets the vault, the reminders shown for its items and
    /// those a phone has waiting, and the account's PIN (pin.rs); the server
    /// and email stay, to sign in again.
    pub fn forget_vault(&self) {
        for name in [
            "sync.json",
            "reminders.json",
            REMINDER_SCHEDULE,
            SEALED_REFRESH_TOKEN,
            crate::pin::FILE,
            crate::master_password_policy::WEAK,
            SESSION_ENDED,
            SIGNED_OUT_BY_SERVER,
            access_lost::FILE,
        ] {
            self.remove(name);
        }
    }

    /// The expiration reminders already shown for this account's items
    /// (expiration.rs): ids, dates, and steps, never a name.
    pub fn shown_reminders(&self) -> crate::expiration::ShownReminders {
        self.read("reminders.json")
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default()
    }

    pub fn save_shown_reminders(&self, shown: &crate::expiration::ShownReminders) -> Result<()> {
        self.write(
            "reminders.json",
            &serde_json::to_string_pretty(shown).expect("reminders always serialize"),
        )
    }

    /// The reminders a phone has waiting for this account's items, by day
    /// (expiration.rs, `Schedule`): ids, dates, and steps, never a name.
    /// None kept on a computer, which never asks for them.
    pub fn reminder_schedule(&self) -> crate::expiration::Schedule {
        self.read(REMINDER_SCHEDULE)
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default()
    }

    pub fn has_reminder_schedule(&self) -> bool {
        self.path(REMINDER_SCHEDULE).is_some_and(|p| p.is_file())
    }

    pub fn save_reminder_schedule(&self, schedule: &crate::expiration::Schedule) -> Result<()> {
        self.write(
            REMINDER_SCHEDULE,
            &serde_json::to_string_pretty(schedule).expect("a schedule always serializes"),
        )
    }

    /// How the app looks on this device (`Appearance`); the defaults until
    /// the person chooses.
    pub fn appearance(&self) -> Appearance {
        self.read("appearance.json")
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default()
    }

    pub fn save_appearance(&self, appearance: &Appearance) -> Result<()> {
        self.write(
            "appearance.json",
            &serde_json::to_string_pretty(appearance).expect("appearance always serializes"),
        )
    }

    /// The master password's check against leaked passwords
    /// (`MasterPasswordCheck`): neither until a master password set here
    /// couldn't be checked.
    pub fn master_password_check(&self) -> MasterPasswordCheck {
        self.read_master_password_check().unwrap_or_default()
    }

    /// `master_password_check`, or an error when the file is there and
    /// couldn't be read, or isn't what this writes (cut short, say), rather
    /// than taking it for none.
    pub fn read_master_password_check(&self) -> std::io::Result<MasterPasswordCheck> {
        self.read_existing(MASTER_PASSWORD_CHECK)?.map_or(
            Ok(MasterPasswordCheck::default()),
            |text| {
                serde_json::from_str(&text)
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
            },
        )
    }

    pub fn save_master_password_check(&self, check: &MasterPasswordCheck) -> Result<()> {
        if *check == MasterPasswordCheck::default() {
            return self.remove_existing(MASTER_PASSWORD_CHECK);
        }
        self.write(
            MASTER_PASSWORD_CHECK,
            &serde_json::to_string_pretty(check).expect("the check always serializes"),
        )
    }

    /// Approving sign-ins on this device (`Approvals`); the defaults until
    /// the person chooses.
    pub fn approvals(&self) -> Approvals {
        self.read("approvals.json")
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default()
    }

    pub fn save_approvals(&self, approvals: &Approvals) -> Result<()> {
        self.write(
            "approvals.json",
            &serde_json::to_string_pretty(approvals).expect("approvals always serialize"),
        )
    }

    /// Whether screenshots of PassBundle are allowed on this computer
    /// (`Screenshots`); not until the person allows them.
    pub fn screenshots(&self) -> Screenshots {
        self.read("screenshots.json")
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default()
    }

    pub fn save_screenshots(&self, screenshots: &Screenshots) -> Result<()> {
        self.write(
            "screenshots.json",
            &serde_json::to_string_pretty(screenshots).expect("screenshots always serialize"),
        )
    }

    /// The device's website icon setting for local vaults (`LocalIcons`).
    pub fn local_icons(&self) -> LocalIcons {
        self.read("local-icons.json")
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default()
    }

    pub fn save_local_icons(&self, icons: &LocalIcons) -> Result<()> {
        self.write(
            "local-icons.json",
            &serde_json::to_string_pretty(icons).expect("the setting always serializes"),
        )
    }

    /// Whether importing from the browsers on this computer was offered to
    /// this account here already (browser_import.rs): it's offered once by
    /// itself, and from the menu after that.
    pub fn browser_import_offered(&self) -> bool {
        self.read("browser-import.json")
            .and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok())
            .is_some_and(|v| v["offered"] == true)
    }

    pub fn save_browser_import_offered(&self) -> Result<()> {
        self.write("browser-import.json", "{\"offered\":true}")
    }

    /// Its folder; None for `Store::none`.
    pub fn dir(&self) -> Option<&Path> {
        self.dir.as_deref()
    }
}

/// Makes the app's folder, only this person's to open (mode 0700 on Linux
/// and macOS; the folders above it as the OS makes them). A folder of theirs
/// that's open to others, as earlier builds made it (0755, which others can
/// open where the home folder is 755, as on many Linux computers), is closed
/// to them too. On Windows the person's own AppData folder is already private
/// to them.
#[cfg(unix)]
pub(crate) fn private_dir(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    if let Some(parent) = dir.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    match fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    // Opened, so what's checked is what's changed.
    let folder = fs::File::open(dir)?;
    let meta = folder.metadata()?;
    // SAFETY: geteuid has no preconditions and can't fail.
    let mine = meta.uid() == unsafe { libc::geteuid() };
    if meta.is_dir() && mine && meta.mode() & 0o7777 != 0o700 {
        folder.set_permissions(fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

#[cfg(not(unix))]
pub(crate) fn private_dir(dir: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dir)
}

/// A file or folder this device didn't let PassBundle write: out of space,
/// or something else (its words are the OS's, which nobody needs to read).
fn disk(e: std::io::Error) -> Error {
    Error::Disk {
        full: e.kind() == std::io::ErrorKind::StorageFull,
    }
}

/// Writes `bytes` to a new file at `path`, made readable only by this user
/// (mode 0600 on Linux and macOS, never wider for a moment). One left by a
/// write that stopped part way is removed first, so nothing that was there,
/// a link to elsewhere included, is ever written through. A file that can't
/// be written whole is removed.
fn write_new(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = None;
    for _ in 0..2 {
        match fs::remove_file(path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        match options.open(path) {
            Ok(opened) => {
                file = Some(opened);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    }
    let mut file = file.ok_or_else(|| std::io::Error::from(std::io::ErrorKind::AlreadyExists))?;
    let written = file.write_all(bytes);
    drop(file);
    if written.is_err() {
        let _ = fs::remove_file(path);
    }
    written
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_settings_choices_and_the_sync_and_forgets_the_vault_on_sign_out() {
        let dir = std::env::temp_dir().join(format!("pb-store-{}", uuid::Uuid::new_v4()));
        let store = Store::new(&dir);
        assert!(store.settings().is_none());
        let settings = Settings {
            server: "https://vault.example.test".into(),
            email: "ana@example.test".into(),
            kdf: 0,
            kdf_iterations: 600_000,
            kdf_memory: None,
            kdf_parallelism: None,
            device_identifier: "d".into(),
        };
        store.save_settings(&settings).unwrap();
        store.save_sync("{\"profile\":{}}").unwrap();
        assert_eq!(store.settings(), Some(settings));
        assert_eq!(store.sync().as_deref(), Some("{\"profile\":{}}"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(dir.join("sync.json"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        assert_eq!(store.preferences(), Preferences::default());
        let chosen = Preferences {
            lock_after_minutes: None,
            lock_on_sleep: false,
        };
        store.save_preferences(&chosen).unwrap();
        assert_eq!(store.generator_options(), generator::Options::default());
        let generating = generator::Options {
            kind: generator::Kind::Passphrase,
            words: 4,
            ..generator::Options::default()
        };
        store.save_generator_options(&generating).unwrap();
        store.forget_vault();
        assert!(store.sync().is_none());
        assert!(store.settings().is_some());
        // The choices are this device's, kept for whoever signs in next.
        assert_eq!(store.preferences(), chosen);
        assert_eq!(store.generator_options(), generating);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn keeps_screenshots_out_until_the_person_allows_them() {
        let dir = std::env::temp_dir().join(format!("pb-store-{}", uuid::Uuid::new_v4()));
        let store = Store::new(&dir);
        assert_eq!(store.screenshots(), Screenshots { allow: false });
        store
            .save_screenshots(&Screenshots { allow: true })
            .unwrap();
        assert_eq!(store.screenshots(), Screenshots { allow: true });
        // Kept for whoever signs in next, as the other choices are.
        store.forget_vault();
        assert_eq!(Store::new(&dir).screenshots(), Screenshots { allow: true });
        fs::write(dir.join("screenshots.json"), "not json").unwrap();
        assert_eq!(store.screenshots(), Screenshots { allow: false });
        let _ = fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    fn mode(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        fs::symlink_metadata(path).unwrap().permissions().mode() & 0o7777
    }

    #[cfg(unix)]
    #[test]
    fn makes_its_folder_and_files_only_the_persons_from_the_start() {
        let parent = std::env::temp_dir().join(format!("pb-store-{}", uuid::Uuid::new_v4()));
        let dir = parent.join("PassBundle");
        let store = Store::new(&dir);
        store.save_sync("{}").unwrap();
        assert_eq!(mode(&dir), 0o700);
        assert_eq!(mode(&dir.join("sync.json")), 0o600);
        // The new file is 0600 as it's made, before anything is in it: there's
        // no change of mode after.
        let partial = dir.join("made.partial");
        write_new(&partial, b"").unwrap();
        assert_eq!(mode(&partial), 0o600);
        let _ = fs::remove_dir_all(parent);
    }

    #[cfg(unix)]
    #[test]
    fn closes_a_folder_an_earlier_build_left_open() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("pb-store-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        let store = Store::new(&dir);
        store
            .save_settings(&Settings {
                server: "https://vault.example.test".into(),
                email: "ana@example.test".into(),
                kdf: 0,
                kdf_iterations: 600_000,
                kdf_memory: None,
                kdf_parallelism: None,
                device_identifier: "d".into(),
            })
            .unwrap();
        assert_eq!(mode(&dir), 0o700);
        assert_eq!(mode(&dir.join("settings.json")), 0o600);
        let _ = fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn never_writes_through_what_a_stopped_write_left() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("pb-store-{}", uuid::Uuid::new_v4()));
        let store = Store::new(&dir);
        store.save_sync("{\"old\":1}").unwrap();
        // A partial file left readable by others, and one that's a link to a
        // file elsewhere: neither is written into.
        let elsewhere = std::env::temp_dir().join(format!("pb-elsewhere-{}", uuid::Uuid::new_v4()));
        fs::write(&elsewhere, "theirs").unwrap();
        std::os::unix::fs::symlink(&elsewhere, dir.join("sync.json.partial")).unwrap();
        store.save_sync("{\"new\":2}").unwrap();
        assert_eq!(fs::read_to_string(&elsewhere).unwrap(), "theirs");
        assert_eq!(store.sync().as_deref(), Some("{\"new\":2}"));
        assert_eq!(mode(&dir.join("sync.json")), 0o600);
        fs::write(dir.join("generator.json.partial"), "left").unwrap();
        fs::set_permissions(
            dir.join("generator.json.partial"),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        store
            .save_generator_options(&generator::Options::default())
            .unwrap();
        assert_eq!(mode(&dir.join("generator.json")), 0o600);
        assert!(!dir.join("generator.json.partial").exists());
        let _ = fs::remove_file(elsewhere);
        let _ = fs::remove_dir_all(dir);
    }
}
