//! What an organization set for the app by policy, where only an
//! administrator can write (docs/core.md, "Servers"): the server, which the
//! RMM or MDM install sets for the desktop agent too, the install command's
//! organization key fingerprint, the one key account recovery at unlock
//! enrolls to (recovery.rs; DESIGN.md in the meta repo, "Enrolling at
//! unlock", "Our apps"), and whether vaults that are only on this device
//! (local vaults) are allowed (DESIGN.md, "The managed setting (piece 6)").
//! On Windows it's the machine's policy key
//! (`HKLM\SOFTWARE\Policies\<Name>\Agent`: `ServerUrl`, `OrgKeyFingerprint`,
//! and `LocalVaults`), which Install-PassBundle.ps1 writes and only
//! administrators and SYSTEM can change; on macOS the managed preferences
//! an MDM profile sets (`com.<domain>.agent`, which make-profile.sh writes),
//! which macOS keeps in `/Library/Managed Preferences` as root; on Linux a
//! file only root can write (`/etc/passbundle/policy.json`, the same three
//! names), which the Linux install script writes. On Android and iOS the
//! app's managed configuration, which an MDM sets, is read by the app's own
//! Kotlin or Swift, which hands it to the core (`hand_on`). Nothing is read
//! from where a person, or something running as them, could write, so
//! nobody can point the app at another server, account recovery at another
//! key, or turn local vaults on, this way.

use std::sync::Mutex;

/// The server the organization set, if any.
pub fn server() -> Option<String> {
    os::value("ServerUrl")
        .map(|s| s.trim().trim_end_matches('/').to_owned())
        .filter(|s| !s.is_empty())
}

/// The organization key fingerprint an administrator set (the install
/// command's `-OrgKey`), as it's written: `recovery::pin` says whether it's
/// one.
pub fn organization_key() -> Option<String> {
    os::value("OrgKeyFingerprint")
}

/// What an administrator set, as the place has it: each one's text, or None
/// where it isn't there (or isn't text). The names are the phones'; on a
/// computer they're `ServerUrl`, `OrgKeyFingerprint`, and `LocalVaults`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Policy {
    pub server_url: Option<String>,
    pub org_key_fingerprint: Option<String>,
    pub local_vaults: Option<String>,
}

/// Whether vaults that are only on this device may be made, restored, and
/// changed here, and if not, why (DESIGN.md in the meta repo, "The managed
/// setting (piece 6)").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalVaults {
    Allowed,
    /// The device is managed, and `LocalVaults` doesn't say `on`.
    NotAllowed,
    /// Nothing manages the device, and `LocalVaults` says `off`.
    TurnedOff,
    /// A phone whose own code hasn't handed the core its managed
    /// configuration yet: nothing is allowed by default.
    NotRead,
}

impl LocalVaults {
    /// Why not, as the bridge says it; None when they're allowed.
    pub fn why(self) -> Option<&'static str> {
        match self {
            LocalVaults::Allowed => None,
            LocalVaults::NotAllowed => Some("managed"),
            LocalVaults::TurnedOff => Some("off"),
            LocalVaults::NotRead => Some("notRead"),
        }
    }
}

/// What `LocalVaults` says, when it's one of the two words.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Said {
    On,
    Off,
}

impl Policy {
    /// The device is managed: an administrator set the server or the
    /// organization key fingerprint to anything with more than white space
    /// in it, whether or not it's one the app takes.
    pub fn is_managed(&self) -> bool {
        [&self.server_url, &self.org_key_fingerprint]
            .into_iter()
            .any(|value| value.as_deref().is_some_and(|v| !v.trim().is_empty()))
    }

    /// The rule: managed, local vaults are allowed only with `on`; not
    /// managed, they're turned off only with `off`. Anything else is the same
    /// as not set.
    pub fn local_vaults(&self) -> LocalVaults {
        let said = self.local_vaults.as_deref().and_then(said);
        match (self.is_managed(), said) {
            (true, Some(Said::On)) => LocalVaults::Allowed,
            (true, _) => LocalVaults::NotAllowed,
            (false, Some(Said::Off)) => LocalVaults::TurnedOff,
            (false, _) => LocalVaults::Allowed,
        }
    }
}

/// `on` or `off`, ignoring white space at either end and ASCII case: an
/// administrator types these by hand as often as a script writes them.
/// Anything else, a word with something inside it included, is neither.
fn said(value: &str) -> Option<Said> {
    let value = value.trim();
    if value.eq_ignore_ascii_case("on") {
        Some(Said::On)
    } else if value.eq_ignore_ascii_case("off") {
        Some(Said::Off)
    } else {
        None
    }
}

/// Whether local vaults are allowed here now, read again at each call
/// (nothing is kept on a computer, so a change applies at the next call).
/// On a computer, from the places above; on a phone, from what its own code
/// handed on. Test builds read what a test gave in their place, if any.
#[cfg(not(test))]
pub fn local_vaults() -> LocalVaults {
    #[cfg(feature = "test-hooks")]
    if let Some(given) = test_hooks::given() {
        return given;
    }
    here()
}

/// `local_vaults`, in the core's own unit tests, which never read the
/// computer's: each thread gives its own, or none (`test_hooks`).
#[cfg(test)]
pub fn local_vaults() -> LocalVaults {
    test_hooks::here().local_vaults()
}

#[cfg(all(not(test), not(phone)))]
fn here() -> LocalVaults {
    os::policy().local_vaults()
}

/// Whether an administrator set this computer up: the install command, or
/// an MDM's profile, set the server or the organization key fingerprint here
/// (`Policy::is_managed`). Then the inventory of browser extensions reports
/// every profile, as machine policy reaches every profile (meta repo
/// DESIGN.md, "Browser extension management", "Which profiles"). Read again
/// at each call. Test builds read what a test gave in place of the places,
/// if any.
#[cfg(all(not(test), not(phone)))]
pub fn computer_is_managed() -> bool {
    #[cfg(feature = "test-hooks")]
    if let Some(given) = test_hooks::given_managed() {
        return given;
    }
    os::policy().is_managed()
}

/// `computer_is_managed`, in the core's own unit tests: this thread's, or
/// none (`test_hooks`).
#[cfg(all(test, not(phone)))]
pub fn computer_is_managed() -> bool {
    test_hooks::here().is_managed()
}

#[cfg(all(not(test), phone))]
fn here() -> LocalVaults {
    ON_PHONE.local_vaults()
}

/// What a phone's own code handed the core (`hand_on`), as it last read it.
pub struct Handed(Mutex<Option<Policy>>);

impl Handed {
    pub const fn new() -> Handed {
        Handed(Mutex::new(None))
    }

    /// Takes what the app's Kotlin or Swift read, in place of anything it
    /// handed before.
    pub fn hand_on(&self, policy: Policy) {
        *self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(policy);
    }

    /// The rule, on what was handed; `NotRead` until something was.
    pub fn local_vaults(&self) -> LocalVaults {
        match &*self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
        {
            Some(policy) => policy.local_vaults(),
            None => LocalVaults::NotRead,
        }
    }
}

impl Default for Handed {
    fn default() -> Handed {
        Handed::new()
    }
}

/// On a phone, the app's managed configuration, as its own code handed it.
#[cfg(phone)]
static ON_PHONE: Handed = Handed::new();

/// The MDM's managed configuration, from a phone's own code: as the app
/// starts, before anything else of the core's, and again whenever the MDM
/// changes it while it runs. Each is the text the MDM set ("" for none).
#[cfg(phone)]
pub fn hand_on(server_url: &str, org_key_fingerprint: &str, local_vaults: &str) {
    let text = |value: &str| Some(value.to_owned()).filter(|v| !v.is_empty());
    ON_PHONE.hand_on(Policy {
        server_url: text(server_url),
        org_key_fingerprint: text(org_key_fingerprint),
        local_vaults: text(local_vaults),
    });
}

/// Standing in for the places, in tests. The core's unit tests give each
/// thread its own (`given_here`), so tests running at once don't see each
/// other's, and read none of the computer's own without one. Test builds
/// (the test-hooks feature) take one for the whole program
/// (`pb_test_managed`), read in place of the computer's until it's given
/// None.
#[cfg(any(test, feature = "test-hooks"))]
pub mod test_hooks {
    #[cfg(all(feature = "test-hooks", not(test)))]
    use super::LocalVaults;
    use super::Policy;

    /// What a test stands in with: the places' values, or a phone whose own
    /// code hasn't handed them on yet, for the screens' words on a
    /// computer (piece 7).
    #[cfg(feature = "test-hooks")]
    #[derive(Clone)]
    // The core's unit tests read their own (`here`), never this.
    #[cfg_attr(test, allow(dead_code))]
    enum Given {
        Policy(Policy),
        NotRead,
    }

    #[cfg(feature = "test-hooks")]
    static GIVEN: std::sync::Mutex<Option<Given>> = std::sync::Mutex::new(None);

    /// Read in place of the places until it's given None.
    #[cfg(feature = "test-hooks")]
    pub fn give(policy: Option<Policy>) {
        *GIVEN
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = policy.map(Given::Policy);
    }

    /// As a phone before its own code handed the values on (`NotRead`),
    /// until it's given something else.
    #[cfg(feature = "test-hooks")]
    pub fn give_not_read() {
        *GIVEN
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Given::NotRead);
    }

    /// Whether what a test gave says the computer is managed, if it gave
    /// something; a phone's not-yet-read values say it isn't.
    #[cfg(all(feature = "test-hooks", not(test), not(phone)))]
    pub(super) fn given_managed() -> Option<bool> {
        let given = GIVEN
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()?;
        Some(match given {
            Given::Policy(policy) => policy.is_managed(),
            Given::NotRead => false,
        })
    }

    #[cfg(all(feature = "test-hooks", not(test)))]
    pub(super) fn given() -> Option<LocalVaults> {
        let given = GIVEN
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()?;
        Some(match given {
            Given::Policy(policy) => policy.local_vaults(),
            Given::NotRead => LocalVaults::NotRead,
        })
    }

    #[cfg(test)]
    thread_local! {
        static HERE: std::cell::RefCell<Policy> = std::cell::RefCell::new(Policy::default());
    }

    /// This thread's, for the core's unit tests: nothing set until a test
    /// gives one.
    #[cfg(test)]
    pub(crate) fn here() -> Policy {
        HERE.with(|here| here.borrow().clone())
    }

    /// This thread's from now, for the core's unit tests.
    #[cfg(test)]
    pub(crate) fn given_here(policy: Policy) {
        HERE.with(|here| *here.borrow_mut() = policy);
    }
}

#[cfg(windows)]
mod os {
    use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ};

    /// The machine's policy key, under `HKEY_LOCAL_MACHINE`, where only
    /// administrators and SYSTEM write.
    pub fn key() -> String {
        format!(r"SOFTWARE\Policies\{}\Agent", crate::brand::NAME)
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// A string value (`REG_SZ`) in the key; anything else is none.
    pub fn value(name: &str) -> Option<String> {
        let key = wide(&key());
        let value = wide(name);
        let mut buffer = vec![0u16; 2048];
        let mut bytes = (buffer.len() * 2) as u32;
        // SAFETY: the key and value names are NUL-terminated, and the call
        // writes at most `bytes` bytes into `buffer`, telling us how many.
        let status = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                key.as_ptr(),
                value.as_ptr(),
                RRF_RT_REG_SZ,
                std::ptr::null_mut(),
                buffer.as_mut_ptr().cast(),
                &mut bytes,
            )
        };
        if status != 0 {
            return None;
        }
        let chars = (bytes as usize / 2).saturating_sub(1);
        Some(String::from_utf16_lossy(&buffer[..chars.min(buffer.len())]))
    }

    pub fn policy() -> super::Policy {
        super::Policy {
            server_url: value("ServerUrl"),
            org_key_fingerprint: value("OrgKeyFingerprint"),
            local_vaults: value("LocalVaults"),
        }
    }
}

/// macOS's managed preferences, as a profile's payload has them: each
/// string value by its name, and nothing that isn't a string.
#[cfg(target_os = "macos")]
mod preferences {
    use std::path::Path;

    pub fn read(path: &Path) -> Option<plist::Dictionary> {
        match plist::Value::from_file(path).ok()? {
            plist::Value::Dictionary(values) => Some(values),
            _ => None,
        }
    }

    pub fn text(values: &plist::Dictionary, name: &str) -> Option<String> {
        values.get(name)?.as_string().map(str::to_owned)
    }
}

#[cfg(target_os = "macos")]
mod os {
    use super::preferences;

    /// The agent's managed preferences, which macOS writes as root from the
    /// profiles an MDM installs: never the person's own, in `~/Library`.
    pub fn path() -> String {
        let domain: Vec<&str> = crate::brand::DOMAIN.rsplit('.').collect();
        format!(
            "/Library/Managed Preferences/{}.agent.plist",
            domain.join(".")
        )
    }

    pub fn value(name: &str) -> Option<String> {
        preferences::text(&preferences::read(path().as_ref())?, name)
    }

    pub fn policy() -> super::Policy {
        let Some(values) = preferences::read(path().as_ref()) else {
            return super::Policy::default();
        };
        super::Policy {
            server_url: preferences::text(&values, "ServerUrl"),
            org_key_fingerprint: preferences::text(&values, "OrgKeyFingerprint"),
            local_vaults: preferences::text(&values, "LocalVaults"),
        }
    }
}

/// Linux's `policy.json`, which counts only while `owner` (root, uid 0)
/// owns it and neither its group nor anyone else can write it. The file is
/// opened once, and the file opened is the one checked (`fstat`), so one
/// swapped in after the check can't be read. A link is followed, as the
/// name always was; the file it reaches is the one checked.
#[cfg(any(target_os = "linux", all(test, unix)))]
pub(crate) mod policy_file {
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;

    pub fn read(path: &Path, owner: u32) -> Option<serde_json::Value> {
        let mut file = std::fs::File::open(path).ok()?;
        let meta = file.metadata().ok()?;
        if meta.uid() != owner || meta.mode() & 0o022 != 0 {
            return None;
        }
        let mut text = String::new();
        file.read_to_string(&mut text).ok()?;
        serde_json::from_str(&text).ok()
    }

    /// A value's text; a number, a yes or no, or anything else is none.
    pub fn text(policy: &serde_json::Value, name: &str) -> Option<String> {
        policy[name].as_str().map(str::to_owned)
    }
}

#[cfg(target_os = "linux")]
mod os {
    use super::policy_file;

    pub fn path() -> String {
        format!("/etc/{}/policy.json", crate::brand::NAME.to_lowercase())
    }

    /// Only root's, and only root can change it.
    pub fn value(name: &str) -> Option<String> {
        policy_file::text(&policy_file::read(path().as_ref(), 0)?, name)
    }

    pub fn policy() -> super::Policy {
        let Some(values) = policy_file::read(path().as_ref(), 0) else {
            return super::Policy::default();
        };
        super::Policy {
            server_url: policy_file::text(&values, "ServerUrl"),
            org_key_fingerprint: policy_file::text(&values, "OrgKeyFingerprint"),
            local_vaults: policy_file::text(&values, "LocalVaults"),
        }
    }
}

#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
mod os {
    pub fn value(_name: &str) -> Option<String> {
        None
    }

    /// Nothing: a phone's comes from its own code (`hand_on`).
    #[cfg_attr(phone, allow(dead_code))]
    pub fn policy() -> super::Policy {
        super::Policy::default()
    }
}

#[cfg(test)]
mod tests;
