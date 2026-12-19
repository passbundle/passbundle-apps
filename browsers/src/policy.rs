//! Whether a company's policy already decides a browser's password saving
//! on this computer, read where the browser itself reads it, and never
//! written. A browser follows its policy over the person's own setting and
//! over any extension. The sources are in DESIGN.md, "Automatic import", "A
//! company's policy comes first".
//!
//! - **Windows:** the browser's key under `SOFTWARE\Policies`: the
//!   computer's, then the person's, which only an administrator can write.
//! - **macOS:** the preferences a configuration profile forces.
//! - **Linux:** the JSON files in the browser's `policies/managed` folder;
//!   for Firefox, `/etc/firefox/policies/policies.json` where there is one,
//!   else its installation's `distribution/policies.json`.

use std::path::Path;

use serde_json::Value;

use crate::chromium::read_json;
use crate::{Browser, Home, Platform};

/// What the policy says: off, on, or None for no policy, or one that can't
/// be read. `installed_in` is the Firefox installation a profile goes with.
pub(crate) fn saving(browser: Browser, home: &Home, installed_in: Option<&Path>) -> Option<bool> {
    // Opera publishes no place for its policies, and Safari has none here.
    if matches!(browser, Browser::Opera | Browser::Safari) {
        return None;
    }
    let says = |name: &str| policy(browser, home, installed_in, name);
    let manager = says("PasswordManagerEnabled");
    if browser != Browser::Firefox {
        return manager;
    }
    // On a Mac, Firefox reads no policy until this one says to.
    if home.platform == Platform::Mac && says("EnterprisePoliciesEnabled") != Some(true) {
        return None;
    }
    // Off where either says so.
    manager.into_iter().chain(says("OfferToSaveLogins")).min()
}

fn policy(browser: Browser, home: &Home, installed_in: Option<&Path>, name: &str) -> Option<bool> {
    match (&home.made_up, home.platform) {
        (root, Platform::Linux) => {
            let root = root.as_deref().unwrap_or(Path::new("/"));
            in_files(browser, root, installed_in, name)
        }
        // A test's computer: a file in place of the registry or a profile.
        (Some(root), _) => {
            let file = root.join("policies").join(browser.key());
            read_json(&file)?.get(name)?.as_bool()
        }
        (None, _) => os::policy(browser, name),
    }
}

fn in_files(
    browser: Browser,
    root: &Path,
    installed_in: Option<&Path>,
    name: &str,
) -> Option<bool> {
    let folder = match browser {
        Browser::Chrome => "etc/opt/chrome/policies/managed",
        Browser::Edge => "etc/opt/edge/policies/managed",
        Browser::Brave => "etc/brave/policies/managed",
        Browser::Chromium | Browser::Vivaldi => "etc/chromium/policies/managed",
        Browser::Firefox => return in_firefoxs_file(root, installed_in, name),
        Browser::Opera | Browser::Safari => return None,
    };
    let mut files: Vec<_> = std::fs::read_dir(root.join(folder))
        .ok()?
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.is_file())
        .collect();
    // The last file by name that has a policy decides it.
    files.sort();
    files
        .iter()
        .rev()
        .find_map(|file| read_json(file)?.get(name).cloned())?
        .as_bool()
}

fn in_firefoxs_file(root: &Path, installed_in: Option<&Path>, name: &str) -> Option<bool> {
    // The Flatpak's Firefox sees neither file: its folders are its own.
    if installed_in.is_some_and(|dir| dir.starts_with("/app")) {
        return None;
    }
    let mut file = root.join("etc/firefox/policies/policies.json");
    if !file.exists() {
        let installed_in = installed_in?;
        file = root
            .join(installed_in.strip_prefix("/").unwrap_or(installed_in))
            .join("distribution/policies.json");
    }
    match &read_json(&file)?["policies"][name] {
        Value::Bool(on) => Some(*on),
        // Firefox takes 0 and 1 too.
        Value::Number(n) => switch(n.as_u64()?),
        _ => None,
    }
}

fn switch(number: u64) -> Option<bool> {
    match number {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    }
}

#[cfg(windows)]
mod os {
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        RegGetValueW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD,
    };

    use crate::Browser;

    pub(super) fn policy(browser: Browser, name: &str) -> Option<bool> {
        let key = match browser {
            Browser::Chrome => r"SOFTWARE\Policies\Google\Chrome",
            Browser::Edge => r"SOFTWARE\Policies\Microsoft\Edge",
            Browser::Brave => r"SOFTWARE\Policies\BraveSoftware\Brave",
            Browser::Vivaldi => r"SOFTWARE\Policies\Vivaldi",
            Browser::Chromium => r"SOFTWARE\Policies\Chromium",
            Browser::Firefox => r"SOFTWARE\Policies\Mozilla\Firefox",
            Browser::Opera | Browser::Safari => return None,
        };
        [HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER]
            .into_iter()
            .find_map(|hive| number(hive, key, name))
            .and_then(|n| super::switch(n.into()))
    }

    fn number(hive: HKEY, key: &str, name: &str) -> Option<u32> {
        let wide = |text: &str| text.encode_utf16().chain([0]).collect::<Vec<u16>>();
        let (key, name) = (wide(key), wide(name));
        let (mut value, mut size) = (0u32, size_of::<u32>() as u32);
        // SAFETY: both names end in a zero and live through the call; `value`
        // has room for the `size` bytes a DWORD takes, the only type asked for.
        let answer = unsafe {
            RegGetValueW(
                hive,
                key.as_ptr(),
                name.as_ptr(),
                RRF_RT_REG_DWORD,
                std::ptr::null_mut(),
                (&raw mut value).cast(),
                &mut size,
            )
        };
        (answer == ERROR_SUCCESS).then_some(value)
    }
}

#[cfg(target_os = "macos")]
mod os {
    use core_foundation::base::{CFType, TCFType};
    use core_foundation::boolean::CFBoolean;
    use core_foundation::string::CFString;
    use core_foundation_sys::preferences::{
        CFPreferencesAppValueIsForced, CFPreferencesCopyAppValue,
    };

    use crate::Browser;

    pub(super) fn policy(browser: Browser, name: &str) -> Option<bool> {
        let app = match browser {
            Browser::Chrome => "com.google.Chrome",
            Browser::Edge => "com.microsoft.Edge",
            Browser::Brave => "com.brave.Browser",
            Browser::Vivaldi => "com.vivaldi.Vivaldi",
            Browser::Chromium => "org.chromium.Chromium",
            Browser::Firefox => "org.mozilla.firefox",
            Browser::Opera | Browser::Safari => return None,
        };
        let (value, forced) = preference(app, name)?;
        value
            .downcast::<CFBoolean>()
            .filter(|_| forced)
            .map(bool::from)
    }

    /// A preference as an app reads it, and whether a profile forces it.
    pub(super) fn preference(app: &str, name: &str) -> Option<(CFType, bool)> {
        let (app, name) = (CFString::new(app), CFString::new(name));
        // SAFETY: both strings live through the calls, and the value copied
        // is this function's to release, which the wrapper does.
        unsafe {
            let value =
                CFPreferencesCopyAppValue(name.as_concrete_TypeRef(), app.as_concrete_TypeRef());
            if value.is_null() {
                return None;
            }
            let forced = CFPreferencesAppValueIsForced(
                name.as_concrete_TypeRef(),
                app.as_concrete_TypeRef(),
            );
            Some((CFType::wrap_under_create_rule(value), forced != 0))
        }
    }
}

#[cfg(not(any(windows, target_os = "macos")))]
mod os {
    pub(super) fn policy(_: crate::Browser, _: &str) -> Option<bool> {
        None
    }
}

// Both read this computer's own policies, which Linux keeps in files: those
// are tested in src/tests.rs.
#[cfg(all(test, any(windows, target_os = "macos")))]
mod tests {
    use super::*;

    /// A setting the person has, which no profile forces, isn't a policy.
    #[cfg(target_os = "macos")]
    #[test]
    fn only_what_a_profile_forces_is_a_policy_on_a_mac() {
        // Every app reads the person's language here; nothing is written.
        let (_, forced) = os::preference("com.passbundle.no-such-app", "AppleLocale").unwrap();
        assert!(!forced);
        assert!(os::preference("com.passbundle.no-such-app", "PasswordManagerEnabled").is_none());
    }

    /// CI sets these in a fresh Windows computer's registry first
    /// (.github/workflows/ci.yml), and sets PB_REAL_POLICIES.
    #[cfg(windows)]
    #[test]
    fn reads_this_computers_own_policies() {
        if std::env::var_os("PB_REAL_POLICIES").is_none() {
            eprintln!("PB_REAL_POLICIES isn't set; skipping (CI sets real policies for it).");
            return;
        }
        assert_eq!(
            os::policy(Browser::Chrome, "PasswordManagerEnabled"),
            Some(false)
        );
        assert_eq!(
            os::policy(Browser::Edge, "PasswordManagerEnabled"),
            Some(true)
        );
        assert_eq!(os::policy(Browser::Brave, "PasswordManagerEnabled"), None);
        assert_eq!(
            os::policy(Browser::Firefox, "OfferToSaveLogins"),
            Some(false)
        );
        assert_eq!(os::policy(Browser::Firefox, "PasswordManagerEnabled"), None);
    }
}
