//! PassBundle's core: everything the apps do except draw the screen. The
//! design is docs/core.md in the meta repo (passbundle/Passbundle), with
//! test vectors in docs/vectors/core-v1.json (a copy is in tests/vectors).

// The core and the updater link the C runtime in on Windows, so PassBundle
// starts on a computer without the Visual C++ runtime (`.cargo/config.toml`,
// which a build from this folder takes). Rustdoc doesn't get those flags, and
// its builds make no program: `cfg(doc)` and `cfg(doctest)` are left out.
#[cfg(all(
    windows,
    target_env = "msvc",
    not(target_feature = "crt-static"),
    not(doc),
    not(doctest)
))]
compile_error!("build the core from its own folder, so it takes .cargo/config.toml: on Windows it links the C runtime in (+crt-static)");

mod access_lost;
pub mod accounts;
pub mod activity;
pub mod agent;
pub mod app;
pub mod asset_links;
pub mod autolock;
#[cfg(not(phone))]
pub mod browser_import;
pub mod change_password;
pub mod clipboard;
pub mod codes;
pub mod crypto;
pub mod csv;
pub mod device_approval;
pub mod device_signin;
pub mod error;
pub mod expiration;
pub mod export;
pub mod fill_rules;
pub mod generator;
pub mod generator_policy;
pub mod getting_back;
pub mod health;
pub mod history;
pub mod hybrid;
pub mod icons;
pub mod import;
pub mod kdf;
pub mod local;
pub mod lock_policy;
pub mod managed;
pub mod master_password_policy;
pub mod matching;
pub mod net;
pub mod new_device;
pub mod opened;
pub mod passkey;
pub mod passkey_ask_again;
pub mod password_rules;
pub mod pending_checks;
pub mod picked_icon;
pub mod pictures;
pub mod pin;
pub mod places;
pub mod plans;
pub mod push;
pub mod pwned_passwords;
pub mod qr;
pub mod recovery;
pub mod recovery_code;
pub mod remember_check;
pub mod restricted_types;
pub mod secrets;
pub mod security_key;
pub mod send;
pub mod server;
pub mod signup;
pub mod site_icons;
pub mod sso;
pub mod store;
pub mod synced_settings;
pub mod templates;
pub mod totp;
pub mod two_step;
pub mod two_step_nudge;
#[cfg(not(phone))]
pub mod updates;
pub mod user_key_signing;
pub mod vault;

#[cfg(target_os = "android")]
pub mod android;
#[cfg(feature = "ffi")]
pub mod ffi;

#[cfg(test)]
mod vectors;

pub use error::{Error, Result};

/// The brand, from ../brand/brand.json.
pub mod brand {
    include!(concat!(env!("OUT_DIR"), "/brand.rs"));
}

/// This core's version.
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
