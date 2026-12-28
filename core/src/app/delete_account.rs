//! Deleting the account from the apps (DESIGN.md in the meta repo,
//! "Deleting an account (R6, decided)", "From a signed-in app or the web
//! vault", and "In our apps"): with the master password typed for it, which
//! the core checks against the vault first, so a wrong one never reaches the
//! server, then sends as the server's hash on upstream's `DELETE
//! /api/accounts`. The server deletes the account and everything that's its
//! own (every item, attachment, and Send; an organization's items stay with
//! it), and keeps it while the person is an organization's only owner.
//! Never with a session alone, a PIN, or biometrics.
//!
//! Signing this device out of it and removing everything of it kept here is
//! `Accounts::delete_account`'s, once the server said it's gone. Until then
//! nothing changes, here or on the server.

use std::fmt;

use serde_json::Value;
use zeroize::Zeroizing;

use super::App;
use crate::error::Error;
use crate::vault::Sync;

/// What passbundle-server answers while the person is the only owner of an
/// organization (`User::delete`, as upstream's).
const ONLY_OWNER: &str = "Can't delete last owner";

/// What it answers for a master password's hash that isn't the account's
/// (`PasswordOrOtpData::validate`).
const NOT_THE_PASSWORD: &str = "Invalid password";

/// Upstream's number for an organization's owner (`OrganizationData::role`).
const OWNER: i64 = 0;

/// Why the account wasn't deleted. Nothing changed, on the server or here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotDeleted {
    /// Before the server was asked (a wrong master password, a vault that
    /// isn't open), or its answer: offline, signed out, or its own words.
    Error(Error),
    /// The person is the only owner of an organization: the ones they own,
    /// by name, as the last sync has them, and the web vault's address,
    /// where they make someone else an owner or delete it.
    OnlyOwner {
        owns: Vec<String>,
        web_vault: String,
    },
    /// The account has no master password (an organization member who signs
    /// in only with single sign-on): the web vault's emailed link deletes it.
    NoMasterPassword { web_vault: String },
    /// The server didn't take the master password the vault here did: it was
    /// changed on another device since this one last synced.
    ChangedElsewhere,
}

impl From<Error> for NotDeleted {
    fn from(e: Error) -> Self {
        NotDeleted::Error(e)
    }
}

impl fmt::Display for NotDeleted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NotDeleted::Error(e) => write!(f, "{e}"),
            NotDeleted::OnlyOwner { owns, web_vault } => match owns.as_slice() {
                [one] => write!(
                    f,
                    "Your account wasn't deleted, because you're the only owner of {one}. In the web vault at {web_vault}, make someone else an owner there, or delete {one}, then try again."
                ),
                [] => write!(
                    f,
                    "Your account wasn't deleted, because an organization you own has no other owner. In the web vault at {web_vault}, make someone else an owner there, or delete the organization, then try again."
                ),
                several => write!(
                    f,
                    "Your account wasn't deleted, because an organization you own ({}) has no other owner. In the web vault at {web_vault}, make someone else an owner there, or delete the organization, then try again.",
                    either(several)
                ),
            },
            NotDeleted::NoMasterPassword { web_vault } => write!(
                f,
                "Your account has no master password, so it's deleted with a link sent to your email instead. Open the web vault at {web_vault}/#/recover-delete, enter your email, and follow the link."
            ),
            NotDeleted::ChangedElsewhere => write!(
                f,
                "Your server didn't take that master password. If you changed it on another device, sync, then try again with the new one."
            ),
        }
    }
}

/// Names as a choice: "Contoso or Fabrikam", "A, B, or C".
fn either(names: &[String]) -> String {
    match names {
        [] => String::new(),
        [one] => one.clone(),
        [a, b] => format!("{a} or {b}"),
        [rest @ .., last] => format!("{}, or {last}", rest.join(", ")),
    }
}

impl App {
    /// Deletes the account on its server, with its master password typed
    /// for it: checked against the open vault first (a wrong one is said
    /// here, and nothing is sent), then what waits for its organizations'
    /// event logs goes, as signing out sends it, and then the master
    /// password's hash on `DELETE /api/accounts`. An account without a
    /// master password is sent to the web vault instead, before anything is
    /// checked or sent. Nothing changes here: `Accounts::delete_account`
    /// signs out and removes it once this says it's gone.
    pub fn delete_account(&mut self, password: &str) -> Result<(), NotDeleted> {
        if self.vault.is_none() {
            return Err(Error::Refused("unlock PassBundle first").into());
        }
        let web_vault = self
            .server
            .as_ref()
            .map(|server| server.base().to_owned())
            .ok_or(Error::SignedOut)?;
        let text = self.store.sync().ok_or(Error::SignedOut)?;
        let kept: Value = serde_json::from_str(&text).unwrap_or_default();
        if no_master_password(&kept) {
            return Err(NotDeleted::NoMasterPassword { web_vault });
        }
        // A wrong master password is said here, and never reaches the server.
        self.check_master_password(password)?;
        let email = self.account().ok_or(Error::SignedOut)?.1.to_owned();
        let prelogin = self.settings.as_ref().ok_or(Error::SignedOut)?.prelogin();
        let kdf = crate::kdf::Kdf::from_prelogin(&prelogin)?;
        let hash = Zeroizing::new(
            crate::kdf::MasterKey::derive(password, &email, &kdf)?.login_hash(password),
        );
        // While its session still works: once the account is gone, so is
        // every way to send them (app/activity.rs).
        let _ = self.send_activity();
        let (Some(server), Some(session)) = (&self.server, self.session.as_mut()) else {
            return Err(Error::SignedOut.into());
        };
        match server.delete_account(session, &hash) {
            Ok(()) => Ok(()),
            Err(Error::Server(words)) if words == ONLY_OWNER => Err(NotDeleted::OnlyOwner {
                owns: owned(&text),
                web_vault,
            }),
            Err(Error::Server(words)) if words == NOT_THE_PASSWORD => {
                Err(NotDeleted::ChangedElsewhere)
            }
            Err(e) => Err(e.into()),
        }
    }
}

/// Whether the last sync says the account has no master password: the
/// server sends `userDecryption.masterPasswordUnlock` as null for one. A
/// server that doesn't send `userDecryption` at all says nothing either way.
pub(super) fn no_master_password(sync: &Value) -> bool {
    sync.get("userDecryption")
        .and_then(|d| d.get("masterPasswordUnlock"))
        .is_some_and(Value::is_null)
}

/// The organizations the person owns, by name, as the last sync has them.
fn owned(sync: &str) -> Vec<String> {
    Sync::from_json(sync)
        .map(|sync| {
            sync.profile
                .organizations
                .into_iter()
                .filter(|o| o.role == Some(OWNER))
                .map(|o| o.name)
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_only_owner_is_told_what_to_do_with_the_organizations_they_own() {
        let said = |owns: &[&str]| {
            NotDeleted::OnlyOwner {
                owns: owns.iter().map(|o| (*o).to_owned()).collect(),
                web_vault: "https://vault.example.test".into(),
            }
            .to_string()
        };
        assert_eq!(
            said(&["Contoso"]),
            "Your account wasn't deleted, because you're the only owner of Contoso. In the web vault at https://vault.example.test, make someone else an owner there, or delete Contoso, then try again."
        );
        assert_eq!(
            said(&["Contoso", "Fabrikam"]),
            "Your account wasn't deleted, because an organization you own (Contoso or Fabrikam) has no other owner. In the web vault at https://vault.example.test, make someone else an owner there, or delete the organization, then try again."
        );
        assert!(said(&["A", "B", "C"]).contains("(A, B, or C)"));
        assert!(said(&[]).contains("because an organization you own has no other owner."));
    }

    #[test]
    fn only_a_sync_that_says_so_means_no_master_password() {
        let sync = |decryption: Value| {
            let mut sync = serde_json::json!({ "profile": {} });
            if !decryption.is_null() {
                sync["userDecryption"] = decryption;
            }
            sync
        };
        let none = sync(serde_json::json!({ "masterPasswordUnlock": null }));
        assert!(no_master_password(&none));
        let one = sync(serde_json::json!({ "masterPasswordUnlock": { "salt": "a@b.test" } }));
        assert!(!no_master_password(&one));
        // An older server, which doesn't say.
        assert!(!no_master_password(&sync(Value::Null)));
        assert!(!no_master_password(&sync(serde_json::json!({}))));
    }
}
