//! An account's side of getting back in (getting_back.rs; DESIGN.md in the
//! meta repo, "A lost second step (D47.4)" and "Finishing"): the lost second
//! step's steps, which go on the password sign-in waiting for its second
//! step, with its master password's proof; signing in after its wait, with
//! the master password typed again; and the sign-in a finished recovery
//! ends in.

use serde_json::Value;

use super::{App, Step};
use crate::error::{Error, Result};
use crate::kdf::Prelogin;
use crate::server::{LostNext, LostSignIn, Server, Session, SignIn};
use crate::store::Settings;

/// Where a lost second step's step got to: a sign-in (an account without
/// two-step login just signs in, and the end of the wait is a sign-in), or
/// a step of its request, the server's whole answer with its
/// `KeykeeperRecovery`, for getting_back.rs to read.
pub(crate) enum Lost {
    Step(Step),
    Stage(Value),
}

impl App {
    /// "I lost my second step", from the two-step screen of the password
    /// sign-in waiting for its second step: its request again with
    /// `keykeeperLostSecondStep=start` and none of two-step login's fields.
    /// The sign-in keeps waiting, for the email's code (or another way).
    pub(crate) fn lost_second_step_start(&mut self) -> Result<Lost> {
        self.lost_second_step_send(&[("keykeeperLostSecondStep", "start")])
    }

    /// The email's code for a lost second step's request, on the same
    /// password sign-in: its id, this device's token, and the code, or no
    /// code, which sends another.
    pub(crate) fn lost_second_step_email(
        &mut self,
        id: &str,
        token: &str,
        code: &str,
    ) -> Result<Lost> {
        let mut fields = vec![
            ("keykeeperRecoveryId", id),
            ("keykeeperRecoveryToken", token),
        ];
        if !code.is_empty() {
            fields.push(("keykeeperRecoveryEmailCode", code));
        }
        self.lost_second_step_send(&fields)
    }

    fn lost_second_step_send(&mut self, fields: &[(&str, &str)]) -> Result<Lost> {
        let (Some(server), Some(pending)) = (&self.server, &mut self.pending) else {
            return Err(Error::Recovery(
                "Sign in with your master password first, then choose I lost my second step."
                    .into(),
            ));
        };
        match server.send_lost_second_step(pending, fields)? {
            LostNext::Stage(body) => Ok(Lost::Stage(body)),
            LostNext::Next(next) => self.next_step(Ok(*next)).map(Lost::Step),
        }
    }

    /// After a lost second step's wait (DESIGN.md, "A lost second step",
    /// "After the wait"): a sign-in to `server_url` with the master password,
    /// typed again, and the request's id and token, as this device
    /// (`identifier`, the one the request was made with). Before the wait's
    /// end, the waiting stage, and the sign-in is given up (nothing of the
    /// master password stays); after it, a password sign-in, whose
    /// `TwoFactorToken` is kept as this device's token, as `sign_in_as`
    /// keeps one.
    pub(crate) fn lost_second_step_finish(
        &mut self,
        server_url: &str,
        identifier: &str,
        email: &str,
        password: &str,
        fields: &[(&str, &str)],
    ) -> Result<Lost> {
        let server = Server::new(server_url, crate::server::Device::this_one(identifier))?;
        let prelogin = server.prelogin(email)?;
        self.lock();
        let entering = crate::pwned_passwords::Hash::of(password);
        let signed_in = server.sign_in_past_lost_second_step(&prelogin, email, password, fields)?;
        let signed_in = match signed_in {
            LostSignIn::Stage(body) => {
                self.cancel_sign_in();
                return Ok(Lost::Stage(body));
            }
            LostSignIn::SignIn(signed_in) => *signed_in,
        };
        self.entering_with = Some(entering);
        self.settings = Some(Settings {
            server: server_url.trim().trim_end_matches('/').to_owned(),
            email: crate::kdf::normalize_email(email),
            kdf: prelogin.kdf,
            kdf_iterations: prelogin.kdf_iterations,
            kdf_memory: prelogin.kdf_memory,
            kdf_parallelism: prelogin.kdf_parallelism,
            device_identifier: identifier.to_owned(),
        });
        self.server = Some(server);
        match signed_in {
            // Its end turned two-step login off: the sign-in opens the
            // authenticator app's setup, as sign-up's does, for the app's
            // "Add a second step".
            SignIn::Done(session) => self.signed_in_setting_up(session).map(Lost::Step),
            SignIn::NeedsTwoFactor(pending) | SignIn::NeedsApproval(pending) => {
                self.pending = Some(pending);
                self.waiting_step().map(Lost::Step)
            }
        }
    }

    /// The sign-in a finished recovery ends in (DESIGN.md, "Finishing"): this
    /// device, as the request was made from it (`identifier`), signed in to
    /// the account with its new master password, taken as a password
    /// sign-in's answer is (the session, its refresh token, its
    /// `TwoFactorToken` as this device's token, the vault synced and opened).
    /// An account already here is signed in again in its own folder: its PIN
    /// goes, as a new master password's does (personal.rs), and the leaked
    /// passwords' check of the new one is kept for this account (`unchecked`:
    /// asked at its next unlock, from this sign-in's own). A request that
    /// ended with two-step login off (`two_step_off`) opens the
    /// authenticator app's setup, as sign-up's sign-in does.
    pub(crate) fn recovered(
        &mut self,
        server: Server,
        settings: Settings,
        session: Box<Session>,
        unchecked: bool,
        entering: crate::pwned_passwords::Hash,
        two_step_off: bool,
    ) -> Result<Step> {
        self.lock();
        self.settings = Some(settings);
        self.server = Some(server);
        crate::pin::forget_for_new_master_password(&self.store);
        self.set_check_state(crate::store::MasterPasswordCheck {
            unchecked,
            leaked: false,
        });
        self.entering_with = Some(entering);
        if two_step_off {
            self.signed_in_setting_up(*session)
        } else {
            self.signed_in(*session)
        }
    }

    /// `signed_in`, with the authenticator app's setup opened from its
    /// master password's hash (personal.rs, `authenticator_start`), as
    /// sign-up's sign-in opens it: after a recovery that turned two-step
    /// login off. A sign-in that fails leaves no setup waiting for the next.
    fn signed_in_setting_up(&mut self, session: Session) -> Result<Step> {
        self.setup_after_signup_step();
        let step = self.signed_in(session);
        if step.is_err() {
            self.two_step_setup_done();
        }
        step
    }

    /// The account's settings for a recovery's sign-in: the server and
    /// email it's for, the KDF settings it keeps, and the request's device.
    pub(crate) fn recovered_settings(
        server: &str,
        email: &str,
        prelogin: &Prelogin,
        identifier: &str,
    ) -> Settings {
        Settings {
            server: server.to_owned(),
            email: email.to_owned(),
            kdf: prelogin.kdf,
            kdf_iterations: prelogin.kdf_iterations,
            kdf_memory: prelogin.kdf_memory,
            kdf_parallelism: prelogin.kdf_parallelism,
            device_identifier: identifier.to_owned(),
        }
    }

    /// The token this device keeps for the account at this server and email
    /// (`Secret::DeviceToken`), for the tests' checks.
    #[cfg(test)]
    pub(crate) fn kept_device_token(&self, server: &str, email: &str) -> Option<String> {
        self.secrets
            .get_secret(crate::secrets::Secret::DeviceToken, server, email)
            .map(|t| t.to_string())
    }
}
