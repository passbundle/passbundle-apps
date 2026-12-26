//! The accounts' side of getting back in (getting_back.rs; DESIGN.md in the
//! meta repo, "Getting back into a personal account"): which device
//! identifier a request is made with (the account's own here, or this
//! install's, as a sign-in has it), a lost second step's steps on the
//! password sign-in waiting for its second step, and the sign-ins each path
//! ends in, routed as any sign-in is (`route`): to the account here already,
//! or a new one. Every call sweeps what's kept first.

use serde_json::{json, Value};
use zeroize::Zeroizing;

use super::{as_kept, Accounts};
use crate::app::{App, Lost, Step};
use crate::error::{Error, Result};
use crate::getting_back::{Finished, For, GettingBack, NOTHING_KEPT};
use crate::security_key::{KeyAnswer, SecurityKeyRequest};

/// Where a step that can end in a sign-in got to: a stage of the request
/// (getting_back.rs's answer, for the screens), or where the sign-in got to.
#[derive(Debug)]
pub enum Came {
    Stage(Value),
    Step(Step),
}

/// Signing in is what a lost second step's steps go on.
const SIGN_IN_FIRST: &str =
    "Sign in with your master password first, then choose I lost my second step.";

impl Accounts {
    /// Which request a server and email are, from this device: the
    /// account's device identifier if it's here, else this install's.
    fn recovery_for(&self, server: &str, email: &str) -> For {
        let (server, email) = as_kept(server, email);
        let device = self
            .list
            .iter()
            .find(|a| a.account() == Some((server.as_str(), email.as_str())))
            .map(App::device_identifier)
            .unwrap_or_else(|| self.install.clone());
        For {
            server,
            email,
            device,
        }
    }

    /// The recovery code's first step (`GettingBack::start`), for the account
    /// at `server` with `email`, on this device.
    pub fn recovery_start(
        &mut self,
        server: &str,
        email: &str,
        words: &str,
        lost: bool,
    ) -> Result<Value> {
        let to = self.recovery_for(server, email);
        self.getting_back.start(to, words, lost)
    }

    /// The second step that counts (`GettingBack::second_step`).
    pub fn recovery_second_step(&mut self, provider: u8, token: &str) -> Result<Value> {
        self.getting_back.second_step(provider, token)
    }

    /// "I lost my second step too" (`GettingBack::lost_second_step`).
    pub fn recovery_lost_second_step(&mut self) -> Result<Value> {
        self.getting_back.lost_second_step()
    }

    /// The security key request for the second step
    /// (`GettingBack::key_request`): None once it's ready, or the stage the
    /// request got to instead.
    pub fn recovery_key_request(&mut self) -> Result<Option<Value>> {
        self.getting_back.key_request()
    }

    /// The security key request made, for the key to sign.
    pub fn recovery_key_pending(&self) -> Result<SecurityKeyRequest> {
        self.getting_back.key_pending()
    }

    /// The security key's answer, sent as the second step.
    pub fn recovery_key_answer(
        &mut self,
        request: &SecurityKeyRequest,
        answer: &KeyAnswer,
    ) -> Result<Value> {
        self.getting_back.key_answer(request, answer)
    }

    /// The email's code (step 4): on the recovery code's grant, or on the
    /// password grant of a lost second step, which the account's waiting
    /// sign-in sends with its master password's proof. Once its wait
    /// starts, that sign-in is given up: nothing of the master password is
    /// kept while it waits, and it's typed again at the end.
    pub fn recovery_email_code(&mut self, code: &str) -> Result<Came> {
        let Some(app_id) = self.getting_back.password_app().map(str::to_owned) else {
            return self.getting_back.email_code(code).map(Came::Stage);
        };
        self.getting_back.kept.sweep();
        let code = GettingBack::typed_code(code)?;
        let (id, token) = self.getting_back.password_request()?;
        let Some(app) = self.app_kept(&app_id) else {
            self.getting_back.sign_in_given_up(&app_id);
            return Err(Error::Recovery(SIGN_IN_FIRST.into()));
        };
        let to = For {
            server: app.account().map(|a| a.0.to_owned()).unwrap_or_default(),
            email: app.account().map(|a| a.1.to_owned()).unwrap_or_default(),
            device: app.device_identifier(),
        };
        match app.lost_second_step_email(&id, &token, &code) {
            Ok(Lost::Stage(body)) => {
                let answer = self.getting_back.took_password_stage(&app_id, to, body)?;
                if answer["stage"] == "waiting" && self.signing_in.as_deref() == Some(&app_id) {
                    self.cancel_sign_in();
                }
                Ok(Came::Stage(answer))
            }
            Ok(Lost::Step(step)) => self.after(&app_id, Ok(step)).map(Came::Step),
            Err(e) => Err(self.getting_back.password_refused(e)),
        }
    }

    /// The request kept here for this server and email
    /// (`GettingBack::kept`).
    pub fn recovery_kept(&mut self, server: &str, email: &str) -> Value {
        self.getting_back.kept(server, email)
    }

    /// Every request kept here (`GettingBack::kept_all`).
    pub fn recovery_kept_all(&mut self) -> Value {
        self.getting_back.kept_all()
    }

    /// How the request kept for this server and email stands
    /// (`GettingBack::status`).
    pub fn recovery_status(&mut self, server: &str, email: &str) -> Result<Value> {
        self.getting_back.status(server, email)
    }

    /// Start again: forgets the request kept for this server and email,
    /// and its steps in memory.
    pub fn recovery_forget(&mut self, server: &str, email: &str) {
        let (server, email) = as_kept(server, email);
        self.getting_back.forget(&server, &email);
    }

    /// Coming back after the wait (`GettingBack::release`).
    pub fn recovery_release(&mut self, server: &str, email: &str, words: &str) -> Result<Value> {
        self.getting_back.release(server, email, words)
    }

    /// The new master password (`GettingBack::new_password`).
    pub fn recovery_new_password(&mut self, password: &str) -> Result<()> {
        self.getting_back.new_password(password)
    }

    /// The new recovery code for the finishing screens
    /// (`GettingBack::new_code`); Settings' own is `App::recovery_new_code`.
    pub fn recovery_new_sheet(&mut self) -> Result<Zeroizing<String>> {
        self.getting_back.new_code()
    }

    /// The finish (`GettingBack::finish`), and the sign-in it ends in: to
    /// the account here already, or a new one, which joins the others (up to
    /// `MOST`, checked before anything is sent). Saved but not signed in
    /// here (single sign-on, a two-step rule's setup session, a sign-in this
    /// device couldn't keep), or refused, is the answer for the screens.
    pub fn recovery_finish(&mut self) -> Result<Came> {
        let Some(to) = self.getting_back.finishing_for().cloned() else {
            return Err(Error::Recovery(
                "Type your recovery code again to open your vault first.".into(),
            ));
        };
        // Before the finish is sent: a sign-in this device can't take (five
        // accounts here already) would leave it saved with nowhere to go.
        // The new sheet was shown, and isn't saved (RW-R1).
        let id = match self.route(&to.server, &to.email) {
            Ok(id) => id,
            Err(e) => return Ok(Came::Stage(crate::getting_back::finish_refused(e, false))),
        };
        // A request that ends with two-step login off: the sign-in opens
        // the authenticator app's setup, as sign-up's does, for the app's
        // "Add a second step" (DESIGN.md, "Using it", step 3: "the person
        // sets it up again after"). What's kept says so until the finish.
        let ends_two_step = self
            .getting_back
            .kept
            .find(&to.server, &to.email)
            .is_some_and(|l| l.ends_two_step);
        let signed_in = match self.getting_back.finish()? {
            Finished::Answer(answer) => return Ok(Came::Stage(answer)),
            Finished::SignedIn(signed_in) => *signed_in,
        };
        let crate::getting_back::SignedIn {
            session,
            server,
            to,
            prelogin,
            unchecked,
            entering,
        } = signed_in;
        self.give_up_others(&id);
        let settings = App::recovered_settings(&to.server, &to.email, &prelogin, &to.device);
        let signed_in = self.app(&id).expect("routed to one").recovered(
            server,
            settings,
            session,
            unchecked,
            entering,
            ends_two_step,
        );
        match self.after(&id, signed_in) {
            Ok(step) => Ok(Came::Step(step)),
            // Saved on the server: the person signs in with the new master
            // password.
            Err(e) => Ok(Came::Stage(json!({
                "ok": false,
                "saved": true,
                "error": e.to_string(),
                "offline": e.offline(),
            }))),
        }
    }

    /// Leaves the steps and the finishing screens (`GettingBack::leave`).
    pub fn recovery_leave(&mut self) {
        self.getting_back.leave();
    }

    /// "I lost my second step" (DESIGN.md, "A lost second step (D47.4)"),
    /// on the password sign-in waiting for its second step: its email stage,
    /// whose request is kept by the account's server and email, or, for an
    /// account without two-step login, where the sign-in got to. A newer
    /// request replaces any in memory. A refusal (Strict, a server that sends
    /// no email, a two-step rule) leaves the sign-in waiting, for another way.
    pub fn lost_second_step_start(&mut self) -> Result<Came> {
        self.getting_back.kept.sweep();
        let id = self
            .signing_in
            .clone()
            .ok_or(Error::Recovery(SIGN_IN_FIRST.into()))?;
        let app = self
            .app_kept(&id)
            .ok_or(Error::Recovery(SIGN_IN_FIRST.into()))?;
        let to = For {
            server: app.account().map(|a| a.0.to_owned()).unwrap_or_default(),
            email: app.account().map(|a| a.1.to_owned()).unwrap_or_default(),
            device: app.device_identifier(),
        };
        match app.lost_second_step_start()? {
            Lost::Stage(body) => {
                self.getting_back.leave();
                self.getting_back
                    .took_password_stage(&id, to, body)
                    .map(Came::Stage)
            }
            Lost::Step(step) => self.after(&id, Ok(step)).map(Came::Step),
        }
    }

    /// After a lost second step's wait (DESIGN.md, "A lost second step",
    /// "After the wait"): the password grant with the master password, typed
    /// again, and the request kept for this server and email, from the
    /// device it was made on. Before the end, the waiting stage again, and
    /// the sign-in is given up; after it, a sign-in, routed as any is, and
    /// the request is forgotten (`promote`, as at any sign-in). A refusal
    /// that ends it (canceled, ended, email stopped), or a setup session
    /// that came after its finish, forgets it too.
    pub fn lost_second_step_finish(
        &mut self,
        server: &str,
        email: &str,
        password: &str,
    ) -> Result<Came> {
        self.getting_back.kept.sweep();
        let (kept_server, kept_email) = as_kept(server, email);
        let record = self
            .getting_back
            .kept
            .get(&kept_server, &kept_email)
            .ok_or(Error::Recovery(NOTHING_KEPT.into()))?;
        if record.kind != "second-step" {
            return Err(Error::Recovery(crate::getting_back::CODE_IS_WORDS.into()));
        }
        let id = self.route(server, email)?;
        self.give_up_others(&id);
        let fields = [
            ("keykeeperRecoveryId", record.id.as_str()),
            ("keykeeperRecoveryToken", record.token.as_str()),
        ];
        let sent = self
            .app(&id)
            .expect("routed to one")
            .lost_second_step_finish(
                &record.to.server,
                &record.to.device,
                email,
                password,
                &fields,
            );
        match sent {
            Ok(Lost::Stage(body)) => {
                self.signing_in = None;
                if id.is_empty() {
                    if let Some(adding) = self.adding.take() {
                        self.discard(adding);
                    }
                }
                self.getting_back
                    .took_waiting(&record, body)
                    .map(Came::Stage)
            }
            Ok(Lost::Step(step)) => self.after(&id, Ok(step)).map(Came::Step),
            Err(e) => {
                let finished = matches!(
                    e,
                    Error::SetUpTwoStepFirst { .. } | Error::LinkSsoFirst { .. }
                );
                if finished || crate::getting_back::ends(&e) {
                    self.getting_back.forget(&kept_server, &kept_email);
                }
                self.after(&id, Err(e)).map(Came::Step)
            }
        }
    }
}

#[cfg(test)]
impl Accounts {
    /// What's kept and in memory, for getting_back/tests.rs.
    pub(crate) fn getting_back(&mut self) -> &mut GettingBack {
        &mut self.getting_back
    }
}
