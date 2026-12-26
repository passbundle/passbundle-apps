//! An organization's rules as our apps hold to them (DESIGN.md in the meta
//! repo, "Business rules in our apps"), against personal_tests.rs's stand-in
//! for the server: the master password policy at sign-in and unlock.

use super::personal_tests::{sample, server, vectors, StateOfServer, NEW, SERVER};
use super::*;
use crate::master_password_policy::WEAK;
use crate::secrets::MemorySecretStore;
use serde_json::{json, Value};

/// What the sample account's master password doesn't have: 40 characters.
const LONGER: &str = "Contoso asks more of your master password: it needs at least 40 characters. \
                      Set a new one before you go on.";
/// The same, where the master password typed isn't at hand.
const LONGER_LATER: &str =
    "Contoso asks more of your master password. A new one needs at least 40 \
                            characters. Set a new one before you go on.";

/// Contoso's master password policy, as the server's sync has it from now on.
fn policy(state: &StateOfServer, data: Value) {
    let sync = &mut state.lock().unwrap().sync;
    let org = sync["profile"]["organizations"][0]["id"].clone();
    let policy =
        json!([{ "id": "p1", "organizationId": org, "type": 1, "enabled": true, "data": data }]);
    sync["policies"] = policy;
}

fn enforced() -> Value {
    json!({ "minLength": 40, "enforceOnLogin": true })
}

/// Why the app asks for a new master password in the vault's place.
fn line(app: &App) -> Option<String> {
    app.recovery_flags().unwrap()["policyLine"]
        .as_str()
        .map(str::to_owned)
}

/// The sample account, signed in on a new device, once `before` had the
/// server's say.
fn signing_in(
    before: impl FnOnce(&StateOfServer),
    test: impl FnOnce(&mut App, &str, StateOfServer, &std::path::Path),
) {
    server(|state, folder| {
        before(&state);
        let v = vectors();
        let mut app = App::open(
            Store::new(&folder.0),
            Box::new(MemorySecretStore::default()),
        );
        let email = v["account"]["salt"].as_str().unwrap();
        let password = v["account"]["password"].as_str().unwrap();
        let step = app.sign_in(SERVER, email, password).unwrap();
        assert!(matches!(step, Step::Done | Step::TwoFactor(_)));
        test(&mut app, password, state, &folder.0);
    });
}

#[test]
fn a_weak_master_password_signs_in_and_is_then_asked_to_change() {
    signing_in(
        |state| policy(state, enforced()),
        |app, password, state, dir| {
            // Signed in, with the vault down and open.
            assert!(app.vault().is_some());
            assert_eq!(line(app).as_deref(), Some(LONGER));
            // Every unlock after it asks, offline too, and after a restart.
            app.lock();
            app.unlock(password).unwrap();
            assert_eq!(line(app).as_deref(), Some(LONGER));
            let mut again = App::open(Store::new(dir), Box::new(MemorySecretStore::default()));
            again.unlock(password).unwrap();
            assert_eq!(line(&again).as_deref(), Some(LONGER));
            // A new one that doesn't meet it isn't sent.
            state.lock().unwrap().sent.clear();
            assert_eq!(
                app.change_master_password(password, "Six purple marsupials share"),
                Err(NotChanged::from(Error::Recovery(
                    "Your organization requires at least 40 characters.".into()
                )))
            );
            assert!(state.lock().unwrap().sent.is_empty());
            // One that does ends it, here and at the next unlock.
            assert_eq!(
                app.change_master_password(password, NEW).unwrap(),
                Step::Done
            );
            assert_eq!(line(app), None);
            assert!(!dir.join(WEAK).exists());
            app.lock();
            app.unlock(NEW).unwrap();
            assert_eq!(line(app), None);
        },
    );
}

#[test]
fn a_policy_that_isnt_enforced_at_sign_in_or_is_met_asks_nothing() {
    for data in [
        json!({ "minLength": 40 }),
        json!({ "minLength": 40, "enforceOnLogin": false }),
        json!({ "minLength": 12, "requireNumbers": true, "requireLower": true, "enforceOnLogin": true }),
    ] {
        signing_in(
            |state| policy(state, data),
            |app, password, _, dir| {
                assert_eq!(line(app), None);
                app.lock();
                app.unlock(password).unwrap();
                assert_eq!(line(app), None);
                assert!(!dir.join(WEAK).exists());
            },
        );
    }
}

#[test]
fn a_policy_turned_on_since_asks_at_the_unlocks_sync_and_never_mid_session() {
    sample(|app, password, state| {
        policy(&state, enforced());
        // The vault was open already: the next unlock asks.
        app.sync().unwrap();
        assert_eq!(line(app), None);
        app.lock();
        app.unlock(password).unwrap();
        assert_eq!(line(app).as_deref(), Some(LONGER));
    });
    sample(|app, password, state| {
        app.lock();
        policy(&state, enforced());
        app.unlock(password).unwrap();
        assert_eq!(line(app), None);
        app.sync().unwrap();
        assert_eq!(line(app).as_deref(), Some(LONGER));
        // Turned off again, or the person left: the vault opens.
        state.lock().unwrap().sync["policies"] = json!([]);
        app.sync().unwrap();
        assert_eq!(line(app), None);
    });
    // Asking less by the unlock's sync than the kept one did.
    sample(|app, password, state| {
        policy(&state, enforced());
        app.sync().unwrap();
        app.lock();
        app.unlock(password).unwrap();
        assert_eq!(line(app).as_deref(), Some(LONGER));
        policy(&state, json!({ "minLength": 12, "enforceOnLogin": true }));
        app.sync().unwrap();
        assert_eq!(line(app), None);
    });
}

#[test]
fn a_pin_judges_nothing_but_doesnt_get_past_it() {
    sample(|app, password, state| {
        app.set_pin(password, "2580").unwrap();
        policy(&state, enforced());
        app.sync().unwrap();
        app.lock();
        // No master password to look at.
        app.unlock_with_pin("2580").unwrap();
        app.sync().unwrap();
        assert_eq!(line(app), None);
        app.lock();
        // Then one that doesn't meet it: every unlock asks until it's
        // changed, in what the policy asks, as this one can't be looked at.
        app.unlock(password).unwrap();
        assert_eq!(line(app).as_deref(), Some(LONGER));
        app.lock();
        app.unlock_with_pin("2580").unwrap();
        assert_eq!(line(app).as_deref(), Some(LONGER_LATER));
        let key = app.vault().unwrap().user_key().clone();
        app.lock();
        app.unlock_with_key(key).unwrap();
        assert_eq!(line(app).as_deref(), Some(LONGER_LATER));
    });
}

#[test]
fn changed_somewhere_else_it_no_longer_asks() {
    sample(|app, password, state| {
        policy(&state, enforced());
        app.sync().unwrap();
        app.lock();
        app.unlock(password).unwrap();
        assert!(line(app).is_some());
        let key = app.vault().unwrap().user_key().clone();
        app.lock();
        // A new master password wraps the same key anew (here, with other
        // words): this device is let back in by another one's approval.
        let settings = app.settings.as_ref().unwrap();
        let kdf = crate::kdf::Kdf::from_prelogin(&settings.prelogin()).unwrap();
        let master = crate::kdf::MasterKey::derive(NEW, &settings.email, &kdf).unwrap();
        let mut sync = app.kept_profile().unwrap();
        sync["profile"]["key"] = master.stretch().encrypt(&key.to_bytes()).to_string().into();
        app.store.save_sync(&sync.to_string()).unwrap();
        app.unlock_with_key(key).unwrap();
        assert_eq!(line(app), None);
    });
}

#[test]
fn it_waits_for_the_second_step_and_leaves_nothing_when_that_fails() {
    signing_in(
        |state| {
            policy(state, enforced());
            state.lock().unwrap().second = true;
        },
        |app, _, state, _| {
            assert!(app.signing_in());
            assert!(app.entering_with.is_some());
            state.lock().unwrap().second = false;
            assert_eq!(app.finish_sign_in(0, "123456", false).unwrap(), Step::Done);
            assert_eq!(line(app).as_deref(), Some(LONGER));
            assert!(app.measured.is_none());
            app.lock();
            assert!(app.policy_line.is_none());
        },
    );
    signing_in(
        |state| state.lock().unwrap().second = true,
        |app, _, _, _| {
            app.cancel_sign_in();
            assert!(app.entering_with.is_none() && app.measured.is_none());
        },
    );
}

#[test]
fn whats_kept_of_it_says_nothing_of_the_master_password_and_goes_at_sign_out() {
    signing_in(
        |state| policy(state, enforced()),
        |app, _, state, dir| {
            let key = state.lock().unwrap().sync["profile"]["key"].clone();
            assert_eq!(
                std::fs::read_to_string(dir.join(WEAK)).unwrap(),
                crate::pin::made_for(key.as_str().unwrap())
            );
            app.sign_out();
            assert!(!dir.join(WEAK).exists());
        },
    );
}
