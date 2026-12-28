//! The core against a real PassBundle server (tools/test-server.sh), with
//! real keys throughout: signing up an account the way an app would, signing
//! in (with a wrong password, and with two-step login: an authenticator app,
//! a recovery code, and a security key), sync, saving, editing, refusing an
//! edit to a stale copy, trash, refreshing the session, and an
//! organization's items. Set PB_TEST_SERVER to the server's URL; without it,
//! these tests say so and pass, unless PB_TEST_SERVERS_REQUIRED is set (CI's
//! "Core against a real server" sets it, as it starts every server named
//! here): then each fails, naming the variable that's missing, so a server
//! that didn't start can't pass for one that was tested. The security key
//! test (with the test-hooks feature, for its software key) needs a server
//! named localhost, since WebAuthn takes only a domain:
//! PB_TEST_SERVER_LOCALHOST. The new-device
//! check's test needs a server with the check on, which the others have
//! off (they sign in on new devices throughout): PB_TEST_SERVER_NEW_DEVICE
//! (`NEW_DEVICE_CHECK=true tools/test-server.sh ...`). The test of new
//! accounts where they aren't open needs a server that takes none,
//! PB_TEST_SERVER_CLOSED (`SIGNUPS_ALLOWED=false INVITATIONS_ALLOWED=false
//! tools/test-server.sh ...`), and one that takes them only from this
//! file's addresses, PB_TEST_SERVER_SOME_ADDRESSES
//! (`SIGNUPS_DOMAINS_WHITELIST=core.example.test tools/test-server.sh ...`).
//! The tests of a server without room for files need one with 64 KB for an
//! account's attachments and its Sends' files, PB_TEST_SERVER_LITTLE_ROOM
//! (`USER_ATTACHMENT_LIMIT=64 USER_SEND_LIMIT=64 tools/test-server.sh ...`),
//! and the tests of what a Free account hears and sees where plans are
//! enforced one that enforces them, PB_TEST_SERVER_PLANS
//! (`PLANS_ENFORCED=true tools/test-server.sh ...`). Single sign-on's tests
//! (`sso_`) need the stand-in for Microsoft Entra ID from the meta repo's
//! API tests (e2e/entra-standin.mjs), PB_TEST_ENTRA, and a server whose
//! single sign-on goes to it, PB_TEST_SERVER_SSO
//! (`SSO_ENTRA_AUTHORITY=<PB_TEST_ENTRA> tools/test-server.sh ...`).

use base64::{engine::general_purpose::STANDARD, Engine};
use passbundle_core::app::{App, State, Step};
use passbundle_core::crypto::{PrivateKey, SymmetricKey};
use passbundle_core::hybrid::{wrap_key, HybridKey, Purpose};
use passbundle_core::kdf::{Kdf, MasterKey};
use passbundle_core::secrets::MemorySecretStore;
use passbundle_core::server::{Device, Server, Session, SignIn, TwoFactor};
use passbundle_core::store::Store;
use passbundle_core::totp::Totp;
use passbundle_core::vault::{Field, ItemDraft, ItemKind, Vault};
use passbundle_core::Error;
use serde_json::json;
use zeroize::Zeroizing;

const PASSWORD: &str = "correct horse battery staple 2";

/// The test server's URL in the variable `name`, or None for a test to skip
/// `what`, said on stderr. Where PB_TEST_SERVERS_REQUIRED is set (CI's job
/// that starts every server these tests use), a missing one fails the test
/// instead: a setup step that broke would otherwise let it pass having tested
/// nothing.
fn test_server(name: &str, what: &str) -> Option<String> {
    if let Ok(url) = std::env::var(name) {
        return Some(url);
    }
    let required = std::env::var_os("PB_TEST_SERVERS_REQUIRED").is_some_and(|v| !v.is_empty());
    assert!(
        !required,
        "{name} isn't set, and PB_TEST_SERVERS_REQUIRED says this run starts every test server: the step that should have set it didn't, so {what} would have tested nothing."
    );
    eprintln!("{name} isn't set; skipping {what}.");
    None
}

fn server() -> Option<Server> {
    let url = test_server(
        "PB_TEST_SERVER",
        "the server tests (tools/test-server.sh starts one)",
    )?;
    Some(Server::new(&url, Device::this_one(&Device::new_identifier())).unwrap())
}

fn new_email(prefix: &str) -> String {
    format!(
        "{prefix}-{}@core.example.test",
        &uuid::Uuid::new_v4().to_string()[..8]
    )
}

#[path = "support/attachment.rs"]
mod attachment;
#[path = "support/losing_proxy.rs"]
mod losing_proxy;
#[path = "support/sign_up.rs"]
mod support;

fn sign_up(server: &Server, email: &str) {
    support::sign_up(server, email, PASSWORD);
}

fn sign_in(server: &Server, email: &str) -> Session {
    match server.sign_in(email, PASSWORD).unwrap() {
        SignIn::Done(session) => session,
        SignIn::NeedsTwoFactor(_) => panic!("unexpected two-step login"),
        SignIn::NeedsApproval(_) => panic!("unexpected new-device check"),
    }
}

fn open(server: &Server, session: &mut Session) -> Vault {
    let (sync, _) = server.sync(session).unwrap();
    Vault::open(&sync, session.user_key().clone()).unwrap()
}

fn secret(text: &str) -> Option<Zeroizing<String>> {
    Some(Zeroizing::new(text.to_owned()))
}

#[test]
fn signs_in_syncs_saves_edits_and_trashes() {
    let Some(server) = server() else { return };
    let email = new_email("items");
    sign_up(&server, &email);

    assert_eq!(
        server.sign_in(&email, "not the password").err(),
        Some(Error::WrongSignIn)
    );
    // An email with no account is said the same: never which emails have one.
    assert_eq!(
        server
            .sign_in(&new_email("nobody"), "not the password")
            .err(),
        Some(Error::WrongSignIn)
    );
    // The email as typed: the core trims and lowercases it.
    let mut session = match server
        .sign_in(&format!("  {}", email.to_uppercase()), PASSWORD)
        .unwrap()
    {
        SignIn::Done(session) => session,
        SignIn::NeedsTwoFactor(_) => panic!("unexpected two-step login"),
        SignIn::NeedsApproval(_) => panic!("unexpected new-device check"),
    };
    assert!(open(&server, &mut session).items.is_empty());

    let vault = open(&server, &mut session);
    let draft = ItemDraft {
        name: "Example Mail".into(),
        username: Some("ana@example.test".into()),
        password: secret("not-a-real-password-1"),
        totp: secret("JBSWY3DPEHPK3PXP"),
        notes: secret("Recovery codes are in the safe."),
        uris: vec!["https://mail.example.test".into()],
        fields: vec![Field {
            name: "PIN".into(),
            value: Zeroizing::new("8642".into()),
            hidden: true,
            boolean: false,
        }],
        favorite: true,
        ..ItemDraft::default()
    };
    server
        .save_item(
            &mut session,
            None,
            vault.encrypt_item(&draft, None).unwrap(),
            &[],
        )
        .unwrap();

    let vault = open(&server, &mut session);
    assert_eq!(vault.items.len(), 1);
    let item = &vault.items[0];
    assert_eq!(item.name, "Example Mail");
    assert_eq!(item.username.as_deref(), Some("ana@example.test"));
    assert_eq!(
        item.password.as_deref().map(String::as_str),
        Some("not-a-real-password-1")
    );
    assert_eq!(
        item.totp.as_deref().map(String::as_str),
        Some("JBSWY3DPEHPK3PXP")
    );
    assert_eq!(
        item.notes.as_deref().map(String::as_str),
        Some("Recovery codes are in the safe.")
    );
    assert_eq!(item.uris, ["https://mail.example.test"]);
    assert!(item.favorite);
    assert_eq!(
        (
            item.fields[0].name.as_str(),
            item.fields[0].value.as_str(),
            item.fields[0].hidden
        ),
        ("PIN", "8642", true)
    );

    // An edit names the revision it changed, so a stale copy can't overwrite
    // it. The server allows two seconds of difference, so the edit comes later.
    std::thread::sleep(std::time::Duration::from_millis(2100));
    let mut edited = ItemDraft::of(item);
    edited.password = secret("not-a-real-password-2");
    server
        .save_item(
            &mut session,
            Some(&item.id),
            vault.encrypt_item(&edited, Some(item)).unwrap(),
            &[],
        )
        .unwrap();
    let mut stale = ItemDraft::of(item);
    stale.password = secret("from-a-stale-copy");
    let refused = server.save_item(
        &mut session,
        Some(&item.id),
        vault.encrypt_item(&stale, Some(item)).unwrap(),
        &[],
    );
    assert!(matches!(refused, Err(Error::Server(_))), "{refused:?}");

    let vault = open(&server, &mut session);
    assert_eq!(
        vault.items[0].password.as_deref().map(String::as_str),
        Some("not-a-real-password-2")
    );

    server.trash_item(&mut session, &vault.items[0].id).unwrap();
    // An expired access token is refreshed on the way.
    session.expires_at = 0;
    let vault = open(&server, &mut session);
    assert!(vault.items[0].deleted);
    assert!(vault.search("").is_empty());
}

#[test]
fn an_organizations_items_open_with_its_key() {
    let Some(server) = server() else { return };
    let email = new_email("org");
    sign_up(&server, &email);
    let mut session = sign_in(&server, &email);
    let vault = open(&server, &mut session);

    // A new organization, as an app makes one: its id, its key wrapped to
    // the owner's quantum-safe key (`pq1.`), its own key pairs, and a first
    // collection. The vault opens its items from that wrap.
    let org_key = SymmetricKey::generate();
    let org_private = PrivateKey::generate().unwrap();
    // Its id, its quantum-safe key pair, and its key wrapped to the owner's
    // quantum-safe key for that id, as an app makes them.
    let org_id = uuid::Uuid::new_v4().to_string();
    let org_hybrid = HybridKey::generate();
    let created = server
        .raw(
            &mut session,
            "POST",
            "/api/organizations",
            Some(json!({
                "name": "Contoso",
                "billingEmail": email,
                "collectionName": org_key.encrypt_str("IT").to_string(),
                "keykeeperId": &org_id,
                "key": wrap_key(
                    vault.hybrid_public_key().unwrap(),
                    Purpose::OrganizationKey,
                    &[org_id.as_str(), vault.user_id.as_str()],
                    &org_key,
                )
                .unwrap(),
                "keys": {
                    "publicKey": STANDARD.encode(org_private.public_key_der()),
                    "encryptedPrivateKey": org_key.encrypt(&org_private.to_pkcs8_der()).to_string(),
                },
                "keykeeperKemPublicKey": org_hybrid.public_key_base64(),
                "keykeeperKemPrivateKey": org_hybrid.seal_private_form(&org_key).to_string(),
                "planType": 0,
            })),
        )
        .unwrap();
    // The server keeps the id the app made.
    assert_eq!(created["id"].as_str(), Some(org_id.as_str()));

    let vault = open(&server, &mut session);
    assert_eq!(vault.organizations[&org_id], "Contoso");
    let (collection_id, collection_name) = vault.collections.iter().next().unwrap();
    assert_eq!(collection_name, "IT");
    let draft = ItemDraft {
        name: "Office Wi-Fi".into(),
        password: secret("not-a-real-password-3"),
        organization_id: Some(org_id.clone()),
        ..ItemDraft::default()
    };
    server
        .save_item(
            &mut session,
            None,
            vault.encrypt_item(&draft, None).unwrap(),
            std::slice::from_ref(collection_id),
        )
        .unwrap();

    let vault = open(&server, &mut session);
    let item = &vault.items[0];
    assert_eq!(item.name, "Office Wi-Fi");
    assert_eq!(item.organization_id.as_deref(), Some(org_id.as_str()));
    assert_eq!(item.collection_ids, std::slice::from_ref(collection_id));
    assert_eq!(
        item.password.as_deref().map(String::as_str),
        Some("not-a-real-password-3")
    );
    assert!(vault.damaged.is_empty());
}

#[test]
fn two_step_login_with_an_authenticator_app() {
    let Some(server) = server() else { return };
    let email = new_email("two-step");
    sign_up(&server, &email);
    let mut session = sign_in(&server, &email);
    let totp = turn_on_authenticator(&server, &mut session, &email);
    let now = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    };

    let SignIn::NeedsTwoFactor(mut pending) = server.sign_in(&email, PASSWORD).unwrap() else {
        panic!("two-step login should be asked for");
    };
    assert!(
        pending.offer.providers.contains(&0),
        "{:?}",
        pending.offer.providers
    );
    let wrong = TwoFactor {
        provider: 0,
        code: "000000".into(),
        remember: false,
    };
    assert_eq!(
        server.finish_sign_in(&mut pending, &wrong).err(),
        Some(Error::WrongCode)
    );
    // The same waiting sign-in takes the right code: no second KDF. A code from
    // the next window, so it isn't the one used to turn two-step login on.
    std::thread::sleep(std::time::Duration::from_secs(totp.seconds_left(now()) + 1));
    let right = TwoFactor {
        provider: 0,
        code: totp.code_at(now()),
        remember: false,
    };
    let mut session = server.finish_sign_in(&mut pending, &right).unwrap();
    assert!(open(&server, &mut session).items.is_empty());
}

fn master_hash(email: &str) -> String {
    MasterKey::derive(
        PASSWORD,
        email,
        &Kdf::Pbkdf2 {
            iterations: 600_000,
        },
    )
    .unwrap()
    .login_hash(PASSWORD)
}

/// Turns on an authenticator app for the account, as the web vault does:
/// the server makes the secret and a user verification token for it with the
/// master password, then takes a code from it with the token (Vaultwarden
/// 1.37.5's flow). The secret, for its codes.
fn turn_on_authenticator(server: &Server, session: &mut Session, email: &str) -> Totp {
    let made = server
        .raw(
            session,
            "POST",
            "/api/two-factor/get-authenticator",
            Some(json!({ "masterPasswordHash": master_hash(email) })),
        )
        .unwrap();
    let key = made["authenticator"]["key"].as_str().unwrap().to_owned();
    let token = made["userVerificationToken"].as_str().unwrap().to_owned();
    let totp = Totp::parse(&key).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    server
        .raw(
            session,
            "POST",
            "/api/two-factor/authenticator",
            Some(json!({ "key": key, "token": totp.code_at(now), "userVerificationToken": token })),
        )
        .unwrap();
    totp
}

/// An app of its own on a folder of its own, not signed in.
fn new_app() -> App {
    let dir = std::env::temp_dir().join(format!("pb-core-app-{}", uuid::Uuid::new_v4().simple()));
    App::open(Store::new(&dir), Box::new(MemorySecretStore::default()))
}

#[test]
fn a_recovery_code_signs_in_and_turns_two_step_login_off() {
    let Some(server) = server() else { return };
    let url = std::env::var("PB_TEST_SERVER").unwrap();
    let email = new_email("recovery");
    sign_up(&server, &email);
    let mut session = sign_in(&server, &email);
    turn_on_authenticator(&server, &mut session, &email);
    let recover = server
        .raw(
            &mut session,
            "POST",
            "/api/two-factor/get-recover",
            Some(json!({ "masterPasswordHash": master_hash(&email) })),
        )
        .unwrap();
    let code = recover["code"].as_str().unwrap().to_owned();

    let mut app = new_app();
    let Step::TwoFactor(offer) = app.sign_in(&url, &email, PASSWORD).unwrap() else {
        panic!("two-step login should be asked for");
    };
    // The server doesn't list it; it takes it whatever it offers.
    assert!(!offer.providers.contains(&8), "{:?}", offer.providers);
    assert!(matches!(
        app.finish_sign_in(8, "notmyrecoverycode", false),
        Err(Error::TwoStep(m)) if m.starts_with("That recovery code isn't right.")
    ));
    // As someone might type it off paper: in capitals, in fours.
    let typed: Vec<String> = code
        .to_uppercase()
        .chars()
        .collect::<Vec<_>>()
        .chunks(4)
        .map(|c| c.iter().collect())
        .collect();
    assert_eq!(
        app.finish_sign_in(8, &typed.join(" "), false).unwrap(),
        Step::Done
    );
    assert!(app.vault().is_some());
    // Two-step login is off now, as upstream's recovery code does.
    let _ = sign_in(&server, &email);
}

#[test]
fn a_yubikeys_code_and_duo_need_what_the_account_has() {
    let Some(server) = server() else { return };
    let url = std::env::var("PB_TEST_SERVER").unwrap();
    let email = new_email("yubikey");
    sign_up(&server, &email);
    let mut session = sign_in(&server, &email);
    turn_on_authenticator(&server, &mut session, &email);
    let mut app = new_app();
    let Step::TwoFactor(offer) = app.sign_in(&url, &email, PASSWORD).unwrap() else {
        panic!("two-step login should be asked for");
    };
    assert_eq!(offer.providers, vec![0]);
    // Not a YubiKey's code: refused here, before the server.
    assert!(matches!(
        app.finish_sign_in(3, "123456", false),
        Err(Error::TwoStep(_))
    ));
    // One in the right shape, for an account without YubiKeys: the server refuses it.
    assert!(app
        .finish_sign_in(3, "cccccbhuinjdtrbftdrldjlrgkdeubffnkhjfjifvlbr", false)
        .is_err());
    // No Duo here, nor a security key.
    assert!(matches!(app.duo_address(), Err(Error::TwoStep(_))));
    assert!(matches!(app.security_key_request(), Err(Error::TwoStep(_))));
    // The sign-in still waits.
    assert!(app.signing_in());
}

/// Adds a software key (core/src/security_key/soft.rs) to the account as
/// the web vault adds one: the master password gets a user verification
/// token, which gets the challenge and adds the key. The server checks it
/// with webauthn-rs.
#[cfg(feature = "test-hooks")]
fn add_soft_key(
    server: &Server,
    session: &mut Session,
    email: &str,
    url: &str,
    key: &passbundle_core::security_key::soft::SoftKey,
) {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use passbundle_core::passkey::{attestation_object, authenticator_data, flags, Attested};

    let hash = master_hash(email);
    let verified = server
        .raw(
            session,
            "POST",
            "/api/two-factor/get-webauthn",
            Some(json!({ "masterPasswordHash": hash })),
        )
        .unwrap();
    let token = verified["userVerificationToken"]
        .as_str()
        .unwrap()
        .to_owned();
    let challenge = server
        .raw(
            session,
            "POST",
            "/api/two-factor/get-webauthn-challenge",
            Some(json!({ "userVerificationToken": token })),
        )
        .unwrap();
    let options = &challenge["options"];
    let rp_id = options["rp"]["id"].as_str().unwrap().to_owned();
    assert_eq!(rp_id, "localhost");
    assert_eq!(key.site, rp_id);
    let client_data = format!(
        r#"{{"type":"webauthn.create","challenge":"{}","origin":"{url}","crossOrigin":false}}"#,
        options["challenge"].as_str().unwrap()
    );
    let made = authenticator_data(
        &rp_id,
        flags::USER_PRESENT,
        0,
        Some(&Attested {
            credential_id: &key.credential_id,
            public: key.public(),
        }),
    );
    let id = URL_SAFE_NO_PAD.encode(&key.credential_id);
    server
        .raw(
            session,
            "POST",
            "/api/two-factor/webauthn",
            Some(json!({
                "id": 1,
                "name": "Software key",
                "userVerificationToken": token,
                "deviceResponse": {
                    "id": id,
                    "rawId": id,
                    "type": "public-key",
                    "response": {
                        "attestationObject": URL_SAFE_NO_PAD.encode(attestation_object(&made)),
                        "clientDataJson": URL_SAFE_NO_PAD.encode(client_data),
                    },
                },
            })),
        )
        .unwrap();
}

#[cfg(feature = "test-hooks")]
fn localhost_server() -> Option<(Server, String)> {
    let url = test_server(
        "PB_TEST_SERVER_LOCALHOST",
        "the security key test (tools/test-server.sh <bin> <port> <dir> localhost starts one)",
    )?;
    let server = Server::new(&url, Device::this_one(&Device::new_identifier())).unwrap();
    Some((server, url))
}

#[cfg(feature = "test-hooks")]
fn ten_seconds(
    canceled: &std::sync::atomic::AtomicBool,
) -> passbundle_core::security_key::Wait<'_> {
    passbundle_core::security_key::Wait {
        until: std::time::Instant::now() + std::time::Duration::from_secs(10),
        canceled,
    }
}

/// Signing in with a security key, as a key plugged in would: the core
/// reads the server's request, makes the client data for the server's
/// origin, asks a key in software over CTAPHID (core/src/security_key/soft.rs),
/// and sends its answer, which the server checks with webauthn-rs.
#[cfg(feature = "test-hooks")]
#[test]
fn two_step_login_with_a_security_key() {
    use passbundle_core::app::Prepared;
    use passbundle_core::security_key::ctap::ask_hid;
    use passbundle_core::security_key::soft::SoftKey;
    use std::sync::atomic::AtomicBool;

    let Some((server, url)) = localhost_server() else {
        return;
    };
    let email = new_email("security-key");
    sign_up(&server, &email);
    let mut session = sign_in(&server, &email);
    let mut key = SoftKey::new("localhost");
    add_soft_key(&server, &mut session, &email, &url, &key);

    let mut app = new_app();
    let Step::TwoFactor(offer) = app.sign_in(&url, &email, PASSWORD).unwrap() else {
        panic!("two-step login should be asked for");
    };
    assert!(offer.providers.contains(&7), "{:?}", offer.providers);
    let Prepared::Ready(request) = app.security_key_request().unwrap() else {
        panic!("a security key request");
    };
    assert_eq!(request.origin, url);
    assert_eq!(request.allow, vec![key.credential_id.clone()]);
    let canceled = AtomicBool::new(false);

    // An answer made for another origin, as on a phishing page, is refused
    // by the server, and that challenge is spent.
    let mut elsewhere = request.clone();
    elsewhere.client_data_json = String::from_utf8(request.client_data_json.clone())
        .unwrap()
        .replace(&url, "http://localhost:1")
        .into_bytes();
    let answer = ask_hid(
        &mut key,
        &elsewhere.key_request(),
        None,
        &ten_seconds(&canceled),
    )
    .unwrap();
    assert!(app.finish_with_key(&elsewhere, &answer, false).is_err());
    assert!(app.signing_in());

    // The next try asks the server for a new challenge, and signs in.
    let Prepared::Ready(again) = app.security_key_request().unwrap() else {
        panic!("a security key request");
    };
    assert_ne!(again.client_data_json, request.client_data_json);
    let answer = ask_hid(
        &mut key,
        &again.key_request(),
        None,
        &ten_seconds(&canceled),
    )
    .unwrap();
    assert_eq!(
        app.finish_with_key(&again, &answer, false).unwrap(),
        Step::Done
    );
    assert!(app.vault().is_some());
}

/// A security key that wants its PIN for every signature (DESIGN.md in the
/// meta repo, "A security key's PIN"): asked without it, it says so with
/// its tries left; a wrong PIN costs a try and sends nothing to the
/// server; the right one gets a token over the real CTAPHID path, and the
/// key's answer, with the person verified, signs in.
#[cfg(feature = "test-hooks")]
#[test]
fn two_step_login_with_a_security_key_and_its_pin() {
    use passbundle_core::app::Prepared;
    use passbundle_core::error::KeyPin;
    use passbundle_core::security_key::ctap::ask_hid;
    use passbundle_core::security_key::soft::{SoftKey, PIN_TRIES};
    use passbundle_core::security_key::Pin;
    use std::sync::atomic::AtomicBool;

    let Some((server, url)) = localhost_server() else {
        return;
    };
    let email = new_email("security-key-pin");
    sign_up(&server, &email);
    let mut session = sign_in(&server, &email);
    let mut key = SoftKey::with_pin("localhost", "Grüße 2580");
    add_soft_key(&server, &mut session, &email, &url, &key);

    let mut app = new_app();
    let Step::TwoFactor(_) = app.sign_in(&url, &email, PASSWORD).unwrap() else {
        panic!("two-step login should be asked for");
    };
    let Prepared::Ready(request) = app.security_key_request().unwrap() else {
        panic!("a security key request");
    };
    // The server's choice for two-step login: the core asks for a touch.
    assert_eq!(request.user_verification, "discouraged");
    let canceled = AtomicBool::new(false);
    let wait = || ten_seconds(&canceled);

    assert_eq!(
        ask_hid(&mut key, &request.key_request(), None, &wait()),
        Err(Error::KeyPin(KeyPin::Asks {
            left: Some(PIN_TRIES)
        }))
    );
    let wrong = Pin::new("2580", false).unwrap();
    assert_eq!(
        ask_hid(&mut key, &request.key_request(), Some(&wrong), &wait()),
        Err(Error::KeyPin(KeyPin::Wrong {
            left: Some(PIN_TRIES - 1)
        }))
    );
    // Typed with a combining diaeresis: the key gets it precomposed.
    let right = Pin::new("Gru\u{308}ße 2580", false).unwrap();
    let answer = ask_hid(&mut key, &request.key_request(), Some(&right), &wait()).unwrap();
    assert_ne!(
        answer.authenticator_data[32] & 0x04,
        0,
        "the person verified"
    );
    assert_eq!(key.pin_tries, PIN_TRIES);
    // Nothing went to the server until now: the same challenge signs in.
    assert_eq!(
        app.finish_with_key(&request, &answer, false).unwrap(),
        Step::Done
    );
    assert!(app.vault().is_some());
}

#[test]
fn the_app_keeps_the_vault_locks_unlocks_offline_and_signs_out() {
    let Some(server) = server() else { return };
    let url = std::env::var("PB_TEST_SERVER").unwrap();
    let email = new_email("app");
    sign_up(&server, &email);
    let dir = std::env::temp_dir().join(format!("pb-app-{}", uuid::Uuid::new_v4()));

    let mut app = App::open(Store::new(&dir), Box::new(MemorySecretStore::default()));
    assert_eq!(
        app.state(),
        State::SignedOut {
            server: None,
            email: None
        }
    );
    assert_eq!(
        app.sign_in(&url, &email, "not the password").err(),
        Some(Error::WrongSignIn)
    );
    assert_eq!(app.sign_in(&url, &email, PASSWORD).unwrap(), Step::Done);
    assert_eq!(
        app.state(),
        State::Unlocked {
            server: url.clone(),
            email: email.clone()
        }
    );
    let draft = ItemDraft {
        name: "Example Mail".into(),
        password: secret("not-a-real-password-1"),
        ..ItemDraft::default()
    };
    app.save(None, &draft, &[]).unwrap();
    assert_eq!(app.vault().unwrap().items.len(), 1);

    // Locked: nothing decrypted; the master password opens the kept vault.
    app.lock();
    assert_eq!(
        app.state(),
        State::Locked {
            server: url.clone(),
            email: email.clone()
        }
    );
    assert!(app.vault().is_none());
    assert_eq!(
        app.unlock("not the password").err(),
        Some(Error::WrongPassword)
    );
    app.unlock(PASSWORD).unwrap();
    assert_eq!(app.vault().unwrap().items[0].name, "Example Mail");
    // With the kept refresh token, it syncs.
    app.sync().unwrap();

    // After a restart without a kept refresh token (no secret store), the
    // vault still unlocks from this device; syncing says to sign in again.
    drop(app);
    let mut app = App::open(Store::new(&dir), Box::new(MemorySecretStore::default()));
    assert_eq!(
        app.state(),
        State::Locked {
            server: url.clone(),
            email: email.clone()
        }
    );
    app.unlock(PASSWORD).unwrap();
    assert_eq!(app.vault().unwrap().items.len(), 1);
    assert_eq!(app.sync().err(), Some(Error::SignedOut));
    assert!(app.vault().is_some());

    app.sign_out();
    assert_eq!(
        app.state(),
        State::SignedOut {
            server: Some(url),
            email: Some(email)
        }
    );
    let _ = std::fs::remove_dir_all(dir);
}

/// A master password made in the app whose check against leaked passwords
/// couldn't be made (pending_checks.rs): when the first sign-in after making
/// the account doesn't go through, the check waits by the account's server
/// and email, past the app stopping and another account signed in to
/// meanwhile, and the account's next sign-in with its master password asks
/// it, and only that account's. An account the server turns down leaves
/// nothing waiting, and making the same one again, turned down, leaves the
/// first's waiting.
#[test]
fn a_check_waiting_from_making_an_account_is_asked_at_its_next_sign_in_only() {
    use passbundle_core::accounts::Accounts;
    use passbundle_core::pending_checks::PendingChecks;
    use passbundle_core::signup::NewAccount;
    use std::sync::Arc;
    let Some(server) = server() else { return };
    let url = std::env::var("PB_TEST_SERVER").unwrap();
    let kept_url = url.trim_end_matches('/').to_owned();
    let (made, other) = (new_email("made-here"), new_email("other"));
    let dir = std::env::temp_dir().join(format!("pb-pending-{}", uuid::Uuid::new_v4().simple()));
    let secrets = Arc::new(MemorySecretStore::default());

    // Made, and waiting, as making it leaves it when its sign-in fails.
    sign_up(&server, &made);
    PendingChecks::open(Store::new(&dir)).add(&kept_url, &made);
    sign_up(&server, &other);

    // The app starts again; another account is signed in to first.
    let mut accounts = Accounts::open(&dir, secrets.clone());
    assert_eq!(
        accounts.sign_in(&url, &other, PASSWORD).unwrap(),
        Step::Done
    );
    let o = accounts.active().unwrap().to_owned();
    assert!(accounts
        .app(&o)
        .unwrap()
        .master_password_to_check()
        .is_none());
    assert!(PendingChecks::open(Store::new(&dir)).contains(&kept_url, &made));

    // Made again at the same server and address before its first sign-in
    // here, its check unmade too: turned down, as the server has it, and the
    // first's still waits, once.
    let duplicate = NewAccount::make(&made, None, PASSWORD).unwrap();
    assert!(accounts.register(&url, &duplicate, PASSWORD, true).is_err());
    drop(accounts);
    assert!(PendingChecks::open(Store::new(&dir)).contains(&kept_url, &made));
    let kept = std::fs::read_to_string(dir.join("master-password-checks.json")).unwrap();
    assert_eq!(kept.matches(made.as_str()).count(), 1, "{kept}");

    // Then the account it was made for: its sign-in asks, once.
    let mut accounts = Accounts::open(&dir, secrets.clone());
    assert_eq!(accounts.sign_in(&url, &made, PASSWORD).unwrap(), Step::Done);
    let m = accounts.active().unwrap().to_owned();
    assert_ne!(m, o);
    let app = accounts.app(&m).unwrap();
    assert!(app.master_password_to_check().is_some());
    assert!(app.master_password_to_check().is_none());
    assert!(
        Store::new(dir.join("accounts").join(&m))
            .master_password_check()
            .unchecked
    );
    assert!(!PendingChecks::open(Store::new(&dir)).contains(&kept_url, &made));
    assert!(accounts
        .app(&o)
        .unwrap()
        .master_password_to_check()
        .is_none());

    // The server turns the address down (it has an account, though not on
    // this device): nothing waits.
    let taken = new_email("taken");
    sign_up(&server, &taken);
    let again = NewAccount::make(&taken, None, PASSWORD).unwrap();
    assert!(accounts.register(&url, &again, PASSWORD, true).is_err());
    assert!(!PendingChecks::open(Store::new(&dir)).contains(&kept_url, &taken));
    let _ = std::fs::remove_dir_all(dir);
}

/// Several accounts side by side (DESIGN.md in the meta repo, "Several
/// accounts in the apps"): a work account and a personal one signed in on
/// one device, each with its own vault, session, and lock; signing in to one
/// again keeps its place, and signing out of one leaves the other.
#[test]
fn two_accounts_sign_in_side_by_side_and_one_signs_out() {
    use passbundle_core::accounts::Accounts;
    use passbundle_core::secrets::SecretStore;
    use std::sync::Arc;
    let Some(server) = server() else { return };
    let url = std::env::var("PB_TEST_SERVER").unwrap();
    let (work, personal) = (new_email("work"), new_email("personal"));
    sign_up(&server, &work);
    sign_up(&server, &personal);
    let dir = std::env::temp_dir().join(format!("pb-accounts-{}", uuid::Uuid::new_v4().simple()));
    let secrets = Arc::new(MemorySecretStore::default());
    let mut accounts = Accounts::open(&dir, secrets.clone());
    assert!(accounts.summaries().is_empty());

    // A wrong password adds nothing.
    assert_eq!(
        accounts.sign_in(&url, &work, "not the password").err(),
        Some(Error::WrongSignIn)
    );
    assert!(accounts.summaries().is_empty());
    assert_eq!(accounts.sign_in(&url, &work, PASSWORD).unwrap(), Step::Done);
    let w = accounts.active().unwrap().to_owned();
    let draft = ItemDraft {
        name: "Payroll".into(),
        password: secret("not-a-real-password-work"),
        ..ItemDraft::default()
    };
    accounts.app(&w).unwrap().save(None, &draft, &[]).unwrap();

    // The second account joins the first, and the screens show it.
    assert_eq!(
        accounts.sign_in(&url, &personal, PASSWORD).unwrap(),
        Step::Done
    );
    let p = accounts.active().unwrap().to_owned();
    assert_ne!(w, p);
    assert_eq!(accounts.summaries().len(), 2);
    assert!(accounts.summaries().iter().all(|a| a.unlocked));
    let names = |accounts: &mut Accounts, id: &str| -> Vec<String> {
        accounts
            .app(id)
            .and_then(|a| a.vault())
            .map(|v| v.items.iter().map(|i| i.name.clone()).collect())
            .unwrap_or_default()
    };
    assert_eq!(names(&mut accounts, &w), vec!["Payroll".to_owned()]);
    assert!(names(&mut accounts, &p).is_empty());
    // Each its own session, and one install's device.
    assert!(secrets.get(&url, &work).is_some());
    assert!(secrets.get(&url, &personal).is_some());
    let device = |id: &str| {
        Store::new(dir.join("accounts").join(id))
            .settings()
            .unwrap()
            .device_identifier
    };
    assert_eq!(device(&w), device(&p));

    // Locking one leaves the other open and syncing.
    accounts.lock(&w);
    assert!(names(&mut accounts, &w).is_empty());
    accounts.app(&p).unwrap().sync().unwrap();
    assert!(matches!(accounts.state(&p), State::Unlocked { .. }));

    // Signing in to the first again keeps its place: still two.
    assert_eq!(accounts.sign_in(&url, &work, PASSWORD).unwrap(), Step::Done);
    assert_eq!(accounts.active(), Some(w.as_str()));
    assert_eq!(accounts.summaries().len(), 2);
    assert_eq!(names(&mut accounts, &w), vec!["Payroll".to_owned()]);

    // Signing out of the personal account leaves the work one as it was.
    accounts.sign_out(&p);
    assert!(secrets.get(&url, &personal).is_none());
    assert!(secrets.get(&url, &work).is_some());
    assert_eq!(
        accounts
            .summaries()
            .into_iter()
            .map(|a| a.id)
            .collect::<Vec<_>>(),
        vec![w.clone()]
    );
    accounts.app(&w).unwrap().sync().unwrap();
    assert_eq!(names(&mut accounts, &w), vec!["Payroll".to_owned()]);

    // A restart opens the one account, locked, from what's kept.
    drop(accounts);
    let mut accounts = Accounts::open(&dir, secrets.clone());
    assert_eq!(accounts.active(), Some(w.as_str()));
    assert!(matches!(accounts.state(&w), State::Locked { .. }));
    accounts.app(&w).unwrap().unlock(PASSWORD).unwrap();
    accounts.app(&w).unwrap().sync().unwrap();
    assert_eq!(names(&mut accounts, &w), vec!["Payroll".to_owned()]);
    let _ = std::fs::remove_dir_all(dir);
}

/// Attachments (docs/core.md, "Attachments"): a file uploaded the way
/// upstream's apps upload one (its own key, and its key and name under the
/// item's), then downloaded by the core, its MAC checked, and opened.
#[test]
fn an_attachment_downloads_and_opens() {
    use passbundle_core::crypto::decrypt_file;
    let Some(server) = server() else { return };
    let url = std::env::var("PB_TEST_SERVER").unwrap();
    let email = new_email("attachment");
    sign_up(&server, &email);
    let mut session = sign_in(&server, &email);
    let vault = open(&server, &mut session);
    let draft = ItemDraft {
        name: "Has a file".into(),
        username: Some("ana".into()),
        ..ItemDraft::default()
    };
    let saved = server
        .save_item(
            &mut session,
            None,
            vault.encrypt_item(&draft, None).unwrap(),
            &[],
        )
        .unwrap();
    let id = saved["id"].as_str().unwrap().to_owned();

    let contents = b"Recovery codes: 1234-5678".to_vec();
    let attachment_id =
        attachment::upload(&server, &url, &mut session, &id, "codes.txt", &contents);

    // The core lists it with the item, downloads it, and opens it.
    let vault = open(&server, &mut session);
    let item = vault.item(&id).unwrap();
    assert_eq!(item.attachments.len(), 1);
    let attachment = &item.attachments[0];
    assert_eq!(attachment.name, "codes.txt");
    let file = server
        .attachment(&mut session, &id, &attachment_id)
        .unwrap();
    // Its own format: the type byte, IV, MAC, and the ciphertext.
    assert_eq!(file[0], 2);
    assert_eq!(
        decrypt_file(file, attachment.key.as_ref().unwrap())
            .unwrap()
            .as_slice(),
        &contents[..]
    );
}

/// Folders: made, renamed, and deleted through the app, which syncs after
/// each; an item in a deleted folder stays, in no folder.
#[test]
fn folders_are_made_renamed_and_deleted() {
    let Some(server) = server() else { return };
    let url = std::env::var("PB_TEST_SERVER").unwrap();
    let email = new_email("folders");
    sign_up(&server, &email);
    let dir =
        std::env::temp_dir().join(format!("pb-core-folders-{}", uuid::Uuid::new_v4().simple()));
    let mut app = App::open(Store::new(&dir), Box::new(MemorySecretStore::default()));
    app.sign_in(&url, &email, PASSWORD).unwrap();

    assert_eq!(
        app.create_folder("   ").err(),
        Some(Error::Refused("a folder needs a name"))
    );
    let id = app.create_folder("  Work ").unwrap();
    assert_eq!(
        app.vault().unwrap().folders.get(&id).map(String::as_str),
        Some("Work")
    );
    app.save(
        None,
        &ItemDraft {
            name: "Filed".into(),
            folder_id: Some(id.clone()),
            ..ItemDraft::default()
        },
        &[],
    )
    .unwrap();

    app.rename_folder(&id, "Clients").unwrap();
    assert_eq!(
        app.vault().unwrap().folders.get(&id).map(String::as_str),
        Some("Clients")
    );
    assert!(app.rename_folder("no-such-folder", "X").is_err());

    app.delete_folder(&id).unwrap();
    let vault = app.vault().unwrap();
    assert!(vault.folders.is_empty());
    let item = vault.items.iter().find(|i| i.name == "Filed").unwrap();
    assert_eq!(item.folder_id, None);
    let _ = std::fs::remove_dir_all(dir);
}

/// Passkeys (docs/core.md, "Passkeys"): one made for a site is saved in a new
/// login before it's answered, and signing in with it gives a signature its
/// own public key verifies; one that counts its uses has its counter raised
/// and saved first; one goes into an existing login too, keeping its
/// password; a site's credential the vault already has stops a new one; and
/// a new one for the same site and account replaces the old one in its
/// login, which then signs with the new key only.
#[test]
fn passkeys_are_made_and_sign_in() {
    use p256::ecdsa::signature::Verifier;
    use p256::ecdsa::{Signature, VerifyingKey};
    use p256::pkcs8::DecodePublicKey;
    use passbundle_core::app::NewPasskey;
    use sha2::{Digest, Sha256};

    let Some(server) = server() else { return };
    let url = std::env::var("PB_TEST_SERVER").unwrap();
    let email = new_email("passkeys");
    sign_up(&server, &email);
    let dir = std::env::temp_dir().join(format!(
        "pb-core-passkeys-{}",
        uuid::Uuid::new_v4().simple()
    ));
    let mut app = App::open(Store::new(&dir), Box::new(MemorySecretStore::default()));
    app.sign_in(&url, &email, PASSWORD).unwrap();

    let hash: [u8; 32] = Sha256::digest(b"client data").into();
    let made = app
        .passkey_create(&NewPasskey {
            rp_id: "passkeys.example.test",
            rp_name: Some("Passkeys Example"),
            user_handle: &[7; 16],
            user_name: Some("ana@passkeys.example.test"),
            user_display_name: Some("Ana"),
            user_verified: true,
            discoverable: true,
            login: None,
            exclude: &[],
            app: None,
        })
        .unwrap();
    // The attested credential data names it, and the attestation object carries it.
    let data = &made.authenticator_data;
    assert_eq!(
        &data[..32],
        Sha256::digest(b"passkeys.example.test").as_slice()
    );
    assert_eq!(data[32], 0x5d);
    assert_eq!(&data[37..53], &passbundle_core::passkey::AAGUID);
    assert_eq!(&data[55..71], made.credential_id.as_slice());
    assert!(made
        .attestation_object
        .windows(data.len())
        .any(|w| w == data.as_slice()));
    let public = VerifyingKey::from_public_key_der(&made.public_key).unwrap();

    // Saved in a new login for the site, with the account's name.
    let item = app.vault().unwrap().item(&made.item_id).unwrap();
    // Named after the site's ID, not the name it gives itself.
    assert_eq!(item.name, "passkeys.example.test");
    assert_eq!(item.username.as_deref(), Some("ana@passkeys.example.test"));
    assert_eq!(item.uris, vec!["https://passkeys.example.test".to_owned()]);
    assert_eq!(app.passkeys_for("passkeys.example.test").len(), 1);
    assert!(app.passkeys_for("other.example.test").is_empty());

    // Signing in: the signature verifies with its public key.
    let signed_in = app
        .passkey_assert(&made.item_id, "passkeys.example.test", &hash, false)
        .unwrap();
    assert_eq!(signed_in.credential_id, made.credential_id);
    assert_eq!(signed_in.user_handle, vec![7; 16]);
    assert_eq!(signed_in.authenticator_data[32], 0x19);
    assert_eq!(&signed_in.authenticator_data[33..], &[0, 0, 0, 0]);
    let mut message = signed_in.authenticator_data.clone();
    message.extend_from_slice(&hash);
    let signature = Signature::from_der(&signed_in.signature).unwrap();
    assert!(public.verify(&message, &signature).is_ok());
    assert!(app
        .passkey_assert(&made.item_id, "other.example.test", &hash, false)
        .is_err());

    // One that counts its uses: raised and saved before it signs.
    {
        let vault = app.vault().unwrap();
        let item = vault.item(&made.item_id).unwrap();
        let passkey = item.passkey.as_ref().unwrap();
        let stored = passkey.with_counter(item.kept.fido2_credentials.as_ref().unwrap(), 5);
        let body = vault
            .encrypt_item_with(&ItemDraft::of(item), Some(item), Some(stored))
            .unwrap();
        // A second session of the same account, as another device would save it.
        let mut session = sign_in(&server, &email);
        server
            .save_item(&mut session, Some(&made.item_id), body, &[])
            .unwrap();
    }
    app.sync().unwrap();
    let counted = app
        .passkey_assert(&made.item_id, "passkeys.example.test", &hash, true)
        .unwrap();
    assert_eq!(&counted.authenticator_data[33..], &[0, 0, 0, 6]);
    assert_eq!(
        app.vault()
            .unwrap()
            .item(&made.item_id)
            .unwrap()
            .passkey
            .as_ref()
            .unwrap()
            .counter,
        6
    );

    // Into an existing login without a username: it gets the account's.
    app.save(
        None,
        &ItemDraft {
            name: "Shop".into(),
            uris: vec!["https://shop.example.test".into()],
            password: secret("not-a-real-password-shop"),
            ..ItemDraft::default()
        },
        &[],
    )
    .unwrap();
    let shop = app
        .vault()
        .unwrap()
        .items
        .iter()
        .find(|i| i.name == "Shop")
        .unwrap()
        .id
        .clone();
    let into = app
        .passkey_create(&NewPasskey {
            rp_id: "shop.example.test",
            rp_name: Some("Shop"),
            user_handle: &[9; 8],
            user_name: Some("ana@shop.example.test"),
            user_display_name: None,
            user_verified: false,
            discoverable: true,
            login: Some(&shop),
            exclude: &[],
            app: None,
        })
        .unwrap();
    assert_eq!(into.item_id, shop);
    let item = app.vault().unwrap().item(&shop).unwrap();
    assert_eq!(item.username.as_deref(), Some("ana@shop.example.test"));
    assert_eq!(
        item.password.as_deref().map(String::as_str),
        Some("not-a-real-password-shop")
    );
    assert_eq!(item.passkey.as_ref().unwrap().rp_id, "shop.example.test");

    // The site already has this one: nothing new is made.
    let count = app.vault().unwrap().items.len();
    assert!(app
        .passkey_create(&NewPasskey {
            rp_id: "shop.example.test",
            rp_name: Some("Shop"),
            user_handle: &[9; 8],
            user_name: Some("ana@shop.example.test"),
            user_display_name: None,
            user_verified: false,
            discoverable: true,
            login: None,
            exclude: std::slice::from_ref(&into.credential_id),
            app: None,
        })
        .is_err());
    assert_eq!(app.vault().unwrap().items.len(), count);

    // Signing up again as the same account (the same user handle): Shop is
    // the login to replace, and the new passkey takes the old one's place
    // there, with Shop's name and password as they were.
    let same_account = passbundle_core::matching::PasskeySite {
        rp_id: "shop.example.test",
        user_handle: &[9; 8],
        app: None,
    };
    let offered: Vec<(String, bool)> = app
        .vault()
        .unwrap()
        .passkey_logins(&same_account)
        .into_iter()
        .map(|(i, replaces)| (i.id.clone(), replaces))
        .collect();
    assert_eq!(offered, vec![(shop.clone(), true)]);
    let again = app
        .passkey_create(&NewPasskey {
            rp_id: "shop.example.test",
            rp_name: Some("Shop"),
            user_handle: &[9; 8],
            user_name: Some("ana@shop.example.test"),
            user_display_name: None,
            user_verified: true,
            discoverable: true,
            login: Some(&shop),
            exclude: &[],
            app: None,
        })
        .unwrap();
    assert_eq!(again.item_id, shop);
    assert_ne!(again.credential_id, into.credential_id);
    assert_eq!(app.vault().unwrap().items.len(), count);
    let item = app.vault().unwrap().item(&shop).unwrap();
    assert_eq!(item.name, "Shop");
    assert_eq!(
        item.password.as_deref().map(String::as_str),
        Some("not-a-real-password-shop")
    );
    assert_eq!(app.passkeys_for("shop.example.test").len(), 1);
    // The old one is gone: signing in answers with the new one, which its
    // own public key verifies, as the server sent it back.
    let signed_in = app
        .passkey_assert(&shop, "shop.example.test", &hash, true)
        .unwrap();
    assert_eq!(signed_in.credential_id, again.credential_id);
    let mut message = signed_in.authenticator_data.clone();
    message.extend_from_slice(&hash);
    assert!(VerifyingKey::from_public_key_der(&again.public_key)
        .unwrap()
        .verify(
            &message,
            &Signature::from_der(&signed_in.signature).unwrap()
        )
        .is_ok());
    // Another account on the site: Shop has this one's passkey, so it
    // doesn't take that account's, and nothing is saved.
    assert!(app
        .passkey_create(&NewPasskey {
            rp_id: "shop.example.test",
            rp_name: Some("Shop"),
            user_handle: &[8; 8],
            user_name: Some("bea@shop.example.test"),
            user_display_name: None,
            user_verified: true,
            discoverable: true,
            login: Some(&shop),
            exclude: &[],
            app: None,
        })
        .is_err());
    let item = app.vault().unwrap().item(&shop).unwrap();
    assert_eq!(
        passbundle_core::passkey::credential_id(&item.passkey.as_ref().unwrap().credential_id)
            .unwrap(),
        again.credential_id
    );
    let _ = std::fs::remove_dir_all(dir);
}

/// Where an organization keeps items out of Personal (upstream's "Remove
/// individual vault", policy 5), the server refuses a member's own logins,
/// new ones and edits. So none of theirs is offered for a passkey, and a
/// new passkey's login goes in a shared folder they may add to, under the
/// organization's key: one that shows passwords (IT) before one that hides
/// them (Accounting, first by name). It signs in from there. A member who
/// may only view the shared folder gets no login and no passkey, and the
/// organization's owner, whom the policy doesn't bind, gets theirs in
/// Personal, where it's offered again.
#[test]
fn where_an_organization_keeps_items_out_of_personal_a_new_passkeys_login_goes_in_a_shared_folder()
{
    use p256::ecdsa::signature::Verifier;
    use p256::ecdsa::{Signature, VerifyingKey};
    use p256::pkcs8::DecodePublicKey;
    use passbundle_core::app::NewPasskey;
    use passbundle_core::matching::PasskeySite;

    let Some(server) = server() else { return };
    let url = std::env::var("PB_TEST_SERVER").unwrap();
    let (owner, member, viewer) = (
        new_email("keeps-out-owner"),
        new_email("keeps-out-member"),
        new_email("keeps-out-viewer"),
    );
    for email in [&owner, &member, &viewer] {
        sign_up(&server, email);
    }
    let mut session = sign_in(&server, &owner);
    let (org_id, org_key) = new_organization(&server, &mut session, &owner);
    let it = open(&server, &mut session)
        .collections
        .keys()
        .next()
        .unwrap()
        .clone();
    let mut owners = signed_in_app(&url, &owner);
    let accounting = owners.create_collection(&org_id, "Accounting").unwrap();
    join(
        &server,
        &mut session,
        &org_id,
        &org_key,
        &member,
        json!([
            { "id": it, "readOnly": false, "hidePasswords": false, "manage": false },
            { "id": accounting, "readOnly": false, "hidePasswords": true, "manage": false },
        ]),
    );
    join(
        &server,
        &mut session,
        &org_id,
        &org_key,
        &viewer,
        json!([{ "id": it, "readOnly": true, "hidePasswords": false, "manage": false }]),
    );
    let site = PasskeySite {
        rp_id: "keeps-out.example.test",
        user_handle: &[6; 16],
        app: None,
    };
    let new = |rp_id: &'static str| NewPasskey {
        rp_id,
        rp_name: None,
        user_handle: &[6; 16],
        user_name: Some("ana@keeps-out.example.test"),
        user_display_name: None,
        user_verified: true,
        discoverable: true,
        login: None,
        exclude: &[],
        app: None,
    };

    // Before the policy, a login of the member's own for the site, which
    // a passkey could go in.
    let mut members = signed_in_app(&url, &member);
    let shop = members
        .save(
            None,
            &ItemDraft {
                name: "Shop".into(),
                uris: vec!["https://keeps-out.example.test".into()],
                password: secret("not-a-real-password-keeps-out"),
                ..ItemDraft::default()
            },
            &[],
        )
        .unwrap()
        .id;
    let offered = |app: &App| -> Vec<(String, bool)> {
        app.vault()
            .unwrap()
            .passkey_logins(&site)
            .into_iter()
            .map(|(i, replaces)| (i.id.clone(), replaces))
            .collect()
    };
    assert_eq!(offered(&members), [(shop.clone(), false)]);
    server
        .raw(
            &mut session,
            "PUT",
            &format!("/api/organizations/{org_id}/policies/5"),
            Some(json!({ "policy": { "enabled": true, "data": null } })),
        )
        .unwrap();
    members.sync().unwrap();

    // Now the server refuses the member a login of their own, and an edit
    // to the one they have (`..._a_new_item_goes_in_a_shared_folder`,
    // below), and the app refuses both before sending; so it isn't
    // offered, and is refused unsent.
    assert!(members.keeps_items_out().is_some());
    let mine = ItemDraft {
        name: "Mine".into(),
        ..ItemDraft::default()
    };
    assert!(members
        .save(None, &mine, &[])
        .unwrap_err()
        .to_string()
        .contains("keeps items out of Personal"));
    let shop_draft = ItemDraft::of(members.vault().unwrap().item(&shop).unwrap());
    assert!(members
        .save(Some(&shop), &shop_draft, &[])
        .unwrap_err()
        .to_string()
        .contains("keeps items out of Personal"));
    assert!(offered(&members).is_empty());
    assert_eq!(
        members
            .passkey_create(&NewPasskey {
                login: Some(&shop),
                ..new("keeps-out.example.test")
            })
            .err(),
        Some(Error::Refused(
            "your organization keeps items out of Personal, so that login can't be changed"
        ))
    );
    assert!(members
        .vault()
        .unwrap()
        .item(&shop)
        .unwrap()
        .passkey
        .is_none());

    // So the passkey's login goes in IT, under the organization's key: not
    // Accounting, which comes first and takes new items but hides passwords.
    let folders: Vec<String> = members
        .import_shared_folders()
        .into_iter()
        .map(|(_, name, ..)| name)
        .collect();
    assert_eq!(folders, ["Accounting", "IT"]);
    assert!(!members.vault().unwrap().collection_grids[&accounting].see_passwords);
    let made = members
        .passkey_create(&new("keeps-out.example.test"))
        .unwrap();
    let item = members.vault().unwrap().item(&made.item_id).unwrap();
    assert_eq!(item.organization_id.as_deref(), Some(org_id.as_str()));
    assert_eq!(item.collection_ids, std::slice::from_ref(&it));
    assert_eq!(item.name, "keeps-out.example.test");
    let (sync, _) = server.sync(&mut session).unwrap();
    let kept = sync.ciphers.iter().find(|c| c.id == made.item_id).unwrap();
    let name = passbundle_core::crypto::EncString::parse(kept.name.as_deref().unwrap()).unwrap();
    assert_eq!(
        name.decrypt_string(&org_key).unwrap().as_str(),
        "keeps-out.example.test"
    );
    // It signs in from there, the signature verified with the public key
    // the site was given, and it's the login a later passkey replaces.
    let hash = [9u8; 32];
    let signed = members
        .passkey_assert(&made.item_id, "keeps-out.example.test", &hash, true)
        .unwrap();
    assert_eq!(signed.credential_id, made.credential_id);
    let mut message = signed.authenticator_data.clone();
    message.extend_from_slice(&hash);
    assert!(VerifyingKey::from_public_key_der(&made.public_key)
        .unwrap()
        .verify(&message, &Signature::from_der(&signed.signature).unwrap())
        .is_ok());
    assert_eq!(offered(&members), [(made.item_id.clone(), true)]);

    // The viewer has no shared folder to add to: nothing is made.
    let mut viewers = signed_in_app(&url, &viewer);
    let count = viewers.vault().unwrap().items.len();
    assert_eq!(
        viewers
            .passkey_create(&new("viewer.keeps-out.example.test"))
            .err(),
        Some(Error::Refused(
            "your organization keeps items out of Personal, and you have no shared folder you can add to. Ask an admin for one, then try again"
        ))
    );
    viewers.sync().unwrap();
    assert_eq!(viewers.vault().unwrap().items.len(), count);
    assert!(viewers
        .passkeys_for("viewer.keeps-out.example.test")
        .is_empty());

    // The owner isn't bound: theirs is in Personal, and their own login is
    // offered for the next one.
    owners.sync().unwrap();
    assert!(owners.keeps_items_out().is_none());
    let made = owners
        .passkey_create(&new("keeps-out.example.test"))
        .unwrap();
    let item = owners.vault().unwrap().item(&made.item_id).unwrap();
    assert_eq!(item.organization_id, None);
    assert!(item.collection_ids.is_empty());
    assert!(offered(&owners).contains(&(made.item_id.clone(), true)));
}

/// Where an organization keeps items out of Personal, the phones hear
/// before they'd offer a new login for a passkey whether one can be made
/// (`App::no_new_passkey_login`): yes for a member with a shared folder to
/// add to, and for the owner, whom the policy doesn't bind; for a member
/// who may only view theirs, no, in the words New says it in, naming the
/// organization. And a passkey that counts its sign-ins, in a login of the
/// member's own, would have its login saved as it signs in, which the
/// server now refuses: the core refuses it before it signs, in its own
/// words, and its counter stays where it was. One that counts in a shared
/// folder they may edit has its raised counter saved and signs in.
#[test]
fn where_an_organization_keeps_items_out_of_personal_a_passkey_that_counts_signs_in_only_where_it_can_be_saved(
) {
    use passbundle_core::app::NewPasskey;

    let Some(server) = server() else { return };
    let url = std::env::var("PB_TEST_SERVER").unwrap();
    let (owner, member, viewer) = (
        new_email("counts-owner"),
        new_email("counts-member"),
        new_email("counts-viewer"),
    );
    for email in [&owner, &member, &viewer] {
        sign_up(&server, email);
    }
    let mut session = sign_in(&server, &owner);
    let (org_id, org_key) = new_organization(&server, &mut session, &owner);
    let it = open(&server, &mut session)
        .collections
        .keys()
        .next()
        .unwrap()
        .clone();
    join(
        &server,
        &mut session,
        &org_id,
        &org_key,
        &member,
        json!([{ "id": it, "readOnly": false, "hidePasswords": false, "manage": false }]),
    );
    join(
        &server,
        &mut session,
        &org_id,
        &org_key,
        &viewer,
        json!([{ "id": it, "readOnly": true, "hidePasswords": false, "manage": false }]),
    );
    let new = |rp_id: &'static str| NewPasskey {
        rp_id,
        rp_name: None,
        user_handle: &[8; 16],
        user_name: Some("ana@counts.example.test"),
        user_display_name: None,
        user_verified: true,
        discoverable: true,
        login: None,
        exclude: &[],
        app: None,
    };
    // A passkey's counter saved as `counter`, as another device signing in
    // with it saves it (a passkey imported from an authenticator that
    // counts its sign-ins starts above 0): the server's answer.
    let save_counter = |app: &App, id: &str, counter: u32| {
        let mut direct = sign_in(&server, &member);
        let vault = app.vault().unwrap();
        let item = vault.item(id).unwrap();
        let stored = item
            .passkey
            .as_ref()
            .unwrap()
            .with_counter(item.kept.fido2_credentials.as_ref().unwrap(), counter);
        let body = vault
            .encrypt_item_with(&ItemDraft::of(item), Some(item), Some(stored))
            .unwrap();
        server.save_item(&mut direct, Some(id), body, &item.collection_ids)
    };
    let counter = |app: &App, id: &str| {
        app.vault()
            .unwrap()
            .item(id)
            .unwrap()
            .passkey
            .as_ref()
            .unwrap()
            .counter
    };

    // Before the policy: a passkey of the member's own that counts, at 5.
    let mut members = signed_in_app(&url, &member);
    let own = members
        .passkey_create(&new("own.counts.example.test"))
        .unwrap()
        .item_id;
    assert_eq!(
        members.vault().unwrap().item(&own).unwrap().organization_id,
        None
    );
    save_counter(&members, &own, 5).unwrap();
    members.sync().unwrap();
    assert_eq!(counter(&members, &own), 5);
    server
        .raw(
            &mut session,
            "PUT",
            &format!("/api/organizations/{org_id}/policies/5"),
            Some(json!({ "policy": { "enabled": true, "data": null } })),
        )
        .unwrap();
    members.sync().unwrap();

    // The phones hear a new login can go in IT for the member.
    assert_eq!(members.no_new_passkey_login(), None);
    assert_eq!(
        members.new_passkey_login(),
        Ok(Some((org_id.clone(), it.clone())))
    );

    // The server refuses the member's own login its raised counter now, in
    // its own words, so signing in with it is refused first, in the core's,
    // before anything is signed; its counter stays at 5.
    let refused = save_counter(&members, &own, 6).unwrap_err();
    assert!(refused.to_string().contains("personal vault"), "{refused}");
    let hash = [9u8; 32];
    assert_eq!(
        members
            .passkey_assert(&own, "own.counts.example.test", &hash, true)
            .err(),
        Some(Error::Refused(
            "your organization keeps items out of Personal, so this login can't be changed. Its passkey counts its sign-ins, and signing in would change the login. You can move it to a shared folder in the web vault, then try again"
        ))
    );
    members.sync().unwrap();
    assert_eq!(counter(&members, &own), 5);

    // One in IT, which the member may edit, that counts: its raised
    // counter is saved, then it signs in with it.
    let shared = members
        .passkey_create(&new("shared.counts.example.test"))
        .unwrap()
        .item_id;
    assert_eq!(
        members
            .vault()
            .unwrap()
            .item(&shared)
            .unwrap()
            .organization_id
            .as_deref(),
        Some(org_id.as_str())
    );
    save_counter(&members, &shared, 5).unwrap();
    members.sync().unwrap();
    let signed = members
        .passkey_assert(&shared, "shared.counts.example.test", &hash, true)
        .unwrap();
    assert_eq!(&signed.authenticator_data[33..], &[0, 0, 0, 6]);
    members.sync().unwrap();
    assert_eq!(counter(&members, &shared), 6);

    // The viewer has no shared folder to add to: no new login, and why,
    // naming the organization, as New says it.
    let viewers = signed_in_app(&url, &viewer);
    assert_eq!(
        viewers.no_new_passkey_login().as_deref(),
        Some("Contoso keeps items out of Personal, and you have no shared folder you can add to. Ask an admin for one, then try again.")
    );

    // The owner isn't bound: a new login, in Personal.
    let owners = signed_in_app(&url, &owner);
    assert_eq!(owners.no_new_passkey_login(), None);
    assert_eq!(owners.new_passkey_login(), Ok(None));
}

/// Where an organization keeps items out of Personal, a new item from the
/// editor goes in a shared folder (`App::new_item_places`): a member it
/// binds is offered no Personal, only the shared folders they may add to,
/// starting in one that shows passwords (IT) before one that hides them
/// (Accounting, first by name), and what they save there is the
/// organization's, in IT, under its key. The server refuses the member's
/// own items, new ones and edits, and the app refuses them before sending.
/// The owner, whom the policy doesn't bind, saves to Personal.
#[test]
fn where_an_organization_keeps_items_out_of_personal_a_new_item_goes_in_a_shared_folder() {
    let Some(server) = server() else { return };
    let url = std::env::var("PB_TEST_SERVER").unwrap();
    let (owner, member) = (new_email("new-items-owner"), new_email("new-items-member"));
    for email in [&owner, &member] {
        sign_up(&server, email);
    }
    let mut session = sign_in(&server, &owner);
    let (org_id, org_key) = new_organization(&server, &mut session, &owner);
    let it = open(&server, &mut session)
        .collections
        .keys()
        .next()
        .unwrap()
        .clone();
    let mut owners = signed_in_app(&url, &owner);
    let accounting = owners.create_collection(&org_id, "Accounting").unwrap();
    join(
        &server,
        &mut session,
        &org_id,
        &org_key,
        &member,
        json!([
            { "id": it, "readOnly": false, "hidePasswords": false, "manage": false },
            { "id": accounting, "readOnly": false, "hidePasswords": true, "manage": false },
        ]),
    );

    // One of the member's own, from before the policy.
    let mut members = signed_in_app(&url, &member);
    assert!(members.new_item_places().personal());
    let own = members
        .save(
            None,
            &ItemDraft {
                name: "Before".into(),
                password: secret("not-a-real-password-new-items"),
                ..ItemDraft::default()
            },
            &[],
        )
        .unwrap()
        .id;
    server
        .raw(
            &mut session,
            "PUT",
            &format!("/api/organizations/{org_id}/policies/5"),
            Some(json!({ "policy": { "enabled": true, "data": null } })),
        )
        .unwrap();
    members.sync().unwrap();

    // Not Personal now: the shared folders, starting in IT.
    let places = members.new_item_places();
    assert!(!places.personal());
    assert!(!places.nowhere());
    assert_eq!(places.keeps_items_out.as_deref(), Some("Contoso"));
    assert_eq!(
        places.shared,
        [
            (org_id.clone(), accounting.clone()),
            (org_id.clone(), it.clone())
        ]
    );
    assert_eq!(places.start, Some((org_id.clone(), it.clone())));

    // The server refuses the member's own, new and edited; the app refuses
    // them before sending, and says their own item can't be changed.
    let mine = ItemDraft {
        name: "Mine".into(),
        ..ItemDraft::default()
    };
    let mut direct = sign_in(&server, &member);
    let vault = open(&server, &mut direct);
    let new_one = vault.encrypt_item(&mine, None).unwrap();
    let refused = server
        .save_item(&mut direct, None, new_one, &[])
        .unwrap_err();
    assert!(refused.to_string().contains("personal vault"), "{refused}");
    let item = vault.item(&own).unwrap();
    let edited = vault
        .encrypt_item(&ItemDraft::of(item), Some(item))
        .unwrap();
    let refused = server
        .save_item(&mut direct, Some(&own), edited, &[])
        .unwrap_err();
    assert!(refused.to_string().contains("personal vault"), "{refused}");
    assert!(members
        .save(None, &mine, &[])
        .unwrap_err()
        .to_string()
        .contains("keeps items out of Personal"));
    let kept_out = members.vault().unwrap();
    assert_eq!(
        kept_out.keeps_out(kept_out.item(&own).unwrap()),
        Some("Contoso")
    );

    // Saved where it starts: the organization's, in IT, under its key.
    let (organization, folder) = places.start.clone().unwrap();
    let router = ItemDraft {
        name: "Router".into(),
        password: secret("not-a-real-password-router"),
        organization_id: Some(organization),
        ..ItemDraft::default()
    };
    let saved = members.save(None, &router, &[folder]).unwrap();
    let item = members.vault().unwrap().item(&saved.id).unwrap();
    assert_eq!(item.organization_id.as_deref(), Some(org_id.as_str()));
    assert_eq!(item.collection_ids, std::slice::from_ref(&it));
    let (sync, _) = server.sync(&mut session).unwrap();
    let kept = sync.ciphers.iter().find(|c| c.id == saved.id).unwrap();
    let name = passbundle_core::crypto::EncString::parse(kept.name.as_deref().unwrap()).unwrap();
    assert_eq!(name.decrypt_string(&org_key).unwrap().as_str(), "Router");

    // The owner isn't bound: Personal for them.
    owners.sync().unwrap();
    assert!(owners.new_item_places().personal());
    let ours = owners.save(None, &mine, &[]).unwrap();
    assert_eq!(
        owners
            .vault()
            .unwrap()
            .item(&ours.id)
            .unwrap()
            .organization_id,
        None
    );
}

/// An SSH key on the server comes through the core's sync: the core says
/// which client version's format it reads (server::CLIENT_VERSION), and a
/// server holds SSH keys back from a client that doesn't.
#[test]
fn an_ssh_key_comes_through_sync() {
    let Some(server) = server() else { return };
    let email = new_email("ssh");
    sign_up(&server, &email);
    let mut session = sign_in(&server, &email);
    let key = session.user_key().clone();
    let enc = |text: &str| json!(key.encrypt_str(text).to_string());
    let (sync, _) = server.sync(&mut session).unwrap();
    // As upstream's apps save one (type 5).
    server
        .save_item(
            &mut session,
            None,
            json!({
                "type": 5,
                "encryptedFor": sync.profile.id,
                "name": enc("Deploy key"),
                "notes": null,
                "favorite": false,
                "reprompt": 0,
                "folderId": null,
                "organizationId": null,
                "fields": [],
                "sshKey": {
                    "privateKey": enc("-----BEGIN OPENSSH PRIVATE KEY-----\nnot-a-real-key\n-----END OPENSSH PRIVATE KEY-----\n"),
                    "publicKey": enc("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINotARealKeyNotARealKeyNotARealKey0000 deploy"),
                    "keyFingerprint": enc("SHA256:not-a-real-fingerprint"),
                },
            }),
            &[],
        )
        .unwrap();

    let vault = open(&server, &mut session);
    let item = vault
        .items
        .iter()
        .find(|i| i.name == "Deploy key")
        .expect("the SSH key came through sync");
    assert_eq!(item.kind, ItemKind::SshKey);
    let ssh = item.ssh_key.as_ref().unwrap();
    assert_eq!(
        ssh.fingerprint.as_deref(),
        Some("SHA256:not-a-real-fingerprint")
    );
    assert!(ssh
        .public_key
        .as_deref()
        .is_some_and(|k| k.starts_with("ssh-ed25519 ")));
}

/// Making an account in the app (docs/core.md, "Making an account"): it signs
/// in at once, the email as typed counts as the email, another device signs
/// in with the master password and opens the (empty) vault, and the server
/// refuses a second account for the same email. A short master password is
/// refused before anything is sent (password_rules.rs).
#[test]
fn an_account_is_made_in_the_app_and_opens_elsewhere() {
    let Some(server) = server() else { return };
    let url = std::env::var("PB_TEST_SERVER").unwrap();
    let email = new_email("made");
    let dir = std::env::temp_dir().join(format!("pb-core-made-{}", uuid::Uuid::new_v4().simple()));
    let mut app = App::open(Store::new(&dir), Box::new(MemorySecretStore::default()));

    assert_eq!(
        app.sign_up(&url, &email, None, "too short").err(),
        Some(Error::MasterPassword(
            passbundle_core::password_rules::Refusal::Short
        ))
    );
    let step = app
        .sign_up(
            &url,
            &format!("  {} ", email.to_uppercase()),
            Some("Made in the app"),
            PASSWORD,
        )
        .unwrap();
    assert!(matches!(step, Step::Done));
    assert!(app.vault().unwrap().items.is_empty());

    // Made with a new account's settings (DESIGN.md, "Password KDFs"), which
    // the server keeps and answers at prelogin: Argon2id at 64 MiB, 6
    // passes, 4 lanes.
    let prelogin = server.prelogin(&email).unwrap();
    assert_eq!(
        (
            prelogin.kdf,
            prelogin.kdf_iterations,
            prelogin.kdf_memory,
            prelogin.kdf_parallelism
        ),
        (1, 6, Some(64), Some(4))
    );
    assert_eq!(
        Kdf::from_prelogin(&prelogin).unwrap(),
        passbundle_core::signup::KDF
    );

    // Another device: the master password opens the same account.
    let mut session = sign_in(&server, &email);
    assert!(open(&server, &mut session).items.is_empty());

    // The same email again.
    let other_dir =
        std::env::temp_dir().join(format!("pb-core-made-{}", uuid::Uuid::new_v4().simple()));
    let mut other = App::open(
        Store::new(&other_dir),
        Box::new(MemorySecretStore::default()),
    );
    assert!(other.sign_up(&url, &email, None, PASSWORD).is_err());
    let _ = std::fs::remove_dir_all(dir);
    let _ = std::fs::remove_dir_all(other_dir);
}

/// New accounts where they aren't open (docs/core.md, "Making an account").
/// A server's public settings say whether it takes any, which is what the
/// sign-in screen goes by: one that takes none says so, and is a PassBundle
/// server to sign in to all the same; one that takes them only from some
/// addresses says it takes them. Either refuses an account it won't take at
/// the first step, with why (`NoNewAccounts`), and an address the second
/// does take makes an account as anywhere.
#[test]
fn a_server_says_it_takes_no_new_accounts_and_refuses_one_with_why() {
    use passbundle_core::error::NoNewAccounts;

    // The usual test server takes them from anyone.
    if let Some(server) = server() {
        assert_eq!(server.takes_new_accounts(), Ok(Some(true)));
    }
    let other = |name: &str, how: &str| {
        test_server(
            name,
            &format!(
                "that part of the test of new accounts ({how} tools/test-server.sh starts one)"
            ),
        )
    };
    let dir = std::env::temp_dir().join(format!("pb-core-none-{}", uuid::Uuid::new_v4().simple()));
    let mut app = App::open(Store::new(&dir), Box::new(MemorySecretStore::default()));
    // The refusal, from a server that says why. One from before it did
    // (passbundle-server without `new_account_refused`) refuses in its older
    // words, and this says so rather than pass for the whole test.
    let refused = |refusal: Option<Error>, why: NoNewAccounts| match refusal {
        Some(Error::NoNewAccounts(said)) => assert_eq!(said, why),
        Some(Error::Server(said)) if said == "Registration not allowed or user already exists" => {
            eprintln!("This server refuses a new account without saying why ({why:?}): it's from before it did, and that part isn't tested against it.");
        }
        other => panic!("a new account was refused with {other:?}, not {why:?}"),
    };

    if let Some(url) = other(
        "PB_TEST_SERVER_CLOSED",
        "SIGNUPS_ALLOWED=false INVITATIONS_ALLOWED=false",
    ) {
        let server = Server::new(&url, Device::this_one(&Device::new_identifier())).unwrap();
        assert_eq!(server.takes_new_accounts(), Ok(Some(false)));
        assert_eq!(server.check(), Ok(()));
        refused(
            app.sign_up(&url, &new_email("closed"), None, PASSWORD)
                .err(),
            NoNewAccounts::Closed,
        );
        assert!(matches!(app.state(), State::SignedOut { .. }));
    }

    if let Some(url) = other(
        "PB_TEST_SERVER_SOME_ADDRESSES",
        "SIGNUPS_DOMAINS_WHITELIST=core.example.test",
    ) {
        let server = Server::new(&url, Device::this_one(&Device::new_identifier())).unwrap();
        assert_eq!(server.takes_new_accounts(), Ok(Some(true)));
        let elsewhere = format!(
            "elsewhere-{}@other.example.test",
            &uuid::Uuid::new_v4().to_string()[..8]
        );
        refused(
            app.sign_up(&url, &elsewhere, None, PASSWORD).err(),
            NoNewAccounts::Address,
        );
        assert!(matches!(app.state(), State::SignedOut { .. }));
        // An address it takes.
        let step = app
            .sign_up(&url, &new_email("taken"), None, PASSWORD)
            .unwrap();
        assert!(matches!(step, Step::Done));
    }
    let _ = std::fs::remove_dir_all(dir);
}

/// The generator's settings follow the account (core/src/synced_settings.rs):
/// chosen on one device, they're the choices on another once it signs in;
/// the server has them only encrypted; and a change on the second comes back
/// to the first at its next sync.
#[test]
fn the_generators_settings_follow_the_account_to_another_device() {
    use passbundle_core::generator::{Kind, Options};

    let Some(server) = server() else { return };
    let url = std::env::var("PB_TEST_SERVER").unwrap();
    let email = new_email("generator");
    sign_up(&server, &email);
    let device = || {
        let dir = std::env::temp_dir().join(format!(
            "pb-core-generator-{}",
            uuid::Uuid::new_v4().simple()
        ));
        App::open(Store::new(&dir), Box::new(MemorySecretStore::default()))
    };

    let mut first = device();
    first.sign_in(&url, &email, PASSWORD).unwrap();
    let chosen = Options {
        kind: Kind::Passphrase,
        length: 33,
        symbols: false,
        words: 9,
        separator: ".".into(),
        ..Options::default()
    };
    first.generate(&chosen).unwrap();
    first.sync_settings().unwrap();

    let mut session = sign_in(&server, &email);
    let saved = server
        .raw(&mut session, "GET", "/api/keykeeper/settings", None)
        .unwrap();
    let data = saved["data"].as_str().unwrap();
    assert!(data.starts_with("2."), "{data}");
    assert!(!data.contains("passphrase"));

    let mut second = device();
    second.sign_in(&url, &email, PASSWORD).unwrap();
    second.sync().unwrap();
    let there = second.generator_options();
    assert_eq!(there.kind, Kind::Passphrase);
    assert_eq!(there.length, 33);
    assert!(!there.symbols);
    assert_eq!(there.words, 9);
    assert_eq!(there.separator, ".");

    second
        .generate(&Options {
            length: 50,
            ..there
        })
        .unwrap();
    second.sync_settings().unwrap();
    first.sync().unwrap();
    assert_eq!(first.generator_options().length, 50);
    assert_eq!(first.generator_options().words, 9);
}

/// A device of the app's own, on a folder of its own, signed in.
fn signed_in_app(url: &str, email: &str) -> App {
    let dir = std::env::temp_dir().join(format!("pb-core-app-{}", uuid::Uuid::new_v4().simple()));
    let mut app = App::open(Store::new(&dir), Box::new(MemorySecretStore::default()));
    assert_eq!(app.sign_in(url, email, PASSWORD).unwrap(), Step::Done);
    app
}

/// A new organization, as an app makes one (its id, its key wrapped to the
/// owner's quantum-safe key, its own key pairs, and a first shared folder,
/// "IT"): its id and key.
fn new_organization(server: &Server, session: &mut Session, email: &str) -> (String, SymmetricKey) {
    let vault = open(server, session);
    let org_key = SymmetricKey::generate();
    let org_private = PrivateKey::generate().unwrap();
    // Its id, its quantum-safe key pair, and its key wrapped to the owner's
    // quantum-safe key for that id, as an app makes them.
    let org_id = uuid::Uuid::new_v4().to_string();
    let org_hybrid = HybridKey::generate();
    let created = server
        .raw(
            session,
            "POST",
            "/api/organizations",
            Some(json!({
                "name": "Contoso",
                "billingEmail": email,
                "collectionName": org_key.encrypt_str("IT").to_string(),
                "keykeeperId": &org_id,
                "key": wrap_key(
                    vault.hybrid_public_key().unwrap(),
                    Purpose::OrganizationKey,
                    &[org_id.as_str(), vault.user_id.as_str()],
                    &org_key,
                )
                .unwrap(),
                "keys": {
                    "publicKey": STANDARD.encode(org_private.public_key_der()),
                    "encryptedPrivateKey": org_key.encrypt(&org_private.to_pkcs8_der()).to_string(),
                },
                "keykeeperKemPublicKey": org_hybrid.public_key_base64(),
                "keykeeperKemPrivateKey": org_hybrid.seal_private_form(&org_key).to_string(),
                "planType": 0,
            })),
        )
        .unwrap();
    assert_eq!(created["id"].as_str(), Some(org_id.as_str()));
    (org_id, org_key)
}

/// Templates (src/templates.rs): an item the web vault made from one (its
/// fields, then the field that records the template) keeps the template
/// and every field, in order, when the app edits it, a yes-or-no field
/// included; and one the app makes from a template is recorded as the web
/// vault records it.
#[test]
fn templated_items_keep_their_template_and_fields_through_the_apps_edits() {
    use passbundle_core::templates::{self, TEMPLATE_FIELD};

    let Some(server) = server() else { return };
    let url = std::env::var("PB_TEST_SERVER").unwrap();
    let email = new_email("templates");
    sign_up(&server, &email);
    let mut session = sign_in(&server, &email);
    let user_key = session.user_key().clone();
    let user_id = open(&server, &mut session).user_id;
    let enc = |text: &str| json!(user_key.encrypt_str(text).to_string());

    // As the web vault saves a Wi-Fi network (a note) and a domain (a login).
    let marker = |id: &str, name: &str| format!(r#"{{"id":"{id}","name":"{name}","v":1}}"#);
    let wifi = server
        .raw(
            &mut session,
            "POST",
            "/api/ciphers",
            Some(json!({
                "type": 2,
                "name": enc("Office Wi-Fi"),
                "notes": enc("The guest network is separate."),
                "secureNote": { "type": 0 },
                "fields": [
                    { "name": enc("Network name"), "value": enc("Contoso"), "type": 0, "linkedId": null },
                    { "name": enc("Password"), "value": enc("not-a-real-password-wifi"), "type": 1, "linkedId": null },
                    { "name": enc("Security type"), "value": enc("WPA2"), "type": 0, "linkedId": null },
                    { "name": enc(TEMPLATE_FIELD), "value": enc(&marker("wifi", "Wi-Fi network")), "type": 0, "linkedId": null },
                ],
                "favorite": false,
                "reprompt": 0,
                "encryptedFor": user_id,
            })),
        )
        .unwrap();
    let wifi_id = wifi["id"].as_str().unwrap().to_owned();
    let domain = server
        .raw(
            &mut session,
            "POST",
            "/api/ciphers",
            Some(json!({
                "type": 1,
                "name": enc("contoso.example"),
                "login": { "username": enc("hostmaster"), "password": enc("not-a-real-password-dns"), "uris": [] },
                "fields": [
                    { "name": enc("Domain name"), "value": enc("contoso.example"), "type": 0, "linkedId": null },
                    { "name": enc("Registrar"), "value": enc("Example Registrar"), "type": 0, "linkedId": null },
                    { "name": enc("Auto-renew"), "value": enc("true"), "type": 2, "linkedId": null },
                    { "name": enc(TEMPLATE_FIELD), "value": enc(&marker("domain", "Domain")), "type": 0, "linkedId": null },
                ],
                "favorite": false,
                "reprompt": 0,
                "encryptedFor": user_id,
            })),
        )
        .unwrap();
    let domain_id = domain["id"].as_str().unwrap().to_owned();

    let mut app = signed_in_app(&url, &email);
    let vault = app.vault().unwrap();
    let item = vault.item(&wifi_id).unwrap();
    assert_eq!(templates::category(item), "wifi");
    assert_eq!(
        templates::template_of(item).map(|(id, name, _)| (id, name)),
        Some(("wifi".to_owned(), "Wi-Fi network".to_owned()))
    );
    // The editor gets the template's fields, not the record of the template.
    let mut draft = ItemDraft::of(item);
    let names: Vec<&str> = draft.fields.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(names, ["Network name", "Password", "Security type"]);
    draft.fields[2].value = Zeroizing::new("WPA3".into());
    draft.name = "Office Wi-Fi (5 GHz)".into();
    app.save(Some(&wifi_id), &draft, &[]).unwrap();

    let item = app.vault().unwrap().item(&domain_id).unwrap();
    assert_eq!(templates::category(item), "domain");
    let mut draft = ItemDraft::of(item);
    assert!(draft.fields[2].boolean);
    draft.fields[2].value = Zeroizing::new("false".into());
    app.save(Some(&domain_id), &draft, &[]).unwrap();

    // As the server keeps them: every field, in order, of the same kinds,
    // the template still recorded, last, as it was.
    let (sync, _) = server.sync(&mut session).unwrap();
    let saved = |id: &str| -> Vec<(String, String, u8)> {
        let cipher = sync.ciphers.iter().find(|c| c.id == id).unwrap();
        cipher
            .fields
            .iter()
            .flatten()
            .map(|f| {
                let open = |t: &Option<String>| {
                    t.as_deref()
                        .map(|t| {
                            passbundle_core::crypto::EncString::parse(t)
                                .unwrap()
                                .decrypt_string(&user_key)
                                .unwrap()
                                .to_string()
                        })
                        .unwrap_or_default()
                };
                (open(&f.name), open(&f.value), f.kind)
            })
            .collect()
    };
    let field = |n: &str, v: &str, k: u8| (n.to_owned(), v.to_owned(), k);
    assert_eq!(
        saved(&wifi_id),
        [
            field("Network name", "Contoso", 0),
            field("Password", "not-a-real-password-wifi", 1),
            field("Security type", "WPA3", 0),
            field(TEMPLATE_FIELD, &marker("wifi", "Wi-Fi network"), 0),
        ]
    );
    assert_eq!(
        saved(&domain_id),
        [
            field("Domain name", "contoso.example", 0),
            field("Registrar", "Example Registrar", 0),
            field("Auto-renew", "false", 2),
            field(TEMPLATE_FIELD, &marker("domain", "Domain"), 0),
        ]
    );
    let item = app.vault().unwrap().item(&wifi_id).unwrap();
    assert_eq!(item.name, "Office Wi-Fi (5 GHz)");
    assert_eq!(templates::category(item), "wifi");

    // A new server from the app's New item picker: recorded as the web vault records it.
    let draft = ItemDraft {
        name: "Build server".into(),
        username: Some("deploy".into()),
        password: secret("not-a-real-password-build"),
        fields: ["Hostname", "Port", "Operating system"]
            .iter()
            .zip(["10.0.4.12", "22", "Debian"])
            .map(|(name, value)| Field {
                name: (*name).into(),
                value: Zeroizing::new(value.into()),
                hidden: false,
                boolean: false,
            })
            .collect(),
        template: Some(("server".into(), "Server".into())),
        ..ItemDraft::default()
    };
    app.save(None, &draft, &[]).unwrap();
    let made = app
        .vault()
        .unwrap()
        .items
        .iter()
        .find(|i| i.name == "Build server")
        .unwrap();
    let id = made.id.clone();
    assert_eq!(templates::category(made), "server");
    let fields = {
        let (sync, _) = server.sync(&mut session).unwrap();
        let cipher = sync.ciphers.into_iter().find(|c| c.id == id).unwrap();
        cipher.fields.unwrap()
    };
    let last = fields.last().unwrap();
    let open = |t: &Option<String>| {
        passbundle_core::crypto::EncString::parse(t.as_deref().unwrap())
            .unwrap()
            .decrypt_string(&user_key)
            .unwrap()
            .to_string()
    };
    assert_eq!(open(&last.name), TEMPLATE_FIELD);
    assert_eq!(open(&last.value), marker("server", "Server"));
    assert_eq!(last.kind, 0);
    assert_eq!(fields.len(), 4);
}

/// Shared folders' permissions (docs/core.md, "Folders and permissions"):
/// a member whose shared folder hides passwords gets an organization's item
/// to see, but not its secrets, nor to edit or delete it; in one where they
/// can edit, they can; and moving an item into a folder they can't add to
/// is refused by the server, with the item left where it was.
#[test]
fn a_shared_folders_permissions_hold_in_the_app() {
    let Some(server) = server() else { return };
    let url = std::env::var("PB_TEST_SERVER").unwrap();
    let owner = new_email("owner");
    let member = new_email("member");
    sign_up(&server, &owner);
    sign_up(&server, &member);
    let mut session = sign_in(&server, &owner);
    let (org_id, org_key) = new_organization(&server, &mut session, &owner);
    let vault = open(&server, &mut session);
    let it = vault.collections.keys().next().unwrap().clone();
    let projects = server
        .raw(
            &mut session,
            "POST",
            &format!("/api/organizations/{org_id}/collections"),
            Some(json!({ "name": org_key.encrypt_str("Projects/Web").to_string(), "groups": [], "users": [] })),
        )
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // The member: invited with "can view, except passwords" in IT and "can
    // edit" in Projects/Web (accepted at once, as a server without email
    // does for an account that exists), then confirmed with the
    // organization's key sealed to their public key.
    server
        .raw(
            &mut session,
            "POST",
            &format!("/api/organizations/{org_id}/users/invite"),
            Some(json!({
                "emails": [member],
                "groups": [],
                "type": 2,
                "collections": [
                    { "id": it, "readOnly": true, "hidePasswords": true, "manage": false },
                    { "id": projects, "readOnly": false, "hidePasswords": false, "manage": false },
                ],
                "permissions": {},
            })),
        )
        .unwrap();
    let members = server
        .raw(
            &mut session,
            "GET",
            &format!("/api/organizations/{org_id}/users"),
            None,
        )
        .unwrap();
    let joined = members["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["email"] == member.as_str())
        .unwrap();
    let public = server
        .raw(
            &mut session,
            "GET",
            &format!(
                "/api/users/{}/public-key",
                joined["userId"].as_str().unwrap()
            ),
            None,
        )
        .unwrap();
    let public = STANDARD
        .decode(public["keykeeperKemPublicKey"].as_str().unwrap())
        .unwrap();
    server
        .raw(
            &mut session,
            "POST",
            &format!(
                "/api/organizations/{org_id}/users/{}/confirm",
                joined["id"].as_str().unwrap()
            ),
            Some(json!({ "key": wrap_key(
                &public,
                Purpose::OrganizationKey,
                &[&*org_id, joined["userId"].as_str().unwrap()],
                &org_key,
            )
            .unwrap() })),
        )
        .unwrap();

    // The owner's items, one in each shared folder, and a template in IT
    // whose hidden field has a default.
    let vault = open(&server, &mut session);
    let field = |name: &str, value: &str, hidden: bool| Field {
        name: name.into(),
        value: Zeroizing::new(value.into()),
        hidden,
        boolean: false,
    };
    let template = ItemDraft {
        note: true,
        name: "Router".into(),
        organization_id: Some(org_id.clone()),
        fields: vec![
            field("Model", "not-a-real-model", false),
            field("Admin PIN", "not-a-real-pin", true),
        ],
        ..ItemDraft::default()
    };
    // The definition, as the web vault's template editor stores it: the
    // app's own editor never names a field that (`Field::reserved_name`).
    let mut template = vault.encrypt_item(&template, None).unwrap();
    template["fields"].as_array_mut().unwrap().push(json!({
        "name": org_key.encrypt_str(passbundle_core::templates::DEFINITION_FIELD).to_string(),
        "value": org_key.encrypt_str(r#"{"id":"office-router","base":"note","v":1}"#).to_string(),
        "type": 0,
        "linkedId": null,
    }));
    server
        .save_item(&mut session, None, template, std::slice::from_ref(&it))
        .unwrap();
    for (name, password, folder) in [
        ("Office Wi-Fi", "not-a-real-password-it", &it),
        ("Project wiki", "not-a-real-password-wiki", &projects),
    ] {
        let draft = ItemDraft {
            name: name.into(),
            username: Some("not-a-real-user".into()),
            password: secret(password),
            organization_id: Some(org_id.clone()),
            ..ItemDraft::default()
        };
        server
            .save_item(
                &mut session,
                None,
                vault.encrypt_item(&draft, None).unwrap(),
                std::slice::from_ref(folder),
            )
            .unwrap();
    }

    let mut app = signed_in_app(&url, &member);
    let vault = app.vault().unwrap();
    let find = |name: &str| vault.items.iter().find(|i| i.name == name).unwrap();
    let wifi = find("Office Wi-Fi");
    let wiki = find("Project wiki");
    let (wifi_id, wiki_id) = (wifi.id.clone(), wiki.id.clone());
    let hidden = vault.grid(wifi);
    assert!(!hidden.see_passwords && !hidden.edit && !hidden.delete);
    assert!(hidden.view_history);
    let editable = vault.grid(wiki);
    assert!(editable.see_passwords && editable.edit && editable.delete);
    assert!(!vault.collection_grids[&it].create);
    assert!(vault.collection_grids[&projects].create);
    // "Projects/Web" has no "Projects" to sit in: it stays whole, at the top.
    let collections: Vec<(String, String)> = vault
        .collections
        .iter()
        .map(|(id, name)| (id.clone(), name.clone()))
        .collect();
    let nested = passbundle_core::places::nest(&collections);
    assert!(nested.iter().all(|n| n.depth == 0));

    // Its secrets aren't copied or filled, its plain values are, and it
    // isn't edited.
    for what in ["password", "totp"] {
        assert!(matches!(
            app.value_to_copy(&wifi_id, what),
            Err(Error::Refused(_))
        ));
    }
    assert_eq!(
        app.value_to_copy(&wifi_id, "username").unwrap().as_str(),
        "not-a-real-user"
    );
    // The template's hidden default isn't handed to them; its plain one is.
    let groups = passbundle_core::templates::groups(app.vault().unwrap(), |item| app.may_use(item));
    let router = groups
        .iter()
        .flat_map(|g| &g.templates)
        .find(|t| t.id == "office-router")
        .unwrap();
    let default = |label: &str| {
        router
            .fields
            .iter()
            .find(|f| f.label == label)
            .unwrap()
            .value
            .clone()
    };
    assert_eq!(default("Model").as_deref(), Some("not-a-real-model"));
    assert_eq!(default("Admin PIN"), None);
    let draft = ItemDraft::of(app.vault().unwrap().item(&wifi_id).unwrap());
    assert!(app
        .save(Some(&wifi_id), &draft, std::slice::from_ref(&it))
        .is_err());

    // Moving the wiki into IT, where the member can't add items, is refused
    // before anything is saved, as the server would refuse it; edited where
    // it is, it's saved.
    let mut draft = ItemDraft::of(app.vault().unwrap().item(&wiki_id).unwrap());
    draft.name = "Project wiki (team)".into();
    let moved = app.save(Some(&wiki_id), &draft, std::slice::from_ref(&it));
    assert!(matches!(moved, Err(Error::Refused(_))), "{moved:?}");
    assert_eq!(
        app.vault().unwrap().item(&wiki_id).unwrap().name,
        "Project wiki"
    );
    app.save(Some(&wiki_id), &draft, std::slice::from_ref(&projects))
        .unwrap();
    let wiki = app.vault().unwrap().item(&wiki_id).unwrap();
    assert_eq!(wiki.name, "Project wiki (team)");
    assert_eq!(wiki.collection_ids, std::slice::from_ref(&projects));

    // The owner moves it, and it goes.
    let mut owner_app = signed_in_app(&url, &owner);
    let draft = ItemDraft::of(owner_app.vault().unwrap().item(&wiki_id).unwrap());
    owner_app
        .save(Some(&wiki_id), &draft, &[it.clone(), projects.clone()])
        .unwrap();
    let mut held = owner_app
        .vault()
        .unwrap()
        .item(&wiki_id)
        .unwrap()
        .collection_ids
        .clone();
    held.sort();
    let mut both = vec![it.clone(), projects.clone()];
    both.sort();
    assert_eq!(held, both);

    // An earlier version of the Wi-Fi: the member, who can't see its
    // passwords, gets when it was saved and by whom, and no contents; nor
    // may they clear its history.
    let mut draft = ItemDraft::of(owner_app.vault().unwrap().item(&wifi_id).unwrap());
    draft.password = secret("not-a-real-password-it-2");
    owner_app.save(Some(&wifi_id), &draft, &[]).unwrap();
    app.sync().unwrap();
    let history = app.history(&wifi_id).unwrap();
    assert!(history.hide_passwords);
    assert!(!history.versions.is_empty());
    assert!(history.versions.iter().all(|v| v.item.is_none()));
    assert!(matches!(
        app.delete_history(&wifi_id, None),
        Err(Error::Refused(_))
    ));
    // The owner sees the version, with the password it had.
    let history = owner_app.history(&wifi_id).unwrap();
    assert!(!history.hide_passwords);
    let old = history.versions[0].item.as_ref().unwrap();
    assert_eq!(
        old.password.as_deref().map(String::as_str),
        Some("not-a-real-password-it")
    );
}

/// Item history (history.rs): an item's earlier versions come back opened,
/// compared field by field with the item now; restoring one is a normal
/// edit, which keeps its template and puts the replaced password in the
/// password history; and clearing it leaves none.
#[test]
fn an_items_versions_compare_restore_and_clear() {
    use passbundle_core::history;
    use passbundle_core::templates::{self, TEMPLATE_FIELD};

    let Some(server) = server() else { return };
    let url = std::env::var("PB_TEST_SERVER").unwrap();
    let email = new_email("history");
    sign_up(&server, &email);
    let mut app = signed_in_app(&url, &email);

    // A server's login, from the template, then two edits.
    let field = |name: &str, value: &str| Field {
        name: name.into(),
        value: Zeroizing::new(value.into()),
        hidden: false,
        boolean: false,
    };
    let draft = ItemDraft {
        name: "Build server".into(),
        username: Some("deploy".into()),
        password: secret("not-a-real-password-v1"),
        fields: vec![field("Hostname", "10.0.4.12"), field("Port", "22")],
        template: Some(("server".into(), "Server".into())),
        ..ItemDraft::default()
    };
    app.save(None, &draft, &[]).unwrap();
    let id = app.vault().unwrap().items[0].id.clone();
    let mut draft = ItemDraft::of(app.vault().unwrap().item(&id).unwrap());
    draft.password = secret("not-a-real-password-v2");
    draft.fields[1].value = Zeroizing::new("2222".into());
    app.save(Some(&id), &draft, &[]).unwrap();
    let mut draft = ItemDraft::of(app.vault().unwrap().item(&id).unwrap());
    draft.name = "Build server (new)".into();
    draft.password = secret("not-a-real-password-v3");
    app.save(Some(&id), &draft, &[]).unwrap();

    // Newest first: the second, then the first.
    let versions: Vec<(String, String)> = app
        .history(&id)
        .unwrap()
        .versions
        .iter()
        .map(|v| {
            let item = v.item.as_ref().unwrap();
            (v.id.clone(), item.password.as_deref().unwrap().to_string())
        })
        .collect();
    assert_eq!(
        versions.iter().map(|(_, p)| p.as_str()).collect::<Vec<_>>(),
        ["not-a-real-password-v2", "not-a-real-password-v1"]
    );
    let first = versions[1].0.clone();
    let vault = app.vault().unwrap();
    let current = vault.item(&id).unwrap();
    let history = app.kept_history(&id).unwrap();
    let old = history.versions[1].item.as_ref().unwrap();
    let rows = history::rows(old, current, false);
    let changed: Vec<&str> = rows
        .iter()
        .filter(|r| r.changed)
        .map(|r| r.label.as_str())
        .collect();
    assert_eq!(changed, ["Name", "Password", "Port"]);
    // Secrets stay out until asked for.
    let password = rows.iter().find(|r| r.label == "Password").unwrap();
    assert!(password.secret && password.version.is_none());
    let shown = history::rows(old, current, true);
    let password = shown.iter().find(|r| r.label == "Password").unwrap();
    assert_eq!(password.version.as_deref(), Some("not-a-real-password-v1"));
    assert_eq!(password.current.as_deref(), Some("not-a-real-password-v3"));
    let opened: Vec<_> = history
        .versions
        .iter()
        .map(|v| v.item.as_ref().unwrap())
        .collect();
    assert_eq!(history::distinct(&opened, current), [true, true]);

    // Restored: the first version's contents, as a normal edit.
    app.restore_version(&id, &first).unwrap();
    let item = app.vault().unwrap().item(&id).unwrap();
    assert_eq!(item.name, "Build server");
    assert_eq!(
        item.password.as_deref().map(String::as_str),
        Some("not-a-real-password-v1")
    );
    assert_eq!(item.fields[1].value.as_str(), "22");
    assert_eq!(templates::category(item), "server");
    assert_eq!(item.fields.last().unwrap().name, TEMPLATE_FIELD);
    // The password it replaced is first in its password history.
    let session = sign_in(&server, &email);
    let opened = passbundle_core::crypto::EncString::parse(
        item.kept.password_history[0]["password"].as_str().unwrap(),
    )
    .unwrap()
    .decrypt_string(session.user_key())
    .unwrap();
    assert_eq!(opened.as_str(), "not-a-real-password-v3");

    // Cleared, for everyone: nothing left.
    app.delete_history(&id, None).unwrap();
    assert!(app.history(&id).unwrap().versions.is_empty());
}

/// One account's app on two devices, with an item of an organization's in the
/// first of its two shared folders: what a change made on the second device
/// meets in an editor open on the first since before it (docs/core.md,
/// "Saving").
struct TwoDevices {
    here: App,
    there: App,
    item: String,
    folders: [String; 2],
}

impl TwoDevices {
    fn new(server: &Server) -> TwoDevices {
        let url = std::env::var("PB_TEST_SERVER").unwrap();
        let email = new_email("meanwhile");
        sign_up(server, &email);
        let mut session = sign_in(server, &email);
        let (org_id, org_key) = new_organization(server, &mut session, &email);
        let vault = open(server, &mut session);
        let it = vault.collections.keys().next().unwrap().clone();
        let folder = json!({
            "name": org_key.encrypt_str("Projects").to_string(),
            "groups": [],
            "users": [],
        });
        let path = format!("/api/organizations/{org_id}/collections");
        let made = server.raw(&mut session, "POST", &path, Some(folder));
        let projects = made.unwrap()["id"].as_str().unwrap().to_owned();
        let mut here = signed_in_app(&url, &email);
        here.sync().unwrap();
        let draft = ItemDraft {
            name: "Router".into(),
            password: secret("not-a-real-password-1"),
            organization_id: Some(org_id),
            ..ItemDraft::default()
        };
        let item = here
            .save(None, &draft, std::slice::from_ref(&it))
            .unwrap()
            .id;
        let mut there = signed_in_app(&url, &email);
        there.sync().unwrap();
        TwoDevices {
            here,
            there,
            item,
            folders: [it, projects],
        }
    }

    /// The item's editor, opened now in this app and renamed in it.
    fn edited(&self, app: &App, name: &str) -> ItemDraft {
        let mut draft = ItemDraft::of(app.vault().unwrap().item(&self.item).unwrap());
        draft.name = name.into();
        draft
    }

    /// A sync here that nobody pressed Sync for: another app's website is
    /// given a passkey, whose new login is saved.
    fn a_passkey_is_made_here(&mut self, site: &str) {
        self.here
            .passkey_create(&passbundle_core::app::NewPasskey {
                rp_id: site,
                rp_name: None,
                user_handle: b"someone",
                user_name: Some("someone"),
                user_display_name: None,
                user_verified: true,
                discoverable: true,
                login: None,
                exclude: &[],
                app: None,
            })
            .unwrap();
    }

    /// The item as the server has it, seen from the other device.
    fn now(&mut self) -> &passbundle_core::vault::Item {
        self.there.sync().unwrap();
        self.there.vault().unwrap().item(&self.item).unwrap()
    }
}

/// By the time Save is pressed, the vault here has the other device's new
/// password: saving what the editor still shows would undo it.
#[test]
fn a_password_changed_elsewhere_while_the_editor_was_open_isnt_undone_by_saving() {
    let Some(server) = server() else { return };
    let mut two = TwoDevices::new(&server);
    let id = two.item.clone();
    let it = [two.folders[0].clone()];

    // Nothing changed meanwhile: saved.
    let editor = two.edited(&two.here, "Router, hall");
    two.a_passkey_is_made_here("one.example.test");
    two.here.save(Some(&id), &editor, &it).unwrap();
    assert_eq!(two.now().name, "Router, hall");

    let editor = two.edited(&two.here, "Router, stairs");
    let mut theirs = two.edited(&two.there, "Router, hall");
    theirs.password = secret("not-a-real-password-2");
    two.there.save(Some(&id), &theirs, &it).unwrap();
    two.a_passkey_is_made_here("two.example.test");
    let saved = two.here.save(Some(&id), &editor, &it);
    assert_eq!(
        two.now().password.as_deref().unwrap().as_str(),
        "not-a-real-password-2",
        "the new password was undone by a save that answered {saved:?}"
    );
    assert!(matches!(&saved, Err(Error::Refused(_))), "{saved:?}");

    // Opened again, it saves on top of the change.
    let editor = two.edited(&two.here, "Router, stairs");
    two.here.save(Some(&id), &editor, &it).unwrap();
    let now = two.now();
    assert_eq!(now.name, "Router, stairs");
    assert_eq!(
        now.password.as_deref().unwrap().as_str(),
        "not-a-real-password-2"
    );
}

/// What this app did to the item itself since the editor opened is no reason
/// to refuse the editor's save: an earlier save of the same editor, with a
/// move or without, a file added, a star, and one of the person's own folders.
#[test]
fn an_editor_saves_after_what_the_app_did_itself_while_it_was_open() {
    let Some(server) = server() else { return };
    let mut two = TwoDevices::new(&server);
    let id = two.item.clone();
    let [it, projects] = two.folders.clone().map(|folder| [folder]);

    // Saved twice, then moved and saved again.
    let mut editor = two.edited(&two.here, "Router, hall");
    two.here.save(Some(&id), &editor, &it).unwrap();
    editor.name = "Router, stairs".into();
    two.here.save(Some(&id), &editor, &it).unwrap();
    assert_eq!(two.now().name, "Router, stairs");
    let mut editor = two.edited(&two.here, "Router, cellar");
    two.here.save(Some(&id), &editor, &projects).unwrap();
    editor.name = "Router, roof".into();
    two.here.save(Some(&id), &editor, &projects).unwrap();
    let now = two.now();
    assert_eq!(now.name, "Router, roof");
    assert_eq!(now.collection_ids, projects);

    // A file added, and a star.
    let editor = two.edited(&two.here, "Router, attic");
    let (file, _) = file_to_attach("plan.txt", 2_000);
    two.here.attach(&id, &file, "").unwrap();
    two.here.set_favorite(&id, true).unwrap();
    two.here.save(Some(&id), &editor, &projects).unwrap();
    let now = two.now();
    assert_eq!(now.name, "Router, attic");
    assert_eq!(now.attachments.len(), 1);

    // One of the person's own, put in a folder.
    let own = item_for_files(&mut two.here, "Own");
    let folder = two.here.create_folder("Home").unwrap();
    two.item = own.clone();
    let editor = two.edited(&two.here, "Own, renamed");
    let into = passbundle_core::app::Bulk::Folder(Some(folder.clone()));
    let put = two.here.bulk(std::slice::from_ref(&own), &into, None);
    assert_eq!(put.unwrap().done, std::slice::from_ref(&own));
    two.here.save(Some(&own), &editor, &[]).unwrap();
    let now = two.now();
    assert_eq!(now.name, "Own, renamed");
}

/// Moved to another shared folder on the other device, which leaves the
/// item's date as it was: saving the editor, which shows the folder it was
/// in, would move it back, to the people who no longer have it.
#[test]
fn an_item_moved_elsewhere_while_the_editor_was_open_isnt_moved_back_by_saving() {
    let Some(server) = server() else { return };
    let mut two = TwoDevices::new(&server);
    let id = two.item.clone();
    let [it, projects] = two.folders.clone();

    let editor = two.edited(&two.here, "Router, hall");
    let away = passbundle_core::app::Bulk::SharedFolder {
        to: projects.clone(),
        from: Some(it.clone()),
    };
    let moved = two.there.bulk(std::slice::from_ref(&id), &away, None);
    assert_eq!(moved.unwrap().done, std::slice::from_ref(&id));
    two.a_passkey_is_made_here("one.example.test");
    let saved = two.here.save(Some(&id), &editor, std::slice::from_ref(&it));
    assert_eq!(
        two.now().collection_ids,
        [projects],
        "it was moved back by a save that answered {saved:?}"
    );
    assert!(matches!(&saved, Err(Error::Refused(_))), "{saved:?}");
}

/// A device the account knows asking to sign in with a device (docs/core.md,
/// "Approving a sign-in"), as the web vault and the extension ask: a new
/// hybrid key pair and an access code (DESIGN.md in the meta repo,
/// "Quantum-safe requests"). Its id, key pair, and code.
fn ask_to_sign_in(url: &str, email: &str, device: &str) -> (String, HybridKey, String) {
    let key = HybridKey::generate();
    let code = uuid::Uuid::new_v4().simple().to_string()[..25].to_owned();
    let (status, body) = ask_with_key(url, email, device, &key.public_key_base64(), &code);
    assert_eq!(status, 200, "{body}");
    (body["id"].as_str().unwrap().to_owned(), key, code)
}

/// A request to sign in with a device carrying `public_key` (base64): the
/// server's status and answer.
fn ask_with_key(
    url: &str,
    email: &str,
    device: &str,
    public_key: &str,
    code: &str,
) -> (u16, serde_json::Value) {
    let kind = Device::this_one(device).kind.to_string();
    let response = ureq::post(format!("{url}/api/auth-requests"))
        .header("Device-Type", &kind)
        .config()
        .http_status_as_error(false)
        .build()
        .send_json(json!({
            "email": email,
            "deviceIdentifier": device,
            "publicKey": public_key,
            "accessCode": code,
            "type": 0,
        }))
        .unwrap();
    let status = response.status().as_u16();
    let body: serde_json::Value = response.into_body().read_json().unwrap_or_default();
    (status, body)
}

/// The asking device reading its answer with its access code: the status,
/// and the wrapped key if there's one.
fn read_answer(url: &str, device: &str, id: &str, code: &str) -> (u16, Option<String>) {
    let kind = Device::this_one(device).kind.to_string();
    let response = ureq::get(format!("{url}/api/auth-requests/{id}/response?code={code}"))
        .header("Device-Type", &kind)
        .config()
        .http_status_as_error(false)
        .build()
        .call()
        .unwrap();
    let status = response.status().as_u16();
    let body: serde_json::Value = response.into_body().read_json().unwrap_or_default();
    (status, body["key"].as_str().map(str::to_owned))
}

#[test]
fn a_sign_in_from_another_device_is_approved_in_the_app_and_the_key_reaches_only_it() {
    let Some(server) = server() else { return };
    let url = std::env::var("PB_TEST_SERVER").unwrap();
    let email = new_email("approval");
    sign_up(&server, &email);
    // The device that asks signed in before, so the account knows it.
    let asking = Device::new_identifier();
    let first = Server::new(&url, Device::this_one(&asking)).unwrap();
    sign_in(&first, &email);
    let user_key = sign_in(&server, &email).user_key().to_bytes();
    let mut app = signed_in_app(&url, &email);

    // The server takes no RSA key for a request any more, as upstream's
    // apps and earlier builds of ours make (DESIGN.md in the meta repo,
    // "Quantum-safe requests"), and says to update.
    let rsa = PrivateKey::generate().unwrap();
    let (status, refused) = ask_with_key(
        &url,
        &email,
        &asking,
        &STANDARD.encode(rsa.public_key_der()),
        "ABCDEFGHJKLMNPQRSTUVWXYZa",
    );
    assert_eq!(status, 400, "{refused}");
    assert!(refused.to_string().contains("quantum-safe"), "{refused}");

    let (id, key_pair, code) = ask_to_sign_in(&url, &email, &asking);
    let listed = app.sign_in_requests().unwrap();
    assert_eq!(listed.len(), 1);
    let request = &listed[0];
    assert_eq!(request.id, id);
    assert_eq!(
        request.fingerprint,
        passbundle_core::device_approval::fingerprint_phrase(&email, key_pair.public_key())
    );
    assert_eq!(request.ip, "127.0.0.1");
    assert!(request.device.starts_with("App on "), "{}", request.device);
    assert!(request.left > 14 * 60 && request.left <= 15 * 60);

    // Approving waits for the person to confirm it's them, and for the
    // phrase they were shown; nothing is sent until then.
    assert_eq!(
        app.answer_sign_in_request(&id, &request.fingerprint, true),
        Err(Error::ConfirmFirst)
    );
    app.confirm_with_master_password(PASSWORD).unwrap();
    assert!(matches!(
        app.answer_sign_in_request(&id, "not-the-phrase-shown-here", true),
        Err(Error::Refused(_))
    ));
    assert_eq!(read_answer(&url, &asking, &id, &code), (200, None));

    // The wrong phrase used the confirmation up: once more.
    app.confirm_with_master_password(PASSWORD).unwrap();
    app.answer_sign_in_request(&id, &request.fingerprint, true)
        .unwrap();
    assert!(app.sign_in_requests().unwrap().is_empty());
    // Only the asking device's key opens what the app sent, as a sign-in
    // approval for this request and email: the user key.
    let (status, key) = read_answer(&url, &asking, &id, &code);
    assert_eq!(status, 200);
    let key = key.unwrap();
    assert!(key.starts_with("pq1."), "{key}");
    use passbundle_core::device_signin::open_approval;
    assert_eq!(
        &*open_approval(&key_pair, &id, &email, &key)
            .unwrap()
            .to_bytes(),
        &*user_key
    );
    assert!(open_approval(&HybridKey::generate(), &id, &email, &key).is_err());
    assert!(open_approval(&key_pair, &id, "someone-else@example.test", &key).is_err());
    // And it signs in with its access code.
    let mut signed_in = ureq::post(format!("{url}/identity/connect/token"))
        .send_form([
            ("grant_type", "password"),
            ("username", email.as_str()),
            ("password", code.as_str()),
            ("authRequest", id.as_str()),
            ("scope", "api offline_access"),
            ("client_id", "desktop"),
            ("deviceType", &Device::this_one(&asking).kind.to_string()),
            ("deviceIdentifier", asking.as_str()),
            ("deviceName", "asking"),
        ])
        .unwrap();
    let token: serde_json::Value = signed_in.body_mut().read_json().unwrap();
    assert!(token["access_token"].is_string());

    // One confirmation, one approval; biometrics confirm too (the OS's
    // stored user key, given back for the approval), but only this vault's
    // key, and unlocking with it again isn't confirming.
    let (second, _, second_code) = ask_to_sign_in(&url, &email, &asking);
    let phrase = app.sign_in_requests().unwrap()[0].fingerprint.clone();
    assert_eq!(
        app.answer_sign_in_request(&second, &phrase, true),
        Err(Error::ConfirmFirst)
    );
    assert!(matches!(
        app.confirm_approval_with_key(SymmetricKey::generate()),
        Err(Error::Refused(_))
    ));
    app.unlock_with_key(SymmetricKey::from_bytes(&user_key).unwrap())
        .unwrap();
    assert_eq!(
        app.answer_sign_in_request(&second, &phrase, true),
        Err(Error::ConfirmFirst)
    );
    // A confirmation is used up by a denial too. Denying needs none, and
    // sends no key: the request is gone.
    app.confirm_approval_with_key(SymmetricKey::from_bytes(&user_key).unwrap())
        .unwrap();
    app.answer_sign_in_request(&second, "", false).unwrap();
    assert!(app.sign_in_requests().unwrap().is_empty());
    assert_eq!(read_answer(&url, &asking, &second, &second_code).0, 400);
    let (fourth, _, _) = ask_to_sign_in(&url, &email, &asking);
    let phrase = app.sign_in_requests().unwrap()[0].fingerprint.clone();
    assert_eq!(
        app.answer_sign_in_request(&fourth, &phrase, true),
        Err(Error::ConfirmFirst)
    );
    // And by an approval that went wrong (the wrong phrase).
    app.confirm_with_master_password(PASSWORD).unwrap();
    assert!(app
        .answer_sign_in_request(&fourth, "not-the-phrase-shown-here", true)
        .is_err());
    assert_eq!(
        app.answer_sign_in_request(&fourth, &phrase, true),
        Err(Error::ConfirmFirst)
    );

    // An approval wrapped with RSA, as upstream's apps send it, is refused
    // by the server with nothing kept, and so is a wrap to another key.
    let mut approver = sign_in(&server, &email);
    let rsa_wrap = passbundle_core::crypto::encrypt_for(&rsa.public_key_der(), &user_key)
        .unwrap()
        .to_string();
    assert!(rsa_wrap.starts_with("4."));
    let refused = server
        .answer_sign_in_request(&mut approver, &fourth, Some(rsa_wrap.as_str()))
        .unwrap_err();
    assert!(refused.to_string().contains("RSA"), "{refused}");
    let elsewhere = passbundle_core::device_approval::wrap_user_key(
        HybridKey::generate().public_key(),
        &fourth,
        &email,
        &SymmetricKey::from_bytes(&user_key).unwrap(),
    )
    .unwrap();
    assert!(server
        .answer_sign_in_request(&mut approver, &fourth, Some(elsewhere.as_str()))
        .is_err());
    assert_eq!(app.sign_in_requests().unwrap().len(), 1);

    // Turned off on this device (which needs confirming first), approving
    // doesn't ask.
    assert_eq!(app.set_confirm_approvals(false), Err(Error::ConfirmFirst));
    app.confirm_with_master_password(PASSWORD).unwrap();
    app.set_confirm_approvals(false).unwrap();
    assert!(!app.confirm_approvals());
    app.answer_sign_in_request(&fourth, &phrase, true).unwrap();

    // Another account never sees them.
    let other = new_email("approval-other");
    sign_up(&server, &other);
    let mut other_app = signed_in_app(&url, &other);
    ask_to_sign_in(&url, &email, &asking);
    assert!(other_app.sign_in_requests().unwrap().is_empty());
    // Locking forgets the listed requests.
    assert_eq!(app.sign_in_requests().unwrap().len(), 1);
    app.lock();
    assert!(app.kept_sign_in_requests().is_empty());
    assert_eq!(app.sign_in_requests().err(), Some(Error::SignedOut));
}

/// How the request an app made to sign in with a device stands now.
fn asked_status(app: &mut App) -> passbundle_core::device_signin::Status {
    match app.device_sign_in_status().unwrap() {
        Step::DeviceSignIn(request) => request.status,
        other => panic!("not a request to sign in with a device: {other:?}"),
    }
}

/// Signing in with a device from the app (DESIGN.md in the meta repo,
/// "Approving a sign-in from another device", "Our apps asking"): an app on
/// a device the account knows asks, an app signed in with the master
/// password approves with the core's own approving code, and the asking app
/// signs in and opens the vault with the user key the approval brought;
/// later the master password unlocks it. Its session, which began from an
/// approval, approves nothing, before and after a refresh. A device the
/// account doesn't know can't ask; a denial ends a request; and with
/// two-step login on, the second step follows the approval.
#[test]
fn an_app_signs_in_with_another_apps_approval_and_its_session_approves_nothing() {
    use passbundle_core::device_signin::Status;
    let Some(server) = server() else { return };
    let url = std::env::var("PB_TEST_SERVER").unwrap();
    let email = new_email("asking");
    sign_up(&server, &email);

    // A device the account doesn't know: told so, with no request made.
    let mut stranger = new_app();
    let refused = stranger.sign_in_with_device(&url, &email).unwrap_err();
    assert!(
        refused.to_string().starts_with(
            "Sign in with a device works on a device that has signed in to this account before."
        ),
        "{refused}"
    );
    assert!(!stranger.signing_in());

    // The asking app's device signed in once with the master password, and
    // signed out: the account knows it.
    let mut asking = new_app();
    assert_eq!(asking.sign_in(&url, &email, PASSWORD).unwrap(), Step::Done);
    asking.sign_out();
    let mut approving = signed_in_app(&url, &email);

    let Step::DeviceSignIn(request) = asking.sign_in_with_device(&url, &email).unwrap() else {
        panic!("a request to sign in with a device");
    };
    assert_eq!(request.status, Status::Waiting);
    assert!(asking.signing_in());
    // Both devices show the same phrase.
    let listed = approving.sign_in_requests().unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].fingerprint, request.fingerprint);
    assert_eq!(asked_status(&mut asking), Status::Waiting);

    approving.confirm_with_master_password(PASSWORD).unwrap();
    approving
        .answer_sign_in_request(&listed[0].id, &listed[0].fingerprint, true)
        .unwrap();
    // The core asks the server no more often than every 5 seconds.
    std::thread::sleep(std::time::Duration::from_millis(4_100));
    assert_eq!(asking.device_sign_in_status().unwrap(), Step::Done);
    assert!(!asking.signing_in());
    assert!(matches!(asking.state(), State::Unlocked { .. }));
    // The account's own vault: the user key opened its keys.
    assert_eq!(
        asking.vault().unwrap().user_id,
        approving.vault().unwrap().user_id
    );

    // Its session began from an approval: another device's request isn't
    // listed there, and approving it is refused before anything is sent,
    // while the master password's session lists it.
    let third = Device::new_identifier();
    sign_in(
        &Server::new(&url, Device::this_one(&third)).unwrap(),
        &email,
    );
    let (third_id, _, _) = ask_to_sign_in(&url, &email, &third);
    assert!(asking.sign_in_requests().unwrap().is_empty());
    let phrase = approving
        .sign_in_requests()
        .unwrap()
        .into_iter()
        .find(|r| r.id == third_id)
        .unwrap()
        .fingerprint;
    let not_here = asking.answer_sign_in_request(&third_id, &phrase, true);
    assert!(
        matches!(&not_here, Err(Error::Refused(why)) if why.starts_with("this device signed in with another device's approval")),
        "{not_here:?}"
    );

    // Locked, the master password unlocks it, as after any sign-in; its
    // refreshed session still began from an approval.
    asking.lock();
    assert!(matches!(asking.state(), State::Locked { .. }));
    asking.unlock(PASSWORD).unwrap();
    assert!(asking.sign_in_requests().unwrap().is_empty());
    assert_eq!(approving.sign_in_requests().unwrap().len(), 1);

    // Denied on the other device: the request ends, and says so.
    asking.sign_out();
    let Step::DeviceSignIn(denied) = asking.sign_in_with_device(&url, &email).unwrap() else {
        panic!("a request to sign in with a device");
    };
    let listed = approving.sign_in_requests().unwrap();
    let mine = listed
        .iter()
        .find(|r| r.fingerprint == denied.fingerprint)
        .unwrap();
    approving
        .answer_sign_in_request(&mine.id, "", false)
        .unwrap();
    assert_eq!(asked_status(&mut asking), Status::Denied);
    assert!(!asking.signing_in());

    // With two-step login on, its second step follows the approval, with
    // the same request.
    let mut session = sign_in(&server, &email);
    let totp = turn_on_authenticator(&server, &mut session, &email);
    let Step::DeviceSignIn(two_step) = asking.sign_in_with_device(&url, &email).unwrap() else {
        panic!("a request to sign in with a device");
    };
    let listed = approving.sign_in_requests().unwrap();
    let mine = listed
        .iter()
        .find(|r| r.fingerprint == two_step.fingerprint)
        .unwrap();
    approving.confirm_with_master_password(PASSWORD).unwrap();
    approving
        .answer_sign_in_request(&mine.id, &mine.fingerprint, true)
        .unwrap();
    let Step::TwoFactor(offer) = asking.device_sign_in_status().unwrap() else {
        panic!("two-step login should follow");
    };
    assert!(offer.providers.contains(&0), "{:?}", offer.providers);
    let now = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    };
    // A code from the next window, so it isn't the one used to turn it on.
    std::thread::sleep(std::time::Duration::from_secs(totp.seconds_left(now()) + 1));
    assert_eq!(
        asking
            .finish_sign_in(0, &totp.code_at(now()), false)
            .unwrap(),
        Step::Done
    );
    assert!(asking.vault().is_some());
}

/// The person's own logins' numbers (DESIGN.md in the meta repo, "Members'
/// own passwords"): a member of an organization's app tells the server how
/// many of their own logins have weak or reused passwords, after each sync,
/// while the organization has "Members' own passwords" on, and its owners
/// see those numbers, never which logins. An organization's items don't
/// count. With it off (an organization made the upstream way, as here), the
/// app sends nothing. The app keeps who sees them, by name, from the
/// server's `seen-by`, for the line its screens show the person, and forgets
/// it when the vault locks.
#[test]
fn an_apps_own_logins_numbers_reach_the_organizations_owners() {
    let Some(server) = server() else { return };
    let url = std::env::var("PB_TEST_SERVER").unwrap();
    let email = new_email("own-health");
    sign_up(&server, &email);
    let mut session = sign_in(&server, &email);
    let (org_id, _) = new_organization(&server, &mut session, &email);

    let mut app = signed_in_app(&url, &email);
    for (name, password) in [
        ("Old forum", "password1"),
        ("Bank", "Vq7#mZ2!pL9@xR4&tW8"),
        ("Bank, again", "Vq7#mZ2!pL9@xR4&tW8"),
    ] {
        let draft = ItemDraft {
            name: name.into(),
            username: Some("ana".into()),
            password: secret(password),
            ..ItemDraft::default()
        };
        app.save(None, &draft, &[]).unwrap();
    }
    let vault = app.vault().unwrap();
    let it = vault.collections.keys().next().unwrap().clone();
    let shared = ItemDraft {
        name: "Office Wi-Fi".into(),
        password: secret("password1"),
        organization_id: Some(org_id.clone()),
        ..ItemDraft::default()
    };
    app.save(None, &shared, &[it]).unwrap();
    app.sync().unwrap();
    assert_eq!(
        app.own_health_reported(),
        None,
        "sent while the organization has it off"
    );
    assert!(app.own_health_seen_by().is_empty(), "nobody sees them yet");

    let on = server
        .raw(
            &mut session,
            "PUT",
            &format!("/api/keykeeper/organizations/{org_id}/member-health-setting"),
            Some(json!({ "enabled": true })),
        )
        .unwrap();
    assert_eq!(on["enabled"], true, "{on}");
    app.sync().unwrap();
    let reported = app.own_health_reported().expect("the numbers were sent");
    assert_eq!((reported.logins, reported.weak, reported.reused), (3, 1, 2));
    assert_eq!(app.own_health_seen_by(), ["Contoso"]);

    let seen = server
        .raw(
            &mut session,
            "GET",
            &format!("/api/keykeeper/organizations/{org_id}/member-health"),
            None,
        )
        .unwrap();
    let rows = seen["data"].as_array().unwrap();
    assert_eq!(rows.len(), 1, "{seen}");
    assert_eq!(rows[0]["logins"], 3);
    assert_eq!(rows[0]["weak"], 1);
    assert_eq!(rows[0]["reused"], 2);
    // The apps don't check breaches, so they never say how many are exposed.
    assert!(rows[0]["exposed"].is_null(), "{seen}");
    assert!(rows[0]["reportedAt"].is_string(), "{seen}");
    // Numbers, and nothing that names an item.
    let text = seen.to_string();
    assert!(!text.contains("Old forum") && !text.contains("Bank"));
    // Locking forgets who sees them; the next unlock asks again.
    app.lock();
    assert!(app.own_health_seen_by().is_empty());
}

/// The nudges about two-step login (two_step_nudge.rs; the meta repo's
/// DESIGN.md, "A nudge for everyone else"): after a sync, a new account
/// with no two-step login is asked to set it up; Not now hides it for the
/// account, another device's session too; and an authenticator app ends
/// it. Email codes need a server that sends email, which these tests don't
/// have: the meta repo's mail tests have the second nudge.
#[test]
fn a_new_account_is_nudged_to_set_up_two_step_login_until_not_now() {
    use passbundle_core::two_step_nudge::TwoStepNudge;
    let Some(server) = server() else { return };
    let url = std::env::var("PB_TEST_SERVER").unwrap();
    let email = new_email("nudge");
    sign_up(&server, &email);
    let mut app = signed_in_app(&url, &email);
    app.sync().unwrap();
    assert_eq!(app.two_step_nudge(), Some(TwoStepNudge::SetUp));
    app.dismiss_two_step_nudge().unwrap();
    assert_eq!(app.two_step_nudge(), None);
    let mut elsewhere = sign_in(&server, &email);
    assert_eq!(server.two_step_nudge(&mut elsewhere).unwrap(), None);

    let keeper = new_email("nudge-keeper");
    sign_up(&server, &keeper);
    let mut session = sign_in(&server, &keeper);
    assert_eq!(
        server.two_step_nudge(&mut session).unwrap(),
        Some(TwoStepNudge::SetUp)
    );
    turn_on_authenticator(&server, &mut session, &keeper);
    assert_eq!(server.two_step_nudge(&mut session).unwrap(), None);
}

/// An expiration date and reminder days the app's editor sets go to the
/// server as the web vault keeps them (text fields named `keykeeper.expires`
/// and `keykeeper.remind`), come back with the next sync, stay through an
/// edit that doesn't touch them, and go when the date is cleared.
#[test]
fn an_expiration_date_and_reminder_days_saved_in_the_app_come_back() {
    use passbundle_core::expiration::{Date, Remind, REMIND_FIELD};
    use passbundle_core::vault::{Expiration, EXPIRES_FIELD};

    let Some(server) = server() else { return };
    let url = std::env::var("PB_TEST_SERVER").unwrap();
    let email = new_email("expires");
    sign_up(&server, &email);
    let mut app = signed_in_app(&url, &email);
    let draft = ItemDraft {
        name: "Domain renewal".into(),
        note: true,
        expiration: Some(Expiration {
            date: Date::parse_iso("2027-03-31"),
            remind: Remind::parse("90,30,7,1").unwrap(),
        }),
        ..ItemDraft::default()
    };
    app.save(None, &draft, &[]).unwrap();
    let fields = |app: &App| -> Vec<(String, String)> {
        let item = app
            .vault()
            .unwrap()
            .items
            .iter()
            .find(|i| i.name == "Domain renewal")
            .unwrap();
        item.fields
            .iter()
            .map(|f| (f.name.clone(), f.value.as_str().to_owned()))
            .collect()
    };
    let expected = vec![
        (EXPIRES_FIELD.to_owned(), "2027-03-31".to_owned()),
        (REMIND_FIELD.to_owned(), "90,30,7,1".to_owned()),
    ];
    assert_eq!(fields(&app), expected);

    // Read on another device, then renamed there: the date and days stay.
    let mut other = signed_in_app(&url, &email);
    assert_eq!(fields(&other), expected);
    let (id, mut renamed) = {
        let item = other
            .vault()
            .unwrap()
            .items
            .iter()
            .find(|i| i.name == "Domain renewal")
            .unwrap();
        (item.id.clone(), ItemDraft::of(item))
    };
    renamed.notes = secret("Renew at the registrar.");
    other.save(Some(&id), &renamed, &[]).unwrap();
    app.sync().unwrap();
    assert_eq!(fields(&app), expected);

    // Cleared in the editor: both go.
    let mut cleared = {
        let item = app.vault().unwrap().item(&id).unwrap();
        ItemDraft::of(item)
    };
    cleared.expiration = Some(Expiration::default());
    app.save(Some(&id), &cleared, &[]).unwrap();
    assert_eq!(fields(&app), vec![]);
}

/// The new-device check (DESIGN.md in the meta repo, "New-device check"),
/// on a server with it on: the account's first sign-in isn't asked; a new
/// device waits with a number, which the account's other device (the app,
/// signed in) lists without, and approves by typing it; the new device
/// finishes and keeps the device token it's given, so signing in on it
/// again isn't asked, while the same device without its token is new
/// again; a wrong number denies it at once, and so does Deny; and signing in
/// again while it waits, without the check's token, starts a new one.
#[test]
fn a_new_device_waits_for_its_number_from_another_and_is_known_after() {
    use passbundle_core::new_device::{Answered, Email, Status};
    use passbundle_core::secrets::{Secret, SecretStore};
    use std::sync::Arc;
    let Some(url) = test_server(
        "PB_TEST_SERVER_NEW_DEVICE",
        "the new-device check's test (NEW_DEVICE_CHECK=true tools/test-server.sh starts one)",
    ) else {
        return;
    };
    let server = Server::new(&url, Device::this_one(&Device::new_identifier())).unwrap();
    let email = new_email("new-device");
    sign_up(&server, &email);
    // The first sign-in isn't asked: no device could approve it.
    let mut approving = signed_in_app(&url, &email);

    let dir = std::env::temp_dir().join(format!("pb-new-device-{}", uuid::Uuid::new_v4().simple()));
    let secrets = Arc::new(MemorySecretStore::default());
    let mut new = App::open(Store::new(&dir), Box::new(secrets.clone()));
    let Step::NewDevice(check) = new.sign_in(&url, &email, PASSWORD).unwrap() else {
        panic!("a new device should wait for approval");
    };
    assert_eq!(check.status, Status::Waiting);
    let number: u8 = check.number.parse().unwrap();
    assert!((10..=99).contains(&number), "{number}");
    assert!(check.approvers);
    // Another device can approve, so a code by email waits a day.
    assert_eq!(check.email, Email::Later);
    assert!(new.signing_in());
    let Step::NewDevice(still) = new.new_device_status().unwrap() else {
        panic!("still waiting");
    };
    assert_eq!(still.status, Status::Waiting);

    // The other device lists it, with where it's from, and never its number.
    let (waiting, source) = approving.new_device_checks().unwrap();
    assert_eq!(waiting.len(), 1);
    let listed = &waiting[0];
    assert_eq!(listed.id, check.id);
    assert_eq!(listed.ip, "127.0.0.1");
    assert!(
        listed.device.starts_with("PassBundle on "),
        "{}",
        listed.device
    );
    // This computer's address is a private one, and the test server has no
    // location database.
    assert_eq!(listed.location, None);
    assert_eq!(source, None);
    assert!(
        listed.left > 9 * 60 && listed.left <= 10 * 60,
        "{}",
        listed.left
    );
    // Nothing is sent for a number that isn't two digits: still waiting.
    assert!(approving
        .answer_new_device_check(&check.id, Some("4"))
        .is_err());
    assert_eq!(approving.new_device_checks().unwrap().0.len(), 1);

    // The number shown on the new device approves it, and it signs in.
    assert_eq!(
        approving.answer_new_device_check(&check.id, Some(&check.number)),
        Ok(Answered::Approved)
    );
    assert!(approving.new_device_checks().unwrap().0.is_empty());
    assert_eq!(new.new_device_status().unwrap(), Step::Done);
    assert!(matches!(new.state(), State::Unlocked { .. }));
    assert!(!new.signing_in());
    // It keeps the device token it was given, beside the refresh token.
    let token = secrets
        .get_secret(Secret::DeviceToken, &url, &email)
        .expect("a device token kept");
    assert!(secrets.get(&url, &email).is_some());

    // Signed out and in again, it shows its token: not asked.
    new.sign_out();
    assert!(secrets.get(&url, &email).is_none());
    assert_eq!(
        secrets
            .get_secret(Secret::DeviceToken, &url, &email)
            .as_deref(),
        Some(&*token)
    );
    assert_eq!(new.sign_in(&url, &email, PASSWORD).unwrap(), Step::Done);
    drop(new);

    // The same device (its identifier, kept in its folder) without its
    // token is new again.
    let forgetful = Arc::new(MemorySecretStore::default());
    let mut new = App::open(Store::new(&dir), Box::new(forgetful.clone()));
    let Step::NewDevice(second) = new.sign_in(&url, &email, PASSWORD).unwrap() else {
        panic!("a device without its token should wait for approval");
    };
    assert_ne!(second.id, check.id);
    // A check has one holder: signing in again without its token (a new
    // sign-in, as after the app started again) ends it and starts another,
    // whose number the old one's approval can't answer.
    let Step::NewDevice(again) = new.sign_in(&url, &email, PASSWORD).unwrap() else {
        panic!("still waiting");
    };
    assert_ne!(again.id, second.id);
    assert!(matches!(
        approving.answer_new_device_check(&second.id, Some(&second.number)),
        Err(Error::Refused(_))
    ));
    let second = again;

    // A wrong number denies it at once: one try.
    let wrong = if second.number == "10" { "11" } else { "10" };
    assert_eq!(
        approving.answer_new_device_check(&second.id, Some(wrong)),
        Ok(Answered::WrongNumber)
    );
    assert!(approving.new_device_checks().unwrap().0.is_empty());
    let Step::NewDevice(denied) = new.new_device_status().unwrap() else {
        panic!("denied, not signed in");
    };
    assert_eq!(denied.status, Status::Denied);
    assert_eq!(denied.denied_why.as_deref(), Some("number"));
    assert!(!matches!(new.state(), State::Unlocked { .. }));
    // Its number can't approve it after that.
    assert!(matches!(
        approving.answer_new_device_check(&second.id, Some(&second.number)),
        Err(Error::Refused(_))
    ));

    // Starting again makes a new check, which Deny denies.
    let Step::NewDevice(third) = new.sign_in(&url, &email, PASSWORD).unwrap() else {
        panic!("a new check");
    };
    assert_ne!(third.id, second.id);
    assert_eq!(
        approving.answer_new_device_check(&third.id, None),
        Ok(Answered::Denied)
    );
    let Step::NewDevice(denied) = new.new_device_status().unwrap() else {
        panic!("denied, not signed in");
    };
    assert_eq!(denied.status, Status::Denied);
    assert_eq!(denied.denied_why.as_deref(), Some("denied"));
    assert!(forgetful
        .get_secret(Secret::DeviceToken, &url, &email)
        .is_none());

    // Locked, the other device lists nothing and answers nothing.
    let Step::NewDevice(fourth) = new.sign_in(&url, &email, PASSWORD).unwrap() else {
        panic!("a new check");
    };
    approving.lock();
    assert_eq!(approving.new_device_checks().err(), Some(Error::SignedOut));
    assert_eq!(
        approving.answer_new_device_check(&fourth.id, Some(&fourth.number)),
        Err(Error::SignedOut)
    );
    let _ = std::fs::remove_dir_all(dir);
}

/// Importing from a computer's browsers (browser_import.rs), into a real
/// account on a real server, from made-up profiles with known fake passwords
/// in a throwaway folder: the new logins come back through a sync, the
/// password that differs from one already saved in its "Check these"
/// folder, and the server's own copy has none of their values as they are.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
#[test]
fn importing_from_a_computers_browsers_saves_what_the_server_has_only_encrypted() {
    use passbundle_browsers::fixtures::{ChromiumProfile, Fake, FirefoxProfile, Fixture, TestKeys};
    use passbundle_browsers::{Browser, Platform};
    use passbundle_core::browser_import::Outcome;

    let Some(server) = server() else { return };
    let url = std::env::var("PB_TEST_SERVER").unwrap();
    let email = new_email("browser-import");
    sign_up(&server, &email);
    let mut app = signed_in_app(&url, &email);
    // Saved before: the same site and username with another password.
    app.save(
        None,
        &ItemDraft {
            name: "Old CRM".into(),
            username: Some("ana".into()),
            password: Some(Zeroizing::new("crm-old-pass-1".into())),
            uris: vec!["https://crm.example.test/".into()],
            ..ItemDraft::default()
        },
        &[],
    )
    .unwrap();

    let fixture = Fixture::new(Platform::this());
    fixture.chromium(ChromiumProfile {
        email: Some(&email),
        logins: vec![
            Fake::new("https://crm.example.test/login", "ana", "crm-new-pass-2"),
            Fake::new("https://mail.example.test/", &email, "mail-pass-3")
                .with_note("Recovery codes in the safe"),
        ],
        ..ChromiumProfile::new(Browser::Chrome, "Profile 1", "Work")
    });
    // A Primary Password this test made up.
    let primary = "made-up-primary-password-4";
    fixture.firefox(FirefoxProfile {
        default: true,
        logins: vec![Fake::new("https://wiki.example.test", "ana", "wiki-pass-5")],
        primary_password: Some(primary),
        ..FirefoxProfile::new("abc.default-release", "default-release")
    });
    let chosen: Vec<String> = app
        .browser_profiles(&fixture.home)
        .unwrap()
        .profiles
        .into_iter()
        .filter(|l| l.choice.chosen)
        .map(|l| l.profile.id)
        .collect();
    assert_eq!(chosen.len(), 2);
    let passwords =
        std::collections::HashMap::from([(chosen[1].clone(), Zeroizing::new(primary.to_owned()))]);
    let imported = app
        .import_from_browsers(&fixture.home, &TestKeys::default(), &chosen, &passwords)
        .unwrap();
    assert_eq!(
        imported
            .profiles
            .iter()
            .map(|(_, _, o)| o)
            .collect::<Vec<_>>(),
        [&Outcome::Read { logins: 2 }, &Outcome::Read { logins: 1 }]
    );
    assert_eq!((imported.added, imported.to_check), (3, 1));
    assert!(imported.synced);

    let vault = app.vault().unwrap();
    let find = |name: &str| vault.items.iter().find(|i| i.name == name).unwrap();
    let crm = find("crm.example.test");
    assert_eq!(
        app.value(&crm.id, "password").unwrap().as_str(),
        "crm-new-pass-2"
    );
    assert_eq!(
        vault.folders[crm.folder_id.as_ref().unwrap()],
        "Check these: from Google Chrome"
    );
    let mail = find("mail.example.test");
    assert_eq!(mail.username.as_deref(), Some(email.as_str()));
    assert_eq!(
        app.value(&mail.id, "password").unwrap().as_str(),
        "mail-pass-3"
    );
    assert_eq!(
        mail.notes.as_ref().unwrap().as_str(),
        "Recovery codes in the safe"
    );
    let wiki = find("wiki.example.test");
    assert_eq!(
        app.value(&wiki.id, "password").unwrap().as_str(),
        "wiki-pass-5"
    );

    // The server's copy, as any client gets it: nothing as it was typed.
    let mut session = sign_in(&server, &email);
    let raw = server
        .raw(&mut session, "GET", "/api/sync?excludeDomains=true", None)
        .unwrap()
        .to_string();
    for plain in [
        "crm-new-pass-2",
        "mail-pass-3",
        "wiki-pass-5",
        "Recovery codes",
        "crm.example.test",
        "wiki.example.test",
        "Check these",
        primary,
    ] {
        assert!(!raw.contains(plain), "the server has {plain} as it is");
    }
}

/// A file to attach, in a folder of its own: where it is and what's in it.
fn file_to_attach(name: &str, len: usize) -> (std::path::PathBuf, Vec<u8>) {
    let dir = std::env::temp_dir().join(format!("pb-core-file-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    let contents: Vec<u8> = (0..len).map(|i| (i * 7 % 251) as u8).collect();
    let path = dir.join(name);
    std::fs::write(&path, &contents).unwrap();
    (path, contents)
}

/// A new login in the app's vault, for files: its id.
fn item_for_files(app: &mut App, name: &str) -> String {
    let draft = ItemDraft {
        name: name.into(),
        username: Some("not-a-real-user".into()),
        ..ItemDraft::default()
    };
    app.save(None, &draft, &[]).unwrap().id
}

/// Attaching in the apps (src/app/files.rs; DESIGN.md in the meta repo,
/// "Attachments in the apps"): a file attached through the app is listed
/// with its name, opens on another device, is on the server only encrypted,
/// and is deleted. An item with a key of its own has its files' keys and
/// names under that key, as the web vault expects.
#[test]
fn a_file_is_attached_opens_on_another_device_and_is_deleted() {
    use passbundle_core::crypto::{decrypt_file, encrypted_file_len, EncString};
    let Some(server) = server() else { return };
    let url = std::env::var("PB_TEST_SERVER").unwrap();
    let email = new_email("attach");
    sign_up(&server, &email);
    let mut app = signed_in_app(&url, &email);
    let id = item_for_files(&mut app, "Has files");

    let (path, contents) = file_to_attach("codes.txt", 300_000);
    let attached = app.attach(&id, &path, "").unwrap();
    assert!(attached.synced);
    assert!(!app.hides_attachment(&attached.id));
    let item = app.vault().unwrap().item(&id).unwrap();
    assert_eq!(item.attachments.len(), 1);
    assert_eq!(item.attachments[0].id, attached.id);
    assert_eq!(item.attachments[0].name, "codes.txt");
    // The size listed is the encrypted file's.
    let encrypted_len = encrypted_file_len(contents.len() as u64);
    assert_eq!(item.attachments[0].size, Some(encrypted_len));
    let (name, opened) = app.attachment(&id, &attached.id).unwrap();
    assert_eq!(name, "codes.txt");
    assert_eq!(opened.as_slice(), &contents[..]);

    // What the server has: the file's own format, and none of the file.
    let mut session = sign_in(&server, &email);
    let kept = server.attachment(&mut session, &id, &attached.id).unwrap();
    assert_eq!(kept[0], 2);
    assert_eq!(kept.len() as u64, encrypted_len);
    assert!(!kept.windows(32).any(|w| w == &contents[..32]));
    let (_, text) = server.sync(&mut session).unwrap();
    assert!(!text.contains("codes.txt"));

    // Another device lists it and opens it.
    let mut elsewhere = signed_in_app(&url, &email);
    let (name, opened) = elsewhere.attachment(&id, &attached.id).unwrap();
    assert_eq!(name, "codes.txt");
    assert_eq!(opened.as_slice(), &contents[..]);

    // An empty file, under a name the person gave.
    let (empty, _) = file_to_attach("empty.bin", 0);
    let second = app.attach(&id, &empty, "Nothing yet.txt").unwrap();
    assert!(second.synced);
    let (name, opened) = app.attachment(&id, &second.id).unwrap();
    assert_eq!(name, "Nothing yet.txt");
    assert!(opened.is_empty());
    assert_eq!(app.vault().unwrap().item(&id).unwrap().attachments.len(), 2);

    // An item with a key of its own, as the web vault makes them: the
    // file's key and name are under the item's key, not the account's.
    let item_key = SymmetricKey::generate();
    let wrapped = session.user_key().encrypt(&item_key.to_bytes()).to_string();
    let (sync, _) = server.sync(&mut session).unwrap();
    let own = server
        .raw(
            &mut session,
            "POST",
            "/api/ciphers",
            Some(json!({
                "type": 2,
                "encryptedFor": sync.profile.id,
                "name": item_key.encrypt_str("Own key").to_string(),
                "key": wrapped,
                "secureNote": { "type": 0 },
                "favorite": false,
                "reprompt": 0,
            })),
        )
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    app.sync().unwrap();
    assert_eq!(app.vault().unwrap().item(&own).unwrap().name, "Own key");
    let (path, contents) = file_to_attach("plan.pdf", 70_000);
    let third = app.attach(&own, &path, "").unwrap();
    assert!(third.synced);
    let (_, text) = server.sync(&mut session).unwrap();
    let sync: serde_json::Value = serde_json::from_str(&text).unwrap();
    let listed = sync["ciphers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == own.as_str())
        .unwrap()["attachments"][0]
        .clone();
    assert_eq!(listed["id"], third.id.as_str());
    let name = EncString::parse(listed["fileName"].as_str().unwrap()).unwrap();
    assert_eq!(name.decrypt_string(&item_key).unwrap().as_str(), "plan.pdf");
    assert!(name.decrypt_string(session.user_key()).is_err());
    let file_key = EncString::parse(listed["key"].as_str().unwrap())
        .unwrap()
        .decrypt_key(&item_key)
        .unwrap();
    let kept = server.attachment(&mut session, &own, &third.id).unwrap();
    assert_eq!(
        decrypt_file(kept, &file_key).unwrap().as_slice(),
        &contents[..]
    );

    // Deleted: gone from this device at once, from the server, and from
    // the other device at its next sync. The other file stays.
    assert!(app.delete_attachment(&id, &attached.id).unwrap());
    let left = &app.vault().unwrap().item(&id).unwrap().attachments;
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].id, second.id);
    assert!(!app.hides_attachment(&attached.id));
    assert!(server.attachment(&mut session, &id, &attached.id).is_err());
    elsewhere.sync().unwrap();
    assert_eq!(
        elsewhere
            .vault()
            .unwrap()
            .item(&id)
            .unwrap()
            .attachments
            .len(),
        1
    );
    // Deleting it again is refused here, before the server is asked.
    assert_eq!(
        app.delete_attachment(&id, &attached.id).err(),
        Some(Error::Damaged("no such attachment"))
    );
}

/// The server makes an attachment's record before it has the file. One the
/// app started isn't shown until the file is there whole and the item lists
/// it as it was made; one whose upload fails, is refused, or is canceled is
/// deleted on the server, now or, when the server can't be reached now,
/// before the next sync.
#[test]
fn an_upload_that_fails_or_is_canceled_leaves_nothing_attached() {
    use passbundle_core::app::{attach, Progress};
    let Some(server) = server() else { return };
    let url = std::env::var("PB_TEST_SERVER").unwrap();
    let email = new_email("half");
    sign_up(&server, &email);
    let mut app = signed_in_app(&url, &email);
    let id = item_for_files(&mut app, "Has files");
    // What another device would be told.
    let mut session = sign_in(&server, &email);
    let on_server = |session: &mut Session| {
        open(&server, session)
            .item(&id)
            .unwrap()
            .attachments
            .iter()
            .map(|a| a.id.clone())
            .collect::<Vec<_>>()
    };

    // Step by step. Telling the server a file is coming makes the record
    // there; this app doesn't show it, whatever a sync brings.
    let adding = app.attachment_to_add(&id, "codes.txt").unwrap();
    let (half, upload) = app.start_attachment(&adding, 1000).unwrap();
    assert_eq!(on_server(&mut session), vec![half.clone()]);
    app.sync().unwrap();
    assert!(app.hides_attachment(&half));
    // The upload didn't go through: the record is deleted.
    assert_eq!(
        app.finish_attachment(&adding, &half, Err(Error::Canceled))
            .err(),
        Some(Error::Canceled)
    );
    assert!(on_server(&mut session).is_empty());
    assert!(!app.hides_attachment(&half));
    drop(upload);

    // The server refuses a file that isn't the length it was told (it
    // deletes the record itself), and says so in the app's words.
    let adding = app.attachment_to_add(&id, "codes.txt").unwrap();
    let (half, upload) = app.start_attachment(&adding, 1000).unwrap();
    let refused = upload.send(&vec![2u8; 3 * 1024 * 1024], &mut |_| true);
    let words = Error::Refused("the file didn't arrive whole. Try again");
    assert_eq!(refused, Err(words.clone()));
    assert_eq!(
        app.finish_attachment(&adding, &half, refused).err(),
        Some(words)
    );
    assert!(on_server(&mut session).is_empty());
    assert!(!app.hides_attachment(&half));

    // The server kept a whole file, but not under the key and name this
    // upload made: it isn't trusted, and it's deleted.
    let adding = app.attachment_to_add(&id, "codes.txt").unwrap();
    let (kept, upload) = app.start_attachment(&adding, 100).unwrap();
    upload.send(&[2u8; 100], &mut |_| true).unwrap();
    assert_eq!(on_server(&mut session), vec![kept.clone()]);
    let another = app.attachment_to_add(&id, "codes.txt").unwrap();
    assert_eq!(
        app.finish_attachment(&another, &kept, Ok(())).err(),
        Some(Error::Damaged(
            "an attachment the server didn't keep as it was sent"
        ))
    );
    assert!(on_server(&mut session).is_empty());
    assert!(app
        .vault()
        .unwrap()
        .item(&id)
        .unwrap()
        .attachments
        .is_empty());

    // Start to finish, with the person's Cancel. While the file is read:
    // the server never hears of it.
    let (path, contents) = file_to_attach("codes.txt", 300_000);
    let progress = Progress::new();
    progress.begin();
    let mut steps = 0;
    let canceled = attach(
        &mut |call| {
            steps += 1;
            call(&mut app);
            progress.cancel();
        },
        &id,
        &path,
        "",
        &progress,
    );
    assert_eq!(canceled.err(), Some(Error::Canceled));
    assert_eq!(steps, 1);
    assert!(on_server(&mut session).is_empty());

    // While it's sent: the record the server made is deleted.
    progress.begin();
    let mut steps = 0;
    let canceled = attach(
        &mut |call| {
            steps += 1;
            call(&mut app);
            if steps == 2 {
                progress.cancel();
            }
        },
        &id,
        &path,
        "",
        &progress,
    );
    assert_eq!(canceled.err(), Some(Error::Canceled));
    assert_eq!(steps, 3);
    assert!(on_server(&mut session).is_empty());
    assert!(app
        .vault()
        .unwrap()
        .item(&id)
        .unwrap()
        .attachments
        .is_empty());

    // A record that can't be deleted now (here the vault locked while the
    // file was on its way, so nothing is signed in) stays hidden, and is
    // deleted before the next sync.
    let adding = app.attachment_to_add(&id, "codes.txt").unwrap();
    let (half, upload) = app.start_attachment(&adding, 1000).unwrap();
    drop(upload);
    app.lock();
    assert_eq!(
        app.finish_attachment(&adding, &half, Err(Error::Canceled))
            .err(),
        Some(Error::Canceled)
    );
    assert_eq!(on_server(&mut session), vec![half.clone()]);
    app.unlock(PASSWORD).unwrap();
    assert!(app.hides_attachment(&half));
    app.sync().unwrap();
    assert!(on_server(&mut session).is_empty());
    assert!(!app.hides_attachment(&half));

    // The vault locks while a file is sent: the upload finishes with the
    // session it started with, and the item shows the file once the vault
    // is open and up to date again.
    progress.begin();
    let mut steps = 0;
    let sent = attach(
        &mut |call| {
            steps += 1;
            call(&mut app);
            if steps == 2 {
                app.lock();
            }
        },
        &id,
        &path,
        "",
        &progress,
    )
    .unwrap();
    assert!(!sent.synced);
    assert!(app.vault().is_none());
    app.unlock(PASSWORD).unwrap();
    app.sync().unwrap();
    assert!(!app.hides_attachment(&sent.id));
    let (name, opened) = app.attachment(&id, &sent.id).unwrap();
    assert_eq!(name, "codes.txt");
    assert_eq!(opened.as_slice(), &contents[..]);

    // Signing out forgets what was hidden: nothing of this account's is
    // asked of a server again.
    let adding = app.attachment_to_add(&id, "codes.txt").unwrap();
    let (half, _upload) = app.start_attachment(&adding, 1000).unwrap();
    assert!(app.hides_attachment(&half));
    app.sign_out();
    assert!(!app.hides_attachment(&half));
}

/// Makes an account a member of an organization with the given places in
/// its shared folders (accepted at once, as a server without email does for
/// an account that exists), and confirms it with the organization's key
/// sealed to its public key.
fn join(
    server: &Server,
    owner: &mut Session,
    org_id: &str,
    org_key: &SymmetricKey,
    member: &str,
    collections: serde_json::Value,
) {
    server
        .raw(
            owner,
            "POST",
            &format!("/api/organizations/{org_id}/users/invite"),
            Some(json!({
                "emails": [member],
                "groups": [],
                "type": 2,
                "collections": collections,
                "permissions": {},
            })),
        )
        .unwrap();
    let members = server
        .raw(
            owner,
            "GET",
            &format!("/api/organizations/{org_id}/users"),
            None,
        )
        .unwrap();
    let joined = members["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["email"] == member)
        .unwrap();
    let public = server
        .raw(
            owner,
            "GET",
            &format!(
                "/api/users/{}/public-key",
                joined["userId"].as_str().unwrap()
            ),
            None,
        )
        .unwrap();
    let public = STANDARD
        .decode(public["keykeeperKemPublicKey"].as_str().unwrap())
        .unwrap();
    server
        .raw(
            owner,
            "POST",
            &format!(
                "/api/organizations/{org_id}/users/{}/confirm",
                joined["id"].as_str().unwrap()
            ),
            Some(json!({ "key": wrap_key(
                &public,
                Purpose::OrganizationKey,
                &[org_id, joined["userId"].as_str().unwrap()],
                org_key,
            )
            .unwrap() })),
        )
        .unwrap();
}

/// An organization's item in a shared folder: whoever may edit it attaches
/// files to it and deletes them, each under the organization's key, so the
/// others open them; whoever may only view it opens its files and changes
/// none, by the app's own check and by the server's.
#[test]
fn an_organizations_item_takes_files_from_those_who_may_edit_it() {
    let Some(server) = server() else { return };
    let url = std::env::var("PB_TEST_SERVER").unwrap();
    let (owner, editor, viewer) = (new_email("owner"), new_email("editor"), new_email("viewer"));
    for email in [&owner, &editor, &viewer] {
        sign_up(&server, email);
    }
    let mut session = sign_in(&server, &owner);
    let (org_id, org_key) = new_organization(&server, &mut session, &owner);
    let vault = open(&server, &mut session);
    let it = vault.collections.keys().next().unwrap().clone();
    join(
        &server,
        &mut session,
        &org_id,
        &org_key,
        &editor,
        json!([{ "id": it, "readOnly": false, "hidePasswords": false, "manage": false }]),
    );
    join(
        &server,
        &mut session,
        &org_id,
        &org_key,
        &viewer,
        json!([{ "id": it, "readOnly": true, "hidePasswords": false, "manage": false }]),
    );
    let draft = ItemDraft {
        name: "Office Wi-Fi".into(),
        username: Some("not-a-real-user".into()),
        organization_id: Some(org_id.clone()),
        ..ItemDraft::default()
    };
    let id = server
        .save_item(
            &mut session,
            None,
            vault.encrypt_item(&draft, None).unwrap(),
            std::slice::from_ref(&it),
        )
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // The owner attaches a file; it's under the organization's key.
    let mut owners = signed_in_app(&url, &owner);
    let (path, router) = file_to_attach("router.cfg", 20_000);
    let first = owners.attach(&id, &path, "").unwrap();
    assert!(first.synced);
    let (_, text) = server.sync(&mut session).unwrap();
    let sync: serde_json::Value = serde_json::from_str(&text).unwrap();
    let listed = &sync["ciphers"][0]["attachments"][0];
    let name =
        passbundle_core::crypto::EncString::parse(listed["fileName"].as_str().unwrap()).unwrap();
    assert_eq!(
        name.decrypt_string(&org_key).unwrap().as_str(),
        "router.cfg"
    );

    // A member who may edit opens it, and attaches one of their own, which
    // the owner opens.
    let mut editors = signed_in_app(&url, &editor);
    let (_, opened) = editors.attachment(&id, &first.id).unwrap();
    assert_eq!(opened.as_slice(), &router[..]);
    let (path, map) = file_to_attach("map.png", 50_000);
    let second = editors.attach(&id, &path, "").unwrap();
    assert!(second.synced);
    owners.sync().unwrap();
    let (name, opened) = owners.attachment(&id, &second.id).unwrap();
    assert_eq!(name, "map.png");
    assert_eq!(opened.as_slice(), &map[..]);

    // A member who may only view opens both, and changes neither: the app
    // refuses before the file is read or the server asked.
    let view_only = Error::Refused(
        "you can view this item but not change it, so you can't change its attachments",
    );
    let mut viewers = signed_in_app(&url, &viewer);
    let vault = viewers.vault().unwrap();
    assert!(!vault.grid(vault.item(&id).unwrap()).edit);
    let (_, opened) = viewers.attachment(&id, &second.id).unwrap();
    assert_eq!(opened.as_slice(), &map[..]);
    assert_eq!(
        viewers.attach(&id, &path, "").err(),
        Some(view_only.clone())
    );
    assert_eq!(
        viewers.delete_attachment(&id, &first.id).err(),
        Some(view_only.clone())
    );
    // And the server refuses them itself, which reads the same.
    let mut viewer_session = sign_in(&server, &viewer);
    let blob = org_key.encrypt_str("x").to_string();
    assert_eq!(
        server
            .start_attachment(&mut viewer_session, &id, &blob, &blob, 100)
            .err(),
        Some(view_only.clone())
    );
    assert_eq!(
        server
            .delete_attachment(&mut viewer_session, &id, &first.id)
            .err(),
        Some(view_only)
    );
    viewers.sync().unwrap();
    assert_eq!(
        viewers
            .vault()
            .unwrap()
            .item(&id)
            .unwrap()
            .attachments
            .len(),
        2
    );

    // The editor deletes the owner's file; the owner's next sync has one.
    assert!(editors.delete_attachment(&id, &first.id).unwrap());
    owners.sync().unwrap();
    let left = &owners.vault().unwrap().item(&id).unwrap().attachments;
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].id, second.id);
}

/// Access that goes (src/app/access.rs; DESIGN.md in the meta repo, "When
/// access goes"), with a real server's answers: every session ended, which
/// takes what the organization shared off the device until the next sign-in,
/// and leaves the person's own items; then the person removed from the
/// organization, which takes its items at the next sync, and is said once.
/// And the organization's master password policy, enforced at sign-in, said
/// as the sync has it.
#[test]
fn what_an_organization_shared_leaves_the_device_with_the_session_or_the_access() {
    let Some(server) = server() else { return };
    let url = std::env::var("PB_TEST_SERVER").unwrap();
    let (owner, member) = (new_email("owner"), new_email("leaver"));
    sign_up(&server, &owner);
    sign_up(&server, &member);
    let mut session = sign_in(&server, &owner);
    let (org_id, org_key) = new_organization(&server, &mut session, &owner);
    let vault = open(&server, &mut session);
    let it = vault.collections.keys().next().unwrap().clone();
    join(
        &server,
        &mut session,
        &org_id,
        &org_key,
        &member,
        json!([{ "id": it, "readOnly": false, "hidePasswords": false, "manage": false }]),
    );
    let draft = ItemDraft {
        name: "Office Wi-Fi".into(),
        organization_id: Some(org_id.clone()),
        ..ItemDraft::default()
    };
    let shared = server
        .save_item(
            &mut session,
            None,
            vault.encrypt_item(&draft, None).unwrap(),
            std::slice::from_ref(&it),
        )
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut app = signed_in_app(&url, &member);
    let own = item_for_files(&mut app, "Library");
    let has = |app: &App| {
        let vault = app.vault().unwrap();
        (vault.item(&own).is_some(), vault.item(&shared).is_some())
    };
    assert_eq!(has(&app), (true, true));

    // Every session ended, from another device.
    server
        .raw(
            &mut sign_in(&server, &member),
            "POST",
            "/api/accounts/security-stamp",
            Some(json!({ "masterPasswordHash": master_hash(&member) })),
        )
        .unwrap();
    assert_eq!(app.sync(), Err(Error::SignedOut));
    assert_eq!(has(&app), (true, false));
    assert!(app.shared_gone());
    // Opened again without the server, it's still so.
    app.lock();
    app.unlock(PASSWORD).unwrap();
    assert_eq!(has(&app), (true, false));
    // Signing in again brings it back, and says nothing was taken away.
    app.lock();
    assert_eq!(app.sign_in(&url, &member, PASSWORD).unwrap(), Step::Done);
    assert_eq!(has(&app), (true, true));
    assert_eq!(app.access_lost(), (vec![], None));

    // The organization asks more of a master password: the next unlock says.
    server
        .raw(
            &mut session,
            "PUT",
            &format!("/api/organizations/{org_id}/policies/1"),
            Some(json!({ "policy": {
                "enabled": true,
                "data": { "minLength": 60, "enforceOnLogin": true },
            } })),
        )
        .unwrap();
    app.lock();
    app.unlock(PASSWORD).unwrap();
    app.sync().unwrap();
    let line = app.recovery_flags().unwrap()["policyLine"].clone();
    let line = line.as_str().unwrap();
    assert!(
        line.contains("Contoso") && line.contains("60 characters"),
        "{line}"
    );

    // Removed from the organization.
    let members = server
        .raw(
            &mut session,
            "GET",
            &format!("/api/organizations/{org_id}/users"),
            None,
        )
        .unwrap();
    let left = members["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["email"] == member.as_str())
        .unwrap();
    server
        .raw(
            &mut session,
            "DELETE",
            &format!(
                "/api/organizations/{org_id}/users/{}",
                left["id"].as_str().unwrap()
            ),
            None,
        )
        .unwrap();
    app.sync().unwrap();
    assert_eq!(has(&app), (true, false));
    assert_eq!(
        app.recovery_flags().unwrap()["policyLine"],
        json!(null),
        "its policy went with it"
    );
    let (lines, two_step) = app.access_lost();
    assert_eq!(
        lines,
        ["You no longer have access to Contoso, so its items are gone from this device."]
    );
    // They have no two-step login, which may be why.
    assert!(two_step.unwrap().contains("If Contoso requires it now"));
    app.access_lost_said().unwrap();
    app.sync().unwrap();
    assert_eq!(app.access_lost(), (vec![], None));
}

/// A server with 64 KB of room for an account's files
/// (PB_TEST_SERVER_LITTLE_ROOM: USER_ATTACHMENT_LIMIT=64 with
/// tools/test-server.sh) refuses what doesn't fit, and the app says so in
/// its own words and leaves nothing attached.
#[test]
fn a_server_without_room_for_a_file_says_so_in_plain_words() {
    let Some(url) = test_server(
        "PB_TEST_SERVER_LITTLE_ROOM",
        "the test of a server without room for files",
    ) else {
        return;
    };
    let server = Server::new(&url, Device::this_one(&Device::new_identifier())).unwrap();
    let email = new_email("room");
    sign_up(&server, &email);
    let mut app = signed_in_app(&url, &email);
    let id = item_for_files(&mut app, "Has files");

    // Larger than the room there is.
    let (large, _) = file_to_attach("large.bin", 100_000);
    assert_eq!(
        app.attach(&id, &large, "").err(),
        Some(Error::Refused(
            "your server doesn't have room for this file. Delete some attachments, or ask whoever runs it for more room"
        ))
    );
    assert!(app
        .vault()
        .unwrap()
        .item(&id)
        .unwrap()
        .attachments
        .is_empty());

    // One that fits is attached. An encrypted file is 49 bytes and a
    // whole number of 16-byte blocks, so one can't fill 64 KB to the byte;
    // the bytes left over are taken here by a record made as the app's
    // steps make one, and then the room is full.
    let (fits, _) = file_to_attach("fits.bin", 64 * 1024 - 65);
    let attached = app.attach(&id, &fits, "").unwrap();
    assert!(attached.synced);
    let left = 64 * 1024 - passbundle_core::crypto::encrypted_file_len(64 * 1024 - 65);
    assert_eq!(left, 15);
    let mut session = sign_in(&server, &email);
    let vault = app.vault().unwrap();
    let filler = vault
        .new_attachment(vault.item(&id).unwrap(), "filler")
        .unwrap();
    let (_, upload) = server
        .start_attachment(
            &mut session,
            &id,
            &filler.wrapped_key,
            &filler.file_name,
            left,
        )
        .unwrap();
    upload
        .send(&vec![2u8; left as usize], &mut |_| true)
        .unwrap();
    let (small, _) = file_to_attach("small.txt", 10);
    assert_eq!(
        app.attach(&id, &small, "").err(),
        Some(Error::Refused(
            "your server's room for files is full. Delete some attachments, or ask whoever runs it for more room"
        ))
    );
    // Deleting makes room again.
    assert!(app.delete_attachment(&id, &attached.id).unwrap());
    assert!(app.attach(&id, &small, "").unwrap().synced);
    assert_eq!(app.vault().unwrap().item(&id).unwrap().attachments.len(), 2);
}

/// What the web vault's access page does first with a Send's link: asks
/// the server for a token with the access id (and the password's proof, if
/// it has one). The token, or the server's refusal.
fn send_access_token(url: &str, access_id: &str, proof: Option<&str>) -> Result<String, String> {
    let mut form = vec![
        ("grant_type", "send_access"),
        ("client_id", "send"),
        ("scope", "api.send.access"),
        ("send_id", access_id),
    ];
    if let Some(proof) = proof {
        form.push(("password_hash_b64", proof));
    }
    let mut token = ureq::post(format!("{url}/identity/connect/token"))
        .send_form(form)
        .map_err(|e| e.to_string())?;
    let token: serde_json::Value = token.body_mut().read_json().unwrap();
    Ok(token["access_token"].as_str().unwrap().to_owned())
}

/// What the web vault's access page does with a Send's link: with its
/// token, asks for the Send. The Send as the server gives it, or the
/// server's refusal.
fn open_by_link(
    url: &str,
    access_id: &str,
    proof: Option<&str>,
) -> Result<serde_json::Value, String> {
    let token = send_access_token(url, access_id, proof)?;
    let mut send = ureq::post(format!("{url}/api/sends/access"))
        .header("Authorization", format!("Bearer {token}"))
        .send_empty()
        .map_err(|e| e.to_string())?;
    Ok(send.body_mut().read_json().unwrap())
}

/// What the web vault's access page does to download a file Send's file:
/// with the link's token, asks where the file is, then fetches it. The
/// file as the server keeps it (still encrypted), or the server's refusal.
fn download_by_link(
    url: &str,
    access_id: &str,
    file_id: &str,
    proof: Option<&str>,
) -> Result<Vec<u8>, String> {
    let token = send_access_token(url, access_id, proof)?;
    let mut answer = ureq::post(format!("{url}/api/sends/access/file/{file_id}"))
        .header("Authorization", format!("Bearer {token}"))
        .send_empty()
        .map_err(|e| e.to_string())?;
    let answer: serde_json::Value = answer.body_mut().read_json().unwrap();
    let mut file = ureq::get(answer["url"].as_str().unwrap())
        .call()
        .map_err(|e| e.to_string())?;
    Ok(file.body_mut().read_to_vec().unwrap())
}

/// A link's access id and seed (`/#/send/<access id>/<seed>`).
fn link_parts(link: &str) -> (String, Vec<u8>) {
    let tail = link.split("/#/send/").nth(1).unwrap();
    let (access_id, seed) = tail.split_once('/').unwrap();
    (
        access_id.to_owned(),
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(seed)
            .unwrap(),
    )
}

/// Send (DESIGN.md, "Send in the apps"): a text Send made through the app
/// opens by its link, as the web vault's access page opens it, only with
/// its password's proof; the fields the server gives open with the key
/// from the link's seed. Then it's edited (its password stays), its
/// password taken away, and deleted.
#[test]
fn a_text_send_opens_by_its_link_and_is_edited_and_deleted() {
    use passbundle_core::send::{self, SendDraft, SendKind};

    let Some(server) = server() else { return };
    let url = std::env::var("PB_TEST_SERVER").unwrap();
    let email = new_email("send");
    sign_up(&server, &email);
    let mut app = signed_in_app(&url, &email);
    let draft = SendDraft {
        kind: Some(SendKind::Text),
        name: "Door code".into(),
        notes: secret("For Malia"),
        text: secret("4417# then the green button"),
        hidden: true,
        max_access_count: Some(5),
        deletion_date: send::date_after(7 * 86_400),
        expiration_date: Some(send::date_after(86_400)),
        ..Default::default()
    };
    let saved = app.save_send(None, &draft, secret("open sesame")).unwrap();
    assert!(saved.synced);
    let made = app.vault().unwrap().send(&saved.id).unwrap().clone();
    assert!(made.opens && made.has_password && made.hidden);
    assert_eq!(made.name, "Door code");
    assert_eq!(made.max_access_count, Some(5));
    assert_eq!(made.notes.as_deref().map(String::as_str), Some("For Malia"));

    let link = app.send_link(&saved.id).unwrap();
    assert!(link.starts_with(&format!("{url}/#/send/")));
    // What a phone's native piece copies is the same link.
    assert_eq!(
        app.value_to_copy(&saved.id, passbundle_core::app::SEND_LINK)
            .unwrap(),
        link
    );
    let (access_id, seed) = link_parts(&link);
    assert_eq!(access_id, made.access_id);
    // Without the password, or with a wrong one, the server says no.
    assert!(open_by_link(&url, &access_id, None).is_err());
    let wrong = send::password_proof("open says me", &seed);
    assert!(open_by_link(&url, &access_id, Some(&wrong)).is_err());
    let proof = send::password_proof("open sesame", &seed);
    let opened = open_by_link(&url, &access_id, Some(&proof)).unwrap();
    let key = send::key_from_seed(&seed);
    let open = |v: &serde_json::Value| {
        passbundle_core::crypto::EncString::parse(v.as_str().unwrap())
            .unwrap()
            .decrypt_string(&key)
            .unwrap()
            .as_str()
            .to_owned()
    };
    assert_eq!(open(&opened["name"]), "Door code");
    assert_eq!(open(&opened["text"]["text"]), "4417# then the green button");
    // The server never had the password, the seed, or the text.
    let kept = server
        .raw(
            &mut sign_in(&server, &email),
            "GET",
            &format!("/api/sends/{}", saved.id),
            None,
        )
        .unwrap();
    let kept = kept.to_string();
    assert!(!kept.contains("open sesame") && !kept.contains("4417#"));
    assert!(!kept.contains(&base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&seed)));
    assert!(!kept.contains(&STANDARD.encode(&seed)));

    // Edited: a new name; the password stays as it was.
    let edit = SendDraft {
        name: "Gate code".into(),
        disabled: false,
        ..draft
    };
    let edited = app.save_send(Some(&saved.id), &edit, None).unwrap();
    assert_eq!(edited.id, saved.id);
    let now = app.vault().unwrap().send(&saved.id).unwrap().clone();
    assert_eq!(now.name, "Gate code");
    assert!(now.has_password);
    assert_eq!(app.send_link(&saved.id).unwrap(), link);
    assert!(open_by_link(&url, &access_id, None).is_err());

    // Its password taken away, it opens without one.
    assert!(app.remove_send_password(&saved.id).unwrap());
    assert!(!app.vault().unwrap().send(&saved.id).unwrap().has_password);
    assert!(open_by_link(&url, &access_id, None).is_ok());

    // Deleted: gone, here and by its link.
    assert!(app.delete_send(&saved.id).unwrap());
    assert!(app.vault().unwrap().send(&saved.id).is_none());
    assert!(open_by_link(&url, &access_id, None).is_err());
    assert_eq!(
        app.delete_send(&saved.id).err(),
        Some(Error::Damaged("no such Send"))
    );
}

/// A Send as the web vault makes one (its own seed, wrapped under the user
/// key; its fields under the key from it) is listed and opened by the app,
/// and its link is the one the web vault would copy. One whose key doesn't
/// open is listed as one that can't be opened, and can only be deleted.
#[test]
fn a_send_made_elsewhere_is_listed_and_opened() {
    use passbundle_core::send::{self, SendDraft, SendKind, CANT_OPEN_SEND};

    let Some(server) = server() else { return };
    let url = std::env::var("PB_TEST_SERVER").unwrap();
    let email = new_email("send-elsewhere");
    sign_up(&server, &email);
    let mut session = sign_in(&server, &email);
    let user = session.user_key().clone();
    let seed = send::new_seed();
    let key = send::key_from_seed(&*seed);
    let made = server
        .raw(
            &mut session,
            "POST",
            "/api/sends",
            Some(json!({
                "type": 0,
                "name": key.encrypt_str("Wi-Fi for guests").to_string(),
                "notes": null,
                "key": user.encrypt(&*seed).to_string(),
                "text": { "text": key.encrypt_str("not-a-real-password-guest").to_string(), "hidden": false },
                "deletionDate": send::date_after(86_400),
                "expirationDate": null,
                "maxAccessCount": null,
                "password": null,
                "disabled": false,
                "hideEmail": false,
            })),
        )
        .unwrap();
    // And one under another account's key.
    let stray = SymmetricKey::generate();
    let stray_seed = send::new_seed();
    let unopened = server
        .raw(
            &mut session,
            "POST",
            "/api/sends",
            Some(json!({
                "type": 0,
                "name": send::key_from_seed(&*stray_seed).encrypt_str("Not mine").to_string(),
                "key": stray.encrypt(&*stray_seed).to_string(),
                "text": { "text": send::key_from_seed(&*stray_seed).encrypt_str("x").to_string(), "hidden": false },
                "deletionDate": send::date_after(86_400),
                "disabled": false,
            })),
        )
        .unwrap();

    let mut app = signed_in_app(&url, &email);
    let id = made["id"].as_str().unwrap();
    let send = app.vault().unwrap().send(id).unwrap().clone();
    assert!(send.opens);
    assert_eq!(send.kind, SendKind::Text);
    assert_eq!(send.name, "Wi-Fi for guests");
    assert_eq!(
        send.text.as_deref().map(String::as_str),
        Some("not-a-real-password-guest")
    );
    assert_eq!(
        app.send_link(id).unwrap().as_str(),
        format!(
            "{url}/#/send/{}/{}",
            made["accessId"].as_str().unwrap(),
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(*seed)
        )
    );
    // The app edits it with its seed, so the link stays the same.
    let edit = SendDraft {
        kind: Some(SendKind::Text),
        name: "Guest Wi-Fi".into(),
        text: secret("not-a-real-password-guest"),
        deletion_date: send::date_after(86_400),
        ..Default::default()
    };
    app.save_send(Some(id), &edit, None).unwrap();
    let (_, in_link) = link_parts(&app.send_link(id).unwrap());
    assert_eq!(in_link, seed.to_vec());

    let stray_id = unopened["id"].as_str().unwrap();
    let damaged = app.vault().unwrap().send(stray_id).unwrap().clone();
    assert!(!damaged.opens);
    assert_eq!(damaged.name, CANT_OPEN_SEND);
    assert!(app.send_link(stray_id).is_err());
    assert!(app.save_send(Some(stray_id), &edit, None).is_err());
    assert!(app.delete_send(stray_id).unwrap());
}

/// "Disable Send" and "Send options" (hiding the email), as the server
/// has them: a member of an organization that turned them on can't make or
/// edit a Send, or hide their email, and can still delete one; the owner
/// isn't bound.
#[test]
fn the_send_policies_bind_members_and_not_the_owner() {
    use passbundle_core::send::{self, SendDraft, SendKind};

    let Some(server) = server() else { return };
    let url = std::env::var("PB_TEST_SERVER").unwrap();
    let owner = new_email("send-owner");
    let member = new_email("send-member");
    sign_up(&server, &owner);
    sign_up(&server, &member);
    let mut session = sign_in(&server, &owner);
    let (org_id, org_key) = new_organization(&server, &mut session, &owner);
    server
        .raw(
            &mut session,
            "POST",
            &format!("/api/organizations/{org_id}/users/invite"),
            Some(json!({ "emails": [member], "groups": [], "type": 2, "collections": [], "permissions": {} })),
        )
        .unwrap();
    let members = server
        .raw(
            &mut session,
            "GET",
            &format!("/api/organizations/{org_id}/users"),
            None,
        )
        .unwrap();
    let joined = members["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["email"] == member.as_str())
        .unwrap()
        .clone();
    let public = server
        .raw(
            &mut session,
            "GET",
            &format!(
                "/api/users/{}/public-key",
                joined["userId"].as_str().unwrap()
            ),
            None,
        )
        .unwrap();
    let public = STANDARD
        .decode(public["keykeeperKemPublicKey"].as_str().unwrap())
        .unwrap();
    server
        .raw(
            &mut session,
            "POST",
            &format!(
                "/api/organizations/{org_id}/users/{}/confirm",
                joined["id"].as_str().unwrap()
            ),
            Some(json!({ "key": wrap_key(
                &public,
                Purpose::OrganizationKey,
                &[&*org_id, joined["userId"].as_str().unwrap()],
                &org_key,
            )
            .unwrap() })),
        )
        .unwrap();

    let draft = SendDraft {
        kind: Some(SendKind::Text),
        name: "Door code".into(),
        text: secret("4417#"),
        deletion_date: send::date_after(86_400),
        ..Default::default()
    };
    // Before the policies: the member makes one, hiding their email.
    let mut app = signed_in_app(&url, &member);
    let hiding = SendDraft {
        hide_email: true,
        kind: draft.kind,
        name: draft.name.clone(),
        text: draft.text.clone(),
        deletion_date: draft.deletion_date.clone(),
        ..Default::default()
    };
    let kept = app.save_send(None, &hiding, None).unwrap();

    let policy = |kind: u64, data: serde_json::Value| {
        server
            .raw(
                &mut sign_in(&server, &owner),
                "PUT",
                &format!("/api/organizations/{org_id}/policies/{kind}"),
                Some(json!({ "policy": { "enabled": true, "data": data } })),
            )
            .unwrap();
    };
    policy(7, json!({ "disableHideEmail": true }));
    app.sync().unwrap();
    assert_eq!(
        app.send_policy(),
        send::SendPolicy {
            disabled: false,
            no_hiding_email: true
        }
    );
    assert!(
        matches!(app.save_send(None, &hiding, None), Err(Error::Refused(why)) if why.contains("hide your email"))
    );
    // Without hiding it, it saves; the one that hides it can stop.
    assert!(app.save_send(None, &draft, None).is_ok());
    assert!(app.save_send(Some(&kept.id), &draft, None).is_ok());

    policy(6, serde_json::Value::Null);
    app.sync().unwrap();
    assert!(app.send_policy().disabled);
    assert!(
        matches!(app.save_send(None, &draft, None), Err(Error::Refused(why)) if why.contains("doesn't let you make or edit Sends"))
    );
    assert!(app.delete_send(&kept.id).unwrap());

    // The owner isn't bound, here or on the server.
    let mut owners = signed_in_app(&url, &owner);
    assert_eq!(owners.send_policy(), send::SendPolicy::default());
    assert!(owners.save_send(None, &hiding, None).is_ok());
}

/// A file Send's draft, deleted in a day.
fn file_send_draft(name: &str) -> passbundle_core::send::SendDraft {
    use passbundle_core::send::{self, SendDraft, SendKind};
    SendDraft {
        kind: Some(SendKind::File),
        name: name.into(),
        deletion_date: send::date_after(86_400),
        ..Default::default()
    }
}

/// The account's Sends as the server lists them to another device: their ids.
fn sends_on_server(server: &Server, session: &mut Session) -> Vec<String> {
    server.raw(session, "GET", "/api/sends", None).unwrap()["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["id"].as_str().unwrap().to_owned())
        .collect()
}

/// A file Send (DESIGN.md, "Send in the apps"), made through the app: its
/// file and the file's name are encrypted under the key from its seed, as
/// the web vault encrypts them, so it opens by its link as the web vault's
/// access page opens it, only with its password's proof, and its file
/// downloads and opens byte for byte. The server never has the file, the
/// names, the seed, or the password. Then it's edited (its file, password,
/// and link stay) and deleted, file and all.
#[test]
fn a_file_send_opens_by_its_link_and_its_file_byte_for_byte() {
    use passbundle_core::crypto::{decrypt_file, encrypted_file_len, EncString};
    use passbundle_core::send::{self, SendDraft, SendKind};

    let Some(server) = server() else { return };
    let url = std::env::var("PB_TEST_SERVER").unwrap();
    let email = new_email("send-file");
    sign_up(&server, &email);
    let mut app = signed_in_app(&url, &email);
    let (path, contents) = file_to_attach("floor plan (2).pdf", 300_000);
    let draft = SendDraft {
        notes: secret("For the movers"),
        max_access_count: Some(3),
        deletion_date: send::date_after(7 * 86_400),
        ..file_send_draft("Floor plan")
    };
    let saved = app
        .send_file(&draft, &path, "", secret("open sesame"))
        .unwrap();
    assert!(saved.synced);
    assert!(!app.hides_send(&saved.id));
    let made = app.vault().unwrap().send(&saved.id).unwrap().clone();
    assert!(made.opens && made.has_password);
    assert_eq!(made.kind, SendKind::File);
    assert_eq!(made.name, "Floor plan");
    assert_eq!(made.file_name.as_deref(), Some("floor plan (2).pdf"));
    assert_eq!(made.file_size, Some(encrypted_file_len(300_000)));
    assert_eq!(made.max_access_count, Some(3));

    let link = app.send_link(&saved.id).unwrap();
    let (access_id, seed) = link_parts(&link);
    let key = send::key_from_seed(&seed);
    let proof = send::password_proof("open sesame", &seed);
    let open = |v: &serde_json::Value| {
        EncString::parse(v.as_str().unwrap())
            .unwrap()
            .decrypt_string(&key)
            .unwrap()
            .as_str()
            .to_owned()
    };
    assert!(open_by_link(&url, &access_id, None).is_err());
    let opened = open_by_link(&url, &access_id, Some(&proof)).unwrap();
    assert_eq!(open(&opened["name"]), "Floor plan");
    assert_eq!(open(&opened["file"]["fileName"]), "floor plan (2).pdf");
    let file_id = opened["file"]["id"].as_str().unwrap().to_owned();
    assert!(download_by_link(&url, &access_id, &file_id, None).is_err());
    let encrypted = download_by_link(&url, &access_id, &file_id, Some(&proof)).unwrap();
    assert_eq!(encrypted.len() as u64, encrypted_file_len(300_000));
    assert!(!encrypted.windows(64).any(|w| w == &contents[1000..1064]));
    assert_eq!(
        decrypt_file(encrypted, &key).unwrap().as_slice(),
        &contents[..]
    );

    let kept = server
        .raw(
            &mut sign_in(&server, &email),
            "GET",
            &format!("/api/sends/{}", saved.id),
            None,
        )
        .unwrap()
        .to_string();
    for plain in ["Floor plan", "floor plan", "For the movers", "open sesame"] {
        assert!(!kept.contains(plain), "the server has {plain} as it is");
    }
    assert!(!kept.contains(&base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&seed)));
    assert!(!kept.contains(&STANDARD.encode(&seed)));

    // Edited: a new name; its file, its password, and its link stay.
    let edit = SendDraft {
        name: "Floor plan, final".into(),
        ..draft
    };
    app.save_send(Some(&saved.id), &edit, None).unwrap();
    let now = app.vault().unwrap().send(&saved.id).unwrap().clone();
    assert_eq!(now.name, "Floor plan, final");
    assert_eq!(now.file_name.as_deref(), Some("floor plan (2).pdf"));
    assert!(now.has_password);
    assert_eq!(app.send_link(&saved.id).unwrap(), link);
    let again = download_by_link(&url, &access_id, &file_id, Some(&proof)).unwrap();
    assert_eq!(decrypt_file(again, &key).unwrap().as_slice(), &contents[..]);

    // Deleted: gone, file and all.
    assert!(app.delete_send(&saved.id).unwrap());
    assert!(download_by_link(&url, &access_id, &file_id, Some(&proof)).is_err());
}

/// Making a file Send in the apps' steps (src/app/send_files.rs): the
/// server makes the Send before its file comes, and the app doesn't list it
/// until the whole file is there. An upload that fails or is canceled
/// leaves no Send, now or, if the server can't be reached then, before the
/// next sync; a canceled read never reaches the server.
#[test]
fn a_file_send_that_fails_or_is_canceled_leaves_no_send() {
    use passbundle_core::app::{send_file, Progress};

    let Some(server) = server() else { return };
    let url = std::env::var("PB_TEST_SERVER").unwrap();
    let email = new_email("send-half");
    sign_up(&server, &email);
    let mut app = signed_in_app(&url, &email);
    let mut session = sign_in(&server, &email);
    let draft = file_send_draft("Codes");

    // Step by step. A sync while the file is on its way lists the Send;
    // this app doesn't show it.
    let making = app.file_send_to_make(&draft, "codes.txt", None).unwrap();
    let (half, upload) = app.start_file_send(&making, 1000).unwrap();
    assert_eq!(sends_on_server(&server, &mut session), vec![half.clone()]);
    app.sync().unwrap();
    assert!(app.vault().unwrap().send(&half).is_some());
    assert!(app.hides_send(&half));
    // The upload didn't go through: the Send is deleted.
    assert_eq!(
        app.finish_file_send(&half, Err(Error::Canceled)).err(),
        Some(Error::Canceled)
    );
    assert!(sends_on_server(&server, &mut session).is_empty());
    assert!(!app.hides_send(&half));
    assert!(app.sends().is_empty());
    drop(upload);

    // The server refuses a file that isn't the length it was told, said in
    // the app's words, and the Send goes.
    let making = app.file_send_to_make(&draft, "codes.txt", None).unwrap();
    let (half, upload) = app.start_file_send(&making, 1000).unwrap();
    let refused = upload.send(&vec![2u8; 3000], &mut |_| true);
    let words = Error::Refused("the file didn't arrive whole. Try again");
    assert_eq!(refused, Err(words.clone()));
    assert_eq!(app.finish_file_send(&half, refused).err(), Some(words));
    assert!(sends_on_server(&server, &mut session).is_empty());

    // Start to finish, with the person's Cancel. While the file is read:
    // the server never hears of it.
    let (path, contents) = file_to_attach("codes.txt", 300_000);
    let progress = Progress::new();
    progress.begin();
    let mut steps = 0;
    let canceled = send_file(
        &mut |call| {
            steps += 1;
            call(&mut app);
            progress.cancel();
        },
        &draft,
        &path,
        "",
        None,
        &progress,
    );
    assert_eq!(canceled.err(), Some(Error::Canceled));
    assert_eq!(steps, 1);
    assert!(sends_on_server(&server, &mut session).is_empty());

    // While it's sent: the Send is deleted.
    progress.begin();
    let mut steps = 0;
    let canceled = send_file(
        &mut |call| {
            steps += 1;
            call(&mut app);
            if steps == 2 {
                progress.cancel();
            }
        },
        &draft,
        &path,
        "",
        None,
        &progress,
    );
    assert_eq!(canceled.err(), Some(Error::Canceled));
    assert_eq!(steps, 3);
    assert!(sends_on_server(&server, &mut session).is_empty());
    assert!(app.sends().is_empty());

    // One that can't be deleted now (the vault locked while the file was on
    // its way, so nothing is signed in) stays hidden, and is deleted before
    // the next sync.
    let making = app.file_send_to_make(&draft, "codes.txt", None).unwrap();
    let (half, upload) = app.start_file_send(&making, 1000).unwrap();
    drop(upload);
    app.lock();
    assert_eq!(
        app.finish_file_send(&half, Err(Error::Canceled)).err(),
        Some(Error::Canceled)
    );
    assert_eq!(sends_on_server(&server, &mut session), vec![half.clone()]);
    app.unlock(PASSWORD).unwrap();
    assert!(app.hides_send(&half));
    app.sync().unwrap();
    assert!(sends_on_server(&server, &mut session).is_empty());
    assert!(!app.hides_send(&half));

    // The vault locks while the file is sent: the upload finishes with the
    // session it started with, and the Send is listed once the vault is
    // open and up to date again.
    progress.begin();
    let mut steps = 0;
    let sent = send_file(
        &mut |call| {
            steps += 1;
            call(&mut app);
            if steps == 2 {
                app.lock();
            }
        },
        &draft,
        &path,
        "",
        None,
        &progress,
    )
    .unwrap();
    assert!(!sent.synced);
    app.unlock(PASSWORD).unwrap();
    app.sync().unwrap();
    assert!(!app.hides_send(&sent.id));
    let listed = app.vault().unwrap().send(&sent.id).unwrap().clone();
    assert_eq!(listed.file_name.as_deref(), Some("codes.txt"));
    assert_eq!(
        listed.file_size,
        Some(passbundle_core::crypto::encrypted_file_len(
            contents.len() as u64
        ))
    );

    // Signing out forgets what was hidden: nothing of this account's is
    // asked of a server again.
    let making = app.file_send_to_make(&draft, "codes.txt", None).unwrap();
    let (half, _upload) = app.start_file_send(&making, 1000).unwrap();
    assert!(app.hides_send(&half));
    app.sign_out();
    assert!(!app.hides_send(&half));
}

/// A server's room for an account's Sends' files (`USER_SEND_LIMIT`, the
/// server's whatever the plan) is said before the file is sent, in plain
/// words, and no Send is made.
#[test]
fn a_server_without_room_for_a_sends_file_says_so_before_it_goes() {
    use passbundle_core::send::{self, SendKind};

    let Some(url) = test_server(
        "PB_TEST_SERVER_LITTLE_ROOM",
        "the test of a server without room for a Send's file",
    ) else {
        return;
    };
    let server = Server::new(&url, Device::this_one(&Device::new_identifier())).unwrap();
    let email = new_email("send-room");
    sign_up(&server, &email);
    let mut app = signed_in_app(&url, &email);
    let mut session = sign_in(&server, &email);
    let draft = file_send_draft("Large");

    let (large, _) = file_to_attach("large.bin", 100_000);
    assert_eq!(
        app.send_file(&draft, &large, "", None).err(),
        Some(Error::Refused(
            "your server doesn't have room for this file. Delete some file Sends, or ask whoever runs it for more room"
        ))
    );
    assert!(sends_on_server(&server, &mut session).is_empty());

    // One that fits is sent, and a filler takes the bytes left over (an
    // encrypted file can't fill 64 KB to the byte); then the room is full.
    let (fits, _) = file_to_attach("fits.bin", 64 * 1024 - 65);
    let made = app.send_file(&draft, &fits, "", None).unwrap();
    let left = 64 * 1024 - passbundle_core::crypto::encrypted_file_len(64 * 1024 - 65);
    let seed = send::new_seed();
    let filler = draft.body(
        SendKind::File,
        &*seed,
        session.user_key(),
        None,
        Some("filler"),
    );
    let (_, upload) = server.start_file_send(&mut session, filler, left).unwrap();
    upload
        .send(&vec![2u8; left as usize], &mut |_| true)
        .unwrap();
    let (small, _) = file_to_attach("small.txt", 10);
    assert_eq!(
        app.send_file(&draft, &small, "", None).err(),
        Some(Error::Refused(
            "your server's room for Sends' files is full. Delete some file Sends, or ask whoever runs it for more room"
        ))
    );
    assert_eq!(sends_on_server(&server, &mut session).len(), 2);
    // Deleting makes room again.
    assert!(app.delete_send(&made.id).unwrap());
    assert!(app.send_file(&draft, &small, "", None).unwrap().synced);
}

/// Where the server enforces plans, a Free account can't make a file Send,
/// and the app says the server's own sentence, as for an attachment, before
/// the file goes; a text Send is free. The app has no plan check of its
/// own: the server decides.
#[test]
fn where_plans_are_enforced_a_free_account_hears_the_servers_sentence_for_a_file_send() {
    use passbundle_core::send::{self, SendDraft, SendKind};

    let Some(url) = test_server(
        "PB_TEST_SERVER_PLANS",
        "the test of a server that enforces plans",
    ) else {
        return;
    };
    let server = Server::new(&url, Device::this_one(&Device::new_identifier())).unwrap();
    let email = new_email("send-free");
    sign_up(&server, &email);
    let mut app = signed_in_app(&url, &email);
    let (path, _) = file_to_attach("codes.txt", 1000);
    let refused = app
        .send_file(&file_send_draft("Codes"), &path, "", None)
        .unwrap_err();
    assert_eq!(
        refused.to_string(),
        "Your server said: Sending files is part of Premium. Sending text is free."
    );
    assert!(sends_on_server(&server, &mut sign_in(&server, &email)).is_empty());
    assert!(app.sends().is_empty());

    let text = SendDraft {
        kind: Some(SendKind::Text),
        name: "Door code".into(),
        text: secret("4417#"),
        deletion_date: send::date_after(86_400),
        ..Default::default()
    };
    assert!(app.save_send(None, &text, None).unwrap().synced);
}

/// Two-step codes need Premium (src/codes.rs): where plans are enforced, a
/// Free account's login keeps its key, and its code doesn't show, copy, or
/// fill; on a server that doesn't enforce them, the same login's code works
/// as it always has.
#[test]
fn where_plans_are_enforced_a_free_accounts_codes_dont_show_and_their_keys_stay() {
    let Some(url) = test_server(
        "PB_TEST_SERVER_PLANS",
        "the test of a server that enforces plans",
    ) else {
        return;
    };
    let draft = ItemDraft {
        name: "Example Mail".into(),
        username: Some("ana@example.test".into()),
        password: secret("not-a-real-password-c1"),
        totp: secret("JBSWY3DPEHPK3PXP"),
        uris: vec!["https://mail.example.test".into()],
        ..ItemDraft::default()
    };
    let saved = |url: &str, prefix: &str| {
        let server = Server::new(url, Device::this_one(&Device::new_identifier())).unwrap();
        let email = new_email(prefix);
        sign_up(&server, &email);
        let mut app = signed_in_app(url, &email);
        app.save(None, &draft, &[]).unwrap();
        let id = app.vault().unwrap().items[0].id.clone();
        (app, id)
    };

    let (app, id) = saved(&url, "codes-free");
    let vault = app.vault().unwrap();
    let item = vault.item(&id).unwrap();
    assert!(!vault.premium);
    assert_eq!(
        item.totp.as_deref().map(String::as_str),
        Some("JBSWY3DPEHPK3PXP"),
        "the key stays, for the editor"
    );
    assert!(vault.code_needs_premium(item));
    assert!(!vault.has_code(item));
    assert_eq!(
        app.value(&id, "totp").unwrap_err().to_string(),
        "Two-step login codes are part of Premium."
    );
    assert!(app.value(&id, "password").is_ok());

    let Some(plain) = test_server(
        "PB_TEST_SERVER",
        "the same login on a server that doesn't enforce plans",
    ) else {
        return;
    };
    let (app, id) = saved(&plain, "codes-as-always");
    let vault = app.vault().unwrap();
    assert!(vault.premium);
    assert!(vault.has_code(vault.item(&id).unwrap()));
    let code = app.value(&id, "totp").unwrap();
    assert_eq!(code.len(), 6);
}

/// Archive (meta repo DESIGN.md, "Archive, export, and import in the apps"): an item
/// archived in the app leaves the lists and search, stays archived through
/// every save the app makes of it (an edit, a favorite, a version restored),
/// as the server keeps it, and comes back out.
#[test]
fn an_archived_item_stays_archived_through_the_apps_saves() {
    let Some(server) = server() else { return };
    let url = std::env::var("PB_TEST_SERVER").unwrap();
    let email = new_email("archive");
    sign_up(&server, &email);
    let mut app = signed_in_app(&url, &email);
    let draft = ItemDraft {
        name: "Old forum".into(),
        username: Some("ana".into()),
        password: secret("not-a-real-password-a1"),
        uris: vec!["https://forum.example.test".into()],
        ..ItemDraft::default()
    };
    app.save(None, &draft, &[]).unwrap();
    let id = app.vault().unwrap().items[0].id.clone();
    assert!(app.set_archived(&id, true).unwrap());
    let archived = |app: &App| app.vault().unwrap().item(&id).unwrap().archived;
    assert!(archived(&app));
    assert!(app.vault().unwrap().search("forum").is_empty());
    assert_eq!(app.vault().unwrap().archived("forum").len(), 1);

    let mut draft = ItemDraft::of(app.vault().unwrap().item(&id).unwrap());
    draft.password = secret("not-a-real-password-a2");
    app.save(Some(&id), &draft, &[]).unwrap();
    assert!(archived(&app), "an edit kept it archived");
    app.set_favorite(&id, true).unwrap();
    assert!(archived(&app), "a favorite kept it archived");
    let version = app.history(&id).unwrap().versions[0].id.clone();
    app.restore_version(&id, &version).unwrap();
    assert!(archived(&app), "a version restored kept it archived");
    let item = app.vault().unwrap().item(&id).unwrap();
    assert_eq!(
        item.password.as_deref().map(String::as_str),
        Some("not-a-real-password-a1")
    );
    // As the server keeps it, on another device too.
    let mut session = sign_in(&server, &email);
    assert!(open(&server, &mut session).item(&id).unwrap().archived);

    assert!(app.set_archived(&id, false).unwrap());
    assert!(!archived(&app));
    assert_eq!(app.vault().unwrap().search("forum").len(), 1);
    assert!(!open(&server, &mut session).item(&id).unwrap().archived);
}

/// Several items at once (docs/core.md, "Selecting several items"):
/// Archive, the trash, restoring, and deleting for good, each one call for
/// all of them, as the server keeps them. Archived items moved to a folder
/// together stay archived; one restored from the trash goes back to
/// Archive; deleting for good takes only what's in the trash. A member who
/// may only view an organization's item is left out of restoring it and
/// deleting it for good, by the app and by the server.
#[test]
fn several_items_are_archived_trashed_restored_and_deleted_for_good_together() {
    use passbundle_core::app::{Bulk, Skip};

    let Some(server) = server() else { return };
    let url = std::env::var("PB_TEST_SERVER").unwrap();
    let (owner, viewer) = (new_email("bulk"), new_email("bulk-viewer"));
    for email in [&owner, &viewer] {
        sign_up(&server, email);
    }
    let mut app = signed_in_app(&url, &owner);
    let mut ids = Vec::new();
    for name in ["Old forum", "Old shop", "Old bank"] {
        let draft = ItemDraft {
            name: name.into(),
            username: Some("ana".into()),
            password: secret("not-a-real-password-b1"),
            ..ItemDraft::default()
        };
        ids.push(app.save(None, &draft, &[]).unwrap().id);
    }
    let (forum, shop, bank) = (ids[0].clone(), ids[1].clone(), ids[2].clone());
    let mut session = sign_in(&server, &owner);
    let is = |app: &App, id: &str, what: fn(&passbundle_core::vault::Item) -> bool| {
        app.vault().unwrap().item(id).is_some_and(what)
    };

    // Archived together, as the server keeps them.
    let went = app.bulk(&ids, &Bulk::Archive(true), None).unwrap();
    assert_eq!(went.done, ids);
    assert!(went.failed.is_empty() && went.synced);
    let there = open(&server, &mut session);
    assert!(ids.iter().all(|id| there.item(id).unwrap().archived));
    assert!(app.vault().unwrap().search("old").is_empty());
    assert_eq!(app.vault().unwrap().archived("old").len(), 3);

    // Moved to a folder together: still archived.
    let folder = app.create_folder("Old accounts").unwrap();
    let moved = app
        .bulk(&ids, &Bulk::Folder(Some(folder.clone())), None)
        .unwrap();
    assert_eq!(moved.done, ids);
    let there = open(&server, &mut session);
    for id in &ids {
        let item = there.item(id).unwrap();
        assert!(item.archived, "the move kept it archived");
        assert_eq!(item.folder_id.as_deref(), Some(folder.as_str()));
    }

    // One out of Archive, then all three to the trash.
    let out = app
        .bulk(std::slice::from_ref(&bank), &Bulk::Archive(false), None)
        .unwrap();
    assert_eq!(out.done, std::slice::from_ref(&bank));
    assert!(is(&app, &bank, |i| !i.archived));
    let trashed = app.bulk(&ids, &Bulk::Trash, None).unwrap();
    assert_eq!(trashed.done, ids);
    let mut listed: Vec<String> = app
        .vault()
        .unwrap()
        .trashed("")
        .iter()
        .map(|i| i.id.clone())
        .collect();
    listed.sort();
    let mut all = ids.clone();
    all.sort();
    assert_eq!(listed, all);
    assert!(app.vault().unwrap().archived("").is_empty());
    assert!(app.vault().unwrap().search("old").is_empty());

    // Two restored: the archived one goes back to Archive, the other to
    // the lists, each in its folder.
    let restored = app
        .bulk(&[forum.clone(), bank.clone()], &Bulk::Restore, None)
        .unwrap();
    assert_eq!(restored.done, [forum.clone(), bank.clone()]);
    assert!(restored.failed.is_empty());
    assert!(is(&app, &forum, |i| !i.deleted && i.archived));
    assert!(is(&app, &bank, |i| !i.deleted && !i.archived));
    assert_eq!(app.vault().unwrap().search("old bank").len(), 1);
    assert_eq!(app.vault().unwrap().archived("old forum").len(), 1);
    let there = open(&server, &mut session);
    assert!(!there.item(&forum).unwrap().deleted && there.item(&shop).unwrap().deleted);

    // Deleting for good takes the one in the trash, never one out of it.
    let deleted = app
        .bulk(&[shop.clone(), bank.clone()], &Bulk::DeleteForever, None)
        .unwrap();
    assert_eq!(deleted.done, std::slice::from_ref(&shop));
    assert_eq!(deleted.skipped, [(bank.clone(), Skip::NotInTrash)]);
    assert!(app.vault().unwrap().item(&shop).is_none());
    let there = open(&server, &mut session);
    assert!(there.item(&shop).is_none());
    assert!(there.item(&bank).is_some_and(|i| !i.deleted));

    // An organization's item in the trash: a member who may only view it
    // sees it there, and may neither restore it nor delete it for good.
    let (org_id, org_key) = new_organization(&server, &mut session, &owner);
    let vault = open(&server, &mut session);
    let it = vault.collections.keys().next().unwrap().clone();
    join(
        &server,
        &mut session,
        &org_id,
        &org_key,
        &viewer,
        json!([{ "id": it, "readOnly": true, "hidePasswords": false, "manage": false }]),
    );
    let draft = ItemDraft {
        name: "Office Wi-Fi".into(),
        username: Some("not-a-real-user".into()),
        organization_id: Some(org_id.clone()),
        ..ItemDraft::default()
    };
    let wifi = server
        .save_item(
            &mut session,
            None,
            vault.encrypt_item(&draft, None).unwrap(),
            std::slice::from_ref(&it),
        )
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    app.sync().unwrap();
    let in_trash = app
        .bulk(std::slice::from_ref(&wifi), &Bulk::Trash, None)
        .unwrap();
    assert_eq!(in_trash.done, std::slice::from_ref(&wifi));

    let mut viewers = signed_in_app(&url, &viewer);
    let listed: Vec<String> = viewers
        .vault()
        .unwrap()
        .trashed("")
        .iter()
        .map(|i| i.id.clone())
        .collect();
    assert_eq!(listed, std::slice::from_ref(&wifi));
    let left = viewers
        .bulk(std::slice::from_ref(&wifi), &Bulk::Restore, None)
        .unwrap();
    assert_eq!(left.skipped, [(wifi.clone(), Skip::NoRestore)]);
    let left = viewers
        .bulk(std::slice::from_ref(&wifi), &Bulk::DeleteForever, None)
        .unwrap();
    assert_eq!(left.skipped, [(wifi.clone(), Skip::NoDelete)]);
    // The server refuses both itself.
    let mut viewer_session = sign_in(&server, &viewer);
    assert!(server
        .restore_items(&mut viewer_session, std::slice::from_ref(&wifi))
        .is_err());
    assert!(server
        .delete_items(&mut viewer_session, std::slice::from_ref(&wifi))
        .is_err());
    assert!(open(&server, &mut session).item(&wifi).unwrap().deleted);

    // The owner deletes it for good.
    let gone = app
        .bulk(std::slice::from_ref(&wifi), &Bulk::DeleteForever, None)
        .unwrap();
    assert_eq!(gone.done, std::slice::from_ref(&wifi));
    assert!(open(&server, &mut session).item(&wifi).is_none());
    viewers.sync().unwrap();
    assert!(viewers.vault().unwrap().item(&wifi).is_none());
}

/// Exporting and importing (meta repo DESIGN.md, "Archive, export, and
/// import in the apps"): one account's `.json` export, plain and password-protected,
/// comes into another with its folder, fields, favorite, and archive as
/// they were; a browser's export comes into an organization's shared
/// folder, under the organization's key; and the server's refusal of an
/// import into Personal, where it has none to refuse, never happens.
#[test]
fn an_export_comes_into_another_account_and_a_browsers_file_into_a_shared_folder() {
    use passbundle_core::app::{Destination, ImportRead};
    use passbundle_core::export::Format as ExportFormat;
    use passbundle_core::import::Format;

    let Some(server) = server() else { return };
    let url = std::env::var("PB_TEST_SERVER").unwrap();
    let from = new_email("export");
    sign_up(&server, &from);
    let mut app = signed_in_app(&url, &from);
    let work = app.create_folder("Work").unwrap();
    let login = ItemDraft {
        name: "Example Mail".into(),
        username: Some("ana@example.test".into()),
        password: secret("not-a-real-password-e1"),
        totp: secret("JBSWY3DPEHPK3PXP"),
        uris: vec!["https://mail.example.test/login".into()],
        fields: vec![Field {
            name: "Recovery PIN".into(),
            value: Zeroizing::new("8642".into()),
            hidden: true,
            boolean: false,
        }],
        folder_id: Some(work),
        favorite: true,
        ..ItemDraft::default()
    };
    app.save(None, &login, &[]).unwrap();
    let note = ItemDraft {
        name: "Old router".into(),
        notes: secret("Admin page at 192.168.1.1"),
        note: true,
        ..ItemDraft::default()
    };
    let saved = app.save(None, &note, &[]).unwrap();
    app.set_archived(&saved.id, true).unwrap();
    let dir =
        std::env::temp_dir().join(format!("pb-core-export-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    let plain = dir.join("export.json");
    let protected = dir.join("export-protected.json");
    app.confirm_export(PASSWORD).unwrap();
    assert_eq!(
        app.export_to(ExportFormat::Json, &plain, None)
            .unwrap()
            .items,
        2
    );
    app.confirm_export(PASSWORD).unwrap();
    app.export_to(
        ExportFormat::PasswordProtected,
        &protected,
        Some("made-up file password"),
    )
    .unwrap();

    let to = new_email("import");
    sign_up(&server, &to);
    let mut other = signed_in_app(&url, &to);
    assert_eq!(
        other.read_import(Format::Json, &plain, None).unwrap(),
        ImportRead::Read
    );
    assert_eq!(other.save_import(&Destination::Personal).unwrap().added, 2);
    let check = |vault: &Vault, copies: usize| {
        let folder = vault.folders.iter().find(|(_, n)| *n == "Work").unwrap().0;
        let mails: Vec<_> = vault
            .items
            .iter()
            .filter(|i| i.name == "Example Mail")
            .collect();
        assert_eq!(mails.len(), copies);
        for mail in mails {
            assert_eq!(mail.folder_id.as_deref(), Some(folder.as_str()));
            assert!(mail.favorite);
            assert_eq!(
                mail.password.as_deref().map(String::as_str),
                Some("not-a-real-password-e1")
            );
            assert_eq!(mail.fields[0].value.as_str(), "8642");
            assert!(mail.fields[0].hidden);
        }
        let routers: Vec<_> = vault
            .items
            .iter()
            .filter(|i| i.name == "Old router")
            .collect();
        assert_eq!(routers.len(), copies);
        assert!(routers.iter().all(|r| r.archived));
        // One folder named Work, used again by the second import.
        assert_eq!(vault.folders.values().filter(|n| *n == "Work").count(), 1);
    };
    check(other.vault().unwrap(), 1);
    assert_eq!(
        other
            .read_import(Format::Json, &protected, Some("made-up file password"))
            .unwrap(),
        ImportRead::Read
    );
    other.save_import(&Destination::Personal).unwrap();
    check(other.vault().unwrap(), 2);

    // A browser's export, into the organization's shared folder.
    let mut session = sign_in(&server, &to);
    let (org, org_key) = new_organization(&server, &mut session, &to);
    other.sync().unwrap();
    let folders = other.import_shared_folders();
    let (it, ..) = folders
        .iter()
        .find(|(_, name, o, _)| name == "IT" && *o == org)
        .unwrap()
        .clone();
    let chrome = dir.join("Chrome Passwords.csv");
    std::fs::write(
        &chrome,
        "name,url,username,password,note\nwiki.example.test,https://wiki.example.test/,ana,not-a-real-password-e2,\n",
    )
    .unwrap();
    other
        .read_import(Format::Chromium("Google Chrome"), &chrome, None)
        .unwrap();
    assert_eq!(
        other
            .save_import(&Destination::SharedFolder(it.clone()))
            .unwrap()
            .added,
        1
    );
    let vault = other.vault().unwrap();
    let wiki = vault
        .items
        .iter()
        .find(|i| i.name == "wiki.example.test")
        .unwrap();
    assert_eq!(wiki.organization_id.as_deref(), Some(org.as_str()));
    assert_eq!(wiki.collection_ids, [it]);
    // Under the organization's key, as the server keeps it.
    let (sync, _) = server.sync(&mut session).unwrap();
    let kept = sync.ciphers.iter().find(|c| c.id == wiki.id).unwrap();
    let name = passbundle_core::crypto::EncString::parse(kept.name.as_deref().unwrap()).unwrap();
    assert_eq!(
        name.decrypt_string(&org_key).unwrap().as_str(),
        "wiki.example.test"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// An import whose answers a proxy in front of the server loses, with the
/// sync after one of them, saved again: each item is there once, and so is
/// each folder, in Personal and in an organization's shared folder. The
/// server keeps the encrypted names the core sent, as they were sent.
#[test]
fn an_import_whose_answers_are_lost_is_saved_once() {
    use losing_proxy::{Lose, LosingProxy};
    use passbundle_core::app::Destination;
    use passbundle_core::import::Format;

    let Some(server) = server() else { return };
    let proxy = LosingProxy::to(&std::env::var("PB_TEST_SERVER").unwrap());
    let email = new_email("once");
    sign_up(&server, &email);
    let mut app = signed_in_app(&proxy.url, &email);
    let mut session = sign_in(&server, &email);
    let (org, _) = new_organization(&server, &mut session, &email);
    app.sync().unwrap();
    let (it, ..) = app
        .import_shared_folders()
        .into_iter()
        .find(|(_, name, o, _)| name == "IT" && *o == org)
        .unwrap();

    let dir = std::env::temp_dir().join(format!("pb-core-once-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("export.json");
    // Two with the same contents, and a folder with nothing in it.
    let items: Vec<_> = ["Bank", "Bank", "Forum"]
        .iter()
        .map(|name| {
            json!({
                "type": 1, "name": name, "folderId": "f2",
                "login": { "username": "ana", "password": "not-a-real-password-o1" },
            })
        })
        .collect();
    let export = json!({
        "encrypted": false,
        "folders": [{ "id": "f1", "name": "Work" }, { "id": "f2", "name": "Work/Servers" }],
        "items": items,
    });
    std::fs::write(&file, export.to_string()).unwrap();
    let names = |app: &App, shared: bool| {
        let mut names: Vec<String> = app
            .vault()
            .unwrap()
            .items
            .iter()
            .filter(|i| i.organization_id.is_some() == shared)
            .map(|i| i.name.clone())
            .collect();
        names.sort();
        names
    };

    // The folder's answer, then the import's with the sync after it.
    app.read_import(Format::Json, &file, None).unwrap();
    proxy.lose("/api/folders", Lose::Answer);
    assert!(app.save_import(&Destination::Personal).is_err());
    proxy.lose("/api/ciphers/import", Lose::Answer);
    proxy.lose("/api/sync", Lose::Nothing);
    proxy.lose("/api/sync", Lose::Request);
    let unsure = app.save_import(&Destination::Personal).unwrap_err();
    assert!(matches!(unsure, Error::ImportUnsure { .. }), "{unsure}");
    assert!(proxy.lost_all());
    assert_eq!(app.save_import(&Destination::Personal).unwrap().added, 3);
    assert_eq!(names(&app, false), ["Bank", "Bank", "Forum"]);
    let mut folders: Vec<&String> = app.vault().unwrap().folders.values().collect();
    folders.sort();
    assert_eq!(folders, ["Work", "Work/Servers"]);

    // Into the shared folder: the sync after the lost answer shows them all.
    app.read_import(Format::Json, &file, None).unwrap();
    proxy.lose("/api/ciphers/import-organization", Lose::AnswerAs502);
    let saved = app.save_import(&Destination::SharedFolder(it)).unwrap();
    assert!(proxy.lost_all());
    assert_eq!(saved.added, 3);
    assert_eq!(names(&app, true), ["Bank", "Bank", "Forum"]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A note over the server's limit: the server takes none of that request,
/// and the person reads which item it was (tests/import_refused.rs has the
/// words, on a stand-in). Into Personal and into a shared folder, and with a
/// part that came in before it.
#[test]
fn an_import_the_server_refuses_names_the_item() {
    use passbundle_core::app::Destination;
    use passbundle_core::import::Format;

    let Some(server) = server() else { return };
    let email = new_email("refused");
    sign_up(&server, &email);
    let mut app = signed_in_app(&std::env::var("PB_TEST_SERVER").unwrap(), &email);
    let mut session = sign_in(&server, &email);
    let (org, _) = new_organization(&server, &mut session, &email);
    app.sync().unwrap();
    let (it, ..) = app
        .import_shared_folders()
        .into_iter()
        .find(|(_, name, o, _)| name == "IT" && *o == org)
        .unwrap();
    let dir =
        std::env::temp_dir().join(format!("pb-core-refused-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("export.json");
    // Notes by number, one of them this long.
    let read = |app: &mut App, count: usize, at: usize, long: usize| {
        let item = |n| {
            let note = "n".repeat(if n == at { long } else { 20 });
            json!({ "type": 2, "name": format!("Note {n}"), "notes": note, "secureNote": { "type": 0 } })
        };
        let items: Vec<_> = (1..=count).map(item).collect();
        let export = json!({ "encrypted": false, "folders": [], "items": items });
        std::fs::write(&file, export.to_string()).unwrap();
        app.read_import(Format::Json, &file, None).unwrap();
    };
    let refused = |app: &mut App, to: &Destination| {
        let error = app.save_import(to).unwrap_err();
        let (words, _) = app.import_refusal(&error).unwrap();
        words.lines().map(str::to_owned).collect::<Vec<_>>()
    };
    let there = |app: &App| app.vault().unwrap().items.len();

    for to in [Destination::Personal, Destination::SharedFolder(it)] {
        let before = there(&app);
        read(&mut app, 3, 2, 8_000);
        let words = refused(&mut app, &to);
        assert_eq!(
            words[..2],
            [
                "None of the items are saved, because your server refused:",
                "\"Note 2\": its note is longer than your server takes.",
            ]
        );
        assert!(words[2].starts_with("Shorten the note to 7,000 characters in "));
        assert_eq!(there(&app), before);
        // Shortened to that, the server takes it.
        read(&mut app, 3, 2, 7_000);
        assert_eq!(app.save_import(&to).unwrap().added, 3);
        assert_eq!(there(&app), before + 3);
    }

    // 600: the first 250 are in, and trying again adds none of them twice.
    let before = there(&app);
    read(&mut app, 600, 301, 8_000);
    for _ in 0..2 {
        let words = refused(&mut app, &Destination::Personal);
        assert_eq!(
            words[..2],
            [
                "250 of 600 items are saved, and the rest aren't, because your server refused:",
                "\"Note 301\": its note is longer than your server takes.",
            ]
        );
        assert_eq!(there(&app), before + 250);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// Single sign-on (core/src/sso.rs; DESIGN.md in the meta repo, "In the
// desktop and phone apps"), against the API tests' stand-in for Entra.

/// The stand-in for Entra and the server that uses it, or None (the tests
/// say so and pass, unless PB_TEST_SERVERS_REQUIRED is set).
fn sso_servers() -> Option<(Server, String, String)> {
    let what = "the single sign-on tests (the meta repo's e2e/entra-standin.mjs, and SSO_ENTRA_AUTHORITY=<it> tools/test-server.sh, start them)";
    let url = test_server("PB_TEST_SERVER_SSO", what)?;
    let entra = test_server("PB_TEST_ENTRA", what)?;
    let server = Server::new(&url, Device::this_one(&Device::new_identifier())).unwrap();
    Some((server, url, entra))
}

/// The stand-in's own controls (e2e/entra-standin.mjs, `/control/...`).
fn entra(entra: &str, control: &str, body: serde_json::Value) {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .into();
    let answer = agent
        .post(format!("{entra}/control/{control}"))
        .send_json(body)
        .unwrap();
    assert_eq!(answer.status().as_u16(), 200, "{control}");
}

/// A browser, by hand: it follows no redirect itself, and sends back every
/// cookie the server set.
struct Browser {
    agent: ureq::Agent,
    cookies: std::collections::BTreeMap<String, String>,
}

/// An answer: its status, where it redirects to, and its body.
type Page = (u16, Option<String>, String);

impl Browser {
    fn new() -> Browser {
        Browser {
            agent: ureq::Agent::config_builder()
                .max_redirects(0)
                .http_status_as_error(false)
                .build()
                .into(),
            cookies: Default::default(),
        }
    }

    fn cookie_header(&self) -> String {
        self.cookies
            .iter()
            .map(|(name, value)| format!("{name}={value}"))
            .collect::<Vec<_>>()
            .join("; ")
    }

    fn read(&mut self, answer: Result<ureq::http::Response<ureq::Body>, ureq::Error>) -> Page {
        let mut answer = answer.unwrap();
        for set in answer.headers().get_all("set-cookie") {
            let set = set.to_str().unwrap();
            let (pair, attributes) = set.split_once(';').unwrap_or((set, ""));
            let (name, value) = pair.split_once('=').unwrap();
            if value.is_empty() || attributes.to_lowercase().contains("max-age=0") {
                self.cookies.remove(name.trim());
            } else {
                self.cookies
                    .insert(name.trim().to_owned(), value.to_owned());
            }
        }
        let location = answer
            .headers()
            .get("location")
            .map(|l| l.to_str().unwrap().to_owned());
        let status = answer.status().as_u16();
        let body = answer.body_mut().read_to_string().unwrap_or_default();
        (status, location, body)
    }

    fn get(&mut self, url: &str) -> Page {
        let answer = self
            .agent
            .get(url)
            .header("Cookie", self.cookie_header())
            .call();
        self.read(answer)
    }

    /// A form's POST from a page of `origin`'s.
    fn post_form(&mut self, url: &str, form: &[(&str, &str)], origin: &str) -> Page {
        let answer = self
            .agent
            .post(url)
            .header("Cookie", self.cookie_header())
            .header("Origin", origin)
            .header("Sec-Fetch-Site", "same-origin")
            .send_form(form.iter().copied());
        self.read(answer)
    }

    /// A call of the web vault's, with a session's token.
    fn post_json(&mut self, url: &str, token: &str, body: serde_json::Value) -> Page {
        let answer = self
            .agent
            .post(url)
            .header("Cookie", self.cookie_header())
            .header("Authorization", format!("Bearer {token}"))
            .send_json(body);
        self.read(answer)
    }
}

/// A query parameter of an address.
fn query_param(url: &str, name: &str) -> String {
    let query = url.split_once('?').map_or("", |(_, q)| q);
    query
        .split('&')
        .find_map(|pair| {
            let (key, value) = pair.split_once('=')?;
            (key == name).then(|| {
                let mut out = Vec::new();
                let bytes = value.as_bytes();
                let mut i = 0;
                while i < bytes.len() {
                    if bytes[i] == b'%' {
                        out.push(u8::from_str_radix(&value[i + 1..i + 3], 16).unwrap());
                        i += 3;
                    } else {
                        out.push(bytes[i]);
                        i += 1;
                    }
                }
                String::from_utf8(out).unwrap()
            })
        })
        .unwrap()
}

/// An organization with its single sign-on on, owned by `owner`'s account:
/// a tenant at the stand-in, the owner's settings, and the SSO identifier.
struct SsoOrg {
    org_id: String,
    org_key: SymmetricKey,
    tenant: String,
    identifier: String,
}

fn sso_org(server: &Server, owner: &mut Session, email: &str, entra_url: &str) -> SsoOrg {
    let (org_id, org_key) = new_organization(server, owner, email);
    let tenant = uuid::Uuid::new_v4().to_string();
    let client = uuid::Uuid::new_v4().to_string();
    let secret = format!("abc~{}", uuid::Uuid::new_v4().simple());
    entra(
        entra_url,
        "tenant",
        json!({ "tenantId": tenant, "clientId": client, "clientSecret": secret }),
    );
    let identifier = format!("core-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
    server
        .raw(
            owner,
            "PUT",
            &format!("/api/keykeeper/organizations/{org_id}/sso"),
            Some(json!({
                "enabled": true,
                "identifier": identifier,
                "tenantId": tenant,
                "clientId": client,
                "clientSecret": secret,
                "masterPasswordHash": master_hash(email),
            })),
        )
        .unwrap();
    SsoOrg {
        org_id,
        org_key,
        tenant,
        identifier,
    }
}

/// Links an account to the organization's single sign-on as the web
/// vault's Link SSO does: a ticket with its master password, the stand-in
/// signing in a new person in the tenant (`oid`), and the session's
/// confirmation. The person's object id at the stand-in.
fn link_from_session(
    url: &str,
    session: &Session,
    email: &str,
    entra_url: &str,
    org: &SsoOrg,
) -> String {
    let oid = uuid::Uuid::new_v4().to_string();
    entra(
        entra_url,
        "user",
        json!({ "tenantId": org.tenant, "oid": oid, "email": email }),
    );
    entra(
        entra_url,
        "next",
        json!({ "tenantId": org.tenant, "oid": oid }),
    );
    let token = session.access_token.as_str();
    let mut browser = Browser::new();
    let (status, _, ticket) = browser.post_json(
        &format!("{url}/api/accounts/sso/user-identifier"),
        token,
        json!({ "masterPasswordHash": master_hash(email) }),
    );
    assert_eq!(status, 200, "{ticket}");
    let ticket: String = serde_json::from_str(&ticket).unwrap();
    let identifier = &org.identifier;
    let connector = format!("{url}/sso-connector.html");
    let authorize = format!(
        "{url}/identity/connect/authorize?client_id=web&redirect_uri={}&response_type=code&scope=api%20offline_access&state=s_identifier={identifier}&code_challenge={}&code_challenge_method=S256&response_mode=query&domain_hint={identifier}&user_identifier={}",
        connector.replace(':', "%3A").replace('/', "%2F"),
        "c".repeat(43),
        ticket.replace('+', "%2B").replace('/', "%2F").replace('=', "%3D"),
    );
    let (status, to_entra, page) = browser.get(&authorize);
    assert_eq!(status, 307, "{page}");
    let (status, callback, page) = browser.get(&to_entra.unwrap());
    assert_eq!(status, 302, "{page}");
    let (status, back, page) = browser.get(&callback.unwrap());
    assert_eq!(status, 307, "{page}");
    let back = back.unwrap();
    let code = back.rsplit_once("code=").unwrap().1.to_owned();
    for step in ["pending", "confirm"] {
        let (status, _, page) = browser.post_json(
            &format!("{url}/api/accounts/sso/link/{step}"),
            token,
            json!({ "code": code }),
        );
        assert_eq!(status, 200, "{step}: {page}");
    }
    oid
}

/// The browser's part of a sign-in the app opened at `authorize`, for the
/// person the stand-in signs in next: the server's page that asks, its
/// Continue, Microsoft, and the server's callback. Where the callback sends
/// the browser back to: the app's listener or scheme, with the server's
/// code and the app's state.
fn browse(url: &str, authorize: &str) -> String {
    let mut browser = Browser::new();
    let (status, location, page) = browser.get(authorize);
    assert_eq!(status, 200, "{page}");
    // Never Microsoft from a link alone: the server's own page asks first.
    assert!(location.is_none());
    assert!(page.contains("Sign in to the PassBundle app?"), "{page}");
    let token = page
        .split("name=\"token\" value=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap()
        .to_owned();
    let (status, to_entra, page) = browser.post_form(
        &format!("{url}/identity/connect/authorize/confirm"),
        &[("token", token.as_str())],
        url,
    );
    assert_eq!(status, 303, "{page}");
    let (status, callback, page) = browser.get(&to_entra.unwrap());
    assert_eq!(status, 302, "{page}");
    let (status, back, page) = browser.get(&callback.unwrap());
    assert_eq!(status, 307, "{page}");
    back.unwrap()
}

/// Signs in with single sign-on as the desktop app does, on this computer:
/// the core's listener takes the browser's answer (after a made-up one it
/// refuses), and the code is redeemed. Where the sign-in got to.
fn sso_on_this_computer(
    app: &mut App,
    url: &str,
    email: &str,
    identifier: &str,
) -> passbundle_core::Result<Step> {
    let start = app.start_sso(url, email, identifier).unwrap();
    assert!(start.listens);
    assert!(start.url.contains("client_id=desktop&"));
    let redirect = query_param(&start.url, "redirect_uri");
    assert!(redirect.starts_with("http://127.0.0.1:") && redirect.ends_with("/sso"));
    let wait = app.sso_wait().unwrap();
    let never = std::sync::atomic::AtomicBool::new(false);
    let waited = std::thread::scope(|scope| {
        let waiting = scope.spawn(|| wait.listener.wait(&wait.state, &never, wait.until));
        let back = browse(url, &start.url);
        assert!(back.starts_with(&format!("{redirect}?")), "{back}");
        let mut browser = Browser::new();
        let (forged, _, _) = browser.get(&format!("{redirect}?code=forged&state=guessed"));
        assert_eq!(forged, 400);
        let (status, _, _) = browser.get(&back);
        assert_eq!(status, 200);
        waiting.join().unwrap()
    });
    app.finish_sso(waited)
}

#[test]
fn sso_signs_in_as_the_desktop_app_and_as_a_phone_then_the_master_password_unlocks() {
    let Some((server, url, entra_url)) = sso_servers() else {
        return;
    };
    let email = new_email("sso-owner");
    sign_up(&server, &email);
    let mut session = sign_in(&server, &email);
    let org = sso_org(&server, &mut session, &email, &entra_url);
    let oid = link_from_session(&url, &session, &email, &entra_url, &org);

    // An identifier no organization uses: refused before any browser.
    let dir = std::env::temp_dir().join(format!("pb-core-sso-{}", uuid::Uuid::new_v4().simple()));
    let mut app = App::open(Store::new(&dir), Box::new(MemorySecretStore::default()));
    assert_eq!(
        app.start_sso(&url, &email, "no-such-organization").err(),
        Some(Error::Sso(
            "No organization uses that SSO identifier, or its single sign-on is turned off. Check it with your administrator."
        ))
    );

    // On this computer: the server's page, its Continue, the stand-in, and
    // the callback to the core's listener; then the master password.
    entra(
        &entra_url,
        "next",
        json!({ "tenantId": org.tenant, "oid": oid }),
    );
    assert_eq!(
        sso_on_this_computer(&mut app, &url, &email, &org.identifier),
        Ok(Step::MasterPassword(email.clone()))
    );
    assert_eq!(
        app.unlock_after_sso("not the password"),
        Err(Error::WrongPassword)
    );
    assert_eq!(app.unlock_after_sso(PASSWORD), Ok(Step::Done));
    assert_eq!(
        app.state(),
        State::Unlocked {
            server: url.clone(),
            email: email.clone()
        }
    );
    // A session of the server's like any other: it syncs.
    app.sync().unwrap();
    let _ = std::fs::remove_dir_all(&dir);

    // As a phone: the callback sends the browser to the app's scheme, and
    // the phone hands the link to the core.
    entra(
        &entra_url,
        "next",
        json!({ "tenantId": org.tenant, "oid": oid }),
    );
    let dir = std::env::temp_dir().join(format!("pb-core-sso-{}", uuid::Uuid::new_v4().simple()));
    let mut phone = App::open(Store::new(&dir), Box::new(MemorySecretStore::default()));
    let device = Device::new_identifier();
    let mut on_phone = Device::this_one(&device);
    on_phone.kind = 0;
    let start = phone
        .start_sso_with(
            &url,
            Server::new(&url, on_phone).unwrap(),
            device,
            &email,
            passbundle_core::sso::Started::on_a_phone(&org.identifier),
        )
        .unwrap();
    assert!(start.url.contains("client_id=mobile&"));
    let back = browse(&url, &start.url);
    assert!(back.starts_with("com.passbundle.app:/sso?"), "{back}");
    assert_eq!(
        phone.finish_sso_link(&back),
        Ok(Step::MasterPassword(email.clone()))
    );
    assert_eq!(phone.unlock_after_sso(PASSWORD), Ok(Step::Done));
    assert!(matches!(phone.state(), State::Unlocked { .. }));
    // The server's code went once: the same link again is no sign-in.
    assert!(phone.finish_sso_link(&back).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sso_required_hands_a_password_sign_in_its_identifier_or_says_to_link_first() {
    let Some((server, url, entra_url)) = sso_servers() else {
        return;
    };
    let owner_email = new_email("sso-req-owner");
    sign_up(&server, &owner_email);
    let mut owner = sign_in(&server, &owner_email);
    let org = sso_org(&server, &mut owner, &owner_email, &entra_url);
    let member = new_email("sso-req-member");
    sign_up(&server, &member);
    join(
        &server,
        &mut owner,
        &org.org_id,
        &org.org_key,
        &member,
        json!([]),
    );
    let member_session = sign_in(&server, &member);
    // Single organization, then Require single sign-on.
    for policy in [3, 4] {
        server
            .raw(
                &mut owner,
                "PUT",
                &format!("/api/organizations/{}/policies/{policy}", org.org_id),
                Some(json!({ "policy": { "enabled": true, "data": null } })),
            )
            .unwrap();
    }

    // Not linked yet: the web vault links the account first.
    assert_eq!(
        server.sign_in(&member, PASSWORD).err(),
        Some(Error::LinkSsoFirst {
            web_vault: url.clone()
        })
    );
    // Linked: the password sign-in says which single sign-on to use, and it signs in.
    let oid = link_from_session(&url, &member_session, &member, &entra_url, &org);
    assert_eq!(
        server.sign_in(&member, PASSWORD).err(),
        Some(Error::UseSso {
            identifier: org.identifier.clone()
        })
    );
    entra(
        &entra_url,
        "next",
        json!({ "tenantId": org.tenant, "oid": oid }),
    );
    let dir = std::env::temp_dir().join(format!("pb-core-sso-{}", uuid::Uuid::new_v4().simple()));
    let mut app = App::open(Store::new(&dir), Box::new(MemorySecretStore::default()));
    assert_eq!(
        sso_on_this_computer(&mut app, &url, &member, &org.identifier),
        Ok(Step::MasterPassword(member.clone()))
    );
    assert_eq!(app.unlock_after_sso(PASSWORD), Ok(Step::Done));
    let _ = std::fs::remove_dir_all(&dir);
}

/// Deleting the account from the apps (app/delete_account.rs; the meta
/// repo's DESIGN.md, "Deleting an account (R6, decided)", "In our apps"): a
/// wrong master password is said on the device; while the person is the
/// only owner of an organization, the server keeps the account and the app
/// names it; once the organization is deleted, the account goes, its session
/// ends, and signing in to it is refused as for any email without one.
#[test]
fn the_app_deletes_the_account_once_no_organization_needs_it() {
    use passbundle_core::app::NotDeleted;
    let Some(server) = server() else { return };
    let email = new_email("delete");
    sign_up(&server, &email);
    let mut session = sign_in(&server, &email);
    let (org_id, _) = new_organization(&server, &mut session, &email);
    let url = server.base().to_owned();
    let mut app = signed_in_app(&url, &email);

    assert_eq!(
        app.delete_account("not the master password"),
        Err(NotDeleted::Error(Error::WrongPassword))
    );
    assert_eq!(
        app.delete_account(PASSWORD),
        Err(NotDeleted::OnlyOwner {
            owns: vec!["Contoso".into()],
            web_vault: url.clone(),
        })
    );
    app.sync().unwrap();

    // The organization deleted, as the web vault deletes one: now it goes.
    server
        .raw(
            &mut session,
            "DELETE",
            &format!("/api/organizations/{org_id}"),
            Some(json!({ "masterPasswordHash": master_hash(&email) })),
        )
        .unwrap();
    app.sync().unwrap();
    app.delete_account(PASSWORD).unwrap();
    assert_eq!(app.sync(), Err(Error::SignedOut));
    assert_eq!(
        server.sign_in(&email, PASSWORD).err(),
        Some(Error::WrongSignIn)
    );
}
