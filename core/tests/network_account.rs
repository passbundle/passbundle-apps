//! The check on the network check (docs/core.md, "One way out to the
//! network"): an account signs in, syncs, and makes every kind of request
//! the core can make to its server, and each is written down with its
//! purpose. Without that, an empty record from a local vault would prove
//! nothing. The same requests, redirected, go nowhere else, and a file's
//! transfer has a limit on every step. Only with the test-hooks feature.
//! Every test here holds a recorder while it uses the network, as a
//! recorder is the whole program's.
#![cfg(all(
    feature = "test-hooks",
    not(any(target_os = "android", target_os = "ios"))
))]

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use passbundle_core::activity::Event;
use passbundle_core::app::{App, Step as SignInStep};
use passbundle_core::asset_links;
use passbundle_core::crypto::SymmetricKey;
use passbundle_core::error::Error;
use passbundle_core::health::OwnCounts;
use passbundle_core::kdf::Prelogin;
use passbundle_core::net::recorder::{Contact, Limit, Mode, Recorder, Step, Wait};
use passbundle_core::net::Purpose;
use passbundle_core::secrets::MemorySecretStore;
use passbundle_core::server::{Device, Server, Session, SignIn};
use passbundle_core::signup::NewAccount;
use passbundle_core::store::Store;
use passbundle_core::updates::{self, bundle::Installed, fetch, Context, Source};
use passbundle_core::vault::ItemDraft;
use serde_json::{json, Value};

#[path = "support/stand_in.rs"]
mod stand_in;
use stand_in::{core_vectors, Asked, Sample, MAIL, ORG};

const EMAIL: &str = "ana.lopez@example.test";

/// What the sign-ins below and the calls with two parts need answered.
/// Nothing else is read here, so anything will do, other than what the
/// app's own sync and saves need, which the stand-in answers as it does.
fn answers(method: &str, path: &str) -> Option<(u16, Value)> {
    let v = core_vectors();
    let account = &v["account"]["pbkdf2"];
    let answer = match (method, path) {
        ("POST", "/identity/accounts/prelogin") => account["prelogin"].clone(),
        ("POST", "/identity/connect/token") => json!({
            "access_token": "a.b.c", "expires_in": 3600, "refresh_token": "next",
            "token_type": "Bearer", "Key": account["protectedUserKey"],
        }),
        ("GET", "/api/config") => json!({ "version": "2026.8.0" }),
        ("POST", "/identity/accounts/register/send-verification-email") => json!("a.b.c"),
        ("POST", "/api/auth-requests") => json!({ "id": "request-1" }),
        ("POST", "/api/sends/file/v2") => json!({
            "fileUploadType": 0,
            "sendResponse": { "id": "send-1", "type": 1, "file": { "id": "file-1" } },
        }),
        ("POST", p) if p.ends_with("/attachment/v2") => {
            json!({ "fileUploadType": 0, "attachmentId": "file-1" })
        }
        ("GET", p) if p.ends_with("/attachment/file-1") => json!({ "url": "/files/file-1" }),
        (_, p) if p.starts_with("/api/sync") => return None,
        ("POST", "/api/ciphers" | "/api/folders") => return None,
        _ => json!({}),
    };
    Some((200, answer))
}

/// `answers`, but signing in gets this instead.
fn signing_in(answer: Value) -> impl Fn(&str, &str) -> Option<(u16, Value)> {
    move |method, path| match path {
        "/identity/connect/token" => Some((400, answer.clone())),
        _ => answers(method, path),
    }
}

/// Every path server.rs asks for, as its parts, with `{}` for what it fills
/// in, read from its code.
fn paths() -> BTreeSet<Vec<String>> {
    // Windows' git gives the source Windows' line endings.
    let code = include_str!("../src/server.rs").replace("\r\n", "\n");
    let (code, _) = code.split_once("\n#[cfg(test)]\nmod tests {").unwrap();
    let paths: BTreeSet<Vec<String>> = code
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .flat_map(|line| line.split('"').skip(1).step_by(2))
        .filter(|text| {
            ["/api/", "/identity/", "/icons/", "/events/"]
                .iter()
                .any(|start| text.starts_with(start))
        })
        .map(|path| {
            parts(path)
                .map(|part| if part.contains('{') { "{}" } else { part })
                .map(str::to_owned)
                .collect()
        })
        .collect();
    assert!(paths.len() > 50, "read from server.rs: {paths:?}");
    paths
}

fn parts(path: &str) -> impl Iterator<Item = &str> {
    path.split('?').next().unwrap().split('/')
}

/// The path in the code a request was for: the one with the fewest parts
/// filled in that fits, so `/api/ciphers/move` isn't `/api/ciphers/{}`.
fn path_of(asked: &str, paths: &BTreeSet<Vec<String>>) -> Option<Vec<String>> {
    let (_, path) = asked.split_once(' ').unwrap();
    let asked: Vec<&str> = parts(path).collect();
    paths
        .iter()
        .filter(|path| {
            path.len() == asked.len() && path.iter().zip(&asked).all(|(p, a)| p == "{}" || p == a)
        })
        .min_by_key(|path| path.iter().filter(|part| *part == "{}").count())
        .cloned()
}

/// An event about an item, as the apps send them (activity.rs).
fn viewed() -> Event {
    Event::new(1107, Some(MAIL), Some(ORG), "2026-12-17T10:00:00.000Z")
}

/// Signs in to the stand-in as the app does, and the rest of what the app
/// does itself: syncing, saving, locking, and refreshing the session.
fn use_the_app(url: &str, password: &str) {
    let dir =
        std::env::temp_dir().join(format!("pb-core-network-{}", uuid::Uuid::new_v4().simple()));
    let secrets = Arc::new(MemorySecretStore::default());
    let mut app = App::open(Store::new(&dir), Box::new(secrets));
    assert!(matches!(
        app.sign_in(url, EMAIL, password),
        Ok(SignInStep::Done)
    ));
    app.sync().unwrap();
    let draft = ItemDraft {
        name: "Recorded".into(),
        ..ItemDraft::default()
    };
    assert!(app.save(None, &draft, &[]).unwrap().synced);
    app.create_folder("Recorded").unwrap();
    app.lock();
    app.unlock(password).unwrap();
    app.sync().unwrap();
    let _ = std::fs::remove_dir_all(dir);
}

fn signed_in(server: &Server, password: &str) -> Session {
    match server.sign_in(EMAIL, password).unwrap() {
        SignIn::Done(session) => session,
        _ => panic!("the stand-in lets it in"),
    }
}

/// Account recovery requests shared by the network and redirect walks.
fn recovery_requests() -> Vec<passbundle_core::server::RecoveryRequest<'static>> {
    use passbundle_core::server::RecoveryRequest::*;
    vec![
        Challenge,
        Register {
            hash: "hash",
            public: "public",
            challenge: "challenge",
            signature: "signature",
        },
        Settings,
        WayBack,
        TrustedContacts,
        Waits {
            hash: "hash",
            code: Some(72),
            second: None,
        },
        Code {
            hash: "hash",
            proof: "proof",
            wrap: "wrap",
        },
        CodeOff("hash"),
        StrictOn("hash"),
        StrictOff("hash", false),
        Waiting,
        Cancel("request-1"),
        NotMe("request-1"),
        SignIns,
        SignOut("device-1"),
        Checkup,
        KeyRequest,
        Check(0, "123456"),
        Authenticator("hash"),
        Activate {
            key: "key",
            code: "123456",
            verification: "test",
        },
        Password {
            current: "hash",
            new: "new",
            key: "wrap",
        },
        ResetChallenge {
            send_code: false,
            provider: Some(1),
        },
        Reset {
            hash: "hash",
            key: "wrap",
            kdf: &RESET_KDF,
            challenge: "challenge",
            signature: "signature",
            email_code: Some("12345678"),
            second_step: Some((0, "123456")),
        },
    ]
}

/// The KDF settings a reset's request carries.
const RESET_KDF: passbundle_core::kdf::Kdf = passbundle_core::kdf::Kdf::Pbkdf2 {
    iterations: 600_000,
};

/// Every call the core has to the account's server. Each one's answer is
/// read by its own tests, so here it may be one the call refuses: that it
/// was asked, and written down, is what counts.
fn call_everything(server: &Server, session: &mut Session, password: &str) {
    let some = || "thing-1".to_owned();
    server.check().unwrap();
    let account = NewAccount::make("new@example.test", None, password).unwrap();
    server.register(&account).unwrap();
    let _ = server.sso_identifier_for(EMAIL);
    let _ = server.sso_prevalidate("acme");
    let _ = server.known_device(EMAIL);
    let _ = server.ask_to_sign_in(EMAIL, "key", "code");
    let _ = server.sign_in_answer("request-1", "code");
    server.refresh(session).unwrap();

    let _ = server.sync(session);
    let _ = server.settings(session);
    let _ = server.save_settings(session, "2.a|b|c");
    let _ = server.own_health_seen_by(session);
    let _ = server.two_step_needed(session);
    let counts = OwnCounts {
        logins: 1,
        weak: 0,
        reused: 0,
    };
    let _ = server.report_own_health(session, &counts);
    let _ = server.two_step_nudge(session);
    let _ = server.dismiss_two_step_nudge(session);
    let _ = server.set_passkey_ask_again(session, "chosenSites", Some("2.a|b|c"), "hash");
    let _ = server.delete_account(session, "hash");
    let _ = server.recovery_config();
    for request in recovery_requests() {
        let _ = server.recovery(session, request);
    }
    // Getting back in (getting_back.rs): the recovery code's grant, a
    // request's status, the finish, and the password grant after a lost
    // second step's wait (its start is `ask_for_a_code`'s).
    let _ = server.recovery_code_grant(
        &[("username", EMAIL), ("keykeeperRecoveryProof", "proof")],
        &["proof"],
    );
    let _ = server.recovery_status("request-1", "token");
    let key = SymmetricKey::generate();
    let _ = server.recovery_finish("session", json!({}), &key, &key);
    let prelogin: Prelogin =
        serde_json::from_value(core_vectors()["account"]["pbkdf2"]["prelogin"].clone()).unwrap();
    let _ = server.sign_in_past_lost_second_step(
        &prelogin,
        EMAIL,
        password,
        &[
            ("keykeeperRecoveryId", "request-1"),
            ("keykeeperRecoveryToken", "token"),
        ],
    );
    let _ = server.organization_keys(session, ORG);
    let wrapped = core_vectors()["keys"]["encryptedOrganizationKey"].clone();
    let _ = server.enroll_in_recovery(session, ORG, "user-1", wrapped.as_str().unwrap());

    let _ = server.save_item(session, None, json!({}), &[]);
    let _ = server.save_item(session, None, json!({ "organizationId": ORG }), &[]);
    let _ = server.save_item(session, Some(MAIL), json!({}), &[]);
    let _ = server.import_items(session, &[], &[], &[]);
    let _ = server.import_organization_items(session, ORG, &[], "folder-1", "2.a|b|c");
    let _ = server.set_item_collections(session, MAIL, &[some()]);
    let _ = server.set_favorite(session, MAIL, None, true);
    let _ = server.set_archived(session, MAIL, true);
    let _ = server.set_archived(session, MAIL, false);
    let _ = server.item_history(session, MAIL);
    let _ = server.delete_history(session, MAIL, Some("version-1"));
    let _ = server.delete_history(session, MAIL, None);
    let _ = server.trash_item(session, MAIL);
    let _ = server.trash_items(session, &[some()]);
    let _ = server.restore_items(session, &[some()]);
    let _ = server.delete_items(session, &[some()]);
    let _ = server.archive_items(session, &[some()], true);
    let _ = server.archive_items(session, &[some()], false);
    let _ = server.move_items(session, &[some()], None);
    let _ = server.create_collection(session, ORG, "2.a|b|c");
    let _ = server.create_folder(session, "2.a|b|c");
    let _ = server.rename_folder(session, "folder-1", "2.a|b|c");
    let _ = server.delete_folder(session, "folder-1");
    let _ = server.icon("site.example.test");
    let _ = server.change_password_uri("https://site.example.test", "site.example.test");

    server.attachment(session, MAIL, "file-1").unwrap();
    let (_, upload) = server
        .start_attachment(session, MAIL, "2.a|b|c", "2.a|b|c", 4)
        .unwrap();
    upload.send(b"file", &mut |_| true).unwrap();
    let _ = server.delete_attachment(session, MAIL, "file-1");

    let _ = server.create_send(session, json!({}));
    let file = json!({ "file": { "fileName": "2.a|b|c" } });
    let (_, upload) = server.start_file_send(session, file, 4).unwrap();
    upload.send(b"file", &mut |_| true).unwrap();
    let _ = server.update_send(session, "send-1", json!({}));
    let _ = server.remove_send_password(session, "send-1");
    let _ = server.delete_send(session, "send-1");

    let token = session.access_token.clone();
    let _ = server.push_settings(&token);
    let _ = server.register_push(&token, "https://push.example.test", "key", "auth");
    let _ = server.unregister_push(&token);
    let _ = server.pending_sign_in_requests(&token);
    let _ = server.collect_events(&token, &[viewed()]);
    let _ = server.sign_in_request(session, "request-1");
    let _ = server.answer_sign_in_request(session, "request-1", None);
    let _ = server.waiting_new_devices(&token);
    let _ = server.answer_new_device(session, "check-1", Some("42"));
    let _ = server.answer_new_device(session, "check-1", None);
}

/// The new-device check, which holds a sign-in.
fn wait_for_approval(url: &str, password: &str) {
    let server = Server::new(url, Device::this_one("d")).unwrap();
    let Ok(SignIn::NeedsApproval(mut pending)) = server.sign_in(EMAIL, password) else {
        panic!("the stand-in holds it");
    };
    let _ = server.new_device_status(&mut pending);
    let _ = server.new_device_email(&mut pending);
}

/// Two-step login with a code by email, and "I lost my second step" on the
/// same sign-in (getting_back.rs).
fn ask_for_a_code(url: &str, password: &str) {
    let server = Server::new(url, Device::this_one("d")).unwrap();
    let Ok(SignIn::NeedsTwoFactor(mut pending)) = server.sign_in(EMAIL, password) else {
        panic!("the stand-in asks for a second step");
    };
    server.send_email_code(&pending).unwrap();
    let _ = server.send_lost_second_step(&mut pending, &[("keykeeperLostSecondStep", "start")]);
}

/// An updater's settings for a stand-in for GitHub, with nothing installed.
fn updater(url: &str, dir: &std::path::Path) -> Context {
    Context {
        source: Source::test(url),
        keys: Vec::new(),
        installed: Installed::at(&dir.join("passbundle")),
        data_dir: dir.to_owned(),
        os: "linux",
        platform: "linux-x64",
        trust_admin: false,
    }
}

fn here(url: &str, purpose: Purpose) -> Contact {
    let (host, port) = url["http://".len()..].split_once(':').unwrap();
    Contact {
        purpose,
        step: Step::Connect,
        host: host.into(),
        port: port.parse().unwrap(),
        proxy: None,
    }
}

fn asked(log: &Asked) -> Vec<String> {
    log.lock().unwrap().iter().map(|(p, _)| p.clone()).collect()
}

#[test]
fn every_kind_of_request_an_account_makes_is_written_down_for_its_server() {
    let v = core_vectors();
    let password = v["account"]["password"].as_str().unwrap();
    let held = json!({ "KeykeeperNewDeviceCheck": {
        "id": "check-1", "number": "42", "status": "waiting", "token": "0123456789abcdefghijkl",
    }});
    let second = json!({
        "TwoFactorProviders": ["1"], "TwoFactorProviders2": { "1": { "Email": "a***@example.test" } },
    });

    let paths = paths();
    let mut covered = BTreeSet::new();
    let network = Recorder::start(Mode::Record);
    let mut check = |url: &str, log: &Asked| {
        let asked = asked(log);
        // One connection written down for each request the stand-in had,
        // all for an account's server, and nothing else at all.
        assert!(!asked.is_empty());
        let expected = vec![here(url, Purpose::AccountServer); asked.len()];
        assert_eq!(network.take(), expected, "{asked:?}");
        covered.extend(asked.iter().filter_map(|asked| path_of(asked, &paths)));
    };

    let (url, log) = stand_in::stand_in_answering(vec![], &[], answers);
    use_the_app(&url, password);
    check(&url, &log);

    let (url, log) = stand_in::stand_in_answering(vec![], &[], answers);
    let server = Server::new(&url, Device::this_one("d")).unwrap();
    let mut session = signed_in(&server, password);
    call_everything(&server, &mut session, password);
    check(&url, &log);

    let (url, log) = stand_in::stand_in_answering(vec![], &[], signing_in(held));
    wait_for_approval(&url, password);
    check(&url, &log);

    let (url, log) = stand_in::stand_in_answering(vec![], &[], signing_in(second));
    ask_for_a_code(&url, password);
    check(&url, &log);

    // A new kind of request fails here until it's added above.
    let missed: Vec<String> = paths
        .difference(&covered)
        .map(|path| path.join("/"))
        .collect();
    assert_eq!(
        missed,
        [] as [String; 0],
        "in server.rs, but not asked here"
    );
}

#[test]
fn the_updaters_and_asset_links_requests_have_their_own_purposes() {
    let dir =
        std::env::temp_dir().join(format!("pb-core-network-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    let (url, log) = stand_in::stand_in_answering(vec![], &[], |_, _| Some((200, json!([]))));
    let context = updater(&url, &dir);

    let network = Recorder::start(Mode::Record);
    assert_eq!(updates::check(&context, false)["available"], json!(false));
    let file = format!("{}v0.1.1/file.zip", context.source.downloads);
    assert!(fetch::get_bytes(&file, &context.source.download_hosts, 100, 5).is_ok());
    assert_eq!(asked(&log).len(), 2);
    assert_eq!(network.contacts(), vec![here(&url, Purpose::Updates); 2]);
    drop(network);

    // Asset links are only ever a website's, over HTTPS, so there's no
    // stand-in for one: refused, so no real one is asked. (tests/network.rs
    // lets that client's requests through.)
    let network = Recorder::start(Mode::Refuse);
    assert!(asset_links::check("site.example.test", "com.example", &[0; 32], None).is_err());
    assert_eq!(
        network.contacts(),
        [Contact {
            purpose: Purpose::AssetLinks,
            step: Step::Lookup,
            host: "site.example.test".into(),
            port: 443,
            proxy: None,
        }]
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn an_accounts_requests_are_refused_and_still_written_down() {
    let v = core_vectors();
    let password = v["account"]["password"].as_str().unwrap();
    let (url, log) = stand_in::stand_in_answering(vec![], &[], answers);
    let sample = Sample::new(&url, &[], |_| {});
    let mut app = sample.unlocked();

    let network = Recorder::start(Mode::Refuse);
    let expected = [here(&url, Purpose::AccountServer)];
    assert!(app.sync().unwrap_err().offline());
    assert_eq!(network.take(), expected);
    let draft = ItemDraft {
        name: "Refused".into(),
        ..ItemDraft::default()
    };
    assert!(app.save(None, &draft, &[]).unwrap_err().offline());
    assert_eq!(network.take(), expected);
    let server = Server::new(&url, Device::this_one("d")).unwrap();
    assert!(server.sign_in(EMAIL, password).is_err());
    assert_eq!(network.take(), expected);

    // What needs no network works, and writes nothing down.
    app.lock();
    app.unlock(password).unwrap();
    assert!(app.value(MAIL, "password").is_ok());
    assert_eq!(network.contacts(), []);
    assert_eq!(asked(&log), [] as [String; 0]);
}

/// Every request `call_everything` and the sign-ins make, to a server that
/// sends each one elsewhere: none is followed, and each says so. What
/// starts a file's transfer is answered, so the file is asked for and sent
/// too.
#[test]
fn no_request_an_account_makes_follows_a_redirect() {
    let v = core_vectors();
    let password = v["account"]["password"].as_str().unwrap();
    let held = json!({ "KeykeeperNewDeviceCheck": {
        "id": "check-1", "number": "42", "status": "waiting", "token": "0123456789abcdefghijkl",
    }});
    let second = json!({
        "TwoFactorProviders": ["1"], "TwoFactorProviders2": { "1": { "Email": "a***@example.test" } },
    });
    let network = Recorder::start(Mode::Record);

    // Where every redirect points, which hears nothing.
    let (elsewhere, never) =
        stand_in::stand_in_answering(vec![], &[], |_, _| Some((200, json!({}))));
    // A session, and sign-ins waiting for approval and for a code, from
    // stand-ins that answer them.
    let (url, _) = stand_in::stand_in_answering(vec![], &[], answers);
    let mut session = signed_in(&Server::new(&url, Device::this_one("d")).unwrap(), password);
    let (url, _) = stand_in::stand_in_answering(vec![], &[], signing_in(held));
    let Ok(SignIn::NeedsApproval(mut approval)) = Server::new(&url, Device::this_one("d"))
        .unwrap()
        .sign_in(EMAIL, password)
    else {
        panic!("the stand-in holds it");
    };
    let (url, _) = stand_in::stand_in_answering(vec![], &[], signing_in(second));
    let Ok(SignIn::NeedsTwoFactor(code)) = Server::new(&url, Device::this_one("d"))
        .unwrap()
        .sign_in(EMAIL, password)
    else {
        panic!("the stand-in asks for a second step");
    };
    network.take();

    let kinds = [301, 302, 303, 307, 308];
    let next = AtomicUsize::new(0);
    let to = format!("{elsewhere}/elsewhere");
    let (url, log) = stand_in::stand_in_answering(vec![], &[], move |method, path| {
        let starts = (method == "GET" && path.ends_with("/attachment/file-1"))
            || path.ends_with("/attachment/v2")
            || path == "/api/sends/file/v2";
        if starts {
            return answers(method, path);
        }
        let kind = kinds[next.fetch_add(1, Ordering::SeqCst) % kinds.len()];
        Some((kind, json!({ "location": to })))
    });
    let host = url.trim_start_matches("http://").to_owned();
    let server = Server::new(&url, Device::this_one("d")).unwrap();
    let redirected = |what: &str, result: Result<(), Error>| {
        assert_eq!(result, Err(Error::Redirected(host.clone())), "{what}");
    };

    // The first thing asked of an address: there's no PassBundle server
    // there. Plain HTTP elsewhere isn't said.
    let not_a_server = Err(Error::NotAServer(host.clone()));
    assert_eq!(server.check(), not_a_server);
    assert_eq!(server.recovery_config().map(|_| ()), not_a_server);
    for request in recovery_requests() {
        redirected(
            "recovery",
            server.recovery(&mut session, request).map(|_| ()),
        );
    }
    assert_eq!(server.prelogin(EMAIL).map(|_| ()), not_a_server);
    assert_eq!(server.sign_in(EMAIL, password).map(|_| ()), not_a_server);

    let prelogin: Prelogin =
        serde_json::from_value(v["account"]["pbkdf2"]["prelogin"].clone()).unwrap();
    redirected(
        "recovery code grant",
        server
            .recovery_code_grant(&[("username", EMAIL)], &[])
            .map(|_| ()),
    );
    redirected(
        "recovery status",
        server.recovery_status("request-1", "token").map(|_| ()),
    );
    let key = SymmetricKey::generate();
    redirected(
        "recovery finish",
        server
            .recovery_finish("session", json!({}), &key, &key)
            .map(|_| ()),
    );
    redirected(
        "lost second step",
        server
            .sign_in_past_lost_second_step(
                &prelogin,
                EMAIL,
                password,
                &[("keykeeperLostSecondStep", "start")],
            )
            .map(|_| ()),
    );
    let account = NewAccount::make("new@example.test", None, password).unwrap();
    let some = || "thing-1".to_owned();
    let token = session.access_token.clone();
    redirected(
        "sign in",
        server.sign_in_with(&prelogin, EMAIL, password).map(|_| ()),
    );
    redirected("register", server.register(&account));
    redirected(
        "finish",
        server
            .raw_post("/identity/accounts/register/finish", json!({}))
            .map(|_| ()),
    );
    redirected("sso", server.sso_identifier_for(EMAIL).map(|_| ()));
    redirected("prevalidate", server.sso_prevalidate("acme"));
    redirected("known device", server.known_device(EMAIL).map(|_| ()));
    redirected(
        "ask",
        server.ask_to_sign_in(EMAIL, "key", "code").map(|_| ()),
    );
    redirected(
        "answer",
        server.sign_in_answer("request-1", "code").map(|_| ()),
    );
    redirected("approval", server.new_device_status(&mut approval));
    redirected("approval email", server.new_device_email(&mut approval));
    redirected("email code", server.send_email_code(&code));
    redirected("refresh", server.refresh(&mut session));

    redirected("sync", server.sync(&mut session).map(|_| ()));
    redirected("settings", server.settings(&mut session).map(|_| ()));
    redirected(
        "save settings",
        server.save_settings(&mut session, "2.a|b|c").map(|_| ()),
    );
    redirected(
        "health seen",
        server.own_health_seen_by(&mut session).map(|_| ()),
    );
    redirected(
        "two-step login needed",
        server.two_step_needed(&mut session).map(|_| ()),
    );
    let counts = OwnCounts {
        logins: 1,
        weak: 0,
        reused: 0,
    };
    redirected(
        "health",
        server.report_own_health(&mut session, &counts).map(|_| ()),
    );
    redirected("nudge", server.two_step_nudge(&mut session).map(|_| ()));
    redirected(
        "dismiss",
        server.dismiss_two_step_nudge(&mut session).map(|_| ()),
    );
    redirected(
        "passkey ask again",
        server
            .set_passkey_ask_again(&mut session, "everySite", None, "hash")
            .map(|_| ()),
    );
    redirected(
        "delete account",
        server.delete_account(&mut session, "hash"),
    );
    redirected(
        "org keys",
        server.organization_keys(&mut session, ORG).map(|_| ()),
    );
    let wrapped = v["keys"]["encryptedOrganizationKey"].clone();
    redirected(
        "enroll",
        server
            .enroll_in_recovery(&mut session, ORG, "user-1", wrapped.as_str().unwrap())
            .map(|_| ()),
    );
    redirected(
        "save",
        server
            .save_item(&mut session, None, json!({}), &[])
            .map(|_| ()),
    );
    redirected(
        "save org",
        server
            .save_item(&mut session, None, json!({ "organizationId": ORG }), &[])
            .map(|_| ()),
    );
    redirected(
        "edit",
        server
            .save_item(&mut session, Some(MAIL), json!({}), &[])
            .map(|_| ()),
    );
    redirected(
        "import",
        server.import_items(&mut session, &[], &[], &[]).map(|_| ()),
    );
    redirected(
        "import org",
        server
            .import_organization_items(&mut session, ORG, &[], "folder-1", "2.a|b|c")
            .map(|_| ()),
    );
    redirected(
        "collections",
        server
            .set_item_collections(&mut session, MAIL, &[some()])
            .map(|_| ()),
    );
    redirected(
        "favorite",
        server
            .set_favorite(&mut session, MAIL, None, true)
            .map(|_| ()),
    );
    redirected(
        "archive",
        server.set_archived(&mut session, MAIL, true).map(|_| ()),
    );
    redirected(
        "unarchive",
        server.set_archived(&mut session, MAIL, false).map(|_| ()),
    );
    redirected(
        "history",
        server.item_history(&mut session, MAIL).map(|_| ()),
    );
    redirected(
        "version",
        server.delete_history(&mut session, MAIL, Some("version-1")),
    );
    redirected(
        "all history",
        server.delete_history(&mut session, MAIL, None),
    );
    redirected("trash", server.trash_item(&mut session, MAIL).map(|_| ()));
    redirected(
        "trash some",
        server.trash_items(&mut session, &[some()]).map(|_| ()),
    );
    redirected(
        "restore",
        server.restore_items(&mut session, &[some()]).map(|_| ()),
    );
    redirected(
        "delete",
        server.delete_items(&mut session, &[some()]).map(|_| ()),
    );
    redirected(
        "archive some",
        server
            .archive_items(&mut session, &[some()], true)
            .map(|_| ()),
    );
    redirected(
        "unarchive some",
        server
            .archive_items(&mut session, &[some()], false)
            .map(|_| ()),
    );
    redirected(
        "move",
        server.move_items(&mut session, &[some()], None).map(|_| ()),
    );
    redirected(
        "shared folder",
        server
            .create_collection(&mut session, ORG, "2.a|b|c")
            .map(|_| ()),
    );
    redirected(
        "folder",
        server.create_folder(&mut session, "2.a|b|c").map(|_| ()),
    );
    redirected(
        "rename",
        server.rename_folder(&mut session, "folder-1", "2.a|b|c"),
    );
    redirected(
        "delete folder",
        server.delete_folder(&mut session, "folder-1"),
    );
    // A redirect is no icon and no change-password page, as before.
    assert_eq!(server.icon("site.example.test"), Ok(None));
    assert_eq!(
        server.change_password_uri("https://site.example.test", "site.example.test"),
        Ok(None)
    );

    // A file: where it is is answered, and the file itself is redirected.
    redirected(
        "attachment",
        server.attachment(&mut session, MAIL, "file-1").map(|_| ()),
    );
    let (_, upload) = server
        .start_attachment(&mut session, MAIL, "2.a|b|c", "2.a|b|c", 4)
        .unwrap();
    redirected("upload", upload.send(b"file", &mut |_| true));
    redirected(
        "delete attachment",
        server.delete_attachment(&mut session, MAIL, "file-1"),
    );
    redirected(
        "send",
        server.create_send(&mut session, json!({})).map(|_| ()),
    );
    let file = json!({ "file": { "fileName": "2.a|b|c" } });
    let (_, upload) = server.start_file_send(&mut session, file, 4).unwrap();
    redirected("file send", upload.send(b"file", &mut |_| true));
    redirected(
        "edit send",
        server
            .update_send(&mut session, "send-1", json!({}))
            .map(|_| ()),
    );
    redirected(
        "send password",
        server
            .remove_send_password(&mut session, "send-1")
            .map(|_| ()),
    );
    redirected("delete send", server.delete_send(&mut session, "send-1"));

    redirected("push", server.push_settings(&token).map(|_| ()));
    redirected(
        "register push",
        server
            .register_push(&token, "https://push.example.test", "key", "auth")
            .map(|_| ()),
    );
    redirected("unregister push", server.unregister_push(&token));
    redirected(
        "requests",
        server.pending_sign_in_requests(&token).map(|_| ()),
    );
    redirected("events", server.collect_events(&token, &[viewed()]));
    redirected(
        "request",
        server
            .sign_in_request(&mut session, "request-1")
            .map(|_| ()),
    );
    redirected(
        "answer request",
        server
            .answer_sign_in_request(&mut session, "request-1", None)
            .map(|_| ()),
    );
    redirected(
        "new devices",
        server.waiting_new_devices(&token).map(|_| ()),
    );
    redirected(
        "approve",
        server
            .answer_new_device(&mut session, "check-1", Some("42"))
            .map(|_| ()),
    );
    redirected(
        "deny",
        server
            .answer_new_device(&mut session, "check-1", None)
            .map(|_| ()),
    );

    // Each was asked once of the server, and nothing went elsewhere.
    assert_eq!(asked(&never), [] as [String; 0]);
    let requests = asked(&log);
    assert_eq!(
        network.take(),
        vec![here(&url, Purpose::AccountServer); requests.len()]
    );
    // Every path in server.rs was asked: a new one fails here until it is.
    let paths = paths();
    let covered: BTreeSet<_> = requests
        .iter()
        .filter_map(|asked| path_of(asked, &paths))
        .collect();
    let missed: Vec<String> = paths
        .difference(&covered)
        .map(|path| path.join("/"))
        .collect();
    assert_eq!(
        missed,
        [] as [String; 0],
        "in server.rs, but not asked here"
    );
}

/// A file's download and upload give each step a limit, so a server or
/// network that stops answering can't hold one forever: looking up the
/// name, connecting, sending the request, and waiting for the answer to
/// start. The file itself, still coming or going, has half an hour, and
/// nothing over the whole transfer cuts it off sooner.
#[test]
fn a_files_transfer_has_a_limit_on_every_step() {
    let v = core_vectors();
    let password = v["account"]["password"].as_str().unwrap();
    let network = Recorder::start(Mode::Record);
    // A file large enough to come in pieces, each read under its limit.
    let (url, _) = stand_in::stand_in_answering(vec![], &[], |method, path| match path {
        "/files/file-1" => Some((200, json!("file".repeat(1 << 20)))),
        _ => answers(method, path),
    });
    // By name, so there's a lookup.
    let url = url.replace("127.0.0.1", "localhost");
    let server = Server::new(&url, Device::this_one("d")).unwrap();
    let mut session = signed_in(&server, password);
    let download = server
        .attachment_download(&mut session, MAIL, "file-1")
        .unwrap();
    let (_, upload) = server
        .start_attachment(&mut session, MAIL, "2.a|b|c", "2.a|b|c", 4)
        .unwrap();
    network.take_limits();

    let at_most = |limits: &[Limit], wait: Wait, most: Duration| {
        let of: Vec<&Limit> = limits.iter().filter(|l| l.wait == wait).collect();
        assert!(!of.is_empty(), "{wait:?}: {limits:?}");
        for limit in of {
            let left = limit.left.unwrap();
            assert!(
                left <= most && left > most - Duration::from_secs(5),
                "{limits:?}"
            );
        }
    };
    let half_an_hour = Duration::from_secs(30 * 60);
    let steps = Duration::from_secs(30);

    download.fetch().unwrap();
    let limits = network.take_limits();
    assert!(
        limits
            .iter()
            .all(|l| l.left.is_some() && l.wait != Wait::Whole),
        "{limits:?}"
    );
    for wait in [Wait::Lookup, Wait::Connect, Wait::Request, Wait::Answer] {
        at_most(&limits, wait, steps);
    }
    at_most(&limits, Wait::AnswerBody, half_an_hour);

    upload.send(b"file", &mut |_| true).unwrap();
    let limits = network.take_limits();
    assert!(
        limits
            .iter()
            .all(|l| l.left.is_some() && l.wait != Wait::Whole),
        "{limits:?}"
    );
    for wait in [Wait::Lookup, Wait::Connect, Wait::Request] {
        at_most(&limits, wait, steps);
    }
    at_most(&limits, Wait::RequestBody, half_an_hour);
    // The server writes the file before it answers.
    at_most(&limits, Wait::Answer, Duration::from_secs(5 * 60));
}

/// A large vault has a minute to come once it starts, whatever the steps
/// before it took, and each of those still has its limit: a server that
/// never answers holds a sync no longer than it did.
#[test]
fn a_sync_has_a_limit_on_every_step() {
    let v = core_vectors();
    let password = v["account"]["password"].as_str().unwrap();
    let network = Recorder::start(Mode::Record);
    // A vault large enough to come in pieces, each read under its limit.
    let mut vault = v["sync"].clone();
    vault["more"] = "more".repeat(1 << 20).into();
    let (url, _) = stand_in::stand_in_answering(vec![], &[], move |method, path| {
        match path.starts_with("/api/sync") {
            true => Some((200, vault.clone())),
            false => answers(method, path),
        }
    });
    // By name, so there's a lookup.
    let url = url.replace("127.0.0.1", "localhost");
    let server = Server::new(&url, Device::this_one("d")).unwrap();
    let mut session = signed_in(&server, password);
    // A new one, with no connection open yet.
    let server = Server::new(&url, Device::this_one("d")).unwrap();
    network.take_limits();

    server.sync(&mut session).unwrap();
    let limits = network.take_limits();
    for (wait, most) in [
        (Wait::Lookup, 30),
        (Wait::Connect, 10),
        (Wait::Request, 30),
        (Wait::Answer, 30),
        (Wait::AnswerBody, 60),
    ] {
        let most = Duration::from_secs(most);
        let of = limits.iter().filter(|l| l.wait == wait);
        let longest = of.map(|l| l.left.unwrap()).max();
        assert!(
            longest.is_some_and(|left| left <= most && left > most - Duration::from_secs(5)),
            "{wait:?}: {limits:?}"
        );
    }
    assert!(
        limits
            .iter()
            .all(|l| l.left.is_some() && l.wait != Wait::Whole),
        "{limits:?}"
    );
}
