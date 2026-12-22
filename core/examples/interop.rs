//! The core and the web vault reading each other's items, for the meta repo's
//! end-to-end suite (e2e/tests/core-interop.spec.ts): signs in to a server
//! that uses a throwaway certificate, prints every item it opens as JSON, and
//! then, given a draft, saves it (to the first collection of its organization,
//! if it has one).
//!
//! Passkeys too, through the app's own calls (`App`), as the phones use them
//! (e2e/tests/extension-passkeys.spec.ts): instead of a draft, a file with
//! `{"action": "makePasskey", rpId, rpName, userName, userHandle}` makes one
//! in a new login, and `{"action": "signWithPasskey", rpId, clientDataHash}`
//! signs in with the site's passkey (IDs and hashes in base64url).
//!
//! Approving a sign-in from another device too, through the app's own calls
//! (e2e/tests/device-approval.spec.ts): `{"action": "signInRequests"}` lists
//! the requests waiting for the account, and `{"action": "approveSignIn",
//! fingerprint}` or `{"action": "denySignIn", fingerprint}` answers the one
//! with that phrase, after confirming with the master password as the app
//! asks (`{"confirm": false}` skips confirming, to see it refused).
//!
//! And asking for one, as the app's sign-in screen does (the same spec):
//! `{"action": "askWithDevice"}` signs in once on a device of its own with
//! the master password, so the account knows it, signs out, and asks to sign
//! in with a device: it prints `{"asking": {fingerprint}}` on a line of its
//! own at once, waits up to two minutes for the answer, and then prints what
//! came of it (`askedWithDevice`: signed in, with the vault's user id, or how
//! the request ended).
//!
//! Attachments too, through the app's own calls (the same spec): `{"action":
//! "attach", item, path, name?}` attaches the file at `path` to the item
//! with that name, `{"action": "readAttachment", item, name}` downloads and
//! opens the item's attachment with that name (its contents in base64), and
//! `{"action": "deleteAttachment", item, name}` deletes it.
//!
//! Sends too, through the app's own calls (e2e/tests/core-send.spec.ts):
//! `{"action": "makeSend", name, text, hidden?, password?}` makes a text
//! Send and prints its link, `{"action": "makeFileSend", name, path,
//! fileName?, password?}` makes a file Send of the file at `path` and prints
//! its link, and `{"action": "sends"}` lists the account's Sends as the app
//! opens them (their text and file names too).
//!
//! What the person does with an item, for its organization's event log,
//! through the app's own calls (e2e/tests/core-activity.spec.ts):
//! `{"action": "activity", item, steps}` takes each step on the item with
//! that name ("viewed", "shown:password", or "copied:password", copied as
//! the app copies it, without the clipboard), then sends what waits, and
//! prints the item's id, what each step noted, and how many went.
//!
//!   cargo run --release --features test-trust --example interop -- \
//!     <server> <certificate.pem> <email> <password> [<draft.json>]
//!
//! The hybrid wrap too (the meta repo's Tier 1, `hybrid-core`): `interop
//! open-hybrid <hybrid-fresh.json>` opens each wrap Go's crypto/hpke made
//! (docs/vectors/check-hybrid) with the recipient's key from its seed, as the
//! purpose and context there, and checks the key inside. No server.
//!
//! Test data only: it prints the secrets it reads.

use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use passbundle_core::app::{App, NewPasskey, Step};
use passbundle_core::hybrid::{HybridKey, Purpose};
use passbundle_core::secrets::MemorySecretStore;
use passbundle_core::server::{Device, Server, SignIn};
use passbundle_core::store::Store;
use passbundle_core::vault::{Field, ItemDraft, Vault};
use serde_json::{json, Value};
use zeroize::Zeroizing;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() == 2 && args[0] == "open-hybrid" {
        open_hybrid(&args[1]);
        return;
    }
    let [server, cert, email, password, rest @ ..] = args.as_slice() else {
        eprintln!("interop <server> <certificate.pem> <email> <password> [<draft.json>]");
        std::process::exit(2);
    };
    let pem = std::fs::read(cert).expect("the certificate");
    let server_url = server.as_str();
    let server = Server::new_trusting(server, Device::this_one(&Device::new_identifier()), &pem)
        .expect("the server");
    let SignIn::Done(mut session) = server.sign_in(email, password).expect("signing in") else {
        panic!("two-step login isn't part of this test");
    };
    let (sync, _) = server.sync(&mut session).expect("sync");
    let vault = Vault::open(&sync, session.user_key().clone()).expect("the vault");
    let items: Vec<Value> = vault
        .items
        .iter()
        .map(|i| {
            json!({
                "name": i.name,
                "username": i.username,
                "password": i.password.as_deref(),
                "notes": i.notes.as_deref(),
                "uris": i.uris,
                "organizationId": i.organization_id,
                "fields": i.fields.iter().map(|f| json!({ "name": f.name, "value": f.value.as_str(), "hidden": f.hidden })).collect::<Vec<_>>(),
                "attachments": i.attachments.iter().map(|a| json!({ "id": a.id, "name": a.name, "size": a.size })).collect::<Vec<_>>(),
                "passkey": i.passkey.as_ref().map(|p| json!({
                    "rpId": p.rp_id,
                    "userName": p.user_name,
                    "credentialId": passbundle_core::passkey::credential_id(&p.credential_id).ok().map(|id| URL_SAFE_NO_PAD.encode(id)),
                    "counter": p.counter,
                    "discoverable": p.discoverable,
                    "usable": p.usable,
                })),
            })
        })
        .collect();

    let mut saved = false;
    if let Some(path) = rest.first() {
        let d: Value = serde_json::from_str(&std::fs::read_to_string(path).expect("the draft"))
            .expect("draft JSON");
        if let Some(action) = d["action"].as_str() {
            if matches!(action, "makeSend" | "makeFileSend" | "sends") {
                let answer = sends(action, &d, server_url, &pem, email, password);
                println!("{}", json!({ "items": items, "send": answer }));
                return;
            }
            if action == "askWithDevice" {
                let answer = ask_with_device(server_url, &pem, email, password);
                println!("{}", json!({ "items": items, "askedWithDevice": answer }));
                return;
            }
            if matches!(action, "signInRequests" | "approveSignIn" | "denySignIn") {
                let answer = sign_in_request(action, &d, server_url, &pem, email, password);
                println!("{}", json!({ "items": items, "signIn": answer }));
                return;
            }
            if action == "activity" {
                let answer = activity(&d, server_url, &pem, email, password);
                println!("{}", json!({ "items": items, "activity": answer }));
                return;
            }
            if matches!(action, "attach" | "readAttachment" | "deleteAttachment") {
                let answer = attachment(action, &d, server_url, &pem, email, password);
                println!("{}", json!({ "items": items, "attachment": answer }));
                return;
            }
            let answer = passkey(action, &d, server_url, &pem, email, password);
            println!("{}", json!({ "items": items, "passkey": answer }));
            return;
        }
        let text = |k: &str| d[k].as_str().map(str::to_owned);
        let draft = ItemDraft {
            name: text("name").unwrap_or_default(),
            username: text("username"),
            password: text("password").map(Zeroizing::new),
            notes: text("notes").map(Zeroizing::new),
            uris: d["uris"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|u| u.as_str().map(str::to_owned))
                .collect(),
            fields: d["fields"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|f| Field {
                    name: f["name"].as_str().unwrap_or_default().to_owned(),
                    value: Zeroizing::new(f["value"].as_str().unwrap_or_default().to_owned()),
                    hidden: f["hidden"].as_bool().unwrap_or(false),
                    boolean: false,
                })
                .collect(),
            organization_id: text("organizationId"),
            ..ItemDraft::default()
        };
        let collections: Vec<String> = draft
            .organization_id
            .iter()
            .flat_map(|org| {
                vault
                    .collection_orgs
                    .iter()
                    .filter(move |(_, o)| *o == org)
                    .map(|(c, _)| c.clone())
            })
            .take(1)
            .collect();
        let body = vault.encrypt_item(&draft, None).expect("encrypting");
        server
            .save_item(&mut session, None, body, &collections)
            .expect("saving");
        saved = true;
    }
    println!("{}", json!({ "items": items, "saved": saved }));
}

/// A passkey action, through the app's own calls, signed in afresh: making
/// one in a new login, or signing in with the site's.
fn passkey(
    action: &str,
    d: &Value,
    server: &str,
    pem: &[u8],
    email: &str,
    password: &str,
) -> Value {
    let bytes = |key: &str| {
        URL_SAFE_NO_PAD
            .decode(d[key].as_str().unwrap_or_default().trim_end_matches('='))
            .unwrap_or_else(|_| panic!("{key} isn't base64url"))
    };
    let text = |key: &str| d[key].as_str().map(str::to_owned);
    let rp_id = text("rpId").expect("rpId");
    passbundle_core::server::trust_only_for_tests(pem);
    let dir = std::env::temp_dir().join(format!("pb-interop-{}", uuid::Uuid::new_v4().simple()));
    let mut app = App::open(Store::new(&dir), Box::new(MemorySecretStore::default()));
    app.sign_in(server, email, password).expect("signing in");
    let answer = match action {
        "makePasskey" => {
            let (rp_name, user_name) = (text("rpName"), text("userName"));
            let made = app
                .passkey_create(&NewPasskey {
                    rp_id: &rp_id,
                    rp_name: rp_name.as_deref(),
                    user_handle: &bytes("userHandle"),
                    user_name: user_name.as_deref(),
                    user_display_name: None,
                    user_verified: true,
                    discoverable: true,
                    login: None,
                    exclude: &[],
                    app: None,
                })
                .expect("making a passkey");
            json!({
                "itemId": made.item_id,
                "credentialId": URL_SAFE_NO_PAD.encode(&made.credential_id),
                "publicKey": URL_SAFE_NO_PAD.encode(&made.public_key),
            })
        }
        "signWithPasskey" => {
            let hash: [u8; 32] = bytes("clientDataHash").try_into().expect("a 32-byte hash");
            let id = app
                .passkeys_for(&rp_id)
                .first()
                .map(|item| item.id.clone())
                .expect("a passkey for the site");
            let signed = app
                .passkey_assert(&id, &rp_id, &hash, true)
                .expect("signing in with the passkey");
            json!({
                "authenticatorData": URL_SAFE_NO_PAD.encode(&signed.authenticator_data),
                "signature": URL_SAFE_NO_PAD.encode(&signed.signature),
                "credentialId": URL_SAFE_NO_PAD.encode(&signed.credential_id),
                "userHandle": URL_SAFE_NO_PAD.encode(&signed.user_handle),
            })
        }
        other => panic!("no such action: {other}"),
    };
    let _ = std::fs::remove_dir_all(dir);
    answer
}

/// A sign-in request action, through the app's own calls, signed in afresh
/// on a new device: the requests waiting, and the one with the given phrase
/// approved or denied (`answered`), or why it wasn't (`refused`).
fn sign_in_request(
    action: &str,
    d: &Value,
    server: &str,
    pem: &[u8],
    email: &str,
    password: &str,
) -> Value {
    passbundle_core::server::trust_only_for_tests(pem);
    let dir = std::env::temp_dir().join(format!("pb-interop-{}", uuid::Uuid::new_v4().simple()));
    let mut app = App::open(Store::new(&dir), Box::new(MemorySecretStore::default()));
    app.sign_in(server, email, password).expect("signing in");
    let listed = app.sign_in_requests().expect("listing sign-in requests");
    let requests: Vec<Value> = listed
        .iter()
        .map(|r| {
            json!({
                "id": r.id,
                "device": r.device,
                "ip": r.ip,
                "fingerprint": r.fingerprint,
                "ageSeconds": r.age,
                "secondsLeft": r.left,
            })
        })
        .collect();
    let mut answer = json!({ "requests": requests });
    if action != "signInRequests" {
        let fingerprint = d["fingerprint"].as_str().expect("fingerprint");
        let id = listed
            .iter()
            .find(|r| r.fingerprint == fingerprint)
            .map(|r| r.id.clone())
            .unwrap_or_default();
        let approve = action == "approveSignIn";
        if approve && d["confirm"].as_bool() != Some(false) {
            app.confirm_with_master_password(password)
                .expect("confirming with the master password");
        }
        match app.answer_sign_in_request(&id, fingerprint, approve) {
            Ok(()) => answer["answered"] = json!(id),
            Err(e) => answer["refused"] = json!(e.to_string()),
        }
    }
    let _ = std::fs::remove_dir_all(dir);
    answer
}

/// Asking to sign in with a device, through the app's own calls (DESIGN.md
/// in the meta repo, "Our apps asking", "Quantum-safe requests"), on a device
/// of its own that signed in once before: prints the phrase at once, then
/// waits for another device's answer (the test approves it in the web vault)
/// and says what came of it.
fn ask_with_device(server: &str, pem: &[u8], email: &str, password: &str) -> Value {
    use std::io::Write;
    use std::time::{Duration, Instant};
    passbundle_core::server::trust_only_for_tests(pem);
    let dir = std::env::temp_dir().join(format!("pb-interop-{}", uuid::Uuid::new_v4().simple()));
    let mut app = App::open(Store::new(&dir), Box::new(MemorySecretStore::default()));
    app.sign_in(server, email, password)
        .expect("signing in once");
    app.sign_out();
    let Step::DeviceSignIn(request) = app
        .sign_in_with_device(server, email)
        .expect("asking to sign in with a device")
    else {
        panic!("not a request to sign in with a device");
    };
    println!(
        "{}",
        json!({ "asking": { "fingerprint": request.fingerprint } })
    );
    std::io::stdout().flush().expect("stdout");
    let until = Instant::now() + Duration::from_secs(120);
    let answer = loop {
        std::thread::sleep(Duration::from_secs(1));
        match app.device_sign_in_status() {
            Ok(Step::Done) => {
                let vault = app.vault().expect("the vault, open");
                break json!({ "signedIn": true, "userId": vault.user_id, "items": vault.items.len() });
            }
            Ok(Step::DeviceSignIn(r)) if r.status.name() != "waiting" => {
                break json!({ "signedIn": false, "status": r.status.name() });
            }
            Ok(Step::DeviceSignIn(_)) if Instant::now() < until => {}
            Ok(Step::DeviceSignIn(_)) => {
                break json!({ "signedIn": false, "status": "notAnswered" })
            }
            Ok(other) => break json!({ "signedIn": false, "step": format!("{other:?}") }),
            Err(e) => break json!({ "signedIn": false, "refused": e.to_string() }),
        }
    };
    let _ = std::fs::remove_dir_all(dir);
    answer
}

/// An attachment action, through the app's own calls, signed in afresh: a
/// file attached to the item with the given name, or that item's attachment
/// with the given name opened or deleted. What the app refuses comes back
/// as `refused`, in its words.
fn attachment(
    action: &str,
    d: &Value,
    server: &str,
    pem: &[u8],
    email: &str,
    password: &str,
) -> Value {
    passbundle_core::server::trust_only_for_tests(pem);
    let dir = std::env::temp_dir().join(format!("pb-interop-{}", uuid::Uuid::new_v4().simple()));
    let mut app = App::open(Store::new(&dir), Box::new(MemorySecretStore::default()));
    app.sign_in(server, email, password).expect("signing in");
    let text = |key: &str| d[key].as_str().unwrap_or_default().to_owned();
    let vault = app.vault().expect("the vault");
    let item = vault
        .items
        .iter()
        .find(|i| i.name == text("item"))
        .expect("an item with that name");
    let id = item.id.clone();
    let named = item
        .attachments
        .iter()
        .find(|a| a.name == text("name"))
        .map(|a| a.id.clone());
    let done = match action {
        "attach" => app
            .attach(&id, std::path::Path::new(&text("path")), &text("name"))
            .map(|attached| json!({ "id": attached.id, "synced": attached.synced })),
        "readAttachment" => app
            .attachment(&id, &named.expect("an attachment with that name"))
            .map(
                |(name, contents)| json!({ "name": name, "contents": STANDARD.encode(&*contents) }),
            ),
        "deleteAttachment" => app
            .delete_attachment(&id, &named.expect("an attachment with that name"))
            .map(|synced| json!({ "synced": synced })),
        other => panic!("no such action: {other}"),
    };
    let _ = std::fs::remove_dir_all(dir);
    done.unwrap_or_else(|e| json!({ "refused": e.to_string() }))
}

/// What the person does with an item, through the app's own calls, signed in
/// afresh: each step taken on the item with the given name, as the screens
/// and the copying take them, then what waits sent to the server, as the
/// app sends it after a sync. The item's id, whether each step was noted
/// (`noted`), how many waited (`waiting`), and how many went (`sent`), or
/// why not (`refused`).
fn activity(d: &Value, server: &str, pem: &[u8], email: &str, password: &str) -> Value {
    use passbundle_core::activity::Action;

    passbundle_core::server::trust_only_for_tests(pem);
    let dir = std::env::temp_dir().join(format!("pb-interop-{}", uuid::Uuid::new_v4().simple()));
    let mut app = App::open(Store::new(&dir), Box::new(MemorySecretStore::default()));
    app.sign_in(server, email, password).expect("signing in");
    let name = d["item"].as_str().unwrap_or_default();
    let id = app
        .vault()
        .expect("the vault")
        .items
        .iter()
        .find(|i| i.name == name)
        .map(|i| i.id.clone())
        .expect("an item with that name");
    let mut noted = Vec::new();
    for step in d["steps"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
    {
        let before = app.activity_waiting();
        match step.strip_prefix("copied:") {
            Some(what) => {
                app.value_to_copy(&id, what).expect("copying");
            }
            None => {
                app.note(
                    &id,
                    Action::from_words(step).expect("a step the bridge takes"),
                );
            }
        }
        noted.push(json!(app.activity_waiting() > before));
    }
    let waiting = app.activity_waiting();
    let answer = match app.send_activity() {
        Ok(sent) => json!({ "id": id, "noted": noted, "waiting": waiting, "sent": sent }),
        Err(e) => json!({ "id": id, "noted": noted, "refused": e.to_string() }),
    };
    let _ = std::fs::remove_dir_all(dir);
    answer
}

/// A Send action, through the app's own calls, signed in afresh: a text
/// Send made (its link), or the account's Sends listed. What the app
/// refuses comes back as `refused`, in its words.
fn sends(action: &str, d: &Value, server: &str, pem: &[u8], email: &str, password: &str) -> Value {
    use passbundle_core::send::{self, SendDraft, SendKind};

    passbundle_core::server::trust_only_for_tests(pem);
    let dir = std::env::temp_dir().join(format!("pb-interop-{}", uuid::Uuid::new_v4().simple()));
    let mut app = App::open(Store::new(&dir), Box::new(MemorySecretStore::default()));
    app.sign_in(server, email, password).expect("signing in");
    let answer = match action {
        "makeSend" => {
            let draft = SendDraft {
                kind: Some(SendKind::Text),
                name: d["name"].as_str().unwrap_or_default().to_owned(),
                text: d["text"].as_str().map(|t| Zeroizing::new(t.to_owned())),
                hidden: d["hidden"] == true,
                deletion_date: send::date_after(86_400),
                ..Default::default()
            };
            let password = d["password"].as_str().map(|p| Zeroizing::new(p.to_owned()));
            app.save_send(None, &draft, password).and_then(|saved| {
                Ok(json!({ "id": saved.id, "link": app.send_link(&saved.id)?.as_str() }))
            })
        }
        "makeFileSend" => {
            let draft = SendDraft {
                kind: Some(SendKind::File),
                name: d["name"].as_str().unwrap_or_default().to_owned(),
                deletion_date: send::date_after(86_400),
                ..Default::default()
            };
            let password = d["password"].as_str().map(|p| Zeroizing::new(p.to_owned()));
            let path = std::path::Path::new(d["path"].as_str().unwrap_or_default());
            let file_name = d["fileName"].as_str().unwrap_or_default();
            app.send_file(&draft, path, file_name, password)
                .and_then(|saved| {
                    Ok(json!({ "id": saved.id, "link": app.send_link(&saved.id)?.as_str() }))
                })
        }
        _ => Ok(json!(app
            .sends()
            .iter()
            .map(|s| json!({
                "name": s.name,
                "kind": s.kind.word(),
                "text": s.text.as_deref(),
                "fileName": s.file_name,
                "hidden": s.hidden,
                "hasPassword": s.has_password,
                "opens": s.opens,
            }))
            .collect::<Vec<_>>())),
    };
    let _ = std::fs::remove_dir_all(dir);
    answer.unwrap_or_else(|e| json!({ "refused": e.to_string() }))
}

/// Opens each of Go's new wraps with the recipient's key from its seed.
fn open_hybrid(path: &str) {
    let text = std::fs::read_to_string(path).expect("Go's wraps");
    let fresh: Value = serde_json::from_str(&text).expect("JSON");
    let wraps = fresh["wraps"].as_array().expect("a list of wraps");
    assert!(!wraps.is_empty(), "no wraps");
    for w in wraps {
        let name = w["name"].as_str().expect("a name");
        let seed: [u8; 32] = unhex(&w["seed"]).try_into().expect("a 32-byte seed");
        let key = HybridKey::from_seed(&seed).expect("the key");
        assert_eq!(
            key.public_key_base64(),
            w["publicKey"].as_str().expect("a public key"),
            "{name}"
        );
        let purpose = w["purpose"]
            .as_u64()
            .and_then(Purpose::from_number)
            .expect("a purpose");
        let context: Vec<&str> = w["context"]
            .as_array()
            .expect("a context")
            .iter()
            .map(|f| f.as_str().expect("text"))
            .collect();
        let opened = key
            .open(w["wrap"].as_str().expect("a wrap"), purpose, &context)
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(opened[..], unhex(&w["key"])[..], "{name}");
        println!("Opened: {name}");
    }
    println!("The core opened all {} wraps Go made.", wraps.len());
}

fn unhex(v: &Value) -> Vec<u8> {
    let s = v.as_str().expect("hex");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}
