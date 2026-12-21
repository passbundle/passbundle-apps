//! Items another app on the phone hands over, in the FIDO Alliance's
//! Credential Exchange Format (meta repo DESIGN.md, "Straight from another
//! app on the phone"; core/src/import/exchange.rs): the vectors
//! (credential-exchange-v1.json, a copy of the meta repo's), a document with
//! an item of every type as the standard spells it and as Apple's encoder
//! does, every refusal and count, the limits, duplicates and "Check these",
//! our own field names; then saved, encrypted, against a stand-in for the
//! server, and signed in with a passkey that came in.

use std::time::{Duration, Instant};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use p256::pkcs8::DecodePublicKey;
use passbundle_core::app::{App, Destination};
use passbundle_core::error::Error;
use passbundle_core::import::{self, exchange, Format, Item, Parsed, Read};
use passbundle_core::vault::ItemKind;
use serde_json::{json, Value};

#[path = "support/stand_in.rs"]
mod stand_in;
use stand_in::{open, sent, stand_in, user_key, Sample, StandIn, IT, ORG};

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors/credential-exchange-v1.json")).unwrap()
}

fn app() -> (Sample, App) {
    let (url, _) = stand_in(vec![]);
    let sample = Sample::new(&url, &[], |_| {});
    let app = sample.unlocked();
    (sample, app)
}

fn try_read(app: &App, document: &[u8]) -> Result<Parsed, Error> {
    match import::read(Format::Exchange, document, None, app.vault().unwrap())? {
        Read::Parsed(parsed) => Ok(parsed),
        _ => panic!("an exchange never asks for a password"),
    }
}

fn read(app: &App, document: &Value) -> Parsed {
    try_read(app, document.to_string().as_bytes()).unwrap()
}

fn refusal(app: &App, document: &[u8]) -> String {
    match try_read(app, document) {
        Err(Error::Refused(why)) => why.to_owned(),
        Err(other) => panic!("{other}"),
        Ok(_) => panic!("read"),
    }
}

/// A document from an app called Passwords, with these items.
fn document(items: Vec<Value>) -> Value {
    json!({
        "version": { "major": 1, "minor": 0 },
        "exporterRpId": "exporter.example.test",
        "exporterDisplayName": "Passwords",
        "timestamp": 1_705_228_800,
        "accounts": [{ "id": "AA", "username": "ana", "email": "", "collections": [], "items": items }],
    })
}

fn item(title: &str, urls: &[&str], credentials: Vec<Value>) -> Value {
    json!({
        "id": "AQ", "title": title, "credentials": credentials,
        "scope": { "urls": urls, "androidApps": [] },
    })
}

fn text(value: &str) -> Value {
    json!({ "fieldType": "string", "value": value })
}

fn basic(username: &str, password: &str) -> Value {
    json!({
        "type": "basic-auth", "username": text(username),
        "password": { "fieldType": "concealed-string", "value": password },
    })
}

fn left_out(parsed: &Parsed) -> Value {
    let mut all = serde_json::Map::new();
    for (why, count) in &parsed.left_out {
        all.insert(why.name().to_owned(), (*count).into());
    }
    all.into()
}

/// An item as the vectors write one: only what it has.
fn plain(item: &Item, folders: &[String]) -> Value {
    let mut out = json!({ "type": item.kind, "name": item.name });
    let mut add = |name: &str, value: Option<&str>| {
        if let Some(value) = value {
            out[name] = value.into();
        }
    };
    add("folder", item.folder.map(|f| folders[f].as_str()));
    add("username", item.username.as_deref());
    add("password", item.password.as_deref().map(String::as_str));
    add("totp", item.totp.as_deref().map(String::as_str));
    add("notes", item.notes.as_deref().map(String::as_str));
    if item.favorite {
        out["favorite"] = true.into();
    }
    if !item.uris.is_empty() {
        assert!(item.uris.iter().all(|(_, matching)| matching.is_none()));
        out["uris"] = item.uris.iter().map(|(u, _)| u.as_str()).collect();
    }
    if !item.passkeys.is_empty() {
        out["passkeys"] = item.passkeys.iter().map(stored).collect();
    }
    if !item.fields.is_empty() {
        out["fields"] = item
            .fields
            .iter()
            .map(|f| json!([f.name, f.value.as_deref(), f.kind]))
            .collect();
    }
    let mut part = |name: &str, values: Vec<(&str, Option<&str>)>| {
        let there: serde_json::Map<String, Value> = values
            .into_iter()
            .filter_map(|(k, v)| Some((k.to_owned(), v?.into())))
            .collect();
        out[name] = there.into();
    };
    if let Some(c) = &item.card {
        part(
            "card",
            vec![
                ("cardholderName", c.cardholder_name.as_deref()),
                ("brand", c.brand.as_deref()),
                ("number", c.number.as_deref().map(String::as_str)),
                ("expMonth", c.exp_month.as_deref()),
                ("expYear", c.exp_year.as_deref()),
                ("code", c.code.as_deref().map(String::as_str)),
            ],
        );
    }
    if let Some(i) = &item.identity {
        part(
            "identity",
            vec![
                ("title", i.title.as_deref()),
                ("firstName", i.first_name.as_deref()),
                ("middleName", i.middle_name.as_deref()),
                ("lastName", i.last_name.as_deref()),
                ("address1", i.address1.as_deref()),
                ("address2", i.address2.as_deref()),
                ("address3", i.address3.as_deref()),
                ("city", i.city.as_deref()),
                ("state", i.state.as_deref()),
                ("postalCode", i.postal_code.as_deref()),
                ("country", i.country.as_deref()),
                ("phone", i.phone.as_deref()),
                ("ssn", i.ssn.as_deref().map(String::as_str)),
                (
                    "passportNumber",
                    i.passport_number.as_deref().map(String::as_str),
                ),
                (
                    "licenseNumber",
                    i.license_number.as_deref().map(String::as_str),
                ),
            ],
        );
    }
    if let Some(k) = &item.ssh_key {
        part(
            "sshKey",
            vec![
                ("privateKey", k.private_key.as_deref().map(String::as_str)),
                ("publicKey", k.public_key.as_deref()),
                ("keyFingerprint", k.fingerprint.as_deref()),
            ],
        );
    }
    out
}

/// A passkey's values, as the vault keeps them.
fn stored(passkey: &import::Passkey) -> Value {
    let values: serde_json::Map<String, Value> = passkey
        .values
        .iter()
        .map(|(name, value)| ((*name).to_owned(), value.as_str().into()))
        .collect();
    values.into()
}

// ---------------------------------------------------------------------------
// The vectors.

#[test]
fn each_passkey_is_kept_as_the_vectors_have_it() {
    let (_sample, app) = app();
    for v in vectors()["passkeys"].as_array().unwrap() {
        let name = &v["name"];
        let parsed = read(
            &app,
            &document(vec![item("A", &[], vec![v["credential"].clone()])]),
        );
        assert_eq!(left_out(&parsed), json!({}), "{name}");
        assert_eq!(stored(&parsed.items[0].passkeys[0]), v["stored"], "{name}");
        // And what's kept signs as the one it was.
        let key = v["stored"]["keyValue"].as_str().unwrap();
        let key = passbundle_core::passkey::Key::from_stored(key).unwrap();
        let bytes = |name: &str| {
            URL_SAFE_NO_PAD
                .decode(v["assertion"][name].as_str().unwrap())
                .unwrap()
        };
        assert_eq!(
            key.sign(
                &bytes("authenticatorData"),
                &bytes("clientDataHash").try_into().unwrap()
            ),
            bytes("signature"),
            "{name}"
        );
        assert_eq!(key.public_der().unwrap(), bytes("publicKey"), "{name}");
    }
}

#[test]
fn a_passkey_it_couldnt_sign_with_is_left_out_and_its_login_isnt() {
    let (_sample, app) = app();
    for v in vectors()["refusedPasskeys"].as_array().unwrap() {
        let credentials = vec![basic("ana", "pw"), v["credential"].clone()];
        let parsed = read(&app, &document(vec![item("A", &[], credentials)]));
        assert_eq!(
            left_out(&parsed),
            json!({ "passkeyUnreadable": 1 }),
            "{}",
            v["name"]
        );
        assert_eq!(parsed.items.len(), 1);
        assert!(parsed.items[0].passkeys.is_empty());
        // By itself, nothing comes in, and it's counted once.
        let parsed = read(
            &app,
            &document(vec![item("A", &[], vec![v["credential"].clone()])]),
        );
        assert!(parsed.items.is_empty());
        assert_eq!(left_out(&parsed), json!({ "passkeyUnreadable": 1 }));
    }
}

#[test]
fn an_item_of_every_type_comes_in_as_the_vectors_have_it() {
    let (_sample, app) = app();
    for (spelling, from) in [("standard", "Another app"), ("apple", "Passwords")] {
        let v = &vectors()["documents"][spelling];
        let parsed = read(&app, &v["document"]);
        assert_eq!(parsed.from.as_deref(), Some(from));
        let items: Vec<Value> = parsed
            .items
            .iter()
            .map(|i| plain(i, &parsed.folders))
            .collect();
        let expected = v["items"].as_array().unwrap();
        for (made, expected) in items.iter().zip(expected) {
            assert_eq!(made, expected, "{spelling}");
        }
        assert_eq!(items.len(), expected.len(), "{spelling}");
        assert_eq!(left_out(&parsed), v["leftOut"], "{spelling}");
        assert_eq!(parsed.renamed, 1, "Keykeeper.Fill");
        assert!(parsed.to_check.is_empty());
        // When it was made, for its passkey.
        assert_eq!(
            parsed.items[0].passkeys[0].creation_date.as_deref(),
            Some("2024-01-13T10:40:00.000Z")
        );
    }
}

// ---------------------------------------------------------------------------
// What's refused, and what's counted.

#[test]
fn what_isnt_an_exchange_is_refused_and_says_so() {
    let (_sample, app) = app();
    let good = document(vec![]);
    assert!(read(&app, &good).items.is_empty());
    let without = |name: &str| {
        let mut doc = good.clone();
        doc.as_object_mut().unwrap().remove(name);
        doc.to_string()
    };
    let version = |major: Value| {
        let mut doc = good.clone();
        doc["version"]["major"] = major;
        doc.to_string()
    };
    for bad in [
        String::new(),
        "not json".to_owned(),
        "[]".to_owned(),
        "{}".to_owned(),
        format!("{good}{good}"),
        good.to_string()[..40].to_owned(),
        without("version"),
        without("accounts"),
        version(json!(0)),
        version(json!("1")),
        good.to_string().replace("[{", "{").replace("}]", "}"),
    ] {
        assert!(
            refusal(&app, bad.as_bytes()).starts_with("PassBundle couldn't read"),
            "{bad}"
        );
    }
    assert!(refusal(&app, b"{\"version\": \"\xff\"}").starts_with("PassBundle couldn't read"));
    assert!(refusal(&app, version(json!(2)).as_bytes()).contains("Update PassBundle"));
    // A newer minor version only adds to this one.
    let mut newer = document(vec![item("A", &[], vec![basic("ana", "pw")])]);
    newer["version"]["minor"] = 7.into();
    newer["something"] = json!({ "new": true });
    assert_eq!(read(&app, &newer).items.len(), 1);
}

#[test]
fn the_limits_hold_and_say_so() {
    let (_sample, app) = app();
    // Deep inside something nobody reads, so only the limit finds it.
    let deep = format!(
        r#"{{"version":{{"major":1,"minor":0}},"accounts":[],"x":{}{}}}"#,
        "[".repeat(10_000),
        "]".repeat(10_000),
    );
    assert!(refusal(&app, deep.as_bytes()).starts_with("PassBundle couldn't read"));
    let too_long = vec![b' '; exchange::MOST_BYTES + 1];
    assert!(refusal(&app, &too_long).contains("64 MB"));
    let many = |count: usize, one: &str| vec![one; count].join(",");
    let accounts = many(exchange::MOST_ACCOUNTS + 1, r#"{"id":"AA","items":[]}"#);
    let doc = format!(r#"{{"version":{{"major":1,"minor":0}},"accounts":[{accounts}]}}"#);
    assert!(refusal(&app, doc.as_bytes()).contains("100,000 items"));
    let items = many(exchange::MOST_ITEMS + 1, "{}");
    let doc = format!(
        r#"{{"version":{{"major":1,"minor":0}},"accounts":[{{"id":"AA","items":[{items}]}}]}}"#
    );
    assert!(refusal(&app, doc.as_bytes()).contains("100,000 items"));
    let folders = (0..=exchange::MOST_FOLDERS)
        .map(|n| format!(r#"{{"id":"AA","title":"f{n}","items":[]}}"#))
        .collect::<Vec<_>>()
        .join(",");
    let doc = format!(
        r#"{{"version":{{"major":1,"minor":0}},"accounts":[{{"id":"AA","collections":[{folders}],"items":[]}}]}}"#
    );
    assert!(refusal(&app, doc.as_bytes()).contains("100,000 items"));
}

/// As many items as it takes, all for one site and username: read in time
/// that grows with them, not with their square.
#[test]
fn twenty_thousand_items_dont_take_long() {
    let (_sample, app) = app();
    let items = (0..20_000)
        .map(|n| {
            item(
                &format!("Site {n}"),
                &["https://one.example.test"],
                vec![basic("ana", &format!("password {n}"))],
            )
        })
        .collect();
    let document = document(items).to_string();
    let started = Instant::now();
    let parsed = try_read(&app, document.as_bytes()).unwrap();
    assert_eq!(parsed.items.len(), 20_000);
    assert_eq!(parsed.to_check.len(), 19_999);
    assert!(
        started.elapsed() < Duration::from_secs(60),
        "{:?}",
        started.elapsed()
    );
}

#[test]
fn values_of_the_wrong_shape_are_counted_never_dropped_without_a_word() {
    let (_sample, app) = app();
    let mut one = item("A", &["https://a.example.test"], vec![basic("ana", "pw")]);
    one["credentials"][0]["password"]["value"] = 5.into();
    let mut two = item("B", &[], vec![json!("not an object"), basic("bea", "pw")]);
    two["scope"] = json!({ "urls": ["https://b.example.test", 7], "androidApps": [{}] });
    let mut three = item("C", &[], vec![basic("cid", "pw")]);
    three["credentials"][0]["username"] = json!({ "value": "\u{0}", "fieldType": "string" });
    let parsed = read(&app, &document(vec![one, two, three, json!("x")]));
    assert_eq!(left_out(&parsed), json!({ "unreadable": 3 }));
    assert_eq!(parsed.items.len(), 3);
    assert_eq!(parsed.items[0].username.as_deref(), Some("ana"));
    assert!(parsed.items[0].password.is_none());
    assert_eq!(parsed.items[1].uris.len(), 1);
}

#[test]
fn what_an_app_added_and_who_it_was_shared_with_are_counted() {
    let (_sample, app) = app();
    let shared = json!([{ "name": "shared", "accessors": [{ "type": "user", "name": "bea" }] }]);
    let mut one = item("A", &[], vec![basic("ana", "pw")]);
    one["extensions"] = shared.clone();
    let mut two = item("B", &[], vec![basic("bea", "pw")]);
    two["credentials"][0]["password"]["extensions"] = json!([{ "name": "x.test/History" }]);
    // Shared with nobody says nothing.
    let mut three = item("C", &[], vec![basic("cid", "pw")]);
    three["extensions"] = json!([{ "name": "shared", "accessors": [] }]);
    let mut doc = document(vec![one, two, three]);
    doc["accounts"][0]["collections"] =
        json!([{ "id": "BB", "title": "Family", "items": [], "extensions": shared }]);
    let parsed = read(&app, &doc);
    assert_eq!(left_out(&parsed), json!({ "shared": 2, "extra": 1 }));
    assert_eq!(parsed.items.len(), 3);
}

#[test]
fn a_subtitle_comes_in_only_when_it_says_something() {
    let (_sample, app) = app();
    let with = |subtitle: &str| {
        let mut one = item(
            "Shop",
            &["https://shop.example.test"],
            vec![basic("ana", "pw")],
        );
        one["subtitle"] = subtitle.into();
        let parsed = read(&app, &document(vec![one]));
        plain(&parsed.items[0], &parsed.folders)["fields"].clone()
    };
    for repeats in ["", "ANA", "shop", "shop.example.test"] {
        assert_eq!(with(repeats), Value::Null, "{repeats}");
    }
    assert_eq!(
        with("For the office"),
        json!([["Subtitle", "For the office", 0]])
    );
}

#[test]
fn more_than_one_account_each_goes_in_its_own_folder() {
    let (_sample, app) = app();
    let account = |id: &str, name: &str, title: &str| {
        let mut one = item("A", &[], vec![basic(name, "pw")]);
        let mut two = item("B", &[], vec![basic(name, "pw2")]);
        one["id"] = "AQ".into();
        two["id"] = "Ag".into();
        two["tags"] = json!(["money"]);
        json!({
            "id": id, "username": name, "items": [one, two],
            "collections": [{ "id": "CC", "title": title, "items": [{ "item": "AQ==" }] }],
        })
    };
    let mut doc = document(vec![]);
    doc["accounts"] = json!([account("AA", "work/ana", "Ops"), account("AB", "home", "")]);
    let parsed = read(&app, &doc);
    let folders: Vec<&str> = parsed
        .items
        .iter()
        .map(|i| parsed.folders[i.folder.unwrap()].as_str())
        .collect();
    assert_eq!(
        folders,
        ["work-ana/Ops", "work-ana/money", "home", "home/money"]
    );
}

// ---------------------------------------------------------------------------
// Against what's there.

/// What's in the vault already: the same items, handed over again after
/// they were saved, all left out.
#[test]
fn the_same_items_again_bring_nothing_in() {
    let (url, _) = stand_in(vec![]);
    let sample = Sample::new(&url, &[], |_| {});
    let mut app = sample.unlocked();
    let document = vectors()["documents"]["apple"]["document"].to_string();
    app.read_exchange(document.as_bytes()).unwrap();
    let came = app.pending_import().unwrap().items.len();
    assert_eq!(app.save_import(&Destination::Personal).unwrap().added, came);

    app.read_exchange(document.as_bytes()).unwrap();
    let again = app.pending_import().unwrap();
    assert!(again.items.is_empty());
    assert_eq!(left_out(again)["alreadyThere"], came);
}

#[test]
fn what_brings_something_new_comes_in_to_compare() {
    let (url, _) = stand_in(vec![]);
    let sample = Sample::new(&url, &[], |_| {});
    let mut app = sample.unlocked();
    let passkey = |n: usize| vectors()["passkeys"][n]["credential"].clone();
    let site = &["https://shop.example.test/in"][..];
    let code = |secret: &str| json!({ "type": "totp", "secret": secret, "period": 30, "digits": 6, "algorithm": "sha1" });
    let first = document(vec![item(
        "Shop",
        site,
        vec![basic("Ana", "pw"), code("JBSWY3DPEHPK3PXP")],
    )]);
    app.read_exchange(first.to_string().as_bytes()).unwrap();
    app.save_import(&Destination::Personal).unwrap();

    let sorted = |app: &App, items: Vec<Value>| {
        let parsed = read(app, &document(items));
        (
            parsed.items.len(),
            parsed.to_check.clone(),
            left_out(&parsed),
        )
    };
    let one = |credentials: Vec<Value>| vec![item("Another name", site, credentials)];
    // Less than what's there, or the same said differently: nothing new.
    let same_code = json!({
        "type": "totp", "secret": "jbsw y3dp ehpk 3pxp", "period": 30, "digits": 6,
        "algorithm": "sha1", "issuer": "Shop", "username": "ana",
    });
    for less in [
        vec![basic("ana", "pw")],
        vec![basic("ana", "pw"), same_code],
    ] {
        assert_eq!(
            sorted(&app, one(less)),
            (0, vec![], json!({ "alreadyThere": 1 }))
        );
    }
    // Another password, another code, a passkey, or a website it hasn't.
    for more in [
        vec![basic("ana", "other")],
        vec![basic("ana", "pw"), code("GEZDGNBVGY3TQOJQ")],
        vec![basic("ana", "pw"), passkey(0)],
        vec![
            basic("ana", "pw"),
            json!({ "type": "note", "content": text("new") }),
        ],
    ] {
        assert_eq!(sorted(&app, one(more)), (1, vec![0], json!({})));
    }
    let wider = item(
        "Shop",
        &["https://shop.example.test", "https://new.example.test"],
        vec![basic("ana", "pw")],
    );
    assert_eq!(sorted(&app, vec![wider]), (1, vec![0], json!({})));
    // A passkey by itself has no password to compare, and comes in.
    let alone = vec![item("Harbor", &[], vec![passkey(0)])];
    assert_eq!(sorted(&app, alone.clone()), (1, vec![], json!({})));
    // Twice in the same hand-off: once.
    let twice = [alone.clone(), alone].concat();
    assert_eq!(
        sorted(&app, twice),
        (1, vec![], json!({ "alreadyThere": 1 }))
    );
    // Other kinds: the same name isn't enough.
    let note = |says: &str| {
        item(
            "Alarm",
            &[],
            vec![json!({ "type": "note", "content": text(says) })],
        )
    };
    assert_eq!(
        sorted(&app, vec![note("1"), note("2"), note(" 1 ")]),
        (2, vec![], json!({ "alreadyThere": 1 }))
    );

    let parsed = read(&app, &document(one(vec![basic("ana", "other")])));
    assert_eq!(
        parsed.check_folder.as_deref(),
        Some("Check these: from Passwords")
    );
}

#[test]
fn a_login_whose_password_the_person_cant_see_isnt_compared() {
    // The sample's shared login, behind a folder that hides passwords.
    let compare = |see: bool| {
        let (url, _) = stand_in(vec![]);
        let sample = Sample::new(&url, &[], |sync| {
            sync["collections"][0]["keykeeper"]["seePasswords"] = see.into();
        });
        let app = sample.unlocked();
        let vault = app.vault().unwrap();
        let shared = vault
            .items
            .iter()
            .find(|i| i.organization_id.is_some() && i.kind == ItemKind::Login && !i.deleted)
            .unwrap();
        let urls: Vec<&str> = shared.uris.iter().map(String::as_str).collect();
        let username = shared.username.clone().unwrap_or_default();
        let guess = item(&shared.name, &urls, vec![basic(&username, "a guess")]);
        read(&app, &document(vec![guess])).to_check.len()
    };
    assert_eq!(compare(true), 1);
    assert_eq!(compare(false), 0);
}

// ---------------------------------------------------------------------------
// Saved.

#[test]
fn saved_encrypted_and_a_passkey_that_came_in_signs_in() {
    let (url, asked) = stand_in(vec![]);
    let sample = Sample::new(&url, &[], |_| {});
    let mut app = sample.unlocked();
    let v = vectors();
    let documents = &v["documents"]["standard"];
    app.read_exchange(documents["document"].to_string().as_bytes())
        .unwrap();
    // Nothing is sent before the person says so.
    assert!(sent(&asked, "POST /api/ciphers/import").is_empty());
    let saved = app.save_import(&Destination::Personal).unwrap();
    assert_eq!(saved.added, documents["items"].as_array().unwrap().len());
    assert!(saved.synced);

    let bodies = sent(&asked, "POST /api/ciphers/import");
    assert_eq!(bodies.len(), 1);
    let body = bodies[0].to_string();
    for secret in [
        "Harbor",
        "harbor-books",
        "ana@example.test",
        "JBSWY3DPEHPK3PXP",
        "4111111111111111",
        "correct horse",
        "078-05-1120",
        "MIGH",
        "BEGIN OPENSSH",
        "keykeeper",
    ] {
        assert!(!body.contains(secret), "{secret} was sent as it is");
    }
    // As the server has it, under the person's key.
    let first = &bodies[0]["ciphers"][0];
    let passkey = &first["login"]["fido2Credentials"][0];
    let kept = &documents["items"][0]["passkeys"][0];
    let key = user_key();
    for name in ["credentialId", "keyValue", "rpId", "userHandle", "counter"] {
        assert_eq!(open(&key, &passkey[name]), kept[name], "{name}");
    }

    // The site asks: the vectors' own hash, answered to the byte.
    let assertion = &v["passkeys"][0]["assertion"];
    let bytes = |name: &str| {
        URL_SAFE_NO_PAD
            .decode(assertion[name].as_str().unwrap())
            .unwrap()
    };
    let site = "harbor-books.test";
    let login = app
        .passkeys_for(site)
        .into_iter()
        .find(|i| i.name == "Harbor Books")
        .unwrap()
        .id
        .clone();
    let hash: [u8; 32] = bytes("clientDataHash").try_into().unwrap();
    let before = asked.lock().unwrap().len();
    let answer = app.passkey_assert(&login, site, &hash, false).unwrap();
    assert_eq!(answer.authenticator_data, bytes("authenticatorData"));
    assert_eq!(answer.signature, bytes("signature"));
    let sent_id = &documents["document"]["accounts"][0]["items"][0]["credentials"][2];
    let of = |name: &str| {
        URL_SAFE_NO_PAD
            .decode(sent_id[name].as_str().unwrap())
            .unwrap()
    };
    assert_eq!(answer.credential_id, of("credentialId"));
    assert_eq!(answer.user_handle, of("userHandle"));
    // Its counter stays at 0: nothing to save.
    assert_eq!(asked.lock().unwrap().len(), before);
    let public = VerifyingKey::from_public_key_der(&bytes("publicKey")).unwrap();
    let signed = [&answer.authenticator_data[..], &hash].concat();
    public
        .verify(&signed, &Signature::from_der(&answer.signature).unwrap())
        .unwrap();
}

#[test]
fn where_an_organization_keeps_items_out_of_personal_it_goes_in_a_shared_folder() {
    let (url, asked) = stand_in(vec![]);
    let sample = Sample::new(&url, &[], |sync| {
        sync["policies"] =
            json!([{ "id": "p", "organizationId": ORG, "type": 5, "enabled": true }]);
        sync["profile"]["organizations"][0]["type"] = 2.into();
    });
    let mut app = sample.unlocked();
    let doc = document(vec![item("A", &[], vec![basic("ana", "pw")])]).to_string();
    app.read_exchange(doc.as_bytes()).unwrap();
    assert!(app.save_import(&Destination::Personal).is_err());
    assert!(sent(&asked, "POST /api/ciphers/import").is_empty());
    let saved = app
        .save_import(&Destination::SharedFolder(IT.to_owned()))
        .unwrap();
    assert_eq!(saved.added, 1);
    let bodies = sent(&asked, "POST /api/ciphers/import-organization");
    assert_eq!(bodies.len(), 1);
}

/// Asked before the phone is, which gives the items only once: an ended
/// session says so, and a vault that's offline can still take them.
#[test]
fn an_ended_session_is_known_before_anything_is_taken() {
    let server = StandIn::start(vec![], &[]);
    let sample = Sample::new(&server.url, &[], |_| {});
    let mut app = sample.unlocked();
    assert!(app.ready_for_exchange().is_ok());
    *server.signed_out.lock().unwrap() = true;
    assert!(matches!(app.ready_for_exchange(), Err(Error::SignedOut)));
    // And again, now that this device knows; the vault stays open to read.
    assert!(matches!(app.ready_for_exchange(), Err(Error::SignedOut)));
    assert!(app.vault().is_some());

    let offline = Sample::new("http://127.0.0.1:9", &[], |_| {});
    let mut app = offline.unlocked();
    assert!(app.ready_for_exchange().is_ok());
    app.lock();
    assert!(app.ready_for_exchange().is_err());
}

#[test]
fn giving_it_up_or_locking_forgets_it() {
    let (_sample, mut app) = app();
    let doc = document(vec![item("A", &[], vec![basic("ana", "pw")])]).to_string();
    app.read_exchange(doc.as_bytes()).unwrap();
    app.cancel_import();
    assert!(app.pending_import().is_none());
    app.read_exchange(doc.as_bytes()).unwrap();
    // One that can't be read leaves nothing of the one before it.
    assert!(app.read_exchange(b"{}").is_err());
    assert!(app.pending_import().is_none());
    app.read_exchange(doc.as_bytes()).unwrap();
    app.lock();
    assert!(app.pending_import().is_none());
    assert!(matches!(
        app.read_exchange(doc.as_bytes()),
        Err(Error::SignedOut)
    ));
}
