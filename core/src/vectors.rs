//! The core against docs/vectors/core-v1.json (copied into tests/vectors),
//! which plain Node made and upstream's own crypto also opens. Every value
//! must derive or open as the vectors say, and every refusal must refuse.

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::Value;

use crate::crypto::{decrypt_file, EncString, FileToEncrypt, PrivateKey, SymmetricKey};
use crate::error::Error;
use crate::kdf::{Kdf, MasterKey, Prelogin};
use crate::totp::Totp;
use crate::vault::{ItemKind, NewAttachment, Sync, Vault};

fn vectors() -> Value {
    serde_json::from_str(include_str!("../tests/vectors/core-v1.json")).unwrap()
}

/// docs/vectors/attachments-send-v1.json: what the apps make to attach a
/// file and to make a Send, with fixed keys and IVs, from plain Node.
fn files_vectors() -> Value {
    serde_json::from_str(include_str!("../tests/vectors/attachments-send-v1.json")).unwrap()
}

fn iv(v: &Value) -> [u8; 16] {
    b64(v).try_into().unwrap()
}

fn b64(v: &Value) -> Vec<u8> {
    STANDARD.decode(v.as_str().unwrap()).unwrap()
}

fn key(v: &Value) -> SymmetricKey {
    SymmetricKey::from_bytes(&b64(v)).unwrap()
}

fn prelogin(v: &Value) -> Prelogin {
    serde_json::from_value(v.clone()).unwrap()
}

#[test]
fn derives_the_master_key_login_hash_and_stretched_key_with_each_kdf() {
    let v = vectors();
    let account = &v["account"];
    // signUp: a new account's settings (DESIGN.md, "Password KDFs").
    for name in ["pbkdf2", "argon2id", "signUp"] {
        let a = &account[name];
        let kdf = Kdf::from_prelogin(&prelogin(&a["prelogin"])).unwrap();
        // As typed: the core trims and lowercases the email itself.
        let password = account["password"].as_str().unwrap();
        let master =
            MasterKey::derive(password, account["emailAsTyped"].as_str().unwrap(), &kdf).unwrap();
        assert_eq!(
            master.bytes().as_slice(),
            b64(&a["masterKey"]),
            "{name} master key"
        );
        assert_eq!(
            master.login_hash(password),
            a["loginHash"].as_str().unwrap(),
            "{name} login hash"
        );
        assert_eq!(
            master.stretch(),
            key(&a["stretchedKey"]),
            "{name} stretched key"
        );
        let user = EncString::parse(a["protectedUserKey"].as_str().unwrap())
            .unwrap()
            .decrypt_key(&master.stretch())
            .unwrap();
        assert_eq!(user, key(&v["keys"]["userKey"]), "{name} user key");
    }
}

#[test]
fn refuses_kdf_settings_outside_the_bounds_before_deriving() {
    let v = vectors();
    for weak in v["weakKdf"].as_array().unwrap() {
        let result = Kdf::from_prelogin(&prelogin(&weak["prelogin"]));
        assert!(
            matches!(result, Err(Error::WeakKdf(_)) | Err(Error::NewerApp)),
            "should refuse {}: {result:?}",
            weak["why"]
        );
    }
}

#[test]
fn opens_the_private_key_and_organization_keys_in_both_rsa_formats() {
    let v = vectors();
    let keys = &v["keys"];
    let user = key(&keys["userKey"]);
    let der = EncString::parse(keys["encryptedPrivateKey"].as_str().unwrap())
        .unwrap()
        .decrypt(&user)
        .unwrap();
    assert_eq!(*der, b64(&keys["privateKey"]));
    let private = PrivateKey::from_pkcs8_der(&der).unwrap();
    assert_eq!(private.public_key_der(), b64(&keys["publicKey"]));
    for wrapped in ["encryptedOrganizationKey", "encryptedOrganizationKeySha256"] {
        let opened = private
            .decrypt(&EncString::parse(keys[wrapped].as_str().unwrap()).unwrap())
            .unwrap();
        assert_eq!(*opened, b64(&keys["organizationKey"]), "{wrapped}");
    }
    let item = EncString::parse(keys["encryptedItemKey"].as_str().unwrap())
        .unwrap()
        .decrypt_key(&user)
        .unwrap();
    assert_eq!(item, key(&keys["itemKey"]));
}

/// Checks an opened vault against the vectors' "opened" section.
fn assert_opens_as_the_vectors_say(vault: &Vault, v: &Value) {
    let opened = &v["opened"];
    assert!(
        vault.damaged.is_empty(),
        "nothing damaged: {:?}",
        vault.damaged.iter().map(|d| &d.error).collect::<Vec<_>>()
    );
    for (id, name) in opened["folders"].as_object().unwrap() {
        assert_eq!(vault.folders[id], name.as_str().unwrap());
    }
    for (id, name) in opened["collections"].as_object().unwrap() {
        assert_eq!(vault.collections[id], name.as_str().unwrap());
    }
    let items = opened["items"].as_object().unwrap();
    assert_eq!(vault.items.len(), items.len());
    for (id, want) in items {
        let item = vault.item(id).unwrap_or_else(|| panic!("item {id}"));
        let text =
            |s: &Option<zeroize::Zeroizing<String>>| s.as_ref().map(|z| z.as_str().to_owned());
        assert_eq!(item.name, want["name"].as_str().unwrap());
        assert_eq!(text(&item.notes).as_deref(), want["notes"].as_str());
        assert_eq!(item.folder_id.as_deref(), want["folderId"].as_str());
        assert_eq!(
            item.organization_id.as_deref(),
            want["organizationId"].as_str()
        );
        assert_eq!(item.favorite, want["favorite"].as_bool().unwrap());
        match want["type"].as_u64().unwrap() {
            1 => {
                assert_eq!(item.kind, ItemKind::Login);
                assert_eq!(item.username.as_deref(), want["username"].as_str());
                assert_eq!(text(&item.password).as_deref(), want["password"].as_str());
                assert_eq!(text(&item.totp).as_deref(), want["totp"].as_str());
                let uris: Vec<&str> = want["uris"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|u| u.as_str().unwrap())
                    .collect();
                assert_eq!(item.uris, uris);
                let fields = want["fields"].as_array().unwrap();
                assert_eq!(item.fields.len(), fields.len());
                for (field, f) in item.fields.iter().zip(fields) {
                    assert_eq!(field.name, f["name"].as_str().unwrap());
                    assert_eq!(field.value.as_str(), f["value"].as_str().unwrap());
                    assert_eq!(field.hidden, f["type"].as_u64() == Some(1));
                }
            }
            2 => assert_eq!(item.kind, ItemKind::SecureNote),
            3 => {
                assert_eq!(item.kind, ItemKind::Card);
                let card = item.card.as_ref().expect("a card's details");
                let want = &want["card"];
                assert_eq!(
                    card.cardholder_name.as_deref(),
                    want["cardholderName"].as_str()
                );
                assert_eq!(card.brand.as_deref(), want["brand"].as_str());
                assert_eq!(card.exp_month.as_deref(), want["expMonth"].as_str());
                assert_eq!(card.exp_year.as_deref(), want["expYear"].as_str());
                assert_eq!(text(&card.number).as_deref(), want["number"].as_str());
                assert_eq!(text(&card.code).as_deref(), want["code"].as_str());
            }
            4 => {
                assert_eq!(item.kind, ItemKind::Identity);
                let id = item.identity.as_ref().expect("an identity's details");
                let want = &want["identity"];
                for (seen, key) in [
                    (&id.title, "title"),
                    (&id.first_name, "firstName"),
                    (&id.middle_name, "middleName"),
                    (&id.last_name, "lastName"),
                    (&id.address1, "address1"),
                    (&id.address2, "address2"),
                    (&id.address3, "address3"),
                    (&id.city, "city"),
                    (&id.state, "state"),
                    (&id.postal_code, "postalCode"),
                    (&id.country, "country"),
                    (&id.company, "company"),
                    (&id.email, "email"),
                    (&id.phone, "phone"),
                    (&id.username, "username"),
                ] {
                    assert_eq!(seen.as_deref(), want[key].as_str(), "{key}");
                }
                assert_eq!(text(&id.ssn).as_deref(), want["ssn"].as_str());
                assert_eq!(
                    text(&id.passport_number).as_deref(),
                    want["passportNumber"].as_str()
                );
                assert_eq!(
                    text(&id.license_number).as_deref(),
                    want["licenseNumber"].as_str()
                );
            }
            5 => {
                assert_eq!(item.kind, ItemKind::SshKey);
                let key = item.ssh_key.as_ref().expect("an SSH key's details");
                let want = &want["sshKey"];
                assert_eq!(key.public_key.as_deref(), want["publicKey"].as_str());
                assert_eq!(key.fingerprint.as_deref(), want["keyFingerprint"].as_str());
                assert_eq!(
                    text(&key.private_key).as_deref(),
                    want["privateKey"].as_str()
                );
            }
            other => panic!("unexpected item type {other}"),
        }
    }
}

/// Attachments: each item's files' names and sizes, and each file opens with
/// its own key; a changed file is refused.
#[test]
fn attachments_open_and_a_changed_file_is_refused() {
    use crate::crypto::decrypt_file;
    let v = vectors();
    let sync = Sync::from_json(&v["sync"].to_string()).unwrap();
    let vault = Vault::unlock(
        &sync,
        &prelogin(&v["account"]["pbkdf2"]["prelogin"]),
        v["account"]["password"].as_str().unwrap(),
    )
    .unwrap();
    let mut seen = 0;
    for (id, want) in v["opened"]["items"].as_object().unwrap() {
        let item = vault.item(id).unwrap();
        let wanted = want["attachments"].as_array().cloned().unwrap_or_default();
        assert_eq!(item.attachments.len(), wanted.len(), "{id}");
        for (a, w) in item.attachments.iter().zip(&wanted) {
            assert_eq!(a.id, w["id"].as_str().unwrap());
            assert_eq!(a.name, w["fileName"].as_str().unwrap());
            assert_eq!(a.size, w["size"].as_u64());
            let file = &v["attachmentFiles"][&a.id];
            let opened = decrypt_file(b64(&file["encrypted"]), a.key.as_ref().unwrap()).unwrap();
            assert_eq!(opened.as_slice(), b64(&file["plain"]).as_slice());
            seen += 1;
        }
    }
    assert_eq!(seen, 2);
    for r in v["attachmentRefused"].as_array().unwrap() {
        let id = r["id"].as_str().unwrap();
        let key = &vault
            .items
            .iter()
            .flat_map(|i| &i.attachments)
            .find(|a| a.id == id)
            .unwrap()
            .key
            .clone()
            .unwrap();
        assert!(
            decrypt_file(b64(&r["encrypted"]), key).is_err(),
            "{}",
            r["why"]
        );
    }
    // Not a file at all, or another format.
    let key = &vault
        .items
        .iter()
        .flat_map(|i| &i.attachments)
        .next()
        .unwrap()
        .key
        .clone()
        .unwrap();
    assert!(decrypt_file(vec![], key).is_err());
    assert!(decrypt_file(vec![2; 40], key).is_err());
    assert!(decrypt_file(vec![0; 80], key).is_err());
}

/// An attachment whose key doesn't open is listed as one that can't be
/// opened, and the rest of its item still opens.
#[test]
fn an_attachment_that_doesnt_open_leaves_its_item() {
    let v = vectors();
    let mut changed = v["sync"].clone();
    let item = changed["ciphers"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|c| {
            c["attachments"]
                .as_array()
                .is_some_and(|a| a.iter().any(|a| a["key"].is_string()))
        })
        .unwrap();
    let id = item["id"].as_str().unwrap().to_owned();
    let attachment = item["attachments"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|a| a["key"].is_string())
        .unwrap();
    let attachment_id = attachment["id"].as_str().unwrap().to_owned();
    // Its key with another MAC: its integrity check fails.
    let wrapped = attachment["key"].as_str().unwrap();
    let (rest, _mac) = wrapped.rsplit_once('|').unwrap();
    attachment["key"] = Value::String(format!("{rest}|{}", "A".repeat(43) + "="));
    let sync = Sync::from_json(&changed.to_string()).unwrap();
    let vault = Vault::unlock(
        &sync,
        &prelogin(&v["account"]["pbkdf2"]["prelogin"]),
        v["account"]["password"].as_str().unwrap(),
    )
    .unwrap();
    let item = vault.item(&id).expect("the item still opens");
    assert_eq!(
        item.name,
        v["opened"]["items"][&id]["name"].as_str().unwrap()
    );
    let attachment = item
        .attachments
        .iter()
        .find(|a| a.id == attachment_id)
        .unwrap();
    assert!(attachment.key.is_none());
    assert_eq!(attachment.name, crate::vault::CANT_OPEN_ATTACHMENT);
}

#[test]
fn unlocks_the_sample_sync_with_the_master_password() {
    let v = vectors();
    let sync = Sync::from_json(&v["sync"].to_string()).unwrap();
    let pre = prelogin(&v["account"]["pbkdf2"]["prelogin"]);
    let vault = Vault::unlock(&sync, &pre, v["account"]["password"].as_str().unwrap()).unwrap();
    assert_eq!(vault.public_key_der(), Some(b64(&v["keys"]["publicKey"])));
    assert_eq!(
        vault.organizations[v["ids"]["organization"].as_str().unwrap()],
        "Contoso"
    );
    assert_opens_as_the_vectors_say(&vault, &v);
}

/// The sample sync with its organization key (or the account's quantum-safe
/// private form) changed, opened with the user key: Contoso's items, and why
/// they don't open when they don't.
fn opened_with(edit: impl FnOnce(&mut Value)) -> (Vault, Value) {
    let v = vectors();
    let mut sync_json = v["sync"].clone();
    edit(&mut sync_json);
    let sync = Sync::from_json(&sync_json.to_string()).unwrap();
    let vault = Vault::open(&sync, key(&v["keys"]["userKey"])).unwrap();
    (vault, v)
}

fn shared_item_error(vault: &Vault, v: &Value) -> Option<Error> {
    let shared = v["ids"]["shared"].as_str().unwrap();
    vault
        .damaged
        .iter()
        .find(|d| d.id == shared)
        .map(|d| d.error.clone())
}

#[test]
fn an_organizations_key_opens_only_from_its_quantum_safe_wrap() {
    // As the server sends it: a `pq1.` wrap to the account's hybrid key.
    let (vault, v) = opened_with(|_| {});
    assert_eq!(shared_item_error(&vault, &v), None);
    assert_eq!(
        vault.hybrid_public_key(),
        Some(&b64(&v["keys"]["hybridPublicKey"])[..])
    );
    assert_opens_as_the_vectors_say(&vault, &v);

    // The old RSA wraps (types 4 and 3) open nothing: damaged, never a guess.
    for rsa in ["encryptedOrganizationKey", "encryptedOrganizationKeySha256"] {
        let (vault, v) = opened_with(|s| {
            s["profile"]["organizations"][0]["key"] = v_keys()[rsa].clone();
        });
        assert!(
            matches!(shared_item_error(&vault, &v), Some(Error::Damaged(_))),
            "{rsa}"
        );
        assert!(vault.items.iter().any(|i| i.organization_id.is_none()));
    }

    // A format this version doesn't know: made by a newer app.
    let newer = {
        let wrap = v_keys()["hybridOrganizationKey"]
            .as_str()
            .unwrap()
            .to_owned();
        let mut raw = STANDARD.decode(&wrap[4..]).unwrap();
        raw[0] = 2;
        format!("pq1.{}", STANDARD.encode(raw))
    };
    let (vault, v) = opened_with(|s| s["profile"]["organizations"][0]["key"] = newer.into());
    assert_eq!(shared_item_error(&vault, &v), Some(Error::NewerApp));

    // Wrapped for another organization: the context doesn't match.
    let (vault, v) = opened_with(|s| {
        s["profile"]["organizations"][0]["id"] = "0a3d6f9c-2e5b-4a8d-b1c4-7f0a3d6e9b27".into();
        for c in s["ciphers"].as_array_mut().unwrap() {
            if !c["organizationId"].is_null() {
                c["organizationId"] = "0a3d6f9c-2e5b-4a8d-b1c4-7f0a3d6e9b27".into();
            }
        }
    });
    assert!(matches!(
        shared_item_error(&vault, &v),
        Some(Error::Damaged(_))
    ));

    // An account with no quantum-safe key, or one that doesn't open: its
    // organizations' items say why, and its own open. No key at all is
    // damaged; a sealed value that isn't format 1 (here a 64-byte item key)
    // was made by a newer app; one sealed under another key fails its
    // integrity check.
    let no_key = opened_with(|s| s["profile"]["keykeeperKemPrivateKey"] = Value::Null);
    let not_format_1 = opened_with(|s| {
        s["profile"]["keykeeperKemPrivateKey"] = v_keys()["encryptedItemKey"].clone();
    });
    let another_key = opened_with(|s| {
        s["profile"]["keykeeperKemPrivateKey"] = s["collections"][0]["name"].clone();
    });
    for ((vault, v), why) in [
        (no_key, "no key"),
        (not_format_1, "not format 1"),
        (another_key, "another key"),
    ] {
        let error = shared_item_error(&vault, &v);
        match why {
            "no key" => assert!(matches!(error, Some(Error::Damaged(_))), "{why}: {error:?}"),
            "not format 1" => assert_eq!(error, Some(Error::NewerApp), "{why}"),
            _ => assert!(matches!(error, Some(Error::Refused(_))), "{why}: {error:?}"),
        }
        assert!(vault.hybrid_public_key().is_none(), "{why}");
        assert!(
            vault.items.iter().any(|i| i.organization_id.is_none()),
            "{why}"
        );
    }
}

fn v_keys() -> Value {
    vectors()["keys"].clone()
}

#[test]
fn unlocks_an_argon2id_account_too() {
    let v = vectors();
    let mut sync_json = v["sync"].clone();
    sync_json["profile"]["key"] = v["account"]["argon2id"]["protectedUserKey"].clone();
    let sync = Sync::from_json(&sync_json.to_string()).unwrap();
    let pre = prelogin(&v["account"]["argon2id"]["prelogin"]);
    let vault = Vault::unlock(&sync, &pre, v["account"]["password"].as_str().unwrap()).unwrap();
    assert_opens_as_the_vectors_say(&vault, &v);
}

#[test]
fn a_wrong_password_is_wrong_and_weak_settings_are_refused_before_deriving() {
    let v = vectors();
    let sync = Sync::from_json(&v["sync"].to_string()).unwrap();
    let pre = prelogin(&v["account"]["pbkdf2"]["prelogin"]);
    assert_eq!(
        Vault::unlock(&sync, &pre, "not the password").err(),
        Some(Error::WrongPassword)
    );
    let weak = prelogin(&v["weakKdf"][0]["prelogin"]);
    assert!(matches!(
        Vault::unlock(&sync, &weak, v["account"]["password"].as_str().unwrap()).err(),
        Some(Error::WeakKdf(_))
    ));
}

#[test]
fn opens_a_shared_folders_icon_with_its_organizations_key_and_leaves_the_rest_plain() {
    let v = vectors();
    let org_key = key(&v["keys"]["organizationKey"]);
    let user_key = key(&v["keys"]["userKey"]);
    let collection = v["ids"]["collection"].as_str().unwrap();
    let open = |look: Option<String>| {
        let mut sync_json = v["sync"].clone();
        sync_json["collections"][0]["keykeeperLook"] = look.map_or(Value::Null, Value::String);
        let sync = Sync::from_json(&sync_json.to_string()).unwrap();
        let vault = Vault::unlock(
            &sync,
            &prelogin(&v["account"]["pbkdf2"]["prelogin"]),
            v["account"]["password"].as_str().unwrap(),
        )
        .unwrap();
        assert_opens_as_the_vectors_say(&vault, &v);
        vault.collection_looks.get(collection).cloned()
    };
    let bank = org_key
        .encrypt_str(r#"{"icon":"bank","tone":"emerald"}"#)
        .to_string();
    assert_eq!(
        open(Some(bank)),
        Some(crate::places::Look {
            icon: "bank".into(),
            tone: "emerald".into()
        })
    );
    // As the web vault writes it (app/test: a fixed IV, made with Node).
    let web = "2.8PHy8/T19vf4+fr7/P3+/w==|7B2Xuy93y0k1VHyOmkaIZFJ1l+9fFGvVYvutgOtS52GmO5NUPQdukvfgtk97QTqs|+kucnDW/LO2A98uZpe97d1zs6+5fwou5+ex2ANjDLmo=";
    assert_eq!(open(Some(web.into())).map(|l| l.icon), Some("bank".into()));
    // None, one under another key, one that isn't a look, and one that isn't
    // encrypted are each the plain folder, and the vault still opens.
    assert_eq!(open(None), None);
    let wrong_key = user_key
        .encrypt_str(r#"{"icon":"bank","tone":"emerald"}"#)
        .to_string();
    assert_eq!(open(Some(wrong_key)), None);
    assert_eq!(open(Some(org_key.encrypt_str("bank").to_string())), None);
    assert_eq!(
        open(Some(r#"{"icon":"bank","tone":"emerald"}"#.into())),
        None
    );
}

#[test]
fn an_item_that_doesnt_open_is_damaged_and_the_rest_still_open() {
    let v = vectors();
    let mut sync_json = v["sync"].clone();
    let bad = v["refused"][0]["encString"].clone();
    sync_json["ciphers"][0]["name"] = bad;
    let sync = Sync::from_json(&sync_json.to_string()).unwrap();
    let vault = Vault::unlock(
        &sync,
        &prelogin(&v["account"]["pbkdf2"]["prelogin"]),
        v["account"]["password"].as_str().unwrap(),
    )
    .unwrap();
    assert_eq!(vault.damaged.len(), 1);
    assert_eq!(vault.damaged[0].id, v["ids"]["personal"].as_str().unwrap());
    assert_eq!(vault.items.len(), 6);
}

#[test]
fn refuses_every_refused_string() {
    let v = vectors();
    for r in v["refused"].as_array().unwrap() {
        let k = key(&v["keys"][r["key"].as_str().unwrap()]);
        let result =
            EncString::parse(r["encString"].as_str().unwrap()).and_then(|e| e.decrypt_string(&k));
        assert!(result.is_err(), "should refuse {}", r["why"]);
    }
}

#[test]
fn makes_one_time_codes_and_refuses_secrets_it_cant_use() {
    let v = vectors();
    for t in v["totp"].as_array().unwrap() {
        let totp = Totp::parse(t["secret"].as_str().unwrap()).unwrap();
        assert_eq!(
            totp.code_at(t["at"].as_u64().unwrap()),
            t["code"].as_str().unwrap(),
            "{}",
            t["secret"]
        );
    }
    for r in v["totpRefused"].as_array().unwrap() {
        assert!(
            Totp::parse(r["secret"].as_str().unwrap()).is_err(),
            "should refuse {}",
            r["why"]
        );
    }
}

#[test]
fn search_matches_every_word_in_names_usernames_websites_and_details() {
    let v = vectors();
    let sync = Sync::from_json(&v["sync"].to_string()).unwrap();
    let vault = Vault::unlock(
        &sync,
        &prelogin(&v["account"]["pbkdf2"]["prelogin"]),
        v["account"]["password"].as_str().unwrap(),
    )
    .unwrap();
    let names = |q: &str| {
        vault
            .search(q)
            .iter()
            .map(|i| i.name.clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(names("mail"), ["Example Mail"]);
    assert_eq!(names("BACKUP example"), ["Backup service"]);
    assert_eq!(names("office wi-fi"), ["Office Wi-Fi"]);
    assert_eq!(names("").len(), 7);
    assert!(names("nothing like this").is_empty());
    // A card by its holder and brand, an identity by its name and email;
    // never by a secret.
    assert_eq!(names("visa"), ["Everyday card"]);
    assert_eq!(names("ana lopez visa"), ["Everyday card"]);
    assert_eq!(
        names("ana lopez"),
        ["Ana at home", "Everyday card", "Example Mail"]
    );
    assert_eq!(names("maría"), ["Ana at home"]);
    assert_eq!(
        names("ana.lopez@example.test"),
        ["Ana at home", "Example Mail"]
    );
    assert!(names("4111").is_empty() && names("123-45").is_empty());
}

/// Passkeys: a login's passkey opens (its private key only when asked), and
/// signing in with it gives the vectors' authenticator data and signature to
/// the byte. The vectors' signatures come from their own RFC 6979 signer, so
/// two implementations agree, and Node's crypto verifies them.
#[test]
fn a_passkey_opens_and_signs_as_the_vectors_say() {
    use crate::passkey::{authenticator_data, credential_id, flags};
    let v = vectors();
    let sync = Sync::from_json(&v["sync"].to_string()).unwrap();
    let vault = Vault::unlock(
        &sync,
        &prelogin(&v["account"]["pbkdf2"]["prelogin"]),
        v["account"]["password"].as_str().unwrap(),
    )
    .unwrap();
    let mut seen = 0;
    for (id, want) in v["opened"]["items"].as_object().unwrap() {
        let item = vault.item(id).unwrap();
        let Some(want) = want.get("passkey") else {
            assert!(item.passkey.is_none(), "{id}");
            continue;
        };
        let passkey = item.passkey.as_ref().unwrap();
        assert_eq!(
            passkey.credential_id,
            want["credentialId"].as_str().unwrap()
        );
        assert_eq!(passkey.rp_id, want["rpId"].as_str().unwrap());
        assert_eq!(passkey.rp_name.as_deref(), want["rpName"].as_str());
        assert_eq!(passkey.user_handle.as_deref(), want["userHandle"].as_str());
        assert_eq!(passkey.user_name.as_deref(), want["userName"].as_str());
        assert_eq!(
            passkey.user_display_name.as_deref(),
            want["userDisplayName"].as_str()
        );
        assert_eq!(
            u64::from(passkey.counter),
            want["counter"].as_u64().unwrap()
        );
        assert_eq!(
            passkey.discoverable,
            want["discoverable"].as_bool().unwrap()
        );
        assert_eq!(
            passkey.creation_date.as_deref(),
            want["creationDate"].as_str()
        );
        assert!(passkey.usable);
        let (x, y) = passkey.key().unwrap().public();
        assert_eq!(x.to_vec(), b64(&v["passkeyPublic"]["x"]));
        assert_eq!(y.to_vec(), b64(&v["passkeyPublic"]["y"]));
        seen += 1;
    }
    assert_eq!(seen, 1);

    for a in v["passkeyAssertions"].as_array().unwrap() {
        let item = vault.item(a["itemId"].as_str().unwrap()).unwrap();
        let passkey = item.passkey.as_ref().unwrap();
        let mut set = flags::USER_PRESENT | flags::BACKUP_ELIGIBLE | flags::BACKED_UP;
        if a["userVerified"].as_bool().unwrap() {
            set |= flags::USER_VERIFIED;
        }
        let data = authenticator_data(a["rpId"].as_str().unwrap(), set, passkey.counter, None);
        assert_eq!(data, b64(&a["authenticatorData"]));
        let hash: [u8; 32] = b64(&a["clientDataHash"]).try_into().unwrap();
        assert_eq!(
            passkey.key().unwrap().sign(&data, &hash),
            b64(&a["signature"])
        );
        assert_eq!(
            credential_id(&passkey.credential_id).unwrap(),
            b64(&a["credentialId"])
        );
    }
}

/// Making an account (docs/core.md, "Making an account"): from the vectors'
/// password, keys, and IVs, the core makes exactly the account the vectors
/// have, which upstream's crypto opens (docs/vectors/check-core-vectors.mjs),
/// with each KDF.
#[test]
fn a_new_account_is_made_as_the_vectors_say() {
    use crate::signup::NewAccount;
    let v = vectors();
    let account = &v["account"];
    let user_key = key(&v["keys"]["userKey"]);
    let private = PrivateKey::from_pkcs8_der(&b64(&v["keys"]["privateKey"])).unwrap();
    let iv = |start: u8| -> [u8; 16] { std::array::from_fn(|i| start + i as u8) };
    let password = account["password"].as_str().unwrap();
    let email = account["emailAsTyped"].as_str().unwrap();

    let made = NewAccount::with(
        email,
        None,
        password,
        None,
        &Kdf::from_prelogin(&prelogin(&account["pbkdf2"]["prelogin"])).unwrap(),
        &user_key,
        &private,
        Some((iv(0x80), iv(0xa0))),
    )
    .unwrap();
    assert_eq!(made.email, account["salt"].as_str().unwrap());
    assert_eq!(
        *made.login_hash,
        account["pbkdf2"]["loginHash"].as_str().unwrap()
    );
    assert_eq!(
        made.user_key.to_string(),
        account["pbkdf2"]["protectedUserKey"].as_str().unwrap()
    );
    assert_eq!(
        made.private_key.to_string(),
        v["keys"]["encryptedPrivateKey"].as_str().unwrap()
    );
    assert_eq!(
        STANDARD.encode(&made.public_key),
        v["keys"]["publicKey"].as_str().unwrap()
    );

    let made = NewAccount::with(
        email,
        None,
        password,
        None,
        &Kdf::from_prelogin(&prelogin(&account["argon2id"]["prelogin"])).unwrap(),
        &user_key,
        &private,
        Some((iv(0x90), iv(0xa0))),
    )
    .unwrap();
    assert_eq!(
        *made.login_hash,
        account["argon2id"]["loginHash"].as_str().unwrap()
    );
    assert_eq!(
        made.user_key.to_string(),
        account["argon2id"]["protectedUserKey"].as_str().unwrap()
    );
    let body = made.finish_body("token");
    assert_eq!(
        (
            body["kdf"].as_u64(),
            body["kdfIterations"].as_u64(),
            body["kdfMemory"].as_u64(),
            body["kdfParallelism"].as_u64()
        ),
        (Some(1), Some(3), Some(64), Some(4))
    );
}

/// A new account's settings (DESIGN.md, "Password KDFs"): the core makes
/// every new account with Argon2id at 64 MiB, 6 passes, 4 lanes, the
/// vectors' sign-up, and from the vectors' password, keys, and IVs it makes
/// exactly the account they have there, which upstream's crypto opens
/// (docs/vectors/check-core-vectors.mjs).
#[test]
fn a_new_account_is_made_with_the_vectors_sign_up_settings() {
    use crate::signup::{NewAccount, KDF};
    let v = vectors();
    let account = &v["account"];
    let sign_up = &account["signUp"];
    assert_eq!(
        KDF,
        Kdf::Argon2id {
            iterations: 6,
            memory_mib: 64,
            parallelism: 4
        }
    );
    assert_eq!(
        Kdf::from_prelogin(&prelogin(&sign_up["prelogin"])).unwrap(),
        KDF
    );
    let user_key = key(&v["keys"]["userKey"]);
    let private = PrivateKey::from_pkcs8_der(&b64(&v["keys"]["privateKey"])).unwrap();
    // The private key's IV, as the vectors' first account has it.
    let private_iv: [u8; 16] = std::array::from_fn(|i| 0xa0 + i as u8);
    let made = NewAccount::with(
        account["emailAsTyped"].as_str().unwrap(),
        None,
        account["password"].as_str().unwrap(),
        None,
        &KDF,
        &user_key,
        &private,
        Some((iv(&sign_up["userKeyIv"]), private_iv)),
    )
    .unwrap();
    assert_eq!(made.kdf, KDF);
    assert_eq!(*made.login_hash, sign_up["loginHash"].as_str().unwrap());
    assert_eq!(
        made.user_key.to_string(),
        sign_up["protectedUserKey"].as_str().unwrap()
    );
    assert_eq!(
        made.private_key.to_string(),
        v["keys"]["encryptedPrivateKey"].as_str().unwrap()
    );
    let body = made.finish_body("token");
    assert_eq!(
        (
            body["kdf"].as_u64(),
            body["kdfIterations"].as_u64(),
            body["kdfMemory"].as_u64(),
            body["kdfParallelism"].as_u64()
        ),
        (Some(1), Some(6), Some(64), Some(4))
    );
    assert_eq!(body["userSymmetricKey"], sign_up["protectedUserKey"]);
    assert_eq!(body["masterPasswordHash"], sign_up["loginHash"]);
}

fn to_encrypt(plain: &[u8]) -> FileToEncrypt {
    let mut file = FileToEncrypt::with_room(plain.len()).unwrap();
    let mut reader = plain;
    while file.read_from(&mut reader, 5).unwrap() > 0 {}
    file
}

#[test]
fn an_attachments_key_and_name_wrap_as_the_vectors_say_under_each_kind_of_key() {
    let v = files_vectors();
    let attachment = &v["attachment"];
    let file_key = key(&attachment["key"]);
    let wrapped = attachment["wrapped"].as_array().unwrap();
    assert_eq!(wrapped.len(), 3);
    for w in wrapped {
        let name = w["name"].as_str().unwrap();
        let wrapping = key(&w["wrappingKey"]);
        let made = NewAttachment::wrapped_with(
            &wrapping,
            file_key.clone(),
            w["fileName"].as_str().unwrap(),
            iv(&w["keyIv"]),
            iv(&w["nameIv"]),
        );
        assert_eq!(
            made.wrapped_key,
            w["wrappedKey"].as_str().unwrap(),
            "{name}"
        );
        assert_eq!(
            made.file_name,
            w["encryptedName"].as_str().unwrap(),
            "{name}"
        );
        // And they open as the app opens any attachment's.
        let opened = EncString::parse(&made.wrapped_key)
            .unwrap()
            .decrypt_key(&wrapping)
            .unwrap();
        assert_eq!(opened, file_key, "{name}");
        assert_eq!(
            &**EncString::parse(&made.file_name)
                .unwrap()
                .decrypt_string(&wrapping)
                .unwrap(),
            w["fileName"].as_str().unwrap(),
            "{name}"
        );
    }
}

#[test]
fn a_file_encrypts_byte_for_byte_as_the_vectors_say_and_opens_again() {
    let v = files_vectors();
    let attachment = &v["attachment"];
    let file_key = key(&attachment["key"]);
    let files = attachment["files"].as_array().unwrap();
    assert!(files.len() >= 7);
    for f in files {
        let name = f["name"].as_str().unwrap();
        let plain = b64(&f["plaintext"]);
        let encrypted = to_encrypt(&plain).encrypt_with_iv(&file_key, iv(&f["iv"]));
        assert_eq!(encrypted, b64(&f["encrypted"]), "{name}");
        assert_eq!(
            encrypted.len() as u64,
            f["encryptedLength"].as_u64().unwrap(),
            "{name}"
        );
        assert_eq!(
            crate::crypto::encrypted_file_len(plain.len() as u64),
            f["encryptedLength"].as_u64().unwrap(),
            "{name}"
        );
        assert_eq!(
            *decrypt_file(encrypted, &file_key).unwrap(),
            plain,
            "{name}"
        );
    }
    for refused in attachment["refused"].as_array().unwrap() {
        assert_eq!(
            decrypt_file(b64(&refused["encrypted"]), &file_key).unwrap_err(),
            Error::Refused("its integrity check failed"),
            "{}",
            refused["why"]
        );
    }
}

/// docs/vectors/attachments-send-v1.json's Send part, which plain Node
/// made (make-attachments-send-v1.mjs): the key from a seed, the seed
/// wrapped under a user key, each field, the password's proof, and the link.
fn send_vectors() -> Value {
    files_vectors()["send"].clone()
}

#[test]
fn a_sends_key_comes_from_its_seed_as_the_vectors_say() {
    let v = send_vectors();
    assert_eq!(v["salt"], "bitwarden-send");
    assert_eq!(v["info"], "send");
    assert_eq!(
        *crate::send::key_from_seed(&b64(&v["seed"])).to_bytes(),
        b64(&v["key"])
    );
    for k in v["keys"].as_array().unwrap() {
        assert_eq!(
            *crate::send::key_from_seed(&b64(&k["seed"])).to_bytes(),
            b64(&k["key"])
        );
    }
}

#[test]
fn a_sends_seed_and_fields_encrypt_and_open_as_the_vectors_say() {
    let v = send_vectors();
    let user = key(&v["userKey"]);
    let seed = b64(&v["seed"]);
    let wrapped = &v["wrappedSeed"];
    assert_eq!(
        user.encrypt_with_iv(&seed, iv(&wrapped["iv"])).to_string(),
        wrapped["encrypted"].as_str().unwrap()
    );
    let send_key = crate::send::key_from_seed(&seed);
    for (name, field) in v["fields"].as_object().unwrap() {
        let plain = field["plain"].as_str().unwrap();
        let made = send_key.encrypt_with_iv(plain.as_bytes(), iv(&field["iv"]));
        assert_eq!(
            made.to_string(),
            field["encrypted"].as_str().unwrap(),
            "{name}"
        );
        let opened = EncString::parse(field["encrypted"].as_str().unwrap())
            .unwrap()
            .decrypt_string(&send_key)
            .unwrap();
        assert_eq!(opened.as_str(), plain, "{name}");
    }
    // As the server would send it: the Send opens with the user key, and
    // with no other.
    let data: crate::send::SendData = serde_json::from_value(serde_json::json!({
        "id": "s", "accessId": "ESIzRFVmd4iZqrvM3e7_AA", "type": 0,
        "key": wrapped["encrypted"],
        "name": v["fields"]["name"]["encrypted"],
        "notes": v["fields"]["notes"]["encrypted"],
        "text": { "text": v["fields"]["text"]["encrypted"], "hidden": false },
    }))
    .unwrap();
    let send = crate::send::Send::open(&data, &user);
    assert!(send.opens);
    assert_eq!(send.name, v["fields"]["name"]["plain"].as_str().unwrap());
    assert_eq!(
        send.text.as_deref().map(String::as_str),
        v["fields"]["text"]["plain"].as_str()
    );
    assert!(!crate::send::Send::open(&data, &SymmetricKey::generate()).opens);
}

/// A file Send's file is encrypted as an attachment's is, but under the
/// Send's own key, the one from its seed (no key of its own, as the web
/// vault encrypts it): byte for byte as plain Node made it, and it opens
/// again. A file Send as the server keeps it opens with its file's name.
#[test]
fn a_file_sends_file_and_name_encrypt_and_open_as_the_vectors_say() {
    let v = send_vectors();
    let seed = b64(&v["seed"]);
    let send_key = crate::send::key_from_seed(&seed);
    let files = v["files"].as_array().unwrap();
    assert!(!files.is_empty());
    for f in files {
        let plain = b64(&f["plaintext"]);
        let encrypted = to_encrypt(&plain).encrypt_with_iv(&send_key, iv(&f["iv"]));
        assert_eq!(encrypted, b64(&f["encrypted"]), "{}", f["name"]);
        assert_eq!(
            encrypted.len() as u64,
            f["encryptedLength"].as_u64().unwrap()
        );
        let opened = decrypt_file(encrypted, &send_key).unwrap();
        assert_eq!(opened.as_slice(), plain.as_slice(), "{}", f["name"]);
    }
    let user = key(&v["userKey"]);
    let file_name = &v["fields"]["fileName"];
    let data: crate::send::SendData = serde_json::from_value(serde_json::json!({
        "id": "s", "accessId": "ESIzRFVmd4iZqrvM3e7_AA", "type": 1,
        "key": v["wrappedSeed"]["encrypted"],
        "name": v["fields"]["name"]["encrypted"],
        "file": {
            "id": "0123abcd", "fileName": file_name["encrypted"],
            "size": files[0]["encryptedLength"].to_string(),
        },
    }))
    .unwrap();
    let send = crate::send::Send::open(&data, &user);
    assert!(send.opens);
    assert_eq!(send.kind, crate::send::SendKind::File);
    assert_eq!(send.file_name.as_deref(), file_name["plain"].as_str());
    assert_eq!(send.file_size, files[0]["encryptedLength"].as_u64());
}

#[test]
fn a_sends_password_proof_and_link_are_as_the_vectors_say() {
    let v = send_vectors();
    let seed = b64(&v["seed"]);
    assert_eq!(v["passwordRounds"], crate::send::PASSWORD_ROUNDS);
    for p in v["passwords"].as_array().unwrap() {
        assert_eq!(
            crate::send::password_proof(p["password"].as_str().unwrap(), &seed),
            p["proof"].as_str().unwrap()
        );
    }
    assert_eq!(
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&seed),
        v["seedInLink"].as_str().unwrap()
    );
    for l in v["links"].as_array().unwrap() {
        let link = crate::send::link(
            l["server"].as_str().unwrap(),
            l["accessId"].as_str().unwrap(),
            &seed,
        )
        .unwrap();
        assert_eq!(link.as_str(), l["link"].as_str().unwrap());
    }
}
