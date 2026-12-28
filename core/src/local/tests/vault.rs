//! A local vault as the app uses one (vault.rs, piece 4), on real files in
//! folders of the tests' own: made, locked, opened, deleted, and given a new
//! master password, each with the password typed composed and decomposed;
//! items of each kind the editor makes, and the edits it refuses; folders;
//! a new master password stopped at every point and started again from the
//! disk; and the copies a stopped one leaves.

use std::fs;
use std::io::Cursor;

use serde_json::Value;
use zeroize::Zeroizing;

use super::super::disk::layer::{self, Fault, Op, Plan, Run, When};
use super::super::edit::{Change, List, Step};
use super::super::read::read_header;
use super::super::*;
use super::saving::{copy_tree, every_stop, snapshot, Ready, Sandbox};
use super::{b64, vectors};
use crate::crypto::{EncString, SymmetricKey};
use crate::vault::{Card, Field, Identity, ItemDraft, ItemKind};
use sha2::{Digest, Sha256};

/// The vectors' master password, typed three ways that look the same.
pub(super) fn typed(form: &str) -> Vec<u8> {
    let forms = vectors()["password"]["typed"].as_array().unwrap();
    let form = forms.iter().find(|f| f["name"] == form).unwrap();
    b64(&form["utf8"])
}

/// The same password changed in ways that aren't NFC: none opens it.
fn others() -> Vec<(String, Vec<u8>)> {
    vectors()["password"]["others"]
        .as_array()
        .unwrap()
        .iter()
        .map(|other| {
            (
                other["name"].as_str().unwrap().to_owned(),
                b64(&other["utf8"]),
            )
        })
        .collect()
}

/// Another master password, with accents, typed composed and decomposed.
pub(super) const NEW_COMPOSED: &str = "Zr4#p\u{e9}Lq8-vWm2!xKt9s\u{f1}b";
pub(super) const NEW_DECOMPOSED: &str = "Zr4#pe\u{301}Lq8-vWm2!xKt9sn\u{303}b";

/// A login, as the editor gives it.
pub(super) fn login(name: &str, password: &str) -> ItemDraft {
    ItemDraft {
        name: name.to_owned(),
        username: Some("ana@example.test".to_owned()),
        password: Some(Zeroizing::new(password.to_owned())),
        uris: vec!["https://mail.example.test/login".to_owned()],
        fields: vec![Field {
            name: "Account number".to_owned(),
            value: Zeroizing::new("12345".to_owned()),
            hidden: false,
            boolean: false,
        }],
        ..ItemDraft::default()
    }
}

/// A vault made in a sandbox of its own, unlocked, with the composed form.
pub(super) fn made() -> (Sandbox, Local, LocalVault) {
    let sandbox = Sandbox::new();
    let local = Local::in_app_folder(&sandbox.app());
    let vault = LocalVault::make(&local, &typed("composed"), "On this device").unwrap();
    (sandbox, local, vault)
}

/// An item's text in a body, as it's written.
pub(super) fn item_text(body: &str, id: &str) -> String {
    let body: Value = serde_json::from_str(body).unwrap();
    let item = body["ciphers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["id"] == id)
        .unwrap();
    // Compared by the raw text in the merge tests; here, what it says.
    item.to_string()
}

/// Every type 2 string in a body.
pub(super) fn strings(body: &str) -> Vec<String> {
    fn walk(value: &Value, found: &mut Vec<String>) {
        match value {
            Value::String(text) if text.starts_with("2.") && text.contains('|') => {
                found.push(text.clone())
            }
            Value::Array(values) => values.iter().for_each(|v| walk(v, found)),
            Value::Object(values) => values.values().for_each(|v| walk(v, found)),
            _ => {}
        }
    }
    let mut found = Vec::new();
    walk(&serde_json::from_str(body).unwrap(), &mut found);
    found
}

fn opens(text: &str, key: &SymmetricKey) -> bool {
    EncString::parse(text).and_then(|e| e.decrypt(key)).is_ok()
}

#[test]
fn a_vault_opens_with_its_password_however_it_was_typed_and_with_nothing_else() {
    let (sandbox, local, mut vault) = made();
    assert!(vault.is_unlocked());
    assert_eq!(vault.name().as_deref(), Some("On this device"));
    assert!(vault.vault().unwrap().items.is_empty());
    assert_eq!(
        local.list().unwrap(),
        vec![Found::Vault(vault.id().clone())]
    );
    vault.lock();
    assert!(!vault.is_unlocked() && vault.vault().is_none() && vault.name().is_none());
    assert_eq!(vault.save(None, &login("x", "y")), Err(LocalError::Locked));
    for form in ["decomposed", "mixed", "composed"] {
        vault
            .unlock(&typed(form))
            .unwrap_or_else(|e| panic!("{form}: {e:?}"));
        vault.lock();
    }
    // Wrong ones count, and the third says the file may have been changed.
    for (at, (name, other)) in others().into_iter().enumerate() {
        match vault.unlock(&other) {
            Err(LocalError::WrongPassword { tries, .. }) => {
                assert_eq!(tries as usize, at + 1, "{name}")
            }
            other => panic!("{name}: {other:?}"),
        }
    }
    let third = LocalError::WrongPassword {
        unknown_character: false,
        tries: 3,
    };
    assert!(third.to_string().contains("may have been changed"));
    // Text that isn't whole is a wrong password, never cut or replaced.
    let mut broken = typed("composed");
    broken.push(0xff);
    assert!(matches!(
        vault.unlock(&broken),
        Err(LocalError::WrongPassword { .. })
    ));
    vault.unlock(&typed("decomposed")).unwrap();
    // A wrong one again counts from 1: the count is only until one opens.
    vault.lock();
    assert!(matches!(
        vault.unlock(b"not it at all, not it"),
        Err(LocalError::WrongPassword { tries: 1, .. })
    ));
    drop(sandbox);
}

#[test]
fn each_check_of_the_master_password_takes_it_composed_and_decomposed() {
    let (_sandbox, _local, mut vault) = made();
    for form in ["composed", "decomposed", "mixed"] {
        vault.check_master_password(&typed(form)).unwrap();
    }
    for (name, other) in others() {
        assert!(
            matches!(
                vault.check_master_password(&other),
                Err(LocalError::WrongPassword { .. })
            ),
            "{name}"
        );
    }
    // An item that asks for it again.
    let mut draft = login("Asks", "first");
    draft.reprompt = Some(true);
    let id = vault.save(None, &draft).unwrap();
    let item_asks = |vault: &LocalVault| {
        let item = vault.vault().unwrap().item(&id).unwrap();
        vault.may_use(item)
    };
    assert!(!item_asks(&vault));
    assert_eq!(
        vault.save(Some(&id), &login("Asks", "second")),
        Err(LocalError::MasterPasswordFirst)
    );
    let grant = vault.grant();
    assert!(matches!(
        vault.confirm_master_password(&id, &others()[0].1),
        Err(LocalError::WrongPassword { .. })
    ));
    assert!(!item_asks(&vault));
    vault
        .confirm_master_password(&id, &typed("decomposed"))
        .unwrap();
    assert!(item_asks(&vault));
    assert_eq!(vault.grant(), grant + 1);
    let mut edit = login("Asks", "second");
    edit.reprompt = Some(true);
    vault.save(Some(&id), &edit).unwrap();
    // Locking forgets it, and the grant moves on, so an editor opened
    // before never matches one given after.
    let before = vault.grant();
    vault.lock();
    vault.unlock(&typed("composed")).unwrap();
    assert!(!item_asks(&vault));
    vault
        .confirm_master_password(&id, &typed("composed"))
        .unwrap();
    assert!(vault.grant() > before + 1);
    // A vault made with the decomposed form opens with the composed one.
    let sandbox = Sandbox::new();
    let local = Local::in_app_folder(&sandbox.app());
    let mut other = LocalVault::make(&local, &typed("mixed"), "Mixed").unwrap();
    other.lock();
    other.unlock(&typed("composed")).unwrap();
}

#[test]
fn deleting_a_vault_takes_its_master_password_however_its_typed_locked_or_not() {
    for (locked, form) in [(false, "decomposed"), (true, "mixed")] {
        let (sandbox, local, mut vault) = made();
        vault.save(None, &login("Mail", "pw-1")).unwrap();
        let dir = sandbox.vault_dir(vault.id());
        if locked {
            vault.lock();
        }
        for (name, other) in others() {
            assert!(
                matches!(vault.delete(&other), Err(LocalError::WrongPassword { .. })),
                "{name}"
            );
            assert!(dir.join("vault").exists());
        }
        vault.delete(&typed(form)).unwrap();
        assert!(!dir.exists());
        assert_eq!(local.list().unwrap(), vec![]);
        assert!(!vault.is_unlocked());
        assert_eq!(vault.unlock(&typed("composed")), Err(LocalError::Missing));
    }
}

#[test]
fn a_new_master_password_is_set_however_either_is_typed_and_the_old_one_opens_nothing() {
    let (sandbox, local, mut vault) = made();
    let id = vault.save(None, &login("Mail", "pw-1")).unwrap();
    vault.save(Some(&id), &login("Mail", "pw-2")).unwrap();
    let old_key = vault.user_key().unwrap().clone();
    // The current one, wrong, and new ones that can't be set.
    assert!(matches!(
        vault.change_password(&others()[0].1, NEW_DECOMPOSED.as_bytes()),
        Err(LocalError::WrongPassword { .. })
    ));
    assert_eq!(
        vault.change_password(&typed("composed"), b"short"),
        Err(LocalError::CantSet(CantSet::TooShort))
    );
    assert_eq!(
        vault.change_password(&typed("composed"), b"aaaaaaaaaaaaaaaa"),
        Err(LocalError::CantSet(CantSet::NotStrong))
    );
    assert_eq!(vault.user_key(), Some(&old_key));
    let left = vault
        .change_password(&typed("decomposed"), NEW_DECOMPOSED.as_bytes())
        .unwrap();
    assert_eq!(left, vec![]);
    let new_key = vault.user_key().unwrap().clone();
    assert_ne!(new_key, old_key);
    vault
        .check_master_password(NEW_COMPOSED.as_bytes())
        .unwrap();
    assert!(vault.check_master_password(&typed("composed")).is_err());
    // Nothing in the file is under the old key, and every value opens.
    let body = vault.body_text().unwrap().to_owned();
    let all = strings(&body);
    assert!(all.len() >= 8, "{all:?}");
    for text in &all {
        assert!(opens(text, &new_key) && !opens(text, &old_key), "{text}");
    }
    // No previous copy is left that opens with the old one.
    let dir = sandbox.vault_dir(vault.id());
    for copy in PreviousCopy::ALL {
        assert!(!dir.join(copy.name()).exists(), "{copy:?}");
    }
    vault.lock();
    assert!(matches!(
        vault.unlock(&typed("composed")),
        Err(LocalError::WrongPassword { .. })
    ));
    vault.unlock(NEW_COMPOSED.as_bytes()).unwrap();
    let item = vault.vault().unwrap().item(&id).unwrap();
    assert_eq!(item.password.as_deref().map(|p| p.as_str()), Some("pw-2"));
    assert_eq!(item.kept.password_history.len(), 1);
    drop(local);
}

#[test]
fn each_kind_the_editor_makes_is_saved_with_an_id_and_dates_and_opens_again() {
    let (_sandbox, _local, mut vault) = made();
    let login_id = vault.save(None, &login("Mail", "pw-1")).unwrap();
    let note_id = vault
        .save(
            None,
            &ItemDraft {
                note: true,
                name: "Gate code".into(),
                notes: Some(Zeroizing::new("4417#".into())),
                ..ItemDraft::default()
            },
        )
        .unwrap();
    let card_id = vault
        .save(
            None,
            &ItemDraft {
                name: "Card".into(),
                card: Some(Card {
                    brand: Some("Visa".into()),
                    number: Some(Zeroizing::new("4111111111111111".into())),
                    ..Card::default()
                }),
                ..ItemDraft::default()
            },
        )
        .unwrap();
    let identity_id = vault
        .save(
            None,
            &ItemDraft {
                name: "Home".into(),
                identity: Some(Identity {
                    first_name: Some("Ana".into()),
                    ssn: Some(Zeroizing::new("123-45-6789".into())),
                    ..Identity::default()
                }),
                ..ItemDraft::default()
            },
        )
        .unwrap();
    for id in [&login_id, &note_id, &card_id, &identity_id] {
        assert!(uuid::Uuid::parse_str(id).is_ok(), "{id}");
    }
    // As a sync has it: the server's fields, and no request's.
    let body = vault.body_text().unwrap().to_owned();
    let item: Value = serde_json::from_str(&item_text(&body, &login_id)).unwrap();
    for (name, value) in [
        ("organizationId", Value::Null),
        ("deletedDate", Value::Null),
        ("archivedDate", Value::Null),
        ("collectionIds", serde_json::json!([])),
        ("type", serde_json::json!(1)),
    ] {
        assert_eq!(item[name], value, "{name}");
    }
    assert!(item.get("encryptedFor").is_none() && item.get("lastKnownRevisionDate").is_none());
    assert_eq!(item["creationDate"], item["revisionDate"]);
    assert!(body.contains(&format!(
        r#"{{"id":"{login_id}","organizationId":null,"folderId":null,"type":1,"#
    )));
    // Opened again from the disk.
    vault.lock();
    vault.unlock(&typed("composed")).unwrap();
    let opened = vault.vault().unwrap();
    let kinds: Vec<ItemKind> = [&login_id, &note_id, &card_id, &identity_id]
        .iter()
        .map(|id| opened.item(id).unwrap().kind)
        .collect();
    assert_eq!(
        kinds,
        [
            ItemKind::Login,
            ItemKind::SecureNote,
            ItemKind::Card,
            ItemKind::Identity
        ]
    );
    let mail = opened.item(&login_id).unwrap();
    assert_eq!(mail.username.as_deref(), Some("ana@example.test"));
    assert_eq!(mail.uris, ["https://mail.example.test/login"]);
    assert_eq!(mail.fields[0].value.as_str(), "12345");
    assert_eq!(
        opened
            .item(&card_id)
            .unwrap()
            .card
            .as_ref()
            .unwrap()
            .number
            .as_deref()
            .map(|n| n.as_str()),
        Some("4111111111111111")
    );
    assert!(vault.vault().unwrap().damaged.is_empty());
}

/// Only an account's server brings somebody else's change: in a vault on
/// this device, the editor saves on what the app did itself since it opened,
/// its own earlier save and a star.
#[test]
fn an_editor_saves_twice_and_after_a_star() {
    let (_sandbox, _local, mut vault) = made();
    let id = vault.save(None, &login("Mail", "pw-1")).unwrap();
    let mut editor = ItemDraft::of(vault.vault().unwrap().item(&id).unwrap());
    for name in ["Mail, home", "Mail, work"] {
        std::thread::sleep(std::time::Duration::from_millis(5));
        editor.name = name.to_owned();
        vault.save(Some(&id), &editor).unwrap();
        vault.set_favorite(&id, true).unwrap();
    }
    assert_eq!(vault.vault().unwrap().item(&id).unwrap().name, "Mail, work");
}

#[test]
fn an_edit_keeps_its_creation_date_and_history_and_an_edit_that_changes_nothing_changes_only_its_date(
) {
    let (_sandbox, _local, mut vault) = made();
    let id = vault.save(None, &login("Mail", "pw-1")).unwrap();
    let before = item_text(vault.body_text().unwrap(), &id);
    std::thread::sleep(std::time::Duration::from_millis(5));
    vault.save(Some(&id), &login("Mail", "pw-1")).unwrap();
    let same = item_text(vault.body_text().unwrap(), &id);
    let (before_v, same_v): (Value, Value) = (
        serde_json::from_str(&before).unwrap(),
        serde_json::from_str(&same).unwrap(),
    );
    assert_ne!(before_v["revisionDate"], same_v["revisionDate"]);
    let without_date = |mut v: Value| {
        v.as_object_mut().unwrap().remove("revisionDate");
        v
    };
    // Every value's bytes stay: nothing was encrypted again.
    assert_eq!(without_date(before_v.clone()), without_date(same_v));
    vault.save(Some(&id), &login("Mail", "pw-2")).unwrap();
    let after: Value = serde_json::from_str(&item_text(vault.body_text().unwrap(), &id)).unwrap();
    assert_eq!(after["creationDate"], before_v["creationDate"]);
    assert_eq!(after["name"], before_v["name"]);
    assert_eq!(after["login"]["uris"], before_v["login"]["uris"]);
    assert_eq!(after["fields"], before_v["fields"]);
    assert_ne!(after["login"]["password"], before_v["login"]["password"]);
    assert!(after["login"]["passwordRevisionDate"].is_string());
    let item = vault.vault().unwrap().item(&id).unwrap();
    assert_eq!(item.kept.password_history.len(), 1);
}

#[test]
fn what_the_editor_doesnt_make_is_refused_before_anything_is_saved() {
    let (sandbox, _local, mut vault) = made();
    let id = vault.save(None, &login("Mail", "pw-1")).unwrap();
    let file = fs::read(sandbox.vault_dir(vault.id()).join("vault")).unwrap();
    let mut in_org = login("Org", "pw");
    in_org.organization_id = Some("o".into());
    assert_eq!(vault.save(None, &in_org), Err(LocalError::NoOrganizations));
    let mut nowhere = login("Nowhere", "pw");
    nowhere.folder_id = Some("not-a-folder".into());
    assert_eq!(vault.save(None, &nowhere), Err(LocalError::NoSuchFolder));
    assert_eq!(
        vault.save(Some("not-an-item"), &login("x", "y")),
        Err(LocalError::NoSuchItem)
    );
    let as_note = ItemDraft {
        note: true,
        name: "Mail".into(),
        ..ItemDraft::default()
    };
    assert!(matches!(
        vault.save(Some(&id), &as_note),
        Err(LocalError::Core(crate::Error::Refused(_)))
    ));
    let mut reserved = login("Mail", "pw-1");
    reserved.fields[0].name = "keykeeper.mine".into();
    assert!(matches!(
        vault.save(Some(&id), &reserved),
        Err(LocalError::Core(crate::Error::Refused(_)))
    ));
    assert_eq!(
        fs::read(sandbox.vault_dir(vault.id()).join("vault")).unwrap(),
        file,
        "nothing was saved"
    );
}

/// The vectors' vault, in a folder of a sandbox's own, opened with its key:
/// an item of each of the eight kinds.
pub(super) fn vectors_vault(case: &str) -> (Sandbox, Local, LocalVault) {
    let sandbox = Sandbox::new();
    let local = Local::in_app_folder(&sandbox.app());
    let id = FolderId::parse("0123456789abcdef0123456789abcdef").unwrap();
    let dir = sandbox.vault_dir(&id);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("vault"), b64(&vectors()[case]["file"])).unwrap();
    let key_of = if case == "laterVersion" {
        "saves"
    } else {
        case
    };
    let key = SymmetricKey::from_bytes(&b64(&vectors()[key_of]["userKey"])).unwrap();
    let mut vault = LocalVault::locked(&local, id);
    vault.unlock_with_key(&key).unwrap();
    (sandbox, local, vault)
}

#[test]
fn kinds_the_app_doesnt_edit_say_so_and_a_kind_it_doesnt_know_says_a_newer_app_made_it() {
    let (_sandbox, _local, mut vault) = vectors_vault("vault");
    let opened = vault.vault().unwrap();
    assert!(opened.damaged.is_empty());
    let ids: Vec<(String, ItemKind)> = opened
        .items
        .iter()
        .map(|i| (i.id.clone(), i.kind))
        .collect();
    assert_eq!(ids.len(), 10);
    for (id, kind) in ids {
        if matches!(
            kind,
            ItemKind::SshKey
                | ItemKind::BankAccount
                | ItemKind::DriversLicense
                | ItemKind::Passport
        ) {
            assert_eq!(
                vault.save(Some(&id), &ItemDraft::default()),
                Err(LocalError::CantEditKind),
                "{kind:?}"
            );
        }
    }
    let (_sandbox, _local, mut later) = vectors_vault("laterVersion");
    let unknown = text(&vectors()["laterVersion"]["unknownKind"]);
    assert_eq!(
        later.vault().unwrap().item(unknown).unwrap().kind,
        ItemKind::Other(99)
    );
    assert_eq!(
        later.save(Some(unknown), &ItemDraft::default()),
        Err(LocalError::NewerKind)
    );
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap()
}

#[test]
fn folders_are_made_renamed_and_deleted_and_a_deleted_ones_items_stay_in_no_folder() {
    let (_sandbox, _local, mut vault) = made();
    assert_eq!(vault.create_folder("  "), Err(LocalError::FolderName));
    let work = vault.create_folder(" Work ").unwrap();
    let home = vault.create_folder("Home").unwrap();
    assert_eq!(vault.vault().unwrap().folders[&work], "Work");
    let mut draft = login("Mail", "pw-1");
    draft.folder_id = Some(work.clone());
    let mail = vault.save(None, &draft).unwrap();
    let mut other = login("Other", "pw-2");
    other.folder_id = Some(home.clone());
    let other = vault.save(None, &other).unwrap();
    vault.rename_folder(&work, "Office").unwrap();
    assert_eq!(vault.vault().unwrap().folders[&work], "Office");
    assert_eq!(
        vault.rename_folder("not-a-folder", "x"),
        Err(LocalError::NoSuchFolder)
    );
    vault.delete_folder(&work).unwrap();
    assert_eq!(vault.delete_folder(&work), Err(LocalError::NoSuchFolder));
    vault.lock();
    vault.unlock(&typed("composed")).unwrap();
    let opened = vault.vault().unwrap();
    assert!(!opened.folders.contains_key(&work));
    assert_eq!(opened.item(&mail).unwrap().folder_id, None);
    assert_eq!(
        opened.item(&other).unwrap().folder_id.as_deref(),
        Some(home.as_str())
    );
    let body: Value = serde_json::from_str(vault.body_text().unwrap()).unwrap();
    let removed = body["removed"].as_array().unwrap();
    assert_eq!(removed.len(), 1);
    assert_eq!(removed[0]["id"], work.as_str());
    assert!(removed[0]["date"].is_string());
}

/// A vault made under the vectors' password, with a login, a note, and a
/// folder, then locked: what the new-password runs start from.
fn template_with_items() -> (Sandbox, FolderId, SymmetricKey) {
    let (sandbox, _local, mut vault) = made();
    let folder = vault.create_folder("Home").unwrap();
    let mut draft = login("Mail", "pw-1");
    draft.folder_id = Some(folder);
    let id = vault.save(None, &draft).unwrap();
    vault
        .save(Some(&id), &{
            let mut edit = login("Mail", "pw-2");
            edit.folder_id = vault.vault().unwrap().item(&id).unwrap().folder_id.clone();
            edit
        })
        .unwrap();
    vault
        .save(
            None,
            &ItemDraft {
                note: true,
                name: "Note".into(),
                notes: Some(Zeroizing::new("a note".into())),
                ..ItemDraft::default()
            },
        )
        .unwrap();
    let key = vault.user_key().unwrap().clone();
    let id = vault.id().clone();
    vault.lock();
    (sandbox, id, key)
}

fn ready_copy(template: &Sandbox, id: &FolderId) -> Ready {
    let sandbox = Sandbox::new();
    copy_tree(&template.app(), &sandbox.app());
    let local = Local::in_app_folder(&sandbox.app());
    Ready {
        sandbox,
        local,
        id: Some(id.clone()),
        kept: None,
    }
}

/// What's on the disk after a new master password stopped, failed, or
/// finished: the vault opens with the old key or with the new password,
/// never neither; if it's the new one, no value in it is under the old key,
/// and once it's opened no previous copy is under the old password. Then
/// the next save works.
fn after_a_new_password(case: &Ready, what: &str, old_key: &SymmetricKey) {
    let id = case.id.clone().unwrap();
    let mut vault = LocalVault::locked(&case.local, id.clone());
    match vault.unlock_with_key(old_key) {
        Ok(()) => {}
        Err(LocalError::File(FileError::Changed)) => {
            vault
                .unlock(NEW_COMPOSED.as_bytes())
                .unwrap_or_else(|e| panic!("{what}: neither opens it: {e:?}"));
            let new_key = vault.user_key().unwrap().clone();
            for text in strings(vault.body_text().unwrap()) {
                assert!(
                    opens(&text, &new_key) && !opens(&text, old_key),
                    "{what}: {text}"
                );
            }
            let dir = case.sandbox.vault_dir(&id);
            let ours = read_header(fs::File::open(dir.join("vault")).unwrap())
                .unwrap()
                .header
                .key;
            for copy in PreviousCopy::ALL {
                if let Ok(file) = fs::read(dir.join(copy.name())) {
                    let header = read_header(Cursor::new(file)).unwrap().header;
                    assert_eq!(
                        header.key, ours,
                        "{what}: {copy:?} is under the old password"
                    );
                }
            }
        }
        Err(error) => panic!("{what}: {error:?}"),
    }
    let names: Vec<String> = vault
        .vault()
        .unwrap()
        .items
        .iter()
        .map(|item| item.name.clone())
        .collect();
    assert_eq!(names, ["Mail", "Note"], "{what}");
    vault
        .save(None, &login("Next", "pw-3"))
        .unwrap_or_else(|e| panic!("{what}: the next save: {e:?}"));
    let dir = case.sandbox.vault_dir(&id);
    assert!(!dir.join("vault.partial").exists(), "{what}");
}

#[test]
fn a_new_master_password_stopped_anywhere_opens_with_the_old_one_or_the_new_one_and_never_leaves_the_old_key(
) {
    let (template, id, old_key) = template_with_items();
    let act = |case: &mut Ready| {
        let mut vault = LocalVault::locked(&case.local, id.clone());
        vault
            .unlock_with_key(&old_key)
            .map_err(|_| KeepError::Busy)?;
        vault
            .change_password(&typed("decomposed"), NEW_DECOMPOSED.as_bytes())
            .map(|_| ())
            .map_err(|_| KeepError::Busy)
    };
    let stops = every_stop(
        Plan::default,
        || ready_copy(&template, &id),
        act,
        |case, what| after_a_new_password(case, what, &old_key),
    );
    println!("a local vault's new master password: {stops} stops");
    assert!(stops >= 30, "{stops}");
}

#[test]
fn copies_a_stopped_new_password_left_are_deleted_at_the_next_opening_and_never_by_an_old_key() {
    let (template, id, old_key) = template_with_items();
    // The plain run, to find the step.
    let mut case = ready_copy(&template, &id);
    let (answer, run) = layer::run(Plan::default(), || {
        let mut vault = LocalVault::locked(&case.local, id.clone());
        vault.unlock_with_key(&old_key).unwrap();
        vault.change_password(&typed("composed"), NEW_COMPOSED.as_bytes())
    });
    answer.unwrap();
    let first_delete = run
        .seen
        .iter()
        .position(|(op, path)| *op == Op::Delete && path.ends_with("previous-1"))
        .expect("a new password deletes the previous copies");
    // Stopped there, on a fresh copy, with another process holding the old
    // key from before.
    case = ready_copy(&template, &id);
    let Opening::Whole(mut whole) = case.local.open(&id).unwrap() else {
        panic!("not whole")
    };
    let (old_kept, _) = whole.open_with_key(&old_key).unwrap();
    drop(whole);
    let (_, stopped) = layer::run(
        Plan {
            stop: Some((first_delete, When::Before)),
            ..Plan::default()
        },
        || {
            let mut vault = LocalVault::locked(&case.local, id.clone());
            vault.unlock_with_key(&old_key).unwrap();
            vault.change_password(&typed("composed"), NEW_COMPOSED.as_bytes())
        },
    );
    assert!(stopped.stopped);
    let dir = case.sandbox.vault_dir(&id);
    let key_of = |name: &str| {
        fs::read(dir.join(name))
            .ok()
            .map(|file| read_header(Cursor::new(file)).unwrap().header.key)
    };
    let new_key = key_of("vault").unwrap();
    let old_copies: Vec<PreviousCopy> = PreviousCopy::ALL
        .into_iter()
        .filter(|copy| key_of(copy.name()).is_some_and(|key| key != new_key))
        .collect();
    assert_eq!(
        old_copies,
        PreviousCopy::ALL,
        "all three are under the old password"
    );
    // A damaged vault kept beside them stays, whatever it's under.
    fs::write(
        dir.join("damaged-1"),
        fs::read(dir.join("previous-3")).unwrap(),
    )
    .unwrap();
    // The process with the old key can't delete them: `vault` isn't its.
    assert_eq!(old_kept.finish_new_password().unwrap(), None);
    assert!(PreviousCopy::ALL
        .iter()
        .all(|copy| key_of(copy.name()).is_some()));
    let mut stale = LocalVault::locked(&case.local, id.clone());
    assert_eq!(
        stale.unlock_with_key(&old_key),
        Err(LocalError::File(FileError::Changed))
    );
    // Nor while another holds the lock.
    let lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(dir.join("lock"))
        .unwrap();
    lock.try_lock().unwrap();
    let mut held = LocalVault::locked(&case.local, id.clone());
    held.unlock(NEW_COMPOSED.as_bytes()).unwrap();
    assert!(PreviousCopy::ALL
        .iter()
        .all(|copy| key_of(copy.name()).is_some()));
    drop(lock);
    // The next opening deletes them.
    held.lock();
    held.unlock(NEW_DECOMPOSED.as_bytes()).unwrap();
    assert_eq!(held.old_copies(), &[] as &[PreviousCopy]);
    for copy in PreviousCopy::ALL {
        assert_eq!(key_of(copy.name()), None, "{copy:?}");
    }
    assert!(dir.join("damaged-1").exists());
    // Saves from then on keep copies under the new password, which the
    // process with the old key never touches.
    held.save(None, &login("After", "pw")).unwrap();
    held.save(None, &login("After 2", "pw")).unwrap();
    assert_eq!(key_of("previous-1"), key_of("vault"));
    assert_eq!(key_of("previous-2"), key_of("vault"));
    assert_eq!(old_kept.finish_new_password().unwrap(), None);
    assert!(key_of("previous-1").is_some() && key_of("previous-2").is_some());
}

#[test]
fn a_new_master_password_the_disk_didnt_confirm_is_the_one_in_use_and_its_old_copies_go_later() {
    let (template, id, old_key) = template_with_items();
    let unlocked = |case: &Ready| {
        let mut vault = LocalVault::locked(&case.local, id.clone());
        vault.unlock_with_key(&old_key).unwrap();
        vault
    };
    // The plain run, to find step 13: the folder's flush after the rename
    // into place, where a save stops being confirmed.
    let plain_case = ready_copy(&template, &id);
    let mut plain = unlocked(&plain_case);
    let (answer, run) = layer::run(Plan::default(), || {
        plain.change_password(&typed("composed"), NEW_COMPOSED.as_bytes())
    });
    answer.unwrap();
    let into_place = run
        .seen
        .iter()
        .position(|(op, path)| *op == Op::Rename && path.ends_with("vault"))
        .unwrap();
    let step_13 = run
        .seen
        .iter()
        .enumerate()
        .skip(into_place)
        .find(|(_, (op, _))| *op == Op::FlushFolder)
        .map(|(at, _)| at)
        .unwrap();
    let case = ready_copy(&template, &id);
    let mut vault = unlocked(&case);
    let (answer, _) = layer::run(
        Plan {
            fail: Some((step_13, Fault::Broken)),
            ..Plan::default()
        },
        || vault.change_password(&typed("composed"), NEW_COMPOSED.as_bytes()),
    );
    let refused = answer.unwrap_err();
    assert_eq!(refused, LocalError::NotConfirmed { new_password: true });
    assert!(refused
        .to_string()
        .contains("new master password is the one in use"));
    // It's the one in use: the vault saves, under it.
    vault
        .check_master_password(NEW_DECOMPOSED.as_bytes())
        .unwrap();
    vault.save(None, &login("After", "pw")).unwrap();
    vault.lock();
    vault.unlock(NEW_COMPOSED.as_bytes()).unwrap();
    let opened = vault.vault().unwrap();
    assert!(opened.damaged.is_empty());
    let names: Vec<&str> = opened.items.iter().map(|i| i.name.as_str()).collect();
    assert_eq!(names, ["After", "Mail", "Note"]);
    // The copies under the old one are gone once it opens again.
    let dir = case.sandbox.vault_dir(&id);
    let ours = read_header(fs::File::open(dir.join("vault")).unwrap())
        .unwrap()
        .header
        .key;
    for copy in PreviousCopy::ALL {
        if let Ok(file) = fs::read(dir.join(copy.name())) {
            assert_eq!(
                read_header(Cursor::new(file)).unwrap().header.key,
                ours,
                "{copy:?}"
            );
        }
    }
}

#[test]
fn opening_never_deletes_a_previous_copy_under_its_own_password() {
    let (sandbox, _local, mut vault) = made();
    for n in 0..4 {
        vault
            .save(None, &login(&format!("Item {n}"), "pw"))
            .unwrap();
    }
    vault.lock();
    vault.unlock(&typed("composed")).unwrap();
    let dir = sandbox.vault_dir(vault.id());
    for copy in PreviousCopy::ALL {
        assert!(dir.join(copy.name()).exists(), "{copy:?}");
    }
}

#[test]
fn an_item_that_cant_be_read_or_names_an_organization_is_damaged_and_the_rest_open() {
    let (_sandbox, _local, mut vault) = made();
    let key = vault.user_key().unwrap().clone();
    let name = Value::from(key.encrypt_str("In an organization").to_string());
    for (id, text) in [
        ("bad", r#"{"id":"bad","type":"one"}"#.to_owned()),
        (
            "org",
            format!(
                r#"{{"id":"org","organizationId":"o","type":2,"name":{name},"secureNote":{{"type":0}}}}"#
            ),
        ),
    ] {
        vault
            .commit_for_tests(&Change::of(Step {
                list: List::Items,
                id: id.into(),
                was: None,
                now: Some(text),
            }))
            .unwrap();
    }
    vault.save(None, &login("Fine", "pw")).unwrap();
    let opened = vault.vault().unwrap();
    let mut damaged: Vec<&str> = opened.damaged.iter().map(|d| d.id.as_str()).collect();
    damaged.sort_unstable();
    assert_eq!(damaged, ["bad", "org"]);
    assert_eq!(opened.items.len(), 1);
    // Premium's features (choice 9), and no RSA key or organization.
    assert!(opened.premium);
    assert!(opened.public_key_der().is_none() && !opened.in_an_organization());
}

/// Step 13 of a run's save: the folder's flush after the rename into
/// place, where a save stops being confirmed.
fn step_13(run: &Run) -> usize {
    let into_place = run
        .seen
        .iter()
        .position(|(op, path)| *op == Op::Rename && path.ends_with("vault"))
        .unwrap();
    run.seen
        .iter()
        .enumerate()
        .skip(into_place)
        .find(|(_, (op, _))| *op == Op::FlushFolder)
        .map(|(at, _)| at)
        .unwrap()
}

#[test]
fn a_save_the_disk_didnt_confirm_stays_in_memory_and_the_next_save_has_it() {
    let (template, id, key) = template_with_items();
    let unlocked = |case: &Ready| {
        let mut vault = LocalVault::locked(&case.local, id.clone());
        vault.unlock_with_key(&key).unwrap();
        vault
    };
    let plain_case = ready_copy(&template, &id);
    let mut plain = unlocked(&plain_case);
    let (answer, run) = layer::run(Plan::default(), || {
        plain.save(None, &login("Unconfirmed", "pw"))
    });
    answer.unwrap();
    let case = ready_copy(&template, &id);
    let mut vault = unlocked(&case);
    let (answer, _) = layer::run(
        Plan {
            fail: Some((step_13(&run), Fault::Broken)),
            ..Plan::default()
        },
        || vault.save(None, &login("Unconfirmed", "pw")),
    );
    assert_eq!(
        answer,
        Err(LocalError::NotConfirmed {
            new_password: false
        })
    );
    vault.save(None, &login("Next", "pw")).unwrap();
    let again = unlocked(&case);
    let names: Vec<&str> = again
        .vault()
        .unwrap()
        .items
        .iter()
        .map(|item| item.name.as_str())
        .collect();
    assert_eq!(names, ["Mail", "Next", "Note", "Unconfirmed"]);
}

/// What a new master password stopped just before step 15 leaves: `vault`
/// under the new password, and the three previous copies under the old.
fn stopped_before_step_15(template: &Sandbox, id: &FolderId, old_key: &SymmetricKey) -> Ready {
    let change = |case: &Ready| {
        let mut vault = LocalVault::locked(&case.local, id.clone());
        vault.unlock_with_key(old_key).unwrap();
        vault.change_password(&typed("composed"), NEW_COMPOSED.as_bytes())
    };
    let plain = ready_copy(template, id);
    let (answer, run) = layer::run(Plan::default(), || change(&plain));
    answer.unwrap();
    let first_delete = run
        .seen
        .iter()
        .position(|(op, path)| *op == Op::Delete && path.ends_with("previous-1"))
        .unwrap();
    let case = ready_copy(template, id);
    let (_, stopped) = layer::run(
        Plan {
            stop: Some((first_delete, When::Before)),
            ..Plan::default()
        },
        || change(&case),
    );
    assert!(stopped.stopped);
    case
}

/// How many previous copies aren't under `vault`'s password.
fn old_copies(case: &Ready, id: &FolderId) -> usize {
    let dir = case.sandbox.vault_dir(id);
    let key_of = |name: &str| {
        fs::read(dir.join(name))
            .ok()
            .and_then(|file| read_header(Cursor::new(file)).ok())
            .map(|read| read.header.key)
    };
    let ours = key_of("vault").unwrap();
    PreviousCopy::ALL
        .into_iter()
        .filter(|copy| key_of(copy.name()).is_some_and(|key| key != ours))
        .count()
}

/// `vault`'s header with a space after its JSON and its checksum put right,
/// around the same MAC.
fn header_changed_around_its_mac(file: &[u8]) -> Vec<u8> {
    let length = u32::from_be_bytes(file[12..16].try_into().unwrap()) as usize;
    let mut out = file[..12].to_vec();
    out.extend_from_slice(&u32::try_from(length + 1).unwrap().to_be_bytes());
    out.extend_from_slice(&file[16..16 + length]);
    out.push(b' ');
    let checksum = Sha256::digest(&out);
    out.extend_from_slice(&checksum);
    out.extend_from_slice(&file[16 + length + 32..16 + length + 64]);
    out.extend_from_slice(&file[16 + length + 64..]);
    out
}

#[test]
fn copies_are_deleted_only_while_vault_is_the_file_this_process_opened_or_saved() {
    let (template, id, old_key) = template_with_items();
    let case = stopped_before_step_15(&template, &id, &old_key);
    let kept = || match case.local.open(&id).unwrap() {
        Opening::Whole(mut whole) => whole
            .open(&MasterPassword::for_opening(NEW_COMPOSED.as_bytes()).unwrap())
            .unwrap(),
        other => panic!("{other:?}"),
    };
    assert_eq!(old_copies(&case, &id), 3);
    // Saved by another since, under the same key: not this one's.
    let (a, _) = kept();
    let (mut b, body) = kept();
    b.save(&body).unwrap();
    assert_eq!(old_copies(&case, &id), 2);
    assert_eq!(a.finish_new_password().unwrap(), None);
    assert_eq!(old_copies(&case, &id), 2);
    // Its header changed around the same MAC, the checksum put right.
    let (c, _) = kept();
    let path = case.sandbox.vault_dir(&id).join("vault");
    let file = fs::read(&path).unwrap();
    fs::write(&path, header_changed_around_its_mac(&file)).unwrap();
    assert_eq!(c.finish_new_password().unwrap(), None);
    assert_eq!(old_copies(&case, &id), 2);
    // As it was, it's this one's, and they go.
    fs::write(&path, &file).unwrap();
    assert_eq!(c.finish_new_password().unwrap(), Some(Vec::new()));
    assert_eq!(old_copies(&case, &id), 0);
}

#[test]
fn a_copy_whose_header_cant_be_read_is_left_and_copies_a_failed_flush_may_not_have_deleted_are_said(
) {
    let (template, id, old_key) = template_with_items();
    let unlock = |case: &Ready| {
        let mut vault = LocalVault::locked(&case.local, id.clone());
        vault
            .unlock(NEW_COMPOSED.as_bytes())
            .map(|()| vault.old_copies().to_vec())
    };
    // A copy that isn't whole is left.
    let case = stopped_before_step_15(&template, &id, &old_key);
    let damaged = case.sandbox.vault_dir(&id).join("previous-3");
    fs::write(&damaged, b"KKVAULT\0 not whole").unwrap();
    assert_eq!(unlock(&case).unwrap(), vec![]);
    assert!(damaged.exists());
    assert_eq!(old_copies(&case, &id), 0);
    // The folder's flush after the deletions fails: each may still be
    // there, as far as anyone can tell, so each is said.
    let plain = stopped_before_step_15(&template, &id, &old_key);
    let (answer, run) = layer::run(Plan::default(), || unlock(&plain));
    assert_eq!(answer.unwrap(), vec![]);
    let flush = run
        .seen
        .iter()
        .rposition(|(op, _)| *op == Op::FlushFolder)
        .unwrap();
    let case = stopped_before_step_15(&template, &id, &old_key);
    let (answer, _) = layer::run(
        Plan {
            fail: Some((flush, Fault::Broken)),
            ..Plan::default()
        },
        || unlock(&case),
    );
    assert_eq!(answer.unwrap(), PreviousCopy::ALL.to_vec());
}

/// A vault with three saves after it was made (Mail, Bank, then Card),
/// locked, its `vault` with a byte changed: the newest previous copy is
/// `previous-1`, with Mail and Bank. Its folder, and the damaged file.
fn damaged_with_copies() -> (Sandbox, Local, LocalVault, std::path::PathBuf, Vec<u8>) {
    let (sandbox, local, mut vault) = made();
    for name in ["Mail", "Bank", "Card"] {
        vault.save(None, &login(name, "pw")).unwrap();
    }
    vault.lock();
    let dir = sandbox.vault_dir(vault.id());
    let mut damaged = fs::read(dir.join("vault")).unwrap();
    let last = damaged.len() - 1;
    damaged[last] ^= 1;
    fs::write(dir.join("vault"), &damaged).unwrap();
    (sandbox, local, vault, dir, damaged)
}

/// The names of an open vault's items, in order.
fn item_names(vault: &LocalVault) -> Vec<String> {
    let mut names: Vec<String> = vault
        .vault()
        .unwrap()
        .items
        .iter()
        .map(|item| item.name.clone())
        .collect();
    names.sort();
    names
}

/// "Choosing a previous copy" (DESIGN.md in the meta repo, "Saving without
/// losing it"), from the bridge's call: a vault that doesn't open says so
/// with its newest whole copy and that copy's date, and once that's chosen
/// the copy is `vault`, the damaged file is `damaged-1`, and the vault opens
/// with the copy's master password and saves again. Asked again while
/// `vault` is whole, nothing changes.
#[test]
fn a_vault_that_doesnt_open_puts_back_its_newest_whole_copy_once_chosen_and_keeps_the_damaged_file()
{
    let (_sandbox, _local, mut vault, dir, damaged) = damaged_with_copies();
    let one = fs::read(dir.join("previous-1")).unwrap();
    let date = fs::metadata(dir.join("previous-1"))
        .unwrap()
        .modified()
        .unwrap();
    let refused = vault.unlock(&typed("composed")).unwrap_err();
    let LocalError::NotWhole {
        why: Some(FileError::Damaged),
        previous: Some(offered),
    } = &refused
    else {
        panic!("{refused:?}")
    };
    assert_eq!(
        (offered.copy, offered.saved, offered.date),
        (PreviousCopy::One, 3, date)
    );
    assert_eq!(
        refused.to_string(),
        "This vault's file is damaged or missing. PassBundle can open its newest earlier copy instead."
    );
    let (chosen, kept_as) = vault.use_previous().unwrap();
    assert_eq!(chosen, *offered);
    assert_eq!(kept_as.as_deref(), Some("damaged-1"));
    assert_eq!(fs::read(dir.join("damaged-1")).unwrap(), damaged);
    assert_eq!(fs::read(dir.join("vault")).unwrap(), one);
    assert!(!vault.is_unlocked(), "it opens with its master password");
    vault.unlock(&typed("decomposed")).unwrap();
    assert_eq!(item_names(&vault), ["Bank", "Mail"]);
    vault.save(None, &login("After", "pw")).unwrap();
    // Whole now: asked again, nothing changes, and it says why.
    let before = snapshot(&dir);
    assert_eq!(vault.use_previous(), Err(LocalError::NotDamaged));
    vault.lock();
    assert_eq!(vault.use_previous(), Err(LocalError::NotDamaged));
    assert_eq!(snapshot(&dir), before);
    // Damaged again: the next damaged file is kept as damaged-2, and the
    // first stays as it was.
    let mut again = fs::read(dir.join("vault")).unwrap();
    let last = again.len() - 1;
    again[last] ^= 1;
    fs::write(dir.join("vault"), &again).unwrap();
    assert_eq!(
        vault.use_previous().unwrap().1.as_deref(),
        Some("damaged-2")
    );
    assert_eq!(fs::read(dir.join("damaged-1")).unwrap(), damaged);
    assert_eq!(fs::read(dir.join("damaged-2")).unwrap(), again);
    vault.unlock(&typed("composed")).unwrap();
    assert_eq!(item_names(&vault), ["Bank", "Mail"]);
}

/// Only the newest copy that's whole is ever put back, never an older one
/// in its place: with `previous-1` cut short, `previous-2` (Mail) is the one
/// offered and the one put back, and `previous-3` (the empty vault) never
/// is. With no `vault` at all, the same, and nothing is kept as damaged.
#[test]
fn only_the_newest_whole_copy_is_put_back() {
    let (_sandbox, _local, mut vault, dir, _) = damaged_with_copies();
    let one = fs::read(dir.join("previous-1")).unwrap();
    fs::write(dir.join("previous-1"), &one[..one.len() - 1]).unwrap();
    let two = fs::read(dir.join("previous-2")).unwrap();
    let Err(LocalError::NotWhole {
        previous: Some(offered),
        ..
    }) = vault.unlock(&typed("composed"))
    else {
        panic!()
    };
    assert_eq!(offered.copy, PreviousCopy::Two);
    let (chosen, _) = vault.use_previous().unwrap();
    assert_eq!(chosen.copy, PreviousCopy::Two);
    assert_eq!(fs::read(dir.join("vault")).unwrap(), two);
    vault.unlock(&typed("composed")).unwrap();
    assert_eq!(item_names(&vault), ["Mail"]);

    let (_sandbox, _local, mut vault, dir, _) = damaged_with_copies();
    fs::remove_file(dir.join("vault")).unwrap();
    let one = fs::read(dir.join("previous-1")).unwrap();
    assert!(matches!(
        vault.unlock(&typed("composed")),
        Err(LocalError::NotWhole {
            why: None,
            previous: Some(_)
        })
    ));
    assert_eq!(vault.use_previous().unwrap().1, None, "nothing to keep");
    assert_eq!(fs::read(dir.join("vault")).unwrap(), one);
    assert!(!dir.join("damaged-1").exists());
}

/// With no previous copy that's whole, nothing is offered, and asking puts
/// nothing back: the words say to restore a backup, and the folder stays as
/// it was.
#[test]
fn with_no_whole_copy_nothing_is_offered_or_put_back() {
    // Made and never saved again: no previous copy at all.
    let (sandbox, _local, mut vault) = made();
    vault.lock();
    let dir = sandbox.vault_dir(vault.id());
    let mut file = fs::read(dir.join("vault")).unwrap();
    file.truncate(file.len() - 1);
    fs::write(dir.join("vault"), &file).unwrap();
    // And one whose copies are all cut short.
    let (_other, _local, mut cut, cut_dir, _) = damaged_with_copies();
    for name in ["previous-1", "previous-2", "previous-3"] {
        let file = fs::read(cut_dir.join(name)).unwrap();
        fs::write(cut_dir.join(name), &file[..file.len() / 2]).unwrap();
    }
    for (vault, dir) in [(&mut vault, &dir), (&mut cut, &cut_dir)] {
        let refused = vault.unlock(&typed("composed")).unwrap_err();
        assert!(
            matches!(
                refused,
                LocalError::NotWhole {
                    why: Some(_),
                    previous: None
                }
            ),
            "{refused:?}"
        );
        assert_eq!(
            refused.to_string(),
            "This vault's file is damaged or missing, and there's no earlier copy of it here. Restore a backup of it."
        );
        let before = snapshot(dir);
        let asked = vault.use_previous().unwrap_err();
        assert!(
            matches!(
                asked,
                LocalError::NotWhole {
                    why: Some(_),
                    previous: None
                }
            ),
            "{asked:?}"
        );
        assert_eq!(snapshot(dir), before);
    }
}

/// A `vault` a newer PassBundle saved (its version isn't 1) isn't damage:
/// it says to update PassBundle, offers no earlier copy, and never has one
/// put back in its place, which would hide what the newer one saved.
#[test]
fn a_vault_a_newer_passbundle_saved_offers_no_earlier_copy_and_none_is_put_back() {
    let (_sandbox, _local, mut vault, dir, _) = damaged_with_copies();
    let mut newer = fs::read(dir.join("previous-1")).unwrap();
    newer[8..12].copy_from_slice(&2u32.to_be_bytes());
    fs::write(dir.join("vault"), &newer).unwrap();
    let refused = vault.unlock(&typed("composed")).unwrap_err();
    assert_eq!(
        refused,
        LocalError::NotWhole {
            why: Some(FileError::NewerApp),
            previous: None
        }
    );
    assert_eq!(
        refused.to_string(),
        "A newer version of PassBundle saved this vault. Update PassBundle, then open it."
    );
    let before = snapshot(&dir);
    assert_eq!(vault.use_previous(), Err(refused));
    assert_eq!(snapshot(&dir), before);
}
