//! A local vault's website icons (vault/icons.rs): its own setting over the
//! device's, which sites are due, and what they answered kept inside its
//! body, encrypted, in one save, for a month. Nothing here asks a site:
//! site_icons.rs has that, against stand-ins.

use std::fs;

use serde_json::Value;

use super::super::read::read_header;
use super::super::*;
use super::saving::Sandbox;
use super::vault::{login, made, strings, typed};
use crate::crypto::EncString;
use crate::export::Format;
use crate::import::{self, Read};
use crate::picked_icon::{self, PickedIcon};
use crate::site_icons::{Fetched, KEPT_FOR_MS};
use crate::vault::ItemDraft;

/// A small PNG, as the core would have drawn it.
fn png() -> Vec<u8> {
    let mut pixmap = resvg::tiny_skia::Pixmap::new(4, 4).unwrap();
    pixmap.fill(resvg::tiny_skia::Color::from_rgba8(200, 30, 30, 255));
    pixmap.encode_png().unwrap()
}

/// How many times the vault's file has been saved.
fn saves(sandbox: &Sandbox, vault: &LocalVault) -> u64 {
    let file = fs::File::open(sandbox.vault_dir(vault.id()).join("vault")).unwrap();
    read_header(file).unwrap().header.saved()
}

/// A vault with logins at three sites, one only in the trash, and a note.
fn with_logins() -> (Sandbox, Local, LocalVault) {
    let (sandbox, local, mut vault) = made();
    for (name, uri) in [
        ("Mail", "https://mail.example.test/login"),
        ("Shop", "http://shop.example.test:8080/"),
        ("Router", "http://192.168.1.1/"),
        ("Bare", "bank.example.test"),
    ] {
        let mut draft = login(name, "pw");
        draft.uris = vec![uri.to_owned()];
        vault.save(None, &draft).unwrap();
    }
    let mut gone = login("Gone", "pw");
    gone.uris = vec!["https://gone.example.test".to_owned()];
    let gone = vault.save(None, &gone).unwrap();
    vault.trash(&gone).unwrap();
    (sandbox, local, vault)
}

#[test]
fn its_own_setting_is_the_devices_until_chosen() {
    let (_sandbox, local, vault) = made();
    assert_eq!(vault.icon_setting(), IconSetting::Device);
    // Off at first, as the device's is.
    assert!(!IconSetting::Device.on(false));
    assert!(IconSetting::Device.on(true));
    for (setting, device, on) in [
        (IconSetting::On, false, true),
        (IconSetting::On, true, true),
        (IconSetting::Off, true, false),
        (IconSetting::Off, false, false),
    ] {
        vault.set_icon_setting(setting).unwrap();
        assert_eq!(vault.icon_setting(), setting);
        assert_eq!(vault.icon_setting().on(device), on);
    }
    // Kept in its folder, beside its other choices, not in its file: a
    // vault held again reads it.
    let again = LocalVault::locked(&local, vault.id().clone());
    assert_eq!(again.icon_setting(), IconSetting::Off);
    for name in ["device", "on", "off"] {
        assert_eq!(IconSetting::parse(name).unwrap().name(), name);
    }
    assert_eq!(IconSetting::parse("yes"), None);
}

#[test]
fn only_http_and_https_logins_out_of_the_trash_are_due() {
    let (_sandbox, _local, mut vault) = with_logins();
    let (_, due) = vault.sites_due(1_000).unwrap();
    let hosts: Vec<(&str, bool, Option<u16>)> = due
        .iter()
        .map(|s| (s.host.as_str(), s.https, s.port))
        .collect();
    assert_eq!(
        hosts,
        [
            ("mail.example.test", true, None),
            ("shop.example.test", false, Some(8080)),
        ]
    );
    vault.lock();
    assert!(vault.sites_due(1_000).is_none());
}

#[test]
fn what_sites_answered_is_kept_encrypted_in_the_vault_in_one_save_for_a_month() {
    let (sandbox, local, mut vault) = with_logins();
    let now = 1_800_000_000_000u64;
    let (opening, due) = vault.sites_due(now).unwrap();
    assert_eq!(due.len(), 2);
    let before = saves(&sandbox, &vault);
    let icon = png();
    let kept = vault
        .keep_site_icons(
            opening,
            vec![
                ("mail.example.test".into(), Fetched::Icon(icon.clone())),
                ("shop.example.test".into(), Fetched::None),
            ],
            now,
        )
        .unwrap();
    assert_eq!(kept, 2);
    // One save for both.
    assert_eq!(saves(&sandbox, &vault), before + 1);
    assert_eq!(
        vault.kept_site_icon("mail.example.test"),
        Some(icon.clone())
    );
    assert_eq!(vault.kept_site_icon("shop.example.test"), None);

    // In the body, `icons` is one type 2 string under the user key: no host
    // or picture shows without it.
    let body = vault.body_text().unwrap().to_owned();
    let parsed: Value = serde_json::from_str(&body).unwrap();
    let stored = parsed["icons"].as_str().unwrap();
    assert!(strings(&body).iter().any(|s| s == stored));
    assert!(!body.contains("mail.example.test"));
    let opened = EncString::parse(stored)
        .unwrap()
        .decrypt_string(vault.user_key().unwrap())
        .unwrap();
    assert!(opened.contains("mail.example.test"));

    // Nothing is due until a month has gone by.
    assert!(vault.sites_due(now + 60_000).unwrap().1.is_empty());
    let (_, later) = vault.sites_due(now + KEPT_FOR_MS + 1).unwrap();
    assert_eq!(later.len(), 2);

    // It opens again, with its master password, and the icons are there.
    vault.lock();
    let mut again = LocalVault::locked(&local, vault.id().clone());
    again.unlock(&typed("composed")).unwrap();
    assert_eq!(again.kept_site_icon("mail.example.test"), Some(icon));
    assert!(again.sites_due(now + 60_000).unwrap().1.is_empty());
}

#[test]
fn nothing_new_is_no_save_and_an_old_opening_keeps_nothing() {
    let (sandbox, _local, mut vault) = with_logins();
    let now = 1_800_000_000_000u64;
    let (opening, _) = vault.sites_due(now).unwrap();
    let before = saves(&sandbox, &vault);
    // Sites that didn't answer at all keep nothing, and aren't a save.
    let kept = vault
        .keep_site_icons(
            opening,
            vec![("mail.example.test".into(), Fetched::NoAnswer)],
            now,
        )
        .unwrap();
    assert_eq!(kept, 0);
    assert_eq!(saves(&sandbox, &vault), before);
    // Locked and opened again since: what was asked then isn't kept.
    vault.lock();
    vault.unlock(&typed("composed")).unwrap();
    let kept = vault
        .keep_site_icons(
            opening,
            vec![("mail.example.test".into(), Fetched::Icon(png()))],
            now,
        )
        .unwrap();
    assert_eq!(kept, 0);
    assert_eq!(saves(&sandbox, &vault), before);
    assert_eq!(vault.kept_site_icon("mail.example.test"), None);
}

#[test]
fn a_new_master_password_encrypts_them_again_and_a_host_with_no_login_goes() {
    let (_sandbox, _local, mut vault) = with_logins();
    let now = 1_800_000_000_000u64;
    let (opening, _) = vault.sites_due(now).unwrap();
    vault
        .keep_site_icons(
            opening,
            vec![
                ("mail.example.test".into(), Fetched::Icon(png())),
                // No login names it: not kept.
                ("stray.example.test".into(), Fetched::Icon(png())),
            ],
            now,
        )
        .unwrap();
    assert!(vault.kept_site_icon("mail.example.test").is_some());
    assert!(vault.kept_site_icon("stray.example.test").is_none());
    vault
        .change_password(&typed("composed"), super::vault::NEW_COMPOSED.as_bytes())
        .unwrap();
    let body = vault.body_text().unwrap().to_owned();
    let parsed: Value = serde_json::from_str(&body).unwrap();
    let stored = parsed["icons"].as_str().unwrap();
    assert!(EncString::parse(stored)
        .unwrap()
        .decrypt_string(vault.user_key().unwrap())
        .is_ok());
    assert!(vault.kept_site_icon("mail.example.test").is_some());
}

#[test]
fn a_picked_icon_goes_with_its_login_through_edits_export_and_import() {
    let (sandbox, _local, mut vault) = made();
    let bank = PickedIcon::Symbol {
        symbol: "bank".into(),
        tone: "emerald".into(),
    };
    let mut draft = login("Bank", "pw");
    draft.icon = Some(Some(bank.clone()));
    let id = vault.save(None, &draft).unwrap();
    let icon_fields = |vault: &LocalVault| -> Vec<(bool, String)> {
        vault
            .vault()
            .unwrap()
            .item(&id)
            .unwrap()
            .fields
            .iter()
            .filter(|f| f.name == picked_icon::FIELD)
            .map(|f| (f.hidden, f.value.as_str().to_owned()))
            .collect()
    };
    // One hidden field, in exactly its form, and not one the editor shows.
    assert_eq!(
        icon_fields(&vault),
        [(
            true,
            r#"{"v":1,"symbol":"bank","tone":"emerald"}"#.to_owned()
        )]
    );
    let item = vault.vault().unwrap().item(&id).unwrap();
    assert_eq!(PickedIcon::of(item), Some(bank.clone()));
    let mut edit = ItemDraft::of(item);
    assert!(edit.fields.iter().all(|f| f.name != picked_icon::FIELD));

    // An edit that doesn't name it keeps it.
    edit.name = "Bank of Examples".into();
    vault.save(Some(&id), &edit).unwrap();
    assert_eq!(icon_fields(&vault).len(), 1);

    // Export, and our own import, keep it as it is.
    let path = sandbox.root().join("export.json");
    vault.confirm_export(&typed("composed")).unwrap();
    vault.export_to(Format::Json, &path, None).unwrap();
    let file = fs::read(&path).unwrap();
    let Read::Parsed(parsed) =
        import::read(import::Format::Json, &file, None, vault.vault().unwrap()).unwrap()
    else {
        panic!("not read");
    };
    assert_eq!(parsed.renamed, 0);
    let imported = parsed
        .items
        .iter()
        .find(|i| i.name == "Bank of Examples")
        .unwrap();
    let field = imported
        .fields
        .iter()
        .find(|f| f.name.as_deref() == Some(picked_icon::FIELD))
        .unwrap();
    assert_eq!(field.kind, 1);
    assert_eq!(
        field.value.as_deref().map(|v| v.as_str()),
        Some(r#"{"v":1,"symbol":"bank","tone":"emerald"}"#)
    );

    // A picture instead, then none.
    let picture = PickedIcon::Picture { png: png() };
    let mut edit = ItemDraft::of(vault.vault().unwrap().item(&id).unwrap());
    edit.icon = Some(Some(picture.clone()));
    vault.save(Some(&id), &edit).unwrap();
    assert_eq!(icon_fields(&vault).len(), 1);
    assert_eq!(
        PickedIcon::of(vault.vault().unwrap().item(&id).unwrap()),
        Some(picture)
    );
    let mut edit = ItemDraft::of(vault.vault().unwrap().item(&id).unwrap());
    edit.icon = Some(None);
    vault.save(Some(&id), &edit).unwrap();
    assert!(icon_fields(&vault).is_empty());

    // A note keeps no icon, whatever the editor sends.
    let mut note = ItemDraft {
        name: "Note".into(),
        note: true,
        ..ItemDraft::default()
    };
    note.icon = Some(Some(bank));
    let note = vault.save(None, &note).unwrap();
    assert!(vault
        .vault()
        .unwrap()
        .item(&note)
        .unwrap()
        .fields
        .iter()
        .all(|f| f.name != picked_icon::FIELD));
}
