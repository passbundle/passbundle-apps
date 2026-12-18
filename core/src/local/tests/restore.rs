//! Restoring a backup (restore.rs, vault/backups.rs, and `Accounts`; piece
//! 5), on real files in folders of the tests' own: backed up, then restored
//! on an empty device, and in place of a newer and an older vault here,
//! which is kept as a previous copy and under a name of its own that nothing
//! cleans up (D45); one cut off, one with a bad id, one that isn't a vault,
//! made by a newer app, or opened with the wrong password, each refused with
//! nothing here changed; "Replace" under another master password, the vault
//! here kept and restored from where it's kept, and over a vault that isn't
//! whole; and each stopped and failing at every step, leaving a whole vault
//! and never part of one under a kept name.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use super::super::disk::layer::{self, Fault, Plan, When};
use super::super::*;
use super::saving::{body_of, copy_tree, open_kept, snapshot, text_with, Sandbox, Snapshot};
use super::vault::{login, typed, NEW_COMPOSED};
use super::{b64, file_of, vectors};
use crate::accounts::Accounts;
use crate::secrets::MemorySecretStore;

/// The app on a device whose folder is the sandbox's.
fn device(sandbox: &Sandbox) -> Accounts {
    Accounts::open(&sandbox.app(), Arc::new(MemorySecretStore::default()))
}

/// A device with a vault named "Mine" holding these logins, and a backup of
/// it in the sandbox's folder beside the app's.
fn backed_up(items: &[&str]) -> (Sandbox, Accounts, String, PathBuf) {
    let sandbox = Sandbox::new();
    let mut accounts = device(&sandbox);
    let id = accounts.make_local(&typed("composed"), "Mine").unwrap();
    let vault = accounts.local(&id).unwrap();
    for name in items {
        vault.save(None, &login(name, "pw")).unwrap();
    }
    let to = sandbox.outside().join("Mine.pbvault");
    vault.back_up(&to, false).unwrap();
    (sandbox, accounts, id, to)
}

fn folder_id(id: &str) -> FolderId {
    FolderId::parse(id).unwrap()
}

/// The names of a vault's items, in order.
fn names(accounts: &mut Accounts, id: &str) -> Vec<String> {
    let mut names: Vec<String> = accounts
        .local(id)
        .unwrap()
        .vault()
        .unwrap()
        .items
        .iter()
        .map(|item| item.name.clone())
        .collect();
    names.sort();
    names
}

fn refused(why: RestoreError) -> LocalError {
    LocalError::Restore(why)
}

/// The vaults a replace kept in a vault's folder (`replaced-<when>`, D45),
/// by name.
fn replaced_in(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with("replaced-"))
        .collect();
    names.sort();
    names
}

/// What's in a snapshot that isn't under `folder`.
fn outside_of(snapshot: &Snapshot, folder: &Path) -> Snapshot {
    snapshot
        .iter()
        .filter(|(path, _)| !path.starts_with(folder))
        .cloned()
        .collect()
}

#[test]
fn a_backup_restored_on_an_empty_device_is_a_vault_of_its_own_and_nothing_else_changes() {
    let (_from, _first, first_id, backup) = backed_up(&["Mail", "Bank"]);
    let sandbox = Sandbox::new();
    let mut device = device(&sandbox);
    device.restore_check(&backup).unwrap();
    let before = snapshot(sandbox.root());
    // Wrong master passwords are counted for the file.
    for tries in 1..=3 {
        match device.restore_open(&backup, b"not it at all, not it") {
            Err(LocalError::Restore(RestoreError::WrongPassword { tries: counted, .. })) => {
                assert_eq!(counted, tries)
            }
            other => panic!("{other:?}"),
        }
    }
    let third = refused(RestoreError::WrongPassword {
        unknown_character: false,
        tries: 3,
    });
    assert!(third.to_string().contains("may have been changed"));
    let shown = device.restore_open(&backup, &typed("decomposed")).unwrap();
    assert_eq!(shown.name.as_deref(), Some("Mine"));
    assert_eq!((shown.items, shown.attachments, shown.missing), (2, 0, 0));
    assert!(shown.here.is_none(), "never seen here");
    // Reading and opening it changed nothing.
    assert_eq!(snapshot(sandbox.root()), before);
    let id = device.restore("").unwrap();
    assert_ne!(id, first_id, "a new id on this device");
    assert!(device.local(&id).unwrap().is_unlocked());
    assert_eq!(names(&mut device, &id), ["Bank", "Mail"]);
    // Its file is the backup's, byte for byte.
    let dir = sandbox.vault_dir(&folder_id(&id));
    assert_eq!(
        fs::read(dir.join("vault")).unwrap(),
        fs::read(&backup).unwrap()
    );
    // Nothing outside its own folder changed (`local/` is new, to hold it)
    // but `local.json`, which lists it as a vault made here is listed (piece
    // 7): by the name the restore showed, in the first color free, and
    // shown. It isn't a backup.
    let after = snapshot(sandbox.root());
    let folder = Path::new("app").join("local");
    let list = Path::new("app").join("local.json");
    assert_eq!(outside_of(&outside_of(&after, &folder), &list), before);
    let listed: serde_json::Value =
        serde_json::from_slice(&fs::read(sandbox.app().join("local.json")).unwrap()).unwrap();
    assert_eq!(
        listed,
        serde_json::json!({"vaults": [{"id": id, "name": "Mine", "tone": "sapphire"}], "shown": id}),
    );
    assert_eq!(device.shown(), Some(id.as_str()));
    let summary = &device.local_summaries()[0];
    assert_eq!(
        (summary.name.as_deref(), summary.tone.as_str()),
        (Some("Mine"), "sapphire")
    );
    assert_eq!(device.local(&id).unwrap().last_backup(), None);
    // Opened again with its own password: only its folder is touched.
    device.lock(&id);
    device.local(&id).unwrap().unlock(&typed("mixed")).unwrap();
    let opened = snapshot(sandbox.root());
    let own = folder.join(id.as_str());
    assert_eq!(outside_of(&opened, &own), outside_of(&after, &own));
    // The backup is let go once it's restored.
    assert_eq!(device.restore(""), Err(refused(RestoreError::NothingOpen)));
    // Found again as the app opens.
    drop(device);
    let mut device = self::device(&sandbox);
    assert!(device.is_local(&id));
    device
        .local(&id)
        .unwrap()
        .unlock(&typed("composed"))
        .unwrap();
    assert_eq!(names(&mut device, &id), ["Bank", "Mail"]);
}

/// A vault restored as its own is listed by the name its backup has, the
/// one the restore showed, through the check a name given here gets
/// (`set_local_label`'s): trimmed, and none ("On this device") where the
/// backup has none, or one longer than 40 characters or with a control
/// character in it, which no name here may have. Replacing a vault keeps
/// that vault's own name and color, whatever the backup's.
#[test]
fn a_vault_restored_as_its_own_is_listed_by_its_backups_name_where_a_name_here_may_be_that() {
    let long = "x".repeat(41);
    let forty = "y".repeat(40);
    for (made_as, listed_as) in [
        ("Trip", Some("Trip")),
        ("  Trip  ", Some("Trip")),
        (forty.as_str(), Some(forty.as_str())),
        ("", None),
        (long.as_str(), None),
        ("Home\tWork", None),
        ("Home\nWork", None),
    ] {
        let from = Sandbox::new();
        let mut first = device(&from);
        let made = first.make_local(&typed("composed"), made_as).unwrap();
        let backup = from.outside().join("Backup.pbvault");
        first.local(&made).unwrap().back_up(&backup, false).unwrap();
        let sandbox = Sandbox::new();
        let mut device = device(&sandbox);
        let shown = device.restore_open(&backup, &typed("composed")).unwrap();
        // The name the restore page shows, as the backup has it.
        assert_eq!(
            shown.name.as_deref().unwrap_or_default(),
            made_as.trim(),
            "{made_as:?}"
        );
        let id = device.restore("").unwrap();
        assert_eq!(device.local_name(&id).as_deref(), listed_as, "{made_as:?}");
        let listed: serde_json::Value =
            serde_json::from_slice(&fs::read(sandbox.app().join("local.json")).unwrap()).unwrap();
        assert_eq!(
            listed["vaults"][0]["name"].as_str(),
            listed_as,
            "{made_as:?}"
        );
    }
    // Restored, renamed and given another color here, then the same backup
    // in its place: it keeps the name and color it has here.
    let (_from, _first, _, backup) = backed_up(&["Mail"]);
    let sandbox = Sandbox::new();
    let mut device = device(&sandbox);
    device.restore_open(&backup, &typed("composed")).unwrap();
    let id = device.restore("").unwrap();
    assert_eq!(device.local_name(&id).as_deref(), Some("Mine"));
    device
        .set_local_label(&id, Some("Ours"), Some("ruby"))
        .unwrap();
    device.restore_open(&backup, &typed("composed")).unwrap();
    assert_eq!(device.restore(&id).unwrap(), id);
    let summary = device
        .local_summaries()
        .into_iter()
        .find(|v| v.id == id)
        .unwrap();
    assert_eq!(
        (summary.name.as_deref(), summary.tone.as_str()),
        (Some("Ours"), "ruby")
    );
}

#[test]
fn replace_over_a_newer_vault_here_keeps_it_as_a_previous_copy() {
    let (sandbox, mut accounts, id, backup) = backed_up(&["Mail"]);
    {
        let vault = accounts.local(&id).unwrap();
        vault.save(None, &login("Added since", "pw")).unwrap();
        vault.save(None, &login("And this", "pw")).unwrap();
    }
    let dir = sandbox.vault_dir(&folder_id(&id));
    let here = fs::read(dir.join("vault")).unwrap();
    let shown = accounts.restore_open(&backup, &typed("composed")).unwrap();
    let (here_id, beside) = shown.here.unwrap();
    assert_eq!(here_id, id);
    // Made, Mail, and two more: four saves here, two in the backup.
    assert_eq!(beside.items, Some(3));
    assert_eq!(beside.saves_apart, 2);
    assert_eq!(beside.may_replace, Ok(()));
    assert!(!beside.other_password);
    // No "Keep both".
    assert_eq!(accounts.restore(""), Err(refused(RestoreError::Here)));
    // Locked here, the backup's key opens its file to count it.
    accounts.lock(&id);
    let shown = accounts.restore_open(&backup, &typed("composed")).unwrap();
    assert_eq!(shown.here.unwrap().1.items, Some(3));
    // Another window has it open, and takes the replace as a newer save.
    let local = Local::in_app_folder(&sandbox.app());
    let mut other = LocalVault::locked(&local, folder_id(&id));
    other.unlock(&typed("composed")).unwrap();
    // Another shown meanwhile; the vault replaced is shown once it's done,
    // keeping its name (piece 7).
    let elsewhere = accounts
        .make_local(&typed("composed"), "Elsewhere")
        .unwrap();
    assert_eq!(accounts.shown(), Some(elsewhere.as_str()));
    assert_eq!(accounts.restore(&id).unwrap(), id);
    assert_eq!(accounts.shown(), Some(id.as_str()));
    assert_eq!(accounts.local_name(&id).as_deref(), Some("Mine"));
    assert!(accounts.local(&id).unwrap().is_unlocked());
    assert_eq!(names(&mut accounts, &id), ["Mail"]);
    // The vault here is `previous-1`, byte for byte, and kept under a name
    // of its own too (D45); the backup's body is saved one more than the
    // most there's been.
    assert_eq!(fs::read(dir.join("previous-1")).unwrap(), here);
    let kept = replaced_in(&dir);
    assert_eq!(kept.len(), 1, "{kept:?}");
    assert_eq!(fs::read(dir.join(&kept[0])).unwrap(), here);
    let header = local.identity(&folder_id(&id)).unwrap();
    assert_eq!(header.saved(), 5);
    other.save(None, &login("After", "pw")).unwrap();
    assert_eq!(names(&mut accounts, &id), ["Mail"]);
    let mut seen: Vec<String> = other
        .vault()
        .unwrap()
        .items
        .iter()
        .map(|item| item.name.clone())
        .collect();
    seen.sort();
    assert_eq!(seen, ["After", "Mail"]);
    // The other window's save counted on from the replace, and if `vault`
    // were damaged now, the copy offered would be the restored save, not
    // the vault that was here.
    fs::write(dir.join("vault"), b"damaged").unwrap();
    match local.open(&folder_id(&id)).unwrap() {
        Opening::NotWhole {
            previous: Some(previous),
            ..
        } => assert_eq!((previous.copy, previous.saved), (PreviousCopy::One, 5)),
        other => panic!("{other:?}"),
    }
}

#[test]
fn replace_over_an_older_vault_here_keeps_it_as_a_previous_copy() {
    // The same vault on two devices; the second saves more, and backs up.
    let (first, mut older, id, _) = backed_up(&["Mail"]);
    let second = Sandbox::new();
    copy_tree(&first.app().join("local"), &second.app().join("local"));
    let mut newer = device(&second);
    newer
        .local(&id)
        .unwrap()
        .unlock(&typed("composed"))
        .unwrap();
    newer
        .local(&id)
        .unwrap()
        .save(None, &login("Newer", "pw"))
        .unwrap();
    let backup = second.outside().join("Newer.pbvault");
    newer.local(&id).unwrap().back_up(&backup, false).unwrap();
    // On the first device, the vault here is the older.
    let dir = first.vault_dir(&folder_id(&id));
    let here = fs::read(dir.join("vault")).unwrap();
    let shown = older.restore_open(&backup, &typed("composed")).unwrap();
    let (_, beside) = shown.here.unwrap();
    assert_eq!((beside.items, beside.saves_apart), (Some(1), -1));
    older.restore(&id).unwrap();
    assert_eq!(names(&mut older, &id), ["Mail", "Newer"]);
    assert_eq!(fs::read(dir.join("previous-1")).unwrap(), here);
    let kept = replaced_in(&dir);
    assert_eq!(kept.len(), 1, "{kept:?}");
    assert_eq!(fs::read(dir.join(&kept[0])).unwrap(), here);
    let header = Local::in_app_folder(&first.app())
        .identity(&folder_id(&id))
        .unwrap();
    assert_eq!(header.saved(), 4);
}

#[test]
fn replace_under_another_master_password_keeps_the_vault_here_under_a_name_nothing_cleans_up() {
    // D45: the backup is from before a new master password.
    let (sandbox, mut accounts, id, backup) = backed_up(&["Mail"]);
    accounts
        .local(&id)
        .unwrap()
        .change_password(&typed("composed"), NEW_COMPOSED.as_bytes())
        .unwrap();
    accounts
        .local(&id)
        .unwrap()
        .save(None, &login("Since", "pw"))
        .unwrap();
    let dir = sandbox.vault_dir(&folder_id(&id));
    let here = fs::read(dir.join("vault")).unwrap();
    let shown = accounts.restore_open(&backup, &typed("composed")).unwrap();
    let (_, beside) = shown.here.unwrap();
    assert_eq!(beside.may_replace, Ok(()));
    assert!(beside.other_password);
    assert_eq!(beside.items, Some(2), "open here, so counted");
    // No "Keep both".
    assert_eq!(accounts.restore(""), Err(refused(RestoreError::Here)));
    assert_eq!(accounts.restore(&id).unwrap(), id);
    // The backup's save, open, under its own master password.
    assert!(accounts.local(&id).unwrap().is_unlocked());
    assert_eq!(names(&mut accounts, &id), ["Mail"]);
    // The vault that was here, byte for byte, under a name of its own.
    // Opening the replaced vault already deleted its previous copies under
    // the newer password ("Copies a stopped new password left"): the kept
    // one isn't one of them.
    let kept = replaced_in(&dir);
    assert_eq!(kept.len(), 1, "{kept:?}");
    assert_eq!(fs::read(dir.join(&kept[0])).unwrap(), here);
    for copy in ["previous-1", "previous-2", "previous-3"] {
        if let Ok(file) = fs::read(dir.join(copy)) {
            assert_ne!(file, here, "{copy}");
        }
    }
    // Locked and opened again with the backup's password, saved three
    // times, and the newer password doesn't open it: the kept one is still
    // there, as it was.
    accounts.lock(&id);
    assert!(accounts
        .local(&id)
        .unwrap()
        .unlock(NEW_COMPOSED.as_bytes())
        .is_err());
    accounts
        .local(&id)
        .unwrap()
        .unlock(&typed("decomposed"))
        .unwrap();
    for name in ["One", "Two", "Three"] {
        accounts
            .local(&id)
            .unwrap()
            .save(None, &login(name, "pw"))
            .unwrap();
    }
    accounts.lock(&id);
    accounts
        .local(&id)
        .unwrap()
        .unlock(&typed("composed"))
        .unwrap();
    assert_eq!(replaced_in(&dir), kept);
    assert_eq!(fs::read(dir.join(&kept[0])).unwrap(), here);
    // Choosing a previous copy for a damaged `vault` neither offers it nor
    // touches it.
    accounts.lock(&id);
    fs::write(dir.join("vault"), b"damaged").unwrap();
    let (previous, _) = accounts.local(&id).unwrap().use_previous().unwrap();
    assert_ne!(previous.copy.name(), kept[0]);
    assert_eq!(replaced_in(&dir), kept);
    assert_eq!(fs::read(dir.join(&kept[0])).unwrap(), here);
    // It's a whole vault file, the same as a backup: restored from where
    // it's kept with the newer master password, it replaces the vault again,
    // which is kept the same way.
    accounts
        .local(&id)
        .unwrap()
        .unlock(&typed("composed"))
        .unwrap();
    let now = fs::read(dir.join("vault")).unwrap();
    let shown = accounts
        .restore_open(&dir.join(&kept[0]), NEW_COMPOSED.as_bytes())
        .unwrap();
    let (here_id, beside) = shown.here.unwrap();
    assert_eq!(here_id, id);
    assert!(beside.other_password);
    accounts.restore(&id).unwrap();
    assert_eq!(names(&mut accounts, &id), ["Mail", "Since"]);
    let both = replaced_in(&dir);
    assert_eq!(both.len(), 2, "{both:?}");
    assert!(both.contains(&kept[0]));
    let newest = both.iter().find(|name| **name != kept[0]).unwrap();
    assert_eq!(fs::read(dir.join(newest)).unwrap(), now);
    accounts.lock(&id);
    accounts
        .local(&id)
        .unwrap()
        .unlock(NEW_COMPOSED.as_bytes())
        .unwrap();
    // Only deleting the vault deletes them, with its folder.
    accounts.delete_local(&id, NEW_COMPOSED.as_bytes()).unwrap();
    assert!(!dir.exists());
}

#[test]
fn a_replaced_vault_is_kept_under_when_it_was_replaced_in_utc_never_over_another() {
    let template = restoring();
    let backup = Backup::open(&template.backup, &typed("composed")).unwrap();
    let local = Local::in_app_folder(&template.sandbox.app());
    let dir = template.sandbox.vault_dir(&template.id);
    // 2026-12-15 14:30:05 UTC, twice, then once more with a file put at the
    // second's name and a partial one left by a stop.
    let at = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_797_345_005);
    let first = local.replace_at(&template.id, &backup, at).unwrap();
    assert_eq!(first.kept_as, "replaced-2026-12-15-143005");
    assert!(!first.other_password);
    assert_eq!(fs::read(dir.join(&first.kept_as)).unwrap(), template.here);
    let after_first = fs::read(dir.join("vault")).unwrap();
    let second = local.replace_at(&template.id, &backup, at).unwrap();
    assert_eq!(second.kept_as, "replaced-2026-12-15-143005-2");
    assert_eq!(fs::read(dir.join(&second.kept_as)).unwrap(), after_first);
    fs::write(dir.join("replaced-2026-12-15-143005-3"), b"put here").unwrap();
    fs::write(dir.join("replaced.partial"), b"left by a stop").unwrap();
    let third = local.replace_at(&template.id, &backup, at).unwrap();
    assert_eq!(third.kept_as, "replaced-2026-12-15-143005-4");
    assert_eq!(
        fs::read(dir.join("replaced-2026-12-15-143005-3")).unwrap(),
        b"put here"
    );
    assert!(!dir.join("replaced.partial").exists());
    // Each kept one is what was replaced: the first is still the vault
    // that was here before any of them.
    assert_eq!(fs::read(dir.join(&first.kept_as)).unwrap(), template.here);
}

#[test]
fn replace_keeps_a_vault_here_that_isnt_whole_as_damaged_and_its_copies_as_they_are() {
    let (sandbox, mut accounts, id, backup) = backed_up(&["Mail"]);
    accounts
        .local(&id)
        .unwrap()
        .save(None, &login("Later", "pw"))
        .unwrap();
    accounts.lock(&id);
    let dir = sandbox.vault_dir(&folder_id(&id));
    let mut damaged = fs::read(dir.join("vault")).unwrap();
    let last = damaged.len() - 1;
    damaged[last] ^= 1;
    fs::write(dir.join("vault"), &damaged).unwrap();
    let copies = [
        fs::read(dir.join("previous-1")).unwrap(),
        fs::read(dir.join("previous-2")).unwrap(),
    ];
    let shown = accounts.restore_open(&backup, &typed("composed")).unwrap();
    let (_, beside) = shown.here.unwrap();
    // Its newest whole copy is the save backed up; its file can't be
    // counted.
    assert_eq!((beside.items, beside.saves_apart), (None, 0));
    accounts.restore(&id).unwrap();
    assert_eq!(fs::read(dir.join("damaged-1")).unwrap(), damaged);
    assert_eq!(fs::read(dir.join("previous-1")).unwrap(), copies[0]);
    assert_eq!(fs::read(dir.join("previous-2")).unwrap(), copies[1]);
    assert!(!dir.join("previous-3").exists());
    assert_eq!(names(&mut accounts, &id), ["Mail"]);
    // The vault here as the restore page showed it, its newest whole copy,
    // is kept under a name of its own too (D45).
    let kept = replaced_in(&dir);
    assert_eq!(kept.len(), 1, "{kept:?}");
    assert_eq!(fs::read(dir.join(&kept[0])).unwrap(), copies[0]);
}

#[test]
fn a_backup_with_a_bad_id_or_given_a_vault_that_isnt_its_copy_is_refused() {
    let (sandbox, mut accounts, id, backup) = backed_up(&["Mail"]);
    let v = vectors();
    let out = sandbox.outside();
    // Another vault's id under the right password: its MAC refuses it.
    let changed = v["refused"]["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["name"] == "vaultIdChanged")
        .unwrap();
    let path = out.join("changed id.pbvault");
    fs::write(&path, b64(&changed["file"])).unwrap();
    accounts.restore_check(&path).unwrap();
    let password = b64(&v["saves"]["passwordBytes"]);
    let error = accounts.restore_open(&path, &password).unwrap_err();
    assert_eq!(error, refused(RestoreError::File(FileError::Changed)));
    assert_eq!(
        error.to_string(),
        "Something other than PassBundle changed this file."
    );
    // An id that isn't a UUID, with its checksum and MAC right: damaged.
    let saves = &v["saves"]["save4"];
    let header = saves["header"].as_str().unwrap();
    let whole = b64(&saves["file"]);
    let body = &whole[16 + header.len() + 64..];
    let vault_id = v["saves"]["vaultId"].as_str().unwrap();
    let bad = header.replace(vault_id, &vault_id.to_uppercase());
    let key = crate::crypto::SymmetricKey::from_bytes(&b64(&v["saves"]["userKey"])).unwrap();
    let path = out.join("bad id.pbvault");
    fs::write(&path, file_of(bad.as_bytes(), body, &key)).unwrap();
    let damaged = refused(RestoreError::File(FileError::Damaged));
    assert_eq!(accounts.restore_check(&path), Err(damaged.clone()));
    assert_eq!(accounts.restore_open(&path, &password).err(), Some(damaged));
    // Given an id that isn't a vault here, or one that isn't its copy.
    accounts.restore_open(&backup, &typed("composed")).unwrap();
    assert_eq!(
        accounts.restore("0123456789abcdef0123456789abcdef"),
        Err(LocalError::Missing)
    );
    let another = accounts.make_local(&typed("composed"), "Another").unwrap();
    assert_eq!(
        accounts.restore(&another),
        Err(refused(RestoreError::NotACopy))
    );
    // Still held, to try again.
    assert_eq!(accounts.restore(&id), Ok(id.clone()));
}

#[test]
fn a_file_that_isnt_whole_isnt_a_vault_or_doesnt_open_is_refused_and_nothing_here_changes() {
    let (from, _first, _id, backup) = backed_up(&["Mail"]);
    let whole = fs::read(&backup).unwrap();
    let sandbox = Sandbox::new();
    let mut device = device(&sandbox);
    // The device has a vault of its own.
    let mine = device.make_local(&typed("composed"), "Here").unwrap();
    device.lock(&mine);
    let before = snapshot(sandbox.root());
    let out = from.outside();
    let header_end = 16 + u32::from_be_bytes(whole[12..16].try_into().unwrap()) as usize + 64;
    let mut cases: Vec<(String, Vec<u8>, FileError)> = Vec::new();
    // Cut off anywhere.
    for at in [
        0,
        7,
        8,
        15,
        16,
        100,
        header_end - 1,
        header_end,
        whole.len() - 1,
    ] {
        let why = if at < 8 {
            FileError::NotAVault
        } else {
            FileError::NotWhole
        };
        cases.push((format!("cut at {at}"), whole[..at].to_vec(), why));
    }
    let mut later = whole.clone();
    later[11] = 2;
    cases.push(("version 2".into(), later, FileError::NewerApp));
    let mut flipped = whole.clone();
    flipped[40] ^= 1;
    cases.push(("a header byte".into(), flipped, FileError::Damaged));
    let mut last = whole.clone();
    *last.last_mut().unwrap() ^= 1;
    cases.push(("a body byte".into(), last, FileError::Damaged));
    cases.push((
        "not a vault".into(),
        b"a list of things to pack, long enough to be read".to_vec(),
        FileError::NotAVault,
    ));
    for (name, bytes, why) in cases {
        let path = out.join(format!("{name}.pbvault"));
        fs::write(&path, &bytes).unwrap();
        let error = Err(refused(RestoreError::File(why)));
        assert_eq!(device.restore_check(&path), error, "{name}");
        assert_eq!(
            device.restore_open(&path, &typed("composed")).err(),
            error.clone().err(),
            "{name}"
        );
        assert_eq!(device.restore(""), Err(refused(RestoreError::NothingOpen)));
    }
    // A folder, and nothing at all.
    let folder = refused(RestoreError::File(FileError::NotAVault));
    assert_eq!(device.restore_check(&out), Err(folder));
    let gone = device.restore_check(&out.join("gone.pbvault")).unwrap_err();
    assert_eq!(gone.to_string(), "That file isn't there anymore.");
    // Its words for each.
    for (why, words) in [
        (FileError::NotAVault, "isn't a PassBundle vault"),
        (
            FileError::NewerApp,
            "A newer version of PassBundle made this file",
        ),
        (FileError::NotWhole, "isn't whole"),
        (FileError::Damaged, "is damaged"),
    ] {
        assert!(refused(RestoreError::File(why)).to_string().contains(words));
    }
    assert_eq!(snapshot(sandbox.root()), before);
}

#[test]
fn a_backup_cut_in_its_attachments_opens_its_items_and_says_which_are_missing() {
    let v = &vectors()["vault"];
    let password = b64(&v["passwordBytes"]);
    let backup = b64(&v["backup"]);
    let cut = vectors()["refused"]["backupCutAt"].as_u64().unwrap() as usize;
    let sandbox = Sandbox::new();
    let mut device = device(&sandbox);
    let whole = sandbox.outside().join("whole.pbvault");
    fs::write(&whole, &backup).unwrap();
    let shown = device.restore_open(&whole, &password).unwrap();
    assert_eq!((shown.attachments, shown.missing), (2, 0));
    let path = sandbox.outside().join("cut.pbvault");
    fs::write(&path, &backup[..cut]).unwrap();
    device.restore_check(&path).unwrap();
    let shown = device.restore_open(&path, &password).unwrap();
    assert_eq!((shown.attachments, shown.missing), (2, 1));
    assert!(shown.items > 0);
    // Restored, it's the vault's own part: its items, with no attachment's
    // file before piece 12.
    let id = device.restore("").unwrap();
    let dir = sandbox.vault_dir(&folder_id(&id));
    let own = fs::read(dir.join("vault")).unwrap();
    assert!(backup.starts_with(&own) && own.len() < cut);
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 2, "vault and lock");
}

#[test]
fn a_restore_is_refused_at_five_accounts_and_vaults_and_let_go_when_the_computer_sleeps() {
    let (_from, _first, _id, backup) = backed_up(&["Mail"]);
    let sandbox = Sandbox::new();
    let mut device = device(&sandbox);
    for n in 0..5 {
        device
            .make_local(&typed("composed"), &format!("Vault {n}"))
            .unwrap();
    }
    device.restore_open(&backup, &typed("composed")).unwrap();
    assert_eq!(device.restore(""), Err(LocalError::TooMany));
    device.sleeping();
    assert_eq!(device.restore(""), Err(refused(RestoreError::NothingOpen)));
    device.restore_open(&backup, &typed("composed")).unwrap();
    device.restore_cancel();
    assert_eq!(device.restore(""), Err(refused(RestoreError::NothingOpen)));
}

/// What a restore runs on: a copy of a device with a vault (save 2, items
/// "Mail"), a backup of it, then two more saves; and the backup, opened.
struct Restoring {
    sandbox: Sandbox,
    id: FolderId,
    backup: PathBuf,
    here: Vec<u8>,
}

fn restoring() -> Restoring {
    let (sandbox, mut accounts, id, backup) = backed_up(&["Mail"]);
    let vault = accounts.local(&id).unwrap();
    vault.save(None, &login("Later", "pw")).unwrap();
    vault.save(None, &login("Latest", "pw")).unwrap();
    let id = folder_id(&id);
    let here = fs::read(sandbox.vault_dir(&id).join("vault")).unwrap();
    Restoring {
        sandbox,
        id,
        backup,
        here,
    }
}

/// A copy of `template`'s app folder, in a sandbox of its own.
fn copy_of(template: &Restoring) -> Sandbox {
    let sandbox = Sandbox::new();
    copy_tree(&template.sandbox.app(), &sandbox.app());
    sandbox
}

/// After a replace stopped or failed: `vault` is whole, and is the vault
/// here or the backup's save; if it's the backup's, `previous-1` is the
/// vault here, and so is the one vault kept under a name of its own (D45).
/// A kept one is only ever the whole vault here, never part of one. No
/// partial file is left once the next save is made, and it opens to that.
fn after_a_replace(
    case: &Sandbox,
    template: &Restoring,
    key: &crate::crypto::SymmetricKey,
    what: &str,
) {
    let local = Local::in_app_folder(&case.app());
    let (mut kept, body) = open_kept(&local, &template.id, key);
    let dir = case.vault_dir(&template.id);
    let names: Vec<String> = items::opened(&body, kept.vault().vault_id(), key)
        .items
        .iter()
        .map(|item| item.name.clone())
        .collect();
    let replaced = replaced_in(&dir);
    for name in &replaced {
        assert_eq!(fs::read(dir.join(name)).unwrap(), template.here, "{what}");
    }
    match names.len() {
        3 => assert!(replaced.len() <= 1, "{what}: {replaced:?}"),
        1 => {
            assert_eq!(
                fs::read(dir.join("previous-1")).unwrap(),
                template.here,
                "{what}"
            );
            assert_eq!(replaced.len(), 1, "{what}: {replaced:?}");
        }
        _ => panic!("{what}: {names:?}"),
    }
    let next = text_with(&["next".to_owned()]);
    kept.save(&body_of(&next))
        .unwrap_or_else(|error| panic!("{what}: the next save: {error:?}"));
    let (_, body) = open_kept(&local, &template.id, key);
    assert_eq!(body.text(), next, "{what}");
    assert!(!dir.join("vault.partial").exists(), "{what}");
    assert!(!dir.join("previous.partial").exists(), "{what}");
}

#[test]
fn replace_stopped_or_failing_anywhere_leaves_one_whole_vault_and_the_next_save_works() {
    let template = restoring();
    let backup = Backup::open(&template.backup, &typed("composed")).unwrap();
    let key = backup.user_key().clone();
    let case = copy_of(&template);
    let local = Local::in_app_folder(&case.app());
    let (done, run) = layer::run(Plan::default(), || local.replace(&template.id, &backup));
    done.unwrap();
    after_a_replace(&case, &template, &key, "not stopped");
    let mut stops = 0;
    for (at, (op, _)) in run.seen.iter().enumerate() {
        let mut whens = vec![When::Before];
        if run.finished.contains(&at) {
            whens.push(When::After);
        }
        if matches!(op, layer::Op::Write | layer::Op::Copy) {
            whens.push(When::Halfway);
        }
        for when in whens {
            let case = copy_of(&template);
            let local = Local::in_app_folder(&case.app());
            let plan = Plan {
                stop: Some((at, when)),
                ..Plan::default()
            };
            let (_, run) = layer::run(plan, || local.replace(&template.id, &backup));
            let what = format!("stopped {when:?} {op:?} #{at}");
            assert!(run.stopped, "{what}");
            after_a_replace(&case, &template, &key, &what);
            stops += 1;
        }
        for fault in [Fault::Full, Fault::Broken] {
            let case = copy_of(&template);
            let local = Local::in_app_folder(&case.app());
            let plan = Plan {
                fail: Some((at, fault)),
                ..Plan::default()
            };
            // Some reads only say what the vault here is, and another way
            // finds it; whatever the answer, what's on the disk is whole.
            let _ = layer::run(plan, || local.replace(&template.id, &backup));
            let what = format!("{fault:?} at {op:?} #{at}");
            after_a_replace(&case, &template, &key, &what);
        }
    }
    println!("a replace: {stops} stops");
    assert!(stops >= 25, "{stops}");
}

#[test]
fn a_restore_as_a_vault_of_its_own_stopped_or_failing_anywhere_leaves_it_whole_or_none() {
    let template = restoring();
    let mut backup = Backup::open(&template.backup, &typed("composed")).unwrap();
    let key = backup.user_key().clone();
    let wanted = fs::read(&template.backup).unwrap();
    let empty = Sandbox::new();
    let local = Local::in_app_folder(&empty.app());
    let (done, run) = layer::run(Plan::default(), || local.restore_new(&mut backup));
    done.unwrap();
    // `vault.partial` is flushed before it's read back and put in place.
    let ops: Vec<layer::Op> = run.seen.iter().map(|(op, _)| *op).collect();
    let flushed = ops.iter().position(|op| *op == layer::Op::Flush);
    let renamed = ops.iter().position(|op| *op == layer::Op::Rename);
    assert!(flushed.is_some_and(|at| Some(at) < renamed), "{ops:?}");
    // After a stop, `local/` has the vault, whole and the backup's, or one
    // being made, or nothing; and a restore after it works.
    let check = |sandbox: &Sandbox, backup: &mut Backup, what: &str, failed: bool| {
        let local = Local::in_app_folder(&sandbox.app());
        for found in local.list().unwrap() {
            match found {
                Found::Vault(id) => {
                    let file = fs::read(sandbox.vault_dir(&id).join("vault")).unwrap();
                    assert_eq!(file, wanted, "{what}");
                    open_kept(&local, &id, &key);
                }
                Found::BeingMade(id) => {
                    assert!(!failed, "{what}: a failure leaves no folder");
                    assert!(!sandbox.vault_dir(&id).join("vault").exists(), "{what}");
                }
                Found::Other(name) => panic!("{what}: {name:?}"),
            }
        }
        let (kept, _) = local.restore_new(backup).unwrap();
        open_kept(&local, kept.id(), &key);
    };
    let mut stops = 0;
    for (at, (op, _)) in run.seen.iter().enumerate() {
        let mut whens = vec![When::Before];
        if run.finished.contains(&at) {
            whens.push(When::After);
        }
        if matches!(op, layer::Op::Write | layer::Op::Copy) {
            whens.push(When::Halfway);
        }
        for when in whens {
            let case = Sandbox::new();
            let local = Local::in_app_folder(&case.app());
            let plan = Plan {
                stop: Some((at, when)),
                ..Plan::default()
            };
            let (_, run) = layer::run(plan, || local.restore_new(&mut backup));
            let what = format!("stopped {when:?} {op:?} #{at}");
            assert!(run.stopped, "{what}");
            check(&case, &mut backup, &what, false);
            stops += 1;
        }
        let case = Sandbox::new();
        let local = Local::in_app_folder(&case.app());
        let plan = Plan {
            fail: Some((at, Fault::Full)),
            ..Plan::default()
        };
        let (done, _) = layer::run(plan, || local.restore_new(&mut backup));
        let what = format!("full at {op:?} #{at}");
        match done {
            // The last flush: in place, but not confirmed.
            Err(LocalError::NotConfirmed { .. }) => check(&case, &mut backup, &what, false),
            Err(_) => check(&case, &mut backup, &what, true),
            Ok(_) => panic!("{what}"),
        }
    }
    println!("a restore as a vault of its own: {stops} stops");
    assert!(stops >= 12, "{stops}");
}

#[test]
fn a_backup_changed_where_it_is_after_its_shown_isnt_restored() {
    let template = restoring();
    let whole = fs::read(&template.backup).unwrap();
    // Another save of it under its key, with the same body; then its
    // header changed around its MAC. Each is written over the file the
    // backup was opened from, after it was shown.
    for again in [true, false] {
        let case = copy_of(&template);
        let path = case.outside().join("Mine.pbvault");
        fs::write(&path, &whole).unwrap();
        let mut backup = Backup::open(&path, &typed("composed")).unwrap();
        let changed = if again {
            super::backups::saved_again(&whole, backup.user_key())
        } else {
            super::backups::changed_around_its_mac(&whole)
        };
        super::backups::write_in_place(&path, &changed);
        let local = Local::in_app_folder(&case.app());
        let before = snapshot(&case.app());
        assert_eq!(
            local.restore_new(&mut backup).err(),
            Some(LocalError::ReadBack),
            "saved again: {again}"
        );
        assert_eq!(snapshot(&case.app()), before, "saved again: {again}");
        // "Replace" saves the body that was shown, under its keys, and
        // never reads the file again.
        local.replace(&template.id, &backup).unwrap();
    }
}

#[test]
fn a_restore_reads_back_nothing_more_than_the_backups_own_part() {
    let v = &vectors()["vault"];
    let sandbox = Sandbox::new();
    let path = sandbox.outside().join("vectors.pbvault");
    fs::write(&path, b64(&v["backup"])).unwrap();
    let mut backup = Backup::open(&path, &b64(&v["passwordBytes"])).unwrap();
    let local = Local::in_app_folder(&sandbox.app());
    // Run once, on another device, to find where `vault.partial` is read
    // back.
    let other = Sandbox::new();
    let elsewhere = Local::in_app_folder(&other.app());
    let (done, run) = layer::run(Plan::default(), || elsewhere.restore_new(&mut backup));
    done.unwrap();
    let at = run
        .seen
        .iter()
        .position(|(op, path)| *op == layer::Op::Read && path.ends_with("vault.partial"))
        .unwrap();
    // A byte after the vault's own part, which its attachments' length
    // would allow: only comparing every byte finds it.
    let plan = Plan {
        tamper: Some((
            at,
            Box::new(|path: &Path| {
                let mut file = fs::OpenOptions::new().append(true).open(path).unwrap();
                std::io::Write::write_all(&mut file, b"x").unwrap();
            }),
        )),
        ..Plan::default()
    };
    let (done, _) = layer::run(plan, || local.restore_new(&mut backup));
    assert_eq!(done.err(), Some(LocalError::ReadBack));
    assert_eq!(local.list().unwrap(), []);
}

#[cfg(unix)]
#[test]
fn a_pipe_at_the_path_is_refused_without_waiting_for_it() {
    let sandbox = Sandbox::new();
    let device = device(&sandbox);
    let path = sandbox.outside().join("pipe.pbvault");
    // Android's phone tests can't make one, so there's none to choose.
    if !super::links::unix::make_pipe(&path) {
        return;
    }
    assert_eq!(
        device.restore_check(&path),
        Err(refused(RestoreError::File(FileError::NotAVault)))
    );
}

#[test]
fn replace_waits_for_the_vaults_lock_and_saves_nothing_while_its_held() {
    let template = restoring();
    let backup = Backup::open(&template.backup, &typed("composed")).unwrap();
    let case = copy_of(&template);
    let before = snapshot(&case.app());
    let folder = super::super::disk::Folder::open(&case.app().join("local"))
        .unwrap()
        .folder(template.id.as_str())
        .unwrap();
    let held = folder
        .lock("lock", std::time::Duration::ZERO)
        .unwrap()
        .unwrap();
    let local = Local::in_app_folder(&case.app()).waiting(std::time::Duration::from_millis(50));
    assert_eq!(
        local.replace(&template.id, &backup).err(),
        Some(LocalError::Busy)
    );
    // Windows doesn't let a held lock's file be read, so the folder is
    // compared once it's let go.
    drop(held);
    assert_eq!(snapshot(&case.app()), before);
    local.replace(&template.id, &backup).unwrap();
}

#[test]
fn a_replace_the_disk_didnt_confirm_locks_the_vault_here() {
    let template = restoring();
    let id = template.id.as_str().to_owned();
    // Where the last flush is, from a run on a copy.
    let case = copy_of(&template);
    let backup = Backup::open(&template.backup, &typed("composed")).unwrap();
    let local = Local::in_app_folder(&case.app());
    let (done, run) = layer::run(Plan::default(), || local.replace(&template.id, &backup));
    done.unwrap();
    let last = run
        .seen
        .iter()
        .rposition(|(op, _)| *op == layer::Op::FlushFolder)
        .unwrap();
    let case = copy_of(&template);
    let mut accounts = device(&case);
    accounts
        .local(&id)
        .unwrap()
        .unlock(&typed("composed"))
        .unwrap();
    accounts
        .restore_open(&template.backup, &typed("composed"))
        .unwrap();
    let plan = Plan {
        fail: Some((last, Fault::Broken)),
        ..Plan::default()
    };
    // The restore's own operations count from its start.
    let (done, _) = layer::run(plan, || accounts.restore(&id));
    assert_eq!(
        done,
        Err(LocalError::NotConfirmed {
            new_password: false
        })
    );
    assert!(!accounts.local(&id).unwrap().is_unlocked());
    accounts
        .local(&id)
        .unwrap()
        .unlock(&typed("composed"))
        .unwrap();
    assert_eq!(names(&mut accounts, &id), ["Mail"]);
}
