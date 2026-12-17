//! A local vault's PIN and biometric keys (vault/unlock.rs, piece 8), on
//! real files in folders of the tests' own, with a stand-in for the
//! device's own key (`MemorySecretStore`), never the OS's: the vectors'
//! `pin`, byte for byte, through the vault's own calls; the count, as an
//! account's; a rewritten vault id and a changed file, which turn nothing
//! off; an old key, which only the master password removes; and what a new
//! master password, deleting, restoring, and "Replace" do to them.

use std::fs;
use std::sync::Arc;

use serde_json::Value;

use super::super::*;
use super::saving::Sandbox;
use super::vault::{made, typed, NEW_COMPOSED};
use super::{b64, text, vectors, without_memory};
use crate::accounts::Accounts;
use crate::app::PinStatus;
use crate::crypto::SymmetricKey;
use crate::error::Error;
use crate::managed::{test_hooks, Policy};
use crate::pin::{For, Opened, Record};
use crate::secrets::{MemorySecretStore, SecretStore};

const PIN: &str = "2580";
const WRONG: &str = "2581";

/// The vector's own id for the vault's folder (`pin.account`).
fn vector_id() -> FolderId {
    FolderId::parse(text(&vectors()["pin"]["account"])).unwrap()
}

fn saves_password() -> Vec<u8> {
    b64(&vectors()["saves"]["passwordBytes"])
}

fn saves_key() -> SymmetricKey {
    SymmetricKey::from_bytes(&b64(&vectors()["saves"]["userKey"])).unwrap()
}

/// The vectors' `saves` vault, save 4, in a folder named by the vector's
/// `account`, locked.
fn saves_vault(sandbox: &Sandbox) -> (Local, LocalVault, Vec<u8>) {
    let id = vector_id();
    let dir = sandbox.vault_dir(&id);
    fs::create_dir_all(&dir).unwrap();
    let file = b64(&vectors()["saves"]["save4"]["file"]);
    fs::write(dir.join("vault"), &file).unwrap();
    let local = Local::in_app_folder(&sandbox.app());
    (local.clone(), LocalVault::locked(&local, id), file)
}

/// `saves`' vault with a PIN set through its own call, then locked.
fn with_pin(sandbox: &Sandbox, secrets: &dyn SecretStore) -> (Local, LocalVault, Vec<u8>) {
    let (local, mut vault, file) = saves_vault(sandbox);
    vault.unlock(&saves_password()).unwrap();
    vault.set_pin(secrets, &saves_password(), PIN).unwrap();
    vault.lock();
    (local, vault, file)
}

fn pin_file(sandbox: &Sandbox, id: &FolderId) -> Option<Value> {
    let text = fs::read_to_string(sandbox.vault_dir(id).join("pin.json")).ok()?;
    Some(serde_json::from_str(&text).unwrap())
}

fn tries(sandbox: &Sandbox, id: &FolderId) -> u64 {
    pin_file(sandbox, id).unwrap()["wrongTries"]
        .as_u64()
        .unwrap()
}

fn change_pin_file(sandbox: &Sandbox, id: &FolderId, change: impl FnOnce(&mut Value)) {
    let mut file = pin_file(sandbox, id).unwrap();
    change(&mut file);
    fs::write(sandbox.vault_dir(id).join("pin.json"), file.to_string()).unwrap();
}

/// A vault's file with one part of its header's text changed and its
/// checksum put right, as someone who can change the file can; its MAC is
/// as it was, so no key takes it.
fn rewritten(file: &[u8], old: &str, new: &str) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    let length = u32::from_be_bytes(file[12..16].try_into().unwrap()) as usize;
    let header = std::str::from_utf8(&file[16..16 + length]).unwrap();
    assert_eq!(header.matches(old).count(), 1, "{old} in {header}");
    let header = header.replace(old, new);
    let mut out = file[..12].to_vec();
    out.extend_from_slice(&u32::try_from(header.len()).unwrap().to_be_bytes());
    out.extend_from_slice(header.as_bytes());
    let checksum = Sha256::digest(&out);
    out.extend_from_slice(&checksum);
    out.extend_from_slice(&file[16 + length + CHECKSUM..]);
    out
}

fn put(sandbox: &Sandbox, id: &FolderId, file: &[u8]) {
    fs::write(sandbox.vault_dir(id).join("vault"), file).unwrap();
}

fn use_master_password() -> LocalError {
    LocalError::UseMasterPassword { with: A_PIN }
}

#[test]
fn the_pin_set_through_the_vault_is_the_vectors_byte_for_byte_and_opens_with_the_kept_vault_id() {
    let sandbox = Sandbox::new();
    let secrets = MemorySecretStore::default();
    let p = &vectors()["pin"];
    let (_, mut vault, _) = saves_vault(&sandbox);
    vault.unlock(&saves_password()).unwrap();
    vault
        .set_pin_with(
            &secrets,
            &saves_password(),
            text(&p["pin"]),
            b64(&p["salt"]).try_into().unwrap(),
            b64(&p["iv"]).try_into().unwrap(),
        )
        .unwrap();
    // The file: the vector's `madeFor`, the vault id it was made for (the
    // vector's `userId`), no count, and the record sealed to the device for
    // this device's id for the vault, which opens to the vector's record.
    let id = vector_id();
    let file = pin_file(&sandbox, &id).unwrap();
    assert_eq!(file["madeFor"], p["madeFor"]);
    assert_eq!(file["vaultId"], p["userId"]);
    assert_eq!(file["wrongTries"], 0);
    assert_eq!(file["version"], 1);
    let sealed = b64(&file["sealed"]);
    let record = secrets.open_from_device(id.as_str(), &sealed).unwrap();
    assert_eq!(std::str::from_utf8(&record).unwrap(), text(&p["record"]));
    // Sealed for this id, never another's.
    assert!(secrets
        .open_from_device("0123456789abcdef0123456789abcdef", &sealed)
        .is_none());
    assert_eq!(p["server"], SERVER);
    assert_eq!(p["account"], id.as_str());

    // Opened through the vault's own call: the vector's user key.
    vault.lock();
    vault.unlock_with_pin(&secrets, text(&p["pin"])).unwrap();
    assert!(*vault.user_key().unwrap() == saves_key());
    assert!(vault.opened_with_pin());

    // An account's PIN key, for the same PIN and ids on a server, is
    // another, and doesn't open it.
    let record = Record::from_json(&record).unwrap();
    let account = For {
        server: text(&p["asAnAccounts"]["server"]),
        user_id: text(&p["userId"]),
        account: text(&p["account"]),
    };
    assert!(matches!(
        record.open(text(&p["pin"]), &account),
        Ok(Opened::WrongPin)
    ));
}

#[test]
fn a_rewritten_vault_id_counts_nothing_keeps_the_pin_and_asks_for_the_master_password() {
    let sandbox = Sandbox::new();
    let secrets = MemorySecretStore::default();
    let (_, mut vault, file) = with_pin(&sandbox, &secrets);
    let id = vector_id();
    let vault_id = text(&vectors()["saves"]["vaultId"]);
    // Another id, as long, its checksum put right: the file still reads whole.
    let other = "7b1d2c4e-55aa-4c0f-9e3b-2a6d8f1c0e94";
    assert_eq!(other.len(), vault_id.len());
    put(&sandbox, &id, &rewritten(&file, vault_id, other));
    // Right or wrong: nothing counted.
    for pin in [PIN, WRONG] {
        for _ in 0..5 {
            assert_eq!(
                vault.unlock_with_pin(&secrets, pin),
                Err(use_master_password())
            );
            assert_eq!(tries(&sandbox, &id), 0);
        }
    }
    assert!(!vault.is_unlocked());
    assert_eq!(vault.pin_status(&secrets), PinStatus::On);
    // The master password doesn't open it either: something changed the
    // file. Nothing is removed.
    assert_eq!(
        vault.unlock(&saves_password()),
        Err(LocalError::File(FileError::Changed))
    );
    assert_eq!(vault.pin_status(&secrets), PinStatus::On);
    // The file put back: the PIN opens it.
    put(&sandbox, &id, &file);
    vault.unlock_with_pin(&secrets, PIN).unwrap();
    assert!(*vault.user_key().unwrap() == saves_key());
}

#[test]
fn a_changed_file_alone_turns_neither_off() {
    let sandbox = Sandbox::new();
    let secrets = MemorySecretStore::default();
    let (_, mut vault, file) = with_pin(&sandbox, &secrets);
    let id = vector_id();
    // A changed save count, its checksum put right: the key and the vault
    // id are the PIN's, so the right PIN is tried, opens its record, and
    // gives a key the header's MAC doesn't take.
    put(
        &sandbox,
        &id,
        &rewritten(&file, "\"saved\":4", "\"saved\":7"),
    );
    for _ in 0..6 {
        assert_eq!(
            vault.unlock_with_pin(&secrets, PIN),
            Err(use_master_password())
        );
        assert_eq!(tries(&sandbox, &id), 0, "the right PIN puts the count back");
    }
    // A biometric key, the right one, isn't taken either: kept, and only
    // its hash, until the vault opens.
    let biometrics = LocalError::UseMasterPassword { with: "biometrics" };
    assert_eq!(
        vault.unlock_with_biometric_key(&saves_key(), "biometrics"),
        Err(biometrics)
    );
    assert!(vault.failed_key_kept());
    // The master password doesn't open the changed file: nothing goes.
    assert_eq!(
        vault.unlock(&saves_password()),
        Err(LocalError::File(FileError::Changed))
    );
    assert!(!vault.take_stale_biometric());
    assert_eq!(vault.pin_status(&secrets), PinStatus::On);
    // Put back, the master password opens it, with the same user key the
    // biometric key was: it stays.
    put(&sandbox, &id, &file);
    vault.unlock(&saves_password()).unwrap();
    assert!(!vault.take_stale_biometric());
    assert!(!vault.failed_key_kept());
    assert_eq!(vault.pin_status(&secrets), PinStatus::On);
    vault.lock();
    vault
        .unlock_with_biometric_key(&saves_key(), "biometrics")
        .unwrap();
    vault.lock();
    vault.unlock_with_pin(&secrets, PIN).unwrap();
}

#[test]
fn an_old_key_goes_only_once_the_master_password_opens_the_vault_with_another() {
    let sandbox = Sandbox::new();
    let secrets = MemorySecretStore::default();
    let (local, mut vault, _) = with_pin(&sandbox, &secrets);
    let id = vector_id();
    // A new master password set elsewhere: the vectors' save 5, the same
    // vault under a new key.
    let changed = b64(&vectors()["newPassword"]["save5"]["file"]);
    put(&sandbox, &id, &changed);
    // The PIN was made for another `key`: the master password is asked
    // for, with no try counted, right or wrong.
    for pin in [PIN, WRONG] {
        assert_eq!(
            vault.unlock_with_pin(&secrets, pin),
            Err(use_master_password())
        );
        assert_eq!(tries(&sandbox, &id), 0);
    }
    // So is a biometric key, the old user key.
    assert_eq!(
        vault.unlock_with_biometric_key(&saves_key(), "Windows Hello"),
        Err(LocalError::UseMasterPassword {
            with: "Windows Hello"
        })
    );
    // The old master password doesn't open it: nothing goes.
    assert!(matches!(
        vault.unlock(&saves_password()),
        Err(LocalError::WrongPassword { .. })
    ));
    assert!(!vault.take_stale_biometric());
    assert_eq!(vault.pin_status(&secrets), PinStatus::On);
    // The new one does, with another user key: both go.
    let new = b64(&vectors()["newPassword"]["passwordBytes"]);
    vault.unlock(&new).unwrap();
    assert_eq!(vault.pin_status(&secrets), PinStatus::Off);
    assert!(pin_file(&sandbox, &id).is_none());
    assert!(vault.take_stale_biometric());
    assert!(!vault.take_stale_biometric(), "taken once");

    // After a restart, nothing failed in this run: the master password
    // removes no biometric key until one fails again.
    let mut again = LocalVault::locked(&local, id.clone());
    again.unlock(&new).unwrap();
    assert!(!again.take_stale_biometric());
    again.lock();
    assert!(again
        .unlock_with_biometric_key(&saves_key(), "Touch ID")
        .is_err());
    again.unlock(&new).unwrap();
    assert!(again.take_stale_biometric());
}

#[test]
fn a_new_master_password_removes_both_and_starts_the_check_again() {
    let (sandbox, _, mut vault) = made();
    let secrets = MemorySecretStore::default();
    vault.set_pin(&secrets, &typed("decomposed"), PIN).unwrap();
    let id = vault.id().clone();
    // Its check, passed once and waiting for the second.
    let later = std::time::SystemTime::now() + std::time::Duration::from_secs(4 * 24 * 60 * 60);
    vault.remembered_after_master_password(later).unwrap();
    assert_eq!(remembered(&sandbox, &id)["passed"], 1);
    vault
        .change_password(&typed("composed"), NEW_COMPOSED.as_bytes())
        .unwrap();
    assert!(pin_file(&sandbox, &id).is_none());
    assert_eq!(vault.pin_status(&secrets), PinStatus::Off);
    assert!(vault.take_stale_biometric());
    assert_eq!(remembered(&sandbox, &id)["passed"], 0);
    // A PIN can be set again, with the new one.
    vault
        .set_pin(&secrets, NEW_COMPOSED.as_bytes(), PIN)
        .unwrap();
    vault.lock();
    vault.unlock_with_pin(&secrets, PIN).unwrap();
}

fn remembered(sandbox: &Sandbox, id: &FolderId) -> Value {
    serde_json::from_str(
        &fs::read_to_string(sandbox.vault_dir(id).join("remembered.json")).unwrap(),
    )
    .unwrap()
}

#[test]
fn deleting_takes_the_pin_with_the_folder_and_restoring_as_its_own_has_none_while_replace_keeps_it()
{
    let sandbox = Sandbox::new();
    let secrets: Arc<MemorySecretStore> = Arc::new(MemorySecretStore::default());
    let mut accounts = Accounts::open(&sandbox.app(), secrets.clone());
    let id = accounts.make_local(&typed("composed"), "Mine").unwrap();
    let vault = accounts.local(&id).unwrap();
    vault.set_pin(&*secrets, &typed("composed"), PIN).unwrap();
    let backup = sandbox.outside().join("Mine.pbvault");
    vault.back_up(&backup, false).unwrap();
    let folder = FolderId::parse(&id).unwrap();
    assert!(pin_file(&sandbox, &folder).is_some());

    // "Replace" with a backup under this vault's master password: the PIN
    // still opens it, and stays.
    accounts
        .restore_open(&backup, &typed("decomposed"))
        .unwrap();
    assert_eq!(accounts.restore(&id).unwrap(), id);
    let vault = accounts.local(&id).unwrap();
    assert_eq!(vault.pin_status(&*secrets), PinStatus::On);
    vault.lock();
    vault.unlock_with_pin(&*secrets, PIN).unwrap();

    // Deleting it: its folder, the PIN in it, goes.
    accounts.delete_local(&id, &typed("composed")).unwrap();
    assert!(!sandbox.vault_dir(&folder).exists());

    // Restored as its own: a new id here, no PIN, and its check from now.
    accounts.restore_open(&backup, &typed("composed")).unwrap();
    let own = accounts.restore("").unwrap();
    assert_ne!(own, id);
    let own_folder = FolderId::parse(&own).unwrap();
    assert!(pin_file(&sandbox, &own_folder).is_none());
    assert_eq!(
        accounts.local(&own).unwrap().pin_status(&*secrets),
        PinStatus::Off
    );
    // Its check has no dates until a PIN or biometrics is turned on, or the
    // master password opens it: here, a PIN.
    assert!(!sandbox
        .vault_dir(&own_folder)
        .join("remembered.json")
        .exists());
    let vault = accounts.local(&own).unwrap();
    vault.set_pin(&*secrets, &typed("composed"), PIN).unwrap();
    assert_eq!(remembered(&sandbox, &own_folder)["passed"], 0);
}

/// "Replace" with a backup from before a new master password (D45): the PIN
/// and the biometric key opened the vault that was here, so both go and the
/// check starts again, as after a new master password; then a PIN can be set
/// with the backup's, and opens it.
#[test]
fn replace_under_another_master_password_removes_both_and_starts_the_check_again() {
    let sandbox = Sandbox::new();
    let secrets: Arc<MemorySecretStore> = Arc::new(MemorySecretStore::default());
    let mut accounts = Accounts::open(&sandbox.app(), secrets.clone());
    let id = accounts.make_local(&typed("composed"), "Mine").unwrap();
    let backup = sandbox.outside().join("Mine.pbvault");
    let vault = accounts.local(&id).unwrap();
    vault.back_up(&backup, false).unwrap();
    vault
        .change_password(&typed("composed"), NEW_COMPOSED.as_bytes())
        .unwrap();
    let _ = vault.take_stale_biometric();
    vault
        .set_pin(&*secrets, NEW_COMPOSED.as_bytes(), PIN)
        .unwrap();
    let folder = FolderId::parse(&id).unwrap();
    let later = std::time::SystemTime::now() + std::time::Duration::from_secs(4 * 24 * 60 * 60);
    vault.remembered_after_master_password(later).unwrap();
    assert_eq!(remembered(&sandbox, &folder)["passed"], 1);
    accounts.lock(&id);

    let local = Local::in_app_folder(&sandbox.app());
    let mut vault = LocalVault::locked(&local, folder.clone());
    let opened = Backup::open(&backup, &typed("decomposed")).unwrap();
    vault.replace_with(&opened).unwrap();
    assert!(vault.is_unlocked());
    assert!(pin_file(&sandbox, &folder).is_none());
    assert_eq!(vault.pin_status(&*secrets), PinStatus::Off);
    assert!(vault.take_stale_biometric());
    assert_eq!(remembered(&sandbox, &folder)["passed"], 0);
    vault.set_pin(&*secrets, &typed("composed"), PIN).unwrap();
    vault.lock();
    vault.unlock_with_pin(&*secrets, PIN).unwrap();

    // Through the bridge's path, with the same backup again: under the same
    // master password now, so the PIN stays.
    accounts.restore_open(&backup, &typed("composed")).unwrap();
    assert_eq!(accounts.restore(&id).unwrap(), id);
    let vault = accounts.local(&id).unwrap();
    assert_eq!(vault.pin_status(&*secrets), PinStatus::On);
    vault.lock();
    vault.unlock_with_pin(&*secrets, PIN).unwrap();
}

#[test]
fn five_wrong_pins_remove_it_and_the_count_is_kept_across_a_restart() {
    let sandbox = Sandbox::new();
    let secrets = MemorySecretStore::default();
    let (local, mut vault, _) = with_pin(&sandbox, &secrets);
    let id = vector_id();
    for left in [4, 3] {
        assert_eq!(
            vault.unlock_with_pin(&secrets, WRONG),
            Err(LocalError::Core(Error::WrongPin { left }))
        );
    }
    // A restart: the count is the file's.
    let mut vault = LocalVault::locked(&local, id.clone());
    assert_eq!(tries(&sandbox, &id), 2);
    for left in [2, 1] {
        assert_eq!(
            vault.unlock_with_pin(&secrets, WRONG),
            Err(LocalError::Core(Error::WrongPin { left }))
        );
    }
    assert_eq!(
        vault.unlock_with_pin(&secrets, WRONG),
        Err(LocalError::Core(Error::PinTurnedOff))
    );
    assert!(pin_file(&sandbox, &id).is_none());
    assert_eq!(
        vault.unlock_with_pin(&secrets, PIN),
        Err(LocalError::Core(Error::NoPin))
    );
    // The master password still opens it.
    vault.unlock(&saves_password()).unwrap();
}

#[test]
fn the_count_is_read_before_anything_is_derived_and_written_before_too() {
    let sandbox = Sandbox::new();
    let secrets = MemorySecretStore::default();
    let (_, mut vault, _) = with_pin(&sandbox, &secrets);
    let id = vector_id();
    // Something that can't be a PIN isn't a try.
    assert_eq!(
        vault.unlock_with_pin(&secrets, "12"),
        Err(LocalError::Core(Error::Refused(
            "a PIN needs at least 4 characters"
        )))
    );
    assert_eq!(tries(&sandbox, &id), 0);
    // A count that can't be written first refuses the try, the right PIN
    // even: nothing is derived for it.
    let in_the_way = sandbox.vault_dir(&id).join("pin.json.partial");
    fs::create_dir(&in_the_way).unwrap();
    assert!(vault.unlock_with_pin(&secrets, PIN).is_err());
    assert!(!vault.is_unlocked());
    assert_eq!(tries(&sandbox, &id), 0);
    fs::remove_dir(&in_the_way).unwrap();
    // Without the memory: no try counted, and the PIN stays.
    without_memory(|| {
        assert_eq!(
            vault.unlock_with_pin(&secrets, PIN),
            Err(LocalError::Core(Error::NoMemory))
        );
    });
    assert_eq!(tries(&sandbox, &id), 0);
    // Five on record refuse the right PIN, before the seal is opened: with
    // a seal that's nothing at all, the answer is still that it was turned
    // off.
    change_pin_file(&sandbox, &id, |file| {
        file["wrongTries"] = 5.into();
        file["sealed"] = "AAAA".into();
    });
    assert_eq!(
        vault.unlock_with_pin(&secrets, PIN),
        Err(LocalError::Core(Error::PinTurnedOff))
    );
    assert!(pin_file(&sandbox, &id).is_none());
}

#[test]
fn the_master_password_clears_the_count_and_a_seal_that_doesnt_open_removes_the_pin() {
    let sandbox = Sandbox::new();
    let secrets = MemorySecretStore::default();
    let (_, mut vault, _) = with_pin(&sandbox, &secrets);
    let id = vector_id();
    vault.unlock_with_pin(&secrets, WRONG).unwrap_err();
    assert_eq!(tries(&sandbox, &id), 1);
    vault.unlock(&saves_password()).unwrap();
    assert_eq!(tries(&sandbox, &id), 0);
    vault.lock();
    // Another device's key (or this one's, gone): not a wrong try, and the
    // PIN goes.
    let elsewhere = MemorySecretStore::default();
    assert_eq!(
        vault.unlock_with_pin(&elsewhere, PIN),
        Err(LocalError::Core(Error::NoPin))
    );
    assert!(pin_file(&sandbox, &id).is_none());
}

#[test]
fn a_file_this_version_cant_read_or_one_without_its_vault_id_is_no_pin() {
    let sandbox = Sandbox::new();
    let secrets = MemorySecretStore::default();
    let (_, mut vault, _) = with_pin(&sandbox, &secrets);
    let id = vector_id();
    change_pin_file(&sandbox, &id, |file| {
        file.as_object_mut().unwrap().remove("vaultId");
    });
    assert_eq!(vault.pin_status(&secrets), PinStatus::Off);
    assert_eq!(
        vault.unlock_with_pin(&secrets, PIN),
        Err(LocalError::Core(Error::NoPin))
    );
    assert!(pin_file(&sandbox, &id).is_none());
}

#[test]
fn biometrics_cant_be_turned_on_in_a_session_a_pin_opened() {
    let sandbox = Sandbox::new();
    let secrets = MemorySecretStore::default();
    let (_, mut vault, _) = with_pin(&sandbox, &secrets);
    assert!(vault.user_key_for_biometric().is_none(), "locked");
    vault.unlock_with_pin(&secrets, PIN).unwrap();
    assert!(vault.user_key_for_biometric().is_none());
    vault.lock();
    assert!(
        !vault.opened_with_pin(),
        "locked, it's no session a PIN opened"
    );
    vault.unlock(&saves_password()).unwrap();
    assert!(*vault.user_key_for_biometric().unwrap() == saves_key());
    vault.lock();
    vault
        .unlock_with_biometric_key(&saves_key(), "biometrics")
        .unwrap();
    assert!(!vault.opened_with_pin());
    assert!(vault.user_key_for_biometric().is_some());
}

#[test]
fn setting_one_needs_its_master_password_a_device_that_seals_and_4_to_128_characters() {
    let (sandbox, _, mut vault) = made();
    let secrets = MemorySecretStore::default();
    let id = vault.id().clone();
    assert_eq!(vault.pin_status(&secrets), PinStatus::Off);
    assert!(matches!(
        vault.set_pin(&secrets, b"not the master password", PIN),
        Err(LocalError::WrongPassword { .. })
    ));
    assert!(vault.set_pin(&secrets, &typed("composed"), "123").is_err());
    let cant = MemorySecretStore::without_device_seal();
    assert_eq!(vault.pin_status(&cant), PinStatus::Unsupported);
    assert!(vault.set_pin(&cant, &typed("composed"), PIN).is_err());
    // Said first, before the master password is checked or anything derived.
    assert_eq!(
        vault.set_pin(&cant, b"not the master password", PIN),
        Err(LocalError::Core(Error::Refused(
            "this device can't keep a PIN safely"
        )))
    );
    assert_eq!(
        vault.unlock_with_pin(&cant, PIN),
        Ok(()),
        "open already: nothing to do"
    );
    assert!(pin_file(&sandbox, &id).is_none());
    // Typed decomposed, the master password is the vault's, in NFC.
    vault
        .set_pin(&secrets, &typed("decomposed"), "  p\u{e9}n 7 ")
        .unwrap();
    assert_eq!(vault.pin_status(&secrets), PinStatus::On);
    // The PIN is never in its file.
    let file = fs::read_to_string(sandbox.vault_dir(&id).join("pin.json")).unwrap();
    assert!(!file.contains("p\u{e9}n 7"));
    vault.lock();
    // As typed: trimmed, it's another PIN.
    assert_eq!(
        vault.unlock_with_pin(&secrets, "p\u{e9}n 7"),
        Err(LocalError::Core(Error::WrongPin { left: 4 }))
    );
    vault.unlock_with_pin(&secrets, "  p\u{e9}n 7 ").unwrap();
    // Locked, there's nothing to set it on.
    vault.lock();
    assert_eq!(
        vault.set_pin(&secrets, &typed("composed"), PIN),
        Err(LocalError::Locked)
    );
    // Turned off.
    vault.remove_pin().unwrap();
    assert_eq!(vault.pin_status(&secrets), PinStatus::Off);
    vault.remove_pin().unwrap();
}

#[test]
fn a_read_only_vault_takes_a_pin() {
    let (_sandbox, _, mut vault) = made();
    let secrets = MemorySecretStore::default();
    test_hooks::given_here(Policy {
        local_vaults: Some("off".into()),
        ..Policy::default()
    });
    let set = vault.set_pin(&secrets, &typed("composed"), PIN);
    let opened = set.clone().and_then(|()| {
        vault.lock();
        vault.unlock_with_pin(&secrets, PIN)
    });
    let removed = vault.remove_pin();
    test_hooks::given_here(Policy::default());
    set.unwrap();
    opened.unwrap();
    removed.unwrap();
}

#[test]
fn one_vaults_pin_never_opens_or_touches_anothers() {
    let sandbox = Sandbox::new();
    let secrets: Arc<MemorySecretStore> = Arc::new(MemorySecretStore::default());
    let mut accounts = Accounts::open(&sandbox.app(), secrets.clone());
    let one = accounts.make_local(&typed("composed"), "One").unwrap();
    let two = accounts.make_local(&typed("composed"), "Two").unwrap();
    for id in [&one, &two] {
        let vault = accounts.local(id).unwrap();
        vault.set_pin(&*secrets, &typed("composed"), PIN).unwrap();
        vault.lock();
    }
    let dir = |id: &str| sandbox.vault_dir(&FolderId::parse(id).unwrap());
    let read = |id: &str| -> Value {
        serde_json::from_str(&fs::read_to_string(dir(id).join("pin.json")).unwrap()).unwrap()
    };
    let (ones, twos) = (read(&one), read(&two));
    // Two's file in one's folder, said to be for one's vault and key: the
    // seal is two's id's, so it doesn't open as one's, and the PIN goes
    // from one only.
    let mut moved = twos.clone();
    moved["vaultId"] = ones["vaultId"].clone();
    moved["madeFor"] = ones["madeFor"].clone();
    fs::write(dir(&one).join("pin.json"), moved.to_string()).unwrap();
    assert_eq!(
        accounts
            .local(&one)
            .unwrap()
            .unlock_with_pin(&*secrets, PIN),
        Err(LocalError::Core(Error::NoPin))
    );
    assert!(!dir(&one).join("pin.json").exists());
    // As it was, for two's vault and key: made for another vault, so the
    // master password is asked for, and once it opens one, the PIN goes.
    fs::write(dir(&one).join("pin.json"), twos.to_string()).unwrap();
    let vault = accounts.local(&one).unwrap();
    assert_eq!(
        vault.unlock_with_pin(&*secrets, PIN),
        Err(use_master_password())
    );
    assert!(dir(&one).join("pin.json").exists());
    vault.unlock(&typed("composed")).unwrap();
    assert!(!dir(&one).join("pin.json").exists());
    // Two's own is as it was, and opens two.
    assert_eq!(read(&two), twos);
    accounts
        .local(&two)
        .unwrap()
        .unlock_with_pin(&*secrets, PIN)
        .unwrap();
}

#[test]
fn a_failed_key_is_let_go_of_once_the_vault_opens_another_way() {
    let sandbox = Sandbox::new();
    let secrets = MemorySecretStore::default();
    let (_, mut vault, _) = with_pin(&sandbox, &secrets);
    // A key that isn't the vault's: kept, as its hash, until it opens.
    let other = SymmetricKey::generate();
    assert!(vault
        .unlock_with_biometric_key(&other, "biometrics")
        .is_err());
    assert!(vault.failed_key_kept());
    // The PIN opens it: let go of, so the master password later removes
    // nothing for it.
    vault.unlock_with_pin(&secrets, PIN).unwrap();
    assert!(!vault.failed_key_kept());
    vault.lock();
    vault.unlock(&saves_password()).unwrap();
    assert!(!vault.take_stale_biometric());
}
