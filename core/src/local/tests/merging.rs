//! The merge (vault.rs, `commit`; edit.rs): two handles on one vault in
//! this process, then two real processes (the test program run again, as
//! processes.rs does it), changing different items (both kept), the same
//! item (the second refused, nothing lost), and one setting a new master
//! password while the other saves.

use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use base64::{engine::general_purpose::STANDARD, Engine};
use zeroize::Zeroizing;

use super::super::edit::{Change, List, Refused, Step};
use super::super::*;
use super::saving::Sandbox;
use super::vault::{login, made, typed, NEW_COMPOSED, NEW_DECOMPOSED};
use crate::crypto::SymmetricKey;
use crate::vault::ItemDraft;

/// A third master password.
const THIRD: &str = "Hx7$kTq2-Rn5!wBz8mc";

/// The child's names for the master passwords.
fn password(name: &str) -> Vec<u8> {
    match name {
        "composed" => typed("composed"),
        "new" => NEW_COMPOSED.as_bytes().to_vec(),
        "third" => THIRD.as_bytes().to_vec(),
        other => panic!("{other}"),
    }
}

/// The names of a vault's items, in order.
fn names(vault: &LocalVault) -> Vec<String> {
    vault
        .vault()
        .unwrap()
        .items
        .iter()
        .map(|item| item.name.clone())
        .collect()
}

fn password_of(vault: &LocalVault, id: &str) -> String {
    vault
        .vault()
        .unwrap()
        .item(id)
        .unwrap()
        .password
        .as_deref()
        .unwrap()
        .to_string()
}

/// An item as it is, with another password.
fn with_password(vault: &LocalVault, id: &str, password: &str) -> ItemDraft {
    let mut draft = ItemDraft::of(vault.vault().unwrap().item(id).unwrap());
    draft.password = Some(Zeroizing::new(password.to_owned()));
    draft
}

/// A vault with one item, open in two handles.
fn two_handles() -> (Sandbox, Local, LocalVault, LocalVault, String) {
    let (sandbox, local, mut a) = made();
    let shared = a.save(None, &login("Shared", "pw-0")).unwrap();
    let key = a.user_key().unwrap().clone();
    let mut b = LocalVault::locked(&local, a.id().clone());
    b.unlock_with_key(&key).unwrap();
    (sandbox, local, a, b, shared)
}

/// The vault as it is on the disk, opened again.
fn on_disk(local: &Local, vault: &LocalVault, password: &[u8]) -> LocalVault {
    let mut again = LocalVault::locked(local, vault.id().clone());
    again.unlock(password).unwrap();
    again
}

#[test]
fn two_handles_changing_different_items_both_keep_their_change() {
    let (_sandbox, local, mut a, mut b, shared) = two_handles();
    a.save(None, &login("From A", "pw-a")).unwrap();
    // B's save finds A's on the disk, takes it, and makes its change there.
    b.save(None, &login("From B", "pw-b")).unwrap();
    assert_eq!(names(&b), ["From A", "From B", "Shared"]);
    let from_a = b.vault().unwrap().items[0].id.clone();
    // Different existing items, edited in each.
    a.save(Some(&shared), &with_password(&a, &shared, "pw-1"))
        .unwrap();
    b.save(Some(&from_a), &with_password(&b, &from_a, "pw-a2"))
        .unwrap();
    let disk = on_disk(&local, &a, &typed("composed"));
    assert_eq!(names(&disk), ["From A", "From B", "Shared"]);
    assert_eq!(password_of(&disk, &shared), "pw-1");
    assert_eq!(password_of(&disk, &from_a), "pw-a2");
    // A folder in one, an item in the other.
    let folder = a.create_folder("Work").unwrap();
    b.save(None, &login("From B 2", "pw")).unwrap();
    let disk = on_disk(&local, &a, &typed("composed"));
    assert_eq!(disk.vault().unwrap().folders[&folder], "Work");
    assert_eq!(names(&disk), ["From A", "From B", "From B 2", "Shared"]);
}

#[test]
fn two_handles_changing_the_same_item_refuse_the_second_and_lose_nothing() {
    let (sandbox, local, mut a, mut b, shared) = two_handles();
    a.save(Some(&shared), &with_password(&a, &shared, "pw-a"))
        .unwrap();
    let file = std::fs::read(sandbox.vault_dir(a.id()).join("vault")).unwrap();
    let typed_in_b = with_password(&b, &shared, "pw-b");
    assert_eq!(
        b.save(Some(&shared), &typed_in_b),
        Err(LocalError::Changed {
            id: shared.clone(),
            folder: false
        })
    );
    // Nothing was saved, and B shows what's on the disk: A's.
    assert_eq!(
        std::fs::read(sandbox.vault_dir(a.id()).join("vault")).unwrap(),
        file
    );
    assert_eq!(password_of(&b, &shared), "pw-a");
    // What B typed is still the caller's: saved again, on what's there now.
    b.save(Some(&shared), &typed_in_b).unwrap();
    let disk = on_disk(&local, &a, &typed("decomposed"));
    assert_eq!(password_of(&disk, &shared), "pw-b");
    // A's password is in its history, not lost.
    let history = disk
        .vault()
        .unwrap()
        .item(&shared)
        .unwrap()
        .kept
        .password_history
        .len();
    assert_eq!(history, 2);

    // Any change to it counts: a favorite, against an edit.
    let mut favorite = ItemDraft::of(a.vault().unwrap().item(&shared).unwrap());
    favorite.favorite = true;
    assert!(matches!(
        a.save(Some(&shared), &favorite),
        Err(LocalError::Changed { .. })
    ));
    // A folder renamed in both.
    let folder = a.create_folder("Work").unwrap();
    b.save(None, &login("Sync", "pw")).unwrap();
    b.rename_folder(&folder, "Office").unwrap();
    assert_eq!(
        a.rename_folder(&folder, "Home"),
        Err(LocalError::Changed {
            id: folder.clone(),
            folder: true
        })
    );
    assert_eq!(a.vault().unwrap().folders[&folder], "Office");
    // A folder deleted in one that the other put an item in.
    let mut into = ItemDraft::of(b.vault().unwrap().item(&shared).unwrap());
    into.folder_id = Some(folder.clone());
    b.save(Some(&shared), &into).unwrap();
    assert_eq!(
        a.delete_folder(&folder),
        Err(LocalError::Changed {
            id: folder.clone(),
            folder: true
        })
    );
    let disk = on_disk(&local, &a, &typed("composed"));
    assert_eq!(
        disk.vault()
            .unwrap()
            .item(&shared)
            .unwrap()
            .folder_id
            .as_deref(),
        Some(folder.as_str())
    );
    // Taken in, it deletes it, and the item goes in no folder.
    a.delete_folder(&folder).unwrap();
    assert_eq!(a.vault().unwrap().item(&shared).unwrap().folder_id, None);
    // An item deleted for good by the other (made on the body here, as the
    // trash will) refuses an edit to it.
    let mut c = on_disk(&local, &a, &typed("composed"));
    let gone = c
        .vault()
        .unwrap()
        .items
        .iter()
        .find(|i| i.name == "Sync")
        .unwrap()
        .id
        .clone();
    let edit = with_password(&a, &gone, "pw-x");
    let text = item_text_of(&c, &gone);
    delete_for_good(&mut c, &gone, &text);
    assert_eq!(
        a.save(Some(&gone), &edit),
        Err(LocalError::Changed {
            id: gone.clone(),
            folder: false
        })
    );
    assert!(a.vault().unwrap().item(&gone).is_none());
}

pub(super) fn item_text_of(vault: &LocalVault, id: &str) -> String {
    let mut found = None;
    super::super::json::each_field(vault.body_text().unwrap(), |name, value| {
        if name == "ciphers" {
            super::super::json::each_element(value, |item| {
                if super::super::edit::id_of(item).as_deref() == Some(id) {
                    found = Some(item.to_owned());
                }
                true
            });
        }
        true
    });
    found.unwrap()
}

/// Deletes an item for good, as the second part's trash will.
fn delete_for_good(vault: &mut LocalVault, id: &str, text: &str) {
    let change = Change {
        steps: vec![Step {
            list: List::Items,
            id: id.to_owned(),
            was: Some(text.to_owned()),
            now: None,
        }],
        removed: vec![(id.to_owned(), crate::vault::now_iso8601())],
        emptied: Vec::new(),
        folders: Vec::new(),
        icons: None,
    };
    vault.commit_for_tests(&change).unwrap();
}

#[test]
fn a_change_made_on_a_body_touches_only_what_it_names_and_refuses_what_isnt_what_it_had() {
    let text = r#"{"name":"n", "laterPart" : {"kept":[1, 2]},"folders":[],"ciphers":[{"id":"a","x":1},
 {"id":"b","x":2}],"removed":[],"files":[]}"#;
    let put = |id: &str, was: Option<&str>, now: Option<&str>| {
        Change::of(Step {
            list: List::Items,
            id: id.into(),
            was: was.map(str::to_owned),
            now: now.map(str::to_owned),
        })
    };
    // In place: every other byte stays, whitespace included.
    let changed = put(
        "b",
        Some(r#"{"id":"b","x":2}"#),
        Some(r#"{"id":"b","x":3}"#),
    )
    .made_on(text)
    .unwrap();
    assert_eq!(*changed, text.replace(r#""x":2"#, r#""x":3"#));
    // A new one, and one deleted for good.
    let added = put("c", None, Some(r#"{"id":"c"}"#)).made_on(text).unwrap();
    assert!(
        added.contains(r#"{"id":"b","x":2},{"id":"c"}]"#),
        "{}",
        *added
    );
    assert!(added.starts_with(r#"{"name":"n", "laterPart" : {"kept":[1, 2]},"#));
    let removed = put("a", Some(r#"{"id":"a","x":1}"#), None)
        .made_on(text)
        .unwrap();
    assert!(
        removed.contains(r#""ciphers":[{"id":"b","x":2}]"#),
        "{}",
        *removed
    );
    // Not what it had: changed, gone, or an id that's taken.
    for (step, why) in [
        (put("b", Some(r#"{"id":"b","x":9}"#), Some("{}")), "changed"),
        (put("z", Some(r#"{"id":"z"}"#), None), "gone"),
        (put("a", None, Some(r#"{"id":"a"}"#)), "taken"),
    ] {
        assert!(
            matches!(step.made_on(text), Err(Refused::Changed(List::Items, _))),
            "{why}"
        );
    }
    // Two of an id: neither is the one it had.
    let twice = r#"{"ciphers":[{"id":"a"},{"id":"a"}]}"#;
    assert!(put("a", Some(r#"{"id":"a"}"#), None)
        .made_on(twice)
        .is_err());
    // A list given twice isn't changed.
    let two_lists = r#"{"ciphers":[],"folders":[],"folders":[]}"#;
    assert_eq!(
        put("a", None, Some(r#"{"id":"a"}"#)).made_on(two_lists),
        Err(Refused::Damaged)
    );
    // A body with no folders list has no folder to rename.
    let rename = Change::of(Step {
        list: List::Folders,
        id: "f".into(),
        was: Some(r#"{"id":"f"}"#.into()),
        now: Some(r#"{"id":"f","name":"x"}"#.into()),
    });
    assert_eq!(
        rename.made_on(r#"{"ciphers":[]}"#),
        Err(Refused::Changed(List::Folders, "f".into()))
    );
    // A body with no folders or removed list gets them.
    let bare = r#"{"ciphers":[]}"#;
    let folder = Change {
        steps: vec![Step {
            list: List::Folders,
            id: "f".into(),
            was: None,
            now: Some(r#"{"id":"f"}"#.into()),
        }],
        removed: vec![("old".into(), "2026-12-02T00:00:00.000Z".into())],
        emptied: Vec::new(),
        folders: Vec::new(),
        icons: None,
    };
    assert_eq!(
        *folder.made_on(bare).unwrap(),
        r#"{"ciphers":[],"folders":[{"id":"f"}],"removed":[{"id":"old","date":"2026-12-02T00:00:00.000Z"}]}"#
    );
}

#[test]
fn a_new_master_password_in_one_handle_locks_the_other_as_it_saves_and_the_other_way_it_merges() {
    let (_sandbox, local, mut a, mut b, shared) = two_handles();
    a.change_password(&typed("composed"), NEW_DECOMPOSED.as_bytes())
        .unwrap();
    assert_eq!(
        b.save(None, &login("From B", "pw-b")),
        Err(LocalError::NewPassword)
    );
    assert!(!b.is_unlocked());
    assert!(matches!(
        b.unlock(&typed("composed")),
        Err(LocalError::WrongPassword { .. })
    ));
    b.unlock(NEW_COMPOSED.as_bytes()).unwrap();
    assert_eq!(names(&b), ["Shared"]);
    let (_sandbox, _local, mut a, mut b, _) = two_handles();
    a.change_password(&typed("composed"), NEW_COMPOSED.as_bytes())
        .unwrap();
    assert_eq!(
        b.change_password(&typed("composed"), THIRD.as_bytes()),
        Err(LocalError::NewPassword)
    );
    assert!(!b.is_unlocked());
    b.unlock(NEW_DECOMPOSED.as_bytes()).unwrap();

    // B saves first; A, which hasn't seen it, sets a new password on it.
    let (_sandbox, local2, mut a, mut b, _) = two_handles();
    b.save(None, &login("From B", "pw-b")).unwrap();
    a.change_password(&typed("mixed"), NEW_COMPOSED.as_bytes())
        .unwrap();
    assert_eq!(names(&a), ["From B", "Shared"]);
    let new_key = a.user_key().unwrap().clone();
    let disk = on_disk(&local2, &a, NEW_DECOMPOSED.as_bytes());
    assert_eq!(names(&disk), ["From B", "Shared"]);
    assert_eq!(disk.user_key(), Some(&new_key));
    assert_eq!(
        b.save(None, &login("Late", "pw")),
        Err(LocalError::NewPassword)
    );
    let _ = (local, shared);
}

// Two real processes.

/// The other process, and its two ends.
pub(super) struct Other {
    child: Child,
    to: Option<ChildStdin>,
    from: BufReader<ChildStdout>,
}

impl Other {
    pub(super) fn start(app: &Path, id: &FolderId, key: &SymmetricKey) -> Other {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "local::tests::merging::merging_child",
                "--exact",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("PB_MERGING_CHILD_APP", app)
            .env("PB_MERGING_CHILD_ID", id.as_str())
            .env("PB_MERGING_CHILD_KEY", STANDARD.encode(key.to_bytes()))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let to = child.stdin.take();
        let from = BufReader::new(child.stdout.take().unwrap());
        Other { child, to, from }
    }

    pub(super) fn ask(&mut self, line: &str) -> String {
        let to = self.to.as_mut().unwrap();
        writeln!(to, "{line}").unwrap();
        to.flush().unwrap();
        let mut answer = String::new();
        loop {
            answer.clear();
            assert!(self.from.read_line(&mut answer).unwrap() > 0, "it ended");
            if let Some((_, said)) = answer.trim_end().split_once("pb: ") {
                return said.to_owned();
            }
        }
    }
}

impl Drop for Other {
    fn drop(&mut self) {
        drop(self.to.take());
        let _ = self.child.wait();
    }
}

/// What a save answered, in a word.
fn said(answer: std::result::Result<String, LocalError>) -> String {
    match answer {
        Ok(_) => "saved".into(),
        Err(LocalError::Changed { .. }) => "changed".into(),
        Err(LocalError::NewPassword) => "new password".into(),
        Err(error) => format!("{error:?}"),
    }
}

/// The other process. In an ordinary run there's nothing in its
/// environment, and it does nothing.
#[test]
fn merging_child() {
    let Ok(app) = std::env::var("PB_MERGING_CHILD_APP") else {
        return;
    };
    let id = FolderId::parse(&std::env::var("PB_MERGING_CHILD_ID").unwrap()).unwrap();
    let key = SymmetricKey::from_bytes(
        &STANDARD
            .decode(std::env::var("PB_MERGING_CHILD_KEY").unwrap())
            .unwrap(),
    )
    .unwrap();
    let local = Local::in_app_folder(Path::new(&app));
    let mut vault = LocalVault::locked(&local, id);
    let say = |answer: String| {
        println!("pb: {answer}");
        std::io::stdout().flush().unwrap();
    };
    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap();
        let (command, rest) = line.split_once(' ').unwrap_or((&line, ""));
        let answer = match command {
            "open" => format!("{:?}", vault.unlock_with_key(&key)),
            "add" => said(vault.save(None, &login(rest, "pw"))),
            "edit" => {
                let (id, password) = rest.split_once(' ').unwrap();
                let draft = with_password(&vault, id, password);
                said(vault.save(Some(id), &draft))
            }
            "password" => {
                let (current, new) = rest.split_once(' ').unwrap();
                said(
                    vault
                        .change_password(&password(current), &password(new))
                        .map(|_| String::new()),
                )
            }
            "names" => names(&vault).join(","),
            // The second part's marks (marks.rs).
            "trash" => said(vault.trash(rest).map(|_| String::new())),
            "archive" => said(vault.set_archived(rest, true).map(|_| String::new())),
            "bulk-trash" => {
                let ids: Vec<String> = rest.split(',').map(str::to_owned).collect();
                match vault.bulk(&ids, &crate::app::Bulk::Trash, None) {
                    Ok(outcome) => format!(
                        "done {} skipped {}",
                        outcome.done.join(","),
                        outcome
                            .skipped
                            .iter()
                            .map(|(id, why)| format!("{id}:{}", why.name()))
                            .collect::<Vec<_>>()
                            .join(",")
                    ),
                    Err(error) => format!("{error:?}"),
                }
            }
            "locked" => (!vault.is_unlocked()).to_string(),
            other => panic!("{other}"),
        };
        say(answer);
    }
}

#[test]
fn two_processes_keep_both_changes_refuse_the_second_to_one_item_and_lock_on_a_new_password() {
    let (sandbox, local, mut a) = made();
    let shared = a.save(None, &login("Shared", "pw-0")).unwrap();
    let key = a.user_key().unwrap().clone();
    let mut other = Other::start(&sandbox.app(), a.id(), &key);
    assert_eq!(other.ask("open"), "Ok(())");

    // Different items: both kept, whichever saves first.
    a.save(None, &login("Here", "pw")).unwrap();
    assert_eq!(other.ask("add There"), "saved");
    assert_eq!(other.ask("names"), "Here,Shared,There");
    a.save(None, &login("Here 2", "pw")).unwrap();
    assert_eq!(names(&a), ["Here", "Here 2", "Shared", "There"]);

    // The same item: the second is refused, and the first is kept.
    assert_eq!(other.ask(&format!("edit {shared} pw-there")), "saved");
    let typed_here = with_password(&a, &shared, "pw-here");
    assert!(matches!(
        a.save(Some(&shared), &typed_here),
        Err(LocalError::Changed { .. })
    ));
    assert_eq!(password_of(&a, &shared), "pw-there");
    a.save(Some(&shared), &typed_here).unwrap();
    assert_eq!(other.ask(&format!("edit {shared} pw-late")), "changed");
    let disk = on_disk(&local, &a, &typed("composed"));
    assert_eq!(password_of(&disk, &shared), "pw-here");

    // A new master password there, while this one saves.
    assert_eq!(other.ask("password composed new"), "saved");
    assert_eq!(
        a.save(None, &login("After", "pw")),
        Err(LocalError::NewPassword)
    );
    assert!(!a.is_unlocked());
    a.unlock(NEW_DECOMPOSED.as_bytes()).unwrap();
    assert_eq!(names(&a), ["Here", "Here 2", "Shared", "There"]);
    // And the other way: saved here, then a new password there, by a
    // process that hadn't seen it, is set on what's saved.
    a.save(None, &login("Before", "pw")).unwrap();
    let mut third = Other::start(&sandbox.app(), a.id(), a.user_key().unwrap());
    assert_eq!(third.ask("open"), "Ok(())");
    a.save(None, &login("Unseen", "pw")).unwrap();
    assert_eq!(third.ask("password new third"), "saved");
    assert_eq!(third.ask("names"), "Before,Here,Here 2,Shared,There,Unseen");
    assert_eq!(
        a.save(None, &login("Late", "pw")),
        Err(LocalError::NewPassword)
    );
    a.unlock(THIRD.as_bytes()).unwrap();
    assert_eq!(
        names(&a),
        ["Before", "Here", "Here 2", "Shared", "There", "Unseen"]
    );
    drop(other);
    drop(third);
}
