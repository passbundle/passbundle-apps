//! Master passwords made on this device that couldn't be checked against
//! leaked passwords when the account was made (password_rules.rs,
//! pwned_passwords.rs), for accounts that aren't signed in here yet: kept by
//! the account's server and email in the app's folder
//! (`master-password-checks.json`), never anything of the password. Making an
//! account adds one before the server has it (taken back if the server turns
//! it down, unless it was already waiting); the account's next sign-in or unlock with its master password,
//! after two-step login too, takes it over as the account's own
//! (`MasterPasswordCheck`) and asks. So a first sign-in that fails, the app
//! stopping before it's done, or another account signed in to meanwhile
//! loses nothing, and only the account it was made for asks.

use std::sync::{Arc, Mutex};

use crate::store::Store;

/// Where they're kept, in the app's folder, only while one waits.
const FILE: &str = "master-password-checks.json";

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct Kept {
    waiting: Vec<Waiting>,
}

/// An account whose master password's check waits: its server and email,
/// as the app keeps them.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct Waiting {
    server: String,
    email: String,
}

/// The ones waiting, shared by the accounts on this device. What the disk
/// wouldn't take is kept in memory and written again at the next change; a
/// file that couldn't be read is never written over until it's been read.
#[derive(Clone)]
pub struct PendingChecks(Arc<Mutex<Inner>>);

struct Inner {
    device: Store,
    kept: Kept,
    /// Changed since the disk last took it.
    unsaved: bool,
    /// The file is there but couldn't be read: what's in memory is merged
    /// with it once it can be.
    unread: bool,
}

impl PendingChecks {
    /// The ones kept in the app's folder.
    pub fn open(device: Store) -> PendingChecks {
        let mut inner = Inner {
            device,
            kept: Kept::default(),
            unsaved: false,
            unread: true,
        };
        inner.refresh();
        PendingChecks(Arc::new(Mutex::new(inner)))
    }

    /// The account made here with this server and email waits for its
    /// check. Whether this added it: false when it was already waiting, so
    /// only an adding of its own is ever taken back.
    pub fn add(&self, server: &str, email: &str) -> bool {
        self.change(|kept| {
            let waiting = Waiting {
                server: server.to_owned(),
                email: email.to_owned(),
            };
            if kept.waiting.contains(&waiting) {
                return false;
            }
            kept.waiting.push(waiting);
            true
        })
    }

    /// It doesn't any more: taken over by the account, or never made.
    pub fn remove(&self, server: &str, email: &str) {
        self.change(|kept| {
            kept.waiting
                .retain(|w| !(w.server == server && w.email == email));
        });
    }

    pub fn contains(&self, server: &str, email: &str) -> bool {
        let mut inner = self.0.lock().unwrap_or_else(|e| e.into_inner());
        inner.refresh();
        inner
            .kept
            .waiting
            .iter()
            .any(|w| w.server == server && w.email == email)
    }

    fn change<R>(&self, change: impl FnOnce(&mut Kept) -> R) -> R {
        let mut inner = self.0.lock().unwrap_or_else(|e| e.into_inner());
        inner.refresh();
        let changed = change(&mut inner.kept);
        inner.unsaved = true;
        inner.save();
        changed
    }
}

impl Inner {
    /// Reads the file again where it couldn't be read before, keeping what's
    /// in memory too, and writes again what the disk didn't take. A file
    /// that isn't what this writes (cut short, say) counts as unread.
    fn refresh(&mut self) {
        if self.unread {
            let read = self.device.read_existing(FILE).and_then(|text| {
                text.map_or(Ok(Kept::default()), |t| {
                    serde_json::from_str::<Kept>(&t)
                        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
                })
            });
            match read {
                Ok(on_disk) => {
                    for waiting in on_disk.waiting {
                        if !self.kept.waiting.contains(&waiting) {
                            self.kept.waiting.push(waiting);
                        }
                    }
                    self.unread = false;
                }
                Err(_) => return,
            }
        }
        if self.unsaved {
            self.save();
        }
    }

    fn save(&mut self) {
        if self.unread {
            return;
        }
        let saved = if self.kept.waiting.is_empty() {
            self.device.remove_existing(FILE)
        } else {
            self.device.write(
                FILE,
                &serde_json::to_string_pretty(&self.kept).expect("always serializes"),
            )
        };
        self.unsaved = saved.is_err();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn folder() -> std::path::PathBuf {
        std::env::temp_dir().join(format!("pb-core-pending-{}", uuid::Uuid::new_v4().simple()))
    }

    #[test]
    fn they_are_kept_by_server_and_email_until_taken_back() {
        let dir = folder();
        let pending = PendingChecks::open(Store::new(&dir));
        assert!(!pending.contains("https://a.test", "ana@example.test"));
        assert!(pending.add("https://a.test", "ana@example.test"));
        assert!(!pending.add("https://a.test", "ana@example.test"));
        // Another app opening the folder, as after a restart.
        let again = PendingChecks::open(Store::new(&dir));
        assert!(again.contains("https://a.test", "ana@example.test"));
        assert!(!again.contains("https://b.test", "ana@example.test"));
        assert!(!again.contains("https://a.test", "bo@example.test"));
        let text = std::fs::read_to_string(dir.join(FILE)).unwrap();
        assert_eq!(text.matches("ana@example.test").count(), 1, "{text}");
        again.remove("https://a.test", "ana@example.test");
        assert!(!dir.join(FILE).exists());
        assert!(
            !PendingChecks::open(Store::new(&dir)).contains("https://a.test", "ana@example.test")
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn what_the_disk_wont_take_is_kept_in_memory_and_written_later() {
        let dir = folder();
        // Something in the way of the write's own new file.
        let in_the_way = dir.join(format!("{FILE}.partial"));
        std::fs::create_dir_all(in_the_way.join("in-the-way")).unwrap();
        let pending = PendingChecks::open(Store::new(&dir));
        pending.add("https://a.test", "ana@example.test");
        assert!(pending.contains("https://a.test", "ana@example.test"));
        assert!(!dir.join(FILE).exists());
        std::fs::remove_dir_all(&in_the_way).unwrap();
        // The next look writes it.
        assert!(pending.contains("https://a.test", "ana@example.test"));
        assert!(
            PendingChecks::open(Store::new(&dir)).contains("https://a.test", "ana@example.test")
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_file_that_cant_be_read_is_never_written_over() {
        let dir = folder();
        std::fs::create_dir_all(dir.join(FILE)).unwrap();
        let pending = PendingChecks::open(Store::new(&dir));
        pending.add("https://a.test", "ana@example.test");
        assert!(pending.contains("https://a.test", "ana@example.test"));
        // Still the folder that was there: nothing was written over it.
        assert!(dir.join(FILE).is_dir());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_damaged_file_is_never_written_over_either() {
        let dir = folder();
        let pending = PendingChecks::open(Store::new(&dir));
        pending.add("https://a.test", "ana@example.test");
        let whole = std::fs::read_to_string(dir.join(FILE)).unwrap();
        // Cut short, as by a crash or a full disk mid-write elsewhere.
        let cut = &whole[..whole.len() / 2];
        std::fs::write(dir.join(FILE), cut).unwrap();
        let damaged = PendingChecks::open(Store::new(&dir));
        assert!(damaged.add("https://a.test", "bo@example.test"));
        assert!(damaged.contains("https://a.test", "bo@example.test"));
        assert_eq!(std::fs::read_to_string(dir.join(FILE)).unwrap(), cut);
        // Mended: what's there and what waited in memory, both.
        std::fs::write(dir.join(FILE), &whole).unwrap();
        assert!(damaged.contains("https://a.test", "ana@example.test"));
        assert!(damaged.contains("https://a.test", "bo@example.test"));
        let again = PendingChecks::open(Store::new(&dir));
        assert!(again.contains("https://a.test", "ana@example.test"));
        assert!(again.contains("https://a.test", "bo@example.test"));
        let _ = std::fs::remove_dir_all(dir);
    }
}
