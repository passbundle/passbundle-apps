//! What an import sends (app/transfer.rs, `save_import`), kept until it's
//! done so that nothing is saved twice, however a request fails
//! (meta repo DESIGN.md, "Archive, export, and import in the apps",
//! "Saved once").
//!
//! - **Each item is encrypted once** for each owner it's sent to: Personal,
//!   or an organization. Trying again sends the same bytes.
//! - **What arrived is worked out from the items themselves,** not from
//!   whether a request succeeded. The IV of each encrypted name is random,
//!   and the server keeps and syncs the name as it was sent, so a synced item
//!   whose encrypted name is one that was sent is that item, in the trash or
//!   not. Another item with the same contents isn't. Folders are the same.
//! - **An item that arrived once stays arrived,** whatever happens to it
//!   afterward: an edit encrypts its name again, and it may be deleted.
//! - **Nothing goes under an old key:** what's kept has to open with the
//!   owner's key as it is now (the MAC is checked), or it's made again.
//!
//! - **What the server takes is checked before anything is sent:** notes
//!   no longer than it keeps, and requests no larger than it takes
//!   (`requests`), so a request is never refused for its size halfway
//!   through an import.
//!
//! All of it is encrypted. It's in memory only, and goes when the import does.

use std::collections::{HashMap, HashSet};

use serde_json::Value;

use super::Item;
use crate::app::Destination;
use crate::crypto::{EncString, SymmetricKey};
use crate::error::{Error, Result};
use crate::vault::{Sync, Vault};

/// The longest notes the server keeps, encrypted (its `_max_note_size`
/// unless its operator raised it).
pub(crate) const MOST_NOTES: usize = 10_000;
/// The most a request of items may hold: half of what the server takes in
/// one request (20 MB), for what else the request carries.
pub(crate) const MOST_REQUEST_BYTES: usize = 10 * 1024 * 1024;

const NOTES_TOO_LONG: Error = Error::Refused(
    "an item's notes are longer than your server keeps (about 7,000 characters), so nothing was sent. Shorten them where the file came from, then import it again",
);
const ITEM_TOO_LARGE: Error = Error::Refused(
    "an item is larger than your server takes in one request (10 MB), so nothing was sent",
);

#[derive(Default)]
pub(crate) struct Sending {
    /// The items the server has, by their place in the import: it took
    /// their request, or a sync showed them.
    arrived: HashSet<usize>,
    /// The ones that haven't arrived, as they're sent.
    encrypted: Vec<Encrypted>,
    /// The folders of a Personal import, in the import's order.
    pub(crate) folders: Vec<Folder>,
    /// How many requests were sent, or tried to be. Once there are any, the
    /// next try starts with a sync: the server may have done more since the
    /// last one.
    pub(crate) requests: usize,
    /// Where items were sent, when no sync has shown since which arrived.
    pub(crate) unsure: Option<Destination>,
}

struct Encrypted {
    /// An organization's id, or None for Personal.
    owner: Option<String>,
    /// By each item's place in the import.
    items: HashMap<usize, Value>,
}

pub(crate) struct Folder {
    /// Its name, encrypted once, as an item is.
    pub(crate) name: String,
    /// Its id, once it's known: made for this import, or already there.
    pub(crate) id: Option<String>,
}

/// Whether an encrypted name is under `key`.
fn opens(name: &str, key: &SymmetricKey) -> bool {
    EncString::parse(name).is_ok_and(|e| e.decrypt(key).is_ok())
}

fn name_of(item: &Value) -> &str {
    item["name"].as_str().unwrap_or_default()
}

impl Sending {
    pub(crate) fn arrived(&self) -> usize {
        self.arrived.len()
    }

    pub(crate) fn mark_arrived(&mut self, at: usize) {
        self.arrived.insert(at);
        for e in &mut self.encrypted {
            e.items.remove(&at);
        }
    }

    /// The items that haven't arrived, by their place in the import:
    /// encrypted for `owner` now if they haven't been, or not with its key
    /// as it is now.
    pub(crate) fn prepare(
        &mut self,
        vault: &Vault,
        items: &[Item],
        owner: Option<&str>,
    ) -> Result<Vec<usize>> {
        let left: Vec<usize> = (0..items.len())
            .filter(|at| !self.arrived.contains(at))
            .collect();
        if !self.under_current_key(vault, owner) {
            self.encrypted.retain(|e| e.owner.as_deref() != owner);
            let encrypted = left
                .iter()
                .map(|at| Ok((*at, super::encrypt(vault, &items[*at], owner)?)))
                .collect::<Result<_>>()?;
            self.encrypted.push(Encrypted {
                owner: owner.map(str::to_owned),
                items: encrypted,
            });
        }
        Ok(left)
    }

    /// These of the items `prepare` answered, as they're sent to `owner`.
    pub(crate) fn batch(&self, owner: Option<&str>, items: &[usize]) -> Result<Vec<Value>> {
        let kept = self
            .encrypted
            .iter()
            .find(|e| e.owner.as_deref() == owner)
            .map(|e| &e.items);
        items
            .iter()
            .map(|at| {
                kept.and_then(|kept| kept.get(at))
                    .cloned()
                    .ok_or(Error::Damaged("an import's item wasn't encrypted"))
            })
            .collect()
    }

    /// The items `prepare` answered, in the requests they go in: at most
    /// `most` to a request, and at most `MOST_REQUEST_BYTES` of them. Or why
    /// none can go, before anything is sent: an item whose notes are longer
    /// than the server keeps, or one larger than a request may be.
    pub(crate) fn requests(
        &self,
        owner: Option<&str>,
        items: &[usize],
        most: usize,
    ) -> Result<Vec<Vec<usize>>> {
        let mut requests: Vec<Vec<usize>> = Vec::new();
        let mut bytes = 0;
        for at in items {
            let item = self.batch(owner, &[*at])?.remove(0);
            if item["notes"].as_str().is_some_and(|n| n.len() > MOST_NOTES) {
                return Err(NOTES_TOO_LONG);
            }
            let size = serde_json::to_vec(&item).map_or(usize::MAX, |json| json.len());
            if size > MOST_REQUEST_BYTES {
                return Err(ITEM_TOO_LARGE);
            }
            match requests.last_mut() {
                Some(last) if last.len() < most && bytes + size <= MOST_REQUEST_BYTES => {
                    last.push(*at);
                    bytes += size;
                }
                _ => {
                    requests.push(vec![*at]);
                    bytes = size;
                }
            }
        }
        Ok(requests)
    }

    /// Whether items were encrypted for `owner`, all of them with its key as
    /// it is now.
    fn under_current_key(&self, vault: &Vault, owner: Option<&str>) -> bool {
        let Ok(key) = vault.owner_key(owner) else {
            return false;
        };
        self.encrypted
            .iter()
            .find(|e| e.owner.as_deref() == owner)
            .is_some_and(|e| e.items.values().all(|item| opens(name_of(item), key)))
    }

    /// The folders by these names, encrypted once, or again if the user key
    /// has changed since (their ids stay).
    pub(crate) fn name_folders(&mut self, vault: &Vault, names: &[String]) {
        let key = vault.user_key();
        let encrypted = |name: &String| key.encrypt_str(name).to_string();
        for (at, name) in names.iter().enumerate() {
            match self.folders.get_mut(at) {
                Some(f) if opens(&f.name, key) => {}
                Some(f) => f.name = encrypted(name),
                None => self.folders.push(Folder {
                    name: encrypted(name),
                    id: None,
                }),
            }
        }
    }

    /// Whether a sync can show what arrived of what was sent last. It can't
    /// once the owner's key has changed (its items were encrypted again,
    /// names too), or the person no longer has the shared folder.
    pub(crate) fn can_tell(&self, vault: &Vault) -> bool {
        match &self.unsure {
            None => true,
            Some(Destination::Personal) => self.under_current_key(vault, None),
            Some(Destination::SharedFolder(id)) => vault
                .collection_orgs
                .get(id)
                .is_some_and(|org| self.under_current_key(vault, Some(org))),
        }
    }

    /// Marks what a sync, as the server sent it, shows arrived.
    pub(crate) fn look(&mut self, sync: &Sync) {
        let there: HashSet<&str> = sync
            .ciphers
            .iter()
            .filter_map(|c| c.name.as_deref())
            .collect();
        let found: Vec<usize> = self
            .encrypted
            .iter()
            .flat_map(|e| &e.items)
            .filter(|(_, item)| there.contains(name_of(item)))
            .map(|(at, _)| *at)
            .collect();
        for at in found {
            self.mark_arrived(at);
        }
        for folder in self.folders.iter_mut().filter(|f| f.id.is_none()) {
            folder.id = sync
                .folders
                .iter()
                .find(|f| f.name == folder.name)
                .map(|f| f.id.clone());
        }
        self.unsure = None;
    }
}
