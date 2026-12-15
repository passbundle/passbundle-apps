//! A local vault's items and folders (the meta repo's DESIGN.md, "A local
//! vault in the core (piece 4)", "Its items" and "An item's text in the
//! body"): opened from the body by today's code, and each one's text in the
//! body, new or edited.

use serde_json::{Map, Value};

use super::change::is_type_2;
use super::edit::{id_of, range_in};
use super::{json, Body};
use crate::crypto::{EncString, SymmetricKey};
use crate::error::Error;
use crate::vault::{CipherData, DamagedItem, FolderData, Profile, Sync, Vault};

/// An entry in `ciphers` that can't be read as an item at all.
const UNREAD: &str = "an item PassBundle can't read";

/// The vault's items and folders, opened with its user key: a sync made of
/// its body, opened as an account's is but with no organizations
/// (`Vault::open_local`), with Premium's features (choice 9). An entry that
/// can't be read as an item is listed as damaged, by its id if it has one;
/// a folder that can't be read is left out, as one whose name doesn't open.
pub(super) fn opened(body: &Body, vault_id: &str, user_key: &SymmetricKey) -> Vault {
    let mut folders = Vec::new();
    let mut ciphers = Vec::new();
    let mut unread = Vec::new();
    json::each_field(body.text(), |name, value| {
        match name {
            "folders" => {
                json::each_element(value, |folder| {
                    folders.extend(serde_json::from_str::<FolderData>(folder).ok());
                    true
                });
            }
            "ciphers" => {
                json::each_element(value, |item| {
                    match serde_json::from_str::<CipherData>(item) {
                        Ok(item) => ciphers.push(item),
                        Err(_) => unread.push(id_of(item).unwrap_or_default()),
                    }
                    true
                });
            }
            _ => {}
        }
        true
    });
    let sync = Sync {
        profile: Profile {
            id: vault_id.to_owned(),
            email: String::new(),
            key: None,
            private_key: None,
            keykeeper_kem_private_key: None,
            keykeeper_kem_public_key: None,
            organizations: Vec::new(),
            organizations_new: Value::Null,
            premium: Some(true),
            premium_from_organization: None,
        },
        folders,
        collections: Vec::new(),
        ciphers,
        sends: Vec::new(),
        policies: Value::Null,
    };
    let mut vault = Vault::open_local(&sync, user_key.clone());
    vault
        .damaged
        .extend(unread.into_iter().map(|id| DamagedItem {
            id,
            error: Error::Damaged(UNREAD),
        }));
    vault
}

/// The vault's name, from its body, opened.
pub(super) fn name(body: &Body, user_key: &SymmetricKey) -> Option<String> {
    let mut name = None;
    json::each_field(body.text(), |field, value| {
        if field == "name" {
            name = json::string(value);
        }
        true
    });
    EncString::parse(&name?)
        .and_then(|e| e.decrypt_string(user_key))
        .ok()
        .map(|name| name.as_str().to_owned())
}

/// The members of an item, in the order a sync has them: anything else
/// comes after, in the order it's given.
const ORDER: [&str; 16] = [
    "id",
    "organizationId",
    "folderId",
    "type",
    "key",
    "favorite",
    "reprompt",
    "creationDate",
    "revisionDate",
    "deletedDate",
    "archivedDate",
    "collectionIds",
    "name",
    "notes",
    "fields",
    "passwordHistory",
];

/// What a request to the server has that a stored item doesn't.
const REQUEST_ONLY: [&str; 2] = ["encryptedFor", "lastKnownRevisionDate"];

/// A new item's text: `Vault::encrypt_item`'s request, without what only a
/// request has, and with what the server would add: its id, when it was
/// made and changed (`now`), and no trash date or shared folders.
pub(super) fn new_item(request: &Value, id: &str, now: &str) -> Option<String> {
    let mut item = request.as_object()?.clone();
    for name in REQUEST_ONLY {
        item.remove(name);
    }
    item.insert("id".into(), id.into());
    item.insert("creationDate".into(), now.into());
    item.insert("revisionDate".into(), now.into());
    item.insert("deletedDate".into(), Value::Null);
    item.insert("collectionIds".into(), Value::Array(Vec::new()));
    let mut members: Vec<String> = Vec::with_capacity(item.len());
    for name in ORDER {
        if let Some(value) = item.remove(name) {
            members.push(member(name, &value)?);
        }
    }
    for (name, value) in &item {
        members.push(member(name, value)?);
    }
    Some(format!("{{{}}}", members.join(",")))
}

/// A new folder's text.
pub(super) fn new_folder(id: &str, name: &EncString, now: &str) -> String {
    serde_json::json!({ "id": id, "name": name.to_string(), "revisionDate": now }).to_string()
}

fn member(name: &str, value: &Value) -> Option<String> {
    Some(format!(
        "{}:{}",
        serde_json::to_string(name).ok()?,
        serde_json::to_string(value).ok()?
    ))
}

/// An edit (`Vault::encrypt_item`'s request) put into an item's stored
/// text, changed `now`. Everything the request doesn't write stays as it
/// was, byte for byte (`merged`).
pub(super) fn edited(
    stored: &str,
    request: &Value,
    now: &str,
    key: &SymmetricKey,
) -> Option<String> {
    let mut fresh = request.as_object()?.clone();
    for name in REQUEST_ONLY {
        fresh.remove(name);
    }
    fresh.insert("revisionDate".into(), now.into());
    merged(stored, &fresh, key)
}

/// `fresh` put into the JSON object `stored`, whose type 2 strings are under
/// `key`. Each member `fresh` has takes its value, unless that opens to the
/// same as what's stored, when the stored bytes stay; an object in both is
/// put together this way too. Members `fresh` doesn't have stay byte for
/// byte, in their order, and members only `fresh` has go at the end. In a
/// list, an entry that opens to the same as a stored one, besides members
/// `fresh` doesn't know, keeps that one's bytes; any other is written as
/// `fresh` has it. None if `stored` isn't an object.
pub(super) fn merged(
    stored: &str,
    fresh: &Map<String, Value>,
    key: &SymmetricKey,
) -> Option<String> {
    let mut members: Vec<(String, &str)> = Vec::new();
    if !json::each_field(stored, |name, value| {
        members.push((name.to_owned(), value));
        true
    }) {
        return None;
    }
    let mut out = String::with_capacity(stored.len());
    let mut at = 0;
    for (name, raw) in &members {
        let Some(value) = fresh.get(name) else {
            continue;
        };
        let new = merged_value(raw, value, key)?;
        if new != *raw {
            let range = range_in(stored, raw);
            out.push_str(&stored[at..range.start]);
            out.push_str(&new);
            at = range.end;
        }
    }
    // The rest, then what only `fresh` has, before the closing brace.
    let close = stored.trim_end().len().checked_sub(1)?;
    if stored.as_bytes()[close] != b'}' || close < at {
        return None;
    }
    out.push_str(&stored[at..close]);
    let mut any = !members.is_empty();
    for (name, value) in fresh {
        if members.iter().any(|(had, _)| had == name) {
            continue;
        }
        if any {
            out.push(',');
        }
        out.push_str(&member(name, value)?);
        any = true;
    }
    out.push_str(&stored[close..]);
    Some(out)
}

/// One member's new text, from what's stored (`raw`) and the edit's value.
fn merged_value(raw: &str, value: &Value, key: &SymmetricKey) -> Option<String> {
    let stored: Value = serde_json::from_str(raw).ok()?;
    match (&stored, value) {
        (Value::Object(_), Value::Object(fresh)) => merged(raw, fresh, key),
        _ if same(&stored, value, key) => Some(raw.to_owned()),
        (Value::Array(_), Value::Array(fresh)) => {
            let mut entries: Vec<(&str, Value)> = Vec::new();
            let mut read = true;
            json::each_element(raw, |entry| match serde_json::from_str(entry) {
                Ok(parsed) => {
                    entries.push((entry, parsed));
                    true
                }
                Err(_) => {
                    read = false;
                    false
                }
            });
            if !read {
                return serde_json::to_string(value).ok();
            }
            let mut used = vec![false; entries.len()];
            let mut out = Vec::with_capacity(fresh.len());
            for entry in fresh {
                let kept =
                    (0..entries.len()).find(|&at| !used[at] && covers(&entries[at].1, entry, key));
                match kept {
                    Some(at) => {
                        used[at] = true;
                        out.push(entries[at].0.to_owned());
                    }
                    None => out.push(serde_json::to_string(entry).ok()?),
                }
            }
            Some(format!("[{}]", out.join(",")))
        }
        _ => serde_json::to_string(value).ok(),
    }
}

/// Whether two values are the same, each type 2 string compared opened.
fn same(a: &Value, b: &Value, key: &SymmetricKey) -> bool {
    match (a, b) {
        (Value::String(a), Value::String(b)) => a == b || open_the_same(a, b, key),
        (Value::Array(a), Value::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b).all(|(a, b)| same(a, b, key))
        }
        (Value::Object(a), Value::Object(b)) => {
            a.len() == b.len()
                && a.iter()
                    .all(|(name, a)| b.get(name).is_some_and(|b| same(a, b, key)))
        }
        _ => a == b,
    }
}

/// Whether a stored list entry is the same as the edit's, besides members
/// the edit doesn't know: what a later version added to it.
fn covers(stored: &Value, fresh: &Value, key: &SymmetricKey) -> bool {
    match (stored, fresh) {
        (Value::Object(stored), Value::Object(fresh)) => fresh
            .iter()
            .all(|(name, f)| stored.get(name).is_some_and(|s| same(s, f, key))),
        _ => same(stored, fresh, key),
    }
}

/// Whether two type 2 strings open to the same under `key`.
fn open_the_same(a: &str, b: &str, key: &SymmetricKey) -> bool {
    if !is_type_2(a) || !is_type_2(b) {
        return false;
    }
    let open = |text: &str| EncString::parse(text).and_then(|e| e.decrypt(key)).ok();
    match (open(a), open(b)) {
        (Some(a), Some(b)) => *a == *b,
        _ => false,
    }
}
