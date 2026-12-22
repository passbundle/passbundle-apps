//! Marking what an import sorted, on the server of the account it went to
//! (meta repo DESIGN.md, "Work and personal", "Fixing a sort"): for 7 days
//! after an import, its person can move a login it sorted to their other
//! account, so each import says which items it put where, by id, and the
//! person's sync then says when (`keykeeperSortedAt`). Only the account's
//! own server is told about its own items: nothing about a personal account
//! goes to the work account's server, or the other way round.

use std::collections::HashSet;

use serde_json::Value;

use crate::server::{Server, Session};

/// How many ids go in one request.
const MARK_AT_ONCE: usize = 250;

/// The ids of the items in a sync (the server's answer, as kept) whose
/// encrypted names are among `names`: the ones an import sent. Each
/// encrypted name's IV is random, and the server keeps a name as it was
/// sent (import/sending.rs), so a name sent is that item and no other.
pub fn ids_sent(sync: Option<&str>, names: &HashSet<String>) -> Vec<String> {
    if names.is_empty() {
        return Vec::new();
    }
    let Some(sync) = sync.and_then(|s| serde_json::from_str::<Value>(s).ok()) else {
        return Vec::new();
    };
    sync["ciphers"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|c| c["name"].as_str().is_some_and(|n| names.contains(n)))
        .filter_map(|c| c["id"].as_str().map(str::to_owned))
        .collect()
}

/// Every item's id in a sync, as kept.
pub fn ids(sync: Option<&str>) -> HashSet<String> {
    let Some(sync) = sync.and_then(|s| serde_json::from_str::<Value>(s).ok()) else {
        return HashSet::new();
    };
    sync["ciphers"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|c| c["id"].as_str().map(str::to_owned))
        .collect()
}

/// The items in a sync that weren't in `before`, of those `here` says are
/// where an import put them: what a file import saved (it keeps its own
/// record of what arrived, by place, not by id).
pub fn ids_new(
    sync: Option<&str>,
    before: &HashSet<String>,
    here: impl Fn(&Value) -> bool,
) -> Vec<String> {
    let Some(sync) = sync.and_then(|s| serde_json::from_str::<Value>(s).ok()) else {
        return Vec::new();
    };
    sync["ciphers"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|c| here(c))
        .filter_map(|c| c["id"].as_str())
        .filter(|id| !before.contains(*id))
        .map(str::to_owned)
        .collect()
}

/// The encrypted names of items as an import sends them.
pub fn names_of(ciphers: &[Value]) -> impl Iterator<Item = String> + '_ {
    ciphers
        .iter()
        .filter_map(|c| c["name"].as_str().map(str::to_owned))
}

/// Marks these items as sorted now, on the account's own server. Whether it
/// took them all: a server without it (an older or other one), or a request
/// that fails, leaves the logins where the import put them, and only the 7
/// days' move isn't offered for them.
pub fn mark(server: &Server, session: &mut Session, ids: &[String]) -> bool {
    // Every part is sent, whatever one before it answered.
    let mut all = true;
    for chunk in ids.chunks(MARK_AT_ONCE) {
        all &= matches!(server.mark_sorted(session, chunk, None), Ok(Some(_)));
    }
    all
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_items_sent_by_their_encrypted_names() {
        let sync = serde_json::json!({
            "ciphers": [
                { "id": "a", "name": "2.one|x|y" },
                { "id": "b", "name": "2.two|x|y" },
                { "id": "c", "name": "2.three|x|y" },
            ]
        })
        .to_string();
        let names: HashSet<String> = ["2.one|x|y".to_owned(), "2.three|x|y".to_owned()].into();
        assert_eq!(ids_sent(Some(sync.as_str()), &names), vec!["a", "c"]);
        assert!(ids_sent(Some(sync.as_str()), &HashSet::new()).is_empty());
        assert!(ids_sent(None, &names).is_empty());
        assert!(ids_sent(Some("not json"), &names).is_empty());
    }

    #[test]
    fn finds_the_items_an_import_added_where_it_put_them() {
        let sync = |ids: &[(&str, Option<&str>)]| {
            serde_json::json!({
                "ciphers": ids
                    .iter()
                    .map(|(id, org)| serde_json::json!({ "id": id, "organizationId": org }))
                    .collect::<Vec<_>>()
            })
            .to_string()
        };
        let before = ids(Some(sync(&[("a", None), ("b", Some("o"))]).as_str()));
        assert_eq!(before.len(), 2);
        let after = sync(&[("a", None), ("b", Some("o")), ("c", None), ("d", Some("o"))]);
        let personal = |c: &Value| c["organizationId"].is_null();
        assert_eq!(ids_new(Some(after.as_str()), &before, personal), vec!["c"]);
        assert!(ids_new(None, &before, personal).is_empty());
    }

    #[test]
    fn reads_the_names_an_import_sends() {
        let ciphers = vec![
            serde_json::json!({ "name": "2.one|x|y" }),
            serde_json::json!({ "type": 1 }),
        ];
        assert_eq!(names_of(&ciphers).collect::<Vec<_>>(), vec!["2.one|x|y"]);
    }
}
