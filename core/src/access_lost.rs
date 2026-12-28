//! What an organization shared leaves this device when the person can't
//! reach it anymore (DESIGN.md in the meta repo, "When access goes"):
//!
//! - **Access that changed** (removed, revoked, a shared folder taken back):
//!   the next sync no longer has the items, and it replaces the kept one
//!   whole, so they're gone from both. What went is said once
//!   (`AccessLost`), over the vault.
//! - **A session the server ended** (a sign-in turned off, a device signed
//!   out, every session ended): no sync will come to say what's left, so
//!   what organizations shared goes at once, and comes back with the next
//!   sign-in. The person's own items stay, to read. Only the server's own
//!   answer that the session is over does it (server.rs, `refused_grant`),
//!   never an outage.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The notice's file, in the account's folder: names of organizations, as
/// the kept sync has them, and ids.
pub(crate) const FILE: &str = "access-lost.json";

fn list<'a>(value: &'a Value, at: &str) -> impl Iterator<Item = &'a Value> {
    value
        .pointer(at)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
}

fn id(value: &Value) -> Option<&str> {
    value["id"].as_str().filter(|id| !id.is_empty())
}

/// A kept sync without what organizations share: their items, their shared
/// folders, and their keys. The organizations stay, by name, with their
/// policies, so their rules (the lock's timeout, the PIN) go on for the
/// person's own items. None when it holds nothing of the kind, as for an
/// account in no organization, or one this was done for already.
pub(crate) fn without_shared(text: &str) -> Option<String> {
    let mut sync: Value = serde_json::from_str(text).ok()?;
    let mut any = false;
    if let Some(ciphers) = sync["ciphers"].as_array_mut() {
        let before = ciphers.len();
        ciphers.retain(|c| c["organizationId"].is_null());
        any |= ciphers.len() != before;
    }
    if let Some(collections) = sync["collections"].as_array_mut() {
        any |= !collections.is_empty();
        collections.clear();
    }
    for memberships in ["organizations", "organizationsNew"] {
        for org in sync["profile"][memberships]
            .as_array_mut()
            .into_iter()
            .flatten()
        {
            if !org["key"].is_null() {
                org["key"] = Value::Null;
                any = true;
            }
        }
    }
    any.then(|| sync.to_string())
}

/// Whether a kept sync is one `without_shared` made: an organization the
/// person was let into, without its key.
pub(crate) fn shared_is_gone(text: &str) -> bool {
    serde_json::from_str::<Value>(text)
        .is_ok_and(|sync| list(&sync, "/profile/organizations").any(|org| org["key"].is_null()))
}

/// Whether an organization the person accepted hasn't let them in yet
/// (upstream's Accepted, 1).
pub(crate) fn waits_to_get_in(text: &str) -> bool {
    serde_json::from_str::<Value>(text)
        .is_ok_and(|sync| list(&sync, "/profile/organizationsNew").any(|org| org["status"] == 1))
}

/// The items a kept sync has, by id.
pub(crate) fn item_ids(text: &str) -> BTreeSet<String> {
    serde_json::from_str::<Value>(text)
        .map(|sync| {
            list(&sync, "/ciphers")
                .filter_map(id)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

/// What the person can't reach anymore, until they've been told: by
/// organization, with ids only, so telling it apart again adds nothing.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub(crate) struct AccessLost {
    organizations: Vec<Lost>,
    /// The account has no two-step login, which an organization may have
    /// started to require.
    no_two_step: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct Lost {
    id: String,
    name: String,
    /// The whole organization, not a shared folder of it.
    left: bool,
    folders: BTreeSet<String>,
    items: BTreeSet<String>,
}

impl AccessLost {
    pub(crate) fn is_empty(&self) -> bool {
        self.organizations.is_empty()
    }

    /// What `new`, the sync that just came, no longer has of `old`, the one
    /// kept until now, added to what the person hasn't been told yet
    /// (`self`). What came back since goes from it.
    pub(crate) fn after(mut self, old: &str, new: &str) -> AccessLost {
        let (Ok(old), Ok(new)) = (
            serde_json::from_str::<Value>(old),
            serde_json::from_str::<Value>(new),
        ) else {
            return self;
        };
        let now: Vec<&Value> = list(&new, "/profile/organizations").collect();
        let folders_now: BTreeSet<&str> = list(&new, "/collections").filter_map(id).collect();
        let items_now: BTreeSet<&str> = list(&new, "/ciphers").filter_map(id).collect();
        for org in list(&old, "/profile/organizations") {
            let Some(org_id) = id(org) else { continue };
            let of_it = |thing: &&Value| thing["organizationId"] == org["id"];
            let gone: BTreeSet<String> = list(&old, "/collections")
                .filter(of_it)
                .filter_map(id)
                .filter(|folder| !folders_now.contains(folder))
                .map(str::to_owned)
                .collect();
            let still_in = now.iter().find(|o| o["id"] == org["id"]);
            if let Some(still_in) = still_in {
                // An owner or admin reaches every folder: one that's gone
                // was deleted, not taken from them.
                if gone.is_empty() || matches!(still_in["type"].as_i64(), Some(0 | 1)) {
                    continue;
                }
            }
            let items = list(&old, "/ciphers").filter(of_it).filter(|item| {
                let mut folders = list(item, "/collectionIds")
                    .filter_map(Value::as_str)
                    .peekable();
                still_in.is_none()
                    || (folders.peek().is_some()
                        && folders.all(|folder| !folders_now.contains(folder)))
            });
            let items: BTreeSet<String> = items.filter_map(id).map(str::to_owned).collect();
            let lost = match self.organizations.iter().position(|lost| lost.id == org_id) {
                Some(at) => &mut self.organizations[at],
                None => {
                    self.organizations.push(Lost {
                        id: org_id.to_owned(),
                        ..Lost::default()
                    });
                    self.organizations.last_mut().expect("just added")
                }
            };
            lost.name = org["name"].as_str().unwrap_or_default().to_owned();
            lost.left |= still_in.is_none();
            lost.folders.extend(gone);
            lost.items.extend(items);
        }
        for lost in &mut self.organizations {
            if now.iter().any(|org| org["id"] == lost.id.as_str()) && lost.left {
                // Let back in: whatever's still missing comes with a sync.
                *lost = Lost::default();
            }
            lost.folders
                .retain(|folder| !folders_now.contains(folder.as_str()));
            lost.items.retain(|item| !items_now.contains(item.as_str()));
        }
        self.organizations
            .retain(|lost| !lost.id.is_empty() && (lost.left || !lost.folders.is_empty()));
        self.no_two_step = new["profile"]["twoFactorEnabled"] == Value::Bool(false);
        self
    }

    /// What the screens say, a line for each organization.
    pub(crate) fn lines(&self) -> Vec<String> {
        self.organizations.iter().map(Lost::line).collect()
    }

    /// Whether setting up two-step login is worth offering: they lost an
    /// organization, and have none, which is one reason it could be.
    pub(crate) fn offers_two_step(&self) -> bool {
        self.no_two_step && self.organizations.iter().any(|lost| lost.left)
    }

    /// Who might want two-step login of them, named in a sentence, where
    /// `offers_two_step`.
    pub(crate) fn two_step_line(&self) -> Option<String> {
        if !self.offers_two_step() {
            return None;
        }
        let mut left = self.organizations.iter().filter(|lost| lost.left);
        let name = match (left.next(), left.next()) {
            (Some(one), None) => one.named(),
            _ => "one of them",
        };
        Some(format!(
            "Your account has no two-step login. If {name} requires it now, set it up, then ask an owner or admin there to let you back in."
        ))
    }
}

impl Lost {
    fn named(&self) -> &str {
        if self.name.trim().is_empty() {
            "an organization"
        } else {
            &self.name
        }
    }

    fn line(&self) -> String {
        let what = match (self.left, self.folders.len()) {
            (true, _) => self.named().to_owned(),
            (false, 1) => format!("a shared folder in {}", self.named()),
            (false, folders) => format!("{folders} shared folders in {}", self.named()),
        };
        let items = match self.items.len() {
            0 => return format!("You no longer have access to {what}."),
            _ if self.left => "its items are".to_owned(),
            1 => "1 item is".to_owned(),
            items => format!("{items} items are"),
        };
        format!("You no longer have access to {what}, so {items} gone from this device.")
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn sync() -> Value {
        json!({
            "profile": {
                "id": "me",
                "twoFactorEnabled": true,
                "organizations": [
                    { "id": "acme", "name": "Acme Dental", "key": "pq1.a", "type": 2 },
                    { "id": "beta", "name": "Beta", "key": "pq1.b", "type": 2 },
                ],
                "organizationsNew": [
                    { "id": "acme", "name": "Acme Dental", "key": "pq1.a", "status": 2 },
                    { "id": "beta", "name": "Beta", "key": "pq1.b", "status": 2 },
                    { "id": "cora", "name": "Cora", "key": null, "status": 1 },
                ],
            },
            "collections": [
                { "id": "front", "organizationId": "acme" },
                { "id": "back", "organizationId": "acme" },
                { "id": "all", "organizationId": "beta" },
            ],
            "ciphers": [
                { "id": "own", "organizationId": null },
                { "id": "one", "organizationId": "acme", "collectionIds": ["front"] },
                { "id": "two", "organizationId": "acme", "collectionIds": ["front", "back"] },
                { "id": "three", "organizationId": "acme", "collectionIds": ["back"] },
                { "id": "four", "organizationId": "beta", "collectionIds": ["all"] },
            ],
            "folders": [{ "id": "mine" }],
            "sends": [{ "id": "send" }],
            "policies": [{ "organizationId": "acme", "type": 9, "enabled": true }],
        })
    }

    fn without(sync: &mut Value, list: &str, gone: &[&str]) {
        let things = sync.pointer_mut(list).unwrap().as_array_mut().unwrap();
        things.retain(|thing| !gone.contains(&thing["id"].as_str().unwrap()));
    }

    #[test]
    fn an_ended_session_leaves_the_persons_own_and_the_organizations_rules() {
        let kept = without_shared(&sync().to_string()).unwrap();
        assert!(shared_is_gone(&kept) && !shared_is_gone(&sync().to_string()));
        assert!(!kept.contains("pq1."), "no organization's key");
        let kept: Value = serde_json::from_str(&kept).unwrap();
        assert_eq!(
            kept["ciphers"],
            json!([{ "id": "own", "organizationId": null }])
        );
        assert_eq!(kept["collections"], json!([]));
        for same in ["folders", "sends", "policies"] {
            assert_eq!(kept[same], sync()[same]);
        }
        assert_eq!(kept["profile"]["organizations"][0]["name"], "Acme Dental");
        // Once it's done, there's nothing more to do.
        assert_eq!(without_shared(&kept.to_string()), None);
    }

    #[test]
    fn an_account_in_no_organization_has_nothing_to_lose() {
        let mut alone = sync();
        alone["profile"]["organizations"] = json!([]);
        alone["profile"]["organizationsNew"] = json!([]);
        alone["collections"] = json!([]);
        without(&mut alone, "/ciphers", &["one", "two", "three", "four"]);
        assert_eq!(without_shared(&alone.to_string()), None);
        assert!(!shared_is_gone(&alone.to_string()));
        // Waiting to be let in is no access to lose either.
        assert!(!waits_to_get_in(&alone.to_string()));
        alone["profile"]["organizationsNew"] = json!([sync()["profile"]["organizationsNew"][2]]);
        assert!(waits_to_get_in(&alone.to_string()));
        assert_eq!(without_shared(&alone.to_string()), None);
    }

    #[test]
    fn says_which_organization_is_gone() {
        let old = sync().to_string();
        assert!(
            AccessLost::default().after(&old, &old).is_empty(),
            "nothing changed"
        );
        let mut new = sync();
        without(&mut new, "/profile/organizations", &["acme"]);
        without(&mut new, "/collections", &["front", "back"]);
        without(&mut new, "/ciphers", &["one", "two", "three"]);
        let lost = AccessLost::default().after(&old, &new.to_string());
        assert_eq!(
            lost.lines(),
            ["You no longer have access to Acme Dental, so its items are gone from this device."]
        );
        assert_eq!(lost.two_step_line(), None, "they have two-step login");
        // Told apart again (a crash between the two files), it's the same.
        assert_eq!(lost.clone().after(&old, &new.to_string()), lost);
        // Not said yet, it's still to say after a sync that changes nothing.
        assert_eq!(lost.clone().after(&new.to_string(), &new.to_string()), lost);

        // Without two-step login, that may be why.
        new["profile"]["twoFactorEnabled"] = false.into();
        let lost = AccessLost::default().after(&old, &new.to_string());
        assert_eq!(
            lost.two_step_line().unwrap(),
            "Your account has no two-step login. If Acme Dental requires it now, set it up, then ask an owner or admin there to let you back in."
        );
        // Let back in before they closed it, there's nothing to say.
        assert!(lost.after(&new.to_string(), &old).is_empty());
    }

    #[test]
    fn says_a_shared_folder_is_gone_with_the_items_only_it_had() {
        let old = sync().to_string();
        let mut new = sync();
        without(&mut new, "/collections", &["front"]);
        without(&mut new, "/ciphers", &["one"]);
        let lost = AccessLost::default().after(&old, &new.to_string());
        assert_eq!(
            lost.lines(),
            ["You no longer have access to a shared folder in Acme Dental, so 1 item is gone from this device."]
        );
        assert!(!lost.offers_two_step());
        let mut newer = new.clone();
        without(&mut newer, "/collections", &["back"]);
        without(&mut newer, "/ciphers", &["two", "three"]);
        let lost = lost.after(&new.to_string(), &newer.to_string());
        assert_eq!(
            lost.lines(),
            ["You no longer have access to 2 shared folders in Acme Dental, so 3 items are gone from this device."]
        );
        // An item someone deleted, with its folder still here, isn't access lost.
        let mut deleted = sync();
        without(&mut deleted, "/ciphers", &["one"]);
        assert!(AccessLost::default()
            .after(&old, &deleted.to_string())
            .is_empty());
        // Nor is a folder an owner or admin no longer has: it was deleted.
        let mut owned = new.clone();
        owned["profile"]["organizations"][0]["type"] = 0.into();
        assert!(AccessLost::default()
            .after(&old, &owned.to_string())
            .is_empty());
    }

    #[test]
    fn a_new_sign_in_after_an_ended_session_brings_everything_back_unsaid() {
        let kept = without_shared(&sync().to_string()).unwrap();
        assert!(AccessLost::default()
            .after(&kept, &sync().to_string())
            .is_empty());
        // Unless they were removed meanwhile.
        let mut new = sync();
        without(&mut new, "/profile/organizations", &["acme"]);
        let lost = AccessLost::default().after(&kept, &new.to_string());
        assert_eq!(lost.lines(), ["You no longer have access to Acme Dental."]);
    }
}
