//! What the apps tell an organization's event log about its items (DESIGN.md
//! in the meta repo, "Activity from the apps"): viewing one, showing or
//! copying its secrets, autofill filling it, and exporting, as upstream's
//! apps tell theirs (passbundle-clients, `EventCollectionService` and
//! `EventType`), with upstream's types and request (`POST /events/collect`),
//! so the server and the event log need no change.
//!
//! Only an organization's items, and only where the person's profile says
//! that organization keeps events (`useEvents`, `Vault::uses_events`): never
//! the person's own items, never a local vault. An event holds the type, the
//! item's id, its organization's id, and the time: nothing about what's in
//! the item.
//!
//! Each account keeps what waits in its own folder (`events.json`, `Queue`),
//! across restarts and while offline, and sends it to its own server only,
//! at most `BATCH` to a request (app/activity.rs).

use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::error::{Error, Result};
use crate::store::Store;
use crate::vault::{Item, Vault};

/// Upstream's client event types (passbundle-clients, `EventType`) that the
/// apps send.
pub const VIEWED: u16 = 1107;
pub const PASSWORD_SHOWN: u16 = 1108;
pub const HIDDEN_FIELD_SHOWN: u16 = 1109;
pub const CARD_CODE_SHOWN: u16 = 1110;
pub const PASSWORD_COPIED: u16 = 1111;
pub const HIDDEN_FIELD_COPIED: u16 = 1112;
pub const CARD_CODE_COPIED: u16 = 1113;
pub const FILLED: u16 = 1114;
pub const CARD_NUMBER_SHOWN: u16 = 1117;
/// "Exported their vault" (`User_ClientExportedVault`): the person's own
/// items, with no item or organization in the event; the server puts it in
/// the log of each organization they're a confirmed member of.
pub const EXPORTED: u16 = 1007;

/// A bank account's, a driver's license's, and a passport's secrets, as
/// `Item::details` names them, with upstream's types for copying one and
/// for showing it.
const DETAILS: [(&str, u16, u16); 7] = [
    ("bankAccount.accountNumber", 1119, 1121),
    ("bankAccount.pin", 1120, 1122),
    ("driversLicense.licenseNumber", 1123, 1124),
    ("passport.passportNumber", 1125, 1126),
    ("bankAccount.swiftCode", 1127, 1128),
    ("bankAccount.iban", 1129, 1130),
    ("passport.nationalIdentificationNumber", 1131, 1132),
];

/// The most events one request sends, as the extension sends them: the
/// server refuses a request with more (DESIGN.md in the meta repo, "What
/// apps report is bounded").
pub const BATCH: usize = 500;

/// The most events an account keeps waiting: past this, the oldest go.
pub const MOST_KEPT: usize = 10_000;

/// The account's file of events waiting to be sent.
pub(crate) const FILE: &str = "events.json";

/// The account's folder of events noted beside the app (iOS's AutoFill
/// extension), one file each, which the app takes in (`take_in_beside`).
pub(crate) const BESIDE: &str = "events-beside";

/// What the person did with an item, as the screens and autofill say it.
/// Copying is noted by the core itself (`App::value_to_copy`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action<'a> {
    /// Its details were shown.
    Viewed,
    /// One of its secrets was shown, as `pb_reveal` names them:
    /// "password", "field:<index>", "cardNumber", "cardCode", or a newer
    /// kind's ("bankAccount.iban").
    Shown(&'a str),
    /// The editor's Show, which shows every secret the editor has at once.
    ShownInEditor,
    /// One of its values was copied, as `App::copy` names them.
    Copied(&'a str),
    /// Autofill filled it.
    Filled,
}

impl<'a> Action<'a> {
    /// The bridge's words for one (`pb_activity`): "viewed",
    /// "shown:<what>", "shownInEditor", or "filled". Not copying, which the
    /// core notes as it copies, so the screens can't note it twice.
    pub fn from_words(words: &'a str) -> Option<Action<'a>> {
        match words {
            "viewed" => Some(Action::Viewed),
            "shownInEditor" => Some(Action::ShownInEditor),
            "filled" => Some(Action::Filled),
            _ => words
                .strip_prefix("shown:")
                .filter(|what| !what.is_empty())
                .map(Action::Shown),
        }
    }
}

/// Whether `what` names one of the item's hidden custom fields
/// ("field:<index>").
fn hidden_field(item: &Item, what: &str) -> bool {
    what.strip_prefix("field:")
        .and_then(|i| i.parse::<usize>().ok())
        .and_then(|i| item.fields.get(i))
        .is_some_and(|f| f.hidden && !f.reserved())
}

/// A newer kind's secret the item has: its types for copying and showing.
fn detail(item: &Item, what: &str) -> Option<(u16, u16)> {
    DETAILS
        .iter()
        .find(|(key, ..)| *key == what && item.details.iter().any(|d| d.key == what))
        .map(|(_, copied, shown)| (*copied, *shown))
}

fn shown(item: &Item, what: &str) -> Option<u16> {
    let card = item.card.as_ref();
    match what {
        "password" if item.password.is_some() => Some(PASSWORD_SHOWN),
        "cardNumber" if card.is_some_and(|c| c.number.is_some()) => Some(CARD_NUMBER_SHOWN),
        "cardCode" if card.is_some_and(|c| c.code.is_some()) => Some(CARD_CODE_SHOWN),
        what if hidden_field(item, what) => Some(HIDDEN_FIELD_SHOWN),
        what => detail(item, what).map(|(_, shown)| shown),
    }
}

fn copied(item: &Item, what: &str) -> Option<u16> {
    let card = item.card.as_ref();
    match what {
        "password" if item.password.is_some() => Some(PASSWORD_COPIED),
        "cardCode" if card.is_some_and(|c| c.code.is_some()) => Some(CARD_CODE_COPIED),
        what if hidden_field(item, what) => Some(HIDDEN_FIELD_COPIED),
        what => detail(item, what).map(|(copied, _)| copied),
    }
}

/// What the editor's Show shows that upstream's apps report: the password,
/// a hidden field (once for all of them), and a card's number and security
/// code, each the item has.
fn shown_in_editor(item: &Item) -> Vec<u16> {
    let card = item.card.as_ref();
    [
        (item.password.is_some(), PASSWORD_SHOWN),
        (
            item.fields.iter().any(|f| f.hidden && !f.reserved()),
            HIDDEN_FIELD_SHOWN,
        ),
        (card.is_some_and(|c| c.number.is_some()), CARD_NUMBER_SHOWN),
        (card.is_some_and(|c| c.code.is_some()), CARD_CODE_SHOWN),
    ]
    .into_iter()
    .filter_map(|(has, kind)| has.then_some(kind))
    .collect()
}

/// The event types `action` on `item` makes, as upstream's apps send them;
/// none where upstream sends none: copying a username, notes, a card's
/// number, or a one-time code, and showing notes or an identity's details.
/// Whose item it is isn't asked here (`organization_of`).
pub fn types(item: &Item, action: Action) -> Vec<u16> {
    match action {
        Action::Viewed => vec![VIEWED],
        Action::Filled => vec![FILLED],
        Action::Shown(what) => shown(item, what).into_iter().collect(),
        Action::Copied(what) => copied(item, what).into_iter().collect(),
        Action::ShownInEditor => shown_in_editor(item),
    }
}

/// The organization an event about `item` goes to: its own, where the
/// person's profile says it keeps events and its key opened here
/// (`Vault::uses_events`). None for the person's own items.
pub fn organization_of<'a>(vault: &Vault, item: &'a Item) -> Option<&'a str> {
    item.organization_id
        .as_deref()
        .filter(|org| vault.uses_events.contains(*org))
}

/// One event waiting to be sent: upstream's request (`EventRequest`), and
/// its place in this device's queue (`seq`), which is never sent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Event {
    #[serde(rename = "type")]
    pub kind: u16,
    pub cipher_id: Option<String>,
    pub organization_id: Option<String>,
    /// When it happened, as upstream writes it (`toISOString`: UTC, to the
    /// millisecond).
    pub date: String,
    #[serde(default)]
    pub seq: u64,
}

impl Event {
    pub fn new(
        kind: u16,
        cipher_id: Option<&str>,
        organization_id: Option<&str>,
        date: &str,
    ) -> Event {
        Event {
            kind,
            cipher_id: cipher_id.map(str::to_owned),
            organization_id: organization_id.map(str::to_owned),
            date: date.to_owned(),
            seq: 0,
        }
    }

    /// As upstream's apps send it: `{type, cipherId, date, organizationId}`,
    /// with null for what it hasn't.
    pub fn request(&self) -> Value {
        json!({
            "type": self.kind,
            "cipherId": self.cipher_id,
            "date": self.date,
            "organizationId": self.organization_id,
        })
    }
}

/// The events an account keeps waiting (`events.json` in its folder),
/// oldest first.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Queue {
    /// The next event's `seq`.
    #[serde(default)]
    next: u64,
    #[serde(default)]
    pub events: Vec<Event>,
}

impl Queue {
    /// What waits in the account's folder: none when nothing does, or what's
    /// there can't be read (it's written whole, so only by something else).
    pub fn read(store: &Store) -> Queue {
        let mut queue: Queue = store
            .read(FILE)
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default();
        // Never a `seq` given twice, whatever the file says.
        let after = queue.events.iter().map(|e| e.seq + 1).max().unwrap_or(0);
        queue.next = queue.next.max(after);
        queue
    }

    /// Keeps it in the account's folder, written whole; with nothing
    /// waiting, there's no file.
    pub fn save(&self, store: &Store) -> Result<()> {
        if self.events.is_empty() {
            store.remove(FILE);
            return Ok(());
        }
        store.write(
            FILE,
            &serde_json::to_string(self).expect("events always serialize"),
        )
    }

    /// Adds events after those waiting, each given its `seq`; past
    /// `MOST_KEPT`, the oldest go.
    pub fn add(&mut self, events: impl IntoIterator<Item = Event>) {
        for mut event in events {
            event.seq = self.next;
            self.next += 1;
            self.events.push(event);
        }
        if self.events.len() > MOST_KEPT {
            let over = self.events.len() - MOST_KEPT;
            self.events.drain(..over);
        }
    }

    /// Takes off those the server took, by `seq`.
    pub fn remove(&mut self, taken: &[u64]) {
        let taken: HashSet<u64> = taken.iter().copied().collect();
        self.events.retain(|e| !taken.contains(&e.seq));
    }
}

/// Keeps events noted beside the app (iOS's AutoFill extension,
/// `Accounts::open_beside`), which never writes a file the app writes: a
/// new file of their own in the account's `events-beside` folder, written
/// whole, for the app to take in (`take_in_beside`).
pub(crate) fn keep_beside(store: &Store, events: &[Event]) -> Result<()> {
    let dir = store.dir().ok_or(Error::SignedOut)?;
    let name = format!("{}.json", uuid::Uuid::new_v4().simple());
    Store::new(dir.join(BESIDE)).write(
        &name,
        &serde_json::to_string(events).expect("events always serialize"),
    )
}

/// Takes what was noted beside the app (`keep_beside`) into the queue, kept
/// before each file is removed, so nothing is lost if the app stops in
/// between (an event could then be sent twice, as the server allows). A
/// file that doesn't read as events is removed. Whether any came in.
pub(crate) fn take_in_beside(store: &Store, queue: &mut Queue) -> bool {
    let Some(dir) = store.dir().map(|d| d.join(BESIDE)) else {
        return false;
    };
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return false;
    };
    // Only whole files: one still being written ends in ".partial".
    let mut files: Vec<std::path::PathBuf> = entries
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "json") && p.is_file())
        .collect();
    files.sort();
    let mut came = Vec::new();
    for file in &files {
        let events: Vec<Event> = std::fs::read_to_string(file)
            .ok()
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default();
        came.extend(events);
    }
    if files.is_empty() {
        return false;
    }
    let any = !came.is_empty();
    if any {
        came.sort_by_key(|e| e.date.clone());
        queue.add(came);
        if queue.save(store).is_err() {
            return false;
        }
    }
    for file in &files {
        let _ = std::fs::remove_file(file);
    }
    any
}

/// Forgets what waits for the account (signing out).
pub(crate) fn forget(store: &Store) {
    store.remove(FILE);
    if let Some(dir) = store.dir() {
        let _ = std::fs::remove_dir_all(dir.join(BESIDE));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::{Card, Detail, Field, ItemKind};
    use zeroize::Zeroizing;

    fn login() -> Item {
        Item {
            card: None,
            identity: None,
            ssh_key: None,
            attachments: Vec::new(),
            passkey: None,
            kept: Default::default(),
            id: "item-1".into(),
            kind: ItemKind::Login,
            name: "Payroll".into(),
            folder_id: None,
            organization_id: Some("org-1".into()),
            collection_ids: vec![],
            favorite: false,
            deleted: false,
            archived: false,
            username: Some("ana@example.test".into()),
            uris: vec![],
            uri_matches: vec![],
            notes: Some(Zeroizing::new("notes".into())),
            password: Some(Zeroizing::new("pw".into())),
            totp: Some(Zeroizing::new("JBSWY3DPEHPK3PXP".into())),
            fields: vec![
                Field {
                    name: "Plain".into(),
                    value: Zeroizing::new("text".into()),
                    hidden: false,
                    boolean: false,
                },
                Field {
                    name: "PIN".into(),
                    value: Zeroizing::new("2468".into()),
                    hidden: true,
                    boolean: false,
                },
                Field {
                    name: "keykeeper.fill".into(),
                    value: Zeroizing::new("{}".into()),
                    hidden: true,
                    boolean: false,
                },
            ],
            revision_date: None,
            creation_date: None,
            editable: true,
            view_password: true,
            deletable: true,
            details: Vec::new(),
            organization_use_totp: true,
        }
    }

    fn card() -> Item {
        Item {
            kind: ItemKind::Card,
            username: None,
            password: None,
            totp: None,
            fields: vec![],
            card: Some(Card {
                cardholder_name: Some("Ana".into()),
                brand: Some("Visa".into()),
                exp_month: Some("7".into()),
                exp_year: Some("2029".into()),
                number: Some(Zeroizing::new("4111111111111111".into())),
                code: Some(Zeroizing::new("123".into())),
            }),
            ..login()
        }
    }

    fn bank_account() -> Item {
        let detail = |key: &str, secret: bool| Detail {
            key: key.into(),
            label: "label",
            value: Zeroizing::new("value".into()),
            secret,
        };
        Item {
            kind: ItemKind::BankAccount,
            username: None,
            password: None,
            totp: None,
            fields: vec![],
            details: vec![
                detail("bankAccount.bankName", false),
                detail("bankAccount.accountNumber", true),
                detail("bankAccount.pin", true),
                detail("bankAccount.swiftCode", true),
                detail("bankAccount.iban", true),
            ],
            ..login()
        }
    }

    #[test]
    fn each_action_makes_upstreams_type() {
        let item = login();
        assert_eq!(types(&item, Action::Viewed), [1107]);
        assert_eq!(types(&item, Action::Filled), [1114]);
        assert_eq!(types(&item, Action::Shown("password")), [1108]);
        assert_eq!(types(&item, Action::Copied("password")), [1111]);
        assert_eq!(types(&item, Action::Shown("field:1")), [1109]);
        assert_eq!(types(&item, Action::Copied("field:1")), [1112]);
        assert_eq!(types(&item, Action::ShownInEditor), [1108, 1109]);

        let card = card();
        assert_eq!(types(&card, Action::Shown("cardNumber")), [1117]);
        assert_eq!(types(&card, Action::Shown("cardCode")), [1110]);
        assert_eq!(types(&card, Action::Copied("cardCode")), [1113]);
        assert_eq!(types(&card, Action::ShownInEditor), [1117, 1110]);
        assert_eq!(types(&card, Action::Filled), [1114]);

        let bank = bank_account();
        assert_eq!(
            types(&bank, Action::Shown("bankAccount.accountNumber")),
            [1121]
        );
        assert_eq!(
            types(&bank, Action::Copied("bankAccount.accountNumber")),
            [1119]
        );
        assert_eq!(types(&bank, Action::Shown("bankAccount.pin")), [1122]);
        assert_eq!(types(&bank, Action::Copied("bankAccount.pin")), [1120]);
        assert_eq!(types(&bank, Action::Shown("bankAccount.swiftCode")), [1128]);
        assert_eq!(
            types(&bank, Action::Copied("bankAccount.swiftCode")),
            [1127]
        );
        assert_eq!(types(&bank, Action::Shown("bankAccount.iban")), [1130]);
        assert_eq!(types(&bank, Action::Copied("bankAccount.iban")), [1129]);
        assert_eq!(types(&bank, Action::ShownInEditor), [] as [u16; 0]);
    }

    #[test]
    fn what_upstream_has_no_type_for_makes_none() {
        let item = login();
        for what in [
            "username", "notes", "totp", "field:0", "field:2", "field:9", "uri",
        ] {
            assert_eq!(types(&item, Action::Copied(what)), [] as [u16; 0], "{what}");
        }
        for what in ["notes", "totp", "field:0", "field:2", "cardNumber", "ssn"] {
            assert_eq!(types(&item, Action::Shown(what)), [] as [u16; 0], "{what}");
        }
        // A card's number copies with no event, as in upstream's apps.
        assert_eq!(types(&card(), Action::Copied("cardNumber")), [] as [u16; 0]);
        // A plain detail, and one the item hasn't.
        let bank = bank_account();
        assert_eq!(
            types(&bank, Action::Copied("bankAccount.bankName")),
            [] as [u16; 0]
        );
        assert_eq!(
            types(&login(), Action::Shown("bankAccount.iban")),
            [] as [u16; 0]
        );
        // Nothing to show is nothing shown.
        let empty = Item {
            password: None,
            fields: vec![],
            ..login()
        };
        assert_eq!(types(&empty, Action::Shown("password")), [] as [u16; 0]);
        assert_eq!(types(&empty, Action::ShownInEditor), [] as [u16; 0]);
    }

    #[test]
    fn the_bridge_names_every_action_but_copying() {
        assert_eq!(Action::from_words("viewed"), Some(Action::Viewed));
        assert_eq!(Action::from_words("filled"), Some(Action::Filled));
        assert_eq!(
            Action::from_words("shownInEditor"),
            Some(Action::ShownInEditor)
        );
        assert_eq!(
            Action::from_words("shown:field:1"),
            Some(Action::Shown("field:1"))
        );
        for words in ["copied:password", "shown:", "", "Viewed", "exported"] {
            assert_eq!(Action::from_words(words), None, "{words}");
        }
    }

    #[test]
    fn a_request_is_upstreams_shape_and_nothing_more() {
        let event = Event::new(
            1111,
            Some("item-1"),
            Some("org-1"),
            "2026-12-17T10:00:00.123Z",
        );
        assert_eq!(
            event.request(),
            json!({ "type": 1111, "cipherId": "item-1", "date": "2026-12-17T10:00:00.123Z", "organizationId": "org-1" })
        );
        let exported = Event::new(EXPORTED, None, None, "2026-12-17T10:00:00.123Z");
        assert_eq!(
            exported.request(),
            json!({ "type": 1007, "cipherId": null, "date": "2026-12-17T10:00:00.123Z", "organizationId": null })
        );
    }

    fn dir() -> std::path::PathBuf {
        std::env::temp_dir().join(format!("pb-activity-{}", uuid::Uuid::new_v4().simple()))
    }

    #[test]
    fn the_queue_keeps_the_newest_ten_thousand_and_removes_what_was_taken() {
        let dir = dir();
        let store = Store::new(&dir);
        let mut queue = Queue::read(&store);
        let at = "2026-12-17T10:00:00.000Z";
        queue.add((0..MOST_KEPT + 5).map(|_| Event::new(VIEWED, Some("i"), Some("o"), at)));
        assert_eq!(queue.events.len(), MOST_KEPT);
        assert_eq!(queue.events[0].seq, 5, "the oldest went");
        queue.save(&store).unwrap();

        let mut again = Queue::read(&store);
        assert_eq!(again.events, queue.events);
        let taken: Vec<u64> = again.events[..BATCH].iter().map(|e| e.seq).collect();
        again.remove(&taken);
        assert_eq!(again.events.len(), MOST_KEPT - BATCH);
        assert_eq!(again.events[0].seq, 5 + BATCH as u64);
        again.add([Event::new(FILLED, Some("i"), Some("o"), at)]);
        assert_eq!(again.events.last().unwrap().seq, (MOST_KEPT + 5) as u64);

        // Nothing waiting is no file.
        again.events.clear();
        again.save(&store).unwrap();
        assert!(!dir.join(FILE).exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn what_was_noted_beside_the_app_comes_in_once() {
        let dir = dir();
        let store = Store::new(&dir);
        let filled = |at: &str| Event::new(FILLED, Some("item-1"), Some("org-1"), at);
        keep_beside(&store, &[filled("2026-12-17T10:00:02.000Z")]).unwrap();
        keep_beside(&store, &[filled("2026-12-17T10:00:01.000Z")]).unwrap();
        // One still being written, and one that isn't events.
        std::fs::write(dir.join(BESIDE).join("x.json.partial"), "[").unwrap();
        std::fs::write(dir.join(BESIDE).join("y.json"), "not events").unwrap();
        assert!(
            !dir.join(FILE).exists(),
            "beside the app, the queue isn't written"
        );

        let mut queue = Queue::read(&store);
        queue.add([Event::new(
            VIEWED,
            Some("item-1"),
            Some("org-1"),
            "2026-12-17T09:00:00.000Z",
        )]);
        assert!(take_in_beside(&store, &mut queue));
        let kinds: Vec<(u16, &str)> = queue
            .events
            .iter()
            .map(|e| (e.kind, e.date.as_str()))
            .collect();
        assert_eq!(
            kinds,
            [
                (VIEWED, "2026-12-17T09:00:00.000Z"),
                (FILLED, "2026-12-17T10:00:01.000Z"),
                (FILLED, "2026-12-17T10:00:02.000Z"),
            ]
        );
        assert_eq!(
            Queue::read(&store).events,
            queue.events,
            "kept before the files went"
        );
        let left: Vec<String> = std::fs::read_dir(dir.join(BESIDE))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(left, ["x.json.partial"]);
        assert!(!take_in_beside(&store, &mut queue), "once");

        forget(&store);
        assert!(!dir.join(FILE).exists());
        assert!(!dir.join(BESIDE).exists());
        let _ = std::fs::remove_dir_all(dir);
    }
}
