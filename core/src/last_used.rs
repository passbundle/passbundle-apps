//! When each login was last used (meta DESIGN.md, "When a login was last
//! used", and Health's "Not used in 6 months"): filled, its password or
//! one-time code copied, or its website opened from it. Never viewing it.
//!
//! Each account keeps one document of item ids and the last day each was
//! used, with the day it started counting, encrypted with the account's
//! user key on its server (`GET`/`PUT /api/keykeeper/last-used`), as the
//! web vault and the extension keep the same one:
//! `{"type": "passbundle.last-used", "since": "2026-12-17", "items":
//! {"<item id>": "2026-12-17"}}`. The server sees a blob change, never
//! which items. Copies merge by item, the later day winning, and the
//! earlier start, so devices agree whatever order they write in. A day is
//! the device's own calendar day where it was used.
//!
//! This is the pure part: the document, noting a use, merging, what goes,
//! the words, and the 6 months. `App` (app/last_used.rs) keeps it on the
//! device and on the server.

use std::collections::{BTreeMap, HashSet};

use serde_json::{Map, Value};

use crate::expiration::Date;
use crate::vault::{Item, ItemKind, Vault};

/// What the document says it is, so nothing else encrypted with the
/// account's key passes for it.
pub const DOCUMENT_TYPE: &str = "passbundle.last-used";

/// The most the server keeps, as encrypted text: 1 MB, about 14,000 items.
pub const MOST_ENCRYPTED: usize = 1024 * 1024;

/// How long the day of an item this device's last sync didn't have is
/// kept: another device may have used a new item this one hasn't synced.
pub const KEEP_GONE_DAYS: i64 = 7;

/// Up to this many days ago, "3 days ago"; after it, the month.
pub const DAYS_IN_WORDS: i64 = 30;

/// Health's "Not used in 6 months".
pub const MONTHS: i32 = 6;

/// The calendar's months, for "March 2026".
const MONTH_NAMES: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];

/// One account's last-used days.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Days {
    /// The day it started counting: the earliest any device started.
    pub since: Option<Date>,
    /// Each item's last day.
    pub items: BTreeMap<String, Date>,
    /// The rest of the document, from an app that adds to it, kept as it is.
    pub rest: Map<String, Value>,
}

/// A day as the document keeps it, if it's one this device takes: a
/// calendar day no later than tomorrow here, so a device with a wrong clock
/// can't pin an item's day in the future for everyone.
fn day(value: &Value, today: Date) -> Option<Date> {
    let date = Date::parse_iso(value.as_str()?)?;
    (date <= today.plus_days(1).unwrap_or(today)).then_some(date)
}

impl Days {
    /// The document's days, or None if it isn't the document. Days that
    /// can't be right are left out.
    pub fn from_document(document: &Value, today: Date) -> Option<Days> {
        let document = document.as_object()?;
        if document.get("type").and_then(Value::as_str) != Some(DOCUMENT_TYPE) {
            return None;
        }
        let since = document.get("since").and_then(|s| day(s, today));
        let items = document
            .get("items")
            .and_then(Value::as_object)
            .map(|items| {
                items
                    .iter()
                    .filter(|(id, _)| !id.is_empty())
                    .filter_map(|(id, d)| Some((id.clone(), day(d, today)?)))
                    .collect()
            })
            .unwrap_or_default();
        let rest = document
            .iter()
            .filter(|(key, _)| !matches!(key.as_str(), "type" | "since" | "items"))
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect();
        Some(Days { since, items, rest })
    }

    /// The document from its text, or None.
    pub fn parse(text: &str, today: Date) -> Option<Days> {
        Days::from_document(&serde_json::from_str(text).ok()?, today)
    }

    /// As the document has it.
    pub fn document(&self) -> Value {
        let mut document = self.rest.clone();
        document.insert("type".into(), DOCUMENT_TYPE.into());
        if let Some(since) = self.since {
            document.insert("since".into(), since.iso().into());
        }
        document.insert(
            "items".into(),
            Value::Object(
                self.items
                    .iter()
                    .map(|(id, d)| (id.clone(), Value::from(d.iso())))
                    .collect(),
            ),
        );
        Value::Object(document)
    }

    /// The document as text to encrypt. serde_json keeps keys sorted.
    pub fn text(&self) -> String {
        self.document().to_string()
    }

    /// Notes that an item was used today: whether that changed anything. A
    /// second use the same day doesn't, so nothing is written for it. The
    /// first use here starts the counting, if nothing had.
    pub fn note(&mut self, id: &str, today: Date) -> bool {
        let started = self.since.is_none();
        if started {
            self.since = Some(today);
        }
        let later = self.items.get(id).is_none_or(|d| *d < today);
        if later {
            self.items.insert(id.to_owned(), today);
        }
        started || later
    }

    /// Takes in a use noted elsewhere (iOS's AutoFill, beside the app): the
    /// later day for the item, and the earlier start.
    pub fn take(&mut self, id: &str, day: Date) {
        if self.since.is_none_or(|since| day < since) {
            self.since = Some(day);
        }
        let here = self.items.entry(id.to_owned()).or_insert(day);
        if day > *here {
            *here = day;
        }
    }

    /// Starts counting today, if nothing had: whether it did.
    pub fn start(&mut self, today: Date) -> bool {
        let started = self.since.is_none();
        if started {
            self.since = Some(today);
        }
        started
    }

    /// These days with `read`'s merged in: each item's later day, and the
    /// earlier start; the same whichever way round. The rest of the
    /// document is `read`'s, the copy just read.
    pub fn merged(&self, read: &Days) -> Days {
        let since = match (self.since, read.since) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        let mut items = self.items.clone();
        for (id, d) in &read.items {
            let here = items.entry(id.clone()).or_insert(*d);
            if *d > *here {
                *here = *d;
            }
        }
        Days {
            since,
            items,
            rest: read.rest.clone(),
        }
    }

    /// What goes before writing: an item `has` doesn't have (deleted for
    /// good, or not reachable any more) once its day is more than
    /// `KEEP_GONE_DAYS` ago; then, past what the server keeps, the oldest
    /// days first (the same day by id).
    pub fn prune(&mut self, has: impl Fn(&str) -> bool, today: Date) {
        let keep_from = today.plus_days(-KEEP_GONE_DAYS).unwrap_or(today);
        self.items.retain(|id, d| has(id) || *d >= keep_from);
        let mut plain = self.text().len();
        if encrypted_len(plain) <= MOST_ENCRYPTED {
            return;
        }
        let mut oldest: Vec<(Date, String)> =
            self.items.iter().map(|(id, d)| (*d, id.clone())).collect();
        oldest.sort();
        for (_, id) in oldest {
            if encrypted_len(plain) <= MOST_ENCRYPTED {
                break;
            }
            self.items.remove(&id);
            plain = plain.saturating_sub(entry_len(&id));
        }
    }
}

/// One item's part of the document's text: `"<id>":"YYYY-MM-DD",`.
fn entry_len(id: &str) -> usize {
    id.len() + 16
}

/// How long `plain` bytes are encrypted as the account's key encrypts them
/// (type 2: AES-CBC, padded to a block, then base64 of the IV, the text,
/// and the MAC): `2.<iv>|<text>|<mac>`.
pub fn encrypted_len(plain: usize) -> usize {
    let base64 = |bytes: usize| bytes.div_ceil(3) * 4;
    let blocks = (plain / 16 + 1) * 16;
    "2.".len() + base64(16) + 1 + base64(blocks) + 1 + base64(32)
}

/// When a login was last used, in words: "Today", "Yesterday", "3 days
/// ago" (up to `DAYS_IN_WORDS`), then the month, "March 2026", or "Not used
/// yet" with no day. A day after today (another device's time zone) is
/// today.
pub fn words(day: Option<Date>, today: Date) -> String {
    let Some(day) = day else {
        return "Not used yet".into();
    };
    match day.days_until(today) {
        i64::MIN..=0 => "Today".into(),
        1 => "Yesterday".into(),
        ago @ 2..=DAYS_IN_WORDS => format!("{ago} days ago"),
        _ => month(day),
    }
}

/// "March 2026".
pub fn month(day: Date) -> String {
    format!("{} {}", MONTH_NAMES[day.month as usize - 1], day.year)
}

/// "June 17, 2027".
pub fn on(day: Date) -> String {
    format!(
        "{} {}, {}",
        MONTH_NAMES[day.month as usize - 1],
        day.day,
        day.year
    )
}

/// The day so many calendar months from `date` (before it, when negative),
/// at the end of the month when that month is shorter: six months before
/// August 31 is the end of February.
pub fn months_from(date: Date, months: i32) -> Option<Date> {
    let total = date.year * 12 + date.month as i32 - 1 + months;
    let (year, month) = (total.div_euclid(12), total.rem_euclid(12) as u32 + 1);
    let last = Date::last_of_month(year, month)?;
    Date::new(year, month, date.day.min(last.day))
}

/// The day 6 months ago: a login last used before it hasn't been used in 6
/// months.
pub fn cutoff(today: Date) -> Date {
    months_from(today, -MONTHS).unwrap_or(today)
}

/// How long the account has counted, for Health to say.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Counting {
    /// The day it started, if it has.
    pub since: Option<Date>,
    /// The day it will have counted for 6 months.
    pub full_from: Option<Date>,
    /// It has: a login never used since then counts as not used.
    pub full: bool,
}

pub fn counting(days: &Days, today: Date) -> Counting {
    let full_from = days.since.and_then(|since| months_from(since, MONTHS));
    Counting {
        since: days.since,
        full_from,
        full: full_from.is_some_and(|from| from <= today),
    }
}

/// When an item was made, as a day (the server's, in UTC).
fn made(item: &Item) -> Option<Date> {
    Date::parse_iso(item.creation_date.as_deref()?.get(..10)?)
}

/// Logins not used in 6 months, each with its last day if it has one.
pub type NotUsed = Vec<(String, Option<Date>)>;

/// The logins Health counts as not used in 6 months, in the vault's order,
/// each with its last day if it has one: those outside the trash and the
/// archive that the person may edit, as a person's Health counts them, last
/// used before the day 6 months ago; and once the account has counted for 6
/// months, those never used since that were made before that day.
pub fn not_used(vault: &Vault, days: &Days, today: Date) -> NotUsed {
    let cutoff = cutoff(today);
    let full = counting(days, today).full;
    vault
        .items
        .iter()
        .filter(|i| i.kind == ItemKind::Login && i.in_use() && vault.grid(i).edit)
        .filter_map(|i| {
            let day = days.items.get(&i.id).copied();
            let stale = match day {
                Some(d) => d < cutoff,
                None => full && made(i).is_some_and(|m| m < cutoff),
            };
            stale.then(|| (i.id.clone(), day))
        })
        .collect()
}

/// The ids in the vault, for `Days::prune`.
pub fn ids(vault: &Vault) -> HashSet<&str> {
    vault.items.iter().map(|i| i.id.as_str()).collect()
}

/// What this device keeps (`accounts/<id>/last-used.json`): the account
/// it's for (its server and email: another starts over) and its days.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Kept {
    pub account: String,
    pub days: Days,
}

impl Kept {
    pub fn parse(text: &str, today: Date) -> Option<Kept> {
        let kept: Value = serde_json::from_str(text).ok()?;
        Some(Kept {
            account: kept.get("account")?.as_str()?.to_owned(),
            days: Days::from_document(kept.get("days")?, today)?,
        })
    }

    pub fn text(&self) -> String {
        serde_json::json!({ "account": self.account, "days": self.days.document() }).to_string()
    }
}

/// One use noted by iOS's AutoFill beside the app (`last-used-beside/`):
/// the item and the day, for the app to take in.
pub fn beside_text(id: &str, day: Date) -> String {
    serde_json::json!({ "id": id, "day": day.iso() }).to_string()
}

pub fn parse_beside(text: &str, today: Date) -> Option<(String, Date)> {
    let noted: Value = serde_json::from_str(text).ok()?;
    let id = noted.get("id")?.as_str().filter(|id| !id.is_empty())?;
    Some((id.to_owned(), day(noted.get("day")?, today)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn d(text: &str) -> Date {
        Date::parse_iso(text).unwrap()
    }

    const TODAY: &str = "2026-12-17";

    fn days(since: Option<&str>, items: &[(&str, &str)]) -> Days {
        Days {
            since: since.map(d),
            items: items
                .iter()
                .map(|(id, day)| ((*id).to_owned(), d(day)))
                .collect(),
            rest: Map::new(),
        }
    }

    #[test]
    fn the_document_is_the_one_the_web_vault_and_the_extension_keep() {
        let kept = days(
            Some("2026-12-01"),
            &[("a", "2026-12-17"), ("b", "2026-03-02")],
        );
        assert_eq!(
            kept.text(),
            r#"{"items":{"a":"2026-12-17","b":"2026-03-02"},"since":"2026-12-01","type":"passbundle.last-used"}"#
        );
        assert_eq!(Days::parse(&kept.text(), d(TODAY)), Some(kept));
        // Something else encrypted with the account's key doesn't pass for it.
        for other in [
            r#"{"type":"passbundle.settings","items":{}}"#,
            r#"{"items":{"a":"2026-12-17"}}"#,
            "[1]",
            "null",
            "not json",
        ] {
            assert_eq!(Days::parse(other, d(TODAY)), None, "{other}");
        }
    }

    #[test]
    fn days_that_cant_be_right_are_left_out_and_the_rest_kept_as_it_is() {
        let read = Days::parse(
            r#"{"type":"passbundle.last-used","since":"2026-02-30","items":{"a":"2026-12-18","b":"2026-12-19","c":"12/01/2026","d":7,"":"2026-12-01","e":"2026-11-30"},"fromANewerApp":{"kept":true}}"#,
            d(TODAY),
        )
        .unwrap();
        // Tomorrow is another device's time zone; after it, a wrong clock.
        assert_eq!(read.since, None);
        assert_eq!(
            read.items.keys().map(String::as_str).collect::<Vec<_>>(),
            ["a", "e"]
        );
        assert_eq!(read.rest["fromANewerApp"], json!({ "kept": true }));
        assert_eq!(read.document()["fromANewerApp"], json!({ "kept": true }));
    }

    #[test]
    fn a_use_is_noted_once_a_day_per_item() {
        let mut kept = Days::default();
        // The first use starts the counting.
        assert!(kept.note("a", d("2026-12-16")));
        assert_eq!(kept.since, Some(d("2026-12-16")));
        // The same day again: nothing changed, so nothing is written.
        assert!(!kept.note("a", d("2026-12-16")));
        // Another item the same day, then the first the next day.
        assert!(kept.note("b", d("2026-12-16")));
        assert!(kept.note("a", d(TODAY)));
        assert!(!kept.note("a", d(TODAY)));
        assert_eq!(kept.items["a"], d(TODAY));
        assert_eq!(kept.since, Some(d("2026-12-16")));
        // A device whose clock is behind doesn't move a day back.
        assert!(!kept.note("a", d("2026-12-10")));
        assert_eq!(kept.items["a"], d(TODAY));
    }

    #[test]
    fn two_devices_copies_merge_the_same_whichever_way_round() {
        let laptop = days(
            Some("2026-11-01"),
            &[
                ("mail", "2026-12-17"),
                ("bank", "2026-05-02"),
                ("wifi", "2026-12-01"),
            ],
        );
        let phone = days(
            Some("2026-11-20"),
            &[
                ("mail", "2026-12-10"),
                ("bank", "2026-12-16"),
                ("gate", "2026-12-17"),
            ],
        );
        let one = laptop.merged(&phone);
        let other = phone.merged(&laptop);
        assert_eq!(one, other);
        assert_eq!(one.since, Some(d("2026-11-01")));
        assert_eq!(
            one.items,
            days(
                None,
                &[
                    ("mail", "2026-12-17"),
                    ("bank", "2026-12-16"),
                    ("wifi", "2026-12-01"),
                    ("gate", "2026-12-17")
                ]
            )
            .items
        );
        // Merging again changes nothing, so nothing more is written.
        assert_eq!(one.merged(&phone), one);
        assert_eq!(one.merged(&laptop), one);
        // A start nobody had, and one with no days at all.
        assert_eq!(Days::default().merged(&phone), phone);
        assert_eq!(phone.merged(&Days::default()).items, phone.items);
    }

    #[test]
    fn a_use_noted_beside_the_app_is_taken_in_as_a_merge_would() {
        let mut kept = days(Some("2026-12-10"), &[("a", "2026-12-16")]);
        kept.take("a", d("2026-12-15"));
        kept.take("b", d(TODAY));
        assert_eq!(
            kept,
            days(Some("2026-12-10"), &[("a", "2026-12-16"), ("b", TODAY)])
        );
        let mut fresh = Days::default();
        fresh.take("a", d(TODAY));
        assert_eq!(fresh.since, Some(d(TODAY)));
        assert_eq!(
            fresh,
            Days::default().merged(&days(Some(TODAY), &[("a", TODAY)]))
        );
        assert_eq!(
            parse_beside(&beside_text("a", d(TODAY)), d(TODAY)),
            Some(("a".to_owned(), d(TODAY)))
        );
        assert_eq!(
            parse_beside(r#"{"id":"","day":"2026-12-17"}"#, d(TODAY)),
            None
        );
        assert_eq!(
            parse_beside(r#"{"id":"a","day":"2027-01-17"}"#, d(TODAY)),
            None
        );
    }

    #[test]
    fn merging_keeps_the_rest_of_the_copy_read() {
        let mut read = days(Some("2026-11-01"), &[]);
        read.rest.insert("fromANewerApp".into(), json!(1));
        let here = days(Some("2026-11-01"), &[("a", TODAY)]);
        assert_eq!(here.merged(&read).rest["fromANewerApp"], json!(1));
    }

    #[test]
    fn an_item_no_longer_here_goes_after_a_week_and_the_oldest_past_the_limit() {
        let mut kept = days(
            Some("2026-01-01"),
            &[
                ("here", "2026-01-05"),
                ("gone-long-ago", "2026-12-09"),
                ("gone-this-week", "2026-12-10"),
            ],
        );
        kept.prune(|id| id == "here", d(TODAY));
        assert_eq!(
            kept.items.keys().map(String::as_str).collect::<Vec<_>>(),
            ["gone-this-week", "here"]
        );

        // Past the server's 1 MB, the oldest days go first, until it fits.
        let mut big = Days {
            since: Some(d("2020-01-01")),
            ..Days::default()
        };
        let start = d("2020-01-01");
        for n in 0..20_000 {
            let id = format!("{n:08x}-0000-4000-8000-000000000000");
            big.items.insert(id, start.plus_days(n / 10).unwrap());
        }
        assert!(encrypted_len(big.text().len()) > MOST_ENCRYPTED);
        let newest = *big.items.values().max().unwrap();
        big.prune(|_| true, d(TODAY));
        let left = encrypted_len(big.text().len());
        assert!(left <= MOST_ENCRYPTED, "{left}");
        assert!(
            left > MOST_ENCRYPTED - 1000,
            "only as many as it takes: {left}"
        );
        assert_eq!(*big.items.values().max().unwrap(), newest);
        let oldest_left = *big.items.values().min().unwrap();
        assert!(oldest_left > start);
    }

    #[test]
    fn the_encrypted_length_is_the_account_keys() {
        // `2.` + 24 + `|` + the text + `|` + 44: 16 bytes pad to 32.
        assert_eq!(encrypted_len(16), 2 + 24 + 1 + 44 + 1 + 44);
        assert_eq!(encrypted_len(15), 2 + 24 + 1 + 24 + 1 + 44);
        assert_eq!(encrypted_len(0), 2 + 24 + 1 + 24 + 1 + 44);
    }

    #[test]
    fn the_words() {
        let today = d(TODAY);
        assert_eq!(words(None, today), "Not used yet");
        assert_eq!(words(Some(today), today), "Today");
        assert_eq!(words(Some(d("2026-12-18")), today), "Today");
        assert_eq!(words(Some(d("2026-12-16")), today), "Yesterday");
        assert_eq!(words(Some(d("2026-12-14")), today), "3 days ago");
        assert_eq!(words(Some(d("2026-11-17")), today), "30 days ago");
        assert_eq!(words(Some(d("2026-11-16")), today), "November 2026");
        assert_eq!(words(Some(d("2026-03-02")), today), "March 2026");
        assert_eq!(on(d("2027-06-17")), "June 17, 2027");
    }

    #[test]
    fn six_months_are_calendar_months_held_to_the_end_of_a_month() {
        assert_eq!(cutoff(d(TODAY)), d("2026-06-17"));
        assert_eq!(cutoff(d("2026-08-31")), d("2026-02-28"));
        assert_eq!(cutoff(d("2028-08-31")), d("2028-02-29"));
        assert_eq!(cutoff(d("2027-03-10")), d("2026-09-10"));
        assert_eq!(months_from(d("2026-12-17"), 6), Some(d("2027-06-17")));
        assert_eq!(months_from(d("2026-08-31"), 6), Some(d("2027-02-28")));
    }

    #[test]
    fn counting_is_full_once_it_has_counted_for_6_months() {
        let today = d(TODAY);
        let none = counting(&Days::default(), today);
        assert_eq!((none.since, none.full_from, none.full), (None, None, false));
        let recent = counting(&days(Some("2026-12-01"), &[]), today);
        assert_eq!(recent.full_from, Some(d("2027-06-01")));
        assert!(!recent.full);
        assert!(counting(&days(Some("2026-06-17"), &[]), today).full);
        assert!(!counting(&days(Some("2026-06-18"), &[]), today).full);
    }
}
