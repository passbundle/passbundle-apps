//! When each login was last used (meta DESIGN.md, "When a login was last
//! used", and Health's "Not used in the last 30, 90 or 180 days"): filled,
//! signed in to with its passkey, its password or one-time code copied, or
//! its website opened from it. Never viewing it.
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
//! the words, and Health's spans. `App` (app/last_used.rs) keeps it on the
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

/// The spans Health's "Not used in the last 30, 90 or 180 days" offers,
/// in days.
pub const SPANS: [i64; 3] = [30, 90, 180];

/// The span it shows first, each time.
pub const DEFAULT_SPAN: i64 = 90;

/// What the report says before anything was counted.
pub const NOTHING_COUNTED: &str =
    "Nothing has been counted yet. Counting starts when this vault next syncs.";

/// How long counting runs before the report lists anything: in its first
/// days every login would be "not used since" then, which says nothing.
pub const SETTLING_DAYS: i64 = 7;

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

/// The day `span` days before today, plain day arithmetic.
fn back(today: Date, span: i64) -> Date {
    today.plus_days(-span).unwrap_or(today)
}

/// "December 17".
pub fn month_day(day: Date) -> String {
    format!("{} {}", MONTH_NAMES[day.month as usize - 1], day.day)
}

/// Whether counting is in its first week (`SETTLING_DAYS`): the report
/// lists nothing yet, and says when it fills in.
pub fn settling(days: &Days, today: Date) -> bool {
    days.since
        .is_some_and(|since| since.days_until(today) < SETTLING_DAYS)
}

/// W, the day a span looks back to: `span` days before today, or the day
/// counting started if that's later. None before anything was counted, and
/// in counting's first week, when nothing is listed.
pub fn window(days: &Days, today: Date, span: i64) -> Option<Date> {
    let since = days.since?;
    if settling(days, today) {
        return None;
    }
    Some(back(today, span).max(since))
}

/// Whether the account has counted for the whole span: it started on or
/// before the day `span` days ago.
pub fn full(days: &Days, today: Date, span: i64) -> bool {
    days.since.is_some_and(|since| since <= back(today, span))
}

/// What the report says over its list: "Not used in the last 90 days" once
/// the account has counted for the span; until then, since when, "Not used
/// since December 17, 2026 (12 days)"; in counting's first week, "Counting
/// started on December 17. This list fills in after a week."; before
/// anything was counted, `NOTHING_COUNTED`. The same words as the web vault.
pub fn heading(days: &Days, today: Date, span: i64) -> String {
    let Some(since) = days.since else {
        return NOTHING_COUNTED.into();
    };
    if settling(days, today) {
        return format!(
            "Counting started on {}. This list fills in after a week.",
            month_day(since)
        );
    }
    if full(days, today, span) {
        return format!("Not used in the last {span} days");
    }
    format!(
        "Not used since {} ({} days)",
        on(since),
        since.days_until(today)
    )
}

/// Whether a login counts as not used, looking back to `window` (W): its
/// last use is before W, or it has none; and it was made on or before W,
/// so one made since counting started shows only once it's older than the
/// span. One made on a day nobody knows never counts.
pub fn stale(last: Option<Date>, made: Option<Date>, window: Date) -> bool {
    last.is_none_or(|d| d < window) && made.is_some_and(|m| m <= window)
}

/// When an item was made, as a day (the server's, in UTC).
fn made(item: &Item) -> Option<Date> {
    Date::parse_iso(item.creation_date.as_deref()?.get(..10)?)
}

/// Logins not used in a span, each with its last day if it has one.
pub type NotUsed = Vec<(String, Option<Date>)>;

/// Health's "Not used in the last 30, 90 or 180 days", for one span.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    /// In days: one of `SPANS`.
    pub span: i64,
    /// The day counting started, if it has.
    pub since: Option<Date>,
    /// The account has counted for the whole span.
    pub full: bool,
    /// Counting is in its first week: nothing is listed yet (`settling`).
    pub settling: bool,
    /// What it says over its list (`heading`).
    pub heading: String,
    /// The logins, in the vault's order (`stale`): those outside the trash
    /// and the archive that the person may edit, as a person's Health
    /// counts them. None before anything was counted.
    pub logins: NotUsed,
}

/// The report for one span.
pub fn report(vault: &Vault, days: &Days, today: Date, span: i64) -> Report {
    let logins = match window(days, today, span) {
        Some(window) => vault
            .items
            .iter()
            .filter(|i| i.kind == ItemKind::Login && i.in_use() && vault.grid(i).edit)
            .filter_map(|i| {
                let day = days.items.get(&i.id).copied();
                stale(day, made(i), window).then(|| (i.id.clone(), day))
            })
            .collect(),
        None => Vec::new(),
    };
    Report {
        span,
        since: days.since,
        full: full(days, today, span),
        settling: settling(days, today),
        heading: heading(days, today, span),
        logins,
    }
}

/// The report for each of `SPANS`, in order.
pub fn reports(vault: &Vault, days: &Days, today: Date) -> Vec<Report> {
    SPANS
        .iter()
        .map(|&span| report(vault, days, today, span))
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
    fn the_spans_are_30_90_and_180_days_and_90_comes_first() {
        assert_eq!(SPANS, [30, 90, 180]);
        assert_eq!(DEFAULT_SPAN, 90);
        assert!(SPANS.contains(&DEFAULT_SPAN));
    }

    #[test]
    fn a_span_looks_back_to_its_days_ago_or_to_when_counting_started() {
        let today = d(TODAY);
        // Plain days, no calendar months: 90 days before December 17 is
        // September 18.
        let long = days(Some("2025-01-01"), &[]);
        assert_eq!(window(&long, today, 90), Some(d("2026-09-18")));
        assert_eq!(window(&long, today, 30), Some(d("2026-11-17")));
        assert_eq!(window(&long, today, 180), Some(d("2026-06-20")));
        // Counting started later than that: W is when it started.
        let recent = days(Some("2026-12-05"), &[]);
        assert_eq!(window(&recent, today, 90), Some(d("2026-12-05")));
        // Nothing counted: no W, and nothing listed.
        assert_eq!(window(&Days::default(), today, 90), None);
        // Counting's first week: no W either, so nothing is listed; seven
        // days in, it lists.
        for since in [TODAY, "2026-12-11"] {
            assert!(settling(&days(Some(since), &[]), today));
            assert_eq!(window(&days(Some(since), &[]), today, 90), None);
        }
        let week = days(Some("2026-12-10"), &[]);
        assert!(!settling(&week, today));
        assert_eq!(window(&week, today, 90), Some(d("2026-12-10")));
        assert!(!settling(&Days::default(), today));
    }

    #[test]
    fn the_heading_says_the_span_once_its_counted_and_since_when_until_then() {
        let today = d(TODAY);
        let long = days(Some("2025-01-01"), &[]);
        assert!(full(&long, today, 180));
        assert_eq!(heading(&long, today, 90), "Not used in the last 90 days");
        assert_eq!(heading(&long, today, 30), "Not used in the last 30 days");
        assert_eq!(heading(&long, today, 180), "Not used in the last 180 days");
        // Exactly the span ago is full; a day less isn't.
        assert!(full(&days(Some("2026-09-18"), &[]), today, 90));
        let short = days(Some("2026-09-19"), &[]);
        assert!(!full(&short, today, 90));
        assert!(full(&short, today, 30));
        assert_eq!(
            heading(&short, today, 90),
            "Not used since September 19, 2026 (89 days)"
        );
        assert_eq!(
            heading(&days(Some("2026-12-05"), &[]), today, 30),
            "Not used since December 5, 2026 (12 days)"
        );
        assert_eq!(
            heading(&days(Some("2026-12-10"), &[]), today, 30),
            "Not used since December 10, 2026 (7 days)"
        );
        // Counting's first week: when it started, and when the list fills in.
        assert_eq!(
            heading(&days(Some("2026-12-16"), &[]), today, 30),
            "Counting started on December 16. This list fills in after a week."
        );
        assert_eq!(
            heading(&days(Some(TODAY), &[]), today, 90),
            "Counting started on December 17. This list fills in after a week."
        );
        assert!(!full(&Days::default(), today, 30));
        assert_eq!(heading(&Days::default(), today, 90), NOTHING_COUNTED);
        assert_eq!(
            NOTHING_COUNTED,
            "Nothing has been counted yet. Counting starts when this vault next syncs."
        );
    }

    #[test]
    fn a_login_is_stale_when_its_last_use_and_its_making_are_before_the_window() {
        let w = d("2026-09-18");
        let old = Some(d("2025-06-01"));
        // Never used, or used before W, and made on or before W.
        assert!(stale(None, old, w));
        assert!(stale(Some(d("2026-09-17")), old, w));
        // A use exactly at W isn't stale; after it, neither.
        assert!(!stale(Some(w), old, w));
        assert!(!stale(Some(d("2026-12-01")), old, w));
        // Made exactly at W counts; made after it (since counting started,
        // say) doesn't until it's older than the span.
        assert!(stale(None, Some(w), w));
        assert!(!stale(None, Some(d("2026-09-19")), w));
        // Made on a day nobody knows: never.
        assert!(!stale(None, None, w));
    }

    #[test]
    fn an_item_made_since_counting_started_shows_once_its_older_than_the_span() {
        // Counting since December 1; an item made December 10 and never
        // used. With 30 days, W is December 1 for a while...
        let counted = days(Some("2026-12-01"), &[]);
        let made = Some(d("2026-12-10"));
        let w = window(&counted, d(TODAY), 30).unwrap();
        assert_eq!(w, d("2026-12-01"));
        assert!(!stale(None, made, w));
        // ... until it's been 30 days since it was made.
        let later = d("2027-01-09");
        let w = window(&counted, later, 30).unwrap();
        assert_eq!(w, d("2026-12-10"));
        assert!(stale(None, made, w));
        assert!(!stale(
            None,
            made,
            window(&counted, d("2027-01-08"), 30).unwrap()
        ));
    }
}
