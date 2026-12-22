//! Items another app on the phone hands straight over, in the FIDO
//! Alliance's Credential Exchange Format 1.0 (CXF: fidoalliance.org/specs/cx,
//! with the errata of March 9, 2026; meta repo DESIGN.md, "Straight from
//! another app on the phone"): one JSON document with accounts, their items
//! and collections, and each item's credentials. Read as the standard spells
//! it and as Apple's own encoder in iOS 26 does (`subcollections`, base32
//! and base64 with their padding). Vectors:
//! tests/vectors/credential-exchange-v1.json, a copy of the meta repo's.
//!
//! - **Limits come first,** over the raw bytes (`measure`): how many there
//!   are, how deep they nest, and how many values they hold.
//! - **No copies left behind.** The document is read where it is, by each
//!   value's own text (local/json.rs), and a string is copied once, into a
//!   type that wipes itself, with room for all of it from the start. The
//!   caller wipes the document.
//! - **What can't come in is counted** (`LeftOut`), each kind by name: a
//!   credential of a type or an algorithm PassBundle doesn't have, a value
//!   that can't be read, what an app added of its own.
//! - **Duplicates** (`sort`): an item is left out only when one the person
//!   has, or an earlier one here, has everything it would bring. Compared by
//!   salted hashes, so no secret is copied for it.

use std::cell::Cell;
use std::collections::{HashMap, HashSet};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::json;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::{
    blank, card_brand, card_brand_named, clean, hostname, key_of, key_value, login, site_of, uris,
    z, Field, Format, Item, LeftOut, Parsed, Passkey,
};
use crate::csv::js_space;
use crate::error::{Error, Result};
use crate::local::json::{each_element, each_field};
use crate::vault::{self, Card, Identity, ItemKind, SshKey, Vault};

/// The most a document may hold, checked before any of it is parsed.
pub const MOST_BYTES: usize = 64 * 1024 * 1024;
pub const MOST_NESTED: usize = 64;
pub const MOST_VALUES: usize = 5_000_000;
/// And once its outline is read.
pub const MOST_ACCOUNTS: usize = 100;
pub const MOST_ITEMS: usize = 100_000;
pub const MOST_FOLDERS: usize = 10_000;
/// The longest a folder's name may be, in characters; longer is cut.
const LONGEST_FOLDER_NAME: usize = 200;
/// Notes up to this many bytes: past it, the rest goes in plain fields,
/// "Notes (2)" and on. The server takes notes up to 10,000 characters
/// encrypted, which is about 7,440 bytes of text.
pub const MOST_NOTE_BYTES: usize = 7_000;
/// How many logins for one site and username an item is compared with: past
/// these it comes in, so a document of nothing else can't take hours.
const MOST_ALIKE: usize = 200;

const NOT_ONE: Error = Error::Refused(
    "PassBundle couldn't read what the other app sent. Start again from that app; if it keeps happening, export a file from it and import that",
);
const TOO_MUCH: Error = Error::Refused(
    "that's more than PassBundle brings in at once (64 MB, or 100,000 items). Start again from the other app and choose fewer items",
);
const NEWER: Error = Error::Refused(
    "the other app sent this in a newer format than PassBundle reads. Update PassBundle, then start again",
);

/// What an item or a collection held that can't be kept, found while its
/// values are read.
#[derive(Default)]
struct Seen {
    /// A value that isn't what the format says: not text, or not text that
    /// can be read.
    unread: Cell<bool>,
    /// Something an app added of its own.
    extra: Cell<bool>,
}

/// A JSON object, each value as its own text.
struct Object<'a> {
    fields: Vec<(String, &'a str)>,
    seen: &'a Seen,
}

impl<'a> Object<'a> {
    fn of(text: &'a str, seen: &'a Seen) -> Option<Object<'a>> {
        let mut fields = Vec::new();
        each_field(text, |name, value| {
            // null is nothing.
            if value != "null" {
                fields.push((name.to_owned(), value));
            }
            true
        })
        .then_some(Object { fields, seen })
    }

    /// The last one of that name, as JSON parsers take one given twice.
    fn raw(&self, name: &str) -> Option<&'a str> {
        self.fields
            .iter()
            .rev()
            .find(|(n, _)| n == name)
            .map(|(_, value)| *value)
    }

    /// A string's text, when it has any.
    fn text(&self, name: &str) -> Option<Zeroizing<String>> {
        let text = string(self.raw(name)?);
        if text.is_none() {
            self.seen.unread.set(true);
        }
        text.filter(|t| !blank(t))
    }

    fn object(&self, name: &str) -> Option<Object<'a>> {
        Object::of(self.raw(name)?, self.seen)
    }

    /// An editable field: its value, when it has any, and its type. Some
    /// write the value alone.
    fn field(&self, name: &str) -> Option<Editable> {
        let raw = self.raw(name)?;
        if raw.starts_with('"') {
            return self.text(name).map(|value| Editable {
                value,
                kind: String::new(),
                label: None,
            });
        }
        editable(raw, self.seen)
    }

    fn value(&self, name: &str) -> Option<Zeroizing<String>> {
        self.field(name).map(|f| f.value)
    }

    fn list(&self, name: &str) -> Vec<&'a str> {
        let mut all = Vec::new();
        let Some(raw) = self.raw(name) else {
            return all;
        };
        if !each_element(raw, |element| {
            all.push(element);
            true
        }) {
            self.seen.unread.set(true);
        }
        all
    }

    fn texts(&self, name: &str) -> Vec<Zeroizing<String>> {
        let list = self.list(name);
        list.into_iter()
            .filter_map(|raw| {
                let text = string(raw);
                if text.is_none() {
                    self.seen.unread.set(true);
                }
                text.filter(|t| !blank(t))
            })
            .collect()
    }

    fn number(&self, name: &str) -> Option<f64> {
        self.raw(name)?
            .parse::<f64>()
            .ok()
            .filter(|n| n.is_finite())
    }

    /// Bytes in base64; None when it isn't base64, or isn't there.
    fn bytes(&self, name: &str) -> Option<Zeroizing<Vec<u8>>> {
        base64(&string(self.raw(name)?)?)
    }

    /// An entity's ID, to tell it by: its bytes, or its text when it isn't
    /// base64.
    fn id(&self, name: &str) -> Option<Vec<u8>> {
        let raw = string(self.raw(name)?)?;
        Some(base64(&raw).map_or_else(|| raw.as_bytes().to_vec(), |bytes| bytes.to_vec()))
    }

    /// Notes what its `extensions` hold: who it's shared with, answered, or
    /// something an app added of its own.
    fn shared(&self) -> bool {
        let mut shared = false;
        for raw in self.list("extensions") {
            let extension = Object::of(raw, self.seen);
            let name = extension.as_ref().and_then(|e| e.text("name"));
            if name.as_deref().is_some_and(|n| n == "shared") {
                shared |= extension.is_some_and(|e| !e.list("accessors").is_empty());
            } else {
                self.seen.extra.set(true);
            }
        }
        shared
    }
}

/// One of the format's editable fields.
struct Editable {
    value: Zeroizing<String>,
    kind: String,
    label: Option<String>,
}

fn editable(raw: &str, seen: &Seen) -> Option<Editable> {
    let Some(field) = Object::of(raw, seen) else {
        seen.unread.set(true);
        return None;
    };
    if !field.list("extensions").is_empty() {
        seen.extra.set(true);
    }
    Some(Editable {
        value: field.text("value")?,
        kind: field
            .text("fieldType")
            .map_or_else(String::new, |t| t.to_string()),
        label: field.text("label").map(|l| l.to_string()),
    })
}

/// What a JSON string says, copied once into a string that wipes itself:
/// what it says is never longer than how it's written, so it never grows
/// and leaves a copy behind. None for anything else, or half a surrogate
/// pair.
fn string(raw: &str) -> Option<Zeroizing<String>> {
    let inside = raw.strip_prefix('"')?.strip_suffix('"')?;
    let mut out = Zeroizing::new(String::with_capacity(inside.len()));
    let mut chars = inside.chars();
    let hex4 = |chars: &mut std::str::Chars| {
        (0..4).try_fold(0u32, |n, _| Some(n << 4 | chars.next()?.to_digit(16)?))
    };
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        out.push(match chars.next()? {
            'n' => '\n',
            't' => '\t',
            'r' => '\r',
            'b' => '\u{8}',
            'f' => '\u{c}',
            'u' => {
                let mut code = hex4(&mut chars)?;
                if (0xd800..0xdc00).contains(&code) {
                    if chars.next() != Some('\\') || chars.next() != Some('u') {
                        return None;
                    }
                    let low = hex4(&mut chars)?
                        .checked_sub(0xdc00)
                        .filter(|l| *l < 0x400)?;
                    code = 0x10000 + ((code - 0xd800) << 10) + low;
                }
                char::from_u32(code)?
            }
            c @ ('"' | '\\' | '/') => c,
            _ => return None,
        });
    }
    Some(out)
}

/// Base64 in either alphabet, padded or not.
fn base64(text: &str) -> Option<Zeroizing<Vec<u8>>> {
    let text = text.trim().trim_end_matches('=');
    let mut url = Zeroizing::new(String::with_capacity(text.len()));
    url.extend(text.chars().map(|c| match c {
        '+' => '-',
        '/' => '_',
        c => c,
    }));
    URL_SAFE_NO_PAD
        .decode(url.as_bytes())
        .ok()
        .map(Zeroizing::new)
}

/// The document's limits, over its bytes, before any of it is parsed.
fn measure(document: &[u8]) -> Result<()> {
    if document.len() > MOST_BYTES {
        return Err(TOO_MUCH);
    }
    let (mut depth, mut values) = (0usize, 0usize);
    let (mut quoted, mut escaped) = (false, false);
    for byte in document {
        if quoted {
            match byte {
                _ if escaped => escaped = false,
                b'\\' => escaped = true,
                b'"' => quoted = false,
                _ => {}
            }
            continue;
        }
        match byte {
            b'"' => quoted = true,
            b'{' | b'[' => {
                depth += 1;
                values += 1;
                if depth > MOST_NESTED {
                    return Err(NOT_ONE);
                }
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            b',' => values += 1,
            _ => {}
        }
        if values > MOST_VALUES {
            return Err(TOO_MUCH);
        }
    }
    Ok(())
}

/// An item, by its account's ID and its own.
type ItemId = (Vec<u8>, Vec<u8>);

/// The document's folders, each by its path, with which items are in which.
#[derive(Default)]
struct Folders {
    /// Each folder by its path, the ones it's inside too.
    at: HashMap<String, usize>,
    /// The collections each item is in, by their place in `Parsed::folders`.
    of: HashMap<ItemId, Vec<usize>>,
}

impl Folders {
    /// The folder at this path, and the ones it's inside, each made once
    /// and counted against `MOST_FOLDERS` before it's made. A path is made
    /// of names `inside` gave, which have no slash of their own.
    fn folder(&mut self, parsed: &mut Parsed, path: &str) -> Result<Option<usize>> {
        if path.is_empty() {
            return Ok(None);
        }
        if let Some(at) = self.at.get(path) {
            return Ok(Some(*at));
        }
        let mut at = None;
        let ends = path.match_indices('/').map(|(end, _)| end);
        for end in ends.chain([path.len()]) {
            let prefix = &path[..end];
            if let Some(known) = self.at.get(prefix) {
                at = Some(*known);
                continue;
            }
            if parsed.folders.len() >= MOST_FOLDERS {
                return Err(TOO_MUCH);
            }
            parsed.folders.push(prefix.to_owned());
            self.at.insert(prefix.to_owned(), parsed.folders.len() - 1);
            at = Some(parsed.folders.len() - 1);
        }
        Ok(at)
    }

    /// A collection, inside `parent`, and the ones in it: as deep as the
    /// document nests, which `measure` checked.
    fn collection(
        &mut self,
        parsed: &mut Parsed,
        raw: &str,
        parent: &str,
        account: &[u8],
    ) -> Result<()> {
        let seen = Seen::default();
        let Some(collection) = Object::of(raw, &seen) else {
            parsed.leave_out(LeftOut::Unreadable);
            return Ok(());
        };
        let path = inside(parent, &collection.text("title").unwrap_or_default());
        let folder = self.folder(parsed, &path)?;
        for raw in collection.list("items") {
            let (Some(link), Some(folder)) = (Object::of(raw, &seen), folder) else {
                continue;
            };
            let Some(item) = link.id("item") else {
                continue;
            };
            let account = link.id("account").unwrap_or_else(|| account.to_vec());
            self.of.entry((account, item)).or_default().push(folder);
        }
        // The standard's name, and Apple's.
        for name in ["subCollections", "subcollections"] {
            for raw in collection.list(name) {
                self.collection(parsed, raw, &path, account)?;
            }
        }
        if collection.shared() {
            parsed.leave_out(LeftOut::Shared);
        }
        note(parsed, &seen);
        Ok(())
    }
}

/// A folder's path inside another: a slash in its own name would nest it,
/// and a name is at most `LONGEST_FOLDER_NAME` characters.
fn inside(parent: &str, name: &str) -> String {
    let name: String = name
        .trim_matches(js_space)
        .chars()
        .take(LONGEST_FOLDER_NAME)
        .map(|c| if matches!(c, '/' | '\\') { '-' } else { c })
        .collect();
    let name = name.trim_matches(js_space);
    match (parent.is_empty(), name.is_empty()) {
        (true, _) => name.to_owned(),
        (false, true) => parent.to_owned(),
        (false, false) => format!("{parent}/{name}"),
    }
}

/// Counts what `seen` found.
fn note(parsed: &mut Parsed, seen: &Seen) {
    if seen.unread.get() {
        parsed.leave_out(LeftOut::Unreadable);
    }
    if seen.extra.get() {
        parsed.leave_out(LeftOut::Extra);
    }
}

/// The app's name for itself, to show and to name a folder with: short, on
/// one line, with no slash.
fn app_name(name: Option<Zeroizing<String>>) -> String {
    let name: String = name
        .as_deref()
        .map_or("", String::as_str)
        .chars()
        .map(|c| if matches!(c, '/' | '\\') { '-' } else { c })
        .filter(|c| !c.is_control())
        .take(60)
        .collect();
    let name = name.trim_matches(js_space);
    if name.is_empty() {
        "another app".to_owned()
    } else {
        name.to_owned()
    }
}

/// Reads a document another app handed over.
pub(super) fn read(document: &[u8]) -> Result<Parsed> {
    measure(document)?;
    let text = std::str::from_utf8(document).map_err(|_| NOT_ONE)?;
    let seen = Seen::default();
    let header = Object::of(text.trim_matches(js_space), &seen).ok_or(NOT_ONE)?;
    let version = header.object("version").ok_or(NOT_ONE)?;
    match version.number("major") {
        Some(1.0) => {}
        Some(major) if major > 1.0 => return Err(NEWER),
        _ => return Err(NOT_ONE),
    }
    if header
        .raw("accounts")
        .is_none_or(|raw| !raw.starts_with('['))
    {
        return Err(NOT_ONE);
    }
    let accounts = header.list("accounts");
    if accounts.len() > MOST_ACCOUNTS {
        return Err(TOO_MUCH);
    }
    let mut parsed = Parsed::new(Format::Exchange);
    parsed.from = Some(app_name(header.text("exporterDisplayName")));
    let several = accounts.len() > 1;
    let mut folders = Folders::default();
    let mut all = Vec::new();
    for (at, raw) in accounts.into_iter().enumerate() {
        let Some(account) = Object::of(raw, &seen) else {
            parsed.leave_out(LeftOut::Unreadable);
            continue;
        };
        let id = account.id("id").unwrap_or_default();
        // With more than one account, each is a folder around its own.
        let around = if several {
            let name = ["username", "email", "fullName"]
                .iter()
                .find_map(|n| account.text(n));
            inside(
                "",
                &name.unwrap_or_else(|| z(&format!("Account {}", at + 1))),
            )
        } else {
            String::new()
        };
        for raw in account.list("collections") {
            folders.collection(&mut parsed, raw, &around, &id)?;
        }
        let items = account.list("items");
        if all.len() + items.len() > MOST_ITEMS {
            return Err(TOO_MUCH);
        }
        all.extend(
            items
                .into_iter()
                .map(|raw| (raw, id.clone(), around.clone())),
        );
        account.shared();
    }
    note(&mut parsed, &seen);
    let mut copies = Copies(MOST_BYTES);
    for (raw, account, around) in all {
        item(
            &mut parsed,
            &mut folders,
            &mut copies,
            raw,
            account,
            &around,
        )?;
    }
    Ok(parsed)
}

/// What copying an item's title and websites into each item it's split
/// into may take, for the whole document: as much as the document itself.
struct Copies(usize);

impl Copies {
    fn spend(&mut self, bytes: usize) -> Result<()> {
        self.0 = self.0.checked_sub(bytes).ok_or(TOO_MUCH)?;
        Ok(())
    }
}

/// What one of the format's items holds, put together into ours: one for
/// each kind it has, and for each login after the first.
#[derive(Default)]
struct Making {
    logins: Vec<Item>,
    cards: Vec<Item>,
    ssh_keys: Vec<Item>,
    /// With the credential types each has taken: a second of one is an
    /// identity of its own.
    identities: Vec<(Item, HashSet<&'static str>)>,
    networks: Vec<Item>,
    api_keys: Vec<Item>,
    passkeys: Vec<(Passkey, String)>,
    /// One-time codes, each with the account it says it's for.
    codes: Vec<(Zeroizing<String>, Option<Zeroizing<String>>)>,
    generated: Vec<Zeroizing<String>>,
    notes: Zeroizing<String>,
    /// The item's own fields (and, in its notes, the long ones).
    fields: Item,
    field_notes: Zeroizing<String>,
    /// Something of it was left out, and counted.
    counted: bool,
}

fn of_kind(kind: u8) -> Item {
    Item {
        kind,
        ..Item::default()
    }
}

/// Adds a field of `item`'s, when there's a value.
fn put(item: &mut Item, name: &str, value: Option<Zeroizing<String>>, kind: u8) {
    if value.is_some() {
        item.fields.push(Field {
            name: Some(name.to_owned()),
            value,
            kind,
            linked_id: None,
        });
    }
}

const TEXT: u8 = 0;
const HIDDEN: u8 = 1;
const YES_OR_NO: u8 = 2;

/// One of the format's items, into ours.
fn item(
    parsed: &mut Parsed,
    folders: &mut Folders,
    copies: &mut Copies,
    raw: &str,
    account: Vec<u8>,
    around: &str,
) -> Result<()> {
    let seen = Seen::default();
    let Some(src) = Object::of(raw, &seen) else {
        parsed.leave_out(LeftOut::Unreadable);
        return Ok(());
    };
    let title = src
        .text("title")
        .map_or_else(String::new, |t| t.to_string());
    let created = src
        .number("creationAt")
        .and_then(|seconds| super::one_password::iso_date(seconds * 1000.0));
    let mut websites = Vec::new();
    if let Some(scope) = src.object("scope") {
        websites = uris(scope.texts("urls").iter().map(|u| u.as_str()));
        for raw in scope.list("androidApps") {
            let app = Object::of(raw, &seen).and_then(|a| a.text("bundleId"));
            match app {
                Some(package) => websites.push((format!("androidapp://{}", package.trim()), None)),
                None => seen.unread.set(true),
            }
        }
        let mut given = HashSet::new();
        websites.retain(|(uri, _)| given.insert(uri.clone()));
    }

    // Each credential makes one item at most, and the notes or a website
    // one more: counted before anything is made.
    let credentials = src.list("credentials");
    if parsed.items.len() + credentials.len() + 1 > MOST_ITEMS {
        return Err(TOO_MUCH);
    }
    let mut making = Making::default();
    for raw in credentials {
        match Object::of(raw, &seen) {
            Some(credential) => {
                if let Some(why) =
                    making.credential(&credential, &title, created.as_deref(), parsed)
                {
                    making.counted = true;
                    parsed.leave_out(why);
                }
            }
            None => seen.unread.set(true),
        }
    }
    let subtitle = src.text("subtitle");
    let favorite = src.raw("favorite") == Some("true");
    if src.shared() {
        parsed.leave_out(LeftOut::Shared);
    }
    making.counted |= seen.unread.get();
    note(parsed, &seen);

    let mut made = making.together(&title, websites, subtitle, copies)?;
    let Some(first) = made.first_mut() else {
        if !making.counted {
            parsed.leave_out(LeftOut::Empty);
        }
        return Ok(());
    };

    // Its folder: its first collection, or else its first tag. The others
    // are a line of its notes. A tag is a name like a collection's: a slash
    // in it doesn't make folders.
    let collections = src
        .id("id")
        .and_then(|id| folders.of.get(&(account, id)).cloned())
        .unwrap_or_default();
    let mut tags: Vec<String> = Vec::new();
    for tag in src.texts("tags") {
        let tag = inside("", &tag);
        if !tag.is_empty() && !tags.contains(&tag) {
            tags.push(tag);
        }
    }
    let folder = match (collections.first(), tags.first()) {
        (Some(collection), _) => Some(*collection),
        (None, Some(tag)) => folders.folder(parsed, &inside(around, tag))?,
        (None, None) => folders.folder(parsed, around)?,
    };
    let mut others: Vec<&str> = Vec::new();
    for at in collections.iter().skip(1) {
        others.push(&parsed.folders[*at]);
    }
    let skip = usize::from(collections.is_empty());
    for tag in tags.iter().skip(skip) {
        if !others.contains(&tag.as_str()) {
            others.push(tag);
        }
    }
    others.retain(|o| folder.is_none_or(|f| parsed.folders[f] != *o));
    if !others.is_empty() {
        copies.spend(others.iter().map(|o| o.len() + 2).sum())?;
        let mut notes = first.notes.take().unwrap_or_default();
        if !notes.is_empty() {
            notes.push('\n');
        }
        notes.push_str("Tags: ");
        notes.push_str(&others.join(", "));
        first.notes = Some(notes);
    }
    if parsed.items.len() + made.len() > MOST_ITEMS {
        return Err(TOO_MUCH);
    }
    for mut item in made {
        item.folder = folder;
        item.favorite = favorite;
        clean(&mut item);
        spill_notes(&mut item);
        parsed.items.push(item);
    }
    Ok(())
}

/// Notes past `MOST_NOTE_BYTES` go on in plain fields, "Notes (2)" and on,
/// each at most that long, cut between characters: the server refuses a
/// whole request with an item whose notes are longer than it keeps.
fn spill_notes(item: &mut Item) {
    let Some(notes) = item.notes.as_mut() else {
        return;
    };
    let cut = |text: &str, at: usize| {
        let mut at = at.min(text.len());
        while !text.is_char_boundary(at) {
            at -= 1;
        }
        at
    };
    let mut from = cut(notes, MOST_NOTE_BYTES);
    if from == notes.len() {
        return;
    }
    let mut part = 2;
    while from < notes.len() {
        let to = cut(notes, from + MOST_NOTE_BYTES);
        item.fields.push(Field {
            name: Some(format!("Notes ({part})")),
            value: Some(z(&notes[from..to])),
            kind: TEXT,
            linked_id: None,
        });
        part += 1;
        from = to;
    }
    let keep = cut(notes, MOST_NOTE_BYTES);
    notes.truncate(keep);
}

impl Making {
    /// Takes one credential; or why it doesn't come in.
    fn credential(
        &mut self,
        c: &Object,
        title: &str,
        created: Option<&str>,
        parsed: &mut Parsed,
    ) -> Option<LeftOut> {
        let kind = c.text("type");
        match kind.as_deref().map_or("", String::as_str) {
            "basic-auth" => {
                let (username, password) = (c.value("username"), c.value("password"));
                if username.is_some() || password.is_some() {
                    let mut item = login();
                    item.username = username.map(|u| u.to_string());
                    item.password = password;
                    self.logins.push(item);
                }
            }
            "passkey" => match passkey(c, created) {
                Some(passkey) => {
                    self.passkeys.push(passkey);
                    if c.raw("fido2Extensions").is_some_and(holds_secrets) {
                        parsed.leave_out(LeftOut::PasskeyExtras);
                    }
                }
                None => return Some(LeftOut::PasskeyUnreadable),
            },
            "totp" => match code(c, title) {
                Some(code) => self.codes.push((code, c.text("username"))),
                None => return Some(LeftOut::CodeUnreadable),
            },
            "generated-password" => self.generated.extend(c.value("password")),
            "note" => {
                if let Some(content) = c.value("content") {
                    if !self.notes.is_empty() {
                        self.notes.push_str("\n\n");
                    }
                    let content = Zeroizing::new(content.replace("\r\n", "\n"));
                    self.notes.push_str(&content);
                }
            }
            "custom-fields" => {
                let section = c.text("label");
                for raw in c.list("fields") {
                    if let Some(field) = editable(raw, c.seen) {
                        self.custom(field, section.as_deref().map(String::as_str));
                    }
                }
                if !c.list("extensions").is_empty() {
                    c.seen.extra.set(true);
                }
            }
            "credit-card" => self.cards.push(card(c)),
            "ssh-key" => match ssh_key(c) {
                Some(item) => self.ssh_keys.push(item),
                None => return Some(LeftOut::SshKeyUnreadable),
            },
            "wifi" => self.networks.push(wifi(c)),
            "api-key" => self.api_keys.push(api_key(c)),
            "address" => address(self.identity("address"), c),
            "person-name" => person_name(self.identity("person-name"), c),
            "identity-document" => identity_document(self.identity("identity-document"), c),
            "passport" => passport(self.identity("passport"), c),
            "drivers-license" => drivers_license(self.identity("drivers-license"), c),
            "file" => return Some(LeftOut::Attachment),
            "item-reference" => return Some(LeftOut::Link),
            _ => return Some(LeftOut::UnknownKind),
        }
        None
    }

    /// The identity this type of credential goes in: the last one, unless it
    /// has one of these already.
    fn identity(&mut self, kind: &'static str) -> &mut Item {
        if self
            .identities
            .last()
            .is_none_or(|(_, taken)| taken.contains(kind))
        {
            let mut item = of_kind(4);
            item.identity = Some(Identity::default());
            self.identities.push((item, HashSet::new()));
        }
        let (item, taken) = self.identities.last_mut().expect("one was made");
        taken.insert(kind);
        item
    }

    /// A custom field: a value is a secret unless its type says it's plain.
    /// A secret stays a hidden field however long it is or however many
    /// lines it has, moved here as it was read, never copied; only a plain
    /// one that's long or on more than one line is a line of the notes.
    fn custom(&mut self, field: Editable, section: Option<&str>) {
        let kind = match field.kind.as_str() {
            "boolean" if matches!(field.value.as_str(), "true" | "false") => YES_OR_NO,
            "string"
            | "email"
            | "number"
            | "boolean"
            | "date"
            | "year-month"
            | "wifi-network-security-type"
            | "country-code"
            | "subdivision-code" => TEXT,
            _ => HIDDEN,
        };
        let name = field.label.as_deref().or(section).unwrap_or("");
        if kind == HIDDEN {
            put(&mut self.fields, name, Some(field.value), HIDDEN);
            return;
        }
        key_value(
            &mut self.fields,
            &mut self.field_notes,
            name,
            &field.value,
            kind,
        );
    }

    /// The login a one-time code goes in: its own, by username, or else the
    /// first, when `free`.
    fn login_for(&mut self, username: &str, free: impl Fn(&Item) -> bool) -> Option<&mut Item> {
        let same = |item: &Item| {
            item.username
                .as_deref()
                .is_some_and(|u| u.trim().eq_ignore_ascii_case(username.trim()))
        };
        let at = self
            .logins
            .iter()
            .position(|i| same(i) && free(i))
            .or_else(|| self.logins.first().is_some_and(&free).then_some(0))?;
        self.logins.get_mut(at)
    }

    /// The login a passkey goes in: one with no passkey yet, for the same
    /// account (the same username, or one of them has none), and for the
    /// passkey's site (no websites, or one of them is on it), the one with
    /// its username first. None: it's a login of its own.
    fn login_for_passkey(&self, username: &str, site: &str) -> Option<usize> {
        let same = |item: &Item| {
            item.username
                .as_deref()
                .is_some_and(|u| u.trim().eq_ignore_ascii_case(username.trim()))
        };
        let fits = |item: &Item| {
            item.passkeys.is_empty()
                && (blank(username) || item.username.as_deref().is_none_or(blank) || same(item))
                && (item.uris.is_empty() || item.uris.iter().any(|(u, _)| on_site(u, site)))
        };
        let logins = &self.logins;
        logins
            .iter()
            .position(|i| fits(i) && same(i))
            .or_else(|| logins.iter().position(fits))
    }

    /// The items it makes, the one with its notes and fields first. Each
    /// copy of the item's title and websites into another is paid for from
    /// `copies`.
    fn together(
        &mut self,
        title: &str,
        websites: Vec<(String, Option<u8>)>,
        subtitle: Option<Zeroizing<String>>,
        copies: &mut Copies,
    ) -> Result<Vec<Item>> {
        let size: usize = websites.iter().map(|(u, _)| u.len()).sum();
        for item in &mut self.logins {
            copies.spend(size)?;
            item.uris = websites.clone();
        }
        for (passkey, username) in std::mem::take(&mut self.passkeys) {
            let site = passkey_site(&passkey).to_owned();
            let at = match self.login_for_passkey(&username, &site) {
                Some(at) => at,
                None => {
                    let mut item = login();
                    // A passkey alone: its item's websites are its own.
                    if self.logins.is_empty() {
                        copies.spend(size)?;
                        item.uris = websites.clone();
                    }
                    self.logins.push(item);
                    self.logins.len() - 1
                }
            };
            let item = &mut self.logins[at];
            let address = format!("https://{site}");
            if !item
                .uris
                .iter()
                .any(|(u, _)| u.trim_end_matches('/') == address)
            {
                item.uris.push((address, None));
            }
            if item.username.as_deref().is_none_or(blank) && !blank(&username) {
                item.username = Some(username);
            }
            item.passkeys.push(passkey);
        }
        for (code, username) in std::mem::take(&mut self.codes) {
            if self
                .logins
                .iter()
                .any(|i| i.totp.as_deref().is_some_and(|t| *t == *code))
            {
                continue;
            }
            let username = username.unwrap_or_default();
            match self.login_for(&username, |i| i.totp.is_none()) {
                Some(item) => item.totp = Some(code),
                None => {
                    let mut item = login();
                    copies.spend(size)?;
                    item.uris = websites.clone();
                    item.totp = Some(code);
                    self.logins.push(item);
                }
            }
        }
        for password in std::mem::take(&mut self.generated) {
            match self.logins.first_mut() {
                Some(item) if item.password.is_none() => item.password = Some(password),
                Some(_) => put(
                    &mut self.fields,
                    "Generated password",
                    Some(password),
                    HIDDEN,
                ),
                None => {
                    let mut item = login();
                    copies.spend(size)?;
                    item.uris = websites.clone();
                    item.password = Some(password);
                    self.logins.push(item);
                }
            }
        }
        let signs_in = !self.logins.is_empty();
        let mut made = std::mem::take(&mut self.logins);
        made.append(&mut self.cards);
        made.append(&mut self.ssh_keys);
        made.extend(
            std::mem::take(&mut self.identities)
                .into_iter()
                .map(|(i, _)| i),
        );
        made.append(&mut self.networks);
        made.append(&mut self.api_keys);
        // Cards and the like with nothing in them.
        made.retain(|i| i.kind == 1 || !is_empty(i));

        let notes = std::mem::take(&mut self.notes);
        let more = std::mem::take(&mut self.field_notes);
        let (notes, more) = (
            notes.trim_end_matches(js_space),
            more.trim_end_matches(js_space),
        );
        let fields = std::mem::take(&mut self.fields.fields);
        if made.is_empty() && !(notes.is_empty() && more.is_empty() && fields.is_empty()) {
            let mut item = of_kind(2);
            item.secure_note = Some(json!({ "type": 0 }));
            made.push(item);
        }
        if made.is_empty() && !self.counted && !websites.is_empty() {
            // A website and a name, and nothing else.
            let mut item = login();
            item.uris = websites;
            made.push(item);
            return named(made, title, copies);
        }
        let Some(first) = made.first_mut() else {
            return Ok(made);
        };
        if !notes.is_empty() || !more.is_empty() {
            let between = if notes.is_empty() || more.is_empty() {
                ""
            } else {
                "\n\n"
            };
            let mut all = Zeroizing::new(String::with_capacity(notes.len() + more.len() + 2));
            all.push_str(notes);
            all.push_str(between);
            all.push_str(more);
            first.notes = Some(all);
        }
        first.fields.extend(fields);
        if !signs_in {
            copies.spend(size)?;
            for (uri, _) in &websites {
                put(first, "Website", Some(z(uri)), TEXT);
            }
        }
        // A subtitle that only repeats what's there says nothing.
        if let Some(subtitle) = subtitle {
            let says = subtitle.trim().to_lowercase();
            let repeats = says == title.trim().to_lowercase()
                || made.iter().any(|i| {
                    i.username
                        .as_deref()
                        .is_some_and(|u| u.trim().to_lowercase() == says)
                })
                || websites
                    .iter()
                    .any(|(u, _)| hostname(u).is_some_and(|h| h == says));
            if !repeats {
                put(&mut made[0], "Subtitle", Some(subtitle), TEXT);
            }
        }
        named(made, title, copies)
    }
}

/// Whether an address is on a site, as WebAuthn has a site's ID: its host,
/// or a host under it.
fn on_site(uri: &str, site: &str) -> bool {
    hostname(uri).is_some_and(|h| h == site || h.ends_with(&format!(".{site}")))
}

/// Names the items after the format's item, or else its first website,
/// each copy paid for from `copies`.
fn named(mut made: Vec<Item>, title: &str, copies: &mut Copies) -> Result<Vec<Item>> {
    for item in &mut made {
        copies.spend(title.len())?;
        item.name = if blank(title) {
            item.uris
                .first()
                .and_then(|(uri, _)| super::name_from_url(uri))
                .unwrap_or_default()
        } else {
            title.to_owned()
        };
    }
    Ok(made)
}

/// Whether an item that isn't a login has no values at all.
fn is_empty(item: &Item) -> bool {
    let nothing = |values: Vec<Option<&str>>| values.into_iter().all(|v| v.is_none_or(blank));
    item.fields.is_empty()
        && item.ssh_key.is_none()
        && item.card.as_ref().is_none_or(|c| nothing(card_values(c)))
        && item
            .identity
            .as_ref()
            .is_none_or(|i| nothing(identity_values(i)))
}

/// Whether a passkey's extensions hold a secret or data of the site's.
fn holds_secrets(raw: &str) -> bool {
    let seen = Seen::default();
    Object::of(raw, &seen).is_some_and(|e| {
        ["hmacCredentials", "hmacSecret", "credBlob", "largeBlob"]
            .iter()
            .any(|name| e.raw(name).is_some())
    })
}

/// A site's ID: a host name in lowercase, as WebAuthn has it, and never an
/// IP address (a last label of digits alone).
fn is_site(rp_id: &str) -> bool {
    let labels: Vec<&str> = rp_id.split('.').collect();
    (1..=253).contains(&rp_id.len())
        && !labels
            .last()
            .is_some_and(|l| l.bytes().all(|b| b.is_ascii_digit()))
        && labels.iter().all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        })
}

fn passkey_site(passkey: &Passkey) -> &str {
    passkey
        .values
        .iter()
        .find(|(name, _)| *name == "rpId")
        .map_or("", |(_, value)| value.as_str())
}

/// A passkey as the vault keeps one (DESIGN.md, "Straight from another app
/// on the phone", "Passkeys"), with the username it's for. Its key is read
/// and written again, so only a whole P-256 key comes in, and always in the
/// vault's own form. None for one PassBundle couldn't sign with.
fn passkey(c: &Object, created: Option<&str>) -> Option<(Passkey, String)> {
    let key = crate::passkey::Key::from_pkcs8(&c.bytes("key")?).ok()?;
    let credential_id = c
        .bytes("credentialId")
        .filter(|id| (1..=1023).contains(&id.len()))?;
    let rp_id = c
        .text("rpId")
        .map(|site| Zeroizing::new(site.trim().to_ascii_lowercase()))
        .filter(|site| is_site(site))?;
    let user_handle = match c.raw("userHandle") {
        Some(_) => Some(c.bytes("userHandle")?).filter(|handle| !handle.is_empty()),
        None => None,
    };
    let username = c.text("username");
    let b64url = |bytes: &[u8]| Zeroizing::new(URL_SAFE_NO_PAD.encode(bytes));
    let mut values = vec![
        (
            "credentialId",
            Zeroizing::new(format!("b64.{}", b64url(&credential_id).as_str())),
        ),
        ("keyType", z("public-key")),
        ("keyAlgorithm", z("ECDSA")),
        ("keyCurve", z("P-256")),
        ("keyValue", key.to_stored().ok()?),
        ("rpId", rp_id),
    ];
    // A site finds the account by its handle, when it doesn't name the passkey.
    let discoverable = user_handle.is_some();
    values.extend(user_handle.map(|handle| ("userHandle", b64url(&handle))));
    values.extend(username.clone().map(|name| ("userName", name)));
    // The format says to start at 0, and never raise it.
    values.push(("counter", z("0")));
    values.extend(
        c.text("userDisplayName")
            .map(|name| ("userDisplayName", name)),
    );
    values.push(("discoverable", z(&discoverable.to_string())));
    let passkey = Passkey {
        values,
        creation_date: created.map(str::to_owned),
    };
    Some((
        passkey,
        username.map_or_else(String::new, |u| u.to_string()),
    ))
}

/// A one-time code as the vault keeps one: its secret alone when it's the
/// usual kind with no more said about it, else an `otpauth://` address. None
/// for one PassBundle can't make codes from.
fn code(c: &Object, title: &str) -> Option<Zeroizing<String>> {
    let given = c.text("secret")?;
    let mut secret = Zeroizing::new(String::with_capacity(given.len()));
    secret.extend(
        given
            .chars()
            .filter(|c| !c.is_whitespace() && !matches!(c, '=' | '-'))
            .map(|c| c.to_ascii_uppercase()),
    );
    let algorithm = match c.text("algorithm") {
        Some(name) => match name.to_ascii_lowercase().replace('-', "").as_str() {
            "sha1" => "SHA1",
            "sha256" => "SHA256",
            "sha512" => "SHA512",
            _ => return None,
        },
        None => "SHA1",
    };
    let digits = c.number("digits").unwrap_or(6.0);
    let period = c.number("period").unwrap_or(30.0);
    let (issuer, username) = (c.text("issuer"), c.text("username"));
    let code = if algorithm == "SHA1"
        && digits == 6.0
        && period == 30.0
        && issuer.is_none()
        && username.is_none()
    {
        secret
    } else {
        let issuer = issuer.map(|i| escaped(&i));
        let account = escaped(username.as_deref().map_or(title, String::as_str));
        let label = match &issuer {
            Some(issuer) => format!("{issuer}:{account}"),
            None => account,
        };
        let issuer = issuer.map_or_else(String::new, |i| format!("&issuer={i}"));
        Zeroizing::new(format!(
            "otpauth://totp/{label}?secret={}{issuer}&algorithm={algorithm}&digits={digits}&period={period}",
            secret.as_str()
        ))
    };
    crate::totp::Totp::parse(&code).ok()?;
    Some(code)
}

/// Percent-encoded, all but RFC 3986's unreserved characters.
fn escaped(text: &str) -> String {
    text.bytes()
        .map(|b| match b {
            b if b.is_ascii_alphanumeric() || b"-._~".contains(&b) => char::from(b).to_string(),
            b => format!("%{b:02X}"),
        })
        .collect()
}

fn plain(value: Option<Zeroizing<String>>) -> Option<String> {
    value.map(|v| v.to_string())
}

/// "2029-07": the month without its zero, and the year.
fn year_month(text: &str) -> Option<(String, String)> {
    let (year, month) = text.trim().split_once('-')?;
    let whole = |t: &str, length| t.len() == length && t.bytes().all(|b| b.is_ascii_digit());
    let month: u8 = month.parse().ok().filter(|_| whole(month, 2))?;
    ((1..=12).contains(&month) && whole(year, 4)).then(|| (month.to_string(), year.to_owned()))
}

fn card(c: &Object) -> Item {
    let mut item = of_kind(3);
    let number = c.value("number");
    let named = c.value("cardType");
    let mut card = Card {
        cardholder_name: plain(c.value("fullName")),
        brand: card_brand_named(named.as_deref().map(String::as_str)),
        code: c.value("verificationNumber"),
        ..Card::default()
    };
    if card.brand.is_none() {
        card.brand = card_brand(number.as_deref().map(String::as_str));
        put(&mut item, "Card type", named, TEXT);
    }
    card.number = number;
    if let Some(expires) = c.value("expiryDate") {
        match year_month(&expires) {
            Some((month, year)) => {
                card.exp_month = Some(month);
                card.exp_year = Some(year);
            }
            None => put(&mut item, "Expiration date", Some(expires), TEXT),
        }
    }
    put(&mut item, "PIN", c.value("pin"), HIDDEN);
    put(&mut item, "Valid from", c.value("validFrom"), TEXT);
    item.card = Some(card);
    item
}

fn ssh_key(c: &Object) -> Option<Item> {
    let key = super::ssh_key::convert_der(&c.bytes("privateKey")?)?;
    let mut item = of_kind(5);
    item.ssh_key = Some(SshKey {
        private_key: Some(key.private_key),
        public_key: Some(key.public_key),
        fingerprint: Some(key.fingerprint),
    });
    put(&mut item, "Comment", c.text("keyComment"), TEXT);
    put(&mut item, "Created", c.value("creationDate"), TEXT);
    put(&mut item, "Expires", c.value("expiryDate"), TEXT);
    put(&mut item, "Made with", c.value("keyGenerationSource"), TEXT);
    Some(item)
}

/// A secure note from one of the built-in templates (`Item::template`).
fn from_template(template: &'static str) -> Item {
    let mut item = of_kind(2);
    item.secure_note = Some(json!({ "type": 0 }));
    item.template = Some(template);
    item
}

fn wifi(c: &Object) -> Item {
    let mut item = from_template("wifi");
    put(&mut item, "Network name", c.value("ssid"), TEXT);
    put(&mut item, "Password", c.value("passphrase"), HIDDEN);
    let security = c.value("networkSecurityType").map(|t| match t.as_str() {
        "unsecured" => z("None"),
        "wpa-personal" => z("WPA Personal"),
        "wpa2-personal" => z("WPA2 Personal"),
        "wpa3-personal" => z("WPA3 Personal"),
        "wep" => z("WEP"),
        _ => t,
    });
    put(&mut item, "Security type", security, TEXT);
    let hidden = c.value("hidden");
    let kind = match hidden.as_deref().map(String::as_str) {
        Some("true" | "false") => YES_OR_NO,
        _ => TEXT,
    };
    put(&mut item, "Hidden network", hidden, kind);
    item
}

fn api_key(c: &Object) -> Item {
    let mut item = from_template("api-key");
    put(&mut item, "Key", c.value("key"), HIDDEN);
    put(&mut item, "Service URL", c.value("url"), TEXT);
    put(&mut item, "Username", c.value("username"), TEXT);
    put(&mut item, "Type", c.value("keyType"), TEXT);
    put(&mut item, "Valid from", c.value("validFrom"), TEXT);
    put(&mut item, "Expires", c.value("expiryDate"), TEXT);
    item
}

/// Into an identity's own place for it when that's empty or says the same,
/// else a field.
fn fill(
    item: &mut Item,
    value: Option<Zeroizing<String>>,
    name: &str,
    slot: impl Fn(&mut Identity) -> &mut Option<String>,
) {
    let Some(value) = value else { return };
    let slot = slot(item.identity.get_or_insert_with(Identity::default));
    match slot {
        Some(there) if *there == *value => {}
        Some(_) => put(item, name, Some(value), TEXT),
        None => *slot = Some(value.to_string()),
    }
}

fn address(item: &mut Item, c: &Object) {
    if let Some(street) = c.value("streetAddress") {
        let lines: Vec<&str> = street
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        let line = |from: usize, to: usize| {
            let lines = lines.get(from..to.min(lines.len())).unwrap_or_default();
            Some(z(&lines.join(", "))).filter(|l| !l.is_empty())
        };
        fill(item, line(0, 1), "Address", |i| &mut i.address1);
        fill(item, line(1, 2), "Address", |i| &mut i.address2);
        fill(item, line(2, usize::MAX), "Address", |i| &mut i.address3);
    }
    fill(item, c.value("city"), "City", |i| &mut i.city);
    region(item, c.value("territory"), c.value("country"));
    fill(item, c.value("postalCode"), "Postal code", |i| {
        &mut i.postal_code
    });
    fill(item, c.value("tel"), "Phone", |i| &mut i.phone);
}

/// A state or province and its country: ISO 3166-2's code ("US-WA") has
/// both, and forms want the state alone.
fn region(
    item: &mut Item,
    territory: Option<Zeroizing<String>>,
    country: Option<Zeroizing<String>>,
) {
    let code = territory.as_deref().and_then(|t| {
        let (country, state) = t.split_once('-')?;
        let shaped = country.len() == 2
            && country.bytes().all(|b| b.is_ascii_uppercase())
            && (1..=3).contains(&state.len())
            && state.bytes().all(|b| b.is_ascii_alphanumeric());
        shaped.then(|| (z(country), z(state)))
    });
    let (state, country) = match code {
        Some((of, state)) => (Some(state), country.or(Some(of))),
        None => (territory, country),
    };
    fill(item, state, "State", |i| &mut i.state);
    fill(item, country, "Country", |i| &mut i.country);
}

fn person_name(item: &mut Item, c: &Object) {
    fill(item, c.value("title"), "Title", |i| &mut i.title);
    fill(item, c.value("given"), "First name", |i| &mut i.first_name);
    fill(item, c.value("given2"), "Middle name", |i| {
        &mut i.middle_name
    });
    let surname: Vec<String> = ["surnamePrefix", "surname", "surname2"]
        .iter()
        .filter_map(|n| plain(c.value(n)))
        .collect();
    let surname = Some(z(&surname.join(" "))).filter(|s| !s.is_empty());
    fill(item, surname, "Last name", |i| &mut i.last_name);
    put(item, "Nickname", c.value("givenInformal"), TEXT);
    put(item, "Letters after the name", c.value("credentials"), TEXT);
    put(item, "Suffix", c.value("generation"), TEXT);
}

/// A document's full name, as an identity's when it has none yet.
fn full_name(item: &mut Item, name: Option<Zeroizing<String>>) {
    let Some(name) = name else { return };
    let identity = item.identity.get_or_insert_with(Identity::default);
    if identity.first_name.is_none() && identity.last_name.is_none() {
        super::one_password::full_name(identity, name.trim());
    } else if identity.full_name() != name.trim() {
        put(item, "Full name", Some(name), TEXT);
    }
}

/// What the documents have in common that an identity has no place for.
fn document(item: &mut Item, c: &Object) {
    for (name, label) in [
        ("nationality", "Nationality"),
        ("birthDate", "Date of birth"),
        ("birthPlace", "Place of birth"),
        ("sex", "Sex"),
        ("issueDate", "Issue date"),
        ("expiryDate", "Expiration date"),
        ("issuingAuthority", "Issuing authority"),
    ] {
        put(item, label, c.value(name), TEXT);
    }
}

fn identity_document(item: &mut Item, c: &Object) {
    full_name(item, c.value("fullName"));
    let country = c.value("issuingCountry");
    let number = c.value("identificationNumber");
    let of = country.as_deref().map(String::as_str);
    let slot = item.identity.get_or_insert_with(Identity::default);
    let is_ssn = slot.ssn.is_none() && number.as_deref().is_some_and(|n| social_security(n, of));
    let mut other = None;
    if is_ssn {
        slot.ssn = number;
    } else {
        other = number;
    }
    fill(item, country, "Issuing country", |i| &mut i.country);
    put(item, "Document number", c.value("documentNumber"), HIDDEN);
    put(item, "ID number", other, HIDDEN);
    document(item, c);
}

/// A United States Social Security number: nine digits from there, or
/// written the way only those are.
fn social_security(number: &str, country: Option<&str>) -> bool {
    let number = number.trim();
    let digits = number.bytes().filter(u8::is_ascii_digit).count();
    let dashes: Vec<usize> = number.match_indices('-').map(|(at, _)| at).collect();
    let dashed = number.len() == 11 && digits == 9 && dashes == [3, 6];
    match country {
        Some(country) => {
            country.eq_ignore_ascii_case("US") && (dashed || (digits == 9 && number.len() == 9))
        }
        None => dashed,
    }
}

fn passport(item: &mut Item, c: &Object) {
    full_name(item, c.value("fullName"));
    let number = c.value("passportNumber");
    item.identity
        .get_or_insert_with(Identity::default)
        .passport_number = number;
    fill(item, c.value("issuingCountry"), "Issuing country", |i| {
        &mut i.country
    });
    put(item, "Passport type", c.value("passportType"), TEXT);
    put(
        item,
        "National ID number",
        c.value("nationalIdentificationNumber"),
        HIDDEN,
    );
    document(item, c);
}

fn drivers_license(item: &mut Item, c: &Object) {
    full_name(item, c.value("fullName"));
    let number = c.value("licenseNumber");
    item.identity
        .get_or_insert_with(Identity::default)
        .license_number = number;
    region(item, c.value("territory"), c.value("country"));
    document(item, c);
    put(item, "License class", c.value("licenseClass"), TEXT);
}

fn card_values(c: &Card) -> Vec<Option<&str>> {
    vec![
        c.cardholder_name.as_deref(),
        c.brand.as_deref(),
        c.exp_month.as_deref(),
        c.exp_year.as_deref(),
        c.number.as_deref().map(String::as_str),
        c.code.as_deref().map(String::as_str),
    ]
}

fn identity_values(i: &Identity) -> Vec<Option<&str>> {
    vec![
        i.title.as_deref(),
        i.first_name.as_deref(),
        i.middle_name.as_deref(),
        i.last_name.as_deref(),
        i.address1.as_deref(),
        i.address2.as_deref(),
        i.address3.as_deref(),
        i.city.as_deref(),
        i.state.as_deref(),
        i.postal_code.as_deref(),
        i.country.as_deref(),
        i.company.as_deref(),
        i.email.as_deref(),
        i.phone.as_deref(),
        i.username.as_deref(),
        i.ssn.as_deref().map(String::as_str),
        i.passport_number.as_deref().map(String::as_str),
        i.license_number.as_deref().map(String::as_str),
    ]
}

/// What an item holds, to compare two: a salted hash of each of its values,
/// so no secret is copied, and whether it has a password.
struct Holds {
    values: HashSet<[u8; 32]>,
    has_password: bool,
}

/// Which items to compare it with, and what it holds.
struct Compared {
    keys: Vec<String>,
    holds: Holds,
}

/// A passkey's whole credential, as comparing reads it: its ID and its
/// account's handle as bytes, its site, and its key in the vault's own form,
/// or None for one that can't sign.
struct PasskeyParts {
    id: Vec<u8>,
    site: String,
    handle: Vec<u8>,
    key: Option<Zeroizing<String>>,
}

impl PasskeyParts {
    /// The key in the vault's own form, whichever form it was kept in.
    fn key(stored: &str) -> Option<Zeroizing<String>> {
        crate::passkey::Key::from_stored(stored)
            .and_then(|key| key.to_stored())
            .ok()
    }

    fn coming(passkey: &Passkey) -> PasskeyParts {
        let value = |name: &str| {
            passkey
                .values
                .iter()
                .find(|(n, _)| *n == name)
                .map(|(_, v)| v.as_str())
        };
        PasskeyParts {
            id: value("credentialId")
                .and_then(|id| crate::passkey::credential_id(id).ok())
                .unwrap_or_default(),
            site: value("rpId").unwrap_or("").to_owned(),
            handle: value("userHandle")
                .and_then(crate::passkey::base64_either)
                .unwrap_or_default(),
            key: value("keyValue").and_then(PasskeyParts::key),
        }
    }

    fn saved(passkey: &vault::Passkey) -> PasskeyParts {
        PasskeyParts {
            id: crate::passkey::credential_id(&passkey.credential_id)
                .unwrap_or_else(|_| passkey.credential_id.as_bytes().to_vec()),
            site: passkey.rp_id.to_ascii_lowercase(),
            handle: passkey
                .user_handle
                .as_deref()
                .and_then(crate::passkey::base64_either)
                .unwrap_or_default(),
            key: passkey.key().ok().and_then(|key| key.to_stored().ok()),
        }
    }
}

/// The parts of an item, ours in the vault or one coming in, that comparing
/// reads.
struct Parts<'a> {
    kind: ItemKind,
    name: &'a str,
    username: Option<&'a str>,
    uris: Vec<&'a str>,
    password: Option<&'a str>,
    totp: Option<&'a str>,
    passkey: Option<PasskeyParts>,
    notes: Option<&'a str>,
    fields: Vec<(&'a str, &'a str)>,
    card: Option<&'a Card>,
    identity: Option<&'a Identity>,
    ssh_key: Option<&'a SshKey>,
}

impl<'a> Parts<'a> {
    fn coming(item: &'a Item) -> Parts<'a> {
        Parts {
            kind: ItemKind::from(item.kind),
            name: &item.name,
            username: item.username.as_deref(),
            uris: item.uris.iter().map(|(u, _)| u.as_str()).collect(),
            password: item.password.as_deref().map(String::as_str),
            totp: item.totp.as_deref().map(String::as_str),
            passkey: item.passkeys.first().map(PasskeyParts::coming),
            notes: item.notes.as_deref().map(String::as_str),
            fields: item
                .fields
                .iter()
                .map(|f| {
                    (
                        f.name.as_deref().unwrap_or(""),
                        f.value.as_deref().map_or("", String::as_str),
                    )
                })
                .collect(),
            card: item.card.as_ref(),
            identity: item.identity.as_ref(),
            ssh_key: item.ssh_key.as_ref(),
        }
    }

    fn saved(item: &'a vault::Item) -> Parts<'a> {
        Parts {
            kind: item.kind,
            name: &item.name,
            username: item.username.as_deref(),
            uris: item.uris.iter().map(String::as_str).collect(),
            password: item.password.as_deref().map(String::as_str),
            totp: item.totp.as_deref().map(String::as_str),
            passkey: item.passkey.as_ref().map(PasskeyParts::saved),
            notes: item.notes.as_deref().map(String::as_str),
            fields: item
                .fields
                .iter()
                .map(|f| (f.name.as_str(), f.value.as_str()))
                .collect(),
            card: item.card.as_ref(),
            identity: item.identity.as_ref(),
            ssh_key: item.ssh_key.as_ref(),
        }
    }

    fn compared(&self, salt: &[u8; 16]) -> Compared {
        let mut values = HashSet::new();
        let mut holds = |what: &str, value: &[u8]| {
            let mut hash = Sha256::new();
            hash.update(salt);
            hash.update((what.len() as u64).to_le_bytes());
            hash.update(what.as_bytes());
            hash.update(value);
            values.insert(hash.finalize().into());
        };
        let mut keys = Vec::new();
        if self.kind == ItemKind::Login {
            // An address with no host (file:///, an app's own) is its own site.
            let mut sites: Vec<String> = self
                .uris
                .iter()
                .map(|u| match site_of(Some(u), self.name) {
                    site if site.is_empty() => u.trim().to_lowercase(),
                    site => site,
                })
                .collect();
            if sites.is_empty() {
                sites.push(site_of(None, self.name));
            }
            for site in sites {
                holds("site", site.as_bytes());
                keys.push(key_of(&site, self.username));
            }
        } else {
            let name = self.name.trim().to_lowercase();
            keys.push(format!("{:?}\u{0}{name}", self.kind));
        }
        let password = self.password.filter(|p| !p.is_empty());
        if let Some(password) = password {
            holds("password", password.as_bytes());
        }
        if let Some(totp) = self.totp.filter(|t| !blank(t)) {
            // The same code, however it's written.
            match crate::totp::Totp::parse(totp) {
                Ok(totp) => holds("code", &totp.canonical()),
                Err(_) => holds("code", totp.trim().as_bytes()),
            }
        }
        // The whole credential: one with the same ID and another key, site,
        // or account, or one that can't sign, is never the same.
        if let Some(passkey) = &self.passkey {
            holds("passkey id", &passkey.id);
            holds("passkey site", passkey.site.as_bytes());
            holds("passkey handle", &passkey.handle);
            match &passkey.key {
                Some(key) => holds("passkey key", key.as_bytes()),
                None => holds("passkey that can't sign", &passkey.id),
            }
        }
        // An SSH key's private half too, not only what's worked out from it.
        if let Some(key) = self.ssh_key {
            for (what, value) in [
                (
                    "ssh private key",
                    key.private_key.as_deref().map(String::as_str),
                ),
                ("ssh public key", key.public_key.as_deref()),
                ("ssh fingerprint", key.fingerprint.as_deref()),
            ] {
                match value.filter(|v| !blank(v)) {
                    Some(value) => holds(what, value.as_bytes()),
                    None => holds(&format!("no {what}"), b""),
                }
            }
        }
        if let Some(notes) = self.notes.filter(|n| !blank(n)) {
            holds("notes", notes.trim_matches(js_space).as_bytes());
        }
        for (name, value) in &self.fields {
            // Not our own data, which the other app never had.
            if !super::reserved(name) && !blank(value) {
                holds(&format!("field {name}"), value.as_bytes());
            }
        }
        for (what, all) in [
            ("card", self.card.map(card_values)),
            ("identity", self.identity.map(identity_values)),
        ] {
            for (at, value) in all.into_iter().flatten().enumerate() {
                if let Some(value) = value.filter(|v| !blank(v)) {
                    holds(&format!("{what} {at}"), value.as_bytes());
                }
            }
        }
        Compared {
            keys,
            holds: Holds {
                values,
                has_password: password.is_some(),
            },
        }
    }
}

/// Sorts what came in against the vault, and against itself: left out when
/// one that's there has everything it would bring, and in "Check these" when
/// it's a login for the same site and username as one with a password, and
/// isn't the same.
pub(super) fn sort(parsed: &mut Parsed, vault: &Vault) {
    let salt: [u8; 16] = rand::random();
    let mut known: HashMap<String, Vec<usize>> = HashMap::new();
    let mut all: Vec<Holds> = Vec::new();
    let keep = |known: &mut HashMap<String, Vec<usize>>, all: &mut Vec<Holds>, c: Compared| {
        for key in c.keys {
            known.entry(key).or_default().push(all.len());
        }
        all.push(c.holds);
    };
    for item in &vault.items {
        // Not items whose passwords the person can't see, as in every
        // import: what's left out would say what's in them.
        if item.deleted || !vault.grid(item).see_passwords {
            continue;
        }
        keep(&mut known, &mut all, Parts::saved(item).compared(&salt));
    }
    for item in std::mem::take(&mut parsed.items) {
        let coming = Parts::coming(&item).compared(&salt);
        let alike: Vec<&Holds> = coming
            .keys
            .iter()
            .filter_map(|key| known.get(key))
            .flatten()
            .take(MOST_ALIKE)
            .map(|at| &all[*at])
            .collect();
        if alike
            .iter()
            .any(|there| coming.holds.values.is_subset(&there.values))
        {
            parsed.leave_out(LeftOut::AlreadyThere);
            continue;
        }
        let check = item.kind == 1
            && coming.holds.has_password
            && alike.iter().any(|there| there.has_password);
        if check {
            parsed.to_check.push(parsed.items.len());
        }
        keep(&mut known, &mut all, coming);
        parsed.items.push(item);
    }
    if !parsed.to_check.is_empty() {
        let from = parsed.from.as_deref().unwrap_or("another app");
        parsed.check_folder = Some(format!("Check these: from {from}"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_string_says_what_json_says_and_never_outgrows_its_room() {
        for (raw, says) in [
            (r#""plain""#, Some("plain")),
            (
                r#""a\"b\\c\/d\n\t\r\b\f""#,
                Some("a\"b\\c/d\n\t\r\u{8}\u{c}"),
            ),
            (r#""\u00e9\ud83d\udd11""#, Some("\u{e9}\u{1f511}")),
            ("\"\u{1f511}\"", Some("\u{1f511}")),
            (r#""\ud83d""#, None),
            (r#""\ud83dx""#, None),
            (r#""\ud83d\u0041""#, None),
            (r#""\udd11""#, None),
            (r#""\u00""#, None),
            (r#""\x""#, None),
            ("12", None),
            ("{}", None),
            ("\"", None),
        ] {
            let read = string(raw);
            assert_eq!(read.as_deref().map(String::as_str), says, "{raw}");
            if let Some(read) = read {
                // As JSON reads it, in the room it was given.
                assert_eq!(*read, serde_json::from_str::<String>(raw).unwrap());
                assert_eq!(read.capacity(), raw.len() - 2);
            }
        }
    }

    #[test]
    fn notes_past_their_limit_go_on_in_plain_fields_cut_between_characters() {
        let mut item = login();
        // Two bytes each: 7,000 bytes is 3,500 of them, and no cut splits one.
        item.notes = Some(z(&"é".repeat(8_000)));
        spill_notes(&mut item);
        let notes = item.notes.as_deref().unwrap();
        assert_eq!(notes.len(), MOST_NOTE_BYTES);
        let parts: Vec<(&str, usize)> = item
            .fields
            .iter()
            .map(|f| {
                (
                    f.name.as_deref().unwrap(),
                    f.value.as_deref().unwrap().len(),
                )
            })
            .collect();
        assert_eq!(parts, [("Notes (2)", 7_000), ("Notes (3)", 2_000)]);
        assert!(item.fields.iter().all(|f| f.kind == TEXT));
        let mut whole = notes.to_string();
        for f in &item.fields {
            whole.push_str(f.value.as_deref().unwrap());
        }
        assert_eq!(whole, "é".repeat(8_000));
        // Up to the limit, nothing moves.
        let mut item = login();
        item.notes = Some(z(&"x".repeat(MOST_NOTE_BYTES)));
        spill_notes(&mut item);
        assert!(item.fields.is_empty());
    }

    #[test]
    fn the_limits_are_measured_before_anything_is_parsed() {
        let nested = |deep: usize| format!("{}{}", "[".repeat(deep), "]".repeat(deep));
        assert!(measure(nested(MOST_NESTED).as_bytes()).is_ok());
        assert!(measure(nested(MOST_NESTED + 1).as_bytes()).is_err());
        // What's in a string doesn't nest, an escaped quote in it or not.
        let quoted = format!(r#"["{}\"{}"]"#, "[".repeat(200), "{".repeat(200));
        assert!(measure(quoted.as_bytes()).is_ok());
        // Not JSON, or not closed: still only counted.
        assert!(measure(&[b'['; 10_000]).is_err());
        assert!(measure(b"]]]]").is_ok());
        assert!(measure(&vec![b','; MOST_VALUES]).is_ok());
        assert!(measure(&vec![b','; MOST_VALUES + 1]).is_err());
        assert!(measure(&vec![b' '; MOST_BYTES]).is_ok());
        assert!(measure(&vec![b' '; MOST_BYTES + 1]).is_err());
    }

    #[test]
    fn small_things_read_as_they_should() {
        assert_eq!(app_name(Some(z(" Pass/words\n"))), "Pass-words");
        assert_eq!(app_name(Some(z("\u{0}"))), "another app");
        assert_eq!(app_name(None), "another app");
        assert_eq!(app_name(Some(z(&"x".repeat(500)))).len(), 60);
        assert_eq!(year_month("2029-07"), Some(("7".into(), "2029".into())));
        for bad in ["2029-13", "2029-0", "07/2029", "29-07", ""] {
            assert_eq!(year_month(bad), None, "{bad}");
        }
        assert!(social_security("078-05-1120", None));
        assert!(social_security("078051120", Some("us")));
        assert!(!social_security("078051120", None));
        assert!(!social_security("078-05-1120", Some("NL")));
        for site in [
            "example.test",
            "localhost",
            "a-b.example.test",
            "1password.test",
        ] {
            assert!(is_site(site), "{site}");
        }
        for not in [
            "127.0.0.1",
            "-a.test",
            "a-.test",
            "Harbor.test",
            "",
            ".",
            "a..b",
            "a b",
            "https://a.test",
            "a.test/",
            "a.test:8443",
        ] {
            assert!(!is_site(not), "{not}");
        }
        assert_eq!(escaped("Two & Co~"), "Two%20%26%20Co~");
        assert_eq!(inside("Work", " a/b "), "Work/a-b");
        assert_eq!(inside("Work", ""), "Work");
        assert_eq!(inside("", "Home"), "Home");
        assert_eq!(inside("", &"a/".repeat(9_000)).len(), LONGEST_FOLDER_NAME);
    }
}
