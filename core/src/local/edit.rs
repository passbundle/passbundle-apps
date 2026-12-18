//! A change to a local vault's body (the meta repo's DESIGN.md, "A local
//! vault in the core (piece 4)", "A change, and the merge"): what it does to
//! which items and folders, each with the text it had in the body it was
//! made from. It's made on a body's text by splicing, so only what it
//! touches changes and every other byte stays as it was. Made again on what
//! another process saved, it refuses an item or a folder that isn't what it
//! had, as the server refuses an edit to a stale copy.

use std::ops::Range;

use zeroize::Zeroizing;

use super::json;

/// One of the body's lists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum List {
    /// `ciphers`.
    Items,
    /// `folders`.
    Folders,
}

impl List {
    fn name(self) -> &'static str {
        match self {
            List::Items => "ciphers",
            List::Folders => "folders",
        }
    }
}

/// What a change does to one item or folder.
#[derive(Clone, Debug)]
pub(super) struct Step {
    pub(super) list: List,
    pub(super) id: String,
    /// Its text in the body the change was made from: None for a new one.
    pub(super) was: Option<String>,
    /// Its text after: None when it's deleted for good.
    pub(super) now: Option<String>,
}

/// A change to a vault: each item and folder it touches, what goes into
/// `removed`, and each folder it deletes with the items that were in it.
#[derive(Clone, Debug, Default)]
pub(super) struct Change {
    pub(super) steps: Vec<Step>,
    /// The id and date of each item or folder deleted for good.
    pub(super) removed: Vec<(String, String)>,
    /// Each folder deleted, and the items that were in it in the body the
    /// change was made from.
    pub(super) emptied: Vec<(String, Vec<String>)>,
    /// Folders the change puts items in, which have to be in the body it's
    /// made on: another process may have deleted one.
    pub(super) folders: Vec<String>,
    /// The body's `icons` member, its website icons (vault/icons.rs): the
    /// JSON for its new value, a type 2 string. It replaces what's there,
    /// another process's included: they're only a copy of what websites
    /// answered, so nothing can be lost.
    pub(super) icons: Option<String>,
}

/// Why a change can't be made on a body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Refused {
    /// An item or folder the change touches isn't what it had: changed,
    /// deleted for good, or, for a new one, its id taken. Or a folder it
    /// deletes has other items in it.
    Changed(List, String),
    /// A list given twice, or one that isn't a list.
    Damaged,
    /// This device doesn't have the memory for the new text.
    NoMemory,
}

impl Change {
    /// One step.
    pub(super) fn of(step: Step) -> Change {
        Change {
            steps: vec![step],
            ..Change::default()
        }
    }

    /// The change made on `text`, a body's JSON, which has been checked to
    /// be a body (`Body::new`). Every byte it doesn't touch stays, and
    /// nothing is made if anything it touches isn't what it had.
    pub(super) fn made_on(&self, text: &str) -> Result<Zeroizing<String>, Refused> {
        // The body's lists, by where each one's value is.
        let mut found: [Option<Range<usize>>; 4] = [None, None, None, None];
        let mut members = 0;
        let mut twice = false;
        let read = json::each_field(text, |name, value| {
            members += 1;
            let at = match name {
                "ciphers" => 0,
                "folders" => 1,
                "removed" => 2,
                // Only for a change of its own, so a body that has it twice
                // refuses that change and no other.
                "icons" if self.icons.is_some() => 3,
                _ => return true,
            };
            twice |= found[at].replace(range_in(text, value)).is_some();
            true
        });
        if !read || twice {
            return Err(Refused::Damaged);
        }
        let [items, folders, removed, icons] = found;
        let items = items.ok_or(Refused::Damaged)?;
        for needed in &self.folders {
            let there = match &folders {
                Some(range) => elements(&text[range.clone()])?
                    .iter()
                    .any(|(_, id)| id.as_deref() == Some(needed)),
                None => false,
            };
            if !there {
                return Err(Refused::Changed(List::Folders, needed.clone()));
            }
        }
        let mut replaced: Vec<(Range<usize>, String)> = Vec::new();
        let mut added: Vec<String> = Vec::new();
        for (list, range) in [(List::Items, Some(items)), (List::Folders, folders)] {
            let steps: Vec<&Step> = self.steps.iter().filter(|s| s.list == list).collect();
            let checks_folders = list == List::Items && !self.emptied.is_empty();
            if steps.is_empty() && !checks_folders {
                continue;
            }
            match range {
                Some(range) => {
                    let new = self.list_made_on(list, &text[range.clone()], &steps)?;
                    replaced.push((range, new));
                }
                // A body with no folders list: only new ones can be made.
                None => {
                    if let Some(step) = steps.iter().find(|s| s.was.is_some()) {
                        return Err(Refused::Changed(list, step.id.clone()));
                    }
                    let new: Vec<&str> = steps.iter().filter_map(|s| s.now.as_deref()).collect();
                    added.push(format!("\"{}\":[{}]", list.name(), new.join(",")));
                }
            }
        }
        if !self.removed.is_empty() {
            let entries: Vec<String> = self
                .removed
                .iter()
                .map(|(id, date)| {
                    format!(
                        r#"{{"id":{},"date":{}}}"#,
                        serde_json::Value::from(id.as_str()),
                        serde_json::Value::from(date.as_str())
                    )
                })
                .collect();
            match removed {
                Some(range) => {
                    let mut all = elements(&text[range.clone()])?
                        .into_iter()
                        .map(|(element, _)| text[range.clone()][element].to_owned())
                        .collect::<Vec<_>>();
                    all.extend(entries);
                    replaced.push((range, format!("[{}]", all.join(","))));
                }
                None => added.push(format!("\"removed\":[{}]", entries.join(","))),
            }
        }
        if let Some(value) = &self.icons {
            match icons {
                Some(range) => replaced.push((range, value.clone())),
                None => added.push(format!("\"icons\":{value}")),
            }
        }
        splice(text, replaced, &added, members > 0)
    }

    /// One of the body's lists with the change made on it, or why not.
    fn list_made_on(&self, list: List, text: &str, steps: &[&Step]) -> Result<String, Refused> {
        let found = elements(text)?;
        for step in steps {
            let mut with_id = found
                .iter()
                .filter(|(_, id)| id.as_deref() == Some(&step.id));
            let first = with_id.next();
            let one = first.filter(|_| with_id.next().is_none());
            let had = match (&step.was, one) {
                (Some(was), Some((range, _))) => text[range.clone()] == **was,
                (None, None) => first.is_none(),
                _ => false,
            };
            if !had {
                return Err(Refused::Changed(list, step.id.clone()));
            }
        }
        // A folder it deletes has just the items in it that it had.
        if list == List::Items {
            for (folder, had) in &self.emptied {
                let mut there: Vec<&str> = found
                    .iter()
                    .filter(|(range, _)| folder_of(&text[range.clone()]).as_deref() == Some(folder))
                    .filter_map(|(_, id)| id.as_deref())
                    .collect();
                let mut had: Vec<&str> = had.iter().map(String::as_str).collect();
                there.sort_unstable();
                had.sort_unstable();
                if there != had {
                    return Err(Refused::Changed(List::Folders, folder.clone()));
                }
            }
        }
        let step_for = |id: &Option<String>| {
            id.as_deref()
                .and_then(|id| steps.iter().find(|s| s.id == id && s.was.is_some()))
        };
        // Only items changed in place: each spliced where it is.
        if steps.iter().all(|s| s.was.is_some() && s.now.is_some()) {
            let changed = found
                .iter()
                .filter_map(|(range, id)| {
                    step_for(id).and_then(|s| s.now.clone().map(|now| (range.clone(), now)))
                })
                .collect();
            return splice(text, changed, &[], false).map(|text| String::clone(&text));
        }
        let mut all: Vec<&str> = Vec::with_capacity(found.len() + steps.len());
        for (range, id) in &found {
            match step_for(id) {
                Some(step) => all.extend(step.now.as_deref()),
                None => all.push(&text[range.clone()]),
            }
        }
        all.extend(
            steps
                .iter()
                .filter(|s| s.was.is_none())
                .filter_map(|s| s.now.as_deref()),
        );
        Ok(format!("[{}]", all.join(",")))
    }
}

/// Where `inner`, a slice of `outer`, is in it.
pub(super) fn range_in(outer: &str, inner: &str) -> Range<usize> {
    let start = (inner.as_ptr() as usize)
        .checked_sub(outer.as_ptr() as usize)
        .filter(|start| start + inner.len() <= outer.len())
        .expect("a slice of the text");
    start..start + inner.len()
}

/// A list's elements: where each is, and its id.
type Elements = Vec<(Range<usize>, Option<String>)>;

/// Each element of a JSON array, where it is in `text`, and its `id` when
/// it's an object with one string `id`.
fn elements(text: &str) -> Result<Elements, Refused> {
    let mut found = Vec::new();
    if !json::each_element(text, |element| {
        found.push((range_in(text, element), id_of(element)));
        true
    }) {
        return Err(Refused::Damaged);
    }
    Ok(found)
}

/// An object's `id`, if it has one, given once, that's a string.
pub(super) fn id_of(text: &str) -> Option<String> {
    one_string(text, "id")
}

/// An item's `folderId`, if it's in one.
pub(super) fn folder_of(text: &str) -> Option<String> {
    one_string(text, "folderId")
}

/// An object's field `name`, if it's given once and is a string.
fn one_string(text: &str, name: &str) -> Option<String> {
    let mut value = None;
    let mut times = 0;
    json::each_field(text, |field, raw| {
        if field == name {
            times += 1;
            value = json::string(raw);
        }
        true
    });
    value.filter(|_| times == 1)
}

/// `text` with each range replaced (none of them overlapping), and `added`,
/// members of its top-level object, put before its closing brace. `any`:
/// the object already has a member, so a comma goes first.
fn splice(
    text: &str,
    mut replaced: Vec<(Range<usize>, String)>,
    added: &[String],
    any: bool,
) -> Result<Zeroizing<String>, Refused> {
    replaced.sort_by_key(|(range, _)| range.start);
    let more: usize = replaced.iter().map(|(_, new)| new.len()).sum::<usize>()
        + added.iter().map(|a| a.len() + 1).sum::<usize>();
    let mut out = Zeroizing::new(String::new());
    out.try_reserve_exact(text.len() + more)
        .map_err(|_| Refused::NoMemory)?;
    let mut at = 0;
    for (range, new) in &replaced {
        out.push_str(&text[at..range.start]);
        out.push_str(new);
        at = range.end;
    }
    if added.is_empty() {
        out.push_str(&text[at..]);
        return Ok(out);
    }
    // The top-level object's closing brace: the last byte that isn't
    // whitespace.
    let close = text
        .trim_end()
        .len()
        .checked_sub(1)
        .ok_or(Refused::Damaged)?;
    if text.as_bytes()[close] != b'}' || close < at {
        return Err(Refused::Damaged);
    }
    out.push_str(&text[at..close]);
    let mut first = !any;
    for member in added {
        if !first {
            out.push(',');
        }
        out.push_str(member);
        first = false;
    }
    out.push_str(&text[close..]);
    Ok(out)
}
