//! Which version of an item an editor shows. A sync can bring another one
//! while the editor is open, and saving over that would undo somebody's
//! change without a word, so `App::save` refuses it (docs/core.md, "Saving").

use crate::expiration::Date;
use crate::vault::Item;

/// An item as an editor opened it: when it last changed, and the shared
/// folders it was in, which a move changes without a new date.
#[derive(Clone, Debug)]
pub struct Opened {
    revision_date: Option<String>,
    collection_ids: Vec<String>,
}

impl Opened {
    pub fn new(revision_date: Option<String>, mut collection_ids: Vec<String>) -> Opened {
        collection_ids.sort();
        collection_ids.dedup();
        Opened {
            revision_date,
            collection_ids,
        }
    }

    pub fn of(item: &Item) -> Opened {
        Opened::new(item.revision_date.clone(), item.collection_ids.clone())
    }

    /// Whether they're one version of the item.
    pub fn same(&self, other: &Opened) -> bool {
        self.collection_ids == other.collection_ids
            && match (&self.revision_date, &other.revision_date) {
                (Some(a), Some(b)) => same_moment(a, b),
                (a, b) => a == b,
            }
    }
}

/// What an editor's own save made of the item. The editor may still be open,
/// when the move that goes with the save didn't go through, and what it did
/// itself is no reason to refuse it.
#[derive(Clone, Debug)]
pub struct SavedHere {
    id: String,
    opened: Opened,
    saved: Opened,
}

impl SavedHere {
    pub fn new(id: &str, opened: &Opened, saved: Opened) -> SavedHere {
        SavedHere {
            id: id.to_owned(),
            opened: opened.clone(),
            saved,
        }
    }

    /// Whether `now` is what the editor that opened `opened` saved.
    pub fn made(&self, id: &str, opened: &Opened, now: &Opened) -> bool {
        self.id == id && self.opened.same(opened) && self.saved.same(now)
    }
}

/// Whether two of an item's dates are the same one. The server answers a
/// save to the microsecond, and a database that keeps fewer decimals gives
/// the date back cut off or rounded, with zeros at the end, by the next sync.
fn same_moment(a: &str, b: &str) -> bool {
    let (Some(a_read), Some(b_read)) = (moment(a), moment(b)) else {
        return a == b;
    };
    let (short, long) = if a_read.1 <= b_read.1 {
        (a_read, b_read)
    } else {
        (b_read, a_read)
    };
    let unit = 10_i64.pow(9 - short.1);
    let cut_off = long.0 - short.0;
    (0..unit).contains(&cut_off) || (-unit / 2..0).contains(&cut_off)
}

/// A date and time in UTC ("2026-12-27T21:00:00.123456Z"), in nanoseconds
/// since 1970, and how many decimals its seconds have, zeros at the end
/// aside.
fn moment(text: &str) -> Option<(i64, u32)> {
    let (day, time) = text.strip_suffix('Z')?.split_once('T')?;
    let day = Date::new(1970, 1, 1)?.days_until(Date::parse_iso(day)?);
    let (time, decimals) = time.split_once('.').unwrap_or((time, ""));
    let number = |text: &str| -> Option<i64> {
        let digits = !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
        digits.then(|| text.parse().ok())?
    };
    let mut parts = time.split(':').map(number);
    let (hours, minutes, seconds) = (parts.next()??, parts.next()??, parts.next()??);
    if parts.next().is_some() || hours > 23 || minutes > 59 || seconds > 60 {
        return None;
    }
    let decimals = decimals.trim_end_matches('0');
    let count = u32::try_from(decimals.len()).ok().filter(|n| *n <= 9)?;
    let fraction = match count {
        0 => 0,
        _ => number(decimals)? * 10_i64.pow(9 - count),
    };
    let seconds = ((day * 24 + hours) * 60 + minutes) * 60 + seconds;
    let nanos = seconds.checked_mul(1_000_000_000)?.checked_add(fraction)?;
    Some((nanos, count))
}

#[cfg(test)]
mod tests {
    use super::*;

    const DATE: &str = "2026-12-27T21:00:00.123456Z";

    #[test]
    fn a_date_with_fewer_decimals_is_the_same_date() {
        for same in [
            DATE,
            "2026-12-27T21:00:00.123456000Z",
            "2026-12-27T21:00:00.123Z",
            "2026-12-27T21:00:00.1Z",
            "2026-12-27T21:00:00Z",
            "2026-12-27T21:00:00.000000Z",
        ] {
            assert!(same_moment(DATE, same) && same_moment(same, DATE), "{same}");
        }
        // Rounded up to the next second, rather than cut off.
        assert!(same_moment(
            "2026-12-31T23:59:59.700000Z",
            "2027-01-01T00:00:00Z"
        ));
    }

    #[test]
    fn any_other_date_is_another_one() {
        for other in [
            "2026-12-27T21:00:00.123457Z",
            "2026-12-27T21:00:00.124Z",
            "2026-12-27T21:00:01.123456Z",
            "2026-12-27T21:00:01.200000Z",
            "2026-12-27T21:00:02Z",
            "2026-12-27T20:59:59Z",
            "2026-12-28T21:00:00.123456Z",
            "not a date",
            "",
        ] {
            assert!(
                !same_moment(DATE, other) && !same_moment(other, DATE),
                "{other}"
            );
        }
        // What isn't a date is the same only as it's written.
        assert!(same_moment("not a date", "not a date"));
        for odd in [
            "2026-12-27T21:00Z",
            "2026-12-27T21:00:00.1234567891Z",
            "2026-13-27T21:00:00Z",
            "2026-12-27T+1:00:00Z",
            "2026-12-27T21:00:00.12x4Z",
        ] {
            assert_eq!(moment(odd), None, "{odd}");
        }
    }

    #[test]
    fn shared_folders_count_in_any_order() {
        let at = |ids: &[&str]| {
            let ids = ids.iter().map(|id| (*id).to_owned()).collect();
            Opened::new(Some(DATE.to_owned()), ids)
        };
        assert!(at(&["a", "b"]).same(&at(&["b", "a"])));
        assert!(!at(&["a"]).same(&at(&["b"])) && !at(&["a"]).same(&at(&["a", "b"])));
        assert!(!at(&[]).same(&Opened::new(None, Vec::new())));
        assert!(Opened::new(None, Vec::new()).same(&Opened::new(None, Vec::new())));
    }
}
