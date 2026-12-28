//! What the person reads when the server refuses part of an import: the
//! items it named, by their names in the file, how many are saved, and what
//! to do (`App::import_refusal`). On the vectors' sample vault, against a
//! stand-in for the server that refuses long notes as the server does.
//! Against the real one: server.rs.

use passbundle_core::app::{App, Destination, ImportRead};
use passbundle_core::error::Error;
use passbundle_core::import::Format;
use serde_json::{json, Value};

#[path = "support/stand_in.rs"]
mod stand_in;
use stand_in::{Sample, StandIn, PARTWAY};

const LONG: usize = 8_000;

struct Setup {
    server: StandIn,
    sample: Sample,
    app: App,
    /// The items in the vault before.
    before: usize,
}

fn setup() -> Setup {
    let server = StandIn::start(vec![], &[]);
    let sample = Sample::new(&server.url, &[], |_| {});
    let mut app = sample.unlocked();
    app.sync().unwrap();
    let before = app.vault().unwrap().items.len();
    Setup {
        server,
        sample,
        app,
        before,
    }
}

impl Setup {
    /// Reads a file of secure notes: each one's name, and how long its note is.
    fn read(&mut self, notes: &[(&str, usize)]) {
        let items: Vec<Value> = notes
            .iter()
            .map(|(name, long)| {
                json!({ "type": 2, "name": name, "notes": "n".repeat(*long), "secureNote": { "type": 0 } })
            })
            .collect();
        let path = self.sample.path("export.json");
        let file = json!({ "encrypted": false, "folders": [], "items": items });
        std::fs::write(&path, file.to_string()).unwrap();
        assert_eq!(
            self.app.read_import(Format::Json, &path, None).unwrap(),
            ImportRead::Read
        );
    }

    /// Saves it, which is refused: the error, and what the person reads,
    /// which says whether an item was named.
    fn refused(&mut self) -> (Error, String) {
        let error = self.app.save_import(&Destination::Personal).unwrap_err();
        let (words, named) = self.app.import_refusal(&error).unwrap();
        assert_eq!(named, !words.contains("It didn't say which item"));
        (error, words)
    }

    /// How many items the vault has more than before.
    fn came_in(&self) -> usize {
        self.app.vault().unwrap().items.len() - self.before
    }
}

/// `count` notes by number, the ones at `long` too long.
fn numbered(count: usize, long: &[usize]) -> Vec<(String, usize)> {
    (0..count)
        .map(|n| {
            (
                format!("Note {}", n + 1),
                if long.contains(&n) { LONG } else { 20 },
            )
        })
        .collect()
}

fn borrowed(notes: &[(String, usize)]) -> Vec<(&str, usize)> {
    notes.iter().map(|(n, l)| (n.as_str(), *l)).collect()
}

#[test]
fn a_note_too_long_is_named_with_what_to_do() {
    let mut s = setup();
    s.read(&[("Wi-Fi", 20), ("Router setup", LONG), ("Alarm", 20)]);
    let (error, words) = s.refused();
    assert_eq!(
        words,
        "None of the items are saved, because your server refused:\n\
         \"Router setup\": its note is longer than your server takes.\n\
         Shorten the note to 7,000 characters in the app the file is from, or in the file, and import the new file."
    );
    assert_eq!(s.came_in(), 0);
    // The name is the person's secret: nothing that could be written down
    // has it.
    assert!(!format!("{error} {error:?}").contains("Router"));

    // As the words say: shortened to that, all of it comes in, once.
    s.read(&[("Wi-Fi", 20), ("Router setup", 7_000), ("Alarm", 20)]);
    assert_eq!(s.app.save_import(&Destination::Personal).unwrap().added, 3);
    assert_eq!(s.came_in(), 3);
}

/// Letters that take two bytes each leave room for half as many.
#[test]
fn the_length_a_note_may_have_goes_by_its_letters() {
    let mut s = setup();
    let read = |s: &mut Setup, letters: usize| {
        let path = s.sample.path("export.json");
        let item = json!({ "type": 2, "name": "Дом", "notes": "д".repeat(letters), "secureNote": { "type": 0 } });
        let file = json!({ "encrypted": false, "folders": [], "items": [item] });
        std::fs::write(&path, file.to_string()).unwrap();
        s.app.read_import(Format::Json, &path, None).unwrap();
    };
    read(&mut s, 7_000);
    let (_, words) = s.refused();
    assert!(
        words.contains("Shorten the note to 3,000 characters in"),
        "{words}"
    );
    read(&mut s, 3_000);
    assert_eq!(s.app.save_import(&Destination::Personal).unwrap().added, 1);
}

#[test]
fn a_part_that_came_in_before_is_counted_and_a_new_file_would_double_it() {
    let mut s = setup();
    let notes = numbered(600, &[300]);
    s.read(&borrowed(&notes));
    let expected = "250 of 600 items are saved, and the rest aren't, because your server refused:\n\
         \"Note 301\": its note is longer than your server takes.\n\
         Shorten the note to 7,000 characters in the app the file is from, or in the file, and import the new file. \
         It brings in everything it has, so first delete the items that are saved, or take them out of the file. \
         Otherwise you can have them twice. Trying this file again saves nothing twice, but stops here again.";
    assert_eq!(s.refused().1, expected);
    assert_eq!(s.came_in(), 250);

    // Trying the same file again: the same words, and nothing twice.
    assert_eq!(s.refused().1, expected);
    assert_eq!(s.came_in(), 250);

    // The new file without what's saved: every item once.
    let short = numbered(600, &[]);
    s.read(&borrowed(&short[250..]));
    s.app.save_import(&Destination::Personal).unwrap();
    assert_eq!(s.came_in(), 600);
}

/// Why the words say so: the whole new file has what came in a second time.
#[test]
fn a_whole_new_file_brings_what_is_saved_in_twice() {
    let mut s = setup();
    s.read(&borrowed(&numbered(300, &[260])));
    s.refused();
    assert_eq!(s.came_in(), 250);
    s.read(&borrowed(&numbered(300, &[])));
    s.app.save_import(&Destination::Personal).unwrap();
    assert_eq!(s.came_in(), 550);
}

#[test]
fn ten_are_named_and_the_rest_counted() {
    let mut s = setup();
    let long: Vec<usize> = (1..13).collect();
    s.read(&borrowed(&numbered(14, &long)));
    let (_, words) = s.refused();
    let lines: Vec<&str> = words.lines().collect();
    // In the file's order, not the order the server's answer has them in.
    let named: Vec<String> = (2..12)
        .map(|n| format!("\"Note {n}\": its note is longer than your server takes."))
        .collect();
    assert_eq!(lines[1..11], named);
    assert_eq!(lines[11], "And 2 more.");
    assert!(lines[12].starts_with("Shorten each note to 7,000 characters"));
    assert_eq!(lines.len(), 13);
}

#[test]
fn an_item_without_a_name_goes_by_its_place() {
    let mut s = setup();
    s.read(&[("Wi-Fi", 20), (" ", LONG), ("Two\nlines", LONG)]);
    let (_, words) = s.refused();
    let lines: Vec<&str> = words.lines().collect();
    assert!(
        lines[1].starts_with("Item 2 of the import, which has no name: "),
        "{words}"
    );
    assert!(lines[2].starts_with("\"Two lines\": "), "{words}");
}

#[test]
fn a_refusal_that_names_no_item_says_which_part_it_was() {
    let mut s = setup();
    *s.server.refuse_after.lock().unwrap() = vec![None, Some(0)];
    s.read(&borrowed(&numbered(600, &[])));
    let (_, words) = s.refused();
    assert_eq!(
        words,
        format!("Your server said: {PARTWAY} It didn't say which item, if it's about one. This part of the import was items 251 to 500 of 600.")
    );
}

/// The server's answer about an item that wasn't in the request, and about
/// something this app doesn't know.
#[test]
fn a_name_is_never_a_guess() {
    let refuse = |at: usize| {
        let server = StandIn::start_answering(vec![], &[], move |method, path| {
            let key = format!("Ciphers[{at}].Login.Uris");
            (method == "POST" && path == "/api/ciphers/import").then(|| {
                (400, json!({ "message": "The model state is invalid.", "validationErrors": { key: ["Too many websites."] } }))
            })
        });
        let sample = Sample::new(&server.url, &[], |_| {});
        let app = sample.unlocked();
        let mut s = Setup {
            server,
            sample,
            app,
            before: 0,
        };
        s.read(&[("Wi-Fi", 20), ("Alarm", 20)]);
        s.refused().1
    };
    assert_eq!(
        refuse(1),
        "None of the items are saved, because your server refused:\n\
         \"Alarm\": your server said \"Too many websites.\"\n\
         Change that in the app the file is from, or in the file, and import the new file."
    );
    assert_eq!(
        refuse(2),
        "Your server said: Too many websites. It didn't say which item, if it's about one. This part of the import was items 1 to 2 of 2."
    );
}

/// A gateway's error is no refusal: the server may have the items.
#[test]
fn an_error_that_is_no_refusal_keeps_its_own_words() {
    let server = StandIn::start_answering(vec![], &[], |method, path| {
        (method == "POST" && path == "/api/ciphers/import").then_some((504, Value::Null))
    });
    let sample = Sample::new(&server.url, &[], |_| {});
    let app = sample.unlocked();
    let mut s = Setup {
        server,
        sample,
        app,
        before: 0,
    };
    s.read(&[("Wi-Fi", 20)]);
    let error = s.app.save_import(&Destination::Personal).unwrap_err();
    assert_eq!(error, Error::Status(504));
    assert_eq!(s.app.import_refusal(&error), None);
}
