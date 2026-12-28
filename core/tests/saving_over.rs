//! An item's editor that was open while a sync brought another version of
//! the item: saving would undo somebody's change, so it's refused before
//! anything is sent (docs/core.md, "Saving"). On the vectors' sample vault,
//! signed in to a stand-in for the server on this computer, whose vault a
//! test changes as another device would. Against a real server, with a
//! second device: server.rs.

use passbundle_core::app::App;
use passbundle_core::error::Error;
use passbundle_core::vault::ItemDraft;
use serde_json::{json, Value};

#[path = "support/stand_in.rs"]
mod stand_in;
use stand_in::{Sample, StandIn, IT, MAIL, OFFICE_WIFI};

/// A second shared folder.
const PROJECTS: &str = "3d4e5f60-7182-4930-8bc1-d2e3f4051627";

/// Unlocked and synced, with a second shared folder; `refuse` as the
/// stand-in takes it.
fn opened(refuse: Vec<(&'static str, &'static str)>) -> (StandIn, Sample, App) {
    let server = StandIn::start(refuse, &[]);
    {
        let mut sync = server.sync.lock().unwrap();
        let mut second = sync["collections"][0].clone();
        second["id"] = PROJECTS.into();
        sync["collections"].as_array_mut().unwrap().push(second);
    }
    let sample = Sample::new(&server.url, &[], |_| {});
    let mut app = sample.unlocked();
    app.sync().unwrap();
    server.asked.lock().unwrap().clear();
    (server, sample, app)
}

/// The item's editor, opened now, with a new name typed in it.
fn editor(app: &App, id: &str) -> ItemDraft {
    let mut draft = ItemDraft::of(app.vault().unwrap().item(id).unwrap());
    draft.name = "Typed here".into();
    draft
}

/// The item changes somewhere else.
fn changes(server: &StandIn, id: &str, change: impl FnOnce(&mut Value)) {
    let mut sync = server.sync.lock().unwrap();
    let ciphers = sync["ciphers"].as_array_mut().unwrap();
    change(ciphers.iter_mut().find(|c| c["id"] == id).unwrap());
}

/// What was asked of the server for this item since the last time.
fn asked(server: &StandIn, id: &str) -> Vec<String> {
    let mut asked = server.asked.lock().unwrap();
    let of_it = asked.iter().filter(|(what, _)| what.contains(id));
    let of_it = of_it.map(|(what, _)| what.clone()).collect();
    asked.clear();
    of_it
}

fn is_refused(saved: Result<passbundle_core::app::Saved, Error>) {
    let why = saved.map(|_| ()).unwrap_err().to_string();
    assert_eq!(
        why,
        "This item was changed somewhere else while you had it open, so your changes weren't saved. What you typed is still here: copy what you need, then open the item again."
    );
}

#[test]
fn a_newer_version_a_sync_brought_isnt_saved_over() {
    let (server, _sample, mut app) = opened(vec![]);
    let open = editor(&app, MAIL);
    changes(&server, MAIL, |c| {
        c["revisionDate"] = "2026-12-27T21:00:00.000000Z".into();
    });
    app.sync().unwrap();
    is_refused(app.save(Some(MAIL), &open, &[]));
    assert_eq!(asked(&server, MAIL), [""; 0]);
    // Opened again, it's saved.
    let open = editor(&app, MAIL);
    app.save(Some(MAIL), &open, &[]).unwrap();
    assert_eq!(asked(&server, MAIL), [format!("PUT /api/ciphers/{MAIL}")]);
}

/// A sync that changed other items, or nothing, is no reason to refuse.
#[test]
fn a_sync_that_left_the_item_as_it_was_changes_nothing() {
    let (server, _sample, mut app) = opened(vec![]);
    let open = editor(&app, MAIL);
    changes(&server, OFFICE_WIFI, |c| {
        c["revisionDate"] = "2026-12-27T21:00:00.000000Z".into();
    });
    app.sync().unwrap();
    app.save(Some(MAIL), &open, &[]).unwrap();
}

/// The server answers a save to the microsecond, and its database may keep
/// fewer decimals than that: the same version, by the next sync.
#[test]
fn a_date_that_comes_back_with_other_decimals_is_no_change() {
    let dated = |server: &StandIn, date: &str| {
        changes(server, MAIL, |c| c["revisionDate"] = date.into());
    };
    let (server, _sample, mut app) = opened(vec![]);
    for (first, then) in [
        ("2026-12-27T21:00:00.123456Z", "2026-12-27T21:00:00.000000Z"),
        ("2026-12-27T21:00:00.123456Z", "2026-12-27T21:00:00.123Z"),
        ("2026-12-27T21:00:00Z", "2026-12-27T21:00:00.123456Z"),
    ] {
        dated(&server, first);
        app.sync().unwrap();
        let open = editor(&app, MAIL);
        dated(&server, then);
        app.sync().unwrap();
        app.save(Some(MAIL), &open, &[]).unwrap();
    }
    // Later, if only by a microsecond, is another version.
    dated(&server, "2026-12-27T21:00:00.123456Z");
    app.sync().unwrap();
    let open = editor(&app, MAIL);
    dated(&server, "2026-12-27T21:00:00.123457Z");
    app.sync().unwrap();
    is_refused(app.save(Some(MAIL), &open, &[]));
}

/// The same editor saves again: what it saved itself is no change made
/// somewhere else.
#[test]
fn the_same_editor_saves_twice() {
    let (server, _sample, mut app) = opened(vec![]);
    let mut open = editor(&app, MAIL);
    for name in ["Typed first", "Typed after", "And again"] {
        open.name = name.into();
        app.save(Some(MAIL), &open, &[]).unwrap();
        assert_eq!(app.vault().unwrap().item(MAIL).unwrap().name, name);
    }
    changes(&server, MAIL, |c| {
        c["revisionDate"] = "2026-12-27T21:00:00.000000Z".into();
    });
    app.sync().unwrap();
    is_refused(app.save(Some(MAIL), &open, &[]));
}

/// A move leaves the item's date as it was, so its shared folders say it.
#[test]
fn an_item_moved_to_another_shared_folder_meanwhile_isnt_moved_back() {
    let (server, _sample, mut app) = opened(vec![]);
    let open = editor(&app, OFFICE_WIFI);
    changes(&server, OFFICE_WIFI, |c| {
        c["collectionIds"] = json!([PROJECTS])
    });
    app.sync().unwrap();
    is_refused(app.save(Some(OFFICE_WIFI), &open, &[IT.to_owned()]));
    assert_eq!(asked(&server, OFFICE_WIFI), [""; 0]);
}

/// The item was saved, and the server refused to move it: the editor is
/// still open, and its own save is no change made somewhere else. One made
/// since then is.
#[test]
fn an_editor_whose_move_was_refused_can_try_again_until_somebody_else_saves() {
    const MOVE: &str = "/api/ciphers/4e5f6071-8293-4a41-bcd2-e3f405162738/collections_v2";
    let (server, _sample, mut app) = opened(vec![(MOVE, "Not there.")]);
    let to = [PROJECTS.to_owned()];
    let open = editor(&app, OFFICE_WIFI);
    for _ in 0..2 {
        let refused = app.save(Some(OFFICE_WIFI), &open, &to).unwrap_err();
        assert_eq!(refused.to_string(), "Your server said: Not there.");
        assert_eq!(asked(&server, OFFICE_WIFI).len(), 2);
    }
    changes(&server, OFFICE_WIFI, |c| {
        c["revisionDate"] = "2026-12-27T21:00:00.000000Z".into();
    });
    app.sync().unwrap();
    server.asked.lock().unwrap().clear();
    is_refused(app.save(Some(OFFICE_WIFI), &open, &to));
    assert_eq!(asked(&server, OFFICE_WIFI), [""; 0]);
}
