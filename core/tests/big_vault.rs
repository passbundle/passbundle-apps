//! A vault of thousands of items: the app takes one up to `MAX_VAULT`
//! (server.rs), and says so about a larger one instead of saying it's
//! offline. On the vectors' sample vault, signed in to a stand-in for the
//! server on this computer.

use passbundle_core::app::App;
use passbundle_core::server::{Device, Server};
use passbundle_core::vault::ItemDraft;
use serde_json::{json, Value};

#[path = "support/stand_in.rs"]
mod stand_in;
use stand_in::{Sample, StandIn, MAIL};

const MB: usize = 1024 * 1024;

const TOO_BIG: &str =
    "Your vault is too big for this app to load. It still opens in the web vault.";

fn items(app: &App) -> usize {
    app.vault().unwrap().items.len()
}

/// Copies of the vault's items, each with an id of its own, until a sync is
/// larger than `most`; how many items it has then.
fn grow(server: &StandIn, most: usize) -> usize {
    let mut sync = server.sync.lock().unwrap();
    let ciphers = sync["ciphers"].as_array_mut().unwrap();
    let of = ciphers.clone();
    let size: usize = of.iter().map(|c| c.to_string().len()).sum();
    while ciphers.len() < of.len() * (most / size + 1) {
        let mut copy = of[ciphers.len() % of.len()].clone();
        copy["id"] = uuid::Uuid::new_v4().to_string().into();
        ciphers.push(copy);
    }
    let count = ciphers.len();
    assert!(sync.to_string().len() > most);
    count
}

#[test]
fn a_vault_over_ten_megabytes_syncs_whole_and_opens_again() {
    let server = StandIn::start(vec![], &[]);
    let sample = Sample::new(&server.url, &[], |_| {});
    let mut app = sample.unlocked();
    let count = grow(&server, 11 * MB);

    app.sync().unwrap();
    assert_eq!(items(&app), count);

    // Kept on this device whole, too.
    app.lock();
    app.unlock(&sample.password).unwrap();
    assert_eq!(items(&app), count);
}

#[test]
fn a_vault_too_big_to_load_says_so_and_the_one_here_stays() {
    // More than the app takes, whatever is in it.
    let huge = json!({ "ciphers": "x".repeat(64 * MB) });
    let server = StandIn::start_answering(vec![], &[], move |_, path| {
        path.starts_with("/api/sync").then(|| (200, huge.clone()))
    });
    let sample = Sample::new(&server.url, &[], |_| {});
    let mut app = sample.unlocked();
    let before = items(&app);

    let refused = app.sync().unwrap_err();
    assert_eq!(refused.to_string(), TOO_BIG);
    assert!(!refused.offline() && !refused.signed_out());

    assert_eq!(items(&app), before);
    app.lock();
    app.unlock(&sample.password).unwrap();
    assert_eq!(items(&app), before);
}

#[test]
fn any_other_answer_too_big_to_load_isnt_offline() {
    let huge = Value::from("x".repeat(10 * MB));
    let server = StandIn::start_answering(vec![], &[], move |method, _| {
        (method == "PUT").then(|| (200, huge.clone()))
    });
    let sample = Sample::new(&server.url, &[], |_| {});
    let mut app = sample.unlocked();
    app.sync().unwrap();

    let mut draft = ItemDraft::of(app.vault().unwrap().item(MAIL).unwrap());
    draft.name = "Typed here".into();
    let refused = app.save(Some(MAIL), &draft, &[]).unwrap_err();
    assert_eq!(
        refused.to_string(),
        "Your server's answer is too big for this app to load. Try this in the web vault."
    );
    assert!(!refused.offline() && !refused.signed_out());
}

/// Nothing that begins with this much is a PassBundle server.
#[test]
fn an_address_that_answers_with_too_much_is_no_server() {
    let huge = Value::from("x".repeat(10 * MB));
    let server = StandIn::start_answering(vec![], &[], move |_, _| Some((200, huge.clone())));
    let refused = Server::new(&server.url, Device::this_one("d"))
        .unwrap()
        .check()
        .unwrap_err();
    assert!(
        refused.about_the_server() && !refused.offline(),
        "{refused}"
    );
}
