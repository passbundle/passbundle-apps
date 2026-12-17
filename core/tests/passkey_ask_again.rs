//! Asking again before a passkey sign-in (passkey_ask_again.rs; the meta
//! repo's DESIGN.md, "Asking again before a passkey sign-in (D38)"), on the
//! vectors' sample vault kept on this device and against a stand-in for the
//! server (tests/support/stand_in.rs): which passkeys ask, from the person's
//! own setting (their sites opened with the user key) and an organization's
//! in the sync; and the person's change, sent with the master password's
//! hash and their sites encrypted, after a wrong password or a line that
//! isn't a site is said on the device with nothing sent.

use passbundle_core::error::Error;
use passbundle_core::passkey_ask_again::{seal_sites, Mode};
use serde_json::{json, Value};

#[path = "support/stand_in.rs"]
mod stand_in;
use stand_in::{core_vectors, open, sent, stand_in, user_key, Sample};

const SETTING: &str = "PUT /api/keykeeper/accounts/passkey-ask-again";

#[test]
fn the_sync_says_which_passkeys_ask_the_persons_sites_opened_with_their_key() {
    // The sample vault's passkey is for backup.example.test.
    let sealed = seal_sites(&["backup.example.test".to_owned()], &user_key());
    let sample = Sample::new("https://vault.example.test", &[], |sync| {
        sync["profile"]["keykeeperPasskeyAskAgain"] =
            json!({ "mode": "chosenSites", "encryptedSites": sealed });
    });
    let app = sample.unlocked();
    let ask = app.passkey_ask_again();
    assert_eq!(ask.own.mode, Mode::ChosenSites);
    assert!(ask.asks("backup.example.test"));
    assert!(!ask.asks("mail.example.test"));
    assert!(ask.organization_words().is_empty());

    // Its organization asks on every site: the stricter wins.
    let sample = Sample::new("https://vault.example.test", &[], |sync| {
        sync["profile"]["organizations"][0]["keykeeperPasskeyAskAgain"] =
            json!({ "mode": "everySite", "sites": [] });
    });
    let ask = sample.unlocked().passkey_ask_again();
    assert_eq!(ask.own.mode, Mode::Off);
    assert!(ask.asks("mail.example.test"));
    assert_eq!(ask.organization_words(), ["Contoso asks on every site."]);

    // Nothing set: nothing asks, as before.
    let sample = Sample::new("https://vault.example.test", &[], |_| {});
    assert!(!sample
        .unlocked()
        .passkey_ask_again()
        .asks("backup.example.test"));
}

#[test]
fn the_persons_change_goes_with_the_master_passwords_hash_and_their_sites_encrypted() {
    let (url, asked) = stand_in(vec![]);
    let sample = Sample::new(&url, &[], |_| {});
    let mut app = sample.unlocked();

    // A wrong master password, and a line that isn't a site: each said on
    // the device, and nothing sent.
    assert!(matches!(
        app.set_passkey_ask_again("everySite", "", "not the master password"),
        Err(Error::WrongPassword)
    ));
    let refused = app
        .set_passkey_ask_again("chosenSites", "bank.test\nnot a site", &sample.password)
        .unwrap_err();
    assert_eq!(
        refused.to_string(),
        "Line 2 isn't a site, such as example.com."
    );
    assert!(app
        .set_passkey_ask_again("sometimes", "", &sample.password)
        .is_err());
    assert!(sent(&asked, SETTING).is_empty());

    // The right one: the server's hash of it, and the sites, checked, under
    // the user key; then a sync.
    app.set_passkey_ask_again(
        "chosenSites",
        "Bank.test\n\nhttps://mail.test/login",
        &sample.password,
    )
    .unwrap();
    let put = sent(&asked, SETTING);
    assert_eq!(put.len(), 1);
    assert_eq!(put[0]["mode"], "chosenSites");
    assert_eq!(
        put[0]["masterPasswordHash"],
        core_vectors()["account"]["pbkdf2"]["loginHash"]
    );
    assert_eq!(
        open(&user_key(), &put[0]["encryptedSites"]),
        r#"["bank.test","mail.test"]"#
    );
    assert!(!sent(&asked, "GET /api/sync").is_empty());

    // On every site, and off, send no sites.
    app.set_passkey_ask_again("everySite", "ignored", &sample.password)
        .unwrap();
    app.set_passkey_ask_again("off", "", &sample.password)
        .unwrap();
    let put = sent(&asked, SETTING);
    assert_eq!(
        (put[1]["mode"].clone(), put[1]["encryptedSites"].clone()),
        (json!("everySite"), Value::Null)
    );
    assert_eq!(put[2]["mode"], "off");
}
