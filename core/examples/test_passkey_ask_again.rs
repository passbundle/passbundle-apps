//! An organization's "Ask again before a passkey sign-in" on a test server
//! (the meta repo's DESIGN.md, "Asking again before a passkey sign-in
//! (D38)"), for the phone's passkey test (tools/android-autofill-test.sh):
//! the account (made by examples/test_account.rs) gets an organization of
//! its own, "Contoso", the first time, as an app makes one, and sets its
//! setting as its owner would, with the master password's hash. A mode
//! (`off`, `everySite`, or `chosenSites`) and, for `chosenSites`, the sites.
//! Prints the organization's id.
//!
//!   cargo run --example test_passkey_ask_again -- <server> <email> <password> <mode> [site...]

use base64::{engine::general_purpose::STANDARD, Engine};
use passbundle_core::crypto::{PrivateKey, SymmetricKey};
use passbundle_core::hybrid::{wrap_key, HybridKey, Purpose};
use passbundle_core::kdf::{Kdf, MasterKey};
use passbundle_core::server::{Device, Server, SignIn};
use passbundle_core::vault::Vault;
use serde_json::{json, Value};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [server_url, email, password, mode, sites @ ..] = args.as_slice() else {
        eprintln!("test_passkey_ask_again <server> <email> <password> <mode> [site...]");
        std::process::exit(2);
    };
    let server =
        Server::new(server_url, Device::this_one(&Device::new_identifier())).expect("the server");
    let mut session = match server.sign_in(email, password).expect("signing in") {
        SignIn::Done(session) => session,
        _ => panic!("unexpected two-step login or new-device check"),
    };
    let (sync, text) = server.sync(&mut session).expect("syncing");
    let synced: Value = serde_json::from_str(&text).expect("the sync");
    let org_id = match synced["profile"]["organizations"][0]["id"].as_str() {
        Some(id) => id.to_owned(),
        None => {
            // As an app makes one: its id, its key wrapped to the owner's
            // quantum-safe key for that id, its own key pairs, and a first
            // shared folder (tests/server.rs, new_organization).
            let vault = Vault::open(&sync, session.user_key().clone()).expect("opening");
            let org_key = SymmetricKey::generate();
            let org_private = PrivateKey::generate().expect("a key pair");
            let org_hybrid = HybridKey::generate();
            let org_id = uuid::Uuid::new_v4().to_string();
            let created = server
                .raw(
                    &mut session,
                    "POST",
                    "/api/organizations",
                    Some(json!({
                        "name": "Contoso",
                        "billingEmail": email,
                        "collectionName": org_key.encrypt_str("IT").to_string(),
                        "keykeeperId": &org_id,
                        "key": wrap_key(
                            vault.hybrid_public_key().expect("the account's quantum-safe key"),
                            Purpose::OrganizationKey,
                            &[org_id.as_str(), vault.user_id.as_str()],
                            &org_key,
                        )
                        .expect("wrapping"),
                        "keys": {
                            "publicKey": STANDARD.encode(org_private.public_key_der()),
                            "encryptedPrivateKey": org_key.encrypt(&org_private.to_pkcs8_der()).to_string(),
                        },
                        "keykeeperKemPublicKey": org_hybrid.public_key_base64(),
                        "keykeeperKemPrivateKey": org_hybrid.seal_private_form(&org_key).to_string(),
                        "planType": 0,
                    })),
                )
                .expect("making the organization");
            created["id"]
                .as_str()
                .expect("the organization's id")
                .to_owned()
        }
    };
    // The master password's hash, as the account was made with it
    // (tests/support/sign_up.rs: PBKDF2, 600,000 iterations).
    let hash = MasterKey::derive(
        password,
        email,
        &Kdf::Pbkdf2 {
            iterations: 600_000,
        },
    )
    .expect("the master key")
    .login_hash(password);
    let set = server
        .raw(
            &mut session,
            "PUT",
            &format!("/api/keykeeper/organizations/{org_id}/passkey-ask-again"),
            Some(json!({
                "mode": mode,
                "sites": sites,
                "masterPasswordHash": hash,
            })),
        )
        .expect("setting it");
    assert_eq!(set["mode"], json!(mode), "{set}");
    println!("{org_id}");
}
