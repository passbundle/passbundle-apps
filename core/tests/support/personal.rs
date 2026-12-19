//! The vectors' sample account under another email, for tests with a
//! personal account beside a work one. An account's master key is salted
//! with its email (docs/core.md in the meta repo), so the same master
//! password opens the sample under a new email only once its user key is
//! sealed for that email, as signing up with it would have. Its user key,
//! private keys, and items stay the sample's.

use std::sync::OnceLock;

use passbundle_core::crypto::SymmetricKey;
use passbundle_core::kdf::{Kdf, MasterKey};
use serde_json::Value;

/// The personal account's email, its own and nobody's work address.
pub const PERSONAL_EMAIL: &str = "ana.lopez@gmail.com";

/// Makes this sync (the vectors' sample) the personal account's: its email,
/// and its user key sealed for it. Sealed once, so the copy kept on the
/// device and the one its server sends are the same account.
pub fn under_personal_email(sync: &mut Value) {
    static SEALED: OnceLock<String> = OnceLock::new();
    let sealed = SEALED.get_or_init(|| {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let v: Value = serde_json::from_str(include_str!("../vectors/core-v1.json")).unwrap();
        let iterations = v["account"]["pbkdf2"]["prelogin"]["kdfIterations"]
            .as_u64()
            .unwrap() as u32;
        let master = MasterKey::derive(
            v["account"]["password"].as_str().unwrap(),
            PERSONAL_EMAIL,
            &Kdf::Pbkdf2 { iterations },
        )
        .unwrap();
        let user_key = STANDARD
            .decode(v["keys"]["userKey"].as_str().unwrap())
            .unwrap();
        let user_key = SymmetricKey::from_bytes(&user_key).unwrap();
        master.stretch().encrypt(&user_key.to_bytes()).to_string()
    });
    sync["profile"]["email"] = PERSONAL_EMAIL.into();
    sync["profile"]["key"] = sealed.as_str().into();
}
