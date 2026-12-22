//! Making an account (docs/core.md, "Making an account"), as upstream's apps
//! make one, so it opens anywhere: the master key from the master password
//! and the email (Argon2id at 64 MiB, 6 passes, 4 lanes: DESIGN.md, "Password
//! KDFs"), a new user key sealed with the stretched master key, a new RSA key
//! pair with its private key under the user key (upstream's SDK needs one), and
//! a new quantum-safe key pair (hybrid.rs), which organization keys are wrapped
//! to, its private form under the user key too (DESIGN.md in the meta repo,
//! "Quantum-safe encryption", "Keys"). The server gets the login hash, never
//! the password or a key that opens the vault.

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::crypto::{EncString, PrivateKey, SymmetricKey};
use crate::error::{Error, Result};
use crate::hybrid::HybridKey;
use crate::kdf::{normalize_email, Kdf, MasterKey};

/// The key derivation a new account uses (DESIGN.md, "Password KDFs"):
/// Argon2id at 64 MiB, 6 passes, 4 lanes, what a local vault writes. An
/// account made before keeps its own settings: signing in and unlocking
/// always go by the server's prelogin, never by this.
pub const KDF: Kdf = Kdf::Argon2id {
    iterations: 6,
    memory_mib: 64,
    parallelism: 4,
};

/// A new account, ready for the server: everything in it is safe to send.
pub struct NewAccount {
    pub email: String,
    pub name: Option<String>,
    pub hint: Option<String>,
    /// What signing in sends: the server's credential, wiped when dropped.
    pub login_hash: Zeroizing<String>,
    pub kdf: Kdf,
    /// The user key, sealed with the stretched master key.
    pub user_key: EncString,
    /// The public key, DER (SubjectPublicKeyInfo).
    pub public_key: Vec<u8>,
    /// The private key, PKCS#8 DER under the user key.
    pub private_key: EncString,
    /// The quantum-safe public key, base64 (2,224 characters).
    pub hybrid_public_key: String,
    /// Its private form (35 bytes) under the user key.
    pub hybrid_private_key: EncString,
}

impl NewAccount {
    /// A new account's keys for this email and master password, all new.
    /// Slow: the master key's Argon2id (64 MiB of memory, reserved first, so
    /// a device without it says so), and an RSA key pair.
    pub fn make(
        email: &str,
        name: Option<&str>,
        password: &str,
        hint: Option<&str>,
    ) -> Result<NewAccount> {
        check(email, name, password, hint)?;
        let user_key = SymmetricKey::generate();
        let private = PrivateKey::generate()?;
        Self::with(email, name, password, hint, &KDF, &user_key, &private, None)
    }

    /// The same from given keys, and IVs for the two sealed values (the
    /// vectors' fixed ones; None picks new ones). The quantum-safe pair is
    /// always new (hybrid-wrap-v1.json pins its forms).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn with(
        email: &str,
        name: Option<&str>,
        password: &str,
        hint: Option<&str>,
        kdf: &Kdf,
        user_key: &SymmetricKey,
        private: &PrivateKey,
        ivs: Option<([u8; 16], [u8; 16])>,
    ) -> Result<NewAccount> {
        let master = MasterKey::derive(password, email, kdf)?;
        let stretched = master.stretch();
        let user_bytes = user_key.to_bytes();
        let private_der = private.to_pkcs8_der();
        let (sealed_user_key, sealed_private_key) = match ivs {
            Some((user_iv, private_iv)) => (
                stretched.encrypt_with_iv(&user_bytes, user_iv),
                user_key.encrypt_with_iv(&private_der, private_iv),
            ),
            None => (
                stretched.encrypt(&user_bytes),
                user_key.encrypt(&private_der),
            ),
        };
        let hybrid = HybridKey::generate();
        let text = |t: Option<&str>| {
            t.map(str::trim)
                .filter(|t| !t.is_empty())
                .map(str::to_owned)
        };
        Ok(NewAccount {
            email: normalize_email(email),
            name: text(name),
            hint: text(hint),
            login_hash: Zeroizing::new(master.login_hash(password)),
            kdf: *kdf,
            user_key: sealed_user_key,
            public_key: private.public_key_der(),
            private_key: sealed_private_key,
            hybrid_public_key: hybrid.public_key_base64(),
            hybrid_private_key: hybrid.seal_private_form(user_key),
        })
    }

    /// What upstream's `register/finish` takes, with the server's token for
    /// this email.
    pub fn finish_body(&self, token: &str) -> Value {
        let (kdf, iterations, memory, parallelism) = match self.kdf {
            Kdf::Pbkdf2 { iterations } => (0, iterations, None, None),
            Kdf::Argon2id {
                iterations,
                memory_mib,
                parallelism,
            } => (1, iterations, Some(memory_mib), Some(parallelism)),
        };
        json!({
            "email": self.email,
            "emailVerificationToken": token,
            "masterPasswordHash": self.login_hash.as_str(),
            "masterPasswordHint": self.hint,
            "userSymmetricKey": self.user_key.to_string(),
            "userAsymmetricKeys": {
                "publicKey": STANDARD.encode(&self.public_key),
                "encryptedPrivateKey": self.private_key.to_string(),
            },
            "keykeeperKemPublicKey": self.hybrid_public_key,
            "keykeeperKemPrivateKey": self.hybrid_private_key.to_string(),
            "kdf": kdf,
            "kdfIterations": iterations,
            "kdfMemory": memory,
            "kdfParallelism": parallelism,
        })
    }
}

/// What a new account takes: an email, a master password the rules take for
/// it (password_rules.rs; the leaked passwords' rule is asked separately, as
/// it needs the network), and a hint that isn't the master password.
pub(crate) fn check(
    email: &str,
    name: Option<&str>,
    password: &str,
    hint: Option<&str>,
) -> Result<()> {
    let email = normalize_email(email);
    let (local, domain) = email.split_once('@').unwrap_or_default();
    if local.is_empty() || domain.is_empty() || email.contains(char::is_whitespace) {
        return Err(Error::Refused("that isn't an email address"));
    }
    crate::password_rules::check(password, Some(email.as_str()), name)
        .map_err(Error::MasterPassword)?;
    // Case and spaces aside: "Correct Horse Battery" gives away "correct horse battery".
    let said = |t: &str| t.trim().to_lowercase();
    if hint.is_some_and(|h| said(h).contains(&said(password))) {
        return Err(Error::Refused(
            "the hint can't give away the master password",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_account_needs_an_email_a_password_the_rules_take_and_a_hint_that_isnt_it() {
        use crate::password_rules::Refusal;
        const GOOD: &str = "seven owls hum softly at dawn";
        assert!(check("ana@example.test", None, GOOD, None).is_ok());
        assert_eq!(
            check("ana@example.test", None, "owls hum softl", None),
            Err(Error::MasterPassword(Refusal::Short))
        );
        // The rules have the email as it's kept, and the name.
        assert_eq!(
            check(
                " Maria.Lopez@Example.TEST",
                None,
                "maria lopez loves the sea",
                None
            ),
            Err(Error::MasterPassword(Refusal::Email))
        );
        assert_eq!(
            check(
                "ana@example.test",
                Some("Quintavius Bellingham"),
                "quintaviusbellingham1",
                None
            ),
            Err(Error::MasterPassword(Refusal::Guessable))
        );
        assert!(check("ana@example.test", None, "quintaviusbellingham1", None).is_ok());
        // An email first.
        assert_eq!(
            check("not an email", None, "owls", None),
            Err(Error::Refused("that isn't an email address"))
        );
        assert!(check("@example.test", None, GOOD, None).is_err());
        assert!(check("ana@example.test", None, GOOD, Some(GOOD)).is_err());
        assert!(check(
            "ana@example.test",
            None,
            GOOD,
            Some("it's seven owls hum softly at dawn!")
        )
        .is_err());
        assert!(check(
            "ana@example.test",
            None,
            "Seven Owls Hum Softly At Dawn",
            Some("seven owls hum softly at DAWN ")
        )
        .is_err());
        assert!(check("ana@example.test", None, GOOD, Some("the usual")).is_ok());
    }

    #[test]
    fn a_made_account_opens_with_its_own_password() {
        let account = NewAccount::make(
            " Ana@Example.TEST ",
            Some(" Ana "),
            "correct horse battery staple",
            Some(""),
        )
        .unwrap();
        assert_eq!(account.email, "ana@example.test");
        assert_eq!(account.name.as_deref(), Some("Ana"));
        assert_eq!(account.hint, None);
        let master =
            MasterKey::derive("correct horse battery staple", "ana@example.test", &KDF).unwrap();
        assert_eq!(
            *account.login_hash,
            master.login_hash("correct horse battery staple")
        );
        let user_key = account.user_key.decrypt_key(&master.stretch()).unwrap();
        let private =
            PrivateKey::from_pkcs8_der(&account.private_key.decrypt(&user_key).unwrap()).unwrap();
        assert_eq!(private.public_key_der(), account.public_key);
        let hybrid =
            HybridKey::open_private_form(&account.hybrid_private_key.to_string(), &user_key)
                .unwrap();
        assert_eq!(hybrid.public_key_base64(), account.hybrid_public_key);
        let body = account.finish_body("token");
        assert_eq!(body["keykeeperKemPublicKey"], account.hybrid_public_key);
        assert_eq!(
            body["keykeeperKemPrivateKey"],
            account.hybrid_private_key.to_string()
        );
        assert_eq!(body["kdf"], 1);
        assert_eq!(body["kdfIterations"], 6);
        assert_eq!(body["kdfMemory"], 64);
        assert_eq!(body["kdfParallelism"], 4);
        assert_eq!(body["emailVerificationToken"], "token");
        assert!(body["masterPasswordHint"].is_null());
    }
}
