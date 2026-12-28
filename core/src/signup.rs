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

/// What a personal sign-up chose on "If you forget your master password"
/// (DESIGN.md in the meta repo, "Strict: no way back (D54)", "At personal
/// sign-up, a step of its own"): Strict, sent as `keykeeperStrict` with no
/// code; or a recovery code, of which only its proof's hash and its wrap of
/// the user key go with the account ("The recovery code (D47.1)", "Making
/// it"). The words are never part of the registration body.
pub(crate) enum Choice {
    Strict,
    Code { proof_hash: String, wrap: String },
}

/// A sign-up between its master password and the server: the account's new
/// keys made (the slow part), so a recovery code can be made for its user
/// key and shown before anything is sent. In the core's memory only, one at
/// a time (accounts.rs), and dropped when the person leaves sign-up or the
/// server has the account. It holds what signing in after registering needs
/// (the master password, wiped when dropped) and the raw user key, for a
/// new code if the person goes back and picks again.
pub struct PreparedAccount {
    pub server: String,
    pub password: Zeroizing<String>,
    pub account: NewAccount,
    pub unchecked: bool,
    raw: Zeroizing<Vec<u8>>,
    sheet: Option<Zeroizing<String>>,
}

/// Whether a new master password is in Have I Been Pwned's list
/// (pwned_passwords.rs): refused if it is, and taken if the service can't be
/// reached (`Ok(true)`: asked again at the next unlock with it, DESIGN.md,
/// "Master password rules (D47.3)").
pub fn leaked_check(password: &str) -> Result<bool> {
    use crate::pwned_passwords::{times_seen, Hash, Unanswered};
    match times_seen(&Hash::of(password)) {
        Ok(0) => Ok(false),
        Ok(_) => Err(Error::MasterPassword(
            crate::password_rules::Refusal::Leaked,
        )),
        Err(Unanswered) => Ok(true),
    }
}

impl PreparedAccount {
    /// The server checked, the rules and the leaked passwords' check, then
    /// the new keys.
    pub fn prepare(
        server: String,
        email: &str,
        name: Option<&str>,
        password: Zeroizing<String>,
    ) -> Result<Self> {
        use crate::server::{Device, Server};
        Server::new(&server, Device::this_one(&Device::new_identifier()))?.check()?;
        check(email, name, &password)?;
        let unchecked = leaked_check(&password)?;
        let key = SymmetricKey::generate();
        let account = NewAccount::with(
            email,
            name,
            &password,
            &KDF,
            &key,
            &PrivateKey::generate()?,
            None,
        )?;
        Ok(Self {
            server,
            password,
            account,
            unchecked,
            raw: key.to_bytes(),
            sheet: None,
        })
    }

    /// Back can revisit the same sheet until Strict or leaving sign-up.
    pub fn sheet_words(&mut self) -> Result<Zeroizing<String>> {
        if let Some(words) = &self.sheet {
            return Ok(words.clone());
        }
        self.make_code()
    }

    /// A new recovery code for this account's user key, which replaces any
    /// made before: its words, for the sheet.
    pub fn make_code(&mut self) -> Result<Zeroizing<String>> {
        self.forget_code();
        let made = crate::recovery_code::make(&SymmetricKey::from_bytes(&self.raw)?)?;
        self.account.choice = Some(Choice::Code {
            proof_hash: made.proof_hash,
            wrap: made.wrap,
        });
        self.sheet = Some(made.code.clone());
        Ok(made.code)
    }

    /// Strict was picked, or the person went back past the step: the code
    /// made is forgotten, and nothing of it is sent.
    pub fn forget_code(&mut self) {
        self.sheet = None;
        self.account.choice = None;
    }

    /// What's sent with the account: Strict (dropping any code), or the code
    /// made for it. Neither is refused here.
    pub fn choose(&mut self, strict: bool) -> Result<()> {
        if strict {
            self.forget_code();
            self.account.choice = Some(Choice::Strict);
        } else if !matches!(self.account.choice, Some(Choice::Code { .. })) {
            return Err(Error::Recovery(
                "Choose what happens if you forget your master password first.".into(),
            ));
        }
        Ok(())
    }
}

/// A new account, ready for the server: everything in it is safe to send.
pub struct NewAccount {
    pub(crate) choice: Option<Choice>,
    pub email: String,
    pub name: Option<String>,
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
    pub fn make(email: &str, name: Option<&str>, password: &str) -> Result<NewAccount> {
        check(email, name, password)?;
        let user_key = SymmetricKey::generate();
        let private = PrivateKey::generate()?;
        Self::with(email, name, password, &KDF, &user_key, &private, None)
    }

    /// The same from given keys, and IVs for the two sealed values (the
    /// vectors' fixed ones; None picks new ones). The quantum-safe pair is
    /// always new (hybrid-wrap-v1.json pins its forms).
    pub(crate) fn with(
        email: &str,
        name: Option<&str>,
        password: &str,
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
        Ok(NewAccount {
            choice: None,
            email: normalize_email(email),
            name: name
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .map(str::to_owned),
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
        let mut body = json!({
            "email": self.email,
            "emailVerificationToken": token,
            "masterPasswordHash": self.login_hash.as_str(),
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
        });
        match &self.choice {
            Some(Choice::Code { proof_hash, wrap }) => {
                body["keykeeperRecoveryCodeProofHash"] = json!(proof_hash);
                body["keykeeperRecoveryCodeWrap"] = json!(wrap);
            }
            Some(Choice::Strict) => body["keykeeperStrict"] = true.into(),
            None => {}
        }
        body
    }
}

/// What a new account takes: an email, and a master password the rules take
/// for it (password_rules.rs; the leaked passwords' rule is asked separately,
/// as it needs the network). There's no hint (DESIGN.md, "No master password
/// hint (D64)").
pub(crate) fn check(email: &str, name: Option<&str>, password: &str) -> Result<()> {
    let email = normalize_email(email);
    let (local, domain) = email.split_once('@').unwrap_or_default();
    if local.is_empty() || domain.is_empty() || email.contains(char::is_whitespace) {
        return Err(Error::Refused("that isn't an email address"));
    }
    crate::password_rules::check(password, Some(email.as_str()), name)
        .map_err(Error::MasterPassword)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_account_needs_an_email_and_a_password_the_rules_take() {
        use crate::password_rules::Refusal;
        const GOOD: &str = "seven owls hum softly at dawn";
        assert!(check("ana@example.test", None, GOOD).is_ok());
        assert_eq!(
            check("ana@example.test", None, "owls hum softl"),
            Err(Error::MasterPassword(Refusal::Short))
        );
        // The rules have the email as it's kept, and the name.
        assert_eq!(
            check(
                " Maria.Lopez@Example.TEST",
                None,
                "maria lopez loves the sea"
            ),
            Err(Error::MasterPassword(Refusal::Email))
        );
        assert_eq!(
            check(
                "ana@example.test",
                Some("Quintavius Bellingham"),
                "quintaviusbellingham1"
            ),
            Err(Error::MasterPassword(Refusal::Guessable))
        );
        assert!(check("ana@example.test", None, "quintaviusbellingham1").is_ok());
        // An email first.
        assert_eq!(
            check("not an email", None, "owls"),
            Err(Error::Refused("that isn't an email address"))
        );
        assert!(check("@example.test", None, GOOD).is_err());
    }

    #[test]
    fn a_made_account_opens_with_its_own_password() {
        let account = NewAccount::make(
            " Ana@Example.TEST ",
            Some(" Ana "),
            "correct horse battery staple",
        )
        .unwrap();
        assert_eq!(account.email, "ana@example.test");
        assert_eq!(account.name.as_deref(), Some("Ana"));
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
        // No hint is sent, not even an empty one.
        assert_eq!(body.get("masterPasswordHint"), None);
    }
}
