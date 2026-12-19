//! Making an account (docs/core.md, "Making an account"), as upstream's apps
//! make one, so it opens anywhere: the master key from the master password
//! and the email (Argon2id at 64 MiB, 6 passes, 4 lanes: DESIGN.md, "Password
//! KDFs"), a new user key sealed with the stretched master key, a new RSA key
//! pair with its private key under the user key (upstream's SDK needs one), and
//! a new quantum-safe key pair (hybrid.rs), which organization keys are wrapped
//! to, its private form under the user key too (DESIGN.md in the meta repo,
//! "Quantum-safe encryption", "Keys"). The server gets the login hash, never
//! the password or a key that opens the vault.
//!
//! An invite or referral code typed with it (DESIGN.md in the meta repo,
//! "Perks, referral codes and the price lock") goes with the account as
//! `keykeeperCode`, only when one was typed. The server can check one first
//! (`CodeCheck`), and says what became of it once the account is made
//! (`CodeUsed`): the account is made either way. The words are the sign-up
//! screen's (app/lib/sign_in.dart).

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

/// The shortest master password a new account takes, as upstream's apps.
pub const SHORTEST: usize = 12;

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
    /// An invite or referral code typed with it, sent as `keykeeperCode`;
    /// none when nothing was typed (`with_code`).
    pub code: Option<String>,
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
        check(email, password, hint)?;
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
            code: None,
            hybrid_public_key: hybrid.public_key_base64(),
            hybrid_private_key: hybrid.seal_private_form(user_key),
        })
    }

    /// The same account, with the invite or referral code typed (without
    /// spaces at either end); a blank one is none.
    pub fn with_code(mut self, code: &str) -> NewAccount {
        let code = code.trim();
        self.code = (!code.is_empty()).then(|| code.to_owned());
        self
    }

    /// What upstream's `register/finish` takes, with the server's token for
    /// this email, and `keykeeperCode` only when a code was typed.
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
        });
        if let Some(code) = &self.code {
            body["keykeeperCode"] = json!(code);
        }
        body
    }
}

/// The perks a perk code can give: Premium or Families free for life, or a
/// price that never goes up.
const PERKS: [&str; 3] = ["premium", "families", "priceLock"];

/// What a server says of an invite or referral code before the account is
/// made (`Server::check_code`, `POST /api/keykeeper/codes/check`). Asking
/// counts and writes nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CodeCheck {
    /// A perk code, and its perk: "premium", "families", or "priceLock".
    Perk { perk: String, code: String },
    /// Someone's referral code: it notes who referred the new account, and
    /// gives nobody anything.
    Referral { code: String },
    /// Refused, in the server's one sentence ("That code has been used
    /// up.", "That code has been turned off.", "That code isn't valid.").
    Refused(String),
}

impl CodeCheck {
    /// The server's answer to a code it took, or none for one this app
    /// doesn't know (a perk it can't name, say).
    pub fn from_answer(answer: &Value) -> Option<CodeCheck> {
        let code = answer["code"].as_str().unwrap_or_default().to_owned();
        match answer["kind"].as_str()? {
            "perk" => {
                let perk = answer["perk"].as_str().filter(|p| PERKS.contains(p))?;
                Some(CodeCheck::Perk {
                    perk: perk.to_owned(),
                    code,
                })
            }
            "referral" => Some(CodeCheck::Referral { code }),
            _ => None,
        }
    }

    /// As the bridge answers it (`pb_check_code`): `kind` "perk" (with
    /// `perk` and `code`), "referral" (with `code`), or "refused" (with
    /// `message`).
    pub fn to_value(&self) -> Value {
        match self {
            CodeCheck::Perk { perk, code } => {
                json!({ "kind": "perk", "perk": perk, "code": code })
            }
            CodeCheck::Referral { code } => json!({ "kind": "referral", "code": code }),
            CodeCheck::Refused(message) => json!({ "kind": "refused", "message": message }),
        }
    }
}

/// What became of the code sent with a new account, as the server says in
/// its answer to `register/finish` (`keykeeperCode`). The account is made
/// either way.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CodeUsed {
    /// Used: "perk" or "referral".
    Applied(String),
    /// Not used, and why, in the server's words: a code used up while the
    /// form was open, say. Empty where the server gave none.
    Refused(String),
}

impl CodeUsed {
    /// `keykeeperCode` in the server's answer, or none where it doesn't say
    /// (no code was sent, or the server doesn't take codes).
    pub fn from_answer(answer: &Value) -> Option<CodeUsed> {
        let said = &answer["keykeeperCode"];
        if said["applied"].as_bool()? {
            Some(CodeUsed::Applied(
                said["kind"].as_str().unwrap_or_default().to_owned(),
            ))
        } else {
            Some(CodeUsed::Refused(
                said["message"].as_str().unwrap_or_default().to_owned(),
            ))
        }
    }

    /// As the bridge answers it (`pb_sign_up`'s `codeUsed`): `{applied:
    /// true, kind}` or `{applied: false, message}`.
    pub fn to_value(&self) -> Value {
        match self {
            CodeUsed::Applied(kind) => json!({ "applied": true, "kind": kind }),
            CodeUsed::Refused(message) => json!({ "applied": false, "message": message }),
        }
    }
}

/// What a new account takes: an email, a master password of 12 characters
/// or more, and a hint that isn't the master password.
fn check(email: &str, password: &str, hint: Option<&str>) -> Result<()> {
    let email = normalize_email(email);
    let (local, domain) = email.split_once('@').unwrap_or_default();
    if local.is_empty() || domain.is_empty() || email.contains(char::is_whitespace) {
        return Err(Error::Refused("that isn't an email address"));
    }
    if password.chars().count() < SHORTEST {
        return Err(Error::Refused(
            "a master password needs at least 12 characters",
        ));
    }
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
    fn a_new_account_needs_an_email_a_long_password_and_a_hint_that_isnt_it() {
        assert!(check("ana@example.test", "twelve chars", None).is_ok());
        assert!(check("ana@example.test", "eleven char", None).is_err());
        assert!(check("not an email", "long enough password", None).is_err());
        assert!(check("@example.test", "long enough password", None).is_err());
        assert!(check(
            "ana@example.test",
            "long enough password",
            Some("long enough password")
        )
        .is_err());
        assert!(check(
            "ana@example.test",
            "long enough password",
            Some("it's long enough password!")
        )
        .is_err());
        assert!(check(
            "ana@example.test",
            "Long Enough Password",
            Some("long enough PASSWORD ")
        )
        .is_err());
        assert!(check(
            "ana@example.test",
            "long enough password",
            Some("the usual")
        )
        .is_ok());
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
        // No code typed: the field isn't there at all.
        assert_eq!(account.code, None);
        assert!(body.get("keykeeperCode").is_none());
    }

    /// A new account's keys, quickly (PBKDF2 at its fewest passes), for
    /// what's sent with them.
    fn quick_account() -> NewAccount {
        NewAccount::with(
            "ana@example.test",
            None,
            "correct horse battery staple",
            None,
            &Kdf::Pbkdf2 {
                iterations: 600_000,
            },
            &SymmetricKey::generate(),
            &PrivateKey::generate().unwrap(),
            None,
        )
        .unwrap()
    }

    #[test]
    fn a_code_goes_with_the_account_only_when_one_was_typed() {
        let typed = quick_account().with_code("  family ");
        assert_eq!(typed.code.as_deref(), Some("family"));
        let body = typed.finish_body("token");
        assert_eq!(body["keykeeperCode"], "family");
        // Everything else is as without one.
        assert_eq!(body["emailVerificationToken"], "token");
        assert_eq!(body["kdf"], 0);

        for blank in ["", "   ", "\t\n"] {
            let account = quick_account().with_code(blank);
            assert_eq!(account.code, None, "{blank:?}");
            assert!(account.finish_body("token").get("keykeeperCode").is_none());
        }
        // A blank code after one takes it away.
        let changed = quick_account().with_code("FAMILY").with_code(" ");
        assert_eq!(changed.code, None);
    }

    #[test]
    fn reads_what_the_server_says_of_a_code_before_the_account_is_made() {
        let read = |v: Value| CodeCheck::from_answer(&v);
        for perk in ["premium", "families", "priceLock"] {
            assert_eq!(
                read(json!({ "kind": "perk", "perk": perk, "code": "FAMILY" })),
                Some(CodeCheck::Perk {
                    perk: perk.into(),
                    code: "FAMILY".into()
                })
            );
        }
        assert_eq!(
            read(json!({ "kind": "referral", "code": "ABCD2345", "more": true })),
            Some(CodeCheck::Referral {
                code: "ABCD2345".into()
            })
        );
        // What this app can't name is nothing to say.
        for unknown in [
            json!({ "kind": "perk", "perk": "business", "code": "BIZ" }),
            json!({ "kind": "perk", "code": "FAMILY" }),
            json!({ "kind": "gift", "code": "FAMILY" }),
            json!({ "code": "FAMILY" }),
            json!("perk"),
            Value::Null,
        ] {
            assert_eq!(read(unknown.clone()), None, "{unknown}");
        }
        assert_eq!(
            CodeCheck::Perk {
                perk: "families".into(),
                code: "FAMILY".into()
            }
            .to_value(),
            json!({ "kind": "perk", "perk": "families", "code": "FAMILY" })
        );
        assert_eq!(
            CodeCheck::Referral {
                code: "ABCD2345".into()
            }
            .to_value(),
            json!({ "kind": "referral", "code": "ABCD2345" })
        );
        assert_eq!(
            CodeCheck::Refused("That code has been used up.".into()).to_value(),
            json!({ "kind": "refused", "message": "That code has been used up." })
        );
    }

    #[test]
    fn reads_what_became_of_the_code_once_the_account_is_made() {
        let read = |v: Value| CodeUsed::from_answer(&v);
        assert_eq!(
            read(
                json!({ "object": "register", "keykeeperCode": { "applied": true, "kind": "perk" } })
            ),
            Some(CodeUsed::Applied("perk".into()))
        );
        assert_eq!(
            read(json!({ "keykeeperCode": { "applied": true, "kind": "referral" } })),
            Some(CodeUsed::Applied("referral".into()))
        );
        assert_eq!(
            read(json!({ "keykeeperCode": {
                "applied": false, "message": "That code has been used up.",
            } })),
            Some(CodeUsed::Refused("That code has been used up.".into()))
        );
        assert_eq!(
            read(json!({ "keykeeperCode": { "applied": false } })),
            Some(CodeUsed::Refused(String::new()))
        );
        // No word about a code: none was sent, or the server doesn't take them.
        for none in [
            json!({ "object": "register" }),
            json!({ "keykeeperCode": null }),
            json!({ "keykeeperCode": { "applied": "false" } }),
            json!({ "keykeeperCode": "used" }),
            json!({ "captchaBypassToken": "" }),
            Value::Null,
            json!("token"),
        ] {
            assert_eq!(read(none.clone()), None, "{none}");
        }
        assert_eq!(
            CodeUsed::Applied("perk".into()).to_value(),
            json!({ "applied": true, "kind": "perk" })
        );
        assert_eq!(
            CodeUsed::Refused("That code has been turned off.".into()).to_value(),
            json!({ "applied": false, "message": "That code has been turned off." })
        );
    }
}
