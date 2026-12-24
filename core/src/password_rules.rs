//! The master password rules for an account (DESIGN.md in the meta repo,
//! "Master password rules (D47.3)"): the same wherever the apps set one. The
//! web clients check the same examples and verdicts (passbundle-clients,
//! master-password-rules.ts), from
//! tests/vectors/master-password-rules-v1.json, a copy of the meta repo's. A
//! local vault's master password has rules of its own (local/password.rs).
//!
//! Refused in this order, and only the first problem is said: broken text and
//! characters Unicode hasn't assigned, as for a local vault; fewer than 15 or
//! more than 256 characters (code points, in NFC); the account's email, the
//! part before its @ when that has 4 characters or more, or the word
//! "passbundle" in it, compared in lower case with spaces, hyphens, dots, and
//! underscores taken out of both; and zxcvbn's score under 4, with the email,
//! its parts, the word, and the account's name as zxcvbn's user inputs. The
//! last rule, a password in a list of leaked passwords, needs the network
//! (pwned_passwords.rs).
//!
//! No composition rules: no digits, capitals, or symbols are asked for, and
//! spaces count like any character. The server never sees the master
//! password, so it can check none of this: these keep people from a weak
//! choice in our apps, not someone set on making one.

use std::fmt;

use icu_normalizer::ComposingNormalizerBorrowed;
use icu_properties::{props::GeneralCategory, CodePointMapData};
use zeroize::Zeroizing;

/// The fewest characters a master password has: code points in NFC.
pub const FEWEST: usize = 15;

/// The most.
pub const MOST: usize = 256;

/// The part of the email before its @ is compared only when it has this many
/// characters or more, once the separators are out.
const LOCAL_PART_FEWEST: usize = 4;

/// The word a master password can't have in it.
const WORD: &str = "passbundle";

/// Taken out of the password and the email before they're compared.
const SEPARATORS: [char; 4] = [' ', '-', '.', '_'];

/// The least zxcvbn score a master password has.
const LEAST_SCORE: u8 = 4;

/// How many characters zxcvbn reads: its own limit in this crate, said here so
/// the web clients, whose zxcvbn reads everything, can read the same.
const ZXCVBN_READS: usize = 100;

/// A part of the email or the name counts as a user input for zxcvbn with
/// this many characters or more.
const PART_FEWEST: usize = 3;

/// The guide above the fields wherever a master password is set, word for
/// word.
pub const GUIDE: &str = "Long beats complicated. Write a sentence or phrase only you would think of, at least 15 characters. Spaces are fine. We can't reset it, so make it one you'll remember.";

/// What the vault says when a master password that couldn't be checked when it
/// was set turns out to be in a list of leaked passwords.
pub const LEAKED_LATER: &str = "Your master password is in a list of leaked passwords. Change it.";

/// Why a master password can't be set: only the first that's true.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Broken text: U+0000, or U+FFFD, which broken text becomes on its way
    /// here (an unpaired surrogate, or bytes that aren't UTF-8).
    NotText,
    /// A code point Unicode hasn't assigned, noncharacters included.
    Unassigned,
    /// Fewer than 15 characters.
    Short,
    /// More than 256.
    Long,
    /// The account's email, or the part before its @.
    Email,
    /// The word "passbundle".
    Word,
    /// zxcvbn's score under 4.
    Guessable,
    /// In Have I Been Pwned's Pwned Passwords (pwned_passwords.rs).
    Leaked,
}

impl Refusal {
    /// What's said, under the master password's field.
    pub fn words(self) -> &'static str {
        match self {
            Refusal::NotText => "This password has a character that can't be used. Type it again.",
            Refusal::Unassigned => {
                "This password has a character PassBundle doesn't know yet. Use another."
            }
            Refusal::Short => "Use at least 15 characters.",
            Refusal::Long => "That's longer than 256 characters.",
            Refusal::Email => "Leave your email address out of it.",
            Refusal::Word => "Leave the word PassBundle out of it.",
            Refusal::Guessable => {
                "That's too easy to guess. Try a longer sentence that only you would write."
            }
            Refusal::Leaked => "That password is in a list of leaked passwords. Pick another.",
        }
    }

    /// Its name in the vectors, and for the screens.
    pub fn name(self) -> &'static str {
        match self {
            Refusal::NotText => "notText",
            Refusal::Unassigned => "unassigned",
            Refusal::Short => "short",
            Refusal::Long => "long",
            Refusal::Email => "email",
            Refusal::Word => "word",
            Refusal::Guessable => "guessable",
            Refusal::Leaked => "leaked",
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.words())
    }
}

/// Whether `password` can be the master password of the account with this
/// email and name (either may be unknown), by every rule but the leaked
/// passwords' one: the first problem, if there's one. Nothing is kept.
pub fn check(password: &str, email: Option<&str>, name: Option<&str>) -> Result<(), Refusal> {
    if password.contains(['\0', '\u{fffd}']) {
        return Err(Refusal::NotText);
    }
    if password.chars().any(is_unassigned) {
        return Err(Refusal::Unassigned);
    }
    let nfc = nfc(password);
    let characters = nfc.chars().count();
    if characters < FEWEST {
        return Err(Refusal::Short);
    }
    if characters > MOST {
        return Err(Refusal::Long);
    }
    let compared = bare(&nfc);
    let email = email
        .map(|e| e.trim().to_lowercase())
        .filter(|e| !e.is_empty());
    if let Some(email) = &email {
        let local = bare(
            email
                .split_once('@')
                .map_or(email.as_str(), |(local, _)| local),
        );
        // An email of separators alone compares as nothing, which every
        // password would contain: it's no rule then.
        let whole = bare(email);
        if (!whole.is_empty() && compared.contains(whole.as_str()))
            || (local.chars().count() >= LOCAL_PART_FEWEST && compared.contains(local.as_str()))
        {
            return Err(Refusal::Email);
        }
    }
    if compared.contains(WORD) {
        return Err(Refusal::Word);
    }
    let inputs = user_inputs(email.as_deref(), name);
    let inputs: Vec<&str> = inputs.iter().map(String::as_str).collect();
    let read: Zeroizing<String> = Zeroizing::new(nfc.chars().take(ZXCVBN_READS).collect());
    if u8::from(zxcvbn::zxcvbn(&read, &inputs).score()) < LEAST_SCORE {
        return Err(Refusal::Guessable);
    }
    Ok(())
}

/// How many characters a password has, as the rules count them: code points,
/// in NFC.
pub fn characters(password: &str) -> usize {
    nfc(password).chars().count()
}

/// zxcvbn's user inputs for an account, in this order and each once (its
/// first place): the email (trimmed, in lower case), each part of it, the
/// word, the name (the same), and each part of it. A part is a run of
/// letters and digits of 3 characters or more.
pub fn user_inputs(email: Option<&str>, name: Option<&str>) -> Vec<String> {
    fn add(inputs: &mut Vec<String>, input: &str) {
        if !input.is_empty() && !inputs.iter().any(|i| i == input) {
            inputs.push(input.to_owned());
        }
    }
    fn add_with_parts(inputs: &mut Vec<String>, text: Option<&str>) {
        let Some(text) = text.map(|t| t.trim().to_lowercase()) else {
            return;
        };
        add(inputs, &text);
        for part in text
            .split(|c: char| !c.is_alphanumeric())
            .filter(|p| p.chars().count() >= PART_FEWEST)
        {
            add(inputs, part);
        }
    }
    let mut inputs = Vec::new();
    add_with_parts(&mut inputs, email);
    add(&mut inputs, WORD);
    add_with_parts(&mut inputs, name);
    inputs
}

/// How many suggestions are made before giving up: one the rules turn down
/// for an account is rare (a word the email is in), so this many in a row
/// means the email or name rules out nearly every word.
const SUGGESTION_TRIES: usize = 100;

/// What the screen says when no suggestion was found (`suggest`).
pub const SUGGESTION_FAILED: &str =
    "PassBundle couldn't suggest one for this email. Check the email, or type a sentence of your own.";

/// A master password to suggest ("Suggest one", never already in the field):
/// six random words from the generator's list (EFF's long list, 77.5 bits),
/// between hyphens, as a local vault's suggestion is, made again until the
/// rules take it for this account; None after `SUGGESTION_TRIES` the rules
/// turned down, so it always comes back.
pub fn suggest(email: Option<&str>, name: Option<&str>) -> Option<Zeroizing<String>> {
    let options = crate::generator::Options {
        kind: crate::generator::Kind::Passphrase,
        words: 6,
        separator: "-".to_owned(),
        capitalize: false,
        include_number: false,
        ..crate::generator::Options::default()
    };
    (0..SUGGESTION_TRIES).find_map(|_| {
        let suggested = crate::generator::passphrase(&options).expect("six words always make one");
        check(&suggested, email, name).is_ok().then_some(suggested)
    })
}

/// The password in NFC, written where there's room from the start for the
/// most NFC can make (three times as long), so it's never moved to a larger
/// buffer that would leave a copy, and wiped when dropped.
fn nfc(password: &str) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(password.len().saturating_mul(3)));
    let _ = ComposingNormalizerBorrowed::new_nfc().normalize_to(password, &mut *out);
    out
}

/// Text as the email and the word are compared with it: in lower case, with
/// the separators taken out. Wiped when dropped.
fn bare(text: &str) -> Zeroizing<String> {
    Zeroizing::new(
        text.to_lowercase()
            .chars()
            .filter(|c| !SEPARATORS.contains(c))
            .collect(),
    )
}

/// Whether Unicode has no character here, as of the version of its data
/// PassBundle has, noncharacters included (as for a local vault).
fn is_unassigned(c: char) -> bool {
    CodePointMapData::<GeneralCategory>::new().get(c) == GeneralCategory::Unassigned
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use super::*;

    fn vectors() -> Value {
        serde_json::from_str(include_str!(
            "../tests/vectors/master-password-rules-v1.json"
        ))
        .unwrap()
    }

    /// A case's password: as JSON has it, or from UTF-16 code units, an
    /// unpaired surrogate reaching the core as U+FFFD, as it does from Dart.
    fn password(case: &Value) -> String {
        match case["passwordUtf16"].as_array() {
            Some(units) => String::from_utf16_lossy(
                &units
                    .iter()
                    .map(|u| u16::from_str_radix(u.as_str().unwrap(), 16).unwrap())
                    .collect::<Vec<u16>>(),
            ),
            None => case["password"].as_str().unwrap().to_owned(),
        }
    }

    #[test]
    fn every_case_gets_its_verdict_and_its_count() {
        let v = vectors();
        let cases = v["cases"].as_array().unwrap();
        assert!(cases.len() > 40);
        for case in cases {
            let typed = password(case);
            let verdict = match check(&typed, case["email"].as_str(), case["name"].as_str()) {
                Ok(()) => "ok",
                Err(why) => why.name(),
            };
            assert_eq!(verdict, case["verdict"], "{}", case["why"]);
            if let Some(count) = case["characters"].as_u64() {
                assert_eq!(characters(&typed) as u64, count, "{}", case["why"]);
            }
        }
    }

    #[test]
    fn zxcvbns_user_inputs_are_the_vectors() {
        let v = vectors();
        for case in v["userInputs"].as_array().unwrap() {
            let inputs = user_inputs(case["email"].as_str(), case["name"].as_str());
            let expected: Vec<&str> = case["inputs"]
                .as_array()
                .unwrap()
                .iter()
                .map(|i| i.as_str().unwrap())
                .collect();
            assert_eq!(inputs, expected, "{}", case["why"]);
        }
    }

    #[test]
    fn the_rules_numbers_are_the_vectors() {
        let v = vectors();
        assert_eq!(v["fewest"], FEWEST);
        assert_eq!(v["most"], MOST);
        assert_eq!(v["localPartFewest"], LOCAL_PART_FEWEST);
        assert_eq!(v["separators"], SEPARATORS.iter().collect::<String>());
        assert_eq!(v["word"], WORD);
        assert_eq!(v["leastScore"], LEAST_SCORE);
        assert_eq!(v["zxcvbnReads"], ZXCVBN_READS);
    }

    #[test]
    fn what_each_refusal_and_the_guide_say_are_the_designs_words() {
        let v = vectors();
        let messages = &v["messages"];
        for why in [
            Refusal::NotText,
            Refusal::Unassigned,
            Refusal::Short,
            Refusal::Long,
            Refusal::Email,
            Refusal::Word,
            Refusal::Guessable,
            Refusal::Leaked,
        ] {
            assert_eq!(why.words(), messages[why.name()], "{}", why.name());
            assert_eq!(why.to_string(), why.words());
        }
        assert_eq!(LEAKED_LATER, messages["leakedLater"]);
        assert_eq!(GUIDE, v["guide"]);
    }

    #[test]
    fn a_suggestion_is_six_words_the_rules_take_for_the_account() {
        // "able" is in many of the list's words, so suggestions with it
        // come up, and are made again: none has the email's part in it.
        let (email, name) = (Some("able@example.test"), Some("Ana Lopez"));
        for _ in 0..100 {
            let suggested = suggest(email, name).expect("the rules take some");
            assert!(
                check(&suggested, email, name).is_ok(),
                "{}",
                suggested.as_str()
            );
            assert!(!suggested.contains("able"), "{}", suggested.as_str());
            // Four of the list's words have a hyphen of their own.
            let parts = suggested.split('-').count();
            assert!((6..=12).contains(&parts), "{}", suggested.as_str());
            assert!(suggested
                .chars()
                .all(|c| c.is_ascii_lowercase() || c == '-'));
        }
    }

    #[test]
    fn an_email_of_separators_alone_rules_nothing_out_and_a_suggestion_comes_back() {
        const GOOD: &str = "seven owls hum softly at dawn";
        for email in ["", ".", "-", "_", " ", "._- ", "..@..", "ana@example.test"] {
            assert_eq!(check(GOOD, Some(email), None), Ok(()), "{email:?}");
            let started = std::time::Instant::now();
            let suggested = suggest(Some(email), None).expect("a suggestion");
            assert!(
                started.elapsed() < std::time::Duration::from_secs(5),
                "{email:?}"
            );
            assert_eq!(check(&suggested, Some(email), None), Ok(()), "{email:?}");
        }
        // An unfinished email of one letter rules out every password with it
        // (the whole email always counts): the suggestion still comes back at
        // once, a rare one without the letter or none for the screen to say so.
        let started = std::time::Instant::now();
        if let Some(suggested) = suggest(Some("a"), None) {
            assert!(!suggested.contains('a'), "{}", suggested.as_str());
        }
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        // The email's own words still count.
        assert_eq!(
            check(
                "maria.lopez loves the sea",
                Some("maria.lopez@example.test"),
                None
            ),
            Err(Refusal::Email)
        );
    }
}
