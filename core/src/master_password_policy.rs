//! An organization's master password policy (upstream's policy type 1), on
//! top of PassBundle's own rules, which come first (DESIGN.md in the meta
//! repo, "Master password rules (D47.3)", R8: "Organizations' policies add
//! to these and never lower them"). From the sync, each enabled policy of an
//! organization the person is in, combined as upstream combines them, the
//! strictest of each rule; or from a token answer's `MasterPasswordPolicy`
//! (the end of a recovery: "Settled in the web build"), which the server has
//! combined already. Each rule is checked as upstream checks it: the length
//! in UTF-16 code units, zxcvbn's score with the email's parts as its user
//! inputs, a letter that changes with case for upper and lower case, ASCII
//! digits, and upstream's eight symbols. One problem is said at a time where
//! a new master password is typed.
//!
//! It binds everyone in the organization, its owners too, and someone who
//! accepted its invitation and waits to be let in, as in the web vault: the
//! server lists those organizations in `organizationsNew` and `policiesNew`,
//! and an older one sends only the ones that let the person in.
//!
//! With upstream's "enforce on sign-in" (`enforceOnLogin`), the master
//! password someone signs in or unlocks with is held to it too: a weak one
//! still opens the vault, and `line` is what the app says as it asks for a
//! new one (DESIGN.md, "Business rules in our apps").

use std::fmt;

use crate::{Error, Result};
use serde_json::Value;

/// Where an account keeps that its master password doesn't meet the policy
/// (`App::hold_to_policy`): only which of the account's keys that was for
/// (`pin::made_for`), so a new master password set anywhere ends it. Never
/// anything of the password, nor what it was missing.
pub const WEAK: &str = "weak-master-password";

#[derive(Default, Debug, PartialEq, Eq)]
pub struct MasterPasswordPolicy {
    length: u64,
    complexity: u64,
    upper: bool,
    lower: bool,
    numbers: bool,
    special: bool,
    /// Held to at sign-in and unlock too, not only when it's changed.
    enforced: bool,
}

/// What the rules look at in a master password that was typed to get in,
/// kept in memory only until the vault's next sync has the policy: its
/// length and strength and the kinds of characters in it, never the
/// password.
#[derive(Clone, Copy)]
pub struct Measured {
    length: u64,
    score: u64,
    upper: bool,
    lower: bool,
    numbers: bool,
    special: bool,
}

/// Said without what it holds.
impl fmt::Debug for Measured {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Measured")
    }
}

impl Measured {
    /// Upstream counts JavaScript string units and tests for a change under
    /// case conversion. Its symbols are a specific set of eight.
    pub fn of(password: &str, email: &str) -> Self {
        let parts: Vec<_> = email
            .split(|c: char| !c.is_alphanumeric())
            .filter(|s| !s.is_empty())
            .collect();
        Self {
            length: password.encode_utf16().count() as u64,
            score: u64::from(u8::from(zxcvbn::zxcvbn(password, &parts).score())),
            upper: password.chars().any(|c| c.to_lowercase().ne([c])),
            lower: password.chars().any(|c| c.to_uppercase().ne([c])),
            numbers: password.bytes().any(|b| b.is_ascii_digit()),
            special: password.contains(['!', '@', '#', '$', '%', '^', '&', '*']),
        }
    }
}

/// One thing a policy asks of a master password.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Rule {
    Length(u64),
    Stronger,
    Upper,
    Lower,
    Number,
    Symbol,
}

impl Rule {
    /// As `check` refuses a new master password without it.
    fn refusal(self) -> String {
        match self {
            Rule::Stronger => "Your organization requires a stronger master password. Try adding more unrelated words.".into(),
            rule => format!("Your organization requires {}.", rule.thing()),
        }
    }

    fn thing(self) -> String {
        match self {
            Rule::Length(n) => format!("at least {n} characters"),
            Rule::Stronger => "to be harder to guess".into(),
            Rule::Upper => "an uppercase letter".into(),
            Rule::Lower => "a lowercase letter".into(),
            Rule::Number => "a number".into(),
            Rule::Symbol => "one of these symbols ! @ # $ % ^ & *".into(),
        }
    }
}

/// "a", "a and b", or "a, b, and c".
fn listed(things: &[String]) -> String {
    match things {
        [] => String::new(),
        [one] => one.clone(),
        [a, b] => format!("{a} and {b}"),
        [first @ .., last] => format!("{}, and {last}", first.join(", ")),
    }
}

impl MasterPasswordPolicy {
    pub fn from_sync(sync: &Value) -> Self {
        let mut combined = Self::default();
        for (_, policy) in Self::of_each(sync) {
            combined.stricter(&policy);
        }
        combined
    }

    pub fn from_token(answer: &Value) -> Self {
        Self::from_data(&answer["MasterPasswordPolicy"])
    }

    /// Each organization's that has one, with the organization's name.
    fn of_each(sync: &Value) -> Vec<(&str, Self)> {
        let profile = &sync["profile"];
        let organizations = profile["organizationsNew"]
            .as_array()
            .or_else(|| profile["organizations"].as_array());
        let policies = sync["policiesNew"]
            .as_array()
            .or_else(|| sync["policies"].as_array());
        policies
            .into_iter()
            .flatten()
            .filter(|p| p["type"] == 1 && p["enabled"] == true)
            .filter_map(|p| {
                let name = match organizations {
                    Some(list) => list
                        .iter()
                        .find(|o| o["id"].is_string() && o["id"] == p["organizationId"])?["name"]
                        .as_str(),
                    None => None,
                };
                Some((
                    name.filter(|n| !n.trim().is_empty())
                        .unwrap_or("Your organization"),
                    Self::from_data(&p["data"]),
                ))
            })
            .collect()
    }

    fn from_data(data: &Value) -> Self {
        let field = |camel: &str, pascal: &str| data.get(camel).unwrap_or(&data[pascal]);
        let number = |camel, pascal| field(camel, pascal).as_u64().unwrap_or_default();
        Self {
            length: number("minLength", "MinLength"),
            complexity: number("minComplexity", "MinComplexity"),
            upper: field("requireUpper", "RequireUpper") == true,
            lower: field("requireLower", "RequireLower") == true,
            numbers: field("requireNumbers", "RequireNumbers") == true,
            special: field("requireSpecial", "RequireSpecial") == true,
            enforced: field("enforceOnLogin", "EnforceOnLogin") == true,
        }
    }

    /// The strictest of each rule, and held to at sign-in if either is, as
    /// upstream combines them.
    fn stricter(&mut self, other: &Self) {
        self.length = self.length.max(other.length);
        self.complexity = self.complexity.max(other.complexity);
        self.upper |= other.upper;
        self.lower |= other.lower;
        self.numbers |= other.numbers;
        self.special |= other.special;
        self.enforced |= other.enforced;
    }

    /// What it asks that `measured` doesn't have, or everything it asks.
    fn asks(&self, measured: Option<&Measured>) -> Vec<Rule> {
        let without = |has: fn(&Measured) -> bool| !measured.is_some_and(has);
        let mut rules = Vec::new();
        if self.length > 0 && measured.is_none_or(|m| m.length < self.length) {
            rules.push(Rule::Length(self.length));
        }
        if self.complexity > 0 && measured.is_none_or(|m| m.score < self.complexity) {
            rules.push(Rule::Stronger);
        }
        for (asked, has, rule) in [
            (
                self.upper,
                (|m| m.upper) as fn(&Measured) -> bool,
                Rule::Upper,
            ),
            (self.lower, |m| m.lower, Rule::Lower),
            (self.numbers, |m| m.numbers, Rule::Number),
            (self.special, |m| m.special, Rule::Symbol),
        ] {
            if asked && without(has) {
                rules.push(rule);
            }
        }
        rules
    }

    pub fn check(&self, password: &str, email: &str) -> Result<()> {
        match self.asks(Some(&Measured::of(password, email))).first() {
            Some(rule) => Err(Error::Recovery(rule.refusal())),
            None => Ok(()),
        }
    }

    /// Whether an organization holds the master password typed to get in to
    /// its policy.
    pub fn enforced(sync: &Value) -> bool {
        Self::from_sync(sync).enforced
    }

    /// Why a master password that opened the vault has to be changed, naming
    /// each organization that asks and what's missing; None when nothing
    /// does. Without `measured` (a PIN or biometrics opened the vault, and
    /// the master password typed here before didn't meet it), everything
    /// they ask.
    pub fn line(sync: &Value, measured: Option<&Measured>) -> Option<String> {
        let each = Self::of_each(sync);
        let all = Self::from_sync(sync);
        let mut rules = all.asks(measured);
        if !all.enforced || rules.is_empty() {
            return None;
        }
        let mut names: Vec<String> = Vec::new();
        for (name, policy) in &each {
            if !policy.asks(measured).is_empty() && !names.iter().any(|n| n == name) {
                names.push((*name).to_owned());
            }
        }
        // Last, as its words don't go in the middle of a list.
        rules.sort_by_key(|rule| *rule == Rule::Stronger);
        let things: Vec<String> = rules.into_iter().map(Rule::thing).collect();
        Some(format!(
            "{} {} more of your master password{} needs {}. Set a new one before you go on.",
            listed(&names),
            if names.len() == 1 { "asks" } else { "ask" },
            if measured.is_some() {
                ": it"
            } else {
                ". A new one"
            },
            listed(&things),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn strictest_of_each_matches_the_token() {
        let p = MasterPasswordPolicy::from_sync(
            &json!({"profile":{"organizations":[{"id":"a"},{"id":"b"}]},"policies":[
                {"organizationId":"a","type":1,"enabled":true,"data":{"minLength":30,"minComplexity":2,"requireUpper":true,"requireNumbers":true}},
                {"organizationId":"b","type":1,"enabled":true,"data":{"minLength":20,"minComplexity":4,"requireLower":true,"requireSpecial":true}},
                {"organizationId":"c","type":1,"enabled":true,"data":{"minLength":70}},
                {"organizationId":"b","type":1,"enabled":false,"data":{"minLength":80}},
                {"organizationId":"b","type":2,"enabled":true,"data":{"minLength":90}}
            ]}),
        );
        assert_eq!(
            p,
            MasterPasswordPolicy::from_token(
                &json!({"MasterPasswordPolicy":{"MinLength":30,"MinComplexity":4,"RequireLower":true,"RequireUpper":true,"RequireNumbers":true,"RequireSpecial":true}})
            )
        );
        assert_eq!(p.length, 30);
        assert_eq!(p.complexity, 4);
        assert!(p.upper && p.lower && p.special && p.numbers);
    }
    #[test]
    fn one_problem_at_a_time() {
        let mut p = MasterPasswordPolicy {
            length: 6,
            upper: true,
            lower: true,
            numbers: true,
            special: true,
            ..Default::default()
        };
        for (typed, words) in [
            ("a", "6 characters"),
            ("abcdef", "uppercase"),
            ("ABCDEF", "lowercase"),
            ("Abcdef", "number"),
            ("Abcde1?", "symbols"),
        ] {
            assert!(p.check(typed, "").unwrap_err().to_string().contains(words));
        }
        for c in "!@#$%^&*".chars() {
            p.check(&format!("Äbcde1{c}"), "").unwrap();
        }
        p.complexity = 4;
        assert!(p
            .check("Password1!", "a@example.test")
            .unwrap_err()
            .to_string()
            .contains("stronger"));
        p.check("Six purple marsupials shared 34 violins!", "a@example.test")
            .unwrap();
    }

    /// Two organizations' policies, one of them still to let the person in,
    /// as the server's `policiesNew` and `organizationsNew` have them.
    fn two(first: Value, second: Value) -> Value {
        json!({
            "profile": {
                "organizations": [{ "id": "a", "name": "Acme Dental" }],
                "organizationsNew": [
                    { "id": "a", "name": "Acme Dental" },
                    { "id": "b", "name": "Bright Books" },
                ],
            },
            "policies": [{ "organizationId": "a", "type": 1, "enabled": true, "data": first }],
            "policiesNew": [
                { "organizationId": "a", "type": 1, "enabled": true, "data": first },
                { "organizationId": "b", "type": 1, "enabled": true, "data": second },
            ],
        })
    }
    fn line(sync: &Value, typed: &str) -> Option<String> {
        MasterPasswordPolicy::line(sync, Some(&Measured::of(typed, "ana@example.test")))
    }

    #[test]
    fn someone_waiting_to_be_let_in_is_bound_as_in_the_web_vault() {
        let sync = two(json!({ "minLength": 14 }), json!({ "minLength": 20 }));
        assert_eq!(MasterPasswordPolicy::from_sync(&sync).length, 20);
        // An older server lists only the organizations that let them in.
        let mut older = sync;
        older["profile"]
            .as_object_mut()
            .unwrap()
            .remove("organizationsNew");
        older.as_object_mut().unwrap().remove("policiesNew");
        assert_eq!(MasterPasswordPolicy::from_sync(&older).length, 14);
    }

    #[test]
    fn a_typed_master_password_is_held_only_to_a_policy_enforced_at_sign_in() {
        let sync = two(
            json!({ "minLength": 14, "enforceOnLogin": false }),
            json!({}),
        );
        assert!(!MasterPasswordPolicy::enforced(&sync));
        assert_eq!(line(&sync, "short"), None);
        let sync = two(
            json!({ "minLength": 14, "enforceOnLogin": true }),
            json!({}),
        );
        assert!(MasterPasswordPolicy::enforced(&sync));
        assert_eq!(
            line(&sync, "short").unwrap(),
            "Acme Dental asks more of your master password: it needs at least 14 characters. \
             Set a new one before you go on."
        );
        assert_eq!(line(&sync, "fourteen chars"), None);
        // Enforced, and asking nothing.
        let nothing = two(json!({ "enforceOnLogin": true }), json!({}));
        assert_eq!(line(&nothing, "short"), None);
        assert_eq!(MasterPasswordPolicy::line(&nothing, None), None);
    }

    #[test]
    fn it_names_who_asks_and_says_all_thats_missing() {
        // The strictest of each, and enforced for all once one enforces it,
        // as upstream combines them; only the one it doesn't meet is named.
        let sync = two(
            json!({ "minLength": 14, "requireNumbers": true }),
            json!({ "minLength": 8, "requireUpper": true, "enforceOnLogin": true }),
        );
        assert_eq!(
            line(&sync, "no numbers or capitals").unwrap(),
            "Acme Dental and Bright Books ask more of your master password: it needs an \
             uppercase letter and a number. Set a new one before you go on."
        );
        assert_eq!(
            line(&sync, "Capitals but no digits").unwrap(),
            "Acme Dental asks more of your master password: it needs a number. Set a new one \
             before you go on."
        );
        assert_eq!(line(&sync, "Capitals and 1 digit"), None);
        // Strength is said last, and everything they ask when what was typed
        // isn't known.
        let all = json!({
            "minLength": 14, "minComplexity": 4, "requireUpper": true, "requireLower": true,
            "requireNumbers": true, "requireSpecial": true, "enforceOnLogin": true,
        });
        assert_eq!(
            MasterPasswordPolicy::line(&two(all.clone(), json!({})), None).unwrap(),
            "Acme Dental asks more of your master password. A new one needs at least 14 \
             characters, an uppercase letter, a lowercase letter, a number, one of these symbols \
             ! @ # $ % ^ & *, and to be harder to guess. Set a new one before you go on."
        );
        assert_eq!(
            line(&two(all, json!({})), "Password123!!!").unwrap(),
            "Acme Dental asks more of your master password: it needs to be harder to guess. \
             Set a new one before you go on."
        );
    }

    #[test]
    fn the_measure_never_prints() {
        assert_eq!(format!("{:?}", Measured::of("Secret1!", "")), "Measured");
    }
}
