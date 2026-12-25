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
//! digits, and upstream's eight symbols. One problem is said at a time.

use crate::{Error, Result};
use serde_json::Value;

#[derive(Default, Debug, PartialEq, Eq)]
pub struct MasterPasswordPolicy {
    length: u64,
    complexity: u64,
    upper: bool,
    lower: bool,
    numbers: bool,
    special: bool,
}

impl MasterPasswordPolicy {
    pub fn from_sync(sync: &Value) -> Self {
        let mut combined = Self::default();
        for policy in sync["policies"].as_array().into_iter().flatten() {
            if policy["type"] != 1 || policy["enabled"] != true {
                continue;
            }
            if let Some(orgs) = sync["profile"]["organizations"].as_array() {
                if !orgs
                    .iter()
                    .any(|o| o["id"].is_string() && o["id"] == policy["organizationId"])
                {
                    continue;
                }
            }
            combined.include(&policy["data"]);
        }
        combined
    }

    pub fn from_token(answer: &Value) -> Self {
        let mut policy = Self::default();
        policy.include(&answer["MasterPasswordPolicy"]);
        policy
    }

    fn include(&mut self, data: &Value) {
        let field = |camel: &str, pascal: &str| data.get(camel).unwrap_or(&data[pascal]);
        self.length = self
            .length
            .max(field("minLength", "MinLength").as_u64().unwrap_or_default());
        self.complexity = self.complexity.max(
            field("minComplexity", "MinComplexity")
                .as_u64()
                .unwrap_or_default(),
        );
        self.upper |= field("requireUpper", "RequireUpper") == true;
        self.lower |= field("requireLower", "RequireLower") == true;
        self.numbers |= field("requireNumbers", "RequireNumbers") == true;
        self.special |= field("requireSpecial", "RequireSpecial") == true;
    }

    pub fn check(&self, password: &str, email: &str) -> Result<()> {
        // Upstream counts JavaScript string units and tests for a change
        // under case conversion. Its symbols are a specific set of eight.
        if (password.encode_utf16().count() as u64) < self.length {
            return Err(Error::Recovery(format!(
                "Your organization requires at least {} characters.",
                self.length
            )));
        }
        if self.complexity > 0 {
            let parts: Vec<_> = email
                .split(|c: char| !c.is_alphanumeric())
                .filter(|s| !s.is_empty())
                .collect();
            if u64::from(u8::from(zxcvbn::zxcvbn(password, &parts).score())) < self.complexity {
                return Err(Error::Recovery("Your organization requires a stronger master password. Try adding more unrelated words.".into()));
            }
        }
        let missing = if self.upper && !password.chars().any(|c| c.to_lowercase().ne([c])) {
            "an uppercase letter"
        } else if self.lower && !password.chars().any(|c| c.to_uppercase().ne([c])) {
            "a lowercase letter"
        } else if self.numbers && !password.bytes().any(|b| b.is_ascii_digit()) {
            "a number"
        } else if self.special && !password.contains(['!', '@', '#', '$', '%', '^', '&', '*']) {
            "one of these symbols ! @ # $ % ^ & *"
        } else {
            return Ok(());
        };
        Err(Error::Recovery(format!(
            "Your organization requires {missing}."
        )))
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
}
