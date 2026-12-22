//! Have I Been Pwned's Pwned Passwords, for a new master password (DESIGN.md
//! in the meta repo, "Master password rules (D47.3)", the last rule): whether
//! it's in a list of leaked passwords, asked as the web vault asks it
//! (passbundle-clients, pwned-passwords.ts; DESIGN.md, "Exposed passwords").
//! Only the first 5 characters of the password's SHA-1 hash leave the
//! device, to the service itself (`net::pwned_passwords`), never through the
//! account's server. It answers with every hash it knows that starts with
//! them, padded with decoys (`Add-Padding`), and the match is made here.
//! Nothing is kept: no answer, and the hash only while a check waits for the
//! next unlock (App::master_password_check_at_unlock).
//!
//! An answer that isn't the service's (too short to be a padded list, or a
//! line that isn't a hash and a count, as a captive portal or a filtering
//! proxy would give) is no answer, never "not leaked". With no answer within
//! 10 seconds, the password is taken, and the device asks again the next
//! time it's unlocked with it.

use std::fmt::Write;

use sha1::{Digest, Sha1};
use zeroize::{Zeroize, Zeroizing};

use crate::net;

/// The range API, to which a prefix is added.
const SERVICE: &str = "https://api.pwnedpasswords.com/range/";

/// The characters of a hash that are sent: 5 hex characters, 20 of SHA-1's
/// 160 bits.
const PREFIX: usize = 5;

/// A padded answer has hundreds of lines (800 to 1,000 in 2026): fewer isn't
/// the service's, as the web clients have it.
const FEWEST_LINES: usize = 100;

/// Answers are about 30 KB; one much bigger isn't the service's.
const MOST_BYTES: u64 = 1_000_000;

/// The check couldn't be made: offline, blocked, too slow, or an answer that
/// isn't the service's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unanswered;

/// A password's SHA-1 hash, in the service's hex (capitals), wiped when
/// dropped: what a check needs, kept in memory in place of the password while
/// a check waits for the next unlock.
#[derive(Clone)]
pub struct Hash(Zeroizing<String>);

impl Hash {
    pub fn of(password: &str) -> Hash {
        let mut hasher = Sha1::new();
        hasher.update(password.as_bytes());
        let mut digest = hasher.finalize();
        let mut hex = Zeroizing::new(String::with_capacity(2 * digest.len()));
        for byte in digest.iter() {
            let _ = write!(hex, "{byte:02X}");
        }
        digest.as_mut_slice().zeroize();
        Hash(hex)
    }

    /// What's sent.
    fn prefix(&self) -> &str {
        &self.0[..PREFIX]
    }

    /// What's looked for in the answer, never sent.
    fn suffix(&self) -> &str {
        &self.0[PREFIX..]
    }
}

impl std::fmt::Debug for Hash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Hash(..)")
    }
}

/// How many times the service has seen the password this is the hash of: 0
/// for none.
pub fn times_seen(hash: &Hash) -> Result<u64, Unanswered> {
    ask(&service(), hash)
}

/// The range API's address: the service's, or in test builds a stand-in a
/// test gave (`test_hooks::use_stand_in`).
fn service() -> String {
    #[cfg(feature = "test-hooks")]
    if let Some(stand_in) = test_hooks::stand_in() {
        return stand_in;
    }
    SERVICE.to_owned()
}

/// Asks the range API at `service` for the hash's prefix.
fn ask(service: &str, hash: &Hash) -> Result<u64, Unanswered> {
    let url = format!("{service}{}", hash.prefix());
    // Plain HTTP only to a test's stand-in on this computer.
    let here = url.starts_with("http://")
        && url
            .parse::<net::http::Uri>()
            .ok()
            .and_then(|uri| uri.host().map(net::this_computer))
            .unwrap_or(false);
    let mut response = net::pwned_passwords(here)
        .get(url)
        .header("Add-Padding", "true")
        .call()
        .map_err(|_| Unanswered)?;
    if response.status().as_u16() != 200 {
        return Err(Unanswered);
    }
    let body = response
        .body_mut()
        .with_config()
        .limit(MOST_BYTES)
        .read_to_string()
        .map_err(|_| Unanswered)?;
    seen_in(&body, hash.suffix())
}

/// How many times an answer says the suffix was seen: 0 when it isn't there,
/// or only as padding. An answer that isn't a padded list of hashes is none.
fn seen_in(body: &str, suffix: &str) -> Result<u64, Unanswered> {
    let mut lines = 0;
    let mut seen = 0;
    for line in body.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.is_empty() {
            continue;
        }
        let (hash, count) = line.split_once(':').ok_or(Unanswered)?;
        let hex = |b: u8| b.is_ascii_digit() || (b'A'..=b'F').contains(&b);
        if hash.len() != 35 || !hash.bytes().all(hex) {
            return Err(Unanswered);
        }
        if count.is_empty() || count.len() > 10 || !count.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Unanswered);
        }
        let count: u64 = count.parse().map_err(|_| Unanswered)?;
        lines += 1;
        // The same hash twice says the more: a match never turns into none
        // by the order of the lines.
        if hash == suffix {
            seen = seen.max(count);
        }
    }
    if lines < FEWEST_LINES {
        return Err(Unanswered);
    }
    Ok(seen)
}

/// A stand-in for the service, for tests (the test-hooks feature, never a
/// release): the app's tests, which make accounts on stand-in servers, ask
/// it instead.
#[cfg(feature = "test-hooks")]
pub mod test_hooks {
    use std::sync::Mutex;

    static STAND_IN: Mutex<Option<String>> = Mutex::new(None);

    /// Asks `url` (a range API's address, ending in "/range/") instead of
    /// the service, until it's given None.
    pub fn use_stand_in(url: Option<String>) {
        *STAND_IN.lock().unwrap_or_else(|p| p.into_inner()) = url;
    }

    pub(super) fn stand_in() -> Option<String> {
        STAND_IN.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    /// "password", which the service has seen millions of times.
    const PASSWORD: &str = "password";
    const ITS_HASH: &str = "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8";

    /// A padded answer, as the service gives one: `lines` decoys seen 0
    /// times, and the given suffixes with their counts.
    fn padded(lines: usize, seen: &[(&str, u64)]) -> String {
        let mut body: Vec<String> = (0..lines).map(|i| format!("{i:035X}:0")).collect();
        body.extend(
            seen.iter()
                .map(|(suffix, count)| format!("{suffix}:{count}")),
        );
        body.sort();
        body.join("\r\n")
    }

    /// What a stand-in was asked: each request's path and headers.
    type Asked = Arc<Mutex<Vec<(String, Vec<(String, String)>)>>>;

    /// A stand-in for the range API on this computer, answering `status`
    /// and `body` to every request: its address (ending in "/range/").
    fn stand_in(status: u16, body: String) -> (String, Asked) {
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let url = format!("http://{}/range/", server.server_addr().to_ip().unwrap());
        let asked: Asked = Arc::new(Mutex::new(Vec::new()));
        let log = asked.clone();
        std::thread::spawn(move || {
            for request in server.incoming_requests() {
                let headers = request
                    .headers()
                    .iter()
                    .map(|h| {
                        (
                            h.field.as_str().as_str().to_lowercase(),
                            h.value.as_str().to_owned(),
                        )
                    })
                    .collect();
                log.lock()
                    .unwrap()
                    .push((request.url().to_owned(), headers));
                let _ = request.respond(
                    tiny_http::Response::from_string(body.clone()).with_status_code(status),
                );
            }
        });
        (url, asked)
    }

    #[test]
    fn the_hash_is_sha1_in_capitals_and_only_its_first_5_characters_are_sent() {
        let hash = Hash::of(PASSWORD);
        assert_eq!(hash.0.as_str(), ITS_HASH);
        assert_eq!(hash.prefix(), "5BAA6");
        assert_eq!(hash.suffix(), &ITS_HASH[5..]);
        // UTF-8, as typed.
        assert_eq!(
            Hash::of("caf\u{e9}").0.as_str(),
            "F424452A9673918C6F09B0CDD35B20BE8E6AE7D7"
        );
        assert_eq!(format!("{hash:?}"), "Hash(..)");
    }

    #[test]
    fn a_padded_answer_says_how_often_and_anything_else_is_no_answer() {
        let suffix = &ITS_HASH[5..];
        assert_eq!(
            seen_in(&padded(400, &[(suffix, 9_545_824)]), suffix),
            Ok(9_545_824)
        );
        assert_eq!(seen_in(&padded(400, &[]), suffix), Ok(0));
        // Padding is seen 0 times: the suffix only as padding is none.
        assert_eq!(seen_in(&padded(400, &[(suffix, 0)]), suffix), Ok(0));
        // Lines end with \n alone too, and a last line's end is optional.
        let unix = padded(400, &[(suffix, 3)]).replace("\r\n", "\n") + "\n";
        assert_eq!(seen_in(&unix, suffix), Ok(3));
        // Too few lines to be a padded answer: an empty page, a portal's.
        assert_eq!(seen_in("", suffix), Err(Unanswered));
        assert_eq!(
            seen_in(&padded(98, &[(suffix, 5)]), suffix),
            Err(Unanswered)
        );
        assert_eq!(seen_in(&padded(99, &[(suffix, 5)]), suffix), Ok(5));
        // Anything that isn't a hash and a count.
        for wrong in [
            "<html>".to_owned(),
            format!("{}:1", suffix.to_lowercase()),
            format!("{suffix}1:1"),
            format!("{suffix}:"),
            format!("{suffix}:12345678901"),
            format!("{suffix}:-1"),
            format!("{suffix} 1"),
        ] {
            let body = format!("{}\r\n{wrong}", padded(400, &[]));
            assert_eq!(seen_in(&body, suffix), Err(Unanswered), "{wrong}");
        }
    }

    #[test]
    fn the_same_hash_twice_says_the_more_whichever_comes_first() {
        let suffix = &ITS_HASH[5..];
        // In the order written (`padded` sorts its lines).
        let after = |lines: &[u64]| {
            let mut body = padded(400, &[]);
            for count in lines {
                body.push_str(&format!("\r\n{suffix}:{count}"));
            }
            body
        };
        assert_eq!(seen_in(&after(&[1, 0]), suffix), Ok(1));
        assert_eq!(seen_in(&after(&[0, 1]), suffix), Ok(1));
        assert_eq!(seen_in(&after(&[0, 0]), suffix), Ok(0));
        assert_eq!(seen_in(&after(&[0]), suffix), Ok(0));
        assert_eq!(seen_in(&after(&[7, 3]), suffix), Ok(7));
    }

    #[test]
    fn it_asks_for_the_prefix_with_padding_and_nothing_else() {
        let suffix = &ITS_HASH[5..];
        let (url, asked) = stand_in(200, padded(400, &[(suffix, 42)]));
        assert_eq!(ask(&url, &Hash::of(PASSWORD)), Ok(42));
        let asked = asked.lock().unwrap().clone();
        assert_eq!(asked.len(), 1);
        let (path, headers) = &asked[0];
        assert_eq!(path, "/range/5BAA6");
        let header = |name: &str| {
            headers
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, v)| v.as_str())
        };
        assert_eq!(header("add-padding"), Some("true"));
        assert_eq!(header("user-agent"), Some("PassBundle"));
        for (name, value) in headers {
            assert!(!value.contains(suffix), "{name}");
            assert!(!value.contains(PASSWORD), "{name}");
        }
        assert_eq!(header("authorization"), None);
        assert_eq!(header("cookie"), None);
        assert_eq!(header("bitwarden-client-version"), None);
    }

    #[test]
    fn a_failed_or_strange_answer_is_no_answer() {
        let hash = Hash::of(PASSWORD);
        for (status, body) in [
            (500, padded(400, &[])),
            (429, padded(400, &[])),
            (302, String::new()),
            (200, "<html>Sign in to the network</html>".to_owned()),
            (200, String::new()),
        ] {
            let (url, _) = stand_in(status, body);
            assert_eq!(ask(&url, &hash), Err(Unanswered), "{status}");
        }
        // Nothing there.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let closed = format!("http://{}/range/", listener.local_addr().unwrap());
        drop(listener);
        assert_eq!(ask(&closed, &hash), Err(Unanswered));
        // Plain HTTP anywhere but this computer isn't used.
        assert_eq!(ask("http://192.0.2.1/range/", &hash), Err(Unanswered));
    }
}
