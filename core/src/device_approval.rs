//! Approving a sign-in from another device (DESIGN.md in the meta repo,
//! "Approving a sign-in from another device", and docs/core.md, "Approving a
//! sign-in"): the web vault or the browser extension asks to sign in "with a
//! device", and the person approves it here, while this app is unlocked.
//!
//! The protocol is upstream's, from its GPL clients, with PassBundle's keys
//! (DESIGN.md in the meta repo, "Quantum-safe requests"): the requesting
//! device makes a hybrid key pair (MLKEM1024-P384) for the one request and an
//! access code, and sends the public key to the server; an approving device
//! wraps the user key to that public key with the hybrid wrap, purpose 4
//! ("sign-in approval", hybrid.rs), bound to the request's id and the
//! account's email, and sends the wrap; the requesting device opens it with
//! its own key and signs in with the access code. Upstream's RSA keys and
//! type 4 wraps are refused. Both devices show the same fingerprint phrase,
//! made from the account's email and the request's public key, so the person
//! can tell the request they're approving is the one on the other screen,
//! not one the server, or anyone else, swapped in.
//!
//! The user key goes only to the public key whose phrase the person saw
//! (`App::answer_sign_in_request` checks the phrase it's given against the
//! request it kept), and never anywhere else.

use hkdf::Hkdf;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::crypto::SymmetricKey;
use crate::error::{Error, Result};
use crate::hybrid::{self, Purpose};
use crate::kdf::normalize_email;

/// How long a request lasts from when it's made, as the server and
/// upstream's clients have it: 15 minutes.
pub const LIFETIME_SECONDS: u64 = 15 * 60;

/// How many words the phrase has: as many as 64 bits need from EFF's list
/// of 7,776 (12.9 bits each), as upstream's clients make it.
const PHRASE_WORDS: usize = 5;

/// A sign-in waiting for this account's answer, as the person sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignInRequest {
    pub id: String,
    /// The requesting device's identifier, so the app prompts once per
    /// device, and shows a request it sent again ("Resend") in its place.
    /// Empty from a server that doesn't say.
    pub device_id: String,
    /// Its type, as the server names it ("Chrome"); with the identifier and
    /// the address, what says a request sent again is the same device's.
    pub device_type: String,
    /// The requesting device, in words ("Web vault in Chrome").
    pub device: String,
    /// Its address, as the server saw it.
    pub ip: String,
    /// Roughly where that is ("Berlin, Germany"), from the server's own
    /// location database (DESIGN.md in the meta repo, "New-device check",
    /// "Where a sign-in comes from"): None for an address it can't place,
    /// and from a server without one. A hint for the person, never a check.
    pub location: Option<String>,
    /// Who that database is from, to credit beside the location: None from
    /// a server without one.
    pub location_source: Option<crate::new_device::LocationSource>,
    /// When it was made: seconds since 1970, by the server's clock.
    pub created: u64,
    /// How old it was, and how long it had left, when the server listed it
    /// (seconds, by the server's clock, so this device's clock doesn't matter).
    pub age: u64,
    pub left: u64,
    /// The phrase both devices show.
    pub fingerprint: String,
    /// The request's public key (a hybrid key's 1,668 bytes), which the user
    /// key is wrapped to: kept, so an approval goes to the key whose phrase
    /// the person saw.
    public_key: Vec<u8>,
}

impl SignInRequest {
    /// The public key it was made with, as the server first sent it.
    pub(crate) fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// As it stands `elapsed` seconds after it was listed: older, with less
    /// left, or None once its time is up.
    pub fn after(&self, elapsed: u64) -> Option<SignInRequest> {
        let left = self.left.checked_sub(elapsed).filter(|left| *left > 0)?;
        Some(SignInRequest {
            age: self.age + elapsed,
            left,
            ..self.clone()
        })
    }
}

/// The fingerprint phrase for an account's email and a request's public key
/// (all 1,668 bytes of the hybrid key), as upstream's clients make it:
/// SHA-256 of the key, expanded with HKDF-SHA256 under the email in lower
/// case to 32 bytes, read as one big-endian number, then written in base
/// 7,776 from its lowest digit up, one word of EFF's long list per digit,
/// joined with hyphens. A request's phrase keeps 5 words: its 15 minutes are
/// too short to search for a key with the same one (DESIGN.md, Q8).
pub fn fingerprint_phrase(email: &str, public_key: &[u8]) -> String {
    let key_hash = Sha256::digest(public_key);
    let hkdf = Hkdf::<Sha256>::from_prk(&key_hash).expect("a SHA-256 hash is a PRK");
    let mut number = [0u8; 32];
    hkdf.expand(email.to_lowercase().as_bytes(), &mut number)
        .expect("32 bytes is a valid HKDF length");
    let words = crate::generator::words();
    let base = words.len() as u32;
    let mut phrase = Vec::with_capacity(PHRASE_WORDS);
    for _ in 0..PHRASE_WORDS {
        // Divide the big-endian number by the base in place; the remainder
        // is the next word.
        let mut remainder = 0u32;
        for byte in number.iter_mut() {
            let value = (remainder << 8) | u32::from(*byte);
            *byte = (value / base) as u8;
            remainder = value % base;
        }
        phrase.push(words[remainder as usize]);
    }
    phrase.join("-")
}

/// A request's key that isn't a quantum-safe one: upstream's RSA keys, or
/// anything else. Nothing is wrapped to it.
const NOT_QUANTUM_SAFE: Error =
    Error::Refused("the sign-in request's key isn't a quantum-safe one");

/// The request's public key, as the server sends it (standard base64), if
/// the user key may be wrapped to it: a hybrid key whose two halves are keys
/// (hybrid::check_public_key). Anything else, an RSA key included, is
/// refused, with nothing sent.
pub fn request_public_key(text: &str) -> Result<Vec<u8>> {
    hybrid::public_key_from_base64(text).map_err(|_| NOT_QUANTUM_SAFE)
}

/// The context an approval is bound to (DESIGN.md, "Formats", purpose 4):
/// the request's id, and the account's email in lower case.
pub(crate) fn context(request_id: &str, email: &str) -> [String; 2] {
    [request_id.to_owned(), normalize_email(email)]
}

/// The user key, wrapped to the request's public key with the hybrid wrap,
/// purpose 4, for that request and the account's email: what the approving
/// device sends (`pq1.`).
pub fn wrap_user_key(
    public_key: &[u8],
    request_id: &str,
    email: &str,
    user_key: &SymmetricKey,
) -> Result<String> {
    hybrid::check_public_key(public_key).map_err(|_| NOT_QUANTUM_SAFE)?;
    let [id, email] = context(request_id, email);
    hybrid::wrap_key(
        public_key,
        Purpose::SignInApproval,
        &[id.as_str(), email.as_str()],
        user_key,
    )
}

/// A date the server writes (RFC 3339 in UTC, `2026-10-26T12:00:00.123456Z`),
/// as seconds since 1970.
pub(crate) fn parse_date(text: &str) -> Option<u64> {
    let text = text.strip_suffix('Z')?;
    let (date, time) = text.split_once('T')?;
    let mut d = date.splitn(3, '-').map(|p| p.parse::<i64>().ok());
    let (year, month, day) = (d.next()??, d.next()??, d.next()??);
    let time = time.split('.').next()?;
    let mut t = time.splitn(3, ':').map(|p| p.parse::<i64>().ok());
    let (hour, minute, second) = (t.next()??, t.next()??, t.next()??);
    seconds_since_1970(year, month, day, hour, minute, second)
}

/// An HTTP `Date` (`Mon, 26 Oct 2026 12:00:00 GMT`), as seconds since 1970.
pub fn parse_http_date(text: &str) -> Option<u64> {
    let mut parts = text.split_whitespace().skip(1);
    let (day, month, year, time, zone) = (
        parts.next()?,
        parts.next()?,
        parts.next()?,
        parts.next()?,
        parts.next()?,
    );
    if zone != "GMT" || parts.next().is_some() {
        return None;
    }
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let month = MONTHS.iter().position(|m| *m == month)? as i64 + 1;
    let mut t = time.splitn(3, ':').map(|p| p.parse::<i64>().ok());
    let (hour, minute, second) = (t.next()??, t.next()??, t.next()??);
    seconds_since_1970(
        year.parse().ok()?,
        month,
        day.parse().ok()?,
        hour,
        minute,
        second,
    )
}

fn seconds_since_1970(
    year: i64,
    month: i64,
    day: i64,
    hour: i64,
    minute: i64,
    second: i64,
) -> Option<u64> {
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=60).contains(&second)
    {
        return None;
    }
    // Days since 1970 for a date in the proleptic Gregorian calendar
    // (Howard Hinnant's days_from_civil).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    u64::try_from(days * 86_400 + hour * 3_600 + minute * 60 + second).ok()
}

/// The requesting device in words, from the server's name for its type.
fn device_words(kind: &str) -> String {
    match kind {
        "Chrome" | "Firefox" | "Opera" | "Edge" | "Safari" | "Vivaldi" | "DuckDuckGo" => {
            format!("Web vault in {kind}")
        }
        "Internet Explorer" | "Unknown Browser" => "Web vault in a browser".to_owned(),
        _ if kind.ends_with(" Extension") => {
            format!(
                "Browser extension in {}",
                kind.trim_end_matches(" Extension")
            )
        }
        "Windows" | "macOS" | "Linux" => format!("App on {kind}"),
        "Android" | "iOS" => format!("App on {kind}"),
        _ if kind.ends_with(" CLI") => {
            format!("Command line on {}", kind.trim_end_matches(" CLI"))
        }
        "" => "A device".to_owned(),
        _ => kind.to_owned(),
    }
}

/// One request from the server's answer, for this account's email, at
/// `server_now` (the server's clock): None for one the server marks
/// answered, one that's expired, or one whose key can't be wrapped to (it
/// isn't a quantum-safe one).
pub fn parse_request(value: &Value, email: &str, server_now: u64) -> Option<SignInRequest> {
    if value["requestApproved"].as_bool().is_some() || !value["responseDate"].is_null() {
        return None;
    }
    let id = value["id"].as_str().filter(|id| !id.is_empty())?.to_owned();
    let public_key = request_public_key(value["publicKey"].as_str()?).ok()?;
    let created = parse_date(value["creationDate"].as_str()?)?;
    let age = server_now.saturating_sub(created);
    let left = LIFETIME_SECONDS.checked_sub(age).filter(|left| *left > 0)?;
    Some(SignInRequest {
        fingerprint: fingerprint_phrase(email, &public_key),
        id,
        device_id: value["requestDeviceIdentifier"]
            .as_str()
            .unwrap_or_default()
            .to_owned(),
        device_type: value["requestDeviceType"]
            .as_str()
            .unwrap_or_default()
            .to_owned(),
        device: device_words(value["requestDeviceType"].as_str().unwrap_or_default()),
        ip: value["requestIpAddress"]
            .as_str()
            .unwrap_or_default()
            .to_owned(),
        location: value["location"]
            .as_str()
            .filter(|l| !l.is_empty())
            .map(str::to_owned),
        location_source: crate::new_device::location_source(&value["locationSource"]),
        created,
        age,
        left,
        public_key,
    })
}

/// The requests in the server's pending list (`GET /api/auth-requests/pending`)
/// still waiting at `server_now`, newest first.
pub fn parse_pending(body: &Value, email: &str, server_now: u64) -> Vec<SignInRequest> {
    let mut requests: Vec<SignInRequest> = body["data"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|r| parse_request(r, email, server_now))
        .collect();
    requests.sort_by_key(|r| std::cmp::Reverse(r.created));
    requests
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hybrid::HybridKey;
    use serde_json::json;

    fn unhex(v: &Value) -> Vec<u8> {
        let s = v.as_str().expect("a hex string");
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
            .collect()
    }

    fn key_from(v: &Value) -> HybridKey {
        HybridKey::from_seed(&unhex(&v["seed"]).try_into().unwrap()).unwrap()
    }

    fn public(v: &Value, name: &str) -> Vec<u8> {
        request_public_key(v[name]["publicKey"].as_str().unwrap()).unwrap()
    }

    /// docs/vectors/device-approval-v2.json in the meta repo, which plain
    /// Node made and Go's own HPKE checks (the phrase also in the clients'
    /// unit tests, by upstream's own code).
    #[test]
    fn makes_the_vectors_fingerprint_phrases() {
        let v = vectors();
        for f in v["fingerprints"].as_array().unwrap() {
            let key = public(&v, f["key"].as_str().unwrap());
            let phrase = fingerprint_phrase(f["email"].as_str().unwrap(), &key);
            assert_eq!(phrase, f["phrase"].as_str().unwrap(), "{}", f["why"]);
        }
    }

    #[test]
    fn the_requests_keys_are_their_seeds() {
        let v = vectors();
        for name in ["request", "otherRequest"] {
            assert_eq!(
                key_from(&v[name]).public_key(),
                &public(&v, name)[..],
                "{name}"
            );
        }
    }

    #[test]
    fn the_vectors_approval_and_ours_open_to_the_user_key_only_for_their_request() {
        let v = vectors();
        let request = key_from(&v["request"]);
        let user_key = SymmetricKey::from_bytes(&unhex(&v["approval"]["userKey"])).unwrap();
        let id = v["approval"]["requestId"].as_str().unwrap();
        let email = v["approval"]["email"].as_str().unwrap();
        assert_eq!(
            v["approval"]["context"],
            json!([id, email]),
            "the context is the request's id and the email in lower case"
        );
        let opens = |wrap: &str, id: &str, email: &str| {
            request.open_key(wrap, Purpose::SignInApproval, &[id, email])
        };
        let theirs = v["approval"]["key"].as_str().unwrap();
        assert_eq!(opens(theirs, id, email).unwrap(), user_key);

        // Ours: purpose 4, a new encapsulation each time, and it opens the
        // same way; the email it's given in any case is bound in lower case.
        let public = public(&v, "request");
        let ours = wrap_user_key(&public, id, "Dana@Example.TEST", &user_key).unwrap();
        assert!(ours.starts_with("pq1."));
        assert_ne!(ours, wrap_user_key(&public, id, email, &user_key).unwrap());
        assert_eq!(opens(&ours, id, email).unwrap(), user_key);
        // Not for another request, another account, or another key.
        let other_id = v["otherRequest"]["id"].as_str().unwrap();
        assert!(opens(&ours, other_id, email).is_err());
        assert!(opens(&ours, id, "lee@example.test").is_err());
        assert!(key_from(&v["otherRequest"])
            .open_key(&ours, Purpose::SignInApproval, &[id, email])
            .is_err());
        // Nor as anything but a sign-in approval.
        assert!(request
            .open_key(&ours, Purpose::OrganizationKey, &[id, email])
            .is_err());
    }

    #[test]
    fn refuses_keys_that_arent_quantum_safe_and_lists_no_request_with_one() {
        let v = vectors();
        let user_key = SymmetricKey::generate();
        let refused = v["refusedPublicKeys"].as_array().unwrap();
        assert!(refused.len() >= 13);
        for r in refused {
            let text = r["publicKey"].as_str().unwrap();
            assert_eq!(
                request_public_key(text),
                Err(NOT_QUANTUM_SAFE),
                "{}",
                r["why"]
            );
            // Nor is the user key wrapped to its bytes, whatever they are.
            if let Ok(bytes) =
                base64::Engine::decode(&base64::engine::general_purpose::STANDARD, text)
            {
                let wrapped = wrap_user_key(&bytes, "id", "dana@example.test", &user_key);
                assert_eq!(wrapped, Err(NOT_QUANTUM_SAFE), "{}", r["why"]);
            }
            let mut request = request_at(&v, "2026-10-26T12:00:00Z");
            request["publicKey"] = json!(text);
            assert_eq!(
                parse_request(&request, "dana@example.test", 0),
                None,
                "{}",
                r["why"]
            );
        }
        // The RSA key requests carried before is the first of them.
        assert!(refused[0]["why"].as_str().unwrap().contains("RSA-2048"));
    }

    #[test]
    fn reads_the_dates_the_server_writes() {
        assert_eq!(parse_date("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            parse_date("2026-10-26T12:00:00.123456Z"),
            Some(1_793_016_000)
        );
        assert_eq!(
            parse_http_date("Mon, 26 Oct 2026 12:00:00 GMT"),
            Some(1_793_016_000)
        );
        assert_eq!(parse_http_date("Mon, 26 Oct 2026 12:00:00 PST"), None);
        assert_eq!(parse_date("2000-02-29T23:59:59Z"), Some(951_868_799));
        for bad in [
            "2026-10-26T12:00:00",
            "2026-13-01T00:00:00Z",
            "yesterday",
            "",
        ] {
            assert_eq!(parse_date(bad), None, "{bad}");
        }
    }

    #[test]
    fn names_the_requesting_device() {
        assert_eq!(device_words("Chrome"), "Web vault in Chrome");
        assert_eq!(
            device_words("Firefox Extension"),
            "Browser extension in Firefox"
        );
        assert_eq!(device_words("Windows"), "App on Windows");
        assert_eq!(device_words("macOS CLI"), "Command line on macOS");
        assert_eq!(device_words("Unknown Browser"), "Web vault in a browser");
    }

    fn vectors() -> Value {
        serde_json::from_str(include_str!("../tests/vectors/device-approval-v2.json")).unwrap()
    }

    fn request_at(v: &Value, created: &str) -> Value {
        json!({
            "id": "6f1c2b0e-0000-4000-8000-000000000001",
            "requestDeviceIdentifier": "2f9e3c1a-0000-4000-8000-0000000000aa",
            "publicKey": v["request"]["publicKey"],
            "requestDeviceType": "Chrome",
            "requestIpAddress": "203.0.113.7",
            "creationDate": created,
            "responseDate": null,
            "requestApproved": null,
        })
    }

    #[test]
    fn a_request_shows_its_phrase_and_goes_after_fifteen_minutes() {
        let v = vectors();
        let made = parse_date("2026-10-26T12:00:00.000000Z").unwrap();
        let body = json!({ "data": [request_at(&v, "2026-10-26T12:00:00.000000Z")] });
        let [request] = parse_pending(&body, "dana@example.test", made + 60)
            .try_into()
            .unwrap();
        assert_eq!(
            request.fingerprint,
            v["fingerprints"][0]["phrase"].as_str().unwrap()
        );
        assert_eq!(request.device, "Web vault in Chrome");
        assert_eq!(request.device_id, "2f9e3c1a-0000-4000-8000-0000000000aa");
        assert_eq!(request.device_type, "Chrome");
        assert_eq!(request.ip, "203.0.113.7");
        assert_eq!((request.age, request.left), (60, 14 * 60));
        assert_eq!(
            parse_pending(&body, "dana@example.test", made + 14 * 60 + 59).len(),
            1
        );
        assert!(parse_pending(&body, "dana@example.test", made + 15 * 60).is_empty());
    }

    /// Where a request comes from, from the server's own location database
    /// (passbundle-server adds `location` and `locationSource` to each
    /// request): kept for the prompt, with the database's credit, and
    /// nothing from a server without one.
    #[test]
    fn a_request_says_where_it_comes_from_only_when_the_server_knows() {
        use crate::new_device::LocationSource;
        let v = vectors();
        let made = "2026-10-26T12:00:00.000000Z";
        let now = parse_date(made).unwrap() + 60;
        let mut located = request_at(&v, made);
        located["location"] = json!("Fixture City, Germany");
        located["locationSource"] =
            json!({ "name": "IP Geolocation by DB-IP", "url": "https://db-ip.com" });
        let request = parse_request(&located, "dana@example.test", now).unwrap();
        assert_eq!(request.location.as_deref(), Some("Fixture City, Germany"));
        assert_eq!(
            request.location_source,
            Some(LocationSource {
                name: "IP Geolocation by DB-IP".into(),
                url: Some("https://db-ip.com".into()),
            })
        );
        // It goes with the request as its time runs down.
        assert_eq!(request.after(30).unwrap().location, request.location);

        // An address the database can't place: no location, still the credit.
        located["location"] = json!(null);
        let unknown = parse_request(&located, "dana@example.test", now).unwrap();
        assert_eq!(unknown.location, None);
        assert!(unknown.location_source.is_some());

        // A credit's address that isn't https isn't kept.
        located["locationSource"]["url"] = json!("javascript:alert(1)");
        let unlinked = parse_request(&located, "dana@example.test", now).unwrap();
        assert_eq!(unlinked.location_source.unwrap().url, None);

        // A server without a location database (or upstream's): nothing,
        // and the request is otherwise the same.
        let plain = parse_request(&request_at(&v, made), "dana@example.test", now).unwrap();
        assert_eq!((plain.location, plain.location_source), (None, None));
        assert_eq!(
            (plain.ip, plain.fingerprint),
            (request.ip, request.fingerprint)
        );
    }

    #[test]
    fn answered_and_unusable_requests_are_left_out() {
        let v = vectors();
        let made = "2026-10-26T12:00:00.000000Z";
        let now = parse_date(made).unwrap();
        let mut approved = request_at(&v, made);
        approved["requestApproved"] = json!(true);
        approved["responseDate"] = json!(made);
        // An RSA key, as upstream's clients (and earlier builds of ours) make.
        let mut rsa_key = request_at(&v, made);
        rsa_key["publicKey"] = v["refusedPublicKeys"][0]["publicKey"].clone();
        let mut no_id = request_at(&v, made);
        no_id["id"] = json!("");
        let body = json!({ "data": [approved, rsa_key, no_id] });
        assert!(parse_pending(&body, "dana@example.test", now).is_empty());
    }
}
