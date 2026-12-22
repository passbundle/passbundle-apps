//! Website icons for a local vault (the meta repo's DESIGN.md, "Website
//! icons for a local vault, and icons people pick (D44)"): asked of each
//! site itself, never of an icon service, so each site learns only about
//! itself, and kept in the vault (local/vault/icons.rs), asked for again
//! only after a month.
//!
//! For each site: its home page, then the icon the page declares, from the
//! site's own registrable domain, or else `/favicon.ico`. Each request is a
//! GET with no cookies, no `Referer`, no `Authorization`, and nothing that
//! says PassBundle; at most 3 redirects, followed here, each in the same
//! registrable domain and never from `https` to `http`; only to public
//! addresses. An icon is told by its bytes (pictures.rs), and only the PNG
//! the core draws from it is kept.
//!
//! Every request goes through net.rs, purpose `SiteIcons`. A host is checked
//! twice: as it's written, here (`host_allowed`), and by every address it is
//! as the client looks it up, which is the only lookup the connection uses
//! (net.rs, `PublicOnly`). Nothing is sent where a proxy would look the name
//! up instead.

use std::collections::BTreeMap;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};

use crate::net;
use crate::pictures;

/// How long a kept answer counts: 30 days, in milliseconds.
pub const KEPT_FOR_MS: u64 = 30 * 24 * 60 * 60 * 1000;
/// A kept answer dated more than this ahead of the clock is due again.
const AHEAD_MS: u64 = 24 * 60 * 60 * 1000;
/// The most of a home page read.
pub const MOST_PAGE: u64 = 512 * 1024;
/// The most an icon may be.
pub const MOST_ICON: u64 = 256 * 1024;
/// The most redirects followed for one request.
pub const MOST_REDIRECTS: usize = 3;
/// How many declared icons are tried before `/favicon.ico`.
const DECLARED_TRIED: usize = 2;
/// How many sites are asked at a time.
pub const AT_A_TIME: usize = 4;
/// What the requests say they are: nothing about PassBundle.
pub const USER_AGENT: &str = "Mozilla/5.0 (compatible)";
/// The most sites a vault keeps, and bytes of icons.
pub const MOST_KEPT: usize = 2_000;
pub const MOST_KEPT_BYTES: usize = 8 * 1024 * 1024;

/// A site a vault's logins name, as its icon is asked of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Site {
    /// As `icons::host_of` reads it: lower case, plain ASCII.
    pub host: String,
    /// `https`, unless every login for the host says `http`.
    pub https: bool,
    /// The port a login names, if any.
    pub port: Option<u16>,
}

impl Site {
    /// `<scheme>://<host>[:<port>]`.
    pub fn origin(&self) -> String {
        let scheme = if self.https { "https" } else { "http" };
        match self.port {
            Some(port) => format!("{scheme}://{}:{port}", self.host),
            None => format!("{scheme}://{}", self.host),
        }
    }
}

/// Whether an IP address is a public one, which a site's icon may be asked
/// of. Not: this device, a private network (10/8, 172.16/12, 192.168/16,
/// fc00::/7, and the old site-local fec0::/10), link-local, the shared
/// range (100.64/10), unspecified, multicast, broadcast, reserved (0/8,
/// 240/4), IETF protocol assignments (192.0.0/24, 2001::/23, with Teredo),
/// documentation (192.0.2/24, 198.51.100/24, 203.0.113/24, 2001:db8::/32),
/// benchmarking (198.18/15), or local-use NAT64 (64:ff9b:1::/48). An IPv6
/// address that carries an IPv4 one is as public as that one (`carried`).
pub fn public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            let [first, second, third, _] = a.octets();
            !(a.is_loopback()
                || a.is_private()
                || a.is_link_local()
                || a.is_unspecified()
                || a.is_multicast()
                || a.is_broadcast()
                || first == 0
                || first >= 240
                || (first == 100 && (64..128).contains(&second))
                || (first == 198 && (18..20).contains(&second))
                || [(192, 0, 0), (192, 0, 2), (198, 51, 100), (203, 0, 113)]
                    .contains(&(first, second, third)))
        }
        IpAddr::V6(a) => {
            if let Some(v4) = carried(a) {
                return public(IpAddr::V4(v4));
            }
            let s = a.segments();
            !(a.is_loopback()
                || a.is_unspecified()
                || a.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
                || (s[0] & 0xffc0) == 0xfec0
                || (s[0] == 0x2001 && s[1] < 0x200)
                || (s[0], s[1]) == (0x2001, 0xdb8)
                || (s[0], s[1], s[2]) == (0x64, 0xff9b, 1))
        }
    }
}

/// The IPv4 address an IPv6 one carries, which is where it goes: IPv4-mapped
/// (::ffff:0:0/96), IPv4-compatible (::/96, with `::` and `::1`), NAT64's
/// (64:ff9b::/96), and 6to4's (2002::/16, in its next 32 bits).
fn carried(a: Ipv6Addr) -> Option<Ipv4Addr> {
    let at = match a.segments() {
        [0, 0, 0, 0, 0, 0 | 0xffff, _, _] | [0x64, 0xff9b, 0, 0, 0, 0, _, _] => 12,
        [0x2002, ..] => 2,
        _ => return None,
    };
    let o = a.octets();
    Some(Ipv4Addr::new(o[at], o[at + 1], o[at + 2], o[at + 3]))
}

/// Whether a host may be asked, as it's written: a name (but not
/// `localhost` or a name under it), or a public IP address. DNS's trailing
/// dot changes nothing. A name whose last part is a number
/// (`127.1`, `2130706433`, `0x7f.0.0.1`, `0177.0.0.1`) isn't one: the
/// system reads it as an IPv4 address, written an older way. `here`: this
/// device's addresses too, for the tests' stand-in sites only. The client
/// checks every address a name is as well (net.rs, `PublicOnly`).
fn host_allowed(host: &str, here: bool) -> bool {
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host)
        .to_ascii_lowercase();
    let bare = bare.trim_end_matches('.');
    match bare.parse::<IpAddr>() {
        Ok(ip) => public(ip) || (here && ip.to_canonical().is_loopback()),
        Err(_) if numeric(bare) => false,
        Err(_) => here || (bare != "localhost" && !bare.ends_with(".localhost")),
    }
}

/// Whether a host's last part is a number, decimal or hex (`0x`), as a
/// URL's IPv4 address is told from a name (the WHATWG URL standard's "ends
/// in a number").
fn numeric(host: &str) -> bool {
    let last = host.rsplit('.').next().unwrap_or(host);
    match last.strip_prefix("0x") {
        Some(hex) => hex.bytes().all(|b| b.is_ascii_hexdigit()),
        None => !last.is_empty() && last.bytes().all(|b| b.is_ascii_digit()),
    }
}

/// The registrable domain (`example.co.uk` for `www.example.co.uk`); an IP
/// address, or a name with no dot, is its own.
fn registrable(host: &str) -> String {
    let host = host.to_ascii_lowercase();
    if host.parse::<IpAddr>().is_ok() || host.starts_with('[') || !host.contains('.') {
        return host;
    }
    psl::domain_str(&host).unwrap_or(&host).to_owned()
}

/// Whether `to` is in the same site as `site`: the same registrable
/// domain, or for an IP address, the same address.
pub fn same_site(site: &str, to: &str) -> bool {
    registrable(site) == registrable(to)
}

/// The sites a vault's logins name, each host once: from each website
/// address that starts with `http://` or `https://`, of each login not in
/// the trash. `here`: this device's addresses too (the tests' stand-ins).
pub fn sites(items: &[crate::vault::Item], here: bool) -> Vec<Site> {
    sites_of(
        items
            .iter()
            .filter(|item| item.kind == crate::vault::ItemKind::Login && !item.deleted)
            .flat_map(|item| item.uris.iter().map(String::as_str)),
        here,
    )
}

/// `sites`, from the website addresses themselves.
pub fn sites_of<'a>(uris: impl IntoIterator<Item = &'a str>, here: bool) -> Vec<Site> {
    let mut found: BTreeMap<String, Site> = BTreeMap::new();
    for uri in uris {
        let uri = uri.trim();
        let Some((scheme, rest)) = uri.split_once("://") else {
            continue;
        };
        let https = match scheme.to_ascii_lowercase().as_str() {
            "https" => true,
            "http" => false,
            _ => continue,
        };
        let Some(host) = crate::icons::host_of(uri) else {
            continue;
        };
        if !host_allowed(&host, here) {
            continue;
        }
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        let authority = authority.rsplit('@').next().unwrap_or(authority);
        let port = authority
            .rsplit_once(':')
            .and_then(|(_, port)| port.parse::<u16>().ok());
        let site = Site { host, https, port };
        match found.get_mut(&site.host) {
            // An https login wins over the http ones before it.
            Some(kept) if https && !kept.https => *kept = site,
            Some(_) => {}
            None => {
                found.insert(site.host.clone(), site);
            }
        }
    }
    found.into_values().collect()
}

/// What asking a site came to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fetched {
    /// Its icon, drawn again by the core (pictures.rs).
    Icon(Vec<u8>),
    /// It answered, with no icon this takes, or it isn't asked (an address
    /// that isn't public, or a proxy in the way): asked again after a month.
    None,
    /// It didn't answer at all (no such name, no connection, out of time):
    /// asked again at the next opening.
    NoAnswer,
}

/// What one request (with its redirects) came to.
enum Got {
    /// 200, and its body (at most the limit), from where it ended.
    Body { url: String, bytes: Vec<u8> },
    /// An answer that isn't one this takes: another status, too large, a
    /// redirect it won't follow, or too many.
    Refused,
    /// Not sent: no address the host is was public, or a proxy would have
    /// carried it (net.rs, `Withheld`).
    Withheld,
    /// No answer at all.
    NoAnswer,
}

/// Asks sites for their icons.
pub struct Asker {
    client: net::Client,
    /// This device's addresses may be asked: the tests' stand-in sites only.
    here: bool,
}

impl Asker {
    /// The one the vault uses: this device's addresses only in a test build
    /// whose tests asked for them (`test_hooks::here`).
    pub fn new() -> Asker {
        let here = test_hooks::here();
        Asker {
            client: net::site_icons(here),
            here,
        }
    }

    /// For the tests here: stand-in sites on this computer.
    #[cfg(test)]
    pub(crate) fn here() -> Asker {
        Asker {
            client: net::site_icons(true),
            here: true,
        }
    }

    /// For the tests here: sites on a pretend network, whose names are what
    /// the test says, and which nothing connects to.
    #[cfg(test)]
    pub(crate) fn over(network: &net::pretend::Pretend) -> Asker {
        Asker {
            client: network.site_icons(false),
            here: false,
        }
    }

    /// A site's icon: its home page, the icon it declares, or
    /// `/favicon.ico`. Nothing about any other site is in any request.
    pub fn fetch(&self, site: &Site) -> Fetched {
        if !host_allowed(&site.host, self.here) {
            return Fetched::None;
        }
        let home = format!("{}/", site.origin());
        let page = match self.get(&home, &site.host, MOST_PAGE, "text/html", false) {
            Got::Body { url, bytes } => Some((url, bytes)),
            Got::Refused => None,
            Got::Withheld => return Fetched::None,
            Got::NoAnswer => return Fetched::NoAnswer,
        };
        let mut base = home;
        if let Some((url, bytes)) = &page {
            base = url.clone();
            let html = String::from_utf8_lossy(bytes);
            let mut tried = 0;
            for href in declared(&html) {
                if tried == DECLARED_TRIED {
                    break;
                }
                let Some(url) = resolve(&base, &href) else {
                    continue;
                };
                if !self.may_go(&site.host, None, &url) {
                    continue;
                }
                tried += 1;
                if let Got::Body { bytes, .. } =
                    self.get(&url, &site.host, MOST_ICON, "image/*", true)
                {
                    if let Ok(png) = pictures::icon_png(&bytes, &pictures::FETCHED) {
                        return Fetched::Icon(png);
                    }
                }
            }
        }
        let Some(origin) = origin_of(&base) else {
            return Fetched::None;
        };
        match self.get(
            &format!("{origin}/favicon.ico"),
            &site.host,
            MOST_ICON,
            "image/*",
            true,
        ) {
            Got::Body { bytes, .. } => match pictures::icon_png(&bytes, &pictures::FETCHED) {
                Ok(png) => Fetched::Icon(png),
                Err(_) => Fetched::None,
            },
            _ => Fetched::None,
        }
    }

    /// Whether a request may go to `to`: `http` or `https`, no user name or
    /// password in it, in the same site as `host`, never to a host that
    /// isn't allowed, and, from `from`, never from `https` to `http`.
    fn may_go(&self, host: &str, from: Option<&str>, to: &str) -> bool {
        let Ok(uri) = to.parse::<net::http::Uri>() else {
            return false;
        };
        let (Some(scheme), Some(authority)) = (uri.scheme_str(), uri.authority()) else {
            return false;
        };
        let scheme = scheme.to_ascii_lowercase();
        if scheme != "http" && scheme != "https" {
            return false;
        }
        if from.is_some_and(|from| from.to_ascii_lowercase().starts_with("https:"))
            && scheme != "https"
        {
            return false;
        }
        if authority.as_str().contains('@') {
            return false;
        }
        let to_host = authority.host();
        host_allowed(to_host, self.here) && same_site(host, to_host)
    }

    /// One GET, following at most `MOST_REDIRECTS` redirects that `may_go`
    /// allows. An icon (`whole`) larger than `most` is refused; a page is
    /// read up to `most` and the rest left.
    fn get(&self, first: &str, host: &str, most: u64, accept: &str, whole: bool) -> Got {
        let mut url = first.to_owned();
        for _ in 0..=MOST_REDIRECTS {
            let response = match self.client.get(&url).header("Accept", accept).call() {
                Ok(response) => response,
                Err(e) if net::withheld(&e).is_some() => return Got::Withheld,
                Err(e) if no_answer(&e) => return Got::NoAnswer,
                Err(_) => return Got::Refused,
            };
            let status = response.status().as_u16();
            if (300..400).contains(&status) {
                let next = response
                    .headers()
                    .get("location")
                    .and_then(|l| l.to_str().ok())
                    .and_then(|l| resolve(&url, l));
                match next {
                    Some(next) if self.may_go(host, Some(&url), &next) => {
                        url = next;
                        continue;
                    }
                    _ => return Got::Refused,
                }
            }
            if status != 200 {
                return Got::Refused;
            }
            let mut bytes = Vec::new();
            let read = response
                .into_body()
                .into_reader()
                .take(most + 1)
                .read_to_end(&mut bytes);
            if read.is_err() {
                return Got::Refused;
            }
            if bytes.len() as u64 > most {
                if whole {
                    return Got::Refused;
                }
                bytes.truncate(most as usize);
            }
            return Got::Body { url, bytes };
        }
        Got::Refused
    }
}

impl Default for Asker {
    fn default() -> Self {
        Asker::new()
    }
}

/// Asks each site for its icon, `AT_A_TIME` at a time, and gives each
/// host with what it came to. Nothing about one site goes to another.
pub fn fetch_all(asker: &Asker, sites: &[Site]) -> Vec<(String, Fetched)> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;
    let next = AtomicUsize::new(0);
    let found = Mutex::new(Vec::with_capacity(sites.len()));
    std::thread::scope(|scope| {
        for _ in 0..AT_A_TIME.min(sites.len()) {
            scope.spawn(|| {
                while let Some(site) = sites.get(next.fetch_add(1, Ordering::SeqCst)) {
                    let fetched = asker.fetch(site);
                    found
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .push((site.host.clone(), fetched));
                }
            });
        }
    });
    found
        .into_inner()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Whether an error means nothing answered: the name wasn't found, no
/// connection was made, or it ran out of time.
fn no_answer(e: &net::Error) -> bool {
    matches!(
        e,
        net::Error::HostNotFound
            | net::Error::ConnectionFailed
            | net::Error::Timeout(_)
            | net::Error::Io(_)
    )
}

/// `<scheme>://<authority>` of an absolute `http` or `https` address.
fn origin_of(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    (!authority.is_empty()).then(|| format!("{scheme}://{authority}"))
}

/// `href` as an absolute address, read from `base` (an absolute `http` or
/// `https` address): another scheme, a `data:` address, or a fragment alone
/// is None. The fragment is left off.
pub fn resolve(base: &str, href: &str) -> Option<String> {
    let href = href.trim();
    let href = href.split('#').next().unwrap_or("");
    if href.is_empty() {
        return None;
    }
    let scheme = base.split_once("://")?.0;
    if let Some(rest) = href.strip_prefix("//") {
        return Some(format!("{scheme}://{rest}"));
    }
    if let Some((given, _)) = href.split_once(':') {
        let is_scheme = !given.is_empty()
            && given
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
            && !given.contains('/');
        if is_scheme {
            let given = given.to_ascii_lowercase();
            return (given == "http" || given == "https").then(|| href.to_owned());
        }
    }
    let origin = origin_of(base)?;
    if href.starts_with('/') {
        return Some(format!("{origin}{href}"));
    }
    let path = base[origin.len()..].split(['?', '#']).next().unwrap_or("");
    let directory = match path.rfind('/') {
        Some(at) => &path[..=at],
        None => "/",
    };
    let joined = if href.starts_with('?') {
        format!("{path}{href}")
    } else {
        format!("{directory}{href}")
    };
    Some(format!("{origin}{joined}"))
}

/// The icons a page declares, best first: each `<link>` whose `rel` has
/// `icon` (or `apple-touch-icon`) in it, never a `data:` address, and never
/// one that says it's an SVG, which isn't drawn from a website
/// (`pictures::FETCHED`). The smallest at least 64 pixels by its `sizes`
/// first, then the largest below that (`apple-touch-icon` with no sizes
/// counts as 180, anything else with none as 32).
pub fn declared(html: &str) -> Vec<String> {
    let lower = html.to_ascii_lowercase();
    let mut found: Vec<(u32, usize, String)> = Vec::new();
    let mut from = 0;
    while let Some(at) = lower[from..].find("<link") {
        let start = from + at + "<link".len();
        let Some((attributes, end)) = attributes(html, start) else {
            break;
        };
        from = end;
        let rel = attributes
            .iter()
            .find(|(n, _)| n == "rel")
            .map(|(_, v)| v.to_ascii_lowercase())
            .unwrap_or_default();
        let tokens: Vec<&str> = rel.split_ascii_whitespace().collect();
        let touch = tokens
            .iter()
            .any(|t| *t == "apple-touch-icon" || *t == "apple-touch-icon-precomposed");
        if !tokens.contains(&"icon") && !touch {
            continue;
        }
        let Some(href) = attributes.iter().find(|(n, _)| n == "href").map(|(_, v)| v) else {
            continue;
        };
        let href = unescape(href.trim());
        if href.is_empty() || href.to_ascii_lowercase().starts_with("data:") {
            continue;
        }
        let value = |name: &str| {
            attributes
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, v)| v.to_ascii_lowercase())
                .unwrap_or_default()
        };
        let (kind, sizes) = (value("type"), value("sizes"));
        let path = href
            .split(['?', '#'])
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        if kind.contains("svg") || sizes.trim() == "any" || path.ends_with(".svg") {
            continue;
        }
        let largest = sizes
            .split_ascii_whitespace()
            .filter_map(|s| {
                let (w, h) = s.split_once('x')?;
                Some(w.parse::<u32>().ok()?.max(h.parse::<u32>().ok()?))
            })
            .max()
            .unwrap_or(if touch { 180 } else { 32 });
        let rank = if largest >= 64 {
            1_000 + largest.min(100_000)
        } else {
            200_000 - largest
        };
        found.push((rank, found.len(), href));
    }
    found.sort();
    found.into_iter().map(|(_, _, href)| href).collect()
}

/// A tag's attributes from `start` (just after its name) to its `>`, each
/// name in lower case with its value (quoted with `"` or `'`, or not), and
/// where the tag ends.
fn attributes(html: &str, start: usize) -> Option<(Vec<(String, String)>, usize)> {
    let bytes = html.as_bytes();
    let mut at = start;
    let mut found = Vec::new();
    loop {
        while at < bytes.len() && (bytes[at].is_ascii_whitespace() || bytes[at] == b'/') {
            at += 1;
        }
        if at >= bytes.len() {
            return None;
        }
        if bytes[at] == b'>' {
            return Some((found, at + 1));
        }
        let name_start = at;
        while at < bytes.len()
            && !bytes[at].is_ascii_whitespace()
            && !matches!(bytes[at], b'=' | b'>' | b'/')
        {
            at += 1;
        }
        let name = html[name_start..at].to_ascii_lowercase();
        while at < bytes.len() && bytes[at].is_ascii_whitespace() {
            at += 1;
        }
        let mut value = String::new();
        if at < bytes.len() && bytes[at] == b'=' {
            at += 1;
            while at < bytes.len() && bytes[at].is_ascii_whitespace() {
                at += 1;
            }
            if at < bytes.len() && (bytes[at] == b'"' || bytes[at] == b'\'') {
                let quote = bytes[at];
                let value_start = at + 1;
                let value_end =
                    value_start + bytes[value_start..].iter().position(|&b| b == quote)?;
                value = html[value_start..value_end].to_owned();
                at = value_end + 1;
            } else {
                let value_start = at;
                while at < bytes.len() && !bytes[at].is_ascii_whitespace() && bytes[at] != b'>' {
                    at += 1;
                }
                value = html[value_start..at].to_owned();
            }
        }
        if name.is_empty() {
            // Only `=` stops a name before it starts: past it, and on.
            if at == name_start {
                at += 1;
            }
            continue;
        }
        found.push((name, value));
    }
}

/// The few character references an icon's address has in practice.
fn unescape(text: &str) -> String {
    text.replace("&amp;", "&")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&#x2F;", "/")
        .replace("&#47;", "/")
}

/// One site's kept answer: when it was asked (milliseconds since 1970),
/// and its icon, or none.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Kept {
    pub at: u64,
    pub png: Option<Vec<u8>>,
}

/// A vault's kept website icons, by host, as its body keeps them
/// (encrypted): `{"v":1,"sites":{"<host>":{"at":<ms>,"png":"<base64>"}}}`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Cache {
    pub sites: BTreeMap<String, Kept>,
}

impl Cache {
    /// What a vault keeps, read leniently: a site whose entry isn't one is
    /// left out, and anything that isn't a cache at all is an empty one.
    pub fn parse(text: &str) -> Cache {
        let Ok(value) = serde_json::from_str::<Value>(text) else {
            return Cache::default();
        };
        if value["v"].as_u64() != Some(1) {
            return Cache::default();
        }
        let mut sites = BTreeMap::new();
        for (host, entry) in value["sites"].as_object().into_iter().flatten() {
            let Some(at) = entry["at"].as_u64() else {
                continue;
            };
            let png = match &entry["png"] {
                Value::Null => None,
                Value::String(encoded) => match STANDARD.decode(encoded) {
                    Ok(png) if png.starts_with(b"\x89PNG\r\n\x1a\n") => Some(png),
                    _ => continue,
                },
                _ => continue,
            };
            sites.insert(host.clone(), Kept { at, png });
        }
        Cache { sites }
    }

    pub fn text(&self) -> String {
        let sites: serde_json::Map<String, Value> = self
            .sites
            .iter()
            .map(|(host, kept)| {
                (
                    host.clone(),
                    json!({ "at": kept.at, "png": kept.png.as_ref().map(|png| STANDARD.encode(png)) }),
                )
            })
            .collect();
        json!({ "v": 1, "sites": sites }).to_string()
    }

    /// Whether a host is due to be asked: never asked, asked more than
    /// `KEPT_FOR_MS` ago, or dated more than a day ahead of `now`.
    pub fn due(&self, host: &str, now: u64) -> bool {
        match self.sites.get(host) {
            None => true,
            Some(kept) => {
                kept.at > now.saturating_add(AHEAD_MS) || now.saturating_sub(kept.at) > KEPT_FOR_MS
            }
        }
    }

    /// What `fetched` came to, kept as of `now`: nothing for no answer.
    /// Whether anything changed.
    pub fn put(&mut self, host: &str, fetched: Fetched, now: u64) -> bool {
        let png = match fetched {
            Fetched::Icon(png) => Some(png),
            Fetched::None => None,
            Fetched::NoAnswer => return false,
        };
        self.sites.insert(host.to_owned(), Kept { at: now, png });
        true
    }

    /// Only the hosts `keep` has, and within `MOST_KEPT` sites and
    /// `MOST_KEPT_BYTES` of icons, the oldest going first.
    pub fn trimmed(&mut self, keep: &[&str]) {
        self.sites.retain(|host, _| keep.contains(&host.as_str()));
        let bytes = |sites: &BTreeMap<String, Kept>| {
            sites
                .values()
                .map(|k| k.png.as_ref().map_or(0, Vec::len))
                .sum::<usize>()
        };
        while self.sites.len() > MOST_KEPT || bytes(&self.sites) > MOST_KEPT_BYTES {
            let Some(oldest) = self
                .sites
                .iter()
                .min_by_key(|(_, kept)| kept.at)
                .map(|(host, _)| host.clone())
            else {
                break;
            };
            self.sites.remove(&oldest);
        }
    }
}

/// Now, in milliseconds since 1970, as the cache counts: in test builds,
/// later by what a test asked (`test_hooks::later`).
pub fn now_ms() -> u64 {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    now.saturating_add(test_hooks::later_ms())
}

/// What tests can change (the test-hooks feature, never in a release):
/// letting the core ask stand-in sites on this computer, and making the
/// clock later, so a kept icon is a month old.
pub mod test_hooks {
    #[cfg(feature = "test-hooks")]
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    #[cfg(feature = "test-hooks")]
    static HERE: AtomicBool = AtomicBool::new(false);
    #[cfg(feature = "test-hooks")]
    static LATER: AtomicU64 = AtomicU64::new(0);

    /// Whether stand-in sites on this computer may be asked.
    #[cfg(feature = "test-hooks")]
    pub fn here() -> bool {
        HERE.load(Ordering::SeqCst)
    }

    #[cfg(not(feature = "test-hooks"))]
    pub fn here() -> bool {
        false
    }

    /// How much later than the clock the cache counts, in milliseconds.
    #[cfg(feature = "test-hooks")]
    pub fn later_ms() -> u64 {
        LATER.load(Ordering::SeqCst)
    }

    #[cfg(not(feature = "test-hooks"))]
    pub fn later_ms() -> u64 {
        0
    }

    #[cfg(feature = "test-hooks")]
    pub fn set_here(here: bool) {
        HERE.store(here, Ordering::SeqCst);
    }

    #[cfg(feature = "test-hooks")]
    pub fn set_later_days(days: u64) {
        LATER.store(days.saturating_mul(24 * 60 * 60 * 1000), Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests;
