//! The core's one way out to the network (docs/core.md, "One way out to the
//! network"): every HTTP client in the core is made here, and each says what
//! it's for. Nothing else in the core names the HTTP library, and
//! `tools/check-network.py` fails CI if something does, so a request can't be
//! added without a purpose.
//!
//! Each client has its own settings, all of them here. They differ on
//! purpose, so there are no shared defaults. What every client has: proxy
//! settings from the environment, read as ureq reads them as the client is
//! made (`Proxying`), but never a proxy for this computer (`this_computer`),
//! and nothing sent where a proxy is set that PassBundle can't use; no
//! redirects followed, which each client says; and the same TLS (`tls`):
//! rustls with aws-lc-rs, whose key agreement offers X25519MLKEM768 first.
//! What ureq's own defaults add: 10 idle connections (3 to a host, 15
//! seconds) where a client doesn't say, and no cookies or compression, which
//! are features the core doesn't turn on.
//!
//! Builds with the test-hooks feature make every client over `recorder`,
//! which can write down and refuse everything below it. Other builds, and so
//! every release, don't have it at all.

use std::net::IpAddr;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use rustls::crypto::CryptoProvider;
use ureq::config::ConfigBuilder;
use ureq::middleware::{Middleware, MiddlewareNext};
use ureq::tls::TlsConfig;
use ureq::typestate::{AgentScope, WithBody, WithoutBody};
use ureq::{Agent, Proxy, ProxyProtocol, RequestBuilder};

// What the rest of the core needs of the library: what's sent, what comes
// back, errors, and the certificates to trust. None of them makes a client,
// or a request without one.
#[cfg(any(test, feature = "test-trust"))]
pub(crate) use ureq::tls::Certificate;
pub(crate) use ureq::tls::RootCerts;
pub(crate) use ureq::{http, Body, Error, SendBody};

#[cfg(feature = "test-hooks")]
pub mod recorder;

#[cfg(test)]
mod tls_tests;

/// What a client is for. Making one takes a purpose, so there's none for
/// "other": a new kind of request adds its own, and whoever reviews it sees
/// what it's for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Purpose {
    /// An account's PassBundle server: the one it's on, or the one someone is
    /// signing in to, making an account on, or checking the address of. An
    /// attachment's file may come from another HTTPS address the server gives.
    AccountServer,
    /// A website's Digital Asset Links, from the website itself: whether it
    /// lets an Android app use its sign-ins.
    AssetLinks,
    /// GitHub, for a newer PassBundle on Windows and Linux: checking for one,
    /// and downloading it. The Mac's and Android's updaters are their own
    /// (Updater.swift, Updater.kt).
    Updates,
    /// Have I Been Pwned's Pwned Passwords, for a new master password: only
    /// the first 5 characters of its SHA-1 hash (pwned_passwords.rs).
    PwnedPasswords,
}

impl Purpose {
    /// Every purpose there is, for the tests.
    pub const ALL: [Purpose; 4] = [
        Purpose::AccountServer,
        Purpose::AssetLinks,
        Purpose::Updates,
        Purpose::PwnedPasswords,
    ];
}

/// An HTTP client. It only makes requests: the library's own client inside,
/// which could be turned into one with other settings, never leaves here.
/// Clones share their connections.
#[derive(Clone)]
pub(crate) struct Client {
    agent: Agent,
    /// Whether it has a proxy, which a request to this computer is told not
    /// to use.
    proxied: bool,
}

impl Client {
    /// The only place the core makes one: with the environment's proxy, or
    /// none, and a check before each request where that proxy can't be used.
    fn new(purpose: Purpose, config: ConfigBuilder<AgentScope>) -> Client {
        let proxying = Proxying::from_environment();
        let proxied = proxying.proxy().is_some();
        let config = config.proxy(proxying.proxy());
        let config = match proxying {
            Proxying::Usable(_) => config,
            unusable => config.middleware(unusable),
        };
        Client {
            agent: Self::agent(purpose, config.build()),
            proxied,
        }
    }

    #[cfg(not(feature = "test-hooks"))]
    fn agent(_purpose: Purpose, config: ureq::config::Config) -> Agent {
        config.into()
    }

    /// In test builds, over the recorder.
    #[cfg(feature = "test-hooks")]
    fn agent(purpose: Purpose, config: ureq::config::Config) -> Agent {
        recorder::agent(purpose, config)
    }

    pub(crate) fn get(&self, url: impl AsRef<str>) -> RequestBuilder<WithoutBody> {
        self.straight(self.agent.get(url.as_ref()), url.as_ref())
    }

    pub(crate) fn post(&self, url: impl AsRef<str>) -> RequestBuilder<WithBody> {
        self.straight(self.agent.post(url.as_ref()), url.as_ref())
    }

    pub(crate) fn put(&self, url: impl AsRef<str>) -> RequestBuilder<WithBody> {
        self.straight(self.agent.put(url.as_ref()), url.as_ref())
    }

    pub(crate) fn delete(&self, url: impl AsRef<str>) -> RequestBuilder<WithoutBody> {
        self.straight(self.agent.delete(url.as_ref()), url.as_ref())
    }

    /// A request to this computer goes straight there, never through the
    /// proxy: over plain HTTP the proxy would read it (a sign-in's login
    /// hash and tokens), and it would take the address as its own computer.
    /// No client follows a redirect, so this is the only address it goes to.
    fn straight<B>(&self, request: RequestBuilder<B>, url: &str) -> RequestBuilder<B> {
        let here = url
            .parse::<http::Uri>()
            .is_ok_and(|uri| uri.host().is_some_and(this_computer));
        if self.proxied && here {
            request.config().proxy(None).build()
        } else {
            request
        }
    }
}

/// Whether a host is this computer: `localhost` (in any case), an address
/// in 127.0.0.0/8, or `::1` (an IPv6 address with or without its
/// brackets). The one check both for plain HTTP, which the core allows only
/// to this computer (server.rs, `allowed`), and for proxies, which are
/// never used for it. Names ending in `.localhost`, and `localhost.` with
/// DNS's dot, aren't: not every system answers them itself, and one that
/// asks DNS could be told another computer's address, which a sign-in's
/// login hash would then reach over plain HTTP.
pub(crate) fn this_computer(host: &str) -> bool {
    let host = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(address)) => address.is_loopback(),
        Ok(IpAddr::V6(address)) => {
            address.is_loopback() || address.to_ipv4_mapped().is_some_and(|a| a.is_loopback())
        }
        Err(_) => false,
    }
}

/// Where ureq reads a proxy from, in its order (`Proxy::try_from_env`): the
/// first one set that it can read is used, for HTTP and HTTPS alike.
const PROXY_SETTINGS: [&str; 6] = [
    "ALL_PROXY",
    "all_proxy",
    "HTTPS_PROXY",
    "https_proxy",
    "HTTP_PROXY",
    "http_proxy",
];

/// The proxy the environment sets, as ureq reads it (its names, order, and
/// parser), read as a client is made. ureq is built without SOCKS, and
/// passes over a setting it can't read, so on its own it would send a
/// request with either straight to its address, unasked (or, for a SOCKS
/// proxy that looks names up itself, fail as if nothing answered).
#[derive(Clone)]
enum Proxying {
    /// None, or an HTTP or HTTPS proxy, which ureq uses for every address
    /// but this computer's and those `NO_PROXY` names.
    Usable(Option<Proxy>),
    /// One PassBundle can't use, and its setting's name (never its value):
    /// a SOCKS proxy, or, with no proxy ureq can read, a setting it can't.
    /// Nothing else goes anywhere: requests to this computer and to what
    /// `NO_PROXY` names (`except`, read by ureq's own parser) go straight
    /// there, as they would with a proxy, and the rest are refused before
    /// anything's looked up or sent.
    Unusable {
        setting: &'static str,
        socks: bool,
        except: Option<Proxy>,
    },
}

impl Proxying {
    fn from_environment() -> Proxying {
        let read = Proxy::try_from_env();
        let mut unreadable = None;
        for setting in PROXY_SETTINGS {
            match std::env::var(setting) {
                // Empty is unset, as ureq and curl take it.
                Err(std::env::VarError::NotPresent) => continue,
                Ok(value) if value.is_empty() => continue,
                Ok(value) if Proxy::new(&value).is_ok() => {
                    // The one ureq read, with NO_PROXY's addresses.
                    return match read {
                        Some(proxy) if !is_http(&proxy) => Proxying::Unusable {
                            setting,
                            socks: true,
                            except: Some(proxy),
                        },
                        read => Proxying::Usable(read),
                    };
                }
                // Not a proxy's address ureq can read, or not text.
                _ => {
                    unreadable.get_or_insert(setting);
                }
            }
        }
        match unreadable {
            Some(setting) => Proxying::Unusable {
                setting,
                socks: false,
                except: no_proxy(),
            },
            None => Proxying::Usable(None),
        }
    }

    /// The proxy ureq is to use.
    fn proxy(&self) -> Option<Proxy> {
        match self {
            Proxying::Usable(proxy) => proxy.clone(),
            Proxying::Unusable { .. } => None,
        }
    }
}

fn is_http(proxy: &Proxy) -> bool {
    matches!(proxy.protocol(), ProxyProtocol::Http | ProxyProtocol::Https)
}

/// The addresses `NO_PROXY` (or else `no_proxy`) names, each read by ureq's
/// own parser, as it reads them for a proxy (`NoProxy::try_from_env`).
fn no_proxy() -> Option<Proxy> {
    let names = ["NO_PROXY", "no_proxy"]
        .into_iter()
        .find_map(|setting| std::env::var(setting).ok())?;
    names
        .split(',')
        .fold(Proxy::builder(ProxyProtocol::Http), |proxy, name| {
            proxy.no_proxy(name)
        })
        .build()
        .ok()
}

impl Middleware for Proxying {
    /// Refuses a request the proxy it should go through can't take, before
    /// anything's looked up or sent: every one but those to this computer
    /// and to what `NO_PROXY` names.
    fn handle(
        &self,
        request: http::Request<SendBody>,
        next: MiddlewareNext,
    ) -> std::result::Result<http::Response<Body>, Error> {
        if let Proxying::Unusable {
            setting,
            socks,
            except,
        } = self
        {
            let uri = request.uri();
            let straight = uri.host().is_some_and(this_computer)
                || except.as_ref().is_some_and(|proxy| proxy.is_no_proxy(uri));
            if !straight {
                return Err(Error::Other(Box::new(UnusableProxy {
                    setting,
                    socks: *socks,
                })));
            }
        }
        next.handle(request)
    }
}

/// What a request refused for an unusable proxy fails with (`Proxying`):
/// the setting's name, and whether it's a SOCKS proxy or one that can't be
/// read. Error::unreached says it in the core's words.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct UnusableProxy {
    pub setting: &'static str,
    pub socks: bool,
}

impl std::fmt::Display for UnusableProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let what = if self.socks {
            "a SOCKS proxy"
        } else {
            "a proxy it can't read"
        };
        write!(f, "{} sets {what}, so nothing was sent", self.setting)
    }
}

impl std::error::Error for UnusableProxy {}

/// Whether a request was refused for an unusable proxy, and which.
pub(crate) fn unusable_proxy(e: &Error) -> Option<UnusableProxy> {
    match e {
        Error::Other(inner) => inner.downcast_ref::<UnusableProxy>().copied(),
        _ => None,
    }
}

/// Every client's TLS, with the certificates it trusts (`roots`, checked as
/// they always were): rustls with aws-lc-rs (meta DESIGN.md, "Quantum-safe
/// encryption", "TLS"). Its key agreement offers X25519MLKEM768 first, the
/// post-quantum hybrid with X25519, so a recording of the traffic can't be
/// opened later by a quantum computer wherever the server takes it; then
/// P-384, X25519, and P-256 (rustls's order), so a server that doesn't still
/// connects. Never ring, which has no ML-KEM: ureq is built without it, and
/// would have no provider at all without this one.
fn tls(roots: RootCerts) -> TlsConfig {
    static AWS_LC_RS: LazyLock<Arc<CryptoProvider>> =
        LazyLock::new(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()));
    TlsConfig::builder()
        .root_certs(roots)
        .unversioned_rustls_crypto_provider(Arc::clone(&AWS_LC_RS))
        .build()
}

/// Says which client version's format the core reads, on every call.
fn client_version(
    mut request: http::Request<SendBody>,
    next: ureq::middleware::MiddlewareNext,
) -> std::result::Result<http::Response<Body>, Error> {
    request.headers_mut().insert(
        "Bitwarden-Client-Version",
        http::HeaderValue::from_static(crate::server::CLIENT_VERSION),
    );
    next.handle(request)
}

/// For an account's server (server.rs). Some of its calls set their own
/// timeouts. No redirect is followed: one would take the request's other
/// headers (an email, this device's id) wherever it points, and no call
/// needs one. server.rs says what each call's redirect means.
pub(crate) fn account_server(https_only: bool, roots: RootCerts) -> Client {
    Client::new(
        Purpose::AccountServer,
        Agent::config_builder()
            .https_only(https_only)
            .http_status_as_error(false)
            .max_redirects(0)
            .timeout_global(Some(Duration::from_secs(30)))
            .user_agent(format!("PassBundle/{}", crate::version()))
            .tls_config(tls(roots))
            .middleware(client_version),
    )
}

/// For a website's asset links (asset_links.rs).
pub(crate) fn asset_links() -> Client {
    Client::new(
        Purpose::AssetLinks,
        Agent::config_builder()
            .http_status_as_error(false)
            .max_redirects(0)
            .timeout_global(Some(Duration::from_secs(10)))
            // Not "PassBundle": a site whose file is fetched shouldn't learn
            // which password manager its visitor uses.
            .user_agent("assetlinks-fetcher")
            .tls_config(tls(RootCerts::PlatformVerifier)),
    )
}

/// For the updater (updates/fetch.rs), a new one for each file it gets.
/// `loopback` is for a test's stand-in for GitHub on this computer, over
/// plain HTTP.
#[cfg(not(phone))]
pub(crate) fn updates(loopback: bool, seconds: u64) -> Client {
    Client::new(
        Purpose::Updates,
        Agent::config_builder()
            .http_status_as_error(false)
            .max_redirects(0)
            // A connection of its own for each request, redirects too: a server
            // that hangs up after answering, without saying it will, can't make
            // the next request fail on a connection that's gone.
            .max_idle_connections(0)
            .max_idle_connections_per_host(0)
            .https_only(!loopback)
            .timeout_connect(Some(Duration::from_secs(15)))
            .timeout_global(Some(Duration::from_secs(seconds.max(1) + 5)))
            .user_agent("PassBundle")
            .tls_config(tls(RootCerts::PlatformVerifier)),
    )
}

/// For Have I Been Pwned's Pwned Passwords (pwned_passwords.rs), asked
/// about a new master password: the service's own address, over HTTPS, or
/// with `loopback` a test's stand-in on this computer over plain HTTP. No
/// redirects, so the answer is the service's; 10 seconds, after which the
/// password is taken and asked about again at the next unlock.
pub(crate) fn pwned_passwords(loopback: bool) -> Client {
    Client::new(
        Purpose::PwnedPasswords,
        Agent::config_builder()
            .https_only(!loopback)
            .http_status_as_error(false)
            .max_redirects(0)
            .timeout_global(Some(Duration::from_secs(10)))
            .user_agent("PassBundle")
            .tls_config(tls(RootCerts::PlatformVerifier)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn this_computer_is_every_loopback_address_and_name_and_nothing_else() {
        for here in [
            "localhost",
            "LOCALHOST",
            "127.0.0.1",
            "127.0.0.2",
            "127.255.255.255",
            "::1",
            "[::1]",
            "0:0:0:0:0:0:0:1",
            "[::ffff:127.0.0.1]",
            "::ffff:127.1.2.3",
        ] {
            assert!(this_computer(here), "{here}");
        }
        for elsewhere in [
            "vault.example.test",
            "localhost.",
            "vault.localhost",
            "a.b.localhost.",
            "localhost.example.test",
            "localhost.localdomain",
            "notlocalhost",
            "127.0.0.1.example.test",
            "128.0.0.1",
            "126.255.255.255",
            "0.0.0.0",
            "::",
            "::2",
            "[::ffff:10.0.0.1]",
            "192.0.2.1",
            "2001:db8::1",
            "",
        ] {
            assert!(!this_computer(elsewhere), "{elsewhere}");
        }
    }
}
