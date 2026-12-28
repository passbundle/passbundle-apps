//! A pretend network, for site icons' tests (site_icons/tests.rs): names are
//! looked up in its own list, as the system would look them up, an IP
//! address is itself, and nothing is ever connected to. Each connection
//! writes down the addresses it was given and fails, as if none answered.
//! So a test can say what a name is, with no DNS, and see which addresses a
//! request would have connected to.
//!
//! And answers without a network, for the core's own unit tests of account
//! calls (`answering`, app/personal_tests.rs): while a test runs inside it,
//! every client made on that test's thread hands each request to the test's
//! function, which answers with a status and a body; nothing is looked up or
//! connected to. Only in the core's unit tests (`cfg(test)`), never in a
//! build the apps use, and never for the integration tests in `tests/`,
//! which stand in for a server on this computer's loopback address.

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};

use ureq::config::Config;
use ureq::http::Uri;
use ureq::unversioned::resolver::{ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{ConnectionDetails, Connector, NextTimeout, Transport};
use ureq::{Agent, Error};

use super::{Client, PublicOnly};

#[derive(Debug, Clone)]
pub(crate) struct Pretend {
    /// Each name and an address it is, in order: a name with several
    /// addresses is in it once for each.
    names: Arc<Vec<(String, IpAddr)>>,
    /// The addresses each connection was given, in order.
    tried: Arc<Mutex<Vec<Vec<SocketAddr>>>>,
}

impl Pretend {
    /// A network where each name is the addresses it's paired with, in
    /// order, and no other name is found.
    pub(crate) fn new(names: &[(&str, &str)]) -> Pretend {
        let names = names
            .iter()
            .map(|(name, address)| {
                (
                    name.to_ascii_lowercase(),
                    address.parse::<IpAddr>().unwrap(),
                )
            })
            .collect();
        Pretend {
            names: Arc::new(names),
            tried: Arc::default(),
        }
    }

    /// Site icons' client, with its own checks (`PublicOnly`), over this
    /// network.
    pub(crate) fn site_icons(&self, here: bool) -> Client {
        Client::made(super::site_icons_settings(), true, |config| {
            let resolver = PublicOnly {
                inner: self.clone(),
                here,
            };
            Agent::with_parts(config, self.clone(), resolver)
        })
    }

    /// The addresses each connection since the last call was given
    /// (`host:port`), which the next call leaves out.
    pub(crate) fn take_tried(&self) -> Vec<Vec<String>> {
        let mut tried = self.tried.lock().unwrap_or_else(PoisonError::into_inner);
        std::mem::take(&mut *tried)
            .into_iter()
            .map(|addresses| addresses.iter().map(SocketAddr::to_string).collect())
            .collect()
    }
}

impl Resolver for Pretend {
    fn resolve(
        &self,
        uri: &Uri,
        _config: &Config,
        _timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, Error> {
        let host = uri.host().unwrap_or_default();
        let host = host
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .unwrap_or(host)
            .to_ascii_lowercase();
        let https = uri.scheme_str() == Some("https");
        let port = uri.port_u16().unwrap_or(if https { 443 } else { 80 });
        let found: Vec<IpAddr> = match host.parse::<IpAddr>() {
            Ok(ip) => vec![ip],
            Err(_) => self
                .names
                .iter()
                .filter(|(name, _)| *name == host)
                .map(|(_, ip)| *ip)
                .collect(),
        };
        if found.is_empty() {
            return Err(Error::HostNotFound);
        }
        let mut addresses = self.empty();
        for ip in found {
            addresses.push(SocketAddr::new(ip, port));
        }
        Ok(addresses)
    }
}

impl Connector for Pretend {
    type Out = Box<dyn Transport>;

    fn connect(
        &self,
        details: &ConnectionDetails,
        _chained: Option<()>,
    ) -> Result<Option<Self::Out>, Error> {
        self.tried
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(details.addrs.to_vec());
        Err(Error::ConnectionFailed)
    }
}

/// A stand-in for an account server and the leaked password check, with
/// no listener: the method, the path, the `Authorization` header (None
/// without one), and the body, answered with a status (0 for no answer at
/// all, as offline) and a body. Only clients made on the test's thread use
/// these answers.
type Reply = std::sync::Arc<dyn Fn(&str, &str, Option<&str>, &str) -> (u16, String) + Send + Sync>;
thread_local! {
    static ANSWER: std::cell::RefCell<Option<Reply>> = const { std::cell::RefCell::new(None) };
}
pub(crate) fn answering<T>(
    reply: impl Fn(&str, &str, &str) -> (u16, String) + Send + Sync + 'static,
    test: impl FnOnce() -> T,
) -> T {
    answering_with_authorization(move |method, path, _, body| reply(method, path, body), test)
}

/// `answering`, with each request's `Authorization` header too: for a
/// stand-in that tells a session's bearer from a recovery session's
/// (getting_back/tests.rs).
pub(crate) fn answering_with_authorization<T>(
    reply: impl Fn(&str, &str, Option<&str>, &str) -> (u16, String) + Send + Sync + 'static,
    test: impl FnOnce() -> T,
) -> T {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            ANSWER.set(None);
        }
    }
    let _reset = Reset;
    ANSWER.set(Some(Arc::new(reply)));
    test()
}

pub(super) fn with_answers(
    config: super::ConfigBuilder<super::AgentScope>,
) -> super::ConfigBuilder<super::AgentScope> {
    match ANSWER.with_borrow(Clone::clone) {
        Some(reply) => config.middleware(Answers(reply)),
        None => config,
    }
}

struct Answers(Reply);
impl super::Middleware for Answers {
    fn handle(
        &self,
        request: super::http::Request<super::SendBody>,
        _next: super::MiddlewareNext,
    ) -> Result<super::http::Response<super::Body>, Error> {
        use std::io::Read;
        let (parts, body) = request.into_parts();
        let mut data = zeroize::Zeroizing::new(String::new());
        body.into_reader().read_to_string(&mut data).unwrap();
        let authorization = parts
            .headers
            .get("Authorization")
            .and_then(|value| value.to_str().ok());
        let (status, text) = (self.0)(
            parts.method.as_str(),
            parts.uri.path(),
            authorization,
            &data,
        );
        if status == 0 {
            return Err(Error::ConnectionFailed);
        }
        Ok(super::http::Response::builder()
            .status(status)
            .body(super::Body::builder().data(text))
            .unwrap())
    }
}
