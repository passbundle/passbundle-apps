//! A pretend network, for site icons' tests (site_icons/tests.rs): names are
//! looked up in its own list, as the system would look them up, an IP
//! address is itself, and nothing is ever connected to. Each connection
//! writes down the addresses it was given and fails, as if none answered.
//! So a test can say what a name is, with no DNS, and see which addresses a
//! request would have connected to.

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
