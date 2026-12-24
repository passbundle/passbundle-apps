//! Writes down what the core's HTTP clients look up and connect to, and can
//! refuse all of it (docs/core.md, "One way out to the network"). Only in
//! builds with the test-hooks feature, never a release
//! (tools/check-recorder.sh checks). A test turns it on:
//!
//! ```ignore
//! let network = Recorder::start(Mode::Refuse);
//! // ... use the core ...
//! assert_eq!(network.contacts(), []);
//! ```
//!
//! It's under everything a feature can set: in builds with the feature,
//! every client `net.rs` makes has this module's resolver and connector from
//! the start (`agent`), and each is the one a release uses, behind a check:
//! ureq's own, or for site icons, the resolver that keeps only public
//! addresses (net.rs, `PublicOnly`) over ureq's. A request's own settings
//! (its timeouts, redirects, proxy, or TLS) can't replace either. Each
//! connection is checked too, since ureq sends a request on one it kept
//! without asking the connector, and through a proxy without asking the
//! resolver either:
//! - While a recorder is on, no kept connection is used again, so every
//!   request makes its own, which is written down. One kept from before the
//!   recorder started isn't used either, and the same goes for a client made
//!   before then.
//! - One in the middle of a request when the recorder starts is written down
//!   as `Step::Kept` when the send or read it's in ends, or at its next one,
//!   and refused there when refusing.
//! - A lookup or connection that had begun is finished before `start`
//!   returns.
//!
//! It also writes down the time each step was given (`Limit`): each lookup,
//! connection, and send or read on one, with the limit nearest then, so a
//! test can see that no step can wait forever.
//!
//! What it can't see: anything that isn't one of these clients. That's
//! single sign-on's listener (sso.rs), programs the core starts, what the OS
//! does itself (looking up whether a certificate was revoked, or its own
//! security key and sign-in windows), and the apps' Dart, Swift, and Kotlin.
//! Closing a connection from before the recorder started isn't written down.

use std::net::IpAddr;
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use ureq::config::Config;
use ureq::http::Uri;
use ureq::unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{
    Buffers, ConnectionDetails, Connector, DefaultConnector, NextTimeout, Transport,
};
use ureq::{Agent, Error, ProxyProtocol, Timeout};

use super::{Client, Purpose, RootCerts};

/// What a refused connection fails with. tools/check-recorder.sh looks for
/// it in builds: there with the test-hooks feature, and not without it.
const REFUSED: &str = "PassBundle's network recorder refused this connection";

/// What a recorder does with what it writes down.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Lets it through.
    Record,
    /// Refuses it, as when there's no network: a lookup finds nothing, and
    /// nothing answers a connection.
    Refuse,
}

/// What a client was about to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Look up a name. An IP address needs no lookup, so it never has one.
    Lookup,
    /// Connect.
    Connect,
    /// Send or read on a connection made before the recorder started.
    Kept,
}

/// Something a client looked up, connected to, or had a connection to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Contact {
    pub purpose: Purpose,
    pub step: Step,
    /// The name or IP address, as the request has it (an IPv6 address
    /// without its brackets).
    pub host: String,
    pub port: u16,
    /// The proxy (`host:port`) it would go through, where the environment
    /// sets one. The proxy's own lookup and connection are contacts too,
    /// once this one is let through. Never a SOCKS proxy: net.rs refuses a
    /// request that would need one before it gets here.
    pub proxy: Option<String>,
}

/// Which of a request's limits was nearest as a step of it began (ureq's
/// `Timeout`): the step's own, or the whole request's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wait {
    /// The whole request's, or, with no time left at all, none.
    Whole,
    Lookup,
    Connect,
    /// Sending the request, before its body.
    Request,
    /// Sending its body.
    RequestBody,
    /// Waiting for the answer to start.
    Answer,
    /// Reading the answer's body.
    AnswerBody,
}

/// The time a client gave a step of a request (a lookup, a connection, or a
/// send or read on one) as it began, and which limit that was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limit {
    pub wait: Wait,
    /// What's left of it, or None when nothing limits the step.
    pub left: Option<Duration>,
}

impl Limit {
    fn of(timeout: NextTimeout) -> Limit {
        let wait = match timeout.reason {
            Timeout::Resolve => Wait::Lookup,
            Timeout::Connect => Wait::Connect,
            Timeout::SendRequest | Timeout::Await100 => Wait::Request,
            Timeout::SendBody => Wait::RequestBody,
            Timeout::RecvResponse => Wait::Answer,
            Timeout::RecvBody => Wait::AnswerBody,
            _ => Wait::Whole,
        };
        let left = (!timeout.after.is_not_happening()).then(|| *timeout.after);
        Limit { wait, left }
    }
}

struct State {
    /// None when no recorder is on.
    mode: Option<Mode>,
    /// Which recording this is. What's let through keeps the number it was
    /// let through in, so what's from before this one is known by it.
    run: u64,
    /// Lookups and connections let through and not finished: in this run,
    /// and from before it.
    going: usize,
    going_before: usize,
    contacts: Vec<Contact>,
    limits: Vec<Limit>,
}

static STATE: Mutex<State> = Mutex::new(State {
    mode: None,
    run: 0,
    going: 0,
    going_before: 0,
    contacts: Vec::new(),
    limits: Vec::new(),
});
static CHANGED: Condvar = Condvar::new();

fn state() -> MutexGuard<'static, State> {
    STATE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A recording of the whole process, every thread and client in it, until
/// it's dropped. There's one at a time: starting another waits. Other tests
/// in the same program are recorded and refused too, so a test that uses one
/// goes in a file (a test program of its own) where every test holds one
/// while it uses the network.
#[must_use = "dropping it ends the recording"]
#[derive(Debug)]
pub struct Recorder(());

impl Recorder {
    /// Starts recording, with nothing written down. Whatever was being
    /// looked up or connected to finishes first (at most a client's own
    /// timeout), so nothing from before is still going.
    pub fn start(mode: Mode) -> Recorder {
        let mut state = CHANGED
            .wait_while(state(), |state| state.mode.is_some())
            .unwrap_or_else(PoisonError::into_inner);
        state.mode = Some(mode);
        state.run += 1;
        state.going_before += std::mem::take(&mut state.going);
        state.contacts.clear();
        state.limits.clear();
        drop(
            CHANGED
                .wait_while(state, |state| state.going_before > 0)
                .unwrap_or_else(PoisonError::into_inner),
        );
        Recorder(())
    }

    /// Everything written down so far, in order.
    pub fn contacts(&self) -> Vec<Contact> {
        state().contacts.clone()
    }

    /// Everything written down since it started or since the last `take`,
    /// which the next one leaves out.
    pub fn take(&self) -> Vec<Contact> {
        std::mem::take(&mut state().contacts)
    }

    /// The limit each step had since it started or since the last call, in
    /// order, which the next call leaves out.
    pub fn take_limits(&self) -> Vec<Limit> {
        std::mem::take(&mut state().limits)
    }
}

impl Drop for Recorder {
    fn drop(&mut self) {
        state().mode = None;
        CHANGED.notify_all();
    }
}

/// A lookup or connection that was let through, until it's finished.
struct Going {
    run: u64,
}

impl Drop for Going {
    fn drop(&mut self) {
        let mut state = state();
        if self.run == state.run {
            state.going -= 1;
        } else {
            state.going_before -= 1;
        }
        drop(state);
        CHANGED.notify_all();
    }
}

/// Writes a contact down if a recorder is on, and lets it through unless
/// it's refusing.
fn let_through(contact: &Contact) -> Option<Going> {
    let mut state = state();
    if let Some(mode) = state.mode {
        state.contacts.push(contact.clone());
        if mode == Mode::Refuse {
            return None;
        }
    }
    state.going += 1;
    Some(Going { run: state.run })
}

/// Writes down a step's limit, if a recorder is on.
fn note(timeout: NextTimeout) {
    let mut state = state();
    if state.mode.is_some() {
        state.limits.push(Limit::of(timeout));
    }
}

fn refused() -> Error {
    std::io::Error::new(std::io::ErrorKind::ConnectionRefused, REFUSED).into()
}

/// A client's host and port, as ureq works them out: its default port for
/// the address's scheme when it has none.
fn place(uri: &Uri) -> (String, u16) {
    let host = uri.host().unwrap_or_default();
    let host = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    let port = uri
        .scheme()
        .zip(uri.authority())
        .and_then(|(scheme, authority)| DefaultResolver::host_and_port(scheme, authority))
        .and_then(|both| both.rsplit_once(':')?.1.parse().ok());
    (host.to_owned(), port.unwrap_or(0))
}

/// The client's own resolver, with each name written down or refused first.
#[derive(Debug)]
struct RecordedResolver<R> {
    purpose: Purpose,
    inner: R,
}

impl<R: Resolver> Resolver for RecordedResolver<R> {
    fn resolve(
        &self,
        uri: &Uri,
        config: &Config,
        timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, Error> {
        note(timeout);
        let (host, port) = place(uri);
        // An IP address is only read here, not looked up: its connection
        // is what's written down or refused.
        if host.parse::<IpAddr>().is_ok() {
            return self.inner.resolve(uri, config, timeout);
        }
        let lookup = Contact {
            purpose: self.purpose,
            step: Step::Lookup,
            host,
            port,
            proxy: None,
        };
        let _going = let_through(&lookup).ok_or(Error::HostNotFound)?;
        self.inner.resolve(uri, config, timeout)
    }
}

/// ureq's own connector (TCP, proxies, and TLS), with each connection
/// written down or refused first, and checked as it's used. For an HTTP
/// proxy, ureq comes here twice: for where the request goes, then, from
/// inside that, for the proxy.
#[derive(Debug)]
struct RecordedConnector {
    purpose: Purpose,
    inner: DefaultConnector,
}

impl Connector for RecordedConnector {
    type Out = RecordedTransport;

    fn connect(
        &self,
        details: &ConnectionDetails,
        chained: Option<()>,
    ) -> Result<Option<RecordedTransport>, Error> {
        note(details.timeout);
        let (host, port) = place(details.uri);
        let contact = Contact {
            purpose: self.purpose,
            step: Step::Connect,
            host,
            port,
            proxy: details
                .config
                .proxy()
                .filter(|proxy| {
                    let http =
                        matches!(proxy.protocol(), ProxyProtocol::Http | ProxyProtocol::Https);
                    http && !proxy.is_no_proxy(details.uri)
                })
                .map(|proxy| format!("{}:{}", proxy.host(), proxy.port())),
        };
        let going = let_through(&contact).ok_or_else(refused)?;
        let made = self.inner.connect(details, chained)?;
        Ok(made.map(|inner| RecordedTransport {
            inner,
            contact,
            run: going.run,
        }))
    }
}

/// A connection, checked each time it's used.
#[derive(Debug)]
struct RecordedTransport {
    inner: Box<dyn Transport>,
    contact: Contact,
    /// The run it was let through in, or that it was written down in since.
    run: u64,
}

impl RecordedTransport {
    /// Whether it may be used now. Nothing is let through while refusing,
    /// so then it's never one made since.
    fn check(&mut self) -> Result<(), Error> {
        let mut state = state();
        let Some(mode) = state.mode else {
            return Ok(());
        };
        if self.run != state.run {
            self.run = state.run;
            state.contacts.push(Contact {
                step: Step::Kept,
                ..self.contact.clone()
            });
        }
        match mode {
            Mode::Record => Ok(()),
            Mode::Refuse => Err(refused()),
        }
    }
}

impl Transport for RecordedTransport {
    fn buffers(&mut self) -> &mut dyn Buffers {
        self.inner.buffers()
    }

    // Checked after as well: a recorder may have started meanwhile.
    fn transmit_output(&mut self, amount: usize, timeout: NextTimeout) -> Result<(), Error> {
        note(timeout);
        self.check()?;
        self.inner.transmit_output(amount, timeout)?;
        self.check()
    }

    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, Error> {
        note(timeout);
        self.check()?;
        let more = self.inner.await_input(timeout)?;
        self.check()?;
        Ok(more)
    }

    /// ureq asks before it keeps a connection and before it uses a kept one.
    /// While a recorder is on, the answer is no, so the request makes its own.
    fn is_open(&mut self) -> bool {
        state().mode.is_none() && self.inner.is_open()
    }

    fn is_tls(&self) -> bool {
        self.inner.is_tls()
    }
}

/// The library's client for `net::Client`: the one a release's would be,
/// with its own resolver, over the recorder whether or not one is on, so one
/// kept from before a recorder starts is under it too.
pub(super) fn agent(purpose: Purpose, config: Config, resolver: impl Resolver) -> Agent {
    Agent::with_parts(
        config,
        RecordedConnector {
            purpose,
            inner: DefaultConnector::default(),
        },
        RecordedResolver {
            purpose,
            inner: resolver,
        },
    )
}

/// A purpose's own client, for the recorder's tests to point at any address:
/// asset links never ask an IP address, for one, and site icons only public
/// ones, never through a proxy, so theirs is made without those checks
/// (net.rs, `PublicOnly`). `plain` is for a stand-in on this computer, over
/// plain HTTP, where the client's code has a way to say so.
pub struct Probe(Client);

impl Probe {
    pub fn new(purpose: Purpose, plain: bool) -> Probe {
        Probe(match purpose {
            Purpose::AccountServer => super::account_server(!plain, RootCerts::PlatformVerifier),
            Purpose::AssetLinks => super::asset_links(),
            #[cfg(not(phone))]
            Purpose::Updates => super::updates(plain, 10),
            #[cfg(phone)]
            Purpose::Updates => unreachable!("phones' updaters are their own"),
            Purpose::PwnedPasswords => super::pwned_passwords(plain),
            Purpose::SiteIcons => super::site_icons_unchecked(),
        })
    }

    /// The status `url` answers a GET with, once the whole answer is read,
    /// or why there's none.
    pub fn get(&self, url: &str) -> Result<u16, String> {
        let mut response = self.0.get(url).call().map_err(|e| e.to_string())?;
        let read = response.body_mut().read_to_vec();
        read.map_err(|e| e.to_string())?;
        Ok(response.status().as_u16())
    }
}
