//! The clients' TLS (`net::tls`; meta DESIGN.md, "Quantum-safe encryption",
//! "TLS") against servers in this process, on 127.0.0.1, that each take only
//! one key agreement group: every client offers X25519MLKEM768 first and
//! agrees on it with a server that takes only it, and the account server's
//! client still gets its answer from a server that takes only X25519. What
//! each server saw is asserted, not assumed: the groups the client offered,
//! in its order, and the one the handshake settled on.

use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::Acceptor;
use rustls::{NamedGroup, ServerConfig, ServerConnection, StreamOwned};

use super::{Certificate, Client, RootCerts};

/// A certificate for 127.0.0.1 and localhost (a server's, not a CA's) and
/// its key, made once for these tests with OpenSSL and good from December 1,
/// 2026 to 2126. Trusted only by the clients these tests make with it.
const CERTIFICATE: &str = include_str!("tls-test-certificate.pem");
const KEY: &str = include_str!("tls-test-key.pem");

/// What a server saw of the one connection it took.
#[derive(Debug)]
struct Seen {
    /// The groups the client offered, in its order of preference.
    offered: Vec<NamedGroup>,
    /// The group the handshake settled on.
    agreed: Option<NamedGroup>,
    /// What went wrong, if anything did.
    trouble: Option<String>,
}

/// A server's TLS that takes only `group`.
fn only(group: &'static dyn SupportedKxGroup) -> ServerConfig {
    let provider = CryptoProvider {
        kx_groups: vec![group],
        ..aws_lc_rs::default_provider()
    };
    ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from_pem_slice(CERTIFICATE.as_bytes()).unwrap()],
            PrivateKeyDer::from_pem_slice(KEY.as_bytes()).unwrap(),
        )
        .unwrap()
}

/// A server on 127.0.0.1 for one connection, taking only `group`. With
/// `answer`, it finishes the handshake and answers one request with 200.
/// Without, it hangs up once it has chosen a group, before it sends
/// anything: for a client that checks certificates with the OS, which won't
/// trust this one (and on Android can't be asked outside the app).
fn server(group: &'static dyn SupportedKxGroup, answer: bool) -> (u16, thread::JoinHandle<Seen>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let config = Arc::new(only(group));
    let handle = thread::spawn(move || {
        let mut seen = Seen {
            offered: Vec::new(),
            agreed: None,
            trouble: None,
        };
        // Never waits for good: a client that fails before it connects
        // leaves the test with its own error, not a hang.
        listener.set_nonblocking(true).unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        let mut tcp = loop {
            match listener.accept() {
                Ok((tcp, _)) => break tcp,
                Err(e) if e.kind() == ErrorKind::WouldBlock && Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(e) => {
                    seen.trouble = Some(format!("no connection: {e}"));
                    return seen;
                }
            }
        };
        tcp.set_nonblocking(false).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        let mut acceptor = Acceptor::default();
        let accepted = loop {
            match acceptor.read_tls(&mut tcp) {
                Ok(0) => {
                    seen.trouble = Some("the client hung up before its hello".into());
                    return seen;
                }
                Ok(_) => {}
                Err(e) => {
                    seen.trouble = Some(format!("reading the hello: {e}"));
                    return seen;
                }
            }
            match acceptor.accept() {
                Ok(Some(accepted)) => break accepted,
                Ok(None) => {}
                Err((e, mut alert)) => {
                    seen.trouble = Some(format!("the hello: {e}"));
                    let _ = alert.write_all(&mut tcp);
                    return seen;
                }
            }
        };
        seen.offered = accepted
            .client_hello()
            .named_groups()
            .unwrap_or_default()
            .to_vec();
        let conn = match accepted.into_connection(config) {
            Ok(conn) => conn,
            Err((e, mut alert)) => {
                // No group in common, for one: the client is told so.
                seen.trouble = Some(format!("the handshake: {e}"));
                let _ = alert.write_all(&mut tcp);
                return seen;
            }
        };
        if answer {
            let mut tls = StreamOwned::new(conn, tcp);
            if let Err(e) = respond(&mut tls) {
                seen.trouble = Some(format!("answering: {e}"));
            }
            // Once the handshake is over, whether or not the client had to
            // be asked again for a key share of the group this server takes.
            seen.agreed = tls.conn.negotiated_key_exchange_group().map(|g| g.name());
        } else {
            seen.agreed = conn.negotiated_key_exchange_group().map(|g| g.name());
        }
        seen
    });
    (port, handle)
}

/// Reads a request's head, then answers 200 and closes.
fn respond(tls: &mut StreamOwned<ServerConnection, TcpStream>) -> std::io::Result<()> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if tls.read(&mut byte)? == 0 {
            return Err(ErrorKind::UnexpectedEof.into());
        }
        head.push(byte[0]);
    }
    tls.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok")?;
    tls.conn.send_close_notify();
    tls.flush()
}

/// The account server's client, trusting only the test certificate.
fn account_server() -> Client {
    let trusted = Certificate::from_pem(CERTIFICATE.as_bytes()).unwrap();
    super::account_server(true, RootCerts::Specific(Arc::new(vec![trusted])))
}

/// What `client` gets for a GET to the server on `port`: the status once the
/// whole answer is read, or why there's none.
fn get(client: &Client, port: u16) -> Result<u16, String> {
    let mut response = client
        .get(format!("https://127.0.0.1:{port}/api/config"))
        .call()
        .map_err(|e| e.to_string())?;
    response
        .body_mut()
        .read_to_vec()
        .map_err(|e| e.to_string())?;
    Ok(response.status().as_u16())
}

/// The account server's client against a server that takes only
/// X25519MLKEM768: it offers that first, agrees on it, and gets its answer.
#[test]
fn the_account_servers_client_agrees_on_x25519mlkem768_where_a_server_takes_only_that() {
    let (port, server) = server(kx_group::X25519MLKEM768, true);
    let got = get(&account_server(), port);
    let seen = server.join().expect("the test server");
    assert_eq!(
        seen.offered.first(),
        Some(&NamedGroup::X25519MLKEM768),
        "{seen:?}"
    );
    assert_eq!(seen.agreed, Some(NamedGroup::X25519MLKEM768), "{seen:?}");
    assert_eq!(seen.trouble, None);
    assert_eq!(got, Ok(200), "{seen:?}");
}

/// The same client against a server that takes only X25519, as a server
/// without post-quantum key agreement is: it still offers X25519MLKEM768
/// first, falls back, and gets its answer.
#[test]
fn the_account_servers_client_still_connects_where_a_server_takes_only_x25519() {
    let (port, server) = server(kx_group::X25519, true);
    let got = get(&account_server(), port);
    let seen = server.join().expect("the test server");
    assert_eq!(
        seen.offered.first(),
        Some(&NamedGroup::X25519MLKEM768),
        "{seen:?}"
    );
    assert!(seen.offered.contains(&NamedGroup::X25519), "{seen:?}");
    assert_eq!(seen.agreed, Some(NamedGroup::X25519), "{seen:?}");
    assert_eq!(seen.trouble, None);
    assert_eq!(got, Ok(200), "{seen:?}");
}

/// What a client with the OS's certificate checks offers and agrees on with
/// a server that takes only X25519MLKEM768, which hangs up before its
/// certificate: the client's request fails, as it should.
fn hello(client: Client) -> Seen {
    let (port, server) = server(kx_group::X25519MLKEM768, false);
    let got = get(&client, port);
    let seen = server.join().expect("the test server");
    assert!(got.is_err(), "{got:?}");
    seen
}

#[test]
fn the_account_servers_client_with_the_oss_checks_offers_x25519mlkem768_first_and_agrees_on_it() {
    let seen = hello(super::account_server(true, RootCerts::PlatformVerifier));
    assert_eq!(
        seen.offered.first(),
        Some(&NamedGroup::X25519MLKEM768),
        "{seen:?}"
    );
    assert_eq!(seen.agreed, Some(NamedGroup::X25519MLKEM768), "{seen:?}");
}

#[test]
fn asset_links_offer_x25519mlkem768_first_and_agree_on_it() {
    let seen = hello(super::asset_links());
    assert_eq!(
        seen.offered.first(),
        Some(&NamedGroup::X25519MLKEM768),
        "{seen:?}"
    );
    assert_eq!(seen.agreed, Some(NamedGroup::X25519MLKEM768), "{seen:?}");
}

#[cfg(not(phone))]
#[test]
fn updates_offer_x25519mlkem768_first_and_agree_on_it() {
    let seen = hello(super::updates(false, 10));
    assert_eq!(
        seen.offered.first(),
        Some(&NamedGroup::X25519MLKEM768),
        "{seen:?}"
    );
    assert_eq!(seen.agreed, Some(NamedGroup::X25519MLKEM768), "{seen:?}");
}

#[test]
fn pwned_passwords_offer_x25519mlkem768_first_and_agree_on_it() {
    let seen = hello(super::pwned_passwords(false));
    assert_eq!(
        seen.offered.first(),
        Some(&NamedGroup::X25519MLKEM768),
        "{seen:?}"
    );
    assert_eq!(seen.agreed, Some(NamedGroup::X25519MLKEM768), "{seen:?}");
}

/// Site icons' client, which may ask this computer only in tests (`here`).
#[test]
fn site_icons_offer_x25519mlkem768_first_and_agree_on_it() {
    let seen = hello(super::site_icons(true));
    assert_eq!(
        seen.offered.first(),
        Some(&NamedGroup::X25519MLKEM768),
        "{seen:?}"
    );
    assert_eq!(seen.agreed, Some(NamedGroup::X25519MLKEM768), "{seen:?}");
}
