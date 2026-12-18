//! The network recorder (src/net/recorder.rs; docs/core.md, "One way out to
//! the network"): what it writes down and refuses for each purpose, and that
//! nothing from before it starts gets past it. Only with the test-hooks
//! feature. Every test here holds a recorder, or makes its requests while
//! nothing else can (`alone`), as a recorder is the whole program's. Names
//! are looked up only when they're refused, except `localhost`.
#![cfg(all(
    feature = "test-hooks",
    not(any(target_os = "android", target_os = "ios"))
))]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::{mpsc, Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use passbundle_core::asset_links;
use passbundle_core::net::recorder::{Contact, Mode, Probe, Recorder, Step};
use passbundle_core::net::Purpose;
use passbundle_core::pwned_passwords;
use passbundle_core::server::{Device, Server};
use passbundle_core::site_icons::{fetch_all, Asker, Fetched, Site};
use passbundle_core::updates::fetch;

/// One test at a time, for those that make requests with no recorder on.
fn alone() -> MutexGuard<'static, ()> {
    static ALONE: Mutex<()> = Mutex::new(());
    ALONE.lock().unwrap_or_else(PoisonError::into_inner)
}

fn contact(purpose: Purpose, step: Step, host: &str, port: u16) -> Contact {
    Contact {
        purpose,
        step,
        host: host.into(),
        port,
        proxy: None,
    }
}

/// A stand-in that answers every request, keeping the connection open, and
/// where each request came from: the same port is the same connection.
fn stand_in() -> (SocketAddr, Arc<Mutex<Vec<SocketAddr>>>) {
    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let address = server.server_addr().to_ip().unwrap();
    let from = Arc::new(Mutex::new(Vec::new()));
    let log = from.clone();
    std::thread::spawn(move || {
        for request in server.incoming_requests() {
            log.lock().unwrap().push(*request.remote_addr().unwrap());
            let _ = request.respond(tiny_http::Response::from_string("here"));
        }
    });
    (address, from)
}

/// Whether anything has connected to a listener that takes nothing.
fn reached(listener: &TcpListener) -> bool {
    listener.set_nonblocking(true).unwrap();
    listener.accept().is_ok()
}

#[test]
fn a_lookup_is_written_down_and_refused_for_each_purpose() {
    let _alone = alone();
    let network = Recorder::start(Mode::Refuse);
    for purpose in Purpose::ALL {
        let probe = Probe::new(purpose, false);
        assert!(probe.get("https://name.example.test/").is_err());
        assert!(probe.get("https://name.example.test:8443/").is_err());
        assert_eq!(
            network.take(),
            [
                contact(purpose, Step::Lookup, "name.example.test", 443),
                contact(purpose, Step::Lookup, "name.example.test", 8443),
            ]
        );
    }
}

#[test]
fn the_cores_own_calls_have_their_purposes_and_fail_as_they_do_offline() {
    let _alone = alone();
    let network = Recorder::start(Mode::Refuse);

    let server = Server::new("https://vault.example.test", Device::this_one("d")).unwrap();
    let refused = server.check().unwrap_err();
    assert!(refused.offline(), "{refused:?}");
    assert!(refused.to_string().contains("vault.example.test"));
    assert!(!refused.to_string().contains("recorder"));
    let server = Server::new("https://192.0.2.1", Device::this_one("d")).unwrap();
    let refused = server.check().unwrap_err();
    assert!(refused.offline(), "{refused:?}");
    assert!(!refused.to_string().contains("recorder"));
    assert_eq!(
        network.take(),
        [
            contact(
                Purpose::AccountServer,
                Step::Lookup,
                "vault.example.test",
                443
            ),
            contact(Purpose::AccountServer, Step::Connect, "192.0.2.1", 443),
        ]
    );

    assert!(asset_links::fetch("site.example.test").is_err());
    assert_eq!(
        network.take(),
        [contact(
            Purpose::AssetLinks,
            Step::Lookup,
            "site.example.test",
            443
        )]
    );

    // A local vault's website icons: each site asked itself, and nothing
    // about one site in another's request. Refused, as offline, nothing is
    // asked after the home page, and nothing is kept until the next opening.
    let sites = [
        Site {
            host: "icons.example.test".into(),
            https: true,
            port: None,
        },
        Site {
            host: "plain.example.test".into(),
            https: false,
            port: Some(8080),
        },
    ];
    let mut found = fetch_all(&Asker::new(), &sites);
    found.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(
        found,
        [
            ("icons.example.test".to_owned(), Fetched::NoAnswer),
            ("plain.example.test".to_owned(), Fetched::NoAnswer),
        ]
    );
    let mut asked = network.take();
    asked.sort_by(|a, b| a.host.cmp(&b.host));
    assert_eq!(
        asked,
        [
            contact(Purpose::SiteIcons, Step::Lookup, "icons.example.test", 443),
            contact(Purpose::SiteIcons, Step::Lookup, "plain.example.test", 8080),
        ]
    );

    // A new master password's check against leaked passwords: Pwned
    // Passwords itself, never the account's server. Refused, as offline,
    // it has no answer.
    let hash = pwned_passwords::Hash::of("a new master password");
    assert_eq!(
        pwned_passwords::times_seen(&hash),
        Err(pwned_passwords::Unanswered)
    );
    assert_eq!(
        network.take(),
        [contact(
            Purpose::PwnedPasswords,
            Step::Lookup,
            "api.pwnedpasswords.com",
            443
        )]
    );

    let source = passbundle_core::updates::Source::github();
    assert!(fetch::get_bytes(&source.list, &source.api_hosts, 100, 5).is_err());
    let file = format!("{}v0.1.1/file.zip", source.downloads);
    assert!(fetch::get_bytes(&file, &source.download_hosts, 100, 5).is_err());
    assert_eq!(
        network.contacts(),
        [
            contact(Purpose::Updates, Step::Lookup, "api.github.com", 443),
            contact(Purpose::Updates, Step::Lookup, "github.com", 443),
        ]
    );
}

#[test]
fn a_connection_to_an_address_that_needs_no_lookup_is_written_down_and_refused() {
    let _alone = alone();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let network = Recorder::start(Mode::Refuse);
    for purpose in Purpose::ALL {
        let secure = Probe::new(purpose, false);
        assert!(secure.get("https://192.0.2.1/").is_err());
        assert!(secure.get("https://[2001:db8::1]:8443/").is_err());
        let plain = Probe::new(purpose, true);
        assert!(plain.get(&format!("http://127.0.0.1:{port}/")).is_err());
        assert_eq!(
            network.take(),
            [
                contact(purpose, Step::Connect, "192.0.2.1", 443),
                contact(purpose, Step::Connect, "2001:db8::1", 8443),
                contact(purpose, Step::Connect, "127.0.0.1", port),
            ]
        );
    }
    assert!(!reached(&listener));
}

#[test]
fn recording_writes_down_every_request_and_lets_it_through() {
    let _alone = alone();
    let (address, from) = stand_in();
    let port = address.port();
    let network = Recorder::start(Mode::Record);
    for purpose in Purpose::ALL {
        let probe = Probe::new(purpose, true);
        // Two to the same place: each makes a connection of its own, so
        // each is written down.
        for _ in 0..2 {
            assert_eq!(probe.get(&format!("http://127.0.0.1:{port}/")), Ok(200));
        }
        assert_eq!(probe.get(&format!("http://localhost:{port}/")), Ok(200));
        assert_eq!(
            network.take(),
            [
                contact(purpose, Step::Connect, "127.0.0.1", port),
                contact(purpose, Step::Connect, "127.0.0.1", port),
                contact(purpose, Step::Lookup, "localhost", port),
                contact(purpose, Step::Connect, "localhost", port),
            ]
        );
    }
    let mut from = from.lock().unwrap().clone();
    assert_eq!(from.len(), 3 * Purpose::ALL.len());
    from.sort();
    from.dedup();
    assert_eq!(from.len(), 3 * Purpose::ALL.len(), "one was used again");
}

#[test]
fn a_client_and_its_connections_kept_from_before_are_under_it_too() {
    let _alone = alone();
    for purpose in Purpose::ALL {
        let (address, from) = stand_in();
        let url = format!("http://{address}/");
        let expected = contact(purpose, Step::Connect, "127.0.0.1", address.port());
        let probe = Probe::new(purpose, true);
        let asked = || from.lock().unwrap().clone();

        // With no recorder on, the second goes on the first's connection,
        // which is kept for the next: without that, this would prove
        // nothing. The updater keeps none.
        assert_eq!(probe.get(&url), Ok(200));
        assert_eq!(probe.get(&url), Ok(200));
        let before = asked();
        assert_eq!(before.len(), 2);
        assert_eq!(before[0] == before[1], purpose != Purpose::Updates);

        // Refused, and nothing is sent.
        let network = Recorder::start(Mode::Refuse);
        assert!(probe.get(&url).is_err());
        assert_eq!(network.contacts(), std::slice::from_ref(&expected));
        assert_eq!(asked(), before);
        drop(network);

        // Kept again, then recorded, on a connection of its own.
        assert_eq!(probe.get(&url), Ok(200));
        assert_eq!(probe.get(&url), Ok(200));
        let before = asked();
        let network = Recorder::start(Mode::Record);
        assert_eq!(probe.get(&url), Ok(200));
        assert_eq!(network.contacts(), [expected]);
        let after = asked();
        assert_eq!(after.len(), before.len() + 1);
        assert!(!before.contains(after.last().unwrap()));
        drop(network);

        // Nothing is written down or refused once it's over.
        assert_eq!(probe.get(&url), Ok(200));
        let network = Recorder::start(Mode::Refuse);
        assert_eq!(network.contacts(), []);
    }
}

#[test]
fn a_request_already_on_its_way_is_written_down_and_refused() {
    let _alone = alone();
    for (mode, whole) in [(Mode::Refuse, false), (Mode::Record, true)] {
        for purpose in Purpose::ALL {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let (half_sent, half) = mpsc::channel();
            let (finish, finished) = mpsc::channel::<()>();
            // Half an answer, and the rest once a recorder is on.
            let server = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let mut head = Vec::new();
                let mut byte = [0];
                while !head.ends_with(b"\r\n\r\n") {
                    stream.read_exact(&mut byte).unwrap();
                    head.push(byte[0]);
                }
                stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nhalf")
                    .unwrap();
                half_sent.send(()).unwrap();
                finished.recv().unwrap();
                let _ = stream.write_all(b"half");
            });
            let client = std::thread::spawn(move || {
                Probe::new(purpose, true).get(&format!("http://{address}/"))
            });
            half.recv_timeout(Duration::from_secs(10)).unwrap();
            let network = Recorder::start(mode);
            finish.send(()).unwrap();
            assert_eq!(client.join().unwrap().is_ok(), whole);
            assert_eq!(
                network.contacts(),
                [contact(purpose, Step::Kept, "127.0.0.1", address.port())]
            );
            server.join().unwrap();
        }
    }
}

#[test]
fn another_recorder_waits_for_the_one_thats_on() {
    let _alone = alone();
    let first = Recorder::start(Mode::Refuse);
    assert!(Probe::new(Purpose::AssetLinks, false)
        .get("https://first.example.test/")
        .is_err());
    let (started, second) = mpsc::channel();
    let other = std::thread::spawn(move || {
        let network = Recorder::start(Mode::Record);
        started.send(network.contacts()).unwrap();
    });
    assert!(second.recv_timeout(Duration::from_millis(200)).is_err());
    assert_eq!(first.contacts().len(), 1);
    drop(first);
    // It starts once the first is done, with nothing of the first's.
    assert_eq!(second.recv_timeout(Duration::from_secs(10)), Ok(Vec::new()));
    other.join().unwrap();
}
