//! The network recorder (src/net/recorder.rs) with a proxy in the
//! environment, which ureq reads as it makes each client, and what net.rs
//! does with one: never a proxy for this computer, and nothing sent where
//! the proxy can't be used (docs/core.md, "One way out to the network").
//! The environment is the whole program's, so the tests here take turns
//! (`alone`).
#![cfg(all(
    feature = "test-hooks",
    not(any(target_os = "android", target_os = "ios"))
))]

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use passbundle_core::asset_links;
use passbundle_core::error::Error;
use passbundle_core::net::recorder::{Contact, Mode, Probe, Recorder, Step};
use passbundle_core::net::Purpose;
use passbundle_core::server::{Device, Server, SignIn};
use passbundle_core::site_icons::{Asker, Fetched, Site};
use passbundle_core::updates::fetch::{self, FetchError};
use passbundle_core::updates::Source;
use serde_json::json;

#[path = "support/stand_in.rs"]
mod stand_in;

/// Where ureq reads a proxy from, in its order.
const PROXIES: [&str; 6] = [
    "ALL_PROXY",
    "all_proxy",
    "HTTPS_PROXY",
    "https_proxy",
    "HTTP_PROXY",
    "http_proxy",
];

const VARIABLES: [&str; 8] = [
    "ALL_PROXY",
    "all_proxy",
    "HTTPS_PROXY",
    "https_proxy",
    "HTTP_PROXY",
    "http_proxy",
    "NO_PROXY",
    "no_proxy",
];

/// One test at a time: each sets the environment.
fn alone() -> MutexGuard<'static, ()> {
    static ALONE: Mutex<()> = Mutex::new(());
    ALONE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Only these set, of the proxy settings.
fn set(environment: &[(&str, &str)]) {
    for name in VARIABLES {
        std::env::remove_var(name);
    }
    for (name, value) in environment {
        std::env::set_var(name, value);
    }
}

/// A client made with only these set.
fn with(environment: &[(&str, &str)], purpose: Purpose, plain: bool) -> Probe {
    set(environment);
    Probe::new(purpose, plain)
}

/// A setting's name as a message says it: Windows has one variable for
/// both cases, which the core finds by its upper-case name first.
fn named(variable: &str) -> String {
    if cfg!(windows) {
        variable.to_uppercase()
    } else {
        variable.to_owned()
    }
}

fn contact(purpose: Purpose, step: Step, host: &str, port: u16, proxy: Option<&str>) -> Contact {
    Contact {
        purpose,
        step,
        host: host.into(),
        port,
        proxy: proxy.map(str::to_owned),
    }
}

fn reached(listener: &TcpListener) -> bool {
    listener.set_nonblocking(true).unwrap();
    let reached = listener.accept().is_ok();
    listener.set_nonblocking(false).unwrap();
    reached
}

/// A stand-in on this computer that answers every request with 200, and the
/// first line of each.
fn stand_in() -> (u16, Arc<Mutex<Vec<String>>>) {
    answering(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
}

/// A proxy on this computer that refuses every request (a CONNECT, or an
/// address to fetch), as one that won't let it through does, and the first
/// line of each: a request that gets here fails at once.
fn refusing_proxy() -> (u16, Arc<Mutex<Vec<String>>>) {
    answering(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
}

fn answering(answer: &'static [u8]) -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let asked = Arc::new(Mutex::new(Vec::new()));
    let log = asked.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            let _ = reader.read_line(&mut line);
            let mut rest = String::new();
            while reader.read_line(&mut rest).unwrap_or(0) > 2 {
                rest.clear();
            }
            log.lock().unwrap().push(line.trim_end().to_owned());
            let _ = stream.write_all(answer);
        }
    });
    (port, asked)
}

#[test]
fn a_proxy_from_the_environment_is_written_down_and_refused() {
    let _alone = alone();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let here = format!("127.0.0.1:{port}");

    for purpose in Purpose::ALL {
        // Refused: where the request goes and the proxy it would go
        // through, and neither is looked up or connected to. The proxy's
        // user name and password aren't written down.
        let network = Recorder::start(Mode::Refuse);
        for (variable, proxy, as_written) in [
            (
                "ALL_PROXY",
                "http://proxy.example.test:3128".into(),
                "proxy.example.test:3128",
            ),
            (
                "HTTPS_PROXY",
                "http://proxy.example.test".into(),
                "proxy.example.test:80",
            ),
            (
                "HTTP_PROXY",
                format!("http://ana:secret@{here}"),
                here.as_str(),
            ),
        ] {
            let probe = with(&[(variable, &proxy)], purpose, false);
            assert!(probe.get("https://name.example.test/").is_err());
            assert!(probe.get("https://192.0.2.1/").is_err());
            assert_eq!(
                network.take(),
                [
                    contact(
                        purpose,
                        Step::Connect,
                        "name.example.test",
                        443,
                        Some(as_written)
                    ),
                    contact(purpose, Step::Connect, "192.0.2.1", 443, Some(as_written)),
                ],
                "{variable}"
            );
        }
        assert!(!reached(&listener));

        // Not for an address NO_PROXY has: that's looked up and connected
        // to as with no proxy.
        let proxied = [("ALL_PROXY", "http://proxy.example.test:3128")];
        let without = [proxied[0], ("NO_PROXY", "name.example.test,192.0.2.1")];
        let probe = with(&without, purpose, false);
        assert!(probe.get("https://name.example.test/").is_err());
        assert!(probe.get("https://192.0.2.1/").is_err());
        assert_eq!(
            network.take(),
            [
                contact(purpose, Step::Lookup, "name.example.test", 443, None),
                contact(purpose, Step::Connect, "192.0.2.1", 443, None),
            ]
        );
    }
}

#[test]
fn a_proxy_let_through_is_written_down_with_its_own_lookup_and_connection() {
    let _alone = alone();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let here = format!("127.0.0.1:{port}");
    let named = format!("localhost:{port}");

    for purpose in Purpose::ALL {
        // The proxy's own lookup and connection are written down too, and
        // the proxy is asked for the address, whose name isn't looked up.
        for (proxy, lookup) in [(&here, false), (&named, true)] {
            let network = Recorder::start(Mode::Record);
            let url = format!("http://{proxy}");
            let probe = with(&[("ALL_PROXY", &url)], purpose, false);
            let client = std::thread::spawn(move || probe.get("https://name.example.test/"));
            let (mut stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            reader.read_line(&mut line).unwrap();
            assert_eq!(line, "CONNECT name.example.test:443 HTTP/1.1\r\n");
            while reader.read_line(&mut line).unwrap() > 2 {}
            stream
                .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                .unwrap();
            assert!(client.join().unwrap().is_err());
            let (host, _) = proxy.split_once(':').unwrap();
            let mut expected = vec![contact(
                purpose,
                Step::Connect,
                "name.example.test",
                443,
                Some(proxy),
            )];
            if lookup {
                expected.push(contact(purpose, Step::Lookup, host, port, None));
            }
            expected.push(contact(purpose, Step::Connect, host, port, None));
            assert_eq!(network.contacts(), expected);
        }

        // A connection kept through a proxy: ureq asks neither its resolver
        // nor its connector before it uses one again, so only the check on
        // the connection itself is left. The updater keeps none.
        if purpose != Purpose::Updates {
            let url = format!("http://{here}");
            let probe = with(&[("ALL_PROXY", &url)], purpose, true);
            let proxy = listener.try_clone().unwrap();
            let served = std::thread::spawn(move || {
                let (mut stream, _) = proxy.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut asked = Vec::new();
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        return asked;
                    }
                    let mut rest = String::new();
                    while reader.read_line(&mut rest).unwrap() > 2 {}
                    let answer: &[u8] = if line.starts_with("CONNECT ") {
                        b"HTTP/1.1 200 OK\r\n\r\n"
                    } else {
                        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
                    };
                    asked.push(line.trim_end().to_owned());
                    stream.write_all(answer).unwrap();
                }
            });
            assert_eq!(probe.get("http://name.example.test/1"), Ok(200));
            assert_eq!(probe.get("http://name.example.test/2"), Ok(200));
            let network = Recorder::start(Mode::Refuse);
            assert!(probe.get("http://name.example.test/3").is_err());
            assert_eq!(
                network.contacts(),
                [contact(
                    purpose,
                    Step::Connect,
                    "name.example.test",
                    80,
                    Some(&here)
                )]
            );
            // The second went on the first's connection, and the third was
            // never sent.
            assert_eq!(
                served.join().unwrap(),
                [
                    "CONNECT name.example.test:80 HTTP/1.1",
                    "GET /1 HTTP/1.1",
                    "GET /2 HTTP/1.1",
                ]
            );
            assert!(!reached(&listener));
        }
    }
    set(&[]);
}

/// Every way to write this computer's address: never through a proxy.
const THIS_COMPUTER: [&str; 7] = [
    "127.0.0.1",
    "127.0.0.2",
    "127.255.255.254",
    "localhost",
    "LocalHost",
    "[::1]",
    "[::ffff:127.0.0.1]",
];

#[test]
fn a_proxy_never_gets_a_request_to_this_computer() {
    let _alone = alone();
    let (proxy, proxy_asked) = refusing_proxy();
    let proxy_url = format!("http://ana:secret@127.0.0.1:{proxy}");
    let proxy_at = format!("127.0.0.1:{proxy}");
    let (port, asked) = stand_in();

    let everything: Vec<(&str, &str)> = PROXIES.iter().map(|v| (*v, proxy_url.as_str())).collect();
    for purpose in Purpose::ALL {
        // Over plain HTTP, by address and by name, with every proxy setting
        // at once: straight there, and the proxy hears nothing.
        let network = Recorder::start(Mode::Record);
        let probe = with(&everything, purpose, true);
        let before = asked.lock().unwrap().len();
        assert_eq!(probe.get(&format!("http://127.0.0.1:{port}/")), Ok(200));
        assert_eq!(probe.get(&format!("http://localhost:{port}/")), Ok(200));
        assert_eq!(asked.lock().unwrap().len(), before + 2);
        assert_eq!(
            network.contacts(),
            [
                contact(purpose, Step::Connect, "127.0.0.1", port, None),
                contact(purpose, Step::Lookup, "localhost", port, None),
                contact(purpose, Step::Connect, "localhost", port, None),
            ]
        );
        drop(network);

        for variable in PROXIES {
            // Each setting on its own. Every way to write it, over HTTP and HTTPS: refused, so
            // nothing is sent, and written down without the proxy.
            let network = Recorder::start(Mode::Refuse);
            for host in THIS_COMPUTER {
                for scheme in ["http", "https"] {
                    let probe = with(&[(variable, &proxy_url)], purpose, scheme == "http");
                    assert!(probe.get(&format!("{scheme}://{host}:9/")).is_err());
                    let written = network.take();
                    assert_eq!(written.len(), 1, "{scheme}://{host}");
                    assert_eq!(written[0].proxy, None, "{variable}: {scheme}://{host}");
                }
            }
            // Anywhere else goes through it.
            let probe = with(&[(variable, &proxy_url)], purpose, false);
            assert!(probe.get("https://192.0.2.1/").is_err());
            assert_eq!(
                network.take(),
                [contact(
                    purpose,
                    Step::Connect,
                    "192.0.2.1",
                    443,
                    Some(&proxy_at)
                )]
            );
        }
    }

    // An account signing in to a server on this computer over plain HTTP,
    // with every proxy setting at once: its login hash and tokens go
    // straight there, and the proxy hears nothing.
    let (url, signed) = stand_in::stand_in_answering(vec![], &[], |method, path| {
        let v = stand_in::core_vectors();
        let account = &v["account"]["pbkdf2"];
        match (method, path) {
            ("POST", "/identity/accounts/prelogin") => Some((200, account["prelogin"].clone())),
            ("POST", "/identity/connect/token") => Some((
                200,
                json!({
                    "access_token": "a.b.c", "expires_in": 3600, "refresh_token": "next",
                    "token_type": "Bearer", "Key": account["protectedUserKey"],
                }),
            )),
            _ => None,
        }
    });
    set(&everything);
    let network = Recorder::start(Mode::Record);
    let server = Server::new(&url, Device::this_one("d")).unwrap();
    let password = stand_in::core_vectors()["account"]["password"].clone();
    let signing_in = server.sign_in("ana.lopez@example.test", password.as_str().unwrap());
    assert!(matches!(signing_in, Ok(SignIn::Done(_))));
    let (_, port) = url.rsplit_once(':').unwrap();
    let port = port.parse().unwrap();
    let to_server = contact(
        Purpose::AccountServer,
        Step::Connect,
        "127.0.0.1",
        port,
        None,
    );
    assert_eq!(network.contacts(), [to_server.clone(), to_server]);
    let signed: Vec<String> = signed
        .lock()
        .unwrap()
        .iter()
        .map(|(p, _)| p.clone())
        .collect();
    assert_eq!(
        signed,
        [
            "POST /identity/accounts/prelogin",
            "POST /identity/connect/token"
        ]
    );
    drop(network);
    assert_eq!(*proxy_asked.lock().unwrap(), [] as [String; 0]);
    set(&[]);
}

/// Every way to write a SOCKS proxy's address ureq reads.
const SOCKS: [&str; 6] = ["socks4", "socks4a", "socks5", "socks5h", "socks", "SOCKS5"];

#[test]
fn a_socks_proxy_is_never_passed_over() {
    let _alone = alone();
    let socks = TcpListener::bind("127.0.0.1:0").unwrap();
    let socks_at = socks.local_addr().unwrap();
    let (port, asked) = stand_in();
    let elsewhere = [
        "https://name.example.test/",
        "https://192.0.2.1/",
        "http://name.example.test:8080/",
    ];

    for purpose in Purpose::ALL {
        for scheme in SOCKS {
            for variable in PROXIES {
                let setting = format!("{scheme}://ana:secret@{socks_at}");
                let probe = with(&[(variable, &setting)], purpose, true);

                // Refused before anything's looked up or connected to, with
                // the setting's name and nothing of its value.
                let network = Recorder::start(Mode::Refuse);
                for url in elsewhere {
                    let refused = probe.get(url).unwrap_err();
                    let says = format!("{} sets a SOCKS proxy", named(variable));
                    assert!(refused.contains(&says), "{refused}");
                    for secret in ["ana", "secret", &socks_at.port().to_string()] {
                        assert!(!refused.contains(secret), "{refused}");
                    }
                }
                assert_eq!(network.contacts(), [], "{variable}={scheme}");
            }

            // This computer: straight there, as with any proxy.
            let setting = format!("{scheme}://ana:secret@{socks_at}");
            let probe = with(&[("ALL_PROXY", &setting)], purpose, true);
            let network = Recorder::start(Mode::Record);
            let before = asked.lock().unwrap().len();
            assert_eq!(probe.get(&format!("http://127.0.0.1:{port}/")), Ok(200));
            assert_eq!(asked.lock().unwrap().len(), before + 1);
            assert_eq!(
                network.contacts(),
                [contact(purpose, Step::Connect, "127.0.0.1", port, None)]
            );
        }

        // NO_PROXY first: what it names goes straight there (looked up and
        // refused here), and nothing else goes anywhere.
        for no_proxy in ["NO_PROXY", "no_proxy"] {
            let setting = format!("socks5h://{socks_at}");
            let probe = with(
                &[("ALL_PROXY", &setting), (no_proxy, "name.example.test")],
                purpose,
                false,
            );
            let network = Recorder::start(Mode::Refuse);
            assert!(probe.get("https://name.example.test/").is_err());
            let refused = probe.get("https://other.example.test/").unwrap_err();
            assert!(
                refused.contains("ALL_PROXY sets a SOCKS proxy"),
                "{refused}"
            );
            assert_eq!(
                network.contacts(),
                [contact(
                    purpose,
                    Step::Lookup,
                    "name.example.test",
                    443,
                    None
                )]
            );
        }

        // ureq's order: the first setting it can read is the one used.
        let socks5 = format!("socks5://{socks_at}");
        let http = "http://proxy.example.test:3128";
        for (environment, refused_for) in [
            (
                vec![("ALL_PROXY", socks5.as_str()), ("HTTPS_PROXY", http)],
                Some("ALL_PROXY"),
            ),
            (
                vec![("HTTPS_PROXY", socks5.as_str()), ("HTTP_PROXY", http)],
                Some("HTTPS_PROXY"),
            ),
            (
                vec![("HTTPS_PROXY", http), ("HTTP_PROXY", socks5.as_str())],
                None,
            ),
            (
                vec![("all_proxy", http), ("HTTPS_PROXY", socks5.as_str())],
                None,
            ),
            // One it can't read is passed over for the next, as ureq does.
            (
                vec![
                    ("ALL_PROXY", "ftp://proxy.example.test"),
                    ("HTTPS_PROXY", socks5.as_str()),
                ],
                Some("HTTPS_PROXY"),
            ),
            (
                vec![
                    ("ALL_PROXY", "ftp://proxy.example.test"),
                    ("HTTPS_PROXY", http),
                ],
                None,
            ),
            // Empty is unset.
            (
                vec![("ALL_PROXY", ""), ("HTTPS_PROXY", socks5.as_str())],
                Some("HTTPS_PROXY"),
            ),
        ] {
            let probe = with(&environment, purpose, false);
            let network = Recorder::start(Mode::Refuse);
            let answer = probe.get("https://name.example.test/");
            match refused_for {
                Some(setting) => {
                    let refused = answer.unwrap_err();
                    assert!(
                        refused.contains(&format!("{setting} sets a SOCKS proxy")),
                        "{environment:?}: {refused}"
                    );
                    assert_eq!(network.contacts(), [], "{environment:?}");
                }
                None => assert_eq!(
                    network.contacts(),
                    [contact(
                        purpose,
                        Step::Connect,
                        "name.example.test",
                        443,
                        Some("proxy.example.test:3128")
                    )],
                    "{environment:?}"
                ),
            }
        }
    }
    assert!(!reached(&socks));
    set(&[]);
}

#[test]
fn site_icons_send_nothing_a_proxy_would_carry() {
    let _alone = alone();
    let (proxy, proxy_asked) = refusing_proxy();
    let proxy_url = format!("http://127.0.0.1:{proxy}");
    set(&[
        ("ALL_PROXY", proxy_url.as_str()),
        ("NO_PROXY", "straight.example.test"),
    ]);
    let asker = Asker::new();
    let site = |host: &str| Site {
        host: host.into(),
        https: true,
        port: None,
    };
    let network = Recorder::start(Mode::Refuse);
    // The proxy would look the name up and choose the address, which this
    // device then couldn't check: nothing is looked up or sent, and it isn't
    // asked again for a month.
    assert_eq!(asker.fetch(&site("proxied.example.test")), Fetched::None);
    assert_eq!(network.take(), []);
    // What NO_PROXY names goes straight there, looked up and checked here.
    assert_eq!(
        asker.fetch(&site("straight.example.test")),
        Fetched::NoAnswer
    );
    assert_eq!(
        network.take(),
        [contact(
            Purpose::SiteIcons,
            Step::Lookup,
            "straight.example.test",
            443,
            None
        )]
    );
    drop(network);
    assert_eq!(*proxy_asked.lock().unwrap(), Vec::<String>::new());
    set(&[]);
}

#[test]
fn a_proxy_setting_that_cant_be_read_sends_nothing() {
    let _alone = alone();
    let (port, asked) = stand_in();
    for purpose in Purpose::ALL {
        for variable in PROXIES {
            for value in ["ftp://proxy.example.test:21", "http://", "\u{1}"] {
                let probe = with(&[(variable, value)], purpose, true);
                let network = Recorder::start(Mode::Refuse);
                let refused = probe.get("https://name.example.test/").unwrap_err();
                let says = format!("{} sets a proxy it can't read", named(variable));
                assert!(refused.contains(&says), "{value:?}: {refused}");
                assert_eq!(network.contacts(), [], "{variable}={value:?}");
            }
        }
        // This computer, straight there.
        let probe = with(&[("ALL_PROXY", "ftp://x")], purpose, true);
        let network = Recorder::start(Mode::Record);
        let before = asked.lock().unwrap().len();
        assert_eq!(probe.get(&format!("http://127.0.0.1:{port}/")), Ok(200));
        assert_eq!(asked.lock().unwrap().len(), before + 1);
        assert_eq!(
            network.contacts(),
            [contact(purpose, Step::Connect, "127.0.0.1", port, None)]
        );
        drop(network);
        // An empty one is unset, as ureq and curl take it: no proxy.
        let probe = with(&[("ALL_PROXY", "")], purpose, false);
        let network = Recorder::start(Mode::Refuse);
        assert!(probe.get("https://name.example.test/").is_err());
        assert_eq!(
            network.contacts(),
            [contact(
                purpose,
                Step::Lookup,
                "name.example.test",
                443,
                None
            )]
        );
        drop(network);
        // Not text at all, which ureq passes over too.
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            set(&[]);
            std::env::set_var("ALL_PROXY", std::ffi::OsStr::from_bytes(b"http://\xff"));
            let probe = Probe::new(purpose, false);
            let network = Recorder::start(Mode::Refuse);
            let refused = probe.get("https://name.example.test/").unwrap_err();
            assert!(
                refused.contains("ALL_PROXY sets a proxy it can't read"),
                "{refused}"
            );
            assert_eq!(network.contacts(), []);
        }
        // NO_PROXY's addresses go straight there, as they would with one.
        let probe = with(
            &[("ALL_PROXY", "ftp://x"), ("NO_PROXY", "name.example.test")],
            purpose,
            false,
        );
        let network = Recorder::start(Mode::Refuse);
        assert!(probe.get("https://name.example.test/").is_err());
        assert!(probe.get("https://other.example.test/").is_err());
        assert_eq!(
            network.contacts(),
            [contact(
                purpose,
                Step::Lookup,
                "name.example.test",
                443,
                None
            )]
        );
    }
    set(&[]);
}

#[test]
fn the_cores_own_calls_say_which_proxy_setting_they_cant_use() {
    let _alone = alone();
    let socks = TcpListener::bind("127.0.0.1:0").unwrap();
    let socks_at = socks.local_addr().unwrap();
    let dir = std::env::temp_dir().join(format!(
        "pb-core-network-proxy-{}",
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let network = Recorder::start(Mode::Refuse);
    for (value, words) in [
        (
            format!("socks5h://ana:secret@{socks_at}"),
            "This device's ALL_PROXY setting names a SOCKS proxy, which PassBundle can't use, so nothing was sent. Use an HTTP proxy there, or remove the setting.",
        ),
        (
            "ftp://ana:secret@proxy.example.test".to_owned(),
            "PassBundle can't read this device's ALL_PROXY setting, so nothing was sent. Set it to a proxy's address, like http://proxy.example.com:3128, or remove it.",
        ),
    ] {
        set(&[("ALL_PROXY", &value)]);
        let server = Server::new("https://vault.example.test", Device::this_one("d")).unwrap();
        let refused = server.check().unwrap_err();
        assert!(matches!(refused, Error::Proxy { setting: "ALL_PROXY", .. }));
        assert_eq!(refused.to_string(), words);
        // About this device, not the server's address, and not offline.
        assert!(!refused.offline() && !refused.about_the_server());
        assert!(matches!(
            server.prelogin("ana.lopez@example.test"),
            Err(Error::Proxy { .. })
        ));

        let refused = asset_links::fetch("site.example.test").unwrap_err();
        assert_eq!(refused.to_string(), words);

        let source = Source::github();
        assert_eq!(
            fetch::get_bytes(&source.list, &source.api_hosts, 100, 5),
            Err(FetchError::Proxy(words.to_owned()))
        );
        let context = passbundle_core::updates::Context {
            source,
            keys: Vec::new(),
            installed: passbundle_core::updates::bundle::Installed::at(&dir.join("passbundle")),
            data_dir: dir.clone(),
            os: "linux",
            platform: "linux-x64",
            trust_admin: false,
        };
        assert_eq!(
            passbundle_core::updates::check(&context, false),
            json!({ "ok": false, "error": words })
        );
    }
    // Nothing was looked up or connected to, the proxy's address included.
    assert_eq!(network.contacts(), []);
    drop(network);
    assert!(!reached(&socks));
    let _ = std::fs::remove_dir_all(dir);
    set(&[]);
}
