//! Website icons from each site itself (site_icons.rs), against stand-in
//! sites on this computer: which sites, what each request carries and
//! doesn't, where it may go, and what's kept, and for how long.

use std::collections::HashMap;
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use resvg::tiny_skia::{Color, Pixmap};

use super::*;

/// A PNG of `side` by `side`, all one color.
fn png(side: u32) -> Vec<u8> {
    let mut pixmap = Pixmap::new(side, side).unwrap();
    pixmap.fill(Color::from_rgba8(20, 120, 220, 255));
    pixmap.encode_png().unwrap()
}

/// One request a stand-in site was sent.
#[derive(Clone, Debug)]
struct Asked {
    path: String,
    headers: HashMap<String, String>,
}

/// What a stand-in answers a path with: a status, headers, and a body.
type Answer = (u16, Vec<(&'static str, String)>, Vec<u8>);

/// A site on this computer: `answer` for each path, 404 for the rest.
struct Stand {
    site: Site,
    asked: Arc<Mutex<Vec<Asked>>>,
    stop: Arc<AtomicBool>,
}

impl Drop for Stand {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

impl Stand {
    fn asked(&self) -> Vec<Asked> {
        self.asked.lock().unwrap().clone()
    }

    fn paths(&self) -> Vec<String> {
        self.asked().into_iter().map(|a| a.path).collect()
    }
}

fn stand(answer: impl Fn(&str, &str) -> Option<Answer> + Send + 'static) -> Stand {
    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let port = server.server_addr().to_ip().unwrap().port();
    let base = format!("http://127.0.0.1:{port}");
    let asked = Arc::new(Mutex::new(Vec::new()));
    let stop = Arc::new(AtomicBool::new(false));
    let (record, stopping) = (asked.clone(), stop.clone());
    std::thread::spawn(move || {
        while !stopping.load(Ordering::SeqCst) {
            let Ok(Some(request)) = server.recv_timeout(Duration::from_millis(50)) else {
                continue;
            };
            let path = request.url().to_owned();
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
            record.lock().unwrap().push(Asked {
                path: path.clone(),
                headers,
            });
            let (status, headers, body) =
                answer(&base, &path).unwrap_or((404, Vec::new(), b"Not here".to_vec()));
            let mut response = tiny_http::Response::from_data(body).with_status_code(status);
            for (name, value) in headers {
                response = response.with_header(
                    tiny_http::Header::from_bytes(name.as_bytes(), value.as_bytes()).unwrap(),
                );
            }
            let _ = request.respond(response);
        }
    });
    Stand {
        site: Site {
            host: "127.0.0.1".into(),
            https: false,
            port: Some(port),
        },
        asked,
        stop,
    }
}

fn ok(kind: &str, body: Vec<u8>) -> Option<Answer> {
    Some((200, vec![("Content-Type", kind.to_owned())], body))
}

fn moved(to: String) -> Option<Answer> {
    Some((302, vec![("Location", to)], Vec::new()))
}

fn page(head: &str) -> Vec<u8> {
    format!("<!doctype html><html><head><title>Site</title>{head}</head><body>Hi</body></html>")
        .into_bytes()
}

/// An icon the core drew: a PNG within a website icon's limit.
fn is_icon(fetched: &Fetched) -> bool {
    matches!(fetched, Fetched::Icon(png) if png.starts_with(b"\x89PNG\r\n\x1a\n") && png.len() <= pictures::FETCHED.png)
}

#[test]
fn which_sites_are_asked_each_host_once() {
    let sites = sites_of(
        [
            "https://mail.example.test/login",
            "http://mail.example.test/old",
            "http://plain.example.test:8080/",
            "https://Shop.Example.TEST:8443/cart?x=1#top",
            "https://user:pw@accounts.example.test/",
            // Not http or https, or no scheme at all: never asked.
            "example.org",
            "ftp://files.example.test",
            "androidapp://com.example.app",
            "https://hidden.onion",
            // This device and the local network, by address: never.
            "http://192.168.1.1/",
            "https://10.0.0.8",
            "https://127.0.0.1:8443",
            "http://localhost:3000",
            "http://[::1]/",
            // A public address may be.
            "https://8.8.8.8/",
        ],
        false,
    );
    let found: Vec<(String, bool, Option<u16>)> = sites
        .into_iter()
        .map(|s| (s.host, s.https, s.port))
        .collect();
    assert_eq!(
        found,
        [
            ("8.8.8.8".into(), true, None),
            ("accounts.example.test".into(), true, None),
            ("mail.example.test".into(), true, None),
            ("plain.example.test".into(), false, Some(8080)),
            ("shop.example.test".into(), true, Some(8443)),
        ]
    );
    // An http login first, then an https one for the same host: https.
    let sites = sites_of(["http://a.example.test", "https://a.example.test"], false);
    assert_eq!(sites.len(), 1);
    assert!(sites[0].https);
    assert_eq!(sites[0].origin(), "https://a.example.test");
}

#[test]
fn only_public_addresses_are_asked() {
    for private in [
        "127.0.0.1",
        "10.1.2.3",
        "172.16.0.1",
        "172.31.255.255",
        "192.168.0.10",
        "169.254.1.1",
        "100.64.0.1",
        "100.127.255.255",
        "0.0.0.0",
        "224.0.0.1",
        "255.255.255.255",
        "240.0.0.1",
        "::1",
        "::",
        "fc00::1",
        "fd12:3456::1",
        "fe80::1",
        "ff02::1",
        "::ffff:192.168.0.1",
        "::ffff:127.0.0.1",
    ] {
        assert!(!public(private.parse().unwrap()), "{private}");
    }
    for open in [
        "8.8.8.8",
        "1.1.1.1",
        "172.32.0.1",
        "100.128.0.1",
        "192.0.2.1",
        "2001:4860:4860::8888",
        "::ffff:8.8.8.8",
    ] {
        assert!(public(open.parse().unwrap()), "{open}");
    }
    assert!(!host_allowed("localhost", false));
    assert!(!host_allowed("dev.localhost", false));
    assert!(!host_allowed("[::1]", false));
    assert!(host_allowed("example.test", false));
    // The tests' stand-ins only.
    assert!(host_allowed("127.0.0.1", true));
    assert!(!host_allowed("192.168.1.1", true));
}

#[test]
fn a_site_is_its_registrable_domain() {
    assert!(same_site("www.example.com", "example.com"));
    assert!(same_site("www.example.com", "static.example.com"));
    assert!(same_site("shop.example.co.uk", "cdn.example.co.uk"));
    assert!(!same_site("example.com", "example.net"));
    assert!(!same_site("a.example.co.uk", "b.other.co.uk"));
    assert!(!same_site("example.com", "notexample.com"));
    assert!(same_site("8.8.8.8", "8.8.8.8"));
    assert!(!same_site("8.8.8.8", "8.8.4.4"));
}

#[test]
fn an_address_on_a_page_is_read_from_the_page() {
    let base = "https://www.example.test/app/start?x=1";
    for (href, url) in [
        ("/favicon.png", Some("https://www.example.test/favicon.png")),
        ("icon.svg", Some("https://www.example.test/app/icon.svg")),
        ("../i.png", Some("https://www.example.test/app/../i.png")),
        ("?v=2", Some("https://www.example.test/app/start?v=2")),
        (
            "//cdn.example.test/i.ico",
            Some("https://cdn.example.test/i.ico"),
        ),
        (
            "HTTPS://static.example.test/i.png#frag",
            Some("HTTPS://static.example.test/i.png"),
        ),
        ("data:image/png;base64,AAAA", None),
        ("javascript:alert(1)", None),
        ("ftp://example.test/i.png", None),
        ("#top", None),
        ("  ", None),
    ] {
        assert_eq!(resolve(base, href).as_deref(), url, "{href}");
    }
    assert_eq!(
        resolve("https://example.test", "i.png").as_deref(),
        Some("https://example.test/i.png")
    );
}

#[test]
fn the_best_declared_icon_comes_first() {
    let html = r##"<html><head>
        <link rel="stylesheet" href="/style.css">
        <link rel="mask-icon" href="/mask.svg" color="#000">
        <link rel=icon href=/small.png sizes=16x16>
        <LINK REL="shortcut icon" HREF="/favicon.ico">
        <link rel='icon' type='image/png' sizes='32x32 96x96' href='/96.png'>
        <link rel="apple-touch-icon" href="/touch.png?v=1&amp;w=2">
        <link rel="icon" href="data:image/svg+xml,<svg/>">
        <link rel="icon" sizes="192x192" href="/192.png" />
        <link rel="icon" type="image/svg+xml" href="/logo.svg">
    </head></html>"##;
    assert_eq!(
        declared(html),
        [
            "/logo.svg",
            "/96.png",
            "/touch.png?v=1&w=2",
            "/192.png",
            "/favicon.ico",
            "/small.png",
        ]
    );
    assert!(declared("<html><head><title>None</title></head></html>").is_empty());
    // A tag that never ends is no tag.
    assert!(declared(r#"<link rel="icon" href="/a.png"#).is_empty());
}

#[test]
fn the_cache_keeps_answers_for_a_month() {
    let now = 1_800_000_000_000u64;
    let mut cache = Cache::default();
    assert!(cache.due("a.example.test", now));
    assert!(cache.put("a.example.test", Fetched::Icon(png(16)), now));
    assert!(cache.put("none.example.test", Fetched::None, now));
    // No answer at all keeps nothing: asked again next time.
    assert!(!cache.put("down.example.test", Fetched::NoAnswer, now));
    assert!(cache.due("down.example.test", now));
    for host in ["a.example.test", "none.example.test"] {
        assert!(!cache.due(host, now));
        assert!(!cache.due(host, now + KEPT_FOR_MS));
        assert!(cache.due(host, now + KEPT_FOR_MS + 1));
        // Dated more than a day ahead of the clock: due.
        assert!(!cache.due(host, now - 60_000));
        assert!(cache.due(host, now - 2 * 24 * 60 * 60 * 1000));
    }
    // What's kept reads back as it was written, and anything that isn't a
    // cache is an empty one.
    assert_eq!(Cache::parse(&cache.text()), cache);
    assert_eq!(Cache::parse("not json"), Cache::default());
    assert_eq!(Cache::parse(r#"{"v":2,"sites":{}}"#), Cache::default());
    let odd = r#"{"v":1,"sites":{"a.example.test":{"at":5,"png":"bm90IGEgcG5n"},"b.example.test":{"at":"5","png":null},"c.example.test":{"at":7,"png":null}}}"#;
    assert_eq!(
        Cache::parse(odd).sites.keys().collect::<Vec<_>>(),
        ["c.example.test"]
    );
    // Hosts no login has anymore go, and past the limits the oldest.
    cache.trimmed(&["a.example.test"]);
    assert_eq!(cache.sites.keys().collect::<Vec<_>>(), ["a.example.test"]);
    let mut full = Cache::default();
    let hosts: Vec<String> = (0..MOST_KEPT + 5)
        .map(|i| format!("{i}.example.test"))
        .collect();
    for (i, host) in hosts.iter().enumerate() {
        full.put(host, Fetched::None, i as u64);
    }
    let names: Vec<&str> = hosts.iter().map(String::as_str).collect();
    full.trimmed(&names);
    assert_eq!(full.sites.len(), MOST_KEPT);
    assert!(!full.sites.contains_key("0.example.test"));
    assert!(full
        .sites
        .contains_key(&format!("{}.example.test", MOST_KEPT + 4)));
}

#[test]
fn a_site_is_asked_for_its_declared_icon_with_nothing_about_anyone() {
    let icon = png(100);
    let served = icon.clone();
    let site = stand(move |_, path| match path {
        "/" => Some((
            200,
            vec![
                ("Content-Type", "text/html".into()),
                ("Set-Cookie", "session=secret; Path=/".into()),
            ],
            page(r#"<link rel="icon" sizes="100x100" href="/brand/icon.png">"#),
        )),
        // Served as a page: what it is comes from its bytes.
        "/brand/icon.png" => ok("text/html", served.clone()),
        _ => None,
    });
    let fetched = Asker::here().fetch(&site.site);
    assert!(is_icon(&fetched), "{fetched:?}");
    let Fetched::Icon(made) = fetched else {
        unreachable!()
    };
    // Ours, not the site's bytes.
    assert_ne!(made, icon);
    assert_eq!(site.paths(), ["/", "/brand/icon.png"]);
    for asked in site.asked() {
        let h = &asked.headers;
        assert_eq!(h.get("user-agent").map(String::as_str), Some(USER_AGENT));
        assert!(!h.contains_key("cookie"), "{asked:?}");
        assert!(!h.contains_key("referer"), "{asked:?}");
        assert!(!h.contains_key("authorization"), "{asked:?}");
        assert!(!h.values().any(|v| v.contains("PassBundle")), "{asked:?}");
    }
    assert_eq!(site.asked()[0].headers["accept"], "text/html");
    assert_eq!(site.asked()[1].headers["accept"], "image/*");
}

#[test]
fn with_no_declared_icon_its_favicon_is_asked() {
    let ico = {
        let inner = png(32);
        let mut ico = vec![0, 0, 1, 0, 1, 0, 32, 32, 0, 0, 1, 0, 32, 0];
        ico.extend_from_slice(&(inner.len() as u32).to_le_bytes());
        ico.extend_from_slice(&22u32.to_le_bytes());
        ico.extend_from_slice(&inner);
        ico
    };
    let site = stand(move |_, path| match path {
        "/" => ok("text/html", page("")),
        "/favicon.ico" => ok("image/x-icon", ico.clone()),
        _ => None,
    });
    assert!(is_icon(&Asker::here().fetch(&site.site)));
    assert_eq!(site.paths(), ["/", "/favicon.ico"]);

    // A home page that isn't there still leaves the favicon to ask.
    let only = stand(|_, path| match path {
        "/favicon.ico" => ok("image/png", png(16)),
        _ => None,
    });
    assert!(is_icon(&Asker::here().fetch(&only.site)));
    assert_eq!(only.paths(), ["/", "/favicon.ico"]);

    // And a declared icon that fails is followed by the favicon.
    let broken = stand(|_, path| match path {
        "/" => ok("text/html", page(r#"<link rel="icon" href="/gone.png">"#)),
        "/favicon.ico" => ok("image/png", png(16)),
        _ => None,
    });
    assert!(is_icon(&Asker::here().fetch(&broken.site)));
    assert_eq!(broken.paths(), ["/", "/gone.png", "/favicon.ico"]);
}

#[test]
fn an_icon_somewhere_else_is_never_asked() {
    let site = stand(|_, path| match path {
        "/" => ok(
            "text/html",
            page(
                r#"<link rel="icon" type="image/svg+xml" href="https://cdn.elsewhere.example/logo.svg">
                   <link rel="icon" href="http://192.168.1.1/router.png">
                   <link rel="icon" href="http://user:pw@127.0.0.1/creds.png">"#,
            ),
        ),
        _ => None,
    });
    assert_eq!(Asker::here().fetch(&site.site), Fetched::None);
    assert_eq!(site.paths(), ["/", "/favicon.ico"]);
}

#[test]
fn redirects_are_followed_three_times_within_the_site_only() {
    let site = stand(|base, path| match path {
        "/" => moved(format!("{base}/one")),
        "/one" => moved("/two".into()),
        "/two" => moved("three".into()),
        "/three" => ok("text/html", page(r#"<link rel="icon" href="/i.png">"#)),
        "/i.png" => ok("image/png", png(16)),
        _ => None,
    });
    assert!(is_icon(&Asker::here().fetch(&site.site)));
    assert_eq!(site.paths(), ["/", "/one", "/two", "/three", "/i.png"]);

    // A fourth isn't followed: the page counts as none.
    let far = stand(|_, path| match path {
        "/" => moved("/1".into()),
        "/1" => moved("/2".into()),
        "/2" => moved("/3".into()),
        "/3" => moved("/4".into()),
        _ => None,
    });
    assert_eq!(Asker::here().fetch(&far.site), Fetched::None);
    assert_eq!(far.paths(), ["/", "/1", "/2", "/3", "/favicon.ico"]);

    // Nor one to another site, or to an address on this computer that
    // isn't the site's own name.
    let away = stand(|_, path| match path {
        "/" => moved("https://elsewhere.example/".into()),
        "/favicon.ico" => moved("http://localhost/favicon.ico".into()),
        _ => None,
    });
    assert_eq!(Asker::here().fetch(&away.site), Fetched::None);
    assert_eq!(away.paths(), ["/", "/favicon.ico"]);

    // Never from https to http, which no stand-in here can serve.
    let asker = Asker::here();
    assert!(!asker.may_go(
        "example.test",
        Some("https://example.test/"),
        "http://example.test/i.png"
    ));
    assert!(asker.may_go(
        "example.test",
        Some("http://example.test/"),
        "https://www.example.test/i.png"
    ));
    assert!(!asker.may_go("example.test", None, "https://evil.test/"));
    assert!(!asker.may_go("example.test", None, "https://a:b@example.test/"));
    assert!(!asker.may_go("example.test", None, "file:///etc/passwd"));
}

#[test]
fn an_icon_is_told_by_its_bytes_and_size() {
    let big = {
        let mut big = png(16);
        big.resize(MOST_ICON as usize + 1, 0);
        big
    };
    let site = stand(move |_, path| match path {
        "/" => ok(
            "text/html",
            page(r#"<link rel="icon" href="/big.png"><link rel="icon" href="/page.svg">"#),
        ),
        "/big.png" => ok("image/png", big.clone()),
        // A page at an address that says SVG, served as an image.
        "/page.svg" => ok("image/svg+xml", page("")),
        "/favicon.ico" => ok("image/x-icon", b"GIF89a, but not really".to_vec()),
        _ => None,
    });
    assert_eq!(Asker::here().fetch(&site.site), Fetched::None);
    assert_eq!(site.paths(), ["/", "/page.svg", "/big.png", "/favicon.ico"]);
}

#[test]
fn a_site_that_doesnt_answer_is_no_answer_and_a_local_one_isnt_asked() {
    // Nothing listens at this port once the listener is gone.
    let port = {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let gone = Site {
        host: "127.0.0.1".into(),
        https: false,
        port: Some(port),
    };
    assert_eq!(Asker::here().fetch(&gone), Fetched::NoAnswer);

    // One that takes the connection and never answers: out of time.
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let site = Site {
        host: "127.0.0.1".into(),
        https: false,
        port: Some(silent.local_addr().unwrap().port()),
    };
    let started = Instant::now();
    assert_eq!(Asker::here().fetch(&site), Fetched::NoAnswer);
    assert!(started.elapsed() < Duration::from_secs(30));

    // This computer, outside the tests: never asked.
    let stand = stand(|_, _| ok("text/html", page("")));
    let mut asker = Asker::here();
    asker.here = false;
    assert_eq!(asker.fetch(&stand.site), Fetched::None);
    assert!(stand.asked().is_empty());
}

#[test]
fn several_sites_are_asked_at_once_each_for_itself() {
    let stands: Vec<Stand> = (0..6)
        .map(|_| stand(|_, path| (path == "/favicon.ico").then(|| (200, Vec::new(), png(16)))))
        .collect();
    let sites: Vec<Site> = stands.iter().map(|s| s.site.clone()).collect();
    let found = fetch_all(&Asker::here(), &sites);
    assert_eq!(found.len(), 6);
    assert!(found.iter().all(|(_, f)| is_icon(f)), "{found:?}");
    for stand in &stands {
        assert_eq!(stand.paths(), ["/", "/favicon.ico"]);
    }
}
