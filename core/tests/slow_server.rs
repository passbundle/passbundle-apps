//! The app stays usable on a slow connection: what a sync asks that nobody
//! waits for has a limit of its own, and once one of those requests doesn't
//! get through the rest aren't sent; the sync the vault starts as it opens
//! gives up its refresh sooner, and a refresh that doesn't get through never
//! ends the session or drops its refresh token. Against a stand-in for the
//! server that can leave a request unanswered.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

#[path = "support/stand_in.rs"]
mod stand_in;
use stand_in::{core_vectors, Sample};

/// What the stand-in does with a request.
enum Reply {
    Json(u16, Value),
    /// Takes the request and never answers it.
    Never,
}

/// A stand-in for the server, a thread for each connection, which writes
/// down each request as it comes (`METHOD path body`), answered or not.
struct StandIn {
    url: String,
    asked: Arc<Mutex<Vec<String>>>,
}

impl StandIn {
    fn start(reply: impl Fn(&str, &str) -> Reply + Send + Sync + 'static) -> StandIn {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let asked: Arc<Mutex<Vec<String>>> = Arc::default();
        let (log, reply) = (asked.clone(), Arc::new(reply));
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let (log, reply) = (log.clone(), reply.clone());
                std::thread::spawn(move || serve(stream, &log, &*reply));
            }
        });
        StandIn { url, asked }
    }

    fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }
}

fn serve(stream: TcpStream, log: &Mutex<Vec<String>>, reply: &dyn Fn(&str, &str) -> Reply) {
    let mut writer = stream.try_clone().unwrap();
    let mut reader = BufReader::new(stream);
    loop {
        let mut first = String::new();
        if reader.read_line(&mut first).unwrap_or(0) == 0 {
            return;
        }
        let mut words = first.split_whitespace();
        let (method, path) = (
            words.next().unwrap_or("").to_owned(),
            words.next().unwrap_or("").to_owned(),
        );
        let mut length = 0;
        loop {
            let mut header = String::new();
            if reader.read_line(&mut header).unwrap_or(0) == 0 {
                return;
            }
            let header = header.trim_end();
            if header.is_empty() {
                break;
            }
            if let Some((name, value)) = header.split_once(':') {
                if name.eq_ignore_ascii_case("content-length") {
                    length = value.trim().parse().unwrap_or(0);
                }
            }
        }
        let mut body = vec![0; length];
        if reader.read_exact(&mut body).is_err() {
            return;
        }
        log.lock().unwrap().push(format!(
            "{method} {path} {}",
            String::from_utf8_lossy(&body)
        ));
        match reply(&method, &path) {
            Reply::Never => {
                std::thread::sleep(Duration::from_secs(300));
                return;
            }
            Reply::Json(status, value) => {
                let text = value.to_string();
                let answer = format!(
                    "HTTP/1.1 {status} Answer\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{text}",
                    text.len()
                );
                if writer.write_all(answer.as_bytes()).is_err() {
                    return;
                }
            }
        }
    }
}

/// What a working server answers: a new access token for the refresh
/// token, and the sample vault.
fn working(method: &str, path: &str) -> Reply {
    match (method, path) {
        ("POST", "/identity/connect/token") => Reply::Json(
            200,
            json!({"access_token":"a.b.c","expires_in":3600,"refresh_token":"kept-refresh-token","token_type":"Bearer"}),
        ),
        ("GET", p) if p.starts_with("/api/sync") => {
            Reply::Json(200, core_vectors()["sync"].clone())
        }
        _ => Reply::Json(404, json!({})),
    }
}

#[test]
fn the_sync_as_the_vault_opens_gives_up_its_refresh_sooner_and_keeps_the_session() {
    let answering = Arc::new(Mutex::new(false));
    let now = answering.clone();
    let server = StandIn::start(move |method, path| {
        if *now.lock().unwrap() {
            working(method, path)
        } else {
            Reply::Never
        }
    });
    let sample = Sample::new(&server.url, &[], |_| {});
    let mut app = sample.unlocked();

    let started = Instant::now();
    let synced = app.sync_opening();
    let took = started.elapsed();
    assert!(synced.as_ref().is_err_and(|e| e.offline()), "{synced:?}");
    assert!(took >= Duration::from_secs(9), "{took:?}");
    assert!(took < Duration::from_secs(16), "{took:?}");
    // Not the session's end: only the server refusing the token is.
    assert!(!app.without_session());

    // The next sync refreshes with the same refresh token, and gets through.
    *answering.lock().unwrap() = true;
    app.sync().unwrap();
    let refreshes: Vec<String> = server
        .asked()
        .into_iter()
        .filter(|a| a.starts_with("POST /identity/connect/token"))
        .collect();
    assert_eq!(refreshes.len(), 2, "{refreshes:?}");
    assert!(
        refreshes
            .iter()
            .all(|r| r.contains("refresh_token=kept-refresh-token")),
        "{refreshes:?}"
    );
}

#[test]
fn a_syncs_requests_nobody_waits_for_give_up_sooner_and_stop_after_one_doesnt_get_through() {
    let server = StandIn::start(|method, path| match (method, path) {
        ("GET", "/api/keykeeper/settings") => Reply::Never,
        _ => working(method, path),
    });
    let sample = Sample::new(&server.url, &[], |_| {});
    let mut app = sample.unlocked();

    let started = Instant::now();
    app.sync().unwrap();
    let lines = app.with_extras(|app| app.two_step_lines());
    let took = started.elapsed();
    assert!(took >= Duration::from_secs(9), "{took:?}");
    assert!(took < Duration::from_secs(16), "{took:?}");
    assert_eq!(lines["twoStepNudge"], Value::Null);

    let asked = server.asked();
    let settings = asked
        .iter()
        .position(|a| a.starts_with("GET /api/keykeeper/settings"))
        .expect("the settings were asked for");
    // Nothing after the settings that didn't come: no organizations'
    // numbers, no two-step lines.
    assert_eq!(asked.len(), settings + 1, "{asked:#?}");
}

#[test]
fn two_refreshes_of_one_session_at_once_send_its_refresh_token_once() {
    let server = StandIn::start(|method, path| {
        if path == "/identity/connect/token" {
            std::thread::sleep(Duration::from_millis(500));
        }
        working(method, path)
    });
    let account = passbundle_core::server::Server::new(
        &server.url,
        passbundle_core::server::Device::this_one("d"),
    )
    .unwrap();
    let other = account.clone();
    let theirs = std::thread::spawn(move || other.refreshed("kept-refresh-token", None).is_ok());
    let mine = account.refreshed("kept-refresh-token", None).is_ok();
    assert!(mine);
    assert!(theirs.join().unwrap());
    let refreshes = server
        .asked()
        .into_iter()
        .filter(|a| a.starts_with("POST /identity/connect/token"))
        .count();
    assert_eq!(refreshes, 1);
}
