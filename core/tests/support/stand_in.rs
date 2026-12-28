//! A stand-in for the server, for the core's tests of archive, export, and
//! import (tests/archived.rs, tests/transfer.rs): the vectors' sample vault
//! kept on this device and signed in to it, and the server's routes for
//! saving, archiving, history, folders, and imports, keeping what each
//! changes. Each test file uses what it needs of it.
#![allow(dead_code)]

use std::sync::{Arc, Mutex};

use passbundle_core::app::App;
use passbundle_core::crypto::{EncString, SymmetricKey};
use passbundle_core::secrets::{MemorySecretStore, SecretStore};
use passbundle_core::store::{Settings, Store};
use serde_json::{json, Value};

pub const MAIL: &str = "3d4e5f60-7182-4930-abc1-d2e3f4051627";
pub const OFFICE_WIFI: &str = "4e5f6071-8293-4a41-bcd2-e3f405162738";
pub const BACKUP: &str = "5f607182-93a4-4b52-cde3-f40516273849";
pub const GATE: &str = "60718293-a4b5-4c63-def4-05162738495a";
pub const IT: &str = "2c3d4e5f-6071-4829-9ab0-c1d2e3f40516";
pub const ORG: &str = "8f9a7c1e-3b2d-4e5f-9a8b-7c6d5e4f3a2b";
pub const ARCHIVED_AT: &str = "2026-11-01T10:00:00.123456Z";

/// The vectors' sample vault kept on this device, signed in to `server`
/// with a refresh token kept, with `archived` archived, and the shared
/// folder giving the person `grid` (each capability's yes or no).
pub struct Sample {
    dir: std::path::PathBuf,
    pub password: String,
    secrets: Arc<MemorySecretStore>,
}

pub fn core_vectors() -> Value {
    serde_json::from_str(include_str!("../vectors/core-v1.json")).unwrap()
}

impl Sample {
    pub fn new(server: &str, archived: &[&str], edit_sync: impl FnOnce(&mut Value)) -> Sample {
        let v = core_vectors();
        let pre = &v["account"]["pbkdf2"]["prelogin"];
        let dir = std::env::temp_dir().join(format!(
            "pb-core-transfer-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let email = v["account"]["salt"].as_str().unwrap().to_owned();
        let store = Store::new(&dir);
        store
            .save_settings(&Settings {
                server: server.into(),
                email: email.clone(),
                kdf: 0,
                kdf_iterations: pre["kdfIterations"].as_u64().unwrap() as u32,
                kdf_memory: None,
                kdf_parallelism: None,
                device_identifier: "d".into(),
            })
            .unwrap();
        let mut sync = v["sync"].clone();
        for c in sync["ciphers"].as_array_mut().unwrap() {
            if archived.contains(&c["id"].as_str().unwrap()) {
                c["archivedDate"] = ARCHIVED_AT.into();
            }
            c["edit"] = true.into();
            c["viewPassword"] = true.into();
        }
        sync["collections"][0]["keykeeper"] = json!({
            "seePasswords": true, "create": true, "edit": true, "delete": true, "export": true,
            "share": true, "print": true, "viewHistory": true, "manage": false,
        });
        edit_sync(&mut sync);
        store.save_sync(&sync.to_string()).unwrap();
        let secrets = Arc::new(MemorySecretStore::default());
        assert!(secrets.keep(server, &email, "kept-refresh-token"));
        Sample {
            dir,
            password: v["account"]["password"].as_str().unwrap().into(),
            secrets,
        }
    }

    pub fn unlocked(&self) -> App {
        let mut app = App::open(Store::new(&self.dir), Box::new(self.secrets.clone()));
        app.unlock(&self.password).unwrap();
        app
    }

    pub fn path(&self, name: &str) -> std::path::PathBuf {
        self.dir.join(name)
    }
}

impl Drop for Sample {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// What the stand-in for the server was asked: each method and path, with
/// the body sent.
pub type Asked = Arc<Mutex<Vec<(String, Value)>>>;

/// A stand-in for the server: a session for the refresh token, and the
/// sample vault's sync, changed by what's saved, archived, and imported
/// (each new item given an id). `refuse` paths are answered with the
/// server's sentence.
pub fn stand_in(refuse: Vec<(&'static str, &'static str)>) -> (String, Asked) {
    stand_in_with(refuse, &[])
}

/// `stand_in`, with these items archived, as the server keeps them.
pub fn stand_in_with(
    refuse: Vec<(&'static str, &'static str)>,
    archived: &[&str],
) -> (String, Asked) {
    stand_in_answering(refuse, archived, |_, _| None)
}

/// `stand_in_with`, asking `answer` first: a status and body for a method
/// and path, or None to answer as it would have. A redirect (3xx) goes to
/// its body's `location`.
pub fn stand_in_answering(
    refuse: Vec<(&'static str, &'static str)>,
    archived: &[&str],
    answer: impl Fn(&str, &str) -> Option<(u16, Value)> + Send + 'static,
) -> (String, Asked) {
    let it = StandIn::start_answering(refuse, archived, answer);
    (it.url, it.asked)
}

/// A stand-in whose vault a test reads and changes, as another device
/// would, and which can refuse an import partway.
pub struct StandIn {
    pub url: String,
    pub asked: Asked,
    /// What it keeps, as a sync has it.
    pub sync: Arc<Mutex<Value>>,
    /// Imports to refuse, in order: each saves this many of its items, one
    /// at a time, then is refused, as a server that doesn't save all of a
    /// request or none of it does. None takes the import.
    pub refuse_after: Arc<Mutex<Vec<Option<usize>>>>,
    /// The session has ended: every sync is refused.
    pub signed_out: Arc<Mutex<bool>>,
}

/// What `StandIn::refuse_after` says.
pub const PARTWAY: &str = "This item is too large to save.";

impl StandIn {
    pub fn start(refuse: Vec<(&'static str, &'static str)>, archived: &[&str]) -> StandIn {
        StandIn::start_answering(refuse, archived, |_, _| None)
    }

    /// `start`, asking `answer` first, as `stand_in_answering` says.
    pub fn start_answering(
        refuse: Vec<(&'static str, &'static str)>,
        archived: &[&str],
        answer: impl Fn(&str, &str) -> Option<(u16, Value)> + Send + 'static,
    ) -> StandIn {
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let it = StandIn {
            url: format!("http://{}", server.server_addr().to_ip().unwrap()),
            asked: Arc::default(),
            sync: Arc::new(Mutex::new(sample_sync(archived))),
            refuse_after: Arc::default(),
            signed_out: Arc::default(),
        };
        let (log, kept) = (it.asked.clone(), it.sync.clone());
        let (refuse_after, signed_out) = (it.refuse_after.clone(), it.signed_out.clone());
        std::thread::spawn(move || {
            serve(server, refuse, log, kept, refuse_after, signed_out, answer)
        });
        it
    }
}

/// The vectors' sample vault, as the stand-in keeps it.
fn sample_sync(archived: &[&str]) -> Value {
    let mut sync = core_vectors()["sync"].clone();
    for c in sync["ciphers"].as_array_mut().unwrap() {
        if archived.contains(&c["id"].as_str().unwrap()) {
            c["archivedDate"] = ARCHIVED_AT.into();
        }
        c["edit"] = true.into();
        c["viewPassword"] = true.into();
    }
    sync["collections"][0]["keykeeper"] = json!({
        "seePasswords": true, "create": true, "edit": true, "delete": true, "export": true,
        "share": true, "print": true, "viewHistory": true, "manage": false,
    });
    sync
}

fn serve(
    server: tiny_http::Server,
    refuse: Vec<(&'static str, &'static str)>,
    log: Asked,
    kept: Arc<Mutex<Value>>,
    refuse_after: Arc<Mutex<Vec<Option<usize>>>>,
    signed_out: Arc<Mutex<bool>>,
    first: impl Fn(&str, &str) -> Option<(u16, Value)>,
) {
    let mut made = 0;
    for mut request in server.incoming_requests() {
        let path = request.url().to_owned();
        let method = request.method().to_string();
        let mut body = String::new();
        let _ = request.as_reader().read_to_string(&mut body);
        let body: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
        log.lock()
            .unwrap()
            .push((format!("{method} {path}"), body.clone()));
        let json = |status: u16, body: String| {
            tiny_http::Response::from_string(body)
                .with_status_code(status)
                .with_header(
                    tiny_http::Header::from_bytes("Content-Type", "application/json").unwrap(),
                )
        };
        if let Some((status, body)) = first(&method, &path) {
            let mut answer = json(status, body.to_string());
            // A redirect, to where its answer says.
            if let Some(to) = body["location"].as_str().filter(|_| status / 100 == 3) {
                answer.add_header(tiny_http::Header::from_bytes("Location", to).unwrap());
            }
            let _ = request.respond(answer);
            continue;
        }
        if let Some((_, words)) = refuse.iter().find(|(p, _)| path.starts_with(p)) {
            let _ = request.respond(json(400, json!({ "message": words }).to_string()));
            continue;
        }
        if path.starts_with("/api/sync") && *signed_out.lock().unwrap() {
            let _ = request.respond(json(401, "{}".into()));
            continue;
        }
        // The session is over: there's no new token for it either.
        if path == "/identity/connect/token" && *signed_out.lock().unwrap() {
            let _ = request.respond(json(400, r#"{"error":"invalid_grant"}"#.into()));
            continue;
        }
        let mut sync = kept.lock().unwrap();
        let mut refused = None;
        let answer = if path == "/identity/connect/token" {
            json!({"access_token":"a.b.c","expires_in":3600,"refresh_token":"next","token_type":"Bearer"})
        } else if path.starts_with("/api/sync") {
            sync.clone()
        } else if let Some(id) = path
            .strip_prefix("/api/keykeeper/ciphers/")
            .and_then(|r| r.strip_suffix("/history"))
        {
            // One earlier version: the item as it is.
            let cipher = sync["ciphers"]
                .as_array()
                .unwrap()
                .iter()
                .find(|c| c["id"] == id)
                .unwrap()
                .clone();
            json!({ "hidePasswords": false, "data": [{ "id": "version-1", "revisionDate": "2026-11-01T09:00:00.000000Z", "savedBy": null, "cipher": cipher }] })
        } else if method == "POST" && (path == "/api/ciphers" || path == "/api/ciphers/create") {
            // A new item, given an id: the person's own, or an
            // organization's in the shared folders named with it.
            let (mut c, collections) = match path.as_str() {
                "/api/ciphers" => (body.clone(), json!([])),
                _ => (body["cipher"].clone(), body["collectionIds"].clone()),
            };
            made += 1;
            c["id"] = format!("00000000-0000-4000-9000-{made:012}").into();
            c["collectionIds"] = collections;
            c["edit"] = true.into();
            c["viewPassword"] = true.into();
            sync["ciphers"].as_array_mut().unwrap().push(c.clone());
            c
        } else if let Some(rest) = path.strip_prefix("/api/ciphers/") {
            let (id, action) = rest.split_once('/').unwrap_or((rest, ""));
            match (method.as_str(), action) {
                ("POST", _) if id.starts_with("import") && !long_notes(&body).is_empty() => {
                    let _ = request.respond(json(
                        400,
                        json!({
                            "message": "The model state is invalid.",
                            "validationErrors": long_notes(&body),
                            "object": "error",
                        })
                        .to_string(),
                    ));
                    continue;
                }
                ("POST", _) if id.starts_with("import") => {
                    // Its folders first, as the server does: one whose
                    // id isn't there (or has none) is made.
                    let mut folders = Vec::new();
                    for f in body["folders"].as_array().into_iter().flatten() {
                        let here = sync["folders"].as_array_mut().unwrap();
                        if !here.iter().any(|h| h["id"] == f["id"]) {
                            made += 1;
                            let id = format!("f0000000-0000-4000-9000-{made:012}");
                            here.push(json!({ "id": id, "name": f["name"] }));
                            folders.push(Value::from(id));
                        } else {
                            folders.push(f["id"].clone());
                        }
                    }
                    // The item's folder, or its organization's, as the
                    // server puts it.
                    let place = |at: usize, places: &str| {
                        body[places]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .find(|r| r["key"] == at)
                            .map(|r| r["value"].as_u64().unwrap() as usize)
                    };
                    let mut after = refuse_after.lock().unwrap();
                    let stop = match after.is_empty() {
                        true => None,
                        false => after.remove(0),
                    };
                    for (at, c) in body["ciphers"].as_array().unwrap().iter().enumerate() {
                        if stop == Some(at) {
                            refused = Some(PARTWAY);
                            break;
                        }
                        let mut c = c.clone();
                        made += 1;
                        c["id"] = format!("00000000-0000-4000-9000-{made:012}").into();
                        c["edit"] = true.into();
                        c["viewPassword"] = true.into();
                        c["folderId"] = place(at, "folderRelationships")
                            .map_or(Value::Null, |f| folders[f].clone());
                        c["collectionIds"] = place(at, "collectionRelationships")
                            .map_or(json!([]), |f| json!([body["collections"][f]["id"]]));
                        sync["ciphers"].as_array_mut().unwrap().push(c);
                    }
                    Value::Null
                }
                ("PUT", "archive" | "unarchive") => {
                    let ciphers = sync["ciphers"].as_array_mut().unwrap();
                    let c = ciphers.iter_mut().find(|c| c["id"] == id).unwrap();
                    c["archivedDate"] = if action == "archive" {
                        "2026-11-16T09:00:00.000000Z".into()
                    } else {
                        Value::Null
                    };
                    c.clone()
                }
                ("PUT", "") => {
                    let ciphers = sync["ciphers"].as_array_mut().unwrap();
                    let c = ciphers.iter_mut().find(|c| c["id"] == id).unwrap();
                    let mut saved = body.clone();
                    saved["id"] = id.into();
                    saved["collectionIds"] = c["collectionIds"].clone();
                    saved["edit"] = true.into();
                    saved["viewPassword"] = true.into();
                    *c = saved.clone();
                    saved
                }
                _ => json!({}),
            }
        } else if path == "/api/folders" {
            made += 1;
            let id = format!("f0000000-0000-4000-9000-{made:012}");
            sync["folders"]
                .as_array_mut()
                .unwrap()
                .push(json!({ "id": id, "name": body["name"] }));
            json!({ "id": id, "name": body["name"], "object": "folder" })
        } else {
            json!({})
        };
        drop(sync);
        let _ = request.respond(match refused {
            Some(words) => json(400, json!({ "message": words }).to_string()),
            None => json(200, answer.to_string()),
        });
    }
}

/// What the server says about an import's items whose notes are over its
/// limit, encrypted: it takes none of the request then
/// (`Cipher::validate_cipher_data`).
fn long_notes(import: &Value) -> serde_json::Map<String, Value> {
    let long = |c: &Value| c["notes"].as_str().is_some_and(|n| n.len() > 10_000);
    let ciphers = import["ciphers"].as_array().into_iter().flatten();
    ciphers
        .enumerate()
        .filter(|(_, c)| long(c))
        .map(|(at, _)| (format!("Ciphers[{at}].Notes"), json!(["The field Notes exceeds the maximum encrypted value length of 10000 characters."])))
        .collect()
}

pub fn sent(asked: &Asked, start: &str) -> Vec<Value> {
    asked
        .lock()
        .unwrap()
        .iter()
        .filter(|(p, _)| p.starts_with(start))
        .map(|(_, b)| b.clone())
        .collect()
}

pub fn open(key: &SymmetricKey, value: &Value) -> String {
    EncString::parse(value.as_str().unwrap())
        .unwrap()
        .decrypt_string(key)
        .unwrap()
        .as_str()
        .to_owned()
}

pub fn user_key() -> SymmetricKey {
    let v = core_vectors();
    use base64::Engine;
    SymmetricKey::from_bytes(
        &base64::engine::general_purpose::STANDARD
            .decode(v["keys"]["userKey"].as_str().unwrap())
            .unwrap(),
    )
    .unwrap()
}
