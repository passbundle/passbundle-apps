//! The Windows and Linux updater's manifests against the meta repo's test
//! vectors (DESIGN.md, "Desktop updates" and "Quantum-safe encryption",
//! "Signatures"): what a manifest says, from docs/vectors/desktop-update-v1.json
//! (copied into tests/vectors), and its composite ML-DSA-87 and ECDSA P-384
//! signature, from docs/vectors/signed-releases-v2.json (the copy in
//! ../release-signature/tests/vectors). The v1 vectors' Ed25519 signatures
//! are no longer read: since the release that moved over, the app reads
//! only `manifest.json.csig`.
#![cfg(not(any(target_os = "android", target_os = "ios")))]

use base64::Engine;
use passbundle_core::updates::{
    manifest::{self, Expect, Refused},
    pinned_keys, PINNED_KEYS,
};
use serde_json::Value;

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors/desktop-update-v1.json")).unwrap()
}

fn signed_releases() -> Value {
    serde_json::from_str(include_str!(
        "../../release-signature/tests/vectors/signed-releases-v2.json"
    ))
    .unwrap()
}

fn from_base64(text: &str) -> Vec<u8> {
    base64::engine::general_purpose::STANDARD
        .decode(text)
        .expect("base64")
}

fn code(refused: &Refused) -> &'static str {
    match refused {
        Refused::Signature => "signature",
        Refused::Tag { .. } => "tag",
        Refused::Version { .. } => "version",
        Refused::NotNewer { .. } => "notNewer",
        Refused::TooLarge(_) => "tooLarge",
        Refused::NoFile { .. } => "noFile",
        Refused::Name(_) => "name",
        Refused::App => "app",
        Refused::Malformed(_) => "malformed",
    }
}

#[test]
fn what_a_signed_manifest_says_is_taken_or_refused_as_the_vectors_say() {
    let v = vectors();
    let mut checked = 0;
    for case in v["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        // About the Ed25519 signature, which the app no longer reads: the
        // composite signature's refusals are below.
        if case["refused"] == "signature" {
            continue;
        }
        let expect = &case["expect"];
        let expect = Expect {
            tag: expect["tag"].as_str().unwrap(),
            os: expect["os"].as_str().unwrap(),
            platform: expect["platform"].as_str().unwrap(),
            running_build: expect["runningBuild"].as_u64().unwrap() as u32,
        };
        let got = manifest::read_signed(case["manifest"].as_str().unwrap().as_bytes(), &expect);
        match (&got, case["refused"].as_str()) {
            (Ok(release), None) => {
                let file = &case["file"];
                assert_eq!(release.file.name, file["name"].as_str().unwrap(), "{name}");
                assert_eq!(release.file.size, file["size"].as_u64().unwrap(), "{name}");
                assert_eq!(
                    manifest::hex(&release.file.sha256),
                    file["sha256"].as_str().unwrap(),
                    "{name}"
                );
                assert_eq!(release.tag, expect.tag, "{name}");
            }
            (Err(refused), Some(why)) => assert_eq!(code(refused), why, "{name}"),
            _ => panic!("{name}: {got:?}"),
        }
        checked += 1;
    }
    assert!(checked >= 10);
}

#[test]
fn a_desktop_manifest_is_taken_only_with_both_halves_of_the_pinned_keys_signature() {
    let v = signed_releases();
    let test = from_base64(v["keys"]["test"]["publicKey"].as_str().unwrap());
    let other = from_base64(v["keys"]["other"]["publicKey"].as_str().unwrap());
    let windows = Expect {
        tag: "windows-v0.1.5",
        os: "windows",
        platform: "windows-x64",
        running_build: 4,
    };
    let mut taken = 0;
    for s in v["signed"].as_array().unwrap() {
        let name = s["name"].as_str().unwrap();
        let manifest = s["manifest"].as_str().unwrap().as_bytes();
        let signature = s["signature"].as_str().unwrap().as_bytes();
        if s["use"] != "desktop" {
            // Signed for another use: never a desktop release's.
            assert_eq!(
                manifest::verify(manifest, signature, std::slice::from_ref(&test)),
                Err(Refused::Signature),
                "{name}"
            );
            continue;
        }
        assert_eq!(
            manifest::verify(manifest, signature, std::slice::from_ref(&test)),
            Ok(()),
            "{name}"
        );
        // Another key's, or none.
        assert_eq!(
            manifest::verify(manifest, signature, std::slice::from_ref(&other)),
            Err(Refused::Signature),
            "{name}"
        );
        assert_eq!(
            manifest::verify(manifest, signature, &[]),
            Err(Refused::Signature)
        );
        if name.starts_with("a Windows release") {
            let release =
                manifest::read(manifest, signature, std::slice::from_ref(&test), &windows)
                    .unwrap_or_else(|e| panic!("{name}: {e:?}"));
            assert_eq!(release.file.name, "PassBundle-0.1.5-windows-x64.zip");
        }
        taken += 1;
    }
    assert!(taken >= 4);
    let mut refused = 0;
    for r in v["refused"].as_array().unwrap() {
        if r["use"] != "desktop" {
            continue;
        }
        let key = from_base64(
            v["keys"][r["key"].as_str().unwrap()]["publicKey"]
                .as_str()
                .unwrap(),
        );
        assert_eq!(
            manifest::read(
                r["manifest"].as_str().unwrap().as_bytes(),
                r["signature"].as_str().unwrap().as_bytes(),
                &[key],
                &windows
            ),
            Err(Refused::Signature),
            "{}",
            r["name"]
        );
        refused += 1;
    }
    assert!(refused >= 17);
}

/// A build takes only the keys it pins, which are never the vectors' test
/// keys: a manifest the vectors' key signed is refused by every build but
/// a test of the check itself.
#[test]
fn a_build_never_takes_a_manifest_signed_with_the_vectors_keys() {
    let v = signed_releases();
    let keys = pinned_keys();
    assert_eq!(keys.len(), PINNED_KEYS.len(), "every pinned key is base64");
    for key in &keys {
        assert!(
            passbundle_release_signature::PublicKey::from_bytes(key).is_some(),
            "every pinned key is a composite public key"
        );
    }
    for name in ["test", "root", "other"] {
        let vectors_key = from_base64(v["keys"][name]["publicKey"].as_str().unwrap());
        assert!(
            !keys.contains(&vectors_key),
            "the vectors' {name} key is pinned"
        );
    }
    for s in v["signed"].as_array().unwrap() {
        assert_eq!(
            manifest::verify(
                s["manifest"].as_str().unwrap().as_bytes(),
                s["signature"].as_str().unwrap().as_bytes(),
                &keys
            ),
            Err(Refused::Signature),
            "{}",
            s["name"]
        );
    }
}
