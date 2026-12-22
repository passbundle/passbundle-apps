//! The hybrid wrap against docs/vectors/hybrid-wrap-v1.json and the official
//! vectors it's made from (copied into tests/vectors): every key, wrap, and
//! refusal, and every value of `draft-ietf-hpke-pq-05` A.6 and
//! `draft-irtf-cfrg-concrete-hybrid-kems-04` B.3.

use serde_json::Value;

use super::*;

fn vectors() -> Value {
    serde_json::from_str(include_str!("../../tests/vectors/hybrid-wrap-v1.json")).unwrap()
}

fn official(name: &str) -> Value {
    let text = match name {
        "a6" => include_str!("../../tests/vectors/official/hpke-pq-05-a6.json"),
        _ => include_str!("../../tests/vectors/official/concrete-hybrid-kems-04-b3.json"),
    };
    serde_json::from_str::<Value>(text).unwrap()["vectors"].clone()
}

fn hex(v: &Value) -> Vec<u8> {
    let s = v.as_str().expect("a hex string");
    assert!(s.len().is_multiple_of(2), "odd hex");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn array<const N: usize>(v: &Value) -> [u8; N] {
    hex(v).try_into().expect("the right length")
}

fn purpose(n: &Value) -> Purpose {
    Purpose::from_number(n.as_u64().unwrap()).unwrap_or_else(|| panic!("purpose {n}"))
}

fn context(v: &Value) -> Vec<String> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|f| f.as_str().unwrap().to_owned())
        .collect()
}

fn strs(context: &[String]) -> Vec<&str> {
    context.iter().map(String::as_str).collect()
}

fn reader(v: &Value, name: &str) -> HybridKey {
    let key = v["keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|k| k["name"] == name)
        .unwrap_or_else(|| panic!("no key {name}"));
    HybridKey::from_seed(&array(&key["seed"])).unwrap()
}

fn expand(prk: &[u8], label: &[u8], info: &[u8], len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    labeled_expand(prk, label, info, &mut out);
    out
}

#[test]
fn official_hpke_vector_a6() {
    let a6 = official("a6");
    let v = &a6[0];
    assert_eq!(
        (v["mode"].as_u64(), v["kem_id"].as_u64()),
        (Some(0), Some(u64::from(KEM_ID)))
    );
    assert_eq!(
        (v["kdf_id"].as_u64(), v["aead_id"].as_u64()),
        (Some(2), Some(2))
    );
    let key = HybridKey::from_seed(&array(&v["skRm"])).unwrap();
    assert_eq!(key.public_key()[3..], hex(&v["pkRm"])[..], "pkRm from skRm");
    let (enc, shared) = encapsulate(&hex(&v["pkRm"]), &array(&v["ikmE"])).unwrap();
    assert_eq!(enc, hex(&v["enc"]), "enc from ikmE");
    assert_eq!(
        shared[..],
        hex(&v["shared_secret"])[..],
        "shared_secret from ikmE"
    );
    assert_eq!(
        key.decapsulate(&enc).unwrap()[..],
        hex(&v["shared_secret"])[..],
        "decapsulated"
    );

    let (context, secret) = schedule_secret(&shared[..], &hex(&v["info"]));
    let (aes_key, base_nonce) = key_schedule(&shared[..], &hex(&v["info"]));
    assert_eq!(aes_key[..], hex(&v["key"])[..]);
    assert_eq!(base_nonce[..], hex(&v["base_nonce"])[..]);
    let exporter = expand(&secret, b"exp", &context, 48);
    assert_eq!(exporter, hex(&v["exporter_secret"]));

    let cipher = Aes256Gcm::new_from_slice(&aes_key[..]).unwrap();
    let seqs = v["sequence_number"].as_array().unwrap();
    for (i, seq) in seqs.iter().enumerate() {
        let mut nonce = base_nonce;
        for (n, b) in nonce
            .iter_mut()
            .rev()
            .zip(seq.as_u64().unwrap().to_le_bytes())
        {
            *n ^= b;
        }
        assert_eq!(nonce[..], hex(&v["nonce"][i])[..], "nonce {i}");
        let (pt, aad, ct) = (hex(&v["pt"][i]), hex(&v["aad"][i]), hex(&v["ct"][i]));
        let sealed = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &pt,
                    aad: &aad,
                },
            )
            .unwrap();
        assert_eq!(sealed, ct, "encryption {i}");
        let opened = cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &ct,
                    aad: &aad,
                },
            )
            .unwrap();
        assert_eq!(opened, pt, "decryption {i}");
    }
    for (i, exporter_context) in v["exporter_context"].as_array().unwrap().iter().enumerate() {
        let len = v["L"][i].as_u64().unwrap() as usize;
        let exported = expand(&exporter, b"sec", &hex(exporter_context), len);
        assert_eq!(exported, hex(&v["exported_value"][i]), "export {i}");
    }
}

#[test]
fn official_kem_vectors_b3() {
    let vectors = official("b3");
    assert_eq!(vectors.as_array().unwrap().len(), 10);
    for (i, v) in vectors.as_array().unwrap().iter().enumerate() {
        let seed: [u8; 32] = array(&v["seed"]);
        assert_eq!(hex(&v["decapsulation_key"]), seed, "vector {i}");
        let key = HybridKey::from_seed(&seed).unwrap();
        assert_eq!(
            key.public_key()[3..],
            hex(&v["encapsulation_key"])[..],
            "vector {i}: the key"
        );
        let mut full = [0u8; 112];
        Shake256::digest_xof(seed, &mut full);
        assert_eq!(
            full[..64],
            hex(&v["decapsulation_key_pq"])[..],
            "vector {i}: ML-KEM's seed"
        );
        assert_eq!(
            full[64..],
            hex(&v["decapsulation_key_t"])[..],
            "vector {i}: P-384's scalar"
        );
        let (ct, shared) =
            encapsulate(&hex(&v["encapsulation_key"]), &array(&v["randomness"])).unwrap();
        assert_eq!(ct, hex(&v["ciphertext"]), "vector {i}: the ciphertext");
        assert_eq!(
            shared[..],
            hex(&v["shared_secret"])[..],
            "vector {i}: encapsulated"
        );
        let opened = key.decapsulate(&hex(&v["ciphertext"])).unwrap();
        assert_eq!(
            opened[..],
            hex(&v["shared_secret"])[..],
            "vector {i}: decapsulated"
        );
    }
}

#[test]
fn keys_from_their_seeds() {
    let v = vectors();
    assert_eq!(v["suite"]["prefix"], PREFIX);
    assert_eq!(
        v["suite"]["publicKeyBytes"].as_u64(),
        Some(PUBLIC_KEY_LEN as u64)
    );
    assert_eq!(v["suite"]["wrapBytes"].as_u64(), Some(WRAP_LEN as u64));
    for p in v["purposes"].as_array().unwrap() {
        let purpose = purpose(&p["purpose"]);
        assert_eq!(p["name"], purpose.name());
        assert_eq!(purpose.info(), hex(&p["info"]));
    }
    for k in v["keys"].as_array().unwrap() {
        let name = k["name"].as_str().unwrap();
        let key = HybridKey::from_seed(&array(&k["seed"])).unwrap();
        assert_eq!(
            key.public_key_base64(),
            k["publicKey"].as_str().unwrap(),
            "{name}"
        );
        assert_eq!(key.public_key_base64().len(), 2224, "{name}");
        assert_eq!(
            Sha256::digest(key.public_key())[..],
            hex(&k["sha256"])[..],
            "{name}"
        );
        assert_eq!(key.private_form()[..], hex(&k["privateForm"])[..], "{name}");
        check_public_key(key.public_key()).unwrap();
        let again = HybridKey::from_private_form(&key.private_form()).unwrap();
        assert_eq!(again.public_key(), key.public_key(), "{name}");
        if let Some(sealed) = k["privateFormType2"].as_str() {
            let owner = SymmetricKey::from_bytes(&hex(&k["privateFormKey"])).unwrap();
            let opened = HybridKey::open_private_form(sealed, &owner).unwrap();
            assert_eq!(opened.public_key(), key.public_key(), "{name}");
            let resealed = key.seal_private_form(&owner).to_string();
            let reopened = HybridKey::open_private_form(&resealed, &owner).unwrap();
            assert_eq!(reopened.public_key(), key.public_key(), "{name}");
        }
        if let Some(phrase) = k["phrase"].as_array() {
            let words: Vec<&str> = phrase.iter().map(|w| w.as_str().unwrap()).collect();
            assert_eq!(words.len(), PHRASE_WORDS);
            assert_eq!(
                key.fingerprint_phrase(k["id"].as_str().unwrap()),
                words,
                "{name}"
            );
        }
    }
}

#[test]
fn a_private_form_this_version_does_not_know() {
    let key = HybridKey::from_seed(&[7u8; 32]).unwrap();
    let mut form = key.private_form().to_vec();
    form[0] = 2;
    assert_eq!(
        HybridKey::from_private_form(&form).unwrap_err(),
        Error::NewerApp
    );
    let mut form = key.private_form().to_vec();
    form[2] = 0x50;
    assert_eq!(
        HybridKey::from_private_form(&form).unwrap_err(),
        Error::NewerApp
    );
    let form = key.private_form();
    assert!(matches!(
        HybridKey::from_private_form(&form[..34]),
        Err(Error::Damaged(_))
    ));
    assert!(matches!(
        HybridKey::from_private_form(&[]),
        Err(Error::Damaged(_))
    ));
}

#[test]
fn every_wrap_opens_and_is_made_again_exactly() {
    let v = vectors();
    for w in v["wraps"].as_array().unwrap() {
        let name = w["name"].as_str().unwrap();
        let recipient = reader(&v, w["recipient"].as_str().unwrap());
        let context = context(&w["context"]);
        let purpose = purpose(&w["purpose"]);
        let text = w["wrap"].as_str().unwrap();
        assert_eq!(text.len(), 2384, "{name}");
        let key = recipient.open(text, purpose, &strs(&context)).unwrap();
        assert_eq!(key[..], hex(&w["key"])[..], "{name}");
        // With the official vector's randomness, wrapping makes the same bytes.
        let made = wrap_with(
            recipient.public_key(),
            purpose,
            &strs(&context),
            &array(&w["key"]),
            &array(&w["kem"]["randomness"]),
        )
        .unwrap();
        assert_eq!(made, text, "{name}");
    }
}

#[test]
fn every_refusal_is_refused_where_the_vectors_say() {
    let v = vectors();
    let refusals = v["refusals"].as_array().unwrap();
    assert!(refusals.len() >= 50);
    for r in refusals {
        let name = r["name"].as_str().unwrap();
        let me = reader(&v, r["reader"].as_str().unwrap());
        let context = context(&r["context"]);
        let purpose = purpose(&r["purpose"]);
        let text = r["wrap"].as_str().unwrap();
        let refusal = me
            .open_checked(text, purpose, &strs(&context))
            .expect_err(name);
        assert_eq!(refusal.name(), r["refusedAt"].as_str().unwrap(), "{name}");
        match (
            me.open(text, purpose, &strs(&context)),
            r["outcome"].as_str().unwrap(),
        ) {
            (Err(Error::NewerApp), "newer") | (Err(Error::Damaged(_)), "damaged") => {}
            (other, outcome) => panic!("{name}: {other:?}, not {outcome}"),
        }
    }
}

#[test]
fn the_forms_the_server_takes() {
    let v = vectors();
    for f in v["forms"]["publicKeys"].as_array().unwrap() {
        let valid = public_key_from_base64(f["value"].as_str().unwrap()).is_ok();
        assert_eq!(valid, f["valid"].as_bool().unwrap(), "{}", f["name"]);
    }
}

#[test]
fn new_keys_wrap_and_open_and_refuse() {
    let ana = HybridKey::generate();
    let ben = HybridKey::generate();
    assert_ne!(ana.public_key(), ben.public_key());
    assert_eq!(ana.public_key().len(), PUBLIC_KEY_LEN);
    let org = SymmetricKey::generate();
    let context = [
        "0a3d6f9c-2e5b-4a8d-b1c4-7f0a3d6e9b27",
        "4d8f5c2a-6b1e-4f3a-9c7d-2e5b8a1f0c3d",
    ];
    let text = wrap_key(ana.public_key(), Purpose::OrganizationKey, &context, &org).unwrap();
    assert!(text.starts_with(PREFIX));
    assert_eq!(text.len(), 2384);
    assert_eq!(
        ana.open_key(&text, Purpose::OrganizationKey, &context)
            .unwrap(),
        org
    );
    // Each wrap is new: the same key wrapped again isn't the same text.
    let again = wrap_key(ana.public_key(), Purpose::OrganizationKey, &context, &org).unwrap();
    assert_ne!(again, text);
    assert_eq!(
        ana.open_key(&again, Purpose::OrganizationKey, &context)
            .unwrap(),
        org
    );
    let refused = |key: &HybridKey, purpose, context: &[&str]| {
        key.open_checked(&text, purpose, context).unwrap_err()
    };
    assert_eq!(
        refused(&ben, Purpose::OrganizationKey, &context),
        Refusal::Recipient
    );
    assert_eq!(
        refused(&ana, Purpose::AccountRecovery, &context),
        Refusal::Purpose
    );
    assert_eq!(
        refused(
            &ana,
            Purpose::OrganizationKey,
            &[context[0], "someone else"]
        ),
        Refusal::Open
    );
    assert_eq!(
        refused(&ana, Purpose::OrganizationKey, &[context[1], context[0]]),
        Refusal::Open
    );
    // A key that isn't one isn't wrapped to.
    let mut bad = ana.public_key().to_vec();
    bad[3 + 1568] = 0x02;
    assert!(wrap_key(&bad, Purpose::OrganizationKey, &context, &org).is_err());
    bad[0] = 2;
    assert_eq!(
        wrap_key(&bad, Purpose::OrganizationKey, &context, &org).unwrap_err(),
        Error::NewerApp
    );
}
