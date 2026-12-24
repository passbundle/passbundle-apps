//! Recovery helpers against docs/vectors/recovery-helpers-v1.json (copied
//! into tests/vectors): every key, entry, wrap, pin, list, number, MAC,
//! check-in, hand-off, recovery, refusal, and form it pins, every `order`
//! case in memory and again read back from disk at each step, and then
//! replayed, swapped, out-of-order, and truncated messages of our own.

use serde_json::Value;

use super::*;
use crate::hybrid::{check_wrap_form, Refusal};

fn vectors() -> Value {
    serde_json::from_str(include_str!("../../tests/vectors/recovery-helpers-v1.json")).unwrap()
}

fn hexv(v: &Value) -> Vec<u8> {
    let s = v.as_str().expect("a hex string");
    assert!(s.len().is_multiple_of(2), "odd hex");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn h32(v: &Value) -> [u8; 32] {
    hexv(v).try_into().expect("32 bytes")
}

fn b64v(v: &Value) -> Vec<u8> {
    STANDARD
        .decode(v.as_str().expect("base64"))
        .expect("base64")
}

fn b32(v: &Value) -> [u8; 32] {
    b64v(v).try_into().expect("32 bytes")
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap_or_else(|| panic!("not a string: {v}"))
}

fn named<'a>(list: &'a Value, name: &str) -> &'a Value {
    list.as_array()
        .unwrap()
        .iter()
        .find(|k| k["name"] == name)
        .unwrap_or_else(|| panic!("nothing named {name}"))
}

fn key_entry<'a>(v: &'a Value, name: &str) -> &'a Value {
    named(&v["keys"], name)
}

fn hybrid_key(v: &Value, name: &str) -> HybridKey {
    HybridKey::from_seed(&h32(&key_entry(v, name)["seed"])).unwrap()
}

fn public(v: &Value, name: &str) -> Vec<u8> {
    b64v(&key_entry(v, name)["publicKey"])
}

fn symmetric(v: &Value) -> SymmetricKey {
    SymmetricKey::from_bytes(&hexv(v)).unwrap()
}

/// Every entry the file spells out in full: the three in `entries`, Cleo's
/// after Ben's key change, and Cleo's after she replaced her helper key.
fn all_entries(v: &Value) -> Vec<Value> {
    let mut all: Vec<Value> = v["entries"].as_array().unwrap().clone();
    all.push(v["keyChange"]["entry"].clone());
    all.push(v["replacedHelperKey"].clone());
    all
}

fn entry(v: &Value, name: &str) -> Value {
    all_entries(v)
        .into_iter()
        .find(|e| e["name"] == name)
        .unwrap_or_else(|| panic!("no entry {name}"))
}

fn half(v: &Value) -> Half {
    Half::from_bytes(&hexv(v)).unwrap()
}

fn context(v: &Value) -> Vec<String> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|f| s(f).to_owned())
        .collect()
}

fn refs(context: &[String]) -> Vec<&str> {
    context.iter().map(String::as_str).collect()
}

fn pin_of(e: &Value) -> Pin {
    Pin::new(
        s(&e["helperId"]),
        s(&e["id"]),
        s(&e["personId"]),
        s(&e["personEmail"]),
        h32(&e["personKeySha256"]),
    )
    .unwrap()
}

fn list_entry(e: &Value) -> ListEntry {
    ListEntry {
        entry_id: s(&e["id"]).to_owned(),
        helper_id: s(&e["helperId"]).to_owned(),
        helper_email: s(&e["helperEmail"]).to_owned(),
        kind: HelperKind::from_name(s(&e["kind"])).unwrap(),
        key_sha256: h32(&e["helperKeySha256"]),
    }
}

/// An approval the helper's device typed right for, in round 1, for the
/// vectors' first request, with the commitment naming `key`.
fn matched_approval(v: &Value, key: &HybridKey) -> TyperOrder {
    let e = entry(v, "Cleo, named by Ben");
    let request_id = s(&v["approvals"][0]["requestId"]);
    let inputs = NumberInputs::Approval {
        entry_id: s(&e["id"]).to_owned(),
        person_id: s(&e["personId"]).to_owned(),
        helper_id: s(&e["helperId"]).to_owned(),
        person_key_sha256: h32(&e["personKeySha256"]),
    }
    .encode();
    let mut shower = ShowerOrder::new(Protocol::Approval, request_id, key_sha256(key.public_key()));
    let mut typer = TyperOrder::new(Protocol::Approval, request_id);
    let c = shower.commit(1).unwrap();
    typer.commit(1, key.public_key(), &c).unwrap();
    typer.freeze(1, &inputs).unwrap();
    shower.typer_nonce(1, &typer.nonce(1).unwrap()).unwrap();
    shower.freeze(1, &inputs).unwrap();
    typer.reveal(1, &shower.reveal(1).unwrap()).unwrap();
    typer
        .type_number(1, &shower.number(1).unwrap().digits())
        .unwrap();
    typer
}

fn iv(v: &Value) -> [u8; 16] {
    hexv(v).try_into().unwrap()
}

#[test]
fn labels_purposes_and_keys_are_the_vectors() {
    let v = vectors();
    let d = &v["derivation"];
    assert_eq!(d["helperSalt"], HELPER_SALT);
    assert_eq!(d["approvalSalt"], APPROVAL_SALT);
    assert_eq!(d["numberLabel"], NUMBER_LABEL);
    assert_eq!(d["confirmLabel"], CONFIRM_LABEL);
    assert_eq!(d["listLabel"], LIST_LABEL);
    assert_eq!(d["helperPinLabel"], PIN_LABEL);
    assert_eq!(d["aliveLabel"], ALIVE_LABEL);
    assert_eq!(d["macLabels"]["open"], OPEN_LABEL);
    assert_eq!(d["macLabels"]["approve"], APPROVE_LABEL);
    assert_eq!(d["macLabels"]["deny"], DENY_LABEL);
    assert_eq!(d["macLabels"]["wrong number"], WRONG_NUMBER_LABEL);
    assert_eq!(d["digits"].as_u64(), Some(DIGITS as u64));
    assert_eq!(d["rounds"].as_u64(), Some(u64::from(ROUNDS)));
    assert_eq!(v["suite"]["prefix"], hybrid::PREFIX);
    assert_eq!(
        v["suite"]["wrapBytes"].as_u64(),
        Some(hybrid::WRAP_LEN as u64)
    );
    for p in v["purposes"].as_array().unwrap() {
        let purpose = Purpose::from_number(p["purpose"].as_u64().unwrap()).unwrap();
        assert_eq!(p["name"], purpose.name());
        let mut info = b"passbundle wrap v1\x00".to_vec();
        info.extend_from_slice(purpose.name().as_bytes());
        assert_eq!(info, hexv(&p["info"]));
    }
    assert_eq!(Purpose::RecoveryHelper as u8, 7);
    assert_eq!(Purpose::RecoveryHandOff as u8, 8);
    assert_eq!(Purpose::from_number(9), None);
    for k in v["keys"].as_array().unwrap() {
        let name = s(&k["name"]);
        let key = hybrid_key(&v, name);
        assert_eq!(key.public_key_base64(), s(&k["publicKey"]), "{name}");
        assert_eq!(
            key_sha256(key.public_key())[..],
            hexv(&k["sha256"])[..],
            "{name}"
        );
    }
    // Ben's account key opens from its private form under his user key.
    let ben = key_entry(&v, "ben account");
    let account = HybridKey::open_private_form(
        s(&ben["privateFormType2"]),
        &symmetric(&ben["privateFormKey"]),
    )
    .unwrap();
    assert_eq!(
        key_sha256(account.public_key())[..],
        hexv(&ben["sha256"])[..]
    );
}

#[test]
fn each_entry_makes_its_keys_wraps_and_pin_as_the_vectors_say() {
    let v = vectors();
    for e in all_entries(&v) {
        let name = s(&e["name"]);
        let (entry_id, person_id) = (s(&e["id"]), s(&e["personId"]));
        let helper_half = half(&e["helperHalf"]);
        let server_half = half(&e["serverHalf"]);
        let helper_key = hybrid_key(&v, s(&e["helperKey"]));
        assert_eq!(
            key_sha256(helper_key.public_key())[..],
            hexv(&e["helperKeySha256"])[..],
            "{name}"
        );

        let recovery = recovery_key(&helper_half, &server_half, entry_id, person_id);
        assert_eq!(
            recovery.to_bytes()[..],
            hexv(&e["recoveryKey"])[..],
            "{name}"
        );
        let approval = ApprovalKey::new(&helper_half, entry_id, person_id);
        assert_eq!(approval.0[..], hexv(&e["approvalKey"])[..], "{name}");

        // The key wrap: the user key under the recovery key, with the
        // vectors' IV, and opened back.
        let user_key = symmetric(&e["userKey"]);
        let wrap = recovery.encrypt_with_iv(&user_key.to_bytes(), iv(&e["keyWrapIv"]));
        assert_eq!(wrap.to_string(), s(&e["keyWrap"]), "{name}");
        let opened = open_key_wrap(&recovery, s(&e["keyWrap"])).unwrap();
        assert_eq!(opened.to_bytes(), user_key.to_bytes(), "{name}");
        let fresh = key_wrap(&recovery, &user_key).to_string();
        assert_eq!(
            open_key_wrap(&recovery, &fresh).unwrap().to_bytes(),
            user_key.to_bytes()
        );

        // The helper's half, wrapped to the helper key (purpose 7) with the
        // vectors' KEM randomness, byte for byte.
        let w = &e["helperHalfWrap"];
        let pin = pin_of(&e);
        let fields = pin.half_context().fields();
        assert_eq!(fields.to_vec(), context(&w["context"]), "{name}");
        assert_eq!(w["purpose"].as_u64(), Some(7));
        let randomness: [u8; 80] = hexv(&w["kem"]["randomness"]).try_into().unwrap();
        let made = hybrid::wrap_with_randomness(
            helper_key.public_key(),
            Purpose::RecoveryHelper,
            &strs(&fields),
            helper_half.bytes(),
            &randomness,
        )
        .unwrap();
        assert_eq!(made, s(&w["wrap"]), "{name}");
        let header = &STANDARD.decode(&made[4..]).unwrap()[..40];
        assert_eq!(&hexv(&w["aad"])[..40], header, "{name}");
        // Its helper opens it with the context from its own pin alone.
        let back = open_helper_half(&helper_key, s(&w["wrap"]), &pin).unwrap();
        assert_eq!(back.bytes(), helper_half.bytes(), "{name}");
        // A fresh wrap, to the key a list this device remembers holds for
        // the entry, opens the same way.
        let list = HelperList::new(person_id, 1, vec![list_entry(&e)]).unwrap();
        let checked = list
            .checked_key(
                &list.remembered(),
                entry_id,
                helper_key.public_key(),
                &h32(&e["personKeySha256"]),
            )
            .unwrap();
        assert_eq!(checked.half_context().fields(), pin.half_context().fields());
        let fresh = wrap_helper_half(&checked, &helper_half).unwrap();
        assert_eq!(
            open_helper_half(&helper_key, &fresh, &pin).unwrap().bytes(),
            helper_half.bytes()
        );

        // The helper's pin of the person, under a key from its seed.
        let p = &e["helperPin"];
        assert_eq!(
            pin_key(&helper_key, s(&e["helperId"])).to_bytes()[..],
            hexv(&p["key"])[..]
        );
        assert_eq!(pin.plaintext(), hexv(&p["plaintext"]), "{name}");
        assert_eq!(
            pin.seal_with_iv(&helper_key, iv(&p["iv"])).to_string(),
            s(&p["sealed"])
        );
        let opened = Pin::open(s(&p["sealed"]), &helper_key, s(&e["helperId"])).unwrap();
        assert_eq!(opened, pin, "{name}");
        assert_eq!(opened.person_email(), s(&e["personEmail"]));
        let resealed = pin.seal(&helper_key).to_string();
        assert_eq!(
            Pin::open(&resealed, &helper_key, s(&e["helperId"])).unwrap(),
            pin
        );
    }
}

#[test]
fn neither_half_opens_the_key_wrap_alone_out_of_order_or_for_another_entry_or_person() {
    let v = vectors();
    for r in v["halvesRefused"].as_array().unwrap() {
        let name = s(&r["name"]);
        let pick = |side: &Value| {
            let e = entry(&v, s(&side["entry"]));
            match s(&side["half"]) {
                "helper" => half(&e["helperHalf"]),
                _ => half(&e["serverHalf"]),
            }
        };
        let key = recovery_key(
            &pick(&r["first"]),
            &pick(&r["second"]),
            s(&r["entryId"]),
            s(&r["personId"]),
        );
        let wrap = entry(&v, s(&r["keyWrap"]))["keyWrap"].clone();
        assert_eq!(r["refusedAt"], "mac", "{name}");
        assert!(open_key_wrap(&key, s(&wrap)).is_err(), "{name}");
    }
    for r in v["keyChange"]["refusals"].as_array().unwrap() {
        let name = s(&r["name"]);
        let key = recovery_key(
            &half(&r["helperHalf"]),
            &half(&r["serverHalf"]),
            s(&r["entryId"]),
            s(&r["personId"]),
        );
        assert_eq!(r["refusedAt"], "mac", "{name}");
        assert!(open_key_wrap(&key, s(&r["keyWrap"])).is_err(), "{name}");
    }
}

#[test]
fn confirmations_commit_and_make_their_numbers_and_one_changed_input_changes_it() {
    let v = vectors();
    for c in v["confirms"].as_array().unwrap() {
        let name = s(&c["name"]);
        let round = c["round"].as_u64().unwrap() as u8;
        let (helper_nonce, person_nonce) = (b32(&c["helperNonce"]), b32(&c["personNonce"]));
        let helper_key = h32(&c["helperKeySha256"]);
        let made = commitment(
            Protocol::Confirm,
            s(&c["entryId"]),
            round,
            &helper_key,
            &helper_nonce,
        );
        assert_eq!(made[..], b64v(&c["commitment"])[..], "{name}");
        assert!(commitment_checks(
            Protocol::Confirm,
            s(&c["entryId"]),
            round,
            &helper_key,
            &helper_nonce,
            &b32(&c["commitment"])
        ));
        // The approval's label makes another commitment.
        assert_ne!(
            commitment(
                Protocol::Approval,
                s(&c["entryId"]),
                round,
                &helper_key,
                &helper_nonce
            ),
            made
        );
        let number = |field: Option<(&str, &Value)>| {
            let get = |k: &str| match field {
                Some((f, value)) if f == k => value.clone(),
                _ => c[k].clone(),
            };
            let (entry_id, person_id, person_email) =
                (get("entryId"), get("personId"), get("personEmail"));
            let (helper_id, helper_email) = (get("helperId"), get("helperEmail"));
            let round = get("round").as_u64().unwrap() as u8;
            ConfirmNumber {
                entry_id: s(&entry_id),
                person_id: s(&person_id),
                person_email: s(&person_email),
                helper_id: s(&helper_id),
                helper_email: s(&helper_email),
                round,
                helper_key_sha256: &h32(&get("helperKeySha256")),
                person_key_sha256: &h32(&get("personKeySha256")),
                helper_nonce: &b32(&get("helperNonce")),
                person_nonce: &b32(&get("personNonce")),
            }
            .number()
        };
        let honest = number(None);
        assert_eq!(honest.hash()[..], hexv(&c["hash"])[..], "{name}");
        assert_eq!(honest.digits(), s(&c["number"]), "{name}");
        let _ = person_nonce;
        if name == "Ben confirms Cleo" {
            assert_eq!(honest.shown(), "396 479");
            for d in v["confirmDiffers"].as_array().unwrap() {
                let changed = number(Some((s(&d["field"]), &d["value"])));
                assert_eq!(changed.digits(), s(&d["number"]), "{}", s(&d["name"]));
                assert_ne!(changed, honest, "{}", s(&d["name"]));
            }
        }
    }
}

#[test]
fn approvals_commit_number_and_mac_every_kind_as_the_vectors_say() {
    let v = vectors();
    for a in v["approvals"].as_array().unwrap() {
        let name = s(&a["name"]);
        let round = a["round"].as_u64().unwrap() as u8;
        let request_key = public(&v, s(&a["requestKey"]));
        assert_eq!(
            key_sha256(&request_key)[..],
            hexv(&a["requestKeySha256"])[..]
        );
        let asker = b32(&a["askerNonce"]);
        let made = commitment(
            Protocol::Approval,
            s(&a["requestId"]),
            round,
            &h32(&a["requestKeySha256"]),
            &asker,
        );
        assert_eq!(made[..], b64v(&a["commitment"])[..], "{name}");
        let number = |field: Option<(&str, &Value)>| {
            let get = |k: &str| match field {
                Some((f, value)) if f == k => value.clone(),
                _ => a[k].clone(),
            };
            let (request_id, entry_id, person_id, helper_id) = (
                get("requestId"),
                get("entryId"),
                get("personId"),
                get("helperId"),
            );
            ApprovalNumber {
                request_id: s(&request_id),
                entry_id: s(&entry_id),
                person_id: s(&person_id),
                helper_id: s(&helper_id),
                round: get("round").as_u64().unwrap() as u8,
                request_key_sha256: &h32(&get("requestKeySha256")),
                person_key_sha256: &h32(&get("personKeySha256")),
                asker_nonce: &b32(&get("askerNonce")),
                helper_nonce: &b32(&get("helperNonce")),
            }
            .number()
        };
        let honest = number(None);
        assert_eq!(honest.hash()[..], hexv(&a["hash"])[..], "{name}");
        assert_eq!(honest.digits(), s(&a["number"]), "{name}");

        let e = all_entries(&v)
            .into_iter()
            .find(|e| e["id"] == a["entryId"])
            .unwrap();
        let key = ApprovalKey::new(&half(&e["helperHalf"]), s(&e["id"]), s(&e["personId"]));
        let (request_id, entry_id) = (s(&a["requestId"]), s(&a["entryId"]));
        let messages = [
            (Message::Approve(&honest), "approvalMac"),
            (Message::Open(&made), "openMac"),
            (Message::Deny, "denyMac"),
            (Message::WrongNumber(&honest), "wrongNumberMac"),
        ];
        for (message, field) in &messages {
            let mac = key.mac(request_id, entry_id, round, message);
            assert_eq!(mac[..], b64v(&a[*field])[..], "{name} {field}");
            assert!(key.checks(request_id, entry_id, round, message, &b64v(&a[*field])));
        }
        if name == "Ben asks, Cleo approves (round 1)" {
            assert_eq!(honest.shown(), "623 956");
            for d in v["approvalDiffers"].as_array().unwrap() {
                let changed = number(Some((s(&d["field"]), &d["value"])));
                assert_eq!(changed.digits(), s(&d["number"]), "{}", s(&d["name"]));
                assert_ne!(changed, honest, "{}", s(&d["name"]));
            }
        }
    }
}

#[test]
fn commitments_and_macs_that_mustnt_check_dont() {
    let v = vectors();
    for c in v["commitmentRefusals"].as_array().unwrap() {
        assert!(
            !commitment_checks(
                Protocol::Approval,
                s(&c["requestId"]),
                c["round"].as_u64().unwrap() as u8,
                &h32(&c["requestKeySha256"]),
                &b32(&c["askerNonce"]),
                &b32(&c["commitment"]),
            ),
            "{}",
            s(&c["name"])
        );
    }
    for m in v["macRefusals"].as_array().unwrap() {
        let name = s(&m["name"]);
        let e = entry(&v, s(&m["entry"]));
        let key = ApprovalKey::new(&half(&e["helperHalf"]), s(&e["id"]), s(&e["personId"]));
        let number = m.get("hash").map(|h| Number(h32(h)));
        let commitment = m.get("commitment").map(b32);
        let message = match s(&m["kind"]) {
            "approve" => Message::Approve(number.as_ref().unwrap()),
            "wrong number" => Message::WrongNumber(number.as_ref().unwrap()),
            "open" => Message::Open(commitment.as_ref().unwrap()),
            "deny" => Message::Deny,
            kind => panic!("kind {kind}"),
        };
        let round = m["round"].as_u64().unwrap() as u8;
        assert!(
            !key.checks(
                s(&m["requestId"]),
                s(&e["id"]),
                round,
                &message,
                &b64v(&m["mac"])
            ),
            "{name}"
        );
    }
}

#[test]
fn check_ins_mac_their_entry_and_challenge() {
    let v = vectors();
    let alive = &v["alive"];
    let mac_for = |entry_name: &str, challenge: &Value| {
        let e = entry(&v, entry_name);
        let key = ApprovalKey::new(&half(&e["helperHalf"]), s(&e["id"]), s(&e["personId"]));
        (key, s(&e["id"]).to_owned(), b32(challenge))
    };
    let (key, id, challenge) = mac_for(s(&alive["entry"]), &alive["challenge"]);
    assert_eq!(key.alive_mac(&id, &challenge)[..], b64v(&alive["mac"])[..]);
    assert!(key.alive_checks(&id, &challenge, &b64v(&alive["mac"])));
    for r in alive["refusals"].as_array().unwrap() {
        let (key, id, challenge) = mac_for(s(&r["entry"]), &r["challenge"]);
        assert!(
            !key.alive_checks(&id, &challenge, &b64v(&alive["mac"])),
            "{}",
            s(&r["name"])
        );
    }
}

#[test]
fn the_hand_off_goes_to_the_kept_request_key_and_the_asking_device_recovers_the_user_key() {
    let v = vectors();
    let h = &v["handOff"];
    let e = entry(&v, s(&h["entry"]));
    let request_key = hybrid_key(&v, s(&h["recipient"]));
    let fields = context(&h["context"]);
    let pin = pin_of(&e);
    let request_id = fields[0].clone();
    let ctx = pin.hand_off_context(&request_id);
    assert_eq!(ctx.fields().to_vec(), fields);
    assert_eq!(h["purpose"].as_u64(), Some(8));
    assert_eq!(hexv(&h["key"]), hexv(&e["helperHalf"]));
    let randomness: [u8; 80] = hexv(&h["kem"]["randomness"]).try_into().unwrap();
    let made = hybrid::wrap_with_randomness(
        request_key.public_key(),
        Purpose::RecoveryHandOff,
        &refs(&fields),
        half(&e["helperHalf"]).bytes(),
        &randomness,
    )
    .unwrap();
    assert_eq!(made, s(&h["wrap"]));
    assert_eq!(
        &hexv(&h["aad"])[..40],
        &STANDARD.decode(&made[4..]).unwrap()[..40]
    );

    // The recovery: the hand-off, the server's half, the key wrap, and the
    // account's private form, checked against the hash the number bound.
    let r = &v["recovery"];
    assert_eq!(r["handOff"], h["wrap"]);
    let ctx = HandOffContext {
        request_id: s(&r["requestId"]),
        entry_id: s(&r["entryId"]),
        person_id: s(&r["personId"]),
        helper_id: s(&e["helperId"]),
        person_key_sha256: &h32(&r["boundPersonKeySha256"]),
    };
    let server_half = half(&r["serverHalf"]);
    let release = Release {
        hand_off: s(&r["handOff"]),
        server_half: &server_half,
        key_wrap: s(&r["keyWrap"]),
        account_private_form: s(&r["accountPrivateForm"]),
    };
    let helper_half = open_hand_off(&request_key, s(&r["handOff"]), &ctx).unwrap();
    let key = recovery_key(&helper_half, &server_half, ctx.entry_id, ctx.person_id);
    assert_eq!(key.to_bytes()[..], hexv(&r["recoveryKey"])[..]);
    let user_key = recover_user_key(&request_key, &ctx, &release).unwrap();
    assert_eq!(user_key.to_bytes()[..], hexv(&r["userKey"])[..]);

    // Keys a hacked server made up: its user key opens its own key pair,
    // whose hash isn't the one the number bound.
    let f = &v["fakeRecovery"];
    assert_eq!(f["refusedAt"], "key hash");
    let fake_key = symmetric(&f["userKey"]);
    assert!(HybridKey::open_private_form(s(&f["accountPrivateForm"]), &fake_key).is_ok());
    assert_eq!(
        check_recovered_keys(
            &fake_key,
            s(&f["accountPrivateForm"]),
            &h32(&f["boundPersonKeySha256"])
        ),
        Err(Error::Refused(NOT_YOUR_KEYS))
    );
    // The right halves with a made-up private form are refused the same way.
    let faked = Release {
        account_private_form: s(&f["accountPrivateForm"]),
        ..release
    };
    assert_eq!(
        recover_user_key(&request_key, &ctx, &faked).err(),
        Some(Error::Refused(NOT_YOUR_KEYS))
    );

    // After Ben's key change: the new entry's halves open the new user key,
    // which opens the same account key pair.
    let kc = &v["keyChange"];
    let ke = &kc["entry"];
    let key = recovery_key(
        &half(&ke["helperHalf"]),
        &half(&ke["serverHalf"]),
        s(&ke["id"]),
        s(&ke["personId"]),
    );
    let new_user = open_key_wrap(&key, s(&ke["keyWrap"])).unwrap();
    assert_eq!(new_user.to_bytes()[..], hexv(&kc["newUserKey"])[..]);
    check_recovered_keys(
        &new_user,
        s(&kc["accountPrivateForm"]),
        &h32(&ke["personKeySha256"]),
    )
    .unwrap();
}

#[test]
fn a_device_seals_only_to_the_key_it_kept() {
    let v = vectors();
    // Ben's list, which his device remembers.
    let ben_key = h32(&key_entry(&v, "ben account")["sha256"]);
    let names = [
        "Cleo, named by Ben",
        "Dev, named by Ben",
        "Ana, an owner of Ben's family",
    ];
    let entries = names.iter().map(|n| list_entry(&entry(&v, n))).collect();
    let list = HelperList::new("b3e6a9d2-5c8f-4e1b-a4d7-0f2c6e9b3a58", 3, entries).unwrap();
    let remembered = list.remembered();
    let anything = Half::from_bytes(&[7u8; 64]).unwrap();
    for t in v["sealTargets"].as_array().unwrap() {
        let name = s(&t["name"]);
        let stored = h32(&t["storedSha256"]);
        let offered = public(&v, s(&t["key"]));
        let fields = context(&t["context"]);
        let purpose = Purpose::from_number(t["purpose"].as_u64().unwrap()).unwrap();
        let made = match purpose {
            // The person's device: only to the key its list holds for the entry.
            Purpose::RecoveryHelper => list
                .checked_key(&remembered, &fields[0], &offered, &ben_key)
                .and_then(|key| {
                    assert_eq!(key.half_context().fields().to_vec(), fields, "{name}");
                    wrap_helper_half(&key, &anything)
                }),
            // The helper's device: only to the request key its approval
            // matched for, which no key offered later can replace.
            _ => {
                let order = matched_approval(&v, &hybrid_key(&v, "request"));
                let key = order.checked_request_key().unwrap();
                assert_eq!(key.hand_off_context().fields().to_vec(), fields, "{name}");
                assert_eq!(key.sha256(), stored, "{name}");
                if same(&key_sha256(&offered), &key.sha256()) {
                    wrap_hand_off(&key, &anything)
                } else {
                    Err(Error::Refused(NOT_THE_CHECKED_KEY))
                }
            }
        };
        if t["sealed"] == true {
            assert!(t["refusedAt"].is_null());
            check_wrap_form(&made.unwrap(), purpose, &stored).unwrap();
            check_wrap_form(s(&t["wrap"]), purpose, &stored).unwrap();
        } else {
            assert_eq!(t["refusedAt"], "key hash", "{name}");
            assert_eq!(
                made.err(),
                Some(Error::Refused(NOT_THE_CHECKED_KEY)),
                "{name}"
            );
            // The wrap a device mustn't send names another key in its header.
            assert!(
                check_wrap_form(s(&t["wrap"]), purpose, &stored).is_err(),
                "{name}"
            );
            check_wrap_form(s(&t["wrap"]), purpose, &key_sha256(&offered)).unwrap();
        }
    }
    // A matched approval's key is the one its commitment named: one the
    // server made can't stand in for the request's.
    let eve = hybrid_key(&v, "eve");
    let swapped = matched_approval(&v, &eve).checked_request_key().unwrap();
    assert_eq!(swapped.public_key(), eve.public_key());
    assert_ne!(
        swapped.sha256(),
        h32(&v["approvals"][0]["requestKeySha256"])
    );
}

#[test]
fn halves_go_only_to_a_key_the_remembered_list_holds_or_a_comparison_just_matched() {
    let v = vectors();
    let ben_key = h32(&key_entry(&v, "ben account")["sha256"]);
    let cleo = entry(&v, "Cleo, named by Ben");
    let cleo_key = public(&v, "cleo helper");
    let list_named = |name: &str| {
        let l = named(&v["lists"], name);
        let entries = l["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| list_entry(&entry(&v, s(n))))
            .collect();
        HelperList::new(s(&l["personId"]), l["counter"].as_u64().unwrap(), entries).unwrap()
    };
    let first = list_named("Ben's list after confirming Cleo, Dev, and Ana");
    let after = list_named("Ben's list after Dev stopped helping");
    let id = s(&cleo["id"]);
    // A device that remembers this list: yes.
    assert!(after
        .checked_key(&after.remembered(), id, &cleo_key, &ben_key)
        .is_ok());
    // One that remembers an older list, a newer one, or one at the same
    // counter with other contents: no, even for a key the list holds.
    let dev_again = list_named("A list at counter 4 that names Dev again");
    assert!(after
        .checked_key(&first.remembered(), id, &cleo_key, &ben_key)
        .is_err());
    assert!(first
        .checked_key(&after.remembered(), id, &cleo_key, &ben_key)
        .is_err());
    assert!(after
        .checked_key(&dev_again.remembered(), id, &cleo_key, &ben_key)
        .is_err());
    // An entry the list doesn't hold (Dev, after he stopped), or another key.
    let dev = entry(&v, "Dev, named by Ben");
    let dev_key = public(&v, "dev helper");
    assert!(first
        .checked_key(&first.remembered(), s(&dev["id"]), &dev_key, &ben_key)
        .is_ok());
    assert!(after
        .checked_key(&after.remembered(), s(&dev["id"]), &dev_key, &ben_key)
        .is_err());
    assert!(after
        .checked_key(&after.remembered(), id, &dev_key, &ben_key)
        .is_err());
    assert!(after
        .checked_key(&after.remembered(), id, &public(&v, "eve"), &ben_key)
        .is_err());
    // A comparison gives a key only once its number matched, and only of
    // its own kind: a confirmation a helper key, an approval a request key.
    let approval = matched_approval(&v, &hybrid_key(&v, "request"));
    assert!(approval.checked_helper_key().is_none());
    assert!(approval.checked_request_key().is_some());
    let mut unmatched = TyperOrder::new(Protocol::Approval, approval.id());
    unmatched
        .commit(1, &public(&v, "request"), &[0; 32])
        .unwrap();
    assert!(unmatched.checked_request_key().is_none());
}

#[test]
fn a_server_that_swaps_the_key_each_round_still_gets_three_rounds_in_all() {
    let v = vectors();
    let e = entry(&v, "Cleo, named by Ben");
    let keys = ["cleo helper", "eve", "cleo new helper", "dev helper"];
    let mut typer = TyperOrder::new(Protocol::Confirm, s(&e["id"]));
    for (i, name) in keys.iter().enumerate() {
        let round = i as u8 + 1;
        let got = typer.commit(round, &public(&v, name), &[round; 32]);
        if round <= ROUNDS {
            got.unwrap();
            typer.freeze(round, b"inputs").unwrap();
            typer.nonce(round).unwrap();
        } else {
            assert_eq!(got, Err(OrderRefusal::AboveThree));
        }
    }
    assert_eq!(typer.rounds_taken(), 3);
    // Nor does starting over at round 1 with yet another key.
    assert_eq!(
        typer.commit(1, &public(&v, "ana helper"), &[9; 32]),
        Err(OrderRefusal::NotNext)
    );
    // The asking device's rounds are its request's, whoever's device opens it.
    let mut shower = ShowerOrder::new(
        Protocol::Approval,
        s(&v["approvals"][0]["requestId"]),
        [1; 32],
    );
    for round in 1..=ROUNDS {
        shower.commit(round).unwrap();
    }
    assert_eq!(shower.commit(ROUNDS + 1), Err(OrderRefusal::AboveThree));
}

#[test]
fn wraps_are_refused_where_the_vectors_say() {
    let v = vectors();
    for r in v["refusals"].as_array().unwrap() {
        let name = s(&r["name"]);
        let reader = hybrid_key(&v, s(&r["reader"]));
        let purpose = Purpose::from_number(r["purpose"].as_u64().unwrap()).unwrap();
        let fields = context(&r["context"]);
        let refusal = reader
            .open_checked(s(&r["wrap"]), purpose, &refs(&fields))
            .err()
            .unwrap_or_else(|| panic!("{name} opened"));
        assert_eq!(refusal.name(), s(&r["refusedAt"]), "{name}");
        assert_eq!(r["outcome"], "damaged", "{name}");
        assert!(matches!(Error::from(refusal), Error::Damaged(_)), "{name}");
    }
}

#[test]
fn the_forms_the_server_takes_are_the_ones_these_check() {
    let v = vectors();
    let f = &v["forms"];
    for h in f["helperHalves"].as_array().unwrap() {
        let key = key_sha256(&public(&v, s(&h["helperKey"])));
        let ok = check_wrap_form(s(&h["value"]), Purpose::RecoveryHelper, &key).is_ok();
        assert_eq!(ok, h["valid"] == true, "{}", s(&h["name"]));
    }
    for h in f["handOffs"].as_array().unwrap() {
        let key = key_sha256(&public(&v, s(&h["request"])));
        let ok = check_wrap_form(s(&h["value"]), Purpose::RecoveryHandOff, &key).is_ok();
        assert_eq!(ok, h["valid"] == true, "{}", s(&h["name"]));
    }
    for t in f["thirtyTwoBytes"].as_array().unwrap() {
        assert_eq!(
            thirty_two_bytes(s(&t["value"])).is_ok(),
            t["valid"] == true,
            "{}",
            s(&t["name"])
        );
    }
}

#[test]
fn a_helpers_pin_names_only_what_it_pinned_and_her_own_key_change_leaves_it() {
    let v = vectors();
    for r in v["pinRefusals"].as_array().unwrap() {
        let e = entry(&v, s(&r["entry"]));
        let helper_key = hybrid_key(&v, s(&e["helperKey"]));
        let pin = Pin::open(s(&e["helperPin"]["sealed"]), &helper_key, s(&e["helperId"])).unwrap();
        assert!(pin.names(
            s(&e["id"]),
            s(&e["personId"]),
            s(&e["personEmail"]),
            &h32(&e["personKeySha256"])
        ));
        assert!(
            !pin.names(
                s(&r["entryId"]),
                s(&r["personId"]),
                s(&r["email"]),
                &h32(&r["keySha256"])
            ),
            "{}",
            s(&r["name"])
        );
    }
    let k = &v["helperKeyChange"];
    let e = entry(&v, s(&k["entry"]));
    let sealed = s(&e["helperPin"]["sealed"]);
    let helper_key = hybrid_key(&v, s(&e["helperKey"]));
    // Under neither of her user keys: only under her helper key's seed.
    for user_key in ["oldUserKey", "newUserKey"] {
        let key = symmetric(&k[user_key]);
        assert!(
            EncString::parse(sealed).unwrap().decrypt(&key).is_err(),
            "{user_key}"
        );
    }
    assert!(Pin::open(sealed, &helper_key, s(&e["helperId"])).is_ok());
    // Another helper key, or another helper's id, doesn't open it.
    assert!(Pin::open(
        sealed,
        &hybrid_key(&v, "cleo new helper"),
        s(&e["helperId"])
    )
    .is_err());
    assert!(Pin::open(sealed, &helper_key, "d5a8c1f4-7e0b-4d3a-b6c9-2f5e8b1d4a76").is_err());
    // And the half doesn't open with a pin of anyone else.
    let w = s(&e["helperHalfWrap"]["wrap"]);
    for r in v["pinRefusals"].as_array().unwrap() {
        let other = Pin::new(
            s(&e["helperId"]),
            s(&r["entryId"]),
            s(&r["personId"]),
            s(&r["email"]),
            h32(&r["keySha256"]),
        )
        .unwrap();
        let email_only = s(&r["email"]) != s(&e["personEmail"])
            && r["entryId"] == e["id"]
            && r["personId"] == e["personId"]
            && r["keySha256"] == e["personKeySha256"];
        // The email isn't in the half's context: the pin's own check refuses that one.
        assert_eq!(
            open_helper_half(&helper_key, w, &other).is_ok(),
            email_only,
            "{}",
            s(&r["name"])
        );
    }
}

#[test]
fn the_list_seals_opens_and_is_refused_as_the_vectors_say() {
    let v = vectors();
    let list_of = |l: &Value| {
        let entries = l["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| {
                let e = entry(&v, s(n));
                ListEntry {
                    entry_id: s(&e["id"]).to_owned(),
                    helper_id: s(&e["helperId"]).to_owned(),
                    helper_email: s(&e["helperEmail"]).to_owned(),
                    kind: HelperKind::from_name(s(&e["kind"])).unwrap(),
                    key_sha256: h32(&e["helperKeySha256"]),
                }
            })
            .collect();
        HelperList::new(s(&l["personId"]), l["counter"].as_u64().unwrap(), entries).unwrap()
    };
    for l in v["lists"].as_array().unwrap() {
        let name = s(&l["name"]);
        let list = list_of(l);
        assert_eq!(list.plaintext(), hexv(&l["plaintext"]), "{name}");
        let user_key = symmetric(&l["userKey"]);
        assert_eq!(
            list.seal_with_iv(&user_key, iv(&l["iv"])).to_string(),
            s(&l["sealed"]),
            "{name}"
        );
        let opened = HelperList::open(s(&l["sealed"]), &user_key, s(&l["personId"])).unwrap();
        assert_eq!(opened, list, "{name}");
        assert!(HelperList::open(
            s(&l["sealed"]),
            &user_key,
            "1e4b7d0a-3c6f-4e9b-b2d5-8a1c4f7e0b3d"
        )
        .is_err());
        for e in list.entries() {
            assert!(list.holds(e), "{name}");
        }
        assert_eq!(list.remembered().list().unwrap(), list);
    }
    for r in v["listRefusals"].as_array().unwrap() {
        let name = s(&r["name"]);
        let remembered = list_of(named(&v["lists"], s(&r["rememberedList"])));
        assert_eq!(remembered.counter(), r["remembered"].as_u64().unwrap());
        let received = r["list"].as_str().map(|n| list_of(named(&v["lists"], n)));
        let answer = accept_list(Some(&remembered.remembered()), received.as_ref());
        assert_eq!(
            answer.err().map(ListRefusal::name),
            r["refusedAt"].as_str(),
            "{name}"
        );
        // A device that remembers none takes any list.
        assert_eq!(accept_list(None, received.as_ref()), Ok(()));
    }
    for r in v["listEntryRefusals"].as_array().unwrap() {
        let list = list_of(named(&v["lists"], s(&r["list"])));
        let asked = ListEntry {
            entry_id: s(&r["entryId"]).to_owned(),
            helper_id: s(&r["helperId"]).to_owned(),
            helper_email: s(&r["helperEmail"]).to_owned(),
            kind: HelperKind::from_name(s(&r["kind"])).unwrap(),
            key_sha256: h32(&r["keySha256"]),
        };
        assert!(!list.holds(&asked), "{}", s(&r["name"]));
    }
    // The next list goes up by exactly one.
    let first = list_of(&v["lists"][0]);
    let next = first.next(first.entries()[..1].to_vec()).unwrap();
    assert_eq!(next.counter(), first.counter() + 1);
    assert_eq!(next.person_id(), first.person_id());
}

/// Plays one `order` case and says each answer: "ok" or the refusal's name.
/// With `disk`, the order is read back from disk before every step, as a
/// restart would.
fn play(v: &Value, case: &Value, disk: Option<&std::path::Path>) -> Vec<String> {
    let protocol = match case["protocol"].as_str() {
        Some("confirm") => Protocol::Confirm,
        _ => Protocol::Approval,
    };
    let id = case["id"]
        .as_str()
        .unwrap_or("0b1c2d3e-4f50-4617-8293-a4b5c6d7e8f9")
        .to_owned();
    let answer = |r: Step<()>| r.map_or_else(|e| e.name().to_owned(), |()| "ok".to_owned());
    let mut answers = Vec::new();
    match s(&case["role"]) {
        "typer" => {
            let fresh = TyperOrder::new(protocol, &id);
            let mut memory = fresh.clone();
            for e in case["events"].as_array().unwrap() {
                let round = e["round"].as_u64().unwrap() as u8;
                let event = |o: &mut TyperOrder| -> Step<()> {
                    match s(&e["type"]) {
                        "commit" => {
                            o.commit(round, &public(v, s(&e["key"])), &b32(&e["commitment"]))
                        }
                        "inputs" => o.freeze(round, &hexv(&e["value"])),
                        "nonce" => o.nonce(round).map(|_| ()),
                        "reveal" => o.reveal(round, &b32(&e["nonce"])),
                        "typed" => o.typed(round, e["match"] == true),
                        other => panic!("typer event {other}"),
                    }
                };
                let got = match disk {
                    None => event(&mut memory),
                    Some(dir) => {
                        let mut kept = KeptOrder::open(Store::new(dir), fresh.clone()).unwrap();
                        kept.step(event).unwrap()
                    }
                };
                answers.push(answer(got));
            }
        }
        _ => {
            let fresh = ShowerOrder::new(protocol, &id, [9u8; 32]);
            let mut memory = fresh.clone();
            for e in case["events"].as_array().unwrap() {
                let round = e["round"].as_u64().unwrap() as u8;
                let event = |o: &mut ShowerOrder| -> Step<()> {
                    match s(&e["type"]) {
                        "commit" => o.commit(round).map(|_| ()),
                        "typerNonce" => o.typer_nonce(round, &b32(&e["nonce"])),
                        "inputs" => o.freeze(round, &hexv(&e["value"])),
                        "reveal" => o.reveal(round).map(|_| ()),
                        other => panic!("shower event {other}"),
                    }
                };
                let got = match disk {
                    None => event(&mut memory),
                    Some(dir) => {
                        let mut kept = KeptOrder::open(Store::new(dir), fresh.clone()).unwrap();
                        kept.step(event).unwrap()
                    }
                };
                answers.push(answer(got));
            }
        }
    }
    answers
}

fn scratch(name: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "pb-helpers-{name}-{}",
        uuid::Uuid::new_v4().simple()
    ))
}

#[test]
fn every_order_case_in_memory_and_read_back_from_disk_at_each_step() {
    let v = vectors();
    for (i, case) in v["order"].as_array().unwrap().iter().enumerate() {
        let name = s(&case["name"]);
        let expected: Vec<String> = case["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| s(&e["expect"]).to_owned())
            .collect();
        assert_eq!(play(&v, case, None), expected, "{name}, in memory");
        let dir = scratch(&format!("order-{i}"));
        assert_eq!(play(&v, case, Some(&dir)), expected, "{name}, from disk");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

// Our own, beyond the vectors.

fn ids(v: &Value) -> (Value, Value) {
    (v["approvals"][0].clone(), entry(v, "Cleo, named by Ben"))
}

#[test]
fn a_whole_confirmation_then_halves_only_to_the_key_it_matched() {
    let v = vectors();
    let e = entry(&v, "Cleo, named by Ben");
    let helper_key = hybrid_key(&v, "cleo helper");
    let entry_id = s(&e["id"]);
    let inputs = NumberInputs::Confirm {
        person_id: s(&e["personId"]).to_owned(),
        person_email: s(&e["personEmail"]).to_owned(),
        helper_id: s(&e["helperId"]).to_owned(),
        helper_email: s(&e["helperEmail"]).to_owned(),
        person_key_sha256: h32(&e["personKeySha256"]),
    }
    .encode();
    // Cleo's device shows; Ben's device types.
    let mut shower = ShowerOrder::new(
        Protocol::Confirm,
        entry_id,
        key_sha256(helper_key.public_key()),
    );
    let mut typer = TyperOrder::new(Protocol::Confirm, entry_id);
    let c = shower.commit(1).unwrap();
    typer.commit(1, helper_key.public_key(), &c).unwrap();
    typer.freeze(1, &inputs).unwrap();
    let typer_nonce = typer.nonce(1).unwrap();
    assert_eq!(typer.nonce(1).unwrap(), typer_nonce, "the same nonce again");
    shower.typer_nonce(1, &typer_nonce).unwrap();
    shower.freeze(1, &inputs).unwrap();
    let revealed = shower.reveal(1).unwrap();
    typer.reveal(1, &revealed).unwrap();
    let shown = shower.number(1).unwrap();
    assert_eq!(typer.number(1).unwrap(), shown);
    assert!(
        typer.checked_helper_key().is_none(),
        "nothing to seal to before the number"
    );
    typer.type_number(1, &shown.shown()).unwrap();
    let checked = typer.checked_helper_key().unwrap();
    assert_eq!(checked.public_key(), helper_key.public_key());
    assert!(typer.checked_request_key().is_none());
    assert_eq!(
        typer.commit(2, helper_key.public_key(), &c),
        Err(OrderRefusal::Done)
    );
    // A number typed wrong, checked by the order's own values, ends it.
    let mut wrong = TyperOrder::new(Protocol::Confirm, entry_id);
    let mut showing = ShowerOrder::new(
        Protocol::Confirm,
        entry_id,
        key_sha256(helper_key.public_key()),
    );
    let c2 = showing.commit(1).unwrap();
    wrong.commit(1, helper_key.public_key(), &c2).unwrap();
    wrong.freeze(1, &inputs).unwrap();
    showing.typer_nonce(1, &wrong.nonce(1).unwrap()).unwrap();
    showing.freeze(1, &inputs).unwrap();
    wrong.reveal(1, &showing.reveal(1).unwrap()).unwrap();
    let right = showing.number(1).unwrap().digits();
    let off_by_one = format!("{:06}", (right.parse::<u32>().unwrap() + 1) % 1_000_000);
    assert_eq!(
        wrong.type_number(1, &off_by_one),
        Err(OrderRefusal::Mismatch)
    );
    assert!(wrong.ended());
    assert!(wrong.checked_helper_key().is_none());
    // Ben's device wraps Cleo's half to that key alone, for that entry, in
    // the context Cleo's pin opens it with.
    let pin = pin_of(&e);
    assert_eq!(checked.entry_id(), entry_id);
    assert_eq!(checked.half_context().fields(), pin.half_context().fields());
    let h = Half::generate();
    let wrap = wrap_helper_half(&checked, &h).unwrap();
    assert_eq!(
        open_helper_half(&helper_key, &wrap, &pin).unwrap().bytes(),
        h.bytes()
    );
}

#[test]
fn a_whole_approval_from_the_number_to_the_user_key() {
    let v = vectors();
    let (_, e) = ids(&v);
    let request_key = hybrid_key(&v, "request");
    let request_id = "9c2f5b8e-1a4d-4e7c-8ab3-6d9a2c5f8eb4";
    let helper_key = hybrid_key(&v, "cleo helper");
    let pin = Pin::open(s(&e["helperPin"]["sealed"]), &helper_key, s(&e["helperId"])).unwrap();
    let inputs = NumberInputs::Approval {
        entry_id: pin.entry_id().to_owned(),
        person_id: pin.person_id().to_owned(),
        helper_id: pin.helper_id().to_owned(),
        person_key_sha256: *pin.person_key_sha256(),
    }
    .encode();
    // The asking device shows; Cleo's device types.
    let mut asking = ShowerOrder::new(
        Protocol::Approval,
        request_id,
        key_sha256(request_key.public_key()),
    );
    let mut helper = TyperOrder::new(Protocol::Approval, request_id);
    let c = asking.commit(1).unwrap();
    helper.commit(1, request_key.public_key(), &c).unwrap();
    helper.freeze(1, &inputs).unwrap();
    let n = helper.nonce(1).unwrap();
    asking.typer_nonce(1, &n).unwrap();
    asking.freeze(1, &inputs).unwrap();
    helper.reveal(1, &asking.reveal(1).unwrap()).unwrap();
    let shown = asking.number(1).unwrap();
    helper.type_number(1, &shown.digits()).unwrap();
    // Cleo's device opens its half with its pin and hands it to the key it kept.
    let helper_half = open_helper_half(&helper_key, s(&e["helperHalfWrap"]["wrap"]), &pin).unwrap();
    let checked = helper.checked_request_key().unwrap();
    assert_eq!(checked.public_key(), request_key.public_key());
    let ctx = pin.hand_off_context(request_id);
    assert_eq!(checked.hand_off_context().fields(), ctx.fields());
    let hand_off = wrap_hand_off(&checked, &helper_half).unwrap();
    let approval = ApprovalKey::new(&helper_half, pin.entry_id(), pin.person_id());
    let mac = approval.mac(request_id, pin.entry_id(), 1, &Message::Approve(&shown));
    let sealed_by_server =
        ApprovalKey::new(&half(&e["helperHalf"]), s(&e["id"]), s(&e["personId"]));
    assert!(sealed_by_server.checks(
        request_id,
        pin.entry_id(),
        1,
        &Message::Approve(&shown),
        &mac
    ));
    // The asking device, after the wait.
    let server_half = half(&e["serverHalf"]);
    let user_key = recover_user_key(
        &request_key,
        &ctx,
        &Release {
            hand_off: &hand_off,
            server_half: &server_half,
            key_wrap: s(&e["keyWrap"]),
            account_private_form: s(&key_entry(&v, "ben account")["privateFormType2"]),
        },
    )
    .unwrap();
    assert_eq!(user_key.to_bytes()[..], hexv(&e["userKey"])[..]);
}

#[test]
fn replayed_messages_are_refused() {
    let v = vectors();
    let (a, e) = ids(&v);
    let request_id = s(&a["requestId"]);
    let key = public(&v, "request");
    let round2 = &v["approvals"][1];
    // Round 1's reveal replayed in round 2: the round is in the commitment.
    let mut o = TyperOrder::new(Protocol::Approval, request_id);
    for (round, c) in [(1, &a["commitment"]), (2, &round2["commitment"])] {
        o.commit(round, &key, &b32(c)).unwrap();
        o.freeze(round, b"inputs").unwrap();
        o.nonce(round).unwrap();
    }
    assert_eq!(
        o.reveal(2, &b32(&a["askerNonce"])),
        Err(OrderRefusal::Commitment)
    );
    assert!(o.ended());
    // Round 1's commitment taken again for round 2 can't be opened by round 2's nonce.
    assert!(!commitment_checks(
        Protocol::Approval,
        request_id,
        2,
        &key_sha256(&key),
        &b32(&round2["askerNonce"]),
        &b32(&a["commitment"])
    ));
    // Every MAC is for its own kind, round, request, and entry only.
    let approval = ApprovalKey::new(&half(&e["helperHalf"]), s(&e["id"]), s(&e["personId"]));
    let n = Number(h32(&a["hash"]));
    let mac = approval.mac(request_id, s(&e["id"]), 1, &Message::Approve(&n));
    assert!(approval.checks(request_id, s(&e["id"]), 1, &Message::Approve(&n), &mac));
    assert!(!approval.checks(request_id, s(&e["id"]), 2, &Message::Approve(&n), &mac));
    assert!(!approval.checks(request_id, s(&e["id"]), 1, &Message::WrongNumber(&n), &mac));
    assert!(!approval.checks(
        s(&round2["requestId"]).replace('9', "8").as_str(),
        s(&e["id"]),
        1,
        &Message::Approve(&n),
        &mac
    ));
    // A check-in answers its own challenge only.
    let challenge = [3u8; 32];
    let alive = approval.alive_mac(s(&e["id"]), &challenge);
    assert!(!approval.alive_checks(s(&e["id"]), &[4u8; 32], &alive));
    // A shower's nonce opens once; a typed number counts once.
    let mut shower = ShowerOrder::new(Protocol::Approval, request_id, key_sha256(&key));
    shower.commit(1).unwrap();
    shower.typer_nonce(1, &[1u8; 32]).unwrap();
    shower.freeze(1, b"inputs").unwrap();
    let first = shower.reveal(1).unwrap();
    assert_eq!(shower.reveal(1), Err(OrderRefusal::AlreadyRevealed));
    assert_eq!(shower.revealed_nonce(1), Some(first));
}

#[test]
fn swapped_values_make_another_number_or_dont_open() {
    let v = vectors();
    let a = &v["approvals"][0];
    let ask = b32(&a["askerNonce"]);
    let help = b32(&a["helperNonce"]);
    let number = |asker: &[u8; 32], helper: &[u8; 32], entry_id: &str, person_id: &str| {
        ApprovalNumber {
            request_id: s(&a["requestId"]),
            entry_id,
            person_id,
            helper_id: s(&a["helperId"]),
            round: 1,
            request_key_sha256: &h32(&a["requestKeySha256"]),
            person_key_sha256: &h32(&a["personKeySha256"]),
            asker_nonce: asker,
            helper_nonce: helper,
        }
        .number()
    };
    let honest = number(&ask, &help, s(&a["entryId"]), s(&a["personId"]));
    assert_eq!(honest.digits(), s(&a["number"]));
    assert_ne!(
        number(&help, &ask, s(&a["entryId"]), s(&a["personId"])),
        honest,
        "nonces swapped"
    );
    assert_ne!(
        number(&ask, &help, s(&a["personId"]), s(&a["entryId"])),
        honest,
        "ids swapped"
    );
    // The confirmation's emails swapped between the two sides.
    let c = &v["confirms"][0];
    let confirm = |person_email: &str, helper_email: &str| {
        ConfirmNumber {
            entry_id: s(&c["entryId"]),
            person_id: s(&c["personId"]),
            person_email,
            helper_id: s(&c["helperId"]),
            helper_email,
            round: 1,
            helper_key_sha256: &h32(&c["helperKeySha256"]),
            person_key_sha256: &h32(&c["personKeySha256"]),
            helper_nonce: &b32(&c["helperNonce"]),
            person_nonce: &b32(&c["personNonce"]),
        }
        .number()
    };
    assert_eq!(
        confirm(s(&c["personEmail"]), s(&c["helperEmail"])).digits(),
        s(&c["number"])
    );
    assert_ne!(
        confirm(s(&c["helperEmail"]), s(&c["personEmail"])).digits(),
        s(&c["number"])
    );
    // Halves swapped don't open the key wrap; the hand-off read as a half doesn't open.
    let e = entry(&v, "Cleo, named by Ben");
    let swapped = recovery_key(
        &half(&e["serverHalf"]),
        &half(&e["helperHalf"]),
        s(&e["id"]),
        s(&e["personId"]),
    );
    assert!(open_key_wrap(&swapped, s(&e["keyWrap"])).is_err());
    let pin = pin_of(&e);
    assert!(open_helper_half(&hybrid_key(&v, "request"), s(&v["handOff"]["wrap"]), &pin).is_err());
    // Typed digits: spaces aside, nothing else passes.
    assert!(honest.matches_typed("623 956"));
    assert!(honest.matches_typed(" 623956 "));
    assert!(!honest.matches_typed("623 95"));
    assert!(!honest.matches_typed("6239566"));
    assert!(!honest.matches_typed("956 623"));
}

#[test]
fn steps_out_of_order_are_refused_without_ending_it() {
    let v = vectors();
    let a = &v["approvals"][0];
    let key = public(&v, "request");
    let mut o = TyperOrder::new(Protocol::Approval, s(&a["requestId"]));
    assert_eq!(o.freeze(1, b"x"), Err(OrderRefusal::NotCurrent));
    assert_eq!(o.nonce(1), Err(OrderRefusal::NotCurrent));
    assert_eq!(o.reveal(1, &[0; 32]), Err(OrderRefusal::NotCurrent));
    assert_eq!(o.typed(1, true), Err(OrderRefusal::NotCurrent));
    assert_eq!(o.commit(0, &key, &[0; 32]), Err(OrderRefusal::NotNext));
    assert_eq!(o.commit(4, &key, &[0; 32]), Err(OrderRefusal::AboveThree));
    assert_eq!(
        o.commit(1, &key[..100], &[0; 32]),
        Err(OrderRefusal::NotAKey)
    );
    o.commit(1, &key, &b32(&a["commitment"])).unwrap();
    assert_eq!(o.freeze(2, b"x"), Err(OrderRefusal::NotCurrent));
    assert_eq!(o.typed(1, true), Err(OrderRefusal::NotCurrent));
    assert_eq!(o.number(1), Err(OrderRefusal::NotCurrent));
    assert!(!o.ended());
    let mut shower = ShowerOrder::new(Protocol::Approval, s(&a["requestId"]), key_sha256(&key));
    assert_eq!(shower.reveal(1), Err(OrderRefusal::NotCurrent));
    assert_eq!(
        shower.typer_nonce(1, &[0; 32]),
        Err(OrderRefusal::NotCurrent)
    );
    assert_eq!(shower.commit(0), Err(OrderRefusal::NotNext));
    shower.commit(1).unwrap();
    assert_eq!(shower.number(1), Err(OrderRefusal::NotCurrent));
    assert_eq!(shower.commit(3), Err(OrderRefusal::NotNext));
    assert!(!shower.ended());
    // Inputs frozen for one protocol don't make the other's number.
    let mut confirm = TyperOrder::new(Protocol::Confirm, s(&a["entryId"]));
    confirm.commit(1, &key, &[0; 32]).unwrap();
    let approval_inputs = NumberInputs::Approval {
        entry_id: "e".into(),
        person_id: "p".into(),
        helper_id: "h".into(),
        person_key_sha256: [0; 32],
    };
    confirm.freeze(1, &approval_inputs.encode()).unwrap();
    confirm.nonce(1).unwrap();
    confirm.rounds[0].reveal = Some([0; 32]);
    assert_eq!(confirm.number(1), Err(OrderRefusal::Unreadable));
}

#[test]
fn truncated_values_are_refused() {
    let v = vectors();
    let e = entry(&v, "Cleo, named by Ben");
    let helper_key = hybrid_key(&v, "cleo helper");
    let pin = pin_of(&e);
    let wrap = s(&e["helperHalfWrap"]["wrap"]);
    // A wrap a byte short, or cut anywhere, doesn't open.
    let raw = STANDARD.decode(&wrap[4..]).unwrap();
    let short = format!("pq1.{}", STANDARD.encode(&raw[..raw.len() - 1]));
    assert_eq!(
        helper_key
            .open_checked(&short, Purpose::RecoveryHelper, &["x"])
            .err(),
        Some(Refusal::Length)
    );
    for cut in [5, 100, 1000, wrap.len() - 4] {
        assert!(
            open_helper_half(&helper_key, &wrap[..cut], &pin).is_err(),
            "cut at {cut}"
        );
    }
    // The key wrap, the pin, and the list, cut short.
    let recovery = recovery_key(
        &half(&e["helperHalf"]),
        &half(&e["serverHalf"]),
        s(&e["id"]),
        s(&e["personId"]),
    );
    let key_wrap = s(&e["keyWrap"]);
    for cut in [2, 30, key_wrap.len() - 1] {
        assert!(
            open_key_wrap(&recovery, &key_wrap[..cut]).is_err(),
            "key wrap cut at {cut}"
        );
    }
    let sealed = s(&e["helperPin"]["sealed"]);
    assert!(Pin::open(&sealed[..sealed.len() - 2], &helper_key, s(&e["helperId"])).is_err());
    // A pin whose plaintext ends early, under the right key, is refused too.
    let plain = pin.plaintext();
    let key = pin_key(&helper_key, s(&e["helperId"]));
    for cut in 0..plain.len() {
        let short = key.encrypt(&plain[..cut]).to_string();
        assert!(
            Pin::open(&short, &helper_key, s(&e["helperId"])).is_err(),
            "pin cut at {cut}"
        );
    }
    let mut longer = plain.clone();
    longer.push(0);
    assert!(Pin::open(
        &key.encrypt(&longer).to_string(),
        &helper_key,
        s(&e["helperId"])
    )
    .is_err());
    let l = &v["lists"][0];
    let plain = hexv(&l["plaintext"]);
    for cut in 0..plain.len() {
        if HelperList::from_plaintext(&plain[..cut]).is_ok() {
            // Only where whole entries end: a shorter list, never a broken one.
            let list = HelperList::from_plaintext(&plain[..cut]).unwrap();
            assert!(list.entries().len() < 3, "list cut at {cut}");
            assert_eq!(list.plaintext(), plain[..cut].to_vec());
        }
    }
    assert!(HelperList::from_plaintext(&plain[..plain.len() - 1]).is_err());
    // Entries out of their ids' order aren't a list.
    let three = HelperList::from_plaintext(&plain).unwrap();
    let mut entries = three.entries().to_vec();
    entries.reverse();
    let mut reversed = Vec::new();
    field(&mut reversed, LIST_LABEL);
    field(&mut reversed, three.person_id());
    reversed.extend_from_slice(&three.counter().to_be_bytes());
    for e in &entries {
        field(&mut reversed, &e.entry_id);
        field(&mut reversed, &e.helper_id);
        field(&mut reversed, &e.helper_email);
        field(&mut reversed, e.kind.name());
        reversed.extend_from_slice(&e.key_sha256);
    }
    assert!(HelperList::from_plaintext(&reversed).is_err());
    // 32-byte values one short, and halves one short.
    assert!(thirty_two_bytes(&STANDARD.encode([1u8; 31])).is_err());
    assert!(Half::from_bytes(&[1u8; 63]).is_err());
    assert!(Half::from_base64(&STANDARD.encode([1u8; 65])).is_err());
}

#[test]
fn the_order_on_disk_survives_a_restart_and_is_written_before_each_answer() {
    let v = vectors();
    let a = &v["approvals"][0];
    let request_id = s(&a["requestId"]);
    let key = public(&v, "request");
    let dir = scratch("restart");
    let fresh = TyperOrder::new(Protocol::Approval, request_id);
    let mut kept = KeptOrder::open(Store::new(&dir), fresh.clone()).unwrap();
    kept.step(|o| o.commit(1, &key, &b32(&a["commitment"])))
        .unwrap()
        .unwrap();
    kept.step(|o| o.freeze(1, b"inputs")).unwrap().unwrap();
    let nonce = kept.step(|o| o.nonce(1)).unwrap().unwrap();
    // After a restart: the same nonce, never a second one, and round 1 not taken again.
    let mut again = KeptOrder::open(Store::new(&dir), fresh.clone()).unwrap();
    assert_eq!(again.step(|o| o.nonce(1)).unwrap(), Ok(nonce));
    assert_eq!(again.order().nonce_made(1), Some(nonce));
    assert_eq!(
        again
            .step(|o| o.commit(1, &key, &b32(&a["commitment"])))
            .unwrap(),
        Err(OrderRefusal::SecondCommitment)
    );
    // An ending is written down: after a restart it's still over.
    assert_eq!(
        again.step(|o| o.freeze(1, b"other")).unwrap(),
        Err(OrderRefusal::InputsChanged)
    );
    let third = KeptOrder::open(Store::new(&dir), fresh.clone()).unwrap();
    assert!(third.order().ended());
    // A shower's opened nonce stays opened.
    let shower_fresh = ShowerOrder::new(Protocol::Approval, request_id, key_sha256(&key));
    let mut shower = KeptOrder::open(Store::new(&dir), shower_fresh.clone()).unwrap();
    let c = shower.step(|o| o.commit(1)).unwrap().unwrap();
    shower
        .step(|o| o.typer_nonce(1, &[5; 32]))
        .unwrap()
        .unwrap();
    shower.step(|o| o.freeze(1, b"inputs")).unwrap().unwrap();
    let opened = shower.step(|o| o.reveal(1)).unwrap().unwrap();
    let mut back = KeptOrder::open(Store::new(&dir), shower_fresh.clone()).unwrap();
    assert_eq!(back.order().commitment(1), Some(c));
    assert_eq!(
        back.step(|o| o.reveal(1)).unwrap(),
        Err(OrderRefusal::AlreadyRevealed)
    );
    assert_eq!(back.order().revealed_nonce(1), Some(opened));
    assert_eq!(
        back.step(|o| o.commit(1)).unwrap(),
        Err(OrderRefusal::NotNext)
    );
    // Forgotten once it's over, the next one for that request starts afresh.
    back.forget().unwrap();
    let afresh = KeptOrder::open(Store::new(&dir), shower_fresh.clone()).unwrap();
    assert!(afresh.order() == &shower_fresh);

    // A step whose write fails isn't taken.
    let mut nowhere = KeptOrder {
        store: Store::none(),
        name: "helper-typer-approval-x.json".into(),
        order: fresh.clone(),
    };
    assert!(nowhere
        .step(|o| o.commit(1, &key, &b32(&a["commitment"])))
        .is_err());
    assert!(nowhere.order() == &fresh);

    // A record cut short, or for another comparison, is refused, never a fresh start.
    let name = KeptOrder::<TyperOrder>::name(Protocol::Approval, request_id).unwrap();
    let path = dir.join(&name);
    let text = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, [0xff, 0xfe, 0x00]).unwrap();
    assert!(KeptOrder::open(Store::new(&dir), fresh.clone()).is_err());
    std::fs::write(&path, &text[..text.len() / 2]).unwrap();
    assert!(KeptOrder::open(Store::new(&dir), fresh.clone()).is_err());
    std::fs::write(&path, text.replace("approval", "confirm")).unwrap();
    assert!(KeptOrder::open(Store::new(&dir), fresh.clone()).is_err());
    std::fs::write(&path, text.replace("\"version\":1", "\"version\":2")).unwrap();
    assert_eq!(
        KeptOrder::open(Store::new(&dir), fresh).err(),
        Some(Error::NewerApp)
    );
    // Only a lowercase UUID names a record.
    for id in [
        "../../etc/passwd",
        "9C2F5B8E-1A4D-4E7C-8AB3-6D9A2C5F8EB4",
        "9c2f5b8e1a4d4e7c8ab36d9a2c5f8eb4",
        "",
    ] {
        assert!(
            KeptOrder::open(Store::new(&dir), TyperOrder::new(Protocol::Approval, id)).is_err(),
            "{id}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_record_with_another_label_or_one_field_changed_is_refused() {
    let v = vectors();
    let e = entry(&v, "Cleo, named by Ben");
    let helper_key = hybrid_key(&v, "cleo helper");
    let helper_id = s(&e["helperId"]);
    let pin = pin_of(&e);
    // A pin's plaintext under another label, under the pin's own key.
    let key = pin_key(&helper_key, helper_id);
    let mut relabeled = pin.plaintext();
    relabeled.splice(..PIN_LABEL.len(), LIST_LABEL.bytes().take(PIN_LABEL.len()));
    assert!(Pin::open(&key.encrypt(&relabeled).to_string(), &helper_key, helper_id).is_err());
    let mut other = b"passbundle helped pin v2\x00".to_vec();
    other.extend_from_slice(&pin.plaintext()[PIN_LABEL.len() + 1..]);
    assert!(Pin::open(&key.encrypt(&other).to_string(), &helper_key, helper_id).is_err());
    // Each of the pin's values alone.
    let (entry_id, person_id, email) = (s(&e["id"]), s(&e["personId"]), s(&e["personEmail"]));
    let person_key = h32(&e["personKeySha256"]);
    assert!(pin.names(entry_id, person_id, email, &person_key));
    let carl = "1e4b7d0a-3c6f-4e9b-b2d5-8a1c4f7e0b3d";
    assert!(
        !pin.names(entry_id, carl, email, &person_key),
        "another person alone"
    );
    assert!(!pin.names(
        "7a0d3f6c-9e2b-4c5a-a8f1-4b7e0a3d6c92",
        person_id,
        email,
        &person_key
    ));
    assert!(!pin.names(entry_id, person_id, "carl@example.test", &person_key));
    assert!(!pin.names(entry_id, person_id, email, &[0u8; 32]));

    // A list's plaintext under another label, under the user key.
    let l = &v["lists"][0];
    let user_key = symmetric(&l["userKey"]);
    let plain = hexv(&l["plaintext"]);
    let mut relabeled = b"passbundle helper list v2\x00".to_vec();
    relabeled.extend_from_slice(&plain[LIST_LABEL.len() + 1..]);
    assert!(HelperList::from_plaintext(&relabeled).is_err());
    let sealed = user_key.encrypt(&relabeled).to_string();
    assert!(HelperList::open(&sealed, &user_key, s(&l["personId"])).is_err());
    // A list with one entry twice, made or read.
    let list = HelperList::from_plaintext(&plain).unwrap();
    let first = list.entries()[0].clone();
    let mut twice = list.entries().to_vec();
    twice.push(first.clone());
    assert!(HelperList::new(list.person_id(), 3, twice).is_err());
    let one = HelperList::new(list.person_id(), 3, vec![first.clone()]).unwrap();
    let mut doubled = one.plaintext();
    doubled.extend_from_slice(
        &one.plaintext()[LIST_LABEL.len() + 1 + list.person_id().len() + 1 + 8..],
    );
    assert!(HelperList::from_plaintext(&doubled).is_err());
    // Each of an entry's values alone.
    assert!(list.holds(&first));
    let changed = |change: &dyn Fn(&mut ListEntry)| {
        let mut entry = first.clone();
        change(&mut entry);
        list.holds(&entry)
    };
    assert!(!changed(
        &|e| e.entry_id = "0b1c2d3e-4f50-4617-8293-a4b5c6d7e8f9".into()
    ));
    assert!(
        !changed(&|e| e.helper_id = "d5a8c1f4-7e0b-4d3a-b6c9-2f5e8b1d4a76".into()),
        "another helper alone"
    );
    assert!(!changed(&|e| e.helper_email = "dev@example.test".into()));
    assert!(!changed(&|e| e.kind = HelperKind::Family));
    assert!(!changed(&|e| e.key_sha256 = [0u8; 32]));
}

/// Six different valid keys, as a server that swaps the helper key each
/// round would offer them.
fn six_keys(v: &Value) -> Vec<Vec<u8>> {
    [
        "cleo helper",
        "eve",
        "cleo new helper",
        "dev helper",
        "ana helper",
        "carl account",
    ]
    .iter()
    .map(|n| public(v, n))
    .collect()
}

/// Takes a round with this key and sends its nonce, as the person's device
/// does before anyone types; the stand-in then drops it.
fn send_a_round(kept: &mut KeptOrder<TyperOrder>, round: u8, key: &[u8]) -> Step<()> {
    kept.step(|o| o.commit(round, key, &[round; 32])).unwrap()?;
    kept.step(|o| o.freeze(round, b"inputs")).unwrap()?;
    kept.nonce(round).unwrap().map(|_| ())
}

#[test]
fn a_stand_in_that_aborts_and_swaps_keys_is_stopped_at_six() {
    let v = vectors();
    let e = entry(&v, "Cleo, named by Ben");
    let keys = six_keys(&v);
    let dir = scratch("six");
    let fresh = TyperOrder::new(Protocol::Confirm, s(&e["id"]));
    let mut kept = KeptOrder::open(Store::new(&dir), fresh).unwrap();
    // Two comparisons of three rounds, a new key each round, every one
    // dropped once the shower revealed: six rounds counted.
    let mut sent = 0;
    for (i, key) in keys.iter().enumerate() {
        let round = (i % 3) as u8 + 1;
        if round == 1 && i > 0 {
            kept.step(|o| o.again()).unwrap().unwrap();
        }
        send_a_round(&mut kept, round, key).unwrap();
        sent += 1;
    }
    assert_eq!(sent, 6);
    assert_eq!(kept.order().tries_counted(), 6);
    // A seventh: no new commitment is taken, for any key, old or new.
    kept.step(|o| o.again()).unwrap().unwrap();
    for key in keys.iter().chain([public(&v, "request")].iter()) {
        assert_eq!(
            kept.step(|o| o.commit(1, key, &[1; 32])).unwrap(),
            Err(OrderRefusal::TooManyTries)
        );
    }
    // Three a key: one key three times is stopped there, another key isn't.
    let other = entry(&v, "Dev, named by Ben");
    let mut kept = KeptOrder::open(
        Store::new(&dir),
        TyperOrder::new(Protocol::Confirm, s(&other["id"])),
    )
    .unwrap();
    for round in 1..=3 {
        send_a_round(&mut kept, round, &keys[0]).unwrap();
    }
    kept.step(|o| o.again()).unwrap().unwrap();
    assert_eq!(
        kept.step(|o| o.commit(1, &keys[0], &[1; 32])).unwrap(),
        Err(OrderRefusal::TooManyTries)
    );
    send_a_round(&mut kept, 1, &keys[1]).unwrap();
    // A round taken but whose nonce never left counts nothing.
    let third = entry(&v, "Ana, an owner of Ben's family");
    let mut kept = KeptOrder::open(
        Store::new(&dir),
        TyperOrder::new(Protocol::Confirm, s(&third["id"])),
    )
    .unwrap();
    kept.step(|o| o.commit(1, &keys[0], &[1; 32]))
        .unwrap()
        .unwrap();
    assert_eq!(kept.order().tries_counted(), 0);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_count_survives_a_restart_between_saving_and_sending() {
    let v = vectors();
    let e = entry(&v, "Cleo, named by Ben");
    let keys = six_keys(&v);
    let dir = scratch("survives");
    let fresh = TyperOrder::new(Protocol::Confirm, s(&e["id"]));
    for (i, key) in keys.iter().enumerate() {
        // Each round's nonce is saved, then PassBundle stops before sending it.
        let mut kept = KeptOrder::open(Store::new(&dir), fresh.clone()).unwrap();
        let round = (i % 3) as u8 + 1;
        if round == 1 && i > 0 {
            kept.step(|o| o.again()).unwrap().unwrap();
        }
        send_a_round(&mut kept, round, key).unwrap();
        drop(kept);
        let back = KeptOrder::open(Store::new(&dir), fresh.clone()).unwrap();
        assert_eq!(back.order().tries_counted() as usize, i + 1);
    }
    let mut kept = KeptOrder::open(Store::new(&dir), fresh.clone()).unwrap();
    kept.step(|o| o.again()).unwrap().unwrap();
    assert_eq!(
        kept.step(|o| o.commit(1, &keys[0], &[1; 32])).unwrap(),
        Err(OrderRefusal::TooManyTries)
    );
    // Nor can the record be deleted to start over while it counts rounds.
    assert!(kept.forget().is_err());
    let kept = KeptOrder::open(Store::new(&dir), fresh.clone()).unwrap();
    assert_eq!(kept.order().tries_counted(), 6);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_match_clears_the_entrys_count_and_nothing_else_does() {
    let v = vectors();
    let e = entry(&v, "Cleo, named by Ben");
    let entry_id = s(&e["id"]);
    let keys = six_keys(&v);
    let helper_key = hybrid_key(&v, "cleo helper");
    let inputs = NumberInputs::Confirm {
        person_id: s(&e["personId"]).to_owned(),
        person_email: s(&e["personEmail"]).to_owned(),
        helper_id: s(&e["helperId"]).to_owned(),
        helper_email: s(&e["helperEmail"]).to_owned(),
        person_key_sha256: h32(&e["personKeySha256"]),
    }
    .encode();
    let dir = scratch("clears");
    let fresh = TyperOrder::new(Protocol::Confirm, entry_id);
    let mut kept = KeptOrder::open(Store::new(&dir), fresh.clone()).unwrap();
    // Five dropped rounds, with another key each, across two comparisons
    // and a restart: all still counted.
    for (i, key) in keys[1..].iter().enumerate() {
        let round = (i % 3) as u8 + 1;
        if round == 1 && i > 0 {
            kept.step(|o| o.again()).unwrap().unwrap();
        }
        send_a_round(&mut kept, round, key).unwrap();
    }
    let mut kept = KeptOrder::open(Store::new(&dir), fresh.clone()).unwrap();
    assert_eq!(kept.order().tries_counted(), 5);
    // The sixth round matches: the count is cleared.
    let mut shower = ShowerOrder::new(
        Protocol::Confirm,
        entry_id,
        key_sha256(helper_key.public_key()),
    );
    let c = shower.commit(1).unwrap();
    kept.step(|o| o.again()).unwrap().unwrap();
    assert_eq!(
        kept.order().tries_counted(),
        5,
        "a new comparison clears nothing"
    );
    kept.step(|o| o.commit(1, helper_key.public_key(), &c))
        .unwrap()
        .unwrap();
    kept.step(|o| o.freeze(1, &inputs)).unwrap().unwrap();
    let n = kept.nonce(1).unwrap().unwrap();
    assert_eq!(kept.order().tries_counted(), 6);
    shower.typer_nonce(1, &n).unwrap();
    shower.freeze(1, &inputs).unwrap();
    kept.step(|o| o.reveal(1, &shower.reveal(1).unwrap()))
        .unwrap()
        .unwrap();
    let digits = shower.number(1).unwrap().digits();
    kept.step(|o| o.type_number(1, &digits)).unwrap().unwrap();
    assert_eq!(kept.order().tries_counted(), 0);
    // Checking the helper again later (a replaced key) starts from none.
    kept.step(|o| o.again()).unwrap().unwrap();
    for round in 1..=3 {
        send_a_round(&mut kept, round, &keys[round as usize]).unwrap();
    }
    assert_eq!(kept.order().tries_counted(), 3);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn an_approval_counts_three_rounds_a_request_on_the_helpers_device() {
    let v = vectors();
    let request_id = s(&v["approvals"][0]["requestId"]);
    let key = public(&v, "request");
    let dir = scratch("approval-tries");
    let mut kept = KeptOrder::open(
        Store::new(&dir),
        TyperOrder::new(Protocol::Approval, request_id),
    )
    .unwrap();
    for round in 1..=3 {
        send_a_round(&mut kept, round, &key).unwrap();
    }
    assert_eq!(kept.order().tries_counted(), ROUNDS_PER_REQUEST);
    // No second comparison for a request, nor a fourth round.
    assert_eq!(
        kept.step(|o| o.again()).unwrap(),
        Err(OrderRefusal::OneComparison)
    );
    assert_eq!(
        kept.step(|o| o.commit(4, &key, &[4; 32])).unwrap(),
        Err(OrderRefusal::AboveThree)
    );
    assert!(kept.forget().is_err());
    // Another helper's device taking it over at round 3 counts its own.
    let mut other = KeptOrder::open(
        Store::new(scratch("approval-other")),
        TyperOrder::new(Protocol::Approval, request_id),
    )
    .unwrap();
    send_a_round(&mut other, 3, &key).unwrap();
    assert_eq!(other.order().tries_counted(), 1);
    let _ = std::fs::remove_dir_all(&dir);
}
