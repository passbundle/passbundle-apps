//! The network walk (DESIGN.md in the meta repo, "Nothing on the network",
//! steps 4 and 5): every call the app can make across the bridge (ffi.rs),
//! made on a local vault, with the recorder refusing every lookup and
//! connection: nothing may be written down. It reads the bridge's
//! functions from ffi.rs and the Android app's JNI ones from android.rs, and
//! fails on any it neither makes nor lists here, with why: as not about a
//! vault, or as built only for a phone or another computer. Each call that
//! refuses a local vault must say so (`local: true`), and each that works
//! on one is checked for what it answers. Then the same calls on an account
//! signed in to a stand-in server, recording: there, requests are written
//! down, so an empty record from the local vault means something. And with
//! local vaults not allowed here (the managed setting, piece 6), every call
//! that would make, restore, or change one, refused, the rest still
//! working, and nothing written down either.
//!
//! Only with the ffi and test-hooks features; every test here holds a
//! recorder while it uses the bridge, as both are the whole program's.
#![cfg(all(
    feature = "ffi",
    feature = "test-hooks",
    not(any(target_os = "android", target_os = "ios"))
))]

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{c_char, CStr, CString};
use std::path::PathBuf;

use passbundle_core::ffi::*;
use passbundle_core::net::recorder::{Mode, Recorder};
use serde_json::{json, Value};

#[path = "support/stand_in.rs"]
mod stand_in;
use stand_in::core_vectors;

/// A local vault's master password, typed composed and decomposed.
const COMPOSED: &str = "Zr4#p\u{e9}Lq8-vWm2!xKt9s\u{f1}b";
const DECOMPOSED: &str = "Zr4#pe\u{301}Lq8-vWm2!xKt9sn\u{303}b";
/// The one it's given later.
const NEW_PASSWORD: &str = "Hx7$kTq2-Rn5!wBz8mc";

/// The RFC 6238 test key, as an authenticator app's link.
const TOTP: &str = "otpauth://totp/Example:ana@example.test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Example";

fn c(text: &str) -> CString {
    CString::new(text).unwrap()
}

/// What a call answered, as JSON (or as text where it isn't), freed with
/// `pb_free`.
fn answer(ptr: *mut c_char) -> Value {
    if ptr.is_null() {
        return Value::Null;
    }
    // SAFETY: the core returned it, NUL-terminated, and it's freed once.
    let text = unsafe { CStr::from_ptr(ptr) }
        .to_string_lossy()
        .into_owned();
    unsafe { pb_free(ptr) };
    serde_json::from_str(&text).unwrap_or(Value::String(text))
}

/// A folder of the test's own, under the system's temporary folder.
fn folder(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "pb-core-walk-{name}-{}",
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// What the walk made each call on, and what each answered, by a name: the
/// function's, and after a space what was different about that call.
#[derive(Default)]
struct Walked {
    answers: BTreeMap<String, Value>,
}

impl Walked {
    fn put(&mut self, name: &str, answer: Value) {
        assert!(
            self.answers.insert(name.to_owned(), answer).is_none(),
            "{name} twice"
        );
    }

    fn get(&self, name: &str) -> &Value {
        self.answers.get(name).unwrap_or_else(|| panic!("{name}"))
    }

    /// The functions it made.
    fn functions(&self) -> BTreeSet<String> {
        self.answers
            .keys()
            .map(|name| name.split(' ').next().unwrap().to_owned())
            .collect()
    }
}

/// What a vault's calls take.
struct On {
    id: String,
    /// An item, one that asks for the master password, and a folder.
    item: String,
    asks: String,
    folder: String,
    dir: PathBuf,
}

/// Every call that takes a vault's id, made on `on`: the walk's middle,
/// the same for a local vault and an account. Nothing here copies to the
/// clipboard, saves to Downloads, or reads a browser.
fn every_call_on(on: &On, walked: &mut Walked) {
    let id = c(&on.id);
    let item = c(&on.item);
    let asks = c(&on.asks);
    let folder = c(&on.folder);
    let none = c("");
    let gone = c("no-such-item");
    let file = |name: &str| c(on.dir.join(name).to_str().unwrap());
    std::fs::write(
        on.dir.join("import.json"),
        r#"{"encrypted":false,"folders":[],"items":[]}"#,
    )
    .unwrap();
    std::fs::write(on.dir.join("attach.txt"), "a file").unwrap();
    unsafe {
        let id = id.as_ptr();
        let mut put = |name: &str, ptr: *mut c_char| walked.put(name, answer(ptr));

        // What it is, and when it locks.
        put("pb_state", pb_state(id));
        put("pb_preferences", pb_preferences(id));
        put("pb_lock_policy", pb_lock_policy(id));
        let prefs = c(r#"{"lockAfterMinutes": 30, "lockOnSleep": true}"#);
        put("pb_set_preferences", pb_set_preferences(id, prefs.as_ptr()));
        put("pb_used", pb_used(id));

        // Its items and folders.
        put("pb_places", pb_places(id));
        put("pb_templates", pb_templates(id));
        put(
            "pb_template_from_item",
            pb_template_from_item(id, item.as_ptr()),
        );
        put("pb_restricted_kinds", pb_restricted_kinds(id));
        put("pb_list", pb_list(id, none.as_ptr()));
        put("pb_item", pb_item(id, item.as_ptr()));
        put("pb_item asks", pb_item(id, asks.as_ptr()));
        let draft = c(&json!({ "name": "Walked", "password": "pw-walked", "uris": ["https://walk.example.test"] }).to_string());
        put("pb_save", pb_save(id, none.as_ptr(), draft.as_ptr()));
        let renamed = c("Walked folder");
        put(
            "pb_rename_folder",
            pb_rename_folder(id, folder.as_ptr(), renamed.as_ptr()),
        );
        let made = c("Made in the walk");
        put("pb_create_folder", pb_create_folder(id, made.as_ptr()));
        put(
            "pb_change_password_page",
            pb_change_password_page(id, item.as_ptr()),
        );
        let host = c("walk.example.test");
        put("pb_icon", pb_icon(id, host.as_ptr()));

        // Secrets and codes.
        let password = c("password");
        put("pb_reveal", pb_reveal(id, item.as_ptr(), password.as_ptr()));
        put(
            "pb_reveal asks",
            pb_reveal(id, asks.as_ptr(), password.as_ptr()),
        );
        put("pb_copy", pb_copy(id, gone.as_ptr(), password.as_ptr()));
        put("pb_totp", pb_totp(id, item.as_ptr()));
        let zero = c("0");
        put(
            "pb_field_code",
            pb_field_code(id, item.as_ptr(), zero.as_ptr()),
        );
        let typed = c(COMPOSED);
        put(
            "pb_confirm_master_password",
            pb_confirm_master_password(id, asks.as_ptr(), typed.as_ptr()),
        );
        put("pb_copy_typed", pb_copy_typed(id, none.as_ptr()));
        let selected = c("selected");
        put("pb_keep_typed", pb_keep_typed(id, selected.as_ptr()));

        // The generator.
        let options = c(r#"{"length": 24}"#);
        put("pb_generate", pb_generate(id, options.as_ptr()));
        let shown = c("shown-by-the-generator");
        put("pb_keep_generated", pb_keep_generated(id, shown.as_ptr()));
        put("pb_generator_history", pb_generator_history(id));
        put("pb_generator_options", pb_generator_options(id));
        put("pb_generator_policy", pb_generator_policy(id));
        put("pb_clear_generator_history", pb_clear_generator_history(id));

        // Health and reminders.
        put("pb_health", pb_health(id));
        let delivered = c("[]");
        put("pb_reminders", pb_reminders(id, delivered.as_ptr()));
        put("pb_reminder_plan", pb_reminder_plan());

        // The trash, Archive, favorites, and several items.
        let yes = c("true");
        put(
            "pb_set_favorite",
            pb_set_favorite(id, item.as_ptr(), yes.as_ptr()),
        );
        put(
            "pb_set_archived",
            pb_set_archived(id, item.as_ptr(), yes.as_ptr()),
        );
        put("pb_archived", pb_archived(id, none.as_ptr()));
        let both = c(&json!([on.item, on.asks]).to_string());
        let unarchive = c(r#"{"do": "archive", "archived": false}"#);
        put(
            "pb_bulk_plan",
            pb_bulk_plan(id, both.as_ptr(), unarchive.as_ptr()),
        );
        put(
            "pb_bulk",
            pb_bulk(id, both.as_ptr(), unarchive.as_ptr(), none.as_ptr()),
        );
        put(
            "pb_bulk with a password",
            pb_bulk(id, both.as_ptr(), unarchive.as_ptr(), typed.as_ptr()),
        );
        put("pb_trash", pb_trash(id, item.as_ptr()));
        put("pb_trashed", pb_trashed(id, none.as_ptr()));
        let restore = c(r#"{"do": "restore"}"#);
        let one = c(&json!([on.item]).to_string());
        put(
            "pb_bulk restore",
            pb_bulk(id, one.as_ptr(), restore.as_ptr(), none.as_ptr()),
        );
        put("pb_delete_folder", pb_delete_folder(id, folder.as_ptr()));

        // Export.
        put("pb_export_info", pb_export_info(id));
        put("pb_confirm_export", pb_confirm_export(id, typed.as_ptr()));
        let json_format = c("json");
        let exported = file("export.json");
        put(
            "pb_export",
            pb_export(id, json_format.as_ptr(), exported.as_ptr(), none.as_ptr()),
        );

        // An account's: a server, the account's keys, organizations, Send,
        // version history, sign-in requests, and push.
        put("pb_sync", pb_sync(id));
        put("pb_sync_opening", pb_sync_opening(id));
        put("pb_sync_settings", pb_sync_settings(id));
        put(
            "pb_recovery_at_unlock",
            pb_recovery_at_unlock(id, none.as_ptr()),
        );
        put("pb_dismiss_two_step_nudge", pb_dismiss_two_step_nudge(id));
        put(
            "pb_master_password_check_at_unlock",
            pb_master_password_check_at_unlock(id),
        );
        put(
            "pb_master_password_leaked_said",
            pb_master_password_leaked_said(id),
        );
        put("pb_passkey_ask_again", pb_passkey_ask_again(id));
        // With a password that isn't it: refused on the device, before the
        // server is asked.
        let every_site = c("everySite");
        let not_it = c("not the master password");
        put(
            "pb_set_passkey_ask_again",
            pb_set_passkey_ask_again(id, every_site.as_ptr(), none.as_ptr(), not_it.as_ptr()),
        );
        // The same: an account isn't deleted, and nothing is sent.
        put("pb_signing_key_check", pb_signing_key_check(id));
        put("pb_recovery_flags", pb_recovery_flags(id));
        put("pb_recovery_flags_now", pb_recovery_flags_now(id));
        put("pb_recovered_notice", pb_recovered_notice(id));
        put(
            "pb_recovered_notice_seen",
            pb_recovered_notice_seen(id, gone.as_ptr()),
        );
        put(
            "pb_recovered_not_me",
            pb_recovered_not_me(id, gone.as_ptr()),
        );
        put("pb_recovery_settings", pb_recovery_settings(id));
        put(
            "pb_recovery_set_waits",
            pb_recovery_set_waits(id, not_it.as_ptr(), -1, -1),
        );
        put(
            "pb_recovery_new_code",
            pb_recovery_new_code(id, not_it.as_ptr()),
        );
        put("pb_recovery_new_code_save", pb_recovery_new_code_save(id));
        put("pb_recovery_new_code_drop", pb_recovery_new_code_drop(id));
        put(
            "pb_recovery_code_off",
            pb_recovery_code_off(id, not_it.as_ptr()),
        );
        put(
            "pb_recovery_strict_on",
            pb_recovery_strict_on(id, not_it.as_ptr()),
        );
        put(
            "pb_recovery_strict_off",
            pb_recovery_strict_off(id, not_it.as_ptr(), false),
        );
        put("pb_recovery_waiting", pb_recovery_waiting(id));
        let its_me = c("itsMe");
        put(
            "pb_recovery_seen",
            pb_recovery_seen(id, gone.as_ptr(), its_me.as_ptr()),
        );
        put("pb_recovery_waiting_kept", pb_recovery_waiting_kept(id));
        put("pb_recovery_waiting_now", pb_recovery_waiting_now(id));
        put("pb_recovery_cancel", pb_recovery_cancel(id, gone.as_ptr()));
        put("pb_sign_ins", pb_sign_ins(id));
        put("pb_sign_out_device", pb_sign_out_device(id, gone.as_ptr()));
        put("pb_two_step_checkup", pb_two_step_checkup(id));
        put(
            "pb_two_step_checkup_not_now",
            pb_two_step_checkup_not_now(id),
        );
        put(
            "pb_two_step_checkup_answer",
            pb_two_step_checkup_answer(id, 0, not_it.as_ptr()),
        );
        put(
            "pb_two_step_checkup_key_request",
            pb_two_step_checkup_key_request(id),
        );
        put(
            "pb_two_step_checkup_key_answer",
            pb_two_step_checkup_key_answer(id, none.as_ptr(), false),
        );
        put("pb_two_step_skipped", pb_two_step_skipped(id));
        put("pb_two_step_setup_done", pb_two_step_setup_done(id));
        put("pb_authenticator_start", pb_authenticator_start(id));
        put(
            "pb_authenticator_finish",
            pb_authenticator_finish(id, not_it.as_ptr(), not_it.as_ptr()),
        );
        put(
            "pb_change_master_password",
            pb_change_master_password(id, not_it.as_ptr(), not_it.as_ptr()),
        );
        // A new master password from this device: nothing unlocked it for
        // one, so nothing is sent.
        put(
            "pb_reset_confirm_pin",
            pb_reset_confirm_pin(id, not_it.as_ptr()),
        );
        put("pb_reset_challenge", pb_reset_challenge(id, false, -1));
        put(
            "pb_reset_email_code",
            pb_reset_email_code(id, not_it.as_ptr()),
        );
        put(
            "pb_reset_new_password",
            pb_reset_new_password(id, not_it.as_ptr()),
        );
        put("pb_reset_save", pb_reset_save(id, -1, none.as_ptr()));
        put("pb_reset_key_request", pb_reset_key_request(id));
        put(
            "pb_reset_key_answer",
            pb_reset_key_answer(id, none.as_ptr(), false),
        );
        put("pb_reset_duo_address", pb_reset_duo_address(id));
        put(
            "pb_reset_duo_finish",
            pb_reset_duo_finish(id, none.as_ptr()),
        );
        put("pb_reset_leave", pb_reset_leave(id));
        put("pb_remember_check", pb_remember_check(id));
        put("pb_remember_check_now", pb_remember_check_now(id));
        put("pb_remember_check_not_now", pb_remember_check_not_now(id));
        put(
            "pb_two_step_skipped_not_now",
            pb_two_step_skipped_not_now(id),
        );
        put("pb_delete_account", pb_delete_account(id, not_it.as_ptr()));
        put("pb_plans", pb_plans(id));
        put("pb_own_health_seen_by", pb_own_health_seen_by(id));
        let viewed = c("viewed");
        put(
            "pb_activity",
            pb_activity(id, item.as_ptr(), viewed.as_ptr()),
        );
        put("pb_activity_seen", pb_activity_seen(id));
        let org = c(stand_in::ORG);
        put(
            "pb_create_collection",
            pb_create_collection(id, org.as_ptr(), made.as_ptr()),
        );
        put("pb_history", pb_history(id, item.as_ptr()));
        let version = c("version-1");
        put(
            "pb_item_version",
            pb_item_version(id, item.as_ptr(), version.as_ptr(), none.as_ptr()),
        );
        put(
            "pb_restore_version",
            pb_restore_version(id, item.as_ptr(), version.as_ptr()),
        );
        put(
            "pb_delete_history",
            pb_delete_history(id, item.as_ptr(), version.as_ptr()),
        );
        put("pb_sends", pb_sends(id));
        let send = c("send-1");
        put("pb_send", pb_send(id, send.as_ptr()));
        let send_draft = c(r#"{"name": "A Send", "text": "words"}"#);
        put(
            "pb_save_send",
            pb_save_send(id, none.as_ptr(), send_draft.as_ptr(), none.as_ptr()),
        );
        let missing = file("no-such-file.txt");
        let named = c("file.txt");
        put(
            "pb_send_file",
            pb_send_file(
                id,
                send_draft.as_ptr(),
                missing.as_ptr(),
                named.as_ptr(),
                none.as_ptr(),
            ),
        );
        put(
            "pb_remove_send_password",
            pb_remove_send_password(id, send.as_ptr()),
        );
        put("pb_delete_send", pb_delete_send(id, send.as_ptr()));
        put("pb_push_settings", pb_push_settings(id));
        let endpoint = c("https://push.example.test/endpoint");
        put(
            "pb_push_register",
            pb_push_register(id, endpoint.as_ptr(), none.as_ptr(), none.as_ptr()),
        );
        put("pb_push_unregister", pb_push_unregister(id));
        put("pb_waiting_sign_ins", pb_waiting_sign_ins(id));
        put("pb_sign_in_requests", pb_sign_in_requests(id));
        let request = c("request-1");
        let no = c("false");
        put(
            "pb_answer_new_device_check",
            pb_answer_new_device_check(id, request.as_ptr(), none.as_ptr(), no.as_ptr()),
        );
        put(
            "pb_answer_sign_in_request",
            pb_answer_sign_in_request(id, request.as_ptr(), none.as_ptr(), no.as_ptr()),
        );
        put(
            "pb_confirm_with_master_password",
            pb_confirm_with_master_password(id, typed.as_ptr()),
        );
        put(
            "pb_confirm_approval_with_biometric",
            pb_confirm_approval_with_biometric(id),
        );
        put("pb_reset_confirm_biometric", pb_reset_confirm_biometric(id));
        put("pb_approvals", pb_approvals(id));
        put("pb_set_approvals", pb_set_approvals(id, yes.as_ptr()));
        let hash = c("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
        let site = c("walk.example.test");
        put(
            "pb_passkey_assert",
            pb_passkey_assert(
                id,
                item.as_ptr(),
                site.as_ptr(),
                hash.as_ptr(),
                yes.as_ptr(),
            ),
        );

        // The master password as text.
        put("pb_unlock", pb_unlock(id, typed.as_ptr()));

        // The account menu (piece 7), the PIN and biometrics (piece 8),
        // then later pieces': import, and attachments.
        put("pb_switch", pb_switch(id));
        let label = c(r#"{"name": "Walk"}"#);
        put(
            "pb_set_account_label",
            pb_set_account_label(id, label.as_ptr()),
        );
        put("pb_pin_status", pb_pin_status(id));
        let pin = c("4826");
        put("pb_pin_set", pb_pin_set(id, typed.as_ptr(), pin.as_ptr()));
        put("pb_pin_unlock", pb_pin_unlock(id, pin.as_ptr()));
        put("pb_reset_unlock_pin", pb_reset_unlock_pin(id, pin.as_ptr()));
        put("pb_pin_remove", pb_pin_remove(id));
        put("pb_pin_turned_off_said", pb_pin_turned_off_said(id));
        put("pb_access_lost", pb_access_lost(id));
        put("pb_access_lost_said", pb_access_lost_said(id));
        put("pb_biometric_status", pb_biometric_status(id));
        put("pb_biometric_enroll", pb_biometric_enroll(id));
        put("pb_biometric_unlock", pb_biometric_unlock(id));
        put("pb_reset_unlock_biometric", pb_reset_unlock_biometric(id));
        put("pb_biometric_remove", pb_biometric_remove(id));
        let to_import = file("import.json");
        put(
            "pb_import_read",
            pb_import_read(id, json_format.as_ptr(), to_import.as_ptr(), none.as_ptr()),
        );
        let personal = c("personal");
        put("pb_import_save", pb_import_save(id, personal.as_ptr()));
        put("pb_import_cancel", pb_import_cancel(id));
        put("pb_browser_profiles", pb_browser_profiles(id));
        put("pb_browser_import_offer", pb_browser_import_offer(id));
        let profiles = c(r#"{"profiles": []}"#);
        put(
            "pb_browser_import",
            pb_browser_import(id, profiles.as_ptr()),
        );
        let empty = c("[]");
        put(
            "pb_browser_turn_off",
            pb_browser_turn_off(id, empty.as_ptr()),
        );
        let attachment = c("file-1");
        put(
            "pb_save_attachment",
            pb_save_attachment(id, gone.as_ptr(), attachment.as_ptr()),
        );
        let into = c(on.dir.to_str().unwrap());
        put(
            "pb_save_attachment_in",
            pb_save_attachment_in(id, item.as_ptr(), attachment.as_ptr(), into.as_ptr()),
        );
        let attach = file("attach.txt");
        put(
            "pb_attach_file",
            pb_attach_file(id, item.as_ptr(), attach.as_ptr(), named.as_ptr()),
        );
        put(
            "pb_delete_attachment",
            pb_delete_attachment(id, item.as_ptr(), attachment.as_ptr()),
        );

        // The Mac's own: Touch ID's key goes to the app's Swift.
        #[cfg(target_os = "macos")]
        {
            let mut len = 0;
            let key = pb_user_key(id, &mut len);
            let given = !key.is_null();
            pb_free_secret(key, len);
            walked.put("pb_user_key", json!({ "given": given }));
            let wrong = [7u8; 64];
            let why = pb_unlock_with_key(id, wrong.as_ptr(), wrong.len());
            walked.put("pb_unlock_with_key", answer(why));
            let why = pb_confirm_approval_with_key(id, wrong.as_ptr(), wrong.len());
            walked.put("pb_confirm_approval_with_key", answer(why));
            let why = pb_reset_unlock_with_key(id, wrong.as_ptr(), wrong.len());
            walked.put("pb_reset_unlock_with_key", answer(why));
            let why = pb_reset_confirm_with_key(id, wrong.as_ptr(), wrong.len());
            walked.put("pb_reset_confirm_with_key", answer(why));
        }
        let mut put = |name: &str, ptr: *mut c_char| walked.put(name, answer(ptr));

        // Across every account. All accounts lists the vault's own items,
        // as its own list has them now (a local vault's from piece 7).
        put("pb_accounts", pb_accounts());
        put("pb_accounts_now", pb_accounts_now());
        put("pb_list beside pb_list_all", pb_list(id, none.as_ptr()));
        put("pb_list_all", pb_list_all(none.as_ptr()));
        let passkey = c(&json!({
            "rpId": "walk.example.test",
            "userHandle": "dXNlcg",
            "userName": "ana",
            "account": on.id,
        })
        .to_string());
        put("pb_passkeys", pb_passkeys(site.as_ptr()));
        put("pb_passkey_logins", pb_passkey_logins(passkey.as_ptr()));
        put("pb_passkey_create", pb_passkey_create(passkey.as_ptr()));
    }
}

/// Getting back into an account (getting_back.rs): by server and email,
/// never a vault's id, since the account may not be on this device. The
/// account's walk makes each (`the_same_calls_on_an_account_are_written_down`).
const GETTING_BACK: &str = "getting back into an account: by server and email, never a vault's id";

/// The calls that aren't about a vault, and why: the walk doesn't make
/// them.
const NOT_ABOUT_A_VAULT: [(&str, &str); 100] = [
    ("pb_sign_in", "signing in to an account"),
    ("pb_recovery_start", GETTING_BACK),
    ("pb_recovery_second_step", GETTING_BACK),
    ("pb_recovery_key_request", GETTING_BACK),
    ("pb_recovery_key_answer", GETTING_BACK),
    ("pb_recovery_lost_second_step", GETTING_BACK),
    ("pb_recovery_email_code", GETTING_BACK),
    ("pb_recovery_kept", GETTING_BACK),
    ("pb_recovery_kept_all", GETTING_BACK),
    ("pb_recovery_status", GETTING_BACK),
    ("pb_recovery_forget", GETTING_BACK),
    ("pb_recovery_release", GETTING_BACK),
    ("pb_recovery_new_password", GETTING_BACK),
    ("pb_recovery_new_sheet", GETTING_BACK),
    ("pb_recovery_finish", GETTING_BACK),
    ("pb_recovery_leave", GETTING_BACK),
    ("pb_lost_second_step_start", GETTING_BACK),
    ("pb_lost_second_step_finish", GETTING_BACK),
    ("pb_sign_up_prepare", "making an account"),
    ("pb_sign_up_recovery_code", "making an account"),
    ("pb_sign_up_forget_code", "making an account"),
    ("pb_sign_up_finish", "making an account"),
    ("pb_sign_up_drop", "making an account"),
    ("pb_server_recovery_config", "checking a server"),
    ("pb_recovery_after_cancel", "wording after cancellation"),
    ("pb_qr", "encoding text"),
    ("pb_test_signup_sheet", "a test hook"),
    ("pb_finish_sign_in", "signing in: two-step login"),
    ("pb_sign_in_with_device", "signing in with another device"),
    ("pb_device_sign_in_status", "signing in with another device"),
    ("pb_new_device_status", "signing in: the new-device check"),
    ("pb_new_device_email", "signing in: the new-device check"),
    ("pb_new_device_code", "signing in: the new-device check"),
    ("pb_send_email_code", "signing in: two-step login's email"),
    ("pb_duo_start", "signing in: Duo"),
    ("pb_duo_finish", "signing in: Duo"),
    ("pb_security_key_sign_in", "signing in: a security key"),
    (
        "pb_security_key_sign_in_with_pin",
        "signing in: a security key",
    ),
    ("pb_security_key_cancel", "signing in: a security key"),
    ("pb_sso_identifier", "signing in: single sign-on"),
    ("pb_sso_start", "signing in: single sign-on"),
    ("pb_sso_wait", "signing in: single sign-on"),
    ("pb_sso_cancel", "signing in: single sign-on"),
    ("pb_sso_finish", "signing in: single sign-on"),
    ("pb_sso_unlock", "signing in: single sign-on"),
    ("pb_cancel_sign_in", "signing in: giving it up"),
    ("pb_leave_sign_in", "signing in: giving it up"),
    (
        "pb_hand_over_link",
        "signing in: a link a second copy of the app got",
    ),
    (
        "pb_handed_over_link",
        "signing in: a link a second copy of the app got",
    ),
    ("pb_check_server", "a server, before signing in"),
    ("pb_servers", "where to sign in"),
    ("pb_update_status", "updating the app"),
    ("pb_update_check", "updating the app"),
    ("pb_update_install", "updating the app"),
    ("pb_update_progress", "updating the app"),
    ("pb_update_auto", "updating the app"),
    ("pb_update_started", "updating the app"),
    ("pb_start_agent", "the desktop agent"),
    ("pb_use_agent_home", "the desktop agent, for tests"),
    ("pb_appearance", "the device's own choice"),
    ("pb_set_appearance", "the device's own choice"),
    (
        "pb_local_icons_device",
        "the device's own choice: website icons for the vaults that use it",
    ),
    (
        "pb_set_local_icons_device",
        "the device's own choice: website icons for the vaults that use it",
    ),
    (
        "pb_icon_picture",
        "a picture from the person's files made into an icon: no vault, and nothing sent",
    ),
    ("pb_screenshots", "the device's own choice"),
    ("pb_set_screenshots", "the device's own choice"),
    (
        "pb_password_strength",
        "what's typed, before there's a vault",
    ),
    (
        "pb_master_password_check",
        "what's typed, before there's a vault",
    ),
    (
        "pb_master_password_suggest",
        "what's typed, before there's a vault",
    ),
    ("pb_version", "the core itself"),
    (
        "pb_free",
        "the core itself: frees what a call answered (every call here)",
    ),
    (
        "pb_free_secret",
        "the core itself: frees what pb_secret or pb_user_key answered",
    ),
    (
        "pb_set_device_seal",
        "the core itself: the Mac's and iPhone's Swift, at start",
    ),
    (
        "pb_set_remove_biometric",
        "the core itself: the Mac's and iPhone's Swift, at start",
    ),
    ("pb_upload_progress", "a file on its way, whoever's"),
    ("pb_upload_go", "a file on its way, whoever's"),
    ("pb_upload_cancel", "a file on its way, whoever's"),
    ("pb_attach_limit", "a file's largest size"),
    ("pb_send_file_limit", "a file's largest size"),
    ("pb_test_device_seal", "a test hook"),
    ("pb_test_device_seal_round_trip", "a test hook"),
    ("pb_test_icons", "a test hook"),
    ("pb_test_site_icons", "a test hook"),
    ("pb_test_expiration", "a test hook"),
    ("pb_test_fields", "a test hook"),
    ("pb_test_own_health_seen_by", "a test hook"),
    ("pb_test_browsers", "a test hook"),
    ("pb_test_browsers_read", "a test hook"),
    ("pb_test_managed", "a test hook"),
    ("pb_test_busy", "a test hook"),
    ("pb_test_hold", "a test hook"),
    ("pb_test_held", "a test hook"),
    ("pb_test_let_go", "a test hook"),
    ("pb_if_free", "how the screens' next calls wait, for any vault"),
    ("pb_test_os_quiet", "a test hook"),
    ("pb_test_used_ago", "a test hook"),
    ("pb_test_waits_first", "a test hook"),
    (
        "pb_test_network",
        "a test hook: the recorder, for the app's tests",
    ),
    (
        "pb_test_unconfirmed",
        "a test hook: a local vault's next save taken as one the disk didn't confirm, for the app's tests",
    ),
    (
        "pb_test_pwned_passwords",
        "a test hook: a stand-in for Pwned Passwords, for the app's tests",
    ),
];

/// Built only for a phone, or another computer: what each does with a
/// local vault's id. Android's emulator tests and the iPhone's take them
/// with pieces 9 and 11.
fn built_elsewhere() -> Vec<(String, &'static str)> {
    const IPHONE: &str = "the iPhone's only, and nothing on the iPhone opens a local vault until piece 11: on a local vault's id it finds no account (`on_phone`), and across accounts leaves local vaults out";
    const ANDROID: &str = "Android's only (android.rs): on a local vault's id it finds no account (`on_phone`) or refuses (`on_account`), and across accounts leaves local vaults out until piece 9; but `user_key` and `unlock_with_key`, biometric unlock, take a local vault's id from piece 8, as the Mac's `pb_user_key` and `pb_unlock_with_key` do (Android's emulator test makes them)";
    let mut elsewhere: Vec<(String, &str)> = [
        "pb_secret",
        "pb_autofill_open",
        "pb_autofill_close",
        "pb_fillable",
        "pb_fill_secret",
        "pb_suggestions",
        "pb_passkey_suggestions",
    ]
    .iter()
    .map(|name| ((*name).to_owned(), IPHONE))
    .collect();
    if !cfg!(target_os = "macos") {
        for (name, why) in [
            (
                "pb_user_key",
                "the Mac's and the iPhone's only: on the Mac, a local vault's user key for its own Touch ID (piece 8), and the walk makes it there",
            ),
            (
                "pb_unlock_with_key",
                "the Mac's and the iPhone's only: on the Mac, a local vault opened with its own Touch ID's key (piece 8), and the walk makes it there",
            ),
            (
                "pb_confirm_approval_with_key",
                "the Mac's and the iPhone's only: approving a sign-in, an account's, so it refuses a local vault's id",
            ),
            (
                "pb_reset_unlock_with_key",
                "the Mac's and the iPhone's only: the unlock made for a new master password from this device, an account's, so it refuses a local vault's id",
            ),
            (
                "pb_reset_confirm_with_key",
                "the Mac's and the iPhone's only: the unlock made for a new master password from this device, an account's, so it refuses a local vault's id",
            ),
        ] {
            elsewhere.push((name.to_owned(), why));
        }
    }
    // A phone's own code hands the core the MDM's managed configuration;
    // a computer's core reads its own (managed.rs).
    elsewhere.push((
        "pb_set_managed".to_owned(),
        "the iPhone's only: its app delegate hands on the MDM's managed configuration, which says whether local vaults are allowed; not about one vault",
    ));
    for name in jni_functions() {
        let why = if name == "managed" {
            "Android's only (android.rs): Core.start hands on the MDM's managed configuration, which says whether local vaults are allowed; not about one vault"
        } else {
            ANDROID
        };
        elsewhere.push((format!("android::{name}"), why));
    }
    elsewhere
}

/// The bridge's functions, read from ffi.rs.
fn bridge_functions() -> BTreeSet<String> {
    let code = include_str!("../src/ffi.rs").replace("\r\n", "\n");
    code.lines()
        .filter_map(|line| {
            let (_, rest) = line.split_once("extern \"C\" fn pb_")?;
            let name: String = rest
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            Some(format!("pb_{name}"))
        })
        .collect()
}

/// The Android app's JNI functions, read from android.rs.
fn jni_functions() -> Vec<String> {
    let code = include_str!("../src/android.rs").replace("\r\n", "\n");
    let mut names = Vec::new();
    let mut after = false;
    for line in code.lines() {
        if line.starts_with("#[jni_mangle(") {
            after = true;
        } else if after {
            if let Some(rest) = line.strip_prefix("pub fn ") {
                names.push(rest.split(['<', '(']).next().unwrap().to_owned());
                after = false;
            }
        }
    }
    names
}

fn bytes(text: &str) -> (*const u8, usize) {
    (text.as_ptr(), text.len())
}

/// Whether an answer is a local vault's refusal, with these words.
fn refused(answer: &Value, words: &str) -> bool {
    answer["ok"] == false && answer["local"] == true && answer["error"] == words
}

const ACCOUNT: &str = "A vault on this device doesn't do that: it has no account.";
const AS_TEXT: &str =
    "A vault on this device takes its master password through its own calls, as bytes.";
const NOT_YET: &str = "PassBundle can't do that with a vault on this device yet.";

/// The vectors' vault (tests/vectors/local-vault-v1.json), put in the
/// app's folder before it opens, with its id here and its master password.
fn vectors_vault(app: &std::path::Path) -> (String, Vec<u8>) {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let v: Value = serde_json::from_str(include_str!("vectors/local-vault-v1.json")).unwrap();
    let id = "0123456789abcdef0123456789abcdef";
    let folder = app.join("local").join(id);
    std::fs::create_dir_all(&folder).unwrap();
    let file = STANDARD
        .decode(v["vault"]["file"].as_str().unwrap())
        .unwrap();
    std::fs::write(folder.join("vault"), file).unwrap();
    let password = STANDARD
        .decode(v["vault"]["passwordBytes"].as_str().unwrap())
        .unwrap();
    (id.to_owned(), password)
}

/// The managed values a test stands in for this computer's (the test hook),
/// read in their place until this is dropped. Declared after the recorder,
/// so it's dropped first, while no other test can use the bridge.
struct Managed;

impl Managed {
    fn give(values: Value) -> Managed {
        let given = c(&values.to_string());
        unsafe { answer(pb_test_managed(given.as_ptr())) };
        Managed
    }
}

impl Drop for Managed {
    fn drop(&mut self) {
        let nothing = c("null");
        unsafe { answer(pb_test_managed(nothing.as_ptr())) };
    }
}

/// A vault's file with the save count in its header changed and its
/// checksum put right: it reads as whole, and no key takes it.
fn changed_save_count(file: &[u8]) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    let length = u32::from_be_bytes(file[12..16].try_into().unwrap()) as usize;
    let header = std::str::from_utf8(&file[16..16 + length]).unwrap();
    let at = header.find("\"saved\":").unwrap() + 8;
    let end = at + header[at..].find(',').unwrap();
    let saved: u64 = header[at..end].parse().unwrap();
    let header = format!("{}{}{}", &header[..at], saved + 1, &header[end..]);
    let mut out = file[..12].to_vec();
    out.extend_from_slice(&u32::try_from(header.len()).unwrap().to_be_bytes());
    out.extend_from_slice(header.as_bytes());
    let checksum = Sha256::digest(&out);
    out.extend_from_slice(&checksum);
    out.extend_from_slice(&file[16 + length + 32..]);
    out
}

/// The memory store the next `pb_open` makes stands in for a device that
/// can seal (piece 8), until this is dropped.
struct DeviceSeal;

impl DeviceSeal {
    fn on() -> DeviceSeal {
        answer(pb_test_device_seal(true));
        DeviceSeal
    }
}

impl Drop for DeviceSeal {
    fn drop(&mut self) {
        answer(pb_test_device_seal(false));
    }
}

#[test]
fn every_call_on_a_local_vault_sends_nothing_and_each_refusal_says_so() {
    let network = Recorder::start(Mode::Refuse);
    // Nothing manages this computer, whatever the one it runs on has.
    let _managed = Managed::give(json!({}));
    // A device that can keep a PIN, so one is set and used (piece 8).
    let _seal = DeviceSeal::on();
    let dir = folder("local");
    let app = c(dir.to_str().unwrap());
    let mut walked = Walked::default();
    let (id, item, asks, folder_id);
    let (vectors_id, vectors_password) = vectors_vault(&dir);
    unsafe {
        walked.put("pb_open", answer(pb_open(app.as_ptr(), true)));
        // Nothing manages this computer for the test: local vaults are allowed.
        walked.put("pb_local_allowed", answer(pb_local_allowed()));
        // A vault already on this device is found as the app opens, locked.
        // Its SSH key shows, with no Edit, and no Edit in web vault.
        let found = c(&vectors_id);
        assert_eq!(answer(pb_state(found.as_ptr()))["state"], "locked");
        let opened = answer(pb_local_open(
            found.as_ptr(),
            vectors_password.as_ptr(),
            vectors_password.len(),
        ));
        assert_eq!(opened["ok"], true, "{opened}");
        let none = c("");
        let listed = answer(pb_list(found.as_ptr(), none.as_ptr()));
        let ssh = listed
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["kind"] == "sshKey")
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_owned();
        let ssh = c(&ssh);
        let shown = answer(pb_item(found.as_ptr(), ssh.as_ptr()));
        assert_eq!(shown["kind"], "sshKey");
        assert_eq!(
            (shown["editable"].clone(), shown["editInWebVault"].clone()),
            (json!(false), json!(false)),
            "{shown}"
        );
        // It says the app can't edit that kind yet (piece 7).
        assert_eq!(
            shown["cantEditKind"], "PassBundle can't edit this kind of item yet.",
            "{shown}"
        );
        assert_eq!(answer(pb_lock(found.as_ptr()))["state"], "locked");
        // Made, locked, and opened, the password typed one way, then the other.
        let name = c("Walk");
        let (password, len) = bytes(COMPOSED);
        let made = answer(pb_local_make(name.as_ptr(), password, len));
        walked.put("pb_local_make", made.clone());
        assert_eq!(made["ok"], true, "{made}");
        id = made["id"].as_str().unwrap().to_owned();
        let vault = c(&id);
        assert_eq!(answer(pb_state(vault.as_ptr()))["state"], "unlocked");
        // The checks making one makes, without making one (piece 7): typed
        // composed and again decomposed is the same; too short, and two
        // that aren't the same, each said with its field; and what's
        // suggested passes.
        let (again, again_len) = bytes(DECOMPOSED);
        walked.put(
            "pb_local_check_password",
            answer(pb_local_check_password(password, len, again, again_len)),
        );
        let (short, short_len) = bytes("Zr4#p");
        walked.put(
            "pb_local_check_password short",
            answer(pb_local_check_password(short, short_len, short, short_len)),
        );
        let (other, other_len) = bytes(NEW_PASSWORD);
        walked.put(
            "pb_local_check_password not the same",
            answer(pb_local_check_password(password, len, other, other_len)),
        );
        walked.put("pb_local_suggest", answer(pb_local_suggest()));
        let suggested = walked.get("pb_local_suggest")["password"]
            .as_str()
            .unwrap()
            .to_owned();
        let (s, s_len) = bytes(&suggested);
        assert_eq!(
            answer(pb_local_check_password(s, s_len, s, s_len))["ok"],
            true,
            "{suggested}"
        );
        walked.put("pb_lock", answer(pb_lock(vault.as_ptr())));
        assert_eq!(walked.get("pb_lock")["state"], "locked");
        assert_eq!(walked.get("pb_lock")["local"], true);
        let (wrong, wrong_len) = bytes("not it at all");
        let tried = answer(pb_local_open(vault.as_ptr(), wrong, wrong_len));
        assert_eq!(
            (tried["ok"].clone(), tried["tries"].clone()),
            (json!(false), json!(1))
        );
        let (password, len) = bytes(DECOMPOSED);
        walked.put(
            "pb_local_open",
            answer(pb_local_open(vault.as_ptr(), password, len)),
        );
        assert_eq!(walked.get("pb_local_open")["ok"], true);

        // A login with a code, one that asks for the master password, and a folder.
        let none = c("");
        let login = c(&json!({
            "name": "Mail", "username": "ana@example.test", "password": "pw-mail",
            "totp": TOTP, "uris": ["https://mail.example.test"],
            "fields": [{ "name": "Code", "value": "123456", "type": 0 }],
        })
        .to_string());
        let saved = answer(pb_save(vault.as_ptr(), none.as_ptr(), login.as_ptr()));
        item = saved["id"].as_str().unwrap().to_owned();
        let asking = c(r#"{"name": "Asks", "password": "pw-asks", "reprompt": true}"#);
        let saved = answer(pb_save(vault.as_ptr(), none.as_ptr(), asking.as_ptr()));
        asks = saved["id"].as_str().unwrap().to_owned();
        let work = c("Work");
        folder_id = answer(pb_create_folder(vault.as_ptr(), work.as_ptr()))["id"]
            .as_str()
            .unwrap()
            .to_owned();
    }
    let on = On {
        id: id.clone(),
        item: item.clone(),
        asks: asks.clone(),
        folder: folder_id,
        dir: dir.clone(),
    };
    // A website's icon a test gives the core in place of a server's: a
    // local vault still shows none.
    unsafe {
        let icons = c(r#"{"walk.example.test": "aWNvbg=="}"#);
        answer(pb_test_icons(icons.as_ptr()));
    }
    every_call_on(&on, &mut walked);
    unsafe {
        let icons = c("{}");
        answer(pb_test_icons(icons.as_ptr()));
    }
    // A PIN (piece 8): set with the master password as bytes, a wrong one,
    // the right one, and "Checking it's remembered".
    unsafe {
        let vault = c(&id);
        let (password, len) = bytes(DECOMPOSED);
        let pin = c("4826");
        walked.put(
            "pb_local_pin_set",
            answer(pb_local_pin_set(
                vault.as_ptr(),
                password,
                len,
                pin.as_ptr(),
            )),
        );
        walked.put(
            "pb_pin_status after pb_local_pin_set",
            answer(pb_pin_status(vault.as_ptr())),
        );
        assert_eq!(answer(pb_lock(vault.as_ptr()))["state"], "locked");
        // A file someone changed: the right PIN isn't taken, the screens are
        // told to ask for the master password, and the PIN stays.
        let file = dir.join("local").join(&id).join("vault");
        let kept = std::fs::read(&file).unwrap();
        std::fs::write(&file, changed_save_count(&kept)).unwrap();
        walked.put(
            "pb_pin_unlock a changed file",
            answer(pb_pin_unlock(vault.as_ptr(), pin.as_ptr())),
        );
        std::fs::write(&file, &kept).unwrap();
        let wrong = c("1111");
        walked.put(
            "pb_pin_unlock wrong",
            answer(pb_pin_unlock(vault.as_ptr(), wrong.as_ptr())),
        );
        walked.put(
            "pb_pin_unlock right",
            answer(pb_pin_unlock(vault.as_ptr(), pin.as_ptr())),
        );
        walked.put(
            "pb_pin_status opened with it",
            answer(pb_pin_status(vault.as_ptr())),
        );
        walked.put(
            "pb_local_remembered",
            answer(pb_local_remembered(vault.as_ptr())),
        );
        walked.put(
            "pb_local_remembered_not_now",
            answer(pb_local_remembered_not_now(vault.as_ptr())),
        );
        walked.put("pb_pin_remove after", answer(pb_pin_remove(vault.as_ptr())));
        assert_eq!(answer(pb_lock(vault.as_ptr()))["state"], "locked");
        let (password, len) = bytes(COMPOSED);
        assert_eq!(
            answer(pb_local_open(vault.as_ptr(), password, len))["ok"],
            true
        );
    }
    unsafe {
        let vault = c(&id);
        let asks_c = c(&asks);
        let (password, len) = bytes(COMPOSED);
        walked.put(
            "pb_local_confirm_master_password",
            answer(pb_local_confirm_master_password(
                vault.as_ptr(),
                asks_c.as_ptr(),
                password,
                len,
            )),
        );
        walked.put(
            "pb_local_confirm_export",
            answer(pb_local_confirm_export(vault.as_ptr(), password, len)),
        );
        let (json_format, none) = (c("json"), c(""));
        let exported = c(dir.join("confirmed.json").to_str().unwrap());
        walked.put(
            "pb_export after pb_local_confirm_export",
            answer(pb_export(
                vault.as_ptr(),
                json_format.as_ptr(),
                exported.as_ptr(),
                none.as_ptr(),
            )),
        );
        let both = c(&json!([item, asks]).to_string());
        let archive = c(r#"{"do": "archive", "archived": true}"#);
        let (password, len) = bytes(DECOMPOSED);
        walked.put(
            "pb_local_bulk",
            answer(pb_local_bulk(
                vault.as_ptr(),
                both.as_ptr(),
                archive.as_ptr(),
                password,
                len,
            )),
        );
        // Backups (piece 5): saved with no master password, never over a
        // file that's there, one for a phone's picker, when the last one
        // was, the reminder, and "Not now".
        // Website icons (D44): its setting, off, and a refresh with it
        // off, which asks nothing of anyone.
        walked.put("pb_local_icons", answer(pb_local_icons(vault.as_ptr())));
        let icons_off = c("off");
        walked.put(
            "pb_set_local_icons",
            answer(pb_set_local_icons(vault.as_ptr(), icons_off.as_ptr())),
        );
        walked.put(
            "pb_local_icons_refresh",
            answer(pb_local_icons_refresh(vault.as_ptr())),
        );
        let backup = c(dir.join("Walk.pbvault").to_str().unwrap());
        walked.put(
            "pb_local_backup_status",
            answer(pb_local_backup_status(vault.as_ptr())),
        );
        walked.put(
            "pb_local_backup",
            answer(pb_local_backup(vault.as_ptr(), backup.as_ptr(), false)),
        );
        walked.put(
            "pb_local_backup again",
            answer(pb_local_backup(vault.as_ptr(), backup.as_ptr(), false)),
        );
        let handed = c(dir.join("handed.pbvault").to_str().unwrap());
        walked.put(
            "pb_local_backup to hand on",
            answer(pb_local_backup(vault.as_ptr(), handed.as_ptr(), true)),
        );
        walked.put(
            "pb_local_backup_handed_on",
            answer(pb_local_backup_handed_on(vault.as_ptr())),
        );
        walked.put(
            "pb_local_backup_not_now",
            answer(pb_local_backup_not_now(vault.as_ptr())),
        );
        walked.put(
            "pb_local_backup_status after",
            answer(pb_local_backup_status(vault.as_ptr())),
        );
        // Restoring it: whole, opened with its master password, refused
        // beside the vault here, and put in its place.
        walked.put(
            "pb_local_restore_check",
            answer(pb_local_restore_check(backup.as_ptr())),
        );
        let (wrong, wrong_len) = bytes("not it at all");
        walked.put(
            "pb_local_restore_open wrong",
            answer(pb_local_restore_open(backup.as_ptr(), wrong, wrong_len)),
        );
        let (restoring, restoring_len) = bytes(COMPOSED);
        walked.put(
            "pb_local_restore_open",
            answer(pb_local_restore_open(
                backup.as_ptr(),
                restoring,
                restoring_len,
            )),
        );
        walked.put(
            "pb_local_restore beside",
            answer(pb_local_restore(none.as_ptr())),
        );
        walked.put(
            "pb_local_restore in place",
            answer(pb_local_restore(vault.as_ptr())),
        );
        walked.put(
            "pb_local_restore_open again",
            answer(pb_local_restore_open(
                backup.as_ptr(),
                restoring,
                restoring_len,
            )),
        );
        walked.put("pb_local_restore_cancel", answer(pb_local_restore_cancel()));
        // Its file damaged: opening says so, with its newest earlier copy
        // and that copy's date; chosen, that copy is the vault, the damaged
        // file kept beside it, and it opens with its master password. Asked
        // again with the file whole, nothing changes.
        assert_eq!(answer(pb_lock(vault.as_ptr()))["state"], "locked");
        let folder = dir.join("local").join(&id);
        let mut damaged = std::fs::read(folder.join("vault")).unwrap();
        let last = damaged.len() - 1;
        damaged[last] ^= 1;
        std::fs::write(folder.join("vault"), &damaged).unwrap();
        walked.put(
            "pb_local_open damaged",
            answer(pb_local_open(vault.as_ptr(), password, len)),
        );
        let previous_one = std::fs::read(folder.join("previous-1")).unwrap();
        walked.put(
            "pb_local_use_previous",
            answer(pb_local_use_previous(vault.as_ptr())),
        );
        assert_eq!(std::fs::read(folder.join("damaged-1")).unwrap(), damaged);
        assert_eq!(std::fs::read(folder.join("vault")).unwrap(), previous_one);
        walked.put(
            "pb_local_use_previous whole",
            answer(pb_local_use_previous(vault.as_ptr())),
        );
        assert_eq!(
            answer(pb_local_open(vault.as_ptr(), password, len))["ok"],
            true
        );
        // Never signed out of: it's still here, open.
        walked.put("pb_sign_out", answer(pb_sign_out(vault.as_ptr())));
        assert_eq!(answer(pb_state(vault.as_ptr()))["state"], "unlocked");
        let (new, new_len) = bytes(NEW_PASSWORD);
        walked.put(
            "pb_local_new_password",
            answer(pb_local_new_password(
                vault.as_ptr(),
                password,
                len,
                new,
                new_len,
            )),
        );
        // Locking by itself: the computer going to sleep locks it.
        walked.put("pb_tick", answer(pb_tick()));
        // Still unlocked, unless this computer's screen is locked: the
        // tick says so either way, local vaults counted.
        let state = answer(pb_state(vault.as_ptr()));
        assert_eq!(
            walked.get("pb_tick")["unlocked"],
            state["state"] == "unlocked",
            "{state}"
        );
        walked.put("pb_left", answer(pb_left()));
        walked.put("pb_sleeping", answer(pb_sleeping()));
        walked.put("pb_ending", answer(pb_ending()));
        // Locked by the tick (if this computer was left alone long enough)
        // or by going to sleep.
        assert_eq!(answer(pb_state(vault.as_ptr()))["state"], "locked");
        // Opened again with its new password, locked again, and deleted.
        assert_eq!(
            answer(pb_local_open(vault.as_ptr(), new, new_len))["ok"],
            true
        );
        assert_eq!(answer(pb_lock(vault.as_ptr()))["state"], "locked");
        let (wrong, wrong_len) = bytes(COMPOSED);
        assert_eq!(
            answer(pb_local_delete(vault.as_ptr(), wrong, wrong_len))["ok"],
            false
        );
        walked.put(
            "pb_local_delete",
            answer(pb_local_delete(vault.as_ptr(), new, new_len)),
        );
        // Its backup, with the vault gone: one this device has never seen,
        // restored as a vault of its own.
        walked.put(
            "pb_local_restore_open never seen",
            answer(pb_local_restore_open(
                backup.as_ptr(),
                restoring,
                restoring_len,
            )),
        );
        walked.put(
            "pb_local_restore as its own",
            answer(pb_local_restore(none.as_ptr())),
        );
        // Listed as a vault made here is, by its backup's name, and shown
        // (piece 7).
        walked.put("pb_accounts after pb_local_restore", answer(pb_accounts()));
        // Deleted without its master password (piece 7): only with its
        // name (the backup's, "Walk") and "delete".
        let own = c(walked.get("pb_local_restore as its own")["id"]
            .as_str()
            .unwrap());
        let (name, word) = (c("Walk"), c("remove"));
        walked.put(
            "pb_local_delete_forgotten wrong",
            answer(pb_local_delete_forgotten(
                own.as_ptr(),
                name.as_ptr(),
                word.as_ptr(),
            )),
        );
        let word = c("delete");
        walked.put(
            "pb_local_delete_forgotten",
            answer(pb_local_delete_forgotten(
                own.as_ptr(),
                name.as_ptr(),
                word.as_ptr(),
            )),
        );
    }

    // Nothing was looked up or connected to, by any call.
    assert_eq!(network.contacts(), []);
    drop(network);

    // What works on a local vault.
    let w = &walked;
    let get = |name: &str| w.get(name);
    for name in [
        "pb_set_preferences",
        "pb_save",
        "pb_rename_folder",
        "pb_create_folder",
        "pb_change_password_page",
        "pb_icon",
        "pb_keep_typed",
        "pb_generate",
        "pb_keep_generated",
        "pb_generator_history",
        "pb_clear_generator_history",
        "pb_health",
        "pb_reminders",
        "pb_reminder_plan",
        "pb_set_favorite",
        "pb_set_archived",
        "pb_bulk_plan",
        "pb_bulk",
        "pb_trash",
        "pb_bulk restore",
        "pb_delete_folder",
        "pb_export_info",
        "pb_export after pb_local_confirm_export",
        "pb_local_confirm_master_password",
        "pb_local_confirm_export",
        "pb_local_bulk",
        "pb_local_new_password",
        "pb_local_delete",
        "pb_local_backup_status",
        "pb_local_backup",
        "pb_local_backup to hand on",
        "pb_local_backup_handed_on",
        "pb_local_backup_not_now",
        "pb_local_icons",
        "pb_set_local_icons",
        "pb_local_icons_refresh",
        "pb_local_restore_check",
        "pb_local_restore_open",
        "pb_local_restore in place",
        "pb_local_restore_open again",
        "pb_local_restore_cancel",
        "pb_local_restore_open never seen",
        "pb_local_restore as its own",
        "pb_local_use_previous",
        "pb_local_check_password",
        "pb_local_suggest",
        "pb_local_delete_forgotten",
        "pb_switch",
        "pb_set_account_label",
        "pb_pin_status",
        "pb_pin_unlock",
        "pb_pin_remove",
        "pb_local_pin_set",
        "pb_pin_status after pb_local_pin_set",
        "pb_pin_unlock right",
        "pb_pin_status opened with it",
        "pb_local_remembered",
        "pb_local_remembered_not_now",
        "pb_pin_remove after",
    ] {
        assert_eq!(get(name)["ok"], true, "{name}: {}", get(name));
    }
    // The PIN (piece 8): none while the vault's open, then one set, a
    // wrong one counted, the right one opening it, and none after.
    assert_eq!(get("pb_pin_status")["status"], "off");
    assert_eq!(get("pb_pin_status after pb_local_pin_set")["status"], "on");
    let wrong = get("pb_pin_unlock wrong");
    assert_eq!(
        (
            wrong["ok"].clone(),
            wrong["error"].clone(),
            wrong["pinOn"].clone()
        ),
        (
            json!(false),
            json!("That PIN isn't right. 4 tries left."),
            json!(true)
        )
    );
    assert_eq!(get("pb_pin_status opened with it")["openedWithPin"], true);
    let changed = get("pb_pin_unlock a changed file");
    assert_eq!(
        (
            changed["ok"].clone(),
            changed["useMasterPassword"].clone(),
            changed["pinOn"].clone(),
            changed["error"].clone()
        ),
        (
            json!(false),
            json!(true),
            json!(true),
            json!("Unlocking with a PIN doesn't open this vault as it is now. Use your master password.")
        )
    );
    assert_eq!(get("pb_pin_remove after")["status"], "off");
    assert_eq!(get("pb_local_remembered")["due"], false);
    // Biometrics: no agent here, as on Linux and a Mac without one; never
    // a refusal as a local vault's.
    for name in [
        "pb_biometric_status",
        "pb_biometric_enroll",
        "pb_biometric_unlock",
        "pb_biometric_remove",
    ] {
        assert!(!refused(get(name), NOT_YET), "{name}: {}", get(name));
        assert_ne!(get(name)["error"], ACCOUNT, "{name}");
    }
    assert!(get("pb_biometric_status")["status"].is_string());
    // The checks without making a vault: each problem with its field.
    let short = get("pb_local_check_password short");
    assert_eq!(
        (
            short["error"].as_str(),
            short["field"].as_str(),
            short["local"].clone()
        ),
        (
            Some("Use at least 12 characters."),
            Some("password"),
            json!(true)
        )
    );
    let other = get("pb_local_check_password not the same");
    assert_eq!(
        (other["error"].as_str(), other["field"].as_str()),
        (Some("The two master passwords don't match."), Some("again"))
    );
    // Six words between hyphens (a few of the list's words have one too).
    assert!(
        get("pb_local_suggest")["password"]
            .as_str()
            .unwrap()
            .split('-')
            .count()
            >= 6
    );
    assert!(refused(
        get("pb_local_delete_forgotten wrong"),
        "Type the vault's name and the word delete, as shown, to delete it."
    ));
    assert_eq!(
        get("pb_local_allowed"),
        &json!({ "ok": true, "allowed": true, "why": null })
    );
    // Backups: none yet, then one; never over a file that's there; one for a
    // phone's picker counted once the picker kept it.
    assert_eq!(get("pb_local_backup_status")["lastBackup"], Value::Null);
    assert_eq!(get("pb_local_backup_status")["remind"], false);
    assert_eq!(get("pb_local_backup")["recorded"], true);
    assert_eq!(get("pb_local_backup")["attachmentsLeftOut"], 0);
    assert!(dir.join("Walk.pbvault").is_file());
    assert_eq!(get("pb_local_backup again")["ok"], false);
    assert_eq!(get("pb_local_backup again")["local"], true);
    assert_eq!(
        get("pb_local_backup again")["error"],
        "There's already a file with that name there, so the backup wasn't saved. Choose another name."
    );
    assert_eq!(get("pb_local_backup to hand on")["recorded"], false);
    assert_eq!(get("pb_local_backup_handed_on")["recorded"], true);
    assert!(get("pb_local_backup_status after")["lastBackup"].is_u64());
    assert_eq!(get("pb_local_backup_status after")["remind"], false);
    // Restoring: a wrong password counted; the vault here beside it, with
    // nothing between them; no "Keep both"; "Replace"; and with it gone, one
    // never seen here, with the design's words, restored as its own.
    let wrong = get("pb_local_restore_open wrong");
    assert_eq!(
        (wrong["ok"].clone(), wrong["tries"].clone()),
        (json!(false), json!(1))
    );
    let shown = get("pb_local_restore_open");
    assert_eq!(shown["name"], "Walk");
    assert_eq!(shown["items"], 3);
    assert_eq!(shown["neverSeen"], false);
    assert_eq!(shown["warning"], Value::Null);
    assert_eq!(shown["here"]["id"], json!(id));
    assert_eq!(shown["here"]["items"], 3);
    assert_eq!(shown["here"]["savesApart"], 0);
    assert_eq!(shown["here"]["mayReplace"], true);
    assert_eq!(shown["here"]["otherPassword"], false);
    let beside = get("pb_local_restore beside");
    assert_eq!(
        (beside["ok"].clone(), beside["local"].clone()),
        (json!(false), json!(true))
    );
    assert_eq!(get("pb_local_restore in place")["id"], json!(id));
    let never = get("pb_local_restore_open never seen");
    assert_eq!(never["neverSeen"], true);
    assert_eq!(
        never["warning"],
        "Only open a vault you made. PassBundle will offer its logins on the sites they name."
    );
    assert_eq!(never["here"], Value::Null);
    let own = get("pb_local_restore as its own")["id"].as_str().unwrap();
    assert!(own.len() == 32 && own != id);
    let after = get("pb_accounts after pb_local_restore");
    assert_eq!(after["active"], json!(own), "{after}");
    let restored = after["accounts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["id"] == json!(own))
        .unwrap();
    assert_eq!(
        (
            restored["local"].clone(),
            restored["name"].clone(),
            restored["state"].clone()
        ),
        (json!(true), json!("Walk"), json!("unlocked")),
        "{after}"
    );
    // A vault whose file doesn't open: its newest earlier copy, with its
    // date, then put back once chosen (checked on the disk above), and not
    // again with the file whole.
    let damaged = get("pb_local_open damaged");
    assert_eq!(
        (damaged["notWhole"].clone(), damaged["previous"].clone()),
        (json!(true), json!(true)),
        "{damaged}"
    );
    assert!(damaged["previousAt"].is_u64(), "{damaged}");
    let chosen = get("pb_local_use_previous");
    assert_eq!(chosen["at"], damaged["previousAt"], "{chosen}");
    assert_eq!(chosen["keptAs"], "damaged-1", "{chosen}");
    assert!(refused(
        get("pb_local_use_previous whole"),
        "This vault's file isn't damaged now, so PassBundle left it as it is. Open it with its master password."
    ));
    assert_eq!(get("pb_state")["state"], "unlocked");
    assert_eq!(get("pb_state")["local"], true);
    assert_eq!(get("pb_preferences")["lockAfterMinutes"], 15);
    assert_eq!(get("pb_lock_policy")["signOut"], false);
    assert_eq!(get("pb_used")["ok"], true);
    assert_eq!(get("pb_places")["folders"][0]["name"], "Work");
    assert_eq!(get("pb_places")["organizations"], json!([]));
    assert_eq!(get("pb_places")["newItems"]["personal"], true);
    assert!(get("pb_templates").is_array());
    assert_eq!(get("pb_restricted_kinds"), &json!([]));
    let listed: Vec<&str> = get("pb_list")
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["name"].as_str().unwrap())
        .collect();
    assert_eq!(listed, ["Asks", "Mail"]);
    assert_eq!(get("pb_item")["username"], "ana@example.test");
    assert_eq!(get("pb_item")["hasTotp"], true);
    assert_eq!(get("pb_item")["editInWebVault"], false);
    assert_eq!(get("pb_item")["local"], true);
    // No version history to show (its server keeps an account's), and no
    // words about a kind it can edit.
    assert_eq!(get("pb_item")["permissions"]["viewHistory"], false);
    assert_eq!(get("pb_item")["cantEditKind"], Value::Null);
    assert_eq!(get("pb_item")["readOnly"], Value::Null);
    assert_eq!(get("pb_item asks")["mayUse"], false);
    assert_eq!(
        get("pb_change_password_page")["url"],
        "https://mail.example.test"
    );
    assert_eq!(get("pb_icon")["icon"], Value::Null);
    // Website icons are off at first, and the refresh asked nothing.
    assert_eq!(
        (
            get("pb_local_icons")["setting"].clone(),
            get("pb_local_icons")["device"].clone(),
            get("pb_local_icons")["on"].clone()
        ),
        (json!("device"), json!(false), json!(false))
    );
    assert_eq!(get("pb_local_icons_refresh")["asked"], 0);
    assert_eq!(get("pb_reveal"), "pw-mail");
    assert_eq!(
        get("pb_reveal asks"),
        &Value::Null,
        "not before the password"
    );
    assert_eq!(get("pb_copy")["ok"], false, "an item that isn't there");
    assert_eq!(get("pb_totp")["code"].as_str().unwrap().len(), 6);
    assert_eq!(
        get("pb_field_code"),
        &Value::Null,
        "not a one-time code field"
    );
    assert_eq!(get("pb_copy_typed")["ok"], false, "nothing selected");
    assert_eq!(get("pb_generate")["password"].as_str().unwrap().len(), 24);
    assert_eq!(
        get("pb_generator_history")["history"][0]["value"],
        "shown-by-the-generator"
    );
    assert_eq!(get("pb_generator_options")["length"], 24);
    assert_eq!(get("pb_generator_policy")["kind"], Value::Null);
    assert!(get("pb_health")["items"].is_array());
    assert_eq!(get("pb_archived")[0]["name"], "Mail");
    assert_eq!(get("pb_bulk_plan")["go"], json!([item]));
    assert_eq!(get("pb_bulk_plan")["skipped"][0]["why"], "masterPassword");
    assert_eq!(get("pb_bulk")["done"], json!([item]));
    assert_eq!(get("pb_trashed")[0]["name"], "Mail");
    assert_eq!(get("pb_bulk restore")["done"], json!([item]));
    assert_eq!(get("pb_export_info")["items"], 3);
    assert_eq!(get("pb_export_info")["forbiddenBy"], Value::Null);
    // Exporting needs the master password as bytes first.
    assert_eq!(get("pb_export")["ok"], false);
    assert_eq!(
        get("pb_export")["error"],
        "Type your master password first, then export."
    );
    assert_eq!(get("pb_export after pb_local_confirm_export")["items"], 3);
    assert!(dir.join("confirmed.json").is_file());
    assert_eq!(get("pb_local_bulk")["done"], json!([item, asks]));
    assert_eq!(get("pb_local_new_password")["oldCopies"], 0);
    assert_eq!(get("pb_tick")["busy"], false);
    // The account menu: the vault made, named and shown, then the one found
    // as the app opened, which local.json doesn't list (piece 7).
    let menu = get("pb_accounts");
    // Not busy: the same as `pb_accounts`.
    assert_eq!(get("pb_accounts_now"), menu);
    assert_eq!(menu["active"], json!(id));
    let listed = menu["accounts"].as_array().unwrap();
    assert_eq!(listed.len(), 2, "{menu}");
    assert_eq!(
        (
            listed[0]["id"].clone(),
            listed[0]["name"].clone(),
            listed[0]["local"].clone()
        ),
        (json!(id), json!("Walk"), json!(true))
    );
    assert_eq!(
        (listed[1]["id"].clone(), listed[1]["name"].clone()),
        (json!(vectors_id), Value::Null)
    );
    assert!(listed
        .iter()
        .all(|v| v["readOnly"].is_null() && v["server"].is_null()));
    assert_eq!(get("pb_switch")["active"], json!(id));
    assert_eq!(get("pb_switch")["local"], true);
    // All accounts: the local vault's own items, each with its id, and
    // nothing of the vault found as the app opened, which is locked. Its
    // items are only read: nothing was recorded (above).
    let own_list: Vec<&Value> = get("pb_list beside pb_list_all")
        .as_array()
        .unwrap()
        .iter()
        .map(|i| &i["id"])
        .collect();
    let all = get("pb_list_all").as_array().unwrap();
    assert!(!own_list.is_empty());
    assert_eq!(all.iter().map(|i| &i["id"]).collect::<Vec<_>>(), own_list);
    assert!(all.iter().all(|i| i["account"] == json!(id)), "{all:?}");
    // Passkeys are accounts' until piece 9.
    assert_eq!(get("pb_passkeys")["signedOut"], true);

    // What refuses a local vault, with its reason.
    for (name, words) in [
        ("pb_sign_out", ACCOUNT),
        ("pb_sync", ACCOUNT),
        ("pb_sync_opening", ACCOUNT),
        ("pb_sync_settings", ACCOUNT),
        ("pb_recovery_at_unlock", ACCOUNT),
        ("pb_dismiss_two_step_nudge", ACCOUNT),
        ("pb_master_password_check_at_unlock", ACCOUNT),
        ("pb_master_password_leaked_said", ACCOUNT),
        ("pb_passkey_ask_again", ACCOUNT),
        ("pb_set_passkey_ask_again", ACCOUNT),
        ("pb_signing_key_check", ACCOUNT),
        ("pb_recovery_flags", ACCOUNT),
        ("pb_recovery_flags_now", ACCOUNT),
        ("pb_recovered_notice", ACCOUNT),
        ("pb_recovered_notice_seen", ACCOUNT),
        ("pb_recovered_not_me", ACCOUNT),
        ("pb_recovery_settings", ACCOUNT),
        ("pb_recovery_set_waits", ACCOUNT),
        ("pb_recovery_new_code", ACCOUNT),
        ("pb_recovery_new_code_save", ACCOUNT),
        ("pb_recovery_new_code_drop", ACCOUNT),
        ("pb_recovery_code_off", ACCOUNT),
        ("pb_recovery_strict_on", ACCOUNT),
        ("pb_recovery_strict_off", ACCOUNT),
        ("pb_recovery_waiting", ACCOUNT),
        ("pb_recovery_seen", ACCOUNT),
        ("pb_recovery_waiting_kept", ACCOUNT),
        ("pb_recovery_waiting_now", ACCOUNT),
        ("pb_recovery_cancel", ACCOUNT),
        ("pb_sign_ins", ACCOUNT),
        ("pb_sign_out_device", ACCOUNT),
        ("pb_two_step_checkup", ACCOUNT),
        ("pb_two_step_checkup_not_now", ACCOUNT),
        ("pb_two_step_checkup_answer", ACCOUNT),
        ("pb_two_step_checkup_key_request", ACCOUNT),
        ("pb_two_step_checkup_key_answer", ACCOUNT),
        ("pb_two_step_skipped", ACCOUNT),
        ("pb_two_step_setup_done", ACCOUNT),
        ("pb_authenticator_start", ACCOUNT),
        ("pb_authenticator_finish", ACCOUNT),
        ("pb_change_master_password", ACCOUNT),
        ("pb_reset_confirm_pin", ACCOUNT),
        ("pb_pin_turned_off_said", ACCOUNT),
        ("pb_access_lost", ACCOUNT),
        ("pb_access_lost_said", ACCOUNT),
        ("pb_reset_unlock_pin", ACCOUNT),
        ("pb_reset_unlock_biometric", ACCOUNT),
        ("pb_reset_confirm_biometric", ACCOUNT),
        ("pb_reset_challenge", ACCOUNT),
        ("pb_reset_email_code", ACCOUNT),
        ("pb_reset_new_password", ACCOUNT),
        ("pb_reset_save", ACCOUNT),
        ("pb_reset_key_request", ACCOUNT),
        ("pb_reset_key_answer", ACCOUNT),
        ("pb_reset_duo_address", ACCOUNT),
        ("pb_reset_duo_finish", ACCOUNT),
        ("pb_reset_leave", ACCOUNT),
        ("pb_remember_check", ACCOUNT),
        ("pb_remember_check_now", ACCOUNT),
        ("pb_remember_check_not_now", ACCOUNT),
        ("pb_two_step_skipped_not_now", ACCOUNT),
        ("pb_delete_account", ACCOUNT),
        ("pb_plans", ACCOUNT),
        ("pb_own_health_seen_by", ACCOUNT),
        ("pb_activity", ACCOUNT),
        ("pb_activity_seen", ACCOUNT),
        ("pb_create_collection", ACCOUNT),
        ("pb_history", ACCOUNT),
        ("pb_item_version", ACCOUNT),
        ("pb_restore_version", ACCOUNT),
        ("pb_delete_history", ACCOUNT),
        ("pb_sends", ACCOUNT),
        ("pb_send", ACCOUNT),
        ("pb_save_send", ACCOUNT),
        ("pb_send_file", ACCOUNT),
        ("pb_remove_send_password", ACCOUNT),
        ("pb_delete_send", ACCOUNT),
        ("pb_push_settings", ACCOUNT),
        ("pb_push_register", ACCOUNT),
        ("pb_push_unregister", ACCOUNT),
        ("pb_waiting_sign_ins", ACCOUNT),
        ("pb_sign_in_requests", ACCOUNT),
        ("pb_answer_new_device_check", ACCOUNT),
        ("pb_answer_sign_in_request", ACCOUNT),
        ("pb_confirm_with_master_password", ACCOUNT),
        ("pb_confirm_approval_with_biometric", ACCOUNT),
        ("pb_approvals", ACCOUNT),
        ("pb_set_approvals", ACCOUNT),
        ("pb_unlock", AS_TEXT),
        ("pb_confirm_master_password", AS_TEXT),
        ("pb_confirm_export", AS_TEXT),
        ("pb_bulk with a password", AS_TEXT),
        ("pb_pin_set", AS_TEXT),
        ("pb_import_read", NOT_YET),
        ("pb_import_save", NOT_YET),
        ("pb_import_cancel", NOT_YET),
        ("pb_browser_profiles", NOT_YET),
        ("pb_browser_import_offer", NOT_YET),
        ("pb_browser_import", NOT_YET),
        ("pb_browser_turn_off", NOT_YET),
        ("pb_save_attachment", NOT_YET),
        ("pb_save_attachment_in", NOT_YET),
        ("pb_attach_file", NOT_YET),
        ("pb_delete_attachment", NOT_YET),
        ("pb_passkey_assert", NOT_YET),
        ("pb_passkey_create", NOT_YET),
    ] {
        assert!(refused(get(name), words), "{name}: {}", get(name));
    }
    // The Mac's own Touch ID (piece 8): the open vault's key is given, a
    // key given back to a vault that's open changes nothing, and approving
    // is an account's.
    #[cfg(target_os = "macos")]
    {
        assert_eq!(get("pb_user_key")["given"], true);
        assert_eq!(get("pb_unlock_with_key"), "");
        assert_eq!(get("pb_confirm_approval_with_key"), ACCOUNT);
        assert_eq!(get("pb_reset_unlock_with_key"), ACCOUNT);
        assert_eq!(get("pb_reset_confirm_with_key"), ACCOUNT);
    }

    // Every function is made here, or listed with why.
    let made = walked.functions();
    let mut listed: BTreeMap<String, &str> = NOT_ABOUT_A_VAULT
        .iter()
        .map(|(name, why)| ((*name).to_owned(), *why))
        .collect();
    for (name, why) in built_elsewhere() {
        assert!(
            listed.insert(name.clone(), why).is_none(),
            "{name} listed twice"
        );
    }
    for name in &made {
        assert!(
            !listed.contains_key(name) || name == "pb_open",
            "{name} is made and listed"
        );
    }
    let mut every: BTreeSet<String> = bridge_functions();
    every.extend(jni_functions().into_iter().map(|n| format!("android::{n}")));
    let covered: BTreeSet<String> = made.iter().cloned().chain(listed.keys().cloned()).collect();
    let missing: Vec<&String> = every.difference(&covered).collect();
    assert!(missing.is_empty(), "neither made nor listed: {missing:?}");
    let stale: Vec<&String> = covered.difference(&every).collect();
    assert!(
        stale.is_empty(),
        "made or listed, but not a function: {stale:?}"
    );
    assert!(every.len() > 180, "{} functions", every.len());
    let _ = std::fs::remove_dir_all(&dir);
}

/// What the bridge answers when local vaults aren't allowed: the
/// refusal's words, with `local` and `off`.
fn off(answer: &Value, why: &str) -> bool {
    answer["ok"] == false
        && answer["local"] == true
        && answer["off"] == why
        && answer["error"]
            .as_str()
            .is_some_and(|words| words.contains("only on this device"))
}

#[test]
fn with_local_vaults_off_every_change_is_refused_the_rest_works_and_nothing_is_sent() {
    let network = Recorder::start(Mode::Refuse);
    let managed = Managed::give(json!({}));
    let dir = folder("off");
    let app = c(dir.to_str().unwrap());
    let (none, json_format) = (c(""), c("json"));
    let (id, item, asks, folder_id);
    let backup = c(dir.join("Off.pbvault").to_str().unwrap());
    unsafe {
        answer(pb_open(app.as_ptr(), true));
        // Made while allowed, with a login, one that asks for the master
        // password, a folder, and a backup.
        let name = c("Kept");
        let (password, len) = bytes(COMPOSED);
        let made = answer(pb_local_make(name.as_ptr(), password, len));
        id = made["id"].as_str().unwrap().to_owned();
        let vault = c(&id);
        let login = c(r#"{"name": "Mail", "password": "pw-mail", "totp": "JBSWY3DPEHPK3PXP"}"#);
        item = answer(pb_save(vault.as_ptr(), none.as_ptr(), login.as_ptr()))["id"]
            .as_str()
            .unwrap()
            .to_owned();
        let asking = c(r#"{"name": "Asks", "password": "pw-asks", "reprompt": true}"#);
        asks = answer(pb_save(vault.as_ptr(), none.as_ptr(), asking.as_ptr()))["id"]
            .as_str()
            .unwrap()
            .to_owned();
        let work = c("Work");
        folder_id = answer(pb_create_folder(vault.as_ptr(), work.as_ptr()))["id"]
            .as_str()
            .unwrap()
            .to_owned();
        assert_eq!(
            answer(pb_local_backup(vault.as_ptr(), backup.as_ptr(), false))["ok"],
            true
        );
    }
    let saved = std::fs::read(dir.join("local").join(&id).join("vault")).unwrap();
    let (vault, item_c, asks_c, folder_c) = (c(&id), c(&item), c(&asks), c(&folder_id));
    let both = c(&json!([item, asks]).to_string());

    for (given, why) in [
        (
            json!({ "ServerUrl": "https://vault.example.test" }),
            "managed",
        ),
        (
            json!({ "OrgKeyFingerprint": "gpfywOP9ms6QtlYF65DLr2GSIBBe-lYsna8wlVbDQYE", "LocalVaults": "no" }),
            "managed",
        ),
        (json!({ "LocalVaults": "Off" }), "off"),
        (json!({ "notRead": true }), "notRead"),
    ] {
        let _off = Managed::give(given.clone());
        unsafe {
            let allowed = answer(pb_local_allowed());
            let words = allowed["words"].as_str().unwrap_or_default().to_owned();
            assert_eq!(
                allowed,
                json!({ "ok": true, "allowed": false, "why": why, "words": words }),
                "{given}"
            );
            assert!(words.contains("only on this device"), "{given}: {words}");
            // The vault here says it's read-only, with the words for one
            // that's here, in its state, the account menu, and its items.
            let state = answer(pb_state(vault.as_ptr()));
            assert_eq!(state["readOnly"], why, "{given}");
            let here = state["readOnlyWords"].as_str().unwrap();
            assert!(
                here.contains("You can still open it") || why == "notRead",
                "{given}: {here}"
            );
            assert_eq!(answer(pb_accounts())["accounts"][0]["readOnly"], why);
            // Refused: making, restoring, and every change to the vault here.
            let mut refused: Vec<(&str, Value)> = Vec::new();
            let (password, len) = bytes(COMPOSED);
            let (new, new_len) = bytes(NEW_PASSWORD);
            let name = c("Another");
            refused.push((
                "pb_local_make",
                answer(pb_local_make(name.as_ptr(), password, len)),
            ));
            let draft = c(r#"{"name": "New", "password": "pw-new"}"#);
            refused.push((
                "pb_save new",
                answer(pb_save(vault.as_ptr(), none.as_ptr(), draft.as_ptr())),
            ));
            refused.push((
                "pb_save edit",
                answer(pb_save(vault.as_ptr(), item_c.as_ptr(), draft.as_ptr())),
            ));
            let home = c("Home");
            refused.push((
                "pb_create_folder",
                answer(pb_create_folder(vault.as_ptr(), home.as_ptr())),
            ));
            refused.push((
                "pb_rename_folder",
                answer(pb_rename_folder(
                    vault.as_ptr(),
                    folder_c.as_ptr(),
                    home.as_ptr(),
                )),
            ));
            refused.push((
                "pb_delete_folder",
                answer(pb_delete_folder(vault.as_ptr(), folder_c.as_ptr())),
            ));
            refused.push((
                "pb_trash",
                answer(pb_trash(vault.as_ptr(), item_c.as_ptr())),
            ));
            let yes = c("true");
            refused.push((
                "pb_set_archived",
                answer(pb_set_archived(
                    vault.as_ptr(),
                    item_c.as_ptr(),
                    yes.as_ptr(),
                )),
            ));
            refused.push((
                "pb_set_favorite",
                answer(pb_set_favorite(
                    vault.as_ptr(),
                    item_c.as_ptr(),
                    yes.as_ptr(),
                )),
            ));
            for action in [
                r#"{"do": "favorite", "favorite": true}"#,
                r#"{"do": "archive", "archived": true}"#,
                r#"{"do": "trash"}"#,
                r#"{"do": "restore"}"#,
                r#"{"do": "deleteForever"}"#,
                r#"{"do": "folder"}"#,
            ] {
                let action = c(action);
                refused.push((
                    "pb_bulk_plan",
                    answer(pb_bulk_plan(vault.as_ptr(), both.as_ptr(), action.as_ptr())),
                ));
                refused.push((
                    "pb_bulk",
                    answer(pb_bulk(
                        vault.as_ptr(),
                        both.as_ptr(),
                        action.as_ptr(),
                        none.as_ptr(),
                    )),
                ));
                refused.push((
                    "pb_local_bulk",
                    answer(pb_local_bulk(
                        vault.as_ptr(),
                        both.as_ptr(),
                        action.as_ptr(),
                        password,
                        len,
                    )),
                ));
            }
            refused.push((
                "pb_local_new_password",
                answer(pb_local_new_password(
                    vault.as_ptr(),
                    password,
                    len,
                    new,
                    new_len,
                )),
            ));
            // A backup opens, and restoring it is refused both ways.
            let opened = answer(pb_local_restore_open(backup.as_ptr(), password, len));
            assert_eq!(opened["ok"], true, "{opened}");
            refused.push((
                "pb_local_restore as its own",
                answer(pb_local_restore(none.as_ptr())),
            ));
            refused.push((
                "pb_local_restore in place",
                answer(pb_local_restore(vault.as_ptr())),
            ));
            assert_eq!(answer(pb_local_restore_cancel())["ok"], true);
            for (call, answered) in &refused {
                assert!(off(answered, why), "{call}, {given}: {answered}");
            }
            assert_eq!(
                std::fs::read(dir.join("local").join(&id).join("vault")).unwrap(),
                saved,
                "{given}: the vault's file is as it was"
            );

            // Still works: locking and opening, reading, the master password
            // for an item that asks, backups, export, its choices, and
            // checking a backup.
            assert_eq!(answer(pb_lock(vault.as_ptr()))["state"], "locked");
            assert_eq!(
                answer(pb_local_open(vault.as_ptr(), password, len))["ok"],
                true
            );
            let shown = answer(pb_item(vault.as_ptr(), item_c.as_ptr()));
            assert_eq!(
                (
                    shown["readOnly"].clone(),
                    shown["editable"].clone(),
                    shown["permissions"]["delete"].clone()
                ),
                (json!(why), json!(false), json!(false)),
                "{given}: {shown}"
            );
            let names: Vec<Value> = answer(pb_list(vault.as_ptr(), none.as_ptr()))
                .as_array()
                .unwrap()
                .iter()
                .map(|i| i["name"].clone())
                .collect();
            assert_eq!(names, [json!("Asks"), json!("Mail")]);
            let what = c("password");
            assert_eq!(
                answer(pb_reveal(vault.as_ptr(), item_c.as_ptr(), what.as_ptr())),
                "pw-mail"
            );
            assert_eq!(
                answer(pb_totp(vault.as_ptr(), item_c.as_ptr()))["code"]
                    .as_str()
                    .map(str::len),
                Some(6)
            );
            assert_eq!(
                answer(pb_local_confirm_master_password(
                    vault.as_ptr(),
                    asks_c.as_ptr(),
                    password,
                    len
                ))["ok"],
                true
            );
            assert_eq!(
                answer(pb_reveal(vault.as_ptr(), asks_c.as_ptr(), what.as_ptr())),
                "pw-asks"
            );
            let again = c(dir
                .join(format!(
                    "{why}-{}.pbvault",
                    given.as_object().unwrap().len()
                ))
                .to_str()
                .unwrap());
            let backed = answer(pb_local_backup(vault.as_ptr(), again.as_ptr(), false));
            assert_eq!(backed["ok"], true, "{backed}");
            assert_eq!(answer(pb_local_backup_status(vault.as_ptr()))["ok"], true);
            assert_eq!(answer(pb_local_backup_not_now(vault.as_ptr()))["ok"], true);
            assert_eq!(
                answer(pb_local_confirm_export(vault.as_ptr(), password, len))["ok"],
                true
            );
            let exported = c(dir
                .join(format!("{why}-{}.json", given.as_object().unwrap().len()))
                .to_str()
                .unwrap());
            assert_eq!(
                answer(pb_export(
                    vault.as_ptr(),
                    json_format.as_ptr(),
                    exported.as_ptr(),
                    none.as_ptr()
                ))["ok"],
                true
            );
            let prefs = c(r#"{"lockAfterMinutes": 5, "lockOnSleep": true}"#);
            assert_eq!(
                answer(pb_set_preferences(vault.as_ptr(), prefs.as_ptr()))["ok"],
                true
            );
            let options = c(r#"{"length": 20}"#);
            assert!(answer(pb_generate(vault.as_ptr(), options.as_ptr()))["password"].is_string());
            assert_eq!(answer(pb_local_restore_check(backup.as_ptr()))["ok"], true);
            assert_eq!(
                std::fs::read(dir.join("local").join(&id).join("vault")).unwrap(),
                saved,
                "{given}: and still as it was"
            );
        }
    }

    unsafe {
        // Allowed again (managed, with "on"): the vault is as it was, and
        // takes a change.
        let _on = Managed::give(
            json!({ "ServerUrl": "https://vault.example.test", "LocalVaults": " ON" }),
        );
        assert_eq!(
            answer(pb_local_allowed()),
            json!({ "ok": true, "allowed": true, "why": null })
        );
        let yes = c("true");
        assert_eq!(
            answer(pb_set_favorite(
                vault.as_ptr(),
                item_c.as_ptr(),
                yes.as_ptr()
            ))["ok"],
            true
        );
        // While off, a damaged file's earlier copy is still put back
        // (piece 6), the damaged file kept, and it opens.
        let _off = Managed::give(json!({ "LocalVaults": "off" }));
        let (password, len) = bytes(COMPOSED);
        assert_eq!(answer(pb_lock(vault.as_ptr()))["state"], "locked");
        let folder = dir.join("local").join(&id);
        let mut damaged = std::fs::read(folder.join("vault")).unwrap();
        let last = damaged.len() - 1;
        damaged[last] ^= 1;
        std::fs::remove_file(folder.join("vault")).unwrap();
        std::fs::write(folder.join("vault"), &damaged).unwrap();
        let previous_one = std::fs::read(folder.join("previous-1")).unwrap();
        let put_back = answer(pb_local_use_previous(vault.as_ptr()));
        assert_eq!(
            (put_back["ok"].clone(), put_back["keptAs"].clone()),
            (json!(true), json!("damaged-1")),
            "{put_back}"
        );
        assert_eq!(std::fs::read(folder.join("vault")).unwrap(), previous_one);
        assert_eq!(std::fs::read(folder.join("damaged-1")).unwrap(), damaged);
        assert_eq!(
            answer(pb_local_open(vault.as_ptr(), password, len))["ok"],
            true
        );
        assert_eq!(answer(pb_lock(vault.as_ptr()))["state"], "locked");
        // Deleting it, while off.
        assert_eq!(
            answer(pb_local_delete(vault.as_ptr(), password, len))["ok"],
            true
        );
        assert!(!dir.join("local").join(&id).exists());
    }

    // Nothing was looked up or connected to.
    assert_eq!(network.contacts(), []);
    drop(managed);
    drop(network);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_same_calls_on_an_account_are_written_down() {
    let v = core_vectors();
    let email = v["account"]["salt"].as_str().unwrap().to_owned();
    let password = v["account"]["password"].as_str().unwrap().to_owned();
    let account = v["account"]["pbkdf2"].clone();
    let (url, log) =
        stand_in::stand_in_answering(vec![], &[], move |method, path| match (method, path) {
            ("POST", "/identity/accounts/prelogin") => Some((200, account["prelogin"].clone())),
            ("POST", "/identity/connect/token") => Some((
                200,
                json!({
                    "access_token": "a.b.c", "expires_in": 3600, "refresh_token": "next",
                    "token_type": "Bearer", "Key": account["protectedUserKey"],
                }),
            )),
            _ => None,
        });
    let network = Recorder::start(Mode::Record);
    let dir = folder("account");
    let app = c(dir.to_str().unwrap());
    let id;
    unsafe {
        answer(pb_open(app.as_ptr(), true));
        let (server, mail, typed) = (c(&url), c(&email), c(&password));
        let signed_in = answer(pb_sign_in(server.as_ptr(), mail.as_ptr(), typed.as_ptr()));
        assert_eq!(signed_in["step"], "done", "{signed_in}");
        id = signed_in["account"].as_str().unwrap().to_owned();
    }
    let on = On {
        id: id.clone(),
        item: stand_in::MAIL.to_owned(),
        asks: stand_in::GATE.to_owned(),
        folder: "no-such-folder".to_owned(),
        dir: dir.clone(),
    };
    let mut walked = Walked::default();
    // First: the stand-in's thread doesn't outlive every call below.
    getting_back(&url, &email, &mut walked);
    every_call_on(&on, &mut walked);
    unsafe {
        let account = c(&id);
        walked.put("pb_sign_out", answer(pb_sign_out(account.as_ptr())));
    }
    let contacts = network.contacts();
    drop(network);
    // Requests, each to the stand-in on this computer, and none refused as
    // a local vault's.
    assert!(contacts.len() > 10, "{contacts:?}");
    let port = url.rsplit(':').next().unwrap().parse::<u16>().unwrap();
    assert!(contacts.iter().all(|c| c.port == port), "{contacts:?}");
    let asked: Vec<String> = log.lock().unwrap().iter().map(|(a, _)| a.clone()).collect();
    for wanted in ["GET /api/sync", "POST /api/ciphers", "PUT /api/ciphers/"] {
        assert!(
            asked.iter().any(|a| a.starts_with(wanted)),
            "{wanted}: {asked:?}"
        );
    }
    for (name, answer) in &walked.answers {
        assert_ne!(answer["local"], true, "{name}: {answer}");
    }
    // Unlocked with the master password: no unlock made for a reset, so
    // its challenge sends nothing.
    assert_eq!(
        walked.get("pb_reset_challenge")["error"],
        "Unlock again to set a new master password on this device."
    );
    assert!(
        !asked.iter().any(|a| a.contains("without-current")),
        "{asked:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Getting back into the walk's account, by its server and email: each call
/// answers what it has to with nothing started (nothing is sent for words
/// that aren't a code, or for steps with none before them), and the one with
/// a code's words goes to the account's server (whose stand-in answers it as
/// a sign-in, which isn't a step).
fn getting_back(url: &str, email: &str, walked: &mut Walked) {
    let (server, mail) = (c(url), c(email));
    let none = c("");
    let not_words = c("not a recovery code");
    let key = passbundle_core::crypto::SymmetricKey::generate();
    let words = c(&passbundle_core::recovery_code::make(&key).unwrap().code);
    let mut put = |name: &str, ptr: *mut c_char| walked.put(name, answer(ptr));
    unsafe {
        put(
            "pb_recovery_kept",
            pb_recovery_kept(server.as_ptr(), mail.as_ptr()),
        );
        put("pb_recovery_kept_all", pb_recovery_kept_all());
        put(
            "pb_recovery_status",
            pb_recovery_status(server.as_ptr(), mail.as_ptr()),
        );
        put(
            "pb_recovery_forget",
            pb_recovery_forget(server.as_ptr(), mail.as_ptr()),
        );
        put(
            "pb_recovery_start not words",
            pb_recovery_start(server.as_ptr(), mail.as_ptr(), not_words.as_ptr(), false),
        );
        put(
            "pb_recovery_start",
            pb_recovery_start(server.as_ptr(), mail.as_ptr(), words.as_ptr(), false),
        );
        put(
            "pb_recovery_second_step",
            pb_recovery_second_step(0, none.as_ptr()),
        );
        put("pb_recovery_key_request", pb_recovery_key_request());
        put(
            "pb_recovery_key_answer",
            pb_recovery_key_answer(none.as_ptr(), false),
        );
        put(
            "pb_recovery_lost_second_step",
            pb_recovery_lost_second_step(),
        );
        let code = c("12345678");
        put(
            "pb_recovery_email_code",
            pb_recovery_email_code(code.as_ptr()),
        );
        put(
            "pb_recovery_release",
            pb_recovery_release(server.as_ptr(), mail.as_ptr(), words.as_ptr()),
        );
        let password = c("Seven mallards fly west past 25 yellow boats!");
        put(
            "pb_recovery_new_password",
            pb_recovery_new_password(password.as_ptr()),
        );
        put("pb_recovery_new_sheet", pb_recovery_new_sheet());
        put("pb_recovery_finish", pb_recovery_finish());
        put("pb_recovery_leave", pb_recovery_leave());
        put("pb_lost_second_step_start", pb_lost_second_step_start());
        put(
            "pb_lost_second_step_finish",
            pb_lost_second_step_finish(server.as_ptr(), mail.as_ptr(), password.as_ptr()),
        );
    }
    let said = |name: &str| {
        walked.get(name)["error"]
            .as_str()
            .unwrap_or_default()
            .to_owned()
    };
    assert_eq!(
        walked.get("pb_recovery_kept"),
        &json!({ "ok": true, "kept": null })
    );
    assert_eq!(
        walked.get("pb_recovery_kept_all"),
        &json!({ "ok": true, "kept": [] })
    );
    assert_eq!(walked.get("pb_recovery_forget"), &json!({ "ok": true }));
    assert_eq!(walked.get("pb_recovery_leave"), &json!({ "ok": true }));
    let nothing_kept = "PassBundle on this device isn't getting back into that account. Start again with your recovery code.";
    assert_eq!(said("pb_recovery_status"), nothing_kept);
    assert_eq!(said("pb_lost_second_step_finish"), nothing_kept);
    assert_eq!(
        said("pb_recovery_start not words"),
        "Word 1 isn't one of the recovery code's words. Check it."
    );
    // Its answer is a sign-in's, not a step's: unreadable, and nothing kept.
    assert_eq!(walked.get("pb_recovery_start")["ok"], false);
    assert!(said("pb_recovery_start").contains("account recovery answer"));
    let steps_first = "Start getting back in with your recovery code first.";
    for name in [
        "pb_recovery_key_request",
        "pb_recovery_lost_second_step",
        "pb_recovery_email_code",
    ] {
        assert_eq!(said(name), steps_first, "{name}");
    }
    assert_eq!(
        said("pb_recovery_second_step"),
        "Enter the code from your authenticator app."
    );
    assert_eq!(
        said("pb_recovery_key_answer"),
        "Ask for the security key check first."
    );
    let open_first = "Type your recovery code again to open your vault first.";
    for name in [
        "pb_recovery_new_password",
        "pb_recovery_new_sheet",
        "pb_recovery_finish",
    ] {
        assert_eq!(said(name), open_first, "{name}");
    }
    assert_eq!(said("pb_recovery_release"), nothing_kept);
    assert_eq!(
        said("pb_lost_second_step_start"),
        "Sign in with your master password first, then choose I lost my second step."
    );
}

/// The phones' autofill right after its unlock (`pb_recovery_waiting_now`;
/// the review, RA-R4): it asks the account's server what's waiting, so a
/// request that started since the app's last list is counted, and the count
/// kept is the server's now. Signed out, nothing is asked, and the answer
/// says it wasn't. A stand-in of its own: the walk's above stops answering
/// partway through.
#[test]
fn autofill_after_an_unlock_asks_what_is_waiting() {
    let v = core_vectors();
    let email = v["account"]["salt"].as_str().unwrap().to_owned();
    let password = v["account"]["password"].as_str().unwrap().to_owned();
    let account = v["account"]["pbkdf2"].clone();
    // Nothing the first time it's asked (the app's own list), then a
    // request from another device.
    let asked_waiting = std::sync::atomic::AtomicUsize::new(0);
    let open = json!({"id": "r1", "kind": "code", "stage": "waiting",
        "startedAt": "2026-12-23T10:41:00.000000Z", "endsAt": "2026-12-26T10:41:00.000000Z",
        "thisDevice": false, "approved": false, "endsTwoStep": false, "mayCancel": true,
        "device": "Web vault in Firefox", "deviceType": 10, "ipAddress": null,
        "location": null, "organization": null});
    let (url, log) =
        stand_in::stand_in_answering(vec![], &[], move |method, path| match (method, path) {
            ("GET", "/api/keykeeper/recovery/waiting") => {
                let first = asked_waiting.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0;
                let data = if first { json!([]) } else { json!([open]) };
                Some((
                    200,
                    json!({"data": data, "recent": [],
                        "waits": {"code": {"hours": 72, "lowered": null},
                            "secondStep": {"hours": 168, "lowered": null}},
                        "notice": null, "serverDate": "2026-12-23T10:41:00.000000Z",
                        "locationSource": null}),
                ))
            }
            ("POST", "/identity/accounts/prelogin") => Some((200, account["prelogin"].clone())),
            ("POST", "/identity/connect/token") => Some((
                200,
                json!({
                    "access_token": "a.b.c", "expires_in": 3600, "refresh_token": "next",
                    "token_type": "Bearer", "Key": account["protectedUserKey"],
                }),
            )),
            _ => None,
        });
    let network = Recorder::start(Mode::Record);
    let dir = folder("autofill-asks");
    let app = c(dir.to_str().unwrap());
    unsafe {
        answer(pb_open(app.as_ptr(), true));
        let (server, mail, typed) = (c(&url), c(&email), c(&password));
        let signed_in = answer(pb_sign_in(server.as_ptr(), mail.as_ptr(), typed.as_ptr()));
        assert_eq!(signed_in["step"], "done", "{signed_in}");
        let id = c(signed_in["account"].as_str().unwrap());
        let listed = answer(pb_recovery_waiting(id.as_ptr()));
        assert_eq!(listed["data"], json!([]), "{listed}");
        assert_eq!(answer(pb_recovery_waiting_kept(id.as_ptr()))["waiting"], 0);
        // What the app last heard said nothing waited; the server says one
        // does now.
        assert_eq!(
            answer(pb_recovery_waiting_now(id.as_ptr())),
            json!({"ok": true, "waiting": 1, "asked": true})
        );
        assert_eq!(answer(pb_recovery_waiting_kept(id.as_ptr()))["waiting"], 1);
        // Signed out: nothing asked.
        answer(pb_sign_out(id.as_ptr()));
        let gone = answer(pb_recovery_waiting_now(id.as_ptr()));
        assert_ne!(gone["asked"], true, "{gone}");
    }
    drop(network);
    let asked: Vec<String> = log.lock().unwrap().iter().map(|(a, _)| a.clone()).collect();
    let lists = asked
        .iter()
        .filter(|a| a.as_str() == "GET /api/keykeeper/recovery/waiting")
        .count();
    assert_eq!(lists, 2, "{asked:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Autofill's ask after an unlock never holds the core while it waits on the
/// server (the recheck's RA2-1): an unlock's session has no access token
/// yet, so the ask refreshes it first, and with the server slow, another
/// call meanwhile (here every account's items; on Android, the list
/// autofill hands back opens the core first, on its main thread; on the
/// iPhone, a picked login's password) answers at once.
#[test]
fn another_call_does_not_wait_for_autofills_ask() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, Instant};
    let v = core_vectors();
    let email = v["account"]["salt"].as_str().unwrap().to_owned();
    let password = v["account"]["password"].as_str().unwrap().to_owned();
    let account = v["account"]["pbkdf2"].clone();
    let slow = Arc::new(AtomicBool::new(false));
    let slow_server = slow.clone();
    let (url, _log) = stand_in::stand_in_answering(vec![], &[], move |method, path| {
        match (method, path) {
            ("GET", "/api/keykeeper/recovery/waiting") => Some((
                200,
                json!({"data": [], "recent": [],
                    "waits": {"code": {"hours": 72, "lowered": null},
                        "secondStep": {"hours": 168, "lowered": null}},
                    "notice": null, "serverDate": "2026-12-23T10:41:00.000000Z",
                    "locationSource": null}),
            )),
            ("POST", "/identity/accounts/prelogin") => Some((200, account["prelogin"].clone())),
            ("POST", "/identity/connect/token") => {
                // A slow server (a proxy waiting on it) once autofill asks.
                if slow_server.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_secs(6));
                }
                Some((
                    200,
                    json!({
                        "access_token": "a.b.c", "expires_in": 3600, "refresh_token": "next",
                        "token_type": "Bearer", "Key": account["protectedUserKey"],
                    }),
                ))
            }
            _ => None,
        }
    });
    let network = Recorder::start(Mode::Record);
    let dir = folder("autofill-lock");
    let app = c(dir.to_str().unwrap());
    unsafe {
        answer(pb_open(app.as_ptr(), true));
        let (server, mail, typed) = (c(&url), c(&email), c(&password));
        let signed_in = answer(pb_sign_in(server.as_ptr(), mail.as_ptr(), typed.as_ptr()));
        assert_eq!(signed_in["step"], "done", "{signed_in}");
        let id = c(signed_in["account"].as_str().unwrap());
        // Locked, then unlocked as autofill unlocks it.
        answer(pb_lock(id.as_ptr()));
        let unlocked = answer(pb_unlock(id.as_ptr(), typed.as_ptr()));
        assert_eq!(unlocked["ok"], true, "{unlocked}");
        slow.store(true, Ordering::SeqCst);
        let asking_for = id.clone();
        let asking = std::thread::spawn(move || {
            let started = Instant::now();
            let now = answer(pb_recovery_waiting_now(asking_for.as_ptr()));
            (now, started.elapsed())
        });
        std::thread::sleep(Duration::from_millis(500));
        let started = Instant::now();
        let query = c("");
        let listed = answer(pb_list_all(query.as_ptr()));
        let waited = started.elapsed();
        let (now, asked_in) = asking.join().unwrap();
        assert!(listed.as_array().is_some_and(|l| !l.is_empty()), "{listed}");
        assert!(
            waited < Duration::from_secs(2),
            "another call waited {waited:?} for autofill's ask ({now} in {asked_in:?})"
        );
        // The ask itself gives up within its few seconds, counting what
        // the app last heard.
        assert!(asked_in < Duration::from_secs(6), "{now} in {asked_in:?}");
        assert_eq!(now["ok"], true, "{now}");
        // With the server back, the next ask is answered.
        slow.store(false, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(1500));
        let again = answer(pb_recovery_waiting_now(id.as_ptr()));
        assert_eq!(again, json!({"ok": true, "waiting": 0, "asked": true}));
    }
    drop(network);
    let _ = std::fs::remove_dir_all(&dir);
}
