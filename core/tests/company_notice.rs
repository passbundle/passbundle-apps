//! Saying plainly what's the company's (src/company_notice.rs; the meta
//! repo's DESIGN.md, "Work and personal", "Saying plainly what's the
//! company's"), on the vectors' sample vault kept on this device: with
//! Contoso's "Remove individual vault" on, the first unlock after joining
//! says that Contoso's admins (and its MSP's staff, for an MSP's client) can
//! see everything in the work account, once, and "OK" is remembered for
//! this account and organization across a restart; the person's own folder
//! has the same line at its top. Nothing without the policy, nothing while
//! locked, and only on their own folder.

use passbundle_core::company_notice;
use serde_json::{json, Value};

#[path = "support/stand_in.rs"]
mod stand_in;
use stand_in::{Sample, IT, ORG};

const SERVER: &str = "https://vault.example.test";

const OWN: &str = "Admins at Contoso can see everything in this work account, your own folder included. Keep personal passwords in a personal account, which Contoso can never see.";
const MSP: &str = "Admins at Contoso and staff at Fabrikam IT can see everything in this work account, your own folder included. Keep personal passwords in a personal account, which neither can ever see.";

/// The sample, with Contoso's "Remove individual vault" on or off, its
/// MSP's name as the server sends it, and IT the person's own folder there
/// or not.
fn sample(policy: bool, msp: Value, own: bool) -> Sample {
    Sample::new(SERVER, &[], move |sync| {
        sync["profile"]["organizations"][0]["type"] = 2.into();
        sync["profile"]["organizations"][0]["keykeeperMspName"] = msp;
        sync["policies"] = json!([{ "organizationId": ORG, "type": 5, "enabled": policy }]);
        if own {
            sync["collections"][0]["type"] = 1.into();
            sync["collections"][0]["defaultUserCollectionEmail"] = Value::Null;
        }
    })
}

#[test]
fn the_first_unlock_after_joining_says_it_once_and_ok_is_remembered_across_a_restart() {
    let kept = sample(true, Value::Null, true);
    let mut app = kept.unlocked();
    let notice = app.company_notice().unwrap();
    assert_eq!(notice.organization_id, ORG);
    assert_eq!(notice.words, OWN);
    // Asked again before OK: still there.
    assert_eq!(app.company_notice().unwrap().words, OWN);
    app.company_notice_shown(ORG).unwrap();
    assert_eq!(app.company_notice(), None);
    // Opened again, as after a restart: remembered on this device.
    let again = kept.unlocked();
    assert_eq!(again.company_notice(), None);
    // Locked: nothing.
    let mut locked = kept.unlocked();
    locked.lock();
    assert_eq!(locked.company_notice(), None);
}

#[test]
fn an_msps_client_names_the_msp_and_without_the_policy_nothing_is_said() {
    let client = sample(true, json!("Fabrikam IT"), true);
    assert_eq!(client.unlocked().company_notice().unwrap().words, MSP);
    // An empty name, or one that isn't text: the organization's own words.
    let blank = sample(true, json!(" "), true);
    assert_eq!(blank.unlocked().company_notice().unwrap().words, OWN);
    let odd = sample(true, json!(7), true);
    assert_eq!(odd.unlocked().company_notice().unwrap().words, OWN);
    // Without "Remove individual vault": nothing, and no line.
    let free = sample(false, json!("Fabrikam IT"), true);
    let app = free.unlocked();
    assert_eq!(app.company_notice(), None);
    assert_eq!(company_notice::folder_line(app.vault().unwrap(), IT), None);
}

#[test]
fn the_line_is_at_the_top_of_the_persons_own_folder_only() {
    let mine = sample(true, json!("Fabrikam IT"), true);
    let app = mine.unlocked();
    let vault = app.vault().unwrap();
    assert_eq!(company_notice::folder_line(vault, IT).as_deref(), Some(MSP));
    assert_eq!(company_notice::folder_line(vault, "another-folder"), None);
    // IT as any other shared folder: no line.
    let shared = sample(true, Value::Null, false);
    let app = shared.unlocked();
    assert_eq!(company_notice::folder_line(app.vault().unwrap(), IT), None);
    // The notice is about the work account, own folder or not.
    assert_eq!(app.company_notice().unwrap().words, OWN);
}
