//! A company's policies on this computer, read from the files the real
//! browsers just followed. CI sets them on a fresh Linux runner, has Chrome
//! and Firefox say they turned password saving off (tools/real-browsers/
//! seed.py, `policy`), and sets PB_REAL_POLICIES to the same throwaway
//! folder, where `etc` is a link to the runner's own. Without it this says so
//! and passes.

use std::path::Path;

use passbundle_browsers::{
    find_profiles, saving_on, turn_off_saving, Browser, Home, Platform, TurnOff,
};

#[test]
fn reads_the_policies_real_chrome_and_firefox_follow() {
    let Some(root) = std::env::var_os("PB_REAL_POLICIES") else {
        eprintln!("PB_REAL_POLICIES isn't set; skipping (CI sets real policies for it).");
        return;
    };
    let profiles = find_profiles(&Home::inside(Path::new(&root), Platform::Linux));
    for (browser, folder) in [
        (Browser::Chrome, "/Profile 1"),
        (Browser::Firefox, "/company"),
    ] {
        let profile = profiles
            .iter()
            .find(|p| p.browser == browser && p.id.ends_with(folder))
            .unwrap_or_else(|| panic!("{browser:?}'s profile {folder}"));
        assert_eq!(saving_on(profile), Some(false), "{browser:?}");
        assert_eq!(turn_off_saving(profile), TurnOff::CompanyOff);
    }
}
