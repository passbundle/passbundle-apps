//! A local vault's website icons (the meta repo's DESIGN.md, "Website icons
//! for a local vault, and icons people pick (D44)"): its own setting, kept
//! in its folder beside its lock choices (`site-icons.json`), and what each
//! site answered, kept inside its body as `icons`, a type 2 string under the
//! user key, so it's encrypted twice like every value, goes into backups,
//! and a new master password encrypts it again with the rest. Each site is
//! asked again only after a month (site_icons.rs).
//!
//! Nothing here fetches: the bridge asks which sites are due
//! (`sites_due`), asks them without the vault (site_icons.rs, `fetch_all`),
//! and hands back what they answered (`keep_site_icons`), which is saved in
//! one save.

use super::{may_change, LocalError, LocalVault, Open};
use crate::crypto::{EncString, SymmetricKey};
use crate::local::edit::Change;
use crate::local::{json, Body, Choice};
use crate::site_icons::{self, Cache, Fetched, Site};

/// A vault's own website icon setting.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum IconSetting {
    /// The device's setting (`store::LocalIcons`), which is off at first.
    #[default]
    Device,
    On,
    Off,
}

impl IconSetting {
    pub fn name(self) -> &'static str {
        match self {
            IconSetting::Device => "device",
            IconSetting::On => "on",
            IconSetting::Off => "off",
        }
    }

    pub fn parse(name: &str) -> Option<IconSetting> {
        match name {
            "device" => Some(IconSetting::Device),
            "on" => Some(IconSetting::On),
            "off" => Some(IconSetting::Off),
            _ => None,
        }
    }

    /// Whether icons are on for the vault, where the device's setting is
    /// `device`.
    pub fn on(self, device: bool) -> bool {
        match self {
            IconSetting::Device => device,
            IconSetting::On => true,
            IconSetting::Off => false,
        }
    }
}

/// The icons a body keeps: its `icons` member opened with the user key, or
/// none, for a body without it or one that doesn't open.
fn kept_in(body: &Body, key: &SymmetricKey) -> Cache {
    let mut stored = None;
    json::each_field(body.text(), |name, value| {
        if name == "icons" {
            stored = json::string(value);
        }
        true
    });
    stored
        .and_then(|text| EncString::parse(&text).ok())
        .and_then(|encrypted| encrypted.decrypt_string(key).ok())
        .map(|text| Cache::parse(&text))
        .unwrap_or_default()
}

impl Open {
    /// What its body keeps, opened once and held until the body changes.
    fn site_icons(&mut self) -> &Cache {
        self.icons
            .get_or_insert_with(|| kept_in(&self.body, self.kept.vault().user_key()))
    }
}

impl LocalVault {
    /// Its own setting: the device's until the person chooses.
    pub fn icon_setting(&self) -> IconSetting {
        self.local
            .read_choice(&self.id, Choice::SiteIcons)
            .and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok())
            .and_then(|v| v["siteIcons"].as_str().and_then(IconSetting::parse))
            .unwrap_or_default()
    }

    /// Chooses its setting. It's how the app behaves for this vault, not
    /// what's in it, so it changes where local vaults are read-only too.
    pub fn set_icon_setting(&self, setting: IconSetting) -> Result<(), LocalError> {
        let text = serde_json::json!({ "siteIcons": setting.name() }).to_string();
        self.local
            .write_choice(&self.id, Choice::SiteIcons, &text)
            .map_err(LocalError::from)
    }

    /// A host's kept icon, a PNG, while it's open: none for a site that had
    /// none or hasn't been asked. Never fetches.
    pub fn kept_site_icon(&mut self, host: &str) -> Option<Vec<u8>> {
        let open = self.open.as_mut()?;
        open.site_icons().sites.get(host)?.png.clone()
    }

    /// What a refresh asks: which opening this is, and the sites that are
    /// due as of `now` (site_icons.rs, `Cache::due`). None while it's
    /// locked, or while this device doesn't let local vaults change, since
    /// nothing fetched then could be kept.
    pub fn sites_due(&mut self, now: u64) -> Option<(u64, Vec<Site>)> {
        may_change(true).ok()?;
        let opening = self.openings;
        let open = self.open.as_mut()?;
        let sites = site_icons::sites(&open.vault.items, site_icons::test_hooks::here());
        let cache = open.site_icons();
        let due = sites
            .into_iter()
            .filter(|site| cache.due(&site.host, now))
            .collect();
        Some((opening, due))
    }

    /// Keeps what sites answered for `opening` (`sites_due`), as of `now`,
    /// in one save, and gives how many it kept. Nothing is saved when
    /// nothing changed, or when the vault was locked or opened again since.
    /// Hosts no login has anymore go, and past the limits the oldest.
    pub fn keep_site_icons(
        &mut self,
        opening: u64,
        found: Vec<(String, Fetched)>,
        now: u64,
    ) -> Result<usize, LocalError> {
        if opening != self.openings {
            return Ok(0);
        }
        let open = self.open.as_mut().ok_or(LocalError::Locked)?;
        let mut cache = open.site_icons().clone();
        let mut kept = 0;
        for (host, fetched) in found {
            if cache.put(&host, fetched, now) {
                kept += 1;
            }
        }
        if kept == 0 {
            return Ok(0);
        }
        let sites = site_icons::sites(&open.vault.items, site_icons::test_hooks::here());
        let hosts: Vec<&str> = sites.iter().map(|site| site.host.as_str()).collect();
        cache.trimmed(&hosts);
        let encrypted = open
            .kept
            .vault()
            .user_key()
            .encrypt_str(&cache.text())
            .to_string();
        let change = Change {
            icons: Some(serde_json::Value::from(encrypted).to_string()),
            ..Change::default()
        };
        self.commit(&change)?;
        // The save forgot what the body held, which is this.
        if let Some(open) = self.open.as_mut() {
            open.icons = Some(cache);
        }
        Ok(kept)
    }
}
