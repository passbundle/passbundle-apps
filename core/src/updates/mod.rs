//! Updates from PassBundle's GitHub releases on Windows and Linux (README,
//! "Windows and Linux test releases"), as the Android and Mac apps update
//! themselves: the newest release for this platform, when it's newer than
//! this copy, offered in Settings (app/lib/updates.dart). On a click it's
//! downloaded over HTTPS, only from this repository's releases, and checked:
//! its manifest's composite ML-DSA-87 and ECDSA P-384 signature with a key
//! compiled in here ([`PINNED_KEYS`]; the meta repo's DESIGN.md, "Desktop
//! updates" and "Quantum-safe encryption", "Signatures"), then
//! everything the manifest says ([`manifest::read`]), then the file's size
//! and SHA-256 as it downloads, then what it unpacks to. Then the app quits
//! and `passbundle-update` puts it in place, opens it, and puts the old
//! version back if it doesn't start ([`swap`]).
//!
//! It contacts api.github.com, and github.com for the files (which GitHub
//! hands to objects.githubusercontent.com or
//! release-assets.githubusercontent.com), and no other host, only to check
//! or download: when the person clicks "Check for updates" or "Update", and
//! at most once a day as the app opens, if the person leaves that on and the
//! copy is a release's. Where it can't replace itself (a folder only an
//! administrator can change, as a system-wide install or a package's), it
//! only says there's a new version: for a .deb, an .rpm, or a Flatpak, with
//! that package manager's way to update it ([`package`]).

pub mod access;
pub mod bundle;
pub mod fetch;
pub mod manifest;
pub mod package;
pub mod process;
pub mod swap;
pub mod unpack;

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use bundle::Installed;
use fetch::{FetchError, Hosts};
use manifest::{Expect, Refused, Release};

/// The composite public keys (RFC 10073's ML-DSA-87 and ECDSA P-384, in
/// standard base64) whose signature a release's manifest must have, in
/// `manifest.json.csig`: the composite test release key, whose private half
/// is the repository's `PASSBUNDLE_DESKTOP_UPDATE_COMPOSITE_KEY` secret
/// (and the owner's copy). More than one only while a key is being rotated
/// in (DESIGN.md, "Desktop updates"). The release workflows sign only with
/// a key listed here (`UPDATE_COMPOSITE_PUBLIC_KEY` in windows-release.yml
/// and linux-release.yml; CI checks they agree).
///
/// EMPTY until the owner makes the key (the meta repo's
/// tools/release-signing/make-key.sh, docs/cli.md): a build with no key
/// takes no release, and the release workflows publish none. Never a test
/// key of the vectors' (tests/desktop_update.rs checks).
pub const PINNED_KEYS: &[&str] = &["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"];

/// [`PINNED_KEYS`]' bytes. A key that isn't one is a build's mistake: CI's
/// tests read every one.
pub fn pinned_keys() -> Vec<Vec<u8>> {
    PINNED_KEYS
        .iter()
        .filter_map(|key| base64::engine::general_purpose::STANDARD.decode(key).ok())
        .collect()
}

const REPO: &str = "passbundle/passbundle-apps";

/// The most the list of releases may be.
const MAX_LIST_BYTES: u64 = 4 << 20;

const DAY_SECONDS: f64 = 24.0 * 60.0 * 60.0;

/// `windows` or `linux`, as the release tags name them.
pub fn os() -> Option<&'static str> {
    if cfg!(windows) {
        Some("windows")
    } else if cfg!(target_os = "linux") {
        Some("linux")
    } else {
        None
    }
}

/// This build's platform, as the releases' files name it.
pub fn platform() -> Option<&'static str> {
    if cfg!(all(windows, target_arch = "x86_64")) {
        Some("windows-x64")
    } else if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        Some("linux-x64")
    } else if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
        Some("linux-arm64")
    } else {
        None
    }
}

/// Where releases are: GitHub's list of this repository's releases, and
/// its releases' files.
#[derive(Debug, Clone)]
pub struct Source {
    pub list: String,
    pub downloads: String,
    pub api_hosts: Hosts,
    pub download_hosts: Hosts,
}

impl Source {
    pub fn github() -> Source {
        Source {
            list: format!("https://api.github.com/repos/{REPO}/releases?per_page=100"),
            downloads: format!("https://github.com/{REPO}/releases/download/"),
            api_hosts: fetch::API,
            download_hosts: fetch::DOWNLOADS,
        }
    }

    /// A stand-in for GitHub on this computer, at `base`
    /// (`http://127.0.0.1:<port>`), with GitHub's paths.
    pub fn test(base: &str) -> Source {
        let base = base.trim_end_matches('/');
        Source {
            list: format!("{base}/repos/{REPO}/releases?per_page=100"),
            downloads: format!("{base}/{REPO}/releases/download/"),
            api_hosts: fetch::TEST,
            download_hosts: fetch::TEST,
        }
    }

    /// Exactly the file `name` on the release tagged `tag`.
    fn asset(&self, tag: &str, name: &str) -> Option<String> {
        (manifest::is_plain(tag) && manifest::is_plain(name))
            .then(|| format!("{}{tag}/{name}", self.downloads))
    }
}

/// Everything the updater goes by.
#[derive(Debug, Clone)]
pub struct Context {
    pub source: Source,
    /// Composite public keys' bytes ([`pinned_keys`]).
    pub keys: Vec<Vec<u8>>,
    pub installed: Installed,
    /// Where PassBundle keeps the vault, and the updater its settings.
    pub data_dir: PathBuf,
    pub os: &'static str,
    pub platform: &'static str,
    /// Running as an administrator doesn't stop it, and a folder
    /// Administrators own counts as this person's: only in builds with test
    /// hooks, on CI's Windows machines, which run everything elevated.
    pub trust_admin: bool,
}

impl Context {
    /// The running app's, on Windows and Linux; None elsewhere. Builds with
    /// test hooks (never a release) take PB_UPDATE_SOURCE (a stand-in for
    /// GitHub on this computer), PB_UPDATE_KEY (a composite public key, in
    /// standard base64), and
    /// PB_UPDATE_ELEVATED_OK=1 (`trust_admin`) from their environment, for
    /// tools/desktop-update-test.sh.
    pub fn for_this_app() -> Option<Context> {
        let (os, platform) = (os()?, platform()?);
        let program = std::env::current_exe().ok()?;
        #[allow(unused_mut)]
        let mut source = Source::github();
        #[allow(unused_mut)]
        let mut keys = pinned_keys();
        #[cfg(feature = "test-hooks")]
        let trust_admin = std::env::var("PB_UPDATE_ELEVATED_OK").as_deref() == Ok("1");
        #[cfg(not(feature = "test-hooks"))]
        let trust_admin = false;
        #[cfg(feature = "test-hooks")]
        {
            if let Some(base) = std::env::var("PB_UPDATE_SOURCE")
                .ok()
                .filter(|s| !s.is_empty())
            {
                source = Source::test(&base);
            }
            if let Some(key) = std::env::var("PB_UPDATE_KEY").ok().and_then(|k| {
                base64::engine::general_purpose::STANDARD
                    .decode(k.trim())
                    .ok()
            }) {
                keys = vec![key];
            }
        }
        Some(Context {
            source,
            keys,
            installed: Installed::at(&program),
            data_dir: crate::store::Store::default_dir(),
            os,
            platform,
            trust_admin,
        })
    }

    fn work_dir(&self) -> PathBuf {
        bundle::work_dir(&self.installed.dir)
    }

    fn running_version(&self) -> Option<&str> {
        self.installed
            .release_for(self.platform)
            .map(|r| r.version.as_str())
    }
}

/// An update the last check found.
#[derive(Debug, Clone)]
struct Offer {
    release: Release,
    url: String,
}

static OFFER: Mutex<Option<Offer>> = Mutex::new(None);
static BUSY: AtomicBool = AtomicBool::new(false);
/// How far a download is, 0 to 100; -1 when there's none.
static PROGRESS: AtomicI32 = AtomicI32::new(-1);
/// What the last update that didn't happen said, once heard.
static FAILED: Mutex<Option<swap::Failed>> = Mutex::new(None);

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The updater's own settings, next to the vault.
#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
struct Prefs {
    #[serde(default = "yes")]
    auto: bool,
    #[serde(default, rename = "lastCheck")]
    last_check: f64,
}

fn yes() -> bool {
    true
}

fn prefs_path(ctx: &Context) -> PathBuf {
    ctx.data_dir.join("updates.json")
}

fn read_prefs(ctx: &Context) -> Prefs {
    fs::read(prefs_path(ctx))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or(Prefs {
            auto: true,
            last_check: 0.0,
        })
}

fn write_prefs(ctx: &Context, prefs: &Prefs) {
    let _ = fs::create_dir_all(&ctx.data_dir);
    let path = prefs_path(ctx);
    let partial = path.with_extension("json.partial");
    if let Ok(text) = serde_json::to_string(prefs) {
        if fs::write(&partial, text).is_ok() {
            let _ = fs::rename(&partial, &path);
        }
    }
}

fn now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

fn fail(error: impl Into<String>) -> Value {
    json!({ "ok": false, "error": error.into() })
}

/// Why this copy can't update itself (the person is told there's a new
/// version, and how to get it), or None.
fn install_note(ctx: &Context) -> Option<String> {
    bundle::why_not(&ctx.installed, ctx.platform, &ctx.data_dir, ctx.trust_admin)
}

/// The work folder, if it's one this updater made (`access::is_private`):
/// anything else there is no one's to trust, and is never read or written.
fn own_work_dir(ctx: &Context) -> Option<PathBuf> {
    let work = ctx.work_dir();
    access::is_private(&work).then_some(work)
}

/// The last update that didn't happen, from its work folder or as heard.
fn failed_note(ctx: &Context) -> Option<swap::Failed> {
    let mut kept = lock(&FAILED);
    if kept.is_none() {
        *kept = own_work_dir(ctx)
            .and_then(|work| access::read_file(&work.join(swap::FAILED), 64 << 10))
            .and_then(|b| serde_json::from_slice(&b).ok());
    }
    kept.clone()
}

/// Who keeps a copy the organization installed up to date, as Settings
/// says it ("Updates come from your organization.").
const ORGANIZATION: &str = "your organization";

/// This copy's version (a release's, or none), whether it checks once a
/// day, that updating restarts it, who keeps it up to date when that isn't
/// the app (`store`: the organization, for a copy installed beside the
/// desktop agent), why it can't update itself if it can't (`installNote`),
/// and the last update that didn't happen (`failed`).
pub fn status(ctx: &Context) -> Value {
    let mut answer = json!({
        "version": ctx.running_version(),
        "auto": read_prefs(ctx).auto,
        "restarts": true,
        "store": bundle::updated_by_organization(&ctx.installed.dir).then_some(ORGANIZATION),
    });
    if let Some(note) = install_note(ctx) {
        answer["installNote"] = json!(note);
    }
    if let Some(failed) = failed_note(ctx) {
        answer["failed"] = json!({ "version": failed.version, "reason": failed.reason });
    }
    answer
}

pub fn set_auto(ctx: &Context, on: bool) {
    let mut prefs = read_prefs(ctx);
    prefs.auto = on;
    write_prefs(ctx, &prefs);
}

/// How far the download is: `{percent}`, null when there's none.
pub fn progress() -> Value {
    let percent = PROGRESS.load(Ordering::SeqCst);
    json!({ "percent": (percent >= 0).then_some(percent) })
}

/// Looks for a newer release (slow): `{ok, available, version, notes}`, or
/// `{ok: false, error}`. `quiet` is the check as the app opens, at most
/// once a day, and only for a release's copy with the daily check on:
/// otherwise `{ok, available: false, skipped: true}`, as always for a copy
/// the organization keeps up to date.
pub fn check(ctx: &Context, quiet: bool) -> Value {
    let skipped = json!({ "ok": true, "available": false, "skipped": true });
    // The agent's update task, or the RMM, updates it: never GitHub's.
    if bundle::updated_by_organization(&ctx.installed.dir) {
        return skipped;
    }
    let mut prefs = read_prefs(ctx);
    let time = now();
    if quiet {
        if ctx.running_version().is_none() || !prefs.auto {
            return skipped;
        }
        if time >= prefs.last_check && time - prefs.last_check < DAY_SECONDS {
            return skipped;
        }
    }
    prefs.last_check = time;
    write_prefs(ctx, &prefs);
    *lock(&OFFER) = None;
    match newer(ctx) {
        Ok(None) => json!({ "ok": true, "available": false }),
        Ok(Some(offer)) => {
            let answer = json!({
                "ok": true,
                "available": true,
                "version": offer.release.version.to_string(),
                "notes": manifest::changes(&offer.release.notes, 4000),
            });
            *lock(&OFFER) = Some(offer);
            answer
        }
        Err(error) => fail(error),
    }
}

fn network(e: FetchError) -> String {
    match e {
        FetchError::Refused(_) => {
            "PassBundle's releases sent it somewhere else, so it didn't check.".into()
        }
        FetchError::Proxy(said) => said,
        _ => "Couldn't check for updates. Check your connection and try again.".into(),
    }
}

/// How many of the newest releases a check tries, newest first.
const CANDIDATES: usize = 10;

/// Why a release wasn't taken: something about it (tried no further), or
/// the network (no use trying others now).
enum Skip {
    Refused(String),
    Network(String),
}

/// The newest release for this platform that's newer than this copy and
/// whose manifest is signed and says what this copy needs. Releases are
/// tried newest first, at most [`CANDIDATES`]: one that doesn't check out
/// (a release someone with access to GitHub made up, say) can't keep the
/// real ones behind it from being offered.
fn newer(ctx: &Context) -> Result<Option<Offer>, String> {
    let list = fetch::get_bytes(&ctx.source.list, &ctx.source.api_hosts, MAX_LIST_BYTES, 60)
        .map_err(network)?;
    let list: Vec<Value> = serde_json::from_slice(&list)
        .map_err(|_| "GitHub's answer about PassBundle's releases can't be read.".to_owned())?;
    let shipped: Vec<&Value> = list
        .iter()
        .filter(|r| r["draft"] != true && r["prerelease"] != true)
        .collect();
    let running_build = ctx.installed.build(ctx.platform);
    let mut candidates: Vec<(&str, manifest::Version, &Value)> = shipped
        .iter()
        .filter_map(|r| {
            let tag = r["tag_name"].as_str()?;
            let version = manifest::version_of(tag, ctx.os)?;
            (version.build > running_build).then_some((tag, version, *r))
        })
        .collect();
    candidates.sort_by_key(|c| std::cmp::Reverse(c.1.build));
    let mut refused = None;
    for (tag, version, release) in candidates.into_iter().take(CANDIDATES) {
        match offer_for(ctx, release, tag, version, running_build) {
            Ok(Some(offer)) => return Ok(Some(offer)),
            Ok(None) => {}
            Err(Skip::Refused(why)) => {
                refused.get_or_insert(why);
            }
            Err(Skip::Network(why)) => return Err(why),
        }
    }
    refused.map_or(Ok(None), Err)
}

/// The release tagged `tag` (the list's `release`), if its manifest checks
/// out for this copy.
fn offer_for(
    ctx: &Context,
    release: &Value,
    tag: &str,
    version: manifest::Version,
    running_build: u32,
) -> Result<Option<Offer>, Skip> {
    let assets = release["assets"].as_array().cloned().unwrap_or_default();
    // Exactly these files, on this release.
    let asset = |name: &str| -> Option<(&Value, String)> {
        let url = ctx.source.asset(tag, name)?;
        assets
            .iter()
            .find(|a| a["name"] == name && a["browser_download_url"] == url.as_str())
            .map(|a| (a, url))
    };
    let (Some((_, manifest_url)), Some((_, signature_url))) =
        (asset("manifest.json"), asset(manifest::SIGNATURE_FILE))
    else {
        return Err(Skip::Refused(format!(
            "PassBundle {version} has no signed manifest, so it can't be installed from here."
        )));
    };
    let get = |url: &str, max| {
        fetch::get_bytes(url, &ctx.source.download_hosts, max, 60).map_err(|e| match e {
            // Nothing there, or somewhere it may not go: about this release.
            FetchError::NotFound | FetchError::Refused(_) | FetchError::TooLong => {
                Skip::Refused(format!(
                    "PassBundle {version}'s manifest can't be read, so it can't be installed from here."
                ))
            }
            e => Skip::Network(network(e)),
        })
    };
    let manifest_bytes = get(&manifest_url, manifest::MAX_MANIFEST_BYTES)?;
    let signature = get(&signature_url, manifest::MAX_SIGNATURE_BYTES)?;
    let expect = Expect {
        tag,
        os: ctx.os,
        platform: ctx.platform,
        running_build,
    };
    let release = match manifest::read(&manifest_bytes, &signature, &ctx.keys, &expect) {
        Ok(release) => release,
        Err(Refused::NotNewer { .. }) => return Ok(None),
        Err(refused) => {
            return Err(Skip::Refused(format!(
                "PassBundle {version} can't be installed from here: {refused}."
            )))
        }
    };
    let Some((file, url)) = asset(&release.file.name) else {
        return Err(Skip::Refused(format!(
            "PassBundle {version}'s files aren't on PassBundle's releases, so it can't be installed from here."
        )));
    };
    // What GitHub says of the file, where it says it, agrees.
    let size = file["size"].as_u64().unwrap_or(0);
    let digest = file["digest"]
        .as_str()
        .and_then(|d| d.strip_prefix("sha256:"))
        .and_then(manifest::sha256_of);
    if (size > 0 && size != release.file.size) || digest.is_some_and(|d| d != release.file.sha256) {
        return Err(Skip::Refused(format!(
            "PassBundle {version}'s file isn't the one its manifest names, so it can't be installed from here."
        )));
    }
    Ok(Some(Offer { release, url }))
}

/// Downloads the update the last check found, checks it, unpacks it next
/// to this copy, and starts `passbundle-update` to put it in place once the
/// app quits (slow): `{ok, restart}`, after which the app quits; or `{ok:
/// false, error}`.
pub fn install(ctx: &Context) -> Value {
    if BUSY.swap(true, Ordering::SeqCst) {
        return fail("The update is already downloading.");
    }
    let answer = match lock(&OFFER).clone() {
        None => fail("Check for updates first."),
        Some(offer) => match prepare(ctx, &offer) {
            Ok(()) => json!({ "ok": true, "restart": true }),
            Err(error) => fail(error),
        },
    };
    PROGRESS.store(-1, Ordering::SeqCst);
    BUSY.store(false, Ordering::SeqCst);
    answer
}

fn prepare(ctx: &Context, offer: &Offer) -> Result<(), String> {
    if let Some(note) = install_note(ctx) {
        return Err(note);
    }
    let install = &ctx.installed.dir;
    let me = std::process::id();
    let others = process::under(install)
        .into_iter()
        .filter(|p| p.pid != me && !swap::is_agent(&p.program))
        .count();
    if others > 0 {
        return Err("PassBundle is open in another window. Close it, then update.".into());
    }
    let work = ctx.work_dir();
    if fs::symlink_metadata(&work).is_ok() {
        // Only ever a folder this updater made, left behind: never anything
        // else (it isn't PassBundle's to remove, and could be a trap).
        if !access::is_private(&work) {
            return Err(format!(
                "Something that isn't PassBundle's is where it puts an update together ({}), so it won't update until that's gone.",
                work.display()
            ));
        }
        if helper_at_work(&work) {
            return Err("An update is already being put in place.".into());
        }
        swap::remove(&work, Duration::from_secs(10));
    }
    let release = &offer.release;
    let size = release.file.size;
    let limits = unpack::limits(size);
    if free_space(install.parent().unwrap_or(install))
        .is_some_and(|free| free < size + limits.bytes.min(size * 4) + (64 << 20))
    {
        return Err("There isn't enough space on this computer for the update.".into());
    }
    access::make_private_dir(&work).map_err(|_| "Couldn't make room for the update.".to_owned())?;
    // Whatever goes wrong from here, nothing of it stays.
    let mut cleanup = Cleanup(Some(work.clone()));

    // The download, hashed as it's written, never more than the manifest says.
    let archive = work.join("download");
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&archive)
        .map_err(|_| "Couldn't keep the download.".to_owned())?;
    let mut hasher = Sha256::new();
    let mut read: u64 = 0;
    PROGRESS.store(0, Ordering::SeqCst);
    let fetched = fetch::get(
        &offer.url,
        &ctx.source.download_hosts,
        size,
        15 * 60,
        |_| {},
        |chunk| {
            hasher.update(chunk);
            file.write_all(chunk)?;
            read += chunk.len() as u64;
            PROGRESS.store((99 * read / size.max(1)) as i32, Ordering::SeqCst);
            Ok(())
        },
    );
    match fetched {
        Ok(()) => {}
        Err(FetchError::TooLong) => {
            return Err(
                "The download is larger than its release says, so it wasn't installed.".into(),
            )
        }
        Err(FetchError::TooSlow) => {
            return Err("The download took too long, so it stopped. Try again later.".into())
        }
        Err(FetchError::NotFound) => {
            return Err("Couldn't download the update: its file isn't there.".into())
        }
        Err(FetchError::Proxy(said)) => return Err(said),
        Err(_) => {
            return Err("Couldn't download the update. Check your connection and try again.".into())
        }
    }
    file.sync_all()
        .map_err(|_| "Couldn't keep the download.".to_owned())?;
    drop(file);
    if read != size || hasher.finalize().as_slice() != release.file.sha256 {
        return Err("The download didn't match the release, so it wasn't installed.".into());
    }
    PROGRESS.store(100, Ordering::SeqCst);

    // Unpacked, and checked again.
    let new = work.join(swap::NEW);
    fs::create_dir(&new).map_err(|_| "Couldn't make room for the update.".to_owned())?;
    let unpacked = if release.file.name.ends_with(".zip") {
        unpack::zip(&archive, &new, limits)
    } else {
        unpack::tar_gz(&archive, &new, limits)
    };
    let _ = fs::remove_file(&archive);
    unpacked.map_err(|e| match e {
        unpack::UnpackError::Write(_) => {
            "There isn't enough space on this computer for the update.".to_owned()
        }
        e => format!("The download can't be installed: {e}."),
    })?;
    let staged = new.join(unpack::TOP);
    let version = release.version.to_string();
    if let Some(problem) = bundle::check_staged(&staged, &version, ctx.platform) {
        return Err(problem);
    }

    // The updater that puts it in place: this copy's own, run from outside
    // the folder it replaces.
    let helper = work.join(swap::helper_name());
    fs::copy(install.join(swap::helper_name()), &helper).map_err(|_| {
        format!("This copy of PassBundle is missing its updater, so it can't update itself. Download PassBundle {version} from GitHub instead.")
    })?;
    let state = swap::State {
        install: install.clone(),
        program: bundle::program_name().to_owned(),
        from: ctx.running_version().unwrap_or("0.0.0").to_owned(),
        to: version,
        app: me,
    };
    access::write_file(
        &work.join(swap::STATE),
        &serde_json::to_vec(&state).expect("a state is JSON"),
    )
    .map_err(|_| "Couldn't make room for the update.".to_owned())?;
    process::let_next_come_forward();
    let parent = install.parent().unwrap_or(install);
    process::spawn_detached(&helper, &["finish".as_ref(), work.as_os_str()], parent)
        .map_err(|_| "Couldn't start putting the update in place.".to_owned())?;
    cleanup.0 = None;
    Ok(())
}

/// Removes a work folder when dropped, unless it's been kept.
struct Cleanup(Option<PathBuf>);

impl Drop for Cleanup {
    fn drop(&mut self) {
        if let Some(dir) = self.0.take() {
            swap::remove(&dir, Duration::from_secs(10));
        }
    }
}

/// Whether a `passbundle-update` is still at work in `work`.
fn helper_at_work(work: &Path) -> bool {
    access::read_file(&work.join(swap::HELPER), 64)
        .and_then(|pid| String::from_utf8_lossy(&pid).trim().parse::<u32>().ok())
        .is_some_and(process::alive)
        && !work.join(swap::DONE).exists()
}

/// The space free for this user on the disk `dir` is on, where the OS says.
fn free_space(dir: &Path) -> Option<u64> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let path = std::ffi::CString::new(dir.as_os_str().as_bytes()).ok()?;
        let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statvfs(path.as_ptr(), &mut stat) } != 0 {
            return None;
        }
        #[allow(clippy::unnecessary_cast)]
        Some(stat.f_bavail as u64 * stat.f_frsize as u64)
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        let wide: Vec<u16> = dir.as_os_str().encode_wide().chain([0]).collect();
        let mut free: u64 = 0;
        let ok = unsafe {
            windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW(
                wide.as_ptr(),
                &mut free,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        (ok != 0).then_some(free)
    }
}

/// The app has drawn its first frame: tells a `passbundle-update` waiting
/// for it that it started, and, once that has finished, removes the work
/// folder (the old version, and the updater's copy). `{updated}` when this
/// is a new version just put in place; `{failed: {version, reason}}` when an
/// update didn't happen.
pub fn started(ctx: &Context) -> Value {
    // Nothing going on, or something there that isn't this updater's.
    let Some(work) = own_work_dir(ctx) else {
        return json!({});
    };
    let state: Option<swap::State> = access::read_file(&work.join(swap::STATE), 64 << 10)
        .and_then(|b| serde_json::from_slice(&b).ok());
    let failed = failed_note(ctx);
    let _ = access::write_file(
        &work.join(swap::STARTED),
        std::process::id().to_string().as_bytes(),
    );
    std::thread::spawn(move || {
        // The updater sees this, finishes, and says so; or isn't there.
        for _ in 0..240 {
            if work.join(swap::DONE).exists() || !helper_at_work(&work) {
                // On Windows, until its program has quite ended.
                std::thread::sleep(Duration::from_millis(500));
                swap::remove(&work, Duration::from_secs(30));
                return;
            }
            std::thread::sleep(Duration::from_millis(500));
        }
    });
    let mut answer = json!({});
    if let Some(failed) = failed {
        answer["failed"] = json!({ "version": failed.version, "reason": failed.reason });
    } else if let Some(state) = state {
        if ctx.running_version() == Some(state.to.as_str()) {
            answer["updated"] = json!(state.to);
        }
    }
    // Builds with test hooks (never a release) note it next to the vault,
    // for tools/desktop-update-test.sh to read.
    #[cfg(feature = "test-hooks")]
    if let Ok(mut log) = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(ctx.data_dir.join("update-test.log"))
    {
        let _ = writeln!(log, "{answer}");
    }
    answer
}

#[cfg(test)]
mod tests;
