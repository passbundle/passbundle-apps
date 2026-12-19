"""Real Chrome and Firefox, saving made-up passwords (fakes.json) in profiles
in a throwaway home folder, for the import's test against real browsers
(browsers/tests/real_browsers.rs). CI only, on a fresh Linux runner: it never
looks at anyone's own profiles.

    seed.py <root> fakes.json seed     # makes <root>/home and fills it
    seed.py <root> fakes.json check    # after the import turned saving off
    seed.py <root> fakes.json policy   # under a company's policies

Both browsers are whichever the runner has, so they change under this. Each
script asks the browser for what its own pages use, and a failure names the
browser's version and what it didn't have; the fix then is to look at how
that browser's own page does it now:

- Chrome saves through its password manager page's API
  (chrome://password-manager, chrome.passwordsPrivate), with its basic store
  (no keyring), as a Linux desktop without one has it, and its settings page
  reads its switches (chrome.settingsPrivate).
- Firefox saves through its login manager (Services.logins), and one profile
  gets a Primary Password the way Firefox's own dialog for it sets one
  (chrome://mozapps/content/preferences/changemp.js: the internal key
  token's changePassword), through Firefox's privileged scripts (Marionette's
  chrome context).

Firefox under automation sets preferences of its own for tests, password
saving turned off among them, so it starts here without those
(remote.prefs.recommended): the saving this reads is the profile's own.
`seed` ends with each browser saying its saving is on, so that `check`
finding it off is the import's doing.

Chrome keeps two copies of a synced setting: this computer's and the
signed-in account's. Nobody is signed in here, ever. Instead `seed` writes
profiles with both copies, as Chrome's source has them in the file
(CHROME_COPIES), and has Chrome say which it goes by; the test then has to
read the same, and `check` sees what Chrome says afterwards. chromedriver
starts Chrome without its sync (--disable-sync, given here too), so nothing
syncs, and nothing clears the copy of an account that isn't there. And
Firefox says here that it still syncs the two settings the import leaves
alone in a profile that syncs its settings.

`policy` runs last, once CI has put a company's policies where the real
browsers read them on this fresh runner (/etc/opt/chrome and /etc/firefox):
each browser, in a profile whose own saving is on, says it's off and that the
person can't change it. Then the test reads the same from the same files
(browsers/tests/real_policies.rs).

Each step of each browser (starting it, opening a page, running a script,
quitting it) has a time limit of its own (START_SECONDS, STEP_SECONDS). A step
that runs out of time prints which browser, which step, and the end of its
driver's log (in <root>/driver-logs), and the script fails then: a hung
browser or driver fails here in a minute or two and says where, instead of
using up the job's time and saying nothing.
"""

import contextlib
import json
import os
import pathlib
import signal
import sqlite3
import sys
import threading

from selenium import webdriver
from selenium.webdriver.chrome.service import Service as ChromeService
from selenium.webdriver.firefox.service import Service as FirefoxService

root = pathlib.Path(sys.argv[1]).resolve()
fakes = json.loads(pathlib.Path(sys.argv[2]).read_text())
step = sys.argv[3]
home = root / "home"
chrome_dir = home / ".config" / "google-chrome"
firefox_root = home / ".mozilla" / "firefox"
FIREFOX_PROFILES = {"plain.default-release": None, "primary.work": fakes["firefoxPrimary"]["password"]}
SAVING = "credentials_enable_service"
# Chrome profiles with two copies of "Offer to save passwords": what the
# profile syncs, this computer's copy and the account's (None: it has none),
# and whether saving is on, by Chrome's own word, before the import and after.
CHROME_COPIES = {
    "Profile 1": (["preferences"], False, True, True, True),
    "Profile 2": (["preferences"], True, False, False, False),
    "Profile 3": (["preferences"], True, None, True, False),
    "Profile 4": (["typedUrls"], True, False, True, False),
}
logs = root / "driver-logs"
logs.mkdir(parents=True, exist_ok=True)

# Time limits, in seconds. In the 111 green runs from November 21 to
# December 15, 2026, starting a browser took up to 36 s (Firefox, the first
# time on its new profile; Chrome up to 28 s), and all of one browser's other
# steps together never more than 6 s. These are several times that, for a
# slow runner, and well under the job's own limit.
START_SECONDS = 120
STEP_SECONDS = 45
# A script's own limit inside the browser, under its step's, so that a
# browser that still answers says itself that the script didn't finish.
SCRIPT_SECONDS = 30


class Browser:
    """One browser under its driver, each step with a time limit. The driver
    gets a process group of its own, with the browser it starts, so that a
    step that runs out of time can stop both."""

    def __init__(self, name, log_name):
        self.name = name
        self.log = logs / f"{step}-{log_name}.log"
        self.service = None
        self.driver = None

    @contextlib.contextmanager
    def doing(self, what, seconds=STEP_SECONDS):
        timer = threading.Timer(seconds, self.ran_out, (what, seconds))
        timer.daemon = True
        timer.start()
        try:
            yield
        except Exception:
            print(f"{self.name}: {what} failed", flush=True)
            raise
        finally:
            timer.cancel()

    def ran_out(self, what, seconds):
        """On the timer's thread, while the step still hangs on the main one:
        say where, stop the driver and its browser, and fail."""
        if self.driver is not None:
            name = f"{self.name} {self.driver.capabilities['browserVersion']}"
        else:
            name = self.name
        said = self.log.read_text(errors="replace").splitlines()[-40:] if self.log.exists() else []
        print(f"::error::{name}: {what} took more than {seconds} s", flush=True)
        print(f"{name}: {what} took more than {seconds} s. Its driver last said ({self.log}):", flush=True)
        print("\n".join(f"    {line}" for line in said) or "    (nothing)", flush=True)
        process = getattr(self.service, "process", None)
        if process is not None:
            with contextlib.suppress(OSError):
                os.killpg(process.pid, signal.SIGKILL)
        os._exit(1)

    def start(self, make_driver, service):
        self.service = service
        with self.doing("starting it", START_SECONDS):
            self.driver = make_driver()
            self.driver.set_script_timeout(SCRIPT_SECONDS)
        print(f"Started {self.driver.capabilities['browserName']} {self.driver.capabilities['browserVersion']}", flush=True)
        return self

    def open(self, url):
        with self.doing(f"opening {url}"):
            self.driver.get(url)

    def run(self, what, script, *args):
        """Runs an async script; it calls done(null) or done(<what went wrong>)."""
        with self.doing(what):
            problem = self.driver.execute_async_script(script, *args)
        if problem:
            name, version = self.driver.capabilities["browserName"], self.driver.capabilities["browserVersion"]
            raise SystemExit(
                f"{name} {version}: {problem}\n"
                "If the browser no longer has what this asks it for, see the top of "
                "tools/real-browsers/seed.py for which of its own pages to follow."
            )

    def privileged(self):
        """Firefox's own privileged scripts (Marionette's chrome context)."""
        with self.doing("switching to its privileged scripts"):
            self.driver.set_context(self.driver.CONTEXT_CHROME)

    def quit(self):
        with self.doing("quitting it"):
            self.driver.quit()


def chrome(folder="Default"):
    default = folder == "Default"
    browser = Browser("Chrome" if default else f"Chrome (profile {folder})", "chrome" if default else f"chrome-{folder}")
    options = webdriver.ChromeOptions()
    for arg in [
        "--headless=new",
        f"--user-data-dir={chrome_dir}",
        f"--profile-directory={folder}",
        "--disable-sync",
        "--password-store=basic",
        "--no-first-run",
        "--no-default-browser-check",
    ]:
        options.add_argument(arg)
    service = ChromeService(
        os.path.join(os.environ["CHROMEWEBDRIVER"], "chromedriver"),
        log_output=str(browser.log),
        popen_kw={"start_new_session": True},
    )
    return browser.start(lambda: webdriver.Chrome(options=options, service=service), service)


def firefox(folder):
    browser = Browser(f"Firefox (profile {folder})", f"firefox-{folder}")
    profile = firefox_root / "Profiles" / folder
    profile.mkdir(parents=True, exist_ok=True)
    options = webdriver.FirefoxOptions()
    for arg in ["-headless", "-profile", str(profile)]:
        options.add_argument(arg)
    # Not automation's own preferences for tests, which turn password saving
    # off for as long as it runs: the profile's own, as the person has them.
    options.set_preference("remote.prefs.recommended", False)
    # Firefox's own privileged scripts (Marionette's chrome context), which
    # newer Firefox runs only when geckodriver asks for them. Its log at
    # debug has each command it passed to Firefox and each answer.
    service = FirefoxService(
        os.path.join(os.environ["GECKOWEBDRIVER"], "geckodriver"),
        service_args=["--allow-system-access", "--log", "debug"],
        log_output=str(browser.log),
        popen_kw={"start_new_session": True},
    )
    return browser.start(lambda: webdriver.Firefox(options=options, service=service), service)


SAVE_CHROME = """
const [logins, done] = arguments;
(async () => {
  for (const l of logins) {
    await chrome.passwordsPrivate.addPassword({
      url: l.url, username: l.username, password: l.password, note: l.note, useAccountStore: false,
    });
  }
  // The list catches up with the store on its own time.
  let saved = [];
  for (let i = 0; i < 100 && saved.length < logins.length; i++) {
    saved = await chrome.passwordsPrivate.getSavedPasswordList();
    if (saved.length < logins.length) await new Promise((r) => setTimeout(r, 200));
  }
  if (saved.length !== logins.length) {
    throw new Error(`Chrome has ${saved.length} saved (its API: ${Object.keys(chrome.passwordsPrivate).join(", ")})`);
  }
})().then(() => done(null), (e) => done(String(e && e.message || e)));
"""

# "Offer to save passwords and passkeys" and "Sign in automatically", as
# Chrome's settings page reads them.
CHROME_SAVING = """
const [on, done] = arguments;
Promise.all(["credentials_enable_service", "credentials_enable_autosignin"]
  .map((name) => chrome.settingsPrivate.getPref(name)))
  .then((prefs) => {
    const wrong = prefs.filter((p) => p.value !== on).map((p) => `${p.key} is ${p.value}`);
    done(wrong.length ? `its password saving should be ${on ? "on" : "off"}, but ${wrong.join(" and ")}` : null);
  }, (e) => done(String(e && e.message || e)));
"""

CHROME_SAVES = """
const [on, done] = arguments;
chrome.settingsPrivate.getPref("credentials_enable_service").then(
  (p) => done(p.value === on ? null : `it goes by ${p.value} for ${p.key}, not ${on}`),
  (e) => done(String(e && e.message || e)));
"""

SAVE_FIREFOX = """
const [logins, primary, done] = arguments;
(async () => {
  for (const l of logins) {
    const login = Cc["@mozilla.org/login-manager/loginInfo;1"].createInstance(Ci.nsILoginInfo);
    login.init(l.url, l.url, null, l.username, l.password, "", "");
    await Services.logins.addLoginAsync(login);
  }
  const saved = (await Services.logins.getAllLogins()).length;
  if (saved !== logins.length) throw new Error(`it has ${saved} saved, not ${logins.length}`);
  if (primary) {
    // As Firefox's own Primary Password dialog sets one (changemp.js).
    const contract = "@mozilla.org/security/internalkeytoken;1";
    if (!Cc[contract] || !Ci.nsIPKCS11Token) {
      throw new Error(`it has no ${contract} (nsIPKCS11Token) to set a Primary Password with`);
    }
    const token = Cc[contract].createInstance(Ci.nsIPKCS11Token);
    if (token.hasPassword) throw new Error("its new profile already has a Primary Password");
    await token.changePassword("", primary);
    if (!token.hasPassword) throw new Error("setting a Primary Password left it without one");
  }
})().then(() => done(null), (e) => done(String(e && e.message || e)));
"""

# "Ask to save passwords" and "Fill usernames and passwords automatically",
# as Firefox itself has them.
FIREFOX_SAVING = """
const [on, done] = arguments;
try {
  const wrong = ["signon.rememberSignons", "signon.autofillForms"]
    .map((name) => [name, Services.prefs.getBoolPref(name)])
    .filter(([, value]) => value !== on)
    .map(([name, value]) => `${name} is ${value}`);
  done(wrong.length ? `its password saving should be ${on ? "on" : "off"}, but ${wrong.join(" and ")}` : null);
} catch (e) {
  done(String(e && e.message || e));
}
"""


# That Firefox syncs settings, and these two among them, unless told not to
# (services/sync/modules/engines/prefs.sys.mjs). If this fails, see whether
# the import can turn them off in a profile that syncs its settings.
FIREFOX_SYNCS = """
const [done] = arguments;
try {
  const not = ["engine.prefs", "prefs.sync.signon.rememberSignons", "prefs.sync.signon.autofillForms"]
    .map((name) => `services.sync.${name}`)
    .filter((name) => Services.prefs.getBoolPref(name, false) !== true);
  done(not.length ? `it no longer has ${not.join(" and ")} on by default` : null);
} catch (e) {
  done(String(e && e.message || e));
}
"""


CHROME_MANAGED = """
const [done] = arguments;
chrome.settingsPrivate.getPref("credentials_enable_service").then(
  (p) => done(p.value === false && p.enforcement === "ENFORCED" ? null
    : `the company's policy should turn ${p.key} off, but it's ${p.value}, ${p.enforcement}`),
  (e) => done(String(e && e.message || e)));
"""

FIREFOX_MANAGED = """
const [done] = arguments;
try {
  const name = "signon.rememberSignons";
  const [on, locked] = [Services.prefs.getBoolPref(name), Services.prefs.prefIsLocked(name)];
  done(!on && locked ? null : `the company's policy should turn ${name} off, but it's ${on}, ${locked ? "locked" : "not locked"}`);
} catch (e) {
  done(String(e && e.message || e));
}
"""


def chrome_copies(when):
    for folder, (*_, before, after) in CHROME_COPIES.items():
        on = {"before": before, "after": after}[when]
        browser = chrome(folder)
        try:
            browser.open("chrome://settings/passwords")
            browser.run(f"reading which copy of its password saving it goes by {when} the import", CHROME_SAVES, on)
        finally:
            browser.quit()


def seed():
    chrome_dir.mkdir(parents=True, exist_ok=True)
    browser = chrome()
    try:
        browser.open("chrome://password-manager/passwords")
        browser.run("saving the made-up passwords", SAVE_CHROME, fakes["chrome"])
        browser.open("chrome://settings/passwords")
        browser.run("reading whether its password saving is on", CHROME_SAVING, True)
    finally:
        browser.quit()
        for name in ["Login Data", "Login Data For Account"]:
            store = chrome_dir / "Default" / name
            if store.exists():
                rows = sqlite3.connect(f"file:{store}?mode=ro", uri=True).execute("SELECT count(*) FROM logins").fetchone()[0]
                print(f"Chrome's {name}: {rows} saved", flush=True)
    for folder, (synced, computer, account, *_) in CHROME_COPIES.items():
        (chrome_dir / folder).mkdir()
        (chrome_dir / folder / "Preferences").write_text(json.dumps({
            "dual_layer_user_pref_store": {"user_selected_sync_types": synced},
            "account_values": {} if account is None else {SAVING: account},
            SAVING: computer,
        }))
    chrome_copies("before")
    firefox_root.mkdir(parents=True, exist_ok=True)
    (firefox_root / "profiles.ini").write_text(
        "[Profile0]\nName=default-release\nIsRelative=1\nPath=Profiles/plain.default-release\nDefault=1\n\n"
        "[Profile1]\nName=work\nIsRelative=1\nPath=Profiles/primary.work\n\n"
        "[General]\nStartWithLastProfile=1\nVersion=2\n"
    )
    logins = {"plain.default-release": fakes["firefox"], "primary.work": fakes["firefoxPrimary"]["logins"]}
    for folder, primary in FIREFOX_PROFILES.items():
        browser = firefox(folder)
        try:
            browser.privileged()
            browser.run("saving the made-up passwords", SAVE_FIREFOX, logins[folder], primary)
            browser.run("reading whether its password saving is on", FIREFOX_SAVING, True)
            browser.run("reading whether it syncs its password saving", FIREFOX_SYNCS)
        finally:
            browser.quit()
        # What the automation left for itself, not the person's.
        (firefox_root / "Profiles" / folder / "user.js").unlink(missing_ok=True)


def check():
    browser = chrome()
    try:
        browser.open("chrome://settings/passwords")
        browser.run("reading whether its password saving is off", CHROME_SAVING, False)
    finally:
        browser.quit()
    chrome_copies("after")
    for folder in FIREFOX_PROFILES:
        browser = firefox(folder)
        try:
            browser.privileged()
            browser.run("reading whether its password saving is off", FIREFOX_SAVING, False)
        finally:
            browser.quit()


def policy():
    # The profile whose account has saving on, which the import left alone.
    browser = chrome("Profile 1")
    try:
        browser.open("chrome://settings/passwords")
        browser.run("reading its password saving under a company's policy", CHROME_MANAGED)
    finally:
        browser.quit()
    # A new one, whose saving is on as Firefox has it by default.
    with (firefox_root / "profiles.ini").open("a") as listed:
        listed.write("\n[Profile2]\nName=company\nIsRelative=1\nPath=Profiles/company\n")
    browser = firefox("company")
    try:
        browser.privileged()
        browser.run("reading its password saving under a company's policy", FIREFOX_MANAGED)
    finally:
        browser.quit()
    (firefox_root / "Profiles" / "company" / "user.js").unlink(missing_ok=True)


{"seed": seed, "check": check, "policy": policy}[step]()
print(f"{step}: done", flush=True)
