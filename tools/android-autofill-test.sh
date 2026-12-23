#!/usr/bin/env bash
# PassBundle filling another app's sign-in form through Android's autofill
# (docs/phones.md, "Autofill"), on an emulator, the way someone would:
#
#   1. the app signs in to the test server (an account with a login for the
#      test app's androidapp:// link), turns on biometric unlock (debug builds'
#      stand-in for Android's prompt, which says yes), and locks
#      (integration_test/autofill_setup_test.dart);
#   2. PassBundle becomes the phone's autofill service;
#   3. in the test app (app/android/autofilltest), tapping the username offers
#      "Unlock PassBundle"; picking it unlocks, then offers the login; picking
#      that fills the form; signing in shows who signed in;
#   3b. on the test app's screen that says it's a bank's website, only the
#      app's own login is offered, with an offer to trust the app as a
#      browser; trusting it in PassBundle's dialog offers the website's login,
#      which fills;
#   4. signing in there with something new, Android offers to save it to
#      PassBundle; accepting opens PassBundle's editor, filled in, and the
#      app's half saves it;
#   5. signing in again with a new password for it, accepting opens that
#      login, with the new password, and the app's half saves it;
#   6. the app's Settings lists the test app as a trusted browser, and
#      stopping trusting it there means the website's login isn't offered
#      on its screen again (Android 11 and later, as for trusting it);
#   7. locked with biometric unlock off, "Unlock PassBundle" asks for the
#      master password in PassBundle's own dialog (a wrong one says so),
#      then offers the login, which fills once it's picked;
#   8. (Android 14 and later) passkeys: made and used through Credential
#      Manager; and asking again before a passkey sign-in (D38), with the
#      account's organization asking on the test site: unlocking in
#      Android's sheet is the check, asked once; without biometric unlock,
#      the sign-in waits for the master password, and Cancel signs nothing;
#      and with the setting off it signs as before, without asking.
#
# Needs an emulator, a test server (PB_TEST_SERVER, tools/test-server.sh), and
# what tools/android-app-test.sh needs.
set -euo pipefail
cd "$(dirname "$0")/.."

serial=${ANDROID_SERIAL:-$(adb get-serialno)}
case "$serial" in
  emulator-*) ;;
  *) echo "Not an emulator ($serial): this changes the phone's autofill service." >&2; exit 1 ;;
esac
[ -n "${PB_TEST_SERVER:-}" ] || { echo "Set PB_TEST_SERVER to a test server (tools/test-server.sh)." >&2; exit 1; }
a() { adb -s "$serial" "$@"; }

# The device, back and booted (CI's emulator can drop off adb for a moment between installs).
a wait-for-device
for _ in $(seq 60); do
  [ "$(a shell getprop sys.boot_completed 2> /dev/null | tr -d '\r')" = 1 ] && break
  sleep 2
done

screen() {
  a shell uiautomator dump /sdcard/pb-ui.xml > /dev/null 2>&1 || true
  a exec-out cat /sdcard/pb-ui.xml 2> /dev/null
}

# The center of the first thing on screen matching: by its text or
# description (a pattern), or by its resource id ("id=<id>").
where() {
  screen | python3 -c '
import re, sys
xml, want = sys.stdin.read(), sys.argv[1]
for node in re.finditer(r"<node [^>]*>", xml):
    n = node.group(0)
    if want.startswith("id="):
        found = ("resource-id=\"" + want[3:] + "\"") in n
    else:
        label = " ".join(t for t in re.findall(r"(?:text|content-desc)=\"([^\"]*)\"", n) if t)
        found = re.search(want, label) is not None
    if found:
        x1, y1, x2, y2 = map(int, re.search(r"bounds=\"\[(\d+),(\d+)\]\[(\d+),(\d+)\]\"", n).groups())
        print((x1 + x2) // 2, (y1 + y2) // 2)
        break
' "$1"
}

# What the field with this resource id ($1) holds, when it matches the
# pattern ($2): what filling it put there. Never Android's autofill list,
# whose second line for a login is its username too.
filled() {
  screen | python3 -c '
import re, sys
xml, field, want = sys.stdin.read(), sys.argv[1], sys.argv[2]
for node in re.finditer(r"<node [^>]*>", xml):
    n = node.group(0)
    if ("resource-id=\"" + field + "\"") in n:
        text = re.search(r"(?:^|\s)text=\"([^\"]*)\"", n)
        if text and re.search(want, text.group(1)):
            print(text.group(1))
        break
' "$1" "$2"
}

# Waits up to 30 seconds for something, then taps it.
tap() {
  local at
  for _ in $(seq 30); do
    at=$(where "$1")
    if [ -n "$at" ]; then
      # shellcheck disable=SC2086
      a shell input tap $at
      return 0
    fi
    sleep 1
  done
  echo "Never showed up on screen: $1" >&2
  screen | grep -oE '(text|resource-id)="[^"]+"' | sort -u | head -40 >&2
  return 1
}

# A web page's Email field (WebSignInActivity), however this Android's
# WebView shows it, tapped.
web_field() {
  local at
  for _ in $(seq 30); do
    at=$(where "id=username")
    [ -n "$at" ] || at=$(where "^Email$")
    if [ -n "$at" ]; then
      # shellcheck disable=SC2086
      a shell input tap $at
      return 0
    fi
    sleep 1
  done
  echo "The page's Email field never showed up." >&2
  screen | grep -oE '(text|resource-id|content-desc)="[^"]+"' | sort -u | head -40 >&2
  return 1
}

# Picks an entry in Android's autofill list ($1) and waits for what it fills
# ($2) in the field ($3, "id=<resource id>"). The list can still be settling
# when it first shows, and Android 10 drops a tap that lands then, so it
# waits a moment before tapping. If nothing was filled, it opens the list
# again from the field and retries.
pick() {
  local at
  for _ in 1 2 3; do
    shown "$1" || return 1
    sleep 1
    at=$(where "$1")
    if [ -n "$at" ]; then
      # shellcheck disable=SC2086
      a shell input tap $at
    fi
    for _ in $(seq 8); do
      [ -n "$(filled "${3#id=}" "$2")" ] && return 0
      sleep 1
    done
    echo "Picking $1 filled nothing; opening the list again." >&2
    tap "$3" || return 1
  done
  echo "Picking $1 never filled $2" >&2
  screen | grep -oE '(text|resource-id)="[^"]+"' | sort -u | head -40 >&2
  return 1
}

# Waits up to 30 seconds for something to be on screen.
shown() {
  for _ in $(seq 30); do
    [ -n "$(where "$1")" ] && return 0
    sleep 1
  done
  echo "Never showed up on screen: $1" >&2
  screen | grep -oE '(text|resource-id)="[^"]+"' | sort -u | head -40 >&2
  return 1
}

# Every browser on the list is visible to PassBundle (its manifest's <queries>).
python3 - app/android/app/src/main/assets/browsers.json app/android/app/src/main/AndroidManifest.xml <<'PY'
import json, re, sys
listed = {a["info"]["package_name"] for a in json.load(open(sys.argv[1]))["apps"] if a["type"] == "android"}
queried = set(re.findall(r'<package android:name="([^"]+)"', open(sys.argv[2]).read()))
missing = sorted(listed - queried)
if missing:
    sys.exit(f"Browsers missing from the manifest's <queries>: {', '.join(missing)}")
PY

echo "The test app"
(cd app/android && ./gradlew -q :autofilltest:assembleDebug)
a install -r app/build/autofilltest/outputs/apk/debug/autofilltest-debug.apk > /dev/null

echo "PassBundle, signed in with biometric unlock on, and locked"
port=${PB_TEST_SERVER##*:}
a reverse "tcp:$port" "tcp:$port" > /dev/null
email="autofill-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')@core.example.test"
password="correct horse battery staple autofill"
(cd core && cargo run --locked --quiet --example test_account -- "$PB_TEST_SERVER" "$email" "$password") > /dev/null
# It waits, installed and locked, while this fills the other app, and ends
# when this leaves a file in its folder (the test runner uninstalls the app
# when its tests end). It says how far it got with files in its folder too,
# since the test runner can hold what it prints until the test ends.
marker() { [ "$(a shell run-as com.passbundle.app ls "files/$1" 2> /dev/null | tr -d '\r')" = "files/$1" ]; }
setup_log=$(mktemp)
setup=
trap '[ -z "$setup" ] || kill -- "-$setup" 2> /dev/null || kill "$setup" 2> /dev/null || true' EXIT
start_setup() {
  a shell run-as com.passbundle.app rm -f files/autofill-ready files/autofill-saved files/autofill-updated files/autofill-done > /dev/null 2>&1 || true
  # In a process group of its own (Flutter and what it starts), so a try
  # that's given up on can be stopped whole. Each test's own output
  # (--reporter expanded), to tell whether its test started.
  set -m
  (cd app && flutter test integration_test/autofill_setup_test.dart -d "$serial" --reporter expanded \
    --dart-define="PB_TEST_SERVER=$PB_TEST_SERVER" --dart-define="PB_TEST_EMAIL=$email" \
    --dart-define="PB_TEST_PASSWORD=$password" --dart-define=PB_AUTOFILL_SETUP=true) > "$setup_log" 2>&1 &
  setup=$!
  set +m
}
# Whether its test started after the install: not the file loading, nor the
# summary a run that died at loading ends with.
setup_started() {
  awk '/^Installing / { installed = 1; next }
    installed && /^[0-9]+:[0-9][0-9] \+[0-9]/ && !/: loading / && !/: Some tests failed\.$/ && !/: No tests ran\.?$/ { found = 1; exit }
    END { exit !found }' "$setup_log"
}
# Waits for it to be ready: 0 when it is, 1 when it failed, and 2 when its
# app was installed and stopped or stalled before its test started.
setup_ready() {
  local why="The app's half never got ready."
  for _ in $(seq 300); do
    marker autofill-ready && return 0
    kill -0 "$setup" 2> /dev/null || { why="The app's half stopped early."; break; }
    sleep 1
  done
  marker autofill-ready && return 0
  cat "$setup_log" >&2
  echo "$why" >&2
  if grep -q '^Installing ' "$setup_log" && ! setup_started; then return 2; fi
  return 1
}
# On Android 10's emulator the app can die, or stall, before its test
# starts: the emulator's own GPU library (libOpenglSystemCommon.so) reuses
# memory it has freed when a window's surface is made (docs/phones.md in the
# meta repo, "Android 10's emulator"). Only there, and only then, the app's
# half is started once more. A test that started and then failed isn't.
start_setup
ready=0
setup_ready || ready=$?
if [ "$ready" = 2 ] && [ "$(a shell getprop ro.build.version.sdk | tr -d '\r')" = 29 ] && [ "$(a shell getprop ro.kernel.qemu | tr -d '\r')" = 1 ]; then
  echo "The app's half stopped or stalled before its test started, as it does now and then on Android 10's emulator, whose own GPU library (libOpenglSystemCommon.so) reuses memory it has freed; starting it once more." >&2
  kill -- "-$setup" 2> /dev/null || kill "$setup" 2> /dev/null || true
  wait "$setup" 2> /dev/null || true
  a shell am force-stop com.passbundle.app || true
  start_setup
  ready=0
  setup_ready || ready=$?
fi
[ "$ready" = 0 ] || exit 1

# The test sites' asset links, as a debug build of PassBundle takes them from
# a file instead of the network: linked.test (sign-ins) and
# passkeys.example.test (passkeys) name the test app; unlinked.test
# names another key.
apksigner=$(ls -d "$ANDROID_HOME"/build-tools/*/apksigner | sort -V | tail -1)
cert=$("$apksigner" verify --print-certs app/build/autofilltest/outputs/apk/debug/autofilltest-debug.apk |
  grep -m1 'SHA-256 digest' | awk '{print $NF}' | tr 'a-f' 'A-F' | sed 's/../&:/g; s/:$//')
other="AB:CD:${cert#??:??:}"
[ "$other" != "$cert" ] || other="CD:AB:${cert#??:??:}"
names() {
  printf '[{"relation":["delegate_permission/common.get_login_creds"],"target":{"namespace":"android_app","package_name":"com.passbundle.autofilltest","sha256_cert_fingerprints":["%s"]}}]' "$1"
}
printf '{"linked.test":%s,"passkeys.example.test":%s,"unlinked.test":%s}' "$(names "$cert")" "$(names "$cert")" "$(names "$other")" |
  a exec-in run-as com.passbundle.app sh -c 'cat > files/test-asset-links.json'

echo "PassBundle as the phone's autofill service"
a shell settings put secure autofill_service com.passbundle.app/.PassBundleAutofill
[ "$(a shell settings get secure autofill_service | tr -d '\r')" = com.passbundle.app/.PassBundleAutofill ]

echo "Filling the test app's sign-in form"
a shell input keyevent KEYCODE_WAKEUP
a shell wm dismiss-keyguard
a shell am start -W -n com.passbundle.autofilltest/.SignInActivity > /dev/null
tap "id=com.passbundle.autofilltest:id/username"
# Locked: Android's list offers to unlock, then the login.
tap "^Unlock PassBundle"
tap "^Autofill test app"
shown "^autofill@example.test$"
tap "id=com.passbundle.autofilltest:id/sign_in"
shown "^Signed in as autofill@example.test, password 28 characters$"
echo "Filled: signed in as autofill@example.test, with the 28-character password from the vault."

echo "A sign-in form on a web page in an app's own WebView"
a shell am force-stop com.passbundle.autofilltest
a shell am start -W -n com.passbundle.autofilltest/.WebSignInActivity --es site https://elsewhere.test/ > /dev/null
web_field
# PassBundle reads the page's form, attributes without values and all: the
# app's own login, never a website's for a page an app shows.
shown "^Autofill test app"
[ -z "$(where '^Bank website')" ] || { echo "A website's login was offered to a page in an app's WebView." >&2; exit 1; }
# Nor the logins of the sites that name the app: this page isn't one.
[ -z "$(where '^Linked website')" ] || { echo "A page in the app's WebView got a linked website's login." >&2; exit 1; }
[ -n "$(a shell pidof com.passbundle.app | tr -d '\r')" ] || { echo "PassBundle stopped while reading the page." >&2; exit 1; }
a shell am force-stop com.passbundle.autofilltest
echo "Offered: the app's own login on a web page in it, and PassBundle kept running."

echo "The test app's own website, when both say so"
a shell am force-stop com.passbundle.autofilltest
a shell am start -W -n com.passbundle.autofilltest/.SignInActivity > /dev/null
tap "id=com.passbundle.autofilltest:id/username"
# The website whose asset links name the app: offered after the app's own
# login. The one whose name another key isn't, nor a website the app
# doesn't name.
shown "^Autofill test app"
pick "^Linked website" "^linked@example.test$" "id=com.passbundle.autofilltest:id/username"
tap "id=com.passbundle.autofilltest:id/sign_in"
shown "^Signed in as linked@example.test, password 26 characters$"
a shell am force-stop com.passbundle.autofilltest
a shell am start -W -n com.passbundle.autofilltest/.SignInActivity > /dev/null
tap "id=com.passbundle.autofilltest:id/username"
shown "^Linked website"
[ -z "$(where '^Unlinked website')" ] || { echo "A website whose asset links name another key was offered to the app." >&2; exit 1; }
[ -z "$(where '^Bank website')" ] || { echo "A website the app doesn't name was offered to it." >&2; exit 1; }
a shell am force-stop com.passbundle.autofilltest
echo "Filled: the website that names the app back; never one that doesn't."

echo "The linked website's own page, in the test app's WebView"
a shell am start -W -n com.passbundle.autofilltest/.WebSignInActivity --es site https://linked.test/ > /dev/null
web_field
shown "^Linked website"
a shell am force-stop com.passbundle.autofilltest
echo "Offered: a linked website's login on its own page in the app, never on another's."

# Android 10 doesn't pass autofill a web domain an app sets on its own views
# (there only a WebView gives one), so this screen can't say it's a website
# there: it runs from Android 11 (CI's Android 14 emulator).
if [ "$(a shell getprop ro.build.version.sdk | tr -d '\r')" -ge 30 ]; then
  echo "A screen that says it's a website, in an app that isn't a known browser"
  a shell am force-stop com.passbundle.autofilltest
  a shell am start -W -n com.passbundle.autofilltest/.ClaimsWebsiteActivity > /dev/null
  tap "id=com.passbundle.autofilltest:id/username"
  # The app's own login, and an offer to trust it as a browser; never the website's.
  shown "^Autofill test app"
  shown "^Trust Autofill test as a browser first"
  [ -z "$(where '^Bank website')" ] || { echo "The website's login was offered to an app that isn't a browser." >&2; exit 1; }
  # Trusted, in PassBundle's own dialog: then the website's login fills.
  tap "^Trust Autofill test as a browser first"
  shown "^Trust Autofill test as a browser\?"
  # Trust can't be tapped for its first moment.
  sleep 2
  tap "^(Trust|TRUST)$"
  tap "^Bank website"
  shown "^bank@example.test$"
  tap "id=com.passbundle.autofilltest:id/sign_in"
  shown "^Signed in as bank@example.test, password 24 characters$"
  echo "Filled: the website's login only once the app was trusted as a browser."
fi

# Signs in to the test app with something typed, as someone would (Android
# offers to save only what changed after its autofill started): the username,
# Tab to the password, Tab to the button, Enter. Each field opens Android's
# list, and typing closes it (nothing in it matches), losing what's typed
# while it closes: one letter, a wait, the rest. Then accepts Android's offer
# to save it, and opens PassBundle if Android didn't.
type_in() {
  sleep 2
  a shell input text "${1:0:1}"
  sleep 2
  a shell input text "${1:1}"
}
in_front() { [[ "$(a shell dumpsys activity activities | grep -E 'ResumedActivity[=:]')" == *com.passbundle.app/* ]]; }
sign_in_and_save() {
  a shell am force-stop com.passbundle.autofilltest
  a shell am start -W -n com.passbundle.autofilltest/.SignInActivity > /dev/null
  tap "id=com.passbundle.autofilltest:id/username"
  type_in "$1"
  a shell input keyevent KEYCODE_TAB
  type_in "$2"
  a shell input keyevent KEYCODE_TAB
  a shell input keyevent KEYCODE_ENTER
  # Android's offer, once the sign-in is done (it covers the test app's
  # screen), then PassBundle's editor, where the app's half checks every
  # letter came through and saves it.
  tap "^(Save|SAVE)$"
  for _ in $(seq 15); do
    in_front && break
    sleep 1
  done
  if ! in_front; then
    # Android 14 before its March 2024 update stops the app opening itself
    # here; the sign-in waits for the person to open it.
    [ "$(a shell getprop ro.build.version.sdk | tr -d '\r')" = 34 ] || { echo "PassBundle never opened to save." >&2; exit 1; }
    echo "Android 14 kept PassBundle from opening itself; opening it, as someone would."
    a shell am start -n com.passbundle.app/.MainActivity > /dev/null
  fi
}

# Waits up to two minutes for the app's half to leave a file.
reached() {
  for _ in $(seq 120); do
    marker "$1" && return 0
    kill -0 "$setup" 2> /dev/null || break
    sleep 1
  done
  marker "$1" || { cat "$setup_log" >&2; echo "$2" >&2; exit 1; }
}

echo "Saving a new sign-in"
sign_in_and_save new@example.test not-a-real-password-new
reached autofill-saved "PassBundle never saved the new sign-in."
echo "Saved: the new sign-in is in the vault."

echo "Saving a new password for it"
sign_in_and_save new@example.test not-a-real-password-changed
reached autofill-updated "PassBundle never updated the sign-in."
echo "Updated: the same login has the new password."

# Only where the test app was trusted (Android 11 and later, above).
if [ "$(a shell getprop ro.build.version.sdk | tr -d '\r')" -ge 30 ]; then
  echo "Stopping trusting the test app as a browser, in Settings"
  # PassBundle in front and the screen on, so its screens aren't covered.
  a shell input keyevent KEYCODE_WAKEUP
  a shell wm dismiss-keyguard
  a shell am start -n com.passbundle.app/.MainActivity > /dev/null
  a shell run-as com.passbundle.app touch files/autofill-untrust
  reached autofill-untrusted "PassBundle's Settings never stopped trusting the test app."
  a shell am force-stop com.passbundle.autofilltest
  a shell am start -W -n com.passbundle.autofilltest/.ClaimsWebsiteActivity > /dev/null
  tap "id=com.passbundle.autofilltest:id/username"
  shown "^Trust Autofill test as a browser first"
  [ -z "$(where '^Bank website')" ] || { echo "The website's login was still offered after the app stopped being trusted." >&2; exit 1; }
  echo "Untrusted: the website's login isn't offered there again."
fi

# Android 14 and later freeze an app about ten seconds after it was last in
# use (the cached apps freezer), and the app's half runs in PassBundle's
# process: frozen, it never sees the script's files. Changing the
# organization's setting on the test server (cargo, below) takes about that
# long after the last passkey, and the app's half, frozen meanwhile, never
# synced it. So while the script waits on the app's half, PassBundle is
# kept out of the freezer: `am unfreeze` thaws it and drops a freeze that's
# pending, and then with --sticky no new one starts. Plain `am unfreeze`
# afterwards lets Android freeze it again, as on a phone.
unfreeze() {
  [ "$(a shell getprop ro.build.version.sdk | tr -d '\r')" -ge 34 ] || return 0
  a shell am unfreeze "$@" com.passbundle.app > /dev/null || echo "PassBundle couldn't be kept out of the freezer (am unfreeze $*)." >&2
}
kept_awake() {
  unfreeze
  unfreeze --sticky
}
# Asks the app's half for something with a file, and waits for its answer (a
# file it leaves), with PassBundle kept out of the freezer meanwhile.
ask() {
  a shell run-as com.passbundle.app rm -f "files/$2" > /dev/null 2>&1 || true
  kept_awake
  a shell run-as com.passbundle.app touch "files/$1"
  reached "$2" "$3"
  unfreeze
}
# The phone's clock now, as its log reads it, and how many times the
# biometric stand-in was asked since then (Biometric.kt logs each).
on_the_phone_now() { a shell date "'+%m-%d %H:%M:%S.000'" | tr -d '\r'; }
stand_ins_since() { a logcat -d -T "$1" -s PassBundle:D 2> /dev/null | grep -c 'biometric stand-in asked' || true; }
# The keyboard down, if it's up, so what's under it can be tapped (Back,
# which the keyboard takes for itself while it's up).
no_keyboard() {
  if a shell dumpsys input_method | grep -qE 'mInputShown=true|mIsInputViewShown=true'; then
    a shell input keyevent KEYCODE_BACK
    sleep 1
  fi
}

# Passkeys (Android 14 and later): the test app makes one in PassBundle
# through Android's Credential Manager, then signs in with it, checking what
# comes back as a site would (PasskeySiteActivity). The test site is on
# example.test, as the account's Bank website login is, so PassBundle offers
# to add it there; making one again for the same account replaces it there;
# and one the site says it has already is refused. Android's own sheets come
# between, which differ by version: step through them by their buttons until
# PassBundle's dialog or the result shows. One look at the screen each time,
# for what's wanted and then the buttons, so a button is tapped only where
# what's wanted wasn't there yet: never the Continue of PassBundle's own
# dialog that was wanted (which can't be tapped for its first moment anyway).
through() {
  local want=$1 at
  shift
  for _ in $(seq 40); do
    at=$(screen | python3 -c '
import re, sys
xml, want, buttons = sys.stdin.read(), sys.argv[1], sys.argv[2:]
nodes = re.findall(r"<node [^>]*>", xml)
def first(pattern):
    for n in nodes:
        label = " ".join(t for t in re.findall(r"(?:text|content-desc)=\"([^\"]*)\"", n) if t)
        if re.search(pattern, label):
            x1, y1, x2, y2 = map(int, re.search(r"bounds=\"\[(\d+),(\d+)\]\[(\d+),(\d+)\]\"", n).groups())
            return "%d %d" % ((x1 + x2) // 2, (y1 + y2) // 2)
    return None
if first(want):
    print("there")
else:
    for button in buttons:
        at = first(button)
        if at:
            print(at)
            break
' "$want" "$@" "^(Create|CREATE)$" "^(Continue|CONTINUE)$" "^Sign in$" "^(Use passkey|USE PASSKEY)$" "^PassBundle$" "^(Save|SAVE)$")
    [ "$at" = there ] && return 0
    if [ -n "$at" ]; then
      # shellcheck disable=SC2086
      a shell input tap $at
    fi
    sleep 1
  done
  echo "Never got to: $want" >&2
  screen | grep -oE '(text|resource-id)="[^"]+"' | sort -u | head -60 >&2
  return 1
}
if [ "$(a shell getprop ro.build.version.sdk | tr -d '\r')" -ge 34 ]; then
  echo "Passkeys: the test app makes one in PassBundle, then signs in with it"
  # The test site lets the test app use its passkeys (its asset links, above).
  a shell settings put secure credential_service com.passbundle.app/com.passbundle.app.PasskeyProvider
  a shell settings put secure credential_service_primary com.passbundle.app/com.passbundle.app.PasskeyProvider
  a shell am force-stop com.passbundle.autofilltest
  a shell am start -W -n com.passbundle.autofilltest/.PasskeySiteActivity > /dev/null
  tap "id=com.passbundle.autofilltest:id/make_passkey"
  # The account's logins for the site (its Bank website login is on
  # example.test too), and a new login.
  through "^Save a passkey in PassBundle\?"
  shown "^New login$"
  # The list can't be tapped for its first moment.
  sleep 2
  tap "^Bank website"
  shown "^Made a passkey for passkeys.example.test$"
  echo "Made: Credential Manager has a passkey from PassBundle, attested for the test app, in the Bank website login."
  tap "id=com.passbundle.autofilltest:id/sign_in_passkey"
  through "^Signed in with a passkey" "^ana@passkeys\.example\.test$"
  shown "^Signed in with a passkey, signature checked$"
  echo "Signed in: the signature checks with the passkey's public key, for the test app's origin."
  # Again for the same account (user handle): PassBundle asks to replace the
  # one in Bank website, and the sign-in checks with the new one's key.
  tap "id=com.passbundle.autofilltest:id/make_passkey"
  through "^Replace the passkey for ana@passkeys\.example\.test on passkeys\.example\.test\?"
  # Replace can't be tapped for its first moment.
  sleep 2
  tap "^(Replace|REPLACE)$"
  shown "^Made a passkey for passkeys.example.test$"
  tap "id=com.passbundle.autofilltest:id/sign_in_passkey"
  through "^Signed in with a passkey" "^ana@passkeys\.example\.test$"
  shown "^Signed in with a passkey, signature checked$"
  echo "Replaced: the new passkey took the old one's place, and signs in."
  # The site names the one it has: refused as WebAuthn says, nothing asked.
  tap "id=com.passbundle.autofilltest:id/make_known_passkey"
  through "^Refused: the site has this passkey already$"
  echo "Refused: a passkey the site has already isn't made again or replaced."

  # Asking again before a passkey sign-in (D38; the meta repo's DESIGN.md):
  # the account's own organization asks on the test site, set as its owner
  # would, with the master password's hash (examples/test_passkey_ask_again.rs),
  # and the app syncs it.
  echo "Asking again: the account's organization asks on the test site"
  (cd core && cargo run --locked --quiet --example test_passkey_ask_again -- "$PB_TEST_SERVER" "$email" "$password" chosenSites passkeys.example.test) > /dev/null
  ask autofill-sync autofill-synced "PassBundle never synced the organization's setting."
  asks=$(a shell run-as com.passbundle.app cat files/autofill-synced | tr -d '\r')
  [ "$asks" = "Contoso asks on: passkeys.example.test." ] || { echo "The organization's setting didn't reach the app: $asks" >&2; exit 1; }
  # Locked, Android's sheet offers "Unlock PassBundle" first; with biometric
  # unlock on, that's the fingerprint (the debug build's stand-in, which
  # logs each time it's asked), and it's the check the setting asks for, so
  # picking the passkey after it asks nothing more.
  echo "Asking again, locked: unlocking in Android's sheet is the check, asked once"
  ask autofill-lock autofill-locked "PassBundle never locked."
  since=$(on_the_phone_now)
  tap "id=com.passbundle.autofilltest:id/sign_in_passkey"
  through "^Signed in with a passkey" "^Unlock PassBundle" "^ana@passkeys\.example\.test$"
  shown "^Signed in with a passkey, signature checked$"
  shown "^User verified$"
  asked=$(stand_ins_since "$since")
  [ "$asked" = 1 ] || { echo "The fingerprint was asked for $asked times: once to unlock in the sheet, then again for the passkey?" >&2; exit 1; }
  echo "Asked once: the unlock in the sheet was the check, and the site was told the person was verified."
fi

# "Immediately" (docs/phones.md, "Locking"): with it chosen, a vault that
# autofill or a passkey unlocked locks as soon as the fill or the passkey is
# handed back, without waiting for the screen to go off (the app's half
# turns that off here, so only the hand-back can lock it).
# The test app stopped, from the home screen. Stopping it while it's in front
# would show what's under it, which can be PassBundle's own screen, and that
# leaving again locks the vault with "Immediately", which isn't what's tested.
away() {
  a shell input keyevent KEYCODE_HOME
  a shell am force-stop com.passbundle.autofilltest
}
sign_in_form() {
  away
  a shell am start -W -n com.passbundle.autofilltest/.SignInActivity > /dev/null
  tap "id=com.passbundle.autofilltest:id/username"
}
# PassBundle offers to unlock on the sign-in form: it's locked.
offers_unlock() {
  sign_in_form
  shown "^Unlock PassBundle" || { echo "$1" >&2; exit 1; }
  [ -z "$(where '^Autofill test app')" ] || { echo "$1" >&2; exit 1; }
}
screen_offs() { a logcat -d -s PassBundle:D 2> /dev/null | grep -c 'screen off' || true; }
a shell input keyevent KEYCODE_WAKEUP
a shell wm dismiss-keyguard
ask autofill-immediately autofill-immediately-chosen "PassBundle never chose Immediately."
offs=$(screen_offs)
if [ "$(a shell getprop ro.build.version.sdk | tr -d '\r')" -ge 34 ]; then
  echo "Chosen Immediately: a passkey's sign-in handed back locks the vault"
  # On the test app's passkey page, still in front with the passkey it made:
  # it keeps that only while it runs, so it isn't stopped first. Unlocked as
  # the app's screens would.
  ask autofill-unlock autofill-unlocked "PassBundle never unlocked."
  tap "id=com.passbundle.autofilltest:id/sign_in_passkey"
  through "^Signed in with a passkey" "^ana@passkeys\.example\.test$"
  shown "^Signed in with a passkey, signature checked$"
  offers_unlock "The vault stayed unlocked after a passkey's sign-in with Immediately chosen."
  echo "Locked: as the passkey was handed back."
fi
echo "Chosen Immediately: a fill handed back locks the vault"
# Unlocked as the app's screens would, then filled from the list.
away
ask autofill-unlock autofill-unlocked "PassBundle never unlocked."
sign_in_form
pick "^Autofill test app" "^autofill@example.test$" "id=com.passbundle.autofilltest:id/username"
offers_unlock "The vault stayed unlocked after a fill with Immediately chosen."
# Unlocked from autofill itself, then filled: the pick after unlocking still
# fills, and locks it.
tap "^Unlock PassBundle"
pick "^Autofill test app" "^autofill@example.test$" "id=com.passbundle.autofilltest:id/username"
offers_unlock "The vault stayed unlocked after unlocking from autofill and filling, with Immediately chosen."
echo "Locked: as each fill was handed back."
# Never the screen going off (which doesn't lock it here anyway).
[ "$(screen_offs)" = "$offs" ] || echo "The screen went off meanwhile (PassBundle: screen off), which isn't what locked it."

# Locked with no biometric unlock (docs/phones.md, "Autofill"): autofill asks
# for the master password in PassBundle's own dialog, a wrong one says so and
# asks again, and the right one unlocks, then offers the logins: nothing fills
# until one is picked, and the pick fills it (and, with "Immediately", locks).
echo "Locked without biometric unlock: the master password in PassBundle's own dialog, then the login"
away
ask autofill-no-biometric autofill-no-biometric-done "PassBundle never turned biometric unlock off."
sign_in_form
tap "^Unlock PassBundle"
shown "^Enter your master password to fill this in" || exit 1
[ -z "$(filled com.passbundle.autofilltest:id/username '^autofill@example.test$')" ] || { echo "Something filled before the master password was given." >&2; exit 1; }
# Typed, then Enter, as the keyboard's Go would (its Unlock button can sit
# under the keyboard on a small screen).
type_in "not%sthe%spassword"
a shell input keyevent KEYCODE_ENTER
shown "^That master password isn't right" || exit 1
type_in "${password// /%s}"
a shell input keyevent KEYCODE_ENTER
shown "^Autofill test app" || exit 1
# Unlocked, and only offered: nothing is filled until it's picked. The
# username field itself, since the list shows the login's username too.
[ -z "$(filled com.passbundle.autofilltest:id/username '^autofill@example.test$')" ] || { echo "Unlocking filled a login nobody picked." >&2; exit 1; }
pick "^Autofill test app" "^autofill@example.test$" "id=com.passbundle.autofilltest:id/username"
offers_unlock "The vault stayed unlocked after unlocking with the master password from autofill and filling, with Immediately chosen."
echo "Filled: unlocked with the master password from autofill, then the login picked."

# Asking again before a passkey sign-in (D38), without biometric unlock: the
# sign-in waits for the master password in PassBundle's dialog, Cancel signs
# nothing, and the master password signs, verified; with the organization's
# setting off, it signs as before, without asking (the site prefers
# verification, which without biometric unlock asks nothing). Biometric
# unlock is off now and "Immediately" chosen (above), so every passkey handed
# back, or none, locks the vault: it's unlocked as the app's screens would
# before each. The test app keeps its passkey's key only while it runs, and
# it was stopped above: a new passkey takes the last one's place first.
if [ "$(a shell getprop ro.build.version.sdk | tr -d '\r')" -ge 34 ]; then
  echo "Asking again, without biometric unlock: the sign-in waits for the master password, and Cancel signs nothing"
  away
  a shell am start -W -n com.passbundle.autofilltest/.PasskeySiteActivity > /dev/null
  ask autofill-unlock autofill-unlocked "PassBundle never unlocked."
  tap "id=com.passbundle.autofilltest:id/make_passkey"
  through "^Replace the passkey for ana@passkeys\.example\.test on passkeys\.example\.test\?"
  # Replace can't be tapped for its first moment.
  sleep 2
  tap "^(Replace|REPLACE)$"
  shown "^Made a passkey for passkeys.example.test$"
  ask autofill-unlock autofill-unlocked "PassBundle never unlocked."
  tap "id=com.passbundle.autofilltest:id/sign_in_passkey"
  through "^Confirm it's you before signing in with a passkey here\.$" "^ana@passkeys\.example\.test$"
  # It waits: nothing is signed while the dialog asks.
  sleep 3
  shown "^Confirm it's you before signing in with a passkey here\.$"
  [ -z "$(where '^Signed in with a passkey')" ] || { echo "The passkey signed before the master password was given." >&2; exit 1; }
  no_keyboard
  tap "^(Cancel|CANCEL)$"
  shown "^Signing in failed"
  [ -z "$(where '^Signed in with a passkey')" ] || { echo "Cancel signed in with the passkey." >&2; exit 1; }
  echo "Cancelled: the site got no passkey."

  echo "Asking again, without biometric unlock: the master password, then it signs"
  ask autofill-unlock autofill-unlocked "PassBundle never unlocked."
  tap "id=com.passbundle.autofilltest:id/sign_in_passkey"
  through "^Confirm it's you before signing in with a passkey here\.$" "^ana@passkeys\.example\.test$"
  # Typed, then Enter, as the keyboard's Go would (its Continue can sit under
  # the keyboard on a small screen).
  type_in "${password// /%s}"
  a shell input keyevent KEYCODE_ENTER
  shown "^Signed in with a passkey, signature checked$"
  shown "^User verified$"
  echo "Signed in: only once the master password was given, and the site was told the person was verified."

  echo "With the organization's setting off: it signs as before, without asking"
  (cd core && cargo run --locked --quiet --example test_passkey_ask_again -- "$PB_TEST_SERVER" "$email" "$password" off) > /dev/null
  ask autofill-sync autofill-synced "PassBundle never synced the organization's setting."
  asks=$(a shell run-as com.passbundle.app cat files/autofill-synced | tr -d '\r')
  [ -z "$asks" ] || { echo "The organization still asks after turning it off: $asks" >&2; exit 1; }
  tap "id=com.passbundle.autofilltest:id/sign_in_passkey"
  # A dialog asking would get Continue with nothing typed, which signs
  # nothing, so getting signed in means nothing asked.
  through "^Signed in with a passkey" "^ana@passkeys\.example\.test$"
  shown "^Signed in with a passkey, signature checked$"
  shown "^User not verified$"
  echo "As before: nothing asked, and the site was told so."
fi

# The app's half can end now (out of the freezer, so it sees that).
kept_awake
a shell run-as com.passbundle.app touch files/autofill-done
wait "$setup"
tail -3 "$setup_log"
