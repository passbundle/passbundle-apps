#!/usr/bin/env bash
# The app's tests on an Android phone or emulator (docs/phones.md, "Order and
# tests"): builds the core for the device adb sees, makes the test's fixtures
# (tools/phone-test-fixtures.sh), and runs app/integration_test on it: the
# phone tests, then a vault that stays on the phone (counting what apps send
# off the phone meanwhile, where it has su). Needs what android-core.sh
# needs, plus Flutter and openssl. ANDROID_SERIAL picks the device.
#
# With PB_TEST_SERVER set to a test server on this computer
# (tools/test-server.sh, http://127.0.0.1:<port>), the phone reaches it
# through adb, and the test also signs in to it with a new account.
set -euo pipefail
cd "$(dirname "$0")/.."

# Without PB_TEST_SERVER the tests that sign in are skipped, which is fine on
# a computer of your own. CI starts a server for them and sets
# PB_TEST_SERVERS_REQUIRED, so a server that didn't start fails here instead
# of letting them pass having tested nothing.
if [ -z "${PB_TEST_SERVER:-}" ]; then
  if [ -n "${PB_TEST_SERVERS_REQUIRED:-}" ]; then
    echo "PB_TEST_SERVER isn't set, and PB_TEST_SERVERS_REQUIRED says this run starts a test server: the step that should have set it didn't." >&2
    exit 1
  fi
  echo "PB_TEST_SERVER isn't set; skipping the tests that sign in to a server (tools/test-server.sh starts one)."
fi

serial=${ANDROID_SERIAL:-$(adb get-serialno)}
a() { adb -s "$serial" "$@"; }
abi=$(a shell getprop ro.product.cpu.abi | tr -d '\r')

# The count of what apps send off the phone (below): the chain pb_sent, and
# the rule in OUTPUT that sends each app's packets to it. Taken out before
# it's made, since a run that was stopped may have left it there (and
# `iptables -N` refuses a chain that's there), and however the script ends.
uncount() {
  for tables in iptables ip6tables; do
    # The rule, as many times as stopped runs left it (`-D` takes one).
    for _ in 1 2 3 4 5; do
      a shell su 0 "$tables" -D OUTPUT -m owner --uid-owner 10000-99999 '!' -o lo -j pb_sent > /dev/null 2>&1 || break
    done
    a shell su 0 "$tables" -F pb_sent > /dev/null 2>&1 || true
    a shell su 0 "$tables" -X pb_sent > /dev/null 2>&1 || true
  done
}

# Whatever ends the script, a failure or a signal included: the count taken
# out of the phone, and Android's log no longer read.
counting=
logcat=
finish() {
  if [ -n "$counting" ]; then
    uncount || true
  fi
  if [ -n "$logcat" ]; then
    kill "$logcat" 2> /dev/null || true
  fi
}
trap finish EXIT
trap 'exit 1' INT TERM HUP

tools/android-core.sh build "$abi"

tools/phone-test-fixtures.sh

defines=()
if [ -n "${PB_TEST_SERVER:-}" ]; then
  port=${PB_TEST_SERVER##*:}
  # The phone's own 127.0.0.1:<port> reaches this computer's.
  adb -s "$serial" reverse "tcp:$port" "tcp:$port" > /dev/null
  email="phone-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')@core.example.test"
  password="correct horse battery staple phone"
  # Its last line: a device of the account's that has signed in, which the
  # push test asks to sign in from (phone_test.dart).
  known=$(cd core && cargo run --locked --quiet --example test_account -- "$PB_TEST_SERVER" "$email" "$password" | tail -1)
  defines=(--dart-define="PB_TEST_SERVER=$PB_TEST_SERVER" --dart-define="PB_TEST_EMAIL=$email" --dart-define="PB_TEST_PASSWORD=$password"
    --dart-define="PB_TEST_KNOWN_DEVICE=${known% *}" --dart-define="PB_TEST_KNOWN_DEVICE_TYPE=${known#* }")
fi

# Android's log while the tests run, kept on this computer when
# PB_TEST_LOGCAT names a file: if the phone or emulator drops off adb in the
# middle, it's what's left to read (CI prints it).
if [ -n "${PB_TEST_LOGCAT:-}" ]; then
  adb -s "$serial" logcat -c || true
  adb -s "$serial" logcat -v time > "$PB_TEST_LOGCAT" 2>&1 &
  logcat=$!
fi

cd app
# flutter test sometimes never reaches the app it installed: the app starts,
# and nothing more is said until CI's time limit for the step (Android 10's
# emulator, December 2 and 15, 2026). A test starts within seconds of the
# install, so a try that's started none five minutes after it is stopped,
# the app closed, and the file run again, once. A test that fails isn't run
# again. Each test's own output (--reporter expanded): a summary alone says
# nothing about one that didn't finish.
#
# On Android 10's emulator the app can also die before its first test
# starts: the emulator's own GPU library (libOpenglSystemCommon.so) reuses
# memory it has freed when a window's surface is made (docs/phones.md in
# the meta repo, "Android 10's emulator"). Only there, a try whose app was
# installed and died before any test started is run again too, once.
log=$(mktemp)
# Whether a test (or its setUpAll) started after the install: not the file
# loading, nor the summary a run that died at loading ends with.
started() {
  awk '/^Installing / { installed = 1; next }
    installed && /^[0-9]+:[0-9][0-9] \+[0-9]/ && !/: loading / && !/: Some tests failed\.$/ && !/: No tests ran\.?$/ { found = 1; exit }
    END { exit !found }' "$log"
}
android10_emulator() {
  [ "$(a shell getprop ro.build.version.sdk | tr -d '\r')" = 29 ] && [ "$(a shell getprop ro.kernel.qemu | tr -d '\r')" = 1 ]
}
# try FILE [ARGS...]: one run of a test file. 124 asks run (below) for its
# one more try; on that try ($last set) nothing asks for another.
last=
try() {
  : > "$log"
  set -m
  (flutter test "$@" -d "$serial" --reporter expanded 2>&1 | tee "$log") &
  local test=$! installed='' status=0
  set +m
  while kill -0 "$test" 2> /dev/null; do
    if [ -z "$installed" ]; then
      if grep -q '^Installing ' "$log"; then installed=$(date +%s); fi
    elif ! started && [ $(($(date +%s) - installed)) -ge 300 ]; then
      if [ -n "$last" ]; then
        echo "flutter test never reached the app again; closing it." >&2
      else
        echo "flutter test never reached the app; closing it and trying $1 again." >&2
      fi
      # The try's whole process group: Flutter, and the tee it writes to.
      kill -- "-$test" 2> /dev/null || true
      wait "$test" 2> /dev/null || true
      a shell am force-stop com.passbundle.app || true
      return 124
    fi
    sleep 5
  done
  wait "$test" || status=$?
  if [ "$status" != 0 ] && [ -z "$last" ] && grep -q '^Installing ' "$log" && ! started && android10_emulator; then
    echo "The app died before any test in $1 started, as it does now and then on Android 10's emulator, whose own GPU library (libOpenglSystemCommon.so) reuses memory it has freed; trying $1 once more." >&2
    a shell am force-stop com.passbundle.app || true
    return 124
  fi
  return "$status"
}
run() {
  local status=0
  try "$@" || status=$?
  if [ "$status" = 124 ]; then
    status=0
    last=1
    try "$@" || status=$?
    last=
  fi
  return "$status"
}

# The phone tests; autofill_setup_test.dart is tools/android-autofill-test.sh's.
run integration_test/phone_test.dart ${defines[@]+"${defines[@]}"}

# A vault that stays on the phone, made and used with nothing sent. What
# counts is the kernel's own count of every packet an app's uid sends off the
# phone (iptables, through su: an emulator, or a phone with a userdebug
# build), none while the test runs. Packets to loopback aren't counted:
# that's how flutter test talks to the app (its VM service, through adb),
# which Android's own count for the app (TrafficStats) takes in with the
# rest, so that count changes whatever the app does. A name lookup counts
# too: Android's resolver sends it as the app's uid. su rather than adb root,
# which restarts adb under flutter test (on Android 10's emulator, flutter
# test then never reached the app). Where there's no su, it says so, and the
# test still runs.
if a shell su 0 id 2> /dev/null | grep -q "uid=0"; then
  counting=1
  uncount
  for tables in iptables ip6tables; do
    a shell su 0 "$tables" -N pb_sent
    a shell su 0 "$tables" -I OUTPUT -m owner --uid-owner 10000-99999 '!' -o lo -j pb_sent
    # Where the kernel can log them, each one, for what went where.
    a shell su 0 "$tables" -A pb_sent -j LOG --log-prefix pb-sent: > /dev/null 2>&1 || true
  done
else
  echo "There's no su on this phone: what the vault test sends isn't counted." >&2
fi
vault=0
run integration_test/local_vault_test.dart || vault=$?
if [ -n "$counting" ]; then
  read -r packets bytes < <( (a shell su 0 iptables -L OUTPUT -v -x -n; a shell su 0 ip6tables -L OUTPUT -v -x -n) \
    | awk '$3 == "pb_sent" { packets += $1; bytes += $2 } END { print packets + 0, bytes + 0 }')
  if [ "$packets" = 0 ]; then
    echo "Nothing left the phone from an app while the vault test ran (iptables: 0 packets, loopback aside)."
  else
    echo "Apps sent $packets packets ($bytes bytes) off the phone while the vault test ran:" >&2
    (a shell su 0 dmesg 2> /dev/null | grep "pb-sent:" | tail -20 >&2) || true
    vault=1
  fi
  uncount
  counting=
fi
# Then beside accounts in the account menu, five in all. Its sample accounts
# sync as they open, so it isn't counted.
menu=0
run integration_test/local_vault_menu_test.dart || menu=$?
[ "$vault" = 0 ] && [ "$menu" = 0 ]
