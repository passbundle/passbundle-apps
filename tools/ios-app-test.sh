#!/usr/bin/env bash
# The app's tests on an iPhone simulator (docs/phones.md, "Order and tests"):
# builds the core for iOS (tools/ios-core.sh), makes the test's fixtures
# (tools/phone-test-fixtures.sh), and runs app/integration_test on a booted
# (or newly booted) iPhone simulator. Needs Xcode, Flutter, the Rust targets
# (rustup target add aarch64-apple-ios aarch64-apple-ios-sim), and openssl.
#
# With PB_TEST_SERVER set to a test server on this Mac (tools/test-server.sh,
# http://127.0.0.1:<port>), which the simulator reaches as the Mac does, the
# test also signs in to it with a new account.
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

tools/ios-core.sh build
tools/phone-test-fixtures.sh
device=$(tools/ios-core.sh simulator)

defines=()
if [ -n "${PB_TEST_SERVER:-}" ]; then
  email="iphone-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')@core.example.test"
  password="correct horse battery staple iphone"
  (cd core && cargo run --locked --quiet --example test_account -- "$PB_TEST_SERVER" "$email" "$password") > /dev/null
  defines=(--dart-define="PB_TEST_SERVER=$PB_TEST_SERVER" --dart-define="PB_TEST_EMAIL=$email" --dart-define="PB_TEST_PASSWORD=$password")
fi
# Where the test saves the screens it draws, for looking at (CI's artifacts).
mkdir -p app/build/ios-screens
defines+=(--dart-define="PB_SHOTS=$PWD/app/build/ios-screens")

cd app
# The simulator sometimes never finishes installing or launching the app
# after the build (simctl stalls, with no output). A try that's said nothing
# for five minutes after Xcode's build is done (a running test speaks within
# a minute), or that's still going after 15 minutes (the test takes 5), is
# stopped, the simulator restarted, and the test run again, up to three
# times; a test that fails isn't run again.
log=$(mktemp)
try() {
  : > "$log"
  set -m
  (flutter test integration_test/phone_test.dart -d "$device" ${defines[@]+"${defines[@]}"} 2>&1 | tee "$log") &
  local test=$! waited=0 quiet
  set +m
  while kill -0 "$test" 2> /dev/null; do
    quiet=$(($(date +%s) - $(stat -f %m "$log")))
    if [ "$waited" -ge 900 ] || { grep -q "Xcode build done" "$log" && [ "$quiet" -ge 300 ]; }; then
      echo "The test stalled on the simulator; restarting it." >&2
      # The test's whole process group: Flutter, and the simctl it waits on.
      kill -- "-$test" 2> /dev/null || true
      wait "$test" 2> /dev/null || true
      xcrun simctl shutdown "$device" || true
      xcrun simctl boot "$device"
      xcrun simctl bootstatus "$device" -b > /dev/null
      return 124
    fi
    sleep 5
    waited=$((waited + 5))
  done
  wait "$test"
}
status=124
for _ in 1 2 3; do
  [ "$status" = 124 ] || break
  status=0
  try || status=$?
done
[ "$status" = 0 ] || exit "$status"

# The AutoFill extension, inside the app the tests ran: iOS's credential
# provider, with the entitlements it needs (AutoFill, the App Group and
# Keychain group it shares with the app), and the core linked in.
built=$(find build/ios -path '*iphonesimulator*' -name Runner.app -type d | head -1)
[ -n "$built" ] || { echo "No built app under app/build/ios." >&2; exit 1; }
extension="$built/PlugIns/AutoFill.appex"
[ "$(plutil -extract NSExtension.NSExtensionPointIdentifier raw "$extension/Info.plist")" = com.apple.authentication-services-credential-provider-ui ] \
  || { echo "The extension isn't iOS's credential provider." >&2; exit 1; }
# The extension's are in its code signature, where the simulator's Settings
# and AutoFill read them (ENTITLEMENTS_DESTINATION in AutoFill.xcconfig); the
# app's are in its binary, as simulator builds keep them.
needed=(com.apple.developer.authentication-services.autofill-credential-provider group.com.passbundle.app com.passbundle.app.shared)
entitlements=$(codesign -d --entitlements - --xml "$extension" 2> /dev/null || true)
for one in "${needed[@]}"; do
  grep -q "$one" <<< "$entitlements" || {
    echo "The extension's signature is missing $one:" >&2
    codesign -d --entitlements - "$extension" >&2 || true
    exit 1
  }
  grep -aq "$one" "$built/Runner" || { echo "The app is missing the entitlement $one." >&2; exit 1; }
done
# Xcode's debug builds keep an executable's code in a .debug.dylib beside it.
binaries=("$extension/AutoFill")
[ -f "$extension/AutoFill.debug.dylib" ] && binaries+=("$extension/AutoFill.debug.dylib")
[ "$(nm -gU "${binaries[@]}" 2> /dev/null | grep -c '_pb_fillable$')" -gt 0 ] || { echo "The extension doesn't have the core." >&2; exit 1; }
# It provides passkeys too (iOS 17 and later), signing with the core.
[ "$(plutil -extract NSExtension.NSExtensionAttributes.ASCredentialProviderExtensionCapabilities.ProvidesPasskeys raw "$extension/Info.plist")" = true ] \
  || { echo "The extension doesn't say it provides passkeys." >&2; exit 1; }
[ "$(nm -gU "${binaries[@]}" 2> /dev/null | grep -c '_pb_passkey_assert$')" -gt 0 ] || { echo "The extension can't sign with a passkey." >&2; exit 1; }
# And that PassBundle takes passwords another app hands over (iOS 26 and
# later): the extension says so, and the app opens for the hand-off.
capabilities=NSExtension.NSExtensionAttributes.ASCredentialProviderExtensionCapabilities
[ "$(plutil -extract "$capabilities.SupportsCredentialExchange" raw "$extension/Info.plist")" = true ] \
  && [ "$(plutil -extract "$capabilities.SupportedCredentialExchangeVersions.0" raw "$extension/Info.plist")" = 1.0 ] \
  && [ "$(plutil -extract NSUserActivityTypes.0 raw "$built/Info.plist")" = ASCredentialExchangeActivity ] \
  || { echo "PassBundle doesn't say it takes passwords from another app." >&2; exit 1; }
echo "The AutoFill extension is in the app, with its entitlements and the core, for passwords and passkeys, and for another app's."
