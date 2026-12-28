#!/usr/bin/env bash
# Checks that the network recorder (core/src/net/recorder.rs), and the calls
# for the app's tests (`pb_test_...`, core/src/ffi.rs), are only in builds with
# the core's test-hooks feature, never a release.
#
#   tools/check-recorder.sh without <build>...  # a release, or any build without the feature
#   tools/check-recorder.sh with <build>...     # a build with it
#
# It looks in each build for what a refused connection fails with, and for
# the module's name in the symbols, where a build still has them (a library
# for Rust or for iOS; a release for a computer or Android has none). The
# second way is how CI knows that the first would find it: if the recorder's
# words change or the compiler stops keeping them, that fails.
#
# The tests' calls go by their names, which every build keeps for each call
# the app can make. So a call that lost its own mark for tests only
# (`#[cfg(feature = "test-hooks")]`) is found too, where nothing else of the
# feature is there. A build with the feature must have some, if it has the
# app's calls at all.
set -euo pipefail

usage() {
  echo "Usage: $0 with|without <build>..." >&2
  exit 2
}
[ $# -ge 2 ] || usage
expected=$1
shift
case "$expected" in with | without) ;; *) usage ;; esac

source="$(dirname "$0")/../core/src/net/recorder.rs"
# Windows' git gives the source Windows' line endings.
words=$(tr -d '\r' < "$source" | sed -n 's/^const REFUSED: &str = "\(.*\)";$/\1/p')
[ -n "$words" ] || { echo "$source doesn't have REFUSED on one line anymore." >&2; exit 1; }

failed=0
for build in "$@"; do
  [ -s "$build" ] || { echo "No build at $build." >&2; exit 1; }
  found=without
  # net::recorder, as either of Rust's kinds of symbol has it.
  if LC_ALL=C grep -a -q -F -e "$words" -e 3net8recorder "$build"; then
    found=with
  fi
  # The words themselves, which every build with it has.
  if [ "$expected" = with ] && ! LC_ALL=C grep -a -q -F -e "$words" "$build"; then
    found=without
  fi
  calls=$(LC_ALL=C grep -a -o -E 'pb_test_[a-z_]+' "$build" | sort -u | tr '\n' ' ' || true)
  if [ "$expected" = without ] && [ -n "$calls" ]; then
    echo "$build has calls that are only for tests: $calls" >&2
    failed=1
  fi
  if [ "$expected" = with ] && [ -z "$calls" ] && LC_ALL=C grep -a -q -F -e pb_accounts "$build"; then
    echo "$build has the app's calls, but none of those for tests." >&2
    failed=1
  fi
  if [ "$found" = "$expected" ]; then
    echo "$build: $found the network recorder, as it should be."
  else
    echo "$build is $found the network recorder." >&2
    failed=1
  fi
done
exit "$failed"
