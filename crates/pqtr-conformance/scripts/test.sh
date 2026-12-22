#!/bin/bash
# Run conformance tests, one cargo process at a time across everyone who uses this script.
#   scripts/test.sh                 every conformance test
#   scripts/test.sh <test> [args]   one test file of tests/, with cargo test arguments after it
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
mkdir -p "$here/generated"
cd "$here"
if [ "$#" -eq 0 ]; then
  exec lockf "$here/generated/.cargo.lock" nice -n 10 cargo test -p pqtr-conformance
fi
t="$1"; shift
exec lockf "$here/generated/.cargo.lock" nice -n 10 cargo test -p pqtr-conformance --test "$t" "$@"
