#!/bin/bash
# Run conformance tests. Cargo runs one at a time across everyone who uses this script; the
# lock is held while a test binary is built and not while it runs.
#   scripts/test.sh                   every conformance test of this crate
#   scripts/test.sh <test> [filter]   one test file of tests/, with test-binary arguments after it
#   scripts/test.sh frel [filter]     the function-release tests, which live in that crate
#                                     (research/function-release-rs/tests/conformance.rs)
# Unless PQTR_CONFORMANCE_RUNNER names a runner, the runner is loaded first
# (`build-runner.sh load`) when model/ or runner/ changed since it was last loaded.
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
mkdir -p "$here/generated"
cd "$here"
lock="$here/generated/.cargo.lock"
locked() { # lockfile command...
  local f=$1; shift
  if command -v flock > /dev/null; then flock "$f" "$@"; else lockf "$f" "$@"; fi
}
digests() {
  if command -v sha256sum > /dev/null; then sha256sum "$@"; else shasum -a 256 "$@"; fi
}

if [ -z "${PQTR_CONFORMANCE_RUNNER:-}" ]; then
  if [ ! -x generated/runner ] || ! digests model/*.ML runner/*.sml | cmp -s - generated/MANIFEST.load; then
    scripts/build-runner.sh load
  fi
fi

# Build the named test targets and print the paths of their binaries.
build() {
  locked "$lock" nice -n 10 cargo test "$@" --no-run --message-format=json \
    | python3 -c '
import json, sys
for line in sys.stdin:
    try:
        m = json.loads(line)
    except ValueError:
        continue
    if m.get("reason") == "compiler-message" and m["message"].get("rendered"):
        sys.stderr.write(m["message"]["rendered"])
    if m.get("reason") == "compiler-artifact" and m.get("executable") and "test" in m["target"]["kind"]:
        print(m["executable"])
    if m.get("reason") == "build-finished" and not m["success"]:
        sys.exit(1)
'
}

if [ "$#" -eq 0 ]; then
  bins="$(build --release -p pqtr-conformance --tests)"
else
  t="$1"; shift
  [ "${1:-}" = "--" ] && shift
  if [ "$t" = frel ]; then
    bins="$(build --release --manifest-path "$here/../../research/function-release-rs/Cargo.toml" --test conformance)"
    cd "$here/../../research/function-release-rs"
  else
    bins="$(build --release -p pqtr-conformance --test "$t")"
  fi
fi
status=0
for b in $bins; do
  echo "== $(basename "$b")"
  nice -n 10 "$b" "$@" || status=$?
done
exit $status
