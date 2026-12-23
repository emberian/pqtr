#!/bin/bash
# Build the conformance runner in two steps.
#
#   scripts/build-runner.sh export [session ...]   Isabelle: build the export sessions (all, or
#                                                  the named ones) and copy the SML they export
#                                                  into model/, which is tracked
#   scripts/build-runner.sh load                   Poly/ML: load model/ and the drivers of
#                                                  runner/ into a saved state, generated/runner
#   scripts/build-runner.sh [session ...]          both
#
# export needs
#   ISABELLE=<path to the isabelle executable>
#   CONSENSUS_RELEASE_THEORIES=<the isabelle/ directory of the consensus-release theories>
# and takes ISABELLE_USER_HOME (passed to Isabelle as USER_HOME, where its heaps live). The theory
# tree is copied to CONFORMANCE_TREE (default generated/tree) with every session renamed by the
# prefix CONFORMANCE_PREFIX (default CF_), so the build shares no heap with a build of the
# original. All sessions are built by one `isabelle build`. model/MANIFEST records the digest of
# each exported file and the revision of the theories; model/THEORIES the digest of every theory
# the last export was built from.
#
# load needs a Poly/ML 5.9 `poly`: POLY, else `poly` on PATH, else the one of ISABELLE. It is
# quick and runs where the tests run. It fails if any driver or exported file does not load.
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
gen="$here/generated"
model="$here/model"
mkdir -p "$gen"

# lockf on the Mac, flock on Linux
locked() { # lockfile command...
  local f=$1; shift
  if command -v flock > /dev/null; then flock "$f" "$@"; else lockf "$f" "$@"; fi
}
digests() { # files... (relative to the current directory)
  if command -v sha256sum > /dev/null; then sha256sum "$@"; else shasum -a 256 "$@"; fi
}

mode=both
case "${1:-}" in
  export) mode=export; shift ;;
  load) mode=load; shift ;;
  both) shift ;;
esac

export_sessions() {
  : "${ISABELLE:?set ISABELLE to the isabelle executable}"
  : "${CONSENSUS_RELEASE_THEORIES:?set CONSENSUS_RELEASE_THEORIES to the isabelle/ theory directory}"
  local prefix="${CONFORMANCE_PREFIX:-CF_}" tree="${CONFORMANCE_TREE:-$gen/tree}" s r
  isabelle() {
    if [ -n "${ISABELLE_USER_HOME:-}" ]; then
      nice -n 10 env USER_HOME="$ISABELLE_USER_HOME" "$ISABELLE" "$@"
    else
      nice -n 10 "$ISABELLE" "$@"
    fi
  }
  python3 "$here/scripts/prep_tree.py" "$CONSENSUS_RELEASE_THEORIES" "$tree" "$prefix"
  local sessions=()
  if [ "$#" -gt 0 ]; then
    sessions=("$@")
  else
    # every export session that has theories
    for r in "$CONSENSUS_RELEASE_THEORIES"/export/*/ROOT; do
      if grep -q '^  theories' "$r"; then
        sessions+=("$(sed -n 's/^session \([A-Za-z0-9_]*\).*/\1/p' "$r")")
      fi
    done
  fi
  local names=()
  for s in "${sessions[@]}"; do names+=("$prefix$s"); done
  local code="$tree/export/generated/code"
  rm -rf "$code"
  # a session that fails does not stop the others; what was exported is copied, then this fails
  local failed=0
  isabelle build -d "$tree" -d "$tree/export" -e "${names[@]}" || failed=1
  mkdir -p "$model"
  cp "$code"/*.ML "$model/" || failed=1
  # what the export was built from
  local rev="not a git checkout" dirty=""
  if git -C "$CONSENSUS_RELEASE_THEORIES" rev-parse HEAD > /dev/null 2>&1; then
    rev="$(git -C "$CONSENSUS_RELEASE_THEORIES" rev-parse HEAD)"
    dirty="$(git -C "$CONSENSUS_RELEASE_THEORIES" status --porcelain --untracked-files=all -- . | grep -E '\.thy$|ROOTS?$' | awk '{print $2}' | tr '\n' ' ' || true)"
  fi
  ( cd "$tree" && find . \( -name '*.thy' -o -name ROOT -o -name ROOTS \) -not -path './export/generated/*' -print0 \
      | LC_ALL=C sort -z | xargs -0 shasum -a 256 ) > "$model/THEORIES"
  {
    echo "# theories at $rev${dirty:+, with changes not committed there to: $dirty}"
    echo "# sessions of this export: ${sessions[*]}"
    ( cd "$model" && digests *.ML )
  } > "$model/MANIFEST"
  [ "$failed" = 0 ] || { echo "a session did not build: read the log above" >&2; exit 1; }
}

find_poly() {
  if [ -n "${POLY:-}" ]; then echo "$POLY"; return; fi
  if command -v poly > /dev/null; then command -v poly; return; fi
  if [ -n "${ISABELLE:-}" ]; then
    local home
    home="$("$ISABELLE" getenv -b POLYML_HOME)"
    ls "$home"/*/poly | grep -v _32 | head -n 1
    return
  fi
  echo "no Poly/ML: set POLY, put poly on PATH, or set ISABELLE" >&2
  return 1
}

load_runner() {
  local poly tmp f need
  poly="$(find_poly)"
  tmp="$gen/build.$$"
  mkdir -p "$tmp"
  trap 'rm -rf "$tmp"' EXIT
  {
    echo 'val failed = ref false;'
    echo 'fun load f = PolyML.use f handle _ => (failed := true; print ("LOAD FAILED: " ^ f ^ "\n"));'
    echo "load \"$here/runner/00_lib.sml\";"
    for f in "$here"/runner/*.sml; do
      [ "$(basename "$f")" = 00_lib.sml ] && continue
      # a driver names the exported file it needs in its first line: (* requires: <file_prefix> *)
      need="$(sed -n '1s/^(\* requires: \(.*\) \*)$/\1/p' "$f")"
      if [ -z "$need" ] || [ ! -e "$model/$need.ML" ]; then
        echo "print \"LOAD FAILED: $f needs model/$need.ML\\n\"; failed := true;"
      else
        echo "load \"$model/$need.ML\"; load \"$f\";"
      fi
    done
    echo "if !failed then OS.Process.exit OS.Process.failure else ();"
    echo "PolyML.SaveState.saveState \"$tmp/runner.state\";"
  } > "$tmp/load.sml"
  "$poly" -q < "$tmp/load.sml" > "$tmp/load.log" 2>&1 || true
  cp "$tmp/load.log" "$gen/load.log"
  if grep -q "LOAD FAILED" "$gen/load.log" || [ ! -e "$tmp/runner.state" ]; then
    grep -B 12 "LOAD FAILED" "$gen/load.log" || tail -n 40 "$gen/load.log"
    echo "the runner did not load (log: $gen/load.log)" >&2
    exit 1
  fi
  mv "$tmp/runner.state" "$gen/runner.state"
  ( cd "$here" && digests model/*.ML runner/*.sml ) > "$gen/MANIFEST.load"
  cat > "$gen/runner" <<RUN
#!/bin/bash
exec "$poly" -q --eval 'PolyML.SaveState.loadState "$gen/runner.state"; Conf.loop ();'
RUN
  chmod +x "$gen/runner"
  [ "$(echo ping | "$gen/runner")" = "ok pong" ] || { echo "the runner does not answer" >&2; exit 1; }
  echo "built $gen/runner"
}

# One build at a time.
if [ -z "${CONFORMANCE_LOCKED:-}" ]; then
  CONFORMANCE_LOCKED=1 locked "$gen/.build.lock" "$0" "$mode" "$@"
  exit
fi
case "$mode" in
  export) export_sessions "$@" ;;
  load) load_runner ;;
  both) export_sessions "$@"; load_runner ;;
esac
