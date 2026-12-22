#!/bin/bash
# Build the conformance runner: export SML from the Isabelle models and load it, with the
# drivers in runner/, into a saved Poly/ML state.
#
#   ISABELLE=<path to the isabelle executable> \
#   CONSENSUS_RELEASE_THEORIES=<the isabelle/ directory of the consensus-release theories> \
#   scripts/build-runner.sh [session ...]
#
# ISABELLE_USER_HOME, if set, is passed to Isabelle as USER_HOME (where its heaps live).
# The theory tree is copied to CONFORMANCE_TREE (default generated/tree) with every session
# renamed by the prefix CONFORMANCE_PREFIX (default CF_), so the build shares no heap with a
# build of the original. Everything else this writes is under generated/, which is not tracked.
set -euo pipefail
# one build at a time
if [ -z "${CONFORMANCE_LOCKED:-}" ]; then
  mkdir -p "$(dirname "$0")/../generated"
  CONFORMANCE_LOCKED=1 exec lockf "$(dirname "$0")/../generated/.build.lock" "$0" "$@"
fi
here="$(cd "$(dirname "$0")/.." && pwd)"
: "${ISABELLE:?set ISABELLE to the isabelle executable}"
: "${CONSENSUS_RELEASE_THEORIES:?set CONSENSUS_RELEASE_THEORIES to the isabelle/ theory directory}"
prefix="${CONFORMANCE_PREFIX:-CF_}"
threads="${CONFORMANCE_THREADS:-2}"
gen="$here/generated"
tree="${CONFORMANCE_TREE:-$gen/tree}"
mkdir -p "$gen"
isabelle() {
  if [ -n "${ISABELLE_USER_HOME:-}" ]; then
    nice -n 10 env USER_HOME="$ISABELLE_USER_HOME" "$ISABELLE" "$@"
  else
    nice -n 10 "$ISABELLE" "$@"
  fi
}

# CONFORMANCE_REFRESH=export copies only export/ again and keeps the rest of an earlier copy.
python3 "$here/scripts/prep_tree.py" "$CONSENSUS_RELEASE_THEORIES" "$tree" "$prefix" ${CONFORMANCE_REFRESH:-}

if [ "$#" -gt 0 ]; then
  sessions=("$@")
else
  # every export session that has theories
  sessions=()
  for r in "$CONSENSUS_RELEASE_THEORIES"/export/*/ROOT; do
    if grep -q '^  theories' "$r"; then
      sessions+=("$(sed -n 's/^session \([A-Za-z0-9_]*\).*/\1/p' "$r")")
    fi
  done
fi
for s in "${sessions[@]}"; do
  isabelle build -d "$tree" -d "$tree/export" -o threads="$threads" -e "$prefix$s"
done

# The exported SML, the drivers and the loop, in one saved state. A structure or driver that
# does not load is reported and left out; the rest of the runner is still built.
code="$tree/export/generated/code"
polyml_home="$(isabelle getenv -b POLYML_HOME)"
poly="$(ls "$polyml_home"/*/poly | grep -v _32 | head -n 1)"
tmp="$gen/build.$$"
mkdir -p "$tmp"
trap 'rm -rf "$tmp"' EXIT
{
  echo 'fun load f = PolyML.use f handle _ => print ("LOAD FAILED: " ^ f ^ "\n");'
  echo "PolyML.use \"$here/runner/00_lib.sml\";"
  for f in "$here"/runner/*.sml; do
    [ "$(basename "$f")" = 00_lib.sml ] && continue
    # a driver names the exported file it needs in its first line: (* requires: <file_prefix> *)
    need="$(sed -n '1s/^(\* requires: \(.*\) \*)$/\1/p' "$f")"
    if [ -n "$need" ] && [ -e "$code/$need.ML" ]; then
      echo "load \"$code/$need.ML\"; load \"$f\";"
    fi
  done
  echo "PolyML.SaveState.saveState \"$tmp/runner.state\";"
} > "$tmp/load.sml"
"$poly" -q < "$tmp/load.sml" > "$tmp/load.log" 2>&1 || true
cp "$tmp/load.log" "$gen/load.log"
test -e "$tmp/runner.state" || { tail -n 40 "$gen/load.log"; exit 1; }
mv "$tmp/runner.state" "$gen/runner.state"
grep -B 12 "LOAD FAILED" "$gen/load.log" || true

# What the runner was built from: every theory source and driver, by digest.
( cd "$tree" && find . \( -name '*.thy' -o -name ROOT \) -not -path './export/generated/*' -print0 | LC_ALL=C sort -z | xargs -0 shasum -a 256 ) > "$gen/MANIFEST.theories"
( cd "$here/runner" && shasum -a 256 *.sml ) > "$gen/MANIFEST.drivers"

cat > "$gen/runner" <<RUN
#!/bin/bash
exec "$poly" -q --eval 'PolyML.SaveState.loadState "$gen/runner.state"; Conf.loop ();'
RUN
chmod +x "$gen/runner"
echo ping | "$gen/runner"
echo "built $gen/runner"
