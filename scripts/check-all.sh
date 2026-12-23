#!/usr/bin/env bash
# Whole-tree check: every Cargo workspace in the repository, one cargo process at a time.
#
#   scripts/check-all.sh                 every stage but test, conformance and demo
#   scripts/check-all.sh check fmt       only the named stages
#   scripts/check-all.sh test            every package's fast tests (heavy ones skipped by name, below)
#   scripts/check-all.sh --only research/srpw check test
#
# The Mac takes no lane builds: run this on the shared Linux build box, through the remote runner,
# on a clean export of a commit (`git archive`), one run at a time, and wait if the box is busy.
# (Isabelle's launcher on the Mac refuses `build` for the same reason.) The stages lints and
# mutations build nothing and may run anywhere.
#
# Before a commit that changes a public type: `scripts/check-all.sh check wasm`, and `test` for
# the crates that use the type. A crate under research/ or demo/ is a workspace of its own, so
# `cargo check --workspace` at the root does not see that it broke.
#
# Stages: check        cargo check --workspace --all-targets, with --locked where there is a lock file
#         clippy       cargo clippy --workspace --all-targets --no-deps
#         fmt          cargo fmt -p <each package of the workspace> -- --check
#         lints        scripts/lint-table.py: one lint table, `unsafe` only where it is allowed
#         mutations    scripts/mutation-sites.py: every entry of every mutation list still names
#                      one place in the sources (no mutation is run)
#         wasm         cargo check of the browser demo for wasm32-unknown-unknown
#         test         cargo test -p <package>, one package at a time, minus heavy_skips()
#         conformance  the tests of crates/pqtr-conformance and of function-release-rs that run
#                      the code beside the Isabelle models. The models' exported SML is in the
#                      tree (crates/pqtr-conformance/model/); this stage loads it into a runner
#                      with this machine's Poly/ML (`build-runner.sh load`: POLY, `poly` on PATH,
#                      or ISABELLE), or takes PQTR_CONFORMANCE_RUNNER, and fails any test that
#                      cannot compare. Without a Poly/ML it is recorded as "not run". The `test`
#                      stage leaves pqtr-conformance out; there the function-release target
#                      passes without comparing anything unless a runner is built
#         demo         the demo's build.sh, then check.mjs in a browser on a copy of the page.
#                      Needs wasm-bindgen, wasm-opt, node and PLAYWRIGHT=<path of index.mjs>;
#                      without them "not run"
#
# A workspace is any tracked Cargo.toml with a [workspace] table: the root (crates/*) and each
# standalone crate under research/ and demo/. Untracked copies are not checked (in a copy of
# the tree that has no .git directory, every manifest found is taken).
#
# check and clippy fail on a compile error and on any warning in one of the workspace's own
# packages. When cargo stops at a compile error, the packages it reported no warnings for are
# recorded as "unknown", since cargo may not have reached them. Clippy runs at warning level,
# not with warnings denied, so that a lint in one crate does not hide the crates that depend on
# it; warnings of path dependencies outside the workspace are not counted against it (they are
# counted where that crate is a member).
#
# Output: one log per workspace (or package) and stage under $PQTR_CHECK_OUT (default: a fresh
# temporary directory), and summary.tsv there: workspace, package ("-" for a stage that covers
# the workspace), stage, result, cargo's exit code, the number of warnings (for fmt: files that
# differ), seconds, and for tests the passed/failed/ignored/filtered-out counts. The exit
# status is 0 only when every stage that ran passed everywhere. A failure does not stop the run.
#
# The run respects CARGO_TARGET_DIR if the caller sets it; by default each workspace builds
# into its own target directory.

set -u
set -o pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root" || exit 2

only=""
stages=""
while [ $# -gt 0 ]; do
  case "$1" in
    --only) only="$2"; shift 2 ;;
    check|clippy|fmt|lints|mutations|test|wasm|conformance|demo) stages="$stages $1"; shift ;;
    -h|--help) sed -n '2,/^$/p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
[ -n "$stages" ] || stages="check clippy fmt lints mutations wasm"

out=${PQTR_CHECK_OUT:-$(mktemp -d "${TMPDIR:-/tmp}/pqtr-check.XXXXXX")}
mkdir -p "$out" || exit 2
summary="$out/summary.tsv"
[ -f "$summary" ] || printf 'workspace\tpackage\tstage\tresult\trc\twarnings\tseconds\tpassed\tfailed\tignored\tfiltered\n' > "$summary"

# Tests that are measurements or long simulations, skipped by the fast run: substrings of test
# paths, passed to the test binary as `--skip`. A crate's owner keeps its line current. Tests
# marked #[ignore] need no entry. To run what is skipped: `cargo test -p <package> <name>`.
heavy_skips() { # workspace package
  case "$1:$2" in
    .:pqtr-c1)  echo "n100 worst_case_dealers hint_bound_tail" ;;
    .:pqtr-mpc) echo "n_2000" ;;
    *) echo "" ;;
  esac
}

# Extra arguments to `cargo test` for a workspace. Crates whose manifest sets an optimised
# [profile.test] run in it; the others are too slow unoptimised and run in release.
test_args() { # workspace
  case "$1" in
    .|research/function-release-rs|research/algebraic-timelock/isogeny/solver-rs) echo "--release" ;;
    *) echo "" ;;
  esac
}

# Tracked manifests; in a copy of the tree without its .git directory, every manifest found.
manifests() {
  if git rev-parse --is-inside-work-tree > /dev/null 2>&1; then
    git ls-files '*Cargo.toml'
  else
    find . -name Cargo.toml -not -path '*/target/*' -not -path './target-*' | sed 's|^\./||' | sort
  fi
}

workspaces() {
  manifests | while read -r m; do
    if grep -q '^\[workspace\]' "$m"; then dirname "$m"; fi
  done
}

# The names of a workspace's own packages, one per line.
members() { # workspace
  cargo metadata --no-deps --format-version 1 --manifest-path "$1/Cargo.toml" 2>/dev/null |
    python3 -c 'import json, sys
for p in json.load(sys.stdin)["packages"]: print(p["name"])'
}

# Warnings cargo attributes to a package in a log ("warning: `name` (lib) generated 3 warnings"),
# summed over its targets.
package_warnings() { # log package
  awk -v pkg="\`$2\`" '$1 == "warning:" && $2 == pkg && /generated [0-9]+ warning/ {
    for (i = 3; i <= NF; i++) if ($i == "generated") n += $(i + 1)
  } END { print n + 0 }' "$1"
}

fail=0

record() { # workspace package stage rc warnings seconds [passed failed ignored filtered]
  local result=ok
  if [ "$4" -ne 0 ] || [ "$5" -ne 0 ] || [ "${8:-0}" -ne 0 ]; then
    result=FAIL
    fail=1
  fi
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$1" "$2" "$3" "$result" "$4" "$5" "$6" "${7:-}" "${8:-}" "${9:-}" "${10:-}" >> "$summary"
  [ "$result" = ok ] || echo "   FAILED: $1 $2 $3 (rc=$4, warnings=$5${8:+, failed tests=$8})" >&2
}

logname() { # workspace [package]
  local name
  name=$(echo "$1" | tr '/' '_'); [ "$1" = . ] && name=workspace
  echo "$out/$name${2:+.$2}"
}

# A stage over a whole workspace; warnings are recorded per package.
run_stage() { # workspace stage command...
  local ws=$1 stage=$2; shift 2
  local log t0=$SECONDS rc pkg w total=0
  log="$(logname "$ws").$stage.log"
  echo "== $ws: $stage" >&2
  nice -n 10 "$@" > "$log" 2>&1
  rc=$?
  case "$stage" in
    fmt)
      w=$(grep '^Diff in ' "$log" | sed -e 's/^Diff in //' -e 's/:[0-9]*:$//' | sort -u | wc -l | tr -d ' ')
      record "$ws" - fmt "$rc" "$w" "$((SECONDS - t0))" ;;
    *)
      for pkg in $(members "$ws"); do
        w=$(package_warnings "$log" "$pkg")
        total=$((total + w))
        if [ "$rc" -ne 0 ] && [ "$w" -eq 0 ]; then
          # Cargo stopped at an error: a package with no warnings may not have been built.
          printf '%s\t%s\t%s\tunknown\t-\t-\t0\n' "$ws" "$pkg" "$stage" >> "$summary"
        else
          record "$ws" "$pkg" "$stage" 0 "$w" 0
        fi
      done
      # A compile error is recorded against the workspace; the log names the package.
      [ "$rc" -eq 0 ] && [ "$total" -eq 0 ] && echo "   ok" >&2
      record "$ws" - "$stage" "$rc" 0 "$((SECONDS - t0))" ;;
  esac
}

run_tests() { # workspace package [test target]
  local ws=$1 pkg=$2 target=${3:-} log t0=$SECONDS rc skips="" s
  log="$(logname "$ws" "$pkg")${target:+.$target}.test.log"
  for s in $(heavy_skips "$ws" "$pkg"); do skips="$skips --skip $s"; done
  echo "== $ws: test $pkg${target:+ ($target)}" >&2
  # shellcheck disable=SC2046,SC2086
  nice -n 10 cargo test --manifest-path "$ws/Cargo.toml" -p "$pkg" ${target:+--test "$target"} $(test_args "$ws") -- $skips > "$log" 2>&1
  rc=$?
  # "test result: ok. 22 passed; 0 failed; 3 ignored; 0 measured; 1 filtered out; finished in 0.61s"
  record "$ws" "$pkg" "${target:-test}" "$rc" 0 "$((SECONDS - t0))" \
    "$(awk '/^test result:/ {n += $4} END {print n + 0}' "$log")" \
    "$(awk '/^test result:/ {n += $6} END {print n + 0}' "$log")" \
    "$(awk '/^test result:/ {n += $8} END {print n + 0}' "$log")" \
    "$(awk '/^test result:/ {n += $12} END {print n + 0}' "$log")"
}

# A stage over the whole tree that is one command.
run_tree() { # stage command...
  local stage=$1 t0=$SECONDS rc; shift
  echo "== tree: $stage" >&2
  nice -n 10 "$@" > "$out/tree.$stage.log" 2>&1
  rc=$?
  [ "$rc" -eq 0 ] || cat "$out/tree.$stage.log" >&2
  record tree - "$stage" "$rc" 0 "$((SECONDS - t0))"
}

not_run() { # stage reason
  echo "== tree: $1 NOT RUN: $2" >&2
  printf 'tree\t-\t%s\tnot run\t-\t-\t0\n' "$1" >> "$summary"
}

conformance() {
  local runner=${PQTR_CONFORMANCE_RUNNER:-}
  if [ -z "$runner" ]; then
    if [ -z "${POLY:-}" ] && [ -z "${ISABELLE:-}" ] && ! command -v poly > /dev/null; then
      not_run conformance "no Poly/ML: set POLY, put poly on PATH, or set ISABELLE"
      return
    fi
    runner=$root/crates/pqtr-conformance/generated/runner
    rm -f "$runner"
    run_tree conformance-runner crates/pqtr-conformance/scripts/build-runner.sh load
    [ -x "$runner" ] || return
  fi
  export PQTR_CONFORMANCE_RUNNER=$runner PQTR_CONFORMANCE_REQUIRE=1
  run_tests . pqtr-conformance
  run_tests research/function-release-rs function-release conformance
  unset PQTR_CONFORMANCE_REQUIRE
}

demo() {
  local tool page="$out/demo-page"
  for tool in wasm-bindgen wasm-opt node; do
    command -v "$tool" > /dev/null || { not_run demo "no $tool"; return; }
  done
  [ -f "${PLAYWRIGHT:-}" ] || { not_run demo "PLAYWRIGHT does not name a file"; return; }
  run_tree demo-build demo/clearing-price/build.sh
  # check.mjs retakes the screenshots beside the page it drives, so it gets a copy.
  mkdir -p "$page/docs" &&
    cp demo/clearing-price/{index.html,style.css,app.js,engine.js,check.mjs} "$page/" &&
    run_tree demo-page node "$page/check.mjs"
}

for stage in $stages; do
  [ -z "$only" ] || break
  case "$stage" in
    lints) run_tree lints python3 -I scripts/lint-table.py ;;
    mutations) run_tree mutations python3 -I scripts/mutation-sites.py ;;
    conformance) conformance ;;
    demo) demo ;;
  esac
done

for ws in $(workspaces); do
  if [ -n "$only" ] && [ "$ws" != "$only" ]; then continue; fi
  m="$ws/Cargo.toml"
  for stage in $stages; do
    case "$stage" in
      # A lock file that a dependency's manifest has outrun is an error here.
      check)  run_stage "$ws" check cargo check $([ -f "$ws/Cargo.lock" ] && echo --locked) --manifest-path "$m" --workspace --all-targets ;;
      clippy) run_stage "$ws" clippy cargo clippy --manifest-path "$m" --workspace --all-targets --no-deps ;;
      fmt)
        # Named packages only: `--all` would also format path dependencies outside the workspace.
        pkgs=""
        for pkg in $(members "$ws"); do pkgs="$pkgs -p $pkg"; done
        # shellcheck disable=SC2086
        run_stage "$ws" fmt cargo fmt --manifest-path "$m" $pkgs -- --check ;;
      test)
        # pqtr-conformance's tests compare only in the conformance stage
        for pkg in $(members "$ws"); do
          [ "$pkg" = pqtr-conformance ] || run_tests "$ws" "$pkg"
        done ;;
      wasm)
        if [ "$ws" = demo/clearing-price/wasm ]; then
          if rustup target list --installed 2>/dev/null | grep -q '^wasm32-unknown-unknown$'; then
            run_stage "$ws" wasm cargo check --manifest-path "$m" --target wasm32-unknown-unknown
          else
            echo "== $ws: wasm skipped (rustup target wasm32-unknown-unknown is not installed)" >&2
          fi
        fi ;;
    esac
  done
done

echo "summary: $summary" >&2
column -t -s "$(printf '\t')" "$summary" >&2
exit $fail
