#!/bin/sh
# The runs of the report (docs/reports/pqtr-c1-v2.md section 14.3), one after another, on one
# host over loopback:  sh crates/pqtr-c1-node/runs.sh BINARY OUTDIR
# BINARY is target/release/c1-node; OUTDIR must not exist. Each run's figures are the output of
# `c1-node check`, in OUTDIR/<run>.txt.
set -eu
bin=$1; out=$2
mkdir -p "$out"
here=$(dirname "$0")
run() {
  name=$1; shift
  python3 "$here/run.py" --bin "$bin" --tick-ms 1000 --out "$out/$name" "$@" > "$out/$name.txt" 2>&1 || echo "$name: check failed" >> "$out/$name.txt"
}
run n4-all --n 4 --heights 8
run n4-silent --n 4 --heights 8 --silent 3
run n4-restart --n 4 --heights 8 --kill 2@17000:25000
run n7-all --n 7 --heights 8
run n7-silent-restart --n 7 --heights 8 --silent 6 --kill 2@17000:25000
