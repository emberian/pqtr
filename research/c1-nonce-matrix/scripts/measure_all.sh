#!/bin/sh
# Every measurement behind REPORT.md section 5.2, to standard output, one "==== <name>" line
# before each run. Run from research/c1-nonce-matrix; split the output into out/<name>.out.
set -eu
cargo build --release --offline --bin c1nm_measure >&2
B=${CARGO_TARGET_DIR:-target}/release/c1nm_measure
R="--params r4096 --n 100 --f 33 --threads 4"
echo "==== measure-toy-n7-g5";             $B --params toy --n 7 --f 2 --variant g5 --v2-prep --threads 2
echo "==== measure-r4096-n100-g5";         $B $R --variant g5 --v2-prep --enc-trials 256
echo "==== measure-r4096-n100-g5-worst";   $B $R --variant g5 --enc-trials 256 --worst-dealers
echo "==== measure-r4096-n100-g6-worst";   $B $R --variant g6 --enc-trials 256 --worst-dealers
echo "==== measure-r4096-n100-g10";        $B $R --variant g10 --enc-trials 64
echo "==== measure-r4096-n100-r48-sampled"; $B $R --variant r48 --dealers 1 --receivers 8
