#!/bin/sh
# What the anchors add to key generation and what they save at release: the same runs of
# mpc_bench in a tree before the anchors (commit a10fa08) and after them, on one machine.
# Run from the repository root of the tree to measure: sh crates/pqtr-mpc/research/anchor-bench.sh [--after]
set -eu
cargo build --release -p pqtr-mpc --example mpc_bench >&2
bench() {
    printf '\n$ mpc_bench %s\n' "$*"
    cargo run --release -q -p pqtr-mpc --example mpc_bench -- "$@"
}
bench --n 100 --keys 8 --detail
bench --n 100 --packed --keys 96 --detail
bench --n 100 --release
bench --n 2000 --release
if [ "${1:-}" = --after ]; then
    bench --n 100 --release --unpacked
    bench --n 2000 --release --unpacked
fi
