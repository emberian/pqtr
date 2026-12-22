#!/bin/sh
# Regenerates the measurements of docs/MPC_BENCH.txt (all but the n = 2000 key generation).
# Run from the repository root; the output is the file, below its first line.
set -eu
cargo build --release -p pqtr-mpc --example mpc_bench >&2
bench() {
    printf '\n$ mpc_bench %s\n' "$*"
    cargo run --release -q -p pqtr-mpc --example mpc_bench -- "$@"
}
printf '$ mpc_bench\n'
cargo run --release -q -p pqtr-mpc --example mpc_bench
bench --n 16 --packed --keys 16 --detail
bench --n 100 --packed --keys 12 --detail
bench --n 100 --packed --keys 96 --detail
bench --n 31 --keys 1 --cheat
bench --n 100 --keys 1 --cheat --withhold
bench --n 100 --packed --keys 12 --cheat --withhold --fallback
bench --n 100 --packed --keys 96 --cheat --withhold --fallback
bench --n 100 --release
bench --n 2000 --release
