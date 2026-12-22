# sparse

Sparse one-shot dealing, one of the two prototypes of the `sampled-dealing` workspace. Each batch
of random sharings is dealt by a few hundred validators who select themselves by a private
hash-based lottery, speak once and erase; every validator receives. Faults are settled from posted
data and from pair keys that recipients reveal, and a fixed matrix extracts the sharings.

What it backs, what is real and what is assumed, and whether it describes the current scheme are
in [`../README.md`](../README.md); the report is [`PART2.md`](PART2.md), summarised in
[`../REPORT.md`](../REPORT.md) §2. In short: pair keys, the chain and the beacon are stand-ins in
the harness, every packed byte count is a model, adaptive security is argued and not proved, and
the crate is not integrated with `crates/pqtr-mpc`.

Run from the repository root:

```sh
cargo test --manifest-path research/sampled-dealing/Cargo.toml -p sparse
cargo test --manifest-path research/sampled-dealing/Cargo.toml --release -p sparse -- --ignored --nocapture --test-threads=1 real_size
cargo run --manifest-path research/sampled-dealing/Cargo.toml --release -p sparse --example lottery_bench
```

The second command runs the three ignored `real_size_*` tests (n = 2,000 and 4,000). Saved
outputs are in `results/`; the cost model is `model/cost.py`.

Mutation list: `results/mutations.out`, ten changes to `src/dealing.rs` applied by hand, each
followed by the fast test suite. No script reapplies them.
