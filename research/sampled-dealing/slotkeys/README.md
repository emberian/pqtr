# slotkeys

Dealer-sampled slot keys, one of the two prototypes of the `sampled-dealing` workspace. One maker
generates a stock ML-KEM-768 key per outcome of a slot, shares its secret vector among a body of
holders, proves with hashes alone that the shares rebuild that vector, posts sealed shares and
erases. Holders complain by revealing a committed pair key, and publish their shares once the slot
is decided.

What it backs, what is real and what is assumed, and whether it describes the current scheme are
in [`../README.md`](../README.md); the report is [`../REPORT.md`](../REPORT.md) §1. In short: the
proof system is written from the papers and not reviewed, nothing is proved, pair-key setup is
modelled, and the decapsulation key it assembles derives z by the hash that `pqtr-mpc` has since
replaced (`derive_z` in `src/slot.rs`).

Run from the repository root:

```sh
cargo test --manifest-path research/sampled-dealing/Cargo.toml -p slotkeys
cargo run --manifest-path research/sampled-dealing/Cargo.toml --release -p slotkeys --example slotkeys_bench
```

No test is marked `#[ignore]`. Saved example output: `BENCH.txt`, `BENCH.second-machine.txt`. The
model is `model/slotkeys_model.py`. No mutation list.
