# pqtr-bench

## What it is

The measuring crate. It has three parts and no protocol of its own.

- `benches/{core,mpc,tske,c1,arith}.rs`: Criterion benchmarks of `pqtr-core`, `pqtr-mpc`,
  `pqtr-tske`, `pqtr-c1` and `pqtr-arith`. They are timed on the process CPU clock, not on wall
  time (`CpuTime` in `src/lib.rs`), so that a sample does not count the time the process spent
  descheduled.
- `src/bin/pqtr-prof.rs`: runs one expensive operation in a loop and prints CPU seconds per call,
  for a sampling profiler and for sizes too slow for Criterion.
- `tests/equivalence.rs`: compares the kernels of `pqtr-arith` with the crate-local code they
  replace, value for value.

It depends on `pqtr-arith`, `pqtr-core`, `pqtr-mpc` and `pqtr-c1`, and on `pqtr-tske` through the
default feature `tske` (`Cargo.toml`). It does not depend on `pqtr-sched`.

## What it backs

- `docs/perf/PROFILE.md`: every table there was measured with this crate ("How these were
  measured"). The medians are in `docs/perf/bench-*.tsv`.
- `docs/perf/ROUND2.md`: the "measured" figures are PROFILE.md's; the rule that a kernel is
  compared in `tests/equivalence.rs` before the code it replaces is removed is stated there.
- `docs/c1/v2/batched-dealing.md` §4 quotes runs of `pqtr-prof`.

`docs/BENCH.md` is not from this crate. It is the benchmark of construction A,
`crates/pqtr-sched/benches/schedule.rs`.

No paper draws on this crate: neither its name, `pqtr-prof`, nor the two documents in `docs/perf/`
appear in `papers/*/main.tex` or `papers/*/OUTLINE-NOTES.md`.

## What is real and what is assumed

Real (computed and checked by this code):

- The benchmarks call the crates' own functions on fixed public inputs from a SplitMix64 generator
  (`Rng` in `src/lib.rs`): hashes, trees, sealing and ML-DSA-65 in `core`; libcrux ML-KEM-768,
  field and sharing operations, key generation and release in `mpc`; the ring, the slot KEM,
  dealing, board checks and release in `tske`; the ring, Gaussian sampling, V3S proving and
  checking, dealings and the identity-based KEM in `c1`.
- `tests/equivalence.rs` compares `pqtr_arith::zq32` with `pqtr-mpc`'s transform, sharing and dot
  products at GF(3329) and with `pqtr-tske`'s transform, products and domain evaluation at
  q = 737281, on random and extreme inputs.
- For `pqtr-c1`, which calls the kernels, it compares them with definitions written out in the
  test file, and it compares digests of `pqtr-c1`'s transforms, challenge matrices, sharings, V3S
  proofs and openings, and whole dealings with the table `PINNED`. The largest pinned cases are at
  n = 2000 with the full parameter set.
- `dealings_checked_together_match_one_at_a_time` checks that a validator which checks the
  dealings of a session together, on any number of threads, reaches for each dealing the result it
  reaches for that dealing alone, in sessions that mix honest dealers with seven kinds of faulty
  dealing.

Assumed, or outside what this crate shows:

- A benchmark is a measurement of running time. It is no evidence about security, and nothing
  here tests a protocol against an adversary.
- CPU time "still moves with cache pressure and with the core the scheduler picks" (`src/lib.rs`).
  PROFILE.md says its machines were loaded and that single figures on one of them are good to
  about 15% ("How these were measured"). Compare figures from one run.
- Every benchmark and every `pqtr-prof` operation is one process. A "pool check" is a loop over
  dealings and `mpc-generate` runs the whole simulated network; no network or chain is involved.
  Validator keys come from `pqtr_c1::msg::trusted_setup` with a fixed seed
  (`src/bin/pqtr-prof.rs`, `benches/c1.rs`).
- Signature verification inside `pqtr-c1` is memoised per message object by the harness, so
  `header-valid` does not include the ML-DSA verification (PROFILE.md, "How these were measured").
- That the digests in `PINNED` were produced by `pqtr-c1` while it still had its own transform,
  expansion, sharing and projection code is the statement of the comment above the table. What
  the test itself shows is that `pqtr-c1`'s outputs have not changed since the digests were
  recorded.
- The `old` benchmarks in `benches/arith.rs` are copies, kept in that file, of loops that
  `pqtr-c1` no longer contains.
- `unsafe` code: two `libc` calls in `src/lib.rs` (the process CPU clock, and on macOS the thread's
  scheduling class).

## Whether it describes the current scheme

The benchmarks and the binary follow the other crates through path dependencies, so they measure
whatever is in the tree. The documents are older than the code in one respect: the summary of
`docs/perf/PROFILE.md` (dated 2026-12-21) says that nothing in `pqtr-c1` calls the kernels, and
its columns for "pqtr-c1 today" are for that code, while `pqtr-c1` now imports them
(`crates/pqtr-c1/src/ring.rs`, `shamir.rs`, `v3s.rs`); `docs/perf/ROUND2.md` records the switch.

## How to run

From the repository root.

Tests:

```sh
cargo test --manifest-path crates/pqtr-bench/Cargo.toml --release --test equivalence
cargo test --manifest-path crates/pqtr-bench/Cargo.toml --release --test equivalence --no-default-features
```

The second form leaves `pqtr-tske` out (and with it `small_field_kernels_match_tske`), for use
while that crate's sources are being mutated in place (`Cargo.toml`). No test is marked
`#[ignore]`. The heaviest are the pinned V3S, sharing and dealing tests, which run the full
parameter sets at up to n = 2000. When a pin fails the test prints the entries that are missing or
different in the form of the table.

Benchmarks:

```sh
cargo bench -p pqtr-bench --bench core     # or mpc, tske, c1, arith
```

20 samples, 0.5 s of warm-up and a 2 s target per benchmark; `PQTR_BENCH_SECS` changes the target
(`src/lib.rs`). The `tske` bench needs the `tske` feature.

Profiling driver, as its header reads in the tree:

```sh
cargo run --profile bench -p pqtr-bench --bin pqtr-prof -- <op> [--n N] [--secs S] [--params r4096|n2000]
```

Operations: `c1-prep-deal`, `c1-dkg-deal`, `c1-prep-receive`, `c1-dkg-receive`, `c1-challenge`,
`c1-v3s`, `c1-prep-pool`, `c1-dkg-pool`, `mpc-generate`, `tske-dkg`, `tske-dealer`. It prints its
process id and then, for each operation, CPU seconds per call over the calls that fit in `--secs`
(default 10) at `--n` validators (default 100). The pool operations take
`[--dealers K] [--threads 1,4,12] [--gen-threads T] [--pin 1,2,3]` and print wall and CPU seconds
for each thread count.

There are no examples. No mutation list.
