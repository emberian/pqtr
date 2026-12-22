# pqtlp-solver

## What it is

A Rust port, for measurement, of the solver's per-puzzle sequential path in the isogeny time-lock
puzzle of Agrawal, Basso and Patranabis (eprint 2026/2306), whose own prototype is in SageMath.

In that puzzle a maker who knows the endomorphism ring of a supersingular curve E hides a secret
behind the pushforward of a random isogeny from E through a long public 2-isogeny walk. The maker
computes the result through a short isogeny; the solver has no shortcut and pushes the isogeny
through the walk one chunk of 67 steps at a time. This program does the solver's work for one
puzzle, checks it against the SageMath prototype, times it, and counts its field operations and
the depth of their dependency graph. The question it serves is in the report: whether such a
puzzle could be the deadline fallback that opens a secret when its holders withhold.

The parties are a maker and a solver; only the solver is here. A separate workspace: nothing in
`crates/` depends on it, and it depends on no crate of this repository (`Cargo.toml`).

## What it backs

- Report: `research/algebraic-timelock/REPORT.md` §2.
- Notes with the measurements: `research/algebraic-timelock/isogeny/NOTES.md` §4; saved outputs in
  `research/algebraic-timelock/isogeny/out/`.

No paper draws on this crate.

## What is real and what is assumed

Real (computed and checked by this code):

- The chunk step over GF(p^2), p = 3 * 2^324 - 1: x-only isogeny chains, a three-point ladder,
  torsion bases, Tate pairings of order 2^324, Pohlig-Hellman logarithms, and the two-dimensional
  isogeny of degree 2^257 (`src/solver_gen.rs`; `src/theta_rs/`).
- Agreement with the SageMath prototype: the mode `time` asserts the j-invariant of every
  intermediate curve and of the final curve against the values in an exported puzzle. Two exports
  are in `../vectors/` (3 and 6 chunks), and the saved runs print `MATCH` for both
  (`src/run.rs`; `../out/laptop_arm.out`, `../out/desktop_x86.out`).
- Operation counts and critical-path depth of one chunk, from the same solver code instantiated
  over a field type that counts multiplications, squarings, inversions and square roots and
  carries a depth with every value (`src/counted.rs`; `../out/count_p6.out`).
- `src/theta_rs/` is vendored from the Theta-Rust code of Dartois, Maino, Pope and Robert (MIT
  licence, `src/theta_rs/LICENSE-THETA-MIT`; commit and local changes in `src/theta_rs/mod.rs`).
  One of its ten splitting matrices was replaced, because the upstream one is singular
  (`src/theta_rs/theta.rs`, comment "Local fix"; NOTES.md §4.1).

Assumed, or not here:

- The maker (setup and puzzle generation) and the walk side of the solver are not ported. The
  program reads them from a file that `../export_puzzle.py` writes with the SageMath prototype,
  which is not in this repository (NOTES.md §4.1, §4.4).
- That a puzzle takes time rests on a conjecture this code does not test: no parallel algorithm
  computes the pushforward in depth below the length of the walk. NOTES.md §3 found no
  cryptanalysis of it; it is stated asymptotically and in walk steps, while of about 1,300 chained
  operations per chunk 67 are walk steps. The maker's trapdoor rests on the endomorphism ring
  problem at a 326-bit prime (REPORT.md §1, §2).
- The depth figure is the depth of this program. Values that pass through integers are charged
  the depth of everything that had reached control flow, which over-counts, and a wider machine
  could restructure the computation; the ratio of work to depth is a lower bound on the parallel
  speed-up available (NOTES.md §4.5). The depths of an inversion and of a square root are
  parameters of the counter.
- The gap to custom hardware in the report multiplies the measured width by a multiplier latency
  ratio taken by analogy; nothing was measured on hardware (NOTES.md §4.6).
- Timings were taken on busy machines and the reports use minima (NOTES.md §4.4). The saved runs
  took CPU time from the C function `clock`, with a tick of one microsecond assumed; the code now
  reads the process CPU time through the `cpu-time` crate (`src/run.rs`), and no run has been
  saved since that change.
- The only `unsafe` is in the vendored field code (`src/theta_rs`, x86-64 carry and multiply
  intrinsics); the crate denies it everywhere else.
- The solver is single-threaded. The code handles public puzzle data and makes no constant-time
  claim.

## Whether it describes the current scheme

It is not part of the release scheme. REPORT.md §4 compares it with the timed-release
recommendation and concludes that nothing here changes that recommendation.

## How to run

From the repository root. The solver's own check is the mode `time`, which stops with an assertion
if a curve differs from the prototype's:

```sh
cargo run --release --manifest-path research/algebraic-timelock/isogeny/solver-rs/Cargo.toml -- \
    time research/algebraic-timelock/isogeny/vectors/p6.txt 30
```

- `time <export> [repeats]` checks the result, prints `chunks N result MATCH` (or `MISMATCH`),
  then the minimum and median time of a full chunk and of each phase, the last chunk, and the
  SageMath timings recorded in the export. Default 5 repeats.
- `count <export>` prints operation counts per phase and the critical-path depth per chunk.
- `field [iterations]` times chained GF(p) and GF(p^2) multiplications and squarings.

`cargo test --release --manifest-path research/algebraic-timelock/isogeny/solver-rs/Cargo.toml`
runs the vendored field tests for GF(p) and GF(p^2) (`src/theta_rs/fields.rs`); the solver has no
unit tests of its own, and nothing is marked `#[ignore]`. The release profile uses fat LTO.

A new export needs SageMath and a checkout of the paper's prototype
(`sage -python export_puzzle.py <pqTLP checkout> 6 vectors/p6.txt <seed-hex>`, from `isogeny/`);
`python3 derive.py > out/derive.out` there is arithmetic on the saved outputs.

There are no examples. No mutation list.
