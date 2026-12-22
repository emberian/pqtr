# atl-lattice-microbench

## What it is

A single-core timing of the inner loop a solver runs in the lattice delay-encryption prototype of
this directory's parent (`../ringkh.py`, `../puzzle.py`), beside the plain round function that the
loop evaluates under encodings. In a lattice time-lock puzzle the delay is the depth of a plain
function assumed sequential, and the solver evaluates that function gate by gate on encodings. The
report asks how much wider the encoded step is than the plain one, because that width is what
parallel hardware removes.

One multiplication gate is, per residue prime and per transform slot, a sum of `ell` products of
the encoding with a fixed public digit matrix; a round is `d` gates. The program times one gate
with Shoup multiplications and lazy accumulation, multiplies by `d`, times a toy round on a
128-bit state, and prints the ratio. There are no parties. It is its own workspace with no
dependencies (`Cargo.toml`).

## What it backs

- Report: `research/algebraic-timelock/REPORT.md` §3 (the line "One core, Rust inner loop").
- Notes: `research/algebraic-timelock/lattice/NOTES.md` §6.3, whose table is this program's
  output, saved in `research/algebraic-timelock/lattice/out/microbench.txt`.

No paper draws on this crate.

## What is real and what is assumed

Real (computed and checked by this code):

- The gate loop: `ell * ell * k * N` modular multiplications by a 30-bit prime in Shoup's form
  with 64-bit accumulation and one reduction per output. At start-up the Shoup product is compared
  with the plain remainder on 1,000 inputs (`src/main.rs`).
- The time reported for a gate is the fastest of `reps` runs on one core.

Assumed, or standing in for something:

- Nothing cryptographic is computed. The encoding and the digit matrices are random words from a
  xorshift generator, not the encodings and matrices of a puzzle (`src/main.rs`).
- One fixed prime stands for all `k` residue primes, on the stated ground that "the arithmetic
  cost does not depend on which".
- The time of a round is `d` times the time of one gate, with one gate's matrices reused. That
  understates memory traffic: the matrices of a real round are 0.13 GB at depth one and 17 GB at
  depth eight (NOTES.md §6.3; the program prints the size).
- The plain round is a toy function on 128 bits with "a cheap stand-in for the round constant".
  NOTES.md §3 says of the same function in the Python prototype: "It stands in for a sequential
  function. I make no claim that it is one."
- The prototype this loop belongs to has no written security proof, no noise flooding and no
  constant-time code (NOTES.md §3), and the report's verdict is that the lattice family is not a
  puzzle family for this repository's use (REPORT.md §3).
- The saved figures were not taken on an idle machine (NOTES.md §6.3).

## Whether it describes the current scheme

It is not part of the release scheme. REPORT.md §4 concludes that nothing in this directory
changes the timed-release recommendation.

## How to run

From the repository root:

```sh
cargo run --release --manifest-path research/algebraic-timelock/lattice/microbench/Cargo.toml -- 2048 1 8 128 20
```

Arguments: `<N> <k> <ell> <d> [reps]` (ring degree, residue primes, gadget length, gates per
round, repetitions; 3 repetitions if omitted). It prints four lines: the gate (multiplications,
time, time per multiplication), the round of `d` gates with the size of its public matrices, the
plain round in nanoseconds, and the ratio of the two rounds. The five parameter rows of
NOTES.md §6.3 are in `../out/microbench.txt`.

There are no tests and no examples. No mutation list.
