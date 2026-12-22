# pqtr-arith

## What it is

Arithmetic kernels meant to be shared by the protocol crates, so that each crate does not keep its
own modular arithmetic, transform and projection code. It has no parties and no protocol, and no
dependencies at all (`Cargo.toml`).

- `src/zq62.rs`: `Z_q` for an odd modulus below 2^62. Barrett products of two variables, products
  by a fixed public factor in Shoup's form, a negacyclic transform (`Ntt62`), evaluation on a
  multiplicative domain (`Fft62`), lazily reduced accumulation and dot products.
- `src/zq32.rs`: the same forms for an odd modulus below 2^30 in 32-bit lanes (`Zq32`, `Ntt32`,
  `Fft32`), sized for GF(3329) and for q = 737281.
- `src/ternary.rs`: matrices over {-1, 0, +1} packed two bits per entry, acting on vectors of
  `Z_q`: unpacking, `row_dot`, `apply`, and `Accumulator` for a projection built column by column.
  These are the random projections of verifiable short secret sharing.
- `src/simd/`: AVX2 kernels (x86-64, chosen at run time) and NEON kernels (aarch64) behind the
  modules above.

## What it backs

- `docs/perf/PROFILE.md`: sections "pqtr-arith beside the code it replaces" and "Vector kernels
  and batched Keccak" hold the measurements of these kernels.
- `docs/perf/ROUND2.md`: sections "Switching over to the platform layer" and "One arithmetic
  layer" say which code in each crate a kernel is meant to replace.

No paper draws on this crate. `papers/tske/OUTLINE-NOTES.md` (item 12) and
`docs/reports/pqtr-tske.md` (section of 22 December 2026) both record the switch of `pqtr-tske` to
these kernels as not done.

Who calls it, read from the manifests and imports in the tree:

- `pqtr-c1` lists it in `Cargo.toml` and imports `zq62::Ntt62` (`src/ring.rs`), `zq62::Fft62`
  (`src/shamir.rs`), and `zq62::{Factor, Zq62}` with `ternary::{Accumulator, Limbs}`
  (`src/v3s.rs`).
- `pqtr-bench` lists it and calls every module, in its benchmarks and in `tests/equivalence.rs`.
- `pqtr-mpc`, `pqtr-tske` and `pqtr-sched` do not list it and import nothing from it. `zq32`
  (`Zq32`, `Ntt32`, `Fft32`) is therefore called only from `pqtr-bench`.
- No crate under `research/` or `demo/` lists it.

## What is real and what is assumed

Real (computed and checked by this code):

- Every kernel has a portable form, and the tests compare it with wide-integer arithmetic or a
  written-out definition: field operations against `u128` or `u64` arithmetic, transforms against
  schoolbook multiplication, domain evaluation and lazy accumulation against Horner, ternary
  products against wide integers (`src/zq62.rs`, `src/zq32.rs`, `src/ternary.rs`, test modules).
- Where a vector kernel exists, the dispatched function is compared with the portable one on
  random inputs (`dispatched_matches_portable`, `lane_operations_match_portable`,
  `every_layout_gives_the_same_sum`). `the_cpu_gets_its_kernels` checks that the kernels are in
  fact selected where the CPU has them, so that those comparisons are not portable against
  portable (`src/simd/mod.rs`).
- Constructors assert what they can: the modulus is odd and in range, a transform size is a power
  of two, and the given root has the stated order (`Zq62::new`, `Ntt62::new`, `Ntt32::new`).
- Equality with the crate-local code a kernel replaces is checked outside this crate, in
  `crates/pqtr-bench/tests/equivalence.rs`: directly against `pqtr-mpc` and `pqtr-tske`, and for
  `pqtr-c1`, which now calls the kernels, against digests of its outputs.

Assumed, or left to the caller:

- "Every function here runs the same instructions whatever the values of its field-element
  arguments" is a statement of the module comments about the source (`src/zq62.rs`,
  `src/zq32.rs`, `src/ternary.rs`, `src/simd/mod.rs`). No test or tool in this repository measures
  timing or inspects the compiled code.
- Moduli, factors, lengths and transform sizes are treated as public. Building a factor, `pow` and
  inversion are documented as not constant time and are for public values only.
- The modulus must be prime wherever an inverse or a root is used; primality is not checked.
- `ternary::Limbs` is a copy of a secret vector and is zeroed when dropped, "best effort" in the
  code's own words, and `Accumulator` zeroes its scratch buffer when dropped (`src/ternary.rs`).
  Those fills are ordinary writes behind `black_box`, not a guaranteed wipe, and nothing else in
  the crate is wiped.
- All `unsafe` code is in `src/simd/`. Each kernel reads and writes through raw pointers and
  relies on the length checks of its wrapper in `src/simd/mod.rs`; the AVX2 kernels also rely on
  the run-time detection there.
- NEON has kernels for 32-bit lanes only. For a modulus below 2^62 an aarch64 build runs the
  portable code (`src/simd/neon.rs`).
- Figures in `docs/perf/ROUND2.md` marked "estimated" are calculations that were not run.

## Whether it describes the current scheme

It is not a scheme. Of the protocol crates only `pqtr-c1` runs on it today (see "Who calls it"
above); the others still use their own arithmetic.

## How to run

From the repository root:

```sh
cargo test --manifest-path crates/pqtr-arith/Cargo.toml
```

Fifteen tests in the four source files; none is marked `#[ignore]`. Setting
`PQTR_ARITH_BACKEND=portable` in the environment turns the vector kernels off for the whole
process; `the_cpu_gets_its_kernels` then checks nothing, and the dispatch tests compare the
portable code with itself.

The comparison with the other crates' code and the benchmarks are in `pqtr-bench`:

```sh
cargo test --manifest-path crates/pqtr-bench/Cargo.toml --release --test equivalence
cargo bench -p pqtr-bench --bench arith
```

There are no examples. No mutation list.
