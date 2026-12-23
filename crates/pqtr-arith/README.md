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
- `src/gf16.rs`: GF(2^16) for Shamir sharing: a public factor times secret elements, sums of secret
  rows under public weights, Lagrange weights and evaluation at many points (`docs/perf/GF16.md`).
- `src/gf2m.rs`: the small fields GF(2^m), 4 ≤ m ≤ 11, as an `rs::Field`, with Horner evaluation:
  the Reed–Solomon index maps of `pqtr-sched` (`CodeIndex`) and of `research/srpw`'s challenge.
- `src/linear2.rs`: a public GF(2)-linear map on slices of bytes or 16-bit words, the kernel of
  every binary field.
- `src/rs.rs`: the positions at which a Reed-Solomon word differs from the codeword within the
  unique-decoding radius, over any field, with values in an extension of the points' field.
- `src/simd/`: AVX2 kernels (x86-64, chosen at run time) and NEON kernels (aarch64) behind the
  modules above.

## What it backs

- `docs/perf/PROFILE.md`: sections "pqtr-arith beside the code it replaces" and "Vector kernels
  and batched Keccak" hold the measurements of these kernels.
- `docs/perf/ROUND2.md`: sections "Switching over to the platform layer" and "One arithmetic
  layer" say which code in each crate a kernel is meant to replace.

No paper draws on this crate.

Who calls it: `pqtr-c1` and `pqtr-tske` for transforms and projections; `pqtr-sched`,
`research/ef-mempool-a` and `research/srpw` for GF(2^16); `pqtr-sched` and `research/srpw` for
GF(2^m); `research/sampled-dealing` (`sparse`) for
error location; `pqtr-bench` for all of it. `pqtr-mpc` has its own transform, sharing and decoder,
and four more crates their own decoders; `docs/perf/ROUND2.md` lists what is to move.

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
- `rs` runs in time that depends on the word it decodes.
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

It is not a scheme.

## How to run

From the repository root:

```sh
cargo test --manifest-path crates/pqtr-arith/Cargo.toml
```

The tests are in the source files; none is marked `#[ignore]`. Setting
`PQTR_ARITH_BACKEND=portable` in the environment turns the vector kernels off for the whole
process; `the_cpu_gets_its_kernels` then checks nothing, and the dispatch tests compare the
portable code with itself.

The comparison with the other crates' code and the benchmarks are in `pqtr-bench`:

```sh
cargo test --manifest-path crates/pqtr-bench/Cargo.toml --release --test equivalence
cargo bench -p pqtr-bench --bench arith
```

There are no examples. No mutation list.
