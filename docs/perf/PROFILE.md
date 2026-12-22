# Where the time goes

Measured 2026-12-21 with `crates/pqtr-bench`. What to do about it, crate by
crate, is in [ROUND2.md](ROUND2.md).

## Summary

- The per-validator costs in the reports were measured on a machine other jobs
  held at a load average above 100, in wall time. Measured in CPU time, the C1
  figures are about 8 times smaller: checking one Prep dealing at n = 2000 is
  about 9.5 ms (the report has 77.6 ms), so a pool of 667 dealings is about 6.3
  CPU-seconds (the report has 52); dealing one is about 2.9 s (the report has
  12.1 s).
- Of that 9.5 ms, 6.9 ms expands the two ternary challenge matrices from
  SHAKE256, and most of that is the loop that unpacks two bits at a time, not the
  hash. The shared kernel does it 3.5 times faster.
- With the kernels in `crates/pqtr-arith`: one V3S block of a Prep dealing at
  n = 2000 is proved in 0.76 s instead of 1.26 s and checked in 0.78 ms instead of
  1.30 ms, with equal proofs, openings and verdicts. Composed, a dealing check
  goes from 9.5 ms to about 3.7 ms. Nothing in pqtr-c1 calls them yet.
- Landed for the whole workspace: Keccak through the ARMv8 SHA3 instructions,
  1.41 times faster on this CPU, with identical outputs.
- In pqtr-tske one function, `dkg::deal_weights`, is 90% of the check every
  validator runs over the board (0.86 s for 100 dealers and 2 slots). In pqtr-mpc
  SHAKE256 is 40% of key generation.
- No per-validator loop in any crate uses more than one core.

## How these were measured

- **Harness.** Criterion 0.8 with a process-CPU-time measurement
  (`pqtr_bench::CpuTime`), 20 samples (10 for the slow groups), 1 s per
  benchmark. `cargo bench -p pqtr-bench --bench <core|mpc|tske|c1|arith>`;
  figures are Criterion's median estimate. Sizes too slow to sample, and
  profiles, come from `pqtr-prof` (same package), which prints CPU seconds per
  call. Construction A has its own benchmark in `crates/pqtr-sched/benches`
  (docs/BENCH.md) and was not re-run.
- **Machine.** A 12-core Apple M2 Max laptop, Rust 1.98.0-nightly, bench profile
  (thin LTO, one codegen unit). Other jobs kept its load average between 150 and
  250 throughout. CPU time removes the time spent descheduled; it does not remove
  cache pressure or runs on the efficiency cores. Repeats of the same benchmark
  an hour apart differed by up to 15%. Read ratios within one table; treat single
  figures as good to that 15%.
- **A quiet x86 box was not reached.** The benches were synced to it and the
  build waited more than 35 minutes for one of its three build slots without
  getting one. The figures below are all from the laptop. The x86 numbers will
  differ in two known places: the Keccak change does nothing there, and the
  ChaCha20 code already uses AVX2 there.
- **Profiles** are call stacks sampled at 1 ms (`sample`) while `pqtr-prof` or a
  benchmark under `--profile-time` ran one operation in a loop. Shares are of
  samples in that operation. The pqtr-c1 n = 100 and pqtr-mpc profiles, and the
  pqtr-mpc n = 31 and n = 100 generation times, were taken before the Keccak
  change; everything else after it.
- Every "new" figure is for code whose output is compared with the old code's in
  `crates/pqtr-bench/tests/equivalence.rs` (6 tests) or in `pqtr-arith`'s own
  tests (8 tests).
- Signature verification inside pqtr-c1 is memoised per message object by the
  harness, so `header-valid` below does not include its ML-DSA verification
  (81 microseconds).

## pqtr-core

Before and after the Keccak change, same binary otherwise.

| Operation | Before | After | Ratio |
|---|---:|---:|---:|
| Keccak-256, 32 B | 290 ns | 208 ns | 1.39 |
| Keccak-256, 1 kB | 2.15 us | 1.41 us | 1.53 |
| Keccak-256, 100 kB | 190 us | 134 us | 1.42 |
| SHAKE256, squeeze 1 MiB | 1.98 ms | 1.32 ms | 1.49 |
| Merkle node | 305 ns | 196 ns | 1.55 |
| Merkle tree, 2,000 leaves | 589 us | 396 us | 1.49 |
| Merkle tree, 100,000 leaves | 28.2 ms | 19.6 ms | 1.44 |
| path verify, 2,000 leaves | 2.99 us | 2.23 us | 1.34 |
| multiproof root, 1334 of 2000 | 514 us | 344 us | 1.49 |

The two columns are two runs an hour apart on the loaded machine. The clean
comparison is a separate program built both ways and run alternately, minimum
of 45 batches each:

| Operation | Portable | ARMv8 SHA3 | Ratio |
|---|---:|---:|---:|
| Keccak-f[1600] | 213 ns | 151 ns | 1.41 |
| Keccak-256 of a tree node (76 B) | 238 ns | 168 ns | 1.42 |
| SHAKE256, squeeze 1 MiB | 1.64 ms | 1.16 ms | 1.41 |
| ML-DSA-65 verify | 89.0 us | 76.9 us | 1.16 |
| ML-DSA-65 key generation | 125 us | 112 us | 1.11 |
| ML-DSA-65 sign (one message) | 1.20 ms | 1.14 ms | 1.05 |
| ChaCha20-Poly1305 seal, 102 kB | 236 us | 236 us | 1.00 |
| the same with `--cfg chacha20_force_neon` | | 168 us | 1.40 |

Identity of outputs: a transcript of Keccak-256, SHA3-256, SHAKE128 and SHAKE256
on 705 input lengths, and 24 ML-DSA-65 key pairs with one signature each
(2,242,346 bytes), has the same digest from both builds.

Other figures (after): body seal 2.94 us for 1 kB and 167 us for 64 kB; ML-DSA-65
key generation 121 us, sign 1.10 ms, verify 81 us, key from bytes 18 us; a
multiproof for 1334 of 2000 leaves 4.4 us to build.

A tree node costs 196 ns against 151 ns for the permutation alone, so there is
little left in the hashing code itself; a two-way batched permutation is the
next step and needs either `unsafe` or a dependency that has it.

## pqtr-c1

Kernels (P-R4096 and P-R4096-N2000 agree to within noise):

| Operation | Time |
|---|---:|
| field multiply-add (Barrett, 128-bit) | 2.9 ns |
| inverse | 0.62 us |
| forward transform, degree 4096 | 53 us |
| inverse transform | 61 us |
| ring product (two transforms, one inverse) | 131 us |
| expand `a` (4096 uniform elements) | 42 us |
| Gaussian polynomial, sigma = 4 | 0.36 ms |
| Gaussian polynomial, `sigma_s_deal` | 0.47 ms |
| Gaussian polynomial, `sigma_p_deal` | 17.4 ms (4.3 us per coefficient) |
| share 64 coordinates, n = 100 / n = 2000 | 0.18 ms / 4.43 ms |
| Lagrange weights at zero, 34 / 667 parties | 13 us / 4.47 ms |
| interpolate a ring element at zero, n = 100 / 2000 | 0.33 ms / 10.2 ms |
| decode 67 rows of 4096 columns, no errors (n = 100) | 13.4 ms |
| decode 71 rows, 4 off the polynomial | 14.6 ms |
| Gao decoding of one column, 71 points, 4 errors | 0.15 ms |
| expand a 384 x 8192 challenge / 384 x 4096 | 4.55 ms / 2.39 ms |
| apply it to one vector | 0.92 ms / 0.39 ms |
| `Mpk::new` | 0.22 ms |
| encrypt / `key_valid` | 1.97 ms / 0.57 ms |
| `extract_with_trapdoor` | 58 ms |

Dealings at n = 100 (P-R4096, degree 33):

| Operation | DKG | Prep |
|---|---:|---:|
| sample the secrets | 1.1 ms | 60 ms |
| deal (dealer, all 100 envelopes) | 115 ms | 174 ms |
| check one dealing, challenge already expanded | 1.54 ms | 2.38 ms |
| expand the challenge (once per dealing) | 4.55 ms | 6.94 ms |
| header checks without the signature | 6 us | 12 us |

Checking a Prep dealing is therefore 9.3 ms at n = 100, three quarters of it the
expansion. The report's 5.2 + 11.2 ms was the same split under more load.

One V3S block at n = 2000 (P-R4096-N2000, degree 666, 8192 columns), from
`pqtr-prof c1-v3s`: prove 1.26 s, check one share 1.30 ms.

### One Prep dealing check at n = 2000, composed

| Part | Time | How known |
|---|---:|---|
| expand both challenges | 6.9 ms | measured; does not depend on n |
| check the 8192-column share | 1.30 ms | measured at n = 2000 |
| check the 4096-column share | 0.7 ms | estimated from the first |
| open the envelope, hash it, unpack | 0.6 ms | from the n = 100 profile; does not depend on n |
| **total** | **9.5 ms** | |

A validator checks one dealing per committee member: 667 of them is 6.3
CPU-seconds per pool; with the committee of 2f + 1 that the current tree uses,
1333 of them is 12.7.

Profile of the check with the challenge cached (n = 100, 4,950 samples): applying
the matrix 58%, hashing the share leaf and the envelope 19%, ChaCha20-Poly1305
12%, unpacking 3 to 5%. Profile of the expansion: 28% in Keccak, the rest in the
loop that turns two bits into one `i8`.

### One Prep dealing at n = 100 and n = 2000

Profile at n = 100 (6,293 samples, 0.167 CPU-seconds per dealing):

| Part | Share |
|---|---:|
| projections `R x` of every coefficient vector | 24% |
| sharing: coefficient sampling and transforms | 18% |
| hashing the 100 share leaves | 11% |
| hashing the 100 envelopes | 11% |
| ChaCha20 | 10% |
| Poly1305 | 5% |
| bit packing | 4% |
| challenge expansion | 4% |
| ML-DSA signing, allocation, the rest | 13% |

At n = 2000 the 8192-column block alone takes 1.26 s (4,957 samples): sharing
51% (a 2048-point transform per coordinate), projections 31%, leaf hashing 16%. The
whole dealing is estimated at 2.9 s: 1.9 s for the two blocks and 1.0 s for 2000
envelopes of 104 kB (scaled from n = 100).

## pqtr-arith beside the code it replaces

| Operation | Old | New | Ratio |
|---|---:|---:|---:|
| 4096 products with a fixed factor | 14.3 us | 6.6 us | 2.2 |
| forward transform, degree 4096 | 68.5 us | 30.9 us | 2.2 |
| inverse transform | 81.9 us | 30.6 us | 2.7 |
| evaluate one sharing polynomial at 2000 points | 91 us | 15.0 us | 6.1 |
| the same at 100 points | 4.1 us | 0.62 us | 6.6 |
| evaluate 384 polynomials of degree 666 at a point | 948 us | 355 us | 2.7 |
| expand a 384 x 8192 challenge | 4.57 ms | 1.29 ms | 3.5 |
| apply it to one vector | 917 us | 449 us | 2.0 |
| project 667 coefficient vectors, 256 columns | 19.4 ms | 11.4 ms | 1.7 |
| V3S block, prove, n = 100 | 65.2 ms | 53.1 ms | 1.23 |
| V3S block, check one share, n = 100 | 928 us | 562 us | 1.65 |
| V3S block, prove, n = 2000 | 1.26 s | 0.76 s | 1.67 |
| V3S block, check one share, n = 2000 | 1.30 ms | 0.78 ms | 1.67 |

(The transform rows were measured in an earlier, busier run than the pqtr-c1
table above, hence 68.5 against 53 for the same old code.) Sampling the 666
coefficients of one sharing polynomial costs 7.9 us and is the same in both.
Of the 1.29 ms expansion, 1.02 ms is SHAKE256 output.

The prover gains less than its kernels because what is left is hashing and the
projection. Profile of the new prover at n = 2000 (4,925 samples): projection 45%, hashing
137 MB of share leaves 21%, transforms 16%, sampling and copying 14%. The projection does one modular addition per nonzero matrix
entry and coefficient at 0.3 ns; the old one already ran its 16-bit limbs in
vector lanes at 0.18 ns per entry, so there the gain is 1.2 times. Rows are
independent, and so are parties and coordinates: threads are the next factor.

Composed check of one Prep dealing at n = 2000 with the kernels: expansion 1.9
ms, shares 0.78 + 0.45 ms, envelope 0.6 ms: about 3.7 ms, or 2.5 CPU-seconds for
667 dealings and 4.9 for 1333.

## pqtr-mpc

| Operation | Time |
|---|---:|
| GF(3329) multiply-add | 1.4 ns |
| dot product, 4096 terms | 0.37 us |
| GF(3329^13) product / inverse | 61 ns / 1.32 us |
| sample 64 extension elements from SHAKE256 | 3.4 us |
| ML-KEM transform, 256 coefficients, forward / inverse | 0.60 us / 0.67 us |
| expand the matrix / `t = A s + e` | 11.0 us / 11.5 us |
| Shamir shares of one value, n = 16 / 100 / 2000 | 0.21 us / 16.2 us / 8.17 ms |
| barycentric weights, 34 / 667 points | 6.7 us / 2.17 ms |
| parity checks, n = 100 / 2000 | 54 us / 20.2 ms |
| decode one row, n = 100, clean / 33 errors | 62 us / 98 us |
| decode one row, n = 2000, clean | 22.5 ms |
| locate errors over GF(3329^13), n = 100 | 0.63 ms |
| ML-KEM-768 key generation / encapsulate / decapsulate (libcrux) | 11.2 / 12.8 / 13.8 us |
| generate one key, whole network, n = 4 / 16 | 10.0 ms / 43.0 ms |
| generate 8 keys in a batch, n = 16 | 213 ms (26.6 per key) |
| generate one key, whole network, n = 31 / 100 | 132 ms / 1.14 s |
| release, n = 100, all votes / f + 1 votes | 1.40 ms / 0.53 ms |

Generation is the whole simulated network in one process, including n ML-DSA key
generations per session; per validator it is 4.3 ms at n = 31 and 11.4 ms at
n = 100.

Profile of generation (top of stack; n = 31, about 6,000 samples; n = 100 agrees):

| Part | Share |
|---|---:|
| Keccak permutation | 40% |
| of which: challenge coefficients (`Ext::sample_shake` from `derive_view`) | 14% |
| of which: pairwise mask streams (`Party::square`) | 11% |
| of which: ML-DSA, Merkle paths and the rest | 15% |
| `Party::deal` (Horner evaluation of every sharing) | 9% (16% at n = 100) |
| ML-DSA outside Keccak | 15% |
| `Party::squares` outside Keccak | 7% (12% at n = 100) |
| rejection sampling in `sample_shake` and `derive_view` | 12% |
| `receive_deals`, `check`, copying | 12% |

`shamir_shares` costs 4.9 ns per Horner step because each point is a chain of
dependent Barrett products. `rs_parity_checks` is rebuilt on every row decode.

## pqtr-tske

| Operation | Time |
|---|---:|
| multiply-add mod 737281 | 1.0 ns |
| transform, 256 coefficients, forward / inverse | 1.40 us / 1.90 us |
| expand the matrix | 52 us |
| `A s` in the transform domain | 4.0 us |
| CBD sample, eta = 3200 | 1.09 us |
| evaluate one coordinate at every seat, n = 100 / 2000 | 0.89 us / 20.8 us |
| Lagrange weights at zero, 67 / 1333 seats | 20.5 us / 6.78 ms |
| interpolate a fingerprint polynomial, 67 points | 80 us |
| derive a projection / apply it | 0.22 ms / 1.17 ms |
| dealer: generate a dealing, 2 slots, n = 16 / 100 | 21.2 ms / 28.7 ms |
| dealer: the public post | 8.1 ms / 13.9 ms |
| receiver: check one opening | 35 us / 47 us |
| everyone: public checks of all deal posts on the board | 120 ms / 861 ms |
| whole network, n = 16, 2 slots | 0.69 CPU-s |
| verify one release | 117 us |
| combine 2f + 1 releases, n = 16 / 100 | 1.36 ms / 7.82 ms |
| `key_valid` / encrypt / decrypt | 66 us / 94 us / 95 us |

The board check is the validator's cost: 4.3 ms per dealer and slot. 90% of its
samples are in `dkg::deal_weights`, which adds the transpose of the ternary
projection to eight weight rows one set bit at a time. `Projection::apply` works
the same way and costs 2.2 ns per matrix entry, 15 times what the same operation
costs in `pqtr-arith`.

In `Dealing::generate` the largest item is `Xof::fq_vec`, which draws 1536 bytes
of SHAKE256 per call to produce 66 field elements. Release is signature
verification: 81 of the 117 microseconds.

## Ranked by effect on what a validator pays

"Measured" ratios are from the tables above; the others are estimates.

| # | Change | Where | Gain | Status |
|---:|---|---|---|---|
| 1 | Unpack the challenge matrix a byte at a time | C1 Prep and DKG check: 73% of 9.5 ms | 3.5 on the expansion (measured) | kernel in pqtr-arith |
| 2 | Check the dealings of a pool on all cores | C1: 6.3 to 12.7 CPU-s per pool | 6 to 8 in wall time (estimated) | round two |
| 3 | `deal_weights` and `Projection::apply` as vector products | TSKE board check: 90% of 0.86 s | 10 (estimated) | round two |
| 4 | Keccak on the SHA3 instructions | every hash; 40% of mpc generation | 1.41 (measured) | landed |
| 5 | Share check on fixed-factor products and two-limb dot products | C1 check: 21% of 9.5 ms | 1.67 (measured) | kernel in pqtr-arith |
| 6 | V3S prover: Shoup transforms, batched share writes, then threads | C1 dealer: 1.9 of 2.9 s | 1.67 (measured), then 6 (estimated) | kernel in pqtr-arith |
| 7 | Batched SHAKE256 for independent streams | C1 expansion after 1; mpc mask streams | 1.6 (estimated) | round two |
| 8 | Many-point evaluation in 16-bit lanes; parity checks computed once | mpc `Party::deal` (16%); release at large n | 20 on sharing (estimated) | round two |
| 9 | ChaCha20 with NEON | C1 envelopes (15% of a dealing), every sealed body | 1.40 (measured) | one build flag, round two |
| 10 | ML-DSA verification: parallel, then a faster implementation | TSKE and C1 release (70% of `verify_release`) | 6 in wall time (estimated) | round two |

Also worth doing, smaller: the ring transform (2.2 to 2.7 times, measured, halves
encrypt and `key_valid`); Gaussian sampling at `sigma_p_deal` (a quarter of the
dealer's time at n = 100); exact-length SHAKE reads in `Xof::fq_vec`.

## What changed in this round

- `crates/pqtr-core/Cargo.toml`: `sha3` with the `asm` feature. Identical
  outputs (transcript above), pqtr-core's tests pass.
- `crates/pqtr-arith` (new, no dependencies, no `unsafe`): `zq62` and `ternary`.
- `crates/pqtr-bench` (new): the benchmarks, `pqtr-prof`, the equivalence tests,
  and `fast_v3s`, the V3S prover and check on the new kernels.
