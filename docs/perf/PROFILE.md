# Where the time goes

Measured 2026-12-21 with `crates/pqtr-bench`. What to do about it, crate by
crate, is in [ROUND2.md](ROUND2.md).

## Summary

- The per-validator costs in the C1 report were measured in wall time on a
  machine other jobs held at a load average above 100. On a quiet x86 core,
  checking one Prep dealing at n = 2000 takes 17.9 ms (the report has 77.6 ms),
  so a pool of 667 dealings is 11.9 CPU-seconds (the report has 52), and dealing
  one takes 6.1 s (the report has 12.1 s). On an M2 Max in CPU time the same
  check is about 9.5 ms.
- A dealing check is two things: expanding the two ternary challenge matrices
  from SHAKE256 (7.9 ms on x86, 6.9 ms on the M2) and the rest, mostly checking
  the two shares (10.0 ms on x86, 2.6 ms on the M2, where the compiler vectorises
  more of it). Most of the expansion is the loop that unpacks two bits at a
  time, not the hash.
- With the kernels in `crates/pqtr-arith`, on x86: one V3S block of a Prep
  dealing at n = 2000 is proved in 1.28 s instead of 3.62 s and checked in 2.93
  ms instead of 5.33 ms; the expansion takes 2.0 ms instead of 4.7 ms; the
  forward transform of degree 4096 takes 32 instead of 229 microseconds. Proofs,
  openings and verdicts are equal. Composed, a dealing check goes from 17.9 ms
  to 9.0 ms and a dealing from 6.1 s to 2.6 s. Nothing in pqtr-c1 calls the
  kernels yet.
- Landed for the whole workspace: Keccak through the ARMv8 SHA3 instructions,
  1.41 times faster on the M2, with identical outputs. No effect on x86.
- In pqtr-tske one function, `dkg::deal_weights`, is 90% of the check every
  validator runs over the board (1.91 s on x86 for 100 dealers and 2 slots). In
  pqtr-mpc SHAKE256 is 40% of key generation.
- No per-validator loop in any crate uses more than one core, and the x86 build
  uses no instruction set beyond the baseline.
- Round two, platform layer (section [Vector kernels and batched
  Keccak](#vector-kernels-and-batched-keccak)): `pqtr-arith` picks AVX2 at run
  time on x86 and NEON on aarch64, with identical outputs. On the quiet x86 core
  one V3S block at n = 2000 is proved in 0.71 s instead of 1.17 s and a share
  checked in 0.62 ms instead of 2.75 ms (against the round-one kernels; the
  pqtr-c1 code takes 3.62 s and 5.33 ms); four SHAKE256 streams squeeze 2.8 times
  faster side by side. Composed, a Prep dealing check at n = 2000 is about 3.7 ms
  (17.9 ms in pqtr-c1 today, 9.0 ms with the round-one kernels) and a dealing
  about 1.8 s (6.1 s, 2.6 s). The protocol crates do not call any of it yet.

## How these were measured

- **Harness.** Criterion 0.8 with a process-CPU-time measurement
  (`pqtr_bench::CpuTime`), 20 samples (10 for the slow groups), 1 s per
  benchmark. `cargo bench -p pqtr-bench --bench <core|mpc|tske|c1|arith>`;
  figures are Criterion's median estimate. Sizes too slow to sample, and
  profiles, come from `pqtr-prof` (same package), which prints CPU seconds per
  call. Construction A has its own benchmark in `crates/pqtr-sched/benches`
  (docs/BENCH.md) and was not re-run.
- **Two machines.**
  - *M2*: a 12-core Apple M2 Max laptop. Other jobs kept its load average
    between 150 and 250 throughout. CPU time removes the time spent descheduled;
    it does not remove cache pressure or runs on the efficiency cores. Repeats of
    one benchmark an hour apart differed by up to 15%. 1 s per benchmark. Read
    ratios within one table; treat single figures as good to that 15%.
  - *x86*: a Ryzen AI 9 HX PRO 370 (Zen 5), each benchmark process alone on its
    own isolated core (three processes on three cores of one cluster), the cores
    pinned at 4000 MHz, the rest of the machine busy on other cores. 2 s per
    benchmark. The build is the default `x86_64-unknown-linux-gnu` target: SSE2
    only, no AVX2.
  - Both: Rust 1.98.0-nightly, bench profile (thin LTO, one codegen unit).
  - Unless a table says x86, its figures are from the M2.
- **Profiles** are call stacks sampled at 1 ms (`sample`) while `pqtr-prof` or a
  benchmark under `--profile-time` ran one operation in a loop. Shares are of
  samples in that operation. The pqtr-c1 n = 100 and pqtr-mpc profiles, and the
  pqtr-mpc n = 31 and n = 100 generation times, were taken before the Keccak
  change; everything else after it.
- Every median is in `bench-m2.tsv` and `bench-x86.tsv` beside this file.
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

## On the quiet x86 core

C1 at n = 2000 (P-R4096-N2000, degree 666), measured directly with `pqtr-prof`:

| Operation | Time |
|---|---:|
| Prep: deal (2000 envelopes) | 6.06 s |
| Prep: check one dealing, challenge already expanded | 10.0 ms |
| Prep: expand the two challenges | 7.9 ms |
| V3S block, 8192 columns: prove, old / new | 3.62 s / 1.28 s |
| V3S block, 8192 columns: check one share, old / new | 5.33 ms / 2.93 ms |
| V3S block, 4096 columns: prove, old / new | 1.71 s / 0.58 s |
| V3S block, 4096 columns: check one share, old / new | 3.49 ms / 1.80 ms |

The two V3S blocks are 5.33 s of the 6.06 s dealing and 8.8 ms of the 10.0 ms
check. Replacing them at the measured ratios, and the expansion by 1.5 times the
new 8192-column figure below: a dealing 2.6 s, a check 5.9 + 3.0 = 9.0 ms
instead of 17.9, a pool of 667 dealings 6.0 CPU-seconds instead of 11.9 (1333
dealings: 12.0 instead of 23.9).

Kernels beside the code they replace:

| Operation | Old | New | Ratio |
|---|---:|---:|---:|
| 4096 products with a fixed factor | 11.0 us | 5.0 us | 2.2 |
| forward transform, degree 4096 | 229 us | 31.8 us | 7.2 |
| inverse transform | 87.7 us | 32.6 us | 2.7 |
| evaluate one sharing polynomial at 2000 points | 77.2 us | 17.3 us | 4.5 |
| evaluate 384 polynomials of degree 666 at a point | 2.19 ms | 0.32 ms | 6.8 |
| expand a 384 x 8192 challenge | 4.66 ms | 2.03 ms | 2.3 |
| apply it to one vector | 2.46 ms | 1.55 ms | 1.6 |
| project 667 coefficient vectors, 256 columns | 54.4 ms | 16.3 ms | 3.3 |
| V3S block, prove, n = 100 | 146 ms | 71.7 ms | 2.03 |
| V3S block, check one share, n = 100 | 2.61 ms | 1.72 ms | 1.52 |

Of the 2.03 ms expansion, 1.58 ms is SHAKE256 output (2.0 ns per byte with the
portable permutation). The old forward transform is 2.6 times slower than the
old inverse on this target; the new ones are equal.

Other crates, same machine:

| Operation | Time |
|---|---:|
| Keccak-256, 1 kB / Merkle node / tree of 2,000 leaves | 2.33 us / 320 ns / 646 us |
| body seal, 64 kB | 62 us |
| ML-DSA-65 key generation / sign / verify | 150 us / 1.20 ms / 101 us |
| C1 ring product / encrypt / decrypt / `key_valid` | 471 us / 3.56 ms / 7.75 ms / 1.77 ms |
| C1 decode 67 rows of 4096 columns | 47.0 ms |
| C1 Gaussian polynomial at `sigma_p_deal` | 20.4 ms |
| C1 Prep at n = 100: deal / check / expand | 288 ms / 4.89 ms / 7.84 ms |
| mpc: generate one key, whole network, n = 16 / 31 / 100 | 55.1 ms / 146 ms / 1.04 s |
| mpc: release, n = 100, all votes | 2.00 ms |
| mpc: Shamir shares of one value, n = 100 / 2000 | 14.0 us / 6.45 ms |
| ML-KEM-768 key generation / encapsulate / decapsulate | 14.2 / 15.1 / 16.2 us |
| tske: dealer, 2 slots, n = 100 (generate, post, 100 openings) | 62.0 ms |
| tske: public checks of all deal posts, n = 16 / 100 | 307 ms / 1.91 s |
| tske: apply a projection | 1.00 ms |
| tske: verify one release / combine 67 | 119 us / 8.19 ms |

Sealing is 2.7 times faster here than on the M2 (the ChaCha20 code picks AVX2
at run time); the C1 arithmetic is 2 to 4 times slower, because the M2 build
vectorises with NEON and this build has only SSE2.

These are from a second pass, on binaries built in a target directory of their
own. A first pass an hour earlier, from a target directory shared with other
work, agrees on 220 benchmarks with a median ratio of 0.98; 48 differ by more
than 5% and 7 by more than 10%, the largest being the fixed-factor products (3.7 us then, 5.0 us now)
and the old expansion (5.6 ms then, 4.7 ms now). The n = 2000 figures were 4 to
10% lower in the first pass. Read the x86 figures as good to 10%.

## Vector kernels and batched Keccak

Measured 2026-12-21. x86: the quiet Zen 5 core as above (cores 1 to 3 of
`bench-mode`, 4.0 GHz, one benchmark process per core, 2 s per benchmark), the
default `x86_64-unknown-linux-gnu` build: AVX2 is found at run time, no
`-C target-cpu`. Each kernel row is one binary run twice at the same time on
two of the cores, with `PQTR_ARITH_BACKEND=portable` on one, so "portable" is
the round-one code on the same build. M2: the loaded laptop, two runs
interleaved, 1 s per benchmark; the two runs differ by up to 25% on single
figures, so read its ratios to about 20%. Every median is in
`bench-x86-simd.tsv` and `bench-m2-simd.tsv`.

Equal outputs: `pqtr-arith`'s tests compare every kernel with the portable code
on random and extreme inputs (on x86 with AVX2 and on the M2 with NEON), and
check the portable code against wide-integer arithmetic;
`crates/pqtr-bench/tests/equivalence.rs` compares the transforms, sharing and
products of `Zq32` with pqtr-mpc and pqtr-tske, and the `Zq62` and ternary
kernels with pqtr-c1 as before. Batched SHAKE is compared with single-stream
SHAKE256 lane by lane (pqtr-core tests, x86 four-way and M2 two-way).

### pqtr-arith on x86, portable against AVX2

| Operation | pqtr-c1 / crate code | portable | AVX2 | AVX2 gain |
|---|---:|---:|---:|---:|
| forward transform, degree 4096, q < 2^62 | 232 us | 36.2 us | 18.4 us | 1.97 |
| inverse transform | 97.4 us | 37.6 us | 22.7 us | 1.66 |
| evaluate one sharing polynomial at 2048 points | 90.8 us (with sampling) | 17.4 us | 9.5 us | 1.82 |
| evaluate 384 polynomials of degree 666 at a point | 2.28 ms | 334 us | 203 us | 1.65 |
| apply a 384 x 8192 challenge to one vector | 2.54 ms | 1.76 ms | 0.35 ms | 4.98 |
| project 667 coefficient vectors, 256 columns (accumulator) | 56.5 ms | 17.6 ms | 5.26 ms | 3.35 |
| V3S block, n = 100: prove | 153 ms | 76.1 ms | 56.0 ms | 1.36 |
| V3S block, n = 100: check one share | 2.72 ms | 1.91 ms | 0.52 ms | 3.67 |
| V3S block, n = 2000: prove (`pqtr-prof`) | 3.62 s | 1.17 s | 0.709 s | 1.65 |
| V3S block, n = 2000: check one share (`pqtr-prof`) | 5.33 ms | 2.75 ms | 0.623 ms | 4.41 |
| GF(3329) ML-KEM transform, 256 | 1.00 us | 0.75 us | 0.154 us | 4.85 |
| its inverse | 1.08 us | 0.79 us | 0.167 us | 4.74 |
| GF(3329) shares, 100 points, degree 33 | 14.6 us | 2.63 us | 0.78 us | 3.36 |
| GF(3329) shares, 2000 points, degree 666 | 6.54 ms | 1.03 ms | 0.256 ms | 4.04 |
| Z_737281 transform, 256 | 1.55 us | 1.03 us | 0.179 us | 5.75 |
| its inverse | 1.74 us | 1.05 us | 0.195 us | 5.38 |
| Z_737281 pointwise product, 256 | 0.157 us | 0.336 us | 0.060 us | 5.63 |
| Z_737281 evaluation on the share domain, n = 100 | 0.87 us | 0.66 us | 0.24 us | 2.72 |
| the same, n = 2000 | 19.5 us | 11.7 us | 4.3 us | 2.74 |

The "crate code" column is the same run's figure for pqtr-c1, pqtr-mpc or
pqtr-tske. The portable `Zq32` product (a Barrett reduction for any `q`) is
slower than pqtr-tske's `%` by a constant, which the compiler turns into a
multiplication; with AVX2 it is 2.6 times faster than that. The prover at
n = 2000 gains less than its parts because a fifth of it is hashing the share
leaves.

### pqtr-arith on the M2, portable against NEON

NEON kernels exist for `Zq32` only (see `simd/neon.rs` for why there are none
for `q < 2^62`); the `Zq62` and ternary code is the portable code, which the
compiler already vectorises there.

| Operation | crate code | portable | NEON | NEON gain |
|---|---:|---:|---:|---:|
| GF(3329) transform, 256 | 0.64 us | 0.53 us | 0.29 to 0.35 us | 1.5 to 1.8 |
| its inverse | 0.73 us | 0.48 to 0.59 us | 0.36 to 0.40 us | 1.4 to 1.5 |
| GF(3329) shares, 100 points, degree 33 | 16.7 us | 1.54 us | 1.17 us | 1.2 to 1.3 |
| GF(3329) shares, 2000 points, degree 666 | 7.8 ms | 0.58 ms | 0.47 to 0.54 ms | 1.1 to 1.2 |
| Z_737281 transform, 256 | 1.26 us | 0.78 us | 0.37 to 0.41 us | 2.0 to 2.1 |
| its inverse | 1.84 us | 0.68 to 0.71 us | 0.37 to 0.42 us | 1.6 to 1.9 |
| Z_737281 pointwise product, 256 | 0.14 us | 0.21 us | 0.18 us | 1.2 |
| Z_737281 evaluation on the share domain, n = 2000 | 18.4 us | 8.1 us | 4.7 to 6.0 us | 1.4 to 1.7 |

### Batched Keccak (`pqtr_core::shake_lanes`)

| Operation | one stream at a time | side by side | Gain |
|---|---:|---:|---:|
| x86: four streams of 786,432 bytes (one 384 x 8192 challenge each) | 7.00 ms | 2.48 ms | 2.82 |
| x86: four streams of 1088 bytes | 10.9 us | 3.6 us | 3.01 |
| M2: four streams of 786,432 bytes (two two-way permutations) | 3.80 ms | 2.53 ms | 1.50 |
| M2: four streams of 1088 bytes | 6.2 us | 3.6 us | 1.74 |
| x86: expand four 384 x 8192 challenges, per matrix | 1.99 ms | 0.99 ms | 2.0 |
| M2: the same, per matrix | 1.37 ms | 0.94 to 1.08 ms | 1.3 to 1.5 |

The expansion rows include the two-bit unpacking (0.35 ms of the 0.99 on x86).

### ChaCha20

`.cargo/config.toml` sets `chacha20_force_neon` for aarch64 targets: sealing
102 kB 1.40 times faster on the M2 (measured in round one). A new pqtr-core
test fixes the digest of seals of 309 lengths; the x86 AVX2 backend and the
aarch64 NEON backend both give it.

### One Prep dealing at n = 2000 on x86, composed

From the measured parts above and the round-one split of the check (1.2 ms
outside the V3S blocks) and of the dealing (0.73 s outside them); the
4096-column block scaled from the 8192-column one by the round-one ratio.

| | pqtr-c1 today | round-one kernels | with AVX2 and four-lane SHAKE |
|---|---:|---:|---:|
| expand both challenges | 7.9 ms | 3.0 ms | 1.5 ms |
| check the two shares | 8.8 ms | 4.7 ms | 1.0 ms |
| the rest of the check | 1.2 ms | 1.2 ms | 1.2 ms |
| **check one dealing** | **17.9 ms** | **9.0 ms** | **3.7 ms** |
| check a pool of 667 / 1333 dealings | 11.9 / 23.9 CPU-s | 6.0 / 12.0 | 2.5 / 4.9 |
| deal: the two V3S blocks | 5.33 s | 1.86 s | 1.03 s |
| **deal** | **6.06 s** | **2.6 s** | **1.8 s** |

Threads (ranked item 3) divide the pool figures further.

## Ranked by effect on what a validator pays

"Measured" ratios are from the tables above; the others are estimates.

| # | Change | Where | Gain | Status |
|---:|---|---|---|---|
| 1 | Share check on fixed-factor products and two-limb dot products | C1 check: 8.8 of 17.9 ms (x86), 2.0 of 9.5 (M2) | 1.9 x86, 1.67 M2 (measured) | kernel in pqtr-arith |
| 2 | Unpack the challenge matrix a byte at a time | C1 check: 7.9 of 17.9 ms (x86), 6.9 of 9.5 (M2) | 2.3 x86, 3.5 M2 (measured) | kernel in pqtr-arith |
| 3 | Check the dealings of a pool on all cores | C1: 12 to 24 CPU-s per pool (x86) | 6 to 8 in wall time (estimated) | round two |
| 4 | `deal_weights` and `Projection::apply` as vector products | TSKE board check: 90% of 1.91 s (x86) | 10 (estimated) | round two |
| 5 | V3S prover: Shoup transforms, batched share writes, column-wise projection; then threads | C1 dealer: 5.3 of 6.1 s (x86) | 2.8 x86, 1.67 M2 (measured); then 6 (estimated) | kernel in pqtr-arith |
| 6 | Keccak on the SHA3 instructions | every hash on aarch64; 40% of mpc generation | 1.41 (measured) | landed |
| 7 | Build for AVX2 on x86, or choose at run time | every vectorisable loop: projections, limb products, lane-wise additions | 1.7 to 5 on x86 (measured, above) | kernels in pqtr-arith, chosen at run time |
| 8 | Batched SHAKE256 for independent streams | C1 expansion after 2 (78% hash); mpc mask streams | 2.8 x86, 1.5 M2 on the hash (measured) | `pqtr_core::shake_lanes` |
| 9 | Many-point evaluation in 16-bit lanes; parity checks computed once | mpc `Party::deal` (16% at n = 100); release at large n | 20 on sharing (estimated) | round two |
| 10 | ML-DSA verification: in parallel, then a faster implementation | TSKE and C1 release (101 of 119 us per release on x86) | 6 in wall time (estimated) | round two |

Also worth doing, smaller: the ring transform (2.7 to 7.2 times on x86, 2.2 to
2.7 on the M2, measured; encrypt, decrypt and `key_valid` are mostly
transforms); ChaCha20 with NEON on aarch64 (1.40, measured); Gaussian sampling
at `sigma_p_deal` (a fifth to a quarter of the dealer's time at n = 100); exact-length SHAKE
reads in `Xof::fq_vec`.

## What changed

Round two, platform layer:

- `crates/pqtr-arith/src/simd/` (the crate's only `unsafe` code): AVX2 and NEON
  kernels, chosen once per process; `PQTR_ARITH_BACKEND=portable` turns them off.
- `crates/pqtr-arith/src/zq32.rs`: `Zq32`, `Ntt32`, `Fft32` for GF(3329) and
  Z_737281.
- `crates/pqtr-core/src/shake_lanes.rs`: batched SHAKE256 on libcrux-sha3.
- `.cargo/config.toml`: ChaCha20 on NEON for aarch64.
- `crates/pqtr-tske/src/field.rs`: `Xof::fq_vec` reads only what it needs.

Round one:

- `crates/pqtr-core/Cargo.toml`: `sha3` with the `asm` feature. Identical
  outputs (transcript above), pqtr-core's tests pass.
- `crates/pqtr-arith` (new, no dependencies, no `unsafe`): `zq62` and `ternary`.
- `crates/pqtr-bench` (new): the benchmarks, `pqtr-prof`, the equivalence tests,
  and `fast_v3s`, the V3S prover and check on the new kernels.
