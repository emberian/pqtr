# Performance, round two: what to change in each crate

Round one (see [PROFILE.md](PROFILE.md)) measured every crate, turned on a faster
Keccak for the whole workspace, and built the kernels below in a new crate,
`pqtr-arith`, without touching the crates other work was changing. Round two wires
those kernels in and deletes the code they replace. Every item names its gain:
"measured" is a figure from PROFILE.md, "estimated" is a calculation that has not
been run. Measured figures here are from the M2 Max unless they say x86; the
quiet x86 figures, where the gains are larger, are in PROFILE.md.

Two rules for all of it:

- **Same outputs.** Each swap keeps every byte a peer or a test can see. The
  comparisons already written are in `crates/pqtr-bench/tests/equivalence.rs`; a
  swap adds its comparison there before the old code is removed.
- **One implementation.** When a crate starts calling a shared kernel, its own
  version is deleted in the same commit. `pqtr-bench/src/fast_v3s.rs` is a copy of
  the V3S prover and check made only so they could be measured; it moves into
  `pqtr-c1` and is deleted from the bench crate.

## pqtr-c1

Order by effect on a validator's work per pool.

1. **Challenge expansion** (`v3s::Challenge::derive`). Replace the per-entry loop
   by `pqtr_arith::ternary::unpack_row`. Measured 3.5 times faster for a 384 x 8192
   matrix (4.57 ms to 1.29 ms); it is about 70% of the time to check one dealing.
   What remains is SHAKE256 output (1.02 of the 1.29 ms). A validator checks
   hundreds of dealings, so two expansions can share one two-way Keccak
   (`libcrux_sha3::neon::x2`, four-way on AVX2): estimated another 1.6 times.
   Also drop the process-wide memo (a `Mutex` around up to 1 GiB): a validator
   expands each matrix once, and the mutex serialises a parallel check.
2. **Share check** (`v3s::verify_share`). `ternary::row_dot` for `R x` (measured
   2.0 times), `Zq62::mul_add_lazy` with a per-party table of powers for the
   projection polynomials (measured 2.7 times), and no branch on the sign of a
   secret sum (the current code has one). Measured together at n = 2000: 1.30 ms
   to 0.78 ms per 8192-column block.
3. **Check dealings in parallel.** The 667 or 1333 dealings of a pool are
   independent; `std::thread::scope` over them, as `sim` already does. Estimated
   6 to 8 times less wall time on 8 cores. With 1 and 2: about 9.5 ms per dealing
   to about 3.7 ms, so 6.3 CPU-seconds per pool at 667 dealings to 2.5, and about
   0.4 s of wall time.
4. **V3S prover** (`v3s::deal_cheating`, `shamir::share_with_coeffs`). Use
   `Fft62::evaluate` (measured 6 times faster per coordinate at n = 2000), keep
   coefficients coordinate by coordinate, write shares 32 coordinates at a time,
   and project with `ternary::Accumulator`. Measured at n = 2000: 1.26 s to 0.76 s
   per 8192-column block with equal proofs and openings. Then split the three
   loops that remain (transforms by coordinate, projection by row, leaf hashes by
   party) over threads: estimated 6 times on 8 cores. The random draws stay in one
   sequential pass so that a dealer's output for a given seed does not change.
5. **Ring transform** (`ring::RingCtx::{ntt, inv_ntt}`). `Ntt62`: measured 2.2
   times (forward) and 2.7 times (inverse). Halves `ibe::encrypt`, `decrypt` and
   `key_valid`, which are mostly transforms.
6. **Envelopes.** `body::seal` over 104 kB per recipient: see the workspace item
   on ChaCha20 below (measured 1.4 times). `pack_bits`/`unpack_bits` are 5% of a
   dealing; a word-at-a-time packer for the fixed width is estimated 3 times.
7. **Gaussian sampling.** `sigma_p_deal` costs 4.3 microseconds per coefficient
   (36 table scans of 192-bit thresholds each): 60 ms per Prep dealing, a quarter
   of the dealer's time at n = 100. Scanning the top 64 bits and resolving ties
   on the rest in constant time is estimated 3 times; it must reproduce the
   current samples exactly for a given stream, and the statistical claim does not
   change because the comparison result does not.
8. **Decoding.** `decode_interleaved` takes 13.4 ms for 67 rows of 4096 columns
   with no errors. By operation count nearly all of it is the exact check of the
   33 other rows against the polynomial through the first 34 (4.6 million Barrett
   products); the profile does not separate it. `Zq62` fixed-factor products are estimated
   2 times; a random-combination check before the exact one is a protocol
   question, not an optimisation.

## pqtr-tske

1. **`dkg::deal_weights`** is 90% of `Public::after_deal`, which every validator
   runs: 0.86 s for 100 dealers and 2 slots. It adds `c^T R` one set bit at a
   time through a closure. As a product of the ternary matrix with eight columns
   of 20-bit values in `i32` lanes it is estimated 10 times faster (the same
   shape runs at 0.14 ns per entry in `pqtr-arith`, against 2 ns here).
2. **`Projection::apply`**: 1.17 ms for 256 x 2048, 2.2 ns per entry. The same
   change: estimated 15 times or more, since one 31-bit limb is enough at q < 2^20.
3. **`Xof::fq_vec`** reads 1536 bytes of SHAKE256 for every call, whatever the
   count; a dealer calls it once per coordinate for 66 values (n = 100), which
   need about 280. It is the largest item in `Dealing::generate`. Reading what is
   needed is estimated 4 times less hashing there. This changes which stream
   bytes a dealer uses, so its dealing for a given seed changes (nothing a peer
   checks does); the crate's owner decides.
4. **Field and transforms.** `field::{add, sub, mul}` branch on their values and
   reduce with `%`. A branch-free Montgomery or Shoup form in `u32` lanes gives
   constant time on secrets and vectorises: estimated 3 to 4 times on
   `Domain::eval_all`, `ntt`, `intt`.
5. **Release.** `verify_release` is 117 microseconds, of which ML-DSA-65
   verification is 81. `combine` at n = 100 is 67 of them (7.8 ms). Verify
   in parallel (estimated 6 times wall), and see the signature item below.
6. **`lagrange_at_zero`** is quadratic with one inversion per seat: 6.8 ms for
   1333 seats. Batch inversion removes the inversions (estimated 1.5 times);
   `roundkey` already caches the result per seat set.

## pqtr-mpc

1. **SHAKE256 is 40% of generation** at n = 31 and n = 100: challenge
   coefficients (`Ext::sample_shake` in `derive_view`) and the pairwise mask
   streams in `Party::squares`. The mask streams are independent instances, so
   two or four can run on one batched Keccak (`libcrux-sha3`, already a
   dependency): estimated 1.6 times on that half.
2. **`sharing::shamir_shares`** evaluates one point at a time by Horner, a chain
   of dependent Barrett products: 4.9 ns per step, 16 microseconds per sharing at
   n = 100 and 8.2 ms at n = 2000; `Party::deal` is 16% of generation. With the
   loop over points innermost and 16-bit Montgomery lanes it is estimated 20
   times faster.
3. **`rs_parity_checks`** rebuilds an (n - k) x n matrix on every call of
   `rs_decode_row_f` and `rs_locate_errors_ext`: 54 microseconds at n = 100, 20 ms
   at n = 2000, where one row costs 22.5 ms. Compute it once per release:
   estimated 5 times on release at n = 100 and the difference between seconds and
   milliseconds at n = 2000.
4. **`ring::ntt`** (0.6 microseconds) and `Matrix::apply` (11.5 microseconds per
   key) are not on the profile; leave them.
5. The harness generates n ML-DSA key pairs per session (`Pki::new`). That is
   the simulation's cost, not a validator's.

## pqtr-sched

Measured by the crate's own `benches/schedule.rs` (docs/BENCH.md). Encryption and
decryption are one ML-KEM operation per member, 11 to 14 microseconds each, plus
sharing over GF(2^16) by a bit-serial multiplier. A carry-less multiply
(`PMULL`/`PCLMULQDQ`) needs `unsafe` or a dependency; estimated 3 times on
`split` and interpolation, which are the smaller part. Encapsulations for the
members of one message are independent: threads, estimated 6 times wall at
n = 2000. Commit is ML-KEM key generation per slot (11 microseconds each) and is
already linear.

## pqtr-core and the workspace

- Done: `sha3` with `asm` (ARMv8 SHA3 extension), measured 1.41 times on every
  Keccak, SHA3 and SHAKE call on the Mac.
- **ChaCha20 with NEON.** The `chacha20` crate uses its portable code on aarch64
  unless built with `--cfg chacha20_force_neon`. Measured 1.40 times on sealing
  102 kB (236 to 168 microseconds). It is a `rustflags` entry in
  `.cargo/config.toml` for `cfg(target_arch = "aarch64")`, which rebuilds
  everything once for everyone, so it waits for a quiet tree.
- **AVX2 on x86.** The x86 build uses the baseline instruction set, and the
  vectorisable loops (ternary products, limb products, lane-wise modular
  additions) run 2 to 4 times slower there than on the M2, which gets NEON by
  default. Either build validators with `-C target-cpu=x86-64-v3`, or select
  AVX2 versions of the few hot kernels at run time (which needs `unsafe` in one
  small module of `pqtr-arith`). Estimated 2 times on those loops; not measured.
- **ML-DSA-65.** `fips204` expands the public matrix on every call and has no
  vector code: 81 microseconds to verify, about 1.1 ms to sign.
  Release paths are counts of verifications. Options, none measured: verify in
  parallel wherever a set of signatures arrives together; keep the expanded
  matrix with a key (needs another implementation, or a patch to this one);
  an implementation with AVX2/NEON code. Deterministic ML-DSA signatures are
  fixed by the standard, so a replacement must reproduce the current bytes; the
  transcript check used for the Keccak change (PROFILE.md) applies unchanged.
- **Merkle trees** are one Keccak call per node with 10% overhead around the
  permutation; nothing to gain without a batched permutation. Building large
  trees in parallel belongs in the callers that have many leaves to hash.

## One arithmetic layer

Today: three modular arithmetic stacks (GF(3329) in `pqtr-mpc::field` with
Barrett on `u16`; Z_737281 in `pqtr-tske::field` with `%` and branches; 61 and
62-bit moduli in `pqtr-c1::field` with 128-bit Barrett), three transforms, four
Shamir implementations (`pqtr-mpc::sharing` on points 1..n, `pqtr-tske::shamir`
and `pqtr-c1::shamir` on multiplicative domains, `pqtr-sched::sharing` over
GF(2^16)), three Reed-Solomon decoders (Berlekamp-Massey in mpc, Gao in c1,
Berlekamp-Welch in sched), two ternary projections (c1 and tske), and a
SHAKE-to-field sampler in each crate.

`pqtr-arith` is where one of each goes. It has no dependencies and no `unsafe`;
it holds today:

| Module | What | Replaces |
|---|---|---|
| `zq62` | `Zq62` (Barrett for general products, Shoup form for fixed factors), `Ntt62`, `Fft62`, lazy accumulation | `pqtr-c1::field` (hot paths), `ring::{ntt, inv_ntt}`, `shamir::fft_in_place`, Horner loops |
| `ternary` | two-bit unpacking, `row_dot`, `apply`, `Accumulator` | `pqtr-c1::v3s::Challenge::{derive, apply_mod_q}` |

To add, in this order (each with its equality test against the code it replaces):

1. `zq32`: a prime below 2^31 in Montgomery form with `u32` lanes; the 256-point
   negacyclic transform for q = 737281 and the radix-2 domain evaluation. Then
   `ternary` generic over the limb source so that tske's projection and
   `deal_weights` use it.
2. `f3329`: 16-bit Montgomery lanes, many-point evaluation, lazy dot products.
   The ML-KEM transform stays as it is unless a profile shows it.
3. `shamir`: sharing on a multiplicative domain (one transform per coordinate,
   batched writes), Lagrange weights with batch inversion, for both domain-based
   crates. Sharing on points 1..n stays in mpc with the `f3329` kernels.
4. `xof`: a buffered SHAKE reader with exact-count rejection sampling for 12, 20
   and 62-bit moduli, and the two-way and four-way batched form for independent
   streams. The byte layout of each existing sampler is kept by a per-crate
   adapter, since those layouts are fixed by what peers recompute.
5. `rs`: one unique decoder (Gao, as in c1) over a small field trait, once the
   three callers agree on the interface. Last, because the decoders are not on
   any profile at the sizes measured.

`pqtr-core` stays hashing, trees, sealing and signatures. The arithmetic crate
does not depend on it.
