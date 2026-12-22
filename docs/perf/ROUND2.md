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

## Switching over to the platform layer

The platform half of round two is done (measured in PROFILE.md, section "Vector
kernels and batched Keccak"): vector kernels in `pqtr-arith` chosen at run time,
batched SHAKE256 in `pqtr-core`, ChaCha20 on NEON. A crate gets them by calling
the shared code. pqtr-c1 does since 2026-12-22 (measured in
docs/reports/pqtr-c1-v2.md §9); pqtr-mpc, pqtr-tske and pqtr-sched do not yet.
Every call below gives the bytes the crate's own code gives today (compared in
`crates/pqtr-bench/tests/equivalence.rs` or in the kernel's tests), so each
switch is a local change plus deleting the old code. Nothing here needs a
build flag: default x86 builds find AVX2 at run time, aarch64 builds use NEON.

**pqtr-c1** (all four done, 2026-12-22; `fast_v3s` is now `pqtr_c1::v3s`)

- `ring::RingCtx::{ntt, inv_ntt}`: `Ntt62::new(q, d, psi)` with the same `psi`
  (`primitive_root_of_unity(m, 2d)`), `forward`/`inverse` in place on the
  coefficient `Vec<u64>`. x86: 232 to 18.4 us forward, 97 to 22.7 us inverse.
- `v3s::Challenge::derive`: for the dealings a validator checks, group four
  (two suffice on aarch64; `shake_lanes::width()` says which) and expand them
  together: `ShakeLanes::new(&[framed(&[b"c1v2/H_R/expand", &key]); ...])`, then
  per row `fill` `dim / 4` bytes into each lane and `ternary::unpack_row` each.
  `framed` is exactly `ShakeRng::from_parts`'s input, and `fill` returns that
  stream's bytes in order, so the matrices are equal. x86: 4.9 ms to 0.99 ms per
  8192-column matrix. Drop the process-wide memo in the same change (it
  serialises a parallel check).
- `v3s::verify_share`: `ternary::Limbs::with_bits(&opening.x_share, q_bits)`
  once per opening, `ternary::row_dot` per row (AVX2 byte planes), and
  `Zq62::mul_add_lazy` with the party's power table, as
  `pqtr-bench/src/fast_v3s.rs` does; move `fast_v3s` into pqtr-c1 and delete
  it from the bench crate. x86 at n = 2000: 5.33 to 0.62 ms per 8192-column share.
- `v3s::deal_cheating` / `shamir::share_with_coeffs`: `Fft62::evaluate` per
  coordinate and `ternary::Accumulator` for the projections (fast_v3s again).
  x86 at n = 2000: 3.62 to 0.71 s per 8192-column block.

**pqtr-mpc**

- `ring::{ntt, inverse}`: `Ntt32::new(3329, 256, 7, 17)` on the coefficients as
  `u32` (`F(x)` to `x as u32` and back). x86 1.00 to 0.15 us; M2 0.64 to 0.3 us.
  Not on the profile; worth it only where it is in a loop.
- `sharing::shamir_shares`: precompute `zq.factor(x)` for the points once per
  session, then `zq.horner_step(&mut acc, &factors, c)` for the randomizer
  coefficients highest first and the secret last (`Zq32::new(3329)`). x86:
  14.6 to 0.78 us at n = 100, 6.5 to 0.26 ms at n = 2000. This is item 2 of the
  pqtr-mpc list below, done.
- `sharing::dot` with public weights: `zq.dot_fixed(&weights_as_factors, &values)`.
- The pairwise mask streams of `Party::squares` and the challenge coefficients
  of `derive_view`: `ShakeLanes` over the streams one party draws at the same
  time; the per-crate rejection sampling then runs on each lane's bytes as now.
  The vector path takes inputs under 136 bytes, equal within a group of
  four (x86) or two (aarch64); other lanes fall back to scalar Keccak.

**pqtr-tske**

- `ring::{ntt, intt}`: `Ntt32::new(Q, N, 8, root_of_unity(2 * N as u64))`.
  `poly_mul_hat` and `mat_vec`: `zq.mul_lanes`, `zq.mul_add_lanes` with
  `Zq32::new(Q)`. x86: 1.55 to 0.18 us per transform, 0.157 to 0.060 us per
  product. On the M2 the product gains nothing (the `%` by a constant already
  vectorises); keep the transforms' 2 times there.
- `shamir::Domain::eval_all`: `Fft32::new(Q, size, root_of_unity(size))` built
  once with the domain, `evaluate` on the zero-padded coefficients. x86: 19.5 to
  4.3 us at n = 2000.
- `dkg::deal_weights` and `Projection::apply` (90% of the board check): the
  ternary kernels with `Zq62::new(Q as u64)` and `Limbs::with_bits(x, Q_BITS)`,
  which uses three byte planes for 20-bit values; `ternary::Accumulator` where
  the transpose `c^T R` is built column by column. Not measured at TSKE's shape:
  the C1 shape runs at 0.11 ns per matrix entry with AVX2 and eight planes, and
  three planes are about 3/8 of that work, against 2.2 ns per entry in
  `Projection::apply` today (estimated 20 times or more).
- `Xof::fq_vec`: done (reads only what it needs; ember's decision).

**pqtr-sched** (done, 2026-12-22): its GF(2^16) sharing is `pqtr_arith::gf16`
([GF16.md](GF16.md)), as is that of ef-mempool-a and srpw.

**ML-DSA (all crates).** `fips204` stays. The candidate replacement is
`libcrux-ml-dsa`, from the same project as the `libcrux-ml-kem` and
`libcrux-sha3` already in the tree, with AVX2 and NEON code and parts verified
with hax and F*. It must reproduce the current signatures byte for byte (the
deterministic signing of FIPS 204; the round-one transcript check applies).
Waiting for ember's decision.

## pqtr-c1

Order by effect on a validator's work per pool. Done on 2026-12-22: items 1, 2,
3 and 5, and the kernels of item 4 (not its threads). With them, most of a
dealing check at n = 2000 is hashing the 4 MB header, which no item below
covers (docs/c1/v2/batched-dealing.md §4 and §5).

1. **Challenge expansion** (`v3s::Challenge::derive`). Replace the per-entry loop
   by `pqtr_arith::ternary::unpack_row`. Measured 3.5 times faster for a 384 x 8192
   matrix (4.57 ms to 1.29 ms); it is about 70% of the time to check one dealing.
   What remains is SHAKE256 output (1.02 of the 1.29 ms). A validator checks
   hundreds of dealings, so expansions can share one batched Keccak
   (`pqtr_core::shake_lanes`, above): measured 2.0 times per matrix on x86 with
   four lanes, 1.3 to 1.5 on the M2 with two.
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
sharing over GF(2^16), which was a bit-serial multiplier and is now a table
kernel (measured in [GF16.md](GF16.md)). Encapsulations for the
members of one message are independent: threads, estimated 6 times wall at
n = 2000. Commit is ML-KEM key generation per slot (11 microseconds each) and is
already linear.

## pqtr-core and the workspace

- Done: `sha3` with `asm` (ARMv8 SHA3 extension), measured 1.41 times on every
  Keccak, SHA3 and SHAKE call on the Mac.
- Done: **ChaCha20 with NEON**, `--cfg chacha20_force_neon` for aarch64 in
  `.cargo/config.toml` (1.40 times on sealing 102 kB). A `RUSTFLAGS` variable
  replaces config rustflags, so whoever sets one must keep the cfg in it.
- Done: **AVX2 on x86, chosen at run time** in `pqtr-arith::simd`; no build
  flag. 1.7 to 5 times on the kernels (PROFILE.md).
- Done: **batched SHAKE256**, `pqtr_core::shake_lanes`.
- **ML-DSA-65.** `fips204` expands the public matrix on every call and has no
  vector code: 81 microseconds to verify, about 1.1 ms to sign.
  Release paths are counts of verifications. Options, none measured: verify in
  parallel wherever a set of signatures arrives together; keep the expanded
  matrix with a key (needs another implementation, or a patch to this one);
  an implementation with AVX2/NEON code. Deterministic ML-DSA signatures are
  fixed by the standard, so a replacement must reproduce the current bytes; the
  transcript check used for the Keccak change (PROFILE.md) applies unchanged.
- **Merkle trees** are one Keccak call per node with 10% overhead around the
  permutation. The batched permutation now exists (`shake_lanes` holds the
  SHAKE256 form; Keccak-256 has another rate and padding, so a tree needs a
  `keccak256` four-way entry beside it). Building large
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

`pqtr-arith` is where one of each goes. It has no dependencies; its `unsafe`
code is all in `simd`. It holds today:

| Module | What | Replaces |
|---|---|---|
| `simd` | AVX2 (run-time) and NEON kernels behind the modules below | nothing; same values as the portable code |
| `zq32` | `Zq32` (Shoup, Barrett), `Ntt32` (complete or ML-KEM's 7 layers), `Fft32`, lane-wise products, Horner at many points, dot products | `pqtr-mpc::ring::{ntt, inverse}`, `sharing::shamir_shares`; `pqtr-tske::ring::{ntt, intt, poly_mul_hat}`, `shamir::Domain::eval_all` |
| `zq62` | `Zq62` (Barrett for general products, Shoup form for fixed factors), `Ntt62`, `Fft62`, lazy accumulation | `pqtr-c1::field` (hot paths), `ring::{ntt, inv_ntt}`, `shamir::fft_in_place`, Horner loops |
| `ternary` | two-bit unpacking, `row_dot`, `apply`, `Accumulator` | `pqtr-c1::v3s::Challenge::{derive, apply_mod_q}` |

To add, in this order (each with its equality test against the code it replaces):

1. Done: `zq32` (Shoup's form rather than Montgomery, so values stay canonical
   and the tables are those of `zq62`), with the 256-point transforms and the
   domain evaluation; `ternary::Limbs::with_bits` gives tske's 20-bit values
   three byte planes.
2. GF(3329): covered by `zq32` in 32-bit lanes (many-point evaluation, dot
   products, the ML-KEM transform). 16-bit lanes would double the width again;
   only worth a separate module if a profile still shows mpc sharing after the
   switch-over.
3. `shamir`: sharing on a multiplicative domain (one transform per coordinate,
   batched writes), Lagrange weights with batch inversion, for both domain-based
   crates. Sharing on points 1..n stays in mpc on `Zq32::horner_step`.
4. `xof`: a buffered SHAKE reader with exact-count rejection sampling for 12, 20
   and 62-bit moduli (the batched form for independent streams is done, in
   `pqtr_core::shake_lanes`). The byte layout of each existing sampler is kept by a per-crate
   adapter, since those layouts are fixed by what peers recompute.
5. `rs`: done, 2026-12-22; see the next section for who still has a decoder of
   its own.

`pqtr-core` stays hashing, trees, sealing and signatures. The arithmetic crate
does not depend on it.

## One Reed-Solomon decoder

Six crates decode Reed-Solomon words by four algorithms. Up to the unique-decoding
radius they compute the same thing: the positions at which a word differs from the one
codeword of dimension `k` within `(m - k) / 2` positions of it, or that there is none.
`pqtr_arith::rs::Points::errors(k, word)` computes exactly that (syndromes and
Berlekamp-Massey) over any field, with the values allowed to lie in an extension of the
points' field. It is checked against every word over GF(5) at five points and every
dimension. Its `Points` hold the weights, so a caller that decodes many words on one set of
points prepares them once.

What stays with each caller is what differs between them:

| crate | its own code | becomes | what stays apart |
|---|---|---|---|
| sparse | `code.rs`, Berlekamp-Massey | done | the dual vectors and the random check |
| pqtr-mpc | `sharing.rs`: `berlekamp_massey_f`, `berlekamp_massey_ext`, `rs_parity_checks`, and the locating half of `rs_decode_row_f` and `rs_locate_errors_ext` | one `Points` over GF(3329) with values in `F`, one with values in `Ext` (implement `rs::Symbols`, `scale` being `Ext::scale`); keep both functions' signatures and interpolate from the first `k` positions left | `gs.rs`: list decoding beyond the radius is another problem, and `KeyValid` chooses from the list |
| pqtr-c1 | `shamir.rs`: `gao_decode`, `divrem`, `poly_mul_sub`, and `interpolate_poly` if nothing else calls it | `errors(k, combination)` on each combination; a row is off when any combination has it | the combinations and their seed, `agree_min` |
| pqtr-sched | `linear.rs`: `solve`, `error_positions` | `errors(t, combo)`; its `e` is the radius `(m - t) / 2` | the combination of ticks, `fit`, the error kinds |
| function-release-rs | `field.rs`: the Berlekamp-Welch half of `Code::decode` | `errors(f + 1, ys)`, refused when more than `m - (2f + 1)` positions are off | that count: with `m` posts present it is below the radius when `m < 3f + 1`, equal at `3f + 1`, and **above** it for `m > 3f + 1`, where today's code still accepts what this decoder does not look for. Either `n <= 3f + 1` always holds there and is asserted, or the difference is a decision |
| pq-shuffle-rs | `code.rs`: `gao` | `errors(k, ys)` for the word that failed, over the present rows | the batch loop, `agree`, the early exact check |

Each move: run old and new side by side on random words with 0 to radius + 2 errors before
deleting the old one, then the crate's tests, its mutation list, and
`crates/pqtr-conformance/tests/decode.rs`, which compares the decoders with the models'.
