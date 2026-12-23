# `pqtr-sparse` — Build, Verification & Mechanization Handoff

> Sections 1–4 record the crate as it stood before the elevation pass in §5. Where they differ
> (test names, `T_ANCHOR`, `AnonBatchVerifier`, envelope and ticket sizes, the byte tables), §5 is
> current.

## 1. Crate Build, Lint & Test Verification

All Rust library, unit, adversarial, and benchmark-example targets compile and pass with `-D warnings`:

- `RUSTFLAGS="-D warnings" cargo clippy --no-deps -p pqtr-sparse --all-targets -- -D warnings`: **0 warnings, 0 errors**.
- `RUSTFLAGS="-D warnings" cargo test -p pqtr-sparse --all-targets`: **8 / 8 tests passed**, 0 ignored, 0 warnings.
- `cargo run --release -p pqtr-sparse --example sparse_bench`: reproduces all cohort, wall-clock timing, and wire-byte tables below.

### Defects Caught & Fixed During Hardening

1. **`src/sortition.rs` (`log2_hypergeom_lower_le`)**:
   - Fixed unsigned `u64` subtraction underflow `(total - marked - draws + i)` whenever `draws > total - marked` (e.g., `Hypergeom(10, 6, 5)` and small-committee `cohort_params` binary search), replacing it with overflow-free `u128` arithmetic `(total - marked) + i - draws` in both downward and upward recurrences.
   - Closed a soundness gap in the downward early-termination cutoff by adding the conservative geometric tail upper bound `cur * r_down / (1 - r_down)` to the numerator `tail` only (mirroring `log2_binomial_lower_lt`), preserving the certified upper-bound invariant.
2. **`src/ntt_shamir.rs` (`root_of_unity`)**:
   - Hardened `root_of_unity(order)` to check `w^order == 1` and `w^(order / p) != 1` for **every** distinct prime factor `p | order` (rather than only `w^(order / 2) == q - 1`), preventing accidental selection of a `2^16`-th root when constructing the order-`3 * 2^16 = 196,608` 3-coset shift while preserving exact bit-for-bit equality with `pqtr_sign::lattice::ShamirDomain::points` for `n <= 16,384`.
3. **`src/pool.rs` (`SparseKeyDealing`, `SparsePoolDealing`, `deal_sparse_*_anon`)**:
   - Extended `header_digest` leaf hashing from `[0][0]` spot coefficients to every coefficient of `(s_share, b_share, m_share, bdlop_seed)` and `(p_share, w_share, m_share, bdlop_seed)`, binding the complete dealing under the signed ticket header.
   - Sorted accepted `(ticket, dealing)` pairs strictly by shuffled `ticket.anon_slot` before returning transcripts and aggregating/truncating to `committee.qualified_count`, eliminating private seat-order leakage and seat-index truncation bias.
4. **`src/packed_kem.rs` (`SparsePackedKemCost::analyze`)**:
   - Aligned sparse and dense per-validator wire-byte accounting symmetrically with `pqtr-mpc/src/protocol.rs`: per-link Merkle authentication path + 32-byte salt + 16-byte header (`32 * merkle_depth + 48` B) on both sides, sparse `AnonSignedTicket` + 32 B root on chain vs dense ML-DSA-65 signed round roots (`32 + 4 + pqtr_core::sig::SIG_LEN = 3,345` B per validator) on chain, and balanced `min_yield = 64.min((n - 2 * f).div_ceil(2).max(1))`.

### Passing Test Suite (`crates/pqtr-sparse/src/`)

| Test | Scope & Adversarial Checks |
|---|---|
| `sortition::tests::exact_tails_and_128bit_cohort_scaling_to_100k` | Exact Binomial (`56/1024`) and Hypergeometric (`6/252`, `draws > total - marked`, complement symmetry `66/252`, impossible/tautological boundaries); `1 - 2^-128` sizing across `n = 4 .. 100,000` for `cohort_params`, `cohort_params_censored_leader`, and `vandermonde_cohort_params`. |
| `sortition::tests::yoso_erasing_and_anon_zero_erasure_tickets_verify_and_reject_sybils` | Regime I YOSO winning verification, wrong header/batch/WOTS tampering, post-erasure replay rejection; Regime II `AnonRoster` malformed permutation rejection, crash-restart idempotence, wrong header/beacon/WOTS rejection, and duplicate-slot Sybil rejection. |
| `ntt_shamir::tests::ntt_shamir_matches_horner_and_fast_lagrange_recovers_secret` | Radix-2 NTT vs exact Horner at `n = 10, 100, 513`; `O(k log^2 k)` subproduct/remainder-tree `lagrange_at_zero_fast` vs naive `O(k^2)` and secret recovery. |
| `ntt_shamir::tests::subgroup_2_pow_15_and_3coset_100k_points_are_distinct_and_nonzero` | `2^15 = 32,768` single-FFT evaluation & degree check; 2-coset `n = 100,000` distinctness & Horner verification across cosets 0 and 1; bit-for-bit `ShamirDomain` parity (`n <= 16,384`); 3-coset maximum `n = 196,608` distinctness & domain boundary rejections. |
| `pool::tests::sparse_anon_zero_erasure_pool_signs_verifies_blames_and_bridges_to_pqtr_sign` | End-to-end anonymous zero-erasure committee + pool ceremony, ascending `anon_slot` ordering, `2^-140` single-coefficient blame (`AnchorEquationMismatch`), `WrongChallenge` / `BadKeyAnchorPath` / `BadPoolAnchorPath` / `InsufficientShares` rejections, unmodified `pqtr_sign::lattice::verify` acceptance of `9,256`-byte signatures, drop-in BDLOP bridge into `SeatSigner` + `combine`, and `O(1)` vs `O(n)` byte scaling up to `n = 100,000`. |
| `packed_kem::tests::fp2_generator_order_codec_and_vandermonde_extraction` | Exact order `11,082,240 = 2^9 * 3^2 * 5 * 13 * 37` of `GF(3329^2)` generator `1 + 4u`, 3-byte encode/decode round-trip and out-of-range limb rejection, Vandermonde extraction linearity. |
| `packed_kem::tests::fp2_bluestein_matches_horner_and_fast_lagrange_interpolates_packed_slots` | `BluesteinFp2Domain` chirp-Z evaluation lifted to `Fft62` vs exact Horner; `O(k log^2 k)` Lagrange interpolation at `0` and packed slot points `beta[v]`. |
| `packed_kem::tests::ligero_precoin_binding_and_sparse_kem_cost_scaling` | `pqtr_mpc::ligero` pre-coin commitment opening & post-commit share tampering rejection; sparse vs flat-dense bytes/key scaling at `n = 10,000` and `n = 100,000` for both `sec = 40` and `sec = 128`. |

---

## 2. Measured Wall-Clock Timing & `n = 100 .. 100,000` Scaling Tables

All timings measured in `--release` via `cargo run --release -p pqtr-sparse --example sparse_bench`.

### 2.1 `1 - 2^-128` Cohort Parameterization (`f = floor((n - 1) / 3)`)

| `n` | `f` | `m_qual_min` | `E[M]` | `E[M_hon]` | `log2(comp)` | `log2(hg)` | Censored `m_min` | Censored `E[M]` | Vandermonde `E[M]` | `t_corrupt_max` | `E[yield]` |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 100 | 33 | 34 | 97.9 | 65.6 | -128.00 | `-inf` | 34 | 97.9 | 99.9 | 33 | 66.9 |
| 2,000 | 666 | 78 | 357.9 | 238.7 | -128.00 | -128.32 | 551 | 1,180.8 | 1,323.5 | 587 | 736.5 |
| 4,096 | 1,365 | 80 | 375.4 | 250.3 | -128.00 | -129.11 | 811 | 1,710.6 | 1,920.4 | 880 | 1,040.4 |
| 16,384 | 5,461 | 81 | 387.4 | 258.2 | -128.00 | -128.96 | 1,204 | 2,511.5 | 2,819.9 | 1,321 | 1,498.9 |
| 32,768 | 10,922 | 81 | 389.0 | 259.3 | -128.00 | -128.68 | 1,308 | 2,723.5 | 3,060.1 | 1,439 | 1,621.1 |
| 65,536 | 21,845 | 81 | 389.8 | 259.9 | -128.00 | -128.53 | 1,367 | 2,843.8 | 3,193.0 | 1,504 | 1,689.0 |
| 100,000 | 33,333 | 81 | 390.1 | 260.0 | -128.00 | -128.48 | 1,389 | 2,888.5 | 3,242.0 | 1,528 | 1,714.0 |

### 2.2 `NttShamirDomain` (`Z_268369921`) & `BluesteinFp2Domain` (`GF(3329^2)`) Wall-Clock Timings

| `n` | `f` | Cosets | NTT 1-poly (ms) | Full 17x256 dealer (ms) | Horner 1-poly* (ms) | NTT Speedup | `lagrange_at_zero_fast(f+1)` (ms) | Bluestein `GF(3329^2)` 1-poly (ms) |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 4,096 | 1,365 | 1 | 0.0092 | 40.2 | 37.32 | 4,042.9x | 1.70 | 0.490 |
| 16,384 | 5,461 | 1 | 0.0434 | 188.9 | 602.28 | 13,876.9x | 7.77 | 2.347 |
| 32,768 | 10,922 | 1 | 0.1029 | 447.9 | 2,371.29 | 23,040.8x | 15.29 | 5.299 |
| 65,536 | 21,845 | 1 | 0.2758 | 1,200.1 | 9,479.42 | 34,375.8x | 36.70 | — |
| 100,000 | 33,333 | 2 | 0.5790 | 2,519.8 | 23,230.34 | 40,121.3x | 77.95 | 23.862 |

*\*Exact scalar Horner measured over 32 seats and linearly extrapolated to `n` seats.*

### 2.3 Per-Validator Wire-Byte Scaling (`sec = 128`)

| `n` | Pool `env` (B) | Pool `hdr` (B) | Sparse Pool (MiB/val) | Dense `pqtr-sign` (MiB/val) | Dense C1 extrap. (MiB/val) | Pool vs `pqtr-sign` | KEM `ell` / bits | Sparse KEM (B/key) | Silent-Corrupt KEM (B/key) | Dense KEM (B/key) | KEM Savings |
|---:|---:|---:|---:|---:|---:|---:|:---:|---:|---:|---:|---:|
| 100 | 15,264 | 2,508 | 1.67 | 1.21 | 23.5 | 0.7x | 16 / 12 | 2,784.7 | 3,328.2 | 2,795.4 | 1.0x |
| 2,000 | 15,264 | 2,636 | 6.11 | 23.97 | 470.5 | 3.9x | 256 / 12 | 776.7 | 1,165.7 | 1,213.6 | 1.6x |
| 4,096 | 15,264 | 2,668 | 6.43 | 49.09 | 963.6 | 7.6x | 384 / 24 | 1,169.7 | 2,292.6 | 2,377.9 | 2.0x |
| 16,384 | 15,264 | 2,732 | 6.65 | 196.34 | 3,854.3 | 29.5x | 384 / 24 | 1,584.6 | 3,516.0 | 8,556.5 | 5.4x |
| 32,768 | 15,264 | 2,764 | 6.69 | 392.67 | 7,708.7 | 58.7x | 384 / 24 | 1,711.4 | 3,857.3 | 16,886.5 | 9.9x |
| 65,536 | 15,264 | 2,796 | 6.72 | 785.34 | 15,417.3 | 116.9x | 384 / 24 | 1,795.5 | 4,056.6 | 33,692.6 | 18.8x |
| 100,000 | 15,264 | 2,828 | 6.74 | 1,198.33 | 23,525.0 | 177.9x | 384 / 24 | 1,843.5 | 4,143.1 | 51,644.3 | 28.0x |

---

## 3. Lean 4 Mechanization (`PanZk/Bushel/SparseDealing.lean`)

Built standalone (root `PanZk.lean` untouched) via `lake build PanZk.Bushel.SparseDealing`:
**0 errors, 0 warnings, 0 `sorry`, 0 custom axioms, 0 `native_decide`** — every exported theorem and concrete witness is gated at compile time by `#assert_std_axioms` (`Dsig.Tactics.StdAxioms`).

### Exported Theorems & Concrete Non-Vacuous Witnesses

1. **NTT / Iterative FFT = Exact Shamir & Horner Evaluation** (polymorphic over any `LawfulCommRing R`):
   - `hornerEval_eq_shamirEval`: exact equivalence between Horner folding and `∑_{j < N} c_j · x^j`.
   - `ntt_eval_eq_shamir_eval`: recursive Cooley-Tukey `radix2Ntt k ω c i = shamirEval (2^k) c (ω^i)` for every `IsRadix2Root k ω` (`ω^(2^(k-1)) = -1`, matching `Fft32::new`).
   - `ntt_eval_eq_horner_eval`: `radix2Ntt k ω c i = hornerEval (List.ofFn c) (ω^i)`.
   - `coset_ntt_eval_eq_shamir_eval`: shifted-coset coefficient pre-scaling `c_j ↦ c_j · shift^j` evaluates `P(shift · ω^i)` (covering `NttShamirDomain`'s multi-coset evaluation up to `n = 196,608`).
   - `iterative_fft_eq_shamir_eval`: stage-by-stage loop invariant (`fftAfterStage_eq_radix2Ntt`) proving the exact bit-reversed layer-by-layer butterfly algorithm (`Fft32::evaluate`) equals `shamirEval (2^k) c (ω^i)` at every seat `i < 2^k`.
   - Concrete `ZqSign = Fin 268369921` (`LawfulCommRing ZqSign`) witnesses: `qSign_factorizations`, `omega32768_isRadix2Root` (`2^15`), `omega65536_isRadix2Root` (`2^16`), `ntt32768_zqSign_eq_horner`, and `witness_ntt8_eq_horner`.
2. **Lemma X Zero-Erasure Exchangeability Given Public Aggregate Sum**:
   - `aggSum_perm_eq` & `jointWeight_perm_eq`: invariance of `S = ∑_{j < m} φ_j` and exact i.i.d. joint weight `∏_{j < m} w (φ_j)` under arbitrary finite bijections `σ : FinPerm m`.
   - `sparse_sum_pointwise_exchangeable`: any permutation fixing every corrupted dealer `j ∈ C` preserves both view consistency (`rsum m φ = S ∧ ∀ j ∈ C, φ j = rev j`) and exact joint weight.
   - `sparse_sum_exchangeable`: exact finite-support conditional-law equality `condWeight m s supp w C rev S u₁ val = condWeight m s supp w C rev S u₂ val` for any two uncorrupted honest dealers `u₁, u₂ ∈ Qual \ C`, proved via explicit involutive bijection (`tupleSum_swap`) on `(Fin s)^m`.
   - `lazy_designation_survivor_absorbs`: constructive existence of an uncorrupted honest dealer `u*` whenever `countCorrupted C < m`, with unique remainder absorption `δ = S - ∑_{j ≠ u*} v_j`.
   - Concrete witness: `witness_sparse_sum_exchangeable_lopsided` (3-dealer lopsided distribution `[1, 3, 7]` over `ZqSign`, verifying exact conditional mass equality `= 9`).
3. **Exact Combinatorial & Rational Hypergeometric Survivor Bounds (`f < n / 3`)**:
   - `vandermonde_identity` & `hypergeom_sum_eq_choose`: exact normalization `∑_{j=0}^m C(n - f, j) · C(f, m - j) = C(n, m)`.
   - `anonymous_sortition_honest_survivor_bound`: for every `3 * f < n` and `m ≤ n`, `3^m · C(f, m) ≤ C(n, m)`, deterministic zero failure `C(f, m) = 0` for `m > f`, and non-vacuous denominator `0 < C(n, m)`.
   - `anonymous_sortition_128bit_survivor_bound`: universal 128-bit bound `2^128 · C(f, m) ≤ C(n, m)` for every `3 * f < n` and `81 ≤ m ≤ n` (from kernel-checked `pow2_128_le_pow3_81`).
   - `sparse_dealing_adaptive_zero_erasure_soundness`: end-to-end composition of the 128-bit survivor bound, lazy-designation absorption, and zero-erasure conditional exchangeability.
   - Concrete witnesses: `witness_hypergeom_10_6_5` (`6 / 252`) and `witness_128bit_cohort_100k` (`n = 100,000`, `f = 33,333`, `m = 81`).

---

## 4. Targeted Review Checklist

1. **Cryptographic & Protocol Semantics (`src/sortition.rs`, `src/pool.rs`, `src/packed_kem.rs`)**:
   - Audit `SparseKeyDealing::deal` / `SparsePoolDealing::deal` and `aggregate_*_dealings`: verify that `header_digest` commitment and `AnonBatchVerifier` prevent equivocation, replay, or seat-order correlation, and check whether `aggregate_pool_dealings`'s unused `anchor_coin` parameter should be removed or explicitly asserted equal to `committee.key_anchor.anchor_coin`.
   - Audit `log2_hypergeom_lower_le` and `log2_binomial_lower_lt` conservative ULP guard (`1 + 16 * (steps + 1) * f64::EPSILON`) and geometric tail remainder bounds at extreme `n` (`n = 10^6`) and small `p_sort`.
   - Audit `SparseLatticePool` norm-bound safety (`B_INF`, `signature_norm_bound_sq(m_d)`) when `m_d ~ 390` at `n = 100,000`, and verify whether `aggregate_pool_dealings` truncating `dealings` to `committee.qualified_count` should instead size `vk.norm_bound_sq` from a fixed upper bound `m_qual_max` so no pool ever drops honest dealers below `m_qual_min` if the key ceremony happened to land right at `m_qual_min`.
   - Audit `SparsePackedKemCost::analyze` online/collector traffic scaling and Ligero column count formula against `pqtr-mpc/src/ligero.rs`.
2. **Algorithmic & Edge-Case Audit (`src/ntt_shamir.rs`, `src/packed_kem.rs`)**:
   - Audit `lagrange_at_zero_fast` two-half split when `seats.len() >= MAX_SINGLE_FFT_SEATS` (`65,536 <= k <= 196,608`), specifically `poly_mul_zq` schoolbook fallback trigger and `poly_series_inv_zq` on non-monic/degree-0 edge cases.
   - Audit `BluesteinFp2Domain` lift overflow margin (`Q_LIFT61`) near `MAX_FP2_SEATS = 500,000` (`conv_len = n + 2 * max_degree <= 2^20`).
3. **Formal Proof Audit (`PanZk/Bushel/SparseDealing.lean`)**:
   - Confirm `IsRadix2Root` suffices for `Fft32` without extra field axioms and inspect whether `iterativeFft` matches `pqtr_arith::zq32::Fft32::layers_portable` twiddle indexing (`len + j -> omega^(j * n / (2 * len))`).
   - Confirm `sparse_sum_exchangeable` and `anonymous_sortition_honest_survivor_bound` capture the exact Lemma X zero-erasure invariant and `f < n / 3` hypergeometric bound with no vacuous hypotheses (`0 sorry`, `#assert_std_axioms` clean).

---

## 5. Elevation & Verification

State after this pass: `RUSTFLAGS="-D warnings" cargo test -p pqtr-sparse --all-targets` passes
**16 / 16** (7.1 s, debug); `cargo clippy --no-deps -p pqtr-sparse --all-targets -- -D warnings` is
clean; `lake build PanZk.Bushel.SparseDealing` is green with 0 warnings, 0 `sorry`, no
`native_decide`, and 41 names under `#assert_std_axioms`.

### 5.1 Flaws found and fixed

1. **Share blame did not bind the share (`pool.rs`).** A partial signature was accepted when
   `Phi(z) + m_z = pool_anchor + c * key_anchor`, and the signer chose `m_z`. For any `z` the
   signer could set `m_z := pool_anchor + c * key_anchor - Phi(z)` and pass, so the "`2^-140`
   share-blame anchor" caught only signers who left `m_z` alone. The masked anchor is a hiding
   commitment opened with unbounded randomness and cannot bind.
   Replaced by per-seat BDLOP commitments `(B_0 r, B_1 r + share)` with short randomness summed
   from the dealers' per-seat seeds, Merkle-committed under a 32-byte root
   (`SparseCommitDirectory`). A partial opens its two leaves and is checked by the same two
   equations and norm bound as `pqtr_sign::lattice::verify_partial`; binding is Module-SIS, as in
   `pqtr-sign`. `T_ANCHOR`, the five mask polynomials per dealing and `anchor_coin` are gone:
   an envelope is `12 * 896 + 32 = 10,784` B (was 15,264).
2. **Pools were truncated to the key ceremony's dealer count.** `aggregate_pool_dealings` kept
   `dealings[..committee.qualified_count]` so that `vk.norm_bound_sq` would cover the pool; a key
   ceremony that landed on the floor dropped most of every later pool's dealers, by slot order.
   `CohortParams` now carries `m_qual_max` (smallest cap with `Pr[Bin(n, p) > cap] <= 2^-sec`;
   674 at `n = 100,000`). `vk.norm_bound_sq` and the commitment-opening bound are sized from it
   once, a pool uses its whole cut, and a pool whose parameters carry another cap is refused.
3. **`AnonRoster` was a trusted setup.** `setup_shuffled_batch(n, batch, epoch_seed, perm)`
   derived every validator's ticket preimage, one-time key and dealing seed from one seed and took
   the permutation as an argument: its caller held all ticket keys and the seat-to-slot map.
   Each validator now derives its own `AnonTicketSecret` and submits only the 32-byte leaf; anyone
   builds the `ShuffledTicketBoard` from the shuffle's public output (repeated leaves rejected);
   only the owner can `claim` a slot. `simulate_ticket_shuffle` is the test stand-in.
4. **The one-time ticket key could sign many statements.** `try_deal_zero_erasure` signed
   whatever header it was given: a retried ceremony with a new beacon, or two pools on one batch,
   reused the key. A `TicketGuard` records the one signed statement (public data, persisted by
   the holder); a replay of the same statement reproduces the ticket and any other is
   `TicketSpent`.
5. **Home-made 67-chain Winternitz replaced** by the workspace WOTS+C (`pqtr_sched::ots`,
   `w = 16`): 1,184-byte signatures instead of 2,144. Ticket plus dealing root on chain at
   `n = 100,000`: 1,836 B (was 2,828).
6. **Dealings were not checked against their signed header.** Aggregation summed whatever the
   dealing struct held. `aggregate_*_dealings` now takes the cut, recomputes every dealing's
   header and compares it with the ticket-signed one, in cut order; each seat's check is
   `verify_envelope` (share, seed and seat under the header's Merkle root; pool id bound).
7. **The Ligero check was not publicly verifiable and not `GF(3329^2)`-linear.**
   `open_and_verify_fp2_ligero` took the secret shares as verifier input and drew independent
   coefficients for the two limbs, so the opened pair was not a field-linear combination and could
   not feed a degree test. Split into `open_fp2_ligero` / `verify_fp2_ligero` (root, value and
   opening only) with one coefficient per share.
8. **`packed_kem.rs` had only a cost formula.** It now runs (§5.2).

Audit questions from §4, answered: `iterativeFft` matches `Fft32` with no drift (§5.3,
`fftLayer_twiddle_eq_fft32_table` and the shared known answer). `lagrange_at_zero_fast` is correct
at `k >= 65,536`; the product of two half vanishing polynomials there exceeds one FFT and falls
to schoolbook, which is slow, not wrong. The Bluestein lift has margin: sums are at most
`2^20 * 6656^2 < 2^46` against a 61-bit modulus.

### 5.2 New constructions

- **Rank-prefix closed cuts (`sortition.rs`).** Tickets are ordered by sortition value
  (`TicketRank`). A `RankedCut` is `m_qual_min ..= m_qual_max` verified tickets, one per slot. A
  validator votes only for a cut that omits no ticket it has seen ranking below a member of the
  cut (`TicketView::vote_on`); `CutCertificate` is `2f + 1` such votes. A proposer can then
  shorten the prefix or withhold its own tickets, and nothing else. The cohort floor against a
  censoring proposer drops from 1,389 to **81** and the expected cohort from 2,888 to **390** at
  `n = 100,000` (the uncensored numbers), provided honest tickets reach validators before they
  vote. `cohort_params_censored_leader` remains the sizing when they may not.
  `rank_prefix_rule_defeats_a_censoring_proposer_over_every_cut` runs all 247 cuts of 8 real
  tickets past an honest voter for 40 beacons: an honest-free cut is accepted exactly when the
  two lowest-ranked tickets are both corrupt.
- **Double-ticket evidence.** Two valid tickets of one slot on different headers
  (`AnonDoubleTicket`) verify from public data; a validator holding one excludes the slot and
  refuses cuts that carry it. Only the key's owner can produce one.
- **Executable sparse packed dealing (`packed_kem.rs`).** `PackedDealing` (degree `f + ell - 1`
  over `GF(3329^2)`, `batch` data polynomials and a mask, Bluestein evaluation at all seats,
  salted envelopes under a ticket-signed root), `PackedSeat` (envelope checks, Ligero pre-coin
  commitment, check opening, Vandermonde extraction), `verify_packed_check` (opening verification
  and a `2^-140` dual-code low-degree test in `O(N log^2 N)`), `reconstruct_packed_slots`, and
  `SparsePackedKemSession::run` tying them to sortition and the cut. Extracted sharings
  reconstruct from two disjoint seat sets to the Vandermonde combination of the dealers'
  secrets; a dealer with a degree-`f + ell` data or mask polynomial, an altered envelope, an
  opening that is not the committed combination, and a seat that committed other shares are each
  rejected.
- **Cross-language known answer.** `fft32_matches_the_mechanized_transform_on_the_shared_known_answer`
  pins `root_of_unity(8 | 2^15 | 2^16)` to the Lean constants and both `Fft32` code paths to the
  8 values the Lean kernel computes for `iterativeFft 3 omega8 samplePoly8`.

### 5.3 Lean additions (`PanZk/Bushel/SparseDealing.lean`, 1,880 -> 2,501 lines)

- `fftLayer_twiddle_eq_fft32_table`: the layer-`2^s` twiddle of `iterativeFft` is the
  `Fft32::new` table entry `ω^(j * (2^k / (2 * 2^s)))`. `witness_fft8_known_answer`: the 8 output
  values, by kernel evaluation.
- `censored_inclusion_honest_survivors`: with at most `c` corrupt eligible ticket holders and at
  least `mMin` admitted, at least `mMin - c` admitted dealers are honest, for every admitted set.
  `censored_inclusion_exists_honest`, and `censored_inclusion_zero_erasure_soundness` composing
  it with lazy designation and exchangeability.
- `quorum_has_honest_voter`, `certified_cut_rank_closed`: a cut voted by more than `f`
  validators under the voting rule contains every ticket seen by all honest validators that ranks
  below a member of the cut.
- `rank_prefix_cut_contains_lowest_honest`, `rank_prefix_cut_honest_dominates`: a closed cut of
  winning tickets at least as large as a rank-downward-closed seat set `L` contains every honest
  seat of `L`.
- `countMasks_subset_card`, `countMasks_card`: by enumeration of all `2^n` seat masks, the
  `m`-subsets inside a set `C` number `C(|C|, m)` and all `m`-subsets number `C(n, m)`. This ties
  the binomial formulas of §3 to actual subsets.
- `rank_closed_cut_128bit_survivor`: for `3f < n`, `81 <= m <= n` and any final corrupt set of
  size at most `f`: the `m`-subsets inside it are at most a `2^-128` fraction of all `m`-subsets,
  and for every other choice of the `m` lowest-ranked seats every closed cut of size at least `m`
  contains an honest dealer. `witness_rank_closed_cut_4` exhibits the hypotheses on 4 seats.
- `binTailW_chernoff`: `Pr[Bin(f, a/b) >= k] * (s/t)^k <= ((b - a)/b + (a/b)(s/t))^f` with
  denominators cleared, for every tilt `s/t >= 1`; `binTailW_tail_of_certificate`;
  `witness_binTail_10_half_3` (`968/1024`, the complement of the `56/1024` in `sortition.rs`).
  `witness_dealer_cap_tail_100k` and `witness_censored_leader_corrupt_tail_100k`: at the exact
  `n = 100,000` thresholds (`p_sort = threshold_u128 / 2^128`, pinned by a Rust assertion),
  more than 674 winners overall, and 1,389 or more corrupt winners in the fallback, each have
  probability at most `2^-123`. The kernel rejects the cap certificate at `2^-124`.

What is not mechanized: that the `m` lowest-ranked seats form a uniformly random `m`-subset
independent of the final corrupt set. It follows from the sortition values being independent and
identically distributed and from the adversary not linking honest tickets to seats; the Lean
theorem quantifies over the set and counts the bad ones. The moment-generating certificates reach
`2^-123`; the remaining 5 bits at those parameters rest on the float tail engine of
`sortition.rs`.

### 5.4 Numbers

`cargo run --release -p pqtr-sparse --example sparse_bench`. The run saved in
`research/bench.out` is the source of every figure below: one isolated Zen 5 core (AMD Ryzen AI 9
HX PRO 370) pinned at 4.0 GHz, with the share commitment of `pqtr-sign` at
`(k0, m_r) = (4, 16)`. It replaces the times of §2.2, which were taken on a Mac with other jobs
running, and the partial-signature sizes measured at `m_r = 8` (29,876 / 30,004 B).

Cohort (`sec = 128`): floor / cap / expected cohort under the voting rule, and the fallback.

| `n` | `m_qual_min` | `m_qual_max` | `E[M]` | fallback `m_min` | fallback `E[M]` |
|---:|---:|---:|---:|---:|---:|
| 2,000 | 78 | 598 | 357.9 | 551 | 1,180.8 |
| 16,384 | 81 | 667 | 387.4 | 1,204 | 2,511.5 |
| 100,000 | 81 | 674 | 390.1 | 1,389 | 2,888.5 |

Pool bytes per validator (`sec = 128`) and dealer time (12 polynomials of 256 coefficients):

| `n` | Envelope (B) | Ticket + root (B) | Sparse pool (MiB/val) | vs dense `pqtr-sign` | Dealer (ms) | Sparse KEM (B/key) | vs dense KEM |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 4,096 | 10,784 | 1,676 | 4.47 | 11.0x | 26.8 | 921.6 | 2.6x |
| 16,384 | 10,784 | 1,740 | 4.63 | 42.4x | 123.6 | 1,220.4 | 7.0x |
| 100,000 | 10,784 | 1,836 | 4.70 | 255.0x | 1,912.4 | 1,424.7 | 36.2x |

(Before: 15,264 B envelope, 2,828 B ticket + root, 6.74 MiB and 177.9x at `n = 100,000`.)

Measured runs (`sec = 40`, one process simulating all seats):

| Run | `n` | Cut | Total (ms) | Per-seat bytes | Notes |
|---|---:|---:|---:|---:|---|
| Key ceremony | 64 / 256 | 57 / 104 | 360 / 2,428 | | |
| Pool ceremony | 64 / 256 | 53 / 90 | 423 / 2,685 | | |
| Partial signature | 64 / 256 | | sign 0.114 / 0.115, verify 0.169 / 0.172 | 36,020 / 36,148 | combined signature 9,256 B |
| Packed session, `ell = 8 / 32`, 8 data polys | 64 / 256 | 60 / 196 | 418 / 2,643 | envelopes 15,540 / 63,308; check 15,528 / 16,051 | yield 39 / 111 sharings per data poly |

Transform and interpolation times of the same run, for one polynomial at all seats and for the
Lagrange coefficients at zero of `f + 1` seats (ms): 0.0087 and 2.24 at `n = 4,096`, 0.0402 and
7.46 at 16,384, 0.2894 and 33.96 at 65,536, 0.6225 and 73.48 at 100,000, where Horner's rule,
measured on 32 seats and extrapolated, takes 20,816 ms (33,438x). `BluesteinFp2Domain`, one
polynomial: 0.441, 2.318, 4.976 and 20.575 ms at `n = 4,096`, 16,384, 32,768 and 100,000.

### 5.5 Open obligations

1. **Sender-anonymous delivery of dealings.** A seat receiving an envelope over a direct link
   learns its dealer. The zero-erasure regime needs envelopes to travel as tickets do.
2. **Dealer well-formedness in the key and pool ceremonies.** Nothing proves to the seats that
   a dealing is degree `f` or that its public polynomial opens to `A s + e` with short `s, e`. A
   bad dealer makes signing fail on the norm check and is not identified. (The packed session
   has a degree test; the lattice ceremonies do not.)
3. **Who builds the commitment directory.** The per-seat commitments are computed in-process.
   Each is computable by its seat and, per dealer, by that dealer; a deployment needs the root
   agreed with complaints.
4. **Packed-session dispute path.** The degree test rejects a bad session without saying whether
   a dealer or a seat caused it.
5. **Double-ticket evidence excludes a slot; it does not name a seat.** Slashing stake needs the
   ticket leaf to escrow the seat identity so that two signatures open it.
6. **The ticket shuffle and the vote signature scheme** are interfaces here
   (`ShuffledTicketBoard::new` takes the shuffle's output; `CutCertificate::verify` takes the
   vote verifier).
