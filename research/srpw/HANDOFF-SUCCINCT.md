# Succinct Block-Opening & Batch-`Void` Re-Encryption Proof (`research/srpw/src/succinct.rs`)

## 1. Architecture & Soundness Summary

`research/srpw/src/succinct.rs` implements a non-zero-knowledge interleaved Reed–Solomon / Ligero proof over `zq::Field` (`Z_q` for `q ∈ {33,550,337; 67,104,769; 134,176,769}` with degree-6 extension challenges in `GF(q^6)`) for Construction S block openings and batch `Void` refutations across committees up to `N = 2,048`.

### Public Statement (`BlockStatement`)
- `(epoch, batch_idx, block_id, threshold, member_epoch_roots: Vec<Hash>, verdicts: Vec<TicketVerdict>)`
- Each ticket verdict is either:
  - `TicketVerdict::Opened { ct_digest, mode, tape }`, or
  - `TicketVerdict::Void { ct_digest, mode }`.
- Both directory-holding verification (`verify_block_with_admitted`, checking each admitted registration's `EpochTree::root() == member_epoch_roots[i]`) and directory-free verification (`verify_block_with_columns`, authenticating every `u_i = a_i + c_i b_i (mod q)` directly against `member_epoch_roots[i]` via `dirfree::verify_silent_column`) are supported.
- The verifier pins `SuccinctShape::standard_for(setup, threshold)` so an untrusted proof cannot downgrade `Q_col` or `N_code`.

### Proved Relations (Zero Norm Slack, `<= 2^-128` per Stage)
1. **Authentic short releasing keys (`S`, `|S| = t`, canonical `N`-bit seat bitmap):**
   - Every coordinate of `z_j` and `z'_j` (`j ∈ 0..t`) vanishes under the exact degree-9 range polynomial `P_9(v) = v (v^2 - 1)(v^2 - 4)(v^2 - 9)(v^2 - 16) = 0 (mod q)` (`||z_j||_∞ <= 4`, `||z'_j||_∞ <= 4`).
   - Linear authentication `A^T z_j + z'_j = u_{S[j]} (mod q)` holds for every seat `j ∈ 0..t` via a Kronecker random linear combination (`r_seat ∈ GF(q^6)^t`, `r_auth ∈ GF(q^6)^m`) using the exact negacyclic coefficient-dot-product adjoint `A_adj` (`build_adjoint_matrix`).
2. **Deterministic `Opened` re-encryption:**
   - Every `Opened` ticket checks `ct_digest(ct) == verdict.ct_digest` and deterministic `BlockCtx::reopen(ct, tape)` across all `N` committee seats.
3. **Unforgeable batch-`Void` refutation across all 4 modes (`Ramp`, `RomCompact`, `Exact128`, `Rom48`):**
   - Syntactically short ciphertexts (`ct.len() < header_len + 16`) carry `VoidEvidence::MalformedLength` (1 byte, zero witness rows).
   - Full-length `Void` ciphertexts bind either `VoidEvidence::ReconstructedTape { tape_cand }` (`Ramp`/`Exact128`) or `VoidEvidence::ReconciledSeeds { r_seeds }` (`RomCompact`/`Rom48`) into the Fiat–Shamir statement **before** Round 1.
   - Verifier deterministically checks `BlockCtx::reopen(ct, tape_cand).is_err()` (immediately rejecting any attempt to mark a valid ciphertext `Void` with its true tape/seeds).
   - Inside the Ligero proof, every seat's wrap inner product (`<c_1, z_j>_h` or stride-4 `<c_1, z_j>_{4h}`) is bound to the exact cyclic Voronoi interval for the claimed share bit / 2-bit reconciled seed using unified base-9 signed digits `d_k, d_a, d_cap ∈ [-4, 4]` (checked by the **same** degree-9 `P_9(d) = 0` polynomial) with cap equation `d_cap - d_a = is_narrow (mod q)`. Because the weights depend only on `q` and not on the bit/seed value, the entire linear constraint matrix remains rank-1 separable (`A_mat[r, j + S_grp * k_lo] = r_seat[j] * C_coord[r, k_lo]`), enabling `O(Q_col * ell)` barycentric verification via Montgomery batch inversion.
4. **Quotient splitting & univariate sumcheck:**
   - Multi-coset Vandermonde interpolation (`MultiCoset`) computes `g(X) = (\sum_r \gamma_r P_9(p_r(X))) / (X^\ell - 1)` and splits it into `8` degree-`< \ell` chunks `g_0..g_7`.
   - Univariate sumcheck (`L(X) = target/\ell + X h(X) + (X^\ell - 1) L_{quo}(X)` with `deg(h) <= \ell - 2` enforced via virtual row `X \cdot h`) commits `10` extension polynomials (`60` base rows) in `root_Q`, folds all `R + 11` rows into one degree-`< \ell` polynomial `w(X)` (`\ell` `GF(q^6)` elements), and opens `Q_col = 134` columns with canonical deduplicated SHAKE256 Merkle multi-proofs.

---

## 2. Live-Measured Byte Sizes & Timings (`N = 16 .. 2,048`, Full `<= 2^-128` Soundness)

All numbers below are live end-to-end measurements from `cargo test --lib succinct -- --nocapture` at rank `K = 5`, rate `ell / N_code = 1/32`, `Q_col = 134`, `passing / N_code = 33 / 64`, query soundness `(33/64)^134 < 2^-128.05`, and stage-1 `GF(q^6)` soundness `N_code / q^6 <= 2^-134`.

### Parameter Tiers & Soundness Margins

| Committee `N` | Threshold `t` | Modulus `q` (bits) | `ell` | `h` | `cosets` | `N_code` | sub-columns `B = floor(ell / t)` | `passing` `P` | `Q_col` | Stage-1 bits | Query bits |
|---:|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 16 | 16 | `33,550,337` (25) | 1,024 | 4,096 | 8 | 32,768 | 64 | 16,896 | 134 | 135.00 | 128.06 |
| 128 | 86 | `33,550,337` (25) | 2,048 | 4,096 | 16 | 65,536 | 23 | 33,792 | 134 | 134.00 | 128.06 |
| 512 | 342 | `67,104,769` (26) | 4,096 | 4,096 | 32 | 131,072 | 11 | 67,584 | 134 | 139.00 | 128.06 |
| 2,048 | 1,366 | `134,176,769` (27) | 8,192 | 8,192 | 32 | 262,144 | 5 | 135,168 | 134 | 144.00 | 128.06 |

(`q - 1` has 12 factors of two at 25 and 26 bits and 13 at 27 bits, so `h` cannot exceed 4,096 and 8,192. An earlier revision of this table listed `h = 32,768`, `cosets = 8` for `N = 2,048`; the code never took that branch.)

### Proof Size vs. Raw `KeyPart` Key-Set (`block.rs`)

Measured by `full_strength_128bit_scaling_and_byte_sizes_n16_to_n2048` and `full_strength_rom_compact_and_opened_only_n128_to_n2048` after the seat-pitch change (see the report at the end). Sizes move by about 1% with the transcript, because the number of distinct queried columns and shared Merkle siblings depends on the Fiat–Shamir draw.

| `N` | `t` | Succinct, keys only (no `Void`) | Succinct `1-Void` (`Ramp`) | Succinct `1-Void` (`RomCompact`) | Raw key set (`642 t + 2`) | `1-Void (Ramp)` vs key set | Before the seat-pitch change (`Ramp`) |
|---:|---:|---:|---:|---:|---:|---|---:|
| 16 | 16 | — | 123,607 B (`R=43`) | — | 10,274 B | `0.08×` | 122,133 B |
| 128 | 86 | 180,637 B (`R=112`) | 183,554 B (`R=119`) | 190,991 B (`R=140`) | 55,214 B | `0.30×` | 202,734 B |
| 512 | 342 | 285,990 B (`R=233`) | 293,595 B (`R=248`) | 315,830 B (`R=291`) | 219,566 B | `0.75×` | 332,893 B |
| 2,048 | 1,366 | 511,219 B (`R=512`) | **532,093 B** (`R=548`) | **589,240 B** (`R=640`) | 876,974 B | **`1.65×`** | 590,399 B |

The proof is shorter than the key set only at the largest committees (from roughly `N = 1,000` up), and each further full-length `Void` ticket adds rows: about 16 kB (`Ramp`) or 80 kB (`RomCompact`, of which 21.9 kB are the `16 t` bytes of reconciled seeds) at `N = 2,048`. A block with many voids is cheaper under the key set, whose size does not depend on their number. `open_block` with `ProofPolicy::Smallest` chooses accordingly.

**Directory-free validators (Row (ii)).** An earlier revision compared the proof alone against the whole `DirectoryFreeWitness` (`1.72×` to `9.85×`). That comparison does not hold: a validator without the directory needs every member's `u_i` to re-encrypt the opened tickets, and the releases `(z_i, z'_i)` are the shortest authenticated source of `u_i` (1,280 B against a 4,320 B column at `N = 2,048`). With `t` releases in hand the key set costs nothing more, so in Row (ii) a succinct proof never saves bytes; `verify_block_with_columns` needs all `N` columns (about 10 MB at `N = 2,048`) beside the proof. The proof is for validators that hold the directory.

### Component Breakdown & Timings (`1 Opened + 1 Full-Length Ramp Void`, one laptop with other work running)

| `N` | `meta` | `void_ev` | `w(X)` | `cols_W` | `cols_Q` | `merkle_W` | `merkle_Q` | Total | Prove time | Verify time |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 16 | 118 B | 37 B | 19,200 B | 18,007 B | 25,125 B | 30,560 B | 30,560 B | 123,607 B | 0.37 s | 9 ms |
| 128 | 132 B | 177 B | 38,400 B | 49,832 B | 25,125 B | 34,944 B | 34,944 B | 183,554 B | 0.70 s | 28 ms |
| 512 | 180 B | 689 B | 79,872 B | 108,004 B | 26,130 B | 39,360 B | 39,360 B | 293,595 B | 1.99 s | 98 ms |
| 2,048 | 372 B | 2,737 B | 165,888 B | 247,833 B | 27,135 B | 44,064 B | 44,064 B | 532,093 B | 7.8 s | 1.3 s |

*(`Mode::RomCompact` at `N = 2,048`: keys only, prove 8.1 s, verify 0.33 s; `1-Void`, prove 9.4 s, verify 0.90 s, `void_ev = 21,861 B`.)*

---

## 3. Test Verification (`-D warnings`)

- `RUSTFLAGS="-D warnings" cargo test --lib succinct`: **10 passed, 0 failed, 0 warnings**:
  1. `degree9_polynomial_exact_roots_across_all_primes` — `P_9` exact roots `[-4..4]` and rejection of `±5, ±6, ...` across all 4 primes (`24..=27` bits).
  2. `adjoint_matrix_and_c1_dot_match_direct_inner_products` — exact negacyclic adjoint `<r, A^T z> == <A_adj r, z>` and `c_1` dot accumulators for strides `1` and `4`, ranks `4` and `5`.
  3. `multicoset_interpolation_and_merkle_multiproof_exact` — multi-coset Vandermonde reconstruction + Merkle multi-proof verification and mutation/truncation/trailing-hash rejection.
  4. `voronoi_intervals_and_base9_decomposition_are_exact` — exact cyclic Voronoi boundary partitioning for `compress_1` and `reconcile_open_coord` + unified base-9 digit decomposition across all 4 primes.
  5. `standard_shapes_meet_128_bit_soundness_across_all_tiers` — `query_bits >= 128.0`, `q_col - 1` fails, `challenge_bits >= 128.0`, exact `passing * 64 == 33 * n_code`.
  6. `honest_roundtrip_all_four_modes_and_directory_free_columns` — end-to-end prove/encode/decode/verify across `Ramp`, `RomCompact`, `Exact128`, `Rom48` (all 4 spoiled-ciphertext classes) + directory-free `EpochTree` column verification + root/column tamper rejection.
  7. `false_void_attempts_are_rejected_across_modes` — honest prover refusal, bogus `MalformedLength` rejection, and raw Ligero prover rejection on forged `tape_cand` / `r_seeds` across all 4 modes.
  8. `soundness_refutation_bad_keys_and_proof_mutations` — out-of-range `z` (`+5`), out-of-range `z'` (`-5`), linear-auth mismatch (`A^T z + z' != u`), weak-shape smuggling rejection, non-canonical `>= q` field element rejection, `TooFewValidReleases`, bitmap padding/flip rejection, wire truncation/trailing bytes, every proof component mutation, altered `Opened` tape, and altered `block_id`.
  9. `full_strength_128bit_scaling_and_byte_sizes_n16_to_n2048` — full `<= 2^-128` prove/verify across `N = 16, 128, 512, 2048` (`Ramp`).
  10. `full_strength_rom_compact_and_opened_only_n128_to_n2048` — full `<= 2^-128` prove/verify for `0-Void` and `1-Void (RomCompact)` across `N = 128, 512, 2048`.
- `RUSTFLAGS="-D warnings" cargo test --lib directory_free`: **2 passed, 0 failed, 0 warnings** (verifying `dirfree::verify_silent_column` deduplication caused zero regressions).

---

## 4. Lean 4 Mechanization (`PanZk/Bushel/SuccinctOpening.lean`)

Standalone module verified via `lake build PanZk.Bushel.SuccinctOpening`: **0 errors, 0 warnings, 0 `sorry`, 0 custom axioms** (all 18 theorems/falsifiers checked by `#assert_std_axioms`).

| Obligation | Main Theorems | Falsifiers (`#tooth`) & Witnesses |
|---|---|---|
| **1. Degree-9 Range & Base-9 Voronoi** | `degree9Poly_eq_factored`, `degree9Poly_eq_zero_iff`, `degree9_range_iff`, `degree9_residues_distinct_and_reject_5`, `srpw_primes_degree9_check`, `base9Range_sound` | `tooth_composite_modulus_admits_norm5_poly9` (`q = 15` admits `v = 5`) |
| **2. False-`Void` Impossibility** | `compress1_exact_recovery`, `reconstructTape_valid_eq`, `succinct_void_never_convicts_valid` | `succinct_void_fp61_witness` (concrete `Fp61`, `N=4, t=3`, two distinct 3-subsets); `tooth_compress1_fails_at_neg_M` (sharpness at `err = -M`) |
| **3. Exact Rational Soundness `< 2^-128`** | `rate32_passing_eq`, `ratio_33_64_pow_134_lt_2_neg_128`, `rate32_query_soundness_lt_2_neg_128`, `succinct_tiers_soundness_lt_2_neg_128` | `tooth_qcol_133_misses_128_bit_target` (`64^133 < 33^133 * 2^128`) |

---

## 5. Review Targets for Adversarial Audit

1. **Multi-round transcript ordering & soundness (`SuccinctCtx::prove_from_witness` / `verify_proof`):**
   - Verify that `seat_bitmap`, `void_evidences`, `shape`, `b_stride`, `n_rows`, `member_epoch_roots`, and `verdicts` are all committed in `stmt_hash` **prior** to `root_W` and `ch1`.
   - Verify the virtual `X * h(X)` degree-check trick (`beta[9] + beta[10] * eta`) strictly forces `deg(h) <= ell - 2` whenever `(U_W, U_Q, X * h)` is `e`-close to `RS[E, L, ell]` (since `|A| >= N_code - e > ell`).
   - Verify `s_poly` / barycentric `\Lambda[k_lo](eta)` exact equivalence and zero-padding of unused seat slots `t <= j < s_grp` (`r_seat` only sums `0..t`, while `P_9(0) = 0`).
2. **Exact Voronoi interval boundaries & modular wraparound (`compress1_interval`, `reconcile_interval`, `weights_for_mult8`, `decompose_unified`):**
   - Check `q = 4M + 1` divisibility (`M % 8 == 0`) for all supported Construction S primes (`24..=27` bits) and verify `d_cap - d_a ≡ is_narrow (mod q)` with `d_cap, d_a ∈ [-4, 4]` cannot wrap modulo `q` (`q > 16`) and constrains `x` to `[0, U]` with zero gap or overlap.
   - Check sign conventions in `build_linear_system`: `+1` for `Ramp`/`Exact128`/`Rom48` (`dot + sum w_k d_k + d_a == v_dec - start - shift`) vs `-1` for `RomCompact` (`dot - sum w_k d_k - d_a == start + shift`).
3. **Wire canonicality & DoS guards (`SuccinctBlockProof::decode`, `unpack_u32`, `unpack_bitmap`, `merkle_verify`):**
   - Verify all field elements reject `>= q` and nonzero trailing bits, `seat_bitmap` rejects nonzero padding bits `>= n`, `merkle_verify` rejects extra/missing siblings, and `verify_block_with_admitted` / `verify_block_with_columns` pin `SuccinctShape::standard_for`.
4. **Shared `dirfree::verify_silent_column` refactor (`research/srpw/src/dirfree.rs`):**
   - Confirm `BatchTracker::verify_slot` and `succinct::u_keys_from_columns` execute the identical `EpochTree` leaf/node/depth verification path.
5. **Lean 4 model fidelity (`PanZk/Bushel/SuccinctOpening.lean`):**
   - Check `DetEncModel` hypotheses in `succinct_void_never_convicts_valid` and `passingCols` definition against `SuccinctShape::passing()` in `research/srpw/src/succinct.rs`.

---

## Elevation & Audit Report

Stage 3 review of `src/succinct.rs` with the fixes and additions it led to. Sections 1 and 3–5 above are the Stage 2 text; section 2 was re-measured and corrected. Where this report and an earlier section disagree, this report is the current state.

### A. Verdict on the section 5 review targets

1. **Transcript ordering: holds.** `statement_hash` absorbs, before `root_W` exists: the setup domain (seed, `N`, rank, modulus bits, `du`), the shape (`ell`, `h`, `cosets`, `Q_col`), the sub-column count, `n_rows`, the epoch (`slots`, `number`, `first_slot`), `batch_idx`, the slot (new, see B1), the threshold, both counts, `block_id`, every member root, every verdict (kind, mode tag, digest, and the tape with its length), the seat bitmap with its length, and the evidences with their count. Then `ch1 = H(stmt, root_W)`, `ch2 = H(ch1, root_Q)`, `ch3 = H(ch2, w)`. The keys `u_i` are not hashed directly; they are fixed by the roots, the block hash and the batch through column authentication, or by the registrations the verifier holds (see B3).
   - *Virtual `X·h` row.* If the rows of `W`, the 60 rows of `Q` and the row `X·h` are jointly `e`-close to degree `< ell`, then on the agreement set `A` the decoded `ĥ` satisfies `η·ĥ(η) = P(η)` for a `P` of degree `< ell`; `|A| ≥ N_code − e > ell` forces `X·ĥ = P`, so `deg ĥ ≤ ell − 2`. With `L = target/ell + X·h + Z_H·L_quo` this is the univariate sumcheck identity, and `deg L ≤ 2·ell − 2`, below the `9·ell − 1` already counted in `passing()`.
   - *Unused positions.* With the new layout the unused positions are those at or above `t·B`. Their linear coefficient is zero for prover and verifier, `s_poly` is zero there, and they still pass `P_9`, so they constrain nothing and can hide nothing.
2. **Voronoi intervals and wrap-around: holds, now enumerated and mechanized.** `wrap_equations_admit_exactly_the_decoded_symbol_for_every_residue` enumerates, for eight primes `q ≡ 1 (mod 32)` from 97 to 769, every digit tuple that passes `P_9` and the cap equation, with all arithmetic modulo `q` as the verifier's field does it, and checks that every residue in `[0, q)` is provable for exactly one seed (per hint) and one bit, the one `reconcile_open_coord` and `compress` decode. At the four deployed primes it checks the three facts the same conclusion follows from: the weights are gap-free and reach exactly `U`, `U < q` (no wrap), and one unit past a narrow interval needs `d_cap = 5`, which `P_9` refuses; plus 200,000 pseudo-random residues per prime against the interval tables. The Lean side proves the interval tables and the wrap equation for every `q = 32k + 1` (section D). Sign conventions were re-derived by hand and match: `dot + Σ w_k d_k + d_a = v_dec − start − shift` for `Ramp`/`Exact128`/`Rom48`, `dot − Σ w_k d_k − d_a = start + shift` for `RomCompact`.
3. **Wire canonicality and denial of service: one defect, fixed (B2).** Field elements `≥ q`, nonzero padding, bitmap padding, extra or missing Merkle siblings and non-standard shapes were already refused.
4. **Shared `verify_silent_column`: confirmed.** `BatchTracker::verify_slot` and `u_keys_from_columns` both go through it.
5. **Lean fidelity: confirmed, and the model's one assumption is now discharged for `RomCompact`** (section D). `passingCols` is `SuccinctShape::passing()`.

### B. Defects found and fixed

- **B1. The statement derived the slot as `epoch.first_slot + batch_idx`.** Batches count only the slots that had a seen ticket, so after one empty slot the two differ. The verifier would then rebuild every ciphertext under another slot's domain: an honest ticket fails re-encryption, and its `Void` is provable with a valid proof. Nobody forges anything; the statement itself was wrong, and the effect is that honest tickets after an empty slot are voided and charged. `BlockStatement` now carries `slot`, bound into the transcript. Found while wiring the proof into `ef-mempool-a`, whose committees are sealed under the ticket block's slot.
- **B2. `SuccinctBlockProof::decode` allocated for an attacker-chosen evidence count** (`Vec::with_capacity(u32)` at 32 bytes each, up to 137 GB) before reading any evidence. A count beyond the remaining bytes is now refused. Test: `decode_refuses_an_evidence_count_beyond_the_input`.
- **B3. Prebuilt epoch trees were trusted by root alone.** With `trees: Some(..)` the registrations were not checked against the statement's epoch, nor the trees against the registrations, so a tree could vouch for another registration's pair. Both are checked now (`EpochTree::built_from`). Test: `prebuilt_trees_vouch_only_for_their_own_registrations`.
- **B4. Two claims in this file were wrong** and are corrected in section 2: the `N = 2,048` tier never ran with `h = 32,768` (the prime has only 13 factors of two), and the "`9.85×` against the directory-free witness" compared the proof alone with a witness that also authenticates every `u_i`. The test that asserted a 9× reduction now asserts what holds: with the columns it needs, the proof is longer than the Row (ii) witness at every size.

### C. Improvements

- **C1. Seat pitch `t` instead of the next power of two (10–12% smaller, faster).** The rank-1 structure needs a `seat × sub-column` product layout and nothing more, so seat `j` now sits at positions `j + t·k_lo` and a row holds `floor(ell / t)` coordinates: 23 instead of 16 at `t = 86`, 11 instead of 8 at `t = 342`, 5 instead of 4 at `t = 1,366`. Rows fall from 170 to 119, 340 to 248 and 684 to 548 for one `Ramp` void, and the proof from 202,734 to 183,554 B, 332,893 to 293,595 B and 590,399 to 532,093 B. Proving at `N = 2,048` went from 13.1 s to about 8 s. The remaining slack is structural: `t = ⌈2N/3⌉` misses the next multiple by 16, 8 and 4 positions at the three tiers.
- **C2. `VoidProof` and `open_block`: nothing, a key set, or the proof.** A block with no full-length `Void` ticket needs no key material (tapes justify opened tickets, length justifies short ones), so it carries `VoidProof::None` and a verifier refuses anything more (`VoidProofWithoutVoid`), as `block.rs` refuses a key set without a void. With such a ticket the builder sends the shorter of exactly `t` releases and the succinct proof (`ProofPolicy::Smallest`, decided by `SuccinctShape::wire_len_estimate`, an upper bound checked against the measured size at every tier). Before this, an all-opened block cost a 180 to 511 kB proof where the key-set path costs zero.
- **C3. Verification returns the plaintexts** (`verify_opening_with_admitted`, `verify_opening_with_columns`), so a caller does not re-encrypt every opened ticket a second time.
- **C4. `BlockStatement::pins_mode`**: a committee has one wrap mode; a verifier that knows it refuses a statement that reads a ticket under another (a `RomCompact` ciphertext is void when read as `Ramp`).

### D. Lean (`PanZk/Bushel/SuccinctOpening.lean`, 1,424 lines)

`lake build PanZk.Bushel.ConstructionS PanZk.Bushel.SuccinctOpening` completes with no error and no warning in either file, no `sorry`, `admit`, `native_decide` or custom axiom; `#assert_std_axioms` names 40 theorems and teeth (18 before); the 13 helper lemmas are checked through the results that use them. New:

- `reconcileOpenB2C1_lt_four`; `compress1Interval` and `compress1_interval_exact` (for every `M ≥ 1`); `reconcileInterval`, written as the Rust `reconcile_interval` step by step, with `reconcileInterval_table` (the eight `(start, is_narrow)` pairs for every `q = 32k + 1`), `reconcile_interval_exact` (decoding to `seed` is membership in the interval), `reconcileInterval_partition` and its `decide`-checked instance at the three deployed primes.
- `rom_compact_wrap_equation_pins_seed` and `ramp_wrap_equation_pins_bit`: digits in `[−4, 4]`, the cap equation and the wrap equation modulo `q` force the decoded seed or bit. `rom_compact_evidence_seed_unique`, `rom_compact_evidence_seed_exists`, `ramp_evidence_bit_unique`: no overlap and no gap.
- `RomCompactModel`, whose single assumption is the reconciliation noise bound `|16 e| ≤ q − 7` (the event `adaptive.rs` bounds by `2^-248`); `rom_compact_seed_recovery`, `rom_compact_decrypt_seat`, `rom_compact_reconstruct_eq`, and **`rom_compact_void_never_convicts_valid`**, in which the `decrypt_within_bound` field of `DetEncModel` is proved from `reconcile_B2_C1_exact_recovery` rather than assumed.
- A concrete instance at `q = 33,550,337` with noise at `±emax` (`rom_compact_void_fp61_witness`), and three teeth: the residue one past a narrow interval decodes to the neighbouring seed and still fits the wide window (so the cap equation is needed); a modulus with `q mod 32 ≠ 1` lets the cap overshoot; at `emax + 1` the recovered seed and the reconstructed tape differ (`tooth_rom_compact_noise_bound_is_load_bearing`, `rom_compact_out_of_bound_key_breaks_reconstruction`).

The teeth stop at "the reconstructed tape differs"; that the re-encryption of that tape then differs from the ciphertext is not proved. The umbrella `PanZk.lean` was not edited.

### E. Tests

`cargo test --lib` with `-D warnings`: 57 passed, 0 failed, 3 ignored. `succinct` has 15 tests (10 before); the new ones are named in A–C, plus `dense_seat_pitch_with_a_threshold_that_is_no_power_of_two` (a threshold of 19, and a key off by one in the last coefficient of the last seat fails the linear check) and `an_opening_carries_a_proof_only_for_a_full_length_void` (all three justifications, the same plaintexts under key set and proof, framing refused under both, malformed key sets, the slot is load-bearing).

### F. Not done

- **Row (ii) repeats the key set.** `DirectoryFreeWitness::Active` carries `t` releases `(z, z')` and, when a ticket is void, the same `z` again in `part.keys` (`642 t` bytes: 877 kB at `N = 2,048`); `verify_slot` collects the verified `z` and does not use them. Taking the key set from the releases would make a void free of extra bytes in Row (ii). It changes what the spoilers pay for, so it is left for a decision.
- **Queries.** At the unique-decoding radius each query buys 0.96 bits whatever the rate; 134 queries and their two Merkle multi-proofs are about a third of the proof. A proximity bound up to the Johnson radius would cut the count by more than half but needs its own soundness analysis.
- **`d_cap`** could be a public shift inside `P_9` instead of a committed digit (one digit in ten of each void's rows); not attempted.
- **Seeds on the wire.** `RomCompact` evidence is `16 t` bytes because the share mask is a hash of the whole seed; shrinking it would mean proving the hash.

