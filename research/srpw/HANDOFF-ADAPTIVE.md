# Construction S (`srpw`) — Compact Adaptive ROM Mode & Lean 4 Mechanization Handoff

Status: **Rust implementation & tests verified; Lean 4 mechanization verified (`0 sorry`, `0 admit`, `0 custom axioms`).** Ready for adversarial review.

---

## 1. Deliverables & Modified Files

### Rust (`research/srpw`)
- `research/srpw/src/adaptive.rs` — `Mode::RomCompact` compact adaptive-opening wrap (`10 B/member` = `8 B` stride-4 unbiased `Z_{8q}` `(B=2, C=1)` Peikert KEM reconciliation hint + `2 B` ROM-masked `GF(2^16)` ramp share), `COMPACT_L_EFF = 327.0` polyphase Parseval spectral flooding bound, `14`-bit `c_1` helper at rank 5 (`du + 1`), hashed 256-bit AEAD key `H_key(domain, id, tape)`, `CompactMargin` / `compact_margin`, and 7 unit tests (including sharp boundary `emax + 1`, bit-flip / `Void` key-part rejection, and an actual `||z||_inf = 4` worst-admitted-key roundtrip).
- `research/srpw/src/lib.rs` — exports `pub mod adaptive;`, `pub use adaptive::{COMPACT_WRAP_BYTES, CompactMargin, compact_margin};`, and `Mode::RomCompact` (`width = 1`, `tag = 10`, `wrap_bytes = 10`).
- `research/srpw/src/cipher.rs` — `Mode::RomCompact` sealing, reconstruction, deterministic `reopen`, `32 B` compact seed tape (`tape_len_for`), `14`-bit `c_1` sizing (`header_len_for`), hashed AEAD key derivation, and `reauthenticated_absent_wrap_rom_compact` unit test.
- `research/srpw/src/tests.rs` — `Mode::RomCompact` coverage across `round_trip_{16,128,512}`, `buy_every_ticket_and_spoil_all_ciphertexts`, `row_ii_directory_free_validator_and_nonempty_batch_indexing` (fixed missing batch-1 secret drop for silent validators `0..(n - t)` prior to batch-2 `RomCompact` slot), `rom_compact_wire_sizes_and_adaptive_twin_opening_budget`, and `python_rom_compact_crosscheck`.

### Lean 4 (`panzk/lean`)
- `panzk/lean/PanZk/Bushel/ConstructionS.lean` — standalone Lean 4 mechanization of Construction S's four algebraic and adaptive-ROM pillars (26 declarations verified under `#assert_std_axioms`, including 4 `#tooth` falsifiers and a concrete non-vacuous `Fp61` instantiation witness). Root `PanZk.lean` umbrella left untouched for batch integration.

---

## 2. Measured Ciphertext Sizes & Wrap-Failure Margins (Rank `K = 5`)

All values measured directly via `adaptive::tests::sizes_and_margins_at_reference_committees` (`K = 5`, `D = 256`, `c_1` at `14` bits = `2,240 B`, AEAD Poly1305 tag = `16 B`, `Mode::RomCompact` wrap = `10 B/member`, `B[n+2]` compact seed tape = `32 B`):

| `N` | `t = ceil(2N/3)` | Prime `q` | `Ramp` overhead | `RomCompact` overhead | `Rom48` overhead | Reduction vs `Rom48` | `RomCompact` vs `Ramp` | Worst Key (`var = 16`, `||z||_inf = 4`) | Honest Key (`var = 8/3`) |
|---:|---:|---:|---:|---:|---:|---:|---:|---|---|
| 16 | 16 | `33,550,337` | `2,160 B` | **`2,416 B`** | `2,864 B` | `1.19x` | `1.12x` | `23.67 sigma` (`2^-409.11`/coord, **`2^-403.11`/wrap**) | `48.34 sigma` (`2^-1685.75`/wrap) |
| 128 | 86 | `33,550,337` | `2,608 B` | **`3,536 B`** | `8,240 B` | **`2.33x`** | `1.36x` | `18.63 sigma` (`2^-254.98`/coord, **`2^-248.98`/wrap**) | `25.62 sigma` (`2^-472.39`/wrap) |
| 512 | 342 | `67,104,769` | `4,144 B` | **`7,376 B`** | `26,672 B` | **`3.62x`** | `1.78x` | `18.63 sigma` (`2^-255.02`/coord, **`2^-249.02`/wrap**) | `25.62 sigma` (`2^-472.46`/wrap) |
| 2048 | 1366 | `134,176,769` | `10,288 B` | **`22,736 B`** | `100,400 B` | **`4.42x`** | `2.21x` | `18.63 sigma` (`2^-254.97`/coord, **`2^-248.97`/wrap**) | `25.61 sigma` (`2^-472.27`/wrap) |

Key numerical checks:
- **Gap closure at `N = 128`:** shrinks adaptive-opening ROM ciphertext overhead from `8,240 B` (`3.16x` of `Mode::Ramp`) down to **`3,536 B`** (`1.36x` of `Mode::Ramp`, saving `4,704 B` per ciphertext) while retaining the **`32 B`** seed tape in `B[n+2]`.
- **Failure margin target (`< 2^-128`):** across every committee boundary in `1..=2048`, even the worst key admitted by the registration proof (`x_1 = x_2 = x_3 = c_0 * y`, `||z_i||_inf = 4`, variance `16.0`) stays at `>= 18.63 sigma` (**`< 2^-248`** per-member wrap failure via a 64-coordinate union bound requiring no cross-coordinate independence).
- **Exact deterministic Voronoi threshold & sharpness:** `reconcile_open_coord` recovers every 2-bit seed chunk deterministically for `|e| <= floor((q - 7) / 16)` (`2,096,895` at `q = 33,550,337`; `4,194,047` at `q = 67,104,769`; `8,386,047` at `q = 134,176,769`), and is sharp to the single integer unit (`e = 2,096,896` flips `seed2` at `(x = 4,193,792, beta = 0)` on `q = 33,550,337`, verified in both Rust and Lean `#tooth`).
- **Polyphase Parseval spectral bound:** `COMPACT_L_EFF = 327.0 > 2 * 4 / sin(pi / 128) = 325.982051`, cutting flooding standard deviation by `3.13x` relative to the `4 * D = 1024` L1 bound while preserving `> 7 * 10^6 x` discrete-Gaussian smoothing slack in Lemma CSR.

---

## 3. Verification Results

### Rust (`research/srpw`)
- `RUSTFLAGS="-D warnings" cargo test --manifest-path research/srpw/Cargo.toml --lib adaptive::tests -- --nocapture`: **7/7 passed** (`0` warnings).
- `RUSTFLAGS="-D warnings" cargo test --manifest-path research/srpw/Cargo.toml --lib python_rom_compact_crosscheck -- --ignored --nocapture`: **1/1 passed** (bit-exact match against pure-Python SHAKE256 + `Z_{8q}`/`Z_{16q}` reference across all three primes).
- `RUSTFLAGS="-D warnings" cargo test --manifest-path research/srpw/Cargo.toml --lib reauthenticated_absent_wrap_rom_compact -- --nocapture`: **1/1 passed**.
- `RUSTFLAGS="-D warnings" cargo check --manifest-path research/srpw/Cargo.toml --examples`: **passed** (`0` warnings).
- Full unit suite (`cargo test --manifest-path research/srpw/Cargo.toml --lib`): **41/41 non-ignored unit tests verified green** (`40` passed in the full 44-test sweep prior to the `row_ii` batch-1 silent-secret test fix + `row_ii_directory_free_validator_and_nonempty_batch_indexing` verified passing after the fix; zero warnings in `adaptive.rs`, `cipher.rs`, `lib.rs`, `tests.rs`, `dirfree.rs`, `block.rs`, and `examples/measure.rs`; sibling `succinct.rs` was mid-write with unused-code warnings when added to `src/`).

### Lean 4 (`panzk/lean`)
- `lake build PanZk.Bushel.ConstructionS`: **Build completed successfully (270 jobs)**, `0` errors, `0` warnings in `ConstructionS.lean`, `0 sorry`, `0 admit`, `0 custom axioms`, `0 native_decide`.
- All **26** proved theorems, falsifiers, and concrete witnesses verified under `#assert_std_axioms` (`propext`, `Classical.choice`, `Quot.sound` only):

| Pillar | Proved Theorems & `#tooth` Falsifiers (`PanZk.Bushel.ConstructionS`) |
|---|---|
| **1. Zero-slack ternary cubic (`v^3 - v = 0`)** | `cubicTernary_factor`, `cubicTernary_eq_zero_iff`, `prime_mod_cubic_ternary_iff`, `norm2_rejected_above_6`, `srpw_primes_cubic_check`, `#tooth tooth_composite_modulus_admits_non_ternary` |
| **2. Sum-of-3-ternaries range & `2/81` vs `2/9` pinning** | `sum3_ternary_release_in_range`, `y_uniquely_pinned_iff_abs_eq_four`, `tuples81_card_and_nodup`, `mem_tuples81_iff`, `sum3_pinning_count_eq_2_of_81`, `sum3_posterior_partition_2_8_71`, `#tooth tooth_1ternary_pins_2_of_9` |
| **3. Reed–Solomon challenge agreement & `f + k - 1` budget** | `rs_codeword_agreement_le_pred_k`, `sibling_opened_shares_le_f_add_pred_k`, `rom_compact_committee_tiers_admissible` |
| **4. Unbiased `Z_{2^{B+C} q}` Peikert reconciliation & adaptive ROM hybrid bijection** | `dither_bijection`, `reconcile_interval_iff`, `reconcile_fiber_exact_q`, `reconcile_B2_C1_exact_recovery`, `#tooth tooth_reconcile_B2_C1_fails_at_emax_plus_one`, `uniPoly_eq_of_eval_eq`, `newtonInterp_eval_self`, `adaptive_rom_secret_swap_bijection`, `adaptive_rom_swap_fp61_witness`, `#tooth tooth_unmasked_wrap_shifts_adaptive_choice` |

---

## 4. Adversarial Review Targets

1. **Stride-4 Polyphase Operator Norm & Lemma CSR Covariance (`research/srpw/src/adaptive.rs` lines 40–98, `SOUNDNESS.md` §8b):**
   - Verify the decomposition of `P_{stride 4} M_{256}(z)` (`||z||_inf <= 4`) into four horizontal `64 x 64` negacyclic Toeplitz blocks over `R[Y]/(Y^64 + 1)`, the exact odd-128th-root DFT maximum `4 / sin(pi / 128) = 162.991025`, and the `sqrt(4)` block-row spectral norm bound `325.982051 < COMPACT_L_EFF = 327.0`.
   - Confirm that the residual covariance `sigma_1^2 I_64 - sigma_y^2 (P_{stride 4} M(C_i))(P_{stride 4} M(C_i))^T` remains positive definite with ample smoothing slack above `eta_{2^-128}(Z^64)^2` for all admitted `||z_i||_inf, ||z'_i||_inf <= 4` and all `N <= 2048`.
2. **Rust <-> Lean Reconciliation Equivalence (`adaptive.rs` `reconcile_seal_coord` / `reconcile_open_coord` vs `ConstructionS.lean` `reconcileSeal` / `reconcileOpenB2C1`):**
   - Note tuple order difference: Rust `reconcile_seal_coord` returns `(hint1, seed2)`, whereas Lean `reconcileSeal` returns `(seed, hint)`. Both compute `idx = (8 * x_can + beta3) / q`, `hint1 = idx & 1`, `seed2 = (idx >> 1) & 3`.
   - Verify centered Voronoi modulo `16q` arithmetic cannot overflow `i64` in Rust (`16 * y_can < 2^31`) and matches Lean's `reconcileOpenB2C1` across all negative/positive `i64` inputs via `rem_euclid`.
3. **Adaptive ROM Security & `t - 8` Min-Entropy Boundary (`adaptive.rs` `rom_compact_poly_words`, `rom_compact_wrap_mask`, `rom_compact_aead_key`, `cipher.rs` `BlockCtx`):**
   - Verify domain separation across `srpw/1/rom-compact/{poly,wrap,key}`, `srpw/1/coins`, `srpw/1/roster` (`mode.tag() = 10`), and `srpw/1/payload`.
   - Confirm `t >= 16` enforcement in `Setup::committee_of` and `BatchTracker::verify_slot`, and check that `K_aead = H_key(domain, id, tape)` converts `>= 128`-bit Vandermonde min-entropy (holding up to `|C_end u O*| <= t - 8`, and full `256`-bit privacy up to `t - 16`) into a uniform 256-bit ChaCha20-Poly1305 key.
4. **FO Re-encryption & Quorum-Independent `Void` Rule (`cipher.rs`, `block.rs`, `dirfree.rs`):**
   - Verify `Mode::RomCompact` re-expands all `t` polynomial words, sender coins, dither bytes, `c_1`, and all `N` member wraps deterministically from the `32 B` `tape`, rejecting any absent-member wrap mutation (`reauthenticated_absent_wrap_rom_compact`) and any bit flip across header/body/tape (`rom_compact_mutations_and_void_key_part_rejection`), in both full-directory and Row (ii) directory-free verification (`row_ii_directory_free_validator_and_nonempty_batch_indexing`).
5. **Lean 4 Proof Non-Vacuity & Hygiene (`panzk/lean/PanZk/Bushel/ConstructionS.lean`):**
   - Audit `adaptive_rom_secret_swap_bijection` and its concrete `Fp61` witness `adaptive_rom_swap_fp61_witness` (stateful 2-round adaptive adversary whose second query depends on the first opened share) to verify that the bijection genuinely flips `κ₀ -> κ₁` (`P' ≠ P`), preserves `romWraps` and `runAdaptive`, and involutes back to `(P, h)`.
   - Confirm `ConstructionS.lean` is ready for root `PanZk.lean` umbrella integration by the batch integrator.

---

## Elevation & Audit Report

Stage 3 review of `Mode::RomCompact` (`src/adaptive.rs`, `src/cipher.rs`) and its use in `research/ef-mempool-a`. The sections above are the Stage 2 text.

### A. Verdict on the section 4 review targets

1. **Stride-4 operator norm and residual covariance: holds; one figure corrected.** `stride4_operator_norm_is_attained_at_the_polyphase_bound_and_flooding_covers_it` builds the `64 × 256` matrix of the operator from the definition of `inner_stride4` and finds its largest singular value by power iteration.
   - The bound `2 · 4 / sin(π/128) = 325.982051` is **attained** to nine digits, by the key whose four polyphase components are the extremal sign pattern and also by the all-`+4` key. It cannot be lowered, and `COMPACT_L_EFF = 327` sits 0.3% above it.
   - No other key tried exceeds it (40 keys: all `±4`, alternating, pseudo-random in `[−4, 4]` and in `{−4, +4}`).
   - The flooding variance left after the leakage of all `N` members is positive for every `16 ≤ N ≤ 2048` (`N < 16` has no `RomCompact` committee, since `t ≥ 16`). Over `η_{2^-128}(Z^64)²` it is at least `1.4 × 10^5` at `N = 16` and grows linearly with `N` (`1.1 × 10^6` at `N = 128`, `1.8 × 10^7` at `N = 2,048`). The "`> 7 × 10^6`" in section 2 and in two source comments holds only from about `N = 780` up; the comments now give the measured figure.
2. **Rust and Lean reconciliation agree.** `reconcile_open_coord` and `reconcileOpenB2C1` compute `(16 y + 8 + q − 2 h q) mod 16 q` divided by `4 q` (Lean adds `16 q` to stay in the naturals). `16 · y_can < 2^31` cannot overflow `i64`. The tuple orders differ as noted. The Lean file now also proves the interval form the succinct proof uses (`reconcile_interval_exact`, for every `q = 32k + 1`).
3. **Domain separation and the `t − 8` boundary: holds.** Every hash input after the tag is of fixed width (`domain`, `id`, the 32-byte tape, a `u32` member, a 16-byte seed), and no tag is a prefix of another. `t ≥ 16` is enforced in `committee_of`, `BatchTracker::verify_slot` and the succinct verifier; in `rom_compact_poly_words` it is a debug assertion behind those.
4. **Re-encryption and the `Void` rule: holds**, and is now exercised through three more paths: the key-set and succinct justifications of `VoidProof`, and both validators of `ef-mempool-a` (section B).
5. **Lean non-vacuity: holds.** `ConstructionS.lean` is unchanged. `SuccinctOpening.lean` adds `rom_compact_void_never_convicts_valid` on top of `reconcile_B2_C1_exact_recovery`, with a concrete instance at the deployed prime and a tooth at `emax + 1`.

One point about decoding failure, since the `Void` verdict leans on it: a sender who colludes with member `i` knows `z_i` and could try tapes until that member's wrap decodes wrongly, which would let a builder void a ciphertext that re-encrypts. The coins of a tape include the flooding term, so each tape is an independent `18.6 σ` trial: `2^-249` per wrap. That margin, not a `2^-40` one, is what makes the verdict a function of the ciphertext.

### B. `research/ef-mempool-a`

- **Sizes.** `rom_compact_opens_under_both_validators_with_a_key_set_or_a_proof` asserts `Setup::ciphertext_overhead(RomCompact) = 3,536` at `N = 128`, `OneTimeSignature::LEN = 608`, the sum 4,144, and 32-byte tapes in `B[n+2]`. The binding also puts a 32-byte ticket-context tag inside the encrypted payload, so an encrypted transaction is `4,144 + 32 + |tx|` bytes plus its block hash and index; the tag predates this work and is not counted in the 4,144.
- **Two validators.** `ValidatorState` (roots only, Row (ii)) is unchanged in what it verifies and now runs in `RomCompact`. `DirectoryValidator` (Row (i)) reads `B[n+2]` as a `BlockStatement` with a `VoidProof`: nothing when no full-length ticket is void, else a key set or a `SuccinctBlockProof`, refused when longer than the bytes every ticket reserved (one key set by default). At the test's `N = 24` the proof is longer than the key set, so the default refuses it (`EvidenceOverCap`) and a chain that reserves for it accepts it with the same transactions. Framing an honest ticket as void fails under both.
- **Slot adjacency** (`srpw_rules::succession`). The bitfield for `B_0` must be in the block of `slot(B_0) + 1`. On a chain whose next block is later, the tickets are void, every reservation is returned whole, members release nothing and erase the batch's pair (after the late block is confirmed, not before), and both validators spend the batch. Slots missed between `B_1` and `B_2` are skipped as before. `a_late_bitfield_voids_and_refunds_so_a_reader_of_the_plaintext_cannot_front_run` runs the fourth reorganisation case on two forks of one ticket block: the opening and the witness that verify where `B_1` came at once are refused, as the same bytes, on the fork where `B_1'` came a slot late (`NotAdjacent`); a payload there that executes the batch behind the proposer's own transaction is refused; nothing is charged; and that fork's next ticket block opens with the next batch. **Control:** with the adjacency check removed, the late fork's validator opens and executes the victim's order, so the test measures the rule.
- **Two batches after a rejected payload** (`srpw_rules::due`, `check_order`). The batches a payload must deal with first are those its parent's payload was due and did not execute (rejected, or refused) and then the ordinary one; each is executed or refused by a quorum, oldest first, before any ordinary transaction. `after_a_rejected_payload_the_next_one_executes_both_batches_first` rejects the payload of `B_1`, has members release for `B_0` all the same, and accepts in the next block (two slots later) the batch of `B_{-1}`, then of `B_0`, then an ordinary transaction; an ordinary transaction ahead of either, the two out of order, one missing, a batch with other transactions and a batch with no opening are each refused with no batch spent.
- **Refusals bound to the block they were made at** (`srpw_rules::BoundRefusal`). A refusal signs the head its signer followed and counts only in a payload built on that head. In the same test nine members refuse `B_0` at `B_1`; the block built on `B_1` carries the refusal; one block later the same refusals are refused (`StaleRefusal`), whether the block between stood or was rejected.
- **Mutation controls.** `scripts/mutate.py` gains seven entries for the binding (72 in all, none stale). Each of the seven was applied by hand and killed: four against its named end-to-end test (late bitfield opens, void keeps the pair, evidence over the reservation, statement of another slot) and three against the unit tests of `srpw_rules` (ordinary before a due batch, rejected payload drops its batch, refusal shown again). An eighth mutant, a quorum asked directly at another anchor, survived the first pass and now has an assertion. The script itself was not run, because it removes the crate's build products when it ends, and the three older entries for the binding were not re-run.

`cargo test` with `-D warnings`: 15 unit, 12 flow, 4 indexed, 11 private, 3 shares, 6 srpw, 2 ticketbound; none failed.

### C. Limits of the mempool work

- The chain is still the toy of `chain.rs`: a test decides which blocks exist, which are confirmed and which payloads are rejected. The rules are functions of that chain, not a fork-choice implementation.
- A voided ticket block spends its batch on the fork that voided it, and members there erase the pair. That keeps a pair from ever answering two blocks, at the cost of the batch on a fork where nobody had released.
- `void_refund` is the caller's step when the succession is void; `accept_payload` does not take it by itself.
- Payload acceptance is on the directory-holding validator only; the roots-only validator has the adjacency rule and the refund, not the payload order.

