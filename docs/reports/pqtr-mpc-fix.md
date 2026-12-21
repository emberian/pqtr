# pqtr-mpc fix: a real protocol with identifiable abort (unpacked)

This report covers the rewrite of `crates/pqtr-mpc` after the cold audit of commit `42142b5`. That audit found 5 P0, 6 P1 and 8 P2 issues. Tags: [READ] file:line, [RAN] command and output, [INFERRED] reasoning only.

## 0. Summary

The old crate simulated a protocol inside one process. It read blame from a menu of faults and derived every challenge from public data. It is replaced by a message-passing engine (`src/protocol.rs`):
- every validator is a `Party` that holds only its own seed and state;
- an `Adversary` replaces corrupt parties' traffic arbitrarily, through a trait or closure, and sees honest traffic first (rushing);
- point-to-point messages are signed;
- blame comes only from signed messages and chain posts, by replaying every party's honest program on its published seed and inbox.

**Scope was reduced.** Packing (`w > 1`) is gone, so only unpacked Shamir sharing at degree f = ⌊(n−1)/3⌋ remains. The old packed paths had two unverifiable steps: transpose/transform pairs, and unbound padding slots. A sound packed protocol is the first open item (§5).

As a result, a release vote is 1,152 B instead of the old claim of 8 B. Generation costs about 38.5 KB per validator per key at every n measured [RAN].

**Answer to the question** (details in §4). An adversary controlling f validators' messages arbitrarily cannot get an honest validator blamed, cannot get an ek without a dk accepted, and cannot choose among several keys. This holds except with probability ≤ 3·3329⁻¹¹ ≈ 2⁻¹²⁷·¹ per session, under the model in §3. The demonstration is `tests::fuzz_arbitrary_deviations_never_blame_honest` together with the regression tests in §2, all passing [RAN]. Each defence was removed by a mutation, and each mutation made at least one test fail [RAN, §2.3].

## 1. The protocol

Each key-generation session runs these rounds (`protocol.rs`, `Party` methods):

1. **Deal.** Every active validator deals random degree-f sharings x and zero-secret degree-2f sharings o, as point-to-point messages. Each party Vandermonde-extracts n′ − t outputs per n′ dealt, where t is the remaining corrupt bound. The first 11 rows of each family are its blind.
2. **Square.** Each party sends x_m² + o_m to the collector of row m. Collectors rotate.
3. **Announce.** The collector posts y_m, interpolated at 0 from the first 2f+1 members, on the chain.
4. **Commit, Reveal.** Every party commits to a 32-byte coin and then reveals it. The coin is H(all reveals). A missing or wrong reveal is blamed directly from the chain.
5. **Check.** All challenges come from that coin, so they are fixed after every checked value. Each party posts three openings:
   - C1 = B1 + Σ γ_m x_m, checked for degree ≤ f;
   - C2 = B2 + Σ γ′_r o_r, checked for degree ≤ 2f and value 0;
   - C3 = B3 + Σ γ″_m (x_m² − y_m), checked for degree ≤ 2f and value 0.

   Each blind B is 11 extracted rows packed as one GF(3329¹¹) element. Honest parties number at least 2f+1, so they alone determine every opened polynomial. A party can also post a complaint flag.
6. **Dispute** (only if a check fails or anyone complains). The batch is discarded. Every party posts its seed, inbox and outbox. `resolve_dispute` replays every party and applies these rules:
   - **Blamed (slashable):** a sender whose signed message differs from its replay, a sender with two signed versions of one message, a sender whose message nobody presents, and a party whose chain post differs from its replay or is missing.
   - **Disputed pair (no blame):** a message only the sender presents. From then on that link is relayed on the chain. A party disputed by more parties than could be corrupt is excluded.

   Nothing secret has been opened at this point, so publishing the batch is harmless.
7. **Open (never aborts).** Bits are b = (x·u + 1)/2 with u = 1/√y, then CBD₂, NTT and t̂ = Â∘ŝ + ê, all computed locally. Every party posts its t̂ shares on the chain, and everyone Reed–Solomon decodes them at degree f with radius ≥ f. Wrong or silent posters are listed as slashed; the output is never re-run.

   ek = ByteEncode12(t̂) ‖ ρ comes from the chain, so all honest validators agree on it with no echo round.

Other sessions:
- **Refresh** deals zero-secret degree-f masks, checks them, and only then adds them to the stored shares.
- **Reshare** has new-committee dealers share masks M on both committees, at degrees f₁ and f₂ with the same secrets. The check covers degree on both sides and equal values at 0. Only then do old holders post W = X + M, which is RS-decoded (no abort), and new holders set X′ = W − M.

**z is derived, never shared** (`release.rs::derive_z`): z = SHAKE256("pqtr/mpc/v2/z" ‖ ek ‖ ByteEncode12(ŝ))[..32].
- ek determines ŝ uniquely (`KeyValid`; a second witness has probability < 2⁻⁵⁴²³), so dk is a function of ek and nothing submitted at release can change it.
- Why implicit rejection still holds [INFERRED]. In the FO/implicit-rejection proof z is uniform and independent of the PKE key, and K̄ = J(z ‖ c) is a PRF output. With z = H(ek, ŝ) in the random-oracle model, a reduction can swap z for uniform unless the adversary queries H at (ek, ŝ); doing so requires ŝ, which is key recovery. So the IND-CCA bound gains only the key-recovery advantage.
- No decapsulation happens before release, and after release dk is public anyway.
- The released dk is a valid FIPS 203 decapsulation key, since FIPS 203 allows any 32-byte z.

## 2. Findings, design changes, regression tests

### 2.1 Per finding

| L21 finding | Design change | Regression test | Status |
|---|---|---|---|
| P0-1 public challenges (12-row kernel shift of t̂ passes) | Commit-reveal coin after all checked values; γ from H(reveals) | `regression_kernel_shift_of_announced_squares_is_caught` (collector shifts 12 y's by a kernel vector of a predicted challenge: aborted, only the collector blamed); `regression_corrupt_t_hat_shares_are_corrected_not_aborted` (12-coefficient kernel shift of corrupt t̂ shares: corrected, exactly the corrupt slashed, key valid); `challenges_depend_on_every_reveal` | pass [RAN] |
| P0-2 transpose pairs unchecked | Packing removed; every dealt family is checked | `regression_off_polynomial_deal_blames_dealer_not_recipient` | pass [RAN] |
| P0-3 deal degrees unchecked → honest blamed | Degree (and zero) check of every extracted family before use; blame by replay | same test (honest recipient 5 never blamed; dealer 2 blamed) | pass [RAN] |
| P0-4 padding slots unbound → evidence framing and decoding hijack | No padding: each of the 768 rows has one slot, bound by `KeyValid`; evidence bound restated as `f + (degree + 1 − bound slots) = 2f` (`Params::evidence_min_witnesses`) | `regression_evidence_cannot_frame_honest_validator` (the old construction has only the zero solution; random corrupt witness shares never frame an honest validator) | pass [RAN] |
| P0-5 identification read from fault list / ground truth / validator 0 | `resolve_dispute` (signed-message replay); parties are separate objects; adversary is a closure | `fuzz_arbitrary_deviations_never_blame_honest` (24 trials, n ∈ {4, 7, 10}, f corrupt, random tampering in every round including the dispute); `equivocation_in_dispute_is_blamed`; `hidden_message_creates_disputed_pair_not_blame`; `coin_withholding_is_blamed_from_the_chain` | pass [RAN]; last fuzz run: 28 aborted attempts, 34 exclusions, all corrupt |
| P1-1 abort after t̂ visible → choice among f+1 keys | All abortable checks and their coins precede t̂; t̂ is opened on the chain with guaranteed RS decoding; the chain is the ek broadcast (no echo) | `regression_no_rerun_after_t_hat_is_visible` (corrupt parties go silent or post garbage in the output round: one attempt, valid keys); every adversarial test asserts that exactly one attempt, the last, reaches output | pass [RAN] |
| P1-2 z-forgery without ZTag (98.8 % blind), harness panic | z derived (§1); `ZTag` deleted; no `assert` in the release path | `regression_release_hijack_impossible` (f corrupt votes shifted by the strongest secret-preserving polynomials and by arbitrary shifts: dk unchanged, only corrupt attributed); BFT harness evidence included only if it verifies | pass [RAN] |
| P1-3 reshare m_s1 degree unchecked; unblinded equality check | Both sides degree-checked, equality of secrets checked, all blinded with fresh coins, before W is opened | `regression_reshare_bad_old_side_mask_blames_new_dealer`; `reshare_check_opening_is_blinded` (the old leak Σγ W − C(0) = Σγ X no longer holds) | pass [RAN] |
| P1-4 overclaims | Docs rewritten (`MPC_BENCH.md`, module docs, correction note on `carbon-tmlkem.md` and `IDEAS.md`); beacon docs state commit-reveal bias and that the delay is not a VDF (`VdfProof` renamed `IteratedHashDelay`) | n/a | done |
| P1-5 tests tautological | Tests assert blame ⊆ corrupt, exclusions ⊆ corrupt, each pair contains a corrupt member, and every check abort names someone; mutation runs below | all | pass [RAN] |
| P1-6 ZTag weak hiding | ZTag removed (z derived) | n/a | done |
| P2-1 WOTS tweak without index | Chain tweak now binds the OTS index (`bft.rs::wots_chain`) | BFT tests | pass [RAN] |
| P2-2 signer state in memory, deterministic harness seeds | Unchanged; documented open | — | open |
| P2-3 no per-height release guard (> f) | Unchanged | — | open |
| P2-4 blind dealt by simulator | Blinds are extracted rows (verified like all rows) | `reshare_check_opening_is_blinded` | pass [RAN] |
| P2-5 traffic counted non-existent coins, omitted checks | New accounting counts every message actually sent | §3.1 | done |
| P2-6 silence treated as attributable | Still assumed (synchrony); stated in §3 | — | assumption |
| P2-7 dead code in `dot_ext` | Removed | — | done |
| P2-8 GS coins grindable | GS list decoder deleted (not needed: unique radius ≥ f when all honest vote) | — | done |

### 2.2 The audit's 8 tests

The audit's tests were written against the old API (`ByzantineFault`, packed `Params::new(n, w)`, `ZTag`). That API no longer exists, so they do not compile against the new crate. Against the old code each of them succeeded as an attack, which is what the audit recorded [RAN in the audit]. Their stronger replacements, which exercise arbitrary adversaries and not fixed injections:

| Audit test | Replacement |
|---|---|
| `audit_predictable_challenge_unpacked_ek_forgery_passes_all_checks` | `regression_kernel_shift_of_announced_squares_is_caught`, `regression_corrupt_t_hat_shares_are_corrected_not_aborted` |
| `audit_predictable_challenge_packed_ek_forgery_passes_all_checks` | packed path removed; the same two tests |
| `audit_unchecked_transpose_pair_gives_ek_without_dk` | packed path removed; `regression_off_polynomial_deal_blames_dealer_not_recipient` (every adversarial test also checks the key with libcrux) |
| `audit_unchecked_deal_degree_frames_honest_at_release` | `regression_off_polynomial_deal_blames_dealer_not_recipient` |
| `audit_invalid_share_evidence_frames_honest_validator_via_padding_slot` | `regression_evidence_cannot_frame_honest_validator` |
| `audit_padding_hijack_frames_many_honest_with_ztag` | `regression_release_hijack_impossible` |
| `audit_release_unique_rs_hijack_changes_z_and_frames_honest` | `regression_release_hijack_impossible` |
| `audit_reshare_frames_honest_old_validator` | `regression_reshare_bad_old_side_mask_blames_new_dealer`, `reshare_check_opening_is_blinded` |
| `audit_identification_is_read_from_fault_list` | `fuzz_arbitrary_deviations_never_blame_honest` |

### 2.3 Mutation runs (does each test fail when its defence is removed?)

Each mutation was applied to `src/protocol.rs` on its own, followed by `cargo test --release -p pqtr-mpc --lib` (22 tests), and the file was restored afterwards [RAN]:

| Mutation | Failing tests |
|---|---|
| challenges seeded by the session id, not the coin | `challenges_depend_on_every_reveal` |
| square check C3 skipped | `regression_kernel_shift…`, `fuzz…` |
| degree check skipped | `regression_off_polynomial_deal…`, `regression_reshare_bad_old_side_mask…` |
| disputed pair turned into blame of the recipient | `hidden_message_creates_disputed_pair_not_blame` |
| output phase without error correction | `regression_corrupt_t_hat_shares_are_corrected_not_aborted` |
| blind removed from check openings | `reshare_check_opening_is_blinded` and 3 others |
| mismatch blamed on the recipient | 4 tests including `fuzz…` |
| zero-secret check skipped | `proactive_refresh_keeps_key_and_blames_bad_mask_dealer` |

Suite status: [RAN] `cargo test --release -p pqtr-mpc --lib` gives `test result: ok. 22 passed; 0 failed` (about 0.6 s).

## 3. Model, bounds, measurements

**Model.**
- Synchronous network.
- An ideal broadcast chain: every party sees the same ordered posts, and authors are authenticated.
- Signatures are modelled as keyed hashes that a registry verifies (`protocol::Pki`); the adversary signs only as corrupt parties. A deployment needs a real EUF-CMA signature: one per party per round suffices if it signs a Merkle root of that round's messages.
- Static corruption of ≤ f parties.
- The random-oracle model for the coin and for z.
- Silence is attributable only because of synchrony.

**Soundness** [INFERRED].
- Every check is linear in the errors and uses one fresh uniform challenge in GF(3329¹¹) per checked row, plus a blind with coefficient 1.
- If any row deviates from the property being checked on the honest parties' points, the check passes with probability ≤ 3329⁻¹¹ ≈ 2⁻¹²⁸·⁷.
- Key generation has 3 checks per session, so ≤ 2⁻¹²⁷·¹ per session. A run has at most (f+1)(f+2)+8 sessions, so for n = 100 that is ≤ 2⁻¹¹⁷.
- The output decoding uses hashed weights only to be fast. Correctness comes from the per-row fallback, which needs no randomness.

**Why aborting cannot bias the key** [INFERRED]. Before the output phase the adversary sees f shares of each x (degree f, perfectly hiding), y = x², the blinded openings, and in a dispute the whole discarded batch. The bits of the eventual key are the signs of the x's of the surviving session, and they are uniform given everything the adversary saw. So an abort only gives it a fresh, independent key it has no information about. After the output phase starts there is no abort.

### 3.1 Traffic (honest), measured

Command: `cargo run --release -p pqtr-mpc --example mpc_bench` [RAN]. Bytes are payload only (12-bit fields, 17-byte extension elements, 32-byte hashes); signatures are counted as signed messages.

| n | f | keys | trials | B/party/key | p2p | chain | max party B/key | signed msgs (batch) | rounds | gen ms/key (all n simulated) | release ms |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 4 | 1 | 1 | 5 | 37,718 | 34,128 | 3,590 | 37,718 | 32 | 7 | 4.63 | 0.16 |
| 7 | 2 | 1 | 5 | 37,967 | 35,372 | 2,595 | 37,968 | 98 | 7 | 5.43 | 0.15 |
| 16 | 5 | 1 | 5 | 38,249 | 36,400 | 1,849 | 38,249 | 512 | 7 | 16.10 | 0.23 |
| 16 | 5 | 8 | 3 | 37,848 | 36,105 | 1,744 | 37,848 | 512 | 7 | 27.68 | 0.24 |
| 31 | 10 | 1 | 3 | 38,388 | 36,820 | 1,568 | 38,388 | 1,922 | 7 | 98.89 | 0.40 |
| 64 | 21 | 1 | 2 | 38,566 | 37,152 | 1,414 | 38,566 | 8,192 | 7 | 473.33 | 0.86 |
| 100 | 33 | 1 | 2 | 38,553 | 37,192 | 1,361 | 38,553 | 20,000 | 7 | 915.79 | 1.17 |
| 100 | 33 | 8 | 1 | 38,093 | 36,834 | 1,259 | 38,094 | 20,000 | 7 | 876.35 | 1.19 |

**Reading the table.**
- Per key, each validator deals about 2·(6,144 + margin)·n/(n−f) field elements ≈ 18.6k (≈ 28 KB). It also sends about 6.2k square shares (≈ 9 KB) and posts its 768 t̂ coefficients (1,152 B).
- n/(n−f) ≈ 1.5 for every n = 3f+1, so per-validator cost is flat in n. [INFERRED] It would be about 38.6 KB per key at n = 2000.
- **n = 2000 was not run.** The simulation runs all n parties in one process and costs O(n³) per key, about 2 hours [INFERRED from the 0.9 s at n = 100].
- Batching keys saves almost nothing: the cost is per bit, not per batch.

**Dispute cost** [RAN `--cheat`]: one corrupt dealer sends one bad share. The run takes 2 attempts, excludes the dealer, and averages 152 KB per party at n = 31 and 166 KB at n = 100. That is about 4× an honest run, because every party posts its whole inbox and outbox on the chain.

**Comparison with the old numbers.** The old report gave 7,899.7 B/val/key at n = 2000, w = 223 and an 8 B release share. Those figures came from a counter model that charged for coin flips the code did not perform and omitted checks the code did not have. They are not comparable to this table. The honest comparison is that packing is what would bring the cost down, and packing is not yet sound.

## 4. The question

*"Against an adversary that controls f validators' messages arbitrarily (not from a menu), can it get an honest validator blamed, an ek without dk accepted, or a choice among several keys? Show the test."*

**No to all three**, within the model of §3 and except with probability ≤ 2⁻¹²⁷·¹ per session.

1. **Honest validator blamed.**
   - Blame comes only from `resolve_dispute` or from output decoding.
   - An honest party's outbox equals its replay, and nobody can forge its signature. Its presented inbox is the one it used. A message it sent that a corrupt recipient hides produces a disputed pair, not blame.
   - In output decoding, honest t̂ shares lie on the true degree-f polynomial (the checks passed), and RS decoding within radius f returns it.
   - Tests: `fuzz_arbitrary_deviations_never_blame_honest` (random tampering of point-to-point messages, chain posts, coins, check values and dispute reveals by f corrupt parties; asserts slashed, excluded and every pair against the corrupt set, over 24 trials) and `hidden_message_creates_disputed_pair_not_blame` (a consistent liar: pair, no blame).
2. **ek without dk.**
   - ek is decoded from t̂ shares posted on the chain, and those shares are local linear functions of shares whose consistency and binarity were checked (C1, C3).
   - The stored ŝ shares are the same sharings, with no transform in between, so release from honest shares yields a dk that passes `KeyValid` for that ek.
   - Every adversarial test calls `assert_key_ok`, which releases from honest shares only and from all shares, checks `KeyValid`, and runs libcrux validation, encapsulation and decapsulation.
3. **Choice among several keys.**
   - Re-runs happen only before the output phase, where the adversary has no information about the key (§3).
   - Once t̂ shares are posted, the session always completes.
   - Tests: `regression_no_rerun_after_t_hat_is_visible`, plus the assertion in every adversarial test that exactly one attempt, the last, reaches output (`assert_blame_sound`).

## 5. What remains open (notes for the next lane)

1. **Packing.** This is the main cost lever: release 1,152 B → ~8 B, generation ~38 KB → a few KB.
   - To add it soundly: (a) every transform pair (degree reduction D+w−1 → D, w×w transpose) must become a checked `TypeSpec` whose check opens a blinded random combination and verifies the relation. For the transpose that is θᵀ(R_out − T(R_in))ψ, with the blind itself a checked pair. (b) Padding slots must be set to 0 at generation, checked as zero (`Target.zero`-style, per slot) and rejected at release. (c) Degree-2D openings must stay out of the checks; use GS20-style reduction to degree D, which honest parties alone determine.
   - The engine is built for this: add `TypeSpec`s and `Party` round methods, and the dispute replay covers them automatically if the program stays deterministic.
2. **Dispute payload.** Today every party posts its full inbox and outbox (~4× honest traffic). Better: each party posts a Merkle root of its round traffic with its signature, and in a dispute only the disputed slots are opened.
3. **Worst-case re-runs.** A corrupt party can create up to f+1 disputed pairs before exclusion, so a run can need O(f²) attempts (bounded at (f+1)(f+2)+8). That costs liveness, not security.
4. **Privacy threshold is f, not 2f** (L12 §4). Raising it needs a different generation (L12 G1/G2).
5. **Model gaps.**
   - Synchrony and an ideal chain.
   - Signature stand-in (`Pki`).
   - Static corruption.
   - No persistent signer state (P2-2).
   - No per-height release guard beyond f (P2-3).
   - Commit-reveal beacon bootstrap remains biasable by withholding (documented in `beacon.rs`).
6. **No machine-checked proof.** The dispute-soundness argument ("honest never blamed; a failed check always names someone") is the natural target for the CryptHOL/Lean lanes: `resolve_dispute` is a small pure function of the chain.
7. **Performance of the simulation.** It is single-threaded and O(n³) per key. A per-party parallel runner would make n = 2000 measurable.
8. **`Party` exposes its methods publicly** (adversary tests rerun corrupt programs). If a production API is wanted, split into `honest` and `sim` modules.

## 6. Files

- `crates/pqtr-mpc/src/protocol.rs`: engine, `Party`, `Adversary`, `resolve_dispute`, output decoding.
- `crates/pqtr-mpc/src/lib.rs`: `Params`, `generate_keys`, elimination driver.
- `crates/pqtr-mpc/src/release.rs`: release, derived z, joint and per-row decoding.
- `crates/pqtr-mpc/src/pool.rs`: pools, refresh, reshare.
- `crates/pqtr-mpc/src/bft.rs`: evidence bound, harness without asserts, WOTS tweak.
- `crates/pqtr-mpc/src/beacon.rs`: docs, `IteratedHashDelay`.
- `crates/pqtr-mpc/src/tests.rs`: protocol, regression, BFT and fuzz tests (22 in the lib suite with the field, ring and extension-field tests).
- `crates/pqtr-mpc/examples/mpc_bench.rs`: measurements above.
- Removed: `active.rs`, `traffic.rs`, `ZTag`, the GS list decoder, and packed `Code`.
