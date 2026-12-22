# C1 v2 — regression tests the implementer must add

Rules:
- Each test states what a **broken** implementation would do, and must fail on that implementation.
- Tests R-1 … R-3 are the L20 audit's attacks against v1. Under v2 they must *not succeed*: the attack is attempted and the test asserts it fails.
- Tests run filtered by name, e.g. `cargo test --release -p <crate> c1v2_`.
- The v1 audit tests are in the auditor's scratch copy of `crates/pqtr-c1/src/tests.rs` (the `audit_*` functions). Port their attack logic.

## A. The three v1 attacks, which must now fail

- **R-1 `c1v2_dkg_single_corrupt_vk_cannot_set_mpk`.**
  - Attack (port of `audit_dkg_single_corrupt_vk_hijacks_master_key`): one corrupt validator rewrites its vk_j after seeing the honest ones, aiming at P_B(0) = a·T + T′ for its own (T, T′).
  - Assert: the derived b equals β − (a·s + s′) for the honest s, s′; vk_j is reported as off-polynomial evidence; `extract_identity_key_from_trapdoor` with (T′, T) fails KeyValid.
  - Repeat with f corrupt validators placing their vk_j on a second polynomial through f honest points. Assert either acceptance of the true P_B or "not yet decodable" — never a wrong P_B.
  - Broken implementation (interpolating the first t, or accepting any t-subset): the assertions fail.
- **R-2 `c1v2_release_rejects_unauthenticated_or_forged_decision`.**
  - Attack (port of `audit_commit_mode_release_accepts_unauthenticated_steered_cert`): hand a node a decision certificate with fewer than 2f+1 valid signatures, or with valid signatures on a different (h, r, digest), or a W-certificate whose ω set disagrees with the honest polynomial.
  - Assert: no PreMsg or RelMsg is produced; the pool stays `Unused` or `Locked` and is not consumed.
- **R-3 `c1v2_no_fork2_path_and_one_identity_per_pool`.**
  - Assert that the code has no K = 2 / monomial-shift mode.
  - Assert a pool locked to id_h refuses PreMsg or RelMsg for any id′ ≠ id_h, including a second identity at the same height.
  - Grinding-collision port of `audit_fork2_shift_collision_grinding_recovers_s`: drive two identities onto one pool through the API. Assert it is impossible without forging consensus signatures.

## B. Each new mechanism

- **R-4 `c1v2_w_certificate_agreement_rule`.**
  - Setup: n = 3f+1 with f ∈ {3, 33}; f corrupt validators send ω′ on a polynomial through f honest points plus their own.
  - Assert no WC is accepted on that polynomial, and the honest WC is accepted once the 2f+1 honest PreMsgs arrive.
  - Also: with exactly the 2f+1 honest ω and f corrupt garbage, decoding succeeds; with only f+1 honest plus f corrupt, it returns "not yet decodable" and never a wrong w.
  - Mutation: lower the acceptance count to 2f. The test must then accept a forged w.
- **R-5 `c1v2_release_robust_to_f_kernel_preserving_shares`.**
  - f corrupt RelMsgs carry v1's kernel-preserving shifts (−a·δ1 − h·δ3, δ1, δ3). This is the case v1 failed at 17 > 16 [READ v1 tests.rs:491-505].
  - Assert Comb outputs a KeyValid key and decrypts.
  - Repeat with f erasures, and with e errors and s erasures where e + s = f.
  - Mutation: degree 2f. The test must fail.
- **R-6 `c1v2_attribution_of_off_polynomial_shares`.** For vk, ω and ζ, every corrupt signed share off the certified polynomial is reported, and no honest one is.
- **R-7 `c1v2_pool_survives_late_round_decision`.**
  - Simulate Tendermint: honest validators precommit v in round r and move to r+1; later the round-r precommits are delivered and decide v.
  - Assert every honest validator still holds st_{π(h)} and releases. Assert no code path erases a pool on timeout.
  - Mutation: erase on timeout. The test must fail; this was v1's P1-2.
- **R-8 `c1v2_no_key_material_or_omega_before_decision`.** Instrument the message layer. Assert no PreMsg or RelMsg for height h is emitted before the node's local decision of h, across random asynchronous schedules including L12's four-round schedule [READ L12 §1.3].
- **R-9 `c1v2_vote_validity_independent_of_extensions`.** In the pipelined mode, a vote whose ω or ζ extension is garbage is still counted for consensus.
- **R-10 `c1v2_v3s_384_rows_and_fs_binding`.**
  - Assert l_V3S = 384.
  - Assert the challenge input includes (domain, epoch, π, dealer, root): change any one and the matrix changes.
  - An inconsistent dealing (one recipient's share off-polynomial) is rejected.
  - A ×64 oversized secret is rejected.
  - Mutation: 64 rows. A recorded grinding transcript (generate one offline at small parameters) must then pass, documenting the weakness.
- **R-11 `c1v2_dkg_rank1_mpk_full_precision`.** Assert ν_b = 0 and mpk round-trip. Assert encryption uses b exactly (no lifted b̂).
- **R-12 `c1v2_ntru_trapdoor_d4096_reduction_object` (proof support, may be `#[ignore]` with a recorded run).** Run the trapdoor generator of the reduction at d = 4096: Falcon-type (f, g) kept only if ‖T‖_GS ≤ γ_T·√q with γ_T = `NTRU_GS_BOUND`, the constant of condition (C2); complete to (F, G) and check the equation.
- **R-13 `c1v2_decryption_noise_worst_case_dealers`.** f dealers at γ = 8 times the honest V3S norm, in the most aligned configuration the V3S accepts. Measure the max |noise| over 2^16 encryptions and assert below q/4 with the margin params.md predicts. Rerun after any parameter change.
- **R-14 `c1v2_hint_bound_tail`.** Empirically check max over embeddings of Σ_{i≤Q′}|c_i(ζ)|² against B_hint scaled to Q′ = 2^20 samples. A cheap sanity check on the (1+o(1)) factor.
- **R-15 `c1v2_releaser_oblivious_and_subset_agreement`.** Port of v1's honest end-to-end and FO tests: disjoint 2f+1 subsets give byte-identical keys; a malleated ciphertext is rejected by every key.
- **R-16 `c1v2_gaussian_sampler_precision`.** The narrow CDT must use ≥ 106-bit thresholds, or the comment must be corrected and a Rényi argument recorded. v1 claimed two-limb precision but used a single f64 [READ v1 gauss.rs:110-124]. Chi-square test at σ ∈ {4, 18}. Check the wide-sampler kernel-smoothing condition for the actual weight vectors.
- **R-17 `c1v2_dkg_seeds_are_public_and_fixed_before_dealing`** (added 2026-12-22). Every validator holds a = H_a(ρ) with ρ = H(chain, epoch, roster) before the first DKG message; a corrupt dealer that withdraws its dealing after the honest ones are on the channel changes b and neither seed; another epoch and another roster have other seeds. Mutation: the seeds do not bind the roster.
- **`c1v2_dkg_vk_only_from_a_closed_transcript`** (added 2026-12-22). A validator with one dealer's verdict open refuses to make vk and aggregates nothing; with the transcript closed the same call gives vk. Mutation: the refusal removed.
- **R-18 `c1v2_theorem_conditions_hold_at_the_profiles`** (added 2026-12-22). Conditions (C1) to (C4) of theorem.md evaluated from the constants of both profiles, (C4) with the tail allowance of the hint bound and (C2) with `NTRU_GS_BOUND`; a mask width half a percent narrower fails (C4).
- **`c1v2_profile_must_cover_n_and_f`** also asserts (2026-12-22) that a profile whose modulus is below the range of the detection lemma (q < 40 times the norm the V3S check proves) is refused. Mutation: the check removed.
- **The dealing proof** (added 2026-12-22 with `small-dealing-proof.md`; `src/tests/dealproof.rs`, and R-10 restated for it: 384 rows, a proof bound to its session and dealer, one share off the polynomial rejected by the masked combinations, a ×64 secret rejected by the norm check).
  - `c1v2_dealproof_honest_dealing_is_accepted_by_everyone`: completeness against term-by-term arithmetic, at three shapes and without masked combinations.
  - `c1v2_dealproof_malformed_dealings_are_rejected`: 34 kinds of malformed dealing, each rejected by the expected parties with the expected verdict. Mutations: each check, the mask in the leaf, the opening's place in the tree, every range, the powers of γ.
  - `c1v2_dealproof_challenges_are_bound_to_what_precedes_them`: γ follows the root; R follows g; D follows g and v₀; all follow the session, the dealer and the shape. Mutations: each input dropped.
  - `c1v2_dealproof_shares_checked_together_get_the_verdicts_they_get_alone`; `c1v2_dealproof_masked_combination_count_is_the_integer_rule` (t₁ against a second big-integer library and `bounds.py`; mutation: one fewer); `c1v2_dealproof_sizes_match_bounds_py` and `c1v2_dealing_message_sizes_at_n100_match_bounds_py` (byte for byte).
  - `c1v2_dealproof_whoever_accepts_holds_shares_of_one_polynomial`: every g a dealer could publish for shares mixed from three polynomials.
  - `c1v2_dealproof_inconsistent_accepting_set_needs_the_masked_combinations_off`: the search of `small-dealing-proof.md` §2.5 at toy size succeeds without masked combinations and never with them.
  - `c1v2_dealing_malformed_proofs_blame_the_dealer_and_only_the_dealer`, `c1v2_dealing_header_digest_covers_the_proof`: blame and the signature, in a session.
  - `c1v2_shares_on_two_polynomials_are_refused_by_the_masked_combinations` (`unique_w.rs`): the dealer of the two-certificate schedule is convicted at every challenge. Mutation: no masked combinations in a session; check (b) removed.
  - `c1v2_dealproof_n2000_dealing_is_accepted` (`#[ignore]`, by name): one dealing at n = 2000, t₁ = 42.

## C. What a test run must report

- Counts: tests run and passed.
- For R-4, R-5 and R-7, the mutation result, showing the test is not vacuous.
- No unfiltered suite runs.
