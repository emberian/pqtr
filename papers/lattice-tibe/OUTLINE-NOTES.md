# Lattice threshold IBE paper: claims, evidence, pending

"One Master Key for Every Future Block", `main.tex` with `appendix.tex`, v0.1.0. A working note, not part of the
paper. The paper is the rewrite of 22 December (plan `PLAN.md`, old against new `COMPARE.md`, vocabulary
`TERMS.md`); `NOTES.md` maps each statement of the paper to the theorem, document or output it was checked
against. The old draft is `old/main-2026-12-22.tex`, and everything below the heading "Notes on the old draft
(superseded)" is the record of that draft and of the passes that changed the scheme under it.

## Revision 2 (22 December 2026: the paper is the rewrite; finished for deposit)

### Evidence

Paths are in this repository unless a line says otherwise.

- Proofs on paper: `docs/c1/v2/theorem.md` (game, lemmas, the secrecy theorem and its proof, robustness, the
  one-message barrier, the table of status), `docs/c1/v2/small-dealing-proof.md` (Theorem A; section 10 is the
  proof as built), `docs/c1/v2/consistency-liveness.md` (Theorems K1 and R, the two schedules, the assignment
  rules), `docs/c1/v2/spec.md`, `docs/c1/v2/params.md` (section 7), `docs/c1/v2/IMPLEMENTATION_NOTES.md`.
- Referee reports: `docs/c1/v2/REFEREE.md`, `docs/c1/v2/small-dealing-proof/REFEREE.md`.
- Implementation report: `docs/reports/pqtr-c1-v2.md` (tests, mutation runs, earlier measurements).
  Conformance of model definitions and code: `docs/CONFORMANCE.md`.
- Numbers of the text: `docs/lattice-tibe-checks/numbers.py` with `docs/lattice-tibe-checks/numbers.out`, and
  the measurements it reads, `docs/lattice-tibe-checks/bench-n100.out` and `docs/lattice-tibe-checks/prof-pool.out`.
- Sizes by formula: `docs/c1/v2/small-dealing-proof/bounds.py`, `docs/c1/v2/small-dealing-proof/bounds.out`;
  the toy model of the dealing proof, `docs/c1/v2/small-dealing-proof/model.py`, `docs/c1/v2/small-dealing-proof/model.out`.
- Terms of the bound (Table 3): `docs/c1/v2/scripts/bound_terms.py`, `docs/c1/v2/scripts/bound_terms.out`;
  samplers `docs/c1/v2/scripts/gauss_tables.py`, `docs/c1/v2/scripts/gauss_tables.out`.
- Slack of the dealing proof: `docs/c1/v2/scripts/detection.py`, `docs/c1/v2/scripts/detection.out`.
- Decryption failure: `docs/c1/v2/scripts/decfail.py`, `docs/c1/v2/scripts/out/decfail.txt`.
- Trapdoor candidates within 1.24 sqrt(q): `docs/c1/v2/scripts/ntru_gs.py`, `docs/c1/v2/scripts/out/ntru_gs_solvable_400.txt`,
  `docs/c1/v2/scripts/out/ntru_gs_replay_200.txt`.
- Hardness estimates (Table 6): `docs/c1/scripts/ESTIMATES.md` section 10, `docs/c1/scripts/rerun/est.py`, and the
  estimator outputs `docs/c1/scripts/rerun/out/c1v2_ek_sigma0.jsonl`, `docs/c1/scripts/rerun/out/v2_ct_full.jsonl`,
  `docs/c1/scripts/rerun/out/c1v2_msis_variants.jsonl`, `docs/c1/scripts/rerun/out/c1v2_n2000_ek_sigma0.jsonl`,
  `docs/c1/scripts/rerun/out/c1v2_n2000_ct_full.jsonl`, `docs/c1/scripts/rerun/out/ntru.jsonl`,
  `docs/c1/scripts/rerun/out/v2_r2048.jsonl`. They need SageMath and the lattice estimator to run again.
- Variants (Appendix B.6): `research/c1-nonce-matrix/REPORT.md` with `research/c1-nonce-matrix/out/forks.out`;
  `research/tprf-ibe/REPORT.md` with `research/tprf-ibe/out/tprf_literal.out`; `research/silent-tibe/REPORT.md`;
  `research/ef-beyond/REPORT.md`.
- Machine-checked: session `C1_Release` of the workshop repository, `docs/papers/consensus-release/isabelle/c1/`
  with `lattice/`, as committed there; the reports `report-isa-c1.md`, `report-isa-c1-2.md` and
  `report-isa-c1-3.md` of the CryptHOL lane. Every theorem name in the paper was resolved against that tree and its
  statement read (`NOTES.md`, section 1).

### What this pass established

- Sizes at n = 100 and all times were measured again on the scheme as built (`docs/lattice-tibe-checks/`): the
  n = 100 run once, in a build slot of a shared machine; the dealing rows on reserved cores. The pool check agrees
  with the report's figures (0.172 s; 3.76 against 3.85 ms per dealing at n = 2000, here on 96 dealings).
- The posted key is 48,643 bytes and its transaction 48,717; signed messages carry a 4-byte signer index.
- Every cited ePrint entry was checked against the mirror (`NOTES.md`, section 6).

### Pending before deposit (the one list; every item still open, once)

1. **No second reader.** Nobody who did not write them has read `docs/c1/v2/theorem.md` against the paper, the
   Isabelle statements against the paper's wording, Propositions A.10 and A.11, or `v3s.rs` against section 10 of
   `docs/c1/v2/small-dealing-proof.md`. The one-message barrier (`theorem.md` section 8) was not refereed.
2. **The pool map in `C1_Pool`** is an injective function of the height; pools assigned by the chain are covered
   on paper only. The machine-checked parts are not composed.
3. **Measurements not made**: a run of the whole protocol at n = 2000; the check of a whole pool of 1333 dealings
   at the current commit (96 measured here; 5.12 s for the whole pool in `docs/reports/pqtr-c1-v2.md` section 12);
   extraction at n = 2000; extraction at n = 100 on reserved cores.
4. **The master key is not replaced** when the budget is spent; not specified, not built.
5. **Chain parameters** (blocks per round, pools kept ready, sessions per block, blocks before a second pool,
   the retransmission interval) are not derived from measured delays; the assignment rules are tested at seven
   validators and ring degree 256; the echo record is kept in memory and handed to the deployment; the carriage
   on vote extensions was not analysed with a second pool.
6. **Hardness**: NTRU is estimated for Gaussian keys, not for the generator's output; no quantum cost model.
7. **A second valid key** for at most f corruptions is excluded by assumption only; the key that fails to decrypt
   under the earlier validity check was built on a degree-256 model, not on the Rust code.
8. **Bibliography**: venues are not given; the Anthropic manuscript and the CIRG statement have no identifier; no
   local copy of the CryptHOL article, Shamir's paper and FIPS 204. ePrint 2026/3449 (three-party threshold Falcon
   with distributed key generation, by its title) is not in the mirror and was not read: if it generates a
   trapdoor of the Gentry-Peikert-Vaikuntanathan type without a dealer, the novelty paragraph needs a clause.
9. **Literature not searched**: secret sharing, for the statement that exact shares are affine; distributed key
   generation, for the size of the qualified set. Not cited: the threshold signatures of ePrint 2026/793,
   2025/1789, 2026/419 and 2022/634 that `RELATED-WORK-NOTES.md` lists.
10. **The archive** must be assembled against a build record of the committed theories. The dry run of this pass
    (record `2026-12-22-pm`; named in `papers/lattice-tibe/DEPOSIT.md`) finds every number of the paper in the
    output of a script it ran again, resolves every name in these notes, and lists two things that are not this
    paper's to settle: one theory of an imported session (`Dispute.thy` of the coupling session) changed after the
    record was made, and a record of the committed tree was queued by the lane that committed it; and the session
    file of the workshop repository carries another lane's uncommitted session entries (the entry of `C1_Release`
    is as committed).
11. **Subtitle.** Title and subtitle are those of the old draft, whose notes say the author had not seen them.
12. **Not reviewed for constant time.**

## Notes on the old draft (superseded)

Draft v0.1.0 of "One Master Key for Every Future Block" (`main.tex`, `refs.bib`, `main.pdf`, 17 pages), 22 December 2026.
A working note, not part of the paper.

Roots. `V2/` = `docs/c1/v2/` and `REP` = `docs/reports/pqtr-c1-v2.md` in this repository; `EST` = `docs/c1/scripts/ESTIMATES.md`;
`NM` = `research/c1-nonce-matrix/REPORT.md`; `TPRF` = `research/tprf-ibe/REPORT.md`; `STIBE` = `research/silent-tibe/REPORT.md`;
`EFB` = `research/ef-beyond/REPORT.md`; `BD` = `docs/c1/v2/batched-dealing.md` (untracked when read).
In the dregg-winter-workshop repository, under `docs/papers/consensus-release/`: `ISA/` = `isabelle/`, `ISAREP` =
`lanes/L4-crypthol-games/report-isa-c1.md`, `AUD` = `lanes/c1v2-audit/audit.md`, `L20` = `lanes/L20-c1-audit/audit.md`,
`L22` = `lanes/L22-beyond-c1/report.md`, `L1` = `lanes/L1-trapdoor-ibe/`.

Tags. **RAN-ME** I ran it for this draft. **READ-ME** I read the source for this draft. **RAN-LANE** a lane's report says it ran it;
I did not rerun it. **READ-LANE** a lane read it; I did not. **ARITH** my arithmetic. **INFERRED-LANE** a lane's reasoning that nobody checked.

### 1. What I checked myself

1. **The Isabelle session builds, after three proof repairs that I made.** RAN-ME locally, Isabelle2026, in private copies with
   private session names (`LT_Base`, `LT_C1`, `LT_C1_Core`, `LT_C1v`).
   - As found (22 December, before my repairs): `C1_Algebra`, `C1_Quorum`, `C1_Pool`, `C1_Shamir_Sim`
     check; a session of just these four finishes. `Lattice_Sampling` failed at `uniform_shift`; `C1_Hybrid` failed in `masks_close`
     (step `e3`); `C1_Instances` had a type error (`n` is a constant there), a looping `simp`, a missing case and an ambiguous bind.
     `ISAREP` had only one complete run and described all of `C1_Hybrid` and `C1_Instances` as unchecked; that was accurate.
   - Repairs, proofs only (no theorem statement changed; in `uniform_core_exact` the bound variable `n` became `k`):
     `lattice/Lattice_Sampling.thy` (`uniform_shift`), `c1/C1_Hybrid.thy` (`masks_close`: step `e3` and the final chain),
     `c1/C1_Instances.thy` (`uniform_add`, `uniform_pmf`, the interpretation's cases). **Applied in place** to
     `ISA/c1/C1_Hybrid.thy`, `ISA/c1/C1_Instances.thy`, `ISA/lattice/Lattice_Sampling.thy` (uncommitted there, like the rest
     of that tree; the three files were byte-identical to my snapshot when I patched them).
   - After the repairs a fresh copy of the tree builds: session `LT_C1v` = the six `c1/` theories with `Lattice_Assumptions`,
     `Lattice_Sampling`, `Consensus_Coupling`, `Tendermint_Model`, `Shamir`: **Finished**, 34 s elapsed. No `sorry`, `oops` or
     `axiomatization` in these files (grep).
   - Not built by me: the session under its own name `C1_Release` on the build host; `Lattice_Hints`; the TSKE sessions that also
     import `lattice/`.
2. **Theorem statements.** READ-ME for every theorem named in the paper, in the `.thy` files (statements, not only names):
   `C1_Algebra`, `C1_Quorum`, `C1_Pool`, `C1_Shamir_Sim` in full; `C1_Hybrid` in full; `C1_Instances` in full; locale `bft`.
3. **References.** Every entry of `refs.bib` was checked against a local copy (title and authors on the first page of the PDF in
   the ePrint mirror or paperbin), or copied from a companion paper's `refs.bib`. See §5 for what that does not cover.
4. **Arithmetic** (ARITH): 67 × (202,574 + 100,383) B = 19.36 MiB; 1333 × (3.97 MB + 102.4 kB) = 5.06 GiB;
   100 × (31,378 + 62,602 + 2 × 3,309) B = 9.59 MiB; 34,687 + 65,911 = 100,598 B; ratios in §9 of the paper
   (74,400/1,088 = 68; 100,598/1,152 = 87).
5. **Two proofs written for this draft** (paper-proofs, mine): Proposition 9 (exact shares are affine) and the write-up of
   Proposition 10. See §3.

### 2. Machine-checked and paper-proved, as the paper states them

Machine-checked (session builds, item 1):
- `C1_Algebra`: `decomp_recompose`, `decomp1_bound`, `decomp0_bound`, `decomp0_tie`; `key_relation`; `first_block_recovered`;
  `crucial_invariant`; `ver_parity`, `ver_parity_kernel_shift`; `two_releases_leak`, `two_releases_give_trapdoor`;
  `known_pool_gives_trapdoor`; `star_relation`, `two_openings_kernel`; `dec_noise`; `preimage_target_from_hints`.
- `C1_Quorum` (paper Proposition 7): `certified_is_honest`, `honest_is_certified`, `honest_count`, `certificate_unique`,
  `off_polynomial_is_corrupt`, `steering_polynomial`, `degree_2f_second_certificate`, `quorum_intersection`.
- `C1_Pool` (paper Theorem 1 and Lemma 3): `one_release_per_pool`, `certificate_slot_unique`,
  `two_certificates_need_equivocators`, `one_identity_per_pool`, `one_identity_per_validator`, `pre_and_rel_same_identity`,
  `honest_only_decided`, `undecided_sealed`, `conflicting_decision_seals`, `pool_intact`, `pre_enabled`,
  `honest_dealer_in_every_pool`, `committee_honest_quorum`. Instance over the Tendermint model: `c1_pool_tendermint`.
- `C1_Shamir_Sim` (paper Proposition 5): `shamir_share_simulated`, `pool_view_from_aggregates`,
  `pool_view_depends_on_aggregates`.
- `C1_Hybrid` (paper Proposition 6): `rounds_close`, `masks_close`, `release_close`, `rounds_hyb4`, `core_hyb4`;
  `lattice_facts.conv_from_G4`. Instance with uniform laws: `uniform_core`, `uniform_core_exact`.

Proved on paper only: Theorem 2 (secrecy; Hyb1, Hyb3, Hyb5, Hyb6 and the composition); Lemma 4 (no honest share in a
transcript); Theorem 8 (release and attribution); the decoder's `m q^-3` bound; Proposition 9; Proposition 10.
Cited and not formalized: Hint-RLWE ≤ RLWE, smoothing, convolution, preimage sampling, V3S soundness and leakage.
Not proved at all: ciphertext consistency (FO check); any liveness property.

### 3. Claims and evidence

#### Abstract, §1
- Sizes and the 19.4 MiB / 5.1 GiB figures: `REP` §4.1 (RAN-LANE, at `bd3400f`), `V2/IMPLEMENTATION_NOTES.md` §4.
- "any f+1 validators hold the trapdoor": `V2/spec.md` §1; test `c1v2_f_plus_1_long_term_shares_are_the_trapdoor` (RAN-LANE).
- Herold's requirements: `L1/ethresear-26040-herold-post.txt`, first 9,000 characters READ-ME; the list of requirements as
  `STIBE` and `EFB` quote it (READ-LANE).

#### §2 The scheme
- Follows `V2/spec.md` as revised after `AUD` (READ-ME in full), and the code where the two differ
  (`V2/IMPLEMENTATION_NOTES.md` §1, READ-ME): complaints with committed ciphertexts; salts committed then revealed; ω when
  decision and pool are both present; consensus signatures over chain, epoch, roster.
- The key part of the ciphertext and `Dec` with the rounding correction: `ibe.rs` doc comments and function list READ-ME;
  `V2/spec.md` §10. Key-committing AEAD: `ibe.rs` line 86 comment; not inspected further.
- Rounding mean: `V2/IMPLEMENTATION_NOTES.md` §2.5, `AUD` P2-9 (RAN-LANE: −0.22 → +1.04 bits at n = 2000, slack 20.6).
- Table 1: `params.rs` constants READ-ME (`P_R4096`, `P_R4096_N2000`). Margins: `REP` §4.3 R-13 log (RAN-LANE, 2^14
  encryptions per case).
- Slack 15.6 / 20.4, the flat-vector 5.0: `REP` §0 and §4.3, `V2/IMPLEMENTATION_NOTES.md` §2.2 (RAN-LANE; the lemma is
  2026/1920 Lemma 4.1, READ-LANE).
- Estimator figures: `EST` §3, §7 (RAN-LANE on SageMath 10.9). n = 2000 Core-SVP 219.0 / 204.4: hand formula,
  `V2/IMPLEMENTATION_NOTES.md` §5. Degree 2048 at 89 / 82: `V2/params.md` §2, confirmed 88.5 / 81.5 in `EST` §3.
- The comparison sentence about 2026/021 (degree 2048, q ≈ 2^50, 2^-30 correctness, narrower key, no dealer slack): `EST` §9
  item 4 and `V2/params.md` §2 (RAN-LANE / READ-LANE).
- "An earlier version interpolated b from the first t values": `L20` P0-1; test `c1v2_dkg_single_corrupt_vk_cannot_set_mpk`
  with its mutation branch (RAN-LANE).

#### §3 Timing
- The rule: companion paper `papers/consensus-release/main.tex` §3.3 (READ-ME).
- The earlier design's three faults: `V2/spec.md` §0 rows 4 and the `L20` findings it cites (READ-ME of the table; `L20` head only).
- Theorem 1: `C1_Pool.thy` (READ-ME statements, RAN-ME build). "Random difference is a unit except with probability about d/q":
  `ISAREP` finding 4 (INFERRED-LANE; it is the union bound over d slots).

#### §4 Security
- Game: `V2/theorem.md` §1 (READ-ME).
- Theorem 2: `V2/theorem.md` §2 with two changes, both recorded in §4 of this note.
- Hybrids: `V2/theorem.md` proof sketch; `ISAREP` §5 and finding 1.
- NTRU basis at d = 4096 with Gram–Schmidt norm 1.1958 √q: `REP` §4.3 R-12 log (RAN-LANE).
- Proposition 7 item (v) and the "34 + 33 at degree 66" sentence: `C1_Quorum.thy`; `V2/spec.md` §7.
- "f+1 is the largest threshold for agreement": `V2/spec.md` §1 (INFERRED-LANE; I rechecked the counting: two polynomials of
  degree f+1 can agree on f+1 points).
- Theorem 8: `V2/theorem.md` §4 (Theorem 3 there).
- Tests and mutations: `REP` §0, §3, §3.1 (RAN-LANE). 37 = 35 at `bd3400f` + 2 at `19ebaa3` for the check that replaced
  `decoder-no-column-check`.
- §4.5 gaps: `V2/IMPLEMENTATION_NOTES.md` A1, A7, A8; `AUD` P2-8; `ISAREP` finding 2.

#### §5 Committee size
- `AUD` P0-1 (READ-ME in full), `V2/IMPLEMENTATION_NOTES.md` §2.6, `REP` §0 second answer; test
  `c1v2_prep_pool_needs_an_honest_qualified_dealer` (RAN-LANE, attack fails with the rule and succeeds without).
  The second path (share opened in answer to a complaint): `REP` §0, `V2/IMPLEMENTATION_NOTES.md` §1 item 1.

#### §6 Cost
- Table 3: `REP` §4.1; `V2/IMPLEMENTATION_NOTES.md` §4 for n = 2000 (arithmetic on message sizes measured at `6e3af93`).
- Table 4: `REP` §4.1. **It mixes two code states**: certify, combine and evidence rows are the `19ebaa3` figures (random
  combinations in the decoder); the rest are `bd3400f`. Both runs were on loaded hosts.
- n = 2000 per-operation figures: `REP` §4.2 (RAN-LANE, at `6e3af93`, loaded laptop). The 10.8 ms / 14.4 CPU-s / 2.9 ms
  figures: `BD` §4 (RAN-LANE on an idle core, after the kernel change `b886610`).
- "Where the bytes go" for the ciphertext: `V2/params.md` §4; `L22` §2.1 for the role of each block.

#### §7 Structure
- The four requirements on a mask: `C1_Algebra` (two releases, known pool), `V2/theorem.md` C4, `V2/spec.md` §7.
- Proposition 9: `TPRF` §3.2 states it with a three-point argument that is valid only for f = 1 (for f ≥ 2 any three values lie
  on a polynomial of degree f). The paper's proof uses f + 2 points and the hyperplane of the punctured code. Mine, checked by
  nobody else.
- "Inexact shares decode", the 690-bit modulus: `TPRF` §2.1, §3.3 (RAN-LANE at toy ring degree, real n and q).
- Proposition 10: `V2/theorem.md` §5 (Theorem 2′). I restated "valid" as "passes KeyValid with the public c0 and x_id" and
  the norm as 2 B_z + β √d (the first coordinate of the kernel vector is z0 − c1). The scope paragraph and the three escapes:
  `L22` §4 (INFERRED-LANE). **Left out on purpose**: `L22`'s remark that the simulator of Bendlin–Krehbiel–Peikert Theorem 3.3
  looks distinguishable. Nobody read their Appendix A; the paper makes no claim about that proof.

#### §8 Variants
- C1″: `NM` (READ-ME in full). C1′ as defined in the paper is `V2/theorem.md` §5's (hashed x_id, identity column kept);
  `L22`'s C1′ has no identity block and its 22 KiB figure is not used.
- Threshold PRF, C1-S, C1-R, large modulus: `TPRF` (READ-ME in full).
- S, ramp-packed wraps: `STIBE`, `EFB` §3 (READ-ME). Synchronous-signature encryption and the hinTS map: `EFB` §4
  (READ-ME; sizes are INFERRED-LANE from the published parameters with an inferred rank).
- Slot-bound mode: `V2/IMPLEMENTATION_NOTES.md` §1 item 11; `L22` §3.1; `AUD` P2-10 (outside Theorem 1).

#### §9 Comparison
- Companion figures from the abstracts of `papers/threshold-mlkem/main.tex` and `papers/silent-release/main.tex` (READ-ME).
  ML-KEM-768 ciphertext 1,088 B is FIPS 203 (from memory; the companion's "1,120 bytes with the share" agrees).

#### §11 What would change the picture
- Smaller proofs, and why one combination across dealers fails: `BD` §2, §5 (INFERRED-LANE; no proof, no code).
- Extraction dealing, inter-pool packing leak: `L22` §3.2, §3.3 (packing leak RAN-LANE; the rest INFERRED-LANE).
- Smaller ring: `L22` §3.4 and `EST` §4. Keys independent of the trapdoor: `L22` §5.3 (sketch).

#### §12 Limits, quantum paragraph
- `EST` §8; `AUD` P2-11. READ-ME: the abstract of the Anthropic manuscript in paperbin, the relevant passages of the CIRG
  statement in paperbin, the abstract of 2026/3208. The "q ≥ 2^72 H²" condition: `EST` §8 (READ-LANE of Theorem 1 there).

### 4. Where the paper departs from `V2/theorem.md`, and other defects to fix

Record these as defects in the documents or the code; the paper describes the state it could support.

1. **Per-release statistical loss.** `theorem.md` counts 12ε per release and passes p1 to Hint-RLWE at width σ′_p. The checked
   hybrid splits both p0 and p1 (one mask law in Hint-RLWE) and costs 2 ε_conv + ε_smp. The paper's bound uses the checked form.
   `theorem.md` Hyb4/Hyb5 should be rewritten to match (`ISAREP` finding 1).
2. **ε_setup.** `theorem.md` writes (n + Q)·[…] "loosely" and n²·Adv^SKE. The paper uses N_d = n + Q(2f+1) dealings and
   N_d·n ciphertexts. Larger, and consistent with the committee of 2f+1. `theorem.md` should adopt it or justify the smaller count.
3. **Seed selection** (`AUD` P2-8, `ISAREP` finding 2): the game fixes the corrupt parts of the key before b; the code lets a
   corrupt dealer decide afterwards whether its dealing and salt count (up to 3^f candidates). Either the qualified set is
   fixed before salts are revealed, or the proof gets a guessing term. The paper states the gap (§4.5).
4. **V3S modulus** (A1): the mask dealing is proved modulo q outside the lemma's range. Fix known (a larger dealing modulus),
   not implemented. The paper states it as a limit.
5. **(C2) versus the generated basis**: condition uses 1.17 √q; the d = 4096 basis measured 1.1958 √q. Either the condition's
   constant or the generator has to move. The paper reports both numbers.
6. **MSIS estimate** was run at 2B_z = 2^54.6; the code's bound is 2^55.54. Rerun. P-R4096-N2000 has no estimator run.
7. **Decryption failure** is an extrapolation of a measured variance; an exact convolution is owed.
8. **Isabelle model against the code**: `ISAREP` did not read the crate. The pool machine has no erasure event, symbolic
   signatures, one height in its Tendermint instance, and is not composed with the game; `C1_Shamir_Sim` assumes the NTT
   isomorphism; `C1_Hybrid` has a round-machine adversary and ideal V3S. All stated in the paper.
9. **Liveness** A7 and A8 are open.

### 5. Pending before deposit

1. **Re-measure.** The crate moved onto new arithmetic kernels (`b886610`) after every figure in Table 4 and the n = 2000
   paragraph was taken, and the code lane is still changing it. Rerun `c1v2_bench` at n = 100 on a quiet machine at one
   commit, replace Table 4, and reconcile the n = 2000 paragraph with `BD` §4 once that note is committed. Sizes should not
   change; confirm.
2. **Rerun the tests and the mutation runner at the commit the paper cites** (filtered, as `REP` §7 lists), since the
   kernel change touched `ring.rs`, `shamir.rs`, `v3s.rs`, `dealing.rs`, `validator.rs`.
3. **Build `C1_Release` under its own name** on the build host with the three repaired files, and have the owner of
   `lattice/` confirm that `Lattice_Sampling.thy`'s new `uniform_shift` proof does not disturb the TSKE sessions. Commit the
   theories (they are uncommitted in that repository; `C1_Hybrid.thy` is untracked).
4. **A cold reading of the theorem statements** in `C1_Hybrid` and `C1_Pool` against the paper's wording (Proposition 6 and
   Theorem 1). `ISAREP` §8 says none was done; I wrote the paper's wording from the statements but I am not a second reader
   of my own summary.
5. **A cold review of Propositions 9 and 10** as written in the paper.
6. **Theorem 2 is a sketch.** Before deposit either write Hyb1, Hyb3, Hyb5 and Hyb6 out, or keep the wording "proved on
   paper" only if someone has checked the cited lemmas (2026/021 Lemmas 3 to 5 and 10, ENP24 Lemma 1 and Theorem 3, KLSS23
   Theorem 1) against their sources. No lane read those proofs (`REP` §6, `AUD` "What I did not check"). If nobody does, the
   honest label is "proof sketch".
7. **Bibliography.** Every entry's title and authors are verified locally, but entries are cited as ePrints: venues were not
   verified and are not given. `colin2026synchronized` is a paperbin PDF with no ePrint number or venue found. `cirg2026assessment`
   is cited by the acronym on the statement; its full name and URL are not on the local copy. The Anthropic manuscript has no
   identifier. Not cited because no local copy was found: Gao's decoder, Berlekamp–Welch, the Falcon specification, Plover,
   the one-time signatures of Lyubashevsky–Micciancio and Boneh–Kim, BFM+25. Verified locally and not cited: Mitaka 2021/1486,
   DLP 2014/794, LNP 2022/284, 2026/2898, 2019/1029, 2014/061, 2022/1515, 2026/1609, 2025/1691.
8. **Related work: positioning pass of 22 Dec** (from `RELATED-WORK-NOTES.md`, each source re-opened). The abstract's
   structural sentence, the introduction, §7 and §10 now carry the scope *exact, robust, linear, set-oblivious release at a
   polynomial modulus*. Evidence for what the paper says of others:
   - Bendlin–Krehbiel–Peikert, mirror `2013/419.pdf`: abstract, §1 (properties, open problems), §3.1–3.3 (perturbation per
     future call, syndromes revealed by F_Perturb, bound B, queues Q_{j,v} for j in [n], v in Z_q with q = poly(n), one
     broadcast online), App. A opening. "No concrete parameters" is from a search of the text for parameter sets.
   - Albrecht–Lai–Lapiha–Woo, paperbin copy of 2025/367: abstract, §1, the comparison with BKP13, §2 limitations ("preimages
     are linear in the threshold t and our public parameter A quadratic in t"; superpolynomial q for indistinguishability;
     each party must know T; trusted setup), §6 closing remarks (highly-selective security; two sets for one identity
     forbidden by the experiment; robustness future work).
   - Cheng–Datta, mirror `2026/2919.pdf`: abstract, §1 to "Our Results", technical overview of the threshold transformation,
     §3.6. It uses TFHE "as defined in [BGG+18]" as a black box; that this puts it in the large-modulus smudging regime rests
     on the paper's existing description of `boneh2017threshold`, which this pass did not re-read.
   - Garg et al., mirror `2026/1300.pdf`: abstract, §1 on key generation, evaluation summary. 16.02 MB is amortized over
     10 messages for three *semi-honest* parties; 4,643 is the round count for ten signatures, not one.
   **A sentence of §7.3 was corrected.** It said the one-message barrier "applies to any scheme in which release is one
   message that is linear, with public coefficients, in long-term shares and in shares dealt before the identity is known".
   BKP's online phase is such a scheme and has a proof, so the sentence now restricts the argument to keys of the form mask
   plus secret times challenge, and says why BKP escapes (dealt Gaussian corrections; no kernel vector). The proposition
   and its proof are unchanged. The proof lane should read the new paragraph.
   **Not read:** Tiercel, ePrint 2026/3449 (three-party threshold Falcon with distributed key generation, by its title in
   the ePrint index; not in the mirror on 22 Dec). The paper names it by number and says it was not read; it has no entry
   in `refs.bib`. If it has a dealer-free key generation for a GPV-type trapdoor, contribution (i)'s "every other lattice
   threshold IBE we found assumes a trusted dealer or a trusted setup" needs a clause.
   Still uncited from the literature notes: Oriole 2026/793, Olingo 2025/1789, Hermine 2026/419, Agrawal–Stehlé–Yadav
   2022/634, the two further silent-setup papers; C2 (Hall-Andersen et al. is described too thinly) and C3 are open.
   "We found no ..." sentences in the contribution list rest on the literature lane's title search of the ePrint index
   through 2026/3410. Contribution (iii) is not claimed as new because the DKG literature on qualified-set size was not
   surveyed. Not surveyed either: encrypted-mempool designs. `L16` (landscape) was not read for this draft.
9. **Table 6** compares received bytes for C1 with sent bytes for the ML-KEM route; the text says "several hundred times".
   Get the received figure for the ML-KEM route from its lane, or state both as sent.
10. **The variants' figures** are at toy ring degree except C1″; the paper says so. `NM` §4.3 (gadget width) and its
    estimator run are open and not mentioned in the paper.
11. **Title.** Mine; ember has not seen it.

### 6. Not read for this draft

`docs/c1/proof_and_attacks.md`, `definitions_and_games.md`, `parameters.md` (v1); `docs/reports/carbon-c1.md`;
`docs/c1/v2-2f/`; the audits `L6`, `L11`, and the reports `L13`, `L15`, `L16`; `L20` beyond its first 45 lines; `L1/report.md`
beyond its first 40 lines and `L1/attack.md`; the crate's source beyond `params.rs` and the head of `ibe.rs`; the test files;
any cited paper beyond its first page, except the three abstracts named in §3. `BD` beyond §0 to §5.

### 7. After the proof-and-fix pass (22 December 2026, later the same day)

Written by the lane that closed §4 and §5 items 3 to 6 of this note. `main.tex` is unchanged and now describes an earlier state of the code and of the proof in the places listed here. Sources: `V2/theorem.md` (rewritten), `V2/params.md` §7, `V2/IMPLEMENTATION_NOTES.md` §7, `V2/consistency-liveness.md`, `EST` §10, and in the workshop repository `lanes/L4-crypthol-games/report-isa-c1-2.md` with its logs.

#### 7.1 What the paper may now state

1. **Theorem 2 (secrecy) is a complete paper proof**, `V2/theorem.md` §2 to §4 (there it is Theorem 1). Every hybrid is written out; each cited lemma was read against its source and its hypothesis checked at the parameters by a test (`c1v2_theorem_conditions_hold_at_the_profiles`). Sources read for it: 2026/021 Lemmas 1, 3, 4, 5, 10, Def. 11, Fig. 3 and the proof of Theorem 2; 2023/623 Lemmas 3, 5, 7 and the whole proof of Theorem 1; 2024/959 Theorem 1, Lemma 1, Theorem 2's proof, Theorem 3 and Algorithms 1, 2, 5, 6; GPV08 (2007/432) Lemmas 2.7, 3.1, 4.4, Corollary 2.8 and the proof of 4.5. The bound to print:
   Adv ≤ ε_setup + Q_id·Adv^NTRU + Q·(2ε_conv + ε_smp) + Adv^RLWE_{σ0} + 4ε + 2δ_hint + Q_id·[Adv^NTRU + Adv^RLWE_{σr,4} + Q_G·2^-256 + Adv^AEAD],
   with ε_conv = ε/(1−ε), ε_smp = 4ε + 4ε², δ_hint = 2^-128, and ε_setup = n·Adv^SIG + N_e·(Adv^SKE + Q_H·2^-256) + N_h·ε_L + 2f·ε_conv, where N_h ≤ n + 2P(2f+1) counts honest V3S proofs (2f+1 dealers per pool, two proofs each) and N_e ≤ (n + P(2f+1))·n honest-to-honest envelopes.
   - This differs from the paper's printed bound: the guess of id* multiplies only the challenge terms (the order change and the Hint-RLWE step are done while every identity block is a trapdoored key); the per-release loss is 2ε_conv + ε_smp < 6.1ε with the errors derived, not 12ε; ε_setup has no V3S soundness term, because secrecy does not use soundness; the NTRU assumption is about the trapdoor generator's own output law.
   - §4.5's "seed selection" gap is closed by a protocol change, not by a guessing term (item 3).
2. **Machine-checked parts of Theorem 2** (session `C1_Release` builds under its own name with all eleven theories: `C1_Release-build-1.log`). In addition to Proposition 6: the Hint-RLWE hop is an *equality* between the game after the order change and the Hint-RLWE game run with an explicit reduction; the RLWE hop for the challenge is an equality with the four-sample rank-1 MLWE game, including the one-time pad on the encoded seed; the NTRU hops for the release blocks and the challenge block; and their composition in the aggregate game, (Q+2)·NTRU + Q·(2ε_conv + ε_smp) + Hint-RLWE + RLWE (`C1_Secrecy.scheme_to_hyb6`), and with Hint-RLWE-from-RLWE as the one named assumption (`scheme_to_hyb6_rlwe`). The guess lemma is checked as a general statement. **Still paper-only**: Hyb1, the link to a programmed H_id with Q_id queries and the factor Q_id, the composition with the Shamir simulation, the G_fo and AEAD steps, and every lattice fact (Lemmas C, G, B, H, R, L, D). Table 2 of the paper should be redrawn from `V2/theorem.md` §9.
3. **The DKG no longer has salts.** a and t come from H(chain, epoch, roster); vk is made only from a closed transcript. The paper's §2 description of the seeds, and §4.5's first gap, change accordingly (`V2/theorem.md` §5 gives the reasons: with salts, an honest validator that saw a different set of reveals published its share).
4. **The V3S norm bound is proved for the modulus in use** (closes the "limit" of §4.5 and A1). Lemma D of `V2/theorem.md`: 384 rows, no heuristic, modulus condition q ≥ 40·b with no dimension in it. Proven slack 11.05 (masks) and 12.46 (p₃) at 2^-192 per challenge; the paper's "15.6 / 20.4" and "the flat-vector 5.0" become 9.13 / 11.05 (and 10.30 / 12.46 for p₃) and 5.25. B_R is a proved bound (9602, 6245). Robustness (Theorem 8) no longer assumes the norm bound.
5. **Parameters** (`V2/params.md` §7, all from the code's constants): (C2) is stated with γ_T = 1.24, which the reduction's generator enforces (the measured 1.1958 is one candidate; 88 % of candidates are within 1.24; the profiles allow 1.2666). σ_p,deal moved by 0.003 % and 0.016 % so that (C4) holds with the tail of the hint bound. MSIS at 2·B_z = 2^55.40: 298.3 bits MATZOV, 276.2 Core-SVP (was 308.7 / 287.0 at a bound one bit low). The n = 2000 profile has estimator runs: key 241.2 / 218.1, ciphertext 226.0 / 203.2, MSIS 289.9 / 267.5 (the paper's hand figures 219.0 / 204.4 were about a bit high). Decryption failure is a proved bound, 2^-142.5 and 2^-177.0 per ciphertext, for combined keys and coins independent of the key.
6. **Ciphertext consistency** (`V2/consistency-liveness.md` Part 1): two holders of valid keys never obtain two different plaintexts, nor a plaintext against an AEAD failure, except with probability C(Q_G+2, 2)·μ, μ = 2^-512 in the random-oracle model for the coin expansion (Theorem K1; holds even against a trapdoor holder). Under |C| ≤ f all honest combiners hold the same key, so they agree on everything.
7. **Liveness** (Part 2): under a synchronous Prep session every decided height below the budget is released (Lemma U, Theorem R0, with a delivery condition the paper must state). Under partial synchrony A7 and A8 are real: the schedules are given, and a rule set (numbered sessions, records final at the close, pools assigned to heights by the chain, a chain counter for the budget, retransmission) with proofs that release then holds and Lemmas P, S, Q are kept.

#### 7.2 What the paper must not state, or must state as open

1. **"One key accepts, another rejects" is not excluded.** `KeyValid` bounds only the total norm. A second valid key for an identity is a short kernel vector of F_id; a trapdoor holder (f+1 colluders) has one and can make it fail decryption with probability about 1 (Proposition K3 (b), run on a degree-256 model of the decryption path, not on the Rust code). For |C| ≤ f the absence of a second key is an assumption with no reduction ("2KEY"); a posted key (`PostedKey`) is accepted on `KeyValid` alone. Reading the key from one agreed place removes the split. Two checks in `key_valid` (‖c₀‖∞ ≤ M, ‖z₃‖₂ ≤ B₃) would make the decryption bound hold for every vector that passes; **not implemented**.
2. **Guaranteed release under partial synchrony is not a property of the code.** The rules of `consistency-liveness.md` §2.7 are not implemented. Two schedules found there let the adversary alone obtain a key while no honest combiner does (corrupt validators send ω and withhold ζ when one honest validator lacks the pool; a validator two heights behind drops the others' ω). Both are read from the code paths, neither is a test yet.
3. **The release budget is by pool index** (pools 0 … Q−1), not a count per validator; with the per-validator count the adversary could collect up to (n − f)·Q hints (`V2/theorem.md` Lemma Q). The paper's sentence on the release counter changes.
4. Decryption failure for a key dealt *after* the ciphertext is public by dealers who can predict the identity has no bound (`V2/params.md` §7.3 (ii)); it lets a sender spoil only its own ciphertext.
5. NTRU is estimated for Gaussian (f, g), not for the law after the generator's three acceptance tests.
6. No cold reading by a second reader of `V2/theorem.md` or of the new Isabelle statements has happened. §5 items 4 and 5 of this note stand; item 6 is done by one lane and wants that reading.

#### 7.3 Numbers in the paper that moved

- Table 1 (σ_p,deal; slack; B_z), the slack sentence, Table 2, the MSIS and n = 2000 estimator figures, the decryption-margin sentence, the DKG header size (32 bytes smaller, no reveal message).
- Table 4 and the n = 2000 timings: the blinding width rose 12 to 15 % (B_R) and the dealing digests changed; sizes are unchanged, times are not re-measured (§5 item 1 stands).
- Tests: 55 in the crate's library; mutations 43. §5 item 2 is done at the commit of this pass: `REP` §10.2 (50 fast tests passed, 2 slow by name, 6 pin tests, 43 of 43 mutations killed: 39 in the full run and the four added after it in a second run).

### 8. After the fix pass (22 December 2026, evening)

Sources: `V2/spec.md` §0.3 and §8, `V2/IMPLEMENTATION_NOTES.md` §8, `V2/consistency-liveness.md` §2.11, `V2/REFEREE.md`, `REP` §11. `main.tex` is unchanged.

**What changed in the scheme the paper describes.**
- Release has three steps after the decision, not two: ω, a signed echo of digest(w), ζ. ζ is sent only for a w that n − f validators echoed. The paper's "decision + 2 delays" is decision + 3; the pipelined variant has ω and the echo on the votes of h+1 and ζ standalone.
- `KeyValid` is three bounds: ‖z̄‖₂ ≤ B_z, ‖c₀‖∞ ≤ M, ‖z₃‖₂ ≤ B₃. The proved decryption-failure figures (2^-142.5, 2^-177.0) are now about every key that passes it.
- ω, echo and ζ are retransmitted while a validator has no key.

**What the paper may state.** With at most f corrupt, all honest ζ of a pool are computed under one w, by quorum intersection alone (n − 2f ≥ f+1), with no assumption on the dealings. Two valid-looking keys that disagree on accept or reject can no longer differ in c₀'s size or z₃'s norm; "2KEY" remains an assumption.

**What it must not state.** That secrecy does not use dealing soundness: the echo fixes w but the adversary can still choose it when shares are inconsistent (referee of the dealing proof); the proof with masked combinations is being built. That release is guaranteed under partial synchrony: the chain rules are not implemented, and one schedule still gives the adversary alone the key of a decided identity.

**Numbers that moved.** Per release, per validator: +3.4 KB sent, +0.34 MB received at n = 100 (+6.9 MB at n = 2000); one more message delay. Certificate decoder: the term is (n − 2f)·n·q⁻³ per certificate per validator, not Q_H·q⁻³. Tests in the crate's library and the mutation count: `REP` §11.3. Timings (Table 4, n = 2000): still not re-measured since the blinding width rose.

### 9. After the referee's report and the echo (22 December 2026, proof lane `c1-proof2`)

`main.tex` is not edited by this lane. Sources: `V2/REFEREE.md` (§9 has the twelve changes), `V2/theorem.md` as rewritten for it, `V2/small-dealing-proof.md` and its `REFEREE.md`, the crate at `111f99f` (the echo and the decoder salt), `V2/scripts/gauss_tables.py` and `bound_terms.py`, and the session `C1_Release` with the new theories `C1_Decoder`, `C1_Decoder_Prob` and the rewritten `C1_Pool`, `C1_Quorum`, `C1_Instances` (report `ISA`-side: `lanes/L4-crypthol-games/report-isa-c1-3.md`).

Two states of the protocol are distinguished in `V2/theorem.md` and must be in the paper: **State E** (the crate at `111f99f`: the 384-projection dealing proof, and ζ only under a w that n − f validators echoed) and **State D** (State E with the dealing proof with masked combinations, `small-dealing-proof.md` §1; a module with tests at `19c0c89`, not yet used by `dealing.rs` when this was written). The paper should be written for State D once its commit exists and say in one paragraph what held in State E.

#### 9.1 The referee's twelve changes, and what is true now

1. **Theorem 2, the bound.** True as the referee wrote it, with two more terms inside the bracket: Q_id multiplies [Adv^NTRU(B3) + Adv^RLWE_{σr,4} + (Q_G + Q_X)·2^-256 + ε_gauss^enc + Adv^AEAD], where Q_X counts queries to SHAKE256 as the expansion of the encryption coins and ε_gauss^enc = 2^-170.6 is the narrow sampler on 5d samples. The NTRU term is Q_id·Adv^NTRU(B1) + Q_id·Adv^NTRU(B3); RLWE at σ₀ is one sample; 4ε + 2δ_hint. `V2/theorem.md` §3 has the bound with every term.
2. **ε_setup.** Now: n·Adv^SIG + N_e·(Adv^SKE + Q_H·2^-256) + N_h·ε_L + n·ε_gauss^dkg + P(2f+1)·ε_gauss^prep + 2(m_h − 1)·ε_conv + ε_cons + ε_dec. The soundness term is for consistency only, as the referee said, and its form depends on the state: State D, ε_cons = Q_O²·2^-255 + Q_O·C(n−1, f+2)·(M/q)^{t₁} (Theorem A's combination term; at most Q_O·2^-192 by the choice of t₁; 2^-194.8 and 2^-198.1 per query for Prep dealings at the profiles, with M = 13056 coordinates per dealing as built in `dealproof.rs`, `19c0c89`); State E, Q_O²·2^-255 + Q_O·C(n−1, f+2)·2^-384 at n = 100 and no proved term at n = 2000 outside Hold = H. The decoder term is ε_dec = N_dec·f·q^-3 + Q_O·n·2^-256 with the private salt of `111f99f` (N_dec decodings, online), not Q_H·q^-3. N_dec is not bounded by the code (`on_wcert` decodes every certificate it is sent until w is agreed); the figures take 2^64. The sampler terms are computed from a rebuild of the code's tables: 2^-138.9 per DKG dealing, 2^-133.1 (2^-133.5 at n = 2000) per Prep dealing; the referee's estimate was 2^-131. N_d = n + P(2f+1) dealings, two proofs per Prep dealing, one envelope per pair: as the referee wrote.
3. **Scope at n = 2000.** State D: none, the theorem holds for every schedule. State E: the restriction of the referee's §8 item 2 stands (every honest validator holds every qualified dealing of the DKG and of each released pool), **and the echo does not remove it**. The echo gives, for every schedule and with no assumption on the dealings, one w per pool for all honest ζ (machine-checked, `C1_Pool.unique_w`), so the two-certificate loss of s is excluded. It does not give which w: with shares on more than one polynomial the scheduler selects the certified w after the honest ω have shown the honest part of it, and Hyb4, Hyb5 and Lemma B do not cover a selected c₀. The dealing-proof referee reached the same conclusion independently. The paper must not say that the echo makes secrecy independent of the dealing proof.
4. **Hyb₁ text.** "The simulator interpolates every corrupt dealer's secret from f + 1 honest share-holders" is true in State D for every schedule and both n (Lemma W: all honest acceptors hold shares of one polynomial, fixed before R), and in State E for every schedule at n = 100 and for Hold = H at n = 2000. `V2/theorem.md` Hyb1 (d) is the text to follow; the count of honest DKG dealers is m_h = `min_honest_dkg_dealers`, not f + 1, and the loss is 2(m_h − 1)·ε_conv.
5. **(C1) to (C5).** As the referee wrote. (C4) is stated with m_h honest dealers (the code computes it so). (C5): the proved failure bounds 2^-142.5 and 2^-177.0 are for combined keys with independent coins and are unchanged by this pass.
6. **Slack paragraph and table.** As the referee wrote (Lemma D; 9.13 / 10.30 at 2^-128, 11.05 / 12.46 at 2^-192; γ = 12.6). Add the scope: the norm is proved for a secret fixed before the challenge, which in State D is every accepted dealing and in State E only a dealing accepted by f + 1 validators named in advance. Lemma D is for u ≥ 1.
7. **"The norm bound" in §gaps.** Obsolete as the referee wrote; replace by item 6's scope sentence.
8. **"Seed selection".** Obsolete as the referee wrote. The order requirement to state: vk only after the close, because Hyb8's reduction takes b from its RLWE instance (not because of Hint-RLWE, which the old text of `theorem.md` §5 said); and b must be the only certifiable value, which is Lemma W for the DKG. There is no echo for b.
9. **Release budget.** As the referee wrote (pool index, Lemma Q).
10. **Liveness item.** As the referee wrote. Add: with the echo, release takes one more message delay and n signed digests; if honest echoes split no ζ is sent from that pool, and the retry rule that would give the height another pool is still a design (`consistency-liveness.md`), not code.
11. **Game section.** Slot-bound mode excluded; signature and pairwise keys taken as given; the echo step is part of honest behaviour, with the echo record assumed durable (the crate keeps it in memory); statistical total at the full budget **2^-83.73 (P-R4096) and 2^-85.44 (N2000)**, dominated by N_h·ε_L (2^43 honest proofs at 2^-126.8 each), computed by `V2/scripts/bound_terms.py` at Q_O = Q_H = N_dec = 2^64.
12. **Table 4 and n = 2000 timings.** Not touched by this lane. They move again in State D (header 3.97 MB → 485 kB at n = 2000; `small-dealing-proof.md` §1.6, §5), and the echo adds a message.

#### 9.2 Machine-checked statements the paper may now cite (in addition to §7.1 item 2)

- **Proposition 7 at any n.** `quorum_intersection_gen` (no relation between n and f); `certificate_unique` now reads: among n received values at most one polynomial of degree ≤ f has q agreements when 2q ≥ n + f + 1 (the old statement, n ≤ 3f + 1 with 2f + 1 agreements, is `certificate_unique_tight`). The code asks for 2f + 1 agreements at every n, so at n = 2000 uniqueness of a certificate's value rests on the honest values lying on one polynomial, not on counting; `inconsistent_shares_two_certificates` is the algebra of the referee's two certificates.
- **Theorem 1 of the paper (pool machine) at any n ≥ 3f + 1, with the echo.** `C1_Pool` is no longer over locale `bft` (n = 3f + 1) but over a locale `consensus` with n a parameter; every `bft` model is one (`bft_consensus`). New: `one_echo_per_validator`, `double_echo_is_corrupt`, `quorum_digest_unique`, `one_digest_per_pool`, `unique_w`, `honest_echo_decided`, `honest_release_shares_one_high_part`, `two_releases_unreachable`, `honest_quorum`. `certificate_slot_unique` is now proved from agreement (true at every n); `two_certificates_need_equivocators` keeps its count only for n ≤ 3f + 1. Instances: `c1_pool_tendermint` (n = 3f + 1), `c1_pool_decide_oracle` (any n, the game's Decide oracle), `c1_pool_profiles` ((100, 33) and (2000, 666)), `release_reachable`.
- **The decoder** (new theories `C1_Decoder` and `C1_Decoder_Prob`, for Theorem 8 and for ε_dec): `decode_comb_exact`, `decode_comb_honest`, `decode_comb_wrong_prob` (f·q^-k for k uniform combinations), `decode_comb_complete`. Table 2's row "Agreement at degree f … Not the decoder" changes: the decoder's rule is modelled as coded and exported for the conformance tests; what is not checked is that the coefficients are uniform and independent of the rows (random oracle, salted seed) and that `gao_decode` meets its specification.

#### 9.3 Proposition 10 (the one-message barrier) after the related-work revision `ec7de3d`

Verdict on the revised closing sentence of §7.3 ("It applies to any scheme in which release is one message and a key is a mask dealt before the identity is known plus the long-term secret times a public challenge, with one identity per pool, because every such scheme has a relation of the form above"):

- **The restriction is right in direction and the new paragraph on Bendlin–Krehbiel–Peikert is accurate** (2013/419 read for it: the online correction is a sum of pre-shared y_{j,v} = [R; I]·(e_j ⊗ z_{j,v}) with secret Gaussian z, one queue per coordinate and residue; the syndromes of the perturbation are public; no term "secret times public challenge", so no kernel relation with public coefficients).
- **It is not exactly what Proposition 10 proves.** The proposition is stated and proved for C1′. Its proof uses more than the relation for honest keys: (i) the relation's right side must bind the simulator across the L rewound releases, which needs the challenge c₀ and the identity block of every identity to be public functions of the dealing and the identity, fixed before the release (in C1′: w^{01} is published at Prep, x_id is a hash); (ii) the L challenges must be pairwise different (in C1′ from the hashed x_id; this is the term L²((2β+1)/q)^d); (iii) bounded keys; (iv) no trapdoor for [1 | a | b − β]. "Mask plus secret times a public challenge" gives the relation and, read strictly ("public" = a public function of dealing and identity), (i); it does not give (ii). **Suggested sentence:** "The same argument applies to any scheme in which release is one message, the challenge and the identity-dependent block of every identity are public functions of the dealing and the identity, different identities have different challenges, and a key is a mask dealt before the identity is known plus the long-term secret times that challenge: every such scheme has a relation of the form above whose right side the simulator has fixed before it is asked for a key." The reason clause "because every such scheme has a relation of the form above" should carry the last eleven words.
- `V2/theorem.md` §8 now says this under "What the proof uses of C1′", and its MSIS norm is corrected to 2B_z + β√d, the paper's figure (the file had 2B_z, which forgot the public low parts c₁).
- The proposition and its proof in `main.tex` need no change.

### 10. After the small dealing proof (22 December 2026, lane `c1-dealproof`)

`main.tex` is not edited by this lane. Sources: `V2/small-dealing-proof.md` (§10 is the proof as built), its `REFEREE.md`, `V2/IMPLEMENTATION_NOTES.md` §9, `V2/spec.md` §0.4 and §4 step 2, `REP` §12; the crate at `acc1c61`. This is the "State D" of §9: it is now the code.

#### 10.1 What changed in the scheme the paper describes

- **The dealing proof.** A dealer no longer publishes the 384 projection polynomials of each sharing. It commits to every party's shares of all its secrets, their blinding vectors and t₁ uniform masks in one Merkle tree, and publishes: t₁ *masked combinations* g_c = μ_c(X) + Σ_j γ_c^j·z_j(X) of all M committed coordinates, with γ derived from the root; then, per secret block, the *norm vector* v₀ = R·x + y with R derived from the root and the digest of g; then four *projected combinations* D_c·(R·x(X) + y(X)) without their constant terms, with D derived from the root, g and v₀. A receiver checks its leaf, the t₁ masked combinations of its own shares against g at its point, and the four projected combinations of R·x_i + y_i against D·v₀ plus the published polynomials at its point. Anyone checks lengths, ranges and ‖v₀‖ ≤ B′.
- t₁ is the least t with C(n−1, f+2)·M^t·2^192 ≤ q^t: **6 at n = 100, 42 at n = 2000** (M = 13,056 for a Prep dealing, 8,576 for a DKG dealing).
- Complaints, answers, qualification, blame, the matrices, the blinding widths, B′, the detection lemma and the slack (11.05 and 12.46) are unchanged.

#### 10.2 What the paper may state

1. **Share consistency for every schedule, at both profiles** (Theorem A of `V2/small-dealing-proof.md`, as built in its §10.2; the referee found no gap). Except with probability Q²/2^255 + Q·(2^-191 + q⁻⁴) over the random oracles, Q the number of hash queries: for every header, all honest validators that ever accept the dealing (directly, through an answer, or late) hold shares of one polynomial of degree ≤ f, provided f + 1 of them accept; that polynomial is fixed by the root and g before any matrix is drawn; the published norm vector is its projection; and its secret has norm below B′/√41.80. No assumption on who accepts or when. With the 384-polynomial proof this was proved for an adversarially chosen set of acceptors only at n = 100.
2. **Consequences**, stated in `V2/theorem.md` (State D): one w per pool and the norm bound of every qualified dealer with f + 1 honest holders hold under partial synchrony too, and the n = 2000 restriction of §9.1 item 3 goes for the code as it is. The echo remains in the release path.
3. **Privacy of an honest dealing is what it was**: the header is a randomized function of (R, v₀) and the corrupt parties' openings; the masks make g uniform given those. Lemma L holds as stated; no estimate moves.
4. **Sizes** [the crate's formulas and real messages, compared byte for byte with `small-dealing-proof/bounds.py` §7]: Prep header 202,574 → 12,863 B at n = 100 and 3,973,454 → 267,791 B at n = 2000; Prep envelope 100,383 → 100,168 B and 102,399 → 102,336 B; DKG header 102,990 → 8,928 B and 1,988,430 → 244,169 B.
5. **Traffic per validator per pool** (committee 2f + 1): **19.36 MiB → 7.22 MiB at n = 100; 5.06 GiB → 470.5 MiB at n = 2000** (headers 340.4 MiB, of which the masked combinations 276.0 MiB; envelopes 130.1 MiB). DKG: 16.1 → 7.15 MiB and 3.83 GiB → 594.7 MiB. A committee member still sends about what it did (9.57 MiB, 195.5 MiB): the envelopes dominate what a dealer sends.
6. **Times** [one isolated x86 core at 4.0 GHz, before and after in turn; `REP` §12.3]: checking one Prep dealing from the network 2.78 → 2.57 ms at n = 100 and 10.82 → 3.85 ms at n = 2000; a pool on one core 0.186 → 0.172 s and 14.4 → 5.12 s; on three cores 0.071 → 0.067 s and 5.15 → 1.79 s (the 5.15 s is the earlier measurement, not run again). Dealer: 128.6 → 121.3 ms and 1.84 s → 1.84 s.

#### 10.3 What the paper must not state

- That the proof is ENP24's V3S with 384 rows: the matrices and the norm test are, the published polynomials and the soundness argument are not. ENP24's theorem is for a set of acceptors fixed before the sharing.
- That the search for an accepting inconsistent set against four projected combinations alone "has no known algorithm": the referee gives one at about 2^112 for n = 2000. The paper should not present a proof without masked combinations as an option at n ≥ 1000 unless every honest validator is assumed to accept.
- That the 470.5 MiB is a floor: two ideas are not designed (digests of g on the board with the polynomials in the envelopes; a matrix shared by a pool).
- Figures for the nonce-matrix variant (`research/c1-nonce-matrix/REPORT.md`) as current: they were taken with the old proof.

#### 10.4 Numbers in the paper that moved

- Table 4 and every header, envelope and per-pool traffic figure; §1 item 4's arithmetic (67 × (202,574 + 100,383) B and 1333 × (3.97 MB + 102.4 kB)) becomes 67 × (12,863 + 100,168) B = 7.22 MiB and 1333 × (267,791 + 102,336) B = 470.5 MiB.
- The dealing timings above; this also re-measures the dealer and the check after the blinding width rose (§5 item 1, §7.3, §8), for the dealing rows only. Release-path rows were not measured by this lane.
- Tests in the crate's library: 76 (72 run by the `c1v2_` filter with the slow ones, 3 ignored, 1 outside the filter). Mutations: 84 entries, 84 killed (`REP` §12.5).
- The switching commit is `acc1c61`. `V2/theorem.md`'s State D is the crate from that commit on; its State E is the crate before it.

### 11. After the chain rules (22 December 2026, code lane `c1-rules`)

`main.tex` is not edited by this lane. Sources: the crate at `b87366f` (`chain.rs`, `validator.rs`), `V2/consistency-liveness.md` (§2.7 the rules, §2.7.1 the rules as built, §2.8 and §2.9 the proofs, §2.11 the tests), `V2/spec.md` §0.4, `REP` §13.

**What the paper may now state.**

- *Release.* A decided height is released by a pool that the chain's state assigns to it at or after its decision. If the key is not on chain T blocks later the height is given another pool; pools come from numbered sessions that the chain opens, each with four rounds of R blocks. Under partial synchrony, with the assumptions on the chain of `consistency-liveness.md` §2.9 ((CL), (SG), (BG)), every decided height is eventually released (Theorem R there, proved on paper). This is code and it is tested at toy size (n = 7, degree 256), including one run that starts with an unusable pool, a missing pool and a late envelope under a random schedule and then stabilises.
- *One key per identity.* The key of id_h is the first valid key recorded on chain for h. All validators and all readers of the chain use that one. This removes the disagreement of Theorem K2 for readers of the chain without Assumption 2KEY; for a key taken from anywhere else, 2KEY or the bound of Proposition K3 (a) is still what there is.
- *The budget.* At most Q pools are ever assigned to heights under one master key, and an honest validator sends ζ only on an assigned pool. Q counts attempts, not heights. Sessions are opened at most m per block, so the budget lasts at least Q/m blocks whatever the network does.
- *Blame.* A signed ω, ζ or vk off a certified polynomial convicts its signer, and an honest validator is so convicted only if the dealing proof failed for a dealing it accepted (Theorem A's ε_A) or the decoder's combinations did (q⁻³ per decoding).

**What it must state as a limit.**

- *The adversary can be first.* Before the network is synchronous, f corrupt validators and the scheduler (one withheld envelope, one delayed complaint, ζ withheld) obtain a key of a decided identity T blocks, plus the time of one release, before any honest validator holds one. No honest validator is ever without a key for good. The paper's liveness statement must be "released to everyone, eventually", not "released to everyone at the same time".
- *Two keys can exist for one identity* (one per completed attempt). They are both valid; a ciphertext made by colluding dealers and sender could be accepted by one and rejected by the other (Proposition K3 (c)), which is why decryptors read the key from the chain.
- *The chain is assumed.* The crate's consensus has no inclusion bound and no block interval; R, W, m, T and the retransmission interval are parameters without derived values. The paper must present them as conditions on a deployment ((SG): a round outlasts delivery plus inclusion).
- *When the budget is spent, heights wait.* Replacing the master key is not specified.
- *Slot identities.* The mode in which ω is sent when the pool is dealt is removed from the code: the chain binds a pool to a height at the decision. Identities that are a function of the height alone remain possible, with the release after the decision; the security game still does not cover identities known before the pools are dealt.

- *The echo record.* The one-w-per-pool argument assumes an honest validator never echoes twice for a pool. The crate keeps the record in memory and gives it to the deployment to store; a validator that restarts without it abstains for the pools assigned by then. The paper should state the assumption as "the echo record is durable, or the validator abstains", not as a property of the code alone.
- *The decoder's term.* The number of certificate decodings per validator and height is now bounded by the protocol: n − 2f for ω and n − 2f for ζ per attempt, and 8 certificates received from others per height. N_dec in ε_dec is that number times the heights, not the adversary's message count.

**What it must not state.** That the rules' proofs are machine-checked: `C1_Pool` still has the pool map as an injective function of the height, and Lemma I and Theorem R are on paper. That anything about the rules was run at degree 4096 or with more than seven validators. That the pipelined carriage was analysed with a retry.

**Numbers.** `Done` is 48,717 B per height on chain at P-R4096, checked by one `KeyValid` of 0.57 ms; applying a block costs 0.58 ms with a `Done` in it and under 2 µs without. A height whose pool is unusable costs T blocks and one more pool, 7.22 MiB of Prep traffic per validator at n = 100. Echo: one message delay, one signature and n − 1 verifications per validator and height (13.8 ms at n = 100, from 0.58 ms and 0.134 ms). All from one run of the benchmark at n = 100 in a shared build slot (`REP` §13.4); nothing at n = 2000.

## Small committees, durable state, separate processes (lane `c1-usable`, 22 December 2026)

Source: `docs/reports/pqtr-c1-v2.md` §14; `docs/c1/v2/params.md` §7.6; `docs/c1/v2/IMPLEMENTATION_NOTES.md` §10. `main.tex` was not edited.

**Numbers.**
- Profiles for n = 4 (f = 1) and n = 7 (f = 2): P-R4096 with the mask width the least for (C4) with n − 2f honest DKG dealers, 2^37.72 and 2^37.41 (P-R4096: 2^37.05). q, β, the release budget 2^36, the ciphertext (74,400 B) and the release messages (ω 34,687 B, echo 3,423 B, ζ 65,919 B with signatures) are P-R4096's.
- Decryption failure, proved (the bound of `decfail.py` without assumptions on the rounding errors): 2^-515.2 (n = 4) and 2^-496.3 (n = 7) per ciphertext; P-R4096 2^-142.5.
- Estimates (lattice estimator, MATZOV / Core-SVP): key RLWE 245.9 / 222.8 for both, as P-R4096; MSIS at 2·B_z 303.1 / 281.2 and 302.8 / 280.9. Ciphertext and NTRU instances are P-R4096's.
- Dealing at n = 4 and 7 (with the key commitments and the DEM envelopes of `usable.md` E3, E4): Prep header 9,560 and 9,755 B, envelope 99,857 and 99,921 B, 5 masked combinations; a seat receives 328,251 and 548,380 B per pool (committee 3 and 5). A header carries 32·n bytes of key commitments (3,200 B at n = 100, 64,000 B at n = 2000).
- On one host over loopback, one process per seat, under a load of 29 to 58 on 24 threads: from the assignment of a pool to a seat holding the key, median 147 ms at n = 7 and 227 to 684 ms at n = 4 in runs with every seat up (maximum 4 s); one transmission of a release is 312 kB (n = 4) and 624 kB (n = 7) received per seat, and the runs received 0.41 to 0.98 MB per released height with retransmissions.

**What the paper may state.**
- The scheme has parameter sets for committees of four and seven with the same proved conditions (C1) to (C4) and a proved decryption-failure bound, and the same security estimates as the n = 100 set; the only change is a wider mask.
- An implementation keeps its state on stable storage, writes each record before the message that depends on it leaves, and resumes after a crash without a second echo for a pool, without a second vote in a round, and with the height's key; these were tested by killing a process at each point of a release, in the simulator at degrees 256 and 4096 and as separate processes.
- A validator restarted from an older copy of its state stops when another validator shows it a message it signed that its copy lacks; the paper must add that this needs such a message to be in one of f + 1 answers, so a deployment must not restore a validator from a backup.
- The protocol ran with four and seven validators as separate processes over authenticated TCP links, with key generation, Prep sessions opened by the chain at degree 4096, consensus and release, one validator silent or one restarted (both at n = 7).

**What it must not state.** That key generation runs over a network without synchrony (it ran in fixed synchronous rounds); that the timings are those of a quiet machine or of a wide-area network (one loaded host, loopback); that a restart from an older copy is always detected.

**The echo record** (the limit stated above, "The echo record", is superseded): the record is now written to stable storage by the crate before the echo leaves; what remains is the backup case.
