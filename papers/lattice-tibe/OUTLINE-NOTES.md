# Lattice threshold IBE paper (C1): claims, evidence, pending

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

## 1. What I checked myself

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

## 2. Machine-checked and paper-proved, as the paper states them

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

## 3. Claims and evidence

### Abstract, §1
- Sizes and the 19.4 MiB / 5.1 GiB figures: `REP` §4.1 (RAN-LANE, at `bd3400f`), `V2/IMPLEMENTATION_NOTES.md` §4.
- "any f+1 validators hold the trapdoor": `V2/spec.md` §1; test `c1v2_f_plus_1_long_term_shares_are_the_trapdoor` (RAN-LANE).
- Herold's requirements: `L1/ethresear-26040-herold-post.txt`, first 9,000 characters READ-ME; the list of requirements as
  `STIBE` and `EFB` quote it (READ-LANE).

### §2 The scheme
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

### §3 Timing
- The rule: companion paper `papers/consensus-release/main.tex` §3.3 (READ-ME).
- The earlier design's three faults: `V2/spec.md` §0 rows 4 and the `L20` findings it cites (READ-ME of the table; `L20` head only).
- Theorem 1: `C1_Pool.thy` (READ-ME statements, RAN-ME build). "Random difference is a unit except with probability about d/q":
  `ISAREP` finding 4 (INFERRED-LANE; it is the union bound over d slots).

### §4 Security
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

### §5 Committee size
- `AUD` P0-1 (READ-ME in full), `V2/IMPLEMENTATION_NOTES.md` §2.6, `REP` §0 second answer; test
  `c1v2_prep_pool_needs_an_honest_qualified_dealer` (RAN-LANE, attack fails with the rule and succeeds without).
  The second path (share opened in answer to a complaint): `REP` §0, `V2/IMPLEMENTATION_NOTES.md` §1 item 1.

### §6 Cost
- Table 3: `REP` §4.1; `V2/IMPLEMENTATION_NOTES.md` §4 for n = 2000 (arithmetic on message sizes measured at `6e3af93`).
- Table 4: `REP` §4.1. **It mixes two code states**: certify, combine and evidence rows are the `19ebaa3` figures (random
  combinations in the decoder); the rest are `bd3400f`. Both runs were on loaded hosts.
- n = 2000 per-operation figures: `REP` §4.2 (RAN-LANE, at `6e3af93`, loaded laptop). The 10.8 ms / 14.4 CPU-s / 2.9 ms
  figures: `BD` §4 (RAN-LANE on an idle core, after the kernel change `b886610`).
- "Where the bytes go" for the ciphertext: `V2/params.md` §4; `L22` §2.1 for the role of each block.

### §7 Structure
- The four requirements on a mask: `C1_Algebra` (two releases, known pool), `V2/theorem.md` C4, `V2/spec.md` §7.
- Proposition 9: `TPRF` §3.2 states it with a three-point argument that is valid only for f = 1 (for f ≥ 2 any three values lie
  on a polynomial of degree f). The paper's proof uses f + 2 points and the hyperplane of the punctured code. Mine, checked by
  nobody else.
- "Inexact shares decode", the 690-bit modulus: `TPRF` §2.1, §3.3 (RAN-LANE at toy ring degree, real n and q).
- Proposition 10: `V2/theorem.md` §5 (Theorem 2′). I restated "valid" as "passes KeyValid with the public c0 and x_id" and
  the norm as 2 B_z + β √d (the first coordinate of the kernel vector is z0 − c1). The scope paragraph and the three escapes:
  `L22` §4 (INFERRED-LANE). **Left out on purpose**: `L22`'s remark that the simulator of Bendlin–Krehbiel–Peikert Theorem 3.3
  looks distinguishable. Nobody read their Appendix A; the paper makes no claim about that proof.

### §8 Variants
- C1″: `NM` (READ-ME in full). C1′ as defined in the paper is `V2/theorem.md` §5's (hashed x_id, identity column kept);
  `L22`'s C1′ has no identity block and its 22 KiB figure is not used.
- Threshold PRF, C1-S, C1-R, large modulus: `TPRF` (READ-ME in full).
- S, ramp-packed wraps: `STIBE`, `EFB` §3 (READ-ME). Synchronous-signature encryption and the hinTS map: `EFB` §4
  (READ-ME; sizes are INFERRED-LANE from the published parameters with an inferred rank).
- Slot-bound mode: `V2/IMPLEMENTATION_NOTES.md` §1 item 11; `L22` §3.1; `AUD` P2-10 (outside Theorem 1).

### §9 Comparison
- Companion figures from the abstracts of `papers/threshold-mlkem/main.tex` and `papers/silent-release/main.tex` (READ-ME).
  ML-KEM-768 ciphertext 1,088 B is FIPS 203 (from memory; the companion's "1,120 bytes with the share" agrees).

### §11 What would change the picture
- Smaller proofs, and why one combination across dealers fails: `BD` §2, §5 (INFERRED-LANE; no proof, no code).
- Extraction dealing, inter-pool packing leak: `L22` §3.2, §3.3 (packing leak RAN-LANE; the rest INFERRED-LANE).
- Smaller ring: `L22` §3.4 and `EST` §4. Keys independent of the trapdoor: `L22` §5.3 (sketch).

### §12 Limits, quantum paragraph
- `EST` §8; `AUD` P2-11. READ-ME: the abstract of the Anthropic manuscript in paperbin, the relevant passages of the CIRG
  statement in paperbin, the abstract of 2026/3208. The "q ≥ 2^72 H²" condition: `EST` §8 (READ-LANE of Theorem 1 there).

## 4. Where the paper departs from `V2/theorem.md`, and other defects to fix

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

## 5. Pending before deposit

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

## 6. Not read for this draft

`docs/c1/proof_and_attacks.md`, `definitions_and_games.md`, `parameters.md` (v1); `docs/reports/carbon-c1.md`;
`docs/c1/v2-2f/`; the audits `L6`, `L11`, and the reports `L13`, `L15`, `L16`; `L20` beyond its first 45 lines; `L1/report.md`
beyond its first 40 lines and `L1/attack.md`; the crate's source beyond `params.rs` and the head of `ibe.rs`; the test files;
any cited paper beyond its first page, except the three abstracts named in §3. `BD` beyond §0 to §5.

## 7. After the proof-and-fix pass (22 December 2026, later the same day)

Written by the lane that closed §4 and §5 items 3 to 6 of this note. `main.tex` is unchanged and now describes an earlier state of the code and of the proof in the places listed here. Sources: `V2/theorem.md` (rewritten), `V2/params.md` §7, `V2/IMPLEMENTATION_NOTES.md` §7, `V2/consistency-liveness.md`, `EST` §10, and in the workshop repository `lanes/L4-crypthol-games/report-isa-c1-2.md` with its logs.

### 7.1 What the paper may now state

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

### 7.2 What the paper must not state, or must state as open

1. **"One key accepts, another rejects" is not excluded.** `KeyValid` bounds only the total norm. A second valid key for an identity is a short kernel vector of F_id; a trapdoor holder (f+1 colluders) has one and can make it fail decryption with probability about 1 (Proposition K3 (b), run on a degree-256 model of the decryption path, not on the Rust code). For |C| ≤ f the absence of a second key is an assumption with no reduction ("2KEY"); a posted key (`PostedKey`) is accepted on `KeyValid` alone. Reading the key from one agreed place removes the split. Two checks in `key_valid` (‖c₀‖∞ ≤ M, ‖z₃‖₂ ≤ B₃) would make the decryption bound hold for every vector that passes; **not implemented**.
2. **Guaranteed release under partial synchrony is not a property of the code.** The rules of `consistency-liveness.md` §2.7 are not implemented. Two schedules found there let the adversary alone obtain a key while no honest combiner does (corrupt validators send ω and withhold ζ when one honest validator lacks the pool; a validator two heights behind drops the others' ω). Both are read from the code paths, neither is a test yet.
3. **The release budget is by pool index** (pools 0 … Q−1), not a count per validator; with the per-validator count the adversary could collect up to (n − f)·Q hints (`V2/theorem.md` Lemma Q). The paper's sentence on the release counter changes.
4. Decryption failure for a key dealt *after* the ciphertext is public by dealers who can predict the identity has no bound (`V2/params.md` §7.3 (ii)); it lets a sender spoil only its own ciphertext.
5. NTRU is estimated for Gaussian (f, g), not for the law after the generator's three acceptance tests.
6. No cold reading by a second reader of `V2/theorem.md` or of the new Isabelle statements has happened. §5 items 4 and 5 of this note stand; item 6 is done by one lane and wants that reading.

### 7.3 Numbers in the paper that moved

- Table 1 (σ_p,deal; slack; B_z), the slack sentence, Table 2, the MSIS and n = 2000 estimator figures, the decryption-margin sentence, the DKG header size (32 bytes smaller, no reveal message).
- Table 4 and the n = 2000 timings: the blinding width rose 12 to 15 % (B_R) and the dealing digests changed; sizes are unchanged, times are not re-measured (§5 item 1 stands).
- Tests: 55 in the crate's library; mutations 43. §5 item 2 is done at the commit of this pass: `REP` §10.2 (50 fast tests passed, 2 slow by name, 6 pin tests, 43 of 43 mutations killed: 39 in the full run and the four added after it in a second run).

## 8. After the fix pass (22 December 2026, evening)

Sources: `V2/spec.md` §0.3 and §8, `V2/IMPLEMENTATION_NOTES.md` §8, `V2/consistency-liveness.md` §2.11, `V2/REFEREE.md`, `REP` §11. `main.tex` is unchanged.

**What changed in the scheme the paper describes.**
- Release has three steps after the decision, not two: ω, a signed echo of digest(w), ζ. ζ is sent only for a w that n − f validators echoed. The paper's "decision + 2 delays" is decision + 3; the pipelined variant has ω and the echo on the votes of h+1 and ζ standalone.
- `KeyValid` is three bounds: ‖z̄‖₂ ≤ B_z, ‖c₀‖∞ ≤ M, ‖z₃‖₂ ≤ B₃. The proved decryption-failure figures (2^-142.5, 2^-177.0) are now about every key that passes it.
- ω, echo and ζ are retransmitted while a validator has no key.

**What the paper may state.** With at most f corrupt, all honest ζ of a pool are computed under one w, by quorum intersection alone (n − 2f ≥ f+1), with no assumption on the dealings. Two valid-looking keys that disagree on accept or reject can no longer differ in c₀'s size or z₃'s norm; "2KEY" remains an assumption.

**What it must not state.** That secrecy does not use dealing soundness: the echo fixes w but the adversary can still choose it when shares are inconsistent (referee of the dealing proof); the proof with masked combinations is being built. That release is guaranteed under partial synchrony: the chain rules are not implemented, and one schedule still gives the adversary alone the key of a decided identity.

**Numbers that moved.** Per release, per validator: +3.4 KB sent, +0.34 MB received at n = 100 (+6.9 MB at n = 2000); one more message delay. Certificate decoder: the term is (n − 2f)·n·q⁻³ per certificate per validator, not Q_H·q⁻³. Tests in the crate's library and the mutation count: `REP` §11.3. Timings (Table 4, n = 2000): still not re-measured since the blinding width rose.
