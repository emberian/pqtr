# Notes to the paper "Stock ML-KEM Keys Without a Dealer"

A working note, not part of the paper. `PQTR/` is this repository, `CR/` is `docs/papers/consensus-release/` of the
dregg-winter-workshop repository (theories under `CR/isabelle/`). The plan is `PLAN.md`, the comparison with the
old draft `COMPARE.md`, the vocabulary `TERMS.md`. Older notes are in `OUTLINE-NOTES.md`; where they disagree
with this file, this file is current.

## 1. Where the old draft and a source disagreed (the source won)

| Old draft | Source | Paper |
|---|---|---|
| z = SHAKE256(tag, ek, ŝ), with a random-oracle step in the companion paper | `PQTR/docs/reports/pqtr-mpc-improve.md` §11.1: z is the integer of 34 shared uniform field elements modulo 2^256 (`release::z_from_shared`) | Section 2, equation (1); Result 1 (`z_of_uniform`) |
| "ek determines ŝ, probability 2^-4117" | the same report tags the estimate as inferred; no script | not stated. Section 2 says a candidate ŝ can be tested against ek; Result 8 names "only the key passes the key check" as an assumption |
| release share 1,152 bytes; packed 144 and 9 bytes | `PQTR/docs/MPC_BENCH.txt`; `PQTR/docs/threshold-mlkem-checks/numbers.out` | 1,203; 195 and 60 bytes |
| wrong voters named on 2f agreeing votes; release from f + 1 right votes | §11.1, §12.1, §13.2 of the same report: nothing is released below 2f + 1 agreeing votes | Section 5, the count rule, equation (2), Table 2 |
| packed release needs "96 of 100 and 1,904 of 2,000" votes | `PQTR/docs/reports/pqtr-mpc-pk.md` §9.1: these are limits of the decoder's parameters and no longer release conditions | not in the paper |
| 26.8 kB and 4.5 kB per validator per key | `PQTR/docs/MPC_BENCH.txt`: 27,519 and 4,617 bytes | 27.5 kB and 4.6 kB, ratio 5.96 |
| Theorem 2, with three theorem names for the relay defect, the disputed pair and the abort | none of the three exists; `OUTLINE-NOTES.md`, "mpc-proof4: dispute theorem names" | Result 6 and Appendix A.7 with the names that exist |
| a silent validator is blamed and slashed | `pqtr-mpc-improve.md` §12.2: two sets, only wrong posts are slashed | Section 4, "Blamed and absent" |
| "No theorem covers the packed protocol" | `OUTLINE-NOTES.md`, "mpc-proof4: what the papers may state", part B | Result 7 and Appendix A.8: what is machine-checked, statement by statement, and that no theorem covers the whole |
| the active theorem "discharged for one family of deviations", C2 and C3 not covered | `CR/lanes/L4-crypthol-games/report-isa-mpc-4.md`: `core_active_secure` with five error components | Result 3 |
| "No single statement composes these results with the consensus model" | `Composed_Seeded_Z.thy`, `Composed_Dealt.thy` | Result 4 |
| the claim of the packed opening is accepted with at most τ members missing | `pqtr-mpc-improve.md` §13.3: τ + D_c + 1 members must take part | Section 7; Appendix A.8 (`opening_quorum`, `claim_accepted_sound`) |
| one draw of the packed release loses the key with probability below 10^-39 | `pqtr-mpc-pk.md` §9.1 as corrected; `parallel_errors_defeat_one_draw` | Section 7; Result 8 |

Two things in the paper are argued by this rewrite and not taken from a source as written.
- The proof of Theorem A.16 (the bound for corruption after the coin) is written out in Appendix A.4 from
  `CR/lanes/L4-crypthol-games/isa-mpc-4-logs/unfinished/late-corruption-proof.md`, with the induction of Step 2
  made explicit (threshold R·τ·|K|^(R−1) on the number of close combinations). The Isabelle text of the same
  proof (`Proximity_Gap.thy`, same directory) is not checked.
- "The challenges on which an error goes undetected include two events of probability ε each" (Section 6) is the
  two inclusions of `late_corruption_second_shot`; the probability of their union is not a theorem.

## 2. Evidence for what the paper states

Numbers. Every number with a unit, and every table entry, is printed by
`PQTR/docs/threshold-mlkem-checks/numbers.py` (output `PQTR/docs/threshold-mlkem-checks/numbers.out`: sizes of shares, degrees and quorums, the
error terms, the bounds of the packed release, the distance of z, the ratio 5.96) or is in
`PQTR/docs/MPC_BENCH.txt`, which `PQTR/crates/pqtr-mpc/research/bench.sh` writes (traffic, rounds, aborted
sessions, complaints, the opening on the chain, release times). The row for n = 2000 of Table 3 is from the last
part of `MPC_BENCH.txt`, measured on 21 December and not run again.

Tests named by what they show (all in `PQTR/crates/pqtr-mpc/src/`):
- the tolerance of a release, both sides of the boundary, n = 100 and 2000:
  `release_tolerates_exactly_n_minus_2f_minus_1_missing_or_wrong_voters`,
  `the_release_boundary_is_2f_plus_1_right_votes_in_both_modes`;
- the chosen z: `a_chosen_z_would_let_its_author_decide_at_release_whether_a_transaction_opens`;
- blamed and absent: `silence_is_absence_and_only_a_wrong_post_is_slashed`;
- final rounds: `a_party_that_is_handed_a_stale_chain_does_nothing_and_is_not_blamed`;
- the record that outlives a restart: `fault_records_outlive_a_run_and_a_restart`;
- wrong shares hidden together: `wrong_votes_that_hide_together_cost_a_draw_and_each_multiplicity_has_eight`,
  `hidden_wrong_votes_that_decode_to_another_polynomial_are_drawn_again`.

Sparse dealing (Section 7, "Committees above n = 2,000"; Appendix B.2; limitation 4), added 23 December. The crate
is `PQTR/crates/pqtr-sparse`; its state is section 5 of `PQTR/crates/pqtr-sparse/HANDOFF-SPARSE.md`, which
supersedes the sections before it.
| Paper | Source |
|---|---|
| n + ℓ <= 3,329 over GF(3329); 11,082,240 nonzero points of GF(3329^2), order 2^9 · 3^2 · 5 · 13 · 37, 3 bytes a share | `PQTR/crates/pqtr-sparse/src/packed_kem.rs` (module text, `FP2_MUL_ORDER`, `Fp2`); test `fp2_generator_order_codec_and_vandermonde_extraction`; `PQTR/docs/threshold-mlkem-checks/sparse_kem.out` |
| Bluestein evaluation as one convolution of length n + 2D modulo a 61-bit NTT prime | `PQTR/crates/pqtr-sparse/src/packed_kem.rs` (`BluesteinFp2Domain`, `Q_LIFT61`); test `fp2_bluestein_matches_horner_and_fast_lagrange_interpolates_packed_slots` |
| the cohort of the key-generation path is the one sized for extraction (`vandermonde_cohort_params`), not the cohort of 390 of the signing pools (`cohort_params`) | `SparsePackedKemCost` and `SparsePackedKemSession` in `PQTR/crates/pqtr-sparse/src/packed_kem.rs`, read on 23 December after the crate's last change |
| expected dealers, corrupt-winner bound t, yields (3,242.0, 1,528, 1,714 and 64 at n = 100,000) and every entry of Table 11 | `PQTR/docs/threshold-mlkem-checks/sparse_kem.py`, output `PQTR/docs/threshold-mlkem-checks/sparse_kem.out`: it follows `vandermonde_cohort_params` (`PQTR/crates/pqtr-sparse/src/sortition.rs`) and `SparsePackedKemCost` line by line, reads the constants from the sources, and asserts that it equals what the crate's benchmark `PQTR/crates/pqtr-sparse/examples/sparse_bench.rs` printed (sections 2.1 and 5.4 of `HANDOFF-SPARSE.md`: the cohorts, and 921.6, 1,220.4, 1,424.7 B with factors 2.6, 7.0, 36.2). The silent column and the rows n = 100 and n = 2,000 are printed by the script only |
| the session the crate executes, its degree test (3329^-12 < 2^-140), what is rejected | `PQTR/crates/pqtr-sparse/src/packed_kem.rs` (module text; `verify_packed_check`, `reconstruct_packed_slots`, `vandermonde_extract_fp2`); tests `sparse_packed_session_deals_checks_extracts_and_reconstructs`, `packed_check_rejects_bad_dealers_bad_envelopes_and_bad_openings` |
| the runs at n = 64 and n = 256 (60 and 196 dealers, 39 and 111 sharings, 417.9 and 2,642.5 ms, 15,540 and 63,308 B, 15,528 and 16,051 B) | section 7 of `PQTR/crates/pqtr-sparse/research/bench.out`, a saved run of `sparse_bench` (the last table of section 5.4 of `HANDOFF-SPARSE.md` reads it) |
| 20.6 ms at n = 100,000, and 0.44, 2.32, 4.98 ms; the machine | section 3 of `PQTR/crates/pqtr-sparse/research/bench.out` (20.575, 0.441, 2.318, 4.976 ms; single thread) and its header lines. Section 2.2 of `HANDOFF-SPARSE.md` holds an earlier run on another machine, which the paper no longer uses |
| what the crate assumes (the ticket shuffle, delivery that hides the dealer, one process, no dispute path) | `PQTR/crates/pqtr-sparse/README.md`, "Assumed or modelled"; section 5.5 of `HANDOFF-SPARSE.md` |
| the Lean statements in limitation 4 | `anonymous_sortition_128bit_survivor_bound`, `rank_closed_cut_128bit_survivor`, `binTailW_chernoff` of the Lean 4 module `PanZk.Bushel.SparseDealing` (workshop repository, `panzk/lean/PanZk/Bushel/SparseDealing.lean`), statements read on 23 December; the file has no `sorry`. It has no certificate for the corrupt-winner tail at the thresholds of this cohort, and no theorem about the extraction or the Bluestein evaluator; the paper says so |

Theorems. Every name in typewriter in `main.tex` and `appendix.tex` was looked up in `CR/isabelle/` on
22 December and its statement read. What ties models to code is `PQTR/docs/CONFORMANCE.md`, sections "Threshold
release over GF(3329)" and "Key bits and the shared z".

Related work. `RELATED-WORK-NOTES.md` and `PQTR/papers/PRIOR-ART-MECHANIZED.md`. Bibliography entries cited by
the paper were compared with local copies on 22 December: first pages of the ePrint mirror for 2012/642,
2015/325, 2019/922, 2019/1300, 2020/134, 2020/654, 2020/767, 2022/1316, 2023/087, 2023/815, 2024/843, 2025/699,
2026/2220, 2026/3044, 2026/3084, 2026/3186; the library copies of FIPS 203, Damgård and Nielsen, Beerliová and
Hirt, and Ladon; and reference lists of local copies for Shamir, Franklin and Yung, Guruswami and Sudan, FIPS 204
and CryptHOL. Entries changed: `ta2026threshold` (title as printed), and `rotaru2022actively`,
`damgard2013practical`, `goyal2020malicious`, `escudero2022turbopack`, `ishai2014identifiable`,
`kreuzer2024verification` are cited as ePrint reports, which is what was read.

## 3. True, in the old draft, and not in the paper

The old draft (`old/main-2026-12-22.tex`) keeps the text. A reader who looks for these finds them there or in the report named.
- The history of defects (the first version, the table of fifteen defects, mutation runs as a method, the review
  made without the builder's account): `PQTR/docs/reports/pqtr-mpc-fix.md`, `pqtr-mpc-improve.md`,
  `pqtr-mpc-pk.md`. Four failures are results and are in the paper (stale view, chosen z, corruption after the
  coin, shares hidden together).
- Reconstruction above degree f with the public key as side information (old Section 7.3, its proposition on the
  dimension of the coset of candidates): `PQTR/research/folded-and-bitslot/REPORT.md`. It concerns ŝ alone. With
  z shared and bound by a count, a release at a higher degree would need more agreeing shares than n − f, so the
  study does not apply to the keys as generated now.
- Pairwise correlations from short seeds as a route to privacy 2f (old Section 11.1):
  `PQTR/research/silent-ole-keygen/REPORT.md`.
- Details of the packed protocol beyond Appendix B.1: seeded dealing, the lowering of the degree after
  exclusions with its floor, the second layout that packs inside one key: `pqtr-mpc-pk.md` §1.
- Measurements not repeated: transport thresholds, the unpacked grid below n = 100, time per key.
- Related work not cited: Kraitsberg et al., Alborch et al., Lapiha and Prest, Boudgoust et al., Espitau et al.,
  Yang et al., Min et al., Chida et al., SuperPack, and the attribution of the square-root bit to Damgård, Fitzi,
  Kiltz, Nielsen and Toft (TCC 2006), which is not on disk and was not opened.

## 4. Sentences that depend on work not finished

- `e2e/Release_Packed_Avail.thy` and `mpc_adaptive/Packed_Storage.thy`, with their two lines of `ROOT`, are in
  the working tree of the proofs and not in its last commit, and no archived build record contains them (the
  proof lane built them under the real session names on 22 December). Result 8 and the storage paragraph of
  Appendix A.8 rest on them.
- Key generation at n = 2000 was not measured after the elements r, the leaf salts and the complaint rounds were
  added (Table 3 says so).
- The staged game for corruption between the rounds of an attempt is not built; Theorem A.16 is proved on paper.
- The packed session as an instance of the theorem for ℓ keys: written, two proof steps failing.
- The dense column of Table 11 is the model's, not a measurement; no dense session can run above n + ℓ = 3,329.
- `sparse_kem.out` and the benchmark's output are of the working tree of 23 December; `sparse_bench` saves no
  output file. Both are to be run again at the commit archived.
