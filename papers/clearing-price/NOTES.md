# Notes for the rewrite of "A Clearing Price Without a Book"

Working notes, not part of the paper. PROOF = `research/function-release/PROOF.md` at 7c02d6d; REFEREE beside it;
RS = `research/function-release-rs/REPORT.md`, last section, with its uncommitted text; THY = the theories of
`isabelle/function_release` in the workshop repository.

Superseded parts: section 1 (all of it is settled, see section 6 and `OUTLINE-NOTES.md`) and, in section 2, the build state. "Old draft" is `old/main-2026-12-22.tex`; "`old/OUTLINE-NOTES-2026-12-22.md`" is its notes file.

## 1. Sentences that depended on work in flight

| Where | Sentence | Depends on |
|---|---|---|
| Abstract; Results 2, 3 and Table 3; A.7; Table 5 | machine-checked for owner clamps only; the hidden-bit mode is not covered | the lane that extends the theory to the certificate mode |
| Section 7, first item on the code | "The hidden-bit mode has no such comparison" | the same lane, if it exports the openings |
| Table 5, A.7 | theorem names and hypotheses | the theories are not committed; the paper needs a commit and a build at it |
| Abstract (0.78 MB), Tables 4 and 6, Section 8, B.3, B.4 | all traffic | measured at f457cff. Since 2664a08 the number of spare random bits and comparisons is computed, not fixed at 32 and 2 or 8, so the preprocessing columns can move slightly. Rerun the table at the archived commit |
| A.5, "whoever forced it is named and left out" | the replay of shortages | PROOF 8.5 at 7c02d6d, by argument. The test at hand uses another deviation, which a failed check names; a test with the deviation that doubles the rate of zero squares is not written |
| A.5, theta = 11, d = 13, levels 16, 16, 16, 8; 2^-162, 2^-127.8, q 2^-140.7 | the plan of the product check | recomputed by the referee at 2664a08, unchanged by the new spares |
| Section 7, 54 books; 4,096 pairs; 284 of 512 | tests | the comparison ran at 49566aa; RS still has a placeholder where its test record belongs. Rerun at the archived commit |
| Results 2, 4, 5, 6 | proved on paper | one cold review, repairs applied; the repaired text has not been reviewed again |

## 2. How the statements were checked

- Result 1, Theorem A1: statements read in `Function_Release.thy`; the proof redone in A.2.
- Result 3: `clearing_view`, the locale `clearing`, `good`, `res`, `turn`, `ex_same_view` read in THY. Not rebuilt. The instance is
  bids and asks at levels 1 and 2 where the paper's are 4 and 5; there, too, the coalition is one of four members.
- Results 2, 4, 5, 6: PROOF 3, 5, 6, 8.2, 9, 10 and the referee's lists of what may and must not be stated.
- Table 1: excess and signs recomputed for both books (levels 3, 5, 4).
- Traffic: RS. 0.78 MB = 410.3 + 373 kB. "Statements" in Table 4 = signed statements of both phases plus paths. 7.1 and 1.05 MB in B.4 are
  100 x (9.9 + 60.9) and 100 x (9.9 + 18 x 0.032) kB. (Recomputed from the unrounded values: 1.04.)
- Option to walk away: `research/day-one/REPORT.md` 1.3 and 1.5. Host fees: the hosting note's 0 and 3; they are a model.
- Related work: opened again for this rewrite: Bogetoft et al. 3 to 5, Jutla 2 with Remarks 2 and 4, Chiang et al. 4.2, Budish et al. 7.1,
  HoneyBadgerMPC 4.1, FLUTE 3.1.1 (for one-time truth tables), Polychroniadou et al. 1, the survey's section on outputs. Goyal and Song:
  overview only; that the code follows their section 5 is from RS. Beaver 1991 and Shamir 1979 are cited from memory, as in the old draft.

## 3. Where the old draft and a source differ

1. Claims 2 and 3 are theorems now, with what the review added: reservations and times of strings are public, honest tickets can be blanked
   unseen, the number of tickets is capped, and the batch is sure to end only if 2f + 1 honest validators hold shares.
2. Well-formed tickets no longer need every honest validator to be on time in the preprocessing. Lateness costs fault tolerance only.
3. The comparison needs beta >= 1.
4. Mechanisation covers the whole clearing with owner clamps, not only a one-digit bisection.
5. Adaptive corruption after the preprocessing is proved, not open. Shares and used preprocessing are erased.
6. An owner can prove a wrong answer. It receives 37.3 kB, not 2.0.
7. The view tests run on the validators' own preprocessing, not on an ideal dealer's.
8. The table on walking away was for another price rule and had two wrong entries.
9. "394 kB per validator" left out the answers to owners. The abstract now counts them.
10. The unpublished-totals argument is made in the introduction for the design of Budish et al.; the old abstract made it for no one in particular.
11. Rotating a shared table by a public difference is known from one-time truth tables. The old draft did not say so. The novelty claim is
    limited to auctions. The table-lookup literature is not surveyed beyond that.
12. Shortages of random bits. The review first held that nobody can force one, and withdrew that. With an honest validator left out, corrupt
    ones can double the rate of zero squares (PROOF 8.5: 4e-6 per attempt at 1,000 tickets; 0.01, 0.03 and 0.07 at 4,095 tickets in the
    hidden-bit mode with 2^8, 2^16 and 2^24 levels). The replay names them. The 2^-24 of A.5 is for runs without errors only.
13. One value for each place on the board is a property of the code since 2664a08 and e3a8102, and no longer an assumption of Theorem A8.
14. PROOF 8.2 now counts the board's Keccak-256 among the random oracles; Result 5 and Corollary A10 name it.

## 4. True, in the old draft, and not in the new paper

- Running times (machine under load), test counts, mutation results, faults tried at n = 100: RS.
- The quotation of the earlier preprint and its byte counts (33,076 to 1,036): old section 1.
- Atomic-swap option (Han, Lin, Yu 2019): no local copy, so not cited.
- Hsu et al. on ties at minimal prices, demand types and unimodularity, portfolio batch auctions: background that no step uses.
- A venue that withholds the price of a batch without a trade announces that nothing traded: old section 5.1.
- An owner that kept a session with each validator would send almost nothing per order, but its tickets could be linked: old section 6.2.
- Putting buyers first at the price would take two more products per order: old section 2.
- How the ticketing library and the funding ledger are modelled: README of the crate.

## 5. For ember

- The disclosure paragraph is the old one with "theory" made plural.
- (Done: the added references are merged into `refs.bib`.)
- The companion paper is cited by title without its subtitle, because its rewrite changes the subtitle.

## 6. Language pass (22 December 2026)

The sections above use the old vocabulary; `TERMS.md` maps it to the paper's ("owner clamps" is the residual mode, "hidden-bit mode" the fill-only mode).

- **Traffic.** Tables 4 and 6 now have the measurement at e3a8102 (`old/OUTLINE-NOTES-2026-12-22.md`, "New numbers from the code"; the last section of RS). The text had the one at f457cff, before the number of spares was computed. This settles the row on traffic in section 1.
  The abstract's 0.78 MB is unchanged (409.9 + 373 kB).
- **Mechanization.** The paper states what `report-isa-frel-3.md` of the mechanization lane and the last section of `old/OUTLINE-NOTES-2026-12-22.md` record: privacy and correctness for both modes against deviating validators and owners (`malicious_private`, `malicious_correct`), and of Theorem A8 only `product_check_sound` and `word_exact`.
  Statements were read in the theories; the session was not rebuilt for this. The theories are committed at bb29f66bf. This supersedes the first three rows of section 1.
- **Abort, settled from the code.** A.1 now says what the code and the machine-checked functionality do: after an abort honest parties output no price and no fill. The remark in A.7 is gone. Details and sources: `old/OUTLINE-NOTES-2026-12-22.md`, "What the code does when a batch aborts".
- **Subtitle** changed from "What a committee has to open, and what the price still says". The title is unchanged.
- **References.** The added references are merged into `refs.bib`.
- **Figures** with the new terms are in `figures/`; those in `old/figures/` belong to the old draft.
- The corrections of `RELATED-WORK-NOTES.md` (its sections 3 and 4) were checked against the related work and are all still applied.

## 7. Order language, certificate and ledger (23 December 2026)

Added to the paper on 23 December: Result 6 (unimodular order language and equilibrium certificate), the Lean-checked part of Result 7
(settlement), Theorems A19 to A21 with Table 6, the two paragraphs after the Ann/Bo example in 4.1, "Why conservation reduces to netting"
in 5.2, "The certificate and its linear-time verifier" in 5.3, and "Certificate verification" in Section 7. LEAN is the module
PanZk.Bushel.UnimodularClearing (file panzk/lean/PanZk/Bushel/UnimodularClearing.lean of the workshop repository); the crate is
`crates/pqois-clearing/` of the pqois repository. Statements were read in the Lean file as it stood on 23 December; the module was not
rebuilt for this text, and the crate's tests were not rerun.

| Claim in the paper | Evidence |
|---|---|
| Network columns give determinant -1, 0 or 1 for every size (Theorem A19 a) | LEAN `network_incidence_det_tu`; determinant by cofactor expansion along the first row, no linear-algebra library |
| Every square submatrix of single-good, interval and complete-set baskets has determinant -1, 0 or 1, for every K and m (Result 6 a, Theorem A19 b) | LEAN `interval_complete_set_tu`, through `det_rowDiff` and `rowDiff_consecutive_ones_is_network`; instance `witness_interval_complete_set_4x4` |
| The Ann/Bo matrix has determinant 2 (Theorem A19 c) | LEAN `ann_bo_not_tu`; the code finds it in `crates/pqois-clearing/src/unimodular.rs` (`check_demand_type_unimodular`, test `baldwin_klemperer_ann_bo_det2_counterexample_vs_maximal_interval_baskets`) |
| All 210 bases of the 10 interval baskets on K = 4 have determinant -1, 0 or 1, by exact Bareiss determinants (Section 7) | the same test in `crates/pqois-clearing/src/unimodular.rs`, `exact_integer_det` |
| Fenchel-Young inequality for every tier list, tight on concave tiers (Theorem A20 a) | LEAN `fenchel_young_le`, `fenchel_young_tight` |
| An accepted certificate is a Walrasian equilibrium: individual optimality, venue optimality, clearing with complementary slackness, strong duality (Result 6 b, Theorem A20 b) | LEAN `walrasian_certificate_sound`; the acceptance predicate is the structure CertValid there; instance `witness_walrasian_k3_equilibrium` |
| The certified allocation maximizes welfare among feasible allocations within the same supply (Theorem A20 c) | LEAN `walrasian_welfare_optimal` |
| Prices of one certificate support the allocation of another; a tight-arc witness gives least prefix sums (Result 6 c, Theorem A20 d) | LEAN `equilibrium_exchange`, `least_prefix_witness_sound`, `tight_demand_interval`; `witness_mixed_alt_has_no_least_prefix_witness` |
| The verifier costs O(M + K): prefix sums of prices, a difference array for per-good demand (5.3) | `verify_walrasian_certificate` in `crates/pqois-clearing/src/unimodular.rs`; LEAN `basketPrice_eq_prefix_diff` |
| The least-prefix witness is checked in O(K) (5.3) | `verify_least_prefix_witness` in `crates/pqois-clearing/src/unimodular.rs` |
| The solver is a minimum-cost flow on the prefix network, in exact integers, and passes its output through the verifier (4.1) | `solve_unimodular_equilibrium` and the module comment of `crates/pqois-clearing/src/solver.rs` |
| Rust verifier compared with a transcription of the Lean predicate on solver outputs and mutations; solver compared with exhaustive search (Section 6, fourth item) | tests `verifier_agrees_with_mechanised_cert_valid_on_mutated_certificates` and `solver_matches_exhaustive_welfare_optimum_and_least_prefix_equilibrium` in `crates/pqois-clearing/src/solver.rs` |
| M = 4,000 two-tier orders over K = 32 goods with a facility: solved in 48 to 52 ms, certificate and witness verified in 90 to 98 microseconds (abstract rounds to 50 ms and 0.1 ms; Section 7) | `HANDOFF-WITNESS-CLEARING.md` section 7.9 (Apple Silicon, release). The timed test is `large_book_solves_and_verifies` in `crates/pqois-clearing/src/solver.rs`, which prints both times; no output of it is saved, and it was not rerun for this text. Section 4 of the same report has the earlier figure (the 7-test suite, with `large_scale_certificate_verification_linear_time`, in 0.00 s) |
| Per-asset conservation on every run with valid netted lists (Result 7, Theorem A21 a) | LEAN `settle_refund_conserves_value`, `payout_accounting_identity`; run `witness_settle_refund_run`; in the code `verify_conservation_invariant` in `crates/pqois-clearing/src/settle.rs` |
| A refund returns the deposit's own face; no settlement without worst-case collateral (5.2, Theorem A21 b) | LEAN `cs1_no_refund_or_settle_minting`; `verify_refund_relation`, `verify_settle_relation` and test `refute_cs1_dust_deposit_refund_and_corrupt_settle_minting` in `crates/pqois-clearing/src/settle.rs` |
| Reservations by other holders do not block the owner's slot (5.2, Theorem A21 c) | LEAN `cs2_squatter_cannot_block_honest_holder`; `decide_live_slots` and test `refute_cs2_deposit_squatting_and_verify_netted_batch_conservation` |
| Every unspent deposit has an exit after the posting deadline (5.2, Theorem A21 d) | LEAN `cs3_no_dead_batch_lockup`; test `refute_cs3_malformed_or_empty_result_never_freezes_deposits` |
| Under an arbitrary resolve step each trader stays within its limit and can exit; conservation holds when lists net and fails on a concrete run otherwise (5.2, Theorem A21 e) | LEAN `corrupt_committee_individual_trader_safe`, `corrupt_committee_exit_always_enabled`, `mismatched_deposit_cannot_settle_but_refunds`, `netted_corrupt_run_conserves_value`, `witness_corrupt_committee_breaks_conservation`; fill rule `compute_total_order_fill` |
| The statement a proved batch turn must establish is an executable audit for one good (5.3) | `audit_cleared_batch` and `clear_single_good_batch` in `crates/pqois-clearing/src/bridge.rs` |
| BIND, SETTLE and REFUND exist as executable relations over public input and witness, not as circuits (5.1, Section 8 item 4) | `verify_bind_relation`, `verify_settle_relation`, `verify_refund_relation` in `crates/pqois-clearing/src/settle.rs`; no proof system is linked by the crate |
| Total unimodularity of interval and network matrices is classical | Schrijver 1986, section 19.3, cited from memory; no local copy was opened |

Where the paper and the sources differ, and what is not claimed:

- The report `HANDOFF-WITNESS-CLEARING.md` describes two states: sections 1 to 6 the first (7 tests, 17 names under the axiom check), section 7
  the grown one (a solver, a bridge to the ledger, the unconstrained-resolve section, the least-prefix witness; 41 names under the axiom
  check, `lake build` exit 0). The paper describes the second and cites no line or test counts.
- REFUND has three exit conditions in the code and in Lean (dead; resolved and unlisted; resolved and listed without worst-case collateral).
  The third was added on 23 December; 5.2 and Theorem A21 state it. The design specification in the archive may still list two.
- The reference ledger accepts a posted result without checking signatures on it (section 7.8 item 2 of the report). Result 7 says so.
- The Lean ledger names notes by position and has no hash; commitment collisions, nullifiers, Merkle paths and hiding are in Lemma A17 and
  Theorem A18 only. The paper says so under Result 7 and after Theorem A21.
- Existence of an equilibrium for every interval-basket book is not mechanized. It follows on paper from Theorem A19 by the Unimodularity
  Theorem; the solver constructs one and is tested against exhaustive search.
- The certificate's canonical price is the least-prefix vector; the coupled protocol of 4.2 opens the lexicographically greatest vector on
  its slice. Both are equilibria and both pass the verifier; the paper says they are different canonical choices.
- Table 9's 38 B per live-list entry stays an estimate: the code hashes a 44-byte tuple per entry and fixes no wire encoding.

