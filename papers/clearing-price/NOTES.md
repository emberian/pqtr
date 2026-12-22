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
