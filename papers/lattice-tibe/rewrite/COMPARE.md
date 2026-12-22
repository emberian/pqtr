# Old against new

The old draft is the text written before the scheme's security was settled (18 pages as built). The paper is
`main.tex` with `appendix.tex`, written from `PLAN.md` on a blank page. Words are counted by `texcount` (text,
headers and captions).

| | Old | New |
|---|---|---|
| Pages | 18 | 19: body 10 with the references, Appendix A 5, Appendix B 4 |
| Words | 12,598 | 13,270: body 7,928, appendices 5,342 |
| Abstract, words | 141 | 200 |
| Sections | 13, with 14 subsections | 11 in the body, three subsections in Section 4; Appendix A with 12 subsections, Appendix B with 7 |
| Formal statements | 10 (3 theorems, 5 propositions, 2 lemmas), spread over Sections 3, 4 and 7 | 7 results in one section of the body, each with status, assumptions and what it does not cover; 11 statements in Appendix A, with the theorem names of the machine-checked ones |
| Figures | 0 | 1 |
| Tables | 6 | 2 in the body (the three rules; cost), 6 in the appendices |
| References | 46 | 32 |

## What the paper is

One example carried through: Alice's order for the identity (chain, epoch, 100, X), four validators, validator 3
corrupt. Section 2 derives the pool from five requirements on the mask of a key. Section 3 is the scheme on a
page with a figure. Section 4 is the centre: three properties that the secrecy proof needs, how each failed for
an adversary that schedules the dealing and extraction messages, and the rule that restores it. Section 5 is the
game, the proof in six steps and the bound. Section 6 is agreement at degree f, the two schedules that leave a
pool unusable, and the key on chain. Section 7 is cost. Section 8 asks whether the pool can be avoided. Section 9
states seven results once. Appendix A is for the reader who checks; Appendix B has parameters, estimates, sizes,
times and the variants.

Four things are new in the content and not only in the wording: the echo and why it does not by itself give
secrecy; the dealing proof with masked combinations and its theorem, with a proof in the appendix; the budget as
a count of assignments by the chain; and liveness as a theorem with the limit that the adversary can be first.
The old draft's "what the theorems do not cover" lost two items that are now closed (the norm bound, seed
selection) and its two open liveness cases are now a result.

## What moved where

`PLAN.md` has the table. In short: old Sections 1 and 2 became Sections 1 to 3; old Sections 3 and 5 became
Section 4 with two rules added; old Section 4 became Sections 5 and 6, Results 1, 2 and 5 and Appendix A.1 to
A.9; old Section 6 became Section 7 and Appendix B.4 and B.5; old Section 7 became Section 8 and Appendix A.11;
old Section 8 became Appendix B.6; old Section 9 became a paragraph of related work and Appendix B.7; old
Sections 11 to 13 became the "does not cover" parts and Section 11.

## True, and not placed

Listed in `NOTES.md`, section 3. The ones a reader might look for: the sizes of the nonce-matrix variant and of
the silent-setup constructions; the table against the companion routes with their byte counts; the carriage on
vote extensions; the measured worst-case noise margins; the estimates for a smaller ring and for fewer dealings.

## Decisions taken

- Title and subtitle are unchanged.
- The scheme has no name in the paper; the theories and the code keep theirs.
- The body has one status sentence per result and the last table of Appendix A is the one table of status.
- The abstract says "IND-CPA": the game has no decryption oracle, although decryption has a re-encryption check.
- The dealing ciphertexts are called ciphertexts, not envelopes.
