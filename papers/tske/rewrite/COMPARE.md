# Old against new

`../main.tex` is the old draft, untouched. `main.tex` here is the rewrite, written from `PLAN.md` on a blank page.
Words are counted by `texcount -merge` (text, headers and captions; formulas and table bodies are not counted).

| | Old | New |
|---|---|---|
| Pages | 22 | 18: 12.4 of body, 0.9 of references, 4.7 of appendices |
| Words | 15,788 | 13,241: 9,900 in the body, 3,341 in the appendices |
| Words in the whole PDF, references included (`pdftotext`) | 21,318 | 18,251 |
| Abstract, words | 143 | 149 |
| Sections | 14, with 23 subsections | 11 with no subsections; Appendix A; Appendix B in 5 parts |
| Formal statements in the body | 8 (3 theorems, 3 propositions, 1 lemma, 1 corollary), in Sections 3 to 8, and a table of 13 rows | 6 results in one section, each as statement, assumptions and what it does not cover; the lemma and its corollary with their proof in Section 6 |
| Theory and theorem names cited | 38 | 22 in the body; 81 with Appendix A |
| Run-in paragraphs | 88 | 53 in the body, 21 in the appendices |
| Figures | 0 | 1 |
| Tables | 8 | 6 in the body, 4 in Appendix B |
| References | 46 | 45 |

No step removed a fixed fraction. The body is shorter by about a third because scope is said once, the history
is gone as a section, and the related work is a page instead of two. The paper as a whole is shorter by a sixth,
and it now holds things the old draft did not have: the end-to-end theorem and its parts, the per-round key layer
with what is proved of it, and every formal statement with its theory.

## What the new paper is

One roster carried through: 1000 validators, f = 333, Alice's bid sealed to a slot. Section 1 states the problem
(334 read silently at degree f) and the result. Section 2 derives the design from degree 2f in three
"therefore"s: shares verified alone, a linear generation, every validator dealing. Section 3 is the KEM and the
one inequality generation owes it. Section 4 is the protocol on one table and four rules of order, each with
what fails without it. Section 5 asks how a sum with 333 hostile summands stays short: a bound per dealer, signs
alone, the test on the sum, with one table of the moduli each needs and one figure of the example. Section 6
proves the lemma the test rests on. Section 7 is release. Section 8 states the six results once, with a status
table and what ties the models to code. Section 9 has the parameters, the hardness estimate and the measured
cost. Section 10 is related work with a verdict per contribution. Section 11 has six limits of use.

Three things are new in the argument and not only in the wording.
- The order of the phases is presented as four rules, and the defects of earlier versions appear only as the
  reason for a rule.
- The comparison of the three ways to bound the key (Table 2) and the running example (333 aligned, 244, at most
  40) carry Section 5; the old draft had the same numbers in three sections.
- The paper's formal claim is one theorem with named limits (Result 6), where the old draft had a section on
  what the statements do not add up to.

## What moved where

- **To the body, changed by the code and the proofs since the old draft**: phases 5 and 6 (commit, then one
  challenge for all dealers, then open); one or two passes; ceilings 2016 and 2652; the mask's exact width; the
  estimator's figures for two and three passes; the measurements of the code as it is; the end-to-end theorem,
  Fujisaki-Okamoto, the key-norm term inside the key generation, the grinding bound, the sum over dealers.
- **To Appendix A**: all 13 rows of the old Table 3 and what has been proved since, by theory, with the paper
  proof of the decryption bound; the fixed-coalition statements (old Proposition 2, rows 3 to 5), the release
  theorem against an ideal generation (old Theorem 7), the late-choice bound, the evidence statements, and the
  seven statements about the layer.
- **To Appendix B**: the per-round key layer (B.1; the old draft had three paragraphs in 7.3 and a limit); the
  four kinds of evidence (B.2); the lemma's constants for other row counts and a table of the six lemmas (B.3);
  neighbouring moduli and uniqueness of the key (B.4); the work by part, one pass, the second pass (B.5).
- **To related work**: the comparison with the lemmas in use (old 6, two paragraphs) as one paragraph with the
  verdict; the novelty sentences of the old contributions list.
- **To "does not cover"**: the old 8.4 and 13, where an item limits a result. To Limits: what is about use
  (the assumption, synchrony, liveness, erasure, the layer, deployment).
- **To `NOTES.md`, section 4**: tests and mutation run; the defects that left no rule; the exact-distribution
  check of the lemma; implementation rules of the board and the pools; the conclusion.

## Anything true that I could not place

Nothing is lost from the repository; `NOTES.md` section 4 lists what a reader of the new paper cannot learn from
it. The items a reader is most likely to miss:

- the test evidence (aligned contributions at n = 2000, oversized and silent dealers, pooled views of 2f
  receivers) and the mutation runs;
- that removing each of nine evidence checks left the test suite green in eight cases, which is a finding about
  testing and not about this scheme;
- the layer's byte counts, withheld until its encoding is measured again;
- the layer report's observation about context-dependent thresholds in Tendermint, which belongs to the
  companion paper on release.

## Open decisions

- **The lemma's proof is in the body** (1.5 pages). The plan gives the reason. If the body should stop at the
  statement, Section 6 from "Proof of Lemma 1" to "How far from optimal" moves to an appendix unchanged.
- **The layer is Appendix B.1**, with its statements in Appendix A and one paragraph in Section 7. That
  paragraph says outright that with the layer on the collusion threshold is f, with a reason derived for this
  rewrite (`NOTES.md`, 2.7). It is the sentence most worth a second reading.
- **Subtitle** changed; main title unchanged. The title's "2f" is f adaptive corruptions plus f curious seats
  fixed in advance.
- **Related work is a page**, not half a page: six paragraphs, each with a verdict.
- Bibliography and style are read from the parent directory (`../refs.bib`, `../abbrvunsrt.bst`), with one more
  entry in `more.bib`. Build with `latexmk -pdf main.tex` in this directory.
