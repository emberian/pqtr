# Old against new

`old/main-2026-12-22.tex` is the old draft (19 pages). `main.tex` with `appendix.tex` is the paper: the body was
written from `PLAN.md` on a blank page, and after the author's reading of that first cut (6 pages) the related
work came back into the body and two appendices were added. Words are counted by `texcount -merge` (text, headers
and captions; formulas and table bodies are not counted).

| | Old | New |
|---|---|---|
| Pages | 19 | 15: body 6 with the references, Appendix A 7, Appendix B 1, and a third of a page |
| Words | 15,023 | 10,753: body 4,540, appendices 6,213 |
| Words in the whole PDF, references included (`pdftotext`) | 18,519 | 13,501 |
| Abstract, words | 150 | 150 |
| Sections | 7, with 13 subsections | 8 in the body, no subsections; Appendix A with 9 subsections, Appendix B |
| Formal statements | 13 (8 theorems, 2 propositions, 2 lemmas, 1 corollary), spread over Sections 3 and 4 | 6 results in one section of the body, each as statement, assumptions and what it does not cover; 13 theorems in Appendix A with their names |
| Figures | 2 | 2 |
| Tables | 6 | 3 (one in the body, the status table and the other protocols in the appendices) |
| References | 47 | 26 |

## What the paper is

One execution carried through: Alice's bid sealed to (100, A), four validators, six rounds. Section 2 shows that
the natural rule exposes every share. Section 3 varies the name, the vote and the threshold on the same
execution, in one table of four rows, and the two rules are what is left; a figure places them on a time line.
Section 4 argues that they hold in every execution. Section 5 defines the keys and takes the exposure bound to the
KEM in two steps. Section 6 states the six results once, with the list of what ties the models to code. Section 7
is the related work. Section 8 has three limits. Appendix A is for the reader who checks: the four transition
systems, every theorem in full with its name, the statements with a random oracle and why they have one, the
release function as coded, and one table of status. Appendix B applies the rule to other protocols, argued.

Two things are new in the argument and not only in the wording. The necessity of the locked vote and of the
threshold is read off the same six rounds (rows 2 and 3 of Table 1) where the old draft used a search script and a
second replay. And the proof sketch of locking follows the invariant of the theory (`NOTES.md`, 2.1).

## What moved where

`PLAN.md` has the table. In short: the old Sections 3.1 to 3.3 and the introduction became Sections 1 to 4; the
old Section 4 became Section 5, Section 6 and Appendix A; the old Sections 3.6 and 5 became Section 7; the old
Section 3.5 became Appendix B; the old Section 6 became the "does not cover" parts and Section 8; the old Section
3.4 (the per-round key layer) left for the companion paper on slot keys.

## True, and not placed

Listed in `NOTES.md`, section 3, with where each still is. The ones a reader might look for:

- the ratifier of ABC++ as a carrier for shares, and client-chosen finality with rollback above f corruptions;
- the table that sets this paper beside Lie and Marsh, how the two compose, and the sketch of a quantum
  restatement;
- other routes to threshold ML-KEM and to encrypted mempools (Ta et al., Ladon, lattice threshold IBE, Shutter,
  batched threshold encryption, McFly, Cadence);
- Fast Tendermint and its agreement violation; the model-checked TLA+ specification of Tendermint;
- the evidence by test: the replay for f up to 666, the exhaustive search over schedules, the second
  implementation, the variant in which honest proposers make all six proposals;
- four consequences of the six rounds: the corrupt validator signs nothing punishable, an evidence rule on shares
  for two outcomes would slash honest validators, a key named by height alone opens while the block can still be
  steered, and the open question of an adversary that only delays messages.

## Decisions taken

- Subtitle: "Threshold key release on the outcome of BFT consensus". The main title is unchanged.
- The disclosure paragraph names what this paper contains: the theories, the scripts for the Tendermint and
  AptosBFT executions, the consensus harness with the tests that tie it to the models, the review reports. The
  sentence that names the assistants and the sentence on review are as in the other drafts.
- The figure of the rules has two rows. Its third row described the per-round layer and went with it
  (`old/figures/three-rules.tex`).
- The body has no status table. Section 6 says the status in two sentences and Table 2 in Appendix A is the one
  table, statement by statement, with what ties each to code.
- One copy of the bibliography, the style file and the figure preamble, at the paper's top level. The old draft
  in `old/` reads them from there and builds in place.
