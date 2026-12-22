# Old against new

`../main.tex` is the old draft, untouched. `main.tex` here, with `appendix-a.tex` and `appendix-b.tex`, is the
rewrite, written from `PLAN.md` on a blank page. Words are counted by `texcount -merge` (text, headers and
captions; formulas and table bodies are not counted).

| | Old | New |
|---|---|---|
| Pages | 22 | 19: body 11, references 1.5, Appendix A 2, Appendix B 4.5 |
| Words | 17,120 | 15,257: body 9,471, Appendix A 2,308, Appendix B 3,478 |
| Words in the whole PDF, references included (`pdftotext`) | 20,402 | 17,952 |
| Abstract, words | 149 | 147 |
| Sections | 10, with 34 subsections | 9, no subsections; two appendices, the second with 6 parts |
| Formal statements in the body | 9 (7 theorems, 2 propositions) spread over Sections 3, 4 and 6, and a table of 23 rows | 6 results, in one section, each as statement, assumptions and what it does not cover, and a status table of 6 rows |
| Formal statements in all | the same 9 and the table | the 6 results and 25 statements in Appendix A, which cover every row of the old table |
| Run-in paragraphs | 56 | 43 in the body, 23 in Appendix B |
| Figures | 4 | 4 (the same; two with labels changed to fit the example and the notation) |
| Tables | 7 | 2 in the body, 3 in Appendix B |
| References | 48 | 51 (the same 48 and three companion papers) |

No fraction was removed. The new text is shorter by about a ninth because each thing is said once.

## What the new paper is

One example carried through: Alice's bid, sealed to two of three guardians and three of four validators, which is
also a test of the library. Section 1 says what is asked of a scheme with no ceremony, in five requirements.
Section 2 defines the scheme on about one page. Section 3 gives, for each step, the requirement that forces it:
the schedule under one root, coins from the message key and re-encryption, one leaf for member, event, seed and
key, the punctured tree, and one KEM ciphertext per member. Section 4 is the main result: why releases make the
opened set late, why that is selective opening, why the wrap makes IND-CPA suffice, and the bound. Section 5 is
tickets, because the application cannot be stated without them. Section 6 is the application: Herold's
requirements one by one, the one that is not met, where its bytes can move and what that costs, and the two
limits of the mapping. Section 7 states the six results once, with a status table and the list of what binds the
model to the code. Section 8 is related work, ending in what is known, new in this setting, and new. Section 9
has the limits that a user must know.

## The one main result, and why

The old draft carries five things: the scheme and its secrecy, tickets, summed release, the recipient and mixer
modes, and the mempool. The body now has one main result, the scheme with no ceremony and its secrecy when
corruption follows the ciphertext. Tickets are the second result, kept because the mempool needs them. The
mempool is the application. The reasons are in `PLAN.md`; in short, the other four all stand on the scheme and
none is needed to state it, and summed release is a second construction with its own game and its own assumption
that the application does not use.

## What moved where

| From the old draft | To |
|---|---|
| Introduction's prior work and contribution list | Section 1 (two sentences of credit), Section 8 (the rest, with the verdict per contribution) |
| Schedule, sealing, release and opening, lanes (old 3.1 to 3.5) | Section 2 (what) and Section 3 (why) |
| Summed release (old 3.8, 6.5, parts of 9) | Appendix B.1, whole: the construction, the four rules, both leaks with their mechanisms, why one batch per lane is needed and how it is enforced, what remains by design, what is outside the statements; its statements are A.20 to A.23 |
| Recipient mode, branch sealing (old 3.6, 6.6) | Appendix B.2; A.11, A.24 |
| The two attacks on shared randomness (old 3.7) | one paragraph in Section 3; the mechanisms and numbers in Appendix B.3 |
| Tickets (old Section 4) | Section 5: the problem, a key per ticket, one holder per ticket, the secrecy game, evidence. Appendix B.4: the table of release sizes, admission keys, receipts, rows, the mint and the mixers |
| Mempool (old Section 5) | Section 6: the post, the mapping, the requirement table, bandwidth and the crossover at 384 members, private delivery with its figure and its three changes in kind, two blocks in one slot, release timing. Appendix B.5: the bindings one by one, hashed slot keys and the counting argument they refute, the delivery table, the six checks, per-slot arithmetic |
| The comparison with two lattice constructions (old 5.5) | the companion paper on the lattice scheme; two sentences here |
| Machine-checked security (old Section 6) | Section 4 (the argument), Section 7 (six results), Appendix A (25 statements with theory names) |
| Evaluation (old Section 7) | Appendix B.6; tests and mutations to the archive |
| Related work (old Section 8) | Section 8, about one page in place of two; every work still cited |
| What is not established (old Section 9) | "does not cover" of each result; Section 9; beside the appendix material that an item is about |
| Conclusion (old Section 10) | nowhere; Sections 1, 6 and 9 say it, and its next steps are in `NOTES.md` |

## What is new in the argument, and not only in the wording

- Section 3 derives each mechanism from a requirement. The old draft describes the mechanisms in the order of
  the code.
- Section 4 explains the late-corruption result before stating it: a wrap does not fix its share, so the game
  can decide shares when atoms are opened. In the old draft this is a remark after Theorem 6.
- The published seed hash is explained once, with the rule that follows from it (a key that decapsulates has no
  seed hash), and that rule is now true of the code for every such key (`NOTES.md`, section 2, item 1).
- That no cover node reaches an unlisted ticket is cited as a theorem of the development (`cover_exact`), which
  the old draft supports by tests only.
- The two-blocks impossibility argument is stated as an argument with its flaw, not as something first
  believed.

## True things that the new paper does not hold

Listed with their places in `NOTES.md`, section 4. The ones a reader is most likely to miss:

- the table that sets public wraps and private delivery beside the two lattice constructions (in the lattice
  paper, with its current figures);
- the counts of tests and mutations per part of the library;
- for private delivery: the member's state per ticket, and where else the check value could live;
- the inference about when keys would arrive under three-slot finality.

Nothing else from the old draft is missing that I know of.

## Open decisions

- **Subtitle.** Changed to "Committed ML-KEM key schedules, and their secrecy when corruption follows the
  ciphertext". The main title, which four sibling bibliographies cite with the old subtitle, is unchanged.
- **Summed release** is in Appendix B.1 with its statements in Appendix A. It has no other paper to live in: its
  code is in this paper's library. It could become a short note of its own; nothing in the body would change.
- **Private delivery** takes most of a page of Section 6 and has no proof. It stays in the body because it is
  the answer to the one requirement that is not met, and the reader of the requirement table will ask for it.
- **Work in flight.** The paper states the Isabelle session as it is listed today. A lane reports six further
  statements as checked outside the session; `NOTES.md`, section 3, lists each with the sentences that change
  when it is integrated. The largest is the seed hash as an oracle in the late-corruption game, which would
  remove the "on paper" clause from Result 5.
- **Times.** The benchmark document calls its own times stale. The paper keeps them in Appendix B as single
  runs and upper bounds.
- **Disclosure paragraph.** Copied from the old draft without change.
- Bibliography and figure preamble are read from the parent directory (`../refs.bib`, `../abbrvunsrt.bst`,
  `../figures/preamble.tex`, `../figures/formula.tex`, `../figures/ticket-lane.tex`); `refs-extra.bib` and two
  relabelled figures are here. Build with `latexmk -pdf main.tex` in this directory.
