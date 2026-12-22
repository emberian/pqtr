# Old against new

`../main.tex` is the old draft, untouched. `main.tex` here is the rewrite, written from `PLAN.md` on a blank page.
Words are counted by `texcount -merge` (text, headers and captions; formulas and table bodies are not counted).

| | Old | New |
|---|---|---|
| Pages | 19 | 6 (5 of text, a third of a page of references) |
| Words | 15,023 | 3,548 |
| Words in the whole PDF, references included (`pdftotext`) | 18,519 | 4,694 |
| Abstract, words | 150 | 150 |
| Sections | 7, with 13 subsections | 7, no subsections |
| Formal statements in the body | 13 (8 theorems, 2 propositions, 2 lemmas, 1 corollary), spread over Sections 3 and 4 | 6 results, in one section, each as statement, assumptions and what it does not cover |
| Theorem names cited | 70 | 24 |
| Run-in paragraphs | 48 | 16 |
| Figures | 2 | 1 |
| Tables | 6 | 2 |
| References | 47 | 12 |

The complete draft of the rewrite had 4,737 words on 7 pages. The last step removed 1,189 of them (25.1%).

## What the new paper is

One execution carried through: Alice's bid sealed to (100, A), four validators, six rounds. Section 2 shows that
the natural rule exposes every share. Section 3 varies the name, the vote and the threshold on the same
execution, in one table of four rows, and the two rules are what is left. Section 4 argues that they hold in
every execution. Section 5 defines the keys and takes the exposure bound to the KEM in two steps. Section 6 states
the six results once, with a status table and the list of what ties the models to code. Section 7 has three limits.

Two things are new in the argument and not only in the wording. The necessity of the locked vote and of the
threshold is now read off the same six rounds (rows 2 and 3 of Table 1) where the old draft used a search script
and a second replay. And the proof sketch of locking follows the invariant of the theory (see `NOTES.md`, 2.1).

## What was cut, and why a reader loses nothing by it

- **The per-round key layer** (2 pages, a table, half a figure). It is a second construction with its own
  security statement and its own open composition. The main result does not use it; the old draft itself says "we
  do not rely on this layer elsewhere". A reader of this paper needs one fact from it, that a sender-named slot
  cannot ride on a vote, and Section 3 states that.
- **Other protocols** (a full-width table of ten rows). Six of the rows rest on a replay script or a paper
  argument, and the old draft asks that three of them be read as conjectures. The rule's general form survives
  as the hypothesis of Result 3.
- **Related work** (3 pages, a comparison table). None of it is used by the argument. Credit that the argument
  owes is given in one sentence where the borrowed thing is used: the algorithm, the tight-threshold rule,
  decryption contexts, Shamir, CryptHOL, the layering of the line-by-line model.
- **Evidence by test** (replays, exhaustive search, a second implementation). Each step of the execution is
  licensed by a quoted rule, and f = 1 is machine-checked. The tests said the same thing a third and fourth time.
- **The release function and its decoder.** It answers "how is a key opened from shares of which some are
  wrong", which is a different question from when a share may leave.
- **The random-oracle statements.** They are for a key format the code no longer has, and they are the reason
  the old Section 4 needed a subsection to say which statement uses an oracle.
- **Four models, weights, heights.** The reader needs to know which models the results hold in and what each
  model leaves out. That is now three list items and one sentence.
- **"What is not established"** (seven paragraphs) and the caveat lists after two theorems. Every item that is a
  limit of a result is now in that result's "does not cover", once. Items that were limits of things no longer in
  the paper went with them.
- **Introduction contributions list, chain table, conclusion.** The abstract, the table of four rules and the
  status table carry them.
- **In the last step** (the quarter): the roadmap paragraph, the step-by-step narration of the six rounds (the
  figure shows the steps; the text keeps the two reasons that license them), the worked counterexample to "ever"
  under adaptive corruption (kept as one clause), half of the model descriptions, the paragraph on CometBFT in
  Section 4 (the rule is described once, in the model list), and four side remarks.

## What a reader of the new paper cannot learn from it

True things that did not fit, with where each is, are listed in `NOTES.md`, section 3. The ones a reader is most
likely to miss:

- that a per-round outer key layer exists, was built and measured, and what is and is not proved of it;
- how the rule fares in AptosBFT, HotStuff-2 and Alpenglow;
- the relation to Lie and Marsh's finality-before-disclosure;
- the release function's soundness and availability statements;
- that the vote rule also has end-to-end statements in the random-oracle model for the other two consensus models.

Each of these is a candidate for its own short note or for the companion paper on key generation. None of them is
needed to state, use or check the main result.

## Open decisions

- The subtitle changed ("Threshold key release on the outcome of BFT consensus"). The main title did not.
- The disclosure paragraph is copied exactly and still names the AptosBFT scripts and the per-round layer.
- The composed bound with keys from the modelled session is kept as the second half of Result 5. By the rule
  "a second result stays only if the first needs it" it could move to the key-generation paper, whose text
  currently states an earlier form of it.
- Bibliography and figure preamble are read from the parent directory (`../refs.bib`, `../abbrvunsrt.bst`,
  `../figures/preamble.tex`), so there is one copy of each. Build with `latexmk -pdf main.tex` in this directory.
