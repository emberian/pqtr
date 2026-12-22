# Old against new

`old/main-2026-12-22.tex` is the old draft. `main.tex` with `appendix.tex` is the
paper, written from `PLAN.md` on a blank page. Words are counted by `texcount -sum -1` (text, headers and
captions).

| | Old | New |
|---|---|---|
| Pages | 19 | 18: body 9 and a half with the references, Appendix A 6, Appendix B 2 |
| Words | 14,901 | 14,057: body 8,508, appendices 5,549 |
| Abstract, words | 150 | 198 |
| Sections | 14, with 24 subsections | 10 in the body, no subsections; Appendix A with 10 subsections, Appendix B with 5 |
| Formal statements | 5 (2 theorems, 1 lemma, 1 proposition, a table of 10 rows) in Sections 3, 5, 7 and 8 | 8 results in one section of the body, each as statement, assumptions and what it does not cover; 29 theorems in Appendix A with their names, one of them proved on paper with its proof |
| Figures | 0 | 1 |
| Tables | 6 | 3 in the body, 4 in the appendices |
| References | 47 | 26 |

## What the paper is

One committee carried through: 100 validators, f = 33, the keys of 96 slots. Section 2 derives the key from
shared bits and shared field elements. Section 3 derives each round of the protocol from the need the previous
one creates, with a figure of the session. Section 4 does the same for the rules of blame. Section 5 derives the
count of 2f + 1 agreeing shares from the fact that nothing binds z. Section 6 gives the argument for adaptive
security and the dependence of the active bound on the time of corruption. Section 7 presents packing as three
replacements forced by the higher degree, the failure of a single draw against chosen shares, and the measured
cost. Section 8 states the eight results once. Sections 9 and 10 are related work and limitations.

The length is that of the old draft, because the old draft described a protocol and a set of proofs that have
since grown: the shared z, the count rule, blamed and absent, final rounds, the composition with consensus, the
results on the packed protocol and its release. What left is the history (old Section 9), the two routes to
privacy 2f (old Section 11) and reconstruction above degree f (old Section 7.3).

## What moved where

`PLAN.md` has the table. `NOTES.md` section 1 lists where the old draft and a source disagreed, and section 3
what is true and not in the paper.

## Decisions taken

- The body's main result is the protocol with one key per sharing and its theorem; packing is in the body as the
  cost result, with one result block for what is proved of it.
- The proof of the bound for corruption after the coin is in Appendix A.4, so that "proved on paper" refers to
  the paper.
- The numbers of the text come from one script and one saved measurement file (`NOTES.md`, 2).
- Title and subtitle are unchanged.
- One copy of the bibliography and the style file, at the paper's top level. The old draft in `old/` reads them
  from there and builds in place.
