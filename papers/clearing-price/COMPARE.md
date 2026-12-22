# Old against new

`old/main-2026-12-22.tex` is the old draft. `main.tex` with `appendix.tex` is the rewrite, from `PLAN.md`. Words by
`texcount -merge -1 -sum` (text, headers, captions, formulas; not table bodies).

| | Old | New |
|---|---|---|
| Pages | 11 | 12: 6 of body with the start of the references, 6 of references and appendices |
| Words | 8,452 | 8,459: body 4,766, appendices 3,693 |
| Abstract, words | 150, counted by splitting on spaces (more if symbols are counted apart) | 149 on the same count |
| Sections / subsections in the body | 10 / 18 | 10 / 3, unnumbered |
| Formal statements in the body | 1 theorem, 2 claims argued and not proved, 3 lemmas | 6 results, in one section, each with assumptions and what it does not cover |
| Full statements | in the body | Appendix A: 12 numbered statements |
| Figures / tables in the body | 3 / 6 | 3 / 4 |
| Figures / tables in the appendices | none | 1 / 4 |
| References | 23 | 24 |

## What moved where

| From the old draft | To |
|---|---|
| Wide searches, digit widths, search figure | B.1 |
| Construction of the certificate | B.2; what the mode hides stays in the body |
| Full cost table, per-order sizes, the owner-dealt variant | B.3, B.4, with the numbers of the present code |
| Option to walk away | B.5, recomputed under this paper's price rule |
| Who runs it, host fees | B.6 |
| Quiet deposits; several goods | B.7, B.8 |
| Lemmas, theorem on the price with its proof, functionality | A.1 to A.4 |
| Contributions list | the last paragraph of related work |
| "What is not established", conclusion | "does not cover" of each result, and Limits |

## New in the text

The search on the two batches (Table 1), Alice's ticket (Figure 2), the theorems on preprocessing, channel and corruption during a
batch, the machine-checked view of the whole clearing with owner clamps, and the comparison of the code with the exported model.

## True, in the old draft, and not in the new paper

Listed with places in `NOTES.md`, section 4.
