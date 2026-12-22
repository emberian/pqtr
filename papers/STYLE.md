# How these papers are written

A paper here is one argument, written once, for a reader who was not present while the work was done.
It is not a record of the work. Four rules, each taken from an author who practised it.

## 1. The paper is a derivation (Dijkstra)
- State the problem in the first paragraph, in terms the reader already has.
- Each section follows from the one before: requirement, then the design it forces, then the proof that
  the design meets it. A section exists because the argument needs it, never because a result exists.
- One idea per paragraph, and its first sentence says what the paragraph establishes.
- Nothing is justified by testing where an argument is available. Tests and measurements appear once,
  as evidence about cost, not as support for correctness.

## 2. Say exactly what is proved, once (Klein)
- One section states every formal result in the same three parts: the statement in plain words, the
  assumptions it rests on, and what it does not cover. Nothing about scope appears anywhere else.
- A result is either machine-checked or proved on paper. The paper says which, in one table.
- The gap between the model and the code is stated as a list of what binds them, not as reassurance.
- No sentence defends the work, hedges it, or reports how it was reviewed.

## 3. Write for the reader's understanding (Knuth)
- One small example is introduced early and carried through the whole paper. Every definition is
  shown on it before it is used in general.
- A figure or table carries what prose would take a page to say. Each has one job.
- Notation is fixed in one place and never changes. A symbol is not introduced for a single use.
- Numbers are exact and have units. Credit is given where a result is first used, in one sentence.

## 4. Leave out everything that can be left out (Wirth)
- The paper has one main result. A second result stays only if the first needs it. Other results go to
  an appendix, a companion paper, or nowhere.
- The scheme's definition fits on one page. If it does not, the scheme is not yet understood.
- No history of earlier versions, unless a failure is itself the result.
- After the draft is complete, remove a quarter of it.

## How a rewrite is done
- From a blank page, never by editing the previous text. First write, on one page: the problem, the main
  result in one sentence, the example, the list of formal results with their status, and the section
  order as a chain of "therefore". Then write the paper from that page.
- The previous text, the reports and the notes are sources to consult for facts, not text to keep.
- Every fact in the new text is checked against its source (theory file, code, measurement) as it is
  written. Anything true that no longer fits goes to the notes file, not into the paper.
- Abstract: at most 150 words. Limits: one short section, only limits a reader must know to use the result.
