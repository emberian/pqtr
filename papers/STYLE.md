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
- **Intuition before formalism.** Before stating a construction, protocol guard or impossibility bound in symbols, give
  in two or three crisp sentences the geometric, algebraic or distributed-systems reason *why* the mathematics forces
  that shape—why a polka lock separates locking from deciding across rounds, why evaluating a low-degree polynomial over
  member indices turns block equivocation into root counting, or why two availability tolerances arithmetically pinch a
  threshold. Formalism confirms an insight the reader already sees; never strip that structural reason out for brevity.
- One small example is introduced early and carried through the whole paper. Every definition is
  shown on it before it is used in general.
- A figure or table carries what prose would take a page to say. Each has one job.
- Notation is fixed in one place and never changes. A symbol is not introduced for a single use.
- Numbers are exact and have units. Credit is given where a result is first used, in one sentence.

## 4. Leave out what the argument does not need (Wirth)
- The body has one main result. A second result stays in the body only if the first needs it.
- The scheme's definition fits on one page. If it does not, the scheme is not yet understood.
- No history of earlier versions, unless a failure is itself the result.
- **Never cut for the sake of cutting.** There is no length target and no quota. A thing leaves the body because the
  argument does not need it there, and then it goes somewhere a reader can find it: an appendix, a companion paper, or
  the archive. Nothing true and useful is lost. If removing a passage makes the reader work harder, it stays.

## The shape of a paper
- **Body:** the argument, straight through, with its example, its figure and its formal results in one place.
- **Related work:** in the body, short (about half a page), saying for each close work what it does and how this differs,
  and for each contribution whether it is new, new in this setting, or known. Never in an appendix.
- **Appendix A, full statements:** every formal result with its exact statement and theory name, including the ones the
  body only summarises, for the reader who checks.
- **Appendix B, secondary material** a practitioner will look for: tables for other protocols or parameter sets,
  secondary measurements, each labelled as proved, argued or measured.
- **Elsewhere:** a second construction with its own proof belongs in the paper where its code lives, with one sentence
  here pointing to it; test evidence and build records belong in the archive.

## How a rewrite is done
- From a blank page, never by editing the previous text. First write, on one page: the problem, the main
  result in one sentence, the example, the list of formal results with their status, and the section
  order as a chain of "therefore". Then write the paper from that page.
- The previous text, the reports and the notes are sources to consult for facts, not text to keep.
- Every fact in the new text is checked against its source (theory file, code, measurement) as it is
  written. Anything true that does not belong in the body goes to an appendix, a companion paper or the notes, and the plan says which.
- Limits: one short section, only limits a reader must know to use the result.

## Vocabulary and headings, everywhere
The derivation is the structure of the paper, not a licence for a private language.
- Use the field's terms: validator set, correct or honest participant, safety, liveness, accountability, lower bound,
  light client, trusted checkpoint, reconstruction threshold, adaptive corruption. A reader who knows the area should
  recognise every noun on first sight.
- Coin a term only when no standard one exists, define it at first use, and keep the number of coined terms to a handful.
- Titles and subtitles are ember's. Leave them as they are; the rule below is for section headings only.
- Headings name their content in standard terms ("A lower bound on liveness"), never a slogan ("Why every arbiter must
  answer"), a question, or a metaphor.
- No aphorisms, no personified protocols ("the price it pays"), no sentence that is clever instead of exact.

## The abstract
The abstract is written last, in the standard register of the field, for a reader deciding whether to open the paper.
- About 150 to 200 words, one paragraph: the setting and the problem; "We present ..."; the results, each in the
  field's own terms (safety, liveness, accountability, lower bound, IND-CCA, adaptive corruption, simulation) with its
  parameters; what is machine-checked and what is proved on paper; one measured number if cost matters.
- Standard terminology only. No term the paper coins (a reader has not met it yet), no metaphor, no aphorism, no
  rhetorical question, no sentence that needs the body to decode. "Termination requires all m arbiters to be live, and
  we prove this is inherent" is a result; "the price is that every arbiter must answer" is not.
- The derivation voice of the body does not belong here. State contributions the way a programme committee reads them.
- No list of limits; at most one clause of scope per result.
