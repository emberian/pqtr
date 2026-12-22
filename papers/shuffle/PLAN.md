# Shuffling Shamir shares with public matchings: the plan, on one page

**Problem.** n validators, fewer than a third corrupt, hold Shamir shares of M items and must publish them in an order
nobody can link to the senders, with guaranteed output. A switching network over the shares does this. Its matchings
are public. How many layers make the order uniform to an observer of the matchings, with a proof and a number, and how
few bytes does a layer cost?

**Main result, in one sentence.** For one butterfly pass relabelled by a public random permutation followed by public
uniform perfect matchings, the expected total variation distance from uniform, conditioned on the matchings, is at most
2^-40 after 61 layers at M = 4,096 (proved on paper); with one opened vector per switch and optimistic reconstruction
the protocol realises an ideal shuffle with that error against an adaptive adversary, and a validator of 100 sends
28.0 MB for the whole shuffle (measured in a single process).

**Running example.** Eight items, four validators (t = 1). One pass on eight positions is three layers; the item at 000
is uniform after it; the two items at 000 and 011 share a switch only at bit 1. E chi^2 after one pass is exactly
8.84375; after the pass and twelve matchings the exact value is 2.67e-6 and the bound 4.63e-6. An opening at n = 4:
two values, four symbols, two of them the values.

**Formal results and status** (all proved on paper; nothing is machine-checked).

| # | Result | Status |
|---|---|---|
| 1 | Mixing bound for public schedules (identity, factors, layer counts) | proved on paper; counts computed |
| 2 | Correctness and guaranteed output of the openings (full, n - t, systematic) | proved on paper |
| 3 | The online protocol realises the ideal shuffle, adaptive, no erasure, ideal preprocessing and channels | proved on paper |
| 4 | The same with the KEM channel to senders, random-oracle model | proved on paper |
| 5 | Preprocessing as implemented: identifiable abort, static | argued; tested |

**Section order, as a chain of "therefore".**
1. *Introduction.* The requirement and the example.
2. *Model.* The matchings are public, therefore the distance must be conditioned on them.
3. *Mixing with public matchings.* Conditioning turns each layer into a projector, therefore one factor per layer and
   shape; uniform matchings lose half a bit on single items, therefore a butterfly pass first; therefore the bound and
   the layer counts.
4. *The protocol.* A layer is M/2 switches; in characteristic two a switch is one opened vector; an opening is a
   codeword, therefore its redundancy can wait; inputs by masks; preprocessing supplies bits and products.
5. *Security.* Every opened value is masked once and every opened polynomial is fixed by t shares, therefore the view
   is independent of the control bits, therefore simulation, also under adaptive corruption.
6. *Formal results.* Five results, each with assumptions and what it does not cover.
7. *Performance.* Where the bytes are; the measured table.
8. *Comparison and related work.* The table at equal parameters; what is new, new here, known.
9. *Limitations.*

**Where the previous draft's material goes.**

| Previous draft (`old/main-2026-12-22.tex`) | Goes to |
|---|---|
| Lemmas on the factors, proofs | Appendix A.1 |
| "What is not proved", the conjecture, butterfly-only counts | Appendix B.1, one sentence in body 3 |
| Openings lemma and proof | statement in Result 2, proof in Appendix A.2 |
| Proof of the protocol theorem, channel corollary | Appendix A.3, A.4 |
| "The adaptive claim, exactly", "Not covered" | Result 3 to 5, as Assumes / Does not cover |
| Other M and targets, n = 1,000, 16-byte items, silent validators, signed messages | Appendix B.2 to B.4; body keeps one table |
| Log-depth networks (Czumaj's question) | Appendix B.5, with the September 2026 Thorp preprints |
| Mix-net alternative | related work, one sentence; arithmetic in Appendix B.6 |
| Mutation and test evidence | archive (`research/pq-shuffle-rs/REPORT.md`) |
