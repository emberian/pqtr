# When May a Validator Release Its Share? The plan, on one page

**Problem.** A BFT chain holds one threshold key for each future outcome (a slot: height and outcome, named by a
sender in advance) and releases it when that outcome is decided. A validator holds one share of each key. When may
it publish a share, so that the key of an outcome that loses never reaches its threshold, while the honest
validators alone can open the key of the outcome that wins?

**Main result, in one sentence.** A share may ride on a vote only if the key is named by round and value, the vote
is a locked vote, and the key opens at exactly 2f + 1 shares, and otherwise it must follow the validator's own
decision: one six-round Tendermint execution defeats the rule when any of the three is dropped (without the
first, f of 3f + 1 validators collect all 3f + 1 shares of an outcome that loses), both rules are machine-checked
on the consensus side for every f, and release after decision is machine-checked down to the IND-CCA advantage
of an abstract KEM with the key generation of ML-KEM.

Sharper than the brief in two places. "Only" is shown for Tendermint and by one execution (machine-checked at
f = 1, on paper for larger f); the three conditions are proved sufficient, not necessary in every protocol. "Down
to the KEM" holds for release after decision; for release on a locked vote the reduction exists only for keys
named per round and a challenge issued after a conflicting decision.

**Running example.** Alice's bid sealed to (height 100, batch A), four validators, validator 3 corrupt (f = 1),
and the six rounds in which validators 0, 1 and 2 precommit a block u that realizes A in rounds 0, 2 and 4 while
the chain decides w. Every definition is shown on it: binding, exposure, each row of the table of rules, the
locking argument (the binding (5, w) at the end), and the game.

**Formal results and status.** MC: machine-checked in Isabelle/CryptHOL. P: proved on paper.

| # | Result | Status |
|---|---|---|
| 1 | Six rounds: with f = 1, w is decided and every honest validator has precommitted u; also under CometBFT's lock rule | MC at f = 1; P for f > 1 and for proposers in turn |
| 2 | Agreement and state-local locking, in three models (abstract Tendermint, Algorithm 1 line by line, CometBFT's lock rule), with adaptive corruption | MC |
| 3 | Exposure. Decision rule: at most f shares of a slot that is undecided or has lost. Vote rule: at most 2f shares of a binding that loses, and a binding with 2f + 1 shares out cannot lose, then or later | MC |
| 4 | Release game = M times single-key IND-CCA, for Shamir over GF(3329), adaptive openings | MC |
| 5 | Decision rule end to end: M (IND-CCA + two seed terms + 2^-147) with ideal key generation; M (IND-CCA + 2^-147) with keys from a modelled session | MC |
| 6 | Vote rule end to end: M times IND-CCA of the given KEM, per-round keys, challenge after a conflicting decision | MC |

(The plan first listed the two exposure bounds as separate results; the cut merged them.)

**Section order, as a chain of "therefore".**
1. *The problem.* A sealed key must stay below its threshold if its outcome loses and be openable by the honest
   validators if it wins; therefore f + exposure < k <= 2f + 1.
2. *Six rounds.* The natural rule (share with the precommit, key named by height and outcome) has exposure
   2f + 1; therefore no threshold repairs it.
3. *What the six rounds force.* Varying the name, the vote and the threshold on the same execution leaves two
   rules standing; therefore the three conditions, or else the decision rule; therefore Alice's slot, whose
   round she cannot name, follows the decision rule.
4. *Why the two rules suffice.* Agreement gives the decision rule; locking, in the form that survives adaptive
   corruption, gives the vote rule; therefore the exposure bound holds in every execution.
5. *From exposure to the KEM.* The scheme on half a page; the exposure bound makes the protocol game a release
   game with a budget; therefore security reduces to single-key IND-CCA with a factor M.
6. *What is proved.* The six results, each as statement, assumptions and what it does not cover; what binds the
   models to the code.
7. *Related work.* For each close work what it does and how this differs; what is new, new here, or known.
8. *Limits.* Only what a user of the result must know.

Appendix A, *Full statements*: every theorem with its exact statement and its name, the models as transition
systems, the statements the body only summarizes, and the one status table. Appendix B, *Other protocols*: the
rule applied to AptosBFT, HotStuff-2 and Alpenglow, argued and not proved.

**Where everything in the old draft went** (revised 22 December, after the author's reading of the first cut:
related work returns to the body, full statements and the other protocols go to appendices, the per-round layer to
the paper where its code lives). The old draft is `old/main-2026-12-22.tex`.

| Old draft | Goes to |
|---|---|
| Related work (5), earlier statements of the rule (3.6), the comparison with Lie and Marsh (5.1) | body, Section 7, two thirds of a page: what each close work does, how this differs, and what is new, new in this setting or known |
| The note on a block-hash decryption context | one footnote in Section 7, for implementers |
| Machine-checked statements in full (4.1 to 4.6), four models, weights, heights, the CometBFT lock rule, the simulation | Appendix A, each with its theorem and theory name |
| The release function and its decoder (4.5, Theorem 11) | Appendix A.8 |
| Random-oracle statements (4.6, Theorem 12, Corollary 13), and which statements use an oracle and why | Appendix A.7 |
| Key generation: the ideal functionality, opened squares, seed expansion, the modelled session and its restrictions (4.2, 4.4) | Appendix A.6; the protocol itself is the companion paper's |
| Status of each statement, and what ties models to code (4.3 last paragraph) | one table, Appendix A.9; the three ties stay as a list in Section 6 |
| Other protocols (3.5, Table 4): AptosBFT, HotStuff-2, Alpenglow; what Aptos deploys; the CometBFT vote extension | Appendix B, every row labelled argued or replayed |
| Figure 2 (three rules on a time line) | body, Section 3, with rows (a) and (b); row (c) is the per-round layer and goes with it |
| Per-round key layer (3.4): setup, tests, cost table, five statements, limits | the companion paper on slot keys (`papers/tske`), where its code lives; one sentence in Section 3 points there |
| The chain table (Table 5) and proof technique remarks | the two steps of Section 5; Appendix A.5 and A.6 name the steps |
| What is not established (6), 7 paragraphs | "does not cover" of each result, the restrictions listed in Appendix A.6, and a short Limits |
| Introduction contributions list, conclusion (7) | Sections 1 and 3, and "What is new" in Section 7 |
| Evidence list and search table (3.1, Table 2): replays, exhaustive search, Rust state machine | the archive; Appendix B says what "replayed" means, Table 2 what the harness test runs |
| ABC++ ratifier, flexible consensus and rollback, the quantum restatement, the Lie and Marsh table and "how the two compose", Fast Tendermint, threshold ML-KEM by other routes, batched threshold encryption | not in the paper; `old/main-2026-12-22.tex` Section 5 keeps the text, and `NOTES.md` section 3 lists them |
| Side remarks: the adversary signs nothing punishable, an evidence rule on two outcomes would slash honest validators, a key named by height alone, the network-only adversary | not in the paper; `NOTES.md` section 3 |
