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

**Formal results and status.** MC: machine-checked in Isabelle/CryptHOL. P: argued on paper.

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
6. *What is proved.* The six results, each as statement, assumptions and what it does not cover; one status
   table; what binds the models to the code.
7. *Limits.* Only what a user of the result must know.

**In the current draft and not in the new paper.**

| Current draft | Goes to |
|---|---|
| Per-round key layer (3.4): setup, tests, cost table, five statements, limits | its own short companion note; until then the old draft and NOTES.md |
| Other protocols (3.5, Table 4): AptosBFT, HotStuff-2, Alpenglow | notes; they are paper arguments and conjectures |
| Earlier statements of the rule (3.6) | one credit sentence each, where first used |
| Evidence list and search table (3.1, Table 2): replays, exhaustive search, Rust state machine | notes; the argument replaces the tests |
| The release function and its decoder (4.5, Theorem 11) | companion paper on key generation, whose share format it concerns |
| Random-oracle statements (4.6, Theorem 12, Corollary 13) | notes; they are for a key format the code no longer has |
| Four models, heights, weights (4.3) | three models named in Result 2; weights and heights one sentence |
| Key generation details (4.2) | companion paper; Result 6 states the composed bound and its restrictions |
| The chain table (Table 5) and proof technique remarks | the two steps of Section 5 |
| Related work (5) and the comparison with Lie and Marsh (5.1, Table 6) | nowhere in this paper; notes keep the text |
| ABC++ ratifier, flexible consensus and rollback, quantum restatement | nowhere; notes |
| What is not established (6), 7 paragraphs | "does not cover" of each result, and a short Limits |
| Conclusion (7) | nowhere; the answer is in Sections 1 and 3 |
| Figure 2 (three rules on a time line) | nowhere; two sentences in Limits say it |
| Side remarks cut in the last step: the adversary signs nothing punishable, a slot key opens the whole slot, the pairing-based systems, the Ferveo design | NOTES.md |
