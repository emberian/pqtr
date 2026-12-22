# Stock ML-KEM Keys Without a Dealer. The plan, on one page

**Problem.** A committee of n = 3f + 1 validators must hold ML-KEM-768 key pairs that nobody ever held whole, so
that a sender runs the standard's encapsulation unchanged and the committee later releases the decapsulation key
by publishing shares. How does the committee generate such keys with no dealer, distributed exactly as FIPS 203
distributes them, against f validators that are corrupted adaptively and send arbitrary messages, and how does it
release them?

**Main result, in one sentence.** A dealer-free protocol outputs ML-KEM-768 key pairs whose secret part (the 768
coefficients of ŝ and 34 field elements that fix z) is Shamir-shared at degree f, with s and e exactly centred
binomial given everything opened and z within 2^-148 of uniform; a session can abort only before the public key is
visible, and an abort excludes a validator that is corrupt or late; and for the protocol with one key per sharing
the game with adaptive corruption, erasures, aborts and a deviating set fixed before each attempt is
machine-checked in Isabelle/CryptHOL to be within 2M(κ + 1)/3329^13 of M times the IND-CCA advantage of the KEM,
at a measured 27.5 kB sent per validator per key at n = 100, which packing sharings across keys brings to 4.6 kB.

Checked against the brief's reading, and sharper in four places. (1) "Identifiable abort": an abort excludes a
validator that is corrupt or late and slashes only corrupt ones; a late honest validator can be excluded, never
slashed. (2) The adaptive theorem is about a model of the session, not the Rust code; what binds the two is a list
of tests. (3) The active bound holds for a deviating set fixed before each attempt; for a member corrupted between
the check coin and the check posts the term 1/3329^13 is false (machine-checked counterexample) and a larger term
is proved on paper. (4) "Sixfold" is 27,519 against 4,617 bytes (5.96), and the figure of 4.5 kB in older notes
predates the 34 shared elements of z and the salted leaves.

The body's one main result is the unpacked protocol with its theorem. Packing stays in the body because the cost
claim needs it; it is presented as a second protocol on the same engine, with one result block that lists what is
machine-checked of it and states that no security theorem covers it as a whole.

**Running example.** A committee of 100 validators, f = 33, generating the keys of 96 auction slots; Alice
encrypts a bid to one slot with an unmodified ML-KEM library. Every quantity is shown on it: 6,144 shared bits and
34 shared field elements per key; a share of 802 elements in 1,203 bytes; bases of 67 for the squares; a release
quorum of 67 and a tolerance of 33 missing or wrong voters; the 33 corrupt voters who complete 33 honest votes to
a polynomial with a z of their choice; widths (12, 8) with degrees 44, 55, 40, an opening quorum of 89 and a vote
of 195 bytes; the measured session of 96 keys.

**Formal results and status.** MC: machine-checked in Isabelle/CryptHOL. P: proved on paper.

| # | Result | Status |
|---|---|---|
| 1 | Exact keys: squares and bits independent; s, e exactly CBD_2 jointly independent of the 6,144 opened squares; a pool equals independent squares and the ideal functionality; z within 2^-148 of uniform | MC |
| 2 | Adaptive security of the session (one key per sharing): with erasures, aborts as adversary moves, the pre-opening state in the view and the dealers as parties, the protocol game equals the release game run by a simulator; advantage at most M times IND-CCA | MC |
| 3 | Deviating parties: + 2M(κ + 1)/3329^13 for a deviating set fixed before each attempt; counterexample for corruption between coin and check posts; a bound for that case (below 2^-118 per check at n = 2000 with 6,192 rows) | MC; MC; P |
| 4 | Composition with consensus: session key generation, then Tendermint with release after decision, at most f corruptions in all, z without a random oracle | MC |
| 5 | Release with one key per sharing, as coded: releases only the generated key, only on 2f + 1 agreeing votes, always with 2f + 1 right votes and at most f wrong, and names exactly the wrong voters; the opening of t̂ decodes with wrong posts | MC, with the row decoder as a stated assumption |
| 6 | Dispute and blame: an honest validator in time is neither blamed nor listed as silent; a validator that acts only on final rounds is never blamed; a stale view gets an honest validator blamed; every pair has a faulty member; at most f sessions abort over the life of a committee | MC, two parts under stated assumptions on the programs |
| 7 | The packed protocol, separately: the theorem for sessions that yield several keys (a locale; the packed session is not a checked instance), the session-level law for a fixed corrupted set, the square-check compression, the storage step, the re-randomised opening, the opening's acceptance rule, the commitment hit bound | MC each; no theorem for the protocol as a whole |
| 8 | Packed release: availability on 2f + 1 right votes with at most f wrong; failure below 2^-91 with eight draws per multiplicity; one draw fails with probability 1/3329 against chosen votes | MC, with the list decoder and the row decoder as stated assumptions |

**Section order, as a chain of "therefore".**
1. *Introduction.* The key must be stock, shared and never held whole; a sum of contributions is not the
   standard's distribution; therefore the random bits themselves must be generated in shares.
2. *Exact keys from shared bits.* A shared bit is the sign of a square root of an opened square, and the square
   says nothing about the sign; everything after sampling is linear; therefore s and e are exact given every
   opened square (Result 1). Nothing public determines z; therefore z is 34 more shared uniform elements read as
   an integer, with no hash.
3. *The protocol.* Shared uniform values need dealers that may be corrupt, therefore extraction; squares of
   degree 2f need masks, therefore pairwise masks over a basis of 2f + 1; dealt values need checks whose
   challenges come after them, therefore a coin; an abort after the public key is visible would be a choice among
   keys, therefore every check precedes the opening and the opening cannot abort; adaptive corruption after the
   opening must find no state that the simulator cannot explain, therefore every honest validator erases before
   any share of t̂ is visible. One figure, one table.
4. *Identifiable abort.* Key generation has no private inputs, therefore a discarded session can be published
   and replayed; a withheld message would otherwise end a session for nothing, therefore complaints answered on
   the chain; silence and lateness look alike, therefore silence excludes and does not slash; a validator stepped
   on a stale chain view is blamed (a machine-checked instance), therefore rounds are final before anyone acts on
   them; therefore at most f sessions abort.
5. *Release.* The encapsulation key fixes ŝ and nothing fixes z; f corrupt voters who see f honest votes can
   complete them to a polynomial with any z; therefore a key is released only on 2f + 1 agreeing votes, and the
   release tolerates exactly f missing or wrong voters, which is what a commit certificate tolerates.
6. *Security under adaptive corruption.* The simulator, what it forces (the erasure order), aborts as moves,
   deviating parties and why the time of corruption enters the bound, composition with consensus.
7. *Packing across keys.* The cost of Section 3 is flat in n; one sharing can hold a coefficient of several keys,
   but three steps relied on degree at most 2f, therefore a compressed square check, a storage step and a
   committed opening; stored blocks exceed the unique decoding radius, therefore list decoding with the key check
   as selector, and against chosen votes one draw of weights fails with probability 1/3329, therefore eight
   draws at each multiplicity. Measured cost of both protocols, once.
8. *Formal results.* The eight results, each as statement, assumptions and what it does not cover; what binds
   the models to the code.
9. *Related work.* What each close work does and how this differs; what is new, new in this setting, or known.
10. *Limitations.* Only what a user must know; the mode with privacy 2f in one sentence; reproducibility and
    disclosure.

Appendix A, *Full statements*: every theorem with its name and theory, the models, the statements the body only
summarises, the paper proof of the bound for corruption after the coin (sketch, with the document that has it in
full), and the one status table. Appendix B, *Secondary material*: the rounds and checks of the packed protocol,
parameter sets, what an honest-session figure leaves out (aborted sessions, complaints, the fallback of the
opening, the largest sender), release timings, refresh, resharing and the release guard, each labelled as
machine-checked, argued or measured.

**Where everything in the old draft goes.** The old draft is `../main.tex` (after promotion
`old/main-2026-12-22.tex`).

| Old draft | Goes to |
|---|---|
| Abstract, introduction, contributions list, conclusion | abstract; Section 1; "Novelty" in Section 9 |
| Setting and goals (2) | Section 1 (model and requirements); the evidence classes become the status of each result |
| Stock keys from shared bits (3): the bit, Lemma 1, what "stock" means | Section 2. The derived z = SHAKE256(tag, ek, ŝ) and its random-oracle pointer are gone: the code shares z's randomness (`NOTES.md`, 1) |
| The protocol (4), Table 1 | Section 3, with a figure of the session and the table of rounds |
| Blame by replay (5), Theorem 2 | Section 4, at the rules as coded (complaints, silence, finality); Result 6; full statements in Appendix A.6. The four theorem names that no longer exist are replaced as the outline notes map them |
| Packing (6): what breaks, layout, a packed session, Table 2 | Section 7 (what breaks, the three replacements); the round and check tables in Appendix B.1 |
| Release (7.1, 7.2) | Section 5 (one key per sharing) and Section 7 (packed), at the rule of 2f + 1 agreeing votes; the earlier limits "96 of 100 and 1,904 of 2,000" are not release conditions any more and are not in the paper |
| The release guard (7.1) | Appendix B.5, one paragraph |
| Reconstruction above degree f (7.3), Proposition 3 | not in the paper. It concerns ŝ alone, and since z is shared randomness a release at a higher degree would need a count the committee does not have (`NOTES.md`, 3). The study's report is in the archive |
| What is proved (8), Table 3, Theorems 4 and 5 | Section 6 (the argument), Section 8 (Results 1 to 4), Appendix A.2 to A.5 (every row of Table 3 with its name) |
| "What the statements do not add up to" (8.5) | the "does not cover" parts of Results 2 to 4 and 7; the programmed commitment is Appendix A.7 with its machine-checked hit bound |
| What broke (9): the first version, Table 4, mutation runs, the blind review | not in the paper: a history. Three failures are results and stay where the argument needs them: the stale view (Section 4), the chosen z (Section 5), wrong votes that hide together (Section 7). A fourth, corruption after the coin, is new since the draft (Section 6). The rest is in the reports of the archive |
| Evaluation (10), Tables 5 and 6 | one table in Section 7 at the current measurements; secondary measurements in Appendix B.3 and B.4 |
| Toward privacy 2f (11): silent OLE, dealt bits | one sentence in Limitations for the dealt-bit prototype and one for the plan of a mode in the crate; the pairwise-correlation route is not in the paper (`NOTES.md`, 3) |
| Related work (12) | Section 9, shortened to what each close work does and how this differs |
| What is not established (13) | "does not cover" of each result; Section 10 |
