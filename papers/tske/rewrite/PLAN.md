# Slot Keys That 2f Validators Cannot Read: the plan, on one page

**Problem.** A chain of n = 3f + 1 validators holds a decryption key for each future outcome (a slot: height and
outcome, named by a sender in advance) and releases it after that outcome is decided. Shared at Shamir degree f,
every key is readable by any f + 1 validators, silently. The largest threshold at which the honest validators can
still open a decided slot alone is 2f + 1. Can a lattice slot key be generated and released at degree 2f, with
every validator dealing, at a modulus that does not grow with the roster?

**Main result, in one sentence.** A Module-LWE slot key can be shared at Shamir degree 2f among 3f + 1 validators
with every validator dealing, because one common projection matrix, drawn after every contribution is fixed, lets
everyone test the norm of the signed sum and pass over the sign vectors that fail, which holds the key within the
noise capacity of a 20-bit modulus whatever the roster (pools are admitted up to 2016 validators all dealing,
where bounds per dealer stopped at 105); and generation as coded followed by release after decision, under
adaptive corruption with erasures, is machine-checked in Isabelle/CryptHOL to have advantage at most
slots x [2 (Module-LWE advantages + two Hint-MLWE advantages) + four explicit terms], with the hash a random
oracle.

Sharper than the brief in five places.
1. "At any roster size" is true of the bound on the key. What the roster limits is whether some sign vector
   passes: the set-up admits every validator dealing up to n = 2016 at this modulus.
2. "Machine-checked down to Module-LWE and Hint-MLWE" holds for a game with one honest dealer per slot; the other
   dealers are a distribution drawn without the honest contribution. The loss for "some dealer" is proved as a sum
   over the dealers. The checked instance of the locale is a toy over GF(3329).
3. Two tail inequalities enter the bound as assumptions: the projection lemma (proved on paper here, constants in
   double precision) and the sub-Gaussian tail of one noise coefficient (proved on paper here).
4. The hashes of generation are outside the composed game. The sign rule with the matrix from a random oracle is a
   separate machine-checked statement (q_H N epsilon).
5. "2f" is f adaptive corruptions plus f validators, fixed in advance, that follow the protocol and hand over
   everything. Hint-MLWE is not reduced to Module-LWE for these distributions.

**Running example.** A chain of n = 1000 validators, f = 333, that settles sealed-bid auctions; Alice's bid is
sealed to one slot. Every definition is shown on it: 334 against 667 readers; the 333 corrupt dealers who commit
one common contribution (333 aligned in a plain sum, 244 under signs bounded by their tail, at most 40 under the
test on the sum, which 97% of sign vectors pass); the moduli each rule needs (Table 2); the measured cost at that
roster. n = 1000 is the largest measured roster of the form 3f + 1.

**Formal results and status.** MC: machine-checked in Isabelle/CryptHOL. P: proved on paper in this paper.

| # | Result | Status |
|---|---|---|
| 1 | Projection lemma: a vector of norm at least b, with any shift, modulo any q >= 40b, has a 256-row projection of squared norm at most 27.86 b^2 with probability at most 2^-128 (25.46: 2^-136) | P; two constants computed |
| 2 | Key norm: a slot takes a sign vector whose key is longer than the capacity with probability at most 128 x 2^-136 per pass | P from 1; counting step MC, inside the key generation of 6 and with the matrix from a random oracle |
| 3 | Decryption: under any key within the capacity, failure at most 2^-128 over the coins | P; algebra and union step MC |
| 4 | Release: a wrong share is rejected except with probability q^-8; 2f + 1 committed shares give the key | MC |
| 5 | Generation is ideal: generation with erasures, adaptive corruption and re-runs, then release after decision, equals the release game with an ideal generation | MC |
| 6 | End to end: advantage at most slots x [2 (MLWE + two Hint-MLWE) + 2 q_G/2^256 + 2 q_G delta + 2 eps_k + 2 q_D gamma] | MC; eps_k = N eps from 1, delta from 3 |

Appendix A carries these with theory and theorem names, and the statements the body only uses: dealer counting,
the fixed-coalition view, IND-CPA with hints, Fujisaki-Okamoto, evidence, the late-choice bound, and the per-round
layer's five statements.

**Section order, as a chain of "therefore".**
1. *The problem.* f + 1 read silently at degree f; honest validators must open alone; therefore degree 2f, the
   ceiling.
2. *What degree 2f forces.* No redundancy at release, therefore each share is verified alone. No multiplication
   among 3f + 1, therefore generation is linear and the key is a sum. The dealers together know the key, therefore
   every validator deals, therefore up to f contributions are the adversary's.
3. *The slot KEM.* A sum of contributions is not an ML-KEM key, therefore an LPR-style KEM that decrypts under any
   key within a noise capacity B; therefore generation owes ||key|| <= B.
4. *Generation.* What a dealer shares; the phases (one table); four rules of order, each with what fails without
   it: commit before the challenge, close the dealer set before anything of a key or the seed exists, erase before
   the key part is posted, commit to a share before the challenge that checks it.
5. *A key that stays short.* Bounds per dealer grow with the roster; signs alone leave the tail; a common
   projection is linear, therefore the public projections add up to a projection of the key and the sum can be
   tested; therefore the key bound needs a lemma for a projection with a shift, modulo q, at this modulus.
6. *The projection lemma.* Statement and full proof. In the body, because the lemma is new in the form the
   argument needs (the shifted lemma in use does not apply at this modulus and rests on a heuristic step), it is
   proved on paper and nothing else vouches for it, and its second step is the reason a masked sum can be tested
   at no loss.
7. *Release.* Verification of one share, combination without a decoder, timing; one paragraph each on the share
   inside a precommit (Appendix B) and on where the public random values come from.
8. *What is proved.* Results 1 to 6, each as statement, assumptions and what it does not cover; one status table;
   what binds the models to the code.
9. *Parameters and cost.* One parameter table, the hardness estimate of the hint instance by number of passes,
   one table of measured work and traffic.
10. *Related work.* Half a page: closest works and, per contribution, new, new in this setting, or known.
11. *Limits.* What a user must know that is not the scope of a result.

**The per-round key layer: Appendix B, statements in Appendix A.** The main argument does not need it: the theorems
are for release after decision. It is not a companion note either: its code lives in this crate, it carries this
paper's shares, per-share verification is what lets a certificate of exactly 2f + 1 votes open a slot, and what is
proved of it stops short of a slot statement, so a note of its own would have no main result. The body has one
paragraph, because a user of the main result must know one thing about it: with the layer on, the collusion
threshold is f again, since a seat that hands over its seeds hands over a share of every round key. No size is
cited (the encoded layer is being measured again).

**The history of defects.** Not a section. A failure appears only as the reason for a rule that is in the design:
the collusion threshold is a property of the dealer set (Section 2); synchrony of the private rows is a secrecy
assumption (Sections 2, 11); the order of posts (Section 4, rules 2 and 3); salted share leaves (rule 4); no
batching of the norm test across slots (Section 5); signs alone (Section 5); the shifted lemma outside its range
(Section 6); a named dealer costs a pass, not the pool (Section 5); the layer's pads erased with its seeds
(Appendix B).

**In the current draft, and where it goes.**

| Current draft | Goes to |
|---|---|
| 1 Introduction: opening, three costs | Sections 1 and 2 |
| 1 Contributions list (i) to (v) | the result paragraph of Section 1; novelty verdicts to Related work |
| 2 Setting: chain, adversary, network, primitives | Section 1 (slots, adversary), Section 2 (board, channels) |
| 2 Why 2f is the ceiling; who must deal | Sections 1 and 2; counting lemmas to Appendix A |
| 3 Slot KEM: keys, encryption, decryption | Section 3 |
| 3 Proposition 1 (decryption) and proof | Result 3; proof in Appendix A |
| 3 One key per t (2^2892 kernel pairs, 386 bits) | Appendix B |
| 4.1, 4.2 What a dealer shares; phases; Table 1 | Section 4, Table 1, brought to the code as it is (dealers commit to t and the projections in phase 5; one challenge for all dealers' ties; at most two passes) |
| 4.3 Why the checks bind; blame | Section 4, rule 1 |
| 4.4 What a coalition sees; Proposition 2 | Section 4 (two sentences); statement to Appendix A; superseded in the argument by Result 5 |
| 4.4 Each t_j public; private channels; no choice after seeing a key; no batching | Section 4 rules 2 and 3; Section 2 (channels); Section 5 (batching) |
| 4.5 What a seat holds | Section 4, rule 3 |
| 5.1 Bound per dealer; signs alone | Section 5, with Table 2 |
| 5.2 Testing the sum; Theorem 3 and proof | Section 5; Result 2 |
| 5.3 Why the order is what it is | Section 4 rule 2 (closing the set), Section 5 (no resampling) |
| 5.4 Going on without a named dealer | Section 5, at two passes (three are refused) |
| 5.5 What corrupt dealers can still do | Section 5 (one list); costs to Limits |
| 6 Lemma, corollary, proof, constants, optimality | Section 6 |
| 6 Table 2 (other row counts) | Appendix B |
| 6 Against the lemmas in use (two paragraphs) | Section 6 (why a new lemma), Related work (one paragraph), Appendix B (table of the lemmas) |
| 6 Exact distributions of twelve vectors as a check | NOTES; the proof is in the paper |
| 7.1 Release, verification, Proposition 6, combination | Section 7; Result 4 |
| 7.2 Timing and erasure | Section 7 (one paragraph) |
| 7.2 Four kinds of evidence and their theorems | Appendix B; statements in Appendix A |
| 7.3 A share inside the precommit | Section 7 (one paragraph); Appendix B in full, without sizes |
| 7.4 A public random value; where the three values come from | Section 7 (one paragraph); Appendix B |
| 8 Table 3 (13 rows) | Section 8 status table (6 results); Appendix A (all) |
| 8.1 Release against an ideal generation (Theorem 7) | Appendix A; Result 5 contains it |
| 8.2 Generation composed with release (Theorem 8) | Result 5 |
| 8.3 Fixed coalition, the hint, IND-CPA, bias bound | Appendix A; Result 6 uses the IND-CPA statement |
| 8.4 What the statements do not add up to | gone as a section: the join is proved (Result 6); what is left is in "does not cover" |
| 9 Table 4 (parameters), how chosen | Section 9 |
| 9 Tables 5, 6 (Core-SVP; neighbouring moduli); passes | Section 9 (estimate by passes, as run); Appendix B (moduli) |
| 9 What bounding by signs alone would cost | Section 5, Table 2 |
| 10.1, 10.2 What was measured; Tables 7, 8 | Section 9, one table from the measurements of the code as it is; per-phase split and whole generations to Appendix B |
| 10.3 Tests; mutation run | archive; NOTES |
| 11 What earlier versions got wrong (10 paragraphs) | rules in the design where a rule resulted (list above); the rest NOTES |
| 12 Related work (8 paragraphs) | Section 10 |
| 13 What is not established (13 paragraphs) | "does not cover" of each result; Section 11 for what is about use |
| 14 Conclusion | nowhere: Sections 1 and 8 say it |
