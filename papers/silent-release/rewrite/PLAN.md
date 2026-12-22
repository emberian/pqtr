# Threshold Release Without a Ceremony: the plan, on one page

**Problem.** A sender wants a message to open when a set of parties of its own choosing says that named events
have happened: two of three guardians and three of four validators, for Alice's bid. The parties have never
exchanged a message, and none of them will ever see the ciphertext. What can each party publish once, alone, so
that any sender can seal to any threshold formula over parties and events, a release is one short message that
anyone checks, and a coalition below the formula learns nothing, also when it picks its members after it has seen
the ciphertext?

**Main result, in one sentence.** If each member derives one ML-KEM-768 key per event from a 32-byte master and
commits the schedule under one Merkle root, then sharing the message key along the formula and encapsulating one
share to each key gives threshold release with no ceremony, whose secrecy is machine-checked in Isabelle/CryptHOL,
in the random-oracle model and from the IND-CPA security of the KEM alone, against an adversary that corrupts
members and collects releases after it has seen the ciphertext, with a loss linear in the number of leaves and
nothing guessed; the price is 1,120 bytes per member in every ciphertext.

Sharper than the task's reading in three places. The late-corruption theorem is for one ciphertext and a policy
fixed before the keys, with classical oracles and an abstract KEM. The seed hashes that the code publishes are in
the static theorem as a random oracle with a closed bound, and in the late-corruption theorem only as a function
of the seed with its hiding left as terms. And "no ceremony" is among members: somebody still serves the keys
to senders.

**Why this one and not the other four.** The draft carries five things. Tickets, summed release, the recipient
mode and the mempool all stand on the scheme and its secrecy; none of them is needed to state it. Tickets stay in
the body as the second result because the application cannot be stated without them: with a key per event, the
seed that opens a block's transactions opens the ones the block left out. The mempool stays as the application
because it is the question the scheme was built to answer and it shows the price (bandwidth) at the sizes someone
asked for. Summed release is a second construction with its own game, its own assumption (IND-CCA) and no use in
the mempool: Appendix B, with its theorems in Appendix A. It has no other paper to live in (its code is in this
paper's library). Its two leaks and the reason for one batch per lane go with it, in full. The recipient mode,
branch sealing and the mixer are a paragraph each in Appendix B, statements in Appendix A.

**Running example.** Alice's bid, sealed to two of three guardians (G1 to G3, tag T: "the auction closed") and
three of four validators (V1 to V4, tag T': "block 100 settles batch A"). Every definition is shown on it: the
seven records, the formula with its seven wraps (8,049 bytes beside the bid), the five releases that open it,
the sender who spoils the wrap to V2, the adversary that holds all four validators and one guardian of its
choice and is refused a second guardian, and the lane of T' whose losing outcomes V1 erases. Tickets and the
mempool move the same picture to a block: the bid at ticket 3, left out.

**Formal results and status.** MC: machine-checked in Isabelle/CryptHOL. P: proved on paper.

| # | Result | Status |
|---|---|---|
| 1 | Openers agree against a malicious sender and members, up to a header collision and a failing leaf | MC |
| 2 | Evidence is sound: valid evidence against an honest member is a hash collision or an equivocation with its real seeds; the framing game | MC |
| 3 | The punctured tree: kept state and released seeds say nothing about the seeds below a punctured prefix | MC |
| 4 | Static secrecy with the published seed hashes as a random oracle, seeds from the trees, rogue keys | MC |
| 5 | Secrecy under corruption after the ciphertext, tree-derived seeds, corruption node by node | MC; the seed hash as an oracle in this game, several ciphertexts, a policy chosen after the keys, tickets under late corruption: P |
| 6 | An excluded ticket stays sealed: ticket chosen by the adversary, then outcome and included set; several ciphertexts | MC; the closed bound for the seed-leaf hash: P |
| A | Appendix only: a branch that lost; summed release (three statements and two lemmas); release to a recipient under chosen-ciphertext attack; one honest mixer | MC |

**Section order, as a chain of "therefore".**
1. *The problem.* Members that never interact cannot share a key; therefore each holds its own keys and the
   sender shares its secret among them. The pieces are known (share-and-encrypt; one published secret per period).
   What is asked: what a member must publish so that release is short, public and accountable, and what secrecy
   holds.
2. *The scheme,* on one page: record, tag, policy; commit, seal, release, open, resolve.
3. *What each step is for.* A member that never hears from a sender must commit keys in advance; therefore a
   schedule under one root. A sender may be malicious; therefore coins derived from the message key and
   re-encryption of every wrap, and openers agree. A release must be accountable; therefore one leaf binds member,
   event, seed and key, and a verified release opens its wraps or convicts its member. Losing events must stay
   sealed after a later corruption; therefore a tree that is punctured. The size is one KEM ciphertext per member;
   sharing the encapsulation randomness is broken by two attacks; therefore 1,120 bytes.
4. *Secrecy when corruption follows the ciphertext.* Releases arrive after ciphertexts exist, so the opened set is
   chosen late; that is selective opening on the receiver side, where IND-CPA does not suffice in general; the
   wrap masks its share with a hash of the KEM secret and so does not commit to it; therefore IND-CPA suffices
   here, with one reduction per leaf.
5. *Tickets.* One key per event opens what a block left out; therefore a key per ticket, a release that is the
   cover of the decided list, and a reservation rule that gives each ticket one holder.
6. *An encrypted mempool for Ethereum.* The post's identity becomes (slot, ticket); therefore every stated
   requirement is met except bandwidth; the bytes can move to point-to-point messages (32 bytes per member in
   public), which costs an availability rule, weaker evidence and IND-CCA, and has no proof. Two limits of the
   mapping: two blocks in one slot, and a chain with no decision short of finality.
7. *What is proved.* The six results, each as statement, assumptions and what it does not cover; one status
   table; what binds the model to the code.
8. *Related work.* What is known, what is new in this setting, what is new.
9. *Limits.*
Appendix A: every statement of the development with its theory. Appendix B: summed release; the recipient mode,
branch sealing; the two attacks on shared randomness; tickets (cover sizes, admission keys, receipts, rows, the
mint); the mempool (bindings for two blocks in one slot, private delivery in numbers, per-slot totals);
measurements of the scheme.

**In the current draft, and where it goes.**

| Current draft | Goes to |
|---|---|
| 1 Introduction: Alice; prior work; three properties; five contributions | Section 1 (Alice, the requirements); Section 8 (prior work, novelty per contribution). The contribution list goes: the abstract and the status table carry it |
| 2 Setting | Section 2, first half. "Silent is not offline" to Section 9 |
| 3.1 to 3.3 Schedule, sealing, release and opening | Section 2 (definition) and Section 3 (why) |
| 3.4 Evidence | Section 3; Result 2 |
| 3.5 Lanes and the puncturable master | Sections 2 and 3; the erasure defect as one sentence there (the wipe must reach the stored copy) and a limit; its history to NOTES |
| 3.6 Two more modes (recipient, branches) | Appendix B.2; statements A.11, A.24 |
| 3.7 Why one KEM ciphertext per member | Section 3, one paragraph; the two attacks with their numbers in Appendix B.3 |
| 3.8 Summed release | Appendix B.1, whole, with both leaks and the one-batch rule; statements A.20 to A.23 |
| 4.1 to 4.3 Tickets: problem, key per ticket, reservations | Section 5 |
| Table 1 (cover sizes) | Appendix B.4; two of its numbers in Section 5 |
| 4.4 One-time admission keys | one sentence in Section 5; parameters, estimate and cost in Appendix B.4 |
| 4.5 Rows; 4.6 the interface for anonymity (mint, cascade) | Appendix B.4; the mixer statement A.25; a pointer to the companion paper on shuffling |
| 4.7 Ticket evidence | Section 5, one paragraph |
| 4.8 The ticket secrecy argument | Section 5 (the game, in words) and Result 6 |
| 5.1, 5.2 The post, the mapping, Table 2 | Section 6 |
| 5.3 Two blocks in one slot: attack, the refuted impossibility argument, hashed slot keys, four bindings | Section 6: the attack and the list of bindings in one paragraph. Appendix B.5: each binding, and hashed slot keys as the counterexample to the counting argument |
| 5.4 Private key delivery, Table 3, Figure 4 | Section 6: construction, what it gives, the three things it changes, Figure 4. Appendix B.5: the table, the six checks, per-slot arithmetic, the signature projection, failures told apart |
| 5.5 Against two lattice constructions (Table 4: S and C1) | the companion paper on the lattice scheme, which holds both constructions and their current figures; here two sentences in Section 6 (the 74.4 kB ciphertext and where the lines cross) |
| 5.6 When a member may release | Section 6, last paragraph |
| 6 Machine-checked security: model, Table 5 (23 rows), Theorems 1 to 8 | Section 7 (six results, status table, model and code) and Appendix A (all 23 rows, as 25 statements) |
| 6.3 The published seed hashes | Section 4 (the argument) and Result 4; which keys carry no seed hash: Section 9 |
| 6.7 What is out of scope | "does not cover" of each result; Section 9 |
| 7 Evaluation: what was measured, Table 6 | Appendix B.6; the three numbers the argument uses stay where they are used |
| 7.4 Tests and mutations, Table 7 | the archive; NOTES keeps the counts. One sentence in Section 7 (wire formats reproduced by a second implementation) |
| 8 Related work, ten paragraphs | Section 8, six paragraphs, every work of the old section still cited; multi-recipient encryption is cited where it is used (Section 3, Appendix B.3) and the one-time signature in Section 5; the survey behind it stays in RELATED-WORK-NOTES.md |
| 9 What is not established, eleven paragraphs | "does not cover" of each result; Section 9 for what a user must know; items about appendix material beside that material |
| 10 Conclusion | nowhere; Sections 1, 6 and 9 say it. Its "next steps" to NOTES |
| Figures 1 to 4 | reused unchanged: schedule and formula in Section 2, ticket lane in Section 5, mempool flow in Section 6 |
