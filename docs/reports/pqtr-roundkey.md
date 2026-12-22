# pqtr-roundkey: a per-round second key layer, so a slot-key share can ride on the precommit

21 December 2026. Code in `crates/pqtr-tske` (`src/roundkey.rs`, `src/bft.rs`, `src/release.rs`, `src/tests_roundkey.rs`). Nothing here is audited or proved.

Tags: **[READ]** I read it at the place named. **[RAN]** I ran it; the output is quoted or saved next to the code. **[INFERRED]** my own derivation or arithmetic, checked by nobody else.

Sources by lane name: "L19" is the timing lane's report (`lanes/L19-timing-bribery/report.md` of the consensus-release paper), "L12" the full-quorum report, "the coupling session" the Isabelle theories `Consensus_Coupling`, `Coupled_Release` and `Tendermint_Model`. "Algorithm 1" is Buchman–Kwon–Milosevic, arXiv:1807.04938. "BBNRS" is Boneh–Bünz–Nayak–Rotem–Shoup, ePrint 2025/279.

Notation: n validators, f = ⌊(n−1)/3⌋ of them corrupt at most, asynchronous before GST. A slot is (height h, outcome X), named by the sender. "Locked vote" is the Tendermint non-nil precommit.

## 0. Answers first

1. **It is built, in the existing Tendermint harness of `pqtr-tske`, and it does what L19 §2.1 sketched.** A non-nil precommit of round r carries the voter's shares of the slots its block realises, sealed under a key of round r, and the voter's seed of round r. Any 2f+1 seeds of one round open every layer of that round. No fourth harness: one harness changed (`pqtr-tske/src/bft.rs`); `pqtr-mpc` and `pqtr-sched` are untouched.
2. **The six-round execution does not open the losing slot.** All five honest validators (n = 7) precommit u with a layer, w is decided, and the adversary, using every vote in the log and the corrupt seats' own seeds and shares, ends with its own f = 2 shares of slot (1, X(u)): `TooFew { valid: 2, need: 5 }`. Test `six_rounds_of_relocking_leave_the_losing_slot_sealed`. [RAN]
3. **The counterexample is kept.** With one seed per height instead of per round, the same six rounds open the losing slot from the honest votes alone. Test `six_rounds_open_the_losing_slot_when_the_seed_ignores_the_round`. [RAN]
4. **Fast path: the slot opens from the certificate that decides the block, and no validator sends anything else.** With 2f+1 honest and f silent validators the first decision message in the log already yields the key; there is no release message in the whole log. Test `the_fast_path_opens_with_the_deciding_precommits_and_no_other_message`. [RAN]
5. **Bytes per precommit** (epoch of 1,024 enumerated rounds, one slot share of 2,794 B): [RAN] **Superseded on 22 December 2026:** these counts are too small, see the note at the head of §7.

   | | n = 100 | n = 2000 |
   |---|---|---|
   | round-key part (seed and path, corrections, tags) | 2,234 B (22.3 B per validator) | 38,039 B (19.0 B per validator) |
   | sealed share | 2,846 B | 2,846 B |
   | whole precommit with layer | 8,437 B | 44,242 B |
   | bare precommit, then a signed release after decision | 3,357 + 6,168 = 9,525 B | 9,525 B |

   L19 estimated n·32 B per vote. The round-key part measures below that. Up to about 155 validators the fast path sends fewer bytes than release-after-decision, because the release's own ML-DSA signature (3,309 B) is saved; above that it sends more. [INFERRED from the measured sizes]
6. **What L19's sketch left out, and it is the main cost.** A dealer cannot wrap a share under a seed it does not know. With hashes only, each validator must hand every other validator, privately and ahead of time, one pad per enumerated round: 32.5 B per pair per round, so 3.3 MB per validator per 1,024 rounds at n = 100 and 66.5 MB at n = 2000. [RAN] The alternative without that setup is construction A as it stands (one ML-KEM ciphertext per wrap): 1,120 B per validator per vote, 112 kB at n = 100. [INFERRED from the `pqtr-sched` wire contract]
7. **There is no single round key K_{h,r}.** Each validator has its own sealing key per round; all of them appear together when 2f+1 seeds of the round are public. A single hash-only K_{h,r} would need a dealer or a generation protocol per round. The seed plays the part of "the share of K_{h,r}" in the brief.
8. **"Sealed" means sealed until the outcome can no longer lose, not until it is decided.** f+1 honest precommits in one round plus the f corrupt seeds open that round's layers. The value is then the only one that can ever be decided at h, but no honest validator need have decided yet. This is the property every tight-threshold fast path has. [INFERRED]
9. **Mutation runs:** see §6. [RAN]
10. **Not established:** any proof. The argument of §3 is an instance of the coupling session's rule (b) plus one fact from its Tendermint model; the composed statement is not in the session, and the hash-based sharing has no privacy proof.

## 1. What I built

| file | what |
|---|---|
| `src/roundkey.rs` (new) | `RoundSetup` (epoch of enumerated rounds), `RoundSeeds` (one validator's committed seeds), `RoundKeys` (everyone's commitments; checks and opens layers), `RoundBook` (seeds plus the pads granted by others; builds a layer), `Layer`, `Binding` |
| `src/bft.rs` | `Vote.layer` under the vote's signature; the node attaches a layer when it locks and precommits (Algorithm 1 line 36); `open_cert`; fast and slow path in `decide`; seeds of a decided height are erased; `Evidence::WrongLayer`; `Evidence::DoubleVote` also covers one value with two different layers |
| `src/release.rs` | `verify_share` and `interpolate` split out of `verify_release` and `combine`, so a share in a vote passes the same checks as a share in a signed release; `VoteShare` and its codec |
| `src/ring.rs` | `unpack_bits` |
| `src/tests_roundkey.rs` (new) | 13 tests and 2 ignored measurements |
| `src/tests_bft.rs` | the stage can carry round keys; the random-schedule test is parametrised and runs in both modes |
| `research/mutations.py` | 15 new entries; 3 anchors that this change moved |
| `research/measure-layer-n100.out`, `-n2000.out`, `mutations-roundkey.out` | saved outputs |

A node without a `RoundBook` behaves exactly as before: no layer, release after decision. All earlier consensus and release tests pass unchanged in that mode. [RAN]

## 2. The construction

**Epoch setup.**
- `RoundSetup` fixes the chain, the epoch, n, a first height, a number of heights and a number R of rounds per height that have a round key. Position of (h, r): (h − first)·R + r. Rounds r ≥ R have no key.
- Validator j derives one 32-byte seed per position from a master secret and commits to them in one Keccak tree; the leaf binds the setup, the seat, the position and the seed. The registry publishes the root. The master is not kept.
- The pad of holder j for dealer i at a position is 13 elements of Z_q (q is the pool's modulus, 20 bits) from SHAKE256 over (setup, j's seed, j, i, position): about 254 bits.
- j sends i its pads for all positions, privately. This is the only pairwise step. The harness delivers grants directly, as it does the generation's private openings.

**A layer.** When validator i locks block B in round r and precommits it:
- Its sharing polynomial P has degree 2f over Z_q^13 on the roster's share points (the same points the pool uses). It passes through the pads of the first 2f+1 seats: those seats' shares are their pads. For each later seat the layer carries a correction, P at that seat's point minus that seat's pad.
- The sealing key is SHAKE256 of P(0), the position and i. The payload (i's shares of the slots B realises, each with its Merkle path to i's share commitment) is sealed with the key-committing AEAD of `pqtr-core::body`; the associated data is (chain, h, r, i, hash of B).
- The layer also carries i's seed of the position with its Merkle path, and one 8-byte tag per seat over that seat's share. The tags are keyed by a hash of i's own seed, which nobody else knows before the vote.
- The vote's signature covers the layer.
- Nil precommits and prevotes carry nothing.

**Opening.** Anyone with votes of one round:
- keeps the seeds whose opening verifies against the seat's root at this (h, r);
- for a layer of dealer i, derives each such seat's pad, adds the correction if there is one, and keeps the share if i's tag matches;
- interpolates any 2f+1 kept shares at zero, derives the key, opens the payload;
- checks each inner share against the pool's commitments as for a release, and interpolates the slot key from 2f+1 of them.

**Decision.** A node that decides B on a certificate runs the opening on the certificate's votes.
- A slot that opens: no message is sent. The certificate is the opening, for anyone.
- A slot that does not open (fewer than 2f+1 valid shares in those votes, or a round r ≥ R): the node sends its signed release, as before.
- In both cases the shares of the height's other slots and every seed of the height are destroyed.
- Two honest nodes can hold different certificates for one decision (a corrupt seat may sign one block twice with different layers; the pair is a `DoubleVote`). Then some nodes take the fast path and others release. Either way the slot opens: a certificate that satisfied one node is in its decision message for everyone. The random-schedule test opens each decided slot from all layers and releases in the log together.

**Why tags.** A dealer cannot check the pads it is granted: only the holder knows the seed. A holder that grants a false pad makes its own share of that dealer's keys wrong, and without a check an opener could not tell which of 2f+1 shares is the wrong one (degree 2f leaves no redundancy at the threshold). The tag drops exactly that share. A holder that granted nothing is treated the same way; its stand-in pad comes from a secret of the dealer that is never released.

## 3. Why it is safe, and how it sits in the coupling session

**The argument.** [INFERRED]
- Take an honest validator i and its layer in round r for value v. The adversary knows a share of i's sealing key for each corrupt seat (at most f, whatever those seats granted), and for each honest seat that has released its seed of round r. An honest seat releases that seed only inside a non-nil precommit of round r.
- So the key opens only if at least f+1 honest validators sent a non-nil precommit in round r.
- Within one round, honest non-nil precommits are all for one value: each needs 2f+1 prevotes for its value in that round, and two values cannot both have them. That value is v, since i's own precommit is among them.
- f+1 honest precommits for (r, v) make v the only value that is or ever will be decided at h.
- Contrapositive: if another value is decided at h, no round's layers for v open, in any round, and the adversary holds only the corrupt seats' own f shares of slot (h, X(v)).

**As an instance of rule (b).** [READ the coupling session; INFERRED mapping]
- `release_on_locked_vote` (in `Consensus_Coupling.thy`) takes slots, a set `lvoted` of (party, slot) locked votes, a set `shared` of released shares, and assumes `locking` (more than f honest locked votes for s exclude a conflicting decision) and `rule_b` (an honest share of s was sent with the locked vote for s, or after deciding s). Its theorem `locked_vote_exposure` gives at most f honest shares, so at most 2f exposed, once a conflicting slot is decided.
- `tm_release_on_locked_vote` (in `Tendermint_Model.thy`) instantiates it with slots = (round, value), `lvoted` = `shared` = the precommits, and `locking` from `tm_locking`.
- Here the thing that leaves an honest validator with its precommit for (r, v) is the pair (seed of round r, layer sealed in round r). Read as "its share of slot (r, v)", it satisfies `rule_b` by construction: `Node::layer_for` is called at line 36 and nowhere else. The sealing-key sharing has degree 2f, the d of `release_on_locked_vote_mlkem`.
- One fact beyond the locale is needed, because the seed is indexed by the round and not by the value: a seed released with a precommit for (r, v) is also a share toward any layer of round r for another value v′. No honest layer for (r, v′) exists, because honest non-nil precommits of one round agree. In the session this follows from the invariant `inv_pcpolka` and the lemma `no_two_polkas`; it is not stated there as a theorem of its own.
- The slow path is rule (a) (`release_after_decision`) for the inner key: a bare share leaves only after the holder decided.
- The tests see exactly the bound of `locked_vote_exposure`: in the six rounds no round has more than f honest seeds for u's layers, and the adversary's count of valid shares of the losing slot is f, its own.

**What is not an instance, and not proved.**
- `sealed_once_decided_otherwise` is stated for the game `coupled_release` with Shamir sharing over GF(3329) of a KEM secret. The outer sharing here is Shamir over Z_q whose shares are hash outputs, with public corrections and tags. Its privacy against 2f seats is a random-oracle argument I have not written down, let alone formalised.
- The composition is not in the session: "the round's keys are sealed, so the sealed shares are, so the slot key is" needs a hybrid over rounds and honest dealers and the AEAD's security.
- The model's counterexample (`round_free_binding_exposes_all`, `round_free_binding_not_locking`, f = 1) and the Rust counterexample (f = 2) are the same execution.

## 4. Prior art

**BBNRS, ePrint 2025/279.** [READ the first version, 18 February 2025, in the local mirror: §1.1, §6.1 with Fig. 1, §7.1. READ §7.1 of the revision of 9 September 2025, fetched from the Wayback Machine capture of 2025-09-10; the ePrint page lists two revisions and "a major revision of an IACR publication in ASIACRYPT 2025". The mirror holds only the first version.]
- The two-layer idea is theirs. §6 compiles a low-threshold decryption scheme into a context-dependent high-threshold one: a party encrypts its inner decryption share under a threshold identity-based encryption to the identity (ciphertext, associated data, decryption context) and releases its share of that identity's key; threshold n − f.
- §7.1 applies it to atomic broadcast: derive the context from the block, send the share with the commit vote. It rests on the *Commit Inclusion Condition*: if n − f − f′ honest parties vote to commit a block B, B is eventually committed. The text says the framework applies to Tendermint and that a block hash is a ready context.
- **For Tendermint that is false as written, in both versions.** With the commit vote read as the precommit and the block identified by its hash, the six-round execution has all 2f+1 honest validators vote to commit u, across rounds 0, 2 and 4, and u is never committed. The condition holds only per (round, block): a value re-proposed in a later round must count as a different block and the context must include the round. The revision adds a proof paragraph for the confidentiality property and changes nothing about Tendermint. [RAN the execution; INFERRED the reading]
- Xiang et al. (arXiv 2407.12172) already note a Tendermint mempool scheme that "mistakenly assumes only a single round of consensus voting" [READ in L19 §2, not re-read here].

**Where this construction differs from BBNRS §6.** [INFERRED]
- Their outer layer is a threshold IBE (Boneh–Franklin in their Appendix A): pairings, not post-quantum, and it needs a generation of the master key. Ours uses hashes and no joint generation, at the price of the pairwise pad grants.
- Their identity includes the block, so the binding to the value is cryptographic. Ours cannot: seeds must be committed before blocks exist, so the identity is (height, round) only, and the binding to the value comes from the vote rule (one value per round among honest locked votes). The construction is therefore specific to protocols with that property.
- Their inner object is a decryption share of one ciphertext. Ours is a share of the slot key the sender named, so the sender needs no context at all.
- There is no common public key for the outer layer: each validator deals its own sealing key.

## 5. Tests

All in `crates/pqtr-tske`, run filtered: `cargo test --release -p pqtr-tske --lib -- tests_roundkey tests_bft tests_release honest_generation`: 23 passed, 2 ignored. [RAN]

| test | what it shows |
|---|---|
| `six_rounds_of_relocking_leave_the_losing_slot_sealed` | n = 7, f = 2. Every honest validator precommits u with a layer (rounds 0, 2, 4; at most f per round), w is decided in round 5. The adversary ends with 2 shares of u's slot. The decided slot opens from the certificate; no release exists for it. Honest nodes hold neither the losing share nor any seed of the height afterwards. No evidence names an honest seat; an honest validator's precommits of rounds 0 and 5 are not a double vote. |
| `six_rounds_open_the_losing_slot_when_the_seed_ignores_the_round` | the counterexample: one seed per height, same execution, the losing slot's key decrypts a ciphertext, from honest votes alone |
| `six_rounds_without_round_keys_release_after_the_decision` | the same execution with no layers: the earlier rule still holds |
| `the_fast_path_opens_with_the_deciding_precommits_and_no_other_message` | 5 honest, 2 silent: only proposals and votes precede the first decision; its certificate opens the slot with exactly 2f+1 shares; one vote fewer opens nothing; a vote with its layer removed or swapped fails its signature |
| `the_slow_path_releases_after_the_decision_when_too_few_layers_are_valid` | 4 honest layers and a corrupt seat's true seed over a wrong share: 5 seeds, 4 valid shares, no key from the certificate; all 5 honest nodes release; the releases open the slot |
| `a_round_without_a_round_key_takes_the_slow_path` | R = 1, decision in round 1: no layers, releases; the next height decides in round 0 on the fast path |
| `layers_for_two_values_in_one_round_are_evidence` | two precommits with layers in one round are a `DoubleVote`; one precommit that seals a share of the other outcome's slot is a `WrongLayer`, proved by the vote and the sealing key; an honest vote with its true key, the guilty vote with another key, another block, or a broken signature are not |
| `a_layer_opens_with_any_2f_plus_one_seeds_of_its_round_and_no_fewer` | n = 4, 7, 8, 9, 13: random 2f+1 subsets open to one key, 2f never; seeds of another round and pads granted to another dealer give no share |
| `a_layer_is_bound_to_its_seed_commitment_its_round_and_its_vote` | the seed opens only at its own seat, height and round; a layer opens only under its own vote; every altered field is rejected or costs exactly one share; the signed digest covers every field |
| `a_false_or_missing_pad_grant_costs_only_that_holders_share` | false and missing grants remove those holders' shares and nothing else; the stand-in for a missing pad is not derivable from the dealer's released seed |
| `seeds_are_erased_by_height_and_absent_outside_the_epoch`, `vote_shares_round_trip` | erasure, epoch bounds, the payload codec |
| `random_byzantine_schedules_with_round_keys_never_open_a_losing_slot` | the 12 random schedules of `tests_bft` with keys on rounds 0 and 1 and real layers on half of the corrupt precommits: the decided slot opens from public data (30 slots from votes alone, 18 with releases), the losing slot never does, no evidence names an honest seat |

About the six-round script. Honest proposers lead rounds 0, 1, 2 and 4 and propose what Algorithm 1 tells them (fresh values in rounds 0 and 1; in rounds 2 and 4 their valid value u with valid rounds 0 and 2). The corrupt seats lead only rounds 3 and 5. L19's replay had the adversary lead every live round, so this is a slightly stronger execution of the same shape. [RAN] It does not settle L19's open question about an adversary with no corrupt validator: the corrupt prevotes and the two corrupt proposals are still needed.

What the test adversary does and does not do. It opens every layer in the log, on votes of any kind, with every seed that verifies for that round plus the corrupt seats' own seeds, takes every inner share that verifies, and adds the corrupt seats' shares and all bare releases. It does not search for other attacks: it does not use the pads honest validators granted the corrupt seats (a unit test shows those are no shares of another dealer's key), and it does not corrupt adaptively.

## 6. Mutation runs

`python3 -I crates/pqtr-tske/research/mutations.py <names>`, output in `research/mutations-roundkey.out`. [RAN] Each mutation removes one mechanism and runs the tests listed for it. I ran the 15 new entries and the 8 earlier entries in `bft.rs` and `release.rs`, whose code this change touched. The 17 earlier entries in `dkg.rs`, `params.rs`, `validator.rs` and `kem.rs` were not rerun; their last run is `research/mutations.out`.

| mutation | file | tests run | killed by |
|---|---|---|---|
| release share not checked against the share commitment | `release.rs` | 1 | `corrupt_release_shares_are_rejected_and_attributed` |
| release signature not checked | `release.rs` | 1 | `corrupt_release_shares_are_rejected_and_attributed` |
| share released with the precommit instead of after the decision | `bft.rs` | 2 | `a_precommitted_block_that_loses_stays_sealed`, `six_rounds_without_round_keys_release_after_the_decision` |
| shares of losing outcomes not erased at decision | `bft.rs` | 2 | `a_precommitted_block_that_loses_stays_sealed`, `six_rounds_of_relocking_leave_the_losing_slot_sealed` |
| a certificate needs only one precommit | `bft.rs` | 1 | `a_certificate_below_quorum_releases_nothing` |
| LosingRelease accepts a release of the decided outcome | `bft.rs` | 1 | `losing_and_early_releases_are_evidence_and_honest_releases_are_not` |
| EarlyRelease accepts a release carried one height later | `bft.rs` | 3 | `random_byzantine_schedules_never_open_a_losing_slot`, `random_byzantine_schedules_with_round_keys_never_open_a_losing_slot` |
| a locked node prevotes any fresh proposal | `bft.rs` | 3 | `a_precommitted_block_that_loses_stays_sealed` |
| *new in this lane:* | | | |
| round seed does not depend on the round | `roundkey.rs` | 3 | `a_layer_is_bound_to_its_seed_commitment_its_round_and_its_vote`, `six_rounds_of_relocking_leave_the_losing_slot_sealed` |
| sealing keys shared at threshold 2f | `roundkey.rs` | 2 | `a_layer_opens_with_any_2f_plus_one_seeds_of_its_round_and_no_fewer`, `six_rounds_of_relocking_leave_the_losing_slot_sealed` |
| layer rides on the prevote of a fresh proposal as well | `bft.rs` | 2 | `random_byzantine_schedules_with_round_keys_never_open_a_losing_slot`, `six_rounds_of_relocking_leave_the_losing_slot_sealed` |
| seed opening not checked against the commitment | `roundkey.rs` | 2 | `a_layer_is_bound_to_its_seed_commitment_its_round_and_its_vote` |
| share tags not checked | `roundkey.rs` | 2 | `a_false_or_missing_pad_grant_costs_only_that_holders_share`, `a_layer_is_bound_to_its_seed_commitment_its_round_and_its_vote` |
| pads do not depend on the dealer | `roundkey.rs` | 1 | `a_layer_opens_with_any_2f_plus_one_seeds_of_its_round_and_no_fewer` |
| an absent holder's pad derives from the released seed | `roundkey.rs` | 1 | `a_false_or_missing_pad_grant_costs_only_that_holders_share` |
| layer payload not bound to the block | `roundkey.rs` | 2 | `a_layer_is_bound_to_its_seed_commitment_its_round_and_its_vote` |
| shares in a layer not checked against the pool commitment | `bft.rs` | 2 | `the_slow_path_releases_after_the_decision_when_too_few_layers_are_valid` |
| vote signature does not cover the layer | `bft.rs` | 1 | `the_fast_path_opens_with_the_deciding_precommits_and_no_other_message` |
| no release after the decision when the certificate does not open the slot | `bft.rs` | 2 | `a_round_without_a_round_key_takes_the_slow_path`, `the_slow_path_releases_after_the_decision_when_too_few_layers_are_valid` |
| round seeds of a decided height are kept | `bft.rs` | 1 | `six_rounds_of_relocking_leave_the_losing_slot_sealed` |
| WrongLayer accepts a share of a realised slot | `bft.rs` | 2 | `layers_for_two_values_in_one_round_are_evidence` |
| WrongLayer does not check the vote's signature | `bft.rs` | 1 | `layers_for_two_values_in_one_round_are_evidence` |
| DoubleVote accepts votes of different rounds | `bft.rs` | 1 | `six_rounds_of_relocking_leave_the_losing_slot_sealed` |

**23 of 23 killed.** Control run on restored sources: ok.

Things the table shows beyond the count. [RAN]
- *No consensus test depends on the seed commitment.* With the commitment check removed only the unit test fails. Nobody forges a seed in the six rounds, and a forged seed yields no share that carries a tag anyway. §8 says what the commitment is for.
- *The round in the seed index and the 2f+1 threshold are each needed:* removing either fails the six-round test.
- *A layer on the prevote* fails the six-round test and the random schedules: the layer must ride on the locked vote and no earlier. In round 0 four honest validators prevote u; with the two corrupt seeds that is 2f+1 seeds of round 0. [INFERRED: I did not read which assertion failed]
- *Binding the sealed payload to the block* is caught only by the unit test. In the consensus tests nothing depends on it, since a seat that moves a layer to another block has signed two votes in a round.
- `WrongLayer accepts a share of a realised slot` does not make the six-round test fail: no test adversary submits that evidence against an honest seat there. The explicit negative case in the evidence test is what catches it.

How the runs were made. 20 entries ran in one invocation on the shared working tree, mutating it in place under file locks; I stopped that run by hand to take load off the machine, and restored the one mutated line it left (`git diff` showed that line only). The last 3 ran on a build server from an export of the same commit. During the first run another lane's manifest error made every cargo command in the workspace fail for about three minutes; no result above comes from such a call, since each KILLED line names the failing tests. The runner used to count a run with zero tests as SURVIVED and its control as ok; it now prints NO RUN (one earlier attempt of the last three on a broken tree printed three false SURVIVED lines that way before the fix).

## 7. Measurements

**22 December 2026: the byte counts of this section and of §0 item 5 are superseded.** They counted a layer by `Layer::wire_len` as it was (limbs at 20 bits, lengths of 2 and 4 bytes). The encoding a vote signs has written limbs in 4 bytes and lengths in 8 since `0f19a09`, and `wire_len` is now its length. Round-key part of a precommit: 2,896 B at n = 100 and 51,064 B at n = 2000; precommit with a layer 9,359 B and 57,527 B; bare precommit and signed release 9,781 B; the layer and a release are equal near n = 115; at n = 2000 a precommit with its layer is 17 times a bare one. The pad grants (32.5 B per pair and enumerated round; 3.3 MB and 66.5 MB per validator per epoch) are unchanged. Table, reasons and times: `docs/reports/pqtr-tske.md`, top section, §5. The text below is kept as it was written.

`cargo test --release -p pqtr-tske --lib -- measure_layer_n --ignored --nocapture --test-threads 1`, outputs in `research/measure-layer-n100.out` and `-n2000.out`. [RAN] Byte counts are exact. Times are single runs on one thread of a build server. An earlier run on a faster laptop that was heavily loaded gave 0.15–0.65 ms and 6.7 ms to build a layer and 0.16 ms and 1.6 ms to open one, so read the times as orders of magnitude. Epoch: 256 heights × 4 rounds = 1,024 seeds per validator. The inner share is a real-size share (1,024 coefficients of 20 bits) with a path in a 64-slot pool.

| | n = 100 (f = 33) | n = 2000 (f = 666) |
|---|---|---|
| seed and Merkle path | 357 B | 357 B |
| corrections, n − 2f − 1 seats × 32.5 B | 1,075 B | 21,680 B |
| tags, n × 8 B | 802 B | 16,002 B |
| **round-key part of the vote** | **2,234 B** | **38,039 B** |
| sealed payload, one slot share | 2,846 B | 2,846 B |
| sealed payload, two slot shares (outcome and "any") | 5,639 B | 5,639 B |
| layer, one slot share | 5,080 B | 40,885 B |
| precommit with that layer (ML-DSA-65 signature 3,309 B, header 48 B) | 8,437 B | 44,242 B |
| bare precommit | 3,357 B | 3,357 B |
| release after decision, with its own signature | 6,168 B | 6,168 B |
| pad grant, one pair, per enumerated round | 32.5 B | 32.5 B |
| pad grants sent per validator per epoch (as much received) | 3.3 MB | 66.5 MB |
| seed commitment, per validator | 3.0 ms | 2.4 ms |
| build one layer | 0.1 ms | 9–13 ms |
| open one layer (after the first of a seat set) | 0.13 ms | 5.7–6.1 ms |

Readings. [INFERRED]
- Round-key bytes are 37 + 32·⌈log2(rounds in the epoch)⌉ + 32.5·(n − 2f − 1) + 8n, about 18.8 B per validator for large n.
- At n = 100 a precommit with its layer (8.4 kB) is smaller than a bare precommit plus a signed release (9.5 kB). The crossover is near n = 155 (the round-key part must stay under 3,322 B).
- At n = 2000 the layer multiplies vote traffic by 13: each validator receives 2000 precommits of 44 kB, 88 MB per round, against 6.7 MB of bare precommits plus 12.3 MB of releases on the slow path. Opening the 1,333 layers of a certificate takes about 8 s on one thread at the measured 5.7 ms each (2 s at the laptop's 1.6 ms), before the per-share check against the pool that a release needs as well. The fast path is not free at that size.
- The setup is point to point, not gossiped: n(n−1)·32.5 B per enumerated round over the whole network, 0.32 MB at n = 100 and 130 MB at n = 2000. Rounds that never happen are paid for too, which argues for a small R: the slow path covers the rest.

## 8. Design decisions and the alternatives I did not build

- **Where it lives.** `pqtr-tske` has the only harness that follows Algorithm 1 line by line, the earlier four-round test, and publicly verifiable shares. `pqtr-mpc`'s harness releases after decision by certificate and would take the same layer without change to the idea; `pqtr-sched`'s seeds (construction A) could be the payload instead of a threshold ML-KEM share. Neither is wired.
- **Pads granted ahead, 32.5 B per pair per round (built).** Lowest per-vote bytes. Needs an authenticated private channel between every pair once per epoch, and pays for every enumerated round.
- **Public-key wraps, construction A as it stands (not built).** Each round seed generates an ML-KEM key; a wrap is 1,120 B. No pairwise step, but 112 kB per vote at n = 100 and 2.2 MB at n = 2000, and 1,184 B of public key per validator per round. [INFERRED]
- **Pairwise keys once per epoch, pads carried in the vote (not built).** One ML-KEM exchange per pair per epoch gives each pair a key; pads are derived from it per round and the releasing validator publishes all n of them in its vote. No per-round setup, but the round seed can no longer be committed, and the vote grows by 32.5·n B: about 5.1 kB at n = 100 and 103 kB at n = 2000 for the round-key part. A vote is gossiped to everyone and a grant is not, so this costs about n/R times more traffic overall. [INFERRED]
- **Predetermined shares.** Making the first 2f+1 seats' shares equal to their pads cuts the corrections from n to n − 2f − 1 per vote, two thirds of the bytes. The sealing key is then fixed by the pads and not chosen by the dealer, which costs nothing.
- **Tags against verified grants.** The alternative to tags is to let the dealer verify each pad at setup against a per-round tree of pad hashes in the holder's commitment. That removes 8n B per vote and makes a false pad attributable, but multiplies the grant by about 1 + log2(n) (a Merkle path per pad). I chose tags: they are paid only in rounds that happen.
- **What the seed commitment is for.** With tags, a seed that is not the committed one gives wrong pads and is dropped anyway; the mutation run shows which tests need the commitment (§6). What the commitment adds is that "seat j released its seed of round r" is checkable by anyone when the vote arrives, and that a holder is bound to one seed per round before any grant, which is what an attributable false-pad proof would need (§9).
- **Layers do not gate votes.** A precommit counts for consensus whatever its layer holds. Making precommit validity depend on the layer would let a validator stall others by granting false pads.
- **Threshold.** 2f+1 for every n, not n − f. f+1 honest locked votes suffice for the locking argument at any n ≥ 3f+1, and 2f+1 ≤ n − f keeps the fast path reachable. [INFERRED]

## 9. Open items

1. **No proof.** Write the random-oracle privacy argument for the pad-based sharing (2f seats learn nothing about P(0), given corrections and tags) and the hybrid from sealing keys to slot keys. Then state the two-layer instance in the coupling session: it needs "honest precommits of one round agree" as a theorem and a second level for the inner key.
2. **False pads are not attributable.** A holder that grants false pads loses only its own share of the fast path, and nobody can prove it lied. Signed grants (one signature over a tree of the pads) plus the seed commitment would make a mismatch a transferable proof. Not built.
3. **The private channel for grants is assumed**, as for the generation's private openings. A deployment needs an authenticated key exchange per pair per epoch and a rule for a grant that never arrives (today: that holder's share of this dealer's keys is void).
4. **Cost at n = 2000** (§7). Options, none built: 4-byte tags (a false pad then passes with probability 2^-32 and costs one layer of one round its fast path); a per-dealer list of distrusted holders instead of tags; parallel opening.
5. **Early reading.** The key of (h, X) is readable once X is the only outcome that can be decided at h, possibly long before any honest validator decides (§0 item 8). Whoever uses the fast path must accept that. A consumer that needs "decided" can ignore layers and wait for the certificate; it then gains nothing from the fast path but loses nothing either.
6. **Erasure is part of the argument.** An honest validator's unreleased seeds of a height must be destroyed at decision, or a later corruption completes old rounds. Tested for the node; the harness has no storage, so nothing is said about erasure from disk.
7. **One sealing per round.** An honest validator seals once per (height, round) with a zero nonce. A validator that restarts and precommits again in the same round would reuse the key; it would also double-sign. The harness has no restart.
8. **Other protocols.** HotStuff-2 and Jolteon second votes and Aptos order votes have the same one-value-per-view property and should take the same layer with the view as the round; not built, not checked. Aptos optimistic proposals unchecked.
9. **Adaptive corruption and a network-only adversary** are outside what was tested (L19 §7 lists the second as open).
10. **`pqtr-sched` README** says a seed must never leave in the precommit. That stays true for a bare seed; a cross-reference to the sealed form would help once construction A is wired to it.

## 10. What I did not read

- BBNRS beyond §1.1, §6.1, §7.1 (both versions) and the figure: no proofs, no Appendix A, and nothing else of the revision. I did not diff the two versions outside §7.1.
- Xiang et al. (arXiv 2407.12172) itself; I relied on L19's reading.
- The CometBFT vote-extension specification; a layer here is a field of the vote, and I did not check it against ABCI++ size limits or `VerifyVoteExtension` semantics.
- The Isabelle proofs line by line: I read the locale statements, `tm_locking`, `no_two_polkas`, the invariants and the two instance lemmas, and did not rebuild the session.
- `pqtr-mpc/src/bft.rs` beyond its header and vote types.

## 11. 2026-12-22: the tags, the dealer's own state, and a secrecy theorem for one layer

A later lane closed part of open item 1 and found and fixed a hole next to open item 6.

**What the tags are for, restated against the code.** `RoundKeys::open_with_pads` admits a share to the
interpolation only if the dealer's tag for that seat matches. A certificate has 2f+1 votes and the sharing
has degree 2f, so without the tag one false pad grant makes the interpolated key wrong and nobody can tell
which share did it. The tags serve the fast path only. Secrecy does not need them, and with 2f shares known
the tags of the other f+1 determine the key, so only a random-oracle argument covers them (the earlier text
of §3 and §9 did not mention the tags at all).

**Decision: the tags stay.** Every hash-only replacement (a tree of pad hashes in the holder's commitment)
also publishes a hash of every pad and needs the same argument. The proof now has the tags in it.

**The hole: a dealer kept every share of its own sealing keys.** `RoundBook.pads` holds, per round, every
seat's pad for this validator as dealer, which is every share of its own key of that round. `decide`
destroyed the seeds of the height and not these. A validator corrupted after a decision could therefore
open every layer it had sent at the height and read from them its shares of slots that lost, which
`decide` had just erased from its books. The six-round test's claim "a validator corrupted after the
decision has nothing left to give" checked seeds and bare shares only. The stand-in pad for a holder that
granted nothing had the same defect: one secret for the whole epoch.

| Commit | Change |
|---|---|
| `eb32b79` | `RoundBook::erase_height`: the granted pads of the height's rounds go with the seeds; `Node::decide` calls it |
| `ed7b89f` | one stand-in seed per enumerated round, destroyed with the round's seed; no layer once it is gone |

Open item 6 now reads: an honest validator's unreleased seeds of a height, the pads it was granted for the
height's rounds and its stand-in seeds for them must be destroyed at decision. All three are tested for
the node; nothing is said about erasure from disk.

**Tests.** `cargo test --release -p pqtr-tske --lib -- tests_roundkey`: 14 passed, 0 failed, 2 ignored.
The six-round test opens no honest node's own layer of the height from its state after the decision
(`TooFew { valid: 0, need: 5 }`). The erasure test opens a layer from the dealer's pads before the erasure
and not after. New: `stand_in_pads_are_erased_with_the_height`.

**Mutation runs.** `python3 -I crates/pqtr-tske/research/mutations.py granted erasing kept stand-in absent`:
7 of 7 killed, control run ok. New entries: granted pads of a decided height are kept by the node;
erasing a height leaves the granted pads; erasing a height leaves the seeds; erasing a height leaves the
stand-in seeds; one stand-in seed for every round. The entry "an absent holder's pad derives from the
released seed" has a new anchor. (The entries are in the working copy of `mutations.py`, which was not
committed by this lane because the file carried another lane's uncommitted entry.)

**The grant that cannot be checked.** `receive` stores the first well-formed grant without any link to the
holder's seed commitment. For secrecy this is harmless: a false grant is a pad of the adversary's choice at
a seat it controls, and the theorem below holds for every such choice. Attribution of a false grant
(open item 2) is unchanged.

**What is now proved** (Isabelle, theory `Round_Layer`, with `Round_Key`):

- `layer_secrecy`. One layer of an honest dealer, any n and threshold t. The pad hash, the tag hash and the
  sealing-key hash are random oracles. The adversary sees the public values of all seeds, the corrections,
  the tags of all n shares and one of two payloads sealed under the key; then it queries the oracles and
  obtains seeds one at a time, refused when the seats it knows would reach t. Seats that granted false
  pads are known from the start with pads of the adversary's choice. Its advantage is at most the one-time
  advantage against the body sealing plus 2(q_K + n·q_T)/q^13 + 2n·q_P/2^256, where q_K, q_T, q_P count key
  queries, tag queries at seats unknown at the time, and pad queries at seats unopened at the time.
- `losing_layer_below_threshold`. In the Tendermint model, in every state from which a decision of w is
  reached, a layer of round r for another value has at most 2f seats that are corrupt or have their
  round-r seed out. So in an execution in which the layer's value loses, the refusal in the game above is
  the bound consensus enforces.

**What is still not proved.** The composition: a hybrid over the honest dealers and rounds of a height,
with the seeds released by the consensus execution, ending in `sealed_once_decided_otherwise` for the slot
key. The layer statement is for a dealer that stays honest until it has decided (before that its state
holds the sealed shares themselves), for one layer, with no hash queries before the layer is seen, and
for classical queries. Details and the sentences for the paper are in the lane report
`report-isa-consA-sync.rk.md` of the consensus-release Isabelle lanes.

## 12. 2026-12-22: a round is spent when its layer is made

**The rule.** Once a validator has made its layer of a round, its state holds nothing from which that
layer's sealing key can be computed. `RoundBook::layer` destroys, when it has made the layer: every pad the
validator was granted for the round (every holder's, its own included), the round's stand-in seed, and its
seed of the round (which is in the layer). Before this, they went at the decision (§11).

**Why.** The composed secrecy proof (Isabelle `Round_Joint`, game parameter `spent`) replaces the payload of
a losing value's layers by a constant. A validator corrupted between its vote and its decision handed over
the pads, so the sealing key, together with its true share, and the constant showed; the step from one
layer to the protocol could then be proved only for a sealing that can be opened to any payload afterwards,
which a key-committing AEAD is not. With the pads gone at sending, the validator's state after the vote is
independent of the layer's key and the step needs one-time secrecy of `body::seal` only.

**What changed** (`src/roundkey.rs`, `src/bft.rs`).

| Function | Now |
|---|---|
| `RoundBook::layer(&mut self, bind, payload)` | makes the layer, then spends the round. A second call for the round returns `None` |
| `RoundBook::spend(index)` (private) | wipes `pads[holder][index]` for every holder, then `RoundSeeds::spend(index)` |
| `RoundSeeds::spend(index)` (private) | wipes the seed and the stand-in seed of the round where they lie in their vectors (`Option::zeroize`) |
| `RoundBook::erase_height(height)` | spends every round of the height, also those in which no layer was made |
| `RoundSeeds::erase_height` | removed. It destroyed seeds and no pads, and was public: the half erasure of §11 |
| `Node::layer_for(&mut self)` | the layer for the block proposed in the current round; one call site, at the lock |

- **A second layer for a round is refused, not repeated.** Nothing in `bft.rs` asks for a round's layer
  twice: the one call is behind `polka_handled.insert(round)`, and the node keeps the vote it sent, layer
  included, in its tally, from which the certificate is built. A cached layer would be public bytes with no
  reader. A second sealing would be worse than useless: `body::seal` uses a zero nonce and needs a fresh
  key for every seal, and until now `layer(&self, ..)` would seal a second payload under the round's key
  for any caller that asked. Open item 7 (one sealing per round) is now enforced by the round book for a
  validator that keeps running; a validator restarted from a state saved before its vote is as before.
- **Nothing else reads the pads.** `RoundKeys::open` derives pads from the seeds that layers released;
  `open_with_pads` has no caller outside `open` and the tests; `open_cert` uses the public commitments.
  The pads' only readers were `layer` and the erasure.
- **Where the bytes are wiped.** `RoundSeeds::erase_height` took a seed out of its `Option` and wiped the
  copy it had taken; the bytes in the vector stayed. `spend` wipes in place. No test sees this difference:
  it would need to read freed or vacated memory, and the crate denies `unsafe`.
- **A grant that arrives after a round is spent** is stored whole (`receive` is unchanged), with a pad for
  the spent round. That pad was not used in the round's layer (the stand-in was) and is no share of its
  key.
- **What a validator still holds between its vote and its decision:** its shares of the height's slots,
  which are the layer's payload. Corrupting it then gives the share itself. That is the corrupted seat's
  own share in every statement; the layer was never meant to hide it.

**Tests** (`cargo test --release -p pqtr-tske --lib -- tests_roundkey`, on the build servers). Before the
change: 16 passed, 0 failed, 2 ignored (the count had grown from §11's 14 by two tests of another lane).
After: 18 passed, 0 failed, 2 ignored (two new tests). `tests_bft`, run with it once after the change: 15
passed.

- `a_validator_that_made_its_layer_no_longer_opens_it` (new; n = 7, two heights of three rounds). The pads
  a validator held before its vote open the layer. What it holds after gives `TooFew { valid: 0, need: 5 }`;
  its seed of the round is gone; a second `layer()` returns `None` for the same vote and for another block
  and payload. The five other rounds, of this height and the next, hold what they held, and each makes a
  layer that its earlier pads open. The layer still opens with any five seeds, and the sender's seed still
  counts toward another validator's key of the round.
- `seeds_are_erased_by_height_and_absent_outside_the_epoch`: the dealer's pads of the round are zero right
  after `layer()`, before `erase_height`, and give `TooFew { valid: 0, need: 3 }`; a second `layer()` is
  `None`; the other round of the height keeps its pads until `erase_height`; the next height is untouched.
- `stand_in_pads_are_erased_with_the_layer_and_with_the_height` (renamed): with two grants missing, the
  dealer's state right after `layer()` yields no stand-in pad and opens nothing, and no stand-in seed it
  still holds gives the pad back. A round with no layer keeps its stand-in seed until `erase_height`.
- `six_rounds_of_relocking_leave_the_losing_slot_sealed`: `six_rounds` now takes every honest validator's
  state at the end of each round, and once more in round 5 when all five have precommitted u, four have
  precommitted w and nobody has decided, and tries every layer that validator has sent with everything its
  state yields for the layer's round: `TooFew { valid: 0, need: 5 }` for each of the nine layers. After
  the decision the same holds for all layers sent, and every pad of all six rounds is zero.
- `six_rounds_open_the_losing_slot_when_the_seed_ignores_the_round` runs the same checks with one seed per
  height: a validator then has one layer for the height, so its precommit of round 5 carries none.
- A corrupt seat in the tests keeps its book: `RoundBook::layer_unspent` (`#[cfg(test)]`) is what
  `Stage::precommit_sealing` uses, so two layers in one round are still made and still convicted
  (`layers_for_two_values_in_one_round_are_evidence`).
- `one_curious_seat_opens_a_losing_slot` (new) states a limit, not a rule: **the layer's collusion
  threshold is f.** The six rounds again, with seat 2 honest in every action while the adversary has the
  round seeds and slot shares seat 2 held when the height began. In round 0 two honest validators
  precommitted the block that loses. Their seeds and the two corrupt seats' are 2f = 4, and both layers give
  `TooFew { valid: 4, need: 5 }`. Seat 2's seed of round 0 is the fifth: both layers open, the two shares
  in them with the corrupt seats' two and seat 2's own are 2f+1 shares of the losing slot, and the test
  reconstructs its key and decrypts with it. Release after the decision does not have this limit: there a
  losing slot's shares never leave. No mutation belongs to this test.
- Tests that asked one book for two layers of a round now use two rounds
  (`a_layers_wire_length_is_the_length_of_its_encoding`, `measure_layer`), and `seeds_of` derives the
  released seeds from the test masters, since a book gives up a seed once.

**Outside the crate.** `crates/pqtr-conformance/tests/tm/mod.rs`, `Tm::check_layers`, read a corrupt seat's
seed by asking its looted book for a layer at every vote; it now keeps the seed it read (`Tm::loot_seeds`).
The file compiles on the build server. Its three tests (`coupling_release`) were **not run by this lane**:
the runner they need is a saved Poly/ML state built on the Mac, and this lane runs no cargo there.

**Mutation runs.** `python3 -I crates/pqtr-tske/research/mutations.py making second erasing stand-in absent
rides 'seeds of a decided'`, on a private copy of the tree on the build server: **11 of 11 killed, control
run ok.**

| Mutation | Killed by |
|---|---|
| making a layer leaves the round's pads (new) | new test, erasure test, six rounds |
| making a layer leaves the round's stand-in seed (new) | stand-in test |
| a second layer for a round is made again (new: the seed is kept, the rest wiped) | new test, erasure test |
| making a layer destroys nothing of the round (new: the code as it was) | new test, stand-in test, six rounds |
| erasing a height leaves the granted pads (new anchor) | erasure test, six rounds |
| erasing a height leaves the stand-in seeds (new anchor) | stand-in test |
| erasing a height leaves the seeds (new anchor) | erasure test, six rounds |
| round seeds of a decided height are kept (`bft.rs`) | six rounds |
| one stand-in seed for every round | stand-in test |
| an absent holder's pad derives from the released seed | false-or-missing-grant test |
| layer rides on the prevote of a fresh proposal as well (`bft.rs`; its text calls `layer_for()`) | six rounds, random schedules with round keys |

- Of §11's seven entries six are above. The seventh, "granted pads of a decided height are kept by the
  node", replaced the node's erasure by `RoundSeeds::erase_height`, which no longer exists; the entry is
  removed. "erasing a height leaves the granted pads" plants the same omission one call further in.
- The second new entry shows why the seed goes too: with the seed kept and the pads wiped, a second call
  seals under the key of the wiped pads, which anyone computes.
- In the first run "erasing a height leaves the granted pads" was killed by the six-round test only. The
  erasure test called `layer()` on the erased rounds before it read their pads, and `layer()` spends the
  round even when it returns `None`. The test now reads the pads first; run again alone, the entry is
  killed by both tests.
- `scripts/mutation-sites.py` on the list: 0 stale entries.

**State of the tree.** The code, the tests and the mutation list are in the working tree, not committed:
the files also hold another lane's uncommitted work, and that lane commits them once for both.
