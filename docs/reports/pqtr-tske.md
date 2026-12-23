# pqtr-tske: threshold slot-key encryption

21 December 2026. Crate `crates/pqtr-tske`. Nothing here is audited. The one thing proved is the detection lemma of the first section, by its author alone.

Tags: **[READ]** I read it at the place named. **[RAN]** I ran the command and the output is quoted or saved next to it. **[INFERRED]** my own derivation or arithmetic, not checked by anyone else.

Sources are named by lane: "L6 spec" is the TSKE specification, "L12", "L19" the full-quorum and timing reports, "L20", "L21" the two cold audits. ENP24 is Espitau–Niot–Prest, eprint 2024/959.

## On the shared harness and the authentication layer: 22 December 2026 (migration)

Lane `migrate`. The full account, with the before/after byte tables, is
`docs/reports/migrate-2026-12-22.md`; this section is what a reader of this report needs. Where a
statement below disagrees with this section, this section describes the code.

- **`src/bft.rs` and `src/sig.rs` are gone.** Consensus is `pqtr-bft`; release is its application
  (`src/app.rs`, `Releaser`); the release rules' evidence is `src/evidence.rs`. The §§ below that
  describe the old node's stores, its first-proposal rule, rows B2 to B7 and their tests describe
  code that no longer exists.
- **A release is a share in the validator's RATIFY**, after its own decision, bound to the chain
  digest the RATIFY states (not to the node's certificate, which differs between honest nodes).
  Others' shares are read off the chain's record. The early-release rule of §1 of the section
  below has no counterpart: see "Evidence over RATIFYs" in the migration report.
- **Generation runs on the chain, one phase per height**, and a post is a leaf of its seat's
  transcript under the root its RATIFY carries (`pqtr_core::auth`). Posts carry no signatures.
  The generation digest is unchanged.
- **Measured**: per validator per pool, 1.32 MB of signatures read become 16.4 kB (12.8 kB of
  roots, 3.6 kB of openings) at n = 100; 26.47 MB become 328 kB at n = 2000. Consensus during the
  eight heights of a generation costs 16.4 MB per validator at n = 100.
- **Tests**: 82 (was 93); 19 of the 31 removed are ported onto the harness in `tests_app.rs`, 12
  tested the old node's stores. Mutation list: 57 entries on removed code out, 34 on the new rules
  in, 135 in all (result in the migration report).

## The mutation list in full, an early release in either order, a layer's bytes as signed: 22 December 2026 (third round)

Commits 1761ca8 (code, tests, mutation list) and the one that carries this text. Added by the lane that finished what the section below left open ("the finishing lane"). Where a statement below disagrees with this section, this section describes the code. The same commit carries another lane's change to the round keys (`RoundBook::layer` destroys the round's pads and seeds when it has made the layer; `Node::layer_for` takes no block): that lane's account is §12 of `docs/reports/pqtr-roundkey.md`, and nothing here is about it except the mutation table, which ran its entries too.

### Answers first

- **The surviving mutation was a lost test, not a changed rule** (§1). "EarlyRelease accepts a release carried one height later" changes what `Evidence::verify` accepts. Until d13297e a node chose its evidence by calling `verify` on every pair of a stored release and a decided block, so the tests saw the mutated rule through the node. Since d13297e a node compares for itself and `verify` is what a third party runs; no test gave `verify` a release carried at a legitimate height. The comparison was the same `≤` in all three places before and after. It is one function now (`is_early`), the test hands `verify` both kinds of carried release, and the entry is killed, with a second entry for the other direction.
- **One thing about early releases was wrong and is changed** (§1): a node that received a release *after* the block that carried it early dropped it unjudged when the slot was more than two heights ahead of the node, or when the seat already had two releases of the slot there. It had the release and the block in hand. It judges such a release now, and still does not store it. `Evidence::verify`, the rule about what is evidence, is unchanged.
- **The two entries that did not build are repaired and killed** (§2).
- **The whole list** (§3): 158 entries, **158 killed, none survived, none failed to build**, on a copy of the committed tree, with the suite at 93 passed and 0 failed. The run before it, on the tree as the section below left it, was 141 killed, 1 survived, 2 not built, of 144.
- **The audit rows B2 to B8** (§4): every fix has an entry that puts the old behaviour back, and each is killed. Two tests did not fail without their fix and are replaced or joined by ones that do: B3's recursion (the old test passes with the recursion back) and B7's round overflow (no test).
- **A layer's bytes** (§5): `Layer::wire_len` counted limbs at 20 bits and short lengths; the encoding a vote signs writes limbs in 4 bytes and lengths in 8. It is now the length of that encoding. The round-key part of a precommit is 2,896 B at n = 100 and 51,064 B at n = 2000 (was reported as 2,234 and 38,039). The pad grants per validator per epoch are what they were (3.3 MB, 66.5 MB).
- **The two measurements at n = 2000** (§6): one pass provided for, 1.16 s per key; a first pass that names a dealer, 1.21 s; the second pass on top, 0.21 s. The last figure did not repeat: two of four runs took 0.92 s and 1.35 s for it.
- **Not done** (§8): the list of §8 of the section below, unchanged; the paper texts that quote the old layer sizes; a cause for the spread of the second-pass timing.

### 1. Early releases

[READ `bft.rs` at 76f34c9, d13297e and now; RAN the tests and entries named]

**What the entry plants.** In `Evidence::verify`, `EarlyRelease` accepts a release that a decided block carries at or below the slot's height. The entry makes that "at or below the height after the slot's". The height after is where an honest proposer carries the honest releases of a height, so under the mutation anyone convicts every honest seat.

**Why it was killed at 76f34c9 and survived at 4df337c.**
- At 76f34c9 `on_release` and `decide` built a `LosingRelease` and an `EarlyRelease` for every pair (stored release, decided block) and kept what `Evidence::verify` accepted. The mutated rule put honest seats into `node.evidence`, and `assert_evidence_names_only` failed in the random schedules.
- d13297e (row B6) stopped the pairing: a node now finds an early release by its own comparison, in `decide` for the releases it holds and in `on_release` through the digests its kept blocks carried, and stores the evidence without running `verify` on it. The comparison then stood in three places and the entry changed one, the one no node calls.
- No test called that one on a release carried at a legitimate height. `losing_and_early…` tries every honest release against every decided block, but its block of height 2 is a corrupt proposer's and carried the early release only; the random schedules run `verify` on what the node selected and nothing else.

**Is the rule right?** [INFERRED] Yes, and it did not change.
- *Never an honest seat.* An honest node signs a release of slot (h, o) inside `decide` of height h, and the release names the decided block and the digest of its certificate. A decided block of height h is that block, which existed before the release and cannot contain the digest of a message that contains its own hash. A decided block of a lower height was decided earlier still. So no decided block at or below h carries an honest release of a slot of h; the block of h + 1 does, and is not evidence.
- *Never missing one.* A release is provably early only through a block that carries it: nothing else fixes when it existed. Every decided block at or below the slot's height that carries it convicts, with no bound on the distance between the two heights.

**What changed.**
- `is_early(carried, slot)` is the comparison, used by `Evidence::verify`, `on_release` and `decide`. An entry on it changes all three.
- `losing_and_early…`: the block of height 2 also carries an honest release of height 1. `verify` must name seat 3 for the release of a slot of height 2 in that block and nobody for the honest one.
- Entries: "EarlyRelease accepts a release carried one height later" (killed by that test and by both random-schedule tests) and the new "EarlyRelease misses a release carried at its slot's own height" (`<` for `≤`; killed by that test).

**What a node records, which did change.** [READ; RAN `an_early_release_is_evidence_whichever_comes_first`]
- The two orders. A node that holds the release when the carrying block is decided judges it in `decide`. A node that receives it afterwards judges it in `on_release` against the blocks it keeps. The second path had no test: its entry ("a release that arrives after the block that carried it is not judged") is killed by the new test and by none of `losing_and_early…`, `releases_are_checked_once…` and the random schedules.
- **The defect.** In the second order `on_release` returned before it looked at the release when the slot was more than `HEIGHTS_AHEAD` above the node, or when the seat had `RELEASES_PER_SEAT` releases of the slot there (or one naming the same block). A corrupt proposer can carry a release of any later slot, and a seat can fill its own two places first. The node had both halves of the evidence and recorded nothing.
- **Now** a release whose digest a kept decided block carries at or below its slot's height is judged before those bounds, once per seat and slot (a seat already accused of it is not looked at again). It is stored only if it would have been stored anyway, so the bounds of row B6 hold as they were. The new test covers both cases, and its three entries are in the table (§3).
- **What a node still does not record**, and why that stays. If the release reaches a node only *before* the block that will carry it, and its slot is more than `HEIGHTS_AHEAD` ahead, the node drops it and has nothing to judge when the block is decided, unless the release reaches it again. Keeping such releases would be the unbounded store of row B6: two releases of about 6 kB per seat and slot, for every slot of every pool held. Whoever holds the release and the block can still convict: `verify` has no such bound. A node also keeps a carried digest only as long as the block (`DECIDED_KEPT` = 16 heights).
- A release that is signed before the decision and never carried in a block at or below its height is not evidence of anything under this rule, as before; if it names another block than the decided one it is a `LosingRelease` at the decision.
- Told to the proof lane: the rule of evidence is unchanged; what a node records gained the two cases.

### 2. The two entries that did not build

[RAN: both killed]

| entry | replacement now | killed by |
|---|---|---|
| share released with the precommit instead of after the decision | the block is read from `self.cur.proposals[&round]`, where d13297e keeps proposals | `a_precommitted_block_that_loses_stays_sealed`, `six_rounds_without_round_keys_release_after_the_decision` |
| layer rides on the prevote of a fresh proposal as well | `self.layer_for()` on the prevote of line 22 | `six_rounds_of_relocking_leave_the_losing_slot_sealed`, `random_byzantine_schedules_with_round_keys_never_open_a_losing_slot` |

- Each plants the rule it planted before: a bare share leaves at the precommit; a sealed share leaves on a vote that locks nothing.
- `scripts/mutation-sites.py` checks that the text to replace is in the sources. It cannot check the replacement, so an entry can go on naming a place and stop building. The runner reports that as NO BUILD and never as survived; the table below has a column for it.

### 3. The whole list

[RAN: `python3 -I crates/pqtr-tske/research/mutations.py --shard=K/8`, K = 0 to 7, eight copies of the tree of 1761ca8 on a build box, each with its own target directory; the copy was compared with the committed sources file by file before the run. Output: `research/mutations.out`]

| file | entries | killed | survived | not built | no run |
|---|---|---|---|---|---|
| `bft.rs` | 53 | 53 | 0 | 0 | 0 |
| `dkg.rs` | 44 | 44 | 0 | 0 | 0 |
| `roundkey.rs` | 18 | 18 | 0 | 0 | 0 |
| `validator.rs` | 17 | 17 | 0 | 0 | 0 |
| `params.rs` | 13 | 13 | 0 | 0 | 0 |
| `release.rs` | 8 | 8 | 0 | 0 | 0 |
| `kem.rs` | 3 | 3 | 0 | 0 | 0 |
| `pool.rs` | 1 | 1 | 0 | 0 | 0 |
| `field.rs` | 1 | 1 | 0 | 0 | 0 |
| **all** | **158** | **158** | **0** | **0** | **0** |

- Every shard's control run after it restored the sources passed. No entry was skipped for a stale anchor (`scripts/mutation-sites.py`: 160 places, none stale; two entries change two places each).
- **The run before this one**, by the lane of the section below on copies of 4df337c: 144 entries, 141 killed, 1 survived, 2 not built; the three are §1 and §2. Every one of the other 141 is killed again here.
- **Where the 158 come from:** the 144; less one that the round-key lane dropped as the same mutation as another ("granted pads of a decided height are kept by the node"); plus that lane's four ("making a layer leaves the round's pads", "… the round's stand-in seed", "a second layer for a round is made again", "making a layer destroys nothing of the round"); plus eleven of this lane: the second early-release entry, three for what a node records of an early release when it arrives after the block, one for when it is held at the decision, five that revert audit fixes (§4), and the layer's wire length (§5).
- No survivor is left to explain. What the list does not plant is in §4 (costs that no test observes) and in §6 of the section below (wipes of freed memory).

### 4. The audit rows, each fix reverted

[RAN: the entries are rows of the table of §3; the tests are in `tests_bft.rs` and `tests_audit.rs`]

| Row | Entry that puts the old behaviour back | Test that fails with it |
|---|---|---|
| B2 | a vote of a later height is kept without its signature being checked | `messages_for_later_heights_are_checked_before_they_are_kept` |
| B2 | a decision of a later height is kept without its certificate being checked | the same, and `a_certificate_below_quorum_releases_nothing` |
| B2 | votes and proposals of any later height are kept | the same |
| B2 | decisions of any later height are kept | `decisions_are_kept_for_the_next_heights_only` (new) |
| B3 | every later decision is kept, and a decision applies the next from inside itself | `decisions_newest_first_are_applied_without_a_deeper_stack` (new): the test process dies of a stack overflow |
| B4 | every distinct vote of a seat is kept in full; a seat's further prevoted values are recorded without bound; a seat holds a place in every round beyond the window; a seat is accused again for every pair | `a_seat_cannot_fill_a_node_with_votes` |
| B4 | a prevote recorded by value does not count; a seat with more prevoted values than a node records counts only for those | `an_equivocators_votes_count_wherever_they_arrive` |
| B5 | a block may carry any number of releases; a seat holds a place in every round beyond the window | `a_proposer_cannot_fill_a_node_with_proposals` |
| B6 | a seat's releases of a slot are kept without bound; releases of decided heights are never dropped; a proposer carries releases whose share does not verify | `releases_are_checked_once_and_kept_per_seat_and_slot` |
| B6 | releases of slots of any later height are kept | `a_release_of_a_slot_far_ahead_is_not_kept` (new) |
| B7 | the proposer of height 0 subtracts one from its height | `the_first_proposer_of_a_chain_from_height_zero_carries_nothing`, in the debug profile |
| B7 | a precommit timeout in the last round starts round 0 | `a_precommit_timeout_in_the_last_round_changes_nothing` (new) |
| B8 | an opening is not checked for shape on receipt; a path of any depth passes the receipt check; no allowance on a dealer's channel | `an_opening_of_the_wrong_shape_is_refused_on_receipt` |

- **B3.** `a_node_far_behind_catches_up_from_messages_in_any_order` passes with the recursion back, because five heights are five frames. The new test hands a node the valid decisions of 3000 heights newest first on a thread with 1 MiB of stack. With the fix it keeps eight, applies them with the decision of its own height, and takes the rest in ascending order. With the old shape (every later decision kept; `decide` applying the next one from inside itself) the thread overflows. The runner counts a test process that dies on a signal as a kill and prints the signal.
- **B7, the subtraction.** In a release build the old code wrapped and carried nothing, so no test can fail there; the entry runs the test in the debug profile, after running it there without the mutation.
- **B7, the round.** There was no test. Wrapping to round 0 is not harmless in a release build: the others' votes bring the node straight back to the last round, where it votes a second time. In the test it had prevoted nil on a timeout and then prevotes the proposal that arrived late: two prevotes of one honest seat in one round.
- **What no entry reverts**, because nothing observable depends on it: the order of the cheap checks and the signature in `admit_vote` and `Evidence::verify` (rows B4, B6), and proposals stored with their hash (B5). Those are costs, and the tests do not count signature checks.
- The runner (`research/mutations.py`) learned three things for this: an entry may change several places at once, an entry may ask for the debug profile, and a test process that dies on a signal is a kill.

### 5. A layer's bytes

[READ `roundkey.rs`; RAN `a_layers_wire_length_is_the_length_of_its_encoding`, `measure_layer_n100`, `measure_layer_n2000`]

**What was wrong.** Since 0f19a09 the digest a vote signs is over `Layer::encode`, which writes every correction limb in 4 bytes and every list length in 8, so that no two layers share a signature. `Layer::wire_len` went on counting limbs at 20 bits and lengths of 2 and 4 bytes. The two measurements assert that the two agree and panicked; the saved outputs were from before.

**What is on the wire** is the encoding that is signed: the crate has no other encoding of a layer and no decoder. `wire_len` is now its length, part by part. The test compares the two for 320 combinations of list lengths and for the layers a validator builds at n = 4, 7, 10 and 100; the entry that counts corrections at 20 bits again is killed by it.

**Two more things the old outputs had wrong**, both in the measurement and not in the code. The sealed share is 32 bytes longer than the saved outputs say, because a vote share carries the salt of its leaf. And the measurement gave the share the Merkle path of a tree of 64 leaves, where the share tree of a 64-slot pool has 64 × 128 (one leaf per slot and sign candidate): 13 siblings, not 6. A release is now counted by `SignedRelease::wire_len`.

| bytes | n = 100 (f = 33) | n = 2000 (f = 666) | was reported |
|---|---|---|---|
| seed and Merkle path (1,024 rounds) | 364 | 364 | 357 |
| corrections, 8 + 52 per seat past 2f + 1 | 1,724 | 34,692 | 1,075; 21,680 |
| tags, 8 + 8 per seat | 808 | 16,008 | 802; 16,002 |
| **round-key part of a precommit** | **2,896** | **51,064** | 2,234; 38,039 |
| sealed payload, one slot share (payload 3,050) | 3,106 | 3,106 | 2,846 |
| sealed payload, two slot shares | 6,155 | 6,155 | 5,639 |
| layer, one slot share | 6,002 | 54,170 | 5,080; 40,885 |
| precommit with that layer (signature 3,309, header 48) | 9,359 | 57,527 | 8,437; 44,242 |
| bare precommit | 3,357 | 3,357 | 3,357 |
| release after the decision, with its signature | 6,424 | 6,424 | 6,168 |
| bare precommit and signed release | 9,781 | 9,781 | 9,525 |
| pad grants sent per validator per epoch | 3.3 MB | 66.5 MB | the same |

**Which stated costs change.** [INFERRED from the table]
- *Per validator per epoch: nothing.* The pad grants are 13 limbs of 20 bits per pair and enumerated round, 32.5 B, sent once and privately. They are in no layer and no signature. The figure is computed from the limb count: the crate has no encoder for a grant either, and `RoundBook::receive` takes only reduced limbs, so 20 bits a limb is what a grant needs.
- *Per vote.* The round-key part is 380 + 52 (n − 2f − 1) + 8n bytes, about 25.3 B per validator for large n (was 18.8).
- At n = 100 a precommit with its layer is still smaller than a bare precommit and a signed release, by 422 B (was 1,088).
- The two are equal near n = 115 (was 155): the round-key part must stay under 3,318 B.
- At n = 2000 a precommit with its layer is 17 times a bare one (was 13): 2000 of them are 115 MB per round for each validator (was 88 MB), against 6.7 MB of bare precommits and 12.8 MB of releases.
- Times, alone on one isolated core, one run each: a layer is built in 0.2 ms at n = 100 and 36 ms at n = 2000, and opened in 0.1 to 0.2 ms and 1.9 ms after the first of a seat set (0.3 to 0.7 ms and 10 ms for the first). The 36 ms is the n − 2f − 1 corrections, each an interpolation through 2f + 1 pads of 13 limbs.
- **Not taken:** limbs at 20 bits on the wire. `Vote::verify` now refuses a layer with an unreduced limb before it hashes anything, so a packed encoding would be injective on every layer that is accepted, and 13.0 kB shorter at n = 2000. It needs a decoder that refuses what `well_formed` refuses, and the digest would then cover fewer bytes than the struct holds. Nobody has asked for it.
- Outputs: `research/measure-layer-n100.out`, `-n2000.out`. Texts that still quote the old figures are listed in §8.

### 6. The measurements at n = 2000

[RAN; the conditions of §5 of the section below: one x86 core at 4.0 GHz, isolated, wall time]

| | n = 2000 | runs |
|---|---|---|
| one pass provided for: work per key | 1.16 s | 1.165 s and 1.155 s, each alone on its core; 1.372 s with three such processes on the three isolated cores |
| two passes, seat 1 named in the first: first pass | 1.21 s | 1.210 s; 1.405 s; 1.416 s and 1.445 s (two of three in parallel) |
| the second pass on top | 0.21 s | 0.212 s and 0.217 s; 0.920 s; 1.349 s |
| a dealer posts in phase 6, two passes / one | 83,024 / 82,992 B | exact |
| second pass: a dealer's hint; its row from the named dealer | 27,144 B; 6,844 B | exact |
| second pass: read from the board | 68.0 MB more | exact |

- The cells of the tables below carry the first run of each kind, with these figures beside it.
- **The times at this size are good to about 20%, and the second pass is not settled.** Phase by phase the four runs with a named dealer agree within 2% except where one run takes several times longer in one or two phases: phase 7 in one (0.355 s against 0.168 s), the dealer's phase-6 post in the two parallel ones (0.13 to 0.16 s against 0.03 s), and the second pass's check of n hints in two (0.59 and 0.62 s against 0.058 s). The 1.21 s is the one first pass without such a phase, and the 0.21 s the two second passes without one.
- [INFERRED, not measured] The slow phases are not the arithmetic: the same binary on the same pinned core does the same work. When the slowest run was taken the host had under 1 GB of memory available and was swapping, with other projects' jobs holding 68 GB; the second pass maps memory afresh for 2000 hints and 2000 rows. No run counted page faults, so this is a guess with one observation behind it.
- With three processes of this size at once on the three isolated cores the figures were 15 to 20% higher (one run of each kind). The three cores share a 16 MB cache and the memory bus; I did not separate the two. The figures of the section below for n = 2000 were taken with one or two such neighbours.
- Outputs: `research/measure-seat-one-pass-n2000.out` (1.165 s), `measure-seat-named-n2000.out` (first pass 1.210 s, second 0.920 s) and `measure-seat-named-n2000-repeat.out` (1.416 s, 0.212 s). The raw outputs behind the "before" and "kernels" columns of the section below are now saved too: `measure-seat-before-n*.out`, `measure-seat-kernels-n*.out`.

### 7. Housekeeping

- The earlier lane's copies of c9b46be, d863c4d, 9c7077f and 4df337c on the two build boxes, with their build trees, and the four source copies they were made from are removed (about 600 MB), each after its listing was read and when no process had its directory or a file of it open. The bench host's quiet mode was left on while another lane's benchmark ran under it; its own timer has since ended it.
- `cargo test --release -p pqtr-tske --lib -- --skip measure` on the same copy: **93 passed, 0 failed**, 14 measurements filtered out. [RAN; count checked] It was 85 at 4df337c: six new tests of this lane and two of the round-key lane. The conformance tests were not run: their runner is not on the build boxes, and the round-key lane's change to `crates/pqtr-conformance/tests/tm/mod.rs` was compiled only.

### 8. What remains

- Everything in §8 of the section below: the per-dealer degree-test challenge, the scalar products of public values, the three `bft.rs` items, the authentication layer, the constant-time review, more than one named dealer.
- **Texts that quote the old layer sizes**, for their owners: `papers/tske/main.tex` ("a precommit at n = 100 is 8,437 bytes"), the layer table and the paragraph after it in the earlier draft of paper 1 (`papers/consensus-release`: 2,234; 38,039; 8,437; 44,242; 9,525; "near n = 155"; "about 13 times"), `docs/reports/pqtr-roundkey.md` §0 item 5 and §7, and two critique files under `papers/critiques`. The corrected table is in both papers' `OUTLINE-NOTES.md`.
- **The second-pass time at n = 2000** wants a run that counts page faults per phase, on a host with memory to spare.
- **What a node does not record of an early release** (§1): a release seen only before the block that carries it, for a slot more than two heights ahead.

## A target the setup enforces, shared kernels, one challenge for all dealers, bounded stores: 22 December 2026 (later)

Commits f9ac4f1, d863c4d, d13297e, 665c4d7, 9c7077f, 4df337c and the one that carries this text. Added by the lane that followed the one below, with a second lane for the consensus and release files ("the audit lane"; its commits are d13297e and 665c4d7). Where a statement below disagrees with this section, this section describes the code. "The audit" is `docs/reports/input-audit-2026-12-22.md`, pqtr-tske section; "the proof lane" is the Isabelle lane, which was told every rule and constant named here with its commit.

### Answers first

- **A setup under the target is refused** (§1). Target: 128 Core-SVP bits of one contribution given every hint of the pool, on the pessimistic column. Three passes (127.8) are refused; one and two are admitted. Stale figures in the sections below are corrected in place.
- **The audit's resource rows are fixed** (§2): B2 to B7 in `bft.rs` by the audit lane, B8 in `Validator::receive`. One rule there is new and is not "a message that was not delivered": how a seat that signs many prevotes in a round is counted.
- **The kernels are `pqtr-arith`'s and the old code is gone** (§3), with every value unchanged. On a quiet core this alone moves one validator's work per key at n = 2000 from 2.18 s to 2.04 s: the receiver's and the dealer's parts fall by 2 to 4 times, and the board check gets slower (1.24 s to 1.46 s), because the scalar product is now a Barrett product without a branch.
- **The common challenge is built, in the commit-then-open form, and holds up** (§4). With it one validator's work per key at n = 2000 is **1.31 s** (2.18 s before this round), the board check 0.77 s (1.24 s), the receiver's check of n dealers 0.17 s (0.52 s).
- **What is left of the work is one thing** (§5): the degree-test challenge of phase 2 is still drawn per dealer, and that is 0.64 s of the 1.31 s. Not changed; the proof lane has been asked.
- **Mutations** (§7): 141 of 144 killed. Open: one survivor and two entries that do not build, all three in `bft.rs`, not repaired by this lane. (Repaired since: the section above.)
- **Not done** (§8): that challenge; a constant-time review beyond the rows of the audit; the conformance tests were not run; the lagging-node gap in `bft.rs`.

### 1. The target

[READ `params.rs`; RAN the tests named]

- `params::TARGET_BITS = 128.0`. It is measured on one honest dealer's contribution (s, e) given its t and the hints of every pass the pool provides for (p × 256 rows; a dealer corrupted after phase 6 gives up all of them). The figure is the lattice estimator's Core-SVP, the lower of primal uSVP and dual-hybrid, for the contribution narrowed by the isotropic bound. The column: the top singular value of the hint matrix taken as the largest among 2^64 seeds, because the last poster of phase 4 can try seeds. That bound for this matrix is still unproved (section below, §2).
- `params::HINT_BITS`, per pass count, (unchosen matrix, pessimistic): (131.7, 129.9), (130.5, 128.8), (129.7, 127.8). `setup_refuses_a_pass_count_under_the_target` parses `research/params.out` and compares, so the table cannot drift from the estimator's output.
- `Setup::with_masks` returns `SetupError::UnderTarget { masks }` when `hint_bits(masks) < TARGET_BITS`. Today that is three passes. `MAX_MASKS = 3` now means "passes the protocol has phases for". A test-only constructor (`Setup::below_target`) builds a three-pass setup for the test of the pass mechanism; no public constructor does.
- Nothing else about a setup moves the figure: it does not depend on the roster, the dealer set or the slots.
- **Consequences.** f corrupt seats burn at most f/2 pools (the section below said f/3 with three passes). The per-seed key bound is masks × 2^-129 with masks ≤ 2.
- **Stale figures corrected in place** in the sections below, in `params.py`/`params.out` and in the design note: σ_y = 46.99 (was 47), `ETA_Y` = 4416 (4418), `EV2` = 827392, `BV2` = 2068480, every validator deals up to n = 2016 (2015), full threshold up to 2652 (2649), 129.9 with a chosen matrix (130.2), and the neighbouring moduli's ceilings 1151, 1514, 2293 (each was one lower). `lemma.out` labelled the constant 25.46 "64 sign candidates and 2^-2 to spare"; the crate draws 128, which leaves 2^-1 per pass. The constant is unchanged.
- The paper notes have the list of lines of `main.tex` that still say otherwise (`papers/tske/OUTLINE-NOTES.md`, last section).

### 2. The audit's resource rows

**B8, `Validator::receive`** (9c7077f). [READ; RAN `an_opening_of_the_wrong_shape_is_refused_on_receipt`]
- An opening is refused on arrival unless it has the lengths the setup gives one, reduced shares, and paths no deeper than the tree (`opening_shape_ok` and `Opening::bounded`). `receive` returns `Result<(), OpeningRefused>` (`NotGenerating`, `Channel`, `Shape`, `Full`, `Repeated`). A seat holds per dealer at most `INBOX_PER_DEALER` = 4 openings of one size.
- The test sends six misshapen openings (2^20 extra shares, a short one, an unreduced share, an extra salt, an extra path, a path of 1000 siblings) and fills the allowance. At c9b46be the first five of them were stored. [READ of the old code; the test uses the new return type and was not run against it]

**B2 to B7, `bft.rs` and `release.rs`** (d13297e, 665c4d7; the audit lane's account, its tags). Tests in `tests_bft.rs`.

| Row | What changed | Bound and why | Test |
|---|---|---|---|
| B2 | No queue of unverified messages. Votes and proposals are verified on arrival; verified decisions for later heights are kept. | `HEIGHTS_AHEAD = 2` for votes and proposals, `DECISIONS_AHEAD = 8`, one decision per height. A node further behind needs only decisions. | `messages_for_later_heights_are_checked_before_they_are_kept` |
| B3 | `decide` drains nothing; `progress` applies the stored decision of the height in its loop. | No recursion on delivery order. | `a_node_far_behind_catches_up_from_messages_in_any_order` |
| B4 | Seat range, duplicate and room are checked before the signature. One piece of evidence per seat and kind. | `ROUND_WINDOW = 8` rounds above the node's own in full, a seat's latest `FAR_ROUNDS = 4` beyond, `VOTES_PER_SEAT = 2`, `VALUES_BY_NAME = 64`. | `a_seat_cannot_fill_a_node_with_votes`, `an_equivocators_votes_count_wherever_they_arrive` |
| B5 | `Block::bounded`; a proposer truncates what it carries; far-round proposals share the seat's far places; proposals are stored with their hash and not rehashed. | `CARRIED_SLOTS = 255` per seat. | `a_proposer_cannot_fill_a_node_with_proposals` |
| B6 | A release is stored only after its signature and its share verify, and is judged once. `Evidence::verify` compares before it checks signatures and accepts what it accepted. | `RELEASES_PER_SEAT = 2` per (pool, slot, seat), for slots from height − 1 to height + 2; block and certificate of the last `DECIDED_KEPT = 16` heights. | `releases_are_checked_once_and_kept_per_seat_and_slot` |
| B7 | `checked_sub`; a precommit timeout at round 2^32 − 1 does nothing. | | `the_first_proposer_of_a_chain_from_height_zero_carries_nothing` |

- **The one rule that changes what counts.** A cap of two votes per seat alone breaks liveness: a seat that prevotes three values in a round shows one node a quorum another never sees, and with f silent seats the height does not decide (both random-schedule tests failed that way [RAN by the audit lane]). So beyond a seat's two stored votes, up to 64 further prevoted values per round are recorded by value with the signature checked, and count as signed; past that the seat counts as a prevote for every value of the round. A quorum counted that way still has f+1 honest prevotes. Precommits count only as signed and held.
- **Catching up.** Heights come from decisions (kept up to 8 ahead; in ascending order nothing needs keeping), rounds from the f+1 rule on the others' latest votes. The test delivers everything newest first to a node 5 heights and 12 rounds behind.
- **Do the tests fail on the old code?** B2 to B6 by reading (the old code stored every such message; the tests read the new `Node::stored()`). B3's recursion by reading only. B7 only in a debug build.
- **Typed errors** where a public function trusted its caller: `Chain::new`, `interpolate` (`CombineError::Slot`, `Seat`), `PoolPublic::new` (`Unfinished`), `encode_vote_shares` (`TooManyShares`); `public_functions_refuse_what_they_cannot_take`.
- `Vote::verify` also requires `Layer::bounded(n)`: at most n corrections and tags, 2^20 bytes of payload.
- Told to the harness lane (`crates/pqtr-bft`): what this crate needs to drop its own `bft.rs` (payloads on non-nil precommits bound to height, round and block; a hook at decision; late pools; the five evidence types, of which "two extensions on one value" and application-defined evidence it lacks; the deciding precommits in full at decision; a canonical commit digest; the liveness hole of a cap of two).

### 3. Kernels

[READ `field.rs`, `ring.rs`, `shamir.rs`, `dkg.rs`; RAN `tests_kernels`]

| function | now | compared in `tests_kernels.rs` with the code it replaced |
|---|---|---|
| `field::{add, sub, neg, mul, center, from_i64}`, new `reduce` | `Zq32`'s, no branch on a value; one multiplication by ⌊2^64/q⌋ for sums | `field_operations_are_the_old_ones` (all pairs of 308 values, 2400 wide values against `%`, `fp_dot`) |
| `ring::{ntt, intt}`, `poly_mul_hat`, `mat_vec`, `mat_t_vec`, `inner_hat` | `Ntt32` with the same root, `mul_lanes`, `mul_add_lanes` | `ring_transforms_and_products_are_the_old_ones` |
| `Domain::eval_all` | `Fft32` built with the domain | `share_domain_evaluation_is_the_old_one` (n from 4 to 2016) |
| `Projection::{derive, apply, add_transpose}` | rows of {0, 1, −1}; `ternary::row_dot` on three byte planes (`Limbs::with_bits(x, 20)`); `ternary::Accumulator` for c^T R | `the_projection_is_the_old_one` (every entry; extremes and random vectors) |
| `Dealing::{combine, fingerprints}` | products summed in 64 bits, reduced once | `a_dealers_polynomials_are_the_old_ones` |

- The replaced code lives in the test module and nowhere else. `pqtr-bench`'s comparison of these kernels with this crate would now compare them with themselves and is removed.
- **A whole generation is unchanged byte for byte**: seven seats, four slots, digest of the board, the public keys and every key share, equal at d863c4d to what c9b46be gives (`a_generation_posts_the_bytes_it_posted_before`; the digest was computed on a copy of c9b46be). [RAN] The digest changed at 9c7077f, with the posts.
- `dkg::deal_weights` has had no matrix in it since 343f46a (ROUND2.md names it from the code before); the transposes are in `projection_weights` and `t_weights`.
- **Not switched:** `ntt_transpose` (public weights; no kernel), `lagrange_at_zero`, the scalar Horner of `fp_poly_eval`.

### 4. One challenge for every dealer's ties

[READ `dkg.rs`, `validator.rs`; RAN the tests named]

**What is built** (the proof lane's design of §3 of the section below, bus #18590).
- Phase 5: a dealer in the closed set adds to its post a commitment `tie` = H(leaf_0, …): leaf_0 hashes a salt, its t and its first projection of every slot; leaf_p a salt and the projection of pass p. The salts are drawn last from the dealer's stream, so a dealing for a given seed is otherwise what it was.
- The seed of phase 5 covers those posts. `ct` and, per pass, `cv` are drawn from it once (`t_coeffs`, `proj_coeffs`). `Public` holds them with the same functionals as weights on a receiver's shares: `ww` (A^T ct through the transposed transform) and `pw` (cv^T R, and cv on the mask).
- Phase 6 and a later pass's hint carry `TieOpening { salt, leaves }`. The verdict checks, in order: shape; that the leaves hash to the dealer's commitment and the leaf of the pass is the hash of what is posted (`Fault::TieCommitment` otherwise); the constants ⟨ct, t⟩ and ⟨cv, v⟩. A dealer with a fault is rebuilt from the receivers' openings and stays in the key, as before.
- A receiver checks a dealer with three inner products: `h` as before, `wt(x_j) = ⟨ww, row⟩`, `w(x_j) = ⟨pw, row⟩`. The matrix is applied once per validator and pass, transposed, to the functional.
- Nothing is visible earlier than before. Until its phase-6 post a dealer has shown a salted hash, and that post is still made by consuming the dealing.

**Why it holds up.** [INFERRED; the proof lane's argument, checked by me against the code]
- t and every pass's projection are fixed by the commitment before the functionals exist, so each tie has its q^-8 per dealer for functionals drawn once. Per seed: the last poster of phase 5 can redraw seed2, as it could redraw any seed.
- The old form had a per-dealer Fiat–Shamir challenge over the posted t and v. `shifting_t_in_the_kernel_of_a_stale_challenge_is_caught` now runs the attack that the common challenge would allow without the commitment: a t shifted inside the kernel of the public `ct` passes both constants and every receiver's check, and is caught by the opening alone.
- A dealer that rushes (picks t after seeing the honest posts of phase 6) fails the opening; one that commits to a false t or projection in phase 5 fails on the constant, or at the receivers' points if it fits the constant (`rushing_dealer_cannot_plant_a_trapdoor`, three variants; `an_oversized_contribution_…`).
- **A false hint in a later pass** has its test now: `a_false_hint_in_a_later_pass_is_rebuilt`, three variants (not committed; committed, true tie; committed, fitted constant), each rebuilt, the pool completing with that dealer in the key.
- `the_tie_commitment_binds_t_and_the_projections`: the leaf changes with any entry, the dealer, the pass and the salt; an opening needs all leaves, the committed root and the leaf of its pass.
- **For the Isabelle model** (§4 of the section below, amended): phase 5 carries a hiding commitment per dealer, to be treated as the roots are; the functionals of the ties are part of π and no longer depend on the dealer or on what it posts; the dealer's state gains one salt per pass.

**Cost.** Phase-5 post of a dealer +33 B, phase-6 post +97 B with two passes (+65 B with one), a hint +97 B. [RAN, §5]

### 5. Measurements

[RAN. One x86 core (Zen 5, 4.0 GHz), isolated, nothing else on it; wall time, one run each; the thread's processor clock does not tick on such a core. `measure_seat_*`: seat 0 runs every phase against a board with all n dealers' real posts, one slot. "Before" is c9b46be, "kernels" d863c4d, "now" 9c7077f; the two commits after it change no file of the generation. Each built from a copy of its commit.]

**One validator's work per key, two passes provided for, nobody named (seconds):**

| | n = 100 | | | n = 1000 | | | n = 2000 | | |
|---|---|---|---|---|---|---|---|---|---|
| | before | kernels | now | before | kernels | now | before | kernels | now |
| sample, share, commit, post (phases 1, 2) | 0.011 | 0.010 | 0.010 | 0.088 | 0.064 | 0.066 | 0.176 | 0.129 | 0.128 |
| **board check**: verdicts on the posts of phases 2, 5, 6 | 0.058 | 0.067 | 0.036 | 0.600 | 0.715 | 0.367 | 1.235 | 1.458 | 0.765 |
| of which phase 2 (degree-test functionals, per dealer) | 0.028 | 0.029 | 0.030 | 0.288 | 0.303 | 0.326 | 0.580 | 0.619 | 0.637 |
| check n openings (phase 3) | 0.003 | 0.006 | 0.003 | 0.036 | 0.044 | 0.054 | 0.089 | 0.114 | 0.113 |
| signed sums, commitments (phase 5) | 0.003 | 0.003 | 0.005 | 0.018 | 0.018 | 0.029 | 0.033 | 0.040 | 0.044 |
| its own phase-6 post | 0.020 | 0.011 | 0.007 | 0.048 | 0.021 | 0.017 | 0.081 | 0.038 | 0.032 |
| check n dealers at its point (phase 7) | 0.022 | 0.004 | 0.002 | 0.237 | 0.073 | 0.049 | 0.522 | 0.213 | 0.170 |
| matrix, signs, key shares, erase | 0.001 | 0.002 | 0.001 | 0.015 | 0.017 | 0.017 | 0.043 | 0.046 | 0.055 |
| **in all** | **0.118** | **0.103** | **0.064** | **1.042** | **0.952** | **0.601** | **2.179** | **2.038** | **1.308** |

- **Kernels alone:** the receiver's check 2.5 to 5 times faster, the dealer's phase-6 post 2 times, sharing 1.3 times. The board check got 18% slower and phase 3 25%: `field::mul` is a Barrett product now where the compiler had turned `% q` into one multiplication, and `t_weights` and the Horner evaluations are scalar products of public values. The trade is the audit's rows C1 and C2.
- **The common challenge** removes `t_weights` and a projection of the receiver's row per dealer. What the board check still does per dealer is draw the degree-test functional: 0.64 s of 0.77 s at n = 2000, almost all of it SHAKE256 (68 kB of output per dealer).
- Against the section below (5.1 s at n = 2000): that was processor time on a build box at load 45 to 91. The same code on the quiet core takes 2.18 s.

**One pass, and a second pass after a named dealer (now, 9c7077f):**

| | n = 100 | n = 1000 | n = 2000 |
|---|---|---|---|
| one pass provided for: work per key | 0.053 s | 0.505 s | 1.165 s (again: 1.155 s) |
| two passes provided for, nobody named | 0.064 s | 0.601 s | 1.308 s |
| two passes, seat 1 named in the first: first pass | 0.067 s | 0.549 s | 1.210 s |
| the second pass on top (hint, n hints checked, own row opened, n rows of the named dealer judged) | 0.006 s | 0.076 s | 0.21 s in two later runs; 0.920 s in this one (see below) |

**Traffic per key and seat (one-slot pool; signatures of 3309 B per post not counted):**

| | n = 100 | n = 1000 | n = 2000 |
|---|---|---|---|
| a dealer sends each seat privately, two passes / one | 6709 / 6069 B | 6805 / 6165 B | 6837 / 6197 B |
| a dealer posts in phase 2 | 1375 B | 13375 B | 26695 B |
| a validator posts in phase 5 (root; a dealer's commitment) | 68 B | 68 B | 68 B |
| a dealer posts in phase 6, two passes / one | 7064 / 7032 B | 43064 / 43032 B | 83024 / 82992 B |
| a validator reads from the board | 0.85 MB | 56.5 MB | 219.6 MB |
| second pass after a named dealer: a dealer's hint; its row from the named dealer | 1824 B; 6716 B | 13824 B; 6812 B | 27144 B; 6844 B |
| second pass: read from the board | 0.85 MB more | 20.6 MB more | 68.0 MB more |
| release share | 2923 B | 2923 B | 2923 B |

- **The second pass at n = 2000 is not a clean figure.** Two of its lines are out of scale with n = 1000 and with the same work elsewhere: checking n hints took 0.587 s (0.017 s at n = 1000; the three checks of phase 7 took 0.168 s in the same run), and the erase at the end 0.168 s (0.007 s in the other runs at n = 2000). The other four lines sum to 0.165 s. The mutation run was using the machine's other cores at the time; I did not rerun it or find the cause. Read 0.92 s as an upper bound. (Rerun three times since: §6 of the section above. Two runs gave 0.21 s with every line in scale and one 1.35 s; the cause is not established.)
- Private traffic and the release share are what they were. The board grows by 130 B per dealer and key with two passes.
- The raw outputs are `research/measure-seat-*.out` (now), `measure-seat-before-*.out` and `measure-seat-kernels-*.out`.

### 6. Wiping and timing rows

**Fixed.** [READ]
- C1, C2: `field::{add, sub, neg, mul, center, from_i64}` have no branch on a value and no `%`; `field::reduce` replaces `% q` on sums of products of shares (`fp_dot`, `combine`, `fingerprints`, `RoundBook::layer`). `kem::compress` divides by multiplication, compared for every x < q (`compress_is_the_rounded_quotient`).
- C4: `holdings()` folds a key's bytes.
- C7: `Drop for Validator` erases what `settle` erases; a seat that does not deal zeroizes its seed in phase 1.
- C8, C13: `VoteShare` wipes share and salt on drop and its `Debug` shows pool and slot; the layer payload is `Zeroizing`. `Opening`'s `Debug` prints sizes.
- C9: `pads`, the sums of `at()`, each share after its tag and `packed` in `tag` are wiped.
- C10: `Xof::secret` is `Xof::new` for parts that include a secret; it reads one more block when dropped, so the reader's buffer keeps nothing that was used. Used for the dealer's stream, unreleased pads, `sealing_key`, `RoundSeeds::generate` and the KEM sender. `Xof::burn` is gone.
- C11: a key share's salt is wiped with it; `mu` and the salt in `share_commit` are `Zeroizing`.
- C12: the sender's coins, r, e1, e2, A^T r, ⟨t, r⟩, m, the key and the entropy are wiped.

**Judged not worth fixing, and why.**
- C3 (rejection sampling): the number of draws depends on the rejected candidates, which are independent of the accepted values.
- C5 (derived `==` on openings and fingerprints): both sides of the first are known to the sending dealer, and a mismatch in the others publishes the opening.
- C6 (`decrypt` branches on message bits): it runs only with a released key; there is no private decapsulation in this design. If one is ever added, this is where it leaks.
- C11's trees: a tree is dropped as it is. Its leaves are hashes under salts and the salts are wiped; overwriting it needs a method on `pqtr_core::merkle::Tree`.
- The two `expect`s on the KEM's sender side, and `PoolPublic::public_key` / `release::beacon`, which index by a caller's slot: local callers only.

**What no test shows.** Freed memory cannot be read from safe code: `Drop for Validator`, the non-dealer's seed and the wipes of the audit lane's files are by reading. "A seat that does not deal keeps its seed" has no mutation entry for the same reason.

### 7. Tests and mutations

- `cargo test --release -p pqtr-tske --lib -- --skip measure` on a copy of 4df337c: **85 passed, 0 failed**, 14 measurements filtered out. [RAN; count checked] It was 67 at 76f34c9. A first attempt ended in the middle of compiling with a non-zero status and no error text; the second is the result. The audit lane saw the same once on the other build box.
- `cargo check --release -p pqtr-bench -p pqtr-conformance --all-targets` is clean at 9c7077f. [RAN] **The conformance tests were not run**: their model runner is not built on the build boxes. [the audit lane, RAN]
- `scripts/mutation-sites.py`: 144 entries, none stale. [RAN] 22 were stale after this round's changes and are repaired; 31 are new (11 for §1, §3, §4 and B8; 20 for the audit lane's rows).
- `research/mutations.py` in four shards on copies of 4df337c: **141 of 144 killed**; each shard's control run after restoring the source passed. [RAN; output `research/mutations.out`] The three that are open are all in `bft.rs`, from d13297e:
  - *survived*: "EarlyRelease accepts a release carried one height later" (`block.height <= slot.round + 1`); its tests `random_byzantine…` and `losing_and_early…` ran and passed. It was killed at 76f34c9.
  - *do not build*: "share released with the precommit instead of after the decision" and "layer rides on the prevote of a fresh proposal as well". Their replacement text names a variable `p` that d13297e renamed; the site checker matches anchors, not replacements. A mutation that does not build plants nothing, so the two rules they stand for are untested by the list until repaired.
  - Not repaired by this lane. Repaired since: §1 and §2 of the section above.

### 8. What remains

- **The degree-test challenge of phase 2 per dealer.** Every dealer's shares are fixed by its phase-1 root before seed1 exists, so one functional could serve all dealers without a new commitment; it is half of what a validator still does per key. It changes a rule, and the proof lane's argument about the degree test's pad (`degree_test_pad`) has to allow it. Asked on the bus; no answer when this was written.
- **Scalar products of public values**: a Shoup-form or table-of-powers evaluation for `fp_poly_eval` at the validator's own point (phase 3 and phase 7 are mostly that now), `ntt_transpose`, `lagrange_at_zero` (ROUND2.md item 6).
- **`bft.rs`** (the audit lane): a node more than the window and the far rounds behind within one height loses the prevotes of the rounds it skipped and cannot prevote a re-proposal whose valid round is one of them, though it decides by certificate; a payload bound tighter than the format's 2^20 bytes needs to know how many slots a block may realise; 68 bytes per decided height are kept forever so that late pools can release past slots.
- **The authentication layer** (docs/authentication-layer.md §8.1) is not adopted: posts, releases and votes are signed as before.
- **No constant-time review** beyond the audit's rows; no assembly was read.
- The measurement of a second pass has one named dealer. More than one, and a rebuilt hint at large n, were not measured.

## Generation that composes with release; a named dealer leaves the key: 22 December 2026

Commits 343f46a, 46b977a, 018a541, 0f19a09, 76f34c9 and the one that carries this text. Added by the lane that followed the one below. Where a statement below disagrees with this section, this section describes the code. "The proof lane" is the Isabelle lane working on generation composed with release; its design note is `docs/tske-composable-generation.md` when it lands.

### Answers first

- **Composition with adaptive release.** The proof lane's two objections to the generation of 8d88df8 were right [READ `dkg.rs`, `validator.rs` at 8d88df8]: every t was on the board in phase 2 while its dealer held the dealing, and the phase-2 polynomial that tied t to the shares had no mask. The generation is changed as that lane decided (§1). A dealer's t now appears in phase 6, in a post the dealer makes by destroying its dealing. No wait and no new phase.
- **A named dealer no longer costs the pool** (§2). It is named, its contribution is opened and subtracted, and the pool completes in a further projection pass. A pool has 1 to 3 passes (`Setup::masks`, default 2) and is lost only if every pass names a dealer. So f corrupt seats burn at most f/2 pools at the default and f/3 with three passes, where they burned f. **Not "at most f reruns in one pool"**: each pass costs every honest dealer another 256 noisy projections of its contribution, and three sets is what the mask leaves near 128 bits.
- **Beacon rule** (§3): stated on `release::generation_beacon`, which derives a beacon from the released key of a slot of an earlier pool.
- **Two defects fixed** (§7), found by a read-only audit: two different round-key layers shared a digest and a signature, so an honest validator could be framed for a double vote; and the projection mask's parameter 4418 was not one the sampler draws, so debug builds panicked in every honest dealing and release builds sampled a narrower mask than the constants assumed. The mask is now `ETA_Y = 4416`, and **every validator may deal up to n = 2016** (was 2015).
- **Hints over two passes, by the estimator** (§2): 130.5 Core-SVP bits for the default of two passes, 128.8 if the matrices are chosen among 2^64 seeds. One pass: 131.7 and 129.9 (the 129.9 was 130.2 before the mask change).
- **Not done:** the common projection challenge (§3: the proof lane says how it can be done; not built), and the whole of the kernel switch to `pqtr-arith` (§8). No before/after timings exist.

### 1. Generation as it is now

[READ `dkg.rs` module comment, `validator.rs` module comment; RAN the tests of §6]

| phase | posts | changed |
|---|---|---|
| 1 Commit | hash of the slot roots | no |
| 2 Deal | roots, the masked degree-test polynomial g | t and its tie are gone; the challenge is H(seed1, dealer, roots) |
| 3, 4 | complaints, answers: commitment and degree only | the tie of t is no longer judged here |
| 5 ShareCommit | root of a tree with a salted leaf per slot and sign candidate | leaf = H(.., s, mu, salt), salt = H(key, slot, candidate) |
| 6 Fingerprint | t, its tie wt, h per slot, v, its tie w | t and wt are new here; one challenge H(seed2, dealer, t, v) gives the functionals of both ties |
| 7 FpComplain | an opening that contradicts h, wt or w | third clause |
| 8 Reveal | openings of dealers under rebuild | t is rebuilt like v: Lagrange at 0 of A s + e of 2f+1 committed, degree-checked openings |

- The dealer set closes in phase 4 with no t and no projection on the board. **The bias the proof lane pointed at is gone**: which corrupt dealers stay is still chosen once per pool, but before any honest t is visible. A dealer cannot leave after that: a wrong or missing phase-6 post is rebuilt and the dealer stays in.
- wt has no mask and needs none, by the proof lane's argument: its non-constant coefficients are functionals of the uniform sharing coefficients of e.

**What a seat holds** (`Validator::holdings`; the test `a_dealer_erases_before_its_t_is_posted_and_a_seat_at_the_verdict` asserts this table after every phase):

| after | dealing | seed | openings received | copies of s and mu shares, tree, salt key | later-pass hints | key shares |
|---|---|---|---|---|---|---|
| 1 | yes | no (erased once the dealing exists) | | | | |
| 2 to 4 | yes | no | one per dealer | | | |
| 5 | yes | no | yes | yes | | |
| 6 to 8 | **no** | no | yes | yes | masks − 1 | |
| verdict (`settle`) | no | no | **no** | **no** | no | one per slot: s-share, path, salt |

- `Dealing::into_fingerprint(self, ..)` consumes the dealing and returns the phase-6 post and the later-pass hints; `Validator::fingerprint` takes the dealing out of the validator before it calls it. A second call returns nothing.
- A dealer outside the closed set drops its dealing in phase 5. An abandoned generation erases everything (`abandon`).
- **Is a wait like pqtr-mpc's needed?** No. There the public key is opened by every party after all have erased. Here each dealer's t is opened by that dealer alone, after it alone has erased; receivers keep their rows through phase 8 for the complaints and the rebuild, and the proof lane simulates those rows from (t, v) for up to 2f seats. A row is a public function of its s-part once T(Y) and V(Y) are fixed. [INFERRED by the proof lane; I checked that the pads it names exist in the code: z enters g with weight 1, mu enters h with weight 1, y enters w through the uniform 8×256 functional, e enters wt through the transposed transform.]
- **Cost.** +32 B per release or vote share (the salt). Phase 2 loses t and one polynomial; phase 6 gains them. Receivers check one more functional in phase 7.

### 2. A named dealer leaves the key

**Why the sketch of the section below could not be built as written.** [INFERRED]
- A further pass needs a matrix that is independent of the set of dealers it tests, and that set depends on every projection published so far. So each pass publishes a new projection of every contribution under a new matrix and a new mask: 256 more noisy hints per honest dealer per pass. That is intrinsic. At f passes the hints would give the contribution away, so the number of passes in a pool is capped by the hint budget, not by f.
- After the change of §1 a dealer has no dealing after phase 6. A pass cannot ask it for a release fingerprint under a new challenge.

**What is built.** [READ `dkg.rs` `conclude`, `after_hint*`; `validator.rs` `hint*`; RAN §6]
- The seed after phase 4 gives the 128 sign candidates per slot once, and one matrix per pass.
- In phase 6 a dealer also computes, for each later pass p, v^(p) = R_p·(s, e) + y^(p) with its tie under H(seed2, dealer, p, v^(p)). It keeps them and posts one only if pass p runs.
- Verdict on a pass: every active dealer with ‖v‖² > BV2 is named. If nobody is: signs are chosen as before. If somebody is and a mask is left: the named leave the active set and the next pass runs, three phases (hints; complaints; reveals of dealers whose hint is rebuilt **and of every named dealer**). If no mask is left the pool is lost, as before.
- **Shares do not change.** Every validator's committed share, and Ψ, stay the signed sums over the closed dealer set. The public key is the signed sum over the active dealers. The named dealers' s is rebuilt from the reveals and `release::interpolate` subtracts it (`PoolPublic::correction`). So a pass costs no new share commitment and release is unchanged.

**The key bound.** [INFERRED; the per-seed figure is the lemma's of the section below]
1. Who is named in pass p is a function of the phase-1 commitments and R_0..R_p. A wrong or missing hint is rebuilt to the true projection, so nothing a dealer does after the seed changes it.
2. The signs and R_(p+1) are other outputs of the same seed. So for each candidate the signed sum over the pass-(p+1) set is fixed before R_(p+1) is drawn, and the lemma applies: per pass 128 × 2^-136.
3. Per seed: at most masks × 2^-129 that some pass accepts a key over the capacity (2^-128 at the default). "No candidate" per seed: masks × 2^-74.9 by the same Markov bound, per pass.
- **What the seed must be bound to:** the setup, every post of phases 1 to 4, the beacon after phase 4. Nothing later. A later matrix that took in posts of the pass before it would give the last poster of that pass seeds to try, and it would buy nothing: the named set is already fixed by item 1. So no pass needs a new beacon.
- **Reused:** commitments, shares, share commitments, Ψ, the sign candidates, every t. **Redrawn:** the matrix and the mask. A reused mask under a new matrix would publish (R_0 − R_1)·(s, e) exactly; the mutation "a later pass reuses the first mask" is that.
- **No choice among dealer subsets:** the set removed is exactly the set named. Dealers with other faults stay in, as before.

**What it costs.**
- Always: 256 more shared coordinates per slot per further pass, 640 B per seat and key (§5). [RAN]
- In a later pass [INFERRED from `wire_len`, not measured]: each active dealer posts 384 B per slot and one polynomial per pool; each validator posts one opening per named dealer, about 6.8 kB per slot at n = 2000, so 13.7 MB of board per named dealer and key. That is the price of the rebuild path, which already existed for a silent dealer and is still unbounded.
- **Hints.** A dealer corrupted after phase 6 gives up the hints of every pass, so all masks × 256 count as public, as one matrix of masks × 256 rows under the isotropic bound of the section below. [RAN: lattice estimator 6876cd0 on SageMath, the two Core-SVP attacks; instance list `docs/c1/scripts/rerun/specs/tske_passes.json` (written by `params.py --passes-spec`), raw output `rerun/out/tske_passes.jsonl`; `params.out` prints the rows]

| hint sets (passes) | width | primal uSVP | dual-hybrid | width, matrices chosen among 2^64 | dual-hybrid |
|---|---|---|---|---|---|
| 1 | 0.7353 | 136.1 | 131.7 | 0.6850 | 129.9 |
| 2 (default) | 0.6995 | 134.9 | **130.5** | 0.6519 | 128.8 |
| 3 (`MAX_MASKS`) | 0.6733 | 134.0 | 129.7 | 0.6278 | 127.8 |

  - The right-hand figure assumes the last poster of phase 4 tries 2^64 seeds and that the Gaussian-matrix bound on the top singular value holds for this matrix, which nobody has proved; in 300 sampled matrices the audit saw 3% of spread. With a beacon that meets the rule of §3 the left-hand figure applies.
  - **Three passes are under 128 on the right-hand figure.** The setup admits them; whoever asks for three should know.
  - Core-SVP is a step function of the block size, and the input is the width rounded to four digits. The one-pass right-hand figure moved from 130.2 to 129.9 when the mask went from variance 2209 to 2208 (0.6851 to 0.6850).

### 3. The beacon, and the common challenge

- **Rule** (doc comment of `release::generation_beacon`): a beacon is fixed by data that existed before phase 1 opened, is unknown to every coalition of at most 2f seats until the phase it follows is final, and serves one generation and one point. Only the beacon after phase 4 carries a statistical bound; the other two feed challenges with q^-8 per attempt.
- **If it is known early:** no matrix can be predicted at commitment time, because the seed also takes in the honest posts of phases 2 to 4 (the kernel-vector test stays and passes). The last poster of phase 4 can try seeds, and every per-seed figure becomes per try.
- **Built:** the released key of a slot of an earlier pool whose round is the height at which the phase closes and whose outcome is `OUTCOME_ANY`, hashed with the new setup id and the point. Bias: that of the earlier pool's key, chosen without sight of this board. Commit-reveal is not built; its bias would be one seed per subset of withheld reveals.
- **Not built:** tying phases to chain heights (the harness still passes three values), and the first pool's beacon.
- **The common projection challenge is not built.** Posting v a phase early is ruled out by the proof lane: a dealer corrupted between its v and its erasure gives up (s, e, y) for a public v. Its way to do it: in phase 5 each dealer posts a salted hash of (t, v and the later-pass hints); the functionals of both ties come once from the seed after phase 5, with no dealer, t or v in the hash; in phase 6 the dealer opens the hash, after erasing. A post that does not open it is rebuilt. Phase 7 is then one application of the transposed matrix per validator and slot, and an inner product per dealer. [INFERRED by the proof lane, checked by me only for consistency with the code's phase order.] Not built, not measured.
- **Does the rerun rule bring the bias back?** No. With t out of phase 2, the corrupt dealers choose who stays before any honest t or v is visible. A pass removes exactly the dealers the board names, and who is named is fixed by the phase-1 commitments and the matrices. A corrupt dealer can commit a contribution or a spare mask that will be named under some matrices and not under others; that makes the dealer set of the key depend on public randomness drawn after its commitment, not on a choice made with any honest value in view.

### 4. What the Isabelle model of generation must now include

- Phase 2 carries no t; the dealer set closes before any t or v exists.
- Phase 6 carries t and its tie, and the dealer's state after that post is empty except for the later-pass hints, which are a linear image of (s, e, y^(p)) under matrices fixed by the seed.
- Share leaves are hiding commitments (salted); the seat's state after the verdict is (s-share, path, salt) per slot.
- Passes: a named set that is a function of commitments and matrices, one matrix per pass from one seed, the same sign candidates in every pass, key = signed sum over the active set, shares = signed sum over the closed set, the difference public. Bound masks × N × ε per seed.
- The oversize rule itself, which `TSKE_Signs` does not model.

### 5. Sizes and one seat's work, new layout

`measure_seat_n100`, `measure_seat_n1000`, `measure_seat_n2000` at commit 76f34c9: seat 0 runs every phase against a board with all n dealers' real posts, one slot, two passes provisioned, nobody named. Outputs `research/measure-seat-n*.out`. [RAN on a shared 24-core build box, load average 45 before and 91 after; times are processor time of the measuring thread, one run each]

| | n = 100 | n = 1000 | n = 2000 |
|---|---|---|---|
| a dealer sends each seat privately, per key | 6709 B | 6805 B | 6837 B |
| the same with one pass (the section below) | 6069 B | 6165 B | 6197 B |
| a dealer posts in phase 2, one-slot pool | 1375 B | 13375 B | 26695 B |
| a dealer posts in phase 6, one-slot pool | 6967 B | 42967 B | 82927 B |
| a validator reads from the board, one-slot pool | 0.84 MB | 56.4 MB | 219.4 MB |
| release share (64-slot pool: + 192 B of path) | 2923 B | 2923 B | 2923 B |
| signed sum of projections, of what is accepted | 2.2% | 19.1% | 45.6% |
| **one validator's own work per key, one thread** | **0.26 s** | **2.2 s** | **5.1 s** |
| sample and share its contribution, commit, post (phases 1, 2) | 0.03 s | 0.21 s | 0.38 s |
| the public verdict on n phase-2 posts | 0.06 s | 0.69 s | 1.47 s |
| check n openings (phase 3) | 0.01 s | 0.08 s | 0.17 s |
| signed sums under 128 candidates (phase 5) | 0.01 s | 0.04 s | 0.07 s |
| its own phase-6 post with the spare hint | 0.04 s | 0.11 s | 0.18 s |
| the public verdict on n phase-6 posts | 0.07 s | 0.69 s | 1.68 s |
| check n dealers' three polynomials against its shares (phase 7) | 0.05 s | 0.38 s | 1.02 s |
| choice of signs, public key, key shares, erase | 0.00 s | 0.04 s | 0.13 s |

- **Private traffic: +640 B per seat and key**, the second mask (256 coordinates at 20 bits): 10.3% to 10.5%. At n = 2000 a dealer sends 13.67 MB per key (was 12.39).
- **Board traffic is unchanged in total.** t and the polynomial that ties it moved from phase 2 to phase 6: the two posts of a one-slot pool sum to 109,622 B at n = 2000 as they did before (55,915 + 53,707). Per key in a large pool a dealer still posts 29.6 kB at n = 2000.
- **Release share: +32 B**, the salt.
- **Times are not comparable with the section below**, which has wall time on another loaded machine (0.29, 2.5 and 4.7 s). What can be said: the same order, and the work that was in the verdict on phase 2 (deriving each dealer's functional of t) is now in the verdict on phase 6. The matrix work of `deal_weights`, `t_weights` and `Projection::apply` is what the kernels of `pqtr-arith` would replace.
- A later pass was not measured at these sizes. The seven-seat tests run two and three passes.

### 6. Tests and mutations

- `cargo test --release -p pqtr-tske --lib -- --skip measure`: **67 pass**, every test of the crate except the eight measurements. [RAN at 76f34c9 on a build box, in this lane's own tree and target directory; count checked] The two defect tests and an honest generation also pass in a debug build, where the old code panicked. [RAN]
- New: `a_dealer_erases_before_its_t_is_posted_and_a_seat_at_the_verdict`, `a_wiped_dealing_and_a_wiped_opening_hold_nothing`, `dealers_named_in_turn_leave_the_key_and_the_pool_completes` (three passes complete with the five honest dealers' keys; two passes lose the pool and name both), `beacons_come_from_released_keys_of_an_earlier_pool`, `layers_that_differ_never_share_a_digest_or_a_signature`. Rewritten: the trapdoor and stale-challenge dealers act in phase 6 and are rebuilt to their true t; the oversized and kernel-vector dealers leave and the pool completes; a release under a wrong salt is refused; the sampler test covers `Cbd`.
- Every adversarial run asserts that no pass ran without a named dealer and that no honest dealer was named (`assert_honest_outcome`).
- `research/mutations.py`: **113 of 113 killed**, none skipped. [RAN as four shards at 76f34c9, each in its own tree; output `research/mutations.out`] 108 entries are in the committed list; five more, another lane's for pad erasure, were in the working tree and ran with them. Of the 108: 82 from before this round, five that replace four older ones whose code moved (the tie of t, the signs on the key and on its fingerprint), and 21 new.

| new or replaced mutation | tests that failed |
|---|---|
| the constant of the tie of t is not checked; receivers do not check their point of it; its challenge does not depend on t | `rushing_dealer_…`, `shifting_t_…` |
| a dealer keeps its dealing after its phase-6 post; the seed outlives the dealing; the verdict does not erase the openings, the copies and tree, the salt key; an erased seat still acts | `a_dealer_erases_before_its_t_…` |
| a dropped dealing or opening keeps its shares; dropping one does not wipe it | `a_wiped_dealing_…` |
| share leaves are not salted | `a_release_under_another_sign_candidate_…` |
| a rebuilt dealer's t is taken as zero | `a_dealer_silent_…`, `rushing_dealer_…` |
| a named dealer stays in the key; the pool is lost as soon as a dealer is named; a later pass tests under the first matrix; the named dealers' part is not subtracted | `an_oversized_contribution_…`, `dealers_named_in_turn_…` |
| a later pass reuses the first mask | `dealers_named_in_turn_…` |
| a vote is verified without range-checking its layer; a layer's digest packs limbs at 20 bits; an unreduced limb is well formed | `layers_that_differ_…` |
| the binomial sampler takes any parameter | `samplers_have_the_stated_widths` |

- **An earlier run of this round reported 100 of 107 with six skipped and one survivor.** The six had anchors that later commits made stale or ambiguous. The survivor replaced a wipe by `clear()`, which the test could not tell apart; `wipe` now overwrites in place and the test reads the zeros.
- Not tested: a false hint in a later pass (that rebuild path is exercised only through the code it shares with the first pass); a replay of a first-pass post into a later pass (the phase is in the signed encoding); the generation-beacon function against a chain (heights are the caller's).

### 7. Defects fixed, and wiping

**A layer's digest (0f19a09).** [READ `roundkey.rs`, `bft.rs` before and after; RAN the test in release and debug builds]
- `Layer::encode` packed correction limbs at 20 bits with nothing having checked that they were below q, and cut list lengths to 8 and 16 bits. A limb of 2^20 beside a 0 encoded like a 0 beside a 1. `Vote::digest` hashes that encoding, and `Evidence::DoubleVote` needs only two verifying votes of one seat that differ. So anyone could turn one honest vote into evidence against its signer. In a debug build the same layer hit an assertion in `pack_bits` before the signature check.
- Now the encoding writes limbs and lengths in full, as the crate's other signed encodings do, and `Vote::verify` refuses a layer that is not `well_formed` (reduced limbs, lists within their wire length fields) before it computes anything.
- `layers_that_differ_never_share_a_digest_or_a_signature`: the colliding pair has two digests, the relabelled vote does not verify, the pair is no evidence, and five malformed layers are refused under their sender's own signature. Only the limb pair is a collision of the old encoding; I did not build one from the truncated lengths.

**The mask's parameter (76f34c9).** [READ `field.rs`, `params.rs`; RAN `params.py`, the constants test]
- `Xof::cbd` reads eta/4 bytes and splits them in two halves, so it draws the stated distribution only when eta is a multiple of 8 (its assertion said 4). At 4418 it drew 4416.
- **Choice: 4416**, variance 2208. It is what every release-build test, measurement and mutation run has sampled; a byte-aligned parameter keeps the sampler simple; and the difference goes to the capacity, which is the binding constraint at n = 2000 (99.2% used). The other candidate, 4424, lowers the ceiling to 2013.
- `field::Cbd` is the only way to name a parameter: `Cbd::new` returns None unless eta is 2 or a multiple of 8, and `Cbd::fixed` does not compile for a constant that is not. `EV2` and `BV2` are computed from `ETA_Y`; the constants test pins (4416, 827392, 2068480).
- What moved: every validator deals up to n = 2016 (2015), full threshold up to 2652 (2649), nothing admitted from 3871 (unchanged), isotropic width 0.7353 (0.7354). The lowest Core-SVP stays 131.7; the figure with a chosen matrix is 129.9 (130.2). [RAN: estimator rows for the changed widths appended to `rerun/out/tske_crate.jsonl` and `tske_scale.jsonl`; `params.out` regenerated, no row "not run"]

**Wiping (018a541, 76f34c9).** The proof lane's rule R3 is "no copy of the contribution exists when the post leaves". It listed copies that were dropped without being overwritten; all are now wiped on drop or before return [READ against its list]:
- `Dealing::projection`'s copy of (s, e) and R·(s, e) before the mask; `public_t`'s (s, e); in `generate_with` the coefficient, share, row and transform buffers and the fixed secrets of the deviating paths.
- The packed bytes of a row in `deal_leaf` and of a share in `share_leaf`; the candidate sums of `share_commit`; a receiver's share of a projection.
- The byte buffers of `Xof::fq_vec` and `cbd`; `Xof::burn` overwrites the reader's own block buffer after a dealing is generated.
- `Opening` wipes shares and salts on drop; `Dealing` also its salts and trees.
- **What a test can and cannot show.** `a_wiped_dealing_and_a_wiped_opening_hold_nothing` reads the buffers after `wipe` (in place, all zero) and counts that dropping a dealing, an opening and a validator's dealing runs it. `a_dealer_erases_before_its_t_is_posted_and_a_seat_at_the_verdict` asserts what a seat holds after each phase. Freed memory cannot be read from safe code, so the temporaries are covered by reading only. The rule to grep for: a buffer that receives `coef`, `shares`, rows or an opening's shares is `Zeroizing` or wiped.
- Not covered: copies the compiler makes on the stack (arrays moved by value, such as the `PolyVec` pair in `public_t`, are wiped where they end up, not where they passed through), and the caller of `Validator::new`, which holds the seed; a deployment must hand over its only copy.

### 8. Not done: this round

- **The kernel switch (`Ntt32`, `Fft32`, `mul_lanes`, the ternary kernels) is not started.** No equivalence tests, no before/after timings. §5 is the "before" for whoever does it.
- The common projection challenge (§3).
- The audit's resource-exhaustion rows for `bft.rs` and `validator.rs` (unbounded rounds, proposals, releases, opening sizes) and its other wiping suspects. The list had not reached this lane when it stopped.
- A timing run on isolated cores. §5's times are processor time of one thread on a shared machine.
- Opening a named dealer costs every validator a full row per slot. Opening only the s-part needs a split leaf.
- §8 of the section below ("going on after a dealer is named") is superseded by §2 here; its "common projection challenge" and "unpredictable beacon" items stand as §3 says.
- The sections below say σ_y = 47, `ETA_Y` = 4418, `EV2` = 827648, `BV2` = 2069120, "up to n = 2015" and "2649". The code has 46.99, 4416, 827392, 2068480, 2016 and 2652 (§7). Their other figures were measured on release builds, which already drew the mask at 4416.

## Signs chosen against a projection of the sum, a sharper detection lemma, n = 2000: 21 December 2026 (night)

Added by the lane that followed the audit fixes. The sections below describe earlier states of the crate and are unchanged apart from pointers here; where a number below disagrees with this section, this section describes the code. Papers named by number: 2026/1920; LNP22 = 2022/284; GHL22 = 2021/1397.

### Answers first

**The sign trick.**
- Signs alone, with the key bounded by the tail of the sign sum, are realistic and weak. At a tail of 2^-128 they change nothing below 179 corrupt dealers, and at n = 2000 they shorten the worst case by a factor 1.9 (§1). [INFERRED; RAN `params.py`]
- What is built is the trick with one more step. Every contribution and mask is committed, the set of dealers is closed, and then one seed gives a projection matrix that is the same for every dealer and 128 sign vectors per slot. The signed sum of the dealers' projections is the projection of the signed sum of their contributions, so everyone can test the key itself. A sign vector is used only if that test passes (§2). [READ `dkg.rs`; RAN]
- **New cap: the key norm is at most 12538, the noise capacity of q, at every roster size.** It no longer grows with the number of corrupt dealers. What grows with the roster is the length of the signed sum of projections, and that limits how many dealers q carries: every validator may deal up to n = 2016 at the modulus and rank the crate already had (was n = 105). [RAN `params.py`, test `setup_admits_every_validator_dealing_up_to_2016`]
- The price: a dealer whose contribution is far too long is no longer dropped while the others carry on. It is named on the board and the pool is lost (§4).

**The lemma.**
- Proved (§3): for the projection matrix the crate uses, 256 rows, every fixed integer vector x and every shift y, Pr[‖Rx + y mod q‖² ≤ 27.86·b²] ≤ 2^-128 whenever ‖x‖ ≥ b and q ≥ 40·b. ENP24 Lemma 2 has 6.5 in place of 27.86 and needs q ≥ 82·n·b.
- For one contribution under the acceptance bound the crate had, that is ‖x‖ ≤ 170.1 in place of 352.2. No constant of 30 or more can hold, so 170.1 is within 3.8% of the best possible. [RAN `lemma.py`]
- The proof has no heuristic step and holds at the crate's modulus. The constants come from a script that bounds a one-variable supremum by subdivision, in double precision. I checked the proof and the script against exact row distributions. Nobody else has read either.

**n = 1000 and n = 2000**, every validator dealing, full 2f threshold, Core-SVP with dual-hybrid counted (§5):

| | n = 1000 | n = 2000 | n = 2000 by signs alone (§1), for comparison |
|---|---|---|---|
| q | 557057 = 17·2^15 + 1 | **737281, the crate's** | 3588097 |
| module rank k | 4 | 4 | 5 (rank 4 gives 114.4 bits) |
| projection mask σ_y | 46.99 | 46.99 | 40 |
| key norm the modulus carries | 9473 | 12538 | 60687 |
| lowest Core-SVP: key with hint, isotropic bound | 134.6 | 131.7 | 151.1 |
| the same with the projection matrix chosen among 2^64 | 132.7 | 129.9 | not applicable |
| ciphertext and one-honest-dealer key, Core-SVP | 143.7 | 140.2 | 162.7 |
| ciphertext, empty message | 2808 B | 2808 B | 3768 B |
| release share (plus a signature unless it rides in a vote) | 2891 B | 2891 B | 3851 B |
| a dealer sends privately, per key | 6.17 MB (6165 B per seat) | 12.39 MB (6197 B per seat) | 16.37 MB |
| a dealer posts, per key in a large pool | 16.3 kB | 29.6 kB | 33.3 kB |
| every validator may deal up to | n = 1151 | n = 2016 | |

- All Core-SVP figures are the lattice estimator's on SageMath, the lower of primal uSVP and dual-hybrid; dual-hybrid is the lower one in every row. [RAN; rows in `docs/c1/scripts/ESTIMATES.md` §5]
- The crate has one parameter set, the middle column. It serves n = 1000 as well. The left column is the smallest modulus of the family that does, evaluated and not built; its sizes are computed.
- Every validator also receives what one dealer sends, and reads n dealers' posts. At n = 2000 that is 12.4 MB of private shares and 59 MB of board per key per validator, and 24.8 GB of private traffic per key across the network. That is the price of every validator dealing. The signs do not change it.

### 1. What signs alone give

The key is Σ ε_j·x_j over the qualified dealers, with signs drawn after the contributions are committed. Suppose nothing is checked about the sum and each contribution is known to have norm at most β. [INFERRED]

- **The corrupt dealers' best strategy.** The mean of the squared norm is Σ‖x_j‖² whatever they do, because the cross terms have mean zero. So each makes its contribution as long as it can. The shape decides only the spread:
  - Orthogonal contributions give exactly √c·β for every sign vector. That is the strategy that is robust to the signs, and it is the least the trick can leave.
  - Equal contributions give |S|·β with S a sum of c signs: about √c·β typically, t·√c·β with probability about 2·exp(−t²/2), and the full c·β with probability 2^(1−c).
  - No shape does better than the equal one in the tail: Pr[‖Σ ε_j x_j‖ > t·√c·β] ≤ 2·exp(−t²/2) for any vectors of norm at most β (Pinelis 1994, sums of independent mean-zero vectors in a Hilbert space; quoted from memory, not reread).
- **The tail decides everything.** At 2^-128, t = 13.37, and t·√c is below c only when c > 179. At 2^-40, t = 7.54 and the threshold is 57 dealers. So at n = 100 (33 corrupt) signs alone change nothing at either level, and at n = 2000 (666 corrupt) the corrupt part falls from 666·β to 345·β.
- **Which tail.** If the signs come from a hash of the board, the last poster can redraw them at one hash each, and the tail has to be 2^-128. If they come from a beacon the adversary can bias by k bits, the tail has to be 2^-(κ+k) for a statistical κ: t grows by √((κ+k)/κ), 14% for 40 bits at κ = 128. Grinding is cheap to pay for. The base tail is what costs.
- **Withdrawing after the signs** defeats the trick: with equal contributions the corrupt dealers keep those with a plus and the key has c/2 aligned contributions. So the set of dealers must be closed before the signs exist, and a dealer that stops afterwards must stay in the key.
- **What it would cost here.** With the sharper lemma (β = 170) and signs at 2^-128, n = 2000 needs a key capacity of 60,687 and q = 3588097. At that modulus rank 4 has the ciphertext at 122.8 Core-SVP bits and the key with its hint at 114.4, so the rank goes to 5, where they are at 162.7 and 151.1 and every share and ciphertext is 33% larger. At n = 1000 it needs q = 2572289: rank 4 gives 126.1 and 116.9, rank 5 gives 166.8 and 155.1. [RAN `params.py`; estimator rows in `ESTIMATES.md` §5]

That is why the crate does not stop at signs.

### 2. What is built

**Idea.** A projection v = R·x + y is linear in (x, y). If every dealer uses the same R, then Σ ε_j·v_j = R·(Σ ε_j·x_j) + Σ ε_j·y_j: the public vectors add up to a projection of the key. The detection lemma applies to that sum as it does to one contribution, provided R is drawn after the vector it tests is fixed. So a sign vector under which the corrupt contributions line up shows in public, and the pool takes another.

**Protocol.** Eight phases as before (`dkg.rs` module comment). The changes: [READ `dkg.rs`, `validator.rs`]

- *Phases 1 to 4* no longer carry a projection. A dealer shares s, e, the mask y and the two fingerprint masks as before. Its phase-2 post has t and two polynomials, and the second ties only t to the shares. Complaints and answers are unchanged. After phase 4 the qualified set is closed for good.
- *One seed* is then derived from every post of phases 1 to 4 and a beacon published after them. It gives each slot a matrix R in {0, ±1}^(256×2048) and 128 sign vectors (one sign per seat).
- *Phase 5.* Each validator commits to its signed sum of shares under every candidate: its Merkle tree has a leaf per slot and candidate.
- *Phase 6.* Each qualified dealer posts, with its release fingerprints, its projection v = R·(s, e) + y per slot and one polynomial w(Y) = ⟨c, R·X(Y) + Y(Y)⟩ per pool, for a challenge c drawn from a hash of the board and of the posted v. Everyone checks w(0) = ⟨c, v⟩.
- *Phase 7.* A receiver whose own shares contradict a release fingerprint or w posts them, as before.
- *Phase 8.* A dealer whose phase-6 post is missing, malformed or refuted has its release fingerprint and its projection rebuilt from 2f+1 openings. It stays in the key.
- *Verdict.* A dealer with ‖v‖² above 2.5 times the honest mean is named (`Fault::Oversized`) and the pool is abandoned (`Stall::Oversized`). Otherwise each slot takes the first candidate with ‖Σ ε_j·v_j mod q‖² ≤ 4,002,348,764 = 25.46·12538². The public key is Σ ε_j·t_j, the summed fingerprint Σ ε_j·h_j, and a release opens the leaf of that candidate.

**What the signs touch.** [READ; RAN `honest_generation_release_and_decryption`, which compares every key with the signed sum of the seven dealers' secrets]
- *Shamir shares.* A validator adds the shares it received with the signs. Nothing else: the sharing is linear and the degree does not change.
- *Release verification.* The dealers' fingerprint polynomials are posted unsigned, under one challenge, and summed with the signs by everyone. The validators cannot know in phase 5 which candidate will be taken, since that depends on the projections of phase 6, so they commit to all 128 sums. This costs seven more hashes in a release path (224 B) and the summing work of phase 5 (§6). The alternative is three more phases before phase 5.
- *Projection proofs.* There is one projection per dealer and slot, as before, with one mask. The matrix is no longer derived from the dealer's own commitment, so an honest dealer cannot resample a mask, and a dishonest one cannot resample a matrix. The per-dealer bound is set where an honest projection exceeds it with probability below 2^-83.
- *Hint leakage.* Each honest dealer still publishes 256 noisy projections of (s, e) and nothing more: the signed sums are functions of them. What changes is that the matrix is common and comes from a seed the last poster of phase 4 can redraw (§5).

### 3. The detection lemma

**Statement.** R has k independent rows of M independent entries, each 0 with probability 1/2 and +1 or −1 with probability 1/4 each. Let x ∈ Z^M with entries in (−q/2, q/2], y ∈ Z^k, b > 0 with ‖x‖ ≥ b and q ≥ 40·b. Then for every u > 0

  Pr_R[ ‖R·x + y mod q‖² ≤ ρ·b² ] ≤ exp(u·ρ)·(Φ(u) + ε)^k,

where ‖·‖ of a vector mod q is the norm of its centered representative, ε ≤ 2.8·10^-11, and

  Φ(u) = max( sup over w in [0.1, 1] of Λ(w, u), (1+u)^(-1/2) + Pr[|G| > π/√(0.2·u)] ),  Λ(w, u) = E|cos(√(u·w/2)·G)|^(2/w)

for a standard normal G. The last probability is 4·10^-6 at u = 2.3. Λ(1, u) = (1 + e^-u)/2 is the value for a vector with one nonzero entry, and (1+u)^(-1/2) the value for a row that is Gaussian. With k = 256: ρ = 27.86 gives 2^-128 (at u = 2.3) and ρ = 25.46 gives 2^-136 (at u = 2.35). [RAN `lemma.py`; output `lemma.out`]

**Proof.** [INFERRED: mine; each step is elementary, and `lemma.py` checks steps 3 and 5 numerically]

1. *A row's characteristic function is nonnegative.* Write Z = ⟨r, x⟩ for one row r. An entry r_i has E exp(iθ·r_i) = (1 + cos θ)/2 = cos²(θ/2), so E exp(iθZ) = Π cos²(θ·x_i/2) ≥ 0. This is where the zero entries matter: for ±1 entries the factor is cos θ.
2. *A shift does not help.* For s > 0 and any real c, exp(−s·t²) = E exp(i·√(2s)·G·t). Taking t = Z + c and the expectation over the row, E exp(−s(Z+c)²) = E_G[ exp(i√(2s)Gc)·Π cos²(√(s/2)·G·x_i) ]. The product is nonnegative, so the left side is largest at c = 0. LNP22 and 2026/1920 remove the shift by comparing two independent matrices, which halves the bound on the norm and squares the probability. That is the 1/2 and the 2^-256 behind ENP24's √26/2.
3. *The worst vector.* With c = 0, w_i = x_i²/‖x‖² and u = s·‖x‖², Hölder's inequality with exponents 1/w_i gives E_G Π cos²(√(u·w_i/2)·G) ≤ Π Λ(w_i, u)^(w_i). The entries with w_i < 0.1 are taken as one factor: for |G| ≤ π/√(0.2u) each of their arguments is at most π/2, where cos²(t) ≤ exp(−t²), so that factor is at most exp(−u·w·G²/2) there (w their total weight) and at most 1 elsewhere, and its Hölder term is at most (1+u)^(-1/2) + Pr[|G| > π/√(0.2u)]. A weighted geometric mean is at most the largest term: E exp(−s·Z²) ≤ Φ(u). This is the argument Ball used for sections of the cube. It reduces all vectors to one parameter w, the share of the squared norm in one entry. Nothing in steps 1 to 3 needs x to be an integer vector.
4. *Scaling and the rows.* E exp(−sZ²) only falls when x is scaled up, so the bound at ‖x‖ = b covers ‖x‖ ≥ b with u = s·b². The rows are independent, so by Markov's inequality on exp(−s·‖Rx + y‖²): Pr[‖Rx + y‖² ≤ ρb²] ≤ exp(uρ)·Φ(u)^k. This is the statement over the integers, with no condition on q.
5. *Mod q.* The centered square satisfies exp(−s·v²) ≤ P(t) := Σ_j exp(−s(t + jq)²) at t = Z + y. P is q-periodic with positive Fourier coefficients (Poisson summation), so by step 1 again E P(Z + y) ≤ E P(Z), and the same holds with Z restricted to any subset of the entries of x, because dropping factors cos² only increases the sum.
   - If some |x_i| ≥ b, keep that entry alone: E P(x_i·r_i) ≤ (1 + exp(−u))/2 plus terms of size exp(−u·q²/(4b²)).
   - Otherwise every entry is below b in absolute value and, adding entries until the squared norm reaches b², there is a subset J with b² ≤ ‖x_J‖² < 2b². For it, the j = 0 term is the integer case of steps 3 and 4, and the other terms need |Z_J| > q/4, which by Hoeffding has probability at most 2·exp(−q²/(64b²)), or are of size exp(−u·q²·9/(16b²)).
   Both cases give Φ(u) + ε with ε ≤ 2.8·10^-11 at q = 40b and 7·10^-24 at the crate's ratio q/b = 58.8. The condition on q does not involve the dimension.

**The constants.** [RAN `lemma.py`]
- Λ is evaluated by its cosine series, Σ a_n(1/w)·exp(−n²·u·w) with generalised binomial coefficients. Five values agree with direct quadrature to 12 digits.
- The supremum over [0.1, 1] is bounded by halving cells until max(endpoints) + L·width/2 is within 10^-5 of the largest value seen, with L = (1/e + √(u/(2π)))/w an explicit bound on |∂Λ/∂w|.
- For u ≥ 2.3 the supremum is at w = 1: the vector with one nonzero entry is the worst. Below that the Gaussian row is.
- Exact row distributions of twelve sparse shapes, at three values of u, with shifts from 0 to the largest entry in steps of 1/4: every value is at or below Φ, and no shift beats shift 0.
- The statement itself, computed exactly at 256 rows for twelve sparse shapes (one to 64 nonzero entries, with and without a shift): the largest probability is 2^-135.0 at ρ = 27.86 and 2^-141.3 at ρ = 25.46, both for the vector with one nonzero entry and no shift, which is the binomial tail below.
- The arithmetic is double precision, not interval arithmetic. The margins it has to respect are 10^-5 in Φ and 0.01 in ρ.

| rows | ρ at 2^-128 | ρ at 2^-136 | E‖Rx‖²/‖x‖² | proven norm over typical, at 2^-128 |
|---|---|---|---|---|
| 192 | 11.80 | 9.83 | 96 | 2.85 |
| 256 | 27.86 | 25.46 | 128 | 2.14 |
| 384 | 61.19 | 58.68 | 192 | 1.77 |
| 512 | 97.43 | 94.12 | 256 | 1.62 |

- 128 rows cannot reach 2^-128: a row is small with probability at least 1/2.
- **How far from optimal.** A vector with one entry b passes whenever at most ρ rows have a nonzero entry there, and Pr[Bin(256, 1/2) ≤ 29] = 2^-129.0, ≤ 30: 2^-126.1. So no ρ of 30 or more holds, and 27.86 loses 3.8% in the norm. The loss is the Chernoff bound's.
- **Against the literature.** GHL22 Fact 3.1 and LNP22 Lemma 2.8 state ρ = 30 for no shift "under the heuristic substitution" of Gaussian rows. LNP22 Lemma 2.9 and ENP24 Lemma 2 derive ρ = 26/4 with a shift from it, for q ≥ 41·n·b and 82·n·b. 2026/1920 Lemma 4.1 relaxes the condition to q of order 316·√n·b with the same heuristic for its constants. [READ the four statements and the proof of 2026/1920 Lemma 4.1; not the proofs in LNP22 or Ngu22] The statement here needs no heuristic, loses no factor to the shift, and has a condition on q without n. I have not searched for an earlier proof of the same thing.

### 4. Why an accepted key is within the capacity

**Claim.** If generation ends with a pool, then for each slot the key s with e = t − A·s has ‖(s, e)‖ ≤ 12538, except with probability 2^-129 per seed (128 candidates at 2^-136 each). [INFERRED]

**Argument.**
1. *Each qualified dealer's contribution and mask are fixed by the posts of phases 1 to 4.* Its Merkle roots are in its phase-1 commitment. The degree test and the complaints leave, for a qualified dealer, at least 2f+1 honest receivers whose committed shares lie on one polynomial of degree 2f per coordinate, except with probability q^-8 per attempt. (x_j, y_j) is that polynomial's value at 0.
2. *The projection the verdict uses is R·x_j + y_j.* Either the dealer's w agrees with the functional of 2f+1 honest receivers' shares, so it is the functional of the sharing, and its constant equals ⟨c, v_j⟩ for a challenge drawn after v_j: a wrong v_j passes with probability q^-8 per attempt. Or the projection is rebuilt from 2f+1 openings that are committed and pass the degree test, which lie on the same polynomial.
3. *The qualified set is fixed by the same posts*, and nothing after phase 4 changes it: a dealer that is silent, wrong or refuted in phases 6 to 8 is rebuilt, not removed.
4. *R and the sign vectors are outputs of a hash of those posts*, under separate labels. So for each candidate, the signed sums K = Σ ε_j·x_j and Y = Σ ε_j·y_j are fixed before R is drawn, and the lemma applies to (K, Y): Pr[‖K‖ > 12538 and ‖R·K + Y mod q‖² ≤ 25.46·12538²] ≤ 2^-136.
5. *The test is on R·K + Y mod q*, by item 2 and linearity. The key that the releases interpolate to is the s-part of K.

**What the ordering is for.** Removing a dealer after R exists would let the corrupt dealers choose, knowing R and the signs, which of their contributions stay. With c corrupt dealers that is a choice among 2^c sums against a bound of 2^-136 on each. For c above about 250 I expect a subset whose projections cancel while its contributions do not to exist, because there are more subsets than short vectors in 256 dimensions. So the set closes first, a silent dealer stays in, and a dealer over the bound ends the pool instead of leaving it. [INFERRED]

**What the corrupt dealers can still do.**
- *End the pool, and be named.* A contribution or mask that makes ‖v_j‖² exceed 2.5 times the honest mean is on the board under the dealer's own signature, or rebuilt from the receivers' openings. This is decided by what it committed in phase 1 and by R; it cannot decide it after seeing the key. **This is the main cost of the design.** The earlier protocol excluded such a dealer and went on. This one loses the pool, with all its slots and all its traffic, and f corrupt seats can do that f times before all are excluded, one seat per pool. A remedy that keeps the ordering is in §8.
- *Use up the budget.* The signed sum has mean squared norm Σ‖v_j‖² over the signs. With every corrupt dealer at the bound, that is at most 2/3 of what a candidate may have (this is the capacity condition in `Setup`), so by Markov's inequality each candidate is accepted with probability at least 1/3 and all 128 fail with probability at most 2^-74.9 per seed. That bound assumes nothing about the shape of the corrupt projections. It does assume the honest dealers' part is within 1.15 of its mean, which for a pool with the full threshold fails with probability below 2^-71. For the worst shape I know (all equal), a candidate is accepted with probability 0.848 at n = 2000 and all 128 fail with probability 2^-348. A pool that ends this way names nobody. [RAN `params.py`]
- *Make the network rebuild it.* A dealer that posts nothing in phase 6 costs every validator one opening on the board (6.2 kB each at n = 2000). That path existed for a missing release fingerprint and one use costs what it did, but f dealers using it together cost 4 MB of board per validator per key. Not bounded (§7 item 8 below).
- *Redraw the seed.* Without an unpredictable beacon after phase 4, the last poster of phase 4 can redraw the seed at the cost of a signature and a hash each time. That multiplies the two per-seed probabilities above and lets it pick among sign vectors, that is among public keys, each of which still contains every honest dealer's secret. It also lets it pick R (§5).
- *Choose who stays, before the seed.* As before, a corrupt dealer can withdraw in phases 2 to 4 after seeing the honest t. It then does not know the signs.

**An honest dealer is named** with probability below 2^-81 + 2^-83 per slot: its own (s, e) would have to be 30% longer than typical in square, or its projection 2.5 times its mean. The adversary cannot aim at this, since it sees nothing of an honest contribution but t before the seed. [RAN `params.py`]

**Assumed, not proved.** The hash is modelled as a random oracle and every statement is per attempt. The eight phases have no simulation proof (§7 item 3 below stands). Synchrony (§7 item 6): an honest dealer whose phase-6 post is lost is rebuilt in public, as it was before.

### 5. Parameters

[RAN `research/params.py`, output `research/params.out`; test `parameter_constants_follow_from_each_other`]

| | before | now |
|---|---|---|
| q, module rank, noise capacity | 737281, 4, 12538 | unchanged |
| projection matrix | one per dealer and slot, from the dealer's own slot root | one per slot for every dealer, from the seed after phase 4 |
| projection mask σ_y (`ETA_Y`) | 40 (3200) | 46.99 (4416) |
| mean of ‖v‖² for an honest dealer (`EV2`) | 671744 | 827392 |
| test on one dealer (`BV2`) | ‖v‖² ≤ 806092 = 1.2·mean, mask resampled until it holds; excluded above | ‖v‖² ≤ 2068480 = 2.5·mean, no resampling; named and the pool abandoned above |
| bound on one contribution (`BETA_D`) | 352.2 | gone: no key bound rests on it |
| test on the sum (`AGG2`, `RHO`) | none | ‖Σ ε_j·v_j mod q‖² ≤ 4002348764 = 25.46·12538², first of 128 candidates |
| key norm | up to 12067 at n = 100, growing with the corrupt dealers | at most 12538 at every n |
| every validator deals up to | n = 105 | n = 2016 |
| some dealer set keeps the full 2f threshold up to | n = 105 | n = 2652 |
| no dealer set admitted from | n = 109 | n = 3871 |
| lowest Core-SVP | 129.9 | 131.7 (129.9 with a matrix chosen among 2^64) |

- **The capacity condition.** `Setup` admits a dealer set iff 1.5·(1.15·honest + 2.5·corrupt)·`EV2` ≤ `AGG2`, with as many corrupt dealers as there may be (`projection_budget`). At n = 2000 that uses 99.2% of what q carries; at n = 1000, 49.6%; at n = 100, 4.9%. It is a condition for generation to end with a pool. The bound on the key does not depend on it.
- **Why the mask went from 40 to 46.99.** The matrix is now common, and whoever posts last in phase 4 can redraw the seed. Under the isotropic bound a hint costs most when the matrix has a large top singular value, and a matrix can be picked for that. With a Gaussian-matrix bound on the best of 2^64 matrices (which I did not prove for this matrix), the mask of 40 would give 127.5 bits. 46.99 (variance 2208) is the widest mask the sampler draws that still leaves room for n = 2000. It gives 131.7 without grinding and 129.9 with it. In the 300 matrices the audit sampled, the largest value of that quantity was 3% above the mean, so the true cost of grinding is probably a fraction of a bit.
- **Why 2.5 for one dealer.** An honest dealer cannot resample, so the bound must sit far out: an honest projection exceeds 2.5 times its mean with probability below 2^-83. Each corrupt dealer can therefore use 2.5 times an honest dealer's part of the budget, and that sets the ceiling of 2015.
- **Neighbouring moduli**, primes c·2^14 + 1, at the mask of 46.99, every validator dealing:

| q | key norm carried | every validator deals up to | lowest Core-SVP (with a chosen matrix) | ciphertext |
|---|---|---|---|---|
| 557057 | 9473 | n = 1151 | 134.6 (132.7) | 143.7 |
| 638977 | 10866 | n = 1514 | 133.0 (131.2) | 141.9 |
| **737281** | 12538 | n = 2016 | 131.7 (129.9) | 140.2 |
| 786433 | 13374 | n = 2293 | 131.1 (129.4) | 139.4 |

- q = 638977 carries n = 2000 only with a mask of at most 37.7, where the key with its hint is at 130.4 and, with a chosen matrix, 127.7. So 737281 is the smallest modulus of the family that carries 2000 with every figure above 128. All four pack at 20 bits, so the sizes are the same.
- Rank 3 is out at any of these moduli (the L6 rows at q of 2^17 are already at 115).
- Key uniqueness (§3 below): a second valid key is a vector of norm at most 2·12538 in the q-ary lattice of dimension 2048. `SIS.lattice` costs it at 386.3 Core-SVP bits.

### 6. Sizes and times

**One validator's part of a generation, every validator dealing, one slot.** `measure_seat_n100`, `measure_seat_n1000`, `measure_seat_n2000`: seat 0 runs every phase as dealer and receiver against a board that holds all n dealers' real posts. The other seats exist only as their posts and the opening each sends seat 0. Outputs `research/measure-seat-n*.out`. [RAN on the measurement box, 24 cores, under other lanes' load: the load average is in each file, between 55 and 61]

| | n = 100 | n = 1000 | n = 2000 |
|---|---|---|---|
| a dealer sends privately, per key | 606.9 kB | 6165 kB | 12394 kB |
| to each seat | 6069 B | 6165 B | 6197 B |
| a dealer posts per key (t, release fingerprint, projection) | 4.3 kB | 16.3 kB | 29.6 kB |
| a dealer posts per pool (three polynomials, two roots) | 4.1 kB | 40.1 kB | 80.0 kB |
| a validator reads from the board per key, large pool | 0.43 MB | 16.3 MB | 59.3 MB |
| signatures a validator reads per pool (four posts per seat) | 1.3 MB | 13.2 MB | 26.5 MB |
| release share, with its path (64-slot pool: 2891 + 192 B) | 2891 B | 2891 B | 2891 B |
| ciphertext, empty message | 2808 B | 2808 B | 2808 B |
| signed sum of projections, honest run, of what is accepted | 2.1% | 21.5% | 35.8% |
| **one validator's own work per key, one thread** | **0.29 s** | **2.5 s** | **4.7 s** |
| of which: sample and share its contribution, commit (phases 1, 2) | 0.04 s | 0.23 s | 0.50 s |
| the public verdict on n phase-2 posts | 0.16 s | 1.32 s | 2.64 s |
| check n openings (phase 3) | 0.01 s | 0.09 s | 0.21 s |
| signed sums under 128 candidates (phase 5) | 0.007 s | 0.056 s | 0.121 s |
| its own phase-6 post, and the verdict on n of them | 0.04 s | 0.18 s | 0.29 s |
| apply the projection to the shares from n dealers (phase 7) | 0.04 s | 0.61 s | 0.83 s |
| choice of signs and public key | 0.001 s | 0.04 s | 0.06 s |
| verify one release | 0.29 ms | 0.26 ms | 0.26 ms |

- The per-key and per-pool rows are read off the one-slot posts: the phase-2 post is 5275, 29275 and 55915 B and the phase-6 post 3067, 27067 and 53707 B, of which the polynomials g, w and the projection fingerprint are (2f+1)·20 B each. [RAN; INFERRED split]
- **What the signs added to the traffic:** one polynomial per dealer per pool ((2f+1)·20 B), one beacon, seven more hashes in a release path, and 32 B more per projection (entries at 12 bits instead of 11). Nothing per key grows with n beyond what it did.
- **What they added to the work.** Phase 5 sums the shares under 128 sign vectors, and phase 7 applies the projection matrix to the shares from every dealer: n matrix applications per validator per key, where the earlier protocol had that matrix work inside the public verdict, which the harness computes once for all seats. Together they are a fifth of a validator's work at n = 2000. The first run of these measurements had phase 7 at 5.3 s for n = 2000: the inner loop branched on a random sign bit. It now walks the plus and the minus columns separately (0.83 s). A common challenge for the projection fingerprints, drawn after all projections are posted, would let a receiver check all dealers with one matrix application. That costs a ninth phase and is not built.
- The largest item is the earlier protocol's: deriving each dealer's fingerprint functionals in the verdict on phase 2.
- The times are one run each on a loaded machine. Read them as orders of magnitude.

**Whole generations among validator objects**, `measure_n16`, `measure_n100`, `measure_n100_committee`; outputs `research/measure-n16.out`, `measure-n100.out`. [RAN, same box]

| | n = 16, 4 slots | n = 100, 2 slots | n = 100, 34 dealers, 2 slots |
|---|---|---|---|
| generation, whole network, wall | 1.8 s | 9.8 s | 4.1 s |
| a dealer posts, per key | 5.85 kB | 11.31 kB | 11.31 kB |
| a validator reads from the board, per key | 107.0 kB | 1298 kB | 551.7 kB |
| release share | 2955 B | 2923 B | 2923 B |

- Private traffic is unchanged (95.5 kB and 606.5 kB per dealer per key). The board per key grew by 1.4 kB and 70 kB at these pool sizes, the new polynomial; the release share by 224 B.
- Earlier figures for the same tests, on another shared machine: 2.6 s, 9.5 s and 3.7 s. With the first inner loop of phase 7 the n = 100 run took 35.9 s here.

### 7. Tests and mutations

`cargo test --release -p pqtr-tske --lib -- --skip measure`: 61 pass, which is every test of the crate except the eight measurements. [RAN on a build box, in a tree and target directory of this lane's own; the count was checked]

New or rewritten tests:

| test | what it shows |
|---|---|
| `aligned_contributions_do_not_add_up_in_the_key` | 2000 dealers, 666 with the same contribution of twice the honest length (five times the capacity if added up). The candidate taken gives a key within the capacity. When the 666 are pre-signed against candidate 0, that candidate's projection is over the bound by a factor above 100 and another is taken. No generation is run: the test builds the contributions and projections and runs the choice of signs. |
| `an_oversized_contribution_is_named_and_the_pool_abandoned` | a contribution eight times the honest length, with its projection posted truthfully, posted as zero, posted as zero with a matching constant, or not posted: the dealer is named for both slots each time and no pool results. |
| `a_contribution_of_twice_the_honest_length_stays_in` | two corrupt dealers within the per-dealer bound stay in, nobody is blamed, the key is within the capacity. |
| `a_dealer_silent_after_the_signs_stays_in_the_key` | a dealer that posts nothing from phase 6 on is rebuilt, and the public key is the signed sum of all seven posted t. |
| `the_signs_depend_on_the_board_and_the_beacon` | the same generation with another beacon, or with one more complaint on the board, has other signs. |
| `committing_a_kernel_vector_of_a_guessed_projection_is_caught` | a dealer that computes the matrix from a seed without the board commits a vector in its kernel, 100 times the capacity. Under the real matrix it is named. |
| `a_release_under_another_sign_candidate_is_rejected` | a validator's committed share under a candidate that was not taken does not verify. |
| `the_projection_challenge_binds_the_posted_projection` | the phase-6 challenge changes with any entry of the projection, the dealer and the seed. |
| `honest_generation_release_and_decryption` (extended) | each of the four keys equals the signed sum of the seven dealers' secrets, and the signs are not all equal. |
| `pooled_view_of_2f_colluders_…` (extended) | the two worlds also have the same projection and projection fingerprint. |
| `parameter_constants_follow_from_each_other`, `setup_admits_every_validator_dealing_up_to_2016`, `projection_budget_assumes_no_honest_dealer` | the constants against their formulas; the ceilings 2016, 2652 and 3870; q is the smallest modulus of its family that carries 2000. |
| `decryption_survives_a_key_at_the_noise_capacity` | a key of norm above 0.99·12538 decrypts 300 ciphertexts. As before, consistent with the budget and not evidence for it. |

`research/mutations.py` has 86 entries: the 65 of the earlier work, nine of them with new anchors or names because the code under them changed, and 21 for this work. **86 of 86 killed.** [RAN as four shards on two build boxes, each in its own tree and target; output `research/mutations.out`]

| mutation | tests that failed |
|---|---|
| every sign is plus | `honest_generation_…`, `aligned_contributions_…` |
| signs not applied to the public key and its fingerprint | `honest_generation_…`, `a_dealer_silent_…` |
| signs not applied in the validators' committed sums | `honest_generation_…` |
| signs not applied in the validators' key shares | `honest_generation_…` |
| a sign candidate is accepted without the test | `aligned_contributions_…` |
| the candidate test adds the projections up without the signs | `aligned_contributions_…` |
| every sign candidate of a slot is the same | `aligned_contributions_…`, `the_signs_depend_…` |
| one sign candidate per slot | `aligned_contributions_…` |
| projection and signs known before the shares are committed | `committing_a_kernel_vector_…`, `the_signs_depend_…` |
| the sign seed ignores the posts of phases 2 to 4 | `the_signs_depend_…` |
| the sign seed ignores the beacon | `the_signs_depend_…` |
| a dealer silent after the signs is dropped from the key | `a_dealer_silent_…`, `wrong_or_missing_release_fingerprints_are_rebuilt` |
| a projection over the per-dealer bound names nobody | `an_oversized_contribution_…`, `committing_a_kernel_vector_…` |
| a rebuilt dealer's projection is taken as zero | `an_oversized_contribution_…` |
| the projection fingerprint's constant is not checked | `an_oversized_contribution_…` |
| receivers do not check their point of the projection fingerprint | `an_oversized_contribution_…` |
| projection challenge does not depend on the posted projection | `the_projection_challenge_binds_…` |
| a release fingerprint is not checked by its receivers | `wrong_or_missing_release_fingerprints_are_rebuilt` |
| `ETA_Y` back to 3200; the per-dealer bound at 3·`EV2`; `RHO` at 27.86; `AGG2` ten times larger; the acceptance margin at 1 | `parameter_constants_…` (and `setup_admits_…` for the last) |
| Setup skips the capacity check | `setup_admits_every_validator_dealing_up_to_2016` |
| the projection budget assumes an honest dealer | `projection_budget_assumes_no_honest_dealer` |

What the table does not show:
- **Signs known before commitment do not by themselves break the key bound.** The dealers of the pre-signed scenario are exactly that adversary, and the test on the sum refuses their candidate. What known signs give is a way to make every candidate fail with nobody named (at large f), and what a known matrix gives is fatal: the kernel-vector dealer. The entry that removes the board and the beacon from the seed is killed by both tests.
- The entry for the projection challenge is killed by a test of the challenge function. No dealer in the suite exploits a stale projection challenge, as `shifting_t_…` does for the phase-2 one.
- The five constant entries are killed by one test that recomputes them. Nothing else in the suite depends on which consistent set is in force.
- Nothing tests the lemma. `lemma.py` checks its constants and the crate takes 25.46 from it.
- A generation at n = 2000 is not run among 2000 validator objects (it would need 60 GB for the dealings). The seat measurements run one seat's side against a full board.
- **The mutation run is of the sources as they were before formatting, before two late tests** (`a_release_under_another_sign_candidate_is_rejected`, the last assertion of `aligned_contributions_…`) **and before the new inner loop of the projection.** After those I checked that every anchor still occurs exactly once and ran the fast suite. I did not run the 86 again.

### 8. Not done

- **Going on after a dealer is named.** Today the pool is lost (§4). A version that keeps the ordering: each dealer commits two or three independent masks in phase 1. If dealers are named after phase 8, they are removed, a new seed gives a new matrix and new signs, and phases 5 to 8 run again with the next mask. Who is removed is decided by the first matrix and the committed contributions, not by a choice made after seeing them, so the argument of §4 holds for the second run. Cost: 256 shared coordinates per spare mask (11% of a private share vector) and a second pass of four phases in the bad case. Not built.
- **A common projection challenge** to make phase 7 one matrix application per validator (§6). Not built.
- **An unpredictable beacon after phase 4.** The harness passes it in. With a hash of the board alone, every "per seed" probability above is per try of the last poster. The parameters assume 2^64 tries for the choice of the matrix and leave 2^-129 and 2^-75 per try for the other two.
- **No proof of the hint figure for a chosen matrix.** The bound on the top singular value under grinding is the Gaussian-matrix one (§5). The isotropic bound and the volume heuristic are still not proofs (§7 item 2 below).
- **No second reader.** The lemma's proof, its script and the argument of §4 have been read by me only. A cold audit should start with §3 step 5 (the reduction mod q), §4 item 4 (independence of the matrix from the signed sums), and the phase order in `dkg.rs`.
- **Reduced-threshold pools near the capacity.** The 2^-71 for the honest part of the budget is computed for pools with at least 2f+1 dealers. A pool that asks for less than 2f, with more than 1289 dealers of whom few are honest, has no such figure.
- The L6 specification and the paper draft still describe the earlier dealing. `docs/perf` figures for `projection-apply` predate the new inner loop.
- No encrypted share delivery, no optimistic release fingerprints, no compression of u: as before. At n = 2000 the release fingerprint is 90% of what a dealer posts per key, and L12's optimistic variant would remove most of it.
- Not read: Pinelis 1994 (used only in §1, on which nothing in the crate rests); Ball's paper on cube sections (the Hölder step is redone here in full); the proofs in LNP22 and Ngu22.

## Cold audit and fixes, 21 December 2026 (evening)

*(The dealer-set figures of this section, n ≤ 105 and its neighbours, are those of the norm bound the crate had then. The bound has changed: every validator may now deal up to n = 2016. Section at the top.)*

Added by the lane that made the parameter change. A cold audit of the crate at commit 0788746 (lane report `tske-audit/audit.md`, with five probe tests and its own mutation logs) found no P0, one P1 and eight P2. This section says what each finding was and what the code does now. The sections below it are the first report, unchanged apart from pointers here.

### The P1: which dealer sets a pool may have, and what each one protects against

**What was wrong.** [READ `params.rs` at 0788746; RAN the audit's probe]
- `Setup::new` took any non-empty dealer list that fitted the noise capacity, down to one dealer.
- A coalition holds a slot key once it has 2f+1 shares, or once it contains every dealer, because the dealers know all the contributions between them. So the largest coalition that learns nothing is min(2f, D − 1) for D dealers. It does not matter how or when the coalition forms, and a dealer committee is public before generation.
- At q = 737281 every validator may deal only up to n = 105. Above that the noise capacity admitted committees of at most 50 (n = 106 to 108) and at most 36 (from n = 109), always fewer than 2f+1, and from n = 109 no more than f: there the Byzantine seats themselves could be the whole committee.
- The first report's answer in §0 led with "up to 2f colluders learn nothing" and did not say that this is unavailable above n = 105, nor that its own n = 2000 measurement (34 dealers, f = 666) had neither property.

**What the code does now.** [READ `params.rs`; RAN `setup_refuses_dealer_sets_below_the_threshold_asked_for`, `setup_admits_every_validator_dealing_up_to_105_and_nothing_from_109`]
- `privacy_threshold(n, dealers)` = min(2f, dealers − 1), and every `Setup` carries it as `Setup::privacy`.
- `Setup::new` requires the full 2f, hence at least 2f+1 dealers.
- `Setup::with_privacy(.., privacy)` admits a smaller dealer set only if its threshold is at least what the caller asks for; otherwise `SetupError::Privacy { have, asked }`.
- f or fewer dealers are refused whatever is asked: `SetupError::NoHonestDealer`.
- `inflation_bound` no longer assumes one honest dealer (it took min(f, D − 1) corrupt ones; now min(f, D)). With D > f, which `Setup` enforces, the value is the same as before.
- The setup id is unchanged: it already binds n and the dealer list, which determine the threshold.

**What each configuration gives at this parameter set.** [RAN `research/params.py`, section "dealer sets and the collusion threshold"; the same figures are asserted by the second test above]

| validators | dealer sets admitted | collusion threshold (largest coalition that learns nothing) |
|---|---|---|
| n ≤ 105 | every validator dealing; any set of at least 2f+1 | 2f |
| n ≤ 105, on request | sets of f+1 to 2f dealers | D − 1, between f and 2f − 1 |
| n = 106 to 108 (f = 35) | only on request: 36 to 50 dealers | 35 to 49, against 2f = 70 |
| n ≥ 109 | none | the crate does not generate keys at this size |

- The threshold counts seats and assumes two things that are not proved: the private openings arrive in time (below, P2-2), and one honest dealer's Module-LWE instance with its 256 projection hints is hard (the parameter note's 129.9 Core-SVP bits, a heuristic).
- 2f+1 colluders always hold the key: they can combine their shares.
- **n = 2000 is gone.** `measure_n2000` and `research/measure-n2000.out` are removed, because the configuration is refused. Its column in §4 stays as traffic figures of a configuration the crate no longer builds. A random committee of 34 at n = 2000 lies inside a fixed coalition of 2f seats with probability 2^-20.1 and inside f fixed seats with 2^-54.8; a coalition chosen after the committee is public needs 34 seats. [RAN `params.py`]

**What would raise the ceiling: scoped, not claimed.** *(Done since, by a lemma and by a different way to bound the key: section at the top. That section of `params.py` is gone.)* [RAN `params.py`, section "what a sharper norm bound would buy"; INFERRED]
- The ceiling comes from the proven contribution norm 352.2. The lemma behind it counts only rows above ‖x‖/2; the acceptance test is on the whole of ‖Rx + y‖².
- The audit estimated that a dealer who resamples its projection can get a contribution of norm about 110 accepted with 2^32 tries. That is a statement about an attacker's cost, and a bound for parameters has to hold at 2^-128.
- For x with k equal coordinates and y = 0, a Chernoff bound on the exact row distribution puts the pass probability below 2^-128 from norm 159 to 169, depending on k (single coordinates are the worst case). So over these shapes a proven bound could not sit below about 170.
- At a bound of 170 every validator could deal up to n = 210 at this q; at 250, up to 146. The audit's hope of "well above 105" is about a factor of two.
- None of this is a lemma: it covers a family of shapes over the integers, not every x and not reduction mod q. Reaching n in the thousands with the full threshold needs something else: a larger modulus with k = 5, or a different way to bound contributions.

### The P2s

**Tests that would have passed on broken evidence checks (P2-1).** The audit removed nine checks one at a time; the crate's tests noticed one. The checks were right; the tests did not pin them. The audit's probes are now in the crate as `src/tests_audit.rs`, with assertions in place of its printouts, and each now also shows the rule firing in the positive case. A test for the `combine` key check, which the probes missed as well, is added (`interpolation_refuses_shares_that_do_not_give_the_slot_key`). The table at the end has all nine.

**A forged or late private opening published an honest share (P2-2).** [READ `validator.rs`; RAN]
- Before: `Validator::receive` kept the first opening per dealer and believed its `dealer` field. One garbled opening delivered first in an honest dealer's name made the receiver report the dealer missing, and the honest dealer then posted that receiver's shares on the board.
- Now: `receive(from, opening)` takes the seat the private channel names as its sender and drops an opening in another dealer's name. What arrives is kept (at most four per dealer) and judged when the Deal phase has closed: the validator uses the first opening that the dealer's posted roots commit to. A leaf binds dealer, receiver and slot, so only the dealer's own opening for that seat is committed.
- The harness now delivers the adversary's private messages before the honest dealers', and gives a forged opening the channel of a corrupt seat, so the validator's own check is what stops it. Before, the harness filtered such openings out itself.
- **What remains, by design of the protocol.** An honest opening that has not arrived when the Complain phase opens is reported missing and opened on the board (`an_opening_that_misses_the_deal_phase_is_opened_on_the_board` pins this). One such share per honest dealer gives 2f colluders their last point on every contribution. So the collusion threshold holds for private channels that are confidential, name their sender and deliver within the Deal phase. §7 item 6 named synchrony as a liveness risk only; it is a secrecy condition too. The remedy is the one §7 item 4 already names, shares encrypted on the board in phase 1. It is not built.

**`decide` and `add_pool` (P2-3).** [READ `bft.rs`; RAN `a_node_takes_only_its_chains_pools_and_settles_late_ones`]
- By the time of this fix the release half of the finding was already closed by the per-round-key work (`realises` compares the slot's chain with the block's). What remained: a decision erased the shares of any held book with a slot at that height, including another chain's, and nothing tied a pool to an epoch.
- `decide` now skips books of other chains.
- `Node::add_pool` returns a `Result`. It refuses a pool of another chain or another roster, a book that is not this seat's book of that pool, and a pool whose heights meet those of a held pool of another epoch. A block names a height and no epoch, so the node cannot check an epoch at decision time; the rule makes a height belong to one epoch among the pools it holds. A refused book is handed back with its shares.
- A pool added after one of its heights was decided is settled on arrival, as `decide` would have: the share of the slot the decided block realises is released, bound to that block and certificate, and the height's other shares are destroyed. Before, they were kept indefinitely.

**The `beacon` comment (P2-5).** It said the dealers fixed their contributions before any saw another's. Contributions are fixed in phase 1, but a corrupt dealer chooses whether its own stays in after phase 2 has shown it the honest ones. The comment now says so: the corrupt dealers pick one of up to 2^(their number) keys per pool, and cannot compute the beacon of any, because each key also holds the honest dealers' secrets. This is §0's "residual bias", per pool and not per slot.

**Unbounded lists (P2-7).** [READ `dkg.rs`, `bft.rs`; RAN `board_refuses_posts_longer_than_any_honest_one`, `a_proposer_carries_one_verified_release_per_seat_and_slot`]
- The board admits a post only if no list in it is longer than in the longest honest post of that phase (`Body::bounded`): one opening per dealer in a complaint or reveal, one per receiver in an answer, and every opening, deal and fingerprint within its well-formed size.
- An honest proposer carries at most one release per seat and slot, and only one whose share verifies.
- Not bounded, still: the digests a Byzantine proposer puts in its own block (validators cannot judge digests without the releases), the releases and evidence a node stores, and the votes of an equivocating seat (§7 item 7).

**The inflation bound's assumption (P2-8).** Covered under the P1 above.

**Findings with no code change.**
- *P2-4, the lemma's range.* The audit reached the three-case argument of §7 item 1 independently and closes its third case: once every coordinate is at most 2·898 in absolute value, a row wraps mod q with probability at most 2^-58.3 (Hoeffding), so wrap-around cannot supply the small rows an oversized x needs and the integer lemma governs. It also notes that for spread-out x a row exceeds ‖x‖/2 with probability about 0.48, not 1/2, which makes the tail `params.py` prints as 2^-141.3 about 2^-129.4. Both are the auditor's [RAN `num.py`] and [INFERRED]; I did not re-derive them, and neither of us read the proof of the underlying lemma.
- *P2-6, the hint figure.* The isotropic width uses a typical-case largest singular value (1876). The audit sampled 300 projections: mean 1857, maximum 1918; even 2190 would give width 0.650 against 0.678, about one bit. An honest dealer could resample a projection whose singular value is over a threshold and make the bound hold by construction. Not built.

### Tests and mutations after the fixes

`cargo test --release -p pqtr-tske --lib -- --skip measure`: 54 pass, which is every test of the crate except the five measurements [RAN on a build box, in a tree and target directory of this lane's own]. `src/tests_audit.rs` has 14 tests.

`research/mutations.py` now has 65 entries: the first report's 25, the per-round-key work's 15, the audit's nine, and 16 for these fixes. All 65 were run after the fixes [RAN, same conditions; output in `research/mutations.out`]: **65 of 65 killed.**

The audit's nine, which the crate's tests had met with one kill:

| mutation | tests that fail now |
|---|---|
| release signature does not cover the block | `a_relabelled_honest_release_is_not_evidence` |
| release signature does not cover the slot | `a_relabelled_honest_release_is_not_evidence` |
| a certificate counts one seat's vote repeated | `a_certificate_of_one_seats_vote_repeated_is_rejected` |
| vote signature does not cover the round | `votes_bind_the_round_and_early_release_needs_a_certificate` |
| LosingRelease accepts a block without a certificate | `a_relabelled_honest_release_is_not_evidence` |
| EarlyRelease accepts a block without a certificate | `votes_bind_the_round_and_early_release_needs_a_certificate` |
| interpolation skips the key check | `interpolation_refuses_shares_that_do_not_give_the_slot_key` |
| Setup skips the inflation check | `setup_admits_every_validator_dealing_up_to_105_and_nothing_from_109` |
| rebuild interpolates openings without the degree test | `wrong_or_missing_release_fingerprints_are_rebuilt` |

The fixes:

| mutation | tests that fail |
|---|---|
| Setup admits f or fewer dealers | `setup_admits_every_validator_dealing_up_to_105_and_nothing_from_109`, `setup_refuses_dealer_sets_below_the_threshold_asked_for` |
| Setup ignores the threshold asked for | `setup_admits_every_validator_dealing_up_to_105_and_nothing_from_109`, `setup_refuses_dealer_sets_below_the_threshold_asked_for` |
| the inflation bound assumes an honest dealer | `inflation_bound_assumes_no_honest_dealer` |
| an opening is taken from any channel | `an_opening_on_another_seats_channel_is_dropped`, `forged_openings_ahead_of_the_honest_ones_change_nothing` |
| the first opening counts, committed or not | `an_uncommitted_opening_does_not_displace_the_dealers_own`, `honest_validators_are_never_blamed_under_random_misbehaviour` |
| no allowance on a dealer's channel | `an_uncommitted_opening_does_not_displace_the_dealers_own` |
| the board admits posts of any length | `board_refuses_posts_longer_than_any_honest_one` |
| a decision settles the books of other chains | `a_node_takes_only_its_chains_pools_and_settles_late_ones` |
| add_pool ignores the pool's chain | `a_node_takes_only_its_chains_pools_and_settles_late_ones` |
| add_pool ignores the pool's roster | `a_node_takes_only_its_chains_pools_and_settles_late_ones` |
| add_pool takes another seat's book | `a_node_takes_only_its_chains_pools_and_settles_late_ones` |
| add_pool takes a pool of another epoch at a held height | `a_node_takes_only_its_chains_pools_and_settles_late_ones` |
| add_pool keeps the shares of decided heights | `a_node_takes_only_its_chains_pools_and_settles_late_ones` |
| add_pool does not release the realised slot of a decided height | `a_node_takes_only_its_chains_pools_and_settles_late_ones` |
| a proposer carries releases whose share does not verify | `a_proposer_carries_one_verified_release_per_seat_and_slot` |
| a proposer carries every release of a seat for a slot | `a_proposer_carries_one_verified_release_per_seat_and_slot` |

What the tables do not show: [RAN, same output]
- Seven of the fixes' entries are killed by one test, `a_node_takes_only_its_chains_pools_and_settles_late_ones`. It is one scenario with an assertion per rule. The runner records which test failed, not which assertion, so I have not confirmed that each entry trips its own.
- Eight of the audit's nine survived the crate's own tests before these were added (the audit's run); the last was already killed.
- One entry ("a proposer carries every release of a seat for a slot") did not compile as first written, and the runner reported it as not built. I corrected its replacement text and ran it alone.
- The 40 older entries were re-run because the fixes touch the files under them. All are still killed. For the first report's 25 the failing tests are the same as in the committed output, with one more test failing in three cases; for the 15 of the per-round-key work there was no committed output to compare with.

**A note on how these were run.** The first remote run of the new tests came back green with no test executed: a target directory shared between lanes on the build box had served a test binary built from another lane's tree. Every figure here is from a run with a target directory of this lane's own, and I checked the number of tests run each time.

### Not done

- No encrypted share delivery in phase 1, so the timing condition above stands.
- No sharper norm lemma; no parameter set for n above 105 with the full threshold. *(Both done since: section at the top.)*
- Stored releases, evidence and a Byzantine proposer's carried list are unbounded.
- The measurement outputs `research/measure-n16.out` and `measure-n100.out` were regenerated (they now print the threshold). Their byte counts are identical to the earlier ones; their timings are from a different, shared machine and are not comparable with §4's.
- The L6 specification still describes an f+1 dealer committee as an option at n = 100 without the threshold it costs (33 instead of 66).

## Parameter change, 21 December 2026 (later the same day): q = 737281, σ_y = 40

*(Since this note: the mask is σ_y = 46.99, the per-dealer acceptance test and `BETA_D` are gone, and the key norm is bounded by a test on the signed sum. Section at the top. q, the rank and the noise capacity 12538 are as here.)*

Added by a later lane. The sections below describe the first parameter set and are unchanged apart from pointers to this note; where a number below disagrees with this note, this note describes the code.

**Why.** The lattice estimator was run on real SageMath for the first time (`docs/c1/scripts/ESTIMATES.md` §5; raw rows in `docs/c1/scripts/rerun/out/tske.jsonl`) [READ]. It confirms the hand formula's primal block sizes and adds the dual-hybrid attack, which the hand formula does not have and which is cheaper on these instances. With it, the key under the isotropic hint bound of §7 item 2 was at 127.2 Core-SVP bits, and the ciphertext at 141.9 instead of 146.

**What changed.** Two parameters, and the constants that follow from them. [RAN `research/params.py`; output in `research/params.out`]

| | before | now |
|---|---|---|
| q | 638977 = 39·2^14 + 1 (2^19.29) | 737281 = 45·2^14 + 1 (2^19.49) |
| projection mask σ_y (`ETA_Y`) | 32 (2048) | 40 (3200) |
| accept ‖v‖² ≤ (`BV2`) | 629146 | 806092 |
| proven contribution norm (`BETA_D`) | 311.1 | 352.2 |
| slack against an honest contribution (45.3) | 6.87 | 7.78 |
| key norm capacity (`NOISE_CAP`) | 10867 | 12538 |
| worst case at n = 100, all dealing | 10711 | 12067 |
| worst case for a committee of 34 | 10321 | 11677 |
| isotropic hint width factor | 0.594 | 0.678 |
| ENP24 Lemma 2 stated range (§7 item 1) | q ≥ 2^24.6 | q ≥ 2^24.8 |

N, k, the secret and coin distributions, the 256 projection rows, the 5-bit v and the 20-bit packing of Z_q are unchanged.

**Why these two.** A wider mask leaks less of (s_i, e_i) through the published projection, and it also lengthens the proven norm bound, so q has to carry more. [INFERRED] The first set used all the capacity of its q, and the primes of the form c·2^14 + 1 are sparse (557057, 638977, 737281, 786433), so the mask cannot move far without the modulus. What I tried, with the two Core-SVP attacks only [RAN on SageMath 10.9, estimator commit `6876cd0`; these exploratory rows are not in the repository]:

| candidate | key, isotropic hint bound: primal / dual-hybrid | ciphertext, dual-hybrid | cost |
|---|---|---|---|
| first set: q = 638977, σ_y = 32 | 132.6 / 127.2 | 141.9 | |
| same q, the widest mask it carries (σ_y = 32.9) | 132.9 / 127.7 | 141.9 | still below 128 |
| q = 557057, σ_y = 32 | 134.0 / 128.6 | 143.7 | carries 29 aligned contributions, not 33: all-validator dealing only up to n = 90 |
| q = 667649 = 163·2^12 + 1, σ_y = 35.8 | 133.7 / 129.4 | not run | share domains of at most 2^12 seats instead of 2^14 |
| q = 737281, σ_y = 37.9 | 133.4 / 129.1 | 140.2 | |
| **q = 737281, σ_y = 40** | **134.0 / 129.9** | **140.2** | **chosen** |
| q = 737281, the widest mask it carries (σ_y = 42.3) | 134.9 / 130.5 | 140.2 | slack 8.06, 0.4% of the capacity left |
| q = 786433, σ_y = 45.6 | 134.9 / 130.8 | 139.4 | |
| k = 5 at the first set's q and σ_y | 176.1 / 167.1 | 186.7 | every share and ciphertext 25% larger (ESTIMATES.md §5) |

q = 737281 is the nearest modulus that keeps the roster limit, the n = 100 capacity and every size. At it, σ_y = 40 leaves 1.9 bits above 128 and 3.8% of the capacity. A narrower mask would also pass (129.1 at σ_y = 37.9), but the dual-hybrid figures move by a few tenths of a bit with the optimiser's choice of guessing dimension, so I did not cut it closer.

**The slack is not 6.87 any more.** The slack is 2·√(1.2·256/26)·√(1/2 + σ_y²/2048), a function of the mask width alone, so no change of the mask keeps it. [INFERRED] It is 7.78 now. What is kept is the correctness condition at the proven slack: q carries 33 aligned contributions of norm 352.2 beside 67 honest ones (12067 of 12538), at the same 2^-128 tail factor τ = 13.78 and with v at 5 bits. [RAN `params.py`; test `parameter_constants_follow_from_each_other`] Keeping 6.87 exactly would mean k = 5.

**The new set on the estimator.** Full attack set of `LWE.estimate` for the four k = 4 instances. Instance list `docs/c1/scripts/rerun/specs/tske_crate.json`, written by `params.py --estimator-spec`; raw output `docs/c1/scripts/rerun/out/tske_crate.jsonl`; `params.py` prints these beside its hand numbers, and `ESTIMATES.md` §5 has the per-attack rows. [RAN]

| instance (k = 4, q = 737281) | hand formula, primal | estimator Core-SVP: primal / dual-hybrid | estimator, MATZOV minimum |
|---|---|---|---|
| ciphertext: n = 1024, m = 1280, CBD_2 | β = 493, 144 | 144.0 / 140.2 | 164.9 (dual-hybrid) |
| key, one honest dealer: n = m = 1024, CBD_2 | β = 493, 144 | 144.0 / 140.2 | 164.9 (dual-hybrid) |
| key with hint, volume heuristic: σ = 0.970 | β = 490, 143 | 143.1 / 139.3 | 164.2 (dual-hybrid) |
| key with hint, isotropic bound: σ = 0.678 | β = 459, 134 | 134.0 / 129.9 | 154.2 (dual-hybrid) |

- The lowest Core-SVP figure is 129.9, on the key under the isotropic hint bound.
- The ciphertext and the one-honest-dealer key lose 1.7 bits to the larger q (141.9 to 140.2). The ciphertext's primal block size is 493, still above the spec's 484 for 128 quantum bits; the dual-hybrid optimum is not costed quantumly, as before.
- Key uniqueness (§3, §7 item 9): a second valid key is a vector of norm at most 2·12066 = 24131 in the q-ary lattice of dimension 2048. `SIS.lattice` costs that at 391.9 Core-SVP bits (399.2 for the first set, which had never been run).
- With k = 5 at this q the four instances are at 170.3 to 184.6 Core-SVP bits (the two Core-SVP attacks only).

**Sizes.** Nothing changes: q is still below 2^20. Every byte count of the four measurement runs is identical to the earlier output: board traffic, private shares, the 2667–2731 B release, the 2808 B ciphertext. [RAN `measure_n16`, `measure_n100`, `measure_n100_committee`, `measure_n2000`; outputs in `research/measure-*.out`] The timings in those files moved (generation 1.5 s to 2.1 s at n = 100) on a machine that other builds were using; I did not separate the wider mask's sampling cost from that.

**Tests.** [RAN]
- `cargo test --release -p pqtr-tske -- tests_bft tests_dkg tests_release tests:: --skip measure`: 27 pass. That is every test of the crate except the four measurements, because the modulus is under all of them.
- New: `parameter_constants_follow_from_each_other` recomputes `BV2`, `BETA_D` and `NOISE_CAP` from the formulas of `params.py`, checks the two roster shapes the crate is measured at, and checks that q is the smallest prime of its family that carries them. `field_and_roots` now also checks that q is prime, below 2^20, and that roots of unity have exactly their order.
- `decryption_survives_a_key_at_the_inflation_bound` builds its 33 aligned contributions from `BETA_D` (norm 352.19 each) instead of a fixed coefficient. Key norm 11624; over 300 ciphertexts the largest decoding noise was 0.303 of q/4 (0.329 before). As before, that is consistent with the budget and is not evidence for it.
- The generator of Z_q^* is now found from the factorisation of q − 1 computed at start-up. It was a hard-coded list of the primes of 638976.

Each constant put back to its old value, one at a time [RAN; applied in place, tests `tests::`, `decryption_survives`, `oversized_contribution`, `wraparound_vectors`, restored, sources compared byte for byte]:

| mutation | tests that failed |
|---|---|
| q back to 638977 | `parameter_constants_follow_from_each_other` |
| q = 786433, the next prime of the family | same |
| `ETA_Y` back to 2048 | same |
| `BV2` back to 629146 | same |
| `BETA_D` back to 311.1 | same |
| `NOISE_CAP` back to 10867 | same, and `decryption_survives_a_key_at_the_inflation_bound` |
| generator search ignores the prime 5 (on the hard-coded list, before it was replaced) | none: the element found is the same one |

Only the new test separates the two parameter sets. Nothing else in the suite depends on which consistent set is in force, which is what one would want, and it means the suite says nothing about hardness.

**Not done, and unchanged caveats.**
- The isotropic bound and the volume heuristic are still not proofs (§7 item 2), and no estimate treats the 256 projections as hints. 129.9 is the estimator's figure for a plain LWE instance at the narrowed width.
- No exact decryption-failure probability (§7 item 5). No quantum costing of dual-hybrid.
- §7 item 1 stands with new numbers: the lemma's stated range needs q ≥ 2^24.8 and q is 2^19.5. In its sketch the window is 898 instead of 793, and the third case starts at about 205 coordinates and norm above 8100.
- The 25 mutations of §5 were not re-run. None of their source patterns is on a changed line.
- The L6 specification's own instantiation table (other moduli, slack 1.5) is not touched. Its rows with dual-hybrid are in `ESTIMATES.md` §5.

## 0. The question, answered first

> Can f+1 colluding validators who pool everything they saw during generation learn anything about an unreleased slot key, and can one corrupt dealer bias or trapdoor the key without being identified?

**Pooling.**
- With every validator dealing (the default, and what the parameter set admits up to n = 100): up to 2f colluders learn nothing beyond each dealer's public contribution (t_i, v_i). f+1 is inside that range. *(The ceiling is n = 105 at the current modulus. Above it this answer is not available, and from n = 109 the crate generates no keys: audit section at the top. The answer also needs private openings that arrive in time.)*
  - What is tested: for an honest dealer and a coalition of 2f receivers, a second dealing with a different secret and the same (t_i, v_i) gives the coalition identical shares, identical phase-2 fingerprint polynomials and identical release fingerprints. Test `pooled_view_of_2f_colluders_fits_every_key_with_the_same_public_key`. [RAN]
  - What is not tested and rests on assumptions: the hashes of other receivers' salted leaves hide their preimages (random oracle), and (A, t_i) with the 256 noisy projections v_i is a hard Module-LWE instance with hints (§7, items 1–3). [INFERRED]
  - 2f+1 colluders hold the key: they can combine their shares. Test `collusion_threshold_is_2f_plus_one_...`. [RAN]
- With a dealer committee smaller than 2f+1: the committee members know every contribution, so a coalition containing all qualified dealers holds the key whatever its size. With 3 dealers at n = 7, the f+1 = 3 dealers reconstruct the key from their own secrets. Same test, second half. [RAN] The committee is public, so it is also the bribery target. *(`Setup` now refuses dealer sets of f or fewer, and admits f+1 to 2f dealers only when the caller asks for that lower threshold.)*

**One corrupt dealer.**
- Trapdoor: no. A dealer that moves last in phase 2, sees every honest t and posts the contribution that would make the slot key one it knows is excluded and named, in both ways of dressing the false post. Test `rushing_dealer_cannot_plant_a_trapdoor`. [RAN]
- Norm *(now: the dealer is named and the pool abandoned, and the key norm is bounded by a test on the signed sum of all contributions; section at the top)*: a contribution longer than the proven bound is excluded and named, whether the dealer posts the true projection, a false one, or a false one with a matching public constant. Tests `oversized_contribution_is_excluded_and_blamed`, `committing_a_kernel_vector_of_a_guessed_projection_is_caught`, `shifting_t_in_the_kernel_of_a_stale_challenge_is_caught`. [RAN] The bound itself rests on a lemma used outside its stated range (§7 item 1).
- Choice after seeing others: a dealer cannot change its dealing after phase 1. Test `dealing_changed_after_commitment_is_rejected`. [RAN]
- **Residual bias, not closed:** a corrupt dealer that has seen the honest t values can still withdraw its own committed contribution (post nothing in phase 2, or fail to answer a complaint). It is then excluded, and the board shows it as absent, but absence is not transferable evidence. Each corrupt dealer therefore has one bit of influence: the key is the honest sum plus a subset of the corrupt contributions fixed in phase 1, at most 2^f candidates, each within the norm bound. [INFERRED] The exclusion path is exercised by `withheld_shares_must_be_opened_correctly_on_the_board` (variant 2). [RAN]

## 1. What I built

`crates/pqtr-tske/src/`:

| file | contents |
|---|---|
| `params.rs` | the one parameter set, `Setup` (roster, dealers, slots), the inflation bound, dealer sampling |
| `field.rs`, `ring.rs`, `shamir.rs` | Z_q, R_q = Z_q[X]/(X^256+1) with its transform and the transform's transpose, a share domain of roots of unity (dealing is one transform per coordinate), interpolation |
| `dkg.rs` | message types, the broadcast board, the projection, the fingerprint challenges and weights, and `Public`: the verdict every validator computes from the board (qualified set, public keys, faults) |
| `validator.rs` | one validator's side of generation: its dealing, the shares it received, its posts |
| `pool.rs` | `PoolPublic` (keys and release-verification data of one pool), `PublicKey`, `Directory` of pools by slot |
| `kem.rs` | encryption to a slot (FO-style KEM with re-encryption check, key-committing AEAD from `pqtr-core`), decryption, `key_valid` |
| `release.rs` | signed release bound to (pool, slot, block hash, certificate digest), public verification, combination, beacon |
| `bft.rs` | Tendermint-style nodes that release after their own decision, the message log, evidence types |
| `sim.rs` | runs generation among validator objects with an adversary that moves last in every phase |
| `tests*.rs` | 26 fast tests and 4 ignored measurements |
| `research/params.py`, `mutations.py` | parameter derivation; mutation runner; their saved outputs |

Also `crates/pqtr-core/src/sig.rs`: an ML-DSA-65 wrapper (fips204) shared with the other crates, at the coordinator's request.

Each validator is an object with its own signing key and state. In generation the adversary receives the board, including the honest posts of the current phase, and the private messages addressed to corrupt seats, and returns arbitrary typed messages (any field, any length, any subset). In consensus the test driver chooses every delivery and timeout and may log any message for a corrupt seat. Blame in generation is a pure function of the signed posts on the board (`Public`); blame at release and in consensus is an `Evidence` value with a `verify` that takes only public data.

## 2. Design decisions

### 2.1 Threshold: degree 2f, release at 2f+1, shares verified one by one

- Chosen: Shamir degree d = 2f. Any 2f shares are independent of the key; 2f+1 reconstruct.
- Reason: a linear generation has no multiplication of secrets, so the privacy of generation is the privacy of the sharing. Degree f would cap the collusion threshold at f+1 for no gain in generation cost. [INFERRED from L12 §4, which shows the cap comes from multiplications]
- Price, compared with degree f and Reed–Solomon decoding at radius f:
  - At degree 2f the 2f+1 honest shares carry no redundancy, so a wrong share can be neither located nor attributed from shares alone [READ L12 §2.1]. Each share must be checked against data fixed at generation. That costs phases 5–8 of generation (one 32-byte commitment per validator per pool, one polynomial of 2f+1 fingerprints per dealer per key) and a Merkle path in each release.
  - Release needs 2f+1 valid shares. With f validators silent, every honest validator's release is needed.
- Combination is therefore "verify each share, interpolate any 2f+1, check the key norm". There is no Reed–Solomon decoder in the crate.

### 2.2 Verification route

Phases (`dkg.rs` module comment): 1 Commit, 2 Deal, 3 Complain, 4 Answer, 5 ShareCommit, 6 Fingerprint, 7 FpComplain, 8 Reveal.

- **Per slot, a dealer shares** s and e (2·1024 coordinates), a projection mask y (256), a release mask mu (8) and a degree-test mask z (8): 2320 field elements per receiver per slot, each on its own degree-2f polynomial. e is shared at the same degree as s, as L12 §2.3 requires for opening anything linear in the shares.
- **Commitment.** One Merkle tree per slot over the receivers' salted share vectors; phase 1 posts a hash of the slot roots.
- **Norm.** *(Now one R per slot for every dealer, drawn after phase 4, posted against in phase 6, and tested on the signed sum: section at the top.)* v = R·(s, e) + y with R in {0, ±1}^(256×2048), accepted iff ‖v‖² ≤ 629146 [READ ENP24 §2.1, §4.2 Fig. 4, §6 Lemma 2]. R is derived from the dealer's own slot root, so the dealer can resample y until its proof passes (about 1.2% of slots need a retry [INFERRED, `params.out`]) and nobody can know R before the shares are committed.
- **Consistency.** Two polynomials over Z_q^8 per dealer per pool:
  - g(Y) = ⟨c, X(Y)⟩ + Z(Y) for a random functional c of every shared coordinate. A receiver checks its point. This is the degree test; the mask z keeps g(0) uniform.
  - w(Y) = the functional whose value at the secret is ⟨c_t, t⟩ + ⟨c_v, v⟩. A receiver checks its point; everyone checks w(0) against the posted (t, v). It needs no mask: w is determined by w(0) and the coalition's own points.
  - The challenge for c, c_t, c_v is a hash of every dealer's commitment, a beacon published after phase 1, and the dealer's posted (t, v). This is the fix for L21 P0-1: no checked value can be chosen after its challenge.
- **Public key.** t_slot = Σ over qualified dealers of t_i. It is never interpolated from validators' broadcasts, which is the L20 P0-1 hole.
- **Deviation from the L6 spec:** the spec publishes only the sum t (§3.1 step 5). I publish each t_i, because that lets every t_i be checked against the dealer's own committed shares with one polynomial. Cost: the key side rests on one honest dealer's instance (A, t_i) with its hint v_i, and not on the wider sum. `params.out` puts that at Core-SVP block size 496 (volume heuristic for the hint) or 454 (isotropic bound), against 500 for the ciphertext side. [RAN `params.py`; hand formulas]
- **Complaints.** A receiver with committed but wrong shares posts them: the Merkle paths tie them to the dealer's signed root, so the complaint is checkable by everyone and no signature on private messages is needed. A receiver with missing or uncommitted shares can prove nothing and says so; the dealer must open that receiver's shares on the board or is excluded. A complaint whose opening is uncommitted or correct turns on the complainer.
- **Release verification (L12 route F, adapted).** After the qualified set is fixed, every validator commits to its summed shares (leaf = hash of share and summed mask, per slot). Then the challenge rho is drawn, and each qualified dealer posts h_i(Y) = ⟨rho, S_i(Y)⟩ + M_i(Y) per slot. Psi = Σ h_i is public. A release carries the share and a Merkle path; the verifier computes the mask as Psi(x_j) − ⟨rho, share⟩ and checks the leaf. Soundness: the leaf was fixed before rho.
  - Difference from L12 §3.2: there the validators post their fingerprints and dealers open only on dispute. Here the dealers always post (L12's dispute path). That is simpler and always attributable; it costs (2f+1)·20 B per dealer per key on the board (§4).
  - A dealer whose h_i is missing, malformed or refuted is not removed (the keys are already fixed). Every validator opens its shares from that dealer, and h_i is rebuilt from 2f+1 openings that are committed and pass the degree test. This reveals that dealer's contribution, which is the adversary's own.

### 2.3 Dealing

- **Default: all validators deal.** At least n − f ≥ 2f+1 dealers are honest and every honest dealer is qualified, so no coalition of 2f contains every qualified dealer.
- **Capacity.** A contribution is proven to have norm at most 311.1 against 45.3 for an honest one (slack 6.87; the spec's 1.5 was a placeholder). q = 638977 carries 33 aligned corrupt contributions. `Setup::new` rejects rosters whose worst case exceeds that: all-validator dealing is admitted up to n = 100. [RAN `params.py`] *(First parameter set; now see the parameter change note at the top.)*
- **Committee dealing** (`sample_dealers`): at most 34 dealers at this q, at any n. *(Superseded: a committee must have more than f seats, which fits only up to n = 108, and its threshold is its size less one. Audit section at the top.)* Trade-off, stated plainly: the collusion threshold drops to the committee's qualified size; a public committee is a bribery target; with a corrupt fraction of 1/3 the committee has no honest member with probability 2^-54.8 at n = 2000. [RAN `params.py`]
- **Beacon signs (O3): analysed, not built.** *(Built since, with a test on the signed sum in place of a tail bound: section at the top.)* Random ±1 signs replace the aligned term c·γ by τ·√c·γ, where τ is the tail factor of the sign sum. That is smaller only when c > τ²: more than 57 corrupt dealers at a one-shot failure probability of 2^-40, more than 179 at 2^-128. At capacity 33 it does nothing. [INFERRED; `params.out` last line]
- **Batching.** Slots are generated in pools. Signatures, g and w are per dealer per pool; the share commitment is per validator per pool. The norm proof is per slot and cannot be batched across slots: one projection over K slots proves only the total norm, so a dealer could put √K times the bound into one slot. The spec's "the shortness proofs can be batched across the slots of an epoch" (§3.1) is wrong for the ℓ2 proof. [INFERRED]

### 2.4 Release timing and evidence

- A node sends its share of (height, outcome) only inside `Node::decide`, after it holds the block and a quorum certificate, and the release names the block hash and certificate digest [READ L19 §2.1, §6 item 1; L12 §1.3 V6]. A precommit carries nothing.
- At the same moment the node destroys its shares of the height's other outcomes (spec O8).
- A slot with outcome `OUTCOME_ANY` is released when its height decides anything. Its key gives the beacon (`release::beacon`).
- Evidence (`bft::Evidence`), each with a public `verify` [READ L19 §6 item 3]:
  - `LosingRelease`: a signed release whose slot the decided block of that height does not realise, or that names a block other than the decided one. The signature alone suffices; the share need not be valid.
  - `EarlyRelease`: a signed release whose digest is carried by a decided block at or below the slot's own height.
  - `BadRelease`: a signed release whose share fails verification against the generation commitments.
  - `DoubleVote`.
- Riding on a vote with a (round, digest) binding (L19 §2.1) is not built. Slot keys are named by (height, outcome), for which L19 says to release after local decision.

## 3. Parameters

All numbers are those of the first parameter set, from `research/params.py` as it then was; q, the projection mask and the four constants that follow have changed since (note at the top). [RAN] The script reproduces Kyber-768's primal block size (624 against a published 625) as a check of the formula.

| | value | reason |
|---|---|---|
| ring | N = 256, k = 4 | spec §7 |
| q | 638977 = 39·2^14 + 1 (19.29 bits) | smallest prime ≡ 1 mod 4096 that carries 33 aligned contributions at slack 6.87 with v at 5 bits; the spec's 151553 assumed slack 1.5 |
| dealer secret, sender coins | centered binomial, σ = 1 | spec §7 row 3 |
| projection | 256 rows, mask σ_y = 32, accept ‖v‖² ≤ 1.2·E | ENP24 §6; σ_y chosen so each hint halves the variance along its row |
| proven contribution norm | 311.1 = 2·793.2/√26 | ENP24 Lemma 2 constant |
| key norm capacity | 10867 | τ(2^-128) = 13.78, condition (C) of the spec with the joint norm of (s, e) |
| fingerprints | 8 elements of Z_q | q^-8 < 2^-154 per attempt |
| ciphertext | 2720 B KEM part (u at 20 bits, v at 5), +48 B AEAD, +40 B slot | measured 2808 B for an empty message [RAN] |
| release | 2560 B share + path, + 3309 B signature if not carried in a signed vote | measured 2667–2731 B [RAN] |
| Core-SVP, hand formula | ciphertext side 500 (146 classical / 132 quantum bits); key side 496 or 454 as above | must be rerun |

**To rerun with the lattice estimator before any use:** [INFERRED] *(The first and third items have now been run, for both parameter sets: note at the top. The second and fourth have not.)*
- MLWE with n = 1024, q = 638977, secret and error σ = 1, with 1024 samples (one dealer's key) and with 1280 (ciphertext), including dual and hybrid attacks, with the binomial distributions.
- The same key instance with 256 approximate hints of noise σ_y = 32 on (s, e) (an LWE-with-hints estimate).
- MSIS at norm 2·10711 in the q-ary lattice of dimension 2048 (2.45 times the Gaussian heuristic): `key_valid` does not make the key unique by counting (about 2^2638 short pairs are expected to exist), so uniqueness of a released key is computational.
- Condition (C) with the exact distributions instead of the sub-Gaussian bound.

## 4. Measurements

*(Sizes and times after the change to signs: section at the top, §6.)*

Honest executions, one process, 12 cores. Commands: `cargo test --release -p pqtr-tske measure_n16 -- --ignored --nocapture` and likewise `measure_n100` (two tests), `measure_n2000` (run once). Outputs: `research/measure-n16.out`, `measure-n100.out`, `measure-n2000.out`. [RAN]

*(The n = 2000 column is a configuration the crate now refuses, with no honest dealer guaranteed; its test is removed. The n = 100 committee column has a collusion threshold of 33, not 66.)*

| | n = 16 | n = 100 | n = 100 | n = 2000 |
|---|---|---|---|---|
| dealers | 16 (all) | 100 (all) | 34 | 34 |
| slots in the pool | 4 | 2 | 2 | 1 |
| generation, whole network, wall | 0.5 s | 1.5 s | 0.6 s | 2.6 s |
| a dealer sends privately, per key | 95.5 kB | 606.5 kB | 606.5 kB | 12,394 kB |
| a dealer posts, per key | 5.77 kB | 10.61 kB | 10.61 kB | 92.9 kB |
| average sent per validator, per key | 102.1 kB | 618.8 kB | 211.5 kB | 215.6 kB |
| a validator receives privately, per key | 95.5 kB | 606.5 kB | 206.2 kB | 210.7 kB |
| a validator reads from the board, per key | 105.6 kB | 1,228 kB | 527.9 kB | 9,846 kB |
| release share | 2731 B | 2699 B | 2699 B | 2667 B |
| verify one release | 0.12 ms | 0.12 ms | 0.12 ms | 0.14 ms |
| verify all and combine | < 0.01 s | 0.01 s | 0.01 s | 0.26 s |

What the board figures contain: [INFERRED from the encodings in `dkg.rs`; the totals are RAN]
- Per dealer per key: t 2560 B, v 352 B, slot root 32 B, release fingerprint (2f+1)·20 B (220 B, 1340 B, 26,660 B at n = 16, 100, 2000).
- Per dealer per pool: g and w, 2·(2f+1)·20 B; three signatures of 3309 B.
- Per validator per pool: a 32 B share commitment and its signature.
- The measured pools are small, so the per-pool parts weigh heavily. At n = 2000, 6,688 kB of the 9,846 kB is the 2000 share-commitment signatures. In a large pool the board per key tends to 34 × 29.6 kB ≈ 1.0 MB, of which 0.9 MB is release fingerprints. L12's optimistic variant (validators post 20 B each, dealers open on dispute) would bring that to about 40 kB; it is not built.
- A private share vector is 5800 B per key per receiver, 2.3 times a key share, because e, y and the masks are shared too.

Against the spec's O1: its lower bound of n² key shares is 21 MB per slot at n = 100. This protocol sends 60.7 MB privately per slot with all 100 dealing, 20.6 MB with 34. [RAN]

Decryption at the worst key norm: a key of norm 10457 (67 honest contributions plus 33 aligned ones of norm 317 each) decrypted 300 ciphertexts; the largest decoding noise over 76,800 coefficients was 0.329 of q/4. Test `decryption_survives_a_key_at_the_inflation_bound`. [RAN] That is consistent with a 2^-128 budget at 13.78 standard deviations, and is not evidence for it. *(First parameter set; now see the parameter change note at the top.)*

## 5. Tests and mutations

`cargo test --release -p pqtr-tske`: 26 passed, 4 ignored. [RAN]

`python3 -I crates/pqtr-tske/research/mutations.py` removes one mechanism at a time, runs the named tests, and restores the file. Output: `research/mutations.out`. **25 of 25 mutations made at least one test fail.** [RAN]

| mechanism removed | file | tests that failed |
|---|---|---|
| projection norm bound not checked | `dkg.rs` | `oversized_contribution_is_excluded_and_blamed` |
| public constant of w not checked against (t, v) | `dkg.rs` | `oversized_…`, `rushing_dealer_cannot_plant_a_trapdoor`, `shifting_t_in_the_kernel_of_a_stale_challenge_is_caught` |
| receivers do not check their point of w | `dkg.rs` | `oversized_…`, `rushing_dealer_…` |
| degree test g not checked | `dkg.rs` | `wrong_or_missing_release_fingerprints_are_rebuilt` |
| fingerprint challenge does not depend on the posted (t, v) | `dkg.rs` | `shifting_t_…` |
| projection does not depend on the committed shares | `dkg.rs` | `committing_a_kernel_vector_of_a_guessed_projection_is_caught` |
| phase-2 post not checked against the phase-1 commitment | `dkg.rs` | `dealing_changed_after_commitment_is_rejected` |
| a complaint with any committed opening convicts the dealer | `dkg.rs` | `false_complaints_blame_the_complainer`, `honest_validators_are_never_blamed_under_random_misbehaviour` |
| an answer to a missing-share complaint is accepted unchecked | `dkg.rs` | `withheld_shares_must_be_opened_correctly_on_the_board`, `honest_validators_are_never_blamed_…` |
| openings not checked against the dealer's Merkle roots | `dkg.rs` | `false_complaints_blame_the_complainer` |
| release challenge fixed before the share commitments | `dkg.rs` | `a_share_committed_against_a_guessed_release_challenge_is_rejected` |
| a refuted release fingerprint is not rebuilt | `dkg.rs` | `wrong_or_missing_release_fingerprints_are_rebuilt` |
| board admits posts without a valid signature | `dkg.rs` | `board_admits_one_signed_post_per_seat_and_phase` |
| release share not checked against the share commitment | `release.rs` | `corrupt_release_shares_are_rejected_and_attributed` |
| release signature not checked | `release.rs` | `corrupt_release_shares_…` |
| shares dealt at degree f instead of 2f | `params.rs` | `pooled_view_…`, `collusion_threshold_…` |
| release fingerprint not masked | `validator.rs` | `pooled_view_…` |
| degree test not masked | `dkg.rs` | `pooled_view_…` |
| share released with the precommit instead of after the decision | `bft.rs` | `a_precommitted_block_that_loses_stays_sealed` |
| shares of losing outcomes not erased at decision | `bft.rs` | `a_precommitted_block_…` |
| a certificate needs only one precommit | `bft.rs` | `a_certificate_below_quorum_releases_nothing` |
| LosingRelease accepts a release of the decided outcome | `bft.rs` | `losing_and_early_releases_are_evidence_and_honest_releases_are_not` |
| EarlyRelease accepts a release carried one height later | `bft.rs` | `random_byzantine_schedules_never_open_a_losing_slot` |
| decryption skips the re-encryption check | `kem.rs` | `honest_generation_release_and_decryption` |
| a locked node prevotes any fresh proposal | `bft.rs` | `a_precommitted_block_…` |

What the table does not show: [RAN, same output]
- The random-misbehaviour test did **not** fail when the degree test or the Merkle check was removed; the targeted tests did. Its 24 seeds are a smoke test, not coverage.
- The last row is killed because the scripted schedule's premise breaks, not because a safety violation was found. The random-schedule test did not catch it.
- The mutations for predictable challenges are killed by adversaries written for exactly that weakness: each computes the challenge the mutated protocol would use. They show the mechanism is necessary; they do not bound an adversary who grinds.

The four requirements of the brief:
- *t−1 colluders' pooled views independent of the key*: `pooled_view_…` (§0).
- *A corrupt dealer cannot plant a trapdoor or bias the key past the inflation bound*: `rushing_dealer_…`, `oversized_…`, the two predicted-challenge tests, `dealing_changed_…`. Every adversarial run also passes through `assert_honest_outcome` (`tests.rs`), which checks the reconstructed key norm against `inflation_bound`.
- *An honest validator is never blamed*: `assert_honest_outcome` checks that every blamed, excluded or rebuilt seat is corrupt and that every honest release verifies, in the nine adversarial generation tests that run to a pool; `assert_evidence_names_only` does the same for consensus evidence; `losing_and_early_…` tries every honest release against every decided block under both release rules.
- *Losing outcomes stay sealed*: `a_precommitted_block_that_loses_stays_sealed` replays the four-round execution of L12 §1.3 against the real nodes: 2f honest validators precommit v, v′ is decided, no share of v's slot is sent, none is left, and the adversary holds 2 of the 5 it needs. `random_byzantine_schedules_never_open_a_losing_slot` checks the same over 12 random schedules of two heights.

## 6. Consensus harness

- Vote rules follow arXiv:1807.04938, Algorithm 1, lines 11–67; the comments in `bft.rs` give the line numbers. [READ the algorithm listing, fetched from arXiv]
- Two things the first version got wrong and the random-schedule test found: [RAN]
  - A node that kept only the first vote per seat could be locked on a value whose 2f+1 prevotes no other node counted, after a corrupt seat signed two values. Nodes now count a seat for every value it signed, as the algorithm's message sets do, and record the pair as evidence.
  - Messages for a height a node had not reached were dropped. They are now kept.
- Quorum is n − f, not 2f+1: at n = 3f+2 two sets of 2f+1 share only f seats. [INFERRED]

## 7. What is unproven

1. **The norm proof at this modulus.** *(Closed since: the lemma in the section at the top is proved for q ≥ 40 times the bound, with no condition on the dimension.)* *(Numbers of the first parameter set; the new ones are in the note at the top.)* ENP24 Lemma 2 is stated for bounds b ≤ q/(82n), which for 2048 coordinates and b = 311 needs q ≥ 2^24.6. Here q = 2^19.3. [READ ENP24 §6 Lemma 2; RAN `params.py`] My argument for why detection still holds: [INFERRED, not a proof]
   - If some coordinate exceeds 2·793 in absolute value, each row lands within 793 of zero with probability at most 1/2, independently, by conditioning on the other entries of the row: 2^-256.
   - Otherwise, if ‖x‖₁ < q/2 − 793 there is no wrap-around and the integer lemma applies.
   - Otherwise x has at least about 200 coordinates and norm above 7000, and I only sketch that each row then lands in the window with probability below 1/2 (an anti-concentration bound with explicit constants is missing).
   - `wraparound_vectors_fail_the_projection` checks five wrap-around shapes over 200 projections each. That is a sanity check.
   - The conservative alternatives are q ≥ 2^24.6, which needs a larger module rank and ciphertext that I did not size, or one projection per ring element (8 times the projection and mask traffic, and q ≥ 41·256·110 ≈ 2^20.1 by the same arithmetic).
2. **Hint leakage.** Each honest dealer publishes 256 noisy linear functions of (s_i, e_i). ENP24's reduction needs Gaussian secrets above smoothing; I use a centered binomial of σ = 1. The isotropic bound gives width 0.59 and block size 454; a volume heuristic gives 496. Neither is a proof for these distributions. [INFERRED] *(First parameter set; now see the parameter change note at the top.)*
3. **No security reduction is written.** Not for slot secrecy with this generation protocol, not for the simulation of the eight phases, not for adaptive corruption, not in the QROM. The Fiat–Shamir challenges are argued per attempt (2^-128 for the projection under item 1, q^-8 for fingerprints) with no grinding analysis beyond that.
4. **The residual bias of §0.** Closing it needs the shares to be delivered, encrypted, in phase 1, so that a withdrawn contribution can be reconstructed.
5. **Correctness** uses the sub-Gaussian bound of the spec. I argue but do not prove that the worst-case δ matters less here than in the spec's P8: nothing is decrypted before the key is public, so a decryption failure can leak nothing about a key that is still secret. [INFERRED]
6. **Synchrony.** *(Also a secrecy condition for the private openings: audit section at the top, P2-2.)* Generation assumes every honest post reaches the board in its phase. An honest dealer whose post is missing would be excluded, and if its phase-6 post is missing its contribution would be rebuilt in public.
7. **Consensus.** The nodes are tested, not proved. Vote storage per equivocating seat is unbounded. Liveness is exercised only by the random-schedule test.
8. **Griefing costs** are not bounded in the code: f corrupt receivers can make every honest dealer open f share vectors on the board (about 6 kB each per key).
9. **Uniqueness of the released key** is computational (§3).

## 8. What I did not do

- No lattice-estimator run; no Sage. *(Done since: note at the top.)*
- No optimistic release-fingerprint path; no beacon signs; no cover-free extension (spec §3.5); no stock ML-KEM compatibility (O3); no compression of u.
- No resharing to a new validator set, no weighted stake, no proactive refresh.
- No encryption of private messages: the harness delivers them point to point and treats the channel as confidential and authenticated.
- No wire decoders. Messages are typed values; the encoders exist for signing and for byte counts, and every received value is shape-checked before use.
- No n = 2000 run with all validators dealing: the parameter set does not admit it (the worst-case norm would be 209,185 against a capacity of 10,867).
- No release riding on a vote; no HotStuff-family or Alpenglow rules.
- No constant-time review. Dealer secrets and received shares are zeroised on drop; nothing else was checked.
- No integration with `pqtr-mpc` or `pqtr-c1`.
- Coordination: the edits to `crates/pqtr-core/Cargo.toml` and `src/lib.rs` (one added line each) were made without the file lock I meant to hold. The lock command failed on a shell quoting error and I noticed only afterwards. I checked the diffs; nothing else had changed in those files. The `Cargo.lock` lock for the first build was held.

## 9. What I did not read

- ENP24: I read §2, §4.1–4.3, §5.1 with Fig. 5, and §6 (Lemmas 2–4 and the slack and leakage paragraphs). Not the proofs in the appendices, not §5.2–5.3, not Theorems 4–7 beyond their statements.
- The source of Lemma 2 (Nguyen's thesis, LNP22). The constants are taken from ENP24's statement.
- eprint 2026/1585, 2023/623, 2023/404 and the other papers the spec cites.
- The spec's scripts (`inst*.py`, `est.py`). My estimator is written from the standard formula.
- The existing `pqtr-mpc` and `pqtr-c1` crates, beyond their manifests and one grep for a signature scheme.
- arXiv:1807.04938 beyond Algorithm 1 and the paragraph after it.

I read the L6 spec, L12, L19, and the L20 and L21 audits in full.

## 10. Reproduce

```
cargo test --release -p pqtr-tske --lib -- --skip measure
cargo test --release -p pqtr-tske --lib measure_n -- --ignored --nocapture --test-threads=1
cargo test --release -p pqtr-tske --lib tests_measure::measure_seat_n2000 -- --exact --ignored --nocapture
python3 -I crates/pqtr-tske/research/lemma.py
python3 -I crates/pqtr-tske/research/params.py
python3 -I crates/pqtr-tske/research/mutations.py
```
