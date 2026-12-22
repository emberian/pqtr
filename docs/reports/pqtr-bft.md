# pqtr-bft: one consensus harness

2026-12-22. Tags: `[RAN]` output of a command run in this lane, `[READ]` read at the place named, `[INFERRED]` reasoning. What the crate is, what is simulated and how to run it are in `crates/pqtr-bft/README.md`; so are the migration plans for pqtr-tske, pqtr-mpc and pqtr-c1.

## What was built

- **Algorithm 1**, one guard and one body per `upon` rule, over received messages that are only logged; voting powers; many heights; the lock rules of CometBFT up to v0.38 and of v1 on request `[READ arXiv 1807.04938's rules through the consensus-release cross-check and Tendermint_Model.thy; CometBFT v0.38.x consensus/state.go]`. The two deviations the cross-check found in pqtr-tske are absent: every proposal of a round is kept, and the round skip counts proposers.
- **The record**: every vote and RATIFY of the last heights goes into blocks, late ones too.
- **RATIFY, certificates, receipts, epochs with hand-offs and closing digests, a follower** under rules (V1) and (V2), after core v3 §1 and the atomic-commit paper.
- **Evidence** of four kinds.
- **A network trait** that the simulator implements, for a real transport to implement as well.
- **Schedules as text files.** `research/bitslot-keygen` runs on the harness.

## Findings

1. **A root in the precommit costs two heights a round; in the RATIFY it costs one.** `[RAN a_protocol_round_takes_one_height for RATIFY; INFERRED for the precommit]` The precommit of h + 1 is signed before the block that records height h is decided. `docs/authentication-layer.md` said one height for both.
2. **A cap on stored votes breaks liveness unless proposals carry their justification.** A corrupt seat signs two junk values to one validator and a third, which completes a quorum, to the others. The first validator then never sees that quorum and cannot follow a proposal that cites it. Proposals that propose a value again carry the prevotes `[RAN a_full_seat_does_not_hide_a_quorum, and the mutation that ignores them]`.
3. **The six-round execution runs under CometBFT's older lock rule too**, at n = 7: all five honest validators precommit u, at most f in one round, and w is decided `[RAN six_rounds_comet]`. The cross-check had argued this and not checked it.
4. **More than f honest locks can still lose after a later corruption** `[RAN late_corruption]`, the cross-check's P1-1. The adversary must take the validator before it leads a round, or it proposes its own valid value.
5. **A root reaches a validator twice**, in the RATIFY and in the block that records it: 64 bytes and not 32 `[RAN]`.
6. **Recording every vote in full makes blocks half of the traffic.** At n = 100 a height costs a validator 1.95 MB: 0.96 MB of blocks, 0.67 MB of votes, 0.32 MB of RATIFYs `[RAN bitslot_measure]`. The authentication note counted 331 kB, for one list of votes.
7. **Certificates count the votes that belong and pass over the rest**, as the model's `Decide` does (D1 of `docs/CONFORMANCE.md`). pqtr-tske and pqtr-mpc refuse the whole list.

## Tests

`[RAN cargo test --release -p pqtr-bft]` 53 tests pass, and two of the codec another lane is adding.

| File | Tests | What |
|---|---:|---|
| `rules.rs` | 14 | every rule at the edge of its condition, powers, the bounds of the log |
| `explore.rs` | 10 | every schedule of two rounds, n = 4, one corrupt seat, two values: nine searches of 0.6 to 4.1 million states, 20.6 million together; 4,500 random walks of nine rounds, 345 of which lock both values |
| `schedules.rs` | 17 | seven named executions; 132 random schedules (n = 4 under each lock rule, n = 7) with adaptive corruption, partitions, equivocation and random rule order, each of which must progress after stabilisation; restarts; flooding; catching up |
| `record.rs` | 12 | the record, twenty kinds of invalid block, evidence, followers, roster changes, release shares in the six rounds |

Agreement, the locking property (more than f members honest now have precommitted (r, v), so every decision so far is v) and a quorum behind every lock hold in every state searched, for all three lock rules.

`[RAN crates/pqtr-bft/research/mutate.py]` 118 of 118 weakened or dropped conditions fail a test, without the exhaustive search. The first complete run killed 109. The nine survivors were gaps in the tests, among them rules firing before a height starts, a commit accepted unchecked, and a second restart that forgets votes; each has a test now.

`[RAN research/bitslot-keygen]` 28 tests pass on the new harness; its own list kills 57 of 57.

## Bit-slot key generation on the harness

One session, n = 100, 96 keys: **20,510 bytes per key** with both copies of each root, 20,213 by round 3's count, on a chain that decides its heights anyway. The 16 heights themselves cost 31.2 MB per validator. Table in `research/bitslot-keygen/REPORT.md`, round 4.

## What is not done

- No byte encoding of messages; the transport lane needs one.
- The exhaustive search covers two rounds of one height with two values. Longer runs are sampled: random walks of nine rounds, and seeded schedules through whole nodes. The search relies on the argument in `tests/explore.rs` that reading all sent messages covers every order of delivery.
- No aggregate proof or collector, no fork recovery, no roster chosen on chain.
- The binding to `astep` of `Tendermint_Alg1.thy` is a table, not a test. It is the conformance crate's next step.
- pqtr-tske, pqtr-mpc and pqtr-c1 have not moved.
