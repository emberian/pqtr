# pqtr-bft

One consensus harness for the workspace: Tendermint as Algorithm 1 of Buchman, Kwon and Milosevic
(arXiv 1807.04938) prints it, on a chain that carries what the other crates' protocols need, over
a network whose schedule belongs to the test.

| Module | What it is |
|---|---|
| `machine` | One height: a guard and a body per `upon` rule, over a log of received messages |
| `roster` | Voting powers, F, the quorum, threshold rules of relying parties |
| `msg` | Proposals, votes, RATIFY, blocks, commits, certificates, receipts |
| `chain` | The decided chain: its digest, the record of votes, epochs, the validity of a block |
| `node` | A validator: signatures, many heights, durable state, RATIFY; the `App` trait of a protocol |
| `net` | The interface to a transport and storage; `step` drives a node through it |
| `sim` | The simulated network, which implements `net::Network` |
| `script` | Schedules as text files; the format is in the module comment, the files in `fixtures/` |
| `evidence`, `follow` | Proof of misbehaviour; following an instance from outside along its hand-offs |

## The state machine

`Machine::receive_*` only logs. `Machine::enabled` lists the rules whose guards hold, `fire` runs
one. No order is fixed in the machine. `Node` runs rules until none is enabled, taking the first
unless `set_pick` says otherwise, and returns the rules it applied in order (`Out::rules`).

Quorums are of voting power: "2f + 1" is total − F and "f + 1" is more than F, for any
total ≥ 3F + 1. Every seat proposes in turn, whatever its power.

`LockRule` selects Algorithm 1, CometBFT up to v0.38 (a locked validator prevotes its locked block;
a later quorum of prevotes for nil or another block unlocks) or CometBFT v1 (Algorithm 1's lock
rules). Both CometBFT modes skip rounds on a quorum instead of F + 1.

The step function in the terms of the model (`Tendermint_Alg1.thy`, `astep`):

| Model event | Here |
|---|---|
| `AStart p gv` | `Rule::Start`; gv is `App::items` |
| `ADeliverProposal`, `ADeliverPrevote`, `ADeliverPrecommit` | `receive_proposal`, `receive_vote` |
| `ARule22 p v` ... `ARule55 p r gv` | `Rule::L22 { id }` ... `Rule::L55 { round }` |
| `ATimeoutPropose p r`, and so on | `Rule::Timeout { timer, round }` |
| `l_round`, `l_step`, `l_lockedV/R`, `l_validV/R`, `l_decision`, `l_timers`, `l_once` | the fields of `Control` |
| `l_props`, `l_pv`, `l_pc` | `Log::all_proposals`, `Log::votes` |
| `CUnlock p vr x` (`CometBFT_Model.thy`) | `Rule::Unlock { round, to }` |

`Limits::NONE` lifts the bounds on the log, which the model does not have.

**Where a node departs from the printed algorithm.**

1. It waits up to `Waits::commit` for the RATIFYs of a decided height before it starts the next
   (line 54), so that its block can record them. `None` starts at once.
2. It bounds what it keeps: a window of rounds, two values per seat, round and kind, four
   proposals per round that nobody has voted for. Two additions keep liveness: a proposal that
   proposes a value again carries the prevotes that justify it, and a node that is behind decides
   on a `Commit` (a block and its precommits).

**Which votes a certificate counts.** Those that belong to it, once per seat. A vote for another
round or value, a repeated seat or a bad signature is passed over and does not void the quorum
beside it (`Subject::quorum`). The algorithm waits for 2f + 1 votes among everything received, and
so does the model's `Decide`; refusing the whole list would let one stray vote from whoever
assembled it block a decision. A list of more than four entries per seat is refused unread.

## What a protocol gets

- **A root and data in two designated votes**: the precommit of a round and the RATIFY of a
  height, both signed as `pqtr_core::auth` statements (`Slot::number` is the statement's round).
  Prevotes carry nothing.
- **Every vote on record.** A block records all prevotes, precommits and RATIFYs of the last `late`
  heights that its maker holds and that are not on record yet; a vote that misses one block goes
  into a later one. The first on record stands.
- **One round per height.** `App::decided` reads the record of the new block, `App::ratify` returns
  the root for what is sent in answer. A root in the precommit would take two heights: the precommit
  of h + 1 is signed before the block that records height h is decided. A protocol that needs time
  returns `None` and calls `Node::provide` later.
- **RATIFY**, signed once per height after the decision: epoch, height, closing digest of the epoch
  before, digest of the chain. κ of them are a `Certificate`; with a path, a `Receipt`.
- **Epochs**: rosters by first height; the last block of an epoch must carry the hand-off.
- **Durable state before anything is sent**: `net::carry_out` stores first.
- **Evidence**: two votes of one round, two RATIFYs of one height or of one epoch with two closing
  digests, two certificates on conflicting chains, two hand-offs of one epoch. Precommits of one
  validator for two blocks in two rounds are no evidence.

## What is real and what is simulated

Real: ML-DSA-65 on every message, the checks a validator makes on each, the chain digest and its
paths, recovery from the stored state.

Simulated: the network and its clock, storage (a value in memory), and all members run in one
process. The simulator's rosters remember which signatures were found good (`Roster::remembering`)
so that n nodes check each signature once.

The byte form of messages is `codec`, and `Msg::wire_len` is its length exactly. Not here: an aggregate
proof in place of a list of signatures, collectors, weighted rotation of proposers, fork recovery,
a choice of the next roster by the chain itself (rosters are in `Config`), and rate limits against
peers that send garbage.

One key signs for one instance. The authentication layer's evidence for two roots in one round does
not look at the instance, so a validator that used its key in two would be convicted by it.

## Tests

```sh
cargo test --release -p pqtr-bft
python3 -I crates/pqtr-bft/research/mutate.py
```

- `tests/rules.rs`: every rule at the edge of its condition.
- `tests/explore.rs`: every schedule of two rounds at n = 4 with one corrupt seat, for each lock rule
  and each place of the corrupt seat's lead (three minutes, nine searches side by side), and random
  walks of nine rounds.
- `tests/schedules.rs`: the named executions; random schedules with adaptive corruption, partitions
  and equivocation, followed by a synchronous network that must make progress; restarts; flooding.
- `tests/record.rs`: the record, invalid blocks, evidence, hand-offs, followers, release shares on
  locked votes.

The mutation list drops or weakens one condition at a time. It leaves the exhaustive search out.

## Moving the other harnesses here

### pqtr-tske

`tests_bft`, `tests_audit`, `tests_roundkey` and pqtr-conformance's `tests/tm` drive
`pqtr_tske::bft::{Node, Net}`; `tests_release` uses its `Chain` and `Evidence`.

| Now | Then |
|---|---|
| `Chain { chain_id, roster }`, `quorum`, `proposer` | `Config`, `Roster`, `Powers`. The slot's `chain_id: u64` maps to the 32-byte instance by a hash |
| `Block.outcome`, `Block.carried` | two items of the block, encoded by the application; `App::valid` checks them |
| `Vote::layer`, `Node::layer_for` | `Extension::data`, returned by `App::precommit` when it is given a block |
| `Binding` (chain, height, round, seat, block) | the same, from `App::precommit`'s arguments |
| the release in `Node::decide`; `Msg::Release` | `App::decided` erases the losing shares; `App::ratify` returns the winning one (rule a), or `App::certified` sends it after a certificate |
| `open_cert(chain, keys, pools, block, cert)` | the same function over `Decided::commit`, called in `App::decided` |
| `Evidence::DoubleVote` | `evidence::Evidence::DoubleVote` |
| `WrongLayer`, `LosingRelease`, `EarlyRelease`, `BadRelease` | stay in pqtr-tske, over `Vote`, `Ratify` and `Decided`. A release that rides in a RATIFY names its block by the digest, so `LosingRelease` becomes a RATIFY for another chain |
| `Net::{start, inject, deliver, deliver_where, flood}` | the same names on `Sim` |
| `Net::timeout(seat, Timeout)` | `Sim::timeout(member, (height, timer, round))` |
| `six_rounds` in `tests_roundkey` | `fixtures/six_rounds_n7.txt`, played with the pool's `App` |

Steps: write `struct Release { books, pools, round_book, .. }` with `impl App`, taking the bodies of
`add_pool`, `layer_for` and the second half of `decide`; port the tests; move the conformance
binding to `Machine`; delete `bft.rs` except the four evidence kinds. This removes the unbounded
maps, the recursion in `decide` and the first-proposal rule that the input audit and the
cross-check found. The digest of a layer must fit any limbs it is given: `Layer::encode` runs on
unverified input there.

### pqtr-mpc

`guard`, `tests`, `tests_packed` and pqtr-conformance use `ValidatorRoster`, `ValidatorSigner`,
`CommitVote`, `CommitCertificate`, `SignedReleaseVote` and three kinds of evidence; `BftHarness` runs a
key generation and then makes certificates by hand.

| Now | Then |
|---|---|
| `ValidatorRoster`, `ValidatorSigner`, `generate_deterministic` | `Roster`, `sig::SigningKey`, `sim::Members` |
| `CommitVote`, `CommitCertificate::verify` | `Vote`, `Commit::settle`; for outsiders `Certificate` |
| `ReleaseGuard::admit` on a certificate | the same record, written in `App::decided` before `App::ratify` returns the share |
| `SignedReleaseVote` | the RATIFY, with the share in `Extension::data`; `parse_verified_share` reads it from there |
| `CommitEquivocationEvidence` | `Evidence::DoubleVote` |
| `ForkEquivocationEvidence` | `Evidence::Fork` |
| `InvalidShareEvidence` | stays, over RATIFYs |
| `BftHarness::finalize_outcome` | a `Sim` of `App`s that hold the shares, run for one height |
| `BftHarness::simulate_equivocating_fork` | more than F corrupt members in a `Sim`, or two chains built as in `tests/record.rs` |
| the posts of key generation in `protocol.rs` (its own `Net`) | roots in RATIFYs, as `research/bitslot-keygen/src/wire.rs` does it |

Steps: replace the vote and certificate types first (only `guard.rs` and tests see them), then
`BftHarness`, and the key generation's `Net` last, since it also changes who is counted silent.

### pqtr-c1

`consensus.rs` is a third implementation of Algorithm 1. Its votes carry an extension that the vote
signature does not cover; here the signature covers it. The rest maps as for pqtr-tske.
