# pqtr-tske

## What it is

Threshold encryption to a slot, that is, to a (round, outcome) pair of a chain. Each enumerated
slot has its own Module-LWE key pair. The validators generate it together, a sender encrypts to
it, and after the block that realises the slot is decided any `2f + 1` validators open it, each
with the share its RATIFY of that height carries. Consensus is `pqtr-bft`; release is its
application. There are `n` validators, at most `f = floor((n - 1) / 3)` Byzantine.
This is not ML-KEM: senders use the encryption in `src/kem.rs`.

Generation has eight phases on a board, plus three more for each further pass. Each phase is one
height of the chain: a post is a broadcast leaf of its seat's transcript of the round
(`pqtr_core::auth`), the root goes into the seat's RATIFY, and the board reads the post when it
opens under the statement the next block records. Posts carry no signature of their own.

1. Dealers commit to their dealings; 2. they send each validator its shares privately and post a
   degree test; 3. and 4. complaints and public answers, after which the set of dealers is fixed.
5. Validators commit to their key shares under 128 candidate sign vectors, and dealers commit to
   what they will post next.
6. Each dealer destroys its dealing and posts its part `t` of the public key with a noisy
   projection of its secret; 7. and 8. complaints, and public rebuilding of a dealer whose post is
   missing or wrong.

A slot's key is the sum of the dealers' parts under the first sign vector for which the summed
projection is short. That bounds the key's norm whatever the corrupt dealers contributed. A
dealer whose own projection is too long is named, taken out of the key, and another pass runs; a
pool has two passes by default and is lost if every pass names a dealer.

What comes out: a pool of public keys with the data that makes each release share checkable
alone (`PoolPublic`), and one share per slot for each validator (`ShareBook`).

A validator may also put its share inside its locked precommit, sealed under a key of that round
(`src/roundkey.rs`). A commit with `2f + 1` valid layers then opens the slot by itself, and the
validator releases nothing in its RATIFY.

Source files:

- `src/params.rs`: the one parameter set, and `Setup`, which refuses rosters, dealer sets and pass
  counts outside it.
- `src/dkg.rs`: messages, the board (posts admitted under their seats' statements), and the
  public verdict on each phase.
- `src/validator.rs`: one validator's side of generation, and what it erases when.
- `src/pool.rs`: the public result. `src/release.rs`: the share a validator hands out, share
  verification, combination, beacons from released keys.
- `src/kem.rs`: encryption to a slot, with re-encryption check and authenticated body.
- `src/app.rs`: release as the `pqtr_bft::node::App` of a validator (`Releaser`): the outcome
  item of a block, the layer of a locked precommit, the shares of a RATIFY, keys read off the
  chain's record. `src/evidence.rs`: what convicts a seat of breaking a release rule.
- `src/roundkey.rs`: the per-round key layer.
- `src/field.rs`, `src/ring.rs`, `src/shamir.rs`: arithmetic modulo 737281, on `pqtr-arith`.
- `src/sim.rs`: runs generation among validator objects against an adversary, on a chain of
  `pqtr-bft` nodes (`OnChain`), one phase per height.

## What it backs

- Paper: `papers/tske`; the round-key layer is in `papers/consensus-release`.
- Reports: `docs/reports/pqtr-tske.md` (its first section is the latest),
  `docs/reports/pqtr-roundkey.md`, and the design note `docs/tske-composable-generation.md`.
- Machine-checked statements, with what each assumes, in the section "What is proved" of
  `papers/tske/main.tex`: among them generation composed with release after the decision
  (`tske_2f_generation_release_is_ideal`), detection of a wrong share
  (`wrong_share_detected_checked`) and evidence that never convicts an honest validator
  (`losing_release_never_names_honest`). For one round-key layer: `layer_secrecy` and
  `losing_layer_below_threshold` (`docs/reports/pqtr-roundkey.md` section 11). The lemma behind the
  norm bound is proved on paper. The Isabelle theories are not in this repository;
  `docs/CONFORMANCE.md` lists which definitions are run against this code.

## What is real and what is assumed

Real (computed and checked by this code):

- The whole generation among validator objects, with corrupt seats that see each phase's honest
  messages before they send their own.
- Blame from posts read under their seats' statements only; share verification against
  commitments made at generation.
- Dealers erase before their `t` is visible, and validators keep one share per slot after the
  verdict. The tests check the data structures, not freed memory.
- Consensus (`pqtr-bft`) under a schedule chosen by the test, also during generation. A share is
  released only in a RATIFY, which the node signs after its own decision, and is bound to the
  digest of the chain the RATIFY states; a node reads others' shares off the chain's record.

Played by the harness, or left to a deployment:

- One process plays all validators, and their consensus nodes run honestly also for the seats the
  adversary plays in generation. Phases close when the driver says so, one height each, and the
  three beacon values are passed in by the caller. `generation_beacon` derives one from the
  released key of an earlier pool; nothing ties it to chain heights.
- Private shares and round-key grants travel as function arguments: confidential, authenticated
  channels are assumed.
- Messages are typed values. The only byte decoder is that of the shares inside a round-key layer.

The security claim rests on:

- Module-LWE for one honest dealer's contribution, given its published noisy projections. The
  estimate for two passes is 130.5 Core-SVP bits, or 128.8 if the matrix is chosen among 2^64
  seeds (`HINT_BITS`, from `research/params.out`). It treats the projections by a bound proved for
  Gaussian secrets, and the secrets here are binomial.
- Synchrony in generation. If an honest dealer's private message is late, that share is opened in
  public, and the collusion threshold falls.
- Hash commitments, challenges as random oracles, and ML-DSA-65 (the votes and RATIFYs of
  `pqtr-bft`, which also carry the roots of what each seat posted).

The collusion threshold is `min(2f, dealers - 1)` (`privacy_threshold`). `Setup::new` insists on
`2f`, and with these parameters every validator may deal up to `n = 2016`.

Open or not covered:

- No theorem says the scheme is secure under Module-LWE. The composed statement has one honest
  dealer, and its `2f` colluders are `f` adaptive corruptions and `f` curious seats fixed
  in advance; it ends at the chosen-ciphertext security of an abstract KEM.
- With round keys a slot is sealed only until its outcome can no longer lose, and the shares of up
  to `2f` seats for a losing slot can be exposed. The composition of the layer with consensus is
  not proved. A false grant costs its author's share of the fast path and cannot be proved
  against it.
- Release needs `2f + 1` shares, so at `n = 3f + 1` one crashed honest validator beside `f` silent
  ones blocks a slot.
- On the slow path a node opens a slot when block h + 1 records the RATIFYs of height h, one
  height after the decision; a RATIFY that misses that block counts when one of the next `late`
  blocks records it. A share in a RATIFY that is not on record is not read by the node, though
  anyone holding 2f + 1 such RATIFYs can combine them.
- What a release names changed: a share is bound to the RATIFY's chain digest, not to a block and
  a commit certificate. `losing_release_never_names_honest` and the early-release rule of the
  paper are about the old binding; their counterparts here are `Evidence::OtherChain`,
  `NotRealised` and `EarlyRelease`. A RATIFY of the slot's own height signed before the decision
  cannot be on record before it (a block records RATIFYs of decided heights only), so the old
  case "a release carried early in a block" has no counterpart; a share in a RATIFY of a lower
  height convicts on the RATIFY alone.
- Rebuilding silent or named dealers makes every validator post a row for each, with no cap.
- No resharing to a new roster, no refresh, no stake weighting; state is in memory only.
- Not reviewed for constant time. The field operations have no branch on a value, but sampling
  rejects on secret streams, and shares are compared with ordinary equality.
- No generation has been run among more than 100 validator objects; the figures for 1,000 and
  2,000 are one seat against a full board (`research/measure-seat-n*.out`).
- The crate has not had an outside audit.

## How to run

From the repository root:

```sh
cargo test --release -p pqtr-tske --lib -- --skip measure
```

82 tests. The release tests (`tests_app`) play their schedules as `pqtr_bft::script` text; the six
rounds are `crates/pqtr-bft/fixtures/six_rounds_n7.txt`. Fourteen measurements are marked `#[ignore]`: `measure_n16`, `measure_n100`,
`measure_n100_committee`; `measure_seat_n100`, `_n1000`, `_n2000`, and the same three sizes as
`measure_seat_one_pass_*` and `measure_seat_named_*`; `measure_layer_n100`, `measure_layer_n2000`.
Run one at a time:

```sh
cargo test --release -p pqtr-tske --lib -- --ignored --nocapture --exact tests_measure::measure_seat_n100
cargo bench -p pqtr-bench --bench tske
cargo test --release -p pqtr-conformance    # needs the runner described in docs/CONFORMANCE.md
```

`research/measure-*-signed-posts.out` are the same measurements on the code before the move to
`pqtr-bft` and `pqtr_core::auth` (posts and releases signed one by one).

There are no examples. `research/params.py` derives the parameters and `research/lemma.py` the
constants of the norm lemma (`python3 -I <file>`); saved outputs are beside them.

Mutation list: `crates/pqtr-tske/research/mutations.py`. It edits the sources in place and
restores each file after its run, so use a private copy of the tree. Arguments select entries by
name, and `--shard=I/N` splits the list:

```sh
python3 -I crates/pqtr-tske/research/mutations.py
python3 scripts/mutation-sites.py crates/pqtr-tske/research/mutations.py
```

The second command only checks that every entry still names one place in the sources; the runner
skips an entry that does not.
