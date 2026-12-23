# Horizon: six ideas read for the setting in which they are true

22 December 2026, revised the same day after all six notes were in. A cold audit of three days of work on
post-quantum threshold release said that several ideas with real potential had been walked past: explored by
a lane, found viable or nearly so, and left out of the crates and papers. The notes in this directory take
each idea and look for the model and the formulation in which it is true and worth having, and say exactly
what is established and what is not.

| File | Idea |
|---|---|
| `01-mempool.md` | Key schedules indexed by a code over stock ML-KEM; common-matrix schedules with one proof per epoch and no key on chain in the good case; a forced dispute and who pays for it |
| `02-multigood-clearing.md` | Multi-good dark clearing on the unimodular demand-type boundary (two passes in one file) |
| `03-pqois-consensus.md`, `03-pqois-layer.md` | pqois's consensus and cross-instance layer. Two notes; section 11 of the second reconciles them |
| `04-precoin-commitment.md` | A commitment before the check coin in shared-key generation |
| `05-block-shuffle.md` | Block-permutation layers in the committee shuffle |
| `06-keygen-and-one-message.md` | Key generation below quadratic cost; one message after the decision for the threshold identity-based scheme |
| `notes-from-01.md` | Working notes passed between the lanes; superseded on idea 4 by `04-precoin-commitment.md` |

**What this page is based on.** I wrote `01-mempool.md`. Of the others I read the judgement and the
next-steps or first-week sections, and no more: `02` §2.0, §2.8 and §2.21; `03-pqois-consensus.md` §0 and
§5 to §8; `03-pqois-layer.md` §0, §9 and §11; `04` §0 and §8; `05` §0 and §9; `06` §0 and §B7. I did not read
their arguments or run their scripts, so where this page repeats a claim of theirs it is their claim.

## Judgements

1. **Mempool.** *Code-indexed schedules: real and ready to build.* Two lemmas with proofs and a theorem that
   is a corollary of a result the silent-release paper has; the twin block of an equivocating proposer is
   closed with stock ML-KEM, and an impossibility claim of ours is withdrawn. The filed parameters for the
   hashed variant were short by more than half (54 bits where 139 was read); at 128 members the Reed–Solomon
   form is the one to use, and it also repairs construction S's challenge. *The small-ciphertext tier
   (construction S with ramp wraps): real if its adaptive secrecy proof holds.* Its key proof is built and
   refereed; a forced dispute costs one key set per slot, prepaid by the ticket of whoever forced it; a
   megabyte of key directory per slot at 128 members is the cost that decides it. The succinct lattice proof
   is a correct and unsized way to take that directory off every validator's path.
2. **Multi-good clearing.** *Real, and the first instance is ready to build.* The boundary is other people's
   theorem. What was missing is why a multi-good price can be found without the messages saying more than
   the price: the bits to open are signs of projected slopes, and the projection is done under shares. Ready:
   one good with the fill computed inside (which removes the leak the audit found in the clearing paper),
   books coupled through trees of capacity-limited links. Real at small size with gadgets to write: interval
   baskets on three or four outcomes, either-or between two goods. Open: either-or across many goods.
3. **pqois layer.** *One-time hash votes and one proof over many instances' signatures: real and ready to
   build, both known constructions; no lower bound is broken.* *Closed epochs: real if one lemma survives
   mechanisation.* A validator set that erases its epoch before its handover signature leaves cannot be made
   to speak for the past, with an exact count of how many members may be corrupt; under that hypothesis a
   convicted arbiter can be counted for both outcomes and the fork lock-up of the atomic-commit paper goes
   away. The second note gives this as a theorem by reduction to the paper's mechanised results, the first as
   a model run; neither is machine-checked. *The symmetric view protocol: a proved trade, not a replacement.*
4. **Commitment before the coin.** *The audit's sentence is false as written and true in a stronger form.*
   A hash before the coin binds nothing on a passing run. The unpacked protocol needs no commitment at all:
   the failure comes only from the one blind dealt at degree 2f, and assembling it from sharings of degree f
   repairs it for 960 bytes per validator per session (ready to build). Release is where a commitment does
   help, because a release is the opening a passing check never performs: hash, then masked fingerprint
   (ready to build; in-house already as Route F). The packed protocol is real if a 2025 theorem on mutual
   correlated agreement applies in the form the protocol uses. A root with a linear opening (17 to 36 kB per
   validator per attempt) is needed only above the Johnson radius.
5. **Block shuffle.** *Real and ready to build.* Fifteen proved layers at blocks of 16 against 61 today, with
   no conjecture, and a better rate than the audit stated (8.0 bits per layer). Message steps after the
   deadline fall from 189 to 51; bytes fall much less than rounds. The cheapest form of blocks of 16 is real
   if one named lemma on its sampler holds. Not a new primitive: a known node at the block size where it
   pays, with a bound nobody had.
6. **Key generation, one-message release.** *Sampled dealers are a sampled committee* for the privacy of keys
   while they are generated, and do not meet ember's standard; the byte figures reproduce, and what they
   measure can be had without sampling up to about 10,000 validators. Worth having instead, for keys that are
   sums of short contributions: several keys from one dealing session by a public matrix of monomials, a
   factor of 4 to 8 at 100 validators (not proved). *One message after the decision: real, and the open
   lemma closes on paper* by one base hint shared across a pool's candidates, at the price of a cap on the
   challenge's norm (about 1.5 bits of modulus); the hybrids from scheme to game are unwritten.

## What belongs together, now that all six are weighed

**The first cluster holds, and the other notes strengthened it.** The move is a key that exists at one
position of a committed tree and is destroyed when it is used, with a hash made before a coin and a linear
check after it wherever correctness has to be public. It is the code-indexed slot key (idea 1), the one-time
vote and the closed epoch (idea 3), and the anchored release share (idea 4). `03-pqois-layer.md` reaches the
same grouping from its side in one sentence: transferable one-time votes make every fault leave evidence,
closing epochs makes the evidence mean the instance was at fault while active, and then a protocol may act on
it. `04-precoin-commitment.md` says where the commitment belongs and where it does not. One substrate
(`crates/pqtr-sched`), one assumption beyond the primitives (an erased node is gone), one engineering
obligation (a puncture durable before the message leaves), one kind of evidence, no stake anywhere. As a
piece of work: *what a committee can do with committed seed trees and erasure*.

**A second cluster appeared: the lattice tier, held together by one proof technique** [my reading of two
judgements, not checked against either argument]. Construction S's missing proof (idea 1) and the
one-message release (idea 6, part B) are both about hints on a short secret that become adaptive because
keys are released after the adversary has seen ciphertexts or chosen challenges, and both meet a proposer
that searches block contents for a favourable challenge. Idea 6 closes its case by a rerandomisation argument
with one shared base hint and a norm cap on the challenge. S's gap is named in the same terms in its own
report. Whoever writes one should write the other, and the code index of idea 1 is the deterministic answer
to the challenge search where the cap is the statistical one.

**Three things stand alone,** each complete without the others and each ready: the unpacked late-corruption
repair of idea 4 (a day of code, removes a false equation from a paper), the block shuffle (removes that
paper's weakest number), and the one-good clamp with coupled books (removes a leak and opens the multi-good
line). They share nothing with the clusters but the committee. They are the cheapest corrections on the list
and should not wait for either cluster.

**What does not belong:** sampled dealing, by ember's own standard; the symmetric view protocol as a
replacement; a succinct lattice prover before its two relations are written as constraints.

## What no builder covers

Builders are at work on: the tree and durable punctures; code-indexed schedules, the twin binding and vote
keys; the Isabelle base heap and the three statements; checkable release shares and the late-corruption
repair; the clamp and coupled books; block layers in the shuffle; the erasure hypothesis for atomic commit;
and a design and proof for one-message release with several pools per session. Against the notes' own lists
of steps, these are left over.

- **Construction S, almost entirely.** Its adaptive secrecy proof (`01` §3.6 item 1); the code-indexed
  challenge in `research/srpw` and the one-release lemma for ternary pairs, unless the schedules lane takes
  the challenge with it; the void rule with prepaid evidence as a binding in the mempool prototype, which is
  the test that answers the forced-dispute objection; and the rule that a member whose columns cannot be
  fetched counts as absent before the slot.
- **A decision that is not a builder's:** whether a megabyte of key directory per slot at 128 members is
  acceptable, and with it which of the three ways of serving validators (`01` §3.3) is the design. Everything
  about S's deployability hangs on it.
- **The succinct lattice relations as constraints** (`01` §3.6 item 5; the certificate format of `03`). No
  prover is wanted yet; the paper step is unassigned.
- **The (key, position) form of the paper's result** for a policy chosen after the keys, on which the twin
  theorem rests. It is not one of "the three statements" unless that lane reads it so; say which.
- **pqois beyond votes and erasure:** the signed agreement protocol for an instance at n ≥ 3f + 2c + 1 with
  one-time votes (adopt or adapt; `03-pqois-consensus.md` §6 item 6); aggregation at the joint (domain tag
  inside the signed bytes, an epoch key in the roster, the verifier at 32,768 distinct keys); the choice and
  measurement of vote parameters, if the vote-keys lane builds the key and not the benchmark.
- **The packed protocol under late corruption** (`04` §8 item 5): the theorem on mutual correlated agreement
  in the form used, and the mixed adversary (f deviating, more pooling) before any claim of privacy above f.
- **Clearing beyond the first instance:** the gadgets for interval baskets and for either-or between two
  goods, and the open problem for many goods.
- **The shuffle's sampler lemma** for blocks of 16 from affine samples, and a reader for its privacy argument.
- **Idea 6, part A's classical changes** that remove the two quadratic terms without sampling, and a proof
  for several keys per dealing session if that lane is design-first.
- **Three things that cut across all of it:** every new proof here is in the classical random-oracle model
  (the key proof, the aggregator, the paper's result on corruption after the ciphertext), and nothing
  addresses quantum queries; nothing measures the network steps that sit on the critical path (the key fetch
  between the block and the deadline, the point-to-point deliveries); and nobody is recomposing the papers,
  which is where a reader would meet any of this.

## The first week, given the builders

The builders' eight lines cover most of the first cluster and the three stand-alone corrections. What the
week needs beyond them is ordering, two small lanes, and one decision.

1. **Order.** The tree with durable punctures comes before the vote keys, the code-indexed binding and the
   anchored release, since all three stand on it; the Isabelle base heap comes before any of the statements.
   The unpacked repair, the shuffle layers and the clamp depend on neither and can land first.
2. **Controls before proofs.** Each cluster-one claim has a cheap run that could refute it, and each should
   be on file before its proof is attempted: the pair search as the adversary of the twin test
   (`01-twin-search.py`); the late corruption of a retired arbiter set as the control for the erasure result
   (reported done in `03-pqois-layer.md` §9); the shrunk challenge field that makes 126/3329 visible before
   the unpacked repair and absent after it (`04` §8 item 2).
3. **A small lane for S** (days): the code-indexed challenge, the void rule as a prototype binding with the
   buy-every-ticket test, and the availability rule. None needs the adaptive proof, and together they make S
   a design that can be shown.
4. **One lane for the lattice tier's proof** (the week): start from idea 6's lemma and hybrids, which are the
   further along, and state S's adaptive game beside it so that the second is a corollary or a named
   difference.
5. **The decision on the directory,** put to ember with the three rows of `01` §3.3 and the table of `01` §4.
6. **The two relations as constraints** (two days, paper only): re-encryption of a transaction, and the
   cross-instance certificate. Count their size in the aggregator's benchmark units. This decides whether a
   prover is ever worth building.
7. **End of week:** reread this page against what the builders landed. The question then is how the papers
   are recomposed around two clusters and three corrections, in place of eight separate preprints.
