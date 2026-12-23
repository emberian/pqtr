# Horizon: six ideas read for the setting in which they are true

22 December 2026. A cold audit of three days of work on post-quantum threshold release said that several ideas
with real potential had been walked past: explored by a lane, found viable or nearly so, and left out of the
crates and papers. The notes in this directory take each idea and look for the model and the formulation in
which it is true and worth having, and say exactly what is established and what is not.

| File | Idea |
|---|---|
| `01-mempool.md` | Key schedules indexed by a code over stock ML-KEM; common-matrix schedules with one proof per epoch and no key on chain in the good case; a forced dispute and who pays for it |
| `02-multigood-clearing.md` | Multi-good dark clearing on the unimodular demand-type boundary |
| `03-pqois-consensus.md`, `03-pqois-layer.md` | pqois's consensus and cross-instance layer: one proof over many instances' signatures, one-time hash votes, key erasure at each height and handover, the symmetric view protocol |
| `04-precoin-commitment.md` | A commitment before the check coin in shared-key generation |
| `05-block-shuffle.md` | Block-permutation switches in the committee shuffle |
| `06-keygen-and-one-message.md` | Key generation below quadratic cost; a one-message release for the threshold identity-based scheme |
| `notes-from-01.md` | Working notes passed between the lanes |

**What this page is based on.** I wrote `01-mempool.md`. When this page was written two of the other notes
existed: `02-multigood-clearing.md`, of which I read the short version and the judgement (sections 2.0 and
2.8), and `03-pqois-consensus.md`, of which I read the short version, the strongest-form paragraph, the list of
steps and the judgement (sections 0 and 5 to 8). `03-pqois-layer.md`, `04-precoin-commitment.md`,
`05-block-shuffle.md` and `06-keygen-and-one-message.md` did not exist yet. For idea 4 I use my own partial
analysis in `notes-from-01.md`. For ideas 5 and 6 I have read nothing beyond the audit's paragraph and one
verdict table, so the recommendation below does not weigh them, and it should be revised when those notes are
in.

## Judgements, where I can give them

1. **Mempool.** Code-indexed schedules: real and ready to build. Two lemmas with proofs and a theorem that is
   a corollary of a result the silent-release paper already has; it closes the twin block of an equivocating
   proposer with stock ML-KEM and withdraws an impossibility claim of ours. The filed parameters for the
   hashed variant were short by more than half (54 bits where 139 was read), and at 128 members the
   Reed–Solomon form is the one to use. The small-ciphertext tier (construction S with ramp wraps): real if
   its adaptive secrecy proof holds; its key proof is built and refereed, a forced dispute costs one key set
   per slot and is prepaid by the ticket of whoever forced it, and the succinct lattice proof is a correct but
   unsized way to take the key directory off every validator's path.
2. **Multi-good clearing** (from that note). The unimodular boundary is other people's theorem, read
   correctly. New and ready to build: single-good books tied by one venue-level conversion clear darkly by a
   bisection on one integer, with every opened bit a function of the output. General either-or bids have a
   cheap certificate and no leak-free search or dark allocation rule yet.
3. **pqois layer** (from that note). One proof over many instances' signatures and one-time hash votes: both
   real and ready to build, the second a known construction. The lower bound is not broken; it is about
   signatures handled one at a time. The finding with a result in it: three negative results of the
   atomic-commit paper use one adversary move, the late corruption of a retired validator set, and go away in
   the paper's own model when key erasure removes that move. Real if the model run survives as a proof.
4. **Commitment before the coin** (from my notes, partial). Two results, not one. A bare hash cannot bind a
   check value, as the paper says; what restores the bound under corruption after the coin is either a
   commitment with a linear opening and an all-or-abort rule (a proof per validator per attempt, not 32
   bytes), or keeping every check at degree f, which the packed protocol's square check already does. For
   release, hash-then-fingerprint shares are designed and costed in-house under the name Route F and unbuilt;
   they remove the count rule and the list decoder.
5. **Block shuffle** and 6. **Sub-quadratic key generation, one-message release.** Not read by me.

## What belongs together

Three of the ideas turn out to be the same move made in three places, and that is the piece of work I would
put first.

**The move: a key that exists at one position of a committed tree and is destroyed when it is used.**
`crates/pqtr-sched` already is this object: a seed tree per member, a 56-byte record, leaves derived on
demand, a node erased on release.

- In the mempool (idea 1, §2) the position is the symbol of a codeword of the block hash, and erasure of the
  slot's node is what turns "two blocks share few keys" into "the losing block stays closed".
- In pqois (idea 3, §2 and §4) the position is (epoch, height, view, kind), the leaf signs one vote, and
  erasure at each height and handover is what makes a retired validator set unable to speak for the past,
  which is the hypothesis under which three of the atomic-commit paper's negative results disappear.
- In release (idea 4, the Route F half) a share is bound by a hash made before a coin and checked by a
  fingerprint made after it; with slot keys that are already leaves of the same tree, a release share becomes
  checkable by itself and the decoder becomes an interpolation.

They share one substrate, one assumption (hashes, and an erased node is gone), one engineering obligation
(a puncture that is durable before the message leaves, tested by killing the node at each point, which the
audit's finding about a ratchet that restarts at index zero shows the crates lack), and one kind of evidence
(two uses of one position, or a share that does not match its commitment). None needs a stake: the recourse in
each is evidence. Each corrects something we wrote: an impossibility in the mempool lane's report, an
"unavoidable" failure in the atomic-commit paper, a count rule and a list decoder in the threshold ML-KEM
paper. And each has a short proof obligation that is mostly a corollary of something already proved.

As one piece of work it would read: *what a committee can do with nothing but committed seed trees and
erasure*, with the mempool binding, the pqois vote and handover, and the release check as its three sections,
on pqois's own protocols and on stock primitives.

Two further lines are independent of it and of each other, and are worth a lane each when there is one:
construction S for the mempool (its adaptive proof, the code-indexed challenge, the void rule), and the
one-coupling clearing of idea 2. The succinct lattice proof serves two of the ideas (the opening proof of
idea 1, the cross-instance certificate of idea 3) and should be approached once, from the cheaper end: write
the two relations as constraints before building anything.

## The first week

1. **Day 1. The agreement lemma and the code index.** Add the index function to `pqtr-sched` (Reed–Solomon
   over GF(256) for 128 and 256 members, GF(512) for 512), a fifth binding in the mempool prototype, and the
   twin test with the pair search of `01-twin-search.py` as its adversary. Apply the same index to the
   challenge of `research/srpw` and rerun its sibling-block test.
2. **Day 1, in parallel. The control run for the erasure result** (idea 3, step 1 of its list): add the late
   corruption of a retired arbiter set to the model and confirm that the three properties fail with it and
   hold without it. This is hours, and it decides whether idea 3's main finding is about erasure.
3. **Day 2. Durability of a puncture.** One test harness, used by all three: kill a node between the durable
   erasure and the send, restart, and assert that no used position is ever used again. Fix the ratchet that
   restarts at zero with the same record.
4. **Days 2 to 3. The three statements, written and machine-checked where the base result is.** The twin
   theorem in its (key, position) form; the two forward-security lemmas for one-time votes; the soundness of a
   hash-then-fingerprint share (a committed share different from the true one passes with probability
   1/|K|), with the dispute step that the L12 lane's design needs when the fingerprints are not all
   consistent.
5. **Days 3 to 4. Votes and release on the substrate.** A vote tag kind and a verify benchmark in
   `pqtr-sched` at the parameters idea 3's note names; Route F in `pqtr-mpc`'s release, behind the existing
   count rule until its test passes on both sides of the boundary.
6. **Day 5. The atomic-commit statement under an erasure hypothesis**, in the paper's own prover, if the
   control run of day 1 came out as expected.
7. **End of week. Decide the second line.** By then the notes on ideas 4 to 6 exist. Reread this page against
   them, and choose between construction S's adaptive proof and the one-coupling clearing for the next lane.

What I would not start in the first week: any prover for a succinct lattice argument, and any general
multi-good search. Both have a cheap paper step that should come first and could remove the need.
