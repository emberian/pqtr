# pqtr-a-2: resolution lanes, recipient release, branch sealing, linear release

2026-12-21. Scope: `crates/pqtr-sched` only. `pqtr-core`, `Cargo.toml` and
`Cargo.lock` are unchanged. Tags:
- [READ]: source read;
- [RAN]: command run, with its result;
- [INFERRED]: my reasoning, not checked by running anything.

This builds the L13 generalizations report's §0 "build first" list, items
6, 3, 2 and 4 (route M), on construction A, plus two corrections the
coordinator raised during the work.

## Summary

- **Tags.** A tag names an event: (evidence kind, chain, epoch, lane,
  outcome). The kind byte sits in every committed leaf and every release.
  `Resolver` founds one resolution per (kind, lane). It admits at most one
  outcome, only from a verifier of the lane's kind, and admits failure at
  the deadline.
- **Puncturable master.** `Master` is now a GGM tree over the 232-bit tag
  path. `Master::resolve` releases the admitted outcome and erases its whole
  lane.
- **Recipient release.** `encrypt_to` and `decrypt_as` add one ML-KEM
  ciphertext (1,088 B). `check` keeps the policy layer publicly verifiable.
- **Branch sealing.** `seal_branches` seals equal-length payloads to the
  outcomes of one lane.
- **Linear release (`LinearPolicy`, route M).** Members release sums of
  private mask shares. A batch reveals only Σx, and up to (m − t)/2 wrong
  sums are corrected.
- **Tests and mutations.** 39 tests pass. All 13 mutations of the new
  mechanisms are killed, one of them only after I added a test (N13). The
  nine earlier mutations (first report) were not re-run on this code.
- **Release timing.** The coordinator's correction is documented in the
  crate's trust model, in the lane state machine, and on `resolve` and
  `Equivocation`. A release must leave only after the local decision.
- **Ticketed lanes.** The tree stores 33-byte prefixes, so a ticket subtree
  can hang below any tag. A test shows the cover and puncture shape
  ticketed lanes need.

## 0. Design decisions

**Where the lane lives.** The L13 report says the lane, not the round, is
the name (§2.6). It does not say whether the shared `pqtr_core::Slot` type
changes. pqtr-mpc's in-flight rewrite uses `Slot::round` and `Slot::LEN`
[READ crates/pqtr-mpc/src/bft.rs:264-411]. So I left core alone. pqtr-sched
adds `Tag { kind, slot }`, whose lane is `slot.round`. For own-chain
consensus lanes the round is the lane.

*Proposal:* when the pqtr-mpc lane is between commits, rename `round` to
`lane` in core and move `Kind` there. Construction B then shares the naming.

**Generic pools.** L13 §2.6 says to commit a pool of generic lanes and bind
each to a resolution at founding. The kind is fixed in the leaf. The
resolution's parameters live in the founding record, which is
`Resolver::found` with its digest. A release therefore names
(kind, chain, epoch, lane, outcome), and the chain's founding record says
what that lane means.

The tree's ticket room and the release-timing rule are covered in §5.

## 1. Resolution lanes

- **What exists.** [READ `src/tag.rs`, `src/lanes.rs`]
  - Six kinds: own chain, clock, light client, signed packets, notarized,
    aggregate.
  - `Resolution` with its kind, outcome count, deadline and verifier
    parameters.
  - A pluggable `Evidence` verifier trait, and the built-in `Clock`.
  - `Resolver` with `found`, `submit`, `tick` and `admitted`.
- **Conflicts.** Two tags conflict only when kind, chain, epoch and lane are
  equal and the outcomes differ. `Equivocation` uses exactly that.
- **Aggregate tags.** These are never released (`Error::NotReleasable`),
  and `found` refuses them.
- **Tested** [RAN `resolution_lanes`]. Wrong-kind verifiers, forged
  evidence, evidence claiming failure, double admission and late submission
  are all refused. Clock and failure are admitted at their deadlines. A
  release carries exactly the admitted tag. Lanes of two kinds with the same
  index never count for each other and are not equivocation.
- **Not built.**
  - Real verifiers for foreign finality, signer thresholds and TLS notaries.
    The test uses a Keccak-MAC stand-in for signed packets.
  - Hash-chain clock lanes.
  - Opaque outcome indices.

## 2. Release to a recipient

**Construction** [READ `src/envelope.rs`].
- The header gains a mode byte. For mode 1 it also carries c_R, an ML-KEM
  encapsulation to the recipient made with *fresh* coins. c_R is part of the
  header digest h.
- Body key = X(`recipient-body` ‖ K ‖ ss_R ‖ h). This is L13 §2.3's
  combiner.
- c_R's coins cannot come from K [INFERRED]. Once the releases make K
  public, coins derived from K would give everyone ss_R.

**What stays public** [RAN `release_to_recipient`].
- `check` verifies the releases and the canonical re-encryption of every
  wrap.
- `decrypt` without the recipient's key returns `RecipientOnly`, even with
  every release in hand.

**What is lost**, as L13 says [RAN].
- A sender who seals to another key passes `check`. The recipient learns
  this only by trying.
- The ciphertext contains neither the recipient's key nor its Keccak hash.
- Tampering with c_R is caught by `check` (`Inconsistent`), because c_R is
  inside h.

**Security notion, intended** [INFERRED, unproven].
- *All authorities corrupt:* the body is hidden by ML-KEM-768 IND-CCA
  security of c_R, with X as a random oracle.
- *Recipient corrupt and Γ unsatisfied:* the body is hidden as in the
  public case.
- *Recipient anonymity:* relies on ML-KEM ciphertext anonymity. L13 cites
  2022/1696; I did not read it.

The unit test `recipient_body_needs_both_secrets` checks the combiner
directly. The body does not open with K and the public body key, nor with
K and a wrong secret, nor with the right secret and a wrong K [RAN].

**Size.** At n = 100: 113,288 B. Time: 1.65 ms to encrypt, 3.79 ms to
decrypt [RAN].

## 3. Branch sealing with a puncturable master

**The master.** [READ `src/master.rs`]
- The state is a set of disjoint GGM subtree roots.
- A node's children are the two halves of X(`ggm` ‖ node). Seed =
  X(`seed` ‖ leaf node ‖ member ‖ tag).
- Puncturing a prefix replaces the covering root with its co-path siblings
  and drops the rest; the drop zeroizes them.
- `resolve` releases the admitted tag, then punctures all 2^32 outcome
  positions of its lane.
- The evidence format is unchanged and Keccak-only, which settles L13 open
  problem 8.
- Commit derives shared prefixes once.

**Branches.** `seal_branches` requires every branch to name the same lanes
with pairwise different outcomes. It frames each payload as
flag ‖ length ‖ payload and zero-pads to the longest. A missing branch is a
dummy of the same length. A recipient can be named for all branches.

**Tests** [RAN].
- `puncturing_is_exact`. Punctured tags are refused, and no stored node
  agrees with any punctured path. Every other seed is unchanged. Export and
  import round-trip.
- `commit_matches_single_derivation`. Seeds from cached commit equal fresh
  derivation, including when several subtree roots cover the tags.
- `branch_sealing_and_forward_secrecy`. Three outcomes at 3 of 4, and all
  three ciphertexts have equal length. After resolution to outcome 0, every
  operator's exported state is "stolen". None can release outcome 1 or 2
  (`Punctured`). Every one can still release the unresolved next lane.
  Copies kept from *before* resolution open the unrealized branch with 3
  operators but not with 2.

**Cost** [RAN].
- Commit at 10,000 slots rose from 174 ms to 244 ms.
- `resolve` takes 0.315 ms.
- After 1,000 resolved lanes the state is 192 nodes, about 12.9 kB in the
  current format. The size depends on which lanes were punctured; both
  orders I tried gave the same result.

**Security** [INFERRED, unproven]. GGM puncturable-PRF security from SHAKE256
used as a length-doubling PRG, with a hybrid over 232 levels. Erasure means
dropping in-process buffers only. Persisted copies (exports on disk,
backups, swap) and compiler temporaries are the operator's problem; the
README says to overwrite the stored state after every puncture.

## 4. Linear function release (route M)

**Construction** [READ `src/linear.rs`].
- Field: p = 2^32 − 5. Reduction is a two-step fold with a masked subtract,
  with no division. [RAN `reduction_matches_division`]
- Order: y = x + r. Each member gets a Shamir share of r at threshold t,
  wrapped as an ML-KEM ciphertext plus a 4·T-byte one-time pad.
- `Master::release_sum` decapsulates this member's wraps in the batch and
  sums the shares. It binds the sum to the batch digest, punctures the
  Aggregate tag, and returns only the 4·T-byte sum.
- `combine` interpolates from t sums and requires every other sum to agree.
  On disagreement it runs Berlekamp–Welch on a public random combination of
  ticks, drops the located sums, and rechecks every tick. Duplicate orders
  are refused.

**Tests that fail when the masking is removed** [RAN; mutations in §6].
- `view_depends_only_on_the_sum` enumerates exactly, in a five-element
  field. Two orders, n = 3, t = 2, every mask and coefficient. The public
  view (both masked vectors and all three sums), plus everything one
  corrupted member decrypts, has the same distribution for every pair of
  orders with the same sum, and a different one when the sum differs. It
  runs through the same `mask`, `share` and `accumulate` code as the real
  field.
- `linear_release` checks:
  - the published vectors are masked in every tick;
  - Σx comes back from all sums, and from any t of them;
  - two wrong sums out of 7 at t = 3 are corrected, three are not;
  - releases are one-shot;
  - releases bind the batch.
- `members_receive_distinct_shares` decapsulates every member's share and
  checks they differ from the mask and from each other.
- `linear_release_needs_one_shot_and_erasure`. A punctured operator cannot
  release again. Copies kept unpunctured by t operators release a sum over
  a one-order "batch" and recover that order exactly.

**Measured** [RAN], with 256 ticks and a batch of 100:

| n | Order | Member sum | Combine |
|---:|---:|---:|---:|
| 16 | 34,935 B | 7.4 ms | 5.7 ms |
| 100 | 212,343 B | 35.3 ms | 36.6 ms |

My first `combine` recomputed Lagrange weights per tick and took 230 ms at
n = 100; I fixed that. Each member's release is 1,024 B.

**Unproven or not provided** [INFERRED].
- **Verifiable sharing.** A trader can deal an inconsistent sharing and
  spoil the batch. Error correction will then misattribute the fault to
  honest members.
- **Input validity.** Nothing proves a tick is in range or funded.
- **Authentication of sums.** This is left to the vote signature.
  Two signed sums for different batches would be the one-shot evidence;
  none is built.
- **Adversarial filler.** A batch padded with the adversary's own orders
  reveals the one honest order through Σx. No cryptography removes that.
- **Privacy threshold.** It is t − 1. Correcting e errors needs
  t ≤ m − 2e, which is f + 1 at n = 3f + 1, as L13 says.
- **No proof** of simulation security beyond the exact small-field
  enumeration above.

## 5. Release timing and ticketed lanes (coordinator's notes)

**Timing** [READ the L12 full-quorum report, §1.3 and §7]. In Tendermint an
honest validator may precommit different values in different rounds of one
height. Seeds attached to precommits therefore let f Byzantine validators
collect 2f honest releases for a losing outcome. I documented the rule:
*release only after the local commit of the admitting block* (vote extension
of h+1, or later). It appears in:
- the README trust boundary;
- the `lanes` module and `Resolver::admitted` ("admitted means decided");
- `Master::resolve`;
- `Equivocation`, which is sound evidence only under this rule.

Nothing in the library can enforce timing; the caller enforces it.

**Ticketed lanes** [READ the L17 remedies report §2.3]. Node prefixes now
hold the 232-bit tag path plus a 32-bit ticket field. A ticket subtree hangs
below a tag's node. Its nodes are children X(`ggm` ‖ node), separated by
domain from that tag's own seed X(`seed` ‖ node ‖ ...).

`Master::node` derives any depth, and puncturing works at any prefix
length. The unit test `ticket_cover_and_puncture` shows the following
[RAN]:
- the minimal cover of an included set derives exactly the included
  tickets' leaves;
- puncturing the excluded tickets leaves no node above them, and also
  removes the tag's own seed;
- nodes inside the ticket subtree never stand in for the tag. That last
  point became a test only after mutation N13 survived.

Ticket commitments, `TicketRelease`, reservation and its evidence are not
built.

## 6. Mutations

Each was applied in place, tested with `--lib --test protocol --test
extensions`, and restored. I compared the sources byte for byte against a
backup afterwards.

| Mutation | Killed by |
|---|---|
| N1: puncture is a no-op | 3 master tests, branch test, both linear tests |
| N2: `resolve` punctures only the released outcome | `branch_sealing_and_forward_secrecy`, `puncturing_is_exact` |
| N3: resolver admits twice | `resolution_lanes` |
| N4: resolver ignores the evidence kind | `resolution_lanes` |
| N5: recipient body key ignores ss_R | `recipient_body_needs_both_secrets`, `release_to_recipient` |
| N6: mask removed (y = x) | `view_depends_only_on_the_sum`, both linear tests |
| N7: a member releases its last share instead of the sum | `view_depends_only_on_the_sum`, `linear_release` |
| N8: `release_sum` does not puncture | both linear tests |
| N9: sealed coefficients are zero | `members_receive_distinct_shares` |
| N10: no error correction | `decoding_corrects_up_to_half_the_redundancy`, `linear_release` |
| N11: branches not padded | `branch_sealing_and_forward_secrecy` |
| N12: branch outcomes need not differ | `branch_sealing_and_forward_secrecy` |
| N13: tag lookup accepts nodes below the tag | `ticket_cover_and_puncture`, after I added `covers`/`commit` assertions; it survived the first run |

N1 and N2 were re-run after the prefix widening. N6–N10 ran before the
`combine` speed-up, which changed only the interpolation helper, not the
mutated lines.

## The cold question

*After the event, what does a party who corrupts an operator learn about
(a) unrealized branches and (b) individual vectors in a linear release?*

**(a) Unrealized branches.**
- **An operator that resolved before the corruption.** `resolve` released
  the realized outcome and punctured the whole lane. The stolen state then
  contains no GGM node above any outcome of that lane: no stored prefix
  agrees with their paths, and derivation returns `Punctured` [RAN
  `puncturing_is_exact`, `branch_sealing_and_forward_secrecy`]. The
  corruption yields:
  - the realized seed, which was already public;
  - every seed the master still covers: unresolved lanes, other kinds, and
    later epochs. That is the future, not the resolved past.

  The unrealized branch ciphertexts stay public. Their secrecy then rests on
  GGM pseudorandomness from SHAKE256, ML-KEM-768, and the threshold
  [INFERRED].
- **Operators that skipped the erasure.** These are Byzantine operators, or
  honest ones corrupted before they resolved. Each contributes its share,
  and t of them open an unrealized branch; t − 1 do not [RAN].
- **Not covered.** Persisted or backed-up copies of the pre-puncture state,
  swap, and compiler temporaries [INFERRED].

**(b) Individual vectors in a linear release.**
- **An operator that ran `release_sum`.** The Aggregate tag is punctured, so
  the stolen state cannot regenerate that slot key. It cannot decapsulate
  any wrap addressed to it, whether the order was in the batch or excluded
  [RAN `linear_release_needs_one_shot_and_erasure`]. It learns its own
  released sum, which is public anyway.
- **What everyone sees.** The masked vectors and all n sums. In the exact
  small-field model this view, together with one corrupted member's
  decrypted shares, depends on the orders only through Σx [RAN
  `view_depends_only_on_the_sum`].
- **Operators that kept their slot key.** t of them can release a second
  sum over any sub-batch, including a one-order batch. That reveals the
  order [RAN], and more generally decapsulates every share of every order,
  included or not. With fewer than t, individual masks stay uniform
  [RAN: exact test; INFERRED for the real field].
- **Inherent.** Σx itself, including the one-honest-order-in-a-stuffed-batch
  case. Unverified sharing can spoil a batch.

## What I did not do

- No proofs: GGM, the combiner, the route-M simulation, or the
  agreement/timing argument.
- No real evidence verifiers, hash-chain clocks or opaque outcome indices.
- No ticket commitments or releases.
- No verifiable sharing, input-validity proof or signed sums for route M.
- I did not change `pqtr_core::Slot`; see the proposal in §0.
- Benchmarks:
  - The per-message timings in `docs/BENCH.md` are from the earlier, quieter
    run on the 2-byte-shorter format.
  - The re-run on this format was noisy, so I did not use it.
  - The resolve timing and the node count predate the prefix widening, and
    the 67-byte state size is computed, not measured.
  - n = 2000 was not benchmarked again. The bench's setup still builds the
    n = 2000 fixture once per run.
- Timing enforcement is the caller's; the library cannot see consensus
  rounds.
