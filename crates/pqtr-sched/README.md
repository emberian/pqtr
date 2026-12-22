# Committed ML-KEM schedules

Each member makes a public schedule for an enumerated epoch: one ML-KEM-768
key per tag, committed in one Keccak-256 tree. A tag names an event: an
evidence kind, a chain, an epoch, a lane and an outcome. Senders choose
rosters, which may come from different registries, chains and tags, and a
monotone formula of threshold gates over their members. One seed release
serves every ciphertext addressed to that member and tag. Members never need
a ciphertext, a decryption service, or any setup shared with other members.
This is an unaudited library.

Beyond plain release the crate provides:
* resolution lanes (`Resolver`): one founded resolution per lane, at most
  one admitted outcome, only from evidence of the lane's declared kind;
* a puncturable master: `Master::resolve` releases the admitted outcome and
  erases every outcome of its lane, so a later corruption cannot recover
  the branches that did not happen;
* release to a recipient (`encrypt_to`, `decrypt_as`): the policy layer is
  still publicly checkable, the body opens only for the recipient;
* branch sealing (`seal_branches`, `open_branch`): equal-length payloads for
  the outcomes of one lane;
* linear release (`LinearPolicy`): members release sums of private mask
  shares, so that a batch of sealed vectors reveals only its sum (no proof;
  see "Linear release" for the two rules this rests on).

```rust
use pqtr_sched::{Access, Error, Formula, Master, Roster, Slot, Tag};
# fn main() -> Result<(), Error> {
// The own-chain tag for round 30, outcome 0.
let slot = Tag::round(Slot { chain_id: 1, epoch: 9, round: 30, outcome: 0 });
let slots = [slot, Tag::round(Slot { outcome: 1, ..slot.slot })];
let mut operators = Vec::new();
let mut public = Vec::new();
for id in [5, 17, 400] {
    let master = Master::generate()?;
    let epoch = master.commit(id, &slots)?;
    // In production the first item comes from the authenticated registry.
    public.push((epoch.commitment(), epoch.publish(slot)?));
    operators.push((master, epoch));
}
let access = Access::threshold(slot, 2, &public)?;
let ct = access.encrypt(b"auction-3", b"bid")?;
// After the voting rule authorizes this outcome, two operators disclose.
let releases = [2, 0].map(|i| {
    let (master, epoch) = &operators[i];
    master.release(epoch, slot).unwrap()
});
assert_eq!(access.decrypt(b"auction-3", &ct, &releases[..1]),
           Err(Error::InsufficientReleases));
assert_eq!(access.decrypt(b"auction-3", &ct, &releases)?, b"bid");

// Rosters compose without coordination: here 2 of the 3 operators AND
// operator 400 alone, as a second roster.
let both = Access::new(
    vec![Roster::new(slot, &public)?, Roster::new(slot, &public[2..])?],
    &Formula::all(vec![Formula::roster(0, 2, 3), Formula::member(1, 0)]),
);
// One key may not appear twice: the second roster repeats operator 400.
assert_eq!(both.err(), Some(Error::InvalidAccess));
# Ok(())
# }
```

## Trust boundary

Give each member an independent random 32-byte master. For persistence
provision it from secret storage with `Master::from_secret`, and after every
puncture overwrite the stored state with `Master::export`. A compromised
master opens every tag it still covers: every lane not yet resolved, in
every epoch. It opens nothing under a punctured prefix, provided the old
state was erased everywhere it was stored. Authenticate the
member ID, chain, epoch, slot count and root together before accepting keys
or evidence. A caller-supplied root alone proves nothing about a staked
identity. Enforce the voting and disclosure rule externally. Two registries
that share a chain ID must not share member IDs.

Release only after the local decision. A seed (or a sum) for an outcome
must leave an operator only after that operator has decided the block that
admits it: for a BFT chain, in the vote extension of the next height or in
a message after the local commit, never in the precommit for the block
itself. In Tendermint an honest validator may precommit different values in
different rounds of one height, so an adversary with f validators and
control of message timing can collect 2f honest precommits for a value that
then loses; seeds attached to those precommits would open the losing
outcome without anyone signing anything slashable. Under this rule an
honest operator releases one outcome per lane, so `Equivocation` is sound
slashing evidence; without it, honest operators that re-locked would be
slashed and the losing outcome would leak.

Published keys and their proofs may be untrusted. `Roster::new` checks the
member, slot, Merkle path and libcrux key validity, and rejects repeated
IDs; `Access::new` rejects a key repeated anywhere in the policy. A release
counts only if its Keccak path verifies, its key hash equals the policy's
key hash for that member, and its seed regenerates that exact key. Any
qualified set of such releases suffices even alongside bad candidates. Rate
limit untrusted candidate lists in the caller. Withholding by enough members
can stall opening.

Malicious senders cannot split openers. Every value the sender chooses
after the message key K is derived from K and the header digest. After
reconstructing K an opener recomputes all shares and all encapsulations and
compares every wrap byte for byte, including wraps of members who never
released. Two openers holding any qualified sets of admitted releases, in
any order, therefore return the same plaintext or the same error
(`Inconsistent` for a non-canonical ciphertext), barring an ML-KEM
decryption failure on sender-chosen coins or a hash collision.

## Wire contract

All integers are unsigned little-endian. All quoted tags are ASCII without
a terminator. Concatenation has no separators. H is original Keccak-256,
D is SHA3-256 and X is SHAKE256.

* S = `pqtr/v1/slot` || chain:u64 || epoch:u64 || lane:u64 || outcome:u32
  (the slot's `round` field is the lane). T = kind:u8 || S, 41 bytes, with
  kinds 0 own chain, 1 clock, 2 light client, 3 signed packets,
  4 notarized, 5 aggregate. The path of T is chain, epoch, kind, lane,
  outcome, big-endian, 232 bits; tags sort by path and are unique within
  one chain and epoch. Two tags conflict when only the outcome differs.
* Master: a GGM tree. A node's children are the two halves of
  X(`pqtr/v2/ggm` || node, 64 bytes), bit 0 the first half; the root is the
  32-byte master; walk the path from its most significant bit. Seed =
  X(`pqtr/v2/seed` || leaf node || member:u32 || T, 64 bytes), used whole
  as deterministic ML-KEM-768 key generation coins. A punctured master
  stores, per subtree it still covers, bits:u16 || prefix (33 bytes: the
  path plus a 32-bit field reserved for tickets below a tag) || node.
* Leaf = H(`pqtr/v2/slot-leaf` || member:u32 || T || H(seed) ||
  H(1184-byte key)). Parents = H(`pqtr/v1/node` || left || right).
  Duplicate an unpaired last node at each level. A singleton root is the
  leaf itself. The registry record is (member, chain, epoch, count, root).
* Policy = `pqtr/v2/policy` || r:u8 || per roster (T || n:u16 || per member
  (member:u32 || count:u32 || root || H(key))) || formula. The formula is in
  preorder: a gate is 0x01 || k:u16 || c:u16 followed by its c children; a
  leaf is 0x00 || roster:u16 || position:u16. A lone leaf is encoded as a
  1-of-1 gate. Leaves are numbered in preorder from zero.
* Header = `pqtr/v2/sched` || r:u8 || the r roster tags || D(policy) ||
  mode:u8 || D(`pqtr/v2/context` || sender context), followed for mode 1
  (to a recipient) by the recipient's ML-KEM ciphertext c_R, made with
  fresh coins. Let h = D(header, c_R included).
* K is 32 fresh random bytes. Gate g (preorder, root 0) with k of c
  children takes k−1 coefficients X(`pqtr/v2/coefficients` || K || h ||
  g:u32, 32(k−1) bytes) and shares its secret at x = 1..c as below; the
  root's secret is K, a child gate's secret is its share.
* Leaf l: coins = X(`pqtr/v2/encapsulation` || K || h || l:u32, 32 bytes);
  (c, ss) = ML-KEM-768.Encaps(key, coins); wrap = c (1088 bytes) ||
  share ⊕ X(`pqtr/v2/wrap` || ss || h || l:u32, 32 bytes).
* Body key = X(`pqtr/v2/body` || K || h || 0:u32, 32 bytes) for mode 0;
  X(`pqtr/v2/recipient-body` || K || ss_R || h, 32 bytes) for mode 1. Wire
  = header || wraps in leaf order || X(`pqtr/v1/key-commit` || body key,
  32 bytes) || ChaCha20-Poly1305 ciphertext || tag, zero nonce, associated
  data the header and all wraps. Size is 127 + 41r + 1120·leaves +
  plaintext, plus 1088 for mode 1.
* Branches: each payload is framed as present:u8 || length:u32 || payload
  and zero-padded to the longest; an absent branch is all zeros.
* Opening: admit releases until the formula holds; at each gate take the
  first k satisfied children in order; decapsulate those leaves; interpolate
  up to K; rebuild all wraps from K and require byte equality; open the body.

### Keccak-only evidence

A Release is member:u32 || T || seed (64) || H(key) || index:u32 || depth:u8
|| siblings (32 each), 146 + 32d bytes. Verify: same registry member, chain
and epoch; index below a positive count; d = ceil(log2(count)); fold
Leaf(member, S, H(seed), H(key)) up the path, the index's low bit putting
the running hash on the left for zero; a duplicated last sibling must equal
the running hash; halve the index rounding down and the width rounding up;
match the root.

* Equivocation = two Releases of one member for conflicting tags (same
  kind and lane, different outcomes). 2(d+2) Keccak calls. Deduplicate
  penalties by member, chain, epoch, kind and lane.
* DuplicateSlot = two LeafOpenings (member || T || H(seed) || H(key) || index
  || depth || siblings, 114 + 32d bytes) of one member, same tag,
  different indices. An honest tree has one leaf per slot. A release whose
  key hash differs from the policy's key for that member, with the
  published key, is such a pair.
* FraudProof = one Release whose seed does not regenerate a key hashing to
  its own committed H(key). Needs ML-KEM key generation.

Between them a verified release either opens its wraps or is evidence
against its member. Neither evidence type dates a disclosure or detects
private early decryption by a quorum.

The test vector in `tests/protocol.rs` uses master 0x31 repeated 32 times,
member 10, chain 42, epoch 7 and own-chain tags (100,0), (100,1), (101,1).
It comes from `research/vectors.py`, which uses hashlib, PyCryptodome and
kyber-py.

### Lanes

A resolution (kind, outcomes, deadline, verifier parameters) is founded
once per (kind, lane) and hashed as D(`pqtr/v2/resolution` || kind:u8 ||
outcomes:u32 || deadline:u64 || length:u32 || parameters). Evidence admits
at most one non-failure outcome before the deadline, and only through a
verifier of the lane's kind; at the deadline an unresolved lane admits its
last outcome (failure; for a clock lane its only outcome). Admission means
the block that admits the outcome is decided. Operators release exactly the
admitted tag with `Master::resolve`, after their own local commit of that
block (see the timing rule above), which then punctures the lane. Aggregate
tags are never released.

### Linear release

Field p = 2^32 − 5. Order = `pqtr/v2/linear` || T || D(`pqtr/v2/linear-
policy` || t:u16 || ticks:u32 || n:u16 || per member (member || count ||
root || H(key))) || D(context) || y (4 per tick) || n wraps of c_j (1088) ||
share_j ⊕ X(`pqtr/v2/linear-wrap` || ss_j || h_o || j:u32, 4 per tick). Here
y = x + r, share_j = r + Σ_k a_k j^k with t−1 fresh coefficient vectors, and
h_o = D(`pqtr/v2/linear-order` || the order up to and including y || c_1 ||
… || c_n). Every pad is therefore keyed to y and to all n KEM ciphertexts
of its order.

A batch is refused with `RepeatedCiphertext`, by members and by the
combiner, when two of its orders carry the same c_j for the same member j.
A refused batch costs a member nothing: it decapsulates nothing and keeps
its tag. Otherwise a member's release is the tick-wise sum of its shares
over the batch, bound to D(`pqtr/v2/linear-batch` || D(h_o || the order's n
padded shares) each); after it the member punctures the tag. Combining
interpolates Σr from t sums, checks the rest, corrects up to (m − t)/2 wrong
sums by Berlekamp–Welch on a public random combination of ticks, and
returns Σy − Σr.

Both rules answer one attack. A member's sum must hold each order's mask
share once. An outsider who copies an honest order's wraps into orders of
its own makes members add that share again, and the result then holds a
multiple of the honest vector: one copy under y′ in a batch of two gives
2x + y′ − y, and k copies among honest orders pull x out by division once
k + 1 exceeds the others' largest possible sum. Keying the pad stops a copy
under another y or with any other ciphertext. It cannot stop a copy that
changes only padded shares, because up to (m − t)/2 of those are corrected
away, so the batch rule is the one that carries the argument and the keying
makes a wrap meaningless outside its order.

Members here decapsulate ciphertexts that other parties chose and publish a
function of the result. This route therefore relies on IND-CCA security of
ML-KEM, where the rest of the crate needs only IND-CPA.

The batch builder chooses which of two conflicting orders to drop. If it
keeps the first it saw, a party that gets a copy in ahead of the honest
order displaces it. The copy reveals nothing; it counts as the same vector
if only padded shares changed, and spoils the batch like any inconsistent
sharing otherwise. Orders carry no sender identity, so the trader's remedy
is to seal again.

## Threshold argument and limits

For each little-endian 16-bit limb a gate uses an independent polynomial
modulo X^16 + X^12 + X^3 + X + 1 over GF(2) with t−1 coefficients. For r < t
distinct nonzero points the nonconstant columns are a Vandermonde matrix
times an invertible diagonal, so with uniform coefficients the exposed
shares are uniform whatever the secret. A unit test checks this exactly
for the implemented map, as a GF(2) rank condition, and checks the same
condition for every unauthorized set of small formulas.

Here the coefficients are X outputs keyed by K, not fresh randomness, so
share privacy holds in the random-oracle model: until someone queries X on
K the coefficients and coins are uniform. Count the union of compromised
members and released members of each roster's tag. Secrecy further assumes
honest independent setup, IND-CPA of ML-KEM's K-PKE (validators never
decapsulate on request, except in linear release, which needs IND-CCA),
the PRF, hash and committing AEAD. There is no
completed proof for this code and no adaptive post-ciphertext opening bound.

The ciphertext carries one ML-KEM ciphertext per leaf. Sharing the
encryption randomness across members (one K-PKE "u" for all) would cut a
member's cost from 1120 to about 128 bytes, but is unsafe here: opened or
rogue members' keys reveal the shared randomness. See
`research/shared_randomness.py`.

The field loops use fixed bit masks and public indices. Commitment
comparison uses constant-time equality. Authentication results are
observable. Owned secret buffers use zeroization on drop, and libcrux owns
private key cleanup. Released seeds and returned plaintext belong to the
caller. Compiler temporaries, registers and machine-level timing across
targets have no blanket guarantee.
