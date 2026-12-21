# Committed ML-KEM schedules

Each member makes a public schedule for an enumerated epoch: one ML-KEM-768
key per slot, committed in one Keccak-256 tree. Senders choose rosters, which
may come from different registries, chains and slots, and a monotone formula
of threshold gates over their members. One seed release serves every
ciphertext addressed to that member and slot. Members never need a
ciphertext, a decryption service, or any setup shared with other members.
This is an unaudited library.

```rust
use pqtr_sched::{Access, Error, Formula, Master, Roster, Slot};
# fn main() -> Result<(), Error> {
let slot = Slot { chain_id: 1, epoch: 9, round: 30, outcome: 0 };
let slots = [slot, Slot { outcome: 1, ..slot }];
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
provision it from secret storage with `Master::from_secret`. A compromised
master opens every covered slot in both time directions. Authenticate the
member ID, chain, epoch, slot count and root together before accepting keys
or evidence. A caller-supplied root alone proves nothing about a staked
identity. Enforce the voting and disclosure rule externally. Two registries
that share a chain ID must not share member IDs.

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
D is SHA3-256 and X is SHAKE256. Slots are sorted by round then outcome
and are unique within one chain and epoch.

* S = `pqtr/v1/slot` || chain:u64 || epoch:u64 || round:u64 || outcome:u32.
* Seed = X(`pqtr/v2/seed` || master || member:u32 || S, 64 bytes), used
  whole as deterministic ML-KEM-768 key generation coins.
* Leaf = H(`pqtr/v2/slot-leaf` || member:u32 || S || H(seed) ||
  H(1184-byte key)). Parents = H(`pqtr/v1/node` || left || right).
  Duplicate an unpaired last node at each level. A singleton root is the
  leaf itself. The registry record is (member, chain, epoch, count, root).
* Policy = `pqtr/v2/policy` || r:u8 || per roster (S || n:u16 || per member
  (member:u32 || count:u32 || root || H(key))) || formula. The formula is in
  preorder: a gate is 0x01 || k:u16 || c:u16 followed by its c children; a
  leaf is 0x00 || roster:u16 || position:u16. A lone leaf is encoded as a
  1-of-1 gate. Leaves are numbered in preorder from zero.
* Header = `pqtr/v2/sched` || r:u8 || the r roster slots || D(policy) ||
  D(`pqtr/v2/context` || sender context). Let h = D(header).
* K is 32 fresh random bytes. Gate g (preorder, root 0) with k of c
  children takes k−1 coefficients X(`pqtr/v2/coefficients` || K || h ||
  g:u32, 32(k−1) bytes) and shares its secret at x = 1..c as below; the
  root's secret is K, a child gate's secret is its share.
* Leaf l: coins = X(`pqtr/v2/encapsulation` || K || h || l:u32, 32 bytes);
  (c, ss) = ML-KEM-768.Encaps(key, coins); wrap = c (1088 bytes) ||
  share ⊕ X(`pqtr/v2/wrap` || ss || h || l:u32, 32 bytes).
* Body key = X(`pqtr/v2/body` || K || h || 0:u32, 32 bytes). Wire = header
  || wraps in leaf order || X(`pqtr/v1/key-commit` || body key, 32 bytes)
  || ChaCha20-Poly1305 ciphertext || tag, zero nonce, associated data the
  header and all wraps. Size is 126 + 40r + 1120·leaves + plaintext.
* Opening: admit releases until the formula holds; at each gate take the
  first k satisfied children in order; decapsulate those leaves; interpolate
  up to K; rebuild all wraps from K and require byte equality; open the body.

### Keccak-only evidence

A Release is member:u32 || S || seed (64) || H(key) || index:u32 || depth:u8
|| siblings (32 each), 145 + 32d bytes. Verify: same registry member, chain
and epoch; index below a positive count; d = ceil(log2(count)); fold
Leaf(member, S, H(seed), H(key)) up the path, the index's low bit putting
the running hash on the left for zero; a duplicated last sibling must equal
the running hash; halve the index rounding down and the width rounding up;
match the root.

* Equivocation = two Releases of one member with equal rounds and
  different outcomes. 2(d+2) Keccak calls. Deduplicate penalties by member,
  chain, epoch and round.
* DuplicateSlot = two LeafOpenings (member || S || H(seed) || H(key) || index
  || depth || siblings, 113 + 32d bytes) of one member, same slot,
  different indices. An honest tree has one leaf per slot. A release whose
  key hash differs from the policy's key for that member, with the
  published key, is such a pair.
* FraudProof = one Release whose seed does not regenerate a key hashing to
  its own committed H(key). Needs ML-KEM key generation.

Between them a verified release either opens its wraps or is evidence
against its member. Neither evidence type dates a disclosure or detects
private early decryption by a quorum.

The test vector in `tests/protocol.rs` uses master 0x31 repeated 32 times,
member 10, chain 42, epoch 7 and slots (100,0), (100,1), (101,1). It comes
from `research/vectors.py`, which uses hashlib, PyCryptodome and kyber-py.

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
members and released members of each roster's slot. Secrecy further assumes
honest independent setup, IND-CPA of ML-KEM's K-PKE (validators never
decapsulate on request), the PRF, hash and committing AEAD. There is no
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
