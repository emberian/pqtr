# Committed ML-KEM schedules

Each validator makes a public schedule for an enumerated epoch. Senders
choose an ordered roster and a threshold. One seed release serves every
ciphertext addressed to that member and slot. Validators never need a
ciphertext or a decryption service. This is an unaudited library.

```rust
use pqtr_sched::{Access, Error, Master, Slot};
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
let access = Access::new(slot, 2, &public)?;
let ct = access.encrypt(b"auction-3", b"bid")?;
// After the voting rule authorizes this outcome, two operators disclose.
let releases = [2, 0].map(|i| {
    let (master, epoch) = &operators[i];
    master.release(epoch, slot).unwrap()
});
assert_eq!(access.decrypt(b"auction-3", &ct, &releases[..1]),
           Err(Error::InsufficientReleases));
assert_eq!(access.decrypt(b"auction-3", &ct, &releases)?, b"bid");
# Ok(())
# }
```

## Trust boundary

Give each member an independent random 32-byte master. For persistence
provision it from secret storage with `Master::from_secret`. A compromised
master opens every covered slot in both time directions. Authenticate the
member ID, chain, epoch, slot count and both roots together before accepting
keys or evidence. The registry fixes one record per member per epoch and
the allowed slot enumeration. A caller-supplied root alone proves nothing
about a staked identity. Enforce the voting and disclosure rule externally.

The public key list and its proofs may be untrusted. Access checks member
IDs, slots, key paths and libcrux key validity and rejects repeated IDs or
keys. It caches the ordered keys and roots. A release must match both the
seed commitment and the cached key at the same position to open a share.
A mismatched schedule cannot be detected from the two roots alone before
release. With an honest sender, any t correct members suffice even with
extra bad openings. Rate limit untrusted candidate lists in the caller.
Withholding by more than n−t members can stall opening. No library check
makes a malicious sender distribute consistent shares.

## Wire contract

All integers are unsigned little-endian. All quoted tags are ASCII without
a terminator. Concatenation has no separators. H is original Keccak-256,
D is SHA3-256 and X is SHAKE256. Slots are sorted by round then outcome
and are unique within one chain and epoch.

* S = `pqtr/v1/slot` || chain:u64 || epoch:u64 || round:u64 || outcome:u32.
* Seed = X(`pqtr/v1/seed` || master || S, 64 bytes). Use all 64 bytes as
  deterministic ML-KEM-768 key generation coins.
* Seed leaf = H(`pqtr/v1/seed-leaf` || S || H(seed)).
  Key leaf = H(`pqtr/v1/key-leaf` || S || H(1184-byte public key)).
  Parents = H(`pqtr/v1/node` || left || right). Duplicate an unpaired
  last node at each level. A singleton root is the leaf itself.
* Header = `pqtr/v1/sched` || S || t:u16 || n:u16 || n member IDs:u32 ||
  D(`pqtr/v1/roster` || concatenated (count:u32 || seed root || key root)
  in that order) || D(`pqtr/v1/context` || sender context).
* For each zero-based position i use a fresh encapsulation. Wrap key =
  X(`pqtr/v1/wrap` || shared secret || S || i:u16 || member ID:u32 ||
  D(header), 32 bytes). Each wrap contains the 1088-byte KEM ciphertext
  followed by the encrypted 32-byte share and 16-byte tag. The KEM
  ciphertext is the wrap's associated data.
* Wire = header || n wraps || X(`pqtr/v1/key-commit` || K, 32 bytes) ||
  encrypted message || 16-byte tag. Body associated data is the entire
  header and all wraps. Both layers use ChaCha20-Poly1305 with a zero
  96-bit nonce and a fresh one-use key. Never reuse a body key.
  Pass the expected context and access policy independently to the opener.

### Keccak-only evidence

An equivocation is exactly two concatenated Release encodings. Offsets are
relative to each opening, with half-open byte ranges.

| Bytes | Field |
|---|---|
| 0..4 | member ID |
| 4..16 | literal `pqtr/v1/slot` |
| 16..24, 24..32, 32..40, 40..44 | chain, epoch, round, outcome |
| 44..108 | seed |
| 108..112 | zero-based leaf index |
| 112 | depth d |
| 113..113+32d | sibling hashes from leaf to root |

For each opening require the same registry member, chain and epoch, a
positive registered count, index below count, and d = ceil(log2(count)).
Start with the seed leaf using exactly bytes 4..44 as S. For each sibling
use the current index low bit to put the running hash on the left for
zero and right for one. Require a duplicated last sibling to equal the
running hash. Halve the index rounding down and width rounding up. Match
both final hashes to the registered seed root. Require equal rounds,
different outcomes, different indices and no trailing bytes. This costs
2(d+2) Keccak calls. Deduplicate penalties by member, chain, epoch and
round, since swapping the openings also gives valid evidence.

The independent test vector uses master 0x31 repeated 32 times, member 10,
chain 42, epoch 7 and slots (100,0), (100,1), (101,1). The seed root is
`4ebf3e4bbcea984cd32df0971e01c0a6e41d52de0705955115a09337bb844940`.
H of the first two releases in order (354 bytes together) is
`89a65ee045c3047f34bc80f62392f2346cc98dbc7de7a2a6fa46c1e8e8157bcd`.

PublishedKey uses the same layout with the 1184-byte key replacing the
64-byte seed. FraudProof is Release || PublishedKey. Verify both paths
at the same slot and index, regenerate the key from the seed and require
a mismatch. This last check needs ML-KEM. Neither evidence type dates
a disclosure or detects private early decryption by a quorum.

## Threshold argument and limits

For each little-endian 16-bit limb use an independent polynomial with
constant term from K and t−1 uniform coefficients, including possible
zeros, modulo X^16 + X^12 + X^3 + X + 1 over GF(2). The x coordinates
are roster positions 1 through n. For r < t distinct points the first r
nonconstant columns are a Vandermonde matrix times an invertible diagonal
of nonzero coordinates. Hence each candidate constant has exactly
65536^(t−1−r) compatible coefficient vectors per limb. The exposed shares
alone are independent of K. For t = 1 there are no subthreshold shares.

Count the union of compromised members and released members of this slot.
Other outcomes have distinct PRF inputs. The full ciphertext also carries
a public key commitment and encrypted shares, so secrecy is computational
and assumes honest independent setup, secure randomness, PRF, KEM, DEM,
hash and committing AEAD behavior. The abstract game idealizes public
keys. The extra seed hashes, paths and concrete associated data here need
their own justification. There is no completed proof for this code or
tight adaptive post-ciphertext opening bound.

The field loops use fixed bit masks and public indices. Commitment
comparison uses constant-time equality. Authentication results are
observable. Owned secret buffers use zeroization on drop, and libcrux
owns private key cleanup. Released seeds and returned plaintext belong
to the caller. Compiler temporaries, registers and machine-level timing
across targets have no blanket guarantee.
