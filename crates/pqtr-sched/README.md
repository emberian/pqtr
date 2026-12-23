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
  shares, so that a batch of sealed vectors reveals only its sum (see
  "Linear release" for the three rules this rests on and for what is and
  is not proved);
* ticketed lanes (`Master::commit_ticketed`, `Resolver::found_ticketed`,
  `TicketRelease`): a key per reserved ticket in place of a key per tag,
  so that an order sealed for a block and left out of it stays sealed, also
  after every member is corrupted (see "Ticketed lanes").
* code-indexed slot lanes (`CodeIndex`, `Roster::indexed`,
  `Master::release_indexed`): each member's key for a block is the symbol
  of a Reed–Solomon codeword of the block hash at its position, so two
  blocks of one slot share at most k − 1 members' keys (see "Code-indexed
  slot lanes");
* one-time votes on the same tree (`Voter`, `VoteRecord`, `DoubleVote`),
  erased when used, at each decided height and at the handover (see
  "One-time votes").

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

## Ticketed lanes

With one key per tag, the seed that opens a block's orders opens every
order sealed to that tag, included or not. A ticketed tag has 2^bits keys
per member instead (4,096 by default), one per ticket, all derived below
the tag's node in the member's GGM tree. A sender reserves a ticket before
the block and seals to that ticket's keys. The event is "this ticket is in
the finalized block". A member reads the block's ticket list, never a
ciphertext, releases the minimal set of tree nodes whose leaves are exactly
the listed tickets, and erases the lane.

```rust
use pqtr_core::sig;
use pqtr_sched::*;
# struct Ledger(Vec<[u8; 32]>);
# impl Funding for Ledger {
#     fn charge(&mut self, _: &Reservation, r: &[u8; 32]) -> Result<(), Error> {
#         let at = self.0.iter().position(|x| x == r).ok_or(Error::Unfunded)?;
#         self.0.remove(at);
#         Ok(())
#     }
# }
# fn main() -> Result<(), Error> {
let lane = Tag::round(Slot { chain_id: 1, epoch: 9, round: 31, outcome: 0 });
let bits = 4; // 16 tickets; the default is pqtr_sched::TICKET_BITS = 12
let mut operators = Vec::new();
for id in [5, 17, 400] {
    let master = Master::generate()?;
    let epoch = master.commit_ticketed(id, &[], &[(lane, bits)])?;
    operators.push((master, epoch));
}
// The lane's founding record: 2 of 3 acknowledgers, freeze at height 10.
let ack_keys: Vec<_> = (0..3u8).map(|i| sig::keygen(&[i; 32])).collect();
let admission = Admission::new(ack_keys.iter().map(|k| k.0.clone()).collect(), 2, 10)?;
let mut acks: Vec<_> = ack_keys.into_iter().enumerate()
    .map(|(i, (_, sk))| Acknowledger::new(i as u16, sk)).collect();
let mut chain = Resolver::new(1, 9);
let resolution = Resolution { kind: Kind::OwnChain, outcomes: 2, deadline: 50, verifier: vec![] };
chain.found_ticketed(31, resolution, bits, admission.clone())?;
let mut ledger = Ledger(vec![[1; 32], [2; 32]]);
// Before the freeze: a funded request holds the lowest free ticket, and a
// quorum receipt for it makes it admissible.
let mut reserve = |chain: &mut Resolver, holder, paid: [u8; 32], h: u64| -> Result<_, Error> {
    let r = Reservation { ticket: chain.next_free(lane).unwrap(), holder };
    chain.request(h, &r, &paid, &mut ledger)?;
    // One signature per acknowledger covers all the grants of a block.
    let grants = vec![Grant { reservation: r, funding: paid }];
    let signed = acks[..2].iter_mut()
        .map(|a| a.ack(&admission, &grants, h)).collect::<Result<_, _>>()?;
    chain.acknowledge(h, &Receipt::new(grants, h, signed))?;
    Ok(r)
};
let key = OneTimeKey::generate()?;
let mine = reserve(&mut chain, key.holder(), [1; 32], 1)?;
let other = reserve(&mut chain, [9; 32], [2; 32], 2)?;
// Seal to the keys of the reserved ticket, each checked against its root.
let seal_to = |t: Ticket| {
    let keys: Vec<_> = operators
        .iter()
        .map(|(_, e)| (e.commitment(), e.publish_ticket(t).unwrap()))
        .collect();
    Access::ticket_threshold(t, 2, &keys)
};
let access = seal_to(mine.ticket)?;
let cell = Cell::new(mine, key, access.encrypt(b"auction-3", b"bid")?)?;
let left_out = seal_to(other.ticket)?;
let unseen = left_out.encrypt(b"auction-3", b"other bid")?;
// Block 3 includes the first cell only; block 4 admits the outcome.
chain.admit_cell(3, &cell)?;
struct Decided;
impl Evidence for Decided {
    fn kind(&self) -> Kind { Kind::OwnChain }
    fn outcome(&self, _: &[u8], _: Tag, _: &[u8]) -> Option<u32> { Some(0) }
}
chain.submit(Kind::OwnChain, 31, 4, &[], &Decided)?;
// While block 4 is being voted on, nothing may be released.
assert_eq!(chain.decision(Kind::OwnChain, 31), Err(Error::NotDecided));
chain.commit(4)?;
let decision = chain.decision(Kind::OwnChain, 31)?;
assert_eq!(decision.included(), Some(&[mine.ticket.index][..]));
// Each operator releases the cover of the decided list and erases.
let releases: Vec<_> = operators
    .iter_mut()
    .map(|(m, e)| m.resolve_tickets(e, &decision).unwrap().unwrap())
    .collect();
assert_eq!(access.decrypt(b"auction-3", &cell.ciphertext, &releases)?, b"bid");
assert_eq!(left_out.decrypt(b"auction-3", &unseen, &releases),
           Err(Error::NotIncluded));
// Nothing an operator still holds derives the other ticket's key.
for (m, e) in &operators {
    assert_eq!(m.ticket_release(e, lane, &[other.ticket.index]).err(),
               Some(Error::Punctured));
}
# Ok(())
# }
```

What this rests on, beyond the rest of the crate:
* **Erasure.** A member that keeps its pre-release state, or is corrupted
  before it releases, can still open every ticket of the lane; t of them
  open an excluded order. The claim is about members that erased.
* **One holder per ticket.** Whoever gets a ticket listed gets its keys
  released. A ticketed lane in `Resolver` holds each ticket for one funded
  request, admits a cell only for a ticket whose quorum receipt (t of m
  acknowledgers, 2t > m, dated before the lane's freeze) is on record, and
  lists it only with a ciphertext that names it and that the holder's
  admission key signed. Two receipts for one ticket and two holders are
  `DoubleAssignment` evidence naming the acknowledgers that signed both;
  on a chain view that honoured the second, the first holder's excluded
  order opens.
* **Paid reservations.** The chain charges each request through
  `Funding` before it holds the ticket, so exhausting a lane costs one
  charge per ticket. Nothing is refunded.
* **The finalized list.** Members release against a `Decision`, which the
  resolver issues only once the block that admitted the outcome is
  committed locally (the timing rule below); its ticket list is the cells
  of the admitted outcome. A member whose cover reaches a ticket outside
  it, or any ticket of an outcome that lost, has published evidence
  against itself, which `Resolver::verify_excluded` checks.
* **Checked keys.** A sender must check every fetched ticket key against
  the member's root (`Roster::ticketed` does, and refuses the roster on one
  bad key). A server that answers with keys of its own making would
  otherwise recognize the order sealed to them.

What it does not give:
* The reservation, the ticket in the header and the admission key are
  public. Sender anonymity needs admission keys that are unlinkable to
  their buyer, reservations that travel as anonymously as the ciphertext,
  and a private way to fetch one ticket's keys out of 2^bits. None of that
  is here. Admission keys are one-time, so two cells never share one;
  a request still names the funding that paid for it.
* An included order is opened to everyone, as before.
* The price of a reservation is the chain's: `Funding` only charges it.
* Rogue keys: a member may still commit a copy of another member's key.

Cost at 4,096 tickets and n = 100 members (measured by
`examples/ticket_sizes.rs`): a member generates 4,096 keys per ticketed
tag; a sender fetches n keys with paths (1,655 bytes each); the ciphertext
grows by 5 bytes; a cell adds its reservation and a one-time signature,
686 bytes. A member's release for a prefix of 1,024 tickets is
one node and two hashes, 192 bytes. For 1,024 tickets scattered at random
it is about 892 nodes and 1,543 hashes, 82 kB, so 8.2 MB over all members.

### Sealed lanes

A lane of kind `Sealed` is ticketed and never released. Reservation, cells
and the decision are those of any ticketed lane; the lane has one outcome
and only the clock closes it. What differs is the member's side:

* While the lane is open a member takes a ticket's seed for itself
  (`Master::sealed_seed`) and uses the key privately, for example to read
  what the ticket's holder sent it and to answer.
* `Master::ticket_release` and `Master::release` refuse a sealed tag.
  `Master::resolve_tickets`, the release rule, publishes nothing on a sealed
  lane whatever the decision lists, and erases the lane.
* A seed that gets out is evidence against its member: `SealedOpening` is
  the published key of a ticket with a seed that generates it, checked with
  one ML-KEM key generation (`Resolver::verify_sealed` also checks the
  lane's founding). An honest member has no way to make one after the lane
  closes, and no reason to before.
* The leaf of a sealed tag commits the ticket keys and no function of a
  seed. Where a released ticketed tag's leaf holds the commitment to its
  seed leaves, a sealed tag's holds one fixed value (`sealed_seeds()`), and
  no tree over its seeds is built. A sealed ticket's key decapsulates what
  others send, and half of an ML-KEM seed is the value z that decapsulation
  hashes with a malformed ciphertext; a hash of the seed in public beside
  such a key is outside what the hiding argument for seed hashes covers,
  which is about keys nobody decapsulates with before their seed is
  public. This is the rule of the Aggregate leaf, for the same reason. A
  sender (`PublishedTicketKey::verify`) and a registry that derives rows
  (`TicketColumn::verify`) refuse a sealed tag's keys under a leaf that
  holds anything else in that field (`SeedCommitted`).
  `Master::sealed_seed` recognizes a master that is not the schedule's by
  generating the key pair and comparing its public key with the committed
  one, since there is no seed hash to compare with.

A sealed tag cannot be committed without tickets, and a sealed lane cannot
be founded without them.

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
  4 notarized, 5 aggregate, 6 sealed. The path of T is chain, epoch, kind, lane,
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
  fresh coins. Let h = D(header, c_R included). Both the roster names and
  the context digest are read from the header with no release
  (`sealed_to`, `sealed_under`).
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

### Tickets

N, the name of ticket j of tag T in a space of 2^bits, is
(0x80 | kind):u8 || S || bits:u8 || j:u32, 46 bytes, with bits ≤ 20 and
j < 2^bits. Aggregate tags have no tickets. A roster sealed to a ticket is
named N wherever a plain roster is named T: in the policy and in the
header. A reader tells them apart by the high bit of the first byte.

* Keys. Ticket j's node is the GGM node at the tag's path followed by j in
  `bits` bits, most significant first. Seed_j = X(`pqtr/v2/ticket-seed` ||
  node || member:u32 || T || bits:u8 || j:u32, 64 bytes), used whole as
  ML-KEM-768 key generation coins.
* Commitment. Seed leaf j = H(`pqtr/v2/ticket-seed-leaf` || j:u32 ||
  Seed_j). Key leaf j = H(`pqtr/v2/ticket-key-leaf` || j:u32 || H(key_j)).
  Each set of 2^bits leaves is a tree with the usual parents. The tag's
  Leaf is the ordinary one with H(seed) replaced by H(`pqtr/v2/ticket-
  seeds` || bits:u8 || seed root) and H(key) by H(`pqtr/v2/ticket-keys` ||
  bits:u8 || key root). The registry record is unchanged. A sealed tag
  (kind 6) has no seed leaves and no seed root: the field that replaces
  H(seed) is H(`pqtr/v2/sealed-no-seed`), 22 bytes hashed, the same for
  every member, tag and bits.
* Published ticket key = member:u32 || N || key (1184) || the leaf's seed
  field (32) || the key leaf's `bits` siblings || the Leaf's index:u32 ||
  depth:u8 || siblings; 1271 + 32(bits + d) bytes. For a sealed tag the
  seed field must be H(`pqtr/v2/sealed-no-seed`); the format is the same.
* Ticket release = member:u32 || T || bits:u8 || count:u32 || per cover
  node (depth:u8 || index:u32 || node, 37 bytes) || count:u32 || multiproof
  hashes || the leaf's key field (32) || index:u32 || depth:u8 || siblings;
  91 + 37·nodes + 32·(hashes + d) bytes. The cover is the minimal set of
  nodes whose leaves are the included tickets: left to right, disjoint, no
  two nodes that their parent would replace; any other form is refused.
  The multiproof lists, level by level from the leaves and left to right,
  each sibling hash that the included leaves do not themselves rebuild.
  Verify: derive every Seed_j below every node, fold the seed leaves with
  the multiproof to the seed root, form the Leaf and fold its path. This
  needs X and H and no ML-KEM operation.
* Opening a ciphertext sealed to ticket j: a member's release counts only
  if a cover node reaches j and the Seed_j it derives regenerates exactly
  the key in the policy. The opener does not need the multiproof.
* Admission keys are one-time WOTS+C keys (`OneTimeKey`): 24 chains of
  24-byte values, w = 256, digest digits with a fixed sum of 3,060. With
  seed s: P = X(`pqtr/v2/ots-public-seed` || s, 24 bytes); chain i starts
  at X(`pqtr/v2/ots-secret` || s || i:u8, 24 bytes); a step at position p
  is X(`pqtr/v2/ots-chain` || P || i:u8 || p:u8 || x, 24 bytes); the
  chain end is position 255. holder = H(`pqtr/v2/ots-key` || P || the 24
  ends). To sign a 32-byte m, take the least salt:u64 for which the 24
  bytes X(`pqtr/v2/ots-digest` || P || salt || m) sum to 3,060, and
  publish P || salt || chain i at position digit i, 608 bytes. A verifier
  walks each chain to 255 and compares the holder.
* Reservation = N || holder (32). A lane's founding record is
  D(`pqtr/v2/ticketed-resolution` || resolution || bits:u8 ||
  threshold:u16 || freeze:u64 || m:u16 || the m ML-DSA-65 acknowledger
  keys), with 2·threshold > m. Grant = Reservation || funding (32), leaf
  D(`pqtr/v2/ticket-grant` || Grant) of a Merkle tree over the grants of a
  block. Ack = signer:u16 || ML-DSA-65 signature (3309), context
  `pqtr/v2/ticket-acks`, over D(`pqtr/v2/ticket-acks` || root ||
  count:u32 || height:u64). Receipt = height:u64 || count:u32 || the
  Grants || acks:u16 || acks in ascending signer order; valid with at
  least one grant, at least threshold distinct valid acks and height below
  the freeze. Excerpt = Grant || root || count:u32 || index:u32 ||
  depth:u8 || siblings || height:u64 || the acks: one grant of a receipt.
* Cell = Reservation || one-time signature (608) || ciphertext, the
  signature by the holder's key over D(`pqtr/v2/ticket-cell` ||
  Reservation || D(ciphertext)). A cell is valid if the signature
  verifies against the holder and every roster of the ciphertext with the
  reservation's tag is named N, at least one. A cell adds 686 bytes.
* Chain order for a ticketed lane, all before the freeze except the cell:
  a request (Reservation, funding reference) is charged and holds its
  ticket; a Receipt that grants it to that holder for that funding makes it
  admissible, and is refused whole if any of its grants is not on record; one
  cell per ticket is admitted until the lane's outcome is. The decision's
  list is the admitted outcome's tickets with a cell.

Evidence about tickets:

* Ticket opening = member:u32 || N || Seed_j (64) || the leaf's key field
  (32) || the seed leaf's `bits` siblings || index:u32 || depth:u8 ||
  siblings; 151 + 32(bits + d) bytes. Verify with bits + d + 3 calls of H.
  Anyone can cut one out of a release; nobody without Seed_j can make one.
* ExcludedTicket = one ticket opening, checked against the finalized
  ticket list of its tag: the ticket is not in the list.
* TicketEquivocation = two disclosures of one member under conflicting
  tags, each 0x00 || Release or 0x01 || ticket opening. Two disclosures
  under one tag are not evidence: a release contains every smaller cover.
* DuplicateSlot applies to ticketed leaves as it stands, with the two
  fields above in place of the hashes.
* TicketFraud = ticket opening || H(key_j) || the key leaf's `bits`
  siblings, where Seed_j does not generate a key with that hash. Needs
  ML-KEM key generation.
* DoubleAssignment = two Excerpts for one N with different holders. Both
  hold a quorum, so the acknowledgers in both signed two holders for one
  ticket; verification returns them. Needs ML-DSA verifications.

Between them a verified ticket release either opens the wraps of its
tickets or is evidence against its member, as for slot releases.

### Ticket rows

A second commitment to the same ticket keys, across members. It is derived
from public data and adds nothing to a member's own commitment.

* Column = member:u32 || T || bits:u8 || the 2^bits hashes H(key_j) || the
  leaf's seed field (32) || the Leaf's index:u32 || depth:u8 || siblings.
  Verify: rebuild the key tree from the hashes, form the Leaf, fold its
  path. H only.
* Row j over members m_0 < m_1 < … (n of them, position = rank): entry i =
  H(`pqtr/v2/ticket-row-key` || m_i:u32 || H(key of m_i for j)); the
  entries form a tree with the usual parents; row leaf j =
  H(`pqtr/v2/ticket-row-leaf` || j:u32 || n:u32 || entries root); the 2^bits
  row leaves form a tree.
* Row record = T || bits:u8 || n:u16 || the n member ids:u32 || rows root.
  The registry authenticates it as it authenticates a registry record,
  after deriving it from columns it has verified.
* Row opening = N || n:u16 || k:u16 || the k positions:u16 (left out when
  k = n) || the k keys (1184 each) || count:u16 || multiproof hashes of the
  opened entries in the row || the row leaf's `bits` siblings;
  52 + 1184k + 32(hashes + bits) bytes for k = n. A roster built from a
  row opening has the policy digest of the roster built from the members'
  published ticket keys.
* RowFraud = N || position:u16 || the entry's key hash || depth:u8 || the
  entry's siblings in the row || the row leaf's `bits` siblings || the
  member's own H(key_j) || its `bits` siblings in the member's key tree ||
  the leaf's seed field || index:u32 || depth:u8 || siblings. Valid if both
  paths verify, against the row record and against the registry record of
  the member at that position, and the two key hashes differ. It refutes
  the row record, not the member.

### Admission

* Class = id:u16 with a payload length L. A cell's plaintext is
  len:u32 || payload || zeros, 4 + L bytes; a frame of another length or
  with a fill that is not zero is refused. Every public ciphertext of a
  class under one policy has one length.
* Purchase = account (32) || class:u16 || epoch:u64 || per key one hidden
  value. Under the pad mint a hidden value is holder XOR pad, 32 bytes.
  Under a cascade of m mixers it is, from the outside in, per mixer an
  ML-KEM-768 ciphertext c (1088) to the mixer's key and the body sealed
  under X(`pqtr/v2/mint-layer` || shared secret || c, 32 bytes) with
  associated data `pqtr/v2/mint-layer`, around the 32-byte holder;
  32 + 1136m bytes. Layer i's encapsulation coins are
  X(`pqtr/v2/mint-layer` || coins || holder || i:u32, 32 bytes).
* Key list of a class and epoch: the opened holders in ascending order,
  each once.
* Spend = class:u16 || epoch:u64 || T || holder (32) || one-time signature
  (608) over D(`pqtr/v2/admission-spend` || class || epoch || T ||
  holder); 691 bytes. The key that signed is the listed key; it is
  recovered from the signature. Funding reference =
  D(`pqtr/v2/admission-spend-ref` || Spend). The list charges a
  reservation whose tag and holder the posted spend names, once per
  listed key.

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
and sealed tags are never released. An aggregate lane (`Resolver::found_aggregate`) has
one outcome and resolves to a batch: the block that lists the orders of a
linear release fixes their batch digest (`Resolver::submit_batch`), before
the deadline and at most once, and the lane's `Decision` carries it.

### Linear release

Field p = 2^32 − 5. Order = `pqtr/v2/linear` || T || D(`pqtr/v2/linear-
policy` || t:u16 || ticks:u32 || n:u16 || per member (member || count ||
root || H(key))) || D(context) || y (4 per tick) || n wraps of c_j (1088) ||
u_j (4 per tick). Here y = x + r, share_j = r + Σ_k a_k j^k with t−1 fresh
coefficient vectors, h_o = D(`pqtr/v2/linear-order` || the order up to and
including y || c_1 || … || c_n), and u_j = share_j + v_j mod p in every
tick. The pad v_j is T uniform field elements: the 32-bit words below p of
X(`pqtr/v2/linear-wrap` || ss_j || h_o || j:u32 || b:u32) for b = 0, 1, …,
in order, where block b is read for 8 words more than are still missing
and a word at or above p is skipped. A member unpads by subtraction. Every
pad is keyed to y and to all n KEM ciphertexts of its order. Every word of
y and of every u_j is below p.

A batch is refused by members and by the combiner, before anyone
decapsulates, in two cases: with `InvalidEncoding` when an order has a
word at or above p, and with `RepeatedCiphertext` when two orders carry the
same c_j for the same member j. Both are functions of the batch's bytes,
so every member reaches the same answer, and a refused batch costs a
member nothing: it keeps its tag. Otherwise a member's release is the
tick-wise sum of its shares over the batch, bound to D(`pqtr/v2/linear-
batch` || D(h_o || the order's n padded shares) each); after it the member
punctures the tag. No step of a member's sum can fail, so no member's
refusal depends on what it decrypted. Combining interpolates Σr from t
sums, checks the rest, corrects up to (m − t)/2 wrong sums by
Berlekamp–Welch on a public random combination of ticks, and returns
Σy − Σr.

One batch per tag, the same for every member. `Master::release_sum` takes
the `Decision` of the tag's aggregate lane and refuses, with `WrongBatch`
and before it decapsulates, every batch whose digest is not the one the
decision carries. A decision exists only after the local commit of the
block that fixed the batch, so agreement on that block gives every honest
member the same batch. Without this rule t members that summed a batch and
t members that summed it without one order would between them release that
order: both totals decode and their difference is its mask. Puncturing does
not prevent that; it limits each member to one sum, not all members to one
batch.

A release is signed. The leaf of an Aggregate tag commits, where other
leaves commit a seed hash, the holder of a one-time key (`ots`) derived as
X(`pqtr/v2/sum-key` || node || member || tag) from the tag's node; no hash
of an Aggregate seed is published. The signature covers D(`pqtr/v2/linear-
sum` || batch digest || sum). `LinearPolicy::verify_sum` checks one release,
`combine` refuses a release that does not verify, two differing releases of
one member are a `SumEquivocation`, and `Resolver::verify_wrong_batch`
convicts a member by one signed release for a batch its lane did not fix.
A signed sum is its member's statement, not a correct sum: a builder that
replaces a padded share of an order moves that member's sum by the
difference, which it knows, and the decoder drops the sum.

Three rules answer two attacks. A member's sum must hold each order's mask
share once, and whatever else the batch builder makes it hold must be
something the builder could compute without the share.

- *Copies in the same batch.* An outsider who copies an honest order's
  wraps into orders of its own makes members add that share again, and the
  result then holds a multiple of the honest vector: one copy under y′ in a
  batch of two gives 2x + y′ − y, and k copies among honest orders pull x
  out by division once k + 1 exceeds the others' largest possible sum.
  Keying the pad stops a copy under another y or with any other
  ciphertext. It cannot stop a copy that changes only padded shares, so
  the batch rule is the one that carries this argument, and the keying
  makes a wrap meaningless outside its order.
- *A copy in place of the original.* The padded shares are outside h_o (a
  pad cannot key itself) and the batch rule compares KEM ciphertexts, so a
  copy that changes only padded shares is admitted when the original is
  left out.
  Because the pad is added in the field, the member whose padded share
  went from u to u′ sums s + (u′ − u): its sum moves by a public amount,
  which an order of the builder's own could have added as well. As first
  built the pad was XORed into the bytes of the share. The member then
  summed s ⊕ δ, which is not s plus a constant: with every bit flipped it
  is 4 − s mod p, the member's sum missed the polynomial through the other
  members' sums by 4 − 2s, and that gave s. With t − 1 corrupted members,
  or with t members flipped and n ≥ 2t, the order's vector came out alone
  while the batch result stayed correct (run against that code; kept as
  tests, see `docs/reports/pqtr-a-2.md`).

The padded shares are not authenticated to the member (no tag under ss_j).
A tag would be checked with a secret, so a member's refusal would depend
on what it decrypted, and members could then disagree about whether a
batch gets a release at all. The batch digest does cover the padded shares:
a release names the exact bytes its member summed.

Members here decapsulate ciphertexts that other parties chose and publish a
function of the result. This route therefore relies on IND-CCA security of
ML-KEM, where the members' keys in the rest of the crate need only IND-CPA.
The statement for this route is machine-checked (Isabelle/CryptHOL,
theories `Route_M`, `Route_M_CCA`, `Route_M_Code` and `Route_M_Tags`, with
the consensus-release paper; theorem `route_m_seeded_ind_cca`): against an
adversary that sees the honest orders, chooses the batch (honest orders
verbatim, altered, dropped or repeated, and its own), holds fewer than t
members' keys from the start and every honest member's punctured state,
the signed sums that the honest members release for that one batch show
the honest vectors only through their sum over the honest orders in the
batch. The game has the keys from each member's tree with no seed hash, the
dealer's mask and coefficients from one seed per order, and the pad by
field addition, as built here. The bound is one single-key IND-CCA term per
honest encapsulation (one challenge, then one list of decapsulation
queries), the pad function as a PRF under many keys, collision resistance
of the order digest, the tree's generator terms, the dealer's expansion
as a generator, and the KEM's probabilities of a failed decapsulation and
of two equal ciphertexts. `route_m_tags` extends it to several tags played
one after another at a factor of the number of tags. It rests on the one
batch that this crate now enforces. It does not cover error correction, a
member corrupted between key generation and its release, or tags whose
orders and batches interleave.

The batch builder chooses which of two conflicting orders to drop. If it
keeps the first it saw, a party that gets a copy in ahead of the honest
order displaces it. A copy that changes only padded shares moves those
members' sums by public amounts: up to (m − t)/2 such members are
corrected away and the result is that of the original, and more of them
spoil the batch like any inconsistent sharing. Orders carry no sender
identity, so the trader's remedy is to seal again.

## Code-indexed slot lanes

A slot lane with a ticket space of 2^m keys (`Master::commit_ticketed`) can
be read through a Reed–Solomon index (`CodeIndex`): member i of the
committee uses, for a block hash `id`, the leaf P_id(α_i), where P_id has
the 256 bits of `id` as its k = ⌈256/m⌉ coefficients over GF(2^m) and α_i
is the field element i. GF(2^8) (k = 32) serves up to 256 members, GF(2^9)
(k = 29) up to 512, GF(2^11) (k = 24) up to 2,048. Two different block hashes
share the leaf of at most k − 1 members, whatever they are, because their
difference is a nonzero polynomial of degree below k. A sender seals to
each member's own leaf (`Roster::indexed`, `Access::indexed_threshold`;
the header names the roster `RosterName::Indexed`). A member that holds a
block of the slot as decided releases its one leaf and erases the slot
(`Master::release_indexed`), so a proposer that signs two blocks for the
slot gets, for the block that lost, the keys of at most f corrupt members
and k − 1 honest ones: the twin stays closed for every threshold
t ≥ f + k (74 at N = 128, f = 42), with no rule about equivocation and no
assumption beyond the block hash. If honest members release for r
different blocks of the slot the count is f + r·(k − 1); that needs the
confirmation rule to fail. Two leaves of one indexed slot from one member
are evidence (`IndexedEquivocation`). What it gives up: one release opens
every ciphertext addressed to the block, also those of tickets the
bitfield left out. `tests/indexed.rs` runs the twin at N = 128;
`research/codeindex_params.py` recomputes the parameters.

## One-time votes

`Voter` gives a validator one-time votes at positions (epoch, height,
view, kind) of its own master: tags of `Kind::Vote` with the height as
lane and view·4 + kind as outcome. A Notarize vote and the epoch's one
Handover are WOTS+C signatures on a digest (`ots.rs`, now with w = 16, 32
or 256, `Winternitz`); Finalize and Skip are the release of the
position's seed. The `VoteRecord` root over all positions is what a
handover lists. Voting erases the position; `Voter::decide` erases a
height, views never voted in included; the handover erases the epoch's
vote subtree (`Master::puncture_kind`), leaving the master's slot keys
alone. Two signatures at one position on different digests are evidence
(`DoubleVote`). Measured on one core of the bench host
(`research/out/votes-bench.out`): verifying a vote takes 209 µs at w = 16,
352 µs at w = 32 and 1.73 ms at w = 256, against 95 µs for pqtr-core's
ML-DSA-65 in the same binary; a digest-free vote takes 3.5 µs. The chain
steps are this crate's SHAKE256, about 0.57 µs each; a faster hash is the
thing to change before these are used at hundreds of votes per height.

### Erasure that is durable before anything leaves

Every rule that erases a position before it gives out what the position
held (`Master::release_indexed`, `Voter::vote`, `Voter::decide`) hands
the erased state to a `Durable` store and returns nothing unless the
store confirms. A node killed after the write and before the send has
lost that one message and cannot make it again; a node restored from an
older copy can, and is convicted by what it sends (`tests/votes.rs`,
`a_restart_at_any_point_never_uses_a_position_twice`). The older release
rules (`Master::resolve`, `Master::resolve_tickets`) leave persisting to
the caller, as before.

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
decapsulate on request, except in linear release, which needs IND-CCA; a
recipient and a cascade mixer also decapsulate ciphertexts that others
chose, and whether the result opened can show, so their keys need IND-CCA
as well),
the PRF, hash and committing AEAD.

What is machine-checked (Isabelle/CryptHOL, session `Consensus_Release_A`
of the consensus-release paper's theory tree; each statement is about a
game, and the reports under `docs/reports/` set each game against this
code):
- the envelope against members fixed before the keys, with the derivation
  hash a random oracle (`rom_secrecy`), with seeds from the members' trees
  (`ggm_secrecy`) and with the published seed hashes a random oracle
  (`leaf_secrecy`, `leaf_ggm_secrecy`);
- the envelope against members corrupted after the ciphertext, by seed or
  by tree node, with the pad, derivation and seed hashes random oracles
  (`adaptive_secrecy`, `adaptive_secrecy_ggm`, `adaptive_hash_secrecy_ggm`).
  The bound has no factor in the number of queries on its computational
  terms and guesses nothing. Several ciphertexts cost a factor in their
  number, with corruption after the last one (`multi_hash_secrecy_ggm`);
- tickets, with the ticket named by the adversary, several ciphertexts,
  and the seed-leaf hash a random oracle (`hticket_adaptive_secrecy`,
  `hticket_multi_secrecy`); a policy per challenge from a finite list, at
  a factor in the list's length (`ticket_policy_secrecy`); members
  corrupted between the ciphertext and the resolution, the ticket fixed
  or named by the adversary (`ticket_late_secrecy`,
  `ticket_late_named_secrecy`);
- linear release (see "Linear release" above): `route_m_seeded_ind_cca`,
  tags that interleave (`route_m_interleaved_ind_cca`), and members
  corrupted after the keys and the sealed orders until the batch is
  fixed, with the pad a random oracle and no factor in the size of the
  committee (`lro_secure`);
- a recipient key with a decryption oracle and several ciphertexts
  (`recipient_multi_cca`), and a mixer cascade with one honest mixer
  (`cascade_unlinkable_layer`).

What is not: the code-indexed lanes, whose secrecy against a block
chosen after the keys rests on the argued (key, position) form of the
adaptive result and is not machine-checked; one-time votes; a policy chosen after the keys at a bound in the number of
keys and their occurrences (checked only as a sum over a fixed family of
policies, `policy_secrecy`); corruption between two challenge
ciphertexts; late corruption in linear release with the key tree, or
after the batch is fixed; quantum queries;
recipient anonymity; robustness of the cascade; any statement for the
mempool prototype's pads and private delivery. The proofs model hashes
with different labels as independent oracles and ML-KEM as an abstract
KEM; erasure is assumed to erase.

The ciphertext carries one ML-KEM ciphertext per leaf. Sharing the
encryption randomness across members (one K-PKE "u" for all) would cut a
member's cost from 1120 to about 128 bytes, but is unsafe here: opened or
rogue members' keys reveal the shared randomness. See
`research/shared_randomness.py`.

The field loops use fixed bit masks and public indices. Commitment
comparison uses constant-time equality. Authentication results are
observable. Owned secret buffers use zeroization on drop, and libcrux owns
private key cleanup. A puncture builds the new node list from copies and
drops the old one with its nodes in place, so every node value the master
held is wiped where it was stored before that memory is freed; a test
allocator checks this on every freed block (`tests/erasure.rs`). As first
built the nodes were moved out of the list, the wipe hit the moved copies,
and the punctured ancestor and subtree stayed in the freed buffer. Released
seeds and returned plaintext belong to the
caller. Compiler temporaries, registers and machine-level timing across
targets have no blanket guarantee.
