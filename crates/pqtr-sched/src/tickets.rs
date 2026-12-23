//! Ticketed lanes: non-inclusion privacy without identity-based encryption.
//!
//! A ticketed tag has 2^bits ML-KEM keys per member in place of one. Ticket
//! j's key comes from the leaf at j of the GGM subtree below the tag's node.
//! A sender reserves a ticket before the block (`reservation`) and seals to
//! that ticket's keys. The event is "ticket j of this tag is in the
//! finalized block". A member reads the block's ticket list, never a
//! ciphertext, and releases the minimal set of GGM nodes whose leaves are
//! exactly the listed tickets. It then erases the lane. An order that was
//! sealed and not included stays sealed, also against a later corruption of
//! every member, because nothing published and nothing kept derives its
//! ticket's keys.
//!
//! The tag's leaf in the member's tree keeps the usual format. Its seed-hash
//! field commits the root of a tree over the tickets' seed leaves and its
//! key-hash field the root of a tree over the tickets' key leaves. The two
//! trees are separate so that a release is checked without any ML-KEM
//! operation and without one hash per released key: the verifier derives
//! the released seeds and folds their leaves with the multiproof.
//!
//! A tag of kind Sealed is ticketed and never released: its ticket keys
//! decapsulate what others send the member. Such a key has no function of
//! its seed in public. Half of an ML-KEM seed is the value that
//! decapsulation hashes with a malformed ciphertext, so the argument that
//! a seed hash hides the key's secret, which is about keys nobody
//! decapsulates with before the seed is public, does not reach a key with
//! a decapsulation oracle. A sealed tag has no seed tree: the seed-hash
//! field of its leaf is the fixed value [sealed_seeds], and a key or a
//! column whose leaf holds anything else there is refused.
//!
//! Evidence is checked with Keccak-256 alone. Its unit is a [TicketOpening]:
//! one ticket's seed with its path. Anyone holding a release can extract
//! one, and nobody else can make one, so an opening shows that the member's
//! key for that ticket is public.
use crate::envelope::{Disclosure, sealed};
use crate::master::{child, children, wide};
use crate::schedule::{
    Commitment, Epoch, LeafOpening, Member, PublicKey, Release, read_head, read_path,
};
use crate::tag::{Kind, PATH, Tag};
use crate::{Error, master::Wide};
use libcrux_ml_kem::mlkem768 as kem;
use pqtr_core::{
    Hash, Slot, keccak,
    merkle::{self, Path, Tree},
    shake256, take,
};
use zeroize::Zeroizing;

/// The default ticket space: 4,096 tickets per tag.
pub const TICKET_BITS: u8 = 12;
/// Committing a ticketed tag generates 2^bits keys, and checking a release
/// derives up to 2^bits seeds, so the space is bounded.
pub const MAX_TICKET_BITS: u8 = 20;

/// One ticket of a ticketed tag. `bits` is fixed by the lane's founding
/// record; verifiers take it from there, not from the message checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ticket {
    pub tag: Tag,
    pub bits: u8,
    pub index: u32,
}

impl Ticket {
    /// On the wire: (0x80 | kind) || slot || bits || index.
    pub const LEN: usize = Tag::LEN + 5;

    pub fn new(tag: Tag, bits: u8, index: u32) -> Result<Self, Error> {
        let t = Self { tag, bits, index };
        t.valid().then_some(t).ok_or(Error::InvalidAccess)
    }

    pub(crate) fn valid(&self) -> bool {
        self.bits <= MAX_TICKET_BITS
            && self.index >> self.bits == 0
            && !matches!(self.tag.kind, Kind::Aggregate | Kind::Vote)
    }

    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut out = [0; Self::LEN];
        out[..Tag::LEN].copy_from_slice(&self.tag.encode());
        out[0] |= 0x80;
        out[Tag::LEN] = self.bits;
        out[Tag::LEN + 1..].copy_from_slice(&self.index.to_le_bytes());
        out
    }

    pub(crate) fn read(b: &mut &[u8]) -> Option<Self> {
        let [kind] = take(b)?;
        let slot = Slot::decode(&take::<{ Slot::LEN }>(b)?)?;
        let [bits] = take(b)?;
        let index = u32::from_le_bytes(take(b)?);
        let tag = Tag::new(Kind::from_u8(kind ^ 0x80)?, slot);
        Some(Self { tag, bits, index }).filter(Self::valid)
    }
}

/// The node `depth` levels below a tag whose leaves are the tickets
/// index·2^(bits − depth) and up: the tag's path, then `index` in the next
/// `depth` bits, most significant first. Ticket j is at depth `bits`.
pub(crate) fn position(tag: Tag, depth: u8, index: u32) -> Wide {
    let mut w = wide(tag);
    let shifted = match depth {
        0 => 0,
        d => index << (32 - u32::from(d)),
    };
    w[PATH..].copy_from_slice(&shifted.to_be_bytes());
    w
}

/// A subtree of a ticket space: at `depth` below the tag, the `index`-th
/// node from the left.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Span {
    pub depth: u8,
    pub index: u32,
}

/// The minimal set of subtrees whose leaves are exactly the included
/// tickets, left to right. It depends only on the included set, which is
/// public. No subtree in it holds an excluded ticket.
pub fn cover(bits: u8, included: &[u32]) -> Result<Vec<Span>, Error> {
    if bits > MAX_TICKET_BITS || included.iter().any(|&j| j >> bits != 0) {
        return Err(Error::InvalidAccess);
    }
    let mut set = included.to_vec();
    set.sort_unstable();
    set.dedup();
    let mut out = Vec::new();
    // (first ticket, size, depth), left block on top.
    let mut stack = vec![(0u32, 1u32 << bits, 0u8)];
    while let Some((start, size, depth)) = stack.pop() {
        let lo = set.partition_point(|&j| j < start);
        let hi = set.partition_point(|&j| j < start + size);
        if lo == hi {
            continue;
        }
        if hi - lo == size as usize {
            out.push(Span {
                depth,
                index: start / size,
            });
            continue;
        }
        let half = size / 2;
        stack.push((start + half, half, depth + 1));
        stack.push((start, half, depth + 1));
    }
    Ok(out)
}

/// Every leaf `levels` below a node, left to right.
fn expand(node: &[u8; 32], levels: u8) -> Vec<Zeroizing<[u8; 32]>> {
    let mut row = vec![Zeroizing::new(*node)];
    for _ in 0..levels {
        row = row.iter().flat_map(|v| children(v)).collect();
    }
    row
}

/// Key generation coins of one ticket, from its leaf node.
fn ticket_seed(leaf: &[u8; 32], member: Member, tag: Tag, bits: u8, j: u32) -> Zeroizing<[u8; 64]> {
    let mut seed = Zeroizing::new([0; 64]);
    shake256(
        &[
            b"pqtr/v2/ticket-seed",
            leaf,
            &member.to_le_bytes(),
            &tag.encode(),
            &[bits],
            &j.to_le_bytes(),
        ],
        &mut *seed,
    );
    seed
}

fn seed_leaf(j: u32, seed: &[u8; 64]) -> Hash {
    keccak(&[b"pqtr/v2/ticket-seed-leaf", &j.to_le_bytes(), seed])
}

pub(crate) fn key_leaf(j: u32, key_hash: &Hash) -> Hash {
    keccak(&[b"pqtr/v2/ticket-key-leaf", &j.to_le_bytes(), key_hash])
}

/// The seed-hash field of a ticketed tag's leaf. A slot seed is 64 bytes
/// and this preimage is not, so no [Release] opens a ticketed leaf.
fn seeds_commitment(bits: u8, root: &Hash) -> Hash {
    keccak(&[b"pqtr/v2/ticket-seeds", &[bits], root])
}

/// The seed-hash field of a Sealed tag's leaf: a fixed value, the same for
/// every member, tag and ticket space. Nothing computed from a sealed
/// ticket's seed is committed anywhere; the ticket space is bound by the
/// key-hash field.
pub fn sealed_seeds() -> Hash {
    keccak(&[b"pqtr/v2/sealed-no-seed"])
}

/// What the seed-hash field of a ticketed tag's leaf may be where its keys
/// are taken for use: for a Sealed tag, [sealed_seeds] and nothing else.
pub(crate) fn seeds_field(tag: Tag, seeds: &Hash) -> Result<(), Error> {
    if tag.kind == Kind::Sealed && *seeds != sealed_seeds() {
        return Err(Error::SeedCommitted);
    }
    Ok(())
}

/// The key-hash field of a ticketed tag's leaf.
pub(crate) fn keys_commitment(bits: u8, root: &Hash) -> Hash {
    keccak(&[b"pqtr/v2/ticket-keys", &[bits], root])
}

/// The root over one leaf of a ticket tree and its sibling path.
pub(crate) fn single_root(bits: u8, j: u32, leaf: Hash, path: &[Hash]) -> Result<Hash, Error> {
    if path.len() != usize::from(bits) {
        return Err(Error::InvalidEncoding);
    }
    merkle::multiproof_root(1 << bits, &[(j, leaf)], path).ok_or(Error::WrongRoot)
}

/// Ticket j's seed from the tag's node, as [TicketTable::build] makes it,
/// if it generates the key this table holds for the ticket: a node of
/// another master is refused. A sealed table commits nothing of a seed to
/// compare with, so the check is one ML-KEM key generation.
pub(crate) fn sealed_ticket_seed(
    table: &TicketTable,
    node: &[u8; 32],
    member: Member,
    ticket: Ticket,
) -> Result<Zeroizing<[u8; 64]>, Error> {
    let mut leaf = Zeroizing::new(*node);
    for d in 0..ticket.bits {
        leaf = child(&leaf, (ticket.index >> (ticket.bits - 1 - d) & 1) as u8);
    }
    let seed = ticket_seed(&leaf, member, ticket.tag, ticket.bits, ticket.index);
    let key = table
        .keys
        .get(ticket.index as usize)
        .ok_or(Error::WrongSlot)?;
    if kem::generate_key_pair(*seed).pk() != key {
        return Err(Error::WrongRoot);
    }
    Ok(seed)
}

/// One member's public ticket data for one tag: every key and both trees.
/// A Sealed tag has no seed tree.
pub(crate) struct TicketTable {
    pub(crate) bits: u8,
    pub(crate) keys: Vec<PublicKey>,
    pub(crate) key_tree: Tree,
    pub(crate) seed_tree: Option<Tree>,
}

impl TicketTable {
    /// Generate all 2^bits keys below the tag's node.
    pub(crate) fn build(
        node: &[u8; 32],
        member: Member,
        tag: Tag,
        bits: u8,
    ) -> Result<Self, Error> {
        let leaves = expand(node, bits);
        // A sealed tag's seeds are hashed into nothing that is published.
        let sealed = tag.kind == Kind::Sealed;
        let mut keys = Vec::with_capacity(leaves.len());
        let mut key_leaves = Vec::with_capacity(leaves.len());
        let mut seed_leaves = Vec::with_capacity(leaves.len());
        for (j, leaf) in leaves.iter().enumerate() {
            let j = j as u32;
            let seed = ticket_seed(leaf, member, tag, bits, j);
            let pair = kem::generate_key_pair(*seed);
            if !sealed {
                seed_leaves.push(seed_leaf(j, &seed));
            }
            key_leaves.push(key_leaf(j, &keccak(&[pair.pk()])));
            keys.push(*pair.pk());
        }
        let seed_tree = if sealed {
            None
        } else {
            Some(Tree::new(seed_leaves).ok_or(Error::InvalidEpoch)?)
        };
        Ok(Self {
            bits,
            keys,
            key_tree: Tree::new(key_leaves).ok_or(Error::InvalidEpoch)?,
            seed_tree,
        })
    }

    /// The (seed-hash, key-hash) fields of the tag's leaf.
    pub(crate) fn commitments(&self) -> (Hash, Hash) {
        let seeds = match &self.seed_tree {
            Some(tree) => seeds_commitment(self.bits, &tree.root()),
            None => sealed_seeds(),
        };
        (seeds, keys_commitment(self.bits, &self.key_tree.root()))
    }
}

/// One ticket's encapsulation key with its path to the member's root. A
/// sender must check every fetched key this way before sealing: a server
/// that hands out keys of its own making recognizes the order sealed to
/// them, however anonymously it travels.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublishedTicketKey {
    pub member: Member,
    pub ticket: Ticket,
    pub key: PublicKey,
    /// Sibling path of the key leaf, `bits` hashes.
    pub path: Vec<Hash>,
    /// The seed-hash field of the tag's leaf. For a Sealed tag it is
    /// [sealed_seeds].
    pub seeds: Hash,
    /// The tag's leaf in the member's tree.
    pub slot: Path,
}

impl Epoch {
    pub fn publish_ticket(&self, ticket: Ticket) -> Result<PublishedTicketKey, Error> {
        let (index, table) = self.tickets(ticket.tag)?;
        if ticket.bits != table.bits || !ticket.valid() {
            return Err(Error::WrongSlot);
        }
        Ok(PublishedTicketKey {
            member: self.commitment.member,
            ticket,
            key: table.keys[ticket.index as usize],
            path: table.key_tree.path(ticket.index).unwrap().siblings,
            seeds: table.commitments().0,
            slot: self.tree.path(index).unwrap(),
        })
    }

    /// The ticket space of a tag, if it is ticketed.
    pub fn ticket_bits(&self, tag: Tag) -> Option<u8> {
        self.tickets(tag).ok().map(|(_, t)| t.bits)
    }
}

impl PublishedTicketKey {
    /// The tag's leaf as this opening shows it.
    pub fn leaf(&self) -> Result<LeafOpening, Error> {
        let t = self.ticket;
        if !t.valid() {
            return Err(Error::InvalidEncoding);
        }
        let leaf = key_leaf(t.index, &keccak(&[&self.key]));
        let root = single_root(t.bits, t.index, leaf, &self.path)?;
        Ok(LeafOpening {
            member: self.member,
            tag: t.tag,
            seed_hash: self.seeds,
            key_hash: keys_commitment(t.bits, &root),
            path: self.slot.clone(),
        })
    }

    /// Keccak paths plus libcrux key validation, against the expected
    /// ticket, not just the claimed one. A key of a Sealed tag is taken
    /// only from a leaf that commits no seed.
    pub fn verify(&self, c: &Commitment, expected: Ticket) -> Result<(), Error> {
        if self.ticket != expected {
            return Err(Error::WrongSlot);
        }
        self.leaf()?.verify(c, expected.tag)?;
        if !kem::validate_public_key(&self.key.into()) {
            return Err(Error::InvalidKey);
        }
        seeds_field(expected.tag, &self.seeds)
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut out = self.member.to_le_bytes().to_vec();
        out.extend(self.ticket.encode());
        out.extend(self.key);
        out.extend(self.seeds);
        write_ticket_path(&mut out, self.ticket.bits, &self.path)?;
        write_path(&mut out, &self.slot)?;
        Ok(out)
    }

    fn read(b: &mut &[u8]) -> Option<Self> {
        let member = u32::from_le_bytes(take(b)?);
        let ticket = Ticket::read(b)?;
        let key = take(b)?;
        let seeds = take(b)?;
        let path = read_hashes(b, usize::from(ticket.bits))?;
        let slot = read_path(b)?;
        Some(Self {
            member,
            ticket,
            key,
            path,
            seeds,
            slot,
        })
    }

    pub fn decode(mut data: &[u8]) -> Result<Self, Error> {
        Self::read(&mut data)
            .filter(|_| data.is_empty())
            .ok_or(Error::InvalidEncoding)
    }
}

pub(crate) fn write_ticket_path(out: &mut Vec<u8>, bits: u8, path: &[Hash]) -> Result<(), Error> {
    if path.len() != usize::from(bits) {
        return Err(Error::InvalidEncoding);
    }
    out.extend_from_slice(path.as_flattened());
    Ok(())
}

pub(crate) fn write_path(out: &mut Vec<u8>, path: &Path) -> Result<(), Error> {
    if path.siblings.len() > 32 {
        return Err(Error::InvalidEncoding);
    }
    out.extend(path.index.to_le_bytes());
    out.push(path.siblings.len() as u8);
    out.extend_from_slice(path.siblings.as_flattened());
    Ok(())
}

pub(crate) fn read_hashes(b: &mut &[u8], count: usize) -> Option<Vec<Hash>> {
    (0..count).map(|_| take(b)).collect()
}

/// One published GGM node of a ticket release.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CoverNode {
    pub depth: u8,
    pub index: u32,
    pub node: [u8; 32],
}

/// A member's release for the included tickets of one tag. Anyone who sees
/// it can open that member's shares in every ciphertext sealed to an
/// included ticket, and in no other. Checking it costs hashing only;
/// whether a seed generates its committed key is the [TicketFraud] question.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TicketRelease {
    pub member: Member,
    pub tag: Tag,
    pub bits: u8,
    /// The minimal cover of the included tickets, left to right.
    pub cover: Vec<CoverNode>,
    /// Multiproof of the included tickets' seed leaves.
    pub proof: Vec<Hash>,
    /// The key-hash field of the tag's leaf.
    pub keys: Hash,
    /// The tag's leaf in the member's tree.
    pub slot: Path,
}

impl TicketRelease {
    /// Left to right, disjoint, inside the space, and no two nodes that
    /// their parent would replace: the one encoding of this ticket set.
    fn canonical(&self) -> bool {
        if self.bits > MAX_TICKET_BITS || self.cover.is_empty() {
            return false;
        }
        let mut end = 0u64;
        let mut prev: Option<&CoverNode> = None;
        for n in &self.cover {
            if n.depth > self.bits || n.index >> n.depth != 0 {
                return false;
            }
            let size = 1u64 << (self.bits - n.depth);
            let first = u64::from(n.index) * size;
            let siblings = prev
                .is_some_and(|p| p.depth == n.depth && p.index & 1 == 0 && p.index + 1 == n.index);
            if first < end || siblings {
                return false;
            }
            end = first + size;
            prev = Some(n);
        }
        true
    }

    fn node_over(&self, ticket: u32) -> Option<&CoverNode> {
        if self.bits > MAX_TICKET_BITS || ticket >> self.bits != 0 {
            return None;
        }
        self.cover
            .iter()
            .find(|n| n.depth <= self.bits && ticket >> (self.bits - n.depth) == n.index)
    }

    /// Whether a cover node reaches this ticket.
    pub fn covers(&self, ticket: u32) -> bool {
        self.node_over(ticket).is_some()
    }

    /// The tickets the cover reaches, ascending. Empty for a cover that is
    /// not in canonical form.
    pub fn tickets(&self) -> Vec<u32> {
        self.cover
            .iter()
            .filter(|_| self.canonical())
            .flat_map(|n| {
                let below = self.bits - n.depth;
                (0..1u32 << below).map(move |k| (n.index << below) + k)
            })
            .collect()
    }

    /// The key generation seed of one ticket, if the cover reaches it.
    pub fn seed(&self, ticket: u32) -> Option<Zeroizing<[u8; 64]>> {
        let n = self.node_over(ticket)?;
        let mut v = Zeroizing::new(n.node);
        for d in n.depth..self.bits {
            v = child(&v, (ticket >> (self.bits - 1 - d) & 1) as u8);
        }
        Some(ticket_seed(&v, self.member, self.tag, self.bits, ticket))
    }

    /// Every reached ticket with its seed leaf.
    fn seed_leaves(&self) -> Vec<(u32, Hash)> {
        let mut out = Vec::new();
        for n in &self.cover {
            let below = self.bits - n.depth;
            for (k, leaf) in expand(&n.node, below).iter().enumerate() {
                let j = (n.index << below) + k as u32;
                let seed = ticket_seed(leaf, self.member, self.tag, self.bits, j);
                out.push((j, seed_leaf(j, &seed)));
            }
        }
        out
    }

    /// The tag's leaf as this release shows it: derive every released seed
    /// and fold the seed leaves with the multiproof.
    pub fn leaf(&self) -> Result<LeafOpening, Error> {
        if !self.canonical() {
            return Err(Error::InvalidEncoding);
        }
        let root = merkle::multiproof_root(1 << self.bits, &self.seed_leaves(), &self.proof)
            .ok_or(Error::WrongRoot)?;
        Ok(LeafOpening {
            member: self.member,
            tag: self.tag,
            seed_hash: seeds_commitment(self.bits, &root),
            key_hash: self.keys,
            path: self.slot.clone(),
        })
    }

    /// Hashing only: every cover node is the member's committed node for
    /// its position. Check against the expected tag and the lane's ticket
    /// space, not the claimed ones; the space bounds the work.
    pub fn verify(&self, c: &Commitment, expected: Tag, bits: u8) -> Result<(), Error> {
        c.check(self.member, self.tag, expected)?;
        if self.bits != bits {
            return Err(Error::WrongSlot);
        }
        self.leaf()?.verify(c, expected)
    }

    /// [TicketRelease::verify], and the cover is exactly the cover of the
    /// finalized ticket list: it reaches every listed ticket and no other.
    pub fn verify_exact(
        &self,
        c: &Commitment,
        expected: Tag,
        bits: u8,
        included: &[u32],
    ) -> Result<(), Error> {
        let spans = cover(bits, included)?;
        if spans.len() != self.cover.len()
            || spans
                .iter()
                .zip(&self.cover)
                .any(|(s, n)| (s.depth, s.index) != (n.depth, n.index))
        {
            return Err(Error::WrongTickets);
        }
        self.verify(c, expected, bits)
    }

    /// One ticket's seed with its single path, cut from this release. The
    /// result is the unit of evidence.
    pub fn opening(&self, ticket: u32) -> Result<TicketOpening, Error> {
        if !self.canonical() {
            return Err(Error::InvalidEncoding);
        }
        let seed = self.seed(ticket).ok_or(Error::NotIncluded)?;
        let path =
            merkle::multiproof_path(1 << self.bits, &self.seed_leaves(), &self.proof, ticket)
                .ok_or(Error::WrongRoot)?;
        Ok(TicketOpening {
            member: self.member,
            ticket: Ticket {
                tag: self.tag,
                bits: self.bits,
                index: ticket,
            },
            seed: *seed,
            path: path.siblings,
            keys: self.keys,
            slot: self.slot.clone(),
        })
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut out = self.member.to_le_bytes().to_vec();
        out.extend(self.tag.encode());
        out.push(self.bits);
        out.extend((self.cover.len() as u32).to_le_bytes());
        for n in &self.cover {
            out.push(n.depth);
            out.extend(n.index.to_le_bytes());
            out.extend(n.node);
        }
        out.extend((self.proof.len() as u32).to_le_bytes());
        out.extend_from_slice(self.proof.as_flattened());
        out.extend(self.keys);
        write_path(&mut out, &self.slot)?;
        Ok(out)
    }

    fn read(b: &mut &[u8]) -> Option<Self> {
        let (member, tag) = read_head(b)?;
        let [bits] = take(b)?;
        let nodes = u32::from_le_bytes(take(b)?);
        let cover = (0..nodes)
            .map(|_| {
                let [depth] = take(b)?;
                let index = u32::from_le_bytes(take(b)?);
                let node = take(b)?;
                Some(CoverNode { depth, index, node })
            })
            .collect::<Option<Vec<_>>>()?;
        let hashes = u32::from_le_bytes(take(b)?);
        let proof = read_hashes(b, hashes as usize)?;
        let keys = take(b)?;
        let slot = read_path(b)?;
        Some(Self {
            member,
            tag,
            bits,
            cover,
            proof,
            keys,
            slot,
        })
    }

    /// Refuses a cover that is not in its one canonical form.
    pub fn decode(mut data: &[u8]) -> Result<Self, Error> {
        Self::read(&mut data)
            .filter(|r| data.is_empty() && r.canonical())
            .ok_or(Error::InvalidEncoding)
    }
}

impl sealed::Sealed for TicketRelease {}

/// A ticket release opens the wraps of a roster sealed to a ticket its
/// cover reaches. The opener does not check the multiproof: it admits the
/// release only if the derived seed regenerates the key the policy holds,
/// which the sender checked against the member's root.
impl Disclosure for TicketRelease {
    fn member(&self) -> Member {
        self.member
    }
    fn tag(&self) -> Tag {
        self.tag
    }
    fn check_at(&self, c: &Commitment, tag: Tag, ticket: Option<Ticket>) -> Result<(), Error> {
        let t = ticket.ok_or(Error::WrongSlot)?;
        c.check(self.member, self.tag, tag)?;
        if self.bits != t.bits {
            return Err(Error::WrongSlot);
        }
        if !self.covers(t.index) {
            return Err(Error::NotIncluded);
        }
        Ok(())
    }
    fn seed_at(&self, ticket: Option<Ticket>, _: &Hash) -> Result<Zeroizing<[u8; 64]>, Error> {
        ticket
            .and_then(|t| self.seed(t.index))
            .ok_or(Error::NotIncluded)
    }
}

/// One ticket's seed with its path to the member's root. Checking it costs
/// `bits` + depth + 3 Keccak-256 calls and nothing else. It can be cut from
/// a release by anyone ([TicketRelease::opening]) and made by nobody who
/// lacks the seed, so it shows that this member's key for the ticket is
/// public.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TicketOpening {
    pub member: Member,
    pub ticket: Ticket,
    pub seed: [u8; 64],
    /// Sibling path of the seed leaf, `bits` hashes.
    pub path: Vec<Hash>,
    /// The key-hash field of the tag's leaf.
    pub keys: Hash,
    /// The tag's leaf in the member's tree.
    pub slot: Path,
}

impl TicketOpening {
    /// The tag's leaf as this opening shows it.
    pub fn leaf(&self) -> Result<LeafOpening, Error> {
        let t = self.ticket;
        if !t.valid() {
            return Err(Error::InvalidEncoding);
        }
        let root = single_root(t.bits, t.index, seed_leaf(t.index, &self.seed), &self.path)?;
        Ok(LeafOpening {
            member: self.member,
            tag: t.tag,
            seed_hash: seeds_commitment(t.bits, &root),
            key_hash: self.keys,
            path: self.slot.clone(),
        })
    }

    /// Keccak only. The ticket space is the opening's own claim; the leaf
    /// binds it, so a wrong claim fails here.
    pub fn verify(&self, c: &Commitment, expected: Tag) -> Result<(), Error> {
        self.leaf()?.verify(c, expected)
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut out = self.member.to_le_bytes().to_vec();
        out.extend(self.ticket.encode());
        out.extend(self.seed);
        out.extend(self.keys);
        write_ticket_path(&mut out, self.ticket.bits, &self.path)?;
        write_path(&mut out, &self.slot)?;
        Ok(out)
    }

    fn read(b: &mut &[u8]) -> Option<Self> {
        let member = u32::from_le_bytes(take(b)?);
        let ticket = Ticket::read(b)?;
        let seed = take(b)?;
        let keys = take(b)?;
        let path = read_hashes(b, usize::from(ticket.bits))?;
        let slot = read_path(b)?;
        Some(Self {
            member,
            ticket,
            seed,
            path,
            keys,
            slot,
        })
    }

    pub fn decode(mut data: &[u8]) -> Result<Self, Error> {
        Self::read(&mut data)
            .filter(|_| data.is_empty())
            .ok_or(Error::InvalidEncoding)
    }
}

/// A secret a member made public under a tag: a slot seed or a ticket seed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Disclosed {
    Seed(Release),
    Ticket(TicketOpening),
}

impl Disclosed {
    pub fn tag(&self) -> Tag {
        match self {
            Self::Seed(r) => r.tag,
            Self::Ticket(o) => o.ticket.tag,
        }
    }
    fn verify(&self, c: &Commitment) -> Result<(), Error> {
        match self {
            Self::Seed(r) => r.verify(c, r.tag),
            Self::Ticket(o) => o.verify(c, o.ticket.tag),
        }
    }
    fn write(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        match self {
            Self::Seed(r) => {
                out.push(0);
                out.extend(r.encode()?);
            }
            Self::Ticket(o) => {
                out.push(1);
                out.extend(o.encode()?);
            }
        }
        Ok(())
    }
    fn read(b: &mut &[u8]) -> Option<Self> {
        match take(b)? {
            [0] => Release::read(b).map(Self::Seed),
            [1] => TicketOpening::read(b).map(Self::Ticket),
            _ => None,
        }
    }
}

/// Two disclosures of one member under conflicting tags (same kind and
/// lane, different outcomes), at least one of them a ticket: the member
/// released for two outcomes of one lane. Keccak only, and sound under the
/// same timing rule as [crate::Equivocation]. Two disclosures under one tag
/// are never evidence by themselves: anyone can cut a smaller cover out of
/// an honest release.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TicketEquivocation(pub Disclosed, pub Disclosed);

impl TicketEquivocation {
    pub fn verify(&self, c: &Commitment) -> Result<(), Error> {
        self.0.verify(c)?;
        self.1.verify(c)?;
        if !self.0.tag().conflicts(&self.1.tag()) {
            return Err(Error::NotEquivocation);
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        self.0.write(&mut out)?;
        self.1.write(&mut out)?;
        Ok(out)
    }

    pub fn decode(mut data: &[u8]) -> Result<Self, Error> {
        let a = Disclosed::read(&mut data).ok_or(Error::InvalidEncoding)?;
        let b = Disclosed::read(&mut data).ok_or(Error::InvalidEncoding)?;
        if !data.is_empty() {
            return Err(Error::InvalidEncoding);
        }
        Ok(Self(a, b))
    }
}

/// Two seeds one member published for two different leaves of one
/// code-indexed slot lane: it released for two identities of the slot. An
/// honest member releases one leaf per slot and erases the lane
/// ([crate::Master::release_indexed]), so no such pair exists for it.
/// Keccak only. `expected` is the slot lane, which the deployment declares
/// code-indexed: on a lane of ordinary ticketed kind one release covers
/// many tickets and this is no evidence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexedEquivocation(pub TicketOpening, pub TicketOpening);

impl IndexedEquivocation {
    pub fn verify(&self, c: &Commitment, expected: Tag) -> Result<(), Error> {
        self.0.verify(c, expected)?;
        self.1.verify(c, expected)?;
        if self.0.ticket.bits != self.1.ticket.bits || self.0.ticket.index == self.1.ticket.index {
            return Err(Error::NotEquivocation);
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut out = self.0.encode()?;
        out.extend(self.1.encode()?);
        Ok(out)
    }

    pub fn decode(mut data: &[u8]) -> Result<Self, Error> {
        let a = TicketOpening::read(&mut data).ok_or(Error::InvalidEncoding)?;
        let b = TicketOpening::read(&mut data).ok_or(Error::InvalidEncoding)?;
        if !data.is_empty() {
            return Err(Error::InvalidEncoding);
        }
        Ok(Self(a, b))
    }
}

/// A member's seed for a ticket that the finalized block does not list: its
/// cover reached past the included set, and whatever was sealed to that
/// ticket lost this member's share of its secrecy. Keccak only, against the
/// finalized ticket list of the tag. An honest member releases the cover of
/// that list after its local commit and nothing else, and a cover derives
/// no ticket outside its set, so no such opening exists for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExcludedTicket(pub TicketOpening);

impl ExcludedTicket {
    /// `included` is the finalized block's ticket list for `expected`.
    pub fn verify(&self, c: &Commitment, expected: Tag, included: &[u32]) -> Result<(), Error> {
        self.0.verify(c, expected)?;
        if included.contains(&self.0.ticket.index) {
            return Err(Error::NotExcluded);
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.0.encode()
    }
    pub fn decode(data: &[u8]) -> Result<Self, Error> {
        TicketOpening::decode(data).map(Self)
    }
}

/// A member's seed for a ticket of a sealed lane ([Kind::Sealed]). Such a
/// lane is never released: the member uses each ticket key privately and
/// erases the lane when it closes. Whatever the lane decided, a seed that
/// generates the key the member committed for the ticket shows that the
/// member let it out. Anyone who sees the seed can make this evidence from
/// the published key; checking it takes one ML-KEM key generation, like
/// [crate::FraudProof]. An honest member never publishes a seed of a sealed
/// lane ([crate::Master::ticket_release] refuses).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedOpening {
    pub key: PublishedTicketKey,
    pub seed: [u8; 64],
}

impl SealedOpening {
    pub fn verify(&self, c: &Commitment) -> Result<(), Error> {
        if self.key.ticket.tag.kind != Kind::Sealed {
            return Err(Error::NotSealed);
        }
        self.key.verify(c, self.key.ticket)?;
        if *kem::generate_key_pair(self.seed).pk() != self.key.key {
            return Err(Error::KeyMismatch);
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut out = self.key.encode()?;
        out.extend(self.seed);
        Ok(out)
    }
    pub fn decode(mut data: &[u8]) -> Result<Self, Error> {
        let key = PublishedTicketKey::read(&mut data).ok_or(Error::InvalidEncoding)?;
        let seed = take(&mut data)
            .filter(|_| data.is_empty())
            .ok_or(Error::InvalidEncoding)?;
        Ok(Self { key, seed })
    }
}

/// A ticket seed that does not generate the key committed for its ticket.
/// Needs ML-KEM key generation, like [crate::FraudProof].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TicketFraud {
    pub opening: TicketOpening,
    /// The committed key hash of the ticket with its path in the key tree.
    pub key_hash: Hash,
    pub key_path: Vec<Hash>,
}

impl TicketFraud {
    /// From a release and the key the member published for one ticket.
    pub fn new(release: &TicketRelease, key: &PublishedTicketKey) -> Result<Self, Error> {
        Ok(Self {
            opening: release.opening(key.ticket.index)?,
            key_hash: keccak(&[&key.key]),
            key_path: key.path.clone(),
        })
    }

    pub fn verify(&self, c: &Commitment) -> Result<(), Error> {
        let t = self.opening.ticket;
        self.opening.verify(c, t.tag)?;
        let leaf = key_leaf(t.index, &self.key_hash);
        let root = single_root(t.bits, t.index, leaf, &self.key_path)?;
        if keys_commitment(t.bits, &root) != self.opening.keys {
            return Err(Error::WrongRoot);
        }
        if keccak(&[kem::generate_key_pair(self.opening.seed).pk()]) == self.key_hash {
            return Err(Error::NotFraud);
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut out = self.opening.encode()?;
        out.extend(self.key_hash);
        write_ticket_path(&mut out, self.opening.ticket.bits, &self.key_path)?;
        Ok(out)
    }

    fn read(b: &mut &[u8]) -> Option<Self> {
        let opening = TicketOpening::read(b)?;
        let key_hash = take(b)?;
        let key_path = read_hashes(b, usize::from(opening.ticket.bits))?;
        Some(Self {
            opening,
            key_hash,
            key_path,
        })
    }

    pub fn decode(mut data: &[u8]) -> Result<Self, Error> {
        Self::read(&mut data)
            .filter(|_| data.is_empty())
            .ok_or(Error::InvalidEncoding)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schedule::{Entry, slot_leaf};
    use crate::{Access, DuplicateSlot, Master};

    const TAG: Tag = Tag::round(Slot {
        chain_id: 3,
        epoch: 4,
        round: 9,
        outcome: 0,
    });

    fn shell(bits: u8, spans: &[Span]) -> TicketRelease {
        TicketRelease {
            member: 0,
            tag: TAG,
            bits,
            cover: spans
                .iter()
                .map(|s| CoverNode {
                    depth: s.depth,
                    index: s.index,
                    node: [0; 32],
                })
                .collect(),
            proof: Vec::new(),
            keys: [0; 32],
            slot: Path {
                index: 0,
                siblings: Vec::new(),
            },
        }
    }

    /// The fewest aligned blocks that tile the set bits of `mask` inside
    /// the block of `size` tickets starting at `lo`, counted directly.
    fn least(mask: u32, lo: u32, size: u32) -> usize {
        let block = (((1u64 << size) - 1) as u32) << lo;
        match mask & block {
            0 => 0,
            m if m == block => 1,
            _ => least(mask, lo, size / 2) + least(mask, lo + size / 2, size / 2),
        }
    }

    /// Every subset of a 16-ticket space: the cover reaches exactly the
    /// subset, left to right, with the fewest nodes possible, and it is the
    /// one canonical form. Splitting a node, repeating one or reordering
    /// two is refused.
    #[test]
    fn cover_is_exact_minimal_and_canonical() {
        let bits = 4;
        for mask in 1u32..1 << 16 {
            let set: Vec<u32> = (0..16).filter(|j| mask >> j & 1 == 1).collect();
            let spans = cover(bits, &set).unwrap();
            let r = shell(bits, &spans);
            assert_eq!(r.tickets(), set, "mask {mask:#x}");
            assert_eq!(spans.len(), least(mask, 0, 16), "mask {mask:#x}");
            assert!(r.canonical(), "mask {mask:#x}");
            for j in 0..16 {
                assert_eq!(r.covers(j), set.contains(&j));
            }
            if let Some(at) = spans.iter().position(|s| s.depth < bits) {
                let mut split = spans.clone();
                let s = split.remove(at);
                for half in [1, 0] {
                    split.insert(
                        at,
                        Span {
                            depth: s.depth + 1,
                            index: 2 * s.index + half,
                        },
                    );
                }
                assert!(!shell(bits, &split).canonical(), "mask {mask:#x}");
            }
            let mut twice = spans.clone();
            twice.push(spans[spans.len() - 1]);
            assert!(!shell(bits, &twice).canonical());
            if spans.len() > 1 {
                let mut swapped = spans.clone();
                swapped.swap(0, 1);
                assert!(!shell(bits, &swapped).canonical());
            }
        }
        assert_eq!(cover(bits, &[]).unwrap(), vec![]);
        assert_eq!(
            cover(bits, &[3, 3, 2]).unwrap(),
            cover(bits, &[2, 3]).unwrap()
        );
        assert_eq!(cover(bits, &[16]).err(), Some(Error::InvalidAccess));
        assert_eq!(cover(0, &[0]).unwrap(), vec![Span { depth: 0, index: 0 }]);
        assert!(!shell(bits, &[]).canonical());
        for bad in [Span { depth: 5, index: 0 }, Span { depth: 2, index: 4 }] {
            assert!(!shell(bits, &[bad]).canonical());
            assert!(!shell(bits, &[bad]).covers(0));
        }
    }

    #[test]
    fn ticket_names_are_canonical() {
        let t = Ticket::new(TAG, 12, 4095).unwrap();
        let wire = t.encode();
        assert_eq!(wire[0], 0x80);
        assert_eq!(Ticket::read(&mut &wire[..]), Some(t));
        // A tag is not a ticket and a ticket is not a tag.
        assert_eq!(Ticket::read(&mut &TAG.encode()[..]), None);
        assert!(Tag::decode(&wire[..Tag::LEN]).is_err());
        assert!(Ticket::new(TAG, 12, 4096).is_err());
        assert!(Ticket::new(TAG, MAX_TICKET_BITS + 1, 0).is_err());
        assert!(Ticket::new(Tag::new(Kind::Aggregate, TAG.slot), 4, 0).is_err());
        let mut out_of_range = wire;
        out_of_range[Tag::LEN] = 11;
        assert_eq!(Ticket::read(&mut &out_of_range[..]), None);
        // Ticket j sits below the tag at j, most significant bit first.
        assert_eq!(position(TAG, 0, 0), wide(TAG));
        assert_eq!(position(TAG, 3, 0b101)[PATH], 0b1010_0000);
        assert_eq!(position(TAG, 12, 4095)[PATH..], [0xff, 0xf0, 0, 0]);
    }

    fn table(secret: u8, member: Member, bits: u8) -> (Master, TicketTable) {
        let m = Master::from_secret(Zeroizing::new([secret; 32]));
        let node = m.node(&wide(TAG), crate::master::BITS).unwrap();
        let t = TicketTable::build(&node, member, TAG, bits).unwrap();
        (m, t)
    }

    fn epoch(member: Member, leaves: Vec<Hash>, table: TicketTable) -> Epoch {
        epoch_of(TAG, member, leaves, table)
    }

    fn epoch_of(tag: Tag, member: Member, leaves: Vec<Hash>, table: TicketTable) -> Epoch {
        let tree = Tree::new(leaves).unwrap();
        Epoch {
            commitment: Commitment {
                member,
                chain_id: tag.slot.chain_id,
                epoch: tag.slot.epoch,
                count: 1,
                root: tree.root(),
            },
            tags: vec![tag],
            tree,
            entries: vec![Entry::Tickets(table)],
        }
    }

    /// A sealed tag's keys decapsulate, so its leaf commits no function of
    /// a seed: the seed-hash field is one fixed value for every master, and
    /// the leaf is computed from the public keys alone. A member that
    /// commits a tree of seed leaves for a sealed tag all the same has a
    /// leaf in its tree that no sender and no registry takes keys from.
    #[test]
    fn a_sealed_leaf_commits_no_seed() {
        const SEALED: Tag = Tag::new(Kind::Sealed, TAG.slot);
        let (member, bits) = (9, 3);
        let build = |secret: u8, tag: Tag| {
            let m = Master::from_secret(Zeroizing::new([secret; 32]));
            let node = m.node(&wide(tag), crate::master::BITS).unwrap();
            TicketTable::build(&node, member, tag, bits).unwrap()
        };
        let (a, b, released) = (build(1, SEALED), build(2, SEALED), build(1, TAG));
        assert!(a.seed_tree.is_none() && b.seed_tree.is_none() && released.seed_tree.is_some());
        assert_eq!(a.commitments().0, sealed_seeds());
        assert_eq!(b.commitments().0, sealed_seeds());
        assert_ne!(a.commitments().1, b.commitments().1);
        assert_ne!(released.commitments().0, sealed_seeds());
        // The leaf from the public keys and the fixed value, nothing else.
        let key_leaves = (0u32..)
            .zip(&a.keys)
            .map(|(j, k)| key_leaf(j, &keccak(&[k])));
        let key_root = Tree::new(key_leaves.collect()).unwrap().root();
        let leaf = slot_leaf(
            member,
            SEALED,
            &sealed_seeds(),
            &keys_commitment(bits, &key_root),
        );
        let (seeds, keys) = a.commitments();
        assert_eq!(slot_leaf(member, SEALED, &seeds, &keys), leaf);
        let e = epoch_of(SEALED, member, vec![leaf], a);
        let c = e.commitment();
        let ticket = Ticket::new(SEALED, bits, 5).unwrap();
        let published = e.publish_ticket(ticket).unwrap();
        assert_eq!(published.seeds, sealed_seeds());
        assert_eq!(published.verify(&c, ticket), Ok(()));
        let column = e.publish_column(SEALED).unwrap();
        assert_eq!(column.seeds, sealed_seeds());
        assert_eq!(column.verify(&c, SEALED, bits), Ok(()));

        // The same keys under a leaf that commits the seeds of a released
        // table: the leaf is in the member's tree, and its keys are refused.
        let honest = build(1, SEALED);
        let rogue = TicketTable {
            bits,
            keys: honest.keys,
            key_tree: honest.key_tree,
            seed_tree: released.seed_tree,
        };
        let (seeds, keys) = rogue.commitments();
        assert_ne!(seeds, sealed_seeds());
        let e = epoch_of(
            SEALED,
            member,
            vec![slot_leaf(member, SEALED, &seeds, &keys)],
            rogue,
        );
        let c = e.commitment();
        let published = e.publish_ticket(ticket).unwrap();
        assert_eq!(published.leaf().unwrap().verify(&c, SEALED), Ok(()));
        assert_eq!(published.verify(&c, ticket), Err(Error::SeedCommitted));
        assert_eq!(
            Access::ticket_threshold(ticket, 1, &[(c, published)]).err(),
            Some(Error::SeedCommitted)
        );
        let column = e.publish_column(SEALED).unwrap();
        assert_eq!(column.verify(&c, SEALED, bits), Err(Error::SeedCommitted));
        // A released tag's field is free: it is whatever its seed tree gives.
        let released = build(1, TAG);
        let (seeds, keys) = released.commitments();
        let e = epoch(
            member,
            vec![slot_leaf(member, TAG, &seeds, &keys)],
            released,
        );
        let open = Ticket::new(TAG, bits, 5).unwrap();
        assert_eq!(
            e.publish_ticket(open)
                .unwrap()
                .verify(&e.commitment(), open),
            Ok(())
        );
    }

    /// A member whose seed tree and key tree do not belong together: its
    /// release passes the hash check, opens nothing, and with the key it
    /// published is a fraud proof.
    #[test]
    fn seeds_that_miss_their_keys_are_fraud() {
        let (member, bits) = (9, 3);
        let (master, real) = table(1, member, bits);
        let (_, other) = table(2, member, bits);
        let rogue = TicketTable {
            bits,
            keys: other.keys,
            key_tree: other.key_tree,
            seed_tree: real.seed_tree,
        };
        let (seeds, keys) = rogue.commitments();
        let e = epoch(member, vec![slot_leaf(member, TAG, &seeds, &keys)], rogue);
        let c = e.commitment();
        let ticket = Ticket::new(TAG, bits, 5).unwrap();
        let published = e.publish_ticket(ticket).unwrap();
        assert_eq!(published.verify(&c, ticket), Ok(()));
        let release = master.ticket_release(&e, TAG, &[4, 5, 6]).unwrap();
        assert_eq!(release.verify_exact(&c, TAG, bits, &[4, 5, 6]), Ok(()));
        let access = Access::ticket_threshold(ticket, 1, &[(c, published.clone())]).unwrap();
        let ct = access.encrypt(b"", b"bid").unwrap();
        assert_eq!(
            access.decrypt(b"", &ct, std::slice::from_ref(&release)),
            Err(Error::KeyMismatch)
        );
        let fraud = TicketFraud::new(&release, &published).unwrap();
        assert_eq!(fraud.verify(&c), Ok(()));
        assert_eq!(
            TicketFraud::decode(&fraud.encode().unwrap()).unwrap(),
            fraud
        );
        // The key of another ticket does not make the case.
        let neighbour = e
            .publish_ticket(Ticket::new(TAG, bits, 4).unwrap())
            .unwrap();
        let mut mixed = fraud.clone();
        mixed.key_hash = keccak(&[&neighbour.key]);
        mixed.key_path = neighbour.path;
        assert_eq!(mixed.verify(&c), Err(Error::WrongRoot));
        let same = DuplicateSlot(release.leaf().unwrap(), published.leaf().unwrap());
        assert_eq!(same.verify(&c), Err(Error::NotDuplicate));
    }

    /// A member with two leaves for one ticketed tag publishes keys from
    /// one and releases from the other. The release passes the hash check
    /// and opens nothing; the two leaves are the usual DuplicateSlot
    /// evidence.
    #[test]
    fn two_ticket_leaves_for_one_tag_are_evidence() {
        let (member, bits) = (9, 3);
        let (_, shown) = table(1, member, bits);
        let (master, used) = table(2, member, bits);
        let leaf = |t: &TicketTable| {
            let (seeds, keys) = t.commitments();
            slot_leaf(member, TAG, &seeds, &keys)
        };
        let both = Tree::new(vec![leaf(&shown), leaf(&used)]).unwrap();
        let c = Commitment {
            member,
            chain_id: TAG.slot.chain_id,
            epoch: TAG.slot.epoch,
            count: 2,
            root: both.root(),
        };
        let ticket = Ticket::new(TAG, bits, 2).unwrap();
        let e_shown = epoch(member, vec![leaf(&shown)], shown);
        let e_used = epoch(member, vec![leaf(&used)], used);
        let mut published = e_shown.publish_ticket(ticket).unwrap();
        published.slot = both.path(0).unwrap();
        assert_eq!(published.verify(&c, ticket), Ok(()));
        let mut release = master.ticket_release(&e_used, TAG, &[2, 3]).unwrap();
        release.slot = both.path(1).unwrap();
        assert_eq!(release.verify(&c, TAG, bits), Ok(()));
        let access = Access::ticket_threshold(ticket, 1, &[(c, published.clone())]).unwrap();
        let ct = access.encrypt(b"", b"bid").unwrap();
        assert_eq!(
            access.decrypt(b"", &ct, std::slice::from_ref(&release)),
            Err(Error::KeyMismatch)
        );
        let evidence = DuplicateSlot(release.leaf().unwrap(), published.leaf().unwrap());
        assert_eq!(evidence.verify(&c), Ok(()));
        // It is not fraud within one leaf: the key is not that leaf's.
        let fraud = TicketFraud::new(&release, &published).unwrap();
        assert_eq!(fraud.verify(&c), Err(Error::WrongRoot));
    }
}
