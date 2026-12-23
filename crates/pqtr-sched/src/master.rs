//! A puncturable master: seeds come from a GGM tree over the 232-bit tag
//! path (chain, epoch, kind, lane, outcome). The master's state is a set of
//! disjoint subtree roots. Puncturing a prefix replaces the root covering it
//! with the siblings along the way down and erases the rest, so the state
//! afterwards holds no node from which a seed under that prefix can be
//! derived. Seeds outside the prefix are unchanged. Every node value the
//! master held before a puncture is wiped where it was stored before that
//! storage is freed (tests/erasure.rs reads what the allocator gets back).
//!
//! Prefixes are stored with room for 32 more bits below a tag's node. A
//! ticketed tag (`tickets`) hangs its ticket subtree there: one ML-KEM key
//! per ticket, released as the minimal cover of the included tickets
//! ([Master::resolve_tickets]), the rest erased with the lane. A tag's own
//! seed is X(`pqtr/v2/seed` || node || ...) and a ticket's is
//! X(`pqtr/v2/ticket-seed` || node || ...), both domain-separated from the
//! children X(`pqtr/v2/ggm` || node), so no two uses share a value.
//!
//! An Aggregate tag's seed is never released. Its leaf commits, in the
//! place of a seed hash, the holder of a one-time signing key from
//! X(`pqtr/v2/sum-key` || node || ...), which signs the member's one sum
//! release for the tag (`linear`). No hash of an Aggregate seed exists
//! anywhere: the key a member decapsulates with is published as its
//! encapsulation key and nothing else.
//!
//! A Sealed tag is ticketed and never released either. The member takes a
//! ticket's seed with [Master::sealed_seed], for private use, and the
//! release rule ([Master::resolve_tickets]) publishes nothing and erases
//! the lane. A seed that gets out generates the published key of its
//! ticket, which is evidence ([crate::SealedOpening]). As for an Aggregate
//! tag, no hash of a sealed ticket's seed exists anywhere: the leaf holds
//! the fixed value [crate::sealed_seeds] where a released ticketed tag
//! holds the commitment to its seed leaves.
use crate::index::CodeIndex;
use crate::lanes::Decision;
use crate::ots::OneTimeKey;
use crate::schedule::{Commitment, Entry, Epoch, Member, Release, slot_leaf};
use crate::tag::{Kind, PATH, Tag};
use crate::tickets::{
    CoverNode, MAX_TICKET_BITS, Ticket, TicketRelease, TicketTable, cover, position,
    sealed_ticket_seed,
};
use crate::{Durable, Error, random};
use libcrux_ml_kem::mlkem768 as kem;
use pqtr_core::{Hash, keccak, merkle::Tree, shake256};
use std::collections::BTreeMap;
use zeroize::{Zeroize, Zeroizing};

/// Depth of a tag's node.
pub(crate) const BITS: usize = PATH * 8;
/// Prefix storage: a tag path plus a 32-bit ticket field.
pub(crate) const WIDE: usize = PATH + 4;
const NODE: usize = 2 + WIDE + 32;

/// A position in the tree: its first `bits` bits of `path`, rest zero.
pub(crate) type Wide = [u8; WIDE];

struct Node {
    /// Prefix length in bits; prefix bits past it are zero.
    bits: usize,
    prefix: Wide,
    value: Zeroizing<[u8; 32]>,
}

pub(crate) fn wide(tag: Tag) -> Wide {
    let mut w = [0; WIDE];
    w[..PATH].copy_from_slice(&tag.path());
    w
}

/// One member's secret. Use an independent, uniformly random master per
/// member, and persist it with [Master::export] after every puncture.
pub struct Master {
    nodes: Vec<Node>,
}

fn bit(path: &Wide, i: usize) -> u8 {
    (path[i / 8] >> (7 - i % 8)) & 1
}

/// Do `a` and `b` agree on their first `bits` bits?
fn agree(a: &Wide, b: &Wide, bits: usize) -> bool {
    let whole = bits / 8;
    if a[..whole] != b[..whole] {
        return false;
    }
    let rest = bits % 8;
    rest == 0 || (a[whole] ^ b[whole]) >> (8 - rest) == 0
}

fn truncate(path: &Wide, bits: usize) -> Wide {
    let mut p = [0; WIDE];
    p[..bits / 8].copy_from_slice(&path[..bits / 8]);
    if !bits.is_multiple_of(8) {
        p[bits / 8] = path[bits / 8] & (0xff << (8 - bits % 8));
    }
    p
}

/// Both children of a node, bit 0 first.
pub(crate) fn children(value: &[u8; 32]) -> [Zeroizing<[u8; 32]>; 2] {
    let mut both = Zeroizing::new([0u8; 64]);
    shake256(&[b"pqtr/v2/ggm", value], &mut *both);
    [0, 32].map(|at| {
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&both[at..at + 32]);
        out
    })
}

pub(crate) fn child(value: &[u8; 32], b: u8) -> Zeroizing<[u8; 32]> {
    let [zero, one] = children(value);
    if b == 0 { zero } else { one }
}

/// Walk from a node at depth `from` down `path` to depth `to`.
fn descend(value: &[u8; 32], path: &Wide, from: usize, to: usize) -> Zeroizing<[u8; 32]> {
    let mut v = Zeroizing::new(*value);
    for i in from..to {
        v = child(&v, bit(path, i));
    }
    v
}

fn seed_from(leaf: &[u8; 32], member: Member, tag: Tag) -> Zeroizing<[u8; 64]> {
    let mut seed = Zeroizing::new([0; 64]);
    shake256(
        &[b"pqtr/v2/seed", leaf, &member.to_le_bytes(), &tag.encode()],
        &mut *seed,
    );
    seed
}

/// The one-time key that signs a member's sum release for an Aggregate tag.
fn sum_key_from(leaf: &[u8; 32], member: Member, tag: Tag) -> OneTimeKey {
    let mut seed = Zeroizing::new([0; 32]);
    shake256(
        &[
            b"pqtr/v2/sum-key",
            leaf,
            &member.to_le_bytes(),
            &tag.encode(),
        ],
        &mut *seed,
    );
    OneTimeKey::from_seed(seed)
}

impl Master {
    pub fn generate() -> Result<Self, Error> {
        Ok(Self::from_secret(random()?))
    }

    pub fn from_secret(secret: Zeroizing<[u8; 32]>) -> Self {
        Self {
            nodes: vec![Node {
                bits: 0,
                prefix: [0; WIDE],
                value: secret,
            }],
        }
    }

    fn covering(&self, path: &Wide) -> Result<(usize, &Node), Error> {
        self.nodes
            .iter()
            .enumerate()
            .find(|(_, n)| n.bits <= BITS && agree(&n.prefix, path, n.bits))
            .ok_or(Error::Punctured)
    }

    pub(crate) fn seed(&self, member: Member, tag: Tag) -> Result<Zeroizing<[u8; 64]>, Error> {
        let v = self.node(&wide(tag), BITS)?;
        Ok(seed_from(&v, member, tag))
    }

    /// The node at a position, if a stored subtree covers it. A ticket
    /// release publishes such nodes below a tag.
    pub(crate) fn node(&self, path: &Wide, bits: usize) -> Result<Zeroizing<[u8; 32]>, Error> {
        let (_, node) = self
            .nodes
            .iter()
            .enumerate()
            .find(|(_, n)| n.bits <= bits && agree(&n.prefix, path, n.bits))
            .ok_or(Error::Punctured)?;
        Ok(descend(&node.value, path, node.bits, bits))
    }

    /// Sort tags by path within one chain and epoch, generate every key and
    /// commit one leaf per tag. Shared path prefixes are derived once.
    pub fn commit(&self, member: Member, tags: &[Tag]) -> Result<Epoch, Error> {
        self.commit_ticketed(member, tags, &[])
    }

    /// Like [Master::commit], with a ticket space of 2^bits keys under each
    /// tag of `ticketed` in place of that tag's one key. This generates
    /// 2^bits ML-KEM keys per ticketed tag. A tag may not be in both lists.
    pub fn commit_ticketed(
        &self,
        member: Member,
        tags: &[Tag],
        ticketed: &[(Tag, u8)],
    ) -> Result<Epoch, Error> {
        if ticketed.iter().any(|&(t, bits)| {
            bits > MAX_TICKET_BITS || matches!(t.kind, Kind::Aggregate | Kind::Vote)
        }) {
            return Err(Error::InvalidEpoch);
        }
        // Vote positions are committed by their own record (`vote`).
        if tags.iter().any(|t| t.kind == Kind::Vote) {
            return Err(Error::InvalidEpoch);
        }
        // A sealed tag has tickets or it is nothing.
        if tags.iter().any(|t| t.kind == Kind::Sealed) {
            return Err(Error::InvalidEpoch);
        }
        let spaces: BTreeMap<Tag, u8> = ticketed.iter().copied().collect();
        let all: Vec<Tag> = tags
            .iter()
            .chain(ticketed.iter().map(|(t, _)| t))
            .copied()
            .collect();
        let tags = ordered(&all)?;
        let mut entries = Vec::with_capacity(tags.len());
        let mut leaves = Vec::with_capacity(tags.len());
        // values[d] is the node at depth d on the previous path.
        let mut values: Vec<Zeroizing<[u8; 32]>> = Vec::new();
        let mut last: Option<(Wide, usize)> = None;
        for &t in &tags {
            let path = wide(t);
            let (at, node) = self.covering(&path)?;
            let mut keep = 0;
            if let Some((prev, used)) = last
                && used == at
            {
                keep = (node.bits..BITS)
                    .find(|&i| bit(&prev, i) != bit(&path, i))
                    .unwrap_or(BITS);
            }
            if keep <= node.bits {
                values.clear();
                values.resize_with(BITS + 1, || Zeroizing::new([0; 32]));
                values[node.bits] = Zeroizing::new(*node.value);
                keep = node.bits;
            }
            for i in keep..BITS {
                values[i + 1] = child(&values[i], bit(&path, i));
            }
            last = Some((path, at));
            if let Some(&bits) = spaces.get(&t) {
                let table = TicketTable::build(&values[BITS], member, t, bits)?;
                let (seeds, keys) = table.commitments();
                leaves.push(slot_leaf(member, t, &seeds, &keys));
                entries.push(Entry::Tickets(table));
                continue;
            }
            let seed = seed_from(&values[BITS], member, t);
            // What the leaf holds beside the key hash: the hash of the seed
            // that a release will open, or, for a seed that is never
            // released, the holder of the key that signs the sum release.
            let seed_hash = match t.kind {
                Kind::Aggregate => sum_key_from(&values[BITS], member, t).holder(),
                _ => keccak(&[seed.as_ref()]),
            };
            let kp = kem::generate_key_pair(*seed);
            leaves.push(slot_leaf(member, t, &seed_hash, &keccak(&[kp.pk()])));
            entries.push(Entry::Key {
                public: Box::new(*kp.pk()),
                seed_hash,
            });
        }
        let tree = Tree::new(leaves).ok_or(Error::InvalidEpoch)?;
        let commitment = Commitment {
            member,
            chain_id: tags[0].slot.chain_id,
            epoch: tags[0].slot.epoch,
            count: tags.len() as u32,
            root: tree.root(),
        };
        Ok(Epoch {
            commitment,
            tags,
            tree,
            entries,
        })
    }

    /// Call only after the application authorizes disclosure of this tag.
    /// Aggregate and Sealed tags are never released.
    pub fn release(&self, epoch: &Epoch, tag: Tag) -> Result<Release, Error> {
        if matches!(tag.kind, Kind::Aggregate | Kind::Sealed) {
            return Err(Error::NotReleasable);
        }
        let (index, public, seed_hash) = epoch.key(tag)?;
        let seed = self.seed(epoch.commitment.member, tag)?;
        if keccak(&[seed.as_ref()]) != *seed_hash {
            return Err(Error::WrongRoot);
        }
        Ok(Release {
            member: epoch.commitment.member,
            tag,
            seed: *seed,
            key_hash: keccak(&[public]),
            path: epoch.tree.path(index).unwrap(),
        })
    }

    /// The release for the included tickets of a ticketed tag: the minimal
    /// set of GGM nodes whose leaves are exactly those tickets, with the
    /// multiproof of their seed leaves. Nothing below a cover node belongs
    /// to another ticket, so no excluded ticket's key follows from it. Call
    /// only after the local commit of the block that lists the tickets. A
    /// Sealed tag has no release.
    ///
    /// A release is for publication. A member that decapsulates with a
    /// ticket's key itself, before or without publishing the seed, commits
    /// a Sealed tag and takes the seed with [Master::sealed_seed]: the leaf
    /// of a released tag commits a hash of every seed, which must not
    /// stand beside a key that answers decapsulations.
    pub fn ticket_release(
        &self,
        epoch: &Epoch,
        tag: Tag,
        included: &[u32],
    ) -> Result<TicketRelease, Error> {
        if tag.kind == Kind::Sealed {
            return Err(Error::NotReleasable);
        }
        let (index, table) = epoch.tickets(tag)?;
        // Only a released tag has a seed tree to open.
        let seed_tree = table.seed_tree.as_ref().ok_or(Error::NotReleasable)?;
        let mut sorted = included.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        let spans = cover(table.bits, &sorted)?;
        if spans.is_empty() {
            return Err(Error::InvalidAccess);
        }
        // Walk down from the tag's node when the master still holds it;
        // from the root each node would cost the whole tag path again.
        let top = self.node(&wide(tag), BITS);
        let nodes = spans
            .iter()
            .map(|s| {
                let at = position(tag, s.depth, s.index);
                let to = BITS + usize::from(s.depth);
                let node = match &top {
                    Ok(top) => descend(top, &at, BITS, to),
                    Err(_) => self.node(&at, to)?,
                };
                Ok(CoverNode {
                    depth: s.depth,
                    index: s.index,
                    node: *node,
                })
            })
            .collect::<Result<Vec<_>, Error>>()?;
        let mut release = TicketRelease {
            member: epoch.commitment.member,
            tag,
            bits: table.bits,
            cover: nodes,
            proof: seed_tree.multiproof(&sorted).unwrap(),
            keys: table.commitments().1,
            slot: epoch.tree.path(index).unwrap(),
        };
        // A master that is not this epoch's would publish nodes that open
        // nothing: refuse before anything leaves.
        if release.verify(&epoch.commitment, tag, table.bits).is_err() {
            release.cover.iter_mut().for_each(|n| n.node.zeroize());
            return Err(Error::WrongRoot);
        }
        Ok(release)
    }

    /// The release rule for a code-indexed lane: publish the one leaf of
    /// slot lane `tag` that the code index selects for this member's
    /// position and the decided identity `id`, then erase the whole lane,
    /// and persist the erased state before the release is returned. A
    /// second call for the lane finds it punctured, so a member following
    /// this rule gives out at most one leaf per slot, and a copy of its
    /// state taken afterwards derives no other leaf of the slot. If `store`
    /// refuses, the release is wiped and not returned; the lane stays
    /// erased in memory.
    ///
    /// Call only after the member holds the block of identity `id` as
    /// decided for the slot.
    pub fn release_indexed(
        &mut self,
        epoch: &Epoch,
        tag: Tag,
        code: &CodeIndex,
        id: &Hash,
        position: usize,
        store: &mut dyn Durable,
    ) -> Result<TicketRelease, Error> {
        if epoch.ticket_bits(tag) != Some(code.bits()) || position >= code.members() {
            return Err(Error::WrongSlot);
        }
        let mut release = self.ticket_release(epoch, tag, &[code.index(id, position)])?;
        self.puncture_lane(tag);
        if store.persist(&self.export()).is_err() {
            release.cover.iter_mut().for_each(|n| n.node.zeroize());
            return Err(Error::NotDurable);
        }
        Ok(release)
    }

    /// The release rule for a ticketed lane: release the cover of the
    /// decision's ticket list (None when the block included no ticket),
    /// then erase the whole lane, and with it every ticket node. The
    /// excluded tickets' keys are then derivable from nothing this master
    /// holds, so a later corruption does not open what was sealed to them.
    /// As for [Master::resolve], a [Decision] exists only after the local
    /// commit of the admitting block.
    ///
    /// On a Sealed lane the rule is the same without the release: nothing
    /// is published, whatever the decision lists, and the lane is erased.
    pub fn resolve_tickets(
        &mut self,
        epoch: &Epoch,
        decision: &Decision,
    ) -> Result<Option<TicketRelease>, Error> {
        let tag = decision.tag();
        let (_, table) = epoch.tickets(tag)?;
        let (bits, included) = decision
            .ticket_bits()
            .zip(decision.included())
            .ok_or(Error::WrongSlot)?;
        if bits != table.bits {
            return Err(Error::WrongSlot);
        }
        let release = match included {
            [] => None,
            _ if tag.kind == Kind::Sealed => None,
            some => Some(self.ticket_release(epoch, tag, some)?),
        };
        self.puncture_lane(tag);
        Ok(release)
    }

    /// The key generation seed of one ticket of a Sealed tag, for the
    /// member's own use while the lane is open: it decapsulates what the
    /// ticket's holder sent. Never publish it or anything derived from it
    /// but the answers it protects; [crate::SealedOpening] is evidence
    /// against a member whose seed is seen. A master that is not this
    /// epoch's, or that has erased the lane, is refused. The schedule
    /// holds no hash of the seed, so the first check generates the key
    /// pair and compares its public key with the committed one.
    pub fn sealed_seed(&self, epoch: &Epoch, ticket: Ticket) -> Result<Zeroizing<[u8; 64]>, Error> {
        if ticket.tag.kind != Kind::Sealed {
            return Err(Error::WrongSlot);
        }
        let (_, table) = epoch.tickets(ticket.tag)?;
        if ticket.bits != table.bits || !ticket.valid() {
            return Err(Error::WrongSlot);
        }
        let node = self.node(&wide(ticket.tag), BITS)?;
        sealed_ticket_seed(table, &node, epoch.commitment.member, ticket)
    }

    /// The release rule for an exclusive lane: release the decided
    /// outcome, then erase every outcome of the lane, the released one
    /// included (its seed is public from now on). A [Decision] exists only
    /// once the block that admitted the outcome is committed locally, so no
    /// release can ride on a vote for a block that may still lose.
    pub fn resolve(&mut self, epoch: &Epoch, decision: &Decision) -> Result<Release, Error> {
        let tag = decision.tag();
        let r = self.release(epoch, tag)?;
        self.puncture_lane(tag);
        Ok(r)
    }

    /// The private key of an Aggregate tag and the one-time key that signs
    /// its sum release, for private use (linear release). The caller must
    /// puncture the tag afterwards. A master that is not this epoch's
    /// derives another signing key and is refused.
    pub(crate) fn key_pair(
        &self,
        epoch: &Epoch,
        tag: Tag,
    ) -> Result<(kem::MlKem768KeyPair, OneTimeKey), Error> {
        if tag.kind != Kind::Aggregate {
            return Err(Error::WrongSlot);
        }
        let (_, _, holder) = epoch.key(tag)?;
        let member = epoch.commitment.member;
        let node = self.node(&wide(tag), BITS)?;
        let signer = sum_key_from(&node, member, tag);
        if signer.holder() != *holder {
            return Err(Error::WrongRoot);
        }
        Ok((
            kem::generate_key_pair(*seed_from(&node, member, tag)),
            signer,
        ))
    }

    /// Erase one tag.
    pub fn puncture(&mut self, tag: Tag) {
        self.puncture_prefix(&wide(tag), BITS);
    }

    /// Erase every outcome of the tag's lane.
    pub fn puncture_lane(&mut self, tag: Tag) {
        self.puncture_prefix(&wide(tag), BITS - 32);
    }

    /// Erase every tag of one chain and epoch.
    pub fn puncture_epoch(&mut self, chain_id: u64, epoch: u64) {
        let mut p = [0; WIDE];
        p[..8].copy_from_slice(&chain_id.to_be_bytes());
        p[8..16].copy_from_slice(&epoch.to_be_bytes());
        self.puncture_prefix(&p, 128);
    }

    /// Erase every tag of one kind in one chain and epoch: the handover
    /// erases the epoch's vote positions this way.
    pub fn puncture_kind(&mut self, chain_id: u64, epoch: u64, kind: Kind) {
        let mut p = [0; WIDE];
        p[..8].copy_from_slice(&chain_id.to_be_bytes());
        p[8..16].copy_from_slice(&epoch.to_be_bytes());
        p[16] = kind as u8;
        self.puncture_prefix(&p, 136);
    }

    pub(crate) fn puncture_prefix(&mut self, path: &Wide, bits: usize) {
        let ancestor = |n: &Node| n.bits <= bits && agree(&n.prefix, path, n.bits);
        // Room for every node of the new state: an ancestor of the prefix
        // leaves at most `bits` siblings. So `out` never grows, and no
        // buffer of node values is freed by a reallocation.
        let ancestors = self.nodes.iter().filter(|n| ancestor(n)).count();
        let mut out = Vec::with_capacity(self.nodes.len() + ancestors * bits);
        // The new state is built from copies while every stored node stays
        // where it is. The old list is then dropped with its nodes in
        // place, and dropping a node wipes its value where it lies. Taking
        // the nodes out of the list first (`drain`) would wipe the copies
        // that were taken out and free the buffer with the punctured
        // ancestor and subtree still in it.
        for node in self.nodes.iter() {
            if ancestor(node) {
                // An ancestor of the punctured subtree: keep the co-path.
                let mut v = node.value.clone();
                for d in node.bits..bits {
                    let b = bit(path, d);
                    let mut prefix = truncate(path, d + 1);
                    prefix[d / 8] ^= 0x80 >> (d % 8);
                    out.push(Node {
                        bits: d + 1,
                        prefix,
                        value: child(&v, 1 - b),
                    });
                    v = child(&v, b);
                }
            } else if !(bits <= node.bits && agree(&node.prefix, path, bits)) {
                out.push(Node {
                    bits: node.bits,
                    prefix: node.prefix,
                    value: node.value.clone(),
                });
            }
            // Otherwise the node lies inside the punctured subtree and is
            // not copied.
        }
        self.nodes = out;
    }

    /// Number of stored subtree roots.
    pub fn nodes(&self) -> usize {
        self.nodes.len()
    }

    /// The whole secret state: per node, bits:u16 || prefix || value.
    pub fn export(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(NODE * self.nodes.len()));
        for n in &self.nodes {
            out.extend((n.bits as u16).to_le_bytes());
            out.extend(n.prefix);
            out.extend(n.value.iter());
        }
        out
    }

    pub fn import(data: &[u8]) -> Result<Self, Error> {
        if data.is_empty() || !data.len().is_multiple_of(NODE) {
            return Err(Error::InvalidEncoding);
        }
        let mut nodes = Vec::with_capacity(data.len() / NODE);
        for c in data.chunks(NODE) {
            let bits = usize::from(u16::from_le_bytes([c[0], c[1]]));
            let prefix: Wide = c[2..2 + WIDE].try_into().unwrap();
            if bits > 8 * WIDE || truncate(&prefix, bits) != prefix {
                return Err(Error::InvalidEncoding);
            }
            let mut value = Zeroizing::new([0u8; 32]);
            value.copy_from_slice(&c[2 + WIDE..]);
            nodes.push(Node {
                bits,
                prefix,
                value,
            });
        }
        Ok(Self { nodes })
    }

    /// Whether any stored node can derive the tag's seed.
    pub fn covers(&self, tag: Tag) -> bool {
        self.covering(&wide(tag)).is_ok()
    }
}

fn ordered(tags: &[Tag]) -> Result<Vec<Tag>, Error> {
    let mut v = tags.to_vec();
    v.sort_unstable();
    if v.is_empty()
        || v.len() > u32::MAX as usize
        || v.windows(2).any(|p| {
            p[0] == p[1]
                || p[0].slot.chain_id != p[1].slot.chain_id
                || p[0].slot.epoch != p[1].slot.epoch
        })
    {
        return Err(Error::InvalidEpoch);
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqtr_core::Slot;

    fn tag(kind: Kind, lane: u64, outcome: u32) -> Tag {
        Tag::new(
            kind,
            Slot {
                chain_id: 3,
                epoch: 4,
                round: lane,
                outcome,
            },
        )
    }

    /// Puncturing changes no other seed, refuses the punctured ones, and
    /// leaves no stored node above a punctured path.
    #[test]
    fn puncturing_is_exact() {
        let tags: Vec<Tag> = (0..6)
            .flat_map(|l| (0..3).map(move |o| tag(Kind::OwnChain, l, o)))
            .chain([
                tag(Kind::Clock, 2, 0),
                tag(Kind::Packets, u64::MAX, u32::MAX),
            ])
            .collect();
        let m = Master::from_secret(Zeroizing::new([7; 32]));
        let before: Vec<_> = tags.iter().map(|&t| *m.seed(1, t).unwrap()).collect();
        let mut p = Master::import(&m.export()).unwrap();
        p.puncture_lane(tag(Kind::OwnChain, 2, 1));
        p.puncture(tag(Kind::OwnChain, 4, 0));
        p.puncture(tag(Kind::Packets, u64::MAX, u32::MAX));
        let gone = |t: &Tag| {
            (t.kind == Kind::OwnChain && t.lane() == 2)
                || *t == tag(Kind::OwnChain, 4, 0)
                || t.kind == Kind::Packets
        };
        for (t, s) in tags.iter().zip(&before) {
            if gone(t) {
                assert_eq!(p.seed(1, *t).err(), Some(Error::Punctured), "{t:?}");
                assert!(!p.covers(*t));
                let path = wide(*t);
                assert!(p.nodes.iter().all(|n| !agree(&n.prefix, &path, n.bits)));
            } else {
                assert_eq!(*p.seed(1, *t).unwrap(), *s, "{t:?}");
            }
        }
        // The other lane of the same kind keeps its whole subtree.
        assert!(p.covers(tag(Kind::OwnChain, 3, 77)));
        let again = Master::import(&p.export()).unwrap();
        assert_eq!(*again.seed(1, tags[0]).unwrap(), before[0]);
        assert!(p.nodes() <= 3 * BITS);
        assert!(Master::import(&[0; NODE - 1]).is_err());
        assert_eq!(p.export().len() % NODE, 0);
        p.puncture_epoch(3, 4);
        assert!(tags.iter().all(|t| !p.covers(*t)));
        assert!(p.covers(Tag::new(
            Kind::OwnChain,
            Slot {
                epoch: 5,
                ..tags[0].slot
            }
        )));
    }

    #[test]
    fn commit_matches_single_derivation() {
        let tags: Vec<Tag> = (0..40)
            .map(|i| tag(Kind::OwnChain, i / 3, i as u32 % 3))
            .collect();
        let mut m = Master::from_secret(Zeroizing::new([9; 32]));
        m.puncture(tag(Kind::OwnChain, 13, 2));
        let e = m.commit(5, &tags).unwrap();
        for &t in &tags {
            let r = m.release(&e, t).unwrap();
            assert_eq!(r.seed, *m.seed(5, t).unwrap());
        }
        m.puncture(tag(Kind::OwnChain, 1, 1));
        assert_eq!(m.commit(5, &tags).err(), Some(Error::Punctured));
    }

    /// The ticketed-lane shape on this tree: the cover of an included set
    /// derives exactly the included tickets' leaves; after puncturing the
    /// excluded tickets, no stored node derives any of them.
    #[test]
    fn ticket_cover_and_puncture() {
        let t = tag(Kind::OwnChain, 9, 0);
        let bits = 6;
        let included: Vec<u32> = vec![0, 1, 2, 3, 5, 8, 9, 10, 11, 12, 13, 14, 15, 40, 63];
        let mut m = Master::from_secret(Zeroizing::new([4; 32]));
        let ticket = |t: Tag, j: u32, bits: usize| position(t, bits as u8, j);
        let nodes: Vec<(Wide, usize)> = cover(bits as u8, &included)
            .unwrap()
            .iter()
            .map(|s| (position(t, s.depth, s.index), BITS + usize::from(s.depth)))
            .collect();
        assert_eq!(nodes.len(), 5);
        let leaf = |m: &Master, j: u32| m.node(&ticket(t, j, bits), BITS + bits).unwrap();
        for j in 0..64u32 {
            let p = ticket(t, j, bits);
            let under: Vec<_> = nodes.iter().filter(|(c, d)| agree(c, &p, *d)).collect();
            assert_eq!(
                under.len(),
                usize::from(included.contains(&j)),
                "ticket {j}"
            );
            if let Some((c, d)) = under.first() {
                // A holder of the published cover node derives the leaf.
                let public = m.node(c, *d).unwrap();
                assert_eq!(*descend(&public, &p, *d, BITS + bits), *leaf(&m, j));
            }
        }
        let other_tag = *m.seed(1, tag(Kind::OwnChain, 9, 1)).unwrap();
        let own_seed = *m.seed(1, t).unwrap();
        for j in (0..64).filter(|j| !included.contains(j)) {
            m.puncture_prefix(&ticket(t, j, bits), BITS + bits);
        }
        for j in 0..64u32 {
            let p = ticket(t, j, bits);
            let got = m.node(&p, BITS + bits);
            assert_eq!(got.is_ok(), included.contains(&j), "ticket {j}");
            if !included.contains(&j) {
                assert!(m.nodes.iter().all(|n| !agree(&n.prefix, &p, n.bits)));
            }
        }
        // Puncturing below a tag removes the tag's own seed (its node is
        // gone) but no other tag's.
        assert_eq!(m.seed(1, t).err(), Some(Error::Punctured));
        // Nodes left inside the ticket subtree never stand in for the tag.
        assert!(!m.covers(t));
        assert_eq!(m.commit(1, &[t]).err(), Some(Error::Punctured));
        assert_ne!(own_seed, [0; 64]);
        assert_eq!(*m.seed(1, tag(Kind::OwnChain, 9, 1)).unwrap(), other_tag);
    }
}
