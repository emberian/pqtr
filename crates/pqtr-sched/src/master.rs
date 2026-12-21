//! A puncturable master: seeds come from a GGM tree over the 232-bit tag
//! path (chain, epoch, kind, lane, outcome). The master's state is a set of
//! disjoint subtree roots. Puncturing a prefix replaces the root covering it
//! with the siblings along the way down and erases the rest, so the state
//! afterwards holds no node from which a seed under that prefix can be
//! derived. Seeds outside the prefix are unchanged.
//!
//! Prefixes are stored with room for 32 more bits below a tag's node, so a
//! ticketed lane (per-ticket keys under one tag, released as a minimal cover
//! of the included tickets, the rest punctured) can hang its ticket subtree
//! there and reuse `Master::node` and puncturing unchanged (the test
//! `ticket_cover_and_puncture` exercises that shape). A tag's
//! own seed is X(`pqtr/v2/seed` || node || ...), domain-separated from the
//! children X(`pqtr/v2/ggm` || node), so the two uses never share a value.
use crate::schedule::{Commitment, Epoch, Member, Release, slot_leaf};
use crate::tag::{Kind, PATH, Tag};
use crate::{Error, random};
use libcrux_ml_kem::mlkem768 as kem;
use pqtr_core::{keccak, merkle::Tree, shake256};
use zeroize::Zeroizing;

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

fn child(value: &[u8; 32], b: u8) -> Zeroizing<[u8; 32]> {
    let mut both = Zeroizing::new([0u8; 64]);
    shake256(&[b"pqtr/v2/ggm", value], &mut *both);
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&both[32 * b as usize..32 * (b as usize + 1)]);
    out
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
        let tags = ordered(tags)?;
        let mut public = Vec::with_capacity(tags.len());
        let mut seed_hashes = Vec::with_capacity(tags.len());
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
            let seed = seed_from(&values[BITS], member, t);
            let seed_hash = keccak(&[seed.as_ref()]);
            let kp = kem::generate_key_pair(*seed);
            leaves.push(slot_leaf(member, t, &seed_hash, &keccak(&[kp.pk()])));
            public.push(*kp.pk());
            seed_hashes.push(seed_hash);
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
            public,
            seed_hashes,
        })
    }

    /// Call only after the application authorizes disclosure of this tag.
    /// Aggregate tags are never released.
    pub fn release(&self, epoch: &Epoch, tag: Tag) -> Result<Release, Error> {
        if tag.kind == Kind::Aggregate {
            return Err(Error::NotReleasable);
        }
        let index = epoch.index(tag)?;
        let seed = self.seed(epoch.commitment.member, tag)?;
        if keccak(&[seed.as_ref()]) != epoch.seed_hashes[index as usize] {
            return Err(Error::WrongRoot);
        }
        Ok(Release {
            member: epoch.commitment.member,
            tag,
            seed: *seed,
            key_hash: keccak(&[&epoch.public[index as usize]]),
            path: epoch.tree.path(index).unwrap(),
        })
    }

    /// The release rule for an exclusive lane: release the admitted
    /// outcome, then erase every outcome of the lane, the released one
    /// included (its seed is public from now on). Call only after the local
    /// commit of the block that admitted the outcome, never while voting on
    /// it: a release attached to a precommit can leak an outcome that loses.
    pub fn resolve(&mut self, epoch: &Epoch, tag: Tag) -> Result<Release, Error> {
        let r = self.release(epoch, tag)?;
        self.puncture_lane(tag);
        Ok(r)
    }

    /// The private key of a tag, for private use (linear release). The
    /// caller must puncture the tag afterwards.
    pub(crate) fn key_pair(&self, epoch: &Epoch, tag: Tag) -> Result<kem::MlKem768KeyPair, Error> {
        let index = epoch.index(tag)?;
        let seed = self.seed(epoch.commitment.member, tag)?;
        if keccak(&[seed.as_ref()]) != epoch.seed_hashes[index as usize] {
            return Err(Error::WrongRoot);
        }
        Ok(kem::generate_key_pair(*seed))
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

    pub(crate) fn puncture_prefix(&mut self, path: &Wide, bits: usize) {
        let mut out = Vec::with_capacity(self.nodes.len() + bits);
        for node in self.nodes.drain(..) {
            if node.bits <= bits && agree(&node.prefix, path, node.bits) {
                // An ancestor of the punctured subtree: keep the co-path.
                let mut v = node.value;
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
                out.push(node);
            }
            // Otherwise the node lies inside the punctured subtree and is
            // dropped, which zeroizes it.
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

    /// Ticket j's position: the tag's path, then j in the next `ticket_bits`
    /// bits, most significant first.
    fn ticket(tag: Tag, j: u32, ticket_bits: usize) -> Wide {
        let mut w = wide(tag);
        let shifted = if ticket_bits == 0 {
            0
        } else {
            j << (32 - ticket_bits)
        };
        w[PATH..].copy_from_slice(&shifted.to_be_bytes());
        w
    }

    /// The minimal set of subtrees below `tag` whose leaves (at depth
    /// BITS + ticket_bits) are exactly the included tickets. Public: it depends
    /// only on the included set. A ticket release publishes these nodes.
    fn cover(tag: Tag, ticket_bits: usize, included: &[u32]) -> Vec<(Wide, usize)> {
        let mut set: Vec<u32> = included.to_vec();
        set.sort_unstable();
        set.dedup();
        let mut out = Vec::new();
        // Recurse over (first ticket, size) blocks.
        let mut stack = vec![(0u64, 1u64 << ticket_bits, 0usize)];
        while let Some((start, size, depth)) = stack.pop() {
            let lo = set.partition_point(|&j| u64::from(j) < start);
            let hi = set.partition_point(|&j| u64::from(j) < start + size);
            if lo == hi {
                continue;
            }
            if (hi - lo) as u64 == size {
                out.push((ticket(tag, start as u32, ticket_bits), BITS + depth));
                continue;
            }
            let half = size / 2;
            stack.push((start + half, half, depth + 1));
            stack.push((start, half, depth + 1));
        }
        out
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
        let nodes = cover(t, bits, &included);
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
