use super::Error;
use crate::tag::Tag;
use crate::tickets::TicketTable;
use libcrux_ml_kem::mlkem768 as kem;
use pqtr_core::{
    Hash, keccak,
    merkle::{Path, Tree},
    take,
};

pub type Member = u32;
pub type PublicKey = [u8; 1184];

/// The registry must authenticate this entire record. One tree commits,
/// per slot, the member, the slot, the seed hash and the key hash together.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Commitment {
    pub member: Member,
    pub chain_id: u64,
    pub epoch: u64,
    pub count: u32,
    pub root: Hash,
}

/// What one tag's leaf commits: one key, or a ticket space of keys.
pub(crate) enum Entry {
    Key {
        public: Box<PublicKey>,
        seed_hash: Hash,
    },
    Tickets(TicketTable),
}

/// Public schedule. Holds seed hashes but no unreleased seed.
pub struct Epoch {
    pub(crate) commitment: Commitment,
    pub(crate) tags: Vec<Tag>,
    pub(crate) tree: Tree,
    pub(crate) entries: Vec<Entry>,
}

/// Opening of one leaf with the encapsulation key. Senders use it before
/// the slot finalizes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublishedKey {
    pub member: Member,
    pub tag: Tag,
    pub key: PublicKey,
    /// The hash of the seed a release will open. For an Aggregate tag,
    /// whose seed is never released, this is not a hash of the seed: it is
    /// the holder of the one-time key that signs the member's sum release.
    pub seed_hash: Hash,
    pub path: Path,
}

/// Opening of one leaf with the seed. Anyone who sees this can open the
/// member's shares in every ciphertext for this slot. Checking it costs
/// Keccak only; whether the seed generates the committed key is the
/// [FraudProof] question.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Release {
    pub member: Member,
    pub tag: Tag,
    pub seed: [u8; 64],
    pub key_hash: Hash,
    pub path: Path,
}

/// Opening of one leaf by its two hashes, from either kind of opening.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeafOpening {
    pub member: Member,
    pub tag: Tag,
    pub seed_hash: Hash,
    pub key_hash: Hash,
    pub path: Path,
}

/// The committed leaf. Binding member and slot stops one member from
/// reusing another's tree; binding both hashes in one leaf stops a seed and
/// its key from sitting at different positions.
pub fn slot_leaf(member: Member, tag: Tag, seed_hash: &Hash, key_hash: &Hash) -> Hash {
    keccak(&[
        b"pqtr/v2/slot-leaf",
        &member.to_le_bytes(),
        &tag.encode(),
        seed_hash,
        key_hash,
    ])
}

impl Epoch {
    pub fn commitment(&self) -> Commitment {
        self.commitment
    }
    pub(crate) fn index(&self, tag: Tag) -> Result<u32, Error> {
        self.tags
            .binary_search(&tag)
            .map(|i| i as u32)
            .map_err(|_| Error::WrongSlot)
    }
    /// The leaf index, key and seed hash of a tag with one key. A ticketed
    /// tag has no key of its own.
    pub(crate) fn key(&self, tag: Tag) -> Result<(u32, &PublicKey, &Hash), Error> {
        let index = self.index(tag)?;
        match &self.entries[index as usize] {
            Entry::Key { public, seed_hash } => Ok((index, public, seed_hash)),
            Entry::Tickets(_) => Err(Error::WrongSlot),
        }
    }
    /// The leaf index and ticket table of a ticketed tag.
    pub(crate) fn tickets(&self, tag: Tag) -> Result<(u32, &TicketTable), Error> {
        let index = self.index(tag)?;
        match &self.entries[index as usize] {
            Entry::Tickets(table) => Ok((index, table)),
            Entry::Key { .. } => Err(Error::WrongSlot),
        }
    }
    pub fn publish(&self, tag: Tag) -> Result<PublishedKey, Error> {
        let (index, key, seed_hash) = self.key(tag)?;
        Ok(PublishedKey {
            member: self.commitment.member,
            tag,
            key: *key,
            seed_hash: *seed_hash,
            path: self.tree.path(index).unwrap(),
        })
    }
}

impl Commitment {
    pub(crate) fn check(&self, member: Member, tag: Tag, expected: Tag) -> Result<(), Error> {
        if member != self.member {
            return Err(Error::WrongMember);
        }
        if tag != expected || tag.slot.chain_id != self.chain_id || tag.slot.epoch != self.epoch {
            return Err(Error::WrongSlot);
        }
        Ok(())
    }
}

impl LeafOpening {
    /// Keccak only. Check against the expected slot, not just the claimed slot.
    pub fn verify(&self, c: &Commitment, expected: Tag) -> Result<(), Error> {
        c.check(self.member, self.tag, expected)?;
        let leaf = slot_leaf(self.member, self.tag, &self.seed_hash, &self.key_hash);
        if !self.path.verify(&c.root, c.count, leaf) {
            return Err(Error::WrongRoot);
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        encode_opening(
            self.member,
            self.tag,
            &[&self.seed_hash, &self.key_hash],
            &self.path,
        )
    }

    fn read(b: &mut &[u8]) -> Option<Self> {
        let (member, tag) = read_head(b)?;
        let seed_hash = take(b)?;
        let key_hash = take(b)?;
        let path = read_path(b)?;
        Some(Self {
            member,
            tag,
            seed_hash,
            key_hash,
            path,
        })
    }

    pub fn decode(mut data: &[u8]) -> Result<Self, Error> {
        Self::read(&mut data)
            .filter(|_| data.is_empty())
            .ok_or(Error::InvalidEncoding)
    }
}

impl From<&Release> for LeafOpening {
    fn from(r: &Release) -> Self {
        Self {
            member: r.member,
            tag: r.tag,
            seed_hash: keccak(&[&r.seed]),
            key_hash: r.key_hash,
            path: r.path.clone(),
        }
    }
}

impl From<&PublishedKey> for LeafOpening {
    fn from(p: &PublishedKey) -> Self {
        Self {
            member: p.member,
            tag: p.tag,
            seed_hash: p.seed_hash,
            key_hash: keccak(&[&p.key]),
            path: p.path.clone(),
        }
    }
}

// Each opening type has fixed-size payload fields. Bound allocation before
// reading an untrusted path, and reject trailing bytes at the boundary.
fn encode_opening(
    member: Member,
    tag: Tag,
    payload: &[&[u8]],
    path: &Path,
) -> Result<Vec<u8>, Error> {
    let depth = path.siblings.len();
    if depth > 32 {
        return Err(Error::InvalidEncoding);
    }
    let size: usize = payload.iter().map(|p| p.len()).sum();
    let mut out = Vec::with_capacity(49 + size + 32 * depth);
    out.extend(member.to_le_bytes());
    out.extend(tag.encode());
    for p in payload {
        out.extend_from_slice(p);
    }
    out.extend(path.index.to_le_bytes());
    out.push(depth as u8);
    out.extend_from_slice(path.siblings.as_flattened());
    Ok(out)
}

pub(crate) fn read_head(b: &mut &[u8]) -> Option<(Member, Tag)> {
    let member = u32::from_le_bytes(take(b)?);
    let tag = Tag::read(b)?;
    Some((member, tag))
}

pub(crate) fn read_path(b: &mut &[u8]) -> Option<Path> {
    let index = u32::from_le_bytes(take(b)?);
    let [depth] = take(b)?;
    if depth > 32 {
        return None;
    }
    let siblings = (0..depth).map(|_| take(b)).collect::<Option<_>>()?;
    Some(Path { index, siblings })
}

impl PublishedKey {
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        encode_opening(
            self.member,
            self.tag,
            &[&self.key, &self.seed_hash],
            &self.path,
        )
    }
    fn read(b: &mut &[u8]) -> Option<Self> {
        let (member, tag) = read_head(b)?;
        let key = take(b)?;
        let seed_hash = take(b)?;
        let path = read_path(b)?;
        Some(Self {
            member,
            tag,
            key,
            seed_hash,
            path,
        })
    }

    pub fn decode(mut data: &[u8]) -> Result<Self, Error> {
        Self::read(&mut data)
            .filter(|_| data.is_empty())
            .ok_or(Error::InvalidEncoding)
    }

    /// Keccak path check plus libcrux key validation.
    pub fn verify(&self, c: &Commitment, expected: Tag) -> Result<(), Error> {
        LeafOpening::from(self).verify(c, expected)?;
        if !kem::validate_public_key(&self.key.into()) {
            return Err(Error::InvalidKey);
        }
        Ok(())
    }
}

impl Release {
    /// Keccak only. Check against the expected slot, not just the claimed slot.
    pub fn verify(&self, c: &Commitment, expected: Tag) -> Result<(), Error> {
        LeafOpening::from(self).verify(c, expected)
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        encode_opening(
            self.member,
            self.tag,
            &[&self.seed, &self.key_hash],
            &self.path,
        )
    }

    pub(crate) fn read(b: &mut &[u8]) -> Option<Self> {
        let (member, tag) = read_head(b)?;
        let seed = take(b)?;
        let key_hash = take(b)?;
        let path = read_path(b)?;
        Some(Self {
            member,
            tag,
            seed,
            key_hash,
            path,
        })
    }

    pub fn decode(mut data: &[u8]) -> Result<Self, Error> {
        Self::read(&mut data)
            .filter(|_| data.is_empty())
            .ok_or(Error::InvalidEncoding)
    }
}

/// Two releases for different outcomes of one lane. Keccak only. Sound as
/// slashing evidence only if operators release after their local decision
/// (see the crate's timing rule): an honest Tendermint validator may
/// precommit two values of one height in different rounds, so releases
/// attached to precommits would make honest operators slashable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Equivocation(pub Release, pub Release);

impl Equivocation {
    /// Both openings must verify against the *same* trusted registry record.
    pub fn verify(&self, c: &Commitment) -> Result<(), Error> {
        let (a, b) = (self.0.tag, self.1.tag);
        self.0.verify(c, a)?;
        self.1.verify(c, b)?;
        if !a.conflicts(&b) {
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
        let a = Release::read(&mut data).ok_or(Error::InvalidEncoding)?;
        let b = Release::decode(data)?;
        Ok(Self(a, b))
    }
}

/// Two leaves for the same slot at different positions of one tree. An
/// honest tree has one leaf per slot, so this costs a Keccak second
/// preimage to forge. Keccak only. Build it from a release and a published
/// key that disagree on the key hash, or from any two openings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DuplicateSlot(pub LeafOpening, pub LeafOpening);

impl DuplicateSlot {
    pub fn verify(&self, c: &Commitment) -> Result<(), Error> {
        let tag = self.0.tag;
        self.0.verify(c, tag)?;
        self.1.verify(c, tag)?;
        if self.0.path.index == self.1.path.index {
            return Err(Error::NotDuplicate);
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut out = self.0.encode()?;
        out.extend(self.1.encode()?);
        Ok(out)
    }
    pub fn decode(mut data: &[u8]) -> Result<Self, Error> {
        let a = LeafOpening::read(&mut data).ok_or(Error::InvalidEncoding)?;
        let b = LeafOpening::decode(data)?;
        Ok(Self(a, b))
    }
}

/// A release whose seed does not generate the key whose hash its own leaf
/// commits. Needs ML-KEM key generation, so it is an off-chain check unless
/// the chain offers ML-KEM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FraudProof(pub Release);

impl FraudProof {
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.0.encode()
    }
    pub fn decode(data: &[u8]) -> Result<Self, Error> {
        Release::decode(data).map(Self)
    }

    pub fn verify(&self, c: &Commitment) -> Result<(), Error> {
        self.0.verify(c, self.0.tag)?;
        if keccak(&[kem::generate_key_pair(self.0.seed).pk()]) == self.0.key_hash {
            return Err(Error::NotFraud);
        }
        Ok(())
    }
}
