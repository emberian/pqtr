use super::{Error, Slot, random};
use libcrux_ml_kem::mlkem768 as kem;
use pqtr_core::{
    Hash, keccak,
    merkle::{Path, Tree},
    shake256, take,
};
use zeroize::Zeroizing;

pub type Member = u32;
pub type PublicKey = [u8; 1184];

/// Use an independent, uniformly random master for each member.
pub struct Master(Zeroizing<[u8; 32]>);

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

/// Public schedule. Holds seed hashes but no unreleased seed.
pub struct Epoch {
    commitment: Commitment,
    slots: Vec<Slot>,
    tree: Tree,
    public: Vec<PublicKey>,
    seed_hashes: Vec<Hash>,
}

/// Opening of one leaf with the encapsulation key. Senders use it before
/// the slot finalizes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublishedKey {
    pub member: Member,
    pub slot: Slot,
    pub key: PublicKey,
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
    pub slot: Slot,
    pub seed: [u8; 64],
    pub key_hash: Hash,
    pub path: Path,
}

/// Opening of one leaf by its two hashes, from either kind of opening.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeafOpening {
    pub member: Member,
    pub slot: Slot,
    pub seed_hash: Hash,
    pub key_hash: Hash,
    pub path: Path,
}

/// The committed leaf. Binding member and slot stops one member from
/// reusing another's tree; binding both hashes in one leaf stops a seed and
/// its key from sitting at different positions.
pub fn slot_leaf(member: Member, slot: Slot, seed_hash: &Hash, key_hash: &Hash) -> Hash {
    keccak(&[
        b"pqtr/v2/slot-leaf",
        &member.to_le_bytes(),
        &slot.encode(),
        seed_hash,
        key_hash,
    ])
}

impl Master {
    pub fn generate() -> Result<Self, Error> {
        Ok(Self(random()?))
    }
    pub fn from_secret(secret: Zeroizing<[u8; 32]>) -> Self {
        Self(secret)
    }

    fn seed(&self, member: Member, slot: Slot) -> Zeroizing<[u8; 64]> {
        let mut seed = Zeroizing::new([0; 64]);
        shake256(
            &[
                b"pqtr/v2/seed",
                self.0.as_ref(),
                &member.to_le_bytes(),
                &slot.encode(),
            ],
            &mut *seed,
        );
        seed
    }

    /// Sort by (round, outcome) within one chain and epoch, generate every
    /// key and commit one leaf per slot.
    pub fn commit(&self, member: Member, slots: &[Slot]) -> Result<Epoch, Error> {
        let slots = ordered(slots)?;
        let mut public = Vec::with_capacity(slots.len());
        let mut seed_hashes = Vec::with_capacity(slots.len());
        let mut leaves = Vec::with_capacity(slots.len());
        for &s in &slots {
            let seed = self.seed(member, s);
            let seed_hash = keccak(&[seed.as_ref()]);
            let kp = kem::generate_key_pair(*seed);
            leaves.push(slot_leaf(member, s, &seed_hash, &keccak(&[kp.pk()])));
            public.push(*kp.pk());
            seed_hashes.push(seed_hash);
        }
        let tree = Tree::new(leaves).ok_or(Error::InvalidEpoch)?;
        let commitment = Commitment {
            member,
            chain_id: slots[0].chain_id,
            epoch: slots[0].epoch,
            count: slots.len() as u32,
            root: tree.root(),
        };
        Ok(Epoch {
            commitment,
            slots,
            tree,
            public,
            seed_hashes,
        })
    }

    /// Call only after the application authorizes disclosure for this outcome.
    pub fn release(&self, epoch: &Epoch, slot: Slot) -> Result<Release, Error> {
        let index = epoch.index(slot)?;
        let seed = self.seed(epoch.commitment.member, slot);
        if keccak(&[seed.as_ref()]) != epoch.seed_hashes[index as usize] {
            return Err(Error::WrongRoot);
        }
        Ok(Release {
            member: epoch.commitment.member,
            slot,
            seed: *seed,
            key_hash: keccak(&[&epoch.public[index as usize]]),
            path: epoch.tree.path(index).unwrap(),
        })
    }
}

fn ordered(slots: &[Slot]) -> Result<Vec<Slot>, Error> {
    let mut v = slots.to_vec();
    v.sort_unstable();
    if v.is_empty()
        || v.len() > u32::MAX as usize
        || v.windows(2)
            .any(|p| p[0] == p[1] || p[0].chain_id != p[1].chain_id || p[0].epoch != p[1].epoch)
    {
        return Err(Error::InvalidEpoch);
    }
    Ok(v)
}

impl Epoch {
    pub fn commitment(&self) -> Commitment {
        self.commitment
    }
    fn index(&self, slot: Slot) -> Result<u32, Error> {
        self.slots
            .binary_search(&slot)
            .map(|i| i as u32)
            .map_err(|_| Error::WrongSlot)
    }
    pub fn publish(&self, slot: Slot) -> Result<PublishedKey, Error> {
        let index = self.index(slot)?;
        Ok(PublishedKey {
            member: self.commitment.member,
            slot,
            key: self.public[index as usize],
            seed_hash: self.seed_hashes[index as usize],
            path: self.tree.path(index).unwrap(),
        })
    }
}

impl Commitment {
    fn check(&self, member: Member, slot: Slot, expected: Slot) -> Result<(), Error> {
        if member != self.member {
            return Err(Error::WrongMember);
        }
        if slot != expected || slot.chain_id != self.chain_id || slot.epoch != self.epoch {
            return Err(Error::WrongSlot);
        }
        Ok(())
    }
}

impl LeafOpening {
    /// Keccak only. Check against the expected slot, not just the claimed slot.
    pub fn verify(&self, c: &Commitment, expected: Slot) -> Result<(), Error> {
        c.check(self.member, self.slot, expected)?;
        let leaf = slot_leaf(self.member, self.slot, &self.seed_hash, &self.key_hash);
        if !self.path.verify(&c.root, c.count, leaf) {
            return Err(Error::WrongRoot);
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        encode_opening(
            self.member,
            self.slot,
            &[&self.seed_hash, &self.key_hash],
            &self.path,
        )
    }

    fn read(b: &mut &[u8]) -> Option<Self> {
        let (member, slot) = read_head(b)?;
        let seed_hash = take(b)?;
        let key_hash = take(b)?;
        let path = read_path(b)?;
        Some(Self {
            member,
            slot,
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
            slot: r.slot,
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
            slot: p.slot,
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
    slot: Slot,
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
    out.extend(slot.encode());
    for p in payload {
        out.extend_from_slice(p);
    }
    out.extend(path.index.to_le_bytes());
    out.push(depth as u8);
    out.extend_from_slice(path.siblings.as_flattened());
    Ok(out)
}

fn read_head(b: &mut &[u8]) -> Option<(Member, Slot)> {
    let member = u32::from_le_bytes(take(b)?);
    let slot = Slot::decode(&take::<{ Slot::LEN }>(b)?)?;
    Some((member, slot))
}

fn read_path(b: &mut &[u8]) -> Option<Path> {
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
            self.slot,
            &[&self.key, &self.seed_hash],
            &self.path,
        )
    }
    fn read(b: &mut &[u8]) -> Option<Self> {
        let (member, slot) = read_head(b)?;
        let key = take(b)?;
        let seed_hash = take(b)?;
        let path = read_path(b)?;
        Some(Self {
            member,
            slot,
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
    pub fn verify(&self, c: &Commitment, expected: Slot) -> Result<(), Error> {
        LeafOpening::from(self).verify(c, expected)?;
        if !kem::validate_public_key(&self.key.into()) {
            return Err(Error::InvalidKey);
        }
        Ok(())
    }
}

impl Release {
    /// Keccak only. Check against the expected slot, not just the claimed slot.
    pub fn verify(&self, c: &Commitment, expected: Slot) -> Result<(), Error> {
        LeafOpening::from(self).verify(c, expected)
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        encode_opening(
            self.member,
            self.slot,
            &[&self.seed, &self.key_hash],
            &self.path,
        )
    }

    fn read(b: &mut &[u8]) -> Option<Self> {
        let (member, slot) = read_head(b)?;
        let seed = take(b)?;
        let key_hash = take(b)?;
        let path = read_path(b)?;
        Some(Self {
            member,
            slot,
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

/// Two releases for different outcomes of one round. Keccak only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Equivocation(pub Release, pub Release);

impl Equivocation {
    /// Both openings must verify against the *same* trusted registry record.
    pub fn verify(&self, c: &Commitment) -> Result<(), Error> {
        let (a, b) = (self.0.slot, self.1.slot);
        self.0.verify(c, a)?;
        self.1.verify(c, b)?;
        if a.round != b.round || a.outcome == b.outcome {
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
        let slot = self.0.slot;
        self.0.verify(c, slot)?;
        self.1.verify(c, slot)?;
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
        self.0.verify(c, self.0.slot)?;
        if keccak(&[kem::generate_key_pair(self.0.seed).pk()]) == self.0.key_hash {
            return Err(Error::NotFraud);
        }
        Ok(())
    }
}
