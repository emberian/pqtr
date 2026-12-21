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

/// Use an independent, uniformly random master for each validator.
pub struct Master(Zeroizing<[u8; 32]>);

/// The staking registry must authenticate this entire record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Commitment {
    pub member: Member,
    pub chain_id: u64,
    pub epoch: u64,
    pub count: u32,
    pub seed_root: Hash,
    pub key_root: Hash,
}

/// Public schedule. No unreleased seed is retained here.
pub struct Epoch {
    commitment: Commitment,
    slots: Vec<Slot>,
    seeds: Tree,
    keys: Tree,
    public: Vec<PublicKey>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublishedKey {
    pub member: Member,
    pub slot: Slot,
    pub key: PublicKey,
    pub path: Path,
}

/// Public disclosure. Anyone who sees this can open the member's share
/// in every ciphertext for this slot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Release {
    pub member: Member,
    pub slot: Slot,
    pub seed: [u8; 64],
    pub path: Path,
}

fn seed_leaf(slot: Slot, seed: &[u8; 64]) -> Hash {
    keccak(&[b"pqtr/v1/seed-leaf", &slot.encode(), &keccak(&[seed])])
}
fn key_leaf(slot: Slot, key: &PublicKey) -> Hash {
    keccak(&[b"pqtr/v1/key-leaf", &slot.encode(), &keccak(&[key])])
}

impl Master {
    pub fn generate() -> Result<Self, Error> {
        Ok(Self(random()?))
    }
    pub fn from_secret(secret: Zeroizing<[u8; 32]>) -> Self {
        Self(secret)
    }

    fn seed(&self, slot: Slot) -> Zeroizing<[u8; 64]> {
        let mut seed = Zeroizing::new([0; 64]);
        shake256(
            &[b"pqtr/v1/seed", self.0.as_ref(), &slot.encode()],
            &mut *seed,
        );
        seed
    }

    /// Seed-only tree for the same canonical ordering as [Self::commit].
    pub fn seed_tree(&self, slots: &[Slot]) -> Result<Tree, Error> {
        let slots = ordered(slots)?;
        Tree::new(slots.iter().map(|&s| seed_leaf(s, &self.seed(s))).collect())
            .ok_or(Error::InvalidEpoch)
    }

    /// Sort by (round, outcome) within one chain and epoch. Generate both
    /// trees in a single pass over the secret material.
    pub fn commit(&self, member: Member, slots: &[Slot]) -> Result<Epoch, Error> {
        let slots = ordered(slots)?;
        let mut public = Vec::with_capacity(slots.len());
        let mut seeds = Vec::with_capacity(slots.len());
        let mut keys = Vec::with_capacity(slots.len());
        for &s in &slots {
            let seed = self.seed(s);
            seeds.push(seed_leaf(s, &seed));
            let kp = kem::generate_key_pair(*seed);
            keys.push(key_leaf(s, kp.pk()));
            public.push(*kp.pk());
        }
        let seeds = Tree::new(seeds).ok_or(Error::InvalidEpoch)?;
        let keys = Tree::new(keys).ok_or(Error::InvalidEpoch)?;
        let commitment = Commitment {
            member,
            chain_id: slots[0].chain_id,
            epoch: slots[0].epoch,
            count: slots.len() as u32,
            seed_root: seeds.root(),
            key_root: keys.root(),
        };
        Ok(Epoch {
            commitment,
            slots,
            seeds,
            keys,
            public,
        })
    }

    /// Call only after the application authorizes disclosure for this outcome.
    pub fn release(&self, epoch: &Epoch, slot: Slot) -> Result<Release, Error> {
        let index = epoch.index(slot)?;
        let seed = self.seed(slot);
        let path = epoch.seeds.path(index).unwrap();
        if !path.verify(
            &epoch.commitment.seed_root,
            epoch.commitment.count,
            seed_leaf(slot, &seed),
        ) {
            return Err(Error::WrongSeedRoot);
        }
        Ok(Release {
            member: epoch.commitment.member,
            slot,
            seed: *seed,
            path,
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
            path: self.keys.path(index).unwrap(),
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

// The opening type determines the fixed payload length. Bound allocation
// before reading an untrusted path, and reject trailing bytes at the boundary.
fn encode_opening(
    member: Member,
    slot: Slot,
    payload: &[u8],
    path: &Path,
) -> Result<Vec<u8>, Error> {
    let depth = path.siblings.len();
    if depth > 32 {
        return Err(Error::InvalidEncoding);
    }
    let mut out = Vec::with_capacity(49 + payload.len() + 32 * depth);
    out.extend(member.to_le_bytes());
    out.extend(slot.encode());
    out.extend_from_slice(payload);
    out.extend(path.index.to_le_bytes());
    out.push(depth as u8);
    out.extend_from_slice(path.siblings.as_flattened());
    Ok(out)
}

fn read_opening<const N: usize>(b: &mut &[u8]) -> Option<(Member, Slot, [u8; N], Path)> {
    let member = u32::from_le_bytes(take(b)?);
    let slot = Slot::decode(&take::<{ Slot::LEN }>(b)?)?;
    let payload = take(b)?;
    let index = u32::from_le_bytes(take(b)?);
    let [depth] = take(b)?;
    if depth > 32 {
        return None;
    }
    let siblings = (0..depth).map(|_| take(b)).collect::<Option<_>>()?;
    Some((member, slot, payload, Path { index, siblings }))
}

impl PublishedKey {
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        encode_opening(self.member, self.slot, &self.key, &self.path)
    }
    pub fn decode(mut data: &[u8]) -> Result<Self, Error> {
        let (member, slot, key, path) = read_opening(&mut data)
            .filter(|_| data.is_empty())
            .ok_or(Error::InvalidEncoding)?;
        Ok(Self {
            member,
            slot,
            key,
            path,
        })
    }

    fn inclusion(&self, c: &Commitment, expected: Slot) -> Result<(), Error> {
        c.check(self.member, self.slot, expected)?;
        if !self
            .path
            .verify(&c.key_root, c.count, key_leaf(self.slot, &self.key))
        {
            return Err(Error::WrongKeyRoot);
        }
        Ok(())
    }
    pub fn verify(&self, c: &Commitment, expected: Slot) -> Result<(), Error> {
        self.inclusion(c, expected)?;
        if !kem::validate_public_key(&self.key.into()) {
            return Err(Error::InvalidKey);
        }
        Ok(())
    }
}

impl Release {
    /// Keccak only. Check against the expected slot, not just the claimed slot.
    pub fn verify(&self, c: &Commitment, expected: Slot) -> Result<(), Error> {
        c.check(self.member, self.slot, expected)?;
        if !self
            .path
            .verify(&c.seed_root, c.count, seed_leaf(self.slot, &self.seed))
        {
            return Err(Error::WrongSeedRoot);
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        encode_opening(self.member, self.slot, &self.seed, &self.path)
    }

    fn read(b: &mut &[u8]) -> Option<Self> {
        let (member, slot, seed, path) = read_opening(b)?;
        Some(Self {
            member,
            slot,
            seed,
            path,
        })
    }

    pub fn decode(mut data: &[u8]) -> Result<Self, Error> {
        Self::read(&mut data)
            .filter(|_| data.is_empty())
            .ok_or(Error::InvalidEncoding)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Equivocation(pub Release, pub Release);

impl Equivocation {
    /// Both openings must verify against the *same* trusted registry record.
    pub fn verify(&self, c: &Commitment) -> Result<(), Error> {
        let (a, b) = (self.0.slot, self.1.slot);
        self.0.verify(c, a)?;
        self.1.verify(c, b)?;
        if a.round != b.round || a.outcome == b.outcome || self.0.path.index == self.1.path.index {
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

/// Off-chain check. Both leaves must be authenticated, even if the published
/// bytes are themselves an invalid ML-KEM key.
pub struct FraudProof(pub Release, pub PublishedKey);

impl FraudProof {
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut out = self.0.encode()?;
        out.extend(self.1.encode()?);
        Ok(out)
    }
    pub fn decode(mut data: &[u8]) -> Result<Self, Error> {
        let release = Release::read(&mut data).ok_or(Error::InvalidEncoding)?;
        let key = PublishedKey::decode(data)?;
        Ok(Self(release, key))
    }

    pub fn verify(&self, c: &Commitment) -> Result<(), Error> {
        self.0.verify(c, self.1.slot)?;
        self.1.inclusion(c, self.0.slot)?;
        if self.0.path.index != self.1.path.index {
            return Err(Error::WrongIndex);
        }
        if kem::generate_key_pair(self.0.seed).pk() == &self.1.key {
            return Err(Error::NotFraud);
        }
        Ok(())
    }
}
