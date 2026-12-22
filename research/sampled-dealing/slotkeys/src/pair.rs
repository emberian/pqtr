//! Committed pairwise keys for share delivery. Two validators agree on a
//! 32-byte secret once per epoch and register the commitment of the
//! puncturable master it seeds (`pqtr_sched::Master`): one leaf per tag.
//! The key for a tag encrypts the one envelope a maker sends that holder
//! for that tag. A holder that complains reveals the tag's leaf; the reveal
//! checks against the registered commitment with Keccak alone, so anyone
//! can then open the posted envelope and see who is wrong. Both ends erase
//! the leaf after use.
use pqtr_core::sha3_256;
use pqtr_sched::{Commitment, Epoch, Error, Master, Release, Tag};
use zeroize::Zeroizing;

pub struct Pair {
    master: Master,
    epoch: Epoch,
}

/// The registry's member number for the pair (maker, holder).
pub fn pair_id(maker: u32, holder: u16) -> u32 {
    assert!(maker < 1 << 20 && holder < 1 << 12);
    (maker << 12) | holder as u32
}

fn derive(seed: &[u8; 64]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(sha3_256(&[b"slotkeys/v1/pair-key", seed]))
}

impl Pair {
    pub fn new(secret: [u8; 32], id: u32, tags: &[Tag]) -> Result<Self, Error> {
        let master = Master::from_secret(Zeroizing::new(secret));
        let epoch = master.commit(id, tags)?;
        Ok(Self { master, epoch })
    }

    /// What the registry holds for this pair.
    pub fn public(&self) -> Commitment {
        self.epoch.commitment()
    }

    pub fn key(&self, tag: Tag) -> Result<Zeroizing<[u8; 32]>, Error> {
        Ok(derive(&self.master.release(&self.epoch, tag)?.seed))
    }

    /// The leaf itself, for a complaint.
    pub fn reveal(&self, tag: Tag) -> Result<Release, Error> {
        self.master.release(&self.epoch, tag)
    }

    pub fn erase(&mut self, tag: Tag) {
        self.master.puncture(tag);
    }
}

/// The key a verified reveal stands for.
pub fn revealed(public: &Commitment, tag: Tag, reveal: &Release) -> Option<Zeroizing<[u8; 32]>> {
    reveal.verify(public, tag).ok()?;
    Some(derive(&reveal.seed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqtr_core::Slot;

    #[test]
    fn reveal_checks_against_the_registered_commitment_and_erasure_is_final() {
        let tags: Vec<Tag> = (0..3)
            .map(|o| {
                Tag::round(Slot {
                    chain_id: 1,
                    epoch: 1,
                    round: 5,
                    outcome: o,
                })
            })
            .collect();
        let mut a = Pair::new([9; 32], pair_id(7, 3), &tags).unwrap();
        let b = Pair::new([9; 32], pair_id(7, 3), &tags).unwrap();
        assert_eq!(a.public(), b.public());
        assert_eq!(*a.key(tags[1]).unwrap(), *b.key(tags[1]).unwrap());
        assert_ne!(*a.key(tags[1]).unwrap(), *a.key(tags[0]).unwrap());
        let reveal = b.reveal(tags[1]).unwrap();
        assert_eq!(
            *revealed(&a.public(), tags[1], &reveal).unwrap(),
            *a.key(tags[1]).unwrap()
        );
        assert!(revealed(&a.public(), tags[0], &reveal).is_none());
        let other = Pair::new([8; 32], pair_id(7, 3), &tags).unwrap();
        assert!(revealed(&other.public(), tags[1], &reveal).is_none());
        a.erase(tags[1]);
        assert!(a.key(tags[1]).is_err());
        assert!(a.key(tags[0]).is_ok());
    }
}
