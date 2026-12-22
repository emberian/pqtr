//! A decapsulation key as a disclosure. Some slot keys have no seed that
//! their member keeps: a key dealt to holders and rebuilt from their
//! shares, or a key generated jointly. What opens such a key's wraps is the
//! decapsulation key itself, published by whoever rebuilt it.
//!
//! The envelope admits a [KeyOpening] at a roster position only if the key
//! names that member and tag, passes the FIPS 203 decapsulation key check
//! (its stored hash is the hash of the encapsulation key it carries), and
//! carries exactly the encapsulation key the policy holds for the position.
//! That its secret part belongs to that encapsulation key is not checked
//! here and is the publisher's proof to give. A key that fails it cannot
//! change a plaintext: every opener that uses it gets [Error::Inconsistent].
//! An opener that mixes it with other disclosures may or may not use it, so
//! check the secret part before passing a [KeyOpening] to the envelope.
use crate::Error;
use crate::envelope::{Disclosure, sealed};
use crate::schedule::{Commitment, Member};
use crate::tag::Tag;
use crate::tickets::Ticket;
use libcrux_ml_kem::mlkem768 as kem;
use pqtr_core::{Hash, sha3_256};
use zeroize::Zeroizing;

/// The 2400-byte ML-KEM-768 decapsulation key of `member`'s key for `tag`.
pub struct KeyOpening {
    pub member: Member,
    pub tag: Tag,
    pub key: Zeroizing<[u8; 2400]>,
}

impl sealed::Sealed for KeyOpening {}

impl Disclosure for KeyOpening {
    fn member(&self) -> Member {
        self.member
    }
    fn tag(&self) -> Tag {
        self.tag
    }
    fn check_at(&self, c: &Commitment, tag: Tag, ticket: Option<Ticket>) -> Result<(), Error> {
        // A ticketed tag is opened by a cover, never by one key.
        if ticket.is_some() {
            return Err(Error::WrongSlot);
        }
        c.check(self.member, self.tag, tag)
    }
    /// There is no seed behind this key.
    fn seed_at(&self, _: Option<Ticket>, _: &Hash) -> Result<Zeroizing<[u8; 64]>, Error> {
        Err(Error::KeyMismatch)
    }
    fn pair_at(&self, _: Option<Ticket>, _: &Hash) -> Result<kem::MlKem768KeyPair, Error> {
        let mut public = [0u8; 1184];
        public.copy_from_slice(&self.key[1152..2336]);
        // FIPS 203 section 7.3, decapsulation key check.
        if sha3_256(&[&public]) != self.key[2336..2368] {
            return Err(Error::InvalidKey);
        }
        Ok(kem::MlKem768KeyPair::from(
            (*self.key).into(),
            public.into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Access, Master, Release};
    use pqtr_core::Slot;

    /// Three members, 2 of 3. One position opens by its seed and one by a
    /// decapsulation key; a key for another position, a key whose stored
    /// hash is wrong and a key with a foreign secret part are refused or
    /// lead every opener to the same error.
    #[test]
    fn a_decapsulation_key_opens_its_position_and_no_other() {
        let tag = Tag::round(Slot {
            chain_id: 1,
            epoch: 2,
            round: 3,
            outcome: 0,
        });
        let masters: Vec<Master> = (0..3)
            .map(|i| Master::from_secret(Zeroizing::new([i + 1; 32])))
            .collect();
        let epochs: Vec<_> = masters
            .iter()
            .zip([5u32, 6, 7])
            .map(|(m, id)| m.commit(id, &[tag]).unwrap())
            .collect();
        let public: Vec<_> = epochs
            .iter()
            .map(|e| (e.commitment(), e.publish(tag).unwrap()))
            .collect();
        let access = Access::threshold(tag, 2, &public).unwrap();
        let ct = access.encrypt(b"ctx", b"payload").unwrap();
        let release = |i: usize| masters[i].release(&epochs[i], tag).unwrap();
        let opening = |i: usize, member: Member| KeyOpening {
            member,
            tag,
            key: Zeroizing::new(*kem::generate_key_pair(release(i).seed).sk()),
        };
        let mixed: [&dyn Disclosure; 2] = [&release(0), &opening(1, 6)];
        assert_eq!(access.decrypt(b"ctx", &ct, &mixed).unwrap(), b"payload");
        assert_eq!(
            access
                .decrypt(b"ctx", &ct, &[opening(2, 7), opening(1, 6)])
                .unwrap(),
            b"payload"
        );
        assert_eq!(
            access.decrypt(b"ctx", &ct, &[opening(1, 6)]).err(),
            Some(Error::InsufficientReleases)
        );
        // The same key twice is one opening.
        assert_eq!(
            access
                .decrypt(b"ctx", &ct, &[opening(1, 6), opening(1, 6)])
                .err(),
            Some(Error::DuplicateRelease)
        );
        // Member 6's decapsulation key offered for member 7's position.
        assert_eq!(
            access
                .decrypt(b"ctx", &ct, &[opening(1, 7), opening(0, 5)])
                .err(),
            Some(Error::KeyMismatch)
        );
        // For a member outside the roster, or another tag.
        assert_eq!(
            access
                .decrypt(b"ctx", &ct, &[opening(1, 9), opening(0, 5)])
                .err(),
            Some(Error::WrongMember)
        );
        let other = Tag::round(Slot {
            outcome: 1,
            ..tag.slot
        });
        let moved = KeyOpening {
            tag: other,
            ..opening(1, 6)
        };
        assert_eq!(
            access.decrypt(b"ctx", &ct, &[moved, opening(0, 5)]).err(),
            Some(Error::WrongSlot)
        );
        // A stored hash that is not the hash of the carried key.
        let mut bad = opening(1, 6);
        bad.key[2336] ^= 1;
        assert_eq!(
            access.decrypt(b"ctx", &ct, &[bad, opening(0, 5)]).err(),
            Some(Error::InvalidKey)
        );
        // The right encapsulation key over another key's secret part: admitted,
        // and the canonical re-encryption check then refuses the result.
        let mut foreign = opening(1, 6);
        let donor = opening(2, 7);
        foreign.key[..1152].copy_from_slice(&donor.key[..1152]);
        assert_eq!(
            access.decrypt(b"ctx", &ct, &[foreign, opening(0, 5)]).err(),
            Some(Error::Inconsistent)
        );
        // A seed release still opens, alone or beside a key.
        let seeds: [Release; 2] = [release(2), release(0)];
        assert_eq!(access.decrypt(b"ctx", &ct, &seeds).unwrap(), b"payload");
    }
}
