//! Release of a slot key: the share a validator hands out (in its RATIFY,
//! `app`), public verification of each share against the commitments made
//! at generation, exact combination.
use crate::dkg::{share_leaf, share_leaf_index};
use crate::field::{Fp, add, fp_dot, fp_sub, mul};
use crate::kem::key_valid;
use crate::params::{CANDIDATES, K5_KN, KN, Q_BITS, Seat, Setup};
use crate::pool::PoolPublic;
use crate::ring::{
    PolyVec, all_reduced, flat, pack_bits, pack_fq, packed_len, unpack_bits, vec_from_flat,
};
use crate::shamir::fp_poly_eval;
use crate::validator::ShareBook;
use pqtr_core::merkle::Path;
use pqtr_core::{Hash, keccak, take};
use std::collections::BTreeMap;
use zeroize::Zeroize;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReleaseError {
    Shape,
    /// The validator posted no share commitment at generation.
    NoCommitment,
    /// The share is not the one committed, or the committed one is not on
    /// the key's sharing.
    Share,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CombineError {
    TooFew {
        valid: usize,
        need: usize,
    },
    /// 2f+1 verified shares interpolate to a key that fails the norm check.
    /// Generation soundness rules this out.
    InvalidKey,
    /// The pool has no such slot.
    Slot,
    /// A share is given for a seat the roster does not have.
    Seat(Seat),
}

/// More shares, or a longer path, than the one-byte counts of a vote's
/// payload can say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TooManyShares;

/// A key share with no signature of its own: it rides inside a signed vote,
/// sealed in a precommit's layer or bare in a RATIFY (`app`). Until it is
/// released it is as secret as the share in the book, so a copy is
/// overwritten when it is dropped.
#[derive(Clone, PartialEq, Eq)]
pub struct VoteShare {
    pub pool: Hash,
    pub slot: u32,
    pub share: Vec<u32>,
    pub path: Path,
    /// The salt of the committed leaf.
    pub salt: [u8; 32],
}

impl Drop for VoteShare {
    fn drop(&mut self) {
        self.share.zeroize();
        self.salt.zeroize();
    }
}

impl VoteShare {
    /// Bytes of this share in a payload ([encode_vote_shares]), beside the
    /// payload's one-byte count.
    pub fn wire_len(&self) -> usize {
        32 + 4 + packed_len(self.share.len(), Q_BITS) + 4 + 1 + 32 * self.path.siblings.len() + 32
    }
}

/// Names the slot and shows no share.
impl std::fmt::Debug for VoteShare {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "VoteShare(pool {:02x?}, slot {})",
            &self.pool[..4],
            self.slot
        )
    }
}

const SLOT_K5_TAG: u32 = 1 << 31;

/// The payload of a layer. It holds the shares in the clear: the caller
/// seals it and overwrites it.
pub fn encode_vote_shares(shares: &[VoteShare]) -> Result<Vec<u8>, TooManyShares> {
    let count = u8::try_from(shares.len()).map_err(|_| TooManyShares)?;
    let mut out = vec![count];
    for s in shares {
        if s.slot >= SLOT_K5_TAG {
            out.zeroize();
            return Err(TooManyShares);
        }
        let depth = u8::try_from(s.path.siblings.len()).map_err(|_| TooManyShares);
        let Ok(depth) = depth else {
            out.zeroize();
            return Err(TooManyShares);
        };
        let wire_slot = if s.share.len() == K5_KN {
            s.slot | SLOT_K5_TAG
        } else {
            s.slot
        };
        out.extend(s.pool);
        out.extend(wire_slot.to_le_bytes());
        pack_bits(s.share.iter().copied(), Q_BITS, &mut out);
        out.extend(s.path.index.to_le_bytes());
        out.push(depth);
        s.path.siblings.iter().for_each(|h| out.extend(h));
        out.extend(s.salt);
    }
    Ok(out)
}

pub fn decode_vote_shares(mut input: &[u8]) -> Option<Vec<VoteShare>> {
    let [count] = take(&mut input)?;
    let mut out = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let pool = take(&mut input)?;
        let raw_slot = u32::from_le_bytes(take(&mut input)?);
        let (slot, len) = if raw_slot & SLOT_K5_TAG != 0 {
            (raw_slot & !SLOT_K5_TAG, K5_KN)
        } else {
            (raw_slot, KN)
        };
        let share = unpack_bits(&mut input, Q_BITS, len)?;
        let index = u32::from_le_bytes(take(&mut input)?);
        let [depth] = take(&mut input)?;
        let siblings = (0..depth)
            .map(|_| take(&mut input))
            .collect::<Option<_>>()?;
        out.push(VoteShare {
            pool,
            slot,
            share,
            path: Path { index, siblings },
            salt: take(&mut input)?,
        });
    }
    input.is_empty().then_some(out)
}

impl ShareBook {
    /// A copy of the share of `slot` for a vote. The book keeps the share:
    /// the vote may not decide, and the slow path needs it then.
    pub fn vote_share(&self, slot: usize) -> Option<VoteShare> {
        let share = self.shares.get(&slot)?;
        Some(VoteShare {
            pool: self.setup.id,
            slot: slot as u32,
            share: share.s.clone(),
            path: share.path.clone(),
            salt: share.salt,
        })
    }

    /// Hand out the share of `slot` bare, removing it from the book: it
    /// leaves in a signed RATIFY (`app`).
    pub fn take(&mut self, slot: usize) -> Option<VoteShare> {
        let mut share = self.shares.remove(&slot)?;
        Some(VoteShare {
            pool: self.setup.id,
            slot: slot as u32,
            share: std::mem::take(&mut share.s),
            path: share.path.clone(),
            salt: share.salt,
        })
    }

    /// Destroy the share of a slot that can no longer be released.
    pub fn erase(&mut self, slot: usize) {
        self.shares.remove(&slot);
    }
}

/// The share is the one the seat committed to at generation and lies on the
/// key's sharing. Whoever vouches for it (a release signature, a signed
/// vote) is the caller's to check.
pub fn verify_share(
    pp: &PoolPublic,
    slot: usize,
    seat: Seat,
    share: &[u32],
    salt: &[u8; 32],
    path: &Path,
) -> Result<(), ReleaseError> {
    let setup = &pp.setup;
    if slot >= setup.slots.len()
        || seat as usize >= setup.n
        || share.len() != setup.kn()
        || !all_reduced(share)
    {
        return Err(ReleaseError::Shape);
    }
    let root = pp
        .share_roots
        .get(&seat)
        .ok_or(ReleaseError::NoCommitment)?;
    // The mask share is not sent: it is whatever makes the fingerprint hold,
    // and the commitment fixed it before the fingerprint challenge existed.
    let psi: Fp = fp_poly_eval(&pp.psi[slot], setup.domain.points[seat as usize]);
    let mu = fp_sub(&psi, &fp_dot(&pp.rho2[slot], share));
    let cand = pp.cand[slot] as usize;
    let leaf = share_leaf(setup, slot, cand, seat, share, &mu, salt);
    let leaves = (setup.slots.len() * CANDIDATES) as u32;
    if path.index != share_leaf_index(slot, cand) || !path.verify(root, leaves, leaf) {
        return Err(ReleaseError::Share);
    }
    Ok(())
}

/// Reconstruct the slot key from any 2f+1 shares that verify, given with the
/// seat that released each. Shares that fail [verify_share] are ignored, and
/// so is a seat's second share; the result does not depend on which valid
/// ones are present. Who vouches for each (its RATIFY) is the caller's to
/// check.
pub fn combine(
    pp: &PoolPublic,
    slot: usize,
    shares: &[(Seat, VoteShare)],
) -> Result<PolyVec, CombineError> {
    let mut valid: BTreeMap<Seat, &[u32]> = BTreeMap::new();
    for (seat, s) in shares {
        if s.pool == pp.setup.id
            && s.slot as usize == slot
            && !valid.contains_key(seat)
            && verify_share(pp, slot, *seat, &s.share, &s.salt, &s.path).is_ok()
        {
            valid.insert(*seat, &s.share);
        }
    }
    interpolate(pp, slot, &valid)
}

/// Reconstruct the slot key from shares that each passed [verify_share],
/// however they arrived: in releases, in votes, or both.
pub fn interpolate(
    pp: &PoolPublic,
    slot: usize,
    valid: &BTreeMap<Seat, &[u32]>,
) -> Result<PolyVec, CombineError> {
    let setup = &pp.setup;
    let need = setup.d + 1;
    if slot >= setup.slots.len() {
        return Err(CombineError::Slot);
    }
    if let Some(&seat) = valid.keys().find(|s| **s as usize >= setup.n) {
        return Err(CombineError::Seat(seat));
    }
    if valid.len() < need {
        return Err(CombineError::TooFew {
            valid: valid.len(),
            need,
        });
    }
    let seats: Vec<Seat> = valid.keys().copied().take(need).collect();
    let lambda = setup.domain.lagrange_at_zero(&seats);
    let mut s = vec![0u32; setup.kn()];
    for (seat, l) in seats.iter().zip(&lambda) {
        for (acc, x) in s.iter_mut().zip(valid[seat]) {
            *acc = add(*acc, mul(*l, *x));
        }
    }
    for (acc, x) in s.iter_mut().zip(&pp.correction[slot]) {
        *acc = crate::field::sub(*acc, *x);
    }
    let s = vec_from_flat(&s);
    if key_valid(&pp.public_key(slot), &s) {
        Ok(s)
    } else {
        Err(CombineError::InvalidKey)
    }
}

/// A public random value from a released key. Nobody with fewer than 2f+1
/// shares can predict it. Every contribution is fixed in phase 1, but whether
/// a corrupt dealer's stays in is its own choice after phase 2 has shown it
/// the honest ones: it can post nothing, or leave a complaint unanswered. So
/// the corrupt dealers pick one of up to 2^(their number) keys for the pool.
/// They cannot compute the beacon of any of them, since each also holds the
/// honest dealers' secrets.
pub fn beacon(pp: &PoolPublic, slot: usize, s: &[crate::ring::Poly]) -> Hash {
    let mut packed = vec![];
    pack_fq(&flat(s).collect::<Vec<_>>(), &mut packed);
    keccak(&[
        b"pqtr/tske/v1/beacon",
        &pp.setup.id,
        &pp.public_key(slot).digest,
        &packed,
    ])
}

/// The three points of a generation at which a beacon is published.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BeaconPoint {
    /// After phase 1: into the degree-test challenges.
    AfterCommit = 1,
    /// After phase 4, when the dealer set is closed: into the seed of the
    /// projection matrices and the sign candidates. This is the one whose
    /// bias costs something (see [generation_beacon]).
    Closed = 4,
    /// After phase 5: into the release challenge and the challenges of the
    /// ties.
    AfterShareCommit = 5,
}

/// A beacon of the generation `next` from a key of an earlier pool.
///
/// The rule a beacon must meet, whatever its source. It is fixed by data
/// that existed before phase 1 of `next` opened, so that nobody chooses it
/// with the board in view; it is unknown to every coalition of at most 2f
/// seats until the phase it follows is final; and it is used for one
/// generation and one point. Honest seats must not help to reveal it
/// earlier. A value known before its phase closes does not let anyone
/// predict a matrix at commitment time, because the seed also takes in the
/// honest posts of phases 2 to 4; it lets the last poster of the phase try
/// seeds, one per variant of its own post, and every bound stated per seed
/// is then per try.
///
/// This source meets the rule if the slot is set aside for the point: its
/// round is the height at which the phase closes on the chain and its
/// outcome is [OUTCOME_ANY], so the validators release its key when that
/// height is decided, which is after the phase's posts are final. The key
/// was fixed when the earlier pool was generated, 2f+1 honest releases
/// always reconstruct it, and fewer than 2f+1 seats cannot compute it. Its
/// bias is the earlier pool's: the corrupt dealers of that pool chose, in
/// its phases 2 to 4, which of them stayed in, without seeing any honest
/// contribution. Refused: a key that is not the slot's, a slot with
/// another outcome, and the pool's own generation.
///
/// [OUTCOME_ANY]: crate::params::OUTCOME_ANY
pub fn generation_beacon(
    prev: &PoolPublic,
    slot: usize,
    key: &[crate::ring::Poly],
    next: &Setup,
    point: BeaconPoint,
) -> Option<Hash> {
    let source = prev.setup.slots.get(slot)?;
    if source.outcome != crate::params::OUTCOME_ANY
        || prev.setup.id == next.id
        || !key_valid(&prev.public_key(slot), key)
    {
        return None;
    }
    Some(keccak(&[
        b"pqtr/tske/v1/generation-beacon",
        &beacon(prev, slot, key),
        &next.id,
        &[point as u8],
    ]))
}
