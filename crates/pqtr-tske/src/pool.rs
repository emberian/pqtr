//! The public result of one generation: a pool of slot public keys with the
//! data that makes every release share checkable.
use crate::dkg::{Public, Signs, slot_matrix_rank};
use crate::field::Fp;
use crate::params::{Q_BITS, Seat, Setup};
use crate::ring::{Matrix, PolyVec, flat, pack_bits};
use pqtr_core::{Hash, Slot, keccak};
use std::collections::BTreeMap;
use std::sync::Arc;

pub struct PoolPublic {
    pub setup: Arc<Setup>,
    /// Dealers whose contributions are in the keys.
    pub qualified: Vec<Seat>,
    /// Dealers named for an oversized projection: their contributions were
    /// opened and are not in the keys.
    pub named: Vec<Seat>,
    /// Per slot, the named dealers' part of what the validators' shares add
    /// up to. The shares were committed before anyone was named, so they
    /// are shares of the key plus this; a combiner subtracts it.
    pub correction: Vec<Vec<u32>>,
    /// Per slot, the sign candidate in force: it selects the leaf of each
    /// validator's share commitment.
    pub cand: Vec<u32>,
    /// Per slot, the sign of each qualified dealer's contribution in the key.
    pub signs: Vec<Signs>,
    /// Per slot, t = A s + e in the transform domain.
    pub t: Vec<PolyVec>,
    /// Per slot, the release-fingerprint challenge.
    pub rho2: Vec<Vec<u32>>,
    /// Per slot, Psi(Y) = <rho2, S(Y)> + M(Y) for the signed sum of the
    /// sharings.
    pub psi: Vec<Vec<Fp>>,
    /// Each validator's commitment to its shares of the pool's slots.
    pub share_roots: BTreeMap<Seat, Hash>,
}

/// A slot's encryption key. The matrix is derived from the slot identity.
#[derive(Clone)]
pub struct PublicKey {
    pub slot: Slot,
    pub t: PolyVec,
    pub digest: Hash,
}

impl PublicKey {
    pub fn new(slot: Slot, t: PolyVec) -> Self {
        let mut packed = vec![];
        pack_bits(flat(&t), Q_BITS, &mut packed);
        let digest = keccak(&[b"pqtr/tske/v1/pk", &slot.encode(), &packed]);
        Self { slot, t, digest }
    }

    pub fn matrix(&self) -> Matrix {
        slot_matrix_rank(&self.slot, self.t.len())
    }
}

/// A generation whose verdict has not named the signs of every slot has
/// no pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unfinished;

impl PoolPublic {
    /// The pool of a generation whose verdict was `Step::Done`: every slot
    /// has its key, signs, fingerprint and correction.
    pub fn new(setup: Arc<Setup>, public: Public) -> Result<Self, Unfinished> {
        let slots = setup.slots.len();
        let lens = [
            public.correction.len(),
            public.cand.len(),
            public.signs.len(),
            public.t.len(),
            public.rho2.len(),
            public.psi.len(),
        ];
        if lens != [slots; 6] {
            return Err(Unfinished);
        }
        Ok(Self {
            setup,
            qualified: public.active,
            named: public.named,
            correction: public.correction,
            cand: public.cand,
            signs: public.signs,
            t: public.t,
            rho2: public.rho2,
            psi: public.psi,
            share_roots: public.share_roots,
        })
    }

    pub fn public_key(&self, slot: usize) -> PublicKey {
        PublicKey::new(self.setup.slots[slot], self.t[slot].clone())
    }

    pub fn slot_index(&self, slot: &Slot) -> Option<usize> {
        self.setup.slots.iter().position(|s| s == slot)
    }
}

/// Pools generated ahead of time, looked up by slot. A sender needs only
/// this to encrypt.
#[derive(Default)]
pub struct Directory {
    pools: Vec<Arc<PoolPublic>>,
    index: BTreeMap<Slot, (usize, usize)>,
}

impl Directory {
    /// Returns false, adding nothing, if any slot is already present.
    pub fn add(&mut self, pool: Arc<PoolPublic>) -> bool {
        if pool.setup.slots.iter().any(|s| self.index.contains_key(s)) {
            return false;
        }
        for (b, s) in pool.setup.slots.iter().enumerate() {
            self.index.insert(*s, (self.pools.len(), b));
        }
        self.pools.push(pool);
        true
    }

    pub fn locate(&self, slot: &Slot) -> Option<(&Arc<PoolPublic>, usize)> {
        let &(p, b) = self.index.get(slot)?;
        Some((&self.pools[p], b))
    }

    pub fn public_key(&self, slot: &Slot) -> Option<PublicKey> {
        let (pool, b) = self.locate(slot)?;
        Some(pool.public_key(b))
    }
}
