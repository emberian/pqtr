//! Ahead-of-time slot key pools, Merkle registry commitments, sibling-outcome erasure, proactive
//! refresh (`+ [0]_f`), and cross-committee resharing (`S_1 -> S_2`), all run on the
//! message-passing engine of [`crate::protocol`].
//!
//! Every stored share is anchored ([`crate::anchor`]) by the session that made it, and every
//! session that makes shares anchors them anew: generation, each refresh, a reshare. The pool
//! keeps, per slot, the anchor of its key, and commits to all of them under an anchor root
//! ([`KeyPool::anchor_root`]) that changes with every refresh; the pool root over `(slot, ek)`
//! does not.
use crate::{
    GenError, Params, RunReport, run_with_elimination,
    faults::{FaultStore, MemoryFaults},
    anchor::{KeyAnchor, Opening},
    beacon::{BeaconValue, derive_rho},
    field::F,
    protocol::{Adversary, AnchorPlan, BLIND, Committee, Kind, OutputInput, OutputValue, Pid, Pki, Plan, Target, TypeSpec},
    release::Share,
};
use pqtr_core::{
    Hash, Slot, sha3_256,
    merkle::{self, Path, Tree},
};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolPublicEntry {
    pub slot: Slot,
    pub ek: [u8; 1184],
}

impl PoolPublicEntry {
    pub fn leaf_hash(&self) -> Hash {
        let slot_bytes = self.slot.encode();
        merkle::leaf(&[b"pqtr/mpc/v2/pool-entry".as_slice(), &slot_bytes, &self.ek].concat())
    }
}

struct StoredSlotKey {
    leaf_index: u32,
    ek: [u8; 1184],
    /// `Some(shares)` while live; `None` once finalized or erased as an unchosen sibling outcome.
    shares: Option<Vec<Share>>,
    /// What each share of the key is checked against at release.
    anchor: KeyAnchor,
}

/// The leaf of slot `slot`'s anchor in the pool's anchor tree.
pub fn anchor_leaf(slot: Slot, anchor_digest: &Hash) -> Hash {
    merkle::leaf(&[b"pqtr/mpc/v2/anchor-slot".as_slice(), &slot.encode(), anchor_digest].concat())
}

pub struct KeyPool {
    params: Params,
    tree: Tree,
    /// Over the anchors of the slots, in the order of the entries' leaves.
    anchors: Tree,
    entries: BTreeMap<Slot, StoredSlotKey>,
    finalized_slots: BTreeSet<Slot>,
    erased_siblings: BTreeSet<Slot>,
    generation_report: RunReport,
    /// Refresh and resharing sessions run on this pool so far (part of their identifiers).
    sessions: u64,
}

impl KeyPool {
    /// Generate a pool of keys for `slot_list` in one batch, `rho` per slot derived from `beacon`.
    /// The `ek`s come from the chain (decoded `t̂`), so every validator holds the same pool root.
    pub fn generate(params: Params, beacon: BeaconValue, slot_list: &[Slot], adv: &mut dyn Adversary) -> Result<Self, GenError> {
        Self::generate_with(params, beacon, slot_list, adv, &mut MemoryFaults::default())
    }

    /// [`KeyPool::generate`] for a committee that keeps its fault record in `faults`
    /// ([`Params::generate_keys_with`]).
    pub fn generate_with(params: Params, beacon: BeaconValue, slot_list: &[Slot], adv: &mut dyn Adversary, faults: &mut dyn FaultStore) -> Result<Self, GenError> {
        assert!(!slot_list.is_empty(), "KeyPool requires at least one slot");
        let unique: BTreeSet<_> = slot_list.iter().collect();
        assert_eq!(unique.len(), slot_list.len(), "duplicate slot in KeyPool::generate");
        let rhos: Vec<[u8; 32]> = slot_list.iter().map(|&s| derive_rho(beacon, s)).collect();
        // The session's context is public: the beacon value and the slots the pool is for.
        let slots: Vec<u8> = slot_list.iter().flat_map(|s| s.encode()).collect();
        let out = params.generate_keys_with(&sha3_256(&[b"pqtr/mpc/v2/pool", &beacon.0, &slots]), &rhos, adv, faults)?;
        let mut leaves = Vec::with_capacity(slot_list.len());
        let mut entries = BTreeMap::new();
        for (idx, (&slot, gk)) in slot_list.iter().zip(out.keys).enumerate() {
            leaves.push(PoolPublicEntry { slot, ek: gk.ek }.leaf_hash());
            entries.insert(slot, StoredSlotKey { leaf_index: idx as u32, ek: gk.ek, shares: Some(gk.shares), anchor: gk.anchor });
        }
        Ok(Self {
            params,
            anchors: Self::anchor_tree(&entries),
            tree: Tree::new(leaves).expect("non-empty slot list"),
            entries,
            finalized_slots: BTreeSet::new(),
            erased_siblings: BTreeSet::new(),
            generation_report: out.report,
            sessions: 0,
        })
    }

    pub fn params(&self) -> Params {
        self.params
    }

    pub fn root(&self) -> Hash {
        self.tree.root()
    }

    fn anchor_tree(entries: &BTreeMap<Slot, StoredSlotKey>) -> Tree {
        let mut leaves: Vec<(u32, Hash)> = entries.iter().map(|(&slot, e)| (e.leaf_index, anchor_leaf(slot, &e.anchor.digest()))).collect();
        leaves.sort_unstable_by_key(|&(i, _)| i);
        Tree::new(leaves.into_iter().map(|(_, h)| h).collect()).expect("non-empty slot list")
    }

    /// The root over every slot's anchor: what a vote is judged against, with the pool root. It
    /// changes with every refresh and reshare, which anchor the shares anew.
    pub fn anchor_root(&self) -> Hash {
        self.anchors.root()
    }

    /// The anchor of `slot`'s key, which makes each share of it checkable by itself.
    pub fn anchor(&self, slot: Slot) -> Option<&KeyAnchor> {
        Some(&self.entries.get(&slot)?.anchor)
    }

    /// The path of `slot`'s anchor under [`KeyPool::anchor_root`], and the number of leaves.
    pub fn anchor_proof(&self, slot: Slot) -> Option<(Path, u32)> {
        let e = self.entries.get(&slot)?;
        Some((self.anchors.path(e.leaf_index)?, self.entries.len() as u32))
    }

    /// Is `anchor_digest` the digest of `slot`'s anchor under `anchor_root`?
    pub fn verify_anchor(anchor_root: &Hash, count: u32, slot: Slot, anchor_digest: &Hash, path: &Path) -> bool {
        path.verify(anchor_root, count, anchor_leaf(slot, anchor_digest))
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn generation_report(&self) -> &RunReport {
        &self.generation_report
    }

    pub fn public_entry(&self, slot: Slot) -> Option<PoolPublicEntry> {
        let e = self.entries.get(&slot)?;
        Some(PoolPublicEntry { slot, ek: e.ek })
    }

    pub fn inclusion_proof(&self, slot: Slot) -> Option<(PoolPublicEntry, Path, u32)> {
        let e = self.entries.get(&slot)?;
        let path = self.tree.path(e.leaf_index)?;
        Some((PoolPublicEntry { slot, ek: e.ek }, path, self.entries.len() as u32))
    }

    pub fn verify_inclusion(root: &Hash, total_count: u32, entry: &PoolPublicEntry, path: &Path) -> bool {
        path.verify(root, total_count, entry.leaf_hash())
    }

    /// Every slot of the pool, live or not.
    pub fn slots(&self) -> Vec<Slot> {
        self.entries.keys().copied().collect()
    }

    pub fn has_live_shares(&self, slot: Slot) -> bool {
        self.entries.get(&slot).is_some_and(|e| e.shares.is_some())
    }

    pub fn is_finalized(&self, slot: Slot) -> bool {
        self.finalized_slots.contains(&slot)
    }

    pub fn is_erased_sibling(&self, slot: Slot) -> bool {
        self.erased_siblings.contains(&slot)
    }

    /// Validator `validator`'s share of `slot` (`None` if it holds none).
    pub fn validator_share(&self, slot: Slot, validator: usize) -> Option<Share> {
        self.entries.get(&slot)?.shares.as_ref()?.iter().find(|s| s.index == validator).cloned()
    }

    /// Finalize `winning_slot`: return its shares and erase every sibling outcome of the same round.
    pub fn finalize_slot(&mut self, winning_slot: Slot) -> Option<Vec<Share>> {
        let released = self.entries.get_mut(&winning_slot)?.shares.take()?;
        self.finalized_slots.insert(winning_slot);
        let siblings: Vec<Slot> = self
            .entries
            .keys()
            .copied()
            .filter(|s| {
                s.chain_id == winning_slot.chain_id
                    && s.epoch == winning_slot.epoch
                    && s.round == winning_slot.round
                    && s.outcome != winning_slot.outcome
            })
            .collect();
        for sib in siblings {
            if let Some(e) = self.entries.get_mut(&sib)
                && e.shares.take().is_some()
            {
                self.erased_siblings.insert(sib);
            }
        }
        Some(released)
    }

    fn live(&self) -> Vec<Slot> {
        self.entries.iter().filter_map(|(&s, e)| e.shares.is_some().then_some(s)).collect()
    }

    /// Stored rows per holder: the blocks of every live key in `live` order, then their rows of
    /// the randomness behind `z` (the two kinds differ in degree when shares are packed, so a
    /// refresh masks them with two families).
    fn stored_rows(&self, live: &[Slot]) -> BTreeMap<Pid, Vec<F>> {
        let blocks = self.params.blocks();
        let mut out: BTreeMap<Pid, Vec<F>> = BTreeMap::new();
        for part in [0..blocks, blocks..self.params.share_len()] {
            for slot in live {
                for s in self.entries[slot].shares.as_ref().expect("live") {
                    out.entry(s.index).or_default().extend_from_slice(&s.data[part.clone()]);
                }
            }
        }
        out
    }

    /// Same-committee proactive refresh: add a verified zero sharing of the stored degree to every
    /// live share (zero at 0 unpacked; zero on all `ell_s` slots of a block when shares are packed;
    /// zero at 0 and of degree `f` for the rows of the randomness behind `z`).
    /// Deviations during the mask preprocessing are identified and re-run; the stored shares
    /// change only after the masks pass their checks.
    pub fn proactive_refresh(&mut self, adv: &mut dyn Adversary) -> Result<RunReport, GenError> {
        self.proactive_refresh_with(adv, &mut MemoryFaults::default())
    }

    /// [`KeyPool::proactive_refresh`] for a committee that keeps its fault record in `faults`. A
    /// member the record excludes takes no part and loses its shares, like one excluded in the
    /// refresh itself.
    pub fn proactive_refresh_with(&mut self, adv: &mut dyn Adversary, faults: &mut dyn FaultStore) -> Result<RunReport, GenError> {
        let live = self.live();
        if live.is_empty() {
            return Ok(RunReport::default());
        }
        let stored = self.stored_rows(&live);
        let holders: Vec<Pid> = stored.keys().copied().collect();
        let n = self.params.n;
        let f = self.params.f;
        let bound0 = f - (n - holders.len()).min(f);
        let (rows, z_rows) = (live.len() * self.params.blocks(), live.len() * crate::release::Z_ELEMS);
        let (degree, slots) = (self.params.degree(), self.params.stored_width());
        let pki = Pki::new(b"refresh", n);
        // Public: the pool's root and how many sessions have run on it.
        let nonce = sha3_256(&[&self.root(), &self.sessions.to_le_bytes()]);
        self.sessions += 1;
        let points: BTreeMap<Pid, F> = (0..n).map(|p| (p, F((p + 1) as u16))).collect();
        let (value, mut report) = run_with_elimination(&[bound0], std::slice::from_ref(&holders), &pki, adv, faults, |attempt, active, bounds, relay| {
            let session = sha3_256(&[b"pqtr/mpc/v2/refresh", &nonce, &(attempt as u64).to_le_bytes()]);
            let com = Committee { members: active[0].clone(), degree: f, corrupt_bound: bounds[0] };
            let types = vec![
                TypeSpec { dealers: 0, targets: vec![Target { committee: 0, degree, zero: true, slots }], rows: BLIND + rows },
                TypeSpec { dealers: 0, targets: vec![Target { committee: 0, degree: f, zero: true, slots: 1 }], rows: BLIND + z_rows },
                // The mask sharings of the new anchors: uniform of the stored degree.
                TypeSpec { dealers: 0, targets: vec![Target { committee: 0, degree, zero: false, slots: 1 }], rows: BLIND + BLIND * live.len() },
            ];
            let anchor = AnchorPlan { committee: 0, family: 2, first: BLIND, keys: live.len(), share_len: self.params.share_len(), blocks: self.params.blocks(), degree, base: 0, n };
            Plan::new(session, Kind::Refresh, vec![com], types, relay.clone(), points.clone()).with_anchor(anchor)
        }, || crate::protocol::OutputInput::Stored(&stored))?;
        report.traffic.keys = live.len();
        let OutputValue::Shares { rows: new_rows, openings, anchors } = value else { unreachable!() };
        self.install(&live, &new_rows, &openings, anchors, |p| p);
        Ok(report)
    }

    /// Install new shares of the live slots (in the layout of `stored_rows`), the openings of
    /// their anchors (per holder, per key) and the anchors, and commit to the anchors anew. A
    /// holder without an anchor record (a refresh found its fingerprints wrong) keeps no share.
    fn install(&mut self, live: &[Slot], rows: &BTreeMap<Pid, Vec<F>>, openings: &BTreeMap<Pid, Vec<Opening>>, anchors: Vec<KeyAnchor>, index_of: impl Fn(Pid) -> usize) {
        let (blocks, z) = (self.params.blocks(), crate::release::Z_ELEMS);
        let z_base = live.len() * blocks;
        for ((k, slot), anchor) in live.iter().enumerate().zip(anchors) {
            let shares = rows
                .iter()
                .filter(|(p, _)| anchor.records.get(index_of(**p)).is_some_and(Option::is_some))
                .map(|(&p, v)| Share::new(index_of(p), [&v[k * blocks..(k + 1) * blocks], &v[z_base + k * z..z_base + (k + 1) * z]].concat(), openings[&p][k].clone()))
                .collect();
            let e = self.entries.get_mut(slot).expect("live");
            e.shares = Some(shares);
            e.anchor = anchor;
        }
        self.anchors = Self::anchor_tree(&self.entries);
    }

    /// Cross-committee resharing to `new_params` (`n_2` validators). Old holders are participants
    /// `0..n_1`, new validators `n_1..n_1 + n_2`. New-committee dealers share random masks `M` on both
    /// committees (degree `f_1` and `f_2`, same secrets); the masks are checked for degree on both
    /// sides and for equal secrets, with blinds and fresh coins. Only then do old holders post
    /// `W = X + M` on the chain, which is Reed–Solomon decoded (no abort), and new validators set
    /// `X' = W - M`. `ek`s and the pool root are unchanged.
    ///
    /// Not for packed shares: the opening of `W` is corrected by unique decoding, which covers `f`
    /// wrong posts only at degree `f`. A packed pool gets `GenError::PackedReshare`.
    pub fn reshare_to(&self, new_params: Params, adv: &mut dyn Adversary) -> Result<(Self, RunReport), GenError> {
        if self.params.stored_width() > 1 || new_params.stored_width() > 1 {
            return Err(GenError::PackedReshare);
        }
        let live = self.live();
        let stored = self.stored_rows(&live);
        let n1 = self.params.n;
        let f1 = self.params.f;
        let n2 = new_params.n;
        let f2 = new_params.f;
        let old: Vec<Pid> = stored.keys().copied().collect();
        let new: Vec<Pid> = (n1..n1 + n2).collect();
        let bound_old = f1 - (n1 - old.len()).min(f1);
        let rows = live.len() * self.params.share_len();
        let pki = Pki::new(b"reshare", n1 + n2);
        let nonce = sha3_256(&[&self.root(), &self.sessions.to_le_bytes(), &(n2 as u64).to_le_bytes()]);
        let mut points: BTreeMap<Pid, F> = (0..n1).map(|p| (p, F((p + 1) as u16))).collect();
        points.extend((0..n2).map(|j| (n1 + j, F((j + 1) as u16))));
        let (value, mut report) = if live.is_empty() {
            (OutputValue::Shares { rows: BTreeMap::new(), openings: BTreeMap::new(), anchors: Vec::new() }, RunReport::default())
        } else {
            // Two committees in one roster: the record of this run is its own, not either committee's.
            run_with_elimination(&[bound_old, f2], &[old.clone(), new.clone()], &pki, adv, &mut MemoryFaults::default(), |attempt, active, bounds, relay| {
                let session = sha3_256(&[b"pqtr/mpc/v2/reshare", &nonce, &(attempt as u64).to_le_bytes()]);
                let coms = vec![
                    Committee { members: active[0].clone(), degree: f1, corrupt_bound: bounds[0] },
                    Committee { members: active[1].clone(), degree: f2, corrupt_bound: bounds[1] },
                ];
                let types = vec![
                    TypeSpec {
                        dealers: 1,
                        targets: vec![
                            Target { committee: 0, degree: f1, zero: false, slots: 1 },
                            Target { committee: 1, degree: f2, zero: false, slots: 1 },
                        ],
                        rows: BLIND + rows,
                    },
                    // The mask sharings of the new committee's anchors.
                    TypeSpec { dealers: 1, targets: vec![Target { committee: 1, degree: f2, zero: false, slots: 1 }], rows: BLIND + BLIND * live.len() },
                ];
                let anchor = AnchorPlan { committee: 1, family: 1, first: BLIND, keys: live.len(), share_len: new_params.share_len(), blocks: new_params.blocks(), degree: f2, base: n1, n: n2 };
                Plan::new(session, Kind::Reshare, coms, types, relay.clone(), points.clone()).with_anchor(anchor)
            }, || OutputInput::Stored(&stored))?
        };
        report.traffic.keys = live.len();
        let OutputValue::Shares { rows: new_rows, openings, anchors } = value else { unreachable!() };
        let mut entries = BTreeMap::new();
        let mut by_leaf: Vec<(u32, Hash)> = Vec::with_capacity(self.entries.len());
        for (&slot, e) in &self.entries {
            // A slot that is not live keeps its old anchor (nobody holds a share of it).
            entries.insert(slot, StoredSlotKey { leaf_index: e.leaf_index, ek: e.ek, shares: None, anchor: e.anchor.clone() });
            by_leaf.push((e.leaf_index, PoolPublicEntry { slot, ek: e.ek }.leaf_hash()));
        }
        by_leaf.sort_unstable_by_key(|&(i, _)| i);
        let mut pool = Self {
            params: new_params,
            anchors: Self::anchor_tree(&entries),
            tree: Tree::new(by_leaf.into_iter().map(|(_, h)| h).collect()).expect("non-empty"),
            entries,
            finalized_slots: self.finalized_slots.clone(),
            erased_siblings: self.erased_siblings.clone(),
            generation_report: RunReport::default(),
            sessions: self.sessions + 1,
        };
        pool.install(&live, &new_rows, &openings, anchors, |p| p - n1);
        Ok((pool, report))
    }
}
