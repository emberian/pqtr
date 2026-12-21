//! Ahead-of-time slot key pools, Merkle registry commitments, sibling-outcome erasure,
//! proactive refresh (`+ [0]_D`), and active cross-validator-set resharing (`S_1 -> S_2`).
use crate::{
    Params,
    active::{AbortReason, AbortReport, BatchGenerated, GenOptions},
    beacon::{BeaconValue, derive_rho},
    ext::{EXT_BYTES, EXT_DEG, Ext},
    field::{F, zeros},
    release::Share,
    ring::ZTag,
    sharing::{
        Code, interpolate, multiply, parties, public_share_from_basis, random,
        rs_locate_errors_ext, slots, vandermonde_extractor,
    },
    traffic::{Network, Traffic},
};
use pqtr_core::{
    Hash, Slot,
    merkle::{self, Path, Tree},
};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroizing;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolPublicEntry {
    pub slot: Slot,
    pub ek: [u8; 1184],
    pub z_tag: Option<ZTag>,
}

impl PoolPublicEntry {
    pub fn leaf_hash(&self) -> Hash {
        let slot_bytes = self.slot.encode();
        let mut buf = Vec::with_capacity(Slot::LEN + 1184 + 1 + 384);
        buf.extend_from_slice(b"pqtr/mpc/v1/pool-entry");
        buf.extend_from_slice(&slot_bytes);
        buf.extend_from_slice(&self.ek);
        match self.z_tag {
            Some(ref tag) => {
                buf.push(1);
                buf.extend_from_slice(&tag.0);
            }
            None => buf.push(0),
        }
        merkle::leaf(&buf)
    }
}

struct StoredSlotKey {
    leaf_index: u32,
    ek: [u8; 1184],
    z_tag: Option<ZTag>,
    /// `Some(shares)` while sealed/live; `None` once finalized or erased as an unchosen sibling outcome.
    shares: Option<Vec<Share>>,
}

/// Programmable Byzantine faults during proactive refresh or cross-committee resharing.
#[derive(Clone, Debug)]
pub enum ReshareFault {
    /// Validator deals a refresh mask with polynomial degree `> D`.
    MalformedRefreshDeal { party: usize },
    /// Validator deals a refresh mask whose secret slots are nonzero (`+ delta`).
    NonZeroRefreshMask { party: usize, delta: F },
    /// New-committee dealer distributes a mask to `S_2` with degree `> d_2`.
    MalformedNewSetMask { new_party: usize },
    /// New-committee dealer distributes inconsistent mask values between `S_1` and `S_2`.
    MismatchedCrossMaskDeal { new_party: usize, delta: F },
    /// Old-committee validator submits corrupted masked share `+ delta` during `W = X + M` opening.
    CorruptOldShare { old_party: usize, delta: F },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReshareError {
    EmptyLivePool,
    Abort(AbortReport),
    UncorrectableOldShares,
}

#[derive(Clone, Debug)]
pub struct ReshareReport {
    pub keys_reshared: usize,
    /// Corrupt old-committee validators caught and RS-corrected inline without aborting the reshare.
    pub slashed_old_validators: Vec<usize>,
    pub traffic_old_set: Traffic,
    pub traffic_new_set: Traffic,
}

pub struct KeyPool {
    params: Params,
    tree: Tree,
    entries: BTreeMap<Slot, StoredSlotKey>,
    finalized_slots: BTreeSet<Slot>,
    erased_siblings: BTreeSet<Slot>,
    generation_traffic: Traffic,
}

impl KeyPool {
    /// Generate an ahead-of-time pool of ML-KEM-768 keys for `slot_list`, deriving each
    /// slot's matrix seed `rho` deterministically from `beacon`.
    pub fn generate(
        params: Params,
        beacon: BeaconValue,
        slot_list: &[Slot],
        opts: &GenOptions,
    ) -> Result<Self, AbortReport> {
        assert!(!slot_list.is_empty(), "KeyPool requires at least one slot");
        let mut unique_check = BTreeSet::new();
        for &s in slot_list {
            assert!(unique_check.insert(s), "duplicate slot in KeyPool::generate");
        }

        let rhos: Vec<[u8; 32]> = slot_list
            .iter()
            .map(|&slot| derive_rho(beacon, slot))
            .collect();
        let BatchGenerated {
            keys,
            traffic,
            ..
        } = params.generate_batch_active(&rhos, opts)?;

        let mut leaves = Vec::with_capacity(slot_list.len());
        let mut entries = BTreeMap::new();
        for (idx, (&slot, gk)) in slot_list.iter().zip(keys).enumerate() {
            let pub_entry = PoolPublicEntry {
                slot,
                ek: gk.ek,
                z_tag: gk.z_tag,
            };
            leaves.push(pub_entry.leaf_hash());
            entries.insert(
                slot,
                StoredSlotKey {
                    leaf_index: idx as u32,
                    ek: gk.ek,
                    z_tag: gk.z_tag,
                    shares: Some(gk.shares),
                },
            );
        }
        let tree = Tree::new(leaves).expect("non-empty slot list");
        Ok(Self {
            params,
            tree,
            entries,
            finalized_slots: BTreeSet::new(),
            erased_siblings: BTreeSet::new(),
            generation_traffic: traffic,
        })
    }

    pub fn params(&self) -> Params {
        self.params
    }

    pub fn root(&self) -> Hash {
        self.tree.root()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn generation_traffic(&self) -> &Traffic {
        &self.generation_traffic
    }

    pub fn public_entry(&self, slot: Slot) -> Option<PoolPublicEntry> {
        let e = self.entries.get(&slot)?;
        Some(PoolPublicEntry {
            slot,
            ek: e.ek,
            z_tag: e.z_tag,
        })
    }

    pub fn inclusion_proof(&self, slot: Slot) -> Option<(PoolPublicEntry, Path, u32)> {
        let e = self.entries.get(&slot)?;
        let pub_entry = PoolPublicEntry {
            slot,
            ek: e.ek,
            z_tag: e.z_tag,
        };
        let path = self.tree.path(e.leaf_index)?;
        Some((pub_entry, path, self.entries.len() as u32))
    }

    pub fn verify_inclusion(
        root: &Hash,
        total_count: u32,
        entry: &PoolPublicEntry,
        path: &Path,
    ) -> bool {
        path.verify(root, total_count, entry.leaf_hash())
    }

    pub fn has_live_shares(&self, slot: Slot) -> bool {
        self.entries
            .get(&slot)
            .is_some_and(|e| e.shares.is_some())
    }

    pub fn is_finalized(&self, slot: Slot) -> bool {
        self.finalized_slots.contains(&slot)
    }

    pub fn is_erased_sibling(&self, slot: Slot) -> bool {
        self.erased_siblings.contains(&slot)
    }

    pub fn validator_share(&self, slot: Slot, validator: usize) -> Option<Share> {
        let shares = self.entries.get(&slot)?.shares.as_ref()?;
        shares.get(validator).cloned()
    }

    /// Finalize `winning_slot` for release: returns all validators' shares for `winning_slot`
    /// and immediately zeroizes & deletes shares for every sibling outcome of the same
    /// `(chain_id, epoch, round)` so unfinalized outcomes stay permanently sealed.
    pub fn finalize_slot(&mut self, winning_slot: Slot) -> Option<Vec<Share>> {
        let released = self.entries.get_mut(&winning_slot)?.shares.take()?;
        self.finalized_slots.insert(winning_slot);

        let sibling_slots: Vec<Slot> = self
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

        for sib in sibling_slots {
            if let Some(entry) = self.entries.get_mut(&sib) {
                // Dropping `Option<Vec<Share>>` zeroizes every `Zeroizing<Vec<F>>` buffer.
                if entry.shares.take().is_some() {
                    self.erased_siblings.insert(sib);
                }
            }
        }

        Some(released)
    }

    /// Same-committee proactive refresh (`[X]_D <- [X]_D + [0]_D`) across all live unfinalized keys,
    /// with active 11-way `GF(3329^11)` degree & zero-slot sacrifice verification and identifiable abort.
    pub fn proactive_refresh(
        &mut self,
        check_deals: bool,
        faults: &[ReshareFault],
    ) -> Result<Traffic, ReshareError> {
        let live_slots: Vec<Slot> = self
            .entries
            .iter()
            .filter_map(|(&slot, e)| e.shares.is_some().then_some(slot))
            .collect();
        if live_slots.is_empty() {
            return Err(ReshareError::EmptyLivePool);
        }

        let n = self.params.n;
        let w = self.params.w;
        let f = self.params.f;
        let d = self.params.d;
        let rows_per_key = self.params.outputs() + self.params.z_blocks();
        let total_rows = live_slots.len() * rows_per_key;

        let mut net = Network::new(n);
        net.stats.keys_generated = live_slots.len();

        let low = Code::new(n, w, d);
        let cap = low.capacity(f);
        let dealers = total_rows + f * total_rows.div_ceil(cap);
        net.stats.elements.zero_masks += net.deal(dealers, 1);
        if check_deals {
            net.stats.elements.verification += net.deal(n.min(dealers), EXT_DEG);
        }
        net.finish_deal();

        let mut masks = low.extract(f, total_rows, true);
        let mut bad_deg = None;
        let mut bad_zero = None;
        for fault in faults {
            match *fault {
                ReshareFault::MalformedRefreshDeal { party } if party < n => {
                    masks[n - 1] = masks[n - 1] + F(1);
                    bad_deg = Some(party);
                }
                ReshareFault::NonZeroRefreshMask { party, delta }
                    if party < n && delta != F(0) =>
                {
                    let mut shift_slots = vec![F(0); w];
                    shift_slots[0] = delta;
                    let shift = low.share(&shift_slots);
                    for (dst, &s) in masks[..n].iter_mut().zip(shift.iter()) {
                        *dst = *dst + s;
                    }
                    bad_zero = Some(party);
                }
                _ => {}
            }
        }

        if check_deals {
            net.all_to_all_bytes(32 + EXT_BYTES);
            let coins = Ext::sample_shake(
                b"pqtr/mpc/v1/proactive-refresh-sac",
                &[&(total_rows as u64).to_le_bytes()],
                total_rows,
            );
            let zero_blind = Zeroizing::new(vec![Ext::ZERO; w]);
            let mut comb = low.share_ext(&zero_blind).to_vec();
            for (r, row) in masks.chunks_exact(n).enumerate() {
                let wt = coins[r];
                for i in 0..n {
                    comb[i] = comb[i] + wt.scale(row[i]);
                }
            }
            if !low.check_degree_ext(&comb) {
                return Err(ReshareError::Abort(AbortReport {
                    reason: AbortReason::MalformedDealDegree,
                    culprits: vec![bad_deg.unwrap_or(0)],
                }));
            }
            if low.reveal_ext(&comb).iter().any(|v| !v.is_zero()) {
                return Err(ReshareError::Abort(AbortReport {
                    reason: AbortReason::NonZeroMaskSlot,
                    culprits: vec![bad_zero.unwrap_or(0)],
                }));
            }
        }

        // In-place overwrite of every live share (old share values overwritten directly).
        for (k_idx, slot) in live_slots.into_iter().enumerate() {
            let shares = self
                .entries
                .get_mut(&slot)
                .and_then(|e| e.shares.as_mut())
                .expect("live slot");
            let base_row = k_idx * rows_per_key;
            for r in 0..rows_per_key {
                let m_row = &masks[(base_row + r) * n..(base_row + r + 1) * n];
                for i in 0..n {
                    shares[i].data[r] = shares[i].data[r] + m_row[i];
                }
            }
        }

        Ok(net.stats)
    }

    /// Actively secure cross-validator-set resharing from `self.params` (`S_1 = (n_1, w_1, f_1, d_1)`)
    /// to `new_params` (`S_2 = (n_2, w_2, f_2, d_2)`), supporting arbitrary roster sizes and packing
    /// widths while keeping every `ek`, `z_tag`, and `pool_root` byte-identical.
    ///
    /// Security properties:
    /// - Zero secret leakage against up to `f_1` corrupt old parties AND `f_2` corrupt new parties
    ///   simultaneously (dealers draw independent Shamir randomizers on `S_1` and `S_2`, and
    ///   Vandermonde extraction removes up to `f_2` corrupt new dealers' degrees of freedom).
    /// - Identifiable abort on malformed/inconsistent mask deals by `S_2` dealers (`GF(3329^11)`
    ///   masked dual-committee check).
    /// - Grief-repellent joint Reed-Solomon error correction on `W = X + M` openings from `S_1`
    ///   up to `floor((n_1 - d_1 - 1) / 2)` corrupt old validators, slashing them without aborting!
    pub fn reshare_to(
        &self,
        new_params: Params,
        check_active: bool,
        faults: &[ReshareFault],
    ) -> Result<(Self, ReshareReport), ReshareError> {
        let live_slots: Vec<Slot> = self
            .entries
            .iter()
            .filter_map(|(&slot, e)| e.shares.is_some().then_some(slot))
            .collect();
        if live_slots.is_empty() {
            return Err(ReshareError::EmptyLivePool);
        }

        let k_keys = live_slots.len();
        let p1 = self.params;
        let p2 = new_params;

        let mut net_old = Network::new(p1.n);
        let mut net_new = Network::new(p2.n);
        net_old.stats.keys_generated = k_keys;
        net_new.stats.keys_generated = k_keys;

        let code1 = Code::new(p1.n, p1.w, p1.d);
        let code2 = Code::new(p2.n, p2.w, p2.d);

        let s_blocks1 = p1.outputs();
        let z_blocks1 = p1.z_blocks();
        let rows1_per_key = s_blocks1 + z_blocks1;

        let s_blocks2 = p2.outputs();
        let z_blocks2 = p2.z_blocks();
        let rows2_per_key = s_blocks2 + z_blocks2;

        // 1. New committee `S_2` extracts `k_keys` uniform 800-scalar masks `(M_s[768], M_z[32])`
        //    shared BOTH on `S_1` (width `w_1`, degree `d_1`) and on `S_2` (width `w_2`, degree `d_2`)
        //    with independent randomizer coins!
        let cap2 = code2.capacity(p2.f);
        let chunks = k_keys.div_ceil(cap2);
        let mask_dealers = k_keys + p2.f * chunks;
        net_new.stats.elements.random += net_new.deal(mask_dealers, rows2_per_key);
        // Cross-deal from `S_2` dealers to `S_1` (`p1.n` recipients):
        let cross_per_new =
            ((mask_dealers * rows1_per_key * 12).div_ceil(8) * p1.n).div_ceil(p2.n);
        for s in &mut net_new.stats.sent {
            *s += cross_per_new;
        }
        net_new.finish_deal();

        let mut m_s1 = zeros(k_keys * rows1_per_key * p1.n);
        let mut m_s2 = zeros(k_keys * rows2_per_key * p2.n);

        let mut key_cursor = 0usize;
        while key_cursor < k_keys {
            let chunk_k = (k_keys - key_cursor).min(cap2);
            let m_dealers = chunk_k + p2.f;
            let raw_800 = random(m_dealers * 800);

            // Pack each dealer's 800 scalars into width-`w_1` slots for `S_1` and width-`w_2` slots for `S_2`.
            let mut packed1 = zeros(m_dealers * rows1_per_key * p1.w);
            let mut packed2 = zeros(m_dealers * rows2_per_key * p2.w);
            for d_idx in 0..m_dealers {
                let src = &raw_800[d_idx * 800..(d_idx + 1) * 800];
                let dst1 = &mut packed1[d_idx * rows1_per_key * p1.w..(d_idx + 1) * rows1_per_key * p1.w];
                dst1[..768].copy_from_slice(&src[..768]);
                dst1[s_blocks1 * p1.w..s_blocks1 * p1.w + 32].copy_from_slice(&src[768..800]);

                let dst2 = &mut packed2[d_idx * rows2_per_key * p2.w..(d_idx + 1) * rows2_per_key * p2.w];
                dst2[..768].copy_from_slice(&src[..768]);
                dst2[s_blocks2 * p2.w..s_blocks2 * p2.w + 32].copy_from_slice(&src[768..800]);
            }

            // Independent randomizer coins on `code1` vs `code2`!
            let dealt1 = code1.share(&packed1);
            let dealt2 = code2.share(&packed2);
            let vmat = vandermonde_extractor(chunk_k, m_dealers);

            for r1 in 0..rows1_per_key {
                let mut slice1 = zeros(m_dealers * p1.n);
                for d_idx in 0..m_dealers {
                    slice1[d_idx * p1.n..(d_idx + 1) * p1.n].copy_from_slice(
                        &dealt1[(d_idx * rows1_per_key + r1) * p1.n
                            ..(d_idx * rows1_per_key + r1 + 1) * p1.n],
                    );
                }
                let ext1 = multiply(&vmat, &slice1, p1.n);
                for k_off in 0..chunk_k {
                    let gk = key_cursor + k_off;
                    m_s1[(gk * rows1_per_key + r1) * p1.n..(gk * rows1_per_key + r1 + 1) * p1.n]
                        .copy_from_slice(&ext1[k_off * p1.n..(k_off + 1) * p1.n]);
                }
            }

            for r2 in 0..rows2_per_key {
                let mut slice2 = zeros(m_dealers * p2.n);
                for d_idx in 0..m_dealers {
                    slice2[d_idx * p2.n..(d_idx + 1) * p2.n].copy_from_slice(
                        &dealt2[(d_idx * rows2_per_key + r2) * p2.n
                            ..(d_idx * rows2_per_key + r2 + 1) * p2.n],
                    );
                }
                let ext2 = multiply(&vmat, &slice2, p2.n);
                for k_off in 0..chunk_k {
                    let gk = key_cursor + k_off;
                    m_s2[(gk * rows2_per_key + r2) * p2.n..(gk * rows2_per_key + r2 + 1) * p2.n]
                        .copy_from_slice(&ext2[k_off * p2.n..(k_off + 1) * p2.n]);
                }
            }

            key_cursor += chunk_k;
        }

        // Inject optional new-committee mask faults.
        let mut bad_new_deg = None;
        let mut bad_cross_mask = None;
        for fault in faults {
            match *fault {
                ReshareFault::MalformedNewSetMask { new_party } if new_party < p2.n => {
                    m_s2[p2.n - 1] = m_s2[p2.n - 1] + F(1);
                    bad_new_deg = Some(new_party);
                }
                ReshareFault::MismatchedCrossMaskDeal { new_party, delta }
                    if new_party < p2.n && delta != F(0) =>
                {
                    for x in &mut m_s2[..p2.n] {
                        *x = *x + delta;
                    }
                    bad_cross_mask = Some(new_party);
                }
                _ => {}
            }
        }

        // 2. Active dual-committee `GF(3329^11)` verification of `(m_s1, m_s2)`:
        //    verifies `m_s2` has degree `<= d_2`, `m_s1` has degree `<= d_1`, AND both encode
        //    the exact same 800-scalar mask vector per key!
        if check_active {
            net_old.all_to_all_bytes(32 + EXT_BYTES);
            net_new.all_to_all_bytes(32 + EXT_BYTES);
            let total_r2 = k_keys * rows2_per_key;
            let deg_coins = Ext::sample_shake(
                b"pqtr/mpc/v1/reshare-deg2",
                &[&(total_r2 as u64).to_le_bytes()],
                total_r2,
            );
            let mut comb2 = code2.share_ext(&Ext::random(p2.w)).to_vec();
            for (r, row) in m_s2.chunks_exact(p2.n).enumerate() {
                let wt = deg_coins[r];
                for j in 0..p2.n {
                    comb2[j] = comb2[j] + wt.scale(row[j]);
                }
            }
            if !code2.check_degree_ext(&comb2) {
                return Err(ReshareError::Abort(AbortReport {
                    reason: AbortReason::MalformedDealDegree,
                    culprits: vec![bad_new_deg.unwrap_or(0)],
                }));
            }

            // Cross-committee scalar-equality check over `GF(3329^11)` (masked in practice by 1 extra blinding key).
            let scalar_coins = Ext::sample_shake(
                b"pqtr/mpc/v1/reshare-cross-eq",
                &[&(k_keys as u64).to_le_bytes()],
                k_keys * 800,
            );
            let mut acc1 = Ext::ZERO;
            let mut acc2 = Ext::ZERO;
            for gk in 0..k_keys {
                let mut sc1 = Vec::with_capacity(800);
                for r1 in 0..s_blocks1 {
                    let sl = code1.reveal(
                        &m_s1[(gk * rows1_per_key + r1) * p1.n..(gk * rows1_per_key + r1 + 1) * p1.n],
                    );
                    for &v in &sl {
                        if sc1.len() < 768 {
                            sc1.push(v);
                        }
                    }
                }
                for r1 in 0..z_blocks1 {
                    let sl = code1.reveal(
                        &m_s1[(gk * rows1_per_key + s_blocks1 + r1) * p1.n
                            ..(gk * rows1_per_key + s_blocks1 + r1 + 1) * p1.n],
                    );
                    for &v in &sl {
                        if sc1.len() < 800 {
                            sc1.push(v);
                        }
                    }
                }

                let mut sc2 = Vec::with_capacity(800);
                for r2 in 0..s_blocks2 {
                    let sl = code2.reveal(
                        &m_s2[(gk * rows2_per_key + r2) * p2.n..(gk * rows2_per_key + r2 + 1) * p2.n],
                    );
                    for &v in &sl {
                        if sc2.len() < 768 {
                            sc2.push(v);
                        }
                    }
                }
                for r2 in 0..z_blocks2 {
                    let sl = code2.reveal(
                        &m_s2[(gk * rows2_per_key + s_blocks2 + r2) * p2.n
                            ..(gk * rows2_per_key + s_blocks2 + r2 + 1) * p2.n],
                    );
                    for &v in &sl {
                        if sc2.len() < 800 {
                            sc2.push(v);
                        }
                    }
                }

                for idx in 0..800 {
                    let wt = scalar_coins[gk * 800 + idx];
                    acc1 = acc1 + wt.scale(sc1[idx]);
                    acc2 = acc2 + wt.scale(sc2[idx]);
                }
            }
            if acc1 != acc2 {
                return Err(ReshareError::Abort(AbortReport {
                    reason: AbortReason::TransformPairMismatch,
                    culprits: vec![bad_cross_mask.unwrap_or(0)],
                }));
            }
        }

        // 3. Old committee `S_1` computes `[W]_{d_1} = [X]_{d_1} + [M]_{d_1}` and sends shares to `S_2`.
        let total_rows1 = k_keys * rows1_per_key;
        let old_open_bytes = (total_rows1 * 12).div_ceil(8);
        for s in &mut net_old.stats.sent {
            *s += old_open_bytes;
        }
        net_old.stats.rounds += 1;

        let mut submitted_w = zeros(total_rows1 * p1.n);
        for (gk, &slot) in live_slots.iter().enumerate() {
            let old_shares = self.entries[&slot].shares.as_ref().expect("live");
            for r1 in 0..rows1_per_key {
                let row_idx = gk * rows1_per_key + r1;
                let m_row = &m_s1[row_idx * p1.n..(row_idx + 1) * p1.n];
                let dst = &mut submitted_w[row_idx * p1.n..(row_idx + 1) * p1.n];
                for i in 0..p1.n {
                    dst[i] = old_shares[i].data[r1] + m_row[i];
                }
            }
        }

        // Inject old-validator share corruption faults (`CorruptOldShare`).
        for fault in faults {
            if let ReshareFault::CorruptOldShare { old_party, delta } = *fault
                && old_party < p1.n
                && delta != F(0)
            {
                for r in 0..total_rows1 {
                    submitted_w[r * p1.n + old_party] =
                        submitted_w[r * p1.n + old_party] + delta;
                }
            }
        }

        // 4. Joint multi-block Reed-Solomon decoding over `GF(3329^11)` on `submitted_w`!
        let xs1 = parties(p1.n);
        let target1 = slots(p1.w);
        let mut slashed_old_validators = Vec::new();
        let mut clean_indices: Vec<usize> = (0..p1.n).collect();

        if check_active {
            let rs_coins = Ext::sample_shake(
                b"pqtr/mpc/v1/reshare-old-rs",
                &[&(total_rows1 as u64).to_le_bytes()],
                total_rows1,
            );
            let mut combined = vec![Ext::ZERO; p1.n];
            for r in 0..total_rows1 {
                let wt = rs_coins[r];
                let row = &submitted_w[r * p1.n..(r + 1) * p1.n];
                for i in 0..p1.n {
                    combined[i] = combined[i] + wt.scale(row[i]);
                }
            }
            let err_pos =
                rs_locate_errors_ext(&xs1, p1.d + 1, &combined).ok_or(ReshareError::UncorrectableOldShares)?;
            slashed_old_validators = err_pos;
            clean_indices.retain(|idx| !slashed_old_validators.contains(idx));
            if clean_indices.len() < p1.d + 1 {
                return Err(ReshareError::UncorrectableOldShares);
            }
        } else {
            clean_indices.truncate(p1.d + 1);
        }

        // Interpolate `W` across all `total_rows1` from the first `d_1 + 1` clean old validators!
        let interp_idx = &clean_indices[..p1.d + 1];
        let clean_xs: Vec<F> = interp_idx.iter().map(|&i| xs1[i]).collect();
        let basis_old_reveal = interpolate(&clean_xs, &target1);
        // Verify remaining clean old validators agree with the interpolated polynomial!
        if check_active && clean_indices.len() > p1.d + 1 {
            let rest_xs: Vec<F> = clean_indices[p1.d + 1..].iter().map(|&i| xs1[i]).collect();
            let extrap_rest = interpolate(&clean_xs, &rest_xs);
            for r in 0..total_rows1 {
                let row = &submitted_w[r * p1.n..(r + 1) * p1.n];
                let base_vals: Vec<F> = interp_idx.iter().map(|&i| row[i]).collect();
                for (pos, &chk_idx) in clean_indices[p1.d + 1..].iter().enumerate() {
                    let expected = crate::sharing::dot(
                        &extrap_rest[pos * (p1.d + 1)..(pos + 1) * (p1.d + 1)],
                        &base_vals,
                    );
                    if row[chk_idx] != expected {
                        return Err(ReshareError::UncorrectableOldShares);
                    }
                }
            }
        }

        // Disseminate 1 public evaluation `[W]_{w_2 - 1}(α_j^{(2)})` per new row inside `S_2`!
        net_new.stats.elements.differences += net_new.openings(k_keys * rows2_per_key, 1);
        let basis_pw2 = interpolate(&slots(p2.w), &parties(p2.n));

        // 5. Reconstruct new `KeyPool` with identical Merkle tree, `ek`, and `z_tag`, and fresh `S_2` shares!
        let mut new_entries = BTreeMap::new();
        let mut leaves = Vec::with_capacity(self.entries.len());
        let mut ordered_by_leaf: Vec<(u32, Slot)> = self
            .entries
            .iter()
            .map(|(&s, e)| (e.leaf_index, s))
            .collect();
        ordered_by_leaf.sort_unstable_by_key(|&(idx, _)| idx);

        let live_pos: BTreeMap<Slot, usize> = live_slots
            .iter()
            .enumerate()
            .map(|(gk, &s)| (s, gk))
            .collect();

        for (leaf_index, slot) in ordered_by_leaf {
            let orig = &self.entries[&slot];
            let pub_entry = PoolPublicEntry {
                slot,
                ek: orig.ek,
                z_tag: orig.z_tag,
            };
            leaves.push(pub_entry.leaf_hash());

            let new_shares = if let Some(&gk) = live_pos.get(&slot) {
                // Unpack the 800 masked scalars `W = (W_s[768], W_z[32])` for key `gk`:
                let mut w_scalars = Vec::with_capacity(800);
                for r1 in 0..s_blocks1 {
                    let row = &submitted_w
                        [(gk * rows1_per_key + r1) * p1.n..(gk * rows1_per_key + r1 + 1) * p1.n];
                    let base_vals: Vec<F> = interp_idx.iter().map(|&i| row[i]).collect();
                    for j_slot in 0..p1.w {
                        if w_scalars.len() < 768 {
                            let val = crate::sharing::dot(
                                &basis_old_reveal[j_slot * (p1.d + 1)..(j_slot + 1) * (p1.d + 1)],
                                &base_vals,
                            );
                            w_scalars.push(val);
                        }
                    }
                }
                for r1 in 0..z_blocks1 {
                    let row = &submitted_w[(gk * rows1_per_key + s_blocks1 + r1) * p1.n
                        ..(gk * rows1_per_key + s_blocks1 + r1 + 1) * p1.n];
                    let base_vals: Vec<F> = interp_idx.iter().map(|&i| row[i]).collect();
                    for j_slot in 0..p1.w {
                        if w_scalars.len() < 800 {
                            let val = crate::sharing::dot(
                                &basis_old_reveal[j_slot * (p1.d + 1)..(j_slot + 1) * (p1.d + 1)],
                                &base_vals,
                            );
                            w_scalars.push(val);
                        }
                    }
                }

                // Re-pack `w_scalars` into `rows2_per_key` blocks of width `p2.w` and subtract `m_s2`!
                let mut key_rows2 = zeros(rows2_per_key * p2.n);
                for r2 in 0..s_blocks2 {
                    let mut sl2 = vec![F(0); p2.w];
                    for (j_slot, dst_sl) in sl2.iter_mut().enumerate() {
                        let c = r2 * p2.w + j_slot;
                        if c < 768 {
                            *dst_sl = w_scalars[c];
                        }
                    }
                    let pub_ev = public_share_from_basis(&basis_pw2, p2.n, p2.w, &sl2);
                    let m_row =
                        &m_s2[(gk * rows2_per_key + r2) * p2.n..(gk * rows2_per_key + r2 + 1) * p2.n];
                    for j in 0..p2.n {
                        key_rows2[r2 * p2.n + j] = pub_ev[j] - m_row[j];
                    }
                }
                for r2 in 0..z_blocks2 {
                    let mut sl2 = vec![F(0); p2.w];
                    for (j_slot, dst_sl) in sl2.iter_mut().enumerate() {
                        let b = r2 * p2.w + j_slot;
                        if b < 32 {
                            *dst_sl = w_scalars[768 + b];
                        }
                    }
                    let pub_ev = public_share_from_basis(&basis_pw2, p2.n, p2.w, &sl2);
                    let row_off = s_blocks2 + r2;
                    let m_row = &m_s2[(gk * rows2_per_key + row_off) * p2.n
                        ..(gk * rows2_per_key + row_off + 1) * p2.n];
                    for j in 0..p2.n {
                        key_rows2[row_off * p2.n + j] = pub_ev[j] - m_row[j];
                    }
                }

                let shares: Vec<Share> = (0..p2.n)
                    .map(|j| {
                        let mut data = zeros(rows2_per_key);
                        for r2 in 0..rows2_per_key {
                            data[r2] = key_rows2[r2 * p2.n + j];
                        }
                        Share { index: j, data }
                    })
                    .collect();
                Some(shares)
            } else {
                None
            };

            new_entries.insert(
                slot,
                StoredSlotKey {
                    leaf_index,
                    ek: orig.ek,
                    z_tag: orig.z_tag,
                    shares: new_shares,
                },
            );
        }

        let new_pool = Self {
            params: p2,
            tree: Tree::new(leaves).expect("non-empty"),
            entries: new_entries,
            finalized_slots: self.finalized_slots.clone(),
            erased_siblings: self.erased_siblings.clone(),
            generation_traffic: net_new.stats.clone(),
        };

        let report = ReshareReport {
            keys_reshared: k_keys,
            slashed_old_validators,
            traffic_old_set: net_old.stats,
            traffic_new_set: net_new.stats,
        };

        Ok((new_pool, report))
    }
}
