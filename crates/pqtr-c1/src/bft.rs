//! BFT consensus round harness (`Propose` -> `Prevote` -> `Precommit` -> `Finalize` -> `Rel` -> `Comb` -> `Dec`),
//! Byzantine share-corruption injectors (`G-ROB`), rushing `C1-Plain` syndrome-poisoning attack (§1.1 Attack 1),
//! and `k`-fork master-trapdoor recovery attack + `C1-Fork2` defense (§3.2 Attack 3).

use crate::dkg::{
    DkgOutput, MasterPubKey, PerturbationSlotState, PrepOutput, ValidatorSecretKey,
    VerificationShare,
};
use crate::gauss::{GaussianSampler, ShakeRng};
use crate::ibe::{
    C1Error, IdentityKey, PreShare, RelShare, combine_pre_shares, combine_release_shares,
    decompose_syndrome_target, key_valid, pre_share, pre_share_prepared, release_share,
};
use crate::params::RING_DEG;
use crate::ring::{NttMat, NttPoly, Poly, PolyMat, PolyVec, RingCtx};
use crate::shamir::ShamirCtx;
use pqtr_core::{Hash, keccak};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum C1PreMode {
    /// Recommended zero-extra-round mode: 32-byte `Prevote` hash commitment + `Precommit` reveal.
    Commit,
    /// Uncommitted mode: `Prevote` carries `omega_i` in the clear (vulnerable to §1.1 Attack 1).
    Plain,
}

#[derive(Clone, Debug)]
pub struct PrevoteCommitMsg {
    pub pi: u64,
    pub bh: Hash,
    pub id: Vec<u8>,
    pub party: usize,
    pub commitment: Hash,
}

#[derive(Clone, Debug)]
pub struct PrevoteQc {
    pub pi: u64,
    pub bh: Hash,
    pub id: Vec<u8>,
    /// Canonical locked voter set `J_pre` (`|J_pre| >= threshold`) and their `Prevote` commitments.
    pub commitments: Vec<(usize, Hash)>,
}

#[derive(Clone, Debug)]
pub struct FinalityCert {
    pub pi: u64,
    pub bh: Hash,
    pub id: Vec<u8>,
    pub w_id: PolyVec,
    pub w_id_digest: Hash,
    pub signers: Vec<usize>,
}

pub fn syndrome_digest(ring: &RingCtx, w_id: &PolyVec) -> Hash {
    let mut raw = Vec::with_capacity(ring.params.pre_share_bytes());
    crate::pack::pack_poly_vec(w_id, ring.params.q_bits, &mut raw);
    keccak(&[b"pqtr/c1/w_id", &raw])
}

pub struct ValidatorNode {
    pub party: usize,
    pub sk: ValidatorSecretKey,
    pub pool: BTreeMap<u64, PerturbationSlotState>,
}

impl ValidatorNode {
    pub fn install_prep_slot(&mut self, pi: u64, state: PerturbationSlotState) {
        self.pool.insert(pi, state);
    }

    pub fn produce_pre_share(
        &mut self,
        ring: &RingCtx,
        mpk: &MasterPubKey,
        pi: u64,
        bh: Hash,
        id: &[u8],
    ) -> Result<PreShare, C1Error> {
        let st = self
            .pool
            .get_mut(&pi)
            .ok_or(C1Error::SlotAlreadyUsedOrBurned)?;
        pre_share(ring, mpk, self.party, pi, st, bh, id)
    }

    /// Immediately erase and zeroize `st_{i, pi}` when view `pi` times out without finalizing.
    pub fn timeout_burn_view(&mut self, pi: u64) {
        if let Some(st) = self.pool.get_mut(&pi) {
            st.burn_and_zeroize();
        }
    }

    pub fn release_on_finality(
        &mut self,
        ring: &RingCtx,
        mpk: &MasterPubKey,
        cert: &FinalityCert,
        threshold: usize,
    ) -> Result<RelShare, C1Error> {
        if cert.signers.len() < threshold {
            return Err(C1Error::InsufficientShares {
                have: cert.signers.len(),
                need: threshold,
            });
        }
        if syndrome_digest(ring, &cert.w_id) != cert.w_id_digest {
            return Err(C1Error::InvalidIdentityKeyEquation);
        }
        let st = self
            .pool
            .get_mut(&cert.pi)
            .ok_or(C1Error::SlotAlreadyUsedOrBurned)?;
        release_share(ring, mpk, &self.sk, cert.pi, st, cert.bh, &cert.id, &cert.w_id)
    }
}

pub struct BftCluster {
    pub ring: RingCtx,
    pub n_parties: usize,
    pub threshold: usize,
    pub f_byz: usize,
    pub mpk: MasterPubKey,
    pub vks: Vec<VerificationShare>,
    pub nodes: Vec<ValidatorNode>,
}

impl BftCluster {
    pub fn from_dkg(ring: RingCtx, n_parties: usize, threshold: usize, dkg: DkgOutput) -> Self {
        let f_byz = (n_parties - 1) / 3;
        let nodes = dkg
            .sks
            .into_iter()
            .map(|sk| ValidatorNode {
                party: sk.party,
                sk,
                pool: BTreeMap::new(),
            })
            .collect();
        Self {
            ring,
            n_parties,
            threshold,
            f_byz,
            mpk: dkg.mpk,
            vks: dkg.vks,
            nodes,
        }
    }

    pub fn install_prep(&mut self, prep: PrepOutput) {
        for (node, st) in self.nodes.iter_mut().zip(prep.states) {
            node.install_prep_slot(prep.pi, st);
        }
    }

    pub fn timeout_view(&mut self, pi: u64) {
        for node in &mut self.nodes {
            node.timeout_burn_view(pi);
        }
    }

    /// Execute `Prevote -> Precommit -> Finalize` across `active_parties` (`|active_parties| >= threshold`).
    pub fn finalize_identity(
        &mut self,
        mode: C1PreMode,
        pi: u64,
        bh: Hash,
        id: &[u8],
        active_parties: &[usize],
    ) -> Result<(FinalityCert, Vec<PreShare>), C1Error> {
        if active_parties.len() < self.threshold {
            return Err(C1Error::InsufficientShares {
                have: active_parties.len(),
                need: self.threshold,
            });
        }
        let hat_a = self.ring.expand_hat_a(&self.mpk.rho_a);
        let h2_ntt = self.ring.expand_h2(id);
        let mut pre_shares = Vec::with_capacity(active_parties.len());
        for &p in active_parties {
            let st = self.nodes[p]
                .pool
                .get_mut(&pi)
                .ok_or(C1Error::SlotAlreadyUsedOrBurned)?;
            pre_shares.push(pre_share_prepared(
                &self.ring, &hat_a, &h2_ntt, p, pi, st, bh, id,
            )?);
        }

        match mode {
            C1PreMode::Commit => {
                // Phase 1 (Prevote): broadcast 32B hash commitments and lock Prevote-QC
                let qc = PrevoteQc {
                    pi,
                    bh,
                    id: id.to_vec(),
                    commitments: pre_shares
                        .iter()
                        .map(|ps| (ps.party, ps.prevote_commitment(self.ring.params)))
                        .collect(),
                };
                // Phase 2 (Precommit): verify every revealed `omega_i` against locked `PrevoteQc`
                let verified: Vec<PreShare> = pre_shares
                    .iter()
                    .filter(|ps| {
                        qc.commitments
                            .iter()
                            .any(|&(p, cmt)| p == ps.party && ps.prevote_commitment(self.ring.params) == cmt)
                    })
                    .cloned()
                    .collect();
                let w_id =
                    combine_pre_shares(&self.ring, self.n_parties, self.threshold, &verified)?;
                let w_id_digest = syndrome_digest(&self.ring, &w_id);
                let cert = FinalityCert {
                    pi,
                    bh,
                    id: id.to_vec(),
                    w_id,
                    w_id_digest,
                    signers: verified.iter().map(|s| s.party).collect(),
                };
                Ok((cert, verified))
            }
            C1PreMode::Plain => {
                let w_id =
                    combine_pre_shares(&self.ring, self.n_parties, self.threshold, &pre_shares)?;
                let w_id_digest = syndrome_digest(&self.ring, &w_id);
                let cert = FinalityCert {
                    pi,
                    bh,
                    id: id.to_vec(),
                    w_id,
                    w_id_digest,
                    signers: active_parties.to_vec(),
                };
                Ok((cert, pre_shares))
            }
        }
    }

    /// Collect one-message post-finality release shares from `releasers` (each releaser acts
    /// independently without knowing who else releases!).
    pub fn collect_releases(
        &mut self,
        cert: &FinalityCert,
        releasers: &[usize],
    ) -> Result<Vec<RelShare>, C1Error> {
        let mut out = Vec::with_capacity(releasers.len());
        for &p in releasers {
            out.push(self.nodes[p].release_on_finality(
                &self.ring,
                &self.mpk,
                cert,
                self.threshold,
            )?);
        }
        Ok(out)
    }
}

/// Inject an arbitrary non-kernel corruption into `rel` (caught by `VerParity` with probability `1 - q^{-kd}`).
pub fn corrupt_release_non_kernel(ring: &RingCtx, rel: &mut RelShare) {
    rel.z1.0[0].0[0] = ring.m.add(rel.z1.0[0].0[0], 1);
}

/// Inject an adversarial **kernel-preserving** shift `(-hat_A * delta_1 - H_2(id) * delta_3, delta_1, delta_3)`
/// so `VerParity` PASSES identically (`z'_0 + hat_A z'_1 + H_2(id) z'_3 == omega_i + vk_i c_0`) while
/// corrupting the underlying codeword (`G-ROB` kernel error budget `e_kern <= floor((n - t)/2)`).
pub fn corrupt_release_kernel_preserving(
    ring: &RingCtx,
    mpk: &MasterPubKey,
    rel: &mut RelShare,
    seed_tag: u64,
) {
    let k = ring.params.k;
    let mut rng = ShakeRng::from_parts(&[b"pqtr/c1/kern-corrupt", &seed_tag.to_le_bytes()]);
    let sampler = GaussianSampler::new(16.0);
    let mut delta1 = sampler.sample_vec(ring.m, k, &mut rng);
    // Guarantee non-zero shift
    if delta1.0[0].0[0] == 0 {
        delta1.0[0].0[0] = 1;
    }
    let delta3 = sampler.sample_vec(ring.m, k, &mut rng);

    let hat_a = ring.expand_hat_a(&mpk.rho_a);
    let h2_ntt = ring.expand_h2(&rel.id);
    let a_d1 = ring.inv_ntt_vec(&ring.ntt_mat_vec_mul(&hat_a, &ring.ntt_vec(&delta1)));
    let h_d3 = ring.inv_ntt_vec(&ring.ntt_mat_vec_mul(&h2_ntt, &ring.ntt_vec(&delta3)));
    let shift0 = ring.vec_add(&a_d1, &h_d3);

    rel.z0 = ring.vec_sub(&rel.z0, &shift0);
    rel.z1 = ring.vec_add(&rel.z1, &delta1);
    rel.z3 = ring.vec_add(&rel.z3, &delta3);
}

/// §1.1 Attack 1: Live rushing pre-finality syndrome-poisoning attack on uncommitted `C1-Plain`.
///
/// `f` rushing Byzantine validators (`parties [n - f .. n)`) observe `t` honest `PreShare`s
/// (`parties [0 .. t)`), reconstruct `w_id_true`, choose an arbitrary steered `c_0^*`, forge `f`
/// shares `omega'_j` (`j in C`) so `{(0, w'_id = t_pub - beta * c_0^*)} union {(alpha_i, omega_i)}_{i in [0 .. t - f)}`
/// union `{(alpha_j, omega'_j)}_{j in C}` lies on a single degree-`(t - 1)` polynomial, and form a valid
/// `t`-validator `FinalityCert` on `w'_id` (`(t - f) + f = t` signers!).
pub fn attack1_rushing_syndrome_poison_plain(
    cluster: &mut BftCluster,
    pi: u64,
    bh: Hash,
    id: &[u8],
    steered_c0: &PolyVec,
) -> Result<(FinalityCert, PolyVec), C1Error> {
    let n = cluster.n_parties;
    let t = cluster.threshold;
    let f = cluster.f_byz;
    assert_eq!(t, 2 * f + 1, "standard BFT quorum t = 2f + 1");

    // 1. All `t` honest validators `[0..t)` broadcast `omega_i` in the clear on `Prevote`
    let mut honest_pres = Vec::with_capacity(t);
    for p in 0..t {
        honest_pres.push(cluster.nodes[p].produce_pre_share(
            &cluster.ring,
            &cluster.mpk,
            pi,
            bh,
            id,
        )?);
    }
    let w_true = combine_pre_shares(&cluster.ring, n, t, &honest_pres)?;

    // 2. Adversary sets `w'_id = t_pub - beta * steered_c0 mod q` so `Decomp_beta(t_pub - w'_id) == (steered_c0, 0)`!
    let t_pub = cluster.ring.expand_t_pub(&cluster.mpk.rho_t);
    let beta_mod_q = cluster.ring.m.reduce_u64(cluster.ring.params.beta());
    let beta_c0 = PolyVec(
        steered_c0
            .0
            .iter()
            .map(|p| {
                let mut arr = [0u64; RING_DEG];
                for i in 0..RING_DEG {
                    arr[i] = cluster.ring.m.mul(beta_mod_q, p.0[i]);
                }
                Poly(arr)
            })
            .collect(),
    );
    let w_poisoned = cluster.ring.vec_sub(&t_pub, &beta_c0);

    // 3. Interpolate a degree-`(t - 1)` polynomial `P'_omega(X)` passing through:
    //    - `X = 0` -> `w_poisoned` (1 point)
    //    - `X = alpha_i` for `i in 0..(t - f)` -> `honest_pres[i].omega` (`f + 1` points)
    //    - `X = alpha_j` for `j in (n - f)..(n - 1)` -> `0` (`f - 1` arbitrary pinned points)
    //    Total = `1 + (f + 1) + (f - 1) = 2f + 1 = t` points -> unique degree-`(t - 1)` polynomial!
    //    Evaluate `P'_omega(alpha_j)` at `j in (n - f)..n` to get the `f` forged Byzantine shares!
    let shamir = ShamirCtx::new(cluster.ring.params, n, t);
    let m = cluster.ring.m;
    let dim = cluster.ring.params.dim();

    let mut anchor_xs = Vec::with_capacity(t);
    let mut anchor_rows: Vec<Vec<u64>> = Vec::with_capacity(t);

    anchor_xs.push(0u64);
    let mut w_flat = Vec::with_capacity(dim);
    for p in &w_poisoned.0 {
        w_flat.extend_from_slice(&p.0);
    }
    anchor_rows.push(w_flat);

    for pres in &honest_pres[..(t - f)] {
        anchor_xs.push(shamir.alphas[pres.party]);
        let mut flat = Vec::with_capacity(dim);
        for p in &pres.omega.0 {
            flat.extend_from_slice(&p.0);
        }
        anchor_rows.push(flat);
    }
    for byz_p in (n - f)..(n - 1) {
        anchor_xs.push(shamir.alphas[byz_p]);
        anchor_rows.push(vec![0u64; dim]);
    }
    assert_eq!(anchor_xs.len(), t);

    // Evaluate `P'_omega(target_x)` at the final Byzantine party `last_byz = n - 1` via Lagrange weights
    let last_byz = n - 1;
    let target_x = shamir.alphas[last_byz];
    let mut num_prod = 1u64;
    for &ax in &anchor_xs {
        num_prod = m.mul(num_prod, m.sub(target_x, ax));
    }
    let mut denoms = Vec::with_capacity(t);
    for i in 0..t {
        let mut d = m.sub(target_x, anchor_xs[i]);
        for j in 0..t {
            if i != j {
                d = m.mul(d, m.sub(anchor_xs[i], anchor_xs[j]));
            }
        }
        denoms.push(d);
    }
    let inv_denoms = m.batch_inv(&denoms).expect("distinct anchor points");
    let mut last_byz_flat = vec![0u64; dim];
    for (i, inv_d) in inv_denoms.into_iter().enumerate() {
        let w = m.mul(num_prod, inv_d);
        for (dst, &src) in last_byz_flat.iter_mut().zip(&anchor_rows[i]) {
            *dst = m.add(*dst, m.mul(w, src));
        }
    }

    // Assemble the `t`-share poisoned bundle `{honest[0..t-f]} union {forged[n-f..n]}`
    let parse_vec = |slice: &[u64]| -> PolyVec {
        PolyVec(
            slice
                .chunks_exact(RING_DEG)
                .map(|c| {
                    let mut arr = [0u64; RING_DEG];
                    arr.copy_from_slice(c);
                    Poly(arr)
                })
                .collect(),
        )
    };
    let mut poisoned_bundle: Vec<PreShare> = honest_pres[..(t - f)].to_vec();
    for byz_p in (n - f)..(n - 1) {
        poisoned_bundle.push(PreShare {
            pi,
            bh,
            id: id.to_vec(),
            party: byz_p,
            omega: parse_vec(&vec![0u64; dim]),
        });
    }
    poisoned_bundle.push(PreShare {
        pi,
        bh,
        id: id.to_vec(),
        party: last_byz,
        omega: parse_vec(&last_byz_flat),
    });

    // Honest validators in `[0 .. t - f)` decode `poisoned_bundle` with ZERO residual error -> `w_poisoned`!
    let reconstructed_by_victim_honest =
        combine_pre_shares(&cluster.ring, n, t, &poisoned_bundle)?;
    assert_eq!(reconstructed_by_victim_honest, w_poisoned);

    let signers: Vec<usize> = poisoned_bundle.iter().map(|s| s.party).collect();
    let w_id_digest = syndrome_digest(&cluster.ring, &w_poisoned);
    let forged_cert = FinalityCert {
        pi,
        bh,
        id: id.to_vec(),
        w_id: w_poisoned,
        w_id_digest,
        signers,
    };
    Ok((forged_cert, w_true))
}

/// One forked pool-slot transcript `(z0_raw^(a), z1^(a), c0^(a))` and `(z0_raw^(b), z1^(b), c0^(b))`
/// resulting from releasing two distinct identities `id_a != id_b` on the SAME pool index `pi`.
#[derive(Clone, Debug)]
pub struct ForkedSlotTranscript {
    pub z0_a: PolyVec,
    pub z1_a: PolyVec,
    pub c0_a: PolyVec,
    pub z0_b: PolyVec,
    pub z1_b: PolyVec,
    pub c0_b: PolyVec,
}

/// §3.2 Attack 3: Recover the exact integer Plover master secret `(S', S) in R^{k x k} x R^{k x k}`
/// from `k` forked pool slots by `k x k` Gaussian elimination in each of the 256 NTT slots!
pub fn attack3_k_fork_recover_master_trapdoor(
    ring: &RingCtx,
    forks: &[ForkedSlotTranscript],
) -> Result<(PolyMat, PolyMat), &'static str> {
    let k = ring.params.k;
    if forks.len() < k {
        return Err("need at least k forked pool slots to invert Delta C_0");
    }

    // Transform differences `delta_c0[col], delta_z0[col], delta_z1[col]` into NTT vectors for `col = 0..k`
    let mut dc0_ntt = Vec::with_capacity(k);
    let mut dz0_ntt = Vec::with_capacity(k);
    let mut dz1_ntt = Vec::with_capacity(k);
    for fork in &forks[..k] {
        dc0_ntt.push(ring.ntt_vec(&ring.vec_sub(&fork.c0_a, &fork.c0_b)));
        dz0_ntt.push(ring.ntt_vec(&ring.vec_sub(&fork.z0_a, &fork.z0_b)));
        dz1_ntt.push(ring.ntt_vec(&ring.vec_sub(&fork.z1_a, &fork.z1_b)));
    }

    // In each of the 256 NTT slots `s in 0..256`:
    // `S_ntt[s] * DeltaC0[s] = DeltaZ1[s]`  <=>  `DeltaC0[s]^T * S_ntt[s]^T = DeltaZ1[s]^T`
    // `S'_ntt[s] * DeltaC0[s] = DeltaZ0[s]` <=>  `DeltaC0[s]^T * S'_ntt[s]^T = DeltaZ0[s]^T`
    let mut s_prime_ntt_entries = vec![NttPoly([0u64; RING_DEG]); k * k];
    let mut s_ntt_entries = vec![NttPoly([0u64; RING_DEG]); k * k];
    let m = ring.m;

    for slot in 0..RING_DEG {
        // Build augmented `k x (3 * k)` matrix `[DeltaC0[slot]^T | DeltaZ0[slot]^T | DeltaZ1[slot]^T]`
        let total_cols = 3 * k;
        let mut aug = vec![vec![0u64; total_cols]; k];
        for col_fork in 0..k {
            for r in 0..k {
                aug[col_fork][r] = dc0_ntt[col_fork].0[r].0[slot];
                aug[col_fork][k + r] = dz0_ntt[col_fork].0[r].0[slot];
                aug[col_fork][2 * k + r] = dz1_ntt[col_fork].0[r].0[slot];
            }
        }

        // Gauss-Jordan elimination over F_q
        for piv_col in 0..k {
            let piv_row = (piv_col..k)
                .find(|&r| aug[r][piv_col] != 0)
                .ok_or("Delta C_0 singular in an NTT slot")?;
            aug.swap(piv_col, piv_row);
            let inv_p = m
                .inv(aug[piv_col][piv_col])
                .ok_or("zero pivot in NTT slot")?;
            for c in piv_col..total_cols {
                aug[piv_col][c] = m.mul(aug[piv_col][c], inv_p);
            }
            for r in 0..k {
                if r != piv_col && aug[r][piv_col] != 0 {
                    let factor = aug[r][piv_col];
                    for c in piv_col..total_cols {
                        let sub = m.mul(factor, aug[piv_col][c]);
                        aug[r][c] = m.sub(aug[r][c], sub);
                    }
                }
            }
        }

        // Read off `S'^T` in `[k..2k)` and `S^T` in `[2k..3k)`:
        // row `c_idx` of `S^T` (i.e. `aug[c_idx][2k + r_idx]`) is `S[r_idx, c_idx]`!
        for c_idx in 0..k {
            for r_idx in 0..k {
                s_prime_ntt_entries[r_idx * k + c_idx].0[slot] = aug[c_idx][k + r_idx];
                s_ntt_entries[r_idx * k + c_idx].0[slot] = aug[c_idx][2 * k + r_idx];
            }
        }
    }

    let s_prime = ring.inv_ntt_mat(&NttMat {
        rows: k,
        cols: k,
        entries: s_prime_ntt_entries,
    });
    let s = ring.inv_ntt_mat(&NttMat {
        rows: k,
        cols: k,
        entries: s_ntt_entries,
    });
    Ok((s_prime, s))
}

/// Given a recovered Plover trapdoor `(S', S)`, synthesize a valid short `IdentityKey` for ANY
/// past or future unreleased identity `target_id` with **zero** validator shares!
pub fn extract_identity_key_from_trapdoor(
    ring: &RingCtx,
    mpk: &MasterPubKey,
    s_prime: &PolyMat,
    s: &PolyMat,
    target_id: &[u8],
    seed: &[u8; 32],
) -> Result<IdentityKey, C1Error> {
    let k = ring.params.k;
    let mut rng = ShakeRng::from_parts(&[b"pqtr/c1/forged-extract", seed, target_id]);
    let p_sampler = GaussianSampler::new(ring.params.sigma_p_deal);
    let pp_sampler = GaussianSampler::new(ring.params.sigma_p_prime_deal);
    let p0 = p_sampler.sample_vec(ring.m, k, &mut rng);
    let p1 = p_sampler.sample_vec(ring.m, k, &mut rng);
    let p3 = pp_sampler.sample_vec(ring.m, k, &mut rng);

    let hat_a = ring.expand_hat_a(&mpk.rho_a);
    let hat_b_ntt = mpk.expand_hat_b_lifted_ntt(ring);
    let h2_ntt = ring.expand_h2(target_id);
    let t_pub = ring.expand_t_pub(&mpk.rho_t);

    let ap1 = ring.inv_ntt_vec(&ring.ntt_mat_vec_mul(&hat_a, &ring.ntt_vec(&p1)));
    let hp3 = ring.inv_ntt_vec(&ring.ntt_mat_vec_mul(&h2_ntt, &ring.ntt_vec(&p3)));
    let w_id = ring.vec_add(&p0, &ring.vec_add(&ap1, &hp3));

    let (c0, _c1) = decompose_syndrome_target(ring, mpk, &w_id);
    let c0_ntt = ring.ntt_vec(&c0);
    let s_ntt = ring.ntt_mat(s);
    let _sp_ntt = ring.ntt_mat(s_prime);
    let z1 = ring.vec_add(&p1, &ring.inv_ntt_vec(&ring.ntt_mat_vec_mul(&s_ntt, &c0_ntt)));
    let z3 = p3;

    let az1 = ring.inv_ntt_vec(&ring.ntt_mat_vec_mul(&hat_a, &ring.ntt_vec(&z1)));
    let bc0 = ring.inv_ntt_vec(&ring.ntt_mat_vec_mul(&hat_b_ntt, &c0_ntt));
    let hz3 = ring.inv_ntt_vec(&ring.ntt_mat_vec_mul(&h2_ntt, &ring.ntt_vec(&z3)));
    let z_full_0 = ring.vec_sub(&t_pub, &ring.vec_add(&az1, &ring.vec_add(&bc0, &hz3)));

    let key = IdentityKey {
        z_full_0,
        z1,
        c0,
        z3,
    };
    key_valid(ring, mpk, target_id, &key)?;
    Ok(key)
}

/// Simulate a BFT safety violation (`|C| >= f + 1` equivocating validators) that forces two
/// distinct identities `id_a != id_b` to finalize and release on the **same** pool index `pi`
/// (bypassing honest view-release discipline on the `|C|` equivocating validators while two
/// disjoint honest minorities each sign only one branch).
pub fn simulate_equivocating_fork_on_slot(
    cluster: &mut BftCluster,
    prep_template: &PrepOutput,
    id_a: &[u8],
    id_b: &[u8],
) -> Result<ForkedSlotTranscript, C1Error> {
    let n = cluster.n_parties;
    let t = cluster.threshold;
    // Need `|C| >= 2t - n` equivocating validators so two quorums of size `t` can intersect in `C`.
    // At `(n, t) = (100, 67)`, `2*67 - 100 = 34 = f + 1`!
    let c_equiv = 2 * t - n;
    let h_split = t - c_equiv; // = n - t = 33 honest validators per branch!
    assert!(c_equiv + 2 * h_split <= n);

    // Clone raw perturbation data before installation so the `c_equiv` equivocators can replay `pi`
    // across both branches `a` and `b` while honest branch-A `[c_equiv .. c_equiv + h_split)` and
    // honest branch-B `[c_equiv + h_split .. c_equiv + 2*h_split)` each run strictly once!
    let raw_datas: Vec<_> = prep_template
        .states
        .iter()
        .map(|st| match st {
            PerturbationSlotState::Unused(d) => d.clone(),
            _ => panic!("expected unused prep template"),
        })
        .collect();

    let pi = prep_template.pi;
    let bh_a = keccak(&[b"fork-branch-a", id_a]);
    let bh_b = keccak(&[b"fork-branch-b", id_b]);

    // Branch A quorum: `[0 .. c_equiv)` (equivocators) + `[c_equiv .. c_equiv + h_split)` (honest A)
    for p in 0..n {
        cluster.nodes[p]
            .install_prep_slot(pi, PerturbationSlotState::Unused(raw_datas[p].clone()));
    }
    let quorum_a: Vec<usize> = (0..(c_equiv + h_split)).collect();
    let (cert_a, pres_a) =
        cluster.finalize_identity(C1PreMode::Commit, pi, bh_a, id_a, &quorum_a)?;
    let rels_a = cluster.collect_releases(&cert_a, &quorum_a)?;
    let (_key_a, z0_a) = combine_release_shares(
        &cluster.ring,
        &cluster.mpk,
        n,
        t,
        id_a,
        &cert_a.w_id,
        &rels_a,
        Some((&cluster.vks, &pres_a)),
    )?;
    let (c0_a, _) = decompose_syndrome_target(&cluster.ring, &cluster.mpk, &cert_a.w_id);
    // Recover `z1_a` from `key_a`
    let key_a_z1 = _key_a.z1.clone();

    // Honest validators in `quorum_a` now have `pi` burned/zeroized! Confirm honest refusal on Branch B:
    assert_eq!(
        cluster.nodes[c_equiv].produce_pre_share(&cluster.ring, &cluster.mpk, pi, bh_b, id_b),
        Err(C1Error::SlotAlreadyUsedOrBurned)
    );

    // Equivocating coalition `[0 .. c_equiv)` restores its saved `st_{j, pi}` to sign Branch B
    // alongside disjoint honest minority `[c_equiv + h_split .. c_equiv + 2*h_split)`!
    for p in 0..c_equiv {
        cluster.nodes[p]
            .install_prep_slot(pi, PerturbationSlotState::Unused(raw_datas[p].clone()));
    }
    let mut quorum_b: Vec<usize> = (0..c_equiv).collect();
    quorum_b.extend((c_equiv + h_split)..(c_equiv + 2 * h_split));
    assert_eq!(quorum_b.len(), t);

    let (cert_b, pres_b) =
        cluster.finalize_identity(C1PreMode::Commit, pi, bh_b, id_b, &quorum_b)?;
    let rels_b = cluster.collect_releases(&cert_b, &quorum_b)?;
    let (key_b, z0_b) = combine_release_shares(
        &cluster.ring,
        &cluster.mpk,
        n,
        t,
        id_b,
        &cert_b.w_id,
        &rels_b,
        Some((&cluster.vks, &pres_b)),
    )?;
    let (c0_b, _) = decompose_syndrome_target(&cluster.ring, &cluster.mpk, &cert_b.w_id);

    Ok(ForkedSlotTranscript {
        z0_a,
        z1_a: key_a_z1,
        c0_a,
        z0_b,
        z1_b: key_b.z1.clone(),
        c0_b,
    })
}
