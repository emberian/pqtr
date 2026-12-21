//! Distributed Key Generation (`DKG`) for the Plover trapdoor `(S', S)` with zero-leakage
//! verification shares `vk_i = [S']_i + hat_A [S]_i`, and offline Perturbation Pool Dealing
//! (`Prep`) supporting both `K = 1` (standard C1) and `K = 2` (`C1-Fork2` 2-way fork resilience).

use crate::gauss::{GaussianSampler, ShakeRng};
use crate::pack::{pack_poly_mat, unpack_poly_mat};
use crate::params::{C1Params, RING_DEG};
use crate::ring::{NttMat, NttPoly, Poly, PolyMat, PolyVec, RingCtx};
use crate::shamir::ShamirCtx;
use crate::v3s::{
    SubmersionMatrix, v3s_deal, v3s_verify_opening, v3s_verify_opening_with_matrix,
};
use pqtr_core::{Hash, keccak};
use zeroize::Zeroize;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MasterPubKey {
    pub rho_a: [u8; 32],
    pub rho_t: [u8; 32],
    /// Bit-dropped `hat_B = floor((beta * I_k - (hat_A * S + S')) / 2^nu_b)` (`k x k` over `R`).
    pub hat_b_dropped: PolyMat,
}

impl MasterPubKey {
    pub fn to_bytes(&self, params: C1Params) -> Vec<u8> {
        let mut out = Vec::with_capacity(params.mpk_bytes());
        out.extend_from_slice(&self.rho_a);
        out.extend_from_slice(&self.rho_t);
        pack_poly_mat(
            &self.hat_b_dropped,
            params.q_bits - params.nu_b,
            &mut out,
        );
        debug_assert_eq!(out.len(), params.mpk_bytes());
        out
    }

    pub fn from_bytes(params: C1Params, bytes: &[u8]) -> Option<Self> {
        if bytes.len() != params.mpk_bytes() {
            return None;
        }
        let mut rho_a = [0u8; 32];
        let mut rho_t = [0u8; 32];
        rho_a.copy_from_slice(&bytes[..32]);
        rho_t.copy_from_slice(&bytes[32..64]);
        let upper = ((params.q - 1) >> params.nu_b) + 1;
        let hat_b_dropped = unpack_poly_mat(
            &bytes[64..],
            params.k,
            params.k,
            params.q_bits - params.nu_b,
            upper,
        )?;
        Some(Self {
            rho_a,
            rho_t,
            hat_b_dropped,
        })
    }

    pub fn digest(&self, params: C1Params) -> Hash {
        let raw = self.to_bytes(params);
        keccak(&[b"pqtr/c1/mpk", &raw])
    }

    /// Lift `2^nu_b * hat_B_dropped mod q` into NTT representation.
    pub fn expand_hat_b_lifted_ntt(&self, ring: &RingCtx) -> NttMat {
        let nu = ring.params.nu_b;
        let lifted_entries: Vec<Poly> = self
            .hat_b_dropped
            .entries
            .iter()
            .map(|p| {
                let mut arr = [0u64; RING_DEG];
                for i in 0..RING_DEG {
                    arr[i] = ring.m.bit_lift(p.0[i], nu);
                }
                Poly(arr)
            })
            .collect();
        ring.ntt_mat(&PolyMat {
            rows: ring.params.k,
            cols: ring.params.k,
            entries: lifted_entries,
        })
    }
}

/// Public zero-leakage verification share `vk_i = [S']_i + hat_A * [S]_i in R_q^{k x k}` (stored in NTT form).
#[derive(Clone, Debug)]
pub struct VerificationShare {
    pub party: usize,
    pub vk_ntt: NttMat,
}

/// Validator `i`'s long-lived Shamir share of the Plover trapdoor `([S']_i, [S]_i)`.
#[derive(Clone, Debug)]
pub struct ValidatorSecretKey {
    pub party: usize,
    pub s_prime: PolyMat,
    pub s: PolyMat,
    pub s_prime_ntt: NttMat,
    pub s_ntt: NttMat,
}

impl Zeroize for ValidatorSecretKey {
    fn zeroize(&mut self) {
        self.s_prime.zeroize();
        self.s.zeroize();
        self.s_prime_ntt.zeroize();
        self.s_ntt.zeroize();
    }
}

impl Drop for ValidatorSecretKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PerturbationMode {
    /// Standard C1 (`K = 1` dealt perturbation triple `(p_0, p_1, p_3)` per pool slot `pi`).
    StandardK1,
    /// `C1-Fork2` (`K = 2` independent perturbation triples combined via monomial shift
    /// `[p_pi(id)]_i = [p_{pi,0}]_i + X^{h(id) mod 256} [p_{pi,1}]_i`, defeating 2-way forks).
    ForkResilientK2,
}

#[derive(Clone, Debug)]
pub struct PerturbationTripleShare {
    pub p0: PolyVec,
    pub p1: PolyVec,
    pub p3: PolyVec,
}

impl Zeroize for PerturbationTripleShare {
    fn zeroize(&mut self) {
        self.p0.zeroize();
        self.p1.zeroize();
        self.p3.zeroize();
    }
}

#[derive(Clone, Debug)]
pub struct PerturbationShareData {
    pub mode: PerturbationMode,
    pub base: PerturbationTripleShare,
    pub fork2_extra: Option<PerturbationTripleShare>,
}

impl Zeroize for PerturbationShareData {
    fn zeroize(&mut self) {
        self.base.zeroize();
        if let Some(extra) = &mut self.fork2_extra {
            extra.zeroize();
        }
    }
}

impl Drop for PerturbationShareData {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl PerturbationShareData {
    /// Evaluate `[p_pi(id)]_i` for semantic identity `id`.
    pub fn evaluate_for_id(&self, ring: &RingCtx, id: &[u8]) -> PerturbationTripleShare {
        match (&self.mode, &self.fork2_extra) {
            (PerturbationMode::StandardK1, _) | (_, None) => self.base.clone(),
            (PerturbationMode::ForkResilientK2, Some(extra)) => {
                // Monomial exponent `h(id) mod 256` (`X^a - X^b` invertible over Q[X]/(X^256+1) for `a != b`).
                let digest = keccak(&[b"pqtr/c1/fork2-monomial", id]);
                let shift = (digest[0] as usize) & 255;
                PerturbationTripleShare {
                    p0: ring.vec_add(&self.base.p0, &ring.vec_mul_monomial(&extra.p0, shift)),
                    p1: ring.vec_add(&self.base.p1, &ring.vec_mul_monomial(&extra.p1, shift)),
                    p3: ring.vec_add(&self.base.p3, &ring.vec_mul_monomial(&extra.p3, shift)),
                }
            }
        }
    }
}

/// Strict one-time state machine for validator `i`'s pool index `pi`, enforcing
/// view-release discipline and immediate zeroization upon release or view timeout.
#[derive(Debug)]
pub enum PerturbationSlotState {
    Unused(PerturbationShareData),
    Locked {
        bh: Hash,
        id: Vec<u8>,
        data: PerturbationShareData,
    },
    ConsumedOrBurned,
}

impl PerturbationSlotState {
    pub fn burn_and_zeroize(&mut self) {
        if let Self::Unused(d) | Self::Locked { data: d, .. } = self {
            d.zeroize();
        }
        *self = Self::ConsumedOrBurned;
    }
}

/// Optional Byzantine dealer fault injection for non-vacuous V3S testing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DealerFault {
    /// Multiply dealer's secret by `scale_factor` (e.g. `64`), violating V3S shortness.
    OversizedSecret { dealer: usize, scale_factor: i64 },
    /// Corrupt one recipient's share without updating the Merkle root.
    CorruptRecipientOpening { dealer: usize, victim_party: usize },
}

#[derive(Clone, Debug)]
pub struct DkgConfig {
    pub n_parties: usize,
    pub threshold: usize,
    /// Shamir polynomial degree (`threshold - 1` normally; overridable ONLY for mutation testing).
    pub shamir_degree: usize,
    /// Enforce V3S Euclidean norm bound (`true` normally; `false` ONLY for mutation testing).
    pub enforce_v3s_norm: bool,
    pub faults: Vec<DealerFault>,
}

impl DkgConfig {
    pub fn standard(n_parties: usize, threshold: usize) -> Self {
        Self {
            n_parties,
            threshold,
            shamir_degree: threshold - 1,
            enforce_v3s_norm: true,
            faults: Vec::new(),
        }
    }
}

pub struct DkgOutput {
    pub mpk: MasterPubKey,
    pub vks: Vec<VerificationShare>,
    pub sks: Vec<ValidatorSecretKey>,
    pub accepted_dealers: Vec<usize>,
    pub rejected_dealers: Vec<usize>,
    pub total_deal_bytes: usize,
}

fn flatten_two_mats(a: &PolyMat, b: &PolyMat) -> Vec<u64> {
    let mut out = Vec::with_capacity((a.entries.len() + b.entries.len()) * RING_DEG);
    for p in &a.entries {
        out.extend_from_slice(&p.0);
    }
    for p in &b.entries {
        out.extend_from_slice(&p.0);
    }
    out
}

fn unflatten_two_mats(flat: &[u64], k: usize) -> (PolyMat, PolyMat) {
    let mat_polys = k * k;
    let half = mat_polys * RING_DEG;
    assert_eq!(flat.len(), 2 * half);
    let parse = |slice: &[u64]| -> PolyMat {
        let entries = slice
            .chunks_exact(RING_DEG)
            .map(|c| {
                let mut arr = [0u64; RING_DEG];
                arr.copy_from_slice(c);
                Poly(arr)
            })
            .collect();
        PolyMat {
            rows: k,
            cols: k,
            entries,
        }
    };
    (parse(&flat[..half]), parse(&flat[half..]))
}

/// Full interactive multi-dealer V3S Distributed Key Generation (`num_dealers` dealers,
/// default `n_parties` at `n <= 100`), verifying every V3S shortness proof and Merkle opening.
pub fn run_dkg_v3s(
    ring: &RingCtx,
    cfg: &DkgConfig,
    num_dealers: usize,
    seed: &[u8; 32],
) -> Result<DkgOutput, &'static str> {
    let params = ring.params;
    let k = params.k;
    let n = cfg.n_parties;
    let shamir = ShamirCtx::new(params, n, cfg.threshold);

    let rho_a = keccak(&[b"pqtr/c1/dkg-rho-a", seed]);
    let rho_t = keccak(&[b"pqtr/c1/dkg-rho-t", seed]);
    let hat_a = ring.expand_hat_a(&rho_a);

    let s_sampler = GaussianSampler::new(params.sigma_s_deal);
    let flat_dim = 2 * k * k * RING_DEG;

    let mut agg_shares = vec![vec![0u64; flat_dim]; n];
    let mut accepted_dealers = Vec::new();
    let mut rejected_dealers = Vec::new();
    let mut total_deal_bytes = 0usize;

    for dealer in 0..num_dealers {
        let d_bytes = (dealer as u32).to_le_bytes();
        let mut rng = ShakeRng::from_parts(&[b"pqtr/c1/dkg-dealer", seed, &d_bytes]);
        let mut s_prime_j = s_sampler.sample_mat(ring.m, k, k, &mut rng);
        let mut s_j = s_sampler.sample_mat(ring.m, k, k, &mut rng);

        // Apply any configured dealer fault
        for fault in &cfg.faults {
            if let DealerFault::OversizedSecret {
                dealer: fd,
                scale_factor,
            } = *fault
                && fd == dealer
            {
                let sf = ring.m.from_centered(scale_factor);
                for p in s_prime_j.entries.iter_mut().chain(s_j.entries.iter_mut()) {
                    for c in &mut p.0 {
                        *c = ring.m.mul(*c, sf);
                    }
                }
            }
        }

        let flat_secret = flatten_two_mats(&s_prime_j, &s_j);
        let (proof, mut openings) = v3s_deal(
            params,
            &shamir,
            b"dkg-trapdoor",
            dealer,
            &flat_secret,
            params.sigma_s_deal,
            cfg.shamir_degree,
            &mut rng,
        );

        for fault in &cfg.faults {
            if let DealerFault::CorruptRecipientOpening {
                dealer: fd,
                victim_party,
            } = *fault
                && fd == dealer
                && victim_party < n
            {
                openings[victim_party].x_share[0] =
                    ring.m.add(openings[victim_party].x_share[0], 1);
            }
        }

        // Accounting: broadcast V3S proof (root + z_proj + z_poly_high) + n point-to-point share openings
        let per_opening_bytes = ((flat_dim + params.v3s_projections) * (params.q_bits as usize))
            .div_ceil(8)
            + openings[0].merkle_path.siblings.len() * 32;
        let z_poly_bytes =
            (params.v3s_projections * cfg.shamir_degree * (params.q_bits as usize)).div_ceil(8);
        total_deal_bytes +=
            32 + params.v3s_projections * 16 + z_poly_bytes + n * per_opening_bytes;

        // Every validator verifies its V3S opening; any valid complaint disqualifies the dealer
        let sub_mat = SubmersionMatrix::expand(
            b"dkg-trapdoor",
            proof.dealer,
            &proof.share_root,
            params.v3s_projections,
            flat_dim,
        );
        let dealer_ok = (0..n).all(|p| {
            v3s_verify_opening_with_matrix(
                params,
                &shamir,
                &sub_mat,
                flat_dim,
                params.sigma_s_deal,
                &proof,
                &openings[p],
                cfg.enforce_v3s_norm,
            )
            .is_ok()
        });

        if dealer_ok {
            accepted_dealers.push(dealer);
            for p in 0..n {
                for (dst, &src) in agg_shares[p].iter_mut().zip(&openings[p].x_share) {
                    *dst = ring.m.add(*dst, src);
                }
            }
        } else {
            rejected_dealers.push(dealer);
        }
    }

    if accepted_dealers.is_empty() {
        return Err("all DKG dealers disqualified");
    }

    finalize_dkg_from_agg_shares(
        ring,
        &shamir,
        rho_a,
        rho_t,
        &hat_a,
        &agg_shares,
        accepted_dealers,
        rejected_dealers,
        total_deal_bytes,
    )
}

/// Fast aggregate FFT DKG with the exact same joint distribution as summing `num_dealers`
/// honest Gaussian dealers (plus executing 1 real V3S dealer proof + verification to measure
/// exact per-validator V3S overhead at `n = 2000`).
pub fn run_dkg_fast_honest(
    ring: &RingCtx,
    n_parties: usize,
    threshold: usize,
    num_dealers: usize,
    seed: &[u8; 32],
) -> Result<(DkgOutput, f64), &'static str> {
    let params = ring.params;
    let k = params.k;
    let shamir = ShamirCtx::new(params, n_parties, threshold);
    let rho_a = keccak(&[b"pqtr/c1/dkg-rho-a", seed]);
    let rho_t = keccak(&[b"pqtr/c1/dkg-rho-t", seed]);
    let hat_a = ring.expand_hat_a(&rho_a);

    let flat_dim = 2 * k * k * RING_DEG;
    let s_agg_sampler = GaussianSampler::new((num_dealers as f64).sqrt() * params.sigma_s_deal);
    let mut rng = ShakeRng::from_parts(&[b"pqtr/c1/dkg-fast", seed]);

    // Measure one real single-dealer V3S proof + verification at this `n_parties`
    let t0 = std::time::Instant::now();
    let single_sampler = GaussianSampler::new(params.sigma_s_deal);
    let sp0 = single_sampler.sample_mat(ring.m, k, k, &mut rng);
    let s0 = single_sampler.sample_mat(ring.m, k, k, &mut rng);
    let flat0 = flatten_two_mats(&sp0, &s0);
    let (proof0, openings0) = v3s_deal(
        params,
        &shamir,
        b"dkg-trapdoor",
        0,
        &flat0,
        params.sigma_s_deal,
        threshold - 1,
        &mut rng,
    );
    v3s_verify_opening(
        params,
        &shamir,
        b"dkg-trapdoor",
        flat_dim,
        params.sigma_s_deal,
        &proof0,
        &openings0[0],
        true,
    )
    .map_err(|_| "single V3S self-check failed")?;
    let single_dealer_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let s_prime_sum = s_agg_sampler.sample_mat(ring.m, k, k, &mut rng);
    let s_sum = s_agg_sampler.sample_mat(ring.m, k, k, &mut rng);
    let flat_sum = flatten_two_mats(&s_prime_sum, &s_sum);
    let agg_shares = shamir.share_scalars(&flat_sum, &mut rng);

    let per_opening_bytes = ((flat_dim + params.v3s_projections) * (params.q_bits as usize))
        .div_ceil(8)
        + openings0[0].merkle_path.siblings.len() * 32;
    let z_poly_bytes =
        (params.v3s_projections * (threshold - 1) * (params.q_bits as usize)).div_ceil(8);
    let total_deal_bytes = num_dealers
        * (32 + params.v3s_projections * 16 + z_poly_bytes + n_parties * per_opening_bytes);

    let out = finalize_dkg_from_agg_shares(
        ring,
        &shamir,
        rho_a,
        rho_t,
        &hat_a,
        &agg_shares,
        (0..num_dealers).collect(),
        Vec::new(),
        total_deal_bytes,
    )?;
    Ok((out, single_dealer_ms))
}

#[allow(clippy::too_many_arguments)]
fn finalize_dkg_from_agg_shares(
    ring: &RingCtx,
    shamir: &ShamirCtx,
    rho_a: [u8; 32],
    rho_t: [u8; 32],
    hat_a: &NttMat,
    agg_shares: &[Vec<u64>],
    accepted_dealers: Vec<usize>,
    rejected_dealers: Vec<usize>,
    mut total_deal_bytes: usize,
) -> Result<DkgOutput, &'static str> {
    let params = ring.params;
    let k = params.k;
    let n = shamir.n_parties;
    let t = shamir.threshold;

    let mut sks = Vec::with_capacity(n);
    let mut vks = Vec::with_capacity(n);
    let mut vk_flat_shares = Vec::with_capacity(n);

    for (p, flat) in agg_shares.iter().enumerate() {
        let (s_prime, s) = unflatten_two_mats(flat, k);
        let s_prime_ntt = ring.ntt_mat(&s_prime);
        let s_ntt = ring.ntt_mat(&s);
        // vk_i = [S']_i + hat_A * [S]_i (in NTT domain)
        let a_s = ring.ntt_mat_mul(hat_a, &s_ntt);
        let vk_entries: Vec<NttPoly> = s_prime_ntt
            .entries
            .iter()
            .zip(&a_s.entries)
            .map(|(sp, as_p)| ring.ntt_add(sp, as_p))
            .collect();
        let mut flat_vk = Vec::with_capacity(k * k * RING_DEG);
        for np in &vk_entries {
            flat_vk.extend_from_slice(&np.0);
        }
        vk_flat_shares.push(flat_vk);
        vks.push(VerificationShare {
            party: p,
            vk_ntt: NttMat {
                rows: k,
                cols: k,
                entries: vk_entries,
            },
        });
        sks.push(ValidatorSecretKey {
            party: p,
            s_prime,
            s,
            s_prime_ntt,
            s_ntt,
        });
    }

    // Broadcast traffic for `vk_i` shares
    total_deal_bytes += n * (k * k * RING_DEG * (params.q_bits as usize)).div_ceil(8);

    // Reconstruct `P_B(0) = hat_A * S + S'` (in NTT domain) from first `t` verification shares
    let parties_t: Vec<usize> = (0..t).collect();
    let vk_refs: Vec<&[u64]> = vk_flat_shares[..t].iter().map(|v| v.as_slice()).collect();
    let pb0_ntt_flat = shamir
        .interpolate_subset_at_zero(&parties_t, &vk_refs)
        .map_err(|_| "failed to interpolate P_B(0)")?;

    let pb0_ntt = NttMat {
        rows: k,
        cols: k,
        entries: pb0_ntt_flat
            .chunks_exact(RING_DEG)
            .map(|c| {
                let mut arr = [0u64; RING_DEG];
                arr.copy_from_slice(c);
                NttPoly(arr)
            })
            .collect(),
    };
    let pb0_coeff = ring.inv_ntt_mat(&pb0_ntt);

    // Compute `hat_B_full = beta * I_k - P_B(0) mod q`, then drop `nu_b` low bits
    let beta_mod_q = ring.m.reduce_u64(params.beta());
    let mut hat_b_dropped_entries = Vec::with_capacity(k * k);
    for r in 0..k {
        for c in 0..k {
            let src = &pb0_coeff.entries[r * k + c].0;
            let mut arr = [0u64; RING_DEG];
            for l in 0..RING_DEG {
                let base = if r == c && l == 0 { beta_mod_q } else { 0 };
                let full = ring.m.sub(base, src[l]);
                arr[l] = ring.m.bit_drop(full, params.nu_b);
            }
            hat_b_dropped_entries.push(Poly(arr));
        }
    }

    let mpk = MasterPubKey {
        rho_a,
        rho_t,
        hat_b_dropped: PolyMat {
            rows: k,
            cols: k,
            entries: hat_b_dropped_entries,
        },
    };

    Ok(DkgOutput {
        mpk,
        vks,
        sks,
        accepted_dealers,
        rejected_dealers,
        total_deal_bytes,
    })
}

pub struct PrepOutput {
    pub pi: u64,
    pub mode: PerturbationMode,
    pub states: Vec<PerturbationSlotState>,
    pub accepted_dealers: Vec<usize>,
    pub rejected_dealers: Vec<usize>,
    pub total_prep_bytes: usize,
}

type CommitteePrepResult = Result<
    (Vec<PerturbationTripleShare>, Vec<usize>, Vec<usize>, usize),
    &'static str,
>;

fn deal_one_perturbation_committee_v3s(
    ring: &RingCtx,
    cfg: &DkgConfig,
    shamir: &ShamirCtx,
    num_dealers: usize,
    domain: &[u8],
    seed: &[u8; 32],
) -> CommitteePrepResult {
    let params = ring.params;
    let k = params.k;
    let n = cfg.n_parties;
    let vec_dim = k * RING_DEG;

    let p_sampler = GaussianSampler::new(params.sigma_p_deal);
    let p_prime_sampler = GaussianSampler::new(params.sigma_p_prime_deal);

    let mut agg_p01 = vec![vec![0u64; 2 * vec_dim]; n];
    let mut agg_p3 = vec![vec![0u64; vec_dim]; n];
    let mut accepted = Vec::new();
    let mut rejected = Vec::new();
    let mut total_bytes = 0usize;

    for dealer in 0..num_dealers {
        let d_bytes = (dealer as u32).to_le_bytes();
        let mut rng = ShakeRng::from_parts(&[b"pqtr/c1/prep-dealer", domain, seed, &d_bytes]);
        let mut p0_j = p_sampler.sample_vec(ring.m, k, &mut rng);
        let mut p1_j = p_sampler.sample_vec(ring.m, k, &mut rng);
        let mut p3_j = p_prime_sampler.sample_vec(ring.m, k, &mut rng);

        for fault in &cfg.faults {
            if let DealerFault::OversizedSecret {
                dealer: fd,
                scale_factor,
            } = *fault
                && fd == dealer
            {
                let sf = ring.m.from_centered(scale_factor);
                for p in p0_j
                    .0
                    .iter_mut()
                    .chain(p1_j.0.iter_mut())
                    .chain(p3_j.0.iter_mut())
                {
                    for c in &mut p.0 {
                        *c = ring.m.mul(*c, sf);
                    }
                }
            }
        }

        // Separate V3S proofs for `(p_0, p_1)` (width `sigma_p_deal`) and `p_3` (width `sigma_p_prime_deal`)
        // so `p_3`'s tighter width is enforced directly!
        let mut flat_01 = Vec::with_capacity(2 * vec_dim);
        for p in p0_j.0.iter().chain(p1_j.0.iter()) {
            flat_01.extend_from_slice(&p.0);
        }
        let mut flat_3 = Vec::with_capacity(vec_dim);
        for p in &p3_j.0 {
            flat_3.extend_from_slice(&p.0);
        }

        let (proof_01, mut open_01) = v3s_deal(
            params,
            shamir,
            b"prep-p01",
            dealer,
            &flat_01,
            params.sigma_p_deal,
            cfg.shamir_degree,
            &mut rng,
        );
        let (proof_3, open_3) = v3s_deal(
            params,
            shamir,
            b"prep-p3",
            dealer,
            &flat_3,
            params.sigma_p_prime_deal,
            cfg.shamir_degree,
            &mut rng,
        );

        for fault in &cfg.faults {
            if let DealerFault::CorruptRecipientOpening {
                dealer: fd,
                victim_party,
            } = *fault
                && fd == dealer
                && victim_party < n
            {
                open_01[victim_party].x_share[0] =
                    ring.m.add(open_01[victim_party].x_share[0], 1);
            }
        }

        let bytes_01 = ((2 * vec_dim + params.v3s_projections) * (params.q_bits as usize))
            .div_ceil(8)
            + open_01[0].merkle_path.siblings.len() * 32;
        let bytes_3 = ((vec_dim + params.v3s_projections) * (params.q_bits as usize)).div_ceil(8)
            + open_3[0].merkle_path.siblings.len() * 32;
        let z_poly_bytes =
            (params.v3s_projections * cfg.shamir_degree * (params.q_bits as usize)).div_ceil(8);
        total_bytes +=
            2 * (32 + params.v3s_projections * 16 + z_poly_bytes) + n * (bytes_01 + bytes_3);

        let sub_01 = SubmersionMatrix::expand(
            b"prep-p01",
            proof_01.dealer,
            &proof_01.share_root,
            params.v3s_projections,
            2 * vec_dim,
        );
        let sub_3 = SubmersionMatrix::expand(
            b"prep-p3",
            proof_3.dealer,
            &proof_3.share_root,
            params.v3s_projections,
            vec_dim,
        );
        let ok = (0..n).all(|p| {
            v3s_verify_opening_with_matrix(
                params,
                shamir,
                &sub_01,
                2 * vec_dim,
                params.sigma_p_deal,
                &proof_01,
                &open_01[p],
                cfg.enforce_v3s_norm,
            )
            .is_ok()
                && v3s_verify_opening_with_matrix(
                    params,
                    shamir,
                    &sub_3,
                    vec_dim,
                    params.sigma_p_prime_deal,
                    &proof_3,
                    &open_3[p],
                    cfg.enforce_v3s_norm,
                )
                .is_ok()
        });

        if ok {
            accepted.push(dealer);
            for p in 0..n {
                for (dst, &src) in agg_p01[p].iter_mut().zip(&open_01[p].x_share) {
                    *dst = ring.m.add(*dst, src);
                }
                for (dst, &src) in agg_p3[p].iter_mut().zip(&open_3[p].x_share) {
                    *dst = ring.m.add(*dst, src);
                }
            }
        } else {
            rejected.push(dealer);
        }
    }

    if accepted.is_empty() {
        return Err("all Prep dealers disqualified");
    }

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

    let triples = (0..n)
        .map(|p| PerturbationTripleShare {
            p0: parse_vec(&agg_p01[p][..vec_dim]),
            p1: parse_vec(&agg_p01[p][vec_dim..]),
            p3: parse_vec(&agg_p3[p]),
        })
        .collect();
    Ok((triples, accepted, rejected, total_bytes))
}

/// Full interactive multi-dealer V3S Perturbation Pool Dealing (`num_dealers >= f + 1`)
/// for pool index `pi`.
pub fn run_prep_v3s(
    ring: &RingCtx,
    cfg: &DkgConfig,
    pi: u64,
    num_dealers: usize,
    mode: PerturbationMode,
    seed: &[u8; 32],
) -> Result<PrepOutput, &'static str> {
    let shamir = ShamirCtx::new(ring.params, cfg.n_parties, cfg.threshold);
    let pi_bytes = pi.to_le_bytes();
    let seed0 = keccak(&[b"pqtr/c1/prep-k0", seed, &pi_bytes]);
    let (base_triples, accepted_dealers, rejected_dealers, mut total_prep_bytes) =
        deal_one_perturbation_committee_v3s(
            ring,
            cfg,
            &shamir,
            num_dealers,
            b"slot-k0",
            &seed0,
        )?;

    let extra_triples = match mode {
        PerturbationMode::StandardK1 => None,
        PerturbationMode::ForkResilientK2 => {
            let seed1 = keccak(&[b"pqtr/c1/prep-k1", seed, &pi_bytes]);
            let (t1, _, _, b1) = deal_one_perturbation_committee_v3s(
                ring,
                cfg,
                &shamir,
                num_dealers,
                b"slot-k1",
                &seed1,
            )?;
            total_prep_bytes += b1;
            Some(t1)
        }
    };

    let states = base_triples
        .into_iter()
        .enumerate()
        .map(|(idx, base)| {
            let fork2_extra = extra_triples.as_ref().map(|v| v[idx].clone());
            PerturbationSlotState::Unused(PerturbationShareData {
                mode,
                base,
                fork2_extra,
            })
        })
        .collect();

    Ok(PrepOutput {
        pi,
        mode,
        states,
        accepted_dealers,
        rejected_dealers,
        total_prep_bytes,
    })
}

/// Fast aggregate FFT `Prep` with the exact same joint distribution as summing `num_dealers`
/// honest Gaussian dealers (plus executing 1 real V3S dealer proof + verification to measure
/// exact per-validator V3S `Prep` overhead at `n = 2000`).
pub fn run_prep_fast_honest(
    ring: &RingCtx,
    n_parties: usize,
    threshold: usize,
    pi: u64,
    num_dealers: usize,
    mode: PerturbationMode,
    seed: &[u8; 32],
) -> Result<(PrepOutput, f64), &'static str> {
    let params = ring.params;
    let k = params.k;
    let vec_dim = k * RING_DEG;
    let shamir = ShamirCtx::new(params, n_parties, threshold);
    let pi_bytes = pi.to_le_bytes();
    let mut rng = ShakeRng::from_parts(&[b"pqtr/c1/prep-fast", seed, &pi_bytes]);

    // Measure 1 real V3S Prep dealer at this `n_parties`
    let t0 = std::time::Instant::now();
    let p_single = GaussianSampler::new(params.sigma_p_deal);
    let pp_single = GaussianSampler::new(params.sigma_p_prime_deal);
    let p0s = p_single.sample_vec(ring.m, k, &mut rng);
    let p1s = p_single.sample_vec(ring.m, k, &mut rng);
    let p3s = pp_single.sample_vec(ring.m, k, &mut rng);
    let mut f01 = Vec::with_capacity(2 * vec_dim);
    for p in p0s.0.iter().chain(p1s.0.iter()) {
        f01.extend_from_slice(&p.0);
    }
    let mut f3 = Vec::with_capacity(vec_dim);
    for p in &p3s.0 {
        f3.extend_from_slice(&p.0);
    }
    let (pr01, op01) = v3s_deal(
        params,
        &shamir,
        b"prep-p01",
        0,
        &f01,
        params.sigma_p_deal,
        threshold - 1,
        &mut rng,
    );
    let (pr3, op3) = v3s_deal(
        params,
        &shamir,
        b"prep-p3",
        0,
        &f3,
        params.sigma_p_prime_deal,
        threshold - 1,
        &mut rng,
    );
    v3s_verify_opening(
        params,
        &shamir,
        b"prep-p01",
        2 * vec_dim,
        params.sigma_p_deal,
        &pr01,
        &op01[0],
        true,
    )
    .map_err(|_| "prep V3S self-check failed")?;
    v3s_verify_opening(
        params,
        &shamir,
        b"prep-p3",
        vec_dim,
        params.sigma_p_prime_deal,
        &pr3,
        &op3[0],
        true,
    )
    .map_err(|_| "prep V3S self-check failed")?;
    let single_dealer_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let p_agg = GaussianSampler::new((num_dealers as f64).sqrt() * params.sigma_p_deal);
    let pp_agg = GaussianSampler::new((num_dealers as f64).sqrt() * params.sigma_p_prime_deal);

    let deal_agg_triple = |rng: &mut ShakeRng| -> Vec<PerturbationTripleShare> {
        let p0 = p_agg.sample_vec(ring.m, k, rng);
        let p1 = p_agg.sample_vec(ring.m, k, rng);
        let p3 = pp_agg.sample_vec(ring.m, k, rng);
        let mut flat = Vec::with_capacity(3 * vec_dim);
        for p in p0.0.iter().chain(p1.0.iter()).chain(p3.0.iter()) {
            flat.extend_from_slice(&p.0);
        }
        let shares = shamir.share_scalars(&flat, rng);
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
        shares
            .into_iter()
            .map(|sh| PerturbationTripleShare {
                p0: parse_vec(&sh[..vec_dim]),
                p1: parse_vec(&sh[vec_dim..2 * vec_dim]),
                p3: parse_vec(&sh[2 * vec_dim..]),
            })
            .collect()
    };

    let base_triples = deal_agg_triple(&mut rng);
    let extra_triples = match mode {
        PerturbationMode::StandardK1 => None,
        PerturbationMode::ForkResilientK2 => Some(deal_agg_triple(&mut rng)),
    };

    let mult = if mode == PerturbationMode::ForkResilientK2 {
        2
    } else {
        1
    };
    let bytes_01 = ((2 * vec_dim + params.v3s_projections) * (params.q_bits as usize)).div_ceil(8)
        + op01[0].merkle_path.siblings.len() * 32;
    let bytes_3 = ((vec_dim + params.v3s_projections) * (params.q_bits as usize)).div_ceil(8)
        + op3[0].merkle_path.siblings.len() * 32;
    let z_poly_bytes =
        (params.v3s_projections * (threshold - 1) * (params.q_bits as usize)).div_ceil(8);
    let total_prep_bytes = mult
        * num_dealers
        * (2 * (32 + params.v3s_projections * 16 + z_poly_bytes) + n_parties * (bytes_01 + bytes_3));

    let states = base_triples
        .into_iter()
        .enumerate()
        .map(|(idx, base)| PerturbationSlotState::Unused(PerturbationShareData {
            mode,
            base,
            fork2_extra: extra_triples.as_ref().map(|v| v[idx].clone()),
        }))
        .collect();

    Ok((
        PrepOutput {
            pi,
            mode,
            states,
            accepted_dealers: (0..num_dealers).collect(),
            rejected_dealers: Vec::new(),
            total_prep_bytes,
        },
        single_dealer_ms,
    ))
}
