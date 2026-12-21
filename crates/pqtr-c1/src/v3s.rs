//! Verifiable short secret sharing (ENP24, ePrint 2024/959, Alg. 1-2) with 384 ternary
//! projections and a Fiat-Shamir challenge bound to the session (spec §4 step 2, §5 step 2).
//!
//! A dealer shares `x` (short) and a blinding vector `y`, commits to every party's pair of shares
//! in a Merkle tree, derives `R = H_R(domain, chain, epoch, pool, block, dealer, root)` and
//! publishes the polynomial `v(X) = R x(X) + y(X)` of degree `<= degree`. A party accepts its
//! share when its leaf is in the tree, `R [x]_i + [y]_i = v(alpha_i)`, and `||v(0)||_2 <= B'`.
//!
//! The challenge is drawn from the hash only after the root commits to every share.

use crate::field::ModCtx;
use crate::gauss::{GaussianSampler, ShakeRng};
use crate::shamir::ShamirCtx;
use pqtr_core::{
    Hash, keccak,
    merkle::{Path as MerklePath, Tree as MerkleTree},
};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SessionKind {
    Dkg,
    Prep,
}

/// What a dealing session is for. The V3S challenge, the leaf hashes and the envelope keys are
/// all bound to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SessionId {
    pub kind: SessionKind,
    pub chain: u64,
    pub epoch: u64,
    /// Pool index for `Prep`; 0 for the DKG.
    pub pool: u64,
}

impl SessionId {
    pub fn domain(&self) -> &'static [u8] {
        match self.kind {
            SessionKind::Dkg => b"c1v2/dkg",
            SessionKind::Prep => b"c1v2/prep",
        }
    }

    pub fn bytes(&self) -> [u8; 25] {
        let mut out = [0u8; 25];
        out[0] = match self.kind {
            SessionKind::Dkg => 1,
            SessionKind::Prep => 2,
        };
        out[1..9].copy_from_slice(&self.chain.to_le_bytes());
        out[9..17].copy_from_slice(&self.epoch.to_le_bytes());
        out[17..25].copy_from_slice(&self.pool.to_le_bytes());
        out
    }
}

/// Bound `B_R` on `s_1(R^T R)` for a `rows x dim` challenge with entries 0 (prob. 1/2) and
/// ±1 (prob. 1/4 each): `((sqrt(dim) + sqrt(rows) + 13.32)^2) / 2`. The entries have variance
/// 1/2 and 13.32 = sqrt(2 ln 2^128) is the Gaussian-matrix tail term. [INFERRED; checked
/// empirically by `c1v2_v3s_spectral_bound`.]
pub fn b_r(rows: usize, dim: usize) -> f64 {
    let s = (dim as f64).sqrt() + (rows as f64).sqrt() + 13.32;
    0.5 * s * s
}

/// Blinding width `sigma_y = 2 sqrt(B_R) sigma_deal` (params.md §1 item 5), which leaves the
/// secret a Gaussian of width `sigma_deal / sqrt(2.5)` given the proof.
pub fn sigma_y(rows: usize, dim: usize, sigma_deal: f64) -> f64 {
    2.0 * b_r(rows, dim).sqrt() * sigma_deal
}

/// Acceptance bound `B'` on `||v(0)||_2`: 1.6 times the honest root-mean-square norm
/// `sqrt(rows (dim/2 + 4 B_R)) sigma_deal`.
pub fn norm_bound(rows: usize, dim: usize, sigma_deal: f64) -> f64 {
    1.6 * ((rows as f64) * (0.5 * dim as f64 + 4.0 * b_r(rows, dim))).sqrt() * sigma_deal
}

/// `log2` of the chi-square distribution function with `k` degrees of freedom at `x`, for `x`
/// below the mean (series of the lower incomplete gamma function).
fn log2_chi2_cdf(k: usize, x: f64) -> f64 {
    let a = k as f64 / 2.0;
    let z = x / 2.0;
    let (mut term, mut sum) = (1.0f64, 1.0f64);
    for n in 1..10_000 {
        term *= z / (a + n as f64);
        sum += term;
        if term < 1e-18 * sum {
            break;
        }
    }
    // ln Gamma(a + 1) by Stirling's series; a >= 32 here.
    let b = a + 1.0;
    let ln_gamma = (b - 0.5) * b.ln() - b + 0.5 * (2.0 * std::f64::consts::PI).ln() + 1.0 / (12.0 * b)
        - 1.0 / (360.0 * b * b * b);
    (-z + a * z.ln() - ln_gamma + sum.ln()) / std::f64::consts::LN_2
}

/// The slack the V3S check proves: every accepted dealing has
/// `||x||_2 < proven_slack * sigma_deal * sqrt(dim)`, except with probability `2^-lambda` per
/// challenge.
///
/// From the projection lemma in the form of 2026/1920 Lemma 4.1: if `||x|| >= B` then
/// `||R x + y mod q|| >= sqrt(2 alpha) B / 2` except with probability `2^-lambda`, where
/// `2 alpha` is the `2^-(2 lambda + 1)` quantile of the chi-square distribution with `rows`
/// degrees of freedom (the lemma's heuristic model of `||R' x||^2`). The lemma also needs
/// `B <= q / (4 sqrt(alpha beta dim))`, which the mask dealings do not meet modulo `q`
/// (IMPLEMENTATION_NOTES §2.1).
pub fn proven_slack(rows: usize, dim: usize, lambda: u32) -> f64 {
    let target = -((2 * lambda + 1) as f64);
    let (mut lo, mut hi) = (1e-6f64, rows as f64);
    for _ in 0..200 {
        let mid = 0.5 * (lo + hi);
        if log2_chi2_cdf(rows, mid) < target {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    let two_alpha = lo;
    // B' in units of sigma_deal, over the honest norm sqrt(dim) in the same units.
    2.0 * norm_bound(rows, dim, 1.0) / two_alpha.sqrt() / (dim as f64).sqrt()
}

/// The ternary challenge matrix, one `i8` per entry, row-major.
pub struct Challenge {
    pub rows: usize,
    pub dim: usize,
    mat: Vec<i8>,
}

/// Everything the challenge hash absorbs. Changing any field changes the matrix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChallengeInput<'a> {
    pub session: &'a SessionId,
    /// Index of the V3S instance inside the dealing (0 for `(p0, p1)` or `(s', s)`, 1 for `p3`).
    pub block: u8,
    pub dealer: usize,
    pub root: &'a Hash,
    pub rows: usize,
    pub dim: usize,
}

impl ChallengeInput<'_> {
    fn digest(&self) -> Hash {
        let rows = (self.rows as u32).to_le_bytes();
        let dim = (self.dim as u32).to_le_bytes();
        let dealer = (self.dealer as u32).to_le_bytes();
        keccak(&[
            b"c1v2/H_R",
            self.session.domain(),
            &self.session.bytes(),
            &[self.block],
            &dealer,
            &rows,
            &dim,
            self.root,
        ])
    }
}

type ChallengeCache = Mutex<(HashMap<Hash, Arc<Challenge>>, Vec<Hash>, usize)>;
static CACHE: OnceLock<ChallengeCache> = OnceLock::new();
/// Bytes of expanded matrices kept by the process-wide memo of [`Challenge::derive`].
const CACHE_BYTES: usize = 1 << 30;

impl Challenge {
    /// `H_R` expanded with SHAKE256: two bits per entry, `00 -> +1`, `01 -> -1`, `1x -> 0`.
    /// The result is memoised process-wide; it is a pure function of the input.
    pub fn derive(input: &ChallengeInput) -> Arc<Self> {
        let key = input.digest();
        let cache = CACHE.get_or_init(|| Mutex::new((HashMap::new(), Vec::new(), 0)));
        if let Some(hit) = cache.lock().unwrap().0.get(&key) {
            return hit.clone();
        }
        let (rows, dim) = (input.rows, input.dim);
        let mut rng = ShakeRng::from_parts(&[b"c1v2/H_R/expand", &key]);
        let mut mat = vec![0i8; rows * dim];
        let mut buf = vec![0u8; dim.div_ceil(4)];
        for row in mat.chunks_exact_mut(dim) {
            rng.fill_bytes(&mut buf);
            for (c, slot) in row.iter_mut().enumerate() {
                let bits = (buf[c >> 2] >> ((c & 3) * 2)) & 3;
                *slot = match bits {
                    0 => 1,
                    1 => -1,
                    _ => 0,
                };
            }
        }
        let out = Arc::new(Self { rows, dim, mat });
        let mut guard = cache.lock().unwrap();
        let size = rows * dim;
        while guard.2 + size > CACHE_BYTES && !guard.1.is_empty() {
            let old = guard.1.remove(0);
            if let Some(evicted) = guard.0.remove(&old) {
                guard.2 -= evicted.rows * evicted.dim;
            }
        }
        guard.0.insert(key, out.clone());
        guard.1.push(key);
        guard.2 += size;
        out
    }

    pub fn row(&self, j: usize) -> &[i8] {
        &self.mat[j * self.dim..(j + 1) * self.dim]
    }

    /// `R x mod q`.
    pub fn apply_mod_q(&self, m: ModCtx, x: &[u64]) -> Vec<u64> {
        assert_eq!(x.len(), self.dim);
        assert!(self.dim <= 16_384);
        // Four 16-bit limbs; a signed sum of `dim` limbs fits in `i32`.
        let mut limbs = [
            vec![0i32; self.dim],
            vec![0i32; self.dim],
            vec![0i32; self.dim],
            vec![0i32; self.dim],
        ];
        for (c, &v) in x.iter().enumerate() {
            limbs[0][c] = (v & 0xffff) as i32;
            limbs[1][c] = ((v >> 16) & 0xffff) as i32;
            limbs[2][c] = ((v >> 32) & 0xffff) as i32;
            limbs[3][c] = ((v >> 48) & 0xffff) as i32;
        }
        let mut out = Vec::with_capacity(self.rows);
        for row in self.mat.chunks_exact(self.dim) {
            let mut total = 0i128;
            for (k, limb) in limbs.iter().enumerate() {
                let mut acc = 0i32;
                for (&r, &l) in row.iter().zip(limb.iter()) {
                    acc += (r as i32) * l;
                }
                total += (acc as i128) << (16 * k);
            }
            out.push(if total >= 0 {
                m.reduce_u128(total as u128)
            } else {
                m.neg(m.reduce_u128((-total) as u128))
            });
        }
        out
    }

    /// Largest singular value squared of `R`, by power iteration on `R^T R`.
    pub fn spectral_norm_sq(&self, iters: usize) -> f64 {
        let mut v: Vec<f64> = (0..self.dim).map(|i| 1.0 + ((i * 37) % 11) as f64 * 0.1).collect();
        let mut lambda = 0.0;
        for _ in 0..iters {
            let mut u = vec![0.0f64; self.rows];
            for (j, row) in self.mat.chunks_exact(self.dim).enumerate() {
                u[j] = row.iter().zip(&v).map(|(&r, &x)| r as f64 * x).sum();
            }
            let mut w = vec![0.0f64; self.dim];
            for (j, row) in self.mat.chunks_exact(self.dim).enumerate() {
                for (c, &r) in row.iter().enumerate() {
                    w[c] += r as f64 * u[j];
                }
            }
            let norm = w.iter().map(|x| x * x).sum::<f64>().sqrt();
            let vnorm = v.iter().map(|x| x * x).sum::<f64>().sqrt();
            lambda = norm / vnorm;
            for (x, y) in v.iter_mut().zip(&w) {
                *x = y / norm;
            }
        }
        lambda
    }
}

/// Static description of one V3S instance.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct V3sSpec {
    pub rows: usize,
    pub dim: usize,
    pub sigma_deal: f64,
    pub degree: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct V3sProof {
    pub root: Hash,
    /// `v_coeffs[m * rows + j]` is the coefficient of `X^m` in the `j`-th projection polynomial.
    pub v_coeffs: Vec<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct V3sOpening {
    pub x_share: Vec<u64>,
    pub y_share: Vec<u64>,
    pub salt: [u8; 32],
    pub path: MerklePath,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum V3sError {
    Malformed,
    NormBoundExceeded,
    InvalidMerkleOpening,
    ProjectionMismatch,
}

fn leaf_hash(
    session: &SessionId,
    block: u8,
    dealer: usize,
    party: usize,
    salt: &[u8; 32],
    x_share: &[u64],
    y_share: &[u64],
) -> Hash {
    let mut payload = Vec::with_capacity(8 * (x_share.len() + y_share.len()));
    for &v in x_share.iter().chain(y_share) {
        payload.extend_from_slice(&v.to_le_bytes());
    }
    keccak(&[
        b"c1v2/v3s-leaf",
        &session.bytes(),
        &[block],
        &(dealer as u32).to_le_bytes(),
        &(party as u32).to_le_bytes(),
        salt,
        &(x_share.len() as u32).to_le_bytes(),
        &payload,
    ])
}

/// Share `secret` (mod `q`, short) among all parties. `y` is sampled here.
pub fn deal(
    spec: &V3sSpec,
    shamir: &ShamirCtx,
    session: &SessionId,
    block: u8,
    dealer: usize,
    secret: &[u64],
    rng: &mut ShakeRng,
) -> (V3sProof, Vec<V3sOpening>) {
    assert_eq!(secret.len(), spec.dim);
    let m = shamir.m;
    let y_sampler = GaussianSampler::new(sigma_y(spec.rows, spec.dim, spec.sigma_deal));
    let y = y_sampler.sample_vec_mod_q(m, spec.rows, rng);
    deal_with_blinding(spec, shamir, session, block, dealer, secret, &y, rng)
}

/// As [`deal`] with a caller-chosen blinding vector. A cheating dealer can pick any `y`.
#[allow(clippy::too_many_arguments)]
pub fn deal_with_blinding(
    spec: &V3sSpec,
    shamir: &ShamirCtx,
    session: &SessionId,
    block: u8,
    dealer: usize,
    secret: &[u64],
    y: &[u64],
    rng: &mut ShakeRng,
) -> (V3sProof, Vec<V3sOpening>) {
    deal_cheating(spec, shamir, session, block, dealer, secret, y, None, rng)
}

/// The most general dealer: `tamper` may rewrite the parties' shares after they are computed
/// and before they are committed, so the committed shares need not lie on one polynomial.
#[allow(clippy::too_many_arguments)]
pub fn deal_cheating(
    spec: &V3sSpec,
    shamir: &ShamirCtx,
    session: &SessionId,
    block: u8,
    dealer: usize,
    secret: &[u64],
    y: &[u64],
    tamper: Option<&dyn Fn(&mut [Vec<u64>])>,
    rng: &mut ShakeRng,
) -> (V3sProof, Vec<V3sOpening>) {
    let m = shamir.m;
    let n = shamir.n;
    let (mut x_shares, x_high) = shamir.share_with_coeffs(secret, spec.degree, rng);
    if let Some(t) = tamper {
        t(&mut x_shares);
    }
    let (y_shares, y_high) = shamir.share_with_coeffs(y, spec.degree, rng);
    let salts: Vec<[u8; 32]> = (0..n).map(|_| rng.next_bytes32()).collect();
    let leaves: Vec<Hash> = (0..n)
        .map(|p| leaf_hash(session, block, dealer, p, &salts[p], &x_shares[p], &y_shares[p]))
        .collect();
    let tree = MerkleTree::new(leaves).expect("non-empty validator set");
    let root = tree.root();
    let challenge = Challenge::derive(&ChallengeInput {
        session,
        block,
        dealer,
        root: &root,
        rows: spec.rows,
        dim: spec.dim,
    });
    let mut v_coeffs = Vec::with_capacity(spec.rows * (spec.degree + 1));
    let rx = challenge.apply_mod_q(m, secret);
    v_coeffs.extend(rx.iter().zip(y).map(|(&a, &b)| m.add(a, b)));
    for d_idx in 0..spec.degree {
        let rx = challenge.apply_mod_q(m, &x_high[d_idx]);
        v_coeffs.extend(rx.iter().zip(&y_high[d_idx]).map(|(&a, &b)| m.add(a, b)));
    }
    let mut openings = Vec::with_capacity(n);
    for (p, (x_share, y_share)) in x_shares.into_iter().zip(y_shares).enumerate() {
        openings.push(V3sOpening {
            x_share,
            y_share,
            salt: salts[p],
            path: tree.path(p as u32).expect("leaf exists"),
        });
    }
    (V3sProof { root, v_coeffs }, openings)
}

/// `||v(0)||_2` of the centred lift.
pub fn projection_norm(m: ModCtx, spec: &V3sSpec, proof: &V3sProof) -> f64 {
    proof.v_coeffs[..spec.rows]
        .iter()
        .map(|&z| {
            let c = m.to_centered(z) as f64;
            c * c
        })
        .sum::<f64>()
        .sqrt()
}

/// The checks every party can make on a proof without a share.
pub fn verify_public(m: ModCtx, spec: &V3sSpec, proof: &V3sProof) -> Result<(), V3sError> {
    if proof.v_coeffs.len() != spec.rows * (spec.degree + 1)
        || proof.v_coeffs.iter().any(|&c| c >= m.q)
    {
        return Err(V3sError::Malformed);
    }
    if projection_norm(m, spec, proof) > norm_bound(spec.rows, spec.dim, spec.sigma_deal) {
        return Err(V3sError::NormBoundExceeded);
    }
    Ok(())
}

/// ENP24 Alg. 2 for party `party`.
#[allow(clippy::too_many_arguments)]
pub fn verify_opening(
    spec: &V3sSpec,
    shamir: &ShamirCtx,
    session: &SessionId,
    block: u8,
    dealer: usize,
    party: usize,
    proof: &V3sProof,
    opening: &V3sOpening,
) -> Result<(), V3sError> {
    verify_public(shamir.m, spec, proof)?;
    verify_share(spec, shamir, session, block, dealer, party, proof, opening)
}

/// The per-party part of [`verify_opening`], for a proof whose public check already passed.
#[allow(clippy::too_many_arguments)]
pub fn verify_share(
    spec: &V3sSpec,
    shamir: &ShamirCtx,
    session: &SessionId,
    block: u8,
    dealer: usize,
    party: usize,
    proof: &V3sProof,
    opening: &V3sOpening,
) -> Result<(), V3sError> {
    let m = shamir.m;
    if proof.v_coeffs.len() != spec.rows * (spec.degree + 1) {
        return Err(V3sError::Malformed);
    }
    if opening.x_share.len() != spec.dim
        || opening.y_share.len() != spec.rows
        || opening.x_share.iter().chain(&opening.y_share).any(|&c| c >= m.q)
    {
        return Err(V3sError::Malformed);
    }
    let leaf = leaf_hash(
        session,
        block,
        dealer,
        party,
        &opening.salt,
        &opening.x_share,
        &opening.y_share,
    );
    if opening.path.index != party as u32 || !opening.path.verify(&proof.root, shamir.n as u32, leaf)
    {
        return Err(V3sError::InvalidMerkleOpening);
    }
    let challenge = Challenge::derive(&ChallengeInput {
        session,
        block,
        dealer,
        root: &proof.root,
        rows: spec.rows,
        dim: spec.dim,
    });
    let rx = challenge.apply_mod_q(m, &opening.x_share);
    let alpha = shamir.alphas[party];
    // Horner over the coefficient vectors, all rows at once.
    let mut acc = vec![0u64; spec.rows];
    for coeff in proof.v_coeffs.chunks_exact(spec.rows).rev() {
        for (a, &c) in acc.iter_mut().zip(coeff) {
            *a = m.add(m.mul(*a, alpha), c);
        }
    }
    for j in 0..spec.rows {
        if m.add(rx[j], opening.y_share[j]) != acc[j] {
            return Err(V3sError::ProjectionMismatch);
        }
    }
    Ok(())
}

/// Wire size of a proof: the root and the packed projection polynomials.
pub fn proof_wire_bytes(spec: &V3sSpec, q_bits: u32) -> usize {
    32 + (spec.rows * (spec.degree + 1) * q_bits as usize).div_ceil(8)
}

/// Wire size of one party's opening: packed shares, salt and Merkle co-path.
pub fn opening_wire_bytes(spec: &V3sSpec, q_bits: u32, n: usize) -> usize {
    let depth = (n.next_power_of_two().trailing_zeros()) as usize;
    ((spec.dim + spec.rows) * q_bits as usize).div_ceil(8) + 32 + 32 * depth
}
