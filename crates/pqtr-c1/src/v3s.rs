//! Verifiable Short Secret Sharing (V3S, Espitau-Niot-Prest, CRYPTO 2024)
//! with Merkle share commitments, Fiat-Shamir random ternary submersion polynomials
//! `P_z(X) = R * P_x(X) + P_y(X)` of degree `<= t - 1`, Euclidean norm verification on
//! `z_proj = P_z(0) = R * x + y`, and authenticated share-complaint resolution.

use crate::field::ModCtx;
use crate::gauss::{GaussianSampler, ShakeRng};
use crate::params::C1Params;
use crate::shamir::ShamirCtx;
use pqtr_core::{
    Hash, keccak,
    merkle::{Path as MerklePath, Tree as MerkleTree, leaf as merkle_leaf},
};

#[derive(Clone, Debug)]
pub struct V3sPublicProof {
    pub dealer: usize,
    pub share_root: Hash,
    /// Public masked ternary projection vector `z_proj = P_z(0) = R * x + y in Z^l`
    /// (stored centered as `i128` to support wide perturbation widths up to `2^45`).
    pub z_proj: Vec<i128>,
    /// Non-constant coefficients `[c_1, ..., c_deg]` (mod `q`) of each of the `l_v3s` masked
    /// projection polynomials `P_{z, j}(X) = z_proj[j] + sum_{m=1}^{deg} c_{j, m} X^m`.
    pub z_poly_high: Vec<Vec<u64>>,
    /// Maximum permissible `||z_proj||_2`.
    pub norm_bound: f64,
}

#[derive(Clone, Debug)]
pub struct V3sShareOpening {
    pub party: usize,
    /// Share `[x]_party in F_q^dim`
    pub x_share: Vec<u64>,
    /// Blinding share `[y]_party in F_q^{l_v3s}`
    pub y_share: Vec<u64>,
    pub merkle_path: MerklePath,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum V3sVerifyError {
    ProjectionLengthMismatch,
    DegreeExceeded,
    NormBoundExceeded,
    InvalidMerkleOpening,
    LinearProjectionMismatch,
}

fn share_leaf_hash(dealer: usize, party: usize, x_share: &[u64], y_share: &[u64]) -> Hash {
    let d_bytes = (dealer as u32).to_le_bytes();
    let p_bytes = (party as u32).to_le_bytes();
    let mut payload = Vec::with_capacity(8 + (x_share.len() + y_share.len()) * 8);
    payload.extend_from_slice(&d_bytes);
    payload.extend_from_slice(&p_bytes);
    for &v in x_share {
        payload.extend_from_slice(&v.to_le_bytes());
    }
    for &v in y_share {
        payload.extend_from_slice(&v.to_le_bytes());
    }
    merkle_leaf(&payload)
}

pub struct SubmersionMatrix {
    l_proj: usize,
    words_per_row: usize,
    words: Vec<u64>,
}

impl SubmersionMatrix {
    pub fn expand(
        domain: &[u8],
        dealer: usize,
        share_root: &Hash,
        l_proj: usize,
        dim: usize,
    ) -> Self {
        let d_bytes = (dealer as u32).to_le_bytes();
        let mut rng = ShakeRng::from_parts(&[b"pqtr/c1/v3s-R", domain, &d_bytes, share_root]);
        let words_per_row = dim.div_ceil(32);
        let mut words = vec![0u64; l_proj * words_per_row];
        for w in &mut words {
            *w = rng.next_u64();
        }
        Self {
            l_proj,
            words_per_row,
            words,
        }
    }

    fn apply_mod_q(&self, m: ModCtx, vec_mod_q: &[u64]) -> Vec<u64> {
        let mut out = vec![0u64; self.l_proj];
        for (row, slot) in out.iter_mut().enumerate() {
            let row_words = &self.words[row * self.words_per_row..(row + 1) * self.words_per_row];
            let mut acc = 0u64;
            let mut idx = 0usize;
            for &w0 in row_words {
                let mut word = w0;
                let chunk = (vec_mod_q.len() - idx).min(32);
                for j in 0..chunk {
                    let bits = word & 3;
                    word >>= 2;
                    if bits == 0 {
                        acc = m.add(acc, vec_mod_q[idx + j]);
                    } else if bits == 1 {
                        acc = m.sub(acc, vec_mod_q[idx + j]);
                    }
                }
                idx += chunk;
            }
            *slot = acc;
        }
        out
    }

    fn apply_centered(&self, m: ModCtx, vec_mod_q: &[u64]) -> Vec<i128> {
        let mut out = vec![0i128; self.l_proj];
        for (row, slot) in out.iter_mut().enumerate() {
            let row_words = &self.words[row * self.words_per_row..(row + 1) * self.words_per_row];
            let mut acc = 0i128;
            let mut idx = 0usize;
            for &w0 in row_words {
                let mut word = w0;
                let chunk = (vec_mod_q.len() - idx).min(32);
                for j in 0..chunk {
                    let bits = word & 3;
                    word >>= 2;
                    if bits == 0 {
                        acc += m.to_centered(vec_mod_q[idx + j]) as i128;
                    } else if bits == 1 {
                        acc -= m.to_centered(vec_mod_q[idx + j]) as i128;
                    }
                }
                idx += chunk;
            }
            *slot = acc;
        }
        out
    }
}

#[inline]
pub fn v3s_blinding_sigma(dim: usize, sigma_deal: f64) -> f64 {
    2.0 * ((dim as f64) * 0.5).sqrt() * sigma_deal
}

#[inline]
pub fn v3s_norm_bound(params: C1Params, dim: usize, sigma_deal: f64) -> f64 {
    let l = params.v3s_projections as f64;
    let honest_rms = (2.5 * l * (dim as f64)).sqrt() * sigma_deal;
    1.6 * honest_rms
}

#[inline]
fn centered_i128_mod_q(m: ModCtx, z: i128) -> u64 {
    if z >= 0 {
        m.reduce_u128(z as u128)
    } else {
        m.neg(m.reduce_u128((-z) as u128))
    }
}

/// Deal a short secret vector `secret_mod_q` across all `n` parties with an `ENP24` V3S shortness
/// proof (`P_z(X) = R * P_x(X) + P_y(X)` of degree `<= degree`) and Merkle share commitments.
#[allow(clippy::too_many_arguments)]
pub fn v3s_deal(
    params: C1Params,
    shamir: &ShamirCtx,
    domain: &[u8],
    dealer: usize,
    secret_mod_q: &[u64],
    sigma_deal: f64,
    degree: usize,
    rng: &mut ShakeRng,
) -> (V3sPublicProof, Vec<V3sShareOpening>) {
    let dim = secret_mod_q.len();
    let l_proj = params.v3s_projections;
    let m = shamir.m;

    let sigma_y = v3s_blinding_sigma(dim, sigma_deal);
    let y_sampler = GaussianSampler::new(sigma_y);
    let mut y_centered = Vec::with_capacity(l_proj);
    let mut y_mod_q = Vec::with_capacity(l_proj);
    for _ in 0..l_proj {
        let val = y_sampler.sample_i64(rng);
        y_centered.push(val as i128);
        y_mod_q.push(m.from_centered(val));
    }

    // Sample explicit coefficient matrices `x_coeffs[0..=degree][0..dim]` and `y_coeffs[0..=degree][0..l_proj]`
    // so `P_z(X) = R * P_x(X) + P_y(X)` is computed directly in `O(degree * dim)` without extra interpolation!
    let mut x_shares = vec![vec![0u64; dim]; shamir.n_parties];
    let mut x_high = vec![vec![0u64; dim]; degree];
    let mut poly_buf = vec![0u64; degree + 1];
    for c_idx in 0..dim {
        poly_buf[0] = secret_mod_q[c_idx];
        for d_idx in 1..=degree {
            let coeff = rng.next_mod_q(m.q, m.q_bits);
            poly_buf[d_idx] = coeff;
            x_high[d_idx - 1][c_idx] = coeff;
        }
        let evals = shamir.fft_eval(&poly_buf);
        for p in 0..shamir.n_parties {
            x_shares[p][c_idx] = evals[p + 1];
        }
    }

    let mut y_shares = vec![vec![0u64; l_proj]; shamir.n_parties];
    let mut y_high = vec![vec![0u64; l_proj]; degree];
    for j in 0..l_proj {
        poly_buf[0] = y_mod_q[j];
        for d_idx in 1..=degree {
            let coeff = rng.next_mod_q(m.q, m.q_bits);
            poly_buf[d_idx] = coeff;
            y_high[d_idx - 1][j] = coeff;
        }
        let evals = shamir.fft_eval(&poly_buf);
        for p in 0..shamir.n_parties {
            y_shares[p][j] = evals[p + 1];
        }
    }

    let leaves: Vec<Hash> = (0..shamir.n_parties)
        .map(|p| share_leaf_hash(dealer, p, &x_shares[p], &y_shares[p]))
        .collect();
    let tree = MerkleTree::new(leaves).expect("non-empty validator set");
    let share_root = tree.root();

    // Fiat-Shamir challenge matrix `R` derived from `share_root`:
    // - Constant term over Z: `z_proj = R * x + y`
    // - Higher terms `m = 1..=degree` over F_q: `z_high[j][m - 1] = (R * x_high[m - 1])[j] + y_high[m - 1][j]`
    let sub_mat = SubmersionMatrix::expand(domain, dealer, &share_root, l_proj, dim);
    let rx_centered = sub_mat.apply_centered(m, secret_mod_q);
    let z_proj: Vec<i128> = rx_centered
        .into_iter()
        .zip(y_centered)
        .map(|(rx, y)| rx + y)
        .collect();

    let mut z_poly_high = vec![vec![0u64; degree]; l_proj];
    for d_idx in 0..degree {
        let rx_m = sub_mat.apply_mod_q(m, &x_high[d_idx]);
        for j in 0..l_proj {
            z_poly_high[j][d_idx] = m.add(rx_m[j], y_high[d_idx][j]);
        }
    }

    let norm_bound = v3s_norm_bound(params, dim, sigma_deal);
    let proof = V3sPublicProof {
        dealer,
        share_root,
        z_proj,
        z_poly_high,
        norm_bound,
    };

    let openings = (0..shamir.n_parties)
        .map(|p| V3sShareOpening {
            party: p,
            x_share: x_shares[p].clone(),
            y_share: y_shares[p].clone(),
            merkle_path: tree.path(p as u32).expect("valid party leaf"),
        })
        .collect();

    (proof, openings)
}

pub fn v3s_verify_public(
    params: C1Params,
    threshold: usize,
    dim: usize,
    sigma_deal: f64,
    proof: &V3sPublicProof,
    enforce_norm: bool,
) -> Result<(), V3sVerifyError> {
    if proof.z_proj.len() != params.v3s_projections
        || proof.z_poly_high.len() != params.v3s_projections
    {
        return Err(V3sVerifyError::ProjectionLengthMismatch);
    }
    if proof.z_poly_high.iter().any(|coeffs| coeffs.len() >= threshold) {
        return Err(V3sVerifyError::DegreeExceeded);
    }
    if enforce_norm {
        let canonical_bound = v3s_norm_bound(params, dim, sigma_deal);
        let norm_sq: f64 = proof
            .z_proj
            .iter()
            .map(|&z| {
                let zf = z as f64;
                zf * zf
            })
            .sum();
        if norm_sq.sqrt() > canonical_bound.min(proof.norm_bound) {
            return Err(V3sVerifyError::NormBoundExceeded);
        }
    }
    Ok(())
}

/// Per-validator check on `V3sShareOpening` against `V3sPublicProof`:
/// 1. Public degree bound `deg(P_z) <= threshold - 1` and norm bound `||P_z(0)||_2 <= B_v3s`;
/// 2. Merkle path authentication against `proof.share_root`;
/// 3. Exact polynomial evaluation identity `R * [x]_i + [y]_i == P_z(alpha_i) (mod q)`.
#[allow(clippy::too_many_arguments)]
pub fn v3s_verify_opening_with_matrix(
    params: C1Params,
    shamir: &ShamirCtx,
    sub_mat: &SubmersionMatrix,
    dim: usize,
    sigma_deal: f64,
    proof: &V3sPublicProof,
    opening: &V3sShareOpening,
    enforce_norm: bool,
) -> Result<(), V3sVerifyError> {
    let m = shamir.m;
    v3s_verify_public(params, shamir.threshold, dim, sigma_deal, proof, enforce_norm)?;
    if opening.x_share.len() != dim || opening.y_share.len() != params.v3s_projections {
        return Err(V3sVerifyError::ProjectionLengthMismatch);
    }
    let leaf = share_leaf_hash(
        proof.dealer,
        opening.party,
        &opening.x_share,
        &opening.y_share,
    );
    if !opening
        .merkle_path
        .verify(&proof.share_root, shamir.n_parties as u32, leaf)
    {
        return Err(V3sVerifyError::InvalidMerkleOpening);
    }
    let rx_mod_q = sub_mat.apply_mod_q(m, &opening.x_share);
    let alpha_i = shamir.alphas[opening.party];
    for (j, (&rx_i, &y_i)) in rx_mod_q.iter().zip(&opening.y_share).enumerate() {
        let lhs = m.add(rx_i, y_i);
        let z0_mod_q = centered_i128_mod_q(m, proof.z_proj[j]);
        let mut rhs = 0u64;
        for &c in proof.z_poly_high[j].iter().rev() {
            rhs = m.mul(m.add(rhs, c), alpha_i);
        }
        rhs = m.add(rhs, z0_mod_q);
        if lhs != rhs {
            return Err(V3sVerifyError::LinearProjectionMismatch);
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn v3s_verify_opening(
    params: C1Params,
    shamir: &ShamirCtx,
    domain: &[u8],
    dim: usize,
    sigma_deal: f64,
    proof: &V3sPublicProof,
    opening: &V3sShareOpening,
    enforce_norm: bool,
) -> Result<(), V3sVerifyError> {
    let sub_mat = SubmersionMatrix::expand(
        domain,
        proof.dealer,
        &proof.share_root,
        params.v3s_projections,
        dim,
    );
    v3s_verify_opening_with_matrix(
        params,
        shamir,
        &sub_mat,
        dim,
        sigma_deal,
        proof,
        opening,
        enforce_norm,
    )
}

pub fn v3s_proof_digest(proof: &V3sPublicProof) -> Hash {
    let d_bytes = (proof.dealer as u32).to_le_bytes();
    let mut z_bytes = Vec::with_capacity(proof.z_proj.len() * 16);
    for &z in &proof.z_proj {
        z_bytes.extend_from_slice(&z.to_le_bytes());
    }
    keccak(&[b"pqtr/c1/v3s-proof", &d_bytes, &proof.share_root, &z_bytes])
}
