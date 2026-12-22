//! Verifiable short secret sharing (ENP24, ePrint 2024/959, Alg. 1-2) with 384 ternary
//! projections and a Fiat-Shamir challenge bound to the session (spec §4 step 2, §5 step 2).
//!
//! A dealer shares `x` (short) and a blinding vector `y`, commits to every party's pair of shares
//! in a Merkle tree, derives `R = H_R(domain, chain, epoch, pool, block, dealer, root)` and
//! publishes the polynomial `v(X) = R x(X) + y(X)` of degree `<= degree`. A party accepts its
//! share when its leaf is in the tree, `R [x]_i + [y]_i = v(alpha_i)`, and `||v(0)||_2 <= B'`.
//!
//! The challenge is drawn from the hash only after the root commits to every share.
//!
//! The arithmetic is `pqtr-arith`'s: sharing by one transform per coordinate, the dealer's
//! projections accumulated column by column, a party's check as dot products of the ternary
//! rows with its share. Nothing here branches on a share, a coefficient or a secret, or uses
//! one as an index. A party that checks the dealings of several dealers reads their challenge
//! matrices side by side from batched SHAKE256 ([`verify_shares`]).

use crate::field::ModCtx;
use crate::gauss::{GaussianSampler, ShakeRng};
use crate::shamir::ShamirCtx;
use pqtr_arith::ternary::{self, Accumulator, Limbs};
use pqtr_arith::zq62::{Factor, Zq62};
use pqtr_core::{
    Hash, keccak,
    merkle::{Path as MerklePath, Tree as MerkleTree},
    shake_lanes::{self, ShakeLanes},
};
use zeroize::Zeroize;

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

/// Bound `B_R` on `s_1(R^T R)` for a `rows x dim` challenge with independent entries 0
/// (prob. 1/2) and ±1 (prob. 1/4 each). It fails with probability at most `2^-128` over the
/// challenge (theorem.md Lemma R).
///
/// For a unit vector `u`, `||R^T u||^2` is a sum of `dim` independent squares of variables
/// whose moment generating function is at most `exp(theta^2 / 4)` (one entry has
/// `cosh^2(theta / 2)`), so `Pr[||R^T u||^2 >= r dim / 2] <= exp(-(dim / 2)(r - 1 - ln r))`.
/// A `delta`-net of the unit sphere of `R^rows` has at most `(1 + 2 / delta)^rows` points and
/// `s_1(R) <= max over the net / (1 - delta)`. The bound is the least value over `delta`.
pub fn b_r(rows: usize, dim: usize) -> f64 {
    static CACHE: std::sync::Mutex<Vec<((usize, usize), f64)>> = std::sync::Mutex::new(Vec::new());
    let mut cache = CACHE.lock().unwrap();
    if let Some(&(_, b)) = cache.iter().find(|(k, _)| *k == (rows, dim)) {
        return b;
    }
    let half = dim as f64 / 2.0;
    let mut best = f64::INFINITY;
    for i in 10..=120 {
        let delta = i as f64 / 1000.0;
        let tau = 128.0 * std::f64::consts::LN_2 + rows as f64 * (1.0 + 2.0 / delta).ln();
        // The r > 1 with (dim / 2)(r - 1 - ln r) = tau.
        let (mut lo, mut hi) = (1.0f64, 1e9f64);
        for _ in 0..200 {
            let mid = 0.5 * (lo + hi);
            if half * (mid - 1.0 - mid.ln()) < tau {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        best = best.min(half * hi / ((1.0 - delta) * (1.0 - delta)));
    }
    cache.push(((rows, dim), best));
    best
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

/// Constants of the detection lemma (theorem.md Lemma D), from
/// `docs/c1/v2/scripts/detection.py`: `(rows, lambda, rho)` with
/// `Pr_R[||R x + y mod q||^2 <= rho b^2] <= 2^-lambda` for every `x` with `||x|| >= b`, every
/// `y`, and `q >= 40 b`. `rho` is rounded down to 0.01.
const DETECTION_RHO: [(usize, u32, f64); 2] = [(384, 128, 61.19), (384, 192, 41.80)];

/// The lemma's condition on the modulus: `q >= DETECTION_MODULUS_RATIO * b`, where `b` is the
/// norm it proves. It does not involve the dimension.
pub const DETECTION_MODULUS_RATIO: f64 = 40.0;

fn detection_rho(rows: usize, lambda: u32) -> f64 {
    DETECTION_RHO
        .iter()
        .find(|(r, l, _)| *r == rows && *l == lambda)
        .map(|t| t.2)
        .expect("detection constant tabulated for this number of rows and this tail")
}

/// The norm the V3S check proves: every accepted dealing has `||x||_2 < proven_norm`, except
/// with probability `2^-lambda` per challenge (theorem.md Lemma D with `b = B' / sqrt(rho)`).
/// `x` is the vector of centred representatives of the dealt secret.
pub fn proven_norm(rows: usize, dim: usize, sigma_deal: f64, lambda: u32) -> f64 {
    norm_bound(rows, dim, sigma_deal) / detection_rho(rows, lambda).sqrt()
}

/// [`proven_norm`] over the honest norm `sigma_deal sqrt(dim)`.
pub fn proven_slack(rows: usize, dim: usize, lambda: u32) -> f64 {
    proven_norm(rows, dim, 1.0, lambda) / (dim as f64).sqrt()
}

/// Whether the modulus is inside the range of the detection lemma for a dealing of this
/// shape and width, at the tail the soundness bound uses (`2^-192` per challenge).
pub fn modulus_covers(q: u64, rows: usize, dim: usize, sigma_deal: f64) -> bool {
    q as f64 >= DETECTION_MODULUS_RATIO * proven_norm(rows, dim, sigma_deal, 192)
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

impl ChallengeInput<'_> {
    /// The input of the SHAKE256 stream the matrix is read from.
    fn stream_input(&self) -> Vec<u8> {
        shake_lanes::framed(&[b"c1v2/H_R/expand", &self.digest()])
    }
}

/// The rows of several challenge matrices of one shape, read side by side: the next row of
/// every matrix at each step. Independent SHAKE256 streams cost less together
/// (`pqtr_core::shake_lanes`); each matrix is the one [`Challenge::derive`] gives alone.
struct ChallengeRows {
    lanes: ShakeLanes,
    count: usize,
    dim: usize,
    /// One packed row per lane, two bits per entry.
    packed: Vec<u8>,
    /// The current row of each matrix, `dim` entries each.
    rows: Vec<i8>,
}

impl ChallengeRows {
    fn new(inputs: &[ChallengeInput]) -> Self {
        let dim = inputs.first().map_or(0, |i| i.dim);
        assert!(inputs.iter().all(|i| i.dim == dim), "one shape per group");
        let mut streams: Vec<Vec<u8>> = inputs.iter().map(|i| i.stream_input()).collect();
        // A vector permutation carries `width` lanes for little more than the cost of one, so a
        // short last group of two or more is filled up with copies whose output is not read.
        let width = shake_lanes::width();
        let rest = streams.len() % width;
        if rest >= 2 {
            let filler = streams[streams.len() - 1].clone();
            streams.resize(streams.len() + width - rest, filler);
        }
        let refs: Vec<&[u8]> = streams.iter().map(|s| s.as_slice()).collect();
        Self {
            lanes: ShakeLanes::new(&refs),
            count: inputs.len(),
            dim,
            packed: vec![0u8; streams.len() * dim.div_ceil(4)],
            rows: vec![0i8; inputs.len() * dim],
        }
    }

    /// The next row of every matrix: `dim` entries for the first, then for the second, ...
    fn next_rows(&mut self) -> &[i8] {
        let bytes = self.dim.div_ceil(4);
        if bytes > 0 {
            let mut outs: Vec<&mut [u8]> = self.packed.chunks_exact_mut(bytes).collect();
            self.lanes.fill(&mut outs);
            for (packed, row) in self
                .packed
                .chunks_exact(bytes)
                .zip(self.rows.chunks_exact_mut(self.dim))
                .take(self.count)
            {
                ternary::unpack_row(packed, row);
            }
        }
        &self.rows
    }
}

impl Challenge {
    /// `H_R` expanded with SHAKE256: two bits per entry, `00 -> +1`, `01 -> -1`, `1x -> 0`.
    pub fn derive(input: &ChallengeInput) -> Self {
        let (rows, dim) = (input.rows, input.dim);
        let mut stream = ChallengeRows::new(std::slice::from_ref(input));
        let mut mat = vec![0i8; rows * dim];
        if dim > 0 {
            for row in mat.chunks_exact_mut(dim) {
                row.copy_from_slice(stream.next_rows());
            }
        }
        Self { rows, dim, mat }
    }

    pub fn row(&self, j: usize) -> &[i8] {
        &self.mat[j * self.dim..(j + 1) * self.dim]
    }

    /// Every entry, row after row.
    pub fn entries(&self) -> &[i8] {
        &self.mat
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
    assert_eq!(secret.len(), spec.dim);
    assert_eq!(y.len(), spec.rows);
    let n = shamir.n;
    let zq = Zq62::new(shamir.m.q);
    let width = spec.degree + 1;
    let (mut x_shares, mut x_coeffs) = shamir.share_with_coeffs(secret, spec.degree, rng);
    if let Some(t) = tamper {
        t(&mut x_shares);
    }
    let (y_shares, mut y_coeffs) = shamir.share_with_coeffs(y, spec.degree, rng);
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
    // Column-major copy of the matrix: one column is the signs one coordinate contributes to
    // every projection.
    let mut columns = vec![0i8; spec.rows * spec.dim];
    for j in 0..spec.rows {
        for (c, &sign) in challenge.row(j).iter().enumerate() {
            columns[c * spec.rows + j] = sign;
        }
    }
    // Row `j` of the accumulator is `(R x_k)[j]` for the vector `x_k` of the `k`-th
    // coefficients of every coordinate.
    let mut acc = Accumulator::new(zq, spec.rows, width);
    for (signs, coeffs) in columns.chunks_exact(spec.rows).zip(x_coeffs.chunks_exact(width)) {
        acc.feed(signs.iter().copied(), coeffs);
    }
    let mut v_coeffs = vec![0u64; spec.rows * width];
    for j in 0..spec.rows {
        let (rx, yc) = (acc.row(j), &y_coeffs[j * width..(j + 1) * width]);
        for k in 0..width {
            v_coeffs[k * spec.rows + j] = zq.add(rx[k], yc[k]);
        }
    }
    x_coeffs.zeroize();
    y_coeffs.zeroize();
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

/// The number of coefficients a proof of this shape has: `rows * (degree + 1)`, or `None` if
/// that does not fit a `usize`. Every length comparison goes through this, so a shape with a
/// huge degree cannot wrap around to a small product.
fn proof_len(spec: &V3sSpec) -> Option<usize> {
    spec.rows.checked_mul(spec.degree.checked_add(1)?)
}

/// The checks every party can make on a proof without a share.
pub fn verify_public(m: ModCtx, spec: &V3sSpec, proof: &V3sProof) -> Result<(), V3sError> {
    if Some(proof.v_coeffs.len()) != proof_len(spec) || proof.v_coeffs.iter().any(|&c| c >= m.q) {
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
    let point = PartyPoint::new(shamir, party, spec.degree);
    let share = DealtShare {
        dealer,
        proof,
        opening,
    };
    verify_shares(spec, shamir, session, block, &point, &[share])
        .pop()
        .expect("one verdict per share")
}

/// The powers of one party's evaluation point. They are the same for every dealing the party
/// checks at one degree.
pub struct PartyPoint {
    party: usize,
    /// `1, alpha, ..., alpha^degree`; empty for an index outside the validator set, and for a
    /// degree that is not a sharing degree among `n` parties.
    powers: Vec<Factor>,
}

impl PartyPoint {
    /// Nothing is allocated for a degree of `n` or more: a sharing among `n` parties has a
    /// degree below `n`, so such a spec is refused by [`verify_shares`] and the table would
    /// only be as large as the caller's number says.
    pub fn new(shamir: &ShamirCtx, party: usize, degree: usize) -> Self {
        let powers = match shamir.alphas.get(party) {
            Some(&alpha) if degree < shamir.n => Zq62::new(shamir.m.q).powers(alpha, degree + 1),
            _ => Vec::new(),
        };
        Self { party, powers }
    }

    /// `v(alpha)` for the projection polynomials of a proof, all rows at once.
    fn evaluate(&self, zq: Zq62, rows: usize, v_coeffs: &[u64]) -> Vec<u64> {
        let mut acc = vec![0u64; rows];
        for (coeff, &power) in v_coeffs.chunks_exact(rows).zip(&self.powers) {
            zq.mul_add_lazy(&mut acc, power, coeff);
        }
        zq.finish_lazy(&mut acc);
        acc
    }
}

/// One dealer's proof and the opening it gave the checking party.
#[derive(Clone, Copy)]
pub struct DealtShare<'a> {
    pub dealer: usize,
    pub proof: &'a V3sProof,
    pub opening: &'a V3sOpening,
}

/// [`verify_share`] for the shares several dealers gave one party in the same block of one
/// session. Each verdict is the one that share gets alone; only the work is shared: the
/// challenge matrices of the dealers are read side by side, a few at a time.
pub fn verify_shares(
    spec: &V3sSpec,
    shamir: &ShamirCtx,
    session: &SessionId,
    block: u8,
    point: &PartyPoint,
    shares: &[DealtShare],
) -> Vec<Result<(), V3sError>> {
    let party = point.party;
    let mut verdicts: Vec<Result<(), V3sError>> = shares
        .iter()
        .map(|s| committed_share(spec, shamir, session, block, s.dealer, party, s.proof, s.opening))
        .collect();
    let committed: Vec<usize> = (0..shares.len()).filter(|&i| verdicts[i].is_ok()).collect();
    if committed.is_empty() {
        return verdicts;
    }
    // A committed share has an index inside the validator set. A point made for another degree,
    // or for a degree no sharing among `n` parties has, checks nothing: refuse, do not panic.
    if spec.degree >= shamir.n || point.powers.len() != spec.degree + 1 {
        for &i in &committed {
            verdicts[i] = Err(V3sError::Malformed);
        }
        return verdicts;
    }
    let zq = Zq62::new(shamir.m.q);
    for group in committed.chunks(shake_lanes::width()) {
        let inputs: Vec<ChallengeInput> = group
            .iter()
            .map(|&i| ChallengeInput {
                session,
                block,
                dealer: shares[i].dealer,
                root: &shares[i].proof.root,
                rows: spec.rows,
                dim: spec.dim,
            })
            .collect();
        let mut challenge = ChallengeRows::new(&inputs);
        let limbs: Vec<Limbs> = group
            .iter()
            .map(|&i| Limbs::with_bits(&shares[i].opening.x_share, zq.bits()))
            .collect();
        let values: Vec<Vec<u64>> = group
            .iter()
            .map(|&i| point.evaluate(zq, spec.rows, &shares[i].proof.v_coeffs))
            .collect();
        let mut ok = vec![true; group.len()];
        for j in 0..spec.rows {
            let rows = challenge.next_rows();
            for (l, &i) in group.iter().enumerate() {
                let rx = ternary::row_dot(zq, &rows[l * spec.dim..(l + 1) * spec.dim], &limbs[l]);
                ok[l] &= zq.add(rx, shares[i].opening.y_share[j]) == values[l][j];
            }
        }
        for (&i, ok) in group.iter().zip(ok) {
            if !ok {
                verdicts[i] = Err(V3sError::ProjectionMismatch);
            }
        }
    }
    verdicts
}

/// The checks of [`verify_share`] that need no challenge: the shapes, the range of the share
/// and its place in the dealer's tree.
#[allow(clippy::too_many_arguments)]
fn committed_share(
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
    if Some(proof.v_coeffs.len()) != proof_len(spec) {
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
