//! Verifiable short secret sharing: the proof of a dealing
//! (`docs/c1/v2/small-dealing-proof.md`, with the changes of its referee; spec §4 step 2, §5
//! step 2).
//!
//! A dealer shares the short secrets of every block of its dealing, a blinding vector `y` per
//! block and `t1` uniform masks, all at degree `f`, and commits to every party's values in ONE
//! Merkle tree with root `h`. Write `z = (x_0 || y_0 || x_1 || y_1 || ...)` for the `M`
//! coordinates of all blocks, and `T` for the *statement*: a digest of the session, the dealer,
//! the shape of the dealing and `h` ([`Shape::statement`]). The dealer then publishes, in this
//! order:
//!
//! 1. the *masked combinations* `g_c(X) = m_c(X) + sum_{j=1..M} gamma_c^j z_j(X)`, `c < t1`,
//!    with `gamma = H_G(T)`;
//! 2. for each block `b` the *norm vector* `v0_b = R_b x_b + y_b` with
//!    `R_b = H_R(T, digest(g), b)`, of norm at most `B'_b`;
//! 3. for each block the *projected combinations* `u_{b,c}(X) = D_{b,c} (R_b x_b(X) + y_b(X))`,
//!    `c < t2`, with `D_b = H_D(T, digest(g), b, v0_b)`, without their constant terms: a
//!    receiver computes `D_{b,c} v0_b` itself.
//!
//! Party `i` accepts when its opening is leaf `i` of the tree, `m_{c,i} + sum_j gamma_c^j
//! z_{i,j} = g_c(alpha_i)` for every `c`, and `D_{b,c} (R_b x_{b,i} + y_{b,i}) = D_{b,c} v0_b +
//! sum_{l=1..f} u_{b,c,l} alpha_i^l` for every block and `c`.
//!
//! What this proves (Theorem A of the design, for the concatenation `z`): all honest parties
//! that ever accept under one header hold shares of one polynomial of degree `<= f`, that
//! polynomial is fixed by `(h, g)` before any `R_b` is drawn, `v0_b` is its projection, and its
//! secret in block `b` has norm below [`proven_norm`]. No assumption is made on who
//! accepts or when. One family of masked combinations serves the whole dealing; that is sound
//! because every challenge of the dealing is derived from `T`, which holds the one root, and,
//! after `gamma`, from the digest of `g` (the referee's condition): there is no second root to
//! change after a matrix has been seen.
//!
//! The number of masked combinations is [`masked_combinations`], an integer inequality that
//! every validator evaluates to the same value.
//!
//! Nothing here branches on a share, a coefficient or a secret, or uses one as an index.

use crate::field::ModCtx;
use crate::gauss::{GaussianSampler, ShakeRng};
use crate::msg::Hasher;
use crate::shamir::ShamirCtx;
use pqtr_arith::ternary::{self, Accumulator, Limbs};
use pqtr_arith::zq62::{Factor, Zq62, csub};
use pqtr_core::{
    Hash,
    merkle::{Path as MerklePath, Tree as MerkleTree},
    shake_lanes::{self, ShakeLanes},
};
use std::cmp::Ordering;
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

/// Static description of one block of a dealing: one short secret with its own width.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct V3sSpec {
    pub rows: usize,
    pub dim: usize,
    pub sigma_deal: f64,
    pub degree: usize,
}

/// Projected combinations per block (`t2`): a wrong norm vector passes with probability
/// `q^-PROJECTED` per challenge.
pub const PROJECTED: usize = 4;

/// The masked combinations leave an inconsistent set of acceptors with probability at most
/// `2^-COMBINATION_TAIL_BITS` per challenge.
pub const COMBINATION_TAIL_BITS: u32 = 192;

/// A non-negative integer of any size, least significant limb first, without trailing zeros.
struct Natural(Vec<u64>);

impl Natural {
    fn from(v: u64) -> Self {
        Self(if v == 0 { Vec::new() } else { vec![v] })
    }

    fn mul_small(&mut self, m: u64) {
        let mut carry = 0u128;
        for limb in &mut self.0 {
            let t = *limb as u128 * m as u128 + carry;
            *limb = t as u64;
            carry = t >> 64;
        }
        if carry != 0 {
            self.0.push(carry as u64);
        }
        while self.0.last() == Some(&0) {
            self.0.pop();
        }
    }

    /// Division by a divisor that divides the number.
    fn div_small_exact(&mut self, d: u64) {
        let mut rem = 0u128;
        for limb in self.0.iter_mut().rev() {
            let t = (rem << 64) | *limb as u128;
            *limb = (t / d as u128) as u64;
            rem = t % d as u128;
        }
        assert_eq!(rem, 0, "exact division");
        while self.0.last() == Some(&0) {
            self.0.pop();
        }
    }

    fn shl(&mut self, bits: u32) {
        for _ in 0..bits / 32 {
            self.mul_small(1 << 32);
        }
        self.mul_small(1 << (bits % 32));
    }

    fn exceeds(&self, other: &Self) -> bool {
        let order = self
            .0
            .len()
            .cmp(&other.0.len())
            .then_with(|| self.0.iter().rev().cmp(other.0.iter().rev()));
        order == Ordering::Greater
    }

    /// The binomial coefficient `C(n, k)`.
    fn binomial(n: u64, k: u64) -> Self {
        if k > n {
            return Self::from(0);
        }
        let mut out = Self::from(1);
        for i in 1..=k {
            // After step i the value is C(n - k + i, i), an integer.
            out.mul_small(n - k + i);
            out.div_small_exact(i);
        }
        out
    }
}

/// The number `t1` of masked combinations for `n` parties, sharing degree `f`, modulus `q` and
/// `coords` committed coordinates per party (`M`): the least `t` with
///
/// `C(n - 1, f + 2) * coords^t * 2^tail_bits <= q^t`.
///
/// For one set of `f + 2` honest parties whose shares are not on one polynomial, one masked
/// combination is consistent on the set with probability at most `coords / q` (a polynomial of
/// degree at most `coords` in `gamma` that is not constant), and there are at most
/// `C(n - 1, f + 2)` such sets when the dealer is corrupt. The value shapes every proof, so it
/// is computed in integers: every validator gets the same number.
pub fn masked_combinations(n: usize, f: usize, q: u64, coords: usize, tail_bits: u32) -> usize {
    assert!(
        (coords as u64) < q,
        "a combination must have fewer coordinates than the field has elements"
    );
    let mut lhs = Natural::binomial(n.saturating_sub(1) as u64, f as u64 + 2);
    lhs.shl(tail_bits);
    let mut rhs = Natural::from(1);
    let mut t = 0usize;
    while lhs.exceeds(&rhs) {
        lhs.mul_small(coords as u64);
        rhs.mul_small(q);
        t += 1;
    }
    t
}

/// The shape of one dealing: the blocks shared under one commitment and the number of
/// combinations of each kind. Every block has the same number of rows and the same degree.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Shape<'a> {
    pub session: &'a SessionId,
    pub blocks: &'a [V3sSpec],
    /// `t1`. In the protocol it is [`masked_combinations`] of the session; 0 leaves the masked
    /// combinations out, which is sound only for a set of acceptors fixed in advance.
    pub masked: usize,
    /// `t2`.
    pub projected: usize,
}

impl Shape<'_> {
    pub fn rows(&self) -> usize {
        self.blocks.first().map_or(0, |b| b.rows)
    }

    pub fn degree(&self) -> usize {
        self.blocks.first().map_or(0, |b| b.degree)
    }

    /// `M`: the committed coordinates of one party over all blocks, masks not counted.
    pub fn coords(&self) -> usize {
        self.blocks.iter().map(|b| b.dim + b.rows).sum()
    }

    /// Whether the shape can be dealt among `n` parties: at least one block, none of them
    /// empty, one row count and one degree for all blocks, a degree below `n`, at least one
    /// projected combination, and lengths that fit a `usize`.
    fn well_formed(&self, n: usize) -> bool {
        let (rows, degree) = (self.rows(), self.degree());
        !self.blocks.is_empty()
            && self
                .blocks
                .iter()
                .all(|b| b.dim > 0 && b.rows == rows && b.degree == degree)
            && rows > 0
            && degree < n
            && self.projected > 0
            && self.lens().is_some()
    }

    /// The number of coefficients of `g` (`masked * (degree + 1)`) and of one block's `u`
    /// (`projected * degree`), or `None` if one of them does not fit a `usize`. Every length
    /// comparison goes through this, so a shape with a huge degree cannot wrap around to small
    /// products.
    fn lens(&self) -> Option<(usize, usize)> {
        let degree = self.degree();
        let g_len = self.masked.checked_mul(degree.checked_add(1)?)?;
        Some((g_len, self.projected.checked_mul(degree)?))
    }

    /// The digest every challenge of one dealing starts from: the session, the dealer, the
    /// shape and the root. Every field has a fixed length or carries its length.
    pub fn statement(&self, shamir: &ShamirCtx, dealer: usize, root: &Hash) -> Hash {
        let dims: Vec<u64> = self.blocks.iter().map(|b| b.dim as u64).collect();
        Hasher::new(b"c1v3/dealing")
            .bytes(self.session.domain())
            .bytes(&self.session.bytes())
            .u64(dealer as u64)
            .u64(shamir.n as u64)
            .u64(shamir.m.q)
            .u64(self.rows() as u64)
            .u64(self.degree() as u64)
            .u64(self.masked as u64)
            .u64(self.projected as u64)
            .u64s(&dims)
            .hash(root)
            .finish()
    }
}

/// `gamma = H_G(statement)`: one element of `Z_q` per masked combination. The statement holds
/// the root, so `gamma` is drawn after every party's values are committed.
pub fn combination_points(m: ModCtx, statement: &Hash, masked: usize) -> Vec<u64> {
    let mut rng = ShakeRng::from_parts(&[b"c1v3/H_G", statement]);
    (0..masked).map(|_| rng.next_mod_q(m.q, m.q_bits)).collect()
}

/// The digest that stands for `g` in every later challenge.
pub fn g_digest(g: &[u64]) -> Hash {
    Hasher::new(b"c1v3/g").u64s(g).finish()
}

/// The seed of block `block`'s matrix: `H_R(statement, digest(g), block)`.
pub fn matrix_seed(statement: &Hash, g_digest: &Hash, block: usize) -> Hash {
    Hasher::new(b"c1v3/H_R")
        .hash(statement)
        .hash(g_digest)
        .u64(block as u64)
        .finish()
}

/// `D = H_D(statement, digest(g), block, v0)`: `projected` rows of `rows` uniform elements,
/// row after row.
pub fn projection_challenge(
    m: ModCtx,
    statement: &Hash,
    g_digest: &Hash,
    block: usize,
    v0: &[u64],
    projected: usize,
) -> Vec<u64> {
    let seed = Hasher::new(b"c1v3/H_D")
        .hash(statement)
        .hash(g_digest)
        .u64(block as u64)
        .u64s(v0)
        .finish();
    let mut rng = ShakeRng::from_parts(&[b"c1v3/H_D/expand", &seed]);
    (0..projected * v0.len())
        .map(|_| rng.next_mod_q(m.q, m.q_bits))
        .collect()
}

/// The rows of several ternary matrices of one width, read side by side: the next row of every
/// matrix at each step. Independent SHAKE256 streams cost less together
/// (`pqtr_core::shake_lanes`); each matrix is the one its seed gives alone. Two bits per entry:
/// `00 -> +1`, `01 -> -1`, `1x -> 0`.
pub struct MatrixRows {
    lanes: ShakeLanes,
    count: usize,
    dim: usize,
    /// One packed row per lane, two bits per entry.
    packed: Vec<u8>,
    /// The current row of each matrix, `dim` entries each.
    rows: Vec<i8>,
}

impl MatrixRows {
    pub fn new(seeds: &[Hash], dim: usize) -> Self {
        let mut streams: Vec<Vec<u8>> = seeds
            .iter()
            .map(|s| shake_lanes::framed(&[b"c1v3/H_R/expand", s]))
            .collect();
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
            count: seeds.len(),
            dim,
            packed: vec![0u8; streams.len() * dim.div_ceil(4)],
            rows: vec![0i8; seeds.len() * dim],
        }
    }

    /// The next row of every matrix: `dim` entries for the first, then for the second, ...
    pub fn next_rows(&mut self) -> &[i8] {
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

/// A ternary matrix expanded from a seed, one `i8` per entry, row-major: what a dealer and a
/// receiver read row by row from [`MatrixRows`], kept whole.
pub struct Challenge {
    pub rows: usize,
    pub dim: usize,
    mat: Vec<i8>,
}

impl Challenge {
    pub fn derive(seed: &Hash, rows: usize, dim: usize) -> Self {
        let mut stream = MatrixRows::new(std::slice::from_ref(seed), dim);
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
        let mut v: Vec<f64> = (0..self.dim)
            .map(|i| 1.0 + ((i * 37) % 11) as f64 * 0.1)
            .collect();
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

/// What a dealer publishes for one block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockProof {
    /// The norm vector `v0 = R x + y`, `rows` elements.
    pub v0: Vec<u64>,
    /// `u[c * degree + (l - 1)]` is the coefficient of `X^l`, `1 <= l <= degree`, of the `c`-th
    /// projected combination. The constant term is `D_c v0` and is not sent.
    pub u: Vec<u64>,
}

/// What a dealer publishes for one dealing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct V3sProof {
    /// The root of the tree over the parties' values of every block and their mask shares.
    pub root: Hash,
    /// `g[c * (degree + 1) + l]` is the coefficient of `X^l` of the `c`-th masked combination.
    pub g: Vec<u64>,
    pub blocks: Vec<BlockProof>,
}

/// One party's committed values. Zeroized when dropped (`usable.md` E1: a dealer erases the
/// plaintext openings when round 1 ends).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct V3sOpening {
    /// The party's share of each block's secret.
    pub x_shares: Vec<Vec<u64>>,
    /// The party's share of each block's blinding vector.
    pub y_shares: Vec<Vec<u64>>,
    /// The party's share of the `t1` masks.
    pub m_share: Vec<u64>,
    pub salt: [u8; 32],
    pub path: MerklePath,
}

impl Drop for V3sOpening {
    fn drop(&mut self) {
        for v in self.x_shares.iter_mut().chain(self.y_shares.iter_mut()) {
            v.zeroize();
        }
        self.m_share.zeroize();
        self.salt.zeroize();
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum V3sError {
    Malformed,
    NormBoundExceeded,
    InvalidMerkleOpening,
    /// A masked combination of the party's values is not the published polynomial at its point.
    CombinationMismatch,
    /// A projected combination is not the published polynomial at its point.
    ProjectionMismatch,
}

fn leaf_hash(
    session: &SessionId,
    dealer: usize,
    party: usize,
    salt: &[u8; 32],
    x_shares: &[Vec<u64>],
    y_shares: &[Vec<u64>],
    m_share: &[u64],
) -> Hash {
    let mut h = Hasher::new(b"c1v3/leaf")
        .bytes(&session.bytes())
        .u64(dealer as u64)
        .u64(party as u64)
        .hash(salt)
        .u64(x_shares.len() as u64);
    for (x, y) in x_shares.iter().zip(y_shares) {
        h = h.u64s(x).u64s(y);
    }
    h.u64s(m_share).finish()
}

/// One step of the masked combination, from the last coordinate to the first:
/// `acc <- gamma * (acc + z_j)`. After all `M` steps `acc = sum_{j=1..M} gamma^j z_j`: the
/// powers start at 1, so that a mask (coefficient 1) cannot cancel a coordinate.
/// `acc` stays in `[0, 2q)`; `z < q`.
#[inline(always)]
fn combination_step(zq: Zq62, gamma: Factor, acc: u64, z: u64) -> u64 {
    zq.mul_lazy(gamma, acc + z)
}

/// Deviations a dealer may choose. The honest dealer uses `Cheat::default()`.
#[derive(Default)]
pub struct Cheat<'a> {
    /// Replaces the sampled blinding vector `y` of each block.
    pub blindings: Option<&'a [Vec<u64>]>,
    /// Rewrites the parties' shares of a block's secret (`block index, shares[party]`) before
    /// they are committed.
    #[allow(clippy::type_complexity)]
    pub tamper: Option<&'a dyn Fn(usize, &mut [Vec<u64>])>,
    /// Rewrites the parties' shares of a block's blinding vector before they are committed.
    #[allow(clippy::type_complexity)]
    pub tamper_blinding: Option<&'a dyn Fn(usize, &mut [Vec<u64>])>,
    /// Rewrites the parties' mask shares (`shares[party]`) before they are committed.
    #[allow(clippy::type_complexity)]
    pub tamper_masks: Option<&'a dyn Fn(&mut [Vec<u64>])>,
    /// Rewrites `g` before the matrices are derived from it.
    #[allow(clippy::type_complexity)]
    pub forge_g: Option<&'a dyn Fn(&mut [u64])>,
    /// Rewrites a block's norm vector (`block index, v0`) before `D` is derived from it.
    #[allow(clippy::type_complexity)]
    pub claim_v0: Option<&'a dyn Fn(usize, &mut [u64])>,
}

/// Share `secrets[b]` (mod `q`, short) for every block among all parties. The blinding vectors
/// are sampled here, and the whole dealing is drawn again (fresh blinding vectors, masks,
/// coefficients and salts; the same secrets) until every norm vector passes the public check.
pub fn deal(
    shape: &Shape,
    shamir: &ShamirCtx,
    dealer: usize,
    secrets: &[Vec<u64>],
    rng: &mut ShakeRng,
) -> (V3sProof, Vec<V3sOpening>) {
    loop {
        let mut ys = sample_blindings(shape, shamir.m, rng);
        let cheat = Cheat {
            blindings: Some(&ys),
            ..Cheat::default()
        };
        let out = deal_cheating(shape, shamir, dealer, secrets, &cheat, rng);
        ys.zeroize();
        if verify_public(shamir.m, shape, &out.0).is_ok() {
            return out;
        }
    }
}

/// One blinding vector per block, of width [`sigma_y`].
pub fn sample_blindings(shape: &Shape, m: ModCtx, rng: &mut ShakeRng) -> Vec<Vec<u64>> {
    shape
        .blocks
        .iter()
        .map(|b| {
            GaussianSampler::new(sigma_y(b.rows, b.dim, b.sigma_deal))
                .sample_vec_mod_q(m, b.rows, rng)
        })
        .collect()
}

/// The most general dealer. It deals once, whatever the proof looks like.
///
/// The random values are drawn in this order: for each block the coefficients of `x`, then of
/// `y` (sampled first for all blocks when `cheat.blindings` is `None`); the masks and their
/// coefficients; one salt per party.
pub fn deal_cheating(
    shape: &Shape,
    shamir: &ShamirCtx,
    dealer: usize,
    secrets: &[Vec<u64>],
    cheat: &Cheat,
    rng: &mut ShakeRng,
) -> (V3sProof, Vec<V3sOpening>) {
    let n = shamir.n;
    assert!(
        shape.well_formed(n),
        "a dealing has non-empty blocks of one row count and one degree below n"
    );
    assert_eq!(secrets.len(), shape.blocks.len());
    let mut sampled = Vec::new();
    let ys: &[Vec<u64>] = match cheat.blindings {
        Some(ys) => ys,
        None => {
            sampled = sample_blindings(shape, shamir.m, rng);
            &sampled
        }
    };
    assert_eq!(ys.len(), shape.blocks.len());
    let m = shamir.m;
    let zq = Zq62::new(m.q);
    let (rows, degree) = (shape.rows(), shape.degree());
    let width = degree + 1;

    // 1. The sharings.
    let mut x_shares = Vec::with_capacity(shape.blocks.len());
    let mut y_shares = Vec::with_capacity(shape.blocks.len());
    let mut x_coeffs = Vec::with_capacity(shape.blocks.len());
    let mut y_coeffs = Vec::with_capacity(shape.blocks.len());
    for (b, block) in shape.blocks.iter().enumerate() {
        assert_eq!(secrets[b].len(), block.dim);
        assert_eq!(ys[b].len(), rows);
        let (mut xs, xc) = shamir.share_with_coeffs(&secrets[b], degree, rng);
        if let Some(t) = cheat.tamper {
            t(b, &mut xs);
        }
        let (mut yshares, yc) = shamir.share_with_coeffs(&ys[b], degree, rng);
        if let Some(t) = cheat.tamper_blinding {
            t(b, &mut yshares);
        }
        x_shares.push(xs);
        y_shares.push(yshares);
        x_coeffs.push(xc);
        y_coeffs.push(yc);
    }
    let mut mu: Vec<u64> = (0..shape.masked)
        .map(|_| rng.next_mod_q(m.q, m.q_bits))
        .collect();
    let (mut m_shares, mut m_coeffs) = shamir.share_with_coeffs(&mu, degree, rng);
    mu.zeroize();
    if let Some(t) = cheat.tamper_masks {
        t(&mut m_shares);
    }

    // 2. The commitment.
    let salts: Vec<[u8; 32]> = (0..n).map(|_| rng.next_bytes32()).collect();
    let mut openings: Vec<V3sOpening> = (0..n)
        .map(|p| V3sOpening {
            x_shares: x_shares
                .iter_mut()
                .map(|blk| std::mem::take(&mut blk[p]))
                .collect(),
            y_shares: y_shares
                .iter_mut()
                .map(|blk| std::mem::take(&mut blk[p]))
                .collect(),
            m_share: std::mem::take(&mut m_shares[p]),
            salt: salts[p],
            path: MerklePath {
                index: p as u32,
                siblings: Vec::new(),
            },
        })
        .collect();
    let leaves: Vec<Hash> = openings
        .iter()
        .enumerate()
        .map(|(p, o)| {
            leaf_hash(
                shape.session,
                dealer,
                p,
                &o.salt,
                &o.x_shares,
                &o.y_shares,
                &o.m_share,
            )
        })
        .collect();
    let tree = MerkleTree::new(leaves).expect("non-empty validator set");
    let root = tree.root();
    for (p, o) in openings.iter_mut().enumerate() {
        o.path = tree.path(p as u32).expect("leaf exists");
    }
    let statement = shape.statement(shamir, dealer, &root);

    // 3. The masked combinations, coefficient by coefficient: g_c[l] = m_c[l] + sum_j gamma_c^j
    // z_j[l], by the same steps a receiver takes on its share. The coordinates are taken once,
    // last first; each step updates the `masked` accumulators of `width` coefficients.
    let gammas: Vec<Factor> = combination_points(m, &statement, shape.masked)
        .into_iter()
        .map(|g| zq.factor(g))
        .collect();
    let mut g = vec![0u64; shape.masked * width];
    for b in (0..shape.blocks.len()).rev() {
        for coeffs in [&y_coeffs[b], &x_coeffs[b]] {
            for row in coeffs.chunks_exact(width).rev() {
                for (acc, &gamma) in g.chunks_exact_mut(width).zip(&gammas) {
                    for (a, &z) in acc.iter_mut().zip(row) {
                        *a = combination_step(zq, gamma, *a, z);
                    }
                }
            }
        }
    }
    for (acc, mask) in g.chunks_exact_mut(width).zip(m_coeffs.chunks_exact(width)) {
        for (a, &mc) in acc.iter_mut().zip(mask) {
            *a = zq.add(csub(*a, zq.q), mc);
        }
    }
    m_coeffs.zeroize();
    if let Some(forge) = cheat.forge_g {
        forge(&mut g);
    }
    let dg = g_digest(&g);

    // 4-6. Per block: the matrix, the norm vector, and the projected combinations as
    // (D R) x_l + D y_l for the vectors x_l, y_l of the l-th coefficients.
    let mut blocks = Vec::with_capacity(shape.blocks.len());
    for (b, block) in shape.blocks.iter().enumerate() {
        let dim = block.dim;
        let matrix = Challenge::derive(&matrix_seed(&statement, &dg, b), rows, dim);
        let limbs = Limbs::with_bits(&secrets[b], zq.bits());
        let mut v0: Vec<u64> = (0..rows)
            .map(|r| zq.add(ternary::row_dot(zq, matrix.row(r), &limbs), ys[b][r]))
            .collect();
        if let Some(claim) = cheat.claim_v0 {
            claim(b, &mut v0);
        }
        let d = projection_challenge(m, &statement, &dg, b, &v0, shape.projected);
        // e[j * projected + c] = (D_c R)[j]: the columns of D fed row by row of R.
        let mut e = Accumulator::new(zq, dim, shape.projected);
        let mut d_column = vec![0u64; shape.projected];
        for (r, row) in matrix.entries().chunks_exact(dim).enumerate() {
            for (c, slot) in d_column.iter_mut().enumerate() {
                *slot = d[c * rows + r];
            }
            e.feed(row.iter().copied(), &d_column);
        }
        let mut u_full = vec![0u64; shape.projected * width];
        for (j, x_row) in x_coeffs[b].chunks_exact(width).enumerate() {
            for (acc, &ej) in u_full.chunks_exact_mut(width).zip(e.row(j)) {
                zq.mul_add_lazy(acc, zq.factor(ej), x_row);
            }
        }
        for (r, y_row) in y_coeffs[b].chunks_exact(width).enumerate() {
            for (c, acc) in u_full.chunks_exact_mut(width).enumerate() {
                zq.mul_add_lazy(acc, zq.factor(d[c * rows + r]), y_row);
            }
        }
        zq.finish_lazy(&mut u_full);
        // The constant terms are D_c (R x + y), which a receiver computes from v0.
        let u: Vec<u64> = u_full
            .chunks_exact(width)
            .flat_map(|poly| poly[1..].iter().copied())
            .collect();
        u_full.zeroize();
        blocks.push(BlockProof { v0, u });
    }
    for coeffs in x_coeffs.iter_mut().chain(&mut y_coeffs) {
        coeffs.zeroize();
    }
    sampled.zeroize();
    (V3sProof { root, g, blocks }, openings)
}

/// `||v0||_2` of the centred lift.
pub fn projection_norm(m: ModCtx, v0: &[u64]) -> f64 {
    v0.iter()
        .map(|&z| {
            let c = m.to_centered(z) as f64;
            c * c
        })
        .sum::<f64>()
        .sqrt()
}

/// Whether every part of a proof has the length the shape gives it and every element is
/// below `q`.
fn proof_in_shape(m: ModCtx, shape: &Shape, proof: &V3sProof) -> bool {
    let rows = shape.rows();
    let Some((g_len, u_len)) = shape.lens() else {
        return false;
    };
    if proof.g.len() != g_len
        || proof.blocks.len() != shape.blocks.len()
        || proof.g.iter().any(|&c| c >= m.q)
    {
        return false;
    }
    proof.blocks.iter().all(|part| {
        part.v0.len() == rows
            && part.u.len() == u_len
            && part.v0.iter().chain(&part.u).all(|&c| c < m.q)
    })
}

/// The checks every party can make on a proof without a share: the shape of every part, the
/// range of every element, and the norm of every block's norm vector.
pub fn verify_public(m: ModCtx, shape: &Shape, proof: &V3sProof) -> Result<(), V3sError> {
    if !proof_in_shape(m, shape, proof) {
        return Err(V3sError::Malformed);
    }
    for (block, part) in shape.blocks.iter().zip(&proof.blocks) {
        if projection_norm(m, &part.v0) > norm_bound(block.rows, block.dim, block.sigma_deal) {
            return Err(V3sError::NormBoundExceeded);
        }
    }
    Ok(())
}

/// The public check and party `party`'s check of its own opening.
pub fn verify_opening(
    shape: &Shape,
    shamir: &ShamirCtx,
    dealer: usize,
    party: usize,
    proof: &V3sProof,
    opening: &V3sOpening,
) -> Result<(), V3sError> {
    verify_public(shamir.m, shape, proof)?;
    verify_share(shape, shamir, dealer, party, proof, opening)
}

/// The per-party part of [`verify_opening`], for a proof whose public check already passed.
pub fn verify_share(
    shape: &Shape,
    shamir: &ShamirCtx,
    dealer: usize,
    party: usize,
    proof: &V3sProof,
    opening: &V3sOpening,
) -> Result<(), V3sError> {
    let point = PartyPoint::new(shamir, party, shape.degree());
    let share = DealtShare {
        dealer,
        proof,
        opening,
    };
    verify_shares(shape, shamir, &point, &[share])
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
    /// degree below `n`.
    pub fn new(shamir: &ShamirCtx, party: usize, degree: usize) -> Self {
        let powers = match shamir.alphas.get(party) {
            Some(&alpha) if degree < shamir.n => Zq62::new(shamir.m.q).powers(alpha, degree + 1),
            _ => Vec::new(),
        };
        Self { party, powers }
    }
}

/// One dealer's proof and the opening it gave the checking party.
#[derive(Clone, Copy)]
pub struct DealtShare<'a> {
    pub dealer: usize,
    pub proof: &'a V3sProof,
    pub opening: &'a V3sOpening,
}

/// [`verify_share`] for the shares several dealers gave one party in one session. Each verdict
/// is the one that share gets alone; only the work is shared: the matrices of the dealers are
/// read side by side, a few at a time.
pub fn verify_shares(
    shape: &Shape,
    shamir: &ShamirCtx,
    point: &PartyPoint,
    shares: &[DealtShare],
) -> Vec<Result<(), V3sError>> {
    let party = point.party;
    let (rows, degree) = (shape.rows(), shape.degree());
    // A shape no dealing has, or a point made for another degree, checks nothing: refuse.
    if !shape.well_formed(shamir.n) || point.powers.len() != degree + 1 {
        return shares.iter().map(|_| Err(V3sError::Malformed)).collect();
    }
    let width = degree + 1;
    let m = shamir.m;
    let zq = Zq62::new(m.q);
    let mut verdicts: Vec<Result<(), V3sError>> = shares
        .iter()
        .map(|s| committed_share(shape, shamir, s.dealer, party, s.proof, s.opening))
        .collect();

    // (b) The masked combinations of the party's values against g at its point.
    let mut statements: Vec<Hash> = vec![[0u8; 32]; shares.len()];
    for (i, s) in shares.iter().enumerate() {
        if verdicts[i].is_err() {
            continue;
        }
        statements[i] = shape.statement(shamir, s.dealer, &s.proof.root);
        let gammas: Vec<Factor> = combination_points(m, &statements[i], shape.masked)
            .into_iter()
            .map(|g| zq.factor(g))
            .collect();
        let mut acc = vec![0u64; shape.masked];
        for b in (0..shape.blocks.len()).rev() {
            for &z in s.opening.y_shares[b]
                .iter()
                .rev()
                .chain(s.opening.x_shares[b].iter().rev())
            {
                for (a, &gamma) in acc.iter_mut().zip(&gammas) {
                    *a = combination_step(zq, gamma, *a, z);
                }
            }
        }
        let mut ok = true;
        for (c, (&a, &mask)) in acc.iter().zip(&s.opening.m_share).enumerate() {
            let at_point = zq.dot_fixed(&point.powers, &s.proof.g[c * width..(c + 1) * width]);
            ok &= zq.add(csub(a, zq.q), mask) == at_point;
        }
        acc.zeroize();
        if !ok {
            verdicts[i] = Err(V3sError::CombinationMismatch);
        }
    }

    // (c) The projected combinations of R x_i + y_i against D v0 + u at the party's point.
    let live: Vec<usize> = (0..shares.len()).filter(|&i| verdicts[i].is_ok()).collect();
    let digests: Vec<Hash> = live.iter().map(|&i| g_digest(&shares[i].proof.g)).collect();
    let mut ok = vec![true; live.len()];
    for (b, block) in shape.blocks.iter().enumerate() {
        for (group, at) in live
            .chunks(shake_lanes::width())
            .zip((0..live.len()).step_by(shake_lanes::width()))
        {
            let seeds: Vec<Hash> = group
                .iter()
                .enumerate()
                .map(|(l, &i)| matrix_seed(&statements[i], &digests[at + l], b))
                .collect();
            let mut matrices = MatrixRows::new(&seeds, block.dim);
            let limbs: Vec<Limbs> = group
                .iter()
                .map(|&i| Limbs::with_bits(&shares[i].opening.x_shares[b], zq.bits()))
                .collect();
            // diff[l][r] = (R x_i + y_i - v0)[r] for the l-th dealer of the group.
            let mut diff = vec![0u64; group.len() * rows];
            for r in 0..rows {
                let matrix_rows = matrices.next_rows();
                for (l, &i) in group.iter().enumerate() {
                    let rx = ternary::row_dot(
                        zq,
                        &matrix_rows[l * block.dim..(l + 1) * block.dim],
                        &limbs[l],
                    );
                    let w = zq.add(rx, shares[i].opening.y_shares[b][r]);
                    diff[l * rows + r] = zq.sub(w, shares[i].proof.blocks[b].v0[r]);
                }
            }
            for (l, &i) in group.iter().enumerate() {
                let part = &shares[i].proof.blocks[b];
                let d = projection_challenge(
                    m,
                    &statements[i],
                    &digests[at + l],
                    b,
                    &part.v0,
                    shape.projected,
                );
                for c in 0..shape.projected {
                    let mut lhs = 0u64;
                    for (&dc, &w) in d[c * rows..(c + 1) * rows]
                        .iter()
                        .zip(&diff[l * rows..(l + 1) * rows])
                    {
                        lhs = zq.add(lhs, zq.mul(dc, w));
                    }
                    let rhs =
                        zq.dot_fixed(&point.powers[1..], &part.u[c * degree..(c + 1) * degree]);
                    ok[at + l] &= lhs == rhs;
                }
            }
            diff.zeroize();
        }
    }
    for (&i, ok) in live.iter().zip(ok) {
        if !ok {
            verdicts[i] = Err(V3sError::ProjectionMismatch);
        }
    }
    verdicts
}

/// The checks of [`verify_share`] that need no challenge: the shapes, the range of the party's
/// values and their place in the dealer's tree.
fn committed_share(
    shape: &Shape,
    shamir: &ShamirCtx,
    dealer: usize,
    party: usize,
    proof: &V3sProof,
    opening: &V3sOpening,
) -> Result<(), V3sError> {
    let m = shamir.m;
    let rows = shape.rows();
    // The receiver's own check does not rely on the public check having run before it.
    if !proof_in_shape(m, shape, proof) {
        return Err(V3sError::Malformed);
    }
    if opening.x_shares.len() != shape.blocks.len()
        || opening.y_shares.len() != shape.blocks.len()
        || opening.m_share.len() != shape.masked
        || shape
            .blocks
            .iter()
            .zip(opening.x_shares.iter().zip(&opening.y_shares))
            .any(|(b, (x, y))| x.len() != b.dim || y.len() != rows)
        || opening
            .x_shares
            .iter()
            .chain(&opening.y_shares)
            .flatten()
            .chain(&opening.m_share)
            .any(|&c| c >= m.q)
    {
        return Err(V3sError::Malformed);
    }
    let leaf = leaf_hash(
        shape.session,
        dealer,
        party,
        &opening.salt,
        &opening.x_shares,
        &opening.y_shares,
        &opening.m_share,
    );
    if opening.path.index != party as u32
        || !opening.path.verify(&proof.root, shamir.n as u32, leaf)
    {
        return Err(V3sError::InvalidMerkleOpening);
    }
    Ok(())
}

/// Wire size of a proof: the root and every element packed at `q_bits`, in the order `g`, then
/// `v0` and `u` of each block.
pub fn proof_wire_bytes(shape: &Shape, q_bits: u32) -> usize {
    let elements = shape.masked * (shape.degree() + 1)
        + shape.blocks.len() * (shape.rows() + shape.projected * shape.degree());
    32 + (elements * q_bits as usize).div_ceil(8)
}

/// Wire size of one party's opening: each block's `x` share and `y` share packed at `q_bits`,
/// the mask share, the salt, and the Merkle path with its index and length.
pub fn opening_wire_bytes(shape: &Shape, q_bits: u32, n: usize) -> usize {
    let packed = |count: usize| (count * q_bits as usize).div_ceil(8);
    let depth = (n.next_power_of_two().trailing_zeros()) as usize;
    shape
        .blocks
        .iter()
        .map(|b| packed(b.dim) + packed(b.rows))
        .sum::<usize>()
        + packed(shape.masked)
        + 32
        + 5
        + 32 * depth
}
