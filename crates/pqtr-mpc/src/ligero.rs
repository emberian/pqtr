//! Honest-committer pre-coin linear commitment over `GF(3329)` (`docs/horizon/04-precoin-commitment.md`
//! Theorem 3 and §4.2: Ligero interleaved Reed–Solomon linear-constraint commitment without the
//! proximity test).
//!
//! Before `Coin(0)` is revealed (`Round::Commit`), validator `who` arranges its `W` base-field
//! check inputs into `m_rows = ceil(W / 128)` rows of `L_SLOTS = 128` elements on the subgroup
//! `H_128` of 128th roots of unity in `GF(3329)*`, blinds each row by `(Y^128 - 1) r_r(Y)` with
//! `deg r_r < T_COLS = 39` uniform pads (giving `deg p_r < K_DEG = 167`), adds one extension-field
//! mask polynomial `p_mask(Y)` in `K[Y]` of degree `< Q_LEN = 294` whose sum over `H_128` is zero,
//! evaluates all rows on the `N_COLS = 12 * 256 = 3,072` points of `GF(3329)* \ H_256`, hashes each
//! column with a 32-byte salt, and posts the 32-byte Merkle root with its coin commitments.
//!
//! After `Coin(0)..Coin(L)` are revealed (`Round::Check`), `who` posts `q(Y) = p_mask(Y) + sum_r
//! Gamma_r(Y) p_r(Y)` (`294` coefficients in `K = GF(3329^13)`) together with the `39` salted
//! columns selected by Fiat–Shamir hashing `(session, who, root, transcript, values, q)` and their
//! shared-node Merkle multi-proof.
//!
//! Soundness for any validator honest when `Round::Commit` closes (`e = 0` codeword distance in
//! Lemma 4.8 of Ames–Hazay–Ishai–Venkitasubramaniam, ePrint 2022/1608):
//! - Altering any bound check value changes `U = sum_v rho_v * values[v]` except with probability
//!   `3329^-13 ≈ 2^-152.1` per random-oracle query over the Fiat–Shamir weights `rho_v`.
//! - Any `q' != q_true` of degree `<= 293` agrees with the committed columns on at most `293` of
//!   the `3,072` evaluation points, so `39` distinct columns catch `q' != q_true` except with
//!   probability at most `(293 / 3072)^39 < (293 / 3072)^39 ≈ 2^-132.2 < 2^-128` per query.
//! - Any `39` opened columns are masked by `39` independent uniform coefficients of `(Y^128 - 1)
//!   r_r(Y)` at points where `Y^128 != 1`, and `q(Y)` is masked by `p_mask(Y)` subject only to its
//!   slot sum `U`, so the opening reveals nothing beyond the posted check values.
use crate::{
    ext::{EXT_DEG, Ext},
    field::{F, Q},
    protocol::{Pid, Tape},
};
use pqtr_core::{Hash, merkle, sha3_256};
use sha3::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};
use std::{collections::BTreeSet, sync::LazyLock};
use zeroize::Zeroize;

/// Witness slots per row (`|H_128| = 128`).
pub const L_SLOTS: usize = 128;
/// Opened columns (`(293 / 3072)^39 ≈ 2^-132.2 < 2^-128`).
pub const T_COLS: usize = 39;
/// Row polynomial degree bound (`L_SLOTS + T_COLS = 167 <= 256`).
pub const K_DEG: usize = L_SLOTS + T_COLS;
/// Combined polynomial `q(Y)` coefficient count (`(L_SLOTS - 1) + (K_DEG - 1) + 1 = 294`).
pub const Q_LEN: usize = L_SLOTS + K_DEG - 1;
/// Cosets of `H_256` outside `H_256` (`3328 = 13 * 256`, cosets `1..=12`).
pub const N_COSETS: usize = 12;
/// Coset size (`|H_256| = 256`).
pub const COSET_LEN: usize = 256;
/// Total columns in the committed table (`12 * 256 = 3,072`).
pub const N_COLS: usize = N_COSETS * COSET_LEN;
/// Padded binary Merkle tree leaf capacity (`2^12 = 4,096 >= 3,072`).
const TREE_CAP: usize = 4096;
/// Bytes of each column's random salt.
pub const COL_SALT: usize = 32;

struct Tables {
    /// Powers `omega_256^k` for `k = 0..256` (`omega_256 = 3^13 mod 3329`, order 256).
    w256: [F; 256],
    /// Powers `omega_128^k` for `k = 0..128` (`omega_128 = omega_256^2`, order 128).
    w128: [F; 128],
    /// `G^(c * k)` for `c in 0..12` (representing coset `c + 1`), `k in 0..256`.
    coset_pow: [[F; 256]; N_COSETS],
    /// `G^(-(c + 1) * k)` for `c in 0..2` (cosets 1 and 2), `k in 0..256`.
    coset_inv_12: [[F; 256]; 2],
    /// `xi[c] = (G^(c + 1))^256` for `c in 0..12` (13th roots of unity `!= 1`).
    xi: [F; N_COSETS],
    /// `(xi[1] - xi[0])^-1` for recovering `q[256..294]` from cosets 1 and 2.
    inv_xi_diff: F,
    /// `256^-1 mod 3329` and `128^-1 mod 3329`.
    inv256: F,
    inv128: F,
}

static TABLES: LazyLock<Tables> = LazyLock::new(|| {
    let g = F(3);
    debug_assert_eq!(g.pow(1664), F(Q - 1));
    debug_assert_ne!(g.pow(256), F(1));
    let omega256 = g.pow(13);
    debug_assert_eq!(omega256.pow(128), F(Q - 1));
    let omega128 = omega256 * omega256;
    let mut w256 = [F(1); 256];
    for k in 1..256 {
        w256[k] = w256[k - 1] * omega256;
    }
    let mut w128 = [F(1); 128];
    for k in 1..128 {
        w128[k] = w128[k - 1] * omega128;
    }
    let mut coset_pow = [[F(1); 256]; N_COSETS];
    let mut xi = [F(1); N_COSETS];
    for c in 0..N_COSETS {
        let shift = g.pow((c + 1) as u16);
        for k in 1..256 {
            coset_pow[c][k] = coset_pow[c][k - 1] * shift;
        }
        xi[c] = coset_pow[c][255] * shift;
    }
    let mut coset_inv_12 = [[F(1); 256]; 2];
    for c in 0..2 {
        let inv_shift = g.pow((c + 1) as u16).inv();
        for k in 1..256 {
            coset_inv_12[c][k] = coset_inv_12[c][k - 1] * inv_shift;
        }
    }
    let inv_xi_diff = (xi[1] - xi[0]).inv();
    Tables {
        w256,
        w128,
        coset_pow,
        coset_inv_12,
        xi,
        inv_xi_diff,
        inv256: F(256).inv(),
        inv128: F(128).inv(),
    }
});

/// In-place radix-2 Cooley–Tukey FFT of length `2^LOG` (`128` or `256`) over `roots`.
fn fft_in_place<const LOG: usize>(a: &mut [F], roots: &[F], inverse: bool) {
    let n = 1usize << LOG;
    debug_assert_eq!(a.len(), n);
    let mut j = 0usize;
    for i in 1..n {
        let mut bit = n >> 1;
        while j & bit != 0 {
            j ^= bit;
            bit >>= 1;
        }
        j ^= bit;
        if i < j {
            a.swap(i, j);
        }
    }
    for s in 1..=LOG {
        let m = 1usize << s;
        let half = m >> 1;
        let step = n / m;
        for base in (0..n).step_by(m) {
            for k in 0..half {
                let idx = if inverse { (m - k) % m * step } else { k * step };
                let w = roots[idx];
                let u = a[base + k];
                let v = a[base + k + half] * w;
                a[base + k] = u + v;
                a[base + k + half] = u - v;
            }
        }
    }
}

fn fft256(a: &mut [F; 256]) {
    fft_in_place::<8>(a, &TABLES.w256, false);
}

fn ifft256(a: &mut [F; 256]) {
    let t = &*TABLES;
    fft_in_place::<8>(a, &t.w256, true);
    for x in a.iter_mut() {
        *x = *x * t.inv256;
    }
}

fn ifft128(a: &mut [F; 128]) {
    let t = &*TABLES;
    fft_in_place::<7>(a, &t.w128, true);
    for x in a.iter_mut() {
        *x = *x * t.inv128;
    }
}

/// Evaluate `poly` (`len <= 256`) on coset `c` (`0..12`, representing `G^(c+1) * H_256`).
fn eval_coset_short(poly: &[F], c: usize) -> [F; 256] {
    let pow = &TABLES.coset_pow[c];
    let mut buf = [F(0); 256];
    for (k, &v) in poly.iter().enumerate() {
        buf[k] = v * pow[k];
    }
    fft256(&mut buf);
    buf
}

/// Evaluate `poly` (`len == Q_LEN == 294`) on coset `c` (`0..12`) using `Y^256 = xi[c]`.
fn eval_coset_q(poly: &[F; Q_LEN], c: usize) -> [F; 256] {
    let t = &*TABLES;
    let xi = t.xi[c];
    let pow = &t.coset_pow[c];
    let mut buf = [F(0); 256];
    for k in 0..Q_LEN - 256 {
        buf[k] = (poly[k] + xi * poly[256 + k]) * pow[k];
    }
    for k in Q_LEN - 256..256 {
        buf[k] = poly[k] * pow[k];
    }
    fft256(&mut buf);
    buf
}

/// Pack `v` as canonical 12-bit little-endian values (`ceil(12 * len / 8)` bytes).
pub fn pack_fields_bytes(len: usize) -> usize {
    (12 * len).div_ceil(8)
}

pub fn pack_fields(v: &[F]) -> Vec<u8> {
    let mut out = Vec::with_capacity(pack_fields_bytes(v.len()));
    for pair in v.chunks(2) {
        let x = pair[0].0;
        if pair.len() == 2 {
            let y = pair[1].0;
            out.push(x as u8);
            out.push(((x >> 8) | (y << 4)) as u8);
            out.push((y >> 4) as u8);
        } else {
            out.push(x as u8);
            out.push((x >> 8) as u8);
        }
    }
    out
}

pub fn unpack_fields(bytes: &[u8], len: usize) -> Option<Vec<F>> {
    if bytes.len() != pack_fields_bytes(len) {
        return None;
    }
    let mut out = Vec::with_capacity(len);
    let pairs = len / 2;
    for i in 0..pairs {
        let b0 = bytes[3 * i] as u16;
        let b1 = bytes[3 * i + 1] as u16;
        let b2 = bytes[3 * i + 2] as u16;
        let x = b0 | ((b1 & 0x0f) << 8);
        let y = (b1 >> 4) | (b2 << 4);
        if x >= Q || y >= Q {
            return None;
        }
        out.push(F(x));
        out.push(F(y));
    }
    if len % 2 == 1 {
        let b0 = bytes[3 * pairs] as u16;
        let b1 = bytes[3 * pairs + 1] as u16;
        if b1 & 0xf0 != 0 {
            return None;
        }
        let x = b0 | ((b1 & 0x0f) << 8);
        if x >= Q {
            return None;
        }
        out.push(F(x));
    }
    Some(out)
}

fn col_leaf(session: &Hash, who: Pid, col: u16, salt: &[u8; COL_SALT], evals: &[F]) -> Hash {
    let packed = pack_fields(evals);
    let mut data = Vec::with_capacity(28 + 32 + 8 + 2 + COL_SALT + packed.len());
    data.extend_from_slice(b"pqtr/mpc/v2/pk-ligero-col");
    data.extend_from_slice(session);
    data.extend_from_slice(&(who as u64).to_le_bytes());
    data.extend_from_slice(&col.to_le_bytes());
    data.extend_from_slice(salt);
    data.extend_from_slice(&packed);
    merkle::leaf(&data)
}

fn empty_col_leaf() -> Hash {
    merkle::leaf(b"pqtr/mpc/v2/pk-ligero-empty")
}

/// Complete binary Merkle tree of `TREE_CAP = 4096` leaves supporting minimal deduplicated
/// multi-proofs for `T_COLS` sorted leaf indices.
struct MultiTree {
    /// `nodes[1]` is the root; `nodes[TREE_CAP + i]` is leaf `i`.
    nodes: Vec<Hash>,
}

impl MultiTree {
    fn new(leaves: Vec<Hash>) -> Self {
        assert_eq!(leaves.len(), N_COLS);
        let pad = empty_col_leaf();
        let mut nodes = vec![[0u8; 32]; 2 * TREE_CAP];
        nodes[TREE_CAP..TREE_CAP + N_COLS].copy_from_slice(&leaves);
        for slot in &mut nodes[TREE_CAP + N_COLS..] {
            *slot = pad;
        }
        for i in (1..TREE_CAP).rev() {
            nodes[i] = sha3_256(&[b"pqtr/mpc/v2/pk-ligero-node", &nodes[2 * i], &nodes[2 * i + 1]]);
        }
        Self { nodes }
    }

    fn root(&self) -> Hash {
        self.nodes[1]
    }

    /// Minimal sibling hashes to open `indices` (strictly ascending in `0..N_COLS`), emitted level
    /// by level from the leaves up so verification is one deterministic pass.
    fn open_many(&self, indices: &[u16]) -> Vec<Hash> {
        let mut cur: Vec<usize> = indices.iter().map(|&i| TREE_CAP + i as usize).collect();
        let mut proof = Vec::new();
        while cur[0] > 1 {
            let mut next = Vec::with_capacity(cur.len());
            let mut i = 0;
            while i < cur.len() {
                let node = cur[i];
                let sib = node ^ 1;
                if i + 1 < cur.len() && cur[i + 1] == sib {
                    i += 2;
                } else {
                    proof.push(self.nodes[sib]);
                    i += 1;
                }
                next.push(node >> 1);
            }
            cur = next;
        }
        proof
    }
}

fn verify_many(root: &Hash, indices: &[u16], leaves: &[Hash], proof: &[Hash]) -> bool {
    if indices.len() != leaves.len() || indices.is_empty() {
        return false;
    }
    if indices.windows(2).any(|w| w[0] >= w[1]) || indices.iter().any(|&i| i as usize >= N_COLS) {
        return false;
    }
    let mut cur: Vec<(usize, Hash)> = indices
        .iter()
        .zip(leaves)
        .map(|(&i, &h)| (TREE_CAP + i as usize, h))
        .collect();
    let mut cursor = 0usize;
    while cur[0].0 > 1 {
        let mut next = Vec::with_capacity(cur.len());
        let mut i = 0;
        while i < cur.len() {
            let (node, h) = cur[i];
            let sib = node ^ 1;
            let (left, right) = if i + 1 < cur.len() && cur[i + 1].0 == sib {
                let h_right = cur[i + 1].1;
                i += 2;
                (h, h_right)
            } else {
                let Some(&sib_h) = proof.get(cursor) else {
                    return false;
                };
                cursor += 1;
                i += 1;
                if node & 1 == 0 { (h, sib_h) } else { (sib_h, h) }
            };
            let parent = sha3_256(&[b"pqtr/mpc/v2/pk-ligero-node", &left, &right]);
            next.push((node >> 1, parent));
        }
        cur = next;
    }
    cursor == proof.len() && cur.len() == 1 && &cur[0].1 == root
}

/// Public opening posted in `Round::Check` proving that the validator's bound check values equal
/// the public linear combination of the witness vector it committed to in `Round::Commit`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrecoinOpening {
    /// Additional bound/degree-checked linear combinations (`[phi_dbl, phi_mr]`).
    pub extra: Vec<Ext>,
    /// Combined polynomial `q(Y)` of degree `< Q_LEN` over `K = GF(3329^13)`.
    pub q: Vec<Ext>,
    /// `T_COLS` strictly ascending column indices in `0..N_COLS`.
    pub indices: Vec<u16>,
    /// Random salts of the `T_COLS` opened columns.
    pub salts: Vec<[u8; COL_SALT]>,
    /// Column evaluations (`m_rows + EXT_DEG` base-field elements per column).
    pub columns: Vec<Vec<F>>,
    /// Deduplicated Merkle multi-proof hashes opening the `T_COLS` column leaves to `root`.
    pub multiproof: Vec<Hash>,
}

impl PrecoinOpening {
    pub fn well_formed(&self) -> bool {
        self.extra.iter().all(|e| e.0.iter().all(|x| x.0 < Q))
            && self.q.len() == Q_LEN
            && self.q.iter().all(|e| e.0.iter().all(|x| x.0 < Q))
            && self.indices.len() == T_COLS
            && self.indices.windows(2).all(|w| w[0] < w[1])
            && self.indices.iter().all(|&i| (i as usize) < N_COLS)
            && self.salts.len() == T_COLS
            && self.columns.len() == T_COLS
            && self.columns.iter().all(|c| c.iter().all(|x| x.0 < Q))
    }

    /// Exact packed wire bytes of this opening on the chain.
    pub fn wire_bytes(&self) -> usize {
        let extra_bytes = pack_fields_bytes(self.extra.len() * EXT_DEG);
        let q_bytes = pack_fields_bytes(self.q.len() * EXT_DEG);
        let idx_bytes = 2 * self.indices.len();
        let salt_bytes = COL_SALT * self.salts.len();
        let col_bytes: usize = self.columns.iter().map(|c| pack_fields_bytes(c.len())).sum();
        let proof_bytes = 2 + 32 * self.multiproof.len();
        extra_bytes + q_bytes + idx_bytes + salt_bytes + col_bytes + proof_bytes
    }
}

/// Prover state kept by a validator between `Round::Commit` and `Round::Check`, then zeroized at
/// `Round::Erase`.
pub struct PrecoinState {
    root: Hash,
    m_rows: usize,
    /// `m_rows * 512`: evaluations of `p_r(Y)` on cosets 1 (`0..256`) and 2 (`256..512`).
    p_c12: Vec<F>,
    /// `Q_LEN` coefficients of `p_mask(Y)` in `K[Y]`.
    mask_poly: Vec<Ext>,
    /// `N_COLS` columns, each of length `m_rows + EXT_DEG`.
    columns: Vec<Vec<F>>,
    salts: Vec<[u8; COL_SALT]>,
    tree: MultiTree,
}

impl Drop for PrecoinState {
    fn drop(&mut self) {
        self.wipe();
    }
}

impl PrecoinState {
    pub fn wipe(&mut self) {
        self.p_c12.zeroize();
        self.p_c12.clear();
        self.mask_poly.zeroize();
        self.mask_poly.clear();
        for col in &mut self.columns {
            col.zeroize();
        }
        self.columns.clear();
        self.salts.zeroize();
        self.salts.clear();
    }

    pub fn root(&self) -> Hash {
        self.root
    }

    /// Deterministically commit to `witness` using randomness derived from `(session, seed)`.
    pub fn commit(session: &Hash, who: Pid, seed: &[u8; 32], witness: &[F]) -> (Hash, Self) {
        let _ = &*TABLES;
        let m_rows = witness.len().div_ceil(L_SLOTS).max(1);
        let total_rows = m_rows + EXT_DEG;
        let mut tape = Tape::new(session, seed, b"pk-precoin");
        let mut columns = vec![vec![F(0); total_rows]; N_COLS];
        let mut p_c12 = vec![F(0); m_rows * 512];

        for r in 0..m_rows {
            let mut slot_vals = [F(0); L_SLOTS];
            let start = r * L_SLOTS;
            let end = witness.len().min(start + L_SLOTS);
            if start < end {
                slot_vals[..end - start].copy_from_slice(&witness[start..end]);
            }
            ifft128(&mut slot_vals);
            let mut poly = [F(0); K_DEG];
            poly[..L_SLOTS].copy_from_slice(&slot_vals);
            for j in 0..T_COLS {
                let mu = tape.field();
                poly[j] = poly[j] - mu;
                poly[L_SLOTS + j] = mu;
            }
            for c in 0..N_COSETS {
                let ev = eval_coset_short(&poly, c);
                if c < 2 {
                    p_c12[r * 512 + c * 256..r * 512 + (c + 1) * 256].copy_from_slice(&ev);
                }
                let base = c * COSET_LEN;
                for (j, &v) in ev.iter().enumerate() {
                    columns[base + j][r] = v;
                }
            }
        }

        // Mask row in K[Y] of degree < Q_LEN with sum_{zeta in H_128} p_mask(zeta) = 0, i.e.,
        // M_0 + M_128 + M_256 = 0 (since 0, 128, 256 are the multiples of 128 below 294).
        let mut mask_poly = vec![Ext::ZERO; Q_LEN];
        for coeff in &mut mask_poly[1..] {
            for limb in &mut coeff.0 {
                *limb = tape.field();
            }
        }
        mask_poly[0] = Ext::ZERO - mask_poly[128] - mask_poly[256];
        for limb in 0..EXT_DEG {
            let mut limb_poly = [F(0); Q_LEN];
            for (k, c) in mask_poly.iter().enumerate() {
                limb_poly[k] = c.0[limb];
            }
            for c in 0..N_COSETS {
                let ev = eval_coset_q(&limb_poly, c);
                let base = c * COSET_LEN;
                for (j, &v) in ev.iter().enumerate() {
                    columns[base + j][m_rows + limb] = v;
                }
            }
            limb_poly.zeroize();
        }

        let salts: Vec<[u8; COL_SALT]> = (0..N_COLS).map(|_| tape.bytes32()).collect();
        let leaves: Vec<Hash> = (0..N_COLS)
            .map(|col| col_leaf(session, who, col as u16, &salts[col], &columns[col]))
            .collect();
        let tree = MultiTree::new(leaves);
        let root = tree.root();
        (
            root,
            Self {
                root,
                m_rows,
                p_c12,
                mask_poly,
                columns,
                salts,
                tree,
            },
        )
    }

    /// Produce the public linear-combination opening for `coeffs` (length `W`, matching `witness`).
    pub fn open(
        &self,
        session: &Hash,
        who: Pid,
        transcript: &Hash,
        bound_values: &[Ext],
        coeffs: &[Ext],
    ) -> PrecoinOpening {
        let t = &*TABLES;
        // Accumulate Q(alpha) = sum_r Gamma_r(alpha) * p_r(alpha) on cosets 1 and 2 (512 points),
        // coordinatewise across the 13 limbs of K.
        let mut acc = vec![[0u64; 512]; EXT_DEG];
        for r in 0..self.m_rows {
            let start = r * L_SLOTS;
            let end = coeffs.len().min(start + L_SLOTS);
            let p12 = &self.p_c12[r * 512..(r + 1) * 512];
            for limb in 0..EXT_DEG {
                let mut g_poly = [F(0); L_SLOTS];
                for i in start..end {
                    g_poly[i - start] = coeffs[i].0[limb];
                }
                if g_poly.iter().all(|&x| x == F(0)) {
                    continue;
                }
                ifft128(&mut g_poly);
                let g1 = eval_coset_short(&g_poly, 0);
                let g2 = eval_coset_short(&g_poly, 1);
                let dst = &mut acc[limb];
                for j in 0..256 {
                    dst[j] += g1[j].0 as u64 * p12[j].0 as u64;
                    dst[256 + j] += g2[j].0 as u64 * p12[256 + j].0 as u64;
                }
            }
        }

        let mut q = self.mask_poly.clone();
        for (limb, limb_acc) in acc.iter().enumerate() {
            let mut ev1 = [F(0); 256];
            let mut ev2 = [F(0); 256];
            for j in 0..256 {
                ev1[j] = F::reduce_u64(limb_acc[j]);
                ev2[j] = F::reduce_u64(limb_acc[256 + j]);
            }
            ifft256(&mut ev1);
            ifft256(&mut ev2);
            for k in 0..256 {
                let a_k = ev1[k] * t.coset_inv_12[0][k];
                let b_k = ev2[k] * t.coset_inv_12[1][k];
                let hi_k = (b_k - a_k) * t.inv_xi_diff;
                let lo_k = a_k - t.xi[0] * hi_k;
                q[k].0[limb] = q[k].0[limb] + lo_k;
                if 256 + k < Q_LEN {
                    q[256 + k].0[limb] = q[256 + k].0[limb] + hi_k;
                }
            }
        }

        let indices = sample_column_indices(session, who, &self.root, transcript, bound_values, &q);
        let salts = indices.iter().map(|&i| self.salts[i as usize]).collect();
        let columns = indices
            .iter()
            .map(|&i| self.columns[i as usize].clone())
            .collect();
        let multiproof = self.tree.open_many(&indices);
        PrecoinOpening {
            extra: Vec::new(),
            q,
            indices,
            salts,
            columns,
            multiproof,
        }
    }
}

/// Fiat–Shamir weights `rho` combining a validator's bound check values into one target `U` in `K`.
pub fn binding_weights(
    session: &Hash,
    who: Pid,
    root: &Hash,
    transcript: &Hash,
    bound_values: &[Ext],
) -> Vec<Ext> {
    let mut val_bytes = Vec::with_capacity(bound_values.len() * 20);
    for v in bound_values {
        val_bytes.extend_from_slice(&v.encode());
    }
    Ext::sample_shake(
        b"pqtr/mpc/v2/pk-ligero-rho",
        &[session, &(who as u64).to_le_bytes(), root, transcript, &val_bytes],
        bound_values.len(),
    )
}

fn sample_column_indices(
    session: &Hash,
    who: Pid,
    root: &Hash,
    transcript: &Hash,
    bound_values: &[Ext],
    q: &[Ext],
) -> Vec<u16> {
    let mut h = Shake256::default();
    h.update(b"pqtr/mpc/v2/pk-ligero-chal");
    h.update(session);
    h.update(&(who as u64).to_le_bytes());
    h.update(root);
    h.update(transcript);
    for v in bound_values {
        h.update(&v.encode());
    }
    for c in q {
        h.update(&c.encode());
    }
    let mut reader = h.finalize_xof();
    let mut picked = BTreeSet::new();
    let mut buf = [0u8; 64];
    let limit = (u16::MAX as usize / N_COLS) * N_COLS;
    while picked.len() < T_COLS {
        reader.read(&mut buf);
        for pair in buf.chunks_exact(2) {
            let v = u16::from_le_bytes([pair[0], pair[1]]) as usize;
            if v < limit {
                picked.insert((v % N_COLS) as u16);
                if picked.len() == T_COLS {
                    break;
                }
            }
        }
    }
    picked.into_iter().collect()
}

fn eval_ext_poly(poly: &[Ext], x: F) -> Ext {
    poly.iter().rev().fold(Ext::ZERO, |acc, &c| acc.scale(x) + c)
}

/// Publicly verify `opening` against `root`, `bound_values`, target sum `target`, and witness
/// linear coefficients `coeffs` (length `W`).
pub fn verify_opening(
    session: &Hash,
    who: Pid,
    root: &Hash,
    transcript: &Hash,
    bound_values: &[Ext],
    target: Ext,
    coeffs: &[Ext],
    opening: &PrecoinOpening,
) -> bool {
    let t = &*TABLES;
    let m_rows = coeffs.len().div_ceil(L_SLOTS).max(1);
    let total_rows = m_rows + EXT_DEG;
    if !opening.well_formed() || opening.columns.iter().any(|c| c.len() != total_rows) {
        return false;
    }
    // 1. Slot sum over H_128: sum_{zeta in H_128} q(zeta) = 128 * (q_0 + q_128 + q_256).
    let slot_sum = (opening.q[0] + opening.q[128] + opening.q[256]).scale(F(L_SLOTS as u16));
    if slot_sum != target {
        return false;
    }
    // 2. Fiat-Shamir column indices and Merkle multi-proof.
    let expected = sample_column_indices(session, who, root, transcript, bound_values, &opening.q);
    if opening.indices != expected {
        return false;
    }
    let leaves: Vec<Hash> = opening
        .indices
        .iter()
        .zip(&opening.salts)
        .zip(&opening.columns)
        .map(|((&col, salt), evals)| col_leaf(session, who, col, salt, evals))
        .collect();
    if !verify_many(root, &opening.indices, &leaves, &opening.multiproof) {
        return false;
    }
    // 3. Evaluate Gamma_r(x_ci) via the H_128 barycentric formula
    //    L_s(x) = (x^128 - 1) / 128 * w128[s] / (x - w128[s])
    //    so sum_r Gamma_r(x) * col[r] = sum_{r, s} (col[r] * L_s(x)) * coeffs[r * 128 + s].
    let points: Vec<F> = opening
        .indices
        .iter()
        .map(|&idx| {
            let c = idx as usize / COSET_LEN;
            let j = idx as usize % COSET_LEN;
            t.coset_pow[c][1] * t.w256[j]
        })
        .collect();

    for (ci, &x) in points.iter().enumerate() {
        let num = (x.pow(L_SLOTS as u16) - F(1)) * t.inv128;
        let lag: [F; L_SLOTS] = std::array::from_fn(|s| num * t.w128[s] * (x - t.w128[s]).inv());
        let col = &opening.columns[ci];
        let mut acc = [0u64; EXT_DEG];
        for (limb, a) in acc.iter_mut().enumerate() {
            *a = col[m_rows + limb].0 as u64;
        }
        for r in 0..m_rows {
            let start = r * L_SLOTS;
            let end = coeffs.len().min(start + L_SLOTS);
            let cr = col[r];
            if cr == F(0) {
                continue;
            }
            for i in start..end {
                let w = (cr * lag[i - start]).0 as u64;
                let c = &coeffs[i].0;
                for limb in 0..EXT_DEG {
                    acc[limb] += w * c[limb].0 as u64;
                }
            }
        }
        let rhs = Ext(acc.map(F::reduce_u64));
        if eval_ext_poly(&opening.q, x) != rhs {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_rejects_altered_target_or_column() {
        let session = [0x42; 32];
        let seed = [0x19; 32];
        let transcript = [0x77; 32];
        let w_len = 700;
        let mut tape = Tape::new(&session, &seed, b"test-w");
        let witness: Vec<F> = (0..w_len).map(|_| tape.field()).collect();
        let (root, state) = PrecoinState::commit(&session, 3, &seed, &witness);

        let coeffs = Ext::sample_shake(b"test-coeffs", &[&session], w_len);
        let target = witness
            .iter()
            .zip(&coeffs)
            .fold(Ext::ZERO, |a, (&w, &c)| a + c.scale(w));
        let bound_values = vec![target];
        let opening = state.open(&session, 3, &transcript, &bound_values, &coeffs);
        assert!(verify_opening(
            &session,
            3,
            &root,
            &transcript,
            &bound_values,
            target,
            &coeffs,
            &opening
        ));

        // Any altered target (late-corrupted check vector) fails verification.
        let wrong_target = target + Ext::ONE;
        assert!(!verify_opening(
            &session,
            3,
            &root,
            &transcript,
            &[wrong_target],
            wrong_target,
            &coeffs,
            &opening
        ));

        // Any altered column value fails Merkle or polynomial verification.
        let mut bad_col = opening.clone();
        bad_col.columns[0][0] = bad_col.columns[0][0] + F(1);
        assert!(!verify_opening(
            &session,
            3,
            &root,
            &transcript,
            &bound_values,
            target,
            &coeffs,
            &bad_col
        ));
    }
}
