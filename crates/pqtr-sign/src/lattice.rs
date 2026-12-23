//! Regime A: Compact Module-LWE 1-post-decision-message threshold signatures
//! with attributable partial-signature blame, exact integer spectral-norm
//! challenge capping, durable pre-sign `Lock` quorums, and `Lemma X`
//! erasure-free adaptive corruption security.

use crate::SignError;
use pqtr_arith::zq32::{Fft32, Ntt32, Zq32};
use pqtr_core::{
    Hash,
    durable::Durable,
    keccak, shake256,
    sig::{SigningKey, VerifyKey as AuthVerifyKey},
    take,
};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

/// Seat index within a committee of `n = 3f + 1` validators.
pub type Seat = u16;

/// Cyclotomic ring degree `d`: `R_q = Z_q[X]/(X^256 + 1)`.
pub const D: usize = 256;
/// Module-LWE row rank `k` (`b = A s + e mod q` has `k` ring elements).
pub const K: usize = 6;
/// Module-LWE secret rank `l` (`s` and `z` have `l` ring elements).
pub const L: usize = 6;
/// Rows `k_0` of `B_0` in a seat's share commitment: the rank of the Module-SIS instance that
/// binds the seat to its share.
pub const K0: usize = 4;
/// Columns `m_r` of a seat's share commitment `(t_0, t_1) = (B_0 r, B_1 r + x)`, with `B_0` and
/// `B_1` uniform and `r` short: `K0 + L` ring equations in the `MR` unknowns of `r`.
///
/// Hiding. With `MR < K0 + L` the stacked matrix `[B_0; B_1]` has a left kernel of rank
/// `K0 + L - MR`, and a kernel vector `(v_0, v_1)` gives `<v_1, x> = <v_0, t_0> + <v_1, t_1>`
/// from the commitment alone: a linear form of every seat's share and, interpolated over
/// `f + 1` seats, of the key. At `MR = K0 + L` no form is left, but `r` is then determined by
/// `x`: the commitment is `K0 + L` Module-LWE rows with the share as their secret, and given
/// `f` other shares the share is the key. With `MR = K0 + L + h`, `[B_0; B_1] r` is itself a
/// Module-LWE sample of rank `h` in normal form (`h` coordinates of `r` are its secret, the
/// other `K0 + L` its error), and a commitment is pseudorandom whatever `x` is. `h = L` is the
/// rank the key `b = A s + e` rests on, with `K0 + L` rows where the key has `K`, and with the
/// same ratio of pool to key width in `r_z = r_p + c r_s` as in `z = p + c s`.
///
/// Binding. Two openings of one commitment differ by a kernel vector of `B_0` of Euclidean norm
/// at most twice [`bdlop_norm_bound_sq`]: Module-SIS of rank `K0` in `MR` columns. The bound
/// grows as the square root of `MR` and of the number of dealers. Binding carries the blame of
/// a wrong share, not unforgeability: [`verify`] reads no commitment.
///
/// Block sizes for both are in `docs/threshold-signing-checks/commitment.out`.
pub const MR: usize = K0 + 2 * L;

/// `q = 268,369,921 = 8190 * 2^15 + 1`: prime `< 2^28` supporting both complete
/// degree-256 negacyclic NTT (`512 | q - 1`) and multiplicative Shamir FFT
/// domains up to `2^15 = 32,768` seats.
pub const Q: u32 = 268_369_921;
pub const Q_BITS: u32 = 28;

/// Sparse ternary challenge Hamming weight (`||c||_1 = ||c||_2^2 = 32`).
pub const KAPPA: usize = 32;
/// Squared spectral-norm cap `max_zeta |c(zeta)|^2 <= TAU_SQ = 256`
/// (`||c||_spec <= 16`), enforced via the exact integer cyclotomic trace
/// inequality `D * ||(c * c*)^4||_2^2 <= TAU_SQ^8`.
pub const TAU_SQ: u128 = 256;
/// Signed infinity-norm cap `2^23 - 1 = 8,388,607` (`< q / 31`), allowing
/// byte-aligned 3-byte signed coefficient packing across all committee sizes
/// up to `n = 2,000`.
pub const B_INF: i32 = (1 << 23) - 1;
/// Exact variance `(2^32 - 1) / 6 = 715,827,882` of one dealer's triangular
/// mask coordinate `(u0 - u1)` with `u0, u1` uniform in `[0, 65535]`.
pub const VAR_P_DEAL: u64 = 715_827_883;
/// Epoch signature capacity `sigma_{p,deal}^2 / (TAU_SQ * sigma_{s,deal}^2)`
/// before Hint-MLWE residual width falls below `sigma_s / 2`.
pub const EPOCH_SIGNATURE_CAPACITY: u64 = VAR_P_DEAL / (TAU_SQ as u64);

pub type Poly = [u32; D];

pub const ZERO_POLY: Poly = [0u32; D];

pub static ZQ: Zq32 = Zq32::new(Q);

fn root_of_unity(order: u64) -> u32 {
    assert!((Q as u64 - 1).is_multiple_of(order));
    (2u32..)
        .map(|g| ZQ.pow_public(g, (Q as u64 - 1) / order))
        .find(|&w| ZQ.pow_public(w, order / 2) == Q - 1)
        .expect("primitive root exists in Z_q")
}

static NTT: LazyLock<Ntt32> =
    LazyLock::new(|| Ntt32::new(Q, D, D.trailing_zeros(), root_of_unity(2 * D as u64)));

#[inline]
pub fn center(v: u32) -> i32 {
    let half = Q / 2;
    if v <= half {
        v as i32
    } else {
        v as i32 - Q as i32
    }
}

#[inline]
pub fn from_signed(x: i64) -> u32 {
    let r = x.rem_euclid(Q as i64);
    r as u32
}

pub fn poly_add(a: &Poly, b: &Poly) -> Poly {
    std::array::from_fn(|i| ZQ.add(a[i], b[i]))
}

pub fn poly_sub(a: &Poly, b: &Poly) -> Poly {
    std::array::from_fn(|i| ZQ.sub(a[i], b[i]))
}

pub fn vec_add(a: &[Poly], b: &[Poly]) -> Vec<Poly> {
    assert_eq!(a.len(), b.len());
    a.iter().zip(b).map(|(x, y)| poly_add(x, y)).collect()
}

pub fn vec_sub(a: &[Poly], b: &[Poly]) -> Vec<Poly> {
    assert_eq!(a.len(), b.len());
    a.iter().zip(b).map(|(x, y)| poly_sub(x, y)).collect()
}

fn ntt_poly(p: &Poly) -> Poly {
    let mut out = *p;
    NTT.forward(&mut out);
    out
}

fn intt_poly(p: &Poly) -> Poly {
    let mut out = *p;
    NTT.inverse(&mut out);
    out
}

/// Multiply a transform-domain matrix `mat_hat` (`rows x cols`) by a
/// coefficient-domain vector `v_coeff` (`cols`), returning a coefficient-domain
/// vector (`rows`).
fn mat_vec_coeff(mat_hat: &[Vec<Poly>], v_coeff: &[Poly]) -> Vec<Poly> {
    let rows = mat_hat.len();
    let cols = v_coeff.len();
    let v_hat: Vec<Poly> = v_coeff.iter().map(ntt_poly).collect();
    (0..rows)
        .map(|r| {
            assert_eq!(mat_hat[r].len(), cols);
            let mut acc = ZERO_POLY;
            for c in 0..cols {
                ZQ.mul_add_lanes(&mut acc, &mat_hat[r][c], &v_hat[c]);
            }
            intt_poly(&acc)
        })
        .collect()
}

/// Multiply a coefficient-domain scalar polynomial `c` by each component of
/// `v_coeff` in `R_q`.
fn scalar_vec_coeff(c_coeff: &Poly, v_coeff: &[Poly]) -> Vec<Poly> {
    let c_hat = ntt_poly(c_coeff);
    v_coeff
        .iter()
        .map(|p| {
            let mut p_hat = ntt_poly(p);
            ZQ.mul_lanes(&mut p_hat, &c_hat);
            intt_poly(&p_hat)
        })
        .collect()
}

/// Public matrices `(A, B_0, B_1)` expanded in the NTT domain from `rho_a`.
#[derive(Clone, Debug)]
pub struct PublicMatrices {
    pub a_hat: Vec<Vec<Poly>>,
    pub b0_hat: Vec<Vec<Poly>>,
    pub b1_hat: Vec<Vec<Poly>>,
}

fn expand_uniform_poly(tag: &[u8], rho: &Hash, row: u8, col: u8) -> Poly {
    let mut buf = [0u8; D * 5];
    shake256(&[tag, rho, &[row, col]], &mut buf);
    let mut out = ZERO_POLY;
    let mut filled = 0usize;
    let mut idx = 0usize;
    let mut ctr = 0u32;
    while filled < D {
        if idx + 4 > buf.len() {
            ctr += 1;
            shake256(&[tag, rho, &[row, col], &ctr.to_le_bytes()], &mut buf);
            idx = 0;
        }
        let raw = u32::from_le_bytes([buf[idx], buf[idx + 1], buf[idx + 2], buf[idx + 3]])
            & ((1u32 << Q_BITS) - 1);
        idx += 4;
        if raw < Q {
            out[filled] = raw;
            filled += 1;
        }
    }
    out
}

impl PublicMatrices {
    pub fn expand(rho_a: &Hash) -> Self {
        let a_hat = (0..K)
            .map(|r| {
                (0..L)
                    .map(|c| expand_uniform_poly(b"pqtr/sign/v1/mat-a", rho_a, r as u8, c as u8))
                    .collect()
            })
            .collect();
        let b0_hat = (0..K0)
            .map(|r| {
                (0..MR)
                    .map(|c| expand_uniform_poly(b"pqtr/sign/v1/mat-b0", rho_a, r as u8, c as u8))
                    .collect()
            })
            .collect();
        let b1_hat = (0..L)
            .map(|r| {
                (0..MR)
                    .map(|c| expand_uniform_poly(b"pqtr/sign/v1/mat-b1", rho_a, r as u8, c as u8))
                    .collect()
            })
            .collect();
        Self {
            a_hat,
            b0_hat,
            b1_hat,
        }
    }
}

/// Sample `count` polynomials from `CBD_2` (variance `1.0`, support `[-2, 2]`).
fn sample_cbd2_vec(tag: &[u8], parts: &[&[u8]], count: usize) -> Vec<Poly> {
    let mut bytes = Zeroizing::new(vec![0u8; count * (D / 2)]);
    let mut all: Vec<&[u8]> = Vec::with_capacity(parts.len() + 1);
    all.push(tag);
    all.extend_from_slice(parts);
    shake256(&all, &mut bytes);
    bytes
        .as_chunks::<{ D / 2 }>()
        .0
        .iter()
        .map(|chunk| {
            let mut p = ZERO_POLY;
            for (i, &b) in chunk.iter().enumerate() {
                let a0 = (b & 1) + ((b >> 1) & 1);
                let b0 = ((b >> 2) & 1) + ((b >> 3) & 1);
                p[2 * i] = from_signed(a0 as i64 - b0 as i64);
                let a1 = ((b >> 4) & 1) + ((b >> 5) & 1);
                let b1 = ((b >> 6) & 1) + ((b >> 7) & 1);
                p[2 * i + 1] = from_signed(a1 as i64 - b1 as i64);
            }
            p
        })
        .collect()
}

/// Sample `count` masking polynomials with symmetric triangular coefficients
/// `(u0 - u1)` in `[-65535, 65535]` (exact variance `VAR_P_DEAL`).
fn sample_wide_mask_vec(tag: &[u8], parts: &[&[u8]], count: usize) -> Vec<Poly> {
    let mut bytes = Zeroizing::new(vec![0u8; count * D * 4]);
    let mut all: Vec<&[u8]> = Vec::with_capacity(parts.len() + 1);
    all.push(tag);
    all.extend_from_slice(parts);
    shake256(&all, &mut bytes);
    bytes
        .as_chunks::<{ D * 4 }>()
        .0
        .iter()
        .map(|chunk| {
            std::array::from_fn(|i| {
                let base = i * 4;
                let u0 = u16::from_le_bytes([chunk[base], chunk[base + 1]]) as i64;
                let u1 = u16::from_le_bytes([chunk[base + 2], chunk[base + 3]]) as i64;
                from_signed(u0 - u1)
            })
        })
        .collect()
}

/// Sample `count` uniform polynomials over `R_q` for degree-`f` Shamir blinding.
fn sample_uniform_vec(tag: &[u8], parts: &[&[u8]], count: usize) -> Vec<Poly> {
    let mut buf = Zeroizing::new(vec![0u8; count * D * 5]);
    let mut all: Vec<&[u8]> = Vec::with_capacity(parts.len() + 2);
    all.push(tag);
    all.extend_from_slice(parts);
    shake256(&all, &mut buf);
    let mut out = vec![ZERO_POLY; count];
    let mut idx = 0usize;
    let mut extra_ctr = 0u32;
    for poly in &mut out {
        let mut filled = 0usize;
        while filled < D {
            if idx + 4 > buf.len() {
                extra_ctr += 1;
                let ctr_bytes = extra_ctr.to_le_bytes();
                let mut retry = all.clone();
                retry.push(&ctr_bytes);
                shake256(&retry, &mut buf);
                idx = 0;
            }
            let raw = u32::from_le_bytes([buf[idx], buf[idx + 1], buf[idx + 2], buf[idx + 3]])
                & ((1u32 << Q_BITS) - 1);
            idx += 4;
            if raw < Q {
                poly[filled] = raw;
                filled += 1;
            }
        }
    }
    out
}

/// Multiplicative Shamir domain over `Z_q`: seat `j` evaluates at `omega^j`,
/// secret sits at `0`.
#[derive(Clone, Debug)]
pub struct ShamirDomain {
    pub n: usize,
    pub f: usize,
    pub size: usize,
    pub points: Vec<u32>,
    fft: Fft32,
}

impl ShamirDomain {
    pub fn new(n: usize) -> Result<Self, SignError> {
        if !(4..=1 << 14).contains(&n) {
            return Err(SignError::InvalidRoster);
        }
        let f = (n - 1) / 3;
        let size = n.next_power_of_two().max(2);
        let omega = root_of_unity(size as u64);
        let points = (0..n).map(|j| ZQ.pow_public(omega, j as u64)).collect();
        Ok(Self {
            n,
            f,
            size,
            points,
            fft: Fft32::new(Q, size, omega),
        })
    }

    /// Share a secret vector of `dim` polynomials at degree `f`, returning
    /// `[seat][poly_idx]` in `O(dim * D * size * log size)`.
    fn share_poly_vec(&self, secret: &[Poly], high_coeffs: &[Vec<Poly>]) -> Vec<Vec<Poly>> {
        assert_eq!(high_coeffs.len(), self.f);
        let dim = secret.len();
        let mut seats = vec![vec![ZERO_POLY; dim]; self.n];
        let mut buf = vec![0u32; self.size];
        for p_idx in 0..dim {
            for c_idx in 0..D {
                buf.fill(0);
                buf[0] = secret[p_idx][c_idx];
                for deg in 0..self.f {
                    buf[deg + 1] = high_coeffs[deg][p_idx][c_idx];
                }
                self.fft.evaluate(&mut buf);
                for seat in 0..self.n {
                    seats[seat][p_idx][c_idx] = buf[seat];
                }
            }
        }
        seats
    }

    /// Lagrange interpolation weights at `0` for distinct `seats`.
    pub fn lagrange_at_zero(&self, seats: &[Seat]) -> Vec<u32> {
        let xs: Vec<u32> = seats.iter().map(|&s| self.points[s as usize]).collect();
        xs.iter()
            .enumerate()
            .map(|(i, &xi)| {
                let (mut num, mut den) = (1u32, 1u32);
                for (m, &xm) in xs.iter().enumerate() {
                    if m != i {
                        num = ZQ.mul(num, xm);
                        den = ZQ.mul(den, ZQ.sub(xm, xi));
                    }
                }
                ZQ.mul(num, ZQ.inv_public(den))
            })
            .collect()
    }
}

// ---- Bit and byte packing ----

fn pack_q28(polys: &[Poly], out: &mut Vec<u8>) {
    let (mut acc, mut have) = (0u64, 0u32);
    for p in polys {
        for &v in p {
            debug_assert!(v < Q);
            acc |= (v as u64) << have;
            have += Q_BITS;
            while have >= 8 {
                out.push(acc as u8);
                acc >>= 8;
                have -= 8;
            }
        }
    }
    if have > 0 {
        out.push(acc as u8);
    }
}

fn unpack_q28(input: &mut &[u8], poly_count: usize) -> Option<Vec<Poly>> {
    let total_vals = poly_count * D;
    let byte_len = (total_vals * Q_BITS as usize).div_ceil(8);
    let (packed, rest) = input.split_at_checked(byte_len)?;
    let (mut acc, mut have) = (0u64, 0u32);
    let mut it = packed.iter();
    let mut out = vec![ZERO_POLY; poly_count];
    for poly in &mut out {
        for slot in poly.iter_mut() {
            while have < Q_BITS {
                acc |= (*it.next()? as u64) << have;
                have += 8;
            }
            let v = (acc & ((1u64 << Q_BITS) - 1)) as u32;
            if v >= Q {
                return None;
            }
            *slot = v;
            acc >>= Q_BITS;
            have -= Q_BITS;
        }
    }
    if acc != 0 {
        return None;
    }
    *input = rest;
    Some(out)
}

/// Pack short coefficients in `[-B_INF, B_INF]` at 3 bytes (24 bits) each.
fn pack_short24(polys: &[Poly], out: &mut Vec<u8>) -> Result<(), SignError> {
    const BIAS: i32 = 1 << 23;
    for p in polys {
        for &v in p {
            let c = center(v);
            if c.abs() > B_INF {
                return Err(SignError::NormBoundExceeded);
            }
            let enc = (c + BIAS) as u32;
            out.push(enc as u8);
            out.push((enc >> 8) as u8);
            out.push((enc >> 16) as u8);
        }
    }
    Ok(())
}

fn unpack_short24(input: &mut &[u8], poly_count: usize) -> Option<Vec<Poly>> {
    const BIAS: i32 = 1 << 23;
    let byte_len = poly_count * D * 3;
    let (packed, rest) = input.split_at_checked(byte_len)?;
    let mut out = vec![ZERO_POLY; poly_count];
    for (p_idx, poly) in out.iter_mut().enumerate() {
        for (c_idx, slot) in poly.iter_mut().enumerate() {
            let off = (p_idx * D + c_idx) * 3;
            let raw = (packed[off] as u32)
                | ((packed[off + 1] as u32) << 8)
                | ((packed[off + 2] as u32) << 16);
            let signed = raw as i32 - BIAS;
            if signed.abs() > B_INF {
                return None;
            }
            *slot = from_signed(signed as i64);
        }
    }
    *input = rest;
    Some(out)
}

pub fn norm2_sq(polys: &[Poly]) -> u64 {
    polys
        .iter()
        .flat_map(|p| p.iter())
        .map(|&v| {
            let c = center(v) as i64;
            (c * c) as u64
        })
        .sum()
}

pub fn max_abs(polys: &[Poly]) -> i32 {
    polys
        .iter()
        .flat_map(|p| p.iter())
        .map(|&v| center(v).abs())
        .max()
        .unwrap_or(0)
}

/// Squared Euclidean norm cap for `(z, z')` (`(K + L) * D = 3,072` coordinates)
/// summed across `qualified_dealers` dealers.
pub const fn signature_norm_bound_sq(qualified_dealers: usize) -> u64 {
    4 * ((K + L) * D) as u64 * (qualified_dealers as u64) * (VAR_P_DEAL + KAPPA as u64)
}

/// Squared Euclidean norm cap for per-seat BDLOP opening `r_{z,i}`
/// (`MR * D = 4,096` coordinates) summed across `qualified_dealers` dealers.
pub const fn bdlop_norm_bound_sq(qualified_dealers: usize) -> u64 {
    4 * (MR * D) as u64 * (qualified_dealers as u64) * (VAR_P_DEAL + KAPPA as u64)
}

// ---- Exact integer cyclotomic-trace spectral-norm challenge ----

fn negacyclic_mul_i64(a: &[i64; D], b: &[i64; D]) -> [i64; D] {
    let mut out = [0i64; D];
    for i in 0..D {
        let ai = a[i];
        if ai == 0 {
            continue;
        }
        for j in 0..D {
            let bj = b[j];
            if bj == 0 {
                continue;
            }
            let idx = i + j;
            if idx < D {
                out[idx] += ai * bj;
            } else {
                out[idx - D] -= ai * bj;
            }
        }
    }
    out
}

fn hermitian_star_i64(a: &[i64; D]) -> [i64; D] {
    let mut out = [0i64; D];
    out[0] = a[0];
    for j in 1..D {
        out[j] = -a[D - j];
    }
    out
}

/// Expand a 32-byte challenge seed `c_tilde` into a sparse ternary vector in
/// `{-1, 0, +1}^256` with exact Hamming weight `KAPPA = 32`.
pub fn expand_challenge_signed(c_tilde: &Hash) -> [i64; D] {
    let mut stream = [0u8; 256];
    shake256(&[b"pqtr/sign/v1/chal-ball", c_tilde], &mut stream);
    let mut c = [0i64; D];
    let mut sign_bits = u64::from_le_bytes(stream[..8].try_into().expect("8 bytes"));
    let mut idx = 8usize;
    let mut extra = 0u32;
    for i in (D - KAPPA)..D {
        let j = loop {
            if idx >= stream.len() {
                extra += 1;
                shake256(
                    &[b"pqtr/sign/v1/chal-ball", c_tilde, &extra.to_le_bytes()],
                    &mut stream,
                );
                idx = 0;
            }
            let cand = stream[idx] as usize;
            idx += 1;
            if cand <= i {
                break cand;
            }
        };
        c[i] = c[j];
        c[j] = if sign_bits & 1 == 0 { 1 } else { -1 };
        sign_bits >>= 1;
    }
    c
}

pub fn signed_to_poly(c: &[i64; D]) -> Poly {
    std::array::from_fn(|i| from_signed(c[i]))
}

/// Exact integer check ensuring `max_{zeta^256 = -1} |c(zeta)|^2 <= TAU_SQ`
/// with zero floating-point operations:
/// `max_zeta |c(zeta)|^16 <= sum_zeta |c(zeta)|^16 = D * ||(c * c*)^4||_2^2 <= TAU_SQ^8`.
pub fn challenge_passes_spectral_cap(c: &[i64; D]) -> bool {
    let weight: usize = c.iter().filter(|&&x| x != 0).count();
    if weight != KAPPA || c.iter().any(|&x| x.abs() > 1) {
        return false;
    }
    let g1 = negacyclic_mul_i64(c, &hermitian_star_i64(c));
    let g2 = negacyclic_mul_i64(&g1, &g1);
    let g4 = negacyclic_mul_i64(&g2, &g2);
    let mut l2_sq: u128 = 0;
    for &x in &g4 {
        let ax = x.unsigned_abs() as u128;
        l2_sq = l2_sq.saturating_add(ax.saturating_mul(ax));
    }
    let lhs = (D as u128).saturating_mul(l2_sq);
    let cap8 = TAU_SQ.pow(8);
    lhs <= cap8
}

fn challenge_seed(vk_digest: &Hash, pool: u32, w_packed: &[u8], msg: &[u8], ctr: u32) -> Hash {
    let msg_len = (msg.len() as u64).to_le_bytes();
    let mut out = [0u8; 32];
    shake256(
        &[
            b"pqtr/sign/v1/chal-seed",
            vk_digest,
            &pool.to_le_bytes(),
            w_packed,
            &msg_len,
            msg,
            &ctr.to_le_bytes(),
        ],
        &mut out,
    );
    out
}

/// Deterministically derive `(ctr, c_tilde, c_poly)` for `(vk, pool, w, msg)`
/// choosing the first counter `ctr >= 0` whose challenge satisfies the exact
/// integer spectral-norm cap.
pub fn derive_challenge(vk_digest: &Hash, pool: u32, w: &[Poly], msg: &[u8]) -> (u32, Hash, Poly) {
    let mut w_packed = Vec::with_capacity((K * D * Q_BITS as usize).div_ceil(8));
    pack_q28(w, &mut w_packed);
    for ctr in 0u32..=u32::MAX {
        let c_tilde = challenge_seed(vk_digest, pool, &w_packed, msg, ctr);
        let c_signed = expand_challenge_signed(&c_tilde);
        if challenge_passes_spectral_cap(&c_signed) {
            return (ctr, c_tilde, signed_to_poly(&c_signed));
        }
    }
    unreachable!("spectral cap passes with >85% probability per counter")
}

// ---- Public keys, BDLOP anchors, pools, locks, and signatures ----

/// Master threshold verification key `vk = (rho_a, norm_bound_sq, b)`:
/// `5,416` bytes independent of committee size `n`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyKey {
    pub rho_a: Hash,
    pub norm_bound_sq: u64,
    pub b: Vec<Poly>,
}

impl VerifyKey {
    pub const WIRE_LEN: usize = 32 + 8 + (K * D * Q_BITS as usize).div_ceil(8);

    pub fn encode(&self) -> Vec<u8> {
        assert_eq!(self.b.len(), K);
        let mut out = Vec::with_capacity(Self::WIRE_LEN);
        out.extend_from_slice(&self.rho_a);
        out.extend_from_slice(&self.norm_bound_sq.to_le_bytes());
        pack_q28(&self.b, &mut out);
        debug_assert_eq!(out.len(), Self::WIRE_LEN);
        out
    }

    pub fn decode(mut bytes: &[u8]) -> Result<Self, SignError> {
        let rho_a: Hash = take(&mut bytes).ok_or(SignError::InvalidEncoding)?;
        let norm_bound_sq = u64::from_le_bytes(take(&mut bytes).ok_or(SignError::InvalidEncoding)?);
        let b = unpack_q28(&mut bytes, K).ok_or(SignError::InvalidEncoding)?;
        if !bytes.is_empty() || norm_bound_sq == 0 {
            return Err(SignError::InvalidEncoding);
        }
        Ok(Self {
            rho_a,
            norm_bound_sq,
            b,
        })
    }

    pub fn digest(&self) -> Hash {
        keccak(&[b"pqtr/sign/v1/vk-digest", &self.encode()])
    }
}

/// BDLOP linear commitment `(t_0 = B_0 r, t_1 = B_1 r + x)` mod `q` binding
/// one seat's Shamir share `x in R_q^L` without revealing per-dealer values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BdlopCommitment {
    pub t0: Vec<Poly>,
    pub t1: Vec<Poly>,
}

/// Public committee directory produced by the `(2f + 1)`-dealer key ceremony.
#[derive(Clone, Debug)]
pub struct CommitteePublic {
    pub n: usize,
    pub f: usize,
    pub qualified_dealers: Vec<Seat>,
    pub vk: VerifyKey,
    pub vk_digest: Hash,
    pub matrices: PublicMatrices,
    pub domain: ShamirDomain,
    /// Per-seat summed BDLOP commitments `C_{s,i}` for attributable share verification.
    pub seat_commits: Vec<BdlopCommitment>,
    pub bdlop_bound_sq: u64,
}

/// Public header of one pre-dealt signing pool `pi`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolPublic {
    pub pool: u32,
    /// Public nonce commitment `w = A p + p' mod q`.
    pub w: Vec<Poly>,
    /// Per-seat summed BDLOP commitments `C_{p,pi,i}` for attributable share verification.
    pub seat_commits: Vec<BdlopCommitment>,
}

/// Long-term secret share held by seat `seat`: `(s_i, r_{s,i})`.
#[derive(Clone)]
pub struct SeatKeyShare {
    pub seat: Seat,
    pub s_share: Vec<Poly>,
    pub r_s: Vec<Poly>,
}

impl Drop for SeatKeyShare {
    fn drop(&mut self) {
        for p in &mut self.s_share {
            p.zeroize();
        }
        for p in &mut self.r_s {
            p.zeroize();
        }
    }
}

/// Single-use secret share of signing pool `pool` held by seat `seat`:
/// `(p_{pi,i}, r_{p,pi,i})`.
#[derive(Clone)]
pub struct PoolSeatShare {
    pub pool: u32,
    pub seat: Seat,
    pub p_share: Vec<Poly>,
    pub r_p: Vec<Poly>,
}

impl Drop for PoolSeatShare {
    fn drop(&mut self) {
        for p in &mut self.p_share {
            p.zeroize();
        }
        for p in &mut self.r_p {
            p.zeroize();
        }
    }
}

impl PoolSeatShare {
    const PACKED_BYTES: usize = 4 + 2 + ((L + MR) * D * Q_BITS as usize).div_ceil(8);

    fn encode_secret(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(Self::PACKED_BYTES));
        out.extend_from_slice(&self.pool.to_le_bytes());
        out.extend_from_slice(&self.seat.to_le_bytes());
        pack_q28(&self.p_share, &mut out);
        pack_q28(&self.r_p, &mut out);
        out
    }

    fn decode_secret(input: &mut &[u8]) -> Option<Self> {
        let pool = u32::from_le_bytes(take(input)?);
        let seat = u16::from_le_bytes(take(input)?);
        let p_share = unpack_q28(input, L)?;
        let r_p = unpack_q28(input, MR)?;
        Some(Self {
            pool,
            seat,
            p_share,
            r_p,
        })
    }
}

/// Signed durable pre-sign lock message `Lock(pool, seq, msg_digest)` preventing
/// two-challenge nonce reuse across forked or untrusted boards.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedLock {
    pub seat: Seat,
    pub pool: u32,
    pub seq: u64,
    pub msg_digest: Hash,
    pub signature: Vec<u8>,
}

impl SignedLock {
    pub fn statement_digest(
        vk_digest: &Hash,
        seat: Seat,
        pool: u32,
        seq: u64,
        msg_digest: &Hash,
    ) -> Hash {
        keccak(&[
            b"pqtr/sign/v1/lock-msg",
            vk_digest,
            &seat.to_le_bytes(),
            &pool.to_le_bytes(),
            &seq.to_le_bytes(),
            msg_digest,
        ])
    }

    pub fn verify(&self, vk_digest: &Hash, key: &AuthVerifyKey) -> bool {
        let digest =
            Self::statement_digest(vk_digest, self.seat, self.pool, self.seq, &self.msg_digest);
        key.verify(b"", &digest, &self.signature)
    }
}

/// Quorum certificate of at least `n - f = 2f + 1` distinct valid `SignedLock`s
/// for `(pool, seq, msg_digest)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockCertificate {
    pub pool: u32,
    pub seq: u64,
    pub msg_digest: Hash,
    pub locks: Vec<SignedLock>,
}

impl LockCertificate {
    pub fn collect(
        committee: &CommitteePublic,
        roster_keys: &[AuthVerifyKey],
        pool: u32,
        seq: u64,
        msg_digest: Hash,
        candidates: &[SignedLock],
    ) -> Result<Self, SignError> {
        if roster_keys.len() != committee.n {
            return Err(SignError::InvalidRoster);
        }
        let need = committee.n - committee.f;
        let mut seen = BTreeSet::new();
        let mut valid = Vec::with_capacity(need);
        for lock in candidates {
            let idx = lock.seat as usize;
            if idx >= committee.n
                || lock.pool != pool
                || lock.seq != seq
                || lock.msg_digest != msg_digest
            {
                continue;
            }
            if seen.contains(&lock.seat) {
                continue;
            }
            if lock.verify(&committee.vk_digest, &roster_keys[idx]) {
                seen.insert(lock.seat);
                valid.push(lock.clone());
            }
        }
        if valid.len() < need {
            return Err(SignError::MissingLockQuorum);
        }
        Ok(Self {
            pool,
            seq,
            msg_digest,
            locks: valid,
        })
    }

    pub fn verify(&self, committee: &CommitteePublic, roster_keys: &[AuthVerifyKey]) -> bool {
        if roster_keys.len() != committee.n {
            return false;
        }
        let need = committee.n - committee.f;
        let mut seen = BTreeSet::new();
        for lock in &self.locks {
            let idx = lock.seat as usize;
            if idx >= committee.n
                || lock.pool != self.pool
                || lock.seq != self.seq
                || lock.msg_digest != self.msg_digest
                || !seen.insert(lock.seat)
                || !lock.verify(&committee.vk_digest, &roster_keys[idx])
            {
                return false;
            }
        }
        seen.len() >= need
    }
}

/// One seat's post-decision partial signature `(z_i = p_i + c s_i, r_{z,i} = r_{p,i} + c r_{s,i})`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartialSignature {
    pub seat: Seat,
    pub pool: u32,
    pub ctr: u32,
    pub c_tilde: Hash,
    pub z_share: Vec<Poly>,
    pub r_z: Vec<Poly>,
}

impl PartialSignature {
    pub const WIRE_LEN: usize = 2 + 4 + 4 + 32 + (L * D * Q_BITS as usize).div_ceil(8) + MR * D * 3;

    pub fn encode(&self) -> Result<Vec<u8>, SignError> {
        if self.z_share.len() != L || self.r_z.len() != MR {
            return Err(SignError::InvalidEncoding);
        }
        let mut out = Vec::with_capacity(Self::WIRE_LEN);
        out.extend_from_slice(&self.seat.to_le_bytes());
        out.extend_from_slice(&self.pool.to_le_bytes());
        out.extend_from_slice(&self.ctr.to_le_bytes());
        out.extend_from_slice(&self.c_tilde);
        pack_q28(&self.z_share, &mut out);
        pack_short24(&self.r_z, &mut out)?;
        debug_assert_eq!(out.len(), Self::WIRE_LEN);
        Ok(out)
    }

    pub fn decode(mut bytes: &[u8]) -> Result<Self, SignError> {
        let seat = u16::from_le_bytes(take(&mut bytes).ok_or(SignError::InvalidEncoding)?);
        let pool = u32::from_le_bytes(take(&mut bytes).ok_or(SignError::InvalidEncoding)?);
        let ctr = u32::from_le_bytes(take(&mut bytes).ok_or(SignError::InvalidEncoding)?);
        let c_tilde: Hash = take(&mut bytes).ok_or(SignError::InvalidEncoding)?;
        let z_share = unpack_q28(&mut bytes, L).ok_or(SignError::InvalidEncoding)?;
        let r_z = unpack_short24(&mut bytes, MR).ok_or(SignError::InvalidEncoding)?;
        if !bytes.is_empty() {
            return Err(SignError::InvalidEncoding);
        }
        Ok(Self {
            seat,
            pool,
            ctr,
            c_tilde,
            z_share,
            r_z,
        })
    }
}

/// Standalone attributable blame evidence when a seat submits a partial
/// signature failing its committed BDLOP share anchor or challenge equation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BlameReason {
    WrongChallenge,
    RandomnessNormExceeded,
    AnchorBindingMismatch,
    AnchorShareMismatch,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShareBlame {
    pub guilty: Seat,
    pub pool: u32,
    pub reason: BlameReason,
    pub partial: PartialSignature,
}

impl ShareBlame {
    /// Standalone third-party verification that `partial` violates `guilty`'s
    /// public commitment on `(committee, pool_pub, msg)`. Honest partial
    /// signatures never satisfy this check.
    pub fn verify(&self, committee: &CommitteePublic, pool_pub: &PoolPublic, msg: &[u8]) -> bool {
        if self.partial.seat != self.guilty || self.partial.pool != self.pool {
            return false;
        }
        match verify_partial(committee, pool_pub, msg, &self.partial) {
            Ok(()) => false,
            Err(reason) => reason == self.reason,
        }
    }
}

/// Compact `O(1)`-size post-quantum threshold signature `(pool, ctr, c_tilde, z, z')`:
/// `9,256` bytes independent of committee size `n`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThresholdSignature {
    pub pool: u32,
    pub ctr: u32,
    pub c_tilde: Hash,
    pub z: Vec<Poly>,
    pub z_prime: Vec<Poly>,
}

impl ThresholdSignature {
    pub const WIRE_LEN: usize = 4 + 4 + 32 + (K + L) * D * 3;

    pub fn encode(&self) -> Result<Vec<u8>, SignError> {
        if self.z.len() != L || self.z_prime.len() != K {
            return Err(SignError::InvalidEncoding);
        }
        let mut out = Vec::with_capacity(Self::WIRE_LEN);
        out.extend_from_slice(&self.pool.to_le_bytes());
        out.extend_from_slice(&self.ctr.to_le_bytes());
        out.extend_from_slice(&self.c_tilde);
        pack_short24(&self.z, &mut out)?;
        pack_short24(&self.z_prime, &mut out)?;
        debug_assert_eq!(out.len(), Self::WIRE_LEN);
        Ok(out)
    }

    pub fn decode(mut bytes: &[u8]) -> Result<Self, SignError> {
        let pool = u32::from_le_bytes(take(&mut bytes).ok_or(SignError::InvalidEncoding)?);
        let ctr = u32::from_le_bytes(take(&mut bytes).ok_or(SignError::InvalidEncoding)?);
        let c_tilde: Hash = take(&mut bytes).ok_or(SignError::InvalidEncoding)?;
        let z = unpack_short24(&mut bytes, L).ok_or(SignError::InvalidEncoding)?;
        let z_prime = unpack_short24(&mut bytes, K).ok_or(SignError::InvalidEncoding)?;
        if !bytes.is_empty() {
            return Err(SignError::InvalidEncoding);
        }
        Ok(Self {
            pool,
            ctr,
            c_tilde,
            z,
            z_prime,
        })
    }
}

// ---- Committee key ceremony & pool dealing (no per-dealer A s_j + e_j published) ----

/// Deal a degree-`f` Shamir-shared Module-LWE master key across `n` seats by
/// summing `2f + 1` qualified dealers' contributions without publishing
/// individual `A s_j + e_j` (`Lemma X` erasure-free adaptive corruption security).
pub fn deal_committee_key(
    n: usize,
    qualified_dealers: &[Seat],
    rho_a: Hash,
    ceremony_seed: &Hash,
) -> Result<(CommitteePublic, Vec<SeatKeyShare>), SignError> {
    let domain = ShamirDomain::new(n)?;
    let f = domain.f;
    let min_dealers = 2 * f + 1;
    if qualified_dealers.len() < min_dealers
        || qualified_dealers.windows(2).any(|w| w[0] >= w[1])
        || qualified_dealers.iter().any(|&s| s as usize >= n)
    {
        return Err(SignError::InvalidDealers);
    }
    let matrices = PublicMatrices::expand(&rho_a);
    let mut s_sum = vec![ZERO_POLY; L];
    let mut e_sum = vec![ZERO_POLY; K];
    let mut high_s = vec![vec![ZERO_POLY; L]; f];
    let mut r_s_seats = vec![vec![ZERO_POLY; MR]; n];

    for &dealer in qualified_dealers {
        let d_bytes = dealer.to_le_bytes();
        let se = sample_cbd2_vec(
            b"pqtr/sign/v1/dealer-key",
            &[ceremony_seed, &d_bytes, &[0u8]],
            L + K,
        );
        s_sum = vec_add(&s_sum, &se[..L]);
        e_sum = vec_add(&e_sum, &se[L..]);

        if f > 0 {
            let coeffs = sample_uniform_vec(
                b"pqtr/sign/v1/dealer-key",
                &[ceremony_seed, &d_bytes, &[1u8]],
                f * L,
            );
            for deg in 0..f {
                high_s[deg] = vec_add(&high_s[deg], &coeffs[deg * L..(deg + 1) * L]);
            }
        }

        let r_all = sample_cbd2_vec(
            b"pqtr/sign/v1/dealer-key",
            &[ceremony_seed, &d_bytes, &[2u8]],
            n * MR,
        );
        for seat in 0..n {
            r_s_seats[seat] = vec_add(&r_s_seats[seat], &r_all[seat * MR..(seat + 1) * MR]);
        }
    }

    // Evaluate degree-f Shamir shares before zeroizing the aggregate secrets.
    let s_shares = domain.share_poly_vec(&s_sum, &high_s);

    // Only the aggregate master public key b = A s + e mod q is published.
    let a_s = mat_vec_coeff(&matrices.a_hat, &s_sum);
    let b = vec_add(&a_s, &e_sum);
    for p in &mut s_sum {
        p.zeroize();
    }
    for p in &mut e_sum {
        p.zeroize();
    }
    for row in &mut high_s {
        for p in row {
            p.zeroize();
        }
    }

    let mut seat_commits = Vec::with_capacity(n);
    let mut seat_keys = Vec::with_capacity(n);
    for (seat, (s_share, r_s)) in s_shares.into_iter().zip(r_s_seats).enumerate() {
        let t0 = mat_vec_coeff(&matrices.b0_hat, &r_s);
        let b1_r = mat_vec_coeff(&matrices.b1_hat, &r_s);
        let t1 = vec_add(&b1_r, &s_share);
        seat_commits.push(BdlopCommitment { t0, t1 });
        seat_keys.push(SeatKeyShare {
            seat: seat as Seat,
            s_share,
            r_s,
        });
    }

    let m_d = qualified_dealers.len();
    let vk = VerifyKey {
        rho_a,
        norm_bound_sq: signature_norm_bound_sq(m_d),
        b,
    };
    let vk_digest = vk.digest();
    let pub_dir = CommitteePublic {
        n,
        f,
        qualified_dealers: qualified_dealers.to_vec(),
        vk,
        vk_digest,
        matrices,
        domain,
        seat_commits,
        bdlop_bound_sq: bdlop_norm_bound_sq(m_d),
    };
    Ok((pub_dir, seat_keys))
}

/// Pre-deal one signing pool `pool` across the committee, publishing
/// `w = A p + p' mod q` and summed per-seat BDLOP commitments `C_{p,pool,i}`.
pub fn deal_pool(
    committee: &CommitteePublic,
    pool: u32,
    pool_seed: &Hash,
) -> (PoolPublic, Vec<PoolSeatShare>) {
    let n = committee.n;
    let f = committee.f;
    let pool_bytes = pool.to_le_bytes();
    let mut p_sum = vec![ZERO_POLY; L];
    let mut p_prime_sum = vec![ZERO_POLY; K];
    let mut high_p = vec![vec![ZERO_POLY; L]; f];
    let mut r_p_seats = vec![vec![ZERO_POLY; MR]; n];

    for &dealer in &committee.qualified_dealers {
        let d_bytes = dealer.to_le_bytes();
        let pp = sample_wide_mask_vec(
            b"pqtr/sign/v1/dealer-pool",
            &[pool_seed, &pool_bytes, &d_bytes, &[0u8]],
            L + K,
        );
        p_sum = vec_add(&p_sum, &pp[..L]);
        p_prime_sum = vec_add(&p_prime_sum, &pp[L..]);

        if f > 0 {
            let coeffs = sample_uniform_vec(
                b"pqtr/sign/v1/dealer-pool",
                &[pool_seed, &pool_bytes, &d_bytes, &[1u8]],
                f * L,
            );
            for deg in 0..f {
                high_p[deg] = vec_add(&high_p[deg], &coeffs[deg * L..(deg + 1) * L]);
            }
        }

        let r_all = sample_wide_mask_vec(
            b"pqtr/sign/v1/dealer-pool",
            &[pool_seed, &pool_bytes, &d_bytes, &[2u8]],
            n * MR,
        );
        for seat in 0..n {
            r_p_seats[seat] = vec_add(&r_p_seats[seat], &r_all[seat * MR..(seat + 1) * MR]);
        }
    }

    let p_shares = committee.domain.share_poly_vec(&p_sum, &high_p);
    let a_p = mat_vec_coeff(&committee.matrices.a_hat, &p_sum);
    let w = vec_add(&a_p, &p_prime_sum);

    for p in &mut p_sum {
        p.zeroize();
    }
    for p in &mut p_prime_sum {
        p.zeroize();
    }
    for row in &mut high_p {
        for p in row {
            p.zeroize();
        }
    }

    let mut seat_commits = Vec::with_capacity(n);
    let mut seat_shares = Vec::with_capacity(n);
    for (seat, (p_share, r_p)) in p_shares.into_iter().zip(r_p_seats).enumerate() {
        let t0 = mat_vec_coeff(&committee.matrices.b0_hat, &r_p);
        let b1_r = mat_vec_coeff(&committee.matrices.b1_hat, &r_p);
        let t1 = vec_add(&b1_r, &p_share);
        seat_commits.push(BdlopCommitment { t0, t1 });
        seat_shares.push(PoolSeatShare {
            pool,
            seat: seat as Seat,
            p_share,
            r_p,
        });
    }

    (
        PoolPublic {
            pool,
            w,
            seat_commits,
        },
        seat_shares,
    )
}

// ---- Crash-safe durable seat signer (`Lock` + `Durable` single-use pool consumption) ----

#[derive(Clone)]
enum PoolSlotState {
    Fresh(PoolSeatShare),
    Locked {
        seq: u64,
        msg_digest: Hash,
        share: PoolSeatShare,
    },
    Spent {
        msg_digest: Hash,
    },
}

/// One validator's threshold signing state: its long-term share `key` and
/// durably tracked single-use signing pools.
pub struct SeatSigner {
    key: SeatKeyShare,
    vk_digest: Hash,
    pools: BTreeMap<u32, PoolSlotState>,
}

const POOL_STATE_TAG: &[u8; 23] = b"pqtr/sign/v1/pool-state";

impl SeatSigner {
    pub fn new(
        key: SeatKeyShare,
        vk_digest: Hash,
        initial_pools: impl IntoIterator<Item = PoolSeatShare>,
        store: &mut dyn Durable,
    ) -> Result<Self, SignError> {
        let mut pools = BTreeMap::new();
        for p in initial_pools {
            if p.seat != key.seat {
                return Err(SignError::InvalidSeat);
            }
            pools.insert(p.pool, PoolSlotState::Fresh(p));
        }
        let signer = Self {
            key,
            vk_digest,
            pools,
        };
        signer.persist(store)?;
        Ok(signer)
    }

    pub fn seat(&self) -> Seat {
        self.key.seat
    }

    pub fn is_spent(&self, pool: u32) -> bool {
        matches!(self.pools.get(&pool), Some(PoolSlotState::Spent { .. }))
    }

    fn export_pools(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::new());
        out.extend_from_slice(POOL_STATE_TAG);
        out.extend_from_slice(&self.key.seat.to_le_bytes());
        out.extend_from_slice(&self.vk_digest);
        out.extend_from_slice(&(self.pools.len() as u32).to_le_bytes());
        for (&pool, state) in &self.pools {
            out.extend_from_slice(&pool.to_le_bytes());
            match state {
                PoolSlotState::Fresh(sh) => {
                    out.push(0u8);
                    out.extend_from_slice(&sh.encode_secret());
                }
                PoolSlotState::Locked {
                    seq,
                    msg_digest,
                    share,
                } => {
                    out.push(1u8);
                    out.extend_from_slice(&seq.to_le_bytes());
                    out.extend_from_slice(msg_digest);
                    out.extend_from_slice(&share.encode_secret());
                }
                PoolSlotState::Spent { msg_digest } => {
                    out.push(2u8);
                    out.extend_from_slice(msg_digest);
                }
            }
        }
        out
    }

    /// Restore a seat's pool state from durable storage after a crash/restart.
    pub fn restore(
        key: SeatKeyShare,
        vk_digest: Hash,
        mut saved: &[u8],
    ) -> Result<Self, SignError> {
        saved = saved
            .strip_prefix(POOL_STATE_TAG)
            .ok_or(SignError::InvalidEncoding)?;
        let seat = u16::from_le_bytes(take(&mut saved).ok_or(SignError::InvalidEncoding)?);
        let saved_vk: Hash = take(&mut saved).ok_or(SignError::InvalidEncoding)?;
        if seat != key.seat || saved_vk != vk_digest {
            return Err(SignError::InvalidSeat);
        }
        let count =
            u32::from_le_bytes(take(&mut saved).ok_or(SignError::InvalidEncoding)?) as usize;
        let mut pools = BTreeMap::new();
        for _ in 0..count {
            let pool = u32::from_le_bytes(take(&mut saved).ok_or(SignError::InvalidEncoding)?);
            let [tag] = take(&mut saved).ok_or(SignError::InvalidEncoding)?;
            let st = match tag {
                0 => {
                    let sh = PoolSeatShare::decode_secret(&mut saved)
                        .ok_or(SignError::InvalidEncoding)?;
                    if sh.pool != pool || sh.seat != seat {
                        return Err(SignError::InvalidEncoding);
                    }
                    PoolSlotState::Fresh(sh)
                }
                1 => {
                    let seq =
                        u64::from_le_bytes(take(&mut saved).ok_or(SignError::InvalidEncoding)?);
                    let msg_digest: Hash = take(&mut saved).ok_or(SignError::InvalidEncoding)?;
                    let share = PoolSeatShare::decode_secret(&mut saved)
                        .ok_or(SignError::InvalidEncoding)?;
                    if share.pool != pool || share.seat != seat {
                        return Err(SignError::InvalidEncoding);
                    }
                    PoolSlotState::Locked {
                        seq,
                        msg_digest,
                        share,
                    }
                }
                2 => {
                    let msg_digest: Hash = take(&mut saved).ok_or(SignError::InvalidEncoding)?;
                    PoolSlotState::Spent { msg_digest }
                }
                _ => return Err(SignError::InvalidEncoding),
            };
            pools.insert(pool, st);
        }
        if !saved.is_empty() {
            return Err(SignError::InvalidEncoding);
        }
        Ok(Self {
            key,
            vk_digest,
            pools,
        })
    }

    fn persist(&self, store: &mut dyn Durable) -> Result<(), SignError> {
        let state = self.export_pools();
        store.persist(&state).map_err(|_| SignError::NotDurable)
    }

    /// Durably record `Lock(pool, seq, msg_digest)` BEFORE returning the signed
    /// lock statement. Idempotent for the exact same `(seq, msg_digest)` across
    /// retries, and refuses any second tuple on `pool`.
    pub fn lock_pool(
        &mut self,
        pool: u32,
        seq: u64,
        msg_digest: Hash,
        auth_key: &SigningKey,
        store: &mut dyn Durable,
    ) -> Result<SignedLock, SignError> {
        match self.pools.remove(&pool) {
            None => return Err(SignError::InvalidPool),
            Some(PoolSlotState::Spent { .. }) => {
                return Err(SignError::PoolAlreadySpent);
            }
            Some(PoolSlotState::Locked {
                seq: prev_seq,
                msg_digest: prev_msg,
                share,
            }) => {
                self.pools.insert(
                    pool,
                    PoolSlotState::Locked {
                        seq: prev_seq,
                        msg_digest: prev_msg,
                        share,
                    },
                );
                if prev_seq != seq || prev_msg != msg_digest {
                    return Err(SignError::PoolLockedToOther);
                }
            }
            Some(PoolSlotState::Fresh(share)) => {
                self.pools.insert(
                    pool,
                    PoolSlotState::Locked {
                        seq,
                        msg_digest,
                        share,
                    },
                );
                self.persist(store)?;
            }
        }
        let stmt =
            SignedLock::statement_digest(&self.vk_digest, self.key.seat, pool, seq, &msg_digest);
        Ok(SignedLock {
            seat: self.key.seat,
            pool,
            seq,
            msg_digest,
            signature: auth_key.sign(b"", &stmt),
        })
    }

    /// Emit the single post-decision partial signature after an agreed BFT
    /// decision, erasing the pool share in memory and persisting `Spent` to
    /// `store` BEFORE returning the partial signature.
    pub fn sign_decided(
        &mut self,
        pool_pub: &PoolPublic,
        msg: &[u8],
        store: &mut dyn Durable,
    ) -> Result<PartialSignature, SignError> {
        let msg_digest = keccak(&[b"pqtr/sign/v1/msg-digest", msg]);
        self.consume_and_sign(pool_pub, msg, msg_digest, store)
    }

    /// Emit the partial signature on an untrusted/forked board ONLY after
    /// verifying an `(n - f)` `LockCertificate` for `(pool, seq, msg_digest)`.
    pub fn sign_with_lock(
        &mut self,
        committee: &CommitteePublic,
        roster_keys: &[AuthVerifyKey],
        pool_pub: &PoolPublic,
        cert: &LockCertificate,
        msg: &[u8],
        store: &mut dyn Durable,
    ) -> Result<PartialSignature, SignError> {
        let msg_digest = keccak(&[b"pqtr/sign/v1/msg-digest", msg]);
        if cert.pool != pool_pub.pool
            || cert.msg_digest != msg_digest
            || !cert.verify(committee, roster_keys)
        {
            return Err(SignError::MissingLockQuorum);
        }
        self.consume_and_sign(pool_pub, msg, msg_digest, store)
    }

    fn consume_and_sign(
        &mut self,
        pool_pub: &PoolPublic,
        msg: &[u8],
        msg_digest: Hash,
        store: &mut dyn Durable,
    ) -> Result<PartialSignature, SignError> {
        let pool = pool_pub.pool;
        let share = match self.pools.remove(&pool) {
            None => return Err(SignError::InvalidPool),
            Some(PoolSlotState::Spent { .. }) => {
                self.pools.insert(pool, PoolSlotState::Spent { msg_digest });
                return Err(SignError::PoolAlreadySpent);
            }
            Some(PoolSlotState::Locked {
                msg_digest: locked_msg,
                share,
                ..
            }) => {
                if locked_msg != msg_digest {
                    // Restore lock and refuse conflicting digest.
                    self.pools.insert(
                        pool,
                        PoolSlotState::Locked {
                            seq: 0,
                            msg_digest: locked_msg,
                            share,
                        },
                    );
                    return Err(SignError::PoolLockedToOther);
                }
                share
            }
            Some(PoolSlotState::Fresh(share)) => share,
        };

        // Mark pool spent in memory and persist BEFORE computing/returning the partial signature.
        self.pools.insert(pool, PoolSlotState::Spent { msg_digest });
        self.persist(store)?;

        let (ctr, c_tilde, c_poly) = derive_challenge(&self.vk_digest, pool, &pool_pub.w, msg);
        let c_s = scalar_vec_coeff(&c_poly, &self.key.s_share);
        let z_share = vec_add(&share.p_share, &c_s);
        let c_rs = scalar_vec_coeff(&c_poly, &self.key.r_s);
        let r_z = vec_add(&share.r_p, &c_rs);
        drop(share);

        Ok(PartialSignature {
            seat: self.key.seat,
            pool,
            ctr,
            c_tilde,
            z_share,
            r_z,
        })
    }

    /// Test-only helper modeling a faulty implementation that omits `Lock` and
    /// `Durable` pool consumption on a forked board.
    #[cfg(test)]
    pub(crate) fn sign_unprotected_for_fork_test(
        &self,
        pool_pub: &PoolPublic,
        msg: &[u8],
    ) -> Result<PartialSignature, SignError> {
        let pool = pool_pub.pool;
        let share = match self.pools.get(&pool) {
            Some(PoolSlotState::Fresh(sh)) | Some(PoolSlotState::Locked { share: sh, .. }) => sh,
            _ => return Err(SignError::InvalidPool),
        };
        let (ctr, c_tilde, c_poly) = derive_challenge(&self.vk_digest, pool, &pool_pub.w, msg);
        let c_s = scalar_vec_coeff(&c_poly, &self.key.s_share);
        let z_share = vec_add(&share.p_share, &c_s);
        let c_rs = scalar_vec_coeff(&c_poly, &self.key.r_s);
        let r_z = vec_add(&share.r_p, &c_rs);
        Ok(PartialSignature {
            seat: self.key.seat,
            pool,
            ctr,
            c_tilde,
            z_share,
            r_z,
        })
    }
}

///Compute msg digest for `Lock` statements.
pub fn lock_message_digest(msg: &[u8]) -> Hash {
    keccak(&[b"pqtr/sign/v1/msg-digest", msg])
}

// ---- Individual share verification, blame, combination, and standalone verification ----

/// Verify a single seat's partial signature against the public BDLOP commitments
/// of `committee` and `pool_pub`. Returns the exact `BlameReason` on failure.
pub fn verify_partial(
    committee: &CommitteePublic,
    pool_pub: &PoolPublic,
    msg: &[u8],
    partial: &PartialSignature,
) -> Result<(), BlameReason> {
    let idx = partial.seat as usize;
    if idx >= committee.n
        || partial.pool != pool_pub.pool
        || partial.z_share.len() != L
        || partial.r_z.len() != MR
    {
        return Err(BlameReason::WrongChallenge);
    }
    let (want_ctr, want_tilde, c_poly) =
        derive_challenge(&committee.vk_digest, pool_pub.pool, &pool_pub.w, msg);
    if partial.ctr != want_ctr || partial.c_tilde.ct_eq(&want_tilde).unwrap_u8() == 0 {
        return Err(BlameReason::WrongChallenge);
    }
    if max_abs(&partial.r_z) > B_INF || norm2_sq(&partial.r_z) > committee.bdlop_bound_sq {
        return Err(BlameReason::RandomnessNormExceeded);
    }

    let c_s = &committee.seat_commits[idx];
    let c_p = &pool_pub.seat_commits[idx];

    let lhs_t0 = mat_vec_coeff(&committee.matrices.b0_hat, &partial.r_z);
    let rhs_t0 = vec_add(&c_p.t0, &scalar_vec_coeff(&c_poly, &c_s.t0));
    if lhs_t0 != rhs_t0 {
        return Err(BlameReason::AnchorBindingMismatch);
    }

    let lhs_t1 = vec_add(
        &mat_vec_coeff(&committee.matrices.b1_hat, &partial.r_z),
        &partial.z_share,
    );
    let rhs_t1 = vec_add(&c_p.t1, &scalar_vec_coeff(&c_poly, &c_s.t1));
    if lhs_t1 != rhs_t1 {
        return Err(BlameReason::AnchorShareMismatch);
    }
    Ok(())
}

/// Combine partial signatures into one compact `9,256`-byte `ThresholdSignature`,
/// returning both the signature (once at least `f + 1` valid shares are present)
/// and standalone `ShareBlame` evidence for every invalid partial signature.
pub fn combine(
    committee: &CommitteePublic,
    pool_pub: &PoolPublic,
    msg: &[u8],
    partials: &[PartialSignature],
) -> (Result<ThresholdSignature, SignError>, Vec<ShareBlame>) {
    let need = committee.f + 1;
    let mut valid: BTreeMap<Seat, &PartialSignature> = BTreeMap::new();
    let mut blames = Vec::new();

    for p in partials {
        if p.pool != pool_pub.pool || (p.seat as usize) >= committee.n {
            continue;
        }
        if valid.contains_key(&p.seat) {
            continue;
        }
        match verify_partial(committee, pool_pub, msg, p) {
            Ok(()) => {
                valid.insert(p.seat, p);
            }
            Err(reason) => {
                blames.push(ShareBlame {
                    guilty: p.seat,
                    pool: pool_pub.pool,
                    reason,
                    partial: p.clone(),
                });
            }
        }
    }

    if valid.len() < need {
        return (
            Err(SignError::InsufficientShares {
                valid: valid.len(),
                need,
            }),
            blames,
        );
    }

    let chosen_seats: Vec<Seat> = valid.keys().copied().take(need).collect();
    let first = valid[&chosen_seats[0]];
    let ctr = first.ctr;
    let c_tilde = first.c_tilde;
    let c_poly = signed_to_poly(&expand_challenge_signed(&c_tilde));

    let lambdas = committee.domain.lagrange_at_zero(&chosen_seats);
    let mut z = vec![ZERO_POLY; L];
    for (&seat, &lam) in chosen_seats.iter().zip(&lambdas) {
        let lam_f = ZQ.factor(lam);
        let z_i = &valid[&seat].z_share;
        for l_idx in 0..L {
            ZQ.mul_add_lazy(&mut z[l_idx], lam_f, &z_i[l_idx]);
        }
    }
    for poly in &mut z {
        ZQ.finish_lazy(poly);
    }

    // Recover the short error response z' = w + c * b - A * z mod q.
    let c_b = scalar_vec_coeff(&c_poly, &committee.vk.b);
    let w_plus_cb = vec_add(&pool_pub.w, &c_b);
    let a_z = mat_vec_coeff(&committee.matrices.a_hat, &z);
    let z_prime = vec_sub(&w_plus_cb, &a_z);

    if max_abs(&z) > B_INF
        || max_abs(&z_prime) > B_INF
        || norm2_sq(&z).saturating_add(norm2_sq(&z_prime)) > committee.vk.norm_bound_sq
    {
        return (Err(SignError::NormBoundExceeded), blames);
    }

    (
        Ok(ThresholdSignature {
            pool: pool_pub.pool,
            ctr,
            c_tilde,
            z,
            z_prime,
        }),
        blames,
    )
}

/// Standalone external verification of a `ThresholdSignature` given ONLY `vk`,
/// `msg`, and `sig`: `O(1)` time (`< 0.5 ms`) and `O(1)` size independent of `n`.
pub fn verify(vk: &VerifyKey, msg: &[u8], sig: &ThresholdSignature) -> bool {
    if vk.b.len() != K || sig.z.len() != L || sig.z_prime.len() != K {
        return false;
    }
    if max_abs(&sig.z) > B_INF || max_abs(&sig.z_prime) > B_INF {
        return false;
    }
    if norm2_sq(&sig.z).saturating_add(norm2_sq(&sig.z_prime)) > vk.norm_bound_sq {
        return false;
    }
    let c_signed = expand_challenge_signed(&sig.c_tilde);
    if !challenge_passes_spectral_cap(&c_signed) {
        return false;
    }
    let c_poly = signed_to_poly(&c_signed);
    let a_hat: Vec<Vec<Poly>> = (0..K)
        .map(|r| {
            (0..L)
                .map(|c| expand_uniform_poly(b"pqtr/sign/v1/mat-a", &vk.rho_a, r as u8, c as u8))
                .collect()
        })
        .collect();

    // Reconstruct w' = A z + z' - c b mod q and check c_tilde == H(vk, pool, w', msg, ctr).
    let a_z = mat_vec_coeff(&a_hat, &sig.z);
    let az_plus_zp = vec_add(&a_z, &sig.z_prime);
    let c_b = scalar_vec_coeff(&c_poly, &vk.b);
    let w_rec = vec_sub(&az_plus_zp, &c_b);

    let mut w_packed = Vec::with_capacity((K * D * Q_BITS as usize).div_ceil(8));
    pack_q28(&w_rec, &mut w_packed);
    let want_tilde = challenge_seed(&vk.digest(), sig.pool, &w_packed, msg, sig.ctr);
    sig.c_tilde.ct_eq(&want_tilde).unwrap_u8() == 1
}

/// Exact algebraic master-key recovery from two signatures `(sig1, sig2)`
/// emitted on the SAME pool when pre-sign `Lock` is omitted on a forked board:
/// `z_1 - z_2 = (c_1 - c_2) s mod q`.
pub fn recover_secret_from_pool_fork(
    vk: &VerifyKey,
    sig1: &ThresholdSignature,
    sig2: &ThresholdSignature,
) -> Option<(Vec<Poly>, Vec<Poly>)> {
    if sig1.pool != sig2.pool || sig1.c_tilde == sig2.c_tilde {
        return None;
    }
    let c1_hat = ntt_poly(&signed_to_poly(&expand_challenge_signed(&sig1.c_tilde)));
    let c2_hat = ntt_poly(&signed_to_poly(&expand_challenge_signed(&sig2.c_tilde)));
    let mut inv_diff = ZERO_POLY;
    for i in 0..D {
        let diff = ZQ.sub(c1_hat[i], c2_hat[i]);
        if diff == 0 {
            return None;
        }
        inv_diff[i] = ZQ.inv_public(diff);
    }

    let mut s_rec = Vec::with_capacity(L);
    for l_idx in 0..L {
        let z_diff = poly_sub(&sig1.z[l_idx], &sig2.z[l_idx]);
        let mut s_hat = ntt_poly(&z_diff);
        ZQ.mul_lanes(&mut s_hat, &inv_diff);
        s_rec.push(intt_poly(&s_hat));
    }

    let a_hat: Vec<Vec<Poly>> = (0..K)
        .map(|r| {
            (0..L)
                .map(|c| expand_uniform_poly(b"pqtr/sign/v1/mat-a", &vk.rho_a, r as u8, c as u8))
                .collect()
        })
        .collect();
    let a_s = mat_vec_coeff(&a_hat, &s_rec);
    let e_rec = vec_sub(&vk.b, &a_s);
    Some((s_rec, e_rec))
}

/// Forge an arbitrary standalone `ThresholdSignature` using a recovered master
/// secret `(s, e)`.
pub fn forge_with_recovered_secret(
    vk: &VerifyKey,
    s: &[Poly],
    e: &[Poly],
    pool: u32,
    msg: &[u8],
    nonce_seed: &Hash,
) -> Result<ThresholdSignature, SignError> {
    let a_hat: Vec<Vec<Poly>> = (0..K)
        .map(|r| {
            (0..L)
                .map(|c| expand_uniform_poly(b"pqtr/sign/v1/mat-a", &vk.rho_a, r as u8, c as u8))
                .collect()
        })
        .collect();
    let pp = sample_wide_mask_vec(
        b"pqtr/sign/v1/dealer-pool",
        &[nonce_seed, &pool.to_le_bytes()],
        L + K,
    );
    let p = &pp[..L];
    let p_prime = &pp[L..];
    let w = vec_add(&mat_vec_coeff(&a_hat, p), p_prime);
    let (ctr, c_tilde, c_poly) = derive_challenge(&vk.digest(), pool, &w, msg);
    let z = vec_add(p, &scalar_vec_coeff(&c_poly, s));
    let z_prime = vec_add(p_prime, &scalar_vec_coeff(&c_poly, e));
    if max_abs(&z) > B_INF
        || max_abs(&z_prime) > B_INF
        || norm2_sq(&z).saturating_add(norm2_sq(&z_prime)) > vk.norm_bound_sq
    {
        return Err(SignError::NormBoundExceeded);
    }
    Ok(ThresholdSignature {
        pool,
        ctr,
        c_tilde,
        z,
        z_prime,
    })
}
