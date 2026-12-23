//! Sparse packed ML-KEM-768 key generation: an executable sparse packed dealing session
//! ([`PackedDealing`], [`PackedSeat`], [`verify_packed_check`]) over the `GF(3329^2)` extension
//! evaluation domain, with `O(N log N)` Bluestein chirp-Z Shamir evaluation lifted onto `Fft62`,
//! `O(k log^2 k)` batch Lagrange interpolation, Vandermonde extraction, `pqtr_mpc::ligero`
//! pre-coin binding of every seat's received shares, and per-validator byte models up to
//! `n = 100,000`.
//!
//! ### The session
//! 1. The dealers of a [`RankedCut`] each sample `batch` data polynomials and one mask polynomial
//!    of degree `f + ell - 1` over `GF(3329^2)` (`ell` packed secrets at the slot points, privacy
//!    against `f` seats), evaluate them at all `n` seats with one Bluestein convolution each, and
//!    sign the Merkle root of the per-seat envelopes with their ticket.
//! 2. Each seat checks every envelope against its dealer's signed root, then commits to all
//!    shares it holds with a Ligero pre-coin commitment and posts the root.
//! 3. A coin is drawn after the roots. Each seat opens one random `GF(3329^13)`-linear
//!    combination of its shares, in which every mask polynomial has its own coefficient, with a
//!    Ligero opening proving the value is the combination of the committed shares.
//! 4. Anyone checks the openings and tests that the opened values lie on one polynomial of degree
//!    `f + ell - 1` ([`verify_packed_check`], a `2^-140` dual-code test in `O(N log^2 N)`).
//! 5. Seats apply the Vandermonde extractor across the cut: with at most `t` corrupt dealers,
//!    `|cut| - t` output sharings per data polynomial are uniform and unknown to the adversary.
//!
//! The degree test is the optimistic path: it accepts only if every validly opened value, from at
//! least `n - f` seats, lies on one polynomial. It rejects a dealer whose shares to honest seats
//! are not of degree `f + ell - 1`, and it rejects when a seat committed shares other than the
//! ones it was sent; telling those two apart is the dispute path of `pqtr-mpc` and is not
//! re-implemented here.
//!
//! ### Overcoming the `n = 3,328` `GF(3329)` ceiling without `O(n * f)` Horner blowup:
//! - `GF(3329)` has only `3,328` nonzero points. Working in the quadratic extension
//!   `GF(3329^2) = GF(3329)[u] / (u^2 - 3)` (`|GF(3329^2)*| = 11,082,240`, generator `G = 1 + 4u`)
//!   supports up to `5,541,120` disjoint validator seats `alpha_j = G^{2j}` and packed slot points
//!   `beta_v = G^{2v + 1}` at only **3 bytes (24 bits)** per share.
//! - Although `2^15` does not divide `3329^2 - 1 = 2^9 * 3^2 * 5 * 13 * 37`, Bluestein's identity
//!   `2 j k = j^2 + k^2 - (j - k)^2` turns evaluation of a degree-`D` polynomial at *all* `n`
//!   validator points `G^{2j}` into **one linear convolution of length `n + 2D`** over `GF(3329^2)`.
//! - Lifting the two `12`-bit limbs into the 61-bit NTT prime `Q_LIFT61 = 2^61 - 2^24 + 1`
//!   (`2^24 | Q_LIFT61 - 1`, exact integer sums `< 3 * 10^12 << Q_LIFT61`) executes that
//!   convolution via SIMD-accelerated [`pqtr_arith::zq62::Fft62`] in `O(N log N)` (~1.5 ms at
//!   `n = 16,384` instead of `8.9 * 10^7` Horner steps).

use crate::{
    SparseError, SparseSeat,
    sortition::{
        AnonDealerCredential, AnonRoster, CutEntry, RankedCut, TicketGuard, TicketView,
        VandermondeCohortParams, anon_ticket_wire_bytes, vandermonde_cohort_params,
    },
};
use pqtr_arith::zq62::{Factor, Fft62, Zq62};
use pqtr_core::{
    Hash, keccak,
    merkle::{Path as MerklePath, Tree as MerkleTree},
    shake256,
};
use pqtr_mpc::{
    ext::{EXT_BYTES, EXT_DEG, Ext},
    field::{F, Q as Q_KEM},
    ligero::{self, PrecoinOpening, PrecoinState},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    ops::{Add, Mul, Sub},
    sync::OnceLock,
};
use zeroize::Zeroize;

/// Prime `2^61 - 2^24 + 1 = 2,305,843,009,196,916,737` (`< 2^62`), supporting exact integer-lifted
/// radix-2 `Fft62` convolutions up to length `2^24 = 16,777,216` with zero modular wraparound on
/// `GF(3329^2)` Karatsuba sums (`max sum <= 2^20 * 6656^2 = 4.64 * 10^13 << 2.30 * 10^18`).
pub const Q_LIFT61: u64 = 0x1fff_ffff_ff00_0001;

/// Multiplicative group order `|GF(3329^2)*| = 3329^2 - 1 = 11,082,240`.
pub const FP2_MUL_ORDER: u64 = (Q_KEM as u64) * (Q_KEM as u64) - 1;

/// Maximum validator count supported by [`BluesteinFp2Domain`] (`ord(G^2)` capped by `Fft62` budget).
pub const MAX_FP2_SEATS: usize = 500_000;

static ZQ61: Zq62 = Zq62::new(Q_LIFT61);

fn root61(order: u64) -> u64 {
    assert!((Q_LIFT61 - 1).is_multiple_of(order));
    (2u64..)
        .map(|g| ZQ61.pow_public(g, (Q_LIFT61 - 1) / order))
        .find(|&w| ZQ61.pow_public(w, order / 2) == Q_LIFT61 - 1)
        .expect("primitive root exists in Z_Q_LIFT61")
}

struct CachedFft62 {
    fwd: Fft62,
    inv: Fft62,
    inv_n: Factor,
}

static FFT62_CACHE: [OnceLock<CachedFft62>; 21] = [
    OnceLock::new(),
    OnceLock::new(),
    OnceLock::new(),
    OnceLock::new(),
    OnceLock::new(),
    OnceLock::new(),
    OnceLock::new(),
    OnceLock::new(),
    OnceLock::new(),
    OnceLock::new(),
    OnceLock::new(),
    OnceLock::new(),
    OnceLock::new(),
    OnceLock::new(),
    OnceLock::new(),
    OnceLock::new(),
    OnceLock::new(),
    OnceLock::new(),
    OnceLock::new(),
    OnceLock::new(),
    OnceLock::new(),
];

fn cyclic_fft62(log_n: usize) -> &'static CachedFft62 {
    assert!((1..=20).contains(&log_n));
    FFT62_CACHE[log_n].get_or_init(|| {
        let size = 1usize << log_n;
        let omega = root61(size as u64);
        let omega_inv = ZQ61.inv_public(omega);
        CachedFft62 {
            fwd: Fft62::new(Q_LIFT61, size, omega),
            inv: Fft62::new(Q_LIFT61, size, omega_inv),
            inv_n: ZQ61.factor(ZQ61.inv_public(size as u64)),
        }
    })
}

// ---- Quadratic extension field GF(3329^2) = GF(3329)[u] / (u^2 - 3) ----

/// Element `c0 + c1 * u` of `GF(3329^2) = GF(3329)[u] / (u^2 - 3)` (`3` bytes packed).
#[derive(Copy, Clone, Default, Debug, PartialEq, Eq)]
pub struct Fp2(pub F, pub F);

impl Zeroize for Fp2 {
    fn zeroize(&mut self) {
        self.0.zeroize();
        self.1.zeroize();
    }
}

impl Fp2 {
    pub const ZERO: Self = Self(F(0), F(0));
    pub const ONE: Self = Self(F(1), F(0));
    /// Canonical multiplicative generator `1 + 4u` of `GF(3329^2)*` (exact order `11,082,240`).
    pub const GENERATOR: Self = Self(F(1), F(4));

    #[inline]
    pub const fn from_base(x: F) -> Self {
        Self(x, F(0))
    }

    pub fn pow_u64(mut self, mut exp: u64) -> Self {
        let mut acc = Self::ONE;
        while exp != 0 {
            if exp & 1 == 1 {
                acc = acc * self;
            }
            self = self * self;
            exp >>= 1;
        }
        acc
    }

    /// Multiplicative inverse via quadratic norm `N(c0 + c1 u) = c0^2 - 3 c1^2 in GF(3329)`.
    #[inline]
    pub fn inv(self) -> Self {
        let norm = self.0 * self.0 - F(3) * self.1 * self.1;
        let n_inv = norm.inv();
        Self(self.0 * n_inv, F(0) - self.1 * n_inv)
    }

    /// Pack two 12-bit canonical `GF(3329)` limbs into `3` bytes.
    #[inline]
    pub fn encode(self) -> [u8; 3] {
        let x = self.0.0;
        let y = self.1.0;
        [x as u8, ((x >> 8) | (y << 4)) as u8, (y >> 4) as u8]
    }

    #[inline]
    pub fn decode(b: [u8; 3]) -> Option<Self> {
        let x = (b[0] as u16) | (((b[1] & 0x0f) as u16) << 8);
        let y = ((b[1] >> 4) as u16) | ((b[2] as u16) << 4);
        if x >= Q_KEM || y >= Q_KEM {
            return None;
        }
        Some(Self(F(x), F(y)))
    }
}

impl Add for Fp2 {
    type Output = Self;
    #[inline]
    fn add(self, rhs: Self) -> Self {
        Self(self.0 + rhs.0, self.1 + rhs.1)
    }
}

impl Sub for Fp2 {
    type Output = Self;
    #[inline]
    fn sub(self, rhs: Self) -> Self {
        Self(self.0 - rhs.0, self.1 - rhs.1)
    }
}

impl Mul for Fp2 {
    type Output = Self;
    #[inline]
    fn mul(self, rhs: Self) -> Self {
        let p0 = self.0 * rhs.0;
        let p1 = self.1 * rhs.1;
        Self(p0 + F(3) * p1, self.0 * rhs.1 + self.1 * rhs.0)
    }
}

/// Montgomery batch inversion in `GF(3329^2)*`.
pub fn batch_inv_fp2(xs: &[Fp2]) -> Vec<Fp2> {
    if xs.is_empty() {
        return Vec::new();
    }
    let mut prefix = Vec::with_capacity(xs.len());
    let mut acc = Fp2::ONE;
    for &x in xs {
        debug_assert_ne!(x, Fp2::ZERO);
        prefix.push(acc);
        acc = acc * x;
    }
    let mut inv_acc = acc.inv();
    let mut out = vec![Fp2::ZERO; xs.len()];
    for i in (0..xs.len()).rev() {
        out[i] = inv_acc * prefix[i];
        inv_acc = inv_acc * xs[i];
    }
    out
}

/// Fast `O(N log N)` polynomial multiplication in `GF(3329^2)[X]` via Karatsuba lifting to `Fft62`.
pub fn poly_mul_fp2(a: &[Fp2], b: &[Fp2]) -> Vec<Fp2> {
    if a.is_empty() || b.is_empty() {
        return Vec::new();
    }
    let out_len = a.len() + b.len() - 1;
    if a.len().min(b.len()) <= 24 {
        let mut out = vec![Fp2::ZERO; out_len];
        for (i, &ai) in a.iter().enumerate() {
            if ai == Fp2::ZERO {
                continue;
            }
            for (j, &bj) in b.iter().enumerate() {
                out[i + j] = out[i + j] + ai * bj;
            }
        }
        while out.last() == Some(&Fp2::ZERO) {
            out.pop();
        }
        return out;
    }
    let size = out_len.next_power_of_two();
    let log_n = size.trailing_zeros() as usize;
    let fft = cyclic_fft62(log_n);

    let (mut a0, mut a1, mut a01) = (vec![0u64; size], vec![0u64; size], vec![0u64; size]);
    let (mut b0, mut b1, mut b01) = (vec![0u64; size], vec![0u64; size], vec![0u64; size]);
    for (i, &x) in a.iter().enumerate() {
        a0[i] = x.0.0 as u64;
        a1[i] = x.1.0 as u64;
        a01[i] = a0[i] + a1[i];
    }
    for (i, &y) in b.iter().enumerate() {
        b0[i] = y.0.0 as u64;
        b1[i] = y.1.0 as u64;
        b01[i] = b0[i] + b1[i];
    }

    fft.fwd.evaluate(&mut a0);
    fft.fwd.evaluate(&mut a1);
    fft.fwd.evaluate(&mut a01);
    fft.fwd.evaluate(&mut b0);
    fft.fwd.evaluate(&mut b1);
    fft.fwd.evaluate(&mut b01);

    for i in 0..size {
        a0[i] = ZQ61.mul(a0[i], b0[i]);
        a1[i] = ZQ61.mul(a1[i], b1[i]);
        a01[i] = ZQ61.mul(a01[i], b01[i]);
    }

    fft.inv.evaluate(&mut a0);
    fft.inv.evaluate(&mut a1);
    fft.inv.evaluate(&mut a01);

    let mut out = Vec::with_capacity(out_len);
    for i in 0..out_len {
        let p0 = F::reduce_u64(ZQ61.mul_fixed(fft.inv_n, a0[i]));
        let p1 = F::reduce_u64(ZQ61.mul_fixed(fft.inv_n, a1[i]));
        let p01 = F::reduce_u64(ZQ61.mul_fixed(fft.inv_n, a01[i]));
        out.push(Fp2(p0 + F(3) * p1, p01 - p0 - p1));
    }
    while out.last() == Some(&Fp2::ZERO) {
        out.pop();
    }
    out
}

// ---- Bluestein Chirp-Z `O(N log N)` Multi-Point Shamir Evaluator over `GF(3329^2)` ----

/// Precomputed Bluestein chirp-Z Shamir domain over `GF(3329^2)` evaluating degree-`<= max_degree`
/// polynomials across all `n` validator seats `alpha_j = G^{2j}` in a single `Fft62` convolution.
pub struct BluesteinFp2Domain {
    pub n: usize,
    pub max_degree: usize,
    pub alpha: Vec<Fp2>,
    pub beta: Vec<Fp2>,
    fft_size: usize,
    log_fft: usize,
    chirp_k: Vec<Fp2>,
    chirp_j: Vec<Fp2>,
    ker0_hat: Vec<u64>,
    ker1_hat: Vec<u64>,
    ker01_hat: Vec<u64>,
}

impl BluesteinFp2Domain {
    pub fn new(n: usize, max_degree: usize, ell_slots: usize) -> Result<Self, SparseError> {
        if !(4..=MAX_FP2_SEATS).contains(&n) || max_degree >= n {
            return Err(SparseError::InvalidDomainSize);
        }
        let conv_len = n + 2 * max_degree;
        let fft_size = conv_len.next_power_of_two().max(2);
        let log_fft = fft_size.trailing_zeros() as usize;
        if log_fft > 20 {
            return Err(SparseError::InvalidDomainSize);
        }

        let g = Fp2::GENERATOR;
        let g2 = g * g;
        let g_inv = g.inv();

        let mut alpha = Vec::with_capacity(n);
        let mut cur = Fp2::ONE;
        for _ in 0..n {
            alpha.push(cur);
            cur = cur * g2;
        }

        // Odd powers G^{2v + 1} never collide with even powers G^{2j}.
        let mut beta = Vec::with_capacity(ell_slots);
        let mut cur_odd = g;
        for _ in 0..ell_slots {
            beta.push(cur_odd);
            cur_odd = cur_odd * g2;
        }

        let sq_mod = |x: i128| -> u64 {
            let sq = x
                .unsigned_abs()
                .checked_mul(x.unsigned_abs())
                .expect("sq < 2^128");
            (sq % (FP2_MUL_ORDER as u128)) as u64
        };

        let chirp_k: Vec<Fp2> = (0..=max_degree)
            .map(|k| g.pow_u64(sq_mod(k as i128)))
            .collect();
        let chirp_j: Vec<Fp2> = (0..n).map(|j| g.pow_u64(sq_mod(j as i128))).collect();

        let fft = cyclic_fft62(log_fft);
        let mut ker0_hat = vec![0u64; fft_size];
        let mut ker1_hat = vec![0u64; fft_size];
        let mut ker01_hat = vec![0u64; fft_size];
        for m in 0..(n + max_degree) {
            let val = g_inv.pow_u64(sq_mod(m as i128 - max_degree as i128));
            ker0_hat[m] = val.0.0 as u64;
            ker1_hat[m] = val.1.0 as u64;
            ker01_hat[m] = ker0_hat[m] + ker1_hat[m];
        }
        fft.fwd.evaluate(&mut ker0_hat);
        fft.fwd.evaluate(&mut ker1_hat);
        fft.fwd.evaluate(&mut ker01_hat);

        Ok(Self {
            n,
            max_degree,
            alpha,
            beta,
            fft_size,
            log_fft,
            chirp_k,
            chirp_j,
            ker0_hat,
            ker1_hat,
            ker01_hat,
        })
    }

    /// Evaluate `coeffs[0] + coeffs[1] X + ... + coeffs[d] X^d` (`d <= self.max_degree`) at all
    /// `n` validator seats `alpha_0 .. alpha_{n-1}` in `O((n + d) log(n + d))`.
    pub fn evaluate_all(&self, coeffs: &[Fp2]) -> Vec<Fp2> {
        assert!(coeffs.len() <= self.max_degree + 1);
        let mut a0 = vec![0u64; self.fft_size];
        let mut a1 = vec![0u64; self.fft_size];
        let mut a01 = vec![0u64; self.fft_size];
        self.evaluate_all_with_scratch(coeffs, &mut a0, &mut a1, &mut a01)
    }

    pub fn evaluate_all_with_scratch(
        &self,
        coeffs: &[Fp2],
        a0: &mut [u64],
        a1: &mut [u64],
        a01: &mut [u64],
    ) -> Vec<Fp2> {
        assert!(coeffs.len() <= self.max_degree + 1);
        assert!(
            a0.len() == self.fft_size && a1.len() == self.fft_size && a01.len() == self.fft_size
        );
        a0.fill(0);
        a1.fill(0);
        a01.fill(0);

        for (k, &c) in coeffs.iter().enumerate() {
            let ck = c * self.chirp_k[k];
            let x0 = ck.0.0 as u64;
            let x1 = ck.1.0 as u64;
            a0[k] = x0;
            a1[k] = x1;
            a01[k] = x0 + x1;
        }

        let fft = cyclic_fft62(self.log_fft);
        fft.fwd.evaluate(a0);
        fft.fwd.evaluate(a1);
        fft.fwd.evaluate(a01);

        for i in 0..self.fft_size {
            a0[i] = ZQ61.mul(a0[i], self.ker0_hat[i]);
            a1[i] = ZQ61.mul(a1[i], self.ker1_hat[i]);
            a01[i] = ZQ61.mul(a01[i], self.ker01_hat[i]);
        }

        fft.inv.evaluate(a0);
        fft.inv.evaluate(a1);
        fft.inv.evaluate(a01);

        let d = self.max_degree;
        let mut out = Vec::with_capacity(self.n);
        for j in 0..self.n {
            let p0 = F::reduce_u64(ZQ61.mul_fixed(fft.inv_n, a0[d + j]));
            let p1 = F::reduce_u64(ZQ61.mul_fixed(fft.inv_n, a1[d + j]));
            let p01 = F::reduce_u64(ZQ61.mul_fixed(fft.inv_n, a01[d + j]));
            let conv = Fp2(p0 + F(3) * p1, p01 - p0 - p1);
            out.push(self.chirp_j[j] * conv);
        }
        out
    }

    /// Fast `O(k log^2 k)` Lagrange interpolation weights at `target` (e.g. `Fp2::ZERO` or a packed
    /// slot point `beta[v]`) for distinct validator `seats`:
    /// `\lambda_i(target) = M(target) / ((target - x_i) * M'(x_i))` in `GF(3329^2)`.
    pub fn lagrange_weights_at(&self, seats: &[SparseSeat], target: Fp2) -> Vec<Fp2> {
        if seats.is_empty() {
            return Vec::new();
        }
        if seats.len() == 1 {
            return vec![Fp2::ONE];
        }
        let xs: Vec<Fp2> = seats.iter().map(|&s| self.alpha[s as usize]).collect();
        if let Some(hit) = xs.iter().position(|&x| x == target) {
            let mut unit = vec![Fp2::ZERO; xs.len()];
            unit[hit] = Fp2::ONE;
            return unit;
        }

        let m_poly = build_vanishing_fp2(&xs);
        let m_at_target = eval_horner_fp2(&m_poly, target);
        let dm = poly_derivative_fp2(&m_poly);
        let dm_evals = multipoint_eval_fp2(&dm, &xs);

        let denoms: Vec<Fp2> = xs
            .iter()
            .zip(&dm_evals)
            .map(|(&xi, &mp)| (target - xi) * mp)
            .collect();
        let inv_denoms = batch_inv_fp2(&denoms);
        inv_denoms
            .into_iter()
            .map(|inv_d| m_at_target * inv_d)
            .collect()
    }
}

fn eval_horner_fp2(poly: &[Fp2], x: Fp2) -> Fp2 {
    poly.iter().rev().fold(Fp2::ZERO, |acc, &c| acc * x + c)
}

fn poly_derivative_fp2(p: &[Fp2]) -> Vec<Fp2> {
    if p.len() <= 1 {
        return Vec::new();
    }
    let mut out: Vec<Fp2> = (1..p.len())
        .map(|i| {
            let c = F::reduce_u32(i as u32);
            Fp2(p[i].0 * c, p[i].1 * c)
        })
        .collect();
    while out.last() == Some(&Fp2::ZERO) {
        out.pop();
    }
    out
}

fn poly_series_inv_fp2(f: &[Fp2], len: usize) -> Vec<Fp2> {
    assert!(!f.is_empty() && f[0] != Fp2::ZERO && len >= 1);
    let mut g = vec![f[0].inv()];
    let mut cur = 1usize;
    while cur < len {
        let next = (2 * cur).min(len);
        let fg = poly_mul_fp2(&f[..f.len().min(next)], &g);
        let mut two_minus = vec![Fp2::ZERO; next];
        let fg0 = fg.first().copied().unwrap_or(Fp2::ZERO);
        two_minus[0] = Fp2::from_base(F(2)) - fg0;
        for i in 1..next {
            if let Some(&v) = fg.get(i) {
                two_minus[i] = Fp2::ZERO - v;
            }
        }
        g = poly_mul_fp2(&g, &two_minus);
        g.truncate(next);
        cur = next;
    }
    g
}

fn poly_rem_fp2(a: &[Fp2], b: &[Fp2]) -> Vec<Fp2> {
    let b_len = match b.iter().rposition(|&x| x != Fp2::ZERO) {
        Some(idx) => idx + 1,
        None => panic!("division by zero polynomial"),
    };
    let b = &b[..b_len];
    let a_len = match a.iter().rposition(|&x| x != Fp2::ZERO) {
        Some(idx) => idx + 1,
        None => return Vec::new(),
    };
    if a_len < b_len {
        return a[..a_len].to_vec();
    }
    if b_len == 1 {
        return Vec::new();
    }
    let q_len = a_len - b_len + 1;
    if b_len <= 48 || q_len <= 48 {
        let mut rem = a[..a_len].to_vec();
        let inv_lead = if b[b_len - 1] == Fp2::ONE {
            Fp2::ONE
        } else {
            b[b_len - 1].inv()
        };
        for hi in (b_len - 1..a_len).rev() {
            let coeff = rem[hi] * inv_lead;
            if coeff == Fp2::ZERO {
                continue;
            }
            let base = hi + 1 - b_len;
            for j in 0..b_len - 1 {
                rem[base + j] = rem[base + j] - coeff * b[j];
            }
            rem[hi] = Fp2::ZERO;
        }
        rem.truncate(b_len - 1);
        while rem.last() == Some(&Fp2::ZERO) {
            rem.pop();
        }
        return rem;
    }
    let rev_a: Vec<Fp2> = (0..q_len).map(|i| a[a_len - 1 - i]).collect();
    let rev_b: Vec<Fp2> = (0..q_len)
        .map(|i| {
            if i < b_len {
                b[b_len - 1 - i]
            } else {
                Fp2::ZERO
            }
        })
        .collect();
    let inv_rev_b = poly_series_inv_fp2(&rev_b, q_len);
    let mut rev_q = poly_mul_fp2(&rev_a, &inv_rev_b);
    rev_q.resize(q_len, Fp2::ZERO);
    let q_poly: Vec<Fp2> = (0..q_len).map(|i| rev_q[q_len - 1 - i]).collect();
    let qb = poly_mul_fp2(&q_poly, b);
    let mut rem: Vec<Fp2> = (0..b_len - 1)
        .map(|i| a[i] - qb.get(i).copied().unwrap_or(Fp2::ZERO))
        .collect();
    while rem.last() == Some(&Fp2::ZERO) {
        rem.pop();
    }
    rem
}

fn build_vanishing_fp2(xs: &[Fp2]) -> Vec<Fp2> {
    if xs.len() <= 24 {
        let mut prod = vec![Fp2::ONE];
        for &x in xs {
            prod = poly_mul_fp2(&prod, &[Fp2::ZERO - x, Fp2::ONE]);
        }
        return prod;
    }
    let mid = xs.len() / 2;
    let l = build_vanishing_fp2(&xs[..mid]);
    let r = build_vanishing_fp2(&xs[mid..]);
    poly_mul_fp2(&l, &r)
}

fn multipoint_eval_fp2(poly: &[Fp2], xs: &[Fp2]) -> Vec<Fp2> {
    if xs.is_empty() {
        return Vec::new();
    }
    if poly.is_empty() {
        return vec![Fp2::ZERO; xs.len()];
    }
    if xs.len() <= 48 || poly.len() <= 48 {
        return xs.iter().map(|&x| eval_horner_fp2(poly, x)).collect();
    }

    enum Node {
        Leaf {
            mod_poly: Vec<Fp2>,
            pts: Vec<Fp2>,
        },
        Internal {
            mod_poly: Vec<Fp2>,
            l: Box<Node>,
            r: Box<Node>,
        },
    }
    impl Node {
        fn build(xs: &[Fp2]) -> Self {
            if xs.len() <= 48 {
                let mut prod = vec![Fp2::ONE];
                for &x in xs {
                    prod = poly_mul_fp2(&prod, &[Fp2::ZERO - x, Fp2::ONE]);
                }
                Self::Leaf {
                    mod_poly: prod,
                    pts: xs.to_vec(),
                }
            } else {
                let mid = xs.len() / 2;
                let l = Box::new(Self::build(&xs[..mid]));
                let r = Box::new(Self::build(&xs[mid..]));
                let mod_poly = poly_mul_fp2(l.poly(), r.poly());
                Self::Internal { mod_poly, l, r }
            }
        }
        fn poly(&self) -> &[Fp2] {
            match self {
                Self::Leaf { mod_poly, .. } | Self::Internal { mod_poly, .. } => mod_poly,
            }
        }
        fn down(&self, cur: &[Fp2], out: &mut Vec<Fp2>) {
            let rem = poly_rem_fp2(cur, self.poly());
            match self {
                Self::Leaf { pts, .. } => {
                    for &x in pts {
                        out.push(eval_horner_fp2(&rem, x));
                    }
                }
                Self::Internal { l, r, .. } => {
                    l.down(&rem, out);
                    r.down(&rem, out);
                }
            }
        }
    }

    let root = Node::build(xs);
    let mut out = Vec::with_capacity(xs.len());
    root.down(poly, &mut out);
    out
}

// ---- Vandermonde Extraction over `GF(3329^2)` & Ligero Pre-Coin Check Binding ----

/// Extract `k_extract = qualified_shares.len() - t_corrupt_max` uniform independent sharings at one
/// validator seat from `m_qual` sparse dealers' `Fp2` shares using a Vandermonde matrix over
/// `GF(3329)` (`m_qual <= 3,328`) or `GF(3329^2)`.
pub fn vandermonde_extract_fp2(dealer_shares: &[Fp2], k_extract: usize) -> Vec<Fp2> {
    let m = dealer_shares.len();
    assert!(k_extract <= m);
    let g = Fp2::GENERATOR;
    let pts: Vec<Fp2> = (0..m).map(|j| g.pow_u64((j + 1) as u64)).collect();
    let mut cur_row = vec![Fp2::ONE; m];
    let mut out = Vec::with_capacity(k_extract);
    for row in 0..k_extract {
        let mut acc = Fp2::ZERO;
        for j in 0..m {
            acc = acc + cur_row[j] * dealer_shares[j];
        }
        out.push(acc);
        if row + 1 < k_extract {
            for j in 0..m {
                cur_row[j] = cur_row[j] * pts[j];
            }
        }
    }
    out
}

// ---- Ligero pre-coin binding of a seat's `Fp2` shares ----

/// Element `X + Y u` of `GF(3329^13)[u] / (u^2 - 3) = GF(3329^26)`: the value of a
/// `GF(3329^13)`-linear combination of `GF(3329^2)` shares.
#[derive(Copy, Clone, Default, Debug, PartialEq, Eq)]
pub struct Ext2(pub Ext, pub Ext);

impl Ext2 {
    pub const ZERO: Self = Self(Ext::ZERO, Ext::ZERO);

    /// Multiply by `s = a + b u in GF(3329^2)`: `(aX + 3bY) + (aY + bX) u`.
    #[inline]
    pub fn scale_fp2(self, s: Fp2) -> Self {
        Self(
            self.0.scale(s.0) + self.1.scale(F(3) * s.1),
            self.1.scale(s.0) + self.0.scale(s.1),
        )
    }
}

impl Add for Ext2 {
    type Output = Self;
    #[inline]
    fn add(self, rhs: Self) -> Self {
        Self(self.0 + rhs.0, self.1 + rhs.1)
    }
}

/// Commit to a validator's received `Fp2` shares with `pqtr_mpc::ligero` *before* the check coin
/// is drawn (`(293 / 3072)^39 < 2^-132.2` commitment soundness against late adaptive corruption).
pub fn commit_fp2_shares_ligero(
    session: &Hash,
    who: usize,
    validator_seed: &Hash,
    shares: &[Fp2],
) -> (Hash, PrecoinState) {
    let mut witness = Vec::with_capacity(2 * shares.len());
    for s in shares {
        witness.push(s.0);
        witness.push(s.1);
    }
    let mut derived = [0u8; 32];
    shake256(
        &[
            b"pqtr/sparse/v1/kem-ligero-seed",
            session,
            validator_seed,
            &(who as u64).to_le_bytes(),
        ],
        &mut derived,
    );
    let res = PrecoinState::commit(session, who, &derived, &witness);
    derived.zeroize();
    witness.zeroize();
    res
}

/// The check combination's coefficients, one per committed share, drawn from the coin.
pub fn fp2_check_coeffs(session: &Hash, check_coin: &Hash, count: usize) -> Vec<Ext> {
    Ext::sample_shake(
        b"pqtr/sparse/v1/kem-lig-gamma",
        &[session, check_coin],
        count,
    )
}

/// Both limbs of share `i` carry the same coefficient `gamma_i`, so the opened pair is the
/// `GF(3329^13)`-linear combination `sum_i gamma_i * share_i`, an element of [`Ext2`].
fn fp2_ligero_statement(
    session: &Hash,
    who: usize,
    root: &Hash,
    check_coin: &Hash,
    gamma: &[Ext],
    value: Ext2,
) -> ([Ext; 2], Ext, Vec<Ext>) {
    let bound = [value.0, value.1];
    let rho = ligero::binding_weights(session, who, root, check_coin, &bound);
    let target = rho[0] * value.0 + rho[1] * value.1;
    let mut flat = Vec::with_capacity(2 * gamma.len());
    for &g in gamma {
        flat.push(rho[0] * g);
        flat.push(rho[1] * g);
    }
    (bound, target, flat)
}

/// Open the check combination of the committed `shares`: its value and the Ligero opening.
pub fn open_fp2_ligero(
    state: &PrecoinState,
    session: &Hash,
    who: usize,
    check_coin: &Hash,
    shares: &[Fp2],
) -> (Ext2, PrecoinOpening) {
    let gamma = fp2_check_coeffs(session, check_coin, shares.len());
    let mut value = Ext2::ZERO;
    for (g, s) in gamma.iter().zip(shares) {
        value = value + Ext2(g.scale(s.0), g.scale(s.1));
    }
    let (bound, _, flat) =
        fp2_ligero_statement(session, who, &state.root(), check_coin, &gamma, value);
    (value, state.open(session, who, check_coin, &bound, &flat))
}

/// Verify, from public data only, that `value` is the check combination of the `count` shares
/// committed under `root`.
pub fn verify_fp2_ligero(
    session: &Hash,
    who: usize,
    root: &Hash,
    check_coin: &Hash,
    count: usize,
    value: Ext2,
    opening: &PrecoinOpening,
) -> bool {
    let gamma = fp2_check_coeffs(session, check_coin, count);
    let (bound, target, flat) = fp2_ligero_statement(session, who, root, check_coin, &gamma, value);
    ligero::verify_opening(
        session, who, root, check_coin, &bound, target, &flat, opening,
    )
}

// ---- Executable sparse packed dealing session ----

/// Shape of one sparse packed dealing session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PackedDealParams {
    pub n: usize,
    pub f: usize,
    /// Packed secrets per polynomial.
    pub ell: usize,
    /// Polynomial degree `f + ell - 1`: any `f` shares are independent of the `ell` secrets.
    pub degree: usize,
    /// Data polynomials per dealer; each dealer adds one mask polynomial for the check.
    pub batch: usize,
}

impl PackedDealParams {
    /// Requires `1 <= ell <= f`, so that the `n - f` seats an honest majority guarantees exceed
    /// the `degree + 1` points that determine a polynomial.
    pub fn new(n: usize, ell: usize, batch: usize) -> Result<Self, SparseError> {
        let f = n.saturating_sub(1) / 3;
        if n < 4 || ell == 0 || ell > f || batch == 0 {
            return Err(SparseError::InvalidCommittee);
        }
        Ok(Self {
            n,
            f,
            ell,
            degree: f + ell - 1,
            batch,
        })
    }

    pub fn domain(&self) -> Result<BluesteinFp2Domain, SparseError> {
        BluesteinFp2Domain::new(self.n, self.degree, self.ell)
    }

    /// Polynomials per dealer: `batch` data and one mask (the last).
    pub const fn polys(&self) -> usize {
        self.batch + 1
    }
}

fn sample_fp2_vec(tag: &[u8], parts: &[&[u8]], count: usize) -> Vec<Fp2> {
    let limbs: Vec<F> = Ext::sample_shake(tag, parts, (2 * count).div_ceil(EXT_DEG))
        .into_iter()
        .flat_map(|e| e.0)
        .collect();
    limbs[..2 * count]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| Fp2(c[0], c[1]))
        .collect()
}

fn packed_coeffs(params: &PackedDealParams, deal_seed: &Hash) -> Vec<Vec<Fp2>> {
    let per = params.degree + 1;
    let flat = sample_fp2_vec(
        b"pqtr/sparse/v1/kem-deal-coeffs",
        &[deal_seed],
        params.polys() * per,
    );
    flat.chunks_exact(per).map(|c| c.to_vec()).collect()
}

fn packed_env_hash(seat: SparseSeat, salt: &Hash, shares: &[Fp2]) -> Hash {
    let mut bytes = Vec::with_capacity(4 + 32 + 3 * shares.len());
    bytes.extend_from_slice(&seat.to_le_bytes());
    bytes.extend_from_slice(salt);
    for s in shares {
        bytes.extend_from_slice(&s.encode());
    }
    keccak(&[b"pqtr/sparse/v1/kem-deal-env", &bytes])
}

/// What one dealer sends one seat: its share of each of the dealer's polynomials.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackedEnvelope {
    pub seat: SparseSeat,
    pub shares: Vec<Fp2>,
    pub salt: Hash,
    /// Path of this envelope's hash to the dealer's signed `header_digest`.
    pub path: MerklePath,
}

impl PackedEnvelope {
    pub fn wire_bytes(&self) -> usize {
        4 + 3 * self.shares.len() + 32 + 4 + 32 * self.path.siblings.len()
    }
}

/// One dealer's packed dealing across all `n` seats.
pub struct PackedDealing {
    /// Merkle root over the `n` seat-envelope hashes; the dealer's ticket signs it.
    pub header_digest: Hash,
    /// `[seat][poly]`.
    shares: Vec<Vec<Fp2>>,
    salts: Vec<Hash>,
    tree: MerkleTree,
}

impl PackedDealing {
    /// Sample the dealer's polynomials from `deal_seed` and evaluate each at all `n` seats with
    /// one Bluestein convolution.
    pub fn deal(params: &PackedDealParams, domain: &BluesteinFp2Domain, deal_seed: &Hash) -> Self {
        let evals: Vec<Vec<Fp2>> = packed_coeffs(params, deal_seed)
            .iter()
            .map(|c| domain.evaluate_all(c))
            .collect();
        let shares = (0..params.n)
            .map(|seat| evals.iter().map(|e| e[seat]).collect())
            .collect();
        Self::seal(shares, deal_seed)
    }

    fn seal(shares: Vec<Vec<Fp2>>, deal_seed: &Hash) -> Self {
        let salts: Vec<Hash> = (0..shares.len() as u32)
            .map(|seat| {
                keccak(&[
                    b"pqtr/sparse/v1/kem-deal-salt",
                    deal_seed,
                    &seat.to_le_bytes(),
                ])
            })
            .collect();
        let leaves = shares
            .iter()
            .zip(&salts)
            .enumerate()
            .map(|(seat, (sh, salt))| packed_env_hash(seat as SparseSeat, salt, sh))
            .collect();
        let tree = MerkleTree::new(leaves).expect("n >= 4");
        Self {
            header_digest: tree.root(),
            shares,
            salts,
            tree,
        }
    }

    /// The message this dealer sends `seat`.
    pub fn envelope(&self, seat: SparseSeat) -> Option<PackedEnvelope> {
        let i = seat as usize;
        Some(PackedEnvelope {
            seat,
            shares: self.shares.get(i)?.clone(),
            salt: self.salts[i],
            path: self.tree.path(seat)?,
        })
    }

    /// What a seat checks on receipt: its envelope is the one under the signed header.
    pub fn verify_envelope(
        params: &PackedDealParams,
        header_digest: &Hash,
        env: &PackedEnvelope,
    ) -> bool {
        env.shares.len() == params.polys()
            && (env.seat as usize) < params.n
            && env.path.index == env.seat
            && env.path.verify(
                header_digest,
                params.n as u32,
                packed_env_hash(env.seat, &env.salt, &env.shares),
            )
    }

    /// The packed secrets `[poly][slot]` a dealer's seed defines (its polynomials at the slot
    /// points).
    pub fn slot_secrets(
        params: &PackedDealParams,
        domain: &BluesteinFp2Domain,
        deal_seed: &Hash,
    ) -> Vec<Vec<Fp2>> {
        packed_coeffs(params, deal_seed)
            .iter()
            .map(|c| domain.beta.iter().map(|&b| eval_horner_fp2(c, b)).collect())
            .collect()
    }
}

/// The coin of the degree check, drawn after every seat's commitment root is posted.
pub fn packed_check_coin(session: &Hash, cut_digest: &Hash, roots: &[Hash]) -> Hash {
    keccak(&[
        b"pqtr/sparse/v1/kem-check-coin",
        session,
        cut_digest,
        roots.as_flattened(),
    ])
}

/// One seat's opening of the check combination.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackedCheckOpening {
    pub seat: SparseSeat,
    pub value: Ext2,
    pub opening: PrecoinOpening,
}

impl PackedCheckOpening {
    pub fn wire_bytes(&self) -> usize {
        4 + 2 * EXT_BYTES + self.opening.wire_bytes()
    }
}

/// One seat's state through a session: the shares it accepted, in cut order, under a Ligero
/// pre-coin commitment.
pub struct PackedSeat {
    pub seat: SparseSeat,
    /// The posted commitment root.
    pub root: Hash,
    polys: usize,
    /// `[dealer in cut order][poly]`, flattened.
    shares: Vec<Fp2>,
    state: PrecoinState,
}

impl Drop for PackedSeat {
    fn drop(&mut self) {
        self.shares.zeroize();
        self.state.wipe();
    }
}

impl PackedSeat {
    /// Check each dealer's envelope against the header its ticket signed (`headers` in cut
    /// order), then commit to all shares.
    pub fn receive(
        params: &PackedDealParams,
        session: &Hash,
        seat: SparseSeat,
        validator_seed: &Hash,
        headers: &[Hash],
        envelopes: &[PackedEnvelope],
    ) -> Result<Self, SparseError> {
        if headers.len() != envelopes.len() || headers.is_empty() {
            return Err(SparseError::InvalidDealing);
        }
        let mut shares = Vec::with_capacity(headers.len() * params.polys());
        for (header, env) in headers.iter().zip(envelopes) {
            if env.seat != seat || !PackedDealing::verify_envelope(params, header, env) {
                return Err(SparseError::InvalidDealing);
            }
            shares.extend_from_slice(&env.shares);
        }
        Ok(Self::commit(params, session, seat, validator_seed, shares))
    }

    fn commit(
        params: &PackedDealParams,
        session: &Hash,
        seat: SparseSeat,
        validator_seed: &Hash,
        shares: Vec<Fp2>,
    ) -> Self {
        let (root, state) =
            commit_fp2_shares_ligero(session, seat as usize, validator_seed, &shares);
        Self {
            seat,
            root,
            polys: params.polys(),
            shares,
            state,
        }
    }

    /// Open the check combination of the committed shares for `check_coin`.
    pub fn open_check(&self, session: &Hash, check_coin: &Hash) -> PackedCheckOpening {
        let (value, opening) = open_fp2_ligero(
            &self.state,
            session,
            self.seat as usize,
            check_coin,
            &self.shares,
        );
        PackedCheckOpening {
            seat: self.seat,
            value,
            opening,
        }
    }

    /// This seat's shares of the extracted sharings, `[data poly][output]`, for `yield_k` outputs
    /// per data polynomial. The mask polynomial is never extracted.
    pub fn extract(&self, yield_k: usize) -> Vec<Vec<Fp2>> {
        (0..self.polys - 1)
            .map(|r| {
                let column: Vec<Fp2> = self.shares.chunks_exact(self.polys).map(|d| d[r]).collect();
                vandermonde_extract_fp2(&column, yield_k)
            })
            .collect()
    }
}

/// Outcome of an accepted degree check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackedCheckReport {
    /// Seats whose openings verified; their values lie on one polynomial of degree `<= degree`.
    pub accepted: Vec<SparseSeat>,
    /// Seats whose Ligero opening did not verify against their own posted root.
    pub rejected_openings: Vec<SparseSeat>,
}

/// Verify the seats' check openings against their posted `roots` (indexed by seat) and test that
/// the opened values of all accepted seats lie on one polynomial of degree `<= params.degree`.
///
/// The low-degree test is the dual-code identity `sum_i y_i R(x_i) / M'(x_i) = 0` for every `R`
/// of degree `<= N - degree - 2` (`M` the vanishing polynomial of the `N` accepted points), run
/// for six `R` drawn from the transcript after the values are fixed: a set of values not on such
/// a polynomial passes with probability at most `|GF(3329^2)|^-6 < 2^-140`.
pub fn verify_packed_check(
    params: &PackedDealParams,
    domain: &BluesteinFp2Domain,
    session: &Hash,
    check_coin: &Hash,
    dealers: usize,
    roots: &[Hash],
    openings: &[PackedCheckOpening],
) -> Result<PackedCheckReport, SparseError> {
    if roots.len() != params.n || domain.n != params.n || domain.max_degree != params.degree {
        return Err(SparseError::InvalidCommittee);
    }
    let count = dealers * params.polys();
    let mut seen = BTreeSet::new();
    let mut points: Vec<(SparseSeat, Ext2)> = Vec::new();
    let mut rejected_openings = Vec::new();
    for o in openings {
        if (o.seat as usize) >= params.n || !seen.insert(o.seat) {
            continue;
        }
        if verify_fp2_ligero(
            session,
            o.seat as usize,
            &roots[o.seat as usize],
            check_coin,
            count,
            o.value,
            &o.opening,
        ) {
            points.push((o.seat, o.value));
        } else {
            rejected_openings.push(o.seat);
        }
    }
    let need = params.n - params.f;
    if points.len() < need {
        return Err(SparseError::InsufficientShares {
            valid: points.len(),
            need,
        });
    }

    let xs: Vec<Fp2> = points
        .iter()
        .map(|&(s, _)| domain.alpha[s as usize])
        .collect();
    let dm = poly_derivative_fp2(&build_vanishing_fp2(&xs));
    let inv_dm = batch_inv_fp2(&multipoint_eval_fp2(&dm, &xs));
    let mut transcript = Vec::with_capacity(points.len() * (4 + 2 * EXT_BYTES));
    for (seat, y) in &points {
        transcript.extend_from_slice(&seat.to_le_bytes());
        transcript.extend_from_slice(&y.0.encode());
        transcript.extend_from_slice(&y.1.encode());
    }
    let r_len = points.len() - params.degree - 1;
    const REPS: usize = 6;
    let r_flat = sample_fp2_vec(
        b"pqtr/sparse/v1/kem-check-dual",
        &[session, check_coin, &transcript],
        REPS * r_len,
    );
    for r in r_flat.chunks_exact(r_len) {
        let r_at = multipoint_eval_fp2(r, &xs);
        let mut acc = Ext2::ZERO;
        for (i, &(_, y)) in points.iter().enumerate() {
            acc = acc + y.scale_fp2(r_at[i] * inv_dm[i]);
        }
        if acc != Ext2::ZERO {
            return Err(SparseError::InvalidDealing);
        }
    }
    Ok(PackedCheckReport {
        accepted: points.into_iter().map(|(s, _)| s).collect(),
        rejected_openings,
    })
}

/// Reconstruct the `ell` packed secrets of one sharing from the shares of `degree + 1` or more
/// distinct seats.
pub fn reconstruct_packed_slots(
    params: &PackedDealParams,
    domain: &BluesteinFp2Domain,
    seats: &[SparseSeat],
    shares: &[Fp2],
) -> Result<Vec<Fp2>, SparseError> {
    if seats.len() != shares.len() || seats.len() <= params.degree {
        return Err(SparseError::InsufficientShares {
            valid: seats.len(),
            need: params.degree + 1,
        });
    }
    Ok(domain
        .beta
        .iter()
        .map(|&b| {
            domain
                .lagrange_weights_at(seats, b)
                .iter()
                .zip(shares)
                .fold(Fp2::ZERO, |acc, (&w, &s)| acc + w * s)
        })
        .collect())
}

/// A completed sparse packed dealing session.
pub struct SparsePackedKemSession {
    pub params: PackedDealParams,
    pub domain: BluesteinFp2Domain,
    pub cut: RankedCut,
    /// Corrupt-dealer bound the extractor is sized for.
    pub t_corrupt_max: usize,
    /// Uniform output sharings per data polynomial: `|cut| - t_corrupt_max`.
    pub yield_k: usize,
    pub check_coin: Hash,
    pub report: PackedCheckReport,
    pub seats: Vec<PackedSeat>,
    /// Bytes one seat receives from the dealers (envelopes with their Merkle paths).
    pub envelope_bytes_per_seat: usize,
    /// Bytes one seat posts for the check (root and opening).
    pub check_bytes_per_seat: usize,
}

impl SparsePackedKemSession {
    /// Run a whole session in one process: sortition and dealing by every winning credential, the
    /// honest proposer's cut, envelope checks and pre-coin commitments at all `n` seats, the coin,
    /// the check, and its public verification. `validator_seeds[seat]` seeds that seat's
    /// commitment randomness.
    #[allow(clippy::too_many_arguments)]
    pub fn run(
        params: PackedDealParams,
        vand: &VandermondeCohortParams,
        session: &Hash,
        beacon: &Hash,
        roster: &AnonRoster,
        credentials: &[AnonDealerCredential],
        guards: &mut [TicketGuard],
        validator_seeds: &[Hash],
    ) -> Result<Self, SparseError> {
        if guards.len() != credentials.len()
            || validator_seeds.len() != params.n
            || vand.n != params.n
        {
            return Err(SparseError::InvalidCommittee);
        }
        let cohort = vand.ticket_params();
        let domain = params.domain()?;
        let mut view = TicketView::new(roster.clone(), *beacon, cohort);
        let mut dealt: BTreeMap<u32, PackedDealing> = BTreeMap::new();
        for (cred, guard) in credentials.iter().zip(guards) {
            if let Some((ticket, dealing)) =
                cred.try_deal_zero_erasure(guard, beacon, &cohort, |seed| {
                    let d = PackedDealing::deal(&params, &domain, seed);
                    (d.header_digest, d)
                })?
            {
                view.observe(CutEntry {
                    header_digest: dealing.header_digest,
                    ticket,
                })?;
                dealt.insert(cred.anon_slot, dealing);
            }
        }
        let cut = view.propose_cut()?;
        let dealings: Vec<&PackedDealing> = cut
            .entries()
            .iter()
            .map(|e| dealt.get(&e.slot()).ok_or(SparseError::InvalidDealing))
            .collect::<Result<_, _>>()?;
        let headers: Vec<Hash> = dealings.iter().map(|d| d.header_digest).collect();
        if cut.len() <= vand.t_corrupt_max {
            return Err(SparseError::InsufficientQualifiedDealers {
                have: cut.len(),
                need: vand.t_corrupt_max + 1,
            });
        }

        let mut envelope_bytes_per_seat = 0;
        let mut seats = Vec::with_capacity(params.n);
        for seat in 0..params.n as SparseSeat {
            let envelopes: Vec<PackedEnvelope> = dealings
                .iter()
                .map(|d| d.envelope(seat).ok_or(SparseError::InvalidDealing))
                .collect::<Result<_, _>>()?;
            envelope_bytes_per_seat = envelopes.iter().map(PackedEnvelope::wire_bytes).sum();
            seats.push(PackedSeat::receive(
                &params,
                session,
                seat,
                &validator_seeds[seat as usize],
                &headers,
                &envelopes,
            )?);
        }
        let roots: Vec<Hash> = seats.iter().map(|s| s.root).collect();
        let check_coin = packed_check_coin(session, &cut.digest(), &roots);
        let openings: Vec<PackedCheckOpening> = seats
            .iter()
            .map(|s| s.open_check(session, &check_coin))
            .collect();
        let check_bytes_per_seat = 32 + openings[0].wire_bytes();
        let report = verify_packed_check(
            &params,
            &domain,
            session,
            &check_coin,
            cut.len(),
            &roots,
            &openings,
        )?;
        Ok(Self {
            params,
            domain,
            yield_k: cut.len() - vand.t_corrupt_max,
            t_corrupt_max: vand.t_corrupt_max,
            cut,
            check_coin,
            report,
            seats,
            envelope_bytes_per_seat,
            check_bytes_per_seat,
        })
    }
}

// ---- Exact Sparse Packed ML-KEM-768 Bandwidth & Ligero Check-Binding Model ----

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SparsePackedKemCost {
    pub n: usize,
    pub f: usize,
    pub batch_keys: usize,
    pub ell_pack: usize,
    /// Bits per field element (`12` for `GF(3329)` when `n + ell <= 3329`, `24` for `GF(3329^2)` above).
    pub share_bits: usize,
    pub vandermonde: VandermondeCohortParams,
    /// Exact Ligero `PrecoinOpening` wire bytes posted per validator per session (amortized over `batch_keys`).
    pub ligero_opening_bytes_per_session: usize,
    /// Per-validator dealing + check + collector/king bytes per generated ML-KEM-768 key (all winners post).
    pub sparse_bytes_per_validator_per_key: f64,
    /// Per-validator bytes per key under worst-case 100% silent corrupt lottery winners.
    pub sparse_silent_corrupt_bytes_per_key: f64,
    /// Dense all-validator packed dealing baseline (`O(n)` framing + all-to-all deal links).
    pub flat_dense_bytes_per_validator_per_key: f64,
}

impl SparsePackedKemCost {
    pub fn analyze(n: usize, batch_keys: usize, target_sec_bits: u32) -> Result<Self, SparseError> {
        if n < 10 || batch_keys == 0 {
            return Err(SparseError::InvalidCommittee);
        }
        let f = (n - 1) / 3;
        // Packing width `ell` divides 768 and satisfies `2 * ell <= f + 2`, capped at 384 (`768 / 2`).
        let max_ell = ((f + 2) / 2).clamp(1, 384);
        let ell_pack = (1..=max_ell).rev().find(|&w| 768 % w == 0).unwrap_or(1);
        let share_bits = if n + ell_pack <= Q_KEM as usize {
            12usize
        } else {
            24usize
        };

        let max_safe_yield = (n - 2 * f).div_ceil(2).max(1);
        let vand = vandermonde_cohort_params(n, f, 64.min(max_safe_yield), target_sec_bits)?;
        let chunks = batch_keys.div_ceil(ell_pack);
        let keys_actual = (chunks * ell_pack) as f64;

        // Sharings needed across a packed batch of `chunks`:
        // bit candidates (6192/chunk) + storage triples (~192/chunk) + t_hat masks (768/chunk)
        // + z randomness (34 * ell_pack / chunk) + anchor/double-sharing checks (~180/chunk).
        let sharings_needed = chunks * (6192 + 192 + 768 + 34 * ell_pack + 180);

        let rounds_normal = (sharings_needed as f64 / vand.expected_yield).ceil();
        let rounds_silent = (sharings_needed as f64 / vand.worst_case_yield as f64).ceil();

        let elem_bytes = (share_bits as f64) / 8.0;
        let merkle_depth = (n as u64 - 1).checked_ilog2().map_or(0, |k| k + 1) as usize;
        // Exact per-link framing matching `pqtr-mpc`: Merkle auth path (32 * depth) + 32 B leaf salt
        // + 16 B stream/AEAD header per active (dealer -> receiver) link.
        let link_framing = (32 * merkle_depth + 32 + 16) as f64;

        // Witness elements per validator in Deal (bound into Ligero pre-coin commitment):
        let witness_f_elems = ((rounds_normal as usize)
            * (vand.expected_dealers.ceil() as usize)
            * (share_bits / 12))
            .max(128);
        let m_rows = witness_f_elems.div_ceil(ligero::L_SLOTS);
        let col_elems = m_rows + EXT_DEG;
        let multiproof_nodes = ligero::T_COLS * 7; // depth-12 deduplicated upper bound for 39 leaves
        let ligero_opening_bytes_per_session = 2 * EXT_BYTES
            + ligero::Q_LEN * EXT_BYTES
            + 2 * ligero::T_COLS
            + ligero::COL_SALT * ligero::T_COLS
            + ligero::T_COLS * ligero::pack_fields_bytes(col_elems)
            + 2
            + 32 * multiproof_nodes;

        // Collector/king online linear traffic per validator per chunk (~3 * 6192 + 2 * 768 elements).
        let online_bytes_per_batch = (chunks as f64) * (3.0 * 6192.0 + 2.0 * 768.0) * elem_bytes
            / (n as f64 / (2.0 * (f + ell_pack) as f64).min(n as f64)).max(1.0);
        // Exact on-chain dealer root bytes:
        // - Sparse: `AnonSignedTicket` + 32 B dealing root per winning dealer (`O(1)` dealers).
        let sparse_header_per_dealer = (anon_ticket_wire_bytes(merkle_depth) + 32) as f64;
        let ticket_chain_bytes = vand.expected_dealers * sparse_header_per_dealer;
        // - Dense (`pqtr-mpc`): 1 ML-DSA-65 signed round root (32 B root + 4 B count + SIG_LEN) per validator.
        let dense_root_chain_bytes = (n as f64) * ((32 + 4 + pqtr_core::sig::SIG_LEN) as f64);

        // With D1' seeded free shares, (n - (f + ell_pack)) / n ~ 2/3 of shares are sent explicitly.
        let explicit_frac =
            ((n.saturating_sub(f + ell_pack)) as f64 / (n as f64)).clamp(0.34, 0.70);

        let deal_normal =
            vand.expected_dealers * (rounds_normal * explicit_frac * elem_bytes + link_framing);
        let deal_silent =
            (vand.m_qual_min as f64) * (rounds_silent * explicit_frac * elem_bytes + link_framing);

        let overhead =
            online_bytes_per_batch + ticket_chain_bytes + (ligero_opening_bytes_per_session as f64);
        let sparse_normal = (deal_normal + overhead) / keys_actual;
        let sparse_silent = (deal_silent + overhead) / keys_actual;

        // Dense all-validator dealing: all `n` validators deal (`k_dense = n - f` yield, `n` links/validator
        // plus `n` ML-DSA-65 signed round roots on chain).
        let k_dense = (n - f) as f64;
        let rounds_dense = (sharings_needed as f64 / k_dense).ceil();
        let deal_dense = (n as f64) * (rounds_dense * explicit_frac * elem_bytes + link_framing);
        let flat_dense = (deal_dense
            + dense_root_chain_bytes
            + online_bytes_per_batch
            + (ligero_opening_bytes_per_session as f64))
            / keys_actual;

        Ok(Self {
            n,
            f,
            batch_keys,
            ell_pack,
            share_bits,
            vandermonde: vand,
            ligero_opening_bytes_per_session,
            sparse_bytes_per_validator_per_key: sparse_normal,
            sparse_silent_corrupt_bytes_per_key: sparse_silent,
            flat_dense_bytes_per_validator_per_key: flat_dense,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fp2_bluestein_matches_horner_and_fast_lagrange_interpolates_packed_slots() {
        let n = 300usize;
        let deg = 99usize;
        let ell = 8usize;
        let dom = BluesteinFp2Domain::new(n, deg, ell).unwrap();

        let coeffs: Vec<Fp2> = (0..=deg)
            .map(|k| {
                Fp2(
                    F(((k * 37 + 11) % 3329) as u16),
                    F(((k * 91 + 5) % 3329) as u16),
                )
            })
            .collect();
        let evals = dom.evaluate_all(&coeffs);

        for j in [0usize, 1, 77, 199, 299] {
            assert_eq!(evals[j], eval_horner_fp2(&coeffs, dom.alpha[j]));
        }

        // Fast O(k log^2 k) interpolation at 0 and at packed slot point beta[3]!
        let seats: Vec<SparseSeat> = (0..=deg).map(|i| ((i * 2 + 1) % n) as SparseSeat).collect();
        let lam0 = dom.lagrange_weights_at(&seats, Fp2::ZERO);
        let rec0 = seats
            .iter()
            .zip(&lam0)
            .fold(Fp2::ZERO, |acc, (&s, &w)| acc + w * evals[s as usize]);
        assert_eq!(rec0, coeffs[0]);

        let lam_slot = dom.lagrange_weights_at(&seats, dom.beta[3]);
        let rec_slot = seats
            .iter()
            .zip(&lam_slot)
            .fold(Fp2::ZERO, |acc, (&s, &w)| acc + w * evals[s as usize]);
        assert_eq!(rec_slot, eval_horner_fp2(&coeffs, dom.beta[3]));
    }

    #[test]
    fn fp2_generator_order_codec_and_vandermonde_extraction() {
        // Verify exact order |GF(3329^2)*| = 11,082,240 = 2^9 * 3^2 * 5 * 13 * 37.
        let g = Fp2::GENERATOR;
        assert_eq!(g.pow_u64(FP2_MUL_ORDER), Fp2::ONE);
        for p in [2u64, 3, 5, 13, 37] {
            assert_ne!(g.pow_u64(FP2_MUL_ORDER / p), Fp2::ONE, "failed prime {p}");
        }

        // Verify 3-byte encode/decode round-trip and out-of-range limb rejection.
        for a in [0u16, 1, 1337, 3328] {
            for b in [0u16, 1, 2048, 3328] {
                let x = Fp2(F(a), F(b));
                assert_eq!(Fp2::decode(x.encode()), Some(x));
                if x != Fp2::ZERO {
                    assert_eq!(x * x.inv(), Fp2::ONE);
                }
            }
        }
        assert_eq!(Fp2::decode([0x01, 0x0d, 0x00]), None); // x = 3329 >= Q_KEM
        assert_eq!(Fp2::decode([0x00, 0x10, 0xd0]), None); // y = 3329 >= Q_KEM

        // Verify Vandermonde extraction is linear and maps distinct dealer vectors injectively.
        let a: Vec<Fp2> = (0..12)
            .map(|i| Fp2(F((i * 7 + 1) as u16), F((i * 11 + 3) as u16)))
            .collect();
        let b: Vec<Fp2> = (0..12)
            .map(|i| Fp2(F((i * 19 + 2) as u16), F((i * 5 + 9) as u16)))
            .collect();
        let sum: Vec<Fp2> = a.iter().zip(&b).map(|(&x, &y)| x + y).collect();
        let ea = vandermonde_extract_fp2(&a, 7);
        let eb = vandermonde_extract_fp2(&b, 7);
        let es = vandermonde_extract_fp2(&sum, 7);
        for i in 0..7 {
            assert_eq!(es[i], ea[i] + eb[i]);
        }
    }

    #[test]
    fn ligero_precoin_binding_and_sparse_kem_cost_scaling() {
        let session = [0x24; 32];
        let seed = [0x81; 32];
        let coin = [0xd3; 32];
        let shares: Vec<Fp2> = (0..220)
            .map(|i| Fp2(F((i * 13 % 3329) as u16), F((i * 29 % 3329) as u16)))
            .collect();
        let (root, state) = commit_fp2_shares_ligero(&session, 5, &seed, &shares);
        let (value, opening) = open_fp2_ligero(&state, &session, 5, &coin, &shares);
        // The verifier sees the root, the value and the opening, never the shares.
        assert!(verify_fp2_ligero(
            &session,
            5,
            &root,
            &coin,
            shares.len(),
            value,
            &opening
        ));
        assert!(opening.wire_bytes() < 90_000);
        // The opened value is the Fp2-linear combination: scaling every share by an Fp2 constant
        // scales the value by it (both limbs carry one coefficient).
        let c = Fp2(F(17), F(1_234));
        let scaled: Vec<Fp2> = shares.iter().map(|&s| s * c).collect();
        let (_, st2) = commit_fp2_shares_ligero(&session, 5, &seed, &scaled);
        assert_eq!(
            open_fp2_ligero(&st2, &session, 5, &coin, &scaled).0,
            value.scale_fp2(c)
        );

        // A value other than the committed combination, another seat, another coin, another
        // share count, and an opening made from shares changed after the commitment all fail.
        let off = Ext2(value.0 + Ext::ONE, value.1);
        assert!(!verify_fp2_ligero(
            &session,
            5,
            &root,
            &coin,
            shares.len(),
            off,
            &opening
        ));
        assert!(!verify_fp2_ligero(
            &session,
            6,
            &root,
            &coin,
            shares.len(),
            value,
            &opening
        ));
        assert!(!verify_fp2_ligero(
            &session,
            5,
            &root,
            &[0xd4; 32],
            shares.len(),
            value,
            &opening
        ));
        assert!(!verify_fp2_ligero(
            &session,
            5,
            &root,
            &coin,
            shares.len() - 1,
            value,
            &opening
        ));
        let mut tampered = shares.clone();
        tampered[17] = tampered[17] + Fp2::ONE;
        let (bad_value, bad_opening) = open_fp2_ligero(&state, &session, 5, &coin, &tampered);
        assert_ne!(bad_value, value);
        assert!(!verify_fp2_ligero(
            &session,
            5,
            &root,
            &coin,
            shares.len(),
            bad_value,
            &bad_opening
        ));

        // Per-validator bytes/key drop against O(n) flat dense dealing at n = 10,000..100,000
        // at both 40-bit and 128-bit security.
        for sec in [40u32, 128] {
            let c10k = SparsePackedKemCost::analyze(10_000, 7_680, sec).unwrap();
            let c100k = SparsePackedKemCost::analyze(100_000, 7_680, sec).unwrap();
            assert!(
                c10k.sparse_bytes_per_validator_per_key
                    < c10k.flat_dense_bytes_per_validator_per_key,
                "sec={sec}: 10k sparse={} dense={}",
                c10k.sparse_bytes_per_validator_per_key,
                c10k.flat_dense_bytes_per_validator_per_key
            );
            assert!(
                c100k.sparse_bytes_per_validator_per_key * 15.0
                    < c100k.flat_dense_bytes_per_validator_per_key,
                "sec={sec}: 100k sparse={} dense={}",
                c100k.sparse_bytes_per_validator_per_key,
                c100k.flat_dense_bytes_per_validator_per_key
            );
        }
    }

    use crate::sortition::{AnonTicketSecret, ShuffledTicketBoard, simulate_ticket_shuffle};

    const N: usize = 22;

    fn session_setup() -> (
        PackedDealParams,
        VandermondeCohortParams,
        AnonRoster,
        Vec<AnonDealerCredential>,
        Vec<Hash>,
    ) {
        let params = PackedDealParams::new(N, 3, 2).unwrap();
        let vand = vandermonde_cohort_params(N, params.f, 4, 40).unwrap();
        let perm: Vec<u32> = (0..N as u32).map(|i| (i * 7 + 2) % (N as u32)).collect();
        let secrets: Vec<AnonTicketSecret> = (0..N)
            .map(|seat| AnonTicketSecret::derive(&keccak(&[b"kem", &[seat as u8]]), 4))
            .collect();
        let leaves: Vec<Hash> = secrets.iter().map(|s| s.leaf()).collect();
        let board =
            ShuffledTicketBoard::new(4, simulate_ticket_shuffle(&leaves, &perm).unwrap()).unwrap();
        let creds = secrets.iter().map(|s| board.claim(s).unwrap()).collect();
        let seeds = (0..N)
            .map(|s| keccak(&[b"seat-seed", &[s as u8]]))
            .collect();
        (params, vand, board.roster(), creds, seeds)
    }

    #[test]
    fn sparse_packed_session_deals_checks_extracts_and_reconstructs() {
        let (params, vand, roster, creds, seeds) = session_setup();
        assert_eq!((params.f, params.degree), (7, 9));
        let (session, beacon) = ([0x61; 32], [0x62; 32]);
        let mut guards = vec![TicketGuard::fresh(); N];
        let run = SparsePackedKemSession::run(
            params,
            &vand,
            &session,
            &beacon,
            &roster,
            &creds,
            &mut guards,
            &seeds,
        )
        .unwrap();
        let m = run.cut.len();
        assert!(m >= vand.m_qual_min && run.yield_k == m - vand.t_corrupt_max);
        assert!(run.yield_k >= vand.worst_case_yield);
        assert_eq!(run.report.accepted.len(), N);
        assert!(run.report.rejected_openings.is_empty());
        // 3 bytes per share on the wire, plus the per-dealer path and salt.
        assert_eq!(
            run.envelope_bytes_per_seat,
            m * (4 + 3 * params.polys() + 32 + 4 + 32 * 5)
        );

        // Every extracted sharing reconstructs, from any degree + 1 seats, to the Vandermonde
        // combination of the dealers' packed secrets, and two disjoint seat sets agree.
        let secrets: Vec<Vec<Vec<Fp2>>> = run
            .cut
            .entries()
            .iter()
            .map(|e| {
                let cred = creds.iter().find(|c| c.anon_slot == e.slot()).unwrap();
                PackedDealing::slot_secrets(&params, &run.domain, cred.persistent_deal_seed())
            })
            .collect();
        let extracted: Vec<Vec<Vec<Fp2>>> =
            run.seats.iter().map(|s| s.extract(run.yield_k)).collect();
        let low: Vec<SparseSeat> = (0..=params.degree as SparseSeat).collect();
        let high: Vec<SparseSeat> = (N - params.degree - 1..N)
            .map(|s| s as SparseSeat)
            .collect();
        let g = Fp2::GENERATOR;
        for r in 0..params.batch {
            for o in 0..run.yield_k {
                let shares_of = |seats: &[SparseSeat]| -> Vec<Fp2> {
                    seats.iter().map(|&s| extracted[s as usize][r][o]).collect()
                };
                let got =
                    reconstruct_packed_slots(&params, &run.domain, &low, &shares_of(&low)).unwrap();
                let again =
                    reconstruct_packed_slots(&params, &run.domain, &high, &shares_of(&high))
                        .unwrap();
                assert_eq!(got, again);
                for (v, &slot) in got.iter().enumerate() {
                    let want = (0..m).fold(Fp2::ZERO, |acc, j| {
                        acc + g.pow_u64(((j + 1) * o) as u64) * secrets[j][r][v]
                    });
                    assert_eq!(slot, want, "poly {r} output {o} slot {v}");
                }
            }
        }
        // Too few seats cannot reconstruct.
        assert!(matches!(
            reconstruct_packed_slots(&params, &run.domain, &low[1..], &[Fp2::ZERO; 9]),
            Err(SparseError::InsufficientShares { valid: 9, need: 10 })
        ));
        // The mask keeps the opened combination uniform: no f seats' openings are a function of
        // the data secrets alone, and the mask polynomial is not among the extracted outputs.
        assert_eq!(extracted[0].len(), params.batch);
    }

    /// The parts of the session, driven by hand so that single faults can be injected.
    struct Parts {
        params: PackedDealParams,
        domain: BluesteinFp2Domain,
        session: Hash,
        headers: Vec<Hash>,
        dealings: Vec<PackedDealing>,
        seeds: Vec<Hash>,
    }

    impl Parts {
        fn new(dealers: usize) -> Self {
            let params = PackedDealParams::new(N, 3, 2).unwrap();
            let domain = params.domain().unwrap();
            let dealings: Vec<PackedDealing> = (0..dealers)
                .map(|d| PackedDealing::deal(&params, &domain, &keccak(&[b"dealer", &[d as u8]])))
                .collect();
            Self {
                params,
                domain,
                session: [0x71; 32],
                headers: dealings.iter().map(|d| d.header_digest).collect(),
                dealings,
                seeds: (0..N)
                    .map(|s| keccak(&[b"seat-seed", &[s as u8]]))
                    .collect(),
            }
        }

        fn envelopes(&self, seat: SparseSeat) -> Vec<PackedEnvelope> {
            self.dealings
                .iter()
                .map(|d| d.envelope(seat).unwrap())
                .collect()
        }

        fn seats(&self) -> Vec<PackedSeat> {
            (0..N as SparseSeat)
                .map(|seat| {
                    PackedSeat::receive(
                        &self.params,
                        &self.session,
                        seat,
                        &self.seeds[seat as usize],
                        &self.headers,
                        &self.envelopes(seat),
                    )
                    .unwrap()
                })
                .collect()
        }

        fn check(
            &self,
            seats: &[PackedSeat],
            mutate: impl FnOnce(&mut Vec<PackedCheckOpening>),
        ) -> Result<PackedCheckReport, SparseError> {
            let roots: Vec<Hash> = seats.iter().map(|s| s.root).collect();
            let coin = packed_check_coin(&self.session, &[0x72; 32], &roots);
            let mut openings: Vec<PackedCheckOpening> = seats
                .iter()
                .map(|s| s.open_check(&self.session, &coin))
                .collect();
            mutate(&mut openings);
            verify_packed_check(
                &self.params,
                &self.domain,
                &self.session,
                &coin,
                self.dealings.len(),
                &roots,
                &openings,
            )
        }
    }

    #[test]
    fn packed_check_rejects_bad_dealers_bad_envelopes_and_bad_openings() {
        let honest = Parts::new(5);
        let seats = honest.seats();
        assert_eq!(honest.check(&seats, |_| {}).unwrap().accepted.len(), N);

        // An envelope altered in transit, or addressed to another seat, is refused on receipt.
        let mut envs = honest.envelopes(3);
        envs[2].shares[0] = envs[2].shares[0] + Fp2::ONE;
        assert_eq!(
            PackedSeat::receive(
                &honest.params,
                &honest.session,
                3,
                &honest.seeds[3],
                &honest.headers,
                &envs
            )
            .err(),
            Some(SparseError::InvalidDealing)
        );
        assert_eq!(
            PackedSeat::receive(
                &honest.params,
                &honest.session,
                4,
                &honest.seeds[4],
                &honest.headers,
                &honest.envelopes(3)
            )
            .err(),
            Some(SparseError::InvalidDealing)
        );

        // A seat that opens a value other than its committed combination is set aside, and the
        // check still passes on the rest; with fewer than n - f valid openings it cannot.
        let report = honest
            .check(&seats, |o| {
                o[6].value = Ext2(o[6].value.0 + Ext::ONE, o[6].value.1)
            })
            .unwrap();
        assert_eq!(report.rejected_openings, vec![6]);
        assert_eq!(report.accepted.len(), N - 1);
        assert_eq!(
            honest
                .check(&seats, |o| o.truncate(N - honest.params.f - 1))
                .err(),
            Some(SparseError::InsufficientShares {
                valid: N - honest.params.f - 1,
                need: N - honest.params.f
            })
        );
        // Duplicate openings of one seat count once.
        assert_eq!(
            honest
                .check(&seats, |o| o.push(o[0].clone()))
                .unwrap()
                .accepted
                .len(),
            N
        );

        // A dealer whose data polynomial has degree `degree + 1`: its envelopes are signed and
        // every seat accepts them, and the check fails.
        let mut bad = Parts::new(5);
        let mut coeffs = packed_coeffs(&bad.params, &[0xee; 32]);
        coeffs[0].push(Fp2(F(1), F(0)));
        let shares: Vec<Vec<Fp2>> = bad
            .domain
            .alpha
            .iter()
            .map(|&x| coeffs.iter().map(|c| eval_horner_fp2(c, x)).collect())
            .collect();
        bad.dealings[1] = PackedDealing::seal(shares, &[0xee; 32]);
        bad.headers[1] = bad.dealings[1].header_digest;
        let bad_seats = bad.seats();
        assert_eq!(
            bad.check(&bad_seats, |_| {}).err(),
            Some(SparseError::InvalidDealing)
        );
        // The same fault in the mask polynomial alone is caught too.
        let mut bad_mask = Parts::new(5);
        let mut coeffs = packed_coeffs(&bad_mask.params, &[0xef; 32]);
        coeffs[2].push(Fp2(F(0), F(9)));
        let shares: Vec<Vec<Fp2>> = bad_mask
            .domain
            .alpha
            .iter()
            .map(|&x| coeffs.iter().map(|c| eval_horner_fp2(c, x)).collect())
            .collect();
        bad_mask.dealings[4] = PackedDealing::seal(shares, &[0xef; 32]);
        bad_mask.headers[4] = bad_mask.dealings[4].header_digest;
        let bad_mask_seats = bad_mask.seats();
        assert_eq!(
            bad_mask.check(&bad_mask_seats, |_| {}).err(),
            Some(SparseError::InvalidDealing)
        );

        // A seat that commits shares other than the ones it was sent opens validly against its
        // own root and is off the polynomial: the optimistic check refuses the session.
        let mut lying = honest.seats();
        let mut wrong: Vec<Fp2> = honest
            .envelopes(9)
            .iter()
            .flat_map(|e| e.shares.clone())
            .collect();
        wrong[1] = wrong[1] + Fp2::ONE;
        lying[9] = PackedSeat::commit(&honest.params, &honest.session, 9, &honest.seeds[9], wrong);
        assert_eq!(
            honest.check(&lying, |_| {}).err(),
            Some(SparseError::InvalidDealing)
        );
    }
}
