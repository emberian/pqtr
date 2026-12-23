//! Fast `O(N log N)` radix-2 and 3-coset NTT Shamir evaluation and `O(k log^2 k)` Lagrange
//! interpolation over `Z_q` (`q = 268,369,921 = 4095 * 2^16 + 1 = 8190 * 2^15 + 1`).
//!
//! Why this eliminates the multi-minute dealer bottleneck at `n = 16,384 .. 100,000`:
//! - Naive Horner evaluation of a degree-`f` (`f = 5,461` at `n = 16,384`) Shamir polynomial at
//!   `16,384` seats across `12` polynomials of `D = 256` ring coordinates takes
//!   `5,461 * 16,384 * 3,072 = 2.75 * 10^11` modular operations.
//! - Because `2^15 = 32,768` and `2^16 = 65,536` divide `q - 1 = 268,369,920`, evaluating one
//!   Shamir polynomial at **all** `n <= 32,768` seats is a single length-`2^15` `Fft32`
//!   (`32,768 * 15 / 2 = 245,760` butterflies — a `360x..1,100x` speedup, taking milliseconds
//!   per dealer across all `3,072` coordinates!).
//! - Furthermore, because `3 * 2^16 = 196,608` divides `q - 1`, three disjoint multiplicative
//!   cosets `shift^c * H_{65536}` (`c in 0..3`) extend the exact same `O(N log N)` evaluator all
//!   the way to `n = 196,608` (covering `n = 100,000`) over the unmodified 28-bit prime `q`.

use crate::{SparseError, SparseSeat};
use pqtr_arith::zq32::{Factor32, Fft32};
use pqtr_sign::lattice::{D, Poly, Q, ZERO_POLY, ZQ};
use std::sync::OnceLock;

/// Maximum committee size supported by `NttShamirDomain` (`3 * 2^16 = 196,608` seats).
pub const MAX_NTT_SEATS: usize = 3 * (1 << 16);

/// Maximum single-coset radix-2 subgroup order in `Z_268369921*` (`2^16 = 65,536`).
pub const MAX_SINGLE_FFT_SEATS: usize = 1 << 16;

/// Canonical `2^15 = 32,768`-seat radix-2 subgroup order highlighted in the `pqtr-sign` prime
/// `q = 8190 * 2^15 + 1`.
pub const SUBGROUP_2_POW_15: usize = 1 << 15;

fn distinct_prime_factors(mut n: u64) -> Vec<u64> {
    let mut factors = Vec::new();
    let mut p = 2u64;
    while p * p <= n {
        if n.is_multiple_of(p) {
            factors.push(p);
            while n.is_multiple_of(p) {
                n /= p;
            }
        }
        p = if p == 2 { 3 } else { p + 2 };
    }
    if n > 1 {
        factors.push(n);
    }
    factors
}

fn root_of_unity(order: u64) -> u32 {
    assert!(order >= 2 && (Q as u64 - 1).is_multiple_of(order));
    let primes = distinct_prime_factors(order);
    (2u32..)
        .map(|g| ZQ.pow_public(g, (Q as u64 - 1) / order))
        .find(|&w| {
            ZQ.pow_public(w, order) == 1 && primes.iter().all(|&p| ZQ.pow_public(w, order / p) != 1)
        })
        .expect("primitive root of unity exists in Z_q")
}

struct CachedCyclicFft {
    fwd: Fft32,
    inv: Fft32,
    inv_n: Factor32,
}

static FFT_CACHE: [OnceLock<CachedCyclicFft>; 17] = [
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

fn cyclic_fft(log_n: usize) -> &'static CachedCyclicFft {
    assert!((1..=16).contains(&log_n));
    FFT_CACHE[log_n].get_or_init(|| {
        let size = 1usize << log_n;
        let omega = root_of_unity(size as u64);
        let omega_inv = ZQ.inv_public(omega);
        CachedCyclicFft {
            fwd: Fft32::new(Q, size, omega),
            inv: Fft32::new(Q, size, omega_inv),
            inv_n: ZQ.factor(ZQ.inv_public(size as u32)),
        }
    })
}

/// Montgomery batch inversion in `Z_q*`: inverts `xs.len()` nonzero elements using a single
/// modular exponentiation `ZQ.inv_public` and `3 * xs.len()` multiplications.
pub fn batch_inv_zq(xs: &[u32]) -> Vec<u32> {
    if xs.is_empty() {
        return Vec::new();
    }
    let mut prefix = Vec::with_capacity(xs.len());
    let mut acc = 1u32;
    for &x in xs {
        debug_assert!(x != 0 && x < Q);
        prefix.push(acc);
        acc = ZQ.mul(acc, x);
    }
    let mut inv_acc = ZQ.inv_public(acc);
    let mut out = vec![0u32; xs.len()];
    for i in (0..xs.len()).rev() {
        out[i] = ZQ.mul(inv_acc, prefix[i]);
        inv_acc = ZQ.mul(inv_acc, xs[i]);
    }
    out
}

// ---- Polynomial algebra over Z_q[X] for O(k log^2 k) subproduct & remainder trees ----

fn trim_poly(mut p: Vec<u32>) -> Vec<u32> {
    while p.last() == Some(&0) {
        p.pop();
    }
    p
}

/// Multiply two polynomials in `Z_q[X]` (`out_len <= 65,536`) using cached `Fft32` transforms.
pub fn poly_mul_zq(a: &[u32], b: &[u32]) -> Vec<u32> {
    if a.is_empty() || b.is_empty() {
        return Vec::new();
    }
    let out_len = a.len() + b.len() - 1;
    if a.len().min(b.len()) <= 24 || out_len > MAX_SINGLE_FFT_SEATS {
        let mut out = vec![0u32; out_len];
        for (i, &ai) in a.iter().enumerate() {
            if ai == 0 {
                continue;
            }
            let f = ZQ.factor(ai);
            ZQ.mul_add_lazy(&mut out[i..i + b.len()], f, b);
        }
        ZQ.finish_lazy(&mut out);
        return trim_poly(out);
    }
    let size = out_len.next_power_of_two();
    let log_n = size.trailing_zeros() as usize;
    let fft = cyclic_fft(log_n);
    let mut fa = vec![0u32; size];
    let mut fb = vec![0u32; size];
    fa[..a.len()].copy_from_slice(a);
    fb[..b.len()].copy_from_slice(b);
    fft.fwd.evaluate(&mut fa);
    fft.fwd.evaluate(&mut fb);
    ZQ.mul_lanes(&mut fa, &fb);
    fft.inv.evaluate(&mut fa);
    for x in &mut fa[..out_len] {
        *x = ZQ.mul_fixed(fft.inv_n, *x);
    }
    fa.truncate(out_len);
    trim_poly(fa)
}

fn poly_series_inv_zq(f: &[u32], len: usize) -> Vec<u32> {
    assert!(!f.is_empty() && f[0] != 0 && len >= 1);
    let mut g = vec![ZQ.inv_public(f[0])];
    let mut cur = 1usize;
    while cur < len {
        let next = (2 * cur).min(len);
        let f_prefix = &f[..f.len().min(next)];
        let fg = poly_mul_zq(f_prefix, &g);
        let mut two_minus_fg = vec![0u32; next];
        let fg0 = fg.first().copied().unwrap_or(0);
        two_minus_fg[0] = ZQ.sub(2, fg0);
        for i in 1..next {
            if let Some(&v) = fg.get(i) {
                two_minus_fg[i] = ZQ.sub(0, v);
            }
        }
        g = poly_mul_zq(&g, &two_minus_fg);
        g.truncate(next);
        cur = next;
    }
    g
}

/// Remainder `a(X) mod b(X)` in `Z_q[X]` via schoolbook (small degree) or `O(N log N)` Newton
/// power-series inversion.
pub fn poly_rem_zq(a: &[u32], b: &[u32]) -> Vec<u32> {
    let b_len = match b.iter().rposition(|&x| x != 0) {
        Some(idx) => idx + 1,
        None => panic!("division by zero polynomial"),
    };
    let b = &b[..b_len];
    let a_len = match a.iter().rposition(|&x| x != 0) {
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
    if b_len <= 64 || q_len <= 64 {
        let mut rem = a[..a_len].to_vec();
        let inv_lead = if b[b_len - 1] == 1 {
            1
        } else {
            ZQ.inv_public(b[b_len - 1])
        };
        for hi in (b_len - 1..a_len).rev() {
            let coeff = if inv_lead == 1 {
                rem[hi]
            } else {
                ZQ.mul(rem[hi], inv_lead)
            };
            if coeff == 0 {
                continue;
            }
            let base = hi + 1 - b_len;
            for j in 0..b_len - 1 {
                rem[base + j] = ZQ.sub(rem[base + j], ZQ.mul(coeff, b[j]));
            }
            rem[hi] = 0;
        }
        rem.truncate(b_len - 1);
        return trim_poly(rem);
    }

    let rev_a: Vec<u32> = (0..q_len).map(|i| a[a_len - 1 - i]).collect();
    let rev_b: Vec<u32> = (0..q_len)
        .map(|i| if i < b_len { b[b_len - 1 - i] } else { 0 })
        .collect();
    let inv_rev_b = poly_series_inv_zq(&rev_b, q_len);
    let mut rev_q = poly_mul_zq(&rev_a, &inv_rev_b);
    rev_q.resize(q_len, 0);
    let q_poly: Vec<u32> = (0..q_len).map(|i| rev_q[q_len - 1 - i]).collect();
    let qb = poly_mul_zq(&q_poly, b);
    let mut rem = vec![0u32; b_len - 1];
    for i in 0..b_len - 1 {
        let lhs = a[i];
        let rhs = qb.get(i).copied().unwrap_or(0);
        rem[i] = ZQ.sub(lhs, rhs);
    }
    trim_poly(rem)
}

fn poly_derivative_zq(p: &[u32]) -> Vec<u32> {
    if p.len() <= 1 {
        return Vec::new();
    }
    let out: Vec<u32> = (1..p.len())
        .map(|i| ZQ.mul((i as u64 % Q as u64) as u32, p[i]))
        .collect();
    trim_poly(out)
}

/// Evaluate `poly` at arbitrary points `xs` in `O((|poly| + |xs|) log^2 |xs|)` using a
/// subproduct/remainder tree with vectorized `ZQ.horner_step` leaves of size `<= 64`.
pub fn multipoint_eval_zq(poly: &[u32], xs: &[u32]) -> Vec<u32> {
    if xs.is_empty() {
        return Vec::new();
    }
    if poly.is_empty() {
        return vec![0u32; xs.len()];
    }
    const LEAF_BUCKET: usize = 64;
    if xs.len() <= LEAF_BUCKET || poly.len() <= LEAF_BUCKET {
        let factors: Vec<Factor32> = xs.iter().map(|&x| ZQ.factor(x)).collect();
        let mut out = vec![0u32; xs.len()];
        for &c in poly.iter().rev() {
            ZQ.horner_step(&mut out, &factors, c);
        }
        return out;
    }

    // Build subproduct tree bottom-up down to LEAF_BUCKET leaves.
    fn build_node(xs: &[u32]) -> SubprodNode {
        if xs.len() <= 64 {
            let mut prod = vec![1u32];
            for &x in xs {
                let lin = [ZQ.sub(0, x), 1u32];
                prod = poly_mul_zq(&prod, &lin);
            }
            SubprodNode::Leaf {
                mod_poly: prod,
                points: xs.to_vec(),
            }
        } else {
            let mid = xs.len() / 2;
            let left = Box::new(build_node(&xs[..mid]));
            let right = Box::new(build_node(&xs[mid..]));
            let mod_poly = poly_mul_zq(left.poly(), right.poly());
            SubprodNode::Internal {
                mod_poly,
                left,
                right,
            }
        }
    }

    enum SubprodNode {
        Leaf {
            mod_poly: Vec<u32>,
            points: Vec<u32>,
        },
        Internal {
            mod_poly: Vec<u32>,
            left: Box<SubprodNode>,
            right: Box<SubprodNode>,
        },
    }

    impl SubprodNode {
        fn poly(&self) -> &[u32] {
            match self {
                Self::Leaf { mod_poly, .. } | Self::Internal { mod_poly, .. } => mod_poly,
            }
        }

        fn eval_down(&self, cur_poly: &[u32], out: &mut Vec<u32>) {
            let rem = poly_rem_zq(cur_poly, self.poly());
            match self {
                Self::Leaf { points, .. } => {
                    if rem.is_empty() {
                        out.extend(std::iter::repeat_n(0u32, points.len()));
                    } else {
                        let factors: Vec<Factor32> = points.iter().map(|&x| ZQ.factor(x)).collect();
                        let mut vals = vec![0u32; points.len()];
                        for &c in rem.iter().rev() {
                            ZQ.horner_step(&mut vals, &factors, c);
                        }
                        out.extend_from_slice(&vals);
                    }
                }
                Self::Internal { left, right, .. } => {
                    left.eval_down(&rem, out);
                    right.eval_down(&rem, out);
                }
            }
        }
    }

    let root = build_node(xs);
    let mut out = Vec::with_capacity(xs.len());
    root.eval_down(poly, &mut out);
    out
}

fn build_vanishing_poly_zq(xs: &[u32]) -> Vec<u32> {
    if xs.len() <= 32 {
        let mut prod = vec![1u32];
        for &x in xs {
            prod = poly_mul_zq(&prod, &[ZQ.sub(0, x), 1u32]);
        }
        return prod;
    }
    let mid = xs.len() / 2;
    let l = build_vanishing_poly_zq(&xs[..mid]);
    let r = build_vanishing_poly_zq(&xs[mid..]);
    poly_mul_zq(&l, &r)
}

// ---- NttShamirDomain (`n <= 32,768` single 2^15 FFT, `n <= 65,536` single 2^16 FFT, `n <= 196,608` 3-coset) ----

/// Multiplicative NTT Shamir domain over `Z_q` (`q = 268,369,921`).
///
/// - For `n <= 65,536` (including `n <= 16,384` where points match `pqtr_sign::lattice::ShamirDomain`
///   bit-for-bit, `n = 32,768` via `2^15`-point `Fft32`, and `n = 65,536` via `2^16`-point `Fft32`),
///   seat `j` evaluates at `omega^j` using **one** radix-2 `Fft32`.
/// - For `65,536 < n <= 196,608` (covering `n = 100,000`), seat `c * 65,536 + j` evaluates on the
///   disjoint coset `shift^c * omega^j` (`shift` of order `3 * 65,536`) using at most three
///   length-`65,536` `Fft32` transforms.
#[derive(Clone, Debug)]
pub struct NttShamirDomain {
    pub n: usize,
    pub f: usize,
    pub coset_fft_size: usize,
    pub num_cosets: usize,
    pub points: Vec<u32>,
    log_fft: usize,
    /// `coset_pows[c - 1][k] = shift^(c * k)` for `c in 1..num_cosets`, `k in 0..=f`.
    coset_pows: Vec<Vec<Factor32>>,
}

impl NttShamirDomain {
    pub fn new(n: usize) -> Result<Self, SparseError> {
        if !(4..=MAX_NTT_SEATS).contains(&n) {
            return Err(SparseError::InvalidDomainSize);
        }
        let f = (n - 1) / 3;
        let (coset_fft_size, num_cosets) = if n <= MAX_SINGLE_FFT_SEATS {
            (n.next_power_of_two().max(2), 1usize)
        } else {
            (MAX_SINGLE_FFT_SEATS, n.div_ceil(MAX_SINGLE_FFT_SEATS))
        };
        let log_fft = coset_fft_size.trailing_zeros() as usize;
        let omega = root_of_unity(coset_fft_size as u64);
        let shift = if num_cosets > 1 {
            // Primitive root of order 3 * 65536 = 196608: shift^65536 has order 3 != 1,
            // so H_65536, shift * H_65536, and shift^2 * H_65536 are pairwise disjoint in Z_q*.
            root_of_unity((3 * MAX_SINGLE_FFT_SEATS) as u64)
        } else {
            1
        };

        let mut points = Vec::with_capacity(n);
        for c in 0..num_cosets {
            let base = ZQ.pow_public(shift, c as u64);
            let mut cur = base;
            let take_len = (n - c * coset_fft_size).min(coset_fft_size);
            for _ in 0..take_len {
                points.push(cur);
                cur = ZQ.mul(cur, omega);
            }
        }

        let mut coset_pows = Vec::with_capacity(num_cosets.saturating_sub(1));
        for c in 1..num_cosets {
            let sc = ZQ.pow_public(shift, c as u64);
            coset_pows.push(ZQ.powers(sc, f + 1));
        }

        // Warm the cyclic FFT cache entry so multi-threaded dealers never contend later.
        let _ = cyclic_fft(log_fft);

        Ok(Self {
            n,
            f,
            coset_fft_size,
            num_cosets,
            points,
            log_fft,
            coset_pows,
        })
    }

    /// Evaluate a single degree-`<= f` scalar polynomial `secret + sum_{m=0}^{deg-1} high[m] X^{m+1}`
    /// across all `n` seats into `out[..n]` using a caller-reusable `scratch` buffer of length
    /// `self.coset_fft_size`.
    pub fn evaluate_scalar_into(
        &self,
        secret: u32,
        high_coeffs: &[u32],
        out: &mut [u32],
        scratch: &mut [u32],
    ) {
        assert!(high_coeffs.len() <= self.f);
        assert_eq!(out.len(), self.n);
        assert_eq!(scratch.len(), self.coset_fft_size);

        let fft = &cyclic_fft(self.log_fft).fwd;

        // Coset 0: unshifted radix-2 evaluation at 1, omega, ..., omega^(size - 1).
        scratch.fill(0);
        scratch[0] = secret;
        scratch[1..1 + high_coeffs.len()].copy_from_slice(high_coeffs);
        fft.evaluate(scratch);
        let c0_len = self.n.min(self.coset_fft_size);
        out[..c0_len].copy_from_slice(&scratch[..c0_len]);

        // Additional cosets (only when n > 65,536, e.g. n = 100,000).
        for c in 1..self.num_cosets {
            let pows = &self.coset_pows[c - 1];
            scratch.fill(0);
            scratch[0] = secret;
            for (m, &coef) in high_coeffs.iter().enumerate() {
                scratch[m + 1] = ZQ.mul_fixed(pows[m + 1], coef);
            }
            fft.evaluate(scratch);
            let start = c * self.coset_fft_size;
            let take_len = (self.n - start).min(self.coset_fft_size);
            out[start..start + take_len].copy_from_slice(&scratch[..take_len]);
        }
    }

    /// Share a vector of `dim` `R_q` polynomials at degree `f` across all `n` seats in
    /// `O(dim * D * N log N)` time, returning `[seat][poly_idx]`.
    pub fn share_rq_vec(&self, secret: &[Poly], high_coeffs: &[Vec<Poly>]) -> Vec<Vec<Poly>> {
        assert_eq!(high_coeffs.len(), self.f);
        let dim = secret.len();
        let mut seats = vec![vec![ZERO_POLY; dim]; self.n];
        let mut scratch = vec![0u32; self.coset_fft_size];
        let mut evals = vec![0u32; self.n];
        let mut high_col = vec![0u32; self.f];

        for p_idx in 0..dim {
            debug_assert!(high_coeffs.iter().all(|row| row.len() == dim));
            for c_idx in 0..D {
                for deg in 0..self.f {
                    high_col[deg] = high_coeffs[deg][p_idx][c_idx];
                }
                self.evaluate_scalar_into(
                    secret[p_idx][c_idx],
                    &high_col,
                    &mut evals,
                    &mut scratch,
                );
                for seat in 0..self.n {
                    seats[seat][p_idx][c_idx] = evals[seat];
                }
            }
        }
        seats
    }

    /// `O(N log N)` degree check verifying that a full power-of-two evaluation vector
    /// `(v_0, ..., v_{N-1})` on coset 0 (`N = self.coset_fft_size`) interpolates a polynomial
    /// of degree `<= max_deg`.
    pub fn verify_coset0_degree_le(&self, evals: &[u32], max_deg: usize) -> bool {
        if evals.len() != self.coset_fft_size {
            return false;
        }
        let fft = cyclic_fft(self.log_fft);
        let mut coeffs = evals.to_vec();
        fft.inv.evaluate(&mut coeffs);
        for x in &mut coeffs {
            *x = ZQ.mul_fixed(fft.inv_n, *x);
        }
        coeffs.iter().skip(max_deg + 1).all(|&c| c == 0)
    }

    /// Direct `O(k^2)` Lagrange weights at `0` (with single batch inversion), ideal for small `k`
    /// and for cross-checking [`Self::lagrange_at_zero_fast`].
    pub fn lagrange_at_zero_naive(&self, seats: &[SparseSeat]) -> Vec<u32> {
        let xs: Vec<u32> = seats.iter().map(|&s| self.points[s as usize]).collect();
        let mut nums = Vec::with_capacity(xs.len());
        let mut dens = Vec::with_capacity(xs.len());
        for (i, &xi) in xs.iter().enumerate() {
            let (mut num, mut den) = (1u32, 1u32);
            for (m, &xm) in xs.iter().enumerate() {
                if m != i {
                    num = ZQ.mul(num, xm);
                    den = ZQ.mul(den, ZQ.sub(xm, xi));
                }
            }
            nums.push(num);
            dens.push(den);
        }
        let inv_dens = batch_inv_zq(&dens);
        nums.into_iter()
            .zip(inv_dens)
            .map(|(n, inv_d)| ZQ.mul(n, inv_d))
            .collect()
    }

    /// Fast `O(k log^2 k)` Lagrange interpolation weights at `0` for `k` distinct `seats`:
    /// `\lambda_i = -M(0) / (x_i * M'(x_i)) mod q` with `M(X) = \prod_{m=0}^{k-1} (X - x_m)`.
    pub fn lagrange_at_zero_fast(&self, seats: &[SparseSeat]) -> Vec<u32> {
        if seats.is_empty() {
            return Vec::new();
        }
        if seats.len() == 1 {
            return vec![1u32];
        }
        if seats.len() <= 96 {
            return self.lagrange_at_zero_naive(seats);
        }
        let xs: Vec<u32> = seats.iter().map(|&s| self.points[s as usize]).collect();

        // Keep every FFT product <= 65,536 even if k > 65,535 by splitting once via product rule.
        let (neg_m0, m_prime_evals) = if xs.len() < MAX_SINGLE_FFT_SEATS {
            let m_poly = build_vanishing_poly_zq(&xs);
            let neg_m0 = ZQ.sub(0, m_poly[0]);
            let dm = poly_derivative_zq(&m_poly);
            (neg_m0, multipoint_eval_zq(&dm, &xs))
        } else {
            let mid = xs.len() / 2;
            let m_l = build_vanishing_poly_zq(&xs[..mid]);
            let m_r = build_vanishing_poly_zq(&xs[mid..]);
            let neg_m0 = ZQ.sub(0, ZQ.mul(m_l[0], m_r[0]));
            let dm_l = poly_derivative_zq(&m_l);
            let dm_r = poly_derivative_zq(&m_r);
            let mut evals = Vec::with_capacity(xs.len());
            let dl_on_l = multipoint_eval_zq(&dm_l, &xs[..mid]);
            let mr_on_l = multipoint_eval_zq(&m_r, &xs[..mid]);
            for (&a, &b) in dl_on_l.iter().zip(&mr_on_l) {
                evals.push(ZQ.mul(a, b));
            }
            let ml_on_r = multipoint_eval_zq(&m_l, &xs[mid..]);
            let dr_on_r = multipoint_eval_zq(&dm_r, &xs[mid..]);
            for (&a, &b) in ml_on_r.iter().zip(&dr_on_r) {
                evals.push(ZQ.mul(a, b));
            }
            (neg_m0, evals)
        };

        let denoms: Vec<u32> = xs
            .iter()
            .zip(&m_prime_evals)
            .map(|(&xi, &mp)| ZQ.mul(xi, mp))
            .collect();
        let inv_denoms = batch_inv_zq(&denoms);
        inv_denoms
            .into_iter()
            .map(|inv_d| ZQ.mul(neg_m0, inv_d))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ntt_shamir_matches_horner_and_fast_lagrange_recovers_secret() {
        // Test across powers of two, non-powers of two, and small/medium subsets:
        for n in [10usize, 100, 513] {
            let dom = NttShamirDomain::new(n).unwrap();
            let f = dom.f;
            let secret = 123_456_789u32;
            let high: Vec<u32> = (0..f)
                .map(|i| ((i as u64 * 7_919 + 42) % Q as u64) as u32)
                .collect();
            let mut evals = vec![0u32; n];
            let mut scratch = vec![0u32; dom.coset_fft_size];
            dom.evaluate_scalar_into(secret, &high, &mut evals, &mut scratch);

            for seat in [0usize, 1, n / 2, n - 1] {
                let x = dom.points[seat];
                let want = high
                    .iter()
                    .rev()
                    .fold(0u32, |acc, &c| ZQ.add(ZQ.mul(acc, x), c));
                let want = ZQ.add(ZQ.mul(want, x), secret);
                assert_eq!(evals[seat], want, "n={n} seat={seat}");
            }

            // Subset of size f + 1 > 96 at n = 513 exercises the O(k log^2 k) subproduct/remainder tree!
            let seats: Vec<SparseSeat> = (0..=f).map(|i| ((i * 3) % n) as SparseSeat).collect();
            let fast = dom.lagrange_at_zero_fast(&seats);
            let naive = dom.lagrange_at_zero_naive(&seats);
            assert_eq!(fast, naive, "fast vs naive Lagrange mismatch at n={n}");

            let rec = seats.iter().zip(&fast).fold(0u32, |acc, (&s, &lam)| {
                ZQ.add(acc, ZQ.mul(lam, evals[s as usize]))
            });
            assert_eq!(rec, secret, "secret recovery failed at n={n}");
        }
    }

    /// The constants and the 8-point transform that `PanZk.Bushel.SparseDealing` fixes in Lean
    /// (`omega8`, `omega32768`, `omega65536`, `samplePoly8`, `witness_fft8_known_answer`): the
    /// roots this module selects are the mechanized ones, and both `Fft32` code paths produce the
    /// values the kernel computes for the mechanized `iterativeFft`.
    #[test]
    fn fft32_matches_the_mechanized_transform_on_the_shared_known_answer() {
        assert_eq!(root_of_unity(8), 183_496_802);
        assert_eq!(root_of_unity(1 << 15), 189_877_126);
        assert_eq!(root_of_unity(1 << 16), 234_155_630);
        let sample: Vec<u32> = (0..8u64)
            .map(|j| ((j * 7_919 + 42) % Q as u64) as u32)
            .collect();
        let want = [
            222_068u32,
            2_842_751,
            42_227_779,
            186_693_762,
            268_338_245,
            81_612_807,
            226_078_790,
            265_463_818,
        ];
        let fft = Fft32::new(Q, 8, root_of_unity(8));
        let mut simd = sample.clone();
        fft.evaluate(&mut simd);
        assert_eq!(simd, want);
        let mut portable = sample.clone();
        fft.evaluate_portable(&mut portable);
        assert_eq!(portable, want);
        // The table entry the layer `len` butterfly `j` reads is `omega^(j * n / (2 len))`
        // (`fftLayer_twiddle_eq_fft32_table`), so the transform is Horner evaluation at `omega^i`.
        let omega = root_of_unity(8);
        for (i, &got) in want.iter().enumerate() {
            let x = ZQ.pow_public(omega, i as u64);
            let horner = sample
                .iter()
                .rev()
                .fold(0u32, |acc, &c| ZQ.add(ZQ.mul(acc, x), c));
            assert_eq!(got, horner);
        }
        // The same agreement at the two production sizes, on both code paths.
        for log_n in [15usize, 16] {
            let size = 1usize << log_n;
            let fft = &cyclic_fft(log_n).fwd;
            let coeffs: Vec<u32> = (0..size as u64)
                .map(|j| ((j * 7_919 + 42) % Q as u64) as u32)
                .collect();
            let (mut a, mut b) = (coeffs.clone(), coeffs.clone());
            fft.evaluate(&mut a);
            fft.evaluate_portable(&mut b);
            assert_eq!(a, b);
            let omega = root_of_unity(size as u64);
            for i in [0usize, 1, 2, size / 2 + 1, size - 1] {
                let x = ZQ.pow_public(omega, i as u64);
                let horner = coeffs
                    .iter()
                    .rev()
                    .fold(0u32, |acc, &c| ZQ.add(ZQ.mul(acc, x), c));
                assert_eq!(a[i], horner, "log_n={log_n} i={i}");
            }
        }
    }

    #[test]
    fn subgroup_2_pow_15_and_3coset_100k_points_are_distinct_and_nonzero() {
        let dom32k = NttShamirDomain::new(SUBGROUP_2_POW_15).unwrap();
        assert_eq!(dom32k.coset_fft_size, 32_768);
        assert_eq!(dom32k.num_cosets, 1);

        // Quick scalar polynomial evaluation across all 32,768 seats (< 1 ms) and spot Horner check!
        let secret = 222_333_444u32;
        let high: Vec<u32> = (0..dom32k.f).map(|i| (i as u32 * 17 + 3) % Q).collect();
        let mut evals = vec![0u32; dom32k.n];
        let mut scratch = vec![0u32; dom32k.coset_fft_size];
        dom32k.evaluate_scalar_into(secret, &high, &mut evals, &mut scratch);
        assert!(dom32k.verify_coset0_degree_le(&evals, dom32k.f));
        assert!(!dom32k.verify_coset0_degree_le(&evals, dom32k.f - 1));

        let check_seat = 32_767usize;
        let x = dom32k.points[check_seat];
        let want = high
            .iter()
            .rev()
            .fold(0u32, |acc, &c| ZQ.add(ZQ.mul(acc, x), c));
        let want = ZQ.add(ZQ.mul(want, x), secret);
        assert_eq!(evals[check_seat], want);

        // Verify 2-coset domain at n = 100,000 has 100,000 nonzero distinct evaluation points,
        // and that both cosets match exact Horner evaluation!
        let dom100k = NttShamirDomain::new(100_000).unwrap();
        assert_eq!(dom100k.num_cosets, 2);
        let mut sorted = dom100k.points.clone();
        sorted.sort_unstable();
        assert_ne!(sorted[0], 0);
        assert!(sorted.windows(2).all(|w| w[0] < w[1]));

        let secret100k = 55_666_777u32;
        let high100k: Vec<u32> = (0..dom100k.f)
            .map(|i| ((i as u64 * 257 + 19) % Q as u64) as u32)
            .collect();
        let mut evals100k = vec![0u32; dom100k.n];
        let mut scratch100k = vec![0u32; dom100k.coset_fft_size];
        dom100k.evaluate_scalar_into(secret100k, &high100k, &mut evals100k, &mut scratch100k);
        for check_seat in [0usize, 1, 65_535, 65_536, 99_999] {
            let x = dom100k.points[check_seat];
            let want = high100k
                .iter()
                .rev()
                .fold(0u32, |acc, &c| ZQ.add(ZQ.mul(acc, x), c));
            let want = ZQ.add(ZQ.mul(want, x), secret100k);
            assert_eq!(evals100k[check_seat], want, "100k seat={check_seat}");
        }

        // Verify exact bit-for-bit compatibility with pqtr_sign::lattice::ShamirDomain for n <= 16,384.
        for n in [4usize, 16, 100, 1_024, 16_384] {
            let ntt_dom = NttShamirDomain::new(n).unwrap();
            let legacy = pqtr_sign::lattice::ShamirDomain::new(n).unwrap();
            assert_eq!(ntt_dom.points, legacy.points, "points mismatch at n={n}");
        }

        // Verify domain boundary rejection and 3-coset maximum size (196,608).
        assert_eq!(
            NttShamirDomain::new(3).err(),
            Some(SparseError::InvalidDomainSize)
        );
        assert_eq!(
            NttShamirDomain::new(MAX_NTT_SEATS + 1).err(),
            Some(SparseError::InvalidDomainSize)
        );
        let dom_max = NttShamirDomain::new(MAX_NTT_SEATS).unwrap();
        assert_eq!(dom_max.num_cosets, 3);
        let mut sorted_max = dom_max.points.clone();
        sorted_max.sort_unstable();
        assert_ne!(sorted_max[0], 0);
        assert!(sorted_max.windows(2).all(|w| w[0] < w[1]));
    }
}
