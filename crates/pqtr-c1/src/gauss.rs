//! Discrete Gaussian sampling over `Z`.
//!
//! - [`NarrowCdt`]: full-table CDF inversion for `sigma <= 40`. The table is computed in 256-bit
//!   fixed point and stored as 192-bit thresholds; one sample consumes 200 uniform bits. The tail
//!   is cut at `14.2 sigma` (mass below `2^-144`).
//! - [`GaussianSampler::Wide`]: for larger widths, the radix-2 convolution
//!   `sum_j 2^j x_j` with `x_j ~ D_{Z, sigma_base}` and
//!   `sigma_base = sigma / sqrt((4^L - 1) / 3)`. The kernel lattice of the weight vector
//!   `(1, 2, ..., 2^(L-1))` has the basis `2 e_j - e_{j+1}` of norm `sqrt(5)`, so the sum is a
//!   discrete Gaussian of width exactly `sigma` when `sigma_base >= sqrt(5) eta_eps(Z)`
//!   (linear-image theorem, GMPW20 Thm 3.1). `L` is chosen so that `sigma_base` lies in `[5, 11.2)`,
//!   above `sqrt(5) * 2.1285 = 4.76`.
//!
//! Sampling scans the whole table without secret-dependent branches.

use crate::field::ModCtx;
use crate::params::ETA_Z_SIGMA;
use crate::ring::Poly;
use sha3::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};
use zeroize::Zeroize;

pub struct ShakeRng {
    reader: <Shake256 as ExtendableOutput>::Reader,
    buf: [u8; 1088],
    pos: usize,
}

impl Drop for ShakeRng {
    fn drop(&mut self) {
        self.buf.zeroize();
    }
}

impl ShakeRng {
    /// Each part is length-prefixed, so distinct part lists give distinct streams.
    pub fn from_parts(parts: &[&[u8]]) -> Self {
        let mut h = Shake256::default();
        for p in parts {
            h.update(&(p.len() as u64).to_le_bytes());
            h.update(p);
        }
        let mut reader = h.finalize_xof();
        let mut buf = [0u8; 1088];
        reader.read(&mut buf);
        Self {
            reader,
            buf,
            pos: 0,
        }
    }

    /// Fresh operating-system randomness.
    pub fn from_os() -> Self {
        let mut seed = [0u8; 64];
        getrandom::fill(&mut seed).expect("operating system randomness");
        let rng = Self::from_parts(&[b"c1v2/os-rng", &seed]);
        seed.zeroize();
        rng
    }

    #[inline]
    pub fn fill_bytes(&mut self, out: &mut [u8]) {
        let mut written = 0;
        while written < out.len() {
            if self.pos == self.buf.len() {
                self.reader.read(&mut self.buf);
                self.pos = 0;
            }
            let take = (self.buf.len() - self.pos).min(out.len() - written);
            out[written..written + take].copy_from_slice(&self.buf[self.pos..self.pos + take]);
            self.pos += take;
            written += take;
        }
    }

    #[inline]
    pub fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }

    pub fn next_bytes32(&mut self) -> [u8; 32] {
        let mut b = [0u8; 32];
        self.fill_bytes(&mut b);
        b
    }

    /// Uniform element of `[0, q)` by rejection.
    #[inline]
    pub fn next_mod_q(&mut self, q: u64, q_bits: u32) -> u64 {
        let mask = (1u64 << q_bits) - 1;
        loop {
            let cand = self.next_u64() & mask;
            if cand < q {
                return cand;
            }
        }
    }

    /// Uniform integer in `[0, bound)`.
    pub fn next_below(&mut self, bound: u64) -> u64 {
        assert!(bound > 0);
        let bits = 64 - (bound - 1).leading_zeros().min(63);
        let mask = if bits >= 64 { u64::MAX } else { (1u64 << bits) - 1 };
        loop {
            let cand = self.next_u64() & mask;
            if cand < bound {
                return cand;
            }
        }
    }
}

/// Unsigned fixed point with 192 fractional bits in four little-endian limbs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Fx([u64; 4]);

impl Fx {
    const ZERO: Self = Self([0; 4]);
    const ONE: Self = Self([0, 0, 0, 1]);

    fn add(self, o: Self) -> Self {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for i in 0..4 {
            let s = self.0[i] as u128 + o.0[i] as u128 + carry;
            out[i] = s as u64;
            carry = s >> 64;
        }
        Self(out)
    }

    /// `self - o`, requires `self >= o`.
    fn sub(self, o: Self) -> Self {
        let mut out = [0u64; 4];
        let mut borrow = 0i128;
        for i in 0..4 {
            let s = self.0[i] as i128 - o.0[i] as i128 - borrow;
            if s < 0 {
                out[i] = (s + (1i128 << 64)) as u64;
                borrow = 1;
            } else {
                out[i] = s as u64;
                borrow = 0;
            }
        }
        Self(out)
    }

    /// Truncated product.
    fn mul(self, o: Self) -> Self {
        let mut wide = [0u64; 8];
        for i in 0..4 {
            let mut carry = 0u128;
            for j in 0..4 {
                let cur = wide[i + j] as u128 + (self.0[i] as u128) * (o.0[j] as u128) + carry;
                wide[i + j] = cur as u64;
                carry = cur >> 64;
            }
            wide[i + 4] = carry as u64;
        }
        Self([wide[3], wide[4], wide[5], wide[6]])
    }

    fn div_small(self, n: u64) -> Self {
        let mut out = [0u64; 4];
        let mut rem = 0u128;
        for i in (0..4).rev() {
            let cur = (rem << 64) | self.0[i] as u128;
            out[i] = (cur / n as u128) as u64;
            rem = cur % n as u128;
        }
        Self(out)
    }

    fn ge(self, o: Self) -> bool {
        for i in (0..4).rev() {
            if self.0[i] != o.0[i] {
                return self.0[i] > o.0[i];
            }
        }
        true
    }

    /// `2^exp2 / den` for `den < 2^107`, truncated.
    fn pow2_over(exp2: i32, den: u128) -> Self {
        assert!(den > 0 && den < (1u128 << 107));
        // Long division of 2^(192 + exp2) by den, one quotient bit per step.
        let top = 192 + exp2;
        assert!((0..=255 + 107).contains(&top));
        let mut out = [0u64; 4];
        let mut rem: u128 = 1;
        // The quotient bit at position `top - k` is produced after shifting the remainder k times.
        if rem >= den {
            if top < 256 {
                out[(top / 64) as usize] |= 1u64 << (top % 64);
            }
            rem -= den;
        }
        let mut pos = top;
        while pos > 0 {
            pos -= 1;
            rem <<= 1;
            if rem >= den {
                rem -= den;
                if pos < 256 {
                    out[(pos / 64) as usize] |= 1u64 << (pos % 64);
                }
            }
        }
        Self(out)
    }

    /// `exp(-x)` for `0 <= x <= 1` by the alternating Taylor series.
    fn exp_neg(x: Self) -> Self {
        let mut pos = Self::ONE;
        let mut neg = Self::ZERO;
        let mut term = Self::ONE;
        for n in 1u64..=60 {
            term = term.mul(x).div_small(n);
            if n % 2 == 1 {
                neg = neg.add(term);
            } else {
                pos = pos.add(term);
            }
        }
        pos.sub(neg)
    }

    fn to_f64(self) -> f64 {
        let mut v = 0.0f64;
        for i in (0..4).rev() {
            v = v * 18_446_744_073_709_551_616.0 + self.0[i] as f64;
        }
        v / 2.0f64.powi(192)
    }
}

/// `1 / (2 sigma^2)` for an `f64` width, exactly as a rational, truncated to 192 bits.
fn inv_two_sigma_sq(sigma: f64) -> Fx {
    assert!(sigma.is_finite() && sigma >= 0.75);
    let bits = sigma.to_bits();
    let exp = ((bits >> 52) & 0x7ff) as i32 - 1075;
    let mant = (bits & ((1u64 << 52) - 1)) | (1u64 << 52);
    let tz = mant.trailing_zeros();
    let mant = (mant >> tz) as u128;
    let exp = exp + tz as i32;
    // sigma = mant * 2^exp, so 1 / (2 sigma^2) = 2^(-2 exp - 1) / mant^2.
    Fx::pow2_over(-2 * exp - 1, mant * mant)
}

/// A 192-bit threshold: `(high 128 bits, low 64 bits)`.
type Thresh = (u128, u64);

#[derive(Clone, Debug)]
pub struct NarrowCdt {
    pub sigma: f64,
    /// `cdf[k]` is `Pr[|X| <= k]` scaled to `2^192`; the sample is the number of thresholds
    /// that a uniform 192-bit value reaches.
    cdf: Vec<Thresh>,
    /// `Pr[|X| = k]` as `f64`, for tests.
    pmf_abs: Vec<f64>,
}

impl NarrowCdt {
    pub fn new(sigma: f64) -> Self {
        assert!((0.75..=40.0).contains(&sigma));
        let tail = (14.2 * sigma).ceil() as usize;
        let x = inv_two_sigma_sq(sigma);
        // g = exp(-1 / (2 sigma^2)); rho(k) = g^(k^2); rho(k+1) = rho(k) * g^(2k+1).
        let g = Fx::exp_neg(x);
        let g2 = g.mul(g);
        let mut rho = Vec::with_capacity(tail + 1);
        let mut cur = Fx::ONE;
        let mut step = g; // g^(2k+1)
        rho.push(cur);
        for _ in 0..tail {
            cur = cur.mul(step);
            step = step.mul(g2);
            rho.push(cur);
        }
        // Total weight rho(0) + 2 sum_{k>=1} rho(k); below 2^8 for sigma <= 40.
        let mut total = rho[0];
        for r in &rho[1..] {
            total = total.add(*r).add(*r);
        }
        // Thresholds floor(2^192 * cum / total) by long division in 512 bits is avoided: the
        // reciprocal of `total` to 192 bits loses at most 2^-180 relative precision.
        let inv_total = fx_reciprocal(total);
        let mut cdf = Vec::with_capacity(tail);
        let mut pmf_abs = Vec::with_capacity(tail + 1);
        let mut cum = Fx::ZERO;
        for (k, r) in rho.iter().enumerate() {
            let w = if k == 0 { *r } else { r.add(*r) };
            cum = cum.add(w);
            pmf_abs.push(w.mul(inv_total).to_f64());
            if k < tail {
                let p = cum.mul(inv_total);
                // p < 1; the 192 fractional bits are limbs 0..3.
                let hi = ((p.0[2] as u128) << 64) | p.0[1] as u128;
                cdf.push((hi, p.0[0]));
            }
        }
        Self {
            sigma,
            cdf,
            pmf_abs,
        }
    }

    pub fn table_len(&self) -> usize {
        self.cdf.len()
    }

    /// Smallest gap between consecutive thresholds, in bits below 1. A table with 53-bit
    /// thresholds has gaps of exactly zero in its tail.
    pub fn min_threshold_gap_log2(&self) -> f64 {
        let mut min = f64::INFINITY;
        for w in self.cdf.windows(2) {
            let (a, b) = (w[0], w[1]);
            let hi = b.0.wrapping_sub(a.0).wrapping_sub((b.1 < a.1) as u128);
            let lo = b.1.wrapping_sub(a.1);
            let gap = (hi as f64) * 18_446_744_073_709_551_616.0 + lo as f64;
            if gap < min {
                min = gap;
            }
        }
        min.log2() - 192.0
    }

    pub fn pmf_abs(&self) -> &[f64] {
        &self.pmf_abs
    }

    #[inline]
    pub fn sample(&self, rng: &mut ShakeRng) -> i64 {
        let mut raw = [0u8; 25];
        rng.fill_bytes(&mut raw);
        let hi = u128::from_le_bytes(raw[..16].try_into().unwrap());
        let lo = u64::from_le_bytes(raw[16..24].try_into().unwrap());
        let sign_bit = (raw[24] & 1) as i64;
        let mut mag = 0i64;
        for &(t_hi, t_lo) in &self.cdf {
            let ge = (hi > t_hi) | ((hi == t_hi) & (lo >= t_lo));
            mag += ge as i64;
        }
        let neg_mask = -sign_bit;
        (mag ^ neg_mask) - neg_mask
    }
}

/// `1 / a` for `1 <= a < 2^8`, by Newton iteration from an `f64` seed.
fn fx_reciprocal(a: Fx) -> Fx {
    let af = a.to_f64();
    assert!((1.0..256.0).contains(&af));
    let seed = 1.0 / af;
    let scaled = seed * 2.0f64.powi(64);
    let mut x = Fx([0, 0, scaled as u64, 0]);
    let two = Fx([0, 0, 0, 2]);
    for _ in 0..4 {
        // x <- x (2 - a x)
        let ax = a.mul(x);
        x = x.mul(two.sub(ax));
    }
    x
}

#[derive(Clone, Debug)]
pub enum GaussianSampler {
    Narrow(NarrowCdt),
    Wide {
        base: NarrowCdt,
        /// Number of radix-2 digits; the weights are `1, 2, ..., 2^(digits-1)`.
        digits: u32,
    },
}

impl GaussianSampler {
    pub fn new(sigma: f64) -> Self {
        assert!(sigma >= 0.75 && sigma < 2.0f64.powi(56));
        if sigma < 11.2 {
            return Self::Narrow(NarrowCdt::new(sigma));
        }
        let mut digits = 1u32;
        loop {
            let next = digits + 1;
            let norm = ((4.0f64.powi(next as i32) - 1.0) / 3.0).sqrt();
            if sigma / norm < 5.0 {
                break;
            }
            digits = next;
        }
        let norm = ((4.0f64.powi(digits as i32) - 1.0) / 3.0).sqrt();
        let base_sigma = sigma / norm;
        debug_assert!((5.0..11.2).contains(&base_sigma));
        Self::Wide {
            base: NarrowCdt::new(base_sigma),
            digits,
        }
    }

    /// Width of the base sampler and the convolution weights.
    pub fn structure(&self) -> (f64, Vec<i64>) {
        match self {
            Self::Narrow(c) => (c.sigma, vec![1]),
            Self::Wide { base, digits } => (base.sigma, (0..*digits).map(|j| 1i64 << j).collect()),
        }
    }

    /// Whether the base width smooths the kernel lattice of the weight vector at
    /// `eps = 2^-128 / digits`.
    pub fn kernel_smoothing_holds(&self) -> bool {
        match self {
            Self::Narrow(_) => true,
            Self::Wide { base, digits } => {
                let eps_bits = 128.0 + (*digits as f64).log2();
                let eta = ((2.0f64.ln() * (eps_bits + 1.0)) / std::f64::consts::PI).sqrt()
                    / (2.0 * std::f64::consts::PI).sqrt();
                debug_assert!(eta < ETA_Z_SIGMA * 1.05);
                base.sigma >= 5.0f64.sqrt() * eta
            }
        }
    }

    #[inline]
    pub fn sample_i64(&self, rng: &mut ShakeRng) -> i64 {
        match self {
            Self::Narrow(cdt) => cdt.sample(rng),
            Self::Wide { base, digits } => {
                let mut acc = 0i128;
                for j in 0..*digits {
                    acc += (base.sample(rng) as i128) << j;
                }
                acc as i64
            }
        }
    }

    pub fn sample_poly(&self, m: ModCtx, d: usize, rng: &mut ShakeRng) -> Poly {
        Poly((0..d).map(|_| m.from_centered(self.sample_i64(rng))).collect())
    }

    pub fn sample_vec_mod_q(&self, m: ModCtx, len: usize, rng: &mut ShakeRng) -> Vec<u64> {
        (0..len).map(|_| m.from_centered(self.sample_i64(rng))).collect()
    }
}
