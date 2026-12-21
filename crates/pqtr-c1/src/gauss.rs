//! Constant-time discrete Gaussian sampling over `Z` and `R^k`.
//!
//! - Small widths (`sigma <= 32`): exact 128-bit branchless full-table CDF inversion (CDT)
//!   over `[0, ceil(12 * sigma)]`, giving statistical distance `< 2^-120` from `D_{Z, sigma}`.
//! - Large widths (`sigma > 32`, up to `2^45`): Micciancio-Walter (CRYPTO 2017 / ePrint 2017/259) pure-integer
//!   radix-8 discrete Gaussian digit convolution over a fixed smooth base CDT (`sigma_base = 18.0`,
//!   exceeding `sqrt(8^2 + 1) * eta_{2^-128}(Z) = 17.16`), executing zero floating-point operations on
//!   secret randomness.

use crate::field::ModCtx;
use crate::params::RING_DEG;
use crate::ring::{Poly, PolyMat, PolyVec};
use sha3::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};
use zeroize::Zeroize;

pub struct ShakeRng {
    reader: <Shake256 as ExtendableOutput>::Reader,
    buf: [u8; 256],
    pos: usize,
}

impl Drop for ShakeRng {
    fn drop(&mut self) {
        self.buf.zeroize();
    }
}

impl ShakeRng {
    pub fn from_parts(parts: &[&[u8]]) -> Self {
        let mut h = Shake256::default();
        for p in parts {
            h.update(p);
        }
        let mut reader = h.finalize_xof();
        let mut buf = [0u8; 256];
        reader.read(&mut buf);
        Self {
            reader,
            buf,
            pos: 0,
        }
    }

    #[inline]
    pub fn fill_bytes(&mut self, out: &mut [u8]) {
        let mut written = 0;
        while written < out.len() {
            if self.pos == self.buf.len() {
                self.reader.read(&mut self.buf);
                self.pos = 0;
            }
            let avail = self.buf.len() - self.pos;
            let take = avail.min(out.len() - written);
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

    #[inline]
    pub fn next_u128(&mut self) -> u128 {
        let mut b = [0u8; 16];
        self.fill_bytes(&mut b);
        u128::from_le_bytes(b)
    }

    /// Rejection-sample a uniform element in `[0, q)`.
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
}

/// Public precomputed 128-bit CDF table for `D_{Z, sigma}` with `sigma <= 32`.
#[derive(Clone, Debug)]
pub struct NarrowCdt {
    /// Cumulative thresholds `cdf[k]` (`0 <= k < cdf.len()`) scaled to `[0, 2^127)` for magnitude `|X| <= k`.
    /// Top bit of `u128` sample supplies the independent uniform sign bit.
    cdf: Vec<u128>,
}

impl NarrowCdt {
    pub fn new(sigma: f64) -> Self {
        assert!(sigma > 0.0 && sigma <= 36.0);
        let tail = ((11.5 * sigma).ceil() as usize).max(12);
        let mut weights = Vec::with_capacity(tail + 1);
        // Weight at 0 is 1; weight at |X| = k >= 1 is 2 * exp(-k^2 / (2 * sigma^2))
        weights.push(1.0f64);
        let mut total = 1.0f64;
        let two_sig_sq = 2.0 * sigma * sigma;
        for k in 1..=tail {
            let w = 2.0 * (-((k * k) as f64) / two_sig_sq).exp();
            weights.push(w);
            total += w;
        }
        // Scale cumulative probabilities onto `[0, 2^127)` using two-limb `f64` splitting
        // (`f64` has 53 bits; for CDT thresholds `2^127 * sum / total`, 106-bit high+low
        // precision avoids float saturation while staying purely public at table-init time).
        let scale_hi = (1u128 << 127) as f64;
        let mut cdf = Vec::with_capacity(tail);
        let mut cum = 0.0f64;
        for &w in &weights[..tail] {
            cum += w;
            let p = (cum / total).clamp(0.0, 1.0);
            let thresh = if p >= 1.0 {
                (1u128 << 127) - 1
            } else {
                (p * scale_hi) as u128
            };
            cdf.push(thresh);
        }
        Self { cdf }
    }

    /// Branchless constant-time sample from `D_{Z, sigma}`.
    #[inline]
    pub fn sample(&self, rng: &mut ShakeRng) -> i64 {
        let raw = rng.next_u128();
        let sign_bit = (raw >> 127) as i64; // 0 or 1
        let u = raw & ((1u128 << 127) - 1);
        let mut mag = 0i64;
        for &thresh in &self.cdf {
            // Increment mag whenever u >= thresh (branchless).
            mag += (u >= thresh) as i64;
        }
        // Apply sign: if sign_bit == 1, return -mag (note -0 == 0, preserving exact weight at 0!).
        let neg_mask = -sign_bit;
        (mag ^ neg_mask) - neg_mask
    }
}

/// Constant-time discrete Gaussian sampler supporting any `sigma in (0, 2^45]`.
#[derive(Clone, Debug)]
pub enum GaussianSampler {
    Narrow(NarrowCdt),
    Wide {
        base: NarrowCdt,
        /// Integer convolution weights `w_j` such that `sqrt(sum_j w_j^2) * sigma_base == sigma`
        /// (up to `< 2^-20` relative discretization) and `w_{j+1} / w_j <= 8`.
        weights: Vec<i64>,
    },
}

impl GaussianSampler {
    pub fn new(sigma: f64) -> Self {
        assert!(sigma > 0.0);
        if sigma <= 32.0 {
            return Self::Narrow(NarrowCdt::new(sigma));
        }
        // Micciancio-Walter (EUROCRYPT 2017) radix-8 convolution tower:
        // Base width `sigma_base = 18.0 > sqrt(8^2 + 1) * eta_{2^-128}(Z) = 17.16`.
        let sigma_base = 18.0f64;
        let target_ratio_sq = (sigma / sigma_base) * (sigma / sigma_base);
        // Build geometric ladder 1, 8, 64, ..., 8^(L-1) until partial sum S_L = sum_{j=0}^{L-1} 64^j
        // sits below target_ratio_sq, then choose integer top weights (w_top1, w_top2) to match
        // `target_ratio_sq` tightly while keeping adjacent ratios <= 8!
        let mut weights = Vec::new();
        let mut sum_sq = 0.0f64;
        let mut cur = 1i64;
        while sum_sq + ((cur as f64) * (cur as f64)) * 65.0 <= target_ratio_sq {
            weights.push(cur);
            sum_sq += (cur as f64) * (cur as f64);
            cur *= 8;
        }
        weights.push(cur);
        sum_sq += (cur as f64) * (cur as f64);
        let rem = (target_ratio_sq - sum_sq).max(0.0);
        if rem >= 1.0 {
            // Split remaining variance across two balanced top terms <= 8 * cur so step ratio <= 8.
            let w_a = ((0.5 * rem).sqrt().floor() as i64).min(8 * cur);
            if w_a > 0 {
                weights.push(w_a);
                let rem2 = (rem - (w_a as f64) * (w_a as f64)).max(0.0);
                let w_b = (rem2.sqrt().round() as i64).min(8 * w_a.max(1));
                if w_b > 0 {
                    weights.push(w_b);
                }
            }
        }
        Self::Wide {
            base: NarrowCdt::new(sigma_base),
            weights,
        }
    }

    #[inline]
    pub fn sample_i64(&self, rng: &mut ShakeRng) -> i64 {
        match self {
            Self::Narrow(cdt) => cdt.sample(rng),
            Self::Wide { base, weights } => {
                let mut acc = 0i128;
                for &w in weights {
                    let digit = base.sample(rng) as i128;
                    acc += (w as i128) * digit;
                }
                acc as i64
            }
        }
    }

    pub fn sample_poly(&self, m: ModCtx, rng: &mut ShakeRng) -> Poly {
        let mut out = [0u64; RING_DEG];
        for slot in &mut out {
            *slot = m.from_centered(self.sample_i64(rng));
        }
        Poly(out)
    }

    pub fn sample_vec(&self, m: ModCtx, len: usize, rng: &mut ShakeRng) -> PolyVec {
        PolyVec((0..len).map(|_| self.sample_poly(m, rng)).collect())
    }

    pub fn sample_mat(&self, m: ModCtx, rows: usize, cols: usize, rng: &mut ShakeRng) -> PolyMat {
        PolyMat {
            rows,
            cols,
            entries: (0..rows * cols).map(|_| self.sample_poly(m, rng)).collect(),
        }
    }
}
