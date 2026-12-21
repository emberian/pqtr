//! `R_q = Z_q[X]/(X^d + 1)` for a power-of-two `d`, with a full negacyclic NTT.
//!
//! [`Poly`] is the coefficient form and [`NttPoly`] the evaluation form; the two types keep the
//! domains apart. Rank is 1 throughout (spec §2), so there are no vector or matrix types.

use crate::field::ModCtx;
use crate::params::C1Params;
use sha3::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};
use zeroize::Zeroize;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Poly(pub Vec<u64>);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NttPoly(pub Vec<u64>);

impl Zeroize for Poly {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Zeroize for NttPoly {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

#[derive(Clone, Debug)]
pub struct RingCtx {
    pub params: C1Params,
    pub m: ModCtx,
    pub d: usize,
    zetas: Vec<u64>,
    zetas_inv: Vec<u64>,
    inv_d: u64,
}

/// A primitive `order`-th root of unity mod `q` for a power-of-two `order` dividing `q - 1`:
/// `g^((q-1)/order)` for the smallest `g >= 2` that is a quadratic non-residue.
pub fn primitive_root_of_unity(m: ModCtx, order: u64) -> u64 {
    assert!(order.is_power_of_two() && (m.q - 1) % order == 0);
    for g in 2u64..1000 {
        if m.pow_ct(g, (m.q - 1) / 2, 64) == m.q - 1 {
            let w = m.pow_ct(g, (m.q - 1) / order, 64);
            debug_assert_eq!(m.pow_ct(w, order / 2, 64), m.q - 1);
            return w;
        }
    }
    unreachable!("a quadratic non-residue below 1000 exists for the supported primes")
}

impl RingCtx {
    pub fn new(params: C1Params) -> Self {
        let d = params.d;
        assert!(d.is_power_of_two() && (256..=4096).contains(&d));
        let m = ModCtx::new(params.q);
        assert_eq!(m.q_bits, params.q_bits);
        let log_d = d.trailing_zeros();
        let psi = primitive_root_of_unity(m, 2 * d as u64);
        assert_eq!(m.pow_ct(psi, d as u64, 64), params.q - 1);
        let mut psi_pows = vec![0u64; d];
        let mut cur = 1u64;
        for slot in &mut psi_pows {
            *slot = cur;
            cur = m.mul(cur, psi);
        }
        let mut zetas = vec![0u64; d];
        let mut zetas_inv = vec![0u64; d];
        for k in 0..d {
            let br = k.reverse_bits() >> (usize::BITS - log_d);
            zetas[k] = psi_pows[br];
        }
        let inv = m.batch_inv(&zetas).expect("roots of unity are nonzero");
        zetas_inv.copy_from_slice(&inv);
        let inv_d = m.inv(d as u64).expect("d invertible");
        Self {
            params,
            m,
            d,
            zetas,
            zetas_inv,
            inv_d,
        }
    }

    pub fn zero(&self) -> Poly {
        Poly(vec![0u64; self.d])
    }

    /// Forward negacyclic NTT (Cooley-Tukey, bit-reversed output order).
    pub fn ntt(&self, p: &Poly) -> NttPoly {
        debug_assert_eq!(p.0.len(), self.d);
        let mut a = p.0.clone();
        let m = self.m;
        let mut k = 1usize;
        let mut len = self.d / 2;
        while len >= 1 {
            let mut start = 0usize;
            while start < self.d {
                let zeta = self.zetas[k];
                k += 1;
                let (lo, hi) = a[start..start + 2 * len].split_at_mut(len);
                for (x, y) in lo.iter_mut().zip(hi.iter_mut()) {
                    let t = m.mul(zeta, *y);
                    *y = m.sub(*x, t);
                    *x = m.add(*x, t);
                }
                start += 2 * len;
            }
            len >>= 1;
        }
        NttPoly(a)
    }

    /// Inverse negacyclic NTT (Gentleman-Sande).
    pub fn inv_ntt(&self, p: &NttPoly) -> Poly {
        debug_assert_eq!(p.0.len(), self.d);
        let mut a = p.0.clone();
        let m = self.m;
        let mut len = 1usize;
        while len < self.d {
            let mut k = self.d / (2 * len);
            let mut start = 0usize;
            while start < self.d {
                let zeta_inv = self.zetas_inv[k];
                k += 1;
                let (lo, hi) = a[start..start + 2 * len].split_at_mut(len);
                for (x, y) in lo.iter_mut().zip(hi.iter_mut()) {
                    let u = *x;
                    let v = *y;
                    *x = m.add(u, v);
                    *y = m.mul(zeta_inv, m.sub(u, v));
                }
                start += 2 * len;
            }
            len <<= 1;
        }
        for x in &mut a {
            *x = m.mul(*x, self.inv_d);
        }
        Poly(a)
    }

    pub fn add(&self, a: &Poly, b: &Poly) -> Poly {
        Poly(a.0.iter().zip(&b.0).map(|(&x, &y)| self.m.add(x, y)).collect())
    }

    pub fn sub(&self, a: &Poly, b: &Poly) -> Poly {
        Poly(a.0.iter().zip(&b.0).map(|(&x, &y)| self.m.sub(x, y)).collect())
    }

    pub fn neg(&self, a: &Poly) -> Poly {
        Poly(a.0.iter().map(|&x| self.m.neg(x)).collect())
    }

    pub fn ntt_add(&self, a: &NttPoly, b: &NttPoly) -> NttPoly {
        NttPoly(a.0.iter().zip(&b.0).map(|(&x, &y)| self.m.add(x, y)).collect())
    }

    pub fn ntt_mul(&self, a: &NttPoly, b: &NttPoly) -> NttPoly {
        NttPoly(a.0.iter().zip(&b.0).map(|(&x, &y)| self.m.mul(x, y)).collect())
    }

    /// `a * b` for `a` in evaluation form and `b` in coefficient form.
    pub fn mul(&self, a: &NttPoly, b: &Poly) -> Poly {
        self.inv_ntt(&self.ntt_mul(a, &self.ntt(b)))
    }

    /// The constant polynomial `c`.
    pub fn constant(&self, c: u64) -> Poly {
        let mut p = self.zero();
        p.0[0] = c;
        p
    }

    /// Uniform element of `R_q` by rejection sampling from SHAKE256 over `parts`.
    pub fn sample_uniform(&self, parts: &[&[u8]]) -> Vec<u64> {
        let mut h = Shake256::default();
        for p in parts {
            h.update(&(p.len() as u64).to_le_bytes());
            h.update(p);
        }
        let mut reader = h.finalize_xof();
        let mask = (1u64 << self.params.q_bits) - 1;
        let mut out = Vec::with_capacity(self.d);
        let mut buf = [0u8; 8 * 64];
        while out.len() < self.d {
            reader.read(&mut buf);
            for chunk in buf.chunks_exact(8) {
                let cand = u64::from_le_bytes(chunk.try_into().unwrap()) & mask;
                if cand < self.params.q && out.len() < self.d {
                    out.push(cand);
                }
            }
        }
        out
    }

    /// `a = H_a(rho_a)`, sampled directly in evaluation form.
    pub fn expand_a(&self, rho_a: &[u8; 32]) -> NttPoly {
        NttPoly(self.sample_uniform(&[b"c1v2/H_a", rho_a]))
    }

    /// `t = H_t(rho_t)` in coefficient form (Decomp acts on coefficients).
    pub fn expand_t(&self, rho_t: &[u8; 32]) -> Poly {
        Poly(self.sample_uniform(&[b"c1v2/H_t", rho_t]))
    }

    /// `h_id = H_id(id)` in evaluation form.
    pub fn expand_h_id(&self, id: &[u8]) -> NttPoly {
        NttPoly(self.sample_uniform(&[b"c1v2/H_id", id]))
    }

    /// Squared Euclidean norm of the centred lifts.
    pub fn norm_sq(&self, polys: &[&Poly]) -> f64 {
        let mut sum = 0.0f64;
        for p in polys {
            for &c in &p.0 {
                let x = self.m.to_centered(c) as f64;
                sum += x * x;
            }
        }
        sum
    }

    /// Coefficient-wise `Decomp_beta`: `c = beta c0 + c1`, `|c1| <= beta/2`, `|c0| <= M`.
    pub fn decomp(&self, c: &Poly) -> (Poly, Poly) {
        let bb = self.params.beta_bits;
        let mut c0 = Vec::with_capacity(self.d);
        let mut c1 = Vec::with_capacity(self.d);
        for &x in &c.0 {
            let (hi, lo) = self.m.decomp_beta(x, bb);
            c0.push(self.m.from_centered(hi));
            c1.push(self.m.from_centered(lo));
        }
        (Poly(c0), Poly(c1))
    }
}
