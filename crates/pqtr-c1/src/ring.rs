//! `R_q = Z_q[X]/(X^d + 1)` for a power-of-two `d`, with a full negacyclic NTT
//! (`pqtr_arith::zq62::Ntt62`).
//!
//! [`Poly`] is the coefficient form and [`NttPoly`] the evaluation form; the two types keep the
//! domains apart. Rank is 1 throughout (spec §2), so there are no vector or matrix types.

use crate::field::ModCtx;
use crate::params::C1Params;
use pqtr_arith::zq62::Ntt62;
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
    transform: Ntt62,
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
        let psi = primitive_root_of_unity(m, 2 * d as u64);
        assert_eq!(m.pow_ct(psi, d as u64, 64), params.q - 1);
        Self {
            params,
            m,
            d,
            transform: Ntt62::new(params.q, d, psi),
        }
    }

    pub fn zero(&self) -> Poly {
        Poly(vec![0u64; self.d])
    }

    /// Forward negacyclic NTT: the values at the odd powers of the `2d`-th root, in
    /// bit-reversed order.
    pub fn ntt(&self, p: &Poly) -> NttPoly {
        assert_eq!(p.0.len(), self.d);
        let mut a = p.0.clone();
        self.transform.forward(&mut a);
        NttPoly(a)
    }

    /// Inverse negacyclic NTT.
    pub fn inv_ntt(&self, p: &NttPoly) -> Poly {
        assert_eq!(p.0.len(), self.d);
        let mut a = p.0.clone();
        self.transform.inverse(&mut a);
        Poly(a)
    }

    pub fn add(&self, a: &Poly, b: &Poly) -> Poly {
        Poly(
            a.0.iter()
                .zip(&b.0)
                .map(|(&x, &y)| self.m.add(x, y))
                .collect(),
        )
    }

    pub fn sub(&self, a: &Poly, b: &Poly) -> Poly {
        Poly(
            a.0.iter()
                .zip(&b.0)
                .map(|(&x, &y)| self.m.sub(x, y))
                .collect(),
        )
    }

    pub fn neg(&self, a: &Poly) -> Poly {
        Poly(a.0.iter().map(|&x| self.m.neg(x)).collect())
    }

    pub fn ntt_add(&self, a: &NttPoly, b: &NttPoly) -> NttPoly {
        NttPoly(
            a.0.iter()
                .zip(&b.0)
                .map(|(&x, &y)| self.m.add(x, y))
                .collect(),
        )
    }

    pub fn ntt_mul(&self, a: &NttPoly, b: &NttPoly) -> NttPoly {
        NttPoly(
            a.0.iter()
                .zip(&b.0)
                .map(|(&x, &y)| self.m.mul(x, y))
                .collect(),
        )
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
