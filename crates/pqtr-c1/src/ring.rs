//! Cyclotomic ring `R_q = Z_q[X]/(X^256 + 1)` with full 256-slot negacyclic NTT,
//! module matrix/vector algebra, and domain-separated SHAKE256 expansion.

use crate::field::ModCtx;
use crate::params::{C1Params, RING_DEG};
use sha3::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};
use zeroize::Zeroize;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Poly(pub [u64; RING_DEG]);

impl Default for Poly {
    fn default() -> Self {
        Self([0u64; RING_DEG])
    }
}

impl Zeroize for Poly {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NttPoly(pub [u64; RING_DEG]);

impl Default for NttPoly {
    fn default() -> Self {
        Self([0u64; RING_DEG])
    }
}

impl Zeroize for NttPoly {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolyVec(pub Vec<Poly>);

impl Zeroize for PolyVec {
    fn zeroize(&mut self) {
        for p in &mut self.0 {
            p.zeroize();
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NttVec(pub Vec<NttPoly>);

impl Zeroize for NttVec {
    fn zeroize(&mut self) {
        for p in &mut self.0 {
            p.zeroize();
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolyMat {
    pub rows: usize,
    pub cols: usize,
    pub entries: Vec<Poly>, // row-major: entries[r * cols + c]
}

impl Zeroize for PolyMat {
    fn zeroize(&mut self) {
        for p in &mut self.entries {
            p.zeroize();
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NttMat {
    pub rows: usize,
    pub cols: usize,
    pub entries: Vec<NttPoly>, // row-major: entries[r * cols + c]
}

impl Zeroize for NttMat {
    fn zeroize(&mut self) {
        for p in &mut self.entries {
            p.zeroize();
        }
    }
}

#[derive(Clone, Debug)]
pub struct RingCtx {
    pub params: C1Params,
    pub m: ModCtx,
    zetas: [u64; RING_DEG],
    zetas_inv: [u64; RING_DEG],
    inv_256: u64,
}

impl RingCtx {
    pub fn new(params: C1Params) -> Self {
        let m = ModCtx::new(params.q);
        // Verify psi_512^256 == q - 1 (mod q)
        assert_eq!(m.pow_ct(params.psi_512, 256, 16), params.q - 1);
        let mut psi_pows = [0u64; RING_DEG];
        let mut cur = 1u64;
        for slot in &mut psi_pows {
            *slot = cur;
            cur = m.mul(cur, params.psi_512);
        }
        let mut zetas = [0u64; RING_DEG];
        let mut zetas_inv = [0u64; RING_DEG];
        for k in 0..RING_DEG {
            let br = (k as u8).reverse_bits() as usize;
            zetas[k] = psi_pows[br];
            zetas_inv[k] = m.inv(zetas[k]).expect("nonzero root of unity");
        }
        let inv_256 = m.inv(RING_DEG as u64).expect("256 invertible mod q");
        Self {
            params,
            m,
            zetas,
            zetas_inv,
            inv_256,
        }
    }

    /// Forward 256-point Cooley-Tukey negacyclic NTT into 256 linear evaluation slots.
    pub fn ntt(&self, p: &Poly) -> NttPoly {
        let mut a = p.0;
        let m = self.m;
        let mut k = 1usize;
        let mut len = 128usize;
        while len >= 1 {
            let mut start = 0usize;
            while start < RING_DEG {
                let zeta = self.zetas[k];
                k += 1;
                for j in start..(start + len) {
                    let t = m.mul(zeta, a[j + len]);
                    a[j + len] = m.sub(a[j], t);
                    a[j] = m.add(a[j], t);
                }
                start += 2 * len;
            }
            len >>= 1;
        }
        NttPoly(a)
    }

    /// Inverse 256-point Gentleman-Sande negacyclic NTT back to standard coefficient basis.
    pub fn inv_ntt(&self, p: &NttPoly) -> Poly {
        let mut a = p.0;
        let m = self.m;
        let mut len = 1usize;
        while len <= 128 {
            let mut k = RING_DEG / (2 * len);
            let mut start = 0usize;
            while start < RING_DEG {
                let zeta_inv = self.zetas_inv[k];
                k += 1;
                for j in start..(start + len) {
                    let u = a[j];
                    let v = a[j + len];
                    a[j] = m.add(u, v);
                    let diff = m.sub(u, v);
                    a[j + len] = m.mul(zeta_inv, diff);
                }
                start += 2 * len;
            }
            len <<= 1;
        }
        for x in &mut a {
            *x = m.mul(*x, self.inv_256);
        }
        Poly(a)
    }

    pub fn ntt_vec(&self, v: &PolyVec) -> NttVec {
        NttVec(v.0.iter().map(|p| self.ntt(p)).collect())
    }

    pub fn inv_ntt_vec(&self, v: &NttVec) -> PolyVec {
        PolyVec(v.0.iter().map(|p| self.inv_ntt(p)).collect())
    }

    pub fn ntt_mat(&self, mat: &PolyMat) -> NttMat {
        NttMat {
            rows: mat.rows,
            cols: mat.cols,
            entries: mat.entries.iter().map(|p| self.ntt(p)).collect(),
        }
    }

    pub fn inv_ntt_mat(&self, mat: &NttMat) -> PolyMat {
        PolyMat {
            rows: mat.rows,
            cols: mat.cols,
            entries: mat.entries.iter().map(|p| self.inv_ntt(p)).collect(),
        }
    }

    #[inline]
    pub fn poly_add(&self, a: &Poly, b: &Poly) -> Poly {
        let mut out = [0u64; RING_DEG];
        for i in 0..RING_DEG {
            out[i] = self.m.add(a.0[i], b.0[i]);
        }
        Poly(out)
    }

    #[inline]
    pub fn poly_sub(&self, a: &Poly, b: &Poly) -> Poly {
        let mut out = [0u64; RING_DEG];
        for i in 0..RING_DEG {
            out[i] = self.m.sub(a.0[i], b.0[i]);
        }
        Poly(out)
    }

    /// Negacyclic monomial shift `X^shift * p(X) mod (X^256 + 1)` for `shift in 0..512`.
    pub fn poly_mul_monomial(&self, p: &Poly, shift: usize) -> Poly {
        let s = shift & 511;
        let rot = s & 255;
        let flip = (s >= 256) as i32;
        let mut out = [0u64; RING_DEG];
        for i in 0..RING_DEG {
            let dst = (i + rot) & 255;
            let wrap = ((i + rot) >= 256) as i32;
            let neg = (flip ^ wrap) != 0;
            out[dst] = if neg { self.m.neg(p.0[i]) } else { p.0[i] };
        }
        Poly(out)
    }

    pub fn vec_mul_monomial(&self, v: &PolyVec, shift: usize) -> PolyVec {
        PolyVec(v.0.iter().map(|p| self.poly_mul_monomial(p, shift)).collect())
    }

    #[inline]
    pub fn ntt_add(&self, a: &NttPoly, b: &NttPoly) -> NttPoly {
        let mut out = [0u64; RING_DEG];
        for i in 0..RING_DEG {
            out[i] = self.m.add(a.0[i], b.0[i]);
        }
        NttPoly(out)
    }

    #[inline]
    pub fn ntt_mul(&self, a: &NttPoly, b: &NttPoly) -> NttPoly {
        let mut out = [0u64; RING_DEG];
        for i in 0..RING_DEG {
            out[i] = self.m.mul(a.0[i], b.0[i]);
        }
        NttPoly(out)
    }

    pub fn vec_add(&self, a: &PolyVec, b: &PolyVec) -> PolyVec {
        assert_eq!(a.0.len(), b.0.len());
        PolyVec(
            a.0.iter()
                .zip(&b.0)
                .map(|(x, y)| self.poly_add(x, y))
                .collect(),
        )
    }

    pub fn vec_sub(&self, a: &PolyVec, b: &PolyVec) -> PolyVec {
        assert_eq!(a.0.len(), b.0.len());
        PolyVec(
            a.0.iter()
                .zip(&b.0)
                .map(|(x, y)| self.poly_sub(x, y))
                .collect(),
        )
    }

    pub fn mat_add(&self, a: &PolyMat, b: &PolyMat) -> PolyMat {
        assert_eq!((a.rows, a.cols), (b.rows, b.cols));
        PolyMat {
            rows: a.rows,
            cols: a.cols,
            entries: a
                .entries
                .iter()
                .zip(&b.entries)
                .map(|(x, y)| self.poly_add(x, y))
                .collect(),
        }
    }

    /// Matrix-vector product `M * v` in the NTT domain (`M` is `rows x cols`, `v` has length `cols`).
    pub fn ntt_mat_vec_mul(&self, mat: &NttMat, v: &NttVec) -> NttVec {
        assert_eq!(mat.cols, v.0.len());
        let mut out = Vec::with_capacity(mat.rows);
        for r in 0..mat.rows {
            let mut acc = [0u64; RING_DEG];
            for c in 0..mat.cols {
                let mp = &mat.entries[r * mat.cols + c].0;
                let vp = &v.0[c].0;
                for s in 0..RING_DEG {
                    let prod = self.m.mul(mp[s], vp[s]);
                    acc[s] = self.m.add(acc[s], prod);
                }
            }
            out.push(NttPoly(acc));
        }
        NttVec(out)
    }

    /// Transpose matrix-vector product `M^T * v` in the NTT domain (`M` is `rows x cols`, `v` has length `rows`).
    pub fn ntt_mat_transpose_vec_mul(&self, mat: &NttMat, v: &NttVec) -> NttVec {
        assert_eq!(mat.rows, v.0.len());
        let mut out = Vec::with_capacity(mat.cols);
        for c in 0..mat.cols {
            let mut acc = [0u64; RING_DEG];
            for r in 0..mat.rows {
                let mp = &mat.entries[r * mat.cols + c].0;
                let vp = &v.0[r].0;
                for s in 0..RING_DEG {
                    let prod = self.m.mul(mp[s], vp[s]);
                    acc[s] = self.m.add(acc[s], prod);
                }
            }
            out.push(NttPoly(acc));
        }
        NttVec(out)
    }

    /// Matrix-matrix product `A * B` in the NTT domain.
    pub fn ntt_mat_mul(&self, a: &NttMat, b: &NttMat) -> NttMat {
        assert_eq!(a.cols, b.rows);
        let mut entries = Vec::with_capacity(a.rows * b.cols);
        for r in 0..a.rows {
            for c in 0..b.cols {
                let mut acc = [0u64; RING_DEG];
                for l in 0..a.cols {
                    let ap = &a.entries[r * a.cols + l].0;
                    let bp = &b.entries[l * b.cols + c].0;
                    for s in 0..RING_DEG {
                        let prod = self.m.mul(ap[s], bp[s]);
                        acc[s] = self.m.add(acc[s], prod);
                    }
                }
                entries.push(NttPoly(acc));
            }
        }
        NttMat {
            rows: a.rows,
            cols: b.cols,
            entries,
        }
    }

    /// Inner product `a^T * b` of two length-`k` vectors in the NTT domain.
    pub fn ntt_vec_dot(&self, a: &NttVec, b: &NttVec) -> NttPoly {
        assert_eq!(a.0.len(), b.0.len());
        let mut acc = [0u64; RING_DEG];
        for (ap, bp) in a.0.iter().zip(&b.0) {
            for s in 0..RING_DEG {
                let prod = self.m.mul(ap.0[s], bp.0[s]);
                acc[s] = self.m.add(acc[s], prod);
            }
        }
        NttPoly(acc)
    }

    /// Rejection-sample a uniform element of `R_q` (directly in NTT or coeff domain) from SHAKE256.
    pub fn sample_uniform_poly(&self, parts: &[&[u8]]) -> Poly {
        let mut h = Shake256::default();
        for p in parts {
            h.update(p);
        }
        let mut reader = h.finalize_xof();
        let mask = (1u64 << self.params.q_bits) - 1;
        let mut out = [0u64; RING_DEG];
        let mut idx = 0usize;
        let mut buf = [0u8; 8 * 64];
        while idx < RING_DEG {
            reader.read(&mut buf);
            for chunk in buf.chunks_exact(8) {
                let cand = u64::from_le_bytes(chunk.try_into().unwrap()) & mask;
                if cand < self.params.q {
                    out[idx] = cand;
                    idx += 1;
                    if idx == RING_DEG {
                        break;
                    }
                }
            }
        }
        Poly(out)
    }

    /// Expand `hat_A = H_A(rho_A) in R_q^{k x k}` directly in NTT form.
    pub fn expand_hat_a(&self, rho_a: &[u8; 32]) -> NttMat {
        let k = self.params.k;
        let mut entries = Vec::with_capacity(k * k);
        for r in 0..k {
            for c in 0..k {
                let coords = [(r as u16).to_le_bytes(), (c as u16).to_le_bytes()];
                let p = self.sample_uniform_poly(&[b"pqtr/c1/H_A", rho_a, &coords[0], &coords[1]]);
                entries.push(NttPoly(p.0));
            }
        }
        NttMat {
            rows: k,
            cols: k,
            entries,
        }
    }

    /// Expand `t_pub = H_t(rho_t) in R_q^k` in coefficient form.
    pub fn expand_t_pub(&self, rho_t: &[u8; 32]) -> PolyVec {
        let k = self.params.k;
        let mut out = Vec::with_capacity(k);
        for r in 0..k {
            let coord = (r as u16).to_le_bytes();
            out.push(self.sample_uniform_poly(&[b"pqtr/c1/H_t", rho_t, &coord]));
        }
        PolyVec(out)
    }

    /// Expand identity matrix `H_2(id) in R_q^{k x k}` directly in NTT form.
    pub fn expand_h2(&self, id: &[u8]) -> NttMat {
        let k = self.params.k;
        let id_len = (id.len() as u64).to_le_bytes();
        let mut entries = Vec::with_capacity(k * k);
        for r in 0..k {
            for c in 0..k {
                let coords = [(r as u16).to_le_bytes(), (c as u16).to_le_bytes()];
                let p = self.sample_uniform_poly(&[
                    b"pqtr/c1/H_2",
                    &id_len,
                    id,
                    &coords[0],
                    &coords[1],
                ]);
                entries.push(NttPoly(p.0));
            }
        }
        NttMat {
            rows: k,
            cols: k,
            entries,
        }
    }

    /// Euclidean norm squared of a list of centered `PolyVec`s as `f64`.
    pub fn norm_sq_vecs(&self, vecs: &[&PolyVec]) -> f64 {
        let mut sum = 0.0f64;
        for v in vecs {
            for p in &v.0 {
                for &c in &p.0 {
                    let x = self.m.to_centered(c) as f64;
                    sum += x * x;
                }
            }
        }
        sum
    }
}
