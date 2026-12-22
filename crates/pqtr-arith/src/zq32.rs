//! `Z_q` for an odd modulus `q < 2^30` in 32-bit lanes: GF(3329) of
//! pqtr-mpc and the `Z_737281` of pqtr-tske. The same forms as
//! [crate::zq62], one size down: Shoup's form for public factors (one high
//! and two low 32-bit multiplications, values kept below `4q < 2^32` inside
//! a transform), and Barrett reduction for products of two variables.
//!
//! Every function here runs the same instructions whatever the values of its
//! field-element arguments; moduli, factors, lengths and sizes are public.
//! The vector kernels of [crate::simd] are used where the CPU has them and
//! give the same values.

use crate::simd::{self, Lanes32};

/// `x - m` if `x >= m`, else `x`, without a branch on `x`.
#[inline(always)]
pub const fn csub(x: u32, m: u32) -> u32 {
    let (diff, borrow) = x.overflowing_sub(m);
    let keep = (borrow as u32).wrapping_neg();
    (x & keep) | (diff & !keep)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Zq32 {
    pub q: u32,
    pub two_q: u32,
    bits: u32,
    /// `floor(2^(2 * bits) / q)`.
    mu: u64,
}

/// A public factor with its Shoup companion `floor(w * 2^32 / q)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
#[repr(C)]
pub struct Factor32 {
    pub w: u32,
    pub shoup: u32,
}

impl Zq32 {
    pub const fn new(q: u32) -> Self {
        assert!(q > 2 && q < (1 << 30) && q & 1 == 1);
        let bits = 32 - q.leading_zeros();
        Self {
            q,
            two_q: 2 * q,
            bits,
            mu: (1u64 << (2 * bits)) / q as u64,
        }
    }

    pub const fn bits(self) -> u32 {
        self.bits
    }

    pub(crate) const fn mu(self) -> u64 {
        self.mu
    }

    /// The Shoup form of a public `w < q`.
    pub const fn factor(self, w: u32) -> Factor32 {
        assert!(w < self.q);
        Factor32 {
            w,
            shoup: (((w as u64) << 32) / self.q as u64) as u32,
        }
    }

    /// `w * y mod q` or that plus `q`, for every `y < 2^32`.
    #[inline(always)]
    pub const fn mul_lazy(self, f: Factor32, y: u32) -> u32 {
        let hi = ((f.shoup as u64 * y as u64) >> 32) as u32;
        f.w.wrapping_mul(y).wrapping_sub(hi.wrapping_mul(self.q))
    }

    #[inline(always)]
    pub const fn mul_fixed(self, f: Factor32, y: u32) -> u32 {
        csub(self.mul_lazy(f, y), self.q)
    }

    #[inline(always)]
    pub const fn add(self, a: u32, b: u32) -> u32 {
        csub(a + b, self.q)
    }

    #[inline(always)]
    pub const fn sub(self, a: u32, b: u32) -> u32 {
        let (diff, borrow) = a.overflowing_sub(b);
        diff.wrapping_add(self.q & (borrow as u32).wrapping_neg())
    }

    /// `x mod q` for `x < q * 2^bits`, by Barrett reduction: with
    /// `s = bits <= 30`, `x >> (s - 2) < 2^(s + 2)` and `mu < 2^(s + 1)`, so
    /// the product is below `2^63`; the estimate is at most two short.
    #[inline(always)]
    pub const fn reduce_wide(self, x: u64) -> u32 {
        let s = self.bits;
        let q_hat = ((x >> (s - 2)) * self.mu) >> (s + 2);
        let r = (x - q_hat * self.q as u64) as u32;
        csub(csub(r, self.q), self.q)
    }

    #[inline(always)]
    pub const fn mul(self, a: u32, b: u32) -> u32 {
        self.reduce_wide(a as u64 * b as u64)
    }

    /// `base^exp mod q` for public `base` and `exp`. Not constant time.
    pub const fn pow_public(self, mut base: u32, mut exp: u64) -> u32 {
        let mut acc = 1 % self.q;
        while exp != 0 {
            if exp & 1 == 1 {
                acc = self.mul(acc, base);
            }
            base = self.mul(base, base);
            exp >>= 1;
        }
        acc
    }

    /// The inverse of a public nonzero `a` modulo a prime `q`. Not constant time.
    pub const fn inv_public(self, a: u32) -> u32 {
        self.pow_public(a, self.q as u64 - 2)
    }

    /// `a[i] = a[i] * b[i] mod q`.
    pub fn mul_lanes(self, a: &mut [u32], b: &[u32]) {
        assert_eq!(a.len(), b.len());
        self.lanes(a, Lanes32::Mul(b));
    }

    /// `acc[i] = acc[i] + b[i] * c[i] mod q`.
    pub fn mul_add_lanes(self, acc: &mut [u32], b: &[u32], c: &[u32]) {
        assert!(acc.len() == b.len() && acc.len() == c.len());
        self.lanes(acc, Lanes32::MulAdd(b, c));
    }

    /// One Horner step at many public points: `acc[i] = acc[i] * x_i + c mod q`.
    /// Starting from zeros and feeding the coefficients highest first
    /// evaluates one polynomial at every point.
    pub fn horner_step(self, acc: &mut [u32], points: &[Factor32], c: u32) {
        assert_eq!(acc.len(), points.len());
        self.lanes(acc, Lanes32::Horner(points, c));
    }

    /// `acc[i] += f * v[i]` with every `acc[i]` kept below `2q`; finish with
    /// [Self::finish_lazy].
    pub fn mul_add_lazy(self, acc: &mut [u32], f: Factor32, v: &[u32]) {
        assert_eq!(acc.len(), v.len());
        self.lanes(acc, Lanes32::MulAddLazy(f, v));
    }

    /// `[0, 2q)` to `[0, q)`, in place.
    pub fn finish_lazy(self, acc: &mut [u32]) {
        for a in acc {
            *a = csub(*a, self.q);
        }
    }

    fn lanes(self, a: &mut [u32], op: Lanes32) {
        if !simd::zq32_lanes(self, a, op) {
            self.lanes_portable(a, op);
        }
    }

    pub(crate) fn lanes_portable(self, a: &mut [u32], op: Lanes32) {
        match op {
            Lanes32::Mul(b) => {
                for (x, &y) in a.iter_mut().zip(b) {
                    *x = self.mul(*x, y);
                }
            }
            Lanes32::MulAdd(b, c) => {
                for ((x, &y), &z) in a.iter_mut().zip(b).zip(c) {
                    *x = self.add(*x, self.mul(y, z));
                }
            }
            Lanes32::Horner(points, c) => {
                for (x, &f) in a.iter_mut().zip(points) {
                    *x = self.add(self.mul_fixed(f, *x), c);
                }
            }
            Lanes32::MulAddLazy(f, v) => {
                for (x, &y) in a.iter_mut().zip(v) {
                    *x = csub(*x + self.mul_lazy(f, y), self.two_q);
                }
            }
        }
    }

    /// `1, x, x^2, ...` for a public `x`, each with its Shoup companion.
    pub fn powers(self, x: u32, count: usize) -> Vec<Factor32> {
        let mut out = Vec::with_capacity(count);
        let mut cur = 1 % self.q;
        for _ in 0..count {
            out.push(self.factor(cur));
            cur = self.mul(cur, x);
        }
        out
    }

    /// `sum_i factors[i] * values[i] mod q` for public factors and any
    /// values below `2^32`.
    pub fn dot_fixed(self, factors: &[Factor32], values: &[u32]) -> u32 {
        assert_eq!(factors.len(), values.len());
        simd::zq32_dot_fixed(self, factors, values)
            .unwrap_or_else(|| self.dot_fixed_portable(factors, values))
    }

    pub fn dot_fixed_portable(self, factors: &[Factor32], values: &[u32]) -> u32 {
        let mut total = 0u32;
        for (&f, &v) in factors.iter().zip(values) {
            total = self.add(total, self.mul_fixed(f, v));
        }
        total
    }
}

/// Split each table into factors and Shoup companions.
fn split_table(zq: Zq32, values: impl Iterator<Item = u32>) -> (Vec<u32>, Vec<u32>) {
    values
        .map(|w| {
            let f = zq.factor(w);
            (f.w, f.shoup)
        })
        .unzip()
}

/// A negacyclic transform of `Z_q[X]/(X^d + 1)` with `layers` layers of
/// butterflies: complete (`layers = log2 d`, evaluation at the odd powers
/// of a primitive `2d`-th root, as in pqtr-tske) or stopped early (as ML-KEM
/// stops at degree-one factors, `d = 256`, `layers = 7`, root 17).
///
/// The factor of block `k` (counted over all layers, from 1) is
/// `root^bitrev(k)` with `bitrev` over `layers` bits, for a root of order
/// exactly `2^(layers + 1)`. Outputs are in bit-reversed order.
///
/// The shape and the tables are fixed by [Ntt32::new]; they are read through
/// [Ntt32::d], [Ntt32::layers] and [Ntt32::zq] and cannot be changed
/// afterwards:
///
/// ```
/// let ntt = pqtr_arith::zq32::Ntt32::new(3329, 256, 7, 17);
/// assert_eq!((ntt.d(), ntt.layers(), ntt.zq().q), (256, 7, 3329));
/// ```
/// ```compile_fail
/// let mut ntt = pqtr_arith::zq32::Ntt32::new(3329, 256, 7, 17);
/// ntt.layers = 8;
/// ```
/// ```compile_fail
/// let mut ntt = pqtr_arith::zq32::Ntt32::new(3329, 256, 7, 17);
/// ntt.d = 96;
/// ```
#[derive(Clone, Debug)]
pub struct Ntt32 {
    zq: Zq32,
    d: usize,
    layers: u32,
    zw: Vec<u32>,
    zs: Vec<u32>,
    zw_inv: Vec<u32>,
    zs_inv: Vec<u32>,
    /// `2^-layers`.
    scale: Factor32,
}

impl Ntt32 {
    pub fn new(q: u32, d: usize, layers: u32, root: u32) -> Self {
        let zq = Zq32::new(q);
        assert!(d.is_power_of_two() && layers >= 1 && 1usize << layers <= d);
        assert!(
            zq.pow_public(root, 1 << layers) == q - 1,
            "root has order 2^(layers + 1)"
        );
        let count = 1usize << layers;
        let pows: Vec<u32> = (0..count as u64).map(|e| zq.pow_public(root, e)).collect();
        let at = |k: usize| pows[k.reverse_bits() >> (usize::BITS - layers)];
        let (zw, zs) = split_table(zq, (0..count).map(at));
        let (zw_inv, zs_inv) = split_table(zq, (0..count).map(|k| zq.inv_public(at(k))));
        Self {
            zq,
            d,
            layers,
            zw,
            zs,
            zw_inv,
            zs_inv,
            scale: zq.factor(zq.inv_public(count as u32 % q)),
        }
    }

    pub fn zq(&self) -> Zq32 {
        self.zq
    }

    /// The degree: the length of every slice the transform takes.
    pub fn d(&self) -> usize {
        self.d
    }

    /// The number of layers of butterflies.
    pub fn layers(&self) -> u32 {
        self.layers
    }

    #[inline(always)]
    fn zeta(&self, k: usize) -> Factor32 {
        Factor32 {
            w: self.zw[k],
            shoup: self.zs[k],
        }
    }

    #[inline(always)]
    fn zeta_inv(&self, k: usize) -> Factor32 {
        Factor32 {
            w: self.zw_inv[k],
            shoup: self.zs_inv[k],
        }
    }

    /// Coefficients in `[0, q)` to transform values in `[0, q)`, in place.
    pub fn forward(&self, a: &mut [u32]) {
        assert_eq!(a.len(), self.d);
        if !simd::ntt32_forward(self.zq, self.layers, &self.zw, &self.zs, a) {
            self.forward_portable(a);
        }
    }

    pub fn forward_portable(&self, a: &mut [u32]) {
        assert_eq!(a.len(), self.d);
        let zq = self.zq;
        let last = self.d >> self.layers;
        let (mut k, mut len) = (1usize, self.d / 2);
        while len >= last {
            for block in a.chunks_exact_mut(2 * len) {
                let zeta = self.zeta(k);
                k += 1;
                let (lo, hi) = block.split_at_mut(len);
                for (x, y) in lo.iter_mut().zip(hi) {
                    // x, y < 4q on entry and on exit.
                    let u = csub(*x, zq.two_q);
                    let t = zq.mul_lazy(zeta, *y);
                    *x = u + t;
                    *y = u + zq.two_q - t;
                }
            }
            len >>= 1;
        }
        for x in a {
            *x = csub(csub(*x, zq.two_q), zq.q);
        }
    }

    /// The inverse of [Self::forward].
    pub fn inverse(&self, a: &mut [u32]) {
        assert_eq!(a.len(), self.d);
        if !simd::ntt32_inverse(
            self.zq,
            self.layers,
            &self.zw_inv,
            &self.zs_inv,
            self.scale,
            a,
        ) {
            self.inverse_portable(a);
        }
    }

    pub fn inverse_portable(&self, a: &mut [u32]) {
        assert_eq!(a.len(), self.d);
        let zq = self.zq;
        let mut len = self.d >> self.layers;
        while len < self.d {
            let mut k = self.d / (2 * len);
            for block in a.chunks_exact_mut(2 * len) {
                let zeta = self.zeta_inv(k);
                k += 1;
                let (lo, hi) = block.split_at_mut(len);
                for (x, y) in lo.iter_mut().zip(hi) {
                    // x, y < 2q on entry and on exit.
                    let (u, v) = (*x, *y);
                    *x = csub(u + v, zq.two_q);
                    *y = zq.mul_lazy(zeta, u + zq.two_q - v);
                }
            }
            len <<= 1;
        }
        for x in a {
            *x = zq.mul_fixed(self.scale, *x);
        }
    }
}

/// Evaluation of a polynomial at all powers of a root of unity `omega` of
/// order `n`, a power of two: `out[i] = p(omega^i)`. The radix-2 transform
/// of [crate::zq62::Fft62], in 32-bit lanes.
///
/// The size and the tables are fixed by [Fft32::new]; they are read through
/// [Fft32::n] and [Fft32::zq] and cannot be changed afterwards:
///
/// ```
/// let fft = pqtr_arith::zq32::Fft32::new(3329, 16, 630);
/// assert_eq!((fft.n(), fft.zq().q), (16, 3329));
/// ```
/// ```compile_fail
/// let mut fft = pqtr_arith::zq32::Fft32::new(3329, 16, 630);
/// fft.n = 12;
/// ```
#[derive(Clone, Debug)]
pub struct Fft32 {
    zq: Zq32,
    n: usize,
    /// `omega^(j * n / (2 len))` at `len + j`, split as in [Ntt32].
    lw: Vec<u32>,
    ls: Vec<u32>,
}

impl Fft32 {
    pub fn new(q: u32, n: usize, omega: u32) -> Self {
        let zq = Zq32::new(q);
        assert!(n.is_power_of_two() && n >= 2);
        assert!(
            zq.pow_public(omega, n as u64 / 2) == q - 1,
            "omega is a primitive n-th root"
        );
        let mut layers = vec![0u32; n];
        let mut len = 1;
        while len < n {
            for j in 0..len {
                layers[len + j] = zq.pow_public(omega, (j * (n / (2 * len))) as u64);
            }
            len <<= 1;
        }
        let (lw, ls) = split_table(zq, layers.into_iter());
        Self { zq, n, lw, ls }
    }

    pub fn zq(&self) -> Zq32 {
        self.zq
    }

    /// The size of the domain: the length of every slice [Self::evaluate] takes.
    pub fn n(&self) -> usize {
        self.n
    }

    /// Coefficients in `[0, q)` (lowest first, `n` of them) to the values at
    /// `1, omega, ..., omega^(n - 1)` in `[0, q)`, in place.
    pub fn evaluate(&self, a: &mut [u32]) {
        assert_eq!(a.len(), self.n);
        bit_reverse(a);
        if !simd::fft32_layers(self.zq, &self.lw, &self.ls, a) {
            self.layers_portable(a);
        }
    }

    pub fn evaluate_portable(&self, a: &mut [u32]) {
        assert_eq!(a.len(), self.n);
        bit_reverse(a);
        self.layers_portable(a);
    }

    fn layers_portable(&self, a: &mut [u32]) {
        let zq = self.zq;
        let mut len = 1usize;
        while len < self.n {
            for block in a.chunks_exact_mut(2 * len) {
                let (lo, hi) = block.split_at_mut(len);
                for (j, (x, y)) in lo.iter_mut().zip(hi).enumerate() {
                    let w = Factor32 {
                        w: self.lw[len + j],
                        shoup: self.ls[len + j],
                    };
                    let u = csub(*x, zq.two_q);
                    let t = zq.mul_lazy(w, *y);
                    *x = u + t;
                    *y = u + zq.two_q - t;
                }
            }
            len <<= 1;
        }
        for x in a {
            *x = csub(csub(*x, zq.two_q), zq.q);
        }
    }
}

pub(crate) fn bit_reverse<T>(a: &mut [T]) {
    let n = a.len();
    let shift = usize::BITS - n.trailing_zeros();
    for i in 0..n {
        let j = i.reverse_bits() >> shift;
        if i < j {
            a.swap(i, j);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rng(seed: u64) -> impl FnMut() -> u64 {
        let mut s = seed;
        move || {
            s = s.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = s;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }
    }

    /// GF(3329), the TSKE modulus, and a 30-bit prime with 2^13 | q - 1.
    const MODULI: [u32; 3] = [3329, 737_281, 1_073_692_673];

    fn root(q: u32, order: u64) -> u32 {
        let zq = Zq32::new(q);
        (2u32..)
            .map(|g| zq.pow_public(g, (q as u64 - 1) / order))
            .find(|&w| zq.pow_public(w, order / 2) == q - 1)
            .unwrap()
    }

    fn values(next: &mut impl FnMut() -> u64, q: u32, len: usize) -> Vec<u32> {
        (0..len)
            .map(|i| match i % 7 {
                0 => q - 1,
                1 => 0,
                _ => (next() % q as u64) as u32,
            })
            .collect()
    }

    #[test]
    fn arithmetic_matches_u64() {
        for q in MODULI {
            let zq = Zq32::new(q);
            let mut next = rng(q as u64);
            for i in 0..50_000 {
                let (a, b) = if i < 16 {
                    ([0, 1, q - 2, q - 1][i / 4], [0, 1, q - 2, q - 1][i % 4])
                } else {
                    ((next() % q as u64) as u32, (next() % q as u64) as u32)
                };
                let want = (a as u64 * b as u64 % q as u64) as u32;
                assert_eq!(zq.mul(a, b), want);
                let f = zq.factor(a);
                assert_eq!(zq.mul_fixed(f, b), want);
                let y = next() as u32;
                let lazy = zq.mul_lazy(f, y);
                let want_y = (a as u64 * y as u64 % q as u64) as u32;
                assert!(lazy == want_y || lazy == want_y + q);
                assert_eq!(zq.add(a, b), ((a as u64 + b as u64) % q as u64) as u32);
                assert_eq!(
                    zq.sub(a, b),
                    ((a as u64 + q as u64 - b as u64) % q as u64) as u32
                );
                let wide = next() % ((q as u64) << zq.bits());
                assert_eq!(zq.reduce_wide(wide), (wide % q as u64) as u32);
            }
        }
    }

    #[test]
    fn transforms_match_schoolbook() {
        // (q, d, layers): complete transforms, ML-KEM's seven layers, and
        // transforms that stop at blocks of four and of eight, where a
        // vector kernel's last layer uses the end of the factor tables.
        for (q, d, layers) in [
            (737_281u32, 256usize, 8u32),
            (3329, 256, 7),
            (1_073_692_673, 64, 6),
            (737_281, 16, 4),
            (3329, 16, 3),
            (3329, 64, 4),
            (737_281, 16, 2),
            (737_281, 256, 6),
            (1_073_692_673, 32, 3),
            (3329, 64, 3),
            (737_281, 128, 1),
        ] {
            let zq = Zq32::new(q);
            let r = root(q, 1 << (layers + 1));
            let ntt = Ntt32::new(q, d, layers, r);
            let mut next = rng(d as u64 ^ q as u64);
            let a = values(&mut next, q, d);
            let mut a_hat = a.clone();
            ntt.forward_portable(&mut a_hat);
            // Block i of the output is a mod (X^m - r^(2 bitrev(i) + 1)), m = d / 2^layers.
            let m = d >> layers;
            for i in 0..1usize << layers {
                let e = 2 * (i.reverse_bits() >> (usize::BITS - layers)) as u64 + 1;
                let z = zq.pow_public(r, e);
                // Reduce a mod X^m - z: coefficient c of X^(m t + j) adds c z^t to j.
                let mut want = vec![0u32; m];
                for (n, &c) in a.iter().enumerate() {
                    let zt = zq.pow_public(z, (n / m) as u64);
                    want[n % m] = zq.add(want[n % m], zq.mul(c, zt));
                }
                assert_eq!(
                    &a_hat[i * m..(i + 1) * m],
                    &want[..],
                    "q {q} d {d} block {i}"
                );
            }
            let mut back = a_hat.clone();
            ntt.inverse_portable(&mut back);
            assert_eq!(back, a);
            // The dispatched versions give the same values.
            let mut fast = a.clone();
            ntt.forward(&mut fast);
            assert_eq!(fast, a_hat);
            ntt.inverse(&mut fast);
            assert_eq!(fast, a);
        }
    }

    /// A size that is not a power of two never reaches a vector kernel. No
    /// caller can make one, the shape being private; this module still can.
    /// When the shape was in public fields and the kernels' wrappers took
    /// any length, these transforms wrote past the end of their slice, on
    /// AVX2 and on NEON.
    #[test]
    fn a_changed_shape_gets_the_portable_code() {
        let q = 737_281;
        let mut ntt = Ntt32::new(q, 64, 6, root(q, 128));
        let mut fft = Fft32::new(q, 32, root(q, 32));
        (ntt.d, ntt.layers) = (48, 4);
        fft.n = 24;
        let mut next = rng(48);
        let a = values(&mut next, q, 48);
        let (mut fast, mut slow) = (a.clone(), a.clone());
        ntt.forward(&mut fast);
        ntt.forward_portable(&mut slow);
        assert_eq!(fast, slow);
        ntt.inverse(&mut fast);
        ntt.inverse_portable(&mut slow);
        assert_eq!(fast, slow);
        let (mut fast, mut slow) = (a[..24].to_vec(), a[..24].to_vec());
        fft.evaluate(&mut fast);
        fft.evaluate_portable(&mut slow);
        assert_eq!(fast, slow);
    }

    #[test]
    fn evaluation_matches_horner() {
        for q in MODULI {
            for n in [2usize, 4, 8, 16, 32, 256, 512] {
                if !((q - 1) as usize).is_multiple_of(n) {
                    continue;
                }
                let zq = Zq32::new(q);
                let omega = root(q, n as u64);
                let fft = Fft32::new(q, n, omega);
                let mut next = rng(n as u64);
                let coeffs = values(&mut next, q, n);
                let mut vals = coeffs.clone();
                fft.evaluate_portable(&mut vals);
                let mut x = 1u32;
                for &v in &vals {
                    let want = coeffs
                        .iter()
                        .rev()
                        .fold(0u32, |acc, &c| zq.add(zq.mul(acc, x), c));
                    assert_eq!(v, want, "q {q} n {n}");
                    x = zq.mul(x, omega);
                }
                let mut fast = coeffs.clone();
                fft.evaluate(&mut fast);
                assert_eq!(fast, vals);
            }
        }
    }

    #[test]
    fn lane_operations_match_portable() {
        for q in MODULI {
            let zq = Zq32::new(q);
            let mut next = rng(7 + q as u64);
            for len in [0usize, 1, 3, 4, 7, 8, 9, 15, 16, 17, 100, 1000] {
                let a = values(&mut next, q, len);
                let b = values(&mut next, q, len);
                let c = values(&mut next, q, len);
                let pts: Vec<Factor32> = values(&mut next, q, len)
                    .into_iter()
                    .map(|w| zq.factor(w))
                    .collect();
                let k = (next() % q as u64) as u32;
                let f = zq.factor((next() % q as u64) as u32);
                let lazy: Vec<u32> = a.iter().map(|&x| x + (x & 1) * q).collect();
                let ops = [
                    Lanes32::Mul(&b),
                    Lanes32::MulAdd(&b, &c),
                    Lanes32::Horner(&pts, k),
                    Lanes32::MulAddLazy(f, &b),
                ];
                for op in ops {
                    let start = if matches!(op, Lanes32::MulAddLazy(..)) {
                        &lazy
                    } else {
                        &a
                    };
                    let mut want = start.clone();
                    zq.lanes_portable(&mut want, op);
                    let mut got = start.clone();
                    zq.lanes(&mut got, op);
                    assert_eq!(got, want, "q {q} len {len} {op:?}");
                }
                // The portable operations themselves, against u64 arithmetic.
                let mut m = a.clone();
                zq.mul_lanes(&mut m, &b);
                let mut h = a.clone();
                zq.horner_step(&mut h, &pts, k);
                for i in 0..len {
                    let (x, y) = (a[i] as u64, b[i] as u64);
                    assert_eq!(m[i] as u64, x * y % q as u64);
                    assert_eq!(h[i] as u64, (x * pts[i].w as u64 + k as u64) % q as u64);
                }
                let fs: Vec<Factor32> = b.iter().map(|&w| zq.factor(w)).collect();
                let want = a
                    .iter()
                    .zip(&b)
                    .fold(0u64, |s, (&x, &y)| (s + x as u64 * y as u64) % q as u64);
                assert_eq!(zq.dot_fixed(&fs, &a) as u64, want);
                assert_eq!(zq.dot_fixed_portable(&fs, &a) as u64, want);
            }
        }
    }
}
