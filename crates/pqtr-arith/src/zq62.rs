//! `Z_q` for an odd modulus `q < 2^62`, with multiplication by a fixed public
//! factor in Shoup's form and lazily reduced transforms (Harvey, "Faster
//! arithmetic for number-theoretic transforms", 2014).
//!
//! A public factor `w < q` is stored with `w' = floor(w * 2^64 / q)`. Then for
//! every `y < 2^64`, `w * y - floor(w' * y / 2^64) * q` (computed mod `2^64`)
//! equals `w * y mod q` or that plus `q`: one high and two low multiplications
//! and no division. `4q < 2^64` leaves room to skip the corrections inside a
//! transform: butterflies keep their values below `4q` (forward) or `2q`
//! (inverse) and one pass at the end brings them to `[0, q)`.
//!
//! Every function here runs the same instructions whatever the values of its
//! field-element arguments. Moduli, factors, lengths and transform sizes are
//! public. The vector kernels of [crate::simd] are used where the CPU has
//! them and give the same values.

use crate::simd;

/// `x - m` if `x >= m`, else `x`, without a branch on `x`.
#[inline(always)]
pub const fn csub(x: u64, m: u64) -> u64 {
    let (diff, borrow) = x.overflowing_sub(m);
    let keep = (borrow as u64).wrapping_neg();
    (x & keep) | (diff & !keep)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Zq62 {
    pub q: u64,
    pub two_q: u64,
    bits: u32,
    /// `floor(2^(2 * bits) / q)`.
    mu: u128,
}

/// A public factor with its Shoup companion.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
#[repr(C)]
pub struct Factor {
    pub w: u64,
    pub shoup: u64,
}

impl Zq62 {
    pub const fn new(q: u64) -> Self {
        assert!(q > 2 && q < (1u64 << 62) && q & 1 == 1);
        let bits = 64 - q.leading_zeros();
        Self {
            q,
            two_q: 2 * q,
            bits,
            mu: (1u128 << (2 * bits)) / q as u128,
        }
    }

    /// Bit length of `q`.
    pub const fn bits(self) -> u32 {
        self.bits
    }

    /// The Shoup form of a public `w < q`. Not constant time in `w`.
    pub const fn factor(self, w: u64) -> Factor {
        assert!(w < self.q);
        Factor {
            w,
            shoup: (((w as u128) << 64) / self.q as u128) as u64,
        }
    }

    /// `w * y mod q`, or that plus `q`: in `[0, 2q)` for every `y`.
    #[inline(always)]
    pub const fn mul_lazy(self, f: Factor, y: u64) -> u64 {
        let hi = ((f.shoup as u128 * y as u128) >> 64) as u64;
        f.w.wrapping_mul(y).wrapping_sub(hi.wrapping_mul(self.q))
    }

    /// `w * y mod q` in `[0, q)`.
    #[inline(always)]
    pub const fn mul_fixed(self, f: Factor, y: u64) -> u64 {
        csub(self.mul_lazy(f, y), self.q)
    }

    #[inline(always)]
    pub const fn add(self, a: u64, b: u64) -> u64 {
        csub(a + b, self.q)
    }

    #[inline(always)]
    pub const fn sub(self, a: u64, b: u64) -> u64 {
        let (diff, borrow) = a.overflowing_sub(b);
        diff.wrapping_add(self.q & (borrow as u64).wrapping_neg())
    }

    /// `x mod q` for `x < q * 2^bits` (which covers every product of two
    /// reduced elements and every sum of up to `2^bits` of them), by Barrett
    /// reduction. With `s = bits`: `x >> (s - 2) < 2^(s + 2)` and
    /// `mu < 2^(s + 1)`, so the product is below `2^127`; the quotient
    /// estimate is at most two short, and two conditional subtractions finish.
    #[inline(always)]
    pub const fn reduce_wide(self, x: u128) -> u64 {
        let s = self.bits;
        let q_hat = ((x >> (s - 2)) * self.mu) >> (s + 2);
        let r = (x - q_hat * self.q as u128) as u64;
        csub(csub(r, self.q), self.q)
    }

    /// `a * b mod q` for reduced `a`, `b`.
    #[inline(always)]
    pub const fn mul(self, a: u64, b: u64) -> u64 {
        self.reduce_wide(a as u128 * b as u128)
    }

    /// `base^exp mod q` for public `base` and `exp`. Not constant time.
    pub const fn pow_public(self, mut base: u64, mut exp: u64) -> u64 {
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
    pub const fn inv_public(self, a: u64) -> u64 {
        self.pow_public(a, self.q - 2)
    }

    /// `[0, 4q)` to `[0, q)`.
    #[inline(always)]
    const fn normalize4(self, x: u64) -> u64 {
        csub(csub(x, self.two_q), self.q)
    }

    /// `acc[i] += f * v[i]` with every `acc[i]` kept in `[0, 2q)`: one step
    /// of evaluating many polynomials at one public point, coefficient by
    /// coefficient. Start from zeros and finish with [Self::finish_lazy].
    pub fn mul_add_lazy(self, acc: &mut [u64], f: Factor, v: &[u64]) {
        assert_eq!(acc.len(), v.len());
        if simd::zq62_mul_add_lazy(self, acc, (f.w, f.shoup), v) {
            return;
        }
        for (a, &x) in acc.iter_mut().zip(v) {
            *a = csub(*a + self.mul_lazy(f, x), self.two_q);
        }
    }

    /// `[0, 2q)` to `[0, q)`, in place.
    pub fn finish_lazy(self, acc: &mut [u64]) {
        for a in acc {
            *a = csub(*a, self.q);
        }
    }

    /// `1, x, x^2, ...` for a public `x`, each with its Shoup companion.
    pub fn powers(self, x: u64, count: usize) -> Vec<Factor> {
        let mut out = Vec::with_capacity(count);
        let mut cur = 1 % self.q;
        for _ in 0..count {
            out.push(self.factor(cur));
            cur = self.mul(cur, x);
        }
        out
    }

    /// `sum_i factors[i] * values[i] mod q`: a polynomial evaluated at a
    /// public point whose powers are `factors`, or any public combination of
    /// secret values. The values may be anything below `2^64`.
    pub fn dot_fixed(self, factors: &[Factor], values: &[u64]) -> u64 {
        assert_eq!(factors.len(), values.len());
        simd::zq62_dot_fixed(self, factors, values)
            .unwrap_or_else(|| self.dot_fixed_portable(factors, values))
    }

    pub fn dot_fixed_portable(self, factors: &[Factor], values: &[u64]) -> u64 {
        assert_eq!(factors.len(), values.len());
        let mut total = 0u64;
        // Each term is below 2q < 2^63, so two fit in a u64 before folding.
        for (fs, vs) in factors.chunks(2).zip(values.chunks(2)) {
            let mut part = 0u64;
            for (&f, &v) in fs.iter().zip(vs) {
                part += self.mul_lazy(f, v);
            }
            total = csub(total + self.normalize4(part), self.q);
        }
        total
    }
}

/// The negacyclic transform of `Z_q[X]/(X^d + 1)` for a power of two `d`:
/// evaluation at the odd powers of a primitive `2d`-th root `psi`, in
/// bit-reversed order. Tables follow the usual layout `zetas[k] =
/// psi^bitrev(k)`.
///
/// The size and the tables are fixed by [Ntt62::new]; they are read through
/// [Ntt62::d] and [Ntt62::zq] and cannot be changed afterwards:
///
/// ```
/// let ntt = pqtr_arith::zq62::Ntt62::new(97, 16, 19);
/// assert_eq!((ntt.d(), ntt.zq().q), (16, 97));
/// ```
/// ```compile_fail
/// let mut ntt = pqtr_arith::zq62::Ntt62::new(97, 16, 19);
/// ntt.d = 12;
/// ```
#[derive(Clone, Debug)]
pub struct Ntt62 {
    zq: Zq62,
    d: usize,
    /// `zetas[k]` split into factors and Shoup companions, for vector loads.
    zw: Vec<u64>,
    zs: Vec<u64>,
    zw_inv: Vec<u64>,
    zs_inv: Vec<u64>,
    inv_d: Factor,
}

fn split(table: Vec<Factor>) -> (Vec<u64>, Vec<u64>) {
    table.into_iter().map(|f| (f.w, f.shoup)).unzip()
}

impl Ntt62 {
    /// `psi` must have order exactly `2d` modulo the prime `q`.
    pub fn new(q: u64, d: usize, psi: u64) -> Self {
        let zq = Zq62::new(q);
        assert!(d.is_power_of_two() && d >= 2);
        assert!(
            zq.pow_public(psi, d as u64) == q - 1,
            "psi is a primitive 2d-th root"
        );
        let log_d = d.trailing_zeros();
        let mut pows = Vec::with_capacity(d);
        let mut cur = 1u64;
        for _ in 0..d {
            pows.push(cur);
            cur = zq.mul(cur, psi);
        }
        let at = |k: usize| pows[k.reverse_bits() >> (usize::BITS - log_d)];
        let (zw, zs) = split((0..d).map(|k| zq.factor(at(k))).collect());
        let (zw_inv, zs_inv) = split((0..d).map(|k| zq.factor(zq.inv_public(at(k)))).collect());
        Self {
            zq,
            d,
            zw,
            zs,
            zw_inv,
            zs_inv,
            inv_d: zq.factor(zq.inv_public(d as u64 % q)),
        }
    }

    pub fn zq(&self) -> Zq62 {
        self.zq
    }

    /// The degree: the length of every slice the transform takes.
    pub fn d(&self) -> usize {
        self.d
    }

    /// Coefficients in `[0, q)` to evaluations in `[0, q)`, in place.
    pub fn forward(&self, a: &mut [u64]) {
        assert_eq!(a.len(), self.d);
        if !simd::ntt62_forward(self.zq, &self.zw, &self.zs, a) {
            self.forward_portable(a);
        }
    }

    pub fn forward_portable(&self, a: &mut [u64]) {
        assert_eq!(a.len(), self.d);
        let zq = self.zq;
        let (mut k, mut len) = (1usize, self.d / 2);
        while len >= 1 {
            for block in a.chunks_exact_mut(2 * len) {
                let zeta = Factor {
                    w: self.zw[k],
                    shoup: self.zs[k],
                };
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
            *x = zq.normalize4(*x);
        }
    }

    /// The inverse of [Self::forward].
    pub fn inverse(&self, a: &mut [u64]) {
        assert_eq!(a.len(), self.d);
        let inv_d = (self.inv_d.w, self.inv_d.shoup);
        if !simd::ntt62_inverse(self.zq, &self.zw_inv, &self.zs_inv, inv_d, a) {
            self.inverse_portable(a);
        }
    }

    pub fn inverse_portable(&self, a: &mut [u64]) {
        assert_eq!(a.len(), self.d);
        let zq = self.zq;
        let mut len = 1usize;
        while len < self.d {
            let mut k = self.d / (2 * len);
            for block in a.chunks_exact_mut(2 * len) {
                let zeta = Factor {
                    w: self.zw_inv[k],
                    shoup: self.zs_inv[k],
                };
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
            *x = zq.mul_fixed(self.inv_d, *x);
        }
    }
}

/// Evaluation of a polynomial at all powers of a root of unity `omega` of
/// order `n`, a power of two: `out[i] = p(omega^i)`.
///
/// The size and the tables are fixed by [Fft62::new]; they are read through
/// [Fft62::n] and [Fft62::zq] and cannot be changed afterwards:
///
/// ```
/// let fft = pqtr_arith::zq62::Fft62::new(97, 16, 8);
/// assert_eq!((fft.n(), fft.zq().q), (16, 97));
/// ```
/// ```compile_fail
/// let mut fft = pqtr_arith::zq62::Fft62::new(97, 16, 8);
/// fft.n = 12;
/// ```
#[derive(Clone, Debug)]
pub struct Fft62 {
    zq: Zq62,
    n: usize,
    /// `omega^(j * n / (2 len))` at `len + j` for each power of two
    /// `len < n` and `j < len`, split into factors and Shoup companions.
    lw: Vec<u64>,
    ls: Vec<u64>,
}

impl Fft62 {
    /// `omega` must have order exactly `n` modulo the prime `q`.
    pub fn new(q: u64, n: usize, omega: u64) -> Self {
        let zq = Zq62::new(q);
        assert!(n.is_power_of_two() && n >= 2);
        assert!(
            zq.pow_public(omega, n as u64 / 2) == q - 1,
            "omega is a primitive n-th root"
        );
        let mut pows = Vec::with_capacity(n / 2);
        let mut cur = 1u64;
        for _ in 0..n / 2 {
            pows.push(cur);
            cur = zq.mul(cur, omega);
        }
        let mut layers = vec![Factor::default(); n];
        let mut len = 1;
        while len < n {
            for j in 0..len {
                layers[len + j] = zq.factor(pows[j * (n / (2 * len))]);
            }
            len <<= 1;
        }
        let (lw, ls) = split(layers);
        Self { zq, n, lw, ls }
    }

    pub fn zq(&self) -> Zq62 {
        self.zq
    }

    /// The size of the domain: the length of every slice [Self::evaluate] takes.
    pub fn n(&self) -> usize {
        self.n
    }

    /// Coefficients in `[0, q)` (lowest first, `n` of them) to the values at
    /// `1, omega, ..., omega^(n - 1)` in `[0, q)`, in place.
    pub fn evaluate(&self, a: &mut [u64]) {
        assert_eq!(a.len(), self.n);
        crate::zq32::bit_reverse(a);
        if !simd::fft62_layers(self.zq, &self.lw, &self.ls, a) {
            self.layers_portable(a);
        }
    }

    pub fn evaluate_portable(&self, a: &mut [u64]) {
        assert_eq!(a.len(), self.n);
        crate::zq32::bit_reverse(a);
        self.layers_portable(a);
    }

    fn layers_portable(&self, a: &mut [u64]) {
        let zq = self.zq;
        let mut len = 1usize;
        while len < self.n {
            let (tw, ts) = (&self.lw[len..2 * len], &self.ls[len..2 * len]);
            for block in a.chunks_exact_mut(2 * len) {
                let (lo, hi) = block.split_at_mut(len);
                for (((x, y), &w), &shoup) in lo.iter_mut().zip(hi).zip(tw).zip(ts) {
                    let w = Factor { w, shoup };
                    let u = csub(*x, zq.two_q);
                    let t = zq.mul_lazy(w, *y);
                    *x = u + t;
                    *y = u + zq.two_q - t;
                }
            }
            len <<= 1;
        }
        for x in a {
            *x = zq.normalize4(*x);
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

    fn is_prime(q: u64) -> bool {
        // Miller-Rabin with the first twelve primes is exact below 2^64.
        let zq = Zq62::new(q);
        let (mut d, mut r) = (q - 1, 0);
        while d % 2 == 0 {
            d /= 2;
            r += 1;
        }
        'witness: for a in [2u64, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37] {
            let mut x = zq.pow_public(a % q, d);
            if x == 1 || x == q - 1 {
                continue;
            }
            for _ in 1..r {
                x = zq.mul(x, x);
                if x == q - 1 {
                    continue 'witness;
                }
            }
            return false;
        }
        true
    }

    /// Primes `q = 1 mod 2^13` just below `2^bits`, and a primitive root of unity of order `n`.
    fn prime_below(bits: u32) -> u64 {
        let mut q = (1u64 << bits) - (1 << 13) + 1;
        while !is_prime(q) {
            q -= 1 << 13;
        }
        q
    }

    fn root(q: u64, order: u64) -> u64 {
        let zq = Zq62::new(q);
        (2u64..)
            .map(|g| zq.pow_public(g, (q - 1) / order))
            .find(|&w| zq.pow_public(w, order / 2) == q - 1)
            .unwrap()
    }

    #[test]
    fn arithmetic_matches_u128() {
        for bits in [51u32, 55, 61, 62] {
            let q = prime_below(bits);
            let zq = Zq62::new(q);
            let mut next = rng(bits as u64);
            let edge = [0, 1, 2, q - 2, q - 1, q / 2, q / 2 + 1];
            for i in 0..20_000 {
                let (a, b) = if i < 49 {
                    (edge[i / 7], edge[i % 7])
                } else {
                    (next() % q, next() % q)
                };
                let want = (a as u128 * b as u128 % q as u128) as u64;
                assert_eq!(zq.mul(a, b), want);
                let f = zq.factor(a);
                assert_eq!(zq.mul_fixed(f, b), want);
                let lazy = zq.mul_lazy(f, b);
                assert!(lazy == want || lazy == want + q);
                // Any 64-bit second argument.
                let y = next() | (1 << 63);
                let lazy = zq.mul_lazy(f, y);
                let want_y = (a as u128 * y as u128 % q as u128) as u64;
                assert!(lazy == want_y || lazy == want_y + q);
                assert_eq!(zq.add(a, b), ((a as u128 + b as u128) % q as u128) as u64);
                assert_eq!(
                    zq.sub(a, b),
                    ((a as u128 + q as u128 - b as u128) % q as u128) as u64
                );
                let wide = (next() as u128) << (bits - 2) | next() as u128;
                let wide = wide % ((q as u128) << bits);
                assert_eq!(zq.reduce_wide(wide), (wide % q as u128) as u64);
            }
            assert_eq!(
                zq.reduce_wide(((q as u128) << bits) - 1),
                ((((q as u128) << bits) - 1) % q as u128) as u64
            );
        }
    }

    #[test]
    fn dot_matches_u128() {
        let q = prime_below(62);
        let zq = Zq62::new(q);
        let mut next = rng(5);
        for len in [0usize, 1, 2, 3, 667, 1000] {
            let w: Vec<u64> = (0..len).map(|_| next() % q).collect();
            let v: Vec<u64> = (0..len)
                .map(|i| if i % 5 == 0 { q - 1 } else { next() % q })
                .collect();
            let f: Vec<Factor> = w.iter().map(|&x| zq.factor(x)).collect();
            let want = w.iter().zip(&v).fold(0u128, |acc, (&a, &b)| {
                (acc + a as u128 * b as u128) % q as u128
            });
            assert_eq!(zq.dot_fixed(&f, &v), want as u64);
        }
    }

    #[test]
    fn lazy_accumulation_matches_horner() {
        let q = prime_below(62);
        let zq = Zq62::new(q);
        let mut next = rng(9);
        let (rows, terms) = (5usize, 700usize);
        let x = next() % q;
        let powers = zq.powers(x, terms);
        // coeffs[k][j]: coefficient k of polynomial j, extremes included.
        let coeffs: Vec<Vec<u64>> = (0..terms)
            .map(|k| {
                (0..rows)
                    .map(|j| if (k + j) % 4 == 0 { q - 1 } else { next() % q })
                    .collect()
            })
            .collect();
        let mut acc = vec![0u64; rows];
        for (k, row) in coeffs.iter().enumerate() {
            zq.mul_add_lazy(&mut acc, powers[k], row);
            assert!(acc.iter().all(|&a| a < zq.two_q));
        }
        zq.finish_lazy(&mut acc);
        for j in 0..rows {
            let want = coeffs
                .iter()
                .rev()
                .fold(0u64, |a, row| zq.add(zq.mul(a, x), row[j]));
            assert_eq!(acc[j], want);
        }
    }

    #[test]
    fn transform_matches_schoolbook() {
        for (bits, d) in [(51u32, 8usize), (61, 64), (62, 256)] {
            let q = prime_below(bits);
            let zq = Zq62::new(q);
            let psi = root(q, 2 * d as u64);
            let ntt = Ntt62::new(q, d, psi);
            let mut next = rng(d as u64);
            let a: Vec<u64> = (0..d)
                .map(|i| if i % 3 == 0 { q - 1 } else { next() % q })
                .collect();
            let b: Vec<u64> = (0..d).map(|_| next() % q).collect();
            // Evaluations are the values at psi^(2 bitrev(i) + 1).
            let mut a_hat = a.clone();
            ntt.forward(&mut a_hat);
            let log_d = d.trailing_zeros();
            for i in 0..d {
                let e = 2 * (i.reverse_bits() >> (usize::BITS - log_d)) as u64 + 1;
                let x = zq.pow_public(psi, e);
                let want = a
                    .iter()
                    .rev()
                    .fold(0u64, |acc, &c| zq.add(zq.mul(acc, x), c));
                assert_eq!(a_hat[i], want);
            }
            let mut back = a_hat.clone();
            ntt.inverse(&mut back);
            assert_eq!(back, a);
            // Pointwise products are negacyclic products.
            let mut b_hat = b.clone();
            ntt.forward(&mut b_hat);
            let mut prod: Vec<u64> = a_hat
                .iter()
                .zip(&b_hat)
                .map(|(&x, &y)| zq.mul(x, y))
                .collect();
            ntt.inverse(&mut prod);
            let mut want = vec![0u64; d];
            for i in 0..d {
                for j in 0..d {
                    let t = zq.mul(a[i], b[j]);
                    let k = (i + j) % d;
                    want[k] = if i + j < d {
                        zq.add(want[k], t)
                    } else {
                        zq.sub(want[k], t)
                    };
                }
            }
            assert_eq!(prod, want);
        }
    }

    /// A size that is not a power of two never reaches a vector kernel. No
    /// caller can make one, the size being private; this module still can.
    /// When the size was a public field and the kernels' wrappers took any
    /// length, these transforms of 24 values wrote past the end of their
    /// slice where AVX2 is present.
    #[test]
    fn a_changed_size_gets_the_portable_code() {
        let q = prime_below(62);
        let mut ntt = Ntt62::new(q, 32, root(q, 64));
        let mut fft = Fft62::new(q, 32, root(q, 32));
        ntt.d = 24;
        fft.n = 24;
        let mut next = rng(24);
        let a: Vec<u64> = (0..24).map(|_| next() % q).collect();
        let (mut fast, mut slow) = (a.clone(), a.clone());
        ntt.forward(&mut fast);
        ntt.forward_portable(&mut slow);
        assert_eq!(fast, slow);
        ntt.inverse(&mut fast);
        ntt.inverse_portable(&mut slow);
        assert_eq!(fast, slow);
        let (mut fast, mut slow) = (a.clone(), a);
        fft.evaluate(&mut fast);
        fft.evaluate_portable(&mut slow);
        assert_eq!(fast, slow);
    }

    #[test]
    fn dispatched_matches_portable() {
        // The C1 moduli at their sizes, and the smallest sizes with vector code.
        for (q, d) in [
            (0x1fff_ffff_fffd_e001u64, 4096usize),
            (0x3fff_ffff_ffff_0001, 4096),
            (prime_below(62), 8),
        ] {
            let zq = Zq62::new(q);
            let ntt = Ntt62::new(q, d, root(q, 2 * d as u64));
            let fft = Fft62::new(q, d, root(q, d as u64));
            for seed in 0..20 {
                let mut next = rng(q ^ d as u64 ^ seed << 32);
                let a: Vec<u64> = (0..d)
                    .map(|i| match i % 5 {
                        0 => q - 1,
                        1 => 0,
                        _ => next() % q,
                    })
                    .collect();
                let (mut fast, mut slow) = (a.clone(), a.clone());
                ntt.forward(&mut fast);
                ntt.forward_portable(&mut slow);
                assert_eq!(fast, slow);
                ntt.inverse(&mut fast);
                ntt.inverse_portable(&mut slow);
                assert_eq!(fast, slow);
                assert_eq!(fast, a);
                let (mut fast, mut slow) = (a.clone(), a.clone());
                fft.evaluate(&mut fast);
                fft.evaluate_portable(&mut slow);
                assert_eq!(fast, slow);
                for len in [0usize, 3, 4, 5, d] {
                    let fs: Vec<Factor> = a[..len].iter().map(|&w| zq.factor(w)).collect();
                    let vs: Vec<u64> = (0..len).map(|_| next()).collect();
                    assert_eq!(zq.dot_fixed(&fs, &vs), zq.dot_fixed_portable(&fs, &vs));
                    let f = zq.factor(next() % q);
                    let start: Vec<u64> = (0..len).map(|_| next() % (2 * q)).collect();
                    let mut fast = start.clone();
                    zq.mul_add_lazy(&mut fast, f, &vs);
                    let slow: Vec<u64> = start
                        .iter()
                        .zip(&vs)
                        .map(|(&s, &v)| csub(s + zq.mul_lazy(f, v), zq.two_q))
                        .collect();
                    assert_eq!(fast, slow);
                }
            }
        }
    }

    #[test]
    fn evaluation_matches_horner() {
        for (bits, n) in [(51u32, 2usize), (61, 4), (62, 128), (62, 2048)] {
            let q = prime_below(bits);
            let zq = Zq62::new(q);
            let omega = root(q, n as u64);
            let fft = Fft62::new(q, n, omega);
            let mut next = rng(n as u64);
            let coeffs: Vec<u64> = (0..n)
                .map(|i| if i > 2 * n / 3 { 0 } else { next() % q })
                .collect();
            let mut vals = coeffs.clone();
            fft.evaluate(&mut vals);
            let mut x = 1u64;
            for (i, &v) in vals.iter().enumerate() {
                if n <= 128 || i % 97 == 0 {
                    let want = coeffs
                        .iter()
                        .rev()
                        .fold(0u64, |acc, &c| zq.add(zq.mul(acc, x), c));
                    assert_eq!(v, want, "n = {n}, i = {i}");
                }
                x = zq.mul(x, omega);
            }
        }
    }
}
