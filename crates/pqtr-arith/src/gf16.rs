//! GF(2^16) = GF(2)[X] / (X^16 + X^12 + X^3 + X + 1), an element as a `u16`
//! with bit `k` the coefficient of `X^k`.
//!
//! What Shamir sharing over this field needs: products of a public factor
//! and a vector of secret elements ([Factor]), sums of secret rows weighted
//! by public elements ([combine]), and the public Lagrange weights
//! ([Nodes]). Everything that takes secret elements runs in time that
//! depends on their number only. How a byte string is cut into elements is
//! the caller's.

use crate::linear2::Map16;

/// `X^16` reduced: `X^12 + X^3 + X + 1`.
pub const REDUCTION: u16 = 0x100b;

/// `X * a`.
#[inline(always)]
fn double(a: u16) -> u16 {
    (a << 1) ^ (REDUCTION & 0u16.wrapping_sub(a >> 15))
}

/// `a * b`, in constant time.
#[inline(always)]
pub fn mul(mut a: u16, mut b: u16) -> u16 {
    let mut z = 0;
    for _ in 0..16 {
        z ^= a & 0u16.wrapping_sub(b & 1);
        a = double(a);
        b >>= 1;
    }
    z
}

/// `a^(2^16 - 2)`: the inverse of a nonzero `a`, and zero for zero.
pub fn inv(a: u16) -> u16 {
    let mut r = a;
    for _ in 1..15 {
        r = mul(mul(r, r), a);
    }
    mul(r, r)
}

/// A public multiplier, prepared once for many products.
#[derive(Clone, Debug)]
pub struct Factor(Map16);

impl Factor {
    #[inline]
    pub fn new(x: u16) -> Self {
        let mut columns = [x; 16];
        for k in 1..16 {
            columns[k] = double(columns[k - 1]);
        }
        Factor(Map16::new(columns))
    }

    /// `dst[i] += x * src[i]`, in time independent of both slices' values.
    ///
    /// # Panics
    /// If the lengths differ.
    #[inline]
    pub fn mul_add(&self, src: &[u16], dst: &mut [u16]) {
        self.0.add_to(src, dst);
    }

    /// `acc[i] = x * acc[i] + coeff[i]`: one Horner step on all lanes, in
    /// time independent of both slices' values.
    ///
    /// # Panics
    /// If the lengths differ.
    #[inline]
    pub fn horner_step(&self, acc: &mut [u16], coeff: &[u16]) {
        self.0.horner_step(acc, coeff);
    }
}

/// `sum_j weights[j] * rows[j]` for public weights and secret rows of `L`
/// elements. Row `j` is added to the sum of every bit its weight has; the
/// sixteen sums are then folded by doubling, so no product is prepared per
/// weight.
pub fn combine<'a, const L: usize>(
    weights: &[u16],
    rows: impl IntoIterator<Item = &'a [u16; L]>,
) -> [u16; L] {
    let mut sums = [[0u16; L]; 16];
    let mut rows = rows.into_iter();
    for &w in weights {
        let row = rows.next().expect("a row for every weight");
        for (bit, sum) in sums.iter_mut().enumerate() {
            let mask = 0u16.wrapping_sub((w >> bit) & 1);
            for (s, &v) in sum.iter_mut().zip(row) {
                *s ^= v & mask;
            }
        }
    }
    assert!(rows.next().is_none(), "a weight for every row");
    let mut out = [0u16; L];
    for sum in sums.iter().rev() {
        for (o, &s) in out.iter_mut().zip(sum) {
            *o = double(*o) ^ s;
        }
    }
    out
}

/// Interpolation from fixed distinct public points.
#[derive(Clone, Debug)]
pub struct Nodes {
    xs: Vec<u16>,
    /// `1 / prod_{j != i} (x_i - x_j)`.
    inverse_denominators: Vec<u16>,
}

impl Nodes {
    /// `None` if a point is repeated.
    pub fn new(xs: &[u16]) -> Option<Self> {
        let mut denominators = vec![1u16; xs.len()];
        for (j, &y) in xs.iter().enumerate() {
            // The factor of the point itself is replaced by one; a zero
            // factor anywhere else is a repeated point.
            for (i, (d, &x)) in denominators.iter_mut().zip(xs).enumerate() {
                *d = mul(*d, (x ^ y) | u16::from(i == j));
            }
        }
        // One inversion for all: running products forwards, then unwound.
        let mut running = Vec::with_capacity(xs.len());
        let mut product = 1;
        for &d in &denominators {
            running.push(product);
            product = mul(product, d);
        }
        if product == 0 {
            return None;
        }
        let mut inverse = inv(product);
        for (d, before) in denominators.iter_mut().zip(running).rev() {
            (*d, inverse) = (mul(inverse, before), mul(inverse, *d));
        }
        Some(Nodes {
            xs: xs.to_vec(),
            inverse_denominators: denominators,
        })
    }

    /// The `w` with `p(at) = sum_i w[i] p(x_i)` for every polynomial `p` of
    /// degree below the number of points. `at` may be one of the points.
    pub fn weights(&self, at: u16) -> Vec<u16> {
        // w[i] = inverse_denominators[i] * prod_{j != i} (at - x_j).
        let mut weights = self.inverse_denominators.clone();
        let mut product = 1;
        for (w, &x) in weights.iter_mut().zip(&self.xs) {
            *w = mul(*w, product);
            product = mul(product, at ^ x);
        }
        product = 1;
        for (w, &x) in weights.iter_mut().zip(&self.xs).rev() {
            *w = mul(*w, product);
            product = mul(product, at ^ x);
        }
        weights
    }
}

/// Lagrange weights at `at` for the points `xs`; `None` on a repeated point.
pub fn lagrange(xs: &[u16], at: u16) -> Option<Vec<u16>> {
    Some(Nodes::new(xs)?.weights(at))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rng(seed: u64) -> impl FnMut() -> u16 {
        let mut s = seed | 1;
        move || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            (s.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 48) as u16
        }
    }

    /// Carry-less product, then division by the modulus from the top.
    fn schoolbook(a: u16, b: u16) -> u16 {
        let mut z = 0u32;
        for k in 0..16 {
            if b >> k & 1 == 1 {
                z ^= u32::from(a) << k;
            }
        }
        for k in (16..31).rev() {
            if z >> k & 1 == 1 {
                z ^= 0x1100b << (k - 16);
            }
        }
        z as u16
    }

    #[test]
    fn products_match_schoolbook() {
        let mut next = rng(1);
        let all: Vec<u16> = (0..=u16::MAX).collect();
        for b in (0..32).map(|_| next()).chain([0, 1, 2, 0x8000, 0xffff]) {
            let f = Factor::new(b);
            let mut products = vec![0u16; all.len()];
            f.mul_add(&all, &mut products);
            for (&a, &p) in all.iter().zip(&products) {
                assert_eq!(p, schoolbook(a, b), "{a} * {b}");
                assert_eq!(mul(a, b), p);
            }
        }
    }

    #[test]
    fn every_nonzero_element_has_its_inverse() {
        assert_eq!(inv(0), 0);
        for a in 1..=u16::MAX {
            assert_eq!(schoolbook(a, inv(a)), 1, "{a}");
        }
    }

    fn at(coeffs: &[u16], x: u16) -> u16 {
        coeffs.iter().rev().fold(0, |z, &c| schoolbook(z, x) ^ c)
    }

    #[test]
    fn weights_evaluate_every_low_degree_polynomial() {
        let mut next = rng(2);
        for t in [1usize, 2, 3, 8, 34] {
            let mut xs: Vec<u16> = Vec::new();
            while xs.len() < t {
                let x = next();
                if !xs.contains(&x) {
                    xs.push(x);
                }
            }
            let coeffs: Vec<[u16; 3]> = (0..t).map(|_| [next(), next(), next()]).collect();
            let value = |x| -> [u16; 3] {
                std::array::from_fn(|l| at(&coeffs.iter().map(|c| c[l]).collect::<Vec<_>>(), x))
            };
            let rows: Vec<[u16; 3]> = xs.iter().map(|&x| value(x)).collect();
            let nodes = Nodes::new(&xs).unwrap();
            for target in [0, 1, next(), xs[0], xs[t - 1]] {
                let w = nodes.weights(target);
                assert_eq!(Some(&w), lagrange(&xs, target).as_ref());
                assert_eq!(combine(&w, &rows), value(target), "t {t} at {target}");
            }
            // At a point of its own, the weights select that point.
            let own = nodes.weights(xs[t / 2]);
            assert!(
                own.iter()
                    .enumerate()
                    .all(|(i, &w)| w == u16::from(i == t / 2))
            );
        }
    }

    #[test]
    fn a_repeated_point_has_no_weights() {
        assert!(Nodes::new(&[5, 9, 5]).is_none());
        assert!(Nodes::new(&[0, 0]).is_none());
        assert_eq!(lagrange(&[], 3), Some(vec![]));
    }
}
