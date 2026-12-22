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

/// Sixteen elements in four words of four 16-bit lanes each, which gives a
/// product of two variables lane by lane without vector instructions, and
/// with them where the compiler finds them.
type Lanes = [u64; 4];
/// The lowest bit of every lane.
const LOW: u64 = 0x0001_0001_0001_0001;

fn splat(x: u16) -> Lanes {
    [u64::from(x) * LOW; 4]
}

fn lane(v: &Lanes, k: usize) -> u16 {
    (v[k / 4] >> (16 * (k % 4))) as u16
}

/// `a * b` in every lane, in constant time.
#[inline(always)]
fn mul_lanes(a: &Lanes, b: &Lanes) -> Lanes {
    let (mut a, mut b, mut z) = (*a, *b, [0; 4]);
    for _ in 0..16 {
        for i in 0..4 {
            let bit = b[i] & LOW;
            z[i] ^= a[i] & ((bit << 16).wrapping_sub(bit));
            // Doubling: the bit that leaves the lane comes back as
            // X^12 + X^3 + X + 1.
            let top = (a[i] >> 15) & LOW;
            a[i] = ((a[i] & !(LOW << 15)) << 1) ^ top ^ (top << 1) ^ (top << 3) ^ (top << 12);
            b[i] >>= 1;
        }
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
/// elements. Each row is added to four of 64 sums, chosen by the four
/// nibbles of its weight; the sums are then folded by doubling. So the cost
/// per row is four additions, and memory is indexed by the weights only.
///
/// # Panics
/// If there are not as many weights as rows.
pub fn combine<'a, const L: usize>(
    weights: impl IntoIterator<Item = u16>,
    rows: impl IntoIterator<Item = &'a [u16; L]>,
) -> [u16; L] {
    let mut sums = [[[0u16; L]; 16]; 4];
    let mut rows = rows.into_iter();
    for w in weights {
        let row = rows.next().expect("a row for every weight");
        for (k, sums) in sums.iter_mut().enumerate() {
            add(&mut sums[usize::from(w >> (4 * k)) & 15], row);
        }
    }
    assert!(rows.next().is_none(), "a weight for every row");
    let mut out = [0u16; L];
    for bit in (0..16).rev() {
        out = out.map(double);
        for (nibble, sum) in sums[bit / 4].iter().enumerate() {
            if nibble >> (bit % 4) & 1 == 1 {
                add(&mut out, sum);
            }
        }
    }
    // Partial sums of secret rows do not stay on the stack.
    sums.as_flattened_mut().fill([0; L]);
    std::hint::black_box(&mut sums);
    out
}

#[inline(always)]
fn add<const L: usize>(dst: &mut [u16; L], src: &[u16; L]) {
    for (d, &s) in dst.iter_mut().zip(src) {
        *d ^= s;
    }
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

    /// For each point `i`, the `w` with `p(at) = sum_i w[i] p(x_i)` for
    /// every polynomial `p` of degree below the number of points, at sixteen
    /// places `at` side by side. A place may be one of the points.
    fn weights16(&self, at: &Lanes) -> Vec<Lanes> {
        // w[i] = inverse_denominators[i] * prod_{j != i} (at - x_j).
        let minus = |x: u16| std::array::from_fn(|i| at[i] ^ splat(x)[i]);
        let mut weights: Vec<Lanes> = Vec::with_capacity(self.xs.len());
        let mut product = splat(1);
        for (&x, &d) in self.xs.iter().zip(&self.inverse_denominators) {
            weights.push(mul_lanes(&product, &splat(d)));
            product = mul_lanes(&product, &minus(x));
        }
        product = splat(1);
        for (w, &x) in weights.iter_mut().zip(&self.xs).rev() {
            *w = mul_lanes(w, &product);
            product = mul_lanes(&product, &minus(x));
        }
        weights
    }

    /// The Lagrange weights at one place, which may be one of the points.
    pub fn weights(&self, at: u16) -> Vec<u16> {
        let weights = self.weights16(&splat(at));
        weights.iter().map(|w| lane(w, 0)).collect()
    }

    /// The values at the public `targets` of the `L` polynomials that take
    /// the secret values `rows[i]` at point `i`. A target may be a point.
    ///
    /// # Panics
    /// If there is not one row per point.
    pub fn evaluate<const L: usize>(&self, rows: &[[u16; L]], targets: &[u16]) -> Vec<[u16; L]> {
        let mut out = Vec::with_capacity(targets.len());
        for group in targets.chunks(16) {
            let mut at = [0; 4];
            for (k, &x) in group.iter().enumerate() {
                at[k / 4] |= u64::from(x) << (16 * (k % 4));
            }
            let weights = self.weights16(&at);
            for k in 0..group.len() {
                out.push(combine(weights.iter().map(|w| lane(w, k)), rows));
            }
        }
        out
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
                assert_eq!(combine(w, &rows), value(target), "t {t} at {target}");
            }
            for count in [0, 1, 15, 16, 17, 40] {
                let mut targets: Vec<u16> = (0..count).map(|_| next()).collect();
                if let Some(first) = targets.first_mut() {
                    *first = xs[0];
                }
                let want: Vec<[u16; 3]> = targets.iter().map(|&x| value(x)).collect();
                assert_eq!(nodes.evaluate(&rows, &targets), want);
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
