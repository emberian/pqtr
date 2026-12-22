//! Reed–Solomon view of a vector of check values: is it a polynomial of degree at most `d` on
//! the recipients' points, and if not, which positions are off (up to the unique-decoding radius).
use crate::field::{Fe, eval};

pub struct Code<E: Fe> {
    pub xs: Vec<E>,
    pub degree: usize,
    /// Barycentric weights `v_i = 1 / prod_{l != i} (x_i - x_l)`. For every polynomial `p` of
    /// degree at most `n - 2`, `sum_i v_i p(x_i) = 0`; so `sum_i v_i x_i^j y_i` vanishes for
    /// `j < n - degree - 1` exactly when `y` is a codeword.
    weights: Vec<E>,
}

fn barycentric<E: Fe>(xs: &[E]) -> Vec<E> {
    xs.iter()
        .enumerate()
        .map(|(i, &x)| {
            xs.iter()
                .enumerate()
                .filter(|&(l, _)| l != i)
                .fold(E::ONE, |a, (_, &y)| a.mul(x.sub(y)))
                .inv()
        })
        .collect()
}

impl<E: Fe> Code<E> {
    /// `None` unless there are more than `degree + 1` points: a polynomial of that degree passes
    /// through any `degree + 1` values, so fewer points check nothing.
    pub fn new(xs: Vec<E>, degree: usize) -> Option<Self> {
        if xs.len() <= degree + 1 {
            return None;
        }
        let weights = barycentric(&xs);
        Some(Self {
            xs,
            degree,
            weights,
        })
    }

    pub fn redundancy(&self) -> usize {
        self.xs.len() - self.degree - 1
    }

    /// Errors located by [`Code::decode`]: half the redundancy.
    pub fn radius(&self) -> usize {
        self.redundancy() / 2
    }

    fn syndromes(&self, y: &[E], count: usize) -> Vec<E> {
        let mut acc: Vec<E> = y
            .iter()
            .zip(&self.weights)
            .map(|(&a, &w)| a.mul(w))
            .collect();
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(acc.iter().fold(E::ZERO, |s, &a| s.add(a)));
            for (a, &x) in acc.iter_mut().zip(&self.xs) {
                *a = a.mul(x);
            }
        }
        out
    }

    /// Exact: do all values lie on one polynomial of degree at most `degree`?
    pub fn is_codeword(&self, y: &[E]) -> bool {
        assert_eq!(y.len(), self.xs.len());
        self.syndromes(y, self.redundancy())
            .iter()
            .all(|s| s.is_zero())
    }

    /// `count` vectors of the dual code from public coins, for [`Code::passes`].
    pub fn dual_vectors(&self, coins: &[&[u8]], count: usize) -> Vec<Vec<E>> {
        (0..count)
            .map(|j| {
                let index = (j as u32).to_le_bytes();
                let mut parts: Vec<&[u8]> = coins.to_vec();
                parts.push(&index);
                let r: Vec<E> = crate::field::sample(&parts, self.redundancy());
                self.xs
                    .iter()
                    .zip(&self.weights)
                    .map(|(&x, &w)| w.mul(eval(&r, x)))
                    .collect()
            })
            .collect()
    }

    /// Is `y` orthogonal to every given dual vector? A non-codeword fixed before the coins passes
    /// with probability `|E|^-count`.
    pub fn passes(&self, y: &[E], dual: &[Vec<E>]) -> bool {
        dual.iter().all(|u| {
            y.iter()
                .zip(u)
                .fold(E::ZERO, |s, (&a, &b)| s.add(a.mul(b)))
                .is_zero()
        })
    }

    /// The positions at which `y` differs from the codeword nearest to it, if that codeword is
    /// within [`Code::radius`]. The answer is checked: every other position lies on one polynomial
    /// of degree at most `degree`.
    pub fn decode(&self, y: &[E]) -> Option<Vec<usize>> {
        assert_eq!(y.len(), self.xs.len());
        let t = self.radius();
        let s = self.syndromes(y, 2 * t);
        if s.iter().all(|x| x.is_zero()) && self.redundancy() == 2 * t {
            return Some(Vec::new());
        }
        // Berlekamp–Massey: the shortest recurrence S_j + L_1 S_{j-1} + ... + L_e S_{j-e} = 0.
        let (mut c, mut b) = (vec![E::ONE], vec![E::ONE]);
        let (mut l, mut m, mut bb) = (0usize, 1usize, E::ONE);
        for i in 0..s.len() {
            let mut delta = s[i];
            for k in 1..=l.min(c.len() - 1) {
                delta = delta.add(c[k].mul(s[i - k]));
            }
            if delta.is_zero() {
                m += 1;
                continue;
            }
            let prev = c.clone();
            let coef = delta.mul(bb.inv());
            if c.len() < b.len() + m {
                c.resize(b.len() + m, E::ZERO);
            }
            for (k, &bk) in b.iter().enumerate() {
                c[k + m] = c[k + m].sub(coef.mul(bk));
            }
            if 2 * l <= i {
                l = i + 1 - l;
                b = prev;
                bb = delta;
                m = 1;
            } else {
                m += 1;
            }
        }
        if l > t {
            return None;
        }
        c.truncate(l + 1);
        c.resize(l + 1, E::ZERO);
        // L(z) = prod (1 - x_k z): x_i is an error position iff sum_m L_m x_i^(l-m) = 0.
        let reversed: Vec<E> = c.iter().rev().copied().collect();
        let bad: Vec<usize> = (0..self.xs.len())
            .filter(|&i| eval(&reversed, self.xs[i]).is_zero())
            .collect();
        if bad.len() != l {
            return None;
        }
        // Check the claim directly on the remaining positions.
        let good: Vec<usize> = (0..self.xs.len())
            .filter(|i| bad.binary_search(i).is_err())
            .collect();
        let base: Vec<E> = good[..self.degree + 1]
            .iter()
            .map(|&i| self.xs[i])
            .collect();
        let w = barycentric(&base);
        for &i in &good[self.degree + 1..] {
            // Lagrange evaluation at x_i from the base points.
            let x = self.xs[i];
            let mut full = E::ONE;
            for &b in &base {
                full = full.mul(x.sub(b));
            }
            let mut acc = E::ZERO;
            for (k, &b) in base.iter().enumerate() {
                acc = acc.add(y[good[k]].mul(w[k]).mul(x.sub(b).inv()));
            }
            if acc.mul(full) != y[i] {
                return None;
            }
        }
        Some(bad)
    }

    /// The value at 0 of the polynomial through the first `degree + 1` positions.
    pub fn at_zero(&self, y: &[E]) -> E {
        let base = &self.xs[..self.degree + 1];
        let w = barycentric(base);
        let full = base.iter().fold(E::ONE, |a, &b| a.mul(E::ZERO.sub(b)));
        let mut acc = E::ZERO;
        for (k, &b) in base.iter().enumerate() {
            acc = acc.add(y[k].mul(w[k]).mul(E::ZERO.sub(b).inv()));
        }
        acc.mul(full)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::field::{F2, sample};
    use pqtr_mpc::field::F;

    fn exercise<E: Fe>(n: usize, d: usize) {
        let xs: Vec<E> = (1..=n).map(E::point).collect();
        let code = Code::new(xs.clone(), d).unwrap();
        let poly: Vec<E> = sample(&[b"code-test", E::NAME.as_bytes()], d + 1);
        let word: Vec<E> = xs.iter().map(|&x| eval(&poly, x)).collect();
        assert!(code.is_codeword(&word));
        assert_eq!(code.at_zero(&word), poly[0]);
        assert_eq!(code.decode(&word), Some(vec![]));
        let dual = code.dual_vectors(&[b"coins"], 3);
        assert!(code.passes(&word, &dual));
        // One degree too high is not a codeword.
        let mut high = poly.clone();
        high.push(E::ONE);
        let over: Vec<E> = xs.iter().map(|&x| eval(&high, x)).collect();
        assert!(!code.is_codeword(&over) && !code.passes(&over, &dual));
        // Up to the radius, the off positions are found exactly.
        for errors in [1, code.radius()] {
            let mut y = word.clone();
            let bad: Vec<usize> = (0..errors)
                .map(|k| (k * 7 + 3) % n)
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .collect();
            for &i in &bad {
                y[i] = y[i].add(E::ONE);
            }
            assert!(!code.is_codeword(&y) && !code.passes(&y, &dual));
            assert_eq!(code.decode(&y), Some(bad));
        }
        // Beyond the radius decoding never returns a wrong set: it fails, or names positions whose
        // removal leaves a polynomial (which here cannot happen within the radius).
        let mut y = word.clone();
        for i in 0..code.radius() + 2 {
            y[i] = y[i].add(E::point(i + 1));
        }
        if let Some(bad) = code.decode(&y) {
            assert!(bad.len() <= code.radius());
        }
    }

    #[test]
    fn code_checks_and_locates_errors() {
        exercise::<F>(13, 4);
        exercise::<F>(31, 10);
        exercise::<F2>(13, 4);
        exercise::<F2>(40, 13);
    }
}
