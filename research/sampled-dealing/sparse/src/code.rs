//! Reed–Solomon view of a vector of check values: is it a polynomial of degree at most `d` on
//! the recipients' points, and if not, which positions are off (up to the unique-decoding radius).
use crate::field::{Fe, eval};
use pqtr_arith::rs::{Field, Points};
use std::marker::PhantomData;

struct Of<E>(PhantomData<E>);

impl<E: Fe> Field for Of<E> {
    type Element = E;
    fn zero(&self) -> E {
        E::ZERO
    }
    fn one(&self) -> E {
        E::ONE
    }
    fn add(&self, a: E, b: E) -> E {
        a.add(b)
    }
    fn sub(&self, a: E, b: E) -> E {
        a.sub(b)
    }
    fn mul(&self, a: E, b: E) -> E {
        a.mul(b)
    }
    fn inv(&self, a: E) -> E {
        a.inv()
    }
}

pub struct Code<E: Fe> {
    points: Points<Of<E>>,
    degree: usize,
}

impl<E: Fe> Code<E> {
    /// `None` unless the points are distinct and more than `degree + 1`: a polynomial of that
    /// degree passes through any `degree + 1` values, so fewer points check nothing.
    pub fn new(xs: Vec<E>, degree: usize) -> Option<Self> {
        if xs.len() <= degree + 1 {
            return None;
        }
        let points = Points::new(Of(PhantomData), xs)?;
        Some(Self { points, degree })
    }

    pub fn redundancy(&self) -> usize {
        self.points.xs().len() - self.degree - 1
    }

    /// Errors located by [`Code::decode`]: half the redundancy.
    pub fn radius(&self) -> usize {
        self.redundancy() / 2
    }

    /// Exact: do all values lie on one polynomial of degree at most `degree`?
    pub fn is_codeword(&self, y: &[E]) -> bool {
        self.points.is_codeword(self.degree + 1, y)
    }

    /// `count` vectors of the dual code from public coins, for [`Code::passes`].
    pub fn dual_vectors(&self, coins: &[&[u8]], count: usize) -> Vec<Vec<E>> {
        (0..count)
            .map(|j| {
                let index = (j as u32).to_le_bytes();
                let mut parts: Vec<&[u8]> = coins.to_vec();
                parts.push(&index);
                let r: Vec<E> = crate::field::sample(&parts, self.redundancy());
                self.points
                    .xs()
                    .iter()
                    .zip(self.points.weights())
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
    /// within [`Code::radius`]: every other position lies on one polynomial of degree at most
    /// `degree`.
    pub fn decode(&self, y: &[E]) -> Option<Vec<usize>> {
        self.points.errors(self.degree + 1, y)
    }

    /// The value at 0 of the polynomial through the first `degree + 1` positions.
    pub fn at_zero(&self, y: &[E]) -> E {
        // On those points and 0, the weighted values of the polynomial sum to zero.
        let k = self.degree + 1;
        let mut xs = self.points.xs()[..k].to_vec();
        xs.push(E::ZERO);
        let points = Points::new(Of(PhantomData), xs).expect("distinct nonzero points");
        let (last, weights) = points.weights().split_last().expect("not empty");
        let sum = y
            .iter()
            .zip(weights)
            .fold(E::ZERO, |s, (&y, &w)| s.add(y.mul(w)));
        E::ZERO.sub(sum).mul(last.inv())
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
