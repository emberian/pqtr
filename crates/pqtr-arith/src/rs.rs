//! Reed-Solomon decoding to the unique-decoding radius, over any field.
//!
//! A word is one value per point. It is a codeword of dimension `k` when the
//! values are those of a polynomial of degree below `k`. [Points::errors]
//! names the positions at which a word differs from the one codeword within
//! `(m - k) / 2` positions of it, by the syndromes and Berlekamp-Massey. What
//! a decoded word is worth (how many positions must agree, whom to blame,
//! which combination of columns to decode) is the protocol's to say, and
//! stays with the caller; so does the interpolation from the positions left.
//!
//! The values may lie in an extension of the field of the points
//! ([Symbols]), as when many columns are combined with coefficients from a
//! large field. Running time depends on the word: it is public here, or
//! belongs to the party that decodes it.

/// A finite field, given by a context that holds its modulus or nothing.
pub trait Field {
    type Element: Copy + PartialEq;
    fn zero(&self) -> Self::Element;
    fn one(&self) -> Self::Element;
    fn add(&self, a: Self::Element, b: Self::Element) -> Self::Element;
    fn sub(&self, a: Self::Element, b: Self::Element) -> Self::Element;
    fn mul(&self, a: Self::Element, b: Self::Element) -> Self::Element;
    /// The inverse of a nonzero element.
    fn inv(&self, a: Self::Element) -> Self::Element;
}

/// The field of the values as an extension of the field of the points. Every
/// [Field] is one of itself.
pub trait Symbols {
    type Points: Field;
    type Values: Field;
    fn points(&self) -> &Self::Points;
    fn values(&self) -> &Self::Values;
    fn scale(&self, v: Value<Self>, x: Point<Self>) -> Value<Self>;
}

pub type Point<S> = <<S as Symbols>::Points as Field>::Element;
pub type Value<S> = <<S as Symbols>::Values as Field>::Element;

impl<F: Field> Symbols for F {
    type Points = F;
    type Values = F;
    fn points(&self) -> &F {
        self
    }
    fn values(&self) -> &F {
        self
    }
    fn scale(&self, v: F::Element, x: F::Element) -> F::Element {
        self.mul(v, x)
    }
}

/// Distinct evaluation points, prepared once for any number of words.
pub struct Points<S: Symbols> {
    symbols: S,
    xs: Vec<Point<S>>,
    weights: Vec<Point<S>>,
}

impl<S: Symbols> Points<S> {
    /// `None` if a point is repeated.
    pub fn new(symbols: S, xs: Vec<Point<S>>) -> Option<Self> {
        let f = symbols.points();
        let mut weights = vec![f.one(); xs.len()];
        for (i, w) in weights.iter_mut().enumerate() {
            for (j, &y) in xs.iter().enumerate() {
                if i != j {
                    *w = f.mul(*w, f.sub(xs[i], y));
                }
            }
        }
        // One inversion for all: running products forwards, then unwound.
        let mut running = Vec::with_capacity(xs.len());
        let mut product = f.one();
        for &w in &weights {
            running.push(product);
            product = f.mul(product, w);
        }
        if product == f.zero() {
            return None;
        }
        let mut inverse = f.inv(product);
        for (w, before) in weights.iter_mut().zip(running).rev() {
            (*w, inverse) = (f.mul(inverse, before), f.mul(inverse, *w));
        }
        Some(Points {
            symbols,
            xs,
            weights,
        })
    }

    pub fn xs(&self) -> &[Point<S>] {
        &self.xs
    }

    /// `1 / prod_{j != i} (x_i - x_j)` for each point. Every polynomial `p`
    /// of degree at most `m - 2` has `sum_i weights[i] p(x_i) = 0`.
    pub fn weights(&self) -> &[Point<S>] {
        &self.weights
    }

    /// `sum_i weights[i] x_i^j word[i]` for `j < m - k`: all zero exactly
    /// when the word is a codeword of dimension `k`.
    fn syndromes(&self, k: usize, word: &[Value<S>]) -> Vec<Value<S>> {
        assert_eq!(word.len(), self.xs.len(), "one value per point");
        let (s, f) = (&self.symbols, self.symbols.values());
        let mut terms: Vec<_> = word.to_vec();
        let mut by = &self.weights;
        (k..self.xs.len())
            .map(|_| {
                let mut sum = f.zero();
                for (t, &x) in terms.iter_mut().zip(by) {
                    *t = s.scale(*t, x);
                    sum = f.add(sum, *t);
                }
                by = &self.xs;
                sum
            })
            .collect()
    }

    /// Do all values lie on one polynomial of degree below `k`?
    ///
    /// # Panics
    /// If there is not one value per point.
    pub fn is_codeword(&self, k: usize, word: &[Value<S>]) -> bool {
        let zero = self.symbols.values().zero();
        self.syndromes(k, word).iter().all(|&s| s == zero)
    }

    /// The positions, ascending, at which the word differs from the codeword
    /// of dimension `k` within `(m - k) / 2` positions of it. There is at
    /// most one such codeword; `None` if there is none, or if `m < k`.
    ///
    /// # Panics
    /// If there is not one value per point.
    pub fn errors(&self, k: usize, word: &[Value<S>]) -> Option<Vec<usize>> {
        if self.xs.len() < k {
            return None;
        }
        let (s, f) = (&self.symbols, self.symbols.values());
        let syndromes = self.syndromes(k, word);
        if syndromes.iter().all(|&s| s == f.zero()) {
            return Some(Vec::new());
        }
        let locator = shortest_recurrence(f, &syndromes);
        let count = locator.len() - 1;
        if count > syndromes.len() / 2 {
            return None;
        }
        // Errors e_i at positions B give syndromes sum_B w_i e_i x_i^j, whose
        // shortest recurrence has prod_B (X - x_i) as its characteristic
        // polynomial. Conversely, if that polynomial splits over the points
        // with distinct roots, the syndromes are such a sum over its roots,
        // so the word is a codeword plus errors there: nothing is left to
        // check on the other positions.
        let bad: Vec<usize> = (0..self.xs.len())
            .filter(|&i| {
                let x = self.xs[i];
                let at = |v, &c| f.add(s.scale(v, x), c);
                locator.iter().fold(f.zero(), at) == f.zero()
            })
            .collect();
        (bad.len() == count).then_some(bad)
    }
}

/// Berlekamp-Massey: the shortest `1, c_1, ..., c_l` with
/// `s_j + c_1 s_(j-1) + ... + c_l s_(j-l) = 0` for every `j >= l`.
fn shortest_recurrence<F: Field>(f: &F, s: &[F::Element]) -> Vec<F::Element> {
    let mut c = vec![f.zero(); s.len() + 1];
    c[0] = f.one();
    let mut old = c.clone();
    let (mut len, mut shift, mut last) = (0, 1, f.one());
    for i in 0..s.len() {
        let mut gap = f.zero();
        for j in 0..=len {
            gap = f.add(gap, f.mul(c[j], s[i - j]));
        }
        if gap == f.zero() {
            shift += 1;
            continue;
        }
        let before = (2 * len <= i).then(|| c.clone());
        let by = f.mul(gap, f.inv(last));
        for j in shift..c.len() {
            c[j] = f.sub(c[j], f.mul(by, old[j - shift]));
        }
        if let Some(before) = before {
            (old, last, len, shift) = (before, gap, i + 1 - len, 1);
        } else {
            shift += 1;
        }
    }
    c.truncate(len + 1);
    c
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    struct Gf(u32);
    impl Field for Gf {
        type Element = u32;
        fn zero(&self) -> u32 {
            0
        }
        fn one(&self) -> u32 {
            1
        }
        fn add(&self, a: u32, b: u32) -> u32 {
            (a + b) % self.0
        }
        fn sub(&self, a: u32, b: u32) -> u32 {
            (a + self.0 - b) % self.0
        }
        fn mul(&self, a: u32, b: u32) -> u32 {
            a * b % self.0
        }
        fn inv(&self, a: u32) -> u32 {
            (1..self.0).find(|&b| self.mul(a, b) == 1).unwrap()
        }
    }

    /// GF(2^16) as a field of this module.
    struct Gf16;
    impl Field for Gf16 {
        type Element = u16;
        fn zero(&self) -> u16 {
            0
        }
        fn one(&self) -> u16 {
            1
        }
        fn add(&self, a: u16, b: u16) -> u16 {
            a ^ b
        }
        fn sub(&self, a: u16, b: u16) -> u16 {
            a ^ b
        }
        fn mul(&self, a: u16, b: u16) -> u16 {
            crate::gf16::mul(a, b)
        }
        fn inv(&self, a: u16) -> u16 {
            crate::gf16::inv(a)
        }
    }

    /// GF(49) = GF(7)[i], i^2 = -1, over the points of GF(7).
    struct Gf49;
    impl Field for Gf49 {
        type Element = (u32, u32);
        fn zero(&self) -> (u32, u32) {
            (0, 0)
        }
        fn one(&self) -> (u32, u32) {
            (1, 0)
        }
        fn add(&self, a: (u32, u32), b: (u32, u32)) -> (u32, u32) {
            ((a.0 + b.0) % 7, (a.1 + b.1) % 7)
        }
        fn sub(&self, a: (u32, u32), b: (u32, u32)) -> (u32, u32) {
            ((a.0 + 7 - b.0) % 7, (a.1 + 7 - b.1) % 7)
        }
        fn mul(&self, a: (u32, u32), b: (u32, u32)) -> (u32, u32) {
            ((a.0 * b.0 + 6 * a.1 * b.1) % 7, (a.0 * b.1 + a.1 * b.0) % 7)
        }
        fn inv(&self, a: (u32, u32)) -> (u32, u32) {
            let norm = Gf(7).inv((a.0 * a.0 + a.1 * a.1) % 7);
            (a.0 * norm % 7, (7 - a.1) * norm % 7)
        }
    }
    struct Over7(Gf, Gf49);
    impl Symbols for Over7 {
        type Points = Gf;
        type Values = Gf49;
        fn points(&self) -> &Gf {
            &self.0
        }
        fn values(&self) -> &Gf49 {
            &self.1
        }
        fn scale(&self, v: (u32, u32), x: u32) -> (u32, u32) {
            (v.0 * x % 7, v.1 * x % 7)
        }
    }

    fn eval<S: Symbols>(s: &S, coeffs: &[Value<S>], x: Point<S>) -> Value<S> {
        let f = s.values();
        coeffs
            .iter()
            .rev()
            .fold(f.zero(), |v, &c| f.add(s.scale(v, x), c))
    }

    /// Every word over GF(5) at five points, zero among them, for every
    /// dimension: the positions of the errors if the word is within the
    /// radius of a codeword, and none otherwise.
    #[test]
    fn every_word_over_a_small_field() {
        let (q, m) = (5u32, 5usize);
        let digits = |mut v: u32, n: usize| -> Vec<u32> {
            (0..n)
                .map(|_| {
                    let d = v % q;
                    v /= q;
                    d
                })
                .collect()
        };
        let points = Points::new(Gf(q), (0..q).collect()).unwrap();
        for k in 0..=m {
            let mut near: HashMap<Vec<u32>, Vec<usize>> = HashMap::new();
            for c in 0..q.pow(k as u32) {
                let coeffs = digits(c, k);
                let word: Vec<u32> = (0..q).map(|x| eval(&Gf(q), &coeffs, x)).collect();
                for e in 0..q.pow(m as u32) {
                    let e = digits(e, m);
                    let at: Vec<usize> = (0..m).filter(|&i| e[i] != 0).collect();
                    if at.len() <= (m - k) / 2 {
                        let y = (0..m).map(|i| (word[i] + e[i]) % q).collect();
                        assert!(near.insert(y, at).is_none());
                    }
                }
            }
            for y in 0..q.pow(m as u32) {
                let y = digits(y, m);
                let want = near.get(&y);
                assert_eq!(points.errors(k, &y).as_ref(), want, "k {k}, {y:?}");
                assert_eq!(points.is_codeword(k, &y), want.is_some_and(Vec::is_empty));
            }
        }
        assert_eq!(points.errors(m + 1, &[0; 5]), None);
    }

    /// Every pattern of errors within the radius, then one error more, which
    /// is refused or explained by another codeword within the radius.
    fn patterns<S: Symbols>(points: &Points<S>, k: usize, mut draw: impl FnMut() -> Value<S>)
    where
        Value<S>: std::fmt::Debug,
    {
        let (m, f) = (points.xs().len(), points.symbols.values());
        let radius = (m - k) / 2;
        for pattern in 0u32..1 << m {
            let at: Vec<usize> = (0..m).filter(|i| pattern >> i & 1 == 1).collect();
            if at.len() > radius + 1 {
                continue;
            }
            let coeffs: Vec<_> = (0..k).map(|_| draw()).collect();
            let mut word: Vec<_> = points
                .xs()
                .iter()
                .map(|&x| eval(&points.symbols, &coeffs, x))
                .collect();
            for &i in &at {
                let e = std::iter::repeat_with(&mut draw).find(|&e| e != f.zero());
                word[i] = f.add(word[i], e.unwrap());
            }
            let got = points.errors(k, &word);
            if at.len() <= radius {
                assert_eq!(got, Some(at));
            } else {
                assert!(got.is_none_or(|g| g != at && g.len() <= radius));
            }
        }
    }

    #[test]
    fn error_patterns_in_characteristic_two_and_over_an_extension() {
        let mut s = 1u64;
        let mut next = move || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 40
        };
        let points = Points::new(Gf16, vec![1, 2, 3, 0x8000, 77, 0, 9000, 0xffff, 5, 6]).unwrap();
        for k in 1..=10 {
            patterns(&points, k, || next() as u16);
        }
        let points = Points::new(Over7(Gf(7), Gf49), (0..7).collect()).unwrap();
        for k in 1..=7 {
            patterns(&points, k, || (next() as u32 % 7, next() as u32 % 7));
        }
    }

    #[test]
    fn a_repeated_point_is_refused() {
        assert!(Points::new(Gf(7), vec![1, 2, 1]).is_none());
        assert!(Points::new(Gf(7), vec![]).is_some());
    }
}
