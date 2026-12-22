//! The share field: GF(3329) while the validator set fits its 3,328 nonzero points, and
//! GF(3329^2) = GF(3329)[u] / (u^2 - 3) beyond that. 3 is a quadratic non-residue modulo 3329
//! (`three_is_a_non_residue`), so the quotient is a field with 11,082,240 nonzero points.
use pqtr_mpc::field::{F, Q};
use std::fmt::Debug;

pub trait Fe: Copy + PartialEq + Eq + Debug + Send + Sync + 'static {
    const ZERO: Self;
    const ONE: Self;
    /// Coefficients over GF(3329); an element is `12 * LIMBS` bits on the wire.
    const LIMBS: usize;
    const NAME: &'static str;
    /// Number of distinct nonzero evaluation points.
    const MAX_POINTS: usize;
    fn add(self, o: Self) -> Self;
    fn sub(self, o: Self) -> Self;
    fn mul(self, o: Self) -> Self;
    fn inv(self) -> Self;
    /// The `i`-th nonzero evaluation point, `1 <= i <= MAX_POINTS`; distinct for distinct `i`.
    fn point(i: usize) -> Self;
    fn from_base(x: F) -> Self;
    /// Multiply by an element of GF(3329).
    fn scale(self, s: F) -> Self;
    fn limbs(self, out: &mut Vec<F>);
    fn from_limbs(l: &[F]) -> Self;
    fn is_zero(self) -> bool {
        self == Self::ZERO
    }
    /// log2 of the field size.
    fn log2_size() -> f64 {
        Self::LIMBS as f64 * (Q as f64).log2()
    }
}

impl Fe for F {
    const ZERO: Self = F(0);
    const ONE: Self = F(1);
    const LIMBS: usize = 1;
    const NAME: &'static str = "GF(3329)";
    const MAX_POINTS: usize = Q as usize - 1;
    fn add(self, o: Self) -> Self {
        self + o
    }
    fn sub(self, o: Self) -> Self {
        self - o
    }
    fn mul(self, o: Self) -> Self {
        self * o
    }
    fn inv(self) -> Self {
        F::inv(self)
    }
    fn point(i: usize) -> Self {
        assert!((1..=Self::MAX_POINTS).contains(&i));
        F(i as u16)
    }
    fn from_base(x: F) -> Self {
        x
    }
    fn scale(self, s: F) -> Self {
        self * s
    }
    fn limbs(self, out: &mut Vec<F>) {
        out.push(self)
    }
    fn from_limbs(l: &[F]) -> Self {
        l[0]
    }
}

/// `a + b u` with `u^2 = 3`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct F2(pub F, pub F);

const NR: F = F(3);

impl Fe for F2 {
    const ZERO: Self = F2(F(0), F(0));
    const ONE: Self = F2(F(1), F(0));
    const LIMBS: usize = 2;
    const NAME: &'static str = "GF(3329^2)";
    const MAX_POINTS: usize = (Q as usize) * (Q as usize) - 1;
    fn add(self, o: Self) -> Self {
        F2(self.0 + o.0, self.1 + o.1)
    }
    fn sub(self, o: Self) -> Self {
        F2(self.0 - o.0, self.1 - o.1)
    }
    fn mul(self, o: Self) -> Self {
        // One lazy reduction per coordinate: every product is below 2^24.
        let (a, b, c, d) = (self.0.0 as u32, self.1.0 as u32, o.0.0 as u32, o.1.0 as u32);
        F2(
            F::reduce_u32(a * c + 3 * F::reduce_u32(b * d).0 as u32),
            F::reduce_u32(a * d + b * c),
        )
    }
    fn inv(self) -> Self {
        // (a + bu)^-1 = (a - bu) / (a^2 - 3 b^2); the norm is nonzero because 3 is a non-residue.
        let norm = (self.0 * self.0 - NR * self.1 * self.1).inv();
        F2(self.0 * norm, (F(0) - self.1) * norm)
    }
    fn point(i: usize) -> Self {
        assert!((1..=Self::MAX_POINTS).contains(&i));
        F2(F((i % Q as usize) as u16), F((i / Q as usize) as u16))
    }
    fn from_base(x: F) -> Self {
        F2(x, F(0))
    }
    fn scale(self, s: F) -> Self {
        F2(self.0 * s, self.1 * s)
    }
    fn limbs(self, out: &mut Vec<F>) {
        out.push(self.0);
        out.push(self.1);
    }
    fn from_limbs(l: &[F]) -> Self {
        F2(l[0], l[1])
    }
}

/// 12 bits per GF(3329) coefficient, the wire form of every share payload.
pub fn pack<E: Fe>(v: &[E]) -> Vec<u8> {
    let mut limbs = Vec::with_capacity(v.len() * E::LIMBS + 1);
    for x in v {
        x.limbs(&mut limbs);
    }
    let mut out = Vec::with_capacity((limbs.len() * 3).div_ceil(2));
    for pair in limbs.chunks(2) {
        let (x, y) = (pair[0].0, pair.get(1).map_or(0, |p| p.0));
        out.push(x as u8);
        out.push(((x >> 8) | (y << 4)) as u8);
        if pair.len() == 2 {
            out.push((y >> 4) as u8);
        }
    }
    out
}

/// Inverse of [`pack`] for exactly `count` elements; `None` unless the bytes are the canonical
/// packing of `count` elements.
pub fn unpack<E: Fe>(bytes: &[u8], count: usize) -> Option<Vec<E>> {
    let n = count * E::LIMBS;
    if bytes.len() != (n * 3).div_ceil(2) {
        return None;
    }
    let mut limbs = Vec::with_capacity(n + 1);
    for b in bytes.chunks(3) {
        let b1 = *b.get(1)? as u16;
        limbs.push(b[0] as u16 | ((b1 & 15) << 8));
        match b.get(2) {
            Some(&b2) => limbs.push((b1 >> 4) | ((b2 as u16) << 4)),
            None if b1 >> 4 != 0 => return None,
            None => {}
        }
    }
    if limbs.len() != n || limbs.iter().any(|&x| x >= Q) {
        return None;
    }
    let limbs: Vec<F> = limbs.into_iter().map(F).collect();
    Some(limbs.chunks(E::LIMBS).map(E::from_limbs).collect())
}

/// Uniform elements from SHAKE256 by rejection below `19 * 3329` (as `pqtr-mpc` samples).
pub fn sample<E: Fe>(parts: &[&[u8]], count: usize) -> Vec<E> {
    let need = count * E::LIMBS;
    // Acceptance is 63251 / 65536; 9 % headroom plus a constant fails with negligible probability,
    // and the loop extends the same stream if it does.
    let mut len = need * 2 + need / 5 + 64;
    loop {
        let mut buf = vec![0u8; len];
        pqtr_core::shake256(parts, &mut buf);
        let limbs: Vec<F> = buf
            .as_chunks::<2>()
            .0
            .iter()
            .map(|b| u16::from_le_bytes(*b))
            .filter(|&v| v < 19 * Q)
            .map(|v| F::reduce_u32(v as u32))
            .take(need)
            .collect();
        if limbs.len() == need {
            return limbs.chunks(E::LIMBS).map(E::from_limbs).collect();
        }
        len *= 2;
    }
}

/// `sum_k coeffs[k] x^k`.
pub fn eval<E: Fe>(coeffs: &[E], x: E) -> E {
    coeffs
        .iter()
        .rev()
        .fold(E::ZERO, |acc, &c| acc.mul(x).add(c))
}

/// Rank of a matrix given by rows.
pub fn rank<E: Fe>(mut rows: Vec<Vec<E>>) -> usize {
    let cols = rows.first().map_or(0, |r| r.len());
    let mut rank = 0;
    for c in 0..cols {
        let Some(p) = (rank..rows.len()).find(|&r| !rows[r][c].is_zero()) else {
            continue;
        };
        rows.swap(rank, p);
        let inv = rows[rank][c].inv();
        for r in rank + 1..rows.len() {
            if rows[r][c].is_zero() {
                continue;
            }
            let m = rows[r][c].mul(inv);
            let (top, bottom) = rows.split_at_mut(r);
            for (x, &y) in bottom[0][c..].iter_mut().zip(&top[rank][c..]) {
                *x = x.sub(m.mul(y));
            }
        }
        rank += 1;
        if rank == rows.len() {
            break;
        }
    }
    rank
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn three_is_a_non_residue() {
        // Euler's criterion: 3^((q-1)/2) = -1.
        assert_eq!(F(3).pow((Q - 1) / 2), F(Q - 1));
        assert!((1..Q).all(|c| F(c) * F(c) != F(3)));
    }

    #[test]
    fn quadratic_extension_is_a_field() {
        let xs: Vec<F2> = sample(&[b"f2-test"], 500);
        for w in xs.windows(3) {
            let (a, b, c) = (w[0], w[1], w[2]);
            assert_eq!(a.mul(b), b.mul(a));
            assert_eq!(a.mul(b).mul(c), a.mul(b.mul(c)));
            assert_eq!(a.mul(b.add(c)), a.mul(b).add(a.mul(c)));
            if !a.is_zero() {
                assert_eq!(a.mul(a.inv()), F2::ONE);
            }
        }
        // u^2 = 3, and the multiplication agrees with schoolbook reduction.
        assert_eq!(F2(F(0), F(1)).mul(F2(F(0), F(1))), F2(F(3), F(0)));
        let (a, b) = (F2(F(3328), F(3328)), F2(F(3328), F(3328)));
        assert_eq!(a.mul(b), F2(F(1) + F(3), F(2)));
    }

    #[test]
    fn points_are_distinct_and_nonzero() {
        let mut seen = std::collections::BTreeSet::new();
        for i in 1..=8000 {
            let p = F2::point(i);
            assert!(!p.is_zero());
            assert!(seen.insert((p.0.0, p.1.0)));
        }
        assert_eq!(F2::point(3329), F2(F(0), F(1)));
    }

    #[test]
    fn packing_round_trips_and_rejects_non_canonical() {
        for count in [0, 1, 2, 3, 7] {
            let v: Vec<F> = sample(&[b"pack", &[count as u8]], count);
            let b = pack(&v);
            assert_eq!(b.len(), (count * 3).div_ceil(2));
            assert_eq!(unpack::<F>(&b, count).unwrap(), v);
            let w: Vec<F2> = sample(&[b"pack2", &[count as u8]], count);
            let b = pack(&w);
            assert_eq!(b.len(), count * 3);
            assert_eq!(unpack::<F2>(&b, count).unwrap(), w);
        }
        assert!(unpack::<F>(&[0xff, 0x0f], 1).is_none()); // 4095 >= q
        assert!(unpack::<F>(&[0x01, 0x10], 1).is_none()); // stray high nibble
        assert!(unpack::<F>(&[0x01, 0x00, 0x00], 1).is_none()); // wrong length
    }
}
