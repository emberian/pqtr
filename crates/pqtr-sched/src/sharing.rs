//! Shamir sharing with sixteen independent polynomials over GF(2^16).
//! Coordinates are one-based child positions of a threshold gate. Each
//! 32-byte value contains sixteen little-endian field elements. Callers
//! supply the nonconstant coefficients; the envelope derives them from the
//! message key so that any opener can recompute every share.

use crate::Error;
use zeroize::Zeroizing;

pub(crate) type Word = [u8; 32];
/// Every nonzero field element is a coordinate.
pub(crate) const MAX_X: usize = u16::MAX as usize;

// Polynomial basis modulo X^16 + X^12 + X^3 + X + 1. Shift and
// conditionally reduce via a mask. Fixed work, no lookup tables.
#[inline(always)]
fn double(a: u16) -> u16 {
    (a << 1) ^ (0x100b & 0u16.wrapping_sub(a >> 15))
}

#[inline(always)]
pub(crate) fn mul(mut a: u16, mut b: u16) -> u16 {
    let mut z = 0;
    for _ in 0..16 {
        z ^= a & 0u16.wrapping_sub(b & 1);
        a = double(a);
        b >>= 1;
    }
    z
}

// a^(2^16 - 2), only called for nonzero public denominators.
pub(crate) fn inverse(a: u16) -> u16 {
    let mut r = a;
    for _ in 1..15 {
        r = mul(mul(r, r), a);
    }
    mul(r, r)
}

#[inline]
fn limb(word: &Word, i: usize) -> u16 {
    u16::from_le_bytes([word[2 * i], word[2 * i + 1]])
}

/// Evaluate the polynomial with constant term `key` and the given
/// nonconstant coefficients at x = 1..=n. The threshold is `coeffs.len() + 1`.
pub(crate) fn split(key: &Word, coeffs: &[Word], n: usize) -> Result<Zeroizing<Vec<Word>>, Error> {
    let t = coeffs.len() + 1;
    if !(1..=n).contains(&t) || n > MAX_X {
        return Err(Error::InvalidAccess);
    }
    let mut shares = Zeroizing::new(vec![[0u8; 32]; n]);
    for (i, share) in shares.iter_mut().enumerate() {
        evaluate(key, coeffs, (i + 1) as u16, share);
    }
    Ok(shares)
}

/// One evaluation at a public nonzero x.
pub(crate) fn evaluate(key: &Word, coeffs: &[Word], x: u16, out: &mut Word) {
    let t = coeffs.len() + 1;
    let top = |i: usize| if i == 0 { key } else { &coeffs[i - 1] };
    let mut lanes = Zeroizing::new([0u16; 16]);
    let mut input = Zeroizing::new([0u16; 16]);
    // Every Horner step multiplies sixteen elements by the same public x.
    // Precompute x times each basis element once. The secret bits only
    // mask values, never select memory addresses.
    let mut multiples = [x; 16];
    for k in 1..16 {
        multiples[k] = double(multiples[k - 1]);
    }
    for k in 0..16 {
        lanes[k] = limb(top(t - 1), k);
    }
    for c in (0..t - 1).rev().map(top) {
        *input = *lanes;
        for k in 0..16 {
            lanes[k] = limb(c, k);
        }
        for (bit, &m) in multiples.iter().enumerate() {
            for k in 0..16 {
                let mask = 0u16.wrapping_sub((input[k] >> bit) & 1);
                lanes[k] ^= m & mask;
            }
        }
    }
    for k in 0..16 {
        out[2 * k..2 * k + 2].copy_from_slice(&lanes[k].to_le_bytes());
    }
}

pub(crate) fn reconstruct(points: &[(u16, Word)], t: usize) -> Result<Zeroizing<Word>, Error> {
    if !(1..=MAX_X).contains(&t) || points.len() > MAX_X {
        return Err(Error::InvalidAccess);
    }
    let mut xs: Vec<u16> = points.iter().map(|p| p.0).collect();
    xs.sort_unstable();
    if xs.first() == Some(&0) || xs.windows(2).any(|w| w[0] == w[1]) {
        return Err(Error::InvalidAccess);
    }
    let points = points.get(..t).ok_or(Error::InsufficientReleases)?;

    // L_i(0) = product_j x_j / (x_i * product_{j != i} (x_i XOR x_j)).
    // Compute all public denominators in parallel, sharing the numerator.
    let xs: Vec<u16> = points.iter().map(|p| p.0).collect();
    let mut denominators = xs.clone();
    let mut numerator = 1;
    for &x in &xs {
        numerator = mul(numerator, x);
        for (den, &y) in denominators.iter_mut().zip(&xs) {
            *den = mul(*den, (x ^ y).max(1));
        }
    }

    let mut key = Zeroizing::new([0u8; 32]);
    for ((_, share), den) in points.iter().zip(denominators) {
        let weight = mul(numerator, inverse(den));
        for k in 0..16 {
            let v = limb(&key, k) ^ mul(limb(share, k), weight);
            key[2 * k..2 * k + 2].copy_from_slice(&v.to_le_bytes());
        }
    }
    Ok(key)
}

/// Rank over GF(2) of the given columns, each a bit vector of at most 128 rows.
#[cfg(test)]
pub(crate) fn gf2_rank(columns: &[u128]) -> usize {
    let mut basis: Vec<u128> = Vec::new();
    for &c in columns {
        let mut v = c;
        for &b in &basis {
            v = v.min(v ^ b);
        }
        if v != 0 {
            basis.push(v);
            basis.sort_unstable_by(|a, b| b.cmp(a));
        }
    }
    basis.len()
}

/// The word whose limb 0 is `1 << bit` and whose other limbs are zero.
#[cfg(test)]
pub(crate) fn unit(bit: usize) -> Word {
    let mut w = [0; 32];
    w[..2].copy_from_slice(&(1u16 << bit).to_le_bytes());
    w
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn every_nonzero_element_is_invertible() {
        assert_eq!(mul(0x8000, 2), 0x100b);
        for a in 1..=u16::MAX {
            assert_eq!(mul(a, inverse(a)), 1, "a = {a}");
        }
    }

    #[test]
    fn invalid_parameters_and_repeated_points_fail() {
        let key = [0; 32];
        for (n, t) in [(0, 1), (5, 6), (MAX_X + 1, 2)] {
            assert!(matches!(
                split(&key, &vec![[1; 32]; t - 1], n),
                Err(Error::InvalidAccess)
            ));
        }
        for (x, y) in [(0, 1), (1, 1), (7, 7)] {
            assert!(matches!(
                reconstruct(&[(x, key), (y, key)], 2),
                Err(Error::InvalidAccess)
            ));
        }
        assert!(matches!(reconstruct(&[], 0), Err(Error::InvalidAccess)));
    }

    #[test]
    fn full_width_coordinates() {
        let key = [0x97; 32];
        let coeffs = [[0x13; 32], [0xa5; 32], [0x5c; 32]];
        let shares = split(&key, &coeffs, MAX_X).unwrap();
        let points = [65535u16, 4097, 256, 1].map(|x| (x, shares[usize::from(x) - 1]));
        assert_eq!(*reconstruct(&points, 4).unwrap(), key);
    }

    /// The exposed limb-0 bits at `xs` as a GF(2)-linear function of the
    /// key and coefficient bits, evaluated through `split` itself.
    fn exposure(xs: &[u16], t: usize) -> (Vec<u128>, Vec<u128>) {
        let column = |key: &Word, coeffs: &[Word]| {
            xs.iter().enumerate().fold(0u128, |acc, (row, &x)| {
                let mut share = [0; 32];
                evaluate(key, coeffs, x, &mut share);
                acc | u128::from(limb(&share, 0)) << (16 * row)
            })
        };
        let zero = vec![[0; 32]; t - 1];
        let key_cols = (0..16).map(|b| column(&unit(b), &zero)).collect();
        let mut rand_cols = Vec::new();
        for i in 0..t - 1 {
            for b in 0..16 {
                let mut coeffs = zero.clone();
                coeffs[i] = unit(b);
                rand_cols.push(column(&[0; 32], &coeffs));
            }
        }
        (key_cols, rand_cols)
    }

    /// Perfect privacy, computed exactly: for uniform coefficients the
    /// shares at any t-1 positions are uniform for every key, because the
    /// coefficient-to-share map has full rank. At t positions the key bits
    /// leave the span of the coefficient bits, so t shares determine it.
    #[test]
    fn subthreshold_shares_are_independent_of_the_key() {
        for (t, xs) in [
            (2, &[1u16][..]),
            (2, &[65535]),
            (3, &[2, 9]),
            (4, &[1, 2, 3]),
            (5, &[4096, 3, 77, 1000]),
            (8, &[1, 2, 3, 4, 5, 6, 7]),
            (9, &[1, 300, 301, 302, 9000, 9001, 40000, 65535]),
        ] {
            let (key_cols, rand_cols) = exposure(xs, t);
            assert_eq!(gf2_rank(&rand_cols), 16 * (t - 1), "t = {t}, xs = {xs:?}");
            let all: Vec<_> = rand_cols.iter().chain(&key_cols).copied().collect();
            assert_eq!(gf2_rank(&all), gf2_rank(&rand_cols));
            // One more position: the key is no longer hidden.
            if xs.len() < 8 {
                let fresh = (1..=u16::MAX).find(|x| !xs.contains(x)).unwrap();
                let more: Vec<u16> = xs.iter().copied().chain([fresh]).collect();
                let (key_cols, rand_cols) = exposure(&more, t);
                let all: Vec<_> = rand_cols.iter().chain(&key_cols).copied().collect();
                assert_eq!(gf2_rank(&all), gf2_rank(&rand_cols) + 16);
            }
        }
    }

    proptest! {
        #[test]
        fn arbitrary_subsets(
            key in any::<Word>(),
            coeffs in prop::collection::vec(any::<Word>(), 0..32),
            order in prop::collection::vec(any::<u32>(), 32..33),
            extra in 0usize..32,
        ) {
            let t = coeffs.len() + 1;
            let n = t + extra % (33 - t);
            let shares = split(&key, &coeffs, n).unwrap();
            let mut xs: Vec<_> = (0..n).collect();
            xs.sort_by_key(|&i| order[i]);
            let points: Vec<_> = xs.iter().map(|&i| ((i + 1) as u16, shares[i])).collect();
            prop_assert!(matches!(
                reconstruct(&points[..t - 1], t), Err(Error::InsufficientReleases)
            ));
            prop_assert_eq!(*reconstruct(&points[..t], t).unwrap(), key);
            prop_assert_eq!(*reconstruct(&points, t).unwrap(), key);
            if t > 1 {
                // Interpolating t-1 shares as if the threshold were t-1 misses
                // the key unless the top coefficient is zero in every limb.
                let low = *reconstruct(&points[..t - 1], t - 1).unwrap();
                prop_assert_eq!(low == key, coeffs[t - 2] == [0; 32]);
            }
        }
    }
}
