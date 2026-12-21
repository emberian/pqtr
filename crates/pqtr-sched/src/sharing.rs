//! Shamir sharing with sixteen independent polynomials over GF(2^16).
//! Coordinates are one-based positions in the ordered access list. Each
//! 32-byte value contains sixteen little-endian field elements.

use crate::Error;
use zeroize::Zeroizing;

type Word = [u8; 32];
const MAX_X: usize = 4096;

// Polynomial basis modulo X^16 + X^12 + X^3 + X + 1. Shift and
// conditionally reduce via a mask. Fixed work, no lookup tables.
#[inline(always)]
fn double(a: u16) -> u16 {
    (a << 1) ^ (0x100b & 0u16.wrapping_sub(a >> 15))
}

#[inline(always)]
fn mul(mut a: u16, mut b: u16) -> u16 {
    let mut z = 0;
    for _ in 0..16 {
        z ^= a & 0u16.wrapping_sub(b & 1);
        a = double(a);
        b >>= 1;
    }
    z
}

// a^(2^16 - 2), only called for nonzero public denominators.
fn inverse(a: u16) -> u16 {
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

pub(crate) fn split(key: &Word, n: usize, t: usize) -> Result<Zeroizing<Vec<Word>>, Error> {
    if !(1..=n).contains(&t) || n > MAX_X {
        return Err(Error::InvalidAccess);
    }

    // Sample each nonconstant coefficient independently and uniformly,
    // including zero. One OS request for the full coefficient matrix.
    let mut coeffs = Zeroizing::new(vec![[0u8; 32]; t]);
    coeffs[0] = *key;
    if t > 1 {
        getrandom::fill(coeffs[1..].as_flattened_mut()).map_err(|_| Error::Random)?;
    }

    let mut shares = Zeroizing::new(vec![[0u8; 32]; n]);
    let mut lanes = Zeroizing::new([0u16; 16]);
    let mut input = Zeroizing::new([0u16; 16]);
    for (i, share) in shares.iter_mut().enumerate() {
        let x = (i + 1) as u16;
        // Every Horner step multiplies sixteen elements by the same
        // public x. Precompute x times each basis element once. The
        // secret bits only mask values, never select memory addresses.
        let mut multiples = [x; 16];
        for k in 1..16 {
            multiples[k] = double(multiples[k - 1]);
        }
        for k in 0..16 {
            lanes[k] = limb(&coeffs[t - 1], k);
        }
        for c in coeffs[..t - 1].iter().rev() {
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
            share[2 * k..2 * k + 2].copy_from_slice(&lanes[k].to_le_bytes());
        }
    }
    Ok(shares)
}

pub(crate) fn reconstruct(points: &[(u16, Word)], t: usize) -> Result<Zeroizing<Word>, Error> {
    if !(1..=MAX_X).contains(&t) || points.len() > MAX_X {
        return Err(Error::InvalidAccess);
    }
    let mut seen = [false; MAX_X + 1];
    for &(x, _) in points {
        if x == 0 || usize::from(x) > MAX_X || seen[usize::from(x)] {
            return Err(Error::InvalidAccess);
        }
        seen[usize::from(x)] = true;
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
        for (n, t) in [(0, 0), (1, 0), (5, 6), (4097, 2)] {
            assert!(matches!(split(&key, n, t), Err(Error::InvalidAccess)));
        }
        for (x, y) in [(0, 1), (1, 1), (1, 4097)] {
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
        let shares = split(&key, MAX_X, 4).unwrap();
        let points = [4096u16, 257, 256, 1].map(|x| (x, shares[usize::from(x) - 1]));
        assert_eq!(*reconstruct(&points, 4).unwrap(), key);
    }

    proptest! {
        #[test]
        fn arbitrary_subsets(
            key in any::<Word>(),
            order in prop::collection::vec(any::<u32>(), 1..33),
            choice in 0usize..32,
        ) {
            let n = order.len();
            let t = 1 + choice % n;
            let shares = split(&key, n, t).unwrap();
            let mut xs: Vec<_> = (0..n).collect();
            xs.sort_by_key(|&i| order[i]);
            let points: Vec<_> = xs.iter().map(|&i| ((i+1) as u16, shares[i])).collect();
            prop_assert!(matches!(
                reconstruct(&points[..t - 1], t), Err(Error::InsufficientReleases)
            ));
            prop_assert_eq!(*reconstruct(&points[..t], t).unwrap(), key);
            prop_assert_eq!(*reconstruct(&points, t).unwrap(), key);
        }
    }
}
