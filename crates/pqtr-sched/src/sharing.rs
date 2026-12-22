//! Shamir sharing with sixteen independent polynomials over GF(2^16).
//! Coordinates are one-based child positions of a threshold gate. Each
//! 32-byte value contains sixteen little-endian field elements. Callers
//! supply the nonconstant coefficients; the envelope derives them from the
//! message key so that any opener can recompute every share.

use crate::Error;
use pqtr_arith::gf16::{self, Factor};
use zeroize::Zeroizing;

pub(crate) type Word = [u8; 32];
/// Every nonzero field element is a coordinate.
pub(crate) const MAX_X: usize = u16::MAX as usize;

fn limbs(word: &Word) -> Zeroizing<[u16; 16]> {
    Zeroizing::new(std::array::from_fn(|k| {
        u16::from_le_bytes([word[2 * k], word[2 * k + 1]])
    }))
}

fn put(limbs: &[u16; 16], out: &mut Word) {
    for (k, limb) in limbs.iter().enumerate() {
        out[2 * k..2 * k + 2].copy_from_slice(&limb.to_le_bytes());
    }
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

/// One evaluation at a public nonzero x, by Horner's rule on the sixteen
/// polynomials at once.
pub(crate) fn evaluate(key: &Word, coeffs: &[Word], x: u16, out: &mut Word) {
    let factor = Factor::new(x);
    let mut descending = coeffs.iter().rev().chain([key]);
    let mut acc = limbs(descending.next().unwrap_or(key));
    for c in descending {
        factor.horner_step(&mut *acc, &*limbs(c));
    }
    put(&acc, out);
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

    let xs: Vec<u16> = points.iter().map(|p| p.0).collect();
    let weights = gf16::lagrange(&xs, 0).ok_or(Error::InvalidAccess)?;
    let shares = Zeroizing::new(points.iter().map(|p| *limbs(&p.1)).collect::<Vec<_>>());
    let mut key = Zeroizing::new([0u8; 32]);
    put(&Zeroizing::new(gf16::combine(&weights, &*shares)), &mut key);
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

    /// SHA3-256 of the shares, concatenated, that this crate's own
    /// arithmetic produced before the field moved to pqtr-arith. The key and
    /// coefficients are the output of SHAKE256 on a label with (t, n) in it.
    #[test]
    fn shares_are_pinned() {
        for (t, n, digest) in [
            (
                1usize,
                1usize,
                "b17fc9a8b6d43cf7e97a655307743b14b558c7eabf896ade1639ff39eb06aa3b",
            ),
            (
                2,
                3,
                "7e14ac90bd82854ee1dc5951cc21ccb91afb5b19d214d209799d016529abdc5c",
            ),
            (
                5,
                7,
                "674ad60ae6345e7dc9699dbf0afec623ba51976bda0a060a0fbb2ff936b617e2",
            ),
            (
                34,
                100,
                "fab8804b8c087b22022f51378a82b78ed3acafb3e00f871ca34660b317505cf9",
            ),
            (
                667,
                2000,
                "270cf275d881d5be0cbb122e32f000a44e74ac737f32d23fcb77ffbe7d569e79",
            ),
            (
                4,
                65535,
                "56a63a27ec7c2b98deadc7ae01bebbe621e0d56ca89d72db2c98634fc1cb7761",
            ),
        ] {
            let mut bytes = vec![0; 32 * t];
            pqtr_core::shake256(&[format!("pqtr split pin {t} {n}").as_bytes()], &mut bytes);
            let (rows, _) = bytes.as_chunks::<32>();
            let shares = split(&rows[0], &rows[1..], n).unwrap();
            let got = pqtr_core::sha3_256(&[shares.as_flattened()]);
            let got: String = got.iter().map(|b| format!("{b:02x}")).collect();
            assert_eq!(got, digest, "({t}, {n})");
            for from in 0..3 {
                let points: Vec<(u16, Word)> = (0..t)
                    .map(|i| (from + i * (n / t)) % n)
                    .map(|i| ((i + 1) as u16, shares[i]))
                    .collect();
                assert_eq!(*reconstruct(&points, t).unwrap(), rows[0], "({t}, {n})");
            }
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
                acc | u128::from(limbs(&share)[0]) << (16 * row)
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
