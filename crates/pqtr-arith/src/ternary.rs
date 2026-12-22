//! Matrices over `{-1, 0, +1}` acting on vectors of `Z_q`: the random
//! projections of verifiable short secret sharing.
//!
//! Entries are packed two bits each, low bits first: `00` is `+1`, `01` is
//! `-1`, `10` and `11` are `0`. The matrix is public; the vectors it acts on
//! are secret, and every function here does the same work whatever they hold.

use crate::simd;
use crate::zq62::{Zq62, csub};

/// The four entries of each packed byte.
static UNPACK: [[i8; 4]; 256] = {
    let mut table = [[0i8; 4]; 256];
    let mut b = 0;
    while b < 256 {
        let mut k = 0;
        while k < 4 {
            table[b][k] = match (b >> (2 * k)) & 3 {
                0 => 1,
                1 => -1,
                _ => 0,
            };
            k += 1;
        }
        b += 1;
    }
    table
};

/// Unpack `row.len()` entries from `row.len().div_ceil(4)` bytes.
pub fn unpack_row(packed: &[u8], row: &mut [i8]) {
    assert_eq!(packed.len(), row.len().div_ceil(4));
    let mut quads = row.chunks_exact_mut(4);
    for (quad, &b) in (&mut quads).zip(packed) {
        quad.copy_from_slice(&UNPACK[b as usize]);
    }
    let rest = quads.into_remainder();
    if let Some(&b) = packed.last() {
        let n = rest.len();
        rest.copy_from_slice(&UNPACK[b as usize][..n]);
    }
}

const LIMB: u32 = 31;
const LIMB_MASK: u64 = (1 << LIMB) - 1;

/// A secret vector split once for any number of rows: into two 31-bit
/// limbs for the portable code, or into byte planes (plane `p` holds byte
/// `p` of every entry) for the vector kernel.
pub struct Limbs {
    len: usize,
    repr: Repr,
}

enum Repr {
    Wide { lo: Vec<i32>, hi: Vec<i32> },
    Planes { planes: Vec<u8>, count: usize },
}

impl Limbs {
    /// Every entry of `x` must be below `2^62`; reduced elements are.
    pub fn new(x: &[u64]) -> Self {
        Self::with_bits(x, 2 * LIMB)
    }

    /// For entries below `2^bits` (`bits <= 62`), such as reduced elements
    /// modulo a `bits`-bit `q`: fewer planes for a smaller modulus.
    pub fn with_bits(x: &[u64], bits: u32) -> Self {
        assert!(bits <= 2 * LIMB);
        assert!(x.iter().fold(0, |acc, &v| acc | v) >> bits == 0);
        let repr = if simd::ternary_planes_available() {
            let count = bits.div_ceil(8).max(1) as usize;
            let mut planes = vec![0u8; count * x.len()];
            for (p, plane) in planes.chunks_exact_mut(x.len().max(1)).enumerate() {
                for (b, &v) in plane.iter_mut().zip(x) {
                    *b = (v >> (8 * p)) as u8;
                }
            }
            Repr::Planes { planes, count }
        } else {
            Repr::Wide {
                lo: x.iter().map(|&v| (v & LIMB_MASK) as i32).collect(),
                hi: x.iter().map(|&v| (v >> LIMB) as i32).collect(),
            }
        };
        Self { len: x.len(), repr }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// `sum_i row[i] * x[i]` as an exact integer.
    fn dot(&self, row: &[i8]) -> i128 {
        match &self.repr {
            Repr::Planes { planes, count } => simd::ternary_dot_planes(row, planes, *count)
                .unwrap_or_else(|| dot_planes_portable(row, planes, *count)),
            Repr::Wide { lo, hi } => {
                let (mut l, mut h) = (0i64, 0i64);
                for ((&r, &a), &b) in row.iter().zip(lo).zip(hi) {
                    l += r as i64 * a as i64;
                    h += r as i64 * b as i64;
                }
                l as i128 + ((h as i128) << LIMB)
            }
        }
    }
}

fn dot_planes_portable(row: &[i8], planes: &[u8], count: usize) -> i128 {
    let len = row.len();
    (0..count)
        .map(|p| {
            let plane = &planes[p * len..(p + 1) * len];
            let sum: i64 = row
                .iter()
                .zip(plane)
                .map(|(&r, &b)| r as i64 * b as i64)
                .sum();
            (sum as i128) << (8 * p)
        })
        .sum()
}

impl Drop for Limbs {
    fn drop(&mut self) {
        // Best effort: the limbs are a copy of a secret vector.
        match &mut self.repr {
            Repr::Wide { lo, hi } => {
                lo.fill(0);
                hi.fill(0);
                std::hint::black_box((lo, hi));
            }
            Repr::Planes { planes, .. } => {
                planes.fill(0);
                std::hint::black_box(planes);
            }
        }
    }
}

/// `<row, x> mod q` for a row of entries in `{-1, 0, 1}`, reduced `x` and a
/// row of at most `2^31` entries
/// (and at most `2^bits` of them, which only matters for a modulus below
/// `2^31`).
pub fn row_dot(zq: Zq62, row: &[i8], x: &Limbs) -> u64 {
    assert_eq!(row.len(), x.len());
    // Each limb sum stays below 2^31 * 2^31, and the whole sum below
    // len * q <= q * 2^bits, the range of `reduce_wide`.
    assert!(row.len() as u64 <= 1 << zq.bits().min(31));
    // Reduce the absolute value and restore the sign.
    let total = x.dot(row);
    let sign = (total >> 127) as u128;
    let abs = ((total as u128) ^ sign).wrapping_sub(sign);
    let r = zq.reduce_wide(abs);
    // -r mod q is q - r, or 0 when r is 0.
    let neg = csub(zq.q - r, zq.q);
    let pick = sign as u64;
    (neg & pick) | (r & !pick)
}

/// `R x mod q` for the row-major matrix `mat` of `dim` columns.
pub fn apply(zq: Zq62, mat: &[i8], dim: usize, x: &[u64]) -> Vec<u64> {
    assert_eq!(x.len(), dim);
    assert!(dim > 0 && mat.len().is_multiple_of(dim));
    let limbs = Limbs::with_bits(x, zq.bits());
    mat.chunks_exact(dim)
        .map(|row| row_dot(zq, row, &limbs))
        .collect()
}

/// The products `R x_m` of one matrix with many vectors, built up one
/// column of `R` at a time.
///
/// A dealer that shares `dim` coordinates at degree `deg` holds, for each
/// coordinate `c`, the `deg + 1` coefficients of its sharing polynomial, and
/// needs `R x_m` for the vector `x_m` of the `m`-th coefficients (it
/// publishes them blinded). Feeding the coordinates in turn costs one
/// addition per nonzero entry of `R` and coefficient, on consecutive memory,
/// where a product per `m` costs a pass over the whole matrix.
///
/// The products are as secret as the vectors until they are blinded: they
/// are overwritten when the accumulator is dropped, and what
/// [Accumulator::into_rows] hands out is the caller's to erase.
pub struct Accumulator {
    zq: Zq62,
    rows: usize,
    width: usize,
    /// `rows` rows of `width` reduced values: `acc[j * width + m] = (R x_m)[j]`
    /// over the columns fed so far.
    acc: Vec<u64>,
    negated: Vec<u64>,
}

impl Accumulator {
    pub fn new(zq: Zq62, rows: usize, width: usize) -> Self {
        Self {
            zq,
            rows,
            width,
            acc: vec![0; rows * width],
            negated: vec![0; width],
        }
    }

    /// Add `column[j] * values[m]` to entry `(j, m)` for every row `j`.
    /// `values` are reduced; `column` is one column of the public matrix.
    pub fn feed(&mut self, column: impl IntoIterator<Item = i8>, values: &[u64]) {
        assert_eq!(values.len(), self.width);
        let q = self.zq.q;
        // q - v is in (0, q]; adding it and reducing subtracts v.
        for (n, &v) in self.negated.iter_mut().zip(values) {
            *n = q - v;
        }
        let mut column = column.into_iter();
        for row in self.acc.chunks_exact_mut(self.width) {
            let addend = match column.next().expect("one sign per row") {
                0 => continue,
                1 => values,
                _ => &self.negated[..],
            };
            if !simd::add_mod_u64(q, row, addend) {
                for (a, &v) in row.iter_mut().zip(addend) {
                    *a = csub(*a + v, q);
                }
            }
        }
        assert!(column.next().is_none(), "one sign per row");
    }

    /// Row `j`: `(R x_m)[j]` for each `m`.
    pub fn row(&self, j: usize) -> &[u64] {
        &self.acc[j * self.width..(j + 1) * self.width]
    }

    pub fn rows(&self) -> usize {
        self.rows
    }

    pub fn into_rows(mut self) -> Vec<u64> {
        std::mem::take(&mut self.acc)
    }

    /// Overwrite the sums and the negated values with zeros. Best effort, as
    /// for [Limbs]: `black_box` asks the compiler to keep the writes, which
    /// it does in practice and does not promise, and copies outside these
    /// two buffers (registers, the stack, the caller's inputs) are not reached.
    fn wipe(&mut self) {
        self.acc.fill(0);
        self.negated.fill(0);
        std::hint::black_box((&self.acc, &self.negated));
    }
}

impl Drop for Accumulator {
    fn drop(&mut self) {
        self.wipe();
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

    const Q: u64 = (1 << 62) - 57; // odd; primality is not used here

    fn reference(row: &[i8], x: &[u64], q: u64) -> u64 {
        let mut total = 0i128;
        for (&r, &v) in row.iter().zip(x) {
            total += r as i128 * v as i128;
        }
        total.rem_euclid(q as i128) as u64
    }

    #[test]
    fn unpack_follows_the_two_bit_code() {
        let mut next = rng(1);
        for len in [0usize, 1, 3, 4, 5, 63, 64, 4096] {
            let packed: Vec<u8> = (0..len.div_ceil(4)).map(|_| next() as u8).collect();
            let mut row = vec![9i8; len];
            unpack_row(&packed, &mut row);
            for (c, &got) in row.iter().enumerate() {
                let want = match (packed[c >> 2] >> ((c & 3) * 2)) & 3 {
                    0 => 1,
                    1 => -1,
                    _ => 0,
                };
                assert_eq!(got, want);
            }
        }
    }

    #[test]
    fn apply_matches_wide_integers() {
        let mut next = rng(2);
        for q in [Q, (1 << 51) + 21, (1 << 61) - 1] {
            let zq = Zq62::new(q);
            for dim in [1usize, 2, 17, 1000] {
                let rows = 9;
                let mut mat: Vec<i8> = (0..rows * dim)
                    .map(|_| [1, -1, 0, 0][(next() & 3) as usize])
                    .collect();
                // All of one sign, and the largest values, in the first rows.
                mat[..dim].fill(1);
                if rows > 1 {
                    mat[dim..2 * dim].fill(-1);
                }
                let x: Vec<u64> = (0..dim)
                    .map(|i| if i % 2 == 0 { q - 1 } else { next() % q })
                    .collect();
                let got = apply(zq, &mat, dim, &x);
                for (j, row) in mat.chunks_exact(dim).enumerate() {
                    assert_eq!(got[j], reference(row, &x, q));
                }
                assert_eq!(apply(zq, &mat, dim, &vec![0; dim]), vec![0; rows]);
            }
        }
    }

    #[test]
    fn every_layout_gives_the_same_sum() {
        let mut next = rng(4);
        for (bits, len) in [
            (62u32, 8192usize),
            (61, 1000),
            (20, 4097),
            (12, 33),
            (62, 31),
            (8, 2),
            (62, 0),
        ] {
            let x: Vec<u64> = (0..len)
                .map(|i| {
                    if i % 3 == 0 {
                        (1 << bits) - 1
                    } else {
                        next() >> (64 - bits)
                    }
                })
                .collect();
            let mut row: Vec<i8> = (0..len)
                .map(|_| [1, -1, 0, 0][(next() & 3) as usize])
                .collect();
            // A long run of one sign, to fill the 16-bit partial sums.
            for r in row.iter_mut().take(len / 2) {
                *r = 1;
            }
            let want: i128 = row
                .iter()
                .zip(&x)
                .map(|(&r, &v)| r as i128 * v as i128)
                .sum();
            let wide = Limbs {
                len,
                repr: Repr::Wide {
                    lo: x.iter().map(|&v| (v & LIMB_MASK) as i32).collect(),
                    hi: x.iter().map(|&v| (v >> LIMB) as i32).collect(),
                },
            };
            assert_eq!(wide.dot(&row), want);
            let count = bits.div_ceil(8) as usize;
            let planes: Vec<u8> = (0..count)
                .flat_map(|p| x.iter().map(move |&v| (v >> (8 * p)) as u8))
                .collect();
            assert_eq!(dot_planes_portable(&row, &planes, count), want);
            if let Some(fast) = simd::ternary_dot_planes(&row, &planes, count) {
                assert_eq!(fast, want, "bits {bits} len {len}");
            }
            assert_eq!(Limbs::with_bits(&x, bits).dot(&row), want);
            assert_eq!(Limbs::new(&x).dot(&row), want);
        }
    }

    #[test]
    fn accumulator_matches_apply() {
        let mut next = rng(3);
        let zq = Zq62::new(Q);
        let (rows, dim, width) = (7usize, 40usize, 13usize);
        let mat: Vec<i8> = (0..rows * dim)
            .map(|_| [1, -1, 0, 0][(next() & 3) as usize])
            .collect();
        // coeffs[c][m]
        let coeffs: Vec<Vec<u64>> = (0..dim)
            .map(|c| {
                (0..width)
                    .map(|m| {
                        if (c + m) % 7 == 0 {
                            0
                        } else if (c + m) % 5 == 0 {
                            Q - 1
                        } else {
                            next() % Q
                        }
                    })
                    .collect()
            })
            .collect();
        let mut acc = Accumulator::new(zq, rows, width);
        for (c, vals) in coeffs.iter().enumerate() {
            acc.feed((0..rows).map(|j| mat[j * dim + c]), vals);
        }
        for m in 0..width {
            let x: Vec<u64> = coeffs.iter().map(|v| v[m]).collect();
            let want = apply(zq, &mat, dim, &x);
            for j in 0..rows {
                assert_eq!(acc.row(j)[m], want[j]);
            }
        }
        // What `drop` runs leaves neither the sums nor the negated values.
        assert!(acc.acc.iter().any(|&v| v != 0) && acc.negated.iter().any(|&v| v != 0));
        acc.wipe();
        assert_eq!(acc.acc, vec![0; rows * width]);
        assert_eq!(acc.negated, vec![0; width]);
    }
}
