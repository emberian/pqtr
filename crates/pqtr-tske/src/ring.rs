//! R_q = Z_q[X]/(X^256 + 1): the number-theoretic transform, the public
//! matrix, small samplers and bit packing.
use crate::field::{Cbd, Xof, add, from_i64, inv, mul, neg, pow, root_of_unity, sub};
use crate::params::{K, N, Q, Q_BITS};
use std::sync::LazyLock;

pub type Poly = [u32; N];
pub type PolyVec = [Poly; K];
/// Row-major, in the transform domain.
pub type Matrix = [[Poly; K]; K];

pub const ZERO: Poly = [0; N];

/// zetas[k] = psi^bitrev8(k) for a primitive 512th root of unity psi.
static ZETAS: LazyLock<[u32; N]> = LazyLock::new(|| {
    let psi = root_of_unity(2 * N as u64);
    std::array::from_fn(|k| pow(psi, (k as u8).reverse_bits() as u64))
});
static N_INV: LazyLock<u32> = LazyLock::new(|| inv(N as u32));

/// Forward negacyclic transform, in place. Products become coefficient-wise.
pub fn ntt(a: &mut Poly) {
    let z = &*ZETAS;
    let (mut k, mut len) = (1, N / 2);
    while len >= 1 {
        for start in (0..N).step_by(2 * len) {
            let zeta = z[k];
            k += 1;
            for j in start..start + len {
                let t = mul(zeta, a[j + len]);
                a[j + len] = sub(a[j], t);
                a[j] = add(a[j], t);
            }
        }
        len /= 2;
    }
}

pub fn intt(a: &mut Poly) {
    let z = &*ZETAS;
    let (mut k, mut len) = (N, 1);
    while len < N {
        for start in (0..N).step_by(2 * len) {
            k -= 1;
            let zeta = neg(z[k]);
            for j in start..start + len {
                let t = a[j];
                a[j] = add(t, a[j + len]);
                a[j + len] = mul(zeta, sub(t, a[j + len]));
            }
        }
        len *= 2;
    }
    let ninv = *N_INV;
    for x in a.iter_mut() {
        *x = mul(*x, ninv);
    }
}

/// The transpose of [ntt] as a linear map: <u, ntt(x)> = <ntt_transpose(u), x>.
/// It turns a functional on transform-domain values into one on coefficients.
pub fn ntt_transpose(a: &mut Poly) {
    let z = &*ZETAS;
    let mut len = 1;
    while len < N {
        let mut k = N / (2 * len);
        for start in (0..N).step_by(2 * len) {
            let zeta = z[k];
            k += 1;
            for j in start..start + len {
                let (u, w) = (a[j], a[j + len]);
                a[j] = add(u, w);
                a[j + len] = mul(zeta, sub(u, w));
            }
        }
        len *= 2;
    }
}

pub fn ntt_vec(v: &PolyVec) -> PolyVec {
    let mut out = *v;
    out.iter_mut().for_each(ntt);
    out
}

pub fn intt_vec(v: &PolyVec) -> PolyVec {
    let mut out = *v;
    out.iter_mut().for_each(intt);
    out
}

pub fn poly_add(a: &Poly, b: &Poly) -> Poly {
    std::array::from_fn(|i| add(a[i], b[i]))
}

pub fn poly_sub(a: &Poly, b: &Poly) -> Poly {
    std::array::from_fn(|i| sub(a[i], b[i]))
}

pub fn poly_mul_hat(a: &Poly, b: &Poly) -> Poly {
    std::array::from_fn(|i| mul(a[i], b[i]))
}

pub fn vec_add(a: &PolyVec, b: &PolyVec) -> PolyVec {
    std::array::from_fn(|i| poly_add(&a[i], &b[i]))
}

/// A s, all in the transform domain.
pub fn mat_vec(a: &Matrix, s: &PolyVec) -> PolyVec {
    std::array::from_fn(|r| {
        let mut acc = ZERO;
        for c in 0..K {
            acc = poly_add(&acc, &poly_mul_hat(&a[r][c], &s[c]));
        }
        acc
    })
}

/// A^T r, all in the transform domain.
pub fn mat_t_vec(a: &Matrix, r: &PolyVec) -> PolyVec {
    std::array::from_fn(|c| {
        let mut acc = ZERO;
        for row in 0..K {
            acc = poly_add(&acc, &poly_mul_hat(&a[row][c], &r[row]));
        }
        acc
    })
}

/// <a, b> in the transform domain.
pub fn inner_hat(a: &PolyVec, b: &PolyVec) -> Poly {
    let mut acc = ZERO;
    for i in 0..K {
        acc = poly_add(&acc, &poly_mul_hat(&a[i], &b[i]));
    }
    acc
}

/// The slot's public matrix, uniform in the transform domain.
pub fn expand_a(rho: &[u8; 32]) -> Matrix {
    std::array::from_fn(|r| {
        std::array::from_fn(|c| {
            let mut x = Xof::new(&[b"pqtr/tske/v1/A", rho, &[r as u8, c as u8]]);
            let v = x.fq_vec(N);
            std::array::from_fn(|i| v[i])
        })
    })
}

pub fn cbd_poly(x: &mut Xof, eta: Cbd) -> Poly {
    std::array::from_fn(|_| from_i64(x.cbd(eta) as i64))
}

pub fn cbd_vec(x: &mut Xof, eta: Cbd) -> PolyVec {
    std::array::from_fn(|_| cbd_poly(x, eta))
}

/// Squared Euclidean norm of the centered representatives.
pub fn norm2(vals: impl IntoIterator<Item = u32>) -> u64 {
    vals.into_iter()
        .map(|v| {
            let c = crate::field::center(v) as i64;
            (c * c) as u64
        })
        .sum()
}

/// Append `vals` at `bits` bits each, little-endian within the stream.
pub fn pack_bits(vals: impl IntoIterator<Item = u32>, bits: u32, out: &mut Vec<u8>) {
    let (mut acc, mut have) = (0u64, 0u32);
    for v in vals {
        debug_assert!(bits == 32 || v < 1 << bits);
        acc |= (v as u64) << have;
        have += bits;
        while have >= 8 {
            out.push(acc as u8);
            acc >>= 8;
            have -= 8;
        }
    }
    if have > 0 {
        out.push(acc as u8);
    }
}

/// Read `count` values of `bits` bits each, as [pack_bits] wrote them, and
/// advance past them. None if the input is too short.
pub fn unpack_bits(input: &mut &[u8], bits: u32, count: usize) -> Option<Vec<u32>> {
    let (packed, rest) = input.split_at_checked(packed_len(count, bits))?;
    *input = rest;
    let (mut acc, mut have) = (0u64, 0u32);
    let mut bytes = packed.iter();
    Some(
        (0..count)
            .map(|_| {
                while have < bits {
                    acc |= (*bytes.next().expect("length checked") as u64) << have;
                    have += 8;
                }
                let v = (acc & ((1u64 << bits) - 1)) as u32;
                acc >>= bits;
                have -= bits;
                v
            })
            .collect(),
    )
}

pub fn pack_fq(vals: &[u32], out: &mut Vec<u8>) {
    pack_bits(vals.iter().copied(), Q_BITS, out);
}

pub fn packed_len(count: usize, bits: u32) -> usize {
    (count * bits as usize).div_ceil(8)
}

pub fn flat(v: &PolyVec) -> impl Iterator<Item = u32> + '_ {
    v.iter().flat_map(|p| p.iter().copied())
}

pub fn vec_from_flat(vals: &[u32]) -> PolyVec {
    std::array::from_fn(|i| std::array::from_fn(|j| vals[i * N + j]))
}

pub fn all_reduced(vals: &[u32]) -> bool {
    vals.iter().all(|&v| v < Q)
}
