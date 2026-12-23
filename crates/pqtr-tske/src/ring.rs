//! R_q = Z_q[X]/(X^256 + 1): the number-theoretic transform, the public
//! matrix, small samplers and bit packing.
use crate::field::{Cbd, Xof, ZQ, add, from_i64, mul, pow, root_of_unity, sub};
use crate::params::{K, N, Q, Q_BITS};
use pqtr_arith::zq32::Ntt32;
use std::sync::LazyLock;

pub type Poly = [u32; N];
pub type PolyVec = Vec<Poly>;
/// Row-major, in the transform domain.
pub type Matrix = Vec<Vec<Poly>>;

pub const ZERO: Poly = [0; N];

pub fn zero_vec(k: usize) -> PolyVec {
    vec![ZERO; k]
}

/// zetas[k] = psi^bitrev8(k) for a primitive 512th root of unity psi.
static ZETAS: LazyLock<[u32; N]> = LazyLock::new(|| {
    let psi = root_of_unity(2 * N as u64);
    std::array::from_fn(|k| pow(psi, (k as u8).reverse_bits() as u64))
});
/// The complete transform of degree N with the same root: its tables are
/// the zetas above.
static NTT: LazyLock<Ntt32> =
    LazyLock::new(|| Ntt32::new(Q, N, N.trailing_zeros(), root_of_unity(2 * N as u64)));

/// Forward negacyclic transform, in place. Products become coefficient-wise.
pub fn ntt(a: &mut Poly) {
    NTT.forward(a);
}

pub fn intt(a: &mut Poly) {
    NTT.inverse(a);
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

pub fn ntt_vec(v: &[Poly]) -> PolyVec {
    let mut out = v.to_vec();
    out.iter_mut().for_each(ntt);
    out
}

pub fn intt_vec(v: &[Poly]) -> PolyVec {
    let mut out = v.to_vec();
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
    let mut out = *a;
    ZQ.mul_lanes(&mut out, b);
    out
}

pub fn vec_add(a: &[Poly], b: &[Poly]) -> PolyVec {
    assert_eq!(a.len(), b.len());
    a.iter().zip(b).map(|(x, y)| poly_add(x, y)).collect()
}

pub fn vec_sub(a: &[Poly], b: &[Poly]) -> PolyVec {
    assert_eq!(a.len(), b.len());
    a.iter().zip(b).map(|(x, y)| poly_sub(x, y)).collect()
}

/// A s, all in the transform domain.
pub fn mat_vec(a: &Matrix, s: &[Poly]) -> PolyVec {
    let k = a.len();
    assert_eq!(s.len(), k);
    (0..k)
        .map(|r| {
            let mut acc = ZERO;
            for c in 0..k {
                ZQ.mul_add_lanes(&mut acc, &a[r][c], &s[c]);
            }
            acc
        })
        .collect()
}

/// A^T r, all in the transform domain.
pub fn mat_t_vec(a: &Matrix, r: &[Poly]) -> PolyVec {
    let k = a.len();
    assert_eq!(r.len(), k);
    (0..k)
        .map(|c| {
            let mut acc = ZERO;
            for row in 0..k {
                ZQ.mul_add_lanes(&mut acc, &a[row][c], &r[row]);
            }
            acc
        })
        .collect()
}

/// <a, b> in the transform domain.
pub fn inner_hat(a: &[Poly], b: &[Poly]) -> Poly {
    assert_eq!(a.len(), b.len());
    let mut acc = ZERO;
    for i in 0..a.len() {
        ZQ.mul_add_lanes(&mut acc, &a[i], &b[i]);
    }
    acc
}

/// The slot's public matrix, uniform in the transform domain.
pub fn expand_a(rho: &[u8; 32]) -> Matrix {
    expand_a_rank(rho, K)
}

/// The slot's `k x k` public matrix, uniform in the transform domain.
pub fn expand_a_rank(rho: &[u8; 32], k: usize) -> Matrix {
    (0..k)
        .map(|r| {
            (0..k)
                .map(|c| {
                    let mut x = Xof::new(&[b"pqtr/tske/v1/A", rho, &[r as u8, c as u8]]);
                    let v = x.fq_vec(N);
                    std::array::from_fn(|i| v[i])
                })
                .collect()
        })
        .collect()
}

pub fn cbd_poly(x: &mut Xof, eta: Cbd) -> Poly {
    std::array::from_fn(|_| from_i64(x.cbd(eta) as i64))
}

pub fn cbd_vec(x: &mut Xof, eta: Cbd) -> PolyVec {
    cbd_vec_rank(x, eta, K)
}

pub fn cbd_vec_rank(x: &mut Xof, eta: Cbd, k: usize) -> PolyVec {
    (0..k).map(|_| cbd_poly(x, eta)).collect()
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

pub fn flat(v: &[Poly]) -> impl Iterator<Item = u32> + '_ {
    v.iter().flat_map(|p| p.iter().copied())
}

pub fn vec_from_flat(vals: &[u32]) -> PolyVec {
    assert_eq!(vals.len() % N, 0);
    vals.chunks_exact(N)
        .map(|c| std::array::from_fn(|j| c[j]))
        .collect()
}

pub fn all_reduced(vals: &[u32]) -> bool {
    vals.iter().all(|&v| v < Q)
}
