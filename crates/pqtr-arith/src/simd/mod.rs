//! Vector kernels, chosen once per process from what the CPU has.
//!
//! This module holds all of the crate's `unsafe` code. The kernels are in
//! [avx2] (x86-64, found at run time) and [neon] (every aarch64 target has
//! it); each wrapper below runs one when the backend allows it and returns
//! `false` otherwise, and its caller then runs the portable code. A kernel
//! computes exactly what the portable code computes, value for value; the
//! tests at the end of each module compare the two on random inputs.
//!
//! A kernel reads and writes through raw pointers. Its wrapper checks, in
//! the same function as the call, everything the kernel relies on to stay
//! inside its slices: the CPU feature, a power-of-two length for the
//! transforms (their loops step through blocks of `2 len` for every power of
//! two `len` below the length), the table lengths, and equal operand
//! lengths. A wrapper that is handed any other shape returns `false`
//! without touching its arguments, so no call of a wrapper reaches outside a
//! slice, whatever the caller checked or did not check.
//!
//! Like the portable code, every kernel runs the same instructions whatever
//! the values of its field-element arguments: no branch or memory index
//! depends on them. Lengths, moduli and public factors may shape the work.
//!
//! `PQTR_ARITH_BACKEND=portable` in the environment turns the kernels off,
//! for comparisons inside one binary.

use crate::zq32::{Factor32, Zq32};
use crate::zq62::Zq62;
use std::sync::OnceLock;

#[cfg(target_arch = "x86_64")]
mod avx2;
#[cfg(target_arch = "aarch64")]
mod neon;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Backend {
    Portable,
    /// x86-64 with AVX2, detected at run time.
    Avx2,
    /// aarch64 Advanced SIMD.
    Neon,
}

/// The backend this process uses.
pub fn backend() -> Backend {
    static CHOSEN: OnceLock<Backend> = OnceLock::new();
    *CHOSEN.get_or_init(|| {
        if std::env::var_os("PQTR_ARITH_BACKEND").is_some_and(|v| v == "portable") {
            return Backend::Portable;
        }
        detect()
    })
}

fn detect() -> Backend {
    #[cfg(target_arch = "x86_64")]
    if std::arch::is_x86_feature_detected!("avx2") {
        return Backend::Avx2;
    }
    #[cfg(target_arch = "aarch64")]
    if std::arch::is_aarch64_feature_detected!("neon") {
        return Backend::Neon;
    }
    Backend::Portable
}

#[inline]
fn avx2() -> bool {
    cfg!(target_arch = "x86_64") && backend() == Backend::Avx2
}

#[cfg(target_arch = "aarch64")]
#[inline]
fn neon() -> bool {
    backend() == Backend::Neon
}

/// The shape a transform kernel takes: a power-of-two length of at least
/// `min` (two vectors), and both tables at least as long as the slice.
fn transform_shape(len: usize, min: usize, table_w: usize, table_s: usize) -> bool {
    len.is_power_of_two() && len >= min && table_w >= len && table_s >= len
}

/// The shape of a transform of `layers` layers ([crate::zq32::Ntt32]): a
/// power-of-two length of at least 16, `1 <= layers <= log2(len)`, and a
/// factor for each of the `2^layers` blocks in both tables.
fn ntt32_shape(len: usize, layers: u32, table_w: usize, table_s: usize) -> bool {
    len.is_power_of_two()
        && len >= 16
        && (1..=len.trailing_zeros()).contains(&layers)
        && table_w >= 1 << layers
        && table_s >= 1 << layers
}

// ---------------------------------------------------------------------------
// Z_q for q < 2^62. Tables are split into factor and Shoup companion.

/// Forward negacyclic transform (layout of [crate::zq62::Ntt62]).
pub(crate) fn ntt62_forward(zq: Zq62, zw: &[u64], zs: &[u64], a: &mut [u64]) -> bool {
    if !transform_shape(a.len(), 8, zw.len(), zs.len()) {
        return false;
    }
    #[cfg(target_arch = "x86_64")]
    if avx2() {
        // SAFETY: AVX2 was detected; the shape was checked above.
        unsafe { avx2::ntt62_forward(zq.q, zw, zs, a) };
        return true;
    }
    let _ = zq;
    false
}

pub(crate) fn ntt62_inverse(
    zq: Zq62,
    zw: &[u64],
    zs: &[u64],
    inv_d: (u64, u64),
    a: &mut [u64],
) -> bool {
    if !transform_shape(a.len(), 8, zw.len(), zs.len()) {
        return false;
    }
    #[cfg(target_arch = "x86_64")]
    if avx2() {
        // SAFETY: AVX2 was detected; the shape was checked above.
        unsafe { avx2::ntt62_inverse(zq.q, zw, zs, inv_d, a) };
        return true;
    }
    let _ = (zq, inv_d);
    false
}

/// The butterfly layers of [crate::zq62::Fft62::evaluate], after its
/// bit-reversal permutation; `lw[len + j]`, `ls[len + j]` as there.
pub(crate) fn fft62_layers(zq: Zq62, lw: &[u64], ls: &[u64], a: &mut [u64]) -> bool {
    if !transform_shape(a.len(), 8, lw.len(), ls.len()) {
        return false;
    }
    #[cfg(target_arch = "x86_64")]
    if avx2() {
        // SAFETY: AVX2 was detected; the shape was checked above.
        unsafe { avx2::fft62_layers(zq.q, lw, ls, a) };
        return true;
    }
    let _ = zq;
    false
}

/// `acc[i] = (acc[i] + w * v[i]) mod 2q`-style lazy step of
/// [Zq62::mul_add_lazy], for the whole slice.
pub(crate) fn zq62_mul_add_lazy(zq: Zq62, acc: &mut [u64], f: (u64, u64), v: &[u64]) -> bool {
    if acc.len() != v.len() {
        return false;
    }
    #[cfg(target_arch = "x86_64")]
    if avx2() {
        // SAFETY: AVX2 was detected; the lengths are equal.
        unsafe { avx2::zq62_mul_add_lazy(zq.q, acc, f, v) };
        return true;
    }
    let _ = (zq, f);
    false
}

/// [Zq62::dot_fixed]: `Some(result)` when a kernel ran.
pub(crate) fn zq62_dot_fixed(
    zq: Zq62,
    factors: &[crate::zq62::Factor],
    values: &[u64],
) -> Option<u64> {
    if factors.len() != values.len() {
        return None;
    }
    #[cfg(target_arch = "x86_64")]
    if avx2() {
        // SAFETY: AVX2 was detected; the lengths are equal.
        return Some(unsafe { avx2::zq62_dot_fixed(zq.q, factors, values) });
    }
    let _ = zq;
    None
}

// ---------------------------------------------------------------------------
// Ternary projections.

/// `sum_i row[i] * x[i]` over `planes` byte planes of `x` (plane `p` holds
/// byte `p` of every entry), as an exact integer.
pub(crate) fn ternary_dot_planes(row: &[i8], planes: &[u8], count: usize) -> Option<i128> {
    let len = row.len();
    if count.checked_mul(len) != Some(planes.len()) || len > 1 << 31 {
        return None;
    }
    #[cfg(target_arch = "x86_64")]
    if avx2() {
        // SAFETY: AVX2 was detected; `planes` holds `count` planes of `len` bytes.
        return Some(unsafe { avx2::ternary_dot_planes(row, planes, count) });
    }
    None
}

/// Whether [ternary_dot_planes] runs a kernel, so that [crate::ternary::Limbs]
/// can choose its layout.
pub(crate) fn ternary_planes_available() -> bool {
    avx2()
}

/// `acc[i] = (acc[i] + v[i]) mod q` for `acc[i] < q`, `v[i] <= q`.
pub(crate) fn add_mod_u64(q: u64, acc: &mut [u64], v: &[u64]) -> bool {
    if acc.len() != v.len() {
        return false;
    }
    #[cfg(target_arch = "x86_64")]
    if avx2() {
        // SAFETY: AVX2 was detected; the lengths are equal.
        unsafe { avx2::add_mod_u64(q, acc, v) };
        return true;
    }
    let _ = q;
    false
}

// ---------------------------------------------------------------------------
// Z_q for q < 2^30, in 32-bit lanes.

/// The forward transform of [crate::zq32::Ntt32]: `layers` layers over
/// `a.len()` coefficients, tables indexed `k < 2^layers`.
pub(crate) fn ntt32_forward(zq: Zq32, layers: u32, zw: &[u32], zs: &[u32], a: &mut [u32]) -> bool {
    if !ntt32_shape(a.len(), layers, zw.len(), zs.len()) {
        return false;
    }
    #[cfg(target_arch = "x86_64")]
    if avx2() {
        // SAFETY: AVX2 was detected; the shape was checked above.
        unsafe { avx2::ntt32_forward(zq, layers, zw, zs, a) };
        return true;
    }
    #[cfg(target_arch = "aarch64")]
    if neon() {
        // SAFETY: NEON is present; the shape was checked above.
        unsafe { neon::ntt32_forward(zq, layers, zw, zs, a) };
        return true;
    }
    let _ = zq;
    false
}

pub(crate) fn ntt32_inverse(
    zq: Zq32,
    layers: u32,
    zw: &[u32],
    zs: &[u32],
    scale: Factor32,
    a: &mut [u32],
) -> bool {
    if !ntt32_shape(a.len(), layers, zw.len(), zs.len()) {
        return false;
    }
    #[cfg(target_arch = "x86_64")]
    if avx2() {
        // SAFETY: AVX2 was detected; the shape was checked above.
        unsafe { avx2::ntt32_inverse(zq, layers, zw, zs, scale, a) };
        return true;
    }
    #[cfg(target_arch = "aarch64")]
    if neon() {
        // SAFETY: NEON is present; the shape was checked above.
        unsafe { neon::ntt32_inverse(zq, layers, zw, zs, scale, a) };
        return true;
    }
    let _ = (zq, scale);
    false
}

/// The butterfly layers of [crate::zq32::Fft32::evaluate] after its
/// permutation.
pub(crate) fn fft32_layers(zq: Zq32, lw: &[u32], ls: &[u32], a: &mut [u32]) -> bool {
    if !transform_shape(a.len(), 16, lw.len(), ls.len()) {
        return false;
    }
    #[cfg(target_arch = "x86_64")]
    if avx2() {
        // SAFETY: AVX2 was detected; the shape was checked above.
        unsafe { avx2::fft32_layers(zq, lw, ls, a) };
        return true;
    }
    #[cfg(target_arch = "aarch64")]
    if neon() {
        // SAFETY: NEON is present; the shape was checked above.
        unsafe { neon::fft32_layers(zq, lw, ls, a) };
        return true;
    }
    let _ = zq;
    false
}

/// Which lane-wise operation [zq32_lanes] runs.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Lanes32<'a> {
    /// `a[i] = a[i] * b[i] mod q`.
    Mul(&'a [u32]),
    /// `a[i] = a[i] + b[i] * c[i] mod q`.
    MulAdd(&'a [u32], &'a [u32]),
    /// `a[i] = a[i] * x_i + c mod q` for public points `x_i`.
    Horner(&'a [Factor32], u32),
    /// `a[i] = a[i] + w * v[i]`, kept below `2q`.
    MulAddLazy(Factor32, &'a [u32]),
}

/// Run `op` over the whole of `a` (every operand as long as `a`). Values
/// are reduced on entry and on exit, except where the op says lazy.
pub(crate) fn zq32_lanes(zq: Zq32, a: &mut [u32], op: Lanes32) -> bool {
    let n = a.len();
    let ok = match op {
        Lanes32::Mul(b) => b.len() == n,
        Lanes32::MulAdd(b, c) => b.len() == n && c.len() == n,
        Lanes32::Horner(x, _) => x.len() == n,
        Lanes32::MulAddLazy(_, v) => v.len() == n,
    };
    if !ok {
        return false;
    }
    #[cfg(target_arch = "x86_64")]
    if avx2() {
        // SAFETY: AVX2 was detected; every operand has the length of `a`.
        unsafe { avx2::zq32_lanes(zq, a, op) };
        return true;
    }
    #[cfg(target_arch = "aarch64")]
    if neon() {
        // SAFETY: NEON is present; every operand has the length of `a`.
        unsafe { neon::zq32_lanes(zq, a, op) };
        return true;
    }
    let _ = zq;
    false
}

/// [Zq32::dot_fixed]: `Some(result)` when a kernel ran.
pub(crate) fn zq32_dot_fixed(zq: Zq32, factors: &[Factor32], values: &[u32]) -> Option<u32> {
    if factors.len() != values.len() {
        return None;
    }
    #[cfg(target_arch = "x86_64")]
    if avx2() {
        // SAFETY: AVX2 was detected; the lengths are equal.
        return Some(unsafe { avx2::zq32_dot_fixed(zq, factors, values) });
    }
    #[cfg(target_arch = "aarch64")]
    if neon() {
        // SAFETY: NEON is present; the lengths are equal.
        return Some(unsafe { neon::zq32_dot_fixed(zq, factors, values) });
    }
    let _ = zq;
    None
}

impl<'a> Lanes32<'a> {
    /// The same operation on the operands from index `from` on.
    pub(crate) fn tail(self, from: usize) -> Self {
        match self {
            Lanes32::Mul(b) => Lanes32::Mul(&b[from..]),
            Lanes32::MulAdd(b, c) => Lanes32::MulAdd(&b[from..], &c[from..]),
            Lanes32::Horner(x, c) => Lanes32::Horner(&x[from..], c),
            Lanes32::MulAddLazy(f, v) => Lanes32::MulAddLazy(f, &v[from..]),
        }
    }
}

// ---------------------------------------------------------------------------
// GF(2)-linear maps on bytes and 16-bit words, by nibble tables in registers.

/// Which operand of `dst = M(..) ^ ..` the slice beside `dst` is.
#[derive(Clone, Copy)]
pub(crate) enum Xor<'a, W> {
    /// `dst[i] ^= M(x[i])`.
    Data(&'a [W]),
    /// `dst[i] = M(dst[i]) ^ x[i]`.
    Accumulator(&'a [W]),
}

impl<W> Xor<'_, W> {
    /// The slice, and whether the map acts on it (or on `dst`).
    #[inline]
    fn parts(&self) -> (&[W], bool) {
        match self {
            Xor::Data(x) => (x, true),
            Xor::Accumulator(x) => (x, false),
        }
    }
}

macro_rules! linear_map {
    ($name:ident, $word:ty, $nibbles:literal) => {
        /// Runs [crate::linear2]'s map on a prefix of `dst` that is a whole
        /// number of vectors and returns its length; the caller does the
        /// rest. `tables[k][v]` is the image of `v << 4k`.
        #[inline]
        pub(crate) fn $name(
            tables: &[[$word; 16]; $nibbles],
            x: Xor<$word>,
            dst: &mut [$word],
        ) -> usize {
            let (x, maps_x) = x.parts();
            if x.len() != dst.len() {
                return 0;
            }
            #[cfg(target_arch = "x86_64")]
            if avx2() {
                // SAFETY: AVX2 was detected; the lengths are equal.
                return unsafe { avx2::$name(tables, x, maps_x, dst) };
            }
            #[cfg(target_arch = "aarch64")]
            if neon() {
                // SAFETY: NEON is present; the lengths are equal.
                return unsafe { neon::$name(tables, x, maps_x, dst) };
            }
            let _ = (tables, maps_x);
            0
        }
    };
}
linear_map!(map8, u8, 2);
linear_map!(map16, u16, 4);

#[cfg(test)]
mod tests {
    use super::*;

    /// The tests of the other modules compare the kernels with the portable
    /// code only if the kernels run: make sure they do where they can.
    #[test]
    fn the_cpu_gets_its_kernels() {
        if std::env::var_os("PQTR_ARITH_BACKEND").is_some() {
            return;
        }
        #[cfg(target_arch = "x86_64")]
        assert_eq!(
            backend() == Backend::Avx2,
            std::arch::is_x86_feature_detected!("avx2")
        );
        #[cfg(target_arch = "aarch64")]
        assert_eq!(backend(), Backend::Neon);
    }

    /// A wrapper runs its kernel on the shapes the kernel handles and on no
    /// other, whatever its caller checked. Before the wrappers checked for
    /// powers of two, a transform whose size was changed after it was built
    /// sent a length such as 24 to a kernel, which then wrote past the end.
    #[test]
    fn wrappers_decline_the_shapes_their_kernels_do_not_handle() {
        let k62 = backend() == Backend::Avx2;
        let k32 = backend() != Backend::Portable;
        let untouched = |len: usize| (0..len as u64).collect::<Vec<u64>>();

        let zq = Zq62::new((1 << 61) - 1);
        let table = vec![1u64; 64];
        for len in [8usize, 16, 64] {
            let mut a = vec![0u64; len];
            assert_eq!(ntt62_forward(zq, &table, &table, &mut a), k62);
            assert_eq!(ntt62_inverse(zq, &table, &table, (1, 0), &mut a), k62);
            assert_eq!(fft62_layers(zq, &table, &table, &mut a), k62);
        }
        // Not a power of two, shorter than two vectors, longer than the tables.
        for len in [0usize, 4, 9, 12, 20, 24, 40, 56, 63, 128] {
            let mut a = untouched(len);
            assert!(!ntt62_forward(zq, &table, &table, &mut a));
            assert!(!ntt62_inverse(zq, &table, &table, (1, 0), &mut a));
            assert!(!fft62_layers(zq, &table, &table, &mut a));
            assert_eq!(a, untouched(len));
        }
        // Either table shorter than the slice.
        for (w, s) in [(&table[..32], &table[..]), (&table[..], &table[..32])] {
            let mut a = untouched(64);
            assert!(!ntt62_forward(zq, w, s, &mut a));
            assert!(!ntt62_inverse(zq, w, s, (1, 0), &mut a));
            assert!(!fft62_layers(zq, w, s, &mut a));
            assert_eq!(a, untouched(64));
        }
        // Operands of unequal length.
        let (mut acc, v) = (untouched(8), untouched(7));
        assert!(!zq62_mul_add_lazy(zq, &mut acc, (1, 0), &v));
        assert!(!add_mod_u64(zq.q, &mut acc, &v));
        assert_eq!(acc, untouched(8));
        let factors = vec![crate::zq62::Factor::default(); 8];
        assert_eq!(zq62_dot_fixed(zq, &factors, &v), None);
        // Planes that are not `count` planes of the row's length, and a
        // count whose product with the length wraps around to it.
        assert_eq!(ternary_dot_planes(&[1, 0, -1], &[0; 5], 2), None);
        assert_eq!(
            ternary_dot_planes(&[1, -1], &[], 1 << (usize::BITS - 1)),
            None
        );

        let zq = Zq32::new(3329);
        let table = vec![1u32; 64];
        let scale = Factor32 { w: 1, shoup: 0 };
        let untouched = |len: usize| (0..len as u32).collect::<Vec<u32>>();
        for (len, layers) in [(16usize, 1u32), (16, 2), (16, 4), (64, 4), (64, 6)] {
            let mut a = vec![0u32; len];
            assert_eq!(ntt32_forward(zq, layers, &table, &table, &mut a), k32);
            assert_eq!(
                ntt32_inverse(zq, layers, &table, &table, scale, &mut a),
                k32
            );
        }
        for len in [16usize, 64] {
            assert_eq!(fft32_layers(zq, &table, &table, &mut vec![0u32; len]), k32);
        }
        // A length that is not a power of two or is below two vectors; no
        // layer, more layers than the length has, a shift past the word.
        for (len, layers) in [
            (24usize, 3u32),
            (48, 4),
            (20, 2),
            (8, 3),
            (16, 0),
            (16, 5),
            (64, 7),
            (16, usize::BITS),
            (16, u32::MAX),
        ] {
            let mut a = untouched(len);
            assert!(!ntt32_forward(zq, layers, &table, &table, &mut a));
            assert!(!ntt32_inverse(zq, layers, &table, &table, scale, &mut a));
            assert_eq!(a, untouched(len));
        }
        for len in [0usize, 8, 24, 48, 100, 128] {
            let mut a = untouched(len);
            assert!(!fft32_layers(zq, &table, &table, &mut a));
            assert_eq!(a, untouched(len));
        }
        // Either table shorter than the transform needs.
        for (w, s) in [(&table[..32], &table[..]), (&table[..], &table[..32])] {
            let mut a = untouched(64);
            assert!(!ntt32_forward(zq, 6, w, s, &mut a));
            assert!(!ntt32_inverse(zq, 6, w, s, scale, &mut a));
            assert!(!fft32_layers(zq, w, s, &mut a));
            assert_eq!(a, untouched(64));
        }
        // Operands of unequal length.
        let (mut a, b) = (untouched(16), untouched(15));
        let points = vec![Factor32::default(); 15];
        for op in [
            Lanes32::Mul(&b),
            Lanes32::MulAdd(&a.clone(), &b),
            Lanes32::MulAdd(&b, &a.clone()),
            Lanes32::Horner(&points, 1),
            Lanes32::MulAddLazy(scale, &b),
        ] {
            assert!(!zq32_lanes(zq, &mut a, op));
        }
        assert_eq!(a, untouched(16));
        assert_eq!(zq32_dot_fixed(zq, &points, &a), None);
    }
}
