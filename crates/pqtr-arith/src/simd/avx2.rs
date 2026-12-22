//! AVX2 kernels. Every function is `unsafe` only because it needs AVX2,
//! which the caller in `super` has detected, and reads and writes through
//! raw pointers within the bounds its caller has checked.
//!
//! What a kernel requires of its arguments, all of it checked by its
//! wrapper in `super` before the call:
//! - a transform (`ntt62_*`, `fft62_layers`, `ntt32_*`, `fft32_layers`): a
//!   slice whose length is a power of two, at least 8 in 64-bit lanes and
//!   16 in 32-bit lanes, and tables with at least that many entries; for
//!   `ntt32_*`, `1 <= layers <= log2(length)` and tables with at least
//!   `2^layers` entries;
//! - a lane-wise kernel, a dot product or a linear map (`map8`, `map16`):
//!   every operand as long as the first;
//! - `ternary_dot_planes`: `count` planes of `row.len()` bytes.

use crate::zq32::{Factor32, Zq32};
use crate::zq62::Factor;
use core::arch::x86_64::*;

use super::Lanes32;

// ---------------------------------------------------------------------------
// 64-bit lanes, q < 2^62.

#[inline(always)]
unsafe fn load(p: *const u64) -> __m256i {
    unsafe { _mm256_loadu_si256(p.cast()) }
}

#[inline(always)]
unsafe fn store(p: *mut u64, v: __m256i) {
    unsafe { _mm256_storeu_si256(p.cast(), v) }
}

#[inline(always)]
unsafe fn splat(x: u64) -> __m256i {
    unsafe { _mm256_set1_epi64x(x as i64) }
}

/// `x - m` where `x >= m`, else `x`, for `|x - m| < 2^63`: the sign bit of
/// the difference tells which.
#[inline(always)]
unsafe fn csub64(x: __m256i, m: __m256i) -> __m256i {
    unsafe {
        let d = _mm256_sub_epi64(x, m);
        _mm256_castpd_si256(_mm256_blendv_pd(
            _mm256_castsi256_pd(d),
            _mm256_castsi256_pd(x),
            _mm256_castsi256_pd(d),
        ))
    }
}

/// A 64-bit operand with its high halves shifted down, for `_mm256_mul_epu32`.
#[derive(Clone, Copy)]
struct W {
    lo: __m256i,
    hi: __m256i,
}

impl W {
    #[inline(always)]
    unsafe fn new(v: __m256i) -> Self {
        Self {
            lo: v,
            hi: unsafe { _mm256_srli_epi64(v, 32) },
        }
    }
}

/// High 64 bits of `a * b`, lane-wise.
#[inline(always)]
unsafe fn mulhi64(a: W, b: W) -> __m256i {
    unsafe {
        let mask = _mm256_set1_epi64x(0xffff_ffff);
        let p00 = _mm256_mul_epu32(a.lo, b.lo);
        let p01 = _mm256_mul_epu32(a.lo, b.hi);
        let p10 = _mm256_mul_epu32(a.hi, b.lo);
        let p11 = _mm256_mul_epu32(a.hi, b.hi);
        let mid = _mm256_add_epi64(
            _mm256_add_epi64(_mm256_srli_epi64(p00, 32), _mm256_and_si256(p01, mask)),
            _mm256_and_si256(p10, mask),
        );
        _mm256_add_epi64(
            _mm256_add_epi64(p11, _mm256_srli_epi64(p01, 32)),
            _mm256_add_epi64(_mm256_srli_epi64(p10, 32), _mm256_srli_epi64(mid, 32)),
        )
    }
}

/// Low 64 bits of `a * b`, lane-wise.
#[inline(always)]
unsafe fn mullo64(a: W, b: W) -> __m256i {
    unsafe {
        let cross = _mm256_add_epi64(_mm256_mul_epu32(a.lo, b.hi), _mm256_mul_epu32(a.hi, b.lo));
        _mm256_add_epi64(_mm256_mul_epu32(a.lo, b.lo), _mm256_slli_epi64(cross, 32))
    }
}

/// Lane-wise public factors in Shoup form.
#[derive(Clone, Copy)]
struct F4 {
    w: W,
    s: W,
}

impl F4 {
    #[inline(always)]
    unsafe fn new(w: __m256i, s: __m256i) -> Self {
        unsafe {
            Self {
                w: W::new(w),
                s: W::new(s),
            }
        }
    }
    #[inline(always)]
    unsafe fn splat(w: u64, s: u64) -> Self {
        unsafe { Self::new(splat(w), splat(s)) }
    }
    /// Lanes 0..3 take `t[i0], t[i1], t[i2], t[i3]`.
    #[inline(always)]
    unsafe fn pick(zw: &[u64], zs: &[u64], i: [usize; 4]) -> Self {
        unsafe {
            let g = |t: &[u64]| {
                _mm256_setr_epi64x(
                    t[i[0]] as i64,
                    t[i[1]] as i64,
                    t[i[2]] as i64,
                    t[i[3]] as i64,
                )
            };
            Self::new(g(zw), g(zs))
        }
    }
}

#[derive(Clone, Copy)]
struct Q62 {
    q: W,
    two_q: __m256i,
}

impl Q62 {
    #[inline(always)]
    unsafe fn new(q: u64) -> Self {
        unsafe {
            Self {
                q: W::new(splat(q)),
                two_q: splat(2 * q),
            }
        }
    }

    /// `w * y mod q` or that plus `q`, for any `y < 2^64`.
    #[inline(always)]
    unsafe fn mul_lazy(self, f: F4, y: __m256i) -> __m256i {
        unsafe {
            let y = W::new(y);
            let hi = W::new(mulhi64(f.s, y));
            _mm256_sub_epi64(mullo64(f.w, y), mullo64(hi, self.q))
        }
    }

    /// Harvey's forward butterfly: inputs and outputs below `4q`.
    #[inline(always)]
    unsafe fn ct(self, x: __m256i, y: __m256i, z: F4) -> (__m256i, __m256i) {
        unsafe {
            let u = csub64(x, self.two_q);
            let t = self.mul_lazy(z, y);
            (
                _mm256_add_epi64(u, t),
                _mm256_sub_epi64(_mm256_add_epi64(u, self.two_q), t),
            )
        }
    }

    /// The inverse butterfly: inputs and outputs below `2q`.
    #[inline(always)]
    unsafe fn gs(self, x: __m256i, y: __m256i, z: F4) -> (__m256i, __m256i) {
        unsafe {
            let s = csub64(_mm256_add_epi64(x, y), self.two_q);
            let d = _mm256_sub_epi64(_mm256_add_epi64(x, self.two_q), y);
            (s, self.mul_lazy(z, d))
        }
    }

    #[inline(always)]
    unsafe fn normalize4(self, x: __m256i) -> __m256i {
        unsafe { csub64(csub64(x, self.two_q), self.q.lo) }
    }
}

/// Split eight elements into the two halves of the blocks of a `len = 2`
/// layer: `(e0 e1 e4 e5)` and `(e2 e3 e6 e7)`. Its own inverse.
#[inline(always)]
unsafe fn split2(a: __m256i, b: __m256i) -> (__m256i, __m256i) {
    unsafe {
        (
            _mm256_permute2x128_si256(a, b, 0x20),
            _mm256_permute2x128_si256(a, b, 0x31),
        )
    }
}

/// The same for `len = 1`: `(e0 e4 e2 e6)` and `(e1 e5 e3 e7)`. Its own inverse.
#[inline(always)]
unsafe fn split1(a: __m256i, b: __m256i) -> (__m256i, __m256i) {
    unsafe { (_mm256_unpacklo_epi64(a, b), _mm256_unpackhi_epi64(a, b)) }
}

#[target_feature(enable = "avx2")]
pub(super) unsafe fn ntt62_forward(q: u64, zw: &[u64], zs: &[u64], a: &mut [u64]) {
    unsafe {
        let d = a.len();
        let m = Q62::new(q);
        let p = a.as_mut_ptr();
        let (mut k, mut len) = (1usize, d / 2);
        while len >= 4 {
            let mut start = 0;
            while start < d {
                let z = F4::splat(zw[k], zs[k]);
                k += 1;
                let mut j = start;
                while j < start + len {
                    let (x, y) = m.ct(load(p.add(j)), load(p.add(j + len)), z);
                    store(p.add(j), x);
                    store(p.add(j + len), y);
                    j += 4;
                }
                start += 2 * len;
            }
            len >>= 1;
        }
        // The layers of len 2 and 1 and the final reduction, eight elements at a time.
        let (k2, k1) = (d / 4, d / 2);
        for g in 0..d / 8 {
            let at = p.add(8 * g);
            let (lo, hi) = split2(load(at), load(at.add(4)));
            let (b0, b1) = (k2 + 2 * g, k2 + 2 * g + 1);
            let (lo, hi) = m.ct(lo, hi, F4::pick(zw, zs, [b0, b0, b1, b1]));
            let (a1, b1v) = split2(lo, hi);
            let (lo, hi) = split1(a1, b1v);
            let c = k1 + 4 * g;
            let (lo, hi) = m.ct(lo, hi, F4::pick(zw, zs, [c, c + 2, c + 1, c + 3]));
            let (x, y) = split1(m.normalize4(lo), m.normalize4(hi));
            store(at, x);
            store(at.add(4), y);
        }
    }
}

#[target_feature(enable = "avx2")]
pub(super) unsafe fn ntt62_inverse(
    q: u64,
    zw: &[u64],
    zs: &[u64],
    inv_d: (u64, u64),
    a: &mut [u64],
) {
    unsafe {
        let d = a.len();
        let m = Q62::new(q);
        let p = a.as_mut_ptr();
        let (k1, k2) = (d / 2, d / 4);
        for g in 0..d / 8 {
            let at = p.add(8 * g);
            let (lo, hi) = split1(load(at), load(at.add(4)));
            let c = k1 + 4 * g;
            let (lo, hi) = m.gs(lo, hi, F4::pick(zw, zs, [c, c + 2, c + 1, c + 3]));
            let (a1, b1) = split1(lo, hi);
            let (lo, hi) = split2(a1, b1);
            let (c0, c1) = (k2 + 2 * g, k2 + 2 * g + 1);
            let (lo, hi) = m.gs(lo, hi, F4::pick(zw, zs, [c0, c0, c1, c1]));
            let (x, y) = split2(lo, hi);
            store(at, x);
            store(at.add(4), y);
        }
        let mut len = 4usize;
        while len < d {
            let mut k = d / (2 * len);
            let mut start = 0;
            while start < d {
                let z = F4::splat(zw[k], zs[k]);
                k += 1;
                let mut j = start;
                while j < start + len {
                    let (x, y) = m.gs(load(p.add(j)), load(p.add(j + len)), z);
                    store(p.add(j), x);
                    store(p.add(j + len), y);
                    j += 4;
                }
                start += 2 * len;
            }
            len <<= 1;
        }
        let f = F4::splat(inv_d.0, inv_d.1);
        let mut j = 0;
        while j < d {
            store(p.add(j), csub64(m.mul_lazy(f, load(p.add(j))), m.q.lo));
            j += 4;
        }
    }
}

#[target_feature(enable = "avx2")]
pub(super) unsafe fn fft62_layers(q: u64, lw: &[u64], ls: &[u64], a: &mut [u64]) {
    unsafe {
        let n = a.len();
        let m = Q62::new(q);
        let p = a.as_mut_ptr();
        // len 1 (factor lw[1]) and len 2 (lw[2], lw[3]), eight elements at a time.
        let t1 = F4::splat(lw[1], ls[1]);
        let t2 = F4::pick(lw, ls, [2, 3, 2, 3]);
        for g in 0..n / 8 {
            let at = p.add(8 * g);
            let (lo, hi) = split1(load(at), load(at.add(4)));
            let (lo, hi) = m.ct(lo, hi, t1);
            let (a1, b1) = split1(lo, hi);
            let (lo, hi) = split2(a1, b1);
            let (lo, hi) = m.ct(lo, hi, t2);
            let (x, y) = split2(lo, hi);
            store(at, x);
            store(at.add(4), y);
        }
        let mut len = 4usize;
        while len < n {
            let mut start = 0;
            while start < n {
                let mut j = 0;
                while j < len {
                    let z = F4::new(
                        load(lw.as_ptr().add(len + j)),
                        load(ls.as_ptr().add(len + j)),
                    );
                    let (x, y) = m.ct(load(p.add(start + j)), load(p.add(start + j + len)), z);
                    store(p.add(start + j), x);
                    store(p.add(start + j + len), y);
                    j += 4;
                }
                start += 2 * len;
            }
            len <<= 1;
        }
        let mut j = 0;
        while j < n {
            store(p.add(j), m.normalize4(load(p.add(j))));
            j += 4;
        }
    }
}

#[target_feature(enable = "avx2")]
pub(super) unsafe fn zq62_mul_add_lazy(q: u64, acc: &mut [u64], f: (u64, u64), v: &[u64]) {
    unsafe {
        let m = Q62::new(q);
        let f4 = F4::splat(f.0, f.1);
        let n = acc.len();
        let (pa, pv) = (acc.as_mut_ptr(), v.as_ptr());
        let mut i = 0;
        while i + 4 <= n {
            let t = m.mul_lazy(f4, load(pv.add(i)));
            store(
                pa.add(i),
                csub64(_mm256_add_epi64(load(pa.add(i)), t), m.two_q),
            );
            i += 4;
        }
        // The rest as in the portable code.
        let zq = crate::zq62::Zq62::new(q);
        let factor = Factor { w: f.0, shoup: f.1 };
        for j in i..n {
            acc[j] = crate::zq62::csub(acc[j] + zq.mul_lazy(factor, v[j]), 2 * q);
        }
    }
}

#[target_feature(enable = "avx2")]
pub(super) unsafe fn zq62_dot_fixed(q: u64, factors: &[Factor], values: &[u64]) -> u64 {
    unsafe {
        let m = Q62::new(q);
        let n = values.len();
        let pf = factors.as_ptr().cast::<u64>();
        let pv = values.as_ptr();
        let mut acc = _mm256_setzero_si256();
        let mut i = 0;
        while i + 4 <= n {
            // Factors are (w, shoup) pairs: the lanes come out in the order 0 2 1 3.
            let f01 = load(pf.add(2 * i));
            let f23 = load(pf.add(2 * i + 4));
            let f = F4::new(
                _mm256_unpacklo_epi64(f01, f23),
                _mm256_unpackhi_epi64(f01, f23),
            );
            let v = _mm256_permute4x64_epi64(load(pv.add(i)), 0b11_01_10_00);
            acc = csub64(_mm256_add_epi64(acc, m.mul_lazy(f, v)), m.two_q);
            i += 4;
        }
        let mut lanes = [0u64; 4];
        store(lanes.as_mut_ptr(), acc);
        let zq = crate::zq62::Zq62::new(q);
        let mut total = 0u64;
        for l in lanes {
            total = zq.add(total, crate::zq62::csub(l, q));
        }
        let rest = zq.dot_fixed_portable(&factors[i..], &values[i..]);
        zq.add(total, rest)
    }
}

// ---------------------------------------------------------------------------
// Ternary projections.

/// `sum_i row[i] * x[i]` with `x` in byte planes.
#[target_feature(enable = "avx2")]
pub(super) unsafe fn ternary_dot_planes(row: &[i8], planes: &[u8], count: usize) -> i128 {
    unsafe {
        let len = row.len();
        let ones = _mm256_set1_epi16(1);
        let pr = row.as_ptr();
        let mut total = 0i128;
        for p in 0..count {
            let plane = planes.as_ptr().add(p * len);
            let mut sum = 0i64;
            let mut i = 0;
            while i + 32 <= len {
                // Up to 64 steps of pairwise sums (each at most 510 in size) fit in i16.
                let end = (i + 64 * 32).min(len - len % 32);
                let mut acc16 = _mm256_setzero_si256();
                while i < end {
                    let b = _mm256_loadu_si256(plane.add(i).cast());
                    let s = _mm256_loadu_si256(pr.add(i).cast());
                    acc16 = _mm256_add_epi16(acc16, _mm256_maddubs_epi16(b, s));
                    i += 32;
                }
                let acc32 = _mm256_madd_epi16(acc16, ones);
                let mut lanes = [0i32; 8];
                _mm256_storeu_si256(lanes.as_mut_ptr().cast(), acc32);
                sum += lanes.iter().map(|&l| l as i64).sum::<i64>();
            }
            for j in i..len {
                sum += *pr.add(j) as i64 * *plane.add(j) as i64;
            }
            total += (sum as i128) << (8 * p);
        }
        total
    }
}

#[target_feature(enable = "avx2")]
pub(super) unsafe fn add_mod_u64(q: u64, acc: &mut [u64], v: &[u64]) {
    unsafe {
        let qv = splat(q);
        let n = acc.len();
        let (pa, pv) = (acc.as_mut_ptr(), v.as_ptr());
        let mut i = 0;
        while i + 4 <= n {
            let s = _mm256_add_epi64(load(pa.add(i)), load(pv.add(i)));
            store(pa.add(i), csub64(s, qv));
            i += 4;
        }
        for j in i..n {
            acc[j] = crate::zq62::csub(acc[j] + v[j], q);
        }
    }
}

// ---------------------------------------------------------------------------
// 32-bit lanes, q < 2^30.

#[inline(always)]
unsafe fn load32(p: *const u32) -> __m256i {
    unsafe { _mm256_loadu_si256(p.cast()) }
}

#[inline(always)]
unsafe fn store32(p: *mut u32, v: __m256i) {
    unsafe { _mm256_storeu_si256(p.cast(), v) }
}

/// `x - m` where `x >= m`, else `x` (unsigned 32-bit lanes).
#[inline(always)]
unsafe fn csub32(x: __m256i, m: __m256i) -> __m256i {
    unsafe { _mm256_min_epu32(x, _mm256_sub_epi32(x, m)) }
}

/// High 32 bits of `a * b`, lane-wise.
#[inline(always)]
unsafe fn mulhi32(a: __m256i, b: __m256i) -> __m256i {
    unsafe {
        let even = _mm256_srli_epi64(_mm256_mul_epu32(a, b), 32);
        let odd = _mm256_mul_epu32(_mm256_srli_epi64(a, 32), _mm256_srli_epi64(b, 32));
        _mm256_blend_epi32(even, odd, 0b1010_1010)
    }
}

#[derive(Clone, Copy)]
struct F8 {
    w: __m256i,
    s: __m256i,
}

impl F8 {
    #[inline(always)]
    unsafe fn splat(f: Factor32) -> Self {
        unsafe {
            Self {
                w: _mm256_set1_epi32(f.w as i32),
                s: _mm256_set1_epi32(f.shoup as i32),
            }
        }
    }
    /// Entries `t[i..i + 8]`.
    #[inline(always)]
    unsafe fn at(zw: &[u32], zs: &[u32], i: usize) -> Self {
        debug_assert!(i + 8 <= zw.len() && i + 8 <= zs.len());
        unsafe {
            Self {
                w: load32(zw.as_ptr().add(i)),
                s: load32(zs.as_ptr().add(i)),
            }
        }
    }
    /// Lane `l` takes entry `i + idx[l]`, reading `t[i..i + 8]`.
    #[inline(always)]
    unsafe fn permuted8(zw: &[u32], zs: &[u32], i: usize, idx: __m256i) -> Self {
        debug_assert!(i + 8 <= zw.len() && i + 8 <= zs.len());
        unsafe {
            Self {
                w: _mm256_permutevar8x32_epi32(load32(zw.as_ptr().add(i)), idx),
                s: _mm256_permutevar8x32_epi32(load32(zs.as_ptr().add(i)), idx),
            }
        }
    }
    /// Lane `l` takes entry `i + idx[l]` for `idx[l] < 2`, reading `t[i..i + 2]`.
    #[inline(always)]
    unsafe fn permuted2(zw: &[u32], zs: &[u32], i: usize, idx: __m256i) -> Self {
        debug_assert!(i + 2 <= zw.len() && i + 2 <= zs.len());
        unsafe {
            let g = |t: &[u32]| {
                let v = _mm_loadl_epi64(t.as_ptr().add(i).cast());
                _mm256_permutevar8x32_epi32(_mm256_broadcastsi128_si256(v), idx)
            };
            Self { w: g(zw), s: g(zs) }
        }
    }
    /// Lane `l` takes entry `i + idx[l]`, reading `t[i..i + 4]`.
    #[inline(always)]
    unsafe fn permuted4(zw: &[u32], zs: &[u32], i: usize, idx: __m256i) -> Self {
        debug_assert!(i + 4 <= zw.len() && i + 4 <= zs.len());
        unsafe {
            let g = |t: &[u32]| {
                let v = _mm_loadu_si128(t.as_ptr().add(i).cast());
                _mm256_permutevar8x32_epi32(_mm256_broadcastsi128_si256(v), idx)
            };
            Self { w: g(zw), s: g(zs) }
        }
    }
}

#[derive(Clone, Copy)]
struct Q32 {
    q: __m256i,
    two_q: __m256i,
    bits: i32,
    mu: __m256i,
}

impl Q32 {
    #[inline(always)]
    unsafe fn new(zq: Zq32) -> Self {
        unsafe {
            Self {
                q: _mm256_set1_epi32(zq.q as i32),
                two_q: _mm256_set1_epi32(zq.two_q as i32),
                bits: zq.bits() as i32,
                mu: _mm256_set1_epi64x(zq.mu() as i64),
            }
        }
    }

    /// `w * y mod q` or that plus `q`.
    #[inline(always)]
    unsafe fn mul_lazy(self, f: F8, y: __m256i) -> __m256i {
        unsafe {
            let hi = mulhi32(f.s, y);
            _mm256_sub_epi32(_mm256_mullo_epi32(f.w, y), _mm256_mullo_epi32(hi, self.q))
        }
    }

    /// Barrett reduction of the 64-bit lanes of `x < q * 2^bits` to below `3q`.
    #[inline(always)]
    unsafe fn barrett64(self, x: __m256i) -> __m256i {
        unsafe {
            let sh_in = _mm_cvtsi32_si128(self.bits - 2);
            let sh_out = _mm_cvtsi32_si128(self.bits + 2);
            let t = _mm256_srl_epi64(x, sh_in);
            let qh = _mm256_srl_epi64(_mm256_mul_epu32(t, self.mu), sh_out);
            _mm256_sub_epi64(x, _mm256_mul_epu32(qh, self.q))
        }
    }

    /// `a * b mod q` for reduced lanes.
    #[inline(always)]
    unsafe fn mul(self, a: __m256i, b: __m256i) -> __m256i {
        unsafe {
            let even = self.barrett64(_mm256_mul_epu32(a, b));
            let odd = self.barrett64(_mm256_mul_epu32(
                _mm256_srli_epi64(a, 32),
                _mm256_srli_epi64(b, 32),
            ));
            let r = _mm256_blend_epi32(even, _mm256_slli_epi64(odd, 32), 0b1010_1010);
            csub32(csub32(r, self.q), self.q)
        }
    }

    #[inline(always)]
    unsafe fn add(self, a: __m256i, b: __m256i) -> __m256i {
        unsafe { csub32(_mm256_add_epi32(a, b), self.q) }
    }

    #[inline(always)]
    unsafe fn ct(self, x: __m256i, y: __m256i, z: F8) -> (__m256i, __m256i) {
        unsafe {
            let u = csub32(x, self.two_q);
            let t = self.mul_lazy(z, y);
            (
                _mm256_add_epi32(u, t),
                _mm256_sub_epi32(_mm256_add_epi32(u, self.two_q), t),
            )
        }
    }

    #[inline(always)]
    unsafe fn gs(self, x: __m256i, y: __m256i, z: F8) -> (__m256i, __m256i) {
        unsafe {
            let s = csub32(_mm256_add_epi32(x, y), self.two_q);
            let d = _mm256_sub_epi32(_mm256_add_epi32(x, self.two_q), y);
            (s, self.mul_lazy(z, d))
        }
    }

    #[inline(always)]
    unsafe fn normalize4(self, x: __m256i) -> __m256i {
        unsafe { csub32(csub32(x, self.two_q), self.q) }
    }
}

/// The two halves of the blocks of the layers with `len < 8`, sixteen
/// elements `a = e0..e7`, `b = e8..e15` at a time. Each `split` has a
/// `join` that undoes it.
#[inline(always)]
unsafe fn split4(a: __m256i, b: __m256i) -> (__m256i, __m256i) {
    unsafe {
        (
            _mm256_permute2x128_si256(a, b, 0x20),
            _mm256_permute2x128_si256(a, b, 0x31),
        )
    }
}
// split4 is its own inverse.

/// `(e0 e1 e8 e9 e4 e5 e12 e13)` and `(e2 e3 e10 e11 e6 e7 e14 e15)`; its own inverse.
#[inline(always)]
unsafe fn split2_32(a: __m256i, b: __m256i) -> (__m256i, __m256i) {
    unsafe { (_mm256_unpacklo_epi64(a, b), _mm256_unpackhi_epi64(a, b)) }
}

/// `(e0 e2 e8 e10 e4 e6 e12 e14)` and `(e1 e3 e9 e11 e5 e7 e13 e15)`.
#[inline(always)]
unsafe fn split1_32(a: __m256i, b: __m256i) -> (__m256i, __m256i) {
    unsafe {
        let (fa, fb) = (_mm256_castsi256_ps(a), _mm256_castsi256_ps(b));
        (
            _mm256_castps_si256(_mm256_shuffle_ps(fa, fb, 0b10_00_10_00)),
            _mm256_castps_si256(_mm256_shuffle_ps(fa, fb, 0b11_01_11_01)),
        )
    }
}

#[inline(always)]
unsafe fn join1_32(lo: __m256i, hi: __m256i) -> (__m256i, __m256i) {
    unsafe { (_mm256_unpacklo_epi32(lo, hi), _mm256_unpackhi_epi32(lo, hi)) }
}

/// Lane maps of the small layers: which of the group's blocks each lane of
/// the low half belongs to.
#[inline(always)]
unsafe fn small_layer_idx() -> (__m256i, __m256i, __m256i) {
    unsafe {
        (
            _mm256_setr_epi32(0, 0, 0, 0, 1, 1, 1, 1),
            _mm256_setr_epi32(0, 0, 2, 2, 1, 1, 3, 3),
            _mm256_setr_epi32(0, 1, 4, 5, 2, 3, 6, 7),
        )
    }
}

/// One small layer (`len` 4, 2 or 1) over the whole slice; `k0` is the
/// table index of the layer's first block; `inverse` picks the butterfly.
/// A group of sixteen elements holds `8 / len` blocks, and only their
/// factors are read: the last group ends at the layer's last factor, which
/// is the end of the tables when the transform stops at this layer.
#[inline(always)]
unsafe fn small_layer32(
    m: Q32,
    zw: &[u32],
    zs: &[u32],
    a: &mut [u32],
    len: usize,
    k0: usize,
    inverse: bool,
) {
    unsafe {
        let (i4, i2, i1) = small_layer_idx();
        let p = a.as_mut_ptr();
        let bf = |x, y, z| {
            if inverse {
                m.gs(x, y, z)
            } else {
                m.ct(x, y, z)
            }
        };
        for g in 0..a.len() / 16 {
            let at = p.add(16 * g);
            let (va, vb) = (load32(at), load32(at.add(8)));
            let (x, y) = match len {
                4 => {
                    let (lo, hi) = split4(va, vb);
                    let (lo, hi) = bf(lo, hi, F8::permuted2(zw, zs, k0 + 2 * g, i4));
                    split4(lo, hi)
                }
                2 => {
                    let (lo, hi) = split2_32(va, vb);
                    let (lo, hi) = bf(lo, hi, F8::permuted4(zw, zs, k0 + 4 * g, i2));
                    split2_32(lo, hi)
                }
                _ => {
                    let (lo, hi) = split1_32(va, vb);
                    let (lo, hi) = bf(lo, hi, F8::permuted8(zw, zs, k0 + 8 * g, i1));
                    join1_32(lo, hi)
                }
            };
            store32(at, x);
            store32(at.add(8), y);
        }
    }
}

#[target_feature(enable = "avx2")]
pub(super) unsafe fn ntt32_forward(zq: Zq32, layers: u32, zw: &[u32], zs: &[u32], a: &mut [u32]) {
    unsafe {
        let d = a.len();
        let m = Q32::new(zq);
        let p = a.as_mut_ptr();
        let last = d >> layers;
        let (mut k, mut len) = (1usize, d / 2);
        while len >= last {
            if len >= 8 {
                let mut start = 0;
                while start < d {
                    let z = F8::splat(Factor32 {
                        w: zw[k],
                        shoup: zs[k],
                    });
                    k += 1;
                    let mut j = start;
                    while j < start + len {
                        let (x, y) = m.ct(load32(p.add(j)), load32(p.add(j + len)), z);
                        store32(p.add(j), x);
                        store32(p.add(j + len), y);
                        j += 8;
                    }
                    start += 2 * len;
                }
            } else {
                small_layer32(m, zw, zs, a, len, k, false);
                k += d / (2 * len);
            }
            len >>= 1;
        }
        let mut j = 0;
        while j < d {
            store32(p.add(j), m.normalize4(load32(p.add(j))));
            j += 8;
        }
    }
}

#[target_feature(enable = "avx2")]
pub(super) unsafe fn ntt32_inverse(
    zq: Zq32,
    layers: u32,
    zw: &[u32],
    zs: &[u32],
    scale: Factor32,
    a: &mut [u32],
) {
    unsafe {
        let d = a.len();
        let m = Q32::new(zq);
        let p = a.as_mut_ptr();
        let mut len = d >> layers;
        while len < d {
            let k0 = d / (2 * len);
            if len >= 8 {
                let mut k = k0;
                let mut start = 0;
                while start < d {
                    let z = F8::splat(Factor32 {
                        w: zw[k],
                        shoup: zs[k],
                    });
                    k += 1;
                    let mut j = start;
                    while j < start + len {
                        let (x, y) = m.gs(load32(p.add(j)), load32(p.add(j + len)), z);
                        store32(p.add(j), x);
                        store32(p.add(j + len), y);
                        j += 8;
                    }
                    start += 2 * len;
                }
            } else {
                small_layer32(m, zw, zs, a, len, k0, true);
            }
            len <<= 1;
        }
        let f = F8::splat(scale);
        let mut j = 0;
        while j < d {
            store32(p.add(j), csub32(m.mul_lazy(f, load32(p.add(j))), m.q));
            j += 8;
        }
    }
}

#[target_feature(enable = "avx2")]
pub(super) unsafe fn fft32_layers(zq: Zq32, lw: &[u32], ls: &[u32], a: &mut [u32]) {
    unsafe {
        let n = a.len();
        let m = Q32::new(zq);
        let p = a.as_mut_ptr();
        // len 1, 2, 4: the factors are lw[len + j]; within a group of sixteen
        // every block of a layer uses the same ones.
        let t1 = F8::splat(Factor32 {
            w: lw[1],
            shoup: ls[1],
        });
        let pick = |idx: __m256i| F8 {
            w: _mm256_permutevar8x32_epi32(load32(lw.as_ptr()), idx),
            s: _mm256_permutevar8x32_epi32(load32(ls.as_ptr()), idx),
        };
        // len 2: the lanes of the low half sit at j = 0 1 0 1 0 1 0 1.
        let t2 = pick(_mm256_setr_epi32(2, 3, 2, 3, 2, 3, 2, 3));
        // len 4: j = 0 1 2 3 in each 128-bit half.
        let t4 = pick(_mm256_setr_epi32(4, 5, 6, 7, 4, 5, 6, 7));
        for g in 0..n / 16 {
            let at = p.add(16 * g);
            let (lo, hi) = split1_32(load32(at), load32(at.add(8)));
            let (lo, hi) = m.ct(lo, hi, t1);
            let (va, vb) = join1_32(lo, hi);
            let (lo, hi) = split2_32(va, vb);
            let (lo, hi) = m.ct(lo, hi, t2);
            let (va, vb) = split2_32(lo, hi);
            let (lo, hi) = split4(va, vb);
            let (lo, hi) = m.ct(lo, hi, t4);
            let (va, vb) = split4(lo, hi);
            store32(at, va);
            store32(at.add(8), vb);
        }
        let mut len = 8usize;
        while len < n {
            let mut start = 0;
            while start < n {
                let mut j = 0;
                while j < len {
                    let z = F8::at(lw, ls, len + j);
                    let (x, y) = m.ct(load32(p.add(start + j)), load32(p.add(start + j + len)), z);
                    store32(p.add(start + j), x);
                    store32(p.add(start + j + len), y);
                    j += 8;
                }
                start += 2 * len;
            }
            len <<= 1;
        }
        let mut j = 0;
        while j < n {
            store32(p.add(j), m.normalize4(load32(p.add(j))));
            j += 8;
        }
    }
}

#[target_feature(enable = "avx2")]
pub(super) unsafe fn zq32_lanes(zq: Zq32, a: &mut [u32], op: Lanes32) {
    unsafe {
        let m = Q32::new(zq);
        let n = a.len();
        let p = a.as_mut_ptr();
        let full = n - n % 8;
        match op {
            Lanes32::Mul(b) => {
                for i in (0..full).step_by(8) {
                    store32(p.add(i), m.mul(load32(p.add(i)), load32(b.as_ptr().add(i))));
                }
            }
            Lanes32::MulAdd(b, c) => {
                for i in (0..full).step_by(8) {
                    let t = m.mul(load32(b.as_ptr().add(i)), load32(c.as_ptr().add(i)));
                    store32(p.add(i), m.add(load32(p.add(i)), t));
                }
            }
            Lanes32::Horner(x, c) => {
                let cv = _mm256_set1_epi32(c as i32);
                let px = x.as_ptr().cast::<u32>();
                for i in (0..full).step_by(8) {
                    // Factors are (w, shoup) pairs.
                    let f0 = load32(px.add(2 * i));
                    let f1 = load32(px.add(2 * i + 8));
                    // Even u32 lanes are w, odd are shoup: gather each into order.
                    let idx = _mm256_setr_epi32(0, 2, 4, 6, 1, 3, 5, 7);
                    let g0 = _mm256_permutevar8x32_epi32(f0, idx);
                    let g1 = _mm256_permutevar8x32_epi32(f1, idx);
                    let f = F8 {
                        w: _mm256_permute2x128_si256(g0, g1, 0x20),
                        s: _mm256_permute2x128_si256(g0, g1, 0x31),
                    };
                    let t = csub32(m.mul_lazy(f, load32(p.add(i))), m.q);
                    store32(p.add(i), m.add(t, cv));
                }
            }
            Lanes32::MulAddLazy(f, v) => {
                let f = F8::splat(f);
                for i in (0..full).step_by(8) {
                    let t = m.mul_lazy(f, load32(v.as_ptr().add(i)));
                    store32(
                        p.add(i),
                        csub32(_mm256_add_epi32(load32(p.add(i)), t), m.two_q),
                    );
                }
            }
        }
        zq.lanes_portable(&mut a[full..], op.tail(full));
    }
}

#[target_feature(enable = "avx2")]
pub(super) unsafe fn zq32_dot_fixed(zq: Zq32, factors: &[Factor32], values: &[u32]) -> u32 {
    unsafe {
        let m = Q32::new(zq);
        let n = values.len();
        let full = n - n % 8;
        let pf = factors.as_ptr().cast::<u32>();
        let idx = _mm256_setr_epi32(0, 2, 4, 6, 1, 3, 5, 7);
        let mut acc = _mm256_setzero_si256();
        for i in (0..full).step_by(8) {
            let g0 = _mm256_permutevar8x32_epi32(load32(pf.add(2 * i)), idx);
            let g1 = _mm256_permutevar8x32_epi32(load32(pf.add(2 * i + 8)), idx);
            let f = F8 {
                w: _mm256_permute2x128_si256(g0, g1, 0x20),
                s: _mm256_permute2x128_si256(g0, g1, 0x31),
            };
            let t = m.mul_lazy(f, load32(values.as_ptr().add(i)));
            acc = csub32(_mm256_add_epi32(acc, t), m.two_q);
        }
        let mut lanes = [0u32; 8];
        store32(lanes.as_mut_ptr(), acc);
        let mut total = 0u32;
        for l in lanes {
            total = zq.add(total, crate::zq32::csub(l, zq.q));
        }
        zq.add(
            total,
            zq.dot_fixed_portable(&factors[full..], &values[full..]),
        )
    }
}

// ---------------------------------------------------------------------------
// GF(2)-linear maps on bytes and 16-bit words.

/// The same sixteen bytes in both halves, for `_mm256_shuffle_epi8`.
#[inline(always)]
unsafe fn table(t: &[u8; 16]) -> __m256i {
    unsafe { _mm256_broadcastsi128_si256(_mm_loadu_si128(t.as_ptr().cast())) }
}

/// `dst = M(x) ^ dst` if `maps_x`, else `dst = M(dst) ^ x`, on the largest
/// prefix of whole vectors, whose length is returned.
#[target_feature(enable = "avx2")]
pub unsafe fn map8(tables: &[[u8; 16]; 2], x: &[u8], maps_x: bool, dst: &mut [u8]) -> usize {
    unsafe {
        let (low, high, m) = (table(&tables[0]), table(&tables[1]), _mm256_set1_epi8(15));
        let n = dst.len() / 32 * 32;
        for at in (0..n).step_by(32) {
            let p = dst.as_mut_ptr().add(at).cast::<__m256i>();
            let (a, b) = (
                _mm256_loadu_si256(x.as_ptr().add(at).cast()),
                _mm256_loadu_si256(p),
            );
            let (v, add) = if maps_x { (a, b) } else { (b, a) };
            let l = _mm256_shuffle_epi8(low, _mm256_and_si256(v, m));
            let h = _mm256_shuffle_epi8(high, _mm256_and_si256(_mm256_srli_epi16::<4>(v), m));
            _mm256_storeu_si256(p, _mm256_xor_si256(add, _mm256_xor_si256(l, h)));
        }
        n
    }
}

/// [map8] on 16-bit words.
#[target_feature(enable = "avx2")]
pub unsafe fn map16(tables: &[[u8; 16]; 8], x: &[u16], maps_x: bool, dst: &mut [u16]) -> usize {
    unsafe {
        // Tables of the low and the high byte of each nibble's image.
        let t = |k: usize| table(&tables[k]);
        let low = [t(0), t(2), t(4), t(6)];
        let high = [t(1), t(3), t(5), t(7)];
        // The nibble sits in the low byte of each word; the high byte's
        // index has its top bit set, which looks up zero.
        let (m, z) = (_mm256_set1_epi16(15), _mm256_set1_epi16(i16::MIN));
        let n = dst.len() / 16 * 16;
        for at in (0..n).step_by(16) {
            let p = dst.as_mut_ptr().add(at).cast::<__m256i>();
            let (a, b) = (
                _mm256_loadu_si256(x.as_ptr().add(at).cast()),
                _mm256_loadu_si256(p),
            );
            let (v, add) = if maps_x { (a, b) } else { (b, a) };
            let nibbles = [
                v,
                _mm256_srli_epi16::<4>(v),
                _mm256_srli_epi16::<8>(v),
                _mm256_srli_epi16::<12>(v),
            ];
            let (mut l, mut h) = (add, _mm256_setzero_si256());
            for k in 0..4 {
                let i = _mm256_or_si256(_mm256_and_si256(nibbles[k], m), z);
                l = _mm256_xor_si256(l, _mm256_shuffle_epi8(low[k], i));
                h = _mm256_xor_si256(h, _mm256_shuffle_epi8(high[k], i));
            }
            _mm256_storeu_si256(p, _mm256_xor_si256(l, _mm256_slli_epi16::<8>(h)));
        }
        n
    }
}
