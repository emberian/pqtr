//! Advanced SIMD (NEON) kernels for 32-bit lanes and for GF(2)-linear maps
//! on bytes and 16-bit words. Every aarch64 target has
//! NEON; the functions are `unsafe` because they read and write through raw
//! pointers within the bounds their caller in `super` has checked.
//!
//! What a kernel requires of its arguments, all of it checked by its
//! wrapper in `super` before the call:
//! - a transform (`ntt32_*`, `fft32_layers`): a slice whose length is a
//!   power of two, at least 16, and tables with at least that many entries;
//!   for `ntt32_*`, `1 <= layers <= log2(length)` and tables with at least
//!   `2^layers` entries;
//! - a lane-wise kernel, a dot product or a linear map (`map8`, `map16`):
//!   every operand as long as the first.
//!
//! There are no kernels here for `q < 2^62`. NEON has no 64-bit lane
//! multiply, so a Shoup product takes about ten 32-bit multiplies per two
//! lanes, against two `mul` and one `umulh` per lane in the scalar code; by
//! instruction count that is at most 1.3 times faster on an M2 (not
//! measured), and the portable transform there already runs at 1.3 ns per
//! butterfly.

use crate::zq32::{Factor32, Zq32};
use core::arch::aarch64::*;

use super::Lanes32;

#[inline(always)]
unsafe fn load(p: *const u32) -> uint32x4_t {
    unsafe { vld1q_u32(p) }
}

#[inline(always)]
unsafe fn store(p: *mut u32, v: uint32x4_t) {
    unsafe { vst1q_u32(p, v) }
}

/// `x - m` where `x >= m`, else `x`.
#[inline(always)]
unsafe fn csub(x: uint32x4_t, m: uint32x4_t) -> uint32x4_t {
    unsafe { vminq_u32(x, vsubq_u32(x, m)) }
}

/// High 32 bits of `a * b`, lane-wise.
#[inline(always)]
unsafe fn mulhi(a: uint32x4_t, b: uint32x4_t) -> uint32x4_t {
    unsafe {
        let lo = vmull_u32(vget_low_u32(a), vget_low_u32(b));
        let hi = vmull_high_u32(a, b);
        vuzp2q_u32(vreinterpretq_u32_u64(lo), vreinterpretq_u32_u64(hi))
    }
}

#[derive(Clone, Copy)]
struct F4 {
    w: uint32x4_t,
    s: uint32x4_t,
}

impl F4 {
    #[inline(always)]
    unsafe fn splat(f: Factor32) -> Self {
        unsafe {
            Self {
                w: vdupq_n_u32(f.w),
                s: vdupq_n_u32(f.shoup),
            }
        }
    }
    /// Entries `t[i..i + 4]`.
    #[inline(always)]
    unsafe fn at(zw: &[u32], zs: &[u32], i: usize) -> Self {
        debug_assert!(i + 4 <= zw.len() && i + 4 <= zs.len());
        unsafe {
            Self {
                w: load(zw.as_ptr().add(i)),
                s: load(zs.as_ptr().add(i)),
            }
        }
    }
    /// `(t[i], t[i], t[i + 1], t[i + 1])`.
    #[inline(always)]
    unsafe fn doubled(zw: &[u32], zs: &[u32], i: usize) -> Self {
        debug_assert!(i + 2 <= zw.len() && i + 2 <= zs.len());
        unsafe {
            let g = |t: &[u32]| {
                let v = vld1_u32(t.as_ptr().add(i));
                vcombine_u32(vzip1_u32(v, v), vzip2_u32(v, v))
            };
            Self { w: g(zw), s: g(zs) }
        }
    }
    /// `(t[i], t[i + 1], t[i], t[i + 1])`.
    #[inline(always)]
    unsafe fn repeated(zw: &[u32], zs: &[u32], i: usize) -> Self {
        debug_assert!(i + 2 <= zw.len() && i + 2 <= zs.len());
        unsafe {
            let g = |t: &[u32]| {
                let v = vld1_u32(t.as_ptr().add(i));
                vcombine_u32(v, v)
            };
            Self { w: g(zw), s: g(zs) }
        }
    }
    /// Four `(w, shoup)` pairs from memory.
    #[inline(always)]
    unsafe fn pairs(f: *const Factor32) -> Self {
        unsafe {
            let v = vld2q_u32(f.cast::<u32>());
            Self { w: v.0, s: v.1 }
        }
    }
}

#[derive(Clone, Copy)]
struct Q {
    q: uint32x4_t,
    two_q: uint32x4_t,
    q2: uint32x2_t,
    mu: uint32x2_t,
    sh_in: int64x2_t,
    sh_out: int64x2_t,
}

impl Q {
    #[inline(always)]
    unsafe fn new(zq: Zq32) -> Self {
        unsafe {
            Self {
                q: vdupq_n_u32(zq.q),
                two_q: vdupq_n_u32(zq.two_q),
                q2: vdup_n_u32(zq.q),
                mu: vdup_n_u32(zq.mu() as u32),
                sh_in: vdupq_n_s64(-(zq.bits() as i64 - 2)),
                sh_out: vdupq_n_s64(-(zq.bits() as i64 + 2)),
            }
        }
    }

    #[inline(always)]
    unsafe fn mul_lazy(self, f: F4, y: uint32x4_t) -> uint32x4_t {
        unsafe { vmlsq_u32(vmulq_u32(f.w, y), mulhi(f.s, y), self.q) }
    }

    /// Barrett reduction of `x < q * 2^bits` to below `3q`, narrowed.
    #[inline(always)]
    unsafe fn barrett(self, x: uint64x2_t) -> uint32x2_t {
        unsafe {
            let t = vmovn_u64(vshlq_u64(x, self.sh_in));
            let qh = vmovn_u64(vshlq_u64(vmull_u32(t, self.mu), self.sh_out));
            vmovn_u64(vmlsl_u32(x, qh, self.q2))
        }
    }

    #[inline(always)]
    unsafe fn mul(self, a: uint32x4_t, b: uint32x4_t) -> uint32x4_t {
        unsafe {
            let lo = self.barrett(vmull_u32(vget_low_u32(a), vget_low_u32(b)));
            let hi = self.barrett(vmull_high_u32(a, b));
            let r = vcombine_u32(lo, hi);
            csub(csub(r, self.q), self.q)
        }
    }

    #[inline(always)]
    unsafe fn add(self, a: uint32x4_t, b: uint32x4_t) -> uint32x4_t {
        unsafe { csub(vaddq_u32(a, b), self.q) }
    }

    #[inline(always)]
    unsafe fn ct(self, x: uint32x4_t, y: uint32x4_t, z: F4) -> (uint32x4_t, uint32x4_t) {
        unsafe {
            let u = csub(x, self.two_q);
            let t = self.mul_lazy(z, y);
            (vaddq_u32(u, t), vsubq_u32(vaddq_u32(u, self.two_q), t))
        }
    }

    #[inline(always)]
    unsafe fn gs(self, x: uint32x4_t, y: uint32x4_t, z: F4) -> (uint32x4_t, uint32x4_t) {
        unsafe {
            let s = csub(vaddq_u32(x, y), self.two_q);
            let d = vsubq_u32(vaddq_u32(x, self.two_q), y);
            (s, self.mul_lazy(z, d))
        }
    }

    #[inline(always)]
    unsafe fn normalize4(self, x: uint32x4_t) -> uint32x4_t {
        unsafe { csub(csub(x, self.two_q), self.q) }
    }
}

/// Eight elements `a = e0..e3`, `b = e4..e7` as the halves of the blocks of
/// a `len = 2` layer: `(e0 e1 e4 e5)`, `(e2 e3 e6 e7)`. Its own inverse.
#[inline(always)]
unsafe fn split2(a: uint32x4_t, b: uint32x4_t) -> (uint32x4_t, uint32x4_t) {
    unsafe {
        let (a, b) = (vreinterpretq_u64_u32(a), vreinterpretq_u64_u32(b));
        (
            vreinterpretq_u32_u64(vzip1q_u64(a, b)),
            vreinterpretq_u32_u64(vzip2q_u64(a, b)),
        )
    }
}

/// The same for `len = 1`: `(e0 e2 e4 e6)`, `(e1 e3 e5 e7)`; undone by [join1].
#[inline(always)]
unsafe fn split1(a: uint32x4_t, b: uint32x4_t) -> (uint32x4_t, uint32x4_t) {
    unsafe { (vuzp1q_u32(a, b), vuzp2q_u32(a, b)) }
}

#[inline(always)]
unsafe fn join1(lo: uint32x4_t, hi: uint32x4_t) -> (uint32x4_t, uint32x4_t) {
    unsafe { (vzip1q_u32(lo, hi), vzip2q_u32(lo, hi)) }
}

/// One layer with `len` 2 or 1 over the whole slice; `k0` is the table
/// index of the layer's first block.
#[inline(always)]
unsafe fn small_layer(
    m: Q,
    zw: &[u32],
    zs: &[u32],
    a: &mut [u32],
    len: usize,
    k0: usize,
    inverse: bool,
) {
    unsafe {
        let p = a.as_mut_ptr();
        let bf = |x, y, z| {
            if inverse {
                m.gs(x, y, z)
            } else {
                m.ct(x, y, z)
            }
        };
        for g in 0..a.len() / 8 {
            let at = p.add(8 * g);
            let (va, vb) = (load(at), load(at.add(4)));
            let (x, y) = if len == 2 {
                let (lo, hi) = split2(va, vb);
                let (lo, hi) = bf(lo, hi, F4::doubled(zw, zs, k0 + 2 * g));
                split2(lo, hi)
            } else {
                let (lo, hi) = split1(va, vb);
                let (lo, hi) = bf(lo, hi, F4::at(zw, zs, k0 + 4 * g));
                join1(lo, hi)
            };
            store(at, x);
            store(at.add(4), y);
        }
    }
}

pub(super) unsafe fn ntt32_forward(zq: Zq32, layers: u32, zw: &[u32], zs: &[u32], a: &mut [u32]) {
    unsafe {
        let d = a.len();
        let m = Q::new(zq);
        let p = a.as_mut_ptr();
        let last = d >> layers;
        let (mut k, mut len) = (1usize, d / 2);
        while len >= last {
            if len >= 4 {
                let mut start = 0;
                while start < d {
                    let z = F4::splat(Factor32 {
                        w: zw[k],
                        shoup: zs[k],
                    });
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
            } else {
                small_layer(m, zw, zs, a, len, k, false);
                k += d / (2 * len);
            }
            len >>= 1;
        }
        let mut j = 0;
        while j < d {
            store(p.add(j), m.normalize4(load(p.add(j))));
            j += 4;
        }
    }
}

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
        let m = Q::new(zq);
        let p = a.as_mut_ptr();
        let mut len = d >> layers;
        while len < d {
            let k0 = d / (2 * len);
            if len >= 4 {
                let mut k = k0;
                let mut start = 0;
                while start < d {
                    let z = F4::splat(Factor32 {
                        w: zw[k],
                        shoup: zs[k],
                    });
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
            } else {
                small_layer(m, zw, zs, a, len, k0, true);
            }
            len <<= 1;
        }
        let f = F4::splat(scale);
        let mut j = 0;
        while j < d {
            store(p.add(j), csub(m.mul_lazy(f, load(p.add(j))), m.q));
            j += 4;
        }
    }
}

pub(super) unsafe fn fft32_layers(zq: Zq32, lw: &[u32], ls: &[u32], a: &mut [u32]) {
    unsafe {
        let n = a.len();
        let m = Q::new(zq);
        let p = a.as_mut_ptr();
        let t1 = F4::splat(Factor32 {
            w: lw[1],
            shoup: ls[1],
        });
        // len 2: the lanes of the low half sit at j = 0 1 0 1.
        let t2 = F4::repeated(lw, ls, 2);
        for g in 0..n / 8 {
            let at = p.add(8 * g);
            let (lo, hi) = split1(load(at), load(at.add(4)));
            let (lo, hi) = m.ct(lo, hi, t1);
            let (va, vb) = join1(lo, hi);
            let (lo, hi) = split2(va, vb);
            let (lo, hi) = m.ct(lo, hi, t2);
            let (va, vb) = split2(lo, hi);
            store(at, va);
            store(at.add(4), vb);
        }
        let mut len = 4usize;
        while len < n {
            let mut start = 0;
            while start < n {
                let mut j = 0;
                while j < len {
                    let z = F4::at(lw, ls, len + j);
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

pub(super) unsafe fn zq32_lanes(zq: Zq32, a: &mut [u32], op: Lanes32) {
    unsafe {
        let m = Q::new(zq);
        let n = a.len();
        let p = a.as_mut_ptr();
        let full = n - n % 4;
        match op {
            Lanes32::Mul(b) => {
                for i in (0..full).step_by(4) {
                    store(p.add(i), m.mul(load(p.add(i)), load(b.as_ptr().add(i))));
                }
            }
            Lanes32::MulAdd(b, c) => {
                for i in (0..full).step_by(4) {
                    let t = m.mul(load(b.as_ptr().add(i)), load(c.as_ptr().add(i)));
                    store(p.add(i), m.add(load(p.add(i)), t));
                }
            }
            Lanes32::Horner(x, c) => {
                let cv = vdupq_n_u32(c);
                for i in (0..full).step_by(4) {
                    let f = F4::pairs(x.as_ptr().add(i));
                    let t = csub(m.mul_lazy(f, load(p.add(i))), m.q);
                    store(p.add(i), m.add(t, cv));
                }
            }
            Lanes32::MulAddLazy(f, v) => {
                let f = F4::splat(f);
                for i in (0..full).step_by(4) {
                    let t = m.mul_lazy(f, load(v.as_ptr().add(i)));
                    store(p.add(i), csub(vaddq_u32(load(p.add(i)), t), m.two_q));
                }
            }
        }
        zq.lanes_portable(&mut a[full..], op.tail(full));
    }
}

pub(super) unsafe fn zq32_dot_fixed(zq: Zq32, factors: &[Factor32], values: &[u32]) -> u32 {
    unsafe {
        let m = Q::new(zq);
        let n = values.len();
        let full = n - n % 4;
        let mut acc = vdupq_n_u32(0);
        for i in (0..full).step_by(4) {
            let f = F4::pairs(factors.as_ptr().add(i));
            let t = m.mul_lazy(f, load(values.as_ptr().add(i)));
            acc = csub(vaddq_u32(acc, t), m.two_q);
        }
        let mut lanes = [0u32; 4];
        store(lanes.as_mut_ptr(), acc);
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

/// `dst = M(x) ^ dst` if `maps_x`, else `dst = M(dst) ^ x`, on the largest
/// prefix of whole vectors, whose length is returned.
pub unsafe fn map8(tables: &[[u8; 16]; 2], x: &[u8], maps_x: bool, dst: &mut [u8]) -> usize {
    unsafe {
        let (low, high) = (vld1q_u8(tables[0].as_ptr()), vld1q_u8(tables[1].as_ptr()));
        let m = vdupq_n_u8(15);
        let n = dst.len() / 16 * 16;
        for at in (0..n).step_by(16) {
            let p = dst.as_mut_ptr().add(at);
            let (a, b) = (vld1q_u8(x.as_ptr().add(at)), vld1q_u8(p));
            let (v, add) = if maps_x { (a, b) } else { (b, a) };
            let l = vqtbl1q_u8(low, vandq_u8(v, m));
            let h = vqtbl1q_u8(high, vshrq_n_u8::<4>(v));
            vst1q_u8(p, veorq_u8(add, veorq_u8(l, h)));
        }
        n
    }
}

/// [map8] on 16-bit words, low and high bytes in separate registers.
pub unsafe fn map16(tables: &[[u8; 16]; 8], x: &[u16], maps_x: bool, dst: &mut [u16]) -> usize {
    unsafe {
        // Tables of the low and the high byte of each nibble's image.
        let t = |k: usize| vld1q_u8(tables[k].as_ptr());
        let low = [t(0), t(2), t(4), t(6)];
        let high = [t(1), t(3), t(5), t(7)];
        let m = vdupq_n_u8(15);
        let n = dst.len() / 16 * 16;
        for at in (0..n).step_by(16) {
            let p = dst.as_mut_ptr().add(at).cast::<u8>();
            let (a, b) = (vld2q_u8(x.as_ptr().add(at).cast()), vld2q_u8(p));
            let (v, mut y) = if maps_x { (a, b) } else { (b, a) };
            let nibbles = [
                vandq_u8(v.0, m),
                vshrq_n_u8::<4>(v.0),
                vandq_u8(v.1, m),
                vshrq_n_u8::<4>(v.1),
            ];
            for k in 0..4 {
                y.0 = veorq_u8(y.0, vqtbl1q_u8(low[k], nibbles[k]));
                y.1 = veorq_u8(y.1, vqtbl1q_u8(high[k], nibbles[k]));
            }
            vst2q_u8(p, y);
        }
        n
    }
}
