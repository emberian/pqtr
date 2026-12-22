//! GF(2^w) for w = 8 (n <= 255), w = 10 (n <= 1023) and w = 3 (exhaustive
//! tests only). Addition is XOR. An element is a byte or a 16-bit word; on
//! the wire it takes w bits.
//!
//! The kernels are `axpy` (a public or fixed coefficient times a vector)
//! and `hadamard` (elementwise). `axpy` multiplies by table lookup on the
//! nibbles of the *data* in a register (NEON `tbl`, AVX2 `pshufb`), so its time does not
//! depend on the data; the coefficient picks which tables are loaded and is
//! public everywhere in this crate. `hadamard` and `dot` multiply by shifts
//! and masks, for products of two shares. `mul` and `inv` use log tables in
//! memory and are for public values only.
use std::fmt::Debug;

pub trait Gf: Copy + Send + Sync + 'static {
    type E: Copy + Clone + Debug + Default + PartialEq + Eq + Ord + std::hash::Hash + Send + Sync + 'static;
    /// Bits per element.
    const W: usize;
    fn el(x: usize) -> Self::E;
    fn val(x: Self::E) -> usize;
    fn mul(a: Self::E, b: Self::E) -> Self::E;
    fn inv(a: Self::E) -> Self::E;
    /// dst += c * src.
    fn axpy(dst: &mut [Self::E], c: Self::E, src: &[Self::E]);
    /// Uniform elements from uniform bytes, `SAMPLE` bytes each.
    const SAMPLE: usize;
    fn sample(bytes: &[u8], out: &mut [Self::E]);
    fn pack(v: &[Self::E]) -> Vec<u8>;
    /// None unless `b` is the canonical packing of `len` elements.
    fn unpack(b: &[u8], len: usize) -> Option<Vec<Self::E>>;

    fn add(a: Self::E, b: Self::E) -> Self::E;
    fn one() -> Self::E {
        Self::el(1)
    }
    fn add_assign(dst: &mut [Self::E], src: &[Self::E]) {
        assert_eq!(dst.len(), src.len());
        for (d, &s) in dst.iter_mut().zip(src) {
            *d = Self::add(*d, s)
        }
    }
    /// dst += a * b, elementwise, in time independent of the values.
    fn hadamard(dst: &mut [Self::E], a: &[Self::E], b: &[Self::E]);
    fn dot(a: &[Self::E], b: &[Self::E]) -> Self::E {
        let mut all = vec![Self::E::default(); a.len()];
        Self::hadamard(&mut all, a, b);
        all.into_iter().fold(Self::E::default(), Self::add)
    }
    fn pow(a: Self::E, k: usize) -> Self::E {
        (0..k).fold(Self::one(), |x, _| Self::mul(x, a))
    }
    fn packed_len(len: usize) -> usize {
        (len * Self::W).div_ceil(8)
    }
    /// The smaller root rho of X^2 + X = a. The other root is rho + 1, so
    /// the map x -> x^2 + x is two to one; None when a is not in its image.
    fn artin_schreier(a: Self::E) -> Option<Self::E>;
}

const fn exp_table<const Q: usize, const D: usize>(poly: usize) -> [u16; D] {
    let mut t = [0u16; D];
    let (mut i, mut x) = (0, 1usize);
    while i < D {
        t[i] = x as u16;
        x <<= 1;
        if x >= Q {
            x ^= poly
        }
        i += 1;
    }
    t
}
const fn log_table<const Q: usize, const D: usize>(exp: &[u16; D]) -> [u16; Q] {
    let mut t = [0u16; Q];
    let mut i = 0;
    while i < Q - 1 {
        t[exp[i] as usize] = i as u16;
        i += 1;
    }
    t
}
const fn root_table<const Q: usize, const D: usize>(exp: &[u16; D], log: &[u16; Q]) -> [u16; Q] {
    // Q marks "no root".
    let mut t = [Q as u16; Q];
    let mut x = Q;
    while x > 0 {
        x -= 1;
        let sq = if x == 0 { 0 } else { exp[2 * log[x] as usize] as usize };
        t[sq ^ x] = x as u16;
    }
    t
}

macro_rules! field {
    ($name:ident, $e:ty, $w:expr, $poly:expr, $sample:expr) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub struct $name;
        impl $name {
            const Q: usize = 1 << $w;
            const EXP: [u16; 2 << $w] = exp_table::<{ 1 << $w }, { 2 << $w }>($poly);
            const LOG: [u16; 1 << $w] = log_table::<{ 1 << $w }, { 2 << $w }>(&Self::EXP);
            const ROOT: [u16; 1 << $w] = root_table(&Self::EXP, &Self::LOG);
            fn exp_s() -> &'static [u16; 2 << $w] {
                static T: [u16; 2 << $w] = $name::EXP;
                &T
            }
            fn log_s() -> &'static [u16; 1 << $w] {
                static T: [u16; 1 << $w] = $name::LOG;
                &T
            }
        }
        impl Gf for $name {
            type E = $e;
            const W: usize = $w;
            const SAMPLE: usize = $sample;
            fn el(x: usize) -> $e {
                assert!(x < Self::Q);
                x as $e
            }
            fn val(x: $e) -> usize {
                x as usize
            }
            #[inline]
            fn add(a: $e, b: $e) -> $e {
                a ^ b
            }
            #[inline]
            fn mul(a: $e, b: $e) -> $e {
                if a == 0 || b == 0 {
                    return 0;
                }
                let l = Self::log_s();
                Self::exp_s()[l[a as usize] as usize + l[b as usize] as usize] as $e
            }
            fn inv(a: $e) -> $e {
                assert!(a != 0, "inverse of zero");
                Self::exp_s()[Self::Q - 1 - Self::log_s()[a as usize] as usize] as $e
            }
            fn axpy(dst: &mut [$e], c: $e, src: &[$e]) {
                assert_eq!(dst.len(), src.len());
                if c == 0 {
                    return;
                }
                if c == 1 {
                    return Self::add_assign(dst, src);
                }
                // Products of c with every value of each nibble.
                let t: [[u16; 16]; 3] = std::array::from_fn(|k| {
                    std::array::from_fn(|x| {
                        let v = x << (4 * k);
                        if v < Self::Q { Self::mul(c, v as $e) as u16 } else { 0 }
                    })
                });
                kernel::axpy(dst, &t, src);
            }
            fn hadamard(dst: &mut [$e], a: &[$e], b: &[$e]) {
                assert!(dst.len() == a.len() && a.len() == b.len());
                const LOW: $e = ($poly & ((1usize << $w) - 1)) as $e;
                const MASK: $e = ((1usize << $w) - 1) as $e;
                for ((d, &a), &b) in dst.iter_mut().zip(a).zip(b) {
                    let (mut x, mut y) = (a, 0);
                    for i in 0..$w {
                        y ^= x & (0 as $e).wrapping_sub(b >> i & 1);
                        let top = (0 as $e).wrapping_sub(x >> ($w - 1) & 1);
                        x = (x << 1 & MASK) ^ (top & LOW);
                    }
                    *d ^= y;
                }
            }
            fn sample(bytes: &[u8], out: &mut [$e]) {
                for (o, b) in out.iter_mut().zip(bytes.chunks_exact($sample)) {
                    let v = b.iter().rev().fold(0usize, |v, &x| v << 8 | x as usize);
                    *o = (v & (Self::Q - 1)) as $e;
                }
            }
            fn pack(v: &[$e]) -> Vec<u8> {
                let mut out = Vec::with_capacity(Self::packed_len(v.len()));
                let (mut acc, mut bits) = (0u32, 0);
                for &x in v {
                    acc |= (x as u32) << bits;
                    bits += $w;
                    while bits >= 8 {
                        out.push(acc as u8);
                        acc >>= 8;
                        bits -= 8;
                    }
                }
                if bits > 0 {
                    out.push(acc as u8)
                }
                out
            }
            fn unpack(b: &[u8], len: usize) -> Option<Vec<$e>> {
                if b.len() != Self::packed_len(len) {
                    return None;
                }
                let mut out = Vec::with_capacity(len);
                let (mut acc, mut bits) = (0u32, 0);
                for &x in b {
                    acc |= (x as u32) << bits;
                    bits += 8;
                    while bits >= $w && out.len() < len {
                        out.push((acc & (Self::Q as u32 - 1)) as $e);
                        acc >>= $w;
                        bits -= $w;
                    }
                }
                (acc == 0).then_some(out)
            }
            fn artin_schreier(a: $e) -> Option<$e> {
                static T: [u16; 1 << $w] = $name::ROOT;
                let r = T[a as usize] as usize;
                (r < Self::Q).then_some(r as $e)
            }
        }
    };
}

// x^3 + x + 1, x^8 + x^4 + x^3 + x^2 + 1, x^10 + x^3 + 1: primitive, so x
// generates the multiplicative group and the log tables are complete.
field!(G3, u8, 3, 0b1011, 1);
field!(G8, u8, 8, 0x11d, 1);
field!(G10, u16, 10, 0x409, 2);

#[allow(unsafe_code)] // to move onto pqtr_arith::linear2
mod kernel {
    #[cfg(target_arch = "x86_64")]
    mod x86 {
        use std::arch::x86_64::*;
        #[target_feature(enable = "avx2")]
        fn table(t: [u8; 16]) -> __m256i {
            // SAFETY: sixteen readable bytes.
            _mm256_broadcastsi128_si256(unsafe { _mm_loadu_si128(t.as_ptr().cast()) })
        }
        /// Both return how many elements they did, a multiple of the width.
        #[target_feature(enable = "avx2")]
        pub fn bytes(dst: &mut [u8], lo: &[u8; 16], hi: &[u8; 16], src: &[u8]) -> usize {
            let (tl, th, m) = (table(*lo), table(*hi), _mm256_set1_epi8(15));
            for (d, s) in dst.chunks_exact_mut(32).zip(src.chunks_exact(32)) {
                // SAFETY: 32 readable, and writable, bytes each.
                unsafe {
                    let x = _mm256_loadu_si256(s.as_ptr().cast());
                    let l = _mm256_shuffle_epi8(tl, _mm256_and_si256(x, m));
                    let h = _mm256_shuffle_epi8(th, _mm256_and_si256(_mm256_srli_epi16::<4>(x), m));
                    let y = _mm256_loadu_si256(d.as_ptr().cast());
                    _mm256_storeu_si256(d.as_mut_ptr().cast(), _mm256_xor_si256(y, _mm256_xor_si256(l, h)));
                }
            }
            dst.len() / 32 * 32
        }
        #[target_feature(enable = "avx2")]
        pub fn words(dst: &mut [u16], t: &[[u16; 16]; 3], src: &[u16]) -> usize {
            // The nibble sits in the low byte of each word; the high byte's
            // index is 0x80, which gives zero.
            let low = [0, 1, 2].map(|k| table(std::array::from_fn(|i| t[k][i] as u8)));
            let high = [0, 1, 2].map(|k| table(std::array::from_fn(|i| (t[k][i] >> 8) as u8)));
            let (m, z) = (_mm256_set1_epi16(15), _mm256_set1_epi16(0x8000u16 as i16));
            for (d, s) in dst.chunks_exact_mut(16).zip(src.chunks_exact(16)) {
                // SAFETY: 32 readable, and writable, bytes each.
                unsafe {
                    let x = _mm256_loadu_si256(s.as_ptr().cast());
                    let n = [x, _mm256_srli_epi16::<4>(x), _mm256_srli_epi16::<8>(x)];
                    let mut y = _mm256_loadu_si256(d.as_ptr().cast());
                    for k in 0..3 {
                        let i = _mm256_or_si256(_mm256_and_si256(n[k], m), z);
                        y = _mm256_xor_si256(y, _mm256_shuffle_epi8(low[k], i));
                        y = _mm256_xor_si256(y, _mm256_slli_epi16::<8>(_mm256_shuffle_epi8(high[k], i)));
                    }
                    _mm256_storeu_si256(d.as_mut_ptr().cast(), y);
                }
            }
            dst.len() / 16 * 16
        }
    }
    pub trait Word: Copy {
        fn axpy(dst: &mut [Self], t: &[[u16; 16]; 3], src: &[Self]);
    }
    pub fn axpy<W: Word>(dst: &mut [W], t: &[[u16; 16]; 3], src: &[W]) {
        W::axpy(dst, t, src)
    }
    impl Word for u8 {
        fn axpy(dst: &mut [u8], t: &[[u16; 16]; 3], src: &[u8]) {
            let lo: [u8; 16] = std::array::from_fn(|i| t[0][i] as u8);
            let hi: [u8; 16] = std::array::from_fn(|i| t[1][i] as u8);
            #[allow(unused_mut)]
            let mut at = 0;
            #[cfg(target_arch = "aarch64")]
            // SAFETY: NEON is baseline on aarch64; every pointer stays below
            // the common length, checked by the loop condition.
            unsafe {
                use std::arch::aarch64::*;
                let (tl, th, m) = (vld1q_u8(lo.as_ptr()), vld1q_u8(hi.as_ptr()), vdupq_n_u8(15));
                while at + 16 <= src.len().min(dst.len()) {
                    let x = vld1q_u8(src.as_ptr().add(at));
                    let p = veorq_u8(vqtbl1q_u8(tl, vandq_u8(x, m)), vqtbl1q_u8(th, vshrq_n_u8(x, 4)));
                    let d = dst.as_mut_ptr().add(at);
                    vst1q_u8(d, veorq_u8(vld1q_u8(d), p));
                    at += 16;
                }
            }
            #[cfg(target_arch = "x86_64")]
            if std::arch::is_x86_feature_detected!("avx2") {
                // SAFETY: the feature was just detected.
                at = unsafe { x86::bytes(dst, &lo, &hi, src) };
            }
            // The tail, and machines with neither: table lookups in memory.
            for (d, &x) in dst[at..].iter_mut().zip(&src[at..]) {
                *d ^= lo[x as usize & 15] ^ hi[x as usize >> 4]
            }
        }
    }
    impl Word for u16 {
        fn axpy(dst: &mut [u16], t: &[[u16; 16]; 3], src: &[u16]) {
            #[allow(unused_mut)]
            let mut at = 0;
            #[cfg(target_arch = "aarch64")]
            // SAFETY: as above.
            unsafe {
                use std::arch::aarch64::*;
                let table = |k: usize, s: u32| {
                    let b: [u8; 16] = std::array::from_fn(|i| (t[k][i] >> s) as u8);
                    vld1q_u8(b.as_ptr())
                };
                let lo = [table(0, 0), table(1, 0), table(2, 0)];
                let hi = [table(0, 8), table(1, 8), table(2, 8)];
                let m = vdupq_n_u8(15);
                while at + 16 <= src.len().min(dst.len()) {
                    let x = vld2q_u8(src.as_ptr().add(at) as *const u8);
                    let n = [vandq_u8(x.0, m), vshrq_n_u8(x.0, 4), vandq_u8(x.1, m)];
                    let d = dst.as_mut_ptr().add(at) as *mut u8;
                    let mut y = vld2q_u8(d);
                    for k in 0..3 {
                        y.0 = veorq_u8(y.0, vqtbl1q_u8(lo[k], n[k]));
                        y.1 = veorq_u8(y.1, vqtbl1q_u8(hi[k], n[k]));
                    }
                    vst2q_u8(d, y);
                    at += 16;
                }
            }
            #[cfg(target_arch = "x86_64")]
            if std::arch::is_x86_feature_detected!("avx2") {
                // SAFETY: the feature was just detected.
                at = unsafe { x86::words(dst, t, src) };
            }
            for (d, &x) in dst[at..].iter_mut().zip(&src[at..]) {
                let x = x as usize;
                *d ^= t[0][x & 15] ^ t[1][x >> 4 & 15] ^ t[2][x >> 8 & 15]
            }
        }
    }
}

/// out[i] += sum_j coeff(i, j) * rows[j], in cache-sized blocks.
pub fn matmul<F: Gf>(out: &mut [Vec<F::E>], coeff: &dyn Fn(usize, usize) -> F::E, rows: &[&[F::E]]) {
    let len = out.first().map_or(0, Vec::len);
    let mut at = 0;
    while at < len {
        let end = (at + 4096).min(len);
        for (i, o) in out.iter_mut().enumerate() {
            for (j, r) in rows.iter().enumerate() {
                F::axpy(&mut o[at..end], coeff(i, j), &r[at..end]);
            }
        }
        at = end;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn slow<F: Gf>(a: usize, b: usize, poly: usize) -> usize {
        let mut x = 0;
        for i in 0..F::W {
            if b >> i & 1 == 1 {
                x ^= a << i
            }
        }
        for i in (F::W..2 * F::W).rev() {
            if x >> i & 1 == 1 {
                x ^= poly << (i - F::W)
            }
        }
        x
    }

    fn check<F: Gf>(poly: usize) {
        let q = 1usize << F::W;
        let all: Vec<F::E> = (0..q).map(F::el).collect();
        for a in 0..q {
            let mut out = vec![F::el(1); q];
            F::axpy(&mut out, F::el(a), &all);
            let mut had = vec![F::el(1); q];
            F::hadamard(&mut had, &vec![F::el(a); q], &all);
            assert_eq!(had, out);
            for b in 0..q {
                let want = slow::<F>(a, b, poly);
                assert_eq!(F::val(F::mul(F::el(a), F::el(b))), want);
                assert_eq!(F::val(out[b]), want ^ 1);
            }
            if a > 0 {
                assert_eq!(F::mul(F::el(a), F::inv(F::el(a))), F::one());
            }
        }
        // Exactly half the field has roots, and the two are rho, rho + 1.
        let mut have = 0;
        for a in 0..q {
            let roots: Vec<usize> = (0..q).filter(|&x| slow::<F>(x, x, poly) ^ x == a).collect();
            let got = F::artin_schreier(F::el(a)).map(F::val);
            assert_eq!(got, roots.first().copied());
            if let Some(r) = got {
                assert_eq!(roots, vec![r, r ^ 1]);
                have += 1
            }
        }
        assert_eq!(have, q / 2);
        for len in 0..40 {
            let v: Vec<F::E> = (0..len).map(|i| F::el((i * 2654435761) >> 7 & (q - 1))).collect();
            let mut b = F::pack(&v);
            assert_eq!(b.len(), F::packed_len(len));
            assert_eq!(F::unpack(&b, len), Some(v));
            assert_eq!(F::unpack(&b, len + 8), None);
            // Bits past the last element must be zero.
            if len * F::W % 8 != 0 {
                *b.last_mut().unwrap() |= 0x80;
                assert_eq!(F::unpack(&b, len), None);
            }
        }
    }

    #[test]
    fn field_tables_and_kernels_match_schoolbook() {
        check::<G3>(0b1011);
        check::<G8>(0x11d);
        check::<G10>(0x409);
    }
}
