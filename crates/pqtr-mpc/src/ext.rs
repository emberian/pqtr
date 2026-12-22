//! Degree-13 extension field K = GF(3329^13) = GF(3329)[X] / (X^13 - 2).
//!
//! |K| = 3329^13 ≈ 2^152.1. 13 divides q - 1 = 2^8 * 13 and 2 is not a 13th power
//! (2^256 = 1492 mod 3329), so the binomial is irreducible; reduction is one doubling per high
//! limb. A random linear check with one fresh challenge per checked row misses a nonzero error
//! with probability 1/|K|; the compressed square check of the packed protocol loses a factor of a
//! few hundred (`docs/reports/pqtr-mpc-pk.md`), which is why the field is larger than 128 bits.
//! All arithmetic and Itoh-Tsujii Frobenius inversion are constant-time.
use crate::field::{F, Q};
use sha3::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};
use std::{
    ops::{Add, Mul, Sub},
    sync::LazyLock,
};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::{Zeroize, Zeroizing};

pub const EXT_DEG: usize = 13;
/// Packed wire size of one extension-field element: ceil(13 * 12 / 8) = 20 bytes.
pub const EXT_BYTES: usize = 20;

#[derive(Copy, Clone, Default, Debug, PartialEq, Eq)]
pub struct Ext(pub [F; EXT_DEG]);

impl Zeroize for Ext {
    fn zeroize(&mut self) {
        for x in &mut self.0 {
            x.zeroize();
        }
    }
}

impl ConstantTimeEq for Ext {
    fn ct_eq(&self, other: &Self) -> Choice {
        let mut acc = Choice::from(1u8);
        for (a, b) in self.0.iter().zip(&other.0) {
            acc &= a.0.ct_eq(&b.0);
        }
        acc
    }
}

impl ConditionallySelectable for Ext {
    fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
        let mut out = [F(0); EXT_DEG];
        for (dst, (&av, &bv)) in out.iter_mut().zip(a.0.iter().zip(&b.0)) {
            *dst = F(u16::conditional_select(&av.0, &bv.0, choice));
        }
        Self(out)
    }
}

// Precomputed Frobenius linear operator phi(a) = a^q mod (X^13 - 2).
// Column j holds (X^j)^q = (X^q)^j.
static FROB_COLS: LazyLock<[Ext; EXT_DEG]> = LazyLock::new(|| {
    let x = Ext::X;
    let x_q = x.pow_u64(Q as u64);
    let mut cols = [Ext::ZERO; EXT_DEG];
    let mut cur = Ext::ONE;
    for col in &mut cols {
        *col = cur;
        cur = cur * x_q;
    }
    cols
});

impl Ext {
    pub const ZERO: Self = Self([F(0); EXT_DEG]);
    pub const ONE: Self = Self::from_base(F(1));
    /// The generator `X` of the extension.
    pub const X: Self = {
        let mut limbs = [F(0); EXT_DEG];
        limbs[1] = F(1);
        Self(limbs)
    };

    #[inline]
    pub const fn from_base(x: F) -> Self {
        let mut limbs = [F(0); EXT_DEG];
        limbs[0] = x;
        Self(limbs)
    }

    #[inline]
    pub fn is_zero(&self) -> bool {
        bool::from(self.ct_eq(&Self::ZERO))
    }

    pub fn pow_u64(mut self, mut public_exp: u64) -> Self {
        let mut res = Self::ONE;
        while public_exp != 0 {
            if public_exp & 1 != 0 {
                res = res * self;
            }
            self = self * self;
            public_exp >>= 1;
        }
        res
    }

    /// Frobenius endomorphism a -> a^3329 in GF(3329^13).
    pub fn frobenius(self) -> Self {
        let cols = &*FROB_COLS;
        let mut sums = [0u32; EXT_DEG];
        for (j, &F(aj)) in self.0.iter().enumerate() {
            let a32 = aj as u32;
            for (s, &F(cij)) in sums.iter_mut().zip(&cols[j].0) {
                *s += a32 * (cij as u32);
            }
        }
        let mut out = [F(0); EXT_DEG];
        for (o, &s) in out.iter_mut().zip(&sums) {
            *o = F::reduce_u32(s);
        }
        Self(out)
    }

    /// Constant-time Itoh-Tsujii multiplicative inverse via the field norm
    /// N(a) = a^(1 + q + q^2 + ... + q^12) in GF(3329).
    /// Returns ZERO on ZERO input, matching F::inv().
    pub fn inv(self) -> Self {
        let mut conj_prod = Self::ONE;
        let mut cur = self;
        for _ in 1..EXT_DEG {
            cur = cur.frobenius();
            conj_prod = conj_prod * cur;
        }
        let norm = (self * conj_prod).0[0];
        conj_prod.scale(norm.inv())
    }

    #[inline]
    pub fn scale(self, s: F) -> Self {
        let mut out = [F(0); EXT_DEG];
        for (o, &a) in out.iter_mut().zip(&self.0) {
            *o = a * s;
        }
        Self(out)
    }

    /// Pack 13 canonical 12-bit limbs into 20 bytes (little-endian, top 4 bits zero).
    pub fn encode(self) -> [u8; EXT_BYTES] {
        let mut out = [0u8; EXT_BYTES];
        for i in 0..EXT_DEG / 2 {
            let x = self.0[2 * i].0;
            let y = self.0[2 * i + 1].0;
            out[3 * i] = x as u8;
            out[3 * i + 1] = ((x >> 8) | (y << 4)) as u8;
            out[3 * i + 2] = (y >> 4) as u8;
        }
        let last = self.0[EXT_DEG - 1].0.to_le_bytes();
        out[EXT_BYTES - 2] = last[0];
        out[EXT_BYTES - 1] = last[1];
        out
    }

    pub fn decode(bytes: &[u8; EXT_BYTES]) -> Option<Self> {
        let mut limbs = [F(0); EXT_DEG];
        for i in 0..EXT_DEG / 2 {
            let b0 = bytes[3 * i] as u16;
            let b1 = bytes[3 * i + 1] as u16;
            let b2 = bytes[3 * i + 2] as u16;
            let x = b0 | ((b1 & 0x0f) << 8);
            let y = (b1 >> 4) | (b2 << 4);
            if x >= Q || y >= Q {
                return None;
            }
            limbs[2 * i] = F(x);
            limbs[2 * i + 1] = F(y);
        }
        let last = u16::from_le_bytes([bytes[EXT_BYTES - 2], bytes[EXT_BYTES - 1]]);
        if last >= Q {
            return None;
        }
        limbs[EXT_DEG - 1] = F(last);
        Some(Self(limbs))
    }

    /// Sample `count` uniform elements of GF(3329^13) deterministically from SHAKE256
    /// using unbiased rejection below 19 * 3329 = 63251.
    pub fn sample_shake(tag: &[u8], parts: &[&[u8]], count: usize) -> Vec<Self> {
        let mut h = Shake256::default();
        h.update(&(tag.len() as u64).to_le_bytes());
        h.update(tag);
        for p in parts {
            h.update(&(p.len() as u64).to_le_bytes());
            h.update(p);
        }
        let mut reader = h.finalize_xof();
        let mut out = Vec::with_capacity(count);
        let mut buf = [0u8; 256];
        let mut limbs = [F(0); EXT_DEG];
        let mut limb_idx = 0;
        while out.len() < count {
            reader.read(&mut buf);
            for pair in buf.chunks_exact(2) {
                let v = u16::from_le_bytes([pair[0], pair[1]]);
                if v < 19 * Q {
                    limbs[limb_idx] = F::reduce_u32(v as u32);
                    limb_idx += 1;
                    if limb_idx == EXT_DEG {
                        out.push(Self(limbs));
                        limb_idx = 0;
                        if out.len() == count {
                            break;
                        }
                    }
                }
            }
        }
        out
    }

    /// Sample `count` uniform secret extension-field elements from OS randomness.
    pub fn random(count: usize) -> Zeroizing<Vec<Self>> {
        let raw = crate::sharing::random(count * EXT_DEG);
        let mut out = Zeroizing::new(vec![Self::ZERO; count]);
        for (dst, chunk) in out.iter_mut().zip(raw.chunks_exact(EXT_DEG)) {
            dst.0.copy_from_slice(chunk);
        }
        out
    }
}

impl Add for Ext {
    type Output = Self;
    #[inline]
    fn add(self, rhs: Self) -> Self {
        let mut out = [F(0); EXT_DEG];
        for (dst, (&av, &bv)) in out.iter_mut().zip(self.0.iter().zip(&rhs.0)) {
            *dst = av + bv;
        }
        Self(out)
    }
}

impl Sub for Ext {
    type Output = Self;
    #[inline]
    fn sub(self, rhs: Self) -> Self {
        let mut out = [F(0); EXT_DEG];
        for (dst, (&av, &bv)) in out.iter_mut().zip(self.0.iter().zip(&rhs.0)) {
            *dst = av - bv;
        }
        Self(out)
    }
}

impl Mul for Ext {
    type Output = Self;
    #[inline]
    fn mul(self, rhs: Self) -> Self {
        let mut prod = [0u32; 2 * EXT_DEG - 1];
        for i in 0..EXT_DEG {
            let ai = self.0[i].0 as u32;
            for j in 0..EXT_DEG {
                prod[i + j] += ai * (rhs.0[j].0 as u32);
            }
        }
        let mut c = [F(0); 2 * EXT_DEG - 1];
        for (dst, &p) in c.iter_mut().zip(&prod) {
            *dst = F::reduce_u32(p);
        }
        // Reduce modulo X^13 - 2: X^13 = 2.
        for k in EXT_DEG..2 * EXT_DEG - 1 {
            let hi = c[k];
            c[k - EXT_DEG] = c[k - EXT_DEG] + hi + hi;
        }
        let mut out = [F(0); EXT_DEG];
        out.copy_from_slice(&c[..EXT_DEG]);
        Self(out)
    }
}

/// Constant-time dot product over GF(3329^13).
pub fn dot_ext(a: &[Ext], b: &[Ext]) -> Ext {
    debug_assert_eq!(a.len(), b.len());
    let mut acc = [0u64; 2 * EXT_DEG - 1];
    for (x, y) in a.iter().zip(b) {
        // Per pair per limb at most 13 * 3328^2 < 2^28; u64 accumulators never overflow here.
        for i in 0..EXT_DEG {
            let xi = x.0[i].0 as u64;
            for j in 0..EXT_DEG {
                acc[i + j] += xi * (y.0[j].0 as u64);
            }
        }
    }
    let mut c = [F(0); 2 * EXT_DEG - 1];
    for (dst, &s) in c.iter_mut().zip(&acc) {
        *dst = F::reduce_u64(s);
    }
    for k in EXT_DEG..2 * EXT_DEG - 1 {
        let hi = c[k];
        c[k - EXT_DEG] = c[k - EXT_DEG] + hi + hi;
    }
    let mut out = [F(0); EXT_DEG];
    out.copy_from_slice(&c[..EXT_DEG]);
    Ext(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Rabin irreducibility check for P(X) = X^13 - 2 over GF(3329):
    /// Since 13 is prime, P(X) is irreducible iff
    /// (1) X^(3329^13) == X mod P(X), and
    /// (2) X^3329 - X is invertible in GF(3329)[X]/(P(X)) (meaning gcd(P, X^q - X) = 1).
    #[test]
    fn rabin_irreducibility_and_field_axioms() {
        let x = Ext::X;
        let x_q = x.pow_u64(Q as u64);
        assert_eq!(x_q, x.frobenius());
        // X^13 = 2, so X^q = 2^256 * X: the Frobenius is diagonal, and 2 is not a 13th power.
        assert_eq!(x.pow_u64(13), Ext::from_base(F(2)));
        assert_eq!(F(2).pow(256), F(1492));
        assert_eq!(x_q, x.scale(F(1492)));
        let diff = x_q - x;
        assert!(!diff.is_zero());
        // If gcd(P(X), X^q - X) == 1, diff is a unit in GF(q)[X]/(P(X)).
        let diff_inv = diff.inv();
        assert_eq!(diff * diff_inv, Ext::ONE);

        // Apply Frobenius 13 times: X^(q^13) must equal X.
        let mut cur = x;
        for _ in 0..EXT_DEG {
            cur = cur.frobenius();
        }
        assert_eq!(cur, x);

        // Random field axioms + encode/decode + Itoh-Tsujii inversion.
        let samples = Ext::sample_shake(b"pqtr/test/ext", &[b"axioms"], 64);
        for i in 0..32 {
            let a = samples[2 * i];
            let b = samples[2 * i + 1];
            let c = samples[(2 * i + 3) % 64];
            assert_eq!((a + b) * c, a * c + b * c);
            assert_eq!((a * b) * c, a * (b * c));
            if !a.is_zero() {
                assert_eq!(a * a.inv(), Ext::ONE);
            }
            let enc = a.encode();
            assert_eq!(Ext::decode(&enc), Some(a));
            assert_eq!(dot_ext(&[a, b], &[c, a]), a * c + b * a);
        }
        assert_eq!(Ext::ZERO.inv(), Ext::ZERO);
    }
}
