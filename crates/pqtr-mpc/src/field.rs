use std::ops::{Add, Mul, Sub};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::{Zeroize, Zeroizing};

pub const Q: u16 = 3329;
/// floor(2^24 / 3329) = 5039; exact Barrett multiplier for products up to 3328^2.
const BARRETT_24: u32 = 5039;
/// floor(2^44 / 3329) = 5_284_525_696; exact Barrett multiplier for all u32 inputs.
const BARRETT_44: u64 = 5_284_525_696;
/// 2^32 mod 3329 = 1353.
const TWO32_MOD_Q: u32 = 1353;

#[derive(Copy, Clone, Default, Debug, PartialEq, Eq)]
pub struct F(pub u16);
impl Zeroize for F {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}
impl ConstantTimeEq for F {
    #[inline]
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.ct_eq(&other.0)
    }
}
impl ConditionallySelectable for F {
    #[inline]
    fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
        F(u16::conditional_select(&a.0, &b.0, choice))
    }
}
pub type Buffer = Zeroizing<Vec<F>>;
pub fn zeros(len: usize) -> Buffer {
    Zeroizing::new(vec![F(0); len])
}

impl F {
    // Inputs below 2q. The high bit of the difference records underflow.
    #[inline]
    pub(crate) fn normalize(x: u16) -> Self {
        let r = x.wrapping_sub(Q);
        F(r.wrapping_add((0u16.wrapping_sub(r >> 15)) & Q))
    }

    /// Branchless Barrett reduction for any u32 input (no `%` or `udiv` in any build profile).
    #[inline]
    pub fn reduce_u32(x: u32) -> Self {
        let q_est = ((x as u64 * BARRETT_44) >> 44) as u32;
        let r = (x - q_est * (Q as u32)) as u16;
        Self::normalize(r)
    }

    /// Branchless Barrett reduction for any u64 input via 32-bit split (2^32 ≡ 1353 mod 3329).
    #[inline]
    pub fn reduce_u64(x: u64) -> Self {
        let lo = Self::reduce_u32(x as u32).0 as u32;
        let hi = Self::reduce_u32((x >> 32) as u32).0 as u32;
        Self::reduce_u32(hi * TWO32_MOD_Q + lo)
    }

    pub fn pow(mut self, mut public_exp: u16) -> Self {
        let mut result = F(1);
        while public_exp != 0 {
            if public_exp & 1 != 0 {
                result = result * self
            }
            self = self * self;
            public_exp >>= 1;
        }
        result
    }
    pub fn inv(self) -> Self {
        self.pow(Q - 2)
    }
}
impl Add for F {
    type Output = F;
    #[inline]
    fn add(self, b: F) -> F {
        F::normalize(self.0 + b.0)
    }
}
impl Sub for F {
    type Output = F;
    #[inline]
    fn sub(self, b: F) -> F {
        F::normalize(self.0 + Q - b.0)
    }
}
impl Mul for F {
    type Output = F;
    #[inline]
    fn mul(self, b: F) -> F {
        let p = (self.0 as u32) * (b.0 as u32);
        let q_est = ((p as u64 * BARRETT_24 as u64) >> 24) as u32;
        F::normalize((p - q_est * (Q as u32)) as u16)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exhaustive_barrett_mul_and_wide_reduce() {
        for a in 0..Q {
            for b in 0..Q {
                let got = (F(a) * F(b)).0;
                let want = ((a as u32 * b as u32) % (Q as u32)) as u16;
                assert_eq!(got, want);
            }
        }
        for &x in &[0u32, 1, 3328, 3329, 6657, 6658, 2_835_352_832, u32::MAX] {
            assert_eq!(F::reduce_u32(x).0, (x % Q as u32) as u16);
        }
        for &x in &[0u64, 1, 1 << 32, (1 << 32) + 3328, u64::MAX] {
            assert_eq!(F::reduce_u64(x).0, (x % Q as u64) as u16);
        }
    }
}
