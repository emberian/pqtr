use std::ops::{Add, Mul, Sub};
use zeroize::{Zeroize, Zeroizing};

pub const Q: u16 = 3329;
#[derive(Copy, Clone, Default, Debug, PartialEq, Eq)]
pub struct F(pub u16);
impl Zeroize for F {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}
pub type Buffer = Zeroizing<Vec<F>>;
pub fn zeros(len: usize) -> Buffer {
    Zeroizing::new(vec![F(0); len])
}

impl F {
    // Inputs below 2q. The high bit of the difference records underflow.
    fn normalize(x: u16) -> Self {
        let r = x.wrapping_sub(Q);
        F(r.wrapping_add((0u16.wrapping_sub(r >> 15)) & Q))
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
    fn add(self, b: F) -> F {
        F::normalize(self.0 + b.0)
    }
}
impl Sub for F {
    type Output = F;
    fn sub(self, b: F) -> F {
        F::normalize(self.0 + Q - b.0)
    }
}
impl Mul for F {
    type Output = F;
    fn mul(self, b: F) -> F {
        F(((self.0 as u32 * b.0 as u32) % Q as u32) as u16)
    }
}
