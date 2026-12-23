//! Small binary fields GF(2^m), 4 ≤ m ≤ 11, an element as a `u16` whose bit
//! i is the coefficient of X^i. Used for Reed–Solomon index maps, whose
//! messages are short and whose evaluations are few: shift-and-add, no
//! tables.
use crate::rs::Field;

/// The reduction polynomial of GF(2^m), with its X^m bit, for m = 0..=11.
/// Each is irreducible over GF(2) (and primitive); 0 marks a degree not
/// offered.
const MODULUS: [u16; 12] = [0, 0, 0, 0, 0x13, 0x25, 0x43, 0x83, 0x11d, 0x211, 0x409, 0x805];

/// GF(2^bits).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Gf2m {
    bits: u8,
}

impl Gf2m {
    pub const MIN_BITS: u8 = 4;
    pub const MAX_BITS: u8 = 11;

    pub fn new(bits: u8) -> Option<Self> {
        (Self::MIN_BITS..=Self::MAX_BITS)
            .contains(&bits)
            .then_some(Self { bits })
    }

    pub fn bits(&self) -> u8 {
        self.bits
    }

    /// Number of elements.
    pub fn order(&self) -> usize {
        1 << self.bits
    }

    /// The value at `x` of the polynomial with coefficients `poly`, lowest
    /// degree first (Horner).
    pub fn evaluate(&self, poly: &[u16], x: u16) -> u16 {
        poly.iter()
            .rev()
            .fold(0, |acc, &c| self.mul(acc, x) ^ c)
    }
}

impl Field for Gf2m {
    type Element = u16;
    fn zero(&self) -> u16 {
        0
    }
    fn one(&self) -> u16 {
        1
    }
    fn add(&self, a: u16, b: u16) -> u16 {
        a ^ b
    }
    fn sub(&self, a: u16, b: u16) -> u16 {
        a ^ b
    }
    fn mul(&self, mut a: u16, mut b: u16) -> u16 {
        let top = 1u16 << self.bits;
        let modulus = MODULUS[usize::from(self.bits)];
        let mut r = 0;
        while b != 0 {
            if b & 1 == 1 {
                r ^= a;
            }
            b >>= 1;
            a <<= 1;
            if a & top != 0 {
                a ^= modulus;
            }
        }
        r
    }
    /// a^(2^m − 2).
    fn inv(&self, a: u16) -> u16 {
        let mut e = (1u32 << self.bits) - 2;
        let (mut base, mut acc) = (a, 1u16);
        while e != 0 {
            if e & 1 == 1 {
                acc = self.mul(acc, base);
            }
            base = self.mul(base, base);
            e >>= 1;
        }
        acc
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each modulus gives a field: every nonzero element has an inverse
    /// that `inv` finds, multiplication is closed and commutative, and the
    /// multiplicative group is cyclic of order 2^m − 1 with X as a
    /// generator (the moduli are primitive).
    #[test]
    fn every_degree_is_a_field() {
        for bits in Gf2m::MIN_BITS..=Gf2m::MAX_BITS {
            let f = Gf2m::new(bits).unwrap();
            let q = f.order() as u16;
            for a in 1..q {
                assert_eq!(f.mul(a, f.inv(a)), 1, "GF(2^{bits}): {a}");
            }
            for a in (0..q).step_by(7) {
                for b in (0..q).step_by(5) {
                    assert_eq!(f.mul(a, b), f.mul(b, a));
                    assert!(f.mul(a, b) < q);
                }
            }
            let mut x = 1u16;
            for i in 1..q {
                x = f.mul(x, 2);
                assert_eq!(x == 1, i == q - 1, "GF(2^{bits}): X^{i}");
            }
        }
        assert!(Gf2m::new(3).is_none() && Gf2m::new(12).is_none());
    }

    #[test]
    fn evaluation_is_horner() {
        let f = Gf2m::new(8).unwrap();
        let p = [3u16, 0, 5, 1];
        for x in [0u16, 1, 2, 77, 255] {
            let x2 = f.mul(x, x);
            let want = 3 ^ f.mul(5, x2) ^ f.mul(x2, x);
            assert_eq!(f.evaluate(&p, x), want);
        }
    }
}
