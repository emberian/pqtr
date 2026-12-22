//! GF(p^2) with bookkeeping: every element carries the depth of the computation that produced it,
//! and thread-local counters record how many multiplications, squarings, inversions and square roots
//! were done. Used to measure the work and the critical path of one solver chunk.
//!
//! Depth unit: one GF(p) multiplication. A GF(p^2) multiplication or squaring has depth 1 (its two
//! or three GF(p) multiplications are independent). Additions, negations, conjugation and small
//! multiples have depth 0. An inversion, a square root and a Legendre symbol are exponentiations in
//! GF(p); their depths are parameters (`set_costs`).
//!
//! Values that reach control flow (`iszero`, `equals`, `legendre`) push their depth into `OBS`, and
//! `depth_floor` lifts an element to `OBS`: the solver calls it where a result depends on integers
//! that were read out of field elements (discrete logarithms).

use core::ops::{Add, AddAssign, Div, DivAssign, Mul, MulAssign, Neg, Sub, SubAssign};
use rand_core::{CryptoRng, RngCore};
use std::cell::Cell;
use std::fmt;

type P2 = crate::theta_rs::fields::Fp326Ext::Fp2;

#[derive(Clone, Copy, Debug, Default)]
pub struct Counts {
    pub mul: u64,
    pub sq: u64,
    pub inv: u64,
    pub sqrt: u64,
    pub leg: u64,
}

thread_local! {
    static COUNTS: Cell<Counts> = const { Cell::new(Counts { mul: 0, sq: 0, inv: 0, sqrt: 0, leg: 0 }) };
    static OBS: Cell<u32> = const { Cell::new(0) };
    static INV_D: Cell<u32> = const { Cell::new(330) };
    static SQRT_D: Cell<u32> = const { Cell::new(660) };
}

pub fn set_costs(inv_d: u32, sqrt_d: u32) {
    INV_D.with(|c| c.set(inv_d));
    SQRT_D.with(|c| c.set(sqrt_d));
}

pub fn counts() -> Counts {
    COUNTS.with(|c| c.get())
}

pub fn obs() -> u32 {
    OBS.with(|c| c.get())
}

pub fn reset() {
    COUNTS.with(|c| c.set(Counts::default()));
    OBS.with(|c| c.set(0));
}

fn bump(f: impl Fn(&mut Counts)) {
    COUNTS.with(|c| {
        let mut x = c.get();
        f(&mut x);
        c.set(x);
    });
}

fn observe(d: u32) {
    OBS.with(|c| c.set(c.get().max(d)));
}

#[derive(Clone, Copy, Debug)]
pub struct CFq {
    pub v: P2,
    pub d: u32,
}

impl CFq {
    pub const ZERO: Self = Self { v: P2::ZERO, d: 0 };
    pub const ONE: Self = Self { v: P2::ONE, d: 0 };
    pub const TWO: Self = Self { v: P2::TWO, d: 0 };
    pub const THREE: Self = Self { v: P2::THREE, d: 0 };
    pub const FOUR: Self = Self { v: P2::FOUR, d: 0 };
    pub const MINUS_ONE: Self = Self {
        v: P2::MINUS_ONE,
        d: 0,
    };
    pub const ZETA: Self = Self { v: P2::ZETA, d: 0 };
    pub const MINUS_ZETA: Self = Self {
        v: P2::MINUS_ZETA,
        d: 0,
    };
    pub const ENCODED_LENGTH: usize = P2::ENCODED_LENGTH;

    pub fn from_plain(v: P2) -> Self {
        Self { v, d: 0 }
    }

    #[inline]
    fn bin_mul(a: &CFq, b: &CFq) -> CFq {
        bump(|c| c.mul += 1);
        CFq {
            v: a.v * b.v,
            d: a.d.max(b.d) + 1,
        }
    }

    pub fn iszero(self) -> u32 {
        observe(self.d);
        self.v.iszero()
    }
    pub fn equals(self, rhs: &Self) -> u32 {
        observe(self.d.max(rhs.d));
        self.v.equals(&rhs.v)
    }
    pub fn square(self) -> Self {
        bump(|c| c.sq += 1);
        CFq {
            v: self.v.square(),
            d: self.d + 1,
        }
    }
    pub fn invert(self) -> Self {
        bump(|c| c.inv += 1);
        CFq {
            v: self.v.invert(),
            d: self.d + 2 + INV_D.with(|c| c.get()),
        }
    }
    pub fn set_sqrt(&mut self) -> u32 {
        bump(|c| c.sqrt += 1);
        let ok = self.v.set_sqrt();
        self.d += SQRT_D.with(|c| c.get());
        observe(self.d);
        ok
    }
    pub fn sqrt(self) -> (Self, u32) {
        let mut y = self;
        let r = y.set_sqrt();
        (y, r)
    }
    pub fn legendre(self) -> i32 {
        bump(|c| c.leg += 1);
        observe(self.d + 1 + INV_D.with(|c| c.get()));
        self.v.legendre()
    }
    pub fn conj(self) -> Self {
        CFq {
            v: self.v.conj(),
            d: self.d,
        }
    }
    pub fn half(self) -> Self {
        CFq {
            v: self.v.half(),
            d: self.d,
        }
    }
    pub fn mul2(self) -> Self {
        CFq {
            v: self.v.mul2(),
            d: self.d,
        }
    }
    pub fn mul3(self) -> Self {
        CFq {
            v: self.v.mul3(),
            d: self.d,
        }
    }
    pub fn mul4(self) -> Self {
        CFq {
            v: self.v.mul4(),
            d: self.d,
        }
    }
    pub fn mul_small(self, k: i32) -> Self {
        CFq {
            v: self.v.mul_small(k),
            d: self.d,
        }
    }
    pub fn set_neg(&mut self) {
        self.v.set_neg();
    }
    pub fn set_cond(&mut self, rhs: &Self, ctl: u32) {
        self.v.set_cond(&rhs.v, ctl);
        self.d = self.d.max(rhs.d);
    }
    pub fn set_condneg(&mut self, ctl: u32) {
        self.v.set_condneg(ctl);
    }
    pub fn condswap(a: &mut Self, b: &mut Self, ctl: u32) {
        P2::condswap(&mut a.v, &mut b.v, ctl);
        let d = a.d.max(b.d);
        a.d = d;
        b.d = d;
    }
    /// Montgomery's trick with the products taken in sequence.
    pub fn batch_invert(xx: &mut [Self]) {
        let n = xx.len();
        if n == 0 {
            return;
        }
        let mut pre = Vec::with_capacity(n);
        let mut acc = xx[0];
        pre.push(acc);
        for x in xx.iter().skip(1) {
            acc = &acc * x;
            pre.push(acc);
        }
        let mut inv = acc.invert();
        for i in (1..n).rev() {
            let t = &inv * &pre[i - 1];
            inv = &inv * &xx[i];
            xx[i] = t;
        }
        xx[0] = inv;
    }
    pub fn encode(self) -> [u8; P2::ENCODED_LENGTH] {
        self.v.encode()
    }
    pub fn decode(buf: &[u8]) -> (Self, u32) {
        let (v, ok) = P2::decode(buf);
        (Self { v, d: 0 }, ok)
    }
    pub fn set_rand<T: CryptoRng + RngCore>(&mut self, rng: &mut T) {
        self.v.set_rand(rng);
        self.d = 0;
    }
}

/// Lift an element to the depth of everything that has reached control flow so far.
pub fn depth_floor(x: &mut CFq) {
    x.d = x.d.max(obs());
}

impl fmt::Display for CFq {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        self.v.fmt(f)
    }
}

impl Add<CFq> for CFq {
    type Output = CFq;
    #[inline]
    fn add(self, rhs: CFq) -> CFq {
        CFq {
            v: self.v + rhs.v,
            d: self.d.max(rhs.d),
        }
    }
}

impl Add<&CFq> for CFq {
    type Output = CFq;
    #[inline]
    fn add(self, rhs: &CFq) -> CFq {
        CFq {
            v: self.v + rhs.v,
            d: self.d.max(rhs.d),
        }
    }
}

impl Add<CFq> for &CFq {
    type Output = CFq;
    #[inline]
    fn add(self, rhs: CFq) -> CFq {
        CFq {
            v: self.v + rhs.v,
            d: self.d.max(rhs.d),
        }
    }
}

impl Add<&CFq> for &CFq {
    type Output = CFq;
    #[inline]
    fn add(self, rhs: &CFq) -> CFq {
        CFq {
            v: self.v + rhs.v,
            d: self.d.max(rhs.d),
        }
    }
}

impl Sub<CFq> for CFq {
    type Output = CFq;
    #[inline]
    fn sub(self, rhs: CFq) -> CFq {
        CFq {
            v: self.v - rhs.v,
            d: self.d.max(rhs.d),
        }
    }
}

impl Sub<&CFq> for CFq {
    type Output = CFq;
    #[inline]
    fn sub(self, rhs: &CFq) -> CFq {
        CFq {
            v: self.v - rhs.v,
            d: self.d.max(rhs.d),
        }
    }
}

impl Sub<CFq> for &CFq {
    type Output = CFq;
    #[inline]
    fn sub(self, rhs: CFq) -> CFq {
        CFq {
            v: self.v - rhs.v,
            d: self.d.max(rhs.d),
        }
    }
}

impl Sub<&CFq> for &CFq {
    type Output = CFq;
    #[inline]
    fn sub(self, rhs: &CFq) -> CFq {
        CFq {
            v: self.v - rhs.v,
            d: self.d.max(rhs.d),
        }
    }
}

impl Mul<CFq> for CFq {
    type Output = CFq;
    #[inline]
    fn mul(self, rhs: CFq) -> CFq {
        CFq::bin_mul(&self, &rhs)
    }
}

impl Mul<&CFq> for CFq {
    type Output = CFq;
    #[inline]
    fn mul(self, rhs: &CFq) -> CFq {
        CFq::bin_mul(&self, &rhs)
    }
}

impl Mul<CFq> for &CFq {
    type Output = CFq;
    #[inline]
    fn mul(self, rhs: CFq) -> CFq {
        CFq::bin_mul(&self, &rhs)
    }
}

impl Mul<&CFq> for &CFq {
    type Output = CFq;
    #[inline]
    fn mul(self, rhs: &CFq) -> CFq {
        CFq::bin_mul(&self, &rhs)
    }
}

impl Div<CFq> for CFq {
    type Output = CFq;
    #[inline]
    fn div(self, rhs: CFq) -> CFq {
        let r = rhs.invert();
        CFq::bin_mul(&self, &r)
    }
}

impl Div<&CFq> for CFq {
    type Output = CFq;
    #[inline]
    fn div(self, rhs: &CFq) -> CFq {
        let r = rhs.invert();
        CFq::bin_mul(&self, &r)
    }
}

impl Div<CFq> for &CFq {
    type Output = CFq;
    #[inline]
    fn div(self, rhs: CFq) -> CFq {
        let r = rhs.invert();
        CFq::bin_mul(&self, &r)
    }
}

impl Div<&CFq> for &CFq {
    type Output = CFq;
    #[inline]
    fn div(self, rhs: &CFq) -> CFq {
        let r = rhs.invert();
        CFq::bin_mul(&self, &r)
    }
}

impl AddAssign<CFq> for CFq {
    #[inline]
    fn add_assign(&mut self, rhs: CFq) {
        *self = &*self + &rhs;
    }
}

impl AddAssign<&CFq> for CFq {
    #[inline]
    fn add_assign(&mut self, rhs: &CFq) {
        *self = &*self + rhs;
    }
}

impl SubAssign<CFq> for CFq {
    #[inline]
    fn sub_assign(&mut self, rhs: CFq) {
        *self = &*self - &rhs;
    }
}

impl SubAssign<&CFq> for CFq {
    #[inline]
    fn sub_assign(&mut self, rhs: &CFq) {
        *self = &*self - rhs;
    }
}

impl MulAssign<CFq> for CFq {
    #[inline]
    fn mul_assign(&mut self, rhs: CFq) {
        *self = &*self * &rhs;
    }
}

impl MulAssign<&CFq> for CFq {
    #[inline]
    fn mul_assign(&mut self, rhs: &CFq) {
        *self = &*self * rhs;
    }
}

impl DivAssign<CFq> for CFq {
    #[inline]
    fn div_assign(&mut self, rhs: CFq) {
        *self = &*self / &rhs;
    }
}

impl DivAssign<&CFq> for CFq {
    #[inline]
    fn div_assign(&mut self, rhs: &CFq) {
        *self = &*self / rhs;
    }
}

impl Neg for CFq {
    type Output = CFq;
    #[inline]
    fn neg(self) -> CFq {
        CFq {
            v: -self.v,
            d: self.d,
        }
    }
}

impl Neg for &CFq {
    type Output = CFq;
    #[inline]
    fn neg(self) -> CFq {
        CFq {
            v: -self.v,
            d: self.d,
        }
    }
}
