//! Field interfaces for the protocol, with three instances: GF(3329), its quadratic extension (the
//! correlation generator's field) and the workspace's extension `pqtr_mpc::ext::Ext` (the MAC
//! field), and a toy prime field for the exhaustive privacy check.
use pqtr_mpc::{
    ext::{EXT_DEG, Ext},
    field::F,
};
use std::{
    fmt::Debug,
    ops::{Add, Mul, Sub},
};

pub trait Field:
    Copy + Eq + Debug + Default + Send + Sync + 'static + Add<Output = Self> + Sub<Output = Self> + Mul<Output = Self>
{
    const ZERO: Self;
    const ONE: Self;
    fn inv(self) -> Self;
    fn neg(self) -> Self {
        Self::ZERO - self
    }
}

pub trait PrimeField: Field {
    const P: u32;
    /// Wire size of one element in bits.
    const BITS: u64;
    fn from_u64(x: u64) -> Self;
    fn to_u32(self) -> u32;
    /// `1 / c` for the canonical square root `c in [1, (P - 1) / 2]` of a nonzero residue.
    fn canonical_root_inv(self) -> Option<Self> {
        let y = self.to_u32() as u64;
        (1..=(Self::P as u64 - 1) / 2).find(|c| c * c % Self::P as u64 == y).map(|c| Self::from_u64(c).inv())
    }
}

/// An extension of `F` used for MAC keys, fingerprints and challenges.
pub trait ExtField<F: PrimeField>: Field {
    const DEG: usize;
    fn from_limbs(limbs: &[F]) -> Self;
    fn limbs(self) -> Vec<F>;
    fn scale(self, s: F) -> Self;
    fn from_base(x: F) -> Self {
        let mut l = vec![F::ZERO; Self::DEG];
        l[0] = x;
        Self::from_limbs(&l)
    }
}

// ---------------------------------------------------------------------------------------------
// GF(3329) and the workspace's MAC field GF(3329^EXT_DEG)
// ---------------------------------------------------------------------------------------------

pub const Q: u32 = 3329;

impl Field for F {
    const ZERO: Self = F(0);
    const ONE: Self = F(1);
    fn inv(self) -> Self {
        F::inv(self)
    }
}

impl PrimeField for F {
    const P: u32 = Q;
    const BITS: u64 = 12;
    fn from_u64(x: u64) -> Self {
        F::reduce_u64(x)
    }
    fn to_u32(self) -> u32 {
        self.0 as u32
    }
    fn canonical_root_inv(self) -> Option<Self> {
        use std::sync::LazyLock;
        static TABLE: LazyLock<Vec<u16>> = LazyLock::new(|| {
            let mut t = vec![0u16; Q as usize];
            for c in 1..=(Q as u16) / 2 {
                t[(F(c) * F(c)).0 as usize] = F::inv(F(c)).0;
            }
            t
        });
        let v = TABLE[self.0 as usize];
        (v != 0).then_some(F(v))
    }
}

impl Field for Ext {
    const ZERO: Self = Ext::ZERO;
    const ONE: Self = Ext::ONE;
    fn inv(self) -> Self {
        Ext::inv(self)
    }
}

impl ExtField<F> for Ext {
    const DEG: usize = EXT_DEG;
    fn from_limbs(limbs: &[F]) -> Self {
        Ext(limbs.try_into().expect("EXT_DEG limbs"))
    }
    fn limbs(self) -> Vec<F> {
        self.0.to_vec()
    }
    fn scale(self, s: F) -> Self {
        Ext::scale(self, s)
    }
}

// ---------------------------------------------------------------------------------------------
// GF(3329^2) = GF(3329)[theta] / (theta^2 - 3). 3 is a non-residue modulo 3329.
// ---------------------------------------------------------------------------------------------

pub const NU: F = F(3);

#[derive(Copy, Clone, Default, Debug, PartialEq, Eq)]
pub struct L2(pub F, pub F);

impl L2 {
    pub fn conj(self) -> Self {
        L2(self.0, F(0) - self.1)
    }
    pub fn norm(self) -> F {
        self.0 * self.0 - NU * self.1 * self.1
    }
}
impl Add for L2 {
    type Output = Self;
    #[inline]
    fn add(self, o: Self) -> Self {
        L2(self.0 + o.0, self.1 + o.1)
    }
}
impl Sub for L2 {
    type Output = Self;
    #[inline]
    fn sub(self, o: Self) -> Self {
        L2(self.0 - o.0, self.1 - o.1)
    }
}
impl Mul for L2 {
    type Output = Self;
    #[inline]
    fn mul(self, o: Self) -> Self {
        L2(self.0 * o.0 + NU * (self.1 * o.1), self.0 * o.1 + self.1 * o.0)
    }
}
impl Field for L2 {
    const ZERO: Self = L2(F(0), F(0));
    const ONE: Self = L2(F(1), F(0));
    fn inv(self) -> Self {
        let n = F::inv(self.norm());
        let c = self.conj();
        L2(c.0 * n, c.1 * n)
    }
}

// ---------------------------------------------------------------------------------------------
// Toy prime field, its own "extension" of degree 1.
// ---------------------------------------------------------------------------------------------

#[derive(Copy, Clone, Default, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Fp<const P: u32>(pub u32);

impl<const P: u32> Add for Fp<P> {
    type Output = Self;
    fn add(self, o: Self) -> Self {
        Fp((self.0 + o.0) % P)
    }
}
impl<const P: u32> Sub for Fp<P> {
    type Output = Self;
    fn sub(self, o: Self) -> Self {
        Fp((self.0 + P - o.0) % P)
    }
}
impl<const P: u32> Mul for Fp<P> {
    type Output = Self;
    fn mul(self, o: Self) -> Self {
        Fp(((self.0 as u64 * o.0 as u64) % P as u64) as u32)
    }
}
impl<const P: u32> Field for Fp<P> {
    const ZERO: Self = Fp(0);
    const ONE: Self = Fp(1);
    fn inv(self) -> Self {
        let (mut r, mut b, mut e) = (Fp(1), self, P - 2);
        while e != 0 {
            if e & 1 == 1 {
                r = r * b;
            }
            b = b * b;
            e >>= 1;
        }
        r
    }
}
impl<const P: u32> PrimeField for Fp<P> {
    const P: u32 = P;
    const BITS: u64 = (32 - (P - 1).leading_zeros()) as u64;
    fn from_u64(x: u64) -> Self {
        Fp((x % P as u64) as u32)
    }
    fn to_u32(self) -> u32 {
        self.0
    }
}
impl<const P: u32> ExtField<Fp<P>> for Fp<P> {
    const DEG: usize = 1;
    fn from_limbs(limbs: &[Fp<P>]) -> Self {
        limbs[0]
    }
    fn limbs(self) -> Vec<Fp<P>> {
        vec![self]
    }
    fn scale(self, s: Fp<P>) -> Self {
        self * s
    }
}
