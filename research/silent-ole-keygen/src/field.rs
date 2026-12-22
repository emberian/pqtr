//! Prime, mask, correlation and MAC fields, plus the toy field used by enumeration.
use pqtr_mpc::{
    ext::{EXT_DEG, Ext},
    field::F,
};
use std::{
    fmt::Debug,
    ops::{Add, Mul, Sub},
};

pub trait Field:
    Copy
    + Eq
    + Debug
    + Default
    + Send
    + Sync
    + 'static
    + Add<Output = Self>
    + Sub<Output = Self>
    + Mul<Output = Self>
{
    const ZERO: Self;
    const ONE: Self;
    fn inv(self) -> Self;
    /// Whether the representation is the element's one reduced form. The arithmetic assumes it;
    /// a value from another party is checked before it is used.
    fn is_canonical(self) -> bool;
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
        (1..=(Self::P as u64 - 1) / 2)
            .find(|c| c * c % Self::P as u64 == y)
            .map(|c| Self::from_u64(c).inv())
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
    fn is_canonical(self) -> bool {
        (self.0 as u32) < Q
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
        // A value at or above `q` is no element and has no root.
        TABLE
            .get(self.0 as usize)
            .filter(|&&v| v != 0)
            .map(|&v| F(v))
    }
}

impl Field for Ext {
    const ZERO: Self = Ext::ZERO;
    const ONE: Self = Ext::ONE;
    fn inv(self) -> Self {
        Ext::inv(self)
    }
    fn is_canonical(self) -> bool {
        self.0.iter().all(|x| x.is_canonical())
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
    fn is_canonical(self) -> bool {
        self.0 < P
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

// ---------------------------------------------------------------------------------------------
// GF(3329^5) = GF(3329)[Y] / (Y^5 + 4Y + 1), the correlation generator's field. Limb 0 of a slot
// value is the sign source x; limbs 1..4 are the mask m, read as an element of GF(3329^4).
// ---------------------------------------------------------------------------------------------

pub const L_DEG: usize = 5;

#[derive(Copy, Clone, Default, Debug, PartialEq, Eq)]
pub struct L5(pub [F; L_DEG]);

impl L5 {
    pub const ZERO: Self = L5([F(0); L_DEG]);
    pub fn basis(j: usize) -> Self {
        let mut v = [F(0); L_DEG];
        v[j] = F(1);
        L5(v)
    }
    pub fn is_zero(&self) -> bool {
        self.0.iter().all(|v| v.0 == 0)
    }
    /// `sigma^k(self) = self^(q^k)`, by precomputed images of the basis.
    pub fn frob(self, k: usize) -> Self {
        let cols = &FROB5[k % L_DEG];
        let mut acc = [0u64; L_DEG];
        for (j, &a) in self.0.iter().enumerate() {
            for (s, c) in acc.iter_mut().zip(&cols[j].0) {
                *s += a.0 as u64 * c.0 as u64;
            }
        }
        L5(acc.map(F::reduce_u64))
    }
}
impl Add for L5 {
    type Output = Self;
    #[inline]
    fn add(self, o: Self) -> Self {
        L5(std::array::from_fn(|i| self.0[i] + o.0[i]))
    }
}
impl Sub for L5 {
    type Output = Self;
    #[inline]
    fn sub(self, o: Self) -> Self {
        L5(std::array::from_fn(|i| self.0[i] - o.0[i]))
    }
}
impl Mul for L5 {
    type Output = Self;
    #[inline]
    fn mul(self, o: Self) -> Self {
        // Schoolbook product of degree <= 8, then Y^5 = -4Y - 1.
        let mut p = [0u64; 2 * L_DEG - 1];
        for i in 0..L_DEG {
            for j in 0..L_DEG {
                p[i + j] += self.0[i].0 as u64 * o.0[j].0 as u64;
            }
        }
        let q = Q as u64;
        let mut r: [u64; 2 * L_DEG - 1] = p.map(|v| v % q);
        for d in (L_DEG..2 * L_DEG - 1).rev() {
            let c = r[d];
            r[d] = 0;
            r[d - L_DEG + 1] = (r[d - L_DEG + 1] + (q - 4) * c) % q;
            r[d - L_DEG] = (r[d - L_DEG] + (q - 1) * c) % q;
        }
        L5(std::array::from_fn(|i| F(r[i] as u16)))
    }
}

fn l5_pow(mut b: L5, mut e: u64) -> L5 {
    let mut r = L5::basis(0);
    while e != 0 {
        if e & 1 == 1 {
            r = r * b;
        }
        b = b * b;
        e >>= 1;
    }
    r
}

static FROB5: std::sync::LazyLock<[[L5; L_DEG]; L_DEG]> = std::sync::LazyLock::new(|| {
    std::array::from_fn(|k| {
        let yq = l5_pow(L5::basis(1), (Q as u64).pow(k as u32));
        let mut cur = L5::basis(0);
        std::array::from_fn(|_| {
            let c = cur;
            cur = cur * yq;
            c
        })
    })
});

// ---------------------------------------------------------------------------------------------
// Mask arithmetic: GF(p^d) = GF(p)[Y] / (Y^d - nu) for d in {1, 2, 4}, nu the least quadratic
// non-residue. Irreducible for d = 2 always and for d = 4 when p = 1 mod 4.
// ---------------------------------------------------------------------------------------------

pub fn least_non_residue<F: PrimeField>() -> F {
    let e = (F::P as u64 - 1) / 2;
    (2..F::P as u64)
        .map(F::from_u64)
        .find(|&a| {
            let (mut r, mut b, mut k) = (F::ONE, a, e);
            while k != 0 {
                if k & 1 == 1 {
                    r = r * b;
                }
                b = b * b;
                k >>= 1;
            }
            r != F::ONE
        })
        .expect("a non-residue")
}

/// Product in GF(p^d) of two limb vectors of length d.
pub fn mask_mul<F: PrimeField>(a: &[F], b: &[F], nu: F) -> Vec<F> {
    let d = a.len();
    debug_assert!(matches!(d, 1 | 2 | 4) && b.len() == d);
    let mut out = vec![F::ZERO; d];
    for i in 0..d {
        for j in 0..d {
            let p = a[i] * b[j];
            if i + j < d {
                out[i + j] = out[i + j] + p;
            } else {
                out[i + j - d] = out[i + j - d] + nu * p;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn quintic_is_irreducible() {
        // Y^(q^5) = Y excludes repeated factors and forces factor degrees dividing 5.
        // Y^q != Y rules out the only other possibility (five linear factors).
        let y = L5::basis(1);
        assert_eq!(l5_pow(y, (Q as u64).pow(5)), y);
        assert_ne!(y.frob(1), y);
        for k in 0..5 {
            assert_eq!(l5_pow(y.frob(k), Q as u64), y.frob(k + 1));
        }
    }
}
