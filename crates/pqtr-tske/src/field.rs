//! Arithmetic in Z_q, the fingerprint space Z_q^8, and the hash-to-stream helper.
//!
//! The field operations take reduced operands and run the same instructions
//! whatever their values: they are `pqtr_arith`'s, which has the transforms
//! and the vector kernels the rest of the crate calls.
use crate::params::{FP, Q};
use pqtr_arith::zq32::{Zq32, csub};
use pqtr_arith::zq62::Zq62;
use sha3::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};
use std::sync::LazyLock;
use zeroize::Zeroize;

pub const ZQ: Zq32 = Zq32::new(Q);
/// The same field for the ternary kernels, which work in 64-bit lanes.
pub const ZQ62: Zq62 = Zq62::new(Q as u64);

#[inline]
pub fn add(a: u32, b: u32) -> u32 {
    ZQ.add(a, b)
}

#[inline]
pub fn sub(a: u32, b: u32) -> u32 {
    ZQ.sub(a, b)
}

#[inline]
pub fn neg(a: u32) -> u32 {
    ZQ.sub(0, a)
}

#[inline]
pub fn mul(a: u32, b: u32) -> u32 {
    ZQ.mul(a, b)
}

/// x mod q for any x, by one multiplication with floor(2^64 / q): the
/// quotient estimate is at most two short, so two conditional subtractions
/// finish it.
#[inline]
pub fn reduce(x: u64) -> u32 {
    const M: u64 = u64::MAX / Q as u64;
    let quot = ((x as u128 * M as u128) >> 64) as u64;
    csub(csub((x - quot * Q as u64) as u32, Q), Q)
}

pub fn pow(mut b: u32, mut e: u64) -> u32 {
    let mut r = 1;
    while e > 0 {
        if e & 1 == 1 {
            r = mul(r, b);
        }
        b = mul(b, b);
        e >>= 1;
    }
    r
}

pub fn inv(a: u32) -> u32 {
    pow(a, Q as u64 - 2)
}

/// Representative in (-q/2, q/2].
#[inline]
pub fn center(a: u32) -> i32 {
    // All ones when a > q/2.
    let over = ((Q / 2).wrapping_sub(a) as i32) >> 31;
    a as i32 - (over & Q as i32)
}

#[inline]
pub fn from_i64(x: i64) -> u32 {
    // All ones when x is negative: reduce |x| and negate.
    let sign = (x >> 63) as u64;
    let r = reduce(((x as u64) ^ sign).wrapping_sub(sign));
    let keep = sign as u32;
    (neg(r) & keep) | (r & !keep)
}

/// A generator of Z_q^*: an element whose order divides (q - 1)/p for no
/// prime p of q - 1.
static GENERATOR: LazyLock<u32> = LazyLock::new(|| {
    let mut primes = vec![];
    let (mut rest, mut p) = (Q as u64 - 1, 2);
    while rest > 1 {
        if rest.is_multiple_of(p) {
            primes.push(p);
            while rest.is_multiple_of(p) {
                rest /= p;
            }
        }
        p += 1;
    }
    (2..Q)
        .find(|&g| primes.iter().all(|p| pow(g, (Q as u64 - 1) / p) != 1))
        .unwrap()
});

/// A primitive root of unity of the given order, which must divide q - 1.
pub fn root_of_unity(order: u64) -> u32 {
    assert!((Q as u64 - 1).is_multiple_of(order));
    pow(*GENERATOR, (Q as u64 - 1) / order)
}

/// A centered binomial that [Xof::cbd] can draw: the difference of two sums
/// of `eta` fair bits, variance `eta / 2`. The bits are read as whole bytes,
/// half of them for each sum, so `eta` is 2 (four bits of one byte) or a
/// multiple of 8. Any other value would be sampled as a different
/// distribution, so there is no way to make one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cbd {
    eta: usize,
}

impl Cbd {
    pub const fn new(eta: usize) -> Option<Self> {
        if eta == 2 || (eta > 0 && eta.is_multiple_of(8)) {
            Some(Self { eta })
        } else {
            None
        }
    }

    /// For a constant: an `eta` the sampler cannot draw does not compile.
    pub const fn fixed(eta: usize) -> Self {
        match Self::new(eta) {
            Some(cbd) => cbd,
            None => panic!("a centered binomial needs eta = 2 or a multiple of 8"),
        }
    }

    pub const fn eta(self) -> usize {
        self.eta
    }
}

pub type Fp = [u32; FP];

#[inline]
pub fn fp_add(a: &Fp, b: &Fp) -> Fp {
    std::array::from_fn(|i| add(a[i], b[i]))
}

#[inline]
pub fn fp_sub(a: &Fp, b: &Fp) -> Fp {
    std::array::from_fn(|i| sub(a[i], b[i]))
}

#[inline]
pub fn fp_scale(a: &Fp, c: u32) -> Fp {
    std::array::from_fn(|i| mul(a[i], c))
}

/// sum_c weights[a][c] * values[c] for each of the FP functionals.
/// `weights` is FP rows of `values.len()` entries, row-major.
pub fn fp_dot(weights: &[u32], values: &[u32]) -> Fp {
    let m = values.len();
    debug_assert_eq!(weights.len(), FP * m);
    std::array::from_fn(|a| {
        let row = &weights[a * m..(a + 1) * m];
        let mut acc = 0u32;
        for (chunk_w, chunk_v) in row.chunks(1 << 20).zip(values.chunks(1 << 20)) {
            let mut part = 0u64;
            for (w, v) in chunk_w.iter().zip(chunk_v) {
                part += *w as u64 * *v as u64;
            }
            acc = add(acc, reduce(part));
        }
        acc
    })
}

/// SHAKE256 over length-prefixed parts, read as a stream.
pub struct Xof {
    reader: sha3::Shake256Reader,
    /// The stream is a secret's: see [Xof::secret].
    secret: bool,
}

impl Xof {
    fn absorb(parts: &[&[u8]], secret: bool) -> Self {
        let mut h = Shake256::default();
        for p in parts {
            h.update(&(p.len() as u64).to_le_bytes());
            h.update(p);
        }
        Self {
            reader: h.finalize_xof(),
            secret,
        }
    }

    /// A stream anyone can compute.
    pub fn new(parts: &[&[u8]]) -> Self {
        Self::absorb(parts, false)
    }

    /// The same stream as [Xof::new] gives, for parts that include a
    /// secret. The reader keeps its last output block in a buffer of its
    /// own and frees it as it is; a stream made here reads one block more
    /// when it is dropped, so that the buffer holds only bytes nobody used.
    pub fn secret(parts: &[&[u8]]) -> Self {
        Self::absorb(parts, true)
    }

    pub fn fill(&mut self, out: &mut [u8]) {
        self.reader.read(out);
    }

    pub fn bytes<const M: usize>(&mut self) -> [u8; M] {
        let mut out = [0; M];
        self.reader.read(&mut out);
        out
    }

    /// Uniform in Z_q by rejection from 20 bits.
    pub fn fq(&mut self) -> u32 {
        loop {
            let c: [u8; 3] = self.bytes();
            let x = (c[0] as u32 | (c[1] as u32) << 8 | (c[2] as u32) << 16) & 0xF_FFFF;
            if x < Q {
                return x;
            }
        }
    }

    /// `len` calls of [Self::fq]: the same values, and the stream left at the
    /// same place. Each read is of as many 3-byte candidates as values are
    /// still missing, so nothing past the last accepted candidate is consumed.
    pub fn fq_vec(&mut self, len: usize) -> Vec<u32> {
        let mut out = Vec::with_capacity(len);
        let mut buf = vec![0u8; 3 * len];
        while out.len() < len {
            let want = &mut buf[..3 * (len - out.len())];
            self.reader.read(want);
            for c in want.as_chunks::<3>().0 {
                let x = (c[0] as u32 | (c[1] as u32) << 8 | (c[2] as u32) << 16) & 0xF_FFFF;
                if x < Q {
                    out.push(x);
                }
            }
        }
        // The stream may be a secret's: leave no copy of it behind.
        buf.zeroize();
        out
    }

    pub fn fp(&mut self) -> Fp {
        std::array::from_fn(|_| self.fq())
    }

    /// Uniform in [0, bound) by rejection.
    pub fn below(&mut self, bound: u64) -> u64 {
        assert!(bound > 0);
        let zone = u64::MAX - u64::MAX % bound;
        loop {
            let x = u64::from_le_bytes(self.bytes());
            if x < zone {
                return x % bound;
            }
        }
    }

    /// Centered binomial: the difference of two sums of eta fair bits.
    pub fn cbd(&mut self, cbd: Cbd) -> i32 {
        let eta = cbd.eta();
        if eta == 2 {
            let b: [u8; 1] = self.bytes();
            let b = b[0];
            return ((b & 1) + ((b >> 1) & 1)) as i32 - (((b >> 2) & 1) + ((b >> 3) & 1)) as i32;
        }
        let mut buf = vec![0u8; eta / 4];
        self.reader.read(&mut buf);
        let (a, b) = buf.split_at(eta / 8);
        let ones = |s: &[u8]| s.iter().map(|x| x.count_ones() as i32).sum::<i32>();
        let value = ones(a) - ones(b);
        buf.zeroize();
        value
    }
}

impl Drop for Xof {
    fn drop(&mut self) {
        if self.secret {
            // One block: whatever was left of the block in use, then a
            // fresh one over it.
            let mut waste = [0u8; 136];
            self.reader.read(&mut waste);
            waste.zeroize();
        }
    }
}

#[test]
fn fq_vec_is_repeated_fq() {
    for len in [0usize, 1, 2, 66, 280, 1000] {
        let (mut a, mut b) = (
            Xof::new(&[b"fq_vec", &[len as u8]]),
            Xof::new(&[b"fq_vec", &[len as u8]]),
        );
        let want: Vec<u32> = (0..len).map(|_| a.fq()).collect();
        assert_eq!(b.fq_vec(len), want);
        assert_eq!(
            a.bytes::<16>(),
            b.bytes::<16>(),
            "stream position after {len} values"
        );
    }
}
