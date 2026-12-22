//! Arithmetic in Z_q, the fingerprint space Z_q^8, and the hash-to-stream helper.
use crate::params::{FP, Q};
use sha3::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};
use std::sync::LazyLock;
use zeroize::Zeroize;

#[inline]
pub fn add(a: u32, b: u32) -> u32 {
    let s = a + b;
    if s >= Q { s - Q } else { s }
}

#[inline]
pub fn sub(a: u32, b: u32) -> u32 {
    if a >= b { a - b } else { a + Q - b }
}

#[inline]
pub fn neg(a: u32) -> u32 {
    if a == 0 { 0 } else { Q - a }
}

#[inline]
pub fn mul(a: u32, b: u32) -> u32 {
    ((a as u64 * b as u64) % Q as u64) as u32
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
    if a > Q / 2 {
        a as i32 - Q as i32
    } else {
        a as i32
    }
}

#[inline]
pub fn from_i64(x: i64) -> u32 {
    x.rem_euclid(Q as i64) as u32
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
        if eta == 2 || (eta > 0 && eta % 8 == 0) {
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
        let mut acc = 0u64;
        for (chunk_w, chunk_v) in row.chunks(1 << 20).zip(values.chunks(1 << 20)) {
            let mut part = 0u64;
            for (w, v) in chunk_w.iter().zip(chunk_v) {
                part += *w as u64 * *v as u64;
            }
            acc = (acc + part % Q as u64) % Q as u64;
        }
        acc as u32
    })
}

/// SHAKE256 over length-prefixed parts, read as a stream.
pub struct Xof(sha3::Shake256Reader);

impl Xof {
    pub fn new(parts: &[&[u8]]) -> Self {
        let mut h = Shake256::default();
        for p in parts {
            h.update(&(p.len() as u64).to_le_bytes());
            h.update(p);
        }
        Self(h.finalize_xof())
    }

    pub fn fill(&mut self, out: &mut [u8]) {
        self.0.read(out);
    }

    pub fn bytes<const M: usize>(&mut self) -> [u8; M] {
        let mut out = [0; M];
        self.0.read(&mut out);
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
            self.0.read(want);
            for c in want.chunks_exact(3) {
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

    /// Read and discard two blocks of output, so that the reader's own
    /// buffer no longer holds bytes that were used. The reader does not
    /// wipe that buffer when it is dropped.
    pub fn burn(&mut self) {
        let mut waste = [0u8; 2 * 136];
        self.0.read(&mut waste);
        waste.zeroize();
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
        self.0.read(&mut buf);
        let (a, b) = buf.split_at(eta / 8);
        let ones = |s: &[u8]| s.iter().map(|x| x.count_ones() as i32).sum::<i32>();
        let value = ones(a) - ones(b);
        buf.zeroize();
        value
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
