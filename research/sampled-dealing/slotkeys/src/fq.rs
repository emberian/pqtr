//! Helpers over GF(3329): canonical 12-bit packing, uniform sampling from
//! SHAKE128, Horner evaluation and Lagrange weights at zero.
pub use pqtr_mpc::field::{F, Q};

pub const ZERO: F = F(0);
pub const ONE: F = F(1);

/// A small signed integer as a field element.
pub fn small(x: i32) -> F {
    F(x.rem_euclid(Q as i32) as u16)
}

/// The centred representative in `(-q/2, q/2]`.
pub fn centred(x: F) -> i32 {
    if x.0 > Q / 2 {
        x.0 as i32 - Q as i32
    } else {
        x.0 as i32
    }
}

/// Reduce a sum of products. Plain remainder: `F::reduce_u64` in pqtr-mpc
/// overflows its Barrett product for a low word above 3,490,709,504.
pub fn red(x: u64) -> F {
    F((x % Q as u64) as u16)
}

pub fn neg(x: F) -> F {
    ZERO - x
}

/// 12 bits per element, little-endian bit order. An odd count leaves four
/// zero bits at the end.
pub fn pack12(v: &[F]) -> Vec<u8> {
    let mut out = Vec::with_capacity((v.len() * 3).div_ceil(2));
    for pair in v.chunks(2) {
        let x = pair[0].0;
        let y = pair.get(1).map_or(0, |f| f.0);
        out.push(x as u8);
        out.push(((x >> 8) | (y << 4)) as u8);
        if pair.len() == 2 {
            out.push((y >> 4) as u8);
        }
    }
    out
}

pub fn packed_len(n: usize) -> usize {
    (n * 3).div_ceil(2)
}

/// Inverse of [pack12]. Refuses a wrong length, a value of at least q, and
/// non-zero padding.
pub fn unpack12(bytes: &[u8], n: usize) -> Option<Vec<F>> {
    if bytes.len() != packed_len(n) {
        return None;
    }
    let mut out = Vec::with_capacity(n);
    let mut it = bytes.chunks(3);
    while out.len() < n {
        let b = it.next()?;
        let x = b[0] as u16 | ((b[1] as u16 & 15) << 8);
        if x >= Q {
            return None;
        }
        out.push(F(x));
        if out.len() < n {
            let y = (b[1] as u16 >> 4) | ((*b.get(2)? as u16) << 4);
            if y >= Q {
                return None;
            }
            out.push(F(y));
        } else if b.len() != 2 || b[1] >> 4 != 0 {
            return None;
        }
    }
    Some(out)
}

/// `n` uniform field elements from SHAKE128 of `input`, by rejection of
/// 12-bit candidates. The output stream is a prefix-stable function of the
/// input: a short read is repeated with a longer one.
pub fn sample(input: &[u8], n: usize) -> Vec<F> {
    // Acceptance is 3329/4096. Ask for the mean plus about seven standard
    // deviations of candidates, three bytes per two candidates.
    let mut candidates = n * 4096 / 3329 + 4 * (n as f64).sqrt() as usize + 16;
    loop {
        let mut bytes = vec![0u8; candidates.div_ceil(2) * 3];
        libcrux_sha3::shake128_ema(&mut bytes, input);
        let mut out = Vec::with_capacity(n);
        for b in bytes.as_chunks::<3>().0 {
            let x = b[0] as u16 | ((b[1] as u16 & 15) << 8);
            let y = (b[1] as u16 >> 4) | ((b[2] as u16) << 4);
            if x < Q {
                out.push(F(x));
            }
            if y < Q {
                out.push(F(y));
            }
            if out.len() >= n {
                out.truncate(n);
                return out;
            }
        }
        candidates *= 2;
    }
}

/// Coefficients low to high.
pub fn eval(poly: &[F], x: F) -> F {
    poly.iter().rev().fold(ZERO, |acc, &c| acc * x + c)
}

/// Weights `w_i` with `p(0) = sum w_i p(x_i)` for every polynomial of
/// degree below `xs.len()`. The points must be distinct and non-zero.
pub fn lagrange_at_zero(xs: &[F]) -> Vec<F> {
    xs.iter()
        .enumerate()
        .map(|(i, &xi)| {
            let (mut num, mut den) = (ONE, ONE);
            for (j, &xj) in xs.iter().enumerate() {
                if i != j {
                    num = num * xj;
                    den = den * (xj - xi);
                }
            }
            num * den.inv()
        })
        .collect()
}

/// A deterministic byte stream: SHAKE256 of a seed and a block counter.
pub struct Drbg {
    seed: [u8; 32],
    counter: u64,
}

impl Drbg {
    pub fn new(seed: [u8; 32]) -> Self {
        Self { seed, counter: 0 }
    }

    pub fn from_os() -> Self {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).expect("OS randomness");
        Self::new(seed)
    }

    fn input(&mut self, label: &[u8]) -> Vec<u8> {
        let mut input = b"slotkeys/v1/drbg".to_vec();
        input.extend_from_slice(&self.seed);
        input.extend_from_slice(&self.counter.to_le_bytes());
        input.extend_from_slice(label);
        self.counter += 1;
        input
    }

    pub fn bytes<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0u8; N];
        let input = self.input(b"bytes");
        libcrux_sha3::shake256_ema(&mut out, &input);
        out
    }

    pub fn field(&mut self, n: usize) -> Vec<F> {
        let input = self.input(b"field");
        sample(&input, n)
    }

    /// Uniform in `0..bound`.
    pub fn below(&mut self, bound: usize) -> usize {
        assert!(bound > 0 && bound <= u32::MAX as usize);
        let zone = u64::MAX - u64::MAX % bound as u64;
        loop {
            let x = u64::from_le_bytes(self.bytes::<8>());
            if x < zone {
                return (x % bound as u64) as usize;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packing_is_canonical() {
        for n in [0usize, 1, 2, 3, 170, 771] {
            let v: Vec<F> = (0..n)
                .map(|i| F(((i * 2671 + 5) % Q as usize) as u16))
                .collect();
            let b = pack12(&v);
            assert_eq!(b.len(), packed_len(n));
            assert_eq!(unpack12(&b, n).unwrap(), v);
            assert!(unpack12(&b, n + 1).is_none());
            if n > 0 {
                let mut bad = b.clone();
                // 0xfff is not below q.
                bad[0] = 0xff;
                bad[1] |= 0x0f;
                assert!(unpack12(&bad, n).is_none());
            }
            if n % 2 == 1 {
                let mut bad = b.clone();
                *bad.last_mut().unwrap() |= 0x10;
                assert!(unpack12(&bad, n).is_none());
            }
        }
    }

    #[test]
    fn sampling_is_prefix_stable_and_in_range() {
        let a = sample(b"x", 5000);
        let b = sample(b"x", 100);
        assert_eq!(&a[..100], &b[..]);
        assert!(a.iter().all(|f| f.0 < Q));
        let mean = a.iter().map(|f| f.0 as f64).sum::<f64>() / 5000.0;
        assert!((mean - 1664.0).abs() < 60.0, "mean {mean}");
    }

    #[test]
    fn lagrange_recovers_the_constant_term() {
        let poly: Vec<F> = (0..7).map(|i| F(100 + 37 * i)).collect();
        let xs: Vec<F> = [3u16, 9, 1, 250, 3328, 17, 44].map(F).to_vec();
        let w = lagrange_at_zero(&xs);
        let got = xs
            .iter()
            .zip(&w)
            .fold(ZERO, |acc, (&x, &w)| acc + w * eval(&poly, x));
        assert_eq!(got, poly[0]);
    }
}
