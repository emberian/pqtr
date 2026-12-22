//! Construction S with ramp-packed sliced wraps. Research prototype.
//!
//! Only for honest registrations. No proof of knowledge, side-channel
//! protection, persistent one-release guard or production sampler.
mod cipher;
mod field;
mod ring;
mod wire;

use ring::{D, Poly, Ring};
use sha3::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};
use wire::{pack, unpack};

pub type Hash = [u8; 32];
type Vector = Vec<Poly>;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Parameters,
    Entropy,
    Registration(usize),
    InvalidRelease(usize),
    Duplicate(usize),
    TooFew,
    Ciphertext,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum Mode {
    /// One packed polynomial, t-16 perfectly private shares.
    Ramp,
    /// Eight parallel two-symbol packings. t-1 leaves 128 bits unknown.
    Exact128,
}
impl Mode {
    fn width(self) -> usize {
        match self {
            Self::Ramp => 1,
            Self::Exact128 => 8,
        }
    }
}

fn xof(parts: &[&[u8]]) -> impl XofReader + use<> {
    let mut h = Shake256::default();
    for part in parts {
        h.update(part);
    }
    h.finalize_xof()
}
fn read<const N: usize>(rng: &mut impl XofReader) -> [u8; N] {
    let mut buf = [0; N];
    rng.read(&mut buf);
    buf
}
fn entropy() -> Result<Hash, Error> {
    let mut seed = [0; 32];
    getrandom::fill(&mut seed).map_err(|_| Error::Entropy)?;
    Ok(seed)
}

pub struct Setup {
    n: usize,
    k: usize,
    bits: usize,
    du: usize,
    ring: Ring,
    matrix: Vector,
    domain: Hash,
}

impl Setup {
    /// Public seed, independent of member keys. Sizes follow params.py,
    /// taking the next larger committee size for intermediate n.
    pub fn new(seed: Hash, n: usize, k: usize) -> Result<Self, Error> {
        if !(1..=2048).contains(&n) || !(4..=5).contains(&k) {
            return Err(Error::Parameters);
        }
        let bits = match n {
            1..=128 => 24,
            129..=512 => 25,
            _ => 26,
        };
        let du = if k == 5 && (n <= 128 || (257..=512).contains(&n) || n > 1024) {
            12
        } else {
            11
        };
        let ring = Ring::new(bits);
        let domain = read(&mut xof(&[
            b"srpw/1/setup",
            &seed,
            &(n as u32).to_le_bytes(),
            &[k as u8, bits as u8, du as u8],
        ]));
        let mut rng = xof(&[b"srpw/1/matrix", &domain]);
        let matrix = ring.matrix(
            (0..k * k)
                .map(|_| {
                    std::array::from_fn(|_| {
                        loop {
                            let x = (u32::from_le_bytes(read(&mut rng)) >> (32 - bits)) as i32;
                            if x < ring.q {
                                break x;
                            }
                        }
                    })
                })
                .collect(),
        );
        Ok(Self {
            n,
            k,
            bits,
            du,
            ring,
            matrix,
            domain,
        })
    }

    /// Member numbers are zero-based roster indices. Send the returned
    /// bytes under authenticated (setup, slot, member) metadata.
    pub fn register(&self, slot: u64, member: usize) -> Result<(Vec<u8>, Secret), Error> {
        if member >= self.n {
            return Err(Error::Registration(member));
        }
        Ok(self.register_seeded(slot, member, entropy()?))
    }

    fn register_seeded(&self, slot: u64, member: usize, seed: Hash) -> (Vec<u8>, Secret) {
        let mut rng = xof(&[
            b"srpw/1/register",
            &self.domain,
            &slot.to_be_bytes(),
            &(member as u32).to_be_bytes(),
            &seed,
        ]);
        let mut sample = || {
            (0..self.k)
                .map(|_| {
                    std::array::from_fn(|_| {
                        loop {
                            let [v] = read(&mut rng);
                            if v < 255 {
                                break (v % 3) as i32 - 1;
                            }
                        }
                    })
                })
                .collect::<Vector>()
        };
        self.register_from(slot, member, sample(), sample(), sample(), sample())
    }

    fn register_from(
        &self,
        slot: u64,
        member: usize,
        x: Vector,
        x1: Vector,
        y: Vector,
        y1: Vector,
    ) -> (Vec<u8>, Secret) {
        let a = self.product_plus(&x, &x1, true);
        let b = self.product_plus(&y, &y1, true);
        let bytes = pack(a.into_iter().chain(b).flatten(), self.bits);
        (bytes, Secret { member, slot, x, y })
    }

    fn product_plus(&self, x: &[Poly], e: &[Poly], transpose: bool) -> Vector {
        let mut v = self.ring.apply(&self.matrix, x, transpose);
        for (z, &d) in v.iter_mut().flatten().zip(e.iter().flatten()) {
            *z = (*z + d).rem_euclid(self.ring.q);
        }
        v
    }

    /// Decode full precision columns, in roster order. This checks syntax
    /// only. The caller must ensure honest key generation.
    pub fn committee(
        &self,
        slot: u64,
        roster: &[Vec<u8>],
        t: usize,
        mode: Mode,
    ) -> Result<Committee<'_>, Error> {
        if roster.len() != self.n || t > self.n || t < 16 / mode.width() {
            return Err(Error::Parameters);
        }
        let mut h = Shake256::default();
        h.update(b"srpw/1/roster");
        h.update(&self.domain);
        h.update(&slot.to_be_bytes());
        h.update(&(t as u32).to_be_bytes());
        h.update(&[mode.width() as u8]);
        let mut pairs = Vec::with_capacity(self.n);
        for (i, raw) in roster.iter().enumerate() {
            if raw.len() != 2 * self.k * D * self.bits / 8 {
                return Err(Error::Registration(i));
            }
            let mut pair = vectors(unpack(raw, self.bits), 2 * self.k);
            if pair.iter().flatten().any(|&v| v >= self.ring.q) {
                return Err(Error::Registration(i));
            }
            h.update(raw);
            let b = pair.split_off(self.k);
            pairs.push((pair, b));
        }
        Ok(Committee {
            setup: self,
            slot,
            pairs,
            t,
            mode,
            domain: read(&mut h.finalize_xof()),
        })
    }
}

fn vectors(mut coeffs: impl Iterator<Item = i32>, k: usize) -> Vector {
    (0..k)
        .map(|_| std::array::from_fn(|_| coeffs.next().unwrap()))
        .collect()
}

/// x + c*y, in signed representatives. Public inputs need no reduction
/// until the next product or residual check.
fn identity(x: &[Poly], y: &[Poly], member: usize, slot: u64, id: &Hash) -> Vector {
    let [j, s] = read(&mut xof(&[
        b"stibe-c",
        &(member as u32).to_be_bytes(),
        &slot.to_be_bytes(),
        id,
    ]));
    let shift = j as usize;
    let sign = if s & 1 == 1 { 1 } else { -1 };
    x.iter()
        .zip(y)
        .map(|(a, b)| {
            std::array::from_fn(|h| {
                let v = b[(D + h - shift) % D] * sign;
                a[h] + if h < shift { -v } else { v }
            })
        })
        .collect()
}

pub struct Secret {
    member: usize,
    slot: u64,
    x: Vector,
    y: Vector,
}

#[derive(Clone, Debug)]
pub struct Release {
    pub member: usize,
    pub bytes: Vec<u8>,
}

impl Secret {
    /// Consumes the slot secret. Never issue two releases for this pair.
    pub fn release(self, id: &Hash) -> Release {
        let z = identity(&self.x, &self.y, self.member, self.slot, id);
        Release {
            member: self.member,
            bytes: pack(z.into_iter().flatten().map(|v| v + 2), 3),
        }
    }
}

pub struct Committee<'s> {
    setup: &'s Setup,
    slot: u64,
    pairs: Vec<(Vector, Vector)>,
    t: usize,
    mode: Mode,
    domain: Hash,
}

/// Reusable for every transaction on this block.
pub struct Combined<'c, 's> {
    committee: &'c Committee<'s>,
    id: Hash,
    keys: Vec<(usize, Vector)>,
}

impl<'s> Committee<'s> {
    fn public_key(&self, i: usize, id: &Hash) -> Vector {
        let (a, b) = &self.pairs[i];
        identity(a, b, i, self.slot, id)
    }
    fn checked(&self, id: &Hash, r: &Release) -> Result<Vector, Error> {
        let s = self.setup;
        let i = r.member;
        if i >= s.n || r.bytes.len() != s.k * D * 3 / 8 {
            return Err(Error::InvalidRelease(i));
        }
        let z = vectors(unpack(&r.bytes, 3).map(|v| v - 2), s.k);
        if z.iter().flatten().any(|&v| v > 2) {
            return Err(Error::InvalidRelease(i));
        }
        let az = s.ring.apply(&s.matrix, &z, true);
        let u = self.public_key(i, id);
        if u.iter().flatten().zip(az.iter().flatten()).any(|(&a, &b)| {
            let d = (a - b).rem_euclid(s.ring.q);
            d > 2 && d < s.ring.q - 2
        }) {
            return Err(Error::InvalidRelease(i));
        }
        Ok(z)
    }
    pub fn check(&self, id: &Hash, r: &Release) -> Result<(), Error> {
        self.checked(id, r).map(drop)
    }
    /// Verify all supplied releases, retain the first t distinct keys.
    pub fn combine(&self, id: &Hash, releases: &[Release]) -> Result<Combined<'_, 's>, Error> {
        let mut seen = vec![false; self.setup.n];
        let mut keys = Vec::with_capacity(self.t);
        for r in releases {
            let z = self.checked(id, r)?;
            if seen[r.member] {
                return Err(Error::Duplicate(r.member));
            }
            seen[r.member] = true;
            if keys.len() < self.t {
                keys.push((r.member, z))
            }
        }
        if keys.len() < self.t {
            return Err(Error::TooFew);
        }
        Ok(Combined {
            committee: self,
            id: *id,
            keys,
        })
    }
}

#[cfg(test)]
mod tests;
