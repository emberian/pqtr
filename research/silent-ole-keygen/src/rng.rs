//! Deterministic randomness (SHAKE256) and hashing.
use crate::field::{ExtField, PrimeField};
use sha3::{
    Digest, Sha3_256, Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};

pub type Hash = [u8; 32];

pub fn h256(parts: &[&[u8]]) -> Hash {
    let mut h = Sha3_256::new();
    for p in parts {
        Digest::update(&mut h, (p.len() as u64).to_le_bytes());
        Digest::update(&mut h, p);
    }
    h.finalize().into()
}

/// SHA3-256 of the bytes as they are (FIPS 203's `H`).
pub fn sha3_256_plain(bytes: &[u8]) -> Hash {
    Sha3_256::digest(bytes).into()
}

pub struct Rng(Box<dyn XofReader + Send>);

impl Rng {
    pub fn new(parts: &[&[u8]]) -> Self {
        let mut h = Shake256::default();
        for p in parts {
            h.update(&(p.len() as u64).to_le_bytes());
            h.update(p);
        }
        Rng(Box::new(h.finalize_xof()))
    }
    pub fn bytes(&mut self, out: &mut [u8]) {
        self.0.read(out)
    }
    pub fn u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.bytes(&mut b);
        u64::from_le_bytes(b)
    }
    pub fn u128(&mut self) -> u128 {
        let mut b = [0u8; 16];
        self.bytes(&mut b);
        u128::from_le_bytes(b)
    }
    /// Uniform in `[0, n)` by rejection.
    pub fn below(&mut self, n: u64) -> u64 {
        let zone = u64::MAX - u64::MAX % n;
        loop {
            let x = self.u64();
            if x < zone {
                return x % n;
            }
        }
    }
    pub fn field<F: PrimeField>(&mut self) -> F {
        F::from_u64(self.below(F::P as u64))
    }
    pub fn ext<F: PrimeField, K: ExtField<F>>(&mut self) -> K {
        let l: Vec<F> = (0..K::DEG).map(|_| self.field()).collect();
        K::from_limbs(&l)
    }
}

/// Source of the honest parties' secret randomness. The exhaustive privacy check replaces it by an
/// enumerated tape.
pub trait Coins<F: PrimeField> {
    fn field(&mut self) -> F;
}
impl<F: PrimeField> Coins<F> for Rng {
    fn field(&mut self) -> F {
        Rng::field(self)
    }
}

/// A base-`P` odometer over the digits a run consumes; see `tests::exhaustive_privacy`.
pub struct Tape {
    pub digits: Vec<u32>,
    pub used: usize,
    /// Leading digits that `advance` never changes (one worker's share of the enumeration).
    pub fixed: usize,
}
impl Tape {
    pub fn new() -> Self {
        Tape { digits: Vec::new(), used: 0, fixed: 0 }
    }
    pub fn with_prefix(prefix: &[u32]) -> Self {
        Tape { digits: prefix.to_vec(), used: 0, fixed: prefix.len() }
    }
    /// Advance to the next tape over the digits the last run read. Returns false after the last.
    pub fn advance(&mut self, p: u32) -> bool {
        self.digits.truncate(self.used.max(self.fixed));
        while self.digits.len() > self.fixed {
            let d = self.digits.pop().unwrap();
            if d + 1 < p {
                self.digits.push(d + 1);
                self.used = 0;
                return true;
            }
        }
        false
    }
}
impl Default for Tape {
    fn default() -> Self {
        Self::new()
    }
}
impl<F: PrimeField> Coins<F> for Tape {
    fn field(&mut self) -> F {
        if self.used == self.digits.len() {
            self.digits.push(0);
        }
        self.used += 1;
        F::from_u64(self.digits[self.used - 1] as u64)
    }
}
