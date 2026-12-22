//! Streams from SHAKE256, keyed by a secret seed or by a public coin.
use crate::field::Gf;
use pqtr_core::{Hash, sha3_256, shake256};

const BLOCK: usize = 8192;

pub struct Stream {
    key: Hash,
    counter: u64,
    block: Vec<u8>,
    at: usize,
}

impl Stream {
    pub fn new(domain: &[u8], parts: &[&[u8]]) -> Self {
        let mut all: Vec<Vec<u8>> = vec![b"pqtr/shuffle/v1/stream".to_vec()];
        for p in std::iter::once(&domain).chain(parts) {
            all.push((p.len() as u64).to_le_bytes().to_vec());
            all.push(p.to_vec());
        }
        let all: Vec<&[u8]> = all.iter().map(Vec::as_slice).collect();
        Self {
            key: sha3_256(&all),
            counter: 0,
            block: vec![0; BLOCK],
            at: BLOCK,
        }
    }
    pub fn bytes(&mut self, mut out: &mut [u8]) {
        while !out.is_empty() {
            if self.at == BLOCK {
                shake256(&[&self.key, &self.counter.to_le_bytes()], &mut self.block);
                self.counter += 1;
                self.at = 0;
            }
            let n = out.len().min(BLOCK - self.at);
            let (head, tail) = out.split_at_mut(n);
            head.copy_from_slice(&self.block[self.at..self.at + n]);
            self.at += n;
            out = tail;
        }
    }
    pub fn seed(&mut self) -> Hash {
        let mut out = [0; 32];
        self.bytes(&mut out);
        out
    }
    pub fn elements<F: Gf>(&mut self, len: usize) -> Vec<F::E> {
        let mut raw = vec![0; len * F::SAMPLE];
        self.bytes(&mut raw);
        let mut out = vec![F::E::default(); len];
        F::sample(&raw, &mut out);
        out
    }
    /// Uniform below n, by rejection.
    pub fn below(&mut self, n: u32) -> u32 {
        let limit = (1u64 << 32) - (1u64 << 32) % n as u64;
        loop {
            let mut b = [0; 4];
            self.bytes(&mut b);
            let x = u32::from_le_bytes(b) as u64;
            if x < limit {
                return (x % n as u64) as u32;
            }
        }
    }
    /// A uniform permutation of 0..n (Fisher–Yates).
    pub fn permutation(&mut self, n: usize) -> Vec<u32> {
        let mut p: Vec<u32> = (0..n as u32).collect();
        for i in (1..n).rev() {
            p.swap(i, self.below(i as u32 + 1) as usize)
        }
        p
    }
}
