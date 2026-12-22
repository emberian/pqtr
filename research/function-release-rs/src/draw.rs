//! Reproducible simulation streams. The caller's seed is a test fixture.
//! A real run needs independent private coins and fresh public beacons.
use crate::field::Field;
pub struct Draw {
    seed: [u8; 32],
    counter: u64,
    block: [u8; 4096],
    offset: usize,
}
impl Draw {
    pub fn new(seed: u64, domain: &[u8], id: usize) -> Self {
        Self {
            seed: pqtr_core::sha3_256(&[
                b"frel/sim/v1",
                domain,
                &seed.to_le_bytes(),
                &(id as u64).to_le_bytes(),
            ]),
            counter: 0,
            block: [0; 4096],
            offset: 4096,
        }
    }
    pub fn next(&mut self, k: Field) -> u32 {
        loop {
            if self.offset == self.block.len() {
                pqtr_core::shake256(&[&self.seed, &self.counter.to_le_bytes()], &mut self.block);
                self.counter += 1;
                self.offset = 0;
            }
            let x =
                u32::from_le_bytes(self.block[self.offset..self.offset + 4].try_into().unwrap());
            self.offset += 4;
            if x < u32::MAX - u32::MAX % k.p {
                return x % k.p;
            }
        }
    }
}
