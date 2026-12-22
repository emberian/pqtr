//! Field elements from SHAKE256. `new` derives a stream from an experiment
//! seed: a simulation fixture standing for a party's private coins. `keyed`
//! expands a secret or a public coin; the certificate's weights are `keyed` on a
//! coin opened from preprocessed sharings.
use crate::field::Field;
pub struct Draw {
    /// Fixture: the values to return, in order, in place of the stream.
    script: Option<std::vec::IntoIter<u32>>,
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
            script: None,
            counter: 0,
            block: [0; 4096],
            offset: 4096,
        }
    }
    /// A stream that returns exactly these values: the coins of a party
    /// whose draws a test fixes one by one.
    pub fn scripted(values: Vec<u32>) -> Self {
        Self {
            script: Some(values.into_iter()),
            ..Self::keyed(&[0; 32], b"scripted")
        }
    }
    pub fn keyed(key: &[u8; 32], domain: &[u8]) -> Self {
        Self {
            seed: pqtr_core::sha3_256(&[b"frel/keyed/v1", domain, key]),
            script: None,
            counter: 0,
            block: [0; 4096],
            offset: 4096,
        }
    }
    pub fn bytes32(&mut self) -> [u8; 32] {
        let mut out = [0; 32];
        pqtr_core::shake256(
            &[&self.seed, b"bytes", &self.counter.to_le_bytes()],
            &mut out,
        );
        self.counter += 1;
        out
    }
    pub fn next(&mut self, k: Field) -> u32 {
        if let Some(s) = &mut self.script {
            return s.next().expect("a scripted draw");
        }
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
