//! What a committee remembers about its dealers from one pool to the next.
//!
//! A generation names dealers it holds transferable evidence against (`dkg::Fault`): a deal
//! that does not match its commitment, a share that contradicts its fingerprints, a projection
//! over BV2, and the rest. A pool whose passes each name a dealer is abandoned
//! (`dkg::Stall::Oversized`), and is generated again. If the next pool takes the same dealers,
//! two colluding dealers abandon it the same way, one named in each pass, and so on for every
//! pool: generation never ends. The record keeps every dealer that a generation has named, and
//! a pool deals only with the roster's other seats ([`FaultRecord::dealers`]). Then faulty
//! dealers can abandon at most ceil(f / masks) pools over the life of the record, not one per
//! attempt.
//!
//! A deployment keeps the record on stable storage (`pqtr_core::durable`), one per committee:
//! it reads the record before it makes a pool's setup, and adds a generation's named dealers to
//! it, and persists it, before the next pool's setup is made ([`FaultRecord::persist`]). Every
//! entry follows from the boards of the generations, so every validator holds the same record,
//! and one that lost its own can rebuild it from the boards. When a record ends (with the
//! roster, at an epoch) is the deployment's decision; until then an excluded seat stays out.
use crate::dkg::Fault;
use crate::params::Seat;
use pqtr_core::durable::Durable;
use std::collections::{BTreeMap, BTreeSet};
use std::io;

/// The dealers a committee's generations have named. It only grows.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FaultRecord {
    pub excluded: BTreeSet<Seat>,
}

impl FaultRecord {
    /// Add every seat a generation holds evidence against, whether the generation completed
    /// or was abandoned. True if the record grew.
    pub fn add(&mut self, faults: &BTreeMap<Seat, Vec<Fault>>) -> bool {
        let before = self.excluded.len();
        self.excluded.extend(
            faults
                .iter()
                .filter(|(_, f)| !f.is_empty())
                .map(|(s, _)| *s),
        );
        self.excluded.len() > before
    }

    /// The dealers of the next pool of a roster of `n` seats: every seat not excluded.
    pub fn dealers(&self, n: usize) -> Vec<Seat> {
        (0..n as Seat)
            .filter(|s| !self.excluded.contains(s))
            .collect()
    }

    /// The count of excluded seats, then each, 32-bit little-endian.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = (self.excluded.len() as u32).to_le_bytes().to_vec();
        for &s in &self.excluded {
            out.extend_from_slice(&u32::from(s).to_le_bytes());
        }
        out
    }

    /// The record `bytes` encode, if they are exactly an encoding.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let (len, rest) = bytes.split_first_chunk::<4>()?;
        let len = u32::from_le_bytes(*len) as usize;
        if rest.len() != 4 * len {
            return None;
        }
        let excluded = rest
            .chunks_exact(4)
            .map(|c| Seat::try_from(u32::from_le_bytes(c.try_into().expect("four bytes"))).ok())
            .collect::<Option<BTreeSet<Seat>>>()?;
        (excluded.len() == len).then_some(Self { excluded })
    }

    /// Write the whole record. Make the next pool's setup only after this has returned `Ok`.
    pub fn persist(&self, store: &mut dyn Durable) -> io::Result<()> {
        store.persist(&self.encode())
    }
}
