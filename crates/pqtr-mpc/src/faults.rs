//! What a committee remembers about its members from one session to the next.
//!
//! A session run ([`crate::Params::generate_keys_with`], [`crate::KeyPool::proactive_refresh_with`])
//! excludes members and relays links as it goes, and forgets all of it when it returns. A
//! validator has to keep that across sessions and across restarts, or every new session starts
//! the counts again: the member that ended one session by its silence ends the next one too, a
//! pair with a complaint between them is back on a direct link, and a member that went silent in
//! one opening forces the chain fallback in every later one.
//!
//! [`FaultStore`] is the interface a deployment implements on durable storage, one store per
//! committee (as `ReleaseGuard` has one log per validator). A run reads the record when it starts
//! and adds to it after every attempt, before the next attempt begins. Everything in a record
//! follows from the chains of the sessions, so every validator of the committee holds the same
//! record, and a validator that lost its own can rebuild it from the chain.
//! [`MemoryFaults`] is the store of the simulation.
//!
//! When a record ends is the deployment's decision (with the committee, or at an epoch). Until
//! then an excluded member stays excluded, which is what bounds the sessions that faulty members
//! can end: at most `f` over the life of the record, not `f` per run.
use crate::protocol::Pid;
use std::collections::BTreeSet;

/// The fault record of one committee. Every field only grows.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FaultRecord {
    /// Members that sessions run without: blamed or silent in an aborted attempt, in complaints
    /// with more members than could be faulty, or with a wrong post in an output phase. Each
    /// lowers the corrupt bound of later sessions by one.
    pub excluded: BTreeSet<Pid>,
    /// Members with a post that a chain shows to be wrong (slashable). A subset of `excluded`.
    pub slashed: BTreeSet<Pid>,
    /// Pairs with a complaint between them: their link goes over the chain.
    pub pairs: BTreeSet<(Pid, Pid)>,
    /// Members that took part in an opening and then went silent in it, which sent that opening
    /// to the chain. Later openings do not rely on them: they are not the opening king and not
    /// among the members whose coins and confirmations the claim needs. They keep their shares
    /// and take part in everything else.
    pub benched: BTreeSet<Pid>,
}

impl FaultRecord {
    pub fn is_empty(&self) -> bool {
        self.excluded.is_empty() && self.slashed.is_empty() && self.pairs.is_empty() && self.benched.is_empty()
    }

    /// Add everything in `more`.
    pub fn merge(&mut self, more: &FaultRecord) {
        self.excluded.extend(&more.excluded);
        self.slashed.extend(&more.slashed);
        self.pairs.extend(&more.pairs);
        self.benched.extend(&more.benched);
    }

    /// A byte form for storage: four lists of 32-bit little-endian indices, each after its length.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        let mut list = |items: Vec<u32>| {
            out.extend_from_slice(&(items.len() as u32).to_le_bytes());
            items.iter().for_each(|i| out.extend_from_slice(&i.to_le_bytes()));
        };
        list(self.excluded.iter().map(|&p| p as u32).collect());
        list(self.slashed.iter().map(|&p| p as u32).collect());
        list(self.pairs.iter().flat_map(|&(a, b)| [a as u32, b as u32]).collect());
        list(self.benched.iter().map(|&p| p as u32).collect());
        out
    }

    /// The record `bytes` encode, if they are exactly an encoding.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let mut rest = bytes;
        let mut list = || -> Option<Vec<Pid>> {
            let (len, tail) = rest.split_first_chunk::<4>()?;
            let len = u32::from_le_bytes(*len) as usize;
            if tail.len() / 4 < len {
                return None;
            }
            let (items, tail) = tail.split_at(4 * len);
            rest = tail;
            Some(items.chunks_exact(4).map(|c| u32::from_le_bytes(c.try_into().unwrap()) as Pid).collect())
        };
        let excluded = list()?.into_iter().collect();
        let slashed = list()?.into_iter().collect();
        let pairs = list()?;
        let benched = list()?.into_iter().collect();
        if !rest.is_empty() || pairs.len() % 2 != 0 || pairs.chunks_exact(2).any(|c| c[0] >= c[1]) {
            return None;
        }
        Some(Self { excluded, slashed, pairs: pairs.chunks_exact(2).map(|c| (c[0], c[1])).collect(), benched })
    }
}

/// Durable fault records of one committee.
pub trait FaultStore {
    /// The record as it stands.
    fn load(&self) -> FaultRecord;
    /// Add `more` to the record. It must be durable when this returns: the run goes on to the
    /// next attempt on the strength of it.
    fn add(&mut self, more: &FaultRecord);
}

/// A record held in memory: the store of the simulation, and of a run that is given none.
#[derive(Clone, Debug, Default)]
pub struct MemoryFaults(pub FaultRecord);

impl FaultStore for MemoryFaults {
    fn load(&self) -> FaultRecord {
        self.0.clone()
    }

    fn add(&mut self, more: &FaultRecord) {
        self.0.merge(more);
    }
}
