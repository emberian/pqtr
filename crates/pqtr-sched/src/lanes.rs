//! Resolution lanes: the admit-then-release interface. A resolution is
//! fixed at founding and bound to one lane of one kind. The home chain
//! admits at most one outcome per lane, only from evidence of the lane's
//! declared kind, and admits failure (the last outcome) at the deadline.
//! Operators release exactly the admitted tag and puncture the lane.
//!
//! "Admitted" means decided: the state here is the state of committed
//! blocks. An operator calls [crate::Master::resolve] only after its own local
//! commit of the block that admitted the outcome (for a BFT chain, in the
//! vote extension of the next height or later), never while voting on that
//! block. Tendermint lets an honest validator precommit different values in
//! different rounds of one height; releases attached to precommits would let
//! an adversary with f validators collect 2f honest releases for an outcome
//! that loses. Only under this rule is `Equivocation` sound evidence.
//!
//! This module is a model of the home chain's state machine. Verifying a
//! foreign chain's finality, a signer threshold or a TLS notary is the
//! integrator's [Evidence] implementation; only the clock is built in.
use crate::Error;
use crate::tag::{Kind, Tag};
use pqtr_core::{Hash, Slot, sha3_256};
use std::collections::BTreeMap;

/// The founding record of one lane.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resolution {
    pub kind: Kind,
    /// Outcomes are 0..outcomes. For a clock lane there is exactly one,
    /// "reached"; otherwise the last one is failure.
    pub outcomes: u32,
    /// Home-chain height at which failure (or, for a clock, the single
    /// outcome) is admitted.
    pub deadline: u64,
    /// Parameters for the kind's verifier: a light-client identifier, a
    /// signer-set commitment, a notary key, a state predicate.
    pub verifier: Vec<u8>,
}

impl Resolution {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = b"pqtr/v2/resolution".to_vec();
        out.push(self.kind as u8);
        out.extend(self.outcomes.to_le_bytes());
        out.extend(self.deadline.to_le_bytes());
        out.extend((self.verifier.len() as u32).to_le_bytes());
        out.extend(&self.verifier);
        out
    }
    pub fn digest(&self) -> Hash {
        sha3_256(&[&self.encode()])
    }
    fn valid(&self) -> bool {
        match self.kind {
            Kind::Clock => self.outcomes == 1,
            Kind::Aggregate => false,
            _ => self.outcomes >= 2,
        }
    }
    fn failure(&self) -> u32 {
        self.outcomes - 1
    }
}

/// A verifier for one evidence kind.
pub trait Evidence {
    fn kind(&self) -> Kind;
    /// The outcome the evidence attests for this lane under these
    /// parameters, or None if it does not verify.
    fn outcome(&self, params: &[u8], lane: Tag, evidence: &[u8]) -> Option<u32>;
}

/// The clock needs no evidence: [Resolver::tick] admits clock lanes.
pub struct Clock;

impl Evidence for Clock {
    fn kind(&self) -> Kind {
        Kind::Clock
    }
    fn outcome(&self, _: &[u8], _: Tag, _: &[u8]) -> Option<u32> {
        None
    }
}

struct Lane {
    resolution: Resolution,
    digest: Hash,
    admitted: Option<(u32, u64)>,
}

/// Home-chain lane state for one chain and epoch.
pub struct Resolver {
    chain_id: u64,
    epoch: u64,
    lanes: BTreeMap<(Kind, u64), Lane>,
}

impl Resolver {
    pub fn new(chain_id: u64, epoch: u64) -> Self {
        Self {
            chain_id,
            epoch,
            lanes: BTreeMap::new(),
        }
    }

    fn tag(&self, kind: Kind, lane: u64, outcome: u32) -> Tag {
        Tag::new(
            kind,
            Slot {
                chain_id: self.chain_id,
                epoch: self.epoch,
                round: lane,
                outcome,
            },
        )
    }

    /// Bind a pool lane to a resolution, once. Returns its digest.
    pub fn found(&mut self, lane: u64, resolution: Resolution) -> Result<Hash, Error> {
        if !resolution.valid() {
            return Err(Error::InvalidAccess);
        }
        let key = (resolution.kind, lane);
        if self.lanes.contains_key(&key) {
            return Err(Error::WrongLane);
        }
        let digest = resolution.digest();
        self.lanes.insert(
            key,
            Lane {
                resolution,
                digest,
                admitted: None,
            },
        );
        Ok(digest)
    }

    /// Admit the outcome that `evidence` attests, before the deadline and
    /// at most once. Failure is never admitted from evidence.
    pub fn submit(
        &mut self,
        kind: Kind,
        lane: u64,
        height: u64,
        evidence: &[u8],
        verifier: &dyn Evidence,
    ) -> Result<Tag, Error> {
        let probe = self.tag(kind, lane, 0);
        let l = self.lanes.get_mut(&(kind, lane)).ok_or(Error::WrongLane)?;
        if l.admitted.is_some() || height >= l.resolution.deadline {
            return Err(Error::WrongLane);
        }
        if verifier.kind() != kind {
            return Err(Error::RejectedEvidence);
        }
        let outcome = verifier
            .outcome(&l.resolution.verifier, probe, evidence)
            .filter(|&o| kind != Kind::Clock && o < l.resolution.failure())
            .ok_or(Error::RejectedEvidence)?;
        l.admitted = Some((outcome, height));
        Ok(self.tag(kind, lane, outcome))
    }

    /// Advance to `height`: every unresolved lane whose deadline has come
    /// admits failure, or "reached" for a clock. Returns the new tags.
    pub fn tick(&mut self, height: u64) -> Vec<Tag> {
        let mut out = Vec::new();
        for (&(kind, lane), l) in self.lanes.iter_mut() {
            if l.admitted.is_none() && height >= l.resolution.deadline {
                let o = l.resolution.failure();
                l.admitted = Some((o, height));
                out.push((kind, lane, o));
            }
        }
        out.into_iter().map(|(k, l, o)| self.tag(k, l, o)).collect()
    }

    /// The admitted tag of a lane, if any: what operators must release,
    /// once the admitting block is committed locally.
    pub fn admitted(&self, kind: Kind, lane: u64) -> Option<Tag> {
        let l = self.lanes.get(&(kind, lane))?;
        l.admitted.map(|(o, _)| self.tag(kind, lane, o))
    }

    /// The founding record and its digest.
    pub fn resolution(&self, kind: Kind, lane: u64) -> Option<(&Resolution, Hash)> {
        self.lanes
            .get(&(kind, lane))
            .map(|l| (&l.resolution, l.digest))
    }
}
