//! Resolution lanes: the admit-then-release interface. A resolution is
//! fixed at founding and bound to one lane of one kind. The home chain
//! admits at most one outcome per lane, only from evidence of the lane's
//! declared kind, and admits failure (the last outcome) at the deadline.
//! Operators release exactly the admitted tag and puncture the lane.
//!
//! Applying a block ([Resolver::submit], [Resolver::tick]) and committing
//! it ([Resolver::commit]) are separate steps, because they are separate
//! in the consensus protocol: a validator executes a proposal while it is
//! still voting on it. An operator may release only after its own local
//! commit of the block that admitted the outcome (for a BFT chain, in the
//! vote extension of the next height or later), never while voting on that
//! block. Tendermint lets an honest validator precommit different values in
//! different rounds of one height; releases attached to precommits would let
//! an adversary with f validators collect 2f honest releases for an outcome
//! that loses. Only under this rule is `Equivocation` sound evidence.
//!
//! The rule is enforced here, not left to the caller: [Resolver::decision]
//! issues a [Decision] only for an outcome whose admitting block is locally
//! committed, and [crate::Master::resolve] takes nothing else.
//!
//! An aggregate lane resolves to a batch, not to an outcome: the block
//! that lists the orders of a linear release fixes their batch digest
//! ([Resolver::submit_batch]), at most once per lane, and a member sums
//! that batch and no other ([crate::Master::release_sum] takes the
//! [Decision]). Members that summed different batches of one tag would
//! release shares of two totals, and the difference of two totals can be
//! one order. Agreement on the committed block is what gives every honest
//! member the same batch; a signed sum for any other batch is evidence
//! ([Resolver::verify_wrong_batch]).
//!
//! This module is a model of the home chain's state machine. Verifying a
//! foreign chain's finality, a signer threshold or a TLS notary is the
//! integrator's [Evidence] implementation; only the clock is built in.
use crate::Error;
use crate::linear::{LinearPolicy, SumRelease};
use crate::reservation::{Admission, Cell, Funding, Receipt, Reservation, TicketBook};
use crate::schedule::{Commitment, Member};
use crate::tag::{Kind, Tag};
use crate::tickets::{ExcludedTicket, MAX_TICKET_BITS};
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
            // An aggregate lane has one outcome, "summed"; what it resolves
            // to is the batch. A sealed lane has one, "closed"; what it
            // resolves to is its ticket list.
            Kind::Clock | Kind::Aggregate | Kind::Sealed => self.outcomes == 1,
            // Vote positions are no lane's outcomes.
            Kind::Vote => false,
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
    /// Set for a ticketed lane.
    book: Option<TicketBook>,
    /// For an aggregate lane: the batch its admitting block fixed. None
    /// after admission means the deadline came with no batch.
    batch: Option<Hash>,
}

/// A lane's admitted outcome, once the block that admitted it is committed
/// locally. Only [Resolver::decision] makes one; it is what an operator
/// releases against.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decision {
    tag: Tag,
    height: u64,
    founding: Hash,
    /// For a ticketed lane: the ticket space and the admitted outcome's
    /// tickets that have a cell, ascending.
    tickets: Option<(u8, Vec<u32>)>,
    /// For an aggregate lane: the digest of the one batch to sum.
    batch: Option<Hash>,
}

impl Decision {
    /// The admitted tag: the one tag of its lane that may be released.
    pub fn tag(&self) -> Tag {
        self.tag
    }
    /// The height of the block that admitted it.
    pub fn height(&self) -> u64 {
        self.height
    }
    /// The digest of the lane's founding record.
    pub fn founding(&self) -> Hash {
        self.founding
    }
    /// For a ticketed lane, its ticket space.
    pub fn ticket_bits(&self) -> Option<u8> {
        self.tickets.as_ref().map(|t| t.0)
    }
    /// For a ticketed lane, the finalized ticket list of the admitted tag:
    /// all that a member reads before it releases.
    pub fn included(&self) -> Option<&[u32]> {
        self.tickets.as_ref().map(|t| t.1.as_slice())
    }
    /// For an aggregate lane, the digest of the batch its block fixed: the
    /// only batch a member sums for this tag. None if the lane closed at
    /// its deadline with no batch, or is not an aggregate lane.
    pub fn batch(&self) -> Option<Hash> {
        self.batch
    }
    /// A decision as [Resolver::decision] would issue it for an aggregate
    /// tag and batch, for tests of the member's own checks.
    #[cfg(test)]
    pub(crate) fn for_batch(tag: Tag, batch: Option<Hash>) -> Self {
        Self {
            tag,
            height: 0,
            founding: [0; 32],
            tickets: None,
            batch,
        }
    }
}

/// Home-chain lane state for one chain and epoch, as one validator sees it.
pub struct Resolver {
    chain_id: u64,
    epoch: u64,
    lanes: BTreeMap<(Kind, u64), Lane>,
    /// The height of the last block this validator committed locally.
    committed: Option<u64>,
}

impl Resolver {
    pub fn new(chain_id: u64, epoch: u64) -> Self {
        Self {
            chain_id,
            epoch,
            lanes: BTreeMap::new(),
            committed: None,
        }
    }

    /// A block at this height may still change the state: it is above the
    /// last local commit.
    fn open(&self, height: u64) -> Result<(), Error> {
        match self.committed {
            Some(c) if height <= c => Err(Error::WrongLane),
            _ => Ok(()),
        }
    }

    /// Record the local commit of every block up to `height`. Heights only
    /// grow.
    pub fn commit(&mut self, height: u64) -> Result<(), Error> {
        if self.committed.is_some_and(|c| height < c) {
            return Err(Error::WrongLane);
        }
        self.committed = Some(height);
        Ok(())
    }

    /// The lane's admitted outcome, if the block that admitted it is
    /// committed locally; otherwise `NotDecided`, also while the outcome is
    /// admitted only in a block that is still being voted on.
    pub fn decision(&self, kind: Kind, lane: u64) -> Result<Decision, Error> {
        let l = self.lanes.get(&(kind, lane)).ok_or(Error::WrongLane)?;
        let (outcome, height) = l.admitted.ok_or(Error::NotDecided)?;
        if self.committed.is_none_or(|c| c < height) {
            return Err(Error::NotDecided);
        }
        Ok(Decision {
            tag: self.tag(kind, lane, outcome),
            height,
            founding: l.digest,
            tickets: l.book.as_ref().map(|b| (b.bits, b.included(outcome))),
            batch: l.batch,
        })
    }

    /// Found an aggregate lane for one linear policy. The founding record
    /// names the policy, so the lane's batch is a batch of that policy.
    pub fn found_aggregate(
        &mut self,
        lane: u64,
        deadline: u64,
        policy: &LinearPolicy,
    ) -> Result<Hash, Error> {
        if policy.tag() != self.tag(Kind::Aggregate, lane, 0) {
            return Err(Error::WrongSlot);
        }
        let resolution = Resolution {
            kind: Kind::Aggregate,
            outcomes: 1,
            deadline,
            verifier: policy.id().to_vec(),
        };
        self.found(lane, resolution)
    }

    /// The key of a policy's aggregate lane, if the lane was founded for
    /// that policy.
    fn aggregate(&self, policy: &LinearPolicy) -> Result<(Kind, u64), Error> {
        let tag = policy.tag();
        if tag != self.tag(Kind::Aggregate, tag.lane(), 0) {
            return Err(Error::WrongSlot);
        }
        let key = (Kind::Aggregate, tag.lane());
        let l = self.lanes.get(&key).ok_or(Error::WrongLane)?;
        if l.resolution.verifier != policy.id() {
            return Err(Error::WrongPolicy);
        }
        Ok(key)
    }

    /// Apply a block at `height` that lists the orders of an aggregate
    /// lane: fix their batch digest, before the deadline and at most once.
    /// The batch rule is checked here, so the fixed batch is one that every
    /// member will sum. A second batch for the lane is refused, as is a
    /// committed height.
    pub fn submit_batch(
        &mut self,
        height: u64,
        policy: &LinearPolicy,
        ctx: &[u8],
        orders: &[&[u8]],
    ) -> Result<Hash, Error> {
        self.open(height)?;
        let key = self.aggregate(policy)?;
        let l = self.lanes.get_mut(&key).ok_or(Error::WrongLane)?;
        if l.admitted.is_some() || height >= l.resolution.deadline {
            return Err(Error::WrongLane);
        }
        let batch = policy.batch(ctx, orders)?;
        l.admitted = Some((0, height));
        l.batch = Some(batch);
        Ok(batch)
    }

    /// Check a sum release against the lane's own decision: evidence that
    /// its member signed a sum for a batch other than the one the chain
    /// fixed (or for any batch, when the lane closed without one). An
    /// honest member signs one sum, for the decided batch. Returns the
    /// member.
    pub fn verify_wrong_batch(
        &self,
        policy: &LinearPolicy,
        release: &SumRelease,
    ) -> Result<Member, Error> {
        let (kind, lane) = self.aggregate(policy)?;
        let d = self.decision(kind, lane)?;
        policy.verify_sum(release)?;
        if d.batch == Some(release.batch) {
            return Err(Error::NotEquivocation);
        }
        Ok(release.member)
    }

    /// Found a ticketed lane: the resolution, a ticket space of 2^bits per
    /// outcome, and the admission rule. The digest covers all three.
    pub fn found_ticketed(
        &mut self,
        lane: u64,
        resolution: Resolution,
        bits: u8,
        admission: Admission,
    ) -> Result<Hash, Error> {
        if bits > MAX_TICKET_BITS {
            return Err(Error::InvalidAccess);
        }
        let digest = sha3_256(&[
            b"pqtr/v2/ticketed-resolution",
            &resolution.encode(),
            &[bits],
            &admission.encode(),
        ]);
        self.insert(
            lane,
            resolution,
            digest,
            Some(TicketBook::new(bits, admission)),
        )
    }

    /// The book of a ticketed lane that still takes reservations and cells:
    /// its outcome is not yet admitted.
    fn book(&mut self, tag: Tag, height: u64) -> Result<&mut TicketBook, Error> {
        self.open(height)?;
        if tag.slot.chain_id != self.chain_id || tag.slot.epoch != self.epoch {
            return Err(Error::WrongSlot);
        }
        let l = self
            .lanes
            .get_mut(&(tag.kind, tag.lane()))
            .ok_or(Error::WrongLane)?;
        if l.admitted.is_some() || tag.outcome() >= l.resolution.outcomes {
            return Err(Error::WrongLane);
        }
        l.book.as_mut().ok_or(Error::WrongSlot)
    }

    /// Apply a block at `height` that carries a funded reservation request:
    /// charged through `funding`, it holds its ticket. Before the freeze,
    /// and for a ticket nobody holds.
    pub fn request(
        &mut self,
        height: u64,
        reservation: &Reservation,
        reference: &Hash,
        funding: &mut dyn Funding,
    ) -> Result<(), Error> {
        let tag = reservation.ticket.tag;
        self.book(tag, height)?
            .request(height, reservation, reference, funding)
    }

    /// Apply a block at `height` that carries a quorum receipt for held
    /// tickets of one lane. Before the freeze, dated no later than the
    /// block, for the holders and funding on record. Only then may the
    /// tickets' cells come.
    pub fn acknowledge(&mut self, height: u64, receipt: &Receipt) -> Result<(), Error> {
        let mut tags = receipt.grants.iter().map(|g| g.reservation.ticket.tag);
        let tag = tags.next().ok_or(Error::InvalidAccess)?;
        let lane = |t: Tag| (t.kind, t.slot.chain_id, t.slot.epoch, t.lane());
        if !tags.all(|t| lane(t) == lane(tag)) {
            return Err(Error::WrongLane);
        }
        self.book(tag, height)?.acknowledge(height, receipt)
    }

    /// The lowest ticket of this tag that nobody holds, for a sender to
    /// request: tickets go out in order, so a block that takes what was
    /// reserved lists a prefix.
    pub fn next_free(&self, tag: Tag) -> Option<crate::Ticket> {
        let l = self.lanes.get(&(tag.kind, tag.lane()))?;
        let book = l.book.as_ref()?;
        let j = book.next_free(tag.outcome())?;
        crate::Ticket::new(tag, book.bits, j).ok()
    }

    /// Apply a block at `height` that carries a cell. Returns its ticket.
    pub fn admit_cell(&mut self, height: u64, cell: &Cell) -> Result<u32, Error> {
        let tag = cell.reservation.ticket.tag;
        self.book(tag, height)?.admit(cell)
    }

    /// Who holds a ticket of a ticketed lane, as recorded.
    pub fn holder(&self, ticket: crate::Ticket) -> Option<Hash> {
        let l = self.lanes.get(&(ticket.tag.kind, ticket.tag.lane()))?;
        let book = l.book.as_ref().filter(|b| b.bits == ticket.bits)?;
        book.holder(ticket.tag.outcome(), ticket.index)
    }

    /// Check a published seed of a sealed lane's ticket against the lane's
    /// founding: the lane is sealed with this ticket space, and the seed
    /// generates the member's key for the ticket. No decision is needed,
    /// because no decision releases anything of a sealed lane.
    pub fn verify_sealed(
        &self,
        evidence: &crate::SealedOpening,
        c: &Commitment,
    ) -> Result<(), Error> {
        let t = evidence.key.ticket;
        if t.tag.kind != Kind::Sealed {
            return Err(Error::NotSealed);
        }
        let l = self
            .lanes
            .get(&(t.tag.kind, t.tag.lane()))
            .ok_or(Error::WrongLane)?;
        if l.book.as_ref().is_none_or(|b| b.bits != t.bits)
            || t.tag != self.tag(t.tag.kind, t.tag.lane(), 0)
        {
            return Err(Error::WrongSlot);
        }
        evidence.verify(c)
    }

    /// Check over-release evidence against the lane's own decision. The
    /// opening shows that its member published a ticket seed of this lane
    /// that the decision does not release: a ticket of the decided tag
    /// outside the finalized list, or any ticket of another outcome. An
    /// honest member does neither.
    pub fn verify_excluded(&self, evidence: &ExcludedTicket, c: &Commitment) -> Result<(), Error> {
        let t = evidence.0.ticket;
        let d = self.decision(t.tag.kind, t.tag.lane())?;
        let (bits, included) = d.tickets.as_ref().ok_or(Error::WrongSlot)?;
        if t.bits != *bits {
            return Err(Error::WrongSlot);
        }
        if t.tag != d.tag {
            return evidence.0.verify(c, t.tag);
        }
        evidence.verify(c, d.tag, included)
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
        let digest = resolution.digest();
        self.insert(lane, resolution, digest, None)
    }

    fn insert(
        &mut self,
        lane: u64,
        resolution: Resolution,
        digest: Hash,
        book: Option<TicketBook>,
    ) -> Result<Hash, Error> {
        // A sealed lane is nothing without tickets.
        if !resolution.valid() || (resolution.kind == Kind::Sealed && book.is_none()) {
            return Err(Error::InvalidAccess);
        }
        let key = (resolution.kind, lane);
        if self.lanes.contains_key(&key) {
            return Err(Error::WrongLane);
        }
        self.lanes.insert(
            key,
            Lane {
                resolution,
                digest,
                admitted: None,
                book,
                batch: None,
            },
        );
        Ok(digest)
    }

    /// Apply a block at `height` that carries `evidence`: admit the outcome
    /// it attests, before the deadline and at most once. Failure is never
    /// admitted from evidence. A committed height is refused.
    pub fn submit(
        &mut self,
        kind: Kind,
        lane: u64,
        height: u64,
        evidence: &[u8],
        verifier: &dyn Evidence,
    ) -> Result<Tag, Error> {
        self.open(height)?;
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
            .filter(|&o| !matches!(kind, Kind::Clock | Kind::Sealed) && o < l.resolution.failure())
            .ok_or(Error::RejectedEvidence)?;
        l.admitted = Some((outcome, height));
        Ok(self.tag(kind, lane, outcome))
    }

    /// Apply a block at `height`: every unresolved lane whose deadline has
    /// come admits failure, or "reached" for a clock. Returns the new tags.
    /// A committed height is refused.
    pub fn tick(&mut self, height: u64) -> Result<Vec<Tag>, Error> {
        self.open(height)?;
        let mut out = Vec::new();
        for (&(kind, lane), l) in self.lanes.iter_mut() {
            if l.admitted.is_none() && height >= l.resolution.deadline {
                let o = l.resolution.failure();
                l.admitted = Some((o, height));
                out.push((kind, lane, o));
            }
        }
        Ok(out.into_iter().map(|(k, l, o)| self.tag(k, l, o)).collect())
    }

    /// The admitted tag of a lane, if any, committed or not. Operators
    /// release against [Resolver::decision].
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
