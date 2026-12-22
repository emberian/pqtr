//! Keys per (slot of the ticket block, ticket index), committed ahead.
//!
//! Each committee member commits, alone and before the epoch, a ticketed
//! tag per slot: 2^bits ML-KEM keys below the slot's node of its GGM tree.
//! A sender whose ticket is at index j of the block of slot s seals to the
//! members' keys for (s, j). The lane of slot s resolves to the set of
//! tickets that `etx_seen` selects in the child of that block. A member
//! releases the cover of that set once it holds the child as confirmed, and
//! erases the lane.
//!
//! The key is bound to the slot, not to the block. A reorg that replaces
//! the block of slot s by a block of another slot leaves lane s without a
//! release. Two blocks of one proposer in one slot share their keys: see
//! [Member::refuse_twins] for the rule that answers it, and `ticketbound`
//! and `shares` for the two bindings that do not need a rule.
use crate::chain::{
    Chain, KeyPart, ProposerEquivocation, Seen, SignedHeader, bounds, context, seen_valid,
};
use pqtr_core::{
    Hash, sha3_256,
    sig::{self, SigningKey, VerifyKey},
};
use pqtr_sched::{
    Access, Cell, Commitment, Epoch, Error, Master, PublishedTicketKey, Reservation, Slot, Tag,
    Ticket, TicketBook, TicketRelease, sealed_under,
};
use std::collections::{BTreeMap, BTreeSet};

pub const CHAIN_ID: u64 = 1;
pub const EPOCH: u64 = 0;

/// The lane of the tickets of the block of `slot`.
pub fn lane(slot: u64) -> Tag {
    Tag::round(Slot {
        chain_id: CHAIN_ID,
        epoch: EPOCH,
        round: slot,
        outcome: 0,
    })
}

/// The reservation that a ticket at `index` of the block of `slot` gives
/// its holder. The encrypted transaction is a `pqtr-sched` cell under it.
pub fn reservation(slot: u64, bits: u8, index: u32, holder: Hash) -> Result<Reservation, Error> {
    Ok(Reservation {
        ticket: Ticket::new(lane(slot), bits, index)?,
        holder,
    })
}

/// Whether a cell is a valid encrypted transaction for a ticket of
/// `block`: what a member of the timeliness committee checks before it
/// votes "seen". The block's ticket list is the book; the cell must be
/// admitted under it (the holder's key signed this ciphertext, and the
/// ciphertext names this ticket), and the ciphertext must be sealed under
/// the context of this block. A cell does not name a block by itself: the
/// context does, and without that check a cell made for one block of a slot
/// would count for another block of the slot with the same ticket at the
/// same index.
pub fn admits(chain: &Chain, bits: u8, block: Hash, cell: &Cell) -> bool {
    let Some(b) = chain.get(&block) else {
        return false;
    };
    let Ok(mut book) = TicketBook::new(lane(b.slot), bits) else {
        return false;
    };
    for (j, t) in (0u32..).zip(&b.tickets) {
        if book.reserve_at(j, t.holder).is_err() {
            return false;
        }
    }
    let j = cell.reservation.ticket.index;
    let Some(ticket) = b.tickets.get(j as usize) else {
        return false;
    };
    book.admit(cell).is_ok()
        && sealed_under(&cell.ciphertext, &context(&block, j, &ticket.id())) == Ok(true)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Reason {
    /// The ticket block is not on this member's chain.
    NotCanonical = 0,
    /// The block that carries `etx_seen` is not confirmed for this member.
    NotConfirmed = 1,
    /// No bitfield for the ticket block, or one that this member's view of
    /// the committee votes does not allow.
    BadSeen = 2,
    /// Two signed blocks for the ticket block's slot. Final: the member
    /// has erased the lane.
    Equivocation = 3,
}

/// A member's signed "no key now" for one ticket block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub member: u32,
    pub block: Hash,
    pub reason: Reason,
    pub signature: Vec<u8>,
}

const REFUSAL: &[u8] = b"ef/refusal";

impl Refusal {
    fn digest(member: u32, block: &Hash, reason: Reason) -> Hash {
        sha3_256(&[REFUSAL, &member.to_le_bytes(), block, &[reason as u8]])
    }
    pub fn verify(&self, key: &VerifyKey) -> bool {
        key.verify(
            REFUSAL,
            &Self::digest(self.member, &self.block, self.reason),
            &self.signature,
        )
    }
}

/// What a member sees when it decides about one ticket block.
pub struct View<'a> {
    pub chain: &'a Chain,
    /// The head of the chain this member follows.
    pub head: Hash,
    /// The blocks it holds as confirmed. Which rule put them there (a fast
    /// confirmation rule, finality) is the caller's model.
    pub confirmed: &'a BTreeSet<Hash>,
    pub ptc_size: usize,
    /// The timeliness votes for the ticket block that reached this member.
    pub votes: &'a [Vec<bool>],
}

#[derive(Debug)]
pub enum Action {
    /// The ticket block has no child on this member's chain yet.
    Wait,
    /// The cover of the seen tickets. The lane is erased.
    Release(TicketRelease),
    /// Nothing to release: no ticket was seen, or the payload was rejected
    /// and the tickets are void. The lane is erased.
    Empty,
    Refuse(Refusal),
}

/// One member of the release committee.
pub struct Member {
    pub id: u32,
    master: Master,
    epoch: Epoch,
    signer: SigningKey,
    pub verify: VerifyKey,
    headers: BTreeMap<u64, Vec<SignedHeader>>,
    /// Refuse, for good, a slot for which this member holds two signed
    /// blocks. Without it the block that wins releases the keys that the
    /// tickets of the block that lost were sealed to.
    pub refuse_twins: bool,
}

impl Member {
    /// A fresh member with ticketed lanes for `slots`. No other member
    /// takes part: this is the whole setup.
    pub fn new(id: u32, slots: std::ops::Range<u64>, bits: u8) -> Result<Self, Error> {
        let master = Master::generate()?;
        let lanes: Vec<(Tag, u8)> = slots.map(|s| (lane(s), bits)).collect();
        let epoch = master.commit_ticketed(id, &[], &lanes)?;
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).map_err(|_| Error::Random)?;
        let (verify, signer) = sig::keygen(&seed);
        Ok(Self {
            id,
            master,
            epoch,
            signer,
            verify,
            headers: BTreeMap::new(),
            refuse_twins: true,
        })
    }

    pub fn commitment(&self) -> Commitment {
        self.epoch.commitment()
    }

    /// The member's key for one ticket, with its paths. Public data: any
    /// holder of the member's table can serve it.
    pub fn key(&self, slot: u64, index: u32) -> Result<PublishedTicketKey, Error> {
        let tag = lane(slot);
        let bits = self.epoch.ticket_bits(tag).ok_or(Error::WrongSlot)?;
        self.epoch.publish_ticket(Ticket::new(tag, bits, index)?)
    }

    /// Record a proposer's signed block header.
    pub fn observe(&mut self, header: &SignedHeader, proposer: &VerifyKey) {
        if !header.verify(proposer) {
            return;
        }
        let seen = self.headers.entry(header.slot).or_default();
        if seen.iter().all(|h| h.root != header.root) {
            seen.push(header.clone());
        }
    }

    /// The proposer's equivocation in `slot`, if this member holds it.
    pub fn equivocation(&self, slot: u64) -> Option<ProposerEquivocation> {
        match self.headers.get(&slot).map(Vec::as_slice) {
            Some([a, b, ..]) => Some(ProposerEquivocation(a.clone(), b.clone())),
            _ => None,
        }
    }

    fn refuse(&self, block: Hash, reason: Reason) -> Action {
        Action::Refuse(Refusal {
            member: self.id,
            block,
            reason,
            signature: self
                .signer
                .sign(REFUSAL, &Refusal::digest(self.id, &block, reason)),
        })
    }

    /// The release rule for the tickets of `block`. A member releases only
    /// if the block is on its chain, the block's child is confirmed, the
    /// child's bitfield is one its own view of the votes allows, and it
    /// holds no second block for the slot.
    pub fn act(&mut self, view: &View, block: Hash) -> Result<Action, Error> {
        let Some(b) = view.chain.get(&block) else {
            return Ok(Action::Wait);
        };
        let tag = lane(b.slot);
        if !view.chain.contains(view.head, block) {
            return Ok(self.refuse(block, Reason::NotCanonical));
        }
        if view.chain.rejected.contains(&block) {
            self.master.puncture_lane(tag);
            return Ok(Action::Empty);
        }
        let Some(child) = view.chain.child_on(view.head, block) else {
            return Ok(Action::Wait);
        };
        if !view.confirmed.contains(&child) {
            return Ok(self.refuse(block, Reason::NotConfirmed));
        }
        let seen = match &view.chain.get(&child).expect("child exists").seen {
            Some(s) if s.block == block => s,
            _ => return Ok(self.refuse(block, Reason::BadSeen)),
        };
        let allowed = bounds(view.ptc_size, b.tickets.len(), view.votes);
        if !seen_valid(&seen.bits, &allowed) {
            return Ok(self.refuse(block, Reason::BadSeen));
        }
        if self.refuse_twins && self.equivocation(b.slot).is_some() {
            self.master.puncture_lane(tag);
            return Ok(self.refuse(block, Reason::Equivocation));
        }
        Ok(
            match self
                .master
                .resolve_tickets(&self.epoch, tag, &seen.included())?
            {
                Some(r) => Action::Release(r),
                None => Action::Empty,
            },
        )
    }

    /// Erase the lane of every slot up to the finalized block's that has no
    /// block on the finalized chain. Whatever was sealed to a block that
    /// lost such a slot can then be opened by nothing this member holds.
    pub fn finalize(&mut self, chain: &Chain, finalized: Hash) {
        let Some(last) = chain.get(&finalized).map(|b| b.slot) else {
            return;
        };
        for slot in 1..=last {
            if chain.at_slot(finalized, slot).is_none() {
                self.master.puncture_lane(lane(slot));
            }
        }
    }

    /// The circuit breaker voided the pending tickets of `slot`.
    pub fn void(&mut self, slot: u64) {
        self.master.puncture_lane(lane(slot));
    }

    /// What a corrupt member can publish while it still holds a lane: the
    /// cover of any ticket set. An honest member never calls this.
    pub fn leak(&self, slot: u64, tickets: &[u32]) -> Result<TicketRelease, Error> {
        self.master.ticket_release(&self.epoch, lane(slot), tickets)
    }

    /// The decapsulation seed of one ticket, for the member's own use in
    /// `shares`. It never leaves the member.
    pub(crate) fn seed(
        &self,
        slot: u64,
        index: u32,
    ) -> Result<zeroize::Zeroizing<[u8; 64]>, Error> {
        self.leak(slot, &[index])?
            .seed(index)
            .ok_or(Error::NotIncluded)
    }

    /// The `shares` release for one seen ticket: decapsulate this member's
    /// wrap of the encrypted transaction on record and sign the pad. The
    /// label is the member's own, from the chain it follows. Call
    /// [Member::void] for the slot once every seen ticket is answered.
    pub fn pad(
        &self,
        slot: u64,
        index: u32,
        position: usize,
        label: Hash,
        ciphertext: &[u8],
    ) -> Result<crate::shares::PadRelease, crate::shares::Error> {
        let seed = self
            .seed(slot, index)
            .map_err(|_| crate::shares::Error::Key)?;
        let pad = crate::shares::partial(&seed, position, &label, ciphertext)?;
        Ok(crate::shares::PadRelease::sign(
            self.id,
            position,
            label,
            *pad,
            &self.signer,
        ))
    }

    /// What a corrupt member can sign: any pad under its own name.
    pub fn sign_pad(
        &self,
        position: usize,
        label: Hash,
        pad: [u8; 32],
    ) -> crate::shares::PadRelease {
        crate::shares::PadRelease::sign(self.id, position, label, pad, &self.signer)
    }

    /// What a thief finds: a copy of the member's whole secret state.
    pub fn stolen(&self) -> Master {
        Master::import(&self.master.export()).expect("own export")
    }

    /// The same member's public schedule, for use with a stolen master.
    pub fn schedule(&self) -> &Epoch {
        &self.epoch
    }
}

/// The committee as the chain knows it: a record and a signing key per
/// member, the ticket space, and the threshold. Senders pick neither.
pub struct Committee {
    pub bits: u8,
    pub t: usize,
    pub records: Vec<(Commitment, VerifyKey)>,
}

impl Committee {
    pub fn of(members: &[Member], bits: u8, t: usize) -> Self {
        Self {
            bits,
            t,
            records: members
                .iter()
                .map(|m| (m.commitment(), m.verify.clone()))
                .collect(),
        }
    }

    pub fn size(&self) -> usize {
        self.records.len()
    }

    /// The policy "t of the committee" for one ticket. `keys` holds one
    /// fetched key per member, in committee order; each is checked against
    /// its member's record.
    pub fn access(
        &self,
        slot: u64,
        index: u32,
        keys: &[PublishedTicketKey],
    ) -> Result<Access, Error> {
        if keys.len() != self.records.len() {
            return Err(Error::InvalidAccess);
        }
        let pairs: Vec<_> = self
            .records
            .iter()
            .zip(keys)
            .map(|((c, _), k)| (*c, k.clone()))
            .collect();
        Access::ticket_threshold(Ticket::new(lane(slot), self.bits, index)?, self.t, &pairs)
    }

    /// The members whose release is exactly the cover of the bitfield.
    /// Hashing only.
    pub fn releasers(&self, slot: u64, seen: &Seen, releases: &[TicketRelease]) -> BTreeSet<u32> {
        let included = seen.included();
        releases
            .iter()
            .filter(|r| {
                self.records.iter().any(|(c, _)| {
                    c.member == r.member
                        && r.verify_exact(c, lane(slot), self.bits, &included).is_ok()
                })
            })
            .map(|r| r.member)
            .collect()
    }

    /// Whether enough members refused that the key may be taken as not
    /// released: more than the committee can lose and still open.
    pub fn refused(&self, block: &Hash, refusals: &[Refusal]) -> bool {
        let signers: BTreeSet<u32> = refusals
            .iter()
            .filter(|r| {
                r.block == *block
                    && self
                        .records
                        .iter()
                        .any(|(c, k)| c.member == r.member && r.verify(k))
            })
            .map(|r| r.member)
            .collect();
        signers.len() > self.size() - self.t
    }

    /// The key part of B[n+2] for the tickets of `block`: what its proposer
    /// computes and what every validator recomputes. It needs t releases
    /// that are the cover of the bitfield, every seen ticket's encrypted
    /// transaction, and every member's key for those tickets.
    pub fn key_part(
        &self,
        chain: &Chain,
        block: Hash,
        seen: &Seen,
        etxs: &BTreeMap<u32, Cell>,
        keys: &dyn Fn(u32) -> Result<Vec<PublishedTicketKey>, Error>,
        releases: &[TicketRelease],
    ) -> Result<KeyPart, Error> {
        let b = chain.get(&block).ok_or(Error::WrongLane)?;
        let good = self.releasers(b.slot, seen, releases);
        if good.len() < self.t {
            return Err(Error::InsufficientReleases);
        }
        let admitted: Vec<&TicketRelease> = releases
            .iter()
            .filter(|r| good.contains(&r.member))
            .collect();
        let mut transactions = Vec::new();
        for j in seen.included() {
            let ticket = b.tickets.get(j as usize).ok_or(Error::WrongSlot)?;
            let etx = etxs.get(&j).filter(|c| admits(chain, self.bits, block, c));
            let tx = etx.and_then(|etx| {
                let access = self.access(b.slot, j, &keys(j).ok()?).ok()?;
                access
                    .decrypt(
                        &context(&block, j, &ticket.id()),
                        &etx.ciphertext,
                        &admitted,
                    )
                    .ok()
            });
            transactions.push((j, tx));
        }
        Ok(KeyPart::Opened {
            block,
            transactions,
        })
    }
}
