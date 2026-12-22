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
//!
//! A member's lanes are of one of two kinds, fixed when it commits. The
//! lanes of [Member::new] are released: their leaves commit the tickets'
//! seeds, and nothing decapsulates with a ticket's key before its seed is
//! public. The lanes of [Member::sealed] are of `pqtr-sched`'s sealed kind,
//! for `shares` and `private`: the member decapsulates what senders chose
//! with a ticket's key, no seed is ever released, and the leaf commits the
//! keys alone. A key that answers decapsulations must not have a hash of
//! its seed in public: half of an ML-KEM seed is the rejection value that
//! decapsulation uses on a malformed ciphertext.
use crate::chain::{
    Block, Bound, Chain, KeyPart, ProposerEquivocation, Seen, SignedHeader, bounds, context,
    seen_valid,
};
use pqtr_core::{
    Hash, sha3_256,
    sig::{self, SigningKey, VerifyKey},
};
use pqtr_sched::{
    Access, Ack, Admission, Cell, Commitment, Decision, Epoch, Error, Evidence, Funding, Grant,
    Kind, Master, PublishedTicketKey, Receipt, Reservation, Resolution, Resolver, Slot, Tag,
    Ticket, TicketRelease, sealed_under,
};
use std::collections::{BTreeMap, BTreeSet};

pub const CHAIN_ID: u64 = 1;
pub const EPOCH: u64 = 0;

/// The lane of the tickets of the block of `slot`, for a member that
/// releases seeds.
pub fn lane(slot: u64) -> Tag {
    Tag::round(Slot {
        chain_id: CHAIN_ID,
        epoch: EPOCH,
        round: slot,
        outcome: 0,
    })
}

/// The lane of the tickets of the block of `slot`, for a member that
/// decapsulates with its ticket keys and never releases a seed.
pub fn sealed_lane(slot: u64) -> Tag {
    Tag::new(Kind::Sealed, lane(slot).slot)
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
/// votes "seen". The block's ticket list says who holds each ticket; the
/// cell must be that holder's (its one-time key signed this ciphertext,
/// and the ciphertext names this ticket), and the ciphertext must be sealed
/// under the context of this block. A cell does not name a block by itself:
/// the context does, and without that check a cell made for one block of a
/// slot would count for another block of the slot with the same ticket at
/// the same index.
pub fn admits(chain: &Chain, bits: u8, block: Hash, cell: &Cell) -> bool {
    let Some(b) = chain.get(&block) else {
        return false;
    };
    let j = cell.reservation.ticket.index;
    let Some(ticket) = b.tickets.get(j as usize) else {
        return false;
    };
    reservation(b.slot, bits, j, ticket.holder) == Ok(cell.reservation)
        && cell.verify().is_ok()
        && sealed_under(&cell.ciphertext, &context(&block, j, &ticket.id())) == Ok(true)
}

/// The lane's evidence in `pqtr-sched`'s terms. The member has checked its
/// own chain before it submits (the conditions of [Member::judge]); the
/// outcome of a slot's lane is always "the block's tickets".
struct Judged;

impl Evidence for Judged {
    fn kind(&self) -> Kind {
        Kind::OwnChain
    }
    fn outcome(&self, _: &[u8], _: Tag, _: &[u8]) -> Option<u32> {
        Some(0)
    }
}

/// The ticket's fee was charged when the block listed the ticket.
struct Charged;

impl Funding for Charged {
    fn charge(&mut self, _: &Reservation, _: &Hash) -> Result<(), Error> {
        Ok(())
    }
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
    /// A seen ticket whose encrypted transaction this member does not
    /// hold, or holds only in a form that is not valid for the block.
    NoCell = 4,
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
    /// The encrypted transactions for the ticket block that reached this
    /// member, by ticket index. `private` does not read them.
    pub cells: &'a BTreeMap<u32, Cell>,
}

/// What a member's own view says about the tickets of one block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The ticket block is unknown, or has no child on this member's chain.
    Wait,
    Refuse(Reason),
    /// The payload was rejected: the tickets are void.
    Void,
    /// The lane resolves to the tickets that `seen` selects.
    Resolve {
        slot: u64,
        child: u64,
        seen: Seen,
    },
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
    /// The kind of this member's lanes: released, or sealed.
    kind: Kind,
    /// The end (exclusive) of the slots this member committed lanes for; 0 if it committed none.
    end: u64,
    /// Refuse, for good, a slot for which this member holds two signed
    /// blocks. Without it the block that wins releases the keys that the
    /// tickets of the block that lost were sealed to.
    pub refuse_twins: bool,
}

impl Member {
    /// A fresh member with ticketed lanes for `slots`, whose seeds it
    /// releases ([Member::act]). No other member takes part: this is the
    /// whole setup.
    pub fn new(id: u32, slots: std::ops::Range<u64>, bits: u8) -> Result<Self, Error> {
        Self::of_kind(Kind::OwnChain, id, slots, bits)
    }

    /// A fresh member with sealed lanes for `slots`: it decapsulates with
    /// its ticket keys ([Member::pad], `private`) and never releases a
    /// seed. Its leaves hold no function of a seed.
    pub fn sealed(id: u32, slots: std::ops::Range<u64>, bits: u8) -> Result<Self, Error> {
        Self::of_kind(Kind::Sealed, id, slots, bits)
    }

    fn of_kind(kind: Kind, id: u32, slots: std::ops::Range<u64>, bits: u8) -> Result<Self, Error> {
        let master = Master::generate()?;
        let end = if slots.is_empty() { 0 } else { slots.end };
        let lanes: Vec<(Tag, u8)> = slots
            .map(|s| (Tag::new(kind, lane(s).slot), bits))
            .collect();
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
            kind,
            end,
            refuse_twins: true,
        })
    }

    pub fn commitment(&self) -> Commitment {
        self.epoch.commitment()
    }

    /// This member's lane for the tickets of the block of `slot`.
    pub fn tag(&self, slot: u64) -> Tag {
        Tag::new(self.kind, lane(slot).slot)
    }

    /// Whether this member's lanes are sealed ([Member::sealed]).
    pub fn is_sealed(&self) -> bool {
        self.kind == Kind::Sealed
    }

    /// The member's key for one ticket, with its paths. Public data: any
    /// holder of the member's table can serve it.
    pub fn key(&self, slot: u64, index: u32) -> Result<PublishedTicketKey, Error> {
        let tag = self.tag(slot);
        let bits = self.epoch.ticket_bits(tag).ok_or(Error::WrongSlot)?;
        self.epoch.publish_ticket(Ticket::new(tag, bits, index)?)
    }

    /// Record a proposer's signed block header. Two headers with different roots are the
    /// whole of an equivocation: a third for the same slot adds nothing and is not kept.
    pub fn observe(&mut self, header: &SignedHeader, proposer: &VerifyKey) {
        if !header.verify(proposer) {
            return;
        }
        let seen = self.headers.entry(header.slot).or_default();
        if seen.len() < 2 && seen.iter().all(|h| h.root != header.root) {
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

    /// This member's signed "no key now" for one ticket block.
    pub fn refusal(&self, block: Hash, reason: Reason) -> Refusal {
        Refusal {
            member: self.id,
            block,
            reason,
            signature: self.sign(REFUSAL, &Refusal::digest(self.id, &block, reason)),
        }
    }

    pub(crate) fn sign(&self, ctx: &[u8], digest: &Hash) -> Vec<u8> {
        self.signer.sign(ctx, digest)
    }

    /// The release predicate for the tickets of `block`, from this member's
    /// own view: the block is on its chain, the block's child is confirmed,
    /// and the child's bitfield is one its view of the votes allows.
    pub fn judge(&self, view: &View, block: Hash) -> Verdict {
        self.judge_with(view, block, &|_| {})
    }

    /// [Member::judge] with a further limit on what the votes allow for
    /// each ticket.
    pub fn judge_with(&self, view: &View, block: Hash, limit: &dyn Fn(&mut [Bound])) -> Verdict {
        let Some(b) = view.chain.get(&block) else {
            return Verdict::Wait;
        };
        if !view.chain.contains(view.head, block) {
            return Verdict::Refuse(Reason::NotCanonical);
        }
        if view.chain.rejected.contains(&block) {
            return Verdict::Void;
        }
        let Some(child) = view.chain.child_on(view.head, block) else {
            return Verdict::Wait;
        };
        if !view.confirmed.contains(&child) {
            return Verdict::Refuse(Reason::NotConfirmed);
        }
        let c = view.chain.get(&child).expect("child exists");
        let seen = match &c.seen {
            Some(s) if s.block == block => s,
            _ => return Verdict::Refuse(Reason::BadSeen),
        };
        let mut allowed = bounds(view.ptc_size, b.tickets.len(), view.votes);
        limit(&mut allowed);
        if !seen_valid(&seen.bits, &allowed) {
            return Verdict::Refuse(Reason::BadSeen);
        }
        Verdict::Resolve {
            slot: b.slot,
            child: c.slot,
            seen: seen.clone(),
        }
    }

    /// The lane of the block's slot as this member's chain fixes it, in
    /// `pqtr-sched`'s terms. The post has no acknowledgment quorum: the
    /// block's ticket list assigns the tickets and charges them. So the
    /// lane's one acknowledger is the member itself, signing what its own
    /// chain lists. The cells of the seen tickets are admitted at the
    /// child's height, and the child is committed locally. The decision's
    /// ticket list is then the bitfield. None if a seen ticket has no cell
    /// that is valid for this block.
    fn decide(
        &self,
        view: &View,
        block: Hash,
        b: &Block,
        child: u64,
        seen: &Seen,
    ) -> Result<Option<Decision>, Error> {
        let bits = self
            .epoch
            .ticket_bits(lane(b.slot))
            .ok_or(Error::WrongSlot)?;
        let mut resolver = Resolver::new(CHAIN_ID, EPOCH);
        resolver.found_ticketed(
            b.slot,
            Resolution {
                kind: Kind::OwnChain,
                outcomes: 2,
                deadline: u64::MAX,
                verifier: vec![],
            },
            bits,
            Admission::new(vec![self.verify.clone()], 1, b.slot + 1)?,
        )?;
        let mut grants = Vec::with_capacity(b.tickets.len());
        for (j, t) in (0u32..).zip(&b.tickets) {
            let reservation = reservation(b.slot, bits, j, t.holder)?;
            let funding = t.id();
            resolver.request(b.slot, &reservation, &funding, &mut Charged)?;
            grants.push(Grant {
                reservation,
                funding,
            });
        }
        if !grants.is_empty() {
            let ack = Ack::sign(0, &self.signer, &grants, b.slot)?;
            resolver.acknowledge(b.slot, &Receipt::new(grants, b.slot, vec![ack]))?;
        }
        for j in seen.included() {
            let Some(cell) = view
                .cells
                .get(&j)
                .filter(|c| admits(view.chain, bits, block, c))
            else {
                return Ok(None);
            };
            resolver.admit_cell(child, cell)?;
        }
        resolver.submit(Kind::OwnChain, b.slot, child, &[], &Judged)?;
        resolver.commit(child)?;
        resolver.decision(Kind::OwnChain, b.slot).map(Some)
    }

    /// The release rule for the tickets of `block`. A member releases only
    /// if [Member::judge] resolves the lane, it holds no second block for
    /// the slot, and it holds a valid cell for every seen ticket. A member
    /// of sealed lanes has no release: for it a resolved lane is an error.
    pub fn act(&mut self, view: &View, block: Hash) -> Result<Action, Error> {
        let (slot, child, seen) = match self.judge(view, block) {
            Verdict::Wait => return Ok(Action::Wait),
            Verdict::Refuse(reason) => return Ok(Action::Refuse(self.refusal(block, reason))),
            Verdict::Void => {
                let slot = view.chain.get(&block).expect("judged").slot;
                self.master.puncture_lane(self.tag(slot));
                return Ok(Action::Empty);
            }
            Verdict::Resolve { slot, child, seen } => (slot, child, seen),
        };
        if self.refuse_twins && self.equivocation(slot).is_some() {
            self.master.puncture_lane(self.tag(slot));
            return Ok(Action::Refuse(self.refusal(block, Reason::Equivocation)));
        }
        let b = view.chain.get(&block).expect("judged");
        let Some(decision) = self.decide(view, block, b, child, &seen)? else {
            return Ok(Action::Refuse(self.refusal(block, Reason::NoCell)));
        };
        Ok(match self.master.resolve_tickets(&self.epoch, &decision)? {
            Some(r) => Action::Release(r),
            None => Action::Empty,
        })
    }

    /// Erase the lane of every slot up to the finalized block's that has no
    /// block on the finalized chain. Whatever was sealed to a block that
    /// lost such a slot can then be opened by nothing this member holds.
    ///
    /// The walk stops at the last slot this member committed a lane for,
    /// so its length is set by the member's own schedule and not by the
    /// slot number of a block someone else made. A lane past that slot never
    /// had a key published, so nothing was sealed to it and it is left alone.
    pub fn finalize(&mut self, chain: &Chain, finalized: Hash) {
        let Some(last) = chain.get(&finalized).map(|b| b.slot) else {
            return;
        };
        for slot in 1..=last.min(self.end.saturating_sub(1)) {
            if chain.at_slot(finalized, slot).is_none() {
                self.master.puncture_lane(self.tag(slot));
            }
        }
    }

    /// The circuit breaker voided the pending tickets of `slot`.
    pub fn void(&mut self, slot: u64) {
        self.master.puncture_lane(self.tag(slot));
    }

    /// Whether this member's master still derives the keys of `slot`.
    pub fn holds(&self, slot: u64) -> bool {
        self.master.covers(self.tag(slot))
    }

    /// What a corrupt member can publish while it still holds a released
    /// lane: the cover of any ticket set. An honest member never calls
    /// this. A sealed lane has no release to publish.
    pub fn leak(&self, slot: u64, tickets: &[u32]) -> Result<TicketRelease, Error> {
        self.master
            .ticket_release(&self.epoch, self.tag(slot), tickets)
    }

    /// The decapsulation seed of one ticket of a sealed lane, for the
    /// member's own use in `shares` and `private`. It never leaves the
    /// member. A member of released lanes has none: a key whose seed will
    /// be public, and whose leaf commits that seed, answers no
    /// decapsulation.
    pub(crate) fn seed(
        &self,
        slot: u64,
        index: u32,
    ) -> Result<zeroize::Zeroizing<[u8; 64]>, Error> {
        let tag = self.tag(slot);
        let bits = self.epoch.ticket_bits(tag).ok_or(Error::WrongSlot)?;
        self.master
            .sealed_seed(&self.epoch, Ticket::new(tag, bits, index)?)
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

#[cfg(test)]
mod tests {
    use super::*;

    /// A proposer that signs many blocks for one slot does not grow a member's state: the
    /// member keeps the two headers that convict it.
    #[test]
    fn a_member_keeps_two_headers_of_a_slot_and_no_more() {
        let (proposer, key) = sig::keygen(&[3; 32]);
        let mut member = Member::new(0, 10..11, 1).unwrap();
        for parent in 0..5u8 {
            let block = Block {
                slot: 10,
                parent: [parent; 32],
                proposer: 9,
                tickets: vec![],
                seen: None,
                key: KeyPart::None,
            };
            let header = SignedHeader::sign(&block, &key);
            member.observe(&header, &proposer);
            member.observe(&header, &proposer);
            assert_eq!(member.headers[&10].len(), usize::from(parent).min(1) + 1);
        }
        assert!(member.equivocation(10).unwrap().verify(&proposer));
        assert!(member.equivocation(11).is_none());
    }

    /// A finalized block far past a member's last committed slot costs the member what
    /// finalizing at that last slot costs: the same lanes are erased and the master is no larger.
    #[test]
    fn finalizing_far_past_the_committed_slots_stops_at_the_last_of_them() {
        let block = |slot, parent| Block {
            slot,
            parent,
            proposer: 9,
            tickets: vec![],
            seen: None,
            key: KeyPart::None,
        };
        let mut chain = Chain::new();
        let b11 = chain.add(block(11, chain.genesis)).unwrap();
        let far = chain.add(block(1 << 40, b11)).unwrap();
        let mut near_member = Member::new(0, 10..12, 1).unwrap();
        let mut far_member = Member::new(1, 10..12, 1).unwrap();
        near_member.finalize(&chain, b11);
        far_member.finalize(&chain, far);
        for m in [&near_member, &far_member] {
            // Slot 10 has no block on the finalized chain; slot 11 has one.
            assert_eq!(m.leak(10, &[0]).err(), Some(Error::Punctured));
            assert!(m.leak(11, &[0]).is_ok());
        }
        assert_eq!(far_member.stolen().nodes(), near_member.stolen().nodes());
        // No member exists without a committed slot.
        assert!(Member::new(2, 5..5, 1).is_err());
    }
}
