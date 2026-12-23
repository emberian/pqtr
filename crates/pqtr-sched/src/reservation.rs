//! Ticket reservation and admission: who may put a ciphertext into a block
//! under a ticket.
//!
//! A ticket's keys are released when the finalized block lists the ticket.
//! If anyone could get a ticket listed, they could open an order that was
//! sealed to it and left out. So a ticket is assigned, before the block, to
//! one holder, and it is listed only with a ciphertext that names the
//! ticket and is signed by the holder's admission key. The admission rule
//! is the one stated for early admission: a reservation counts if it is
//! funded, and holds a receipt from an acknowledgment quorum dated before
//! the freeze.
//!
//! - **Quorum.** A lane's founding record names m acknowledgers and a
//!   threshold t with 2t > m. An honest acknowledger acknowledges each
//!   ticket for one holder only. Two receipts that give one ticket to two
//!   holders therefore share at least one acknowledger, and that
//!   acknowledger signed both ([DoubleAssignment]).
//! - **Freeze.** No acknowledgment dated at or after the lane's freeze
//!   height counts, and the chain records no reservation at or after it.
//!   The set of tickets that can enter the block is fixed by then.
//! - **Funding.** A reservation enters the chain as a request, and the
//!   chain charges it through [Funding] before it holds the ticket.
//!   Acknowledgers acknowledge only what the chain holds, and the receipt
//!   binds the funding reference that was charged. So everything that
//!   holds a ticket has paid, and exhausting a lane costs 2^bits charges.
//!
//! The order is request, then receipt, then cell: a ticket is held from
//! its funded request on, and admits a cell once a quorum receipt for that
//! holder and that funding is on record.
//!
//! One receipt covers a whole block of requests: each acknowledger signs
//! once, over the Merkle root of the block's [Grant]s. A block of R
//! reservations costs one quorum of signatures instead of R. [Excerpt] cuts
//! out one grant with its path, for a holder to show and for evidence.
//!
//! The holder is a 32-byte commitment to a one-time hash-based admission
//! key ([crate::OneTimeKey]), not an account.
//! For sender anonymity the key must be unlinkable to its buyer and the
//! reservation must travel as anonymously as the ciphertext it admits;
//! neither is this module's doing.
//!
//! The chain's side of the rule lives in [crate::Resolver]: a ticketed
//! lane's book records reservations and admits cells, and the lane's
//! decision carries the finalized ticket list.
use crate::Error;
use crate::envelope::sealed_to;
use crate::ots::{OneTimeKey, OneTimeSignature};
use crate::policy::RosterName;
use crate::tickets::Ticket;
use pqtr_core::{
    Hash,
    merkle::{self, Path, Tree},
    sha3_256,
    sig::{SIG_LEN, SigningKey, VerifyKey},
    take,
};
use std::collections::BTreeMap;

const ACK: &[u8] = b"pqtr/v2/ticket-acks";
const GRANT: &[u8] = b"pqtr/v2/ticket-grant";
const CELL: &[u8] = b"pqtr/v2/ticket-cell";

/// One ticket assigned to one holder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reservation {
    pub ticket: Ticket,
    pub holder: Hash,
}

impl Reservation {
    pub const LEN: usize = Ticket::LEN + 32;

    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut out = [0; Self::LEN];
        out[..Ticket::LEN].copy_from_slice(&self.ticket.encode());
        out[Ticket::LEN..].copy_from_slice(&self.holder);
        out
    }

    fn read(b: &mut &[u8]) -> Option<Self> {
        let ticket = Ticket::read(b)?;
        let holder = take(b)?;
        Some(Self { ticket, holder })
    }

    pub fn decode(mut data: &[u8]) -> Result<Self, Error> {
        Self::read(&mut data)
            .filter(|_| data.is_empty())
            .ok_or(Error::InvalidEncoding)
    }
}

/// Who acknowledges reservations for a ticketed lane, how many must, and
/// from which height on nothing more is acknowledged. Fixed at founding.
#[derive(Clone)]
pub struct Admission {
    acknowledgers: Vec<VerifyKey>,
    threshold: usize,
    freeze: u64,
}

impl Admission {
    /// `threshold` of the `acknowledgers`, with 2·threshold > m so that any
    /// two quorums intersect.
    pub fn new(
        acknowledgers: Vec<VerifyKey>,
        threshold: usize,
        freeze: u64,
    ) -> Result<Self, Error> {
        let m = acknowledgers.len();
        if m > usize::from(u16::MAX) || threshold > m || 2 * threshold <= m {
            return Err(Error::InvalidAccess);
        }
        Ok(Self {
            acknowledgers,
            threshold,
            freeze,
        })
    }

    pub fn threshold(&self) -> usize {
        self.threshold
    }
    pub fn freeze(&self) -> u64 {
        self.freeze
    }
    pub fn acknowledgers(&self) -> usize {
        self.acknowledgers.len()
    }

    /// threshold:u16 || freeze:u64 || m:u16 || the m keys.
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = (self.threshold as u16).to_le_bytes().to_vec();
        out.extend(self.freeze.to_le_bytes());
        out.extend((self.acknowledgers.len() as u16).to_le_bytes());
        for k in &self.acknowledgers {
            out.extend(k.bytes());
        }
        out
    }
}

/// The chain's charge for a reservation. The sender names a `reference`
/// (a payment or a deposit) and the receipt binds it; the chain implements
/// this trait and refuses any reference it cannot charge, one already
/// spent included. Nothing is refunded here: a reservation whose cell never
/// comes has still paid.
pub trait Funding {
    fn charge(&mut self, reservation: &Reservation, reference: &Hash) -> Result<(), Error>;
}

/// One acknowledger's signature on a block of funded reservations at a height.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ack {
    pub signer: u16,
    pub signature: Vec<u8>,
}

/// A reservation with the funding reference that the chain charged for it:
/// one entry of a receipt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Grant {
    pub reservation: Reservation,
    pub funding: Hash,
}

impl Grant {
    pub const LEN: usize = Reservation::LEN + 32;

    /// reservation || funding.
    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut out = [0; Self::LEN];
        out[..Reservation::LEN].copy_from_slice(&self.reservation.encode());
        out[Reservation::LEN..].copy_from_slice(&self.funding);
        out
    }

    fn read(b: &mut &[u8]) -> Option<Self> {
        Some(Self {
            reservation: Reservation::read(b)?,
            funding: take(b)?,
        })
    }

    fn leaf(&self) -> Hash {
        merkle::leaf(&sha3_256(&[GRANT, &self.encode()]))
    }
}

/// What an acknowledger signs: the root and number of the grants, and the
/// height.
fn ack_digest(root: &Hash, count: u32, height: u64) -> Hash {
    sha3_256(&[ACK, root, &count.to_le_bytes(), &height.to_le_bytes()])
}

fn tree(grants: &[Grant]) -> Option<Tree> {
    Tree::new(grants.iter().map(Grant::leaf).collect())
}

fn grants_digest(grants: &[Grant], height: u64) -> Result<Hash, Error> {
    let root = tree(grants).ok_or(Error::InvalidAccess)?.root();
    Ok(ack_digest(&root, grants.len() as u32, height))
}

impl Ack {
    /// Sign without any of an honest acknowledger's checks: what a
    /// dishonest one can do. Honest code goes through [Acknowledger].
    /// `grants` must not be empty.
    pub fn sign(
        signer: u16,
        key: &SigningKey,
        grants: &[Grant],
        height: u64,
    ) -> Result<Self, Error> {
        Ok(Self {
            signer,
            signature: key.sign(ACK, &grants_digest(grants, height)?),
        })
    }
}

/// An acknowledger that follows the rule: each ticket for one holder, and
/// nothing at or after the freeze.
pub struct Acknowledger {
    index: u16,
    key: SigningKey,
    given: BTreeMap<Ticket, Hash>,
}

impl Acknowledger {
    pub fn new(index: u16, key: SigningKey) -> Self {
        Self {
            index,
            key,
            given: BTreeMap::new(),
        }
    }

    /// Acknowledge all the grants of one block with one signature, or none
    /// of them: a refused list leaves no trace. The list is what the chain
    /// charged and holds, in the chain's order, so honest acknowledgers sign
    /// the same root.
    pub fn ack(&mut self, policy: &Admission, grants: &[Grant], height: u64) -> Result<Ack, Error> {
        if height >= policy.freeze {
            return Err(Error::Frozen);
        }
        let mut given = BTreeMap::new();
        for r in grants.iter().map(|g| g.reservation) {
            if !r.ticket.valid() {
                return Err(Error::InvalidAccess);
            }
            let before = self.given.get(&r.ticket).or(given.get(&r.ticket));
            if before.is_some_and(|h| *h != r.holder) {
                return Err(Error::TicketTaken);
            }
            given.insert(r.ticket, r.holder);
        }
        let ack = Ack::sign(self.index, &self.key, grants, height)?;
        self.given.append(&mut given);
        Ok(ack)
    }
}

/// count:u16 || per ack (signer:u16 || signature).
fn encode_acks(out: &mut Vec<u8>, acks: &[Ack]) {
    out.extend((acks.len() as u16).to_le_bytes());
    for a in acks {
        out.extend(a.signer.to_le_bytes());
        out.extend(&a.signature);
    }
}

fn read_acks(b: &mut &[u8]) -> Option<Vec<Ack>> {
    let count = u16::from_le_bytes(take(b)?);
    (0..count)
        .map(|_| {
            let signer = u16::from_le_bytes(take(b)?);
            let signature = take::<SIG_LEN>(b)?.to_vec();
            Some(Ack { signer, signature })
        })
        .collect()
}

/// At least `threshold` signatures on `digest` by distinct acknowledgers,
/// listed in ascending order, all valid.
fn verify_acks(policy: &Admission, digest: &Hash, acks: &[Ack]) -> Result<(), Error> {
    let ascending = acks.windows(2).all(|p| p[0].signer < p[1].signer);
    if !ascending || acks.len() < policy.threshold {
        return Err(Error::BadSignature);
    }
    let valid = acks.iter().all(|a| {
        policy
            .acknowledgers
            .get(usize::from(a.signer))
            .is_some_and(|k| k.verify(ACK, digest, &a.signature))
    });
    if valid {
        Ok(())
    } else {
        Err(Error::BadSignature)
    }
}

/// The funded reservations of one block, acknowledged by a quorum before the
/// freeze with one signature each: what the chain records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receipt {
    pub grants: Vec<Grant>,
    /// The height at which the acknowledgers signed.
    pub height: u64,
    /// Ascending by signer.
    pub acks: Vec<Ack>,
}

impl Receipt {
    /// Collect acknowledgments into a receipt, in signer order.
    pub fn new(grants: Vec<Grant>, height: u64, mut acks: Vec<Ack>) -> Self {
        acks.sort_by_key(|a| a.signer);
        Self {
            grants,
            height,
            acks,
        }
    }

    /// At least one grant, every ticket valid, dated before the freeze, and
    /// signed by a quorum.
    pub fn verify(&self, policy: &Admission) -> Result<(), Error> {
        if !self.grants.iter().all(|g| g.reservation.ticket.valid()) {
            return Err(Error::InvalidAccess);
        }
        if self.height >= policy.freeze {
            return Err(Error::Frozen);
        }
        verify_acks(
            policy,
            &grants_digest(&self.grants, self.height)?,
            &self.acks,
        )
    }

    /// Grant `index` alone, with its path to the signed root.
    pub fn excerpt(&self, index: usize) -> Option<Excerpt> {
        let tree = tree(&self.grants)?;
        Some(Excerpt {
            grant: *self.grants.get(index)?,
            root: tree.root(),
            count: self.grants.len() as u32,
            path: tree.path(index as u32)?,
            height: self.height,
            acks: self.acks.clone(),
        })
    }

    /// height:u64 || count:u32 || the grants || the acks.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.height.to_le_bytes().to_vec();
        out.extend((self.grants.len() as u32).to_le_bytes());
        for g in &self.grants {
            out.extend(g.encode());
        }
        encode_acks(&mut out, &self.acks);
        out
    }

    pub fn decode(mut data: &[u8]) -> Result<Self, Error> {
        fn read(b: &mut &[u8]) -> Option<Receipt> {
            let height = u64::from_le_bytes(take(b)?);
            let count = u32::from_le_bytes(take(b)?);
            Some(Receipt {
                height,
                grants: (0..count).map(|_| Grant::read(b)).collect::<Option<_>>()?,
                acks: read_acks(b)?,
            })
        }
        read(&mut data)
            .filter(|_| data.is_empty())
            .ok_or(Error::InvalidEncoding)
    }
}

/// One grant of a receipt with its path to the root the quorum signed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Excerpt {
    pub grant: Grant,
    /// The signed root and the number of grants under it.
    pub root: Hash,
    pub count: u32,
    pub path: Path,
    pub height: u64,
    pub acks: Vec<Ack>,
}

impl Excerpt {
    /// As [Receipt::verify], for this grant.
    pub fn verify(&self, policy: &Admission) -> Result<(), Error> {
        if !self.grant.reservation.ticket.valid() {
            return Err(Error::InvalidAccess);
        }
        if self.height >= policy.freeze {
            return Err(Error::Frozen);
        }
        if !self.path.verify(&self.root, self.count, self.grant.leaf()) {
            return Err(Error::BadSignature);
        }
        verify_acks(
            policy,
            &ack_digest(&self.root, self.count, self.height),
            &self.acks,
        )
    }

    /// grant || root || count:u32 || index:u32 || depth:u8 || siblings ||
    /// height:u64 || the acks.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.grant.encode().to_vec();
        out.extend(self.root);
        out.extend(self.count.to_le_bytes());
        out.extend(self.path.index.to_le_bytes());
        out.push(self.path.siblings.len() as u8);
        for s in &self.path.siblings {
            out.extend(s);
        }
        out.extend(self.height.to_le_bytes());
        encode_acks(&mut out, &self.acks);
        out
    }

    fn read(b: &mut &[u8]) -> Option<Self> {
        let grant = Grant::read(b)?;
        let root = take(b)?;
        let count = u32::from_le_bytes(take(b)?);
        let index = u32::from_le_bytes(take(b)?);
        let [depth] = take::<1>(b)?;
        let siblings = (0..depth).map(|_| take(b)).collect::<Option<_>>()?;
        Some(Self {
            grant,
            root,
            count,
            path: Path { index, siblings },
            height: u64::from_le_bytes(take(b)?),
            acks: read_acks(b)?,
        })
    }
}

/// Two receipts that give one ticket to two holders, each cut down to that
/// grant. Both carry a quorum, and quorums intersect, so some acknowledger
/// signed both; `verify` returns every such signer. Checking it needs the
/// signatures and the lane's founding record, and no chain state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DoubleAssignment(pub Excerpt, pub Excerpt);

impl DoubleAssignment {
    pub fn verify(&self, policy: &Admission) -> Result<Vec<u16>, Error> {
        self.0.verify(policy)?;
        self.1.verify(policy)?;
        let (a, b) = (self.0.grant.reservation, self.1.grant.reservation);
        if a.ticket != b.ticket || a.holder == b.holder {
            return Err(Error::NotDoubleAssignment);
        }
        let signed = |s: u16| self.1.acks.iter().any(|t| t.signer == s);
        let both: Vec<u16> = self
            .0
            .acks
            .iter()
            .map(|a| a.signer)
            .filter(|&s| signed(s))
            .collect();
        if both.is_empty() {
            return Err(Error::NotDoubleAssignment);
        }
        Ok(both)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.0.encode();
        out.extend(self.1.encode());
        out
    }

    pub fn decode(mut data: &[u8]) -> Result<Self, Error> {
        fn read(b: &mut &[u8]) -> Option<DoubleAssignment> {
            Some(DoubleAssignment(Excerpt::read(b)?, Excerpt::read(b)?))
        }
        read(&mut data)
            .filter(|_| data.is_empty())
            .ok_or(Error::InvalidEncoding)
    }
}

/// A ciphertext entering a block under a ticket: the reservation, and the
/// one-time signature of the holder's admission key over both. 686 bytes
/// besides the ciphertext.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cell {
    pub reservation: Reservation,
    pub signature: OneTimeSignature,
    pub ciphertext: Vec<u8>,
}

impl Cell {
    fn digest(reservation: &Reservation, ciphertext: &[u8]) -> Hash {
        sha3_256(&[CELL, &reservation.encode(), &sha3_256(&[ciphertext])])
    }

    /// Sign a sealed ciphertext into the reserved ticket with the one-time
    /// key the holder commits to. The key is spent.
    pub fn new(
        reservation: Reservation,
        key: OneTimeKey,
        ciphertext: Vec<u8>,
    ) -> Result<Self, Error> {
        let signature = key.sign(&Self::digest(&reservation, &ciphertext));
        let cell = Self {
            reservation,
            signature,
            ciphertext,
        };
        cell.verify()?;
        Ok(cell)
    }

    /// The cell's own validity, without chain state: the reservation's
    /// holder signed this ciphertext for this ticket, and the ciphertext's
    /// header names this ticket for the ticket's tag and no other ticket of
    /// it. Hashing only: 3,060 chain steps.
    pub fn verify(&self) -> Result<(), Error> {
        let ticket = self.reservation.ticket;
        let digest = Self::digest(&self.reservation, &self.ciphertext);
        if !ticket.valid() || !self.signature.verify(&self.reservation.holder, &digest) {
            return Err(Error::BadSignature);
        }
        let mut named = false;
        for name in sealed_to(&self.ciphertext)? {
            if name.tag() == ticket.tag {
                match name {
                    RosterName::Ticket(t) if t == ticket => {}
                    // Code-indexed keys serve every ticket of the lane; the
                    // ticket is bound by the holder's signature and the
                    // context the chain checks.
                    RosterName::Indexed { bits, .. } if bits == ticket.bits => {}
                    _ => return Err(Error::WrongSlot),
                }
                named = true;
            }
        }
        if !named {
            return Err(Error::WrongSlot);
        }
        Ok(())
    }

    /// reservation || signature || ciphertext.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.reservation.encode().to_vec();
        out.extend(self.signature.encode());
        out.extend(&self.ciphertext);
        out
    }

    /// Everything after the signature is the ciphertext.
    pub fn decode(mut data: &[u8]) -> Result<Self, Error> {
        let reservation = Reservation::read(&mut data).ok_or(Error::InvalidEncoding)?;
        let signature = OneTimeSignature::read(&mut data).ok_or(Error::InvalidEncoding)?;
        Ok(Self {
            reservation,
            signature,
            ciphertext: data.to_vec(),
        })
    }
}

/// One ticket's entry in the book: who holds it, the funding it was
/// charged to, and whether a quorum receipt has come.
struct Hold {
    holder: Hash,
    funding: Hash,
    acknowledged: bool,
}

/// The chain's state for one ticketed lane: who holds each ticket of each
/// outcome, and which tickets have a cell. Kept by [crate::Resolver].
pub(crate) struct TicketBook {
    pub(crate) bits: u8,
    pub(crate) admission: Admission,
    holds: BTreeMap<(u32, u32), Hold>,
    cells: BTreeMap<(u32, u32), Hash>,
}

impl TicketBook {
    pub(crate) fn new(bits: u8, admission: Admission) -> Self {
        Self {
            bits,
            admission,
            holds: BTreeMap::new(),
            cells: BTreeMap::new(),
        }
    }

    fn at(&self, r: &Reservation) -> Result<(u32, u32), Error> {
        if r.ticket.bits != self.bits || !r.ticket.valid() {
            return Err(Error::WrongSlot);
        }
        Ok((r.ticket.tag.outcome(), r.ticket.index))
    }

    /// A reservation in a block at `height`, before the freeze, for a
    /// ticket nobody holds: charge it, then hold the ticket. A refused
    /// request is not charged; a charged one holds its ticket whether or
    /// not a receipt ever comes.
    pub(crate) fn request(
        &mut self,
        height: u64,
        r: &Reservation,
        reference: &Hash,
        funding: &mut dyn Funding,
    ) -> Result<(), Error> {
        if height >= self.admission.freeze {
            return Err(Error::Frozen);
        }
        let at = self.at(r)?;
        if self.holds.contains_key(&at) {
            return Err(Error::TicketTaken);
        }
        funding.charge(r, reference)?;
        self.holds.insert(
            at,
            Hold {
                holder: r.holder,
                funding: *reference,
                acknowledged: false,
            },
        );
        Ok(())
    }

    /// A quorum receipt in a block at `height`, before the freeze, dated no
    /// later than the block, every grant for the holder and funding on
    /// record. One grant that is not refuses the whole receipt.
    pub(crate) fn acknowledge(&mut self, height: u64, receipt: &Receipt) -> Result<(), Error> {
        if height >= self.admission.freeze || receipt.height > height {
            return Err(Error::Frozen);
        }
        receipt.verify(&self.admission)?;
        let mut slots = Vec::with_capacity(receipt.grants.len());
        for g in &receipt.grants {
            let at = self.at(&g.reservation)?;
            self.holds
                .get(&at)
                .filter(|h| h.holder == g.reservation.holder && h.funding == g.funding)
                .ok_or(Error::BadSignature)?;
            slots.push(at);
        }
        for at in slots {
            self.holds.get_mut(&at).expect("checked above").acknowledged = true;
        }
        Ok(())
    }

    pub(crate) fn holder(&self, outcome: u32, index: u32) -> Option<Hash> {
        self.holds.get(&(outcome, index)).map(|h| h.holder)
    }

    /// The lowest ticket of this outcome that nobody holds.
    pub(crate) fn next_free(&self, outcome: u32) -> Option<u32> {
        let taken = self
            .holds
            .range((outcome, 0)..=(outcome, u32::MAX))
            .zip(0u32..)
            .take_while(|(((_, j), _), i)| j == i)
            .count() as u32;
        (taken >> self.bits == 0).then_some(taken)
    }

    /// Admit a cell: its reservation is the one on record and acknowledged,
    /// the cell verifies, and its ticket has no cell yet.
    pub(crate) fn admit(&mut self, cell: &Cell) -> Result<u32, Error> {
        let r = cell.reservation;
        let at = self.at(&r)?;
        let hold = self
            .holds
            .get(&at)
            .filter(|h| h.holder == r.holder)
            .ok_or(Error::BadSignature)?;
        if !hold.acknowledged {
            return Err(Error::Unacknowledged);
        }
        cell.verify()?;
        if self.cells.contains_key(&at) {
            return Err(Error::TicketTaken);
        }
        self.cells.insert(at, sha3_256(&[&cell.ciphertext]));
        Ok(r.ticket.index)
    }

    /// The tickets of one outcome that have a cell, ascending.
    pub(crate) fn included(&self, outcome: u32) -> Vec<u32> {
        self.cells
            .range((outcome, 0)..=(outcome, u32::MAX))
            .map(|(&(_, j), _)| j)
            .collect()
    }
}
