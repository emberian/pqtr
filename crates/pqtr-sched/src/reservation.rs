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
//! The holder is a 32-byte commitment to an admission key, not an account.
//! For sender anonymity the key must be unlinkable to its buyer and the
//! reservation must travel as anonymously as the ciphertext it admits;
//! neither is this module's doing.
//!
//! The chain's side of the rule lives in [crate::Resolver]: a ticketed
//! lane's book records reservations and admits cells, and the lane's
//! decision carries the finalized ticket list.
use crate::Error;
use crate::envelope::sealed_to;
use crate::tickets::Ticket;
use pqtr_core::{
    Hash, keccak, sha3_256,
    sig::{SIG_LEN, SigningKey, VK_LEN, VerifyKey},
    take,
};
use std::collections::BTreeMap;

const ACK: &[u8] = b"pqtr/v2/ticket-ack";
const CELL: &[u8] = b"pqtr/v2/ticket-cell";

/// The 32-byte name under which a ticket is held.
pub fn admission_key(key: &VerifyKey) -> Hash {
    keccak(&[b"pqtr/v2/admission-key", &key.bytes()])
}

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

/// One acknowledger's signature on a funded reservation at a height.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ack {
    pub signer: u16,
    pub signature: Vec<u8>,
}

fn ack_digest(r: &Reservation, funding: &Hash, height: u64) -> Hash {
    sha3_256(&[ACK, &r.encode(), funding, &height.to_le_bytes()])
}

impl Ack {
    /// Sign without any of an honest acknowledger's checks: what a
    /// dishonest one can do. Honest code goes through [Acknowledger].
    pub fn sign(
        signer: u16,
        key: &SigningKey,
        r: &Reservation,
        funding: &Hash,
        height: u64,
    ) -> Self {
        Self {
            signer,
            signature: key.sign(ACK, &ack_digest(r, funding, height)),
        }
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

    pub fn ack(
        &mut self,
        policy: &Admission,
        r: &Reservation,
        funding: &Hash,
        height: u64,
    ) -> Result<Ack, Error> {
        if height >= policy.freeze {
            return Err(Error::Frozen);
        }
        if !r.ticket.valid() {
            return Err(Error::InvalidAccess);
        }
        match self.given.get(&r.ticket) {
            Some(h) if *h != r.holder => return Err(Error::TicketTaken),
            _ => {}
        }
        self.given.insert(r.ticket, r.holder);
        Ok(Ack::sign(self.index, &self.key, r, funding, height))
    }
}

/// A funded reservation acknowledged by a quorum before the freeze: what a
/// sender holds, and what the chain records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receipt {
    pub reservation: Reservation,
    /// The funding reference the chain charges.
    pub funding: Hash,
    /// The height at which the acknowledgers signed.
    pub height: u64,
    /// Ascending by signer.
    pub acks: Vec<Ack>,
}

impl Receipt {
    /// Collect acknowledgments into a receipt, in signer order.
    pub fn new(reservation: Reservation, funding: Hash, height: u64, mut acks: Vec<Ack>) -> Self {
        acks.sort_by_key(|a| a.signer);
        Self {
            reservation,
            funding,
            height,
            acks,
        }
    }

    /// Dated before the freeze, and at least `threshold` signatures by
    /// distinct acknowledgers, listed in ascending order, all valid.
    pub fn verify(&self, policy: &Admission) -> Result<(), Error> {
        if !self.reservation.ticket.valid() {
            return Err(Error::InvalidAccess);
        }
        if self.height >= policy.freeze {
            return Err(Error::Frozen);
        }
        let digest = ack_digest(&self.reservation, &self.funding, self.height);
        let ascending = self.acks.windows(2).all(|p| p[0].signer < p[1].signer);
        let valid = self.acks.iter().all(|a| {
            policy
                .acknowledgers
                .get(usize::from(a.signer))
                .is_some_and(|k| k.verify(ACK, &digest, &a.signature))
        });
        if !ascending || !valid || self.acks.len() < policy.threshold {
            return Err(Error::BadSignature);
        }
        Ok(())
    }

    fn signers(&self) -> impl Iterator<Item = u16> + '_ {
        self.acks.iter().map(|a| a.signer)
    }

    /// reservation || funding || height:u64 || count:u16 || per ack
    /// (signer:u16 || signature).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.reservation.encode().to_vec();
        out.extend(self.funding);
        out.extend(self.height.to_le_bytes());
        out.extend((self.acks.len() as u16).to_le_bytes());
        for a in &self.acks {
            out.extend(a.signer.to_le_bytes());
            out.extend(&a.signature);
        }
        out
    }

    fn read(b: &mut &[u8]) -> Option<Self> {
        let reservation = Reservation::read(b)?;
        let funding = take(b)?;
        let height = u64::from_le_bytes(take(b)?);
        let count = u16::from_le_bytes(take(b)?);
        let acks = (0..count)
            .map(|_| {
                let signer = u16::from_le_bytes(take(b)?);
                let signature = take::<SIG_LEN>(b)?.to_vec();
                Some(Ack { signer, signature })
            })
            .collect::<Option<_>>()?;
        Some(Self {
            reservation,
            funding,
            height,
            acks,
        })
    }

    pub fn decode(mut data: &[u8]) -> Result<Self, Error> {
        Self::read(&mut data)
            .filter(|_| data.is_empty())
            .ok_or(Error::InvalidEncoding)
    }
}

/// Two receipts that give one ticket to two holders. Both carry a quorum,
/// and quorums intersect, so some acknowledger signed both; `verify`
/// returns every such signer. Checking it needs the signatures and the
/// lane's founding record, and no chain state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DoubleAssignment(pub Receipt, pub Receipt);

impl DoubleAssignment {
    pub fn verify(&self, policy: &Admission) -> Result<Vec<u16>, Error> {
        self.0.verify(policy)?;
        self.1.verify(policy)?;
        let (a, b) = (self.0.reservation, self.1.reservation);
        if a.ticket != b.ticket || a.holder == b.holder {
            return Err(Error::NotDoubleAssignment);
        }
        let both: Vec<u16> = self
            .0
            .signers()
            .filter(|s| self.1.signers().any(|t| t == *s))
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
        let a = Receipt::read(&mut data).ok_or(Error::InvalidEncoding)?;
        let b = Receipt::decode(data)?;
        Ok(Self(a, b))
    }
}

/// A ciphertext entering a block under a ticket: the reservation, the
/// holder's admission key, and that key's signature over both.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cell {
    pub reservation: Reservation,
    pub key: [u8; VK_LEN],
    pub signature: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

impl Cell {
    fn digest(reservation: &Reservation, ciphertext: &[u8]) -> Hash {
        sha3_256(&[CELL, &reservation.encode(), &sha3_256(&[ciphertext])])
    }

    /// Sign a sealed ciphertext into the reserved ticket.
    pub fn new(
        reservation: Reservation,
        key: &VerifyKey,
        signer: &SigningKey,
        ciphertext: Vec<u8>,
    ) -> Result<Self, Error> {
        let cell = Self {
            reservation,
            key: key.bytes(),
            signature: signer.sign(CELL, &Self::digest(&reservation, &ciphertext)),
            ciphertext,
        };
        cell.verify()?;
        Ok(cell)
    }

    /// The cell's own validity, without chain state: the key is the
    /// reservation's holder, it signed this ciphertext for this ticket, and
    /// the ciphertext's header names this ticket for the ticket's tag and
    /// no other ticket of it.
    pub fn verify(&self) -> Result<(), Error> {
        let ticket = self.reservation.ticket;
        let key = VerifyKey::from_bytes(&self.key).ok_or(Error::BadSignature)?;
        if !ticket.valid()
            || admission_key(&key) != self.reservation.holder
            || !key.verify(
                CELL,
                &Self::digest(&self.reservation, &self.ciphertext),
                &self.signature,
            )
        {
            return Err(Error::BadSignature);
        }
        let mut named = false;
        for (tag, t) in sealed_to(&self.ciphertext)? {
            if tag == ticket.tag {
                if t != Some(ticket) {
                    return Err(Error::WrongSlot);
                }
                named = true;
            }
        }
        if !named {
            return Err(Error::WrongSlot);
        }
        Ok(())
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.reservation.encode().to_vec();
        out.extend(self.key);
        out.extend(&self.signature);
        out.extend(&self.ciphertext);
        out
    }

    /// Everything after the signature is the ciphertext.
    pub fn decode(mut data: &[u8]) -> Result<Self, Error> {
        let reservation = Reservation::read(&mut data).ok_or(Error::InvalidEncoding)?;
        let key = take(&mut data).ok_or(Error::InvalidEncoding)?;
        let signature = take::<SIG_LEN>(&mut data).ok_or(Error::InvalidEncoding)?;
        Ok(Self {
            reservation,
            key,
            signature: signature.to_vec(),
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
    /// later than the block, for the holder and funding on record.
    pub(crate) fn acknowledge(&mut self, height: u64, receipt: &Receipt) -> Result<(), Error> {
        if height >= self.admission.freeze || receipt.height > height {
            return Err(Error::Frozen);
        }
        let at = self.at(&receipt.reservation)?;
        receipt.verify(&self.admission)?;
        let hold = self.holds.get_mut(&at).ok_or(Error::BadSignature)?;
        if hold.holder != receipt.reservation.holder || hold.funding != receipt.funding {
            return Err(Error::BadSignature);
        }
        hold.acknowledged = true;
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
