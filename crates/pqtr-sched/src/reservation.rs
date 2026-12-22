//! Ticket reservation and admission: who may put a ciphertext into a block
//! under a ticket.
//!
//! A ticket's keys are released when the finalized block lists the ticket.
//! If anyone could get a ticket listed, they could open an order that was
//! sealed to it and left out. So a ticket is assigned, before the block, to
//! one admission key, and it is listed only with a ciphertext that names
//! the ticket and is signed by that key. Assigning one ticket to two keys
//! breaks this: the second holder gets the ticket listed with a ciphertext
//! of its own and the first holder's excluded order opens. The book refuses
//! a second assignment, and two signed receipts for one ticket are
//! [DoubleAssignment] evidence against their signer.
//!
//! The holder is the hash of an admission key, not an account. For sender
//! anonymity the key must be unlinkable to its buyer and the reservation
//! must travel as anonymously as the ciphertext it admits; neither is this
//! module's doing. A reservation should be paid for when it is made, so
//! that reserving tickets and abandoning them costs the reserver.
//!
//! [TicketBook] is a model of the home chain's state for one ticketed tag,
//! as `Resolver` is for lanes: it states the validity rule that validators
//! enforce on the ticket list of a block. Admission keys here are ML-DSA-65;
//! a one-time hash-based key fits the same 32-byte holder.
use crate::Error;
use crate::envelope::sealed_to;
use crate::tag::Tag;
use crate::tickets::Ticket;
use pqtr_core::{
    Hash, keccak, sha3_256,
    sig::{SIG_LEN, SigningKey, VK_LEN, VerifyKey},
    take,
};
use std::collections::BTreeMap;

const RESERVATION: &[u8] = b"pqtr/v2/ticket-reservation";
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

    fn digest(&self) -> Hash {
        sha3_256(&[RESERVATION, &self.encode()])
    }
}

/// An assigner's signed statement of a reservation: what a sender holds
/// before it seals, when the assignment is not yet in a finalized block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receipt {
    pub reservation: Reservation,
    pub signature: Vec<u8>,
}

impl Receipt {
    pub fn issue(reservation: Reservation, assigner: &SigningKey) -> Self {
        Self {
            reservation,
            signature: assigner.sign(RESERVATION, &reservation.digest()),
        }
    }

    pub fn verify(&self, assigner: &VerifyKey) -> Result<(), Error> {
        if !self.reservation.ticket.valid()
            || !assigner.verify(RESERVATION, &self.reservation.digest(), &self.signature)
        {
            return Err(Error::BadSignature);
        }
        Ok(())
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.reservation.encode().to_vec();
        out.extend(&self.signature);
        out
    }

    fn read(b: &mut &[u8]) -> Option<Self> {
        let reservation = Reservation::read(b)?;
        let signature = take::<SIG_LEN>(b)?.to_vec();
        Some(Self {
            reservation,
            signature,
        })
    }

    pub fn decode(mut data: &[u8]) -> Result<Self, Error> {
        Self::read(&mut data)
            .filter(|_| data.is_empty())
            .ok_or(Error::InvalidEncoding)
    }
}

/// Two receipts of one assigner that give one ticket to two holders. Needs
/// two ML-DSA verifications; no chain state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DoubleAssignment(pub Receipt, pub Receipt);

impl DoubleAssignment {
    pub fn verify(&self, assigner: &VerifyKey) -> Result<(), Error> {
        self.0.verify(assigner)?;
        self.1.verify(assigner)?;
        let (a, b) = (self.0.reservation, self.1.reservation);
        if a.ticket != b.ticket || a.holder == b.holder {
            return Err(Error::NotDoubleAssignment);
        }
        Ok(())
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

/// Home-chain state of one ticketed tag: who holds each ticket, and which
/// tickets the block includes.
pub struct TicketBook {
    tag: Tag,
    bits: u8,
    holders: BTreeMap<u32, Hash>,
    included: BTreeMap<u32, Hash>,
    closed: bool,
}

impl TicketBook {
    pub fn new(tag: Tag, bits: u8) -> Result<Self, Error> {
        Ticket::new(tag, bits, 0)?;
        Ok(Self {
            tag,
            bits,
            holders: BTreeMap::new(),
            included: BTreeMap::new(),
            closed: false,
        })
    }

    /// Assign the lowest free ticket to a holder. Tickets go out in order,
    /// so a block that includes every reserved ticket has a prefix as its
    /// ticket list and each member's release is a handful of nodes.
    pub fn reserve(&mut self, holder: Hash) -> Result<Reservation, Error> {
        let taken = self.holders.keys().zip(0u32..);
        let free = taken.take_while(|&(&j, i)| j == i).count() as u32;
        self.reserve_at(free, holder)
    }

    /// Assign a chosen ticket. A ticket has one holder: a second
    /// assignment is refused, to the same holder too.
    pub fn reserve_at(&mut self, index: u32, holder: Hash) -> Result<Reservation, Error> {
        if self.closed {
            return Err(Error::WrongLane);
        }
        let ticket = Ticket::new(self.tag, self.bits, index).map_err(|_| Error::TicketTaken)?;
        if self.holders.contains_key(&index) {
            return Err(Error::TicketTaken);
        }
        self.holders.insert(index, holder);
        Ok(Reservation { ticket, holder })
    }

    pub fn holder(&self, index: u32) -> Option<Hash> {
        self.holders.get(&index).copied()
    }

    /// Admit a cell into the block: its reservation is the one on record,
    /// the cell verifies, and its ticket has no cell yet. Returns the
    /// ticket now listed.
    pub fn admit(&mut self, cell: &Cell) -> Result<u32, Error> {
        if self.closed {
            return Err(Error::WrongLane);
        }
        let r = cell.reservation;
        if r.ticket.tag != self.tag || r.ticket.bits != self.bits {
            return Err(Error::WrongSlot);
        }
        if self.holders.get(&r.ticket.index) != Some(&r.holder) {
            return Err(Error::BadSignature);
        }
        cell.verify()?;
        if self.included.contains_key(&r.ticket.index) {
            return Err(Error::TicketTaken);
        }
        self.included
            .insert(r.ticket.index, sha3_256(&[&cell.ciphertext]));
        Ok(r.ticket.index)
    }

    /// Close the block: no further reservation or cell. Returns the ticket
    /// list, ascending. This list, once the block is decided, is all a
    /// member reads before it releases.
    pub fn finalize(&mut self) -> Vec<u32> {
        self.closed = true;
        self.included()
    }

    /// The tickets listed so far, ascending.
    pub fn included(&self) -> Vec<u32> {
        self.included.keys().copied().collect()
    }
}
