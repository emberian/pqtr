//! Mask tickets. With a ticket come preprocessed sharings of a random order
//! ([Mask]): for each digit of the price an indicator vector of a random
//! digit, a random side bit, random quantity bits, a pad for the answer,
//! and what multiplies an indicator by a secret at the cost of one opening.
//! The ticket's owner learns the random order and publishes the difference
//! to its own ([Public]). Each validator rotates its shares by the
//! difference and holds shares of the owner's order.
//!
//! Two things follow. The validators made the sharing, so there is no
//! owner's dealing to check. And every difference of the right length is a
//! difference to some order, so no order can be malformed beyond its length
//! and its spare bits.
//!
//! The second half is the owner's private channel. The owner encapsulates
//! once to each validator's ML-KEM-768 key for the ticket, and the funded
//! request on the chain carries the Merkle root of the ciphertexts, the
//! *contact*. A validator answers only the contact on record for the
//! ticket, with its shares of the random order under the shared secret and
//! an authenticator. Only the validator can compute the secret, so an
//! answer needs no signature. The owner decodes, correcting up to f wrong
//! or missing answers.
use crate::field::*;
use libcrux_ml_kem::mlkem768 as kem;
use pqtr_core::{
    Hash,
    merkle::{self, Path, Tree},
    sha3_256, shake256,
};
use pqtr_sched::{Commitment, PublishedTicketKey, Ticket};
use zeroize::Zeroizing;

/// How an order is written: price digits of at most `digit` bits from the
/// top, a side bit, and `bits` quantity bits (none for unit orders).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shape {
    pub price_bits: u32,
    pub digit: u32,
    pub bits: usize,
}

/// Chunks of at most `by` that sum to `left`.
pub fn split(mut left: u32, by: u32) -> Vec<u32> {
    let mut out = vec![];
    while left > 0 {
        out.push(left.min(by));
        left -= left.min(by);
    }
    out
}

impl Shape {
    /// Bits of each price digit, from the top.
    pub fn digits(&self) -> Vec<u32> {
        split(self.price_bits, self.digit)
    }
    /// Digit j's indicator is multiplied by a secret: the quantity, or
    /// whether the digits before it are the price's.
    pub fn scaled(&self, j: usize) -> bool {
        j > 0 || self.bits > 0
    }
    /// Bits of an order, and random bits of a mask.
    pub fn order_bits(&self) -> usize {
        self.price_bits as usize + 1 + self.bits
    }
    /// Random sharings of a mask besides its bits: the pad and one scalar
    /// per scaled digit.
    pub fn randoms(&self) -> usize {
        1 + (0..self.digits().len()).filter(|&j| self.scaled(j)).count()
    }
    /// Secret products of a mask: 2^w - w - 1 for an indicator from its w
    /// bits, 2^w - 1 to scale it, and the scaled side bit.
    pub fn products(&self) -> usize {
        let of = |(j, &w): (usize, &u32)| {
            let size = (1usize << w) - 1;
            size - w as usize + if self.scaled(j) { size } else { 0 }
        };
        self.digits().iter().enumerate().map(of).sum::<usize>() + usize::from(self.bits > 0)
    }
    /// Field elements each validator sends the owner: the mask's bits packed
    /// into as few elements as hold them exactly, and the pad.
    pub fn answer_len(&self, k: Field) -> usize {
        self.packing(k).last().map_or(0, |p| p.0 + 1) + 1
    }
    /// For each field of an order (digits, side, quantity bits): the element
    /// it is packed into and its offset there.
    fn packing(&self, k: Field) -> Vec<(usize, u32)> {
        let room = k.p.ilog2();
        let (mut at, mut used) = (0, 0);
        let widths = self.digits().into_iter().chain(vec![1; 1 + self.bits]);
        widths
            .map(|w| {
                if used + w > room {
                    at += 1;
                    used = 0;
                }
                used += w;
                (at, used - w)
            })
            .collect()
    }
    pub fn payload_len(&self) -> usize {
        self.order_bits().div_ceil(8)
    }
}

/// An order's fields, or a mask's, or their difference: price digits from
/// the top, side (1 sells), quantity bits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fields {
    pub digits: Vec<u32>,
    pub side: u32,
    pub quantity: Vec<u32>,
}

impl Fields {
    pub fn of(s: &Shape, limit: usize, sell: bool, quantity: u32) -> Self {
        let mut left = s.price_bits;
        Self {
            digits: s
                .digits()
                .iter()
                .map(|w| {
                    left -= w;
                    (limit >> left) as u32 & ((1 << w) - 1)
                })
                .collect(),
            side: sell.into(),
            quantity: (0..s.bits).map(|i| quantity >> i & 1).collect(),
        }
    }
    /// `self` minus `mask`: digits modulo their size, bits modulo 2.
    pub fn minus(&self, s: &Shape, mask: &Self) -> Self {
        let digits = self.digits.iter().zip(&mask.digits).zip(s.digits());
        Self {
            digits: digits
                .map(|((&a, &b), w)| a.wrapping_sub(b) & ((1 << w) - 1))
                .collect(),
            side: self.side ^ mask.side,
            quantity: self.quantity.iter().zip(&mask.quantity).map(|(a, b)| a ^ b).collect(),
        }
    }
    /// The fields packed low bit first; spare bits are zero.
    pub fn encode(&self, s: &Shape) -> Vec<u8> {
        let mut out = vec![0; s.payload_len()];
        let mut at = 0;
        let ones = std::iter::once(&self.side).chain(&self.quantity).map(|&v| (v, 1));
        for (v, w) in self.digits.iter().copied().zip(s.digits()).chain(ones) {
            for b in 0..w {
                out[at / 8] |= ((v >> b & 1) as u8) << (at % 8);
                at += 1;
            }
        }
        out
    }
    /// None unless the length is exact and the spare bits are zero.
    pub fn decode(s: &Shape, bytes: &[u8]) -> Option<Self> {
        if bytes.len() != s.payload_len() {
            return None;
        }
        let mut at = 0;
        let mut take = |w: u32| {
            (0..w).fold(0, |v, b| {
                at += 1;
                v | u32::from(bytes[(at - 1) / 8] >> ((at - 1) % 8) & 1) << b
            })
        };
        let out = Self {
            digits: s.digits().into_iter().map(&mut take).collect(),
            side: take(1),
            quantity: (0..s.bits).map(|_| take(1)).collect(),
        };
        (out.encode(s) == bytes).then_some(out)
    }
}

/// A random scalar a, and a times an indicator vector.
#[derive(Clone)]
pub struct Scale {
    pub a: Row,
    pub table: Vec<Row>,
}

/// The sharings behind one ticket. Every row holds one share per validator.
#[derive(Clone)]
pub struct Mask {
    /// Indicator vector of each random digit.
    pub digits: Vec<Vec<Row>>,
    pub side: Row,
    pub quantity: Vec<Row>,
    pub scale: Vec<Option<Scale>>,
    /// The first scalar times the side bit (blocks).
    pub lot: Option<Row>,
    pub pad: Row,
}

impl Mask {
    pub fn map(self, f: &mut impl FnMut(Row) -> Row) -> Self {
        let mut all = |rs: Vec<Row>| rs.into_iter().map(&mut *f).collect::<Vec<_>>();
        let digits = self.digits.into_iter().map(&mut all).collect();
        let quantity = all(self.quantity);
        let mut one = |r: Row| all(vec![r]).pop().unwrap();
        let (side, pad) = (one(self.side), one(self.pad));
        let lot = self.lot.map(&mut one);
        let scale = self
            .scale
            .into_iter()
            .map(|s| {
                s.map(|s| Scale {
                    a: one(s.a),
                    table: s.table.into_iter().map(&mut one).collect(),
                })
            })
            .collect();
        Self { digits, side, quantity, scale, lot, pad }
    }
    /// What the owner is told: every random field, packed, and the pad.
    pub fn answer(&self, k: Field, s: &Shape) -> Vec<Row> {
        let mut out = vec![vec![0; self.pad.len()]; s.answer_len(k)];
        let places = s.packing(k);
        for (table, &(at, shift)) in self.digits.iter().zip(&places) {
            for (h, row) in table.iter().enumerate().skip(1) {
                k.axpy(&mut out[at], (h as u32) << shift, row)
            }
        }
        let ones = std::iter::once(&self.side).chain(&self.quantity);
        for (row, &(at, shift)) in ones.zip(&places[self.digits.len()..]) {
            k.axpy(&mut out[at], 1 << shift, row)
        }
        *out.last_mut().unwrap() = self.pad.clone();
        out
    }
}

/// The owner's reading of the decoded answer: the mask's fields and the pad.
pub fn read_answer(k: Field, s: &Shape, values: &[u32]) -> (Fields, u32) {
    let digits = s.digits();
    let widths = digits.iter().copied().chain(vec![1; 1 + s.bits]);
    let mut fields: Vec<u32> = widths
        .zip(s.packing(k))
        .map(|(w, (at, shift))| values[at] >> shift & ((1 << w) - 1))
        .collect();
    let quantity = fields.split_off(digits.len() + 1);
    let side = fields.pop().unwrap();
    let mask = Fields { digits: fields, side, quantity };
    (mask, *values.last().unwrap())
}

// ---- The owner's channel ----

pub const TAG: usize = 16;
const SCHED: &[u8] = b"pqtr/v2/sched";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bad {
    Encoding,
    Key,
    /// Not a ciphertext of the contact on record.
    Contact,
}

/// One ticket's validators: their keys for the ticket, checked against
/// their records, and the header of the order.
pub struct Roster {
    keys: Vec<kem::MlKem768PublicKey>,
    header: Vec<u8>,
}

/// What the owner sends one validator: a ciphertext and its place under the
/// contact.
#[derive(Clone)]
pub struct Hello {
    pub ciphertext: Vec<u8>,
    pub path: Path,
}

/// The owner's side: one shared secret per validator.
pub struct Channel {
    pub contact: Hash,
    secrets: Vec<Zeroizing<[u8; 32]>>,
}

fn pack(values: &[u32], width: usize) -> Vec<u8> {
    let mut out = vec![0u8; (values.len() * width).div_ceil(8)];
    for (i, &v) in values.iter().enumerate() {
        for b in 0..width {
            let at = i * width + b;
            out[at / 8] |= ((v >> b & 1) as u8) << (at % 8);
        }
    }
    out
}

fn unpack(bytes: &[u8], width: usize, len: usize) -> Row {
    (0..len)
        .map(|i| {
            (0..width).fold(0, |v, b| {
                let at = i * width + b;
                v | u32::from(bytes[at / 8] >> (at % 8) & 1) << b
            })
        })
        .collect()
}

fn width(k: Field) -> usize {
    k.p.ilog2() as usize + 1
}

/// Bytes of one validator's answer of `len` elements.
pub fn answer_bytes(k: Field, len: usize) -> usize {
    (len * width(k)).div_ceil(8) + TAG
}

impl Roster {
    /// `policy` names everything an order means (field, shape, mode); the
    /// header binds it with the ticket and every member's record and key.
    /// It starts with construction A's names, so `sealed_to` reads the
    /// ticket and the holder can sign the order into a `Cell`.
    pub fn new(
        ticket: Ticket,
        members: &[(Commitment, PublishedTicketKey)],
        policy: &[u8],
    ) -> Result<Self, Bad> {
        let mut bind = sha3_256(&[b"pqtr/frel/v2/policy", policy]).to_vec();
        let mut keys = Vec::with_capacity(members.len());
        for (c, k) in members {
            k.verify(c, ticket).map_err(|_| Bad::Key)?;
            bind.extend(c.member.to_le_bytes());
            bind.extend(c.root);
            bind.extend(sha3_256(&[&k.key]));
            keys.push(kem::MlKem768PublicKey::from(k.key));
        }
        let mut header = SCHED.to_vec();
        header.push(1);
        header.extend(ticket.encode());
        header.extend(sha3_256(&[b"pqtr/frel/v2/order", &bind]));
        Ok(Self { keys, header })
    }
    /// The order's bytes: header and public fields.
    pub fn order(&self, payload: &[u8]) -> Vec<u8> {
        [&self.header, payload].concat()
    }
    pub fn payload<'a>(&self, order: &'a [u8]) -> Option<&'a [u8]> {
        order.strip_prefix(&self.header[..])
    }
    fn leaf(&self, j: usize, ciphertext: &[u8]) -> Hash {
        let body = [&self.header, &(j as u32).to_le_bytes()[..], ciphertext].concat();
        merkle::leaf(&body)
    }
    /// The owner's messages to the validators, and its side of the channel.
    /// `coins` supplies fresh encapsulation randomness; a simulation passes
    /// a seeded stream.
    pub fn hello(&self, coins: &mut dyn FnMut() -> [u8; 32]) -> (Channel, Vec<Hello>) {
        let (cts, secrets): (Vec<_>, Vec<_>) = self
            .keys
            .iter()
            .map(|key| {
                let (ct, ss) = kem::encapsulate(key, coins());
                (ct.as_ref().to_vec(), Zeroizing::new(ss))
            })
            .unzip();
        let leaves = cts.iter().enumerate().map(|(j, c)| self.leaf(j, c)).collect();
        let tree = Tree::new(leaves).expect("at least one validator");
        let hellos = cts
            .into_iter()
            .enumerate()
            .map(|(j, ciphertext)| Hello {
                ciphertext,
                path: tree.path(j as u32).unwrap(),
            })
            .collect();
        (Channel { contact: tree.root(), secrets }, hellos)
    }
    /// Keystream and authenticator key of validator j's one answer.
    fn stream(&self, ss: &[u8], contact: &Hash, j: usize, len: usize) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(vec![0u8; 32 + len]);
        shake256(
            &[b"pqtr/frel/v2/answer", ss, &self.header, contact, &(j as u32).to_le_bytes()],
            &mut out,
        );
        out
    }
    /// Validator j's answer to a hello, given the contact the chain has on
    /// record for the ticket. The caller checks that the reservation is
    /// final and acknowledged.
    pub fn answer(
        &self,
        k: Field,
        j: usize,
        sk: &kem::MlKem768PrivateKey,
        contact: &Hash,
        hello: &Hello,
        shares: &[u32],
    ) -> Result<Vec<u8>, Bad> {
        let leaf = self.leaf(j, &hello.ciphertext);
        let count = self.keys.len() as u32;
        if hello.path.index != j as u32 || !hello.path.verify(contact, count, leaf) {
            return Err(Bad::Contact);
        }
        let ct = kem::MlKem768Ciphertext::try_from(&hello.ciphertext[..]).map_err(|_| Bad::Encoding)?;
        let ss = Zeroizing::new(kem::decapsulate(sk, &ct));
        let mut body = pack(shares, width(k));
        let stream = self.stream(ss.as_ref(), contact, j, body.len());
        for (a, b) in body.iter_mut().zip(&stream[32..]) {
            *a ^= b
        }
        let tag = sha3_256(&[b"pqtr/frel/v2/answer-tag", &stream[..32], &body]);
        body.extend(&tag[..TAG]);
        Ok(body)
    }
    /// The owner's reading of validator j's answer: None if it was not made
    /// with the shared secret or holds a value outside the field.
    pub fn read(&self, k: Field, ch: &Channel, j: usize, answer: &[u8], len: usize) -> Option<Row> {
        if answer.len() != answer_bytes(k, len) {
            return None;
        }
        let (body, tag) = answer.split_at(answer.len() - TAG);
        let stream = self.stream(&ch.secrets[j][..], &ch.contact, j, body.len());
        if sha3_256(&[b"pqtr/frel/v2/answer-tag", &stream[..32], body])[..TAG] != *tag {
            return None;
        }
        let plain: Vec<u8> = body.iter().zip(&stream[32..]).map(|(a, b)| a ^ b).collect();
        let values = unpack(&plain, width(k), len);
        values.iter().all(|&v| v < k.p).then_some(values)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frel_pack_roundtrip() {
        for width in [3, 13, 19] {
            let vals: Row = (0..37).map(|i| (i * 2654435761u64 % (1 << width)) as u32).collect();
            assert_eq!(unpack(&pack(&vals, width), width, vals.len()), vals);
        }
    }

    /// Every string of the right length with zero spare bits is one order,
    /// and order = public + mask.
    #[test]
    fn frel_every_payload_is_an_order() {
        for (price_bits, digit, bits) in [(2, 4, 0), (2, 1, 2), (3, 2, 1), (5, 2, 2)] {
            let s = Shape { price_bits, digit, bits };
            let mask = Fields::of(&s, 1, true, 1);
            let mut seen = std::collections::BTreeSet::new();
            for x in 0u32..1 << (8 * s.payload_len()) {
                let bytes = &x.to_le_bytes()[..s.payload_len()];
                let Some(public) = Fields::decode(&s, bytes) else {
                    assert!(x >> s.order_bits() != 0);
                    continue;
                };
                assert_eq!(public.encode(&s), bytes);
                // Some order gives this payload under this mask.
                for limit in 0..1 << price_bits {
                    for sell in [false, true] {
                        for q in 0..1 << bits {
                            if Fields::of(&s, limit, sell, q).minus(&s, &mask) == public {
                                assert!(seen.insert((limit, sell, q)));
                            }
                        }
                    }
                }
            }
            assert_eq!(seen.len(), 1 << s.order_bits());
            assert_eq!(Fields::decode(&s, &vec![0; s.payload_len() + 1]), None);
        }
    }
}
