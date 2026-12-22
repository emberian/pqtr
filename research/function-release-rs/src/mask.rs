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
//! ticket, with its shares of the random order encrypted under the shared
//! secret. The answers of a round are private messages of the validator's
//! round transcript, so its signed statement covers them all, and an owner
//! reads only what opens under it. The owner decodes, correcting up to f
//! wrong or missing answers, and can show anybody who sent it a wrong one
//! ([WrongAnswer]).
use crate::field::*;
use libcrux_ml_kem::mlkem768 as kem;
use pqtr_core::{
    Hash,
    auth::{Address, Opening, Roots},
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
            quantity: self
                .quantity
                .iter()
                .zip(&mask.quantity)
                .map(|(a, b)| a ^ b)
                .collect(),
        }
    }
    /// The fields packed low bit first; spare bits are zero.
    pub fn encode(&self, s: &Shape) -> Vec<u8> {
        let mut out = vec![0; s.payload_len()];
        let mut at = 0;
        let ones = std::iter::once(&self.side)
            .chain(&self.quantity)
            .map(|&v| (v, 1));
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
        Self {
            digits,
            side,
            quantity,
            scale,
            lot,
            pad,
        }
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
    let mask = Fields {
        digits: fields,
        side,
        quantity,
    };
    (mask, *values.last().unwrap())
}

// ---- The owner's channel ----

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
    ticket: Ticket,
    keys: Vec<kem::MlKem768PublicKey>,
    header: Vec<u8>,
}

/// What the owner sends one validator: a ciphertext and its place under the
/// contact.
#[derive(Clone, Debug)]
pub struct Hello {
    pub ciphertext: Vec<u8>,
    pub path: Path,
}

/// The owner's side: one shared secret per validator, and the coins it was
/// made from, which let the owner open one validator's ciphertext to a
/// judge.
pub struct Channel {
    pub contact: Hash,
    secrets: Vec<Zeroizing<[u8; 32]>>,
    coins: Vec<Zeroizing<[u8; 32]>>,
}

/// A validator's answer as it travels: the encrypted shares and their
/// opening under its statement of the answers' round.
#[derive(Clone, Debug)]
pub struct Answer {
    pub body: Vec<u8>,
    pub opening: Opening,
}

/// One validator's answer, opened to a judge: the owner's coins and hello
/// for that validator beside it. It shows that validator's shares of the
/// mask to whoever reads it.
#[derive(Clone, Debug)]
pub struct Shown {
    pub validator: usize,
    coins: [u8; 32],
    hello: Hello,
    answer: Answer,
}

/// What an answer is measured against: the field, f and its length in
/// elements.
#[derive(Clone, Copy)]
pub struct Terms {
    pub k: Field,
    pub f: usize,
    pub len: usize,
}

/// What the chain has on record about a ticket's answers: the validators'
/// statements, the round of the answers and the ticket's contact.
#[derive(Clone, Copy)]
pub struct Record<'a> {
    pub roots: &'a Roots,
    pub round: u64,
    pub contact: &'a Hash,
}

#[cfg(test)]
impl Shown {
    /// The answer with a bit of its body changed.
    pub fn changed(mut self) -> Self {
        self.answer.body[0] ^= 1;
        self
    }
    /// The same answer shown with other coins, and with the ciphertext they
    /// make if `swap`: an owner's attempt to have it decrypt to something
    /// its validator did not say.
    pub fn with_coins(mut self, roster: &Roster, coins: [u8; 32], swap: bool) -> Self {
        self.coins = coins;
        if swap {
            self.hello.ciphertext = kem::encapsulate(&roster.keys[self.validator], coins)
                .0
                .as_ref()
                .to_vec()
        }
        self
    }
}

/// Evidence that a validator answered an owner wrongly. If its answer holds
/// a value outside the field that is all of it. Otherwise 2f + 1 other
/// validators' answers lie on one polynomial of degree f and the accused's
/// does not. Those answers show the whole mask: with the published string,
/// the owner's order and its pad. An owner that has not posted yet loses a
/// ticket by showing it and nothing else.
#[derive(Clone, Debug)]
pub struct WrongAnswer {
    pub accused: Shown,
    pub others: Vec<Shown>,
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
    (len * width(k)).div_ceil(8)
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
        Ok(Self {
            ticket,
            keys,
            header,
        })
    }
    /// The order's bytes: header and public fields.
    pub fn order(&self, payload: &[u8]) -> Vec<u8> {
        [&self.header, payload].concat()
    }
    pub fn payload<'a>(&self, order: &'a [u8]) -> Option<&'a [u8]> {
        order.strip_prefix(&self.header[..])
    }
    /// The path to the contact fixes the validator's place.
    fn leaf(&self, ciphertext: &[u8]) -> Hash {
        merkle::leaf(&[&self.header, ciphertext].concat())
    }
    /// The owner's messages to the validators, and its side of the channel.
    /// `coins` supplies fresh encapsulation randomness; a simulation passes
    /// a seeded stream.
    pub fn hello(&self, coins: &mut dyn FnMut() -> [u8; 32]) -> (Channel, Vec<Hello>) {
        let coins: Vec<_> = self.keys.iter().map(|_| Zeroizing::new(coins())).collect();
        let (cts, secrets): (Vec<_>, Vec<_>) = self
            .keys
            .iter()
            .zip(&coins)
            .map(|(key, r)| {
                let (ct, ss) = kem::encapsulate(key, **r);
                (ct.as_ref().to_vec(), Zeroizing::new(ss))
            })
            .unzip();
        let leaves = cts.iter().map(|c| self.leaf(c)).collect();
        let tree = Tree::new(leaves).expect("at least one validator");
        let hellos = cts
            .into_iter()
            .enumerate()
            .map(|(j, ciphertext)| Hello {
                ciphertext,
                path: tree.path(j as u32).unwrap(),
            })
            .collect();
        (
            Channel {
                contact: tree.root(),
                secrets,
                coins,
            },
            hellos,
        )
    }
    /// Validator j's shares under the shared secret, or back.
    fn crypt(&self, ss: &[u8], contact: &Hash, j: usize, body: &mut [u8]) {
        let mut stream = Zeroizing::new(vec![0u8; body.len()]);
        shake256(
            &[
                b"pqtr/frel/v4/answer",
                ss,
                &self.header,
                contact,
                &(j as u32).to_le_bytes(),
            ],
            &mut stream,
        );
        for (a, b) in body.iter_mut().zip(stream.iter()) {
            *a ^= b
        }
    }
    /// The place of a validator's one answer for this ticket and contact.
    pub fn address(&self, contact: &Hash) -> Address {
        Address {
            session: sha3_256(&[b"pqtr/frel/v4/answers", &self.header, contact]),
            kind: 0,
            to: self.ticket.index,
            index: 0,
        }
    }
    fn on_record(&self, j: usize, contact: &Hash, hello: &Hello) -> bool {
        let count = self.keys.len() as u32;
        hello.path.index == j as u32
            && hello
                .path
                .verify(contact, count, self.leaf(&hello.ciphertext))
    }
    /// Validator j's answer to a hello, given the contact the chain has on
    /// record for the ticket. The caller checks that the reservation is
    /// final and acknowledged, and registers the answer at
    /// [Roster::address] in its transcript.
    pub fn answer(
        &self,
        k: Field,
        j: usize,
        sk: &kem::MlKem768PrivateKey,
        contact: &Hash,
        hello: &Hello,
        shares: &[u32],
    ) -> Result<Vec<u8>, Bad> {
        if !self.on_record(j, contact, hello) {
            return Err(Bad::Contact);
        }
        let ct =
            kem::MlKem768Ciphertext::try_from(&hello.ciphertext[..]).map_err(|_| Bad::Encoding)?;
        let ss = Zeroizing::new(kem::decapsulate(sk, &ct));
        let mut body = pack(shares, width(k));
        self.crypt(ss.as_ref(), contact, j, &mut body);
        Ok(body)
    }
    /// Whether an answer is validator j's: it opens under j's statement of
    /// the answers' `round`. Whatever does not is no answer.
    pub fn is_from(&self, on: Record, j: usize, answer: &Answer) -> bool {
        on.roots.readable(
            j as u32,
            on.round,
            &self.address(on.contact),
            &answer.body,
            &answer.opening,
        )
    }
    fn open(
        &self,
        k: Field,
        ss: &[u8],
        contact: &Hash,
        j: usize,
        body: &[u8],
        len: usize,
    ) -> Option<Row> {
        let mut plain = Zeroizing::new(body.to_vec());
        if plain.len() != answer_bytes(k, len) {
            return None;
        }
        self.crypt(ss, contact, j, &mut plain);
        let values = unpack(&plain, width(k), len);
        // Exact: spare bits are zero.
        (values.iter().all(|&v| v < k.p) && pack(&values, width(k)) == *plain).then_some(values)
    }
    /// The owner's reading of validator j's answer: None if it is not `len`
    /// field elements.
    pub fn read(
        &self,
        k: Field,
        ch: &Channel,
        j: usize,
        answer: &Answer,
        len: usize,
    ) -> Option<Row> {
        self.open(k, &ch.secrets[j][..], &ch.contact, j, &answer.body, len)
    }
    /// The owner's evidence against `accused`, from the answers it holds
    /// and the validators whose answers it found right. None if there is no
    /// answer of the accused, or too few right ones to show it wrong.
    pub fn accuse(
        &self,
        t: Terms,
        ch: &Channel,
        hellos: &[Hello],
        answers: &[Option<Answer>],
        accused: usize,
        right: &[usize],
    ) -> Option<WrongAnswer> {
        let show = |j: usize| {
            Some(Shown {
                validator: j,
                coins: *ch.coins[j],
                hello: hellos[j].clone(),
                answer: answers[j].clone()?,
            })
        };
        let shown = show(accused)?;
        if self.read(t.k, ch, accused, &shown.answer, t.len).is_none() {
            return Some(WrongAnswer {
                accused: shown,
                others: vec![],
            });
        }
        let others = right
            .iter()
            .filter_map(|&j| show(j))
            .take(2 * t.f + 1)
            .collect::<Vec<_>>();
        (others.len() == 2 * t.f + 1).then_some(WrongAnswer {
            accused: shown,
            others,
        })
    }
    /// What a shown answer says: None if it is not that validator's answer
    /// to this ticket's contact, Some(None) if it holds no field elements.
    fn shown(&self, on: Record, t: Terms, s: &Shown) -> Option<Option<Row>> {
        let j = s.validator;
        let (ct, ss) = kem::encapsulate(self.keys.get(j)?, s.coins);
        let right = ct.as_ref()[..] == s.hello.ciphertext[..]
            && self.on_record(j, on.contact, &s.hello)
            && self.is_from(on, j, &s.answer);
        right.then(|| self.open(t.k, &ss, on.contact, j, &s.answer.body, t.len))
    }
    /// The validator this evidence convicts, judged from the chain's record
    /// alone: the ticket's contact and the statements of the answers' round.
    /// At most f of the 2f + 1 others are corrupt, so f + 1 honest ones fix
    /// the polynomial, and an honest answer lies on it.
    pub fn convicts(&self, on: Record, t: Terms, e: &WrongAnswer) -> Option<usize> {
        let Terms { k, f, .. } = t;
        let j = e.accused.validator;
        let Some(values) = self.shown(on, t, &e.accused)? else {
            return Some(j);
        };
        let mut seen = std::collections::BTreeSet::from([j]);
        if e.others.len() != 2 * f + 1 || !e.others.iter().all(|o| seen.insert(o.validator)) {
            return None;
        }
        let rows: Vec<Row> = e
            .others
            .iter()
            .map(|o| self.shown(on, t, o)?)
            .collect::<Option<_>>()?;
        let xs: Row = e.others.iter().map(|o| o.validator as u32 + 1).collect();
        let code = Code::on(k, &xs, f);
        let at = k.lagrange(&xs[..f + 1], j as u32 + 1);
        let mut off = false;
        for (q, &v) in values.iter().enumerate() {
            let column: Row = rows.iter().map(|r| r[q]).collect();
            code.checked(&column)?;
            off |= k.dot(&at, &column[..f + 1]) != v
        }
        off.then_some(j)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frel_pack_roundtrip() {
        for width in [3, 13, 19] {
            let vals: Row = (0..37)
                .map(|i| (i * 2654435761u64 % (1 << width)) as u32)
                .collect();
            assert_eq!(unpack(&pack(&vals, width), width, vals.len()), vals);
        }
    }

    /// Every string of the right length with zero spare bits is one order,
    /// and order = public + mask.
    #[test]
    fn frel_every_payload_is_an_order() {
        for (price_bits, digit, bits) in [(2, 4, 0), (2, 1, 2), (3, 2, 1), (5, 2, 2)] {
            let s = Shape {
                price_bits,
                digit,
                bits,
            };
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
