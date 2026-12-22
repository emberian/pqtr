//! Private delivery of an owner's shares. One ML-KEM-768 encapsulation per
//! validator to that validator's key for the order's ticket, and a SHAKE
//! pad keyed to the order digest, which covers the header and every KEM
//! ciphertext (route M's wrap, `pqtr-sched/src/linear.rs`). The header
//! starts with construction A's names (`envelope::sealed_to`), so the
//! ticket's holder can sign the order into a `Cell` and the chain admits
//! it under that ticket only.
//!
//! A wrap opens only under its ticket's key: a wrap copied into another
//! ticket's order decapsulates to an unrelated pad. A batch that addresses
//! one KEM ciphertext to the same validator twice is refused before anyone
//! decapsulates, as in route M.
//!
//! On receipt a validator checks the header and that every unpadded value
//! is canonical. A column that fails is a complaint, settled by showing the
//! ticket key (`world`).
use crate::field::Row;
use libcrux_ml_kem::mlkem768 as kem;
use pqtr_core::{Hash, sha3_256, shake256};
use pqtr_sched::{Commitment, PublishedTicketKey, Ticket};
use std::collections::HashSet;
use zeroize::Zeroizing;

pub const KEM: usize = 1088;
const SCHED: &[u8] = b"pqtr/v2/sched";
const NAME: &[u8] = b"pqtr/frel/v1/order";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bad {
    Encoding,
    Key,
    Repeated,
    /// A value outside [0, p) after unpadding.
    Value,
}

/// The validators' keys for one ticket, checked against their records, and
/// the shape of a column.
pub struct Roster {
    keys: Vec<kem::MlKem768PublicKey>,
    header: Vec<u8>,
    p: u32,
    width: usize,
    len: usize,
}

fn pack(values: &[u32], width: usize) -> Vec<u8> {
    let mut out = vec![0u8; (values.len() * width).div_ceil(8)];
    for (i, &v) in values.iter().enumerate() {
        for b in 0..width {
            if v >> b & 1 == 1 {
                let at = i * width + b;
                out[at / 8] |= 1 << (at % 8);
            }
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

impl Roster {
    /// `policy` names everything the column means (field, shape, mode); the
    /// header binds it with the ticket and every member's record and key.
    pub fn new(
        ticket: Ticket,
        members: &[(Commitment, PublishedTicketKey)],
        policy: &[u8],
        p: u32,
        len: usize,
    ) -> Result<Self, Bad> {
        let mut bind = sha3_256(&[b"pqtr/frel/v1/policy", policy]).to_vec();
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
        header.extend(NAME);
        header.extend(sha3_256(&[&bind]));
        header.extend((members.len() as u16).to_le_bytes());
        header.extend((len as u32).to_le_bytes());
        Ok(Self {
            keys,
            header,
            p,
            width: (u32::BITS - p.leading_zeros()) as usize,
            len,
        })
    }
    fn wrap_len(&self) -> usize {
        KEM + (self.len * self.width).div_ceil(8)
    }
    pub fn order_len(&self) -> usize {
        self.header.len() + self.keys.len() * self.wrap_len()
    }
    /// Where validator j's wrap sits in an order.
    #[cfg(test)]
    pub fn wrap_range(&self, j: usize) -> std::ops::Range<usize> {
        let at = self.header.len() + j * self.wrap_len();
        at..at + self.wrap_len()
    }
    fn wrap<'a>(&self, order: &'a [u8], j: usize) -> (&'a [u8], &'a [u8]) {
        let at = self.header.len() + j * self.wrap_len();
        order[at..at + self.wrap_len()].split_at(KEM)
    }
    /// h_o: header and all KEM ciphertexts.
    pub fn digest(&self, order: &[u8]) -> Hash {
        let mut parts: Vec<&[u8]> = vec![b"pqtr/frel/v1/order-digest", &self.header];
        parts.extend((0..self.keys.len()).map(|j| self.wrap(order, j).0));
        sha3_256(&parts)
    }
    fn pad(&self, ss: &[u8], digest: &Hash, j: usize, v: &mut [u8]) {
        let mut p = Zeroizing::new(vec![0u8; v.len()]);
        shake256(
            &[b"pqtr/frel/v1/wrap", ss, digest, &(j as u32).to_le_bytes()],
            &mut p,
        );
        for (a, b) in v.iter_mut().zip(p.iter()) {
            *a ^= b
        }
    }
    /// Seal one column per validator. `coins` supplies fresh encapsulation
    /// randomness; a simulation passes a seeded stream.
    pub fn seal(&self, columns: &[Row], coins: &mut dyn FnMut() -> [u8; 32]) -> Vec<u8> {
        assert_eq!(columns.len(), self.keys.len());
        let encs: Vec<_> = self
            .keys
            .iter()
            .map(|k| {
                let (ct, ss) = kem::encapsulate(k, coins());
                (ct, Zeroizing::new(ss))
            })
            .collect();
        let mut out = self.header.clone();
        for (ct, _) in &encs {
            out.extend_from_slice(ct.as_ref());
            out.resize(out.len() + self.wrap_len() - KEM, 0);
        }
        let digest = self.digest(&out);
        let mut at = self.header.len();
        for (j, ((_, ss), col)) in encs.iter().zip(columns).enumerate() {
            assert_eq!(col.len(), self.len);
            let mut v = Zeroizing::new(pack(col, self.width));
            self.pad(ss.as_ref(), &digest, j, &mut v);
            out[at + KEM..at + self.wrap_len()].copy_from_slice(&v);
            at += self.wrap_len();
        }
        out
    }
    /// Validator j's column, with its key for this ticket.
    pub fn open(&self, order: &[u8], j: usize, sk: &kem::MlKem768PrivateKey) -> Result<Row, Bad> {
        if order.len() != self.order_len() || !order.starts_with(&self.header) {
            return Err(Bad::Encoding);
        }
        let (ct, padded) = self.wrap(order, j);
        let ct = kem::MlKem768Ciphertext::try_from(ct).map_err(|_| Bad::Encoding)?;
        let ss = Zeroizing::new(kem::decapsulate(sk, &ct));
        let mut v = Zeroizing::new(padded.to_vec());
        self.pad(ss.as_ref(), &self.digest(order), j, &mut v);
        let col = unpack(&v, self.width, self.len);
        if col.iter().any(|&x| x >= self.p) {
            return Err(Bad::Value);
        }
        Ok(col)
    }
    /// No KEM ciphertext twice for one validator in a batch.
    pub fn check_batch(rosters: &[&Roster], orders: &[&[u8]]) -> Result<(), Bad> {
        let mut seen = HashSet::new();
        for (r, o) in rosters.iter().zip(orders) {
            if o.len() != r.order_len() {
                return Err(Bad::Encoding);
            }
            for j in 0..r.keys.len() {
                if !seen.insert((j, r.wrap(o, j).0.to_vec())) {
                    return Err(Bad::Repeated);
                }
            }
        }
        Ok(())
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
}
