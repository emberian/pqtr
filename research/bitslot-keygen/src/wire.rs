//! The chain supplies session, message kind and sender slot. Each slot holds
//! at most one finalized body and its ML-DSA signature. Private packet slots
//! have implicit recipient IDs and open under the signed root.
use super::proof::{Params, Row};
use pqtr_core::{
    Hash, keccak,
    merkle::{Path, Tree},
    sig,
};
use pqtr_mpc::{
    ext::{EXT_BYTES, Ext as K},
    field::F,
    ring,
};

pub fn fresh() -> Hash {
    let mut b = [0; 32];
    getrandom::fill(&mut b).unwrap();
    b
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    Bits,
    Quotient,
    Missing,
    Repair,
    Answers,
    Combined,
    Complaint,
    Commit,
    Projection,
    ProjectionComplaint,
    Open,
}

#[derive(Clone)]
pub struct Signed {
    pub body: Vec<u8>,
    pub signature: Vec<u8>,
}

pub struct Board {
    pub session: Hash,
    pub keys: Vec<sig::VerifyKey>,
    pub public: usize,
    pub private: Vec<usize>,
}

fn id(i: usize) -> [u8; 2] {
    (i as u16).to_le_bytes()
}

impl Board {
    fn digest(&self, kind: Kind, sender: usize, body: &[u8]) -> Hash {
        keccak(&[&self.session, &[kind as u8], &id(sender), body])
    }

    pub fn sign(&self, kind: Kind, sender: usize, key: &sig::SigningKey, body: Vec<u8>) -> Signed {
        let signature = key.sign(b"pqtr/bitslot/v1", &self.digest(kind, sender, &body));
        Signed { body, signature }
    }

    pub fn authentic(&self, kind: Kind, sender: usize, msg: &Signed) -> bool {
        self.keys.get(sender).is_some_and(|vk| {
            vk.verify(
                b"pqtr/bitslot/v1",
                &self.digest(kind, sender, &msg.body),
                &msg.signature,
            )
        })
    }

    pub fn post(
        &mut self,
        kind: Kind,
        sender: usize,
        key: &sig::SigningKey,
        body: Vec<u8>,
    ) -> Signed {
        let msg = self.sign(kind, sender, key, body);
        assert!(self.authentic(kind, sender, &msg));
        self.public += msg.body.len() + msg.signature.len();
        msg
    }
}

pub fn encode(v: &[K]) -> Vec<u8> {
    v.iter().flat_map(|x| x.encode()).collect()
}

pub fn decode(bytes: &[u8], count: usize) -> Option<Vec<K>> {
    if bytes.len() != count * EXT_BYTES {
        return None;
    }
    bytes
        .chunks_exact(EXT_BYTES)
        .map(|b| K::decode(b.try_into().unwrap()))
        .collect()
}

pub fn fields(v: &[F]) -> Vec<u8> {
    let mut buf = vec![0; v.len() * 3 / 2];
    ring::encode(v, &mut buf);
    buf
}

pub struct Deal {
    pub root: Signed,
    pub packets: Vec<Vec<u8>>,
}

fn leaf(kind: Kind, dealer: usize, v: usize, body: &[u8]) -> Hash {
    keccak(&[b"bitslot/share", &[kind as u8], &id(dealer), &id(v), body])
}

pub fn commit(
    board: &mut Board,
    kind: Kind,
    dealer: usize,
    key: &sig::SigningKey,
    rows: Vec<Row>,
) -> Deal {
    let mut packets: Vec<_> = rows
        .iter()
        .map(|row| {
            let mut body = fresh().to_vec();
            body.extend(fields(&row.bits));
            body.extend(encode(&row.aux));
            body
        })
        .collect();
    let tree = Tree::new(
        packets
            .iter()
            .enumerate()
            .map(|(v, b)| leaf(kind, dealer, v, b))
            .collect(),
    )
    .unwrap();
    let root = board.post(kind, dealer, key, tree.root().to_vec());
    for (v, b) in packets.iter_mut().enumerate() {
        b.extend(tree.path(v as u32).unwrap().siblings.into_iter().flatten());
        board.private[v] += b.len();
    }
    Deal { root, packets }
}

pub fn size(p: Params, kind: Kind) -> usize {
    32 + 32 * p.n.next_power_of_two().ilog2() as usize
        + match kind {
            Kind::Bits => p.bits() * 3 / 2 + (p.l + 1) * EXT_BYTES,
            Kind::Quotient => (super::proof::M + 1) * EXT_BYTES,
            _ => unreachable!(),
        }
}

pub fn read(
    p: Params,
    kind: Kind,
    dealer: usize,
    v: usize,
    root: &Signed,
    packet: &[u8],
) -> Option<Row> {
    if packet.len() != size(p, kind) {
        return None;
    }
    let path_len = 32 * p.n.next_power_of_two().ilog2() as usize;
    let (body, tail) = packet.split_at(packet.len() - path_len);
    let path = Path {
        index: v as u32,
        siblings: tail
            .chunks_exact(32)
            .map(|b| b.try_into().unwrap())
            .collect(),
    };
    if !path.verify(
        root.body.as_slice().try_into().ok()?,
        p.n as u32,
        leaf(kind, dealer, v, body),
    ) {
        return None;
    }
    let count = if kind == Kind::Bits { p.bits() } else { 0 };
    let mut bits = vec![F(0); count];
    let (base, ext) = body[32..].split_at(count * 3 / 2);
    if !ring::decode_canonical(base, &mut bits) {
        return None;
    }
    let aux = decode(ext, ext.len() / EXT_BYTES)?;
    Some(Row { bits, aux })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proof::{deal, evaluate};
    #[test]
    fn bitslot_wire() {
        let p = Params::new(16);
        let (mut board, keys) = crate::setup(p.n);
        let poly = deal(p);
        let rows: Vec<_> = pqtr_mpc::sharing::parties(p.n)
            .into_iter()
            .map(|x| evaluate(&poly, x))
            .collect();
        let kind = Kind::Bits;
        let msg = commit(&mut board, kind, 3, &keys[3], rows.clone());
        let verify = |k, d, b: &Signed| board.authentic(k, d, b);
        assert!(verify(kind, 3, &msg.root));
        assert!(!verify(Kind::Quotient, 3, &msg.root));
        assert!(!verify(kind, 2, &msg.root));
        let wrong_id = board.sign(kind, 2, &keys[3], msg.root.body.clone());
        assert!(!verify(kind, 3, &wrong_id));
        let mut altered = msg.root.clone();
        altered.body[0] ^= 1;
        assert!(!verify(kind, 3, &altered));
        board.session[0] ^= 1;
        assert!(!board.authentic(kind, 3, &msg.root));
        let ok = |d, v, b: &[u8]| read(p, kind, d, v, &msg.root, b).is_some();
        let mut packet = msg.packets[0].clone();
        assert!(ok(3, 0, &packet));
        assert!(!ok(4, 0, &packet));
        assert!(!ok(3, 1, &packet));
        for i in 0..packet.len() {
            packet[i] ^= 1;
            assert!(!ok(3, 0, &packet));
            packet[i] ^= 1;
        }
        packet.push(0);
        assert!(!ok(3, 0, &packet));
        // Noncanonical field inputs under otherwise authentic roots.
        let mut rows = rows;
        // A malicious dealer can commit to a longer, well-encoded leaf.
        rows[0].aux.push(K::ONE);
        let long = commit(&mut board, kind, 3, &keys[3], rows.clone());
        assert!(read(p, kind, 3, 0, &long.root, &long.packets[0]).is_none());
        rows[0].aux.pop();
        rows[0].bits[0] = F(3329);
        let msg = commit(&mut board, kind, 3, &keys[3], rows);
        assert!(read(p, kind, 3, 0, &msg.root, &msg.packets[0]).is_none());
        assert!(decode(&[0; EXT_BYTES + 1], 1).is_none());
        assert!(decode(&[255; EXT_BYTES], 1).is_none());
    }
}
