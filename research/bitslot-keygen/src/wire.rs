//! One finalized root per (session, round, sender). A singleton broadcast
//! has an empty path. Private slots are dense in receiver order, so the
//! leaf index need not be sent. The same lookup serves replay and delivery.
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
use std::collections::BTreeMap;

pub fn fresh() -> Hash {
    let mut b = [0; 32];
    getrandom::fill(&mut b).unwrap();
    b
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Kind {
    Bits,
    Quotient,
    MissingBits,
    MissingQuotient,
    RepairBits,
    RepairQuotient,
    Answers,
    Combined,
    Complaint,
    Commit,
    Projection,
    ProjectionComplaint,
    Open,
    Slice,
    Claim,
    Confirm,
}

#[derive(Clone)]
pub struct Message {
    pub body: Vec<u8>,
    pub path: Path,
}

pub const PUBLIC: usize = u16::MAX as usize;
const CTX: &[u8] = b"pqtr/bitslot/v2/root";
fn id(i: usize) -> [u8; 2] {
    u16::try_from(i).unwrap().to_le_bytes()
}

#[derive(Clone)]
struct Root {
    hash: Hash,
    count: u32,
    signature: Vec<u8>,
}

pub struct Board {
    pub session: Hash,
    keys: Vec<sig::VerifyKey>,
    roots: BTreeMap<(Kind, usize), Root>,
    pub public: usize,
    pub private: Vec<usize>,
}

impl Board {
    pub fn new(keys: Vec<sig::VerifyKey>) -> Self {
        Self {
            session: fresh(),
            private: vec![0; keys.len()],
            keys,
            roots: BTreeMap::new(),
            public: 0,
        }
    }
    fn leaf(&self, kind: Kind, sender: usize, to: usize, body: &[u8]) -> Hash {
        keccak(&[
            b"bitslot/v2/leaf",
            &self.session,
            &[kind as u8],
            &id(sender),
            &id(to),
            body,
        ])
    }
    fn digest(&self, kind: Kind, sender: usize, count: u32, hash: &Hash) -> Hash {
        keccak(&[
            CTX,
            &self.session,
            &[kind as u8],
            &id(sender),
            &count.to_le_bytes(),
            hash,
        ])
    }
    // Verify once on admission. Only the finalized record is consulted
    // by readers, never a purported root supplied with the message.
    fn admit(&mut self, kind: Kind, sender: usize, root: Root) -> bool {
        let Some(vk) = self.keys.get(sender) else {
            return false;
        };
        if self.roots.contains_key(&(kind, sender))
            || !vk.verify(
                CTX,
                &self.digest(kind, sender, root.count, &root.hash),
                &root.signature,
            )
        {
            return false;
        }
        self.roots.insert((kind, sender), root);
        true
    }

    pub fn record(&self, kind: Kind, sender: usize) -> Hash {
        let root = &self.roots[&(kind, sender)];
        self.digest(kind, sender, root.count, &root.hash)
    }

    pub fn readable(&self, kind: Kind, sender: usize, to: usize, msg: &Message) -> bool {
        let Some(root) = self.roots.get(&(kind, sender)) else {
            return false;
        };
        msg.path.verify(
            &root.hash,
            root.count,
            self.leaf(kind, sender, to, &msg.body),
        )
    }

    fn seal(
        &self,
        kind: Kind,
        sender: usize,
        key: &sig::SigningKey,
        entries: Vec<(usize, Vec<u8>)>,
    ) -> (Root, Vec<Message>) {
        let tree = Tree::new(
            entries
                .iter()
                .map(|(to, b)| self.leaf(kind, sender, *to, b))
                .collect(),
        )
        .unwrap();
        let hash = tree.root();
        let count = entries.len() as u32;
        let signature = key.sign(CTX, &self.digest(kind, sender, count, &hash));
        let msgs = entries
            .into_iter()
            .enumerate()
            .map(|(i, (_, body))| Message {
                body,
                path: tree.path(i as u32).unwrap(),
            })
            .collect();
        (
            Root {
                hash,
                count,
                signature,
            },
            msgs,
        )
    }

    pub fn publish(
        &mut self,
        kind: Kind,
        sender: usize,
        key: &sig::SigningKey,
        entries: Vec<(usize, Vec<u8>)>,
    ) -> Vec<Message> {
        let private = matches!(kind, Kind::Bits | Kind::Quotient | Kind::Slice);
        let (root, msgs) = self.seal(kind, sender, key, entries);
        self.public += root.signature.len();
        // The public board can derive a singleton root and count from
        // the slot itself. The private tree has exactly n leaves.
        if private {
            self.public += 32;
        } else if msgs.len() > 1 {
            self.public += 36;
        }
        for (i, msg) in msgs.iter().enumerate() {
            let bytes = msg.body.len() + 32 * msg.path.siblings.len();
            if private {
                self.private[i] += bytes;
            } else {
                self.public += bytes + if msgs.len() > 1 { 4 } else { 0 };
            }
        }
        assert!(self.admit(kind, sender, root));
        msgs
    }

    pub fn post(
        &mut self,
        kind: Kind,
        sender: usize,
        key: &sig::SigningKey,
        body: Vec<u8>,
    ) -> Message {
        let msg = self
            .publish(kind, sender, key, vec![(PUBLIC, body)])
            .pop()
            .unwrap();
        assert!(self.readable(kind, sender, PUBLIC, &msg));
        msg
    }

    /// Sparse complaint and repair rounds. The first two body bytes
    /// identify the subject. Every entry gets its own authentication path.
    pub fn notices(
        &mut self,
        kind: Kind,
        keys: &[sig::SigningKey],
        items: Vec<(usize, Vec<u8>)>,
    ) -> Vec<(usize, Message)> {
        let mut groups = BTreeMap::<usize, Vec<_>>::new();
        for (from, body) in items {
            groups.entry(from).or_default().push((PUBLIC, body));
        }
        let mut result = vec![];
        for (from, items) in groups {
            for msg in self.publish(kind, from, &keys[from], items) {
                if self.readable(kind, from, PUBLIC, &msg) {
                    result.push((from, msg));
                }
            }
        }
        result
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
    pub packets: Vec<Vec<u8>>,
}

pub fn commit(
    board: &mut Board,
    kind: Kind,
    dealer: usize,
    key: &sig::SigningKey,
    rows: Vec<Vec<u8>>,
) -> Deal {
    let entries = rows.into_iter().enumerate().collect();
    let packets = board
        .publish(kind, dealer, key, entries)
        .into_iter()
        .map(|mut msg| {
            msg.body.extend(msg.path.siblings.into_iter().flatten());
            msg.body
        })
        .collect();
    Deal { packets }
}

pub fn size(p: Params, kind: Kind, dealer: usize, v: usize) -> usize {
    if crate::seeded::free(p, dealer, v) {
        return 32 + 32 * p.n.next_power_of_two().ilog2() as usize;
    }
    32 + 32 * p.n.next_power_of_two().ilog2() as usize
        + match kind {
            Kind::Bits => p.bits() * 3 / 2 + (p.l + 1) * EXT_BYTES,
            Kind::Quotient => (p.m + 1) * EXT_BYTES,
            _ => unreachable!(),
        }
}

pub fn read(
    p: Params,
    kind: Kind,
    dealer: usize,
    v: usize,
    board: &Board,
    packet: &[u8],
) -> Option<Row> {
    if packet.len() != size(p, kind, dealer, v) {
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
    let msg = Message {
        body: body.to_vec(),
        path,
    };
    if !board.readable(kind, dealer, v, &msg) {
        return None;
    }
    if crate::seeded::free(p, dealer, v) {
        return Some(crate::seeded::expand(p, kind, body.try_into().ok()?));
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
    fn bitslot_missing_round_signature() {
        let (mut board, keys) = crate::setup(16);
        let kind = Kind::Complaint;
        for (d, key) in keys.iter().enumerate() {
            let (mut root, msgs) =
                board.seal(kind, d, key, vec![(PUBLIC, vec![1]), (PUBLIC, vec![2])]);
            if d == 7 {
                root.signature.clear();
            }
            assert_eq!(board.admit(kind, d, root.clone()), d != 7);
            for msg in msgs {
                assert_eq!(board.readable(kind, d, PUBLIC, &msg), d != 7);
            }
            assert!(!board.admit(Kind::Open, d, root.clone()));
            root.count += 1;
            assert!(!board.admit(kind, d, root));
        }
    }

    #[test]
    fn bitslot_wire() {
        let p = Params::new(16);
        let (mut board, keys) = crate::setup(p.n);
        let poly = deal(p);
        let mut rows: Vec<_> = pqtr_mpc::sharing::parties(p.n)
            .into_iter()
            .map(|x| evaluate(&poly, x))
            .collect();
        let kind = Kind::Bits;
        let (root, msgs) = board.seal(Kind::Complaint, 3, &keys[3], vec![(1, vec![1])]);
        assert_ne!(board.leaf(kind, 1, 2, &[1]), board.leaf(kind, 3, 2, &[1]));
        let mut bad = root.clone();
        bad.count += 1;
        assert!(!board.admit(Kind::Complaint, 3, bad));
        assert!(!board.admit(Kind::Open, 3, root.clone()));
        let (wrong_id, _) = board.seal(Kind::Complaint, 2, &keys[3], vec![(1, vec![1])]);
        assert!(!board.admit(Kind::Complaint, 3, wrong_id));
        board.session[0] ^= 1;
        assert!(!board.admit(Kind::Complaint, 3, root.clone()));
        board.session[0] ^= 1;
        assert!(board.admit(Kind::Complaint, 3, root.clone()));
        assert!(!board.admit(Kind::Complaint, 3, root));
        assert!(!board.readable(Kind::Complaint, 3, 2, &msgs[0]));
        let msg = commit(
            &mut board,
            kind,
            3,
            &keys[3],
            rows.iter().map(crate::seeded::explicit).collect(),
        );
        let ok = |d, v, b: &[u8]| read(p, kind, d, v, &board, b).is_some();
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
        rows[0].aux.push(K::ONE);
        let long = commit(
            &mut board,
            kind,
            4,
            &keys[4],
            rows.iter().map(crate::seeded::explicit).collect(),
        );
        assert!(read(p, kind, 4, 0, &board, &long.packets[0]).is_none());
        rows[0].aux.pop();
        rows[0].bits[0] = F(3329);
        let msg = commit(
            &mut board,
            kind,
            5,
            &keys[5],
            rows.iter().map(crate::seeded::explicit).collect(),
        );
        assert!(read(p, kind, 5, 0, &board, &msg.packets[0]).is_none());
        assert!(decode(&[0; EXT_BYTES + 1], 1).is_none());
        assert!(decode(&[255; EXT_BYTES], 1).is_none());
    }
}
