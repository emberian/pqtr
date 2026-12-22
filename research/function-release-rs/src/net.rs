//! Authenticated messages, on the workspace's round transcripts
//! (`pqtr_core::auth`). A validator registers everything it sends in a round,
//! posts and private messages alike, in one transcript, and signs one
//! statement that carries the transcript's root. A deployment puts that root
//! in the validator's vote; no vote is implemented here, so each statement
//! has a signature of its own and an empty context.
//!
//! The board keeps the first validly signed statement per validator and
//! round. Another one for the same round convicts its signer and changes
//! nothing. A reader acts on a message only if it is readable: every value
//! canonical, and it opens under the root on record for its sender and
//! round. A forged message is unreadable and blames nobody; a sender with no
//! statement on record has sent nothing.
//!
//! Statement rounds stand for block heights and never repeat for one
//! validator key: a board starts at a base of its own ([Board::new]).
use libcrux_ml_kem::mlkem768 as kem;
use pqtr_core::{
    Hash,
    auth::{
        Address, Admission, Closed, Delivery, Evidence, Handle, Opening, PUBLIC, Proof, Roots,
        Signed, Statement, Transcript,
    },
    sha3_256, shake256,
    sig::{self, SigningKey, VerifyKey},
};
use std::collections::HashMap;
use std::sync::Mutex;

pub type Pid = usize;

/// One message: a public post (`to == None`) or a private one. `slot`
/// numbers it inside its round as the protocol fixes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Item {
    pub to: Option<Pid>,
    pub slot: u32,
    pub label: &'static str,
    pub index: u32,
    pub body: Vec<u32>,
}

impl Item {
    pub fn post(slot: usize, label: &'static str, index: usize, body: Vec<u32>) -> Self {
        Self {
            to: None,
            slot: slot as u32,
            label,
            index: index as u32,
            body,
        }
    }
    /// The message's place: the session with label and index folded in, the
    /// round, the recipient and the slot.
    pub fn address(&self, session: &Hash, round: u32) -> Address {
        Address {
            session: sha3_256(&[
                b"pqtr/frel/v4/address",
                session,
                &self.index.to_le_bytes(),
                self.label.as_bytes(),
            ]),
            kind: round,
            to: self.to.map_or(PUBLIC, |t| t as u32),
            index: self.slot,
        }
    }
    fn bytes(&self) -> Vec<u8> {
        self.body.iter().flat_map(|x| x.to_le_bytes()).collect()
    }
}

/// A message with its opening: the unit that travels.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub round: u32,
    pub from: Pid,
    pub item: Item,
    pub opening: Opening,
}

/// Everything one party sent in one round, with its signed statement.
pub struct Committed {
    pub signed: Signed,
    pub items: Vec<Item>,
    round: u32,
    source: Source,
}

enum Source {
    Round(Box<Closed>, Vec<Handle>),
    /// A tree no transcript makes: a corrupt party's.
    Listed(Vec<Opening>),
}

impl Committed {
    pub fn message(&self, i: usize) -> Message {
        Message {
            round: self.round,
            from: self.signed.statement.validator as Pid,
            item: self.items[i].clone(),
            opening: match &self.source {
                Source::Round(closed, handles) => closed.opening(handles[i]).unwrap(),
                Source::Listed(openings) => openings[i].clone(),
            },
        }
    }
    /// What a reader needs beside the messages to check all posts of the
    /// round at once, or all messages to one recipient.
    pub fn delivery(&self, to: Option<Pid>) -> Option<Delivery> {
        match &self.source {
            Source::Round(closed, _) => closed.delivery(to.map_or(PUBLIC, |t| t as u32)),
            Source::Listed(_) => Some(Delivery {
                salt: None,
                group: None,
                other: None,
            }),
        }
    }
}

/// ML-DSA-65 keys of every validator. In a deployment each party holds only
/// its own signing key and the registry holds the verifying keys; this
/// single-process simulation keeps them together and signs for a party only
/// when that party's program (or the adversary, for a corrupt party) asks.
/// Signing is deterministic, so a cache of signatures by digest changes no
/// output.
pub struct Pki {
    keys: Vec<(VerifyKey, SigningKey)>,
    seeds: Vec<[u8; 32]>,
    signed: Mutex<HashMap<(Pid, Hash), Vec<u8>>>,
}

impl Pki {
    pub fn new(seed: &Hash, n: usize) -> Self {
        let seeds: Vec<[u8; 32]> = (0..n)
            .map(|i| sha3_256(&[b"pqtr/frel/v1/pki", seed, &(i as u64).to_le_bytes()]))
            .collect();
        Self {
            keys: seeds.iter().map(sig::keygen).collect(),
            seeds,
            signed: Mutex::default(),
        }
    }
    pub fn len(&self) -> usize {
        self.keys.len()
    }
    /// A fresh copy of party i's signing key, for components that own one
    /// (an admission acknowledger).
    pub fn signing_key(&self, i: Pid) -> SigningKey {
        sig::keygen(&self.seeds[i]).1
    }
    pub fn verifying_key(&self, i: Pid) -> VerifyKey {
        self.keys[i].0.clone()
    }
    pub fn sign(&self, statement: Statement) -> Signed {
        let from = statement.validator as Pid;
        let digest = statement.digest();
        let mut cache = self.signed.lock().unwrap();
        if let Some(s) = cache.get(&(from, digest)) {
            return Signed {
                statement,
                signature: s.clone(),
            };
        }
        drop(cache);
        let signed = Signed::sign(statement, &self.keys[from].1);
        cache = self.signed.lock().unwrap();
        cache.insert((from, digest), signed.signature.clone());
        signed
    }
}

/// The key that a party's private messages on the board are sealed to, from
/// a secret of the party.
pub fn relay_key(secret: &[u8; 32]) -> kem::MlKem768KeyPair {
    let mut coins = [0; 64];
    shake256(&[b"pqtr/frel/v4/relay-key", secret], &mut coins);
    kem::generate_key_pair(coins)
}
/// Bytes as 16-bit words, and back.
pub fn to_words(bytes: &[u8]) -> Vec<u32> {
    bytes
        .chunks(2)
        .map(|c| u32::from(c[0]) | u32::from(c[1]) << 8)
        .collect()
}
pub fn to_bytes(words: &[u32]) -> Vec<u8> {
    words
        .iter()
        .flat_map(|&w| (w as u16).to_le_bytes())
        .collect()
}
/// Field elements for the holder of `key` alone, as 16-bit words: a KEM
/// ciphertext and the elements under a keystream that names the place.
/// `coins` are the sender's.
pub fn seal(at: &[u8], key: &kem::MlKem768PublicKey, coins: [u8; 32], body: &[u32]) -> Vec<u32> {
    let (ct, ss) = kem::encapsulate(key, coins);
    let mut out = to_words(ct.as_ref());
    let plain = body.iter().flat_map(|x| [x & 0xffff, x >> 16]);
    out.extend(
        plain
            .zip(words(at, &ss, 2 * body.len()))
            .map(|(a, b)| a ^ b),
    );
    out
}
/// What the holder reads of it: None if it is not `len` elements below p.
pub fn unseal(
    at: &[u8],
    key: &kem::MlKem768KeyPair,
    sealed: &[u32],
    len: usize,
    p: u32,
) -> Option<Vec<u32>> {
    let (head, tail) = sealed.split_at_checked(544)?;
    let ct = kem::MlKem768Ciphertext::try_from(&to_bytes(head)[..]).ok()?;
    let ss = kem::decapsulate(key.private_key(), &ct);
    let plain: Vec<u32> = tail
        .iter()
        .zip(words(at, &ss, tail.len()))
        .map(|(a, b)| a ^ b)
        .collect();
    let body: Vec<u32> = plain
        .chunks(2)
        .map(|c| c.iter().rev().fold(0, |x, w| x << 16 | w))
        .collect();
    (tail.len() == 2 * len && body.iter().all(|&x| x < p)).then_some(body)
}
fn words(at: &[u8], ss: &[u8], count: usize) -> Vec<u32> {
    let mut stream = vec![0u8; 2 * count];
    shake256(&[b"pqtr/frel/v4/relay", ss, at], &mut stream);
    to_words(&stream)
}

/// The public board: every validator's statement of every round.
pub struct Board {
    pub roots: Roots,
    base: u64,
    /// What convicts a validator that signed two statements for a round.
    pub evidence: Vec<Evidence>,
}

impl Board {
    /// A board whose round r is statement round `base + r`.
    pub fn new(pki: &Pki, base: u64) -> Self {
        Self {
            roots: Roots::new(pki.keys.iter().map(|k| k.0.clone()).collect()),
            base,
            evidence: vec![],
        }
    }
    pub fn at(&self, round: u32) -> u64 {
        self.base + u64::from(round)
    }
    pub fn post(&mut self, signed: Signed) {
        if let Admission::Conflict(e) = self.roots.admit(signed) {
            self.evidence.push(*e)
        }
    }
    /// The root `from` signed for `round`.
    pub fn root(&self, round: u32, from: Pid) -> Option<Hash> {
        Some(
            self.roots
                .signed(from as u32, self.at(round))?
                .statement
                .root,
        )
    }
    /// Register a party's messages of one round, close it and sign. `seed`
    /// salts the private ones: a secret of the sender, or anything when
    /// there are none.
    pub fn commit(
        &self,
        pki: &Pki,
        session: &Hash,
        round: u32,
        from: Pid,
        items: Vec<Item>,
        seed: Hash,
    ) -> Committed {
        let mut t = Transcript::new(from as u32, self.at(round), seed);
        let handles = items
            .iter()
            .map(|i| {
                t.register(i.address(session, round), &i.bytes())
                    .expect("one message per place")
            })
            .collect();
        let closed = t.close([0; 32]);
        Committed {
            signed: pki.sign(closed.statement()),
            items,
            round,
            source: Source::Round(Box::new(closed), handles),
        }
    }
    /// A corrupt party's posts, which may hold two at one place: a
    /// [Transcript] refuses that, a hand-made tree does not.
    pub fn commit_any(
        &self,
        pki: &Pki,
        session: &Hash,
        round: u32,
        from: Pid,
        items: Vec<Item>,
    ) -> Committed {
        let bodies: Vec<_> = items
            .iter()
            .map(|i| (i.address(session, round), i.bytes()))
            .collect();
        let list: Vec<_> = bodies.iter().map(|(a, b)| (*a, &b[..])).collect();
        let empty = Delivery {
            salt: None,
            group: None,
            other: None,
        };
        let (root, openings) = empty.openings(from as u32, PUBLIC, &list).expect("posts");
        let statement = Statement {
            validator: from as u32,
            round: self.at(round),
            root,
            context: [0; 32],
        };
        Committed {
            signed: pki.sign(statement),
            items,
            round,
            source: Source::Listed(openings),
        }
    }
    pub fn readable(&self, session: &Hash, m: &Message, p: u32) -> bool {
        m.item.body.iter().all(|&x| x < p)
            && self.roots.readable(
                m.from as u32,
                self.at(m.round),
                &m.item.address(session, m.round),
                &m.item.bytes(),
                &m.opening,
            )
    }
    /// All of one sender's posts of a round, in order: readable when they
    /// rebuild its signed root, i.e. when every opening would hold.
    pub fn readable_all(
        &self,
        session: &Hash,
        round: u32,
        from: Pid,
        items: &[Item],
        delivery: &Delivery,
        p: u32,
    ) -> bool {
        let Some(root) = self.root(round, from) else {
            return false;
        };
        if items
            .iter()
            .any(|i| i.to.is_some() || i.body.iter().any(|&x| x >= p))
        {
            return false;
        }
        let bodies: Vec<_> = items
            .iter()
            .map(|i| (i.address(session, round), i.bytes()))
            .collect();
        let list: Vec<_> = bodies.iter().map(|(a, b)| (*a, &b[..])).collect();
        delivery
            .openings(from as u32, PUBLIC, &list)
            .is_some_and(|o| o.0 == root)
    }
    /// Whether these are a sender's posts of a round, all of them, and at
    /// the places (slot, label, index) that the protocol gives: exactly one
    /// value per place. A post read by its own opening would leave room for
    /// another at the same place under the same root, and its author could
    /// choose later which one to show.
    pub fn whole(
        &self,
        session: &Hash,
        round: u32,
        from: Pid,
        items: &[Item],
        delivery: Option<Delivery>,
        places: &[(u32, &str, u32)],
        p: u32,
    ) -> bool {
        items
            .iter()
            .map(|i| (i.slot, i.label, i.index))
            .eq(places.iter().copied())
            && delivery.is_some_and(|d| self.readable_all(session, round, from, items, &d, p))
    }
    /// A readable message as evidence for anyone who holds its sender's key.
    pub fn proof(&self, session: &Hash, m: &Message) -> Option<Proof> {
        self.roots.proof(
            m.from as u32,
            self.at(m.round),
            &m.item.address(session, m.round),
            &m.item.bytes(),
            &m.opening,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const P: u32 = 8191;
    const S: Hash = [9; 32];

    fn round(b: &Board, pki: &Pki, from: Pid, values: &[u32]) -> Committed {
        let items = values
            .iter()
            .enumerate()
            .map(|(i, &v)| Item::post(i, "x", i, vec![v]))
            .collect();
        b.commit(pki, &S, 1, from, items, [0; 32])
    }

    #[test]
    fn frel_forged_post_is_unreadable() {
        let pki = Pki::new(&[1; 32], 3);
        let mut board = Board::new(&pki, 7);
        let honest = round(&board, &pki, 0, &[5, 6, 7]);
        let all = |b: &Board, items: &[Item]| {
            b.readable_all(&S, 1, 0, items, &honest.delivery(None).unwrap(), P)
        };
        // Someone else's statement in 0's name arrives first: it is ignored.
        let mut early = round(&board, &pki, 2, &[5, 9, 7]).signed;
        early.statement.validator = 0;
        board.post(early);
        board.post(honest.signed.clone());
        let m = honest.message(1);
        assert!(board.readable(&S, &m, P) && all(&board, &honest.items));
        let mut tampered = honest.items.clone();
        tampered[2].body[0] = 9;
        assert!(!all(&board, &tampered) && !all(&board, &honest.items[..2]));
        // Changed value under the honest opening.
        let mut bad = m.clone();
        bad.item.body[0] = 9;
        assert!(!board.readable(&S, &bad, P));
        // A forger's own tree, signed with its own key, claiming party 0.
        let forged = round(&board, &pki, 2, &[5, 9, 7]);
        let mut f = forged.message(1);
        f.from = 0;
        assert!(!board.readable(&S, &f, P));
        // A second statement of 0 itself convicts it and does not replace
        // its first.
        assert!(board.evidence.is_empty());
        board.post(round(&board, &pki, 0, &[1, 1, 1]).signed);
        assert!(board.readable(&S, &m, P));
        let keys: Vec<_> = (0..3).map(|i| pki.verifying_key(i)).collect();
        assert_eq!(
            board
                .evidence
                .iter()
                .map(|e| e.convicts(&keys))
                .collect::<Vec<_>>(),
            [Some(0)]
        );
        // Another round, slot, label, index or session.
        for change in 0..4 {
            let mut r = m.clone();
            match change {
                0 => r.round = 2,
                1 => r.item.slot = 0,
                2 => r.item.label = "y",
                _ => r.item.index = 0,
            }
            assert!(!board.readable(&S, &r, P));
        }
        assert!(!board.readable(&[8; 32], &m, P));
        // Non-canonical values are unreadable even when committed.
        let wide = round(&board, &pki, 1, &[P]);
        board.post(wide.signed.clone());
        assert!(!board.readable(&S, &wide.message(0), P));
        assert!(!board.readable_all(&S, 1, 1, &wide.items, &wide.delivery(None).unwrap(), P));
    }

    #[test]
    fn frel_bad_root_signature_silences() {
        let pki = Pki::new(&[1; 32], 2);
        for mutate in 0..3 {
            let mut board = Board::new(&pki, 0);
            let c = round(&board, &pki, 0, &[1, 2]);
            let mut s = c.signed.clone();
            match mutate {
                0 => s.signature[10] ^= 1,
                1 => {
                    s.signature = pki
                        .sign(Statement {
                            round: 2,
                            ..s.statement
                        })
                        .signature
                }
                _ => {
                    s.signature = pki
                        .sign(Statement {
                            validator: 1,
                            ..s.statement
                        })
                        .signature
                }
            }
            board.post(s);
            assert!(!board.readable(&S, &c.message(0), P));
            assert!(!board.readable_all(&S, 1, 0, &c.items, &c.delivery(None).unwrap(), P));
        }
    }

    /// Two bodies at one place under one root convict their author.
    #[test]
    fn frel_two_posts_at_one_place_convict() {
        let pki = Pki::new(&[1; 32], 2);
        let mut board = Board::new(&pki, 0);
        let items = [4, 5].map(|v| Item::post(0, "x", 0, vec![v])).to_vec();
        let c = board.commit_any(&pki, &S, 1, 1, items);
        board.post(c.signed.clone());
        let [a, b] = [0, 1].map(|i| board.proof(&S, &c.message(i)).unwrap());
        let keys: Vec<_> = (0..2).map(|i| pki.verifying_key(i)).collect();
        assert_eq!(Evidence::double_message(&a, &b).convicts(&keys), Some(1));
        assert_eq!(Evidence::double_message(&a, &a).convicts(&keys), None);
        // Each opens by itself; read as a whole neither counts.
        assert!(board.readable(&S, &c.message(0), P) && board.readable(&S, &c.message(1), P));
        let whole = |items: &[Item], places: &[_]| {
            board.whole(&S, 1, 1, items, c.delivery(None), places, P)
        };
        assert!(!whole(&c.items[..1], &[(0, "x", 0)]) && !whole(&c.items[1..], &[(0, "x", 0)]));
        assert!(!whole(&c.items, &[(0, "x", 0)]));
        assert!(whole(&c.items, &[(0, "x", 0), (0, "x", 0)]));
    }
}
