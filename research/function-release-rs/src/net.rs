//! Authenticated messages, after pqtr-mpc's round roots (`protocol.rs`,
//! `commit_round`, `readable`). In every round each party builds one Merkle
//! tree over everything it sends in that round, posts and private messages
//! alike, and signs (session, round, sender, leaf count, root) once with
//! ML-DSA-65. The board keeps the first validly signed root per sender and
//! round, so nobody can occupy another party's place on it. A message
//! travels with its path. A reader acts on it only if it is readable: every
//! value canonical, and its leaf opens under the root its sender signed for
//! that round. A forged message is unreadable and blames nobody; a sender
//! with no validly signed root has sent nothing.
//!
//! A reader that receives all of a sender's leaves of a round checks them at
//! once by rebuilding the tree; that is the same rule.
use pqtr_core::{
    Hash,
    merkle::{self, Path, Tree},
    sha3_256,
    sig::{self, SigningKey, VerifyKey},
};
use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

pub type Pid = usize;
const CONTEXT: &[u8] = b"pqtr/frel/v1/round-root";

/// One leaf: a public post (`to == None`) or a private message. `slot`
/// numbers the leaf inside its round as the protocol fixes it.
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
    pub fn leaf(&self, session: &Hash, round: u32, from: Pid) -> Hash {
        let mut b = Vec::with_capacity(96 + 4 * self.body.len());
        b.extend_from_slice(b"pqtr/frel/v1/leaf");
        b.extend_from_slice(session);
        b.extend(round.to_le_bytes());
        b.extend((from as u32).to_le_bytes());
        b.extend(self.to.map_or(u32::MAX, |t| t as u32).to_le_bytes());
        b.extend(self.slot.to_le_bytes());
        b.push(self.label.len() as u8);
        b.extend(self.label.as_bytes());
        b.extend(self.index.to_le_bytes());
        b.extend((self.body.len() as u32).to_le_bytes());
        for x in &self.body {
            b.extend(x.to_le_bytes())
        }
        merkle::leaf(&b)
    }
}

/// A signed round root, as posted on the board.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Root {
    pub round: u32,
    pub from: Pid,
    pub root: Hash,
    pub count: u32,
    pub sig: Vec<u8>,
}

/// A leaf with its path: the unit that travels.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub round: u32,
    pub from: Pid,
    pub item: Item,
    pub path: Path,
}

/// Everything one party committed to in one round.
pub struct Committed {
    pub root: Root,
    pub items: Vec<Item>,
    tree: Tree,
}

impl Committed {
    pub fn message(&self, i: usize) -> Message {
        Message {
            round: self.root.round,
            from: self.root.from,
            item: self.items[i].clone(),
            path: self.tree.path(i as u32).unwrap(),
        }
    }
}

/// ML-DSA-65 keys of every validator. In a deployment each party holds only
/// its own signing key and the registry holds the verifying keys; this
/// single-process simulation keeps them together and signs for a party only
/// when that party's program (or the adversary, for a corrupt party) asks.
/// Signing is deterministic, so a cache of signatures by digest changes no
/// output; so does the cache of verified signatures.
pub struct Pki {
    keys: Vec<(VerifyKey, SigningKey)>,
    seeds: Vec<[u8; 32]>,
    signed: Mutex<HashMap<(Pid, Hash), Vec<u8>>>,
    verified: Mutex<HashSet<Hash>>,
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
            verified: Mutex::default(),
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
    fn digest(session: &Hash, round: u32, from: Pid, count: u32, root: &Hash) -> Hash {
        sha3_256(&[
            CONTEXT,
            session,
            &round.to_le_bytes(),
            &(from as u32).to_le_bytes(),
            &count.to_le_bytes(),
            root,
        ])
    }
    pub fn sign(&self, session: &Hash, round: u32, from: Pid, count: u32, root: &Hash) -> Vec<u8> {
        let d = Self::digest(session, round, from, count, root);
        if let Some(s) = self.signed.lock().unwrap().get(&(from, d)) {
            return s.clone();
        }
        let s = self.keys[from].1.sign(CONTEXT, &d);
        self.signed.lock().unwrap().insert((from, d), s.clone());
        s
    }
    pub fn verify(&self, session: &Hash, r: &Root) -> bool {
        let Some((vk, _)) = self.keys.get(r.from) else {
            return false;
        };
        let d = Self::digest(session, r.round, r.from, r.count, &r.root);
        let key = sha3_256(&[&d, &r.sig]);
        if self.verified.lock().unwrap().contains(&key) {
            return true;
        }
        let ok = vk.verify(CONTEXT, &d, &r.sig);
        if ok {
            self.verified.lock().unwrap().insert(key);
        }
        ok
    }
}

/// Commit to a party's leaves of one round and sign the root.
pub fn commit(pki: &Pki, session: &Hash, round: u32, from: Pid, items: Vec<Item>) -> Committed {
    let leaves: Vec<Hash> = items.iter().map(|i| i.leaf(session, round, from)).collect();
    let tree = Tree::new(leaves).expect("a round with at least one leaf");
    let count = items.len() as u32;
    let root = tree.root();
    Committed {
        root: Root {
            round,
            from,
            root,
            count,
            sig: pki.sign(session, round, from, count, &root),
        },
        items,
        tree,
    }
}

/// The public board of one session: for each (round, sender) the first root
/// posted with that sender's valid signature. Anything else is ignored.
#[derive(Default)]
pub struct Board {
    roots: HashMap<(u32, Pid), Root>,
}

impl Board {
    pub fn post(&mut self, pki: &Pki, session: &Hash, r: Root) {
        if pki.verify(session, &r) {
            self.roots.entry((r.round, r.from)).or_insert(r);
        }
    }
    /// The root `from` signed for `round`.
    pub fn signed(&self, round: u32, from: Pid) -> Option<(Hash, u32)> {
        let r = self.roots.get(&(round, from))?;
        Some((r.root, r.count))
    }
    pub fn readable(&self, session: &Hash, m: &Message, p: u32) -> bool {
        m.item.body.iter().all(|&x| x < p)
            && self
                .signed(m.round, m.from)
                .is_some_and(|(root, count)| {
                    m.path
                        .verify(&root, count, m.item.leaf(session, m.round, m.from))
                })
    }
    /// All of one sender's leaves of a round, in order: readable when they
    /// rebuild its signed root, i.e. when every path would open.
    pub fn readable_all(
        &self,
        session: &Hash,
        round: u32,
        from: Pid,
        items: &[Item],
        p: u32,
    ) -> bool {
        let Some((root, count)) = self.signed(round, from) else {
            return false;
        };
        if count as usize != items.len() || items.iter().any(|i| i.body.iter().any(|&x| x >= p)) {
            return false;
        }
        let leaves = items.iter().map(|i| i.leaf(session, round, from)).collect();
        Tree::new(leaves).is_some_and(|t| t.root() == root)
    }
}

/// Bytes of a path in a tree of `count` leaves: index and siblings.
pub fn path_bytes(count: usize) -> usize {
    4 + 32 * (count.max(1) - 1).checked_ilog2().map_or(0, |k| k as usize + 1)
}

#[cfg(test)]
mod tests {
    use super::*;
    const P: u32 = 8191;

    fn round(pki: &Pki, s: &Hash, from: Pid, values: &[u32]) -> Committed {
        let items = values
            .iter()
            .enumerate()
            .map(|(i, &v)| Item::post(i, "x", i, vec![v]))
            .collect();
        commit(pki, s, 1, from, items)
    }

    #[test]
    fn frel_forged_post_is_unreadable() {
        let pki = Pki::new(&[1; 32], 3);
        let s = [9; 32];
        let mut board = Board::default();
        let honest = round(&pki, &s, 0, &[5, 6, 7]);
        // Someone else's root in 0's name arrives first: it is ignored.
        let mut early = round(&pki, &s, 2, &[5, 9, 7]).root;
        early.from = 0;
        board.post(&pki, &s, early);
        board.post(&pki, &s, honest.root.clone());
        let m = honest.message(1);
        assert!(board.readable(&s, &m, P));
        assert!(board.readable_all(&s, 1, 0, &honest.items, P));
        let mut tampered = honest.items.clone();
        tampered[2].body[0] = 9;
        assert!(!board.readable_all(&s, 1, 0, &tampered, P));
        assert!(!board.readable_all(&s, 1, 0, &honest.items[..2], P));
        // Changed value under the honest path.
        let mut bad = m.clone();
        bad.item.body[0] = 9;
        assert!(!board.readable(&s, &bad, P));
        // A forger's own tree, signed with its own key, claiming party 0.
        let forged = round(&pki, &s, 2, &[5, 9, 7]);
        let mut f = forged.message(1);
        f.from = 0;
        assert!(!board.readable(&s, &f, P));
        // The forger posts a root in 0's name: the board keeps 0's.
        let mut root = forged.root.clone();
        root.from = 0;
        board.post(&pki, &s, root);
        assert!(!board.readable(&s, &f, P));
        // A second root signed by 0 itself does not replace its first.
        board.post(&pki, &s, round(&pki, &s, 0, &[1, 1, 1]).root);
        assert!(board.readable(&s, &m, P));
        // Another round, another slot, another session.
        let mut r = m.clone();
        r.round = 2;
        assert!(!board.readable(&s, &r, P));
        let mut r = m.clone();
        r.item.slot = 0;
        assert!(!board.readable(&s, &r, P));
        assert!(!board.readable(&[8; 32], &m, P));
        // Non-canonical values are unreadable even when committed.
        let wide = round(&pki, &s, 1, &[P]);
        board.post(&pki, &s, wide.root.clone());
        assert!(!board.readable(&s, &wide.message(0), P));
        assert!(!board.readable_all(&s, 1, 1, &wide.items, P));
    }

    #[test]
    fn frel_bad_root_signature_silences() {
        let pki = Pki::new(&[1; 32], 2);
        let s = [9; 32];
        let c = round(&pki, &s, 0, &[1, 2]);
        for mutate in 0..3 {
            let mut board = Board::default();
            let mut root = c.root.clone();
            match mutate {
                0 => root.sig[10] ^= 1,
                1 => root.sig = pki.sign(&s, 2, 0, root.count, &root.root),
                _ => root.sig = pki.sign(&s, 1, 1, root.count, &root.root),
            }
            board.post(&pki, &s, root);
            assert!(!board.readable(&s, &c.message(0), P));
            assert!(!board.readable_all(&s, 1, 0, &c.items, P));
        }
    }
}
