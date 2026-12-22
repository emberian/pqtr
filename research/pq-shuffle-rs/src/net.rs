//! Messages. In a round each party commits everything it sends to one
//! Merkle tree and signs (session, round, sender, leaf count, root) once
//! with ML-DSA-65; the board keeps the first validly signed root per sender
//! and round. A message travels with its path and is *readable* when it
//! opens under the root its sender signed for that round: the rule of
//! pqtr-mpc and function-release. A forged message is unreadable and blames
//! nobody.
//!
//! Openings need only authenticated channels, because they are robust. So
//! the online phase can replace roots, signatures and paths by one 16-byte
//! MAC per message under pairwise keys (`Auth::Mac`). It then has no
//! transferable evidence of who posted a wrong share.
use crate::draw::Stream;
use libcrux_ml_kem::mlkem768 as kem;
use pqtr_core::{
    Hash,
    merkle::{self, Path, Tree},
    sha3_256, shake256,
    sig::{self, SigningKey, VerifyKey},
};
use std::collections::{HashMap, HashSet};
use std::ops::{Add, AddAssign};
use std::sync::Mutex;
use zeroize::Zeroizing;

pub type Pid = usize;
const CONTEXT: &[u8] = b"pqtr/shuffle/v1/round-root";
/// A root post: 32-byte root, 4-byte count, signature.
pub const ROOT: usize = 36 + sig::SIG_LEN;
pub const MAC: usize = 16;
pub const KEM: usize = 1088;
/// What sealing adds to a plaintext.
pub const SEAL: usize = KEM;

/// Bytes one validator sends. `board_*` counts a post once; `sent` charges
/// it n - 1 times, as if each validator sent its posts to all others.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Sent {
    pub values: usize,
    pub sealing: usize,
    pub paths: usize,
    pub macs: usize,
    pub board_values: usize,
    pub board_roots: usize,
}
impl Add for Sent {
    type Output = Self;
    fn add(self, o: Self) -> Self {
        Self {
            values: self.values + o.values,
            sealing: self.sealing + o.sealing,
            paths: self.paths + o.paths,
            macs: self.macs + o.macs,
            board_values: self.board_values + o.board_values,
            board_roots: self.board_roots + o.board_roots,
        }
    }
}
impl AddAssign for Sent {
    fn add_assign(&mut self, o: Self) {
        *self = *self + o
    }
}
impl Sent {
    pub fn total(&self, n: usize) -> usize {
        self.values + self.sealing + self.paths + self.macs + (n - 1) * (self.board_values + self.board_roots)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Item {
    /// None: the same message for everybody.
    pub to: Option<Pid>,
    pub body: Vec<u8>,
}

pub fn leaf(session: &Hash, round: u32, from: Pid, item: &Item) -> Hash {
    let to = item.to.map_or(u32::MAX, |t| t as u32);
    merkle::leaf(&sha3_256(&[
        b"pqtr/shuffle/v1/leaf",
        session,
        &round.to_le_bytes(),
        &(from as u32).to_le_bytes(),
        &to.to_le_bytes(),
        &item.body,
    ]))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Root {
    pub round: u32,
    pub from: Pid,
    pub root: Hash,
    pub count: u32,
    pub sig: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub round: u32,
    pub from: Pid,
    pub item: Item,
    pub path: Path,
}

/// One party's leaves of a round.
pub struct Sheaf {
    pub round: u32,
    pub from: Pid,
    pub items: Vec<Item>,
    tree: Tree,
}
impl Sheaf {
    pub fn new(session: &Hash, round: u32, from: Pid, items: Vec<Item>) -> Self {
        let leaves = items.iter().map(|i| leaf(session, round, from, i)).collect();
        Self {
            round,
            from,
            items,
            tree: Tree::new(leaves).expect("at least one leaf"),
        }
    }
    pub fn head(&self) -> (Hash, u32) {
        (self.tree.root(), self.items.len() as u32)
    }
    pub fn sign(&self, pki: &Pki, session: &Hash) -> Root {
        let (root, count) = self.head();
        Root {
            round: self.round,
            from: self.from,
            root,
            count,
            sig: pki.sign(session, self.round, self.from, count, &root),
        }
    }
    pub fn path(&self, i: usize) -> Path {
        self.tree.path(i as u32).unwrap()
    }
    pub fn message(&self, i: usize) -> Message {
        Message {
            round: self.round,
            from: self.from,
            item: self.items[i].clone(),
            path: self.path(i),
        }
    }
    /// What this party sent: point-to-point items once, public items on the
    /// board. `sealed` is the part of each private body that is sealing.
    pub fn sent(&self, sealed: usize) -> Sent {
        let mut s = Sent {
            board_roots: ROOT,
            ..Default::default()
        };
        let path = path_bytes(self.items.len());
        for i in &self.items {
            if i.to.is_some() {
                let sealed = sealed.min(i.body.len());
                s.values += i.body.len() - sealed;
                s.sealing += sealed;
                s.paths += path;
            } else {
                s.board_values += i.body.len();
                s.board_roots += if self.items.len() > 1 { path } else { 0 };
            }
        }
        s
    }
}

/// Index and siblings.
pub fn path_bytes(count: usize) -> usize {
    if count <= 1 {
        return 0;
    }
    4 + 32 * ((count - 1).ilog2() as usize + 1)
}

/// The validators' ML-DSA-65 and ML-KEM-768 keys. A deployment gives each
/// party its own secrets; this process holds them all and uses a party's
/// only when that party's program, or the adversary for a corrupt party,
/// asks.
pub struct Pki {
    sig: Vec<(VerifyKey, SigningKey)>,
    kem: Vec<kem::MlKem768KeyPair>,
    /// Signatures checked, so that each is checked once in this process.
    checked: Mutex<HashSet<Hash>>,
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

impl Pki {
    pub fn new(seed: &Hash, n: usize) -> Self {
        let keys = crate::par::map(n, |i| {
            let mut s = Stream::new(b"pki", &[seed, &(i as u64).to_le_bytes()]);
            let k = sig::keygen(&s.seed());
            let mut d = [0; 64];
            s.bytes(&mut d);
            (k, kem::generate_key_pair(d))
        });
        let (sig, kem) = keys.into_iter().unzip();
        Self {
            sig,
            kem,
            checked: Mutex::default(),
        }
    }
    pub fn len(&self) -> usize {
        self.sig.len()
    }
    pub fn is_empty(&self) -> bool {
        self.sig.is_empty()
    }
    pub fn kem_key(&self, i: Pid) -> &[u8; 1184] {
        self.kem[i].pk()
    }
    /// Bytes a validator posts to announce its KEM key.
    pub fn announcement(&self) -> Sent {
        Sent {
            board_values: 1184,
            board_roots: ROOT,
            ..Default::default()
        }
    }
    /// A digest of every public key: what a session binds.
    pub fn identity(&self) -> Hash {
        let all: Vec<u8> = (0..self.len())
            .flat_map(|i| {
                let mut b = self.sig[i].0.bytes().to_vec();
                b.extend(self.kem_key(i));
                sha3_256(&[&b])
            })
            .collect();
        sha3_256(&[b"pqtr/shuffle/v1/committee", &all])
    }
    pub fn sign(&self, session: &Hash, round: u32, from: Pid, count: u32, root: &Hash) -> Vec<u8> {
        self.sig[from].1.sign(CONTEXT, &digest(session, round, from, count, root))
    }
    pub fn verify(&self, session: &Hash, r: &Root) -> bool {
        let Some((vk, _)) = self.sig.get(r.from) else {
            return false;
        };
        let d = digest(session, r.round, r.from, r.count, &r.root);
        let key = sha3_256(&[&d, &r.sig]);
        if self.checked.lock().unwrap().contains(&key) {
            return true;
        }
        let ok = vk.verify(CONTEXT, &d, &r.sig);
        if ok {
            self.checked.lock().unwrap().insert(key);
        }
        ok
    }
    pub fn unseal(&self, i: Pid, context: &[u8], sealed: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        unseal(&self.kem[i], context, sealed)
    }
}

fn xor_pad(ss: &[u8; 32], context: &[u8], ct: &[u8], text: &mut [u8]) {
    let mut pad = Zeroizing::new(vec![0; text.len()]);
    let len = (context.len() as u64).to_le_bytes();
    shake256(&[b"pqtr/shuffle/v1/pad", ss, &len, context, ct], &mut pad);
    for (a, b) in text.iter_mut().zip(pad.iter()) {
        *a ^= b
    }
}

/// One ML-KEM-768 encapsulation, and the plaintext XOR a SHAKE256 pad of
/// the shared secret, the context and the ciphertext: construction A's wrap.
/// It is a function of its arguments, so whoever learns `coins` and `plain`
/// can recompute it.
///
/// There is no tag and no key commitment, on purpose. A sealed body is a
/// leaf under its author's signed root, which authenticates it. And with
/// the pad a random oracle, the body is a uniform string that says nothing
/// about the plaintext until the shared secret is known, so a simulator can
/// fix the plaintext late, when a key is revealed (READER-3.md, G6). An
/// authenticated cipher under a committed key would tie it down at once.
pub fn seal(to: &[u8; 1184], coins: Hash, context: &[u8], plain: &[u8]) -> Vec<u8> {
    let (ct, ss) = kem::encapsulate(&kem::MlKem768PublicKey::from(*to), coins);
    let ss = Zeroizing::new(ss);
    let mut out = [ct.as_ref(), plain].concat();
    xor_pad(&ss, context, ct.as_ref(), &mut out[KEM..]);
    out
}

/// None only for a body shorter than a KEM ciphertext. A body sealed to
/// another key or context opens to noise.
pub fn unseal(pair: &kem::MlKem768KeyPair, context: &[u8], sealed: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let (ct, rest) = sealed.split_first_chunk::<KEM>()?;
    let ss = Zeroizing::new(kem::decapsulate(pair.private_key(), &(*ct).into()));
    let mut out = Zeroizing::new(rest.to_vec());
    xor_pad(&ss, context, ct, &mut out);
    Some(out)
}

/// The public board of one session.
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
    pub fn head(&self, round: u32, from: Pid) -> Option<(Hash, u32)> {
        self.roots.get(&(round, from)).map(|r| (r.root, r.count))
    }
    pub fn root(&self, round: u32, from: Pid) -> Option<&Root> {
        self.roots.get(&(round, from))
    }
    /// Whether `item` with `path` is a message that `from` signed for this
    /// round.
    pub fn readable(&self, session: &Hash, round: u32, from: Pid, item: &Item, path: &Path) -> bool {
        self.head(round, from)
            .is_some_and(|(root, count)| path.verify(&root, count, leaf(session, round, from, item)))
    }
    pub fn forget(&mut self, round: u32) {
        self.roots.retain(|k, _| k.0 >= round)
    }
}

/// Pairwise MAC keys, one ML-KEM encapsulation per unordered pair.
pub struct MacKeys(Vec<Vec<Hash>>);

impl MacKeys {
    /// i < j: i encapsulates to j's announced key in one signed round.
    pub fn agree(pki: &Pki, session: &Hash, secrets: &[Hash]) -> (Self, Vec<Sent>) {
        let n = pki.len();
        let rows = crate::par::map(n, |i| {
            (i + 1..n)
                .map(|j| {
                    let coins = Stream::new(b"mac-kem", &[session, &secrets[i], &(j as u64).to_le_bytes()]).seed();
                    let (ct, a) = kem::encapsulate(&kem::MlKem768PublicKey::from(*pki.kem_key(j)), coins);
                    let b = kem::decapsulate(pki.kem[j].private_key(), &ct);
                    assert_eq!(a, b, "both ends hold one key");
                    sha3_256(&[b"pqtr/shuffle/v1/mac-key", session, &a, ct.as_ref()])
                })
                .collect::<Vec<Hash>>()
        });
        let keys = (0..n)
            .map(|i| {
                (0..n)
                    .map(|j| match i.cmp(&j) {
                        std::cmp::Ordering::Less => rows[i][j - i - 1],
                        std::cmp::Ordering::Greater => rows[j][i - j - 1],
                        _ => [0; 32],
                    })
                    .collect()
            })
            .collect();
        let sent = (0..n)
            .map(|i| Sent {
                sealing: (n - 1 - i) * KEM,
                paths: (n - 1 - i) * path_bytes(n - 1 - i),
                board_roots: if i + 1 < n { ROOT } else { 0 },
                ..Default::default()
            })
            .collect();
        (Self(keys), sent)
    }
    fn tag(&self, session: &Hash, round: u32, from: Pid, to: Pid, body: &[u8]) -> [u8; MAC] {
        let mut out = [0; MAC];
        shake256(
            &[
                b"pqtr/shuffle/v1/mac",
                &self.0[from][to],
                session,
                &round.to_le_bytes(),
                &(from as u32).to_le_bytes(),
                &(to as u32).to_le_bytes(),
                body,
            ],
            &mut out,
        );
        out
    }
    /// The body with the tag that `from` computes.
    pub fn wire(&self, session: &Hash, round: u32, from: Pid, to: Pid, body: &[u8]) -> Vec<u8> {
        [body, &self.tag(session, round, from, to, body)].concat()
    }
    /// What `to` reads: the body, if the tag is right.
    pub fn read<'a>(&self, session: &Hash, round: u32, from: Pid, to: Pid, wire: &'a [u8]) -> Option<&'a [u8]> {
        let (body, tag) = wire.split_last_chunk::<MAC>()?;
        let want = self.tag(session, round, from, to, body);
        let diff = want.iter().zip(tag).fold(0, |d, (a, b)| d | (a ^ b));
        (diff == 0).then_some(body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sheaf(s: &Hash, round: u32, from: Pid, vals: &[u8]) -> Sheaf {
        let items = vals.iter().enumerate().map(|(i, &v)| Item { to: Some(i), body: vec![v] });
        Sheaf::new(s, round, from, items.collect())
    }

    #[test]
    fn forged_messages_are_unreadable() {
        let pki = Pki::new(&[1; 32], 3);
        let s = [9; 32];
        let honest = sheaf(&s, 1, 0, &[5, 6, 7]);
        let mut board = Board::default();
        // Another party's root in 0's name comes first and is ignored; so
        // is 0's own root of another round.
        let forged = sheaf(&s, 1, 0, &[5, 9, 7]);
        let mut early = forged.sign(&pki, &s);
        early.sig = pki.sign(&s, 1, 2, 3, &early.root);
        board.post(&pki, &s, early);
        let mut other = sheaf(&s, 2, 0, &[5, 9, 7]).sign(&pki, &s);
        other.round = 1;
        board.post(&pki, &s, other);
        board.post(&pki, &s, honest.sign(&pki, &s));
        let ok = |m: &Message| board.readable(&s, m.round, m.from, &m.item, &m.path);
        let m = honest.message(1);
        assert!(ok(&m));
        assert!(!ok(&forged.message(1)));
        for f in [
            |m: &mut Message| m.item.body[0] ^= 1,
            |m: &mut Message| m.item.to = Some(2),
            |m: &mut Message| m.item.to = None,
            |m: &mut Message| m.round = 2,
            |m: &mut Message| m.from = 1,
            |m: &mut Message| m.path.index = 0,
        ] {
            let mut x = m.clone();
            f(&mut x);
            assert!(!ok(&x));
        }
        assert!(!board.readable(&[8; 32], 1, 0, &m.item, &m.path));
        // A second root signed by 0 itself does not replace the first.
        board.post(&pki, &s, forged.sign(&pki, &s));
        assert!(board.readable(&s, 1, 0, &m.item, &m.path));
    }

    #[test]
    fn seals_open_for_their_recipient_and_context_only() {
        let pki = Pki::new(&[1; 32], 2);
        let c = seal(pki.kem_key(1), [3; 32], b"ad", b"hello");
        assert_eq!(c.len(), 5 + SEAL);
        assert_eq!(pki.unseal(1, b"ad", &c).unwrap().as_slice(), b"hello");
        assert_ne!(pki.unseal(0, b"ad", &c).unwrap().as_slice(), b"hello");
        assert_ne!(pki.unseal(1, b"ae", &c).unwrap().as_slice(), b"hello");
        assert!(pki.unseal(1, b"ad", &c[..KEM - 1]).is_none());
        assert_eq!(c, seal(pki.kem_key(1), [3; 32], b"ad", b"hello"));
    }

    /// Nothing in a sealed body commits to the plaintext once the pad is
    /// free: for one KEM ciphertext, one body is the seal of any plaintext
    /// under the pad that differs by their XOR. So the body has the same
    /// distribution for every plaintext, and the KEM ciphertext does not
    /// depend on it at all. (That the pad may be fixed late is the random
    /// oracle's part, which no test can show.)
    #[test]
    fn a_seal_is_the_plaintext_xor_one_pad() {
        let pki = Pki::new(&[1; 32], 1);
        let zero = seal(pki.kem_key(0), [3; 32], b"ad", &[0; 40]);
        for x in [[0xffu8; 40], std::array::from_fn(|i| i as u8)] {
            let c = seal(pki.kem_key(0), [3; 32], b"ad", &x);
            assert_eq!(c.len(), zero.len());
            assert_eq!(c[..KEM], zero[..KEM]);
            assert!((0..40).all(|i| c[KEM + i] ^ zero[KEM + i] == x[i]));
        }
    }

    #[test]
    fn macs_bind_everything() {
        let pki = Pki::new(&[1; 32], 3);
        let secrets = [[1; 32], [2; 32], [3; 32]];
        let (k, _) = MacKeys::agree(&pki, &[9; 32], &secrets);
        let s = [9; 32];
        let w = k.wire(&s, 1, 0, 1, b"x");
        assert_eq!(k.read(&s, 1, 0, 1, &w), Some(&b"x"[..]));
        assert_eq!(k.read(&[8; 32], 1, 0, 1, &w), None);
        assert_eq!(k.read(&s, 2, 0, 1, &w), None);
        assert_eq!(k.read(&s, 1, 1, 0, &w), None);
        assert_eq!(k.read(&s, 1, 0, 2, &w), None);
        assert_eq!(k.read(&s, 1, 2, 1, &w), None);
        for i in 0..w.len() {
            let mut x = w.clone();
            x[i] ^= 1;
            assert_eq!(k.read(&s, 1, 0, 1, &x), None);
        }
        assert_eq!(k.read(&s, 1, 0, 1, &w[..8]), None);
    }
}
