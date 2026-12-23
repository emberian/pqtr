//! Messages. In a round each party commits everything it sends to one
//! Merkle tree and signs (session, round, sender, leaf count, root) once;
//! the board keeps the first validly signed root per sender and round.
//!
//! Rounds that follow one another are a [Chain]. The root of its first
//! round is signed with ML-DSA-65 and lists, under that signature, the
//! holders of one one-time key (WOTS+C, 608 bytes a signature) for each
//! later round, whose roots are signed with those. So a chain of r rounds
//! costs one ML-DSA signature, r - 1 holders and r - 1 one-time signatures,
//! and each root is still evidence that anybody can check. A message travels with its path and is *readable* when it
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
use pqtr_sched::{OneTimeKey, OneTimeSignature};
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
/// A root post signed with ML-DSA: 32-byte root, 4-byte count, signature.
pub const ROOT: usize = 36 + sig::SIG_LEN;

/// Consecutive rounds whose roots hang on one ML-DSA signature, that of
/// round `first`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Chain {
    pub first: u32,
    pub rounds: u32,
}
impl Chain {
    /// A round on its own, signed with ML-DSA.
    pub const fn single(round: u32) -> Self {
        Self { first: round, rounds: 1 }
    }
}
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
    /// ML-DSA-65, or a one-time signature under a holder that the signer's
    /// first root of the chain lists.
    pub sig: Vec<u8>,
    /// On the first root of a chain: the holders for its later rounds.
    pub next: Vec<Hash>,
}
impl Root {
    /// Bytes of the post.
    pub fn bytes(&self) -> usize {
        36 + self.sig.len() + 32 * self.next.len()
    }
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
    pub fn sign(&self, pki: &Pki, session: &Hash, chain: Chain) -> Root {
        let (root, count) = self.head();
        let (sig, next) = pki.sign_in(session, chain, self.round, self.from, count, &root);
        Root {
            round: self.round,
            from: self.from,
            root,
            count,
            sig,
            next,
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
    /// board. `sealed` is the part of each private body that is sealing,
    /// `root` the bytes of the signed root.
    pub fn sent(&self, sealed: usize, root: usize) -> Sent {
        let mut s = Sent {
            board_roots: root,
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
    /// Per validator, the secret its one-time round keys come from.
    once: Vec<Hash>,
    /// Signatures checked, so that each is checked once in this process.
    checked: Mutex<HashSet<Hash>>,
}

fn digest(session: &Hash, round: u32, from: Pid, count: u32, root: &Hash, next: &[Hash]) -> Hash {
    sha3_256(&[
        CONTEXT,
        session,
        &round.to_le_bytes(),
        &(from as u32).to_le_bytes(),
        &count.to_le_bytes(),
        root,
        next.as_flattened(),
    ])
}

fn carrier_digest(session: &Hash, round: u32, from: Pid, body: &[u8]) -> Hash {
    sha3_256(&[
        b"pqtr/shuffle/v1/carrier",
        session,
        &round.to_le_bytes(),
        &(from as u32).to_le_bytes(),
        body,
    ])
}

impl Pki {
    pub fn new(seed: &Hash, n: usize) -> Self {
        let keys = crate::par::map(n, |i| {
            let mut s = Stream::new(b"pki", &[seed, &(i as u64).to_le_bytes()]);
            let k = sig::keygen(&s.seed());
            let mut d = [0; 64];
            s.bytes(&mut d);
            (k, kem::generate_key_pair(d), s.seed())
        });
        let mut once = vec![];
        let (sig, kem) = keys.into_iter().map(|(a, b, c)| (once.push(c), (a, b)).1).unzip();
        Self {
            sig,
            kem,
            once,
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
        self.sig[from].1.sign(CONTEXT, &digest(session, round, from, count, root, &[]))
    }
    fn round_key(&self, session: &Hash, from: Pid, round: u32) -> OneTimeKey {
        let seed = Stream::new(b"round-key", &[&self.once[from], session, &round.to_le_bytes()]).seed();
        OneTimeKey::from_seed(Zeroizing::new(seed))
    }
    /// Sign a public online carrier broadcast in `carrier_round` under `from`'s
    /// pre-committed WOTS+C one-time key.
    pub fn sign_carrier(&self, session: &Hash, carrier_round: u32, from: Pid, body: &[u8]) -> OneTimeSignature {
        self.round_key(session, from, carrier_round).sign(&carrier_digest(session, carrier_round, from, body))
    }
    /// Verify a public online carrier broadcast against the WOTS+C holder
    /// committed in `from`'s round-0 setup root (caching verified pairs once
    /// in this process, matching `Pki::verify`).
    pub fn verify_carrier(&self, holder: &Hash, session: &Hash, carrier_round: u32, from: Pid, body: &[u8], sig: &OneTimeSignature) -> bool {
        let d = carrier_digest(session, carrier_round, from, body);
        let key = sha3_256(&[b"wots", holder, &d, &sig.encode()]);
        if self.checked.lock().unwrap().contains(&key) {
            return true;
        }
        let ok = sig.verify(holder, &d);
        if ok {
            self.checked.lock().unwrap().insert(key);
        }
        ok
    }
    /// The signature of a round's root within its chain, and the holders
    /// that the chain's first root lists.
    pub fn sign_in(&self, session: &Hash, chain: Chain, round: u32, from: Pid, count: u32, root: &Hash) -> (Vec<u8>, Vec<Hash>) {
        assert!(chain.first <= round && round - chain.first < chain.rounds);
        if round > chain.first {
            let d = digest(session, round, from, count, root, &[]);
            return (self.round_key(session, from, round).sign(&d).encode().to_vec(), vec![]);
        }
        let next: Vec<Hash> = (1..chain.rounds).map(|i| self.round_key(session, from, round + i).holder()).collect();
        (self.sig[from].1.sign(CONTEXT, &digest(session, round, from, count, root, &next)), next)
    }
    /// Whether the root carries its signer's ML-DSA signature.
    pub fn verify(&self, session: &Hash, r: &Root) -> bool {
        let Some((vk, _)) = self.sig.get(r.from) else {
            return false;
        };
        let d = digest(session, r.round, r.from, r.count, &r.root, &r.next);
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
    /// The secret that validator i's key gives for a ciphertext. ML-KEM
    /// answers a ciphertext made for another key with noise.
    pub fn decapsulate(&self, i: Pid, ct: &[u8; KEM]) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(kem::decapsulate(self.kem[i].private_key(), &(*ct).into()))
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

/// One encapsulation to a validator's long-term key: the ciphertext and
/// the shared secret. A function of its arguments.
pub fn encapsulate(to: &[u8; 1184], coins: Hash) -> ([u8; KEM], Zeroizing<[u8; 32]>) {
    let (ct, ss) = kem::encapsulate(&kem::MlKem768PublicKey::from(*to), coins);
    (ct.as_ref().try_into().expect("an ML-KEM-768 ciphertext"), Zeroizing::new(ss))
}

fn pad_tag(ss: &[u8; 32], context: &[u8], ct: &[u8], body: &[u8]) -> [u8; MAC] {
    let mut tag = [0; MAC];
    let len = (context.len() as u64).to_le_bytes();
    shake256(&[b"pqtr/shuffle/v1/pad-tag", ss, &len, context, ct, body], &mut tag);
    tag
}

/// An answer under a shared secret that the other side encapsulated: the
/// plaintext XOR the pad of [seal], then a 16-byte tag of the *body* under
/// the same secret. The tag says who answered: only the holder of the key
/// that `ct` was made for knows the secret. It is a function of the body
/// and not of the plaintext, and the pad and the tag are different oracle
/// domains, so the body still says nothing about the plaintext until the
/// secret is known.
pub fn wrap(ss: &[u8; 32], context: &[u8], ct: &[u8], plain: &[u8]) -> Vec<u8> {
    let mut out = plain.to_vec();
    xor_pad(ss, context, ct, &mut out);
    let tag = pad_tag(ss, context, ct, &out);
    out.extend(tag);
    out
}

/// The plaintext of an answer, if its tag is right.
pub fn unwrap(ss: &[u8; 32], context: &[u8], ct: &[u8], wire: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let (body, tag) = wire.split_last_chunk::<MAC>()?;
    let want = pad_tag(ss, context, ct, body);
    if want.iter().zip(tag).fold(0, |d, (a, b)| d | (a ^ b)) != 0 {
        return None;
    }
    let mut out = Zeroizing::new(body.to_vec());
    xor_pad(ss, context, ct, &mut out);
    Some(out)
}

/// The public board of one session.
#[derive(Default)]
pub struct Board {
    roots: HashMap<(u32, Pid), Root>,
}

impl Board {
    pub fn post(&mut self, pki: &Pki, session: &Hash, r: Root) {
        let signed = match r.sig.len() {
            OneTimeSignature::LEN => self.chained(session, &r),
            _ => pki.verify(session, &r),
        };
        if signed {
            self.roots.entry((r.round, r.from)).or_insert(r);
        }
    }
    /// Whether the root is signed with the one-time key that its signer's
    /// first root of the chain, already on the board, lists for this round.
    fn chained(&self, session: &Hash, r: &Root) -> bool {
        let Ok(sig) = OneTimeSignature::decode(&r.sig) else {
            return false;
        };
        let d = digest(session, r.round, r.from, r.count, &r.root, &r.next);
        let Some(holder) = sig.holder_for(&d) else {
            return false;
        };
        (0..r.round).rev().any(|first| {
            let listed = self.roots.get(&(first, r.from)).and_then(|a| a.next.get((r.round - first - 1) as usize));
            listed == Some(&holder)
        })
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
        let mut early = forged.sign(&pki, &s, Chain::single(1));
        early.sig = pki.sign(&s, 1, 2, 3, &early.root);
        board.post(&pki, &s, early);
        let mut other = sheaf(&s, 2, 0, &[5, 9, 7]).sign(&pki, &s, Chain::single(2));
        other.round = 1;
        board.post(&pki, &s, other);
        board.post(&pki, &s, honest.sign(&pki, &s, Chain::single(1)));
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
        board.post(&pki, &s, forged.sign(&pki, &s, Chain::single(1)));
        assert!(board.readable(&s, 1, 0, &m.item, &m.path));
    }

    /// A chain's later roots are readable under one-time signatures, each
    /// for its own round, signer and session, and only once the first root
    /// is on the board with the holders it was signed with.
    #[test]
    fn chained_roots_hang_on_the_first() {
        let pki = Pki::new(&[1; 32], 3);
        let s = [9; 32];
        let chain = Chain { first: 4, rounds: 3 };
        let sheaves: Vec<Sheaf> = (4..7).map(|r| sheaf(&s, r, 0, &[r as u8, 1])).collect();
        let roots: Vec<Root> = sheaves.iter().map(|x| x.sign(&pki, &s, chain)).collect();
        assert_eq!(roots[0].bytes(), ROOT + 64);
        assert_eq!(roots[1].bytes(), 36 + OneTimeSignature::LEN);
        let reads = |board: &Board, i: usize| {
            let m = sheaves[i].message(0);
            board.readable(&s, m.round, m.from, &m.item, &m.path)
        };
        // Without the first root nothing later is taken.
        let mut board = Board::default();
        board.post(&pki, &s, roots[2].clone());
        assert!(!reads(&board, 2));
        board.post(&pki, &s, roots[0].clone());
        board.post(&pki, &s, roots[2].clone());
        assert!(reads(&board, 0) && reads(&board, 2) && !reads(&board, 1));
        board.post(&pki, &s, roots[1].clone());
        assert!(reads(&board, 1));
        let takes = |first: &Root, later: &Root, session: &Hash| {
            let mut board = Board::default();
            board.post(&pki, session, first.clone());
            board.post(&pki, session, later.clone());
            board.head(later.round, later.from).is_some()
        };
        assert!(takes(&roots[0], &roots[1], &s));
        // Another round's key, another signer's chain, another session, a
        // changed root, holders that were not signed, a holder list added
        // to a later root.
        let mut x = roots[1].clone();
        x.round = 6;
        assert!(!takes(&roots[0], &x, &s));
        let mut x = roots[1].clone();
        x.sig = roots[2].sig.clone();
        assert!(!takes(&roots[0], &x, &s));
        let other = sheaf(&s, 4, 1, &[4, 1]).sign(&pki, &s, chain);
        let mut x = roots[1].clone();
        x.from = 1;
        assert!(!takes(&other, &x, &s));
        assert!(!takes(&other, &roots[1], &s));
        assert!(!takes(&roots[0], &roots[1], &[8; 32]));
        let mut x = roots[1].clone();
        x.root[0] ^= 1;
        assert!(!takes(&roots[0], &x, &s));
        let mut x = roots[1].clone();
        x.count += 1;
        assert!(!takes(&roots[0], &x, &s));
        // Party 1's round key under party 0's name, and its holders put
        // into party 0's first root after that was signed.
        let (root, count) = sheaves[1].head();
        let d = digest(&s, 5, 0, count, &root, &[]);
        let sig = pki.round_key(&s, 1, 5).sign(&d).encode().to_vec();
        let forged = Root { round: 5, from: 0, root, count, sig, next: vec![] };
        let mut first = roots[0].clone();
        first.next = other.next.clone();
        assert!(!takes(&first, &forged, &s));
        assert!(!takes(&roots[0], &forged, &s));
        let mut x = roots[1].clone();
        x.next = vec![[0; 32]];
        assert!(!takes(&roots[0], &x, &s));
        // The same round key in another session is another key.
        let again = sheaf(&[8; 32], 5, 0, &[5, 1]).sign(&pki, &[8; 32], chain);
        assert_ne!(again.sig[..24], roots[1].sig[..24]);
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

    /// An answer opens under the secret, context and ciphertext it was
    /// made for and with every byte as sent; its body is the plaintext XOR
    /// one pad, whatever the plaintext.
    #[test]
    fn answers_bind_secret_context_and_ciphertext() {
        let pki = Pki::new(&[1; 32], 2);
        let (ct, ss) = encapsulate(pki.kem_key(1), [3; 32]);
        assert_eq!(*pki.decapsulate(1, &ct), *ss);
        assert_ne!(*pki.decapsulate(0, &ct), *ss);
        let w = wrap(&ss, b"ad", &ct, b"hello");
        assert_eq!(w.len(), 5 + MAC);
        assert_eq!(unwrap(&ss, b"ad", &ct, &w).unwrap().as_slice(), b"hello");
        assert!(unwrap(&pki.decapsulate(0, &ct), b"ad", &ct, &w).is_none());
        assert!(unwrap(&ss, b"ae", &ct, &w).is_none());
        let (other, _) = encapsulate(pki.kem_key(1), [4; 32]);
        assert!(unwrap(&ss, b"ad", &other, &w).is_none());
        for i in 0..w.len() {
            let mut x = w.clone();
            x[i] ^= 1;
            assert!(unwrap(&ss, b"ad", &ct, &x).is_none());
        }
        assert!(unwrap(&ss, b"ad", &ct, &w[..MAC - 1]).is_none());
        let zero = wrap(&ss, b"ad", &ct, &[0; 5]);
        assert!((0..5).all(|i| w[i] ^ zero[i] == b"hello"[i]));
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
