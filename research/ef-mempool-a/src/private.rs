//! Private key delivery, public symmetric wraps.
//!
//! In `slot` the public ciphertext carries one ML-KEM ciphertext per
//! member, 1,120 bytes each, and a member opens it by publishing the seed
//! of a committed key, which two blocks of one slot share. Here the ML-KEM
//! ciphertext leaves the public ciphertext:
//!
//! 1. The sender draws K. Everything else is a function of K and the
//!    context (ticket block, index, ticket): a key k_i per member, a Merkle
//!    root over the k_i, a t-of-n sharing of K, each share masked by its
//!    k_i, and the body. Header, n masked shares of 32 bytes and body are
//!    the public encrypted transaction, signed by the ticket's one-time key.
//! 2. The sender sends each member, point to point, a [Delivery]: k_i
//!    under an ML-KEM encapsulation to the member's committed key for
//!    (slot, index), the path of k_i to the root, and the signed header.
//!    The member checks all of it before it stores k_i.
//! 3. Before the bitfield is made, a member signs which tickets of a block
//!    it holds a key for ([Holding]). A bit may be set only for a ticket
//!    that enough members hold.
//! 4. When the release predicate of `slot` resolves the block, a member
//!    signs the k_i of the seen tickets ([Response]) and erases everything
//!    of the slot: the keys of every other context, and the lane that
//!    could decapsulate a delivery again.
//! 5. Any t of the k_i give K, and whoever holds K checks the whole public
//!    ciphertext against it with hashes alone ([check]). A block needs to
//!    carry K and nothing else.
//!
//! A k_i belongs to one sender's context, so the release for one block
//! opens nothing of its twin. The seed of the committed key is never
//! published. ML-KEM must be IND-CCA here: a member decapsulates what a
//! sender chose and says whether it accepted.
//!
//! What a member publishes, the sender could publish too: k_i is the
//! sender's own. A k_i therefore names a member only under that member's
//! signature.
use crate::chain::{Bound, Chain, context};
use crate::slot::{Committee, Member, Refusal, Verdict, View};
use libcrux_ml_kem::mlkem768 as kem;
use pqtr_core::{Hash, body, sha3_256, shake256};
use pqtr_sched::{Master, OneTimeKey, OneTimeSignature};
use std::collections::BTreeMap;
use std::sync::OnceLock;
use zeroize::Zeroizing;

pub type Key = [u8; 32];
type PublicKey = [u8; 1184];

const MAGIC: &[u8] = b"ef/private/v0";
/// What every derivation is bound to: magic, label, t, n.
pub const PRE: usize = MAGIC.len() + 32 + 2 + 2;
/// The header: the prefix and the root over the members' keys.
pub const HEAD: usize = PRE + 32;
/// One member's part of the public ciphertext: its masked share.
pub const WRAP: usize = 32;
pub const KEM: usize = 1088;
/// Shares are points of GF(2^16): members 1 to 65,535.
pub const MAX_MEMBERS: usize = 65_535;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Encoding,
    /// The ciphertext is for another context or another (t, n).
    WrongLabel,
    /// Fewer than t keys.
    Insufficient,
    /// The ciphertext is not the one encryption under the key its shares
    /// give. With keys that are proved against the root, the sender's
    /// fault.
    Inconsistent,
    Random,
    /// An invalid ML-KEM key, or a delivered key that is not the leaf its
    /// path and the signed root name.
    Key,
    /// A delivery for another member.
    Position,
    /// A block, ticket or member the chain does not know.
    Unknown,
    /// Not signed by the ticket's holder, or by the member it names.
    Signature,
    /// The member already holds a key for this context.
    Duplicate,
    /// The member has erased the slot.
    Erased,
    /// No evidence: the ticket was seen, the key was given, or the
    /// ciphertext opens.
    NotExcluded,
}

// ---------------------------------------------------------------- field

/// GF(2^16) with x^16 + x^12 + x^3 + x + 1, by tables of powers of x.
struct Field {
    exp: Vec<u16>,
    log: Vec<u16>,
}

fn field() -> &'static Field {
    static FIELD: OnceLock<Field> = OnceLock::new();
    FIELD.get_or_init(|| {
        let mut exp = vec![0u16; 2 * 65_535];
        let mut log = vec![0u16; 65_536];
        let mut a = 1u16;
        for i in 0..65_535 {
            exp[i] = a;
            exp[i + 65_535] = a;
            log[a as usize] = i as u16;
            let high = a & 0x8000;
            a <<= 1;
            if high != 0 {
                a ^= 0x100b;
            }
        }
        assert_eq!(a, 1, "x generates the multiplicative group");
        Field { exp, log }
    })
}

fn mul(a: u16, b: u16) -> u16 {
    if a == 0 || b == 0 {
        return 0;
    }
    let f = field();
    f.exp[f.log[a as usize] as usize + f.log[b as usize] as usize]
}

fn inv(a: u16) -> u16 {
    let f = field();
    f.exp[65_535 - f.log[a as usize] as usize]
}

fn limbs(bytes: &[u8]) -> impl Iterator<Item = u16> + '_ {
    bytes.chunks(2).map(|c| u16::from_le_bytes([c[0], c[1]]))
}

// ------------------------------------------------------------ derivation

fn x(parts: &[&[u8]]) -> Zeroizing<Key> {
    let mut out = Zeroizing::new([0u8; 32]);
    shake256(parts, &mut *out);
    out
}

fn le(i: usize) -> [u8; 4] {
    (i as u32).to_le_bytes()
}

fn prefix(label: &Hash, t: usize, n: usize) -> Vec<u8> {
    let mut p = MAGIC.to_vec();
    p.extend(label);
    p.extend((t as u16).to_le_bytes());
    p.extend((n as u16).to_le_bytes());
    p
}

fn member_key(k: &Key, pre: &[u8], position: usize) -> Zeroizing<Key> {
    x(&[b"ef/private/member-key", k, pre, &le(position)])
}

fn leaf(pre: &[u8], position: usize, key: &Key) -> Hash {
    sha3_256(&[b"ef/private/leaf", pre, &le(position), key])
}

fn wrap_pad(key: &Key, pre: &[u8], position: usize) -> Zeroizing<Key> {
    x(&[b"ef/private/wrap", key, pre, &le(position)])
}

/// The pad that carries k_i to its member: a function of the shared
/// secret, the signed header, the position and the ML-KEM ciphertext.
fn transport_pad(ss: &[u8; 32], head: &[u8], position: usize, ct: &[u8]) -> Zeroizing<Key> {
    x(&[
        b"ef/private/transport",
        ss,
        head,
        &le(position),
        &sha3_256(&[ct]),
    ])
}

/// The share of each member: a polynomial of degree t − 1 over GF(2^16)^16
/// with K as its constant term and the other coefficients derived from K.
fn shares(k: &Key, pre: &[u8], t: usize, n: usize) -> Vec<Zeroizing<Key>> {
    let mut coefficients = Zeroizing::new(vec![0u8; 32 * (t - 1)]);
    shake256(&[b"ef/private/coefficients", k, pre], &mut coefficients[..]);
    // Sixteen limbs per coefficient, highest coefficient first, K last.
    let mut rows: Vec<[u16; 16]> = coefficients
        .chunks(32)
        .rev()
        .chain(std::iter::once(&k[..]))
        .map(|c| {
            let mut row = [0u16; 16];
            row.iter_mut().zip(limbs(c)).for_each(|(r, l)| *r = l);
            row
        })
        .collect();
    let f = field();
    let out = (1..=n as u16)
        .map(|at| {
            // Horner's rule on all sixteen limbs at once.
            let log_at = f.log[at as usize] as usize;
            let mut acc = [0u16; 16];
            for row in &rows {
                for (a, r) in acc.iter_mut().zip(row) {
                    let scaled = match *a {
                        0 => 0,
                        v => f.exp[f.log[v as usize] as usize + log_at],
                    };
                    *a = scaled ^ r;
                }
            }
            let mut share = Zeroizing::new([0u8; 32]);
            for (bytes, a) in share.chunks_mut(2).zip(acc) {
                bytes.copy_from_slice(&a.to_le_bytes());
            }
            share
        })
        .collect();
    rows.iter_mut().for_each(|r| r.fill(0));
    out
}

/// The constant term of the polynomial through t points.
fn interpolate(points: &[(u16, Key)]) -> Zeroizing<Key> {
    let mut k = Zeroizing::new([0u8; 32]);
    for (a, (xa, share)) in points.iter().enumerate() {
        let (mut num, mut den) = (1u16, 1u16);
        for (b, (xb, _)) in points.iter().enumerate() {
            if a != b {
                num = mul(num, *xb);
                den = mul(den, xa ^ xb);
            }
        }
        let weight = mul(num, inv(den));
        for (l, s) in limbs(share).enumerate() {
            let v = u16::from_le_bytes([k[2 * l], k[2 * l + 1]]) ^ mul(s, weight);
            k[2 * l..2 * l + 2].copy_from_slice(&v.to_le_bytes());
        }
    }
    k
}

const EMPTY: Hash = [0; 32];

fn node(left: &Hash, right: &Hash) -> Hash {
    sha3_256(&[b"ef/private/node", left, right])
}

/// Every level of the tree over the leaves, leaves first. A node without a
/// right sibling is paired with a constant.
fn tree(leaves: Vec<Hash>) -> Vec<Vec<Hash>> {
    let mut levels = vec![leaves];
    while levels.last().unwrap().len() > 1 {
        let next = levels
            .last()
            .unwrap()
            .chunks(2)
            .map(|pair| node(&pair[0], pair.get(1).unwrap_or(&EMPTY)))
            .collect();
        levels.push(next);
    }
    levels
}

fn path(levels: &[Vec<Hash>], position: usize) -> Vec<Hash> {
    levels[..levels.len() - 1]
        .iter()
        .enumerate()
        .map(|(d, level)| *level.get((position >> d) ^ 1).unwrap_or(&EMPTY))
        .collect()
}

/// The number of hashes in a member's path.
pub fn depth(n: usize) -> usize {
    n.next_power_of_two().trailing_zeros() as usize
}

/// The root that a leaf at `position` and its path give.
fn climb(n: usize, position: usize, leaf: Hash, path: &[Hash]) -> Option<Hash> {
    if position >= n || path.len() != depth(n) {
        return None;
    }
    Some(path.iter().enumerate().fold(leaf, |at, (d, sibling)| {
        if (position >> d) & 1 == 0 {
            node(&at, sibling)
        } else {
            node(sibling, &at)
        }
    }))
}

struct Derived {
    public: Vec<u8>,
    keys: Vec<Zeroizing<Key>>,
    levels: Vec<Vec<Hash>>,
}

/// The public ciphertext and the members' keys. Everything is a function
/// of K, the label, (t, n) and the plaintext, so that whoever learns K can
/// rebuild the ciphertext and compare. No member's ML-KEM key enters.
fn derive(k: &Key, label: &Hash, t: usize, n: usize, plaintext: &[u8]) -> Result<Derived, Error> {
    if t == 0 || t > n || n > MAX_MEMBERS {
        return Err(Error::Encoding);
    }
    let pre = prefix(label, t, n);
    let keys: Vec<Zeroizing<Key>> = (0..n).map(|i| member_key(k, &pre, i)).collect();
    let levels = tree(
        keys.iter()
            .enumerate()
            .map(|(i, key)| leaf(&pre, i, key))
            .collect(),
    );
    let mut public = pre.clone();
    public.extend(levels.last().unwrap()[0]);
    for (i, (share, key)) in shares(k, &pre, t, n).iter().zip(&keys).enumerate() {
        let pad = wrap_pad(key, &pre, i);
        public.extend(share.iter().zip(pad.iter()).map(|(s, p)| s ^ p));
    }
    let body_key = x(&[b"ef/private/body", k, &public[..HEAD]]);
    let sealed = body::seal(&body_key, &public, plaintext).map_err(|_| Error::Encoding)?;
    public.extend(sealed);
    Ok(Derived {
        public,
        keys,
        levels,
    })
}

// --------------------------------------------------------------- sender

/// One member's private part, before the ticket's key has signed the
/// public ciphertext.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Part {
    pub position: u32,
    /// An ML-KEM-768 ciphertext to the member's committed ticket key.
    pub kem: Vec<u8>,
    /// k_i under the transport pad.
    pub masked: Key,
    /// The siblings of k_i's leaf up to the root in the header.
    pub path: Vec<Hash>,
}

pub struct Sealed {
    pub public: Vec<u8>,
    pub parts: Vec<Part>,
}

fn seal_with(
    k: &Key,
    label: &Hash,
    t: usize,
    keys: &[PublicKey],
    plaintext: &[u8],
) -> Result<Sealed, Error> {
    let d = derive(k, label, t, keys.len(), plaintext)?;
    let head = &d.public[..HEAD];
    let mut parts = Vec::with_capacity(keys.len());
    for (i, (key, member)) in d.keys.iter().zip(keys).enumerate() {
        let ek = kem::MlKem768PublicKey::from(*member);
        if !kem::validate_public_key(&ek) {
            return Err(Error::Key);
        }
        let mut coins = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *coins).map_err(|_| Error::Random)?;
        let (ct, ss) = kem::encapsulate(&ek, *coins);
        let ss = Zeroizing::new(ss);
        let pad = transport_pad(&ss, head, i, ct.as_ref());
        let mut masked = [0u8; 32];
        for (m, (a, b)) in masked.iter_mut().zip(key.iter().zip(pad.iter())) {
            *m = a ^ b;
        }
        parts.push(Part {
            position: i as u32,
            kem: ct.as_ref().to_vec(),
            masked,
            path: path(&d.levels, i),
        });
    }
    Ok(Sealed {
        public: d.public,
        parts,
    })
}

/// Seal to t of the committee under a label. `keys` holds every member's
/// committed ML-KEM key for the ticket, in committee order; they carry the
/// private parts and do not enter the public ciphertext.
pub fn seal(label: &Hash, t: usize, keys: &[PublicKey], plaintext: &[u8]) -> Result<Sealed, Error> {
    let mut k = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *k).map_err(|_| Error::Random)?;
    seal_with(&k, label, t, keys, plaintext)
}

const ETX: &[u8] = b"ef/private/etx";

/// What the ticket's key signs. The header holds the label, and with it
/// the block, the index and the ticket.
fn etx_digest(head: &[u8], rest: &Hash) -> Hash {
    sha3_256(&[ETX, &sha3_256(&[head]), rest])
}

/// The public encrypted transaction: the ciphertext, signed by the
/// ticket's one-time key for one block and index.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Etx {
    pub block: Hash,
    pub index: u32,
    pub signature: OneTimeSignature,
    pub ciphertext: Vec<u8>,
}

impl Etx {
    /// Sign with the ticket's one-time key, which is spent. The signature
    /// covers the header and the rest apart, so that a member can check a
    /// delivery against the signed header alone ([Warrant]).
    pub fn new(
        block: Hash,
        index: u32,
        key: OneTimeKey,
        ciphertext: Vec<u8>,
    ) -> Result<Self, Error> {
        let head = ciphertext.get(..HEAD).ok_or(Error::Encoding)?;
        let rest = sha3_256(&[&ciphertext[HEAD..]]);
        let signature = key.sign(&etx_digest(head, &rest));
        Ok(Self {
            block,
            index,
            signature,
            ciphertext,
        })
    }

    pub fn warrant(&self) -> Option<Warrant> {
        Some(Warrant {
            block: self.block,
            index: self.index,
            head: self.ciphertext.get(..HEAD)?.try_into().ok()?,
            rest: sha3_256(&[&self.ciphertext[HEAD..]]),
            signature: self.signature.clone(),
        })
    }

    /// What a member of the timeliness committee checks before it votes
    /// "seen": the ticket's holder signed this ciphertext for this block
    /// and index, the header names that context and the committee's (t, n),
    /// and the length is the one that n and a body allow. It returns the
    /// label.
    pub fn valid(&self, chain: &Chain, t: usize, n: usize) -> Result<Hash, Error> {
        if self.ciphertext.len() < HEAD + WRAP * n + body::OVERHEAD {
            return Err(Error::Encoding);
        }
        let w = self.warrant().ok_or(Error::Encoding)?;
        w.valid(chain, t, n).map(|(_, label)| label)
    }
}

/// The part of an encrypted transaction that a delivery is checked
/// against: the header and the holder's signature, without the wraps and
/// the body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Warrant {
    pub block: Hash,
    pub index: u32,
    pub head: [u8; HEAD],
    /// The hash of everything after the header.
    pub rest: Hash,
    pub signature: OneTimeSignature,
}

impl Warrant {
    pub const LEN: usize = 32 + 4 + HEAD + 32 + OneTimeSignature::LEN;

    /// The block is known, the ticket is at that index, the header names
    /// the context of that block, index and ticket and the committee's
    /// (t, n), and the ticket's holder signed it. Returns the slot and the
    /// label.
    pub fn valid(&self, chain: &Chain, t: usize, n: usize) -> Result<(u64, Hash), Error> {
        let b = chain.get(&self.block).ok_or(Error::Unknown)?;
        let ticket = b.tickets.get(self.index as usize).ok_or(Error::Unknown)?;
        let label = context(&self.block, self.index, &ticket.id());
        if self.head[..PRE] != prefix(&label, t, n)[..] {
            return Err(Error::WrongLabel);
        }
        if !self
            .signature
            .verify(&ticket.holder, &etx_digest(&self.head, &self.rest))
        {
            return Err(Error::Signature);
        }
        Ok((b.slot, label))
    }
}

/// What the sender sends one member, point to point.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Delivery {
    pub warrant: Warrant,
    pub part: Part,
}

impl Delivery {
    pub fn encode(&self) -> Vec<u8> {
        let w = &self.warrant;
        let mut out = w.block.to_vec();
        out.extend(w.index.to_le_bytes());
        out.extend(w.head);
        out.extend(w.rest);
        out.extend(w.signature.encode());
        out.extend(self.part.position.to_le_bytes());
        out.extend(&self.part.kem);
        out.extend(self.part.masked);
        out.extend(self.part.path.as_flattened());
        out
    }
}

/// The member's computation on a delivery, before any check of the
/// result: decapsulate and take the transport pad off.
fn unmask(
    seed: &[u8; 64],
    head: &[u8],
    position: usize,
    ct: &[u8],
    masked: &Key,
) -> Result<Zeroizing<Key>, Error> {
    let parsed = kem::MlKem768Ciphertext::try_from(ct).map_err(|_| Error::Encoding)?;
    let pair = kem::generate_key_pair(*seed);
    let ss = Zeroizing::new(kem::decapsulate(pair.private_key(), &parsed));
    let pad = transport_pad(&ss, head, position, ct);
    let mut key = Zeroizing::new([0u8; 32]);
    for (k, (m, p)) in key.iter_mut().zip(masked.iter().zip(pad.iter())) {
        *k = m ^ p;
    }
    Ok(key)
}

// -------------------------------------------------------------- opening

/// What opening gives: K, the plaintext, and every member's key, so that
/// a signed key can be judged.
pub struct Opened {
    pub key: Key,
    pub plaintext: Vec<u8>,
    pub member_keys: Vec<Key>,
}

/// Check a public ciphertext against K: open the body, rebuild the whole
/// ciphertext from K and compare byte for byte. Hashing only. This is all
/// a validator does for a block that carries K.
pub fn check(public: &[u8], label: &Hash, t: usize, n: usize, k: &Key) -> Result<Opened, Error> {
    let body_at = HEAD + WRAP * n;
    if public.len() < body_at + body::OVERHEAD {
        return Err(Error::Encoding);
    }
    if public[..PRE] != prefix(label, t, n)[..] {
        return Err(Error::WrongLabel);
    }
    let body_key = x(&[b"ef/private/body", k, &public[..HEAD]]);
    let plaintext = body::open(&body_key, &public[..body_at], &public[body_at..])
        .map_err(|_| Error::Inconsistent)?;
    let d = derive(k, label, t, n, &plaintext)?;
    if d.public != public {
        return Err(Error::Inconsistent);
    }
    Ok(Opened {
        key: *k,
        plaintext,
        member_keys: d.keys.iter().map(|k| **k).collect(),
    })
}

/// Open with the first t keys of distinct members, as given. One wrong key
/// among them gives `Inconsistent`, and so does a ciphertext that its
/// sender made wrong: without paths the two look the same.
pub fn open(
    public: &[u8],
    label: &Hash,
    t: usize,
    n: usize,
    keys: &[(usize, Key)],
) -> Result<Opened, Error> {
    if public.len() < HEAD + WRAP * n + body::OVERHEAD {
        return Err(Error::Encoding);
    }
    let pre = prefix(label, t, n);
    if public[..PRE] != pre[..] {
        return Err(Error::WrongLabel);
    }
    let mut points: Vec<(u16, Key)> = Vec::with_capacity(t);
    for &(i, key) in keys {
        if i >= n || points.iter().any(|p| p.0 == (i + 1) as u16) {
            continue;
        }
        let pad = wrap_pad(&key, &pre, i);
        let mut share = [0u8; 32];
        let wrap = &public[HEAD + WRAP * i..HEAD + WRAP * (i + 1)];
        for (s, (w, p)) in share.iter_mut().zip(wrap.iter().zip(pad.iter())) {
            *s = w ^ p;
        }
        points.push(((i + 1) as u16, share));
        if points.len() == t {
            break;
        }
    }
    if points.len() < t {
        return Err(Error::Insufficient);
    }
    check(public, label, t, n, &interpolate(&points))
}

/// A key with its path to the root in the header.
pub type Proved = (usize, Key, Vec<Hash>);

/// Open with keys that come with their paths. A key whose path does not
/// lead to the root in the header is skipped. `Inconsistent` is then the
/// sender's fault and nobody else's: t keys that the header itself commits
/// to do not give a key under which the ciphertext is well formed, and if
/// any t of them did, every t would.
pub fn open_proved(
    public: &[u8],
    label: &Hash,
    t: usize,
    n: usize,
    keys: &[Proved],
) -> Result<Opened, Error> {
    let root = public.get(PRE..HEAD).ok_or(Error::Encoding)?;
    let pre = prefix(label, t, n);
    let good: Vec<(usize, Key)> = keys
        .iter()
        .filter(|(i, key, path)| {
            climb(n, *i, leaf(&pre, *i, key), path).is_some_and(|r| r == root)
        })
        .map(|(i, key, _)| (*i, *key))
        .collect();
    open(public, label, t, n, &good)
}

// --------------------------------------------------------------- member

struct Held {
    slot: u64,
    block: Hash,
    key: Zeroizing<Key>,
    path: Vec<Hash>,
}

/// A member's signed word on which tickets of a block it holds a key for.
/// Sent before the bitfield is made.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Holding {
    pub member: u32,
    pub block: Hash,
    pub held: Vec<bool>,
    pub signature: Vec<u8>,
}

const HOLDING: &[u8] = b"ef/private/holding";

impl Holding {
    fn digest(member: u32, block: &Hash, held: &[bool]) -> Hash {
        let bits: Vec<u8> = held.iter().map(|&b| b as u8).collect();
        sha3_256(&[HOLDING, &member.to_le_bytes(), block, &bits])
    }
    pub const fn len(tickets: usize) -> usize {
        4 + 32 + tickets.div_ceil(8) + pqtr_core::sig::SIG_LEN
    }
}

/// A member's signed keys for the seen tickets of one block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    pub member: u32,
    pub block: Hash,
    /// The seen tickets that this response answers.
    pub seen: Vec<u32>,
    /// The keys the member holds among them, by ticket index.
    pub keys: Vec<(u32, Key)>,
    pub signature: Vec<u8>,
}

const RESPONSE: &[u8] = b"ef/private/response";

impl Response {
    fn digest(member: u32, block: &Hash, seen: &[u32], keys: &[(u32, Key)]) -> Hash {
        let mut body = Vec::with_capacity(4 * seen.len() + 36 * keys.len() + 4);
        body.extend((seen.len() as u32).to_le_bytes());
        for j in seen {
            body.extend(j.to_le_bytes());
        }
        for (j, key) in keys {
            body.extend(j.to_le_bytes());
            body.extend(key);
        }
        sha3_256(&[RESPONSE, &member.to_le_bytes(), block, &body])
    }
    pub fn key(&self, index: u32) -> Option<Key> {
        self.keys.iter().find(|(j, _)| *j == index).map(|(_, k)| *k)
    }
    pub fn len(&self) -> usize {
        4 + 32 + 4 + self.seen.len().div_ceil(8) + 32 * self.keys.len() + self.signature.len()
    }
}

#[derive(Debug)]
pub enum Action {
    /// The ticket block has no child on this member's chain yet.
    Wait,
    /// The keys of the seen tickets, and their paths, which are public
    /// from now on and which the member serves when an opener asks. The
    /// slot is erased.
    Respond {
        response: Response,
        paths: BTreeMap<u32, Vec<Hash>>,
    },
    /// The payload was rejected and the tickets are void. The slot is
    /// erased.
    Empty,
    Refuse(Refusal),
}

/// One member of the release committee: the committed schedule and the
/// chain rules of `slot`, and the delivered keys.
pub struct Keeper {
    pub member: Member,
    pub position: usize,
    held: BTreeMap<Hash, Held>,
}

impl Keeper {
    pub fn new(member: Member, position: usize) -> Self {
        Self {
            member,
            position,
            held: BTreeMap::new(),
        }
    }

    /// Take a delivery. Every check comes before the key is stored: the
    /// delivery is for this member; the block and ticket exist and the
    /// ticket's holder signed a header for exactly this context and the
    /// committee's (t, n); no key is held for the context yet; the lane
    /// still exists; and the decapsulated key is the leaf that its path
    /// and the signed root name. A delivery that fails leaves no state.
    pub fn accept(&mut self, chain: &Chain, panel: &Panel, d: &Delivery) -> Result<(), Error> {
        if d.part.position as usize != self.position {
            return Err(Error::Position);
        }
        let n = panel.committee.size();
        let (slot, label) = d.warrant.valid(chain, panel.committee.t, n)?;
        if self.held.contains_key(&label) {
            return Err(Error::Duplicate);
        }
        let seed = self
            .member
            .seed(slot, d.warrant.index)
            .map_err(|_| Error::Erased)?;
        let head = &d.warrant.head;
        let key = unmask(&seed, head, self.position, &d.part.kem, &d.part.masked)?;
        let leaf = leaf(&head[..PRE], self.position, &key);
        if climb(n, self.position, leaf, &d.part.path).is_none_or(|r| r != head[PRE..]) {
            return Err(Error::Key);
        }
        self.held.insert(
            label,
            Held {
                slot,
                block: d.warrant.block,
                key,
                path: d.part.path.clone(),
            },
        );
        Ok(())
    }

    /// Whether this member holds a key for a context.
    pub fn holds(&self, label: &Hash) -> bool {
        self.held.contains_key(label)
    }

    /// Bytes of state per held ticket: the label, the key and its path.
    pub fn state(&self) -> usize {
        self.held
            .values()
            .map(|h| 32 + 32 + 32 * h.path.len())
            .sum()
    }

    fn label(chain: &Chain, block: &Hash, index: u32) -> Option<Hash> {
        let ticket = chain.get(block)?.tickets.get(index as usize)?;
        Some(context(block, index, &ticket.id()))
    }

    fn sign_holding(&self, block: Hash, held: Vec<bool>) -> Holding {
        Holding {
            member: self.member.id,
            block,
            signature: self
                .member
                .sign(HOLDING, &Holding::digest(self.member.id, &block, &held)),
            held,
        }
    }

    /// The signed list of the tickets of `block` that this member holds a
    /// key for.
    pub fn holding(&self, chain: &Chain, block: Hash) -> Option<Holding> {
        let tickets = chain.get(&block)?.tickets.len() as u32;
        let held = (0..tickets)
            .map(|j| Self::label(chain, &block, j).is_some_and(|l| self.holds(&l)))
            .collect();
        Some(self.sign_holding(block, held))
    }

    /// What a corrupt member can sign: that it holds whatever it likes.
    pub fn claim(&self, block: Hash, held: Vec<bool>) -> Holding {
        self.sign_holding(block, held)
    }

    /// What a corrupt member can sign: any response under its own name.
    pub fn sign_response(&self, block: Hash, seen: Vec<u32>, keys: Vec<(u32, Key)>) -> Response {
        let id = self.member.id;
        Response {
            member: id,
            block,
            signature: self
                .member
                .sign(RESPONSE, &Response::digest(id, &block, &seen, &keys)),
            seen,
            keys,
        }
    }

    /// What a corrupt member can publish while it still holds them: the
    /// keys of any tickets of any block, signed or not. An honest member
    /// never calls this.
    pub fn leak(&self, chain: &Chain, block: Hash, tickets: &[u32]) -> Vec<(u32, Key)> {
        tickets
            .iter()
            .filter_map(|&j| {
                let held = self.held.get(&Self::label(chain, &block, j)?)?;
                Some((j, *held.key))
            })
            .collect()
    }

    fn erase(&mut self, slot: u64) {
        self.held.retain(|_, h| h.slot != slot);
        self.member.void(slot);
    }

    /// The release rule for the tickets of `block`: the predicate of
    /// `slot` ([Member::judge]), with a bitfield that sets no bit for a
    /// ticket that fewer than `panel.hold` members said they hold. The
    /// member then signs the keys it holds for the seen tickets and erases
    /// the slot: the keys of the tickets that were not seen, the keys of
    /// every other block of the slot, and the lane.
    pub fn act(
        &mut self,
        view: &View,
        panel: &Panel,
        holdings: &[Holding],
        block: Hash,
    ) -> Result<Action, Error> {
        // A ticket that fewer than `hold` members hold must not be seen,
        // whatever the timeliness votes say.
        let tickets = view.chain.get(&block).map_or(0, |b| b.tickets.len());
        let holders = panel.holders(&block, tickets, holdings);
        let limit = |allowed: &mut [Bound]| {
            for (bound, &have) in allowed.iter_mut().zip(&holders) {
                if have < panel.hold {
                    *bound = Bound::MustNot;
                }
            }
        };
        let (slot, seen) = match self.member.judge_with(view, block, &limit) {
            Verdict::Wait => return Ok(Action::Wait),
            Verdict::Refuse(reason) => {
                return Ok(Action::Refuse(self.member.refusal(block, reason)));
            }
            Verdict::Void => {
                let slot = view.chain.get(&block).expect("judged").slot;
                self.erase(slot);
                return Ok(Action::Empty);
            }
            Verdict::Resolve { slot, seen, .. } => (slot, seen),
        };
        if self.member.seed(slot, 0).is_err() {
            return Err(Error::Erased);
        }
        let included = seen.included();
        let (mut keys, mut paths) = (Vec::new(), BTreeMap::new());
        for &j in &included {
            let label = Self::label(view.chain, &block, j).ok_or(Error::Unknown)?;
            if let Some(held) = self.held.get(&label) {
                keys.push((j, *held.key));
                paths.insert(j, held.path.clone());
            }
        }
        let response = self.sign_response(block, included, keys);
        self.erase(slot);
        Ok(Action::Respond { response, paths })
    }

    /// Finality: erase every key whose block is not on the finalized
    /// chain, up to the finalized block's slot, and the lane of every slot
    /// that has no block there.
    pub fn finalize(&mut self, chain: &Chain, finalized: Hash) {
        let Some(last) = chain.get(&finalized).map(|b| b.slot) else {
            return;
        };
        self.held
            .retain(|_, h| h.slot > last || chain.contains(finalized, h.block));
        self.member.finalize(chain, finalized);
    }

    /// The circuit breaker voided the pending tickets of `slot`.
    pub fn void(&mut self, slot: u64) {
        self.erase(slot);
    }

    /// What a thief finds: the member's schedule secret and every key it
    /// holds, by label.
    pub fn stolen(&self) -> (Master, Vec<(Hash, Key)>) {
        (
            self.member.stolen(),
            self.held.iter().map(|(l, h)| (*l, *h.key)).collect(),
        )
    }
}

// ------------------------------------------------------------ committee

/// The committee as the chain knows it, and the number of members that
/// must say they hold a ticket's key before its bit may be set.
pub struct Panel {
    pub committee: Committee,
    /// Between t and n. With `hold` signed holders of whom at most
    /// hold − t withhold, a seen ticket opens; an honest sender's ticket
    /// can be seen while at most n − hold members are without its key.
    pub hold: usize,
}

/// What a block carries for one seen ticket of its grandparent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// K. The transaction is whatever [check] gives.
    Key(Key),
    /// t keys with their paths that do not open the ciphertext: the sender
    /// made it wrong, and the ticket is not executed.
    Bad(Vec<Proved>),
}

impl Panel {
    pub fn position(&self, member: u32) -> Option<usize> {
        self.committee
            .records
            .iter()
            .position(|(c, _)| c.member == member)
    }

    fn signed(&self, member: u32, ctx: &[u8], digest: &Hash, signature: &[u8]) -> bool {
        self.position(member)
            .is_some_and(|p| self.committee.records[p].1.verify(ctx, digest, signature))
    }

    pub fn holding_valid(&self, h: &Holding) -> bool {
        let digest = Holding::digest(h.member, &h.block, &h.held);
        self.signed(h.member, HOLDING, &digest, &h.signature)
    }

    pub fn response_valid(&self, r: &Response) -> bool {
        let digest = Response::digest(r.member, &r.block, &r.seen, &r.keys);
        self.signed(r.member, RESPONSE, &digest, &r.signature)
    }

    /// For each ticket of `block`, the number of members whose signed
    /// holding says they hold its key. One holding per member counts.
    pub fn holders(&self, block: &Hash, tickets: usize, holdings: &[Holding]) -> Vec<usize> {
        let mut by_member: BTreeMap<u32, &Holding> = BTreeMap::new();
        for h in holdings {
            if h.block == *block && h.held.len() == tickets && self.holding_valid(h) {
                by_member.entry(h.member).or_insert(h);
            }
        }
        (0..tickets)
            .map(|j| by_member.values().filter(|h| h.held[j]).count())
            .collect()
    }

    /// The keys for one ticket of `block` from the members' signed
    /// responses, by committee position. The signature is what lets a
    /// wrong key be held against its member ([wrong_key]).
    pub fn keys(&self, block: &Hash, index: u32, responses: &[Response]) -> Vec<(usize, Key)> {
        responses
            .iter()
            .filter(|r| r.block == *block && self.response_valid(r))
            .filter_map(|r| Some((self.position(r.member)?, r.key(index)?)))
            .collect()
    }

    /// What every validator does with the key part of a block: for one
    /// seen ticket, the transaction, or None for a ciphertext that its
    /// sender made wrong. An error means the block is invalid.
    pub fn settle(
        &self,
        chain: &Chain,
        etx: &Etx,
        outcome: &Outcome,
    ) -> Result<Option<Vec<u8>>, Error> {
        let (t, n) = (self.committee.t, self.committee.size());
        let label = etx.valid(chain, t, n)?;
        match outcome {
            Outcome::Key(k) => check(&etx.ciphertext, &label, t, n, k).map(|o| Some(o.plaintext)),
            Outcome::Bad(keys) => match open_proved(&etx.ciphertext, &label, t, n, keys) {
                Err(Error::Inconsistent) => Ok(None),
                Ok(_) => Err(Error::NotExcluded),
                Err(e) => Err(e),
            },
        }
    }
}

// ------------------------------------------------------------- evidence

/// A member's signed key for a ticket that the finalized chain does not
/// show as seen: its block lost, or its bit is not set. Whether the ticket
/// was seen is the verifier's fact. The path shows that the signed key is
/// the one the ticket's header commits to, whatever block the response
/// names; the sender has the path.
pub struct Unseen {
    pub response: Response,
    pub warrant: Warrant,
    pub path: Vec<Hash>,
}

impl Unseen {
    /// The member this names.
    pub fn verify(&self, panel: &Panel, chain: &Chain, seen: bool) -> Result<u32, Error> {
        let (t, n) = (panel.committee.t, panel.committee.size());
        if !panel.response_valid(&self.response) {
            return Err(Error::Signature);
        }
        let position = panel.position(self.response.member).ok_or(Error::Unknown)?;
        self.warrant.valid(chain, t, n)?;
        let key = self
            .response
            .key(self.warrant.index)
            .ok_or(Error::NotExcluded)?;
        let head = &self.warrant.head;
        let leaf = leaf(&head[..PRE], position, &key);
        if climb(n, position, leaf, &self.path).is_none_or(|r| r != head[PRE..]) {
            return Err(Error::Key);
        }
        if seen {
            return Err(Error::NotExcluded);
        }
        Ok(self.response.member)
    }
}

/// A member said it holds a ticket's key and then answered the bitfield
/// that shows the ticket as seen without that key.
pub struct Withheld {
    pub holding: Holding,
    pub response: Response,
}

impl Withheld {
    /// The member this names, and the ticket.
    pub fn verify(&self, panel: &Panel) -> Result<(u32, u32), Error> {
        let (h, r) = (&self.holding, &self.response);
        if !panel.holding_valid(h) || !panel.response_valid(r) {
            return Err(Error::Signature);
        }
        if h.member != r.member || h.block != r.block {
            return Err(Error::WrongLabel);
        }
        r.seen
            .iter()
            .find(|&&j| h.held.get(j as usize) == Some(&true) && r.key(j).is_none())
            .map(|&j| (r.member, j))
            .ok_or(Error::NotExcluded)
    }
}

/// Once a ciphertext is open: the member signed a key for it that is not
/// its key.
pub fn wrong_key(panel: &Panel, response: &Response, index: u32, opened: &Opened) -> bool {
    let Some(position) = panel.position(response.member) else {
        return false;
    };
    panel.response_valid(response)
        && response
            .key(index)
            .is_some_and(|k| opened.member_keys.get(position) != Some(&k))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn committee(n: u8) -> (Vec<[u8; 64]>, Vec<PublicKey>) {
        let seeds: Vec<[u8; 64]> = (0..n).map(|i| [i + 1; 64]).collect();
        let keys = seeds
            .iter()
            .map(|s| *kem::generate_key_pair(*s).pk())
            .collect();
        (seeds, keys)
    }

    #[test]
    fn field_inverse_and_table() {
        for a in 1..=u16::MAX {
            assert_eq!(mul(a, inv(a)), 1);
        }
        // The table agrees with the shift-and-add product.
        let slow = |mut a: u16, mut b: u16| {
            let mut p = 0;
            while b != 0 {
                if b & 1 == 1 {
                    p ^= a;
                }
                let high = a & 0x8000;
                a <<= 1;
                if high != 0 {
                    a ^= 0x100b;
                }
                b >>= 1;
            }
            p
        };
        for (a, b) in [(2, 0x8000), (0xffff, 0xffff), (0x1234, 0xabcd), (7, 0)] {
            assert_eq!(mul(a, b), slow(a, b));
        }
    }

    #[test]
    fn any_t_shares_give_the_key_and_fewer_do_not() {
        let (k, pre) = ([9u8; 32], prefix(&[1; 32], 3, 5));
        let s = shares(&k, &pre, 3, 5);
        let point = |i: usize| ((i + 1) as u16, *s[i]);
        assert_eq!(*interpolate(&[point(0), point(2), point(4)]), k);
        assert_eq!(*interpolate(&[point(4), point(1), point(3)]), k);
        assert_ne!(*interpolate(&[point(0), point(2)]), k);
    }

    #[test]
    fn a_path_names_one_position() {
        for n in [1usize, 2, 5, 8] {
            let leaves: Vec<Hash> = (0..n).map(|i| [i as u8 + 1; 32]).collect();
            let levels = tree(leaves.clone());
            let root = levels.last().unwrap()[0];
            for i in 0..n {
                let p = path(&levels, i);
                assert_eq!(p.len(), depth(n));
                assert_eq!(climb(n, i, leaves[i], &p), Some(root));
                assert_ne!(climb(n, i, [0xee; 32], &p), Some(root));
                if n > 1 {
                    assert_ne!(climb(n, (i + 1) % n, leaves[i], &p), Some(root));
                }
                assert_eq!(climb(n, n, leaves[i], &p), None);
            }
        }
    }

    /// The transport pad is a function of the signed header: the same
    /// ML-KEM ciphertext and masked key under another header give the
    /// member another key.
    #[test]
    fn the_transport_pad_is_bound_to_the_header() {
        let (seeds, keys) = committee(5);
        let k = [5u8; 32];
        let (victim, other) = ([4u8; 32], [6u8; 32]);
        let sealed = seal_with(&k, &victim, 3, &keys, b"pay").unwrap();
        let d = derive(&k, &victim, 3, 5, b"pay").unwrap();
        let other_head = derive(&k, &other, 3, 5, b"x").unwrap().public[..HEAD].to_vec();
        for (i, p) in sealed.parts.iter().enumerate() {
            let own = unmask(&seeds[i], &sealed.public[..HEAD], i, &p.kem, &p.masked).unwrap();
            assert_eq!(*own, *d.keys[i]);
            let grafted = unmask(&seeds[i], &other_head, i, &p.kem, &p.masked).unwrap();
            assert_ne!(*grafted, *d.keys[i]);
            let moved = unmask(&seeds[i], &sealed.public[..HEAD], i + 1, &p.kem, &p.masked);
            assert_ne!(*moved.unwrap(), *d.keys[i]);
        }
    }

    /// A sender that puts one member's share off the polynomial, under a
    /// body that authenticates: every set of openers gets the same answer,
    /// and it is an error. A sender that builds the root over other keys
    /// than K gives: the same.
    #[test]
    fn a_sender_cannot_split_openers() {
        let (label, k, t, n) = ([4u8; 32], [5u8; 32], 3, 5);
        let d = derive(&k, &label, t, n, b"pay").unwrap();
        let proved: Vec<Proved> = (0..n)
            .map(|i| (i, *d.keys[i], path(&d.levels, i)))
            .collect();
        let bare: Vec<(usize, Key)> = proved.iter().map(|(i, k, _)| (*i, *k)).collect();
        assert_eq!(open(&d.public, &label, t, n, &bare).unwrap().plaintext, b"pay");
        assert_eq!(
            open(&d.public, &label, t, n, &bare[..2]).err(),
            Some(Error::Insufficient)
        );
        assert_eq!(check(&d.public, &label, t, n, &k).unwrap().plaintext, b"pay");
        assert_eq!(
            check(&d.public, &label, t, n, &[6; 32]).err(),
            Some(Error::Inconsistent)
        );
        assert_eq!(
            check(&d.public, &[7; 32], t, n, &k).err(),
            Some(Error::WrongLabel)
        );

        // Change member 4's masked share and seal the body again over it.
        let body_at = HEAD + WRAP * n;
        let mut bad = d.public[..body_at].to_vec();
        bad[HEAD + WRAP * 4] ^= 1;
        let body_key = x(&[b"ef/private/body", &k, &d.public[..HEAD]]);
        let body = body::seal(&body_key, &bad, b"pay").unwrap();
        bad.extend(body);
        // The keys and their paths are unchanged.
        for set in [&proved[..3], &proved[2..], &proved[1..4]] {
            assert_eq!(
                open_proved(&bad, &label, t, n, set).err(),
                Some(Error::Inconsistent)
            );
        }
        assert_eq!(
            check(&bad, &label, t, n, &k).err(),
            Some(Error::Inconsistent)
        );
    }

    /// One wrong key among the first t spoils an opening without paths.
    /// With paths it is skipped, and a key that is right cannot be shown
    /// wrong.
    #[test]
    fn a_wrong_key_is_skipped_by_its_path() {
        let (label, k, t, n) = ([4u8; 32], [5u8; 32], 3, 5);
        let d = derive(&k, &label, t, n, b"pay").unwrap();
        let mut proved: Vec<Proved> = (0..n)
            .map(|i| (i, *d.keys[i], path(&d.levels, i)))
            .collect();
        proved[1].1 = [9; 32];
        let bare: Vec<(usize, Key)> = proved.iter().map(|(i, k, _)| (*i, *k)).collect();
        assert_eq!(
            open(&d.public, &label, t, n, &bare).err(),
            Some(Error::Inconsistent)
        );
        assert_eq!(
            open_proved(&d.public, &label, t, n, &proved)
                .unwrap()
                .plaintext,
            b"pay"
        );
        // Two more wrong keys leave two good ones.
        proved[0].1 = [9; 32];
        proved[2].1 = [9; 32];
        assert_eq!(
            open_proved(&d.public, &label, t, n, &proved).err(),
            Some(Error::Insufficient)
        );
        // The same member twice is one key.
        let twice = [bare[3], bare[3], bare[4]];
        assert_eq!(
            open(&d.public, &label, t, n, &twice).err(),
            Some(Error::Insufficient)
        );
    }
}
