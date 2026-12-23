//! Round transcripts: one signature per validator per round over everything
//! it sent in that round, in every session.
//!
//! A validator registers each message it sends, private or broadcast, of any
//! sub-protocol session, in its open [Transcript]. Closing the round gives
//! one 32-byte root. The validator signs one [Statement] that carries the
//! root; in a deployment the statement is the consensus vote of that round,
//! which it signs anyway, and `context` is the digest of whatever else the
//! vote says. A message is then authenticated by an [Opening] in place of a
//! signature: a reader holds it readable when it opens under the root its
//! sender signed for the round ([Roots::readable]), and a [Proof] shows the
//! same to anyone who holds the sender's key.
//!
//! Layout of a round. Broadcasts are the leaves of one tree. Private messages
//! are grouped by recipient: one tree per recipient, in the order registered,
//! and a top tree over the groups in ascending recipient order. A recipient
//! that holds everything its sender sent it in the round needs one top path
//! for all of it ([Delivery]), whatever the number of sessions; a single
//! message shown to a third party carries its place in the group as well.
//!
//! A delivery is everything its sender sent its recipient in the round only
//! if no other group under the same root is for that recipient. So a group
//! node names its recipient, and every node of the top tree names the least
//! and greatest recipient below it: a path checks, at each node, that the
//! recipients on the left are all below those on the right ([GroupBranch]).
//! Two paths to groups of one recipient under one root would meet at a node
//! whose left and right both hold that recipient.
//!
//! ```text
//! root    = H(root, half(0, #broadcasts, tree), half(1, #groups, top tree))
//! top     = H(top, lmin, lmax, rmin, rmax, left, right), lmax < rmin; a
//!           last node without a partner moves up as it is
//! group   = H(group, recipient, #leaves, tree over the leaves of one recipient)
//! leaf    = H(leaf, salt, sender, session, kind, recipient, index, body)
//! ```
//!
//! Private leaves are salted. Paths show hashes of other leaves, and a short
//! body could be guessed against them. The sender derives one salt per
//! recipient from the round's seed and one per leaf from that; a recipient
//! receives the former, a third party only the latter. A party that must
//! erase a message erases every salt its leaf salt derives from with it.
//!
//! Signatures here use the empty FIPS 204 context and carry their domain in
//! the signed bytes, so a collector can put the statements of a round, each
//! validator's with its own root, into one aggregate proof.
//!
//! What convicts a validator ([Evidence]): two different statements it signed
//! for one round, or two different bodies at one address, each opening under
//! a statement it signed. A message that opens under nothing its claimed
//! sender signed is unreadable and is evidence against nobody.
use crate::{
    Hash, keccak,
    merkle::{Tree, multiproof_root},
    sig, take,
};
use std::collections::{BTreeMap, BTreeSet};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// The recipient of a broadcast.
pub const PUBLIC: u32 = u32::MAX;

const ZERO: Hash = [0; 32];

/// The place of one message in one session. An address holds one message of
/// its sender for all time: `kind` is the protocol's own name for the message
/// (its round and type) and `index` tells apart several of one kind to one
/// recipient.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Address {
    pub session: Hash,
    pub kind: u32,
    pub to: u32,
    pub index: u32,
}

impl Address {
    fn bytes(&self) -> [u8; 44] {
        let mut out = [0; 44];
        out[..32].copy_from_slice(&self.session);
        out[32..36].copy_from_slice(&self.kind.to_le_bytes());
        out[36..40].copy_from_slice(&self.to.to_le_bytes());
        out[40..].copy_from_slice(&self.index.to_le_bytes());
        out
    }
}

// Every field before the body has a fixed width.
fn leaf(sender: u32, address: &Address, salt: &Hash, body: &[u8]) -> Hash {
    keccak(&[
        b"pqtr/auth/v1/leaf",
        salt,
        &sender.to_le_bytes(),
        &address.bytes(),
        body,
    ])
}

fn group_salt(seed: &Hash, to: u32) -> Hash {
    keccak(&[b"pqtr/auth/v1/salt/group", seed, &to.to_le_bytes()])
}

/// The salt of the leaf at position `at` of a recipient's group, from the
/// group's salt.
pub fn leaf_salt(group: &Hash, at: u32) -> Hash {
    keccak(&[b"pqtr/auth/v1/salt/leaf", group, &at.to_le_bytes()])
}

fn group_node(to: u32, count: u32, root: &Hash) -> Hash {
    keccak(&[
        b"pqtr/auth/v2/group",
        &to.to_le_bytes(),
        &count.to_le_bytes(),
        root,
    ])
}

/// A node of the top tree: the least and greatest recipient below it, and its
/// hash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Span {
    pub min: u32,
    pub max: u32,
    pub hash: Hash,
}

impl Span {
    fn group(to: u32, count: u32, root: &Hash) -> Self {
        Self {
            min: to,
            max: to,
            hash: group_node(to, count, root),
        }
    }

    /// The parent of two nodes whose recipients are in order, left below
    /// right.
    fn join(left: &Self, right: &Self) -> Option<Self> {
        let sound = left.min <= left.max && left.max < right.min && right.min <= right.max;
        sound.then(|| Self {
            min: left.min,
            max: right.max,
            hash: keccak(&[
                b"pqtr/auth/v2/top",
                &left.min.to_le_bytes(),
                &left.max.to_le_bytes(),
                &right.min.to_le_bytes(),
                &right.max.to_le_bytes(),
                &left.hash,
                &right.hash,
            ]),
        })
    }
}

/// The top tree, level by level from the groups up. None unless the
/// recipients strictly ascend.
fn top_levels(groups: Vec<Span>) -> Option<Vec<Vec<Span>>> {
    if groups.is_empty() {
        return None;
    }
    let mut levels = vec![groups];
    while levels.last()?.len() > 1 {
        let level = levels.last()?;
        let mut up = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            up.push(match pair {
                [l, r] => Span::join(l, r)?,
                [last] => *last,
                _ => unreachable!(),
            });
        }
        levels.push(up);
    }
    Some(levels)
}

/// A group's place in the top tree: its index, the number of groups, and
/// the siblings from the group up with the recipients below each, without
/// partners for unpaired last nodes (as [Branch]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupBranch {
    pub index: u32,
    pub count: u32,
    pub siblings: Vec<Span>,
}

impl GroupBranch {
    fn of(levels: &[Vec<Span>], index: u32) -> Option<Self> {
        let count = levels.first()?.len() as u32;
        let mut siblings = vec![];
        let mut i = index as usize;
        for level in &levels[..levels.len() - 1] {
            if let Some(s) = level.get(i ^ 1) {
                siblings.push(*s);
            }
            i >>= 1;
        }
        Some(Self {
            index,
            count,
            siblings,
        })
    }

    /// The top tree's root over this path, from the group of `to` with
    /// `leaves` messages under `root`; None if the path does not have its
    /// shape or puts recipients out of order.
    fn root(&self, to: u32, leaves: u32, root: &Hash) -> Option<Hash> {
        if self.index >= self.count || self.siblings.len() != branch_len(self.count, self.index) {
            return None;
        }
        let (mut node, mut i, mut width) = (Span::group(to, leaves, root), self.index, self.count);
        let mut siblings = self.siblings.iter();
        while width > 1 {
            if i ^ 1 < width {
                let s = siblings.next()?;
                node = match i & 1 {
                    1 => Span::join(s, &node)?,
                    _ => Span::join(&node, s)?,
                };
            }
            i >>= 1;
            width = width.div_ceil(2);
        }
        Some(node.hash)
    }
}

fn half(private: bool, count: u32, root: &Hash) -> Hash {
    keccak(&[
        b"pqtr/auth/v1/half",
        &[private as u8],
        &count.to_le_bytes(),
        root,
    ])
}

fn empty(private: bool) -> Hash {
    half(private, 0, &ZERO)
}

fn round_root(public: &Hash, private: &Hash) -> Hash {
    keccak(&[b"pqtr/auth/v1/root", public, private])
}

/// One leaf of one tree: its index, the tree's leaf count, and the sibling
/// hashes from the leaf up, without the duplicates of unpaired last nodes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Branch {
    pub index: u32,
    pub count: u32,
    pub siblings: Vec<Hash>,
}

/// The number of sibling hashes in the [Branch] of leaf `index` among `count`.
pub fn branch_len(count: u32, index: u32) -> usize {
    let (mut width, mut i, mut len) = (count, index, 0);
    while width > 1 {
        len += usize::from(i ^ 1 < width);
        i >>= 1;
        width = width.div_ceil(2);
    }
    len
}

impl Branch {
    fn of(tree: &Tree, count: u32, index: u32) -> Option<Self> {
        Some(Self {
            index,
            count,
            siblings: tree.multiproof(&[index])?,
        })
    }

    fn root(&self, leaf: Hash) -> Option<Hash> {
        multiproof_root(self.count, &[(self.index, leaf)], &self.siblings)
    }
}

fn put_span(out: &mut Vec<u8>, s: &Span) {
    out.extend(s.min.to_le_bytes());
    out.extend(s.max.to_le_bytes());
    out.extend(s.hash);
}

impl GroupBranch {
    /// Consume the [branch_len] siblings of a group at `index` among `count`
    /// (an index inside the tree), each its least and greatest recipient and its hash.
    /// On a truncated input the cursor stays put.
    fn take(input: &mut &[u8], index: u32, count: u32) -> Option<Self> {
        let mut b = *input;
        let siblings = (0..branch_len(count, index))
            .map(|_| {
                let min = u32::from_le_bytes(take(&mut b)?);
                let max = u32::from_le_bytes(take(&mut b)?);
                Some(Span {
                    min,
                    max,
                    hash: take(&mut b)?,
                })
            })
            .collect::<Option<_>>()?;
        *input = b;
        Some(GroupBranch {
            index,
            count,
            siblings,
        })
    }
}

/// What authenticates one message under its sender's round root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opening {
    /// The leaf's salt. None for a broadcast.
    pub salt: Option<Hash>,
    /// The message among its sender's messages to this recipient in the
    /// round, or among its broadcasts.
    pub leaf: Branch,
    /// The recipient's group among the sender's recipients. None for a
    /// broadcast.
    pub group: Option<GroupBranch>,
    /// The other half of the round: the broadcasts for a private message and
    /// the private messages for a broadcast. None when that half is empty.
    pub other: Option<Hash>,
}

impl Opening {
    /// The round root under which `sender` sent `body` at `address`, if this
    /// opening has the form of that address.
    pub fn root(&self, sender: u32, address: &Address, body: &[u8]) -> Option<Hash> {
        let private = address.to != PUBLIC;
        if private != self.salt.is_some()
            || private != self.group.is_some()
            || self.other == Some(empty(!private))
        {
            return None;
        }
        let salt = self.salt.unwrap_or(ZERO);
        let inner = self.leaf.root(leaf(sender, address, &salt, body))?;
        let other = self.other.unwrap_or(empty(!private));
        Some(match &self.group {
            Some(group) => {
                let top = group.root(address.to, self.leaf.count, &inner)?;
                round_root(&other, &half(true, group.count, &top))
            }
            None => round_root(&half(false, self.leaf.count, &inner), &other),
        })
    }

    /// Hashes carried: the salt, the sibling paths and the other half.
    pub fn hashes(&self) -> usize {
        usize::from(self.salt.is_some())
            + self.leaf.siblings.len()
            + self.group.as_ref().map_or(0, |g| g.siblings.len())
            + usize::from(self.other.is_some())
    }

    /// Bytes on a wire that derives nothing from context: a flag byte, an
    /// index and a count per tree, the hashes, and two recipients per
    /// sibling in the top tree.
    pub fn wire_len(&self) -> usize {
        let bounds = self.group.as_ref().map_or(0, |g| 8 * g.siblings.len());
        1 + 8 * (1 + usize::from(self.group.is_some())) + 32 * self.hashes() + bounds
    }

    /// The wire form, [Opening::wire_len] bytes, for an opening whose branches have
    /// their [branch_len] siblings: flags (salt, group, other half), index and
    /// count of the leaf's tree and of the group's, then the salt, the leaf
    /// siblings, the group siblings (each its least and greatest recipient and
    /// its hash), and the other half.
    pub fn encode(&self) -> Vec<u8> {
        let flags = u8::from(self.salt.is_some())
            | u8::from(self.group.is_some()) << 1
            | u8::from(self.other.is_some()) << 2;
        let mut out = vec![flags];
        out.extend(self.leaf.index.to_le_bytes());
        out.extend(self.leaf.count.to_le_bytes());
        if let Some(g) = &self.group {
            out.extend(g.index.to_le_bytes());
            out.extend(g.count.to_le_bytes());
        }
        out.extend(self.salt.iter().flatten());
        out.extend(self.leaf.siblings.iter().flatten());
        for s in self.group.iter().flat_map(|g| &g.siblings) {
            put_span(&mut out, s);
        }
        out.extend(self.other.iter().flatten());
        out
    }

    /// Consume one opening. On a malformed or truncated one the cursor
    /// stays put.
    pub fn decode(input: &mut &[u8]) -> Option<Self> {
        let mut b = *input;
        let [flags] = take(&mut b)?;
        if flags > 7 {
            return None;
        }
        let shape = |b: &mut &[u8]| {
            let index = u32::from_le_bytes(take(b)?);
            let count = u32::from_le_bytes(take(b)?);
            (index < count).then_some((index, count))
        };
        let leaf = shape(&mut b)?;
        let group = if flags & 2 != 0 {
            Some(shape(&mut b)?)
        } else {
            None
        };
        let hash = |b: &mut &[u8], present: bool| match present {
            true => take::<32>(b).map(Some),
            false => Some(None),
        };
        let branch = |b: &mut &[u8], (index, count)| {
            let siblings = (0..branch_len(count, index))
                .map(|_| take(b))
                .collect::<Option<_>>()?;
            Some(Branch {
                index,
                count,
                siblings,
            })
        };
        let salt = hash(&mut b, flags & 1 != 0)?;
        let leaf = branch(&mut b, leaf)?;
        let group = match group {
            Some((index, count)) => Some(GroupBranch::take(&mut b, index, count)?),
            None => None,
        };
        let other = hash(&mut b, flags & 4 != 0)?;
        *input = b;
        Some(Self {
            salt,
            leaf,
            group,
            other,
        })
    }
}

/// What one validator signs for one round.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Statement {
    pub validator: u32,
    pub round: u64,
    /// The root of everything the validator sent in the round.
    pub root: Hash,
    /// Digest of everything else the same signature covers (for a consensus
    /// vote: the instance, the chain digest, release shares).
    pub context: Hash,
}

impl Statement {
    /// The signed bytes. The domain is inside them.
    pub fn digest(&self) -> Hash {
        keccak(&[
            b"pqtr/auth/v1/round",
            &self.validator.to_le_bytes(),
            &self.round.to_le_bytes(),
            &self.root,
            &self.context,
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signed {
    pub statement: Statement,
    pub signature: Vec<u8>,
}

impl Signed {
    pub fn sign(statement: Statement, key: &sig::SigningKey) -> Self {
        Self {
            signature: key.sign(b"", &statement.digest()),
            statement,
        }
    }

    pub fn verify(&self, key: &sig::VerifyKey) -> bool {
        key.verify(b"", &self.statement.digest(), &self.signature)
    }
}

/// Where a registered message sits in its round.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Handle {
    pub to: u32,
    pub at: u32,
}

/// The open round of one validator. It keeps a hash per message.
pub struct Transcript {
    sender: u32,
    round: u64,
    seed: Zeroizing<Hash>,
    public: Vec<Hash>,
    private: BTreeMap<u32, Vec<Hash>>,
    taken: BTreeSet<Address>,
}

impl Transcript {
    /// `seed` is fresh secret randomness of the sender: every salt of the
    /// round derives from it.
    pub fn new(sender: u32, round: u64, seed: Hash) -> Self {
        Self {
            sender,
            round,
            seed: Zeroizing::new(seed),
            public: vec![],
            private: BTreeMap::new(),
            taken: BTreeSet::new(),
        }
    }

    /// Commit to sending `body` at `address`. None if this round already
    /// holds a message at that address.
    pub fn register(&mut self, address: Address, body: &[u8]) -> Option<Handle> {
        self.taken.insert(address).then(|| self.push(address, body))
    }

    fn push(&mut self, address: Address, body: &[u8]) -> Handle {
        let to = address.to;
        if to == PUBLIC {
            self.public.push(leaf(self.sender, &address, &ZERO, body));
            return Handle {
                to,
                at: self.public.len() as u32 - 1,
            };
        }
        let salts = group_salt(&self.seed, to);
        let leaves = self.private.entry(to).or_default();
        let at = leaves.len() as u32;
        leaves.push(leaf(self.sender, &address, &leaf_salt(&salts, at), body));
        Handle { to, at }
    }

    pub fn is_empty(&self) -> bool {
        self.public.is_empty() && self.private.is_empty()
    }

    /// End the round. `context` goes into the statement beside the root.
    pub fn close(self, context: Hash) -> Closed {
        let tree = |leaves: Vec<Hash>| {
            let count = leaves.len() as u32;
            Tree::new(leaves).map(|tree| (tree, count))
        };
        let public = tree(self.public);
        let groups: Vec<_> = self
            .private
            .into_iter()
            .filter_map(|(to, leaves)| tree(leaves).map(|(tree, count)| (to, tree, count)))
            .collect();
        // The groups ascend: they come out of a map keyed by recipient.
        let top = top_levels(
            groups
                .iter()
                .map(|(to, tree, count)| Span::group(*to, *count, &tree.root()))
                .collect(),
        );
        let side = |private, tree: &Option<(Tree, u32)>| match tree {
            Some((tree, count)) => half(private, *count, &tree.root()),
            None => empty(private),
        };
        let top_half = match &top {
            Some(levels) => half(true, groups.len() as u32, &levels[levels.len() - 1][0].hash),
            None => empty(true),
        };
        let halves = [side(false, &public), top_half];
        Closed {
            statement: Statement {
                validator: self.sender,
                round: self.round,
                root: round_root(&halves[0], &halves[1]),
                context,
            },
            seed: self.seed,
            public,
            groups,
            top,
            halves,
        }
    }
}

/// A closed round: its statement, and the openings of its messages. A closed
/// round takes no more messages.
pub struct Closed {
    statement: Statement,
    seed: Zeroizing<Hash>,
    public: Option<(Tree, u32)>,
    groups: Vec<(u32, Tree, u32)>,
    top: Option<Vec<Vec<Span>>>,
    halves: [Hash; 2],
}

impl Closed {
    pub fn statement(&self) -> Statement {
        self.statement
    }

    pub fn sign(&self, key: &sig::SigningKey) -> Signed {
        Signed::sign(self.statement, key)
    }

    pub fn is_empty(&self) -> bool {
        self.public.is_none() && self.top.is_none()
    }

    fn other(&self, private: bool) -> Option<Hash> {
        let h = self.halves[usize::from(!private)];
        (h != empty(!private)).then_some(h)
    }

    fn group(&self, to: u32) -> Option<(&Tree, u32, GroupBranch)> {
        let g = self.groups.binary_search_by_key(&to, |g| g.0).ok()?;
        let top = self.top.as_ref()?;
        let (_, tree, leaves) = &self.groups[g];
        Some((tree, *leaves, GroupBranch::of(top, g as u32)?))
    }

    /// The opening of one message, for its recipient or for anyone else.
    pub fn opening(&self, handle: Handle) -> Option<Opening> {
        if handle.to == PUBLIC {
            let (tree, count) = self.public.as_ref()?;
            return Some(Opening {
                salt: None,
                leaf: Branch::of(tree, *count, handle.at)?,
                group: None,
                other: self.other(false),
            });
        }
        let (tree, count, group) = self.group(handle.to)?;
        Some(Opening {
            salt: Some(leaf_salt(&group_salt(&self.seed, handle.to), handle.at)),
            leaf: Branch::of(tree, count, handle.at)?,
            group: Some(group),
            other: self.other(true),
        })
    }

    /// The recipients of the round's private messages, ascending.
    pub fn recipients(&self) -> impl Iterator<Item = u32> + '_ {
        self.groups.iter().map(|g| g.0)
    }

    /// What `to`, or with [PUBLIC] every reader of the broadcasts, needs
    /// beside the messages themselves to check all of them at once.
    pub fn delivery(&self, to: u32) -> Option<Delivery> {
        if to == PUBLIC {
            self.public.as_ref()?;
            return Some(Delivery {
                salt: None,
                group: None,
                other: self.other(false),
            });
        }
        Some(Delivery {
            salt: Some(group_salt(&self.seed, to)),
            group: Some(self.group(to)?.2),
            other: self.other(true),
        })
    }
}

/// Authenticates everything one validator sent one recipient in one round
/// (or all its broadcasts) at once: the salt of the recipient's group and the
/// group's path. The recipient supplies the messages.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Delivery {
    pub salt: Option<Hash>,
    pub group: Option<GroupBranch>,
    pub other: Option<Hash>,
}

impl Delivery {
    /// The round root that `messages` rebuild as all that `sender` sent `to`
    /// in the round, in the order sent, and an opening for each of them.
    pub fn openings(
        &self,
        sender: u32,
        to: u32,
        messages: &[(Address, &[u8])],
    ) -> Option<(Hash, Vec<Opening>)> {
        if messages.iter().any(|m| m.0.to != to) {
            return None;
        }
        let salt = |at| self.salt.map(|group| leaf_salt(&group, at));
        let count = messages.len() as u32;
        let tree = Tree::new(
            (0..count)
                .zip(messages)
                .map(|(at, (address, body))| leaf(sender, address, &salt(at).unwrap_or(ZERO), body))
                .collect(),
        )?;
        let openings = (0..count)
            .map(|at| {
                Some(Opening {
                    salt: salt(at),
                    leaf: Branch::of(&tree, count, at)?,
                    group: self.group.clone(),
                    other: self.other,
                })
            })
            .collect::<Option<Vec<_>>>()?;
        let root = openings[0].root(sender, &messages[0].0, messages[0].1)?;
        Some((root, openings))
    }

    /// Hashes carried: the group's salt and path, and the other half.
    pub fn hashes(&self) -> usize {
        usize::from(self.salt.is_some())
            + self.group.as_ref().map_or(0, |g| g.siblings.len())
            + usize::from(self.other.is_some())
    }

    /// Bytes on a wire that derives nothing from context.
    pub fn wire_len(&self) -> usize {
        let group = self.group.as_ref();
        1 + 32 * (usize::from(self.salt.is_some()) + usize::from(self.other.is_some()))
            + group.map_or(0, |g| 8 + 40 * g.siblings.len())
    }
}

/// A message with what shows, to anyone holding its sender's key, that the
/// sender sent it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proof {
    pub signed: Signed,
    pub address: Address,
    pub body: Vec<u8>,
    pub opening: Opening,
}

impl Proof {
    pub fn sender(&self) -> u32 {
        self.signed.statement.validator
    }

    /// `key` is the key of the validator the statement names.
    pub fn verify(&self, key: &sig::VerifyKey) -> bool {
        self.opening.root(self.sender(), &self.address, &self.body)
            == Some(self.signed.statement.root)
            && self.signed.verify(key)
    }
}

/// What convicts a validator with no other input than its key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Evidence {
    /// Two different statements for one round.
    DoubleRoot(Box<Signed>, Box<Signed>),
    /// Two different bodies at one address.
    DoubleMessage(Box<Proof>, Box<Proof>),
}

impl Evidence {
    pub fn double_root(a: &Signed, b: &Signed) -> Self {
        Self::DoubleRoot(Box::new(a.clone()), Box::new(b.clone()))
    }

    pub fn double_message(a: &Proof, b: &Proof) -> Self {
        Self::DoubleMessage(Box::new(a.clone()), Box::new(b.clone()))
    }

    /// The validator this convicts, by index into `keys`.
    pub fn convicts(&self, keys: &[sig::VerifyKey]) -> Option<u32> {
        let (a, b) = match self {
            Self::DoubleRoot(a, b) => (&a.statement, &b.statement),
            Self::DoubleMessage(a, b) => (&a.signed.statement, &b.signed.statement),
        };
        let key = keys.get(a.validator as usize)?;
        let sound = a.validator == b.validator
            && match self {
                Self::DoubleRoot(x, y) => {
                    a.round == b.round && a != b && x.verify(key) && y.verify(key)
                }
                Self::DoubleMessage(x, y) => {
                    x.address == y.address && x.body != y.body && x.verify(key) && y.verify(key)
                }
            };
        sound.then_some(a.validator)
    }
}

/// The result of [Roots::admit].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Admission {
    /// Now on record.
    Recorded,
    /// The same statement was on record.
    Known,
    /// Not signed by the validator it names.
    Refused,
    /// Validly signed, and another statement is on record for the round. The
    /// record stands; the pair convicts its signer.
    Conflict(Box<Evidence>),
    /// Validly signed against a record that was admitted from a certificate.
    /// With that certificate it convicts its signer.
    Contradicts,
}

/// A reader's record of the statements of each validator and round. The
/// first one admitted for a round stands.
#[derive(Clone)]
pub struct Roots {
    keys: Vec<sig::VerifyKey>,
    rounds: BTreeMap<(u32, u64), Signed>,
}

impl Roots {
    pub fn new(keys: Vec<sig::VerifyKey>) -> Self {
        Self {
            keys,
            rounds: BTreeMap::new(),
        }
    }

    pub fn keys(&self) -> &[sig::VerifyKey] {
        &self.keys
    }

    /// Verify once on admission. Readers consult only this record, never a
    /// root that arrives with a message.
    pub fn admit(&mut self, signed: Signed) -> Admission {
        let at = (signed.statement.validator, signed.statement.round);
        let Some(key) = self.keys.get(at.0 as usize) else {
            return Admission::Refused;
        };
        let known = self.rounds.get(&at);
        if known.is_some_and(|k| k.statement == signed.statement && !k.signature.is_empty()) {
            return Admission::Known;
        }
        if !signed.verify(key) {
            return Admission::Refused;
        }
        self.record(signed)
    }

    /// [Roots::admit] for a signature the caller has already verified under
    /// the key of the validator it names, as a block's validity does for the
    /// statements the block records.
    pub fn admit_checked(&mut self, signed: Signed) -> Admission {
        if (signed.statement.validator as usize) >= self.keys.len() {
            return Admission::Refused;
        }
        self.record(signed)
    }

    // A verified signature. One that comes after the same statement was
    // admitted from a certificate is kept: proofs and evidence need it.
    fn record(&mut self, signed: Signed) -> Admission {
        let at = (signed.statement.validator, signed.statement.round);
        match self.rounds.get(&at) {
            None => {
                self.rounds.insert(at, signed);
                Admission::Recorded
            }
            Some(known) if known.statement == signed.statement => {
                if known.signature.is_empty() {
                    self.rounds.insert(at, signed);
                }
                Admission::Known
            }
            Some(known) if known.signature.is_empty() => Admission::Contradicts,
            Some(known) => Admission::Conflict(Box::new(Evidence::double_root(known, &signed))),
        }
    }

    /// Record a statement whose signature the caller has checked by other
    /// means: a certificate that names the validator as its signer. False if
    /// another statement is on record for the round.
    pub fn admit_attested(&mut self, statement: Statement) -> bool {
        let at = (statement.validator, statement.round);
        if (at.0 as usize) >= self.keys.len() {
            return false;
        }
        let signed = self.rounds.entry(at).or_insert(Signed {
            statement,
            signature: vec![],
        });
        signed.statement == statement
    }

    pub fn signed(&self, validator: u32, round: u64) -> Option<&Signed> {
        self.rounds.get(&(validator, round))
    }

    /// May a reader act on this message? It opens under the root on record
    /// for its sender and round. Parties and judges use this one predicate.
    pub fn readable(
        &self,
        sender: u32,
        round: u64,
        address: &Address,
        body: &[u8],
        opening: &Opening,
    ) -> bool {
        self.signed(sender, round)
            .is_some_and(|s| opening.root(sender, address, body) == Some(s.statement.root))
    }

    /// The readable message as evidence for a third party. None if it is not
    /// readable, or the record holds no signature of its own.
    pub fn proof(
        &self,
        sender: u32,
        round: u64,
        address: &Address,
        body: &[u8],
        opening: &Opening,
    ) -> Option<Proof> {
        let signed = self.signed(sender, round)?;
        (!signed.signature.is_empty() && self.readable(sender, round, address, body, opening)).then(
            || Proof {
                signed: signed.clone(),
                address: *address,
                body: body.to_vec(),
                opening: opening.clone(),
            },
        )
    }
}

/// A pairwise authenticated channel: a message under a tag is known to its
/// recipient to come from the other holder of the key, and shows nothing to
/// anyone else. The sender registers the same message in its [Transcript];
/// after the round closes, a [Delivery] turns what was received under tags
/// into messages with openings.
pub struct Channel {
    key: Zeroizing<Hash>,
}

impl Channel {
    /// `key` is shared by the two ends, e.g. an ML-KEM shared secret.
    pub fn new(key: Hash) -> Self {
        Self {
            key: Zeroizing::new(key),
        }
    }

    /// The tag of `body` sent by `from` at `address`.
    pub fn tag(&self, from: u32, address: &Address, body: &[u8]) -> Hash {
        keccak(&[
            b"pqtr/auth/v1/mac",
            &*self.key,
            &from.to_le_bytes(),
            &address.bytes(),
            body,
        ])
    }

    pub fn check(&self, from: u32, address: &Address, body: &[u8], tag: &Hash) -> bool {
        self.tag(from, address, body).ct_eq(tag).into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const N: u32 = 5;

    fn keys() -> (Vec<sig::VerifyKey>, Vec<sig::SigningKey>) {
        (0..N as u8).map(|i| sig::keygen(&[i + 1; 32])).unzip()
    }

    fn address(session: u8, kind: u32, to: u32, index: u32) -> Address {
        Address {
            session: [session; 32],
            kind,
            to,
            index,
        }
    }

    type Sent = (Address, Vec<u8>, Handle);

    // Validator `sender` in `round`: three sessions, each with one private
    // message to every other validator and two broadcasts.
    fn round(sender: u32, round: u64) -> (Closed, Vec<Sent>) {
        let mut t = Transcript::new(sender, round, [sender as u8 ^ 0x5a; 32]);
        let mut sent = vec![];
        for session in 0..3u8 {
            let recipients = (0..N).filter(|&to| to != sender);
            for to in recipients.chain([PUBLIC, PUBLIC]) {
                let index = u32::from(sent.last().is_some_and(|s: &Sent| s.0.to == to));
                let a = address(session, 7, to, index);
                let body = vec![session, sender as u8, to as u8, index as u8, round as u8];
                let handle = t.register(a, &body).unwrap();
                sent.push((a, body, handle));
            }
        }
        (t.close([9; 32]), sent)
    }

    #[test]
    fn auth_one_signature_covers_every_session() {
        let (vks, sks) = keys();
        let mut roots = Roots::new(vks.clone());
        for sender in 0..N {
            let (closed, sent) = round(sender, 4);
            assert_eq!(sent.len(), 18);
            let signed = closed.sign(&sks[sender as usize]);
            assert_eq!(roots.admit(signed.clone()), Admission::Recorded);
            assert_eq!(roots.admit(signed), Admission::Known);
            for (a, body, handle) in &sent {
                let o = closed.opening(*handle).unwrap();
                assert!(roots.readable(sender, 4, a, body, &o));
                // Three leaves per recipient, four recipients, six broadcasts.
                let private = a.to != PUBLIC;
                assert_eq!(o.leaf.count, if private { 3 } else { 6 });
                assert_eq!(
                    o.leaf.siblings.len(),
                    branch_len(o.leaf.count, o.leaf.index)
                );
                assert_eq!(o.group.as_ref().map(|g| g.count), private.then_some(4));
                assert_eq!(
                    o.hashes(),
                    o.leaf.siblings.len() + if private { 4 } else { 1 }
                );
                // With two recipients per sibling of the top tree.
                let bounds = o.group.as_ref().map_or(0, |g| 8 * g.siblings.len());
                assert_eq!(bounds, if private { 16 } else { 0 });
                assert_eq!(
                    o.wire_len(),
                    32 * o.hashes() + bounds + if private { 17 } else { 9 }
                );
                // One wire form: nothing shorter, nothing longer, no other flags.
                let bytes = o.encode();
                assert_eq!(bytes.len(), o.wire_len());
                let mut rest = &bytes[..];
                assert_eq!(Opening::decode(&mut rest), Some(o.clone()));
                assert!(rest.is_empty());
                let mut longer = bytes.clone();
                longer.push(7);
                let mut rest = &longer[..];
                assert_eq!(Opening::decode(&mut rest), Some(o.clone()));
                assert_eq!(rest, [7]);
                let mut rest = &bytes[..bytes.len() - 1];
                assert_eq!(Opening::decode(&mut rest), None);
                assert_eq!(rest.len(), bytes.len() - 1);
                let mut flagged = bytes.clone();
                flagged[0] |= 8;
                assert_eq!(Opening::decode(&mut &flagged[..]), None);
                let mut outside = bytes.clone();
                outside[1..5].copy_from_slice(&o.leaf.count.to_le_bytes());
                assert_eq!(Opening::decode(&mut &outside[..]), None);
                for flag in [1, 2, 4] {
                    let mut other = bytes.clone();
                    other[0] ^= flag;
                    let read = Opening::decode(&mut &other[..]);
                    assert!(read.is_none_or(|read| !roots.readable(sender, 4, a, body, &read)));
                }
                // A third party needs the sender's key and nothing else.
                let proof = roots.proof(sender, 4, a, body, &o).unwrap();
                assert!(proof.verify(&vks[sender as usize]));
                assert!(!proof.verify(&vks[(sender as usize + 1) % 5]));
                // Not under another round, sender, address or body.
                assert!(!roots.readable(sender, 5, a, body, &o));
                assert!(!roots.readable((sender + 1) % N, 4, a, body, &o));
                let other = [
                    Address {
                        session: [3; 32],
                        ..*a
                    },
                    Address { kind: 8, ..*a },
                    Address { to: a.to ^ 1, ..*a },
                    Address {
                        index: a.index ^ 1,
                        ..*a
                    },
                ];
                assert!(
                    other
                        .iter()
                        .all(|a| !roots.readable(sender, 4, a, body, &o))
                );
                let mut changed = body.clone();
                changed[0] ^= 1;
                assert!(!roots.readable(sender, 4, a, &changed, &o));
                changed = body.clone();
                changed.push(0);
                assert!(!roots.readable(sender, 4, a, &changed, &o));
            }
            // A recipient checks all three sessions with one group path.
            for to in (0..N).filter(|&to| to != sender).chain([PUBLIC]) {
                let mine: Vec<_> = sent.iter().filter(|s| s.0.to == to).collect();
                let given: Vec<_> = mine.iter().map(|s| (s.0, &s.1[..])).collect();
                let d = closed.delivery(to).unwrap();
                let (root, openings) = d.openings(sender, to, &given).unwrap();
                assert_eq!(root, closed.statement().root);
                for (s, o) in mine.iter().zip(&openings) {
                    assert_eq!(*o, closed.opening(s.2).unwrap());
                }
                assert_eq!(
                    d.wire_len(),
                    // Salt and other half; index and count; two siblings
                    // with their recipients.
                    if to == PUBLIC {
                        33
                    } else {
                        1 + 64 + 8 + 2 * 40
                    }
                );
                assert_eq!(d.hashes(), if to == PUBLIC { 1 } else { 4 });
                // One missing, reordered or foreign message and nothing opens.
                let root_of = |m: &[_]| d.openings(sender, to, m).map(|r| r.0);
                assert_ne!(root_of(&given[1..]), Some(root));
                let mut swapped = given.clone();
                swapped.swap(0, 1);
                assert_ne!(root_of(&swapped), Some(root));
                let elsewhere = sent.iter().find(|s| s.0.to != to).unwrap();
                swapped[0] = (elsewhere.0, &elsewhere.1);
                assert_eq!(root_of(&swapped), None);
                assert_eq!(root_of(&[]), None);
                assert_eq!(d.openings(sender, to ^ 1, &given), None);
            }
            let others: Vec<_> = (0..N).filter(|&to| to != sender).collect();
            assert_eq!(closed.recipients().collect::<Vec<_>>(), others);
            assert!(closed.delivery(sender).is_none());
            assert!(closed.opening(Handle { to: sender, at: 0 }).is_none());
            assert!(closed.opening(Handle { to: PUBLIC, at: 6 }).is_none());
        }
    }

    #[test]
    fn auth_forged_message_is_unreadable_and_blames_nobody() {
        let (vks, sks) = keys();
        let mut roots = Roots::new(vks.clone());
        let (real, sent) = round(0, 4);
        assert_eq!(roots.admit(real.sign(&sks[0])), Admission::Recorded);
        // Validator 3 builds a round in the name of 0 with a message of its
        // own choosing at an address 0 used, and signs with its own key.
        let a = sent[0].0;
        let mut forged = Transcript::new(0, 4, [1; 32]);
        let handle = forged.register(a, b"forged").unwrap();
        let forged = forged.close([9; 32]);
        let o = forged.opening(handle).unwrap();
        assert_eq!(o.root(0, &a, b"forged"), Some(forged.statement().root));
        // Signed by 3 in the name of 0: not admitted, in any round.
        for round in [4, 6] {
            let statement = Statement {
                round,
                ..forged.statement()
            };
            assert_eq!(
                roots.admit(Signed::sign(statement, &sks[3])),
                Admission::Refused
            );
        }
        // Under 3's own name the same root is admitted and still says
        // nothing about 0.
        let own = Signed::sign(
            Statement {
                validator: 3,
                ..forged.statement()
            },
            &sks[3],
        );
        assert_eq!(roots.admit(own.clone()), Admission::Recorded);
        assert!(!roots.readable(0, 4, &a, b"forged", &o));
        assert!(!roots.readable(3, 4, &a, b"forged", &o));
        assert!(roots.proof(0, 4, &a, b"forged", &o).is_none());
        let proof = |signed: &Signed| Proof {
            signed: signed.clone(),
            address: a,
            body: b"forged".to_vec(),
            opening: o.clone(),
        };
        let honest = roots.signed(0, 4).unwrap().clone();
        let relabelled = Signed {
            statement: forged.statement(),
            signature: own.signature.clone(),
        };
        for p in [proof(&own), proof(&honest), proof(&relabelled)] {
            assert!(vks.iter().all(|vk| !p.verify(vk)));
            // Beside the real message it convicts nobody either.
            let real_proof = roots
                .proof(0, 4, &a, &sent[0].1, &real.opening(sent[0].2).unwrap())
                .unwrap();
            assert!(real_proof.verify(&vks[0]));
            let e = Evidence::double_message(&real_proof, &p);
            assert_eq!(e.convicts(&vks), None);
        }
        // An unknown validator, a missing or damaged signature.
        let outsider = Statement {
            validator: N,
            ..forged.statement()
        };
        assert_eq!(
            roots.admit(Signed::sign(outsider, &sks[3])),
            Admission::Refused
        );
        let (other, _) = round(1, 4);
        let mut signed = other.sign(&sks[1]);
        signed.signature[10] ^= 1;
        assert_eq!(roots.admit(signed.clone()), Admission::Refused);
        signed.signature.clear();
        assert_eq!(roots.admit(signed), Admission::Refused);
        assert!(roots.signed(1, 4).is_none());
        // The real messages of 0 are readable as before.
        for (a, body, handle) in &sent {
            assert!(roots.readable(0, 4, a, body, &real.opening(*handle).unwrap()));
        }
    }

    #[test]
    fn auth_two_roots_for_one_round_convict() {
        let (vks, sks) = keys();
        let mut roots = Roots::new(vks.clone());
        let (first, sent) = round(2, 4);
        let a = first.sign(&sks[2]);
        assert_eq!(roots.admit(a.clone()), Admission::Recorded);
        let mut second = Transcript::new(2, 4, [8; 32]);
        second.register(sent[0].0, b"other").unwrap();
        let b = second.close([9; 32]).sign(&sks[2]);
        let Admission::Conflict(evidence) = roots.admit(b.clone()) else {
            panic!()
        };
        assert_eq!(*evidence, Evidence::double_root(&a, &b));
        assert_eq!(evidence.convicts(&vks), Some(2));
        // The first stands, and its messages are still what readers read.
        assert_eq!(roots.signed(2, 4), Some(&a));
        let o = first.opening(sent[0].2).unwrap();
        assert!(roots.readable(2, 4, &sent[0].0, &sent[0].1, &o));
        // The same root under another context is a second statement too.
        let c = Signed::sign(
            Statement {
                context: [1; 32],
                ..a.statement
            },
            &sks[2],
        );
        assert!(matches!(roots.admit(c.clone()), Admission::Conflict(_)));
        assert_eq!(Evidence::double_root(&a, &c).convicts(&vks), Some(2));
        // What does not convict: one statement twice; two rounds; two
        // validators; a statement its validator did not sign.
        let pair = |x: &Signed, y: &Signed| Evidence::double_root(x, y).convicts(&vks);
        assert_eq!(pair(&a, &a), None);
        let later = Signed::sign(
            Statement {
                round: 5,
                ..b.statement
            },
            &sks[2],
        );
        assert_eq!(pair(&a, &later), None);
        let (theirs, _) = round(3, 4);
        assert_eq!(pair(&a, &theirs.sign(&sks[3])), None);
        let framed = Signed::sign(b.statement, &sks[3]);
        assert_eq!(pair(&a, &framed), None);
        assert_eq!(pair(&framed, &a), None);
        assert_eq!(roots.admit(framed), Admission::Refused);
        let renamed = Signed {
            statement: Statement {
                validator: 3,
                ..b.statement
            },
            ..b.clone()
        };
        assert_eq!(pair(&a, &renamed), None);
        assert_eq!(pair(&renamed, &a), None);
        // Signed by 2 in the name of 3: no second statement of 2, none of 3.
        let proxy = Statement {
            validator: 3,
            ..b.statement
        };
        let proxy = Signed::sign(proxy, &sks[2]);
        assert_eq!(pair(&a, &proxy), None);
        assert_eq!(pair(&proxy, &a), None);
        let outside = Statement {
            validator: N,
            ..a.statement
        };
        assert_eq!(pair(&Signed::sign(outside, &sks[2]), &a), None);
        // A record admitted from a certificate holds no signature: a second
        // statement for its round is reported, and the record stands.
        let (fourth, sent) = round(4, 4);
        assert!(roots.admit_attested(fourth.statement()));
        assert!(roots.admit_attested(fourth.statement()));
        let o = fourth.opening(sent[0].2).unwrap();
        assert!(roots.readable(4, 4, &sent[0].0, &sent[0].1, &o));
        assert!(roots.proof(4, 4, &sent[0].0, &sent[0].1, &o).is_none());
        let again = Statement {
            context: [2; 32],
            ..fourth.statement()
        };
        assert!(!roots.admit_attested(again));
        assert_eq!(
            roots.admit(Signed::sign(again, &sks[4])),
            Admission::Contradicts
        );
        assert_eq!(
            roots.admit(Signed::sign(again, &sks[3])),
            Admission::Refused
        );
        assert_eq!(roots.signed(4, 4).unwrap().statement, fourth.statement());
        assert!(!roots.admit_attested(Statement {
            validator: N,
            ..again
        }));
        assert!(!roots.admit_attested(b.statement));
    }

    #[test]
    fn auth_two_bodies_at_one_address_convict() {
        let (vks, sks) = keys();
        let mut roots = Roots::new(vks.clone());
        let a = address(1, 7, 3, 0);
        // An honest transcript refuses the second message.
        let mut t = Transcript::new(2, 4, [8; 32]);
        let first = t.register(a, b"one").unwrap();
        assert_eq!(t.register(a, b"two"), None);
        assert_eq!(t.register(a, b"one"), None);
        // A dishonest one commits to both under one root, and to a third in
        // a later round.
        let second = t.push(a, b"two");
        let same = t.push(a, b"one");
        let closed = t.close([9; 32]);
        assert_eq!(roots.admit(closed.sign(&sks[2])), Admission::Recorded);
        let mut t = Transcript::new(2, 5, [8; 32]);
        let third = t.register(a, b"three").unwrap();
        let later = t.close([9; 32]);
        assert_eq!(roots.admit(later.sign(&sks[2])), Admission::Recorded);
        let proof = |closed: &Closed, round, handle, body: &[u8]| {
            roots
                .proof(2, round, &a, body, &closed.opening(handle).unwrap())
                .unwrap()
        };
        let one = proof(&closed, 4, first, b"one");
        let two = proof(&closed, 4, second, b"two");
        let three = proof(&later, 5, third, b"three");
        let convicts = |x: &Proof, y: &Proof| Evidence::double_message(x, y).convicts(&vks);
        assert_eq!(convicts(&one, &two), Some(2));
        assert_eq!(convicts(&two, &three), Some(2));
        // The same body twice is a retransmission.
        assert_eq!(convicts(&one, &proof(&closed, 4, same, b"one")), None);
        // Another address, another validator, or a proof that does not hold.
        let mut t = Transcript::new(2, 6, [8; 32]);
        let b = Address { index: 1, ..a };
        let h = t.register(b, b"four").unwrap();
        let c = t.close([9; 32]);
        assert_eq!(roots.admit(c.sign(&sks[2])), Admission::Recorded);
        let four = roots
            .proof(2, 6, &b, b"four", &c.opening(h).unwrap())
            .unwrap();
        assert_eq!(convicts(&one, &four), None);
        let mut t = Transcript::new(3, 4, [8; 32]);
        let h = t.register(a, b"two").unwrap();
        let c = t.close([9; 32]);
        assert_eq!(roots.admit(c.sign(&sks[3])), Admission::Recorded);
        let theirs = roots
            .proof(3, 4, &a, b"two", &c.opening(h).unwrap())
            .unwrap();
        assert!(theirs.verify(&vks[3]));
        assert_eq!(convicts(&one, &theirs), None);
        assert_eq!(convicts(&theirs, &one), None);
        let mut broken = two.clone();
        broken.body = b"2".to_vec();
        assert_eq!(convicts(&one, &broken), None);
        assert_eq!(convicts(&broken, &one), None);
        let mut unsigned = two.clone();
        unsigned.signed.signature[0] ^= 1;
        assert_eq!(convicts(&one, &unsigned), None);
        assert_eq!(convicts(&unsigned, &one), None);
        let mut moved = two.clone();
        moved.signed.statement.validator = 3;
        assert_eq!(convicts(&one, &moved), None);
        assert_eq!(convicts(&moved, &one), None);
    }

    #[test]
    fn auth_withheld_path() {
        let (vks, sks) = keys();
        let mut roots = Roots::new(vks.clone());
        let (closed, sent) = round(1, 4);
        assert_eq!(roots.admit(closed.sign(&sks[1])), Admission::Recorded);
        // Recipient 0 holds the three bodies 1 sent it. Validator 1 opens two.
        let mine: Vec<_> = sent.iter().filter(|s| s.0.to == 0).collect();
        let (a, body, handle) = mine[1];
        let given: Vec<_> = [mine[0], mine[2]]
            .iter()
            .map(|s| (s.0, s.1.clone(), closed.opening(s.2).unwrap()))
            .collect();
        for (a, b, o) in &given {
            assert!(roots.readable(1, 4, a, b, o));
        }
        // No opening the recipient holds or can assemble makes the third
        // readable, so it has nothing to show against 1.
        let delivery = closed.delivery(0).unwrap();
        let mut tries: Vec<Opening> = given.iter().map(|g| g.2.clone()).collect();
        for at in 0..3 {
            let mut o = given[0].2.clone();
            o.leaf.index = at;
            o.salt = Some(leaf_salt(&[0; 32], at));
            tries.push(o);
            // Even with the salt of the group, the leaf's path is missing.
            let mut o = given[1].2.clone();
            o.leaf.index = at;
            o.salt = Some(leaf_salt(&delivery.salt.unwrap(), at));
            tries.push(o);
        }
        for o in &tries {
            assert!(!roots.readable(1, 4, a, body, o));
            assert!(roots.proof(1, 4, a, body, o).is_none());
        }
        // The two it can read do not rebuild the group either.
        let two = [(given[0].0, &given[0].1[..]), (given[1].0, &given[1].1[..])];
        let rebuilt = delivery.openings(1, 0, &two).unwrap().0;
        assert_ne!(rebuilt, closed.statement().root);
        // Once 1 answers with the opening, the message is readable, and with
        // all three the recipient can open each of them itself.
        let o = closed.opening(*handle).unwrap();
        assert!(roots.readable(1, 4, a, body, &o));
        let all: Vec<_> = mine.iter().map(|s| (s.0, &s.1[..])).collect();
        let (root, openings) = delivery.openings(1, 0, &all).unwrap();
        assert_eq!(root, closed.statement().root);
        assert_eq!(openings[1], o);
    }

    #[test]
    fn auth_tags_then_a_signed_close() {
        let (vks, sks) = keys();
        let mut roots = Roots::new(vks.clone());
        let channel = Channel::new([4; 32]);
        // Validator 1 sends 2 three messages under tags, before any root.
        let mut t = Transcript::new(1, 4, [6; 32]);
        let mut held = vec![];
        for i in 0..3u32 {
            let a = address(i as u8, 7, 2, 0);
            let body = vec![i as u8; 5];
            t.register(a, &body).unwrap();
            let tag = channel.tag(1, &a, &body);
            assert!(channel.check(1, &a, &body, &tag));
            // The tag binds the key, the direction, the address and the body.
            assert!(!Channel::new([5; 32]).check(1, &a, &body, &tag));
            assert!(!channel.check(2, &a, &body, &tag));
            assert!(!channel.check(1, &Address { to: 1, ..a }, &body, &tag));
            assert!(!channel.check(1, &Address { kind: 8, ..a }, &body, &tag));
            assert!(!channel.check(1, &Address { index: 1, ..a }, &body, &tag));
            assert!(!channel.check(
                1,
                &Address {
                    session: [9; 32],
                    ..a
                },
                &body,
                &tag
            ));
            assert!(!channel.check(1, &a, &body[1..], &tag));
            let mut bad = tag;
            bad[31] ^= 1;
            assert!(!channel.check(1, &a, &body, &bad));
            held.push((a, body));
        }
        // Until the close the recipient can show nobody anything.
        assert!(roots.signed(1, 4).is_none());
        let closed = t.close([9; 32]);
        assert_eq!(roots.admit(closed.sign(&sks[1])), Admission::Recorded);
        let given: Vec<_> = held.iter().map(|m| (m.0, &m.1[..])).collect();
        let delivery = closed.delivery(2).unwrap();
        let (root, openings) = delivery.openings(1, 2, &given).unwrap();
        assert_eq!(root, roots.signed(1, 4).unwrap().statement.root);
        for ((a, body), o) in held.iter().zip(&openings) {
            assert!(roots.proof(1, 4, a, body, o).unwrap().verify(&vks[1]));
        }
        // A sender that tagged one body and committed to another: the
        // recipient's copy rebuilds a root nobody signed, and the committed
        // body, opened by the sender, is the readable one.
        let mut t = Transcript::new(1, 5, [6; 32]);
        let a = address(0, 8, 2, 0);
        let handle = t.register(a, b"committed").unwrap();
        let tag = channel.tag(1, &a, b"tagged");
        assert!(channel.check(1, &a, b"tagged", &tag));
        let closed = t.close([9; 32]);
        assert_eq!(roots.admit(closed.sign(&sks[1])), Admission::Recorded);
        let delivery = closed.delivery(2).unwrap();
        let (root, openings) = delivery.openings(1, 2, &[(a, b"tagged")]).unwrap();
        assert_ne!(root, closed.statement().root);
        assert!(!roots.readable(1, 5, &a, b"tagged", &openings[0]));
        assert!(roots.readable(1, 5, &a, b"committed", &closed.opening(handle).unwrap()));
    }

    #[test]
    fn auth_openings_have_one_form() {
        let (closed, sent) = round(0, 4);
        let root = closed.statement().root;
        let private = sent.iter().find(|s| s.0.to == 1).unwrap();
        let public = sent.iter().find(|s| s.0.to == PUBLIC).unwrap();
        for (a, body, handle) in [private, public] {
            let good = closed.opening(*handle).unwrap();
            let is_root = |o: &Opening| o.root(0, a, body) == Some(root);
            assert!(is_root(&good));
            let mut bad = vec![good.clone(); 12];
            bad[0].salt = bad[0].salt.xor(Some(ZERO));
            bad[1].group = match &good.group {
                Some(_) => None,
                None => closed.opening(private.2).unwrap().group,
            };
            bad[2].other = None;
            bad[3].other = Some(empty(a.to == PUBLIC));
            bad[4].leaf.count += 1;
            bad[5].leaf.index ^= 1;
            bad[6].leaf.siblings.push(ZERO);
            bad[7].leaf.siblings.pop();
            bad[8].leaf.siblings[0][0] ^= 1;
            bad[9].other.as_mut().unwrap()[0] ^= 1;
            if let Some(group) = &good.group {
                bad[10].group.as_mut().unwrap().count += 1;
                bad[11].group.as_mut().unwrap().index ^= 1;
                bad.push(good.clone());
                bad[12].group.as_mut().unwrap().siblings.pop();
                bad.push(good.clone());
                bad[13].salt.as_mut().unwrap()[0] ^= 1;
                bad.push(good.clone());
                bad[14].group = Some(GroupBranch {
                    siblings: vec![],
                    ..group.clone()
                });
                bad.push(good.clone());
                let extra = group.siblings[0];
                bad[15].group.as_mut().unwrap().siblings.push(extra);
            } else {
                bad.truncate(10);
            }
            for (i, o) in bad.iter().enumerate() {
                assert!(!is_root(o), "{i}");
            }
        }
        // A broadcast and a private message with one body and index do not
        // stand in for each other.
        let mut t = Transcript::new(0, 4, [1; 32]);
        let a = address(0, 7, PUBLIC, 0);
        let b = Address { to: 1, ..a };
        let (ha, hb) = (t.register(a, b"x").unwrap(), t.register(b, b"x").unwrap());
        let closed = t.close([9; 32]);
        let (oa, ob) = (closed.opening(ha).unwrap(), closed.opening(hb).unwrap());
        let root = Some(closed.statement().root);
        assert_eq!(oa.root(0, &a, b"x"), root);
        assert_eq!(ob.root(0, &b, b"x"), root);
        assert_eq!(oa.root(0, &b, b"x"), None);
        assert_eq!(ob.root(0, &a, b"x"), None);
        // A private leaf without a salt or outside a group, and a broadcast
        // with either, have no opening, whatever tree their sender built.
        let branch = || Branch {
            index: 0,
            count: 1,
            siblings: vec![],
        };
        let form = |salt: Option<Hash>, group: bool| Opening {
            salt,
            leaf: branch(),
            group: group.then(|| GroupBranch {
                index: 0,
                count: 1,
                siblings: vec![],
            }),
            other: None,
        };
        assert!(form(Some(ZERO), true).root(0, &b, b"x").is_some());
        for o in [form(None, true), form(Some(ZERO), false), form(None, false)] {
            assert_eq!(o.root(0, &b, b"x"), None);
        }
        assert!(form(None, false).root(0, &a, b"x").is_some());
        for o in [
            form(Some(ZERO), false),
            form(None, true),
            form(Some(ZERO), true),
        ] {
            assert_eq!(o.root(0, &a, b"x"), None);
        }
        // The halves say which they are and how many leaves they have.
        assert_ne!(half(false, 1, &ZERO), half(true, 1, &ZERO));
        assert_ne!(half(true, 1, &ZERO), half(true, 2, &ZERO));
        assert_ne!(group_node(0, 1, &ZERO), group_node(0, 2, &ZERO));
        assert_ne!(group_node(0, 1, &ZERO), group_node(1, 1, &ZERO));
        for (count, index, len) in [
            (1, 0, 0),
            (2, 1, 1),
            (3, 2, 1),
            (5, 4, 1),
            (5, 3, 3),
            (100, 99, 4),
            (100, 0, 7),
        ] {
            assert_eq!(branch_len(count, index), len);
            let tree = Tree::new(vec![ZERO; count as usize]).unwrap();
            assert_eq!(tree.multiproof(&[index]).unwrap().len(), len);
        }
    }

    #[test]
    fn auth_empty_round_and_statement_fields() {
        let (vks, sks) = keys();
        let mut roots = Roots::new(vks);
        let t = Transcript::new(0, 4, [1; 32]);
        assert!(t.is_empty());
        let closed = t.close([9; 32]);
        assert!(closed.is_empty());
        let s = closed.statement();
        assert_eq!(s.root, round_root(&empty(false), &empty(true)));
        assert_eq!(
            s.root,
            Transcript::new(3, 8, [2; 32])
                .close([0; 32])
                .statement()
                .root
        );
        assert!(closed.delivery(PUBLIC).is_none() && closed.delivery(1).is_none());
        assert_eq!(roots.admit(closed.sign(&sks[0])), Admission::Recorded);
        // Every field of a statement is signed.
        let others = [
            Statement { validator: 1, ..s },
            Statement { round: 5, ..s },
            Statement { root: [0; 32], ..s },
            Statement {
                context: [0; 32],
                ..s
            },
        ];
        let signature = roots.signed(0, 4).unwrap().signature.clone();
        for statement in others {
            assert_ne!(statement.digest(), s.digest());
            let moved = Signed {
                statement,
                signature: signature.clone(),
            };
            assert_eq!(roots.admit(moved), Admission::Refused);
        }
        // One private message: the broadcast half is empty and not carried.
        let mut t = Transcript::new(0, 5, [1; 32]);
        assert!(!{
            t.register(address(0, 1, 2, 0), b"m").unwrap();
            t.is_empty()
        });
        let closed = t.close([9; 32]);
        let o = closed.opening(Handle { to: 2, at: 0 }).unwrap();
        assert_eq!((o.other, o.hashes(), o.wire_len()), (None, 1, 49));
        assert_eq!(closed.delivery(2).unwrap().wire_len(), 41);
        let a = address(0, 1, 2, 0);
        assert_eq!(o.root(0, &a, b"m"), Some(closed.statement().root));
        // An empty half has one encoding: left out.
        let spelled = Opening {
            other: Some(empty(false)),
            ..o.clone()
        };
        assert_eq!(spelled.root(0, &a, b"m"), None);
        let mut t = Transcript::new(0, 6, [1; 32]);
        let a = address(0, 1, PUBLIC, 0);
        let h = t.register(a, b"m").unwrap();
        let closed = t.close([9; 32]);
        let o = closed.opening(h).unwrap();
        assert_eq!((o.other, o.hashes(), o.wire_len()), (None, 0, 9));
        assert_eq!(o.root(0, &a, b"m"), Some(closed.statement().root));
        let spelled = Opening {
            other: Some(empty(true)),
            ..o
        };
        assert_eq!(spelled.root(0, &a, b"m"), None);
    }

    #[test]
    fn auth_salts_differ_by_seed_recipient_and_position() {
        let a = address(0, 1, 2, 0);
        let leaf_of = |seed: u8, a: Address, extra: u32| {
            let mut t = Transcript::new(0, 4, [seed; 32]);
            for i in 0..extra {
                t.register(
                    Address {
                        index: 100 + i,
                        ..a
                    },
                    b"filler",
                )
                .unwrap();
            }
            let h = t.register(a, b"m").unwrap();
            let salt = t.close([9; 32]).opening(h).unwrap().salt.unwrap();
            (salt, leaf(0, &a, &salt, b"m"))
        };
        let base = leaf_of(1, a, 0);
        for other in [
            leaf_of(2, a, 0),
            leaf_of(1, Address { to: 3, ..a }, 0),
            leaf_of(1, a, 1),
        ] {
            assert_ne!(base.0, other.0);
            assert_ne!(base.1, other.1);
        }
        assert_eq!(base, leaf_of(1, a, 0));
        // A third party is given the salt of one leaf, not of its group.
        let group = group_salt(&[1; 32], 2);
        assert_eq!(base.0, leaf_salt(&group, 0));
        assert_ne!(base.0, group);
        assert_ne!(leaf_salt(&group, 0), leaf_salt(&group, 1));
    }

    // The audit's AUTH-1: two groups for one recipient under one root. The
    // adversary builds the round by hand with the layer's own hash functions:
    // group 0 holds what Bob is shown with a delivery, group 1 a message to
    // Bob that it opens later to anyone. A delivery is all that its sender
    // sent its recipient in the round, so both cannot open under one root.
    #[test]
    fn auth_one_group_per_recipient_under_a_root() {
        let (_, sks) = keys();
        let (sender, bob) = (0u32, 1u32);
        let gsalt = group_salt(&[0x31; 32], bob);
        let m1 = (address(1, 7, bob, 0), b"shown".to_vec());
        let m2 = (address(2, 7, bob, 0), b"hidden".to_vec());
        let l1 = leaf(sender, &m1.0, &leaf_salt(&gsalt, 0), &m1.1);
        let l2 = leaf(sender, &m2.0, &leaf_salt(&gsalt, 0), &m2.1);
        let g = |l: Hash| Tree::new(vec![l]).unwrap().root();
        let (s1, s2) = (Span::group(bob, 1, &g(l1)), Span::group(bob, 1, &g(l2)));
        // The top node over the two groups, with the bounds the adversary
        // likes: either group's path then claims its sibling's recipients.
        let hash = |l: &Span, r: &Span| {
            keccak(&[
                b"pqtr/auth/v2/top",
                &l.min.to_le_bytes(),
                &l.max.to_le_bytes(),
                &r.min.to_le_bytes(),
                &r.max.to_le_bytes(),
                &l.hash,
                &r.hash,
            ])
        };
        // The adversary may sign a top node with any bounds; a path recomputes
        // its own group's node, so it can only claim its sibling's. Three
        // choices: both groups as they are; the second group claimed above
        // Bob (group 0's path passes); the first claimed below Bob (group 1's
        // path passes).
        let branch = |index: u32, sibling: Span| GroupBranch {
            index,
            count: 2,
            siblings: vec![sibling],
        };
        let above = Span {
            min: bob + 1,
            max: bob + 1,
            ..s2
        };
        let below = Span {
            min: bob - 1,
            max: bob - 1,
            ..s1
        };
        for (left, right, passes) in [(s1, s2, None), (s1, above, Some(0)), (below, s2, Some(1))] {
            let top = hash(&left, &right);
            let root = round_root(&empty(false), &half(true, 2, &top));
            let statement = Statement {
                validator: sender,
                round: 3,
                root,
                context: ZERO,
            };
            let signed = Signed::sign(statement, &sks[0]);
            let d = Delivery {
                salt: Some(gsalt),
                group: Some(branch(0, right)),
                other: None,
            };
            let shown = d.openings(sender, bob, &[(m1.0, &m1.1[..])]).map(|x| x.0);
            let o2 = Opening {
                salt: Some(leaf_salt(&gsalt, 0)),
                leaf: Branch {
                    index: 0,
                    count: 1,
                    siblings: vec![],
                },
                group: Some(branch(1, left)),
                other: None,
            };
            let hidden = o2.root(sender, &m2.0, &m2.1);
            let root = Some(signed.statement.root);
            assert_eq!(
                (shown == root, hidden == root),
                (passes == Some(0), passes == Some(1))
            );
        }
    }

    // Both bounds of a sibling are checked, not only the order of the two
    // sides. A sibling whose least recipient is above its greatest lets a
    // path's own interval stop containing its recipient, and then two groups
    // of one recipient fit under one root. Each attack below gets past every
    // check but one: p and q are Bob's two groups among eight, and the
    // adversary computes the nodes with any bounds it likes.
    #[test]
    fn auth_malformed_sibling_bounds_are_refused() {
        let bob = 10u32;
        let raw = |l: Span, r: Span| Span {
            min: l.min,
            max: r.max,
            hash: keccak(&[
                b"pqtr/auth/v2/top",
                &l.min.to_le_bytes(),
                &l.max.to_le_bytes(),
                &r.min.to_le_bytes(),
                &r.max.to_le_bytes(),
                &l.hash,
                &r.hash,
            ]),
        };
        let span = |min, max, tag: u8| Span {
            min,
            max,
            hash: [tag; 32],
        };
        let (gp, gq) = ([0x61; 32], [0x62; 32]);
        let (own_p, own_q) = (Span::group(bob, 1, &gp), Span::group(bob, 1, &gq));
        let b = bob;
        // A: q's sibling on its left has least above greatest; caught only by
        // `left.min <= left.max`. B: p's sibling on its right likewise; caught
        // only by `right.min <= right.max`.
        let attacks = [
            (
                3,
                vec![span(b - 3, b - 2, 2), span(b - 5, b - 4, 1)],
                5,
                vec![span(b + 1, b - 1, 4), span(b + 2, b + 3, 6)],
            ),
            (
                2,
                vec![span(b + 1, b - 1, 3), span(b - 3, b - 2, 1)],
                4,
                vec![span(b + 1, b + 2, 5), span(b + 3, b + 4, 6)],
            ),
        ];
        for (i, (ip, sp, iq, sq)) in attacks.into_iter().enumerate() {
            // The adversary's nodes: each side's subtree, then the root.
            let side = |index: u32, own: Span, sib: &[Span]| {
                let first = match index & 1 {
                    1 => raw(sib[0], own),
                    _ => raw(own, sib[0]),
                };
                match (index >> 1) & 1 {
                    1 => raw(sib[1], first),
                    _ => raw(first, sib[1]),
                }
            };
            let (left, right) = (side(ip, own_p, &sp), side(iq, own_q, &sq));
            let top = raw(left, right).hash;
            let path = |index, mut siblings: Vec<Span>, other| {
                siblings.push(other);
                GroupBranch {
                    index,
                    count: 8,
                    siblings,
                }
            };
            let p = path(ip, sp, right).root(bob, 1, &gp) == Some(top);
            let q = path(iq, sq, left).root(bob, 1, &gq) == Some(top);
            assert!(!(p && q), "attack {i}");
        }
    }

    // The audit's AUTH-2: a statement admitted from a certificate (no
    // signature of its own) and then shown with its signature keeps the
    // signature: proofs and evidence need it.
    #[test]
    fn auth_a_signature_shown_after_a_certificate_is_kept() {
        let (vks, sks) = keys();
        let (closed, sent) = round(2, 6);
        let signed = closed.sign(&sks[2]);
        let mut roots = Roots::new(vks.clone());
        assert!(roots.admit_attested(signed.statement));
        let (a, body, h) = &sent[0];
        let o = closed.opening(*h).unwrap();
        assert!(roots.readable(2, 6, a, body, &o));
        assert!(roots.proof(2, 6, a, body, &o).is_none());
        assert_eq!(roots.admit(signed.clone()), Admission::Known);
        let proof = roots
            .proof(2, 6, a, body, &o)
            .expect("the signature is on record");
        assert!(proof.verify(&vks[2]));
        // A statement on record with its signature is not verified again, and
        // nothing changes.
        let mut copy = signed.clone();
        copy.signature[0] ^= 1;
        assert_eq!(roots.admit(copy), Admission::Known);
        assert_eq!(roots.signed(2, 6), Some(&signed));
        // A checked signature of a validator outside the roster is not taken.
        let outside = Signed::sign(
            Statement {
                validator: N,
                ..signed.statement
            },
            &sks[2],
        );
        assert_eq!(roots.admit_checked(outside), Admission::Refused);
        assert!(roots.signed(N, 6).is_none());
        // A second statement for the round now convicts on its own.
        let mut other = signed.statement;
        other.root[0] ^= 1;
        match roots.admit(Signed::sign(other, &sks[2])) {
            Admission::Conflict(ev) => assert_eq!(ev.convicts(&vks), Some(2)),
            x => panic!("{x:?}"),
        }
        // A signature that does not verify is not kept.
        let mut fresh = Roots::new(vks.clone());
        assert!(fresh.admit_attested(signed.statement));
        let mut bad = signed.clone();
        bad.signature[0] ^= 1;
        assert_eq!(fresh.admit(bad), Admission::Refused);
        assert!(fresh.proof(2, 6, a, body, &o).is_none());
    }
}
