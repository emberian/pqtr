//! What validators sign: proposals, votes, and one RATIFY per height; and
//! the certificates made of them.
//!
//! The designated votes (precommit and RATIFY) are statements of
//! `pqtr_core::auth`: the signed bytes carry the root of what the validator
//! sent, with everything else the vote says as the context. A statement's
//! round is the number of the vote's slot, [Slot::number].
use crate::machine::{Kind, Value};
use crate::roster::{Powers, Roster};
use pqtr_core::{
    Hash,
    auth::{Signed, Statement},
    keccak,
    merkle::{self, Path, Tree},
    sig::{SIG_LEN, SigningKey, VK_LEN},
};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

const ZERO: Hash = [0; 32];

/// A signature, shared: every node of a simulation keeps every vote.
pub type Sig = Arc<[u8]>;

/// Where a validator signs one designated vote: the precommit of a round,
/// or with no round the RATIFY of the height.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Slot {
    pub height: u64,
    pub round: Option<u32>,
}

impl Slot {
    /// Injective for heights below 2^31 and every round but the last.
    pub fn number(self) -> u64 {
        self.height << 32 | self.round.map_or(0, |r| u64::from(r) + 1)
    }
}

/// Heights and rounds a slot number can hold.
pub fn in_range(height: u64, round: u32) -> bool {
    height < 1 << 31 && round < u32::MAX
}

/// What a protocol puts into a designated vote. Consensus reads neither
/// field. An absent root costs a vote nothing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Extension {
    /// The root of everything the validator sent: `auth::Closed`.
    pub root: Option<Hash>,
    /// A release share or a sealed layer.
    pub data: Vec<u8>,
}

impl Extension {
    fn data_digest(&self) -> Hash {
        keccak(&[b"pqtr/bft/v1/ext", &self.data])
    }

    fn wire_len(&self) -> usize {
        1 + self.root.map_or(0, |_| 32) + 4 + self.data.len()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vote {
    pub kind: Kind,
    pub instance: Hash,
    pub epoch: u64,
    pub height: u64,
    pub round: u32,
    /// None votes for nil.
    pub value: Option<Hash>,
    pub seat: u32,
    /// Empty on a prevote. A nil precommit may carry one.
    pub ext: Extension,
    pub sig: Sig,
}

const PREVOTE: &[u8] = b"pqtr/bft/v1/prevote";
const PROPOSAL: &[u8] = b"pqtr/bft/v1/proposal";

impl Vote {
    /// An unsigned vote; [Vote::signed_by] completes it.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        kind: Kind,
        instance: Hash,
        epoch: u64,
        height: u64,
        round: u32,
        value: Option<Hash>,
        seat: u32,
        ext: Extension,
    ) -> Self {
        Self {
            kind,
            instance,
            epoch,
            height,
            round,
            value,
            seat,
            ext,
            sig: Sig::default(),
        }
    }

    pub fn slot(&self) -> Slot {
        Slot {
            height: self.height,
            round: Some(self.round),
        }
    }

    pub fn statement(&self) -> Statement {
        let context = keccak(&[
            b"pqtr/bft/v1/vote",
            &[
                self.kind as u8,
                u8::from(self.value.is_some()),
                u8::from(self.ext.root.is_some()),
            ],
            &self.instance,
            &self.epoch.to_le_bytes(),
            &self.height.to_le_bytes(),
            &self.round.to_le_bytes(),
            &self.value.unwrap_or(ZERO),
            &self.ext.data_digest(),
        ]);
        Statement {
            validator: self.seat,
            round: self.slot().number(),
            root: self.ext.root.unwrap_or(ZERO),
            context,
        }
    }

    pub fn signed_by(mut self, key: &SigningKey) -> Self {
        let digest = self.statement().digest();
        self.sig = match self.kind {
            Kind::Prevote => key.sign(PREVOTE, &digest),
            Kind::Precommit => key.sign(b"", &digest),
        }
        .into();
        self
    }

    pub fn verify(&self, roster: &Roster) -> bool {
        if !in_range(self.height, self.round) {
            return false;
        }
        let digest = self.statement().digest();
        match self.kind {
            Kind::Prevote => {
                self.ext == Extension::default()
                    && roster.check(self.seat, PREVOTE, &digest, &self.sig)
            }
            Kind::Precommit => roster.check(self.seat, b"", &digest, &self.sig),
        }
    }

    /// The precommit as the authentication layer reads it.
    pub fn signed(&self) -> Option<Signed> {
        (self.kind == Kind::Precommit && self.ext.root.is_some()).then(|| Signed {
            statement: self.statement(),
            signature: self.sig.to_vec(),
        })
    }

    pub fn wire_len(&self) -> usize {
        1 + 32 + 8 + 8 + 4 + 1 + self.value.map_or(0, |_| 32) + 4 + self.ext.wire_len() + SIG_LEN
    }

    fn enc(&self) -> Hash {
        keccak(&[&self.statement().digest(), &self.sig])
    }
}

/// The finality message: the validator has executed the chain up to
/// `height`, whose digest is `digest`, in an epoch that began from
/// `closing`. One per validator and height, sent after the decision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ratify {
    pub instance: Hash,
    pub epoch: u64,
    pub height: u64,
    /// Digest of the chain at the end of the epoch before.
    pub closing: Hash,
    pub digest: Hash,
    pub seat: u32,
    pub ext: Extension,
    pub sig: Sig,
}

#[allow(clippy::too_many_arguments)]
fn ratify_statement(
    seat: u32,
    instance: &Hash,
    epoch: u64,
    height: u64,
    closing: &Hash,
    digest: &Hash,
    root: Option<Hash>,
    data: &Hash,
) -> Statement {
    let context = keccak(&[
        b"pqtr/bft/v1/ratify",
        &[u8::from(root.is_some())],
        instance,
        &epoch.to_le_bytes(),
        &height.to_le_bytes(),
        closing,
        digest,
        data,
    ]);
    Statement {
        validator: seat,
        round: Slot {
            height,
            round: None,
        }
        .number(),
        root: root.unwrap_or(ZERO),
        context,
    }
}

impl Ratify {
    pub fn statement(&self) -> Statement {
        ratify_statement(
            self.seat,
            &self.instance,
            self.epoch,
            self.height,
            &self.closing,
            &self.digest,
            self.ext.root,
            &self.ext.data_digest(),
        )
    }

    pub fn signed_by(mut self, key: &SigningKey) -> Self {
        self.sig = key.sign(b"", &self.statement().digest()).into();
        self
    }

    pub fn verify(&self, roster: &Roster) -> bool {
        in_range(self.height, 0)
            && roster.check(self.seat, b"", &self.statement().digest(), &self.sig)
    }

    pub fn signed(&self) -> Option<Signed> {
        self.ext.root.is_some().then(|| Signed {
            statement: self.statement(),
            signature: self.sig.to_vec(),
        })
    }

    pub fn wire_len(&self) -> usize {
        32 + 8 + 8 + 32 + 32 + 4 + self.ext.wire_len() + SIG_LEN
    }

    fn enc(&self) -> Hash {
        keccak(&[&self.statement().digest(), &self.sig])
    }
}

/// Statement at the end of an epoch that names the next roster.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Handoff {
    /// The epoch that begins.
    pub epoch: u64,
    /// [Roster::digest]: keys, powers and F.
    pub roster: Hash,
}

/// Votes a block puts on record.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Record {
    pub votes: Vec<Vote>,
    pub ratifies: Vec<Ratify>,
}

impl Record {
    pub fn wire_len(&self) -> usize {
        4 + self.votes.iter().map(Vote::wire_len).sum::<usize>()
            + 4
            + self.ratifies.iter().map(Ratify::wire_len).sum::<usize>()
    }

    /// Every root this record carries, as the authentication layer reads it.
    pub fn statements(&self) -> impl Iterator<Item = Signed> + '_ {
        let votes = self.votes.iter().filter_map(Vote::signed);
        votes.chain(self.ratifies.iter().filter_map(Ratify::signed))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub instance: Hash,
    pub epoch: u64,
    pub height: u64,
    pub parent: Hash,
    /// Who made the block and in which round. A later proposer may propose
    /// it again.
    pub maker: u32,
    pub round: u32,
}

/// A block, with its hashes computed once when it is made. The fields are
/// private so that the hashes always fit the content.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block {
    header: Header,
    items: Vec<Vec<u8>>,
    record: Record,
    handoff: Option<Handoff>,
    statements: Hash,
    id: Hash,
}

fn item_leaf(item: &[u8]) -> Hash {
    keccak(&[b"pqtr/bft/v1/item", item])
}

pub(crate) fn handoff_leaf(h: &Handoff) -> Hash {
    keccak(&[b"pqtr/bft/v1/handoff", &h.epoch.to_le_bytes(), &h.roster])
}

/// A block's leaf in the tree of its chain.
fn block_leaf(id: &Hash, statements: &Hash, count: u32) -> Hash {
    keccak(&[
        b"pqtr/bft/v1/block-leaf",
        id,
        statements,
        &count.to_le_bytes(),
    ])
}

impl Block {
    /// None if it has 2^32 statements or more.
    pub fn new(
        header: Header,
        items: Vec<Vec<u8>>,
        record: Record,
        handoff: Option<Handoff>,
    ) -> Option<Self> {
        let mut leaves: Vec<_> = items.iter().map(|i| item_leaf(i)).collect();
        leaves.extend(handoff.as_ref().map(handoff_leaf));
        let count = u32::try_from(leaves.len()).ok()?;
        let statements = Tree::new(leaves).map_or(ZERO, |t| t.root());
        let hashes = |hs: Vec<Hash>| keccak(&[&hs.concat()]);
        let id = keccak(&[
            b"pqtr/bft/v1/block",
            &header.instance,
            &header.epoch.to_le_bytes(),
            &header.height.to_le_bytes(),
            &header.parent,
            &header.maker.to_le_bytes(),
            &header.round.to_le_bytes(),
            &statements,
            &count.to_le_bytes(),
            &[u8::from(handoff.is_some())],
            &hashes(record.votes.iter().map(Vote::enc).collect()),
            &hashes(record.ratifies.iter().map(Ratify::enc).collect()),
        ]);
        Some(Self {
            header,
            items,
            record,
            handoff,
            statements,
            id,
        })
    }

    pub fn header(&self) -> &Header {
        &self.header
    }

    pub fn items(&self) -> &[Vec<u8>] {
        &self.items
    }

    pub fn record(&self) -> &Record {
        &self.record
    }

    pub fn handoff(&self) -> Option<&Handoff> {
        self.handoff.as_ref()
    }

    pub fn count(&self) -> u32 {
        self.items.len() as u32 + u32::from(self.handoff.is_some())
    }

    /// The block's leaf in the tree of its chain ([InChain::holds]).
    pub fn leaf(&self) -> Hash {
        block_leaf(&self.id, &self.statements, self.count())
    }

    /// The path of a statement: an item, or after the items the hand-off.
    pub(crate) fn opening(&self, index: u32) -> Option<InBlock> {
        let mut leaves: Vec<_> = self.items.iter().map(|i| item_leaf(i)).collect();
        leaves.extend(self.handoff.as_ref().map(handoff_leaf));
        Some(InBlock {
            id: self.id,
            count: self.count(),
            path: Tree::new(leaves)?.path(index)?,
        })
    }

    pub fn wire_len(&self) -> usize {
        32 + 8
            + 8
            + 32
            + 4
            + 4
            + 4
            + self.items.iter().map(|i| 4 + i.len()).sum::<usize>()
            + self.record.wire_len()
            + 1
            + self.handoff.as_ref().map_or(0, |_| 40)
    }
}

impl Value for Block {
    fn id(&self) -> Hash {
        self.id
    }
}

/// Where a statement stands in its block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InBlock {
    id: Hash,
    count: u32,
    path: Path,
}

impl InBlock {
    /// The leaf of the block that holds this statement.
    fn leaf(&self, statement: Hash) -> Option<Hash> {
        let root = root_of(&self.path, self.count, statement)?;
        Some(block_leaf(&self.id, &root, self.count))
    }
}

/// The root a path leads to.
fn root_of(path: &Path, count: u32, leaf: Hash) -> Option<Hash> {
    merkle::multiproof_root(count, &[(path.index, leaf)], &unpaired(path, count))
}

// A sibling path repeats an unpaired last node; a multiproof leaves it out.
fn unpaired(path: &Path, count: u32) -> Vec<Hash> {
    let (mut i, mut width, mut out) = (path.index, count, vec![]);
    for h in &path.siblings {
        if i ^ 1 < width {
            out.push(*h);
        }
        i >>= 1;
        width = width.div_ceil(2);
    }
    out
}

/// The digest of a chain: its instance, its length and the tree over its
/// blocks. The position of a leaf is the block's height minus one.
pub fn chain_digest(instance: &Hash, blocks: u64, root: &Hash) -> Hash {
    keccak(&[b"pqtr/bft/v1/chain", instance, &blocks.to_le_bytes(), root])
}

/// Shows which block a chain digest holds at one height.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InChain {
    pub root: Hash,
    pub blocks: u32,
    pub path: Path,
}

impl InChain {
    pub fn height(&self) -> u64 {
        u64::from(self.path.index) + 1
    }

    /// Does the chain of `digest`, of this many blocks, have `leaf` here?
    pub fn holds(&self, instance: &Hash, digest: &Hash, blocks: u64, leaf: Hash) -> bool {
        u64::from(self.blocks) == blocks
            && chain_digest(instance, blocks, &self.root) == *digest
            && self.path.verify(&self.root, self.blocks, leaf)
    }
}

/// A quorum of precommits for one block in one round: what line 49 waits
/// for. It lets a process that is behind decide. It is not evidence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Commit {
    pub round: u32,
    pub votes: Vec<Vote>,
}

/// What a quorum is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Subject {
    pub kind: Kind,
    pub instance: Hash,
    pub epoch: u64,
    pub height: u64,
    pub round: u32,
    pub value: Option<Hash>,
}

impl Subject {
    fn fits(&self, v: &Vote) -> bool {
        (v.kind, v.instance, v.epoch) == (self.kind, self.instance, self.epoch)
            && (v.height, v.round, v.value) == (self.height, self.round, self.value)
    }

    /// The votes that count for this, one per seat in the order of seats, if
    /// they are a quorum.
    ///
    /// A vote that does not belong (another round or value, a bad signature,
    /// a seat again) is passed over and does not spoil the others. That is
    /// the algorithm's rule: it waits for 2f + 1 votes among what it has
    /// received, whatever else is there. Otherwise one stray vote would let
    /// whoever assembles a certificate void a valid quorum. A list longer
    /// than four entries per seat is refused unread, which bounds the work.
    pub fn quorum(&self, votes: &[Vote], roster: &Roster) -> Option<Vec<Vote>> {
        let p = roster.powers();
        if votes.len() > 4 * p.n() {
            return None;
        }
        let mut counted = BTreeMap::new();
        for v in votes {
            if self.fits(v) && !counted.contains_key(&v.seat) && v.verify(roster) {
                counted.insert(v.seat, v);
            }
        }
        (p.sum(counted.keys().copied()) >= p.quorum())
            .then(|| counted.into_values().cloned().collect())
    }
}

impl Commit {
    /// This commit without the votes that do not count, if what remains is
    /// a quorum for the block: [Subject::quorum].
    pub fn settle(&self, block: &Block, roster: &Roster) -> Option<Self> {
        let h = block.header();
        let subject = Subject {
            kind: Kind::Precommit,
            instance: h.instance,
            epoch: h.epoch,
            height: h.height,
            round: self.round,
            value: Some(block.id()),
        };
        Some(Self {
            round: self.round,
            votes: subject.quorum(&self.votes, roster)?,
        })
    }

    pub fn decides(&self, block: &Block, roster: &Roster) -> bool {
        self.settle(block, roster).is_some()
    }

    pub fn wire_len(&self) -> usize {
        4 + 4 + self.votes.iter().map(Vote::wire_len).sum::<usize>()
    }
}

/// One signer of a [Certificate]: what its RATIFY says beside the common part.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signer {
    pub seat: u32,
    pub root: Option<Hash>,
    pub data: Hash,
    pub sig: Sig,
}

/// RATIFY messages of distinct seats for one epoch, height, closing digest
/// and chain digest. The signers stay named, so two certificates can be
/// intersected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Certificate {
    pub instance: Hash,
    pub epoch: u64,
    pub height: u64,
    pub closing: Hash,
    pub digest: Hash,
    pub signers: Vec<Signer>,
}

impl Certificate {
    /// From messages that agree with the first. Others are left out.
    pub fn collect<'a>(ratifies: impl IntoIterator<Item = &'a Ratify>) -> Option<Self> {
        let mut all = ratifies.into_iter().peekable();
        let r = (*all.peek()?).clone();
        let same = |x: &&Ratify| {
            (x.instance, x.epoch, x.height, x.closing, x.digest)
                == (r.instance, r.epoch, r.height, r.closing, r.digest)
        };
        let mut signers: Vec<_> = all
            .filter(same)
            .map(|x| Signer {
                seat: x.seat,
                root: x.ext.root,
                data: x.ext.data_digest(),
                sig: x.sig.clone(),
            })
            .collect();
        signers.sort_by_key(|s| s.seat);
        signers.dedup_by_key(|s| s.seat);
        Some(Self {
            instance: r.instance,
            epoch: r.epoch,
            height: r.height,
            closing: r.closing,
            digest: r.digest,
            signers,
        })
    }

    fn statement(&self, s: &Signer) -> Statement {
        ratify_statement(
            s.seat,
            &self.instance,
            self.epoch,
            self.height,
            &self.closing,
            &self.digest,
            s.root,
            &s.data,
        )
    }

    /// The seats whose signature here is good. Entries that do not belong
    /// are passed over, as in [Subject::quorum].
    pub fn signed_by(&self, roster: &Roster) -> BTreeSet<u32> {
        let mut seats = BTreeSet::new();
        if !in_range(self.height, 0) || self.signers.len() > 4 * roster.powers().n() {
            return seats;
        }
        for s in &self.signers {
            if !seats.contains(&s.seat)
                && roster.check(s.seat, b"", &self.statement(s).digest(), &s.sig)
            {
                seats.insert(s.seat);
            }
        }
        seats
    }

    /// Power of the named signers, nothing checked.
    pub fn power(&self, p: &Powers) -> u64 {
        p.sum(self.signers.iter().map(|s| s.seat).collect::<BTreeSet<_>>())
    }

    /// Signed by at least this much power.
    pub fn verify(&self, roster: &Roster, threshold: u64) -> bool {
        roster.powers().sum(self.signed_by(roster)) >= threshold
    }

    /// The statements a reader may admit: those of the seats in `signed`,
    /// which is [Certificate::signed_by] or what an aggregate proof over
    /// this certificate has shown.
    pub fn statements<'a>(
        &'a self,
        signed: &'a BTreeSet<u32>,
    ) -> impl Iterator<Item = Statement> + 'a {
        let read = |s: &&Signer| s.root.is_some() && signed.contains(&s.seat);
        self.signers.iter().filter(read).map(|s| self.statement(s))
    }

    pub fn wire_len(&self) -> usize {
        let one = |s: &Signer| 4 + 1 + s.root.map_or(0, |_| 32) + 32 + SIG_LEN;
        32 + 8 + 8 + 32 + 32 + self.signers.iter().map(one).sum::<usize>()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Claim {
    Item(Vec<u8>),
    Handoff(Handoff),
}

/// A statement of a chain with the certificate of a digest over it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receipt {
    pub claim: Claim,
    pub in_block: InBlock,
    pub in_chain: InChain,
    pub cert: Certificate,
}

impl Receipt {
    fn leaf(&self) -> Option<Hash> {
        self.in_block.leaf(match &self.claim {
            Claim::Item(i) => item_leaf(i),
            Claim::Handoff(h) => handoff_leaf(h),
        })
    }

    /// The height at which the statement was made.
    pub fn height(&self) -> u64 {
        self.in_chain.height()
    }

    /// The statement is in the chain of the certificate's digest.
    pub fn opens(&self) -> bool {
        let c = &self.cert;
        self.opens_under(&c.digest, c.height)
    }

    /// The statement is in the chain with this digest and length.
    pub fn opens_under(&self, digest: &Hash, blocks: u64) -> bool {
        self.leaf()
            .is_some_and(|l| self.in_chain.holds(&self.cert.instance, digest, blocks, l))
    }

    /// The hand-off that ends the certificate's epoch, in the last block of
    /// its digest.
    pub fn closes(&self) -> Option<&Handoff> {
        match &self.claim {
            Claim::Handoff(h)
                if self.cert.epoch.checked_add(1) == Some(h.epoch)
                    && self.height() == self.cert.height
                    && self.opens() =>
            {
                Some(h)
            }
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proposal {
    pub round: u32,
    pub block: Arc<Block>,
    pub valid_round: Option<u32>,
    pub seat: u32,
    /// With a valid round: the prevotes that justify it. Not signed; it
    /// spares the receiver a wait for votes it may have refused.
    pub polka: Vec<Vote>,
    pub sig: Vec<u8>,
}

impl Proposal {
    fn digest(&self) -> Hash {
        keccak(&[
            b"pqtr/bft/v1/proposal",
            &self.round.to_le_bytes(),
            &[u8::from(self.valid_round.is_some())],
            &self.valid_round.unwrap_or(0).to_le_bytes(),
            &self.seat.to_le_bytes(),
            &self.block.id(),
        ])
    }

    pub fn signed_by(mut self, key: &SigningKey) -> Self {
        self.sig = key.sign(PROPOSAL, &self.digest());
        self
    }

    pub fn verify(&self, roster: &Roster) -> bool {
        in_range(self.block.header().height, self.round)
            && roster.check(self.seat, PROPOSAL, &self.digest(), &self.sig)
    }

    pub fn wire_len(&self) -> usize {
        4 + 1
            + self.valid_round.map_or(0, |_| 4)
            + 4
            + 4
            + SIG_LEN
            + self.block.wire_len()
            + self.polka.iter().map(Vote::wire_len).sum::<usize>()
    }
}

#[derive(Clone, Debug)]
pub enum Msg {
    Proposal(Proposal),
    Vote(Vote),
    Ratify(Ratify),
    /// A decided block, for a process that is behind.
    Commit {
        block: Arc<Block>,
        commit: Commit,
    },
    /// Between applications, unauthenticated: a share that is checked
    /// against its commitment, say.
    App {
        from: u32,
        bytes: Vec<u8>,
    },
}

impl Msg {
    pub fn height(&self) -> Option<u64> {
        match self {
            Self::Proposal(p) => Some(p.block.header().height),
            Self::Vote(v) => Some(v.height),
            Self::Ratify(r) => Some(r.height),
            Self::Commit { block, .. } => Some(block.header().height),
            Self::App { .. } => None,
        }
    }

    /// The length of its encoding (`codec`).
    pub fn wire_len(&self) -> usize {
        1 + match self {
            Self::Proposal(p) => p.wire_len(),
            Self::Vote(v) => v.wire_len(),
            Self::Ratify(r) => r.wire_len(),
            Self::Commit { block, commit } => block.wire_len() + commit.wire_len(),
            Self::App { bytes, .. } => 4 + 4 + bytes.len(),
        }
    }
}

/// Bytes of a roster on the wire, for a hand-off to a stranger.
pub fn roster_wire_len(n: usize) -> usize {
    8 + n * (VK_LEN + 8)
}
