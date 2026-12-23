//! One-time votes at positions of the seed tree.
//!
//! A position is (chain, epoch, height, view, kind). Its tag is of
//! [Kind::Vote], with the height as the lane and view·4 + kind as the
//! outcome, so a height's positions are one lane of the master's tree and
//! an epoch's are one subtree below (chain, epoch, Vote). Before the epoch
//! a validator derives every position's leaf and posts one Merkle root over
//! them ([VoteRecord]); the handover that installs the roster carries the
//! roots.
//!
//! Two kinds of vote.
//! - A vote that names a digest ([VoteKind::Notarize], and the one
//!   [VoteKind::Handover] of the epoch) is a WOTS+C signature under the
//!   position's one-time key; the leaf commits the key's holder.
//! - A vote that names nothing beyond its position ([VoteKind::Finalize],
//!   [VoteKind::Skip]) is the release of the position's seed; the leaf
//!   commits its hash.
//!
//! The erasure rules ([Voter]). Voting at a position erases its node; a
//! decided height erases the height's lane, views never voted in included;
//! the handover erases the epoch's whole vote subtree. Each erasure is
//! persisted ([Durable]) before the vote leaves, so a node restarted from
//! its last durable state never holds a position it has used. After these
//! erasures a copy of the state derives no leaf of a used, decided or
//! handed-over position, and a coalition formed afterwards can produce no
//! vote there other than those sent.
//!
//! Two valid signatures at one position on different digests convict the
//! position's holder ([DoubleVote]). Two signatures also reveal each chain
//! at the smaller of the two digits, which lets anyone sign further digests
//! under that one key: a double vote gives the leaf away, and only it.
use crate::master::{BITS, Master, wide};
use crate::ots::{OneTimeKey, OneTimeSignature, Winternitz};
use crate::schedule::{Member, read_path};
use crate::tag::{Kind, Tag};
use crate::tickets::write_path;
use crate::{Durable, Error};
use pqtr_core::merkle::{Path, Tree};
use pqtr_core::{Hash, Slot, keccak, shake256, take};
use zeroize::Zeroizing;

/// What a vote says.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum VoteKind {
    /// For a proposed block: names its digest.
    Notarize = 0,
    /// Finalize the height in this view: names nothing.
    Finalize = 1,
    /// Skip this view: names nothing.
    Skip = 2,
    /// The epoch's last statement: names the digest of what it hands over
    /// to. One position per epoch.
    Handover = 3,
}

impl VoteKind {
    pub fn from_u8(b: u8) -> Option<Self> {
        Some(match b {
            0 => Self::Notarize,
            1 => Self::Finalize,
            2 => Self::Skip,
            3 => Self::Handover,
            _ => return None,
        })
    }
    /// Whether a vote of this kind is a signature on a digest.
    pub fn names_digest(self) -> bool {
        matches!(self, Self::Notarize | Self::Handover)
    }
}

/// Per (height, view): one leaf for each of Notarize, Finalize, Skip.
const PER_VIEW: u64 = 3;
/// The handover position's lane.
const HANDOVER: u64 = u64::MAX;
/// Views per height are below 2^30, so view·4 + kind fits the outcome.
pub const MAX_VIEWS: u32 = 1 << 30;

/// The positions of one validator's epoch: heights `first ..
/// first + heights`, views `0 .. views` at each, and the handover.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    pub chain_id: u64,
    pub epoch: u64,
    pub first: u64,
    pub heights: u64,
    pub views: u32,
    pub w: Winternitz,
}

/// A position of a layout.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Position {
    pub height: u64,
    pub view: u32,
    pub kind: VoteKind,
}

impl Position {
    /// The epoch's handover position.
    pub const HANDOVER: Self = Self {
        height: HANDOVER,
        view: 0,
        kind: VoteKind::Handover,
    };
    pub const LEN: usize = 8 + 4 + 1;

    fn encode(&self) -> [u8; Self::LEN] {
        let mut out = [0; Self::LEN];
        out[..8].copy_from_slice(&self.height.to_le_bytes());
        out[8..12].copy_from_slice(&self.view.to_le_bytes());
        out[12] = self.kind as u8;
        out
    }
    fn read(b: &mut &[u8]) -> Option<Self> {
        let height = u64::from_le_bytes(take(b)?);
        let view = u32::from_le_bytes(take(b)?);
        let [kind] = take(b)?;
        Some(Self {
            height,
            view,
            kind: VoteKind::from_u8(kind)?,
        })
    }
}

impl Layout {
    fn valid(&self) -> bool {
        (1..=MAX_VIEWS).contains(&self.views)
            && self.heights >= 1
            && self
                .first
                .checked_add(self.heights)
                .is_some_and(|end| end < HANDOVER)
            && self.count().is_some()
    }

    /// Leaves: three per (height, view) and the handover.
    pub fn count(&self) -> Option<u32> {
        self.heights
            .checked_mul(u64::from(self.views))?
            .checked_mul(PER_VIEW)?
            .checked_add(1)?
            .try_into()
            .ok()
    }

    /// The leaf index of a position, if the layout has it.
    pub fn index(&self, p: Position) -> Option<u32> {
        if p == Position::HANDOVER {
            return Some(self.count()? - 1);
        }
        if p.kind == VoteKind::Handover
            || p.height < self.first
            || p.height - self.first >= self.heights
            || p.view >= self.views
        {
            return None;
        }
        let i = ((p.height - self.first) * u64::from(self.views) + u64::from(p.view)) * PER_VIEW
            + p.kind as u64;
        u32::try_from(i).ok()
    }

    fn positions(&self) -> impl Iterator<Item = Position> + '_ {
        let kinds = [VoteKind::Notarize, VoteKind::Finalize, VoteKind::Skip];
        (self.first..self.first + self.heights)
            .flat_map(move |height| {
                (0..self.views).flat_map(move |view| {
                    kinds
                        .into_iter()
                        .map(move |kind| Position { height, view, kind })
                })
            })
            .chain([Position::HANDOVER])
    }

    /// The tag of a position: the height is the lane, view·4 + kind the
    /// outcome.
    pub fn tag(&self, p: Position) -> Tag {
        Tag::new(
            Kind::Vote,
            Slot {
                chain_id: self.chain_id,
                epoch: self.epoch,
                round: p.height,
                outcome: p.view << 2 | p.kind as u32,
            },
        )
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 * 4 + 4 + 1);
        out.extend(self.chain_id.to_le_bytes());
        out.extend(self.epoch.to_le_bytes());
        out.extend(self.first.to_le_bytes());
        out.extend(self.heights.to_le_bytes());
        out.extend(self.views.to_le_bytes());
        out.push(self.w.log_w() as u8);
        out
    }
}

fn vote_key(node: &[u8; 32], member: Member, tag: Tag, w: Winternitz) -> OneTimeKey {
    let mut seed = Zeroizing::new([0; 32]);
    shake256(
        &[
            b"pqtr/v2/vote-key",
            node,
            &member.to_le_bytes(),
            &tag.encode(),
        ],
        &mut *seed,
    );
    OneTimeKey::with_parameter(seed, w)
}

fn vote_seed(node: &[u8; 32], member: Member, tag: Tag) -> Zeroizing<[u8; 32]> {
    let mut seed = Zeroizing::new([0; 32]);
    shake256(
        &[
            b"pqtr/v2/vote-seed",
            node,
            &member.to_le_bytes(),
            &tag.encode(),
        ],
        &mut *seed,
    );
    seed
}

fn seed_hash(seed: &[u8; 32]) -> Hash {
    keccak(&[b"pqtr/v2/vote-seed-hash", seed])
}

fn leaf(member: Member, tag: Tag, value: &Hash) -> Hash {
    keccak(&[
        b"pqtr/v2/vote-leaf",
        &member.to_le_bytes(),
        &tag.encode(),
        value,
    ])
}

/// What a validator posts for an epoch: its layout and the root over its
/// positions' leaves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VoteRecord {
    pub member: Member,
    pub layout: Layout,
    pub root: Hash,
}

impl VoteRecord {
    /// The 32-byte name of the record that a handover lists.
    pub fn digest(&self) -> Hash {
        keccak(&[
            b"pqtr/v2/vote-record",
            &self.member.to_le_bytes(),
            &self.layout.encode(),
            &self.root,
        ])
    }

    /// Check a vote against this record: its position is in the layout, its
    /// body is of the position's kind, and its leaf is on the committed
    /// path. Returns the digest a signed vote names, None for a seed.
    pub fn verify(&self, vote: &Vote) -> Result<Option<Hash>, Error> {
        if vote.member != self.member {
            return Err(Error::WrongMember);
        }
        let l = &self.layout;
        let index = l.index(vote.position).ok_or(Error::WrongSlot)?;
        let tag = l.tag(vote.position);
        let (value, named) = match (&vote.body, vote.position.kind.names_digest()) {
            (Body::Signed { digest, signature }, true) => {
                if signature.w != l.w {
                    return Err(Error::BadSignature);
                }
                let holder = signature.holder_for(digest).ok_or(Error::BadSignature)?;
                (holder, Some(*digest))
            }
            (Body::Seed(seed), false) => (seed_hash(seed), None),
            _ => return Err(Error::WrongSlot),
        };
        if vote.path.index != index
            || !vote.path.verify(
                &self.root,
                l.count().ok_or(Error::InvalidEpoch)?,
                leaf(self.member, tag, &value),
            )
        {
            return Err(Error::WrongRoot);
        }
        Ok(named)
    }
}

/// What a vote carries: a signature on a digest, or the position's seed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Body {
    Signed {
        digest: Hash,
        signature: OneTimeSignature,
    },
    Seed([u8; 32]),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vote {
    pub member: Member,
    pub position: Position,
    pub body: Body,
    pub path: Path,
}

impl Vote {
    /// member || position || 0 || digest || signature, or 1 || seed; then
    /// the path.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut out = self.member.to_le_bytes().to_vec();
        out.extend(self.position.encode());
        match &self.body {
            Body::Signed { digest, signature } => {
                out.push(0);
                out.extend(digest);
                out.extend(signature.encode());
            }
            Body::Seed(seed) => {
                out.push(1);
                out.extend(seed);
            }
        }
        write_path(&mut out, &self.path)?;
        Ok(out)
    }

    /// The signature's parameter is the layout's, which the reader takes
    /// from the record.
    pub fn decode(mut data: &[u8], w: Winternitz) -> Result<Self, Error> {
        let b = &mut data;
        let vote = (|| {
            let member = u32::from_le_bytes(take(b)?);
            let position = Position::read(b)?;
            let body = match take(b)? {
                [0] => Body::Signed {
                    digest: take(b)?,
                    signature: OneTimeSignature::read_with(b, w)?,
                },
                [1] => Body::Seed(take(b)?),
                _ => return None,
            };
            let path = read_path(b)?;
            Some(Self {
                member,
                position,
                body,
                path,
            })
        })();
        vote.filter(|_| b.is_empty()).ok_or(Error::InvalidEncoding)
    }
}

/// Two votes of one member at one position on different digests: it signed
/// twice there. An honest voter erases a position before its vote leaves
/// and never holds it again, also after a restart, so none exists for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DoubleVote(pub Vote, pub Vote);

impl DoubleVote {
    pub fn verify(&self, record: &VoteRecord) -> Result<(), Error> {
        if self.0.position != self.1.position {
            return Err(Error::NotEquivocation);
        }
        match (record.verify(&self.0)?, record.verify(&self.1)?) {
            (Some(a), Some(b)) if a != b => Ok(()),
            _ => Err(Error::NotEquivocation),
        }
    }
}

/// A validator's committed vote positions for one epoch: its record and
/// the public tree of its leaves, for paths. The secret is the member's one
/// [Master], shared with its slot keys: the rules below take it by
/// reference, so one state records every erasure, and that state is what
/// [Durable] receives.
pub struct Voter {
    record: VoteRecord,
    leaves: Vec<Hash>,
    tree: Tree,
}

impl Voter {
    /// Derive every position's leaf of `layout` from `master` and commit
    /// them. Costs one one-time key generation per digest-naming position
    /// (chains · (w − 1) chain steps each) and one hash per other position.
    pub fn new(master: &Master, member: Member, layout: Layout) -> Result<Self, Error> {
        if !layout.valid() {
            return Err(Error::InvalidEpoch);
        }
        let leaves = layout
            .positions()
            .map(|p| {
                let tag = layout.tag(p);
                let node = master.node(&wide(tag), BITS)?;
                let value = if p.kind.names_digest() {
                    vote_key(&node, member, tag, layout.w).holder()
                } else {
                    seed_hash(&vote_seed(&node, member, tag))
                };
                Ok(leaf(member, tag, &value))
            })
            .collect::<Result<Vec<_>, Error>>()?;
        let tree = Tree::new(leaves.clone()).ok_or(Error::InvalidEpoch)?;
        let record = VoteRecord {
            member,
            layout,
            root: tree.root(),
        };
        Ok(Self {
            record,
            leaves,
            tree,
        })
    }

    /// The committed record and leaves, kept beside the master: public, so
    /// a node restarted from its durable state resumes with them and
    /// generates no key.
    pub fn from_parts(record: VoteRecord, leaves: Vec<Hash>) -> Result<Self, Error> {
        let tree = Tree::new(leaves.clone()).ok_or(Error::WrongRoot)?;
        if tree.root() != record.root
            || Some(leaves.len()) != record.layout.count().map(|c| c as usize)
        {
            return Err(Error::WrongRoot);
        }
        Ok(Self {
            record,
            leaves,
            tree,
        })
    }

    pub fn record(&self) -> VoteRecord {
        self.record
    }

    /// The public leaves, one per position in layout order.
    pub fn leaves(&self) -> &[Hash] {
        &self.leaves
    }

    /// Vote at `position`. `digest` is Some exactly for a digest-naming
    /// kind. The position's key is taken, the position erased and the state
    /// persisted, and only then is the vote made and returned. If the
    /// store refuses, nothing is returned and the position stays erased in
    /// memory.
    pub fn vote(
        &self,
        master: &mut Master,
        position: Position,
        digest: Option<&Hash>,
        store: &mut dyn Durable,
    ) -> Result<Vote, Error> {
        let l = self.record.layout;
        let index = l.index(position).ok_or(Error::WrongSlot)?;
        if position.kind.names_digest() != digest.is_some() {
            return Err(Error::WrongSlot);
        }
        let tag = l.tag(position);
        let member = self.record.member;
        let node = master.node(&wide(tag), BITS)?;
        // Taken before the erasure, used only after it is durable.
        let key = digest.map(|_| vote_key(&node, member, tag, l.w));
        let seed = vote_seed(&node, member, tag);
        drop(node);
        master.puncture(tag);
        if position == Position::HANDOVER {
            master.puncture_kind(l.chain_id, l.epoch, Kind::Vote);
        }
        store
            .persist(&master.export())
            .map_err(|_| Error::NotDurable)?;
        let body = match (key, digest) {
            (Some(key), Some(d)) => Body::Signed {
                digest: *d,
                signature: key.sign(d),
            },
            _ => Body::Seed(*seed),
        };
        Ok(Vote {
            member,
            position,
            body,
            path: self.tree.path(index).ok_or(Error::InvalidEpoch)?,
        })
    }

    /// The height is decided: erase every position of it, views never voted
    /// in included, and persist.
    pub fn decide(
        &self,
        master: &mut Master,
        height: u64,
        store: &mut dyn Durable,
    ) -> Result<(), Error> {
        let l = self.record.layout;
        let any = Position {
            height,
            view: 0,
            kind: VoteKind::Notarize,
        };
        l.index(any).ok_or(Error::WrongSlot)?;
        master.puncture_lane(l.tag(any));
        store
            .persist(&master.export())
            .map_err(|_| Error::NotDurable)
    }

    /// The epoch's last statement: sign `next` (the digest of the roster
    /// handed over to) at the handover position, erasing the epoch's whole
    /// vote subtree before the signature leaves.
    pub fn handover(
        &self,
        master: &mut Master,
        next: &Hash,
        store: &mut dyn Durable,
    ) -> Result<Vote, Error> {
        self.vote(master, Position::HANDOVER, Some(next), store)
    }

    /// Whether `master` still derives this position's leaf.
    pub fn holds(&self, master: &Master, position: Position) -> bool {
        self.record.layout.index(position).is_some()
            && master.covers(self.record.layout.tag(position))
    }

    /// What a corrupt validator holding `master` can produce at a
    /// position, if the master still derives it. An honest voter never
    /// calls this.
    pub fn forge(&self, master: &Master, position: Position, digest: &Hash) -> Result<Vote, Error> {
        let l = self.record.layout;
        let index = l.index(position).ok_or(Error::WrongSlot)?;
        let tag = l.tag(position);
        let node = master.node(&wide(tag), BITS)?;
        let body = if position.kind.names_digest() {
            Body::Signed {
                digest: *digest,
                signature: vote_key(&node, self.record.member, tag, l.w).sign(digest),
            }
        } else {
            Body::Seed(*vote_seed(&node, self.record.member, tag))
        };
        Ok(Vote {
            member: self.record.member,
            position,
            body,
            path: self.tree.path(index).ok_or(Error::InvalidEpoch)?,
        })
    }
}
