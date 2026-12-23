//! Event names. A tag is (evidence kind, chain, epoch, lane, outcome). The
//! lane is the slot's `round` field: for own-chain consensus lanes it is the
//! round itself; for every other lane it is an index in the operator's
//! per-epoch pool, bound to one resolution at founding (see `lanes`). The
//! kind sits in every committed leaf, so a release names what kind of
//! evidence resolved it, and tags of different kinds never conflict.
use crate::Error;
use pqtr_core::{Slot, take};

/// Where a lane's outcome comes from. Fixed in the leaf.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum Kind {
    /// A predicate over the home chain's finalized state, including the
    /// consensus outcome of a round.
    OwnChain = 0,
    /// Home-chain height reaching a deadline.
    Clock = 1,
    /// A foreign chain's state, proven to an on-chain light client.
    LightClient = 2,
    /// A threshold of a named signer set signing (resolution, outcome).
    Packets = 3,
    /// A TLS-notarized receipt.
    Notarized = 4,
    /// Private use only: the slot key decapsulates mask shares for a linear
    /// release (`linear`). Its seed is never released.
    Aggregate = 5,
    /// Private use only, and ticketed: a ticket's key decapsulates what the
    /// ticket's holder sends the member while the lane is open. The lane
    /// closes at its deadline and resolves to the list of tickets that
    /// brought a cell. No seed of it is ever released: the release rule
    /// erases the lane and publishes nothing, and a published seed of one
    /// of its tickets is evidence against the member ([crate::SealedOpening]).
    /// Its leaf commits the ticket keys and no function of a seed
    /// ([crate::sealed_seeds]): a key that answers decapsulations has no
    /// hash of its seed in public.
    Sealed = 6,
    /// Private to its holder until used: a one-time vote position
    /// ([crate::Voter]). The lane is a height, the outcome view·4 + vote
    /// kind. Never founded as a lane and never released as a seed except
    /// by the voting rules.
    Vote = 7,
}

impl Kind {
    pub fn from_u8(b: u8) -> Option<Self> {
        Some(match b {
            0 => Self::OwnChain,
            1 => Self::Clock,
            2 => Self::LightClient,
            3 => Self::Packets,
            4 => Self::Notarized,
            5 => Self::Aggregate,
            6 => Self::Sealed,
            7 => Self::Vote,
            _ => return None,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Tag {
    pub kind: Kind,
    pub slot: Slot,
}

/// Length of [Tag::path]: chain, epoch, kind, lane, outcome, big-endian.
pub(crate) const PATH: usize = 8 + 8 + 1 + 8 + 4;

impl Tag {
    pub const LEN: usize = 1 + Slot::LEN;

    pub const fn new(kind: Kind, slot: Slot) -> Self {
        Self { kind, slot }
    }
    /// The own-chain tag for a consensus round and outcome.
    pub const fn round(slot: Slot) -> Self {
        Self::new(Kind::OwnChain, slot)
    }
    pub fn lane(&self) -> u64 {
        self.slot.round
    }
    pub fn outcome(&self) -> u32 {
        self.slot.outcome
    }
    /// Same kind, chain, epoch and lane, different outcome.
    pub fn conflicts(&self, other: &Tag) -> bool {
        self.kind == other.kind
            && self.slot.chain_id == other.slot.chain_id
            && self.slot.epoch == other.slot.epoch
            && self.lane() == other.lane()
            && self.outcome() != other.outcome()
    }

    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut out = [0; Self::LEN];
        out[0] = self.kind as u8;
        out[1..].copy_from_slice(&self.slot.encode());
        out
    }

    pub(crate) fn read(b: &mut &[u8]) -> Option<Self> {
        let [kind] = take(b)?;
        let slot = Slot::decode(&take::<{ Slot::LEN }>(b)?)?;
        Some(Self::new(Kind::from_u8(kind)?, slot))
    }

    pub fn decode(mut bytes: &[u8]) -> Result<Self, Error> {
        Self::read(&mut bytes)
            .filter(|_| bytes.is_empty())
            .ok_or(Error::InvalidEncoding)
    }

    /// The position in the seed derivation tree. Big-endian, so byte order
    /// is the canonical sort order and a lane's outcomes are contiguous.
    pub(crate) fn path(&self) -> [u8; PATH] {
        let mut p = [0; PATH];
        p[..8].copy_from_slice(&self.slot.chain_id.to_be_bytes());
        p[8..16].copy_from_slice(&self.slot.epoch.to_be_bytes());
        p[16] = self.kind as u8;
        p[17..25].copy_from_slice(&self.slot.round.to_be_bytes());
        p[25..].copy_from_slice(&self.slot.outcome.to_be_bytes());
        p
    }
}

impl PartialOrd for Tag {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for Tag {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.path().cmp(&other.path())
    }
}

impl From<Slot> for Tag {
    fn from(slot: Slot) -> Self {
        Self::round(slot)
    }
}
