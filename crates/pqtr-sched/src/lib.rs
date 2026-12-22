#![doc = include_str!("../README.md")]
//! Committed per-slot ML-KEM schedules. Pin authenticated [Commitment]s
//! independently of the evidence or ciphertext being checked.
#![forbid(unsafe_code)]
#[cfg(feature = "conformance")]
#[doc(hidden)]
pub mod conformance;
mod envelope;
mod lanes;
mod linear;
mod master;
mod mint;
mod opening;
mod ots;
mod policy;
mod reservation;
mod rows;
mod schedule;
mod sharing;
mod tag;
mod tickets;
pub use envelope::{Access, Disclosure, open_branch, seal_branches, sealed_to, sealed_under};
pub use lanes::{Clock, Decision, Evidence, Resolution, Resolver};
pub use linear::{LinearPolicy, SumEquivocation, SumRelease};
pub use master::Master;
pub use mint::{Cascade, Class, KeyList, Mint, Mixer, PadMint, Purchase, Spend};
pub use opening::KeyOpening;
pub use ots::{OneTimeKey, OneTimeSignature};
pub use policy::{Formula, Roster};
pub use pqtr_core::Slot;
pub use reservation::{
    Ack, Acknowledger, Admission, Cell, DoubleAssignment, Excerpt, Funding, Grant, Receipt,
    Reservation,
};
pub use rows::{RowEntry, RowFraud, RowOpening, RowRecord, TicketColumn, TicketRows};
pub use schedule::*;
pub use tag::{Kind, Tag};
pub use tickets::{
    CoverNode, Disclosed, ExcludedTicket, MAX_TICKET_BITS, PublishedTicketKey, SealedOpening, Span,
    TICKET_BITS, Ticket, TicketEquivocation, TicketFraud, TicketOpening, TicketRelease, cover,
    sealed_seeds,
};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidEncoding,
    InvalidAccess,
    InvalidEpoch,
    InvalidKey,
    Random,
    WrongSlot,
    WrongMember,
    WrongRoot,
    KeyMismatch,
    NotFraud,
    NotEquivocation,
    NotDuplicate,
    WrongPolicy,
    WrongContext,
    InsufficientReleases,
    DuplicateRelease,
    /// The ciphertext is not the deterministic encryption of the key that
    /// a qualified set of its wraps reconstructs. Every opener holding any
    /// qualified set of valid releases gets this same error.
    Inconsistent,
    KeyCommitment,
    BodyAuthentication,
    /// The master no longer holds this tag's subtree.
    Punctured,
    /// Aggregate and Sealed tags are used privately and never released.
    NotReleasable,
    /// The opened ticket is not of a sealed lane, so its seed may be public.
    NotSealed,
    /// The leaf of a sealed tag holds something other than the fixed value
    /// in its seed-hash field. A sealed tag's keys decapsulate, and their
    /// seeds are committed nowhere.
    SeedCommitted,
    /// The policy layer checked out; the body needs the recipient's key.
    RecipientOnly,
    /// A lane is unknown, already founded, or already resolved.
    WrongLane,
    /// Evidence of the wrong kind, or evidence its verifier rejects.
    RejectedEvidence,
    /// Two orders of one linear batch address the same KEM ciphertext to
    /// the same member, who would add one mask share twice.
    RepeatedCiphertext,
    /// A ticket release's cover does not reach this ticket.
    NotIncluded,
    /// A ticket release's cover is not the cover of the finalized list.
    WrongTickets,
    /// The opened ticket is in the finalized list, so it is no evidence.
    NotExcluded,
    /// The lane's outcome is not admitted, or the block that admitted it is
    /// not yet committed locally: nothing may be released.
    NotDecided,
    /// The ticket has a holder, the space is used up, or the ticket's cell
    /// is already in the block.
    TicketTaken,
    /// A signature that does not verify, a key that is not the holder's, or
    /// a receipt without a quorum of valid acknowledgments.
    BadSignature,
    /// An acknowledgment or a reservation at or after the lane's freeze.
    Frozen,
    /// The chain could not charge the reservation's funding reference.
    Unfunded,
    /// The ticket is held, but no quorum receipt for it is on record.
    Unacknowledged,
    /// The two receipts do not assign one ticket to two holders.
    NotDoubleAssignment,
    /// The key is not in the minted list of its class and epoch.
    NotListed,
    /// The listed key has paid for a reservation already.
    KeySpent,
    /// The orders are not the batch that the aggregate lane's decision
    /// fixed. A member sums that batch and no other.
    WrongBatch,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for Error {}

fn random() -> Result<Zeroizing<[u8; 32]>, Error> {
    let mut key = Zeroizing::new([0; 32]);
    getrandom::fill(&mut *key).map_err(|_| Error::Random)?;
    Ok(key)
}
