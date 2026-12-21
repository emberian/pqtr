#![doc = include_str!("../README.md")]
//! Committed per-slot ML-KEM schedules. Pin authenticated [Commitment]s
//! independently of the evidence or ciphertext being checked.
#![forbid(unsafe_code)]
mod envelope;
mod schedule;
mod sharing;
pub use envelope::Access;
pub use pqtr_core::Slot;
pub use schedule::*;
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
    WrongSeedRoot,
    WrongKeyRoot,
    WrongIndex,
    KeyMismatch,
    NotFraud,
    NotEquivocation,
    WrongContext,
    InsufficientReleases,
    DuplicateRelease,
    ShareAuthentication,
    KeyCommitment,
    BodyAuthentication,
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
