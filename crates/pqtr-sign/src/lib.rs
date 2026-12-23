#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]

pub mod bft_coupling;
pub mod lattice;
pub mod quorum_ots;

#[cfg(test)]
mod tests;

/// Errors returned across threshold and quorum signing operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignError {
    InvalidRoster,
    InvalidDealers,
    InvalidEncoding,
    InvalidSeat,
    InvalidPool,
    PoolLockedToOther,
    PoolAlreadySpent,
    MissingLockQuorum,
    DuplicateSigner,
    BadLockSignature,
    BadPartialSignature,
    InsufficientShares { valid: usize, need: usize },
    NormBoundExceeded,
    ChallengeCapFailed,
    VerificationFailed,
    NotEquivocation,
    NotDurable,
    Schedule(pqtr_sched::Error),
}

impl std::fmt::Display for SignError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for SignError {}

impl From<pqtr_sched::Error> for SignError {
    fn from(e: pqtr_sched::Error) -> Self {
        Self::Schedule(e)
    }
}
