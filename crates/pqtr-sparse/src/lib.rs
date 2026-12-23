#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]

pub mod ntt_shamir;
pub mod packed_kem;
pub mod pool;
pub mod sortition;

/// Seat identifier supporting committees from `n = 4` up to `n = 196,608+`.
pub type SparseSeat = u32;

/// Errors returned by sparse sortition, fast NTT Shamir domains, and sparse pool ceremonies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SparseError {
    InvalidCommittee,
    InvalidSecurityTarget,
    InvalidDomainSize,
    InvalidTicket,
    /// The ticket key already signed a different statement.
    TicketSpent,
    DuplicateDealer,
    InsufficientQualifiedDealers {
        have: usize,
        need: usize,
    },
    InvalidDealing,
    InvalidCommitment,
    InsufficientShares {
        valid: usize,
        need: usize,
    },
    NormBoundExceeded,
    LegacySeatOverflow,
    Sign(pqtr_sign::SignError),
}

impl std::fmt::Display for SparseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for SparseError {}

impl From<pqtr_sign::SignError> for SparseError {
    fn from(e: pqtr_sign::SignError) -> Self {
        Self::Sign(e)
    }
}
