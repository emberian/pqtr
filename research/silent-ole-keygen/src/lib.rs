//! Prototype: exact ML-KEM-768 key generation that stays private against every coalition short of
//! the whole additive committee, from silent pairwise OLE correlations over GF(3329).
//!
//! See `REPORT.md` for the protocol, what is built and what is a stub.
#![forbid(unsafe_code)]

pub mod auth;
pub mod corr;
pub mod dpf;
pub mod field;
pub mod mlkem;
mod ot;
pub mod pcg;
pub mod protocol;
pub mod rng;
pub mod setup;

#[cfg(test)]
mod tests;
