//! Prototype: exact ML-KEM-768 key generation that stays private against every coalition short of
//! the whole additive committee, from silent pairwise OLE correlations over GF(3329).
//!
//! See `REPORT.md` for the protocol, what is built and what is a stub.
//!
//! **This crate describes the earlier `z`.** `mlkem::decapsulation_key` takes ML-KEM's
//! implicit-rejection value as `z = SHAKE256("pqtr/mpc/v2/z", ek, s-hat)` (`mlkem::derive_z`),
//! which is how `pqtr-mpc` derived it before it took `z` from shared randomness
//! (`pqtr_mpc::release::z_from_shared`, 34 shared elements of GF(3329) per key). The committee
//! here generates no such randomness; adding it means 34 more shared values per key through the
//! same correlations, and has not been done.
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
