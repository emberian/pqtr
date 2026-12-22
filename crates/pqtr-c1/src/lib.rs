//! C1 v2: post-quantum threshold identity-based release on BFT consensus outcomes
//! (`docs/c1/v2/spec.md`, Profile R).
//!
//! Threshold `t = f + 1` over `R_q = Z_q[X]/(X^d + 1)`, rank 1. Every validator is a
//! [`validator::Validator`] holding only its own state; the adversary speaks for corrupt
//! validators through their keys alone ([`sim::Sim`]).
#![forbid(unsafe_code)]
#![allow(clippy::needless_range_loop)]

pub mod chain;
pub mod codec;
pub mod consensus;
pub mod dealing;
pub mod dem;
pub mod field;
pub mod gauss;
pub mod ibe;
pub mod msg;
pub mod pack;
pub mod par;
pub mod params;
pub mod release;
pub mod ring;
pub mod shamir;
pub mod sim;
pub mod store;
pub mod v3s;
pub mod validator;

#[cfg(test)]
mod tests;
