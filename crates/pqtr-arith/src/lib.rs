//! Arithmetic shared by the pqtr crates: modular multiplication by fixed
//! factors, number-theoretic transforms, and the ternary projections of
//! verifiable short secret sharing.
//!
//! Each kernel computes exactly what the crate-local code it replaces
//! computes, value for value; `pqtr-bench` holds the comparisons.
#![forbid(unsafe_code)]

pub mod ternary;
pub mod zq62;
