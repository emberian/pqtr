//! Arithmetic shared by the pqtr crates: modular multiplication by fixed
//! factors, number-theoretic transforms, and the ternary projections of
//! verifiable short secret sharing.
//!
//! Each kernel computes exactly what the crate-local code it replaces
//! computes, value for value; `pqtr-bench` holds the comparisons. Vector
//! versions (AVX2 found at run time on x86-64, NEON on aarch64) live in
//! [simd], the one module with `unsafe` code, and give the same values as
//! the portable code beside them.
#![deny(unsafe_code)]

#[allow(unsafe_code)]
pub mod simd;
pub mod ternary;
pub mod zq32;
pub mod zq62;
