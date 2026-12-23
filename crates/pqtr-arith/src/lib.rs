//! Arithmetic shared by the pqtr crates: modular multiplication by fixed
//! factors, number-theoretic transforms, GF(2^16), the small fields GF(2^m)
//! of Reed–Solomon index maps, and other GF(2)-linear
//! maps on short words, and the ternary projections of verifiable short
//! secret sharing.
//!
//! Each kernel computes exactly what the crate-local code it replaces
//! computes, value for value; `pqtr-bench` holds the comparisons. Vector
//! versions (AVX2 found at run time on x86-64, NEON on aarch64) live in
//! [simd], the one module with `unsafe` code, and give the same values as
//! the portable code beside them.
#![deny(unsafe_code)]

pub mod gf16;
pub mod gf2m;
pub mod linear2;
pub mod rs;
#[allow(unsafe_code)]
pub mod simd;
pub mod ternary;
pub mod zq32;
pub mod zq62;
