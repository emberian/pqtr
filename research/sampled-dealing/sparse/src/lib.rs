//! Sparse one-shot dealing: each batch of random sharings is dealt by a few hundred validators
//! who select themselves by a private hash-based lottery, speak once and erase. Every validator
//! receives. See `PART2.md` in this directory for the design, its costs and what is open.
#![forbid(unsafe_code)]
pub mod code;
pub mod dealing;
pub mod field;
pub mod lottery;
pub mod sim;
pub mod stats;

#[cfg(test)]
mod tests;
