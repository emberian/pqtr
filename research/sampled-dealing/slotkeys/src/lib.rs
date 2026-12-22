//! Dealer-sampled slot keys: one maker generates a stock ML-KEM-768 key,
//! shares its secret vector to a holder body, proves with hashes alone that
//! the shares rebuild the posted key's secret, and erases. See `REPORT.md`
//! one directory up.
#![forbid(unsafe_code)]
pub mod deal;
pub mod fq;
pub mod pair;
pub mod slot;
pub mod vole;
