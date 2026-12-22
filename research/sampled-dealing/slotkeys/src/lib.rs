//! Dealer-sampled slot keys: one maker generates a stock ML-KEM-768 key,
//! shares its secret vector to a holder body, proves with hashes alone that
//! the shares rebuild the posted key's secret, and erases. See `REPORT.md`
//! one directory up.
//!
//! **This crate describes the earlier `z`.** A rebuilt decapsulation key takes
//! ML-KEM's implicit-rejection value as `z = SHAKE256("pqtr/mpc/v2/z", ek, s-hat)`
//! (`slot::derive_z`), which is how `pqtr-mpc` derived it before it took `z` from
//! shared randomness (`pqtr_mpc::release::z_from_shared`, 34 shared elements of
//! GF(3329) per key). A maker here deals the secret vector and nothing else, so
//! there is no shared randomness to take `z` from. Moving to the current scheme
//! means dealing those 34 elements under the same proof as the secret, which
//! changes the dealing and every size in `REPORT.md`; it has not been done.
#![forbid(unsafe_code)]
pub mod deal;
pub mod fq;
pub mod pair;
pub mod slot;
pub mod vole;
