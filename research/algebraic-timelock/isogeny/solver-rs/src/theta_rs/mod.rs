//! Vendored from https://github.com/ThetaIsogenies/two-isogenies (Theta-Rust, commit
//! 0ea5020effabde4bdc5e6f425ba5b94209f0e58b, MIT licence, see LICENSE-THETA-MIT), the code
//! accompanying Dartois, Maino, Pope, Robert, "An algorithmic approach to (2,2)-isogenies in the
//! theta model" (eprint 2023/1747).
//!
//! Local changes: struct fields of `Point`, `PointX`, `Curve` made public; the field
//! GF(p), p = 3*2^324 - 1, added in `fields.rs` (constants from upstream `gen_fp.sage`);
//! `product_isogeny_sqrt` and its two last-step helpers added at the end of `theta.rs`
//! (ported from the upstream SageMath classes).
pub mod eccore;
pub mod fields;
pub mod finitefield;
pub mod theta;
