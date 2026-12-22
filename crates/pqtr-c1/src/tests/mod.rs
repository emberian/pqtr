//! Regression tests for C1 v2 (`docs/c1/v2/tests.md`). Run filtered:
//! `cargo test --release -p pqtr-c1 c1v2_<name>`.

mod algebra;
mod audit_v2;
mod chain_rules;
mod conformance;
mod consensus_tests;
mod dealproof;
mod dkg;
mod durable;
mod liveness;
mod numeric;
mod protocol;
mod release_tests;
mod shapes;
mod support;
mod unique_w;
mod usable;
