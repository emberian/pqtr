//! A committee as separate processes: authenticated links over TCP
//! ([mesh]) and the consensus node of `pqtr-bft` driven by sockets and a
//! clock ([host]).
#![forbid(unsafe_code)]

pub mod cli;
pub mod committee;
pub mod frame;
pub mod handshake;
pub mod host;
pub mod mesh;
pub mod report;
pub mod rounds;
pub mod run;
pub mod shape;
pub mod store;
