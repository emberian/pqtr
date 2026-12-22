//! Shared by the tske_* tests: a roster, a setup and a generated pool.
#![allow(dead_code)]
use pqtr_core::{Slot, keccak};
use pqtr_tske::params::{Seat, Setup};
use pqtr_tske::sig::SigningKey;
use pqtr_tske::sim::{Outcome, Silent, roster, run_dkg};
use pqtr_tske::validator::Validator;
use std::sync::Arc;

pub const CHAIN: u64 = 9;
pub const EPOCH: u64 = 1;

pub fn slots(count: u64) -> Vec<Slot> {
    (0..count)
        .map(|i| Slot {
            chain_id: CHAIN,
            epoch: EPOCH,
            round: 1 + i,
            outcome: 0,
        })
        .collect()
}

/// Every seat deals; `masks` projection passes.
pub fn setup(
    tag: &str,
    n: usize,
    slot_count: u64,
    masks: usize,
) -> (Arc<Setup>, Vec<Arc<SigningKey>>) {
    let (vks, keys) = roster(tag.as_bytes(), n);
    let dealers: Vec<Seat> = (0..n as Seat).collect();
    let privacy = 2 * ((n - 1) / 3);
    let setup = Setup::with_masks(
        CHAIN,
        EPOCH,
        0,
        vks,
        dealers,
        slots(slot_count),
        privacy,
        masks,
    )
    .unwrap_or_else(|e| panic!("setup: {e:?}"));
    (Arc::new(setup), keys)
}

/// An honest generation by all seats.
pub fn pool(tag: &str, n: usize, slot_count: u64) -> (Arc<Setup>, Vec<Arc<SigningKey>>, Outcome) {
    let (setup, keys) = setup(tag, n, slot_count, 2);
    let honest: Vec<Validator> = (0..n as Seat)
        .map(|seat| {
            let seed = keccak(&[
                b"conformance-validator",
                tag.as_bytes(),
                &seat.to_le_bytes(),
            ]);
            Validator::new(setup.clone(), seat, keys[seat as usize].clone(), seed)
        })
        .collect();
    let beacons = (
        keccak(&[b"beacon1", tag.as_bytes()]),
        keccak(&[b"beacon-signs", tag.as_bytes()]),
        keccak(&[b"beacon2", tag.as_bytes()]),
    );
    let out = match run_dkg(&setup, honest, &mut Silent, beacons) {
        Ok(out) => out,
        Err(e) => panic!("generation abandoned: {:?}", e.stall),
    };
    (setup, keys, out)
}
