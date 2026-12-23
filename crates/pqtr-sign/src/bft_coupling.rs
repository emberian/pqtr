//! Live coupling of `pqtr-sign` to `pqtr-bft`'s Tendermint consensus engine:
//! contrasts the safe post-decision signing rule (`App::ratify`) against the
//! vulnerable vote-attached precommit signing rule (`App::precommit`).

use crate::lattice::{PartialSignature, PoolPublic, SeatSigner};
#[cfg(test)]
use pqtr_bft::msg::Block;
use pqtr_bft::{chain::Chain, msg::Extension, node::App};
use pqtr_core::durable::{MemStore, Name, Record};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct SeatRecordKey(pub u16);

impl Name for SeatRecordKey {
    fn name(&self) -> String {
        format!("seat-{:05}", self.0)
    }

    fn parse(name: &str) -> Option<Self> {
        let rest = name.strip_prefix("seat-")?;
        if rest.len() != 5 || !rest.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        rest.parse().ok().map(SeatRecordKey)
    }
}

/// Thread-safe log of `(voucher_payload, partial_signature)` pairs emitted by a node.
pub type EmittedLog = Arc<Mutex<Vec<(Vec<u8>, PartialSignature)>>>;

/// Canonical external voucher bytes realized by a decided BFT block.
pub fn voucher_payload_for_block(height: u64, block_items: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::from(&b"pqtr/sign/v1/voucher"[..]);
    out.extend_from_slice(&height.to_le_bytes());
    out.push(b':');
    for item in block_items {
        out.extend_from_slice(&(item.len() as u32).to_le_bytes());
        out.extend_from_slice(item);
    }
    out
}

/// Safe BFT signing application (`Decision Rule`): emits partial signatures
/// ONLY in `App::ratify` after the validator has locally decided the height,
/// persisting pool consumption via `Durable` before sending.
pub struct DecisionSigningApp {
    pub signer: SeatSigner,
    pub store: MemStore<SeatRecordKey>,
    pub proposed_items: Vec<Vec<u8>>,
    pub pools_by_height: BTreeMap<u64, PoolPublic>,
    pub emitted: EmittedLog,
}

impl App for DecisionSigningApp {
    fn items(&mut self, _chain: &Chain) -> Vec<Vec<u8>> {
        self.proposed_items.clone()
    }

    fn ratify(&mut self, chain: &Chain) -> Option<Extension> {
        let h = chain.height();
        let decided = chain.at(h)?;
        let pool_pub = self.pools_by_height.get(&h)?;
        let payload = voucher_payload_for_block(h, decided.block.items());
        let key = SeatRecordKey(self.signer.seat());
        let mut store_handle = self.store.clone();
        let mut rec = Record::new(&mut store_handle, key);
        let partial = self
            .signer
            .sign_decided(pool_pub, &payload, &mut rec)
            .ok()?;
        let data = partial.encode().ok()?;
        self.emitted
            .lock()
            .expect("mutex unpoisoned")
            .push((payload, partial));
        Some(Extension { root: None, data })
    }
}

/// Vulnerable vote-attached BFT application (`Natural Precommit Rule`): attaches
/// a partial signature for the block's un-rounded external outcome `(h, a)`
/// directly to every non-nil Tendermint precommit. Used in tests to reproduce
/// the 6-round forgery of an undecided external outcome.
#[cfg(test)]
pub(crate) struct UnsafePrecommitSigningApp {
    pub signer: SeatSigner,
    pub proposed_items: Vec<Vec<u8>>,
    pub pools_by_outcome: BTreeMap<Vec<u8>, PoolPublic>,
    pub emitted: EmittedLog,
}

#[cfg(test)]
impl App for UnsafePrecommitSigningApp {
    fn items(&mut self, _chain: &Chain) -> Vec<Vec<u8>> {
        self.proposed_items.clone()
    }

    fn precommit(&mut self, _chain: &Chain, _round: u32, block: Option<&Block>) -> Extension {
        let Some(b) = block else {
            return Extension::default();
        };
        let payload = voucher_payload_for_block(b.header().height, b.items());
        let Some(pool_pub) = self.pools_by_outcome.get(&payload) else {
            return Extension::default();
        };
        let Ok(partial) = self
            .signer
            .sign_unprotected_for_fork_test(pool_pub, &payload)
        else {
            return Extension::default();
        };
        let Ok(data) = partial.encode() else {
            return Extension::default();
        };
        self.emitted
            .lock()
            .expect("mutex unpoisoned")
            .push((payload, partial));
        Extension { root: None, data }
    }
}
