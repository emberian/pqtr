//! Actively secure, dealer-free threshold ML-KEM-768 key generation, packed pool batching,
//! beacon chaining, cross-committee resharing, and signed BFT vote-carried release.
#![forbid(unsafe_code)]

pub mod active;
pub mod beacon;
pub mod bft;
pub mod ext;
pub mod field;
pub mod pool;
pub mod release;
pub mod ring;
pub mod sharing;
pub mod traffic;

pub use active::{
    AbortReason, AbortReport, BatchGenerated, ByzantineFault, CheckConfig, GenOptions,
    GeneratedKey, ResilientBatchGenerated,
};
pub use beacon::{BeaconError, BeaconValue, BootstrapOutcome, CommitRevealBootstrap, VdfProof};
pub use bft::{
    BftHarness, CommitCertificate, CommitEquivocationEvidence, CommitVote, EpochSignature,
    FinalizedRoundOutcome, ForkEquivocationEvidence, ForkSimulationReport, InvalidShareEvidence,
    SealedSlotTx, SignedReleaseVote, ValidatorPubKey, ValidatorRoster, ValidatorSigner,
    VoteVerifyError,
};
pub use pool::{KeyPool, PoolPublicEntry, ReshareError, ReshareFault, ReshareReport};
pub use release::{ReleaseError, ReleaseReport, Share};
pub use ring::ZTag;
pub use traffic::{Counts, Traffic, Transcript};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    pub(crate) n: usize,
    pub(crate) w: usize,
    pub(crate) f: usize,
    pub(crate) d: usize,
}

pub struct Generated {
    pub ek: [u8; 1184],
    pub shares: Vec<Share>,
    pub traffic: Traffic,
}

impl Params {
    /// Construct privacy-first Shamir / packed-Shamir parameters with
    /// `f = floor((n - 1) / 3) >= 1` (`n >= 4`), `d = f + w - 1`, and `2 * d < n`.
    pub fn new(n: usize, w: usize) -> Option<Self> {
        if !(4..=3328).contains(&n) || w == 0 || w > 3329 - n {
            return None;
        }
        let f = (n - 1) / 3;
        let d = f + w - 1;
        (2 * d < n).then_some(Self { n, w, f, d })
    }

    pub fn n(self) -> usize {
        self.n
    }

    pub fn w(self) -> usize {
        self.w
    }

    pub fn f(self) -> usize {
        self.f
    }

    pub fn degree(self) -> usize {
        self.d
    }

    pub fn threshold(self) -> usize {
        self.d + 1
    }

    pub fn silent_bound(self) -> usize {
        self.n - 2 * self.d - 1
    }

    pub(crate) fn inputs(self) -> usize {
        1536usize.div_ceil(self.w)
    }

    pub(crate) fn outputs(self) -> usize {
        768usize.div_ceil(self.w)
    }

    pub(crate) fn z_blocks(self) -> usize {
        32usize.div_ceil(self.w)
    }

    pub fn release_bytes(self) -> usize {
        ((self.outputs() + self.z_blocks()) * 12).div_ceil(8)
    }

    /// Actively secure single-key generation with default `CheckConfig::ALL`.
    /// For multi-key slot pools (where packed mode amortizes via inter-key SIMD + transpose),
    /// use [`Params::generate_batch_active`] or [`KeyPool::generate`].
    pub fn generate(self, rho: [u8; 32]) -> Generated {
        let mut batch = self
            .generate_batch_active(&[rho], &GenOptions::default())
            .expect("honest active generation must succeed");
        let gk = batch.keys.pop().expect("1 key requested");
        Generated {
            ek: gk.ek,
            shares: gk.shares,
            traffic: batch.traffic,
        }
    }
}

#[cfg(test)]
mod tests;
