//! Randomness beacon chaining for ML-KEM matrix seeds `rho`.
//!
//! Bootstrap options (both biasable to a limited degree; neither is a VDF):
//! 1. Commit-reveal with a withholding list (`slashed_withholders`). Up to `f` committers may withhold
//!    their reveal and the output still finalises with `n - f` reveals, so a coalition of `f` can
//!    choose among up to `2^f` outputs at the price of being slashed. Slashing deters; it does not
//!    prevent the bias.
//! 2. An iterated SHA3-256 delay over finalized chain randomness (`IteratedHashDelay`). Verification
//!    recomputes every step; it is a sequential delay, not a verifiable delay function.
//!
//! Steady-state chaining hashes `(slot, ek, dkPKE = ByteEncode12(ŝ))` of a released, `KeyValid`-checked
//! key. `ek` determines `ŝ` uniquely, and `z` is not hashed (it comes from shared randomness that
//! the generation fixes and `2f + 1` agreeing votes reproduce), so nothing chosen at release
//! changes the beacon. Which outcome's key is released is still decided by consensus.
use crate::release::{ReleaseError, validate_dk_against_ek};
use pqtr_core::{Hash, Slot, sha3_256};
use subtle::ConstantTimeEq;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BeaconValue(pub [u8; 32]);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BeaconError {
    InvalidRosterSize,
    InsufficientCommits { got: usize, need: usize },
    InsufficientReveals { got: usize, need: usize },
    InvalidDelay,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BootstrapOutcome {
    pub beacon: BeaconValue,
    pub valid_reveals: usize,
    /// Validators that posted a commitment in Phase 1 and either withheld
    /// their opening or supplied a mismatched `(seed, salt)` in Phase 2.
    pub slashed_withholders: Vec<usize>,
}

pub struct CommitRevealBootstrap;

impl CommitRevealBootstrap {
    pub fn commit(
        chain_id: u64,
        epoch: u64,
        validator: usize,
        seed: &[u8; 32],
        salt: &[u8; 32],
    ) -> Hash {
        let idx = (validator as u64).to_le_bytes();
        sha3_256(&[
            b"pqtr/mpc/v1/beacon-cr-commit",
            &chain_id.to_le_bytes(),
            &epoch.to_le_bytes(),
            &idx,
            seed,
            salt,
        ])
    }

    pub fn finalize(
        chain_id: u64,
        epoch: u64,
        n: usize,
        commits: &[Option<Hash>],
        reveals: &[Option<([u8; 32], [u8; 32])>],
    ) -> Result<BootstrapOutcome, BeaconError> {
        if n < 4 || commits.len() != n || reveals.len() != n {
            return Err(BeaconError::InvalidRosterSize);
        }
        let f = (n - 1) / 3;
        let quorum = n - f;
        let committed_count = commits.iter().filter(|c| c.is_some()).count();
        if committed_count < quorum {
            return Err(BeaconError::InsufficientCommits {
                got: committed_count,
                need: quorum,
            });
        }
        let mut slashed_withholders = Vec::new();
        let mut transcript = Vec::with_capacity(32 + n * 40);
        transcript.extend_from_slice(&chain_id.to_le_bytes());
        transcript.extend_from_slice(&epoch.to_le_bytes());
        let mut valid_reveals = 0usize;
        for i in 0..n {
            if let Some(expected_commit) = commits[i] {
                match reveals[i] {
                    Some((ref seed, ref salt)) => {
                        let actual = Self::commit(chain_id, epoch, i, seed, salt);
                        if bool::from(actual.ct_eq(&expected_commit)) {
                            valid_reveals += 1;
                            transcript.extend_from_slice(&(i as u64).to_le_bytes());
                            transcript.extend_from_slice(seed);
                        } else {
                            slashed_withholders.push(i);
                        }
                    }
                    None => slashed_withholders.push(i),
                }
            }
        }
        if valid_reveals < quorum {
            return Err(BeaconError::InsufficientReveals {
                got: valid_reveals,
                need: quorum,
            });
        }
        let beacon = BeaconValue(sha3_256(&[b"pqtr/mpc/v1/beacon-cr-out", &transcript]));
        Ok(BootstrapOutcome {
            beacon,
            valid_reveals,
            slashed_withholders,
        })
    }
}

/// Sequential iterated-hash delay for beacon bootstrap (verification recomputes all steps).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IteratedHashDelay {
    pub steps: u64,
    pub output: [u8; 32],
}

impl IteratedHashDelay {
    pub fn evaluate(chain_id: u64, epoch: u64, input_seed: &[u8; 32], steps: u64) -> Self {
        let cid = chain_id.to_le_bytes();
        let ep = epoch.to_le_bytes();
        let mut state = sha3_256(&[b"pqtr/mpc/v1/vdf-init", &cid, &ep, input_seed]);
        for step in 0..steps {
            state = sha3_256(&[b"pqtr/mpc/v1/vdf-step", &cid, &ep, &step.to_le_bytes(), &state]);
        }
        Self {
            steps,
            output: state,
        }
    }

    pub fn verify(
        &self,
        chain_id: u64,
        epoch: u64,
        input_seed: &[u8; 32],
        required_steps: u64,
    ) -> Result<BeaconValue, BeaconError> {
        if self.steps != required_steps {
            return Err(BeaconError::InvalidDelay);
        }
        let expected = Self::evaluate(chain_id, epoch, input_seed, required_steps);
        if !bool::from(expected.output.ct_eq(&self.output)) {
            return Err(BeaconError::InvalidDelay);
        }
        Ok(BeaconValue(sha3_256(&[
            b"pqtr/mpc/v1/beacon-vdf-out",
            &chain_id.to_le_bytes(),
            &epoch.to_le_bytes(),
            &self.output,
        ])))
    }
}

/// Derive the 32-byte FIPS 203 public matrix seed `rho` for a specific `Slot`
/// from a finalized predecessor `BeaconValue`.
pub fn derive_rho(beacon: BeaconValue, slot: Slot) -> [u8; 32] {
    let encoded_slot = slot.encode();
    sha3_256(&[b"pqtr/mpc/v1/slot-rho", &beacon.0, &encoded_slot])
}

/// Beacon value from a released key that passes `KeyValid`. It hashes `ek` and `ŝ` only: `z` is
/// not determined by `ek`, so it stays out of the beacon.
pub fn beacon_from_released_key(
    slot: Slot,
    ek: &[u8; 1184],
    dk: &[u8; 2400],
) -> Result<BeaconValue, ReleaseError> {
    validate_dk_against_ek(ek, dk)?;
    let encoded_slot = slot.encode();
    Ok(BeaconValue(sha3_256(&[
        b"pqtr/mpc/v1/dk-beacon",
        &encoded_slot,
        ek,
        &dk[..1152],
    ])))
}
