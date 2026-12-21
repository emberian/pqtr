//! Unbiasable randomness beacon chaining for ML-KEM matrix seeds `rho`.
//!
//! Bootstrap options:
//! 1. Commit-reveal with an explicit withholding-attribution list (`slashed_withholders`).
//! 2. Sequential iterated SHA3-256 delay proof (`VdfProof`) over finalized chain randomness.
//!
//! Steady-state chaining:
//! Each finalized slot's released decapsulation key `dk` is validated via `KeyValid`
//! (`s, e in [-2, 2]^768` against `ek`) and mapped to a `BeaconValue` by hashing
//! `(slot, ek, dkPKE = ByteEncode12(ŝ))`. Hashing `dkPKE` (rather than the unbound
//! implicit-rejection bytes `z`) binds the beacon uniquely to `ek` (second-witness
//! probability 5^1536 / 3329^768 < 2^-5423), preventing post-keygen `z`-grinding bias.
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
    InvalidVdfProof,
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

/// Sequential iterated-hash delay proof for zero-withholding beacon bootstrap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VdfProof {
    pub steps: u64,
    pub output: [u8; 32],
}

impl VdfProof {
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
            return Err(BeaconError::InvalidVdfProof);
        }
        let expected = Self::evaluate(chain_id, epoch, input_seed, required_steps);
        if !bool::from(expected.output.ct_eq(&self.output)) {
            return Err(BeaconError::InvalidVdfProof);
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

/// Expose a reconstructed and `KeyValid`-checked decapsulation key as a fresh
/// unbiasable `BeaconValue`.
///
/// Crucially hashes `(slot, ek, dk[..1152])` (`dkPKE = ByteEncode12(ŝ)`), NOT `dk[2368..2400]` (`z`),
/// because `ek = (t̂, rho)` uniquely determines `(s, e) in [-2, 2]^1536` and hence `ŝ`,
/// whereas `z` is unconstrained by `ek` unless an auxiliary `ZTag` is verified.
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
