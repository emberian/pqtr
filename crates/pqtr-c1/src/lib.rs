//! Post-Quantum Threshold Identity-Based Release (`C1`) over `R_q = Z_q[X]/(X^256 + 1)`.
//!
//! Implements the registration-free threshold IBE construction of Boudgoust-del Pino-Lapiha-Prest
//! (PKC 2026 / ePrint 2026/021) adapted to pre-dealt Shamir-shared perturbations (`Prep`),
//! zero-extra-round `Prevote` hash commitments (`C1-Commit`), one-message releaser-oblivious
//! post-finality release (`Rel`), zero-leakage algebraic parity filtering (`VerParity`),
//! joint punctured Berlekamp-Welch Reed-Solomon combination (`Comb`), FO/BCHK+-consistent
//! encryption and decryption, and `C1-Fork2` 2-way fork resilience.
#![forbid(unsafe_code)]
#![allow(clippy::needless_range_loop)]

pub mod bft;
pub mod dkg;
pub mod field;
pub mod gauss;
pub mod ibe;
pub mod pack;
pub mod params;
pub mod ring;
pub mod shamir;
pub mod v3s;

pub use bft::{
    BftCluster, C1PreMode, FinalityCert, ForkedSlotTranscript, PrevoteCommitMsg, PrevoteQc,
    ValidatorNode, attack1_rushing_syndrome_poison_plain, attack3_k_fork_recover_master_trapdoor,
    corrupt_release_kernel_preserving, corrupt_release_non_kernel,
    extract_identity_key_from_trapdoor, simulate_equivocating_fork_on_slot,
};
pub use dkg::{
    DealerFault, DkgConfig, DkgOutput, MasterPubKey, PerturbationMode, PerturbationShareData,
    PerturbationSlotState, PrepOutput, ValidatorSecretKey, VerificationShare, run_dkg_fast_honest,
    run_dkg_v3s, run_prep_fast_honest, run_prep_v3s,
};
pub use ibe::{
    C1Error, Ciphertext, IdentityKey, PreShare, RelShare, combine_pre_shares,
    combine_release_shares, decompose_syndrome_target, decrypt, decrypt_with_options, encrypt,
    key_valid, pre_share, release_share, verify_parity,
};
pub use params::{C1Params, RING_DEG};
pub use ring::RingCtx;

#[cfg(test)]
mod tests;
