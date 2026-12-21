//! Vote-carried threshold release wire format, post-quantum validator signatures
//! (WOTS+ over SHA3-256 under per-validator Keccak Merkle epoch trees), grief-repellent
//! slashable fraud & fork-equivocation evidence, and an end-to-end BFT round harness
//! interoperating with stock `libcrux-ml-kem` and `pqtr_core::body`.
use crate::{
    Params,
    active::AbortReport,
    beacon::{BeaconValue, beacon_from_released_key},
    field::F,
    pool::{KeyPool, PoolPublicEntry},
    release::{ReleaseError, ReleaseReport, Share, validate_dk_against_ek},
    sharing::{dot, interpolate, parties},
};
use libcrux_ml_kem::mlkem768 as kem;
use pqtr_core::{
    Hash, Slot, body,
    merkle::{self, Path, Tree},
    sha3_256, shake256, take,
};
use std::collections::{BTreeMap, BTreeSet};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const WOTS_CHAINS: usize = 67; // 64 message nibbles + 3 checksum nibbles (max checksum 960 < 16^3)
const WOTS_MAX_STEP: u8 = 15;

fn wots_nibbles(msg_digest: &Hash) -> [u8; WOTS_CHAINS] {
    let mut out = [0u8; WOTS_CHAINS];
    let mut csum: u16 = 0;
    for (i, &byte) in msg_digest.iter().enumerate() {
        let hi = byte >> 4;
        let lo = byte & 0x0f;
        out[2 * i] = hi;
        out[2 * i + 1] = lo;
        csum += (15 - hi as u16) + (15 - lo as u16);
    }
    out[64] = ((csum >> 8) & 0x0f) as u8;
    out[65] = ((csum >> 4) & 0x0f) as u8;
    out[66] = (csum & 0x0f) as u8;
    out
}

fn wots_chain(pub_seed: &Hash, chain_idx: u8, start_step: u8, steps: u8, mut cur: Hash) -> Hash {
    for s in start_step..(start_step + steps) {
        cur = sha3_256(&[
            b"pqtr/mpc/v1/wots-step",
            pub_seed,
            &[chain_idx, s],
            &cur,
        ]);
    }
    cur
}

fn wots_pk_leaf(pub_seed: &Hash, ots_index: u32, ends: &[Hash; WOTS_CHAINS]) -> Hash {
    let mut buf = Vec::with_capacity(32 + 4 + WOTS_CHAINS * 32);
    buf.extend_from_slice(b"pqtr/mpc/v1/wots-pk");
    buf.extend_from_slice(pub_seed);
    buf.extend_from_slice(&ots_index.to_le_bytes());
    for e in ends {
        buf.extend_from_slice(e);
    }
    merkle::leaf(&buf)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ValidatorPubKey {
    pub root: Hash,
    pub pub_seed: Hash,
    pub leaf_count: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochSignature {
    pub ots_index: u32,
    pub chains: Vec<Hash>,
    pub auth_path: Path,
}

impl EpochSignature {
    pub fn encode(&self) -> Vec<u8> {
        let depth = self.auth_path.siblings.len() as u32;
        let mut out = Vec::with_capacity(8 + WOTS_CHAINS * 32 + depth as usize * 32);
        out.extend_from_slice(&self.ots_index.to_le_bytes());
        out.extend_from_slice(&depth.to_le_bytes());
        for c in &self.chains {
            out.extend_from_slice(c);
        }
        for s in &self.auth_path.siblings {
            out.extend_from_slice(s);
        }
        out
    }

    pub fn decode(input: &mut &[u8]) -> Option<Self> {
        let ots_index = u32::from_le_bytes(take(input)?);
        let depth = u32::from_le_bytes(take(input)?) as usize;
        if depth > 32 {
            return None;
        }
        let mut chains = Vec::with_capacity(WOTS_CHAINS);
        for _ in 0..WOTS_CHAINS {
            chains.push(take::<32>(input)?);
        }
        let mut siblings = Vec::with_capacity(depth);
        for _ in 0..depth {
            siblings.push(take::<32>(input)?);
        }
        Some(Self {
            ots_index,
            chains,
            auth_path: Path {
                index: ots_index,
                siblings,
            },
        })
    }

    pub fn verify(&self, pk: &ValidatorPubKey, msg_digest: &Hash) -> bool {
        if self.chains.len() != WOTS_CHAINS
            || self.ots_index >= pk.leaf_count
            || self.auth_path.index != self.ots_index
        {
            return false;
        }
        let nibbles = wots_nibbles(msg_digest);
        let mut ends = [[0u8; 32]; WOTS_CHAINS];
        for j in 0..WOTS_CHAINS {
            let d = nibbles[j];
            ends[j] = wots_chain(&pk.pub_seed, j as u8, d, WOTS_MAX_STEP - d, self.chains[j]);
        }
        let leaf_h = wots_pk_leaf(&pk.pub_seed, self.ots_index, &ends);
        // `Path::verify` checks Merkle path structure; guard final root check in constant time too.
        self.auth_path.verify(&pk.root, pk.leaf_count, leaf_h)
    }
}

/// Post-quantum stateful epoch signer (WOTS+ leaves under a Keccak Merkle tree).
pub struct ValidatorSigner {
    validator_index: usize,
    master_seed: Zeroizing<[u8; 32]>,
    pub_seed: Hash,
    leaf_count: u32,
    next_leaf: u32,
    tree: Tree,
}

impl ValidatorSigner {
    pub fn from_seed(validator_index: usize, seed: [u8; 32], leaf_count: u32) -> Self {
        assert!(leaf_count > 0, "epoch key must support >= 1 signature");
        let master_seed = Zeroizing::new(seed);
        let pub_seed = sha3_256(&[
            b"pqtr/mpc/v1/wots-pub-seed",
            &(validator_index as u64).to_le_bytes(),
            &*master_seed,
        ]);
        let mut leaves = Vec::with_capacity(leaf_count as usize);
        for ots_idx in 0..leaf_count {
            let mut ends = [[0u8; 32]; WOTS_CHAINS];
            for (j, dst_end) in ends.iter_mut().enumerate() {
                let sk_j = Zeroizing::new(sha3_256(&[
                    b"pqtr/mpc/v1/wots-sk",
                    &*master_seed,
                    &ots_idx.to_le_bytes(),
                    &[j as u8],
                ]));
                *dst_end = wots_chain(&pub_seed, j as u8, 0, WOTS_MAX_STEP, *sk_j);
            }
            leaves.push(wots_pk_leaf(&pub_seed, ots_idx, &ends));
        }
        let tree = Tree::new(leaves).expect("leaf_count > 0");
        Self {
            validator_index,
            master_seed,
            pub_seed,
            leaf_count,
            next_leaf: 0,
            tree,
        }
    }

    pub fn validator_index(&self) -> usize {
        self.validator_index
    }

    pub fn public_key(&self) -> ValidatorPubKey {
        ValidatorPubKey {
            root: self.tree.root(),
            pub_seed: self.pub_seed,
            leaf_count: self.leaf_count,
        }
    }

    pub fn sign_digest(&mut self, msg_digest: &Hash) -> Option<EpochSignature> {
        if self.next_leaf >= self.leaf_count {
            return None;
        }
        let ots_index = self.next_leaf;
        self.next_leaf += 1;
        let nibbles = wots_nibbles(msg_digest);
        let mut chains = Vec::with_capacity(WOTS_CHAINS);
        for (j, &d) in nibbles.iter().enumerate() {
            let sk_j = Zeroizing::new(sha3_256(&[
                b"pqtr/mpc/v1/wots-sk",
                &*self.master_seed,
                &ots_index.to_le_bytes(),
                &[j as u8],
            ]));
            chains.push(wots_chain(&self.pub_seed, j as u8, 0, d, *sk_j));
        }
        let auth_path = self.tree.path(ots_index)?;
        Some(EpochSignature {
            ots_index,
            chains,
            auth_path,
        })
    }
}

#[derive(Clone, Debug)]
pub struct ValidatorRoster {
    keys: Vec<ValidatorPubKey>,
}

impl ValidatorRoster {
    pub fn new(keys: Vec<ValidatorPubKey>) -> Self {
        Self { keys }
    }

    pub fn generate_deterministic(n: usize, epoch_tag: &[u8], leaves_per_validator: u32) -> (Self, Vec<ValidatorSigner>) {
        let mut signers = Vec::with_capacity(n);
        let mut keys = Vec::with_capacity(n);
        for i in 0..n {
            let seed = sha3_256(&[
                b"pqtr/mpc/v1/roster-seed",
                epoch_tag,
                &(i as u64).to_le_bytes(),
            ]);
            let signer = ValidatorSigner::from_seed(i, seed, leaves_per_validator);
            keys.push(signer.public_key());
            signers.push(signer);
        }
        (Self { keys }, signers)
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    pub fn get(&self, validator: usize) -> Option<&ValidatorPubKey> {
        self.keys.get(validator)
    }
}

/// Single validator BFT precommit vote during consensus at `(decided_slot.round, consensus_round)`.
/// Carries **no decryption share**: in Tendermint/CometBFT an honest validator may legitimately
/// precommit different proposals across different `consensus_round`s of the same height before a
/// `>= n - f` (`2f + 1`) commit certificate forms.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitVote {
    pub validator: u32,
    pub consensus_round: u32,
    pub decided_slot: Slot,
    pub finalized_block_hash: Hash,
    pub signature: EpochSignature,
}

impl CommitVote {
    pub fn signing_digest(
        validator: u32,
        consensus_round: u32,
        decided_slot: Slot,
        finalized_block_hash: &Hash,
    ) -> Hash {
        let slot_bytes = decided_slot.encode();
        sha3_256(&[
            b"pqtr/mpc/v1/bft-precommit",
            &validator.to_le_bytes(),
            &consensus_round.to_le_bytes(),
            &slot_bytes,
            finalized_block_hash,
        ])
    }

    pub fn sign(
        signer: &mut ValidatorSigner,
        consensus_round: u32,
        decided_slot: Slot,
        finalized_block_hash: Hash,
    ) -> Option<Self> {
        let validator = signer.validator_index() as u32;
        let digest = Self::signing_digest(
            validator,
            consensus_round,
            decided_slot,
            &finalized_block_hash,
        );
        let signature = signer.sign_digest(&digest)?;
        Some(Self {
            validator,
            consensus_round,
            decided_slot,
            finalized_block_hash,
            signature,
        })
    }

    pub fn verify_signature(&self, roster: &ValidatorRoster) -> bool {
        let Some(pk) = roster.get(self.validator as usize) else {
            return false;
        };
        let digest = Self::signing_digest(
            self.validator,
            self.consensus_round,
            self.decided_slot,
            &self.finalized_block_hash,
        );
        self.signature.verify(pk, &digest)
    }
}

/// Slashable BFT consensus double-precommit proof: same validator signed two distinct proposals
/// in the **same** `(height, consensus_round)`. Honest Tendermint validators re-locking across
/// *different* `consensus_round`s (`round_a != round_b`) are never flagged!
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitEquivocationEvidence {
    pub vote_a: CommitVote,
    pub vote_b: CommitVote,
}

impl CommitEquivocationEvidence {
    pub fn verify(&self, roster: &ValidatorRoster) -> Option<usize> {
        if self.vote_a.validator != self.vote_b.validator
            || self.vote_a.consensus_round != self.vote_b.consensus_round
            || self.vote_a.decided_slot.chain_id != self.vote_b.decided_slot.chain_id
            || self.vote_a.decided_slot.epoch != self.vote_b.decided_slot.epoch
            || self.vote_a.decided_slot.round != self.vote_b.decided_slot.round
        {
            return None;
        }
        let same_target = self.vote_a.decided_slot.outcome == self.vote_b.decided_slot.outcome
            && bool::from(
                self.vote_a
                    .finalized_block_hash
                    .ct_eq(&self.vote_b.finalized_block_hash),
            );
        if same_target {
            return None;
        }
        if !self.vote_a.verify_signature(roster) || !self.vote_b.verify_signature(roster) {
            return None;
        }
        Some(self.vote_a.validator as usize)
    }
}

/// BFT finality certificate (`>= n - f` distinct `CommitVote`s in the same `consensus_round`)
/// required before any honest validator releases its share for `decided_slot` in the vote
/// extension of `carrier_height = decided_slot.round + 1`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitCertificate {
    pub consensus_round: u32,
    pub decided_slot: Slot,
    pub finalized_block_hash: Hash,
    pub commits: Vec<CommitVote>,
}

impl CommitCertificate {
    pub fn quorum_size(n: usize) -> usize {
        n - (n - 1) / 3
    }

    pub fn verify(&self, roster: &ValidatorRoster, n: usize) -> bool {
        if n < 4 || roster.len() != n || self.commits.len() < Self::quorum_size(n) {
            return false;
        }
        let mut seen = BTreeSet::new();
        for cv in &self.commits {
            if (cv.validator as usize) >= n
                || cv.consensus_round != self.consensus_round
                || cv.decided_slot != self.decided_slot
                || !bool::from(cv.finalized_block_hash.ct_eq(&self.finalized_block_hash))
                || !seen.insert(cv.validator)
                || !cv.verify_signature(roster)
            {
                return false;
            }
        }
        true
    }

    pub fn digest(&self) -> Hash {
        let slot_bytes = self.decided_slot.encode();
        sha3_256(&[
            b"pqtr/mpc/v1/commit-cert",
            &self.consensus_round.to_le_bytes(),
            &slot_bytes,
            &self.finalized_block_hash,
        ])
    }
}

/// Canonical certificate-bound vote-extension release message sent at
/// `carrier_height = slot.round + 1` (CometBFT `ExtendVote` of height `h + 1` after height `h`
/// has locally decided with a verified `CommitCertificate`), signed over
/// `(validator, carrier_height, slot, finalized_block_hash, cert_digest, share_payload)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedReleaseVote {
    pub validator: u32,
    pub carrier_height: u64,
    pub slot: Slot,
    pub finalized_block_hash: Hash,
    pub cert_digest: Hash,
    pub share_payload: Vec<u8>,
    pub signature: EpochSignature,
}

impl SignedReleaseVote {
    const WIRE_TAG: &'static [u8; 12] = b"pqtr/v2/rvot";

    pub fn signing_digest(
        validator: u32,
        carrier_height: u64,
        slot: Slot,
        finalized_block_hash: &Hash,
        cert_digest: &Hash,
        share_payload: &[u8],
    ) -> Hash {
        let slot_bytes = slot.encode();
        let len_le = (share_payload.len() as u32).to_le_bytes();
        sha3_256(&[
            b"pqtr/mpc/v2/release-vote",
            &validator.to_le_bytes(),
            &carrier_height.to_le_bytes(),
            &slot_bytes,
            finalized_block_hash,
            cert_digest,
            &len_le,
            share_payload,
        ])
    }

    /// Certificate-gated release: refuses to sign or emit any share unless `cert` is a valid
    /// `>= n - f` `CommitCertificate` for `cert.decided_slot`, and binds the release vote to
    /// `carrier_height = cert.decided_slot.round + 1` (next-height vote extension).
    pub fn sign_after_decision(
        signer: &mut ValidatorSigner,
        roster: &ValidatorRoster,
        n: usize,
        cert: &CommitCertificate,
        share: &Share,
    ) -> Option<Self> {
        assert_eq!(signer.validator_index(), share.index());
        if !cert.verify(roster, n) {
            return None;
        }
        let slot = cert.decided_slot;
        let carrier_height = slot.round.checked_add(1)?;
        let validator = signer.validator_index() as u32;
        let finalized_block_hash = cert.finalized_block_hash;
        let cert_digest = cert.digest();
        let payload = share.payload();
        let share_payload = payload.to_vec();
        let digest = Self::signing_digest(
            validator,
            carrier_height,
            slot,
            &finalized_block_hash,
            &cert_digest,
            &share_payload,
        );
        let signature = signer.sign_digest(&digest)?;
        Some(Self {
            validator,
            carrier_height,
            slot,
            finalized_block_hash,
            cert_digest,
            share_payload,
            signature,
        })
    }

    pub fn verify_signature(&self, roster: &ValidatorRoster) -> bool {
        let Some(pk) = roster.get(self.validator as usize) else {
            return false;
        };
        let digest = Self::signing_digest(
            self.validator,
            self.carrier_height,
            self.slot,
            &self.finalized_block_hash,
            &self.cert_digest,
            &self.share_payload,
        );
        self.signature.verify(pk, &digest)
    }

    pub fn parse_verified_share(
        &self,
        params: Params,
        roster: &ValidatorRoster,
        expected_slot: Slot,
        expected_block_hash: &Hash,
    ) -> Result<Share, VoteVerifyError> {
        if self.slot != expected_slot {
            return Err(VoteVerifyError::WrongSlot);
        }
        if Some(self.carrier_height) != expected_slot.round.checked_add(1) {
            return Err(VoteVerifyError::PrematureCarrierHeight);
        }
        if !bool::from(self.finalized_block_hash.ct_eq(expected_block_hash)) {
            return Err(VoteVerifyError::WrongBlockHash);
        }
        if !self.verify_signature(roster) {
            return Err(VoteVerifyError::BadSignature);
        }
        params
            .parse_share(self.validator as usize, &self.share_payload)
            .map_err(VoteVerifyError::MalformedShare)
    }

    pub fn encode(&self) -> Vec<u8> {
        let sig_bytes = self.signature.encode();
        let mut out = Vec::with_capacity(
            12 + 4 + 8 + Slot::LEN + 32 + 32 + 4 + self.share_payload.len() + sig_bytes.len(),
        );
        out.extend_from_slice(Self::WIRE_TAG);
        out.extend_from_slice(&self.validator.to_le_bytes());
        out.extend_from_slice(&self.carrier_height.to_le_bytes());
        out.extend_from_slice(&self.slot.encode());
        out.extend_from_slice(&self.finalized_block_hash);
        out.extend_from_slice(&self.cert_digest);
        out.extend_from_slice(&(self.share_payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.share_payload);
        out.extend_from_slice(&sig_bytes);
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let mut cursor = bytes.strip_prefix(Self::WIRE_TAG)?;
        let validator = u32::from_le_bytes(take(&mut cursor)?);
        let carrier_height = u64::from_le_bytes(take(&mut cursor)?);
        let slot_raw = take::<{ Slot::LEN }>(&mut cursor)?;
        let slot = Slot::decode(&slot_raw)?;
        let finalized_block_hash = take::<32>(&mut cursor)?;
        let cert_digest = take::<32>(&mut cursor)?;
        let payload_len = u32::from_le_bytes(take(&mut cursor)?) as usize;
        if cursor.len() < payload_len {
            return None;
        }
        let (payload_slice, rest) = cursor.split_at(payload_len);
        cursor = rest;
        let signature = EpochSignature::decode(&mut cursor)?;
        if !cursor.is_empty() {
            return None;
        }
        Some(Self {
            validator,
            carrier_height,
            slot,
            finalized_block_hash,
            cert_digest,
            share_payload: payload_slice.to_vec(),
            signature,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VoteVerifyError {
    WrongSlot,
    PrematureCarrierHeight,
    WrongBlockHash,
    BadSignature,
    MalformedShare(ReleaseError),
}

/// Self-verifying slashable proof that a single validator signed two conflicting post-decision
/// release votes at the same `carrier_height = h + 1` for height `h = slot.round`.
/// Because honest validators never attach shares to height-`h` precommits and only sign one
/// release vote at `carrier_height = h + 1` after verifying a `>= n - f` `CommitCertificate`,
/// honest Tendermint re-locking across consensus rounds never produces this evidence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForkEquivocationEvidence {
    pub vote_a: SignedReleaseVote,
    pub vote_b: SignedReleaseVote,
}

impl ForkEquivocationEvidence {
    pub fn verify(&self, roster: &ValidatorRoster) -> Option<usize> {
        if self.vote_a.validator != self.vote_b.validator {
            return None;
        }
        if self.vote_a.carrier_height != self.vote_b.carrier_height
            || self.vote_a.slot.chain_id != self.vote_b.slot.chain_id
            || self.vote_a.slot.epoch != self.vote_b.slot.epoch
            || self.vote_a.slot.round != self.vote_b.slot.round
            || Some(self.vote_a.carrier_height) != self.vote_a.slot.round.checked_add(1)
        {
            return None;
        }
        let identical_statement = self.vote_a.slot.outcome == self.vote_b.slot.outcome
            && bool::from(
                self.vote_a
                    .finalized_block_hash
                    .ct_eq(&self.vote_b.finalized_block_hash),
            )
            && self.vote_a.share_payload == self.vote_b.share_payload;
        if identical_statement {
            return None;
        }
        if !self.vote_a.verify_signature(roster) || !self.vote_b.verify_signature(roster) {
            return None;
        }
        Some(self.vote_a.validator as usize)
    }
}

/// Grief-repellent slashable fraud proof that `accused_vote` carried an invalid Shamir share
/// for an authenticated pool entry `(slot, ek, z_tag)` under `pool_root`.
///
/// Requires `witness_votes.len() >= max(D + 1, 2f)` distinct validly signed votes on the same
/// `(slot, finalized_block_hash)` that all lie on one degree-`<= D` sharing passing `KeyValid`
/// (and `ZTag::verify` when `z_tag` is present). Because two distinct degree-`D` polynomials
/// sharing all `w` secret slots agree at at most `D - w = f - 1` honest points, a coalition of
/// `f` Byzantine validators can sign at most `(f - 1) + f = 2f - 1 < 2f` votes on a fake
/// polynomial—making it mathematically impossible to frame an honest validator!
#[derive(Clone, Debug)]
pub struct InvalidShareEvidence {
    pub pool_entry: PoolPublicEntry,
    pub entry_path: Path,
    pub pool_count: u32,
    pub accused_vote: SignedReleaseVote,
    pub witness_votes: Vec<SignedReleaseVote>,
}

impl InvalidShareEvidence {
    pub fn verify(
        &self,
        params: Params,
        pool_root: &Hash,
        roster: &ValidatorRoster,
    ) -> Option<usize> {
        let min_witnesses = (params.d + 1).max(2 * params.f);
        if self.witness_votes.len() < min_witnesses {
            return None;
        }
        if !KeyPool::verify_inclusion(pool_root, self.pool_count, &self.pool_entry, &self.entry_path)
        {
            return None;
        }

        let slot = self.pool_entry.slot;
        let block_hash = self.accused_vote.finalized_block_hash;
        let Ok(accused_share) =
            self.accused_vote
                .parse_verified_share(params, roster, slot, &block_hash)
        else {
            // If `accused_vote` is validly signed on `(slot, block_hash)` with non-canonical field bytes,
            // that is ALREADY self-proving invalid share evidence!
            if self.accused_vote.slot == slot
                && self.accused_vote.verify_signature(roster)
                && params
                    .parse_share(
                        self.accused_vote.validator as usize,
                        &self.accused_vote.share_payload,
                    )
                    .is_err()
            {
                return Some(self.accused_vote.validator as usize);
            }
            return None;
        };

        let mut seen = BTreeSet::new();
        let mut witness_shares = Vec::with_capacity(self.witness_votes.len());
        for wv in &self.witness_votes {
            let sh = wv
                .parse_verified_share(params, roster, slot, &block_hash)
                .ok()?;
            if !seen.insert(sh.index()) {
                return None;
            }
            witness_shares.push(sh);
        }

        // All `witness_shares` must lie on ONE clean degree-`<= D` sharing (`bad_validators.is_empty()`),
        // and its reconstructed `dk` must pass `KeyValid` (+ `ZTag::verify` if present)!
        let rep = params
            .release_attributed(&self.pool_entry.ek, self.pool_entry.z_tag.as_ref(), &witness_shares)
            .ok()?;
        if !rep.bad_validators.is_empty() {
            return None;
        }
        if validate_dk_against_ek(&self.pool_entry.ek, &rep.dk).is_err() {
            return None;
        }

        // Interpolate the unique degree-`D` witness polynomial at `α_{accused}`!
        // If `z_tag` is None, check only the `s_blocks = params.outputs()` `dkPKE` rows
        // (which are unconditionally bound by `KeyValid`); with `z_tag`, check all rows!
        let check_rows = if self.pool_entry.z_tag.is_some() {
            params.outputs() + params.z_blocks()
        } else {
            params.outputs()
        };
        let all_xs = parties(params.n);
        let base_xs: Vec<F> = witness_shares[..params.d + 1]
            .iter()
            .map(|s| all_xs[s.index()])
            .collect();
        let eval_weights = interpolate(&base_xs, &[all_xs[accused_share.index()]]);

        let mut mismatch = false;
        for r in 0..check_rows {
            let ys: Vec<F> = witness_shares[..params.d + 1]
                .iter()
                .map(|s| s.fields()[r])
                .collect();
            let expected = dot(&eval_weights, &ys);
            if accused_share.fields()[r] != expected {
                mismatch = true;
                break;
            }
        }

        mismatch.then_some(accused_share.index())
    }
}

/// Sender ciphertext encapsulated to a `Slot`'s ML-KEM-768 `ek` using stock `libcrux-ml-kem`
/// and one-time AEAD body encryption (`pqtr_core::body`).
#[derive(Clone, Debug)]
pub struct SealedSlotTx {
    pub slot: Slot,
    pub kem_ciphertext: [u8; 1088],
    pub sealed_body: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SealTxError {
    InvalidPoolProof,
    InvalidPublicKey,
    AeadFailure,
}

impl SealedSlotTx {
    pub fn encapsulate_and_seal(
        pool_root: &Hash,
        pool_count: u32,
        entry: &PoolPublicEntry,
        entry_path: &Path,
        enc_randomness: [u8; 32],
        plaintext: &[u8],
    ) -> Result<Self, SealTxError> {
        if !KeyPool::verify_inclusion(pool_root, pool_count, entry, entry_path) {
            return Err(SealTxError::InvalidPoolProof);
        }
        let pk = kem::MlKem768PublicKey::from(entry.ek);
        if !kem::validate_public_key(&pk) {
            return Err(SealTxError::InvalidPublicKey);
        }
        let (ct, shared_secret) = kem::encapsulate(&pk, enc_randomness);
        let shared_secret = Zeroizing::new(shared_secret);
        let slot_bytes = entry.slot.encode();
        let mut aead_key = Zeroizing::new([0u8; 32]);
        shake256(
            &[b"pqtr/mpc/v1/slot-body-key", &slot_bytes, &*shared_secret],
            &mut *aead_key,
        );
        let sealed_body =
            body::seal(&aead_key, &slot_bytes, plaintext).map_err(|_| SealTxError::AeadFailure)?;
        let kem_ciphertext: [u8; 1088] = ct
            .as_ref()
            .try_into()
            .expect("ML-KEM-768 ciphertext is 1088 bytes");
        Ok(Self {
            slot: entry.slot,
            kem_ciphertext,
            sealed_body,
        })
    }

    pub fn decapsulate_and_open(&self, dk: &[u8; 2400]) -> Result<Vec<u8>, body::Error> {
        let sk = kem::MlKem768PrivateKey::from(*dk);
        let ct = kem::MlKem768Ciphertext::from(self.kem_ciphertext);
        if !kem::validate_private_key(&sk, &ct) {
            return Err(body::Error::Authentication);
        }
        let shared_secret = Zeroizing::new(kem::decapsulate(&sk, &ct));
        let slot_bytes = self.slot.encode();
        let mut aead_key = Zeroizing::new([0u8; 32]);
        shake256(
            &[b"pqtr/mpc/v1/slot-body-key", &slot_bytes, &*shared_secret],
            &mut *aead_key,
        );
        body::open(&aead_key, &slot_bytes, &self.sealed_body)
    }
}

/// Summary of finalizing one `(round, winning_outcome)` in `BftHarness`.
pub struct FinalizedRoundOutcome {
    pub winning_slot: Slot,
    pub finalized_block_hash: Hash,
    pub dk: Zeroizing<[u8; 2400]>,
    pub next_beacon: BeaconValue,
    pub bad_validators: Vec<usize>,
    pub fraud_proofs: Vec<InvalidShareEvidence>,
}

/// Summary of playing an `f + 1` validator fork equivocation scenario on a round.
pub struct ForkSimulationReport {
    pub round: u64,
    pub dk_branch_a: Option<Zeroizing<[u8; 2400]>>,
    pub dk_branch_b: Option<Zeroizing<[u8; 2400]>>,
    pub attributed_equivocators: Vec<usize>,
    pub equivocation_proofs: Vec<ForkEquivocationEvidence>,
}

/// End-to-end BFT consensus-release harness managing validator signing keys, ahead-of-time
/// `KeyPool`, signed vote-carried release, fraud/equivocation attribution, and beacon chaining.
pub struct BftHarness {
    pub chain_id: u64,
    pub epoch: u64,
    pub roster: ValidatorRoster,
    pub signers: Vec<ValidatorSigner>,
    pub pool: KeyPool,
    pub latest_beacon: BeaconValue,
}

impl BftHarness {
    pub fn new(
        chain_id: u64,
        epoch: u64,
        params: Params,
        initial_beacon: BeaconValue,
        rounds: &[u64],
        outcomes_per_round: u32,
        opts: & crate::active::GenOptions,
    ) -> Result<Self, AbortReport> {
        let mut slot_list = Vec::with_capacity(rounds.len() * outcomes_per_round as usize);
        for &round in rounds {
            for outcome in 0..outcomes_per_round {
                slot_list.push(Slot {
                    chain_id,
                    epoch,
                    round,
                    outcome,
                });
            }
        }
        let pool = KeyPool::generate(params, initial_beacon, &slot_list, opts)?;
        let epoch_tag = sha3_256(&[
            b"pqtr/mpc/v1/harness-epoch",
            &chain_id.to_le_bytes(),
            &epoch.to_le_bytes(),
        ]);
        let leaves_needed = (slot_list.len() as u32 * 8).max(32);
        let (roster, signers) =
            ValidatorRoster::generate_deterministic(params.n, &epoch_tag, leaves_needed);

        Ok(Self {
            chain_id,
            epoch,
            roster,
            signers,
            pool,
            latest_beacon: initial_beacon,
        })
    }

    pub fn seal_to_slot(
        &self,
        slot: Slot,
        enc_randomness: [u8; 32],
        plaintext: &[u8],
    ) -> Result<SealedSlotTx, SealTxError> {
        let (entry, path, count) = self
            .pool
            .inclusion_proof(slot)
            .ok_or(SealTxError::InvalidPoolProof)?;
        SealedSlotTx::encapsulate_and_seal(
            &self.pool.root(),
            count,
            &entry,
            &path,
            enc_randomness,
            plaintext,
        )
    }

    /// Finalize `(round, winning_outcome)` on `finalized_block_hash`:
    /// - erases sibling outcomes of `round` so they stay permanently sealed,
    /// - collects wire-encoded `SignedReleaseVote`s from `participating_validators`
    ///   (injecting optional `corrupt_share_senders` who shift their share by `+delta`),
    /// - decodes & verifies signatures, runs unique RS or Guruswami-Sudan list decoding,
    /// - produces & verifies `InvalidShareEvidence` for every corrupt share sender, and
    /// - updates `self.latest_beacon` from the released `dk`!
    pub fn finalize_outcome(
        &mut self,
        round: u64,
        winning_outcome: u32,
        finalized_block_hash: Hash,
        participating_validators: &[usize],
        corrupt_share_senders: &[(usize, F)],
    ) -> Result<FinalizedRoundOutcome, ReleaseError> {
        let winning_slot = Slot {
            chain_id: self.chain_id,
            epoch: self.epoch,
            round,
            outcome: winning_outcome,
        };
        let (pool_entry, entry_path, pool_count) = self
            .pool
            .inclusion_proof(winning_slot)
            .ok_or(ReleaseError::InvalidKey)?;
        let raw_shares = self
            .pool
            .finalize_slot(winning_slot)
            .ok_or(ReleaseError::Insufficient)?;

        let corrupt_map: BTreeMap<usize, F> = corrupt_share_senders.iter().copied().collect();
        let params = self.pool.params();

        // Step 1 (Height `h = round`): Assemble a `>= n - f` BFT `CommitCertificate` (no shares yet!).
        let quorum = CommitCertificate::quorum_size(params.n);
        if participating_validators.len() < quorum {
            return Err(ReleaseError::Insufficient);
        }
        let mut commits = Vec::with_capacity(participating_validators.len());
        for &v_idx in participating_validators {
            commits.push(
                CommitVote::sign(&mut self.signers[v_idx], 0, winning_slot, finalized_block_hash)
                    .expect("OTS budget sufficient"),
            );
        }
        let commit_cert = CommitCertificate {
            consensus_round: 0,
            decided_slot: winning_slot,
            finalized_block_hash,
            commits,
        };
        assert!(commit_cert.verify(&self.roster, params.n));

        // Step 2 (Height `h + 1 = round + 1` vote extension): Only AFTER verifying `commit_cert`
        // do validators emit wire-encoded `SignedReleaseVote`s!
        let mut wire_packets = Vec::with_capacity(participating_validators.len());
        for &v_idx in participating_validators {
            let mut sh = raw_shares[v_idx].clone();
            if let Some(&delta) = corrupt_map.get(&v_idx) {
                for x in sh.data.iter_mut() {
                    *x = *x + delta;
                }
            }
            let vote = SignedReleaseVote::sign_after_decision(
                &mut self.signers[v_idx],
                &self.roster,
                params.n,
                &commit_cert,
                &sh,
            )
            .expect("valid CommitCertificate unlocks h+1 release vote");
            wire_packets.push(vote.encode());
        }
        // Explicitly zeroize local unvoted shares slice by dropping `raw_shares`.
        drop(raw_shares);

        let mut verified_votes = Vec::with_capacity(wire_packets.len());
        let mut verified_shares = Vec::with_capacity(wire_packets.len());
        for pkt in &wire_packets {
            let decoded = SignedReleaseVote::decode(pkt).ok_or(ReleaseError::InvalidShare)?;
            let sh = decoded
                .parse_verified_share(params, &self.roster, winning_slot, &finalized_block_hash)
                .map_err(|_| ReleaseError::InvalidShare)?;
            verified_votes.push(decoded);
            verified_shares.push(sh);
        }

        // `release_attributed` tries unique multi-block Reed-Solomon decoding first and
        // automatically falls through to Guruswami-Sudan list decoding when `ZTag` is present!
        let ReleaseReport { dk, bad_validators } =
            params.release_attributed(&pool_entry.ek, pool_entry.z_tag.as_ref(), &verified_shares)?;

        // Construct and self-verify grief-repellent `InvalidShareEvidence` for every bad validator
        // whenever `>= max(d + 1, 2f)` clean witnesses participated!
        let clean_witnesses: Vec<SignedReleaseVote> = verified_votes
            .iter()
            .filter(|v| !bad_validators.contains(&(v.validator as usize)))
            .cloned()
            .collect();
        let min_witnesses = (params.d + 1).max(2 * params.f);
        let mut fraud_proofs = Vec::new();
        if clean_witnesses.len() >= min_witnesses {
            for &bad_idx in &bad_validators {
                if let Some(accused_vote) = verified_votes
                    .iter()
                    .find(|v| v.validator as usize == bad_idx)
                    .cloned()
                {
                    let evidence = InvalidShareEvidence {
                        pool_entry: pool_entry.clone(),
                        entry_path: entry_path.clone(),
                        pool_count,
                        accused_vote,
                        witness_votes: clean_witnesses.clone(),
                    };
                    assert_eq!(
                        evidence.verify(params, &self.pool.root(), &self.roster),
                        Some(bad_idx)
                    );
                    fraud_proofs.push(evidence);
                }
            }
        }

        let next_beacon = beacon_from_released_key(winning_slot, &pool_entry.ek, &dk)?;
        self.latest_beacon = next_beacon;

        Ok(FinalizedRoundOutcome {
            winning_slot,
            finalized_block_hash,
            dk,
            next_beacon,
            bad_validators,
            fraud_proofs,
        })
    }

    /// Play a fork on `round` where honest validators split across Branch A (`outcome_a`, `block_a`)
    /// and Branch B (`outcome_b`, `block_b`), while `equivocators` (e.g. `f + 1` validators) sign
    /// release votes on BOTH branches.
    ///
    /// Extracts and verifies `ForkEquivocationEvidence` for every equivocating validator, and
    /// reconstructs whichever branch(es) reached `>= threshold()` votes.
    #[allow(clippy::too_many_arguments)]
    pub fn simulate_equivocating_fork(
        &mut self,
        round: u64,
        outcome_a: u32,
        block_a: Hash,
        honest_branch_a: &[usize],
        outcome_b: u32,
        block_b: Hash,
        honest_branch_b: &[usize],
        equivocators: &[usize],
    ) -> Result<ForkSimulationReport, ReleaseError> {
        let slot_a = Slot {
            chain_id: self.chain_id,
            epoch: self.epoch,
            round,
            outcome: outcome_a,
        };
        let slot_b = Slot {
            chain_id: self.chain_id,
            epoch: self.epoch,
            round,
            outcome: outcome_b,
        };
        let entry_a = self.pool.public_entry(slot_a).ok_or(ReleaseError::InvalidKey)?;
        let entry_b = self.pool.public_entry(slot_b).ok_or(ReleaseError::InvalidKey)?;

        let params = self.pool.params();

        // Form conflicting `>= n - f` CommitCertificates on Branch A and Branch B via the `f + 1`
        // equivocators double-signing consensus round 0 at height `round`!
        let mut commits_a = Vec::new();
        for &v in honest_branch_a.iter().chain(equivocators.iter()) {
            commits_a.push(
                CommitVote::sign(&mut self.signers[v], 0, slot_a, block_a).expect("OTS budget"),
            );
        }
        let cert_a = CommitCertificate {
            consensus_round: 0,
            decided_slot: slot_a,
            finalized_block_hash: block_a,
            commits: commits_a,
        };

        let mut commits_b = Vec::new();
        for &v in honest_branch_b.iter().chain(equivocators.iter()) {
            commits_b.push(
                CommitVote::sign(&mut self.signers[v], 0, slot_b, block_b).expect("OTS budget"),
            );
        }
        let cert_b = CommitCertificate {
            consensus_round: 0,
            decided_slot: slot_b,
            finalized_block_hash: block_b,
            commits: commits_b,
        };

        let mut votes_a = Vec::new();
        let mut votes_b = Vec::new();

        for &v in honest_branch_a.iter().chain(equivocators.iter()) {
            let sh = self
                .pool
                .validator_share(slot_a, v)
                .ok_or(ReleaseError::Insufficient)?;
            let vote = SignedReleaseVote::sign_after_decision(
                &mut self.signers[v],
                &self.roster,
                params.n,
                &cert_a,
                &sh,
            )
            .expect("Branch A CommitCertificate valid");
            votes_a.push(vote);
        }
        for &v in honest_branch_b.iter().chain(equivocators.iter()) {
            let sh = self
                .pool
                .validator_share(slot_b, v)
                .ok_or(ReleaseError::Insufficient)?;
            let vote = SignedReleaseVote::sign_after_decision(
                &mut self.signers[v],
                &self.roster,
                params.n,
                &cert_b,
                &sh,
            )
            .expect("Branch B CommitCertificate valid");
            votes_b.push(vote);
        }

        // Detect all cross-branch equivocators from observed signed votes alone!
        let mut by_validator_a: BTreeMap<u32, SignedReleaseVote> = BTreeMap::new();
        for va in &votes_a {
            if va.verify_signature(&self.roster) {
                by_validator_a.insert(va.validator, va.clone());
            }
        }
        let mut attributed_equivocators = Vec::new();
        let mut equivocation_proofs = Vec::new();
        for vb in &votes_b {
            if let Some(va) = by_validator_a.get(&vb.validator) {
                let proof = ForkEquivocationEvidence {
                    vote_a: va.clone(),
                    vote_b: vb.clone(),
                };
                if let Some(culprit) = proof.verify(&self.roster) {
                    attributed_equivocators.push(culprit);
                    equivocation_proofs.push(proof);
                }
            }
        }
        attributed_equivocators.sort_unstable();
        attributed_equivocators.dedup();

        let shares_a: Vec<Share> = votes_a
            .iter()
            .filter_map(|v| {
                v.parse_verified_share(params, &self.roster, slot_a, &block_a)
                    .ok()
            })
            .collect();
        let shares_b: Vec<Share> = votes_b
            .iter()
            .filter_map(|v| {
                v.parse_verified_share(params, &self.roster, slot_b, &block_b)
                    .ok()
            })
            .collect();

        let dk_branch_a = if shares_a.len() >= params.threshold() {
            Some(
                params
                    .release_attributed(&entry_a.ek, entry_a.z_tag.as_ref(), &shares_a)?
                    .dk,
            )
        } else {
            None
        };
        let dk_branch_b = if shares_b.len() >= params.threshold() {
            Some(
                params
                    .release_attributed(&entry_b.ek, entry_b.z_tag.as_ref(), &shares_b)?
                    .dk,
            )
        } else {
            None
        };

        Ok(ForkSimulationReport {
            round,
            dk_branch_a,
            dk_branch_b,
            attributed_equivocators,
            equivocation_proofs,
        })
    }
}
