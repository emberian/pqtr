//! Regime B: Setup-free durable-puncture hash quorum signatures built on
//! `pqtr-sched` WOTS+C one-time signing leaves, puncturable GGM trees
//! (`Master`), and `pqtr_core::durable::Durable` (`Rule P`).
//!
//! Zero DKG and zero lattice assumptions: each seat publishes a single 56-byte
//! [`EpochRoot`] committing `slots` one-time WOTS+C signing positions plus one
//! handover position. Signing an agreed outcome punctures that slot's GGM
//! subtree and persists the punctured `Master` to `Durable` BEFORE the WOTS+C
//! signature leaves (`Rule P`). Rotating to the next epoch calls
//! [`EpochSeatSigner::close_epoch`], erasing the entire epoch GGM subtree for
//! closed-epoch forward security.

use crate::SignError;
use pqtr_core::{Hash, durable::Durable, keccak, take};
use pqtr_sched::{
    DoubleVote, Layout, Master, Position, Vote, VoteKind, VoteRecord, Voter, Winternitz,
};
use std::collections::BTreeSet;

/// Exact 56-byte per-seat epoch public key:
/// `chain_id (8) || epoch (8) || seat (4) || slots_and_w (4) || merkle_root (32)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EpochRoot {
    pub chain_id: u64,
    pub epoch: u64,
    pub seat: u32,
    pub slots: u32,
    pub w: Winternitz,
    pub root: Hash,
}

const W_MASK: u32 = 0x3 << 30;
const SLOTS_MASK: u32 = (1 << 30) - 1;

fn encode_w_bits(w: Winternitz) -> u32 {
    match w {
        Winternitz::W16 => 0 << 30,
        Winternitz::W32 => 1 << 30,
        Winternitz::W256 => 2 << 30,
    }
}

fn decode_w_bits(tag: u32) -> Option<Winternitz> {
    match (tag & W_MASK) >> 30 {
        0 => Some(Winternitz::W16),
        1 => Some(Winternitz::W32),
        2 => Some(Winternitz::W256),
        _ => None,
    }
}

impl EpochRoot {
    pub const WIRE_LEN: usize = 56;

    pub fn layout(&self) -> Layout {
        Layout {
            chain_id: self.chain_id,
            epoch: self.epoch,
            first: 0,
            heights: self.slots as u64,
            views: 1,
            w: self.w,
        }
    }

    pub fn vote_record(&self) -> VoteRecord {
        VoteRecord {
            member: self.seat,
            layout: self.layout(),
            root: self.root,
        }
    }

    pub fn encode(&self) -> Result<[u8; Self::WIRE_LEN], SignError> {
        if self.slots == 0 || self.slots > SLOTS_MASK {
            return Err(SignError::InvalidEncoding);
        }
        let mut out = [0u8; Self::WIRE_LEN];
        out[0..8].copy_from_slice(&self.chain_id.to_le_bytes());
        out[8..16].copy_from_slice(&self.epoch.to_le_bytes());
        out[16..20].copy_from_slice(&self.seat.to_le_bytes());
        let packed = (self.slots & SLOTS_MASK) | encode_w_bits(self.w);
        out[20..24].copy_from_slice(&packed.to_le_bytes());
        out[24..56].copy_from_slice(&self.root);
        Ok(out)
    }

    pub fn decode(mut bytes: &[u8]) -> Result<Self, SignError> {
        if bytes.len() != Self::WIRE_LEN {
            return Err(SignError::InvalidEncoding);
        }
        let chain_id = u64::from_le_bytes(take(&mut bytes).ok_or(SignError::InvalidEncoding)?);
        let epoch = u64::from_le_bytes(take(&mut bytes).ok_or(SignError::InvalidEncoding)?);
        let seat = u32::from_le_bytes(take(&mut bytes).ok_or(SignError::InvalidEncoding)?);
        let packed = u32::from_le_bytes(take(&mut bytes).ok_or(SignError::InvalidEncoding)?);
        let w = decode_w_bits(packed).ok_or(SignError::InvalidEncoding)?;
        let slots = packed & SLOTS_MASK;
        if slots == 0 {
            return Err(SignError::InvalidEncoding);
        }
        let root: Hash = take(&mut bytes).ok_or(SignError::InvalidEncoding)?;
        Ok(Self {
            chain_id,
            epoch,
            seat,
            slots,
            w,
            root,
        })
    }
}

/// Domain-separated digest of a decided external action at `(chain_id, epoch, slot)`.
pub fn outcome_digest(chain_id: u64, epoch: u64, slot: u64, payload: &[u8]) -> Hash {
    let len = (payload.len() as u64).to_le_bytes();
    keccak(&[
        b"pqtr/sign/v1/quorum-outcome",
        &chain_id.to_le_bytes(),
        &epoch.to_le_bytes(),
        &slot.to_le_bytes(),
        &len,
        payload,
    ])
}

/// One seat's WOTS+C one-time signature + Merkle opening for a decided slot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HashOutcomeShare {
    pub vote: Vote,
}

impl HashOutcomeShare {
    pub fn seat(&self) -> u32 {
        self.vote.member
    }

    pub fn slot(&self) -> u64 {
        self.vote.position.height
    }

    pub fn encode(&self) -> Result<Vec<u8>, SignError> {
        Ok(self.vote.encode()?)
    }

    pub fn decode(bytes: &[u8], w: Winternitz) -> Result<Self, SignError> {
        Ok(Self {
            vote: Vote::decode(bytes, w)?,
        })
    }

    pub fn verify(
        &self,
        root: &EpochRoot,
        chain_id: u64,
        epoch: u64,
        slot: u64,
        payload: &[u8],
    ) -> bool {
        if root.chain_id != chain_id || root.epoch != epoch {
            return false;
        }
        if self.vote.position
            != (Position {
                height: slot,
                view: 0,
                kind: VoteKind::Notarize,
            })
        {
            return false;
        }
        let want = outcome_digest(chain_id, epoch, slot, payload);
        root.vote_record().verify(&self.vote) == Ok(Some(want))
    }
}

/// Setup-free quorum signature aggregating at least `quorum` (`2f + 1`) valid
/// WOTS+C outcome shares under a roster of 56-byte [`EpochRoot`] commitments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HashQuorumSignature {
    pub chain_id: u64,
    pub epoch: u64,
    pub slot: u64,
    pub w: Winternitz,
    pub shares: Vec<HashOutcomeShare>,
}

impl HashQuorumSignature {
    pub fn collect(
        roots: &[EpochRoot],
        quorum: usize,
        slot: u64,
        payload: &[u8],
        candidates: &[HashOutcomeShare],
    ) -> Result<Self, SignError> {
        if roots.is_empty() || quorum == 0 || quorum > roots.len() {
            return Err(SignError::InvalidRoster);
        }
        let first = &roots[0];
        if roots.iter().enumerate().any(|(idx, r)| {
            r.seat as usize != idx
                || r.chain_id != first.chain_id
                || r.epoch != first.epoch
                || r.w != first.w
        }) {
            return Err(SignError::InvalidRoster);
        }
        let mut seen = BTreeSet::new();
        let mut valid = Vec::with_capacity(quorum);
        for sh in candidates {
            let seat = sh.seat() as usize;
            if seat >= roots.len() || seen.contains(&seat) {
                continue;
            }
            if sh.verify(&roots[seat], first.chain_id, first.epoch, slot, payload) {
                seen.insert(seat);
                valid.push(sh.clone());
                if valid.len() == quorum {
                    break;
                }
            }
        }
        if valid.len() < quorum {
            return Err(SignError::InsufficientShares {
                valid: valid.len(),
                need: quorum,
            });
        }
        Ok(Self {
            chain_id: first.chain_id,
            epoch: first.epoch,
            slot,
            w: first.w,
            shares: valid,
        })
    }

    pub fn verify(&self, roots: &[EpochRoot], quorum: usize, payload: &[u8]) -> bool {
        if roots.is_empty() || quorum == 0 || quorum > roots.len() || self.shares.len() < quorum {
            return false;
        }
        let mut seen = BTreeSet::new();
        for sh in &self.shares {
            let seat = sh.seat() as usize;
            if seat >= roots.len() || !seen.insert(seat) {
                return false;
            }
            let r = &roots[seat];
            if r.seat as usize != seat || r.w != self.w {
                return false;
            }
            if !sh.verify(r, self.chain_id, self.epoch, self.slot, payload) {
                return false;
            }
        }
        seen.len() >= quorum
    }

    pub fn encode(&self) -> Result<Vec<u8>, SignError> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.chain_id.to_le_bytes());
        out.extend_from_slice(&self.epoch.to_le_bytes());
        out.extend_from_slice(&self.slot.to_le_bytes());
        out.push(self.w.log_w() as u8);
        out.extend_from_slice(&(self.shares.len() as u32).to_le_bytes());
        for sh in &self.shares {
            let enc = sh.encode()?;
            out.extend_from_slice(&(enc.len() as u32).to_le_bytes());
            out.extend_from_slice(&enc);
        }
        Ok(out)
    }

    pub fn decode(mut bytes: &[u8]) -> Result<Self, SignError> {
        let chain_id = u64::from_le_bytes(take(&mut bytes).ok_or(SignError::InvalidEncoding)?);
        let epoch = u64::from_le_bytes(take(&mut bytes).ok_or(SignError::InvalidEncoding)?);
        let slot = u64::from_le_bytes(take(&mut bytes).ok_or(SignError::InvalidEncoding)?);
        let [lw] = take(&mut bytes).ok_or(SignError::InvalidEncoding)?;
        let w = match lw {
            4 => Winternitz::W16,
            5 => Winternitz::W32,
            8 => Winternitz::W256,
            _ => return Err(SignError::InvalidEncoding),
        };
        let count =
            u32::from_le_bytes(take(&mut bytes).ok_or(SignError::InvalidEncoding)?) as usize;
        let mut shares = Vec::with_capacity(count);
        for _ in 0..count {
            let len =
                u32::from_le_bytes(take(&mut bytes).ok_or(SignError::InvalidEncoding)?) as usize;
            let (chunk, rest) = bytes
                .split_at_checked(len)
                .ok_or(SignError::InvalidEncoding)?;
            bytes = rest;
            shares.push(HashOutcomeShare::decode(chunk, w)?);
        }
        if !bytes.is_empty() {
            return Err(SignError::InvalidEncoding);
        }
        Ok(Self {
            chain_id,
            epoch,
            slot,
            w,
            shares,
        })
    }
}

/// Self-proving double-sign evidence against one seat's 56-byte [`EpochRoot`]:
/// two valid WOTS+C signatures at the same slot on different digests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DoubleSignEvidence(pub HashOutcomeShare, pub HashOutcomeShare);

impl DoubleSignEvidence {
    pub fn verify(&self, root: &EpochRoot) -> Result<u32, SignError> {
        let dv = DoubleVote(self.0.vote.clone(), self.1.vote.clone());
        dv.verify(&root.vote_record())
            .map_err(|_| SignError::NotEquivocation)?;
        Ok(root.seat)
    }
}

/// One validator's setup-free durable-puncture epoch signer (`Rule P`).
pub struct EpochSeatSigner {
    root: EpochRoot,
    voter: Voter,
}

impl EpochSeatSigner {
    pub fn new(
        master: &Master,
        chain_id: u64,
        epoch: u64,
        seat: u32,
        slots: u32,
        w: Winternitz,
    ) -> Result<Self, SignError> {
        if slots == 0 || slots > SLOTS_MASK {
            return Err(SignError::InvalidEncoding);
        }
        let layout = Layout {
            chain_id,
            epoch,
            first: 0,
            heights: slots as u64,
            views: 1,
            w,
        };
        let voter = Voter::new(master, seat, layout)?;
        let rec = voter.record();
        let root = EpochRoot {
            chain_id,
            epoch,
            seat,
            slots,
            w,
            root: rec.root,
        };
        Ok(Self { root, voter })
    }

    pub fn from_public(root: EpochRoot, leaves: Vec<Hash>) -> Result<Self, SignError> {
        let voter = Voter::from_parts(root.vote_record(), leaves)?;
        Ok(Self { root, voter })
    }

    pub fn epoch_root(&self) -> EpochRoot {
        self.root
    }

    pub fn leaves(&self) -> &[Hash] {
        self.voter.leaves()
    }

    pub fn holds_slot(&self, master: &Master, slot: u64) -> bool {
        self.voter.holds(
            master,
            Position {
                height: slot,
                view: 0,
                kind: VoteKind::Notarize,
            },
        )
    }

    /// Sign a decided external `payload` at `slot` under `Rule P`: punctures
    /// the GGM slot subtree in `master` and persists `master` to `store` BEFORE
    /// the WOTS+C signature is returned.
    pub fn sign_decided(
        &self,
        master: &mut Master,
        slot: u64,
        payload: &[u8],
        store: &mut dyn Durable,
    ) -> Result<HashOutcomeShare, SignError> {
        let digest = outcome_digest(self.root.chain_id, self.root.epoch, slot, payload);
        let pos = Position {
            height: slot,
            view: 0,
            kind: VoteKind::Notarize,
        };
        let vote = self.voter.vote(master, pos, Some(&digest), store)?;
        // Also erase the rest of the slot lane so no auxiliary view leaf survives.
        self.voter.decide(master, slot, store)?;
        Ok(HashOutcomeShare { vote })
    }

    /// Sign the handover to `next_roster_digest`, puncturing and zeroizing the
    /// ENTIRE epoch GGM subtree in `master` and persisting to `store` before
    /// returning (closed-epoch forward security).
    pub fn close_epoch(
        &self,
        master: &mut Master,
        next_roster_digest: &Hash,
        store: &mut dyn Durable,
    ) -> Result<Vote, SignError> {
        Ok(self.voter.handover(master, next_roster_digest, store)?)
    }

    /// What a corrupt seat that illegally retained an unpunctured copy of
    /// `master` can forge at `slot`. Honest seats never call this.
    pub fn corrupt_forge(
        &self,
        unpunctured_master: &Master,
        slot: u64,
        payload: &[u8],
    ) -> Result<HashOutcomeShare, SignError> {
        let digest = outcome_digest(self.root.chain_id, self.root.epoch, slot, payload);
        let pos = Position {
            height: slot,
            view: 0,
            kind: VoteKind::Notarize,
        };
        let vote = self.voter.forge(unpunctured_master, pos, &digest)?;
        Ok(HashOutcomeShare { vote })
    }
}
