//! Evidence that a seat broke a release rule. Consensus evidence (two votes
//! of one round, two RATIFYs of one height, forks) is `pqtr_bft::evidence`;
//! what is here concerns slot-key shares and is judged against pools.
//!
//! The rules an honest validator keeps (`app`):
//! - a share of slot (h, o) leaves bare only in the validator's RATIFY of a
//!   height h' ≥ h, so after it has decided h, and only if the block of h on
//!   the chain that RATIFY states realises the slot;
//! - the share it seals into a precommit (`roundkey`) is of a slot the block
//!   voted for realises;
//! - a share it hands out is the one it committed to at generation.
//!
//! Each piece is checked with public data alone: the instance's [Config],
//! the pools, and what the piece carries. None of them names an honest
//! seat, as long as no more than F of the roster's power is faulty (the
//! condition under which a quorum certificate states the decided chain).
use crate::app::{instance, realises};
use crate::params::Seat;
use crate::pool::PoolPublic;
use crate::release::{ReleaseError, VoteShare, decode_vote_shares, verify_share};
use crate::roundkey::{Binding, Layer, open_inner};
use pqtr_bft::chain::Config;
use pqtr_bft::machine::{Kind, Value};
use pqtr_bft::msg::{Block, Certificate, InChain, Ratify, Vote};
use pqtr_core::{Hash, Slot};
use std::sync::Arc;

#[derive(Clone, Debug)]
pub enum Evidence {
    /// A precommit whose layer holds a share of a slot that the block it
    /// votes for does not realise. The sealing key opens the layer for
    /// anyone.
    WrongLayer {
        vote: Vote,
        block: Arc<Block>,
        key: [u8; 32],
    },
    /// A precommit whose layer holds, as its share `share`, a share that is
    /// not the one its seat committed at generation. The sealing key opens
    /// the layer for anyone.
    BadLayer {
        vote: Vote,
        block: Arc<Block>,
        key: [u8; 32],
        share: usize,
    },
    /// A RATIFY that carries a share and states another chain than a quorum
    /// certificate of its height: whatever block it names, it was not
    /// decided.
    OtherChain { ratify: Ratify, cert: Certificate },
    /// A RATIFY that carries share `share` of a slot that the block of the
    /// slot's height on the RATIFY's own chain does not realise. `at` shows
    /// that block in the chain the RATIFY states.
    NotRealised {
        ratify: Ratify,
        share: usize,
        block: Arc<Block>,
        at: InChain,
    },
    /// A RATIFY of a height below that of the slot whose share `share` it
    /// carries: the share left before its height was decided.
    EarlyRelease { ratify: Ratify, share: usize },
    /// A RATIFY whose share `share` is not the one committed at generation.
    BadRelease { ratify: Ratify, share: usize },
}

/// A share of a RATIFY, with its pool and the index and identity of its slot.
pub(crate) fn share_of<'a>(
    pools: &'a [Arc<PoolPublic>],
    ratify: &Ratify,
    share: usize,
) -> Option<(VoteShare, &'a Arc<PoolPublic>, usize, Slot)> {
    let s = decode_vote_shares(&ratify.ext.data)?
        .into_iter()
        .nth(share)?;
    let pool = pools.iter().find(|p| p.setup.id == s.pool)?;
    let index = s.slot as usize;
    let slot = *pool.setup.slots.get(index)?;
    Some((s, pool, index, slot))
}

/// Share `share` of the layer of a precommit of chain `chain_id` for
/// `block`, opened with `key`, with its pool and the index and identity of
/// its slot.
fn layer_share<'a>(
    pools: &'a [Arc<PoolPublic>],
    (chain_id, n): (u64, usize),
    vote: &Vote,
    block: &Block,
    key: &[u8; 32],
    share: usize,
) -> Option<(VoteShare, &'a Arc<PoolPublic>, usize, Slot)> {
    let layer = Layer::decode(&vote.ext.data, n)?;
    let bind = Binding {
        chain_id,
        height: vote.height,
        round: vote.round,
        seat: Seat::try_from(vote.seat).ok()?,
        block: block.id(),
    };
    let s = decode_vote_shares(&open_inner(&bind, &layer, key).ok()?)?
        .into_iter()
        .nth(share)?;
    let pool = pools.iter().find(|p| p.setup.id == s.pool)?;
    let index = s.slot as usize;
    let slot = *pool.setup.slots.get(index)?;
    Some((s, pool, index, slot))
}

/// The RATIFY is its seat's, of this instance and of the epoch of its height.
fn sound(cfg: &Config, r: &Ratify) -> bool {
    cfg.epoch(r.height).is_some_and(|(epoch, _, roster)| {
        r.instance == cfg.instance && r.epoch == epoch && r.verify(roster)
    })
}

impl Evidence {
    /// The accused seat, the kind, and for a share its pool and slot: a
    /// validator keeps one piece per key.
    pub fn key(&self, pools: &[Arc<PoolPublic>]) -> (u32, u8, Hash, u32) {
        let of = |kind: u8, r: &Ratify, share: usize| {
            let (pool, slot) =
                share_of(pools, r, share).map_or(([0; 32], 0), |(s, ..)| (s.pool, s.slot));
            (r.seat, kind, pool, slot)
        };
        match self {
            Self::WrongLayer { vote, .. } => (vote.seat, 0, [0; 32], 0),
            Self::OtherChain { ratify, .. } => (ratify.seat, 1, [0; 32], ratify.height as u32),
            Self::NotRealised { ratify, share, .. } => of(2, ratify, *share),
            Self::EarlyRelease { ratify, share } => of(3, ratify, *share),
            Self::BadRelease { ratify, share } => of(4, ratify, *share),
            // One piece per seat, block and round, however many bad shares.
            Self::BadLayer { vote, block, .. } => (vote.seat, 5, block.id(), vote.round),
        }
    }

    /// The seat this convicts, or None, on the chain `chain_id` whose
    /// instance `cfg` describes. The comparisons come first, then the
    /// accused's signature, then a certificate's.
    pub fn verify(&self, chain_id: u64, cfg: &Config, pools: &[Arc<PoolPublic>]) -> Option<Seat> {
        if instance(chain_id) != cfg.instance {
            return None;
        }
        let seat = self.judge(chain_id, cfg, pools)?;
        Seat::try_from(seat).ok()
    }

    fn judge(&self, chain_id: u64, cfg: &Config, pools: &[Arc<PoolPublic>]) -> Option<u32> {
        match self {
            Self::WrongLayer { vote, block, key } => {
                let h = block.header();
                let (_, _, roster) = cfg.epoch(vote.height)?;
                let slots = |s: &VoteShare| {
                    let pool = pools.iter().find(|p| p.setup.id == s.pool)?;
                    pool.setup.slots.get(s.slot as usize).copied()
                };
                let fits = vote.kind == Kind::Precommit
                    && vote.instance == cfg.instance
                    && h.instance == cfg.instance
                    && vote.value == Some(block.id())
                    && h.height == vote.height;
                if !fits {
                    return None;
                }
                let layer = Layer::decode(&vote.ext.data, roster.powers().n())?;
                let bind = Binding {
                    chain_id,
                    height: vote.height,
                    round: vote.round,
                    seat: Seat::try_from(vote.seat).ok()?,
                    block: block.id(),
                };
                let shares = decode_vote_shares(&open_inner(&bind, &layer, key).ok()?)?;
                let foreign = shares
                    .iter()
                    .filter_map(slots)
                    .any(|slot| !realises(block, &slot));
                (foreign && vote.verify(roster)).then_some(vote.seat)
            }
            Self::BadLayer {
                vote,
                block,
                key,
                share,
            } => {
                let h = block.header();
                let (_, _, roster) = cfg.epoch(vote.height)?;
                let fits = vote.kind == Kind::Precommit
                    && vote.instance == cfg.instance
                    && h.instance == cfg.instance
                    && vote.value == Some(block.id())
                    && h.height == vote.height;
                if !fits {
                    return None;
                }
                let n = roster.powers().n();
                let (s, pool, index, _) =
                    layer_share(pools, (chain_id, n), vote, block, key, *share)?;
                let seat = Seat::try_from(vote.seat).ok()?;
                let committed = verify_share(pool, index, seat, &s.share, &s.salt, &s.path);
                (committed == Err(ReleaseError::Share) && vote.verify(roster)).then_some(vote.seat)
            }
            Self::OtherChain { ratify, cert } => {
                let carries = decode_vote_shares(&ratify.ext.data).is_some_and(|shares| {
                    shares
                        .iter()
                        .any(|s| pools.iter().any(|p| p.setup.id == s.pool))
                });
                let (_, _, roster) = cfg.epoch(ratify.height)?;
                let fits = carries
                    && (cert.instance, cert.epoch, cert.height)
                        == (ratify.instance, ratify.epoch, ratify.height)
                    && cert.digest != ratify.digest;
                (fits && sound(cfg, ratify) && cert.verify(roster, roster.powers().quorum()))
                    .then_some(ratify.seat)
            }
            Self::NotRealised {
                ratify,
                share,
                block,
                at,
            } => {
                let (_, _, _, slot) = share_of(pools, ratify, *share)?;
                let fits = slot.chain_id == chain_id
                    && slot.round <= ratify.height
                    && block.header().height == slot.round
                    && at.height() == slot.round
                    && !realises(block, &slot)
                    && at.holds(
                        &ratify.instance,
                        &ratify.digest,
                        ratify.height,
                        block.leaf(),
                    );
                (fits && sound(cfg, ratify)).then_some(ratify.seat)
            }
            Self::EarlyRelease { ratify, share } => {
                let (_, _, _, slot) = share_of(pools, ratify, *share)?;
                let fits = slot.chain_id == chain_id && ratify.height < slot.round;
                (fits && sound(cfg, ratify)).then_some(ratify.seat)
            }
            Self::BadRelease { ratify, share } => {
                let (s, pool, index, slot) = share_of(pools, ratify, *share)?;
                let seat = Seat::try_from(ratify.seat).ok()?;
                let wrong = verify_share(pool, index, seat, &s.share, &s.salt, &s.path)
                    == Err(ReleaseError::Share);
                (slot.chain_id == chain_id && wrong && sound(cfg, ratify)).then_some(ratify.seat)
            }
        }
    }
}
