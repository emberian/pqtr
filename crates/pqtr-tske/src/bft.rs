//! A Tendermint-style consensus among validator objects, with release wired
//! in: a node sends its share of slot (height, outcome) bare only after it
//! has itself decided a block of that height with that outcome, and the
//! release names the block and the commit certificate. Shares of the other
//! outcomes of the height are erased at that moment.
//!
//! A node that holds round keys (`roundkey`) also puts the share in its
//! non-nil precommit, sealed under its key of that round, with its seed of
//! that round. A certificate whose votes carry 2f+1 valid layers opens the
//! slot by itself, and a node that decides on such a certificate sends no
//! release. Otherwise it releases after the decision as before.
//!
//! The network is a message log. Whoever drives it chooses which logged
//! message reaches which node and when, fires timeouts, and may log any
//! message for a corrupt seat: asynchrony and Byzantine behaviour are both
//! the driver's.
//!
//! The vote rules follow Buchman-Kwon-Milosevic, arXiv:1807.04938, Algorithm 1;
//! comments give its line numbers.
use crate::params::{OUTCOME_ANY, Seat};
use crate::pool::PoolPublic;
use crate::release::{
    ReleaseError, SignedRelease, VoteShare, decode_vote_shares, encode_vote_shares, interpolate,
    verify_release, verify_share,
};
use crate::ring::PolyVec;
use crate::roundkey::{Binding, LagrangeCache, Layer, RoundBook, RoundKeys, open_inner};
use crate::sig::{SigningKey, VerifyKey};
use crate::validator::ShareBook;
use pqtr_core::{Hash, keccak};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use zeroize::Zeroizing;

pub struct Chain {
    pub chain_id: u64,
    pub roster: Vec<VerifyKey>,
}

/// A roster no chain can run on: fewer than four seats, or more than a
/// seat number can name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RosterSize(pub usize);

impl Chain {
    pub fn new(chain_id: u64, roster: Vec<VerifyKey>) -> Result<Self, RosterSize> {
        match roster.len() {
            4..=0x1_0000 => Ok(Self { chain_id, roster }),
            n => Err(RosterSize(n)),
        }
    }

    pub fn n(&self) -> usize {
        self.roster.len()
    }

    pub fn f(&self) -> usize {
        self.n().saturating_sub(1) / 3
    }

    /// n - f: two quorums share more than f seats for every n.
    pub fn quorum(&self) -> usize {
        self.n() - self.f()
    }

    /// Seat (height + round) mod n, for every height and round.
    pub fn proposer(&self, height: u64, round: u32) -> Seat {
        let n = self.n().max(1) as u64;
        ((height % n + round as u64 % n) % n) as Seat
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block {
    pub chain_id: u64,
    pub height: u64,
    pub parent: Hash,
    /// The outcome this block realises for its height.
    pub outcome: u32,
    /// Digests of release messages the proposer carries on chain.
    pub carried: Vec<Hash>,
    pub nonce: u64,
}

/// Slots of one height whose releases a block may carry, one release per
/// seat each. An honest proposer carries the releases of the slots the block
/// below realised, and a vote's payload counts its shares in one byte.
pub const CARRIED_SLOTS: usize = 255;

impl Block {
    /// The block carries no more than an honest proposer's could on a
    /// roster of `n` seats. A node stores, proposes and decides no other.
    pub fn bounded(&self, n: usize) -> bool {
        self.carried.len() <= CARRIED_SLOTS * n
    }

    pub fn hash(&self) -> Hash {
        let mut enc = vec![];
        enc.extend(self.chain_id.to_le_bytes());
        enc.extend(self.height.to_le_bytes());
        enc.extend(self.parent);
        enc.extend(self.outcome.to_le_bytes());
        enc.extend(self.nonce.to_le_bytes());
        enc.extend((self.carried.len() as u32).to_le_bytes());
        self.carried.iter().for_each(|h| enc.extend(h));
        keccak(&[b"pqtr/tske/v1/block", &enc])
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum VoteKind {
    Prevote,
    Precommit,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vote {
    pub kind: VoteKind,
    pub height: u64,
    pub round: u32,
    /// None is a vote for nil.
    pub block: Option<Hash>,
    pub seat: Seat,
    /// On a non-nil precommit: the voter's seed of the round and its shares
    /// of the slots the block realises, sealed under its key of the round.
    pub layer: Option<Layer>,
    pub sig: Vec<u8>,
}

impl Vote {
    fn digest(
        chain_id: u64,
        kind: VoteKind,
        height: u64,
        round: u32,
        block: &Option<Hash>,
        layer: &Option<Layer>,
    ) -> Hash {
        keccak(&[
            b"pqtr/tske/v1/vote",
            &chain_id.to_le_bytes(),
            &[kind as u8, block.is_some() as u8, layer.is_some() as u8],
            &height.to_le_bytes(),
            &round.to_le_bytes(),
            &block.unwrap_or_default(),
            &layer.as_ref().map(Layer::digest).unwrap_or_default(),
        ])
    }

    pub fn sign(
        chain_id: u64,
        key: &SigningKey,
        seat: Seat,
        kind: VoteKind,
        height: u64,
        round: u32,
        block: Option<Hash>,
    ) -> Self {
        Self::sign_with_layer(chain_id, key, seat, kind, height, round, block, None)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn sign_with_layer(
        chain_id: u64,
        key: &SigningKey,
        seat: Seat,
        kind: VoteKind,
        height: u64,
        round: u32,
        block: Option<Hash>,
        layer: Option<Layer>,
    ) -> Self {
        let sig = key.sign(&Self::digest(chain_id, kind, height, round, &block, &layer));
        Self {
            kind,
            height,
            round,
            block,
            seat,
            layer,
            sig,
        }
    }

    pub fn verify(&self, chain: &Chain) -> bool {
        (self.seat as usize) < chain.n()
            && self
                .layer
                .as_ref()
                .is_none_or(|l| l.well_formed() && l.bounded(chain.n()))
            && chain.roster[self.seat as usize].verify(
                &Self::digest(
                    chain.chain_id,
                    self.kind,
                    self.height,
                    self.round,
                    &self.block,
                    &self.layer,
                ),
                &self.sig,
            )
    }

    /// What this vote's layer is bound to. None for a vote for nil.
    pub fn binding(&self, chain_id: u64) -> Option<Binding> {
        Some(Binding {
            chain_id,
            height: self.height,
            round: self.round,
            seat: self.seat,
            block: self.block?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proposal {
    pub round: u32,
    pub block: Block,
    /// -1 for a fresh value, else the round whose prevotes justify it.
    pub valid_round: i64,
    pub seat: Seat,
    pub sig: Vec<u8>,
}

impl Proposal {
    fn digest(round: u32, block: &Block, valid_round: i64) -> Hash {
        keccak(&[
            b"pqtr/tske/v1/proposal",
            &round.to_le_bytes(),
            &block.hash(),
            &valid_round.to_le_bytes(),
        ])
    }

    pub fn sign(key: &SigningKey, seat: Seat, round: u32, block: Block, valid_round: i64) -> Self {
        let sig = key.sign(&Self::digest(round, &block, valid_round));
        Self {
            round,
            block,
            valid_round,
            seat,
            sig,
        }
    }

    pub fn verify(&self, chain: &Chain) -> bool {
        self.block.chain_id == chain.chain_id
            && self.seat == chain.proposer(self.block.height, self.round)
            && chain.roster.get(self.seat as usize).is_some_and(|key| {
                key.verify(
                    &Self::digest(self.round, &self.block, self.valid_round),
                    &self.sig,
                )
            })
    }
}

/// A quorum of precommits for one block in one round.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cert {
    pub height: u64,
    pub round: u32,
    pub block: Hash,
    pub votes: Vec<Vote>,
}

impl Cert {
    pub fn digest(&self) -> Hash {
        let mut enc = vec![];
        enc.extend(self.height.to_le_bytes());
        enc.extend(self.round.to_le_bytes());
        enc.extend(self.block);
        for v in &self.votes {
            enc.extend(v.seat.to_le_bytes());
            enc.extend(keccak(&[&v.sig]));
        }
        keccak(&[b"pqtr/tske/v1/cert", &enc])
    }

    pub fn verify(&self, chain: &Chain) -> bool {
        // Who voted for what is read off the votes before any signature
        // is checked.
        let mut seats = BTreeSet::new();
        self.votes.len() <= chain.n()
            && self.votes.iter().all(|v| {
                v.kind == VoteKind::Precommit
                    && v.height == self.height
                    && v.round == self.round
                    && v.block == Some(self.block)
                    && seats.insert(v.seat)
            })
            && seats.len() >= chain.quorum()
            && self.votes.iter().all(|v| v.verify(chain))
    }

    /// The certificate decides exactly this block.
    pub fn decides(&self, chain: &Chain, block: &Block) -> bool {
        block.chain_id == chain.chain_id
            && block.height == self.height
            && block.hash() == self.block
            && self.verify(chain)
    }
}

#[derive(Clone, Debug)]
pub enum Msg {
    Proposal(Proposal),
    Vote(Vote),
    Decided { block: Block, cert: Cert },
    Release(SignedRelease),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Timeout {
    Propose,
    Prevote,
    Precommit,
}

/// Transferable proof that a seat misbehaved. `verify` needs only public
/// data and returns the seat; it never returns an honest one.
#[derive(Clone, Debug)]
pub enum Evidence {
    /// Two different votes of one kind in one round: for two values, or for
    /// one value with two different layers. A validator that seals shares
    /// for two values under one round's key has signed such a pair.
    DoubleVote(Vote, Vote),
    /// A precommit whose layer holds a share of a slot that the block voted
    /// for does not realise. The sealing key opens the layer for anyone.
    WrongLayer {
        vote: Vote,
        block: Block,
        key: [u8; 32],
    },
    /// A signed release whose slot the decided block of that height does not
    /// realise, or that names another block than the decided one.
    LosingRelease {
        release: SignedRelease,
        block: Block,
        cert: Cert,
    },
    /// A signed release carried by a decided block at or below the slot's
    /// own height: it existed before that height was decided.
    EarlyRelease {
        release: SignedRelease,
        block: Block,
        cert: Cert,
    },
    /// A signed release whose share is not the one committed at generation.
    BadRelease(SignedRelease),
}

fn pool_of<'a>(pools: &'a [Arc<PoolPublic>], r: &SignedRelease) -> Option<&'a Arc<PoolPublic>> {
    let p = pools.iter().find(|p| p.setup.id == r.rel.pool)?;
    ((r.rel.slot as usize) < p.setup.slots.len() && (r.rel.seat as usize) < p.setup.n).then_some(p)
}

/// Whether deciding `block` realises `slot`.
fn realises(block: &Block, slot: &pqtr_core::Slot) -> bool {
    realised_by(block.chain_id, block.height, block.outcome, slot)
}

fn realised_by(chain_id: u64, height: u64, outcome: u32, slot: &pqtr_core::Slot) -> bool {
    slot.chain_id == chain_id
        && slot.round == height
        && (slot.outcome == outcome || slot.outcome == OUTCOME_ANY)
}

/// A release of `slot` that the decision of the slot's height convicts: it
/// names another block than the decided one, or the decided block does not
/// realise the slot.
fn loses(
    rel: &crate::release::Release,
    slot: &pqtr_core::Slot,
    block: &Block,
    cert: &Cert,
) -> bool {
    let realised = slot.outcome == block.outcome || slot.outcome == OUTCOME_ANY;
    block.height == slot.round && (rel.block != cert.block || !realised)
}

/// A release of `slot` that a decided block of height `carried` has on chain
/// existed before the slot's height was decided when that block is at or
/// below the slot's height: the block was proposed before any honest node
/// decided its height. One height later is where an honest proposer carries
/// an honest release.
fn is_early(carried: u64, slot: &pqtr_core::Slot) -> bool {
    carried <= slot.round
}

fn slot_of(pools: &[Arc<PoolPublic>], r: &SignedRelease) -> Option<pqtr_core::Slot> {
    let p = pool_of(pools, r)?;
    Some(p.setup.slots[r.rel.slot as usize])
}

fn release_signed(pools: &[Arc<PoolPublic>], r: &SignedRelease) -> Option<pqtr_core::Slot> {
    let p = pool_of(pools, r)?;
    p.setup.roster[r.rel.seat as usize]
        .verify(&r.rel.digest(), &r.sig)
        .then(|| p.setup.slots[r.rel.slot as usize])
}

impl Evidence {
    /// The accused seat, the kind of evidence and, for a release, its pool
    /// and slot: a node keeps one piece of evidence per key.
    pub(crate) fn key(&self) -> (Seat, u8, Hash, u32) {
        let of = |kind: u8, r: &SignedRelease| (r.rel.seat, kind, r.rel.pool, r.rel.slot);
        match self {
            Evidence::DoubleVote(a, _) => (a.seat, 0, [0; 32], 0),
            Evidence::WrongLayer { vote, .. } => (vote.seat, 1, [0; 32], 0),
            Evidence::LosingRelease { release, .. } => of(2, release),
            Evidence::EarlyRelease { release, .. } => of(3, release),
            Evidence::BadRelease(release) => of(4, release),
        }
    }

    /// The comparisons come first, then the one signature of the accused,
    /// then the certificate's.
    pub fn verify(&self, chain: &Chain, pools: &[Arc<PoolPublic>]) -> Option<Seat> {
        match self {
            Evidence::DoubleVote(a, b) => (a.seat == b.seat
                && a.kind == b.kind
                && a.height == b.height
                && a.round == b.round
                && (a.block != b.block || a.layer != b.layer)
                && a.verify(chain)
                && b.verify(chain))
            .then_some(a.seat),
            Evidence::WrongLayer { vote, block, key } => {
                let bind = vote.binding(chain.chain_id)?;
                let payload = open_inner(&bind, vote.layer.as_ref()?, key).ok()?;
                let shares = decode_vote_shares(&payload)?;
                let foreign = |s: &VoteShare| {
                    pools
                        .iter()
                        .find(|p| p.setup.id == s.pool)
                        .and_then(|p| p.setup.slots.get(s.slot as usize))
                        .is_some_and(|slot| !realises(block, slot))
                };
                (vote.kind == VoteKind::Precommit
                    && bind.block == block.hash()
                    && block.chain_id == chain.chain_id
                    && block.height == vote.height
                    && vote.verify(chain)
                    && shares.iter().any(foreign))
                .then_some(vote.seat)
            }
            Evidence::LosingRelease {
                release,
                block,
                cert,
            } => {
                let slot = slot_of(pools, release)?;
                (slot.chain_id == chain.chain_id
                    && loses(&release.rel, &slot, block, cert)
                    && release_signed(pools, release).is_some()
                    && cert.decides(chain, block))
                .then_some(release.rel.seat)
            }
            Evidence::EarlyRelease {
                release,
                block,
                cert,
            } => {
                let slot = slot_of(pools, release)?;
                (slot.chain_id == chain.chain_id
                    && is_early(block.height, &slot)
                    && block.carried.contains(&release.rel.digest())
                    && release_signed(pools, release).is_some()
                    && cert.decides(chain, block))
                .then_some(release.rel.seat)
            }
            Evidence::BadRelease(release) => {
                let p = pool_of(pools, release)?;
                (verify_release(p, release) == Err(ReleaseError::Share)).then_some(release.rel.seat)
            }
        }
    }
}

/// Why a node refused a pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PoolError {
    /// The pool is for another chain, or was generated by another roster.
    Chain,
    /// The book is not this seat's book of this pool.
    Book,
    /// A pool already held, of another epoch, has a slot at one of this
    /// pool's heights.
    Epoch,
}

/// A refused pool's book, handed back with its shares.
pub struct Refused {
    pub why: PoolError,
    pub book: ShareBook,
}

impl std::fmt::Debug for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Refused({:?})", self.why)
    }
}

/// What the votes of a certificate open on their own.
#[derive(Default)]
pub struct CertOpening {
    /// By pool (position in the list given) and slot: the slot key.
    pub keys: BTreeMap<(usize, usize), PolyVec>,
    /// Per slot, how many votes carried a valid share of it.
    pub valid: BTreeMap<(usize, usize), usize>,
    pub evidence: Vec<Evidence>,
}

/// Open the slots `block` realises from the votes of a certificate for it,
/// with nothing but public data. A slot opens when 2f+1 of the votes carry
/// a valid share of it. Whether the certificate decides the block is the
/// caller's to check; a key returned here is the slot's key either way,
/// because every share is checked against the pool.
pub fn open_cert(
    chain: &Chain,
    keys: &RoundKeys,
    pools: &[Arc<PoolPublic>],
    block: &Block,
    cert: &Cert,
) -> CertOpening {
    let id = block.hash();
    let mut layers: BTreeMap<Seat, (&Vote, &Layer, Binding)> = BTreeMap::new();
    for v in &cert.votes {
        if let (VoteKind::Precommit, Some(layer), Some(bind)) =
            (v.kind, &v.layer, v.binding(chain.chain_id))
            && (bind.block, bind.height, bind.round) == (id, block.height, cert.round)
        {
            layers.entry(v.seat).or_insert((v, layer, bind));
        }
    }
    let seeds = keys.seeds(
        block.height,
        cert.round,
        layers.iter().map(|(seat, (_, l, _))| (*seat, *l)),
    );
    let mut shares: BTreeMap<(usize, usize), BTreeMap<Seat, Vec<u32>>> = BTreeMap::new();
    let mut out = CertOpening::default();
    let mut cache = LagrangeCache::new();
    for (&seat, (vote, layer, bind)) in &layers {
        let Ok(opened) = keys.open(bind, layer, &seeds, &mut cache) else {
            continue;
        };
        let mut wrong = false;
        for mut s in decode_vote_shares(&opened.payload).unwrap_or_default() {
            let Some(p) = pools.iter().position(|p| p.setup.id == s.pool) else {
                continue;
            };
            let slot = s.slot as usize;
            match pools[p].setup.slots.get(slot) {
                Some(named) if !realises(block, named) => wrong = true,
                Some(_)
                    if verify_share(&pools[p], slot, seat, &s.share, &s.salt, &s.path).is_ok() =>
                {
                    let share = std::mem::take(&mut s.share);
                    shares.entry((p, slot)).or_default().insert(seat, share);
                }
                _ => {}
            }
        }
        // One piece of evidence per vote, however many foreign shares.
        if wrong {
            out.evidence.push(Evidence::WrongLayer {
                vote: (*vote).clone(),
                block: block.clone(),
                key: opened.key,
            });
        }
    }
    for ((p, slot), by_seat) in shares {
        out.valid.insert((p, slot), by_seat.len());
        let valid = by_seat.iter().map(|(s, x)| (*s, x.as_slice())).collect();
        if let Ok(key) = interpolate(&pools[p], slot, &valid) {
            out.keys.insert((p, slot), key);
        }
    }
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Step {
    Propose,
    Prevote,
    Precommit,
}

/// Rounds above its own for which a node keeps every vote and proposal of a
/// height. An honest seat is rarely further ahead than a few timeouts.
pub const ROUND_WINDOW: u32 = 8;
/// Beyond the window a seat holds a place in at most this many rounds, its
/// latest. Honest seats only move forward, so their latest rounds are the
/// ones the f+1 skip of line 55 needs; a faulty seat fills its own places
/// and nobody else's.
pub const FAR_ROUNDS: usize = 4;
/// Distinct votes kept per seat, kind and round: the first, and one more,
/// which with the first is evidence against the seat.
pub const VOTES_PER_SEAT: usize = 2;
/// Further values a seat prevoted in one round that a node records by name,
/// 33 bytes each, once it holds the seat's two votes. A node must not lose
/// sight of a value another node counted the seat for, or a lock one node
/// took could never be shown to the rest; a seat that signs more values
/// than this in one round counts for every value there ([Node::count]).
pub const VALUES_BY_NAME: usize = 64;
/// Heights above its own for which a node keeps votes, proposals and
/// releases. A node further behind than this needs none of them: those
/// heights are decided, and it catches up through their decisions.
pub const HEIGHTS_AHEAD: u64 = 2;
/// Heights above its own for which a node keeps a verified decision that it
/// cannot apply yet. Decisions sent in ascending order need no room at all;
/// this is for a network that reorders them.
pub const DECISIONS_AHEAD: u64 = 8;
/// Decided heights kept with block and certificate, for evidence about
/// releases of their slots. Honest releases follow the decision by one
/// message; an older height is remembered by its block hash, outcome and
/// certificate digest alone.
pub const DECIDED_KEPT: u64 = 16;
/// Releases kept per seat and slot, each under a different block. At most
/// one names the block that is decided, so a seat that released a slot under
/// any other block has one of them here when the decision comes.
pub const RELEASES_PER_SEAT: usize = 2;

/// Votes and proposals of one height.
#[derive(Default)]
struct Tally {
    /// By round: the first verified proposal, with its block's hash.
    proposals: BTreeMap<u32, (Hash, Proposal)>,
    /// Distinct signed votes by seat, at most [VOTES_PER_SEAT]. A seat that
    /// signs two values in a round counts for both, as in the algorithm's
    /// message sets, and the pair is evidence.
    votes: BTreeMap<(VoteKind, u32), BTreeMap<Seat, Vec<Vote>>>,
    /// By round and seat: the further values the seat prevoted, each under
    /// a verified signature, at most [VALUES_BY_NAME].
    named: BTreeMap<(u32, Seat), BTreeSet<Option<Hash>>>,
    /// Per seat, the rounds beyond the window in which it holds a vote or
    /// a proposal.
    far: BTreeMap<Seat, BTreeSet<u32>>,
}

impl Tally {
    /// Whether `seat` may hold something in `round` when the node is in
    /// round `now`.
    fn room(&self, seat: Seat, round: u32, now: u32) -> bool {
        let edge = now.saturating_add(ROUND_WINDOW);
        if round <= edge {
            return true;
        }
        let far = self.far.get(&seat).into_iter().flatten().copied();
        let held: Vec<u32> = far.filter(|r| *r > edge).collect();
        held.contains(&round) || held.len() < FAR_ROUNDS || held[0] < round
    }

    /// Take the place [Self::room] found. When the seat's places beyond the
    /// window are full, what it holds in the lowest of them goes.
    fn place(&mut self, chain: &Chain, height: u64, seat: Seat, round: u32, now: u32) {
        let edge = now.saturating_add(ROUND_WINDOW);
        if round <= edge {
            return;
        }
        let far = self.far.entry(seat).or_default();
        far.retain(|r| *r > edge);
        let full = far.len() >= FAR_ROUNDS && !far.contains(&round);
        let gone = if full { far.pop_first() } else { None };
        far.insert(round);
        let Some(low) = gone else {
            return;
        };
        for kind in [VoteKind::Prevote, VoteKind::Precommit] {
            if let Some(seats) = self.votes.get_mut(&(kind, low)) {
                seats.remove(&seat);
                if seats.is_empty() {
                    self.votes.remove(&(kind, low));
                }
            }
        }
        self.named.remove(&(low, seat));
        if chain.proposer(height, low) == seat {
            self.proposals.remove(&low);
        }
    }

    /// Store a vote of this height. Everything that costs nothing comes
    /// before the signature, and nothing is stored or displaced before it.
    /// Returns the pair that convicts the seat when this is its second
    /// distinct vote of the kind and round.
    fn admit_vote(&mut self, chain: &Chain, height: u64, now: u32, v: &Vote) -> Option<Evidence> {
        if v.seat as usize >= chain.n() {
            return None;
        }
        let seen = self
            .votes
            .get(&(v.kind, v.round))
            .and_then(|m| m.get(&v.seat));
        let known = |old: &Vote| old.block == v.block && old.layer == v.layer;
        if seen.is_some_and(|s| s.iter().any(known)) || !self.room(v.seat, v.round, now) {
            return None;
        }
        if seen.is_some_and(|s| s.len() >= VOTES_PER_SEAT) {
            // The seat's two votes are held. A further prevote is recorded
            // by the value it names; a further precommit could only matter
            // inside a certificate, which arrives whole.
            let names = self.named.get(&(v.round, v.seat));
            if v.kind == VoteKind::Prevote
                && seen.is_some_and(|s| s.iter().all(|old| old.block != v.block))
                && names.is_none_or(|m| m.len() < VALUES_BY_NAME && !m.contains(&v.block))
                && v.verify(chain)
            {
                self.place(chain, height, v.seat, v.round, now);
                self.named
                    .entry((v.round, v.seat))
                    .or_default()
                    .insert(v.block);
            }
            return None;
        }
        if !v.verify(chain) {
            return None;
        }
        self.place(chain, height, v.seat, v.round, now);
        let seen = self
            .votes
            .entry((v.kind, v.round))
            .or_default()
            .entry(v.seat)
            .or_default();
        let pair = seen
            .first()
            .map(|old| Evidence::DoubleVote(old.clone(), v.clone()));
        seen.push(v.clone());
        pair
    }

    /// Store the first verified proposal of a round of this height.
    fn admit_proposal(&mut self, chain: &Chain, height: u64, now: u32, p: &Proposal) {
        if p.block.height != height
            || self.proposals.contains_key(&p.round)
            || p.seat != chain.proposer(height, p.round)
            || !p.block.bounded(chain.n())
            || !self.room(p.seat, p.round, now)
            || !p.verify(chain)
        {
            return;
        }
        self.place(chain, height, p.seat, p.round, now);
        self.proposals.insert(p.round, (p.block.hash(), p.clone()));
    }

    fn held(&self) -> (usize, usize) {
        let votes = self.votes.values().flat_map(|m| m.values()).map(Vec::len);
        let named = self.named.values().map(BTreeSet::len);
        (
            votes.sum::<usize>() + named.sum::<usize>(),
            self.proposals.len(),
        )
    }
}

/// What a node remembers of a decided height for good.
#[derive(Clone, Copy)]
struct Settled {
    block: Hash,
    outcome: u32,
    cert: Hash,
}

/// How much a node holds of what other parties can send it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stored {
    /// Votes and proposals of the node's height.
    pub votes: usize,
    pub proposals: usize,
    /// Votes and proposals of later heights.
    pub ahead: usize,
    /// Decisions of later heights.
    pub decisions: usize,
    /// Decided heights kept with block and certificate.
    pub decided: usize,
    pub releases: usize,
    pub evidence: usize,
}

pub struct Node {
    pub seat: Seat,
    key: Arc<SigningKey>,
    chain: Arc<Chain>,
    /// The outcome this node puts in blocks it proposes.
    pub outcome: u32,
    pub pools: Vec<Arc<PoolPublic>>,
    pub books: Vec<ShareBook>,
    /// With round keys the node's non-nil precommits carry a layer.
    pub round_book: Option<RoundBook>,
    /// Slot keys this node read off a commit certificate.
    pub fast_keys: BTreeMap<pqtr_core::Slot, PolyVec>,
    pub height: u64,
    pub round: u32,
    step: Step,
    prev: Hash,
    locked: Option<(u32, Hash)>,
    valid: Option<(u32, Hash)>,
    cur: Tally,
    /// Verified votes and proposals of the next [HEIGHTS_AHEAD] heights.
    ahead: BTreeMap<u64, Tally>,
    /// Verified decisions of the next [DECISIONS_AHEAD] heights, one each.
    decisions: BTreeMap<u64, (Block, Cert)>,
    polka_handled: BTreeSet<u32>,
    prevote_timer: bool,
    precommit_timer: bool,
    /// The last [DECIDED_KEPT] decided heights.
    pub decided: BTreeMap<u64, (Block, Cert)>,
    /// Every decided height.
    settled: BTreeMap<u64, Settled>,
    /// Release digests carried by the blocks in `decided`, with the lowest
    /// height that carried each.
    carried: BTreeMap<Hash, u64>,
    /// Releases whose signature and share verified, by digest: those of
    /// slots from the height below this node's to [HEIGHTS_AHEAD] above
    /// it, at most [RELEASES_PER_SEAT] per seat and slot.
    pub releases: BTreeMap<Hash, SignedRelease>,
    /// The digests in `releases` by pool, slot and seat.
    by_seat: BTreeMap<(Hash, u32, Seat), Vec<Hash>>,
    /// At most one piece per seat and kind for votes, and one per seat,
    /// kind and slot for releases.
    pub evidence: Vec<Evidence>,
    accused: BTreeSet<(Seat, u8, Hash, u32)>,
}

impl Node {
    pub fn new(
        seat: Seat,
        key: Arc<SigningKey>,
        chain: Arc<Chain>,
        genesis: Hash,
        first_height: u64,
    ) -> Self {
        Self {
            seat,
            key,
            chain,
            outcome: 0,
            pools: vec![],
            books: vec![],
            round_book: None,
            fast_keys: BTreeMap::new(),
            height: first_height,
            round: 0,
            step: Step::Propose,
            prev: genesis,
            locked: None,
            valid: None,
            cur: Tally::default(),
            ahead: BTreeMap::new(),
            decisions: BTreeMap::new(),
            polka_handled: BTreeSet::new(),
            prevote_timer: false,
            precommit_timer: false,
            decided: BTreeMap::new(),
            settled: BTreeMap::new(),
            carried: BTreeMap::new(),
            releases: BTreeMap::new(),
            by_seat: BTreeMap::new(),
            evidence: vec![],
            accused: BTreeSet::new(),
        }
    }

    pub fn stored(&self) -> Stored {
        let (votes, proposals) = self.cur.held();
        Stored {
            votes,
            proposals,
            ahead: self.ahead.values().map(|t| t.held().0 + t.held().1).sum(),
            decisions: self.decisions.len(),
            decided: self.decided.len(),
            releases: self.releases.len(),
            evidence: self.evidence.len(),
        }
    }

    /// Take a pool and this node's shares of it.
    ///
    /// The pool must be this chain's and generated by this chain's roster. A
    /// block names a height and no epoch, so among the pools a node holds a
    /// height must belong to one epoch: a pool whose heights meet those of a
    /// held pool of another epoch is refused.
    ///
    /// Slots at heights this node has already decided are settled at once,
    /// as `decide` would have settled them: the share of a slot the decided
    /// block realises is released, bound to that block and its certificate
    /// (the messages are returned for sending), and every other is destroyed.
    pub fn add_pool(
        &mut self,
        pool: Arc<PoolPublic>,
        mut book: ShareBook,
    ) -> Result<Vec<Msg>, Refused> {
        let setup = &pool.setup;
        let same_roster = setup.roster.len() == self.chain.n()
            && setup
                .roster
                .iter()
                .zip(&self.chain.roster)
                .all(|(a, b)| a.bytes() == b.bytes());
        let heights: BTreeSet<u64> = setup.slots.iter().map(|s| s.round).collect();
        let other_epoch = |held: &Arc<PoolPublic>| {
            held.setup.epoch != setup.epoch
                && held.setup.slots.iter().any(|s| heights.contains(&s.round))
        };
        let why = if setup.chain_id != self.chain.chain_id || !same_roster {
            Some(PoolError::Chain)
        } else if book.setup.id != setup.id || book.seat != self.seat {
            Some(PoolError::Book)
        } else if self.pools.iter().any(other_epoch) {
            Some(PoolError::Epoch)
        } else {
            None
        };
        if let Some(why) = why {
            return Err(Refused { why, book });
        }
        let mut out = vec![];
        let past: Vec<(usize, pqtr_core::Slot)> = setup
            .slots
            .iter()
            .copied()
            .enumerate()
            .filter(|(_, s)| s.round < self.height)
            .collect();
        self.pools.push(pool);
        for (i, slot) in past {
            match self.settled.get(&slot.round).copied() {
                Some(s) if realised_by(self.chain.chain_id, slot.round, s.outcome, &slot) => {
                    if let Some(r) = book.release(&self.key, i, s.block, s.cert) {
                        self.keep(&r);
                        out.push(Msg::Release(r));
                    }
                }
                _ => book.erase(i),
            }
        }
        self.books.push(book);
        Ok(out)
    }

    /// Whether this node still holds its share of the slot.
    pub fn holds_share(&self, slot: &pqtr_core::Slot) -> bool {
        self.books.iter().any(|b| {
            b.setup
                .slots
                .iter()
                .position(|s| s == slot)
                .is_some_and(|i| b.shares.contains_key(&i))
        })
    }

    /// One line of consensus state, for diagnostics.
    pub fn status(&self) -> String {
        format!(
            "seat {} height {} round {} step {:?} locked {:?} valid {:?} timers {}/{} proposals {:?}",
            self.seat,
            self.height,
            self.round,
            self.step,
            self.locked.map(|(r, b)| (r, b[0])),
            self.valid.map(|(r, b)| (r, b[0])),
            self.prevote_timer,
            self.precommit_timer,
            self.cur
                .proposals
                .iter()
                .map(|(r, (id, p))| (*r, id[0], p.valid_round))
                .collect::<Vec<_>>(),
        )
    }

    /// Seats counted for `block` in a round: those with a vote for it, held
    /// in full or, for a prevote, by name. A seat that has prevoted more
    /// values in the round than a node records ([VOTES_PER_SEAT] and
    /// [VALUES_BY_NAME]) counts as a prevote for every value: it is proved
    /// faulty many times over, and a quorum counted this way still has f+1
    /// honest prevotes, which is all the algorithm's proofs use. Precommits
    /// count as signed and held, since a certificate is made of them.
    fn count(&self, kind: VoteKind, round: u32, block: Option<Hash>) -> usize {
        let named = |seat: &Seat| {
            let names = self.cur.named.get(&(round, *seat));
            kind == VoteKind::Prevote
                && names.is_some_and(|m| m.len() >= VALUES_BY_NAME || m.contains(&block))
        };
        self.cur.votes.get(&(kind, round)).map_or(0, |m| {
            m.iter()
                .filter(|(seat, vs)| vs.iter().any(|v| v.block == block) || named(seat))
                .count()
        })
    }

    fn count_any(&self, kind: VoteKind, round: u32) -> usize {
        self.cur.votes.get(&(kind, round)).map_or(0, |m| m.len())
    }

    fn vote(&mut self, kind: VoteKind, block: Option<Hash>, out: &mut Vec<Msg>) {
        self.vote_with_layer(kind, block, None, out)
    }

    fn vote_with_layer(
        &mut self,
        kind: VoteKind,
        block: Option<Hash>,
        layer: Option<Layer>,
        out: &mut Vec<Msg>,
    ) {
        let v = Vote::sign_with_layer(
            self.chain.chain_id,
            &self.key,
            self.seat,
            kind,
            self.height,
            self.round,
            block,
            layer,
        );
        self.cur
            .votes
            .entry((kind, self.round))
            .or_default()
            .entry(self.seat)
            .or_default()
            .push(v.clone());
        out.push(Msg::Vote(v));
    }

    /// What the precommit for the block proposed in the current round
    /// carries: this node's seed of the round, and its shares of the slots
    /// the block realises under its sealing key of the round. The seed goes
    /// out even when the node holds no share, because the others' keys need
    /// it. More shares than a payload can count go by the release after the
    /// decision instead.
    ///
    /// The round book makes one layer for a round and from then on holds
    /// nothing that yields the round's sealing key: a node taken over
    /// between this vote and its decision does not open the layer it sent.
    /// The vote, with the layer, stays in `cur`.
    fn layer_for(&mut self) -> Option<Layer> {
        let block = &self.cur.proposals.get(&self.round)?.1.block;
        let shares: Vec<VoteShare> = self
            .books
            .iter()
            .flat_map(|book| {
                book.setup
                    .slots_of_round(block.height)
                    .filter(|(_, slot)| realises(block, slot))
                    .filter_map(|(i, _)| book.vote_share(i))
            })
            .collect();
        let bind = Binding {
            chain_id: self.chain.chain_id,
            height: self.height,
            round: self.round,
            seat: self.seat,
            block: block.hash(),
        };
        let payload = Zeroizing::new(
            encode_vote_shares(&shares)
                .or_else(|_| encode_vote_shares(&[]))
                .ok()?,
        );
        self.round_book.as_mut()?.layer(&bind, &payload)
    }

    fn block_ok(&self, b: &Block) -> bool {
        b.chain_id == self.chain.chain_id && b.height == self.height && b.parent == self.prev
    }

    /// Line 11: enter a round; the proposer proposes its valid value or a
    /// fresh block.
    pub fn start_round(&mut self, round: u32) -> Vec<Msg> {
        let mut out = vec![];
        self.enter_round(round, &mut out);
        self.progress(&mut out);
        out
    }

    fn enter_round(&mut self, round: u32, out: &mut Vec<Msg>) {
        self.round = round;
        self.step = Step::Propose;
        self.prevote_timer = false;
        self.precommit_timer = false;
        if self.chain.proposer(self.height, round) != self.seat {
            return;
        }
        let valid = self.valid.and_then(|(r, id)| {
            let (held, p) = self.cur.proposals.get(&r)?;
            (*held == id).then(|| (p.block.clone(), r as i64))
        });
        let (block, valid_round) = valid.unwrap_or_else(|| {
            // One release per seat and slot of the height below. Each was
            // verified when it was stored.
            let below = self.height.checked_sub(1);
            let mut carried: Vec<Hash> = self
                .by_seat
                .iter()
                .filter(|((pool, slot, _), _)| {
                    below.is_some() && self.round_of(pool, *slot) == below
                })
                .filter_map(|(_, digests)| digests.first().copied())
                .collect();
            carried.truncate(CARRIED_SLOTS * self.chain.n());
            let block = Block {
                chain_id: self.chain.chain_id,
                height: self.height,
                parent: self.prev,
                outcome: self.outcome,
                carried,
                nonce: (self.seat as u64) << 32 | round as u64,
            };
            (block, -1)
        });
        let p = Proposal::sign(&self.key, self.seat, round, block, valid_round);
        self.cur
            .proposals
            .insert(round, (p.block.hash(), p.clone()));
        out.push(Msg::Proposal(p));
    }

    /// The height of slot `slot` of the held pool `pool`.
    fn round_of(&self, pool: &Hash, slot: u32) -> Option<u64> {
        let p = self.pools.iter().find(|p| p.setup.id == *pool)?;
        Some(p.setup.slots.get(slot as usize)?.round)
    }

    pub fn handle(&mut self, msg: &Msg) -> Vec<Msg> {
        let mut out = vec![];
        self.absorb(msg);
        self.progress(&mut out);
        out
    }

    /// The tally of `height` and this node's round there: its own height,
    /// or one of the next [HEIGHTS_AHEAD], where it will start in round 0.
    fn tally(&mut self, height: u64) -> Option<(&mut Tally, u32)> {
        if height == self.height {
            return Some((&mut self.cur, self.round));
        }
        (height > self.height && height - self.height <= HEIGHTS_AHEAD)
            .then(|| (self.ahead.entry(height).or_default(), 0))
    }

    /// Take a message in. What is stored has been verified, and every
    /// store has a bound that does not depend on what is sent: see the
    /// constants above. A message outside the bounds is dropped; it changes
    /// nothing, as if it had not arrived.
    fn absorb(&mut self, msg: &Msg) {
        let chain = self.chain.clone();
        match msg {
            Msg::Proposal(p) => {
                let height = p.block.height;
                if let Some((tally, now)) = self.tally(height) {
                    tally.admit_proposal(&chain, height, now, p);
                }
            }
            Msg::Vote(v) => {
                let pair = self
                    .tally(v.height)
                    .and_then(|(tally, now)| tally.admit_vote(&chain, v.height, now, v));
                if let Some(pair) = pair {
                    self.accuse(pair);
                }
            }
            Msg::Decided { block, cert } => {
                let h = block.height;
                if h >= self.height
                    && h - self.height <= DECISIONS_AHEAD
                    && !self.decisions.contains_key(&h)
                    && (h > self.height || block.parent == self.prev)
                    && block.bounded(chain.n())
                    && cert.decides(&chain, block)
                {
                    self.decisions.insert(h, (block.clone(), cert.clone()));
                }
            }
            Msg::Release(r) => self.on_release(r),
        }
    }

    /// Record evidence unless the seat already stands accused of the same
    /// kind (and, for a release, of the same slot).
    fn accuse(&mut self, ev: Evidence) {
        if self.accused.insert(ev.key()) {
            self.evidence.push(ev);
        }
    }

    /// Store a verified release if its slot is one this node still has a
    /// use for: to carry it in a block of the next height, or to judge it
    /// when its height is decided. How many a seat may have here is
    /// [Self::on_release]'s to say; the node's own is one per slot.
    fn keep(&mut self, r: &SignedRelease) {
        let Some(round) = self.round_of(&r.rel.pool, r.rel.slot) else {
            return;
        };
        if round.saturating_add(1) < self.height
            || round > self.height.saturating_add(HEIGHTS_AHEAD)
        {
            return;
        }
        let held = self
            .by_seat
            .entry((r.rel.pool, r.rel.slot, r.rel.seat))
            .or_default();
        let digest = r.rel.digest();
        if !held.contains(&digest) {
            held.push(digest);
            self.releases.insert(digest, r.clone());
        }
    }

    fn on_release(&mut self, r: &SignedRelease) {
        let Some(pool) = pool_of(&self.pools, r).cloned() else {
            return;
        };
        let slot = pool.setup.slots[r.rel.slot as usize];
        let key = (r.rel.pool, r.rel.slot, r.rel.seat);
        let decided = self.decided.get(&slot.round);
        let digest = r.rel.digest();
        // A release that a kept decided block carries at or below its slot's
        // height is judged wherever the slot lies and whatever the seat has
        // here, once: the block and the release are all it takes.
        let early = self
            .carried
            .get(&digest)
            .filter(|h| is_early(**h, &slot))
            .and_then(|h| self.decided.get(h))
            .filter(|_| {
                !self
                    .accused
                    .contains(&(r.rel.seat, 3, r.rel.pool, r.rel.slot))
            })
            .cloned();
        // Any other of a slot too far ahead, of one whose height is no
        // longer kept, or of a seat that has its releases of this slot here
        // already: nothing to learn from it.
        let settled = slot.round < self.height;
        let full = self.by_seat.get(&key).is_some_and(|held| {
            held.len() >= RELEASES_PER_SEAT
                || held
                    .iter()
                    .any(|d| self.releases[d].rel.block == r.rel.block)
        });
        let out_of_reach = slot.round > self.height.saturating_add(HEIGHTS_AHEAD)
            || (settled && decided.is_none());
        if early.is_none() && (out_of_reach || full) {
            return;
        }
        let sound = match verify_release(&pool, r) {
            Ok(()) => true,
            Err(ReleaseError::Share) => {
                self.accuse(Evidence::BadRelease(r.clone()));
                false
            }
            Err(_) => return,
        };
        let losing = self
            .decided
            .get(&slot.round)
            .filter(|(block, cert)| loses(&r.rel, &slot, block, cert))
            .cloned();
        if let Some((block, cert)) = losing {
            let release = r.clone();
            self.accuse(Evidence::LosingRelease {
                release,
                block,
                cert,
            });
        }
        if let Some((block, cert)) = early {
            let release = r.clone();
            self.accuse(Evidence::EarlyRelease {
                release,
                block,
                cert,
            });
        }
        if sound && !full {
            self.keep(r);
        }
    }

    pub fn timeout(&mut self, t: Timeout) -> Vec<Msg> {
        let mut out = vec![];
        match t {
            // Line 57.
            Timeout::Propose if self.step == Step::Propose => {
                self.vote(VoteKind::Prevote, None, &mut out);
                self.step = Step::Prevote;
            }
            // Line 61.
            Timeout::Prevote if self.step == Step::Prevote && self.prevote_timer => {
                self.vote(VoteKind::Precommit, None, &mut out);
                self.step = Step::Precommit;
            }
            // Line 65.
            Timeout::Precommit if self.precommit_timer => {
                if let Some(next) = self.round.checked_add(1) {
                    self.enter_round(next, &mut out)
                }
            }
            _ => {}
        }
        self.progress(&mut out);
        out
    }

    /// Apply every enabled rule until none is.
    fn progress(&mut self, out: &mut Vec<Msg>) {
        let quorum = self.chain.quorum();
        loop {
            // A verified decision of this height that arrived as a message.
            if let Some((block, cert)) = self.decisions.remove(&self.height)
                && block.parent == self.prev
            {
                self.decide(block, cert, out);
                continue;
            }
            // Line 55: f+1 seats are in a later round.
            let skip = self
                .cur
                .votes
                .iter()
                .filter(|((_, r), _)| *r > self.round)
                .fold(
                    BTreeMap::<u32, BTreeSet<Seat>>::new(),
                    |mut acc, ((_, r), m)| {
                        acc.entry(*r).or_default().extend(m.keys());
                        acc
                    },
                )
                .into_iter()
                .find(|(_, seats)| seats.len() > self.chain.f());
            if let Some((r, _)) = skip {
                self.enter_round(r, out);
                continue;
            }
            let round = self.round;
            // The proposal of the round: its block's hash, its valid round
            // and whether the block extends this node's chain.
            let proposal = self
                .cur
                .proposals
                .get(&round)
                .map(|(id, p)| (*id, p.valid_round, self.block_ok(&p.block)));
            if let (Step::Propose, Some((id, vr, ok))) = (self.step, proposal) {
                if vr == -1 {
                    // Line 22.
                    let vote = ok && self.locked.is_none_or(|(_, b)| b == id);
                    self.vote(VoteKind::Prevote, vote.then_some(id), out);
                    self.step = Step::Prevote;
                    continue;
                }
                if (0..round as i64).contains(&vr)
                    && self.count(VoteKind::Prevote, vr as u32, Some(id)) >= quorum
                {
                    // Line 28.
                    let vote = ok && self.locked.is_none_or(|(lr, b)| lr as i64 <= vr || b == id);
                    self.vote(VoteKind::Prevote, vote.then_some(id), out);
                    self.step = Step::Prevote;
                    continue;
                }
            }
            // Line 34.
            if self.step == Step::Prevote && self.count_any(VoteKind::Prevote, round) >= quorum {
                self.prevote_timer = true;
            }
            if let Some((id, _, ok)) = proposal
                && self.step >= Step::Prevote
                && ok
                && self.count(VoteKind::Prevote, round, Some(id)) >= quorum
                && self.polka_handled.insert(round)
            {
                // Line 36: lock and precommit. No bare share leaves here:
                // a precommitted block may still lose the height. The
                // sealed one opens only if 2f+1 seats release their seed
                // of this round, and f+1 honest ones do so only for a
                // value that can no longer lose.
                if self.step == Step::Prevote {
                    self.locked = Some((round, id));
                    let layer = self.layer_for();
                    self.vote_with_layer(VoteKind::Precommit, Some(id), layer, out);
                    self.step = Step::Precommit;
                }
                self.valid = Some((round, id));
                continue;
            }
            // Line 44.
            if self.step == Step::Prevote && self.count(VoteKind::Prevote, round, None) >= quorum {
                self.vote(VoteKind::Precommit, None, out);
                self.step = Step::Precommit;
                continue;
            }
            // Line 47.
            if self.count_any(VoteKind::Precommit, round) >= quorum {
                self.precommit_timer = true;
            }
            // Line 49: a quorum of precommits for a proposed block of any round.
            let decision = self.cur.proposals.iter().find_map(|(r, (id, p))| {
                (self.block_ok(&p.block)
                    && self.count(VoteKind::Precommit, *r, Some(*id)) >= quorum)
                    .then(|| {
                        let votes = self.cur.votes[&(VoteKind::Precommit, *r)]
                            .values()
                            .filter_map(|vs| vs.iter().find(|v| v.block == Some(*id)).cloned())
                            .collect();
                        (
                            p.block.clone(),
                            Cert {
                                height: self.height,
                                round: *r,
                                block: *id,
                                votes,
                            },
                        )
                    })
            });
            if let Some((block, cert)) = decision {
                self.decide(block, cert, out);
                continue;
            }
            break;
        }
    }

    /// The node has decided `block`. A slot the block realises is open
    /// already if the certificate's votes carry 2f+1 valid shares of it.
    /// For any other the node now releases its share, bound to the block and
    /// the certificate. The shares of the height's other slots, the node's
    /// round seeds of the height and the pads it was granted for the
    /// height's rounds are destroyed. The caller has verified the
    /// certificate, or built it from verified votes.
    fn decide(&mut self, block: Block, cert: Cert, out: &mut Vec<Msg>) {
        out.push(Msg::Decided {
            block: block.clone(),
            cert: cert.clone(),
        });
        let (id, cert_digest) = (cert.block, cert.digest());
        let fast = match &self.round_book {
            Some(rb) => open_cert(&self.chain, &rb.keys, &self.pools, &block, &cert),
            None => CertOpening::default(),
        };
        for ev in fast.evidence {
            if !self.accused.contains(&ev.key()) && ev.verify(&self.chain, &self.pools).is_some() {
                self.accuse(ev);
            }
        }
        let mut books = std::mem::take(&mut self.books);
        for (p, book) in books.iter_mut().enumerate() {
            // Another chain's heights are not this chain's: its shares are
            // neither released nor erased by a decision here.
            if book.setup.chain_id != self.chain.chain_id {
                continue;
            }
            let slots: Vec<(usize, pqtr_core::Slot)> = book
                .setup
                .slots_of_round(block.height)
                .map(|(i, s)| (i, *s))
                .collect();
            for (i, slot) in slots {
                if let Some(key) = fast.keys.get(&(p, i)) {
                    self.fast_keys.insert(slot, *key);
                } else if realises(&block, &slot) {
                    if let Some(r) = book.release(&self.key, i, id, cert_digest) {
                        self.keep(&r);
                        out.push(Msg::Release(r));
                    }
                    continue;
                }
                book.erase(i);
            }
        }
        self.books = books;
        if let Some(rb) = &mut self.round_book {
            rb.erase_height(block.height);
        }
        // The releases held for this height's slots are judged against the
        // decision, and those the block carries against its height. Each
        // was verified when it was stored, and so was the certificate.
        let mut losing = vec![];
        for pool in &self.pools {
            for (i, slot) in pool.setup.slots_of_round(block.height) {
                let (from, to) = (
                    (pool.setup.id, i as u32, 0),
                    (pool.setup.id, i as u32, Seat::MAX),
                );
                let held = self
                    .by_seat
                    .range(from..=to)
                    .flat_map(|(_, digests)| digests);
                losing.extend(held.filter(|d| loses(&self.releases[*d].rel, slot, &block, &cert)));
            }
        }
        let early: Vec<Hash> = block
            .carried
            .iter()
            .filter(|d| {
                let slot = self.releases.get(*d).and_then(|r| slot_of(&self.pools, r));
                slot.is_some_and(|slot| is_early(block.height, &slot))
            })
            .copied()
            .collect();
        for (digests, early) in [(losing, false), (early, true)] {
            for d in digests {
                let release = self.releases[&d].clone();
                let rel = &release.rel;
                if self
                    .accused
                    .contains(&(rel.seat, 2 + early as u8, rel.pool, rel.slot))
                {
                    continue;
                }
                let (block, cert) = (block.clone(), cert.clone());
                self.accuse(match early {
                    false => Evidence::LosingRelease {
                        release,
                        block,
                        cert,
                    },
                    true => Evidence::EarlyRelease {
                        release,
                        block,
                        cert,
                    },
                });
            }
        }
        for d in &block.carried {
            self.carried.entry(*d).or_insert(block.height);
        }
        self.settled.insert(
            block.height,
            Settled {
                block: id,
                outcome: block.outcome,
                cert: cert_digest,
            },
        );
        self.decided.insert(block.height, (block, cert));
        self.height += 1;
        self.prev = id;
        self.locked = None;
        self.valid = None;
        self.cur = self.ahead.remove(&self.height).unwrap_or_default();
        self.ahead = self.ahead.split_off(&self.height);
        self.decisions = self.decisions.split_off(&self.height);
        self.polka_handled.clear();
        // What the new height has no use for goes: decided heights beyond
        // the last DECIDED_KEPT, and releases of slots below the height
        // whose block may still carry them.
        let floor = self.height.saturating_sub(DECIDED_KEPT);
        self.decided = self.decided.split_off(&floor);
        self.carried.retain(|_, h| *h >= floor);
        let stale: Vec<(Hash, u32, Seat)> = self
            .by_seat
            .keys()
            .filter(|(pool, slot, _)| {
                self.round_of(pool, *slot)
                    .is_none_or(|round| round + 1 < self.height)
            })
            .copied()
            .collect();
        for key in stale {
            for d in self.by_seat.remove(&key).unwrap_or_default() {
                self.releases.remove(&d);
            }
        }
        self.enter_round(0, out);
    }
}

/// What the model's step function keeps for a party, read off the node's own fields, and what
/// the tests need to name the model event of a vote: the proposals the node holds and the
/// parent it extends. Nothing here is computed for the view.
#[cfg(feature = "conformance")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConformanceView {
    pub height: u64,
    pub round: u32,
    /// 0 propose, 1 prevote, 2 precommit.
    pub step: u8,
    pub locked: Option<(u32, Hash)>,
    pub valid: Option<(u32, Hash)>,
    pub prev: Hash,
    /// (round, block, valid round) of every proposal held for the current height.
    pub proposals: Vec<(u32, Hash, i64)>,
    pub prevote_timer: bool,
    pub precommit_timer: bool,
}

#[cfg(feature = "conformance")]
impl Node {
    pub fn conformance_view(&self) -> ConformanceView {
        ConformanceView {
            height: self.height,
            round: self.round,
            step: self.step as u8,
            locked: self.locked,
            valid: self.valid,
            prev: self.prev,
            proposals: self
                .cur
                .proposals
                .iter()
                .map(|(r, (id, p))| (*r, *id, p.valid_round))
                .collect(),
            prevote_timer: self.prevote_timer,
            precommit_timer: self.precommit_timer,
        }
    }
}

/// The message log and the nodes. `None` marks a corrupt seat.
pub struct Net {
    pub chain: Arc<Chain>,
    pub nodes: Vec<Option<Node>>,
    pub log: Vec<(Seat, Msg)>,
    delivered: BTreeSet<(usize, Seat)>,
}

impl Net {
    pub fn new(chain: Arc<Chain>, nodes: Vec<Option<Node>>) -> Self {
        Self {
            chain,
            nodes,
            log: vec![],
            delivered: BTreeSet::new(),
        }
    }

    fn append(&mut self, from: Seat, msgs: Vec<Msg>) {
        self.log.extend(msgs.into_iter().map(|m| (from, m)));
    }

    /// Every honest node enters round 0 of its current height.
    pub fn start(&mut self) {
        for seat in 0..self.nodes.len() {
            if let Some(node) = &mut self.nodes[seat] {
                let out = node.start_round(0);
                self.append(seat as Seat, out);
            }
        }
    }

    /// Log a message for a corrupt seat. Returns its index.
    pub fn inject(&mut self, from: Seat, msg: Msg) -> usize {
        assert!(
            self.nodes[from as usize].is_none(),
            "only corrupt seats inject"
        );
        self.log.push((from, msg));
        self.log.len() - 1
    }

    /// Deliver logged message `idx` to honest node `to`, once.
    pub fn deliver(&mut self, idx: usize, to: Seat) {
        if !self.delivered.insert((idx, to)) {
            return;
        }
        let msg = self.log[idx].1.clone();
        if let Some(node) = &mut self.nodes[to as usize] {
            let out = node.handle(&msg);
            self.append(to, out);
        }
    }

    pub fn timeout(&mut self, seat: Seat, t: Timeout) {
        if let Some(node) = &mut self.nodes[seat as usize] {
            let out = node.timeout(t);
            self.append(seat, out);
        }
    }

    /// Deliver every logged message that satisfies `pick` to every seat in `to`.
    pub fn deliver_where(&mut self, to: &[Seat], pick: impl Fn(Seat, &Msg) -> bool) {
        let mut idx = 0;
        while idx < self.log.len() {
            if pick(self.log[idx].0, &self.log[idx].1) {
                for &seat in to {
                    self.deliver(idx, seat);
                }
            }
            idx += 1;
        }
    }

    /// Deliver everything to everyone until nothing is pending.
    pub fn flood(&mut self) {
        let all: Vec<Seat> = (0..self.nodes.len() as Seat).collect();
        self.deliver_where(&all, |_, _| true);
    }

    pub fn honest(&self) -> impl Iterator<Item = &Node> {
        self.nodes.iter().flatten()
    }

    /// Every signed release in the log for this pool slot.
    pub fn releases(&self, pool: &PoolPublic, slot: usize) -> Vec<SignedRelease> {
        self.log
            .iter()
            .filter_map(|(_, m)| match m {
                Msg::Release(r) if r.rel.pool == pool.setup.id && r.rel.slot as usize == slot => {
                    Some(r.clone())
                }
                _ => None,
            })
            .collect()
    }
}
