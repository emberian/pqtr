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

pub struct Chain {
    pub chain_id: u64,
    pub roster: Vec<VerifyKey>,
}

impl Chain {
    pub fn n(&self) -> usize {
        self.roster.len()
    }

    pub fn f(&self) -> usize {
        (self.n() - 1) / 3
    }

    /// n - f: two quorums share more than f seats for every n.
    pub fn quorum(&self) -> usize {
        self.n() - self.f()
    }

    pub fn proposer(&self, height: u64, round: u32) -> Seat {
        ((height + round as u64) % self.n() as u64) as Seat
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

impl Block {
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
            && self.layer.as_ref().is_none_or(Layer::well_formed)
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
            && chain.roster[self.seat as usize].verify(
                &Self::digest(self.round, &self.block, self.valid_round),
                &self.sig,
            )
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
        let mut seats = BTreeSet::new();
        self.votes.iter().all(|v| {
            v.kind == VoteKind::Precommit
                && v.height == self.height
                && v.round == self.round
                && v.block == Some(self.block)
                && v.verify(chain)
                && seats.insert(v.seat)
        }) && seats.len() >= chain.quorum()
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
    slot.chain_id == block.chain_id
        && slot.round == block.height
        && (slot.outcome == block.outcome || slot.outcome == OUTCOME_ANY)
}

fn release_signed(pools: &[Arc<PoolPublic>], r: &SignedRelease) -> Option<pqtr_core::Slot> {
    let p = pool_of(pools, r)?;
    p.setup.roster[r.rel.seat as usize]
        .verify(&r.rel.digest(), &r.sig)
        .then(|| p.setup.slots[r.rel.slot as usize])
}

impl Evidence {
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
                let slot = release_signed(pools, release)?;
                let realised = slot.outcome == block.outcome || slot.outcome == OUTCOME_ANY;
                (slot.chain_id == chain.chain_id
                    && cert.decides(chain, block)
                    && block.height == slot.round
                    && (release.rel.block != cert.block || !realised))
                    .then_some(release.rel.seat)
            }
            Evidence::EarlyRelease {
                release,
                block,
                cert,
            } => {
                let slot = release_signed(pools, release)?;
                (slot.chain_id == chain.chain_id
                    && cert.decides(chain, block)
                    && block.height <= slot.round
                    && block.carried.contains(&release.rel.digest()))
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
        for s in decode_vote_shares(&opened.payload).unwrap_or_default() {
            let Some(p) = pools.iter().position(|p| p.setup.id == s.pool) else {
                continue;
            };
            let slot = s.slot as usize;
            match pools[p].setup.slots.get(slot) {
                Some(named) if !realises(block, named) => out.evidence.push(Evidence::WrongLayer {
                    vote: (*vote).clone(),
                    block: block.clone(),
                    key: opened.key,
                }),
                Some(_) if verify_share(&pools[p], slot, seat, &s.share, &s.salt, &s.path).is_ok() => {
                    shares.entry((p, slot)).or_default().insert(seat, s.share);
                }
                _ => {}
            }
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
    proposals: BTreeMap<u32, Proposal>,
    blocks: BTreeMap<Hash, Block>,
    /// Every distinct signed vote, by seat. A seat that signs two values in
    /// a round counts for both, as in the algorithm's message sets; that
    /// keeps a lock provable to everyone, and the pair is evidence.
    votes: BTreeMap<(VoteKind, u32), BTreeMap<Seat, Vec<Vote>>>,
    polka_handled: BTreeSet<u32>,
    prevote_timer: bool,
    precommit_timer: bool,
    pub decided: BTreeMap<u64, (Block, Cert)>,
    /// Signed releases seen, by digest.
    pub releases: BTreeMap<Hash, SignedRelease>,
    pub evidence: Vec<Evidence>,
    /// Messages for heights this node has not reached.
    future: Vec<Msg>,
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
            proposals: BTreeMap::new(),
            blocks: BTreeMap::new(),
            votes: BTreeMap::new(),
            polka_handled: BTreeSet::new(),
            prevote_timer: false,
            precommit_timer: false,
            decided: BTreeMap::new(),
            releases: BTreeMap::new(),
            evidence: vec![],
            future: vec![],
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
        for (i, slot) in past {
            match self.decided.get(&slot.round) {
                Some((block, cert)) if realises(block, &slot) => {
                    if let Some(r) = book.release(&self.key, i, cert.block, cert.digest()) {
                        self.releases.insert(r.rel.digest(), r.clone());
                        out.push(Msg::Release(r));
                    }
                }
                _ => book.erase(i),
            }
        }
        self.pools.push(pool);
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
            self.proposals
                .iter()
                .map(|(r, p)| (*r, p.block.hash()[0], p.valid_round))
                .collect::<Vec<_>>(),
        )
    }

    fn count(&self, kind: VoteKind, round: u32, block: Option<Hash>) -> usize {
        self.votes.get(&(kind, round)).map_or(0, |m| {
            m.values()
                .filter(|vs| vs.iter().any(|v| v.block == block))
                .count()
        })
    }

    fn count_any(&self, kind: VoteKind, round: u32) -> usize {
        self.votes.get(&(kind, round)).map_or(0, |m| m.len())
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
        self.votes
            .entry((kind, self.round))
            .or_default()
            .entry(self.seat)
            .or_default()
            .push(v.clone());
        out.push(Msg::Vote(v));
    }

    /// What the precommit for `block` in the current round carries: this
    /// node's seed of the round, and its shares of the slots the block
    /// realises under its sealing key of the round. The seed goes out even
    /// when the node holds no share, because the others' keys need it.
    fn layer_for(&self, block: &Block) -> Option<Layer> {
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
        self.round_book
            .as_ref()?
            .layer(&bind, &encode_vote_shares(&shares))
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
        let (block, valid_round) = match self.valid {
            Some((r, id)) => (self.blocks[&id].clone(), r as i64),
            None => {
                // One release per seat and slot, and only one that verifies:
                // at most n digests per slot of the height.
                let mut first = BTreeSet::new();
                let carried = self
                    .releases
                    .iter()
                    .filter(|(_, r)| self.release_round(r) == Some(self.height - 1))
                    .filter(|(_, r)| {
                        pool_of(&self.pools, r).is_some_and(|p| verify_release(p, r).is_ok())
                            && first.insert((r.rel.pool, r.rel.slot, r.rel.seat))
                    })
                    .map(|(d, _)| *d)
                    .collect();
                let block = Block {
                    chain_id: self.chain.chain_id,
                    height: self.height,
                    parent: self.prev,
                    outcome: self.outcome,
                    carried,
                    nonce: (self.seat as u64) << 32 | round as u64,
                };
                (block, -1)
            }
        };
        let p = Proposal::sign(&self.key, self.seat, round, block, valid_round);
        self.blocks.insert(p.block.hash(), p.block.clone());
        self.proposals.insert(round, p.clone());
        out.push(Msg::Proposal(p));
    }

    fn release_round(&self, r: &SignedRelease) -> Option<u64> {
        Some(pool_of(&self.pools, r)?.setup.slots[r.rel.slot as usize].round)
    }

    pub fn handle(&mut self, msg: &Msg) -> Vec<Msg> {
        let mut out = vec![];
        self.absorb(msg, &mut out);
        self.progress(&mut out);
        out
    }

    fn absorb(&mut self, msg: &Msg, out: &mut Vec<Msg>) {
        let height = match msg {
            Msg::Proposal(p) => p.block.height,
            Msg::Vote(v) => v.height,
            Msg::Decided { block, .. } => block.height,
            Msg::Release(_) => self.height,
        };
        if height > self.height {
            // Kept until this node reaches that height.
            self.future.push(msg.clone());
            return;
        }
        match msg {
            Msg::Proposal(p) => {
                if p.block.height == self.height
                    && p.verify(&self.chain)
                    && !self.proposals.contains_key(&p.round)
                {
                    self.blocks.insert(p.block.hash(), p.block.clone());
                    self.proposals.insert(p.round, p.clone());
                }
            }
            Msg::Vote(v) => {
                if v.height == self.height && v.verify(&self.chain) {
                    let seen = self
                        .votes
                        .entry((v.kind, v.round))
                        .or_default()
                        .entry(v.seat)
                        .or_default();
                    if seen
                        .iter()
                        .all(|old| old.block != v.block || old.layer != v.layer)
                    {
                        if let Some(old) = seen.first() {
                            self.evidence
                                .push(Evidence::DoubleVote(old.clone(), v.clone()));
                        }
                        seen.push(v.clone());
                    }
                }
            }
            Msg::Decided { block, cert } => {
                if block.height == self.height
                    && block.parent == self.prev
                    && cert.decides(&self.chain, block)
                {
                    self.decide(block.clone(), cert.clone(), out);
                }
            }
            Msg::Release(r) => self.on_release(r),
        }
    }

    fn on_release(&mut self, r: &SignedRelease) {
        let Some(slot) = release_signed(&self.pools, r) else {
            return;
        };
        if self.releases.insert(r.rel.digest(), r.clone()).is_some() {
            return;
        }
        let bad = Evidence::BadRelease(r.clone());
        if bad.verify(&self.chain, &self.pools).is_some() {
            self.evidence.push(bad);
        }
        let found: Vec<Evidence> = self
            .decided
            .range(..=slot.round)
            .flat_map(|(_, (block, cert))| {
                [
                    Evidence::LosingRelease {
                        release: r.clone(),
                        block: block.clone(),
                        cert: cert.clone(),
                    },
                    Evidence::EarlyRelease {
                        release: r.clone(),
                        block: block.clone(),
                        cert: cert.clone(),
                    },
                ]
            })
            .filter(|ev| ev.verify(&self.chain, &self.pools).is_some())
            .collect();
        self.evidence.extend(found);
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
                self.enter_round(self.round + 1, &mut out)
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
            // Line 55: f+1 seats are in a later round.
            let ahead = self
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
            if let Some((r, _)) = ahead {
                self.enter_round(r, out);
                continue;
            }
            let round = self.round;
            let proposal = self.proposals.get(&round).cloned();
            if let (Step::Propose, Some(p)) = (self.step, &proposal) {
                let id = p.block.hash();
                let ok = self.block_ok(&p.block);
                if p.valid_round == -1 {
                    // Line 22.
                    let vote = ok && self.locked.is_none_or(|(_, b)| b == id);
                    self.vote(VoteKind::Prevote, vote.then_some(id), out);
                    self.step = Step::Prevote;
                    continue;
                }
                let vr = p.valid_round;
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
            if let Some(p) = &proposal {
                let id = p.block.hash();
                if self.step >= Step::Prevote
                    && self.block_ok(&p.block)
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
                        let layer = self.layer_for(&p.block);
                        self.vote_with_layer(VoteKind::Precommit, Some(id), layer, out);
                        self.step = Step::Precommit;
                    }
                    self.valid = Some((round, id));
                    continue;
                }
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
            let decision = self.proposals.iter().find_map(|(r, p)| {
                let id = p.block.hash();
                (self.block_ok(&p.block) && self.count(VoteKind::Precommit, *r, Some(id)) >= quorum)
                    .then(|| {
                        let votes = self.votes[&(VoteKind::Precommit, *r)]
                            .values()
                            .filter_map(|vs| vs.iter().find(|v| v.block == Some(id)).cloned())
                            .collect();
                        (
                            p.block.clone(),
                            Cert {
                                height: self.height,
                                round: *r,
                                block: id,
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
    /// height's rounds are destroyed.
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
        let found: Vec<Evidence> = fast
            .evidence
            .into_iter()
            .filter(|ev| ev.verify(&self.chain, &self.pools).is_some())
            .collect();
        self.evidence.extend(found);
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
                        self.releases.insert(r.rel.digest(), r.clone());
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
        // Releases already seen are now judged against the decision.
        let found: Vec<Evidence> = self
            .releases
            .values()
            .flat_map(|r| {
                [
                    Evidence::LosingRelease {
                        release: r.clone(),
                        block: block.clone(),
                        cert: cert.clone(),
                    },
                    Evidence::EarlyRelease {
                        release: r.clone(),
                        block: block.clone(),
                        cert: cert.clone(),
                    },
                ]
            })
            .filter(|ev| ev.verify(&self.chain, &self.pools).is_some())
            .collect();
        self.evidence.extend(found);
        self.decided.insert(block.height, (block, cert));
        self.height += 1;
        self.prev = id;
        self.locked = None;
        self.valid = None;
        self.proposals.clear();
        self.blocks.clear();
        self.votes.clear();
        self.polka_handled.clear();
        self.enter_round(0, out);
        for m in std::mem::take(&mut self.future) {
            self.absorb(&m, out);
        }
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
                .proposals
                .iter()
                .map(|(r, p)| (*r, p.block.hash(), p.valid_round))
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
