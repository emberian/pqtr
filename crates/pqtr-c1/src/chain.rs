//! The chain's state: Prep sessions, pools, their assignment to decided heights, the release
//! budget and the agreed keys (`docs/c1/v2/consistency-liveness.md` §2.7, Rules 1 to 5).
//!
//! [`ChainState`] is a deterministic function of a [`Genesis`] and the decided blocks, applied in
//! order. A validator computes it from blocks it has decided and from nothing else, so two
//! honest validators that have applied the same number of blocks hold the same state.
//!
//! - Rule 1: Prep sessions are numbered; a number is the `pool` of its [`PoolRecord`] and is
//!   used once.
//! - Rule 2: a session has four rounds of [`ChainParams::round`] blocks. A transcript message
//!   counts only if its block is within the round's deadline. At the close the qualified set is
//!   computed and never changes.
//! - Rule 3: every decided height demands a pool; ready pools are assigned first come first
//!   served; a height whose key is not on chain [`ChainParams::retry`] blocks after its last
//!   assignment demands another. Assignments are counted, and none is made at or above the
//!   release budget.
//! - Rule 4: sessions are opened while the stock is below the target plus the waiting demands.
//! - Rule 5: the first valid `Done(h, key)` in a block is the key of `id_h` for every reader.

use crate::consensus::Block;
use crate::dealing::{
    self, Answer, Complaint, ComplaintKind, DealHeader, DealerVerdict, DealingSpec,
};
use crate::ibe::{IdentityKey, Mpk};
use crate::msg::{Hasher, Roster, Signed};
use crate::params::{Mechanism, Setup};
use crate::release::{self, PoolRecord, PostedKey};
use crate::ring::RingCtx;
use crate::shamir::ShamirCtx;
use crate::v3s::{SessionId, SessionKind};
use pqtr_core::Hash;
use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

/// The chain's parameters (consistency-liveness.md §2.7). They are not derived from measured
/// delays: a deployment sets them from its own delivery and inclusion bounds (§2.9, (SG)).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainParams {
    /// `R`: blocks per round of a Prep session. A session opened at block `o` closes at
    /// `o + 4R`. A round must outlast delivery plus inclusion; in a simulation with no block
    /// interval that is two blocks (a header submitted while block `o` is applied cannot be in
    /// block `o + 1`, whose proposal already exists).
    pub round: u64,
    /// `W`: target stock of ready pools. `W >= 4R + 1` keeps a ready pool at every block in
    /// the steady state; with `W = 0` pools are dealt on demand.
    pub stock: u64,
    /// `m >= 1`: most sessions opened at one block.
    pub open_per_block: u64,
    /// `T`: blocks after an assignment before the height demands another pool.
    pub retry: u64,
}

impl ChainParams {
    /// The values a [`Setup`] starts with: the shortest round the simulator admits, pools on
    /// demand, and a retry after eight blocks.
    pub const DEFAULT: Self = Self {
        round: 2,
        stock: 0,
        open_per_block: 1,
        retry: 8,
    };
}

/// The identifier of Prep session `number` (Rule 1): what its headers, complaints and envelopes
/// are bound to.
pub fn session_id(setup: &Setup, number: u64) -> SessionId {
    SessionId {
        kind: SessionKind::Prep,
        chain: setup.chain_id,
        epoch: setup.epoch,
        pool: number,
    }
}

/// A transaction. A block's validity does not depend on its transactions: one that is not
/// valid when its block is applied changes nothing.
#[derive(Clone, Debug)]
pub enum Tx {
    Header(Arc<Signed<DealHeader>>),
    Complaint(Arc<Signed<Complaint>>),
    Answer(Arc<Signed<Answer>>),
    /// Rule 5: a valid key for the identity of a decided height.
    Done(Arc<PostedKey>),
}

impl Tx {
    pub fn digest(&self) -> Hash {
        match self {
            Tx::Header(m) => Hasher::new(b"c1v2/tx-header").hash(&m.digest()).finish(),
            Tx::Complaint(m) => Hasher::new(b"c1v2/tx-complaint").hash(&m.digest()).finish(),
            Tx::Answer(m) => Hasher::new(b"c1v2/tx-answer").hash(&m.digest()).finish(),
            Tx::Done(k) => Hasher::new(b"c1v2/tx-done")
                .u64(k.height)
                .bytes(&k.id)
                .bytes(&k.bytes)
                .finish(),
        }
    }

    /// The session number of a dealing transaction.
    pub fn session(&self) -> Option<u64> {
        match self {
            Tx::Header(m) => Some(m.body.session.pool),
            Tx::Complaint(m) => Some(m.body.session.pool),
            Tx::Answer(m) => Some(m.body.envelope.session.pool),
            Tx::Done(_) => None,
        }
    }
}

/// An open Prep session: its transcript so far.
#[derive(Clone, Debug)]
pub struct Session {
    pub number: u64,
    /// `o`: the block at which the chain opened it.
    pub opened: u64,
    /// The first header of each dealer.
    pub headers: BTreeMap<usize, Arc<Signed<DealHeader>>>,
    pub complaints: Vec<Arc<Signed<Complaint>>>,
    pub answers: Vec<Arc<Signed<Answer>>>,
    /// Dealers already reported for two different headers.
    two_headers: Vec<usize>,
}

/// A pool that exists: its record, final, and the headers of its qualified dealers (what a
/// validator checks a late envelope against, Rule 7).
#[derive(Clone, Debug)]
pub struct Pool {
    pub record: PoolRecord,
    pub headers: BTreeMap<usize, Arc<Signed<DealHeader>>>,
}

/// `asg(h, k)`: the pool of attempt `k` of height `h`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Assignment {
    pub pool: u64,
    /// `A`: the block at which the assignment was made.
    pub at: u64,
    /// `u`: the number of this assignment under the master key, counted from 0. It is below
    /// the release budget.
    pub number: u64,
}

/// The state before the first block.
#[derive(Clone, Debug)]
pub struct Genesis {
    /// Height of the first block.
    pub base: u64,
    /// The first session number the chain will open. Every session that ran before the first
    /// block has a smaller number, whether it left a pool or not.
    pub first_session: u64,
    /// Pools of the sessions that ran before the first block, in the order they are assigned.
    pub stock: Vec<Pool>,
    /// Identities are a function of the height alone ([`release::slot_identity`]).
    pub slot_identities: bool,
}

/// What applying one block changed.
#[derive(Clone, Debug)]
pub enum ChainEvent {
    Opened {
        session: u64,
    },
    /// The session's close (Rule 2): the verdict on every dealer with a header in the
    /// transcript, and the record if the pool exists.
    Closed {
        session: u64,
        verdicts: BTreeMap<usize, DealerVerdict>,
        record: Option<PoolRecord>,
    },
    Assigned {
        height: u64,
        attempt: u32,
        pool: u64,
    },
    Done {
        height: u64,
    },
    /// Two different headers of one dealer for one session, both in blocks.
    TwoHeaders(Arc<Signed<DealHeader>>, Arc<Signed<DealHeader>>),
}

/// What the state function reads besides the blocks. `mpk` judges `Done`: a validator without
/// a master key cannot evaluate the function and applies no block (two validators with
/// different `done` sets would assign one pool to two heights).
pub struct ChainCtx<'a> {
    pub ring: &'a RingCtx,
    pub shamir: &'a ShamirCtx,
    pub roster: &'a Roster,
    pub mpk: &'a Mpk,
}

#[derive(Clone, Debug)]
pub struct ChainState {
    setup: Setup,
    slot_identities: bool,
    next: u64,
    next_session: u64,
    open: BTreeMap<u64, Session>,
    pools: BTreeMap<u64, Pool>,
    ready: VecDeque<u64>,
    demand: VecDeque<(u64, u32)>,
    asg: BTreeMap<(u64, u32), Assignment>,
    /// The attempt each assigned pool belongs to. A pool is assigned once.
    by_pool: BTreeMap<u64, (u64, u32)>,
    /// Attempts by the block of their assignment, for the retry rule.
    assigned_at: BTreeMap<u64, Vec<(u64, u32)>>,
    used: u64,
    done: BTreeMap<u64, (Arc<PostedKey>, IdentityKey)>,
    /// `id_h` of the decided heights that are not done.
    ids: BTreeMap<u64, Vec<u8>>,
}

impl ChainState {
    pub fn new(setup: Setup, genesis: &Genesis) -> Self {
        let mut pools = BTreeMap::new();
        let mut ready = VecDeque::new();
        for p in &genesis.stock {
            assert!(
                p.record.pool < genesis.first_session,
                "a stock pool has a session number of the past"
            );
            if pools.insert(p.record.pool, p.clone()).is_none() {
                ready.push_back(p.record.pool);
            }
        }
        Self {
            setup,
            slot_identities: genesis.slot_identities,
            next: genesis.base,
            next_session: genesis.first_session,
            open: BTreeMap::new(),
            pools,
            ready,
            demand: VecDeque::new(),
            asg: BTreeMap::new(),
            by_pool: BTreeMap::new(),
            assigned_at: BTreeMap::new(),
            used: 0,
            done: BTreeMap::new(),
            ids: BTreeMap::new(),
        }
    }

    /// Height of the next block to apply.
    pub fn next_height(&self) -> u64 {
        self.next
    }

    /// The number the next opened session gets.
    pub fn next_session(&self) -> u64 {
        self.next_session
    }

    pub fn session(&self, number: u64) -> Option<&Session> {
        self.open.get(&number)
    }

    pub fn open_sessions(&self) -> impl Iterator<Item = &Session> {
        self.open.values()
    }

    pub fn pool(&self, pool: u64) -> Option<&Pool> {
        self.pools.get(&pool)
    }

    pub fn ready(&self) -> impl Iterator<Item = u64> + '_ {
        self.ready.iter().copied()
    }

    pub fn demand(&self) -> impl Iterator<Item = (u64, u32)> + '_ {
        self.demand.iter().copied()
    }

    /// Assignments made under the master key so far (`used`).
    pub fn used(&self) -> u64 {
        self.used
    }

    /// `asg(height, k)` for the `k` whose pool is `pool`, if the chain assigned `pool` to
    /// `height`.
    pub fn assignment(&self, height: u64, pool: u64) -> Option<&Assignment> {
        let key = self.by_pool.get(&pool).filter(|(h, _)| *h == height)?;
        self.asg.get(key)
    }

    /// Every pool the chain has assigned so far.
    pub fn assigned_pools(&self) -> impl Iterator<Item = u64> + '_ {
        self.by_pool.keys().copied()
    }

    /// The height the chain assigned `pool` to.
    pub fn height_of_pool(&self, pool: u64) -> Option<u64> {
        self.by_pool.get(&pool).map(|(h, _)| *h)
    }

    /// The attempts of `height`, in order.
    pub fn attempts(&self, height: u64) -> impl Iterator<Item = (u32, &Assignment)> {
        self.asg
            .range((height, 0)..=(height, u32::MAX))
            .map(|((_, k), a)| (*k, a))
    }

    pub fn is_done(&self, height: u64) -> bool {
        self.done.contains_key(&height)
    }

    /// Rule 5: the key of `id_height` for every reader of the chain.
    pub fn done_key(&self, height: u64) -> Option<&IdentityKey> {
        self.done.get(&height).map(|(_, k)| k)
    }

    pub fn done_posted(&self, height: u64) -> Option<&Arc<PostedKey>> {
        self.done.get(&height).map(|(p, _)| p)
    }

    /// The identity of a decided height that is not done.
    pub fn identity(&self, height: u64) -> Option<&[u8]> {
        self.ids.get(&height).map(|v| v.as_slice())
    }

    /// Whether `tx` could still change the state if a later block carried it. A validator keeps
    /// only such transactions in its pool of pending ones. (A transaction that passes may still
    /// change nothing: the signature and the key are checked when the block is applied.)
    pub fn admits(&self, tx: &Tx) -> bool {
        let p = &self.setup.chain;
        let h = self.next;
        match tx {
            Tx::Header(m) => self
                .open
                .get(&m.body.session.pool)
                .is_some_and(|s| h <= s.opened + p.round && !s.headers.contains_key(&m.signer)),
            Tx::Complaint(m) => self.open.get(&m.body.session.pool).is_some_and(|s| {
                let deadline = match m.body.kind {
                    ComplaintKind::Missing | ComplaintKind::KeyMismatch => s.opened + 2 * p.round,
                    ComplaintKind::Open { .. } => s.opened + 4 * p.round,
                };
                h <= deadline && !s.complaints.iter().any(|c| c.digest() == m.digest())
            }),
            Tx::Answer(m) => self
                .open
                .get(&m.body.envelope.session.pool)
                .is_some_and(|s| {
                    h <= s.opened + 3 * p.round
                        && !s.answers.iter().any(|a| a.digest() == m.digest())
                }),
            Tx::Done(k) => self.ids.get(&k.height).is_some_and(|id| *id == k.id),
        }
    }

    fn apply_tx(&mut self, ctx: &ChainCtx, height: u64, tx: &Tx, events: &mut Vec<ChainEvent>) {
        let p = self.setup.chain;
        let n = self.setup.n;
        match tx {
            // Rule 2: a header counts in a block of height at most o + R, the first of its
            // dealer. A second, different one is evidence against the dealer, in whatever block
            // of the session it appears.
            Tx::Header(m) => {
                let number = m.body.session.pool;
                let spec_session = session_id(&self.setup, number);
                let Some(s) = self.open.get_mut(&number) else {
                    return;
                };
                if m.body.session != spec_session
                    || m.body.dealer != m.signer
                    || !self.setup.committee(number).contains(&m.signer)
                    || !m.verify(ctx.roster)
                {
                    return;
                }
                match s.headers.get(&m.signer) {
                    None => {
                        if height <= s.opened + p.round {
                            s.headers.insert(m.signer, m.clone());
                        }
                    }
                    Some(first) => {
                        if first.digest() != m.digest() && !s.two_headers.contains(&m.signer) {
                            s.two_headers.push(m.signer);
                            events.push(ChainEvent::TwoHeaders(first.clone(), m.clone()));
                        }
                    }
                }
            }
            // A `Missing` complaint counts up to o + 2R, an `Open` complaint up to the close.
            Tx::Complaint(m) => {
                let number = m.body.session.pool;
                let spec_session = session_id(&self.setup, number);
                let Some(s) = self.open.get_mut(&number) else {
                    return;
                };
                let deadline = match m.body.kind {
                    ComplaintKind::Missing | ComplaintKind::KeyMismatch => s.opened + 2 * p.round,
                    ComplaintKind::Open { .. } => s.opened + 4 * p.round,
                };
                if height > deadline
                    || m.body.session != spec_session
                    || m.body.complainer != m.signer
                    || m.signer >= n
                    || !m.verify(ctx.roster)
                {
                    return;
                }
                let d = m.digest();
                if !s.complaints.iter().any(|c| c.digest() == d) {
                    s.complaints.push(m.clone());
                }
            }
            // An answer counts up to o + 3R.
            Tx::Answer(m) => {
                let number = m.body.envelope.session.pool;
                let spec_session = session_id(&self.setup, number);
                let Some(s) = self.open.get_mut(&number) else {
                    return;
                };
                if height > s.opened + 3 * p.round
                    || m.body.envelope.session != spec_session
                    || m.body.envelope.dealer != m.signer
                    || !m.verify(ctx.roster)
                {
                    return;
                }
                let d = m.digest();
                if !s.answers.iter().any(|a| a.digest() == d) {
                    s.answers.push(m.clone());
                }
            }
            // Rule 5: valid iff the height is decided (an earlier block), not done, and the key
            // passes `KeyValid` for its identity.
            Tx::Done(k) => {
                // `ids` holds the heights that are decided and not done.
                if self.ids.get(&k.height).is_none_or(|id| *id != k.id) {
                    return;
                }
                if let Some(key) = k.verify(&self.setup, ctx.ring, ctx.mpk) {
                    self.done.insert(k.height, (k.clone(), key));
                    self.ids.remove(&k.height);
                    events.push(ChainEvent::Done { height: k.height });
                }
            }
        }
    }

    /// Rule 2, the close: judge every dealer on the transcript. The pool exists iff at least
    /// `f + 1` dealers qualify, and its record is final.
    fn close(&mut self, ctx: &ChainCtx, s: Session, events: &mut Vec<ChainEvent>) {
        let spec = DealingSpec::prep(&self.setup, s.number);
        let mut verdicts = BTreeMap::new();
        for (&dealer, header) in &s.headers {
            let against: Vec<Arc<Signed<Complaint>>> = s
                .complaints
                .iter()
                .filter(|c| c.body.dealer == dealer)
                .cloned()
                .collect();
            let by: Vec<Arc<Signed<Answer>>> = s
                .answers
                .iter()
                .filter(|a| a.signer == dealer)
                .cloned()
                .collect();
            let verdict =
                dealing::judge_dealer(&spec, ctx.shamir, ctx.roster, header, &against, &by);
            verdicts.insert(dealer, verdict);
        }
        let qualified: Vec<usize> = verdicts
            .iter()
            .filter(|(_, v)| v.qualified)
            .map(|(j, _)| *j)
            .collect();
        let record = (qualified.len() >= self.setup.prep_min_qualified()).then(|| PoolRecord {
            pool: s.number,
            qualified: qualified.clone(),
        });
        if let Some(record) = &record {
            let headers = s
                .headers
                .into_iter()
                .filter(|(j, _)| qualified.contains(j))
                .collect();
            self.pools.insert(
                s.number,
                Pool {
                    record: record.clone(),
                    headers,
                },
            );
            self.ready.push_back(s.number);
        }
        events.push(ChainEvent::Closed {
            session: s.number,
            verdicts,
            record,
        });
    }

    /// Apply the block of height [`Self::next_height`].
    pub fn apply(&mut self, ctx: &ChainCtx, block: &Block) -> Vec<ChainEvent> {
        assert_eq!(block.height, self.next, "blocks are applied in order");
        let height = block.height;
        let p = self.setup.chain;
        let budget = self.setup.release_budget();
        let mut events = Vec::new();
        for tx in &block.txs {
            self.apply_tx(ctx, height, tx, &mut events);
        }
        // Rule 2: the sessions whose last round ends with this block.
        let closing: Vec<u64> = self
            .open
            .values()
            .filter(|s| s.opened + 4 * p.round == height)
            .map(|s| s.number)
            .collect();
        for number in closing {
            let s = self.open.remove(&number).expect("listed above");
            self.close(ctx, s, &mut events);
        }
        // Rule 3: this height demands a pool; so does every height that is not done T blocks
        // after its latest assignment. (An attempt assigned at block A is the height's latest
        // at block A + T: the next one is asked for only here.)
        let id = if self.slot_identities {
            release::slot_identity(&self.setup, height)
        } else {
            release::identity(&self.setup, height, &block.outcome())
        };
        self.ids.insert(height, id);
        self.demand.push_back((height, 1));
        let retry = self.setup.mech.on(Mechanism::RetryPool);
        if let Some(at) = height.checked_sub(p.retry).filter(|_| retry) {
            for (h, k) in self.assigned_at.remove(&at).unwrap_or_default() {
                self.demand.push_back((h, k + 1));
            }
        }
        // A demand of a height that is done needs no pool: it leaves the queue, whether it
        // joined just now or has been waiting.
        self.demand.retain(|(h, _)| !self.done.contains_key(h));
        // No assignment is made once `used` has reached the budget: what waits then waits for
        // the next key.
        loop {
            if self.used >= budget || self.ready.is_empty() || self.demand.is_empty() {
                break;
            }
            let (h, k) = self.demand.pop_front().expect("checked");
            let pool = self.ready.pop_front().expect("checked");
            self.asg.insert(
                (h, k),
                Assignment {
                    pool,
                    at: height,
                    number: self.used,
                },
            );
            self.by_pool.insert(pool, (h, k));
            self.assigned_at.entry(height).or_default().push((h, k));
            self.used += 1;
            events.push(ChainEvent::Assigned {
                height: h,
                attempt: k,
                pool,
            });
        }
        // Rule 4: open sessions, at most m, while the stock is below the target plus the
        // waiting demands; none that could never be assigned under this master key.
        let mut opened = 0;
        while opened < p.open_per_block.max(1) {
            let stock = (self.open.len() + self.ready.len()) as u64;
            if self.used + stock >= budget || stock >= p.stock + self.demand.len() as u64 {
                break;
            }
            let number = self.next_session;
            self.next_session += 1;
            self.open.insert(
                number,
                Session {
                    number,
                    opened: height,
                    headers: BTreeMap::new(),
                    complaints: Vec::new(),
                    answers: Vec::new(),
                    two_headers: Vec::new(),
                },
            );
            events.push(ChainEvent::Opened { session: number });
            opened += 1;
        }
        self.next = height + 1;
        events
    }
}
