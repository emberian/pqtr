//! Execution harness: `n` [`Validator`] objects, a broadcast channel for the dealing sessions, a
//! message queue whose delivery order the caller controls, and the adversary's interface.
//!
//! Corrupt validators are also `Validator` objects ("puppets"). The adversary reads their whole
//! state, signs with their keys, rewrites or drops anything they would send, and injects any
//! message under their names. It has no access to honest validators' keys: every signature in an
//! injected message is made with a corrupt key or is not a valid signature.
//!
//! Delivery is reliable and its order is arbitrary: [`Sim::deliver_where`] and
//! [`Sim::fire_timers_where`] let a test play any schedule; [`Sim::run`] plays the synchronous
//! one and [`Sim::run_random`] a random one.
//!
//! Every validator writes its records to a [`MemStore`] ([`Sim::stores`]). A test can stop a
//! validator ([`Sim::kill`]: what it sent is on the wire, what is sent to it is lost), make it
//! die right after a chosen record is written ([`MemStore::crash_after`]: the messages of that
//! call never leave), and start it again from its store ([`Sim::restart`]).

use crate::chain::{Genesis, Pool, Tx};
use crate::consensus::{Timeout, VoteKind};
use crate::dealing::{
    self, Answer, Complaint, DealHeader, DealerVerdict, DealingSpec, Dealt, Envelope,
};
use crate::gauss::ShakeRng;
use crate::msg::{Roster, Signable, Signed, ValidatorKeys, trusted_setup};
use crate::params::Setup;
use crate::release::{PoolRecord, SharePoint, VkMsg};
use crate::ring::RingCtx;
use crate::shamir::{DecodeError, ShamirCtx};
use crate::store::{Key, MemStore, Store};
use crate::v3s;
use crate::validator::{DkgError, Evidence, Extension, NetMsg, Out, Validator};
use pqtr_core::{keccak, sig};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Run `f` on every item, on up to `threads` threads, and collect the results in order.
pub fn par_map_mut<T: Send, R: Send>(
    items: &mut [T],
    threads: usize,
    f: impl Fn(usize, &mut T) -> R + Sync,
) -> Vec<R> {
    let threads = threads.max(1).min(items.len().max(1));
    if threads == 1 {
        return items.iter_mut().enumerate().map(|(i, t)| f(i, t)).collect();
    }
    let chunk = items.len().div_ceil(threads);
    let f = &f;
    let mut out: Vec<Vec<R>> = Vec::new();
    std::thread::scope(|scope| {
        let handles: Vec<_> = items
            .chunks_mut(chunk)
            .enumerate()
            .map(|(c, part)| {
                scope.spawn(move || {
                    part.iter_mut()
                        .enumerate()
                        .map(|(i, t)| f(c * chunk + i, t))
                        .collect::<Vec<R>>()
                })
            })
            .collect();
        for h in handles {
            out.push(h.join().expect("worker thread"));
        }
    });
    out.into_iter().flatten().collect()
}

pub fn default_threads() -> usize {
    if let Some(n) = std::env::var("C1_THREADS")
        .ok()
        .and_then(|v| v.parse().ok())
    {
        return n;
    }
    std::thread::available_parallelism()
        .map(|n| n.get() / 2)
        .unwrap_or(1)
        .clamp(1, 6)
}

#[derive(Clone, Debug)]
pub struct InFlight {
    pub seq: u64,
    pub from: usize,
    pub to: usize,
    pub msg: NetMsg,
}

#[derive(Clone, Debug)]
pub enum Event {
    Emit { from: usize, msg: NetMsg },
    Deliver { from: usize, to: usize, msg: NetMsg },
    Timer { at: usize, timeout: Timeout },
}

/// What the adversary may rewrite in a dealing session. Each hook sees the corrupt validator's
/// keys and the honestly computed output of its puppet, after the honest validators' broadcast
/// messages of the same round exist (a rushing adversary).
#[derive(Default)]
pub struct DealingHooks<'a> {
    #[allow(clippy::type_complexity)]
    pub round1: Option<Box<dyn FnMut(&HookCtx, &mut Dealt, &mut Vec<bool>) + 'a>>,
    #[allow(clippy::type_complexity)]
    pub round2: Option<Box<dyn FnMut(&HookCtx, &mut Vec<Signed<Complaint>>) + 'a>>,
    #[allow(clippy::type_complexity)]
    pub round3: Option<Box<dyn FnMut(&HookCtx, &mut Vec<Signed<Answer>>) + 'a>>,
    /// Round 4: the `Open` complaints a corrupt validator files after reading the answers.
    #[allow(clippy::type_complexity)]
    pub round4: Option<Box<dyn FnMut(&HookCtx, &mut Vec<Signed<Complaint>>) + 'a>>,
}

/// What the network does to a dealing session before it closes. These are delays, not
/// forgeries: they apply to honest validators' messages too, and need no key. A message that is
/// late is simply not in the transcript (or, for an envelope, not delivered) when the session
/// closes.
#[derive(Clone, Debug, Default)]
pub struct DealingDelays {
    /// Dealers whose header misses the session.
    pub headers: BTreeSet<usize>,
    /// `(dealer, recipient)`: the private envelope does not arrive in time.
    pub envelopes: BTreeSet<(usize, usize)>,
    /// `(complainer, dealer)`: the complaint misses the session.
    pub complaints: BTreeSet<(usize, usize)>,
    /// `(dealer, complainer)`: the answer misses the session.
    pub answers: BTreeSet<(usize, usize)>,
}

pub struct HookCtx<'a> {
    pub me: usize,
    pub keys: &'a ValidatorKeys,
    pub spec: &'a DealingSpec,
    pub shamir: &'a ShamirCtx,
    pub roster: &'a Roster,
    /// Headers broadcast by honest dealers in round 1.
    pub honest_headers: &'a [Arc<Signed<DealHeader>>],
    /// Round 2 only: the envelopes addressed to `me` by the dealers being processed.
    pub envelopes: Vec<&'a Envelope>,
}

/// Byte and time accounting of one dealing session.
#[derive(Clone, Debug, Default)]
pub struct DealingStats {
    pub dealers: usize,
    /// Bytes of one dealer's broadcast header (proofs, roots, signature).
    pub header_bytes: usize,
    /// Bytes of one envelope (one dealer to one party).
    pub envelope_bytes: usize,
    /// Bytes a validator receives in the session: every header and its own envelopes.
    pub received_per_validator: usize,
    /// Bytes a dealer sends: its header to everyone once (broadcast) and `n` envelopes.
    pub sent_per_dealer: usize,
    pub complaint_bytes: usize,
    pub answer_bytes: usize,
    pub deal_time: Duration,
    pub receive_time: Duration,
    pub wall: Duration,
}

pub struct DealingReport {
    pub spec: DealingSpec,
    pub headers: BTreeMap<usize, Arc<Signed<DealHeader>>>,
    pub complaints: Vec<Arc<Signed<Complaint>>>,
    pub answers: Vec<Arc<Signed<Answer>>>,
    /// The verdict on each dealer as computed by validator 0's code path on the broadcast
    /// transcript. Every honest validator computes its own; they agree.
    pub verdicts: BTreeMap<usize, DealerVerdict>,
    pub stats: DealingStats,
}

#[derive(Clone, Debug, Default)]
pub struct NetStats {
    pub msgs: BTreeMap<&'static str, (usize, usize)>,
}

pub struct Sim {
    pub setup: Setup,
    pub roster: Arc<Roster>,
    pub ring: Arc<RingCtx>,
    pub shamir: Arc<ShamirCtx>,
    pub validators: Vec<Validator>,
    pub corrupt: BTreeSet<usize>,
    pub queue: VecDeque<InFlight>,
    pub timers: Vec<(usize, Timeout)>,
    pub events: Vec<Event>,
    pub record_events: bool,
    /// Rewrites every message a corrupt validator's puppet would send, to all or to one.
    #[allow(clippy::type_complexity)]
    pub corrupt_filter: Option<Box<dyn FnMut(usize, NetMsg) -> Vec<NetMsg>>>,
    pub threads: usize,
    /// Compute each dealer's verdict once and hand it to every validator, instead of letting
    /// each validator recompute the same function of the broadcast transcript.
    pub share_verdicts: bool,
    /// Measurement runs only: validators with an index at or above this number take their
    /// shares without the per-share checks. `None` (the default): every validator checks.
    pub verify_sample: Option<usize>,
    /// Delays the network imposes on the next dealing sessions.
    pub dealing_delays: DealingDelays,
    pub net: NetStats,
    /// The pools of the Prep sessions run here before the first block, by session number: the
    /// stock of the chain's genesis.
    pub stock: BTreeMap<u64, Pool>,
    /// Every session number a Prep session was run under here, with or without a pool.
    sessions_run: BTreeSet<u64>,
    seq: u64,
    /// Each validator's stable storage.
    pub stores: Vec<MemStore>,
    /// Validators whose process is down: nothing is delivered to them and their timers do not
    /// fire.
    pub down: BTreeSet<usize>,
    /// The seed every key and validator seed is derived from.
    seed32: [u8; 32],
    /// Restarts of each validator so far (its dealings draw from a stream per life).
    #[cfg(test)]
    lives: BTreeMap<usize, u64>,
}

/// Wire size of a transaction.
pub fn tx_wire_bytes(setup: &Setup, tx: &Tx) -> usize {
    match tx {
        Tx::Header(m) => header_wire_bytes(&DealingSpec::prep(setup, m.body.session.pool), setup.n),
        Tx::Complaint(m) => complaint_wire_bytes(&m.body),
        Tx::Answer(m) => m.body.envelope.wire_bytes() + sig::SIG_LEN + 4,
        Tx::Done(k) => 8 + 2 + k.id.len() + k.bytes.len(),
    }
}

/// Wire size of a dealer's header: session, dealer, the proof, the envelope root and the
/// signature.
/// Wire size of a dealing header among `n` parties: session, dealer, the two roots, the
/// signature, the proof, and one key commitment per party (`usable.md` E4).
pub fn header_wire_bytes(spec: &DealingSpec, n: usize) -> usize {
    25 + 8 + 64 + sig::SIG_LEN + v3s::proof_wire_bytes(&spec.shape(), spec.q_bits) + 32 * n
}

fn complaint_wire_bytes(c: &Complaint) -> usize {
    let base = 25 + 16 + 1 + sig::SIG_LEN;
    match &c.kind {
        dealing::ComplaintKind::Missing | dealing::ComplaintKind::KeyMismatch => base,
        dealing::ComplaintKind::Open { ct, env_path, .. } => {
            base + 32 + ct.len() + 4 + 32 * env_path.siblings.len()
        }
    }
}

impl NetMsg {
    pub fn kind(&self) -> &'static str {
        match self {
            NetMsg::Proposal(_) => "proposal",
            NetMsg::Vote(v) => match (&v.vote.body.kind, &v.ext) {
                (VoteKind::Prevote, None) => "prevote",
                (VoteKind::Precommit, None) => "precommit",
                (VoteKind::Prevote, Some(_)) => "prevote+ext",
                (VoteKind::Precommit, Some(_)) => "precommit+ext",
            },
            NetMsg::Decision(_) => "decision-cert",
            NetMsg::Pre(_) => "pre",
            NetMsg::WCert(_) => "w-cert",
            NetMsg::Echo(_) => "echo",
            NetMsg::Rel(_) => "rel",
            NetMsg::Key(_) => "posted-key",
            NetMsg::Tx(Tx::Header(_)) => "tx-header",
            NetMsg::Tx(Tx::Complaint(_)) => "tx-complaint",
            NetMsg::Tx(Tx::Answer(_)) => "tx-answer",
            NetMsg::Tx(Tx::Done(_)) => "tx-done",
            NetMsg::Envelope(_) => "envelope",
            NetMsg::Resend { .. } => "resend",
            NetMsg::Sync { .. } => "sync",
            NetMsg::SyncReply(_) => "sync-reply",
        }
    }

    /// Wire size with ring elements packed at `q_bits` and ML-DSA-65 signatures. The
    /// transactions of a proposed or decided block and a transaction on its own are not
    /// counted here: their size depends on the setup ([`tx_wire_bytes`]), and [`Sim`] adds it.
    pub fn wire_bytes(&self, q_bits: u32) -> usize {
        let s = sig::SIG_LEN + 4;
        match self {
            NetMsg::Proposal(p) => 8 + 4 + 4 + 8 + p.body.block.payload.len() + s,
            NetMsg::Vote(v) => {
                let ext = match &v.ext {
                    None => 0,
                    Some(Extension::Pre(m)) => m.body.wire_bytes(q_bits) + s,
                    Some(Extension::Rel(m)) => m.body.wire_bytes(q_bits) + s,
                    Some(Extension::Echo(m)) => m.body.wire_bytes() + s,
                    Some(Extension::Opaque(b)) => b.len(),
                };
                1 + 8 + 4 + 33 + s + ext
            }
            NetMsg::Decision(dc) => dc.wire_bytes(),
            NetMsg::Pre(m) => m.body.wire_bytes(q_bits) + s,
            NetMsg::WCert(wc) => wc.pres.iter().map(|m| m.body.wire_bytes(q_bits) + s).sum(),
            NetMsg::Echo(m) => m.body.wire_bytes() + s,
            NetMsg::Rel(m) => m.body.wire_bytes(q_bits) + s,
            NetMsg::Key(k) => 8 + 2 + k.id.len() + k.bytes.len(),
            NetMsg::Tx(_) => 0,
            NetMsg::Envelope(e) => e.wire_bytes(),
            NetMsg::Resend { .. } => 8,
            NetMsg::Sync { .. } => 8,
            NetMsg::SyncReply(r) => {
                r.decisions.iter().map(|dc| dc.wire_bytes()).sum::<usize>()
                    + (r.proposals.len() + r.votes.len()) * (1 + 8 + 4 + 33 + s)
                    + r.echoes
                        .iter()
                        .map(|m| m.body.wire_bytes() + s)
                        .sum::<usize>()
            }
        }
    }

    /// The transactions the message carries.
    pub fn txs(&self) -> &[Tx] {
        match self {
            NetMsg::Proposal(p) => &p.body.block.txs,
            NetMsg::Decision(dc) => &dc.block.txs,
            // The transactions of the blocks in a sync answer are not counted.
            NetMsg::Tx(tx) => std::slice::from_ref(tx),
            _ => &[],
        }
    }
}

impl Sim {
    pub fn new(setup: Setup, corrupt: &[usize], seed: &[u8]) -> Self {
        let seed32 = keccak(&[b"c1v2/sim-seed", seed]);
        let (roster, keys) = trusted_setup(setup.n, &seed32);
        let roster = Arc::new(roster);
        let ring = Arc::new(RingCtx::new(setup.params));
        let shamir = Arc::new(ShamirCtx::new(setup.params.q, setup.n));
        let stores: Vec<MemStore> = (0..setup.n).map(|_| MemStore::new()).collect();
        let validators = keys
            .into_iter()
            .map(|k| {
                let i = k.index;
                let mut v = Validator::new(
                    setup,
                    k,
                    roster.clone(),
                    ring.clone(),
                    shamir.clone(),
                    Self::validator_seed(&seed32, i),
                    Box::new(stores[i].clone()),
                );
                // A deployment's first start: the ratchet roots go into the store.
                v.ingest_keys()
                    .expect("an empty store takes the ratchet record");
                #[cfg(test)]
                v.seed_dealings(keccak(&[
                    b"c1v2/sim-dealing",
                    &seed32,
                    &(i as u32).to_le_bytes(),
                ]));
                v
            })
            .collect();
        assert!(
            corrupt.len() <= setup.f || cfg!(test),
            "at most f corrupt validators"
        );
        Self {
            setup,
            roster,
            ring,
            shamir,
            validators,
            corrupt: corrupt.iter().copied().collect(),
            queue: VecDeque::new(),
            timers: Vec::new(),
            events: Vec::new(),
            record_events: false,
            corrupt_filter: None,
            threads: default_threads(),
            share_verdicts: false,
            verify_sample: None,
            dealing_delays: DealingDelays::default(),
            net: NetStats::default(),
            stock: BTreeMap::new(),
            sessions_run: BTreeSet::new(),
            seq: 0,
            stores,
            down: BTreeSet::new(),
            seed32,
            #[cfg(test)]
            lives: BTreeMap::new(),
        }
    }

    fn validator_seed(seed32: &[u8; 32], i: usize) -> [u8; 32] {
        keccak(&[b"c1v2/validator-seed", seed32, &(i as u32).to_le_bytes()])
    }

    /// Validator `i`'s process stops. What it already sent stays on the wire; what is sent to
    /// it from now on is lost, and its timers are gone.
    pub fn kill(&mut self, i: usize) {
        self.down.insert(i);
        self.timers.retain(|(at, _)| *at != i);
    }

    /// A fresh validator `i` on `store`: the same keys, seed and configuration as the one it
    /// replaces.
    fn fresh_validator(&mut self, i: usize, store: Box<dyn Store<Key>>) -> Validator {
        let (_, mut keys) = trusted_setup(self.setup.n, &self.seed32);
        let mut v = Validator::new(
            self.setup,
            keys.swap_remove(i),
            self.roster.clone(),
            self.ring.clone(),
            self.shamir.clone(),
            Self::validator_seed(&self.seed32, i),
            store,
        );
        v.config = self.validators[i].config;
        // A new process draws new randomness: a stream of its own per life.
        #[cfg(test)]
        {
            let life = self.lives.entry(i).or_insert(0);
            *life += 1;
            v.seed_dealings(keccak(&[
                b"c1v2/sim-dealing",
                &self.seed32,
                &(i as u32).to_le_bytes(),
                &life.to_le_bytes(),
            ]));
        }
        v
    }

    /// Give validator `i` another store before anything has happened (a test of
    /// [`crate::store::FileStore`]).
    pub fn set_store(&mut self, i: usize, store: Box<dyn Store<Key>>) {
        self.validators[i] = self.fresh_validator(i, store);
    }

    /// Start validator `i` again on `store`: a fresh object with the same keys, seed and
    /// configuration, then [`Validator::recover`] with `last_height`.
    pub fn restart_with(&mut self, i: usize, store: Box<dyn Store<Key>>, last_height: u64) {
        self.validators[i] = self.fresh_validator(i, store);
        self.down.remove(&i);
        let outs = self.validators[i]
            .recover(last_height)
            .expect("the store reads back");
        self.dispatch(i, outs);
    }

    /// Start validator `i` again from a copy of its store (an older one: a backup).
    pub fn restart_from(&mut self, i: usize, store: MemStore, last_height: u64) {
        self.stores[i] = store.clone();
        self.restart_with(i, Box::new(store), last_height);
    }

    /// Start validator `i` again from its own store.
    pub fn restart(&mut self, i: usize, last_height: u64) {
        let store = self.stores[i].clone();
        store.revive();
        self.restart_with(i, Box::new(store), last_height);
    }

    pub fn honest(&self) -> Vec<usize> {
        (0..self.setup.n)
            .filter(|i| !self.corrupt.contains(i))
            .collect()
    }

    pub fn is_honest(&self, i: usize) -> bool {
        !self.corrupt.contains(&i)
    }

    /// Keys of a corrupt validator. Panics for an honest one: the adversary never holds those.
    pub fn adv_keys(&self, i: usize) -> &ValidatorKeys {
        assert!(self.corrupt.contains(&i), "validator {i} is honest");
        self.validators[i].keys()
    }

    /// Sign a body as a corrupt validator.
    pub fn adv_sign<T: Signable>(&self, i: usize, body: T) -> Signed<T> {
        Signed::sign(body, i, &self.adv_keys(i).sig_sk)
    }

    // ------------------------------------------------------------ dealing sessions

    /// Run one dealing session over the broadcast channel: round 1 (headers and envelopes),
    /// round 2 (complaints), round 3 (answers), then every validator settles every dealer.
    /// Dealers are processed in groups to bound memory; a corrupt dealer's round-1 output is
    /// produced after all honest headers of the session exist.
    pub fn run_dealing(&mut self, spec: &DealingSpec, hooks: &mut DealingHooks) -> DealingReport {
        let n = self.setup.n;
        let threads = self.threads;
        let t_start = Instant::now();
        let mut stats = DealingStats {
            dealers: spec.dealers.len(),
            header_bytes: header_wire_bytes(spec, n),
            ..Default::default()
        };
        let mut headers: BTreeMap<usize, Arc<Signed<DealHeader>>> = BTreeMap::new();
        let mut complaints: Vec<Arc<Signed<Complaint>>> = Vec::new();
        // Honest dealers first, so that corrupt dealers can be given every honest header.
        let delays = self.dealing_delays.clone();
        let on_time = |j: &usize| !delays.headers.contains(j);
        let mut order: Vec<usize> = spec
            .dealers
            .iter()
            .copied()
            .filter(|j| self.is_honest(*j) && on_time(j))
            .collect();
        let n_honest_dealers = order.len();
        order.extend(
            spec.dealers
                .iter()
                .copied()
                .filter(|j| !self.is_honest(*j) && on_time(j)),
        );
        let mut honest_headers: Vec<Arc<Signed<DealHeader>>> = Vec::new();
        let mut early_verdicts: BTreeMap<usize, DealerVerdict> = BTreeMap::new();
        let mut pos = 0usize;
        while pos < order.len() {
            // Do not mix honest and corrupt dealers in one group.
            let limit = if pos < n_honest_dealers {
                n_honest_dealers
            } else {
                order.len()
            };
            let group: Vec<usize> = order[pos..(pos + threads.max(1)).min(limit)].to_vec();
            pos += group.len();
            // Round 1.
            let t0 = Instant::now();
            let mut dealt: Vec<(usize, Dealt, Vec<bool>)> = {
                let mut dealers: Vec<&mut Validator> = self
                    .validators
                    .iter_mut()
                    .filter(|v| group.contains(&v.index))
                    .collect();
                // A validator that can no longer deal the session (its keys for it are erased,
                // `usable.md` E2) deals nothing.
                par_map_mut(&mut dealers, threads, |_, v| {
                    (v.index, v.deal_round1(spec), vec![true; n])
                })
                .into_iter()
                .filter_map(|(j, d, send)| d.map(|d| (j, d, send)))
                .collect()
            };
            stats.deal_time += t0.elapsed();
            for (j, d, send) in dealt.iter_mut() {
                if self.corrupt.contains(j) {
                    if let Some(hook) = hooks.round1.as_mut() {
                        let ctx = HookCtx {
                            me: *j,
                            keys: self.validators[*j].keys(),
                            spec,
                            shamir: &self.shamir,
                            roster: &self.roster,
                            honest_headers: &honest_headers,
                            envelopes: Vec::new(),
                        };
                        hook(&ctx, d, send);
                    }
                }
            }
            let group_headers: Vec<Arc<Signed<DealHeader>>> = dealt
                .iter()
                .map(|(_, d, _)| Arc::new(d.header.clone()))
                .collect();
            for (h, (j, d, _)) in group_headers.iter().zip(&dealt) {
                headers.insert(*j, h.clone());
                if self.is_honest(*j) {
                    honest_headers.push(h.clone());
                }
                if stats.envelope_bytes == 0 {
                    stats.envelope_bytes = d.envelopes[0].wire_bytes();
                }
            }
            // Round 2: every validator checks every dealer of the group.
            let t0 = Instant::now();
            let dealt_ref = &dealt;
            let headers_ref = &group_headers;
            let verify_sample = self.verify_sample;
            let delays_ref = &delays;
            let new_complaints: Vec<Vec<Signed<Complaint>>> =
                par_map_mut(&mut self.validators, threads, |i, v| {
                    let incoming: Vec<dealing::Incoming> = headers_ref
                        .iter()
                        .zip(dealt_ref)
                        .map(|(h, (j, d, send))| {
                            let env: Option<&Envelope> = d
                                .envelopes
                                .get(i)
                                .filter(|_| send[i] && !delays_ref.envelopes.contains(&(*j, i)));
                            (&**h, env)
                        })
                        .collect();
                    if verify_sample.is_none_or(|k| i < k) {
                        // The threads here are spent on the validators; each checks the
                        // group's dealings on its own.
                        return v
                            .deal_round2_many(spec, &incoming, 1)
                            .into_iter()
                            .flatten()
                            .collect();
                    }
                    incoming
                        .iter()
                        .filter_map(|&(h, env)| v.deal_round2_with(spec, h, env, false))
                        .collect()
                });
            stats.receive_time += t0.elapsed();
            for (i, mut cs) in new_complaints.into_iter().enumerate() {
                if self.corrupt.contains(&i) {
                    if let Some(hook) = hooks.round2.as_mut() {
                        let ctx = HookCtx {
                            me: i,
                            keys: self.validators[i].keys(),
                            spec,
                            shamir: &self.shamir,
                            roster: &self.roster,
                            honest_headers: &honest_headers,
                            envelopes: dealt
                                .iter()
                                .filter(|(_, _, send)| send[i])
                                .map(|(_, d, _)| &d.envelopes[i])
                                .collect(),
                        };
                        hook(&ctx, &mut cs);
                    }
                }
                cs.retain(|c| {
                    !delays
                        .complaints
                        .contains(&(c.body.complainer, c.body.dealer))
                });
                complaints.extend(cs.into_iter().map(Arc::new));
            }
            // A dealer nobody complained about is settled now: its verdict is the header check.
            // (A dealer with no `Missing` complaint in this round draws no later complaint.)
            // This frees the shares held pending the verdict.
            for (j, _, _) in &dealt {
                if complaints.iter().any(|c| c.body.dealer == *j) {
                    continue;
                }
                let header = &headers[j];
                let verdict =
                    dealing::judge_dealer(spec, &self.shamir, &self.roster, header, &[], &[]);
                let v_ref = &verdict;
                par_map_mut(&mut self.validators, threads, |_, v| {
                    v.deal_settle_with(spec, *j, v_ref)
                });
                early_verdicts.insert(*j, verdict);
            }
        }
        // Round 3: the dealers answer `Missing` complaints with the committed envelopes.
        let mut answers: Vec<Arc<Signed<Answer>>> = Vec::new();
        if !complaints.is_empty() {
            for &j in &spec.dealers {
                if !headers.contains_key(&j) {
                    continue;
                }
                let mut ans = self.validators[j].deal_round3(spec, &complaints);
                if self.corrupt.contains(&j) {
                    if let Some(hook) = hooks.round3.as_mut() {
                        let ctx = HookCtx {
                            me: j,
                            keys: self.validators[j].keys(),
                            spec,
                            shamir: &self.shamir,
                            roster: &self.roster,
                            honest_headers: &honest_headers,
                            envelopes: Vec::new(),
                        };
                        hook(&ctx, &mut ans);
                    }
                }
                ans.retain(|a| !delays.answers.contains(&(j, a.body.envelope.recipient)));
                answers.extend(ans.into_iter().map(Arc::new));
            }
        }
        // Round 4: each complainer reads the answers addressed to it.
        if !answers.is_empty() {
            let mut late: Vec<Vec<Signed<Complaint>>> = (0..n).map(|_| Vec::new()).collect();
            for a in &answers {
                let i = a.body.envelope.recipient;
                let Some(header) = headers.get(&a.signer) else {
                    continue;
                };
                if i < n {
                    if let Some(c) = self.validators[i].deal_round4(spec, header, a) {
                        late[i].push(c);
                    }
                }
            }
            for (i, mut cs) in late.into_iter().enumerate() {
                if self.corrupt.contains(&i) {
                    if let Some(hook) = hooks.round4.as_mut() {
                        let ctx = HookCtx {
                            me: i,
                            keys: self.validators[i].keys(),
                            spec,
                            shamir: &self.shamir,
                            roster: &self.roster,
                            honest_headers: &honest_headers,
                            envelopes: answers
                                .iter()
                                .filter(|a| a.body.envelope.recipient == i)
                                .map(|a| &a.body.envelope)
                                .collect(),
                        };
                        hook(&ctx, &mut cs);
                    }
                }
                cs.retain(|c| {
                    !delays
                        .complaints
                        .contains(&(c.body.complainer, c.body.dealer))
                });
                complaints.extend(cs.into_iter().map(Arc::new));
            }
        }
        // Settle the dealers that drew complaints, at every validator.
        let mut verdicts = early_verdicts;
        for (&j, header) in &headers {
            if verdicts.contains_key(&j) {
                continue;
            }
            let against: Vec<Arc<Signed<Complaint>>> = complaints
                .iter()
                .filter(|c| c.body.dealer == j)
                .cloned()
                .collect();
            let by: Vec<Arc<Signed<Answer>>> =
                answers.iter().filter(|a| a.signer == j).cloned().collect();
            let verdict =
                dealing::judge_dealer(spec, &self.shamir, &self.roster, header, &against, &by);
            if self.share_verdicts {
                let v_ref = &verdict;
                par_map_mut(&mut self.validators, threads, |_, v| {
                    v.deal_settle_with(spec, j, v_ref)
                });
            } else {
                let (against, by) = (&against, &by);
                par_map_mut(&mut self.validators, threads, |_, v| {
                    v.deal_settle(spec, header, against, by);
                });
            }
            verdicts.insert(j, verdict);
        }
        stats.complaint_bytes = complaints
            .iter()
            .map(|c| complaint_wire_bytes(&c.body))
            .sum();
        stats.answer_bytes = answers
            .iter()
            .map(|a| a.body.envelope.wire_bytes() + sig::SIG_LEN + 4)
            .sum();
        stats.received_per_validator = stats.dealers * (stats.header_bytes + stats.envelope_bytes)
            + stats.complaint_bytes
            + stats.answer_bytes;
        stats.sent_per_dealer = stats.header_bytes + n * stats.envelope_bytes;
        stats.wall = t_start.elapsed();
        DealingReport {
            spec: spec.clone(),
            headers,
            complaints,
            answers,
            verdicts,
            stats,
        }
    }

    /// The DKG (spec §4). `vk_hook` lets the adversary replace a corrupt validator's `vk`
    /// message after seeing the honest ones.
    #[allow(clippy::type_complexity)]
    pub fn run_dkg_with(
        &mut self,
        hooks: &mut DealingHooks,
        mut vk_hook: Option<
            &mut dyn FnMut(
                &Sim,
                usize,
                &[Arc<Signed<VkMsg>>],
                Signed<VkMsg>,
            ) -> Option<Signed<VkMsg>>,
        >,
    ) -> (DealingReport, Vec<Arc<Signed<VkMsg>>>, Result<(), DkgError>) {
        let spec = DealingSpec::dkg(&self.setup);
        let report = self.run_dealing(&spec, hooks);
        let threads = self.threads;
        let produced: Vec<Result<Signed<VkMsg>, DkgError>> =
            par_map_mut(&mut self.validators, threads, |_, v| v.dkg_round4());
        let mut vks: Vec<Arc<Signed<VkMsg>>> = Vec::new();
        let mut corrupt_vks = Vec::new();
        for (i, m) in produced.into_iter().enumerate() {
            match m {
                Ok(m) if self.corrupt.contains(&i) => corrupt_vks.push((i, m)),
                Ok(m) => vks.push(Arc::new(m)),
                Err(e) if self.is_honest(i) => return (report, Vec::new(), Err(e)),
                Err(_) => {}
            }
        }
        let honest_vks = vks.clone();
        for (i, m) in corrupt_vks {
            let replaced = match vk_hook.as_mut() {
                Some(h) => h(self, i, &honest_vks, m),
                None => Some(m),
            };
            if let Some(m) = replaced {
                vks.push(Arc::new(m));
            }
        }
        let res = self.dkg_finish(&vks).map_err(DkgError::Mpk);
        (report, vks, res)
    }

    pub fn run_dkg(&mut self) -> DealingReport {
        let (report, _, res) = self.run_dkg_with(&mut DealingHooks::default(), None);
        res.expect("an honest DKG completes");
        report
    }

    /// Deliver a set of `vk` messages to every validator and let each derive the master key.
    pub fn dkg_finish(&mut self, vks: &[Arc<Signed<VkMsg>>]) -> Result<(), DecodeError> {
        let threads = self.threads;
        let results = par_map_mut(&mut self.validators, threads, |_, v| v.dkg_finish(vks));
        for (i, r) in results.iter().enumerate() {
            if self.is_honest(i) {
                (*r)?;
            }
        }
        Ok(())
    }

    /// Prep of one pool (spec §5): the dealing session, then every validator closes it.
    pub fn run_prep_with(&mut self, pool: u64, hooks: &mut DealingHooks) -> DealingReport {
        self.run_prep_deferring(pool, hooks, &[])
    }

    pub fn run_prep(&mut self, pool: u64) -> DealingReport {
        self.run_prep_with(pool, &mut DealingHooks::default())
    }

    /// As [`Self::run_prep_with`], except that the validators in `defer` do not close the
    /// session yet: the transcript has not reached them. [`Self::finish_prep_at`] closes it.
    pub fn run_prep_deferring(
        &mut self,
        pool: u64,
        hooks: &mut DealingHooks,
        defer: &[usize],
    ) -> DealingReport {
        let spec = DealingSpec::prep(&self.setup, pool);
        let report = self.run_dealing(&spec, hooks);
        // The first session under a number is the session of that number; its pool, if it
        // left one, is in the stock the chain starts with.
        if self.sessions_run.insert(pool) {
            let qualified: Vec<usize> = report
                .verdicts
                .iter()
                .filter(|(_, v)| v.qualified)
                .map(|(j, _)| *j)
                .collect();
            if qualified.len() >= self.setup.prep_min_qualified() {
                let headers = report
                    .headers
                    .iter()
                    .filter(|(j, _)| qualified.contains(j))
                    .map(|(j, h)| (*j, h.clone()))
                    .collect();
                self.stock.insert(
                    pool,
                    Pool {
                        record: PoolRecord { pool, qualified },
                        headers,
                    },
                );
            }
        }
        for i in 0..self.setup.n {
            if !defer.contains(&i) {
                self.finish_prep_at(i, pool);
            }
        }
        report
    }

    /// Validator `i` closes the Prep session of `pool`. If it was waiting for this pool to send
    /// ω, the message goes on the wire.
    pub fn finish_prep_at(&mut self, i: usize, pool: u64) {
        let outs = self.validators[i].prep_finish(pool);
        self.dispatch(i, outs);
    }

    /// The domain of this deployment's consensus signatures.
    pub fn domain(&self) -> pqtr_core::Hash {
        crate::consensus::consensus_domain(&self.setup, &self.roster)
    }

    // ------------------------------------------------------------ network

    fn account(&mut self, msg: &NetMsg, copies: usize) {
        let txs: usize = msg
            .txs()
            .iter()
            .map(|tx| tx_wire_bytes(&self.setup, tx))
            .sum();
        let e = self.net.msgs.entry(msg.kind()).or_insert((0, 0));
        e.0 += copies;
        e.1 += copies * (msg.wire_bytes(self.setup.params.q_bits) + txs);
    }

    fn enqueue_broadcast(&mut self, from: usize, msg: NetMsg) {
        if self.record_events {
            self.events.push(Event::Emit {
                from,
                msg: msg.clone(),
            });
        }
        self.account(&msg, 1);
        for to in 0..self.setup.n {
            if to != from {
                self.seq += 1;
                self.queue.push_back(InFlight {
                    seq: self.seq,
                    from,
                    to,
                    msg: msg.clone(),
                });
            }
        }
    }

    fn dispatch(&mut self, from: usize, outs: Vec<Out>) {
        for o in outs {
            match o {
                Out::Timer(t) => self.timers.push((from, t)),
                Out::Send { to, msg } => {
                    let mut msgs = vec![msg];
                    if self.corrupt.contains(&from)
                        && let Some(filter) = self.corrupt_filter.as_mut()
                    {
                        msgs = filter(from, msgs.pop().expect("one message"));
                    }
                    for msg in msgs {
                        self.account(&msg, 1);
                        self.seq += 1;
                        self.queue.push_back(InFlight {
                            seq: self.seq,
                            from,
                            to,
                            msg,
                        });
                    }
                }
                Out::Broadcast(msg) => {
                    if self.corrupt.contains(&from) {
                        if let Some(filter) = self.corrupt_filter.as_mut() {
                            let replaced = filter(from, msg);
                            for m in replaced {
                                self.enqueue_broadcast(from, m);
                            }
                            continue;
                        }
                    }
                    self.enqueue_broadcast(from, msg);
                }
            }
        }
    }

    /// Put on the wire a message that validator `from` produced outside `handle` (for example
    /// the ω of a slot-bound pool, sent when the pool is dealt).
    pub fn inject_or_send(&mut self, from: usize, msg: NetMsg) {
        self.dispatch(from, vec![Out::Broadcast(msg)]);
    }

    /// Adversary: broadcast `msg` under the name of corrupt validator `from`.
    pub fn inject_broadcast(&mut self, from: usize, msg: NetMsg) {
        assert!(
            self.corrupt.contains(&from),
            "only corrupt validators can be spoken for"
        );
        self.enqueue_broadcast(from, msg);
    }

    /// Adversary: send `msg` to one validator under the name of corrupt validator `from`.
    pub fn inject_to(&mut self, from: usize, to: usize, msg: NetMsg) {
        assert!(
            self.corrupt.contains(&from),
            "only corrupt validators can be spoken for"
        );
        self.seq += 1;
        self.queue.push_back(InFlight {
            seq: self.seq,
            from,
            to,
            msg,
        });
    }

    /// Hand `msg` to validator `to` now, as if it came off the wire.
    pub fn deliver_direct(&mut self, from: usize, to: usize, msg: &NetMsg) {
        if self.record_events {
            self.events.push(Event::Deliver {
                from,
                to,
                msg: msg.clone(),
            });
        }
        if self.down.contains(&to) {
            return;
        }
        let outs = self.validators[to].handle(from, msg);
        self.after_call(to, outs);
    }

    /// The outputs of one call of validator `i`. If its store "crashed" during the call (a
    /// record written, then the process died), the outputs never leave and the validator is
    /// down.
    fn after_call(&mut self, i: usize, outs: Vec<Out>) {
        if self.stores[i].crashed() {
            self.kill(i);
            return;
        }
        self.dispatch(i, outs);
    }

    /// One retransmission interval passes at every validator ([`Validator::on_tick`]).
    pub fn tick(&mut self) {
        for i in 0..self.setup.n {
            if self.down.contains(&i) {
                continue;
            }
            let outs = self.validators[i].on_tick();
            self.after_call(i, outs);
        }
    }

    /// The genesis the chain starts from when consensus first starts at `base`: the pools of
    /// the Prep sessions run so far as its stock, in number order, and the first session number
    /// above every number used so far.
    pub fn genesis(&self, base: u64) -> Genesis {
        let slot_identities = self.validators[0].config.slot_bound;
        Genesis {
            base,
            first_session: self.sessions_run.last().map_or(0, |s| s + 1),
            stock: self.stock.values().cloned().collect(),
            slot_identities,
        }
    }

    /// Start consensus at `height`. The first call fixes the chain's genesis at every validator
    /// ([`Self::genesis`]).
    pub fn start_consensus(&mut self, height: u64, last_height: u64) {
        let genesis = self.genesis(height);
        for i in 0..self.setup.n {
            let outs = self.validators[i].chain_genesis(&genesis);
            self.dispatch(i, outs);
        }
        for i in 0..self.setup.n {
            let outs = self.validators[i].start_consensus(height, last_height);
            self.dispatch(i, outs);
        }
    }

    /// Deliver the queued message at `idx`.
    pub fn deliver_at(&mut self, idx: usize) {
        let m = self.queue.remove(idx).expect("index in range");
        self.deliver_direct(m.from, m.to, &m.msg);
    }

    /// Deliver, oldest first, every queued message that satisfies `pred`, including messages
    /// produced along the way. Returns the number delivered.
    pub fn deliver_where(&mut self, pred: impl Fn(&InFlight) -> bool) -> usize {
        let mut count = 0;
        while let Some(idx) = self.queue.iter().position(&pred) {
            self.deliver_at(idx);
            count += 1;
        }
        count
    }

    /// Remove queued messages that satisfy `pred`. A test uses this to model messages the
    /// adversary delays past the end of the test, or its own messages it chooses not to send.
    pub fn drop_where(&mut self, pred: impl Fn(&InFlight) -> bool) -> usize {
        let before = self.queue.len();
        self.queue.retain(|m| !pred(m));
        before - self.queue.len()
    }

    /// Fire the pending timers that satisfy `pred`.
    pub fn fire_timers_where(&mut self, pred: impl Fn(usize, &Timeout) -> bool) -> usize {
        let mut fired = 0;
        let mut i = 0;
        while i < self.timers.len() {
            let (at, t) = self.timers[i];
            if pred(at, &t) {
                self.timers.remove(i);
                self.fire(at, t);
                fired += 1;
            } else {
                i += 1;
            }
        }
        fired
    }

    fn fire(&mut self, at: usize, t: Timeout) {
        if self.record_events {
            self.events.push(Event::Timer { at, timeout: t });
        }
        if self.down.contains(&at) {
            return;
        }
        let outs = self.validators[at].on_timeout(t);
        self.after_call(at, outs);
    }

    fn drop_stale_timers(&mut self) {
        let vals = &self.validators;
        self.timers.retain(|(at, t)| {
            let tm = &vals[*at].tm;
            tm.is_running() && t.height == tm.height && t.round == tm.round
        });
    }

    /// Synchronous schedule: deliver in send order; when nothing is in flight, fire the pending
    /// timers. Stops when nothing is left or after `max_steps` deliveries.
    pub fn run(&mut self, max_steps: usize) -> usize {
        let mut steps = 0;
        loop {
            while !self.queue.is_empty() && steps < max_steps {
                self.deliver_at(0);
                steps += 1;
            }
            self.drop_stale_timers();
            if steps >= max_steps || self.timers.is_empty() {
                return steps;
            }
            let pending = std::mem::take(&mut self.timers);
            for (at, t) in pending {
                self.fire(at, t);
            }
        }
    }

    /// The synchronous schedule with a clock: as [`Self::run`], and one retransmission interval
    /// passes at every validator ([`Self::tick`]) after each `interval` deliveries, as long as
    /// consensus is running somewhere. The run ends once consensus has stopped and everything
    /// in flight is delivered.
    pub fn run_ticking(&mut self, max_steps: usize, interval: usize) -> usize {
        let mut steps = 0;
        loop {
            while !self.queue.is_empty() && steps < max_steps {
                self.deliver_at(0);
                steps += 1;
                if steps % interval == 0 && self.validators.iter().any(|v| v.tm.is_running()) {
                    self.tick();
                }
            }
            self.drop_stale_timers();
            if steps >= max_steps || self.timers.is_empty() {
                return steps;
            }
            let pending = std::mem::take(&mut self.timers);
            for (at, t) in pending {
                self.fire(at, t);
            }
        }
    }

    /// Random schedule: at each step deliver a random queued message, or with probability
    /// `timer_permille / 1000` fire a random pending timer.
    pub fn run_random(
        &mut self,
        rng: &mut ShakeRng,
        max_steps: usize,
        timer_permille: u64,
    ) -> usize {
        let mut steps = 0;
        while steps < max_steps {
            self.drop_stale_timers();
            if self.queue.is_empty() && self.timers.is_empty() {
                break;
            }
            let fire = !self.timers.is_empty()
                && (self.queue.is_empty() || rng.next_below(1000) < timer_permille);
            if fire {
                let i = rng.next_below(self.timers.len() as u64) as usize;
                let (at, t) = self.timers.remove(i);
                self.fire(at, t);
            } else {
                let i = rng.next_below(self.queue.len() as u64) as usize;
                self.deliver_at(i);
            }
            steps += 1;
        }
        steps
    }

    /// Every piece of evidence held by honest validators.
    pub fn honest_evidence(&self) -> Vec<&Evidence> {
        self.honest()
            .into_iter()
            .flat_map(|i| self.validators[i].evidence.iter())
            .collect()
    }
}
