//! A validator: Algorithm 1 over many heights, with signatures, the chain
//! record, RATIFY and durable state.
//!
//! What a call returns ([Out]) is in the order in which it must happen: the
//! caller writes `durable` to storage before anything in `send` leaves.
//!
//! Two departures from the algorithm as printed. Line 54 starts the next
//! height at once; a node waits for the RATIFYs of the decided height, at
//! most `Waits::commit`, which to the algorithm is a slow process. And a
//! node bounds what it stores ([Limits]), so it may refuse a message the
//! algorithm would keep: a proposal that re-proposes a value carries its
//! prevotes, and a process that is behind decides on a [Commit].
use crate::chain::{BlockError, Chain, Config, ConfigError, Decided};
use crate::evidence::Evidence;
use crate::machine::{Control, Effect, Kind, LogError, Machine, Params, Prop, Rule, Timer, Value};
use crate::msg::{
    Block, Certificate, Commit, Extension, Header, Msg, Proposal, Ratify, Record, Subject, Vote,
    in_range,
};
use crate::roster::{Roster, Threshold};
use pqtr_core::{
    Hash,
    sig::{SigningKey, VerifyKey},
};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::sync::Arc;

/// What a protocol does on the chain. The defaults do nothing.
pub trait App {
    /// getValue(): what this validator puts into a block it makes.
    fn items(&mut self, _chain: &Chain) -> Vec<Vec<u8>> {
        vec![]
    }
    /// The application's part of valid(v). It must depend on the chain and
    /// the block alone.
    fn valid(&self, _chain: &Chain, _block: &Block) -> bool {
        true
    }
    /// What the precommit of this round carries. With a block, the
    /// validator has just locked it in this round; None is a nil precommit.
    fn precommit(&mut self, _chain: &Chain, _round: u32, _block: Option<&Block>) -> Extension {
        Extension::default()
    }
    /// The chain's last block is decided. A protocol that acts on the
    /// record reads it here.
    fn decided(&mut self, _chain: &Chain) {}
    /// What the RATIFY of the chain's height carries. Called once per
    /// height, after [App::decided]: what is sent here and what was read
    /// there make one protocol round per height. None if it is not ready:
    /// the node then waits for [Node::provide], and consensus goes on.
    fn ratify(&mut self, _chain: &Chain) -> Option<Extension> {
        Some(Extension::default())
    }
    /// The node holds a certificate for its own chain at this height, at
    /// the node's threshold. Returns messages for everybody.
    fn certified(&mut self, _chain: &Chain, _cert: &Certificate) -> Vec<Vec<u8>> {
        vec![]
    }
    fn message(&mut self, _from: u32, _bytes: &[u8]) {}
}

/// No application.
#[derive(Clone, Default)]
pub struct Idle;
impl App for Idle {}

/// Why a node refused a message. It has not changed the node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reject {
    /// Another instance or epoch.
    Instance,
    /// Height or round out of range.
    Range,
    /// Decided long ago.
    Old,
    /// Further ahead than the node keeps. Offer it again later.
    Ahead,
    Signature,
    TooLarge,
    /// The node keeps no more of these.
    Full(LogError),
    /// A decided block that does not extend the node's chain.
    Block(BlockError),
    /// The certificate does not decide the block.
    Commit,
}

/// What must survive a restart.
#[derive(Clone)]
pub struct Durable {
    pub chain: Chain,
    pub control: Control,
    /// The blocks the lock and the valid value name, with what proposed them.
    pub blocks: Vec<(u32, Arc<Block>, Option<u32>)>,
    /// The node's votes and proposals of the open height.
    pub votes: Vec<Vote>,
    pub proposals: Vec<Proposal>,
    pub ratified: Option<Ratify>,
}

#[derive(Default)]
pub struct Out {
    /// Write this first.
    pub durable: Option<Box<Durable>>,
    pub send: Vec<Msg>,
    /// Call [Node::timeout] with these after `Waits::of`.
    pub timers: Vec<(u64, Timer, u32)>,
    /// The rules applied, in order.
    pub rules: Vec<(u64, Rule)>,
    /// Somebody is at a later height: ask for the commits from this one on.
    pub behind: Option<u64>,
}

type Pick = Box<dyn FnMut(&[Rule]) -> usize + Send>;
type Open = Machine<Block, Vote>;

pub struct Node<A> {
    cfg: Arc<Config>,
    key: Arc<SigningKey>,
    public: VerifyKey,
    pub app: A,
    chain: Chain,
    machine: Open,
    later: BTreeMap<u64, Open>,
    checked: RefCell<BTreeMap<Hash, bool>>,
    // Votes of decided heights that may still go on record.
    votes: BTreeMap<(u64, Kind, u32, u32), Vote>,
    ratifies: BTreeMap<(u64, u32), Vec<Ratify>>,
    certified: u64,
    pub threshold: Threshold,
    pub evidence: Vec<Evidence>,
    /// A RATIFY for another chain than this node's. With its own it shows
    /// that more than F is faulty, and does not show who.
    pub alarm: Option<Ratify>,
    ratified: Option<Ratify>,
    own: (Vec<Vote>, Vec<Proposal>),
    pick: Pick,
}

fn open(cfg: &Config, public: &VerifyKey, height: u64) -> Option<Open> {
    let roster = cfg.roster(height)?;
    let params = Params {
        powers: Arc::new(roster.powers().clone()),
        height,
        seat: roster.seat_of(public),
        rule: cfg.rule,
        limits: cfg.limits,
    };
    Some(Machine::new(params, Default::default()))
}

// valid(v), remembered per block while the height is open.
fn valid<A: App>(
    chain: &Chain,
    app: &A,
    checked: &RefCell<BTreeMap<Hash, bool>>,
    b: &Block,
) -> bool {
    if let Some(ok) = checked.borrow().get(&b.id()) {
        return *ok;
    }
    let ok = chain.check(b).is_ok() && app.valid(chain, b);
    checked.borrow_mut().insert(b.id(), ok);
    ok
}

impl<A: App> Node<A> {
    pub fn new(
        cfg: Arc<Config>,
        key: Arc<SigningKey>,
        public: VerifyKey,
        app: A,
    ) -> Result<Self, ConfigError> {
        cfg.check()?;
        let machine = open(&cfg, &public, 1).ok_or(ConfigError::Epochs)?;
        Ok(Self {
            chain: Chain::new(cfg.clone()),
            cfg,
            key,
            public,
            app,
            machine,
            later: BTreeMap::new(),
            checked: RefCell::default(),
            votes: BTreeMap::new(),
            ratifies: BTreeMap::new(),
            certified: 0,
            threshold: Threshold::Quorum,
            evidence: vec![],
            alarm: None,
            ratified: None,
            own: (vec![], vec![]),
            pick: Box::new(|_| 0),
        })
    }

    /// Continue from what was written last. Messages the node had only
    /// received are gone; the network offers them again. `out` holds the
    /// open timers, and the node's messages of this height once more.
    pub fn restore(
        cfg: Arc<Config>,
        key: Arc<SigningKey>,
        public: VerifyKey,
        app: A,
        d: Durable,
    ) -> Result<(Self, Out), ConfigError> {
        let mut node = Self::new(cfg, key, public, app)?;
        let height = d.chain.height() + 1;
        node.machine = open(&node.cfg, &node.public, height).ok_or(ConfigError::Epochs)?;
        node.chain = d.chain;
        node.certified = node.chain.height();
        node.machine.control = d.control;
        for (round, block, valid_round) in d.blocks {
            let prop = Prop {
                id: block.id(),
                value: block,
                valid_round,
            };
            let _ = node.machine.receive_proposal(round, prop);
        }
        let mut out = Out::default();
        for v in &d.votes {
            let _ = node.log_vote_own(v);
            out.send.push(Msg::Vote(v.clone()));
        }
        out.send
            .extend(d.proposals.iter().cloned().map(Msg::Proposal));
        if let Some(r) = &d.ratified {
            node.ratifies.insert((r.height, r.seat), vec![r.clone()]);
            out.send.push(Msg::Ratify(r.clone()));
        }
        node.own = (d.votes, d.proposals);
        node.ratified = d.ratified;
        let timers = node.machine.control.timers.iter();
        out.timers.extend(timers.map(|(t, r)| (height, *t, *r)));
        if !node.machine.control.started {
            out.timers.push((height, Timer::Commit, 0));
        }
        Ok((node, out))
    }

    /// Let the caller choose among enabled rules. The default takes the
    /// first.
    pub fn set_pick(&mut self, pick: Pick) {
        self.pick = pick;
    }

    /// The machine of the open height, for inspection.
    pub fn machine(&self) -> &Open {
        &self.machine
    }

    pub fn control(&self) -> &Control {
        &self.machine.control
    }

    pub fn chain(&self) -> &Chain {
        &self.chain
    }

    /// The height being decided.
    pub fn height(&self) -> u64 {
        self.machine.params.height
    }

    pub fn seat(&self) -> Option<u32> {
        self.machine.params.seat
    }

    /// Everything it holds for undecided heights and unrecorded votes, in
    /// messages.
    pub fn held(&self) -> usize {
        self.machine.log.size()
            + self.later.values().map(|m| m.log.size()).sum::<usize>()
            + self.votes.len()
            + self.ratifies.values().map(Vec::len).sum::<usize>()
    }

    fn epoch(&self, height: u64) -> Option<(u64, u64, Arc<Roster>)> {
        let (e, before, r) = self.cfg.epoch(height)?;
        Some((e, before, r.clone()))
    }

    /// StartRound(0) of the first height.
    pub fn start(&mut self) -> Out {
        let mut out = Out::default();
        self.apply(Rule::Start, &mut out);
        self.progress(&mut out);
        self.finish(out)
    }

    /// A timer has run out. A stale one does nothing.
    pub fn timeout(&mut self, height: u64, timer: Timer, round: u32) -> Out {
        let mut out = Out::default();
        if height == self.height() {
            let rule = match timer {
                Timer::Commit => Rule::Start,
                _ => Rule::Timeout { timer, round },
            };
            self.apply(rule, &mut out);
            self.progress(&mut out);
        }
        self.finish(out)
    }

    pub fn handle(&mut self, msg: &Msg) -> Result<Out, Reject> {
        let mut out = Out::default();
        if let Some(h) = msg.height() {
            if !in_range(h, 0) || h == 0 {
                return Err(Reject::Range);
            }
            if h > self.height().saturating_add(self.cfg.heights_ahead) {
                return Err(Reject::Ahead);
            }
        }
        match msg {
            Msg::Proposal(p) => self.on_proposal(p, &mut out)?,
            Msg::Vote(v) => self.on_vote(v, &mut out)?,
            Msg::Ratify(r) => self.on_ratify(r, &mut out)?,
            Msg::Commit { block, commit } => self.on_commit(block, commit, &mut out)?,
            Msg::App { from, bytes } => {
                if bytes.len() > self.cfg.max_ext {
                    return Err(Reject::TooLarge);
                }
                self.app.message(*from, bytes);
                return Ok(out);
            }
        }
        self.progress(&mut out);
        Ok(self.finish(out))
    }

    /// The commit of a decided height, to answer [Out::behind].
    pub fn commit(&self, height: u64) -> Option<Msg> {
        let d = self.chain.at(height)?;
        Some(Msg::Commit {
            block: d.block.clone(),
            commit: d.commit.clone(),
        })
    }

    // The machine of a height that is open or soon will be.
    fn at(&mut self, height: u64) -> Result<&mut Open, Reject> {
        if height == self.height() {
            return Ok(&mut self.machine);
        }
        if height < self.height() {
            return Err(Reject::Old);
        }
        if !self.later.contains_key(&height) {
            let m = open(&self.cfg, &self.public, height).ok_or(Reject::Range)?;
            self.later.insert(height, m);
        }
        self.later.get_mut(&height).ok_or(Reject::Range)
    }

    fn on_proposal(&mut self, p: &Proposal, out: &mut Out) -> Result<(), Reject> {
        let h = p.block.header();
        let height = h.height;
        if height < self.height() {
            return Err(Reject::Old);
        }
        let (epoch, _, roster) = self.epoch(height).ok_or(Reject::Range)?;
        if h.instance != self.cfg.instance || h.epoch != epoch {
            return Err(Reject::Instance);
        }
        if p.seat != roster.powers().proposer(height, p.round) {
            return Err(Reject::Full(LogError::Proposer));
        }
        if !p.verify(&roster) {
            return Err(Reject::Signature);
        }
        let polka = p.valid_round.filter(|vr| *vr < p.round).and_then(|round| {
            let subject = Subject {
                kind: Kind::Prevote,
                instance: h.instance,
                epoch,
                height,
                round,
                value: Some(p.block.id()),
            };
            subject.quorum(&p.polka, &roster)
        });
        let prop = Prop {
            value: p.block.clone(),
            id: p.block.id(),
            valid_round: p.valid_round,
        };
        let m = self.at(height)?;
        // The polka first: it is what lets the proposal past the caps.
        for v in polka.unwrap_or_default() {
            let _ = m.receive_vote(v.kind, v.round, v.seat, v.value, v.clone(), true);
        }
        m.receive_proposal(p.round, prop).map_err(Reject::Full)?;
        self.note_ahead(height, out);
        Ok(())
    }

    fn note_ahead(&self, height: u64, out: &mut Out) {
        if height > self.height() {
            out.behind = Some(self.height());
        }
    }

    fn on_vote(&mut self, v: &Vote, out: &mut Out) -> Result<(), Reject> {
        if v.height < self.height() && !self.chain.in_window(v.height) {
            return Err(Reject::Old);
        }
        if v.ext.data.len() > self.cfg.max_ext {
            return Err(Reject::TooLarge);
        }
        if !self.chain.sound_vote(v) {
            return Err(Reject::Signature);
        }
        if v.height < self.height() {
            let at = (v.height, v.kind, v.round, v.seat);
            let recorded = self.chain.vote(v.height, v.kind, v.round, v.seat);
            if let Some(w) = self.votes.get(&at).or(recorded).filter(|w| *w != v) {
                let pair = Box::new((w.clone(), v.clone()));
                self.convict(v.seat, Evidence::DoubleVote(pair));
            }
            self.keep(v.clone());
            return Ok(());
        }
        let m = self.at(v.height)?;
        // The first other vote of the seat in this round, if any.
        let other = m
            .log
            .votes()
            .find(|(k, r, s, _, w)| (*k, *r, *s) == (v.kind, v.round, v.seat) && *w != v)
            .map(|x| x.4.clone());
        let done = m.receive_vote(v.kind, v.round, v.seat, v.value, v.clone(), false);
        if let Some(w) = other {
            self.convict(v.seat, Evidence::DoubleVote(Box::new((w, v.clone()))));
        }
        done.map_err(Reject::Full)?;
        self.note_ahead(v.height, out);
        Ok(())
    }

    // One piece of evidence per seat and epoch is enough.
    fn convict(&mut self, seat: u32, e: Evidence) {
        let epoch = e.epoch();
        let nth = usize::try_from(epoch).unwrap_or(usize::MAX);
        let Some(roster) = self.cfg.epochs.values().nth(nth).cloned() else {
            return;
        };
        let convicted = |x: &Evidence| x.convicts(&self.cfg.instance, &roster).contains(&seat);
        let known = |x: &Evidence| x.epoch() == epoch && convicted(x);
        if !self.evidence.iter().any(known) && convicted(&e) {
            self.evidence.push(e);
        }
    }

    // A vote of a decided height, for the record.
    fn keep(&mut self, v: Vote) {
        if self.cfg.recorded(&v) && !self.chain.has_vote(&v) {
            let at = (v.height, v.kind, v.round, v.seat);
            self.votes.entry(at).or_insert(v);
        }
    }

    fn on_ratify(&mut self, r: &Ratify, out: &mut Out) -> Result<(), Reject> {
        if r.height < self.height() && !self.chain.in_window(r.height) {
            return Err(Reject::Old);
        }
        if r.ext.data.len() > self.cfg.max_ext {
            return Err(Reject::TooLarge);
        }
        let held = self.ratifies.get(&(r.height, r.seat));
        if held.is_some_and(|h| h.contains(r)) {
            return Ok(());
        }
        if held.map_or(0, Vec::len) >= 2 {
            return Err(Reject::Full(LogError::Votes));
        }
        if !self.chain.sound_ratify(r) {
            return Err(Reject::Signature);
        }
        let held = self.ratifies.entry((r.height, r.seat)).or_default();
        held.push(r.clone());
        if let [a, b] = &held[..] {
            let e = Evidence::DoubleRatify(Box::new((a.clone(), b.clone())));
            self.convict(r.seat, e);
        }
        self.note_ahead(r.height, out);
        self.judge(r.height, out);
        Ok(())
    }

    // Compare the RATIFYs of a decided height with this node's own chain.
    fn judge(&mut self, height: u64, out: &mut Out) {
        let Some(digest) = self.chain.digest(height).filter(|_| height >= 1) else {
            return;
        };
        let of_height = self.ratifies.range((height, 0)..=(height, u32::MAX));
        let (mine, other): (Vec<_>, Vec<_>) = of_height
            .flat_map(|(_, rs)| rs)
            .partition(|r| r.digest == digest);
        if let Some(r) = other.first() {
            self.alarm.get_or_insert_with(|| (*r).clone());
        }
        let Some(roster) = self.cfg.roster(height) else {
            return;
        };
        let p = roster.powers();
        let everybody = p.sum(mine.iter().map(|r| r.seat)) == p.total();
        if height > self.certified
            && let Some(cert) = Certificate::collect(mine)
            && cert.power(p) >= self.threshold.of(p)
        {
            self.certified = height;
            let from = self.machine.params.seat.unwrap_or(u32::MAX);
            let messages = self.app.certified(&self.chain, &cert);
            let wrap = |bytes| Msg::App { from, bytes };
            out.send.extend(messages.into_iter().map(wrap));
        }
        if everybody && height + 1 == self.height() {
            self.apply(Rule::Start, out);
        }
    }

    fn on_commit(&mut self, b: &Arc<Block>, c: &Commit, out: &mut Out) -> Result<(), Reject> {
        let height = b.header().height;
        if height < self.height() {
            return Err(Reject::Old);
        }
        if height > self.height() {
            return Err(Reject::Ahead);
        }
        if !valid(&self.chain, &self.app, &self.checked, b) {
            return Err(Reject::Block(
                self.chain.check(b).err().unwrap_or(BlockError::Size),
            ));
        }
        let roster = self.cfg.roster(height).ok_or(Reject::Range)?;
        let commit = c.settle(b, roster).ok_or(Reject::Commit)?;
        self.decide(b.clone(), commit, out);
        Ok(())
    }

    /// Apply enabled rules, in the order `pick` chooses, until none is left.
    fn progress(&mut self, out: &mut Out) {
        loop {
            let mut rules = self
                .machine
                .enabled(&|b| valid(&self.chain, &self.app, &self.checked, b));
            // The start of a height is the caller's or `judge`'s.
            rules.retain(|r| *r != Rule::Start);
            if rules.is_empty() {
                return;
            }
            let at = (self.pick)(&rules).min(rules.len() - 1);
            self.apply(rules[at], out);
        }
    }

    fn apply(&mut self, rule: Rule, out: &mut Out) {
        let (chain, app, checked) = (&self.chain, &self.app, &self.checked);
        let effects = self.machine.fire(rule, &|b| valid(chain, app, checked, b));
        let Some(effects) = effects else {
            return;
        };
        let height = self.height();
        out.rules.push((height, rule));
        for e in effects {
            match e {
                Effect::Schedule { timer, round } => out.timers.push((height, timer, round)),
                Effect::Propose {
                    round,
                    value,
                    valid_round,
                } => self.propose(round, value, valid_round, out),
                Effect::Vote { kind, round, id } => self.vote(kind, round, id, out),
                Effect::Decide { round, id } => {
                    let Some(block) = self.machine.log.value(&id).cloned() else {
                        continue;
                    };
                    let mut votes: Vec<Vote> = self
                        .machine
                        .log
                        .votes()
                        .filter(|x| (x.0, x.1, x.3) == (Kind::Precommit, round, Some(id)))
                        .map(|x| x.4.clone())
                        .collect();
                    votes.sort_by_key(|v| v.seat);
                    self.decide(block, Commit { round, votes }, out);
                }
            }
        }
    }

    fn propose(
        &mut self,
        round: u32,
        value: Option<Hash>,
        valid_round: Option<u32>,
        out: &mut Out,
    ) {
        let height = self.height();
        let (Some(seat), Some((epoch, ..))) = (self.seat(), self.epoch(height)) else {
            return;
        };
        let (block, polka) = match value.and_then(|id| self.machine.log.value(&id).cloned()) {
            Some(block) => {
                let of = |x: &(Kind, u32, u32, Option<Hash>, &Vote)| {
                    x.0 == Kind::Prevote && Some(x.1) == valid_round && x.3 == value
                };
                let mut votes: Vec<_> = self.machine.log.votes().filter(of).collect();
                votes.sort_by_key(|x| x.2);
                (block, votes.into_iter().map(|x| x.4.clone()).collect())
            }
            None => {
                let header = Header {
                    instance: self.cfg.instance,
                    epoch,
                    height,
                    parent: self.chain.head(),
                    maker: seat,
                    round,
                };
                let items = self.app.items(&self.chain);
                let record = self.pending();
                let Some(b) = Block::new(header, items, record, self.cfg.handoff(height)) else {
                    return;
                };
                (Arc::new(b), vec![])
            }
        };
        let p = Proposal {
            round,
            block,
            valid_round,
            seat,
            polka,
            sig: vec![],
        }
        .signed_by(&self.key);
        let prop = Prop {
            value: p.block.clone(),
            id: p.block.id(),
            valid_round,
        };
        let _ = self.machine.receive_proposal(round, prop);
        self.own.1.push(p.clone());
        out.send.push(Msg::Proposal(p));
    }

    /// Every vote the next block may record and does not have yet.
    fn pending(&self) -> Record {
        let free = |r: &&Ratify| {
            self.chain.in_window(r.height) && self.chain.ratify(r.height, r.seat).is_none()
        };
        Record {
            votes: self
                .votes
                .values()
                .filter(|v| self.chain.in_window(v.height) && !self.chain.has_vote(v))
                .cloned()
                .collect(),
            ratifies: self
                .ratifies
                .values()
                .filter_map(|rs| rs.first())
                .filter(free)
                .cloned()
                .collect(),
        }
    }

    fn log_vote_own(&mut self, v: &Vote) -> Result<bool, LogError> {
        self.machine
            .receive_vote(v.kind, v.round, v.seat, v.value, v.clone(), true)
    }

    fn vote(&mut self, kind: Kind, round: u32, id: Option<Hash>, out: &mut Out) {
        let height = self.height();
        let (Some(seat), Some((epoch, ..))) = (self.seat(), self.epoch(height)) else {
            return;
        };
        let ext = match kind {
            Kind::Prevote => Extension::default(),
            Kind::Precommit => {
                let block = id.and_then(|id| self.machine.log.value(&id).cloned());
                self.app.precommit(&self.chain, round, block.as_deref())
            }
        };
        let v = Vote::new(kind, self.cfg.instance, epoch, height, round, id, seat, ext)
            .signed_by(&self.key);
        let _ = self.log_vote_own(&v);
        self.own.0.push(v.clone());
        out.send.push(Msg::Vote(v));
    }

    // Lines 50 to 54, and the RATIFY.
    fn decide(&mut self, block: Arc<Block>, commit: Commit, out: &mut Out) {
        let height = self.height();
        let kept: Vec<Vote> = self.machine.log.votes().map(|x| x.4.clone()).collect();
        self.chain.push(Decided { block, commit });
        kept.into_iter().for_each(|v| self.keep(v));
        let (chain, late) = (&self.chain, self.cfg.late);
        self.votes
            .retain(|k, v| chain.in_window(k.0) && !chain.has_vote(v));
        self.ratifies.retain(|k, _| k.0 + late > height);
        self.checked.borrow_mut().clear();
        self.own = (vec![], vec![]);
        self.app.decided(&self.chain);
        if let Some(ext) = self.app.ratify(&self.chain) {
            self.ratify(height, ext, out);
        }
        let next = self.later.remove(&(height + 1));
        if let Some(m) = next.or_else(|| open(&self.cfg, &self.public, height + 1)) {
            self.machine = m;
        }
        if self.cfg.waits.commit.is_none() {
            self.apply(Rule::Start, out);
        } else {
            out.timers.push((height + 1, Timer::Commit, 0));
        }
        self.judge(height, out);
        if !self.later.is_empty() {
            out.behind = Some(self.height());
        }
    }

    // (F1) the chain up to `height` has been executed. (F2) it extends the
    // last digest signed, under the epoch's one closing digest: the digest
    // is of this node's own chain, which only grows, and the check guards
    // against a restored record that does not fit it.
    fn ratify(&mut self, height: u64, ext: Extension, out: &mut Out) {
        let Some((epoch, before, roster)) = self.epoch(height) else {
            return;
        };
        let (Some(closing), Some(digest)) = (self.chain.digest(before), self.chain.digest(height))
        else {
            return;
        };
        let Some(seat) = roster.seat_of(&self.public) else {
            return;
        };
        if let Some(last) = &self.ratified
            && (last.height >= height || self.chain.digest(last.height) != Some(last.digest))
        {
            return;
        }
        let r = Ratify {
            instance: self.cfg.instance,
            epoch,
            height,
            closing,
            digest,
            seat,
            ext,
            sig: Default::default(),
        }
        .signed_by(&self.key);
        self.ratified = Some(r.clone());
        let held = self.ratifies.entry((height, seat)).or_default();
        if !held.contains(&r) {
            held.insert(0, r.clone());
        }
        out.send.push(Msg::Ratify(r));
    }

    /// Sign the RATIFY of a decided height for which [App::ratify] had
    /// nothing yet. None if the node signed for this height or a later one.
    pub fn provide(&mut self, height: u64, ext: Extension) -> Option<Out> {
        let mut out = Out::default();
        self.ratify(height, ext, &mut out);
        if out.send.is_empty() {
            return None;
        }
        self.judge(height, &mut out);
        self.progress(&mut out);
        Some(self.finish(out))
    }

    fn durable(&self) -> Durable {
        let c = &self.machine.control;
        let named: Vec<Hash> = [c.locked, c.valid].iter().flatten().map(|x| x.1).collect();
        let mut blocks: Vec<(u32, Arc<Block>, Option<u32>)> = vec![];
        for (r, p) in self.machine.log.all_proposals() {
            if named.contains(&p.id) && blocks.iter().all(|b| b.1.id() != p.id) {
                blocks.push((r, p.value.clone(), p.valid_round));
            }
        }
        Durable {
            chain: self.chain.clone(),
            control: c.clone(),
            blocks,
            votes: self.own.0.clone(),
            proposals: self.own.1.clone(),
            ratified: self.ratified.clone(),
        }
    }

    // Anything signed, and any change of the variables, is written first.
    fn finish(&self, mut out: Out) -> Out {
        if !out.rules.is_empty() || !out.send.is_empty() {
            out.durable = Some(Box::new(self.durable()));
        }
        out
    }
}
