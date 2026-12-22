//! Consensus nodes of `pqtr_tske::bft` driven beside the model's step function
//! (`tstep` of Tendermint_Model.thy, with the history of honest precommits that Round_Key.thy
//! adds). The test is the network: it decides which logged message reaches which node and
//! when, fires timeouts, and signs for corrupt seats. Every action of a node is named as a
//! model event and fed to the model of that height, which must accept it; after every call the
//! model's state of that party must equal the node's own round, step, lock and decision.
//!
//! How an action becomes an event:
//!
//! | the node sends                   | event                                              |
//! |----------------------------------|----------------------------------------------------|
//! | a prevote for a block            | `Prevote p v vr`, vr the valid round of the proposal it holds for the round |
//! | a prevote for nil                | `PrevoteNil p`                                     |
//! | a precommit for a block          | `Precommit p v`                                    |
//! | a precommit for nil              | `PrecommitNil p`                                   |
//! | `Decided` with a certificate     | `Decide p r v`, r the certificate's round          |
//! | anything of a higher round       | `NextRound p r` first                              |
//! | (a corrupt seat's signed vote)   | `ByzPrevote` / `ByzPrecommit`, when it is signed   |
//! | a proposal                       | none: the model takes proposals from the environment |
//!
//! The model is one height. Each height has its own model state; a seat corrupted at any time
//! is corrupted in all of them.
#![allow(dead_code)]
use pqtr_conformance::{Reply, Runner};
use pqtr_core::{Hash, keccak};
use pqtr_tske::bft::{
    Block, Cert, Chain, ConformanceView, Msg, Node, Proposal, Timeout, Vote, VoteKind,
};
use pqtr_tske::params::Seat;
use pqtr_tske::sig::SigningKey;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

pub const NEEDS: &[&str] = &[
    "tm_new",
    "tm_step",
    "tm_try",
    "tm_pstate",
    "tm_precommitters",
    "tm_prevoters",
];
pub const CHAIN_ID: u64 = 9;
pub const FIRST_HEIGHT: u64 = 1;

/// How many events of each kind a run fed to the model.
#[derive(Default, Debug, Clone)]
pub struct Stats {
    pub prevote_fresh: usize,
    pub prevote_valid_round: usize,
    pub prevote_nil: usize,
    /// Nil prevotes on a proposal the node may not vote for because of its lock; for each the
    /// model refused the prevote for the proposal.
    pub nil_by_lock: usize,
    pub precommit: usize,
    pub precommit_nil: usize,
    pub decide: usize,
    pub next_round: usize,
    /// Round changes that no precommit timeout made (Algorithm 1, line 55).
    pub round_skip: usize,
    pub byz: usize,
    pub corruptions: usize,
    pub relocks: usize,
}

impl Stats {
    pub fn add(&mut self, o: &Stats) {
        self.prevote_fresh += o.prevote_fresh;
        self.prevote_valid_round += o.prevote_valid_round;
        self.prevote_nil += o.prevote_nil;
        self.nil_by_lock += o.nil_by_lock;
        self.precommit += o.precommit;
        self.precommit_nil += o.precommit_nil;
        self.decide += o.decide;
        self.next_round += o.next_round;
        self.round_skip += o.round_skip;
        self.byz += o.byz;
        self.corruptions += o.corruptions;
        self.relocks += o.relocks;
    }
}

pub struct Tm {
    pub r: Runner,
    pub n: usize,
    pub f: usize,
    /// Feed every event under the strict guards as well.
    pub strict: bool,
    pub chain: Arc<Chain>,
    pub keys: Vec<Arc<SigningKey>>,
    pub genesis: Hash,
    pub nodes: Vec<Option<Node>>,
    pub log: Vec<(Seat, Msg)>,
    pub blocks: BTreeMap<Hash, Block>,
    pub corrupt: BTreeSet<Seat>,
    pub stats: Stats,
    /// Nodes are driven through this height and no further.
    pub last_height: u64,
    /// Every event fed, in order, with its height.
    pub trace: Vec<(u64, String)>,
    models: BTreeMap<u64, i128>,
    ids: BTreeMap<Hash, i128>,
    delivered: BTreeSet<(usize, Seat)>,
}

#[derive(Clone, Copy)]
enum Cause<'a> {
    Start,
    Handle(&'a Msg),
    Timeout(Timeout),
}

/// The model's state of one party.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PState {
    pub round: i128,
    pub step: i128,
    pub locked_value: Option<i128>,
    pub locked_round: Option<i128>,
    pub decision: Option<(i128, i128)>,
}

fn opt_tok(x: Option<i128>) -> String {
    match x {
        None => "0".to_string(),
        Some(x) => format!("1 {x}"),
    }
}

impl Tm {
    /// `n` seats, all honest, nothing started. None if the runner is not built.
    pub fn new(tag: &str, n: usize, strict: bool) -> Option<Self> {
        let r = Runner::start(NEEDS)?;
        let (roster, keys) = pqtr_tske::sim::roster(tag.as_bytes(), n);
        let chain = Arc::new(Chain {
            chain_id: CHAIN_ID,
            roster,
        });
        let genesis = keccak(&[b"conformance-genesis", tag.as_bytes()]);
        let nodes = (0..n)
            .map(|s| {
                let mut node = Node::new(
                    s as Seat,
                    keys[s].clone(),
                    chain.clone(),
                    genesis,
                    FIRST_HEIGHT,
                );
                node.outcome = s as u32 % 2;
                Some(node)
            })
            .collect();
        assert_eq!(n % 3, 1, "the model has n = 3f + 1");
        assert_eq!(chain.quorum(), 2 * chain.f() + 1);
        Some(Self {
            r,
            n,
            f: (n - 1) / 3,
            strict,
            chain,
            keys,
            genesis,
            nodes,
            log: vec![],
            blocks: BTreeMap::new(),
            corrupt: BTreeSet::new(),
            stats: Stats::default(),
            last_height: FIRST_HEIGHT + 1,
            trace: vec![],
            models: BTreeMap::new(),
            ids: BTreeMap::new(),
            delivered: BTreeSet::new(),
        })
    }

    /// The integer that names a block in the model.
    pub fn id(&mut self, h: Hash) -> i128 {
        let next = self.ids.len() as i128 + 100;
        *self.ids.entry(h).or_insert(next)
    }

    /// The model state of a height, created on first use with the corruptions so far.
    pub fn model(&mut self, height: u64) -> i128 {
        if let Some(m) = self.models.get(&height) {
            return *m;
        }
        let m = self.r.ints("tm_new")[0];
        self.models.insert(height, m);
        for seat in self.corrupt.clone() {
            self.feed(height, format!("cor {seat}"));
        }
        m
    }

    pub fn heights(&self) -> Vec<u64> {
        self.models.keys().copied().collect()
    }

    fn tail(&self) -> String {
        let from = self.trace.len().saturating_sub(40);
        self.trace[from..]
            .iter()
            .map(|(h, e)| format!("  height {h}: {e}\n"))
            .collect()
    }

    /// Would the model take this event now? The state does not move.
    pub fn accepts(&mut self, height: u64, event: &str, strict: bool) -> bool {
        let m = self.model(height);
        let f = self.f;
        self.r
            .ints(&format!("tm_try {m} {f} {} {event}", strict as u8))[0]
            == 1
    }

    /// One event; the model must take it.
    pub fn feed(&mut self, height: u64, event: String) {
        let m = self.model(height);
        let (f, strict) = (self.f, self.strict as u8);
        let ok = self.r.ints(&format!("tm_step {m} {f} {strict} {event}"))[0] == 1;
        if !ok {
            let loose = self.strict && self.accepts(height, &event, false);
            panic!(
                "the model refuses `{event}` at height {height} (strict = {}; accepted without the strict guards: {loose})\nevents before it:\n{}",
                self.strict,
                self.tail()
            );
        }
        self.trace.push((height, event));
    }

    pub fn pstate(&mut self, height: u64, seat: Seat) -> PState {
        let m = self.model(height);
        let reply = self.r.call(&format!("tm_pstate {m} {seat}"));
        let mut t = Reply::new(&reply);
        let s = PState {
            round: t.int(),
            step: t.int(),
            locked_value: t.opt(Reply::int),
            locked_round: t.opt(Reply::int),
            decision: t.opt(|t| (t.int(), t.int())),
        };
        t.end();
        s
    }

    /// How many parties the model has seen send this prevote or precommit.
    pub fn voters(&mut self, kind: VoteKind, height: u64, round: u32, block: Option<Hash>) -> i128 {
        let m = self.model(height);
        let v = opt_tok(block.map(|b| self.id(b)));
        let cmd = match kind {
            VoteKind::Prevote => "tm_prevoters",
            VoteKind::Precommit => "tm_precommitters",
        };
        self.r.ints(&format!("{cmd} {m} {round} {v}"))[0]
    }

    pub fn view(&self, seat: Seat) -> ConformanceView {
        self.nodes[seat as usize]
            .as_ref()
            .expect("an honest seat")
            .conformance_view()
    }

    pub fn honest(&self) -> Vec<Seat> {
        (0..self.n as Seat)
            .filter(|s| self.nodes[*s as usize].is_some())
            .collect()
    }

    // ----- the adversary -----

    /// The seat is the adversary's from now on, in every height. Its node is gone; its key
    /// signs whatever the test asks.
    pub fn corrupt(&mut self, seat: Seat) {
        assert!(self.corrupt.insert(seat));
        self.nodes[seat as usize] = None;
        for h in self.heights() {
            self.feed(h, format!("cor {seat}"));
        }
        self.stats.corruptions += 1;
    }

    /// A corrupt seat signs a vote. The model learns of it now; nodes when it is delivered.
    pub fn byz_vote(
        &mut self,
        seat: Seat,
        kind: VoteKind,
        height: u64,
        round: u32,
        block: Option<Hash>,
    ) -> usize {
        assert!(self.corrupt.contains(&seat));
        let v = Vote::sign(
            CHAIN_ID,
            &self.keys[seat as usize],
            seat,
            kind,
            height,
            round,
            block,
        );
        let value = opt_tok(block.map(|b| self.id(b)));
        let tag = match kind {
            VoteKind::Prevote => "bpv",
            VoteKind::Precommit => "bpc",
        };
        self.feed(height, format!("{tag} {seat} {round} {value}"));
        self.stats.byz += 1;
        self.log.push((seat, Msg::Vote(v)));
        self.log.len() - 1
    }

    /// A vote in `seat`'s name signed with `signer`'s key. No node may count it, and the
    /// model is told nothing.
    pub fn forged_vote(
        &mut self,
        seat: Seat,
        signer: Seat,
        kind: VoteKind,
        height: u64,
        round: u32,
        block: Option<Hash>,
    ) -> usize {
        assert_ne!(seat, signer);
        let v = Vote::sign(
            CHAIN_ID,
            &self.keys[signer as usize],
            seat,
            kind,
            height,
            round,
            block,
        );
        self.log.push((signer, Msg::Vote(v)));
        self.log.len() - 1
    }

    /// A corrupt seat signs a proposal. Nodes take it only in a round the seat leads.
    pub fn byz_propose(&mut self, seat: Seat, round: u32, block: Block, valid_round: i64) -> usize {
        assert!(self.corrupt.contains(&seat));
        self.blocks.insert(block.hash(), block.clone());
        let p = Proposal::sign(&self.keys[seat as usize], seat, round, block, valid_round);
        self.log.push((seat, Msg::Proposal(p)));
        self.log.len() - 1
    }

    /// A block of `height` on the parent the honest nodes extend.
    pub fn fresh_block(&mut self, height: u64, parent: Hash, outcome: u32, nonce: u64) -> Block {
        let b = Block {
            chain_id: CHAIN_ID,
            height,
            parent,
            outcome,
            carried: vec![],
            nonce,
        };
        self.blocks.insert(b.hash(), b.clone());
        b
    }

    /// Every precommit in the log for this block in this round, as a certificate, with a
    /// `Decided` message for it logged in a corrupt seat's name. The votes are the log's, so
    /// the model has them all.
    pub fn log_cert(&mut self, from: Seat, block: &Block, round: u32, take: usize) -> usize {
        let id = block.hash();
        let mut seats = BTreeSet::new();
        let votes: Vec<Vote> = self
            .log
            .iter()
            .filter_map(|(_, m)| match m {
                Msg::Vote(v)
                    if v.kind == VoteKind::Precommit
                        && v.height == block.height
                        && v.round == round
                        && v.block == Some(id)
                        && v.verify(&self.chain)
                        && seats.insert(v.seat) =>
                {
                    Some(v.clone())
                }
                _ => None,
            })
            .take(take)
            .collect();
        let cert = Cert {
            height: block.height,
            round,
            block: id,
            votes,
        };
        self.log.push((
            from,
            Msg::Decided {
                block: block.clone(),
                cert,
            },
        ));
        self.log.len() - 1
    }

    // ----- the network -----

    pub fn start(&mut self) {
        for seat in self.honest() {
            self.act(seat, Cause::Start);
        }
    }

    /// Hand logged message `idx` to `to`, whether or not it had it before. A node that has
    /// passed `last_height` takes nothing more, so a run with honest proposers ends.
    pub fn deliver(&mut self, idx: usize, to: Seat) {
        match &self.nodes[to as usize] {
            Some(node) if node.height <= self.last_height => {}
            _ => return,
        }
        self.delivered.insert((idx, to));
        let msg = self.log[idx].1.clone();
        self.act(to, Cause::Handle(&msg));
    }

    /// Every logged message that satisfies `pick`, to every seat in `to`, each at most once
    /// over the run (messages logged while this runs included).
    pub fn deliver_where(&mut self, to: &[Seat], pick: impl Fn(Seat, &Msg) -> bool) {
        let mut idx = 0;
        while idx < self.log.len() {
            if pick(self.log[idx].0, &self.log[idx].1) {
                for &seat in to {
                    if !self.delivered.contains(&(idx, seat)) {
                        self.deliver(idx, seat);
                    }
                }
            }
            idx += 1;
        }
    }

    pub fn flood(&mut self) {
        let all = self.honest();
        self.deliver_where(&all, |_, _| true);
    }

    pub fn timeout(&mut self, seat: Seat, t: Timeout) {
        if self.nodes[seat as usize]
            .as_ref()
            .is_some_and(|n| n.height <= self.last_height)
        {
            self.act(seat, Cause::Timeout(t));
        }
    }

    /// One call into a node; its actions go to the model, then the states are compared.
    fn act(&mut self, seat: Seat, cause: Cause) {
        let node = self.nodes[seat as usize].as_mut().expect("an honest seat");
        let before = node.conformance_view();
        let out = match cause {
            Cause::Start => node.start_round(0),
            Cause::Handle(m) => node.handle(m),
            Cause::Timeout(t) => node.timeout(t),
        };
        let after = node.conformance_view();
        let decided: BTreeMap<u64, (u32, Hash)> = node
            .decided
            .range(before.height..)
            .map(|(h, (b, c))| (*h, (c.round, b.hash())))
            .collect();

        // The proposal the node holds for (height, round), where the views show it.
        let mut held: BTreeMap<(u64, u32), (Hash, i64)> = BTreeMap::new();
        for (r, b, vr) in &before.proposals {
            held.insert((before.height, *r), (*b, *vr));
        }
        if let Cause::Handle(Msg::Proposal(p)) = cause {
            if p.verify(&self.chain) {
                held.entry((p.block.height, p.round))
                    .or_insert((p.block.hash(), p.valid_round));
            }
        }
        for (r, b, vr) in &after.proposals {
            held.insert((after.height, *r), (*b, *vr));
        }
        let mut prev: BTreeMap<u64, Hash> = BTreeMap::new();
        prev.insert(after.height, after.prev);
        prev.insert(before.height, before.prev);

        let mut cur: BTreeMap<u64, u32> = BTreeMap::new();
        cur.insert(before.height, before.round);
        // A propose timeout in the propose step is the one nil prevote no proposal caused.
        let mut timeout_nil = matches!(cause, Cause::Timeout(Timeout::Propose)) && before.step == 0;
        // The one round change a precommit timeout makes; any other is the skip of line 55.
        let by_timer = std::cell::Cell::new(
            matches!(cause, Cause::Timeout(Timeout::Precommit)) && before.precommit_timer,
        );
        let enter = |tm: &mut Tm, cur: &mut BTreeMap<u64, u32>, h: u64, r: u32| {
            let at = cur.entry(h).or_insert(0);
            assert!(
                r >= *at,
                "seat {seat} acts in round {r} of height {h} after round {at}"
            );
            if r > *at {
                tm.feed(h, format!("nr {seat} {r}"));
                tm.stats.next_round += 1;
                tm.stats.round_skip += !by_timer.replace(false) as usize;
                *at = r;
            }
        };
        for m in &out {
            match m {
                Msg::Proposal(p) => {
                    assert_eq!(p.seat, seat);
                    let h = p.block.height;
                    self.blocks.insert(p.block.hash(), p.block.clone());
                    held.entry((h, p.round))
                        .or_insert((p.block.hash(), p.valid_round));
                    enter(self, &mut cur, h, p.round);
                }
                Msg::Vote(v) => {
                    assert_eq!(v.seat, seat);
                    let h = v.height;
                    enter(self, &mut cur, h, v.round);
                    let proposal = held.get(&(h, v.round)).copied();
                    match (v.kind, v.block) {
                        (VoteKind::Prevote, Some(b)) => {
                            let id = self.id(b);
                            let vrs: Vec<i64> = match proposal {
                                Some((pb, vr)) => {
                                    assert_eq!(
                                        pb, b,
                                        "seat {seat} prevotes a block it holds no proposal for"
                                    );
                                    vec![vr]
                                }
                                // The node has left the height within this call: any logged
                                // proposal of the round for this block may be the one.
                                None => self.proposals_for(h, v.round, b),
                            };
                            let events: Vec<(i64, String)> = vrs
                                .iter()
                                .map(|vr| {
                                    (
                                        *vr,
                                        format!(
                                            "pv {seat} {id} {}",
                                            opt_tok((*vr >= 0).then_some(*vr as i128))
                                        ),
                                    )
                                })
                                .collect();
                            let strict = self.strict;
                            let (vr, event) = events
                                .iter()
                                .find(|(_, e)| self.accepts(h, e, strict))
                                .unwrap_or_else(|| {
                                    events.first().expect("a proposal for the prevoted block")
                                })
                                .clone();
                            self.feed(h, event);
                            if vr < 0 {
                                self.stats.prevote_fresh += 1
                            } else {
                                self.stats.prevote_valid_round += 1
                            }
                        }
                        (VoteKind::Prevote, None) => {
                            if !timeout_nil {
                                // Lines 22 and 28: the node holds a proposal and refuses it.
                                // If the block is valid here, the lock is the reason, and
                                // the model must refuse the prevote for it too.
                                let (pb, vr) = proposal
                                    .expect("a nil prevote without a timeout has a proposal");
                                let block = self.blocks.get(&pb).cloned();
                                let ok = block.is_some_and(|b| {
                                    b.chain_id == CHAIN_ID
                                        && b.height == h
                                        && prev.get(&h) == Some(&b.parent)
                                });
                                if ok {
                                    let id = self.id(pb);
                                    let e = format!(
                                        "pv {seat} {id} {}",
                                        opt_tok((vr >= 0).then_some(vr as i128))
                                    );
                                    assert!(
                                        !self.accepts(h, &e, false),
                                        "seat {seat} prevotes nil on a valid proposal where the model allows `{e}`\n{}",
                                        self.tail()
                                    );
                                    self.stats.nil_by_lock += 1;
                                }
                            }
                            self.feed(h, format!("pvn {seat}"));
                            self.stats.prevote_nil += 1;
                        }
                        (VoteKind::Precommit, Some(b)) => {
                            let id = self.id(b);
                            let was = self.pstate(h, seat).locked_value;
                            self.feed(h, format!("pc {seat} {id}"));
                            self.stats.precommit += 1;
                            self.stats.relocks += was.is_some_and(|w| w != id) as usize;
                        }
                        (VoteKind::Precommit, None) => {
                            self.feed(h, format!("pcn {seat}"));
                            self.stats.precommit_nil += 1;
                        }
                    }
                    timeout_nil = false;
                }
                Msg::Decided { block, cert } => {
                    let h = block.height;
                    let id = self.id(block.hash());
                    assert_eq!(cert.block, block.hash());
                    self.blocks.insert(block.hash(), block.clone());
                    cur.entry(h).or_insert(0);
                    self.feed(h, format!("dec {seat} {} {id}", cert.round));
                    self.stats.decide += 1;
                    cur.insert(h + 1, 0);
                    prev.entry(h + 1).or_insert(block.hash());
                }
                Msg::Release(_) => {}
            }
        }
        enter(self, &mut cur, after.height, after.round);

        // The model's state of this party is the node's.
        let want = PState {
            round: after.round as i128,
            step: after.step as i128,
            locked_value: after.locked.map(|(_, b)| self.id(b)),
            locked_round: after.locked.map(|(r, _)| r as i128),
            decision: None,
        };
        let got = self.pstate(after.height, seat);
        assert_eq!(
            got,
            want,
            "seat {seat} at height {}: the model (left) and the node (right) differ\n{}",
            after.height,
            self.tail()
        );
        for (h, (round, block)) in decided {
            let id = self.id(block);
            assert_eq!(
                self.pstate(h, seat).decision,
                Some((round as i128, id)),
                "seat {seat}: decision of height {h}\n{}",
                self.tail()
            );
        }
        self.log.extend(out.into_iter().map(|m| (seat, m)));
    }

    fn proposals_for(&self, height: u64, round: u32, block: Hash) -> Vec<i64> {
        let mut vrs: Vec<i64> = self
            .log
            .iter()
            .filter_map(|(_, m)| match m {
                Msg::Proposal(p)
                    if p.block.height == height && p.round == round && p.block.hash() == block =>
                {
                    Some(p.valid_round)
                }
                _ => None,
            })
            .collect();
        vrs.sort_unstable();
        vrs.dedup();
        vrs
    }

    // ----- reading the log -----

    pub fn block_of(&self, height: u64, round: u32) -> Block {
        self.proposed_in(height, round).0
    }

    pub fn proposed_in(&self, height: u64, round: u32) -> (Block, i64) {
        self.log
            .iter()
            .find_map(|(_, m)| match m {
                Msg::Proposal(p) if p.round == round && p.block.height == height => {
                    Some((p.block.clone(), p.valid_round))
                }
                _ => None,
            })
            .expect("a proposal of the round")
    }
}

pub fn votes(
    kind: VoteKind,
    height: u64,
    round: u32,
    from: &[Seat],
) -> impl Fn(Seat, &Msg) -> bool + '_ {
    move |sender, m| {
        matches!(m, Msg::Vote(v) if v.kind == kind && v.round == round && v.height == height)
            && from.contains(&sender)
    }
}

pub fn proposal(height: u64, round: u32) -> impl Fn(Seat, &Msg) -> bool {
    move |_, m| matches!(m, Msg::Proposal(p) if p.round == round && p.block.height == height)
}
