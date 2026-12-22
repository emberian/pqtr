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
use pqtr_tske::params::{OUTCOME_ANY, Seat, Setup};
use pqtr_tske::pool::PoolPublic;
use pqtr_tske::roundkey::{Binding, LagrangeCache, RoundBook, RoundKeys, RoundSeeds, RoundSetup};
use pqtr_tske::sig::SigningKey;
use pqtr_tske::sim::{Silent, run_dkg};
use pqtr_tske::validator::{ShareBook, Validator};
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
    /// Pieces of evidence the nodes hold at the end that verify (all against corrupt seats).
    pub evidence: usize,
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
        self.evidence += o.evidence;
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
    /// With [Tm::with_release]: the pool whose shares the nodes hold, the round keys, and
    /// what the adversary took from the seats it corrupted.
    pub pool: Option<Arc<PoolPublic>>,
    pub round_keys: Option<Arc<RoundKeys>>,
    pub loot: BTreeMap<Seat, (Vec<ShareBook>, Option<RoundBook>)>,
    /// The round seeds the adversary has read from the looted round books, by (seat,
    /// height, round).
    pub loot_seeds: BTreeMap<(Seat, u64, u32), [u8; 32]>,
    /// (height, seat, round) of every vote a node sent with a layer.
    pub layers: BTreeSet<(u64, Seat, u32)>,
    /// (seat, slot, block) of every release a node sent.
    pub releases: Vec<(Seat, pqtr_core::Slot, Hash)>,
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
            pool: None,
            round_keys: None,
            loot: BTreeMap::new(),
            loot_seeds: BTreeMap::new(),
            layers: BTreeSet::new(),
            releases: vec![],
            delivered: BTreeSet::new(),
        })
    }

    /// As [Tm::new], and every node holds its shares of a pool generated by all seats for
    /// two heights with outcomes 0, 1 and "any". With `rounds > 0` every node also holds
    /// round keys for that many rounds of each height, so its non-nil precommits carry a layer.
    pub fn with_release(tag: &str, n: usize, strict: bool, rounds: u32) -> Option<Self> {
        let mut st = Self::new(tag, n, strict)?;
        let slots = (FIRST_HEIGHT..FIRST_HEIGHT + 2)
            .flat_map(|round| {
                [0, 1, OUTCOME_ANY].map(|outcome| pqtr_core::Slot {
                    chain_id: CHAIN_ID,
                    epoch: 1,
                    round,
                    outcome,
                })
            })
            .collect();
        let dealers = (0..n as Seat).collect();
        let setup = Arc::new(
            Setup::new(CHAIN_ID, 1, 0, st.chain.roster.clone(), dealers, slots)
                .expect("a pool setup"),
        );
        let validators = (0..n as Seat)
            .map(|s| {
                let seed = keccak(&[b"conformance-validator", tag.as_bytes(), &s.to_le_bytes()]);
                Validator::new(setup.clone(), s, st.keys[s as usize].clone(), seed)
            })
            .collect();
        let beacon = |i: u8| keccak(&[b"conformance-beacon", tag.as_bytes(), &[i]]);
        let out = run_dkg(
            &setup,
            validators,
            &mut Silent,
            (beacon(1), beacon(2), beacon(3)),
        )
        .expect("a pool");
        let mut round_books = BTreeMap::new();
        if rounds > 0 {
            let rs = Arc::new(
                RoundSetup::new(CHAIN_ID, 1, n, FIRST_HEIGHT, 2, rounds).expect("a round setup"),
            );
            let seeds: Vec<RoundSeeds> = (0..n as Seat)
                .map(|seat| {
                    let master = keccak(&[
                        b"conformance-round-master",
                        tag.as_bytes(),
                        &seat.to_le_bytes(),
                    ]);
                    RoundSeeds::generate(rs.clone(), seat, &master)
                })
                .collect();
            let roots = seeds.iter().map(|s| (s.seat, s.root())).collect();
            let keys = Arc::new(RoundKeys { setup: rs, roots });
            let grants: Vec<Vec<_>> = seeds
                .iter()
                .map(|holder| (0..n as Seat).map(|dealer| holder.grant(dealer)).collect())
                .collect();
            round_books = seeds
                .into_iter()
                .map(|s| (s.seat, RoundBook::new(keys.clone(), s)))
                .collect();
            for (holder, per_dealer) in grants.into_iter().enumerate() {
                for (dealer, grant) in per_dealer.into_iter().enumerate() {
                    round_books
                        .get_mut(&(dealer as Seat))
                        .unwrap()
                        .receive(holder as Seat, grant);
                }
            }
            st.round_keys = Some(keys);
        }
        for book in out.books {
            let seat = book.seat;
            let node = st.nodes[seat as usize].as_mut().unwrap();
            node.add_pool(out.pool.clone(), book)
                .expect("the node takes the pool");
            node.round_book = round_books.remove(&seat);
        }
        st.pool = Some(out.pool);
        Some(st)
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
        if let Some(mut node) = self.nodes[seat as usize].take() {
            self.loot.insert(
                seat,
                (std::mem::take(&mut node.books), node.round_book.take()),
            );
        }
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
                    // Round_Key.thy: a seed of round r leaves with the non-nil precommit of
                    // round r and with nothing else.
                    if v.layer.is_some() {
                        assert!(
                            v.kind == VoteKind::Precommit && v.block.is_some(),
                            "seat {seat} sends a layer outside a non-nil precommit"
                        );
                        self.layers.insert((h, seat, v.round));
                    }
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
                Msg::Release(r) => self.check_release(seat, r),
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

    // ----- release -----

    /// Rule (a): the share of a slot leaves a party after it has decided a block that
    /// realises the slot, and the release names that block. `seat` sends `r` now.
    pub fn check_release(&mut self, seat: Seat, r: &pqtr_tske::release::SignedRelease) {
        let pool = self.pool.clone().expect("a release needs a pool");
        let slot = pool.setup.slots[r.rel.slot as usize];
        let id = self.id(r.rel.block);
        let decision = self.pstate(slot.round, seat).decision;
        assert!(
            matches!(decision, Some((_, v)) if v == id),
            "seat {seat} releases its share of {slot:?} on a block the model has not decided for it: {decision:?}\n{}",
            self.tail()
        );
        assert_eq!((r.rel.seat, r.rel.pool), (seat, pool.setup.id));
        let block = &self.blocks[&r.rel.block];
        assert!(
            block.height == slot.round
                && (slot.outcome == block.outcome || slot.outcome == OUTCOME_ANY)
        );
        self.releases.push((seat, slot, r.rel.block));
    }

    /// `seed_out x j r` of Round_Key.thy against the seeds of (height, round) that anyone
    /// reads off the logged votes (`RoundKeys::seeds`, given every layered vote of the
    /// height, whatever its round): the same seats, for every round with a round key.
    /// Returns how many seeds are out.
    pub fn check_seeds(&mut self, height: u64) -> usize {
        let keys = self.round_keys.clone().expect("round keys");
        let m = self.model(height);
        let mut out = 0;
        for round in 0..keys.setup.rounds {
            let layered = self.log.iter().filter_map(|(_, msg)| match msg {
                Msg::Vote(v) if v.height == height => Some((v.seat, v.layer.as_ref()?)),
                _ => None,
            });
            let code: BTreeSet<Seat> = keys.seeds(height, round, layered).into_keys().collect();
            let model: BTreeSet<Seat> = (0..self.n as Seat)
                .filter(|j| self.r.ints(&format!("rk_seed_out {m} {j} {round}"))[0] == 1)
                .collect();
            assert_eq!(
                code, model,
                "the seats whose seed of round {round} of height {height} is out: code, model"
            );
            let sent: BTreeSet<Seat> = self
                .layers
                .iter()
                .filter(|(h, _, r)| (*h, *r) == (height, round))
                .map(|x| x.1)
                .collect();
            assert_eq!(sent, model);
            out += code.len();
        }
        out
    }

    /// For every layer an honest node sent at `height`: the adversary opens it with the seeds
    /// in the log and its own (`RoundKeys::open`) exactly if the model counts 2f+1 exposed
    /// shares of that layer (`exposed` of Consensus_Coupling.thy in the round-key instance).
    /// Returns (layers opened, layers closed).
    pub fn check_layers(&mut self, height: u64) -> (usize, usize) {
        let keys = self.round_keys.clone().expect("round keys");
        let (m, f) = (self.model(height), self.f);
        let votes: Vec<Vote> = self
            .log
            .iter()
            .filter_map(|(_, msg)| match msg {
                Msg::Vote(v)
                    if v.height == height
                        && v.layer.is_some()
                        && self.layers.contains(&(height, v.seat, v.round)) =>
                {
                    Some(v.clone())
                }
                _ => None,
            })
            .collect();
        let (mut open, mut closed) = (0, 0);
        for v in votes {
            let layered = self.log.iter().filter_map(|(_, msg)| match msg {
                Msg::Vote(v) if v.height == height => Some((v.seat, v.layer.as_ref()?)),
                _ => None,
            });
            let mut seeds = keys.seeds(height, v.round, layered);
            // The adversary's own seeds of the round. A corrupt seat's book reveals its seed
            // in the layer it makes for the round, and it makes one layer for a round, so
            // the adversary keeps the seed it read. The book of a seat corrupted after it
            // sent the round's layer holds no seed of the round: that seed is in the log.
            for (seat, (_, book)) in &mut self.loot {
                let own = Binding {
                    chain_id: CHAIN_ID,
                    height,
                    round: v.round,
                    seat: *seat,
                    block: [0; 32],
                };
                let at = (*seat, height, v.round);
                if let Some(layer) = book.as_mut().and_then(|b| b.layer(&own, &[])) {
                    self.loot_seeds.insert(at, layer.opening.seed);
                }
                if let Some(seed) = self.loot_seeds.get(&at) {
                    seeds.insert(*seat, *seed);
                }
            }
            let bind: Binding = v.binding(CHAIN_ID).expect("a non-nil vote");
            let opens = keys
                .open(
                    &bind,
                    v.layer.as_ref().unwrap(),
                    &seeds,
                    &mut LagrangeCache::new(),
                )
                .is_ok();
            let id = self.id(v.block.unwrap());
            let exposed = self
                .r
                .ints(&format!("rk_exposed {m} {f} {} {} {id}", v.seat, v.round))[0];
            assert_eq!(
                opens,
                exposed >= 2 * f as i128 + 1,
                "the layer of seat {} for round {}: the adversary opens it: {opens}; exposed shares in the model: {exposed}",
                v.seat,
                v.round
            );
            if opens { open += 1 } else { closed += 1 }
        }
        (open, closed)
    }

    /// Evidence the nodes collected names only seats the model has as corrupted. Returns how
    /// many pieces verified.
    pub fn check_evidence(&mut self) -> usize {
        let mut found = vec![];
        for node in self.nodes.iter().flatten() {
            for ev in &node.evidence {
                if let Some(seat) = ev.verify(&self.chain, &node.pools) {
                    found.push(seat);
                }
            }
        }
        for seat in &found {
            assert!(
                self.corrupt.contains(seat),
                "evidence against honest seat {seat}"
            );
            for h in self.heights() {
                let m = self.model(h);
                assert_eq!(self.r.ints(&format!("tm_corrupted {m} {seat}"))[0], 1);
            }
        }
        found.len()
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

pub const G0: [Seat; 2] = [1, 3];
pub const G1: [Seat; 2] = [2, 5];
pub const G2: [Seat; 1] = [0];
pub const Z: [Seat; 2] = [4, 6];
pub const HONEST: [Seat; 5] = [0, 1, 2, 3, 5];

/// The schedule of `six_rounds` in pqtr-tske's `tests_roundkey.rs` (n = 7, f = 2): honest
/// proposers lead rounds 0, 1, 2 and 4 and propose what the algorithm tells them, Z leads
/// rounds 3 and 5. Every honest validator precommits u in some round and w is decided.
/// Two changes from that test: a locked validator is handed the proposal it must refuse, in
/// rounds 1 and 3, where the Rust test lets its propose timer fire. `st` has seven seats and
/// is not started. Returns u and w.
pub fn six_rounds(st: &mut Tm) -> (Block, Block) {
    use VoteKind::*;
    const H: u64 = FIRST_HEIGHT;
    Z.iter().for_each(|&z| st.corrupt(z));
    let g01: Vec<Seat> = G0.iter().chain(&G1).copied().collect();
    let g02: Vec<Seat> = G0.iter().chain(&G2).copied().collect();
    let g12: Vec<Seat> = G1.iter().chain(&G2).copied().collect();
    let with_z = |seats: &[Seat]| -> Vec<Seat> { seats.iter().chain(&Z).copied().collect() };
    let z_prevotes = |st: &mut Tm, round: u32, block: &Block| {
        Z.iter().for_each(|&s| {
            st.byz_vote(s, Prevote, H, round, Some(block.hash()));
        });
    };
    let time_out =
        |st: &mut Tm, seats: &[Seat], t: Timeout| seats.iter().for_each(|&s| st.timeout(s, t));
    let advance = |st: &mut Tm, round: u32| {
        st.deliver_where(&HONEST, votes(Precommit, H, round, &HONEST));
        time_out(st, &HONEST, Timeout::Precommit);
        for s in HONEST {
            let v = st.view(s);
            assert_eq!((v.height, v.round), (H, round + 1));
        }
    };
    let miss_the_polka = |st: &mut Tm, round: u32, seats: &[Seat]| {
        st.deliver_where(seats, votes(Prevote, H, round, &HONEST));
        time_out(st, seats, Timeout::Prevote);
    };
    st.nodes[1].as_mut().unwrap().outcome = 0;
    st.nodes[2].as_mut().unwrap().outcome = 1;
    st.start();

    // Round 0. Seat 1 proposes u. G0, G1 and Z prevote it; G0 sees the polka and locks u.
    let u = st.block_of(H, 0);
    st.deliver_where(&g01, proposal(H, 0));
    time_out(st, &G2, Timeout::Propose);
    z_prevotes(st, 0, &u);
    st.deliver_where(&G0, votes(Prevote, H, 0, &with_z(&g01)));
    miss_the_polka(st, 0, &g12);
    advance(st, 0);

    // Round 1. Seat 2 proposes w. G1, G2 and Z prevote it: a polka no honest validator sees.
    // G0 holds its lock on u and refuses w (line 22).
    let w = st.block_of(H, 1);
    assert_eq!((u.outcome, w.outcome), (0, 1));
    st.deliver_where(&HONEST, proposal(H, 1));
    z_prevotes(st, 1, &w);
    miss_the_polka(st, 1, &HONEST);
    advance(st, 1);

    // Round 2. Seat 3 (G0) re-proposes u, its valid value, justified by round 0. G1 locks u.
    assert_eq!(st.proposed_in(H, 2), (u.clone(), 0));
    st.deliver_where(&G1, votes(Prevote, H, 0, &Z));
    st.deliver_where(&g01, proposal(H, 2));
    time_out(st, &G2, Timeout::Propose);
    z_prevotes(st, 2, &u);
    st.deliver_where(&G1, votes(Prevote, H, 2, &with_z(&g01)));
    miss_the_polka(st, 2, &g02);
    advance(st, 2);

    // Round 3. Z re-proposes w, justified by round 1. G0 (locked in round 0) and G2 prevote
    // it. G1, locked in round 2, sees the same polka of round 1 and refuses (line 28).
    st.byz_propose(4, 3, w.clone(), 1);
    st.deliver_where(&HONEST, votes(Prevote, H, 1, &Z));
    st.deliver_where(&HONEST, proposal(H, 3));
    z_prevotes(st, 3, &w);
    miss_the_polka(st, 3, &HONEST);
    advance(st, 3);

    // Round 4. Seat 5 (G1) re-proposes u, justified by round 2. G2, which prevoted nil, sees
    // the polka and locks u.
    assert_eq!(st.proposed_in(H, 4), (u.clone(), 2));
    st.deliver_where(&G0, votes(Prevote, H, 2, &Z));
    st.deliver_where(&g01, proposal(H, 4));
    time_out(st, &G2, Timeout::Propose);
    z_prevotes(st, 4, &u);
    st.deliver_where(&G2, proposal(H, 4));
    st.deliver_where(&G2, votes(Prevote, H, 4, &with_z(&g01)));
    miss_the_polka(st, 4, &g01);
    advance(st, 4);

    // Round 5. Z re-proposes w, justified by round 3. G0 and G1 precommit w; Z completes.
    st.byz_propose(6, 5, w.clone(), 3);
    st.deliver_where(&g01, votes(Prevote, H, 3, &Z));
    st.deliver_where(&g01, proposal(H, 5));
    time_out(st, &G2, Timeout::Propose);
    z_prevotes(st, 5, &w);
    st.deliver_where(&g01, votes(Prevote, H, 5, &with_z(&g01)));
    Z.iter().for_each(|&s| {
        st.byz_vote(s, Precommit, H, 5, Some(w.hash()));
    });
    st.flood();
    (u, w)
}
