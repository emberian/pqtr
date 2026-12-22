//! A network whose schedule belongs to the caller.
//!
//! Every message ever sent is in [Sim::log]. Before stabilisation the caller
//! delivers, delays, partitions, fires timers and corrupts as it likes;
//! [Sim::run] then plays a synchronous network in which everything sent to
//! an honest member arrives within a bound and timers keep time. The same
//! seed gives the same run.
use crate::chain::{Config, ConfigError};
use crate::machine::Rule;
use crate::msg::{Extension, Msg, Proposal, Ratify, Vote};
use crate::net::{Alarm, Network, carry_out};
use crate::node::{App, Durable, Node, Out, Reject};
use crate::roster::{Roster, RosterError};
use pqtr_core::{
    keccak,
    sig::{self, SigningKey, VerifyKey},
};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
use std::convert::Infallible;
use std::sync::Arc;

/// splitmix64: a schedule is a seed.
#[derive(Clone)]
pub struct Rng(pub u64);

impl Rng {
    pub fn draw(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Below `n`, or 0 if `n` is 0.
    pub fn below(&mut self, n: usize) -> usize {
        self.draw().checked_rem(n as u64).unwrap_or(0) as usize
    }

    pub fn chance(&mut self, percent: usize) -> bool {
        self.below(100) < percent
    }
}

/// Members of the simulated world. A member keeps its number when rosters
/// change; its seat may differ from epoch to epoch.
pub struct Members {
    pub public: Vec<VerifyKey>,
    pub secret: Vec<Arc<SigningKey>>,
}

impl Members {
    pub fn new(n: usize, seed: u64) -> Self {
        let key = |i: usize| {
            sig::keygen(&keccak(&[
                b"pqtr/bft/v1/sim-key",
                &seed.to_le_bytes(),
                &(i as u64).to_le_bytes(),
            ]))
        };
        let (public, secret) = (0..n).map(key).map(|(p, s)| (p, Arc::new(s))).unzip();
        Self { public, secret }
    }

    pub fn roster(&self, members: &[(usize, u64)]) -> Result<Arc<Roster>, RosterError> {
        let of = |(m, p): &(usize, u64)| (self.public[*m].clone(), *p);
        Roster::new(members.iter().map(of).collect(), None).map(|r| Arc::new(r.remembering()))
    }

    pub fn equal(&self) -> Result<Arc<Roster>, RosterError> {
        let all: Vec<_> = (0..self.public.len()).map(|m| (m, 1)).collect();
        self.roster(&all)
    }
}

/// Bytes sent, by what they are, each copy counted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Traffic {
    pub blocks: usize,
    pub votes: usize,
    pub ratifies: usize,
    pub commits: usize,
    pub app: usize,
}

impl Traffic {
    fn add(&mut self, m: &Msg) {
        let field = match m {
            Msg::Proposal(_) => &mut self.blocks,
            Msg::Vote(_) => &mut self.votes,
            Msg::Ratify(_) => &mut self.ratifies,
            Msg::Commit { .. } => &mut self.commits,
            Msg::App { .. } => &mut self.app,
        };
        *field += m.wire_len();
    }
}

pub struct Sim<A> {
    pub cfg: Arc<Config>,
    pub members: Members,
    /// None: corrupt, or crashed.
    pub nodes: Vec<Option<Node<A>>>,
    pub corrupt: BTreeSet<usize>,
    /// Sender and message, in the order sent.
    pub log: Vec<(usize, Msg)>,
    /// What each member's storage holds.
    pub disk: Vec<Option<Durable>>,
    /// Timers set and not fired: height, timer, round.
    pub timers: Vec<BTreeSet<Alarm>>,
    /// Every rule an honest member applied: member, height, rule.
    pub trace: Vec<(usize, u64, Rule)>,
    pub refused: BTreeMap<String, usize>,
    /// What each member has received.
    pub received: Vec<Traffic>,
    delivered: BTreeSet<(usize, usize)>,
    /// Members in different groups do not reach each other. Empty: whole.
    groups: Vec<usize>,
    behind: BTreeMap<usize, u64>,
    /// Every message before this one has reached everybody it can.
    settled: usize,
}

/// One member's side of the simulated network.
struct Port<'a> {
    m: usize,
    log: &'a mut Vec<(usize, Msg)>,
    disk: &'a mut Option<Durable>,
    timers: &'a mut BTreeSet<Alarm>,
    behind: &'a mut BTreeMap<usize, u64>,
}

impl Network for Port<'_> {
    type Error = Infallible;

    fn store(&mut self, state: Durable) -> Result<(), Infallible> {
        *self.disk = Some(state);
        Ok(())
    }

    fn broadcast(&mut self, msg: Msg) {
        self.log.push((self.m, msg));
    }

    // The log has no addressees: everybody may read what is sent to one.
    fn send(&mut self, _to: usize, msg: Msg) {
        self.broadcast(msg);
    }

    fn set_alarm(&mut self, alarm: Alarm, _after: u64) {
        self.timers.insert(alarm);
    }

    fn drop_alarms_below(&mut self, height: u64) {
        self.timers.retain(|t| t.0 >= height);
    }

    fn ask_commits(&mut self, from: u64) {
        self.behind.insert(self.m, from);
    }
}

impl<A: App> Sim<A> {
    pub fn new(
        cfg: Arc<Config>,
        members: Members,
        mut app: impl FnMut(usize) -> A,
    ) -> Result<Self, ConfigError> {
        let n = members.public.len();
        let node = |m: usize| {
            Node::new(
                cfg.clone(),
                members.secret[m].clone(),
                members.public[m].clone(),
                app(m),
            )
            .map(Some)
        };
        Ok(Self {
            nodes: (0..n).map(node).collect::<Result<_, _>>()?,
            cfg,
            members,
            corrupt: BTreeSet::new(),
            log: vec![],
            disk: vec![None; n],
            timers: vec![BTreeSet::new(); n],
            trace: vec![],
            refused: BTreeMap::new(),
            received: vec![Traffic::default(); n],
            delivered: BTreeSet::new(),
            groups: vec![],
            behind: BTreeMap::new(),
            settled: 0,
        })
    }

    pub fn honest(&self) -> impl Iterator<Item = (usize, &Node<A>)> {
        let all = self.nodes.iter().enumerate();
        all.filter_map(|(m, n)| n.as_ref().map(|n| (m, n)))
    }

    /// The members' networks and storage, apart from the nodes.
    fn split(&mut self, m: usize) -> (Option<&mut Node<A>>, Port<'_>) {
        let port = Port {
            m,
            log: &mut self.log,
            disk: &mut self.disk[m],
            timers: &mut self.timers[m],
            behind: &mut self.behind,
        };
        (self.nodes[m].as_mut(), port)
    }

    fn take(&mut self, m: usize, out: Out) {
        self.trace
            .extend(out.rules.iter().map(|(h, r)| (m, *h, *r)));
        if let (Some(node), mut port) = self.split(m) {
            let Ok(()) = carry_out(node, out, &mut port);
        }
    }

    pub fn start(&mut self) {
        for m in 0..self.nodes.len() {
            if let Some(out) = self.nodes[m].as_mut().map(Node::start) {
                self.take(m, out);
            }
        }
    }

    fn connected(&self, a: usize, b: usize) -> bool {
        self.groups.is_empty() || self.groups[a] == self.groups[b]
    }

    /// Give each member a group number, or heal with an empty list.
    pub fn partition(&mut self, groups: Vec<usize>) {
        assert!(groups.is_empty() || groups.len() == self.nodes.len());
        self.groups = groups;
    }

    /// Deliver a logged message to an honest member, once. A partition
    /// holds it back; so does a node that is not there yet ([Reject::Ahead]).
    pub fn deliver(&mut self, index: usize, to: usize) -> Option<Result<(), Reject>> {
        let (from, msg) = self.log.get(index)?;
        if *from == to || self.delivered.contains(&(index, to)) || !self.connected(*from, to) {
            return None;
        }
        let node = self.nodes[to].as_mut()?;
        let result = node.handle(msg);
        if let Err(Reject::Ahead) = result {
            self.behind.insert(to, node.height());
            return Some(Err(Reject::Ahead));
        }
        self.received[to].add(msg);
        self.delivered.insert((index, to));
        Some(match result {
            Ok(out) => {
                self.take(to, out);
                Ok(())
            }
            Err(e) => {
                *self.refused.entry(format!("{e:?}")).or_default() += 1;
                Err(e)
            }
        })
    }

    /// Deliver every logged message that `which` accepts, also those sent
    /// in the course of it.
    pub fn deliver_where(&mut self, to: &[usize], which: impl Fn(usize, &Msg) -> bool) {
        let mut index = 0;
        while index < self.log.len() {
            if which(self.log[index].0, &self.log[index].1) {
                for &m in to {
                    self.deliver(index, m);
                }
            }
            index += 1;
        }
    }

    /// Fire a timer the member has set.
    pub fn timeout(&mut self, m: usize, t: Alarm) -> bool {
        if !self.timers[m].remove(&t) {
            return false;
        }
        let Some(node) = self.nodes[m].as_mut() else {
            return false;
        };
        let out = node.timeout(t.0, t.1, t.2);
        self.take(m, out);
        true
    }

    /// The adversary takes over a member, with its whole state and its key.
    pub fn corrupt(&mut self, m: usize) -> Option<Node<A>> {
        self.corrupt.insert(m);
        self.timers[m].clear();
        self.nodes[m].take()
    }

    /// The member's application is done with this height: [Node::provide].
    pub fn provide(&mut self, m: usize, height: u64, ext: Extension) -> bool {
        let out = self.nodes[m].as_mut().and_then(|n| n.provide(height, ext));
        out.map(|out| self.take(m, out)).is_some()
    }

    /// An honest member stops. What it has on disk stays.
    pub fn crash(&mut self, m: usize) -> Option<A> {
        self.timers[m].clear();
        self.nodes[m].take().map(|n| n.app)
    }

    /// It comes back from its disk, and the network offers it everything
    /// again.
    pub fn restart(&mut self, m: usize, app: A) -> Result<(), ConfigError> {
        let (key, public) = (
            self.members.secret[m].clone(),
            self.members.public[m].clone(),
        );
        let (node, out) = match self.disk[m].clone() {
            Some(d) => Node::restore(self.cfg.clone(), key, public, app, d)?,
            None => {
                let mut node = Node::new(self.cfg.clone(), key, public, app)?;
                let out = node.start();
                (node, out)
            }
        };
        self.nodes[m] = Some(node);
        self.delivered.retain(|d| d.1 != m);
        self.settled = 0;
        self.take(m, out);
        Ok(())
    }

    /// Log a message for a corrupt member. Honest members' messages come
    /// from their nodes alone.
    pub fn inject(&mut self, from: usize, msg: Msg) -> usize {
        assert!(self.corrupt.contains(&from), "only corrupt members inject");
        self.log.push((from, msg));
        self.log.len() - 1
    }

    pub fn sign_vote(&self, m: usize, v: Vote) -> Msg {
        Msg::Vote(v.signed_by(&self.members.secret[m]))
    }

    pub fn sign_ratify(&self, m: usize, r: Ratify) -> Msg {
        Msg::Ratify(r.signed_by(&self.members.secret[m]))
    }

    pub fn sign_proposal(&self, m: usize, p: Proposal) -> Msg {
        Msg::Proposal(p.signed_by(&self.members.secret[m]))
    }

    /// Undelivered messages, as (index, member).
    pub fn pending(&mut self) -> Vec<(usize, usize)> {
        let waits = |s: &Self, i: usize, m: usize| {
            s.nodes[m].is_some() && s.log[i].0 != m && !s.delivered.contains(&(i, m))
        };
        let n = self.nodes.len();
        while self.settled < self.log.len() && !(0..n).any(|m| waits(self, self.settled, m)) {
            self.settled += 1;
        }
        let to = |i: usize| (0..n).map(move |m| (i, m));
        (self.settled..self.log.len())
            .flat_map(to)
            .filter(|(i, m)| waits(self, *i, *m) && self.connected(self.log[*i].0, *m))
            .collect()
    }

    /// Hand a member the decided blocks it lacks, from any honest member.
    pub fn catch_up(&mut self, m: usize) {
        while let Some(height) = self.nodes[m].as_ref().map(Node::height) {
            let offer = self
                .honest()
                .filter(|(p, _)| self.connected(*p, m))
                .find_map(|(p, n)| Some((p, n.commit(height)?)));
            let Some((from, msg)) = offer else {
                return;
            };
            self.log.push((from, msg));
            if self.deliver(self.log.len() - 1, m) != Some(Ok(())) {
                return;
            }
        }
    }

    /// The network after stabilisation: what is sent, and all that was sent
    /// before, reaches each connected honest member within `delay`, timers
    /// run for their length, and members that are behind catch up. Stops
    /// when `done` holds and returns the time, or None after `limit`.
    pub fn run(
        &mut self,
        rng: &mut Rng,
        delay: u64,
        limit: u64,
        done: impl Fn(&Self) -> bool,
    ) -> Option<u64> {
        enum Event {
            Message(usize, usize),
            Timer(usize, Alarm),
            CatchUp(usize),
        }
        let mut queue: BinaryHeap<Reverse<(u64, usize)>> = BinaryHeap::new();
        let mut events: Vec<Option<Event>> = vec![];
        let mut set: BTreeSet<(usize, Alarm)> = BTreeSet::new();
        let mut now = 0;
        let mut sent = 0;
        let mut first = self.pending();
        loop {
            let mut plan = |at: u64, e: Event| {
                queue.push(Reverse((at, events.len())));
                events.push(Some(e));
            };
            let later = |rng: &mut Rng| now + 1 + rng.below(delay as usize) as u64;
            if now == 0 && sent == 0 {
                for (i, m) in first.drain(..) {
                    plan(later(rng), Event::Message(i, m));
                }
                sent = self.log.len();
            }
            for i in sent..self.log.len() {
                for m in (0..self.nodes.len()).filter(|m| *m != self.log[i].0) {
                    plan(later(rng), Event::Message(i, m));
                }
            }
            sent = self.log.len();
            for m in 0..self.nodes.len() {
                for t in &self.timers[m] {
                    if set.insert((m, *t)) {
                        plan(now + self.cfg.waits.of(t.1, t.2), Event::Timer(m, *t));
                    }
                }
            }
            for (m, _) in std::mem::take(&mut self.behind) {
                plan(now + delay, Event::CatchUp(m));
            }
            if done(self) {
                return Some(now);
            }
            let Reverse((at, i)) = queue.pop()?;
            if at > limit {
                return None;
            }
            now = at;
            match events[i].take()? {
                Event::Message(i, m) => {
                    if self.deliver(i, m) == Some(Err(Reject::Ahead)) {
                        queue.push(Reverse((now + delay, events.len())));
                        events.push(Some(Event::Message(i, m)));
                    }
                }
                Event::Timer(m, t) => {
                    self.timeout(m, t);
                }
                Event::CatchUp(m) => self.catch_up(m),
            }
        }
    }

    /// Two honest members never decide different blocks at one height.
    pub fn agreement(&self) -> bool {
        let tallest = self.honest().max_by_key(|(_, n)| n.chain().height());
        let Some((_, best)) = tallest else {
            return true;
        };
        self.honest().all(|(_, n)| {
            best.chain().digest(n.chain().height()) == n.chain().digest(n.chain().height())
        })
    }
}
