//! One validator as a process: a consensus node driven by the links and a
//! clock. [Host] is the network of `pqtr_bft::net`; the simulator is the
//! other one.
//!
//! What the node broadcasts stays in an outbox while its height is open or
//! in the record window, and each peer has a position in it. A peer that
//! connects starts from the beginning, a peer whose queue is full waits at
//! its position, so a lost connection, a restart and a slow link need
//! nothing more. Messages the node refuses because it is behind are held,
//! within a bound per peer, until it has caught up.
use crate::mesh::{Event as Link, Mesh, SendError};
use crate::rounds::Party;
use crate::store::Store;
use pqtr_bft::codec::{decode, encode};
use pqtr_bft::msg::Msg;
use pqtr_bft::net::{Alarm, COMMITS_PER_ASK, Event, Network, carry_out, step};
use pqtr_bft::node::{App, Durable, Node, Out, Reject};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Frame categories, which are also the columns of a report.
pub const PROPOSAL: u8 = 0;
pub const VOTE: u8 = 1;
pub const RATIFY: u8 = 2;
pub const COMMIT: u8 = 3;
pub const APP: u8 = 4;
/// Application messages to one member.
pub const PRIVATE: u8 = 5;
/// Requests for commits, and the word that a validator has finished.
pub const CONTROL: u8 = 6;
pub const NAMES: [&str; 7] = [
    "proposal", "vote", "ratify", "commit", "app", "private", "control",
];

const ASK: u8 = 0;
const DONE: u8 = 1;

/// Messages held per peer while this node is behind.
const HELD: usize = 512;
const HELD_BYTES: usize = 32 << 20;
/// Between two requests for commits, unless the first was answered.
const ASK_AGAIN: Duration = Duration::from_millis(500);

fn category(m: &Msg) -> u8 {
    match m {
        Msg::Proposal(_) => PROPOSAL,
        Msg::Vote(_) => VOTE,
        Msg::Ratify(_) => RATIFY,
        Msg::Commit { .. } => COMMIT,
        Msg::App { .. } => APP,
    }
}

type Body = Arc<[u8]>;

struct Kept {
    height: u64,
    /// None: everybody.
    to: Option<u32>,
    category: u8,
    body: Body,
}

struct Peer {
    /// Position in the outbox, counted from the first message ever.
    next: u64,
    /// Answers to this peer alone; they go first.
    direct: VecDeque<(u8, Body)>,
    held: VecDeque<(usize, Msg)>,
    held_bytes: usize,
    /// The highest height this peer has sent a message of.
    seen: u64,
    done: bool,
}

pub struct Host {
    pub mesh: Mesh,
    store: Store,
    /// How long one unit of `Waits` is.
    unit: Duration,
    /// Heights that stay in the outbox behind the open one.
    window: u64,
    height: u64,
    outbox: VecDeque<Kept>,
    dropped: u64,
    peers: Vec<Peer>,
    alarms: BTreeSet<(Instant, u64, u32, u8)>,
    asked: Option<(Instant, u64)>,
    ask_turn: usize,
    /// The protocol whose private messages go out with the node's RATIFY.
    pub party: Option<Party>,
    pub refused: BTreeMap<String, u64>,
    /// Bodies that are not messages.
    pub garbage: u64,
}

const TIMERS: [pqtr_bft::machine::Timer; 4] = {
    use pqtr_bft::machine::Timer::*;
    [Propose, Prevote, Precommit, Commit]
};

impl Network for Host {
    type Error = io::Error;

    fn store(&mut self, state: Durable) -> io::Result<()> {
        self.store.store(&state)
    }

    fn broadcast(&mut self, msg: Msg) {
        let height = msg.height().unwrap_or(self.height);
        if matches!(msg, Msg::Ratify(_)) {
            // First on every link, so that a recipient has its messages by
            // the time their root is on record.
            let outgoing = self.party.as_ref().map(Party::take_outgoing);
            for (to, bytes) in outgoing.into_iter().flatten() {
                self.keep(height, Some(to), PRIVATE, bytes);
            }
        }
        self.keep(height, None, category(&msg), encode(&msg));
    }

    fn send(&mut self, to: usize, msg: Msg) {
        let direct = (category(&msg), encode(&msg).into());
        if let Some(p) = self.peers.get_mut(to) {
            p.direct.push_back(direct);
        }
    }

    fn set_alarm(&mut self, alarm: Alarm, after: u64) {
        let after = u32::try_from(after).unwrap_or(u32::MAX);
        let (height, timer, round) = alarm;
        let kind = TIMERS.iter().position(|t| *t == timer).unwrap_or(0) as u8;
        self.alarms
            .insert((Instant::now() + self.unit * after, height, round, kind));
    }

    fn drop_alarms_below(&mut self, height: u64) {
        self.height = height;
        self.alarms.retain(|a| a.1 >= height);
        while self
            .outbox
            .front()
            .is_some_and(|k| k.height + self.window < height)
        {
            self.outbox.pop_front();
            self.dropped += 1;
        }
    }

    fn ask_commits(&mut self, from: u64) {
        let now = Instant::now();
        // The answer to the last request covers this one.
        if let Some((when, asked)) = self.asked
            && from < asked + COMMITS_PER_ASK
            && now < when + ASK_AGAIN
        {
            return;
        }
        // One peer that has been heard above this height, each in turn.
        let n = self.peers.len();
        let ahead = (0..n)
            .map(|k| (self.ask_turn + k) % n)
            .find(|p| self.peers[*p].seen > from && self.mesh.is_up(*p as u32));
        if let Some(p) = ahead {
            let body = [&[ASK][..], &from.to_le_bytes()].concat();
            self.peers[p].direct.push_back((CONTROL, body.into()));
            self.ask_turn = p + 1;
            self.asked = Some((now, from));
        }
    }
}

impl Host {
    pub fn new(mesh: Mesh, store: Store, unit: Duration, window: u64) -> Self {
        let peer = |_| Peer {
            next: 0,
            direct: VecDeque::new(),
            held: VecDeque::new(),
            held_bytes: 0,
            seen: 0,
            done: false,
        };
        Self {
            peers: (0..mesh.n()).map(peer).collect(),
            mesh,
            store,
            unit,
            window,
            height: 1,
            outbox: VecDeque::new(),
            dropped: 0,
            alarms: BTreeSet::new(),
            asked: None,
            ask_turn: 0,
            party: None,
            refused: BTreeMap::new(),
            garbage: 0,
        }
    }

    pub fn store(&self) -> &Store {
        &self.store
    }

    fn keep(&mut self, height: u64, to: Option<u32>, category: u8, body: Vec<u8>) {
        self.outbox.push_back(Kept {
            height,
            to,
            category,
            body: body.into(),
        });
    }

    /// Tell everybody that this validator needs nothing more.
    pub fn say_done(&mut self) {
        self.keep(u64::MAX - self.window, None, CONTROL, vec![DONE]);
        self.pump();
    }

    pub fn has_said_done(&self, peer: u32) -> bool {
        self.peers.get(peer as usize).is_some_and(|p| p.done)
    }

    /// Hand the links what they have room for.
    fn pump(&mut self) {
        let end = self.dropped + self.outbox.len() as u64;
        for (seat, p) in self.peers.iter_mut().enumerate() {
            let seat = seat as u32;
            if seat == self.mesh.seat() {
                continue;
            }
            while let Some((category, body)) = p.direct.pop_front() {
                match self.mesh.send(seat, category, body.clone()) {
                    Err(SendError::Full) => {
                        p.direct.push_front((category, body));
                        break;
                    }
                    // What it asked for, it asks again.
                    Err(_) => p.direct.clear(),
                    Ok(()) => {}
                }
            }
            p.next = p.next.max(self.dropped);
            while p.direct.is_empty() && p.next < end {
                let k = &self.outbox[(p.next - self.dropped) as usize];
                if k.to.is_none_or(|to| to == seat)
                    && self.mesh.send(seat, k.category, k.body.clone()).is_err()
                {
                    break;
                }
                p.next += 1;
            }
        }
    }

    /// Carry out what the start or the restoration of a node returned.
    pub fn begin<A: App>(&mut self, node: &Node<A>, out: Out) -> io::Result<()> {
        carry_out(node, out, self)
    }

    fn give<A: App>(
        &mut self,
        node: &mut Node<A>,
        from: usize,
        msg: Msg,
        size: usize,
    ) -> io::Result<()> {
        let kept = msg.clone();
        if let Err(e) = step(node, Event::Message(from, msg), self)? {
            *self.refused.entry(format!("{e:?}")).or_default() += 1;
            let p = &mut self.peers[from];
            if e == Reject::Ahead {
                p.held_bytes += size;
                p.held.push_back((size, kept));
                while p.held.len() > HELD || p.held_bytes > HELD_BYTES {
                    let Some((size, _)) = p.held.pop_front() else {
                        break;
                    };
                    p.held_bytes -= size;
                }
            }
        }
        Ok(())
    }

    /// Take what the links bring and do nothing with it, but note who has
    /// finished.
    pub fn idle(&mut self, until: Instant) {
        while let Some(e) = self.mesh.receive(until) {
            if let Link::Frame {
                from,
                category: CONTROL,
                body,
            } = e
                && body == [DONE]
            {
                self.peers[from as usize].done = true;
            }
        }
    }

    /// Serve links and alarms until one event has been handled or the time
    /// is over.
    pub fn turn<A: App>(&mut self, node: &mut Node<A>, until: Instant) -> io::Result<()> {
        self.pump();
        let now = Instant::now();
        if let Some(&(due, height, round, kind)) = self.alarms.first()
            && due <= now
        {
            self.alarms.pop_first();
            let alarm = (height, TIMERS[kind as usize], round);
            let _ = step(node, Event::Alarm(alarm), self)?;
            return self.after(node);
        }
        let until = self.alarms.first().map_or(until, |a| a.0.min(until));
        match self.mesh.receive(until) {
            None | Some(Link::Room(_)) => {}
            Some(Link::Up(p)) => self.peers[p as usize].next = self.dropped,
            Some(Link::Down(p)) => self.peers[p as usize].direct.clear(),
            Some(Link::Frame {
                from,
                category: CONTROL,
                body,
            }) => {
                let from = from as usize;
                match (body.first(), body.get(1..).map(<[u8; 8]>::try_from)) {
                    (Some(&ASK), Some(Ok(height))) => {
                        let height = u64::from_le_bytes(height);
                        // One answer at a time is under way.
                        if self.peers[from].direct.is_empty() {
                            let _ = step(node, Event::Asked(from, height), self)?;
                        }
                    }
                    (Some(&DONE), _) if body.len() == 1 => self.peers[from].done = true,
                    _ => self.garbage += 1,
                }
            }
            Some(Link::Frame {
                from,
                category: c,
                body,
            }) => {
                let size = body.len();
                let msg = match c {
                    PRIVATE => Some(Msg::App { from, bytes: body }),
                    _ => decode::<Msg>(&body).ok().filter(|m| category(m) == c),
                };
                // The link says who speaks.
                let own = |m: &Msg| !matches!(m, Msg::App { from: f, .. } if *f != from);
                let from = from as usize;
                match msg.filter(own) {
                    None => self.garbage += 1,
                    Some(m) => {
                        let height = m.height().unwrap_or(0);
                        self.peers[from].seen = self.peers[from].seen.max(height);
                        self.give(node, from, m, size)?;
                    }
                }
            }
        }
        self.after(node)
    }

    /// After progress, offer the node what it refused for being early.
    fn after<A: App>(&mut self, node: &mut Node<A>) -> io::Result<()> {
        let mut tried = 0;
        while node.height() > tried {
            tried = node.height();
            let reach = tried + node.chain().config().heights_ahead;
            for from in 0..self.peers.len() {
                let held = std::mem::take(&mut self.peers[from].held);
                self.peers[from].held_bytes = 0;
                for (size, msg) in held {
                    if msg.height().is_none_or(|h| h <= reach) {
                        self.give(node, from, msg, size)?;
                    } else {
                        let p = &mut self.peers[from];
                        p.held_bytes += size;
                        p.held.push_back((size, msg));
                    }
                }
            }
        }
        Ok(())
    }
}
