//! One signed statement per validator per chain round, over everything it
//! sent in that round in every session (`pqtr_core::auth`). The statement
//! is the validator's RATIFY of a height of `pqtr_bft`, and it is on record
//! when the next block holds it: a round takes one height. A message is
//! readable when it opens under the statement on record for its sender in
//! the round the session assigned to the message's kind. The same lookup
//! serves delivery, repair, complaints and replay.
//!
//! [Net] is the part of the chain all sessions of a run share: the
//! validators' nodes on a simulated network, their open transcripts and the
//! record of their statements, read off the decided blocks. A [Board] is one session's view. Sessions run as tasks that
//! wait at the end of each round ([Board::close]); [drive] ends a round when
//! every task waits.
use super::proof::{Params, Row};
use pqtr_bft::{
    chain::{Chain, Config},
    msg::Extension,
    node::App,
    sim::{Members, Rng, Sim, Traffic},
};
use pqtr_core::{
    Hash,
    auth::{self, Address, Admission, Closed, Handle, Opening, Roots, Transcript},
};
use pqtr_mpc::{
    ext::{EXT_BYTES, Ext as K},
    field::F,
    ring,
};
use pqtr_net::rounds::{Party, slot};
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    future::Future,
    ops::Range,
    pin::Pin,
    rc::Rc,
    task::{Context, Poll, Waker},
};

pub fn fresh() -> Hash {
    let mut b = [0; 32];
    getrandom::fill(&mut b).unwrap();
    b
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Kind {
    Bits,
    Quotient,
    MissingBits,
    MissingQuotient,
    RepairBits,
    RepairQuotient,
    Answers,
    Combined,
    Complaint,
    Commit,
    Projection,
    ProjectionComplaint,
    Open,
    Slice,
    Claim,
    Confirm,
    Relay,
}

pub const PUBLIC: usize = auth::PUBLIC as usize;

/// What one sender sends in a round: receiver, or [PUBLIC], and body.
pub type Entries = Vec<(usize, Vec<u8>)>;

/// A message with what opens it under its sender's statement. `index` tells
/// apart several broadcasts of one kind by one sender.
#[derive(Clone)]
pub struct Message {
    pub body: Vec<u8>,
    pub index: u32,
    pub opening: Opening,
}

impl Message {
    /// The form in which one message carries another as evidence.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.body.clone();
        out.extend(self.opening.encode());
        out
    }

    /// A private message with a body of `len` bytes, and nothing after it.
    pub fn decode(mut input: &[u8], len: usize) -> Option<Self> {
        Self::take(&mut input, len).filter(|_| input.is_empty())
    }

    /// Consume a private message with a body of `len` bytes.
    pub fn take(input: &mut &[u8], len: usize) -> Option<Self> {
        let (body, mut rest) = input.split_at_checked(len)?;
        let opening = Opening::decode(&mut rest)?;
        *input = rest;
        Some(Self {
            body: body.to_vec(),
            index: 0,
            opening,
        })
    }
}

/// Counts of what all sessions of a run share. Bytes are per receiver:
/// `posted` is every statement's 32-byte root and what a reader of a
/// sender's broadcasts needs beside them, `private` is what receiver zero
/// gets beside its private messages (per sender and round: one salt and one
/// path). Signatures are counted apart: `statements` of them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Shared {
    pub rounds: u64,
    pub statements: usize,
    pub posted: usize,
    pub private: usize,
}

/// The validators' nodes wait for the sessions: a root is ready when every
/// session has sent what it sends in the round.
struct Carrier;
impl App for Carrier {
    fn ratify(&mut self, _: &Chain) -> Option<Extension> {
        None
    }
}

struct Inner {
    sim: Sim<Carrier>,
    rng: Rng,
    roots: Roots,
    round: u64,
    open: Vec<Transcript>,
    closed: Vec<Vec<Option<Closed>>>,
    mute: BTreeSet<usize>,
    unsigned: BTreeSet<(usize, u64)>,
    #[cfg(test)]
    planted: BTreeMap<(usize, u64), Hash>,
    #[cfg(test)]
    late: BTreeMap<(usize, u64), Extension>,
    shared: Shared,
}

pub struct Net(RefCell<Inner>);

/// The height whose RATIFY closes a round.
fn height(round: u64) -> u64 {
    round + 1
}

fn transcripts(n: usize, round: u64) -> Vec<Transcript> {
    (0..n)
        .map(|v| Transcript::new(v as u32, slot(round), fresh()))
        .collect()
}

impl Inner {
    /// Everybody decides this height, on a network that delivers within
    /// three units.
    fn decide(&mut self, height: u64) {
        let done = |s: &Sim<Carrier>| s.honest().all(|(_, n)| n.height() > height);
        let time = self.sim.run(&mut self.rng, 3, 1 << 20, done);
        time.expect("a height is decided with every validator honest in consensus");
    }

    fn advance(&mut self) {
        let n = self.sim.nodes.len();
        let open = std::mem::replace(&mut self.open, transcripts(n, self.round + 1));
        let at = height(self.round);
        #[cfg(test)]
        for v in 0..n {
            if let Some(ext) = self
                .round
                .checked_sub(1)
                .and_then(|r| self.late.remove(&(v, r)))
            {
                assert!(self.sim.provide(v, at - 1, ext));
            }
        }
        let mut closed = vec![];
        for (v, transcript) in open.into_iter().enumerate() {
            let round = (!transcript.is_empty()).then(|| transcript.close([0; 32]));
            let ext = Extension {
                root: round.as_ref().map(|r| r.statement().root),
                data: vec![],
            };
            #[cfg(test)]
            let ext = Extension {
                root: self.planted.remove(&(v, self.round)).or(ext.root),
                ..ext
            };
            #[cfg(test)]
            let held = self
                .late
                .get_mut(&(v, self.round))
                .map(|e| *e = ext.clone());
            #[cfg(not(test))]
            let held: Option<()> = None;
            // A validator that signs nothing this round still votes.
            let silent = self.mute.contains(&v) || self.unsigned.contains(&(v, self.round));
            if held.is_none() && !silent {
                self.sim.provide(v, at, ext);
            }
            closed.push(round);
        }
        self.decide(at + 1);
        self.read(at);
        for round in closed.iter().flatten() {
            if let Some(d) = round.delivery(auth::PUBLIC) {
                self.shared.posted += 32 * d.hashes();
            }
            if let Some(d) = round.delivery(0) {
                self.shared.private += 32 * d.hashes();
            }
        }
        self.closed.push(closed);
        self.round += 1;
        self.shared.rounds = self.round;
    }

    // The statements of a round are those that the next block records. One
    // that comes later is not read: a party has acted without it, and a
    // judge must see what the party saw. The block's validity has checked
    // each signature, and that there is one per validator.
    fn read(&mut self, at: u64) {
        let node = self.sim.nodes[0].as_ref().expect("nobody is corrupt");
        let block = &node.chain().at(at + 1).expect("decided").block;
        for signed in block.record().statements() {
            if signed.statement.round == slot(at - 1)
                && self.roots.admit(signed) == Admission::Recorded
            {
                self.shared.statements += 1;
                self.shared.posted += 32;
            }
        }
    }
}

impl Net {
    /// Fresh signing keys for `n` validators. The simulation holds them all.
    pub fn new(n: usize) -> Rc<Self> {
        let seed = u64::from_le_bytes(fresh()[..8].try_into().unwrap());
        let members = Members::new(n, seed);
        let roster = members.equal().expect("at least one validator");
        let cfg = Config::new(fresh(), roster);
        let roots = Roots::new(members.public.clone());
        let mut sim = Sim::new(cfg.into(), members, |_| Carrier).expect("one roster");
        sim.start();
        let mut inner = Inner {
            sim,
            rng: Rng(seed),
            roots,
            round: 0,
            open: transcripts(n, 0),
            closed: vec![],
            mute: BTreeSet::new(),
            unsigned: BTreeSet::new(),
            #[cfg(test)]
            planted: BTreeMap::new(),
            #[cfg(test)]
            late: BTreeMap::new(),
            shared: Shared::default(),
        };
        inner.decide(height(0));
        Rc::new(Self(RefCell::new(inner)))
    }

    /// What validator zero has received from consensus, roots included.
    pub fn traffic(&self) -> Traffic {
        self.0.borrow().sim.received[0]
    }

    pub fn shared(&self) -> Shared {
        self.0.borrow().shared
    }

    /// From now on this validator signs no RATIFY.
    #[cfg(test)]
    pub fn mute(&self, v: usize) {
        self.0.borrow_mut().mute.insert(v);
    }
}

/// Run the tasks to their ends. A round ends when every unfinished task
/// waits for it to end.
pub fn drive<'a, T>(net: &Net, mut tasks: Vec<Pin<Box<dyn Future<Output = T> + 'a>>>) -> Vec<T> {
    let mut cx = Context::from_waker(Waker::noop());
    let mut done: Vec<Option<T>> = tasks.iter().map(|_| None).collect();
    loop {
        for (task, out) in tasks.iter_mut().zip(&mut done) {
            if out.is_none()
                && let Poll::Ready(value) = task.as_mut().poll(&mut cx)
            {
                *out = Some(value);
            }
        }
        if done.iter().all(Option::is_some) {
            return done.into_iter().flatten().collect();
        }
        net.0.borrow_mut().advance();
    }
}

#[cfg(test)]
pub fn block<T>(net: &Net, task: impl Future<Output = T>) -> T {
    drive(net, vec![Box::pin(task)]).pop().unwrap()
}

/// Ready once the round it was made in has ended.
pub struct Close {
    net: Rc<Net>,
    round: u64,
}

/// Wait for the open round to end.
pub fn close(net: &Rc<Net>) -> Close {
    Close {
        net: net.clone(),
        round: net.0.borrow().round,
    }
}

impl Future for Close {
    type Output = ();
    fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<()> {
        if self.net.0.borrow().round > self.round {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}

/// What one sender registered in the open round, until the round ends.
pub struct Sent {
    sender: usize,
    round: u64,
    items: Vec<(usize, Vec<u8>, u32, Handle)>,
}

/// Who a session is played by.
#[derive(Clone)]
enum Players {
    /// One program that holds every validator, on a simulated network.
    All(Rc<Net>),
    /// One validator's process: it has its own secrets, and of the others
    /// what is on record and what they sent it.
    One(Party),
}

pub struct Board {
    pub session: Hash,
    players: Players,
    // The round in which this session sent each kind.
    when: BTreeMap<Kind, u64>,
    /// Fault injection: this validator signs no RATIFY in the round in which
    /// it sends this kind.
    pub unsigned: Vec<(usize, Kind)>,
    pub public: usize,
    pub private: Vec<usize>,
}

impl Board {
    pub fn new(net: Rc<Net>) -> Self {
        let n = net.0.borrow().sim.nodes.len();
        Self::of(fresh(), Players::All(net), n)
    }

    /// One validator's view of a session that all of them know by this name.
    pub fn party(party: Party, session: Hash) -> Self {
        let n = party.n();
        Self::of(session, Players::One(party), n)
    }

    fn of(session: Hash, players: Players, n: usize) -> Self {
        Self {
            session,
            players,
            when: BTreeMap::new(),
            unsigned: vec![],
            public: 0,
            private: vec![0; n],
        }
    }

    fn address(&self, kind: Kind, to: usize, index: u32) -> Address {
        Address {
            session: self.session,
            kind: kind as u32,
            to: to as u32,
            index,
        }
    }

    /// The simulated network of a session that plays everybody.
    #[cfg(test)]
    pub fn net(&self) -> Rc<Net> {
        match &self.players {
            Players::All(net) => net.clone(),
            Players::One(_) => panic!("one validator has no network of its own"),
        }
    }

    /// The validators this program plays.
    pub fn here(&self) -> Range<usize> {
        match &self.players {
            Players::All(_) => 0..self.private.len(),
            Players::One(p) => p.seat() as usize..p.seat() as usize + 1,
        }
    }

    pub fn is_here(&self, v: usize) -> bool {
        self.here().contains(&v)
    }

    /// Did the validator sign for the round in which this kind was sent?
    pub fn on_record(&self, kind: Kind, sender: usize) -> Option<Hash> {
        let round = *self.when.get(&kind)?;
        match &self.players {
            Players::All(net) => {
                let net = net.0.borrow();
                let signed = net.roots.signed(sender as u32, slot(round))?;
                Some(signed.statement.digest())
            }
            Players::One(party) => party.statement(sender as u32, round),
        }
    }

    /// The statement that covers what `sender` sent of this kind.
    pub fn record(&self, kind: Kind, sender: usize) -> Hash {
        self.on_record(kind, sender).unwrap()
    }

    pub fn readable(&self, kind: Kind, sender: usize, to: usize, msg: &Message) -> bool {
        let Some(&round) = self.when.get(&kind) else {
            return false;
        };
        let read = |roots: &Roots| {
            roots.readable(
                sender as u32,
                slot(round),
                &self.address(kind, to, msg.index),
                &msg.body,
                &msg.opening,
            )
        };
        match &self.players {
            Players::All(net) => read(&net.0.borrow().roots),
            Players::One(party) => party.with_roots(read),
        }
    }

    /// Register what `sender` sends of this kind in the open round: a
    /// private message per receiver, or broadcasts to [PUBLIC].
    fn send(&mut self, net: &Net, kind: Kind, sender: usize, entries: Entries) -> Sent {
        let mut net = net.0.borrow_mut();
        let round = net.round;
        self.when.insert(kind, round);
        if self.unsigned.contains(&(sender, kind)) {
            net.unsigned.insert((sender, round));
        }
        let framed = entries.len() > 1;
        let mut count = BTreeMap::new();
        let mut items = vec![];
        for (to, body) in entries {
            let index = count.entry(to).or_insert(0u32);
            let address = self.address(kind, to, *index);
            let handle = net.open[sender].register(address, &body).unwrap();
            if to == PUBLIC {
                self.public += body.len() + if framed { 4 } else { 0 };
            } else {
                self.private[to] += body.len();
            }
            items.push((to, body, *index, handle));
            *index += 1;
        }
        Sent {
            sender,
            round,
            items,
        }
    }

    /// The messages of an ended round, as their receivers hold them.
    fn take(net: &Net, sent: Sent) -> Vec<(usize, Message)> {
        let net = net.0.borrow();
        let closed = net.closed[sent.round as usize][sent.sender].as_ref();
        let opening = |h| closed.unwrap().opening(h).unwrap();
        let message = |(to, body, index, handle)| {
            let opening = opening(handle);
            let msg = Message {
                body,
                index,
                opening,
            };
            (to, msg)
        };
        sent.items.into_iter().map(message).collect()
    }

    /// One round in which each listed sender sends its entries. The senders
    /// are validators played here; what comes back is from everybody, by
    /// sender: every broadcast, what was sent to a validator here, and all
    /// that a validator here sent itself. Each message with its receiver.
    pub async fn publish(
        &mut self,
        kind: Kind,
        senders: Vec<(usize, Entries)>,
    ) -> BTreeMap<usize, Vec<(usize, Message)>> {
        debug_assert!(senders.iter().all(|s| self.is_here(s.0)));
        match self.players.clone() {
            Players::All(net) => {
                let sent: Vec<_> = senders
                    .into_iter()
                    .map(|(from, entries)| (from, self.send(&net, kind, from, entries)))
                    .collect();
                close(&net).await;
                sent.into_iter()
                    .map(|(from, sent)| (from, Self::take(&net, sent)))
                    .collect()
            }
            Players::One(party) => self.exchange(&party, kind, senders).await,
        }
    }

    async fn exchange(
        &mut self,
        party: &Party,
        kind: Kind,
        senders: Vec<(usize, Entries)>,
    ) -> BTreeMap<usize, Vec<(usize, Message)>> {
        self.when.insert(kind, party.round());
        for (_, entries) in senders {
            let mut count = BTreeMap::new();
            for (to, body) in entries {
                let index = count.entry(to).or_insert(0u32);
                assert!(party.send(self.address(kind, to, *index), body));
                *index += 1;
            }
        }
        let round = party.end_round().await;
        let me = party.seat();
        let mut result = BTreeMap::<usize, Vec<_>>::new();
        let mine = |a: &Address| a.session == self.session && a.kind == kind as u32;
        let to = |a: &Address| match a.to {
            auth::PUBLIC => PUBLIC,
            v => v as usize,
        };
        // Its own private messages come with the openings it holds.
        let others = party.received(round).into_iter();
        let others = others.filter(|m| m.from != me || m.address.to == auth::PUBLIC);
        let own = party.sent(round).into_iter();
        let own = own.filter(|m| m.address.to != auth::PUBLIC);
        for m in others.chain(own).filter(|m| mine(&m.address)) {
            let msg = Message {
                body: m.body,
                index: m.address.index,
                opening: m.opening,
            };
            let to = to(&m.address);
            if to == PUBLIC {
                self.public += msg.body.len();
            } else if to == me as usize {
                self.private[to] += msg.body.len();
            }
            let from = result.entry(m.from as usize).or_default();
            from.push((to, msg));
        }
        result
    }

    /// One round with one broadcast per sender: the first of each.
    pub async fn posts(
        &mut self,
        kind: Kind,
        bodies: Vec<(usize, Vec<u8>)>,
    ) -> BTreeMap<usize, Message> {
        let senders = bodies
            .into_iter()
            .map(|(from, body)| (from, vec![(PUBLIC, body)]))
            .collect();
        let round = self.publish(kind, senders).await;
        let first = |msgs: Vec<(usize, Message)>| {
            let mut all = msgs.into_iter();
            all.find(|(to, m)| *to == PUBLIC && m.index == 0)
        };
        let round = round.into_iter();
        round
            .filter_map(|(from, msgs)| Some((from, first(msgs)?.1)))
            .collect()
    }

    #[cfg(test)]
    pub async fn post(&mut self, kind: Kind, sender: usize, body: Vec<u8>) -> Message {
        let mut all = self.posts(kind, vec![(sender, body)]).await;
        all.remove(&sender).unwrap()
    }

    /// Sparse complaint and repair rounds. The first two body bytes
    /// identify the subject. Unreadable notices are dropped.
    pub async fn notices(
        &mut self,
        kind: Kind,
        items: Vec<(usize, Vec<u8>)>,
    ) -> Vec<(usize, Message)> {
        let mut groups = BTreeMap::<usize, Vec<_>>::new();
        for (from, body) in items {
            groups.entry(from).or_default().push((PUBLIC, body));
        }
        let mut result = vec![];
        for (from, msgs) in self.publish(kind, groups.into_iter().collect()).await {
            for (to, msg) in msgs {
                if to == PUBLIC && self.readable(kind, from, PUBLIC, &msg) {
                    result.push((from, msg));
                }
            }
        }
        result
    }

    /// One dealing round: each listed dealer sends one row to every
    /// receiver, in receiver order.
    pub async fn deal(
        &mut self,
        kind: Kind,
        rows: Vec<(usize, Vec<Vec<u8>>)>,
    ) -> BTreeMap<usize, Deal> {
        let senders = rows
            .into_iter()
            .map(|(d, rows)| (d, rows.into_iter().enumerate().collect()))
            .collect();
        let round = self.publish(kind, senders).await;
        let packets = |msgs: Vec<(usize, Message)>| {
            let first = msgs
                .into_iter()
                .filter(|(to, m)| *to != PUBLIC && m.index == 0);
            Deal {
                packets: first.collect(),
            }
        };
        let round = round.into_iter();
        round.map(|(d, msgs)| (d, packets(msgs))).collect()
    }
}

pub fn encode(v: &[K]) -> Vec<u8> {
    v.iter().flat_map(|x| x.encode()).collect()
}
pub fn decode(bytes: &[u8], count: usize) -> Option<Vec<K>> {
    if bytes.len() != count * EXT_BYTES {
        return None;
    }
    bytes
        .chunks_exact(EXT_BYTES)
        .map(|b| K::decode(b.try_into().unwrap()))
        .collect()
}
pub fn fields(v: &[F]) -> Vec<u8> {
    let mut buf = vec![0; v.len() * 3 / 2];
    ring::encode(v, &mut buf);
    buf
}

/// What one dealer sent, by receiver: to the validators played here, and
/// to all of them if the dealer is.
#[derive(Default)]
pub struct Deal {
    pub packets: BTreeMap<usize, Message>,
}

/// Bytes of the body of a dealing row.
pub fn size(p: Params, kind: Kind, dealer: usize, v: usize) -> usize {
    if crate::seeded::free(p, dealer, v) {
        return 32;
    }
    match kind {
        Kind::Bits => p.bits() * 3 / 2 + (p.l + 1) * EXT_BYTES,
        Kind::Quotient => (p.m + 1) * EXT_BYTES,
        _ => unreachable!(),
    }
}

pub fn read(
    p: Params,
    kind: Kind,
    dealer: usize,
    v: usize,
    board: &Board,
    packet: &Message,
) -> Option<Row> {
    let body = &packet.body;
    if body.len() != size(p, kind, dealer, v) {
        return None;
    }
    if !board.readable(kind, dealer, v, packet) {
        return None;
    }
    if crate::seeded::free(p, dealer, v) {
        return Some(crate::seeded::expand(p, kind, body[..].try_into().ok()?));
    }
    let count = if kind == Kind::Bits { p.bits() } else { 0 };
    let mut bits = vec![F(0); count];
    let (base, ext) = body.split_at(count * 3 / 2);
    if !ring::decode_canonical(base, &mut bits) {
        return None;
    }
    let aux = decode(ext, ext.len() / EXT_BYTES)?;
    Some(Row { bits, aux })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proof::{deal, evaluate};

    fn statement(net: &Net, v: usize, round: u64) -> Option<auth::Signed> {
        let net = net.0.borrow();
        net.roots.signed(v as u32, slot(round)).cloned()
    }

    #[test]
    fn bitslot_missing_round_signature() {
        let mut board = crate::setup(16);
        let net = board.net();
        net.mute(7);
        let kind = Kind::Complaint;
        let senders = (0..16)
            .map(|d| (d, vec![(PUBLIC, vec![1]), (PUBLIC, vec![2]), (3, vec![3])]))
            .collect();
        let round = block(&net, board.publish(kind, senders));
        for (d, msgs) in round {
            assert_eq!(statement(&net, d, 0).is_some(), d != 7);
            for (msg, to) in msgs.iter().zip([PUBLIC, PUBLIC, 3]) {
                assert_eq!(board.readable(kind, d, to, &msg.1), d != 7);
            }
        }
        assert_eq!(net.shared().statements, 15);
        // Fifteen roots, and the private half's hash for each of sixteen
        // senders' broadcasts.
        assert_eq!(net.shared().posted, 32 * (15 + 16));
    }

    #[test]
    fn bitslot_statements() {
        let mut board = crate::setup(16);
        let net = board.net();
        let msg = block(&net, board.post(Kind::Commit, 3, vec![1]));
        assert!(board.readable(Kind::Commit, 3, PUBLIC, &msg));
        // The statement is 3's RATIFY of height 1, on record in block 2.
        let first = statement(&net, 3, 0).unwrap();
        {
            let net = net.0.borrow();
            let chain = net.sim.nodes[5].as_ref().unwrap().chain();
            assert_eq!(chain.ratify(1, 3).unwrap().signed(), Some(first.clone()));
            assert_eq!(chain.ratify(1, 4).unwrap().ext.root, None);
        }
        // Validator 3 signs another root than that of what it sends, and 7
        // signs a height late: nothing either sent in the round opens, also
        // when 7's statement has come on record.
        net.0.borrow_mut().planted.insert((3, 1), [0; 32]);
        net.0.borrow_mut().late.insert((7, 1), Extension::default());
        // A message of another kind, session, receiver, sender or round
        // does not open.
        let senders = vec![
            (3, vec![(PUBLIC, vec![2])]),
            (7, vec![(PUBLIC, vec![2])]),
            (4, vec![(1, vec![1])]),
        ];
        let mut msgs = block(&net, board.publish(Kind::Slice, senders));
        let mut only = |v| msgs.remove(&v).unwrap().remove(0).1;
        let (msg, tardy, false_root) = (only(4), only(7), only(3));
        assert!(!board.readable(Kind::Slice, 3, PUBLIC, &false_root));
        assert_eq!(statement(&net, 3, 1).unwrap().statement.root, [0; 32]);
        assert_eq!(statement(&net, 3, 0), Some(first));
        assert!(!board.readable(Kind::Slice, 7, PUBLIC, &tardy));
        block(&net, close(&net));
        let on_record = |net: &Net| {
            let net = net.0.borrow();
            let chain = net.sim.nodes[0].as_ref().unwrap().chain();
            chain.ratify(2, 7).is_some_and(|r| r.ext.root.is_some())
        };
        assert!(on_record(&net));
        assert!(!board.readable(Kind::Slice, 7, PUBLIC, &tardy));
        assert!(board.readable(Kind::Slice, 4, 1, &msg));
        assert!(!board.readable(Kind::Slice, 4, 2, &msg));
        assert!(!board.readable(Kind::Slice, 4, PUBLIC, &msg));
        assert!(!board.readable(Kind::Slice, 5, 1, &msg));
        assert!(!board.readable(Kind::Bits, 4, 1, &msg));
        assert!(!board.readable(Kind::Commit, 4, 1, &msg));
        let again = Message {
            index: 1,
            ..msg.clone()
        };
        assert!(!board.readable(Kind::Slice, 4, 1, &again));
        board.session[0] ^= 1;
        assert!(!board.readable(Kind::Slice, 4, 1, &msg));
        board.session[0] ^= 1;
        assert!(board.readable(Kind::Slice, 4, 1, &msg));
        // Two kinds with one body to one receiver in one round, under one
        // statement: neither opens as the other.
        let slice = board.send(&net, Kind::Slice, 6, vec![(1, vec![1])]);
        let bits = board.send(&net, Kind::Bits, 6, vec![(1, vec![1])]);
        block(&net, close(&net));
        let (slice, bits) = (
            Board::take(&net, slice).remove(0).1,
            Board::take(&net, bits).remove(0).1,
        );
        assert!(board.readable(Kind::Slice, 6, 1, &slice));
        assert!(board.readable(Kind::Bits, 6, 1, &bits));
        assert!(!board.readable(Kind::Bits, 6, 1, &slice));
        assert!(!board.readable(Kind::Slice, 6, 1, &bits));
        let msg = slice;
        let _ = board.send(&net, Kind::Slice, 4, vec![(1, vec![1])]);
        block(&net, board.post(Kind::Slice, 5, vec![1]));
        assert!(!board.readable(Kind::Slice, 6, 1, &msg));
    }

    #[test]
    fn bitslot_wire() {
        let p = Params::new(16);
        let mut board = crate::setup(p.n);
        let net = board.net();
        let poly = deal(p);
        let mut rows: Vec<_> = pqtr_mpc::sharing::parties(p.n)
            .into_iter()
            .map(|x| evaluate(&poly, x))
            .collect();
        let kind = Kind::Bits;
        let explicit = |rows: &[Row]| rows.iter().map(crate::seeded::explicit).collect();
        let mut deals = block(&net, board.deal(kind, vec![(3, explicit(&rows))]));
        let mut packet = deals.remove(&3).unwrap().packets.remove(&0).unwrap();
        let ok = |board: &Board, d, v, m: &Message| read(p, kind, d, v, board, m).is_some();
        assert!(ok(&board, 3, 0, &packet));
        assert!(!ok(&board, 4, 0, &packet));
        assert!(!ok(&board, 3, 1, &packet));
        for i in 0..packet.body.len() {
            packet.body[i] ^= 1;
            assert!(!ok(&board, 3, 0, &packet));
            packet.body[i] ^= 1;
        }
        // The carried form: every byte matters and the length is exact.
        let bytes = packet.encode();
        let len = size(p, kind, 3, 0);
        let parse = |b: &[u8]| Message::decode(b, len);
        assert!(ok(&board, 3, 0, &parse(&bytes).unwrap()));
        for i in 0..bytes.len() {
            let mut bad = bytes.clone();
            bad[i] ^= 1;
            assert!(!parse(&bad).is_some_and(|m| ok(&board, 3, 0, &m)));
        }
        assert!(parse(&bytes[..bytes.len() - 1]).is_none());
        let mut long = bytes.clone();
        long.push(0);
        assert!(parse(&long).is_none());
        // A longer row under a valid statement is refused by its length.
        rows[0].aux.push(K::ONE);
        let long = block(&net, board.deal(kind, vec![(4, explicit(&rows))]));
        assert!(board.readable(kind, 4, 0, &long[&4].packets[&0]));
        assert!(!ok(&board, 4, 0, &long[&4].packets[&0]));
        assert!(ok(&board, 4, 1, &long[&4].packets[&1]));
        rows[0].aux.pop();
        rows[0].bits[0] = F(3329);
        let msg = block(&net, board.deal(kind, vec![(5, explicit(&rows))]));
        assert!(board.readable(kind, 5, 0, &msg[&5].packets[&0]));
        assert!(!ok(&board, 5, 0, &msg[&5].packets[&0]));
        assert!(decode(&[0; EXT_BYTES + 1], 1).is_none());
        assert!(decode(&[255; EXT_BYTES], 1).is_none());
    }
}
