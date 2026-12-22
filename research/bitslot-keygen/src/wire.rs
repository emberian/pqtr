//! One signed statement per validator per chain round, over everything it
//! sent in that round in every session (`pqtr_core::auth`). A message is
//! readable when it opens under the statement on record for its sender in
//! the round the session assigned to the message's kind. The same lookup
//! serves delivery, repair, complaints and replay.
//!
//! [Net] is the part of the chain all sessions of a run share: the rounds,
//! the validators' open transcripts and the record of their statements. A
//! statement is the validator's vote of the round: it names the chain head
//! it extends. A [Board] is one session's view. Sessions run as tasks that
//! wait at the end of each round ([Board::close]); [drive] ends a round when
//! every task waits.
use super::proof::{Params, Row};
use pqtr_core::{
    Hash,
    auth::{self, Address, Admission, Closed, Handle, Opening, Roots, Signed, Transcript},
    keccak, sig,
};
use pqtr_mpc::{
    ext::{EXT_BYTES, Ext as K},
    field::F,
    ring,
};
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    future::Future,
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

struct Inner {
    keys: Vec<sig::SigningKey>,
    roots: Roots,
    round: u64,
    head: Hash,
    open: Vec<Transcript>,
    closed: Vec<Vec<Option<Closed>>>,
    mute: BTreeSet<usize>,
    unsigned: BTreeSet<(usize, u64)>,
    shared: Shared,
}

pub struct Net(RefCell<Inner>);

fn transcripts(n: usize, round: u64) -> Vec<Transcript> {
    (0..n)
        .map(|v| Transcript::new(v as u32, round, fresh()))
        .collect()
}

impl Inner {
    // A statement is a vote of this round on this chain. Verify once on
    // admission. Readers consult the record, never a root that comes with a
    // message.
    fn admit(&mut self, signed: Signed) -> bool {
        signed.statement.round == self.round
            && signed.statement.context == self.head
            && self.roots.admit(signed) == Admission::Recorded
    }

    fn advance(&mut self) {
        let open = std::mem::replace(&mut self.open, transcripts(self.keys.len(), self.round + 1));
        let mut head = keccak(&[b"bitslot/v3/head", &self.head, &self.round.to_le_bytes()]);
        let mut closed = vec![];
        for (v, transcript) in open.into_iter().enumerate() {
            if transcript.is_empty() {
                closed.push(None);
                continue;
            }
            let round = transcript.close(self.head);
            let mut signed = round.sign(&self.keys[v]);
            if self.mute.contains(&v) || self.unsigned.contains(&(v, self.round)) {
                signed.signature.clear();
            }
            let digest = signed.statement.digest();
            if self.admit(signed) {
                self.shared.statements += 1;
                self.shared.posted += 32;
                head = keccak(&[&head, &digest]);
            }
            if let Some(d) = round.delivery(auth::PUBLIC) {
                self.shared.posted += 32 * d.hashes();
            }
            if let Some(d) = round.delivery(0) {
                self.shared.private += 32 * d.hashes();
            }
            closed.push(Some(round));
        }
        self.closed.push(closed);
        self.head = head;
        self.round += 1;
        self.shared.rounds = self.round;
    }
}

impl Net {
    /// Fresh signing keys for `n` validators. The simulation holds them all.
    pub fn new(n: usize) -> Rc<Self> {
        let (public, keys) = (0..n).map(|_| sig::keygen(&fresh())).unzip();
        Rc::new(Self(RefCell::new(Inner {
            keys,
            roots: Roots::new(public),
            round: 0,
            head: fresh(),
            open: transcripts(n, 0),
            closed: vec![],
            mute: BTreeSet::new(),
            unsigned: BTreeSet::new(),
            shared: Shared::default(),
        })))
    }

    pub fn shared(&self) -> Shared {
        self.0.borrow().shared
    }

    /// From now on this validator's statements carry no signature.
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
    items: Vec<(Vec<u8>, u32, Handle)>,
}

pub struct Board {
    pub session: Hash,
    pub net: Rc<Net>,
    // The round in which this session sent each kind.
    when: BTreeMap<Kind, u64>,
    /// Fault injection: the statement of the round in which this validator
    /// sends this kind carries no signature.
    pub unsigned: Vec<(usize, Kind)>,
    pub public: usize,
    pub private: Vec<usize>,
}

impl Board {
    pub fn new(net: Rc<Net>) -> Self {
        let n = net.0.borrow().keys.len();
        Self {
            session: fresh(),
            net,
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

    /// The statement that covers what `sender` sent of this kind.
    pub fn record(&self, kind: Kind, sender: usize) -> Hash {
        let net = self.net.0.borrow();
        let signed = net.roots.signed(sender as u32, self.when[&kind]);
        signed.unwrap().statement.digest()
    }

    pub fn readable(&self, kind: Kind, sender: usize, to: usize, msg: &Message) -> bool {
        let Some(&round) = self.when.get(&kind) else {
            return false;
        };
        self.net.0.borrow().roots.readable(
            sender as u32,
            round,
            &self.address(kind, to, msg.index),
            &msg.body,
            &msg.opening,
        )
    }

    /// Register what `sender` sends of this kind in the open round: a
    /// private message per receiver, or broadcasts to [PUBLIC].
    pub fn send(&mut self, kind: Kind, sender: usize, entries: Entries) -> Sent {
        let mut net = self.net.0.borrow_mut();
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
            items.push((body, *index, handle));
            *index += 1;
        }
        Sent {
            sender,
            round,
            items,
        }
    }

    /// Wait for the open round to end.
    pub fn close(&self) -> Close {
        Close {
            net: self.net.clone(),
            round: self.net.0.borrow().round,
        }
    }

    /// The messages of an ended round, as their receivers hold them.
    pub fn take(&self, sent: Sent) -> Vec<Message> {
        let net = self.net.0.borrow();
        let closed = net.closed[sent.round as usize][sent.sender].as_ref();
        let opening = |h| closed.unwrap().opening(h).unwrap();
        let message = |(body, index, handle)| Message {
            body,
            index,
            opening: opening(handle),
        };
        sent.items.into_iter().map(message).collect()
    }

    /// One round in which each listed sender sends its entries.
    pub async fn publish(
        &mut self,
        kind: Kind,
        senders: Vec<(usize, Entries)>,
    ) -> Vec<(usize, Vec<Message>)> {
        let sent: Vec<_> = senders
            .into_iter()
            .map(|(from, entries)| (from, self.send(kind, from, entries)))
            .collect();
        self.close().await;
        sent.into_iter()
            .map(|(from, sent)| (from, self.take(sent)))
            .collect()
    }

    /// One round with one broadcast per listed sender.
    pub async fn posts(&mut self, kind: Kind, bodies: Vec<(usize, Vec<u8>)>) -> Vec<Message> {
        let senders = bodies
            .into_iter()
            .map(|(from, body)| (from, vec![(PUBLIC, body)]))
            .collect();
        let round = self.publish(kind, senders).await;
        round.into_iter().flat_map(|(_, msgs)| msgs).collect()
    }

    #[cfg(test)]
    pub async fn post(&mut self, kind: Kind, sender: usize, body: Vec<u8>) -> Message {
        self.posts(kind, vec![(sender, body)]).await.pop().unwrap()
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
            for msg in msgs {
                if self.readable(kind, from, PUBLIC, &msg) {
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
        round
            .into_iter()
            .map(|(d, packets)| (d, Deal { packets }))
            .collect()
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

pub struct Deal {
    pub packets: Vec<Message>,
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

    fn statement(net: &Net, v: usize, round: u64) -> Option<Signed> {
        net.0.borrow().roots.signed(v as u32, round).cloned()
    }

    #[test]
    fn bitslot_missing_round_signature() {
        let mut board = crate::setup(16);
        let net = board.net.clone();
        net.mute(7);
        let kind = Kind::Complaint;
        let senders = (0..16)
            .map(|d| (d, vec![(PUBLIC, vec![1]), (PUBLIC, vec![2]), (3, vec![3])]))
            .collect();
        let round = block(&net, board.publish(kind, senders));
        for (d, msgs) in round {
            assert_eq!(statement(&net, d, 0).is_some(), d != 7);
            for (msg, to) in msgs.iter().zip([PUBLIC, PUBLIC, 3]) {
                assert_eq!(board.readable(kind, d, to, msg), d != 7);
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
        let net = board.net.clone();
        let msg = block(&net, board.post(Kind::Commit, 3, vec![1]));
        assert!(board.readable(Kind::Commit, 3, PUBLIC, &msg));
        let first = statement(&net, 3, 0).unwrap();
        // A statement is a vote of the open round on this chain's head, by
        // the validator it names. Each of these is validly signed by 3 or 2.
        let mut t = Transcript::new(3, 1, fresh());
        t.register(board.address(Kind::Open, PUBLIC, 0), b"m")
            .unwrap();
        let head = net.0.borrow().head;
        let closed = t.close(head);
        let sign = |statement, v: usize| Signed::sign(statement, &net.0.borrow().keys[v]);
        let good = closed.statement();
        let admit = |signed| net.0.borrow_mut().admit(signed);
        assert!(!admit(sign(auth::Statement { round: 0, ..good }, 3)));
        assert!(!admit(sign(auth::Statement { round: 2, ..good }, 3)));
        assert!(!admit(sign(
            auth::Statement {
                context: first.statement.context,
                ..good
            },
            3
        )));
        assert!(!admit(sign(good, 2)));
        assert!(!admit(sign(
            auth::Statement {
                validator: 16,
                ..good
            },
            3
        )));
        assert_eq!(statement(&net, 3, 1), None);
        assert!(admit(sign(good, 3)));
        // The first statement of a round stands.
        let other = auth::Statement {
            root: [0; 32],
            ..good
        };
        assert!(!admit(sign(other, 3)));
        assert_eq!(statement(&net, 3, 1).unwrap().statement, good);
        assert_eq!(statement(&net, 3, 0), Some(first));
        // A message of another kind, session, receiver, sender or round
        // does not open.
        let senders = vec![(3, vec![(PUBLIC, vec![2])]), (4, vec![(1, vec![1])])];
        let mut msgs = block(&net, board.publish(Kind::Slice, senders));
        let msg = msgs.pop().unwrap().1.pop().unwrap();
        // What 3 sent in the round of its planted statement opens under
        // nothing: the planted statement stands.
        let late = msgs.pop().unwrap().1.pop().unwrap();
        assert!(!board.readable(Kind::Slice, 3, PUBLIC, &late));
        assert_eq!(statement(&net, 3, 1).unwrap().statement, good);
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
        let slice = board.send(Kind::Slice, 6, vec![(1, vec![1])]);
        let bits = board.send(Kind::Bits, 6, vec![(1, vec![1])]);
        block(&net, board.close());
        let (slice, bits) = (board.take(slice).remove(0), board.take(bits).remove(0));
        assert!(board.readable(Kind::Slice, 6, 1, &slice));
        assert!(board.readable(Kind::Bits, 6, 1, &bits));
        assert!(!board.readable(Kind::Bits, 6, 1, &slice));
        assert!(!board.readable(Kind::Slice, 6, 1, &bits));
        let msg = slice;
        let _ = board.send(Kind::Slice, 4, vec![(1, vec![1])]);
        block(&net, board.post(Kind::Slice, 5, vec![1]));
        assert!(!board.readable(Kind::Slice, 6, 1, &msg));
    }

    #[test]
    fn bitslot_wire() {
        let p = Params::new(16);
        let mut board = crate::setup(p.n);
        let net = board.net.clone();
        let poly = deal(p);
        let mut rows: Vec<_> = pqtr_mpc::sharing::parties(p.n)
            .into_iter()
            .map(|x| evaluate(&poly, x))
            .collect();
        let kind = Kind::Bits;
        let explicit = |rows: &[Row]| rows.iter().map(crate::seeded::explicit).collect();
        let mut deals = block(&net, board.deal(kind, vec![(3, explicit(&rows))]));
        let mut packet = deals.remove(&3).unwrap().packets.remove(0);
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
        assert!(board.readable(kind, 4, 0, &long[&4].packets[0]));
        assert!(!ok(&board, 4, 0, &long[&4].packets[0]));
        assert!(ok(&board, 4, 1, &long[&4].packets[1]));
        rows[0].aux.pop();
        rows[0].bits[0] = F(3329);
        let msg = block(&net, board.deal(kind, vec![(5, explicit(&rows))]));
        assert!(board.readable(kind, 5, 0, &msg[&5].packets[0]));
        assert!(!ok(&board, 5, 0, &msg[&5].packets[0]));
        assert!(decode(&[0; EXT_BYTES + 1], 1).is_none());
        assert!(decode(&[255; EXT_BYTES], 1).is_none());
    }
}
