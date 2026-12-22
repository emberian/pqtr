//! One validator's side of a protocol that runs in rounds on the chain.
//!
//! A protocol round takes one height. What a validator sends in round r it
//! commits to in its RATIFY of height r + 1 (`pqtr_core::auth`): the root
//! covers every message, and the RATIFY's data holds the broadcasts, so
//! that they are on record, the same for everybody, when block r + 2
//! records the RATIFY. Private messages go over the links, one frame per
//! recipient and round, and count if they open under the root on record.
//! A round ends when its block is decided: what is not there by then was
//! not sent, for a private message as far as this validator is concerned
//! and for a broadcast as far as anybody is.
//!
//! The protocol is a task, an async function that calls [Party::send] and
//! waits with [Party::end_round]. It holds this validator's secrets and no
//! one else's.
use pqtr_bft::chain::Chain;
use pqtr_bft::codec::{CodecError, Reader, Wire, decode};
use pqtr_bft::msg::{Extension, Slot};
use pqtr_bft::node::App;
use pqtr_core::auth::{
    Address, Branch, Closed, Delivery, Handle, Opening, PUBLIC, Roots, Transcript, branch_len,
};
use pqtr_core::{Hash, keccak, sig::VerifyKey};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll, Waker};

/// Rounds ahead of the open one for which private messages are kept.
const AHEAD: u64 = 3;

/// A message as its reader holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Received {
    pub from: u32,
    pub address: Address,
    pub body: Vec<u8>,
    pub opening: Opening,
}

struct Sent {
    address: Address,
    body: Vec<u8>,
    handle: Option<Handle>,
}

struct Inner {
    seat: u32,
    round: u64,
    seed: Box<dyn FnMut() -> Hash>,
    open: Transcript,
    sends: Vec<Sent>,
    /// Private messages on their way out: recipient and frame.
    outgoing: Vec<(u32, Vec<u8>)>,
    /// Frames of rounds that have not ended, by round and sender.
    early: BTreeMap<(u64, u32), Vec<u8>>,
    roots: Roots,
    received: BTreeMap<u64, Vec<Received>>,
    sent: BTreeMap<u64, Vec<Received>>,
    coins: Vec<Hash>,
    /// Bytes of broadcasts on record, headers and all, and of private
    /// frames that opened.
    pub posted: u64,
    pub private: u64,
}

/// A protocol's handle on its validator.
#[derive(Clone)]
pub struct Party(Rc<RefCell<Inner>>);

/// The height whose RATIFY closes a round.
pub fn height(round: u64) -> u64 {
    round + 1
}

/// The round a statement names: the number of that RATIFY's slot.
pub fn slot(round: u64) -> u64 {
    let height = height(round);
    Slot {
        height,
        round: None,
    }
    .number()
}

/// The messages of one sender to one reader (or to everybody) in a round,
/// and what authenticates them together.
struct Bundle {
    round: u64,
    messages: Vec<Sent>,
    delivery: Delivery,
}

impl Bundle {
    fn encode(&self) -> Vec<u8> {
        let mut out = vec![];
        self.round.put(&mut out);
        (self.messages.len() as u32).put(&mut out);
        for m in &self.messages {
            m.address.session.put(&mut out);
            m.address.kind.put(&mut out);
            m.address.index.put(&mut out);
            (m.body.len() as u32).put(&mut out);
            out.extend(&m.body);
        }
        self.delivery.salt.put(&mut out);
        let group = self.delivery.group.as_ref();
        group.map(|g| (g.index, g.count)).put(&mut out);
        group
            .iter()
            .for_each(|g| g.siblings.iter().for_each(|h| h.put(&mut out)));
        self.delivery.other.put(&mut out);
        out
    }
}

/// Reads a bundle for `to`, whose address the messages leave out.
struct ReadBundle(Bundle);

impl Wire for ReadBundle {
    const LEAST: usize = 8 + 4 + 3;
    fn put(&self, out: &mut Vec<u8>) {
        out.extend(self.0.encode());
    }
    fn take(r: &mut Reader) -> Result<Self, CodecError> {
        let round = Wire::take(r)?;
        let count = u32::take(r)?;
        let mut messages = vec![];
        for _ in 0..count {
            let address = Address {
                session: Wire::take(r)?,
                kind: Wire::take(r)?,
                index: Wire::take(r)?,
                to: PUBLIC,
            };
            let len = u32::take(r)? as usize;
            let body = r.bytes(len)?.to_vec();
            messages.push(Sent {
                address,
                body,
                handle: None,
            });
        }
        let salt = Wire::take(r)?;
        let group = match <Option<(u32, u32)> as Wire>::take(r)? {
            None => None,
            Some((index, count)) if index < count => {
                let hashes = (0..branch_len(count, index)).map(|_| Wire::take(r));
                let siblings = hashes.collect::<Result<_, _>>()?;
                Some(Branch {
                    index,
                    count,
                    siblings,
                })
            }
            Some(_) => return Err(CodecError::Tag),
        };
        let delivery = Delivery {
            salt,
            group,
            other: Wire::take(r)?,
        };
        Ok(Self(Bundle {
            round,
            messages,
            delivery,
        }))
    }
}

impl Bundle {
    /// The messages, if they are all that `from` sent `to` in this round
    /// under the root on record.
    fn open(bytes: &[u8], round: u64, from: u32, to: u32, root: Hash) -> Option<Vec<Received>> {
        let mut b = decode::<ReadBundle>(bytes).ok()?.0;
        if b.round != round || b.messages.is_empty() {
            return None;
        }
        b.messages.iter_mut().for_each(|m| m.address.to = to);
        let list: Vec<_> = b
            .messages
            .iter()
            .map(|m| (m.address, &m.body[..]))
            .collect();
        let (found, openings) = b.delivery.openings(from, to, &list)?;
        if found != root {
            return None;
        }
        let pairs = b.messages.into_iter().zip(openings);
        let received = pairs.map(|(m, opening)| Received {
            from,
            address: m.address,
            body: m.body,
            opening,
        });
        Some(received.collect())
    }
}

impl Party {
    /// `seed` gives fresh secret randomness; every salt derives from it.
    pub fn new(seat: u32, keys: Vec<VerifyKey>, mut seed: Box<dyn FnMut() -> Hash>) -> Self {
        Self(Rc::new(RefCell::new(Inner {
            seat,
            round: 0,
            open: Transcript::new(seat, slot(0), seed()),
            seed,
            sends: vec![],
            outgoing: vec![],
            early: BTreeMap::new(),
            roots: Roots::new(keys),
            received: BTreeMap::new(),
            sent: BTreeMap::new(),
            coins: vec![],
            posted: 0,
            private: 0,
        })))
    }

    pub fn seat(&self) -> u32 {
        self.0.borrow().seat
    }

    pub fn n(&self) -> usize {
        self.0.borrow().roots.keys().len()
    }

    /// The open round.
    pub fn round(&self) -> u64 {
        self.0.borrow().round
    }

    /// Send in the open round, to one member (this one included) or to
    /// [PUBLIC]. False if a message at this address was sent before.
    pub fn send(&self, address: Address, body: Vec<u8>) -> bool {
        let mut inner = self.0.borrow_mut();
        let handle = inner.open.register(address, &body);
        if handle.is_some() {
            inner.sends.push(Sent {
                address,
                body,
                handle,
            });
        }
        handle.is_some()
    }

    /// Wait for the open round to end.
    pub fn end_round(&self) -> EndRound {
        EndRound {
            party: self.clone(),
            round: self.round(),
        }
    }

    /// The messages of an ended round that this validator reads: every
    /// broadcast on record, and what was sent to it. By sender, in the
    /// order sent.
    pub fn received(&self, round: u64) -> Vec<Received> {
        let inner = self.0.borrow();
        inner.received.get(&round).cloned().unwrap_or_default()
    }

    /// What this validator sent in a round that it has closed, with what
    /// opens each message to anybody: a dealer repairs from here.
    pub fn sent(&self, round: u64) -> Vec<Received> {
        let inner = self.0.borrow();
        inner.sent.get(&round).cloned().unwrap_or_default()
    }

    /// Does this message open under the statement on record?
    pub fn readable(&self, m: &Received, round: u64) -> bool {
        let inner = self.0.borrow();
        let roots = &inner.roots;
        roots.readable(m.from, slot(round), &m.address, &m.body, &m.opening)
    }

    /// Read the record itself.
    pub fn with_roots<R>(&self, f: impl FnOnce(&Roots) -> R) -> R {
        f(&self.0.borrow().roots)
    }

    /// The digest of the statement on record for a sender and round.
    pub fn statement(&self, sender: u32, round: u64) -> Option<Hash> {
        let inner = self.0.borrow();
        let signed = inner.roots.signed(sender, slot(round))?;
        Some(signed.statement.digest())
    }

    /// A value nobody knew before the statements of this round were fixed:
    /// the digest of the chain with the block that records them. The
    /// proposer of that block has some influence on it, so it stands in
    /// for a randomness beacon and is not one.
    pub fn coin(&self, round: u64) -> Option<Hash> {
        let inner = self.0.borrow();
        inner.coins.get(usize::try_from(round).ok()?).copied()
    }

    /// Bytes of the broadcasts on record and of the private frames that
    /// opened, as this validator received them.
    pub fn bytes(&self) -> (u64, u64) {
        let inner = self.0.borrow();
        (inner.posted, inner.private)
    }

    /// Frames for the links, since the last call.
    pub fn take_outgoing(&self) -> Vec<(u32, Vec<u8>)> {
        std::mem::take(&mut self.0.borrow_mut().outgoing)
    }
}

impl Inner {
    /// Close the open round; the new one is open at once.
    fn close(&mut self) -> Extension {
        let round = self.round;
        self.round += 1;
        let next = Transcript::new(self.seat, slot(self.round), (self.seed)());
        let open = std::mem::replace(&mut self.open, next);
        if open.is_empty() {
            return Extension::default();
        }
        let closed = open.close([0; 32]);
        let mut sends = std::mem::take(&mut self.sends);
        let own = |s: &Sent| {
            Some(Received {
                from: self.seat,
                address: s.address,
                body: s.body.clone(),
                opening: closed.opening(s.handle?)?,
            })
        };
        self.sent
            .insert(round, sends.iter().filter_map(own).collect());
        sends.sort_by_key(|s| s.address.to);
        let mut data = vec![];
        let mut rest = sends.into_iter().peekable();
        while let Some(to) = rest.peek().map(|s| s.address.to) {
            let mut messages = vec![];
            while let Some(s) = rest.next_if(|s| s.address.to == to) {
                messages.push(s);
            }
            let bundle = bundle(&closed, round, to, messages);
            if to == PUBLIC {
                data = bundle;
            } else if to == self.seat {
                self.early.insert((round, to), bundle);
            } else {
                self.outgoing.push((to, bundle));
            }
        }
        Extension {
            root: Some(closed.statement().root),
            data,
        }
    }

    /// Block `at` is decided: it ends the round of the RATIFYs before it.
    fn record(&mut self, chain: &Chain, at: u64) {
        let Some(round) = at.checked_sub(2) else {
            return;
        };
        let Some(d) = chain.at(at) else {
            return;
        };
        let mut received = vec![];
        for r in &d.block.record().ratifies {
            let Some(signed) = r.signed().filter(|_| r.height == height(round)) else {
                continue;
            };
            // The block's validity has checked the signature, and that the
            // validator has one statement.
            let root = signed.statement.root;
            if !self.roots.admit_attested(signed.statement) {
                continue;
            }
            if let Some(all) = Bundle::open(&r.ext.data, round, r.seat, PUBLIC, root) {
                self.posted += r.ext.data.len() as u64;
                received.extend(all);
            }
            if let Some(b) = self.early.remove(&(round, r.seat))
                && let Some(all) = Bundle::open(&b, round, r.seat, self.seat, root)
            {
                self.private += b.len() as u64;
                received.extend(all);
            }
        }
        self.early.retain(|k, _| k.0 > round);
        self.received.insert(round, received);
        let digest = chain.digest(at).unwrap_or_default();
        self.coins.push(keccak(&[b"pqtr/net/v1/coin", &digest]));
    }
}

fn bundle(closed: &Closed, round: u64, to: u32, messages: Vec<Sent>) -> Vec<u8> {
    let delivery = closed
        .delivery(to)
        .expect("messages were registered for it");
    Bundle {
        round,
        messages,
        delivery,
    }
    .encode()
}

/// Ready once the round it was made in has ended, with the number of that
/// round.
pub struct EndRound {
    party: Party,
    round: u64,
}

impl Future for EndRound {
    type Output = u64;
    fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<u64> {
        let ended = self.party.0.borrow().received.contains_key(&self.round);
        if ended {
            Poll::Ready(self.round)
        } else {
            Poll::Pending
        }
    }
}

type Task<T> = Pin<Box<dyn Future<Output = T>>>;

/// Runs a protocol's task as the chain grows.
pub struct Rounds<T> {
    party: Party,
    task: Option<Task<T>>,
    /// The result, and the height at which it was there.
    pub result: Option<(u64, T)>,
}

impl<T> Rounds<T> {
    /// The task sees round 0 when height 1 is decided.
    pub fn new(party: Party, task: impl Future<Output = T> + 'static) -> Self {
        Self {
            party,
            task: Some(Box::pin(task)),
            result: None,
        }
    }

    pub fn party(&self) -> &Party {
        &self.party
    }
}

impl<T> App for Rounds<T> {
    fn decided(&mut self, chain: &Chain) {
        let at = chain.height();
        self.party.0.borrow_mut().record(chain, at);
        let mut cx = Context::from_waker(Waker::noop());
        if let Some(task) = &mut self.task
            && let Poll::Ready(x) = task.as_mut().poll(&mut cx)
        {
            self.task = None;
            self.result = Some((at, x));
        }
    }

    fn ratify(&mut self, _: &Chain) -> Option<Extension> {
        Some(self.party.0.borrow_mut().close())
    }

    fn message(&mut self, from: u32, bytes: &[u8]) {
        let mut inner = self.party.0.borrow_mut();
        let Some(round) = bytes.first_chunk().map(|b| u64::from_le_bytes(*b)) else {
            return;
        };
        // The open round has the number of the last RATIFY; the round before
        // it may not have ended.
        let first = inner.coins.len() as u64;
        if (first..first + AHEAD + 1).contains(&round) {
            inner
                .early
                .entry((round, from))
                .or_insert_with(|| bytes.to_vec());
        }
    }
}

// A round trip through the codec is what the reader relies on.
#[cfg(test)]
mod tests {
    use super::*;
    use pqtr_bft::codec::encode;

    #[test]
    fn a_bundle_opens_for_its_reader_and_no_other() {
        let address = |to, index| Address {
            session: [1; 32],
            kind: 4,
            to,
            index,
        };
        let mut t = Transcript::new(2, slot(5), [9; 32]);
        let sent = |to, k: u8| Sent {
            address: address(to, u32::from(k)),
            body: vec![k; 40],
            handle: None,
        };
        for to in [0, 3, PUBLIC] {
            for k in 0..3 {
                let s = sent(to, k);
                t.register(s.address, &s.body).unwrap();
            }
        }
        let closed = t.close([0; 32]);
        let root = closed.statement().root;
        for to in [0, 3, PUBLIC] {
            let b = bundle(&closed, 5, to, (0..3).map(|k| sent(to, k)).collect());
            assert_eq!(encode(&decode::<ReadBundle>(&b).unwrap()), b);
            let all = Bundle::open(&b, 5, 2, to, root).unwrap();
            assert_eq!(all.len(), 3);
            for (k, m) in all.iter().enumerate() {
                assert_eq!((m.address, m.body[0]), (address(to, k as u32), k as u8));
                assert_eq!(m.opening.root(2, &m.address, &m.body), Some(root));
            }
            assert!(Bundle::open(&b, 6, 2, to, root).is_none());
            assert!(Bundle::open(&b, 5, 1, to, root).is_none());
            assert!(Bundle::open(&b, 5, 2, 1, root).is_none());
            assert!(Bundle::open(&b, 5, 2, to, [0; 32]).is_none());
            for i in 0..b.len() {
                let mut bad = b.clone();
                bad[i] ^= 1;
                assert!(Bundle::open(&bad, 5, 2, to, root).is_none(), "byte {i}");
            }
            // One message less is not all of them.
            let b = bundle(&closed, 5, to, (0..2).map(|k| sent(to, k)).collect());
            assert!(Bundle::open(&b, 5, 2, to, root).is_none());
        }
    }
}
