//! One validator's side of a protocol that runs in rounds on the chain.
//!
//! A protocol round takes one height. What a validator sends in round r it
//! commits to in its RATIFY of height r + 1 (`pqtr_core::auth`): the root
//! covers every message, and the RATIFY's data holds the broadcasts, so
//! that they are on record, the same for everybody, when block r + 2
//! records the RATIFY. Private messages go over the links, one frame per
//! recipient and round, and count if they open under the root on record.
//! A round ends at a block that the chain fixes for everybody: what is not
//! on record by then was not sent, for a private message as far as this
//! validator is concerned and for a broadcast as far as anybody is. The
//! RATIFYs of height r + 1 go on record in blocks r + 2 to r + 1 + `late`,
//! and round r ends at the first of them at which `Chain::closed(r + 1)`:
//! every seat's RATIFY is on record (with honest proposers, who wait for all
//! RATIFYs, that is block r + 2), or a quorum's are and it is block r + 3 or
//! later, or no later block can record one. So a proposer cannot erase a
//! round by recording nothing, or choose who sent by recording some:
//! leaving an honest seat out takes the proposers of blocks r + 2 and r + 3
//! both, and leaves out at most the seats outside a quorum, which a protocol
//! on rounds tolerates as it tolerates silent ones.
//! Rounds end in order.
//!
//! The protocol is a task, an async function that calls [Party::send] and
//! waits with [Party::end_round]. It holds this validator's secrets and no
//! one else's.
use pqtr_bft::chain::Chain;
use pqtr_bft::codec::{CodecError, Reader, Wire, decode};
use pqtr_bft::msg::{Extension, Slot};
use pqtr_bft::node::App;
use pqtr_core::auth::{
    Address, Admission, Closed, Delivery, GroupBranch, Handle, Opening, PUBLIC, Roots, Span,
    Transcript, branch_len,
};
use pqtr_core::{Hash, keccak, sig::VerifyKey};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll, Waker};

/// Rounds ahead of the open one for which private messages are kept (and
/// every round since the last that ended).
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
    /// The rounds before this one have ended.
    ended: u64,
    /// Per ended round, the coin of the block that ended it.
    coins: BTreeMap<u64, Hash>,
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
        for s in group.iter().flat_map(|g| &g.siblings) {
            s.min.put(&mut out);
            s.max.put(&mut out);
            s.hash.put(&mut out);
        }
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
                let span = |r: &mut Reader| -> Result<Span, CodecError> {
                    Ok(Span {
                        min: Wire::take(r)?,
                        max: Wire::take(r)?,
                        hash: Wire::take(r)?,
                    })
                };
                let siblings = (0..branch_len(count, index)).map(|_| span(r));
                Some(GroupBranch {
                    index,
                    count,
                    siblings: siblings.collect::<Result<_, _>>()?,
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
            ended: 0,
            coins: BTreeMap::new(),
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
    /// the digest of the chain with the block that ended the round. The
    /// proposers of the blocks up to it have some influence on it, so it
    /// stands in for a randomness beacon and is not one.
    pub fn coin(&self, round: u64) -> Option<Hash> {
        let inner = self.0.borrow();
        inner.coins.get(&round).copied()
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

    /// Block `at` is decided: it ends every round whose end it is
    /// ([Chain::closed] of the round's height), in order.
    fn record(&mut self, chain: &Chain, at: u64) {
        while chain.closed(height(self.ended)) {
            self.end(chain, self.ended, at);
        }
    }

    /// Round `round` ends with block `at`: the statements of its height on
    /// record by now are admitted, and the messages that open under them read.
    fn end(&mut self, chain: &Chain, round: u64, at: u64) {
        let mut received = vec![];
        for r in chain.ratifies(height(round)) {
            let Some(signed) = r.signed() else {
                continue;
            };
            // The block's validity has checked the signature, and that the
            // validator has one statement. The signature is kept: a message
            // read under it is evidence for a third party (`Roots::proof`).
            let root = signed.statement.root;
            match self.roots.admit_checked(signed) {
                Admission::Recorded | Admission::Known => {}
                _ => continue,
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
        self.coins
            .insert(round, keccak(&[b"pqtr/net/v1/coin", &digest]));
        self.ended = round + 1;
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
        // Frames of rounds that have not ended, up to a few ahead of the open
        // one (which has the number of the last RATIFY).
        let first = inner.ended;
        if (first..=inner.round + AHEAD).contains(&round) {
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

    /// The audit's NET-1. Round 0's statements are the RATIFYs of height 1,
    /// which block 2 records when its proposer is honest. Here seat 2, the
    /// proposer of height 2, is corrupt and sends no message of the protocol.
    /// Its block records no RATIFY, or the RATIFYs of seats 0 and 1 and one
    /// of its own (a quorum without seat 3). Neither ends the round: it ends
    /// at block 3, whose honest proposer records what is missing, and every
    /// honest seat reads every honest seat's broadcast and private message.
    #[test]
    fn a_proposer_that_records_nothing_or_some_does_not_end_a_round() {
        use pqtr_bft::chain::Config;
        use pqtr_bft::msg::{Block, Extension, Header, Msg, Proposal, Ratify, Record};
        use pqtr_bft::sim::{Members, Rng, Sim};
        use std::sync::Arc;
        type Read = Vec<(u32, bool)>;
        let task = |party: Party| async move {
            let me = party.seat();
            let at = |to, kind| Address {
                session: [3; 32],
                kind,
                to,
                index: 0,
            };
            party.send(at(PUBLIC, 0), vec![me as u8; 8]);
            for to in 0..4 {
                party.send(at(to, 1), vec![me as u8, to as u8]);
            }
            let r = party.end_round().await;
            let mut from: Read = party
                .received(r)
                .iter()
                .map(|m| (m.from, m.address.to == PUBLIC))
                .collect();
            from.sort();
            from
        };
        for some in [false, true] {
            let members = Members::new(4, 7);
            let keys = members.public.clone();
            let cfg = Arc::new(Config::new([5; 32], members.equal().unwrap()));
            assert_eq!(cfg.roster(2).unwrap().powers().proposer(2, 0), 2);
            let mut sim = Sim::new(cfg.clone(), members, |m| {
                let mut k = 0u64;
                let seed = move || {
                    k += 1;
                    keccak(&[&[m as u8], &k.to_le_bytes()])
                };
                let party = Party::new(m as u32, keys.clone(), Box::new(seed));
                Rounds::new(party.clone(), task(party))
            })
            .unwrap();
            assert!(sim.corrupt(2).is_some());
            sim.start();
            let honest = [0usize, 1, 3];
            let at = |h: u64| move |s: &Sim<Rounds<Read>>| s.honest().all(|(_, x)| x.height() > h);
            sim.run(&mut Rng(1), 3, 1 << 20, at(1)).unwrap();
            // The links: round 0's private frames, made at the RATIFY of height 1.
            for &m in &honest {
                let frames = sim.nodes[m].as_ref().unwrap().app.party().take_outgoing();
                for (to, bytes) in frames {
                    if let Some(node) = sim.nodes[to as usize].as_mut() {
                        node.app.message(m as u32, &bytes);
                    }
                }
            }
            let chain = sim.nodes[0].as_ref().unwrap().chain().clone();
            let mut ratifies: Vec<Ratify> = vec![];
            if some {
                let honest_ratifies = sim.log.iter().filter_map(|(_, m)| match m {
                    Msg::Ratify(r) if r.height == 1 && r.seat < 2 => Some(r.clone()),
                    _ => None,
                });
                ratifies.extend(honest_ratifies);
                let own = Ratify {
                    instance: cfg.instance,
                    epoch: 0,
                    height: 1,
                    closing: chain.digest(0).unwrap(),
                    digest: chain.digest(1).unwrap(),
                    seat: 2,
                    ext: Extension::default(),
                    sig: Default::default(),
                };
                let Msg::Ratify(own) = sim.sign_ratify(2, own) else {
                    unreachable!()
                };
                ratifies.push(own);
                ratifies.sort_by_key(|r| r.seat);
                ratifies.dedup_by_key(|r| r.seat);
                assert_eq!(ratifies.len(), 3);
            }
            let header = Header {
                instance: cfg.instance,
                epoch: 0,
                height: 2,
                parent: chain.head(),
                maker: 2,
                round: 0,
            };
            let record = Record {
                votes: vec![],
                ratifies,
            };
            let block = Arc::new(Block::new(header, vec![], record, None).unwrap());
            let p = Proposal {
                round: 0,
                block,
                valid_round: None,
                seat: 2,
                polka: vec![],
                sig: vec![],
            };
            let msg = sim.sign_proposal(2, p);
            sim.inject(2, msg);
            sim.run(&mut Rng(2), 3, 1 << 20, at(4)).unwrap();
            for &m in &honest {
                let node = sim.nodes[m].as_ref().unwrap();
                let block2 = &node.chain().at(2).unwrap().block;
                let recorded = block2.record().ratifies.len();
                assert_eq!(
                    recorded,
                    if some { 3 } else { 0 },
                    "the corrupt block was decided"
                );
                let read = &node.app.result.as_ref().expect("round 0 ended").1;
                let want: Read = honest
                    .iter()
                    .flat_map(|&s| [(s as u32, false), (s as u32, true)])
                    .collect();
                assert_eq!(read, &want, "seat {m}, some {some}");
            }
        }
    }
}
