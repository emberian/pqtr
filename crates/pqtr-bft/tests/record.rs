//! The chain's record, evidence, epochs, and what a release rule needs.
mod common;
use common::*;
use pqtr_bft::chain::{BlockError, Chain, Config, Decided};
use pqtr_bft::evidence::{Evidence, Fork, Split};
use pqtr_bft::follow::{Entry, FollowError, Follower};
use pqtr_bft::machine::LogError;
use pqtr_bft::machine::{Kind, Value};
use pqtr_bft::msg::*;
use pqtr_bft::node::{App, Idle, Node, Reject};
use pqtr_bft::roster::Threshold;
use pqtr_bft::sim::{Members, Rng, Sim};
use pqtr_core::auth::{self, Address, Roots, Transcript};
use pqtr_core::keccak;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

type Wire = BTreeMap<(u64, u32), (Vec<u8>, auth::Opening)>;

/// A protocol of one broadcast per round: each validator sends the digest of
/// all it read in the round before. It acts only on what is on record.
struct Rounds {
    seat: u32,
    roots: Roots,
    /// What went out: slot, sender, body and opening; shared by delivery.
    wire: Arc<Mutex<Wire>>,
    read: Vec<Vec<u32>>,
    next: Vec<u8>,
}

const ADDRESS: Address = Address {
    session: [5; 32],
    kind: 0,
    to: auth::PUBLIC,
    index: 0,
};

impl App for Rounds {
    fn decided(&mut self, chain: &Chain) {
        let height = chain.height();
        let block = &chain.at(height).unwrap().block;
        for s in block.record().statements() {
            self.roots.admit(s);
        }
        let Some(before) = height.checked_sub(1) else {
            return;
        };
        let slot = Slot {
            height: before,
            round: None,
        };
        let wire = self.wire.lock().unwrap();
        let mut heard = vec![];
        let mut all = vec![];
        for from in 0..4 {
            if let Some((body, opening)) = wire.get(&(before, from))
                && self
                    .roots
                    .readable(from, slot.number(), &ADDRESS, body, opening)
            {
                heard.push(from);
                all.extend(body);
            }
        }
        self.read.push(heard);
        self.next = keccak(&[&all]).to_vec();
    }

    fn ratify(&mut self, chain: &Chain) -> Option<Extension> {
        let slot = Slot {
            height: chain.height(),
            round: None,
        };
        let mut t = Transcript::new(self.seat, slot.number(), [self.seat as u8; 32]);
        let handle = t.register(ADDRESS, &self.next).unwrap();
        let closed = t.close([0; 32]);
        let sent = (self.next.clone(), closed.opening(handle).unwrap());
        self.wire
            .lock()
            .unwrap()
            .insert((slot.height, self.seat), sent);
        Some(Extension {
            root: Some(closed.statement().root),
            data: vec![],
        })
    }
}

#[test]
fn a_protocol_round_takes_one_height() {
    let (cfg, members) = config(4, |_| {});
    let wire = Arc::default();
    let keys = members.public.clone();
    let mut sim = Sim::new(cfg, members, |m| Rounds {
        seat: m as u32,
        roots: Roots::new(keys.clone()),
        wire: Arc::clone(&wire),
        read: vec![],
        next: vec![0],
    })
    .unwrap();
    sim.start();
    let done = |s: &Sim<Rounds>| s.honest().all(|(_, n)| n.height() > 6);
    sim.run(&mut Rng(8), 4, 10_000, done).unwrap();
    for (_, node) in sim.honest() {
        // What was sent with the RATIFY of height h is on record, whole, in
        // block h + 1, and answered with the RATIFY of h + 1.
        assert!(node.app.read[1..6].iter().all(|r| *r == [0, 1, 2, 3]));
        let (a, b) = (
            node.chain().ratify(3, 0).unwrap(),
            node.chain().ratify(3, 1).unwrap(),
        );
        assert_eq!(a.digest, b.digest);
        assert_ne!(a.ext.root, b.ext.root);
        let cert = node.chain().certificate(3).unwrap();
        assert!(cert.verify(sim.cfg.roster(3).unwrap(), 4));
        // A certificate admits the same statements without the signatures.
        let mut other = Roots::new(sim.members.public.clone());
        let signed = cert.signed_by(sim.cfg.roster(3).unwrap());
        assert!(cert.statements(&signed).all(|s| other.admit_attested(s)));
        assert_eq!(cert.statements(&signed).count(), 4);
        let three = signed.iter().copied().skip(1).collect();
        assert_eq!(cert.statements(&three).count(), 3);
    }
}

#[test]
fn every_vote_goes_on_record() {
    let mut sim = idle(4, |_| {});
    sim.start();
    // Member 0 sees and precommits nothing in round 0 of height 1.
    let quick = [1, 2, 3];
    sim.deliver_where(&quick, |from, _| from != 0);
    let height = |s: &Sim<Idle>, m: usize| s.nodes[m].as_ref().unwrap().height();
    assert_eq!((height(&sim, 0), height(&sim, 1)), (1, 2));
    // It votes nil, late, and signs its RATIFY later still.
    let t = *sim.timers[0].first().unwrap();
    assert!(sim.timeout(0, t));
    let done = |s: &Sim<Idle>| s.honest().all(|(_, n)| n.height() > 6);
    sim.run(&mut Rng(8), 4, 10_000, done).unwrap();
    let chain = sim.nodes[2].as_ref().unwrap().chain();
    let votes: BTreeSet<_> = chain
        .votes(1)
        .map(|v| (v.kind, v.seat, v.value.is_some()))
        .collect();
    assert!(votes.contains(&(Kind::Prevote, 0, false)));
    // Those who had decided took it for the next block.
    let next = chain.at(2).unwrap().block.record();
    assert!(
        next.votes
            .iter()
            .any(|v| v.seat == 0 && v.kind == Kind::Prevote)
    );
    for h in 1..=4 {
        assert_eq!(chain.ratifies(h).count(), 4, "height {h}");
        let precommits = |s| {
            chain
                .votes(h)
                .any(|v| v.kind == Kind::Precommit && v.seat == s)
        };
        assert!((1..4).all(precommits));
    }
    // All of it once, and everything the honest signed in those rounds.
    let sent = sim.log.iter().filter_map(|(_, m)| match m {
        Msg::Vote(v) if v.height <= 3 => Some(v),
        _ => None,
    });
    assert!(sent.clone().count() >= 20);
    for v in sent {
        assert_eq!(chain.vote(v.height, v.kind, v.round, v.seat), Some(v));
    }
}

/// When the record of a height's RATIFYs is closed (`Chain::closed`): with
/// every seat's at once; with a quorum's from the second block after the
/// height on; with fewer only when no later block can record one. Blocks
/// with chosen records are appended to a decided height 1.
#[test]
fn the_record_of_a_heights_ratifies_closes() {
    let mut sim = idle(4, |_| {});
    sim.start();
    let done = |s: &Sim<Idle>| s.honest().all(|(_, n)| n.height() > 1);
    sim.run(&mut Rng(3), 4, 10_000, done).unwrap();
    let base = sim.nodes[0].as_ref().unwrap().chain().clone();
    assert_eq!(base.height(), 1);
    let late = sim.cfg.late;
    let ratify = |seat: u32| {
        sim.log
            .iter()
            .find_map(|(_, m)| match m {
                Msg::Ratify(r) if r.height == 1 && r.seat == seat => Some(r.clone()),
                _ => None,
            })
            .unwrap()
    };
    let push = |chain: &mut Chain, ratifies: Vec<Ratify>| {
        let height = chain.height() + 1;
        let header = Header {
            instance: sim.cfg.instance,
            epoch: 0,
            height,
            parent: chain.head(),
            maker: sim.cfg.roster(height).unwrap().powers().proposer(height, 0),
            round: 0,
        };
        let record = Record {
            votes: vec![],
            ratifies,
        };
        let block = Arc::new(Block::new(header, vec![], record, None).unwrap());
        assert_eq!(chain.check(&block), Ok(()));
        let commit = Commit {
            round: 0,
            votes: vec![],
        };
        chain.push(Decided { block, commit });
    };
    assert!(!base.closed(0) && !base.closed(1) && !base.closed(2));
    // (seats in block 2, height at which it closes)
    for (seats, closes) in [
        (vec![0, 1, 2, 3], 2),
        (vec![0, 1, 2], 3),
        (vec![0, 1], 1 + late),
        (vec![], 1 + late),
    ] {
        let mut chain = base.clone();
        push(&mut chain, seats.iter().map(|&s| ratify(s)).collect());
        while chain.height() < 1 + late {
            assert_eq!(
                chain.closed(1),
                chain.height() >= closes,
                "{seats:?} at {}",
                chain.height()
            );
            push(&mut chain, vec![]);
        }
        assert!(chain.closed(1), "{seats:?}");
    }
    // The rest recorded in block 3: closed there, whatever block 2 held.
    let mut chain = base.clone();
    push(&mut chain, vec![ratify(0)]);
    push(&mut chain, vec![ratify(1), ratify(2), ratify(3)]);
    assert!(chain.closed(1));
}

/// The audit's BFT-1 at the node. The proposer of round 1 (seat 2) fills
/// the round's places for block u with valid rounds it has no polka for;
/// then it proposes u with valid round 0 and the polka of round 0 (three
/// prevotes for u). The node logs the polka first, and the proposal with it.
#[test]
fn a_node_takes_a_proposal_with_its_polka_after_a_flood() {
    let (cfg, members) = config(4, |_| {});
    let mut node = Node::new(
        cfg.clone(),
        members.secret[0].clone(),
        members.public[0].clone(),
        Idle,
    )
    .unwrap();
    let _ = node.start();
    let roster = cfg.roster(1).unwrap().clone();
    assert_eq!(roster.powers().proposer(1, 1), 2);
    let header = Header {
        instance: cfg.instance,
        epoch: 0,
        height: 1,
        parent: node.chain().head(),
        maker: 2,
        round: 1,
    };
    let u = Arc::new(Block::new(header, vec![b"u".to_vec()], Record::default(), None).unwrap());
    let propose = |valid_round: Option<u32>, polka: Vec<Vote>| {
        let p = Proposal {
            round: 1,
            block: u.clone(),
            valid_round,
            seat: 2,
            polka,
            sig: vec![],
        };
        Msg::Proposal(p.signed_by(&members.secret[2]))
    };
    let cap = cfg.limits.proposals as u32;
    for vr in 0..cap {
        node.handle(&propose(Some(vr + 2), vec![])).unwrap();
    }
    assert_eq!(
        node.handle(&propose(Some(9), vec![])).err(),
        Some(Reject::Full(LogError::Proposals))
    );
    let polka: Vec<Vote> = [0u32, 1, 3]
        .iter()
        .map(|&s| {
            Vote::new(
                Kind::Prevote,
                cfg.instance,
                0,
                1,
                0,
                Some(u.id()),
                s,
                Extension::default(),
            )
            .signed_by(&members.secret[s as usize])
        })
        .collect();
    node.handle(&propose(Some(0), polka)).unwrap();
    let log = &node.machine().log;
    assert!(log.proposals(1).iter().any(|p| p.valid_round == Some(0)));
    assert_eq!(
        log.power(roster.powers(), Kind::Prevote, 0, Some(u.id())),
        3
    );
}

// Blocks that a corrupt proposer could make: each breaks one rule of
// Chain::check.
#[test]
fn a_block_with_a_false_record_is_invalid() {
    let mut sim = idle(4, |c| c.late = 2);
    sim.start();
    let done = |s: &Sim<Idle>| s.honest().all(|(_, n)| n.height() > 4);
    sim.run(&mut Rng(8), 4, 10_000, done).unwrap();
    let node = sim.nodes[0].as_ref().unwrap();
    let mut chain = Chain::new(sim.cfg.clone());
    for h in 1..=3 {
        chain.push(node.chain().at(h).unwrap().clone());
    }
    let good = node.chain().at(4).unwrap().block.clone();
    assert_eq!(chain.check(&good), Ok(()));
    let remake = |header: &Header, record: &Record, items: Vec<Vec<u8>>, h: Option<Handoff>| {
        chain.check(&Block::new(header.clone(), items, record.clone(), h).unwrap())
    };
    let (header, record) = (good.header().clone(), good.record().clone());
    assert_eq!(remake(&header, &record, vec![], None), Ok(()));
    type Change = fn(&mut Header);
    let changes: [Change; 6] = [
        |h| h.instance[0] ^= 1,
        |h| h.epoch += 1,
        |h| h.height += 1,
        |h| h.parent[0] ^= 1,
        |h| h.maker = (h.maker + 1) % 4,
        |h| h.round += 1,
    ];
    for change in changes {
        let mut h = header.clone();
        change(&mut h);
        assert_eq!(remake(&h, &record, vec![], None), Err(BlockError::Header));
    }
    let handoff = Handoff {
        epoch: 1,
        roster: [0; 32],
    };
    assert_eq!(
        remake(&header, &record, vec![], Some(handoff)),
        Err(BlockError::Handoff)
    );
    let big = vec![vec![0; sim.cfg.max_item + 1]];
    assert_eq!(remake(&header, &record, big, None), Err(BlockError::Size));
    let many = vec![vec![]; sim.cfg.max_items + 1];
    assert_eq!(remake(&header, &record, many, None), Err(BlockError::Size));
    type Edit<'a> = &'a dyn Fn(&mut Record);
    let old_vote = node.chain().votes(1).next().unwrap().clone();
    let old_ratify = node.chain().ratify(1, 2).unwrap().clone();
    let known_vote = node.chain().votes(2).next().unwrap().clone();
    let known_ratify = node.chain().ratify(2, 1).unwrap().clone();
    let sim_ref = &sim;
    let late = |round| {
        let i = sim_ref.cfg.instance;
        let v = Vote::new(
            Kind::Precommit,
            i,
            0,
            3,
            round,
            None,
            3,
            Extension::default(),
        );
        v.signed_by(&sim_ref.members.secret[3])
    };
    let edits: [Edit; 13] = [
        &|r| Arc::make_mut(&mut r.votes[0].sig)[7] ^= 1,
        &|r| r.votes[0].seat = 9,
        &|r| r.votes[0].value = None,
        &|r| r.votes.swap(0, 1),
        &|r| r.votes.insert(0, r.votes[0].clone()),
        &|r| r.votes.insert(0, old_vote.clone()),
        &|r| r.votes.insert(0, known_vote.clone()),
        &|r| r.votes.push(late(sim_ref.cfg.record_rounds)),
        &|r| Arc::make_mut(&mut r.ratifies[0].sig)[7] ^= 1,
        &|r| r.ratifies[0].digest[0] ^= 1,
        &|r| r.ratifies.insert(0, r.ratifies[0].clone()),
        &|r| r.ratifies.insert(0, old_ratify.clone()),
        &|r| r.ratifies.insert(0, known_ratify.clone()),
    ];
    for (i, edit) in edits.iter().enumerate() {
        let mut r = record.clone();
        edit(&mut r);
        assert_eq!(
            remake(&header, &r, vec![], None),
            Err(BlockError::Record),
            "edit {i}"
        );
    }
    let mut r = record.clone();
    r.votes.push(late(sim.cfg.record_rounds - 1));
    assert_eq!(remake(&header, &r, vec![], None), Ok(()));
}

struct World {
    cfg: Arc<Config>,
    members: Members,
}

impl World {
    fn new(n: usize, epochs: &[(u64, &[usize])]) -> Self {
        let members = Members::new(n, 2);
        let roster = |ms: &[usize]| {
            let all: Vec<_> = ms.iter().map(|m| (*m, 1)).collect();
            members.roster(&all).unwrap()
        };
        let mut cfg = Config::new(keccak(&[b"world"]), roster(epochs[0].1));
        cfg.epochs = epochs.iter().map(|(h, ms)| (*h, roster(ms))).collect();
        Self {
            cfg: Arc::new(cfg),
            members,
        }
    }

    /// A chain with these items, one block each. No commit is checked here.
    fn chain(&self, items: &[&str]) -> Chain {
        let mut chain = Chain::new(self.cfg.clone());
        for item in items {
            let height = chain.height() + 1;
            let (epoch, _, roster) = self.cfg.epoch(height).unwrap();
            let header = Header {
                instance: self.cfg.instance,
                epoch,
                height,
                parent: chain.head(),
                maker: roster.powers().proposer(height, 0),
                round: 0,
            };
            let item = vec![item.as_bytes().to_vec()];
            let b = Block::new(header, item, Record::default(), self.cfg.handoff(height)).unwrap();
            assert_eq!(chain.check(&b), Ok(()));
            let commit = Commit {
                round: 0,
                votes: vec![],
            };
            chain.push(Decided {
                block: Arc::new(b),
                commit,
            });
        }
        chain
    }

    fn ratify(&self, chain: &Chain, height: u64, seat: u32) -> Ratify {
        let (epoch, before, roster) = self.cfg.epoch(height).unwrap();
        let key = roster.key(seat).unwrap().bytes();
        let m = self
            .members
            .public
            .iter()
            .position(|k| k.bytes() == key)
            .unwrap();
        Ratify {
            instance: self.cfg.instance,
            epoch,
            height,
            closing: chain.digest(before).unwrap(),
            digest: chain.digest(height).unwrap(),
            seat,
            ext: Extension::default(),
            sig: Default::default(),
        }
        .signed_by(&self.members.secret[m])
    }

    fn cert(&self, chain: &Chain, height: u64, seats: &[u32]) -> Certificate {
        let all: Vec<_> = seats
            .iter()
            .map(|s| self.ratify(chain, height, *s))
            .collect();
        Certificate::collect(&all).unwrap()
    }

    fn convicts(&self, e: &Evidence) -> Vec<u32> {
        let roster = self.cfg.epochs.values().nth(e.epoch() as usize).unwrap();
        e.convicts(&self.cfg.instance, roster)
    }
}

fn fork(a: Certificate, b: Certificate, at: Option<Split>) -> Evidence {
    Evidence::Fork(Box::new(Fork { a, b, at }))
}

fn split(short: &Chain, hs: u64, long: &Chain, hl: u64) -> Option<Split> {
    Some(Split {
        short: short.in_chain(hs, hs)?,
        long: long.in_chain(hs, hl)?,
    })
}

#[test]
fn conflicting_certificates_convict_their_intersection() {
    let w = World::new(4, &[(1, &[0, 1, 2, 3])]);
    let (x, y) = (w.chain(&["a", "b", "c"]), w.chain(&["a", "z", "c"]));
    // One height.
    let e = fork(w.cert(&x, 2, &[0, 1, 2]), w.cert(&y, 2, &[1, 2, 3]), None);
    assert_eq!(w.convicts(&e), [1, 2]);
    // Two heights, in either order.
    let at = split(&x, 2, &y, 3);
    let (a, b) = (w.cert(&x, 2, &[0, 1, 2]), w.cert(&y, 3, &[0, 2, 3]));
    assert_eq!(w.convicts(&fork(a.clone(), b.clone(), at.clone())), [0, 2]);
    assert_eq!(w.convicts(&fork(b.clone(), a.clone(), at)), [0, 2]);
    // It must be shown that they conflict, and one chain does not.
    let none: [u32; 0] = [];
    assert_eq!(w.convicts(&fork(a.clone(), b.clone(), None)), none);
    let c = w.cert(&x, 3, &[0, 1, 2]);
    assert_eq!(
        w.convicts(&fork(a.clone(), c.clone(), split(&x, 2, &x, 3))),
        none
    );
    let c1 = w.cert(&x, 1, &[0, 1, 2]);
    assert_eq!(
        w.convicts(&fork(c1.clone(), b.clone(), split(&x, 1, &y, 3))),
        none
    );
    // Leaves of other heights, or of another chain, do not show it.
    let wrong = Some(Split {
        short: x.in_chain(1, 2).unwrap(),
        long: x.in_chain(2, 3).unwrap(),
    });
    assert_eq!(w.convicts(&fork(a.clone(), c.clone(), wrong)), none);
    let wrong = Some(Split {
        short: x.in_chain(2, 2).unwrap(),
        long: x.in_chain(1, 3).unwrap(),
    });
    assert_eq!(w.convicts(&fork(a.clone(), c.clone(), wrong)), none);
    assert_eq!(
        w.convicts(&fork(a.clone(), c.clone(), split(&x, 2, &y, 3))),
        none
    );
    assert_eq!(
        w.convicts(&fork(a.clone(), c.clone(), split(&y, 2, &x, 3))),
        none
    );
    // Two copies of one certificate, or a bad signature, prove nothing.
    assert_eq!(w.convicts(&fork(a.clone(), a.clone(), None)), none);
    let d = w.cert(&y, 2, &[1, 2, 3]);
    for (spoil, left) in [
        (
            (|c| Arc::make_mut(&mut c.signers[0].sig)[0] ^= 1) as fn(&mut Certificate),
            &[2][..],
        ),
        (|c| c.signers[0].seat = 2, &[2]),
        (|c| c.signers[0].root = Some([0; 32]), &[2]),
        (|c| c.epoch = 1, &[]),
        (|c| c.instance[0] ^= 1, &[]),
        (|c| c.digest[0] ^= 1, &[]),
    ] {
        let mut bad = d.clone();
        spoil(&mut bad);
        assert_eq!(w.convicts(&fork(a.clone(), bad, None)), left);
    }
    // Thresholds: k + k' - n at least.
    let roster = w.cfg.roster(1).unwrap();
    assert!(a.verify(roster, 3) && !a.verify(roster, 4));
}

#[test]
fn double_signatures_convict() {
    let w = World::new(4, &[(1, &[0, 1, 2, 3])]);
    let (x, y) = (w.chain(&["a", "b"]), w.chain(&["a", "z"]));
    let two = |a: &Ratify, b: &Ratify| {
        w.convicts(&Evidence::DoubleRatify(Box::new((a.clone(), b.clone()))))
    };
    let none: [u32; 0] = [];
    let a = w.ratify(&x, 2, 1);
    assert_eq!(two(&a, &w.ratify(&y, 2, 1)), [1]);
    assert_eq!(two(&a, &w.ratify(&y, 2, 2)), none);
    assert_eq!(two(&a, &w.ratify(&x, 1, 1)), none);
    assert_eq!(two(&a, &a), none);
    let sign = |mut r: Ratify, f: fn(&mut Ratify)| {
        f(&mut r);
        r.signed_by(&w.members.secret[1])
    };
    // Another share, another root, another closing digest at any height.
    assert_eq!(two(&a, &sign(a.clone(), |r| r.ext.data.push(1))), [1]);
    assert_eq!(
        two(&a, &sign(a.clone(), |r| r.ext.root = Some([0; 32]))),
        [1]
    );
    let other = sign(w.ratify(&x, 1, 1), |r| r.closing[0] ^= 1);
    assert_eq!(two(&a, &other), [1]);
    assert_eq!(two(&a, &sign(a.clone(), |r| r.instance[0] ^= 1)), none);
    let mut unsigned = w.ratify(&y, 2, 1);
    unsigned.digest[0] ^= 1;
    assert_eq!(two(&a, &unsigned), none);

    let i = w.cfg.instance;
    let vote = |kind, round, value: Option<u8>, seat: u32| {
        let value = value.map(|v| [v; 32]);
        Vote::new(kind, i, 0, 1, round, value, seat, Extension::default())
            .signed_by(&w.members.secret[seat as usize])
    };
    let two = |a: Vote, b: Vote| w.convicts(&Evidence::DoubleVote(Box::new((a, b))));
    for k in [Kind::Prevote, Kind::Precommit] {
        assert_eq!(two(vote(k, 0, Some(1), 2), vote(k, 0, Some(2), 2)), [2]);
        assert_eq!(two(vote(k, 0, Some(1), 2), vote(k, 0, None, 2)), [2]);
        // Two rounds, two seats, one vote twice.
        assert_eq!(two(vote(k, 0, Some(1), 2), vote(k, 1, Some(2), 2)), none);
        assert_eq!(two(vote(k, 0, Some(1), 2), vote(k, 0, Some(2), 3)), none);
        assert_eq!(two(vote(k, 0, Some(1), 2), vote(k, 0, Some(1), 2)), none);
        let mut forged = vote(k, 0, Some(2), 2);
        forged.value = Some([3; 32]);
        assert_eq!(two(vote(k, 0, Some(1), 2), forged), none);
    }
    let one = vote(Kind::Prevote, 0, Some(1), 2);
    assert_eq!(two(one, vote(Kind::Precommit, 0, Some(2), 2)), none);
    // A prevote carries nothing.
    let ext = Extension {
        root: None,
        data: vec![1],
    };
    let v = Vote::new(Kind::Prevote, i, 0, 1, 0, None, 2, ext).signed_by(&w.members.secret[2]);
    assert!(!v.verify(w.cfg.roster(1).unwrap()));
    // The authentication layer reads the same two votes as its evidence.
    let with_root = |v| {
        let ext = Extension {
            root: Some([v; 32]),
            data: vec![],
        };
        let v = Vote::new(Kind::Precommit, i, 0, 1, 0, None, 2, ext);
        v.signed_by(&w.members.secret[2]).signed().unwrap()
    };
    let e = auth::Evidence::double_root(&with_root(1), &with_root(2));
    assert_eq!(e.convicts(&w.members.public), Some(2));
}

// Rosters of 4, then 7, then 4 others.
const A: &[usize] = &[0, 1, 2, 3];
const B: &[usize] = &[1, 2, 3, 4, 5, 6, 7];
const C: &[usize] = &[4, 5, 6, 7];

fn entry(w: &World, epoch: usize) -> Entry {
    let (first, roster) = w.cfg.epochs.iter().nth(epoch).unwrap();
    assert_eq!(*first, 1);
    Entry {
        epoch: 0,
        roster: roster.clone(),
        closing: Chain::new(w.cfg.clone()).digest(0).unwrap(),
        start: 0,
    }
}

#[test]
fn following_the_hand_offs() {
    let w = World::new(8, &[(1, A), (3, B), (5, C)]);
    let x = w.chain(&["a", "b", "c", "d", "e"]);
    let roster = |h| w.cfg.roster(h).unwrap().clone();
    let mut f = Follower::new(w.cfg.instance, Threshold::Quorum, entry(&w, 0));
    let item = |h, cert| x.receipt(h, 0, cert).unwrap();
    let old = item(1, w.cert(&x, 1, &[0, 1, 2]));
    assert_eq!(f.accept(&old), Ok(()));
    assert_eq!(f.accept(&item(1, w.cert(&x, 2, &[0, 1, 3]))), Ok(()));
    assert_eq!(
        f.accept(&item(1, w.cert(&x, 1, &[0, 1]))),
        Err(FollowError::Certificate)
    );
    let mut lie = old.clone();
    lie.claim = Claim::Item(b"q".to_vec());
    assert_eq!(f.accept(&lie), Err(FollowError::Opening));
    // The hand-off of epoch 0 is statement 1 of block 2.
    let first = x.receipt(2, 1, w.cert(&x, 2, &[0, 2, 3])).unwrap();
    assert!(first.closes().is_some());
    assert_eq!(f.advance(&old, roster(3)), Err(FollowError::Handoff));
    assert_eq!(f.advance(&first, roster(5)), Err(FollowError::Handoff));
    let weak = x.receipt(2, 1, w.cert(&x, 2, &[0, 2])).unwrap();
    assert_eq!(f.advance(&weak, roster(3)), Err(FollowError::Certificate));
    let next = x.receipt(4, 1, w.cert(&x, 4, &[0, 1, 2, 3, 4])).unwrap();
    assert_eq!(f.advance(&next, roster(5)), Err(FollowError::Certificate));
    f.advance(&first, roster(3)).unwrap();
    assert_eq!(f.advance(&first, roster(3)), Err(FollowError::Certificate));
    // The quorum is now 5 of 7. A statement of epoch 0 needs its place in
    // the closed chain, and epoch 0's signatures no longer count.
    let new = item(3, w.cert(&x, 3, &[0, 1, 2, 3, 4]));
    assert_eq!(f.accept(&new), Ok(()));
    assert_eq!(
        f.accept(&item(3, w.cert(&x, 3, &[0, 1, 2, 3]))),
        Err(FollowError::Certificate)
    );
    assert_eq!(f.accept(&old), Err(FollowError::Opening));
    assert_eq!(f.accept(&item(1, w.cert(&x, 2, &[0, 1, 2]))), Ok(()));
    // Members of the newest roster that sign for another epoch number.
    let relabelled: Vec<_> = (0..5)
        .map(|s| {
            let mut r = w.ratify(&x, 3, s);
            r.epoch = 0;
            r.signed_by(&w.members.secret[B[s as usize]])
        })
        .collect();
    let odd = item(3, Certificate::collect(&relabelled).unwrap());
    assert_eq!(odd.cert.signed_by(&roster(3)).len(), 5);
    assert_eq!(f.accept(&odd), Err(FollowError::Certificate));
    // A retired roster continues its chain another way.
    let y = w.chain(&["a", "q"]);
    let stale = y.receipt(2, 0, w.cert(&y, 2, &[0, 1, 2, 3])).unwrap();
    assert!(f.accept(&stale).is_err());
    // A roster 2 that began from another closing digest is not this one.
    let z = w.chain(&["a", "q", "c"]);
    let wrong = z
        .receipt(3, 0, w.cert(&z, 3, &[0, 1, 2, 3, 4, 5, 6]))
        .unwrap();
    assert_eq!(f.accept(&wrong), Err(FollowError::Certificate));
    f.advance(&next, roster(5)).unwrap();
    assert_eq!(f.newest().epoch, 2);
    assert_eq!(f.accept(&item(5, w.cert(&x, 5, &[0, 1, 2]))), Ok(()));
    assert_eq!(f.accept(&item(3, w.cert(&x, 4, &[0]))), Ok(()));
}

#[test]
fn two_hand_offs_of_one_epoch_convict() {
    let w = World::new(8, &[(1, A), (3, B)]);
    let (x, y) = (w.chain(&["a", "b", "c"]), w.chain(&["a", "z", "c"]));
    let close = |c: &Chain, seats: &[u32]| c.receipt(2, 1, w.cert(c, 2, seats)).unwrap();
    let two = |a, b| w.convicts(&Evidence::Handoffs(Box::new((a, b))));
    let none: [u32; 0] = [];
    // The two name the same next roster.
    assert_eq!(two(close(&x, &[0, 1, 2]), close(&y, &[0, 2, 3])), [0, 2]);
    assert_eq!(two(close(&x, &[0, 1, 2]), close(&x, &[0, 2, 3])), none);
    let item = y.receipt(2, 0, w.cert(&y, 2, &[0, 2, 3])).unwrap();
    assert_eq!(two(close(&x, &[0, 1, 2]), item), none);
    // At two heights: the same members closed epoch 0 at height 2, and in
    // a world where it ends later, at height 3.
    let mut late = World::new(8, &[(1, A), (4, B)]);
    late.members = Members::new(8, 2);
    let v = late.chain(&["a", "b", "k"]);
    let e = v.receipt(3, 1, late.cert(&v, 3, &[1, 2, 3])).unwrap();
    assert_eq!(two(close(&x, &[0, 1, 2]), e.clone()), [1, 2]);
    assert_eq!(two(e.clone(), close(&x, &[0, 1, 2])), [1, 2]);
    // A hand-off below the last block closes nothing.
    let after = x.receipt(2, 1, w.cert(&x, 3, &[0, 1, 2])).unwrap();
    assert!(after.closes().is_none());
    let mut after = after;
    after.cert.epoch = 0;
    assert!(after.opens() && after.closes().is_none());
    // Its epoch must follow the certificate's.
    let mut old = close(&y, &[0, 2, 3]);
    old.cert.epoch = 3;
    assert!(old.opens() && old.closes().is_none());
    let mut odd = close(&y, &[0, 2, 3]);
    if let Claim::Handoff(h) = &mut odd.claim {
        h.epoch = 2;
    }
    assert!(odd.closes().is_none());
}

#[test]
fn rosters_change_on_a_live_chain() {
    let w = World::new(8, &[(1, A), (4, B), (7, C)]);
    let mut sim = Sim::new(w.cfg.clone(), Members::new(8, 2), |_| Idle).unwrap();
    sim.start();
    let done = |s: &Sim<Idle>| s.honest().all(|(_, n)| n.height() > 9);
    sim.run(&mut Rng(6), 4, 50_000, done).unwrap();
    assert!(sim.agreement());
    let chain = sim.nodes[0].as_ref().unwrap().chain();
    let mut f = Follower::new(w.cfg.instance, Threshold::Quorum, entry(&w, 0));
    for (last, size) in [(3, 4), (6, 7)] {
        // The outgoing roster's votes go on record under the next one.
        assert_eq!(chain.ratifies(last).count(), size);
        assert_eq!(chain.ratify(last, 0).unwrap().epoch, last / 3 - 1);
        let closing = chain.digest(last).unwrap();
        assert_eq!(chain.ratify(last + 1, 0).unwrap().closing, closing);
        let cert = chain.certificate(last).unwrap();
        let index = chain.at(last).unwrap().block.items().len() as u32;
        let r = chain.receipt(last, index, cert).unwrap();
        f.advance(&r, w.cfg.roster(last + 1).unwrap().clone())
            .unwrap();
    }
    assert_eq!(chain.ratifies(8).count(), 4);
    // A corrupt proposer that leaves the hand-off out gets no votes.
    let mut sim = Sim::new(w.cfg.clone(), Members::new(8, 2), |_| Idle).unwrap();
    sim.corrupt(3);
    sim.start();
    let at3 = |s: &Sim<Idle>| s.honest().all(|(_, n)| n.height() == 3);
    sim.run(&mut Rng(6), 4, 50_000, at3).unwrap();
    let node = sim.nodes[0].as_ref().unwrap();
    let header = Header {
        instance: w.cfg.instance,
        epoch: 0,
        height: 3,
        parent: node.chain().head(),
        maker: 3,
        round: 0,
    };
    let b = Block::new(header, vec![], Record::default(), None).unwrap();
    let p = Proposal {
        round: 0,
        block: Arc::new(b),
        valid_round: None,
        seat: 3,
        polka: vec![],
        sig: vec![],
    };
    let bad = p.block.id();
    let msg = sim.sign_proposal(3, p);
    sim.inject(3, msg);
    let done = |s: &Sim<Idle>| s.honest().all(|(_, n)| n.height() > 5);
    sim.run(&mut Rng(6), 4, 50_000, done).unwrap();
    for (from, m) in &sim.log {
        if let Msg::Vote(v) = m {
            assert!(*from == 3 || v.value != Some(bad));
        }
    }
}

/// Everything honest members sign under attack, restarts and all, in every
/// pair: no evidence of any kind names one.
#[test]
fn no_evidence_names_an_honest_member() {
    let mut pairs = 0;
    for seed in 0..10 {
        let mut rng = Rng(1000 + seed);
        let mut sim = idle(4, |_| {});
        any_order(&mut sim, &mut rng);
        sim.start();
        storm(&mut sim, &mut rng, 900, 1);
        let done = |s: &Sim<Idle>| s.honest().all(|(_, n)| n.height() > 3);
        sim.run(&mut rng, 4, 100_000, done).unwrap();
        let roster = sim.cfg.roster(1).unwrap();
        let convicts = |e: Evidence| e.convicts(&sim.cfg.instance, roster);
        let honest = |m: usize| !sim.corrupt.contains(&m);
        let mut votes = vec![];
        let mut ratifies = vec![];
        for (m, x) in &sim.log {
            match x {
                Msg::Vote(v) if honest(*m) => votes.push(v.clone()),
                Msg::Ratify(r) if honest(*m) => ratifies.push(r.clone()),
                _ => {}
            }
        }
        for (i, a) in votes.iter().enumerate() {
            for b in votes[..i].iter().filter(|b| b.seat == a.seat) {
                pairs += 1;
                assert!(
                    convicts(Evidence::DoubleVote(Box::new((a.clone(), b.clone())))).is_empty()
                );
            }
        }
        let chain = sim.honest().next().unwrap().1.chain();
        for (i, a) in ratifies.iter().enumerate() {
            for b in ratifies[..i].iter().filter(|b| b.seat == a.seat) {
                pairs += 1;
                assert!(
                    convicts(Evidence::DoubleRatify(Box::new((a.clone(), b.clone())))).is_empty()
                );
                let (short, long) = if a.height < b.height { (a, b) } else { (b, a) };
                let at = split(chain, short.height, chain, long.height);
                let cert = |r: &Ratify| Certificate::collect([r]).unwrap();
                assert!(convicts(fork(cert(short), cert(long), at)).is_empty());
            }
        }
    }
    assert!(pairs > 1000, "{pairs}");
}

/// Rule (b) of release: a share rides on the precommit, bound to height,
/// round and block. Counted over the six rounds.
#[derive(Clone)]
struct Layer;
impl App for Layer {
    fn precommit(&mut self, _: &Chain, round: u32, block: Option<&Block>) -> Extension {
        let data = block.map(|b| [&round.to_le_bytes()[..], &b.id()].concat());
        Extension {
            root: Some([1; 32]),
            data: data.unwrap_or_default(),
        }
    }
}

#[test]
fn shares_on_locked_votes_in_the_six_rounds() {
    for text in [
        include_str!("../fixtures/six_rounds_n7.txt"),
        include_str!("../fixtures/six_rounds_n4.txt"),
        include_str!("../fixtures/six_rounds_comet_n7.txt"),
    ] {
        let p = pqtr_bft::script::play(text, |_| Layer).unwrap();
        let sim = p.sim.unwrap();
        let (u, w) = (p.names["u"].id(), p.names["w"].id());
        let f = sim.corrupt.len();
        let n = sim.nodes.len();
        let mut shares = BTreeMap::<Vec<u8>, BTreeSet<usize>>::new();
        for (m, x) in &sim.log {
            match x {
                Msg::Vote(v) if v.kind == Kind::Precommit && !sim.corrupt.contains(m) => {
                    // A nil vote carries the root and no share.
                    assert!(v.ext.root.is_some());
                    assert_eq!(v.ext.data.is_empty(), v.value.is_none());
                    if v.value.is_some() {
                        shares.entry(v.ext.data.clone()).or_default().insert(*m);
                    }
                }
                _ => {}
            }
        }
        // With the round in the binding, at most f honest shares of u for
        // any round: f more from the corrupt do not make 2f + 1. Without
        // it, everybody's.
        let of = |id: &[u8; 32]| {
            let all = shares.iter().filter(|(k, _)| k[4..] == *id);
            all.map(|(_, who)| who).collect::<Vec<_>>()
        };
        assert!(of(&u).iter().all(|who| who.len() <= f));
        let union: BTreeSet<_> = of(&u).into_iter().flatten().collect();
        assert_eq!(union.len(), n - f);
        assert!(of(&w).iter().any(|who| who.len() + f > 2 * f));
    }
}

/// An application that needs its time: consensus goes on, and what it
/// provides for a height goes on record if it comes within the window.
struct Slow;
impl App for Slow {
    fn ratify(&mut self, _: &Chain) -> Option<Extension> {
        None
    }
}

#[test]
fn a_late_extension() {
    let (cfg, members) = config(4, |c| c.late = 2);
    let mut sim = Sim::new(cfg, members, |_| Slow).unwrap();
    sim.start();
    let until = |sim: &mut Sim<Slow>, h| {
        let done = |s: &Sim<Slow>| s.honest().all(|(_, n)| n.height() == h);
        sim.run(&mut Rng(1), 3, 50_000, done).unwrap();
    };
    let ext = || Extension {
        root: Some([3; 32]),
        data: vec![],
    };
    assert!(!sim.provide(0, 1, ext()));
    until(&mut sim, 2);
    (0..3).for_each(|m| assert!(sim.provide(m, 1, ext())));
    // Not twice, and not for another content.
    assert!(!sim.provide(0, 1, Extension::default()));
    until(&mut sim, 4);
    // Member 3 is a height late, member 0 skips to height 3: then a RATIFY
    // of height 2 would not extend what it signed.
    assert!(sim.provide(3, 1, ext()));
    assert!(sim.provide(0, 3, ext()));
    assert!(!sim.provide(0, 2, ext()));
    assert!(sim.provide(3, 2, ext()));
    until(&mut sim, 6);
    let chain = sim.nodes[1].as_ref().unwrap().chain();
    let seats = |h| chain.ratifies(h).map(|r| r.seat).collect::<Vec<_>>();
    // Height 1 left the window when block 4 was begun.
    assert_eq!(
        (seats(1), seats(2), seats(3)),
        (vec![0, 1, 2], vec![3], vec![0])
    );
}

/// A vote that does not belong neither counts nor spoils the quorum beside
/// it, as in the model's Decide.
#[test]
fn a_stray_vote_does_not_void_a_quorum() {
    let w = World::new(4, &[(1, &[0, 1, 2, 3])]);
    let block = w.chain(&["a"]).at(1).unwrap().block.clone();
    let roster = w.cfg.roster(1).unwrap();
    let vote = |kind, round, value, seat: u32| {
        let v = Vote::new(
            kind,
            w.cfg.instance,
            0,
            1,
            round,
            value,
            seat,
            Extension::default(),
        );
        v.signed_by(&w.members.secret[seat as usize])
    };
    let good = |seat| vote(Kind::Precommit, 5, Some(block.id()), seat);
    let mut forged = good(3);
    forged.sig = good(2).sig;
    let mut other = Vote::new(
        Kind::Precommit,
        [0; 32],
        0,
        1,
        5,
        Some(block.id()),
        3,
        Extension::default(),
    );
    other = other.signed_by(&w.members.secret[3]);
    let strays = [
        vote(Kind::Precommit, 6, Some(block.id()), 3),
        vote(Kind::Precommit, 5, None, 3),
        vote(Kind::Prevote, 5, Some(block.id()), 3),
        good(1),
        forged,
        other,
    ];
    let commit = |votes| Commit { round: 5, votes };
    for stray in &strays {
        // Two and a stray are no quorum; three and a stray, in any place, are.
        assert!(!commit(vec![good(1), good(2), stray.clone()]).decides(&block, roster));
        for at in 0..4 {
            let mut votes = vec![good(2), good(0), good(1)];
            votes.insert(at.min(3), stray.clone());
            let clean = commit(votes).settle(&block, roster).unwrap();
            assert_eq!(clean, commit(vec![good(0), good(1), good(2)]));
        }
    }
    let mut long = vec![good(0), good(1), good(2)];
    long.resize(17, strays[0].clone());
    assert!(!commit(long.clone()).decides(&block, roster));
    long.pop();
    assert!(commit(long).decides(&block, roster));
}
