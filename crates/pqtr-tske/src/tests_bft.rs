//! Consensus rounds with release: what an adversary that schedules messages
//! and controls f validators can and cannot collect.
use crate::bft::*;
use crate::field::Xof;
use crate::kem::*;
use crate::params::*;
use crate::pool::{Directory, PoolPublic};
use crate::release::*;
use crate::roundkey::{RoundBook, RoundKeys, RoundSeeds, RoundSetup};
use crate::sim::*;
use crate::tests::*;
use crate::validator::ShareBook;
use pqtr_core::{Hash, Slot, keccak};
use std::collections::BTreeMap;
use std::sync::Arc;

pub(crate) struct Stage {
    pub world: World,
    pub pool: Arc<PoolPublic>,
    pub net: Net,
    /// The corrupt seats' key shares.
    pub loot: BTreeMap<Seat, ShareBook>,
    pub genesis: Hash,
    /// With round keys: the public commitments, and the corrupt seats' seeds
    /// and pads.
    pub round_keys: Option<Arc<RoundKeys>>,
    pub round_loot: BTreeMap<Seat, RoundBook>,
}

pub(crate) const ANY: u32 = OUTCOME_ANY;

/// Generate a pool for rounds 1 and 2 with outcomes 0, 1 and "any", then
/// stand up consensus nodes for the honest seats.
pub(crate) fn stage(tag: &str, corrupt: &[Seat]) -> Stage {
    stage_with(tag, corrupt, None)
}

/// As [stage]. With a round setup every seat also commits to round seeds and
/// grants every other seat its pads, and the honest nodes' precommits carry
/// layers.
pub(crate) fn stage_with(tag: &str, corrupt: &[Seat], rounds: Option<RoundSetup>) -> Stage {
    let world = World::new(tag, 7, None, slots(1..3, &[0, 1, ANY]));
    let (round_keys, mut round_books) = match rounds {
        Some(setup) => {
            let setup = Arc::new(setup);
            let seeds: Vec<RoundSeeds> = (0..7)
                .map(|seat: Seat| {
                    let master =
                        keccak(&[b"test-round-master", tag.as_bytes(), &seat.to_le_bytes()]);
                    RoundSeeds::generate(setup.clone(), seat, &master)
                })
                .collect();
            let keys = Arc::new(RoundKeys {
                setup,
                roots: seeds.iter().map(|s| (s.seat, s.root())).collect(),
            });
            let grants: Vec<Vec<_>> = seeds
                .iter()
                .map(|holder| (0..7).map(|dealer| holder.grant(dealer)).collect())
                .collect();
            let mut books: BTreeMap<Seat, RoundBook> = seeds
                .into_iter()
                .map(|s| (s.seat, RoundBook::new(keys.clone(), s)))
                .collect();
            for (holder, per_dealer) in grants.into_iter().enumerate() {
                for (dealer, grant) in per_dealer.into_iter().enumerate() {
                    let book = books.get_mut(&(dealer as Seat)).unwrap();
                    book.receive(holder as Seat, grant);
                }
            }
            (Some(keys), books)
        }
        None => (None, BTreeMap::new()),
    };
    let out = run_dkg(
        &world.setup,
        world.honest_except(tag, &[]),
        &mut Silent,
        beacons(tag),
    )
    .unwrap();
    let chain = Arc::new(Chain {
        chain_id: 9,
        roster: world.setup.roster.clone(),
    });
    let genesis = keccak(&[b"genesis", tag.as_bytes()]);
    let mut loot = BTreeMap::new();
    let mut nodes = vec![];
    for book in out.books {
        let seat = book.seat;
        if corrupt.contains(&seat) {
            loot.insert(seat, book);
            nodes.push(None);
        } else {
            let mut node = Node::new(
                seat,
                world.keys[seat as usize].clone(),
                chain.clone(),
                genesis,
                1,
            );
            node.add_pool(out.pool.clone(), book).unwrap();
            node.round_book = round_books.remove(&seat);
            nodes.push(Some(node));
        }
    }
    Stage {
        world,
        pool: out.pool,
        net: Net::new(chain, nodes),
        loot,
        genesis,
        round_keys,
        round_loot: round_books,
    }
}

impl Stage {
    pub(crate) fn slot(&self, round: u64, outcome: u32) -> usize {
        self.pool
            .slot_index(&Slot {
                chain_id: 9,
                epoch: 1,
                round,
                outcome,
            })
            .unwrap()
    }

    pub(crate) fn vote(
        &mut self,
        seat: Seat,
        kind: VoteKind,
        height: u64,
        round: u32,
        block: Option<Hash>,
    ) -> usize {
        let v = Vote::sign(
            9,
            &self.world.keys[seat as usize],
            seat,
            kind,
            height,
            round,
            block,
        );
        self.net.inject(seat, Msg::Vote(v))
    }

    pub(crate) fn propose(
        &mut self,
        seat: Seat,
        round: u32,
        block: Block,
        valid_round: i64,
    ) -> usize {
        let p = Proposal::sign(
            &self.world.keys[seat as usize],
            seat,
            round,
            block,
            valid_round,
        );
        self.net.inject(seat, Msg::Proposal(p))
    }

    /// Everything the adversary can put together for a slot: its own shares
    /// and every release in the log.
    pub(crate) fn adversary_opens(
        &mut self,
        slot: usize,
    ) -> Result<crate::ring::PolyVec, CombineError> {
        let mut have = self.net.releases(&self.pool, slot);
        for (seat, book) in &mut self.loot {
            have.extend(book.release(&self.world.keys[*seat as usize], slot, [0; 32], [0; 32]));
        }
        combine(&self.pool, slot, &have)
    }

    pub(crate) fn assert_evidence_names_only(&self, corrupt: &[Seat]) {
        let pools = [self.pool.clone()];
        for node in self.net.honest() {
            for ev in &node.evidence {
                let seat = ev
                    .verify(&self.net.chain, &pools)
                    .expect("stored evidence verifies");
                assert!(
                    corrupt.contains(&seat),
                    "evidence against honest seat {seat}: {ev:?}"
                );
            }
        }
    }
}

pub(crate) fn votes(kind: VoteKind, round: u32, from: &[Seat]) -> impl Fn(Seat, &Msg) -> bool + '_ {
    move |sender, m| {
        matches!(m, Msg::Vote(v) if v.kind == kind && v.round == round && v.height == 1)
            && from.contains(&sender)
    }
}

pub(crate) fn proposal(round: u32) -> impl Fn(Seat, &Msg) -> bool {
    move |_, m| matches!(m, Msg::Proposal(p) if p.round == round && p.block.height == 1)
}

pub(crate) fn block_of(net: &Net, round: u32) -> Block {
    net.log
        .iter()
        .find_map(|(_, m)| match m {
            Msg::Proposal(p) if p.round == round && p.block.height == 1 => Some(p.block.clone()),
            _ => None,
        })
        .unwrap()
}

/// The four-round execution in which 2f honest validators precommit a block
/// that then loses the height. f corrupt validators and message delay are
/// enough; nobody signs twice in a round.
///
/// Groups: A = {0, 1}, B = {2, 5}, c = {6} honest; Z = {3, 4} corrupt.
/// v realises outcome 0, v' realises outcome 1.
#[test]
fn a_precommitted_block_that_loses_stays_sealed() {
    use VoteKind::*;
    let (a, b, z) = ([0u16, 1], [2u16, 5], [3u16, 4]);
    let honest = [0u16, 1, 2, 5, 6];
    let bc = [2u16, 5, 6];
    let mut st = stage("relock", &z);
    st.net.nodes[1].as_mut().unwrap().outcome = 0;
    st.net.nodes[2].as_mut().unwrap().outcome = 1;
    st.net.start();
    let precommit_and_advance = |st: &mut Stage, round: u32| {
        st.net
            .deliver_where(&honest, votes(Precommit, round, &honest));
        honest
            .iter()
            .for_each(|&s| st.net.timeout(s, Timeout::Precommit));
    };

    // Round 0. Seat 1 proposes v. A, c and Z prevote it; only A sees all five.
    let v = block_of(&st.net, 0);
    st.net.deliver_where(&[0, 1, 6], proposal(0));
    b.iter().for_each(|&s| st.net.timeout(s, Timeout::Propose));
    z.iter().for_each(|&s| {
        st.vote(s, Prevote, 1, 0, Some(v.hash()));
    });
    st.net
        .deliver_where(&a, votes(Prevote, 0, &[0, 1, 6, 3, 4]));
    st.net
        .deliver_where(&bc, votes(Prevote, 0, &[2, 5, 6, 3, 4]));
    bc.iter().for_each(|&s| st.net.timeout(s, Timeout::Prevote));
    precommit_and_advance(&mut st, 0);

    // Round 1. Seat 2 proposes v'. B, c and Z prevote it; only A sees the five
    // and moves its lock to v'.
    let v2 = block_of(&st.net, 1);
    assert_eq!((v.outcome, v2.outcome), (0, 1));
    st.net.deliver_where(&honest, proposal(1));
    z.iter().for_each(|&s| {
        st.vote(s, Prevote, 1, 1, Some(v2.hash()));
    });
    st.net
        .deliver_where(&a, votes(Prevote, 1, &[2, 5, 6, 3, 4]));
    st.net.deliver_where(&bc, votes(Prevote, 1, &honest));
    bc.iter().for_each(|&s| st.net.timeout(s, Timeout::Prevote));
    precommit_and_advance(&mut st, 1);

    // Round 2. Z re-proposes v, justified by round 0. B, c and Z prevote it;
    // only B sees the five and precommits v.
    st.propose(3, 2, v.clone(), 0);
    st.net
        .deliver_where(&bc, votes(Prevote, 0, &[0, 1, 6, 3, 4]));
    st.net.deliver_where(&honest, proposal(2));
    z.iter().for_each(|&s| {
        st.vote(s, Prevote, 1, 2, Some(v.hash()));
    });
    st.net
        .deliver_where(&b, votes(Prevote, 2, &[2, 5, 6, 3, 4]));
    st.net.deliver_where(&[0, 1, 6], votes(Prevote, 2, &honest));
    [0, 1, 6]
        .iter()
        .for_each(|&s| st.net.timeout(s, Timeout::Prevote));
    precommit_and_advance(&mut st, 2);

    // Round 3. Z re-proposes v', justified by round 1. A, c and Z prevote and
    // precommit it: v' is decided.
    st.propose(4, 3, v2.clone(), 1);
    st.net
        .deliver_where(&honest, votes(Prevote, 1, &[2, 5, 6, 3, 4]));
    st.net.deliver_where(&honest, proposal(3));
    z.iter().for_each(|&s| {
        st.vote(s, Prevote, 1, 3, Some(v2.hash()));
    });
    st.net
        .deliver_where(&[0, 1, 6], votes(Prevote, 3, &[0, 1, 6, 3, 4]));
    z.iter().for_each(|&s| {
        st.vote(s, Precommit, 1, 3, Some(v2.hash()));
    });
    st.net.flood();

    // The premise: 2f honest validators precommitted v, and v' was decided.
    let for_v: std::collections::BTreeSet<Seat> = st
        .net
        .log
        .iter()
        .filter_map(|(s, m)| match m {
            Msg::Vote(x)
                if x.kind == Precommit && x.block == Some(v.hash()) && honest.contains(s) =>
            {
                Some(*s)
            }
            _ => None,
        })
        .collect();
    assert_eq!(for_v.into_iter().collect::<Vec<_>>(), vec![0, 1, 2, 5]);
    for node in st.net.honest() {
        assert_eq!(node.decided[&1].0, v2, "seat {} decided v'", node.seat);
    }

    // No honest share of the losing slot ever left its holder, and none is left.
    let (lost, won, any) = (st.slot(1, 0), st.slot(1, 1), st.slot(1, ANY));
    assert!(
        st.net.releases(&st.pool, lost).is_empty(),
        "honest shares of the losing slot were sent"
    );
    let losing = Slot {
        chain_id: 9,
        epoch: 1,
        round: 1,
        outcome: 0,
    };
    assert!(st.net.honest().all(|n| !n.holds_share(&losing)));
    assert_eq!(
        st.adversary_opens(lost),
        Err(CombineError::TooFew { valid: 2, need: 5 })
    );
    // The decided outcome and the round's outcome-independent slot open.
    let pk = st.pool.public_key(won);
    let ct = encrypt_with(&pk, b"bid", b"", &[1; 32]);
    let key = combine(&st.pool, won, &st.net.releases(&st.pool, won)).unwrap();
    assert_eq!(decrypt(&pk, &key, &ct, b"").unwrap(), b"bid");
    assert!(combine(&st.pool, any, &st.net.releases(&st.pool, any)).is_ok());
    // Round 2's slots are untouched.
    assert!(st.net.releases(&st.pool, st.slot(2, 0)).is_empty());
    st.assert_evidence_names_only(&z);
}

/// What is and is not evidence: a release for an outcome that lost, a release
/// that names another block, a release that was on chain before its height
/// was decided, a wrong share, and a double vote all identify their signer.
/// No honest release is evidence under any of the rules.
#[test]
fn losing_and_early_releases_are_evidence_and_honest_releases_are_not() {
    let z = [2u16, 3];
    let mut st = stage("evidence", &z);
    st.net.start();
    // Height 1 decides in round 0 with outcome 0 (seat 1 proposes).
    st.net.flood();
    let (b1, c1) = st.net.honest().next().unwrap().decided[&1].clone();
    assert_eq!(b1.outcome, 0);
    let (lost, won) = (st.slot(1, 1), st.slot(1, 0));
    let key3 = st.world.keys[3].clone();
    let key2 = st.world.keys[2].clone();

    // Seat 3 sells its share of the losing slot, naming the decided block.
    let sold = st
        .loot
        .get_mut(&3)
        .unwrap()
        .release(&key3, lost, b1.hash(), c1.digest())
        .unwrap();
    // Seat 3 releases the winning slot but names a block that was not decided.
    let other_block = st
        .loot
        .get_mut(&3)
        .unwrap()
        .release(&key3, won, keccak(&[b"fork"]), c1.digest())
        .unwrap();
    // Seat 2 signs a share that is not its committed one.
    let mut wrong = st
        .loot
        .get_mut(&2)
        .unwrap()
        .release(&key2, won, b1.hash(), c1.digest())
        .unwrap();
    wrong.rel.share[0] ^= 1;
    wrong.sig = key2.sign(&wrong.rel.digest());
    // Seat 3 releases a slot of height 2 before height 2 exists, and seat 2,
    // proposer of height 2, carries it in its block.
    let early_slot = st.slot(2, 1);
    let early = st
        .loot
        .get_mut(&3)
        .unwrap()
        .release(&key3, early_slot, keccak(&[b"none"]), [0; 32])
        .unwrap();
    for r in [&sold, &other_block, &wrong, &early] {
        st.net.inject(r.rel.seat, Msg::Release(r.clone()));
    }
    // Seat 3 prevotes two blocks in one round of height 2.
    st.vote(3, VoteKind::Prevote, 2, 0, Some(keccak(&[b"x"])));
    st.vote(3, VoteKind::Prevote, 2, 0, Some(keccak(&[b"y"])));
    let b2 = Block {
        chain_id: 9,
        height: 2,
        parent: b1.hash(),
        outcome: 1,
        carried: vec![early.rel.digest()],
        nonce: 7,
    };
    st.propose(2, 0, b2.clone(), -1);
    for s in z {
        st.vote(s, VoteKind::Precommit, 2, 0, Some(b2.hash()));
    }
    st.net.flood();
    let node = st.net.honest().next().unwrap();
    assert_eq!(node.decided[&2].0, b2);

    let pools = [st.pool.clone()];
    let named = |want: fn(&Evidence) -> bool| -> Vec<Seat> {
        let mut seats: Vec<Seat> = node
            .evidence
            .iter()
            .filter(|e| want(e))
            .filter_map(|e| e.verify(&st.net.chain, &pools))
            .collect();
        seats.sort();
        seats.dedup();
        seats
    };
    assert_eq!(
        named(|e| matches!(e, Evidence::LosingRelease { .. })),
        vec![3]
    );
    assert_eq!(
        named(|e| matches!(e, Evidence::EarlyRelease { .. })),
        vec![3]
    );
    assert_eq!(named(|e| matches!(e, Evidence::BadRelease(_))), vec![2]);
    assert_eq!(named(|e| matches!(e, Evidence::DoubleVote(..))), vec![3]);
    let losing: Vec<&Evidence> = node
        .evidence
        .iter()
        .filter(|e| matches!(e, Evidence::LosingRelease { .. }))
        .collect();
    assert_eq!(
        losing.len(),
        3,
        "the sold share, the one naming a fork, and the early one, which names no decided block"
    );
    st.assert_evidence_names_only(&z);

    // Every honest release, tried against every decided block under both
    // release rules, accuses nobody.
    let mut honest_releases = 0;
    for (sender, m) in &st.net.log {
        let Msg::Release(r) = m else { continue };
        if z.contains(sender) {
            continue;
        }
        honest_releases += 1;
        for (block, cert) in node.decided.values() {
            let (release, block, cert) = (r.clone(), block.clone(), cert.clone());
            let lose = Evidence::LosingRelease {
                release: release.clone(),
                block: block.clone(),
                cert: cert.clone(),
            };
            let early = Evidence::EarlyRelease {
                release,
                block,
                cert,
            };
            assert_eq!(lose.verify(&st.net.chain, &pools), None);
            assert_eq!(early.verify(&st.net.chain, &pools), None);
        }
    }
    // Five honest seats, two slots per decided height (the outcome and "any").
    assert_eq!(honest_releases, 5 * 2 * 2);

    // A released key gives the next generation its beacons, and the
    // directory serves both pools.
    let any = st.slot(2, ANY);
    let key = combine(&st.pool, any, &st.net.releases(&st.pool, any)).unwrap();
    let seed = beacon(&st.pool, any, &key);
    let world2 = World {
        setup: Arc::new(
            Setup::new(
                9,
                1,
                1,
                st.world.setup.roster.clone(),
                (0..7).collect(),
                slots(3..4, &[0, 1]),
            )
            .unwrap(),
        ),
        keys: st.world.keys.clone(),
    };
    let out2 = run_dkg(
        &world2.setup,
        world2.honest_except("next", &[]),
        &mut Silent,
        (seed, keccak(&[&seed]), keccak(&[b"second", &seed])),
    )
    .unwrap();
    let mut dir = Directory::default();
    assert!(dir.add(st.pool.clone()) && dir.add(out2.pool.clone()) && !dir.add(out2.pool.clone()));
    assert!(
        dir.public_key(&Slot {
            chain_id: 9,
            epoch: 1,
            round: 3,
            outcome: 1
        })
        .is_some()
    );
    assert!(
        dir.public_key(&Slot {
            chain_id: 9,
            epoch: 1,
            round: 4,
            outcome: 1
        })
        .is_none()
    );
    let _ = st.genesis;
}

/// Random schedules: the driver delivers, delays and fires timeouts at
/// random while two corrupt seats propose, vote for anything and equivocate.
/// Then the network becomes synchronous. In every run the honest nodes agree,
/// the slots of the decided outcomes open, and for a slot whose outcome lost
/// the adversary holds only its own two shares.
#[test]
fn random_byzantine_schedules_never_open_a_losing_slot() {
    random_schedules(None);
}

/// Without round keys: release after decision only. With round keys on the
/// first `rounds` rounds of each height: honest precommits of those rounds
/// carry layers, and so does every other corrupt precommit for a known block.
pub(crate) fn random_schedules(rounds: Option<u32>) {
    // Decided slots opened without any release, with releases, and runs.
    let mut paths = (0, 0, 0);
    for seed in 0..12u32 {
        let tag = format!("sched-{seed}");
        let mut x = Xof::new(&[b"test-bft", tag.as_bytes()]);
        let first = x.below(7) as Seat;
        let z = [first, (first + 1 + x.below(6) as Seat) % 7];
        let honest: Vec<Seat> = (0..7).filter(|s| !z.contains(s)).collect();
        let setup = rounds.map(|r| RoundSetup::new(9, 1, 7, 1, 2, r).unwrap());
        let mut st = stage_with(&tag, &z, setup);
        paths.2 += 1;
        for (i, &s) in honest.iter().enumerate() {
            st.net.nodes[s as usize].as_mut().unwrap().outcome = (i % 2) as u32;
        }
        st.net.start();
        for height in 1..=2u64 {
            let mut blocks: Vec<Block> = vec![];
            for _ in 0..400 {
                for (_, m) in &st.net.log {
                    if let Msg::Proposal(p) = m {
                        if p.block.height == height && !blocks.contains(&p.block) {
                            blocks.push(p.block.clone());
                        }
                    }
                }
                let to = honest[x.below(honest.len() as u64) as usize];
                let node = st.net.nodes[to as usize].as_ref().unwrap();
                let (h, round) = (node.height, node.round);
                match x.below(10) {
                    0..=4 => {
                        let idx = x.below(st.net.log.len() as u64) as usize;
                        st.net.deliver(idx, to);
                    }
                    5 => st.net.timeout(
                        to,
                        [Timeout::Propose, Timeout::Prevote, Timeout::Precommit]
                            [x.below(3) as usize],
                    ),
                    6 | 7 if h == height => {
                        let seat = z[x.below(2) as usize];
                        let kind = if x.below(2) == 0 {
                            VoteKind::Prevote
                        } else {
                            VoteKind::Precommit
                        };
                        let known = match x.below(4) {
                            0 => None,
                            _ if !blocks.is_empty() => {
                                Some(blocks[x.below(blocks.len() as u64) as usize].clone())
                            }
                            _ => None,
                        };
                        let block = match &known {
                            Some(b) => Some(b.hash()),
                            None if x.below(4) == 0 => None,
                            None => Some(x.bytes()),
                        };
                        let r = round + x.below(2) as u32;
                        match known {
                            Some(b)
                                if rounds.is_some()
                                    && kind == VoteKind::Precommit
                                    && x.below(2) == 0 =>
                            {
                                st.precommit_with_layer(seat, r, &b);
                            }
                            _ => {
                                st.vote(seat, kind, height, r, block);
                            }
                        }
                    }
                    8 if h == height => {
                        let r = round + x.below(2) as u32;
                        let seat = st.net.chain.proposer(height, r);
                        if z.contains(&seat) {
                            let parent = node
                                .decided
                                .get(&(height - 1))
                                .map_or(st.genesis, |(b, _)| b.hash());
                            let fresh = Block {
                                chain_id: 9,
                                height,
                                parent,
                                outcome: x.below(2) as u32,
                                carried: vec![],
                                nonce: x.below(1 << 40),
                            };
                            let (block, vr) = match (blocks.is_empty(), x.below(2)) {
                                (false, 0) => (
                                    blocks[x.below(blocks.len() as u64) as usize].clone(),
                                    r as i64 - 1,
                                ),
                                _ => (fresh, -1),
                            };
                            st.propose(seat, r, block, vr);
                        }
                    }
                    _ => {}
                }
            }
            // Synchrony: everything is delivered and timeouts fire in order.
            for _ in 0..60 {
                st.net.flood();
                if st.net.honest().all(|n| n.height > height) {
                    break;
                }
                for t in [Timeout::Propose, Timeout::Prevote, Timeout::Precommit] {
                    honest.iter().for_each(|&s| st.net.timeout(s, t));
                    st.net.flood();
                }
            }
            let stuck: Vec<String> = st
                .net
                .honest()
                .filter(|n| n.height <= height)
                .map(Node::status)
                .collect();
            assert!(
                stuck.is_empty(),
                "seed {seed}: no decision at height {height} under synchrony:\n{}",
                stuck.join("\n")
            );
            let decided: Vec<Block> = st
                .net
                .honest()
                .map(|n| n.decided[&height].0.clone())
                .collect();
            assert!(
                decided.windows(2).all(|w| w[0] == w[1]),
                "seed {seed}: honest nodes disagree at height {height}"
            );
            let outcome = decided[0].outcome;
            for o in [0, 1, ANY] {
                let slot = st.slot(height, o);
                if o == outcome || o == ANY {
                    let released = st.net.releases(&st.pool, slot);
                    let opened = match rounds {
                        None => combine(&st.pool, slot, &released),
                        Some(_) => st.public_opens(slot),
                    };
                    assert!(opened.is_ok(), "seed {seed}");
                    if released.is_empty() {
                        paths.0 += 1;
                    } else {
                        paths.1 += 1;
                    }
                } else {
                    let stolen = match rounds {
                        None => st.adversary_opens(slot),
                        Some(_) => st.adversary_opens_layers(slot),
                    };
                    assert_eq!(
                        stolen,
                        Err(CombineError::TooFew { valid: 2, need: 5 }),
                        "seed {seed}"
                    );
                }
            }
        }
        st.assert_evidence_names_only(&z);
    }
    // Without round keys every decided slot needs releases. With them some
    // decisions carry their own key and some fall back.
    println!(
        "opened from votes alone: {}, with releases: {}, runs: {}",
        paths.0, paths.1, paths.2
    );
    assert!(
        paths.1 > 0 && (paths.0 > 0) == rounds.is_some(),
        "{paths:?}"
    );
}

/// A block with precommits from the corrupt seats only is not a decision:
/// nobody decides it and nothing is released for it.
#[test]
fn a_certificate_below_quorum_releases_nothing() {
    let z = [3u16, 4];
    let mut st = stage("forged-cert", &z);
    st.net.start();
    let block = Block {
        chain_id: 9,
        height: 1,
        parent: st.genesis,
        outcome: 1,
        carried: vec![],
        nonce: 1,
    };
    let votes: Vec<Vote> = z
        .iter()
        .map(|&s| {
            Vote::sign(
                9,
                &st.world.keys[s as usize],
                s,
                VoteKind::Precommit,
                1,
                0,
                Some(block.hash()),
            )
        })
        .collect();
    let cert = Cert {
        height: 1,
        round: 0,
        block: block.hash(),
        votes,
    };
    assert!(!cert.verify(&st.net.chain));
    let idx = st.net.inject(3, Msg::Decided { block, cert });
    for seat in [0, 1, 2, 5, 6] {
        st.net.deliver(idx, seat);
    }
    assert!(st.net.honest().all(|n| n.decided.is_empty()));
    assert!(
        st.net
            .log
            .iter()
            .all(|(_, m)| !matches!(m, Msg::Release(_)))
    );
}
