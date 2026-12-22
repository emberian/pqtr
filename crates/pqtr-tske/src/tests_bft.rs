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
    // The block of height 2 also carries an honest release of height 1,
    // where an honest proposer would put it.
    let on_time = st
        .net
        .releases(&st.pool, won)
        .into_iter()
        .find(|r| !z.contains(&r.rel.seat))
        .unwrap();
    // Seat 3 prevotes two blocks in one round of height 2.
    st.vote(3, VoteKind::Prevote, 2, 0, Some(keccak(&[b"x"])));
    st.vote(3, VoteKind::Prevote, 2, 0, Some(keccak(&[b"y"])));
    let b2 = Block {
        chain_id: 9,
        height: 2,
        parent: b1.hash(),
        outcome: 1,
        carried: vec![early.rel.digest(), on_time.rel.digest()],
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
    // Both releases are in the decided block of height 2. The one of a slot
    // of height 2 was there before its height was decided; the one of a slot
    // of height 1 was carried one height after its own and convicts nobody.
    let carried_by_b2 = |release: &SignedRelease| Evidence::EarlyRelease {
        release: release.clone(),
        block: b2.clone(),
        cert: node.decided[&2].1.clone(),
    };
    assert_eq!(carried_by_b2(&early).verify(&st.net.chain, &pools), Some(3));
    assert_eq!(carried_by_b2(&on_time).verify(&st.net.chain, &pools), None);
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
                    if let Msg::Proposal(p) = m
                        && p.block.height == height
                        && !blocks.contains(&p.block)
                    {
                        blocks.push(p.block.clone());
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

fn node(st: &Stage, seat: Seat) -> &Node {
    st.net.nodes[seat as usize].as_ref().unwrap()
}

fn signed_vote(st: &Stage, seat: Seat, kind: VoteKind, height: u64, round: u32, tag: u32) -> Vote {
    let block = Some(keccak(&[b"some block", &tag.to_le_bytes()]));
    Vote::sign(
        9,
        &st.world.keys[seat as usize],
        seat,
        kind,
        height,
        round,
        block,
    )
}

/// Messages for heights a node has not reached are verified before they are
/// kept, and kept for the next heights only.
#[test]
fn messages_for_later_heights_are_checked_before_they_are_kept() {
    let mut st = stage("later-heights", &[5, 6]);
    st.net.start();
    assert_eq!(node(&st, 0).height, 1);
    let send = |st: &mut Stage, m: Msg| {
        let idx = st.net.inject(5, m);
        st.net.deliver(idx, 0);
    };
    // Twenty votes for the next height under signatures that do not verify.
    for tag in 0..20 {
        let mut v = signed_vote(&st, 5, VoteKind::Prevote, 2, 0, tag);
        v.sig[0] ^= 1;
        send(&mut st, Msg::Vote(v));
    }
    // Signed votes for a height beyond the next ones.
    for tag in 0..20 {
        let far = 1 + HEIGHTS_AHEAD + 1;
        let v = signed_vote(&st, 5, VoteKind::Prevote, far, 0, tag);
        send(&mut st, Msg::Vote(v));
    }
    // A decision of a later height whose certificate is two votes.
    let block = Block {
        chain_id: 9,
        height: 2,
        parent: [7; 32],
        outcome: 0,
        carried: vec![],
        nonce: 0,
    };
    let votes = [5u16, 6]
        .map(|s| {
            let key = &st.world.keys[s as usize];
            Vote::sign(9, key, s, VoteKind::Precommit, 2, 0, Some(block.hash()))
        })
        .to_vec();
    let cert = Cert {
        height: 2,
        round: 0,
        block: block.hash(),
        votes,
    };
    send(&mut st, Msg::Decided { block, cert });
    let held = node(&st, 0).stored();
    assert_eq!((held.ahead, held.decisions), (0, 0), "{held:?}");
    // A signed vote for the next height is kept.
    let v = signed_vote(&st, 5, VoteKind::Prevote, 2, 0, 0);
    send(&mut st, Msg::Vote(v));
    assert_eq!(node(&st, 0).stored().ahead, 1);
}

/// One seat signs as much as it likes: what a node keeps of it is fixed by
/// the constants, and it stands accused once.
#[test]
fn a_seat_cannot_fill_a_node_with_votes() {
    let mut st = stage("many-votes", &[5, 6]);
    st.net.start();
    let before = node(&st, 0).stored();
    let send = |st: &mut Stage, kind: VoteKind, round: u32, tag: u32| {
        let v = signed_vote(st, 5, kind, 1, round, tag);
        let idx = st.net.inject(5, Msg::Vote(v));
        st.net.deliver(idx, 0);
    };
    // 100 values prevoted and 10 precommitted in round 0.
    (0..100).for_each(|tag| send(&mut st, VoteKind::Prevote, 0, tag));
    (0..10).for_each(|tag| send(&mut st, VoteKind::Precommit, 0, tag));
    let round0 = node(&st, 0).stored().votes - before.votes;
    assert_eq!(round0, VOTES_PER_SEAT + VALUES_BY_NAME + VOTES_PER_SEAT);
    // One vote in each of the rounds 1 to 60: all of the window, and the
    // latest few beyond it.
    (1..=60).for_each(|round| send(&mut st, VoteKind::Prevote, round, 0));
    let held = node(&st, 0).stored();
    assert_eq!(
        held.votes - before.votes - round0,
        ROUND_WINDOW as usize + FAR_ROUNDS
    );
    let pairs = |n: &Node| {
        let double = |e: &&Evidence| matches!(e, Evidence::DoubleVote(a, _) if a.seat == 5);
        n.evidence.iter().filter(double).count()
    };
    assert_eq!(pairs(node(&st, 0)), 1);
    st.assert_evidence_names_only(&[5, 6]);
}

/// A seat that prevotes many values in a round cannot show one node a
/// quorum and keep it from another: whatever order its votes arrive in,
/// the node counts it for the value the others voted for.
#[test]
fn an_equivocators_votes_count_wherever_they_arrive() {
    for (flood_first, extra) in [(false, 2), (true, 2), (true, 2 + VALUES_BY_NAME as u32)] {
        let z = [5u16, 6];
        let mut st = stage("equivocator", &z);
        st.net.start();
        let id = block_of(&st.net, 0).hash();
        // Seat 0 has the proposal and the prevotes of seats 0, 1 and 2:
        // three of the five a quorum needs.
        st.net.deliver_where(&[0, 1, 2], proposal(0));
        st.net
            .deliver_where(&[0], votes(VoteKind::Prevote, 0, &[0, 1, 2]));
        for seat in z {
            let noise: Vec<usize> = (0..extra)
                .map(|tag| {
                    let v = signed_vote(&st, seat, VoteKind::Prevote, 1, 0, tag);
                    st.net.inject(seat, Msg::Vote(v))
                })
                .collect();
            let real = st.vote(seat, VoteKind::Prevote, 1, 0, Some(id));
            let order = match flood_first {
                true => [noise, vec![real]].concat(),
                false => [vec![real], noise].concat(),
            };
            order.into_iter().for_each(|idx| st.net.deliver(idx, 0));
        }
        let locked = st.net.log.iter().any(|(from, m)| {
            matches!(m, Msg::Vote(v) if *from == 0 && v.kind == VoteKind::Precommit && v.block == Some(id))
        });
        assert!(
            locked,
            "votes for other values first: {flood_first}, {extra} of them"
        );
    }
}

/// A proposer signs proposals for every round that is its own, and one
/// that carries more than any honest block.
#[test]
fn a_proposer_cannot_fill_a_node_with_proposals() {
    let mut st = stage("many-proposals", &[5, 6]);
    st.net.start();
    let genesis = st.genesis;
    let block = |nonce: u64, carried: usize| Block {
        chain_id: 9,
        height: 1,
        parent: genesis,
        outcome: 0,
        carried: vec![[1; 32]; carried],
        nonce,
    };
    // Seat 5 proposes in rounds 4, 11, 18, ... of height 1.
    let before = node(&st, 0).stored().proposals;
    for k in 0..30u32 {
        let idx = st.propose(5, 4 + 7 * k, block(k as u64, 0), -1);
        st.net.deliver(idx, 0);
    }
    assert_eq!(node(&st, 0).stored().proposals - before, 1 + FAR_ROUNDS);
    // Seat 6, round 5: a block that carries one release too many is not
    // kept, so the round is still free for one that carries the most.
    let most = CARRIED_SLOTS * 7;
    for (carried, kept) in [(most + 1, 0), (most, 1)] {
        let idx = st.propose(6, 5, block(99, carried), -1);
        st.net.deliver(idx, 0);
        assert_eq!(
            node(&st, 0).stored().proposals - before,
            1 + FAR_ROUNDS + kept
        );
    }
}

/// A seat signs many releases of one slot. A node keeps two of them, under
/// different blocks, checks each once, and accuses the seat once per slot
/// and kind.
#[test]
fn releases_are_checked_once_and_kept_per_seat_and_slot() {
    let z = [2u16, 3];
    let mut st = stage("many-releases", &z);
    st.net.start();
    st.net.flood();
    let (b1, c1) = node(&st, 0).decided[&1].clone();
    let key3 = st.world.keys[3].clone();
    let ahead = st.slot(2, 1);
    let first = st
        .loot
        .get_mut(&3)
        .unwrap()
        .release(&key3, ahead, keccak(&[b"guess", &[0]]), [0; 32])
        .unwrap();
    let before = node(&st, 0).stored();
    let send = |st: &mut Stage, r: SignedRelease| {
        let idx = st.net.inject(3, Msg::Release(r));
        st.net.deliver(idx, 0);
    };
    // Five whose share is not the committed one, and one nobody signed:
    // none is kept, and the first is the evidence.
    for i in 0..5u32 {
        let mut r = first.clone();
        r.rel.share[0] = (r.rel.share[0] + 1 + i) % Q;
        r.rel.cert = [i as u8; 32];
        r.sig = key3.sign(&r.rel.digest());
        send(&mut st, r);
    }
    let mut unsigned = first.clone();
    unsigned.rel.block = [9; 32];
    send(&mut st, unsigned);
    // Ten releases of a slot of the next height, each naming another block:
    // two are kept, and the rest are not looked at.
    for i in 0..10u8 {
        let mut r = first.clone();
        r.rel.block = keccak(&[b"guess", &[i]]);
        r.sig = key3.sign(&r.rel.digest());
        send(&mut st, r);
    }
    let held = node(&st, 0).stored();
    assert_eq!(held.releases - before.releases, RELEASES_PER_SEAT);
    let sound = |r: &SignedRelease| verify_release(&st.pool, r).is_ok();
    assert!(node(&st, 0).releases.values().all(sound));
    assert_eq!(held.evidence - before.evidence, 1, "one bad release");

    // Height 2 decides a block of outcome 1, which the slot realises. Both
    // kept releases name another block; the seat is accused of it once.
    let b2 = Block {
        chain_id: 9,
        height: 2,
        parent: b1.hash(),
        outcome: 1,
        carried: vec![],
        nonce: 7,
    };
    let _ = c1;
    st.propose(2, 0, b2.clone(), -1);
    for s in z {
        st.vote(s, VoteKind::Precommit, 2, 0, Some(b2.hash()));
    }
    st.net.flood();
    let n0 = node(&st, 0);
    assert_eq!(n0.decided[&2].0, b2);
    let losing = |e: &&Evidence| matches!(e, Evidence::LosingRelease { release, .. } if release.rel.slot as usize == ahead);
    assert_eq!(n0.evidence.iter().filter(losing).count(), 1);
    st.assert_evidence_names_only(&z);
    // At height 3 the releases of height 1 are gone, and those of height 2
    // are one per honest seat and slot beside the two of seat 3.
    assert_eq!(n0.height, 3);
    let rounds: Vec<u64> = n0
        .releases
        .values()
        .map(|r| st.pool.setup.slots[r.rel.slot as usize].round)
        .collect();
    assert!(rounds.iter().all(|r| *r == 2), "{rounds:?}");
    assert_eq!(rounds.len(), 5 * 2 + RELEASES_PER_SEAT);
}

/// A chain whose first height is 0: the proposer has no height below to
/// carry releases of.
#[test]
fn the_first_proposer_of_a_chain_from_height_zero_carries_nothing() {
    let mut st = stage("height-zero", &[0, 3]);
    let mut n0 = Node::new(
        0,
        st.world.keys[0].clone(),
        st.net.chain.clone(),
        st.genesis,
        0,
    );
    let book = st.loot.remove(&0).unwrap();
    assert!(n0.add_pool(st.pool.clone(), book).unwrap().is_empty());
    let key3 = st.world.keys[3].clone();
    let slot = st.slot(1, 0);
    let r = st
        .loot
        .get_mut(&3)
        .unwrap()
        .release(&key3, slot, [1; 32], [2; 32])
        .unwrap();
    n0.handle(&Msg::Release(r));
    assert_eq!(n0.stored().releases, 1);
    let out = n0.start_round(0);
    let carried = out.iter().find_map(|m| match m {
        Msg::Proposal(p) if p.block.height == 0 => Some(p.block.carried.len()),
        _ => None,
    });
    assert_eq!(carried, Some(0));
}

/// Seat 6 hears nothing while the others decide five heights and go twelve
/// rounds into the sixth. Then it is sent everything at once, newest first:
/// decisions in descending order, and the votes of rounds long past. It
/// reaches the others' height from the decisions and their round from
/// their next votes, and takes part in the decision of the height.
#[test]
fn a_node_far_behind_catches_up_from_messages_in_any_order() {
    let mut st = stage("behind", &[]);
    let others: Vec<Seat> = (0..6).collect();
    let all: Vec<Seat> = (0..7).collect();
    st.net.start();
    // Seats 1 to 5 propose heights 1 to 5; seat 6 would propose height 6.
    st.net.deliver_where(&others, |_, _| true);
    let votes_of_6 = |_: Seat, m: &Msg| matches!(m, Msg::Vote(v) if v.height == 6);
    for _ in 0..12 {
        others
            .iter()
            .for_each(|&s| st.net.timeout(s, Timeout::Propose));
        st.net.deliver_where(&others, votes_of_6);
        others
            .iter()
            .for_each(|&s| st.net.timeout(s, Timeout::Precommit));
    }
    assert!(
        others
            .iter()
            .all(|&s| (node(&st, s).height, node(&st, s).round) == (6, 12))
    );
    assert_eq!((node(&st, 6).height, node(&st, 6).round), (1, 0));

    for idx in (0..st.net.log.len()).rev() {
        st.net.deliver(idx, 6);
    }
    let n6 = node(&st, 6);
    assert_eq!((n6.height, n6.round), (6, 0));
    let held = n6.stored();
    assert_eq!(
        (held.ahead, held.decisions, held.decided),
        (0, 0, 5),
        "{held:?}"
    );
    assert!((1..=5).all(|h| n6.decided[&h].0 == node(&st, 0).decided[&h].0));

    // The others' next votes are in round 12: beyond the window of a node
    // in round 0, and f+1 of them move it there.
    others
        .iter()
        .for_each(|&s| st.net.timeout(s, Timeout::Propose));
    st.net.deliver_where(
        &[6],
        |_, m| matches!(m, Msg::Vote(v) if v.height == 6 && v.round == 12),
    );
    assert_eq!((node(&st, 6).height, node(&st, 6).round), (6, 12));

    // Round 12 ends without a value; seat 5 proposes in round 13.
    st.net.timeout(6, Timeout::Propose);
    st.net.deliver_where(&all, votes_of_6);
    all.iter()
        .for_each(|&s| st.net.timeout(s, Timeout::Precommit));
    let upto_6 = |_: Seat, m: &Msg| match m {
        Msg::Proposal(p) => p.block.height <= 6,
        Msg::Vote(v) => v.height <= 6,
        Msg::Decided { block, .. } => block.height <= 6,
        Msg::Release(_) => true,
    };
    st.net.deliver_where(&all, upto_6);
    let decided = &node(&st, 0).decided[&6].0;
    assert!(
        all.iter()
            .all(|&s| node(&st, s).height == 7 && node(&st, s).decided[&6].0 == *decided)
    );
    let voted = st.net.log.iter().any(|(from, m)| {
        matches!(m, Msg::Vote(v) if *from == 6 && v.height == 6 && v.round == 13 && v.block == Some(decided.hash()))
    });
    assert!(voted, "seat 6 voted for the block that was decided");
}

/// A run of decided blocks above `parent`, one per height from `from`, each
/// with the precommits of the first quorum of seats.
fn decisions(
    keys: &[Arc<crate::sig::SigningKey>],
    parent: Hash,
    from: u64,
    count: u64,
) -> Vec<Msg> {
    let quorum = keys.len() - (keys.len() - 1) / 3;
    let mut parent = parent;
    (from..from + count)
        .map(|height| {
            let block = Block {
                chain_id: 9,
                height,
                parent,
                outcome: 0,
                carried: vec![],
                nonce: 0,
            };
            let id = block.hash();
            let votes = (0..quorum as Seat)
                .map(|s| {
                    Vote::sign(
                        9,
                        &keys[s as usize],
                        s,
                        VoteKind::Precommit,
                        height,
                        0,
                        Some(id),
                    )
                })
                .collect();
            parent = id;
            let cert = Cert {
                height,
                round: 0,
                block: id,
                votes,
            };
            Msg::Decided { block, cert }
        })
        .collect()
}

/// Decisions of later heights arrive newest first. A node keeps those of
/// the next heights and no other, and with the decision of its own height
/// it applies all it holds.
#[test]
fn decisions_are_kept_for_the_next_heights_only() {
    let (vks, keys) = roster(b"decisions-ahead", 4);
    let chain = Arc::new(Chain::new(9, vks).unwrap());
    let genesis = [7; 32];
    let run = decisions(&keys, genesis, 1, DECISIONS_AHEAD + 4);
    let mut node = Node::new(0, keys[0].clone(), chain, genesis, 1);
    node.start_round(0);
    for d in run.iter().skip(1).rev() {
        node.handle(d);
    }
    let held = node.stored();
    assert_eq!((node.height, held.decisions), (1, DECISIONS_AHEAD as usize));
    node.handle(&run[0]);
    let held = node.stored();
    assert_eq!((node.height, held.decisions), (2 + DECISIONS_AHEAD, 0));
}

/// Row B3 of the input audit. Valid decisions of 3000 heights arrive newest
/// first, then the decision of the node's own height. Applying what the
/// node holds takes no more stack than one decision does: the node runs on
/// a thread with a stack of 1 MiB, where a call that went one level deeper
/// per decision would not return. In ascending order every decision is
/// applied as it arrives.
#[test]
fn decisions_newest_first_are_applied_without_a_deeper_stack() {
    const HEIGHTS: u64 = 3000;
    let small = std::thread::Builder::new().stack_size(1 << 20);
    let node = small.spawn(|| {
        let (vks, keys) = roster(b"decisions-newest-first", 4);
        let chain = Arc::new(Chain::new(9, vks).unwrap());
        let genesis = [7; 32];
        let run = decisions(&keys, genesis, 1, HEIGHTS);
        let mut node = Node::new(0, keys[0].clone(), chain, genesis, 1);
        node.start_round(0);
        for d in run.iter().skip(1).rev() {
            node.handle(d);
        }
        node.handle(&run[0]);
        let reached = node.height;
        for d in &run {
            node.handle(d);
        }
        (reached, node.height, node.stored())
    });
    let (reached, height, held) = node.unwrap().join().expect("the node's thread returned");
    assert_eq!(reached, 2 + DECISIONS_AHEAD);
    assert_eq!(
        (height, held.decisions, held.decided),
        (HEIGHTS + 1, 0, DECIDED_KEPT as usize)
    );
}

/// A precommit timeout in the last round a vote can name leaves the node
/// where it is, and the node sends nothing. Were the round to wrap, the
/// others' votes would bring the node back to this round and it would vote
/// in it a second time: here for the proposal it had timed out on, against
/// its own prevote for nil.
#[test]
fn a_precommit_timeout_in_the_last_round_changes_nothing() {
    let (vks, keys) = roster(b"last-round", 4);
    let chain = Arc::new(Chain::new(9, vks).unwrap());
    let last = u32::MAX;
    // At height 2 seat 1 proposes in the last round and seat 2 in round 0.
    assert_eq!((chain.proposer(2, last), chain.proposer(2, 0)), (1, 2));
    let genesis = [7; 32];
    let mut node = Node::new(0, keys[0].clone(), chain, genesis, 2);
    node.start_round(last);
    let own = node.timeout(Timeout::Propose);
    assert!(matches!(&own[..], [Msg::Vote(v)] if v.kind == VoteKind::Prevote && v.block.is_none()));
    let block = Block {
        chain_id: 9,
        height: 2,
        parent: genesis,
        outcome: 0,
        carried: vec![],
        nonce: 0,
    };
    let late = Proposal::sign(&keys[1], 1, last, block, -1);
    assert!(node.handle(&Msg::Proposal(late)).is_empty());
    // The other three precommit nil: a quorum of precommits is in.
    for seat in 1..4u16 {
        let key = &keys[seat as usize];
        let v = Vote::sign(9, key, seat, VoteKind::Precommit, 2, last, None);
        assert!(node.handle(&Msg::Vote(v)).is_empty());
    }
    assert!(node.timeout(Timeout::Precommit).is_empty());
    assert_eq!((node.height, node.round), (2, last));
}

/// What a caller can hand the public functions of the chain, the pool and
/// the release without a panic.
#[test]
fn public_functions_refuse_what_they_cannot_take() {
    let st = stage("typed", &[]);
    let roster = st.world.setup.roster.clone();
    assert_eq!(Chain::new(9, vec![]).err(), Some(RosterSize(0)));
    assert_eq!(
        Chain::new(9, roster[..3].to_vec()).err(),
        Some(RosterSize(3))
    );
    let chain = Chain::new(9, roster).unwrap();
    let empty = Chain {
        chain_id: 9,
        roster: vec![],
    };
    assert_eq!((empty.f(), empty.proposer(u64::MAX, u32::MAX)), (0, 0));
    // (2^64 - 1) mod 7 = 1 and (2^32 - 1) mod 7 = 3.
    assert_eq!(chain.proposer(u64::MAX, u32::MAX), 4);
    let block = Block {
        chain_id: 9,
        height: u64::MAX,
        parent: [0; 32],
        outcome: 0,
        carried: vec![],
        nonce: 0,
    };
    let p = Proposal::sign(&st.world.keys[4], 4, u32::MAX, block, -1);
    assert!(p.verify(&chain) && !p.verify(&empty));

    let share = vec![0u32; KN];
    let seat_7 = BTreeMap::from([(7 as Seat, share.as_slice())]);
    assert_eq!(
        interpolate(&st.pool, 0, &seat_7),
        Err(CombineError::Seat(7))
    );
    assert_eq!(
        interpolate(&st.pool, 99, &BTreeMap::new()),
        Err(CombineError::Slot)
    );
    let unfinished = PoolPublic::new(st.world.setup.clone(), crate::dkg::Public::default());
    assert!(matches!(unfinished, Err(crate::pool::Unfinished)));

    // A vote whose layer is longer than an honest one is no vote.
    let layer = |corrections: usize| crate::roundkey::Layer {
        opening: crate::roundkey::SeedOpening {
            seed: [0; 32],
            path: pqtr_core::merkle::Path {
                index: 0,
                siblings: vec![],
            },
        },
        corrections: vec![[0; crate::roundkey::LIMBS]; corrections],
        tags: vec![],
        inner: vec![],
    };
    let vote = |corrections: usize| {
        let (key, id) = (&st.world.keys[0], Some([3; 32]));
        Vote::sign_with_layer(
            9,
            key,
            0,
            VoteKind::Precommit,
            1,
            0,
            id,
            Some(layer(corrections)),
        )
    };
    assert!(vote(7).verify(&chain) && !vote(8).verify(&chain));
}
