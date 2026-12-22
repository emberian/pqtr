//! Regressions from the first cold audit of this crate: the bindings that
//! keep evidence from naming an honest seat, which dealer sets `Setup`
//! admits, the private inbox, the board's size limits, and what a node does
//! with a pool that is not its chain's or that arrives late.
use crate::bft::*;
use crate::dkg::*;
use crate::field::add;
use crate::params::*;
use crate::pool::PoolPublic;
use crate::release::*;
use crate::sim::*;
use crate::tests::*;
use crate::tests_bft::*;
use crate::validator::{INBOX_PER_DEALER, Validator};
use pqtr_core::merkle::Path;
use pqtr_core::{Hash, Slot, keccak};
use std::collections::BTreeMap;
use std::sync::Arc;

/// f or fewer dealers are refused whatever the caller asks; between f+1 and
/// 2f the caller must have asked for no more than the set gives; the pool
/// records what it gives.
#[test]
fn setup_refuses_dealer_sets_below_the_threshold_asked_for() {
    // n = 7: f = 2, 2f = 4.
    let (vks, _) = roster(b"audit-setup", 7);
    let make = |dealers: std::ops::Range<Seat>, asked: Option<usize>| {
        let (dealers, s) = (dealers.collect(), slots(1..2, &[0]));
        match asked {
            None => Setup::new(9, 1, 0, vks.clone(), dealers, s),
            Some(p) => Setup::with_privacy(9, 1, 0, vks.clone(), dealers, s, p),
        }
        .map(|setup| setup.privacy)
    };
    for few in [0..1, 0..2] {
        assert_eq!(make(few.clone(), None), Err(SetupError::NoHonestDealer));
        assert_eq!(make(few, Some(0)), Err(SetupError::NoHonestDealer));
    }
    let short = |have, asked| Err(SetupError::Privacy { have, asked });
    assert_eq!(make(0..3, None), short(2, 4));
    assert_eq!(make(0..4, None), short(3, 4));
    assert_eq!(make(0..4, Some(4)), short(3, 4));
    assert_eq!(make(0..3, Some(2)), Ok(2));
    assert_eq!(make(0..4, Some(2)), Ok(3));
    assert_eq!(make(0..5, None), Ok(4));
    assert_eq!(make(0..7, None), Ok(4));
    assert_eq!(make(0..7, Some(5)), short(4, 5));
    for (n, dealers, want) in [(7, 7, 4), (7, 5, 4), (7, 4, 3), (7, 1, 0), (100, 34, 33)] {
        assert_eq!(privacy_threshold(n, dealers), want);
    }
}

/// What this parameter set admits. Every validator may deal up to n = 2016.
/// Above that a dealer set must leave seats out, and it keeps the full
/// threshold as long as 2f+1 dealers fit the noise capacity, up to n = 2652.
/// From n = 3871 nothing is admitted: every set that fits has f seats or
/// fewer.
#[test]
fn setup_admits_every_validator_dealing_up_to_2016() {
    let (vks, _) = roster(b"audit-ceiling", 3871);
    let make = |n: usize, dealers: usize, floor: usize| {
        let seats = (0..dealers as Seat).collect();
        Setup::with_privacy(9, 1, 0, vks[..n].to_vec(), seats, slots(1..2, &[0]), floor)
            .map(|s| s.privacy)
    };
    let all = |n: usize| make(n, n, 2 * ((n - 1) / 3));
    // n = 2000, f = 666; n = 2016, f = 671.
    assert_eq!(all(100), Ok(66));
    assert_eq!(all(2000), Ok(1332));
    assert_eq!(all(2016), Ok(1342));
    // n = 2017, f = 672: two seats must sit out, and the threshold stays 2f.
    assert_eq!(all(2017), Err(SetupError::Inflation));
    assert_eq!(make(2017, 2016, 1344), Err(SetupError::Inflation));
    assert_eq!(make(2017, 2015, 1344), Ok(1344));
    // n = 2652, f = 883: 2f+1 = 1767 dealers fit, and no more.
    assert_eq!(make(2652, 1767, 1766), Ok(1766));
    assert_eq!(make(2652, 1768, 1766), Err(SetupError::Inflation));
    // n = 2653, f = 884: 2f+1 = 1769 do not fit, and a smaller set gives
    // less than 2f.
    assert_eq!(make(2653, 1769, 1768), Err(SetupError::Inflation));
    let short = Err(SetupError::Privacy {
        have: 1765,
        asked: 1768,
    });
    assert_eq!(make(2653, 1766, 1768), short);
    assert_eq!(make(2653, 1766, 884), Ok(1765));
    // n = 3870, f = 1289: f+1 dealers fit. n = 3871, f = 1290: no set of
    // more than f does.
    assert_eq!(make(3870, 1290, 1289), Ok(1289));
    assert_eq!(make(3871, 1291, 1290), Err(SetupError::Inflation));
    assert_eq!(make(3871, 1290, 0), Err(SetupError::NoHonestDealer));
}

/// The budget covers the case that every dealer is corrupt when f or fewer
/// deal, and at most f of them otherwise.
#[test]
fn projection_budget_assumes_no_honest_dealer() {
    let honest = |h: u64| HONEST_SUM * (h * EV2) as f64;
    let close = |a: f64, b: f64| (a - b).abs() < 1e-3;
    assert!(close(projection_budget(36, 66), (36 * BV2) as f64));
    assert!(close(projection_budget(2, 2), (2 * BV2) as f64));
    assert!(close(
        projection_budget(100, 33),
        honest(67) + (33 * BV2) as f64
    ));
    assert!(close(projection_budget(3, 2), honest(1) + (2 * BV2) as f64));
    // 1290 corrupt dealers alone are over the capacity.
    assert!(ACCEPT_MARGIN * projection_budget(1290, 1290) > AGG2 as f64);
    assert!(ACCEPT_MARGIN * projection_budget(1289, 1289) <= AGG2 as f64);
}

/// Seven seats that have posted Commit and Deal; no opening delivered yet.
struct Dealt {
    world: World,
    vals: Vec<Validator>,
    board: Board,
    public: Public,
}

fn dealt(tag: &str) -> Dealt {
    let world = World::new(tag, 7, None, slots(1..2, &[0]));
    let setup = world.setup.clone();
    let mut vals = world.honest_except(tag, &[]);
    let mut board = Board::default();
    for v in vals.iter_mut() {
        assert!(board.post(&setup, v.commit().unwrap()));
    }
    board.beacon1 = keccak(&[b"beacon1", tag.as_bytes()]);
    let public = Public::after_commit(&setup, &board);
    for v in vals.iter_mut() {
        assert!(board.post(&setup, v.deal(&public).unwrap()));
    }
    Dealt {
        world,
        vals,
        board,
        public,
    }
}

impl Dealt {
    /// Every dealer's opening to every seat, each on its dealer's channel,
    /// except the one from `skip.0` to `skip.1`.
    fn deliver(&mut self, skip: Option<(Seat, Seat)>) {
        for d in 0..7 {
            for to in (0..7).filter(|&to| skip != Some((d, to))) {
                let o = self.vals[d as usize].opening_for(to).unwrap();
                let _ = self.vals[to as usize].receive(d, o);
            }
        }
    }

    /// Close the Deal phase and run Complain and Answer. Returns the dealers
    /// `seat` reports missing, and whether `dealer` opened `seat`'s shares
    /// on the board.
    fn complaint_of(&mut self, seat: Seat, dealer: Seat) -> (Vec<Seat>, bool) {
        let setup = self.world.setup.clone();
        self.public.after_deal(&setup, &self.board);
        for v in self.vals.iter_mut() {
            if let Some(p) = v.complain(&self.public) {
                assert!(self.board.post(&setup, p));
            }
        }
        for v in self.vals.iter_mut() {
            if let Some(p) = v.answer(&self.board, &self.public) {
                assert!(self.board.post(&setup, p));
            }
        }
        let missing = match self.board.get(Phase::Complain, seat) {
            Some(Body::Complain { missing, bad }) => {
                assert!(bad.is_empty());
                missing.clone()
            }
            _ => vec![],
        };
        let real = self.vals[dealer as usize].opening_for(seat).unwrap();
        let opened = match self.board.get(Phase::Answer, dealer) {
            Some(Body::Answer { openings }) => openings.contains(&real),
            _ => false,
        };
        (missing, opened)
    }

    /// Dealer 0's opening for seat 1 with one share changed.
    fn garbled(&self, by: u32) -> Opening {
        let mut o = self.vals[0].opening_for(1).unwrap();
        o.shares[0] = add(o.shares[0], by);
        o
    }
}

/// Openings in an honest dealer's name that arrive on another seat's channel
/// are dropped on arrival, however many come before the dealer's own. No
/// share of an honest dealer reaches the board.
#[test]
fn an_opening_on_another_seats_channel_is_dropped() {
    let mut d = dealt("audit-channel");
    for k in 1..=INBOX_PER_DEALER as u32 {
        let forged = d.garbled(k);
        let _ = d.vals[1].receive(5, forged);
    }
    assert!(d.vals[1].pending.is_empty());
    d.deliver(None);
    assert_eq!(d.vals[1].pending[&0].len(), 1);
    assert_eq!(d.complaint_of(1, 0), (vec![], false));
}

/// An opening that the dealer's roots do not commit to cannot take the place
/// of the dealer's own, even when it arrives first on the dealer's channel:
/// the first committed opening counts, not the first.
#[test]
fn an_uncommitted_opening_does_not_displace_the_dealers_own() {
    let mut d = dealt("audit-first");
    let forged = d.garbled(1);
    let _ = d.vals[1].receive(0, forged);
    d.deliver(None);
    assert_eq!(d.vals[1].pending[&0].len(), 2);
    assert_eq!(d.complaint_of(1, 0), (vec![], false));
    let real = d.vals[0].opening_for(1).unwrap();
    assert_eq!(d.vals[1].inbox[&0], real);
    // A dealer's channel cannot be made to hold more than its allowance.
    let mut d = dealt("audit-allowance");
    for k in 1..=2 * INBOX_PER_DEALER as u32 {
        let again = d.garbled(k);
        let _ = d.vals[1].receive(0, again);
    }
    assert_eq!(d.vals[1].pending[&0].len(), INBOX_PER_DEALER);
}

/// The timing condition, stated as a test: an honest opening that has not
/// arrived when the Complain phase opens is reported missing, and the honest
/// dealer then publishes that receiver's shares. Arriving afterwards does
/// not undo it.
#[test]
fn an_opening_that_misses_the_deal_phase_is_opened_on_the_board() {
    let mut d = dealt("audit-late");
    d.deliver(Some((0, 1)));
    assert_eq!(d.complaint_of(1, 0), (vec![0], true));
    let late = d.vals[0].opening_for(1).unwrap();
    let _ = d.vals[1].receive(0, late);
    assert!(!d.vals[1].inbox.contains_key(&0));
}

/// The same through the harness, where the adversary's private messages
/// reach an honest seat before the honest dealers' do: a corrupt seat sends
/// seat 1 a full allowance of openings in honest dealer 0's name. Nobody
/// complains and nothing is opened on the board.
#[test]
fn forged_openings_ahead_of_the_honest_ones_change_nothing() {
    let world = World::new("audit-forge", 7, None, slots(1..2, &[0]));
    let corrupt = [6];
    let mut adv = Puppets::new(&world, "audit-forge", &corrupt);
    adv.after = Box::new(|phase, view, _, moves| {
        if phase == Phase::Deal {
            let mine = view.inbox.iter().find(|o| o.dealer == 0).unwrap();
            for k in 0..INBOX_PER_DEALER as u32 {
                let mut o = mine.clone();
                o.to = 1;
                o.shares[0] = add(o.shares[0], k);
                moves.private.push(o);
            }
        }
    });
    let mut out = run_dkg(
        &world.setup,
        world.honest_except("audit-forge", &corrupt),
        &mut adv,
        beacons("audit-forge"),
    )
    .unwrap();
    assert_eq!(out.board.phase(Phase::Complain).count(), 0);
    assert_eq!(out.board.phase(Phase::Answer).count(), 0);
    assert_honest_outcome(&world, &mut out, &corrupt);
}

/// The board admits the longest post an honest seat can make in each phase
/// and nothing longer.
#[test]
fn board_refuses_posts_longer_than_any_honest_one() {
    // n = 7: 7 dealers, sharing polynomials of 5 coefficients, paths of depth 3.
    let world = World::new("audit-board", 7, None, slots(1..2, &[0]));
    let setup = &world.setup;
    let admitted =
        |body: Body| Board::default().post(setup, Post::sign(setup, 1, &world.keys[1], body));
    let opening = Opening {
        dealer: 0,
        to: 1,
        shares: vec![0; setup.coords()],
        salts: vec![[0; 32]],
        paths: vec![Path {
            index: 1,
            siblings: vec![[0; 32]; 3],
        }],
    };
    let os = |count: usize| vec![opening.clone(); count];
    let seats = |count: Seat| (0..count).collect::<Vec<Seat>>();
    let complain = |missing, bad| Body::Complain { missing, bad };
    assert!(admitted(complain(seats(7), os(7))));
    assert!(!admitted(complain(seats(8), os(7))));
    assert!(!admitted(complain(seats(7), os(8))));
    assert!(admitted(Body::Answer { openings: os(7) }));
    assert!(!admitted(Body::Answer { openings: os(8) }));
    assert!(admitted(Body::FpComplain { bad: os(7) }));
    assert!(!admitted(Body::FpComplain { bad: os(8) }));
    assert!(admitted(Body::Reveal { openings: os(7) }));
    assert!(!admitted(Body::Reveal { openings: os(8) }));
    let reshaped = |change: fn(&mut Opening)| {
        let mut o = opening.clone();
        change(&mut o);
        admitted(Body::Reveal { openings: vec![o] })
    };
    assert!(!reshaped(|o| o.shares.push(0)));
    assert!(!reshaped(|o| o.salts.push([0; 32])));
    assert!(!reshaped(|o| o.paths.push(o.paths[0].clone())));
    assert!(!reshaped(|o| o.paths[0].siblings.push([0; 32])));
    assert!(reshaped(|o| o.shares.truncate(3)));
    let fingerprint = |polys: usize, len: usize| Body::Fingerprint {
        t: vec![[[0; N]; K]],
        wt: vec![[0; FP]; 5],
        h: vec![vec![[0; FP]; len]; polys],
        v: vec![vec![0; ROWS]],
        w: vec![[0; FP]; 5],
        open: TieOpening::default(),
    };
    assert!(admitted(fingerprint(1, 5)));
    assert!(!admitted(fingerprint(2, 5)));
    assert!(!admitted(fingerprint(1, 6)));
    let keyed = |slots: usize, len: usize| Body::Fingerprint {
        t: vec![[[0; N]; K]; slots],
        wt: vec![[0; FP]; len],
        h: vec![vec![[0; FP]; 5]],
        v: vec![vec![0; ROWS]],
        w: vec![[0; FP]; 5],
        open: TieOpening::default(),
    };
    assert!(admitted(keyed(1, 5)));
    assert!(!admitted(keyed(2, 5)));
    assert!(!admitted(keyed(1, 6)));
    let projection = |slots: usize, rows: usize, len: usize| Body::Fingerprint {
        t: vec![[[0; N]; K]],
        wt: vec![[0; FP]; 5],
        h: vec![vec![[0; FP]; 5]],
        v: vec![vec![0; rows]; slots],
        w: vec![[0; FP]; len],
        open: TieOpening::default(),
    };
    assert!(admitted(projection(1, ROWS, 5)));
    assert!(!admitted(projection(2, ROWS, 5)));
    assert!(!admitted(projection(1, ROWS + 1, 5)));
    assert!(!admitted(projection(1, ROWS, 6)));
    let deal = Deal {
        slot_roots: vec![[0; 32]],
        g: vec![[0; FP]; 5],
    };
    let changed = |change: fn(&mut Deal)| {
        let mut d = deal.clone();
        change(&mut d);
        admitted(Body::Deal(d))
    };
    assert!(changed(|_| {}));
    assert!(!changed(|d| d.slot_roots.push([0; 32])));
    assert!(!changed(|d| d.g.push([0; FP])));
}

/// Interpolation hands back a key only if it is the slot's: shares that did
/// not pass verification, or that belong to another slot, give an error and
/// not a wrong key.
#[test]
fn interpolation_refuses_shares_that_do_not_give_the_slot_key() {
    let world = World::new("audit-combine", 7, None, slots(1..2, &[0, 1]));
    let mut out = run_dkg(
        &world.setup,
        world.honest_except("audit-combine", &[]),
        &mut Silent,
        beacons("audit-combine"),
    )
    .unwrap();
    let shares_of = |out: &mut Outcome, slot: usize| -> BTreeMap<Seat, Vec<u32>> {
        release_all(out, &world, slot)
            .into_iter()
            .map(|r| (r.rel.seat, r.rel.share))
            .collect()
    };
    let (mut zero, one) = (shares_of(&mut out, 0), shares_of(&mut out, 1));
    let run = |slot: usize, shares: &BTreeMap<Seat, Vec<u32>>| {
        let view = shares.iter().map(|(s, x)| (*s, x.as_slice())).collect();
        interpolate(&out.pool, slot, &view)
    };
    let key = run(0, &zero).unwrap();
    assert!(crate::kem::key_valid(&out.pool.public_key(0), &key));
    assert_eq!(run(0, &one), Err(CombineError::InvalidKey));
    let first = zero.get_mut(&0).unwrap();
    first[0] = add(first[0], 1);
    assert_eq!(run(0, &zero), Err(CombineError::InvalidKey));
}

/// A certificate made of one seat's vote repeated is not a quorum.
#[test]
fn a_certificate_of_one_seats_vote_repeated_is_rejected() {
    let (vks, keys) = roster(b"audit-cert", 7);
    let chain = Chain {
        chain_id: 9,
        roster: vks,
    };
    let block = Block {
        chain_id: 9,
        height: 1,
        parent: [0; 32],
        outcome: 1,
        carried: vec![],
        nonce: 1,
    };
    let vote = |seat: Seat| {
        let id = Some(block.hash());
        Vote::sign(9, &keys[seat as usize], seat, VoteKind::Precommit, 1, 0, id)
    };
    let cert = |votes: Vec<Vote>| Cert {
        height: 1,
        round: 0,
        block: block.hash(),
        votes,
    };
    assert!(cert((0..5).map(vote).collect()).verify(&chain));
    assert!(!cert(vec![vote(3); 5]).verify(&chain));
    let mut padded: Vec<Vote> = (0..4).map(vote).collect();
    padded.push(vote(0));
    assert!(!cert(padded).verify(&chain));
}

/// An honest release relabelled with another block or slot no longer carries
/// a valid signature, and a block without a quorum certificate convicts
/// nobody: none of these is evidence against the releasing seat.
#[test]
fn a_relabelled_honest_release_is_not_evidence() {
    let tag = "audit-relabel";
    let world = World::new(tag, 7, None, slots(1..2, &[0, 1]));
    let honest = world.honest_except(tag, &[]);
    let mut out = run_dkg(&world.setup, honest, &mut Silent, beacons(tag)).unwrap();
    let chain = Chain {
        chain_id: 9,
        roster: world.setup.roster.clone(),
    };
    let pools: Vec<Arc<PoolPublic>> = vec![out.pool.clone()];
    let block = Block {
        chain_id: 9,
        height: 1,
        parent: [0; 32],
        outcome: 0,
        carried: vec![],
        nonce: 1,
    };
    let votes: Vec<Vote> = (0..7u16)
        .map(|s| {
            let id = Some(block.hash());
            Vote::sign(9, &world.keys[s as usize], s, VoteKind::Precommit, 1, 0, id)
        })
        .collect();
    let cert = Cert {
        height: 1,
        round: 0,
        block: block.hash(),
        votes,
    };
    assert!(cert.decides(&chain, &block));
    let r = out.books[0]
        .release(&world.keys[0], 0, block.hash(), cert.digest())
        .unwrap();
    let losing = |release: &SignedRelease, block: &Block| {
        Evidence::LosingRelease {
            release: release.clone(),
            block: block.clone(),
            cert: cert.clone(),
        }
        .verify(&chain, &pools)
    };
    assert_eq!(losing(&r, &block), None);
    let mut moved = r.clone();
    moved.rel.block = keccak(&[b"other"]);
    assert_eq!(losing(&moved, &block), None);
    let mut slot_moved = r.clone();
    slot_moved.rel.slot = 1;
    let bad = Evidence::BadRelease(slot_moved.clone());
    assert_eq!(bad.verify(&chain, &pools), None);
    assert_eq!(losing(&slot_moved, &block), None);
    // A block that realises the other outcome, with a certificate that is
    // for another block.
    let fork = Block {
        nonce: 2,
        outcome: 1,
        ..block.clone()
    };
    assert_eq!(losing(&r, &fork), None);
    // The rule does fire when the release is re-signed for the other block.
    let mut resigned = moved.clone();
    resigned.sig = world.keys[0].sign(&resigned.rel.digest());
    assert_eq!(losing(&resigned, &block), Some(0));
}

/// A vote moved to another round no longer verifies, and a block without a
/// quorum certificate that carries an honest release is not EarlyRelease
/// evidence.
#[test]
fn votes_bind_the_round_and_early_release_needs_a_certificate() {
    let (vks, keys) = roster(b"audit-vote", 7);
    let chain = Chain {
        chain_id: 9,
        roster: vks,
    };
    let mut v = Vote::sign(9, &keys[2], 2, VoteKind::Precommit, 1, 0, Some([7; 32]));
    assert!(v.verify(&chain));
    v.round = 1;
    assert!(!v.verify(&chain));

    let tag = "audit-early";
    let world = World::new(tag, 7, None, slots(1..2, &[0]));
    let honest = world.honest_except(tag, &[]);
    let mut out = run_dkg(&world.setup, honest, &mut Silent, beacons(tag)).unwrap();
    let chain = Chain {
        chain_id: 9,
        roster: world.setup.roster.clone(),
    };
    let pools: Vec<Arc<PoolPublic>> = vec![out.pool.clone()];
    let r = out.books[0]
        .release(&world.keys[0], 0, [1; 32], [2; 32])
        .unwrap();
    let carrier = Block {
        chain_id: 9,
        height: 1,
        parent: [0; 32],
        outcome: 0,
        carried: vec![r.rel.digest()],
        nonce: 3,
    };
    let early = |votes: Vec<Vote>| {
        Evidence::EarlyRelease {
            release: r.clone(),
            block: carrier.clone(),
            cert: Cert {
                height: 1,
                round: 0,
                block: carrier.hash(),
                votes,
            },
        }
        .verify(&chain, &pools)
    };
    assert_eq!(early(vec![]), None);
    // With a real certificate the same block is evidence: the rule is live.
    let votes = (0..7u16)
        .map(|s| {
            let id = Some(carrier.hash());
            Vote::sign(9, &world.keys[s as usize], s, VoteKind::Precommit, 1, 0, id)
        })
        .collect();
    assert_eq!(early(votes), Some(0));
}

/// A pool for the stage's roster with its own chain, epoch and slots.
fn pool_for(
    world: &World,
    tag: &str,
    (chain_id, epoch, pool): (u64, u64, u32),
    rounds: std::ops::Range<u64>,
    outcomes: &[u32],
) -> Outcome {
    let slots = rounds
        .flat_map(|round| {
            outcomes.iter().map(move |&outcome| Slot {
                chain_id,
                epoch,
                round,
                outcome,
            })
        })
        .collect();
    let roster = world.setup.roster.clone();
    let setup = Setup::new(chain_id, epoch, pool, roster, (0..7).collect(), slots).unwrap();
    let world = World {
        setup: Arc::new(setup),
        keys: world.keys.clone(),
    };
    let honest = world.honest_except(tag, &[]);
    run_dkg(&world.setup, honest, &mut Silent, beacons(tag)).unwrap()
}

/// A node takes a pool only if it is its chain's, dealt by its roster, with
/// its own book, and at heights no held pool of another epoch claims. A
/// decision leaves another chain's shares alone. A pool that arrives after
/// one of its heights was decided is settled on arrival: the realised slot's
/// share is released for the decided block, the others are destroyed.
#[test]
fn a_node_takes_only_its_chains_pools_and_settles_late_ones() {
    // Seat 2 proposes height 2 and is corrupt, so the chain stops after 1.
    let mut st = stage("audit-pools", &[2]);
    let foreign = pool_for(&st.world, "audit-foreign", (8, 1, 0), 1..2, &[0, 5]);
    let other_epoch = pool_for(&st.world, "audit-epoch", (9, 2, 0), 1..2, &[5, 6]);
    let mut late = pool_for(&st.world, "audit-late-pool", (9, 1, 1), 1..3, &[5, 6]);
    let strangers = World::new("audit-strangers", 7, None, slots(5..6, &[0]));
    let honest = strangers.honest_except("audit-strangers", &[]);
    let dealt_by_strangers = run_dkg(
        &strangers.setup,
        honest,
        &mut Silent,
        beacons("audit-strangers"),
    )
    .unwrap();
    let book_of = |out: Outcome, seat: Seat| {
        let book = out.books.into_iter().find(|b| b.seat == seat).unwrap();
        (out.pool, book)
    };

    // Seat 1 proposes height 1; make its block realise outcome 5.
    st.net.nodes[1].as_mut().unwrap().outcome = 5;
    let node = st.net.nodes[0].as_mut().unwrap();
    let refused = |node: &mut Node, (pool, book): (Arc<PoolPublic>, _)| {
        let r = node.add_pool(pool, book).unwrap_err();
        assert_eq!(r.book.shares.len(), r.book.setup.slots.len());
        (r.why, r.book)
    };
    let (why, foreign_book) = refused(node, book_of(foreign, 0));
    assert_eq!(why, PoolError::Chain);
    assert_eq!(
        refused(node, book_of(dealt_by_strangers, 0)).0,
        PoolError::Chain
    );
    assert_eq!(refused(node, book_of(other_epoch, 0)).0, PoolError::Epoch);
    let seat3 = late.books.iter().position(|b| b.seat == 3).unwrap();
    let wrong_seat = late.books.remove(seat3);
    assert_eq!(
        refused(node, (late.pool.clone(), wrong_seat)).0,
        PoolError::Book
    );
    assert_eq!((node.pools.len(), node.books.len()), (1, 1));

    // A book that got in without `add_pool`: a decision must not touch it.
    node.books.push(foreign_book);
    st.net.start();
    st.net.flood();
    let node = st.net.nodes[0].as_mut().unwrap();
    let (b1, c1) = node.decided[&1].clone();
    assert_eq!((b1.outcome, node.height), (5, 2));
    assert_eq!(node.books[1].shares.len(), 2);
    assert_eq!(node.books[0].setup.slots_of_round(1).count(), 3);
    assert!(
        node.books[0]
            .shares
            .keys()
            .all(|&i| node.books[0].setup.slots[i].round == 2)
    );

    // The late pool has slots (1, 5), (1, 6), (2, 5), (2, 6).
    let slot = |round, outcome| Slot {
        chain_id: 9,
        epoch: 1,
        round,
        outcome,
    };
    let (pool, book) = book_of(late, 0);
    let sent = node.add_pool(pool.clone(), book).unwrap();
    let [Msg::Release(r)] = &sent[..] else {
        panic!("one release expected, got {}", sent.len());
    };
    assert_eq!(pool.setup.slots[r.rel.slot as usize], slot(1, 5));
    assert_eq!((r.rel.block, r.rel.cert), (b1.hash(), c1.digest()));
    assert_eq!(verify_release(&pool, r), Ok(()));
    assert!(!node.holds_share(&slot(1, 5)) && !node.holds_share(&slot(1, 6)));
    assert!(node.holds_share(&slot(2, 5)) && node.holds_share(&slot(2, 6)));
    for ev in [
        Evidence::LosingRelease {
            release: r.clone(),
            block: b1.clone(),
            cert: c1.clone(),
        },
        Evidence::EarlyRelease {
            release: r.clone(),
            block: b1.clone(),
            cert: c1.clone(),
        },
        Evidence::BadRelease(r.clone()),
    ] {
        assert_eq!(ev.verify(&st.net.chain, std::slice::from_ref(&pool)), None);
    }
}

/// An honest proposer carries at most one release per seat and slot, and
/// only releases whose share verifies. Before height 1 is decided corrupt
/// seat 3 signs two good releases of one of its slots, naming different
/// blocks, and a release of another with a wrong share.
#[test]
fn a_proposer_carries_one_verified_release_per_seat_and_slot() {
    // Seats 1 and 2 propose heights 1 and 2; seat 3 would propose height 3.
    let mut st = stage("audit-carried", &[3]);
    let key3 = st.world.keys[3].clone();
    let (slot, any) = (st.slot(1, 0), st.slot(1, ANY));
    let book = st.loot.get_mut(&3).unwrap();
    let first = book.release(&key3, slot, [1; 32], [0; 32]).unwrap();
    let other = book.release(&key3, any, [1; 32], [0; 32]).unwrap();
    let resign = |r: &SignedRelease, change: fn(&mut Release)| {
        let mut r = r.clone();
        change(&mut r.rel);
        r.sig = key3.sign(&r.rel.digest());
        r
    };
    let second = resign(&first, |rel| rel.block = [2; 32]);
    let wrong = resign(&other, |rel| rel.share[0] ^= 1);
    assert_eq!(verify_release(&st.pool, &second), Ok(()));
    assert_eq!(verify_release(&st.pool, &wrong), Err(ReleaseError::Share));
    for r in [&first, &second, &wrong] {
        st.net.inject(3, Msg::Release(r.clone()));
    }
    st.net.flood();
    st.net.start();
    st.net.flood();
    let carried = st
        .net
        .log
        .iter()
        .find_map(|(from, m)| match m {
            Msg::Proposal(p) if *from == 2 && p.block.height == 2 => Some(p.block.carried.clone()),
            _ => None,
        })
        .expect("seat 2 proposed height 2");
    let has = |r: &SignedRelease| carried.contains(&r.rel.digest());
    assert!(!has(&wrong));
    assert!(has(&first) ^ has(&second));
    // Its own two releases of height 1 are there, and the list is within
    // seven seats times the three slots of the height.
    let own = st.net.log.iter().filter(|(from, m)| {
        *from == 2 && matches!(m, Msg::Release(r) if carried.contains(&r.rel.digest()))
    });
    assert_eq!(own.count(), 2);
    assert!(carried.len() <= 7 * 3);
    st.assert_evidence_names_only(&[3]);
}

/// Row B6 of the input audit, the upper end of what a node keeps: a release
/// of a slot more than [HEIGHTS_AHEAD] heights above the node's own is
/// dropped, however well it verifies. Neither a block of the next height nor
/// the decision of the node's height has a use for it.
#[test]
fn a_release_of_a_slot_far_ahead_is_not_kept() {
    let mut st = stage("audit-far-slot", &[3]);
    let edge = 1 + HEIGHTS_AHEAD;
    let mut later = pool_for(&st.world, "audit-far-pool", (9, 1, 1), edge..edge + 2, &[0]);
    let mut take = |seat: Seat| {
        let at = later.books.iter().position(|b| b.seat == seat).unwrap();
        later.books.remove(at)
    };
    let (mut book3, book0) = (take(3), take(0));
    let pool = later.pool.clone();
    let slot_at = |round| {
        let slot = Slot {
            chain_id: 9,
            epoch: 1,
            round,
            outcome: 0,
        };
        pool.slot_index(&slot).unwrap()
    };
    let key3 = st.world.keys[3].clone();
    let near = book3
        .release(&key3, slot_at(edge), [1; 32], [0; 32])
        .unwrap();
    let far = book3
        .release(&key3, slot_at(edge + 1), [1; 32], [0; 32])
        .unwrap();
    assert_eq!(verify_release(&pool, &far), Ok(()));
    let node = st.net.nodes[0].as_mut().unwrap();
    assert!(node.add_pool(pool.clone(), book0).unwrap().is_empty());
    let before = node.stored().releases;
    assert_eq!(node.height + HEIGHTS_AHEAD, edge);
    node.handle(&Msg::Release(far));
    assert_eq!(node.stored().releases, before);
    node.handle(&Msg::Release(near));
    assert_eq!(node.stored().releases, before + 1);
}

/// A release that a decided block carries at or below its slot's height is
/// evidence whichever comes first, the release or the decision of the block:
/// a node that holds the release judges it at the decision, and one that
/// sees it afterwards judges it against the blocks it keeps, also when the
/// slot is further ahead than the releases it stores, and when the seat's
/// places for the slot are taken by other releases.
#[test]
fn an_early_release_is_evidence_whichever_comes_first() {
    // Seat 1 proposes height 1 and seat 3 height 3; both are corrupt, so
    // the honest nodes decide heights 1 and 2 and stay at height 3.
    let z = [1u16, 3];
    let mut st = stage("audit-early-order", &z);
    let honest = [0u16, 2, 4, 5, 6];
    let far_round = 3 + HEIGHTS_AHEAD + 1;
    let mut later = pool_for(
        &st.world,
        "audit-early-far",
        (9, 1, 1),
        far_round..far_round + 1,
        &[0],
    );
    let mut book3 = None;
    for book in later.books.drain(..) {
        match st.net.nodes[book.seat as usize].as_mut() {
            Some(node) => assert!(node.add_pool(later.pool.clone(), book).unwrap().is_empty()),
            None if book.seat == 3 => book3 = Some(book),
            None => {}
        }
    }
    let pools = [st.pool.clone(), later.pool.clone()];
    let key3 = st.world.keys[3].clone();
    // Before any height is decided seat 3 signs a release of a slot of
    // height 2, twice more under other blocks, and a release of a slot
    // further ahead than a node keeps releases for.
    let near_slot = st.slot(2, 1);
    let near = st
        .loot
        .get_mut(&3)
        .unwrap()
        .release(&key3, near_slot, [1; 32], [0; 32])
        .unwrap();
    let other = |block: u8| {
        let mut r = near.clone();
        r.rel.block = [block; 32];
        r.sig = key3.sign(&r.rel.digest());
        r
    };
    let far = book3.unwrap().release(&key3, 0, [1; 32], [0; 32]).unwrap();
    let near_at = st.net.inject(3, Msg::Release(near.clone()));
    let others_at = [2, 3].map(|block| st.net.inject(3, Msg::Release(other(block))));
    let far_at = st.net.inject(3, Msg::Release(far.clone()));
    let far_again = st.net.inject(3, Msg::Release(far.clone()));
    st.net.start();
    // Seat 0 has both before the block that carries them. Seat 2 has the
    // two that no block carries, which fill seat 3's places for the slot.
    st.net.deliver(near_at, 0);
    st.net.deliver(far_at, 0);
    others_at.iter().for_each(|&at| st.net.deliver(at, 2));
    let b1 = Block {
        chain_id: 9,
        height: 1,
        parent: st.genesis,
        outcome: 0,
        carried: vec![near.rel.digest(), far.rel.digest()],
        nonce: 1,
    };
    st.propose(1, 0, b1.clone(), -1);
    st.net.deliver_where(
        &honest,
        |_, m| !matches!(m, Msg::Release(r) if r.rel.seat == 3),
    );
    let node = |st: &Stage, seat: Seat| -> (u64, Vec<(Hash, u32)>) {
        let node = st.net.nodes[seat as usize].as_ref().unwrap();
        assert_eq!(node.decided[&1].0, b1);
        let mut early = vec![];
        for ev in &node.evidence {
            assert_eq!(ev.verify(&st.net.chain, &pools), Some(3), "{ev:?}");
            if let Evidence::EarlyRelease { release, block, .. } = ev {
                assert_eq!(*block, b1);
                early.push((release.rel.pool, release.rel.slot));
            }
        }
        (node.height, early)
    };
    let (near_key, far_key) = ((near.rel.pool, near.rel.slot), (far.rel.pool, far.rel.slot));
    // Seat 0 held the nearer release at the decision; the other it had
    // dropped. Seat 2 holds no release that a block carries.
    assert_eq!(node(&st, 0), (3, vec![near_key]));
    assert_eq!(node(&st, 2), (3, vec![]));
    // Seat 2 sees the nearer one after the decision, its places taken: it
    // is judged and not kept.
    let places = |st: &Stage| st.net.nodes[2].as_ref().unwrap().stored().releases;
    assert_eq!(places(&st), 5 * 2 + RELEASES_PER_SEAT);
    st.net.deliver(near_at, 2);
    assert_eq!(node(&st, 2).1, vec![near_key]);
    assert_eq!(places(&st), 5 * 2 + RELEASES_PER_SEAT);
    // The other reaches seat 0 again, its slot still too far ahead to keep.
    assert!(3 + HEIGHTS_AHEAD < far_round);
    let held = st.net.nodes[0].as_ref().unwrap().stored().releases;
    st.net.deliver(far_again, 0);
    assert_eq!(node(&st, 0).1, vec![near_key, far_key]);
    assert_eq!(st.net.nodes[0].as_ref().unwrap().stored().releases, held);
}

/// Row B8 of the input audit. An opening is checked for size and shape when
/// it arrives on a private channel, so what a seat holds for a dealer is at
/// most its allowance of openings of the one size the setup gives them. A
/// dealer used to be able to park four openings of any size until the Deal
/// phase closed.
#[test]
fn an_opening_of_the_wrong_shape_is_refused_on_receipt() {
    use crate::validator::OpeningRefused;
    let mut d = dealt("audit-shape");
    let real = d.vals[0].opening_for(1).unwrap();
    let garbled: Vec<Opening> = (1..=INBOX_PER_DEALER as u32)
        .map(|k| d.garbled(k))
        .collect();
    let v = &mut d.vals[1];
    let reshapes: [&dyn Fn(&mut Opening); 6] = [
        &|o| o.shares.extend(vec![0; 1 << 20]),
        &|o| o.shares.truncate(3),
        &|o| o.shares[5] = Q,
        &|o| o.salts.push([0; 32]),
        &|o| o.paths.push(o.paths[0].clone()),
        &|o| o.paths[0].siblings.extend(vec![[0; 32]; 1000]),
    ];
    for reshape in reshapes {
        let mut o = real.clone();
        reshape(&mut o);
        assert_eq!(v.receive(0, o), Err(OpeningRefused::Shape));
    }
    assert_eq!(v.holdings().openings, 0);
    assert_eq!(v.receive(5, real.clone()), Err(OpeningRefused::Channel));
    assert_eq!(v.receive(0, real.clone()), Ok(()));
    assert_eq!(v.receive(0, real.clone()), Err(OpeningRefused::Repeated));
    let mut results: Vec<_> = garbled.into_iter().map(|o| v.receive(0, o)).collect();
    assert_eq!(results.pop(), Some(Err(OpeningRefused::Full)));
    assert!(results.iter().all(|r| r.is_ok()));
    assert_eq!(v.holdings().openings, INBOX_PER_DEALER);
    // Nothing of an opening is printed but its size.
    let shown = format!("{real:?}");
    assert!(
        shown.contains("dealer: 0, to: 1") && !shown.contains(&real.shares[0].to_string()),
        "{shown}"
    );
}
