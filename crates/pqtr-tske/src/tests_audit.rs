//! Regressions from the first cold audit of this crate: which dealer sets
//! `Setup` admits, the private inbox, the board's size limits. The audit's
//! consensus and release rows are in `tests_app`, or went with the crate's
//! own consensus node to `pqtr-bft`.
use crate::dkg::*;
use crate::field::add;
use crate::params::*;
use crate::release::*;
use crate::sim::*;
use crate::tests::*;
use crate::validator::{INBOX_PER_DEALER, Validator};
use pqtr_core::keccak;
use pqtr_core::merkle::Path;
use std::collections::BTreeMap;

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
    let mut board = Board::new(&setup);
    for v in vals.iter_mut() {
        assert!(post(&mut board, &world, v.commit().unwrap()));
    }
    board.beacon1 = keccak(&[b"beacon1", tag.as_bytes()]);
    let public = Public::after_commit(&setup, &board);
    for v in vals.iter_mut() {
        assert!(post(&mut board, &world, v.deal(&public).unwrap()));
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
                assert!(post(&mut self.board, &self.world, p));
            }
        }
        for v in self.vals.iter_mut() {
            if let Some(p) = v.answer(&self.board, &self.public) {
                assert!(post(&mut self.board, &self.world, p));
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
        &world.keys,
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
    let admitted = |body: Body| {
        let p = Post { from: 1, body };
        Board::new(setup).post_alone(setup, p, &world.keys[1])
    };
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
        t: vec![vec![[0; N]; K]],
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
        t: vec![vec![[0; N]; K]; slots],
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
        t: vec![vec![[0; N]; K]],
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
        &world.keys,
        world.honest_except("audit-combine", &[]),
        &mut Silent,
        beacons("audit-combine"),
    )
    .unwrap();
    let shares_of = |out: &mut Outcome, slot: usize| -> BTreeMap<Seat, Vec<u32>> {
        release_all(out, slot)
            .into_iter()
            .map(|(seat, s)| (seat, s.share.clone()))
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
