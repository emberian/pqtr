//! Each `upon` rule at the edge of its condition: what is just enough fires
//! it, and what lacks any one part does not.
use pqtr_bft::machine::*;
use pqtr_bft::roster::{Powers, RosterError, Threshold};
use pqtr_core::Hash;
use std::sync::Arc;

struct V(u8);
impl Value for V {
    fn id(&self) -> Hash {
        [self.0; 32]
    }
}
const A: Hash = [1; 32];
const B: Hash = [2; 32];
/// valid(v) is false for this one.
const BAD: Hash = [9; 32];
use Kind::{Precommit, Prevote};

struct M(Machine<V, ()>);

fn ok(v: &V) -> bool {
    v.0 != 9
}

/// Seat 0 of four at height 0: the proposer of rounds 0, 4, ...
fn at(rule: LockRule, seat: u32) -> M {
    with(rule, seat, Powers::equal(4).unwrap(), Limits::NONE)
}

fn with(rule: LockRule, seat: u32, powers: Powers, limits: Limits) -> M {
    let params = Params {
        powers: Arc::new(powers),
        height: 0,
        seat: Some(seat),
        rule,
        limits,
    };
    M(Machine::new(params, Log::default()))
}

fn alg(seat: u32) -> M {
    let mut m = at(LockRule::Algorithm1, seat);
    m.fire(Rule::Start);
    m
}

impl M {
    fn prop(&mut self, round: u32, v: Hash, vr: Option<u32>) -> Result<bool, LogError> {
        let value = Arc::new(V(v[0]));
        self.0.receive_proposal(
            round,
            Prop {
                value,
                id: v,
                valid_round: vr,
            },
        )
    }
    fn votes(&mut self, k: Kind, round: u32, seats: &[u32], v: Option<Hash>) {
        for s in seats {
            self.0.receive_vote(k, round, *s, v, (), false).unwrap();
        }
    }
    fn can(&self, r: Rule) -> bool {
        let can = self.0.guard(r, &ok);
        // What the driver is offered is what the guards allow.
        if !matches!(r, Rule::Timeout { .. }) {
            assert_eq!(self.0.enabled(&ok).contains(&r), can, "{r:?}");
        }
        can
    }
    fn fire(&mut self, r: Rule) -> Vec<Effect> {
        assert!(self.can(r), "{r:?}");
        self.0.fire(r, &ok).unwrap()
    }
    fn refuse(&mut self, r: Rule) {
        assert!(!self.can(r), "{r:?}");
        let before = self.0.control.clone();
        assert_eq!(self.0.fire(r, &ok), None);
        let mut after = self.0.control.clone();
        after.timers = before.timers.clone();
        assert_eq!(after, before);
    }
    fn put(&mut self, round: u32, step: Step) {
        self.0.control.round = round;
        self.0.control.step = step;
        for t in [Timer::Propose, Timer::Prevote, Timer::Precommit] {
            self.0.control.timers.insert((t, round));
        }
    }
    fn c(&mut self) -> &mut Control {
        &mut self.0.control
    }
}

fn voted(kind: Kind, round: u32, id: Option<Hash>) -> Vec<Effect> {
    vec![Effect::Vote { kind, round, id }]
}

fn timeout(timer: Timer, round: u32) -> Rule {
    Rule::Timeout { timer, round }
}

#[test]
fn line_11_start_round() {
    let mut m = at(LockRule::Algorithm1, 0);
    m.prop(0, A, None).unwrap();
    m.refuse(Rule::L22 { id: A });
    let fresh = Effect::Propose {
        round: 0,
        value: None,
        valid_round: None,
    };
    assert_eq!(m.fire(Rule::Start), [fresh]);
    m.refuse(Rule::Start);
    let mut m = at(LockRule::Algorithm1, 1);
    let timer = Effect::Schedule {
        timer: Timer::Propose,
        round: 0,
    };
    assert_eq!(m.fire(Rule::Start), [timer]);
    // Line 16: the proposer of a later round proposes its valid value, and
    // the lock stays.
    let mut m = alg(1);
    m.put(0, Step::Precommit);
    m.c().valid = Some((0, A));
    m.c().locked = Some((0, B));
    let again = Effect::Propose {
        round: 1,
        value: Some(A),
        valid_round: Some(0),
    };
    assert_eq!(m.fire(timeout(Timer::Precommit, 0)), [again]);
    assert_eq!((m.c().round, m.c().step), (1, Step::Propose));
    assert_eq!(m.c().locked, Some((0, B)));
}

#[test]
fn line_22() {
    let rule = Rule::L22 { id: A };
    let mut m = alg(1);
    m.refuse(rule);
    m.prop(1, A, None).unwrap();
    m.refuse(rule);
    m.prop(0, A, Some(0)).unwrap();
    m.refuse(rule);
    m.prop(0, A, None).unwrap();
    assert_eq!(m.fire(rule), voted(Prevote, 0, Some(A)));
    assert_eq!(m.c().step, Step::Prevote);
    m.refuse(rule);
    for (locked, vote) in [(A, Some(A)), (B, None)] {
        let mut m = alg(1);
        m.put(2, Step::Propose);
        m.prop(2, A, None).unwrap();
        m.c().locked = Some((0, locked));
        assert_eq!(m.fire(rule), voted(Prevote, 2, vote));
    }
    let mut m = alg(1);
    m.prop(0, BAD, None).unwrap();
    assert_eq!(m.fire(Rule::L22 { id: BAD }), voted(Prevote, 0, None));
}

#[test]
fn line_28() {
    let rule = Rule::L28 { id: A, vr: 1 };
    let mut m = alg(1);
    m.put(2, Step::Propose);
    m.prop(2, A, Some(1)).unwrap();
    m.votes(Prevote, 1, &[0, 2], Some(A));
    m.votes(Prevote, 1, &[3], Some(B));
    m.votes(Prevote, 0, &[3], Some(A));
    m.votes(Precommit, 1, &[3], Some(A));
    m.refuse(rule);
    m.votes(Prevote, 1, &[3], Some(A));
    m.refuse(Rule::L28 { id: A, vr: 0 });
    // B has its quorum there, and is not proposed.
    m.votes(Prevote, 1, &[0, 2], Some(B));
    m.refuse(Rule::L28 { id: B, vr: 1 });
    m.refuse(Rule::L22 { id: A });
    for (locked, vote) in [
        (None, Some(A)),
        (Some((0, B)), Some(A)),
        (Some((1, B)), Some(A)),
        (Some((2, B)), None),
        (Some((2, A)), Some(A)),
    ] {
        m.put(2, Step::Propose);
        m.c().locked = locked;
        assert_eq!(m.fire(rule), voted(Prevote, 2, vote));
        m.refuse(rule);
    }
    // vr < round.
    let mut m = alg(1);
    m.put(1, Step::Propose);
    m.prop(1, A, Some(1)).unwrap();
    m.votes(Prevote, 1, &[0, 2, 3], Some(A));
    m.refuse(rule);
    let mut m = alg(1);
    m.put(2, Step::Propose);
    m.prop(2, BAD, Some(1)).unwrap();
    m.votes(Prevote, 1, &[0, 2, 3], Some(BAD));
    assert_eq!(
        m.fire(Rule::L28 { id: BAD, vr: 1 }),
        voted(Prevote, 2, None)
    );
}

#[test]
fn line_34() {
    let mut m = alg(1);
    m.put(0, Step::Prevote);
    m.votes(Prevote, 0, &[0], Some(A));
    m.votes(Prevote, 0, &[2], None);
    m.votes(Prevote, 0, &[2], Some(B));
    m.votes(Prevote, 1, &[3], None);
    m.votes(Precommit, 0, &[3], None);
    m.refuse(Rule::L34);
    m.votes(Prevote, 0, &[3], Some(B));
    m.c().step = Step::Propose;
    m.refuse(Rule::L34);
    m.c().step = Step::Prevote;
    let timer = Effect::Schedule {
        timer: Timer::Prevote,
        round: 0,
    };
    assert_eq!(m.fire(Rule::L34), [timer]);
    m.refuse(Rule::L34);
}

#[test]
fn line_36() {
    let rule = Rule::L36 { id: A };
    let ready = || {
        let mut m = alg(1);
        m.put(1, Step::Prevote);
        m.prop(1, A, Some(0)).unwrap();
        m.votes(Prevote, 1, &[0, 2, 3], Some(A));
        m
    };
    let mut m = ready();
    assert_eq!(m.fire(rule), voted(Precommit, 1, Some(A)));
    assert_eq!((m.c().locked, m.c().valid), (Some((1, A)), Some((1, A))));
    assert_eq!(m.c().step, Step::Precommit);
    // For the first time only.
    m.c().step = Step::Prevote;
    m.refuse(rule);
    // After a nil precommit it still sets the valid value, and no lock.
    let mut m = ready();
    m.c().step = Step::Precommit;
    m.c().locked = Some((0, B));
    assert_eq!(m.fire(rule), []);
    assert_eq!((m.c().locked, m.c().valid), (Some((0, B)), Some((1, A))));
    let mut m = ready();
    m.c().step = Step::Propose;
    m.refuse(rule);
    // A quorum, of prevotes, of this round, for this value, with a valid
    // proposal of this round.
    let mut m = alg(1);
    m.put(1, Step::Prevote);
    m.prop(0, A, None).unwrap();
    m.votes(Prevote, 1, &[0, 2, 3], Some(A));
    m.refuse(rule);
    m.prop(1, A, None).unwrap();
    assert!(m.can(rule));
    let mut m = alg(1);
    m.put(1, Step::Prevote);
    m.prop(1, A, None).unwrap();
    m.votes(Prevote, 1, &[0, 2], Some(A));
    m.votes(Prevote, 1, &[3], Some(B));
    m.votes(Prevote, 0, &[3], Some(A));
    m.votes(Precommit, 1, &[3], Some(A));
    m.refuse(rule);
    let mut m = alg(1);
    m.put(1, Step::Prevote);
    m.prop(1, BAD, None).unwrap();
    m.votes(Prevote, 1, &[0, 2, 3], Some(BAD));
    m.refuse(Rule::L36 { id: BAD });
}

#[test]
fn line_44() {
    let mut m = alg(1);
    m.put(1, Step::Prevote);
    m.c().locked = Some((0, A));
    m.votes(Prevote, 1, &[0, 2], None);
    m.votes(Prevote, 1, &[3], Some(A));
    m.votes(Prevote, 0, &[3], None);
    m.refuse(Rule::L44);
    m.votes(Prevote, 1, &[3], None);
    for step in [Step::Propose, Step::Precommit] {
        m.c().step = step;
        m.refuse(Rule::L44);
    }
    m.c().step = Step::Prevote;
    assert_eq!(m.fire(Rule::L44), voted(Precommit, 1, None));
    assert_eq!(m.c().locked, Some((0, A)));
}

#[test]
fn line_47() {
    let mut m = alg(1);
    m.votes(Precommit, 0, &[0], Some(A));
    m.votes(Precommit, 0, &[2], None);
    m.votes(Precommit, 1, &[3], None);
    m.votes(Prevote, 0, &[3], None);
    m.refuse(Rule::L47);
    m.votes(Precommit, 0, &[3], Some(B));
    // In any step.
    let timer = Effect::Schedule {
        timer: Timer::Precommit,
        round: 0,
    };
    assert_eq!(m.fire(Rule::L47), [timer]);
    m.refuse(Rule::L47);
}

#[test]
fn line_49() {
    let rule = Rule::L49 { round: 1, id: A };
    // The round may be past, present or to come.
    for now in 0..3 {
        let mut m = alg(1);
        m.put(now, Step::Propose);
        m.prop(1, B, None).unwrap();
        m.prop(1, A, Some(0)).unwrap();
        m.votes(Precommit, 1, &[0, 2], Some(A));
        m.votes(Precommit, 1, &[3], None);
        m.votes(Precommit, 0, &[3], Some(A));
        m.votes(Prevote, 1, &[3], Some(A));
        m.refuse(rule);
        m.votes(Precommit, 1, &[3], Some(A));
        m.refuse(Rule::L49 { round: 1, id: B });
        assert_eq!(m.fire(rule), [Effect::Decide { round: 1, id: A }]);
        // A decided process does nothing more at this height.
        assert!(m.0.enabled(&ok).is_empty());
        m.refuse(rule);
        m.refuse(timeout(Timer::Precommit, now));
    }
    let mut m = alg(1);
    m.prop(0, A, None).unwrap();
    m.votes(Precommit, 1, &[0, 2, 3], Some(A));
    m.refuse(rule);
    m.prop(1, BAD, None).unwrap();
    m.votes(Precommit, 1, &[0, 2, 3], Some(BAD));
    m.refuse(Rule::L49 { round: 1, id: BAD });
    // One that only watches decides too, and does nothing else.
    let mut m = alg(1);
    m.0.params.seat = None;
    m.prop(1, A, None).unwrap();
    m.votes(Prevote, 1, &[0, 2, 3], Some(A));
    m.votes(Precommit, 1, &[0, 2, 3], Some(A));
    assert_eq!(m.0.enabled(&ok), [rule]);
}

#[test]
fn line_55() {
    let rule = Rule::L55 { round: 2 };
    let mut m = alg(1);
    m.c().locked = Some((0, A));
    m.votes(Prevote, 2, &[3], None);
    m.votes(Precommit, 2, &[3], None);
    m.votes(Prevote, 1, &[0], None);
    m.refuse(rule);
    m.refuse(Rule::L55 { round: 1 });
    // The round's proposer (seat 2) counts by its proposal.
    m.prop(2, A, None).unwrap();
    m.put(0, Step::Precommit);
    assert_eq!(m.fire(rule).len(), 1);
    assert_eq!((m.c().round, m.c().step), (2, Step::Propose));
    assert_eq!(m.c().locked, Some((0, A)));
    // Never to the same round or back.
    m.refuse(rule);
    m.c().round = 3;
    m.refuse(rule);
    // A seat's prevote and another's precommit are f + 1 as well.
    let mut m = alg(1);
    m.votes(Prevote, 5, &[3], None);
    m.votes(Precommit, 5, &[0], Some(B));
    assert!(m.can(Rule::L55 { round: 5 }));
}

#[test]
fn lines_57_61_65() {
    let mut m = alg(1);
    m.put(2, Step::Propose);
    m.c().locked = Some((0, A));
    m.refuse(timeout(Timer::Propose, 1));
    m.refuse(timeout(Timer::Prevote, 2));
    m.put(2, Step::Propose);
    assert_eq!(m.fire(timeout(Timer::Propose, 2)), voted(Prevote, 2, None));
    m.put(2, Step::Prevote);
    m.refuse(timeout(Timer::Propose, 2));
    m.refuse(timeout(Timer::Prevote, 1));
    assert_eq!(
        m.fire(timeout(Timer::Prevote, 2)),
        voted(Precommit, 2, None)
    );
    m.refuse(timeout(Timer::Prevote, 2));
    m.put(2, Step::Precommit);
    m.c().timers.insert((Timer::Precommit, 1));
    m.refuse(timeout(Timer::Precommit, 1));
    for step in [Step::Propose, Step::Prevote, Step::Precommit] {
        m.put(2, step);
        m.fire(timeout(Timer::Precommit, 2));
        assert_eq!((m.c().round, m.c().step), (3, Step::Propose));
    }
    // A timer that was not set does not run out, and one runs out once.
    let mut m = alg(1);
    assert!(!m.can(timeout(Timer::Precommit, 0)));
    m.fire(timeout(Timer::Propose, 0));
    m.c().step = Step::Propose;
    assert!(!m.can(timeout(Timer::Propose, 0)));
}

#[test]
fn comet_prevote_and_unlock() {
    let v038 = || {
        let mut m = at(LockRule::CometV038, 1);
        m.fire(Rule::Start);
        m.put(3, Step::Propose);
        m
    };
    // Locked: the locked value, on any proposal and on a timeout.
    let mut m = v038();
    m.c().locked = Some((1, A));
    m.prop(3, B, Some(2)).unwrap();
    assert!(!m.can(Rule::L28 { id: B, vr: 2 }));
    assert_eq!(m.fire(Rule::L22 { id: B }), voted(Prevote, 3, Some(A)));
    let mut m = v038();
    m.c().locked = Some((1, A));
    assert_eq!(
        m.fire(timeout(Timer::Propose, 3)),
        voted(Prevote, 3, Some(A))
    );
    // Unlocked: the proposal, whatever its valid round.
    let mut m = v038();
    m.prop(3, B, Some(2)).unwrap();
    assert_eq!(m.fire(Rule::L22 { id: B }), voted(Prevote, 3, Some(B)));
    // Unlock on a quorum for another value or nil, after the lock and not
    // after the present round.
    for (round, to, can) in [
        (1, Some(B), false),
        (2, Some(A), false),
        (2, Some(B), true),
        (3, None, true),
        (4, None, false),
    ] {
        let mut m = v038();
        m.c().locked = Some((1, A));
        m.votes(Prevote, round, &[0, 2], to);
        let rule = Rule::Unlock { round, to };
        assert!(!m.can(rule));
        m.votes(Prevote, round, &[3], to);
        assert_eq!(m.can(rule), can, "{rule:?}");
        if can {
            assert_eq!(m.fire(rule), []);
            assert_eq!(m.c().locked, None);
        }
        m.0.params.rule = LockRule::Algorithm1;
        m.c().locked = Some((1, A));
        assert!(!m.can(rule));
        m.0.params.rule = LockRule::CometV1;
        assert!(!m.can(rule));
    }
    // Line 44 unlocks.
    let mut m = v038();
    m.put(3, Step::Prevote);
    m.c().locked = Some((3, A));
    m.votes(Prevote, 3, &[0, 2, 3], None);
    assert_eq!(m.fire(Rule::L44), voted(Precommit, 3, None));
    assert_eq!(m.c().locked, None);
    // The locked value is relocked without its proposal in this round.
    let mut m = v038();
    m.put(3, Step::Prevote);
    m.c().locked = Some((1, A));
    m.votes(Prevote, 3, &[0, 2, 3], Some(A));
    assert_eq!(m.fire(Rule::L36 { id: A }), voted(Precommit, 3, Some(A)));
    assert_eq!((m.c().locked, m.c().valid), (Some((3, A)), None));
}

#[test]
fn comet_skip_and_early_precommit() {
    for rule in [LockRule::CometV038, LockRule::CometV1] {
        let mut m = at(rule, 1);
        m.fire(Rule::Start);
        let skip = Rule::L55 { round: 2 };
        m.votes(Prevote, 2, &[0, 2], None);
        m.votes(Precommit, 2, &[3], None);
        m.refuse(skip);
        m.votes(Precommit, 2, &[0, 2], Some(A));
        assert!(m.can(skip));
        // From the propose step only after a quorum of precommits for one
        // thing.
        let mut m = at(rule, 1);
        m.fire(Rule::Start);
        m.prop(0, A, None).unwrap();
        m.votes(Prevote, 0, &[0, 2, 3], Some(A));
        m.votes(Precommit, 0, &[0, 2], None);
        m.votes(Precommit, 0, &[3], Some(A));
        m.refuse(Rule::L36 { id: A });
        m.votes(Precommit, 0, &[3], None);
        m.fire(Rule::L36 { id: A });
        assert_eq!(m.c().step, Step::Precommit);
        let mut m = alg(1);
        m.prop(0, A, None).unwrap();
        m.votes(Prevote, 0, &[0, 2, 3], Some(A));
        m.votes(Precommit, 0, &[0, 2, 3], None);
        m.refuse(Rule::L36 { id: A });
    }
}

#[test]
fn powers() {
    assert_eq!(Powers::new(vec![], None), Err(RosterError::Empty));
    assert_eq!(Powers::new(vec![1, 0], None), Err(RosterError::ZeroPower));
    assert_eq!(
        Powers::new(vec![u64::MAX, 1], None),
        Err(RosterError::TooLarge)
    );
    assert_eq!(Powers::new(vec![1; 6], Some(2)), Err(RosterError::Faults));
    for n in 1..40u64 {
        let p = Powers::equal(n as usize).unwrap();
        let (f, q) = (p.faults(), p.quorum());
        assert!(3 * f < n && 3 * (f + 1) >= n);
        assert!(2 * q - n > f && q <= n - f);
        assert!(3 * q > 2 * n && 3 * (q - 1) <= 2 * n);
        assert_eq!(Threshold::Plus(1).of(&p), (q + 1).min(n));
        assert_eq!(Threshold::All.of(&p), n);
    }
    // A rule that asks for two thirds overrides a roster that claims a
    // small F only upwards.
    let p = Powers::new(vec![1; 10], Some(1)).unwrap();
    assert_eq!((p.quorum(), Threshold::TwoThirds.of(&p)), (9, 9));
    // Weights: seat 0 has 4 of 10, F = 3, quorum 7.
    let p = Powers::new(vec![4, 1, 1, 1, 1, 1, 1], None).unwrap();
    let mut m = with(LockRule::Algorithm1, 1, p, Limits::NONE);
    m.fire(Rule::Start);
    m.prop(0, A, None).unwrap();
    m.votes(Precommit, 0, &[1, 2, 3, 4, 5, 6], Some(A));
    let rule = Rule::L49 { round: 0, id: A };
    m.refuse(rule);
    m.votes(Prevote, 1, &[2, 3, 4], None);
    m.refuse(Rule::L55 { round: 1 });
    m.votes(Prevote, 1, &[0], None);
    assert!(m.can(Rule::L55 { round: 1 }));
    m.votes(Precommit, 0, &[0], Some(A));
    assert!(m.can(rule));
    let order: Vec<u32> = (0..5).map(|r| m.0.params.powers.proposer(5, r)).collect();
    assert_eq!(order, [5, 6, 0, 1, 2]);
}

#[test]
fn the_log_keeps_what_the_limits_say() {
    let limits = Limits {
        round_window: 2,
        far_rounds: 2,
        values: 2,
        proposals: 2,
    };
    let four = Powers::equal(4).unwrap();
    let mut m = with(LockRule::Algorithm1, 1, four, limits);
    m.fire(Rule::Start);
    let vote = |m: &mut M, r, s, v, certified| {
        m.0.receive_vote(Prevote, r, s, Some([v; 32]), (), certified)
    };
    assert_eq!(vote(&mut m, 0, 4, 1, true), Err(LogError::Seat));
    assert_eq!(vote(&mut m, 0, 3, 1, false), Ok(true));
    assert_eq!(vote(&mut m, 0, 3, 1, false), Ok(false));
    assert_eq!(vote(&mut m, 0, 3, 2, false), Ok(true));
    assert_eq!(vote(&mut m, 0, 3, 3, false), Err(LogError::Votes));
    assert_eq!(vote(&mut m, 0, 3, 3, true), Ok(true));
    // Proposals: two, then only one that more than F voted for.
    m.prop(1, [1; 32], None).unwrap();
    m.prop(1, [2; 32], None).unwrap();
    assert_eq!(m.prop(1, [3; 32], None), Err(LogError::Proposals));
    vote(&mut m, 1, 0, 3, false).unwrap();
    assert_eq!(m.prop(1, [3; 32], None), Err(LogError::Proposals));
    vote(&mut m, 1, 2, 3, false).unwrap();
    assert_eq!(m.prop(1, [3; 32], None), Ok(true));
    assert_eq!(m.prop(1, [3; 32], Some(0)), Ok(true));
    assert_eq!(m.prop(1, [3; 32], Some(7)), Err(LogError::Proposals));
    // Far rounds: each seat's latest two, and the round skip still works.
    // Seat 2 leads rounds 10 and 14.
    vote(&mut m, 10, 0, 1, false).unwrap();
    m.prop(10, A, None).unwrap();
    for r in [11, 12] {
        vote(&mut m, r, 0, 1, false).unwrap();
    }
    assert_eq!(vote(&mut m, 9, 0, 1, false), Err(LogError::Round));
    vote(&mut m, 10, 3, 1, false).unwrap();
    // Seat 0's messages have not displaced seat 2's proposal; its own later
    // ones do.
    vote(&mut m, 13, 0, 1, false).unwrap();
    assert_eq!(m.0.log.proposals(10).len(), 1);
    assert!(m.can(Rule::L55 { round: 10 }));
    assert!(!m.can(Rule::L55 { round: 12 }));
    vote(&mut m, 14, 2, 1, false).unwrap();
    vote(&mut m, 15, 2, 1, false).unwrap();
    assert_eq!(m.0.log.proposals(10).len(), 0);
    assert!(!m.can(Rule::L55 { round: 10 }));
    vote(&mut m, 12, 3, 1, false).unwrap();
    assert!(m.can(Rule::L55 { round: 12 }));
}

/// The audit's BFT-1 at the log. A proposer that signs many valid rounds for
/// one value, or many values, fills the round's places; the proposal whose
/// valid round has a quorum of prevotes for its value (what L28 needs) still
/// gets in, after its polka has been logged.
#[test]
fn a_proposal_with_its_polka_passes_the_caps() {
    let mut m = with(
        LockRule::Algorithm1,
        1,
        Powers::equal(4).unwrap(),
        Limits::default(),
    );
    m.fire(Rule::Start);
    let cap = Limits::default().proposals;
    // Round 1's proposer (seat 2 at height 0) floods it.
    for vr in 0..cap as u32 {
        m.prop(5, A, Some(vr + 1)).unwrap();
    }
    assert_eq!(m.prop(5, A, Some(9)), Err(LogError::Proposals));
    for v in 3..3 + cap as u8 {
        m.prop(6, [v; 32], None).unwrap();
    }
    assert_eq!(m.prop(6, B, Some(0)), Err(LogError::Proposals));
    // Without a polka at the valid round nothing changes; with one it gets in.
    m.votes(Prevote, 0, &[0, 3], Some(A));
    assert_eq!(m.prop(5, A, Some(0)), Err(LogError::Proposals));
    m.votes(Prevote, 0, &[2], Some(A));
    assert_eq!(m.prop(5, A, Some(0)), Ok(true));
    m.votes(Prevote, 0, &[0, 2, 3], Some(B));
    assert_eq!(m.prop(6, B, Some(0)), Ok(true));
    // A valid round that is not below the round justifies nothing.
    m.votes(Prevote, 7, &[0, 2, 3], Some(A));
    assert_eq!(m.prop(6, A, Some(7)), Err(LogError::Proposals));
}

/// The audit's BFT-2. A seat that has filled its places for far rounds with
/// the highest rounds there are cannot keep its prevote out of a polka: a
/// vote that comes with a quorum takes no place.
#[test]
fn a_certified_vote_takes_no_far_place() {
    let limits = Limits::default();
    let mut m = with(LockRule::Algorithm1, 1, Powers::equal(4).unwrap(), limits);
    m.fire(Rule::Start);
    for k in 0..limits.far_rounds as u32 {
        m.0.receive_vote(Prevote, u32::MAX - k, 3, Some(B), (), false)
            .unwrap();
    }
    let far = limits.round_window + 5;
    assert_eq!(
        m.0.receive_vote(Prevote, far, 3, Some(A), (), false),
        Err(LogError::Round)
    );
    for s in [0, 2, 3] {
        assert_eq!(
            m.0.receive_vote(Prevote, far, s, Some(A), (), true),
            Ok(true)
        );
    }
    assert!(m.0.log.power(&m.0.params.powers, Prevote, far, Some(A)) >= 3);
}

/// The audit's BFT-3, under CometBFT v0.38's unlock. Seat 1 is locked on A
/// from round 0. In round 1 seat 3 signs prevotes for two other values first,
/// then nil; seats 0 and 2 prevote nil. The nil prevotes of 0, 2 and 3 are a
/// quorum, and the lock goes: a nil vote is not held to the cap on values.
#[test]
fn a_nil_vote_passes_the_cap_on_values() {
    let mut m = with(
        LockRule::CometV038,
        1,
        Powers::equal(4).unwrap(),
        Limits::default(),
    );
    m.fire(Rule::Start);
    m.prop(0, A, None).unwrap();
    m.votes(Prevote, 0, &[0, 2, 3], Some(A));
    m.fire(Rule::L22 { id: A });
    m.fire(Rule::L36 { id: A });
    assert_eq!(m.0.control.locked, Some((0, A)));
    m.votes(Precommit, 0, &[0, 2, 3], None);
    m.fire(Rule::L47);
    m.fire(Rule::Timeout {
        timer: Timer::Precommit,
        round: 0,
    });
    assert_eq!(m.0.control.round, 1);
    m.votes(Prevote, 1, &[3], Some([5; 32]));
    m.votes(Prevote, 1, &[3], Some([6; 32]));
    assert_eq!(
        m.0.receive_vote(Prevote, 1, 3, Some([7; 32]), (), false),
        Err(LogError::Votes)
    );
    m.votes(Prevote, 1, &[0, 2, 3], None);
    m.fire(Rule::Unlock { round: 1, to: None });
    assert_eq!(m.0.control.locked, None);
    // Nor does a nil vote take one of the places for values.
    m.votes(Prevote, 2, &[0], None);
    m.votes(Prevote, 2, &[0], Some([5; 32]));
    m.votes(Prevote, 2, &[0], Some([6; 32]));
}
