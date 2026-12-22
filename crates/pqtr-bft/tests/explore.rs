//! Every schedule of a short run: n = 4, one corrupt seat, two values.
//!
//! No guard of the algorithm asks for the absence of a message, so what a
//! process can do after receiving some set of messages it can do in a state
//! where it reads the set of all messages sent; and it never has to do
//! anything. The search therefore keeps no received sets: a state is the
//! three honest processes' variables and what they have sent, the corrupt
//! seat's votes and proposals of every kind are there from the start, and
//! the successors are all enabled rules and all set timers of the real
//! `Machine`. That covers every order of delivery, delay and timeout.
use pqtr_bft::machine::*;
use pqtr_bft::roster::Powers;
use pqtr_core::Hash;
use std::collections::{BTreeSet, HashSet};
use std::hash::{DefaultHasher, Hash as _, Hasher};
use std::sync::Arc;

struct V(u8);
impl Value for V {
    fn id(&self) -> Hash {
        id(self.0)
    }
}
fn id(v: u8) -> Hash {
    [v; 32]
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct State {
    control: [Control; 3],
    votes: BTreeSet<(Kind, u32, u32, Option<Hash>)>,
    proposals: BTreeSet<(u32, Hash, Option<u32>)>,
}

struct Search {
    rule: LockRule,
    /// Rounds 0 to `last`.
    last: u32,
    /// proposer(h, r) = (h + r) mod 4; the corrupt seat is 3.
    height: u64,
    /// What each honest seat proposes when it has no valid value.
    fresh: [u8; 3],
}

impl Search {
    fn machine(&self, s: &State) -> Machine<V, ()> {
        let powers = Arc::new(Powers::equal(4).unwrap());
        let params = Params {
            powers: powers.clone(),
            height: self.height,
            seat: Some(0),
            rule: self.rule,
            limits: Limits::NONE,
        };
        let mut m = Machine::new(params, Log::default());
        let prop = |v: Hash, valid_round| Prop {
            value: Arc::new(V(v[0])),
            id: v,
            valid_round,
        };
        for r in 0..=self.last {
            for v in [None, Some(id(1)), Some(id(2))] {
                for k in [Kind::Prevote, Kind::Precommit] {
                    m.receive_vote(k, r, 3, v, (), false).unwrap();
                }
            }
            if powers.proposer(self.height, r) == 3 {
                for v in [id(1), id(2)] {
                    for vr in std::iter::once(None).chain((0..r).map(Some)) {
                        m.receive_proposal(r, prop(v, vr)).unwrap();
                    }
                }
            }
        }
        for (k, r, p, v) in &s.votes {
            m.receive_vote(*k, *r, *p, *v, (), false).unwrap();
        }
        for (r, v, vr) in &s.proposals {
            m.receive_proposal(*r, prop(*v, *vr)).unwrap();
        }
        m
    }

    fn successors(&self, s: &State) -> Vec<State> {
        let mut m = self.machine(s);
        let mut out = vec![];
        let ok = |_: &V| true;
        for p in 0..3u32 {
            let c = &s.control[p as usize];
            m.params.seat = Some(p);
            m.control = c.clone();
            let mut rules = m.enabled(&ok);
            // Setting a timer sends nothing and rules nothing out: do it as
            // soon as possible, alone.
            let timer = |r: &&Rule| matches!(r, Rule::L34 | Rule::L47);
            let first = rules.iter().find(timer).copied();
            if first.is_none() {
                let timers = c.timers.iter();
                rules.extend(timers.map(|(timer, round)| Rule::Timeout {
                    timer: *timer,
                    round: *round,
                }));
            }
            for rule in first.map_or(rules, |r| vec![r]) {
                m.control = c.clone();
                let Some(effects) = m.fire(rule, &ok) else {
                    continue;
                };
                if m.control.round > self.last {
                    continue;
                }
                let mut next = s.clone();
                for e in effects {
                    match e {
                        Effect::Vote { kind, round, id } => {
                            next.votes.insert((kind, round, p, id));
                        }
                        Effect::Propose {
                            round,
                            value,
                            valid_round,
                        } => {
                            let v = value.unwrap_or(id(self.fresh[p as usize]));
                            next.proposals.insert((round, v, valid_round));
                        }
                        Effect::Schedule { .. } | Effect::Decide { .. } => {}
                    }
                }
                // Timers and once-only rules of past rounds do nothing.
                let mut c = m.control.clone();
                let now = c.round;
                c.timers.retain(|t| t.1 == now);
                c.once.retain(|t| t.1 == now);
                next.control[p as usize] = c;
                out.push(next);
                if first.is_some() {
                    return out;
                }
            }
        }
        out
    }

    /// Agreement; the locking property; a quorum behind every lock.
    fn check(&self, s: &State) {
        let decided: BTreeSet<Hash> = s
            .control
            .iter()
            .filter_map(|c| c.decision.map(|d| d.1))
            .collect();
        assert!(decided.len() <= 1, "two decisions");
        for r in 0..=self.last {
            for v in [id(1), id(2)] {
                let of = |k| {
                    let all = s.votes.iter();
                    all.filter(|x| (x.0, x.1, x.3) == (k, r, Some(v))).count()
                };
                let locks = of(Kind::Precommit);
                assert!(
                    locks == 0 || of(Kind::Prevote) >= 2,
                    "a lock without its quorum"
                );
                assert!(
                    locks < 2 || decided.iter().all(|d| *d == v),
                    "more than f locks on a value that lost"
                );
            }
        }
        let twice = |k| {
            let seats: Vec<_> = s
                .votes
                .iter()
                .filter(|x| x.0 == k)
                .map(|x| (x.1, x.2))
                .collect();
            seats.len() != seats.iter().collect::<BTreeSet<_>>().len()
        };
        assert!(
            !twice(Kind::Prevote) && !twice(Kind::Precommit),
            "an honest double vote"
        );
    }

    /// Returns the number of states and of states with a decision.
    fn run(&self) -> (usize, usize) {
        let start = State {
            control: Default::default(),
            votes: BTreeSet::new(),
            proposals: BTreeSet::new(),
        };
        // A state is remembered by 128 bits of hash.
        let mark = |s: &State| {
            let half = |salt: u8| {
                let mut h = DefaultHasher::new();
                (salt, s).hash(&mut h);
                h.finish()
            };
            (half(0), half(1))
        };
        let mut seen = HashSet::from([mark(&start)]);
        let mut stack = vec![start];
        let mut decided = 0;
        while let Some(s) = stack.pop() {
            self.check(&s);
            decided += usize::from(s.control.iter().any(|c| c.decision.is_some()));
            for t in self.successors(&s) {
                if seen.insert(mark(&t)) {
                    stack.push(t);
                }
            }
        }
        (seen.len(), decided)
    }
}

fn explore(rule: LockRule, height: u64) {
    let search = Search {
        rule,
        last: 1,
        height,
        fresh: [1, 2, 1],
    };
    let (states, decided) = search.run();
    eprintln!(
        "states {states}, {decided} with a decision: {rule:?}, seat {} first",
        height % 4
    );
    assert!(decided > 0);
}

// Two rounds. The corrupt seat leads none of them, round 1, or round 0.
macro_rules! two_rounds {
    ($($name:ident $rule:ident $height:literal)*) => {
        $(#[test] fn $name() { explore(LockRule::$rule, $height) })*
    };
}
two_rounds! {
    every_schedule_algorithm1_0 Algorithm1 0
    every_schedule_algorithm1_2 Algorithm1 2
    every_schedule_algorithm1_3 Algorithm1 3
    every_schedule_comet_v038_0 CometV038 0
    every_schedule_comet_v038_2 CometV038 2
    every_schedule_comet_v038_3 CometV038 3
    every_schedule_comet_v1_0 CometV1 0
    every_schedule_comet_v1_2 CometV1 2
    every_schedule_comet_v1_3 CometV1 3
}

/// Nine rounds are too many for all schedules; random walks through the same
/// successors reach locks that move back and forth.
#[test]
fn random_walks_of_nine_rounds() {
    let mut rng = pqtr_bft::sim::Rng(1);
    for rule in [LockRule::Algorithm1, LockRule::CometV038, LockRule::CometV1] {
        let (mut decided, mut moved) = (0, 0);
        for walk in 0..1500 {
            let search = Search {
                rule,
                last: 8,
                height: walk % 4,
                fresh: [1, 2, 1],
            };
            let mut s = State {
                control: Default::default(),
                votes: BTreeSet::new(),
                proposals: BTreeSet::new(),
            };
            loop {
                let mut next = search.successors(&s);
                if next.is_empty() {
                    break;
                }
                s = next.swap_remove(rng.below(next.len()));
                search.check(&s);
            }
            decided += usize::from(s.control.iter().any(|c| c.decision.is_some()));
            let locked = |v: u8| {
                let mut all = s.votes.iter();
                all.any(|x| x.0 == Kind::Precommit && x.3 == Some(id(v)))
            };
            moved += usize::from(locked(1) && locked(2));
        }
        eprintln!("states: {rule:?}: {decided} walks decided, {moved} locked both values");
        assert!(decided > 100 && moved > 20);
    }
}
