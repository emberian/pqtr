//! pqtr-bft's `Machine` against the Tendermint models of session `Consensus_Models` (export
//! `models`, driver `runner/models.sml`).
//!
//! A seeded scheduler runs one height on n machines, with `Limits::NONE` and with tight limits
//! (`TIGHT`, below the defaults so that the caps bite): it delivers any sent
//! message to any honest process at any time, late and again; fires any enabled rule or any
//! scheduled timer; corrupts seats adaptively within F; and lets corrupt seats send proposals
//! and votes for any round and value, equivocating. Every action is an event of the model.
//!
//! - `LockRule::Algorithm1` against `astep` of `Tendermint_Alg1`: the model accepts every
//!   action, and after it the process's variables, log, timers and first-time records equal the
//!   model's. Before each rule is fired, every rule the log could match is asked of both sides
//!   (`Machine::guard` and the model), and the answers are equal.
//! - Every lock rule against the abstract models in the same run: Algorithm 1 and CometBFT v1
//!   against `wtstep` of `Tendermint_Weighted`, CometBFT v0.38 against `cstep` of
//!   `CometBFT_Model`. The loose model (`strict = False`) accepts every action and the round,
//!   step, lock and decision are equal; the strict model is run beside it.
//!
//! Under limits a message the log refuses is not delivered to the models either, and a log
//! that drops a far round's messages for later ones holds less than the model. So there the
//! comparison with Algorithm 1 is one of refinement: the variables, timers and first-time
//! records are equal, the code's log is part of the model's, and a guard the code holds the
//! model holds. The abstract models are compared as without limits.
use pqtr_bft::machine::{
    Effect, Kind, Limits, LockRule, Log, Machine, Once, Params, Prop, Rule, Step, Timer,
};
use pqtr_bft::roster::Powers;
use pqtr_conformance::{Reply, Req, Rng, Runner};
use pqtr_core::Hash;
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::sync::Arc;

const NEEDS: &[&str] = &[
    "ma_new",
    "ma_step",
    "ma_try_all",
    "ma_proc",
    "mt_new",
    "mw_step",
    "mc_step",
    "mw_proc",
    "mc_proc",
];

/// Values are 0..VALUES; BAD is the invalid one.
const VALUES: u64 = 6;
const BAD: u64 = 5;
/// Rounds stay below this; the proposer table covers them.
const ROUNDS: u32 = 9;

fn id(v: u64) -> Hash {
    let mut h = [0x5au8; 32];
    h[..8].copy_from_slice(&v.to_le_bytes());
    h
}

fn val(h: &Hash) -> u64 {
    assert_eq!(h[8..], [0x5au8; 24], "not a value's identifier");
    u64::from_le_bytes(h[..8].try_into().unwrap())
}

fn valid(v: &u64) -> bool {
    *v != BAD
}

fn oval(h: Option<Hash>) -> Option<u64> {
    h.map(|h| val(&h))
}

fn opt<T: std::fmt::Display>(x: Option<T>) -> String {
    match x {
        None => "0".into(),
        Some(x) => format!("1 {x}"),
    }
}

/// An event of the abstract models, from what a machine did.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Abs {
    Prevote(u32, Option<u64>, Option<u32>),
    Precommit(u32, Option<u64>),
    /// CometBFT's precommit of nil that drops the lock (`CPrecommitUnlock p None`).
    PrecommitUnlock(u32),
    Unlock(u32, u32, Option<u64>),
    Decide(u32, u32, u64),
    NextRound(u32, u32),
    Corrupt(u32),
    ByzPrevote(u32, u32, Option<u64>),
    ByzPrecommit(u32, u32, Option<u64>),
}

impl Abs {
    /// The request tokens in the weighted model's events (`w`) or the CometBFT model's (`c`).
    fn tokens(&self, comet: bool) -> String {
        match (self, comet) {
            (Abs::Prevote(p, Some(v), vr), false) => format!("pv {p} {v} {}", opt(*vr)),
            (Abs::Prevote(p, Some(v), _), true) => format!("pv {p} {v}"),
            (Abs::Prevote(p, None, _), _) => format!("pvn {p}"),
            (Abs::Precommit(p, Some(v)), _) => format!("pc {p} {v}"),
            (Abs::Precommit(p, None), _) => format!("pcn {p}"),
            (Abs::PrecommitUnlock(p), true) => format!("pcu {p} 0"),
            (Abs::PrecommitUnlock(p), false) => format!("pcn {p}"),
            (Abs::Unlock(p, r, x), true) => format!("unlock {p} {r} {}", opt(*x)),
            (Abs::Unlock(..), false) => unreachable!("no unlock outside CometBFT v0.38"),
            (Abs::Decide(p, r, v), _) => format!("dec {p} {r} {v}"),
            (Abs::NextRound(p, r), _) => format!("nr {p} {r}"),
            (Abs::Corrupt(p), _) => format!("cor {p}"),
            (Abs::ByzPrevote(p, r, x), _) => format!("bpv {p} {r} {}", opt(*x)),
            (Abs::ByzPrecommit(p, r, x), _) => format!("bpc {p} {r} {}", opt(*x)),
        }
    }
}

/// Below the defaults, so that a few corrupt messages meet every cap.
const TIGHT: Limits = Limits {
    round_window: 2,
    far_rounds: 2,
    values: 2,
    proposals: 2,
};

#[derive(Default, Debug)]
struct Counts {
    /// Messages the log refused under limits.
    refused: usize,
    steps: usize,
    fired: usize,
    decided: usize,
    l28: usize,
    unlocks: usize,
    skips: usize,
    timeouts: usize,
    guards: usize,
    strict_refused: usize,
    corrupt: usize,
    max_round: u32,
}

struct World {
    rule: LockRule,
    limits: Limits,
    powers: Arc<Powers>,
    weights: Vec<u64>,
    machines: Vec<Machine<u64, ()>>,
    corrupt: BTreeSet<u32>,
    props: BTreeSet<(u32, u32, u64, Option<u32>)>,
    pv: BTreeSet<(u32, u32, Option<u64>)>,
    pc: BTreeSet<(u32, u32, Option<u64>)>,
    runner: Runner,
    /// The Algorithm 1 model, for that lock rule.
    alg1: Option<i128>,
    loose: i128,
    strict: i128,
    /// The strict model refused an action once; it is no longer stepped.
    strict_off: bool,
    rng: Rng,
    trace: String,
    seed: u64,
    counts: Counts,
}

impl World {
    fn new(
        runner: Runner,
        weights: &[u64],
        height: u64,
        rule: LockRule,
        limits: Limits,
        seed: u64,
    ) -> Self {
        let powers = Arc::new(Powers::new(weights.to_vec(), None).unwrap());
        let n = weights.len() as u32;
        let machines = (0..n)
            .map(|p| {
                let params = Params {
                    powers: powers.clone(),
                    height,
                    seat: Some(p),
                    rule,
                    limits,
                };
                Machine::new(params, Log::default())
            })
            .collect();
        let mut w = Self {
            rule,
            limits,
            powers: powers.clone(),
            weights: weights.to_vec(),
            machines,
            corrupt: BTreeSet::new(),
            props: BTreeSet::new(),
            pv: BTreeSet::new(),
            pc: BTreeSet::new(),
            runner,
            alg1: None,
            loose: 0,
            strict: 0,
            strict_off: false,
            rng: Rng::new(seed),
            trace: String::new(),
            seed,
            counts: Counts::default(),
        };
        let config = w.config();
        if rule == LockRule::Algorithm1 {
            w.alg1 = Some(w.runner.ints(&format!("ma_new {config}"))[0]);
        }
        let kind = if rule == LockRule::CometV038 {
            "c"
        } else {
            "w"
        };
        w.loose = w.runner.ints(&format!("mt_new {kind} {config} 0"))[0];
        w.strict = w.runner.ints(&format!("mt_new {kind} {config} 1"))[0];
        w
    }

    fn n(&self) -> u32 {
        self.machines.len() as u32
    }

    /// `<powers> <F> <proposer of each round> <invalid values>`.
    fn config(&self) -> String {
        let h = self.machines[0].params.height;
        let pr: Vec<u32> = (0..ROUNDS + 1)
            .map(|r| self.powers.proposer(h, r))
            .collect();
        Req::new("")
            .list(&self.weights)
            .tok(self.powers.faults())
            .list(pr)
            .list([BAD])
            .as_str()
            .trim()
            .to_string()
    }

    fn comet(&self) -> bool {
        self.rule == LockRule::CometV038
    }

    fn capped(&self) -> bool {
        self.limits.far_rounds != Limits::NONE.far_rounds
    }

    fn fail(&self, what: String) -> ! {
        let tail: String = {
            let lines: Vec<&str> = self.trace.lines().collect();
            lines[lines.len().saturating_sub(40)..].join("\n")
        };
        panic!(
            "{what}\nrule {:?}, powers {:?}, seed {}; the last events:\n{tail}",
            self.rule, self.weights, self.seed
        )
    }

    /// An event of Algorithm 1: the model must accept it.
    fn alg1_step(&mut self, ev: &str) {
        let _ = writeln!(self.trace, "  a {ev}");
        if let Some(h) = self.alg1
            && self.runner.call(&format!("ma_step {h} {ev}")) != "1"
        {
            self.fail(format!("Algorithm 1 refuses {ev}"))
        }
    }

    /// An event of the abstract models: the loose one must accept it.
    fn abs_step(&mut self, e: &Abs) {
        let comet = self.comet();
        let t = e.tokens(comet);
        let _ = writeln!(self.trace, "  m {t}");
        let cmd = if comet { "mc_step" } else { "mw_step" };
        if self.runner.call(&format!("{cmd} {} {t}", self.loose)) != "1" {
            self.fail(format!("the loose model refuses {t}"))
        }
        if !self.strict_off && self.runner.call(&format!("{cmd} {} {t}", self.strict)) != "1" {
            self.strict_off = true;
            self.counts.strict_refused += 1;
            let _ = writeln!(
                self.trace,
                "  (the strict model refuses this; it is no longer run)"
            );
        }
    }

    fn honest(&self) -> Vec<u32> {
        (0..self.n())
            .filter(|p| !self.corrupt.contains(p))
            .collect()
    }

    // ---- the scheduler's actions

    fn deliver(&mut self) {
        let honest = self.honest();
        let p = *self.rng.pick(&honest);
        let total = self.props.len() + self.pv.len() + self.pc.len();
        if total == 0 {
            return;
        }
        let mut k = self.rng.below(total as u64) as usize;
        let h = self.machines[0].params.height;
        let m = &mut self.machines[p as usize];
        let ev = if k < self.props.len() {
            let (q, r, v, vr) = *self.props.iter().nth(k).unwrap();
            // a node takes a proposal from the round's proposer only
            if q != self.powers.proposer(h, r) {
                return;
            }
            let prop = Prop {
                value: Arc::new(v),
                id: id(v),
                valid_round: vr,
            };
            if m.receive_proposal(r, prop).is_err() {
                assert!(self.capped(), "refused with no limits");
                self.counts.refused += 1;
                return;
            }
            format!("dprop {p} {q} {r} {v} {}", opt(vr))
        } else {
            k -= self.props.len();
            let (kind, (q, r, x)) = if k < self.pv.len() {
                (Kind::Prevote, *self.pv.iter().nth(k).unwrap())
            } else {
                (
                    Kind::Precommit,
                    *self.pc.iter().nth(k - self.pv.len()).unwrap(),
                )
            };
            if m.receive_vote(kind, r, q, x.map(id), (), false).is_err() {
                assert!(self.capped(), "refused with no limits");
                self.counts.refused += 1;
                return;
            }
            let tag = if kind == Kind::Prevote { "dpv" } else { "dpc" };
            format!("{tag} {p} {q} {r} {}", opt(x))
        };
        self.alg1_step(&ev);
        self.check_proc(p);
    }

    /// The rules the log could match, beyond those enabled: for the guard comparison.
    fn candidates(&self, p: u32) -> Vec<Rule> {
        let m = &self.machines[p as usize];
        let mut out = vec![Rule::Start, Rule::L34, Rule::L44, Rule::L47];
        for (r, prop) in m.log.all_proposals() {
            out.push(Rule::L22 { id: prop.id });
            out.push(Rule::L36 { id: prop.id });
            out.push(Rule::L49 {
                round: r,
                id: prop.id,
            });
            if let Some(vr) = prop.valid_round {
                out.push(Rule::L28 { id: prop.id, vr });
            }
        }
        for r in 0..ROUNDS {
            out.push(Rule::L55 { round: r });
        }
        let mut seen = vec![];
        out.retain(|r| {
            let fresh = !seen.contains(r);
            seen.push(*r);
            fresh
        });
        out
    }

    /// The event of Algorithm 1 for a rule, given the state before it fires.
    fn alg1_event(&self, p: u32, rule: Rule, gv: u64) -> Option<String> {
        let m = &self.machines[p as usize];
        // the valid round of a held proposal of the round with this value
        let vr_of = |r: u32, id: &Hash| {
            m.log
                .proposals(r)
                .iter()
                .find(|q| q.id == *id)
                .map(|q| q.valid_round)
        };
        Some(match rule {
            Rule::Start => format!("start {p} {gv}"),
            Rule::L22 { id } => format!("r22 {p} {}", val(&id)),
            Rule::L28 { id, vr } => format!("r28 {p} {} {vr}", val(&id)),
            Rule::L34 => format!("r34 {p}"),
            Rule::L36 { id } => {
                let vr = vr_of(m.control.round, &id)?;
                format!("r36 {p} {} {}", val(&id), opt(vr))
            }
            Rule::L44 => format!("r44 {p}"),
            Rule::L47 => format!("r47 {p}"),
            Rule::L49 { round, id } => {
                let vr = vr_of(round, &id)?;
                format!("r49 {p} {round} {} {}", val(&id), opt(vr))
            }
            Rule::L55 { round } => format!("r55 {p} {round} {gv}"),
            Rule::Timeout { timer, round } => match timer {
                Timer::Propose => format!("top {p} {round}"),
                Timer::Prevote => format!("topv {p} {round}"),
                Timer::Precommit => format!("topc {p} {round} {gv}"),
                Timer::Commit => return None,
            },
            Rule::Unlock { .. } => return None,
        })
    }

    /// Every rule the log could match: the machine's guard and the model's answer agree.
    fn compare_guards(&mut self, p: u32) {
        let Some(h) = self.alg1 else { return };
        let rules = self.candidates(p);
        let mut asked = vec![];
        let mut evs = vec![];
        for r in rules {
            if let Some(ev) = self.alg1_event(p, r, 0) {
                asked.push(r);
                evs.push(ev);
            }
        }
        let req = format!("ma_try_all {h} {} {}", evs.len(), evs.join(" "));
        let reply = self.runner.call(&req);
        let mut rd = Reply::new(&reply);
        let model = rd.list(Reply::flag);
        rd.end();
        let m = &self.machines[p as usize];
        for ((rule, ev), model) in asked.iter().zip(&evs).zip(model) {
            let code = m.guard(*rule, &valid);
            // Line 49 on an invalid value: the model's rule fires and changes nothing, the
            // code's guard asks for a valid proposal. Same state either way.
            let invalid_decide = matches!(rule, Rule::L49 { id, .. } if !valid(&val(id)));
            // Under limits the code may hold less than the model, never more.
            let less = self.capped() && model && !code;
            if code != model && !(invalid_decide && model && !code) && !less {
                self.fail(format!(
                    "guard of {rule:?} at {p}: the code says {code}, the model ({ev}) says {model}"
                ))
            }
            self.counts.guards += 1;
        }
    }

    fn fire(&mut self) {
        let honest = self.honest();
        let p = *self.rng.pick(&honest);
        let m = &self.machines[p as usize];
        // a process that has decided has left the height; the model takes no step of it
        if m.control.decision.is_some() {
            return;
        }
        let mut choices = m.enabled(&valid);
        choices.extend(
            m.control
                .timers
                .iter()
                .map(|&(timer, round)| Rule::Timeout { timer, round }),
        );
        // stay below the last round of the proposer table
        choices.retain(|r| match r {
            Rule::L55 { round } => *round + 1 < ROUNDS,
            Rule::Timeout {
                timer: Timer::Precommit,
                round,
            } => *round + 2 < ROUNDS,
            _ => true,
        });
        if choices.is_empty() {
            return;
        }
        self.compare_guards(p);
        let rule = *self.rng.pick(&choices);
        let gv = self.rng.below(VALUES);
        let ev = self.alg1_event(p, rule, gv);
        let before = self.machines[p as usize].control.clone();
        let _ = writeln!(self.trace, "{p} fires {rule:?}");
        let effects = self.machines[p as usize].fire(rule, &valid);
        let timeout = matches!(rule, Rule::Timeout { .. });
        if effects.is_none() && !timeout {
            self.fail(format!("{rule:?} was enabled at {p} and did not fire"))
        }
        if let Some(ev) = ev {
            self.alg1_step(&ev);
        }
        let effects = effects.unwrap_or_default();
        self.counts.fired += 1;
        let after = self.machines[p as usize].control.clone();
        // what was sent, and the events of the abstract models
        let mut abs = vec![];
        if after.round > before.round {
            abs.push(Abs::NextRound(p, after.round));
            if !timeout {
                self.counts.skips += 1;
            }
        }
        for e in &effects {
            match *e {
                Effect::Propose {
                    round,
                    value,
                    valid_round,
                } => {
                    let v = value.map_or(gv, |h| val(&h));
                    self.props.insert((p, round, v, valid_round));
                }
                Effect::Vote { kind, round, id } => {
                    let x = oval(id);
                    match kind {
                        Kind::Prevote => {
                            self.pv.insert((p, round, x));
                            let vr = match rule {
                                Rule::L28 { vr, .. } => Some(vr),
                                _ => None,
                            };
                            abs.push(Abs::Prevote(p, x, vr));
                        }
                        Kind::Precommit => {
                            self.pc.insert((p, round, x));
                            let unlock =
                                self.comet() && rule == Rule::L44 && before.locked.is_some();
                            abs.push(if unlock {
                                Abs::PrecommitUnlock(p)
                            } else {
                                Abs::Precommit(p, x)
                            });
                        }
                    }
                }
                Effect::Decide { round, id } => {
                    abs.push(Abs::Decide(p, round, val(&id)));
                    self.counts.decided += 1;
                }
                Effect::Schedule { .. } => {}
            }
        }
        if let Rule::Unlock { round, to } = rule {
            abs.push(Abs::Unlock(p, round, oval(to)));
            self.counts.unlocks += 1;
        }
        if matches!(rule, Rule::L28 { .. }) {
            self.counts.l28 += 1;
        }
        if timeout && effects.iter().any(|e| matches!(e, Effect::Vote { .. })) {
            self.counts.timeouts += 1;
        }
        self.counts.max_round = self.counts.max_round.max(after.round);
        for e in &abs {
            self.abs_step(e);
        }
        self.check_proc(p);
    }

    fn corrupt_one(&mut self) {
        let p = self.rng.below(u64::from(self.n())) as u32;
        let power = self.powers.sum(self.corrupt.iter().copied().chain([p]));
        if self.corrupt.contains(&p) || power > self.powers.faults() {
            return;
        }
        self.corrupt.insert(p);
        self.counts.corrupt += 1;
        self.alg1_step(&format!("cor {p}"));
        self.abs_step(&Abs::Corrupt(p));
    }

    fn byzantine(&mut self) {
        let Some(&p) = self
            .corrupt
            .iter()
            .nth(self.rng.below(self.corrupt.len().max(1) as u64) as usize)
        else {
            return;
        };
        let r = self.rng.below(u64::from(ROUNDS - 1)) as u32;
        let x = (self.rng.below(4) != 0).then(|| self.rng.below(VALUES));
        match self.rng.below(3) {
            0 => {
                let v = self.rng.below(VALUES);
                let vr = (r > 0 && self.rng.coin()).then(|| self.rng.below(u64::from(r)) as u32);
                self.props.insert((p, r, v, vr));
                self.alg1_step(&format!("bprop {p} {r} {v} {}", opt(vr)));
            }
            1 => {
                self.pv.insert((p, r, x));
                self.alg1_step(&format!("bpv {p} {r} {}", opt(x)));
                self.abs_step(&Abs::ByzPrevote(p, r, x));
            }
            _ => {
                self.pc.insert((p, r, x));
                self.alg1_step(&format!("bpc {p} {r} {}", opt(x)));
                self.abs_step(&Abs::ByzPrecommit(p, r, x));
            }
        }
    }

    // ---- comparisons

    fn check_proc(&mut self, p: u32) {
        let m = &self.machines[p as usize];
        let c = &m.control;
        let step = |s: Step| match s {
            Step::Propose => 0,
            Step::Prevote => 1,
            Step::Precommit => 2,
        };
        // the abstract models: round, step, lock and decision
        let comet = self.comet();
        let cmd = if comet { "mc_proc" } else { "mw_proc" };
        let want_t = format!(
            "{} {} {} {} {}",
            c.round,
            step(c.step),
            opt(c.locked.map(|l| val(&l.1))),
            opt(c.locked.map(|l| l.0)),
            opt(c.decision.map(|d| format!("{} {}", d.0, val(&d.1))))
        );
        let got = self.runner.call(&format!("{cmd} {} {p}", self.loose));
        if got != want_t {
            self.fail(format!("process {p}: the code has (round step lock decision) {want_t}, the loose model {got}"))
        }
        let Some(h) = self.alg1 else { return };
        let reply = self.runner.call(&format!("ma_proc {h} {p}"));
        let mut rd = Reply::new(&reply);
        let started = rd.flag();
        let round = rd.int();
        let stp = rd.int();
        let lv = rd.opt(Reply::int);
        let lr = rd.opt(Reply::int);
        let vv = rd.opt(Reply::int);
        let vr = rd.opt(Reply::int);
        let dec = rd.opt(|r| (r.int(), r.int()));
        let triple = |r: &mut Reply| (r.int(), r.int(), r.opt(Reply::int));
        let mut props = rd.list(triple);
        let mut pvs = rd.list(triple);
        let mut pcs = rd.list(triple);
        let pair = |r: &mut Reply| (r.int(), r.int());
        let mut timers = rd.list(pair);
        let mut once = rd.list(pair);
        rd.end();
        for l in [&mut props, &mut pvs, &mut pcs] {
            l.sort();
        }
        timers.sort();
        once.sort();
        let i = |x: u32| i128::from(x);
        let o = |x: Option<u64>| x.map(i128::from);
        let mut c_props: Vec<_> = m
            .log
            .all_proposals()
            .map(|(r, q)| (i(r), i128::from(val(&q.id)), q.valid_round.map(i)))
            .collect();
        let votes = |k: Kind| {
            let mut v: Vec<_> = m
                .log
                .votes()
                .filter(|e| e.0 == k)
                .map(|(_, r, s, x, _)| (i(s), i(r), o(oval(x))))
                .collect();
            v.sort();
            v
        };
        c_props.sort();
        let tcode = |t: Timer| match t {
            Timer::Propose => 0,
            Timer::Prevote => 1,
            Timer::Precommit => 2,
            Timer::Commit => 3,
        };
        let mut c_timers: Vec<_> = c.timers.iter().map(|(t, r)| (tcode(*t), i(*r))).collect();
        c_timers.sort();
        let ocode = |x: Once| match x {
            Once::L34 => 34,
            Once::L36 => 36,
            Once::L47 => 47,
        };
        let mut c_once: Vec<_> = c.once.iter().map(|(x, r)| (ocode(*x), i(*r))).collect();
        c_once.sort();
        let code = (
            (
                c.started,
                i(c.round),
                step(c.step),
                o(c.locked.map(|l| val(&l.1))),
                c.locked.map(|l| i(l.0)),
                o(c.valid.map(|l| val(&l.1))),
                c.valid.map(|l| i(l.0)),
                c.decision.map(|d| (i(d.0), i128::from(val(&d.1)))),
            ),
            (
                c_props,
                votes(Kind::Prevote),
                votes(Kind::Precommit),
                c_timers,
                c_once,
            ),
        );
        let model = (
            (started, round, stp, lv, lr, vv, vr, dec),
            (props, pvs, pcs, timers, once),
        );
        if self.capped() {
            let part = |a: &[(i128, i128, Option<i128>)], b: &[(i128, i128, Option<i128>)]| {
                a.iter().all(|x| b.contains(x))
            };
            let (c, m) = (&code.1, &model.1);
            let held = part(&c.0, &m.0) && part(&c.1, &m.1) && part(&c.2, &m.2);
            if code.0 != model.0 || c.3 != m.3 || c.4 != m.4 || !held {
                self.fail(format!(
                    "process {p} under limits does not refine Algorithm 1\n code:  {code:?}\n model: {model:?}"
                ))
            }
            return;
        }
        if code != model {
            self.fail(format!(
                "process {p} differs from Algorithm 1\n code:  {code:?}\n model: {model:?}"
            ))
        }
    }

    fn run(&mut self, steps: usize) {
        for _ in 0..steps {
            self.counts.steps += 1;
            match self.rng.below(100) {
                0..=54 => self.deliver(),
                55..=89 => self.fire(),
                90 => self.corrupt_one(),
                _ => self.byzantine(),
            }
            if self
                .honest()
                .iter()
                .all(|&p| self.machines[p as usize].control.decision.is_some())
            {
                break;
            }
        }
        for p in self.honest() {
            self.check_proc(p);
        }
    }
}

const ROSTERS: &[&[u64]] = &[&[1, 1, 1, 1], &[1, 1, 1, 1, 1, 1, 1], &[3, 1, 2, 1, 1]];

/// Seeds for one lock rule and roster: the totals over them, which must show that the
/// schedules reach what the comparison is about.
fn sweep(
    rule: LockRule,
    roster: &[u64],
    limits: Limits,
    seeds: std::ops::Range<u64>,
) -> Option<Counts> {
    let mut total = Counts::default();
    let mut runner = Runner::start(NEEDS)?;
    for seed in seeds {
        let height = seed % 5;
        let mut w = World::new(runner, roster, height, rule, limits, seed);
        w.run(if roster.len() > 4 { 4000 } else { 2500 });
        let c = std::mem::take(&mut w.counts);
        runner = w.runner;
        total.refused += c.refused;
        total.steps += c.steps;
        total.fired += c.fired;
        total.decided += c.decided;
        total.l28 += c.l28;
        total.unlocks += c.unlocks;
        total.skips += c.skips;
        total.timeouts += c.timeouts;
        total.guards += c.guards;
        total.strict_refused += c.strict_refused;
        total.corrupt += c.corrupt;
        total.max_round = total.max_round.max(c.max_round);
    }
    eprintln!("{rule:?} {roster:?} {limits:?}: {total:?}");
    Some(total)
}

fn reaches(c: &Counts, rule: LockRule) {
    assert!(c.decided > 0, "no decision: {c:?}");
    assert!(c.skips > 0 && c.timeouts > 0 && c.corrupt > 0, "{c:?}");
    assert!(c.max_round >= 3, "{c:?}");
    match rule {
        LockRule::CometV038 => assert!(c.unlocks > 0, "no unlock: {c:?}"),
        _ => assert!(
            c.l28 > 0,
            "no proposal with a valid round was prevoted: {c:?}"
        ),
    }
}

/// Without limits and with `TIGHT`; under `TIGHT` the caps must have refused something.
fn both(rule: LockRule, seeds: std::ops::Range<u64>, more: impl Fn(&Counts)) {
    for limits in [Limits::NONE, TIGHT] {
        for roster in ROSTERS {
            let Some(c) = sweep(rule, roster, limits, seeds.clone()) else {
                return;
            };
            reaches(&c, rule);
            assert_eq!(
                c.refused > 0,
                limits.far_rounds != Limits::NONE.far_rounds,
                "{c:?}"
            );
            more(&c);
        }
    }
}

#[test]
fn algorithm_1_is_astep() {
    both(LockRule::Algorithm1, 0..40, |c| {
        assert!(c.guards > 10_000, "{c:?}")
    });
}

#[test]
fn comet_v1_is_wtstep() {
    both(LockRule::CometV1, 100..140, |_| {});
}

#[test]
fn comet_v038_is_cstep() {
    both(LockRule::CometV038, 200..240, |_| {});
}
