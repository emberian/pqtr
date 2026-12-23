//! Algorithm 1 for one height, one `upon` rule per step.
//!
//! [Log] holds what a process has received, [Control] its variables. A
//! [Rule] names a line of the algorithm with what it matched; [Machine::guard]
//! is that line's condition and [Machine::fire] its body. Receiving only
//! logs. No order of enabled rules is fixed here: [Machine::enabled] lists
//! them and the caller picks.
//!
//! The paper's 2f + 1 is [Powers::quorum] and its f + 1 is "more than F".
use crate::roster::Powers;
use pqtr_core::Hash;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

pub trait Value {
    fn id(&self) -> Hash;
}

/// Which protocol's lock rules run. The CometBFT modes also skip rounds on
/// a quorum instead of F + 1 and may precommit from the propose step after
/// a quorum of precommits, as that code does.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LockRule {
    /// Lines 22 to 43 as printed.
    Algorithm1,
    /// CometBFT up to v0.38: a locked process prevotes its locked value
    /// whatever is proposed, and unlocks on a later quorum of prevotes for
    /// nil or another value.
    CometV038,
    /// CometBFT v1: Algorithm 1's prevote and lock rules.
    CometV1,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Step {
    Propose,
    Prevote,
    Precommit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    Prevote,
    Precommit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Timer {
    Propose,
    Prevote,
    Precommit,
    /// Not in Algorithm 1: how long a node that has decided collects votes
    /// before it starts the next height. See `node`.
    Commit,
}

/// The rules that fire "for the first time" only.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Once {
    L34,
    L36,
    L47,
}

/// An `upon` rule by line number, with the message it matched.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Rule {
    /// Lines 10 and 54: StartRound(0).
    Start,
    L22 {
        id: Hash,
    },
    L28 {
        id: Hash,
        vr: u32,
    },
    L34,
    L36 {
        id: Hash,
    },
    L44,
    L47,
    L49 {
        round: u32,
        id: Hash,
    },
    L55 {
        round: u32,
    },
    /// Lines 57, 61, 65: a timer of this round has run out.
    Timeout {
        timer: Timer,
        round: u32,
    },
    /// CometBFT's addVote: a quorum of prevotes of `round` for something
    /// other than the locked value.
    Unlock {
        round: u32,
        to: Option<Hash>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Effect {
    /// Broadcast a proposal. None asks the caller for getValue().
    Propose {
        round: u32,
        value: Option<Hash>,
        valid_round: Option<u32>,
    },
    Vote {
        kind: Kind,
        round: u32,
        id: Option<Hash>,
    },
    Schedule {
        timer: Timer,
        round: u32,
    },
    Decide {
        round: u32,
        id: Hash,
    },
}

/// Bounds on what one process stores. An honest seat signs one value per
/// round and kind, so only faulty seats meet the caps.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Rounds ahead of its own for which a process keeps everything.
    pub round_window: u32,
    /// Distinct rounds beyond the window kept per seat: its latest ones.
    pub far_rounds: usize,
    /// Distinct values per seat, round and kind.
    pub values: usize,
    /// Proposals per round, beyond which only a value that more than F has
    /// voted for is kept.
    pub proposals: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            round_window: 8,
            far_rounds: 4,
            values: 2,
            proposals: 4,
        }
    }
}

impl Limits {
    pub const NONE: Self = Self {
        round_window: u32::MAX,
        far_rounds: usize::MAX,
        values: usize::MAX,
        proposals: usize::MAX,
    };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogError {
    /// No such seat.
    Seat,
    /// The seat does not propose in this round.
    Proposer,
    /// The seat has signed its fill of values for this round.
    Votes,
    /// The round holds its fill of proposals nobody has voted for.
    Proposals,
    /// The seat has later messages on file than this one.
    Round,
}

#[derive(Clone, Debug)]
pub struct Prop<V> {
    pub value: Arc<V>,
    pub id: Hash,
    pub valid_round: Option<u32>,
}

type Votes<T> = BTreeMap<u32, BTreeMap<u32, Vec<(Option<Hash>, T)>>>;

/// What a process has received for one height. A seat that signs two values
/// in a round counts for both. `T` is what the caller keeps with a vote.
#[derive(Clone, Debug)]
pub struct Log<V, T> {
    proposals: BTreeMap<u32, Vec<Prop<V>>>,
    votes: [Votes<T>; 2],
    far: BTreeMap<u32, BTreeSet<u32>>,
}

impl<V, T> Default for Log<V, T> {
    fn default() -> Self {
        Self {
            proposals: BTreeMap::new(),
            votes: [BTreeMap::new(), BTreeMap::new()],
            far: BTreeMap::new(),
        }
    }
}

impl<V, T> Log<V, T> {
    fn at(&self, kind: Kind, round: u32) -> impl Iterator<Item = (u32, &Vec<(Option<Hash>, T)>)> {
        let of_round = self.votes[kind as usize].get(&round);
        of_round.into_iter().flatten().map(|(s, v)| (*s, v))
    }

    pub fn proposals(&self, round: u32) -> &[Prop<V>] {
        self.proposals.get(&round).map_or(&[], Vec::as_slice)
    }

    pub fn all_proposals(&self) -> impl Iterator<Item = (u32, &Prop<V>)> {
        let flat = |(r, ps): (&u32, _)| (*r, ps);
        self.proposals
            .iter()
            .map(flat)
            .flat_map(|(r, ps): (u32, &Vec<Prop<V>>)| ps.iter().map(move |p| (r, p)))
    }

    /// Every vote held: kind, round, seat, value and what was kept with it.
    pub fn votes(&self) -> impl Iterator<Item = (Kind, u32, u32, Option<Hash>, &T)> {
        [Kind::Prevote, Kind::Precommit]
            .into_iter()
            .flat_map(move |k| {
                self.votes[k as usize].iter().flat_map(move |(r, seats)| {
                    seats
                        .iter()
                        .flat_map(move |(s, vs)| vs.iter().map(move |(id, t)| (k, *r, *s, *id, t)))
                })
            })
    }

    pub fn value(&self, id: &Hash) -> Option<&Arc<V>> {
        self.all_proposals()
            .find_map(|(_, p)| (p.id == *id).then_some(&p.value))
    }

    /// Power of the seats that voted for exactly this.
    pub fn power(&self, p: &Powers, kind: Kind, round: u32, id: Option<Hash>) -> u64 {
        p.sum(
            self.at(kind, round)
                .filter(|(_, vs)| vs.iter().any(|v| v.0 == id))
                .map(|(s, _)| s),
        )
    }

    /// Power of the seats that voted at all.
    pub fn power_any(&self, p: &Powers, kind: Kind, round: u32) -> u64 {
        p.sum(self.at(kind, round).map(|(s, _)| s))
    }

    /// Something other than `not` with a quorum of prevotes in the round.
    fn quorum_other(&self, p: &Powers, round: u32, not: Hash) -> Option<Option<Hash>> {
        let ids: BTreeSet<_> = self
            .at(Kind::Prevote, round)
            .flat_map(|(_, vs)| vs.iter().map(|v| v.0))
            .collect();
        ids.into_iter()
            .find(|id| *id != Some(not) && self.power(p, Kind::Prevote, round, *id) >= p.quorum())
    }

    /// Power of the senders of any message of the round.
    fn power_messages(&self, p: &Powers, height: u64, round: u32) -> u64 {
        let mut seats: BTreeSet<u32> = [Kind::Prevote, Kind::Precommit]
            .into_iter()
            .flat_map(|k| self.at(k, round).map(|(s, _)| s))
            .collect();
        if !self.proposals(round).is_empty() {
            seats.insert(p.proposer(height, round));
        }
        p.sum(seats)
    }

    /// Rounds after `round` with a message.
    fn later(&self, round: u32) -> BTreeSet<u32> {
        let Some(from) = round.checked_add(1) else {
            return BTreeSet::new();
        };
        let votes = self
            .votes
            .iter()
            .flat_map(|m| m.range(from..).map(|e| *e.0));
        votes
            .chain(self.proposals.range(from..).map(|e| *e.0))
            .collect()
    }

    // A round far ahead takes a place in its sender's own few.
    fn place(&mut self, on: &Params, seat: u32, round: u32, now: u32) -> Result<(), LogError> {
        let l = &on.limits;
        if round <= now.saturating_add(l.round_window) {
            return Ok(());
        }
        let far = self.far.entry(seat).or_default();
        far.retain(|r| *r > now.saturating_add(l.round_window));
        if far.contains(&round) {
            return Ok(());
        }
        if far.len() >= l.far_rounds {
            match far.first().copied() {
                Some(low) if low < round => {
                    far.remove(&low);
                    for m in &mut self.votes {
                        if let Some(seats) = m.get_mut(&low) {
                            seats.remove(&seat);
                            if seats.is_empty() {
                                m.remove(&low);
                            }
                        }
                    }
                    if on.powers.proposer(on.height, low) == seat {
                        self.proposals.remove(&low);
                    }
                }
                _ => return Err(LogError::Round),
            }
        }
        self.far.entry(seat).or_default().insert(round);
        Ok(())
    }

    /// How many votes and proposals are held.
    pub fn size(&self) -> usize {
        self.votes().count() + self.all_proposals().count()
    }
}

/// The variables of Algorithm 1, lines 1 to 9.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Control {
    pub started: bool,
    pub round: u32,
    pub step: Step,
    pub locked: Option<(u32, Hash)>,
    pub valid: Option<(u32, Hash)>,
    /// Timers scheduled and not yet run out.
    pub timers: BTreeSet<(Timer, u32)>,
    pub once: BTreeSet<(Once, u32)>,
    pub decision: Option<(u32, Hash)>,
}

impl Default for Control {
    fn default() -> Self {
        Self {
            started: false,
            round: 0,
            step: Step::Propose,
            locked: None,
            valid: None,
            timers: BTreeSet::new(),
            once: BTreeSet::new(),
            decision: None,
        }
    }
}

/// What a process is, and the height it runs.
#[derive(Clone, Debug)]
pub struct Params {
    pub powers: Arc<Powers>,
    pub height: u64,
    /// None watches: it decides and sends nothing.
    pub seat: Option<u32>,
    pub rule: LockRule,
    pub limits: Limits,
}

pub struct Machine<V, T> {
    pub params: Params,
    pub control: Control,
    pub log: Log<V, T>,
}

impl<V, T: Clone> Machine<V, T> {
    pub fn new(params: Params, log: Log<V, T>) -> Self {
        Self {
            params,
            control: Control::default(),
            log,
        }
    }

    /// Log a proposal of the round's proposer. False if it was known.
    ///
    /// A proposal whose valid round is below its round and has a quorum of
    /// prevotes for its value in the log is what line 28 needs, and passes
    /// every cap: a proposer that signs many proposals cannot crowd it out.
    /// There are few: with at most F faulty, one round has a quorum of
    /// prevotes for at most one value. Log its polka first.
    pub fn receive_proposal(&mut self, round: u32, prop: Prop<V>) -> Result<bool, LogError> {
        let (p, l) = (&self.params.powers, &self.params.limits);
        let held = self.log.proposals(round);
        if held
            .iter()
            .any(|q| q.id == prop.id && q.valid_round == prop.valid_round)
        {
            return Ok(false);
        }
        let polka = prop.valid_round.is_some_and(|vr| {
            vr < round && self.log.power(p, Kind::Prevote, vr, Some(prop.id)) >= p.quorum()
        });
        if !polka {
            let backed = |k| self.log.power(p, k, round, Some(prop.id)) > p.faults();
            if held.len() >= l.proposals && !backed(Kind::Prevote) && !backed(Kind::Precommit) {
                return Err(LogError::Proposals);
            }
            // A backed value may come with any valid round: keep one of each few.
            if held.iter().filter(|q| q.id == prop.id).count() >= l.proposals {
                return Err(LogError::Proposals);
            }
            let seat = p.proposer(self.params.height, round);
            self.log
                .place(&self.params, seat, round, self.control.round)?;
        }
        self.log.proposals.entry(round).or_default().push(prop);
        Ok(true)
    }

    /// Log a vote. `certified` says it came with a quorum for its value,
    /// which the caller has checked; such votes pass every cap and take no
    /// place among their seat's far rounds, or a seat that signs many values,
    /// or fills its far places, could keep one process from ever seeing a
    /// quorum the others saw. A nil vote is not held to the cap on values:
    /// it is one more at most, and a seat that has signed two values must
    /// not keep its nil vote out of a nil quorum (CometBFT v0.38's unlock).
    /// False if it was known.
    pub fn receive_vote(
        &mut self,
        kind: Kind,
        round: u32,
        seat: u32,
        id: Option<Hash>,
        with: T,
        certified: bool,
    ) -> Result<bool, LogError> {
        if self.params.powers.of(seat) == 0 {
            return Err(LogError::Seat);
        }
        let held = self.log.votes[kind as usize]
            .get(&round)
            .and_then(|m| m.get(&seat));
        if held.is_some_and(|vs| vs.iter().any(|v| v.0 == id)) {
            return Ok(false);
        }
        let values = held.map_or(0, |vs| vs.iter().filter(|v| v.0.is_some()).count());
        if id.is_some() && values >= self.params.limits.values && !certified {
            return Err(LogError::Votes);
        }
        if !certified {
            self.log
                .place(&self.params, seat, round, self.control.round)?;
        }
        let seats = self.log.votes[kind as usize].entry(round).or_default();
        seats.entry(seat).or_default().push((id, with));
        Ok(true)
    }

    fn quorum(&self, kind: Kind, round: u32, id: Option<Hash>) -> bool {
        let p = &self.params.powers;
        self.log.power(p, kind, round, id) >= p.quorum()
    }

    fn quorum_any(&self, kind: Kind, round: u32) -> bool {
        let p = &self.params.powers;
        self.log.power_any(p, kind, round) >= p.quorum()
    }

    fn proposed(&self, round: u32, id: &Hash, valid: &dyn Fn(&V) -> bool) -> bool {
        let mut held = self.log.proposals(round).iter();
        held.any(|p| p.id == *id && valid(&p.value))
    }

    // CometBFT enters precommit from the propose step when the round already
    // has a quorum of precommits for one thing.
    fn may_precommit(&self) -> bool {
        let c = &self.control;
        c.step == Step::Prevote
            || (self.params.rule != LockRule::Algorithm1
                && c.step == Step::Propose
                && self
                    .log
                    .at(Kind::Precommit, c.round)
                    .flat_map(|(_, vs)| vs.iter().map(|v| v.0))
                    .any(|id| self.quorum(Kind::Precommit, c.round, id)))
    }

    /// The condition of a rule in the present state. `valid` is valid(v).
    pub fn guard(&self, rule: Rule, valid: &dyn Fn(&V) -> bool) -> bool {
        let c = &self.control;
        let comet = self.params.rule != LockRule::Algorithm1;
        let unlocks = self.params.rule == LockRule::CometV038;
        if c.decision.is_some() {
            return false;
        }
        if let Rule::L49 { round, id } = rule {
            return self.quorum(Kind::Precommit, round, Some(id))
                && self.proposed(round, &id, valid);
        }
        if self.params.seat.is_none() {
            return false;
        }
        if rule == Rule::Start {
            return !c.started;
        }
        if !c.started {
            return false;
        }
        let round = c.round;
        match rule {
            Rule::Start | Rule::L49 { .. } => false,
            Rule::L22 { id } => {
                let fresh = |p: &Prop<V>| p.id == id && (unlocks || p.valid_round.is_none());
                c.step == Step::Propose && self.log.proposals(round).iter().any(fresh)
            }
            Rule::L28 { id, vr } => {
                let again = |p: &Prop<V>| p.id == id && p.valid_round == Some(vr);
                !unlocks
                    && c.step == Step::Propose
                    && vr < round
                    && self.log.proposals(round).iter().any(again)
                    && self.quorum(Kind::Prevote, vr, Some(id))
            }
            Rule::L34 => {
                c.step == Step::Prevote
                    && !c.once.contains(&(Once::L34, round))
                    && self.quorum_any(Kind::Prevote, round)
            }
            Rule::L36 { id } => {
                let held = self.proposed(round, &id, valid)
                    || (unlocks && c.locked.is_some_and(|(_, v)| v == id));
                (c.step >= Step::Prevote || self.may_precommit())
                    && !c.once.contains(&(Once::L36, round))
                    && held
                    && self.quorum(Kind::Prevote, round, Some(id))
            }
            Rule::L44 => self.may_precommit() && self.quorum(Kind::Prevote, round, None),
            Rule::L47 => {
                !c.once.contains(&(Once::L47, round)) && self.quorum_any(Kind::Precommit, round)
            }
            Rule::L55 { round: later } => {
                let p = &self.params.powers;
                later > round
                    && if comet {
                        self.quorum_any(Kind::Prevote, later)
                            || self.quorum_any(Kind::Precommit, later)
                    } else {
                        self.log.power_messages(p, self.params.height, later) > p.faults()
                    }
            }
            Rule::Timeout { timer, round: of } => {
                let step = match timer {
                    Timer::Propose => c.step == Step::Propose,
                    Timer::Prevote => c.step == Step::Prevote,
                    Timer::Precommit => true,
                    Timer::Commit => false,
                };
                step && of == round && c.timers.contains(&(timer, of))
            }
            Rule::Unlock { round: at, to } => {
                let later = |(r, v): (u32, Hash)| r < at && at <= round && to != Some(v);
                unlocks && c.locked.is_some_and(later) && self.quorum(Kind::Prevote, at, to)
            }
        }
    }

    /// Every rule whose guard holds, timeouts aside: a timer runs out when
    /// the caller says so. Unlock and decision come first, the round skip
    /// last, so a caller that always takes the first acts on what it has.
    pub fn enabled(&self, valid: &dyn Fn(&V) -> bool) -> Vec<Rule> {
        let c = &self.control;
        let mut rules = vec![];
        if let Some((lr, id)) = c.locked
            && self.params.rule == LockRule::CometV038
        {
            let p = &self.params.powers;
            rules.extend((lr + 1..=c.round).filter_map(|round| {
                let to = self.log.quorum_other(p, round, id)?;
                Some(Rule::Unlock { round, to })
            }));
        }
        let ids = self.log.all_proposals().map(|(round, p)| (round, p.id));
        rules.extend(ids.map(|(round, id)| Rule::L49 { round, id }));
        rules.push(Rule::Start);
        for p in self.log.proposals(c.round) {
            rules.push(match p.valid_round {
                Some(vr) if self.params.rule != LockRule::CometV038 => Rule::L28 { id: p.id, vr },
                _ => Rule::L22 { id: p.id },
            });
            rules.push(Rule::L36 { id: p.id });
        }
        rules.extend(c.locked.map(|(_, id)| Rule::L36 { id }));
        rules.extend([Rule::L44, Rule::L34, Rule::L47]);
        rules.extend(
            self.log
                .later(c.round)
                .into_iter()
                .map(|round| Rule::L55 { round }),
        );
        let mut out: Vec<Rule> = vec![];
        for r in rules {
            if !out.contains(&r) && self.guard(r, valid) {
                out.push(r);
            }
        }
        out
    }

    fn start_round(&mut self, round: u32, out: &mut Vec<Effect>) {
        // Lines 11 to 21.
        self.control.round = round;
        self.control.step = Step::Propose;
        if self.params.seat == Some(self.params.powers.proposer(self.params.height, round)) {
            out.push(Effect::Propose {
                round,
                value: self.control.valid.map(|v| v.1),
                valid_round: self.control.valid.map(|v| v.0),
            });
        } else {
            self.schedule(Timer::Propose, out);
        }
    }

    fn schedule(&mut self, timer: Timer, out: &mut Vec<Effect>) {
        let round = self.control.round;
        self.control.timers.insert((timer, round));
        out.push(Effect::Schedule { timer, round });
    }

    fn vote(&mut self, kind: Kind, id: Option<Hash>, out: &mut Vec<Effect>) {
        let round = self.control.round;
        self.control.step = match kind {
            Kind::Prevote => Step::Prevote,
            Kind::Precommit => Step::Precommit,
        };
        out.push(Effect::Vote { kind, round, id });
    }

    /// Run the body of a rule. None, and no change, if its guard fails. A
    /// timer that runs out too late is dropped and does nothing.
    pub fn fire(&mut self, rule: Rule, valid: &dyn Fn(&V) -> bool) -> Option<Vec<Effect>> {
        let ready = self.guard(rule, valid);
        if let Rule::Timeout { timer, round } = rule {
            self.control.timers.remove(&(timer, round));
        }
        if !ready {
            return None;
        }
        let mut out = vec![];
        let round = self.control.round;
        let locked = self.control.locked;
        let unlocks = self.params.rule == LockRule::CometV038;
        match rule {
            Rule::Start => {
                self.control.started = true;
                self.start_round(0, &mut out);
            }
            Rule::L22 { id } => {
                let ok = self.proposed(round, &id, valid);
                let vote = match locked {
                    Some((_, v)) if unlocks => Some(v),
                    Some((_, v)) => (ok && v == id).then_some(id),
                    None => ok.then_some(id),
                };
                self.vote(Kind::Prevote, vote, &mut out);
            }
            Rule::L28 { id, vr } => {
                let ok = self.proposed(round, &id, valid)
                    && locked.is_none_or(|(lr, v)| lr <= vr || v == id);
                self.vote(Kind::Prevote, ok.then_some(id), &mut out);
            }
            Rule::L34 => {
                self.control.once.insert((Once::L34, round));
                self.schedule(Timer::Prevote, &mut out);
            }
            Rule::L36 { id } => {
                self.control.once.insert((Once::L36, round));
                if self.may_precommit() {
                    self.control.locked = Some((round, id));
                    self.vote(Kind::Precommit, Some(id), &mut out);
                }
                if self.proposed(round, &id, valid) {
                    self.control.valid = Some((round, id));
                }
            }
            Rule::L44 => {
                if unlocks {
                    self.control.locked = None;
                }
                self.vote(Kind::Precommit, None, &mut out);
            }
            Rule::L47 => {
                self.control.once.insert((Once::L47, round));
                self.schedule(Timer::Precommit, &mut out);
            }
            Rule::L49 { round, id } => {
                self.control.decision = Some((round, id));
                out.push(Effect::Decide { round, id });
            }
            Rule::L55 { round } => self.start_round(round, &mut out),
            Rule::Timeout { timer, .. } => match timer {
                Timer::Propose => {
                    let vote = locked.filter(|_| unlocks).map(|v| v.1);
                    self.vote(Kind::Prevote, vote, &mut out);
                }
                Timer::Prevote => self.vote(Kind::Precommit, None, &mut out),
                Timer::Precommit => {
                    if let Some(next) = round.checked_add(1) {
                        self.start_round(next, &mut out);
                    }
                }
                Timer::Commit => {}
            },
            Rule::Unlock { .. } => self.control.locked = None,
        }
        Some(out)
    }
}
