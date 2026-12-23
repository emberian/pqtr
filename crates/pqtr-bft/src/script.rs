//! Schedules as text: a named execution is a file.
//!
//! One command a line; `#` starts a comment. Members are numbers, `*` is
//! every honest member. A name stands for a block. Everything is about the
//! height set by `height` (1 at first).
//!
//! ```text
//! net 4                          equal powers; `net 1 1 2` gives powers
//! rule comet-v0.38               the lock rule (before `start`)
//! corrupt 3
//! start
//! name u 0                       the block the proposer of round 0 made
//! block w 3 1                    a block made by corrupt 3 as of round 1
//! propose 3 1 w -                corrupt 3 proposes w in round 1; the last
//!                                field is the valid round
//! prevote 3 0 u                  a corrupt member's vote (`nil` for nil)
//! precommit 3 5 w
//! give proposal 0 to 0 1         deliver the round's proposals ...
//! give proposal 0 u to 0 1       ... of one block only
//! give prevote 0 from 0 1 to 2
//! give prevote 0 u from 3 to 2
//! give precommit 0 from * to *
//! timeout propose 1 2            fire this timer of members' own rounds
//! flood                          deliver everything to everybody
//! height 2
//! expect round 0 1               member, round
//! expect locked 0 u 0            member, block, round (`nil -` for none)
//! expect valid 0 u 0
//! expect decided 0 w             member, block (`-` for undecided)
//! expect precommits u 0@0 1@2    all honest precommits of a block, member
//!                                and round, in order of round
//! expect innocent                no evidence can be made from honest votes
//! ```
use crate::chain::Config;
use crate::evidence::Evidence;
use crate::machine::{Kind, LockRule, Timer, Value};
use crate::msg::{Block, Extension, Header, Msg, Proposal, Record, Vote};
use crate::node::App;
use crate::sim::{Members, Sim};
use pqtr_core::{Hash, keccak};
use std::collections::BTreeMap;
use std::sync::Arc;

pub struct Player<A> {
    pub sim: Option<Sim<A>>,
    pub names: BTreeMap<String, Arc<Block>>,
    height: u64,
    powers: Vec<u64>,
    rule: LockRule,
    instance: Hash,
    keys: Keys,
}

/// The members' keys for a roster of n seats.
pub type Keys = Box<dyn Fn(usize) -> Members>;

/// Line number and what was wrong.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScriptError(pub usize, pub String);

type Step<T> = Result<T, String>;

fn num<T: std::str::FromStr>(s: &str) -> Step<T> {
    s.parse().map_err(|_| format!("not a number: {s}"))
}

fn optional(s: &str) -> Step<Option<u32>> {
    if s == "-" { Ok(None) } else { num(s).map(Some) }
}

fn want<T: PartialEq + std::fmt::Debug>(got: T, expected: T) -> Step<()> {
    if got == expected {
        return Ok(());
    }
    Err(format!("got {got:?}, expected {expected:?}"))
}

/// Play a whole script.
pub fn play<A: App>(
    text: &str,
    app: impl FnMut(usize) -> A + Clone,
) -> Result<Player<A>, ScriptError> {
    play_with(
        text,
        keccak(&[b"script"]),
        Box::new(|n| Members::new(n, 0)),
        app,
    )
}

/// Play a script on an instance of the caller's and with its keys: for an
/// application whose state is bound to both, as a key generation's is.
pub fn play_with<A: App>(
    text: &str,
    instance: Hash,
    keys: Keys,
    app: impl FnMut(usize) -> A + Clone,
) -> Result<Player<A>, ScriptError> {
    let mut p = Player {
        sim: None,
        names: BTreeMap::new(),
        height: 1,
        powers: vec![],
        rule: LockRule::Algorithm1,
        instance,
        keys,
    };
    p.more(text, app)?;
    Ok(p)
}

impl<A: App> Player<A> {
    /// Play more lines on what has been played.
    pub fn more(
        &mut self,
        text: &str,
        app: impl FnMut(usize) -> A + Clone,
    ) -> Result<(), ScriptError> {
        for (i, line) in text.lines().enumerate() {
            let words: Vec<&str> = line
                .split('#')
                .next()
                .unwrap_or("")
                .split_whitespace()
                .collect();
            if !words.is_empty() {
                self.line(&words, app.clone())
                    .map_err(|e| ScriptError(i + 1, format!("{}: {e}", words.join(" "))))?;
            }
        }
        Ok(())
    }

    fn sim(&mut self) -> Step<&mut Sim<A>> {
        self.sim.as_mut().ok_or("no `net` yet".into())
    }

    fn block(&self, name: &str) -> Step<Arc<Block>> {
        let b = self.names.get(name).cloned();
        b.ok_or(format!("no block named {name}"))
    }

    fn members(&mut self, words: &[&str]) -> Step<Vec<usize>> {
        let sim = self.sim()?;
        let n = sim.nodes.len();
        if words.is_empty() {
            return Err("which members?".into());
        }
        if words == ["*"] {
            return Ok(sim.honest().map(|x| x.0).collect());
        }
        let one = |w: &&str| {
            num::<usize>(w).and_then(|m| (m < n).then_some(m).ok_or("no such member".into()))
        };
        words.iter().map(one).collect()
    }

    fn build(&mut self, app: impl FnMut(usize) -> A) -> Step<()> {
        let members = (self.keys)(self.powers.len());
        let seats: Vec<_> = self.powers.iter().copied().enumerate().collect();
        let roster = members.roster(&seats).map_err(|e| format!("{e:?}"))?;
        let mut cfg = Config::new(self.instance, roster);
        cfg.rule = self.rule;
        cfg.limits.round_window = 64;
        self.sim = Some(Sim::new(Arc::new(cfg), members, app).map_err(|e| format!("{e:?}"))?);
        Ok(())
    }

    fn vote(&mut self, kind: Kind, words: &[&str]) -> Step<()> {
        let [m, round, name] = words else {
            return Err("member, round, block".into());
        };
        let value = match *name {
            "nil" => None,
            name => Some(self.block(name)?.id()),
        };
        let (m, height) = (num::<usize>(m)?, self.height);
        let round = num(round)?;
        let sim = self.sim()?;
        let (instance, epoch) = (sim.cfg.instance, sim.cfg.epoch(height).ok_or("epoch")?.0);
        let ext = Extension::default();
        if !sim.corrupt.contains(&m) {
            return Err("not corrupt".into());
        }
        let v = Vote::new(kind, instance, epoch, height, round, value, m as u32, ext);
        let msg = sim.sign_vote(m, v);
        sim.inject(m, msg);
        Ok(())
    }

    fn give(&mut self, words: &[&str]) -> Step<()> {
        let to = words.iter().position(|w| *w == "to").ok_or("no `to`")?;
        let to_members = self.members(&words[to + 1..])?;
        let (what, rest) = words[..to].split_first().ok_or("give what?")?;
        let (round, rest) = rest.split_first().ok_or("which round?")?;
        let round: u32 = num(round)?;
        let height = self.height;
        if *what == "proposal" {
            let id = match rest {
                [] => None,
                [name] => Some(self.block(name)?.id()),
                _ => return Err("one block at most".into()),
            };
            self.sim()?.deliver_where(&to_members, |_, m| match m {
                Msg::Proposal(p) => {
                    p.round == round
                        && p.block.header().height == height
                        && id.is_none_or(|id| p.block.id() == id)
                }
                _ => false,
            });
            return Ok(());
        }
        let kind = match *what {
            "prevote" => Kind::Prevote,
            "precommit" => Kind::Precommit,
            _ => return Err("proposal, prevote or precommit".into()),
        };
        let (value, from) = match rest {
            ["from", from @ ..] => (None, from),
            ["nil", "from", from @ ..] => (Some(None), from),
            [name, "from", from @ ..] => (Some(Some(self.block(name)?.id())), from),
            _ => return Err("no `from`".into()),
        };
        let from = self.members(from)?;
        self.sim()?.deliver_where(&to_members, |m, x| {
            matches!(x, Msg::Vote(v) if v.kind == kind && v.round == round
                && v.height == height && from.contains(&m) && value.is_none_or(|x| x == v.value))
        });
        Ok(())
    }

    fn line(&mut self, words: &[&str], app: impl FnMut(usize) -> A) -> Step<()> {
        let height = self.height;
        match words {
            ["rule", name] => {
                self.rule = match *name {
                    "algorithm1" => LockRule::Algorithm1,
                    "comet-v0.38" => LockRule::CometV038,
                    "comet-v1" => LockRule::CometV1,
                    _ => return Err("no such rule".into()),
                };
                if self.powers.is_empty() {
                    Ok(())
                } else {
                    self.build(app)
                }
            }
            ["net", n] => {
                self.powers = vec![1; num(n)?];
                self.build(app)
            }
            ["net", powers @ ..] => {
                self.powers = powers.iter().map(|p| num(p)).collect::<Step<_>>()?;
                self.build(app)
            }
            ["corrupt", ms @ ..] => {
                let ms = self.members(ms)?;
                let sim = self.sim()?;
                ms.into_iter().for_each(|m| drop(sim.corrupt(m)));
                Ok(())
            }
            ["start"] => {
                self.sim()?.start();
                Ok(())
            }
            ["height", h] => {
                self.height = num(h)?;
                Ok(())
            }
            ["name", name, round] => {
                let round: u32 = num(round)?;
                let found = self.sim()?.log.iter().find_map(|(_, m)| match m {
                    Msg::Proposal(p) if p.round == round && p.block.header().height == height => {
                        Some(p.block.clone())
                    }
                    _ => None,
                });
                let block = found.ok_or("no proposal in that round")?;
                self.names.insert(name.to_string(), block);
                Ok(())
            }
            ["block", name, maker, round] => {
                let (maker, round) = (num(maker)?, num(round)?);
                let sim = self.sim()?;
                let parent = match height {
                    1 => sim.nodes.iter().flatten().next().map(|n| n.chain().head()),
                    _ => sim
                        .honest()
                        .find_map(|(_, n)| Some(n.chain().at(height - 1)?.block.id())),
                };
                let header = Header {
                    instance: sim.cfg.instance,
                    epoch: sim.cfg.epoch(height).ok_or("epoch")?.0,
                    height,
                    parent: parent.ok_or("no parent")?,
                    maker,
                    round,
                };
                let items = vec![name.as_bytes().to_vec()];
                let b = Block::new(header, items, Record::default(), sim.cfg.handoff(height));
                let b = Arc::new(b.ok_or("too large")?);
                self.names.insert(name.to_string(), b);
                Ok(())
            }
            ["propose", m, round, name, vr] => {
                let block = self.block(name)?;
                let (m, round) = (num::<usize>(m)?, num(round)?);
                let p = Proposal {
                    round,
                    block,
                    valid_round: optional(vr)?,
                    seat: m as u32,
                    polka: vec![],
                    sig: vec![],
                };
                let sim = self.sim()?;
                if !sim.corrupt.contains(&m) {
                    return Err("not corrupt".into());
                }
                let msg = sim.sign_proposal(m, p);
                sim.inject(m, msg);
                Ok(())
            }
            ["prevote", rest @ ..] => self.vote(Kind::Prevote, rest),
            ["precommit", rest @ ..] => self.vote(Kind::Precommit, rest),
            ["give", rest @ ..] => self.give(rest),
            ["timeout", timer, ms @ ..] => {
                let timer = match *timer {
                    "propose" => Timer::Propose,
                    "prevote" => Timer::Prevote,
                    "precommit" => Timer::Precommit,
                    "commit" => Timer::Commit,
                    _ => return Err("no such timer".into()),
                };
                for m in self.members(ms)? {
                    let sim = self.sim()?;
                    let node = sim.nodes[m].as_ref().ok_or("not honest")?;
                    let round = node.control().round;
                    if !sim.timeout(m, (height, timer, round)) {
                        return Err(format!("member {m} has not set it"));
                    }
                }
                Ok(())
            }
            ["flood"] => {
                let all = self.members(&["*"])?;
                self.sim()?.deliver_where(&all, |_, _| true);
                Ok(())
            }
            ["expect", what, rest @ ..] => self.expect(what, rest),
            _ => Err("no such command".into()),
        }
    }

    fn expect(&mut self, what: &str, words: &[&str]) -> Step<()> {
        let height = self.height;
        let named = |p: &Self, name: &str| match name {
            "nil" | "-" => Ok(None),
            name => p.block(name).map(|b| Some(b.id())),
        };
        match (what, words) {
            ("round", [m, round]) => {
                let m = self.members(&[m])?[0];
                let node = self.sim()?.nodes[m].as_ref().ok_or("not honest")?;
                want((node.height(), node.control().round), (height, num(round)?))
            }
            ("locked" | "valid", [m, name, round]) => {
                let expected: Option<(u32, Hash)> = optional(round)?.zip(named(self, name)?);
                let m = self.members(&[m])?[0];
                let c = self.sim()?.nodes[m].as_ref().ok_or("not honest")?.control();
                want(if what == "locked" { c.locked } else { c.valid }, expected)
            }
            ("decided", [m, name]) => {
                let expected = named(self, name)?;
                for m in self.members(&[m])? {
                    let node = self.sim()?.nodes[m].as_ref().ok_or("not honest")?;
                    want(node.chain().at(height).map(|d| d.block.id()), expected)?;
                }
                Ok(())
            }
            ("precommits", [name, votes @ ..]) => {
                let id = named(self, name)?;
                let sim = self.sim()?;
                let mut got: Vec<(u32, usize)> = sim
                    .log
                    .iter()
                    .filter(|(m, _)| !sim.corrupt.contains(m))
                    .filter_map(|(m, x)| match x {
                        Msg::Vote(v)
                            if v.kind == Kind::Precommit && v.height == height && v.value == id =>
                        {
                            Some((v.round, *m))
                        }
                        _ => None,
                    })
                    .collect();
                got.sort_unstable();
                let got: Vec<_> = got.iter().map(|(r, m)| format!("{m}@{r}")).collect();
                want(got, votes.iter().map(|v| v.to_string()).collect())
            }
            ("innocent", []) => {
                let sim = self.sim()?;
                let roster = sim.cfg.roster(height).ok_or("epoch")?;
                let votes: Vec<&Vote> = sim
                    .log
                    .iter()
                    .filter(|(m, _)| !sim.corrupt.contains(m))
                    .filter_map(|(_, x)| match x {
                        Msg::Vote(v) => Some(v),
                        _ => None,
                    })
                    .collect();
                for (i, a) in votes.iter().enumerate() {
                    for b in &votes[..i] {
                        let pair = Box::new(((*a).clone(), (*b).clone()));
                        let guilty = Evidence::DoubleVote(pair).convicts(&sim.cfg.instance, roster);
                        if !guilty.is_empty() {
                            return Err(format!("convicts {guilty:?}"));
                        }
                    }
                }
                Ok(())
            }
            _ => Err("no such expectation".into()),
        }
    }
}
