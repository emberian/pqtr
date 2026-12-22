#![allow(dead_code)]
use pqtr_bft::chain::Config;
use pqtr_bft::machine::{Kind, LockRule, Value};
use pqtr_bft::msg::{Block, Extension, Header, Msg, Proposal, Ratify, Record, Vote};
use pqtr_bft::node::{App, Idle};
use pqtr_bft::sim::{Members, Rng, Sim};
use pqtr_core::keccak;
use std::sync::Arc;

pub fn config(n: usize, tweak: impl FnOnce(&mut Config)) -> (Arc<Config>, Members) {
    let members = Members::new(n, 1);
    let mut cfg = Config::new(keccak(&[b"test"]), members.equal().unwrap());
    tweak(&mut cfg);
    (Arc::new(cfg), members)
}

pub fn idle(n: usize, tweak: impl FnOnce(&mut Config)) -> Sim<Idle> {
    let (cfg, members) = config(n, tweak);
    Sim::new(cfg, members, |_| Idle).unwrap()
}

/// A block a corrupt member makes on an honest member's chain.
pub fn forged<A: App>(sim: &Sim<A>, maker: u32, round: u32, item: &[u8]) -> Option<Arc<Block>> {
    let (_, node) = sim.honest().max_by_key(|(_, n)| n.height())?;
    let height = node.height();
    let header = Header {
        instance: sim.cfg.instance,
        epoch: sim.cfg.epoch(height)?.0,
        height,
        parent: node.chain().head(),
        maker,
        round,
    };
    let handoff = sim.cfg.handoff(height);
    Block::new(header, vec![item.to_vec()], Record::default(), handoff).map(Arc::new)
}

/// One act of the corrupt members: votes and proposals for any round near
/// the honest ones, for any value seen or nil, two for one round included.
pub fn misbehave<A: App>(sim: &mut Sim<A>, rng: &mut Rng) {
    let bad: Vec<usize> = sim.corrupt.iter().copied().collect();
    let Some(&m) = bad.get(rng.below(bad.len())) else {
        return;
    };
    let nodes: Vec<(u64, u32)> = sim
        .honest()
        .map(|(_, n)| (n.height(), n.control().round))
        .collect();
    let Some(&(height, now)) = nodes.get(rng.below(nodes.len())) else {
        return;
    };
    let round = (now + rng.below(3) as u32).saturating_sub(1);
    let (epoch, _, roster) = sim.cfg.epoch(height).unwrap();
    let Some(seat) = roster.seat_of(&sim.members.public[m]) else {
        return;
    };
    let blocks: Vec<Arc<Block>> = sim
        .log
        .iter()
        .filter_map(|(_, x)| match x {
            Msg::Proposal(p) if p.block.header().height == height => Some(p.block.clone()),
            _ => None,
        })
        .collect();
    let some = |rng: &mut Rng| blocks.get(rng.below(blocks.len() + 1)).cloned();
    if roster.powers().proposer(height, round) == seat && rng.chance(60) {
        let (block, valid_round) = match some(rng) {
            Some(b) if rng.chance(60) => {
                let vr = rng.below(round as usize + 1) as u32;
                (Some(b), (vr < round).then_some(vr))
            }
            _ => (forged(sim, seat, round, &rng.draw().to_le_bytes()), None),
        };
        if let Some(block) = block {
            let p = Proposal {
                round,
                block,
                valid_round,
                seat,
                polka: vec![],
                sig: vec![],
            };
            let msg = sim.sign_proposal(m, p);
            sim.inject(m, msg);
        }
        return;
    }
    if rng.chance(10) && height > 1 {
        let ratify = Ratify {
            instance: sim.cfg.instance,
            epoch,
            height: height - 1,
            closing: [0; 32],
            digest: keccak(&[&rng.draw().to_le_bytes()]),
            seat,
            ext: Extension::default(),
            sig: Default::default(),
        };
        let msg = sim.sign_ratify(m, ratify);
        sim.inject(m, msg);
        return;
    }
    let kind = if rng.chance(50) {
        Kind::Prevote
    } else {
        Kind::Precommit
    };
    let value = some(rng).map(|b| b.id());
    let v = Vote::new(
        kind,
        sim.cfg.instance,
        epoch,
        height,
        round,
        value,
        seat,
        Extension::default(),
    );
    let msg = sim.sign_vote(m, v);
    sim.inject(m, msg);
}

/// `steps` acts of an adversary that owns the network: it delivers, holds
/// back, fires timers, corrupts up to `f` members as it goes, and splits and
/// heals the network.
pub fn storm<A: App>(sim: &mut Sim<A>, rng: &mut Rng, steps: usize, f: usize) {
    let n = sim.nodes.len();
    for _ in 0..steps {
        match rng.below(100) {
            0..=69 => {
                // Newer messages first, mostly: old ones pile up otherwise.
                let from = sim.log.len().saturating_sub(4 * n);
                let from = if rng.chance(70) { from } else { 0 };
                let index = from + rng.below(sim.log.len() - from);
                sim.deliver(index, rng.below(n));
            }
            70..=84 => {
                let m = rng.below(n);
                let set: Vec<_> = sim.timers[m].iter().copied().collect();
                if let Some(t) = set.get(rng.below(set.len())) {
                    sim.timeout(m, *t);
                }
            }
            85..=95 => misbehave(sim, rng),
            96 => {
                let m = rng.below(n);
                if sim.corrupt.len() < f && !sim.corrupt.contains(&m) {
                    sim.corrupt(m);
                }
            }
            97 => {
                let groups = (0..n).map(|_| rng.below(2)).collect();
                sim.partition(groups);
            }
            _ => sim.partition(vec![]),
        }
    }
    sim.partition(vec![]);
}

/// Every honest member picks among its enabled rules by its own coin.
pub fn any_order<A: App>(sim: &mut Sim<A>, rng: &mut Rng) {
    for node in sim.nodes.iter_mut().flatten() {
        let mut own = Rng(rng.draw());
        node.set_pick(Box::new(move |rules| own.below(rules.len())));
    }
}

pub const RULES: [LockRule; 3] = [LockRule::Algorithm1, LockRule::CometV038, LockRule::CometV1];
