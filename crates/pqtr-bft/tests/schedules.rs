//! Named executions, and random schedules with the network and up to f
//! members in the adversary's hands.
mod common;
use common::*;
use pqtr_bft::machine::{Kind, LockRule, Rule, Value};
use pqtr_bft::msg::{Extension, Msg, Vote};
use pqtr_bft::node::{Idle, Reject};
use pqtr_bft::roster::Threshold;
use pqtr_bft::script::{Player, play};
use pqtr_bft::sim::{Rng, Sim};
use std::collections::{BTreeMap, BTreeSet};

fn fixture(text: &str) -> Player<Idle> {
    play(text, |_| Idle).unwrap_or_else(|e| panic!("{e:?}"))
}

#[test]
fn six_rounds() {
    fixture(include_str!("../fixtures/six_rounds_n7.txt"));
    fixture(include_str!("../fixtures/six_rounds_n4.txt"));
}

#[test]
fn six_rounds_comet() {
    fixture(include_str!("../fixtures/six_rounds_comet_n7.txt"));
}

#[test]
fn late_corruption() {
    fixture(include_str!("../fixtures/late_corruption_n4.txt"));
}

#[test]
fn two_proposals() {
    fixture(include_str!("../fixtures/two_proposals_n4.txt"));
}

#[test]
fn skip_by_proposal() {
    fixture(include_str!("../fixtures/skip_by_proposal_n4.txt"));
}

#[test]
fn scripts_say_what_is_wrong() {
    let err = |t: &str| play(t, |_| Idle).err().map(|e| e.0);
    assert_eq!(err("net 4\nstart\nexpect round 0 1"), Some(3));
    assert_eq!(err("start"), Some(1));
    assert_eq!(err("net 4\nprevote 9 0 nil"), Some(2));
    assert_eq!(err("net 4\nstart\ntimeout prevote 0"), Some(3));
    assert_eq!(err("net 4 # four\n\nstart"), None);
}

// If members honest now of more than f have precommitted v in one round,
// every decision so far is v.
fn locking(sim: &Sim<Idle>) {
    let mut by = BTreeMap::<_, BTreeSet<usize>>::new();
    for (m, x) in &sim.log {
        if let Msg::Vote(v) = x
            && v.kind == Kind::Precommit
            && let Some(id) = v.value
            && !sim.corrupt.contains(m)
        {
            by.entry((v.height, v.round, id)).or_default().insert(*m);
        }
    }
    for ((height, _, id), who) in by {
        if who.len() > sim.cfg.roster(height).unwrap().powers().faults() as usize {
            for (_, node) in sim.honest() {
                if let Some(d) = node.chain().at(height) {
                    assert_eq!(d.block.id(), id);
                }
            }
        }
    }
}

fn random_run(n: usize, rule: LockRule, seed: u64, steps: usize) -> Sim<Idle> {
    let mut rng = Rng(seed);
    let mut sim = idle(n, |c| c.rule = rule);
    any_order(&mut sim, &mut rng);
    sim.start();
    let f = (n - 1) / 3;
    storm(&mut sim, &mut rng, steps, f);
    assert!(sim.agreement(), "seed {seed}");
    locking(&sim);
    let goal = sim.honest().map(|x| x.1.height()).max().unwrap() + 2;
    let done = |s: &Sim<Idle>| s.honest().all(|(_, n)| n.height() > goal);
    let time = sim.run(&mut rng, 5, 100_000, done);
    assert!(
        time.is_some(),
        "seed {seed}: no progress after stabilisation"
    );
    assert!(sim.agreement(), "seed {seed}");
    locking(&sim);
    for (_, node) in sim.honest() {
        for e in &node.evidence {
            let roster = sim.cfg.roster(1).unwrap();
            let guilty = e.convicts(&sim.cfg.instance, roster);
            assert!(!guilty.is_empty());
            assert!(guilty.iter().all(|s| sim.corrupt.contains(&(*s as usize))));
        }
        // Validity: every decided block passes a fresh replay.
        let mut replay = pqtr_bft::chain::Chain::new(sim.cfg.clone());
        for h in 1..=node.chain().height() {
            let d = node.chain().at(h).unwrap();
            assert_eq!(replay.check(&d.block), Ok(()));
            assert!(d.commit.decides(&d.block, sim.cfg.roster(h).unwrap()));
            replay.push(d.clone());
        }
        assert_eq!(
            replay.digest(replay.height()),
            node.chain().digest(replay.height())
        );
    }
    sim
}

#[test]
fn random_schedules_agree_and_then_progress() {
    let (mut rounds, mut fired) = (0, BTreeSet::new());
    for rule in RULES {
        for seed in 0..40 {
            let sim = random_run(4, rule, seed, 600);
            for (_, _, r) in &sim.trace {
                if let Rule::L49 { round, .. } = r {
                    rounds = rounds.max(*round);
                }
                let name = format!("{r:?}");
                fired.insert(name.split([' ', '{']).next().unwrap().to_string());
            }
        }
    }
    // The storm reaches every rule and decisions in later rounds.
    let all = [
        "L22", "L28", "L34", "L36", "L44", "L47", "L49", "L55", "Start", "Timeout", "Unlock",
    ];
    assert_eq!(fired, all.iter().map(|s| s.to_string()).collect());
    assert!(rounds >= 3, "{rounds}");
}

#[test]
fn random_schedules_seven() {
    for seed in 100..112 {
        random_run(7, LockRule::Algorithm1, seed, 1500);
    }
}

#[test]
fn honest_network_decides_in_round_zero() {
    let mut sim = idle(4, |_| {});
    sim.start();
    let done = |s: &Sim<Idle>| s.honest().all(|(_, n)| n.height() > 5);
    sim.run(&mut Rng(3), 3, 10_000, done).unwrap();
    for (_, node) in sim.honest() {
        assert!((1..=5).all(|h| node.chain().at(h).unwrap().commit.round == 0));
        assert!(node.evidence.is_empty() && node.alarm.is_none());
    }
    assert!(sim.refused.is_empty());
}

#[test]
fn unequal_powers() {
    // Member 0 alone is f + 1 of 3f + 1 = 10; members 1 to 6 together lack
    // a quorum without it.
    let (cfg, members) = config(7, |_| {});
    let powers: Vec<_> = [4, 1, 1, 1, 1, 1, 1].into_iter().enumerate().collect();
    let mut cfg = (*cfg).clone();
    cfg.epochs = [(1, members.roster(&powers).unwrap())].into();
    let mut sim = Sim::new(cfg.into(), members, |_| Idle).unwrap();
    sim.crash(4);
    sim.crash(5);
    sim.crash(6);
    sim.start();
    let done = |s: &Sim<Idle>| s.honest().all(|(_, n)| n.height() > 3);
    assert!(sim.run(&mut Rng(1), 3, 10_000, done).is_some());
    sim.crash(0);
    let done = |s: &Sim<Idle>| s.honest().all(|(_, n)| n.height() > 6);
    assert!(sim.run(&mut Rng(1), 3, 10_000, done).is_none());
}

#[test]
fn flooding_is_bounded() {
    let mut sim = idle(4, |_| {});
    sim.corrupt(3);
    sim.start();
    let epoch = 0;
    let vote = |sim: &Sim<Idle>, kind, height, round, tag: u64| {
        let value = Some(pqtr_core::keccak(&[&tag.to_le_bytes()]));
        let i = sim.cfg.instance;
        let v = Vote::new(
            kind,
            i,
            epoch,
            height,
            round,
            value,
            3,
            Extension::default(),
        );
        sim.sign_vote(3, v)
    };
    let mut refused = BTreeMap::<String, usize>::new();
    let mut peak = 0;
    for tag in 0..600u64 {
        let kind = [Kind::Prevote, Kind::Precommit][tag as usize % 2];
        let (height, round) = match tag % 5 {
            0 => (1, 0),
            1 => (1, tag as u32 * 1000),
            2 => (2, tag as u32),
            3 => (3, 5),
            _ => (4 + tag, 0),
        };
        let msg = vote(&sim, kind, height, round, tag);
        let node = sim.nodes[0].as_mut().unwrap();
        if let Err(e) = node.handle(&msg) {
            *refused.entry(format!("{e:?}")).or_default() += 1;
        }
        peak = peak.max(node.held());
    }
    // Proposals of the rounds seat 3 leads.
    for i in 0..60u32 {
        let block = forged(&sim, 3, 2, &i.to_le_bytes()).unwrap();
        let p = pqtr_bft::msg::Proposal {
            round: 2 + 4 * (i % 12),
            block,
            valid_round: None,
            seat: 3,
            polka: vec![],
            sig: vec![],
        };
        let msg = sim.sign_proposal(3, p);
        let node = sim.nodes[0].as_mut().unwrap();
        let _ = node.handle(&msg);
        peak = peak.max(node.held());
    }
    // Per height: the window's 9 rounds and 4 beyond, two kinds, two values;
    // four proposals in each round.
    let bound = 3 * 13 * (2 * 2 + 4);
    assert!(peak <= bound, "{peak} > {bound}");
    assert!(refused.contains_key("Ahead"));
    assert!(refused.contains_key("Full(Votes)"));
    assert!(sim.nodes[0].as_ref().unwrap().evidence.len() == 1);
    // Garbage does not get in, whatever it says.
    let mut bad = match vote(&sim, Kind::Prevote, 1, 0, 9) {
        Msg::Vote(v) => v,
        _ => unreachable!(),
    };
    let node = sim.nodes[0].as_mut().unwrap();
    bad.seat = 2;
    assert_eq!(
        node.handle(&Msg::Vote(bad.clone())).err(),
        Some(Reject::Signature)
    );
    bad.seat = 77;
    assert_eq!(
        node.handle(&Msg::Vote(bad.clone())).err(),
        Some(Reject::Signature)
    );
    bad.height = u64::MAX;
    assert_eq!(node.handle(&Msg::Vote(bad)).err(), Some(Reject::Range));
    // And the flooded node still decides with the others.
    let done = |s: &Sim<Idle>| s.honest().all(|(_, n)| n.height() > 3);
    assert!(sim.run(&mut Rng(2), 3, 20_000, done).is_some());
}

// A seat signs three values of one round, showing one member two and the
// others the third. The proposal that names that round brings its prevotes,
// or the first member could never follow.
#[test]
fn a_full_seat_does_not_hide_a_quorum() {
    let text = "net 4\ncorrupt 3\nstart\nname u 0\n\
        block a 3 9\nblock b 3 9\nprevote 3 0 a\nprevote 3 0 b\ngive prevote 0 from 3 to 0\n\
        give proposal 0 to 2\nprevote 3 0 u\ngive prevote 0 u from 1 2 3 to 1 2\nexpect locked 1 u 0\n\
        expect locked 2 u 0\ntimeout propose 0\ngive prevote 0 from 1 2 3 to 0\n\
        timeout prevote 0\ngive precommit 0 from * to *\ntimeout precommit *\n\
        give proposal 1 to 0 1\nexpect round 0 1\n\
        give prevote 1 from * to *\ngive precommit 1 from * to *\nexpect decided * u\n";
    fixture(text);
}

#[test]
fn restart_does_not_sign_twice() {
    for seed in 0..12 {
        let mut rng = Rng(seed);
        let mut sim = idle(4, |_| {});
        any_order(&mut sim, &mut rng);
        sim.start();
        for _ in 0..12 {
            storm(&mut sim, &mut rng, 40, 0);
            let m = rng.below(4);
            let app = sim.crash(m).unwrap();
            storm(&mut sim, &mut rng, 20, 0);
            let before = sim.disk[m].clone().map(|d| d.control);
            sim.restart(m, app).unwrap();
            assert_eq!(sim.nodes[m].as_ref().map(|n| n.control().clone()), before);
        }
        // Everything an honest seat ever signed, restarts included.
        let mut votes = BTreeMap::new();
        let mut ratifies = BTreeMap::new();
        for (m, x) in &sim.log {
            match x {
                Msg::Vote(v) => {
                    let first = votes.entry((*m, v.kind, v.height, v.round)).or_insert(v);
                    assert_eq!(*first, v, "seed {seed}");
                }
                Msg::Ratify(r) => {
                    assert_eq!(*ratifies.entry((*m, r.height)).or_insert(r), r);
                }
                _ => {}
            }
        }
        let done = |s: &Sim<Idle>| s.honest().all(|(_, n)| n.height() > 4);
        assert!(sim.run(&mut rng, 3, 50_000, done).is_some(), "seed {seed}");
        assert!(sim.agreement());
    }
}

#[test]
fn a_member_far_behind_catches_up() {
    let mut sim = idle(4, |_| {});
    sim.start();
    sim.partition(vec![0, 0, 0, 1]);
    let ahead = |s: &Sim<Idle>| s.nodes[0].as_ref().unwrap().height() > 9;
    // Member 3 leads every fourth height, which then takes a second round.
    sim.run(&mut Rng(4), 3, 50_000, ahead).unwrap();
    assert_eq!(sim.nodes[3].as_ref().unwrap().height(), 1);
    sim.partition(vec![]);
    let done = |s: &Sim<Idle>| s.honest().all(|(_, n)| n.height() > 12);
    sim.run(&mut Rng(5), 3, 50_000, done).unwrap();
    assert!(sim.agreement());
}

#[test]
fn a_certificate_forms_at_the_threshold_asked() {
    struct Count(Vec<u64>);
    impl pqtr_bft::node::App for Count {
        fn certified(
            &mut self,
            chain: &pqtr_bft::chain::Chain,
            cert: &pqtr_bft::msg::Certificate,
        ) -> Vec<Vec<u8>> {
            assert_eq!(chain.digest(cert.height), Some(cert.digest));
            self.0.push(cert.height);
            vec![vec![7]]
        }
    }
    for (rule, forms) in [(Threshold::Quorum, true), (Threshold::All, false)] {
        let (cfg, members) = config(4, |_| {});
        let mut sim = Sim::new(cfg, members, |_| Count(vec![])).unwrap();
        for node in sim.nodes.iter_mut().flatten() {
            node.threshold = rule;
        }
        sim.crash(3);
        sim.start();
        let done = |s: &Sim<Count>| s.honest().all(|(_, n)| n.height() > 2);
        sim.run(&mut Rng(4), 3, 50_000, done).unwrap();
        for (_, node) in sim.honest() {
            assert_eq!(node.app.0.starts_with(&[1]), forms);
        }
        let shares = |m: &&(usize, Msg)| matches!(m.1, Msg::App { .. });
        assert_eq!(sim.log.iter().filter(shares).count() > 0, forms);
    }
}

#[test]
fn a_restarted_member_repeats_its_votes() {
    let mut sim = idle(4, |_| {});
    sim.start();
    // Height 1, led by member 1: member 0 prevotes, crashes, is offered
    // the proposal again, sees the quorum, precommits, crashes.
    sim.deliver_where(&[0, 2, 3], |_, m| matches!(m, Msg::Proposal(_)));
    sim.crash(0);
    sim.restart(0, Idle).unwrap();
    sim.deliver_where(&[0], |_, m| match m {
        Msg::Proposal(_) => true,
        Msg::Vote(v) => v.kind == Kind::Prevote,
        _ => false,
    });
    assert!(sim.nodes[0].as_ref().unwrap().control().locked.is_some());
    sim.crash(0);
    let before = sim.log.len();
    sim.restart(0, Idle).unwrap();
    let kinds: Vec<_> = sim.log[before..]
        .iter()
        .filter_map(|(m, x)| match x {
            Msg::Vote(v) => Some((*m, v.kind)),
            _ => None,
        })
        .collect();
    assert_eq!(kinds, [(0, Kind::Prevote), (0, Kind::Precommit)]);
}

#[test]
fn a_commit_must_decide_its_block() {
    let mut sim = idle(4, |_| {});
    sim.start();
    sim.partition(vec![0, 0, 0, 1]);
    let ahead = |s: &Sim<Idle>| s.nodes[0].as_ref().unwrap().height() > 2;
    sim.run(&mut Rng(4), 3, 50_000, ahead).unwrap();
    let get = |h| match sim.nodes[0].as_ref().unwrap().commit(h) {
        Some(Msg::Commit { block, commit }) => (block, commit),
        _ => unreachable!(),
    };
    let ((b1, c1), (b2, c2)) = (get(1), get(2));
    let node = sim.nodes[3].as_mut().unwrap();
    let mut give = |block: &std::sync::Arc<pqtr_bft::msg::Block>,
                    commit: &pqtr_bft::msg::Commit| {
        let msg = Msg::Commit {
            block: block.clone(),
            commit: commit.clone(),
        };
        node.handle(&msg).map(|_| node.height())
    };
    let mut few = c1.clone();
    few.votes.pop();
    assert_eq!(give(&b1, &few), Err(Reject::Commit));
    assert_eq!(give(&b1, &c2), Err(Reject::Commit));
    assert_eq!(give(&b2, &c2), Err(Reject::Ahead));
    assert_eq!(give(&b1, &c1), Ok(2));
    assert_eq!(give(&b1, &c1), Err(Reject::Old));
    assert_eq!(give(&b2, &c2), Ok(3));
}
