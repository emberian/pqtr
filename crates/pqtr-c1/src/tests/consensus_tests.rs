use super::support::*;
use crate::consensus::{Block, Proposal, TimeoutKind, Vote, VoteKind};
use crate::gauss::ShakeRng;
use crate::msg::Signed;
use crate::params::{Mechanism, Setup};
use crate::release::{self, PoolError, PoolState, PreMsg};
use crate::sim::{Event, Sim};
use crate::validator::{Extension, NetMsg, Trace, VoteMsg};
use pqtr_core::Hash;
use pqtr_core::sig::SIG_LEN;
use std::sync::Arc;

fn is_vote(m: &NetMsg, kind: VoteKind, height: u64, round: u32) -> bool {
    matches!(vote_of(m), Some((k, h, r, _)) if k == kind && h == height && r == round)
}

fn is_vote_for(m: &NetMsg, kind: VoteKind, height: u64, round: u32, id: Option<Hash>) -> bool {
    vote_of(m) == Some((kind, height, round, id))
}

fn is_proposal(m: &NetMsg, height: u64, round: u32) -> bool {
    matches!(m, NetMsg::Proposal(p) if p.body.height == height && p.body.round == round)
}

fn adv_vote(sim: &mut Sim, z: usize, kind: VoteKind, height: u64, round: u32, id: Option<Hash>) {
    let vote = Arc::new(sim.adv_sign(
        z,
        Vote {
            domain: sim.domain(),
            kind,
            height,
            round,
            block_id: id,
        },
    ));
    sim.inject_broadcast(z, NetMsg::Vote(VoteMsg { vote, ext: None }));
}

/// The schedule of the v1 audit (P1-2): honest validators precommit `v` in round 0, the
/// coalition withholds its precommit and delays the honest ones, everyone times out to round 1,
/// and then the round-0 precommits arrive and decide `v`.
fn late_round_decision(mutate: bool) -> Sim {
    let mut setup = toy(4, 1);
    if mutate {
        setup.mech = setup.mech.without(Mechanism::KeepPoolOnTimeout);
    }
    let z = 3usize;
    let mut sim = boot(setup, &[z], &[1], b"r7");
    // The corrupt validator's own precommits are replaced below.
    sim.corrupt_filter = Some(Box::new(|_, msg| {
        if matches!(vote_of(&msg), Some((VoteKind::Precommit, ..))) {
            Vec::new()
        } else {
            vec![msg]
        }
    }));
    sim.start_consensus(1, 1);
    // Round 0: proposal and prevotes reach everyone; every honest validator precommits v.
    sim.deliver_where(|m| is_proposal(&m.msg, 1, 0) || is_vote(&m.msg, VoteKind::Prevote, 1, 0));
    let honest = [0usize, 1, 2];
    for &i in &honest {
        assert!(
            sim.validators[i]
                .tm
                .has_vote_from(VoteKind::Precommit, 0, i)
        );
        assert!(sim.validators[i].tm.locked().is_some());
    }
    // The coalition precommits nil. Each honest validator sees it and one other honest precommit:
    // 2f + 1 precommits, but only two for v.
    adv_vote(&mut sim, z, VoteKind::Precommit, 1, 0, None);
    sim.deliver_where(|m| m.from == z && m.to < 3 && is_vote(&m.msg, VoteKind::Precommit, 1, 0));
    for (to, from) in [(0usize, 1usize), (1, 2), (2, 0)] {
        sim.deliver_where(|m| {
            m.to == to && m.from == from && is_vote(&m.msg, VoteKind::Precommit, 1, 0)
        });
    }
    assert!(honest.iter().all(|&i| !sim.validators[i].has_decided(1)));
    // The precommit timeout fires; everyone moves to round 1.
    let fired =
        sim.fire_timers_where(|at, t| at < 3 && t.kind == TimeoutKind::Precommit && t.round == 0);
    assert_eq!(fired, 3);
    assert!(honest.iter().all(|&i| sim.validators[i].tm.round == 1));
    // Now the delayed round-0 precommits arrive: v is decided on round 0's certificate.
    sim.deliver_where(|m| is_vote(&m.msg, VoteKind::Precommit, 1, 0));
    for &i in &honest {
        assert!(sim.validators[i].has_decided(1));
        assert_eq!(sim.validators[i].tm.decisions[&1].round, 0);
    }
    sim.run(1_000_000);
    sim
}

/// tests.md R-7.
#[test]
fn c1v2_pool_survives_late_round_decision() {
    let sim = late_round_decision(false);
    for i in 0..3 {
        assert!(
            matches!(
                sim.validators[i].pool_state(1),
                Some(PoolState::Consumed { .. })
            ),
            "released"
        );
        assert!(
            !sim.validators[i]
                .trace
                .iter()
                .any(|t| matches!(t, Trace::PoolRefused { .. }))
        );
    }
    let id = assert_released(&sim, 1);
    let ct = encrypt_to(&sim, &id, b"late decision");
    assert_eq!(
        decrypt_with(&sim, &id, key_of(&sim.validators[0], 1).unwrap(), &ct).unwrap(),
        b"late decision"
    );

    // Mutation (v1's erase-on-timeout): the decided height can never be released.
    let sim = late_round_decision(true);
    for i in 0..3 {
        assert!(sim.validators[i].has_decided(1));
        assert!(
            sim.validators[i].pool_state(1).is_none(),
            "mutation: the pool was erased on timeout"
        );
        assert!(sim.validators[i].trace.contains(&Trace::PoolRefused {
            height: 1,
            reason: PoolError::NoPool
        }));
        assert!(
            key_of(&sim.validators[i], 1).is_none(),
            "mutation: no key for a decided height"
        );
        assert_eq!(
            sent_pre(&sim.validators[i], 1) + sent_rel(&sim.validators[i], 1),
            0
        );
    }
}

fn random_schedule(setup: Setup, pipelined: bool, seed: u64) -> Sim {
    let mut sim = boot(setup, &[setup.n - 1], &[1, 2, 3], b"r8");
    for v in &mut sim.validators {
        v.config.pipelined = pipelined;
    }
    sim.record_events = true;
    sim.start_consensus(1, 3);
    let mut rng = ShakeRng::from_parts(&[b"r8-schedule", &seed.to_le_bytes()]);
    // A random asynchronous prefix, then synchrony.
    sim.run_random(&mut rng, 3_000, 30);
    sim.run(10_000_000);
    sim
}

/// tests.md R-8: no ω or ζ for height h leaves a validator before its local decision of h.
#[test]
fn c1v2_no_key_material_or_omega_before_decision() {
    let mut emitted = 0usize;
    for seed in 0..12u64 {
        let pipelined = seed % 2 == 1;
        let sim = random_schedule(toy(4, 1), pipelined, seed);
        let early = releases_before_decision(&sim);
        assert!(early.is_empty(), "seed {seed}: {early:?}");
        for h in 1..=3 {
            assert_released(&sim, h);
        }
        emitted += sim
            .events
            .iter()
            .filter(|e| matches!(e, Event::Emit { msg, .. } if is_pre(msg) || is_rel(msg) || matches!(msg, NetMsg::Vote(v) if v.ext.is_some())))
            .count();
        assert_no_honest_blamed(&sim);
    }
    assert!(emitted > 100, "the check saw release messages ({emitted})");

    // Mutation: ω on the height's own precommit (the timing L12 §1.3 rules out). The same
    // check now finds ω on the wire before the sender decided.
    let mut broken = toy(4, 1);
    broken.mech = broken.mech.without(Mechanism::PreAfterDecision);
    let sim = random_schedule(broken, false, 0);
    let early = releases_before_decision(&sim);
    assert!(!early.is_empty(), "mutation: early ω must be detected");
    assert!(early.iter().all(|e| e.what == "omega"));
}

/// The four-round execution of L12 §1.3 (`tendermint_exposure.py`): honest groups A and A'
/// (f each) precommit `v` in rounds 0 and 2, and `v'` is decided in round 3. The coalition Z
/// never signs two values in one round.
fn l12_schedule(mutate: bool) -> (Sim, Arc<Block>, Arc<Block>) {
    let mut setup = toy(10, 3);
    if mutate {
        setup.mech = setup.mech.without(Mechanism::PreAfterDecision);
    }
    let zs = [2usize, 3, 4];
    let a = [0usize, 1, 5];
    let a2 = [6usize, 7, 8];
    let c = 9usize;
    let honest = [0usize, 1, 5, 6, 7, 8, 9];
    let h = 1u64;
    let mut sim = boot(setup, &zs, &[1], b"l12");
    sim.record_events = true;
    // The coalition's puppets are silent; everything it sends is injected below.
    sim.corrupt_filter = Some(Box::new(|_, _| Vec::new()));
    sim.start_consensus(h, h);
    let is_honest = |i: usize| honest.contains(&i);
    let v: Arc<Block> = sim
        .queue
        .iter()
        .find_map(|m| match &m.msg {
            NetMsg::Proposal(p) => Some(p.body.block.clone()),
            _ => None,
        })
        .expect("validator 1 proposed");
    let v2 = Arc::new(Block {
        height: h,
        payload: b"the other value".to_vec(),
    });
    let (vid, v2id) = (v.id(), v2.id());

    // One round of the schedule: `value` is proposed (by an honest proposer in round 0, by Z
    // afterwards); `voters` see the proposal in time and may prevote it; `polka_to` see the
    // 2f + 1 prevotes for it in time and precommit it; everyone else precommits nil on timeout.
    let round = |sim: &mut Sim,
                 r: u32,
                 value: &Arc<Block>,
                 vr: i32,
                 see_proposal: &[usize],
                 polka_to: &[usize]| {
        let id = value.id();
        if r > 0 {
            let proposer = zs[r as usize - 1];
            let p = Arc::new(sim.adv_sign(
                proposer,
                Proposal {
                    domain: sim.domain(),
                    height: h,
                    round: r,
                    block: value.clone(),
                    valid_round: vr,
                },
            ));
            sim.inject_broadcast(proposer, NetMsg::Proposal(p));
        }
        sim.deliver_where(|m| see_proposal.contains(&m.to) && is_proposal(&m.msg, h, r));
        // Whoever did not prevote on the proposal times out and prevotes nil.
        sim.fire_timers_where(|at, t| {
            is_honest(at) && t.kind == TimeoutKind::Propose && t.round == r
        });
        for &z in &zs {
            adv_vote(sim, z, VoteKind::Prevote, h, r, Some(id));
        }
        // The polka reaches `polka_to` only.
        sim.deliver_where(|m| {
            polka_to.contains(&m.to) && is_vote_for(&m.msg, VoteKind::Prevote, h, r, Some(id))
        });
        // The others see 2f + 1 prevotes from honest validators, not a polka, and time out.
        sim.deliver_where(|m| {
            is_honest(m.to)
                && !polka_to.contains(&m.to)
                && is_honest(m.from)
                && is_vote(&m.msg, VoteKind::Prevote, h, r)
        });
        sim.fire_timers_where(|at, t| {
            is_honest(at) && t.kind == TimeoutKind::Prevote && t.round == r
        });
        // Honest precommits reach honest validators; Z withholds its own.
        sim.deliver_where(|m| {
            is_honest(m.to) && is_honest(m.from) && is_vote(&m.msg, VoteKind::Precommit, h, r)
        });
    };
    let next_round = |sim: &mut Sim, r: u32| {
        sim.fire_timers_where(|at, t| {
            is_honest(at) && t.kind == TimeoutKind::Precommit && t.round == r
        });
        for &i in &honest {
            assert_eq!(
                sim.validators[i].tm.round,
                r + 1,
                "validator {i} after round {r}"
            );
        }
    };
    let precommitted = |sim: &Sim, who: &[usize], r: u32, id: Hash| {
        who.iter().all(|&i| {
            sim.events.iter().any(|e| matches!(e, Event::Emit { from, msg } if *from == i && is_vote_for(msg, VoteKind::Precommit, h, r, Some(id))))
        })
    };

    // Round 0: v proposed by honest validator 1. A and c prevote v; only A sees the polka.
    round(&mut sim, 0, &v, -1, &[0, 5, c], &a);
    assert!(precommitted(&sim, &a, 0, vid));
    next_round(&mut sim, 0);
    // Round 1: Z proposes v'. A is locked on v and prevotes nil; A' and c prevote v'. A sees the
    // polka for v' while in step prevote and re-locks (line 36).
    round(&mut sim, 1, &v2, -1, &honest, &a);
    assert!(precommitted(&sim, &a, 1, v2id));
    next_round(&mut sim, 1);
    // Round 2: Z re-proposes v with valid round 0, after the round-0 prevotes reach A' and c.
    sim.deliver_where(|m| {
        is_honest(m.to) && is_vote_for(&m.msg, VoteKind::Prevote, h, 0, Some(vid))
    });
    round(&mut sim, 2, &v, 0, &honest, &a2);
    assert!(precommitted(&sim, &a2, 2, vid));
    next_round(&mut sim, 2);
    // Round 3: Z re-proposes v' with valid round 1; A and c prevote and precommit it; Z joins.
    sim.deliver_where(|m| {
        is_honest(m.to) && is_vote_for(&m.msg, VoteKind::Prevote, h, 1, Some(v2id))
    });
    round(&mut sim, 3, &v2, 1, &honest, &[0, 1, 5, c]);
    for &z in &zs {
        adv_vote(&mut sim, z, VoteKind::Precommit, h, 3, Some(v2id));
    }
    sim.deliver_where(|m| is_honest(m.to) && is_vote(&m.msg, VoteKind::Precommit, h, 3));
    for &i in &honest {
        assert_eq!(
            sim.validators[i].tm.decisions[&h].block.id(),
            v2id,
            "validator {i} decides v'"
        );
    }
    sim.run(1_000_000);
    (sim, v, v2)
}

#[test]
fn c1v2_l12_four_round_schedule_exposes_nothing() {
    let (sim, v, v2) = l12_schedule(false);
    let h = 1u64;
    let losing_id = release::identity(&sim.setup, h, &v.outcome());
    let decided_id = release::identity(&sim.setup, h, &v2.outcome());
    // 2f honest validators sent a precommit for the losing value v.
    let precommitters_of_v = sim
        .honest()
        .into_iter()
        .filter(|&i| {
            sim.events.iter().any(|e| {
                matches!(e, Event::Emit { from, msg } if *from == i
            && matches!(vote_of(msg), Some((VoteKind::Precommit, 1, _, Some(id))) if id == v.id()))
            })
        })
        .count();
    assert_eq!(precommitters_of_v, 2 * sim.setup.f);
    // None of them, and nobody else honest, sent ω or ζ for the losing outcome.
    let for_losing = sim
        .events
        .iter()
        .filter(|e| match e {
            Event::Emit { from, msg } if sim.is_honest(*from) => match msg {
                NetMsg::Pre(m) => m.body.id == losing_id,
                NetMsg::Rel(m) => m.body.id == losing_id,
                NetMsg::Vote(vm) => vm.ext.is_some(),
                _ => false,
            },
            _ => false,
        })
        .count();
    assert_eq!(for_losing, 0);
    assert!(releases_before_decision(&sim).is_empty());
    // The decided outcome is released; its key does not open a ciphertext for the losing one.
    assert_eq!(assert_released(&sim, h), decided_id);
    let key = key_of(&sim.validators[0], h).unwrap();
    let ct = encrypt_to(&sim, &losing_id, b"for the outcome that lost");
    assert!(decrypt_with(&sim, &losing_id, key, &ct).is_err());

    // Mutation: with ω on the precommit, the 2f honest validators that precommitted v emit ω
    // for the losing outcome, and their pools are then bound to it: the decided outcome cannot
    // be released.
    let (sim, v, _) = l12_schedule(true);
    let losing_id = release::identity(&sim.setup, h, &v.outcome());
    let omegas_for_losing = sim
        .events
        .iter()
        .filter(|e| match e {
            Event::Emit {
                from,
                msg: NetMsg::Vote(vm),
            } if sim.is_honest(*from) => {
                matches!(&vm.ext, Some(Extension::Pre(m)) if m.body.id == losing_id)
            }
            _ => false,
        })
        .count();
    assert_eq!(
        omegas_for_losing,
        2 * sim.setup.f,
        "mutation: 2f honest ω for the losing outcome"
    );
    assert!(!releases_before_decision(&sim).is_empty());
    assert!(
        key_of(&sim.validators[0], h).is_none(),
        "mutation: the decided height is unreleasable"
    );
}

fn pipelined_garbage_extensions(mutate: bool) -> Sim {
    let mut setup = toy(4, 1);
    if mutate {
        setup.mech = setup.mech.without(Mechanism::VoteIgnoresExtension);
    }
    let z = 3usize;
    let mut sim = boot(setup, &[z], &[1, 2], b"r9");
    for v in &mut sim.validators {
        v.config.pipelined = true;
    }
    // Z votes as the protocol says, but every extension it attaches at height 2 is garbage:
    // bytes on its prevote, an ω message with an invalid signature on its precommit.
    sim.corrupt_filter = Some(Box::new(|from, msg| match msg {
        NetMsg::Vote(vm) if vm.vote.body.height == 2 => {
            let ext = match vm.vote.body.kind {
                VoteKind::Prevote => Extension::Opaque(vec![0xff; 100]),
                VoteKind::Precommit => Extension::Pre(Arc::new(Signed::from_parts(
                    PreMsg {
                        height: 1,
                        pool: 1,
                        id: b"junk".to_vec(),
                        dc_digest: [0; 32],
                        pool_rec: [0; 32],
                        omega: crate::ring::Poly(vec![1; 256]),
                    },
                    from,
                    vec![0; SIG_LEN],
                ))),
            };
            vec![NetMsg::Vote(VoteMsg {
                vote: vm.vote,
                ext: Some(ext),
            })]
        }
        // Z sends no standalone ω or ζ either.
        NetMsg::Pre(_) | NetMsg::Echo(_) | NetMsg::Rel(_) => Vec::new(),
        other => vec![other],
    }));
    sim.start_consensus(1, 2);
    // Honest validator 2 is slow at height 2: its votes are held back. A quorum then needs Z.
    sim.deliver_where(|m| !(m.from == 2 && matches!(vote_of(&m.msg), Some((_, 2, _, _)))));
    sim
}

/// tests.md R-9.
#[test]
fn c1v2_vote_validity_independent_of_extensions() {
    // The honest pipelined flow: ω(1) rides on prevotes of height 2 and the echo of w(1) on
    // precommits of height 2. ζ(1) needs n - f echoes, so it follows the precommits and is the
    // one standalone message of the height.
    let mut sim = boot(toy(4, 1), &[], &[1, 2], b"r9-honest");
    for v in &mut sim.validators {
        v.config.pipelined = true;
    }
    sim.record_events = true;
    sim.start_consensus(1, 2);
    sim.run(1_000_000);
    assert_released(&sim, 1);
    assert_released(&sim, 2);
    let standalone_h1 = |want: &dyn Fn(&NetMsg) -> bool| {
        sim.events
            .iter()
            .filter(
                |e| matches!(e, Event::Emit { msg, .. } if want(msg) && height_of(msg) == Some(1)),
            )
            .count()
    };
    assert_eq!(
        standalone_h1(&|m| is_pre(m) || is_echo(m)),
        0,
        "ω and the echo of height 1 ride on the votes of height 2"
    );
    assert_eq!(standalone_h1(&is_rel), 4);
    assert_eq!(sim.net.msgs["prevote+ext"].0, 4);
    assert_eq!(sim.net.msgs["precommit+ext"].0, 4);
    assert!(releases_before_decision(&sim).is_empty());

    // Garbage extensions on Z's votes: the votes still count, so validators 0 and 1 decide
    // height 2 with Z's votes while validator 2's are delayed.
    let mut sim = pipelined_garbage_extensions(false);
    assert!(sim.validators[0].has_decided(2) && sim.validators[1].has_decided(2));
    sim.run(1_000_000);
    assert_released(&sim, 1);
    assert_released(&sim, 2);

    // Mutation: if a bad extension invalidates the vote, Z's votes are discarded and nothing is
    // decided until the slow validator's votes arrive: f validators hold a veto over progress.
    let mut sim = pipelined_garbage_extensions(true);
    assert!(
        !sim.validators[0].has_decided(2) && !sim.validators[1].has_decided(2),
        "mutation: Z's votes were rejected"
    );
    sim.run(1_000_000);
    assert!(sim.validators[0].has_decided(2));
}
