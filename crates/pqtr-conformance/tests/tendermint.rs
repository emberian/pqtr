//! The Tendermint step function: `pqtr_tske::bft::Node` against `tstep` of
//! Tendermint_Model.thy. See `tm/mod.rs` for how a node's actions are named as model events.
//!
//! What is compared: every action of a node is a step the model takes (with and, where the
//! schedule allows, under the strict guards), and after every call the model's round, step,
//! locked value, locked round and decision of the party are the node's. A nil prevote on a
//! valid proposal is checked the other way too: the model must refuse the prevote for it.
//!
//! The model keeps no valid value and takes proposals from the environment, so the proposer's
//! rule (Algorithm 1, lines 14 to 19) and `Node`'s valid value are not compared with anything.
mod tm;

use pqtr_conformance::{Rng, Runner};
use pqtr_tske::bft::{Msg, Timeout, VoteKind};
use pqtr_tske::params::Seat;
use std::panic::{AssertUnwindSafe, catch_unwind};
use tm::{FIRST_HEIGHT, Stats, Tm, proposal, votes};

const H: u64 = FIRST_HEIGHT;

/// The exported step function runs the model theory's own six-round execution under the
/// strict guards and reaches the facts proved there (`six_facts`); with one event left out it
/// stops, unless nothing later depends on the event.
#[test]
fn the_model_runs_its_six_rounds() {
    let Some(mut r) = Runner::start(&[
        "tm_six",
        "tm_six_len",
        "tm_new",
        "tm_pstate",
        "tm_precommitters",
    ]) else {
        return;
    };
    let len = r.ints("tm_six_len")[0];
    assert_eq!(len, 60);
    let m = r.ints("tm_new")[0];
    assert_eq!(r.call(&format!("tm_six {m} 1 1 0")), "1");
    // dec (ps six_final 0) = Some (5, True); parties 0, 1, 2 precommitted False in rounds 0, 2, 4.
    assert_eq!(r.call(&format!("tm_pstate {m} 0")), "5 2 1 1 1 5 1 5 1");
    for (round, value, count) in [
        (0, 0, 1),
        (2, 0, 1),
        (4, 0, 1),
        (5, 1, 3),
        (1, 0, 0),
        (5, 0, 0),
    ] {
        assert_eq!(
            r.ints(&format!("tm_precommitters {m} {round} 1 {value}"))[0],
            count,
            "round {round}"
        );
    }
    assert_eq!(r.call(&format!("tm_corrupted {m} 3")), "1");
    // Without the strict guards as well, and not with f = 0 (no corruption is allowed there).
    let m = r.ints("tm_new")[0];
    assert_eq!(r.call(&format!("tm_six {m} 1 0 0")), "1");
    let m = r.ints("tm_new")[0];
    assert_eq!(r.call(&format!("tm_six {m} 0 1 0")), "0 0");
    // Leave one event out. The run stops at a later event, except for two that nothing
    // follows: the last nil precommit of party 2 (event 57) and the decision (event 59).
    for k in 0..len {
        let m = r.ints("tm_new")[0];
        let reply = r.call(&format!("tm_six {m} 1 1 1 {k}"));
        match k {
            57 => assert_eq!(
                (reply.as_str(), r.call(&format!("tm_pstate {m} 2"))),
                ("1", "5 1 1 0 1 4 0".to_string())
            ),
            59 => assert_eq!(
                (reply.as_str(), r.call(&format!("tm_pstate {m} 0"))),
                ("1", "5 2 1 1 1 5 0".to_string())
            ),
            _ => assert!(
                reply.starts_with("0 "),
                "without event {k} the run goes through: {reply}"
            ),
        }
    }
}

const G0: [Seat; 2] = [1, 3];
const G1: [Seat; 2] = [2, 5];
const G2: [Seat; 1] = [0];
const Z: [Seat; 2] = [4, 6];
const HONEST: [Seat; 5] = [0, 1, 2, 3, 5];

/// The schedule of `six_rounds` in pqtr-tske's `tests_roundkey.rs` (n = 7, f = 2): honest
/// proposers lead rounds 0, 1, 2 and 4 and propose what the algorithm tells them, Z leads
/// rounds 3 and 5. Every honest validator precommits u in some round and w is decided.
/// Run beside the model under the strict guards. Two changes from that test: a locked
/// validator is handed the proposal it must refuse, in rounds 1 and 3, where the Rust test
/// lets its propose timer fire. Returns the harness, u and w.
fn six_rounds(tag: &str) -> Option<(Tm, pqtr_tske::bft::Block, pqtr_tske::bft::Block)> {
    use VoteKind::*;
    let mut st = Tm::new(tag, 7, true)?;
    Z.iter().for_each(|&z| st.corrupt(z));
    let g01: Vec<Seat> = G0.iter().chain(&G1).copied().collect();
    let g02: Vec<Seat> = G0.iter().chain(&G2).copied().collect();
    let g12: Vec<Seat> = G1.iter().chain(&G2).copied().collect();
    let with_z = |seats: &[Seat]| -> Vec<Seat> { seats.iter().chain(&Z).copied().collect() };
    let z_prevotes = |st: &mut Tm, round: u32, block: &pqtr_tske::bft::Block| {
        Z.iter().for_each(|&s| {
            st.byz_vote(s, Prevote, H, round, Some(block.hash()));
        });
    };
    let time_out =
        |st: &mut Tm, seats: &[Seat], t: Timeout| seats.iter().for_each(|&s| st.timeout(s, t));
    let advance = |st: &mut Tm, round: u32| {
        st.deliver_where(&HONEST, votes(Precommit, H, round, &HONEST));
        time_out(st, &HONEST, Timeout::Precommit);
        for s in HONEST {
            let v = st.view(s);
            assert_eq!((v.height, v.round), (H, round + 1));
        }
    };
    let miss_the_polka = |st: &mut Tm, round: u32, seats: &[Seat]| {
        st.deliver_where(seats, votes(Prevote, H, round, &HONEST));
        time_out(st, seats, Timeout::Prevote);
    };
    st.nodes[1].as_mut().unwrap().outcome = 0;
    st.nodes[2].as_mut().unwrap().outcome = 1;
    st.start();

    // Round 0. Seat 1 proposes u. G0, G1 and Z prevote it; G0 sees the polka and locks u.
    let u = st.block_of(H, 0);
    st.deliver_where(&g01, proposal(H, 0));
    time_out(&mut st, &G2, Timeout::Propose);
    z_prevotes(&mut st, 0, &u);
    st.deliver_where(&G0, votes(Prevote, H, 0, &with_z(&g01)));
    miss_the_polka(&mut st, 0, &g12);
    advance(&mut st, 0);

    // Round 1. Seat 2 proposes w. G1, G2 and Z prevote it: a polka no honest validator sees.
    let w = st.block_of(H, 1);
    assert_eq!((u.outcome, w.outcome), (0, 1));
    // G0 holds its lock on u and refuses w (line 22), where the Rust test lets it time out.
    st.deliver_where(&HONEST, proposal(H, 1));
    z_prevotes(&mut st, 1, &w);
    miss_the_polka(&mut st, 1, &HONEST);
    advance(&mut st, 1);

    // Round 2. Seat 3 (G0) re-proposes u, its valid value, justified by round 0. G1 locks u.
    assert_eq!(st.proposed_in(H, 2), (u.clone(), 0));
    st.deliver_where(&G1, votes(Prevote, H, 0, &Z));
    st.deliver_where(&g01, proposal(H, 2));
    time_out(&mut st, &G2, Timeout::Propose);
    z_prevotes(&mut st, 2, &u);
    st.deliver_where(&G1, votes(Prevote, H, 2, &with_z(&g01)));
    miss_the_polka(&mut st, 2, &g02);
    advance(&mut st, 2);

    // Round 3. Z re-proposes w, justified by round 1. G0 (locked in round 0) and G2 prevote it.
    st.byz_propose(4, 3, w.clone(), 1);
    // G1, locked in round 2, sees the same polka of round 1 and refuses (line 28).
    st.deliver_where(&HONEST, votes(Prevote, H, 1, &Z));
    st.deliver_where(&HONEST, proposal(H, 3));
    z_prevotes(&mut st, 3, &w);
    miss_the_polka(&mut st, 3, &HONEST);
    advance(&mut st, 3);

    // Round 4. Seat 5 (G1) re-proposes u, justified by round 2. G2, which prevoted nil, sees
    // the polka and locks u.
    assert_eq!(st.proposed_in(H, 4), (u.clone(), 2));
    st.deliver_where(&G0, votes(Prevote, H, 2, &Z));
    st.deliver_where(&g01, proposal(H, 4));
    time_out(&mut st, &G2, Timeout::Propose);
    z_prevotes(&mut st, 4, &u);
    st.deliver_where(&G2, proposal(H, 4));
    st.deliver_where(&G2, votes(Prevote, H, 4, &with_z(&g01)));
    miss_the_polka(&mut st, 4, &g01);
    advance(&mut st, 4);

    // Round 5. Z re-proposes w, justified by round 3. G0 and G1 precommit w; Z completes.
    st.byz_propose(6, 5, w.clone(), 3);
    st.deliver_where(&g01, votes(Prevote, H, 3, &Z));
    st.deliver_where(&g01, proposal(H, 5));
    time_out(&mut st, &G2, Timeout::Propose);
    z_prevotes(&mut st, 5, &w);
    st.deliver_where(&g01, votes(Prevote, H, 5, &with_z(&g01)));
    Z.iter().for_each(|&s| {
        st.byz_vote(s, Precommit, H, 5, Some(w.hash()));
    });
    st.flood();
    Some((st, u, w))
}

#[test]
fn six_rounds_of_relocking_are_steps_of_the_strict_model() {
    let Some((mut st, u, w)) = six_rounds("conf-six") else {
        return;
    };
    // Every honest validator decided w on the round-5 certificate, in the code and in the model.
    let wid = st.id(w.hash());
    for s in HONEST {
        let node = st.nodes[s as usize].as_ref().unwrap();
        assert_eq!(node.decided[&H].0, w);
        assert_eq!(st.pstate(H, s).decision, Some((5, wid)));
    }
    // The model's precommit sets: for u, G0 in round 0, G1 in round 2, G2 in round 4, never
    // more than f = 2 in a round; for w, everyone in round 5 (G2 saw the polka in the flood).
    let per_round: Vec<i128> = (0..6)
        .map(|r| st.voters(VoteKind::Precommit, H, r, Some(u.hash())))
        .collect();
    assert_eq!(per_round, [2, 0, 2, 0, 1, 0]);
    assert_eq!(st.voters(VoteKind::Precommit, H, 5, Some(w.hash())), 7);
    // The run used every kind of honest event, the lock rule refused a proposal, and honest
    // validators changed their lock.
    let s = &st.stats;
    assert!(
        s.prevote_fresh > 0 && s.prevote_valid_round >= 8 && s.nil_by_lock >= 4,
        "{s:?}"
    );
    assert!(
        s.precommit >= 9 && s.precommit_nil > 0 && s.relocks >= 4 && s.round_skip == 0,
        "{s:?}"
    );
    assert!(s.decide >= 5, "{s:?}");
}

fn expect_panic(what: &str, f: impl FnOnce()) -> String {
    let err = catch_unwind(AssertUnwindSafe(f)).expect_err(what);
    err.downcast_ref::<String>()
        .cloned()
        .or_else(|| err.downcast_ref::<&str>().map(|s| s.to_string()))
        .unwrap_or_default()
}

/// Controls: the comparison notices a node that counts a vote the model does not have, a
/// model that moved where the node did not, and the model refuses steps no node took.
#[test]
fn the_comparison_is_live() {
    use VoteKind::*;
    // n = 4, f = 1, seat 3 corrupt. Seat 1 leads round 0 of height 1.
    let Some(mut st) = Tm::new("conf-live", 4, false) else {
        return;
    };
    st.corrupt(3);
    st.start();
    let u = st.block_of(H, 0);
    let uid = st.id(u.hash());
    st.deliver_where(&[0, 1], proposal(H, 0));
    // Two honest prevotes for u are logged. The model refuses a precommit, a decision, a
    // prevote by a seat that has prevoted, and a second corruption.
    for (event, why) in [
        (format!("pc 0 {uid}"), "no polka"),
        (format!("dec 0 0 {uid}"), "no precommits"),
        (format!("pv 0 {uid} 0"), "already prevoted"),
        ("cor 2".to_string(), "f seats are corrupt"),
        (format!("bpv 2 0 1 {uid}"), "seat 2 is honest"),
        (
            format!("pv 2 {uid} 1 0"),
            "valid round 0 is not below round 0",
        ),
    ] {
        assert!(!st.accepts(H, &event, false), "{why}: {event}");
    }
    // A vote in seat 2's name under seat 3's key is no vote: nobody precommits on it.
    let forged = st.forged_vote(2, 3, Prevote, H, 0, Some(u.hash()));
    st.deliver(forged, 0);
    st.deliver_where(&[0], votes(Prevote, H, 0, &[0, 1]));
    assert_eq!(st.view(0).locked, None);
    assert_eq!(st.voters(Prevote, H, 0, Some(u.hash())), 2);
    // A real vote of the corrupt seat that the model is not told of: seat 0 sees a polka and
    // precommits, and the model refuses the step.
    let hidden =
        pqtr_tske::bft::Vote::sign(tm::CHAIN_ID, &st.keys[3], 3, Prevote, H, 0, Some(u.hash()));
    st.log.push((3, Msg::Vote(hidden)));
    let idx = st.log.len() - 1;
    let msg = expect_panic("a precommit on a polka the model lacks", || {
        st.deliver(idx, 0)
    });
    assert!(
        msg.contains(&format!("the model refuses `pc 0 {uid}`")),
        "{msg}"
    );

    // A model that moved where the node did not: the states differ at the next call.
    let Some(mut st) = Tm::new("conf-live", 4, false) else {
        return;
    };
    st.start();
    st.feed(H, "nr 2 1".to_string());
    let msg = expect_panic("a round the node is not in", || {
        st.timeout(2, Timeout::Prevote)
    });
    assert!(
        msg.contains("the model (left) and the node (right) differ"),
        "{msg}"
    );

    // A step that is one of the loose model only is refused under the strict guards: a nil
    // precommit before 2f+1 prevotes of the round are out.
    let Some(mut st) = Tm::new("conf-live", 4, true) else {
        return;
    };
    st.start();
    st.timeout(0, Timeout::Propose);
    assert!(st.accepts(H, "pcn 0", false) && !st.accepts(H, "pcn 0", true));
}

/// What a seeded schedule may do next.
fn random_run(tag: &str, n: usize, seed: u64, steps: usize) -> Option<Stats> {
    use VoteKind::*;
    let mut st = Tm::new(tag, n, false)?;
    let mut rng = Rng::new(seed);
    let all: Vec<Seat> = (0..n as Seat).collect();
    if rng.below(3) > 0 {
        st.corrupt(*rng.pick(&all));
    }
    st.start();
    for _ in 0..steps {
        let honest = st.honest();
        let to = *rng.pick(&honest);
        let view = st.view(to);
        let h = view.height;
        if view.height > st.last_height {
            if honest.iter().all(|s| st.view(*s).height > st.last_height) {
                break;
            }
            continue;
        }
        let top = honest
            .iter()
            .map(|s| st.view(*s))
            .filter(|v| v.height == h)
            .map(|v| v.round)
            .max()
            .unwrap();
        let corrupt: Vec<Seat> = st.corrupt.iter().copied().collect();
        match rng.below(100) {
            // One message, old or new, to one node; it may have had it before.
            0..30 if !st.log.is_empty() => {
                let len = st.log.len() as u64;
                let idx = if rng.below(10) < 7 {
                    len - 1 - rng.below(len.min(14))
                } else {
                    rng.below(len)
                };
                st.deliver(idx as usize, to);
            }
            // Messages of one kind and round, from some seats to some seats.
            30..50 => {
                let round = rng.below(top as u64 + 1) as u32;
                let k = rng.range(1, honest.len() as u64 + 1) as usize;
                let to: Vec<Seat> = rng
                    .subset(honest.len(), k)
                    .into_iter()
                    .map(|i| honest[i])
                    .collect();
                let k = rng.range(1, n as u64 + 1) as usize;
                let from: Vec<Seat> = rng.subset(n, k).into_iter().map(|i| i as Seat).collect();
                match rng.below(4) {
                    0 => st.deliver_where(&to, proposal(h, round)),
                    1 => st.deliver_where(&to, votes(Prevote, h, round, &from)),
                    2 => st.deliver_where(&to, votes(Precommit, h, round, &from)),
                    _ => st.deliver_where(&to, |s, m| {
                        matches!(m, Msg::Decided { .. }) && from.contains(&s)
                    }),
                }
            }
            50..66 => st.timeout(
                to,
                *rng.pick(&[Timeout::Propose, Timeout::Prevote, Timeout::Precommit]),
            ),
            // One node runs ahead: it sees the precommits of its round, leaves it on the timer
            // and prevotes nil in the next. Its vote there, with one of the adversary's, is
            // what makes the others skip (line 55).
            66..74 => {
                st.deliver_where(&[to], votes(Prevote, h, view.round, &all));
                st.timeout(to, Timeout::Propose);
                st.timeout(to, Timeout::Prevote);
                st.deliver_where(&[to], votes(Precommit, h, view.round, &all));
                st.timeout(to, Timeout::Precommit);
                st.timeout(to, Timeout::Propose);
            }
            74..90 if !corrupt.is_empty() => {
                let z = *rng.pick(&corrupt);
                let round = if rng.coin() {
                    top
                } else {
                    rng.below(top as u64 + 2) as u32
                };
                let known: Vec<_> = st
                    .blocks
                    .values()
                    .filter(|b| b.height == h)
                    .cloned()
                    .collect();
                match rng.below(10) {
                    0..5 => {
                        let kind = if rng.coin() { Prevote } else { Precommit };
                        let block = match rng.below(10) {
                            0..6 if !known.is_empty() => Some(rng.pick(&known).hash()),
                            6..8 => None,
                            _ => Some(pqtr_core::keccak(&[b"no block", &rng.next().to_le_bytes()])),
                        };
                        st.byz_vote(z, kind, h, round, block);
                    }
                    5..8 => {
                        // A proposal in a round the seat leads: a block seen before with any
                        // valid round below the round, or a new one, sometimes on a wrong parent.
                        let led: Vec<u32> = (0..top + 3)
                            .filter(|r| st.chain.proposer(h, *r) == z)
                            .collect();
                        if !led.is_empty() {
                            let round = *rng.pick(&led);
                            let vr = rng.below(round as u64 + 1) as i64 - 1;
                            if !known.is_empty() && rng.coin() {
                                st.byz_propose(z, round, rng.pick(&known).clone(), vr);
                            } else {
                                let parent = if rng.below(5) > 0 { view.prev } else { [7; 32] };
                                let b = st.fresh_block(h, parent, rng.below(2) as u32, rng.next());
                                st.byz_propose(z, round, b, if rng.below(4) > 0 { -1 } else { vr });
                            }
                        }
                    }
                    8 => {
                        // Whatever precommits the log holds for a block, as a certificate.
                        if !known.is_empty() {
                            let b = rng.pick(&known).clone();
                            st.log_cert(z, &b, round, n);
                        }
                    }
                    _ => {
                        let victim = *rng.pick(&honest);
                        let block = known.first().map(|b| b.hash());
                        st.forged_vote(
                            victim,
                            z,
                            if rng.coin() { Prevote } else { Precommit },
                            h,
                            round,
                            block,
                        );
                    }
                }
            }
            90..93 if corrupt.len() < st.f => st.corrupt(to),
            // Everything so far, to one node or to all.
            93..96 => st.deliver_where(&[to], |_, _| true),
            96..97 => st.flood(),
            _ => {}
        }
    }
    Some(st.stats.clone())
}

fn seeded(tag: &str, n: usize, seeds: std::ops::Range<u64>, steps: usize) -> Option<Stats> {
    let mut total = Stats::default();
    for seed in seeds {
        total.add(&random_run(&format!("{tag}-{seed}"), n, seed, steps)?);
    }
    eprintln!("{tag}: {total:?}");
    assert!(
        total.prevote_fresh > 0 && total.prevote_nil > 0 && total.precommit > 0,
        "{total:?}"
    );
    assert!(
        total.precommit_nil > 0 && total.decide > 0 && total.byz > 0 && total.corruptions > 0,
        "{total:?}"
    );
    Some(total)
}

/// The schedules of this size reach every rule: locks, refusals by the lock, re-proposals
/// with a valid round, round skips, decisions, Byzantine votes and corruption on the way.
#[test]
fn seeded_schedules_n4() {
    let Some(total) = seeded("conf-n4", 4, 0..24, 260) else {
        return;
    };
    assert!(
        total.prevote_valid_round > 0 && total.nil_by_lock > 0 && total.round_skip > 0,
        "{total:?}"
    );
}

#[test]
fn seeded_schedules_n7() {
    seeded("conf-n7", 7, 100..108, 420);
}

/// Schedules that never use the round skip of line 55: all honest validators leave a round
/// together on the precommit timeout, and the adversary signs nothing for a later round. The
/// strict guards must then admit every step.
#[test]
fn lockstep_schedules_are_steps_of_the_strict_model() {
    use VoteKind::*;
    let mut total = Stats::default();
    for seed in 200..216u64 {
        let n = if seed % 3 == 0 { 7 } else { 4 };
        let Some(mut st) = Tm::new(&format!("conf-strict-{seed}"), n, true) else {
            return;
        };
        let mut rng = Rng::new(seed);
        let z = rng.below(n as u64) as Seat;
        st.corrupt(z);
        st.start();
        let honest = st.honest();
        let all: Vec<Seat> = (0..n as Seat).collect();
        for round in 0..10u32 {
            let mut known: Vec<_> = st
                .blocks
                .values()
                .filter(|b| b.height == H)
                .cloned()
                .collect();
            if st.chain.proposer(H, round) == z {
                // A block seen before with any valid round below the round, or a new one.
                let b = if known.is_empty() || rng.below(3) == 0 {
                    st.fresh_block(H, st.genesis, 1, rng.next())
                } else {
                    rng.pick(&known).clone()
                };
                let vr = if known.contains(&b) {
                    rng.below(round as u64 + 1) as i64 - 1
                } else {
                    -1
                };
                st.byz_propose(z, round, b.clone(), vr);
                known.push(b);
            }
            let (proposed, vr) = st.proposed_in(H, round);
            // Some validators get the proposal, with the prevotes of its valid round or
            // without them; the propose timer of the others fires.
            for &s in &honest {
                if rng.below(3) > 0 {
                    if vr >= 0 && rng.below(4) > 0 {
                        st.deliver_where(&[s], votes(Prevote, H, vr as u32, &all));
                    }
                    st.deliver_where(&[s], proposal(H, round));
                }
            }
            honest.iter().for_each(|&s| st.timeout(s, Timeout::Propose));
            // The corrupt seat prevotes the proposal, nil, another block, or two of these;
            // sometimes it precommits, and sometimes it votes in an earlier round.
            for _ in 0..rng.range(1, 4) {
                let block = match rng.below(6) {
                    0..3 => Some(proposed.hash()),
                    3 => None,
                    _ => Some(rng.pick(&known).hash()),
                };
                let at = if rng.below(4) > 0 {
                    round
                } else {
                    rng.below(round as u64 + 1) as u32
                };
                st.byz_vote(
                    z,
                    if rng.below(4) > 0 { Prevote } else { Precommit },
                    H,
                    at,
                    block,
                );
            }
            // A few validators see every prevote of the round, and lock if there is a polka.
            // The rest see the honest ones, and precommit nil when their timer fires.
            for &s in &honest {
                if rng.below(3) == 0 {
                    st.deliver_where(&[s], votes(Prevote, H, round, &all));
                }
            }
            st.deliver_where(&honest, votes(Prevote, H, round, &honest));
            honest.iter().for_each(|&s| st.timeout(s, Timeout::Prevote));
            // The precommits reach everyone, the corrupt seat's included half of the time.
            let from = if rng.coin() { &all } else { &honest };
            st.deliver_where(&honest, votes(Precommit, H, round, from));
            if honest.iter().any(|s| st.view(*s).height > H) {
                break;
            }
            honest
                .iter()
                .for_each(|&s| st.timeout(s, Timeout::Precommit));
            assert!(
                honest.iter().all(|s| st.view(*s).round == round + 1),
                "the round did not close"
            );
        }
        assert_eq!(st.stats.round_skip, 0);
        total.add(&st.stats);
    }
    eprintln!("strict: {total:?}");
    assert!(
        total.precommit > 0 && total.precommit_nil > 0 && total.prevote_valid_round > 0,
        "{total:?}"
    );
    assert!(
        total.nil_by_lock > 0 && total.decide > 0 && total.next_round > 0,
        "{total:?}"
    );
}
