//! When a share leaves a validator: the release rules of Consensus_Coupling.thy and the
//! round-key instance of Round_Key.thy against `pqtr_tske::bft::Node` with a real pool and
//! real round keys.
//!
//! Rule (a) and the monotonicity of what was shared are locale assumptions, not definitions:
//! there is nothing to export for them. They are checked on executions, in `tm::Tm::act`: a
//! node sends `Msg::Release` for a slot only after the model has its decision of the slot's
//! height on the block the release names, and that block realises the slot.
//!
//! The round-key instance is a definition and is compared as one: `seed_out` with the seeds
//! that `RoundKeys::seeds` reads off the log, and the exposure count of a layer
//! (`bft_release.exposed` with `rk_shared`) with whether `RoundKeys::open` opens it for the
//! adversary.
mod tm;

use pqtr_conformance::Rng;
use pqtr_core::Slot;
use pqtr_tske::bft::{Msg, Timeout, VoteKind};
use pqtr_tske::params::{OUTCOME_ANY, Seat};
use std::panic::{AssertUnwindSafe, catch_unwind};
use tm::{CHAIN_ID, FIRST_HEIGHT, HONEST, Tm, proposal, votes};

const H: u64 = FIRST_HEIGHT;

fn slot(round: u64, outcome: u32) -> Slot {
    Slot {
        chain_id: CHAIN_ID,
        epoch: 1,
        round,
        outcome,
    }
}

/// The six-round relocking run with round keys. The seeds that are out are those of the
/// model's history; every u-layer stays closed to the adversary and the model counts at most
/// 2f exposed shares of it; the w-layers of round 5 open and the model counts 2f+1 or more.
#[test]
fn seeds_and_layers_of_the_six_rounds() {
    let Some(mut st) = Tm::with_release("conf-rk-six", 7, true, 6) else {
        return;
    };
    let (u, w) = tm::six_rounds(&mut st);
    // Five u-precommits and seven w-precommits by honest seats, each with a layer... the
    // model's history says which: G0 in round 0, G1 in round 2, G2 in round 4, all in round 5.
    assert_eq!(st.check_seeds(H), 2 + 2 + 1 + 5);
    let (open, closed) = st.check_layers(H);
    assert_eq!((open, closed), (5, 5));
    let (uid, wid) = (st.id(u.hash()), st.id(w.hash()));
    let m = st.model(H);
    for (dealer, round, value, exposed) in [
        (1, 0, uid, 4),
        (2, 2, uid, 4),
        (0, 4, uid, 3),
        (1, 5, wid, 7),
    ] {
        assert_eq!(
            st.r.ints(&format!("rk_exposed {m} 2 {dealer} {round} {value}"))[0],
            exposed
        );
    }
    // A layer that was never sent has only the corrupt seats' shares exposed, and a seat
    // that did not precommit in a round has not released its seed of it.
    assert_eq!(st.r.ints(&format!("rk_exposed {m} 2 0 0 {uid}"))[0], 2);
    assert_eq!(st.r.ints(&format!("rk_seed_out {m} 0 0"))[0], 0);
    // The relations Round_Key.thy proves equal on reachable states are equal here.
    for j in 0..7 {
        for (i, round, value) in [
            (1, 0, uid),
            (1, 0, wid),
            (2, 2, uid),
            (0, 4, uid),
            (3, 5, wid),
            (3, 5, uid),
        ] {
            let q = |st: &mut Tm, cmd: &str| {
                st.r.ints(&format!("{cmd} {m} {j} {i} {round} {value}"))[0]
            };
            assert_eq!(
                q(&mut st, "rk_shared"),
                q(&mut st, "rk_lvoted"),
                "({j}, ({i}, {round}, {value}))"
            );
        }
    }
    // After the decision. Z's precommits carried no layer, so a certificate with four honest
    // votes opens nothing and its holder releases bare (rule (a), checked in the harness); a
    // certificate with five opens the slot and its holder sends nothing. Either way only the
    // slots that w realises, and nobody holds a share of the losing slot any more.
    let at_h: Vec<_> = st
        .releases
        .iter()
        .filter(|r| r.1.round == H)
        .map(|r| (r.0, r.1.outcome))
        .collect();
    assert!(
        at_h.iter()
            .all(|(_, outcome)| *outcome == 1 || *outcome == OUTCOME_ANY),
        "{at_h:?}"
    );
    for s in HONEST {
        let node = st.nodes[s as usize].as_ref().unwrap();
        assert!(!node.holds_share(&slot(H, 0)) && !node.holds_share(&slot(H, 1)));
        assert!(!node.fast_keys.contains_key(&slot(H, 0)));
        assert!(
            node.fast_keys.contains_key(&slot(H, 1)) != at_h.contains(&(s, 1)),
            "seat {s}"
        );
    }
}

/// Without round keys every decision is followed by bare releases. The checks in the harness
/// hold each to rule (a); here: the releases are for the slots the decided block realises and
/// for no other, by exactly the seats that decided, and the shares of the losing slot are gone.
#[test]
fn bare_releases_follow_the_decision() {
    let Some(mut st) = Tm::with_release("conf-rule-a", 4, false, 0) else {
        return;
    };
    st.corrupt(3);
    st.start();
    // Height 1, round 0: seat 1 proposes a block of outcome 1. Seats 0 and 1 see everything.
    let b = st.block_of(H, 0);
    assert_eq!(b.outcome, 1);
    st.deliver_where(&[0, 1, 2], proposal(H, 0));
    st.byz_vote(3, VoteKind::Prevote, H, 0, Some(b.hash()));
    st.deliver_where(&[0, 1], votes(VoteKind::Prevote, H, 0, &[0, 1, 3]));
    // Two honest precommits and no decision: nothing has left.
    assert!(st.releases.is_empty());
    assert!(st.nodes[0].as_ref().unwrap().holds_share(&slot(H, 1)));
    st.byz_vote(3, VoteKind::Precommit, H, 0, Some(b.hash()));
    st.deliver_where(&[0], votes(VoteKind::Precommit, H, 0, &[0, 1, 3]));
    // Seat 0 decided and released the slots the block realises; seat 1 and seat 2 have not.
    let of = |st: &Tm, seat: Seat| -> Vec<u32> {
        st.releases
            .iter()
            .filter(|r| r.0 == seat && r.1.round == H)
            .map(|r| r.1.outcome)
            .collect()
    };
    assert_eq!(of(&st, 0), [1, OUTCOME_ANY]);
    assert!(of(&st, 1).is_empty() && of(&st, 2).is_empty());
    assert!(st.nodes[1].as_ref().unwrap().holds_share(&slot(H, 0)));
    assert!(!st.nodes[0].as_ref().unwrap().holds_share(&slot(H, 0)));
    // Control: the same release in the name of a seat that has not decided is refused by the
    // check every release goes through.
    let sent = st.log.iter().find_map(|(_, m)| match m {
        Msg::Release(r) => Some(r.clone()),
        _ => None,
    });
    let err = catch_unwind(AssertUnwindSafe(|| st.check_release(2, &sent.unwrap())))
        .expect_err("an early release");
    let msg = err.downcast_ref::<String>().cloned().unwrap_or_default();
    assert!(
        msg.contains("on a block the model has not decided for it: None"),
        "{msg}"
    );
    // Seat 2 learns of the decision from the `Decided` message alone and releases then.
    st.deliver_where(&[2], |_, m| matches!(m, Msg::Decided { .. }));
    assert_eq!(of(&st, 2), [1, OUTCOME_ANY]);
    assert!(
        st.releases.iter().all(|r| r.1.outcome != 0),
        "a share of the losing slot left"
    );
}

/// Seeded schedules with pools and round keys: every release and every layer passes the
/// checks of the harness, and at the end the seeds and the layers are the model's.
#[test]
fn seeded_schedules_with_release() {
    let (mut seeds_out, mut opened, mut closed, mut releases) = (0, 0, 0, 0);
    for seed in 300..310u64 {
        let rounds = if seed % 2 == 0 { 8 } else { 0 };
        let Some(mut st) = Tm::with_release(&format!("conf-rel-{seed}"), 4, false, rounds) else {
            return;
        };
        let mut rng = Rng::new(seed);
        let z = rng.below(4) as Seat;
        st.corrupt(z);
        st.start();
        let honest = st.honest();
        let all: [Seat; 4] = [0, 1, 2, 3];
        for round in 0..8u32 {
            if honest.iter().any(|s| st.view(*s).height > H) {
                break;
            }
            let known: Vec<_> = st
                .blocks
                .values()
                .filter(|b| b.height == H)
                .cloned()
                .collect();
            if st.chain.proposer(H, round) == z {
                let b = if known.is_empty() || rng.coin() {
                    st.fresh_block(H, st.genesis, rng.below(2) as u32, rng.next())
                } else {
                    rng.pick(&known).clone()
                };
                let vr = if known.contains(&b) {
                    rng.below(round as u64 + 1) as i64 - 1
                } else {
                    -1
                };
                st.byz_propose(z, round, b, vr);
            }
            let (proposed, vr) = st.proposed_in(H, round);
            for &s in &honest {
                if rng.below(3) > 0 {
                    if vr >= 0 {
                        st.deliver_where(&[s], votes(VoteKind::Prevote, H, vr as u32, &all));
                    }
                    st.deliver_where(&[s], proposal(H, round));
                }
            }
            honest.iter().for_each(|&s| st.timeout(s, Timeout::Propose));
            if rng.below(3) > 0 {
                st.byz_vote(z, VoteKind::Prevote, H, round, Some(proposed.hash()));
            }
            for &s in &honest {
                if rng.below(3) == 0 {
                    st.deliver_where(&[s], votes(VoteKind::Prevote, H, round, &all));
                }
            }
            st.deliver_where(&honest, votes(VoteKind::Prevote, H, round, &honest));
            honest.iter().for_each(|&s| st.timeout(s, Timeout::Prevote));
            if rng.coin() {
                st.byz_vote(z, VoteKind::Precommit, H, round, Some(proposed.hash()));
            }
            let from: &[Seat] = if rng.coin() { &all } else { &honest };
            st.deliver_where(&honest, votes(VoteKind::Precommit, H, round, from));
            honest
                .iter()
                .for_each(|&s| st.timeout(s, Timeout::Precommit));
        }
        if rounds > 0 {
            seeds_out += st.check_seeds(H);
            let (o, c) = st.check_layers(H);
            opened += o;
            closed += c;
        }
        releases += st.releases.len();
        st.check_evidence();
    }
    eprintln!(
        "seeds out {seeds_out}, layers opened {opened}, closed {closed}, bare releases {releases}"
    );
    assert!(seeds_out > 0 && opened > 0 && closed > 0 && releases > 0);
}
