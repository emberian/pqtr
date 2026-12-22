//! Release under partial synchrony (`docs/c1/v2/consistency-liveness.md` Part 2): the two
//! schedules in which the adversary alone obtains the key of a decided identity.

use super::support::*;
use crate::ibe::{self, IdentityKey};
use crate::params::Mechanism;
use crate::ring::Poly;
use crate::sim::{DealingDelays, Sim};
use crate::validator::NetMsg;

/// What the adversary computes for `height` from one honest ζ and the ζ shares of the validators
/// it controls: `f + 1` points of the degree-`f` sharing of `(z1, z3)`. The corrupt validators'
/// puppets hold the pool and the certified `w`; their own ζ never leaves them.
pub(crate) fn adversary_key(sim: &Sim, height: u64, honest: usize) -> Option<IdentityKey> {
    let d = sim.ring.d;
    let mut parties = vec![honest];
    let mut rows: Vec<Vec<u64>> = Vec::new();
    let seen = sim.events.iter().find_map(|e| match e {
        crate::sim::Event::Emit {
            from,
            msg: NetMsg::Rel(m),
        } if *from == honest && m.body.height == height => Some(m.clone()),
        _ => None,
    })?;
    rows.push([seen.body.z1.0.as_slice(), seen.body.z3.0.as_slice()].concat());
    let mut w = None;
    for &z in &sim.corrupt {
        let hr = sim.validators[z].heights.get(&height)?;
        let own = hr.my_rel.as_ref()?;
        parties.push(z);
        rows.push([own.body.z1.0.as_slice(), own.body.z3.0.as_slice()].concat());
        w = hr.w.clone();
    }
    assert_eq!(parties.len(), sim.setup.f + 1);
    let refs: Vec<&[u64]> = rows.iter().map(|r| r.as_slice()).collect();
    let value = sim.shamir.interpolate_at_zero(&parties, &refs)?;
    let mpk = sim.validators[*sim.corrupt.iter().next()?].mpk.clone()?;
    let id = &seen.body.id;
    let (c0, _c1) = sim.ring.decomp(&sim.ring.sub(&mpk.t, &w?));
    let h_id = sim.ring.expand_h_id(id);
    let key = IdentityKey::complete(
        &sim.ring,
        &mpk,
        &h_id,
        Poly(value[..d].to_vec()),
        c0,
        Poly(value[d..].to_vec()),
    );
    ibe::key_valid(&sim.ring, &mpk, &sim.setup.key_bounds(), id, &key).ok()?;
    Some(key)
}

/// The corrupt validators follow the protocol up to ω and keep their ζ to themselves.
fn withhold_corrupt_zeta(sim: &mut Sim) {
    sim.corrupt_filter = Some(Box::new(|_, m: NetMsg| match m {
        NetMsg::Rel(_) => vec![],
        other => vec![other],
    }));
}

fn honest_keys(sim: &Sim, height: u64) -> usize {
    sim.honest()
        .iter()
        .filter(|&&i| key_of(&sim.validators[i], height).is_some())
        .count()
}

/// `consistency-liveness.md` §2.4, "What the adversary can take from the same schedule".
/// Corrupt dealer 5 withholds validator 2's envelope of pool 4 and the network delivers 2's
/// complaint after the session has closed, so 2 has no pool. Height 4 is decided. The corrupt
/// validators send ω and keep ζ: the honest validators certify `w` and the `2f` of them that
/// hold the pool send ζ. No honest combiner ever has `2f + 1` points; the adversary has `2f`
/// honest ζ and its own `f` shares and computes the key of `id_4`, which decrypts.
#[test]
fn c1v2_adversary_alone_obtains_a_key_when_one_validator_lacks_the_pool() {
    let setup = toy(7, 2);
    let pool = 4u64;
    let mut sim = Sim::new(setup, &[5, 6], b"a7-adversary");
    sim.record_events = true;
    sim.run_dkg();
    sim.dealing_delays = DealingDelays {
        envelopes: [(5, 2)].into(),
        complaints: [(2, 5)].into(),
        ..Default::default()
    };
    sim.run_prep(pool);
    sim.dealing_delays = DealingDelays::default();
    assert!(sim.validators[2].pool_state(pool).is_none());
    withhold_corrupt_zeta(&mut sim);
    sim.start_consensus(pool, pool);
    sim.run(1_000_000);
    for &i in &sim.honest() {
        assert!(sim.validators[i].has_decided(pool));
        assert_eq!(sent_rel(&sim.validators[i], pool), usize::from(i != 2));
    }
    assert_eq!(
        honest_keys(&sim, pool),
        0,
        "no honest validator holds a key for the decided height"
    );
    let key = adversary_key(&sim, pool, 0).expect("the adversary's f + 1 points give a valid key");
    let id = sim.validators[0].heights[&pool].id.clone();
    let ct = encrypt_to(&sim, &id, b"sealed until height 4 is decided");
    assert_eq!(
        decrypt_with(&sim, &id, &key, &ct).unwrap(),
        b"sealed until height 4 is decided"
    );
}

/// The schedule of Proposition LV, up to the point where nothing is in flight.
fn one_validator_behind(retransmit: bool) -> Sim {
    let mut setup = toy(7, 2);
    if !retransmit {
        setup.mech = setup.mech.without(Mechanism::Retransmit);
    }
    let mut sim = boot(setup, &[5, 6], &[1, 2, 3], b"lv-adversary");
    sim.record_events = true;
    // The corrupt validators echo, so that the honest ζ flow, and send neither ω nor ζ.
    sim.corrupt_filter = Some(Box::new(|_, m: NetMsg| match m {
        NetMsg::Pre(_) | NetMsg::Rel(_) => vec![],
        other => vec![other],
    }));
    sim.start_consensus(1, 3);
    // Everything except what is addressed to validator 4: the others decide heights 1 to 3.
    sim.deliver_where(|m| m.to != 4);
    for i in 0..4 {
        assert!(sim.validators[i].has_decided(3));
    }
    assert!(!sim.validators[4].has_decided(1));
    // The ω for height 3 reach validator 4 two heights early.
    assert_eq!(
        sim.deliver_where(|m| m.to == 4 && is_pre(&m.msg) && height_of(&m.msg) == Some(3)),
        4
    );
    sim.run(1_000_000);
    assert!(sim.validators[4].has_decided(3));
    sim
}

/// `consistency-liveness.md` Proposition LV. Every Prep session is synchronous. The votes of
/// heights 1 to 3 reach validator 4 late; the ω of validators 0 to 3 for height 3 reach it while
/// it is still at height 1 and are dropped. It then decides height 3 and sends its ω, which
/// completes the others' W-certificate. With every message sent once (the code until this
/// test), validator 4 never has `w`, `2f` ζ exist, no honest validator has a key, and the
/// adversary has one from a single honest ζ and its own shares, for good. With retransmission
/// (Rule 8) the adversary is first by one interval and no more: after one tick every honest
/// validator holds the same key.
#[test]
fn c1v2_a_validator_that_was_behind_gets_the_messages_again() {
    for retransmit in [false, true] {
        let mut sim = one_validator_behind(retransmit);
        assert_released(&sim, 1);
        assert_released(&sim, 2);
        assert_eq!(sent_pre(&sim.validators[4], 3), 1);
        assert_eq!(sent_rel(&sim.validators[4], 3), 0);
        assert_eq!(
            honest_keys(&sim, 3),
            0,
            "no honest validator holds a key for the decided height"
        );
        // The puppets hold the pool and saw the same ω, so the adversary has its own shares.
        let key = adversary_key(&sim, 3, 0).expect("the adversary's f + 1 points give a valid key");
        let id = sim.validators[0].heights[&3].id.clone();
        let ct = encrypt_to(&sim, &id, b"sealed until height 3 is decided");
        assert_eq!(
            decrypt_with(&sim, &id, &key, &ct).unwrap(),
            b"sealed until height 3 is decided"
        );
        sim.tick();
        sim.run(1_000_000);
        if retransmit {
            assert_released(&sim, 3);
            assert_eq!(
                key_of(&sim.validators[4], 3),
                Some(&key),
                "the same key the adversary computed"
            );
            assert_no_honest_blamed(&sim);
        } else {
            assert_eq!(honest_keys(&sim, 3), 0, "without retransmission: never");
        }
    }
}

/// Rule 8, the answer. Validator 4 loses every ω, echo and ζ of height 1; the others release
/// and stop sending. When validator 4 repeats its ω, a validator that holds the key answers
/// with it, and validator 4 checks it with `KeyValid`. Without the answer it never has a key.
#[test]
fn c1v2_a_repeated_omega_is_answered_with_the_key() {
    let mut sim = boot(toy(7, 2), &[5, 6], &[1], b"key-reply");
    decide_holding_release(&mut sim, 1, 1);
    sim.drop_where(|m| m.to == 4 && (is_pre(&m.msg) || is_echo(&m.msg) || is_rel(&m.msg)));
    sim.run(1_000_000);
    assert_eq!(honest_keys(&sim, 1), 4);
    assert!(key_of(&sim.validators[4], 1).is_none());
    sim.tick();
    sim.run(1_000_000);
    assert_released(&sim, 1);
    assert!(sim.net.msgs["posted-key"].0 >= 1);
    // Each of the six others answered once. Further repetitions before the next tick draw no
    // further answer; after it, one.
    let answers = sim.net.msgs["posted-key"].0;
    assert_eq!(answers, 6);
    let again = NetMsg::Pre(sim.validators[4].heights[&1].my_pre.clone().unwrap());
    sim.deliver_direct(4, 0, &again);
    sim.deliver_direct(4, 0, &again);
    assert_eq!(sim.net.msgs["posted-key"].0, answers);
    sim.tick();
    sim.deliver_direct(4, 0, &again);
    sim.deliver_direct(4, 0, &again);
    assert_eq!(sim.net.msgs["posted-key"].0, answers + 1);
}
