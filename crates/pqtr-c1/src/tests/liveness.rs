//! Release under partial synchrony (`docs/c1/v2/consistency-liveness.md` Part 2): the two
//! schedules in which the adversary alone obtained the key of a decided identity, and what the
//! chain rules and the retransmission make of them.

use super::support::*;
use crate::ibe::{self, IdentityKey};
use crate::params::{Mechanism, Setup};
use crate::ring::Poly;
use crate::sim::{DealingDelays, Sim};
use crate::validator::{NetMsg, Trace};

/// What the adversary computes for `(height, pool)` from one honest ζ and the ζ shares of the
/// validators it controls: `f + 1` points of the degree-`f` sharing of `(z1, z3)`. The corrupt
/// validators' puppets hold the pool and the certified `w`; their own ζ never leaves them.
pub(crate) fn adversary_key(
    sim: &Sim,
    height: u64,
    pool: u64,
    honest: usize,
) -> Option<IdentityKey> {
    let d = sim.ring.d;
    let mut parties = vec![honest];
    let mut rows: Vec<Vec<u64>> = Vec::new();
    let seen = sim.events.iter().find_map(|e| match e {
        crate::sim::Event::Emit {
            from,
            msg: NetMsg::Rel(m),
        } if *from == honest && m.body.height == height && m.body.pool == pool => Some(m.clone()),
        _ => None,
    })?;
    rows.push([seen.body.z1.0.as_slice(), seen.body.z3.0.as_slice()].concat());
    let mut w = None;
    for &z in &sim.corrupt {
        let at = sim.validators[z]
            .heights
            .get(&height)?
            .attempts
            .get(&pool)?;
        let own = at.my_rel.as_ref()?;
        parties.push(z);
        rows.push([own.body.z1.0.as_slice(), own.body.z3.0.as_slice()].concat());
        w = at.w.clone();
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

/// The corrupt validators follow the protocol up to ω and the echo and keep their ζ to
/// themselves; as dealers they send no envelope a second time.
fn withhold_corrupt_zeta(sim: &mut Sim) {
    sim.corrupt_filter = Some(Box::new(|_, m: NetMsg| match m {
        NetMsg::Rel(_) | NetMsg::Envelope(_) => vec![],
        other => vec![other],
    }));
}

fn honest_keys(sim: &Sim, height: u64) -> usize {
    sim.honest()
        .iter()
        .filter(|&&i| key_of(&sim.validators[i], height).is_some())
        .count()
}

fn sent_rel_on(sim: &Sim, i: usize, height: u64, pool: u64) -> bool {
    sim.validators[i].trace.iter().any(
        |t| matches!(t, Trace::SentRel { height: h, pool: p, .. } if *h == height && *p == pool),
    )
}

/// The A7 schedule of `consistency-liveness.md` §2.4, up to the point where consensus has
/// stopped. Pools 4 to 9 are dealt before the first block. Corrupt dealer 5 withholds validator
/// 2's envelope of pool 4 and the network delivers 2's complaint after the session has closed,
/// so 2 has no share of pool 4; dealer 5 does not send the envelope again. Heights 4 to 14 are
/// decided. The corrupt validators send ω and their echoes and keep every ζ.
fn a7_schedule(base: fn(usize, usize) -> Setup, retry: bool) -> Sim {
    let mut setup = base(7, 2);
    setup.chain.retry = 4;
    if !retry {
        setup.mech = setup.mech.without(Mechanism::RetryPool);
    }
    let mut sim = Sim::new(setup, &[5, 6], b"a7-adversary");
    sim.record_events = true;
    withhold_corrupt_zeta(&mut sim);
    sim.run_dkg();
    sim.dealing_delays = DealingDelays {
        envelopes: [(5, 2)].into(),
        complaints: [(2, 5)].into(),
        ..Default::default()
    };
    sim.run_prep(4);
    sim.dealing_delays = DealingDelays::default();
    for pool in 5..=9 {
        sim.run_prep(pool);
    }
    assert!(sim.validators[2].pool_state(4).is_none());
    sim.start_consensus(4, 14);
    sim.run(10_000_000);
    for &i in &sim.honest() {
        assert!(sim.validators[i].has_decided(14));
        // The first attempt of height 4, on pool 4: 2f honest ζ, one short of a key.
        assert_eq!(sent_rel_on(&sim, i, 4, 4), i != 2);
    }
    sim
}

/// `consistency-liveness.md` §2.4 and "How the three failures end under the rules".
///
/// On pool 4 the honest validators certify `w` and the `2f` of them that hold the pool send ζ.
/// No honest combiner ever has `2f + 1` points of that pool; the adversary has `2f` honest ζ
/// and its own `f` shares and computes a key of `id_4`, which decrypts.
///
/// Without the retry (the code before the chain rules) that is how it ends: the adversary alone
/// holds a key of a decided identity, for good. With Rule 3, four blocks after the assignment
/// the chain gives height 4 the next ready pool (pool 9; heights 5 to 8 took pools 5 to 8).
/// Every honest validator holds that pool, so the second attempt completes on the honest
/// validators alone. The key goes on chain (Rule 5) and every honest validator holds the same
/// one. The adversary is first by `T` blocks and no more.
fn c1v2_a_height_whose_pool_one_validator_lacks_is_given_another_pool_at(
    base: fn(usize, usize) -> Setup,
) {
    let sealed = b"sealed until height 4 is decided";
    // The code before Rule 3: the failure.
    let sim = a7_schedule(base, false);
    assert_eq!(
        honest_keys(&sim, 4),
        0,
        "mutation: no honest validator holds a key for the decided height"
    );
    let stolen =
        adversary_key(&sim, 4, 4, 0).expect("the adversary's f + 1 points give a valid key");
    let id = sim.validators[0].heights[&4].id.clone();
    let ct = encrypt_to(&sim, &id, sealed);
    assert_eq!(decrypt_with(&sim, &id, &stolen, &ct).unwrap(), sealed);
    assert!(
        sim.validators[0]
            .chain
            .as_ref()
            .unwrap()
            .attempts(4)
            .count()
            == 1
    );

    // With Rule 3.
    let sim = a7_schedule(base, true);
    let stolen = adversary_key(&sim, 4, 4, 0)
        .expect("the adversary still computes a key from the first pool");
    let chain = sim.validators[0].chain.as_ref().unwrap();
    let attempts: Vec<(u32, u64, u64)> =
        chain.attempts(4).map(|(k, a)| (k, a.pool, a.at)).collect();
    assert_eq!(
        attempts,
        vec![(1, 4, 4), (2, 9, 8)],
        "a second pool, T = 4 blocks after the first"
    );
    assert_eq!(honest_keys(&sim, 4), sim.honest().len());
    let agreed = sim.validators[0]
        .agreed_key(4)
        .expect("Done(4) is on chain")
        .clone();
    for &i in &sim.honest() {
        let v = &sim.validators[i];
        assert_eq!(v.agreed_key(4), Some(&agreed), "one chain state");
        assert_eq!(
            key_of(v, 4),
            Some(&agreed),
            "every honest validator holds the chain's key"
        );
        assert!(
            sent_rel_on(&sim, i, 4, 9),
            "the second attempt runs on the honest validators alone"
        );
        // One release per pool, for the identity the pool was bound to.
        assert!(
            matches!(v.pool_state(9), Some(crate::release::PoolState::Consumed { id: bound }) if *bound == id)
        );
    }
    assert_ne!(
        agreed, stolen,
        "another pool, another key for the same identity"
    );
    assert_eq!(decrypt_with(&sim, &id, &agreed, &ct).unwrap(), sealed);
    assert_eq!(decrypt_with(&sim, &id, &stolen, &ct).unwrap(), sealed);
    // Every other height that had a pool is released as before.
    for h in 5..=8 {
        assert_eq!(honest_keys(&sim, h), sim.honest().len(), "height {h}");
    }
    assert_no_honest_blamed(&sim);
}

#[test]
fn c1v2_a_height_whose_pool_one_validator_lacks_is_given_another_pool() {
    c1v2_a_height_whose_pool_one_validator_lacks_is_given_another_pool_at(toy);
}

/// [`c1v2_a_height_whose_pool_one_validator_lacks_is_given_another_pool_at`] at ring degree 4096 with the small-committee profile.
#[test]
fn c1v2_a_height_whose_pool_one_validator_lacks_is_given_another_pool_d4096() {
    c1v2_a_height_whose_pool_one_validator_lacks_is_given_another_pool_at(real);
}

/// Rule 5: one key per identity. In the A7 schedule the adversary hands the key it computed
/// from the first pool to validator 3, which accepts it on `KeyValid`. The other honest
/// validators combine another key from the second pool. Once `Done(4, key)` is in a block, all
/// of them hold the key the chain recorded, validator 3 included.
fn c1v2_the_chain_fixes_one_key_per_identity_at(base: fn(usize, usize) -> Setup) {
    let mut setup = base(7, 2);
    setup.chain.retry = 4;
    let mut sim = Sim::new(setup, &[5, 6], b"a7-adversary");
    sim.record_events = true;
    withhold_corrupt_zeta(&mut sim);
    sim.run_dkg();
    sim.dealing_delays = DealingDelays {
        envelopes: [(5, 2)].into(),
        complaints: [(2, 5)].into(),
        ..Default::default()
    };
    sim.run_prep(4);
    sim.dealing_delays = DealingDelays::default();
    for pool in 5..=9 {
        sim.run_prep(pool);
    }
    // Heights 4 to 7: the first attempt of height 4 has run and the second is not assigned.
    sim.start_consensus(4, 14);
    sim.deliver_where(|m| height_of(&m.msg).is_none_or(|h| h <= 7));
    assert!(sim.validators[0].has_decided(7) && !sim.validators[0].has_decided(8));
    assert_eq!(honest_keys(&sim, 4), 0);
    let stolen = adversary_key(&sim, 4, 4, 0).expect("the adversary's key");
    let id = sim.validators[0].heights[&4].id.clone();
    let posted = crate::release::PostedKey {
        height: 4,
        id: id.clone(),
        bytes: stolen.to_posted_bytes(&sim.ring),
    };
    sim.inject_to(5, 3, NetMsg::Key(std::sync::Arc::new(posted)));
    sim.deliver_where(|m| m.to == 3 && matches!(m.msg, NetMsg::Key(_)));
    assert_eq!(key_of(&sim.validators[3], 4), Some(&stolen));
    // Validator 3 is not the first in line to submit Done for height 4 (validator 4 is), and no
    // tick passes: the rest of the run puts the key of the second attempt on chain.
    sim.run(10_000_000);
    let agreed = sim.validators[0]
        .agreed_key(4)
        .expect("Done(4) is on chain")
        .clone();
    assert_ne!(agreed, stolen);
    for &i in &sim.honest() {
        assert_eq!(sim.validators[i].agreed_key(4), Some(&agreed));
        assert_eq!(
            key_of(&sim.validators[i], 4),
            Some(&agreed),
            "validator {i} uses the chain's key"
        );
    }
}

#[test]
fn c1v2_the_chain_fixes_one_key_per_identity() {
    c1v2_the_chain_fixes_one_key_per_identity_at(toy);
}

/// [`c1v2_the_chain_fixes_one_key_per_identity_at`] at ring degree 4096 with the small-committee profile.
#[test]
fn c1v2_the_chain_fixes_one_key_per_identity_d4096() {
    c1v2_the_chain_fixes_one_key_per_identity_at(real);
}

/// Rule 7. Honest dealer 4's envelope for validator 2 is late, and so is 2's complaint: the
/// session of pool 4 closes with dealer 4 qualified and validator 2 without its share. Validator
/// 2 asks, dealer 4 sends the committed envelope again, validator 2 checks it against the
/// header and completes the pool. Height 4 is then released on the honest validators alone, on
/// its first pool. Without the rule validator 2 never has the pool, and with the corrupt
/// validators silent the height is not released by that pool.
fn c1v2_a_late_envelope_completes_the_pool_at(base: fn(usize, usize) -> Setup) {
    for late_envelope in [true, false] {
        let mut setup = base(7, 2);
        if !late_envelope {
            setup.mech = setup.mech.without(Mechanism::LateEnvelope);
        }
        let mut sim = Sim::new(setup, &[5, 6], b"late-envelope");
        sim.corrupt_filter = Some(Box::new(|_, m: NetMsg| match m {
            NetMsg::Pre(_) | NetMsg::Echo(_) | NetMsg::Rel(_) => vec![],
            other => vec![other],
        }));
        sim.run_dkg();
        sim.dealing_delays = DealingDelays {
            envelopes: [(4, 2)].into(),
            complaints: [(2, 4)].into(),
            ..Default::default()
        };
        sim.run_prep(4);
        sim.dealing_delays = DealingDelays::default();
        assert!(sim.validators[2].pool_state(4).is_none());
        assert_eq!(
            sim.validators[2].pool_record(4).unwrap().qualified,
            vec![0, 1, 4, 5, 6]
        );
        sim.start_consensus(4, 4);
        sim.run(10_000_000);
        if late_envelope {
            assert!(
                sim.validators[2]
                    .trace
                    .contains(&Trace::PoolCompleted { pool: 4 })
            );
            assert_eq!(sim.net.msgs["resend"].0, 1);
            assert_eq!(sim.net.msgs["envelope"].0, 1);
            assert_released(&sim, 4);
            assert_no_honest_blamed(&sim);
        } else {
            assert!(sim.validators[2].pool_state(4).is_none());
            assert_eq!(honest_keys(&sim, 4), 0, "mutation: 2f ω, no certificate");
        }
    }
}

#[test]
fn c1v2_a_late_envelope_completes_the_pool() {
    c1v2_a_late_envelope_completes_the_pool_at(toy);
}

/// [`c1v2_a_late_envelope_completes_the_pool_at`] at ring degree 4096 with the small-committee profile.
#[test]
fn c1v2_a_late_envelope_completes_the_pool_d4096() {
    c1v2_a_late_envelope_completes_the_pool_at(real);
}

/// The schedule of Proposition LV, up to the point where nothing is in flight.
fn one_validator_behind(base: fn(usize, usize) -> Setup, retransmit: bool) -> Sim {
    let mut setup = base(7, 2);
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
fn c1v2_a_validator_that_was_behind_gets_the_messages_again_at(base: fn(usize, usize) -> Setup) {
    for retransmit in [false, true] {
        let mut sim = one_validator_behind(base, retransmit);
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
        let key =
            adversary_key(&sim, 3, 3, 0).expect("the adversary's f + 1 points give a valid key");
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

#[test]
fn c1v2_a_validator_that_was_behind_gets_the_messages_again() {
    c1v2_a_validator_that_was_behind_gets_the_messages_again_at(toy);
}

/// [`c1v2_a_validator_that_was_behind_gets_the_messages_again_at`] at ring degree 4096 with the small-committee profile.
#[test]
fn c1v2_a_validator_that_was_behind_gets_the_messages_again_d4096() {
    c1v2_a_validator_that_was_behind_gets_the_messages_again_at(real);
}

/// Rule 8, the answer. Validator 4 loses every ω, echo and ζ of height 1; the others release
/// and stop sending. When validator 4 repeats its ω, a validator that holds the key answers
/// with it, and validator 4 checks it with `KeyValid`. Without the answer it never has a key.
fn c1v2_a_repeated_omega_is_answered_with_the_key_at(base: fn(usize, usize) -> Setup) {
    let mut sim = boot(base(7, 2), &[5, 6], &[1], b"key-reply");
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
    let again = NetMsg::Pre(
        sim.validators[4].heights[&1]
            .first()
            .my_pre
            .clone()
            .unwrap(),
    );
    sim.deliver_direct(4, 0, &again);
    sim.deliver_direct(4, 0, &again);
    assert_eq!(sim.net.msgs["posted-key"].0, answers);
    sim.tick();
    sim.deliver_direct(4, 0, &again);
    sim.deliver_direct(4, 0, &again);
    assert_eq!(sim.net.msgs["posted-key"].0, answers + 1);
}

#[test]
fn c1v2_a_repeated_omega_is_answered_with_the_key() {
    c1v2_a_repeated_omega_is_answered_with_the_key_at(toy);
}

/// [`c1v2_a_repeated_omega_is_answered_with_the_key_at`] at ring degree 4096 with the small-committee profile.
#[test]
fn c1v2_a_repeated_omega_is_answered_with_the_key_d4096() {
    c1v2_a_repeated_omega_is_answered_with_the_key_at(real);
}
