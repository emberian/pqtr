//! Regressions equivalent to the conformance tests that failed against v1
//! (dealer minimum, missed Pre, timeout, tie rounding, Gaussian width). The missed-Pre case is
//! in `c1v2_releaser_oblivious_and_subset_agreement`, the timeout case in
//! `c1v2_pool_survives_late_round_decision`, the width case in `c1v2_gaussian_sampler_precision`.

use super::support::*;
use crate::dealing::{self, Cheat, DealingSpec};
use crate::field::ModCtx;
use crate::gauss::ShakeRng;
use crate::params::C1Params;
use crate::sim::{DealingHooks, Sim};
use crate::validator::DkgError;

/// Decomp ties round away from zero (2026/021 Algorithm 1): `c = -beta/2` gives `(-1, +beta/2)`.
#[test]
fn c1v2_decomp_ties_follow_algorithm_1() {
    for p in [C1Params::P_R4096, C1Params::P_R4096_N2000] {
        let m = ModCtx::new(p.q);
        let half = (p.beta() / 2) as i64;
        assert_eq!(m.decomp_beta(p.q - half as u64, p.beta_bits), (-1, half));
        assert_eq!(m.decomp_beta(half as u64, p.beta_bits), (1, -half));
        assert_eq!(m.decomp_beta((half - 1) as u64, p.beta_bits), (0, half - 1));
        assert_eq!(
            m.decomp_beta(p.q - (half as u64 - 1), p.beta_bits),
            (0, -(half - 1))
        );
        assert_eq!(m.decomp_beta(0, p.beta_bits), (0, 0));
        // The map is odd, c = beta c0 + c1, and the stated bounds hold at the extremes.
        let mut rng = ShakeRng::from_parts(&[b"decomp"]);
        let m_bound = p.m_decomp() as i64;
        let mut samples: Vec<u64> = (0..20_000).map(|_| rng.next_mod_q(p.q, p.q_bits)).collect();
        samples.extend([(p.q - 1) / 2, (p.q + 1) / 2, 1, p.q - 1]);
        for c in samples {
            let (c0, c1) = m.decomp_beta(c, p.beta_bits);
            let (n0, n1) = m.decomp_beta(m.neg(c), p.beta_bits);
            assert_eq!((n0, n1), (-c0, -c1));
            assert!(c0.abs() <= m_bound && c1.abs() <= half);
            let back = (c0 as i128) * (p.beta() as i128) + c1 as i128;
            assert_eq!(back.rem_euclid(p.q as i128) as u64, c);
        }
    }
}

fn oversized_dealers(sim: &mut Sim, spec_is_dkg: bool, pool: u64) -> Result<(), DkgError> {
    let mut hooks = DealingHooks::default();
    hooks.round1 = Some(Box::new(|ctx, dealt, _| {
        let mut rng = ShakeRng::from_parts(&[b"oversized", &(ctx.me as u64).to_le_bytes()]);
        let secrets: Vec<Vec<u64>> = dealing::sample_secrets(ctx.spec, ctx.shamir, &mut rng)
            .into_iter()
            .map(|s| {
                s.iter()
                    .map(|&c| ctx.shamir.m.from_centered(ctx.shamir.m.to_centered(c) * 64))
                    .collect()
            })
            .collect();
        *dealt = dealing::deal_cheating(
            ctx.spec,
            ctx.shamir,
            ctx.keys,
            &secrets,
            &Cheat::default(),
            &mut rng,
        );
    }));
    if spec_is_dkg {
        sim.run_dkg_with(&mut hooks, None).2
    } else {
        sim.run_prep_with(pool, &mut hooks);
        Ok(())
    }
}

/// Spec §4 step 2: the DKG needs at least n - f qualified dealers.
#[test]
fn c1v2_dkg_needs_n_minus_f_qualified_dealers() {
    let setup = toy(7, 2);
    // f disqualified dealers: n - f remain, the DKG completes.
    let mut sim = Sim::new(setup, &[5, 6], b"dkg-min");
    oversized_dealers(&mut sim, true, 0).unwrap();
    let spec = DealingSpec::dkg(&setup);
    assert!(sim.validators[0].mpk.is_some());
    assert!(spec.dealers.len() == 7);
    // f + 1 disqualified dealers (outside the fault bound): every honest validator aborts.
    let mut sim = Sim::new(setup, &[4, 5, 6], b"dkg-min");
    assert_eq!(
        oversized_dealers(&mut sim, true, 0),
        Err(DkgError::TooFewQualifiedDealers { have: 4, need: 5 })
    );
    assert!(sim.validators[0].mpk.is_none());
}

/// Spec §5 step 1: a pool's committee is 2f + 1 distinct validators; nobody else can deal into
/// it; with all f corrupt members disqualified the f + 1 honest dealings make a usable pool.
#[test]
fn c1v2_prep_committee_and_qualified_minimum() {
    let setup = toy(7, 2);
    for pool in 0..20u64 {
        let mut c = setup.committee(pool);
        assert_eq!(c.len(), 2 * setup.f + 1);
        c.sort_unstable();
        c.dedup();
        assert_eq!(c.len(), 2 * setup.f + 1, "distinct members");
    }
    assert_eq!(setup.prep_min_qualified(), setup.f + 1);
    // Pool 4: committee {4, 5, 6, 0, 1}; 5 and 6 are corrupt and deal oversized secrets.
    assert_eq!(setup.committee(4), vec![4, 5, 6, 0, 1]);
    let mut sim = Sim::new(setup, &[5, 6], b"prep-min");
    sim.run_dkg();
    oversized_dealers(&mut sim, false, 4).unwrap();
    let spec = DealingSpec::prep(&setup, 4);
    for &i in &sim.honest() {
        assert_eq!(
            sim.validators[i].qualified(&spec.session),
            Vec::<usize>::new(),
            "session closed"
        );
        assert!(sim.validators[i].pool_state(4).is_some());
        assert_eq!(
            sim.validators[i].pool_record(4).unwrap().qualified,
            vec![0, 1, 4]
        );
    }
    // A header from outside the committee is not a dealing of this pool.
    assert_eq!(setup.committee(9), vec![2, 3, 4, 5, 6]);
    let outsider = sim.validators[2].deal_round1(&DealingSpec::prep(&setup, 9));
    assert!(!dealing::header_valid(
        &spec,
        &sim.shamir,
        &sim.roster,
        &outsider.header
    ));
    let mut forged = outsider.header.body.clone();
    forged.session = spec.session;
    let forged = crate::msg::Signed::from_parts(forged, 2, outsider.header.sig.clone());
    assert!(!dealing::header_valid(
        &spec,
        &sim.shamir,
        &sim.roster,
        &forged
    ));
    // The pool made of the honest dealings releases height 4.
    for h in 1..=3 {
        sim.run_prep(h);
    }
    sim.start_consensus(1, 4);
    sim.run(1_000_000);
    let id = assert_released(&sim, 4);
    let ct = encrypt_to(&sim, &id, b"honest dealers only");
    assert_eq!(
        decrypt_with(&sim, &id, key_of(&sim.validators[0], 4).unwrap(), &ct).unwrap(),
        b"honest dealers only"
    );
}

/// Slot-bound identities (IMPLEMENTATION_NOTES §slot-bound): the identity is a function of the
/// height, ω is exchanged when the pool is dealt, and ζ is the only message after the decision.
#[test]
fn c1v2_slot_bound_release_is_one_message_after_decision() {
    use crate::release;
    use crate::sim::Event;
    let setup = toy(7, 2);
    let mut sim = boot(setup, &[], &[1, 2], b"slot");
    for v in &mut sim.validators {
        v.config.slot_bound = true;
    }
    // A sender can encrypt to "height 2" before anything about height 2 exists.
    let id2 = release::slot_identity(&setup, 2);
    let ct = encrypt_to(&sim, &id2, b"time-locked");
    // ω for both pools right after Prep; w is certified before any consensus message.
    for h in [1u64, 2] {
        for i in 0..setup.n {
            let outs = sim.validators[i].slot_pre(h);
            for o in outs {
                if let crate::validator::Out::Broadcast(m) = o {
                    sim.inject_or_send(i, m);
                }
            }
        }
    }
    sim.run(1_000_000);
    for i in 0..setup.n {
        assert!(sim.validators[i].heights[&2].w.is_some());
        assert_eq!(
            sent_rel(&sim.validators[i], 2),
            0,
            "no ζ before the decision"
        );
    }
    // Consensus; after each decision the only release message is ζ.
    sim.record_events = true;
    sim.start_consensus(1, 2);
    // Height 1 only. w for height 2 is already certified, but ζ(2) must wait for the decision
    // of height 2: a retransmitted ω for height 2 arriving now triggers nothing.
    sim.deliver_where(|m| is_consensus(&m.msg) && height_of(&m.msg) == Some(1));
    for i in 0..setup.n {
        assert!(sim.validators[i].has_decided(1) && !sim.validators[i].has_decided(2));
        let again = sim.validators[(i + 1) % setup.n].heights[&2]
            .my_pre
            .clone()
            .unwrap();
        sim.deliver_direct((i + 1) % setup.n, i, &crate::validator::NetMsg::Pre(again));
        assert_eq!(
            sent_rel(&sim.validators[i], 2),
            0,
            "ζ(2) before the decision of height 2"
        );
    }
    sim.run(1_000_000);
    let after: Vec<&'static str> = sim
        .events
        .iter()
        .filter_map(|e| match e {
            Event::Emit { msg, .. } if is_pre(msg) => Some("pre"),
            Event::Emit { msg, .. } if is_rel(msg) => Some("rel"),
            _ => None,
        })
        .collect();
    assert_eq!(after.iter().filter(|k| **k == "pre").count(), 0);
    assert_eq!(after.iter().filter(|k| **k == "rel").count(), 2 * setup.n);
    assert_eq!(assert_released(&sim, 2), id2);
    assert_eq!(
        decrypt_with(&sim, &id2, key_of(&sim.validators[0], 2).unwrap(), &ct).unwrap(),
        b"time-locked"
    );
    // The pool is bound to the slot identity: a content identity at the same height is refused.
    let other = release::identity(&setup, 2, &[1; 32]);
    assert!(sim.validators[0].make_pre(2, &other, [0; 32]).is_err());
}
