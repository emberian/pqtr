//! Regressions for the cold audit of C1 v2 (`c1v2-audit/audit.md`). The audit's four tests are
//! ported as attacks that must now fail; each is also run with its mechanism switched off, where
//! it must succeed. The remaining tests cover the audit's smaller findings.

use super::algebra::central_keygen;
use super::support::*;
use crate::consensus::VoteKind;
use crate::dealing::{ComplaintKind, DealingSpec};
use crate::gauss::{GaussianSampler, ShakeRng};
use crate::ibe::{self, IdentityKey};
use crate::msg::Signed;
use crate::params::{C1Params, KEM_MSG_BITS, Mechanism, Setup, SetupError};
use crate::release::{PoolError, PoolState, PreMsg};
use crate::ring::{NttPoly, Poly, RingCtx};
use crate::shamir::ShamirCtx;
use crate::sim::{DealingDelays, DealingHooks, Sim};
use crate::validator::{Evidence, NetMsg, PrepError, Trace, VoteMsg};
use pqtr_core::sig::SIG_LEN;
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;

/// Corrupt validators send no ω, no echo and no ζ.
fn silence_corrupt_release(sim: &mut Sim) {
    sim.corrupt_filter = Some(Box::new(|_, m: NetMsg| match m {
        NetMsg::Pre(_) | NetMsg::Echo(_) | NetMsg::Rel(_) => vec![],
        other => vec![other],
    }));
}

fn released_anywhere(sim: &Sim, h: u64) -> bool {
    sim.honest()
        .iter()
        .any(|&i| key_of(&sim.validators[i], h).is_some())
}

// ------------------------------------------------------------------ P0-1

/// Prep of pool 4 (committee {4, 5, 6, 0, 1}, adversary {5, 6}) in which the headers of the
/// honest dealers in `late` miss the session. Returns the simulator and the `p1` secrets of the
/// adversary's own dealings.
fn prep_with_late_honest_dealers(setup: Setup, late: &[usize]) -> (Sim, Vec<Vec<u64>>) {
    let pool = 4u64;
    assert_eq!(setup.committee(pool), vec![4, 5, 6, 0, 1]);
    let mut sim = Sim::new(setup, &[5, 6], b"audit-prep");
    sim.run_dkg();
    let known_p1: Rc<RefCell<Vec<Vec<u64>>>> = Rc::new(RefCell::new(Vec::new()));
    let kp = known_p1.clone();
    let d = sim.ring.d;
    let k = setup.f + 1;
    let shamir = sim.shamir.clone();
    let mut hooks = DealingHooks {
        round1: Some(Box::new(move |_ctx, dealt, _send| {
            // The adversary knows its own secrets: interpolate them from its openings.
            let parties: Vec<usize> = (0..k).collect();
            let rows: Vec<&[u64]> = parties
                .iter()
                .map(|&p| dealt.openings[p].x_shares[0].as_slice())
                .collect();
            let secret = shamir.interpolate_at_zero(&parties, &rows).unwrap();
            kp.borrow_mut().push(secret[d..].to_vec());
        })),
        ..Default::default()
    };
    sim.dealing_delays = DealingDelays {
        headers: late.iter().copied().collect(),
        ..Default::default()
    };
    sim.run_prep_with(pool, &mut hooks);
    drop(hooks);
    sim.dealing_delays = DealingDelays::default();
    let p1 = known_p1.borrow().clone();
    (sim, p1)
}

/// The audit's attack: `s c0 = z1 - (the adversary's own p1)`, then `s = (s c0) / c0`.
fn recover_s_from_release(sim: &Sim, key: &IdentityKey, adversary_p1: &[Vec<u64>]) -> Poly {
    let ring = &sim.ring;
    let mut p1 = ring.zero();
    for v in adversary_p1 {
        p1 = ring.add(&p1, &Poly(v.clone()));
    }
    let num = ring.ntt(&ring.sub(&key.z1, &p1));
    let den = ring.ntt(&key.c0);
    let inv = ring.m.batch_inv(&den.0).expect("c0 invertible");
    ring.inv_ntt(&NttPoly(
        num.0
            .iter()
            .zip(&inv)
            .map(|(&a, &b)| ring.m.mul(a, b))
            .collect(),
    ))
}

/// Audit P0-1 (port of `audit_v2_prep_without_honest_dealer_leaks_master_secret`).
///
/// A pool exists only with f + 1 qualified dealers, so one of them is honest whatever the
/// network did to the Prep session. (a) All honest dealings miss the session: no pool, nothing
/// to release, nothing to attack. (b) One honest dealing makes it: the pool is released, and the
/// audit's computation returns something that is not s. With the rule switched off, (a) installs
/// a pool of corrupt masks and the same computation returns s exactly.
#[test]
fn c1v2_prep_pool_needs_an_honest_qualified_dealer() {
    let setup = toy(7, 2);
    let pool = 4u64;
    let target = b"an identity that is never decided";

    // (a) No honest dealing in time.
    let (mut sim, _) = prep_with_late_honest_dealers(setup, &[4, 0, 1]);
    for i in 0..7 {
        let v = &sim.validators[i];
        assert!(
            v.pool_state(pool).is_none() && v.pool_record(pool).is_none(),
            "no pool at {i}"
        );
        assert!(v.trace.contains(&Trace::PrepUnusable {
            pool,
            reason: PrepError::TooFewQualifiedDealers { have: 2, need: 3 },
        }));
    }
    sim.start_consensus(pool, pool);
    sim.run(1_000_000);
    for &i in &sim.honest() {
        let v = &sim.validators[i];
        assert!(v.has_decided(pool));
        assert_eq!(
            sent_pre(v, pool) + sent_rel(v, pool),
            0,
            "validator {i} released from a pool that does not exist"
        );
        assert!(key_of(v, pool).is_none());
    }

    // (b) One honest dealing in time: qualified {1, 5, 6}.
    let (mut sim, adv_p1) = prep_with_late_honest_dealers(setup, &[4, 0]);
    assert_eq!(adv_p1.len(), 2);
    for i in 0..7 {
        assert_eq!(
            sim.validators[i].pool_record(pool).unwrap().qualified,
            vec![1, 5, 6]
        );
    }
    sim.start_consensus(pool, pool);
    sim.run(1_000_000);
    assert_released(&sim, pool);
    let key = key_of(&sim.validators[0], pool).unwrap().clone();
    let s_guess = recover_s_from_release(&sim, &key, &adv_p1);
    let (_s_prime, s_true) = honest_trapdoor(&sim);
    assert_ne!(s_guess, s_true, "the honest dealer's mask hides s");
    let mpk = sim.validators[0].mpk.clone().unwrap();
    let mut rng = ShakeRng::from_parts(&[b"audit-extract"]);
    let forged = ibe::extract_with_trapdoor(&sim.ring, &mpk, &s_guess, target, &mut rng);
    assert!(ibe::key_valid(&sim.ring, &mpk, &sim.setup.key_bounds(), target, &forged).is_err());

    // Mutation: one qualified dealer is enough (the audited code). The attack succeeds.
    let mut broken = setup;
    broken.mech = broken.mech.without(Mechanism::PrepHonestDealerQuorum);
    let (mut sim, adv_p1) = prep_with_late_honest_dealers(broken, &[4, 0, 1]);
    for i in 0..7 {
        assert!(
            matches!(
                sim.validators[i].pool_state(pool),
                Some(PoolState::Unused(_))
            ),
            "mutation: pool installed at {i}"
        );
    }
    sim.start_consensus(pool, pool);
    sim.run(1_000_000);
    assert_released(&sim, pool);
    let key = key_of(&sim.validators[0], pool).unwrap().clone();
    let s_rec = recover_s_from_release(&sim, &key, &adv_p1);
    let (_s_prime, s_true) = honest_trapdoor(&sim);
    assert_eq!(
        s_rec, s_true,
        "mutation: master secret recovered from one release"
    );
    let mpk = sim.validators[0].mpk.clone().unwrap();
    let ct = ibe::encrypt_with_seed(&sim.ring, &mpk, target, b"secret", b"", [9; 32]);
    let forged = ibe::extract_with_trapdoor(&sim.ring, &mpk, &s_rec, target, &mut rng);
    assert_eq!(
        ibe::decrypt(
            &sim.ring,
            &mpk,
            &sim.setup.key_bounds(),
            target,
            &forged,
            &ct,
            b""
        )
        .unwrap(),
        b"secret"
    );
}

/// What network delays can and cannot do to a Prep session. Pool 4, committee {4, 5, 6, 0, 1},
/// adversary {5, 6}; every delay below hits honest validators' messages.
#[test]
fn c1v2_prep_under_delays_exposes_no_share_and_blames_nobody() {
    let setup = toy(7, 2);
    let pool = 4u64;
    let spec = DealingSpec::prep(&setup, pool);
    let run = |delays: DealingDelays| {
        let mut sim = Sim::new(setup, &[5, 6], b"prep-delays");
        sim.run_dkg();
        sim.dealing_delays = delays;
        let report = sim.run_prep(pool);
        sim.dealing_delays = DealingDelays::default();
        (sim, report)
    };
    let no_plaintext_in_transcript = |sim: &Sim, report: &crate::sim::DealingReport| {
        // The transcript holds headers, complaints and answers. An answer is a committed
        // ciphertext; only an `Open` complaint carries a key.
        for a in &report.answers {
            let header = &report.headers[&a.signer];
            assert!(crate::dealing::answer_valid(
                &sim.shamir,
                &sim.roster,
                header,
                a.body.envelope.recipient,
                a
            ));
        }
        for c in &report.complaints {
            if let ComplaintKind::Open { .. } = c.body.kind {
                assert!(
                    sim.corrupt.contains(&c.body.dealer)
                        || sim.corrupt.contains(&c.body.complainer),
                    "a key between two honest validators was published"
                );
            }
        }
    };

    // 1. The envelope from honest dealer 4 to honest validator 2 is late. 2 complains, 4
    //    answers with the ciphertext, 2 takes its share from it. Nothing is opened.
    let (sim, report) = run(DealingDelays {
        envelopes: [(4, 2)].into(),
        ..Default::default()
    });
    assert_eq!(report.complaints.len(), 1);
    assert_eq!(report.complaints[0].body.kind, ComplaintKind::Missing);
    assert_eq!(report.answers.len(), 1);
    no_plaintext_in_transcript(&sim, &report);
    assert!(report.verdicts[&4].qualified);
    for i in 0..7 {
        assert!(matches!(
            sim.validators[i].pool_state(pool),
            Some(PoolState::Unused(_))
        ));
        assert_eq!(
            sim.validators[i].pool_record(pool).unwrap().qualified,
            vec![0, 1, 4, 5, 6]
        );
    }
    assert!(sim.honest_evidence().is_empty());

    // 2. The answer is late too. Dealer 4 is dropped, without evidence and without blame; the
    //    pool is the other four dealings.
    let (sim, report) = run(DealingDelays {
        envelopes: [(4, 2)].into(),
        answers: [(4, 2)].into(),
        ..Default::default()
    });
    no_plaintext_in_transcript(&sim, &report);
    assert!(!report.verdicts[&4].qualified && report.verdicts[&4].evidence.is_empty());
    assert!(report.verdicts[&4].excluded_without_evidence.is_some());
    for i in 0..7 {
        assert_eq!(
            sim.validators[i].pool_record(pool).unwrap().qualified,
            vec![0, 1, 5, 6]
        );
        assert!(matches!(
            sim.validators[i].pool_state(pool),
            Some(PoolState::Unused(_))
        ));
    }
    assert!(sim.honest_evidence().is_empty());

    // 3. A corrupt dealer commits a ciphertext for validator 2 that does not open, and sends it
    //    only when asked. 2's `Open` complaint after the answer disqualifies it, with evidence.
    let mut sim = Sim::new(setup, &[5, 6], b"prep-delays");
    sim.run_dkg();
    let mut hooks = DealingHooks {
        round1: Some(Box::new(|ctx, dealt, send| {
            if ctx.me == 5 {
                let mut ct = (*dealt.envelopes[2].ct).clone();
                ct[40] ^= 1;
                dealt.envelopes[2].ct = Arc::new(ct.clone());
                dealt.recommit(ctx.shamir, ctx.keys);
                send[2] = false;
            }
        })),
        round3: Some(Box::new(|ctx, answers| {
            // The puppet's answer would carry the untampered envelope, which is not committed.
            // The adversary answers with the committed (bad) one, built from the same tampering.
            if ctx.me == 5 {
                for a in answers.iter_mut() {
                    let mut env = a.body.envelope.clone();
                    let mut ct = (*env.ct).clone();
                    ct[40] ^= 1;
                    env.ct = Arc::new(ct);
                    *a = Signed::sign(
                        crate::dealing::Answer {
                            envelope: env,
                            key: None,
                        },
                        5,
                        &ctx.keys.sig_sk,
                    );
                }
            }
        })),
        ..Default::default()
    };
    let report = sim.run_dealing(&spec, &mut hooks);
    drop(hooks);
    for i in 0..7 {
        sim.finish_prep_at(i, pool);
    }
    let kinds: Vec<bool> = report
        .complaints
        .iter()
        .map(|c| c.body.kind == ComplaintKind::Missing)
        .collect();
    assert_eq!(
        kinds,
        vec![true, false],
        "a Missing complaint, then an Open complaint after the answer"
    );
    assert!(!report.verdicts[&5].qualified);
    assert_eq!(report.verdicts[&5].evidence.len(), 1);
    assert!(report.verdicts[&5].evidence[0].verify(&spec, &sim.shamir, &sim.roster));
    assert_eq!(report.verdicts[&5].evidence[0].culprit(), 5);
    no_plaintext_in_transcript(&sim, &report);
    assert_no_honest_blamed(&sim);
    for i in 0..7 {
        assert_eq!(
            sim.validators[i].pool_record(pool).unwrap().qualified,
            vec![0, 1, 4, 6]
        );
    }

    // 3b. The same dealer withholds the envelope and answers the complaint with a ciphertext it
    //     did not commit to. That is not an answer: the dealer is dropped, without evidence,
    //     and nobody is left holding a pool with a dealer whose share it lacks.
    let mut sim = Sim::new(setup, &[5, 6], b"prep-delays");
    sim.run_dkg();
    let mut hooks = DealingHooks {
        round1: Some(Box::new(|ctx, _dealt, send| {
            if ctx.me == 5 {
                send[2] = false;
            }
        })),
        round3: Some(Box::new(|ctx, answers| {
            if ctx.me == 5 {
                for a in answers.iter_mut() {
                    let mut env = a.body.envelope.clone();
                    let mut ct = (*env.ct).clone();
                    ct[40] ^= 1;
                    env.ct = Arc::new(ct);
                    *a = Signed::sign(
                        crate::dealing::Answer {
                            envelope: env,
                            key: None,
                        },
                        5,
                        &ctx.keys.sig_sk,
                    );
                }
            }
        })),
        ..Default::default()
    };
    let report = sim.run_dealing(&spec, &mut hooks);
    drop(hooks);
    for i in 0..7 {
        sim.finish_prep_at(i, pool);
    }
    assert_eq!(report.answers.len(), 1);
    assert!(!crate::dealing::answer_valid(
        &sim.shamir,
        &sim.roster,
        &report.headers[&5],
        2,
        &report.answers[0]
    ));
    assert_eq!(
        report.complaints.len(),
        1,
        "an answer that is not the committed envelope draws no Open complaint"
    );
    assert!(!report.verdicts[&5].qualified && report.verdicts[&5].evidence.is_empty());
    assert_eq!(
        report.verdicts[&5].excluded_without_evidence,
        Some("unanswered complaint")
    );
    for i in 0..7 {
        assert_eq!(
            sim.validators[i].pool_record(pool).unwrap().qualified,
            vec![0, 1, 4, 6]
        );
        assert!(
            matches!(
                sim.validators[i].pool_state(pool),
                Some(PoolState::Unused(_))
            ),
            "pool at {i}"
        );
    }
    assert!(sim.honest_evidence().is_empty());

    // 4. Corrupt dealer 5 withholds validator 2's envelope and 2's complaint misses the
    //    session. 5 stays qualified and 2 has no share of the pool; 5 does not send the envelope
    //    again. Secrecy is unaffected. With the f corrupt validators silent, the pool gives
    //    height 4 2f ω and no key. (The height is then given another pool:
    //    `c1v2_a_height_whose_pool_one_validator_lacks_is_given_another_pool`.)
    let (mut sim, _report) = run(DealingDelays {
        envelopes: [(5, 2)].into(),
        complaints: [(2, 5)].into(),
        ..Default::default()
    });
    assert!(sim.validators[2].pool_state(pool).is_none());
    assert!(sim.validators[2].trace.contains(&Trace::PrepUnusable {
        pool,
        reason: PrepError::MissingShare
    }));
    assert_eq!(
        sim.validators[2].pool_record(pool).unwrap().qualified,
        vec![0, 1, 4, 5, 6]
    );
    assert!(matches!(
        sim.validators[3].pool_state(pool),
        Some(PoolState::Unused(_))
    ));
    sim.corrupt_filter = Some(Box::new(|_, m: NetMsg| match m {
        NetMsg::Pre(_) | NetMsg::Echo(_) | NetMsg::Rel(_) | NetMsg::Envelope(_) => vec![],
        other => vec![other],
    }));
    sim.start_consensus(pool, pool);
    sim.run(1_000_000);
    assert!(sim.validators[2].has_decided(pool));
    assert_eq!(sent_pre(&sim.validators[2], pool), 0);
    assert!(
        !released_anywhere(&sim, pool),
        "this pool does not release the height"
    );
}

// ------------------------------------------------------------------ P1-1

/// Validator 0 decides height 1 first (precommits to 1..4 are held back); its PreMsg is queued.
fn fast_decider_schedule(sim: &mut Sim) {
    sim.start_consensus(1, 1);
    sim.deliver_where(|m| {
        is_consensus(&m.msg)
            && !((1..=4).contains(&m.to)
                && matches!(vote_of(&m.msg), Some((VoteKind::Precommit, ..))))
    });
    assert!(sim.validators[0].has_decided(1));
    for i in 1..=4 {
        assert!(!sim.validators[i].has_decided(1));
    }
}

/// Audit P1-1 (port of `audit_v2_forged_early_pre_blocks_release`). A PreMsg under an honest
/// index with a junk signature reaches validators that have not decided yet, before the real
/// one. It is checked before it can take the signer's buffer slot, so the real message is kept
/// and the height is released. With the check moved after buffering (the audited code), the
/// forgery blocks release for good. The f corrupt validators are silent throughout.
#[test]
fn c1v2_forged_early_messages_do_not_block_release() {
    for verify_first in [true, false] {
        let mut setup = toy(7, 2);
        if !verify_first {
            setup.mech = setup.mech.without(Mechanism::VerifyBeforeBuffer);
        }
        let mut sim = boot(setup, &[5, 6], &[1], b"audit-early");
        silence_corrupt_release(&mut sim);
        fast_decider_schedule(&mut sim);
        let real = sim.validators[0].heights[&1]
            .first()
            .my_pre
            .clone()
            .unwrap();
        let fake = Arc::new(Signed::from_parts(
            PreMsg {
                ..real.body.clone()
            },
            0,
            vec![0x5a; SIG_LEN],
        ));
        for to in 1..=4 {
            sim.inject_to(5, to, NetMsg::Pre(fake.clone()));
        }
        sim.deliver_where(|m| m.from == 5 && is_pre(&m.msg));
        // The real ω of validator 0 now reaches 1..4 (before they decide), then everything.
        sim.deliver_where(|m| m.from == 0 && is_pre(&m.msg));
        sim.run(1_000_000);
        for i in 0..=4 {
            assert!(sim.validators[i].has_decided(1));
        }
        if verify_first {
            assert_released(&sim, 1);
        } else {
            let w_at: Vec<bool> = (0..=4)
                .map(|i| sim.validators[i].heights[&1].first().w.is_some())
                .collect();
            assert_eq!(
                w_at,
                vec![true, false, false, false, false],
                "mutation: W is never certified at 1..4"
            );
            assert!(!released_anywhere(&sim, 1), "mutation: release is blocked");
        }
    }
}

/// The same with ζ and the vote-extension path (port of
/// `audit_v2_forged_early_rel_blocks_combine_at_late_validator`, extended to a validator that
/// has not decided).
#[test]
fn c1v2_forged_early_rel_does_not_block_a_late_validator() {
    let setup = toy(7, 2);
    let mut sim = boot(setup, &[5, 6], &[1], b"audit-early-rel");
    silence_corrupt_release(&mut sim);
    sim.start_consensus(1, 1);
    // 0..3 decide; 4 is held back on precommits.
    sim.deliver_where(|m| {
        is_consensus(&m.msg)
            && !(m.to == 4 && matches!(vote_of(&m.msg), Some((VoteKind::Precommit, ..))))
    });
    assert!(!sim.validators[4].has_decided(1));
    // Forged ω and ζ under every other honest index reach 4 before it decides, as standalone
    // messages and as extensions of a (valid) vote of the corrupt validator 5.
    let pre0 = sim.validators[0].heights[&1]
        .first()
        .my_pre
        .clone()
        .unwrap();
    for signer in 0..4usize {
        let fake_pre = Arc::new(Signed::from_parts(
            pre0.body.clone(),
            signer,
            vec![0x5a; SIG_LEN],
        ));
        let fake_rel = Arc::new(Signed::from_parts(
            crate::release::RelMsg {
                height: 1,
                pool: 1,
                id: pre0.body.id.clone(),
                dc_digest: [0; 32],
                wc_digest: [0; 32],
                z1: pre0.body.omega.clone(),
                z3: pre0.body.omega.clone(),
            },
            signer,
            vec![0x5a; SIG_LEN],
        ));
        sim.deliver_direct(5, 4, &NetMsg::Pre(fake_pre.clone()));
        sim.deliver_direct(5, 4, &NetMsg::Rel(fake_rel.clone()));
        let vote = Arc::new(sim.adv_sign(
            5,
            crate::consensus::Vote {
                domain: sim.domain(),
                kind: VoteKind::Prevote,
                height: 1,
                round: 7,
                block_id: None,
            },
        ));
        sim.deliver_direct(
            5,
            4,
            &NetMsg::Vote(VoteMsg {
                vote,
                ext: Some(crate::validator::Extension::Pre(fake_pre)),
            }),
        );
    }
    sim.run(1_000_000);
    assert_released(&sim, 1);
    assert!(key_of(&sim.validators[4], 1).is_some());
}

// ------------------------------------------------------------------ P1-2

/// Audit P1-2. Validator 0 learns the outcome of the Prep session of pool 1 only after height 1
/// is decided. It sends ω when it has both the decision and the pool. Before that, with the f
/// corrupt validators silent, there are 2f ω and no release. With ω tied to the moment of
/// decision (the audited code), the height stays unreleased after the pool arrives.
#[test]
fn c1v2_omega_is_sent_when_the_pool_arrives_after_the_decision() {
    for late_omega in [true, false] {
        let mut setup = toy(7, 2);
        if !late_omega {
            setup.mech = setup.mech.without(Mechanism::LateOmega);
        }
        let mut sim = Sim::new(setup, &[5, 6], b"late-pool");
        sim.run_dkg();
        sim.run_prep_deferring(1, &mut DealingHooks::default(), &[0]);
        silence_corrupt_release(&mut sim);
        sim.start_consensus(1, 1);
        sim.run(1_000_000);
        for &i in &sim.honest() {
            assert!(sim.validators[i].has_decided(1));
        }
        let v0 = &sim.validators[0];
        assert!(v0.pool_state(1).is_none());
        assert!(v0.trace.contains(&Trace::PoolRefused {
            height: 1,
            reason: PoolError::NoPool
        }));
        assert_eq!(sent_pre(v0, 1), 0);
        assert!(!released_anywhere(&sim, 1), "2f ω are not enough");
        // The pool arrives.
        sim.finish_prep_at(0, 1);
        sim.run(1_000_000);
        if late_omega {
            assert_eq!(sent_pre(&sim.validators[0], 1), 1);
            assert_released(&sim, 1);
            assert_no_honest_blamed(&sim);
        } else {
            assert!(matches!(
                sim.validators[0].pool_state(1),
                Some(PoolState::Unused(_))
            ));
            assert_eq!(
                sent_pre(&sim.validators[0], 1),
                0,
                "mutation: ω only at the decision"
            );
            assert!(
                !released_anywhere(&sim, 1),
                "mutation: the height is never released"
            );
        }
    }
}

// ------------------------------------------------------------------ P2

/// Audit P2-4. A decision certificate, or its votes, from another chain or another epoch does
/// not verify here even when the validators use the same signing keys.
#[test]
fn c1v2_certificates_are_bound_to_chain_epoch_and_roster() {
    let setup = toy(4, 1);
    let mut a = boot(setup, &[], &[1], b"domain");
    a.start_consensus(1, 1);
    a.run(1_000_000);
    let dc = a.validators[0].tm.decisions[&1].clone();
    assert!(dc.verify(&a.setup, &a.roster));
    for (chain_id, epoch) in [(1u64, 1u64), (2, 0)] {
        let mut other = setup;
        other.chain_id = chain_id;
        other.epoch = epoch;
        // Same seed, so the same signing keys and the same roster.
        let mut b = boot(other, &[3], &[1], b"domain");
        assert_eq!(b.roster.id, a.roster.id);
        assert_ne!(b.domain(), a.domain());
        assert!(
            !dc.verify(&b.setup, &b.roster),
            "a certificate of chain 1, epoch 0"
        );
        b.start_consensus(1, 1);
        b.deliver_direct(3, 0, &NetMsg::Decision(dc.clone()));
        for pc in &dc.precommits {
            b.deliver_direct(
                3,
                0,
                &NetMsg::Vote(VoteMsg {
                    vote: pc.clone(),
                    ext: None,
                }),
            );
        }
        let v = &b.validators[0];
        assert!(!v.has_decided(1));
        assert_eq!(sent_pre(v, 1), 0);
        assert!(matches!(v.pool_state(1), Some(PoolState::Unused(_))));
    }
    // Another validator set on the same chain and epoch: another domain as well.
    let c = boot(setup, &[], &[], b"other-keys");
    assert_ne!(c.domain(), a.domain());
    assert!(!dc.verify(&c.setup, &c.roster));
}

/// Audit P2-5, first half. A profile is accepted only for the `(n, f)` its noise budget and its
/// Hint-RLWE condition cover.
#[test]
fn c1v2_profile_must_cover_n_and_f() {
    assert!(Setup::try_new(C1Params::P_R4096, 100, 33).is_ok());
    assert!(Setup::try_new(C1Params::P_R4096_N2000, 2000, 666).is_ok());
    assert_eq!(
        Setup::try_new(C1Params::P_R4096, 2000, 666).err(),
        Some(SetupError::TooManyFaults { f: 666, max_f: 33 })
    );
    assert_eq!(
        Setup::try_new(C1Params::P_R4096, 10, 3).err(),
        Some(SetupError::TooFewHonestDealers { have: 4, need: 34 })
    );
    assert_eq!(
        Setup::try_new(C1Params::P_R4096, 99, 33).err(),
        Some(SetupError::Shape)
    );
    // A mask dealing so wide that the norm the V3S check would prove is above q / 40: outside
    // the range of the detection lemma (theorem.md Lemma D), so no norm is proved for it.
    let wide = C1Params {
        sigma_p_deal: 2f64.powi(47),
        ..C1Params::P_R4096
    };
    assert!(crate::v3s::proven_norm(384, 8192, wide.sigma_p_deal, 192) * 40.0 > wide.q as f64);
    assert_eq!(
        Setup::try_new(wide, 100, 33).err(),
        Some(SetupError::ModulusBelowDetectionRange)
    );
    let at_edge = C1Params {
        sigma_p_deal: 2f64.powi(45),
        ..C1Params::P_R4096
    };
    assert!(Setup::try_new(at_edge, 100, 33).is_ok());
    assert_eq!(
        Setup::try_new(C1Params::P_R4096_N2000, 2047, 682).err(),
        Some(SetupError::TooManyFaults { f: 682, max_f: 666 })
    );
    // The committee and the qualified minimum.
    let s = Setup::new(C1Params::P_R4096, 100, 33);
    assert_eq!((s.committee(7).len(), s.prep_min_qualified()), (67, 34));
    // The small committees (params.md §7.6). Each profile covers its own shape and the shapes
    // with as many faults at most and as many honest DKG dealers at least.
    assert!(Setup::try_new(C1Params::P_R4096_N4, 4, 1).is_ok());
    assert!(Setup::try_new(C1Params::P_R4096_N4, 6, 1).is_ok());
    assert!(Setup::try_new(C1Params::P_R4096_N7, 7, 2).is_ok());
    assert!(Setup::try_new(C1Params::P_R4096_N7, 5, 1).is_ok());
    // P-R4096's (C4) was evaluated for 34 honest DKG dealers; four validators have two.
    assert_eq!(
        Setup::try_new(C1Params::P_R4096, 4, 1).err(),
        Some(SetupError::TooFewHonestDealers { have: 2, need: 34 })
    );
    assert_eq!(
        Setup::try_new(C1Params::P_R4096, 7, 2).err(),
        Some(SetupError::TooFewHonestDealers { have: 3, need: 34 })
    );
    assert_eq!(
        Setup::try_new(C1Params::P_R4096_N7, 4, 1).err(),
        Some(SetupError::TooFewHonestDealers { have: 2, need: 3 })
    );
    assert_eq!(
        Setup::try_new(C1Params::P_R4096_N4, 7, 2).err(),
        Some(SetupError::TooManyFaults { f: 2, max_f: 1 })
    );
    assert_eq!(
        Setup::try_new(C1Params::P_R4096_N4, 3, 1).err(),
        Some(SetupError::Shape)
    );
    let s = Setup::new(C1Params::P_R4096_N4, 4, 1);
    assert_eq!((s.committee(7).len(), s.prep_min_qualified()), (3, 2));
    let s = Setup::new(C1Params::P_R4096_N7, 7, 2);
    assert_eq!((s.committee(7).len(), s.prep_min_qualified()), (5, 3));
}

/// A validator whose DKG ended in an error holds no long-term share. When a height it holds a
/// pool for is decided and certified, it refuses ζ and keeps the pool; it does not panic. (Before
/// the check, `make_rel` took the pool out of the map and then unwrapped the missing share.)
#[test]
fn c1v2_validator_without_dkg_output_refuses_rel() {
    let setup = toy(4, 1);
    // Validator 3 runs the honest code; the simulator lists it as faulty so that the DKG goes
    // on without it. Dealer 0's envelope for it is late, and so is its complaint.
    let mut sim = Sim::new(setup, &[3], b"no-dkg-output");
    sim.dealing_delays.envelopes.insert((0, 3));
    sim.dealing_delays.complaints.insert((3, 0));
    sim.run_dkg();
    sim.dealing_delays = Default::default();
    assert!(
        sim.validators[3].sk_share().is_none(),
        "validator 3 has no share"
    );
    sim.run_prep(1);
    assert!(matches!(
        sim.validators[3].pool_state(1),
        Some(PoolState::Unused(_))
    ));
    sim.start_consensus(1, 1);
    sim.run(1_000_000);
    assert_released(&sim, 1);
    let v = &sim.validators[3];
    assert!(v.has_decided(1));
    assert_eq!(sent_rel(v, 1), 0);
    assert!(v.trace.contains(&Trace::PoolRefused {
        height: 1,
        reason: PoolError::NoMasterKey
    }));
    assert!(
        matches!(v.pool_state(1), Some(PoolState::Locked { .. })),
        "the pool is kept"
    );
}

/// Dealing evidence is checked against the spec the verifier derives, never the one it carries:
/// a spec with another shape is refused before any of its numbers is used.
#[test]
fn c1v2_dealing_evidence_is_checked_against_the_local_spec() {
    let setup = toy(4, 1);
    let mut sim = Sim::new(setup, &[3], b"evidence-spec");
    let mut hooks = DealingHooks::default();
    hooks.round1 = Some(Box::new(|ctx, dealt, _| {
        let mut ct = (*dealt.envelopes[0].ct).clone();
        ct[100] ^= 1;
        dealt.envelopes[0].ct = Arc::new(ct);
        dealt.recommit(ctx.shamir, ctx.keys);
    }));
    let (_, _, res) = sim.run_dkg_with(&mut hooks, None);
    res.unwrap();
    let ev = sim.validators[0]
        .evidence
        .iter()
        .find(|e| matches!(e, Evidence::Dealing(..)))
        .cloned()
        .expect("validator 0 holds evidence against dealer 3");
    assert!(ev.verify(&sim.setup, &sim.shamir, &sim.roster));
    let Evidence::Dealing(spec, inner) = ev else {
        unreachable!()
    };
    // The same evidence under a spec whose degree would overflow `rows * (degree + 1)`, and
    // under one with a different width or dealer set.
    let mut huge = spec.clone();
    huge.blocks[0].degree = 1 << 63;
    huge.blocks[0].rows = 2;
    let mut wide = spec.clone();
    wide.blocks[0].sigma_deal *= 2.0;
    let mut fewer = spec.clone();
    fewer.dealers.pop();
    for bad in [huge, wide, fewer] {
        assert!(!Evidence::Dealing(bad, inner.clone()).verify(
            &sim.setup,
            &sim.shamir,
            &sim.roster
        ));
    }
}

/// A signer chooses the round number of its votes. For rounds above the validator's own, at
/// most one round per signer is stored, so f signers cannot grow the state; and the messages
/// that let a validator catch up (f + 1 signers in one higher round) are still kept.
#[test]
fn c1v2_future_round_state_is_bounded_per_signer() {
    use crate::consensus::Vote;
    let setup = toy(7, 2);
    let mut sim = boot(setup, &[5, 6], &[1], b"round-bound");
    sim.start_consensus(1, 1);
    let vote = |sim: &Sim, z: usize, round: u32| {
        let vote = Arc::new(sim.adv_sign(
            z,
            Vote {
                domain: sim.domain(),
                kind: VoteKind::Prevote,
                height: 1,
                round,
                block_id: None,
            },
        ));
        NetMsg::Vote(VoteMsg { vote, ext: None })
    };
    // Two corrupt signers vote in 3000 different rounds each, up to the top of the range.
    for k in 0..3000u32 {
        for z in [5usize, 6] {
            let round = if k % 2 == 0 { 10 + k } else { u32::MAX - k };
            let m = vote(&sim, z, round);
            sim.deliver_direct(z, 0, &m);
        }
    }
    let tm = &sim.validators[0].tm;
    assert!(
        tm.stored_rounds() <= tm.round() as usize + 1 + 2,
        "{} rounds stored",
        tm.stored_rounds()
    );
    // Each signer's highest round is the one kept; a later vote below it is dropped.
    assert!(tm.has_vote_from(VoteKind::Prevote, u32::MAX - 1, 5));
    assert!(!tm.has_vote_from(VoteKind::Prevote, u32::MAX - 2999, 5));
    assert!(!tm.has_vote_from(VoteKind::Prevote, 10, 5));
    let m = vote(&sim, 5, 40);
    sim.deliver_direct(5, 0, &m);
    assert!(!sim.validators[0].tm.has_vote_from(VoteKind::Prevote, 40, 5));
    // The run is not disturbed: the height is decided and released.
    sim.run(1_000_000);
    assert_released(&sim, 1);
}

/// Audit P2-5, second half, as corrected with the proof and then with the chain rules: ζ is
/// sent only under the assignments the chain numbered `0 .. 2^log2_releases`, whatever a
/// validator has released before. (A count per validator, the first form of this rule, lets the
/// network spread the validators' counts over different heights: every height at which one
/// honest validator releases gives the adversary a hint. A bound on the pool index, the second
/// form, says nothing once a height can be given a second pool.)
#[test]
fn c1v2_release_budget_is_enforced() {
    let params = C1Params {
        log2_releases: 1,
        ..C1Params::TOY_D256
    };
    let setup = Setup::new(params, 4, 1);
    assert_eq!(setup.release_budget(), 2);
    let mut sim = boot(setup, &[], &[1, 2, 3], b"budget");
    sim.start_consensus(1, 3);
    sim.run(1_000_000);
    assert_released(&sim, 1);
    assert_released(&sim, 2);
    for v in &sim.validators {
        assert_eq!(v.releases(), 2);
        let chain = v.chain.as_ref().unwrap();
        assert_eq!(chain.used(), 2);
        // The budget is spent. Height 3 is decided and waits for the next master key: the chain
        // assigns it no pool although pool 3 is ready, no validator sends ω or ζ for it, the
        // pool stays unused, and the chain opens no session.
        assert!(v.has_decided(3));
        assert_eq!(chain.attempts(3).count(), 0);
        assert_eq!(chain.demand().collect::<Vec<_>>(), vec![(3, 1)]);
        assert_eq!(chain.ready().collect::<Vec<_>>(), vec![3]);
        assert_eq!(chain.open_sessions().count(), 0);
        assert_eq!(sent_pre(v, 3) + sent_rel(v, 3), 0);
        assert!(matches!(v.pool_state(3), Some(PoolState::Unused(_))));
        assert!(key_of(v, 3).is_none());
    }
}

/// Audit P2-6. `encrypt` draws its own seed: two encryptions of one message to one identity
/// share nothing. The seeded variant repeats, which is why it is not the default.
#[test]
fn c1v2_encrypt_draws_a_fresh_seed() {
    let ring = RingCtx::new(C1Params::TOY_D256);
    let setup = toy(4, 1);
    let (mpk, _s_prime, s) = central_keygen(&ring, b"fresh-seed");
    let id = b"some identity";
    let c1 = ibe::encrypt(&ring, &mpk, id, b"same message", b"");
    let c2 = ibe::encrypt(&ring, &mpk, id, b"same message", b"");
    assert_ne!(c1.kem_bytes, c2.kem_bytes);
    assert_ne!(c1.body, c2.body);
    let mut rng = ShakeRng::from_parts(&[b"fresh-seed-key"]);
    let key = ibe::extract_with_trapdoor(&ring, &mpk, &s, id, &mut rng);
    for c in [&c1, &c2] {
        assert_eq!(
            ibe::decrypt(&ring, &mpk, &setup.key_bounds(), id, &key, c, b"").unwrap(),
            b"same message"
        );
    }
    let d1 = ibe::encrypt_with_seed(&ring, &mpk, id, b"message one", b"", [4; 32]);
    let d2 = ibe::encrypt_with_seed(&ring, &mpk, id, b"message two", b"", [4; 32]);
    assert_eq!(
        d1.kem_bytes, d2.kem_bytes,
        "a repeated seed repeats the key"
    );
}

/// Audit P2-3. A second Prep session for a pool index never replaces the pool.
#[test]
fn c1v2_prep_never_replaces_a_pool() {
    let mut sim = boot(toy(4, 1), &[], &[1, 2], b"prep-twice");
    let p0_before = match sim.validators[0].pool_state(2) {
        Some(PoolState::Unused(share)) => share.p0.clone(),
        _ => panic!("pool 2 is unused"),
    };
    sim.start_consensus(1, 1);
    sim.run(1_000_000);
    let id = assert_released(&sim, 1);
    sim.run_prep(1);
    sim.run_prep(2);
    for v in &mut sim.validators {
        assert!(
            matches!(v.pool_state(1), Some(PoolState::Consumed { .. })),
            "a consumed pool stays consumed"
        );
        assert!(v.trace.contains(&Trace::PrepUnusable {
            pool: 1,
            reason: PrepError::AlreadyDealt
        }));
        assert!(v.trace.contains(&Trace::PrepUnusable {
            pool: 2,
            reason: PrepError::AlreadyDealt
        }));
        assert_eq!(
            v.make_pre(1, 1, &id, [0; 32]).err(),
            Some(PoolError::Consumed)
        );
    }
    match sim.validators[0].pool_state(2) {
        Some(PoolState::Unused(share)) => assert_eq!(share.p0, p0_before),
        _ => panic!("pool 2 is still unused"),
    }
}

/// Solve the 3x3 system `a x = b` over the field.
fn solve3(m: crate::field::ModCtx, mut a: [[u64; 3]; 3], mut b: [u64; 3]) -> [u64; 3] {
    for col in 0..3 {
        let piv = (col..3).find(|&r| a[r][col] != 0).expect("invertible");
        a.swap(col, piv);
        b.swap(col, piv);
        let inv = m.inv(a[col][col]).unwrap();
        for c in 0..3 {
            a[col][c] = m.mul(a[col][c], inv);
        }
        b[col] = m.mul(b[col], inv);
        for r in 0..3 {
            if r != col && a[r][col] != 0 {
                let fac = a[r][col];
                for c in 0..3 {
                    a[r][c] = m.sub(a[r][c], m.mul(fac, a[col][c]));
                }
                b[r] = m.sub(b[r], m.mul(fac, b[col]));
            }
        }
    }
    b
}

/// The seed a certifier would use for these rows: [`crate::release::combination_seed`] over a
/// digest of each row (the certifier hashes the signed digests, which cover the rows).
fn bound_seed(rows: &[Vec<u64>]) -> pqtr_core::Hash {
    let digests: Vec<pqtr_core::Hash> = rows
        .iter()
        .map(|r| crate::msg::Hasher::new(b"test-row").u64s(r).finish())
        .collect();
    crate::release::combination_seed(&digests, &[0; 32])
}

/// Spec §9 step 2 ("verify on all columns"), checked on random combinations. One wrong value
/// in one column of one row (first, last and middle columns; one to f rows) is found, and the
/// rows the combinations accept pass the exact column-by-column check.
#[test]
fn c1v2_decoder_catches_a_single_bad_column() {
    let q = C1Params::P_R4096.q;
    let (n, f, cols) = (10usize, 3usize, 64usize);
    let sh = ShamirCtx::new(q, n);
    let m = sh.m;
    let mut rng = ShakeRng::from_parts(&[b"one-column"]);
    let secret: Vec<u64> = (0..cols).map(|_| rng.next_mod_q(q, 61)).collect();
    let shares = sh.share(&secret, f, &mut rng);
    let parties: Vec<usize> = (0..n).collect();
    let cases: [&[(usize, usize)]; 5] = [
        &[(0, 0)],
        &[(0, cols - 1)],
        &[(4, cols / 2)],
        &[(9, 17)],
        &[(1, 5), (6, 40), (8, cols - 1)],
    ];
    for bad in cases {
        let mut rows = shares.clone();
        for &(r, c) in bad {
            rows[r][c] = m.add(rows[r][c], 1);
        }
        let refs: Vec<&[u64]> = rows.iter().map(|r| r.as_slice()).collect();
        let out = sh
            .decode_interleaved(f, 2 * f + 1, &parties, &refs, &bound_seed(&rows))
            .unwrap();
        let mut want_off: Vec<usize> = bad.iter().map(|&(r, _)| r).collect();
        want_off.sort();
        assert_eq!(out.off, want_off, "bad cells {bad:?}");
        assert_eq!(out.value_at_zero, secret);
        let xs: Vec<u64> = out.agree.iter().map(|&r| sh.alphas[r]).collect();
        let basis: Vec<&[u64]> = out.agree[..f + 1].iter().map(|&r| refs[r]).collect();
        let others: Vec<(u64, &[u64])> = out.agree[f + 1..]
            .iter()
            .map(|&r| (sh.alphas[r], refs[r]))
            .collect();
        assert_eq!(
            sh.rows_on_basis_polynomial(&xs[..f + 1], &basis, &others),
            Some(true)
        );
    }
}

/// Audit P2-2. An error built in the kernel of the first two combinations is found by the
/// third. An error in the kernel of all three passes when the seed is known before the rows,
/// and is found when the seed is the hash of the rows, as the certifier derives it.
#[test]
fn c1v2_decoder_combinations_need_a_bound_seed() {
    let q = C1Params::P_R4096.q;
    let (n, f, cols) = (10usize, 3usize, 8usize);
    let sh = ShamirCtx::new(q, n);
    let m = sh.m;
    let mut rng = ShakeRng::from_parts(&[b"all-columns"]);
    let secret: Vec<u64> = (0..cols).map(|_| rng.next_mod_q(q, 61)).collect();
    let shares = sh.share(&secret, f, &mut rng);
    let parties: Vec<usize> = (0..n).collect();
    let known = [9u8; 32];
    let coeffs = sh.combination_coeffs(&known, cols);
    let a = |j: usize, c: usize| coeffs[j * cols + c];
    let decode = |rows: &[Vec<u64>], seed: &pqtr_core::Hash| {
        let refs: Vec<&[u64]> = rows.iter().map(|r| r.as_slice()).collect();
        sh.decode_interleaved(f, 2 * f + 1, &parties, &refs, seed)
            .unwrap()
    };
    let with_error = |err: &[u64]| {
        let mut rows = shares.clone();
        for (c, &e) in err.iter().enumerate() {
            rows[0][c] = m.add(rows[0][c], e);
        }
        rows
    };
    // Kernel of combinations 0 and 1 on columns 0..3, by Cramer's rule.
    let det = m.sub(m.mul(a(0, 0), a(1, 1)), m.mul(a(0, 1), a(1, 0)));
    let inv = m.batch_inv(&[det]).unwrap()[0];
    let (r0, r1) = (m.neg(a(0, 2)), m.neg(a(1, 2)));
    let e0 = m.mul(m.sub(m.mul(r0, a(1, 1)), m.mul(a(0, 1), r1)), inv);
    let e1 = m.mul(m.sub(m.mul(a(0, 0), r1), m.mul(r0, a(1, 0))), inv);
    let two = [e0, e1, 1u64];
    for j in 0..2 {
        let dot = (0..3).fold(0u64, |acc, c| m.add(acc, m.mul(a(j, c), two[c])));
        assert_eq!(dot, 0, "the error is invisible to combination {j}");
    }
    let out = decode(&with_error(&two), &known);
    assert_eq!(out.off, vec![0], "the third combination finds the row");
    assert_eq!(out.value_at_zero, secret);
    // Kernel of all three combinations on columns 0..4.
    let lhs = [
        [a(0, 0), a(0, 1), a(0, 2)],
        [a(1, 0), a(1, 1), a(1, 2)],
        [a(2, 0), a(2, 1), a(2, 2)],
    ];
    let rhs = [m.neg(a(0, 3)), m.neg(a(1, 3)), m.neg(a(2, 3))];
    let e = solve3(m, lhs, rhs);
    let three = [e[0], e[1], e[2], 1u64];
    let rows = with_error(&three);
    let fooled = decode(&rows, &known);
    assert!(
        fooled.off.is_empty() && fooled.value_at_zero != secret,
        "a known seed is unsafe"
    );
    let out = decode(&rows, &bound_seed(&rows));
    assert_eq!(out.off, vec![0]);
    assert_eq!(out.value_at_zero, secret);
}

/// The combination seed depends on every digest, their order and their number.
#[test]
fn c1v2_combination_seed_binds_every_digest() {
    use crate::release::combination_seed;
    let d: Vec<pqtr_core::Hash> = (0..4u8).map(|i| [i; 32]).collect();
    let salt = [9u8; 32];
    let base = combination_seed(&d, &salt);
    for i in 0..d.len() {
        let mut e = d.clone();
        e[i][7] ^= 1;
        assert_ne!(combination_seed(&e, &salt), base, "digest {i}");
    }
    assert_ne!(combination_seed(&[d[1], d[0], d[2], d[3]], &salt), base);
    assert_ne!(combination_seed(&d[..3], &salt), base);
    // And on the decoder's salt, which no signer knows: each validator has its own.
    assert_ne!(combination_seed(&d, &[8u8; 32]), base);
    let sim = Sim::new(toy(4, 1), &[], b"decode-salt");
    let salts: std::collections::BTreeSet<_> =
        sim.validators.iter().map(|v| *v.decode_salt()).collect();
    assert_eq!(salts.len(), 4);
    assert!(!salts.contains(&[0u8; 32]));
}

/// `COMBINATIONS` meets `m * q^-COMBINATIONS <= 2^-128` for every profile, with up to 2^16 rows.
#[test]
fn c1v2_combination_count_meets_2_128() {
    for p in [
        C1Params::P_R4096,
        C1Params::P_R4096_SPEC_Q40,
        C1Params::P_R4096_N2000,
    ] {
        let bits = crate::shamir::COMBINATIONS as f64 * (p.q as f64).log2() - 16.0;
        assert!(bits >= 128.0, "q = {}: {bits:.1} bits", p.q);
    }
}

/// Audit P2-9 (port of `audit_v2_rounding_bias_is_the_mean`). With the worst-case sign pattern
/// on z3 the corrected noise has zero mean, and the uncorrected noise has mean minus the
/// correction.
#[test]
fn c1v2_rounding_bias_is_the_mean() {
    let params = C1Params::P_R4096_N2000;
    let setup = Setup::new(params, 2000, 666);
    let ring = RingCtx::new(params);
    let (mpk, _sp, s) = central_keygen(&ring, b"audit-bias");
    let id = b"audit-bias-id";
    let h_id = ring.expand_h_id(id);
    let mut rng = ShakeRng::from_parts(&[b"audit-bias-masks"]);
    // The largest slack a dealing that passes V3S can have; KeyValid refuses a z3 above it.
    let gamma = params.gamma_key;
    let mut mask = |sigma: f64| -> Poly {
        let honest = GaussianSampler::new(sigma).sample_poly(ring.m, ring.d, &mut rng);
        let amp = (setup.f as f64 * gamma * sigma) as i64;
        let aligned = Poly(
            (0..ring.d)
                .map(|i| {
                    ring.m
                        .from_centered(if i < KEM_MSG_BITS { amp } else { -amp })
                })
                .collect(),
        );
        ring.add(&honest, &aligned)
    };
    let p0 = mask(params.sigma_p_deal);
    let p1 = mask(params.sigma_p_deal);
    let p3 = mask(params.sigma_p_prime_deal);
    let w = ring.add(
        &p0,
        &ring.add(&ring.mul(&mpk.a, &p1), &ring.mul(&h_id, &p3)),
    );
    let (c0, _) = ring.decomp(&ring.sub(&mpk.t, &w));
    let z1 = ring.add(&p1, &ring.mul(&ring.ntt(&s), &c0));
    let key = IdentityKey::complete(&ring, &mpk, &h_id, z1, c0, p3);
    ibe::key_valid(&ring, &mpk, &setup.key_bounds(), id, &key).unwrap();
    let bias = ibe::rounding_bias(&ring, &key);
    let q = params.q as i64;
    let half = q / 2;
    let encs = 96usize;
    let (mut sum_corr, mut sum_unc, mut sum_sq) = (0f64, 0f64, 0f64);
    let (mut max_unc, mut max_corr) = (0f64, 0f64);
    let mut seedrng = ShakeRng::from_parts(&[b"audit-bias-enc"]);
    for _ in 0..encs {
        let seed = seedrng.next_bytes32();
        let ct = ibe::encrypt_with_seed(&ring, &mpk, id, b"", b"", seed);
        let raw = ibe::kem_decaps_raw(&ring, &key, &ct.kem_bytes).unwrap();
        for (i, &c) in raw.iter().enumerate() {
            let bit = ((seed[i >> 3] >> (i & 7)) & 1) as i64;
            let mut e = c - bit * half;
            if e > half {
                e -= q
            } else if e < -half {
                e += q
            }
            let e_unc = e - ring.m.to_centered(bias[i]); // without the correction
            sum_corr += e as f64;
            sum_unc += e_unc as f64;
            sum_sq += (e as f64) * (e as f64);
            max_unc = max_unc.max((e_unc as f64).abs());
            max_corr = max_corr.max((e as f64).abs());
        }
    }
    let cnt = (encs * KEM_MSG_BITS) as f64;
    let rms = (sum_sq / cnt).sqrt();
    let mean_bias: f64 = bias
        .iter()
        .map(|&b| ring.m.to_centered(b) as f64)
        .sum::<f64>()
        / KEM_MSG_BITS as f64;
    eprintln!(
        "rms 2^{:.2}; mean bias 2^{:.2}; max |e| corrected 2^{:.2}, uncorrected 2^{:.2}; q/4 2^{:.2}",
        rms.log2(),
        mean_bias.abs().log2(),
        max_corr.log2(),
        max_unc.log2(),
        ((q / 4) as f64).log2()
    );
    let unit = rms / cnt.sqrt();
    assert!(
        (sum_corr / cnt / unit).abs() < 5.0,
        "corrected noise has zero mean"
    );
    assert!(
        ((sum_unc / cnt + mean_bias) / unit).abs() < 5.0,
        "uncorrected mean is minus the bias"
    );
    assert!(max_corr < max_unc);
}
