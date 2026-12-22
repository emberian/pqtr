use super::support::*;
use crate::consensus::{Block, DecisionCert, Vote, VoteKind};
use crate::gauss::ShakeRng;
use crate::ibe::{self, C1Error};
use crate::msg::Signed;
use crate::params::{C1Params, Mechanism, Setup};
use crate::release::{self, OffPolynomial, PoolError, PoolState, PostedKey, PreMsg, RelMsg, WCert};
use crate::ring::Poly;
use crate::sim::Sim;
use crate::validator::{Evidence, NetMsg};
use pqtr_core::sig::SIG_LEN;
use std::sync::Arc;

fn pool_is_unused(sim: &Sim, i: usize, pool: u64) -> bool {
    matches!(
        sim.validators[i].pool_state(pool),
        Some(PoolState::Unused(_))
    )
}

fn pool_is_locked(sim: &Sim, i: usize, pool: u64) -> bool {
    matches!(
        sim.validators[i].pool_state(pool),
        Some(PoolState::Locked { .. })
    )
}

/// A decision certificate for `block` carrying real signatures of the corrupt validators and
/// invalid signatures under honest names.
fn undersigned_dc(sim: &Sim, block: Arc<Block>, round: u32) -> Arc<DecisionCert> {
    let vote = Vote {
        domain: sim.domain(),
        kind: VoteKind::Precommit,
        height: block.height,
        round,
        block_id: Some(block.id()),
    };
    let mut precommits = Vec::new();
    for i in 0..sim.setup.n {
        precommits.push(Arc::new(if sim.corrupt.contains(&i) {
            sim.adv_sign(i, vote.clone())
        } else {
            Signed::from_parts(vote.clone(), i, vec![0x5a; SIG_LEN])
        }));
    }
    Arc::new(DecisionCert {
        height: block.height,
        round,
        block,
        precommits,
    })
}

/// A "certificate" for the steered syndrome: every ω equals `w'` (a constant polynomial),
/// signed for real by the corrupt validators and with invalid signatures under honest names.
fn steered_wcert(sim: &Sim, height: u64, id: &[u8]) -> Arc<WCert> {
    let w = steered_w(sim);
    let body = PreMsg {
        height,
        pool: height,
        id: id.to_vec(),
        dc_digest: [0; 32],
        pool_rec: sim.validators[0]
            .pool_record(height)
            .unwrap()
            .digest(&sim.setup),
        omega: w,
    };
    let pres = (0..sim.setup.n)
        .map(|i| {
            Arc::new(if sim.corrupt.contains(&i) {
                sim.adv_sign(i, body.clone())
            } else {
                Signed::from_parts(body.clone(), i, vec![0x5a; SIG_LEN])
            })
        })
        .collect();
    Arc::new(WCert {
        height,
        id: id.to_vec(),
        pres,
    })
}

/// tests.md R-2.
#[test]
fn c1v2_release_rejects_unauthenticated_or_forged_decision() {
    let setup = toy(7, 2);
    let corrupt = [5usize, 6];
    let x = 0usize; // the honest validator under attack

    // (1) A certificate with fewer than a quorum of valid signatures.
    let mut sim = boot(setup, &corrupt, &[1, 2], b"r2");
    sim.start_consensus(1, 2);
    let forged_block = Arc::new(Block::new(1, b"adversary's block".to_vec()));
    let dc = undersigned_dc(&sim, forged_block.clone(), 0);
    assert!(!dc.verify(&sim.setup, &sim.roster));
    sim.deliver_direct(5, x, &NetMsg::Decision(dc));
    assert!(!sim.validators[x].has_decided(1));
    assert_eq!(sent_pre(&sim.validators[x], 1), 0);
    assert!(pool_is_unused(&sim, x, 1));

    // (2) Valid signatures, but on another (height, round, block).
    sim.deliver_where(|m| is_consensus(&m.msg) && vote_of(&m.msg).is_none_or(|v| v.1 == 1));
    for i in 0..setup.n {
        assert!(sim.validators[i].has_decided(1));
    }
    let real = sim.validators[x].tm.decisions[&1].clone();
    assert!(real.verify(&sim.setup, &sim.roster));
    let replays = [
        // the height-1 precommits presented as a height-2 decision
        DecisionCert {
            height: 2,
            round: 0,
            block: Arc::new(Block::new(2, b"h2".to_vec())),
            precommits: real.precommits.clone(),
        },
        // ... as another round of height 1 (to a validator still at height 1 this would matter)
        DecisionCert {
            height: 1,
            round: 3,
            block: real.block.clone(),
            precommits: real.precommits.clone(),
        },
        // ... for another block
        DecisionCert {
            height: 1,
            round: real.round,
            block: forged_block.clone(),
            precommits: real.precommits.clone(),
        },
    ];
    for dc in replays {
        assert!(!dc.verify(&sim.setup, &sim.roster));
        sim.deliver_direct(5, x, &NetMsg::Decision(Arc::new(dc)));
    }
    assert!(!sim.validators[x].has_decided(2));
    assert_eq!(sent_pre(&sim.validators[x], 2), 0);
    assert!(pool_is_unused(&sim, x, 2));

    // (3) W-certificates that do not certify: x has decided height 1 and sent its ω, and no
    // PreMsg has been delivered to it yet.
    assert_eq!(sent_pre(&sim.validators[x], 1), 1);
    assert!(pool_is_locked(&sim, x, 1));
    let id = sim.validators[x].heights[&1].id.clone();
    // (3a) the steered syndrome with invalid honest signatures
    let wc = steered_wcert(&sim, 1, &id);
    assert!(
        wc.verify(&sim.setup, &sim.shamir, &sim.roster, &[0; 32])
            .is_none()
    );
    sim.deliver_direct(5, x, &NetMsg::WCert(wc));
    // (3b) real honest ω next to corrupt ω on another polynomial: not one polynomial
    let w_other = steered_w(&sim);
    let mut pres: Vec<Arc<Signed<PreMsg>>> = (0..5)
        .map(|i| {
            sim.validators[i].heights[&1]
                .first()
                .my_pre
                .clone()
                .unwrap()
        })
        .collect();
    for &c in &corrupt {
        pres.push(Arc::new(sim.adv_sign(
            c,
            PreMsg {
                omega: w_other.clone(),
                ..pres[0].body.clone()
            },
        )));
    }
    let mixed = Arc::new(WCert {
        height: 1,
        id: id.clone(),
        pres: pres.clone(),
    });
    assert!(
        mixed
            .verify(&sim.setup, &sim.shamir, &sim.roster, &[0; 32])
            .is_none()
    );
    sim.deliver_direct(5, x, &NetMsg::WCert(mixed));
    // (3c) too few: 2f valid messages
    let few = Arc::new(WCert {
        height: 1,
        id: id.clone(),
        pres: pres[..4].to_vec(),
    });
    assert!(
        few.verify(&sim.setup, &sim.shamir, &sim.roster, &[0; 32])
            .is_none()
    );
    sim.deliver_direct(5, x, &NetMsg::WCert(few));
    assert!(sim.validators[x].heights[&1].first().w.is_none());
    assert_eq!(sent_rel(&sim.validators[x], 1), 0);
    assert!(pool_is_locked(&sim, x, 1), "the pool is not consumed");
    // The real certificate (2f + 1 honest ω) is accepted.
    let good = Arc::new(WCert {
        height: 1,
        id: id.clone(),
        pres: pres[..5].to_vec(),
    });
    assert_eq!(
        good.verify(&sim.setup, &sim.shamir, &sim.roster, &[0; 32]),
        Some(honest_w(&sim, 1))
    );
    sim.deliver_direct(1, x, &NetMsg::WCert(good.clone()));
    assert_eq!(
        sim.validators[x].heights[&1].first().w,
        Some(honest_w(&sim, 1))
    );
    // x echoes the value. A certificate alone draws no ζ: n - f validators must echo it.
    assert!(sim.validators[x].heights[&1].first().my_echo.is_some());
    assert_eq!(sent_rel(&sim.validators[x], 1), 0);
    for i in (0..5).filter(|&i| i != x) {
        sim.deliver_direct(1, i, &NetMsg::WCert(good.clone()));
    }
    sim.deliver_where(|m| m.to == x && is_echo(&m.msg) && m.from < 3);
    assert_eq!(sent_rel(&sim.validators[x], 1), 0, "n - f - 1 echoes");
    sim.deliver_where(|m| m.to == x && is_echo(&m.msg) && m.from < 5);
    assert_eq!(sent_rel(&sim.validators[x], 1), 1);

    // Mutation: without certificate verification (v1) both attacks succeed.
    let mut broken = setup;
    broken.mech = broken.mech.without(Mechanism::VerifyDecisionCert);
    let mut sim = boot(broken, &corrupt, &[1], b"r2");
    sim.start_consensus(1, 1);
    let dc = undersigned_dc(&sim, forged_block.clone(), 0);
    sim.deliver_direct(5, x, &NetMsg::Decision(dc));
    assert!(
        sim.validators[x].has_decided(1),
        "mutation: forged decision accepted"
    );
    assert_eq!(
        sent_pre(&sim.validators[x], 1),
        1,
        "mutation: ω emitted for an undecided block"
    );

    let mut broken = setup;
    broken.mech = broken.mech.without(Mechanism::VerifyWCert);
    let mut sim = boot(broken, &corrupt, &[1], b"r2");
    decide_holding_release(&mut sim, 1, 1);
    let id = sim.validators[x].heights[&1].id.clone();
    let wc = steered_wcert(&sim, 1, &id);
    for i in 0..5 {
        sim.deliver_direct(5, i, &NetMsg::WCert(wc.clone()));
    }
    sim.deliver_where(|m| m.to == x && is_echo(&m.msg));
    assert_eq!(
        sim.validators[x].heights[&1].first().w,
        Some(steered_w(&sim)),
        "mutation: steered w accepted"
    );
    assert_eq!(
        sent_rel(&sim.validators[x], 1),
        1,
        "mutation: released on the steered w"
    );
    let mpk = sim.validators[x].mpk.clone().unwrap();
    let (c0, _) = sim.ring.decomp(&sim.ring.sub(&mpk.t, &steered_w(&sim)));
    assert_eq!(c0, sim.ring.constant(1), "the adversary chose c0");
}

/// tests.md R-3.
#[test]
fn c1v2_no_fork2_path_and_one_identity_per_pool() {
    // No second-identity mode exists in the sources (a tripwire, not a proof).
    let sources = [
        include_str!("../validator.rs"),
        include_str!("../release.rs"),
        include_str!("../dealing.rs"),
        include_str!("../ibe.rs"),
        include_str!("../params.rs"),
        include_str!("../v3s.rs"),
    ];
    for src in sources {
        let lower = src.to_lowercase();
        for banned in ["fork2", "monomial", "forkresilient", "perturbationmode"] {
            assert!(!lower.contains(banned), "found `{banned}`");
        }
    }

    let setup = toy(7, 2);
    let mut sim = boot(setup, &[5, 6], &[1], b"r3");
    decide_holding_release(&mut sim, 1, 1);
    let x = 0usize;
    let id = sim.validators[x].heights[&1].id.clone();
    let first = sim.validators[x].heights[&1]
        .first()
        .my_pre
        .clone()
        .unwrap();
    // The pool is bound to id_h: another identity at the same height is refused, a
    // retransmission for the same identity gives the same ω.
    let other = release::identity(&sim.setup, 1, &[9u8; 32]);
    assert_eq!(
        sim.validators[x].make_pre(1, 1, &other, [0; 32]).err(),
        Some(PoolError::LockedToOther)
    );
    let again = sim.validators[x].make_pre(1, 1, &id, [0; 32]).unwrap();
    assert_eq!(again.body.omega, first.body.omega);
    // A conflicting decision certificate needs a quorum of signatures. With f corrupt keys the
    // adversary has f valid ones.
    let conflicting = Arc::new(Block::new(1, b"fork".to_vec()));
    let dc = undersigned_dc(&sim, conflicting.clone(), 1);
    assert!(!dc.verify(&sim.setup, &sim.roster));
    sim.deliver_direct(5, x, &NetMsg::Decision(dc));
    assert_eq!(sim.validators[x].heights[&1].id, id);
    assert_eq!(sent_pre(&sim.validators[x], 1), 1);
    // After release the pool is consumed and refuses everything.
    sim.run(100_000);
    assert_released(&sim, 1);
    assert_eq!(
        sim.validators[x].make_pre(1, 1, &id, [0; 32]).err(),
        Some(PoolError::Consumed)
    );
    assert_eq!(
        sim.validators[x].make_pre(1, 1, &other, [0; 32]).err(),
        Some(PoolError::Consumed)
    );
    assert_eq!(sent_rel(&sim.validators[x], 1), 1);

    // Outside the model: a quorum of equivocating signers produces a second valid certificate
    // for the same height. An honest validator still emits ω for one identity only.
    let n = setup.n;
    let equivocators: Vec<usize> = (2..n).collect(); // 5 of 7: a quorum
    let mut sim = boot(setup, &equivocators, &[1], b"r3-fork");
    decide_holding_release(&mut sim, 1, 1);
    let id = sim.validators[x].heights[&1].id.clone();
    let vote = Vote {
        domain: sim.domain(),
        kind: VoteKind::Precommit,
        height: 1,
        round: 0,
        block_id: Some(conflicting.id()),
    };
    let fork_dc = Arc::new(DecisionCert {
        height: 1,
        round: 0,
        block: conflicting.clone(),
        precommits: equivocators
            .iter()
            .map(|&i| Arc::new(sim.adv_sign(i, vote.clone())))
            .collect(),
    });
    assert!(
        fork_dc.verify(&sim.setup, &sim.roster),
        "a real fork certificate"
    );
    sim.deliver_direct(2, x, &NetMsg::Decision(fork_dc));
    assert_eq!(sim.validators[x].heights[&1].id, id);
    assert_eq!(
        sent_pre(&sim.validators[x], 1),
        1,
        "one ω per pool even under a fork"
    );
    let fork_id = release::identity(&sim.setup, 1, &conflicting.outcome());
    assert_eq!(
        sim.validators[x].make_pre(1, 1, &fork_id, [0; 32]).err(),
        Some(PoolError::LockedToOther)
    );

    // Mutation: a pool that can be re-locked hands out ω for two identities, which is the
    // precondition of the fork attack on v1.
    let mut broken = setup;
    broken.mech = broken.mech.without(Mechanism::OneIdentityPerPool);
    let mut sim = boot(broken, &[5, 6], &[1], b"r3");
    decide_holding_release(&mut sim, 1, 1);
    let second = sim.validators[x]
        .make_pre(1, 1, &other, [0; 32])
        .expect("mutation: pool re-locked");
    assert_ne!(
        second.body.omega,
        sim.validators[x].heights[&1]
            .first()
            .my_pre
            .as_ref()
            .unwrap()
            .body
            .omega
    );
}

/// The coalition's ω on a polynomial through `f` honest points and the steered value at 0.
fn forged_pres(sim: &Sim, height: u64) -> Vec<Arc<Signed<PreMsg>>> {
    let f = sim.setup.f;
    let honest = sim.honest();
    let w_forged = steered_w(sim);
    let mut xs = vec![0u64];
    let mut rows: Vec<&[u64]> = vec![w_forged.0.as_slice()];
    let honest_pres: Vec<Arc<Signed<PreMsg>>> = honest[..f]
        .iter()
        .map(|&h| {
            sim.validators[h].heights[&height]
                .first()
                .my_pre
                .clone()
                .unwrap()
        })
        .collect();
    for (k, &h) in honest[..f].iter().enumerate() {
        xs.push(sim.shamir.alphas[h]);
        rows.push(honest_pres[k].body.omega.0.as_slice());
    }
    sim.corrupt
        .iter()
        .map(|&c| {
            let omega = Poly(lagrange_eval(sim.ring.m, &xs, &rows, sim.shamir.alphas[c]));
            Arc::new(sim.adv_sign(
                c,
                PreMsg {
                    omega,
                    ..honest_pres[0].body.clone()
                },
            ))
        })
        .collect()
}

fn w_certificate_case(n: usize, f: usize, mutate: bool) {
    let mut setup = toy(n, f);
    if mutate {
        setup.mech = setup.mech.without(Mechanism::AgreementQuorum);
    }
    let corrupt: Vec<usize> = (n - f..n).collect();
    let mut sim = boot(setup, &corrupt, &[1], b"r4");
    decide_holding_release(&mut sim, 1, 1);
    // The coalition discards its puppets' honest ω and sends the forged ones.
    sim.drop_where(|m| is_pre(&m.msg) && m.from >= n - f);
    let forged = forged_pres(&sim, 1);
    for m in &forged {
        sim.inject_broadcast(m.signer, NetMsg::Pre(m.clone()));
    }
    // The target is honest and is not one of the f honest points the forgery passes through.
    let target = f;
    // Deliver to the target: the f honest ω on both polynomials and the f forged ones. With its
    // own ω it now holds f + 1 honest and f corrupt points.
    sim.deliver_where(|m| m.to == target && is_pre(&m.msg) && (m.from < f || m.from >= n - f));
    assert_eq!(
        sim.validators[target].heights[&1].first().pres.len(),
        2 * f + 1
    );
    if mutate {
        assert_eq!(
            sim.validators[target].heights[&1].first().w,
            Some(steered_w(&sim)),
            "mutation: with 2f agreeing points accepted, the forged w is certified"
        );
        let hr = &sim.validators[target].heights[&1];
        let forged_digest = release::w_digest(1, 1, &hr.id, &steered_w(&sim));
        assert_eq!(
            hr.first().my_echo.as_ref().map(|e| e.body.w_digest),
            Some(forged_digest),
            "mutation: and echoed"
        );
        return;
    }
    assert!(
        sim.validators[target].heights[&1].first().w.is_none(),
        "not yet decodable, and no wrong w"
    );
    assert_eq!(sent_rel(&sim.validators[target], 1), 0);
    // Everything else arrives: 2f + 1 honest ω and f forged ones.
    sim.run(10_000_000);
    let w = honest_w(&sim, 1);
    for &i in &sim.honest() {
        let v = &sim.validators[i];
        assert_eq!(v.heights[&1].first().w.as_ref(), Some(&w), "validator {i}");
        let mut accused: Vec<usize> = v
            .evidence
            .iter()
            .filter(|e| matches!(e, Evidence::Omega(_)))
            .map(|e| e.culprit())
            .collect();
        accused.sort_unstable();
        assert_eq!(
            accused, corrupt,
            "validator {i}: every forged ω is attributed"
        );
    }
    assert_no_honest_blamed(&sim);
    assert_released(&sim, 1);
}

/// tests.md R-4.
#[test]
fn c1v2_w_certificate_agreement_rule() {
    w_certificate_case(10, 3, false);
    w_certificate_case(100, 33, false);
    w_certificate_case(10, 3, true);
}

/// Corrupt validators replace their ζ by shifted ones. In the compact format any shift keeps
/// the key equation (the first block is recomputed), which is the "kernel-preserving" case
/// v1 could not correct beyond 16 of 100.
fn shift_rel(sim: &Sim, m: &Signed<RelMsg>, rng: &mut ShakeRng) -> Arc<Signed<RelMsg>> {
    let q = sim.setup.params.q;
    let qb = sim.setup.params.q_bits;
    let shift = |p: &Poly, rng: &mut ShakeRng| {
        Poly(
            p.0.iter()
                .map(|&c| sim.ring.m.add(c, rng.next_mod_q(q, qb)))
                .collect(),
        )
    };
    let body = RelMsg {
        z1: shift(&m.body.z1, rng),
        z3: shift(&m.body.z3, rng),
        ..m.body.clone()
    };
    Arc::new(sim.adv_sign(m.signer, body))
}

/// Run one height where the first `errors` corrupt validators send shifted ζ and the rest
/// send nothing. Returns whether every honest validator combined a valid key.
fn release_with_bad_shares(sim: &mut Sim, height: u64, last: u64, errors: usize) -> bool {
    let n = sim.setup.n;
    let corrupt: Vec<usize> = sim.corrupt.iter().copied().collect();
    decide_holding_release(sim, height, last);
    // ω: the coalition behaves (its puppets' PreMsgs are delivered), so w is certified.
    sim.deliver_where(|m| is_pre(&m.msg) && height_of(&m.msg) == Some(height));
    sim.deliver_where(|m| is_echo(&m.msg) && height_of(&m.msg) == Some(height));
    // ζ: replace the coalition's.
    let mut rng = ShakeRng::from_parts(&[b"bad-shares", &height.to_le_bytes()]);
    let theirs: Vec<Arc<Signed<RelMsg>>> = corrupt
        .iter()
        .filter_map(|&c| sim.validators[c].heights[&height].first().my_rel.clone())
        .collect();
    sim.drop_where(|m| {
        is_rel(&m.msg) && height_of(&m.msg) == Some(height) && corrupt.contains(&m.from)
    });
    for m in theirs.iter().take(errors) {
        let bad = shift_rel(sim, m, &mut rng);
        sim.inject_broadcast(bad.signer, NetMsg::Rel(bad));
    }
    // The adversary's ζ arrive first (it controls the order), then the honest ones.
    sim.deliver_where(|m| {
        is_rel(&m.msg) && height_of(&m.msg) == Some(height) && corrupt.contains(&m.from)
    });
    sim.deliver_where(|m| is_rel(&m.msg) && height_of(&m.msg) == Some(height));
    let honest = sim.honest();
    let ok = honest
        .iter()
        .all(|&i| key_of(&sim.validators[i], height).is_some());
    if ok {
        let id = assert_released(sim, height);
        let ct = encrypt_to(sim, &id, b"robust release");
        let key = key_of(&sim.validators[honest[0]], height).unwrap();
        assert_eq!(decrypt_with(sim, &id, key, &ct).unwrap(), b"robust release");
        for &i in &honest {
            let mut accused: Vec<usize> = sim.validators[i]
                .evidence
                .iter()
                .filter_map(|e| match e {
                    Evidence::Zeta(z) if z.bad.body.height == height => Some(z.culprit()),
                    _ => None,
                })
                .collect();
            accused.sort_unstable();
            assert_eq!(
                accused,
                corrupt[..errors.min(corrupt.len())].to_vec(),
                "validator {i}"
            );
        }
        assert_no_honest_blamed(sim);
    }
    let _ = n;
    ok
}

/// tests.md R-5 at toy degree, with the mutation.
#[test]
fn c1v2_release_robust_to_f_kernel_preserving_shares() {
    let (n, f) = (10usize, 3usize);
    let corrupt: Vec<usize> = (n - f..n).collect();
    let mut sim = boot(toy(n, f), &corrupt, &[1, 2, 3], b"r5");
    assert!(
        release_with_bad_shares(&mut sim, 1, 3, f),
        "f shifted shares"
    );
    assert!(release_with_bad_shares(&mut sim, 2, 3, 0), "f erasures");
    assert!(
        release_with_bad_shares(&mut sim, 3, 3, f / 2),
        "e errors and f - e erasures"
    );

    // Mutation: degree 2f (v1's threshold). The honest path still works, f bad shares do not.
    let mut broken = toy(n, f);
    broken.mech = broken.mech.without(Mechanism::DegreeF);
    let mut sim = boot(broken, &corrupt, &[1, 2], b"r5");
    assert!(
        release_with_bad_shares(&mut sim, 1, 2, 0),
        "degree 2f: erasures alone are fine"
    );
    assert!(
        !release_with_bad_shares(&mut sim, 2, 2, f),
        "mutation: f shifted shares block release at degree 2f"
    );

    // Mutation: a combiner that interpolates the first t shares it is given (v1's fast path)
    // is poisoned by one bad share among them; the decoding combiner is not.
    for robust in [true, false] {
        let mut setup = toy(n, f);
        if !robust {
            setup.mech = setup.mech.without(Mechanism::RobustCombine);
        }
        let mut sim = boot(setup, &corrupt, &[1], b"r5");
        decide_holding_release(&mut sim, 1, 1);
        sim.deliver_where(|m| is_pre(&m.msg));
        sim.deliver_where(|m| is_echo(&m.msg));
        let mut rng = ShakeRng::from_parts(&[b"first-t"]);
        let mut shares: Vec<Arc<Signed<RelMsg>>> = corrupt
            .iter()
            .map(|&c| {
                shift_rel(
                    &sim,
                    sim.validators[c].heights[&1]
                        .first()
                        .my_rel
                        .as_ref()
                        .unwrap(),
                    &mut rng,
                )
            })
            .collect();
        shares.extend(sim.honest().iter().map(|&i| {
            sim.validators[i].heights[&1]
                .first()
                .my_rel
                .clone()
                .unwrap()
        }));
        let id = sim.validators[0].heights[&1].id.clone();
        let mpk = sim.validators[0].mpk.clone().unwrap();
        let w = honest_w(&sim, 1);
        let res = release::combine(
            &sim.setup,
            &sim.ring,
            &sim.shamir,
            &sim.roster,
            &mpk,
            1,
            1,
            &id,
            &w,
            &shares,
            &[0; 32],
        );
        if robust {
            assert_eq!(res.ok().unwrap().off.len(), f);
        } else {
            assert!(
                matches!(
                    res.err(),
                    Some(release::CombineError::Key(C1Error::KeyNorm))
                ),
                "mutation: first-t interpolation is poisoned"
            );
        }
    }
}

/// tests.md R-5 at n = 100, f = 33 and the real parameter set: 33 shifted shares, which v1
/// could not correct (17 > 16).
#[test]
fn c1v2_release_robust_to_f_kernel_preserving_shares_n100() {
    let (n, f) = (100usize, 33usize);
    let corrupt: Vec<usize> = (n - f..n).collect();
    let t0 = std::time::Instant::now();
    let mut sim = boot(
        Setup::new(C1Params::P_R4096, n, f),
        &corrupt,
        &[1],
        b"r5-n100",
    );
    eprintln!("n = 100 DKG + one Prep: {:?}", t0.elapsed());
    assert!(release_with_bad_shares(&mut sim, 1, 1, f));
    eprintln!("total {:?}", t0.elapsed());
}

/// tests.md R-6: evidence for off-polynomial values verifies against corrupt signers only.
#[test]
fn c1v2_attribution_of_off_polynomial_shares() {
    let (n, f) = (7usize, 2usize);
    let corrupt = [5usize, 6];
    let mut sim = boot(toy(n, f), &corrupt, &[1], b"r6");
    decide_holding_release(&mut sim, 1, 1);
    // Off-polynomial ω and ζ from both corrupt validators.
    sim.drop_where(|m| is_pre(&m.msg) && m.from >= 5);
    for m in forged_pres(&sim, 1) {
        sim.inject_broadcast(m.signer, NetMsg::Pre(m));
    }
    sim.deliver_where(|m| is_pre(&m.msg));
    sim.deliver_where(|m| is_echo(&m.msg));
    let mut rng = ShakeRng::from_parts(&[b"r6"]);
    // The puppets hold the honest w (they also decoded), so their ζ exist; shift them.
    let theirs: Vec<Arc<Signed<RelMsg>>> = corrupt
        .iter()
        .filter_map(|&c| sim.validators[c].heights[&1].first().my_rel.clone())
        .collect();
    assert_eq!(theirs.len(), 2);
    sim.drop_where(|m| is_rel(&m.msg) && m.from >= 5);
    for m in &theirs {
        let bad = shift_rel(&sim, m, &mut rng);
        sim.inject_broadcast(bad.signer, NetMsg::Rel(bad));
    }
    sim.run(1_000_000);
    assert_released(&sim, 1);
    for &i in &sim.honest() {
        let v = &sim.validators[i];
        let mut omega: Vec<usize> = v
            .evidence
            .iter()
            .filter(|e| matches!(e, Evidence::Omega(_)))
            .map(|e| e.culprit())
            .collect();
        let mut zeta: Vec<usize> = v
            .evidence
            .iter()
            .filter(|e| matches!(e, Evidence::Zeta(_)))
            .map(|e| e.culprit())
            .collect();
        omega.sort_unstable();
        zeta.sort_unstable();
        assert_eq!(
            (omega, zeta),
            (corrupt.to_vec(), corrupt.to_vec()),
            "validator {i}"
        );
    }
    assert_no_honest_blamed(&sim);

    // Evidence cannot be turned on an honest validator: take a real certificate and name an
    // honest member's message as the bad one.
    let v = &sim.validators[0];
    let Some(Evidence::Omega(real)) = v.evidence.iter().find(|e| matches!(e, Evidence::Omega(_)))
    else {
        panic!("evidence exists");
    };
    assert!(real.verify(&sim.setup, &sim.shamir, &sim.roster));
    let victim = real.certificate[0].clone();
    let framed = OffPolynomial {
        certificate: real.certificate[1..].to_vec(),
        bad: victim.clone(),
    };
    assert!(
        !framed.verify(&sim.setup, &sim.shamir, &sim.roster),
        "an on-polynomial value is not evidence"
    );
    // Nor on a value that is on the polynomial: the ω validator 5's own share gives, which it
    // signed and never sent, next to the full certificate.
    let on_poly = sim.validators[5].heights[&1]
        .first()
        .my_pre
        .clone()
        .unwrap();
    assert_ne!(on_poly.body.omega, real.bad.body.omega);
    let framed = OffPolynomial {
        certificate: real.certificate.clone(),
        bad: on_poly,
    };
    assert!(
        !framed.verify(&sim.setup, &sim.shamir, &sim.roster),
        "a value on the polynomial is not evidence"
    );
    // A "certificate" of the two corrupt values plus too few others proves nothing.
    let thin = OffPolynomial {
        certificate: real.certificate[..2 * f].to_vec(),
        bad: real.bad.clone(),
    };
    assert!(!thin.verify(&sim.setup, &sim.shamir, &sim.roster));
    // A fabricated value under an honest name has no valid signature.
    let fake = Arc::new(Signed::from_parts(
        PreMsg {
            omega: steered_w(&sim),
            ..victim.body.clone()
        },
        victim.signer,
        vec![0; SIG_LEN],
    ));
    let framed = OffPolynomial {
        certificate: real.certificate[1..].to_vec(),
        bad: fake,
    };
    assert!(!framed.verify(&sim.setup, &sim.shamir, &sim.roster));
}

/// tests.md R-15: releaser-oblivious combination, subset agreement, FO check. Also the
/// conformance case "a validator whose ω is in no certificate still contributes ζ".
#[test]
fn c1v2_releaser_oblivious_and_subset_agreement() {
    let (n, f) = (10usize, 2usize);
    let mut sim = boot(toy(n, f), &[], &[1], b"r15");
    sim.start_consensus(1, 1);
    sim.run(1_000_000);
    let id = assert_released(&sim, 1);
    let mpk = sim.validators[0].mpk.clone().unwrap();
    let w = honest_w(&sim, 1);
    let rels: Vec<Arc<Signed<RelMsg>>> = (0..n)
        .map(|i| {
            sim.validators[i].heights[&1]
                .first()
                .my_rel
                .clone()
                .unwrap()
        })
        .collect();
    let combine = |members: &[usize]| {
        let subset: Vec<Arc<Signed<RelMsg>>> = members.iter().map(|&i| rels[i].clone()).collect();
        release::combine(
            &sim.setup,
            &sim.ring,
            &sim.shamir,
            &sim.roster,
            &mpk,
            1,
            1,
            &id,
            &w,
            &subset,
            &[0; 32],
        )
    };
    // Two disjoint sets of 2f + 1 releasers give byte-identical keys.
    let a = combine(&[0, 1, 2, 3, 4]).ok().unwrap();
    let b = combine(&[5, 6, 7, 8, 9]).ok().unwrap();
    assert_eq!(
        a.key.to_posted_bytes(&sim.ring),
        b.key.to_posted_bytes(&sim.ring)
    );
    assert_eq!(a.key, *key_of(&sim.validators[3], 1).unwrap());
    // Fewer than 2f + 1 releasers: no key.
    assert!(combine(&[0, 1, 2, 3]).is_err());
    // A W-certificate from validators 0..4 and ζ from validators 5..9: releasers need not be
    // the validators whose ω certified w.
    let wc = WCert {
        height: 1,
        id: id.clone(),
        pres: (0..5)
            .map(|i| {
                sim.validators[i].heights[&1]
                    .first()
                    .my_pre
                    .clone()
                    .unwrap()
            })
            .collect(),
    };
    assert_eq!(
        wc.verify(&sim.setup, &sim.shamir, &sim.roster, &[0; 32]),
        Some(w.clone())
    );
    assert!(b.certificate.iter().all(|m| m.signer >= 5));

    // One combiner posts the key; a validator that saw no ζ at all checks it and adopts it.
    let posted = Arc::new(PostedKey {
        height: 1,
        id: id.clone(),
        bytes: a.key.to_posted_bytes(&sim.ring),
    });
    assert_eq!(
        posted.verify(&sim.setup, &sim.ring, &mpk),
        Some(a.key.clone())
    );
    let mut garbage = (*posted).clone();
    garbage.bytes[40] ^= 4;
    assert!(
        garbage.verify(&sim.setup, &sim.ring, &mpk).is_none(),
        "a damaged posted key fails KeyValid"
    );

    // FO re-encryption: an honest ciphertext opens; a malleated one and one made with coins
    // not derived from the seed are rejected by the key.
    let key = &a.key;
    let bounds = sim.setup.key_bounds();
    let ct = ibe::encrypt_with_seed(&sim.ring, &mpk, &id, b"msg", b"", [3; 32]);
    assert_eq!(
        ibe::decrypt(&sim.ring, &mpk, &bounds, &id, key, &ct, b"").unwrap(),
        b"msg"
    );
    let mut mall = ct.clone();
    mall.kem_bytes[0] ^= 1;
    assert_eq!(
        ibe::decrypt(&sim.ring, &mpk, &bounds, &id, key, &mall, b""),
        Err(C1Error::FoReencryptionMismatch)
    );
    let rogue =
        ibe::encrypt_with_foreign_coins(&sim.ring, &mpk, &id, b"msg", b"", [3; 32], &[0x11; 64]);
    assert_eq!(
        ibe::decrypt(&sim.ring, &mpk, &bounds, &id, key, &rogue, b""),
        Err(C1Error::FoReencryptionMismatch)
    );
    // Mutation: without the check the rogue ciphertext is accepted.
    assert_eq!(
        ibe::decrypt_with(&sim.ring, &mpk, &bounds, &id, key, &rogue, b"", false).unwrap(),
        b"msg"
    );
}

/// A validator decodes at most [`MAX_WCERT_DECODINGS`] certificates from others for one height,
/// however many it is sent: each decoding is one more chance for a row off the polynomial to
/// pass the decoder's combinations. It needs none of them: the ω it holds certify `w`.
#[test]
fn c1v2_certificates_decoded_for_a_height_are_bounded() {
    use crate::validator::MAX_WCERT_DECODINGS;
    let mut sim = boot(toy(7, 2), &[5, 6], &[1], b"wcert-cap");
    decide_holding_release(&mut sim, 1, 1);
    let id = sim.validators[0].heights[&1].id.clone();
    let before = sim.validators[0].decodings;
    for _ in 0..50 {
        // Two valid signatures and five that are not: decoded, and found to certify nothing.
        let wc = steered_wcert(&sim, 1, &id);
        sim.deliver_direct(5, 0, &NetMsg::WCert(wc));
    }
    assert_eq!(
        sim.validators[0].decodings - before,
        MAX_WCERT_DECODINGS as u64
    );
    assert!(sim.validators[0].heights[&1].first().w.is_none());
    sim.run(1_000_000);
    assert_released(&sim, 1);
    assert_no_honest_blamed(&sim);
}

/// The echo record across a restart. A validator that restarts with its record echoes for no
/// pool in it. One that restarts without the record cannot know for which pools it echoed: it
/// abstains for every pool its chain state had assigned by then, and echoes as usual for pools
/// assigned afterwards.
#[test]
fn c1v2_a_restarted_validator_echoes_only_for_pools_it_can_account_for() {
    use crate::sim::Event;
    let mut sim = boot(toy(7, 2), &[], &[1, 2, 3], b"echo-restart");
    sim.record_events = true;
    let echoes = |sim: &Sim, from: usize, pool: u64| {
        sim.events
            .iter()
            .filter(|e| matches!(e, Event::Emit { from: f, msg: NetMsg::Echo(m) } if *f == from && m.body.pool == pool))
            .count()
    };
    sim.start_consensus(1, 3);
    sim.deliver_where(|m| height_of(&m.msg) == Some(1));
    for i in 0..7 {
        assert_eq!(echoes(&sim, i, 1), 1);
        assert!(sim.validators[i].echo_record().contains_key(&1));
    }
    // Validator 0 comes back without its record, validator 1 with it.
    sim.validators[0].restart(None);
    let record = sim.validators[1].echo_record().clone();
    sim.validators[1].restart(Some(record));
    assert!(sim.validators[0].echo_record().is_empty());
    // Each is handed an ω of height 1 again, which makes it look at the pool's certificate.
    let again = NetMsg::Pre(
        sim.validators[3].heights[&1]
            .first()
            .my_pre
            .clone()
            .unwrap(),
    );
    for to in [0usize, 1] {
        sim.deliver_direct(3, to, &again);
        assert_eq!(
            echoes(&sim, to, 1),
            1,
            "validator {to} echoed for pool 1 a second time"
        );
    }
    // Pools 2 and 3 are assigned after the restart: everyone echoes once, and both heights are
    // released.
    sim.run(1_000_000);
    for i in 0..7 {
        assert_eq!(
            (echoes(&sim, i, 1), echoes(&sim, i, 2), echoes(&sim, i, 3)),
            (1, 1, 1),
            "validator {i}"
        );
    }
    assert_released(&sim, 2);
    assert_released(&sim, 3);
}
