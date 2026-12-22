//! One `w` per pool (`docs/c1/v2/small-dealing-proof.md` §2.5).
//!
//! A W-certificate is `2f + 1` signed ω on one polynomial of degree `f`, so `f + 1` honest ω and
//! the corrupt validators' signatures make one. If the honest holders of a pool hold shares that
//! are not on one polynomial, two certificates with different `w` exist.

use super::support::*;
use crate::dealing::{self, Cheat};
use crate::gauss::ShakeRng;
use crate::ibe;
use crate::msg::Signed;
use crate::params::{Mechanism, Setup};
use crate::release::{self, EchoMsg, PoolState, PreMsg, WCert};
use crate::ring::{NttPoly, Poly};
use crate::sim::{DealingHooks, Event, Sim};
use crate::v3s;
use crate::validator::{Evidence, NetMsg};
use pqtr_core::sig::SIG_LEN;
use std::cell::RefCell;
use std::collections::BTreeSet;
use std::rc::Rc;
use std::sync::Arc;

const POOL: u64 = 4;
/// The honest validators whose `p0` share the corrupt dealer shifts.
const SHIFTED: [usize; 2] = [3, 4];

/// Prep of pool 4 (committee {4, 5, 6, 0, 1}, adversary {5, 6}) in which dealer 5 commits, for
/// validators 3 and 4, a `p0` share with one coefficient moved off the polynomial, and deals again
/// until the challenge has a zero column there, so that both accept. This is a dealing proof
/// without the masked combinations, which refuse the moved shares whatever the challenge is
/// (`c1v2_shares_on_two_polynomials_are_refused_by_the_masked_combinations`), and with 8 rows:
/// with 384 one try has a zero column with probability 2^-384.
fn pool_with_shares_on_two_polynomials(setup: Setup) -> Sim {
    assert_eq!(setup.v3s_rows(), 8);
    assert_eq!(setup.masked_combinations(1000), 0);
    assert_eq!(setup.committee(POOL), vec![4, 5, 6, 0, 1]);
    let mut sim = Sim::new(setup, &[5, 6], b"two-w");
    sim.run_dkg();
    let tries = Rc::new(RefCell::new(0usize));
    let counted = tries.clone();
    let mut hooks = DealingHooks {
        round1: Some(Box::new(move |ctx, dealt, _send| {
            if ctx.me != 5 {
                return;
            }
            let mut rng = ShakeRng::from_parts(&[b"two-w/dealer"]);
            let secrets = dealing::sample_secrets(ctx.spec, ctx.shamir, &mut rng);
            let shift = ctx.shamir.m.q / 3;
            loop {
                *counted.borrow_mut() += 1;
                let tamper = |block: usize, shares: &mut [Vec<u64>]| {
                    if block == 0 {
                        for &i in &SHIFTED {
                            shares[i][0] = ctx.shamir.m.add(shares[i][0], shift);
                        }
                    }
                };
                let cheat = Cheat {
                    tamper: Some(&tamper),
                    ..Cheat::default()
                };
                let d = dealing::deal_cheating(
                    ctx.spec, ctx.shamir, ctx.keys, &secrets, &cheat, &mut rng,
                );
                let accepted = SHIFTED.iter().all(|&i| {
                    v3s::verify_opening(
                        &ctx.spec.shape(),
                        ctx.shamir,
                        5,
                        i,
                        &d.header.body.proof,
                        &d.openings[i],
                    )
                    .is_ok()
                });
                if accepted {
                    *dealt = d;
                    return;
                }
            }
        })),
        ..Default::default()
    };
    let report = sim.run_prep_with(POOL, &mut hooks);
    drop(hooks);
    assert!(
        *tries.borrow() > 1,
        "the first challenge does not have the zero column"
    );
    assert!(
        report.complaints.is_empty(),
        "every validator accepted every dealing"
    );
    for v in &sim.validators {
        assert_eq!(v.pool_record(POOL).unwrap().qualified, vec![0, 1, 4, 5, 6]);
        assert!(matches!(v.pool_state(POOL), Some(PoolState::Unused(_))));
    }
    sim
}

/// The ω that completes the honest ω of `through` to a polynomial, signed by corrupt `z`.
fn completing_pre(sim: &Sim, through: &[usize], z: usize) -> NetMsg {
    let rows: Vec<&[u64]> = through
        .iter()
        .map(|&i| {
            sim.validators[i].heights[&POOL]
                .first()
                .my_pre
                .as_ref()
                .unwrap()
                .body
                .omega
                .0
                .as_slice()
        })
        .collect();
    let omega = Poly(sim.shamir.interpolate_at_party(through, &rows, z).unwrap());
    let body = PreMsg {
        omega,
        ..sim.validators[0].heights[&POOL]
            .first()
            .my_pre
            .as_ref()
            .unwrap()
            .body
            .clone()
    };
    NetMsg::Pre(Arc::new(sim.adv_sign(z, body)))
}

fn honest_pre(sim: &Sim, i: usize) -> NetMsg {
    NetMsg::Pre(
        sim.validators[i].heights[&POOL]
            .first()
            .my_pre
            .clone()
            .unwrap(),
    )
}

/// The adversary's value of `p1 + s c0` at 0 from one honest ζ and its own two shares.
fn z1_at_zero(sim: &Sim, honest: usize, c0: &Poly, own: &[(usize, Poly, Poly)]) -> Poly {
    let ring = &sim.ring;
    let zeta = sim.validators[honest].heights[&POOL]
        .first()
        .my_rel
        .as_ref()
        .expect("an honest ζ")
        .body
        .z1
        .clone();
    let mut parties = vec![honest];
    let mut rows = vec![zeta.0];
    for (z, p1, s) in own {
        parties.push(*z);
        rows.push(ring.add(p1, &ring.mul(&ring.ntt(s), c0)).0);
    }
    let refs: Vec<&[u64]> = rows.iter().map(|r| r.as_slice()).collect();
    Poly(sim.shamir.interpolate_at_zero(&parties, &refs).unwrap())
}

/// The attack, played as far as it goes. Returns the simulator and, if two honest ζ under two
/// different `w` came out, the `s` computed from them.
fn two_certificates(echo_rule: bool) -> (Sim, Option<Poly>) {
    two_certificates_then(echo_rule, &[], POOL, toy(7, 2))
}

/// As [`two_certificates`], with further pools dealt honestly before the first block and
/// consensus running on to height `last` once the attack on pool 4 has been played.
pub(crate) fn two_certificates_then(
    echo_rule: bool,
    spare: &[u64],
    last: u64,
    mut setup: Setup,
) -> (Sim, Option<Poly>) {
    setup.mech = setup
        .mech
        .without(Mechanism::V3sRows384)
        .without(Mechanism::MaskedCombinations);
    if !echo_rule {
        setup.mech = setup.mech.without(Mechanism::EchoQuorum);
    }
    let mut sim = pool_with_shares_on_two_polynomials(setup);
    for &p in spare {
        sim.run_prep(p);
    }
    sim.record_events = true;
    // What the adversary holds before the decision: its validators' shares of the pool's p1 and
    // of s.
    let own: Vec<(usize, Poly, Poly)> = [5usize, 6]
        .iter()
        .map(|&z| {
            let Some(PoolState::Unused(share)) = sim.validators[z].pool_state(POOL) else {
                unreachable!()
            };
            (
                z,
                share.p1.clone(),
                sim.validators[z].sk_share().unwrap().s.clone(),
            )
        })
        .collect();
    decide_holding_release(&mut sim, POOL, last);
    // The corrupt validators' own ω and echoes stay with the adversary.
    sim.drop_where(|m| m.from >= 5);
    sim.corrupt_filter = Some(Box::new(|_, _| vec![]));
    let mpk = sim.validators[0].mpk.clone().unwrap();
    let id = sim.validators[0].heights[&POOL].id.clone();
    let w_of = |sim: &Sim, through: &[usize]| {
        let rows: Vec<&[u64]> = through
            .iter()
            .map(|&i| {
                sim.validators[i].heights[&POOL]
                    .first()
                    .my_pre
                    .as_ref()
                    .unwrap()
                    .body
                    .omega
                    .0
                    .as_slice()
            })
            .collect();
        Poly(sim.shamir.interpolate_at_zero(through, &rows).unwrap())
    };
    let (first, second) = ([0usize, 1, 2], [2usize, 3, 4]);
    let (w1, w2) = (w_of(&sim, &first), w_of(&sim, &second));
    assert_ne!(w1, w2, "the honest ω are on two polynomials");
    let digest = |w: &Poly| release::w_digest(POOL, POOL, &id, w);
    // Validators 0, 1, 2 are shown {0, 1, 2} and the corrupt validators' ω on that polynomial;
    // validators 3 and 4 are shown {2, 3, 4} and their ω on the other.
    for (to, through) in [
        (0usize, first),
        (1, first),
        (2, first),
        (3, second),
        (4, second),
    ] {
        for &i in through.iter().filter(|&&i| i != to) {
            let m = honest_pre(&sim, i);
            sim.deliver_direct(i, to, &m);
        }
        for z in [5usize, 6] {
            let m = completing_pre(&sim, &through, z);
            sim.deliver_direct(z, to, &m);
        }
        let w = if to < 3 { &w1 } else { &w2 };
        assert_eq!(
            sim.validators[to].heights[&POOL].first().w.as_ref(),
            Some(w),
            "validator {to} certified"
        );
        // The corrupt validators echo to each group the value it certified. Towards 3 and 4
        // the adversary adds echoes of that value under the names of 0 and 1, which it cannot
        // sign.
        for z in [5usize, 6] {
            let body = EchoMsg {
                height: POOL,
                pool: POOL,
                id: id.clone(),
                w_digest: digest(w),
            };
            let m = NetMsg::Echo(Arc::new(sim.adv_sign(z, body)));
            sim.deliver_direct(z, to, &m);
        }
        if to >= 3 {
            for name in [0usize, 1] {
                let body = EchoMsg {
                    height: POOL,
                    pool: POOL,
                    id: id.clone(),
                    w_digest: digest(&w2),
                };
                let m = NetMsg::Echo(Arc::new(Signed::from_parts(
                    body,
                    name,
                    vec![0x5a; SIG_LEN],
                )));
                sim.deliver_direct(5, to, &m);
            }
        }
    }
    // Validator 0 also sees the echo that corrupt validator 5 signed for the other group.
    let body = EchoMsg {
        height: POOL,
        pool: POOL,
        id: id.clone(),
        w_digest: digest(&w2),
    };
    let m = NetMsg::Echo(Arc::new(sim.adv_sign(5, body)));
    sim.deliver_direct(5, 0, &m);
    // Validators 0, 1, 2 are also shown the certificate of the other value.
    let mut pres: Vec<Arc<Signed<PreMsg>>> = second
        .iter()
        .map(|&i| {
            sim.validators[i].heights[&POOL]
                .first()
                .my_pre
                .clone()
                .unwrap()
        })
        .collect();
    for z in [5usize, 6] {
        let NetMsg::Pre(m) = completing_pre(&sim, &second, z) else {
            unreachable!()
        };
        pres.push(m);
    }
    let other = NetMsg::WCert(Arc::new(WCert {
        height: POOL,
        id: id.clone(),
        pres,
    }));
    for to in first {
        sim.deliver_direct(5, to, &other);
    }
    // Everything the honest validators sent reaches everyone. (A few hundred messages per
    // height; the bound is what ends the run if a validator answers every echo with another.)
    sim.run(20_000 * (1 + (last - POOL) as usize));
    let zeta_under = |w: &Poly| {
        sim.honest().into_iter().find(|&i| {
            sim.validators[i].heights[&POOL]
                .first()
                .my_rel
                .as_ref()
                .is_some_and(|m| m.body.wc_digest == digest(w))
        })
    };
    let (Some(a), Some(b)) = (zeta_under(&w1), zeta_under(&w2)) else {
        return (sim, None);
    };
    // s (c0 - c0') = (p1 + s c0)(0) - (p1 + s c0')(0), and c0 - c0' is one nonzero coefficient.
    let ring = sim.ring.clone();
    let (c0, _) = ring.decomp(&ring.sub(&mpk.t, &w1));
    let (c0p, _) = ring.decomp(&ring.sub(&mpk.t, &w2));
    let num = ring.ntt(&ring.sub(
        &z1_at_zero(&sim, a, &c0, &own),
        &z1_at_zero(&sim, b, &c0p, &own),
    ));
    let den = ring.ntt(&ring.sub(&c0, &c0p));
    let inv = ring.m.batch_inv(&den.0).expect("c0 - c0' is a unit");
    let s = ring.inv_ntt(&NttPoly(
        num.0
            .iter()
            .zip(&inv)
            .map(|(&a, &b)| ring.m.mul(a, b))
            .collect(),
    ));
    (sim, Some(s))
}

/// Shares on two polynomials give two W-certificates. With ζ sent for the first certificate a
/// validator verifies (the code until this test), two honest validators send ζ under two `w` and
/// the adversary computes the master secret. With the echo rule at most one `w` has a quorum:
/// the validators shown the other value send no ζ, every honest validator echoes once, and
/// echoes under names the adversary cannot sign do not count.
#[test]
fn c1v2_shares_on_two_polynomials_release_under_one_w() {
    let (sim, s) = two_certificates(true);
    assert!(s.is_none(), "two honest ζ under two w");
    let digests: BTreeSet<_> = sim
        .honest()
        .into_iter()
        .filter_map(|i| {
            sim.validators[i].heights[&POOL]
                .first()
                .my_rel
                .as_ref()
                .map(|m| m.body.wc_digest)
        })
        .collect();
    assert_eq!(
        digests.len(),
        1,
        "every honest ζ of the pool is under one w"
    );
    for i in sim.honest() {
        let v = &sim.validators[i];
        assert_eq!(sent_rel(v, POOL), usize::from(i < 3), "validator {i}");
        let echoes = sim
            .events
            .iter()
            .filter(|e| matches!(e, Event::Emit { from, msg: NetMsg::Echo(_) } if *from == i))
            .count();
        assert_eq!(echoes, 1, "validator {i} echoes once for the pool");
        let at = v.heights[&POOL].first();
        let first = release::w_digest(POOL, POOL, &v.heights[&POOL].id, at.w.as_ref().unwrap());
        assert_eq!(
            at.my_echo.as_ref().unwrap().body.w_digest,
            first,
            "and echoes the first value it certified"
        );
    }
    assert!(
        !sim.honest()
            .iter()
            .any(|&i| key_of(&sim.validators[i], POOL).is_some()),
        "three ζ: no key from this pool"
    );
    // The two echoes of validator 5 convict it, from the signatures alone.
    let convictions: Vec<&Evidence> = sim.validators[0]
        .evidence
        .iter()
        .filter(|e| matches!(e, Evidence::Echo(..)))
        .collect();
    assert_eq!(convictions.len(), 1);
    assert_eq!(convictions[0].culprit(), 5);
    assert!(convictions[0].verify(&sim.setup, &sim.shamir, &sim.roster));
    let Evidence::Echo(a, b) = convictions[0] else {
        unreachable!()
    };
    // Not evidence: the same echo twice, or echoes of two signers.
    assert!(!Evidence::Echo(a.clone(), a.clone()).verify(&sim.setup, &sim.shamir, &sim.roster));
    let honest = sim.validators[1].heights[&POOL]
        .first()
        .my_echo
        .clone()
        .unwrap();
    assert!(!Evidence::Echo(honest, b.clone()).verify(&sim.setup, &sim.shamir, &sim.roster));

    // Without the rule: the master secret, and a key for an identity that was never decided.
    let (sim, s) = two_certificates(false);
    let s = s.expect("two honest ζ under two w");
    assert_eq!(s, honest_trapdoor(&sim).1, "the master secret");
    let mpk = sim.validators[0].mpk.clone().unwrap();
    let target = b"an identity that is never decided";
    let ct = ibe::encrypt_with_seed(&sim.ring, &mpk, target, b"secret", b"", [9; 32]);
    let forged = ibe::extract_with_trapdoor(
        &sim.ring,
        &mpk,
        &s,
        target,
        &mut ShakeRng::from_parts(&[b"two-w/extract"]),
    );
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

/// The dealer of `pool_with_shares_on_two_polynomials` against the dealing proof as the protocol
/// runs it, with the masked combinations (still at 8 rows, so that a zero column of the matrix
/// comes up within the test). Whatever the challenge is, the two validators whose share was
/// moved fail the check of the masked combinations, also in the tries in which the column is
/// zero and the projected combinations alone would have passed them. Their `Open` complaints
/// convict the dealer, the pool is made without it, and nobody else is named: the schedule
/// with two certificates has no accepted dealing to start from.
#[test]
fn c1v2_shares_on_two_polynomials_are_refused_by_the_masked_combinations() {
    let mut setup = toy(7, 2);
    setup.mech = setup.mech.without(Mechanism::V3sRows384);
    assert_eq!(setup.v3s_rows(), 8);
    assert_eq!(setup.committee(POOL), vec![4, 5, 6, 0, 1]);
    let mut sim = Sim::new(setup, &[5, 6], b"two-w/masked");
    sim.run_dkg();
    let zero_columns = Rc::new(RefCell::new(0usize));
    let counted = zero_columns.clone();
    let valid = Rc::new(RefCell::new(0usize));
    let valid_counted = valid.clone();
    let mut hooks = DealingHooks {
        round1: Some(Box::new(move |ctx, dealt, _send| {
            if ctx.me != 5 {
                return;
            }
            let shape = ctx.spec.shape();
            assert!(
                shape.masked >= 4,
                "the protocol's number of masked combinations"
            );
            let mut rng = ShakeRng::from_parts(&[b"two-w/masked-dealer"]);
            let secrets = dealing::sample_secrets(ctx.spec, ctx.shamir, &mut rng);
            let shift = ctx.shamir.m.q / 3;
            let tamper = |block: usize, shares: &mut [Vec<u64>]| {
                if block == 0 {
                    for &i in &SHIFTED {
                        shares[i][0] = ctx.shamir.m.add(shares[i][0], shift);
                    }
                }
            };
            let cheat = Cheat {
                tamper: Some(&tamper),
                ..Cheat::default()
            };
            for _ in 0..1500 {
                let d = dealing::deal_cheating(
                    ctx.spec, ctx.shamir, ctx.keys, &secrets, &cheat, &mut rng,
                );
                let proof = &d.header.body.proof;
                // A norm vector above the bound (about one try in a hundred at 8 rows) makes the
                // header invalid for everyone; such a try is no dealing at all.
                if v3s::verify_public(ctx.shamir.m, &shape, proof).is_err() {
                    continue;
                }
                *valid_counted.borrow_mut() += 1;
                for &i in &SHIFTED {
                    assert_eq!(
                        v3s::verify_opening(&shape, ctx.shamir, 5, i, proof, &d.openings[i]),
                        Err(v3s::V3sError::CombinationMismatch)
                    );
                }
                for i in [0usize, 1, 2] {
                    assert_eq!(
                        v3s::verify_opening(&shape, ctx.shamir, 5, i, proof, &d.openings[i]),
                        Ok(())
                    );
                }
                let statement = shape.statement(ctx.shamir, 5, &proof.root);
                let seed = v3s::matrix_seed(&statement, &v3s::g_digest(&proof.g), 0);
                let matrix = v3s::Challenge::derive(&seed, shape.rows(), shape.blocks[0].dim);
                if (0..shape.rows()).all(|r| matrix.row(r)[0] == 0) {
                    *counted.borrow_mut() += 1;
                }
                *dealt = d;
            }
        })),
        ..Default::default()
    };
    let report = sim.run_prep_with(POOL, &mut hooks);
    drop(hooks);
    assert!(
        *zero_columns.borrow() >= 1,
        "no try had the zero column the old attack waits for"
    );
    println!(
        "{} dealings with a valid header, {} of them with the zero column: the moved shares fail the masked combinations in all",
        valid.borrow(),
        zero_columns.borrow()
    );
    // Validators 3 and 4 complain with the committed envelope; the judge finds the dealer at fault.
    let mut complainers: Vec<usize> = report
        .complaints
        .iter()
        .map(|c| c.body.complainer)
        .collect();
    complainers.sort_unstable();
    assert_eq!(complainers, SHIFTED);
    assert!(
        report
            .complaints
            .iter()
            .all(|c| c.body.dealer == 5 && c.body.kind != dealing::ComplaintKind::Missing)
    );
    for (dealer, verdict) in &report.verdicts {
        assert_eq!(verdict.qualified, *dealer != 5, "dealer {dealer}");
        assert!(
            verdict.evidence.iter().all(|e| e.culprit() == 5),
            "only the dealer is named"
        );
        assert_eq!(verdict.evidence.len(), if *dealer == 5 { 2 } else { 0 });
    }
    for v in &sim.validators {
        assert_eq!(v.pool_record(POOL).unwrap().qualified, vec![0, 1, 4, 6]);
    }
}

/// Release with the `f` corrupt validators silent after the decision: the `n - f` honest
/// validators certify one `w`, each echoes once, and `n - f` echoes are enough. Also at
/// `n > 3f + 1`, where `n - f` is more than `2f + 1`.
#[test]
fn c1v2_release_completes_on_the_echoes_of_the_honest_validators() {
    for (n, f) in [(7usize, 2usize), (9, 2)] {
        let corrupt: Vec<usize> = (n - f..n).collect();
        let mut sim = boot(toy(n, f), &corrupt, &[1], b"echo-liveness");
        assert_eq!(sim.setup.echo_quorum(), n - f);
        sim.corrupt_filter = Some(Box::new(|_, m: NetMsg| match m {
            NetMsg::Pre(_) | NetMsg::Echo(_) | NetMsg::Rel(_) => vec![],
            other => vec![other],
        }));
        sim.start_consensus(1, 1);
        sim.run(1_000_000);
        assert_released(&sim, 1);
        for i in sim.honest() {
            let at = sim.validators[i].heights[&1].first();
            assert_eq!(
                at.echoes.len(),
                n - f,
                "validator {i} holds the honest echoes"
            );
            assert!(
                at.echoes
                    .values()
                    .all(|e| e.body.w_digest == at.my_echo.as_ref().unwrap().body.w_digest)
            );
            // Decodings: one for the vk, and for ω and for ζ one per message from the
            // (2f + 1)-th on, one message per signer. Each is one chance of m q^-3 for a row
            // off the polynomial to pass the salted combinations; no signer can try more often.
            let per_kind = (n - sim.setup.agree_min() + 1) as u64;
            assert!(
                sim.validators[i].decodings <= 1 + 2 * per_kind,
                "validator {i}: {} decodings",
                sim.validators[i].decodings
            );
        }
        assert_no_honest_blamed(&sim);
    }
}

/// The echo quorum is `n - f`, which is `2f + 1` only at `n = 3f + 1`. At `n = 2000, f = 666`
/// two sets of `2f + 1 = 1333` validators can meet in exactly the 666 corrupt ones.
#[test]
fn c1v2_echo_quorum_is_n_minus_f() {
    for (n, f) in [
        (4usize, 1usize),
        (7, 2),
        (9, 2),
        (100, 33),
        (2000, 666),
        (2047, 682),
    ] {
        let e = Setup::outside_profile(crate::params::C1Params::TOY_D256, n, f).echo_quorum();
        assert!(
            2 * e - n >= f + 1,
            "({n}, {f}): two quorums share an honest validator"
        );
        assert!(e <= n - f, "({n}, {f}): the honest validators reach it");
    }
    assert_eq!(2 * (2 * 666 + 1) - 2000, 666);
    // n = 9, f = 2: with 2f + 1 = 5 echoes a validator sends no ζ; with n - f = 7 it does.
    let mut sim = boot(toy(9, 2), &[7, 8], &[1], b"echo-9-2");
    decide_holding_release(&mut sim, 1, 1);
    sim.deliver_where(|m| is_pre(&m.msg));
    sim.deliver_where(|m| m.to == 0 && is_echo(&m.msg) && (1..=4).contains(&m.from));
    assert_eq!(sim.validators[0].heights[&1].first().echoes.len(), 5);
    assert_eq!(sent_rel(&sim.validators[0], 1), 0);
    sim.deliver_where(|m| m.to == 0 && is_echo(&m.msg) && m.from <= 6);
    assert_eq!(sim.validators[0].heights[&1].first().echoes.len(), 7);
    assert_eq!(sent_rel(&sim.validators[0], 1), 1);
}
