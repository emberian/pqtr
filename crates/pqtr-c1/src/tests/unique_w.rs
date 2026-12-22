//! One `w` per pool (`docs/c1/v2/small-dealing-proof.md` §2.5).
//!
//! A W-certificate is `2f + 1` signed ω on one polynomial of degree `f`, so `f + 1` honest ω and
//! the corrupt validators' signatures make one. If the honest holders of a pool hold shares that
//! are not on one polynomial, two certificates with different `w` exist.

use super::support::*;
use crate::dealing::{self, Cheat};
use crate::gauss::ShakeRng;
use crate::ibe;
use crate::params::{Mechanism, Setup};
use crate::release::{PoolState, PreMsg};
use crate::ring::{NttPoly, Poly};
use crate::sim::{DealingHooks, Sim};
use crate::v3s;
use crate::validator::NetMsg;
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;

const POOL: u64 = 4;
/// The honest validators whose `p0` share the corrupt dealer shifts.
const SHIFTED: [usize; 2] = [3, 4];

/// Prep of pool 4 (committee {4, 5, 6, 0, 1}, adversary {5, 6}) in which dealer 5 commits, for
/// validators 3 and 4, a `p0` share with one coefficient moved off the polynomial, and deals again
/// until the challenge has a zero column there, so that both accept. With 384 projections one
/// try succeeds with probability 2^-384; the test runs with 8.
fn pool_with_shares_on_two_polynomials(setup: Setup) -> Sim {
    assert_eq!(setup.v3s_rows(), 8);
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
                let cheat = Cheat { blindings: None, tamper: Some(&tamper) };
                let d = dealing::deal_cheating(ctx.spec, ctx.shamir, ctx.keys, &secrets, &cheat, &mut rng);
                let accepted = SHIFTED.iter().all(|&i| {
                    let (proof, opening) = (&d.header.body.proofs[0], &d.openings[0][i]);
                    v3s::verify_opening(&ctx.spec.blocks[0], ctx.shamir, &ctx.spec.session, 0, 5, i, proof, opening).is_ok()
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
    assert!(*tries.borrow() > 1, "the first challenge does not have the zero column");
    assert!(report.complaints.is_empty(), "every validator accepted every dealing");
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
        .map(|&i| sim.validators[i].heights[&POOL].my_pre.as_ref().unwrap().body.omega.0.as_slice())
        .collect();
    let omega = Poly(sim.shamir.interpolate_at_party(through, &rows, z).unwrap());
    let body = PreMsg { omega, ..sim.validators[0].heights[&POOL].my_pre.as_ref().unwrap().body.clone() };
    NetMsg::Pre(Arc::new(sim.adv_sign(z, body)))
}

fn honest_pre(sim: &Sim, i: usize) -> NetMsg {
    NetMsg::Pre(sim.validators[i].heights[&POOL].my_pre.clone().unwrap())
}

/// The adversary's value of `p1 + s c0` at 0 from one honest ζ and its own two shares.
fn z1_at_zero(sim: &Sim, honest: usize, c0: &Poly, own: &[(usize, Poly, Poly)]) -> Poly {
    let ring = &sim.ring;
    let zeta = sim.validators[honest].heights[&POOL].my_rel.as_ref().expect("an honest ζ").body.z1.clone();
    let mut parties = vec![honest];
    let mut rows = vec![zeta.0];
    for (z, p1, s) in own {
        parties.push(*z);
        rows.push(ring.add(p1, &ring.mul(&ring.ntt(s), c0)).0);
    }
    let refs: Vec<&[u64]> = rows.iter().map(|r| r.as_slice()).collect();
    Poly(sim.shamir.interpolate_at_zero(&parties, &refs).unwrap())
}

/// Shares on two polynomials give two W-certificates, two ζ and the master secret: nothing in
/// the release path binds ζ to one `w` beyond "a W-certificate that verifies".
#[test]
fn c1v2_shares_on_two_polynomials_give_two_w_and_the_master_secret() {
    let mut setup = toy(7, 2);
    setup.mech = setup.mech.without(Mechanism::V3sRows384);
    let mut sim = pool_with_shares_on_two_polynomials(setup);
    // What the adversary holds before the decision: its validators' shares of the pool's p1 and
    // of s.
    let own: Vec<(usize, Poly, Poly)> = [5usize, 6]
        .iter()
        .map(|&z| {
            let Some(PoolState::Unused(share)) = sim.validators[z].pool_state(POOL) else { unreachable!() };
            (z, share.p1.clone(), sim.validators[z].sk_share().unwrap().s.clone())
        })
        .collect();
    decide_holding_release(&mut sim, POOL, POOL);
    let mpk = sim.validators[0].mpk.clone().unwrap();
    let w_of = |sim: &Sim, through: &[usize]| {
        let rows: Vec<&[u64]> = through
            .iter()
            .map(|&i| sim.validators[i].heights[&POOL].my_pre.as_ref().unwrap().body.omega.0.as_slice())
            .collect();
        Poly(sim.shamir.interpolate_at_zero(through, &rows).unwrap())
    };
    let (w1, w2) = (w_of(&sim, &[0, 1, 2]), w_of(&sim, &[2, 3, 4]));
    assert_ne!(w1, w2, "the honest ω are on two polynomials");
    // Validator 0 is shown {0, 1, 2} and the corrupt validators' ω on that polynomial;
    // validator 4 is shown {2, 3, 4} and their ω on the other.
    for (to, through) in [(0usize, [0usize, 1, 2]), (4, [2, 3, 4])] {
        for &i in through.iter().filter(|&&i| i != to) {
            let m = honest_pre(&sim, i);
            sim.deliver_direct(i, to, &m);
        }
        for z in [5usize, 6] {
            let m = completing_pre(&sim, &through, z);
            sim.deliver_direct(z, to, &m);
        }
    }
    let (h0, h4) = (&sim.validators[0].heights[&POOL], &sim.validators[4].heights[&POOL]);
    assert_eq!((h0.w.as_ref(), h4.w.as_ref()), (Some(&w1), Some(&w2)));
    let (r0, r4) = (h0.my_rel.as_ref().expect("ζ under w1"), h4.my_rel.as_ref().expect("ζ under w2"));
    assert_ne!(r0.body.wc_digest, r4.body.wc_digest, "two honest ζ on one pool under two w");
    // s (c0 - c0') = (p1 + s c0)(0) - (p1 + s c0')(0), and c0 - c0' is one nonzero coefficient.
    let ring = &sim.ring;
    let (c0, _) = ring.decomp(&ring.sub(&mpk.t, &w1));
    let (c0p, _) = ring.decomp(&ring.sub(&mpk.t, &w2));
    let num = ring.ntt(&ring.sub(&z1_at_zero(&sim, 0, &c0, &own), &z1_at_zero(&sim, 4, &c0p, &own)));
    let den = ring.ntt(&ring.sub(&c0, &c0p));
    let inv = ring.m.batch_inv(&den.0).expect("c0 - c0' is a unit");
    let s = ring.inv_ntt(&NttPoly(num.0.iter().zip(&inv).map(|(&a, &b)| ring.m.mul(a, b)).collect()));
    assert_eq!(s, honest_trapdoor(&sim).1, "the master secret");
    let target = b"an identity that is never decided";
    let ct = ibe::encrypt_with_seed(ring, &mpk, target, b"secret", b"", [9; 32]);
    let forged = ibe::extract_with_trapdoor(ring, &mpk, &s, target, &mut ShakeRng::from_parts(&[b"two-w/extract"]));
    assert_eq!(ibe::decrypt(ring, &mpk, sim.setup.b_z(), target, &forged, &ct, b"").unwrap(), b"secret");
}
