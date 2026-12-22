use super::support::*;
use crate::dealing::{self, Cheat, ComplaintKind, DealingEvidence, DealingSpec};
use crate::gauss::ShakeRng;
use crate::ibe::{self, C1Error, MasterPubKey, Mpk};
use crate::msg::Signed;
use crate::params::{C1Params, Mechanism, NU_B, Setup, V3S_ROWS};
use crate::release::VkMsg;
use crate::ring::Poly;
use crate::shamir::DecodeError;
use crate::sim::{DealingHooks, Sim};
use crate::v3s::{self, SessionId, SessionKind, Shape, V3sSpec};
use crate::validator::Evidence;
use std::sync::Arc;

fn vk_of(vks: &[Arc<Signed<VkMsg>>], i: usize) -> &Poly {
    &vks.iter().find(|m| m.signer == i).unwrap().body.vk
}

/// The v1 attack: corrupt validator `j`, the last of the first `t`, rewrites `vk_j` after seeing
/// the honest values so that the first `t` interpolate to `a T + T'` for its own `(T', T)`.
fn run_single_vk_attack(
    setup: Setup,
) -> (
    Sim,
    usize,
    Poly,
    Poly,
    Result<(), crate::validator::DkgError>,
) {
    let f = setup.f;
    let j = f;
    let mut sim = Sim::new(setup, &[j], b"r1-single");
    let (t_prime, t) = adversary_trapdoor(&sim, b"single");
    let (tp, tt) = (t_prime.clone(), t.clone());
    let mut hook =
        move |sim: &Sim, me: usize, honest: &[Arc<Signed<VkMsg>>], mine: Signed<VkMsg>| {
            let ring = &sim.ring;
            let a = sim.validators[me].dkg_a();
            let first_t: Vec<usize> = (0..=f).collect();
            let rows: Vec<&[u64]> = first_t
                .iter()
                .map(|&i| {
                    if i == me {
                        mine.body.vk.0.as_slice()
                    } else {
                        vk_of(honest, i).0.as_slice()
                    }
                })
                .collect();
            let pb0 = Poly(sim.shamir.interpolate_at_zero(&first_t, &rows).unwrap());
            let target = ring.add(&ring.mul(a, &tt), &tp);
            let lam = sim.shamir.lagrange_at_zero(&first_t).unwrap()[f];
            let lam_inv = ring.m.inv(lam).unwrap();
            let diff = ring.sub(&target, &pb0);
            let vk = Poly(
                mine.body
                    .vk
                    .0
                    .iter()
                    .zip(&diff.0)
                    .map(|(&v, &d)| ring.m.add(v, ring.m.mul(lam_inv, d)))
                    .collect(),
            );
            Some(sim.adv_sign(
                me,
                VkMsg {
                    vk,
                    ..mine.body.clone()
                },
            ))
        };
    let (_, _, res) = sim.run_dkg_with(&mut DealingHooks::default(), Some(&mut hook));
    (sim, j, t_prime, t, res)
}

/// The seeds of `a` and `t` are a function of (chain, epoch, roster): every validator holds `a`
/// before the first dealing, and which corrupt dealings count does not move it (theorem.md,
/// "The order of the DKG"). A corrupt dealer that withdraws its dealing changes `b` and nothing
/// else of the public key.
#[test]
fn c1v2_dkg_seeds_are_public_and_fixed_before_dealing() {
    let setup = toy(10, 3);
    let mut keys = Vec::new();
    for withdraw in [false, true] {
        let mut sim = Sim::new(setup, &[8, 9], b"seeds");
        let (rho, rho_a, rho_t) = crate::validator::public_seeds(&sim.setup, &sim.roster);
        // Before any message of the DKG.
        for v in &sim.validators {
            assert_eq!(v.dkg_a(), &sim.ring.expand_a(&rho_a));
        }
        let mut hooks = DealingHooks::default();
        if withdraw {
            // Corrupt 8 says it has no envelope from corrupt dealer 9, and 9 does not answer:
            // 9 decides, after every honest dealing is on the channel, that its own is out.
            hooks.round2 = Some(Box::new(|ctx, complaints| {
                if ctx.me == 8 {
                    complaints.push(Signed::sign(
                        dealing::Complaint {
                            session: ctx.spec.session,
                            complainer: 8,
                            dealer: 9,
                            kind: ComplaintKind::Missing,
                        },
                        8,
                        &ctx.keys.sig_sk,
                    ));
                }
            }));
            hooks.round3 = Some(Box::new(|ctx, answers| {
                if ctx.me == 9 {
                    answers.clear();
                }
            }));
        }
        let (report, vks, res) = sim.run_dkg_with(&mut hooks, None);
        res.unwrap();
        assert_eq!(report.verdicts[&9].qualified, !withdraw);
        assert!(vks.iter().all(|m| m.body.rho == rho));
        let key = sim.validators[0].mpk.as_ref().unwrap().key.clone();
        assert_eq!((key.rho_a, key.rho_t), (rho_a, rho_t));
        keys.push(key);
    }
    assert_ne!(
        keys[0].b, keys[1].b,
        "the withdrawn dealing is not in the key"
    );
    // Another epoch and another roster have other seeds.
    let other_epoch = Sim::new(
        Setup {
            epoch: setup.epoch + 1,
            ..setup
        },
        &[],
        b"seeds",
    );
    let a = other_epoch.ring.expand_a(&keys[0].rho_a);
    assert_ne!(other_epoch.validators[0].dkg_a(), &a);
    let other_roster = Sim::new(setup, &[], b"seeds-other-roster");
    assert_ne!(other_roster.validators[0].dkg_a(), &a);
}

/// No `vk` while a verdict is open: `vk_i` is the first message that depends on `a s + s'`,
/// and the set of dealings that count must be final before it exists (theorem.md §5).
#[test]
fn c1v2_dkg_vk_only_from_a_closed_transcript() {
    let setup = toy(4, 1);
    let mut sim = Sim::new(setup, &[], b"vk-order");
    let spec = DealingSpec::dkg(&setup);
    let dealt: Vec<_> = (0..4)
        .map(|j| sim.validators[j].deal_round1(&spec))
        .collect();
    let headers: Vec<_> = dealt.iter().map(|d| Arc::new(d.header.clone())).collect();
    for d in &dealt {
        assert!(
            sim.validators[0]
                .deal_round2(&spec, &d.header, Some(&d.envelopes[0]))
                .is_none()
        );
    }
    // Three verdicts are in, the fourth dealer's is still open.
    for h in &headers[..3] {
        assert!(sim.validators[0].deal_settle(&spec, h, &[], &[]).qualified);
    }
    assert!(matches!(
        sim.validators[0].dkg_round4(),
        Err(crate::validator::DkgError::SessionOpen)
    ));
    assert!(
        sim.validators[0].sk_share().is_none(),
        "no share was aggregated"
    );
    // Once the transcript is closed the same call gives vk.
    assert!(
        sim.validators[0]
            .deal_settle(&spec, &headers[3], &[], &[])
            .qualified
    );
    let vk = sim.validators[0].dkg_round4().unwrap();
    assert!(vk.verify(&sim.roster));
}

/// tests.md R-1.
#[test]
fn c1v2_dkg_single_corrupt_vk_cannot_set_mpk() {
    let setup = toy(10, 3);
    let id = b"any-unreleased-identity";

    // Part A: one corrupt vk, rewritten after the honest ones.
    let (sim, j, t_prime, t, res) = run_single_vk_attack(setup);
    res.unwrap();
    let (s_prime, s) = honest_trapdoor(&sim);
    let want_b = expected_b(&sim, &s_prime, &s);
    for &i in &sim.honest() {
        let v = &sim.validators[i];
        assert_eq!(
            v.mpk.as_ref().unwrap().key.b,
            want_b,
            "validator {i} derived another b"
        );
        let accused: Vec<usize> = v
            .evidence
            .iter()
            .filter(|e| matches!(e, Evidence::Vk(_)))
            .map(|e| e.culprit())
            .collect();
        assert_eq!(
            accused,
            vec![j],
            "validator {i}: off-polynomial vk evidence"
        );
    }
    assert_no_honest_blamed(&sim);
    let mpk = sim.validators[0].mpk.clone().unwrap();
    let mut rng = ShakeRng::from_parts(&[b"r1"]);
    let forged = ibe::extract_with_trapdoor(&sim.ring, &mpk, &t, id, &mut rng);
    assert_eq!(
        ibe::key_valid(&sim.ring, &mpk, &sim.setup.key_bounds(), id, &forged),
        Err(C1Error::KeyNorm),
        "the adversary's trapdoor must not yield a valid key"
    );

    // The same attack against an implementation that interpolates the first t (v1): it wins.
    let mut broken = setup;
    broken.mech = broken.mech.without(Mechanism::MpkDecode);
    let (sim, _, t_prime_b, t_b, res) = run_single_vk_attack(broken);
    res.unwrap();
    assert_eq!((&t_prime_b, &t_b), (&t_prime, &t));
    let mpk = sim.validators[0].mpk.clone().unwrap();
    assert_eq!(
        mpk.key.b,
        expected_b(&sim, &t_prime, &t),
        "mutation: mpk is the adversary's"
    );
    let forged = ibe::extract_with_trapdoor(&sim.ring, &mpk, &t, id, &mut rng);
    ibe::key_valid(&sim.ring, &mpk, &sim.setup.key_bounds(), id, &forged).unwrap();
    let ct = ibe::encrypt_with_seed(&sim.ring, &mpk, id, b"secret", b"", [7; 32]);
    assert_eq!(
        ibe::decrypt(
            &sim.ring,
            &mpk,
            &sim.setup.key_bounds(),
            id,
            &forged,
            &ct,
            b""
        )
        .unwrap(),
        b"secret"
    );

    // Part B: f corrupt validators put their vk on a second polynomial through f honest points
    // whose constant term is the adversary's a T + T'.
    for mutate in [false, true] {
        let mut setup_b = setup;
        if mutate {
            setup_b.mech = setup_b.mech.without(Mechanism::AgreementQuorum);
        }
        let (n, f) = (setup_b.n, setup_b.f);
        let corrupt: Vec<usize> = (n - f..n).collect();
        let mut sim = Sim::new(setup_b, &corrupt, b"r1-coalition");
        let (t_prime, t) = adversary_trapdoor(&sim, b"coalition");
        let (tp, tt) = (t_prime.clone(), t.clone());
        let mut hook =
            move |sim: &Sim, me: usize, honest: &[Arc<Signed<VkMsg>>], mine: Signed<VkMsg>| {
                let ring = &sim.ring;
                let a = sim.validators[me].dkg_a();
                let target = ring.add(&ring.mul(a, &tt), &tp);
                let mut xs = vec![0u64];
                let mut rows: Vec<&[u64]> = vec![target.0.as_slice()];
                for h in 0..f {
                    xs.push(sim.shamir.alphas[h]);
                    rows.push(vk_of(honest, h).0.as_slice());
                }
                let vk = Poly(lagrange_eval(ring.m, &xs, &rows, sim.shamir.alphas[me]));
                Some(sim.adv_sign(
                    me,
                    VkMsg {
                        vk,
                        ..mine.body.clone()
                    },
                ))
            };
        let (_, vks, res) = sim.run_dkg_with(&mut DealingHooks::default(), Some(&mut hook));
        // All n values delivered: the true polynomial has 2f + 1 points, the other one 2f.
        res.unwrap();
        let (s_prime, s) = honest_trapdoor(&sim);
        let want_b = expected_b(&sim, &s_prime, &s);
        let forged_b = expected_b(&sim, &t_prime, &t);
        assert_eq!(sim.validators[0].mpk.as_ref().unwrap().key.b, want_b);
        let pick = |idx: &[usize]| -> Vec<Arc<Signed<VkMsg>>> {
            vks.iter()
                .filter(|m| idx.contains(&m.signer))
                .cloned()
                .collect()
        };
        // Partial deliveries. S1: the f honest points on both polynomials and the f corrupt ones.
        let mut s1: Vec<usize> = (0..f).collect();
        s1.extend(&corrupt);
        // S2: S1 and one more honest point.
        let mut s2 = s1.clone();
        s2.push(f);
        let honest_only: Vec<usize> = (0..n - f).collect();
        let v = &mut sim.validators[0];
        if !mutate {
            assert_eq!(v.dkg_finish(&pick(&s1)), Err(DecodeError::NotYetDecodable));
            assert_eq!(v.dkg_finish(&pick(&s2)), Err(DecodeError::NotYetDecodable));
            assert_eq!(v.mpk.as_ref().unwrap().key.b, want_b);
            v.dkg_finish(&pick(&honest_only)).unwrap();
            assert_eq!(v.mpk.as_ref().unwrap().key.b, want_b);
            let accused: Vec<usize> = sim.validators[1]
                .evidence
                .iter()
                .filter(|e| matches!(e, Evidence::Vk(_)))
                .map(|e| e.culprit())
                .collect();
            assert_eq!(accused, corrupt);
            assert_no_honest_blamed(&sim);
        } else {
            // With the acceptance count lowered to 2f the forged polynomial is accepted.
            v.dkg_finish(&pick(&s2)).unwrap();
            assert_eq!(
                v.mpk.as_ref().unwrap().key.b,
                forged_b,
                "mutation: forged mpk accepted"
            );
        }
    }
}

/// Signed complaints settle the qualified set, and only deviating parties are blamed.
#[test]
fn c1v2_dealing_complaints_blame_only_the_guilty() {
    for answer_missing in [true, false] {
        let setup = toy(10, 3);
        let mut sim = Sim::new(setup, &[7, 8, 9], b"complaints");
        let mut hooks = DealingHooks::default();
        hooks.round1 = Some(Box::new(|ctx, dealt, send| match ctx.me {
            // 7 commits to a ciphertext for party 0 that does not decrypt.
            7 => {
                let mut ct = (*dealt.envelopes[0].ct).clone();
                ct[100] ^= 1;
                dealt.envelopes[0].ct = Arc::new(ct);
                dealt.recommit(ctx.shamir, ctx.keys);
            }
            // 8 withholds party 1's envelope.
            8 => send[1] = false,
            // 9 commits to shares that are not on one polynomial: party 2's is shifted.
            9 => {
                let mut rng = ShakeRng::from_parts(&[b"cheat-9"]);
                let secrets = dealing::sample_secrets(ctx.spec, ctx.shamir, &mut rng);
                let tamper = |b: usize, shares: &mut [Vec<u64>]| {
                    if b == 0 {
                        shares[2][5] = ctx.shamir.m.add(shares[2][5], 1);
                    }
                };
                *dealt = dealing::deal_cheating(
                    ctx.spec,
                    ctx.shamir,
                    ctx.keys,
                    &secrets,
                    &Cheat {
                        tamper: Some(&tamper),
                        ..Cheat::default()
                    },
                    &mut rng,
                );
            }
            _ => unreachable!(),
        }));
        hooks.round2 = Some(Box::new(|ctx, complaints| {
            let accuse = |dealer: usize, kind: ComplaintKind| {
                Signed::sign(
                    dealing::Complaint {
                        session: ctx.spec.session,
                        complainer: ctx.me,
                        dealer,
                        kind,
                    },
                    ctx.me,
                    &ctx.keys.sig_sk,
                )
            };
            match ctx.me {
                // 7 opens its own, perfectly good, envelope from honest dealer 3.
                7 => {
                    if let Some(env) = ctx.envelopes.iter().find(|e| e.dealer == 3) {
                        complaints.push(accuse(
                            3,
                            ComplaintKind::Open {
                                ct: env.ct.clone(),
                                env_path: env.env_path.clone(),
                                pair_key: ctx.keys.pair_in[3],
                                pair_sig: ctx.keys.pair_in_sig.from_dealer(3),
                            },
                        ));
                    }
                }
                // 9 "opens" its envelope from honest dealer 5 with a key the dealer never signed.
                // Under that key the ciphertext does not decrypt, which proves nothing.
                9 => {
                    if let Some(env) = ctx.envelopes.iter().find(|e| e.dealer == 5) {
                        complaints.push(accuse(
                            5,
                            ComplaintKind::Open {
                                ct: env.ct.clone(),
                                env_path: env.env_path.clone(),
                                pair_key: [0x77; 32],
                                pair_sig: ctx.keys.pair_in_sig.from_dealer(5),
                            },
                        ));
                    }
                }
                // 8 claims honest dealer 4 sent it nothing.
                8 => {
                    if ctx.envelopes.iter().any(|e| e.dealer == 4) {
                        complaints.push(accuse(4, ComplaintKind::Missing));
                    }
                }
                _ => {}
            }
        }));
        if !answer_missing {
            hooks.round3 = Some(Box::new(|ctx, answers| {
                if ctx.me == 8 {
                    answers.clear();
                }
            }));
        }
        let (report, _, res) = sim.run_dkg_with(&mut hooks, None);
        res.unwrap();
        let spec = DealingSpec::dkg(&setup);

        // Verdicts.
        assert!(!report.verdicts[&7].qualified);
        assert!(matches!(
            report.verdicts[&7].evidence[..],
            [DealingEvidence::BadDealing { .. }]
        ));
        assert!(!report.verdicts[&9].qualified);
        assert!(matches!(
            report.verdicts[&9].evidence[..],
            [DealingEvidence::BadDealing { .. }]
        ));
        assert_eq!(report.verdicts[&8].qualified, answer_missing);
        assert!(
            report.verdicts[&8].evidence.is_empty(),
            "an unanswered complaint is not evidence"
        );
        assert!(
            report.verdicts[&3].qualified,
            "a false complaint does not disqualify"
        );
        assert!(matches!(
            report.verdicts[&3].evidence[..],
            [DealingEvidence::FalseComplaint { .. }]
        ));
        assert!(report.verdicts[&4].qualified && report.verdicts[&4].evidence.is_empty());
        assert!(
            report.verdicts[&5].qualified,
            "a complaint under an unsigned key does not disqualify"
        );
        assert!(matches!(
            report.verdicts[&5].evidence[..],
            [DealingEvidence::FalseComplaint { .. }]
        ));
        for h in [0usize, 1, 2, 6] {
            assert!(report.verdicts[&h].qualified && report.verdicts[&h].evidence.is_empty());
        }
        // Every honest validator reached the same qualified set, at least n - f dealers.
        let mut want: Vec<usize> = (0..7).collect();
        if answer_missing {
            want.push(8);
        }
        for e in report.verdicts.values().flat_map(|v| &v.evidence) {
            assert!(e.verify(&spec, &sim.shamir, &sim.roster));
            assert!(sim.corrupt.contains(&e.culprit()));
        }
        assert!(want.len() >= setup.n - setup.f);
        // Blame: 7 twice (bad dealing, false complaint), 9 twice; never an honest validator.
        for &i in &sim.honest() {
            let mut culprits: Vec<usize> = sim.validators[i]
                .evidence
                .iter()
                .map(|e| e.culprit())
                .collect();
            culprits.sort_unstable();
            assert_eq!(culprits, vec![7, 7, 9, 9], "validator {i}");
        }
        assert_no_honest_blamed(&sim);
        // The key the honest shares encode is the one in mpk, and party 1 holds a share of it
        // even though dealer 8 withheld its envelope (the answer carried the ciphertext).
        // No answer carries anything but a committed ciphertext.
        for a in &report.answers {
            let header = &report.headers[&a.signer];
            assert!(dealing::answer_valid(
                &sim.shamir,
                &sim.roster,
                header,
                a.body.envelope.recipient,
                a
            ));
        }
        let (s_prime, s) = honest_trapdoor(&sim);
        assert_eq!(
            sim.validators[0].mpk.as_ref().unwrap().key.b,
            expected_b(&sim, &s_prime, &s)
        );
    }
}

/// tests.md R-10: 384 rows; the challenge is bound to (domain, epoch, pool, dealer, root);
/// an inconsistent dealing and a 64-times oversized secret are rejected.
#[test]
fn c1v2_v3s_384_rows_and_fs_binding() {
    let setup = toy(7, 2);
    assert_eq!(V3S_ROWS, 384);
    for spec in [DealingSpec::dkg(&setup), DealingSpec::prep(&setup, 3)] {
        assert!(
            spec.blocks
                .iter()
                .all(|b| b.rows == 384 && b.degree == setup.f)
        );
    }

    // A proof is bound to its session and its dealer, and a matrix to everything before it
    // (every input: c1v2_dealproof_challenges_are_bound_to_what_precedes_them).
    let shamir = crate::shamir::ShamirCtx::new(setup.params.q, setup.n);
    let spec = DealingSpec::prep(&setup, 9);
    let shape = spec.shape();
    assert!(shape.masked >= 4 && shape.projected == 4);
    let mut rng = ShakeRng::from_parts(&[b"r10"]);
    let secrets = dealing::sample_secrets(&spec, &shamir, &mut rng);
    let (proof, openings) = v3s::deal(&shape, &shamir, 1, &secrets, &mut rng);
    for p in 0..setup.n {
        v3s::verify_opening(&shape, &shamir, 1, p, &proof, &openings[p]).unwrap();
    }
    let other = DealingSpec::prep(&setup, 10);
    assert!(v3s::verify_opening(&other.shape(), &shamir, 1, 0, &proof, &openings[0]).is_err());
    assert!(v3s::verify_opening(&shape, &shamir, 2, 0, &proof, &openings[0]).is_err());
    let matrix = |spec: &DealingSpec, dealer: usize| {
        let statement = spec.shape().statement(&shamir, dealer, &proof.root);
        v3s::Challenge::derive(
            &v3s::matrix_seed(&statement, &v3s::g_digest(&proof.g), 0),
            384,
            512,
        )
    };
    let base = matrix(&spec, 1);
    assert_eq!(base.entries(), matrix(&spec, 1).entries());
    assert_ne!(base.entries(), matrix(&other, 1).entries());
    assert_ne!(base.entries(), matrix(&spec, 2).entries());
    assert_ne!(
        base.entries(),
        matrix(&DealingSpec::dkg(&setup), 1).entries()
    );
    // Entries are ternary with the stated bias.
    let zeros =
        base.entries().iter().filter(|&&x| x == 0).count() as f64 / base.entries().len() as f64;
    assert!((zeros - 0.5).abs() < 0.01);

    // Inconsistent dealing: party 4's committed share is off the polynomial.
    let tamper = |b: usize, shares: &mut [Vec<u64>]| {
        if b == 0 {
            shares[4][0] = shamir.m.add(shares[4][0], 1)
        }
    };
    let cheat = Cheat {
        tamper: Some(&tamper),
        ..Cheat::default()
    };
    let (proof, openings) = v3s::deal_cheating(&shape, &shamir, 1, &secrets, &cheat, &mut rng);
    for p in 0..setup.n {
        let res = v3s::verify_opening(&shape, &shamir, 1, p, &proof, &openings[p]);
        assert_eq!(res.is_err(), p == 4, "party {p}");
    }
    assert_eq!(
        v3s::verify_opening(&shape, &shamir, 1, 4, &proof, &openings[4]),
        Err(v3s::V3sError::CombinationMismatch)
    );

    // A secret 64 times too wide fails the public norm check, with or without blinding.
    let big: Vec<Vec<u64>> = secrets
        .iter()
        .map(|s| {
            s.iter()
                .map(|&c| shamir.m.from_centered(shamir.m.to_centered(c) * 64))
                .collect()
        })
        .collect();
    let (proof, _) = v3s::deal_cheating(&shape, &shamir, 1, &big, &Cheat::default(), &mut rng);
    assert_eq!(
        v3s::verify_public(shamir.m, &shape, &proof),
        Err(v3s::V3sError::NormBoundExceeded)
    );
    let zero_y: Vec<Vec<u64>> = spec.blocks.iter().map(|b| vec![0u64; b.rows]).collect();
    let cheat = Cheat {
        blindings: Some(&zero_y),
        ..Cheat::default()
    };
    let (proof, _) = v3s::deal_cheating(&shape, &shamir, 1, &big, &cheat, &mut rng);
    assert_eq!(
        v3s::verify_public(shamir.m, &shape, &proof),
        Err(v3s::V3sError::NormBoundExceeded)
    );

    // In the protocol: the oversized dealer is unqualified at every validator.
    let mut sim = Sim::new(setup, &[6], b"r10-oversized");
    let mut hooks = DealingHooks::default();
    hooks.round1 = Some(Box::new(|ctx, dealt, _| {
        let mut rng = ShakeRng::from_parts(&[b"oversized"]);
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
    let (report, _, res) = sim.run_dkg_with(&mut hooks, None);
    res.unwrap();
    assert!(!report.verdicts[&6].qualified);
    for &i in &sim.honest() {
        assert_eq!(
            sim.validators[i].mpk.as_ref().unwrap().key,
            sim.validators[0].mpk.as_ref().unwrap().key
        );
    }
}

/// How far above the no-grinding acceptance threshold a dealer can push a secret by retrying
/// the dealing until the challenge is favourable. `ratio` is `||x|| / (B' / sqrt(rows / 2))`.
fn grind(rows: usize, ratio: f64, tries: usize) -> Option<usize> {
    let setup = toy(4, 1);
    let shamir = crate::shamir::ShamirCtx::new(setup.params.q, setup.n);
    let session = SessionId {
        kind: SessionKind::Dkg,
        chain: 1,
        epoch: 0,
        pool: 0,
    };
    let block = V3sSpec {
        rows,
        dim: 512,
        sigma_deal: 4.0,
        degree: 1,
    };
    let bound = v3s::norm_bound(rows, block.dim, block.sigma_deal);
    // A flat secret of the wanted norm, and no blinding at all.
    let target = ratio * bound / (rows as f64 / 2.0).sqrt();
    let coeff = (target / (block.dim as f64).sqrt()).round() as i64;
    let secret: Vec<u64> = (0..block.dim)
        .map(|i| {
            shamir
                .m
                .from_centered(if i % 3 == 0 { -coeff } else { coeff })
        })
        .collect();
    let ys = vec![vec![0u64; rows]];
    let blocks = [block];
    let shape = Shape {
        session: &session,
        blocks: &blocks,
        masked: setup.masked_combinations(block.dim + rows),
        projected: v3s::PROJECTED,
    };
    let secrets = vec![secret];
    let cheat = Cheat {
        blindings: Some(&ys),
        ..Cheat::default()
    };
    for attempt in 0..tries {
        let mut rng = ShakeRng::from_parts(&[b"grind", &(attempt as u64).to_le_bytes()]);
        let (proof, openings) = v3s::deal_cheating(&shape, &shamir, 0, &secrets, &cheat, &mut rng);
        if v3s::verify_public(shamir.m, &shape, &proof).is_ok() {
            for p in 0..setup.n {
                v3s::verify_opening(&shape, &shamir, 0, p, &proof, &openings[p]).unwrap();
            }
            return Some(attempt + 1);
        }
    }
    None
}

/// tests.md R-10, mutation: with 64 rows a dealer grinds a secret 1.4 times above the typical
/// acceptance threshold past the check in a few thousand tries; with 384 rows the same budget
/// finds nothing (the chance per try is about 2^-50 in the chi-square model).
#[test]
fn c1v2_v3s_64_rows_is_grindable() {
    // A flat secret 1.3 times above the no-retry threshold passes one try with probability
    // 2^-8.1 at 64 rows and 2^-36.5 at 384 rows (chi-square with that many degrees of freedom),
    // so 6000 tries find one with probability 1 - 2^-32 and 2^-24. (At 1.4 times, the ratio this
    // test used first, the 64-row probability is 1/3700 per try and the outcome of 6000 tries
    // was a matter of the seed.)
    let budget = 6000;
    let found = grind(64, 1.3, budget);
    eprintln!("64 rows: oversized dealing accepted after {found:?} tries");
    assert!(
        found.is_some(),
        "64 rows: grinding should succeed within the budget"
    );
    assert_eq!(
        grind(384, 1.3, budget),
        None,
        "384 rows: grinding must not succeed"
    );
}

/// tests.md R-11: `nu_b = 0`, mpk round-trips, and encryption depends on every bit of `b`.
#[test]
fn c1v2_dkg_rank1_mpk_full_precision() {
    assert_eq!(NU_B, 0);
    let mut sim = boot(toy(4, 1), &[], &[1], b"r11");
    let params = sim.setup.params;
    let mpk = sim.validators[0].mpk.clone().unwrap();
    let bytes = mpk.key.to_bytes(&params);
    assert_eq!(
        bytes.len(),
        64 + (params.d * params.q_bits as usize).div_ceil(8)
    );
    assert_eq!(C1Params::P_R4096.mpk_bytes(), 31_296);
    assert_eq!(MasterPubKey::from_bytes(&params, &bytes).unwrap(), mpk.key);
    // b is one full-width ring element and equals beta - (a s + s') exactly.
    let (s_prime, s) = honest_trapdoor(&sim);
    assert_eq!(mpk.key.b, expected_b(&sim, &s_prime, &s));
    assert!(
        mpk.key.b.0.iter().any(|&c| c & 0xffff != 0),
        "low bits of b are present"
    );
    // Release a key, then show a ciphertext made with b off by one in one coefficient's lowest
    // bit is rejected: encryption used b itself.
    sim.start_consensus(1, 1);
    sim.run(100_000);
    let id = assert_released(&sim, 1);
    let key = key_of(&sim.validators[0], 1).unwrap().clone();
    let good = ibe::encrypt_with_seed(&sim.ring, &mpk, &id, b"m", b"", [1; 32]);
    assert_eq!(
        ibe::decrypt(
            &sim.ring,
            &mpk,
            &sim.setup.key_bounds(),
            &id,
            &key,
            &good,
            b""
        )
        .unwrap(),
        b"m"
    );
    let mut b2 = mpk.key.b.clone();
    b2.0[17] ^= 1;
    let near = Mpk::new(
        &sim.ring,
        MasterPubKey {
            b: b2,
            ..mpk.key.clone()
        },
    );
    let off = ibe::encrypt_with_seed(&sim.ring, &near, &id, b"m", b"", [1; 32]);
    assert_ne!(off.kem_bytes, good.kem_bytes);
    assert!(
        ibe::decrypt(
            &sim.ring,
            &mpk,
            &sim.setup.key_bounds(),
            &id,
            &key,
            &off,
            b""
        )
        .is_err()
    );
}

/// The limit of Profile R (spec §1, theorem.md §3): any f + 1 validators who pool their
/// long-term shares hold the trapdoor and can make a key for any identity; f cannot.
#[test]
fn c1v2_f_plus_1_long_term_shares_are_the_trapdoor() {
    let sim = boot(toy(7, 2), &[], &[], b"collusion");
    let mpk = sim.validators[0].mpk.clone().unwrap();
    let id = b"never-decided";
    let pooled = |members: &[usize]| -> Poly {
        let rows: Vec<&[u64]> = members
            .iter()
            .map(|&i| sim.validators[i].sk_share().unwrap().s.0.as_slice())
            .collect();
        Poly(sim.shamir.interpolate_at_zero(members, &rows).unwrap())
    };
    let mut rng = ShakeRng::from_parts(&[b"collusion"]);
    let s = pooled(&[1, 4, 6]);
    let key = ibe::extract_with_trapdoor(&sim.ring, &mpk, &s, id, &mut rng);
    ibe::key_valid(&sim.ring, &mpk, &sim.setup.key_bounds(), id, &key).unwrap();
    let ct = ibe::encrypt_with_seed(&sim.ring, &mpk, id, b"exposed", b"", [2; 32]);
    assert_eq!(
        ibe::decrypt(&sim.ring, &mpk, &sim.setup.key_bounds(), id, &key, &ct, b"").unwrap(),
        b"exposed"
    );
    // Two shares interpolate to something that is not the trapdoor.
    let wrong = pooled(&[1, 4]);
    let key = ibe::extract_with_trapdoor(&sim.ring, &mpk, &wrong, id, &mut rng);
    assert_eq!(
        ibe::key_valid(&sim.ring, &mpk, &sim.setup.key_bounds(), id, &key),
        Err(C1Error::KeyNorm)
    );
}
