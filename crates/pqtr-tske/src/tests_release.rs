//! Release robustness, the fingerprint phases, blame, and decryption at the
//! worst key norm.
use crate::dkg::*;
use crate::evidence::Evidence;
use crate::field::*;
use crate::kem::*;
use crate::params::*;
use crate::pool::PublicKey;
use crate::release::*;
use crate::ring::*;
use crate::sim::*;
use crate::tests::*;
use crate::validator::*;
use pqtr_core::keccak;

fn rng(tag: &str) -> Xof {
    Xof::new(&[b"test-release", tag.as_bytes()])
}

/// f corrupt validators sign wrong shares into their RATIFYs, including
/// shares that sit on another polynomial of degree 2f with the same constant
/// term. Each is rejected on its own, the key comes out unchanged, and the
/// signed wrong share is evidence against its signer and nobody else.
#[test]
fn corrupt_release_shares_are_rejected_and_attributed() {
    let world = World::new("bad-release", 7, None, slots(1..2, &[0, 1]));
    let corrupt = [0, 1];
    let mut adv = Puppets::new(&world, "bad-release", &corrupt);
    let mut out = run_dkg(
        &world.setup,
        &world.keys,
        world.honest_except("bad-release", &corrupt),
        &mut adv,
        beacons("bad-release"),
    )
    .unwrap();
    assert!(out.faults.is_empty());
    let mut books: Vec<ShareBook> = adv.vals.into_iter().map(Validator::finish).collect();
    let honest = release_all(&mut out, 0);
    let truth = combine(&out.pool, 0, &honest).unwrap();

    let setup = &world.setup;
    let mut forged = vec![];
    // Seat 0: its share moved along Delta(Y) = Y * Z(Y), which vanishes at 0
    // and at f+1 honest points (the framing shift of a degree-2f code).
    let mut r0 = books[0].take(0).unwrap();
    let x0 = point(setup, 0);
    let delta = [2u16, 3, 4]
        .iter()
        .fold(x0, |acc, &j| mul(acc, sub(x0, point(setup, j))));
    for (i, s) in r0.share.iter_mut().enumerate() {
        *s = add(*s, mul(delta, 1 + i as u32));
    }
    forged.push((0, r0));
    // Seat 1: noise.
    let mut r1 = books[1].take(0).unwrap();
    r1.share = rng("garbage").fq_vec(KN);
    forged.push((1, r1));

    // Each goes into its seat's RATIFY, signed.
    let cfg = crate::tests_app::config(&world);
    let ratify = |(seat, s): &(Seat, VoteShare)| {
        let r = pqtr_bft::msg::Ratify {
            instance: cfg.instance,
            epoch: 0,
            height: 1,
            closing: [0; 32],
            digest: keccak(&[b"chain"]),
            seat: u32::from(*seat),
            ext: pqtr_bft::msg::Extension {
                root: None,
                data: encode_vote_shares(std::slice::from_ref(s)).unwrap(),
            },
            sig: Default::default(),
        };
        r.signed_by(&world.keys[*seat as usize])
    };
    let pools = [out.pool.clone()];
    let bad = |ratify| Evidence::BadRelease { ratify, share: 0 }.verify(9, &cfg, &pools);
    for r in &forged {
        assert_eq!(verify(&out.pool, r), Err(ReleaseError::Share));
        assert_eq!(bad(ratify(r)), Some(r.0));
    }
    for r in &honest {
        assert_eq!(bad(ratify(r)), None);
    }
    // A share nobody signed is not evidence against anyone.
    let mut unsigned = ratify(&honest[0]);
    let mut altered = honest[0].1.clone();
    altered.share[0] = add(altered.share[0], 1);
    unsigned.ext.data = encode_vote_shares(&[altered]).unwrap();
    assert_eq!(bad(unsigned), None);

    let mut all = forged;
    all.extend(honest);
    assert_eq!(combine(&out.pool, 0, &all), Ok(truth));
}

/// A qualified dealer that posts a wrong release fingerprint, none, or a
/// malformed one cannot make an honest validator's release fail: the
/// fingerprint is rebuilt from committed openings. Variant 3 adds a committed
/// share that is off the dealer's polynomial, held by a corrupt receiver that
/// stays quiet until the rebuild.
#[test]
fn wrong_or_missing_release_fingerprints_are_rebuilt() {
    for variant in 0..4 {
        let world = World::new("fingerprint", 7, None, slots(1..2, &[0, 1]));
        let corrupt = [0, 6];
        let mut adv = Puppets::new(&world, "fingerprint", &corrupt);
        adv.before = Box::new(move |phase, view, vals| {
            if phase == Phase::Commit && variant == 3 {
                let tweak = |b: usize, rows: &mut [u32]| {
                    if b == 0 {
                        rows[OFF_S] = add(rows[OFF_S], 1);
                    }
                };
                let d = Dealing::generate_with(
                    view.setup,
                    6,
                    &mut rng("off-poly"),
                    &|_| None,
                    &|_, _| None,
                    &tweak,
                );
                puppet(vals, 6).dealing = Some(d);
            }
        });
        adv.after = Box::new(move |phase, _, vals, moves| match phase {
            // Seat 0 does not report the off-polynomial share it received.
            Phase::Complain => moves.posts.retain(|p| p.from != 0),
            Phase::Fingerprint => {
                let Some(Body::Fingerprint {
                    t,
                    wt,
                    mut h,
                    v,
                    w,
                    open,
                }) = body_of(moves, 6)
                else {
                    unreachable!()
                };
                match variant {
                    0 => {
                        h[1][2][3] = add(h[1][2][3], 1);
                        repost(
                            moves,
                            vals,
                            6,
                            Body::Fingerprint {
                                t,
                                wt,
                                h,
                                v,
                                w,
                                open,
                            },
                        );
                    }
                    2 => {
                        h[0].pop();
                        repost(
                            moves,
                            vals,
                            6,
                            Body::Fingerprint {
                                t,
                                wt,
                                h,
                                v,
                                w,
                                open,
                            },
                        );
                    }
                    _ => moves.posts.retain(|p| p.from != 6),
                }
            }
            _ => {}
        });
        let mut out = run_dkg(
            &world.setup,
            &world.keys,
            world.honest_except("fingerprint", &corrupt),
            &mut adv,
            beacons("fingerprint"),
        )
        .unwrap();
        assert_eq!(out.rebuilt, vec![6], "variant {variant}");
        assert!(out.pool.qualified.contains(&6));
        match variant {
            0 => assert!(matches!(out.faults[&6][0], Fault::BadFingerprint { .. })),
            2 => assert_eq!(out.faults[&6], vec![Fault::MalformedFingerprint]),
            _ => assert!(!out.faults.contains_key(&6)),
        }
        assert_honest_outcome(&world, &mut out, &corrupt);
    }
}

/// A corrupt receiver accuses honest dealers in every way the protocol
/// offers. The accusations with evidence turn on the accuser; the one without
/// is answered on the board.
#[test]
fn false_complaints_blame_the_complainer() {
    let world = World::new("accuse", 7, None, slots(1..2, &[0]));
    let corrupt = [6];
    let mut adv = Puppets::new(&world, "accuse", &corrupt);
    adv.after = Box::new(|phase, view, vals, moves| {
        let me = puppet(vals, 6);
        match phase {
            Phase::Complain => {
                let genuine = me.inbox[&0].clone();
                let mut forged = me.inbox[&2].clone();
                forged.shares[5] = add(forged.shares[5], 1);
                let body = Body::Complain {
                    missing: vec![1],
                    bad: vec![genuine, forged],
                };
                repost(moves, vals, 6, body);
            }
            Phase::FpComplain => {
                let genuine = me.opening_from(view.public, 3).unwrap().clone();
                repost(moves, vals, 6, Body::FpComplain { bad: vec![genuine] });
            }
            _ => {}
        }
    });
    let mut out = run_dkg(
        &world.setup,
        &world.keys,
        world.honest_except("accuse", &corrupt),
        &mut adv,
        beacons("accuse"),
    )
    .unwrap();
    assert_eq!(
        out.faults[&6],
        vec![
            Fault::FalseComplaint { dealer: 0 },
            Fault::FalseComplaint { dealer: 2 },
            Fault::FalseFpComplaint { dealer: 3 }
        ]
    );
    assert_eq!(out.faults.len(), 1);
    assert_honest_outcome(&world, &mut out, &corrupt);
}

fn corrupt_opening(o: &mut Opening, x: &mut Xof) {
    match x.below(6) {
        0 => {
            let i = x.below(o.shares.len() as u64) as usize;
            o.shares[i] = add(o.shares[i], 1 + x.below(5) as u32);
        }
        1 => o.salts[0][0] ^= 1,
        2 => o.paths[0].siblings[0][3] ^= 0x10,
        3 => o.shares.truncate(7),
        4 => o.shares[0] = Q + 3,
        _ => o.paths.clear(),
    }
}

/// Two corrupt seats deviate at random in every phase: dropped, altered and
/// malformed posts, bad private shares, false accusations, junk reveals.
/// Whatever they do, the verdict names only them, every honest dealer is
/// qualified, and the honest releases open every slot.
#[test]
fn honest_validators_are_never_blamed_under_random_misbehaviour() {
    for seed in 0..24u32 {
        let tag = format!("fuzz-{seed}");
        let world = World::new(&tag, 7, None, slots(1..2, &[0, 1]));
        let mut x = rng(&tag);
        let first = x.below(7) as Seat;
        let second = (first + 1 + x.below(6) as Seat) % 7;
        let corrupt = [first.min(second), first.max(second)];
        let mut adv = Puppets::new(&world, &tag, &corrupt);
        adv.after = Box::new(|phase, view, vals, moves| {
            let setup = view.setup;
            let honest: Vec<Seat> = (0..setup.n as Seat)
                .filter(|s| !corrupt.contains(s))
                .collect();
            let pick = |x: &mut Xof, set: &[Seat]| set[x.below(set.len() as u64) as usize];
            if phase == Phase::Deal {
                let mut kept = vec![];
                for mut o in std::mem::take(&mut moves.private) {
                    match x.below(8) {
                        0 => continue,
                        1 => corrupt_opening(&mut o, &mut x),
                        2 => o.to = pick(&mut x, &honest),
                        _ => {}
                    }
                    kept.push(o);
                }
                moves.private = kept;
            }
            for seat in corrupt {
                let Some(body) = body_of(moves, seat) else {
                    // Nothing to send honestly: sometimes send an accusation anyway.
                    let me = puppet(vals, seat);
                    let from_honest = pick(&mut x, &honest);
                    let genuine = me.opening_from(view.public, from_honest).cloned();
                    let extra = match (phase, genuine, x.below(3)) {
                        (Phase::Complain, Some(o), 0) => Some(Body::Complain {
                            missing: honest.clone(),
                            bad: vec![o],
                        }),
                        (Phase::Complain, _, 1) => Some(Body::Complain {
                            missing: vec![from_honest, 99],
                            bad: vec![],
                        }),
                        (Phase::FpComplain, Some(o), 0) => Some(Body::FpComplain { bad: vec![o] }),
                        (Phase::FpComplain, Some(mut o), 1) => {
                            corrupt_opening(&mut o, &mut x);
                            Some(Body::FpComplain { bad: vec![o] })
                        }
                        (Phase::Reveal, Some(mut o), 0) => {
                            corrupt_opening(&mut o, &mut x);
                            Some(Body::Reveal { openings: vec![o] })
                        }
                        (Phase::Answer, Some(o), 0) => Some(Body::Answer { openings: vec![o] }),
                        _ => None,
                    };
                    if let Some(b) = extra {
                        repost(moves, vals, seat, b);
                    }
                    continue;
                };
                let roll = x.below(4);
                if roll == 0 {
                    moves.posts.retain(|p| p.from != seat);
                    continue;
                }
                if roll > 1 {
                    continue;
                }
                let altered = match body {
                    Body::Commit { .. } => Body::Commit { root: x.bytes() },
                    Body::ShareCommit { tie, .. } => Body::ShareCommit {
                        root: x.bytes(),
                        tie,
                    },
                    Body::Deal(mut d) => {
                        match x.below(6) {
                            0 | 1 => d.g[1][0] = add(d.g[1][0], 1),
                            2 => d.g[0][2] = Q,
                            3 => d.slot_roots[0][0] ^= 1,
                            _ => {
                                d.g.pop();
                            }
                        }
                        Body::Deal(d)
                    }
                    Body::Complain {
                        mut missing,
                        mut bad,
                    } => {
                        missing.push(pick(&mut x, &honest));
                        if let Some(o) = puppet(vals, seat).inbox.get(&pick(&mut x, &honest)) {
                            let mut o = o.clone();
                            if x.below(2) == 0 {
                                corrupt_opening(&mut o, &mut x);
                            }
                            bad.push(o);
                        }
                        Body::Complain { missing, bad }
                    }
                    Body::Answer { mut openings } | Body::Reveal { mut openings } => {
                        openings.iter_mut().for_each(|o| corrupt_opening(o, &mut x));
                        if phase == Phase::Answer {
                            Body::Answer { openings }
                        } else {
                            Body::Reveal { openings }
                        }
                    }
                    Body::Fingerprint {
                        mut t,
                        mut wt,
                        mut h,
                        mut v,
                        mut w,
                        open,
                    } => {
                        match x.below(12) {
                            8 => t[0][1][7] = add(t[0][1][7], 1),
                            9 => t[1][0][0] = Q,
                            10 => wt[0][2] = add(wt[0][2], 1),
                            11 => wt[1][0] = add(wt[1][0], 1),
                            0 => h[0][0][0] = add(h[0][0][0], 1),
                            1 => {
                                h.pop();
                            }
                            2 => h[1][1][1] = Q + 1,
                            3 => v[1][9] += 1,
                            4 => v[0][0] = 5000,
                            5 => v[0].truncate(10),
                            6 => w[0][2] = add(w[0][2], 1),
                            _ => w[1][0] = add(w[1][0], 1),
                        }
                        Body::Fingerprint {
                            t,
                            wt,
                            h,
                            v,
                            w,
                            open,
                        }
                    }
                    Body::FpComplain { mut bad } => {
                        bad.iter_mut().for_each(|o| corrupt_opening(o, &mut x));
                        Body::FpComplain { bad }
                    }
                    // No pass after the first: nobody commits an oversized
                    // contribution here.
                    later => later,
                };
                repost(moves, vals, seat, altered);
            }
        });
        let mut out = run_dkg(
            &world.setup,
            &world.keys,
            world.honest_except(&tag, &corrupt),
            &mut adv,
            beacons(&tag),
        )
        .unwrap_or_else(|e| panic!("seed {seed}: stalled {e:?}"));
        assert_honest_outcome(&world, &mut out, &corrupt);
    }
}

/// A key near the worst norm the generation allows at n = 100 (33 aligned
/// contributions at the proven bound on top of 67 honest ones) still
/// decrypts. The margin printed is the largest decoding noise seen against
/// q/4.
#[test]
fn decryption_survives_a_key_at_the_noise_capacity() {
    let slot = pqtr_core::Slot {
        chain_id: 9,
        epoch: 1,
        round: 1,
        outcome: 0,
    };
    let mut x = rng("worst-key");
    let mut s = [[0u32; N]; K];
    let mut e = [[0u32; N]; K];
    for _ in 0..67 {
        s = vec_add(&s, &cbd_vec(&mut x, ETA));
        e = vec_add(&e, &cbd_vec(&mut x, ETA));
    }
    // The longest key an accepted sign candidate can leave: on top of the
    // honest sum, one direction with the same value in every coefficient,
    // as large as the capacity allows.
    let dim = 2 * K * N;
    let level = ((NOISE_CAP * NOISE_CAP - 67.0 * dim as f64 * 1.1) / dim as f64).sqrt() as u32;
    for c in s.iter_mut().chain(e.iter_mut()).flat_map(|v| v.iter_mut()) {
        *c = add(*c, level);
    }
    let a = crate::dkg::slot_matrix(&slot);
    let pk = PublicKey::new(slot, vec_add(&mat_vec(&a, &ntt_vec(&s)), &ntt_vec(&e)));
    let norm = (key_norm2(&pk, &s) as f64).sqrt();
    assert!(norm > 0.99 * NOISE_CAP, "{norm} of {NOISE_CAP}");
    assert!(key_valid(&pk, &s));
    let mut worst = 0u32;
    for trial in 0..300u32 {
        let ct = encrypt_with(&pk, b"m", b"", &keccak(&[&trial.to_le_bytes()]));
        assert_eq!(decrypt(&pk, &s, &ct, b"").unwrap(), b"m");
        // Decoding noise: distance of v - <s, u> from the nearest of 0 and q/2.
        let mut su = inner_hat(&ntt_vec(&s), &ntt_vec(&ct.u));
        intt(&mut su);
        for i in 0..N {
            let v = ((ct.v[i] as u64 * Q as u64 + (1 << (DV - 1))) >> DV) as u32;
            let w = center(sub(v, su[i])).unsigned_abs();
            worst = worst.max(w.min(Q / 2 - w.min(Q / 2)));
        }
    }
    println!(
        "key norm {norm:.0}; worst decoding noise {worst} = {:.3} of q/4",
        worst as f64 / (Q as f64 / 4.0)
    );
    assert!(worst < Q / 4);
}
